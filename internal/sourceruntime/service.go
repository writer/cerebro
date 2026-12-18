package sourceruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	cerebrov1 "github.com/writer/cerebro/gen/cerebro/v1"
	appendlogrecovery "github.com/writer/cerebro/internal/appendlog/recovery"
	"github.com/writer/cerebro/internal/connectordefinitions"
	"github.com/writer/cerebro/internal/observability"
	"github.com/writer/cerebro/internal/ports"
	"github.com/writer/cerebro/internal/resourcescope"
	"github.com/writer/cerebro/internal/sourcecdk"
	"github.com/writer/cerebro/internal/sourceconfig"
	"github.com/writer/cerebro/internal/sourcehealth"
	"github.com/writer/cerebro/internal/sourceops"
	"github.com/writer/cerebro/internal/sourceregistry"
	"github.com/writer/cerebro/internal/sourceruntime/eventadmission"
	"github.com/writer/cerebro/internal/sourceruntime/sourceworker"
	"github.com/writer/cerebro/internal/telemetry"
)

const (
	defaultPageLimit = 1
	maxPageLimit     = 100
	defaultListLimit = 100
	// One internal GRC caller fetches one boundary row to reject oversized
	// runtime scopes instead of silently omitting the last runtimes.
	maxListLimit                = 501
	maxListRuntimeIDs           = 500
	redactedValue               = "[redacted]"
	syncEventLimitReachedReason = "sync_event_limit_reached"

	runtimeProgressConfigHashKey = "__cerebro_resolved_progress_config_hash"

	runtimeStatusConfigKey                = "__cerebro_runtime_status"
	runtimeRecordsScannedConfigKey        = "__cerebro_runtime_records_scanned"
	runtimeRecordsAcceptedConfigKey       = "__cerebro_runtime_records_accepted"
	runtimeRecordsRejectedConfigKey       = "__cerebro_runtime_records_rejected"
	runtimeEntitiesProjectedConfigKey     = "__cerebro_runtime_entities_projected"
	runtimeLinksProjectedConfigKey        = "__cerebro_runtime_links_projected"
	runtimeLastFailureCategoryConfigKey   = "__cerebro_runtime_last_failure_category"
	runtimeLastInvalidEventIDConfigKey    = "__cerebro_runtime_last_invalid_event_id"
	runtimeLastInvalidFieldConfigKey      = "__cerebro_runtime_last_invalid_field"
	runtimeLastInvalidStatusConfigKey     = "__cerebro_runtime_last_invalid_status"
	runtimeLastInvalidObservedAtConfigKey = "__cerebro_runtime_last_invalid_observed_at"
	runtimeLastInvalidOccurredAtConfigKey = "__cerebro_runtime_last_invalid_occurred_at"
	runtimeLastInvalidDiagnosticConfigKey = "__cerebro_runtime_last_invalid_diagnostic"
	runtimeLastInvalidRetryableConfigKey  = "__cerebro_runtime_last_invalid_retryable"
	runtimeContractProbeStateConfigKey    = "__cerebro_runtime_contract_probe_state"
	runtimeLastSyncWatermarkConfigKey     = "__cerebro_runtime_last_sync_watermark"
	runtimeLastSyncCompletedAtConfigKey   = "__cerebro_runtime_last_sync_completed_at"
	runtimeShortCircuitReasonConfigKey    = "__cerebro_runtime_short_circuit_reason"
	runtimeReconciliationReasonConfigKey  = "__cerebro_runtime_reconciliation_reason"

	runtimeRecordsProjectionDeadLetteredConfigKey = "__cerebro_runtime_records_projection_dead_lettered"

	// A projector contract break (for example a changed request schema) rejects
	// every record with a record-scoped status. A page fails instead of
	// dead-lettering once rejections exceed both bounds, so a systemic break
	// cannot masquerade as many per-record failures while progress advances.
	maxProjectionDeadLettersPerPage       = 10
	maxProjectionDeadLetterPagePercentage = 25
)

var (
	// ErrRuntimeUnavailable indicates that the runtime dependencies are not configured.
	ErrRuntimeUnavailable = errors.New("source runtime is unavailable")
	ErrInvalidRequest     = errors.New("invalid source runtime request")
	// ErrProjectionRejectionRateExceeded fails a page whose record-scoped
	// projection rejections exceed the per-page dead-letter bound.
	ErrProjectionRejectionRateExceeded = errors.New("source projection rejection rate exceeded")
)

// Service persists and executes source runtimes against the append log.
type Service struct {
	registry        *sourcecdk.Registry
	store           ports.SourceRuntimeStore
	definitionStore ports.ConnectorDefinitionStore
	appendLog       ports.AppendLog
	projector       ports.SourceProjector
	resolver        sourceconfig.Resolver
	eventAdmitter   eventadmission.Admitter
	sourceWorker    sourceworker.Worker
	deadLetters     ports.AppendLogDeadLetterStore
}

// WithProjectionDeadLetterStore lets sync isolate record-scoped projection
// rejections as pending recovery records. Without it, any projection failure
// fails the sync before progress.
func (s *Service) WithProjectionDeadLetterStore(store ports.AppendLogDeadLetterStore) *Service {
	if s == nil {
		return nil
	}
	s.deadLetters = store
	return s
}

// WithSourceExecutionWorkerPath enables the standalone credential-free worker
// when a process path is configured.
func (s *Service) WithSourceExecutionWorkerPath(path string) *Service {
	if s != nil && strings.TrimSpace(path) != "" {
		s.sourceWorker = sourceworker.NewProcessWorker(path)
	}
	return s
}

type connectorDefinitionProjectorRegistrar interface {
	RegisterConnectorDefinition(connectordefinitions.Definition)
}

// PutRuntimesRequest contains source runtime definitions to validate and store together.
type PutRuntimesRequest struct {
	Runtimes []*cerebrov1.SourceRuntime
}

// PutRuntimesResponse contains stored source runtime definitions with sensitive config redacted.
type PutRuntimesResponse struct {
	Runtimes []*cerebrov1.SourceRuntime
}

// New constructs a source runtime service.
func New(registry *sourcecdk.Registry, store ports.SourceRuntimeStore, appendLog ports.AppendLog, projector ports.SourceProjector) *Service {
	return &Service{
		registry:      registry,
		store:         store,
		appendLog:     appendLog,
		projector:     projector,
		eventAdmitter: eventadmission.NewWasmAdmitter(),
	}
}

// WithEventAdmitter configures the isolated event admission engine.
func (s *Service) WithEventAdmitter(admitter eventadmission.Admitter) *Service {
	if s == nil {
		return nil
	}
	if admitter != nil {
		s.eventAdmitter = admitter
	}
	return s
}

// Close releases an owned event admission engine when it has process resources.
func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	closer, ok := s.eventAdmitter.(interface{ Close() error })
	if !ok {
		return nil
	}
	return closer.Close()
}

// WithConfigResolver configures runtime source config secret resolution.
func (s *Service) WithConfigResolver(resolver sourceconfig.Resolver) *Service {
	if s == nil {
		return nil
	}
	s.resolver = resolver
	return s
}

// WithConnectorDefinitionStore configures tenant-local dynamic connector source lookup.
func (s *Service) WithConnectorDefinitionStore(store ports.ConnectorDefinitionStore) *Service {
	if s == nil {
		return nil
	}
	s.definitionStore = store
	return s
}

// Put validates and stores a source runtime definition.
func (s *Service) Put(ctx context.Context, req *cerebrov1.PutSourceRuntimeRequest) (*cerebrov1.PutSourceRuntimeResponse, error) {
	if s == nil || s.store == nil {
		return nil, ErrRuntimeUnavailable
	}
	if req == nil || req.GetRuntime() == nil {
		return nil, fmt.Errorf("%w: source runtime is required", ErrInvalidRequest)
	}
	runtime, err := s.preparePutRuntime(ctx, req.GetRuntime())
	if err != nil {
		return nil, err
	}
	if err := s.store.PutSourceRuntime(ctx, runtime); err != nil {
		return nil, err
	}
	runtime, err = s.applyExplicitLifecycle(ctx, runtime)
	if err != nil {
		return nil, err
	}
	return &cerebrov1.PutSourceRuntimeResponse{Runtime: redactRuntime(runtime)}, nil
}

// PutRuntimes validates all runtimes, then stores them atomically when more than one runtime is provided.
func (s *Service) PutRuntimes(ctx context.Context, req PutRuntimesRequest) (*PutRuntimesResponse, error) {
	if s == nil || s.store == nil {
		return nil, ErrRuntimeUnavailable
	}
	if len(req.Runtimes) == 0 {
		return nil, fmt.Errorf("%w: at least one source runtime is required", ErrInvalidRequest)
	}
	seenRuntimeIDs := make(map[string]struct{}, len(req.Runtimes))
	runtimes := make([]*cerebrov1.SourceRuntime, 0, len(req.Runtimes))
	for index, runtime := range req.Runtimes {
		prepared, err := s.preparePutRuntime(ctx, runtime)
		if err != nil {
			return nil, fmt.Errorf("source runtime %d: %w", index, err)
		}
		if _, ok := seenRuntimeIDs[prepared.GetId()]; ok {
			return nil, fmt.Errorf("%w: duplicate source runtime id %q", ErrInvalidRequest, prepared.GetId())
		}
		seenRuntimeIDs[prepared.GetId()] = struct{}{}
		runtimes = append(runtimes, prepared)
	}
	if len(runtimes) == 1 {
		if err := s.store.PutSourceRuntime(ctx, runtimes[0]); err != nil {
			return nil, err
		}
	} else {
		batchStore, ok := s.store.(ports.SourceRuntimeBatchStore)
		if !ok {
			return nil, fmt.Errorf("%w: atomic source runtime batch store is unavailable", ErrRuntimeUnavailable)
		}
		if err := batchStore.PutSourceRuntimes(ctx, runtimes); err != nil {
			return nil, err
		}
	}
	for index, runtime := range runtimes {
		updated, err := s.applyExplicitLifecycle(ctx, runtime)
		if err != nil {
			return nil, fmt.Errorf("source runtime %d: %w", index, err)
		}
		runtimes[index] = updated
	}
	redacted := make([]*cerebrov1.SourceRuntime, 0, len(runtimes))
	for _, runtime := range runtimes {
		redacted = append(redacted, redactRuntime(runtime))
	}
	return &PutRuntimesResponse{Runtimes: redacted}, nil
}

func (s *Service) preparePutRuntime(ctx context.Context, input *cerebrov1.SourceRuntime) (*cerebrov1.SourceRuntime, error) {
	if input == nil {
		return nil, fmt.Errorf("%w: source runtime is required", ErrInvalidRequest)
	}
	runtime := cloneRuntime(input)
	runtime.Id = strings.TrimSpace(runtime.GetId())
	runtime.SourceId = strings.TrimSpace(runtime.GetSourceId())
	runtime.TenantId = strings.TrimSpace(runtime.GetTenantId())
	if runtime.GetId() == "" {
		return nil, fmt.Errorf("%w: source runtime id is required", ErrInvalidRequest)
	}
	if _, err := applicationWorkspaceIDForRuntime(runtime); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if _, _, err := explicitLifecycleChange(runtime.GetConfig()); err != nil {
		return nil, err
	}
	existing, err := s.lookupRuntime(ctx, runtime.GetId())
	switch {
	case err == nil:
		restoreRedactedConfig(existing, runtime)
		if runtime.GetTenantId() == "" {
			runtime.TenantId = strings.TrimSpace(existing.GetTenantId())
		}
		if err := validateRuntimeTenantUnchanged(existing, runtime); err != nil {
			return nil, err
		}
	case errors.Is(err, ports.ErrSourceRuntimeNotFound):
		existing = nil
	default:
		return nil, err
	}
	source, err := s.lookupSource(ctx, runtime.GetSourceId(), runtime.GetTenantId())
	if err != nil {
		return nil, err
	}
	resolvedConfig, err := s.resolveConfig(ctx, runtime.GetSourceId(), runtime.GetTenantId(), runtime.GetId(), runtime.GetConfig())
	if err != nil {
		return nil, err
	}
	if _, authoritative := sourceworker.RustAuthoritativeFamily(runtime.GetSourceId(), resolvedConfig["family"]); authoritative {
		if err := s.validateRustSourceRuntimePlan(ctx, runtime, resolvedConfig); err != nil {
			return nil, err
		}
	} else if err := source.Check(ctx, sourcecdk.NewConfig(resolvedConfig)); err != nil {
		if errors.Is(err, sourcecdk.ErrInvalidConfig) {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		return nil, err
	}
	runtime.Config = configWithProgressHash(runtime.GetConfig(), resolvedConfig)
	if existing != nil {
		runtime = mergeRuntime(existing, runtime)
	}
	return runtime, nil
}

// Get returns one stored source runtime definition.
func (s *Service) Get(ctx context.Context, req *cerebrov1.GetSourceRuntimeRequest) (*cerebrov1.GetSourceRuntimeResponse, error) {
	runtime, err := s.lookupRuntime(ctx, req.GetId())
	if err != nil {
		return nil, err
	}
	return &cerebrov1.GetSourceRuntimeResponse{Runtime: redactRuntime(runtime)}, nil
}

// List returns stored source runtime definitions.
func (s *Service) List(ctx context.Context, filter ports.SourceRuntimeFilter) ([]*cerebrov1.SourceRuntime, error) {
	if s == nil || s.store == nil {
		return nil, ErrRuntimeUnavailable
	}
	lister, ok := s.store.(ports.SourceRuntimeListStore)
	if !ok {
		return nil, ErrRuntimeUnavailable
	}
	normalized, err := normalizeListFilter(filter)
	if err != nil {
		return nil, err
	}
	runtimes, err := lister.ListSourceRuntimes(ctx, normalized)
	if err != nil {
		return nil, err
	}
	for i, runtime := range runtimes {
		runtimes[i] = redactRuntime(runtime)
	}
	return runtimes, nil
}

// Sync advances one stored source runtime and appends emitted events.
func (s *Service) Sync(ctx context.Context, req *cerebrov1.SyncSourceRuntimeRequest) (response *cerebrov1.SyncSourceRuntimeResponse, err error) {
	runtimeID := ""
	if req != nil {
		runtimeID = strings.TrimSpace(req.GetId())
	}
	ctx, span := telemetry.Start(ctx, "source_runtime.sync", telemetry.Attrs(
		telemetry.Field{Key: "runtime_id", Value: runtimeID},
		telemetry.Field{Key: "page_limit", Value: req.GetPageLimit()},
		telemetry.Field{Key: "event_limit", Value: req.GetEventLimit()},
		telemetry.Field{Key: "operation.type", Value: "source_runtime_sync"},
	))
	started := time.Now()
	status := "failed"
	spanAttributes := telemetry.Attrs()
	var (
		runtime                *cerebrov1.SourceRuntime
		eventContracts         []sourcecdk.EventContract
		contractConfigured     bool
		runtimeLoadedForRun    bool
		runtimeSyncCompleted   bool
		eventsAppended         uint32
		pagesRead              uint32
		recordsScanned         uint32
		recordsRejected        uint32
		entitiesProjected      uint32
		linksProjected         uint32
		projectionDeadLettered uint32
		lastQuarantineCategory string
		checkpointAdvanced     bool
		eventLimitReached      bool
		sourceExecutionFamily  bool
		shortCircuitReason     string
		reconciliationReason   string
		observedFamilies       = map[string]struct{}{}
	)
	defer func() {
		err = sourceRuntimeErrorWithCancellationCause(ctx, err)
		_, leaseAuthorityBound := sourceRuntimeLeaseFenceFromContext(ctx)
		if err != nil {
			status = sourceRuntimeTelemetryStatus(err)
			spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "error_kind", Value: sourceRuntimeTelemetryErrorKind(err)})
			telemetry.IncrementMain(ctx, "source_runtime.sync.error.count", 1)
			// A lease-wrapped caller cannot safely persist failure health here: renewal
			// may be failing concurrently, after this defer samples its context. Keep
			// the failure in telemetry and let the outer lease boundary report it
			// after joining renewal instead of risking an unfenced stale status write.
			if runtimeLoadedForRun && !runtimeSyncCompleted && !sourceExecutionFamily && !leaseAuthorityBound && !errors.Is(err, ports.ErrSourceRuntimeLeaseLost) {
				_ = s.recordRuntimeSyncFailure(context.WithoutCancel(ctx), runtime, err, contractConfigured)
			}
		}
		telemetry.IncrementMain(ctx, "source_runtime.sync.count", 1)
		spanAttributes = spanAttributes.With(sourceRuntimeSyncRollupAttributes(recordsScanned, eventsAppended, recordsRejected, lastQuarantineCategory, checkpointAdvanced))
		spanAttributes = spanAttributes.
			WithField(telemetry.Field{Key: "source_runtime.sync.contract_configured", Value: contractConfigured}).
			WithField(telemetry.Field{Key: "source_runtime.sync.runtime_loaded", Value: runtimeLoadedForRun})
		if runtime != nil {
			spanAttributes = spanAttributes.With(observability.SourceRuntimeDiagnosticAttributes(observability.SourceRuntimeDiagnosticContext{
				RuntimeID: runtime.GetId(),
				SourceID:  runtime.GetSourceId(),
				TenantID:  runtime.GetTenantId(),
			}))
		} else if runtimeID != "" {
			spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "runtime_id", Value: runtimeID}).
				WithField(telemetry.Field{Key: "source_runtime.id", Value: runtimeID})
		}
		telemetry.AnnotateMain(ctx, spanAttributes.With(telemetry.Attrs(
			telemetry.Field{Key: "source_runtime.sync.status", Value: status},
		)))
		telemetry.AnnotateMainPhase(ctx, "source_runtime.sync", status, spanAttributes)
		sourceID := ""
		watermarkLagSeconds := int64(0)
		hasWatermarkLag := false
		if runtime != nil {
			sourceID = runtime.GetSourceId()
			_, watermarkLagSeconds, hasWatermarkLag = runtimeWatermarkLag(runtime, time.Now().UTC())
		}
		observability.RecordSourceRuntimeSync(ctx, observability.SourceRuntimeSyncMetrics{
			SourceID:             sourceID,
			Status:               status,
			ErrorKind:            sourceRuntimeTelemetryErrorKind(err),
			ContractConfigured:   contractConfigured,
			Duration:             time.Since(started),
			PagesRead:            pagesRead,
			RecordsScanned:       recordsScanned,
			RecordsAccepted:      eventsAppended,
			RecordsRejected:      recordsRejected,
			RecordsDeadLettered:  projectionDeadLettered,
			EventsAppended:       eventsAppended,
			EntitiesProjected:    entitiesProjected,
			LinksProjected:       linksProjected,
			WatermarkLagSeconds:  watermarkLagSeconds,
			HasWatermarkLag:      hasWatermarkLag,
			ShortCircuitReason:   shortCircuitReason,
			ReconciliationReason: reconciliationReason,
		})
		telemetry.End(span, status, spanAttributes)
	}()
	if s == nil || s.store == nil || s.appendLog == nil {
		return nil, ErrRuntimeUnavailable
	}
	runtime, err = s.lookupRuntime(ctx, req.GetId())
	if err != nil {
		return nil, err
	}
	runtimeLoadedForRun = true
	runtimeContext := observability.SourceRuntimeDiagnosticContext{
		RuntimeID: runtime.GetId(),
		SourceID:  runtime.GetSourceId(),
		TenantID:  runtime.GetTenantId(),
	}
	spanAttributes = spanAttributes.With(observability.SourceRuntimeDiagnosticAttributes(runtimeContext))
	telemetry.AnnotateMain(ctx, observability.SourceRuntimeDiagnosticAttributes(runtimeContext))
	if sourcehealth.RuntimeEnabledState(runtime) == "disabled" {
		status = "skipped"
		spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "source_runtime.sync.skip_reason", Value: "disabled"})
		return &cerebrov1.SyncSourceRuntimeResponse{Runtime: redactRuntime(runtime)}, nil
	}
	source, err := s.lookupSource(ctx, runtime.GetSourceId(), runtime.GetTenantId())
	if err != nil {
		return nil, err
	}
	runtimeConfig, err := s.resolveConfig(ctx, runtime.GetSourceId(), runtime.GetTenantId(), runtime.GetId(), runtime.GetConfig())
	if err != nil {
		return nil, err
	}
	refreshRuntimeProgressConfig(runtime, runtimeConfig)
	pageLimit, err := normalizePageLimit(req.GetPageLimit())
	if err != nil {
		return nil, err
	}
	cursor := runtimeStartCursor(runtime)
	if provider, ok := source.(sourcecdk.EventContractProvider); ok {
		eventContracts = provider.EventContracts()
	}
	contractConfigured = len(eventContracts) > 0
	sourceConfig := sourcecdk.NewConfig(runtimeConfig)
	originalCheckpoint := cloneCheckpoint(runtime.GetCheckpoint())
	collectionID := sourceRuntimeCollectionID(runtime.GetId(), started)
	for i := uint32(0); i < pageLimit; i++ {
		pageStarted := time.Now()
		phaseStarted := pageStarted
		pull, rustPage, err := s.readSourcePull(ctx, runtime, source, sourceConfig, cursor, originalCheckpoint, i+1)
		if err != nil {
			return nil, err
		}
		sourceExecutionFamily = rustPage
		pullDuration := time.Since(phaseStarted)
		pageNumber := i + 1
		pageShortCircuitReason := string(pullShortCircuitReason(pull))
		if pageShortCircuitReason != "" {
			shortCircuitReason = pageShortCircuitReason
		}
		pageReconciliationReason := strings.TrimSpace(string(pull.ReconciliationReason))
		if pageReconciliationReason != "" {
			reconciliationReason = pageReconciliationReason
		}
		eventsRead := boundedUint32(len(pull.Events))
		phaseStarted = time.Now()
		materializedEvents := make([]*cerebrov1.EventEnvelope, 0, len(pull.Events))
		for _, event := range pull.Events {
			syncedEvent, err := materializeEvent(runtime, collectionID, event)
			if err != nil {
				return nil, err
			}
			if syncedEvent == nil {
				continue
			}
			materializedEvents = append(materializedEvents, syncedEvent)
		}
		materializeDuration := time.Since(phaseStarted)
		phaseStarted = time.Now()
		admission, admissionErr := s.eventAdmitter.Admit(ctx, materializedEvents, eventContracts)
		if admissionErr != nil {
			if errors.Is(admissionErr, eventadmission.ErrBatchRejected) {
				return nil, fmt.Errorf("validate source event batch: %w: %w", sourcecdk.ErrInvalidEventEnvelope, admissionErr)
			}
			return nil, fmt.Errorf("admit source event batch: %w", admissionErr)
		}
		admissionDuration := time.Since(phaseStarted)
		acceptedEvents := admission.Events
		eventLimit := req.GetEventLimit()
		if eventLimit > 0 && uint64(eventsAppended)+uint64(len(acceptedEvents)) > uint64(eventLimit) {
			eventLimitReached = true
			shortCircuitReason = syncEventLimitReachedReason
			deferredAttrs := telemetry.Attrs(
				telemetry.Field{Key: "runtime_id", Value: runtime.GetId()},
				telemetry.Field{Key: "source_id", Value: runtime.GetSourceId()},
				telemetry.Field{Key: "tenant_id", Value: runtime.GetTenantId()},
				telemetry.Field{Key: "page", Value: pageNumber},
				telemetry.Field{Key: "events_read", Value: eventsRead},
				telemetry.Field{Key: "events_appended", Value: eventsAppended},
				telemetry.Field{Key: "event_limit", Value: eventLimit},
				telemetry.Field{Key: "reason", Value: syncEventLimitReachedReason},
			)
			telemetry.Event(ctx, "source_runtime.page_deferred", deferredAttrs)
			telemetry.IncrementMain(ctx, "source_runtime.page.deferred.count", 1)
			telemetry.AnnotateMain(ctx, deferredAttrs.With(telemetry.Attrs(
				telemetry.Field{Key: "source_runtime.sync.event_limit_reached", Value: true},
			)))
			break
		}
		if eventLimit > 0 && uint64(eventsAppended)+uint64(len(acceptedEvents)) == uint64(eventLimit) && pull.NextCursor != nil {
			eventLimitReached = true
			shortCircuitReason = syncEventLimitReachedReason
		}
		candidateRuntime := cloneRuntime(runtime)
		recordsScanned += eventsRead
		pageReadAttrs := withFamilyFreshnessTelemetry(telemetry.Attrs(
			telemetry.Field{Key: "runtime_id", Value: runtime.GetId()},
			telemetry.Field{Key: "source_id", Value: runtime.GetSourceId()},
			telemetry.Field{Key: "tenant_id", Value: runtime.GetTenantId()},
			telemetry.Field{Key: "page", Value: pageNumber},
			telemetry.Field{Key: "events_read", Value: eventsRead},
			telemetry.Field{Key: "has_next_cursor", Value: pull.NextCursor != nil},
			telemetry.Field{Key: "short_circuit_reason", Value: pageShortCircuitReason},
			telemetry.Field{Key: "reconciliation_reason", Value: pageReconciliationReason},
		), pull.Checkpoint)
		telemetry.Event(ctx, "source_runtime.page_read", pageReadAttrs)
		telemetry.IncrementMain(ctx, "source_runtime.page.read.count", 1)
		telemetry.AnnotateMain(ctx, pageReadAttrs.With(telemetry.Attrs(
			telemetry.Field{Key: "source_runtime.page.last_number", Value: pageNumber},
			telemetry.Field{Key: "source_runtime.page.last_events_read", Value: eventsRead},
			telemetry.Field{Key: "source_runtime.page.last_has_next_cursor", Value: pull.NextCursor != nil},
		)))
		for _, rejection := range admission.Quarantined {
			if rejection.InputIndex == nil {
				return nil, fmt.Errorf("validate source event batch: %w: quarantine is missing its input index", sourcecdk.ErrInvalidEventEnvelope)
			}
			recordsRejected++
			category := rejection.Code
			lastQuarantineCategory = category
			syncedEvent := materializedEvents[*rejection.InputIndex]
			recordRuntimeInvalidEventField(candidateRuntime, syncedEvent, category, rejection.Field, time.Now().UTC(), len(eventContracts) > 0)
			telemetry.Event(ctx, "source_runtime.invalid_event", telemetry.Attrs(
				telemetry.Field{Key: "runtime_id", Value: runtime.GetId()},
				telemetry.Field{Key: "source_id", Value: runtime.GetSourceId()},
				telemetry.Field{Key: "tenant_id", Value: runtime.GetTenantId()},
				telemetry.Field{Key: "failure_category", Value: category},
				telemetry.Field{Key: "retryable", Value: false},
			))
			telemetry.IncrementMain(ctx, "source_runtime.invalid_event.count", 1)
			telemetry.AnnotateMain(ctx, telemetry.Attrs(
				telemetry.Field{Key: "source_runtime.invalid_event.last_failure_category", Value: category},
				telemetry.Field{Key: "source_runtime.invalid_event.last_retryable", Value: false},
			))
			emitSourceRuntimeValidation(ctx, candidateRuntime, category)
		}
		admissionAttrs := telemetry.Attrs(
			telemetry.Field{Key: "runtime_id", Value: runtime.GetId()},
			telemetry.Field{Key: "source_id", Value: runtime.GetSourceId()},
			telemetry.Field{Key: "tenant_id", Value: runtime.GetTenantId()},
			telemetry.Field{Key: "page", Value: pageNumber},
			telemetry.Field{Key: "scanned", Value: admission.Receipt.Scanned},
			telemetry.Field{Key: "accepted", Value: admission.Receipt.Accepted},
			telemetry.Field{Key: "quarantined", Value: admission.Receipt.Quarantined},
			telemetry.Field{Key: "duplicates", Value: admission.Receipt.Duplicates},
			telemetry.Field{Key: "scanned_sha256", Value: admission.Receipt.ScannedSHA256},
			telemetry.Field{Key: "accepted_sha256", Value: admission.Receipt.AcceptedSHA256},
			telemetry.Field{Key: "result_sha256", Value: admission.Receipt.ResultSHA256},
		)
		telemetry.Event(ctx, "source_runtime.event_admission", admissionAttrs)
		telemetry.IncrementMain(ctx, "source_runtime.event_admission.count", 1)
		telemetry.AnnotateMain(ctx, admissionAttrs)
		if pull.Checkpoint != nil {
			advanceRuntimeCheckpoint(candidateRuntime, pull.Checkpoint)
		}
		candidateRuntime.NextCursor = cloneCursor(pull.NextCursor)
		pagesRead++
		ledger, ledgerEnabled := s.store.(ports.SourceRuntimePageLedgerStore)
		attemptID := sourceRuntimePageAttemptID(runtime.GetId(), pageNumber, started)
		ledgerDuration := time.Duration(0)
		phaseStarted = time.Now()
		if ledgerEnabled {
			if err := ledger.BeginSourceRuntimePage(ctx, ports.SourceRuntimePageAttempt{
				AttemptID:      attemptID,
				RuntimeID:      candidateRuntime.GetId(),
				SourceID:       candidateRuntime.GetSourceId(),
				TenantID:       candidateRuntime.GetTenantId(),
				PageNumber:     pageNumber,
				RecordsScanned: boundedUint32(admission.Receipt.Scanned),
				Events:         acceptedEvents,
				Admission: ports.SourceRuntimePageAdmission{
					Kernel:          "sourceruntime-event-admission",
					ABIVersion:      eventadmission.ABIVersion,
					Scanned:         boundedUint32(admission.Receipt.Scanned),
					Accepted:        boundedUint32(admission.Receipt.Accepted),
					Quarantined:     boundedUint32(admission.Receipt.Quarantined),
					Duplicates:      boundedUint32(admission.Receipt.Duplicates),
					ContractsSHA256: admission.Receipt.ContractsSHA256,
					ScannedSHA256:   admission.Receipt.ScannedSHA256,
					AcceptedSHA256:  admission.Receipt.AcceptedSHA256,
					ResultSHA256:    admission.Receipt.ResultSHA256,
				},
			}); err != nil {
				return nil, err
			}
		}
		ledgerDuration += time.Since(phaseStarted)
		pageEntitiesProjected := uint32(0)
		pageLinksProjected := uint32(0)
		phaseStarted = time.Now()
		if batcher, ok := s.appendLog.(ports.AppendLogBatcher); ok {
			if err := batcher.AppendBatch(ctx, acceptedEvents); err != nil {
				return nil, fmt.Errorf("append source event batch: %w", err)
			}
			eventsAppended += boundedUint32(len(acceptedEvents))
		} else {
			for _, syncedEvent := range acceptedEvents {
				if err := s.appendLog.Append(ctx, syncedEvent); err != nil {
					return nil, fmt.Errorf("append source event %q: %w", syncedEvent.GetId(), err)
				}
				eventsAppended++
			}
		}
		appendDuration := time.Since(phaseStarted)
		for _, syncedEvent := range acceptedEvents {
			if familyID := sourceEventFamilyID(syncedEvent); familyID != "" {
				observedFamilies[familyID] = struct{}{}
			}
		}
		phaseStarted = time.Now()
		if ledgerEnabled {
			if err := ledger.MarkSourceRuntimePageAppended(ctx, attemptID); err != nil {
				return nil, err
			}
		}
		ledgerDuration += time.Since(phaseStarted)
		phaseStarted = time.Now()
		pageProjectionDeadLettered := 0
		if s.projector != nil {
			for _, syncedEvent := range acceptedEvents {
				result, err := s.projector.Project(ctx, syncedEvent)
				if err != nil {
					if !errors.Is(err, ports.ErrSourceProjectionRecordRejected) || s.deadLetters == nil {
						return nil, fmt.Errorf("project source event %q: %w", syncedEvent.GetId(), err)
					}
					if projectionDeadLettersExceedPageBound(pageProjectionDeadLettered+1, len(acceptedEvents)) {
						return nil, fmt.Errorf("%w: page %d had %d dead-lettered of %d accepted records before another rejection: project source event %q: %w",
							ErrProjectionRejectionRateExceeded, pageNumber, pageProjectionDeadLettered, len(acceptedEvents), syncedEvent.GetId(), err)
					}
					if deadLetterErr := s.recordProjectionDeadLetter(ctx, runtime, syncedEvent, err); deadLetterErr != nil {
						return nil, fmt.Errorf("project source event %q: %w", syncedEvent.GetId(), errors.Join(err, deadLetterErr))
					}
					pageProjectionDeadLettered++
					projectionDeadLettered++
					continue
				}
				entitiesProjected += result.EntitiesProjected
				linksProjected += result.LinksProjected
				pageEntitiesProjected += result.EntitiesProjected
				pageLinksProjected += result.LinksProjected
			}
		}
		projectionDuration := time.Since(phaseStarted)
		phaseStarted = time.Now()
		if ledgerEnabled {
			if err := ledger.MarkSourceRuntimePageProjected(ctx, attemptID, ports.SourceRuntimePageProjection{
				EntitiesProjected: pageEntitiesProjected,
				LinksProjected:    pageLinksProjected,
			}); err != nil {
				return nil, err
			}
		}
		ledgerDuration += time.Since(phaseStarted)
		candidateRuntime.LastSyncedAt = timestamppb.Now()
		updateRuntimeSyncStatus(candidateRuntime, runtimeSyncStatus{
			Status:                        "completed",
			RecordsScanned:                recordsScanned,
			RecordsAccepted:               eventsAppended,
			RecordsRejected:               recordsRejected,
			RecordsProjectionDeadLettered: projectionDeadLettered,
			EntitiesProjected:             entitiesProjected,
			LinksProjected:                linksProjected,
			CompletedAt:                   candidateRuntime.GetLastSyncedAt().AsTime().UTC(),
			ContractConfigured:            len(eventContracts) > 0,
			ShortCircuitReason:            shortCircuitReason,
			ReconciliationReason:          reconciliationReason,
		})
		phaseStarted = time.Now()
		if ledgerEnabled {
			if sourceExecutionFamily {
				fence, ok := sourceRuntimeLeaseFenceFromContext(ctx)
				committer, fenced := s.store.(ports.SourceRuntimeFencedPageCommitter)
				if !ok || !fenced {
					return nil, fmt.Errorf("%w: fenced source-runtime page committer is unavailable", ErrRuntimeUnavailable)
				}
				if err := committer.CommitSourceRuntimePageFenced(ctx, attemptID, candidateRuntime, fence); err != nil {
					return nil, err
				}
			} else if err := ledger.CommitSourceRuntimePage(ctx, attemptID, candidateRuntime); err != nil {
				return nil, err
			}
		} else {
			if sourceExecutionFamily {
				return nil, fmt.Errorf("%w: durable page ledger is unavailable", ErrRuntimeUnavailable)
			}
			if err := s.store.PutSourceRuntime(ctx, candidateRuntime); err != nil {
				return nil, err
			}
		}
		commitDuration := time.Since(phaseStarted)
		runtime = candidateRuntime
		checkpointAdvanced = runtimeCheckpointAdvanced(originalCheckpoint, runtime.GetCheckpoint())
		pageCommittedAttrs := withFamilyFreshnessTelemetry(telemetry.Attrs(
			telemetry.Field{Key: "runtime_id", Value: runtime.GetId()},
			telemetry.Field{Key: "source_id", Value: runtime.GetSourceId()},
			telemetry.Field{Key: "tenant_id", Value: runtime.GetTenantId()},
			telemetry.Field{Key: "page", Value: pageNumber},
			telemetry.Field{Key: "records_scanned", Value: recordsScanned},
			telemetry.Field{Key: "records_accepted", Value: eventsAppended},
			telemetry.Field{Key: "records_rejected", Value: recordsRejected},
			telemetry.Field{Key: "records_quarantined", Value: recordsRejected},
			telemetry.Field{Key: "records_projection_dead_lettered", Value: projectionDeadLettered},
			telemetry.Field{Key: "events_appended", Value: eventsAppended},
			telemetry.Field{Key: "entities_projected", Value: entitiesProjected},
			telemetry.Field{Key: "links_projected", Value: linksProjected},
			telemetry.Field{Key: "has_next_cursor", Value: pull.NextCursor != nil},
			telemetry.Field{Key: "checkpoint_advanced", Value: checkpointAdvanced},
			telemetry.Field{Key: "short_circuit_reason", Value: pageShortCircuitReason},
			telemetry.Field{Key: "reconciliation_reason", Value: pageReconciliationReason},
		), runtime.GetCheckpoint())
		telemetry.Event(ctx, "source_runtime.page_committed", pageCommittedAttrs)
		telemetry.Event(ctx, "source_runtime.page_processing", telemetry.Attrs(
			telemetry.Field{Key: "runtime_id", Value: runtime.GetId()},
			telemetry.Field{Key: "source_id", Value: runtime.GetSourceId()},
			telemetry.Field{Key: "tenant_id", Value: runtime.GetTenantId()},
			telemetry.Field{Key: "page", Value: pageNumber},
			telemetry.Field{Key: "events_read", Value: eventsRead},
			telemetry.Field{Key: "events_accepted", Value: boundedUint32(len(acceptedEvents))},
			telemetry.Field{Key: "pull_duration_ms", Value: durationMilliseconds(pullDuration)},
			telemetry.Field{Key: "materialize_duration_ms", Value: durationMilliseconds(materializeDuration)},
			telemetry.Field{Key: "admission_duration_ms", Value: durationMilliseconds(admissionDuration)},
			telemetry.Field{Key: "ledger_duration_ms", Value: durationMilliseconds(ledgerDuration)},
			telemetry.Field{Key: "append_duration_ms", Value: durationMilliseconds(appendDuration)},
			telemetry.Field{Key: "projection_duration_ms", Value: durationMilliseconds(projectionDuration)},
			telemetry.Field{Key: "commit_duration_ms", Value: durationMilliseconds(commitDuration)},
			telemetry.Field{Key: "total_duration_ms", Value: durationMilliseconds(time.Since(pageStarted))},
		))
		telemetry.IncrementMain(ctx, "source_runtime.page.committed.count", 1)
		telemetry.AnnotateMain(ctx, pageCommittedAttrs.With(telemetry.Attrs(
			telemetry.Field{Key: "source_runtime.page.last_committed_number", Value: pageNumber},
			telemetry.Field{Key: "source_runtime.page.last_records_scanned", Value: recordsScanned},
			telemetry.Field{Key: "source_runtime.page.last_records_accepted", Value: eventsAppended},
			telemetry.Field{Key: "source_runtime.page.last_records_rejected", Value: recordsRejected},
		)))
		if pull.NextCursor == nil {
			break
		}
		if eventLimitReached {
			break
		}
		cursor = cloneCursor(pull.NextCursor)
	}
	runtimeSyncCompleted = true
	status = "completed"
	spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "pages_read", Value: pagesRead})
	spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "records_scanned", Value: recordsScanned})
	spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "records_accepted", Value: eventsAppended})
	spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "records_rejected", Value: recordsRejected})
	spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "records_quarantined", Value: recordsRejected})
	spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "records_projection_dead_lettered", Value: projectionDeadLettered})
	spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "events_appended", Value: eventsAppended})
	spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "event_limit", Value: req.GetEventLimit()})
	spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "event_limit_reached", Value: eventLimitReached})
	spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "entities_projected", Value: entitiesProjected})
	spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "links_projected", Value: linksProjected})
	spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "has_next_cursor", Value: runtime.GetNextCursor() != nil})
	spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "short_circuit_reason", Value: shortCircuitReason})
	spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "reconciliation_reason", Value: reconciliationReason})
	spanAttributes = withFamilyFreshnessTelemetry(spanAttributes, runtime.GetCheckpoint())
	if watermark, lagSeconds, ok := runtimeWatermarkLag(runtime, time.Now().UTC()); ok {
		spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "checkpoint_watermark", Value: watermark.Format(time.RFC3339Nano)})
		spanAttributes = spanAttributes.WithField(telemetry.Field{Key: "source_runtime_watermark_lag_seconds", Value: lagSeconds})
	}
	emitSourceRuntimeContractProbe(ctx, runtime)
	if recorder, ok := s.projector.(ports.SourceCollectionRecorder); ok {
		reasons := CollectionIncompletenessReasons(runtime)
		if eventLimitReached {
			reasons = append(reasons, CollectionIncompleteEventLimitReached)
		}
		sort.Strings(reasons)
		collectionStatus := "complete"
		if len(reasons) != 0 {
			collectionStatus = "incomplete"
		}
		if err := recorder.RecordSourceCollection(ctx, ports.SourceCollectionManifest{
			CollectionID:          collectionID,
			TenantID:              strings.TrimSpace(runtime.GetTenantId()),
			SourceID:              strings.TrimSpace(runtime.GetSourceId()),
			RuntimeID:             strings.TrimSpace(runtime.GetId()),
			StartedAtUnixMS:       started.UTC().UnixMilli(),
			CompletedAtUnixMS:     time.Now().UTC().UnixMilli(),
			Status:                collectionStatus,
			IncompletenessReasons: reasons,
			ExpectedFamilyIDs:     expectedSourceFamilyIDs(runtime.GetSourceId(), eventContracts),
			ObservedFamilyIDs:     sortedStringSet(observedFamilies),
			PagesRead:             pagesRead,
			RecordsScanned:        recordsScanned,
			RecordsAccepted:       eventsAppended,
			RecordsRejected:       recordsRejected,
			EntitiesProjected:     entitiesProjected,
			LinksProjected:        linksProjected,
		}); err != nil {
			return nil, fmt.Errorf("record source collection: %w", err)
		}
	}
	return &cerebrov1.SyncSourceRuntimeResponse{
		Runtime:              redactRuntime(runtime),
		Source:               source.Spec(),
		PagesRead:            pagesRead,
		EventsAppended:       eventsAppended,
		EntitiesProjected:    entitiesProjected,
		LinksProjected:       linksProjected,
		ShortCircuitReason:   shortCircuitReason,
		ReconciliationReason: reconciliationReason,
		EventLimitReached:    eventLimitReached,
	}, nil
}

func durationMilliseconds(duration time.Duration) float64 {
	return float64(duration) / float64(time.Millisecond)
}

func sourceRuntimeErrorWithCancellationCause(ctx context.Context, err error) error {
	cause := context.Cause(ctx)
	if !errors.Is(cause, ports.ErrSourceRuntimeLeaseLost) || errors.Is(err, ports.ErrSourceRuntimeLeaseLost) {
		return err
	}
	if err == nil {
		return cause
	}
	return errors.Join(cause, err)
}

func projectionDeadLettersExceedPageBound(deadLettered int, accepted int) bool {
	return deadLettered > maxProjectionDeadLettersPerPage &&
		deadLettered*100 > accepted*maxProjectionDeadLetterPagePercentage
}

func (s *Service) recordProjectionDeadLetter(ctx context.Context, runtime *cerebrov1.SourceRuntime, event *cerebrov1.EventEnvelope, projectionErr error) error {
	record, err := appendlogrecovery.SourceProjectionDeadLetter(event, projectionErr)
	if err != nil {
		return fmt.Errorf("build source projection dead letter: %w", err)
	}
	if err := s.deadLetters.RecordAppendLogDeadLetter(ctx, record); err != nil {
		return fmt.Errorf("record source projection dead letter %q: %w", record.ID, err)
	}
	telemetry.Event(ctx, "source_runtime.projection_dead_lettered", telemetry.Attrs(
		telemetry.Field{Key: "runtime_id", Value: runtime.GetId()},
		telemetry.Field{Key: "source_id", Value: runtime.GetSourceId()},
		telemetry.Field{Key: "tenant_id", Value: runtime.GetTenantId()},
		telemetry.Field{Key: "event.kind", Value: record.EventKind},
		telemetry.Field{Key: "append_log.dead_letter.id", Value: record.ID},
		telemetry.Field{Key: "error_category", Value: record.ErrorCategory},
	))
	telemetry.IncrementMain(ctx, "source_runtime.projection_dead_letter.count", 1)
	return nil
}

func sourceRuntimeTelemetryStatus(err error) string {
	if errors.Is(err, ports.ErrSourceRuntimeLeaseLost) {
		return "lease_lost"
	}
	return "failed"
}

func sourceRuntimeTelemetryErrorKind(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, ErrInvalidRequest):
		return "invalid_request"
	case errors.Is(err, ports.ErrSourceRuntimeLeaseLost):
		return "lease_lost"
	case errors.Is(err, ErrRuntimeUnavailable):
		return "runtime_unavailable"
	case errors.Is(err, eventadmission.ErrKernelUnavailable):
		return "runtime_unavailable"
	case errors.Is(err, ports.ErrSourceRuntimeNotFound):
		return "runtime_not_found"
	case errors.Is(err, sourcecdk.ErrInvalidEventEnvelope):
		return "invalid_event"
	case errors.Is(err, sourcecdk.ErrInvalidConfig):
		return "invalid_source_config"
	default:
		return "sync_failed"
	}
}

func (s *Service) recordRuntimeSyncFailure(ctx context.Context, runtime *cerebrov1.SourceRuntime, cause error, contractConfigured bool) error {
	if s == nil || s.store == nil || runtime == nil || cause == nil {
		return nil
	}
	if runtime.Config == nil {
		runtime.Config = map[string]string{}
	}
	setRuntimeConfig(runtime.Config, runtimeStatusConfigKey, "failed")
	setRuntimeConfig(runtime.Config, runtimeLastFailureCategoryConfigKey, sourceRuntimeFailureCategory(cause))
	setRuntimeConfig(runtime.Config, runtimeContractProbeStateConfigKey, contractProbeStateForRuntime(runtime, runtime.Config[runtimeLastFailureCategoryConfigKey], contractConfigured))
	return s.store.PutSourceRuntime(ctx, runtime)
}

func sourceRuntimeFailureCategory(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, sourcecdk.ErrInvalidConfig):
		return "invalid_source_config"
	case errors.Is(err, sourcecdk.ErrInvalidEventEnvelope):
		return "invalid_event"
	case errors.Is(err, ErrRuntimeUnavailable):
		return "dependency_error"
	case errors.Is(err, eventadmission.ErrKernelUnavailable):
		return "dependency_error"
	}
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "unauthorized"),
		strings.Contains(message, "forbidden"),
		strings.Contains(message, "authentication"),
		strings.Contains(message, "invalid credential"),
		strings.Contains(message, "invalid token"),
		strings.Contains(message, "401"),
		strings.Contains(message, "403"):
		return "auth_error"
	case strings.Contains(message, "rate limit"),
		strings.Contains(message, "too many requests"),
		strings.Contains(message, "429"):
		return "rate_limited"
	case strings.Contains(message, "timeout"),
		strings.Contains(message, "deadline exceeded"),
		strings.Contains(message, "connection refused"),
		strings.Contains(message, "connection reset"),
		strings.Contains(message, "503"),
		strings.Contains(message, "502"),
		strings.Contains(message, "500"):
		return "provider_unavailable"
	default:
		return "sync_failed"
	}
}

type runtimeSyncStatus struct {
	Status                        string
	RecordsScanned                uint32
	RecordsAccepted               uint32
	RecordsRejected               uint32
	RecordsProjectionDeadLettered uint32
	EntitiesProjected             uint32
	LinksProjected                uint32
	CompletedAt                   time.Time
	ContractConfigured            bool
	ShortCircuitReason            string
	ReconciliationReason          string
}

func updateRuntimeSyncStatus(runtime *cerebrov1.SourceRuntime, status runtimeSyncStatus) {
	if runtime == nil {
		return
	}
	if runtime.Config == nil {
		runtime.Config = map[string]string{}
	}
	setRuntimeConfig(runtime.Config, runtimeStatusConfigKey, status.Status)
	setRuntimeConfig(runtime.Config, runtimeRecordsScannedConfigKey, fmt.Sprint(status.RecordsScanned))
	setRuntimeConfig(runtime.Config, runtimeRecordsAcceptedConfigKey, fmt.Sprint(status.RecordsAccepted))
	setRuntimeConfig(runtime.Config, runtimeRecordsRejectedConfigKey, fmt.Sprint(status.RecordsRejected))
	setRuntimeConfig(runtime.Config, runtimeEntitiesProjectedConfigKey, fmt.Sprint(status.EntitiesProjected))
	setRuntimeConfig(runtime.Config, runtimeLinksProjectedConfigKey, fmt.Sprint(status.LinksProjected))
	// Written only when nonzero so runtime status maps keep their existing shape
	// for syncs without dead letters.
	if status.RecordsProjectionDeadLettered > 0 {
		setRuntimeConfig(runtime.Config, runtimeRecordsProjectionDeadLetteredConfigKey, fmt.Sprint(status.RecordsProjectionDeadLettered))
	} else {
		delete(runtime.Config, runtimeRecordsProjectionDeadLetteredConfigKey)
	}
	if !status.CompletedAt.IsZero() {
		setRuntimeConfig(runtime.Config, runtimeLastSyncCompletedAtConfigKey, status.CompletedAt.UTC().Format(time.RFC3339Nano))
	}
	if strings.TrimSpace(status.ShortCircuitReason) != "" {
		setRuntimeConfig(runtime.Config, runtimeShortCircuitReasonConfigKey, status.ShortCircuitReason)
	} else {
		delete(runtime.Config, runtimeShortCircuitReasonConfigKey)
	}
	if strings.TrimSpace(status.ReconciliationReason) != "" {
		setRuntimeConfig(runtime.Config, runtimeReconciliationReasonConfigKey, status.ReconciliationReason)
	} else {
		delete(runtime.Config, runtimeReconciliationReasonConfigKey)
	}
	if watermark := timestampValue(runtime.GetCheckpoint().GetWatermark()); !watermark.IsZero() {
		setRuntimeConfig(runtime.Config, runtimeLastSyncWatermarkConfigKey, watermark.UTC().Format(time.RFC3339Nano))
	}
	if status.RecordsRejected == 0 {
		clearRuntimeInvalidEvent(runtime.Config)
	}
	if strings.TrimSpace(runtime.Config[runtimeLastFailureCategoryConfigKey]) == "" {
		setRuntimeConfig(runtime.Config, runtimeContractProbeStateConfigKey, contractProbeStateForRuntime(runtime, "", status.ContractConfigured))
		return
	}
	setRuntimeConfig(runtime.Config, runtimeContractProbeStateConfigKey, contractProbeStateForRuntime(runtime, runtime.Config[runtimeLastFailureCategoryConfigKey], status.ContractConfigured))
}

func sourceRuntimeSyncRollupAttributes(recordsScanned uint32, recordsAccepted uint32, recordsQuarantined uint32, lastQuarantineCategory string, checkpointAdvanced bool) telemetry.Attributes {
	lastQuarantineCategory = strings.TrimSpace(lastQuarantineCategory)
	if lastQuarantineCategory == "" {
		lastQuarantineCategory = "none"
	}
	return telemetry.Attrs(
		telemetry.Field{Key: "source_runtime.sync.records_scanned", Value: recordsScanned},
		telemetry.Field{Key: "source_runtime.sync.records_accepted", Value: recordsAccepted},
		telemetry.Field{Key: "source_runtime.sync.records_quarantined", Value: recordsQuarantined},
		telemetry.Field{Key: "source_runtime.sync.quarantine_present", Value: recordsQuarantined > 0},
		telemetry.Field{Key: "source_runtime.sync.acceptance_bucket", Value: sourceRuntimeSyncAcceptanceBucket(recordsScanned, recordsAccepted, recordsQuarantined)},
		telemetry.Field{Key: "source_runtime.sync.last_quarantine_category", Value: lastQuarantineCategory},
		telemetry.Field{Key: "source_runtime.sync.checkpoint_advanced", Value: checkpointAdvanced},
	)
}

func sourceRuntimeSyncAcceptanceBucket(recordsScanned uint32, recordsAccepted uint32, recordsQuarantined uint32) string {
	switch {
	case recordsScanned == 0:
		return "none"
	case recordsQuarantined == 0 && recordsAccepted == recordsScanned:
		return "all"
	case recordsAccepted == 0:
		return "none"
	default:
		return "partial"
	}
}

func runtimeCheckpointAdvanced(before *cerebrov1.SourceCheckpoint, after *cerebrov1.SourceCheckpoint) bool {
	if sourceCheckpointEmpty(after) {
		return false
	}
	if sourceCheckpointEmpty(before) {
		return true
	}
	return !proto.Equal(before, after)
}

func sourceCheckpointEmpty(checkpoint *cerebrov1.SourceCheckpoint) bool {
	if checkpoint == nil {
		return true
	}
	return strings.TrimSpace(checkpoint.GetCursorOpaque()) == "" && timestampValue(checkpoint.GetWatermark()).IsZero()
}

func clearRuntimeInvalidEvent(config map[string]string) {
	for _, key := range []string{
		runtimeLastFailureCategoryConfigKey,
		runtimeLastInvalidEventIDConfigKey,
		runtimeLastInvalidFieldConfigKey,
		runtimeLastInvalidStatusConfigKey,
		runtimeLastInvalidObservedAtConfigKey,
		runtimeLastInvalidOccurredAtConfigKey,
		runtimeLastInvalidDiagnosticConfigKey,
		runtimeLastInvalidRetryableConfigKey,
	} {
		delete(config, key)
	}
}

func emitSourceRuntimeValidation(ctx context.Context, runtime *cerebrov1.SourceRuntime, category string) {
	if runtime == nil {
		return
	}
	missingClass := sourcehealth.ValidationFieldClass(category)
	attrs := telemetry.Attrs(
		telemetry.Field{Key: "runtime_id", Value: runtime.GetId()},
		telemetry.Field{Key: "source_id", Value: runtime.GetSourceId()},
		telemetry.Field{Key: "tenant_id", Value: runtime.GetTenantId()},
		telemetry.Field{Key: "failure_category", Value: category},
		telemetry.Field{Key: "missing_canonical_field_class", Value: missingClass},
	)
	telemetry.Event(ctx, "source_runtime.validation", attrs)
	telemetry.IncrementMain(ctx, "source_runtime.validation.count", 1)
	telemetry.AnnotateMain(ctx, attrs.With(telemetry.Attrs(
		telemetry.Field{Key: "source_runtime.validation.last_missing_canonical_field_class", Value: missingClass},
	)))
}

func emitSourceRuntimeContractProbe(ctx context.Context, runtime *cerebrov1.SourceRuntime) {
	if runtime == nil {
		return
	}
	state := strings.TrimSpace(runtime.GetConfig()[runtimeContractProbeStateConfigKey])
	if state == "" {
		state = sourcehealth.RuntimeContractProbeState(runtime)
	}
	if strings.EqualFold(state, "not_configured") {
		return
	}
	status := sourcehealth.ContractProbeStatus(state)
	attrs := telemetry.Attrs(
		telemetry.Field{Key: "runtime_id", Value: runtime.GetId()},
		telemetry.Field{Key: "source_id", Value: runtime.GetSourceId()},
		telemetry.Field{Key: "tenant_id", Value: runtime.GetTenantId()},
		telemetry.Field{Key: "contract_probe_state", Value: state},
		telemetry.Field{Key: "contract_probe_status", Value: status},
	)
	telemetry.Event(ctx, "source_runtime.contract_probe", attrs)
	telemetry.IncrementMain(ctx, "source_runtime.contract_probe.count", 1)
	if status != "success" {
		telemetry.IncrementMain(ctx, "source_runtime.contract_probe.failure.count", 1)
	}
	telemetry.AnnotateMain(ctx, attrs.With(telemetry.Attrs(
		telemetry.Field{Key: "source_runtime.contract_probe.last_status", Value: status},
		telemetry.Field{Key: "source_runtime.contract_probe.last_state", Value: state},
	)))
}

func recordRuntimeInvalidEventField(runtime *cerebrov1.SourceRuntime, event *cerebrov1.EventEnvelope, category string, field string, observedAt time.Time, contractConfigured bool) {
	if runtime == nil || event == nil {
		return
	}
	if runtime.Config == nil {
		runtime.Config = map[string]string{}
	}
	setRuntimeConfig(runtime.Config, runtimeLastFailureCategoryConfigKey, category)
	setRuntimeConfig(runtime.Config, runtimeLastInvalidEventIDConfigKey, firstNonEmptyString(event.GetAttributes()["source_event_id"], event.GetId()))
	setRuntimeConfig(runtime.Config, runtimeLastInvalidFieldConfigKey, field)
	setRuntimeConfig(runtime.Config, runtimeLastInvalidStatusConfigKey, "terminal")
	setRuntimeConfig(runtime.Config, runtimeLastInvalidRetryableConfigKey, "false")
	setRuntimeConfig(runtime.Config, runtimeLastInvalidObservedAtConfigKey, observedAt.UTC().Format(time.RFC3339Nano))
	if occurred := timestampValue(event.GetOccurredAt()); !occurred.IsZero() {
		setRuntimeConfig(runtime.Config, runtimeLastInvalidOccurredAtConfigKey, occurred.UTC().Format(time.RFC3339Nano))
	}
	if field != "" {
		setRuntimeConfig(runtime.Config, runtimeLastInvalidDiagnosticConfigKey, "missing required field "+field)
	} else {
		setRuntimeConfig(runtime.Config, runtimeLastInvalidDiagnosticConfigKey, "invalid source event")
	}
	setRuntimeConfig(runtime.Config, runtimeContractProbeStateConfigKey, contractProbeStateForRuntime(runtime, category, contractConfigured))
}

func contractProbeStateForRuntime(runtime *cerebrov1.SourceRuntime, failureCategory string, contractConfigured bool) string {
	if runtime == nil || !contractConfigured {
		return "not_configured"
	}
	if strings.TrimSpace(failureCategory) != "" {
		return "failure"
	}
	if runtime.GetLastSyncedAt() == nil {
		return "unknown"
	}
	return "passing"
}

func setRuntimeConfig(config map[string]string, key string, value string) {
	if config == nil || strings.TrimSpace(key) == "" {
		return
	}
	config[key] = strings.TrimSpace(value)
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func timestampValue(value *timestamppb.Timestamp) time.Time {
	if value == nil {
		return time.Time{}
	}
	timestamp := value.AsTime()
	if timestamp.IsZero() {
		return time.Time{}
	}
	return timestamp.UTC()
}

func runtimeWatermarkLag(runtime *cerebrov1.SourceRuntime, now time.Time) (time.Time, int64, bool) {
	if runtime == nil || runtime.GetCheckpoint().GetWatermark() == nil {
		return time.Time{}, 0, false
	}
	watermark := runtime.GetCheckpoint().GetWatermark().AsTime().UTC()
	if watermark.IsZero() {
		return time.Time{}, 0, false
	}
	lag := now.UTC().Sub(watermark)
	if lag < 0 {
		lag = 0
	}
	return watermark, int64(lag.Seconds()), true
}

func withFamilyFreshnessTelemetry(attributes telemetry.Attributes, checkpoint *cerebrov1.SourceCheckpoint) telemetry.Attributes {
	info, ok := sourcecdk.FamilyFreshnessInfoFromCheckpoint(checkpoint)
	if !ok {
		return attributes
	}
	if strings.TrimSpace(info.Source) != "" {
		attributes = attributes.WithField(telemetry.Field{Key: "family_freshness_source", Value: info.Source})
	}
	if strings.TrimSpace(info.Family) != "" {
		attributes = attributes.WithField(telemetry.Field{Key: "family_freshness_family", Value: info.Family})
	}
	if info.Confidence != "" {
		attributes = attributes.WithField(telemetry.Field{Key: "family_freshness_confidence", Value: string(info.Confidence)})
	}
	attributes = attributes.WithField(telemetry.Field{Key: "family_freshness_skip_count", Value: info.SkipCount})
	if info.Reason != "" {
		attributes = attributes.WithField(telemetry.Field{Key: "family_freshness_reconcile_reason", Value: info.Reason})
		attributes = attributes.WithField(telemetry.Field{Key: "family_freshness_forced_reconcile", Value: familyFreshnessForcedReconcile(info.Reason)})
	}
	return attributes
}

func familyFreshnessForcedReconcile(reason string) bool {
	switch strings.TrimSpace(reason) {
	case sourcecdk.FamilyFreshnessReasonMaxSkipAge, sourcecdk.FamilyFreshnessReasonMaxSkipCount:
		return true
	default:
		return false
	}
}

func (s *Service) resolveConfig(ctx context.Context, sourceID string, tenantID string, runtimeID string, config map[string]string) (map[string]string, error) {
	resolver := s.resolver
	if resolver == nil {
		return sourceRuntimeConfig(userConfig(config), tenantID, runtimeID), nil
	}
	resolved, err := resolver(ctx, sourceID, sourceconfig.WithRuntimeContext(userConfig(config), tenantID, runtimeID))
	if err != nil {
		return nil, err
	}
	return sourceRuntimeConfig(resolvedConfig(resolved), tenantID, runtimeID), nil
}

func (s *Service) lookupSource(ctx context.Context, sourceID string, tenantID string) (sourcecdk.Source, error) {
	id := strings.TrimSpace(sourceID)
	if id == "" {
		return nil, fmt.Errorf("%w: source id is required", ErrInvalidRequest)
	}
	if s != nil && s.registry != nil {
		if source, ok := s.registry.Get(id); ok {
			return source, nil
		}
	}
	source, err := s.lookupDynamicConnectorSource(ctx, id, tenantID)
	if err != nil {
		return nil, err
	}
	return source, nil
}

func (s *Service) lookupDynamicConnectorSource(ctx context.Context, sourceID string, tenantID string) (sourcecdk.Source, error) {
	if s == nil || s.definitionStore == nil || strings.TrimSpace(tenantID) == "" {
		return nil, fmt.Errorf("%w: %s", sourceops.ErrSourceNotFound, sourceID)
	}
	records, err := s.definitionStore.ListConnectorDefinitions(ctx, ports.ConnectorDefinitionFilter{TenantID: strings.TrimSpace(tenantID), Limit: 500})
	if err != nil {
		return nil, err
	}
	for _, record := range records {
		if record == nil || strings.TrimSpace(record.SourceID) != sourceID {
			continue
		}
		definition := connectordefinitions.Definition{}
		if err := json.Unmarshal(record.DefinitionJSON, &definition); err != nil {
			return nil, fmt.Errorf("%w: decode connector definition %q: %w", ErrInvalidRequest, record.ID, err)
		}
		definition.ID = record.ID
		definition.TenantID = record.TenantID
		definition.SourceID = record.SourceID
		definition.DisplayName = record.DisplayName
		definition.Runtime = record.Runtime
		definition.Stage = record.Stage
		if registrar, ok := s.projector.(connectorDefinitionProjectorRegistrar); ok {
			registrar.RegisterConnectorDefinition(definition)
		}
		source, err := sourceregistry.DynamicDefinitionSource(definition)
		if err != nil {
			return nil, fmt.Errorf("%w: dynamic connector %s: %w", ErrInvalidRequest, sourceID, err)
		}
		return source, nil
	}
	return nil, fmt.Errorf("%w: %s", sourceops.ErrSourceNotFound, sourceID)
}

func (s *Service) lookupRuntime(ctx context.Context, runtimeID string) (*cerebrov1.SourceRuntime, error) {
	id := strings.TrimSpace(runtimeID)
	if id == "" {
		return nil, fmt.Errorf("%w: source runtime id is required", ErrInvalidRequest)
	}
	if s == nil || s.store == nil {
		return nil, ErrRuntimeUnavailable
	}
	runtime, err := s.store.GetSourceRuntime(ctx, id)
	if err != nil {
		return nil, err
	}
	return runtime, nil
}

func normalizePageLimit(pageLimit uint32) (uint32, error) {
	if pageLimit == 0 {
		return defaultPageLimit, nil
	}
	if pageLimit > maxPageLimit {
		return 0, fmt.Errorf("%w: page_limit must be between 1 and %d", ErrInvalidRequest, maxPageLimit)
	}
	return pageLimit, nil
}

func readCompatibilitySourcePull(ctx context.Context, source sourcecdk.Source, cfg sourcecdk.Config, cursor *cerebrov1.SourceCursor, checkpoint *cerebrov1.SourceCheckpoint) (sourcecdk.Pull, error) {
	if reader, ok := source.(sourcecdk.CheckpointAwareSource); ok {
		return reader.ReadWithCheckpoint(ctx, cfg, cursor, checkpoint)
	}
	return source.Read(ctx, cfg, cursor)
}

func pullShortCircuitReason(pull sourcecdk.Pull) sourcecdk.PullShortCircuitReason {
	if pull.ShortCircuitReason != "" {
		return pull.ShortCircuitReason
	}
	if len(pull.Events) == 0 && pull.Checkpoint != nil {
		return sourcecdk.PullShortCircuitReasonCheckpointAdvanced
	}
	return ""
}

func advanceRuntimeCheckpoint(runtime *cerebrov1.SourceRuntime, checkpoint *cerebrov1.SourceCheckpoint) {
	if runtime == nil || checkpoint == nil {
		return
	}
	next := cloneCheckpoint(checkpoint)
	if next == nil {
		return
	}
	existingWatermark := timestampValue(runtime.GetCheckpoint().GetWatermark())
	nextWatermark := timestampValue(next.GetWatermark())
	if !existingWatermark.IsZero() && (nextWatermark.IsZero() || existingWatermark.After(nextWatermark)) {
		runtime.Checkpoint = checkpointWithoutContinuationToken(runtime.GetCheckpoint())
		return
	}
	if !existingWatermark.IsZero() && existingWatermark.Equal(nextWatermark) {
		next = mergeEqualWatermarkCheckpoint(runtime.GetCheckpoint(), next)
	}
	runtime.Checkpoint = next
}

func checkpointWithoutContinuationToken(checkpoint *cerebrov1.SourceCheckpoint) *cerebrov1.SourceCheckpoint {
	terminal := cloneCheckpoint(checkpoint)
	if terminal == nil {
		return nil
	}
	opaque := strings.TrimSpace(terminal.GetCursorOpaque())
	if opaque == "" {
		return terminal
	}
	envelope, ok := decodeStandardCursorEnvelope(opaque)
	if !ok {
		if sourcecdk.ResumableCursorOpaque(opaque) {
			return terminal
		}
		terminal.CursorOpaque = ""
		return terminal
	}
	if envelope.Token == "" {
		return terminal
	}
	envelope.Token = ""
	nextOpaque, err := sourcecdk.EncodeCursorEnvelope(envelope)
	if err != nil {
		terminal.CursorOpaque = ""
		return terminal
	}
	terminal.CursorOpaque = nextOpaque
	return terminal
}

func mergeEqualWatermarkCheckpoint(existing *cerebrov1.SourceCheckpoint, next *cerebrov1.SourceCheckpoint) *cerebrov1.SourceCheckpoint {
	existingEnvelope, existingOK := decodeStandardCursorEnvelope(existing.GetCursorOpaque())
	nextEnvelope, nextOK := decodeStandardCursorEnvelope(next.GetCursorOpaque())
	if !existingOK || !nextOK {
		return next
	}
	if strings.TrimSpace(existingEnvelope.Source) != strings.TrimSpace(nextEnvelope.Source) ||
		strings.TrimSpace(existingEnvelope.Family) != strings.TrimSpace(nextEnvelope.Family) ||
		strings.TrimSpace(existingEnvelope.Mode) != strings.TrimSpace(nextEnvelope.Mode) {
		return next
	}
	nextEnvelope.BoundaryIDs = append(nextEnvelope.BoundaryIDs, existingEnvelope.BoundaryIDs...)
	nextEnvelope.Extra = mergeCursorEnvelopeExtra(existingEnvelope.Extra, nextEnvelope.Extra)
	opaque, err := sourcecdk.EncodeCursorEnvelope(nextEnvelope)
	if err != nil {
		return next
	}
	merged := cloneCheckpoint(next)
	merged.CursorOpaque = opaque
	return merged
}

func decodeStandardCursorEnvelope(opaque string) (sourcecdk.CursorEnvelope, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.TrimSpace(opaque)), &fields); err != nil {
		return sourcecdk.CursorEnvelope{}, false
	}
	for field := range fields {
		switch field {
		case "version", "source", "family", "mode", "resumable_checkpoint", "token", "watermark", "boundary_ids", "extra":
		default:
			return sourcecdk.CursorEnvelope{}, false
		}
	}
	return sourcecdk.DecodeCursorEnvelope(opaque)
}

func mergeCursorEnvelopeExtra(existing map[string]string, next map[string]string) map[string]string {
	if len(existing) == 0 && len(next) == 0 {
		return nil
	}
	merged := map[string]string{}
	for key, value := range existing {
		merged[key] = value
	}
	for key, value := range next {
		merged[key] = value
	}
	return merged
}

func normalizeListFilter(filter ports.SourceRuntimeFilter) (ports.SourceRuntimeFilter, error) {
	runtimeIDs, err := normalizedListFilterRuntimeIDs(filter)
	if err != nil {
		return ports.SourceRuntimeFilter{}, err
	}
	tenantID := strings.TrimSpace(filter.TenantID)
	applicationWorkspaceID, err := ports.ValidateApplicationWorkspaceScope(tenantID, filter.ApplicationWorkspaceID)
	if err != nil {
		return ports.SourceRuntimeFilter{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	normalized := ports.SourceRuntimeFilter{
		RuntimeID:              strings.TrimSpace(filter.RuntimeID),
		RuntimeIDs:             runtimeIDs,
		TenantID:               tenantID,
		ApplicationWorkspaceID: applicationWorkspaceID,
		SourceID:               strings.TrimSpace(filter.SourceID),
		Limit:                  filter.Limit,
	}
	if normalized.Limit == 0 {
		normalized.Limit = defaultListLimit
	}
	if normalized.Limit > maxListLimit {
		return ports.SourceRuntimeFilter{}, fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalidRequest, maxListLimit)
	}
	return normalized, nil
}

func normalizedListFilterRuntimeIDs(filter ports.SourceRuntimeFilter) ([]string, error) {
	if len(filter.RuntimeIDs) > maxListRuntimeIDs {
		return nil, fmt.Errorf("%w: runtime_ids cannot include more than %d values", ErrInvalidRequest, maxListRuntimeIDs)
	}
	values := append([]string{}, filter.RuntimeIDs...)
	if strings.TrimSpace(filter.RuntimeID) != "" {
		values = append(values, filter.RuntimeID)
	}
	seen := map[string]struct{}{}
	normalized := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		normalized = append(normalized, trimmed)
	}
	return normalized, nil
}

func restoreRedactedConfig(existing *cerebrov1.SourceRuntime, incoming *cerebrov1.SourceRuntime) {
	if existing == nil || incoming == nil {
		return
	}
	if strings.TrimSpace(existing.GetSourceId()) != strings.TrimSpace(incoming.GetSourceId()) {
		return
	}
	if incoming.Config == nil {
		incoming.Config = map[string]string{}
	}
	if _, ok := incoming.GetConfig()[resourcescope.ConfigKey]; !ok {
		if preserved, ok := existing.GetConfig()[resourcescope.ConfigKey]; ok {
			incoming.Config[resourcescope.ConfigKey] = preserved
		}
	}
	for key, value := range incoming.GetConfig() {
		if strings.TrimSpace(value) != redactedValue || !sensitiveConfigKey(key) {
			continue
		}
		if preserved, ok := existing.GetConfig()[key]; ok {
			incoming.Config[key] = preserved
		}
	}
}

func mergeRuntime(existing *cerebrov1.SourceRuntime, incoming *cerebrov1.SourceRuntime) *cerebrov1.SourceRuntime {
	if existing == nil {
		return incoming
	}
	if strings.TrimSpace(incoming.GetTenantId()) == "" {
		incoming.TenantId = strings.TrimSpace(existing.GetTenantId())
	}
	resetProgress := existing.GetSourceId() != incoming.GetSourceId() ||
		existing.GetTenantId() != incoming.GetTenantId() ||
		!sameConfig(progressUserConfig(existing.GetConfig()), progressUserConfig(incoming.GetConfig())) ||
		progressConfigHashChanged(existing.GetConfig(), incoming.GetConfig())
	if !resetProgress {
		incoming.Checkpoint = cloneCheckpoint(existing.GetCheckpoint())
		incoming.NextCursor = cloneCursor(existing.GetNextCursor())
		incoming.LastSyncedAt = cloneTimestamp(existing.GetLastSyncedAt())
	}
	return incoming
}

func validateRuntimeTenantUnchanged(existing *cerebrov1.SourceRuntime, incoming *cerebrov1.SourceRuntime) error {
	existingTenantID := strings.TrimSpace(existing.GetTenantId())
	incomingTenantID := strings.TrimSpace(incoming.GetTenantId())
	if existingTenantID == "" || incomingTenantID == "" || existingTenantID == incomingTenantID {
		return nil
	}
	return fmt.Errorf("%w: source runtime tenant_id cannot be changed", ErrInvalidRequest)
}

func boundedUint32(value int) uint32 {
	if value <= 0 {
		return 0
	}
	if value > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(value)
}

func materializeEvent(runtime *cerebrov1.SourceRuntime, collectionID string, event *cerebrov1.EventEnvelope) (*cerebrov1.EventEnvelope, error) {
	if event == nil {
		return nil, nil
	}
	cloned := proto.Clone(event).(*cerebrov1.EventEnvelope)
	if runtime == nil {
		return cloned, nil
	}
	workspaceID, err := applicationWorkspaceIDForRuntime(runtime)
	if err != nil {
		return nil, err
	}
	providerWorkspaceID := strings.TrimSpace(cloned.GetAttributes()[ports.EventAttributeApplicationWorkspaceID])
	if providerWorkspaceID != "" {
		return nil, fmt.Errorf("reserved application workspace attribute may only be set by the source runtime")
	}
	if strings.TrimSpace(runtime.GetTenantId()) != "" {
		cloned.TenantId = strings.TrimSpace(runtime.GetTenantId())
	}
	if cloned.Attributes != nil {
		delete(cloned.Attributes, ports.EventAttributeApplicationWorkspaceID)
	}
	if workspaceID != "" {
		if cloned.Attributes == nil {
			cloned.Attributes = make(map[string]string)
		}
		cloned.Attributes[ports.EventAttributeApplicationWorkspaceID] = workspaceID
	}
	if strings.TrimSpace(runtime.GetId()) != "" {
		if cloned.Attributes == nil {
			cloned.Attributes = make(map[string]string)
		}
		cloned.Attributes[ports.EventAttributeSourceRuntimeID] = strings.TrimSpace(runtime.GetId())
	}
	if collectionID = strings.TrimSpace(collectionID); collectionID != "" {
		if cloned.Attributes == nil {
			cloned.Attributes = make(map[string]string)
		}
		cloned.Attributes[ports.EventAttributeSourceCollectionID] = collectionID
	}
	return cloned, nil
}

func applicationWorkspaceIDForRuntime(runtime *cerebrov1.SourceRuntime) (string, error) {
	if runtime == nil {
		return "", nil
	}
	workspaceID, err := ports.ValidateApplicationWorkspaceScope(
		runtime.GetTenantId(),
		runtime.GetConfig()[ports.SourceRuntimeApplicationWorkspaceIDConfigKey],
	)
	if err != nil {
		return "", fmt.Errorf("source runtime application_workspace_id: %w", err)
	}
	return workspaceID, nil
}

func sameConfig(left map[string]string, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		other, ok := right[key]
		if !ok || other != value {
			return false
		}
	}
	return true
}

func userConfig(config map[string]string) map[string]string {
	cloned := make(map[string]string, len(config))
	for key, value := range config {
		if key == runtimeProgressConfigHashKey || sourceconfig.InternalKey(key) {
			continue
		}
		cloned[key] = value
	}
	return cloned
}

// progressUserConfig is the operator config that determines what a source
// reads. Lifecycle keys are excluded so pausing or rescheduling a runtime
// keeps its checkpoint.
func progressUserConfig(config map[string]string) map[string]string {
	cloned := userConfig(config)
	for _, key := range sourcehealth.LifecycleConfigKeys {
		delete(cloned, key)
	}
	return cloned
}

func resolvedConfig(config map[string]string) map[string]string {
	cloned := make(map[string]string, len(config))
	for key, value := range config {
		if key == runtimeProgressConfigHashKey {
			continue
		}
		cloned[key] = value
	}
	return cloned
}

func sourceRuntimeConfig(config map[string]string, tenantID string, runtimeID string) map[string]string {
	return sourceconfig.WithRuntimeContext(resolvedConfig(config), tenantID, runtimeID)
}

func withProgressConfigHash(config map[string]string, hash string) map[string]string {
	cloned := userConfig(config)
	cloned[runtimeProgressConfigHashKey] = hash
	return cloned
}

func configWithProgressHash(rawConfig map[string]string, resolvedConfig map[string]string) map[string]string {
	hash, ok := progressConfigHashForRuntime(rawConfig, resolvedConfig)
	if !ok {
		return userConfig(rawConfig)
	}
	return withProgressConfigHash(rawConfig, hash)
}

func refreshRuntimeProgressConfig(runtime *cerebrov1.SourceRuntime, resolvedConfig map[string]string) {
	if runtime == nil {
		return
	}
	hash, ok := progressConfigHashForRuntime(runtime.GetConfig(), resolvedConfig)
	if !ok {
		runtime.Config = userConfig(runtime.GetConfig())
		return
	}
	if runtime.GetConfig()[runtimeProgressConfigHashKey] == hash {
		return
	}
	runtime.Checkpoint = nil
	runtime.NextCursor = nil
	runtime.LastSyncedAt = nil
	runtime.Config = withProgressConfigHash(runtime.GetConfig(), hash)
}

func progressConfigHashForRuntime(rawConfig map[string]string, resolvedConfig map[string]string) (string, bool) {
	if !hasProgressConfigReferences(rawConfig, resolvedConfig) {
		return "", false
	}
	return progressConfigHash(resolvedConfig), true
}

func hasProgressConfigReferences(config map[string]string, resolvedConfig map[string]string) bool {
	for key, value := range config {
		if key == runtimeProgressConfigHashKey || sourceconfig.InternalKey(key) || progressHashSensitiveConfigKey(key) || sourcehealth.LifecycleConfigKey(key) {
			continue
		}
		if sourceconfig.LiteralEnvPrefixKey(key) && resolvedConfig[key] == value {
			continue
		}
		if sourceconfig.IsSecretReference(value) || sourceconfig.IsCredentialReference(value) {
			return true
		}
	}
	return false
}

func progressConfigHashChanged(existing map[string]string, incoming map[string]string) bool {
	incomingHash := incoming[runtimeProgressConfigHashKey]
	if incomingHash == "" {
		return false
	}
	return existing[runtimeProgressConfigHashKey] != incomingHash
}

func progressConfigHash(config map[string]string) string {
	keys := make([]string, 0, len(config))
	for key := range config {
		if key == runtimeProgressConfigHashKey || sourceconfig.InternalKey(key) || progressHashSensitiveConfigKey(key) || sourcehealth.LifecycleConfigKey(key) {
			continue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	hash := sha256.New()
	for _, key := range keys {
		hash.Write([]byte(strings.TrimSpace(key)))
		hash.Write([]byte{0})
		hash.Write([]byte(config[key]))
		hash.Write([]byte{0})
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func sourceRuntimePageAttemptID(runtimeID string, pageNumber uint32, started time.Time) string {
	hash := sha256.New()
	hash.Write([]byte(strings.TrimSpace(runtimeID)))
	hash.Write([]byte{0})
	hash.Write([]byte(started.UTC().Format(time.RFC3339Nano)))
	hash.Write([]byte{0})
	hash.Write([]byte(strconv.FormatUint(uint64(pageNumber), 10)))
	return hex.EncodeToString(hash.Sum(nil))
}

func sourceRuntimeCollectionID(runtimeID string, started time.Time) string {
	hash := sha256.New()
	hash.Write([]byte(strings.TrimSpace(runtimeID)))
	hash.Write([]byte{0})
	hash.Write([]byte(started.UTC().Format(time.RFC3339Nano)))
	return hex.EncodeToString(hash.Sum(nil))
}

func sourceEventFamilyID(event *cerebrov1.EventEnvelope) string {
	if event == nil {
		return ""
	}
	sourceID := strings.TrimSpace(event.GetSourceId())
	kind := strings.TrimSpace(event.GetKind())
	prefix := sourceID + "."
	if sourceID == "" || !strings.HasPrefix(kind, prefix) {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(kind, prefix))
}

func expectedSourceFamilyIDs(sourceID string, contracts []sourcecdk.EventContract) []string {
	families := map[string]struct{}{}
	for _, contract := range contracts {
		event := &cerebrov1.EventEnvelope{SourceId: sourceID, Kind: contract.Kind}
		if familyID := sourceEventFamilyID(event); familyID != "" {
			families[familyID] = struct{}{}
		}
	}
	return sortedStringSet(families)
}

func sortedStringSet(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func progressHashSensitiveConfigKey(key string) bool {
	if sourceconfig.SensitiveKey(key) {
		return true
	}
	compact := strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(strings.TrimSpace(key)))
	return compact == "accesskeyid"
}

func redactRuntime(runtime *cerebrov1.SourceRuntime) *cerebrov1.SourceRuntime {
	cloned := cloneRuntime(runtime)
	if cloned == nil {
		return nil
	}
	redacted := make(map[string]string, len(cloned.GetConfig()))
	for key, value := range cloned.GetConfig() {
		if key == runtimeProgressConfigHashKey || sourceconfig.InternalKey(key) || key == resourcescope.ConfigKey {
			continue
		}
		if sensitiveConfigKey(key) {
			redacted[key] = redactedValue
			continue
		}
		redacted[key] = value
	}
	cloned.Config = redacted
	return cloned
}

func sensitiveConfigKey(key string) bool {
	if sourceconfig.SensitiveKey(key) {
		return true
	}
	compact := strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(strings.TrimSpace(key)))
	return strings.Contains(compact, "accesskey") || strings.Contains(compact, "signingkey")
}

func cloneRuntime(runtime *cerebrov1.SourceRuntime) *cerebrov1.SourceRuntime {
	if runtime == nil {
		return nil
	}
	return proto.Clone(runtime).(*cerebrov1.SourceRuntime)
}

func cloneCursor(cursor *cerebrov1.SourceCursor) *cerebrov1.SourceCursor {
	if cursor == nil {
		return nil
	}
	return proto.Clone(cursor).(*cerebrov1.SourceCursor)
}

func runtimeStartCursor(runtime *cerebrov1.SourceRuntime) *cerebrov1.SourceCursor {
	if cursor := cloneCursor(runtime.GetNextCursor()); cursor != nil {
		return cursor
	}
	opaque := strings.TrimSpace(runtime.GetCheckpoint().GetCursorOpaque())
	if opaque == "" || !sourcecdk.ResumableCursorOpaque(opaque) {
		return nil
	}
	return &cerebrov1.SourceCursor{Opaque: opaque}
}

func cloneCheckpoint(checkpoint *cerebrov1.SourceCheckpoint) *cerebrov1.SourceCheckpoint {
	if checkpoint == nil {
		return nil
	}
	return proto.Clone(checkpoint).(*cerebrov1.SourceCheckpoint)
}

func cloneTimestamp(value *timestamppb.Timestamp) *timestamppb.Timestamp {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*timestamppb.Timestamp)
}
