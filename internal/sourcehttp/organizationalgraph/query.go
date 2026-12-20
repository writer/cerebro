// Package organizationalgraph makes the Rust-owned generated graph contract
// the product read authority. A raw Cypher compatibility store is optional for
// callers that have not yet moved from raw Cypher to typed operations.
package organizationalgraph

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"

	cerebrographv1 "github.com/writer/cerebro/gen/cerebro/graph/v1"
	"github.com/writer/cerebro/gen/cerebro/graph/v1/cerebrographv1connect"
	cerebrov1 "github.com/writer/cerebro/gen/cerebro/v1"
	"github.com/writer/cerebro/gen/cerebro/v1/cerebrov1connect"
	"github.com/writer/cerebro/internal/compliance"
	"github.com/writer/cerebro/internal/complianceintegration"
	"github.com/writer/cerebro/internal/ports"
	cerebrourn "github.com/writer/cerebro/internal/urn"
)

const (
	maxResponseBytes = 4 << 20
	maxBatchRoots    = 100
)

var (
	errRustGraphOmittedRoot       = errors.New("rust graph omitted a requested root")
	errRustGraphDifferentRoot     = errors.New("rust graph returned a different root")
	errRustGraphMissingRootID     = errors.New("rust graph root is missing its entity ID")
	errRustGraphDuplicateEntityID = errors.New("rust graph returned duplicate entity IDs")
)

// QueryStore serves bounded product reads from Rust. When a raw-Cypher
// compatibility reader is present, callers not yet moved to typed Rust
// operations can still use it. Without one, those callers fail explicitly.
type QueryStore struct {
	rawCypher  ports.RawCypherQueryStore
	baseURL    string
	httpClient *http.Client
	graph      cerebrographv1connect.OrganizationalGraphServiceClient
	lifecycle  cerebrov1connect.SecurityLifecycleServiceClient
	auth       tenantAuthenticator
}

// ReadinessStore selects the product read authority when configured.
func ReadinessStore(compatibility, authority ports.GraphStore) ports.GraphStore {
	if authority != nil {
		return authority
	}
	return compatibility
}

func NewQueryStore(rawCypher ports.RawCypherQueryStore, baseURL, sharedSecret string, timeout time.Duration) (*QueryStore, error) {
	return newQueryStore(rawCypher, baseURL, sharedSecret, timeout)
}

// NewConfiguredQueryStore selects one validated deployment read strategy.
func NewConfiguredQueryStore(rawCypher ports.RawCypherQueryStore, baseURL, sharedSecret string, timeout time.Duration, mode string) (*QueryStore, error) {
	return NewConfiguredQueryStoreWithCompatibility(
		rawCypher,
		baseURL,
		sharedSecret,
		timeout,
		mode,
	)
}

// NewConfiguredQueryStoreWithCompatibility keeps raw Cypher compatibility
// separate from typed Rust product reads.
func NewConfiguredQueryStoreWithCompatibility(
	rawCypher ports.RawCypherQueryStore,
	baseURL, sharedSecret string,
	timeout time.Duration,
	mode string,
) (*QueryStore, error) {
	switch mode {
	case "legacy", "shadow", "canary":
		return nil, fmt.Errorf("%s graph reads are no longer supported", mode)
	case "", "authority":
		// Config.Load normalizes an omitted mode to authority. Accept the zero
		// value here as well for callers that construct Config directly.
		return newQueryStore(rawCypher, baseURL, sharedSecret, timeout)
	default:
		return nil, fmt.Errorf("unsupported organizational graph read mode %q", mode)
	}
}

func newQueryStore(rawCypher ports.RawCypherQueryStore, baseURL, sharedSecret string, timeout time.Duration) (*QueryStore, error) {
	baseURL, err := normalizeBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		return nil, errors.New("rust organizational graph timeout must be positive")
	}
	auth, err := newTenantAuthenticator(sharedSecret)
	if err != nil {
		return nil, err
	}
	httpClient := &http.Client{Timeout: timeout}
	return &QueryStore{
		rawCypher:  rawCypher,
		baseURL:    baseURL,
		httpClient: httpClient,
		graph:      cerebrographv1connect.NewOrganizationalGraphServiceClient(httpClient, baseURL),
		lifecycle:  cerebrov1connect.NewSecurityLifecycleServiceClient(httpClient, baseURL),
		auth:       auth,
	}, nil
}

// ListSecurityLifecycle reads the Rust-owned credential and certificate
// lifecycle projection. The bootstrap remains a transport and authentication
// adapter; it does not re-evaluate lifecycle policy.
func (s *QueryStore) ListSecurityLifecycle(ctx context.Context, query *cerebrov1.SecurityLifecycleQuery) (*cerebrov1.SecurityLifecycleQueryResult, error) {
	if query == nil {
		return nil, errors.New("security lifecycle query is required")
	}
	tenantID := strings.TrimSpace(query.GetTenantId())
	if tenantID == "" {
		return nil, errors.New("security lifecycle tenant_id is required")
	}
	request := connect.NewRequest(&cerebrov1.ListSecurityLifecycleRequest{Query: query})
	if err := s.auth.authorizeHeader(request.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.lifecycle.ListSecurityLifecycle(ctx, request)
	if err != nil {
		return nil, fmt.Errorf("list Rust security lifecycle: %w", err)
	}
	if response.Msg.GetResult() == nil {
		return nil, errors.New("rust security lifecycle response omitted result")
	}
	return response.Msg.GetResult(), nil
}

// ResolveSecurityLifecycleFinding resolves only the Rust durable graph
// boundary. It does not create or read GRC findings, evidence, or audit packets.
func (s *QueryStore) ResolveSecurityLifecycleFinding(ctx context.Context, tenantID, findingURN string) (*cerebrov1.ResolveSecurityLifecycleFindingResponse, error) {
	tenantID = strings.TrimSpace(tenantID)
	findingURN = strings.TrimSpace(findingURN)
	if tenantID == "" {
		return nil, errors.New("security lifecycle tenant_id is required")
	}
	if findingURN == "" {
		return nil, errors.New("security lifecycle finding_urn is required")
	}
	if len(findingURN) > 4096 {
		return nil, errors.New("security lifecycle finding_urn exceeds 4096 bytes")
	}
	request := connect.NewRequest(&cerebrov1.ResolveSecurityLifecycleFindingRequest{
		TenantId:   tenantID,
		FindingUrn: findingURN,
	})
	if err := s.auth.authorizeHeader(request.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.lifecycle.ResolveSecurityLifecycleFinding(ctx, request)
	if err != nil {
		return nil, fmt.Errorf("resolve Rust security lifecycle finding: %w", err)
	}
	if response.Msg.GetRecord() == nil {
		return nil, errors.New("rust security lifecycle finding response omitted record")
	}
	return response.Msg, nil
}

func (s *QueryStore) Ping(ctx context.Context) (err error) {
	return s.pingRust(ctx)
}

func (s *QueryStore) pingRust(ctx context.Context) (err error) {
	// #nosec G704 -- normalizeBaseURL validates and freezes the operator-set
	// HTTP(S) origin; this package supplies the constant request path.
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL+"/readyz", nil)
	if err != nil {
		return fmt.Errorf("build Rust graph health request: %w", err)
	}
	// #nosec G704 -- request uses the validated, frozen origin and constant path above.
	response, err := s.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("read Rust graph health: %w", err)
	}
	defer func() {
		err = errors.Join(err, response.Body.Close())
	}()
	_, copyErr := io.Copy(io.Discard, io.LimitReader(response.Body, maxResponseBytes))
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("rust graph health returned %s", response.Status)
	}
	return copyErr
}

func (s *QueryStore) GetEntityNeighborhood(ctx context.Context, rootURN string, limit int) (*ports.EntityNeighborhood, error) {
	return s.getRustEntityNeighborhood(ctx, rootURN, limit)
}

func (s *QueryStore) getRustEntityNeighborhood(ctx context.Context, rootURN string, limit int) (*ports.EntityNeighborhood, error) {
	rootURN = strings.TrimSpace(rootURN)
	if cerebrourn.TenantID(rootURN) == "" {
		return nil, errors.New("root is not a tenant-scoped Cerebro URN")
	}
	rootOnly := limit <= 0
	tenantID := cerebrourn.TenantID(rootURN)
	request := connect.NewRequest(&cerebrographv1.ExpandRequest{
		TenantId: tenantID,
		RootKey:  rootURN,
		Depth:    1,
		Limit:    uint32(normalizedLimit(limit)), // #nosec G115 -- normalizedLimit is bounded to 500.
	})
	if err := s.auth.authorizeHeader(request.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.graph.Expand(ctx, request)
	if err != nil {
		return nil, graphRPCError("expand", err)
	}
	product, err := productNeighborhood(rootURN, response.Msg)
	if err != nil {
		return nil, err
	}
	if rootOnly {
		product.Neighbors = []*ports.NeighborhoodNode{}
		product.Relations = []*ports.NeighborhoodRelation{}
	}
	return product, nil
}

func (s *QueryStore) GetEntityNeighborhoods(ctx context.Context, rootURNs []string, limit int) (map[string]*ports.EntityNeighborhood, error) {
	return s.getRustEntityNeighborhoods(ctx, rootURNs, limit)
}

// CompareExposureCoverage reads one bounded comparison from Rust. It never
// delegates to the raw-Cypher compatibility store.
func (s *QueryStore) CompareExposureCoverage(ctx context.Context, request ports.ExposureCoverageRequest) (*ports.ExposureCoverageResult, error) {
	tenantID := strings.TrimSpace(request.TenantID)
	if tenantID == "" {
		return nil, errors.New("exposure coverage tenant_id is required")
	}
	if request.Limit < 1 || request.Limit > 100 {
		return nil, errors.New("exposure coverage limit must be between 1 and 100")
	}
	message := &cerebrographv1.CompareExposureCoverageRequest{
		TenantId: tenantID,
		Profile: &cerebrographv1.ExposureCoverageProfile{
			PrimarySourceId:              request.Profile.PrimarySourceID,
			PrimaryEntityKindPrefix:      request.Profile.PrimaryEntityKindPrefix,
			CorroboratingSourceId:        request.Profile.CorroboratingSourceID,
			CorroboratingEntityKind:      request.Profile.CorroboratingEntityKind,
			IndicatorKinds:               append([]string(nil), request.Profile.IndicatorKinds...),
			AccountKind:                  request.Profile.AccountKind,
			CorroboratingObservationKind: request.Profile.CorroboratingObservationKind,
		},
		AccountId: strings.TrimSpace(request.AccountID),
		Region:    strings.TrimSpace(request.Region),
		Query:     strings.TrimSpace(request.Query),
		Limit:     uint32(request.Limit), // #nosec G115 -- validated above to 1..100.
	}
	rpcRequest := connect.NewRequest(message)
	if err := s.auth.authorizeHeader(rpcRequest.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.graph.CompareExposureCoverage(ctx, rpcRequest)
	if err != nil {
		return nil, graphRPCError("compare exposure coverage", err)
	}
	return productExposureCoverage(tenantID, request.Limit, response.Msg)
}

func productExposureCoverage(tenantID string, limit int, response *cerebrographv1.CompareExposureCoverageResponse) (*ports.ExposureCoverageResult, error) {
	if response == nil || response.GetCounts() == nil || response.GetCompleteness() == nil {
		return nil, errors.New("rust exposure coverage response is incomplete")
	}
	if response.GetTenantId() != tenantID {
		return nil, errors.New("rust exposure coverage response belongs to a different tenant")
	}
	if len(response.GetTypeCounts()) > 50 || len(response.GetOverlaps()) > limit || len(response.GetPrimaryOnly()) > limit || len(response.GetCorroboratingOnly()) > limit || len(response.GetAccounts()) > limit {
		return nil, errors.New("rust exposure coverage response exceeds its bound")
	}
	result := &ports.ExposureCoverageResult{
		TenantID:      tenantID,
		GraphRevision: response.GetGraphRevision(),
		Counts: ports.ExposureCoverageCounts{
			PrimaryEntities:                  response.GetCounts().GetPrimaryEntities(),
			Indicators:                       response.GetCounts().GetIndicators(),
			HostIndicators:                   response.GetCounts().GetHostIndicators(),
			IPIndicators:                     response.GetCounts().GetIpIndicators(),
			OverlappingPrimaryEntities:       response.GetCounts().GetOverlappingPrimaryEntities(),
			OverlappingIndicators:            response.GetCounts().GetOverlappingIndicators(),
			OverlappingCorroboratingEntities: response.GetCounts().GetOverlappingCorroboratingEntities(),
		},
		Completeness: ports.ExposureCoverageCompleteness{
			TypeCountsTruncated:        response.GetCompleteness().GetTypeCountsTruncated(),
			OverlapsTruncated:          response.GetCompleteness().GetOverlapsTruncated(),
			PrimaryOnlyTruncated:       response.GetCompleteness().GetPrimaryOnlyTruncated(),
			CorroboratingOnlyTruncated: response.GetCompleteness().GetCorroboratingOnlyTruncated(),
			AccountsTruncated:          response.GetCompleteness().GetAccountsTruncated(),
		},
	}
	for _, value := range response.GetTypeCounts() {
		if value == nil || strings.TrimSpace(value.GetEntityKind()) == "" {
			return nil, errors.New("rust exposure coverage response contains an invalid kind count")
		}
		result.TypeCounts = append(result.TypeCounts, ports.ExposureCoverageKindCount{EntityKind: value.GetEntityKind(), Count: value.GetCount()})
	}
	for _, value := range response.GetOverlaps() {
		if value == nil {
			return nil, errors.New("rust exposure coverage response contains an empty overlap")
		}
		primary, err := productExposureEntity(tenantID, value.GetPrimary())
		if err != nil {
			return nil, err
		}
		indicator, err := productExposureEntity(tenantID, value.GetIndicator())
		if err != nil {
			return nil, err
		}
		corroborating, err := productExposureEntity(tenantID, value.GetCorroborating())
		if err != nil {
			return nil, err
		}
		result.Overlaps = append(result.Overlaps, ports.ExposureCoverageOverlap{Primary: primary, Indicator: indicator, Corroborating: corroborating})
	}
	for _, value := range response.GetPrimaryOnly() {
		if value == nil {
			return nil, errors.New("rust exposure coverage response contains an empty primary-only sample")
		}
		primary, err := productExposureEntity(tenantID, value.GetPrimary())
		if err != nil {
			return nil, err
		}
		indicator, err := productExposureEntity(tenantID, value.GetIndicator())
		if err != nil {
			return nil, err
		}
		result.PrimaryOnly = append(result.PrimaryOnly, ports.ExposureCoveragePair{Primary: primary, Indicator: indicator})
	}
	for _, value := range response.GetCorroboratingOnly() {
		if value == nil {
			return nil, errors.New("rust exposure coverage response contains an empty corroborating-only sample")
		}
		corroborating, err := productExposureEntity(tenantID, value.GetCorroborating())
		if err != nil {
			return nil, err
		}
		indicator, err := productExposureEntity(tenantID, value.GetIndicator())
		if err != nil {
			return nil, err
		}
		result.CorroboratingOnly = append(result.CorroboratingOnly, ports.ExposureCoverageCorroboratingOnly{Corroborating: corroborating, Indicator: indicator})
	}
	for _, value := range response.GetAccounts() {
		if value == nil {
			return nil, errors.New("rust exposure coverage response contains an empty account")
		}
		account, err := productExposureEntity(tenantID, value.GetAccount())
		if err != nil {
			return nil, err
		}
		result.Accounts = append(result.Accounts, ports.ExposureCoverageAccount{Account: account, PrimaryEntities: value.GetPrimaryEntities(), CorroboratingObservations: value.GetCorroboratingObservations()})
	}
	return result, nil
}

func productExposureEntity(tenantID string, entity *cerebrographv1.GraphEntity) (ports.ExposureCoverageEntity, error) {
	if entity == nil || !cerebrourn.SameTenant(entity.GetAgentKey(), tenantID) || strings.TrimSpace(entity.GetEntityKind()) == "" {
		return ports.ExposureCoverageEntity{}, errors.New("rust exposure coverage response contains an invalid entity")
	}
	return ports.ExposureCoverageEntity{URN: entity.GetAgentKey(), EntityType: entity.GetEntityKind(), Label: entity.GetLabel()}, nil
}

func (s *QueryStore) getRustEntityNeighborhoods(ctx context.Context, rootURNs []string, limit int) (map[string]*ports.EntityNeighborhood, error) {
	if len(rootURNs) == 0 {
		return map[string]*ports.EntityNeighborhood{}, nil
	}
	if len(rootURNs) > maxBatchRoots {
		return nil, fmt.Errorf("graph root count exceeds %d", maxBatchRoots)
	}
	rootOnly := limit <= 0
	tenantID := ""
	roots := make([]string, 0, len(rootURNs))
	seen := make(map[string]struct{}, len(rootURNs))
	for _, rootURN := range rootURNs {
		rootURN = strings.TrimSpace(rootURN)
		rootTenantID := cerebrourn.TenantID(rootURN)
		if rootTenantID == "" {
			return nil, errors.New("root is not a tenant-scoped Cerebro URN")
		}
		if tenantID == "" {
			tenantID = rootTenantID
		} else if rootTenantID != tenantID {
			return nil, errors.New("graph roots belong to different tenants")
		}
		if _, exists := seen[rootURN]; exists {
			continue
		}
		seen[rootURN] = struct{}{}
		roots = append(roots, rootURN)
	}
	request := connect.NewRequest(&cerebrographv1.ExpandBatchRequest{
		TenantId: tenantID,
		RootKeys: roots,
		Depth:    1,
		Limit:    uint32(normalizedLimit(limit)), // #nosec G115 -- normalizedLimit is bounded to 500.
	})
	if err := s.auth.authorizeHeader(request.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.graph.ExpandBatch(ctx, request)
	if err != nil {
		return nil, graphRPCError("expand batch", err)
	}
	result := make(map[string]*ports.EntityNeighborhood, len(response.Msg.GetNeighborhoods()))
	for rootURN, neighborhood := range response.Msg.GetNeighborhoods() {
		if _, requested := seen[rootURN]; !requested {
			return nil, errors.New("rust graph returned an unrequested root")
		}
		product, err := productNeighborhood(rootURN, neighborhood)
		if err != nil {
			return nil, err
		}
		if rootOnly {
			product.Neighbors = []*ports.NeighborhoodNode{}
			product.Relations = []*ports.NeighborhoodRelation{}
		}
		result[rootURN] = product
	}
	if len(result) != len(seen) {
		return nil, errRustGraphOmittedRoot
	}
	return result, nil
}

func (s *QueryStore) ListEntities(ctx context.Context, request ports.EntityCatalogPageRequest) (*ports.EntityCatalogPage, error) {
	filter, tenantID, err := entityCatalogFilter(request.Filter)
	if err != nil {
		return nil, err
	}
	if request.Limit < 1 || request.Limit > 500 {
		return nil, errors.New("entity catalog limit must be between 1 and 500")
	}
	message := connect.NewRequest(&cerebrographv1.ListEntitiesRequest{Filter: filter, Limit: uint32(request.Limit), AfterAgentKey: strings.TrimSpace(request.AfterAgentKey)}) // #nosec G115 -- bounded above.
	if err := s.auth.authorizeHeader(message.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.graph.ListEntities(ctx, message)
	if err != nil {
		return nil, graphRPCError("list entities", err)
	}
	if response.Msg.GetTenantId() != tenantID || len(response.Msg.GetEntities()) > request.Limit {
		return nil, errors.New("rust entity catalog returned an invalid tenant or bound")
	}
	page := &ports.EntityCatalogPage{TenantID: tenantID, GraphRevision: response.Msg.GetGraphRevision(), Truncated: response.Msg.GetTruncated(), NextAfterAgentKey: response.Msg.GetNextAfterAgentKey()}
	seenEntities := make(map[string]struct{}, len(response.Msg.GetEntities()))
	for _, entity := range response.Msg.GetEntities() {
		converted, err := catalogEntity(tenantID, entity)
		if err != nil {
			return nil, err
		}
		if _, exists := seenEntities[converted.URN]; exists || (filter.GetExactAgentKey() != "" && converted.URN != filter.GetExactAgentKey()) {
			return nil, errors.New("rust entity catalog returned duplicate or non-exact entities")
		}
		seenEntities[converted.URN] = struct{}{}
		page.Entities = append(page.Entities, converted)
	}
	if filter.GetExactAgentKey() != "" && len(page.Entities) > 1 {
		return nil, errors.New("rust entity catalog returned an ambiguous exact key")
	}
	pageKeys := make(map[string]struct{}, len(page.Entities))
	for _, entity := range page.Entities {
		pageKeys[entity.URN] = struct{}{}
	}
	seenCounts := make(map[string]struct{}, len(response.Msg.GetRelationCounts()))
	for _, count := range response.Msg.GetRelationCounts() {
		if count == nil || count.GetCount() == 0 || strings.TrimSpace(count.GetRelation()) == "" || strings.TrimSpace(count.GetNeighborKind()) == "" {
			return nil, errors.New("rust entity catalog returned an invalid relation count")
		}
		if _, ok := pageKeys[count.GetAgentKey()]; !ok || !cerebrourn.SameTenant(count.GetAgentKey(), tenantID) {
			return nil, errors.New("rust entity catalog returned an out-of-page relation count")
		}
		direction, err := catalogRelationDirection(count.GetDirection())
		if err != nil {
			return nil, err
		}
		countKey := count.GetAgentKey() + "\x00" + string(direction) + "\x00" + count.GetRelation() + "\x00" + count.GetNeighborKind()
		if _, exists := seenCounts[countKey]; exists {
			return nil, errors.New("rust entity catalog returned duplicate relation counts")
		}
		seenCounts[countKey] = struct{}{}
		page.RelationCounts = append(page.RelationCounts, ports.EntityRelationCount{AgentKey: count.GetAgentKey(), Direction: direction, Relation: count.GetRelation(), NeighborKind: count.GetNeighborKind(), Count: count.GetCount()})
	}
	if page.Truncated && (page.NextAfterAgentKey == "" || len(page.Entities) != request.Limit) {
		return nil, errors.New("rust entity catalog returned an invalid continuation")
	}
	return page, nil
}

func (s *QueryStore) ListVendorRegister(ctx context.Context, filter ports.VendorRegisterFilter) (*ports.VendorRegisterPage, error) {
	tenantID := strings.TrimSpace(filter.TenantID)
	if tenantID == "" {
		return nil, errors.New("vendor register tenant_id is required")
	}
	if filter.Limit < 1 || filter.Limit > 500 {
		return nil, errors.New("vendor register limit must be between 1 and 500")
	}
	runtimeIDs := make([]string, 0, len(filter.RuntimeIDs))
	for _, runtimeID := range filter.RuntimeIDs {
		if runtimeID = strings.TrimSpace(runtimeID); runtimeID != "" {
			runtimeIDs = append(runtimeIDs, runtimeID)
		}
	}
	request := connect.NewRequest(&cerebrographv1.ListVendorRegisterRequest{
		Filter: &cerebrographv1.VendorRegisterFilter{
			TenantId:               tenantID,
			ApplicationWorkspaceId: strings.TrimSpace(filter.ApplicationWorkspaceID),
			SourceId:               strings.TrimSpace(filter.SourceID),
			RuntimeIds:             runtimeIDs,
			Query:                  strings.TrimSpace(filter.Query),
			RiskLevel:              strings.TrimSpace(filter.RiskLevel),
			ReviewState:            strings.TrimSpace(filter.ReviewState),
			OwnerState:             strings.TrimSpace(filter.OwnerState),
			LifecycleState:         strings.TrimSpace(filter.LifecycleState),
			QueueOnly:              filter.QueueOnly,
		},
		Limit: uint32(filter.Limit), // #nosec G115 -- validated above.
	})
	if err := s.auth.authorizeHeader(request.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.graph.ListVendorRegister(ctx, request)
	if err != nil {
		return nil, graphRPCError("list vendor register", err)
	}
	message := response.Msg
	if message.GetTenantId() != tenantID || message.GetDataAuthority() != "rust_graph" || len(message.GetVendors()) > filter.Limit || message.GetSummary() == nil {
		return nil, errors.New("rust vendor register returned an invalid authority, tenant, or bound")
	}
	page := &ports.VendorRegisterPage{
		TenantID:      tenantID,
		GraphRevision: message.GetGraphRevision(),
		DataAuthority: message.GetDataAuthority(),
		GeneratedAt:   message.GetGeneratedAt(),
		Summary:       vendorRegisterSummary(message.GetSummary()),
		Vendors:       make([]ports.VendorRegisterRow, 0, len(message.GetVendors())),
	}
	seen := make(map[string]struct{}, len(message.GetVendors()))
	for _, vendor := range message.GetVendors() {
		if vendor == nil || strings.TrimSpace(vendor.GetUrn()) == "" || !cerebrourn.SameTenant(vendor.GetUrn(), tenantID) {
			return nil, errors.New("rust vendor register returned an invalid vendor")
		}
		if _, exists := seen[vendor.GetUrn()]; exists {
			return nil, errors.New("rust vendor register returned duplicate vendors")
		}
		seen[vendor.GetUrn()] = struct{}{}
		row := ports.VendorRegisterRow{
			VendorRegisterIdentity:   ports.VendorRegisterIdentity{URN: vendor.GetUrn(), VendorID: vendor.GetVendorId(), Name: vendor.GetName(), SourceID: vendor.GetSourceId(), RuntimeID: vendor.GetRuntimeId(), Provider: vendor.GetProvider(), Status: vendor.GetStatus(), Category: vendor.GetCategory(), WebsiteURL: vendor.GetWebsiteUrl(), ServicesProvided: vendor.GetServicesProvided(), LifecycleState: vendor.GetLifecycleState(), Owner: vendor.GetOwner(), OwnerState: vendor.GetOwnerState()},
			VendorRegisterAssessment: ports.VendorRegisterAssessment{RiskLevel: vendor.GetRiskLevel(), RiskScore: vendor.GetRiskScore(), RiskScoreLevel: vendor.GetRiskScoreLevel(), ReviewState: vendor.GetReviewState(), ReviewDueAt: vendor.GetReviewDueAt(), EvidenceFreshnessState: vendor.GetEvidenceFreshnessState(), PacketState: vendor.GetPacketState()},
			VendorRegisterSignals:    ports.VendorRegisterSignals{ContractCount: vendor.GetContractCount(), SecurityReviewCount: vendor.GetSecurityReviewCount(), QuestionnaireCount: vendor.GetQuestionnaireCount(), AssuranceDocumentCount: vendor.GetAssuranceDocumentCount(), OpenFindings: vendor.GetOpenFindings(), CriticalFindings: vendor.GetCriticalFindings(), HighFindings: vendor.GetHighFindings(), EvidenceItems: vendor.GetEvidenceItems(), RiskQueueRank: vendor.GetRiskQueueRank(), QueueReasons: append([]string{}, vendor.GetQueueReasons()...)},
			Attributes:               maps.Clone(vendor.GetAttributes()),
		}
		if vendor.GetNextActionId() != "" && vendor.GetNextActionLabel() != "" {
			row.NextActions = []ports.VendorRegisterAction{{ID: vendor.GetNextActionId(), Label: vendor.GetNextActionLabel()}}
		}
		page.Vendors = append(page.Vendors, row)
	}
	return page, nil
}

func vendorRegisterSummary(summary *cerebrographv1.VendorRegisterSummary) ports.VendorRegisterSummary {
	return ports.VendorRegisterSummary{TotalVendors: summary.GetTotalVendors(), ActiveVendors: summary.GetActiveVendors(), HighRiskVendors: summary.GetHighRiskVendors(), OwnerMissingVendors: summary.GetOwnerMissingVendors(), ReviewOverdueVendors: summary.GetReviewOverdueVendors(), ReviewDueSoonVendors: summary.GetReviewDueSoonVendors(), ReviewNotScheduled: summary.GetReviewNotScheduled(), RiskQueueVendors: summary.GetRiskQueueVendors(), StaleEvidenceVendors: summary.GetStaleEvidenceVendors(), OpenFindings: summary.GetOpenFindings(), CriticalFindings: summary.GetCriticalFindings(), HighFindings: summary.GetHighFindings(), EvidenceItems: summary.GetEvidenceItems()}
}

func (s *QueryStore) ListVendorDiscoveries(ctx context.Context, filter ports.VendorDiscoveryFilter) (*ports.VendorDiscoveryPage, error) {
	tenantID := strings.TrimSpace(filter.TenantID)
	if tenantID == "" {
		return nil, errors.New("vendor discovery tenant_id is required")
	}
	if filter.Limit < 1 || filter.Limit > 500 {
		return nil, errors.New("vendor discovery limit must be between 1 and 500")
	}
	runtimeIDs := make([]string, 0, len(filter.RuntimeIDs))
	for _, runtimeID := range filter.RuntimeIDs {
		if runtimeID = strings.TrimSpace(runtimeID); runtimeID != "" {
			runtimeIDs = append(runtimeIDs, runtimeID)
		}
	}
	request := connect.NewRequest(&cerebrographv1.ListVendorDiscoveriesRequest{
		Filter: &cerebrographv1.VendorDiscoveryFilter{
			TenantId:               tenantID,
			ApplicationWorkspaceId: strings.TrimSpace(filter.ApplicationWorkspaceID),
			SourceId:               strings.TrimSpace(filter.SourceID),
			RuntimeIds:             runtimeIDs,
			Query:                  strings.TrimSpace(filter.Query),
			SourceStatus:           strings.TrimSpace(filter.SourceStatus),
		},
		Limit: uint32(filter.Limit), // #nosec G115 -- validated above.
	})
	if err := s.auth.authorizeHeader(request.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.graph.ListVendorDiscoveries(ctx, request)
	if err != nil {
		return nil, graphRPCError("list vendor discoveries", err)
	}
	message := response.Msg
	if message.GetTenantId() != tenantID || message.GetDataAuthority() != "rust_graph" || len(message.GetDiscoveries()) > filter.Limit || message.GetSummary() == nil {
		return nil, errors.New("rust vendor discoveries returned an invalid authority, tenant, or bound")
	}
	page := &ports.VendorDiscoveryPage{
		TenantID:        tenantID,
		GraphRevision:   message.GetGraphRevision(),
		DataAuthority:   message.GetDataAuthority(),
		GeneratedAt:     message.GetGeneratedAt(),
		Summary:         vendorDiscoverySummary(message.GetSummary()),
		Discoveries:     make([]ports.VendorDiscoveryRow, 0, len(message.GetDiscoveries())),
		SourceSummaries: make([]ports.VendorDiscoverySourceSummary, 0, len(message.GetSourceSummaries())),
	}
	seen := make(map[string]struct{}, len(message.GetDiscoveries()))
	for _, discovery := range message.GetDiscoveries() {
		if discovery == nil || strings.TrimSpace(discovery.GetUrn()) == "" || !cerebrourn.SameTenant(discovery.GetUrn(), tenantID) {
			return nil, errors.New("rust vendor discoveries returned an invalid discovery")
		}
		if _, exists := seen[discovery.GetUrn()]; exists {
			return nil, errors.New("rust vendor discoveries returned duplicate discoveries")
		}
		seen[discovery.GetUrn()] = struct{}{}
		row := ports.VendorDiscoveryRow{
			URN: discovery.GetUrn(), DiscoveryID: discovery.GetDiscoveryId(), Name: discovery.GetName(), NormalizedName: discovery.GetNormalizedName(), SourceID: discovery.GetSourceId(), RuntimeID: discovery.GetRuntimeId(), Provider: discovery.GetProvider(), SourceStatus: discovery.GetSourceStatus(), DecisionState: discovery.GetDecisionState(), Category: discovery.GetCategory(), WebsiteURL: discovery.GetWebsiteUrl(), LinkedVendorURN: discovery.GetLinkedVendorUrn(), DecisionReason: discovery.GetDecisionReason(), DecisionUpdatedBy: discovery.GetDecisionUpdatedBy(), DecisionUpdatedAt: discovery.GetDecisionUpdatedAt(), Attributes: maps.Clone(discovery.GetAttributes()), SourceIDs: append([]string{}, discovery.GetSourceIds()...), ConfidenceScore: discovery.GetConfidenceScore(), DiscoveryReason: discovery.GetDiscoveryReason(), FirstObservedAt: discovery.GetFirstObservedAt(), LastObservedAt: discovery.GetLastObservedAt(), Signals: make([]ports.VendorDiscoverySignal, 0, len(discovery.GetSignals())),
		}
		for _, signal := range discovery.GetSignals() {
			if signal == nil || strings.TrimSpace(signal.GetId()) == "" || strings.TrimSpace(signal.GetLabel()) == "" {
				return nil, errors.New("rust vendor discoveries returned an invalid signal")
			}
			if signal.GetEntityUrn() != "" && !cerebrourn.SameTenant(signal.GetEntityUrn(), tenantID) {
				return nil, errors.New("rust vendor discoveries returned a cross-tenant signal")
			}
			row.Signals = append(row.Signals, ports.VendorDiscoverySignal{ID: signal.GetId(), Label: signal.GetLabel(), SourceID: signal.GetSourceId(), RuntimeID: signal.GetRuntimeId(), EntityType: signal.GetEntityType(), EntityURN: signal.GetEntityUrn(), ConfidenceScore: signal.GetConfidenceScore(), ObservedAt: signal.GetObservedAt(), Reason: signal.GetReason(), Attributes: maps.Clone(signal.GetAttributes())})
		}
		page.Discoveries = append(page.Discoveries, row)
	}
	for _, summary := range message.GetSourceSummaries() {
		if summary == nil || strings.TrimSpace(summary.GetSourceId()) == "" {
			return nil, errors.New("rust vendor discoveries returned an invalid source summary")
		}
		page.SourceSummaries = append(page.SourceSummaries, ports.VendorDiscoverySourceSummary{SourceID: summary.GetSourceId(), Provider: summary.GetProvider(), RuntimeID: summary.GetRuntimeId(), Status: summary.GetStatus(), Freshness: summary.GetFreshness(), Total: summary.GetTotal(), Discovered: summary.GetDiscovered(), Approved: summary.GetApproved(), Rejected: summary.GetRejected(), Ignored: summary.GetIgnored(), Linked: summary.GetLinked(), Failed: summary.GetFailed(), Stale: summary.GetStale(), CursorPending: summary.GetCursorPending(), SyncLagSeconds: summary.GetSyncLagSeconds(), LastError: summary.GetLastError(), LastSyncedAt: summary.GetLastSyncedAt()})
	}
	return page, nil
}

func vendorDiscoverySummary(summary *cerebrographv1.VendorDiscoverySummary) ports.VendorDiscoverySummary {
	return ports.VendorDiscoverySummary{TotalDiscoveries: summary.GetTotalDiscoveries(), Discovered: summary.GetDiscovered(), Approved: summary.GetApproved(), Rejected: summary.GetRejected(), Ignored: summary.GetIgnored(), Linked: summary.GetLinked(), SourceCount: summary.GetSourceCount(), EvidenceSignals: summary.GetEvidenceSignals()}
}

func (s *QueryStore) CountEntityKinds(ctx context.Context, request ports.EntityKindCountRequest) (*ports.EntityKindCountPage, error) {
	filter, tenantID, err := entityCatalogFilter(request.Filter)
	if err != nil {
		return nil, err
	}
	if request.Limit < 1 || request.Limit > 500 {
		return nil, errors.New("entity kind count limit must be between 1 and 500")
	}
	message := connect.NewRequest(&cerebrographv1.CountEntityKindsRequest{Filter: filter, Limit: uint32(request.Limit), AfterEntityKind: strings.TrimSpace(request.AfterEntityKind)}) // #nosec G115 -- bounded above.
	if err := s.auth.authorizeHeader(message.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.graph.CountEntityKinds(ctx, message)
	if err != nil {
		return nil, graphRPCError("count entity kinds", err)
	}
	if response.Msg.GetTenantId() != tenantID || len(response.Msg.GetCounts()) > request.Limit {
		return nil, errors.New("rust entity kind counts returned an invalid tenant or bound")
	}
	page := &ports.EntityKindCountPage{TenantID: tenantID, GraphRevision: response.Msg.GetGraphRevision(), Truncated: response.Msg.GetTruncated(), NextAfterEntityKind: response.Msg.GetNextAfterEntityKind()}
	for _, count := range response.Msg.GetCounts() {
		if count == nil || strings.TrimSpace(count.GetEntityKind()) == "" {
			return nil, errors.New("rust entity kind counts returned an invalid kind")
		}
		page.Counts = append(page.Counts, ports.EntityKindCount{EntityKind: count.GetEntityKind(), Count: count.GetCount()})
	}
	if page.Truncated && (page.NextAfterEntityKind == "" || len(page.Counts) != request.Limit) {
		return nil, errors.New("rust entity kind counts returned an invalid continuation")
	}
	return page, nil
}

func (s *QueryStore) CountRelations(ctx context.Context, request ports.RelationCountRequest) (*ports.RelationCountPage, error) {
	tenantID := strings.TrimSpace(request.TenantID)
	if tenantID == "" {
		return nil, errors.New("relation count tenant_id is required")
	}
	if request.Limit < 1 || request.Limit > 500 {
		return nil, errors.New("relation count limit must be between 1 and 500")
	}
	message := connect.NewRequest(&cerebrographv1.CountRelationsRequest{
		TenantId:              tenantID,
		Limit:                 uint32(request.Limit), // #nosec G115 -- validated above to 1..500.
		AfterRelation:         strings.TrimSpace(request.AfterRelation),
		ExpectedGraphRevision: request.ExpectedRevision,
	})
	if err := s.auth.authorizeHeader(message.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.graph.CountRelations(ctx, message)
	if err != nil {
		return nil, graphRPCError("count relations", err)
	}
	if response.Msg.GetTenantId() != tenantID || len(response.Msg.GetCounts()) > request.Limit {
		return nil, errors.New("rust relation counts returned an invalid tenant or bound")
	}
	page := &ports.RelationCountPage{
		TenantID:          tenantID,
		GraphRevision:     response.Msg.GetGraphRevision(),
		Truncated:         response.Msg.GetTruncated(),
		NextAfterRelation: response.Msg.GetNextAfterRelation(),
	}
	for _, count := range response.Msg.GetCounts() {
		if count == nil || strings.TrimSpace(count.GetRelation()) == "" {
			return nil, errors.New("rust relation counts returned an invalid relation")
		}
		page.Counts = append(page.Counts, ports.RelationCount{Relation: count.GetRelation(), Count: count.GetCount()})
	}
	if page.Truncated && (page.NextAfterRelation == "" || len(page.Counts) != request.Limit) {
		return nil, errors.New("rust relation counts returned an invalid continuation")
	}
	return page, nil
}

func (s *QueryStore) ListPersonAccessPaths(ctx context.Context, request ports.PersonAccessPathRequest) (*ports.PersonAccessPathResult, error) {
	tenantID := strings.TrimSpace(request.TenantID)
	if tenantID == "" {
		return nil, errors.New("person access tenant_id is required")
	}
	if request.Limit < 1 || request.Limit > 100 {
		return nil, errors.New("person access limit must be between 1 and 100")
	}
	if request.Depth < 1 || request.Depth > 4 {
		return nil, errors.New("person access depth must be between 1 and 4")
	}
	personURN := strings.TrimSpace(request.PersonURN)
	personQuery := strings.ToLower(strings.TrimSpace(request.PersonQuery))
	if personURN == "" && personQuery == "" {
		return nil, errors.New("person access person_urn or person_query is required")
	}
	if personURN != "" && !cerebrourn.SameTenant(personURN, tenantID) {
		return nil, errors.New("person access person_urn must match tenant_id")
	}
	message := connect.NewRequest(&cerebrographv1.ListPersonAccessPathsRequest{
		TenantId:              tenantID,
		PersonUrn:             personURN,
		PersonQuery:           personQuery,
		Limit:                 uint32(request.Limit), // #nosec G115 -- validated above to 1..100.
		MaxDepth:              uint32(request.Depth), // #nosec G115 -- validated above to 1..4.
		ExpectedGraphRevision: request.ExpectedRevision,
	})
	if err := s.auth.authorizeHeader(message.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.graph.ListPersonAccessPaths(ctx, message)
	if err != nil {
		return nil, graphRPCError("list person access paths", err)
	}
	if response.Msg.GetTenantId() != tenantID || len(response.Msg.GetPaths()) > request.Limit {
		return nil, errors.New("rust person access returned an invalid tenant or bound")
	}
	result := &ports.PersonAccessPathResult{
		TenantID:      tenantID,
		GraphRevision: response.Msg.GetGraphRevision(),
		Truncated:     response.Msg.GetTruncated(),
	}
	for _, path := range response.Msg.GetPaths() {
		if path == nil || len(path.GetRelationChain()) == 0 || len(path.GetRelationChain()) > request.Depth {
			return nil, errors.New("rust person access returned an invalid path")
		}
		person, err := catalogEntity(tenantID, path.GetPerson())
		if err != nil {
			return nil, err
		}
		identity, err := catalogEntity(tenantID, path.GetIdentity())
		if err != nil {
			return nil, err
		}
		principal, err := catalogEntity(tenantID, path.GetPrincipal())
		if err != nil {
			return nil, err
		}
		accessTarget, err := catalogEntity(tenantID, path.GetAccessTarget())
		if err != nil {
			return nil, err
		}
		if person.EntityType != "person" {
			return nil, errors.New("rust person access returned a non-person subject")
		}
		result.Paths = append(result.Paths, ports.PersonAccessPath{
			Person:        person,
			Identity:      identity,
			Principal:     principal,
			AccessTarget:  accessTarget,
			RelationChain: append([]string(nil), path.GetRelationChain()...),
		})
	}
	if result.Truncated && len(result.Paths) != request.Limit {
		return nil, errors.New("rust person access returned an invalid truncation")
	}
	return result, nil
}

func (s *QueryStore) ListEffectiveAccessPaths(ctx context.Context, request ports.EffectiveAccessPathRequest) (*ports.EffectiveAccessPathResult, error) {
	tenantID := strings.TrimSpace(request.TenantID)
	if tenantID == "" {
		return nil, errors.New("effective access tenant_id is required")
	}
	if request.Limit < 1 || request.Limit > 100 {
		return nil, errors.New("effective access limit must be between 1 and 100")
	}
	if strings.TrimSpace(request.IdentityURN) == "" && strings.TrimSpace(request.IdentityQuery) == "" {
		return nil, errors.New("effective access identity selector is required")
	}
	for name, urn := range map[string]string{
		"identity_urn":    request.IdentityURN,
		"application_urn": request.ApplicationURN,
		"capability_urn":  request.CapabilityURN,
	} {
		if urn = strings.TrimSpace(urn); urn != "" && !cerebrourn.SameTenant(urn, tenantID) {
			return nil, fmt.Errorf("effective access %s must match tenant_id", name)
		}
	}
	message := connect.NewRequest(&cerebrographv1.ListEffectiveAccessPathsRequest{
		TenantId:              tenantID,
		IdentityUrn:           strings.TrimSpace(request.IdentityURN),
		IdentityQuery:         strings.ToLower(strings.TrimSpace(request.IdentityQuery)),
		ApplicationUrn:        strings.TrimSpace(request.ApplicationURN),
		CapabilityUrn:         strings.TrimSpace(request.CapabilityURN),
		CapabilityId:          strings.TrimSpace(request.CapabilityID),
		Limit:                 uint32(request.Limit), // #nosec G115 -- validated above to 1..100.
		ExpectedGraphRevision: request.ExpectedRevision,
	})
	if err := s.auth.authorizeHeader(message.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.graph.ListEffectiveAccessPaths(ctx, message)
	if err != nil {
		return nil, graphRPCError("list effective access paths", err)
	}
	if response.Msg.GetTenantId() != tenantID || len(response.Msg.GetPaths()) > request.Limit {
		return nil, errors.New("rust effective access returned an invalid tenant or bound")
	}
	result := &ports.EffectiveAccessPathResult{
		TenantID:      tenantID,
		GraphRevision: response.Msg.GetGraphRevision(),
		Truncated:     response.Msg.GetTruncated(),
	}
	for _, path := range response.Msg.GetPaths() {
		if path == nil || len(path.GetRelationChain()) == 0 || len(path.GetRelationChain()) != len(path.GetEdges()) || len(path.GetIdentityRelationChain()) != len(path.GetIdentityEdges()) {
			return nil, errors.New("rust effective access returned an invalid path")
		}
		identity, err := catalogEntity(tenantID, path.GetIdentity())
		if err != nil {
			return nil, err
		}
		principal, err := catalogEntity(tenantID, path.GetPrincipal())
		if err != nil {
			return nil, err
		}
		accessTarget, err := catalogEntity(tenantID, path.GetAccessTarget())
		if err != nil {
			return nil, err
		}
		entitlement, err := catalogEntity(tenantID, path.GetEntitlement())
		if err != nil {
			return nil, err
		}
		capability, err := catalogEntity(tenantID, path.GetCapability())
		if err != nil {
			return nil, err
		}
		converted := ports.EffectiveAccessPath{
			Identity:              identity,
			Principal:             principal,
			AccessTarget:          accessTarget,
			Entitlement:           entitlement,
			Capability:            capability,
			AssignmentKind:        strings.TrimSpace(path.GetAssignmentKind()),
			IdentityRelationChain: append([]string(nil), path.GetIdentityRelationChain()...),
			RelationChain:         append([]string(nil), path.GetRelationChain()...),
		}
		if mediator := path.GetMediator(); mediator != nil {
			value, err := catalogEntity(tenantID, mediator)
			if err != nil {
				return nil, err
			}
			converted.Mediator = &value
		}
		for _, edge := range path.GetIdentityEdges() {
			value, err := effectiveAccessEdge(tenantID, edge)
			if err != nil {
				return nil, err
			}
			converted.IdentityEdges = append(converted.IdentityEdges, value)
		}
		for _, edge := range path.GetEdges() {
			value, err := effectiveAccessEdge(tenantID, edge)
			if err != nil {
				return nil, err
			}
			converted.Edges = append(converted.Edges, value)
		}
		result.Paths = append(result.Paths, converted)
	}
	if result.Truncated && len(result.Paths) != request.Limit {
		return nil, errors.New("rust effective access returned an invalid truncation")
	}
	return result, nil
}

func effectiveAccessEdge(tenantID string, edge *cerebrographv1.EffectiveAccessPathEdge) (ports.EffectiveAccessPathEdge, error) {
	if edge == nil || strings.TrimSpace(edge.GetRelation()) == "" {
		return ports.EffectiveAccessPathEdge{}, errors.New("rust effective access returned an invalid edge")
	}
	from, err := catalogEntity(tenantID, edge.GetFrom())
	if err != nil {
		return ports.EffectiveAccessPathEdge{}, err
	}
	to, err := catalogEntity(tenantID, edge.GetTo())
	if err != nil {
		return ports.EffectiveAccessPathEdge{}, err
	}
	return ports.EffectiveAccessPathEdge{
		From:           from,
		Relation:       strings.TrimSpace(edge.GetRelation()),
		To:             to,
		SourceID:       strings.TrimSpace(edge.GetSourceId()),
		RuntimeID:      strings.TrimSpace(edge.GetRuntimeId()),
		AttributesJSON: edge.GetAttributesJson(),
	}, nil
}

func (s *QueryStore) ListCloudAttackPaths(ctx context.Context, request ports.CloudAttackPathRequest) (*ports.CloudAttackPathResult, error) {
	tenantID := strings.TrimSpace(request.TenantID)
	if tenantID == "" {
		return nil, errors.New("cloud attack path tenant_id is required")
	}
	if request.Limit < 1 || request.Limit > 100 {
		return nil, errors.New("cloud attack path limit must be between 1 and 100")
	}
	if request.Depth < 1 || request.Depth > 6 {
		return nil, errors.New("cloud attack path depth must be between 1 and 6")
	}
	message := connect.NewRequest(&cerebrographv1.ListCloudAttackPathsRequest{
		TenantId:              tenantID,
		AccountId:             strings.TrimSpace(request.AccountID),
		RuntimeId:             strings.TrimSpace(request.RuntimeID),
		RequireAssertionProof: request.RequireAssertionProof,
		Limit:                 uint32(request.Limit), // #nosec G115 -- validated above to 1..100.
		MaxDepth:              uint32(request.Depth), // #nosec G115 -- validated above to 1..6.
		ExpectedGraphRevision: request.ExpectedRevision,
		AssetUrn:              strings.TrimSpace(request.Pivots.AssetURN),
		PrincipalUrn:          strings.TrimSpace(request.Pivots.PrincipalURN),
		VulnerabilityId:       strings.TrimSpace(request.Pivots.VulnerabilityID),
		PackageName:           strings.TrimSpace(request.Pivots.PackageName),
		Region:                strings.TrimSpace(request.Pivots.Region),
		Repository:            strings.TrimSpace(request.Pivots.Repository),
		EntryEntityType:       strings.TrimSpace(request.Pivots.EntryEntityType),
		VulnerableOnly:        request.Pivots.VulnerableOnly,
		ExploitableOnly:       request.Pivots.ExploitableOnly,
	})
	if err := s.auth.authorizeHeader(message.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.graph.ListCloudAttackPaths(ctx, message)
	if err != nil {
		return nil, graphRPCError("list cloud attack paths", err)
	}
	if response.Msg.GetTenantId() != tenantID || len(response.Msg.GetPaths()) > request.Limit {
		return nil, errors.New("rust cloud attack paths returned an invalid tenant or bound")
	}
	result := &ports.CloudAttackPathResult{
		TenantID:      tenantID,
		GraphRevision: response.Msg.GetGraphRevision(),
		Counts: ports.CloudAttackPathCounts{
			Paths:                response.Msg.GetCounts().GetPaths(),
			ExposedResources:     response.Msg.GetCounts().GetExposedResources(),
			PrivilegedPrincipals: response.Msg.GetCounts().GetPrivilegedPrincipals(),
			CloudAccounts:        response.Msg.GetCounts().GetCloudAccounts(),
		},
		Truncated: response.Msg.GetTruncated(),
	}
	for _, path := range response.Msg.GetPaths() {
		converted := cloudAttackPathFromProto(path)
		if converted.PublicPrincipal.URN == "" || converted.ExposedResource.URN == "" || converted.CloudAccount.URN == "" || converted.Principal.URN == "" || converted.Permission.URN == "" {
			return nil, errors.New("rust cloud attack paths returned an invalid path")
		}
		result.Paths = append(result.Paths, converted)
	}
	if result.Truncated && len(result.Paths) != request.Limit {
		return nil, errors.New("rust cloud attack paths returned an invalid truncation")
	}
	return result, nil
}

func (s *QueryStore) ListCrownJewelPaths(ctx context.Context, request ports.CrownJewelPathRequest) (*ports.CrownJewelPathResult, error) {
	tenantID := strings.TrimSpace(request.TenantID)
	if tenantID == "" {
		return nil, errors.New("crown jewel path tenant_id is required")
	}
	if request.Limit < 1 || request.Limit > ports.MaxCypherQueryRows {
		return nil, fmt.Errorf("crown jewel path limit must be between 1 and %d", ports.MaxCypherQueryRows)
	}
	if request.SeedLimit < 1 || request.SeedLimit > 100 {
		return nil, errors.New("crown jewel path seed limit must be between 1 and 100")
	}
	if request.Depth < 1 || request.Depth > 3 {
		return nil, errors.New("crown jewel path depth must be between 1 and 3")
	}
	message := connect.NewRequest(&cerebrographv1.ListCrownJewelPathsRequest{
		TenantId:              tenantID,
		AccountId:             strings.TrimSpace(request.AccountID),
		EntityKind:            strings.TrimSpace(request.EntityType),
		Limit:                 uint32(request.Limit),     // #nosec G115 -- validated above to 1..3000.
		SeedLimit:             uint32(request.SeedLimit), // #nosec G115 -- validated above to 1..100.
		MaxDepth:              uint32(request.Depth),     // #nosec G115 -- validated above to 1..3.
		ExpectedGraphRevision: request.ExpectedRevision,
	})
	if err := s.auth.authorizeHeader(message.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.graph.ListCrownJewelPaths(ctx, message)
	if err != nil {
		return nil, graphRPCError("list crown jewel paths", err)
	}
	if response.Msg.GetTenantId() != tenantID || len(response.Msg.GetSeeds()) > request.SeedLimit || len(response.Msg.GetPaths()) > request.Limit {
		return nil, errors.New("rust crown jewel paths returned an invalid tenant or bound")
	}
	result := &ports.CrownJewelPathResult{
		TenantID:      tenantID,
		GraphRevision: response.Msg.GetGraphRevision(),
		Truncated:     response.Msg.GetTruncated(),
	}
	entities := make(map[string]ports.CatalogEntity, len(response.Msg.GetSeeds()))
	seedURNs := make(map[string]struct{}, len(response.Msg.GetSeeds()))
	for _, seed := range response.Msg.GetSeeds() {
		converted, convertErr := catalogEntity(tenantID, seed)
		if convertErr != nil {
			return nil, fmt.Errorf("rust crown jewel paths returned an invalid seed: %w", convertErr)
		}
		if registerErr := registerCrownJewelEntity(entities, converted); registerErr != nil {
			return nil, registerErr
		}
		seedURNs[converted.URN] = struct{}{}
		result.Seeds = append(result.Seeds, converted)
	}
	for _, path := range response.Msg.GetPaths() {
		converted, convertErr := crownJewelPathFromProto(tenantID, request.Depth, path)
		if convertErr != nil {
			return nil, convertErr
		}
		if _, ok := seedURNs[converted.Seed.URN]; !ok {
			return nil, errors.New("rust crown jewel path returned an unknown seed")
		}
		if registerErr := registerCrownJewelEntity(entities, converted.Seed); registerErr != nil {
			return nil, registerErr
		}
		for _, node := range converted.Nodes {
			if registerErr := registerCrownJewelEntity(entities, node); registerErr != nil {
				return nil, registerErr
			}
		}
		result.Paths = append(result.Paths, converted)
	}
	if result.Truncated && len(result.Paths) != request.Limit {
		return nil, errors.New("rust crown jewel paths returned an invalid truncation")
	}
	return result, nil
}

// RunFindingGraphRule executes one server-registered rule without accepting
// Cypher from the Go caller.
func (s *QueryStore) RunFindingGraphRule(ctx context.Context, request ports.FindingGraphRuleRequest) (*ports.FindingGraphRuleResult, error) {
	tenantID := strings.TrimSpace(request.TenantID)
	ruleID := strings.TrimSpace(request.RuleID)
	if tenantID == "" || ruleID == "" {
		return nil, errors.New("finding graph rule tenant_id and rule_id are required")
	}
	if request.RowLimit < 1 || request.RowLimit > ports.MaxCypherQueryRows {
		return nil, fmt.Errorf("finding graph rule row limit must be between 1 and %d", ports.MaxCypherQueryRows)
	}
	params := maps.Clone(request.Params)
	if params == nil {
		params = map[string]any{}
	}
	delete(params, "tenant_id")
	delete(params, "row_limit")
	parametersJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("encode finding graph rule parameters: %w", err)
	}
	message := connect.NewRequest(&cerebrographv1.RunFindingGraphRuleRequest{
		TenantId:       tenantID,
		RuntimeId:      strings.TrimSpace(request.RuntimeID),
		RuleId:         ruleID,
		RowLimit:       uint32(request.RowLimit), // #nosec G115 -- validated above to 1..3000.
		ParametersJson: parametersJSON,
	})
	if err := s.auth.authorizeHeader(message.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.graph.RunFindingGraphRule(ctx, message)
	if err != nil {
		return nil, graphRPCError("run finding graph rule", err)
	}
	if response.Msg.GetTenantId() != tenantID || response.Msg.GetRuleId() != ruleID || len(response.Msg.GetRowsJson()) > request.RowLimit {
		return nil, errors.New("rust finding graph rule returned an invalid tenant, rule, or bound")
	}
	result := &ports.FindingGraphRuleResult{Truncated: response.Msg.GetTruncated()}
	for _, encoded := range response.Msg.GetRowsJson() {
		decoder := json.NewDecoder(bytes.NewReader(encoded))
		decoder.UseNumber()
		values := map[string]any{}
		if err := decoder.Decode(&values); err != nil {
			return nil, fmt.Errorf("decode finding graph rule row: %w", err)
		}
		result.Rows = append(result.Rows, ports.CypherRow{Values: values})
	}
	if result.Truncated && len(result.Rows) != request.RowLimit {
		return nil, errors.New("rust finding graph rule returned an invalid truncation")
	}
	return result, nil
}

func registerCrownJewelEntity(entities map[string]ports.CatalogEntity, entity ports.CatalogEntity) error {
	existing, ok := entities[entity.URN]
	if !ok {
		entities[entity.URN] = entity
		return nil
	}
	if existing.TenantID != entity.TenantID || existing.EntityType != entity.EntityType || existing.Label != entity.Label || existing.SourceID != entity.SourceID || existing.RuntimeID != entity.RuntimeID || !maps.Equal(existing.Attributes, entity.Attributes) {
		return errors.New("rust crown jewel paths returned conflicting duplicate entity identities")
	}
	return nil
}

func crownJewelPathFromProto(tenantID string, depth int, path *cerebrographv1.CrownJewelPath) (ports.CrownJewelPath, error) {
	if path == nil || len(path.GetNodes()) < 2 || len(path.GetNodes()) > depth+1 || len(path.GetRelations()) != len(path.GetNodes())-1 {
		return ports.CrownJewelPath{}, errors.New("rust crown jewel paths returned an invalid path shape")
	}
	seed, err := catalogEntity(tenantID, path.GetSeed())
	if err != nil {
		return ports.CrownJewelPath{}, fmt.Errorf("rust crown jewel paths returned an invalid path seed: %w", err)
	}
	converted := ports.CrownJewelPath{Seed: seed}
	for _, node := range path.GetNodes() {
		entity, convertErr := catalogEntity(tenantID, node)
		if convertErr != nil {
			return ports.CrownJewelPath{}, fmt.Errorf("rust crown jewel paths returned an invalid path node: %w", convertErr)
		}
		converted.Nodes = append(converted.Nodes, entity)
	}
	if converted.Nodes[0].URN != converted.Seed.URN {
		return ports.CrownJewelPath{}, errors.New("rust crown jewel path does not begin at its seed")
	}
	for _, relation := range path.GetRelations() {
		relation = strings.TrimSpace(relation)
		if relation == "" {
			return ports.CrownJewelPath{}, errors.New("rust crown jewel path returned a blank relation")
		}
		converted.Relations = append(converted.Relations, relation)
	}
	return converted, nil
}

func (s *QueryStore) ListEntityRelations(ctx context.Context, request ports.EntityRelationPageRequest) (*ports.EntityRelationPage, error) {
	tenantID := strings.TrimSpace(request.TenantID)
	if tenantID == "" {
		return nil, errors.New("entity relation tenant_id is required")
	}
	if request.Limit < 1 || request.Limit > 500 {
		return nil, errors.New("entity relation limit must be between 1 and 500")
	}
	directions := make([]cerebrographv1.EntityRelationDirection, 0, len(request.Directions))
	for _, direction := range request.Directions {
		switch direction {
		case ports.EntityRelationIncoming:
			directions = append(directions, cerebrographv1.EntityRelationDirection_ENTITY_RELATION_DIRECTION_INCOMING)
		case ports.EntityRelationOutgoing:
			directions = append(directions, cerebrographv1.EntityRelationDirection_ENTITY_RELATION_DIRECTION_OUTGOING)
		default:
			return nil, errors.New("entity relation direction is invalid")
		}
	}
	afterDirection := cerebrographv1.EntityRelationDirection_ENTITY_RELATION_DIRECTION_UNSPECIFIED
	switch request.AfterDirection {
	case ports.EntityRelationIncoming:
		afterDirection = cerebrographv1.EntityRelationDirection_ENTITY_RELATION_DIRECTION_INCOMING
	case ports.EntityRelationOutgoing:
		afterDirection = cerebrographv1.EntityRelationDirection_ENTITY_RELATION_DIRECTION_OUTGOING
	case "":
	default:
		return nil, errors.New("entity relation continuation direction is invalid")
	}
	message := connect.NewRequest(&cerebrographv1.ListEntityRelationsRequest{TenantId: tenantID, AgentKey: strings.TrimSpace(request.AgentKey), Directions: directions, Relations: append([]string(nil), request.Relations...), NeighborKinds: append([]string(nil), request.NeighborKinds...), NeighborAgentKeys: append([]string(nil), request.NeighborAgentKeys...), NeighborApplicationWorkspaceId: strings.TrimSpace(request.NeighborApplicationWorkspaceID), Limit: uint32(request.Limit), AfterAgentKey: strings.TrimSpace(request.AfterAgentKey), ExpectedGraphRevision: request.ExpectedRevision, AfterRelation: strings.TrimSpace(request.AfterRelation), AfterDirection: afterDirection}) // #nosec G115 -- bounded above.
	if err := s.auth.authorizeHeader(message.Header(), tenantID); err != nil {
		return nil, err
	}
	response, err := s.graph.ListEntityRelations(ctx, message)
	if err != nil {
		return nil, graphRPCError("list entity relations", err)
	}
	if response.Msg.GetTenantId() != tenantID || len(response.Msg.GetRelations()) > request.Limit {
		return nil, errors.New("rust entity relations returned an invalid tenant or bound")
	}
	page := &ports.EntityRelationPage{TenantID: tenantID, GraphRevision: response.Msg.GetGraphRevision(), Truncated: response.Msg.GetTruncated(), NextAfterAgentKey: response.Msg.GetNextAfterAgentKey(), NextAfterRelation: response.Msg.GetNextAfterRelation()}
	for _, relation := range response.Msg.GetRelations() {
		if relation == nil || strings.TrimSpace(relation.GetRelation()) == "" {
			return nil, errors.New("rust entity relations returned an invalid relation")
		}
		entity, err := catalogEntity(tenantID, relation.GetEntity())
		if err != nil {
			return nil, err
		}
		direction := ports.EntityRelationDirection("")
		switch relation.GetDirection() {
		case cerebrographv1.EntityRelationDirection_ENTITY_RELATION_DIRECTION_INCOMING:
			direction = ports.EntityRelationIncoming
		case cerebrographv1.EntityRelationDirection_ENTITY_RELATION_DIRECTION_OUTGOING:
			direction = ports.EntityRelationOutgoing
		default:
			return nil, errors.New("rust entity relations returned an invalid direction")
		}
		page.Relations = append(page.Relations, ports.EntityCatalogRelation{Direction: direction, Relation: relation.GetRelation(), Entity: entity, SourceID: relation.GetSourceId(), AttributesJSON: relation.GetAttributesJson()})
	}
	switch response.Msg.GetNextAfterDirection() {
	case cerebrographv1.EntityRelationDirection_ENTITY_RELATION_DIRECTION_INCOMING:
		page.NextAfterDirection = ports.EntityRelationIncoming
	case cerebrographv1.EntityRelationDirection_ENTITY_RELATION_DIRECTION_OUTGOING:
		page.NextAfterDirection = ports.EntityRelationOutgoing
	}
	if page.Truncated && (page.NextAfterAgentKey == "" || page.NextAfterRelation == "" || page.NextAfterDirection == "" || len(page.Relations) != request.Limit) {
		return nil, errors.New("rust entity relations returned an invalid continuation")
	}
	return page, nil
}

func (s *QueryStore) GetComplianceImpactFact(ctx context.Context, tenantID string, requested ports.ComplianceImpactRevisionRef) (ports.ComplianceImpactDomainFact, error) {
	tenantID = strings.TrimSpace(tenantID)
	agentKey, err := complianceImpactRevisionKey(tenantID, requested)
	if err != nil {
		return ports.ComplianceImpactDomainFact{}, err
	}
	message := connect.NewRequest(&cerebrographv1.GetComplianceImpactFactRequest{TenantId: tenantID, AgentKey: agentKey})
	if err := s.auth.authorizeHeader(message.Header(), tenantID); err != nil {
		return ports.ComplianceImpactDomainFact{}, err
	}
	response, err := s.graph.GetComplianceImpactFact(ctx, message)
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return ports.ComplianceImpactDomainFact{}, ports.ErrComplianceImpactRevisionNotFound
		}
		if connect.CodeOf(err) == connect.CodeFailedPrecondition {
			return ports.ComplianceImpactDomainFact{}, fmt.Errorf("%w: %s", ports.ErrComplianceImpactInvalidProjection, err.Error())
		}
		return ports.ComplianceImpactDomainFact{}, graphRPCError("get compliance impact fact", err)
	}
	if response.Msg.GetTenantId() != tenantID || response.Msg.GetFact() == nil || response.Msg.GetDependencyCount() > 2999 || len(response.Msg.GetDependencies()) != int(response.Msg.GetDependencyCount()) {
		return ports.ComplianceImpactDomainFact{}, fmt.Errorf("%w: invalid count or tenant", ports.ErrComplianceImpactInvalidProjection)
	}
	fact, err := complianceImpactRevisionFromProto(tenantID, response.Msg.GetFact())
	if err != nil || productEntityKey(response.Msg.GetFact()) != agentKey {
		return ports.ComplianceImpactDomainFact{}, fmt.Errorf("%w: different exact revision", ports.ErrComplianceImpactInvalidProjection)
	}
	result := ports.ComplianceImpactDomainFact{Revision: fact, Dependencies: make([]ports.ComplianceImpactDependencyRef, 0, response.Msg.GetDependencyCount())}
	seen := make(map[string]struct{}, response.Msg.GetDependencyCount())
	lastOrderKey := ""
	for _, dependency := range response.Msg.GetDependencies() {
		if dependency == nil || strings.TrimSpace(dependency.GetRelation()) == "" {
			return ports.ComplianceImpactDomainFact{}, fmt.Errorf("%w: invalid dependency", ports.ErrComplianceImpactInvalidProjection)
		}
		revision, err := complianceImpactRevisionFromProto(tenantID, dependency.GetEntity())
		if err != nil {
			return ports.ComplianceImpactDomainFact{}, err
		}
		relation := strings.TrimSpace(dependency.GetRelation())
		identity := revision.AgentKey + "\x00" + relation
		if _, duplicate := seen[identity]; duplicate {
			return ports.ComplianceImpactDomainFact{}, fmt.Errorf("%w: duplicate dependency", ports.ErrComplianceImpactInvalidProjection)
		}
		if lastOrderKey != "" && identity <= lastOrderKey {
			return ports.ComplianceImpactDomainFact{}, fmt.Errorf("%w: dependencies are not strictly ordered", ports.ErrComplianceImpactInvalidProjection)
		}
		seen[identity] = struct{}{}
		lastOrderKey = identity
		result.Dependencies = append(result.Dependencies, ports.ComplianceImpactDependencyRef{Revision: revision, Relation: relation})
	}
	return result, nil
}

func (s *QueryStore) ListComplianceImpactDependents(ctx context.Context, request ports.ComplianceImpactDependentRequest) (ports.ComplianceImpactDependentPage, error) {
	tenantID := strings.TrimSpace(request.TenantID)
	dependencyKey, err := complianceImpactRevisionKey(tenantID, request.Dependency)
	if err != nil {
		return ports.ComplianceImpactDependentPage{}, err
	}
	afterKey := request.AfterCursor
	if afterKey != "" {
		if err := complianceintegration.ValidateImpactRevisionURN(tenantID, afterKey); err != nil {
			return ports.ComplianceImpactDependentPage{}, fmt.Errorf("compliance impact after key: %w", err)
		}
	}
	if request.Limit == 0 || request.Limit >= ports.MaxCypherQueryRows {
		return ports.ComplianceImpactDependentPage{}, fmt.Errorf("%w: dependent limit must be between 1 and 2999", ports.ErrComplianceImpactInvalidProjection)
	}
	message := connect.NewRequest(&cerebrographv1.ListComplianceImpactDependentsRequest{TenantId: tenantID, DependencyAgentKey: dependencyKey, AfterAgentKey: afterKey, Limit: request.Limit})
	if err := s.auth.authorizeHeader(message.Header(), tenantID); err != nil {
		return ports.ComplianceImpactDependentPage{}, err
	}
	response, err := s.graph.ListComplianceImpactDependents(ctx, message)
	if err != nil {
		if connect.CodeOf(err) == connect.CodeFailedPrecondition {
			return ports.ComplianceImpactDependentPage{}, fmt.Errorf("%w: %s", ports.ErrComplianceImpactInvalidProjection, err.Error())
		}
		return ports.ComplianceImpactDependentPage{}, graphRPCError("list compliance impact dependents", err)
	}
	if response.Msg.GetTenantId() != tenantID || len(response.Msg.GetDependents()) > int(request.Limit) {
		return ports.ComplianceImpactDependentPage{}, fmt.Errorf("%w: invalid tenant or bound", ports.ErrComplianceImpactInvalidProjection)
	}
	page := ports.ComplianceImpactDependentPage{Complete: !response.Msg.GetTruncated(), NextCursor: response.Msg.GetNextAfterAgentKey()}
	lastKey := afterKey
	for _, entity := range response.Msg.GetDependents() {
		revision, err := complianceImpactRevisionFromProto(tenantID, entity)
		if err != nil {
			return ports.ComplianceImpactDependentPage{}, err
		}
		key := productEntityKey(entity)
		if key <= lastKey {
			return ports.ComplianceImpactDependentPage{}, fmt.Errorf("%w: dependent cursor is not strictly monotonic", ports.ErrComplianceImpactInvalidProjection)
		}
		lastKey = key
		page.Dependents = append(page.Dependents, revision)
	}
	if response.Msg.GetTruncated() {
		if len(page.Dependents) != int(request.Limit) || page.NextCursor == "" || page.NextCursor != lastKey {
			return ports.ComplianceImpactDependentPage{}, fmt.Errorf("%w: invalid continuation", ports.ErrComplianceImpactInvalidProjection)
		}
	} else if page.NextCursor != "" {
		return ports.ComplianceImpactDependentPage{}, fmt.Errorf("%w: unexpected continuation", ports.ErrComplianceImpactInvalidProjection)
	}
	return page, nil
}

func complianceImpactRevisionKey(tenantID string, ref ports.ComplianceImpactRevisionRef) (string, error) {
	revision, err := complianceintegration.AdaptRevisionRef(ref.TenantID, ref.Domain, complianceintegration.FactKind(ref.Kind), compliance.RevisionRef{
		ID: ref.ID, RevisionID: ref.RevisionID, Version: ref.Version,
		ContentDigest: compliance.ContentDigest(ref.ContentDigest), LastModified: ref.LastModified,
	})
	if err != nil || revision.TenantID() != tenantID {
		return "", fmt.Errorf("%w: invalid requested revision", ports.ErrComplianceImpactInvalidProjection)
	}
	key, err := revision.ImpactRevisionURN()
	if err != nil || (ref.AgentKey != "" && ref.AgentKey != key) {
		return "", fmt.Errorf("%w: requested revision key does not match metadata", ports.ErrComplianceImpactInvalidProjection)
	}
	return key, nil
}

func complianceImpactRevisionFromProto(tenantID string, entity *cerebrographv1.GraphEntity) (ports.ComplianceImpactRevisionRef, error) {
	catalog, err := catalogEntity(tenantID, entity)
	if err != nil || catalog.EntityType != "compliance.impact_revision" || catalog.Attributes["tenant_id"] != tenantID {
		return ports.ComplianceImpactRevisionRef{}, fmt.Errorf("%w: invalid revision tenant or kind", ports.ErrComplianceImpactInvalidProjection)
	}
	version, err := strconv.ParseUint(catalog.Attributes["revision_version"], 10, 64)
	if err != nil {
		return ports.ComplianceImpactRevisionRef{}, fmt.Errorf("%w: invalid revision version", ports.ErrComplianceImpactInvalidProjection)
	}
	lastModified, err := time.Parse(time.RFC3339Nano, catalog.Attributes["last_modified"])
	if err != nil {
		return ports.ComplianceImpactRevisionRef{}, fmt.Errorf("%w: invalid revision last_modified", ports.ErrComplianceImpactInvalidProjection)
	}
	revision, err := complianceintegration.AdaptRevisionRef(tenantID, catalog.Attributes["domain"], complianceintegration.FactKind(catalog.Attributes["fact_kind"]), compliance.RevisionRef{
		ID: catalog.Attributes["stable_id"], RevisionID: catalog.Attributes["revision_id"], Version: version,
		ContentDigest: compliance.ContentDigest(catalog.Attributes["content_digest"]), LastModified: lastModified,
	})
	if err != nil {
		return ports.ComplianceImpactRevisionRef{}, fmt.Errorf("%w: revision metadata is invalid", ports.ErrComplianceImpactInvalidProjection)
	}
	canonical := revision.Canonical()
	if catalog.Attributes["domain"] != revision.Domain() ||
		catalog.Attributes["fact_kind"] != string(revision.Kind()) ||
		catalog.Attributes["stable_id"] != revision.ID() ||
		catalog.Attributes["revision_id"] != revision.RevisionID() ||
		catalog.Attributes["revision_version"] != strconv.FormatUint(revision.Version(), 10) ||
		catalog.Attributes["content_digest"] != string(canonical.ContentDigest) ||
		catalog.Attributes["last_modified"] != canonical.LastModified.Format(time.RFC3339Nano) {
		return ports.ComplianceImpactRevisionRef{}, fmt.Errorf("%w: revision metadata is not canonical", ports.ErrComplianceImpactInvalidProjection)
	}
	expectedKey, err := revision.ImpactRevisionURN()
	if err != nil || catalog.URN != expectedKey {
		return ports.ComplianceImpactRevisionRef{}, fmt.Errorf("%w: revision key does not match canonical metadata", ports.ErrComplianceImpactInvalidProjection)
	}
	return ports.ComplianceImpactRevisionRef{
		AgentKey: expectedKey, TenantID: revision.TenantID(), Domain: revision.Domain(), Kind: string(revision.Kind()),
		ID: revision.ID(), RevisionID: revision.RevisionID(), Version: revision.Version(),
		ContentDigest: string(canonical.ContentDigest), LastModified: canonical.LastModified,
	}, nil
}

func cloudAttackPathFromProto(path *cerebrographv1.CloudAttackPath) ports.CloudAttackPath {
	if path == nil {
		return ports.CloudAttackPath{}
	}
	ownerships := make([]ports.CloudAttackPathOwnership, 0, len(path.GetOwnerships()))
	for _, ownership := range path.GetOwnerships() {
		if ownership == nil {
			return ports.CloudAttackPath{}
		}
		ownerships = append(ownerships, ports.CloudAttackPathOwnership{
			Owner: cloudAttackPathNodeFromProto(ownership.GetOwner()),
			Edge:  cloudAttackPathEdgeFromProto(ownership.GetEdge()),
		})
	}
	traversalEdges := make([]ports.CloudAttackPathEdge, 0, len(path.GetTraversalEdges()))
	for _, edge := range path.GetTraversalEdges() {
		if edge == nil {
			return ports.CloudAttackPath{}
		}
		traversalEdges = append(traversalEdges, cloudAttackPathEdgeFromProto(edge))
	}
	return ports.CloudAttackPath{
		PublicPrincipal:       cloudAttackPathNodeFromProto(path.GetPublicPrincipal()),
		ExposedResource:       cloudAttackPathNodeFromProto(path.GetExposedResource()),
		CloudAccount:          cloudAttackPathNodeFromProto(path.GetCloudAccount()),
		Principal:             cloudAttackPathNodeFromProto(path.GetPrincipal()),
		Permission:            cloudAttackPathNodeFromProto(path.GetPermission()),
		Ownerships:            ownerships,
		ReachRelation:         path.GetReachRelation(),
		AccessRelation:        path.GetAccessRelation(),
		RelationChain:         append([]string(nil), path.GetRelationChain()...),
		ExposureEdge:          cloudAttackPathEdgeFromProto(path.GetExposureEdge()),
		ResourceAccountEdge:   cloudAttackPathEdgeFromProto(path.GetResourceAccountEdge()),
		TraversalEdges:        traversalEdges,
		PrivilegeEdge:         cloudAttackPathEdgeFromProto(path.GetPrivilegeEdge()),
		PermissionAccountEdge: cloudAttackPathEdgeFromProto(path.GetPermissionAccountEdge()),
		Vulnerabilities:       cloudAttackPathVulnerabilitiesFromProto(path.GetVulnerabilities()),
	}
}

// cloudAttackPathVulnerabilitiesFromProto drops overlay rows missing a carrier
// or vulnerability URN rather than failing the whole path: the overlay is
// context, not proof.
func cloudAttackPathVulnerabilitiesFromProto(values []*cerebrographv1.CloudAttackPathVulnerability) []ports.CloudAttackPathVulnerability {
	if len(values) == 0 {
		return nil
	}
	vulnerabilities := make([]ports.CloudAttackPathVulnerability, 0, len(values))
	for _, value := range values {
		if value == nil {
			continue
		}
		converted := ports.CloudAttackPathVulnerability{
			StepURN:                     strings.TrimSpace(value.GetStepUrn()),
			Carrier:                     cloudAttackPathNodeFromProto(value.GetCarrier()),
			CarrierRelation:             strings.TrimSpace(value.GetCarrierRelation()),
			Vulnerability:               cloudAttackPathNodeFromProto(value.GetVulnerability()),
			VulnerabilityAttributesJSON: value.GetVulnerabilityAttributesJson(),
			AffectedAttributesJSON:      value.GetAffectedAttributesJson(),
			SourceID:                    strings.TrimSpace(value.GetSourceId()),
			SourceRuntimeID:             strings.TrimSpace(value.GetSourceRuntimeId()),
		}
		if converted.StepURN == "" || converted.Carrier.URN == "" || converted.Vulnerability.URN == "" {
			continue
		}
		vulnerabilities = append(vulnerabilities, converted)
	}
	return vulnerabilities
}

func cloudAttackPathEdgeFromProto(edge *cerebrographv1.CloudAttackPathEdge) ports.CloudAttackPathEdge {
	if edge == nil {
		return ports.CloudAttackPathEdge{}
	}
	return ports.CloudAttackPathEdge{
		From:                cloudAttackPathNodeFromProto(edge.GetFrom()),
		Relation:            edge.GetRelation(),
		To:                  cloudAttackPathNodeFromProto(edge.GetTo()),
		Direction:           edge.GetDirection(),
		SourceID:            edge.GetSourceId(),
		SourceRuntimeID:     edge.GetSourceRuntimeId(),
		AssertionRuntimeIDs: append([]string(nil), edge.GetAssertionRuntimeIds()...),
		AttributesJSON:      edge.GetAttributesJson(),
	}
}

func cloudAttackPathNodeFromProto(node *cerebrographv1.CloudAttackPathNode) ports.CloudAttackPathNode {
	if node == nil {
		return ports.CloudAttackPathNode{}
	}
	return ports.CloudAttackPathNode{
		URN:        node.GetUrn(),
		EntityType: node.GetEntityKind(),
		Label:      node.GetLabel(),
	}
}

func entityCatalogFilter(filter ports.EntityCatalogFilter) (*cerebrographv1.EntityCatalogFilter, string, error) {
	tenantID := strings.TrimSpace(filter.TenantID)
	if tenantID == "" {
		return nil, "", errors.New("entity catalog tenant_id is required")
	}
	message := &cerebrographv1.EntityCatalogFilter{TenantId: tenantID, ApplicationWorkspaceId: strings.TrimSpace(filter.ApplicationWorkspaceID), SourceId: strings.TrimSpace(filter.SourceID), RuntimeIds: append([]string(nil), filter.RuntimeIDs...), ExactAgentKey: strings.TrimSpace(filter.ExactAgentKey), IncludeKinds: append([]string(nil), filter.IncludeKinds...), IncludeKindPrefixes: append([]string(nil), filter.IncludeKindPrefixes...), ExcludeKinds: append([]string(nil), filter.ExcludeKinds...), ExcludeKindPrefixes: append([]string(nil), filter.ExcludeKindPrefixes...), Query: strings.TrimSpace(filter.Query), ExpectedGraphRevision: filter.ExpectedRevision, QueryAttributes: filter.QueryAttributes, AttributeSubstringsAny: append([]string(nil), filter.AttributeSubstringsAny...)}
	if filter.RelationCounts != nil {
		directions := make([]cerebrographv1.EntityRelationDirection, 0, len(filter.RelationCounts.Directions))
		for _, direction := range filter.RelationCounts.Directions {
			switch direction {
			case ports.EntityRelationIncoming:
				directions = append(directions, cerebrographv1.EntityRelationDirection_ENTITY_RELATION_DIRECTION_INCOMING)
			case ports.EntityRelationOutgoing:
				directions = append(directions, cerebrographv1.EntityRelationDirection_ENTITY_RELATION_DIRECTION_OUTGOING)
			default:
				return nil, "", errors.New("entity catalog relation-count direction is invalid")
			}
		}
		message.RelationCounts = &cerebrographv1.EntityRelationCountFilter{Directions: directions, Relations: append([]string(nil), filter.RelationCounts.Relations...), NeighborKinds: append([]string(nil), filter.RelationCounts.NeighborKinds...)}
	}
	return message, tenantID, nil
}

func catalogRelationDirection(direction cerebrographv1.EntityRelationDirection) (ports.EntityRelationDirection, error) {
	switch direction {
	case cerebrographv1.EntityRelationDirection_ENTITY_RELATION_DIRECTION_INCOMING:
		return ports.EntityRelationIncoming, nil
	case cerebrographv1.EntityRelationDirection_ENTITY_RELATION_DIRECTION_OUTGOING:
		return ports.EntityRelationOutgoing, nil
	default:
		return "", errors.New("rust entity catalog returned an invalid relation direction")
	}
}

func catalogEntity(tenantID string, entity *cerebrographv1.GraphEntity) (ports.CatalogEntity, error) {
	if entity == nil || !cerebrourn.SameTenant(entity.GetAgentKey(), tenantID) || strings.TrimSpace(entity.GetEntityKind()) == "" {
		return ports.CatalogEntity{}, errors.New("rust entity catalog returned an invalid entity")
	}
	properties := mapsClone(entity.GetProperties())
	return ports.CatalogEntity{URN: entity.GetAgentKey(), TenantID: tenantID, EntityType: entity.GetEntityKind(), Label: entity.GetLabel(), SourceID: properties["source_id"], RuntimeID: entity.GetSourceRuntimeId(), Attributes: properties}, nil
}

func mapsClone(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	clone := make(map[string]string, len(values))
	for key, value := range values {
		clone[key] = value
	}
	return clone
}

func (s *QueryStore) ExecuteReadCypher(ctx context.Context, request ports.CypherQueryRequest) ([]ports.CypherRow, error) {
	if s.rawCypher == nil {
		return nil, ports.ErrGraphTypedOperationRequired
	}
	return s.rawCypher.ExecuteReadCypher(ctx, request)
}

func (s *QueryStore) CountProjectedLinksMissingAssertions(ctx context.Context, tenantID string, relations []string) (uint32, error) {
	if s.rawCypher == nil {
		return 0, ports.ErrGraphTypedOperationRequired
	}
	store, ok := s.rawCypher.(ports.ProjectionAssertionCoverageStore)
	if !ok {
		return 0, errors.New("compatibility graph store does not support projection assertion coverage")
	}
	return store.CountProjectedLinksMissingAssertions(ctx, tenantID, relations)
}

func (s *QueryStore) MigrateProjectedLinkAssertions(ctx context.Context, request ports.ProjectionAssertionMigrationRequest) (ports.ProjectionAssertionMigrationResult, error) {
	if s.rawCypher == nil {
		return ports.ProjectionAssertionMigrationResult{}, ports.ErrGraphTypedOperationRequired
	}
	store, ok := s.rawCypher.(ports.ProjectionAssertionMigrator)
	if !ok {
		return ports.ProjectionAssertionMigrationResult{}, errors.New("compatibility graph store does not support projection assertion migration")
	}
	return store.MigrateProjectedLinkAssertions(ctx, request)
}

func graphRPCError(operation string, err error) error {
	switch connect.CodeOf(err) {
	case connect.CodeNotFound:
		return ports.ErrGraphEntityNotFound
	case connect.CodeUnavailable, connect.CodeDeadlineExceeded:
		return fmt.Errorf("%w: rust graph %s: %w", ports.ErrGraphRuntimeUnavailable, operation, err)
	default:
		return fmt.Errorf("rust graph %s: %w", operation, err)
	}
}

func productNeighborhood(rootKey string, rust *cerebrographv1.ExpandResponse) (*ports.EntityNeighborhood, error) {
	if rust == nil || rust.GetRoot() == nil {
		return nil, errors.New("rust graph neighborhood is missing its root")
	}
	if rust.GetTenantId() != cerebrourn.TenantID(rootKey) {
		return nil, errors.New("rust graph neighborhood belongs to a different tenant")
	}
	if productEntityKey(rust.GetRoot()) != strings.TrimSpace(rootKey) {
		return nil, errRustGraphDifferentRoot
	}
	if !cerebrourn.SameTenant(productEntityKey(rust.GetRoot()), rust.GetTenantId()) {
		return nil, errors.New("rust graph root is missing its tenant-scoped agent key")
	}
	if strings.TrimSpace(rust.GetRoot().GetEntityId()) == "" {
		return nil, errRustGraphMissingRootID
	}
	keys := make(map[string]string, len(rust.GetEntities())+1)
	entityIDs := map[string]string{rootKey: rust.GetRoot().GetEntityId()}
	keys[rust.GetRoot().GetEntityId()] = rootKey
	for _, entity := range rust.GetEntities() {
		if entity == nil {
			return nil, errors.New("rust graph neighborhood contains an empty entity")
		}
		key := productEntityKey(entity)
		if !cerebrourn.SameTenant(key, rust.GetTenantId()) {
			return nil, errors.New("rust graph entity is missing its tenant-scoped agent key")
		}
		if strings.TrimSpace(entity.GetEntityId()) == "" {
			return nil, errors.New("rust graph entity is missing its entity ID")
		}
		if _, exists := keys[entity.GetEntityId()]; exists {
			return nil, errRustGraphDuplicateEntityID
		}
		if existing, exists := entityIDs[key]; exists && existing != entity.GetEntityId() {
			return nil, errors.New("rust graph returned duplicate product entity keys")
		}
		entityIDs[key] = entity.GetEntityId()
		keys[entity.GetEntityId()] = key
	}
	result := &ports.EntityNeighborhood{
		Root:      productNode(rootKey, rust.GetRoot()),
		Neighbors: make([]*ports.NeighborhoodNode, 0, len(rust.GetEntities())),
		Relations: make([]*ports.NeighborhoodRelation, 0, len(rust.GetEdges())),
	}
	for _, entity := range rust.GetEntities() {
		key := keys[entity.GetEntityId()]
		result.Neighbors = append(result.Neighbors, productNode(key, entity))
	}
	seenRelations := make(map[string]struct{}, len(rust.GetEdges()))
	for _, edge := range rust.GetEdges() {
		if edge == nil {
			return nil, errors.New("rust graph neighborhood contains an empty edge")
		}
		from, fromOK := keys[edge.GetFromEntityId()]
		to, toOK := keys[edge.GetToEntityId()]
		if !fromOK || !toOK {
			return nil, errors.New("rust graph edge references an entity outside its neighborhood")
		}
		relationKey := from + "\x00" + edge.GetRelation() + "\x00" + to
		if _, seen := seenRelations[relationKey]; seen {
			continue
		}
		seenRelations[relationKey] = struct{}{}
		attributes := map[string]string{"source_runtime_id": edge.GetSourceRuntimeId()}
		if edge.GetIdentityBinding() {
			attributes["identity_binding"] = "true"
		}
		result.Relations = append(result.Relations, &ports.NeighborhoodRelation{
			FromURN:    from,
			Relation:   edge.GetRelation(),
			ToURN:      to,
			Attributes: attributes,
		})
	}
	return result, nil
}

func productNode(key string, entity *cerebrographv1.GraphEntity) *ports.NeighborhoodNode {
	entityType := entity.GetProperties()["entity_type"]
	if entityType == "" {
		entityType = entity.GetEntityKind()
	}
	return &ports.NeighborhoodNode{URN: key, EntityType: entityType, Label: entity.GetLabel()}
}

func productEntityKey(entity *cerebrographv1.GraphEntity) string {
	return strings.TrimSpace(entity.GetAgentKey())
}

func normalizedLimit(limit int) int {
	if limit < 1 {
		return 1
	}
	if limit > 500 {
		return 500
	}
	return limit
}
