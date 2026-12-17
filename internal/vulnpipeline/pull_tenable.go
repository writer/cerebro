package vulnpipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/writer/cerebro/internal/sourcehttp/vulnfetch"
)

const (
	defaultTenableBaseURL      = "https://cloud.tenable.com"
	defaultTenableChunkSize    = 50
	defaultTenableLookbackDays = 90
	maxTenableLookbackDays     = 1825
	maxTenableKeyBytes         = 256
	// tenableExportMaxAge bounds how long a cursor resumes one export.
	// Tenable keeps finished chunks for three days after completion, so an
	// older export is abandoned before its chunks can expire mid-delivery.
	tenableExportMaxAge        = 48 * time.Hour
	defaultTenablePollInterval = 5 * time.Second
	maxTenablePollInterval     = 30 * time.Second
	// defaultTenableMaxWait leaves most of a run's time for chunk downloads;
	// an export still running after it is resumed by the next run.
	defaultTenableMaxWait = 5 * time.Minute
	tenableAuthHeader     = "X-ApiKeys"
)

// Tenable export job states.
const (
	tenableExportQueued     = "QUEUED"
	tenableExportProcessing = "PROCESSING"
	tenableExportFinished   = "FINISHED"
	tenableExportCancelled  = "CANCELLED"
	tenableExportError      = "ERROR"
)

// DefaultTenableHosts are the API hosts a Tenable profile may send its API
// keys to when TenablePuller.AllowedHosts is empty.
var DefaultTenableHosts = []string{"cloud.tenable.com", "fedcloud.tenable.com"}

var (
	tenablePullKeys        = []string{"base_url", "access_key", "secret_key", "chunk_size", "max_chunks", "lookback_days", "severities", "include_fixed"}
	tenableSeverityLevels  = []string{"info", "low", "medium", "high", "critical"}
	tenableExportIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

// TenablePuller syncs open vulnerabilities from Tenable Vulnerability
// Management through its asynchronous vulnerability export. Each run either
// starts an export or resumes the one named by its cursor, waits a bounded
// time for it to finish, and then delivers its chunks in ascending ID order.
// API keys are only ever sent to AllowedHosts (DefaultTenableHosts when
// empty).
type TenablePuller struct {
	Options      HTTPOptions
	AllowedHosts []string
	// PollInterval is the first wait between export status checks; it
	// doubles up to 30 seconds. MaxWait bounds the total wait in one run.
	PollInterval time.Duration
	MaxWait      time.Duration
	Now          func() time.Time
}

func (TenablePuller) Kind() string { return PullKindTenable }

func (TenablePuller) SecretKeys() []string { return []string{"access_key", "secret_key"} }

// tenableSettings is the validated configuration of one Tenable profile.
type tenableSettings struct {
	baseURL      string
	chunkSize    int
	maxChunks    int
	lookbackDays int
	severities   []string
	states       []string
	// scope identifies the export a cursor belongs to; a config change that
	// alters what an export contains starts a new export.
	scope string
}

func (p TenablePuller) ValidateConfig(config map[string]string) error {
	if err := rejectUnknownKeys(config, tenablePullKeys...); err != nil {
		return err
	}
	for _, key := range p.SecretKeys() {
		if strings.TrimSpace(config[key]) == "" {
			return fmt.Errorf("%s is required", key)
		}
	}
	_, err := p.settings(config)
	return err
}

func (p TenablePuller) settings(config map[string]string) (tenableSettings, error) {
	baseURL, err := p.Options.pinnedBaseURL(configValue(config, "base_url", defaultTenableBaseURL), p.AllowedHosts, DefaultTenableHosts, "Tenable")
	if err != nil {
		return tenableSettings{}, err
	}
	chunkSize, err := configPositiveInt(config, "chunk_size", defaultTenableChunkSize)
	if err != nil {
		return tenableSettings{}, err
	}
	maxChunks, err := configPositiveInt(config, "max_chunks", maxPullUnits)
	if err != nil {
		return tenableSettings{}, err
	}
	lookbackDays, err := configIntRange(config, "lookback_days", defaultTenableLookbackDays, 1, maxTenableLookbackDays)
	if err != nil {
		return tenableSettings{}, err
	}
	severities, err := tenableSeverities(config)
	if err != nil {
		return tenableSettings{}, err
	}
	includeFixed, err := configBool(config, "include_fixed")
	if err != nil {
		return tenableSettings{}, err
	}
	states := []string{"OPEN", "REOPENED"}
	if includeFixed {
		states = append(states, "FIXED")
	}
	return tenableSettings{
		baseURL:      baseURL,
		chunkSize:    chunkSize,
		maxChunks:    maxChunks,
		lookbackDays: lookbackDays,
		severities:   severities,
		states:       states,
		scope:        shortHash(baseURL, strings.Join(states, ","), strings.Join(severities, ","), strconv.Itoa(chunkSize), strconv.Itoa(lookbackDays)),
	}, nil
}

func configIntRange(config map[string]string, key string, fallback int, low int, high int) (int, error) {
	raw := strings.TrimSpace(config[key])
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || strconv.Itoa(value) != raw {
		return 0, fmt.Errorf("%s must be an integer", key)
	}
	if value < low || value > high {
		return 0, fmt.Errorf("%s must be between %d and %d", key, low, high)
	}
	return value, nil
}

// tenableSeverities reads the severity filter. Informational plugins are
// excluded by default: they report inventory facts, not weaknesses.
func tenableSeverities(config map[string]string) ([]string, error) {
	raw := configValue(config, "severities", "low,medium,high,critical")
	selected := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part == "" {
			continue
		}
		if !contains(tenableSeverityLevels, part) {
			return nil, fmt.Errorf("severities entry %q must be info, low, medium, high, or critical", part)
		}
		selected[part] = true
	}
	out := []string{}
	for _, level := range tenableSeverityLevels {
		if selected[level] {
			out = append(out, level)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("severities must list at least one level")
	}
	return out, nil
}

// tenableAPIKeys builds the X-ApiKeys header value. Keys are checked for the
// characters that would let one key rewrite the header's other field; the
// error never includes the value.
func tenableAPIKeys(config map[string]string) (string, error) {
	accessKey, secretKey := strings.TrimSpace(config["access_key"]), strings.TrimSpace(config["secret_key"])
	if !validTenableKey(accessKey) {
		return "", errors.New("access_key must resolve to a Tenable API access key")
	}
	if !validTenableKey(secretKey) {
		return "", errors.New("secret_key must resolve to a Tenable API secret key")
	}
	return "accessKey=" + accessKey + ";secretKey=" + secretKey, nil
}

func validTenableKey(value string) bool {
	if value == "" || len(value) > maxTenableKeyBytes {
		return false
	}
	for _, r := range value {
		if r != '-' && r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// tenableCursor names the export a profile is working through.
type tenableCursor struct {
	Scope     string    `json:"scope"`
	ExportID  string    `json:"export_uuid"`
	CreatedAt time.Time `json:"created_at"`
	// DeliveredThrough is the highest chunk ID already ingested, or nil
	// before the first chunk.
	DeliveredThrough *int `json:"delivered_through,omitempty"`
}

func (c *tenableCursor) encode() string {
	if c == nil {
		return ""
	}
	encoded, _ := json.Marshal(c)
	return string(encoded)
}

// decodeTenableCursor returns nil for an empty, unreadable, or out-of-scope
// cursor, so a new export is started.
func decodeTenableCursor(raw string, scope string) *tenableCursor {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var cursor tenableCursor
	if err := json.Unmarshal([]byte(raw), &cursor); err != nil {
		return nil
	}
	if cursor.Scope != scope || !tenableExportIDPattern.MatchString(cursor.ExportID) || cursor.CreatedAt.IsZero() {
		return nil
	}
	return &cursor
}

type tenableExportStatus struct {
	Status          string `json:"status"`
	ChunksAvailable []int  `json:"chunks_available"`
	ChunksFailed    []int  `json:"chunks_failed"`
	ChunksCancelled []int  `json:"chunks_cancelled"`
}

type tenableExportRequest struct {
	NumAssets int                  `json:"num_assets"`
	Filters   tenableExportFilters `json:"filters"`
}

type tenableExportFilters struct {
	State    []string `json:"state"`
	Severity []string `json:"severity"`
	Since    int64    `json:"since"`
}

type tenableClient struct {
	fetcher *vulnfetch.Fetcher
	baseURL string
	auth    string
}

func (c tenableClient) create(ctx context.Context, settings tenableSettings, now time.Time) (string, error) {
	// With a state filter, since selects open records last found on or after
	// it (and fixed records fixed on or after it). Without a time filter
	// Tenable would export only the last 30 days.
	body, err := json.Marshal(tenableExportRequest{
		NumAssets: settings.chunkSize,
		Filters: tenableExportFilters{
			State:    settings.states,
			Severity: settings.severities,
			Since:    now.Add(-time.Duration(settings.lookbackDays) * 24 * time.Hour).Unix(),
		},
	})
	if err != nil {
		return "", fmt.Errorf("encode tenable export request: %w", err)
	}
	response, _, err := c.fetcher.PostJSON(ctx, c.baseURL+"/vulns/export", body, tenableAuthHeader, c.auth)
	if err != nil {
		var statusErr *vulnfetch.StatusError
		if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusConflict {
			return "", fmt.Errorf("tenable rejected the export because a matching export is already running; the next run retries: %w", err)
		}
		return "", err
	}
	var created struct {
		ExportUUID string `json:"export_uuid"`
	}
	if err := json.Unmarshal(response, &created); err != nil || !tenableExportIDPattern.MatchString(created.ExportUUID) {
		return "", errors.New("tenable export response has no valid export_uuid")
	}
	return created.ExportUUID, nil
}

func (c tenableClient) status(ctx context.Context, exportID string) (tenableExportStatus, error) {
	body, _, err := c.fetcher.Get(ctx, c.baseURL+"/vulns/export/"+exportID+"/status", tenableAuthHeader, c.auth)
	if err != nil {
		return tenableExportStatus{}, err
	}
	var status tenableExportStatus
	if err := json.Unmarshal(body, &status); err != nil || status.Status == "" {
		return tenableExportStatus{}, fmt.Errorf("tenable export %s status response is invalid", exportID)
	}
	status.Status = strings.ToUpper(strings.TrimSpace(status.Status))
	return status, nil
}

func (c tenableClient) chunk(ctx context.Context, exportID string, chunkID int) ([]byte, string, error) {
	return c.fetcher.Get(ctx, c.baseURL+"/vulns/export/"+exportID+"/chunks/"+strconv.Itoa(chunkID), tenableAuthHeader, c.auth)
}

// cancel releases an abandoned export's slot in Tenable's concurrent export
// limit. It is best effort: the export may already have finished or expired.
func (c tenableClient) cancel(ctx context.Context, exportID string) {
	_, _, _ = c.fetcher.PostJSON(ctx, c.baseURL+"/vulns/export/"+exportID+"/cancel", nil, tenableAuthHeader, c.auth)
}

func (p TenablePuller) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Pull delivers one export. Absent records are resolved only when this run
// delivered every chunk of a finished export with no failed or cancelled
// chunks and at least one record; chunks delivered by an earlier run were
// ingested before this run started and would otherwise be resolved as absent.
func (p TenablePuller) Pull(ctx context.Context, request PullRequest, emit func(PullPage) error) (PullOutcome, error) {
	settings, err := p.settings(request.Config)
	if err != nil {
		return PullOutcome{}, err
	}
	auth, err := tenableAPIKeys(request.Config)
	if err != nil {
		return PullOutcome{}, err
	}
	client := tenableClient{fetcher: p.Options.fetcher(), baseURL: settings.baseURL, auth: auth}
	now := p.now()
	cursor := decodeTenableCursor(request.Cursor, settings.scope)
	if cursor != nil && (now.Sub(cursor.CreatedAt) > tenableExportMaxAge || cursor.CreatedAt.After(now.Add(maxFutureSkew))) {
		client.cancel(ctx, cursor.ExportID)
		cursor = nil
	}
	for {
		fresh := cursor == nil
		if fresh {
			exportID, err := client.create(ctx, settings, now)
			if err != nil {
				return PullOutcome{}, err
			}
			cursor = &tenableCursor{Scope: settings.scope, ExportID: exportID, CreatedAt: now}
		}
		status, err := p.waitForExport(ctx, client, cursor.ExportID)
		var statusErr *vulnfetch.StatusError
		if !fresh && errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusNotFound {
			// The resumed export expired; start over within this run.
			cursor = nil
			continue
		}
		if err != nil {
			return PullOutcome{Cursor: cursor.encode()}, err
		}
		switch status.Status {
		case tenableExportFinished:
			return p.deliver(ctx, client, settings, cursor, status, emit)
		case tenableExportQueued, tenableExportProcessing:
			return PullOutcome{Cursor: cursor.encode()}, nil
		case tenableExportCancelled, tenableExportError:
			if !fresh {
				cursor = nil
				continue
			}
			return PullOutcome{}, fmt.Errorf("tenable export %s ended with status %s", cursor.ExportID, status.Status)
		default:
			return PullOutcome{Cursor: cursor.encode()}, fmt.Errorf("tenable export %s has unknown status %q", cursor.ExportID, truncate(status.Status, 32))
		}
	}
}

// waitForExport polls until the export leaves QUEUED or PROCESSING, the wait
// budget is spent, or ctx ends.
func (p TenablePuller) waitForExport(ctx context.Context, client tenableClient, exportID string) (tenableExportStatus, error) {
	interval := p.PollInterval
	if interval <= 0 {
		interval = defaultTenablePollInterval
	}
	maxWait := p.MaxWait
	if maxWait <= 0 {
		maxWait = defaultTenableMaxWait
	}
	deadline := time.Now().Add(maxWait)
	for {
		status, err := client.status(ctx, exportID)
		if err != nil || (status.Status != tenableExportQueued && status.Status != tenableExportProcessing) {
			return status, err
		}
		if !time.Now().Add(interval).Before(deadline) {
			return status, nil
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return status, fmt.Errorf("wait for tenable export %s: %w", exportID, ctx.Err())
		case <-timer.C:
		}
		interval = min(interval*2, maxTenablePollInterval)
	}
}

func (p TenablePuller) deliver(ctx context.Context, client tenableClient, settings tenableSettings, cursor *tenableCursor, status tenableExportStatus, emit func(PullPage) error) (PullOutcome, error) {
	wholeExport := cursor.DeliveredThrough == nil
	complete := len(status.ChunksFailed) == 0 && len(status.ChunksCancelled) == 0
	pending := []int{}
	seen := map[int]bool{}
	for _, id := range status.ChunksAvailable {
		if seen[id] || id < 0 || (cursor.DeliveredThrough != nil && id <= *cursor.DeliveredThrough) {
			continue
		}
		seen[id] = true
		pending = append(pending, id)
	}
	sort.Ints(pending)
	// Like an empty push snapshot, an export without records more likely
	// means lost asset permissions than that everything was fixed.
	sawRecords := false
	for delivered, id := range pending {
		if delivered >= settings.maxChunks {
			return PullOutcome{Cursor: cursor.encode()}, nil
		}
		body, contentType, err := client.chunk(ctx, cursor.ExportID, id)
		if err != nil {
			return PullOutcome{Cursor: cursor.encode()}, err
		}
		// An empty body carries no records and cannot be ingested.
		if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 {
			sawRecords = sawRecords || !bytes.Equal(trimmed, []byte("[]"))
			if err := emit(PullPage{Payload: body, ContentType: contentType, Format: FormatTenable}); err != nil {
				return PullOutcome{Cursor: cursor.encode()}, err
			}
		}
		chunkID := id
		cursor.DeliveredThrough = &chunkID
	}
	// The export is used up; the next run starts a new one.
	return PullOutcome{Snapshot: wholeExport && complete && sawRecords}, nil
}
