package vulnpipeline

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// tenableTestAuth is what the test service's resolver turns the references in
// tenableTestConfig into.
const tenableTestAuth = "accessKey=access-1;secretKey=secret-1"

func tenableTestConfig(baseURL string, extra map[string]string) map[string]string {
	config := map[string]string{"base_url": baseURL, "access_key": "env:resolved-access-1", "secret_key": "env:resolved-secret-1"} // #nosec G101 -- test credential references, not secret values.
	for key, value := range extra {
		config[key] = value
	}
	return config
}

func tenableChunk(ids ...string) string {
	records := make([]string, 0, len(ids))
	for _, id := range ids {
		records = append(records, fmt.Sprintf(`{"finding_id":%q,"severity":"high","state":"OPEN","first_found":"2025-12-01T00:00:00Z","last_found":"2026-01-01T00:00:00Z",
 "asset":{"uuid":"asset-%s","hostname":"host-%s"},"plugin":{"id":1000,"name":"Plugin %s","solution":"Patch it."},"port":{"port":443,"protocol":"TCP"}}`, id, id, id, id))
	}
	return "[" + strings.Join(records, ",") + "]"
}

// fakeTenable serves the vulns export API. Each created export runs through
// the statuses in script (the last one repeats) and then serves chunks.
type fakeTenable struct {
	mu            sync.Mutex
	script        []string
	chunks        map[int]string
	failed        []int
	created       []tenableExportRequest
	statusCalls   map[string]int
	chunkRequests []string
	cancelled     []string
	badAuth       int
	missing       map[string]bool
}

func newFakeTenable(script []string, chunks map[int]string) *fakeTenable {
	return &fakeTenable{script: script, chunks: chunks, statusCalls: map[string]int{}, missing: map[string]bool{}}
}

func (f *fakeTenable) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("X-ApiKeys") != tenableTestAuth {
		f.badAuth++
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/vulns/export":
		var request tenableExportRequest
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &request); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.created = append(f.created, request)
		_, _ = fmt.Fprintf(w, `{"export_uuid":"export-%d"}`, len(f.created))
	case r.Method == http.MethodGet && len(parts) == 4 && parts[3] == "status":
		id := parts[2]
		if f.missing[id] {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		step := min(f.statusCalls[id], len(f.script)-1)
		f.statusCalls[id]++
		status := f.script[step]
		available := []int{}
		if status == tenableExportFinished {
			for chunk := range f.chunks {
				available = append(available, chunk)
			}
		}
		encoded, _ := json.Marshal(map[string]any{"status": status, "chunks_available": available, "chunks_failed": f.failed, "chunks_cancelled": []int{}})
		_, _ = w.Write(encoded)
	case r.Method == http.MethodGet && len(parts) == 5 && parts[3] == "chunks":
		f.chunkRequests = append(f.chunkRequests, parts[2]+"/"+parts[4])
		var chunk int
		_, _ = fmt.Sscanf(parts[4], "%d", &chunk)
		body, ok := f.chunks[chunk]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = fmt.Fprint(w, body)
	case r.Method == http.MethodPost && len(parts) == 4 && parts[3] == "cancel":
		f.cancelled = append(f.cancelled, parts[2])
		_, _ = fmt.Fprint(w, `{"status":"CANCELLED"}`)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func tenableTestPuller() TenablePuller {
	return TenablePuller{Options: loopbackHTTP, PollInterval: time.Millisecond, MaxWait: 50 * time.Millisecond}
}

func TestTenablePullerDeliversFinishedExportAsSnapshot(t *testing.T) {
	fake := newFakeTenable([]string{tenableExportQueued, tenableExportProcessing, tenableExportFinished}, map[int]string{2: tenableChunk("b"), 1: tenableChunk("a")})
	server := httptest.NewServer(fake)
	defer server.Close()
	service, store := newTestService(t, tenableTestPuller())
	mustCreateProfile(t, service, ProfileInput{SourceID: "tenable", Pull: &PullInput{Kind: PullKindTenable, Config: tenableTestConfig(server.URL, nil)}})

	result := syncNow(t, service, "tenable")
	if result.Error != "" || result.Accepted != 2 || result.Quarantined != 0 || !result.Snapshot {
		t.Fatalf("sync = %+v", result)
	}
	fake.mu.Lock()
	if fake.badAuth != 0 || len(fake.created) != 1 || strings.Join(fake.chunkRequests, ",") != "export-1/1,export-1/2" {
		t.Fatalf("auth failures = %d, exports = %d, chunk order = %v", fake.badAuth, len(fake.created), fake.chunkRequests)
	}
	filters := fake.created[0].Filters
	if strings.Join(filters.State, ",") != "OPEN,REOPENED" || strings.Join(filters.Severity, ",") != "low,medium,high,critical" || filters.Since <= 0 {
		t.Fatalf("export filters = %+v", filters)
	}
	fake.mu.Unlock()
	observations := store.ObservationsFor("tenable")
	if len(observations) != 2 {
		t.Fatalf("observations = %d", len(observations))
	}
	for _, observation := range observations {
		if observation.Scanner != "tenable" || observation.CheckID != "1000" || observation.Context.Remediation == nil || observation.Context.Remediation.Guidance != "Patch it." {
			t.Fatalf("observation = %+v", observation)
		}
	}
	profile, _ := store.GetVulnerabilityProfile(t.Context(), "tenant-a", "tenable")
	if profile.PullCursor != "" {
		t.Fatalf("a delivered export must not be resumed: cursor = %q", profile.PullCursor)
	}

	// The next run starts a new export; a finding missing from it resolves.
	fake.mu.Lock()
	fake.chunks = map[int]string{1: tenableChunk("a")}
	fake.mu.Unlock()
	result = syncNow(t, service, "tenable")
	if result.Error != "" || !result.Snapshot || result.Resolved != 1 {
		t.Fatalf("second sync = %+v", result)
	}
}

func TestTenablePullerResumesRunningExport(t *testing.T) {
	fake := newFakeTenable([]string{tenableExportProcessing}, map[int]string{1: tenableChunk("a")})
	server := httptest.NewServer(fake)
	defer server.Close()
	service, store := newTestService(t, tenableTestPuller())
	mustCreateProfile(t, service, ProfileInput{SourceID: "tenable", Pull: &PullInput{Kind: PullKindTenable, Config: tenableTestConfig(server.URL, nil)}})

	result := syncNow(t, service, "tenable")
	if result.Error != "" || result.Accepted != 0 || result.Snapshot {
		t.Fatalf("sync while processing = %+v", result)
	}
	profile, _ := store.GetVulnerabilityProfile(t.Context(), "tenant-a", "tenable")
	if !strings.Contains(profile.PullCursor, `"export_uuid":"export-1"`) {
		t.Fatalf("cursor = %q, want the running export", profile.PullCursor)
	}

	fake.mu.Lock()
	fake.script = []string{tenableExportFinished}
	fake.statusCalls = map[string]int{}
	fake.mu.Unlock()
	result = syncNow(t, service, "tenable")
	if result.Error != "" || result.Accepted != 1 || !result.Snapshot {
		t.Fatalf("resumed sync = %+v", result)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.created) != 1 {
		t.Fatalf("resuming must not start a second export: %d", len(fake.created))
	}
}

func TestTenablePullerPartialDeliveryIsNotASnapshot(t *testing.T) {
	fake := newFakeTenable([]string{tenableExportFinished}, map[int]string{1: tenableChunk("a"), 2: tenableChunk("b"), 3: tenableChunk("c")})
	server := httptest.NewServer(fake)
	defer server.Close()
	service, store := newTestService(t, tenableTestPuller())
	mustCreateProfile(t, service, ProfileInput{SourceID: "tenable", Pull: &PullInput{Kind: PullKindTenable, Config: tenableTestConfig(server.URL, map[string]string{"max_chunks": "2"})}})

	result := syncNow(t, service, "tenable")
	if result.Error != "" || result.Accepted != 2 || result.Snapshot {
		t.Fatalf("first sync = %+v", result)
	}
	profile, _ := store.GetVulnerabilityProfile(t.Context(), "tenant-a", "tenable")
	if !strings.Contains(profile.PullCursor, `"delivered_through":2`) {
		t.Fatalf("cursor = %q", profile.PullCursor)
	}
	// The rest of the export arrives, but chunks from the earlier run were
	// ingested before this one started, so it cannot resolve anything.
	result = syncNow(t, service, "tenable")
	if result.Error != "" || result.Accepted != 1 || result.Snapshot || result.Resolved != 0 {
		t.Fatalf("second sync = %+v", result)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if strings.Join(fake.chunkRequests, ",") != "export-1/1,export-1/2,export-1/3" {
		t.Fatalf("chunk requests = %v", fake.chunkRequests)
	}
}

func TestTenablePullerFailedChunksAreNotASnapshot(t *testing.T) {
	fake := newFakeTenable([]string{tenableExportFinished}, map[int]string{1: tenableChunk("a")})
	fake.failed = []int{2}
	server := httptest.NewServer(fake)
	defer server.Close()
	service, _ := newTestService(t, tenableTestPuller())
	mustCreateProfile(t, service, ProfileInput{SourceID: "tenable", Pull: &PullInput{Kind: PullKindTenable, Config: tenableTestConfig(server.URL, nil)}})
	if result := syncNow(t, service, "tenable"); result.Error != "" || result.Accepted != 1 || result.Snapshot {
		t.Fatalf("sync = %+v", result)
	}
}

func TestTenablePullerEmptyExportIsNotASnapshot(t *testing.T) {
	fake := newFakeTenable([]string{tenableExportFinished}, map[int]string{1: tenableChunk("a")})
	server := httptest.NewServer(fake)
	defer server.Close()
	service, _ := newTestService(t, tenableTestPuller())
	mustCreateProfile(t, service, ProfileInput{SourceID: "tenable", Pull: &PullInput{Kind: PullKindTenable, Config: tenableTestConfig(server.URL, nil)}})
	if result := syncNow(t, service, "tenable"); !result.Snapshot {
		t.Fatalf("first sync = %+v", result)
	}
	fake.mu.Lock()
	fake.chunks = map[int]string{1: "[]"}
	fake.mu.Unlock()
	if result := syncNow(t, service, "tenable"); result.Error != "" || result.Snapshot || result.Resolved != 0 {
		t.Fatalf("an empty export must not resolve everything: %+v", result)
	}
}

func TestTenablePullerRestartsExpiredExport(t *testing.T) {
	fake := newFakeTenable([]string{tenableExportProcessing}, map[int]string{1: tenableChunk("a")})
	server := httptest.NewServer(fake)
	defer server.Close()
	service, _ := newTestService(t, tenableTestPuller())
	mustCreateProfile(t, service, ProfileInput{SourceID: "tenable", Pull: &PullInput{Kind: PullKindTenable, Config: tenableTestConfig(server.URL, nil)}})
	_ = syncNow(t, service, "tenable")

	fake.mu.Lock()
	fake.missing["export-1"] = true
	fake.script = []string{tenableExportFinished}
	fake.mu.Unlock()
	if result := syncNow(t, service, "tenable"); result.Error != "" || result.Accepted != 1 || !result.Snapshot {
		t.Fatalf("sync after the export expired = %+v", result)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.created) != 2 {
		t.Fatalf("exports created = %d, want a replacement", len(fake.created))
	}
}

func TestTenablePullerAbandonsStaleExport(t *testing.T) {
	fake := newFakeTenable([]string{tenableExportFinished}, map[int]string{1: tenableChunk("a")})
	server := httptest.NewServer(fake)
	defer server.Close()
	now := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	puller := tenableTestPuller()
	puller.Now = func() time.Time { return now }
	settings, err := puller.settings(tenableTestConfig(server.URL, nil))
	if err != nil {
		t.Fatal(err)
	}
	through := 0
	stale := (&tenableCursor{Scope: settings.scope, ExportID: "export-old", CreatedAt: now.Add(-tenableExportMaxAge - time.Hour), DeliveredThrough: &through}).encode()
	pages := 0
	outcome, err := puller.Pull(t.Context(), PullRequest{Config: map[string]string{
		"base_url": server.URL, "access_key": "access-1", "secret_key": "secret-1",
	}, Cursor: stale}, func(PullPage) error { pages++; return nil })
	if err != nil || pages != 1 || !outcome.Snapshot {
		t.Fatalf("outcome = %+v, pages = %d, err = %v", outcome, pages, err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.cancelled) != 1 || fake.cancelled[0] != "export-old" || len(fake.created) != 1 {
		t.Fatalf("cancelled = %v, created = %d", fake.cancelled, len(fake.created))
	}
}

func TestTenableCursorIsScopedToConfig(t *testing.T) {
	puller := tenableTestPuller()
	base, err := puller.settings(map[string]string{"base_url": "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	changed, err := puller.settings(map[string]string{"base_url": "http://127.0.0.1:1", "severities": "critical"})
	if err != nil {
		t.Fatal(err)
	}
	cursor := (&tenableCursor{Scope: base.scope, ExportID: "export-1", CreatedAt: time.Now()}).encode()
	if decodeTenableCursor(cursor, base.scope) == nil {
		t.Fatal("matching cursor was rejected")
	}
	if decodeTenableCursor(cursor, changed.scope) != nil {
		t.Fatal("a cursor must not resume an export with different filters")
	}
	injected := (&tenableCursor{Scope: base.scope, ExportID: "../../users", CreatedAt: time.Now()}).encode()
	if decodeTenableCursor(injected, base.scope) != nil {
		t.Fatal("an export id that is not a UUID-like token must be rejected")
	}
}

func TestTenablePullerConfigValidation(t *testing.T) {
	puller := TenablePuller{}
	valid := map[string]string{"access_key": "a", "secret_key": "s"}
	if err := puller.ValidateConfig(valid); err != nil {
		t.Fatalf("default config error = %v", err)
	}
	for name, config := range map[string]map[string]string{
		"foreign host":     {"access_key": "a", "secret_key": "s", "base_url": "https://tenable.attacker.example"},
		"missing secret":   {"access_key": "a"},
		"unknown key":      {"access_key": "a", "secret_key": "s", "url": "https://cloud.tenable.com"},
		"bad severity":     {"access_key": "a", "secret_key": "s", "severities": "urgent"},
		"no severity":      {"access_key": "a", "secret_key": "s", "severities": " , "},
		"lookback too far": {"access_key": "a", "secret_key": "s", "lookback_days": "4000"},
		"bad bool":         {"access_key": "a", "secret_key": "s", "include_fixed": "maybe"},
	} {
		if err := puller.ValidateConfig(config); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	_, err := tenableAPIKeys(map[string]string{"access_key": "a;secretKey=x", "secret_key": "s"})
	if err == nil {
		t.Fatal("header injection: expected an error")
	}
	// The error must not echo the rejected key value.
	if message := fmt.Sprint(err); strings.Contains(message, "secretKey=x") {
		t.Fatalf("header injection error leaks the key: %s", message)
	}
}
