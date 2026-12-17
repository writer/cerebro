package vulnpipeline

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/writer/cerebro/internal/ports"
)

const strixDetailAuth = "Bearer detail-key"

// strixDetailConfig resolves to api_token "detail-key" through the test
// service's credential resolver.
func strixDetailConfig(baseURL string) map[string]string {
	return map[string]string{"api_token": "env:resolved-detail-key", "base_url": baseURL, "finding_types": "live_pentest"} // #nosec G101 -- test credential reference, not a secret value.
}

func strixListItem(id string, number int) string {
	return fmt.Sprintf(`{"id":%q,"scan_id":"scan-1","title":"Finding %d","target":"https://shop.example.com","severity":"high","status":"open","finding_type":"live_pentest","display_number":%d,"created_at":"2026-01-01T00:00:00Z"}`, id, number, number)
}

const strixDetailV1 = `{"id":"v-1","scan_id":"scan-1","title":"Finding 1","target":"https://shop.example.com","severity":"high","status":"snoozed",
 "finding_type":"live_pentest","display_number":1,"description":"Order lookup does not check ownership.","impact":"Any user can read other orders.",
 "endpoint":"/api/orders/{id}","method":"get","poc_description":"Request another user's order id.","poc_script_code":"curl https://shop.example.com/api/orders/2",
 "remediation_steps":"Check that the order belongs to the caller.","fix_effort":"Low","fix_pr_url":"https://git.example.com/shop/pull/7",
 "technical_analysis":"The handler loads orders by id only.","evidence":"Response contained order 2 of a different account.",
 "cvss_breakdown":{"attack_vector":"N","attack_complexity":"L","privileges_required":"L","user_interaction":"N","scope":"U","confidentiality":"H","integrity":"N","availability":"N"},
 "code_locations":[{"file":"api/orders.go","label":"handler","start_line":40,"end_line":52},{"file":"api/store.go","start_line":10,"end_line":12}],
 "location_meta":{"branch":"main","provider":"github","repo_url":"https://git.example.com/shop"},
 "status_note":"Waiting for the next release.","snoozed_until":"2026-03-01T00:00:00Z","updated_at":"2026-01-01T12:00:00Z","cwe":["CWE-639"],
 "cvss":null,"latest_retest":null}`

func TestStrixPullerMergesDetail(t *testing.T) {
	var mu sync.Mutex
	unauthenticated := 0
	detailRequests := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != strixDetailAuth {
			unauthenticated++
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/vulnerabilities":
			_, _ = fmt.Fprintf(w, `{"items":[%s,%s,%s],"meta":{"page":1,"has_next":false}}`, strixListItem("v-1", 1), strixListItem("v-2", 2), strixListItem("v-3", 3))
		case "/api/v1/vulnerabilities/v-1":
			detailRequests = append(detailRequests, r.URL.Path)
			_, _ = fmt.Fprint(w, strixDetailV1)
		case "/api/v1/vulnerabilities/v-3":
			detailRequests = append(detailRequests, r.URL.Path)
			_, _ = fmt.Fprint(w, `{"vulnerability":{"id":"v-3","impact":"Wrapped impact.","title":null}}`)
		default:
			detailRequests = append(detailRequests, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	service, store := newTestService(t, StrixPuller{Options: loopbackHTTP})
	mustCreateProfile(t, service, ProfileInput{SourceID: "strix", Pull: &PullInput{Kind: PullKindStrix, Config: strixDetailConfig(server.URL + "/api/v1")}})
	result := syncNow(t, service, "strix")
	if result.Error != "" || result.Status != ProfileStatusHealthy || result.Accepted != 3 || !result.Snapshot {
		t.Fatalf("sync = %+v", result)
	}
	if len(result.Problems) != 1 || !strings.Contains(result.Problems[0], "no detail for 1 finding") {
		t.Fatalf("problems = %v, want one missing-detail note", result.Problems)
	}
	mu.Lock()
	if unauthenticated != 0 || len(detailRequests) != 3 {
		t.Fatalf("unauthenticated = %d, detail requests = %v", unauthenticated, detailRequests)
	}
	mu.Unlock()

	byID := map[string]*ports.VulnerabilityObservation{}
	for _, observation := range store.ObservationsFor("strix") {
		byID[observation.SourceRecordID] = observation
	}
	merged := byID["v-1"]
	if merged == nil || merged.Description != "Order lookup does not check ownership." || merged.Status != StatusSuppressed || merged.SourceStatus != "snoozed" {
		t.Fatalf("v-1 = %+v", merged)
	}
	if merged.CVSSVector != "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" || len(merged.CWEs) != 1 {
		t.Fatalf("v-1 cvss vector = %q, cwes = %v", merged.CVSSVector, merged.CWEs)
	}
	if merged.Attributes["strix.display_id"] != "STRIX-1" || merged.Attributes["strix.scan_id"] != "scan-1" {
		t.Fatalf("v-1 attributes = %v", merged.Attributes)
	}
	detail := merged.Context
	if detail.ScanID != "scan-1" || detail.Impact != "Any user can read other orders." || detail.StatusNote != "Waiting for the next release." {
		t.Fatalf("v-1 context = %+v", detail)
	}
	if detail.SuppressedUntil == nil || !detail.SuppressedUntil.Equal(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("suppressed until = %v", detail.SuppressedUntil)
	}
	if detail.SourceUpdatedAt == nil || !detail.SourceUpdatedAt.Equal(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("source updated at = %v", detail.SourceUpdatedAt)
	}
	remediation := detail.Remediation
	if remediation == nil || remediation.Guidance != "Check that the order belongs to the caller." || remediation.Effort != "low" ||
		remediation.FixReference != "https://git.example.com/shop/pull/7" || remediation.FixAvailable == nil || !*remediation.FixAvailable {
		t.Fatalf("remediation = %+v", remediation)
	}
	evidence := detail.Evidence
	if evidence == nil || evidence.Detail != "Response contained order 2 of a different account." || evidence.Analysis != "The handler loads orders by id only." ||
		!strings.HasPrefix(evidence.Reproduction, "Request another user's order id.\n\nProof-of-concept script:\n") {
		t.Fatalf("evidence = %+v", evidence)
	}
	network := detail.Network
	if network == nil || network.URL != "https://shop.example.com/api/orders/{id}" || network.Method != "GET" || network.Host != "shop.example.com" {
		t.Fatalf("network = %+v", network)
	}
	code := detail.Code
	if code == nil || code.Repository != "https://git.example.com/shop" || code.Branch != "main" || code.File != "api/orders.go" ||
		code.StartLine != 40 || len(code.Locations) != 2 || code.Locations[0].Label != "handler" || code.Locations[1].EndLine != 12 {
		t.Fatalf("code = %+v", code)
	}
	if !strings.Contains(merged.RawRecord, "remediation_steps") {
		t.Fatalf("raw record does not carry the detail fields: %s", merged.RawRecord)
	}

	if missing := byID["v-2"]; missing == nil || missing.Title != "Finding 2" || missing.Context.Impact != "" {
		t.Fatalf("v-2 should keep its list fields: %+v", missing)
	}
	if wrapped := byID["v-3"]; wrapped == nil || wrapped.Title != "Finding 3" || wrapped.Context.Impact != "Wrapped impact." {
		t.Fatalf("v-3 should merge the enveloped detail without erasing list fields: %+v", wrapped)
	}
}

func TestStrixPullerDetailServerErrorFailsRun(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/vulnerabilities" {
			_, _ = fmt.Fprintf(w, `{"items":[%s],"meta":{"has_next":false}}`, strixListItem("v-1", 1))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	service, store := newTestService(t, StrixPuller{Options: loopbackHTTP})
	mustCreateProfile(t, service, ProfileInput{SourceID: "strix", Pull: &PullInput{Kind: PullKindStrix, Config: strixDetailConfig(server.URL)}})
	result := syncNow(t, service, "strix")
	if result.Status != ProfileStatusFailed || result.Pages != 0 || result.Snapshot {
		t.Fatalf("sync = %+v, want a failed run", result)
	}
	if observations := store.ObservationsFor("strix"); len(observations) != 0 {
		t.Fatalf("a failed detail fetch must not ingest the page: %d observations", len(observations))
	}
}

func TestStrixPullerBoundsDetailConcurrency(t *testing.T) {
	const findings = 12
	var inFlight, peak atomic.Int32
	items := make([]string, 0, findings)
	details := map[string]string{}
	for index := 1; index <= findings; index++ {
		id := fmt.Sprintf("v-%d", index)
		items = append(items, strixListItem(id, index))
		details["/vulnerabilities/"+id] = fmt.Sprintf(`{"id":%q,"impact":"detail"}`, id)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/vulnerabilities" {
			_, _ = fmt.Fprintf(w, `{"items":[%s],"meta":{"has_next":false}}`, strings.Join(items, ","))
			return
		}
		current := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			observed := peak.Load()
			if current <= observed || peak.CompareAndSwap(observed, current) {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
		detail, ok := details[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = fmt.Fprint(w, detail)
	}))
	defer server.Close()
	pages := []PullPage{}
	_, err := (StrixPuller{Options: loopbackHTTP}).Pull(context.Background(), PullRequest{Config: map[string]string{
		"api_token": "detail-key", "base_url": server.URL, "finding_types": "live_pentest",
	}}, func(page PullPage) error {
		pages = append(pages, page)
		return nil
	})
	if err != nil {
		t.Fatalf("Pull() error = %v", err)
	}
	if got := peak.Load(); got > strixDetailWorkers || got < 2 {
		t.Fatalf("peak concurrent detail requests = %d, want between 2 and %d", got, strixDetailWorkers)
	}
	if len(pages) != 1 || strings.Count(string(pages[0].Payload), `"impact":"detail"`) != findings {
		t.Fatalf("pages = %d, merged payload = %s", len(pages), pages[0].Payload)
	}
}

func TestStrixPullerDetailStaysOnAPIHost(t *testing.T) {
	var otherHits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		_, _ = fmt.Fprint(w, `{"id":"v-1"}`)
	}))
	defer other.Close()
	var mu sync.Mutex
	detailPaths := []string{}
	redirect := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/vulnerabilities" {
			_, _ = fmt.Fprintf(w, `{"items":[%s,%s,%s],"meta":{"has_next":false}}`,
				strixListItem(other.URL+"/steal", 1), strixListItem("..", 2), strixListItem("v-1", 3))
			return
		}
		mu.Lock()
		detailPaths = append(detailPaths, r.URL.EscapedPath())
		redirecting := redirect
		mu.Unlock()
		if redirecting && r.URL.Path == "/vulnerabilities/v-1" {
			http.Redirect(w, r, other.URL+"/vulnerabilities/v-1", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	pull := func() error {
		_, err := (StrixPuller{Options: loopbackHTTP}).Pull(context.Background(), PullRequest{Config: map[string]string{
			"api_token": "detail-key", "base_url": server.URL, "finding_types": "live_pentest",
		}}, func(PullPage) error { return nil })
		return err
	}
	if err := pull(); err != nil {
		t.Fatalf("Pull() error = %v", err)
	}
	mu.Lock()
	for _, path := range detailPaths {
		if !strings.HasPrefix(path, "/vulnerabilities/") || strings.Count(path, "/") != 2 {
			t.Errorf("detail request escaped its path segment: %s", path)
		}
	}
	if len(detailPaths) != 2 {
		t.Errorf("detail paths = %v, want the URL-shaped id escaped and the dot-dot id skipped", detailPaths)
	}
	redirect = true
	mu.Unlock()
	if err := pull(); err == nil {
		t.Fatal("a redirected detail request should fail the run")
	}
	if hits := otherHits.Load(); hits != 0 {
		t.Fatalf("other host received %d requests", hits)
	}
}

func TestStrixPullerDetailHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/vulnerabilities" {
			_, _ = fmt.Fprintf(w, `{"items":[%s,%s],"meta":{"has_next":false}}`, strixListItem("v-1", 1), strixListItem("v-2", 2))
			return
		}
		cancel()
		<-r.Context().Done()
	}))
	defer server.Close()
	emitted := 0
	_, err := (StrixPuller{Options: loopbackHTTP}).Pull(ctx, PullRequest{Config: map[string]string{
		"api_token": "detail-key", "base_url": server.URL, "finding_types": "live_pentest",
	}}, func(PullPage) error {
		emitted++
		return nil
	})
	if !errors.Is(err, context.Canceled) || emitted != 0 {
		t.Fatalf("Pull() error = %v, emitted = %d; want cancellation before emit", err, emitted)
	}
}

func TestStrixPullerDetailCanBeDisabled(t *testing.T) {
	var detailHits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/vulnerabilities" {
			detailHits.Add(1)
		}
		_, _ = fmt.Fprintf(w, `{"items":[%s],"meta":{"has_next":false}}`, strixListItem("v-1", 1))
	}))
	defer server.Close()
	config := map[string]string{"api_token": "detail-key", "base_url": server.URL, "finding_types": "live_pentest", "fetch_details": "false"}
	puller := StrixPuller{Options: loopbackHTTP}
	if err := puller.ValidateConfig(config); err != nil {
		t.Fatalf("ValidateConfig() error = %v", err)
	}
	if _, err := puller.Pull(context.Background(), PullRequest{Config: config}, func(PullPage) error { return nil }); err != nil {
		t.Fatalf("Pull() error = %v", err)
	}
	if hits := detailHits.Load(); hits != 0 {
		t.Fatalf("detail requests = %d with fetch_details=false", hits)
	}
	config["fetch_details"] = "sometimes"
	if err := puller.ValidateConfig(config); err == nil {
		t.Fatal("ValidateConfig accepted a non-boolean fetch_details")
	}
}

func TestStrixCVSSVectorFromBreakdown(t *testing.T) {
	cases := map[string]struct {
		breakdown any
		want      string
	}{
		"letters": {map[string]any{"attack_vector": "N", "attack_complexity": "H", "privileges_required": "H", "user_interaction": "N", "scope": "U", "confidentiality": "N", "integrity": "L", "availability": "L"}, "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:L/A:L"},
		"words":   {map[string]any{"attack_vector": "network", "attack_complexity": "low", "privileges_required": "none", "user_interaction": "required", "scope": "changed", "confidentiality": "high", "integrity": "high", "availability": "none"}, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N"},
		"missing": {map[string]any{"attack_vector": "N", "attack_complexity": "L"}, ""},
		"invalid": {map[string]any{"attack_vector": "X", "attack_complexity": "L", "privileges_required": "N", "user_interaction": "N", "scope": "U", "confidentiality": "H", "integrity": "H", "availability": "H"}, ""},
		"absent":  {nil, ""},
	}
	for name, tc := range cases {
		if got := cvssVectorFromBreakdown(tc.breakdown); got != tc.want {
			t.Errorf("%s: vector = %q, want %q", name, got, tc.want)
		}
	}
}

func TestNormalizeStrixDetailEdges(t *testing.T) {
	document := mustDecode(t, `{"items":[
 {"id":"d-1","scan_id":"s","title":"Vulnerable package","target":"git.example.com/shop","finding_type":"dependency","severity":"high","status":"open",
  "cvss_vector":"CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","cvss_breakdown":{"attack_vector":"N"},
  "dependency_metadata":{"package":"left-pad","ecosystem":"npm","installed_version":"1.0.0","fixed_version":"1.0.1"}},
 {"id":"l-1","scan_id":"s","title":"Header injection","target":"not a url","finding_type":"live_pentest","endpoint":"https://api.example.com/v1/login","method":"post"},
 {"id":"l-2","scan_id":"s","title":"Relative endpoint","target":"internal-service","finding_type":"live_pentest","endpoint":"/login","poc_script_code":"echo probe"}
]}`)
	drafts, err := normalizeStrix(document)
	if err != nil || len(drafts) != 3 {
		t.Fatalf("normalizeStrix() = %d drafts, %v", len(drafts), err)
	}
	dependency := drafts[0].Observation
	if dependency.CVSSVector != "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Fatalf("a given vector must win over the breakdown: %q", dependency.CVSSVector)
	}
	if remediation := dependency.Context.Remediation; remediation == nil || remediation.FixAvailable == nil || !*remediation.FixAvailable {
		t.Fatalf("a fixed version should mark a fix available: %+v", remediation)
	}
	if network := drafts[1].Observation.Context.Network; network == nil || network.URL != "https://api.example.com/v1/login" || network.Host != "api.example.com" || network.Method != "post" {
		t.Fatalf("absolute endpoint network = %+v", network)
	}
	relative := drafts[2].Observation.Context
	if relative.Network != nil {
		t.Fatalf("a relative endpoint without a URL target must not invent a URL: %+v", relative.Network)
	}
	if relative.Evidence == nil || relative.Evidence.Reproduction != "Proof-of-concept script:\necho probe" {
		t.Fatalf("evidence = %+v", relative.Evidence)
	}
	if relative.Remediation != nil {
		t.Fatalf("no fix information should leave remediation unset: %+v", relative.Remediation)
	}
}

// A white-box pentest names the repository as its target and reports the
// route as endpoint; joining them would point at the code host.
func TestNormalizeStrixRepositoryTargetKeepsRouteOutOfNetwork(t *testing.T) {
	document := mustDecode(t, `{"items":[
 {"id":"w-1","title":"Race","target":"https://github.com/example/app","finding_type":"live_pentest","endpoint":"/organization/{id}/config","method":"PATCH",
  "technical_analysis":"Two writers insert.","assumptions":"Needs two admin sessions.","location_meta":{"branch":"main","repo_url":"https://github.com/example/app"},
  "code_locations":[{"file":"app/service.py","label":"get-or-create","start_line":10,"end_line":20}]},
 {"id":"w-2","title":"Self-hosted","target":"https://git.example.com/team/app","finding_type":"live_pentest","endpoint":"/login",
  "location_meta":{"repo_url":"https://git.example.com/team/app"}}
]}`)
	drafts, err := normalizeStrix(document)
	if err != nil || len(drafts) != 2 {
		t.Fatalf("normalizeStrix() = %d drafts, %v", len(drafts), err)
	}
	for _, draft := range drafts {
		if draft.Observation.Context.Network != nil {
			t.Fatalf("%s: repository target must not produce a network URL: %+v", draft.Observation.SourceRecordID, draft.Observation.Context.Network)
		}
	}
	first := drafts[0].Observation
	if first.Location != "/organization/{id}/config" {
		t.Fatalf("location = %q, want the route", first.Location)
	}
	if code := first.Context.Code; code == nil || code.Repository != "https://github.com/example/app" || len(code.Locations) != 1 {
		t.Fatalf("code = %+v", code)
	}
	if evidence := first.Context.Evidence; evidence == nil || evidence.Analysis != "Two writers insert.\n\nAssumptions: Needs two admin sessions." {
		t.Fatalf("evidence = %+v", evidence)
	}
}
