package vulnpipeline

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/writer/cerebro/internal/ports"
)

// fakeGitHubToken is assembled at runtime so secret scanners do not flag the
// fixture.
var fakeGitHubToken = "gh" + "p_" + "abcdefghijklmnopqrstuvwxyz0123456789"

func TestRedactTokensRemovesCredentialShapes(t *testing.T) {
	samples := map[string]string{ //nolint:gosec // Fake credential shapes that the redactor must remove.
		"aws key":      "key " + "AKIA" + "ABCDEFGHIJKLMNOP leaked",
		"jwt":          "token " + "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVl here",
		"github":       fakeGitHubToken,
		"slack":        "xo" + "xb-1234567890-abcdefghij",
		"bearer":       "Authorization uses Bearer abcdefghijklmnopqrstuvwxyz123456",
		"url creds":    "https://admin:" + "hunter2@example.com/path",
		"query secret": "https://example.com/cb?code=1&access_token=abcdef123456&x=1",
		"private key":  "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----",
	}
	leaks := []string{"AKIA" + "ABCDEFGHIJKLMNOP", "c2lnbmF0dXJlLXZhbHVl", "gh" + "p_abcdef", "xo" + "xb-1234567890", "abcdefghijklmnopqrstuvwxyz123456", "hunter2", "abcdef123456", "MIIabc"}
	for name, input := range samples {
		out := redactTokens(input)
		if !strings.Contains(out, redactedMarker) {
			t.Errorf("%s: %q was not redacted", name, out)
		}
		for _, leak := range leaks {
			if strings.Contains(out, leak) {
				t.Errorf("%s: %q still contains %q", name, out, leak)
			}
		}
	}
	prose := "Basic authentication and bearer tokens should rotate; set password policy to 14 characters."
	if out := redactTokens(prose); out != prose {
		t.Errorf("prose was changed: %q", out)
	}
}

func TestRedactEvidenceRemovesHeadersAndPairs(t *testing.T) {
	cmd := "cu" + `rl -X POST -H 'Authorization: Basic dXNlcjpwYXNz' -H "Cookie: session=abc123" -u admin:s3cret -d '{"password":"p4ss","name":"x"}' https://h/api`
	out := redactEvidence(cmd)
	for _, leak := range []string{"dXNlcjpwYXNz", "abc123", "s3cret", "p4ss"} {
		if strings.Contains(out, leak) {
			t.Fatalf("evidence %q still contains %q", out, leak)
		}
	}
	if !strings.Contains(out, `"name":"x"`) || !strings.Contains(out, "https://h/api") {
		t.Fatalf("evidence lost non-secret content: %q", out)
	}
	response := "HTTP/1.1 200 OK\nSet-Cookie: sid=deadbeef; HttpOnly\nContent-Type: text/html"
	if out := redactEvidence(response); strings.Contains(out, "deadbeef") || !strings.Contains(out, "Content-Type: text/html") {
		t.Fatalf("response = %q", out)
	}
}

func TestBoundedRawRecordRedactsAndStaysValidJSON(t *testing.T) {
	record := map[string]any{
		"id":            "r1",
		"password":      "plain",
		"headers":       map[string]any{"Authorization": "Bearer abcdefghijklmnopqrstuvwxyz"},
		"repro_cmd":     "cu" + "rl -H 'X-Api-Key: k123456789' https://h",
		"long":          strings.Repeat("a", 40_000),
		"list":          make([]any, 500),
		"nul\x00key":    "v\x00",
		"deep":          map[string]any{"a": map[string]any{"b": map[string]any{"c": map[string]any{"d": map[string]any{"e": map[string]any{"f": map[string]any{"g": map[string]any{"h": "x"}}}}}}}},
		"number":        json.Number("12"),
		"nested_token":  []any{map[string]any{"token": "t0k3n"}},
		"invalid_utf_8": "a\xffb",
	}
	raw := boundedRawRecord(record, nil)
	if raw == "" || len(raw) > maxRawRecordBytes || !json.Valid([]byte(raw)) {
		t.Fatalf("raw record len=%d valid=%v", len(raw), json.Valid([]byte(raw)))
	}
	for _, leak := range []string{"plain", "abcdefghijklmnopqrstuvwxyz", "k123456789", "t0k3n", "\\u0000"} {
		if strings.Contains(raw, leak) {
			t.Fatalf("raw record still contains %q: %s", leak, raw)
		}
	}
	if boundedRawRecord(nil, nil) != "" {
		t.Fatal("nil record should render empty")
	}
}

func TestSensitiveKeyMatchesVendorVariants(t *testing.T) {
	for _, key := range []string{"share_password_hash", "slack-bot-token", "X-Api-Key", "client.secret", "AWS_SECRET_ACCESS_KEY", "refresh_tokens", "Proxy-Authorization", "Set-Cookie", "ssh_private_key", "pwd"} {
		if !sensitiveKey(key) {
			t.Errorf("sensitiveKey(%q) = false", key)
		}
	}
	for _, key := range []string{"title", "token_count_limit", "description", "fix_effort", "keyword", "status_note"} {
		if sensitiveKey(key) {
			t.Errorf("sensitiveKey(%q) = true", key)
		}
	}
}

func TestNormalizeContextBoundsAndDropsEmptyBlocks(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	future := now.Add(48 * time.Hour)
	detail := ports.VulnerabilityContext{
		SourceURL:       "javascript:alert(1)",
		Impact:          strings.Repeat("x", maxProseBytes+100),
		Tags:            []string{"A", "a", " ", "b"},
		VendorScore:     &ports.VulnerabilityVendorScore{Name: "vpr", Score: 1000},
		Remediation:     &ports.VulnerabilityRemediation{},
		Cloud:           &ports.VulnerabilityCloudContext{Provider: " AWS ", Region: "US-EAST-1"},
		Network:         &ports.VulnerabilityNetworkContext{IP: "not-an-ip", Port: 70000, Method: "get;"},
		Code:            &ports.VulnerabilityCodeContext{Locations: []ports.VulnerabilityCodeLocation{{File: "a.go", StartLine: 9, EndLine: 2}}},
		Compliance:      []ports.VulnerabilityCompliance{{Framework: "CIS", Controls: []string{"1", "1"}}, {Framework: "CIS", Controls: []string{"2"}}, {Framework: ""}},
		Evidence:        &ports.VulnerabilityEvidence{Extracted: []string{" "}},
		SourceUpdatedAt: &future,
	}
	normalizeContext(&detail, now, nil)
	if detail.SourceURL != "" || len(detail.Impact) != maxProseBytes || strings.Join(detail.Tags, ",") != "a,b" {
		t.Fatalf("scalars = %q %d %v", detail.SourceURL, len(detail.Impact), detail.Tags)
	}
	if detail.VendorScore != nil || detail.Remediation != nil || detail.Network != nil || detail.Evidence != nil {
		t.Fatalf("invalid blocks kept: %+v %+v %+v %+v", detail.VendorScore, detail.Remediation, detail.Network, detail.Evidence)
	}
	if detail.Cloud == nil || detail.Cloud.Provider != "aws" || detail.Cloud.Region != "us-east-1" {
		t.Fatalf("cloud = %+v", detail.Cloud)
	}
	if detail.Code == nil || detail.Code.File != "a.go" || detail.Code.StartLine != 9 || detail.Code.EndLine != 9 {
		t.Fatalf("code = %+v", detail.Code)
	}
	if len(detail.Compliance) != 1 || strings.Join(detail.Compliance[0].Controls, ",") != "1,2" {
		t.Fatalf("compliance = %+v", detail.Compliance)
	}
	if !detail.SourceUpdatedAt.Equal(now) {
		t.Fatalf("source updated at = %v, want clamped to %v", detail.SourceUpdatedAt, now)
	}
}

var nativeDetailPayload = `{"schema":"cerebro.vulnerability/v1","scanner":"custom","observations":[{
  "id":"n1","title":"Admin policy attached","severity":"high","check_id":"iam_admin",
  "asset":{"type":"awspolicy","identifier":"arn:aws:iam::aws:policy/AdministratorAccess"},
  "description":"Uses ` + fakeGitHubToken + ` somewhere",
  "remediation":{"guidance":"Detach it","fix_available":true},
  "cloud":{"provider":"aws","account_id":"123456789012","region":"global"},
  "compliance":[{"framework":"CIS 2.0","controls":["1.16"]}],
  "evidence":{"detail":"Cookie: sid=abc","reproduction":"curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz' https://x"},
  "suppressed_until":"2099-01-01T00:00:00Z"
}]}`

func TestNativeFormatCarriesCommonModel(t *testing.T) {
	ctx := context.Background()
	service, _ := newContractService(newMemStore())
	mustContractProfile(t, service, "t", "custom")
	result, err := service.Ingest(ctx, IngestRequest{TenantID: "t", ProfileID: "custom", Payload: []byte(nativeDetailPayload)})
	if err != nil || result.Accepted != 1 {
		t.Fatalf("ingest = %+v, %v", result, err)
	}
	page, err := service.ListObservations(ctx, ports.VulnerabilityObservationFilter{TenantID: "t", CloudAccountID: "123456789012"})
	if err != nil || len(page.Observations) != 1 {
		t.Fatalf("list = %+v, %v", page, err)
	}
	listed := page.Observations[0]
	if listed.Evidence != nil || listed.SourceRecord != nil {
		t.Fatal("list view must not carry evidence or the source record")
	}
	if listed.CheckID != "iam_admin" || listed.Remediation == nil || listed.Remediation.Guidance != "Detach it" || listed.Class != ClassCloudConfig {
		t.Fatalf("listed = %+v", listed)
	}
	if strings.Contains(listed.Description, "ghp_") {
		t.Fatalf("description not redacted: %q", listed.Description)
	}
	detail, err := service.GetObservation(ctx, "t", listed.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Evidence == nil || detail.SourceRecord == nil || detail.SuppressedUntil == nil || detail.SuppressedUntil.Year() != 2099 {
		t.Fatalf("detail = %+v", detail)
	}
	encoded, _ := json.Marshal(detail)
	for _, leak := range []string{"sid=abc", "abcdefghijklmnopqrstuvwxyz", "ghp_abc"} {
		if strings.Contains(string(encoded), leak) {
			t.Fatalf("detail view leaks %q: %s", leak, encoded)
		}
	}
	for _, key := range []string{`"cloud":`, `"remediation":`, `"compliance":`, `"evidence":`, `"source_record":`, `"check_id":"iam_admin"`} {
		if !strings.Contains(string(encoded), key) {
			t.Fatalf("detail view lacks %s: %s", key, encoded)
		}
	}
}

func TestNativeFormatQuarantinesMistypedDetail(t *testing.T) {
	ctx := context.Background()
	service, _ := newContractService(newMemStore())
	mustContractProfile(t, service, "t", "custom")
	payload := `{"schema":"cerebro.vulnerability/v1","observations":[{"id":"n1","title":"x","network":{"port":"443"}}]}`
	result, err := service.Ingest(ctx, IngestRequest{TenantID: "t", ProfileID: "custom", Payload: []byte(payload)})
	if err != nil || result.Accepted != 0 || result.Quarantined != 1 {
		t.Fatalf("ingest = %+v, %v", result, err)
	}
}

func TestGenericMappingFillsCommonModel(t *testing.T) {
	mapping := &Mapping{
		RecordsPath: "items",
		Fields: map[string]FieldRule{
			FieldTitle:            {Paths: []string{"name"}},
			FieldCheckID:          {Paths: []string{"plugin"}},
			FieldRemediation:      {Paths: []string{"solution"}},
			FieldCloudAccountID:   {Paths: []string{"account"}},
			FieldNetworkPort:      {Paths: []string{"port"}},
			FieldExploitAvailable: {Paths: []string{"exploit"}},
			FieldTags:             {Paths: []string{"tags"}},
			FieldCompliance:       {Paths: []string{"controls"}},
			FieldSuppressedUntil:  {Paths: []string{"snooze"}},
		},
	}
	if err := mapping.Validate(); err != nil {
		t.Fatal(err)
	}
	drafts, err := mapping.apply(map[string]any{"items": []any{map[string]any{
		"name": "Old TLS", "plugin": "12345", "solution": "Disable TLS 1.0", "account": "a-1", "port": json.Number("443"),
		"exploit": "yes", "tags": []any{"tls", "crypto"}, "controls": []any{"PCI DSS: 4.1", "NIST"}, "snooze": "2099-05-01",
	}}})
	if err != nil || len(drafts) != 1 {
		t.Fatalf("apply = %v, %v", drafts, err)
	}
	obs, problem := finalizeDraft(drafts[0], finalizeContext{TenantID: "t", ProfileID: "p", IngestedAt: time.Now().UTC()})
	if problem != "" {
		t.Fatal(problem)
	}
	detail := obs.Context
	if obs.CheckID != "12345" || detail.Remediation == nil || detail.Remediation.Guidance != "Disable TLS 1.0" ||
		detail.Cloud == nil || detail.Cloud.AccountID != "a-1" || detail.Network == nil || detail.Network.Port != 443 ||
		detail.ExploitAvailable == nil || !*detail.ExploitAvailable || len(detail.Tags) != 2 ||
		len(detail.Compliance) != 2 || detail.Compliance[0].Controls[0] != "4.1" || detail.SuppressedUntil == nil {
		t.Fatalf("context = %+v", detail)
	}
	if detail.Code != nil || detail.Evidence != nil {
		t.Fatalf("unmapped blocks should be nil: %+v", detail)
	}
}

func TestRedactEvidenceSeesThroughANSIColorCodes(t *testing.T) {
	highlighted := "\x1b[38;5;33mpassword\x1b[0m = \"Zx7Pq2Wm9Lk4\""
	if got := redactEvidence(highlighted); strings.Contains(got, "Zx7Pq2Wm9Lk4") {
		t.Fatalf("redactEvidence(%q) = %q", highlighted, got)
	}
}

// Adapters share one long string across every record that references it, so
// redaction must not scan past what any field can keep.
func TestRedactionInputIsBounded(t *testing.T) {
	long := strings.Repeat("a", 4*maxRedactInputBytes) + " Bearer " + strings.Repeat("b", 40)
	for name, redact := range map[string]func(string) string{"tokens": redactTokens, "evidence": redactEvidence} {
		if got := redact(long); len(got) > maxRedactInputBytes {
			t.Fatalf("%s: output %d bytes, want at most %d", name, len(got), maxRedactInputBytes)
		}
	}
	if maxRedactInputBytes < 2*max(maxProseBytes, maxDescriptionBytes, maxEvidenceBlockBytes) {
		t.Fatalf("maxRedactInputBytes %d leaves no margin over the field limits", maxRedactInputBytes)
	}
}

func TestRawRecordOmitsCapturedSourceText(t *testing.T) {
	raw := boundedRawRecord(map[string]any{
		"region":            map[string]any{"startLine": 4, "snippet": map[string]any{"text": "Zx7Pq2Wm9Lk4"}},
		"extracted-results": []any{"Zx7Pq2Wm9Lk4"},
		"Highlighted":       "Zx7Pq2Wm9Lk4",
		"template-id":       "generic-tokens",
	}, nil)
	if strings.Contains(raw, "Zx7Pq2Wm9Lk4") || !strings.Contains(raw, "generic-tokens") || !strings.Contains(raw, `"startLine":4`) {
		t.Fatalf("raw record = %s", raw)
	}
}

func TestVulnviewSecretTemplateKeepsOnlyNonSecretExtractions(t *testing.T) {
	for _, tc := range []struct {
		id     string
		tags   []string
		secret bool
	}{
		{"tech-detect", []string{"tech"}, false},
		{"nginx-version", []string{"tech", "nginx"}, false},
		{"exposed-config", []string{"config", "exposure"}, true},
		{"slack-webhook", []string{"token", "slack"}, true},
		{"aws-access-key-value", []string{"aws"}, true},
	} {
		if got := vulnviewSecretTemplate(tc.id, tc.tags); got != tc.secret {
			t.Errorf("vulnviewSecretTemplate(%q, %v) = %v, want %v", tc.id, tc.tags, got, tc.secret)
		}
	}
}

func TestNetworkURLMustBeHTTP(t *testing.T) {
	network := normalizeNetwork(&ports.VulnerabilityNetworkContext{Host: "app.example.com", URL: "javascript:alert(1)"}, nil)
	if network == nil || network.URL != "" || network.Host != "app.example.com" {
		t.Fatalf("network = %+v", network)
	}
}

func TestRedactorMemoMatchesDirectRedaction(t *testing.T) {
	r := newRedactor()
	long := strings.Repeat("context ", 100) + "Authorization: Bearer " + strings.Repeat("k", 40) + " password=hunter22 " + fakeGitHubToken
	for _, kind := range []redactionKind{redactKindTokens, redactKindEvidence, redactKindRaw} {
		for _, limit := range []int{64, 512, maxProseBytes} {
			want := redactBounded(kind, long, limit)
			for range 3 {
				if got := r.apply(kind, long, limit); got != want {
					t.Fatalf("kind %d limit %d: memo = %q, direct = %q", kind, limit, got, want)
				}
			}
			if strings.Contains(want, fakeGitHubToken) {
				t.Fatalf("kind %d limit %d kept the token: %q", kind, limit, want)
			}
		}
	}
	if (*redactor)(nil).tokens(long, 64) != redactBounded(redactKindTokens, long, 64) {
		t.Fatal("nil redactor differs from direct redaction")
	}
}

func TestRedactorMemoStaysWithinBudget(t *testing.T) {
	r := newRedactor()
	for i := range maxMemoBytes/(maxProseBytes+memoEntryOverhead) + 50 {
		r.tokens(strconv.Itoa(i)+strings.Repeat("x", maxProseBytes), maxProseBytes)
		if r.bytes > maxMemoBytes {
			t.Fatalf("memo holds %d bytes, budget %d", r.bytes, maxMemoBytes)
		}
	}
}
