package vulnpipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/writer/cerebro/internal/ports"
)

// vulnviewShard mirrors the packed document the vulnerability view builder
// writes: shared fields live in templates, each record is
// [templateIndex, ownFields], and keys[i] is the finding key of records[i].
// It holds one record of every shape the view carries.
func vulnviewShard() map[string]any {
	return map[string]any{
		"version": float64(1),
		"templates": []any{
			map[string]any{
				"template-id": "exposed-config",
				"info": map[string]any{
					"name":        "Exposed configuration file",
					"description": "A configuration file is served publicly",
					"severity":    "medium",
					"reference":   "https://ref.example.com/exposed-config",
					"remediation": "Remove the file from the web root",
					"tags":        "exposure,config",
				},
			},
			map[string]any{
				"template-id": "s3_bucket_public_access",
				"info": map[string]any{
					"name":        "Ensure S3 buckets block public access",
					"description": "Public bucket check",
					"severity":    "high",
					"reference":   []any{"https://docs.example.com/s3-public"},
					"remediation": "Enable the bucket's public access block.",
					"tags":        []any{"prowler", "aws", "s3", "builtin"},
				},
				"prowler": map[string]any{
					"checkId":      "s3_bucket_public_access",
					"compliance":   map[string]any{"CIS-2.0": []any{"2.1.1", "2.1.2"}, "SOC2": "cc_6_1"},
					"kind":         "builtin",
					"provider":     "aws",
					"resourceType": "AwsS3Bucket",
					"risk":         "Anyone on the internet can read the bucket's objects.",
					"service":      "s3",
				},
			},
			map[string]any{},
			map[string]any{
				"template-id": "workflow-injection",
				"info": map[string]any{
					"name":     "Workflow script injection",
					"severity": "high",
					"tags":     []any{"github", "gatox"},
				},
			},
		},
		"scans": []any{
			map[string]any{
				"scanId": "scan-nuclei",
				"keys":   []any{map[string]any{"id": "nuc-1"}},
				"records": []any{
					[]any{float64(0), map[string]any{
						"host":              "https://app.example.com",
						"ip":                "192.0.2.10",
						"matched-at":        "https://app.example.com/config.yml",
						"matcher-name":      "status-200",
						"extracted-results": []any{"env: production"},
						"curl-command":      "curl -X GET https://app.example.com/config.yml",
						"timestamp":         "2026-10-30T01:00:00Z",
					}},
				},
			},
			map[string]any{
				"scanId": "scan-prowler",
				"keys":   []any{map[string]any{"id": "pr-1"}},
				"records": []any{
					[]any{float64(1), map[string]any{
						"host":         "arn:aws:s3:::bucket-one",
						"matched-at":   "arn:aws:s3:::bucket-one",
						"matcher-name": "S3 Bucket bucket-one is publicly readable.",
						"timestamp":    "2026-10-30T00:00:00Z",
						"prowler": map[string]any{
							"accountId":    "123456789012",
							"accountName":  "Example Account",
							"findingUid":   "uid-1",
							"region":       "us-east-1",
							"resourceName": "bucket-one",
						},
					}},
				},
			},
			map[string]any{
				"scanId": "scan-naabu",
				"keys":   []any{map[string]any{"id": "port-1"}, nil},
				"records": []any{
					[]any{float64(2), map[string]any{"host": "app.example.com", "ip": "192.0.2.10", "port": float64(443), "protocol": "tcp", "timestamp": "2026-10-30T02:00:00Z"}},
					[]any{float64(2), map[string]any{"host": "bad.example.com", "port": "not-a-port"}},
				},
			},
			map[string]any{
				"scanId": "scan-subfinder",
				"keys":   []any{map[string]any{"alerts": map[string]any{"dangling_cname": "dns-1"}}, nil},
				"records": []any{
					[]any{float64(2), map[string]any{
						"host":      "old.example.com",
						"input":     "example.com",
						"source":    "crtsh",
						"timestamp": "2026-10-30T03:00:00Z",
						"dns_analysis": map[string]any{
							"cname_chain": []any{"old.example.com", "gone.example.net"},
							"alerts": []any{
								map[string]any{"alert": "dangling_cname", "severity": "high", "detail": "CNAME points at an unclaimed host", "service": "cdn", "cname_target": "gone.example.net"},
								map[string]any{"alert": "nxdomain", "severity": "info", "detail": "Does not resolve"},
							},
						},
					}},
					[]any{float64(2), map[string]any{"host": "www.example.com", "input": "example.com", "source": "dnsx"}},
				},
			},
			map[string]any{
				"scanId": "scan-github",
				"keys":   []any{map[string]any{"id": "gh-1"}},
				"records": []any{
					[]any{float64(3), map[string]any{
						"host":         "example-org/app",
						"matched-at":   "https://github.com/example-org/app",
						"matcher-name": "untrusted input reaches a run step",
						"timestamp":    "2026-10-30T04:00:00Z",
						"github": map[string]any{
							"findingId":    "gh-1",
							"family":       "gatox",
							"organization": "example-org",
							"repository":   "example-org/app",
							"checkId":      "workflow-injection",
							"location":     ".github/workflows/ci.yml",
							"confidence":   "high",
						},
					}},
				},
			},
		},
	}
}

var vulnviewTestContext = finalizeContext{
	TenantID: "tenant-a", ProfileID: "vulnview", SourceID: "vulnview", Format: FormatVulnview,
	BatchID: "vbat_test", IngestedAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
}

// finalizeVulnview normalizes a shard and finalizes every draft, failing on
// any quarantined record, and indexes the observations by scanner.
func finalizeVulnview(t *testing.T, document any) map[string][]*ports.VulnerabilityObservation {
	t.Helper()
	drafts, err := normalizeVulnview(document)
	if err != nil {
		t.Fatalf("normalizeVulnview: %v", err)
	}
	out := map[string][]*ports.VulnerabilityObservation{}
	for _, draft := range drafts {
		observation, problem := finalizeDraft(draft, vulnviewTestContext)
		if problem != "" {
			t.Fatalf("record quarantined: %s (%v)", problem, draft.Raw)
		}
		out[observation.Scanner] = append(out[observation.Scanner], observation)
	}
	return out
}

func onlyObservation(t *testing.T, byScanner map[string][]*ports.VulnerabilityObservation, scanner string) *ports.VulnerabilityObservation {
	t.Helper()
	if len(byScanner[scanner]) != 1 {
		t.Fatalf("%s observations = %d, want 1", scanner, len(byScanner[scanner]))
	}
	return byScanner[scanner][0]
}

func TestDetectFormatVulnviewShard(t *testing.T) {
	if got := detectFormat(vulnviewShard()); got != FormatVulnview {
		t.Fatalf("detectFormat = %q, want %q", got, FormatVulnview)
	}
}

func TestDetectFormatRejectsForeignVersion(t *testing.T) {
	shard := vulnviewShard()
	shard["version"] = float64(2)
	if got := detectFormat(shard); got != FormatGeneric {
		t.Fatalf("detectFormat = %q, want %q (unrecognized packed doc falls to generic)", got, FormatGeneric)
	}
}

func TestNormalizeVulnviewRejectsBadVersion(t *testing.T) {
	shard := vulnviewShard()
	shard["version"] = float64(99)
	if _, err := normalizeVulnview(shard); !errors.Is(err, errVulnviewShardVersion) {
		t.Fatalf("expected version error, got %v", err)
	}
}

func TestNormalizeVulnviewInfersScannerFromShape(t *testing.T) {
	byScanner := finalizeVulnview(t, vulnviewShard())
	total := 0
	for _, observations := range byScanner {
		total += len(observations)
	}
	// One finding per scan: the bad naabu port, the alert-less subdomain, and
	// the informational DNS alert are inventory, not findings.
	if total != 5 {
		t.Fatalf("observations = %d, want 5: %v", total, byScanner)
	}
	for _, scanner := range []string{vulnviewScannerNuclei, vulnviewScannerProwler, vulnviewScannerNaabu, vulnviewScannerSubfinder, vulnviewScannerGitHub} {
		onlyObservation(t, byScanner, scanner)
	}
}

func TestNormalizeVulnviewProwlerRecord(t *testing.T) {
	obs := onlyObservation(t, finalizeVulnview(t, vulnviewShard()), vulnviewScannerProwler)
	if obs.SourceRecordID != `{"id":"pr-1"}` || obs.ID != ObservationID("tenant-a", "vulnview", `{"id":"pr-1"}`) {
		t.Fatalf("identity = %q / %q", obs.SourceRecordID, obs.ID)
	}
	if obs.Title != "Ensure S3 buckets block public access" || obs.CheckID != "s3_bucket_public_access" || obs.Context.CheckName != obs.Title {
		t.Fatalf("title/check = %q / %q / %q", obs.Title, obs.CheckID, obs.Context.CheckName)
	}
	if obs.Class != ClassCloudConfig || obs.Severity != SeverityHigh || obs.Status != StatusOpen {
		t.Fatalf("class/severity/status = %q / %q / %q", obs.Class, obs.Severity, obs.Status)
	}
	if obs.AssetIdentifier != "arn:aws:s3:::bucket-one" || obs.AssetName != "bucket-one" || obs.AssetType != "awss3bucket" {
		t.Fatalf("asset = %q / %q / %q", obs.AssetIdentifier, obs.AssetName, obs.AssetType)
	}
	if obs.Location != "" {
		t.Fatalf("Location repeats the resource: %q", obs.Location)
	}
	if obs.Description != "Public bucket check" || obs.Context.Impact != "Anyone on the internet can read the bucket's objects." {
		t.Fatalf("description/impact = %q / %q", obs.Description, obs.Context.Impact)
	}
	if obs.Context.Remediation == nil || obs.Context.Remediation.Guidance != "Enable the bucket's public access block." {
		t.Fatalf("remediation = %+v", obs.Context.Remediation)
	}
	cloud := obs.Context.Cloud
	want := ports.VulnerabilityCloudContext{Provider: "aws", AccountID: "123456789012", AccountName: "Example Account", Region: "us-east-1", Service: "s3", ResourceType: "AwsS3Bucket", ResourceID: "arn:aws:s3:::bucket-one"}
	if cloud == nil || *cloud != want {
		t.Fatalf("cloud = %+v, want %+v", cloud, want)
	}
	if len(obs.Context.Compliance) != 2 || obs.Context.Compliance[0].Framework != "CIS-2.0" || strings.Join(obs.Context.Compliance[0].Controls, ",") != "2.1.1,2.1.2" ||
		obs.Context.Compliance[1].Framework != "SOC2" || strings.Join(obs.Context.Compliance[1].Controls, ",") != "cc_6_1" {
		t.Fatalf("compliance = %+v", obs.Context.Compliance)
	}
	if obs.Context.Evidence == nil || obs.Context.Evidence.Detail != "S3 Bucket bucket-one is publicly readable." {
		t.Fatalf("evidence = %+v", obs.Context.Evidence)
	}
	if obs.Context.ScanID != "scan-prowler" || strings.Join(obs.Context.Tags, ",") != "prowler,aws,s3,builtin" || len(obs.References) != 1 {
		t.Fatalf("scan/tags/references = %q / %v / %v", obs.Context.ScanID, obs.Context.Tags, obs.References)
	}
	if obs.Attributes["vulnview.prowler_finding_uid"] != "uid-1" {
		t.Fatalf("attributes = %v", obs.Attributes)
	}
	if obs.ObservedAt != time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC) {
		t.Fatalf("observed at = %v", obs.ObservedAt)
	}
}

func TestNormalizeVulnviewProwlerWithoutKeyUsesFindingUID(t *testing.T) {
	shard := vulnviewShard()
	shard["scans"].([]any)[1].(map[string]any)["keys"] = []any{nil}
	obs := onlyObservation(t, finalizeVulnview(t, shard), vulnviewScannerProwler)
	if obs.SourceRecordID != "uid-1" {
		t.Fatalf("SourceRecordID = %q, want the prowler finding uid", obs.SourceRecordID)
	}
}

func TestNormalizeVulnviewNucleiRecord(t *testing.T) {
	obs := onlyObservation(t, finalizeVulnview(t, vulnviewShard()), vulnviewScannerNuclei)
	if obs.SourceRecordID != `{"id":"nuc-1"}` || obs.CheckID != "exposed-config" || obs.Title != "Exposed configuration file" {
		t.Fatalf("identity/check/title = %q / %q / %q", obs.SourceRecordID, obs.CheckID, obs.Title)
	}
	if obs.Class != ClassWebApplication || obs.Severity != SeverityMedium {
		t.Fatalf("class/severity = %q / %q", obs.Class, obs.Severity)
	}
	if obs.AssetIdentifier != "https://app.example.com" || obs.Location != "https://app.example.com/config.yml" {
		t.Fatalf("asset/location = %q / %q", obs.AssetIdentifier, obs.Location)
	}
	network := obs.Context.Network
	if network == nil || network.Host != "app.example.com" || network.IP != "192.0.2.10" || network.URL != "https://app.example.com/config.yml" {
		t.Fatalf("network = %+v", network)
	}
	evidence := obs.Context.Evidence
	// An exposure template's extractions can be the exposed secret, so they
	// are dropped.
	if evidence == nil || evidence.Detail != "status-200" || len(evidence.Extracted) != 0 || !strings.HasPrefix(evidence.Reproduction, "curl -X GET") {
		t.Fatalf("evidence = %+v", evidence)
	}
	if strings.Join(obs.Context.Tags, ",") != "exposure,config" || obs.Context.Remediation == nil || obs.Context.Remediation.Guidance != "Remove the file from the web root" {
		t.Fatalf("tags/remediation = %v / %+v", obs.Context.Tags, obs.Context.Remediation)
	}
	if strings.Join(obs.References, ",") != "https://ref.example.com/exposed-config" || obs.Context.ScanID != "scan-nuclei" {
		t.Fatalf("references/scan = %v / %q", obs.References, obs.Context.ScanID)
	}
}

// A template record without a producer key keeps the derived identity the
// earlier declarative mapping gave it: the same title, asset, and location.
func TestNormalizeVulnviewKeylessTemplateKeepsDerivedIdentity(t *testing.T) {
	shard := vulnviewShard()
	nuclei := shard["scans"].([]any)[0].(map[string]any)
	nuclei["keys"] = []any{nil, nil}
	nuclei["records"] = append(nuclei["records"].([]any), []any{float64(2), map[string]any{"name": "Top-level name only", "matched": "https://alt.example.com"}})
	byScanner := finalizeVulnview(t, shard)
	keyed := onlyObservation(t, byScanner, vulnviewScannerNuclei)
	want := "derived:" + shortHash("exposed-config", "exposed configuration file", "https://app.example.com", "", "", "", "https://app.example.com/config.yml")
	if keyed.SourceRecordID != want {
		t.Fatalf("derived SourceRecordID = %q, want %q", keyed.SourceRecordID, want)
	}
	nameOnly := onlyObservation(t, byScanner, "")
	want = "derived:" + shortHash("", "top-level name only", "https://alt.example.com", "", "", "", "https://alt.example.com")
	if nameOnly.SourceRecordID != want || nameOnly.Class != ClassWebApplication {
		t.Fatalf("name-only record = %q / %q, want %q", nameOnly.SourceRecordID, nameOnly.Class, want)
	}
}

func TestNormalizeVulnviewOpenPortRecord(t *testing.T) {
	obs := onlyObservation(t, finalizeVulnview(t, vulnviewShard()), vulnviewScannerNaabu)
	if obs.SourceRecordID != `{"id":"port-1"}` || obs.Title != "Open port 443/tcp on app.example.com" || obs.CheckID != vulnviewOpenPortCheck {
		t.Fatalf("identity/title/check = %q / %q / %q", obs.SourceRecordID, obs.Title, obs.CheckID)
	}
	if obs.Severity != SeverityInfo || obs.Class != ClassHost || obs.AssetIdentifier != "app.example.com" || obs.Location != "app.example.com:443" {
		t.Fatalf("severity/class/asset/location = %q / %q / %q / %q", obs.Severity, obs.Class, obs.AssetIdentifier, obs.Location)
	}
	want := ports.VulnerabilityNetworkContext{Host: "app.example.com", IP: "192.0.2.10", Port: 443, Protocol: "tcp"}
	if obs.Context.Network == nil || *obs.Context.Network != want {
		t.Fatalf("network = %+v", obs.Context.Network)
	}
}

func TestNormalizeVulnviewSubfinderAlerts(t *testing.T) {
	obs := onlyObservation(t, finalizeVulnview(t, vulnviewShard()), vulnviewScannerSubfinder)
	if obs.SourceRecordID != `{"id":"dns-1"}` || obs.Title != "DNS: dangling_cname" || obs.CheckID != "dangling_cname" {
		t.Fatalf("identity/title/check = %q / %q / %q", obs.SourceRecordID, obs.Title, obs.CheckID)
	}
	if obs.Severity != SeverityHigh || obs.Class != ClassHost || obs.AssetIdentifier != "old.example.com" || obs.AssetType != "domain" {
		t.Fatalf("severity/class/asset = %q / %q / %q / %q", obs.Severity, obs.Class, obs.AssetIdentifier, obs.AssetType)
	}
	if obs.Context.Evidence == nil || obs.Context.Evidence.Detail != "CNAME points at an unclaimed host" || strings.Join(obs.Context.Evidence.Extracted, ",") != "old.example.com,gone.example.net" {
		t.Fatalf("evidence = %+v", obs.Context.Evidence)
	}
	if obs.Attributes["vulnview.source"] != "crtsh" || obs.Attributes["vulnview.input"] != "example.com" || obs.Context.Network == nil || obs.Context.Network.Service != "cdn" {
		t.Fatalf("attributes/network = %v / %+v", obs.Attributes, obs.Context.Network)
	}
}

func TestNormalizeVulnviewSubfinderEmitsEveryAlert(t *testing.T) {
	shard := vulnviewShard()
	subfinder := shard["scans"].([]any)[3].(map[string]any)
	record := subfinder["records"].([]any)[0].([]any)[1].(map[string]any)
	analysis := record["dns_analysis"].(map[string]any)
	analysis["alerts"] = append(analysis["alerts"].([]any),
		map[string]any{"alert": "missing_caa", "severity": "low", "detail": "No CAA record"},
		map[string]any{"alert": "dangling_cname", "severity": "high", "detail": "duplicate"},
		"not-an-alert",
	)
	subfinder["keys"].([]any)[0] = map[string]any{"alerts": map[string]any{"dangling_cname": "dns-1", "missing_caa": "dns-2"}}
	observations := finalizeVulnview(t, shard)[vulnviewScannerSubfinder]
	ids := []string{}
	for _, observation := range observations {
		ids = append(ids, observation.SourceRecordID)
	}
	if strings.Join(ids, " ") != `{"id":"dns-1"} {"id":"dns-2"}` {
		t.Fatalf("subfinder ids = %v", ids)
	}
}

func TestNormalizeVulnviewGitHubRecord(t *testing.T) {
	obs := onlyObservation(t, finalizeVulnview(t, vulnviewShard()), vulnviewScannerGitHub)
	if obs.SourceRecordID != `{"id":"gh-1"}` || obs.CheckID != "workflow-injection" || obs.Title != "Workflow script injection" {
		t.Fatalf("identity/check/title = %q / %q / %q", obs.SourceRecordID, obs.CheckID, obs.Title)
	}
	if obs.Class != ClassCode || obs.AssetType != "repository" || obs.AssetIdentifier != "example-org/app" {
		t.Fatalf("class/asset = %q / %q / %q", obs.Class, obs.AssetType, obs.AssetIdentifier)
	}
	if obs.Context.Code == nil || obs.Context.Code.Repository != "example-org/app" || obs.Context.Code.File != ".github/workflows/ci.yml" {
		t.Fatalf("code = %+v", obs.Context.Code)
	}
	if obs.Context.SourceURL != "https://github.com/example-org/app" || obs.Attributes["vulnview.github_family"] != "gatox" {
		t.Fatalf("source url/attributes = %q / %v", obs.Context.SourceURL, obs.Attributes)
	}
}

func TestNormalizeVulnviewQuarantinesMalformedEntries(t *testing.T) {
	shard := vulnviewShard()
	scans := shard["scans"].([]any)
	scans[0].(map[string]any)["records"] = []any{
		"not-a-pair",
		[]any{float64(9), map[string]any{"host": "orphan.example.com"}},
		[]any{float64(0), "not-an-object"},
	}
	scans[0].(map[string]any)["keys"] = []any{nil, nil, nil}
	shard["scans"] = append(scans, "not-a-scan")
	drafts, err := normalizeVulnview(shard)
	if err != nil {
		t.Fatalf("normalizeVulnview: %v", err)
	}
	problems := []string{}
	for _, draft := range drafts {
		if draft.Problem != "" {
			problems = append(problems, draft.Problem)
		}
	}
	if len(problems) != 4 {
		t.Fatalf("problems = %v, want 4", problems)
	}
}

// keys pair with records by position, so a scan whose lists differ in length
// has no trustworthy identities and every record in it is held back.
func TestNormalizeVulnviewQuarantinesUnpairedKeys(t *testing.T) {
	shard := vulnviewShard()
	naabu := shard["scans"].([]any)[2].(map[string]any)
	naabu["keys"] = []any{map[string]any{"id": "port-1"}}
	drafts, err := normalizeVulnview(shard)
	if err != nil {
		t.Fatalf("normalizeVulnview: %v", err)
	}
	quarantined := 0
	for _, draft := range drafts {
		if draft.Problem != "" {
			quarantined++
			if !strings.Contains(draft.Problem, "keys do not pair") {
				t.Fatalf("problem = %q", draft.Problem)
			}
		}
		if draft.Observation.Scanner == vulnviewScannerNaabu {
			t.Fatal("a record of the unpaired scan was emitted")
		}
	}
	if quarantined != 2 {
		t.Fatalf("quarantined = %d, want both records of the unpaired scan", quarantined)
	}
}

func TestNormalizeVulnviewDoesNotLeakSharedProwlerFields(t *testing.T) {
	shard := vulnviewShard()
	prowler := shard["scans"].([]any)[1].(map[string]any)
	prowler["keys"] = []any{map[string]any{"id": "pr-1"}, map[string]any{"id": "pr-2"}}
	prowler["records"] = append(prowler["records"].([]any), []any{float64(1), map[string]any{
		"host": "arn:aws:s3:::bucket-two", "prowler": map[string]any{"accountId": "123456789012", "region": "us-west-2"},
	}})
	observations := finalizeVulnview(t, shard)[vulnviewScannerProwler]
	if len(observations) != 2 {
		t.Fatalf("prowler observations = %d", len(observations))
	}
	second := observations[1]
	if second.AssetName != "arn:aws:s3:::bucket-two" || second.Attributes["vulnview.prowler_finding_uid"] != "" || second.Context.Cloud.Region != "us-west-2" {
		t.Fatalf("second record inherited the first record's own fields: %+v %v", second.Context.Cloud, second.Attributes)
	}
}

func TestVulnviewRemediationShapes(t *testing.T) {
	cases := []struct {
		value    any
		guidance string
		link     string
	}{
		{value: "Rotate the key", guidance: "Rotate the key"},
		{value: []any{"Step one", "Step two"}, guidance: "Step one\nStep two"},
		{value: map[string]any{"text": "Restrict the policy", "url": "https://docs.example.com/fix"}, guidance: "Restrict the policy", link: "https://docs.example.com/fix"},
	}
	for _, tc := range cases {
		got := vulnviewRemediation(tc.value)
		if got == nil || got.Guidance != tc.guidance || got.FixReference != tc.link {
			t.Errorf("vulnviewRemediation(%v) = %+v", tc.value, got)
		}
	}
	if vulnviewRemediation(nil) != nil {
		t.Error("missing remediation should stay nil")
	}
}

// The ingest path decodes payloads with json.Decoder.UseNumber (service.go
// decodeDocument), so every JSON number reaches the adapter as json.Number,
// not float64. A float64 assertion on version rejects the whole shard, and on
// templateIndex or port it silently coerces to zero.
func TestVulnviewShardUseNumberDecode(t *testing.T) {
	encoded, err := json.Marshal(vulnviewShard())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var document any
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	if err := decoder.Decode(&document); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got := detectFormat(document); got != FormatVulnview {
		t.Fatalf("detectFormat = %q, want %q under UseNumber decode", got, FormatVulnview)
	}
	byScanner := finalizeVulnview(t, document)
	prowler := onlyObservation(t, byScanner, vulnviewScannerProwler)
	if prowler.Title != "Ensure S3 buckets block public access" || prowler.Context.Cloud == nil || prowler.Context.Cloud.AccountID != "123456789012" {
		t.Fatalf("prowler = %q / %+v (templateIndex joined the wrong template)", prowler.Title, prowler.Context.Cloud)
	}
	if port := onlyObservation(t, byScanner, vulnviewScannerNaabu); port.Context.Network.Port != 443 {
		t.Fatalf("port = %d", port.Context.Network.Port)
	}
}

// Quarantined records block snapshot resolution, so a view that mixes every
// record shape must normalize without quarantining any of them.
func TestVulnviewMixedShardResolvesSnapshot(t *testing.T) {
	encode := func(shard map[string]any) string {
		encoded, err := json.Marshal(shard)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return string(encoded)
	}
	shard := vulnviewShard()
	bucket := &fakeS3{objects: map[string]string{
		"view/manifest.json":  `{"version":1,"signature":"sig-a","shards":[{"id":"s1"}]}`,
		"view/shards/s1.json": encode(shard),
	}}
	service, store := newTestService(t, ambientS3(bucket))
	mustCreateProfile(t, service, ProfileInput{SourceID: "vulnview", Pull: &PullInput{Kind: PullKindS3, Config: map[string]string{
		"bucket": "vuln-exports", "prefix": "view/", "mode": s3ModeManifest, "shard_suffix": ".json",
	}}})
	result := syncNow(t, service, "vulnview")
	if result.Error != "" || result.Quarantined != 0 || result.Accepted != 5 || !result.Snapshot {
		t.Fatalf("first sync = %+v", result)
	}
	shard["scans"] = shard["scans"].([]any)[1:]
	bucket.objects["view/shards/s1.json"] = encode(shard)
	bucket.objects["view/manifest.json"] = `{"version":1,"signature":"sig-b","shards":[{"id":"s1"}]}`
	result = syncNow(t, service, "vulnview")
	if result.Quarantined != 0 || result.Resolved != 1 || !result.Snapshot {
		t.Fatalf("second sync = %+v", result)
	}
	quarantine, err := store.ListVulnerabilityQuarantineRecords(context.Background(), "tenant-a", "vulnview", 10)
	if err != nil || len(quarantine) != 0 {
		t.Fatalf("quarantine = %+v, %v", quarantine, err)
	}
	for _, observation := range store.ObservationsFor("vulnview") {
		if (observation.Scanner == vulnviewScannerNuclei) != (observation.ResolvedAt != nil) {
			t.Fatalf("observation %s (%s) resolution = %v", observation.SourceRecordID, observation.Scanner, observation.ResolvedAt)
		}
	}
}

// Shards are content addressed, so an unchanged manifest is delivered once.
// Bumping the adapter revision must deliver it again and process it instead
// of replaying the cached batch result.
func TestVulnviewRevisionBumpRedeliversUnchangedManifest(t *testing.T) {
	encoded, err := json.Marshal(vulnviewShard())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	bucket := &fakeS3{objects: map[string]string{
		"view/manifest.json":  `{"version":1,"signature":"sig-a","shards":[{"id":"s1"}]}`,
		"view/shards/s1.json": string(encoded),
	}}
	service, _ := newTestService(t, ambientS3(bucket))
	mustCreateProfile(t, service, ProfileInput{SourceID: "vulnview", Pull: &PullInput{Kind: PullKindS3, Config: map[string]string{
		"bucket": "vuln-exports", "prefix": "view/", "mode": s3ModeManifest, "shard_suffix": ".json",
	}}})
	if result := syncNow(t, service, "vulnview"); result.Error != "" || result.Accepted != 5 {
		t.Fatalf("first sync = %+v", result)
	}
	if result := syncNow(t, service, "vulnview"); result.Error != "" || result.Accepted != 0 {
		t.Fatalf("unchanged manifest should not be delivered again: %+v", result)
	}

	previous := builtinRevisions[FormatVulnview]
	builtinRevisions[FormatVulnview] = previous + 1
	t.Cleanup(func() { builtinRevisions[FormatVulnview] = previous })
	if result := syncNow(t, service, "vulnview"); result.Error != "" || result.Accepted != 5 || result.Quarantined != 0 || !result.Snapshot {
		t.Fatalf("sync after a revision bump = %+v", result)
	}
	if result := syncNow(t, service, "vulnview"); result.Error != "" || result.Accepted != 0 {
		t.Fatalf("the new revision should be delivered once: %+v", result)
	}
}
