package vulnpipeline

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

// vulnviewShard mirrors the packed document vulnerability_view.py writes to
// views/vulnerabilities/shards/<sha256>.json.gz: shared fields live in
// templates and each record is [templateIndex, ownFields].
func vulnviewShard() map[string]any {
	return map[string]any{
		"version": float64(1),
		"templates": []any{
			map[string]any{
				"template-id": "CVE-2024-1234",
				"info": map[string]any{
					"name":        "Example TLS certificate vulnerability",
					"description": "A description of the issue",
					"severity":    "high",
					"reference":   []any{"https://nvd.example/cve"},
					"remediation": "Rotate the certificate",
					"tags":        "tls,cert",
				},
			},
			map[string]any{
				"prowler": map[string]any{
					"checkId":      "s3_bucket_public_access",
					"kind":         "misconfiguration",
					"provider":     "aws",
					"resourceType": "AwsS3Bucket",
					"risk":         "Bucket is publicly readable",
					"service":      "s3",
				},
				"info": map[string]any{
					"name":        "Ensure S3 bucket is not public",
					"description": "Public bucket check",
					"severity":    "critical",
					"reference":   "https://prowler.example/check",
				},
			},
		},
		"scans": []any{
			map[string]any{
				"scanId": "scan-nuclei-1",
				"keys":   []any{"nuclei:CVE-2024-1234:host.example.com"},
				"records": []any{
					[]any{
						float64(0),
						map[string]any{
							"host":         "host.example.com",
							"ip":           "10.0.0.1",
							"matched-at":   "https://host.example.com/admin",
							"port":         "443",
							"protocol":     "tcp",
							"source":       "nuclei",
							"timestamp":    "2026-12-10T01:02:03Z",
							"curl-command": "curl -k https://host.example.com/admin",
						},
					},
				},
			},
			map[string]any{
				"scanId": "scan-prowler-9",
				"keys":   []any{"prowler:s3_bucket_public_access:assets-bucket"},
				"records": []any{
					[]any{
						float64(1),
						map[string]any{
							"source": "prowler",
							"prowler": map[string]any{
								"accountId":    "944130631940",
								"accountName":  "sec-dev",
								"findingUid":   "prowler-aws-s3_bucket_public_access-944130631940-us-east-1-assets-bucket",
								"region":       "us-east-1",
								"resourceName": "assets-bucket",
							},
							"timestamp": "2026-12-10T04:05:06Z",
						},
					},
				},
			},
		},
	}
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

func TestNormalizeVulnviewJoinsTemplates(t *testing.T) {
	drafts, err := normalizeVulnview(vulnviewShard())
	if err != nil {
		t.Fatalf("normalizeVulnview: %v", err)
	}
	if len(drafts) != 2 {
		t.Fatalf("drafts = %d, want 2", len(drafts))
	}

	nuclei := drafts[0].Observation
	if nuclei.SourceRecordID != "nuclei:CVE-2024-1234:host.example.com" {
		t.Fatalf("nuclei SourceRecordID = %q", nuclei.SourceRecordID)
	}
	if nuclei.Title != "Example TLS certificate vulnerability" {
		t.Fatalf("nuclei Title = %q", nuclei.Title)
	}
	if drafts[0].RawSeverity != "high" {
		t.Fatalf("nuclei RawSeverity = %q", drafts[0].RawSeverity)
	}
	if nuclei.AssetIdentifier != "host.example.com" {
		t.Fatalf("nuclei AssetIdentifier = %q", nuclei.AssetIdentifier)
	}
	if nuclei.Scanner != "nuclei" {
		t.Fatalf("nuclei Scanner = %q", nuclei.Scanner)
	}
	if nuclei.Attributes["template_id"] != "CVE-2024-1234" {
		t.Fatalf("nuclei template_id attr = %q", nuclei.Attributes["template_id"])
	}
	if nuclei.Attributes["scan_id"] != "scan-nuclei-1" {
		t.Fatalf("nuclei scan_id attr = %q", nuclei.Attributes["scan_id"])
	}
	if len(nuclei.References) == 0 {
		t.Fatal("nuclei references empty")
	}

	prowler := drafts[1].Observation
	if prowler.Title != "Ensure S3 bucket is not public" {
		t.Fatalf("prowler Title = %q", prowler.Title)
	}
	if prowler.SourceRecordID != "prowler:s3_bucket_public_access:assets-bucket" {
		t.Fatalf("prowler SourceRecordID = %q", prowler.SourceRecordID)
	}
	if prowler.Attributes["prowler_account_id"] != "944130631940" {
		t.Fatalf("prowler account attr = %q", prowler.Attributes["prowler_account_id"])
	}
	if prowler.Attributes["prowler_service"] != "s3" {
		t.Fatalf("prowler service attr = %q", prowler.Attributes["prowler_service"])
	}
}

func TestNormalizeVulnviewRejectsBadVersion(t *testing.T) {
	shard := vulnviewShard()
	shard["version"] = float64(99)
	if _, err := normalizeVulnview(shard); !errors.Is(err, errVulnviewShardVersion) {
		t.Fatalf("expected version error, got %v", err)
	}
}

func TestNormalizeVulnviewSkipsMalformedEntries(t *testing.T) {
	shard := vulnviewShard()
	scans := shard["scans"].([]any)
	scans[0].(map[string]any)["records"] = []any{
		"not-a-pair",
		[]any{float64(9), map[string]any{"source": "nuclei", "host": "orphan.example.com"}},
	}
	drafts, err := normalizeVulnview(shard)
	if err != nil {
		t.Fatalf("normalizeVulnview: %v", err)
	}
	// out-of-range template index still yields a record with own fields only.
	if len(drafts) != 2 {
		t.Fatalf("drafts = %d, want 2", len(drafts))
	}
	if drafts[0].Observation.AssetIdentifier != "orphan.example.com" {
		t.Fatalf("orphan AssetIdentifier = %q", drafts[0].Observation.AssetIdentifier)
	}
}

// The ingest path decodes payloads with json.Decoder.UseNumber (service.go
// decodeDocument), so every JSON number reaches the adapter as json.Number,
// not float64. A float64 assertion on version rejects the whole shard, and on
// templateIndex it silently coerces to zero and joins the wrong template.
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
	drafts, err := normalizeVulnview(document)
	if err != nil {
		t.Fatalf("normalizeVulnview: %v", err)
	}
	if len(drafts) != 2 {
		t.Fatalf("drafts = %d, want 2", len(drafts))
	}
	// templateIndex 1 must join the prowler template; a coerced zero would
	// attach the nuclei template-id instead.
	prowler := drafts[1].Observation
	if prowler.Title != "Ensure S3 bucket is not public" {
		t.Fatalf("prowler Title = %q (templateIndex joined the wrong template)", prowler.Title)
	}
	if prowler.Attributes["prowler_account_id"] != "944130631940" {
		t.Fatalf("prowler account attr = %q", prowler.Attributes["prowler_account_id"])
	}
}
