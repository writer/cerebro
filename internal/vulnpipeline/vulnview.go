package vulnpipeline

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// FormatVulnview decodes the vulnview materialized-view shard document pulled
// from s3://<results-bucket>/views/vulnerabilities/shards/<sha256>.json.gz.
// Shards are content-addressed, so the S3 puller in incremental mode delivers
// each shard exactly once and identical content never produces a second
// delivery.
//
// vulnviewShardVersion is the FORMAT_VERSION written by vulnview's
// vulnerability_view builder; decoding fails closed on any other version.
const vulnviewShardVersion = 1

// errVulnviewShardVersion marks a shard written with a FORMAT_VERSION the
// adapter does not know how to unpack; decoding fails closed on it.
var errVulnviewShardVersion = errors.New("unsupported vulnview shard version")

// vulnviewInt coerces a decoded JSON number to int. Documents decoded with
// json.Decoder.UseNumber carry json.Number, not float64, so a plain float64
// assertion silently rejects (version) or coerces to zero (templateIndex).
func vulnviewInt(value any) (int, bool) {
	switch typed := value.(type) {
	case float64:
		return int(typed), true
	case json.Number:
		if parsed, err := typed.Int64(); err == nil {
			return int(parsed), true
		}
	}
	return 0, false
}

// A shard packs records to deduplicate shared fields: templates[i] holds the
// shared info/template-id/prowler block and every scan's records entry is
// [templateIndex, ownFields]. The adapter rejoins them into flat records so
// the declarative mapping normalizes each record like any other format.
func isVulnviewShard(document any) bool {
	typed, ok := document.(map[string]any)
	if !ok {
		return false
	}
	if version, ok := vulnviewInt(typed["version"]); !ok || version != vulnviewShardVersion {
		return false
	}
	_, hasTemplates := typed["templates"].([]any)
	_, hasScans := typed["scans"].([]any)
	return hasTemplates && hasScans
}

func normalizeVulnview(document any) ([]Draft, error) {
	root, _ := document.(map[string]any)
	if root == nil {
		return nil, fmt.Errorf("%s document must be a JSON object", FormatVulnview)
	}
	version, ok := vulnviewInt(root["version"])
	if !ok || version != vulnviewShardVersion {
		return nil, fmt.Errorf("%w: %s document requires version %d", errVulnviewShardVersion, FormatVulnview, vulnviewShardVersion)
	}
	templates, _ := root["templates"].([]any)
	scans, ok := root["scans"].([]any)
	if !ok {
		return nil, fmt.Errorf("%s document requires a scans array", FormatVulnview)
	}
	records := []any{}
	for _, scanValue := range scans {
		scan, _ := scanValue.(map[string]any)
		if scan == nil {
			continue
		}
		scanID := text(scan, "scanId")
		entries, _ := scan["records"].([]any)
		keys, _ := scan["keys"].([]any)
		for i, entry := range entries {
			pair, _ := entry.([]any)
			if len(pair) != 2 {
				continue
			}
			templateIndex, ok := vulnviewInt(pair[0])
			if !ok {
				continue
			}
			own, _ := pair[1].(map[string]any)
			record := vulnviewMergeRecord(templates, templateIndex, own)
			if record == nil {
				continue
			}
			if scanID != "" {
				record["scan_id"] = scanID
			}
			if i < len(keys) {
				if key := vulnviewFindingKey(keys[i]); key != "" {
					record["finding_key"] = key
				}
			}
			records = append(records, record)
		}
	}
	drafts, err := vulnviewMapping.apply(map[string]any{"records": records})
	if err != nil {
		return nil, err
	}
	for i := range drafts {
		if record, ok := drafts[i].Raw.(map[string]any); ok {
			drafts[i].Observation.Attributes = vulnviewAttributes(record)
		}
	}
	return drafts, nil
}

// vulnviewMergeRecord rejoins one record's shared template with its own
// fields. The prowler block is split the same way, so it merges field-by-field.
func vulnviewMergeRecord(templates []any, templateIndex int, own map[string]any) map[string]any {
	if own == nil {
		return nil
	}
	merged := map[string]any{}
	if templateIndex >= 0 && templateIndex < len(templates) {
		if template, ok := templates[templateIndex].(map[string]any); ok {
			for key, value := range template {
				merged[key] = value
			}
		}
	}
	for key, value := range own {
		if key == "prowler" {
			if shared, ok := merged["prowler"].(map[string]any); ok {
				if ownProwler, ok := value.(map[string]any); ok {
					for pk, pv := range ownProwler {
						shared[pk] = pv
					}
					continue
				}
			}
		}
		merged[key] = value
	}
	return merged
}

// vulnviewFindingKey renders the lifecycle finding key stored alongside the
// record. String keys pass through; structured keys take a stable encoding.
func vulnviewFindingKey(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case nil:
		return ""
	default:
		encoded, err := json.Marshal(typed)
		if err != nil || len(encoded) > maxShortFieldBytes {
			return ""
		}
		return string(encoded)
	}
}

// vulnviewAttributes carries the scan context that has no normalized slot:
// the evidence an operator needs to re-run or verify the source check.
func vulnviewAttributes(record map[string]any) map[string]string {
	attributes := map[string]string{}
	for _, key := range []string{"scan_id", "template-id", "matcher-name", "input", "port", "protocol", "host", "ip"} {
		if value := text(record, key); value != "" {
			attributes[strings.ReplaceAll(key, "-", "_")] = truncate(value, maxAttributeValueBytes)
		}
	}
	for _, key := range []string{"curl-command", "dns_analysis", "extracted-results"} {
		if raw, ok := record[key]; ok {
			if encoded, err := json.Marshal(raw); err == nil {
				attributes[strings.ReplaceAll(key, "-", "_")] = truncate(string(encoded), maxAttributeValueBytes)
			}
		}
	}
	if prowler, ok := record["prowler"].(map[string]any); ok {
		for key, value := range prowler {
			if s, ok := value.(string); ok && s != "" {
				attributes["prowler_"+vulnviewAttributeKey(key)] = truncate(s, maxAttributeValueBytes)
			}
		}
	}
	return attributes
}

// vulnviewAttributeKey renders prowler's camelCase field names as snake_case.
func vulnviewAttributeKey(key string) string {
	var b strings.Builder
	for _, r := range strings.ReplaceAll(key, "-", "_") {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('_')
			b.WriteRune(r + ('a' - 'A'))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

var vulnviewMapping = &Mapping{
	RecordsPath: "records",
	Fields: map[string]FieldRule{
		FieldSourceRecordID:   {Paths: []string{"finding_key", "prowler.findingUid"}},
		FieldTitle:            {Paths: []string{"info.name", "name", "prowler.checkId", "template-id"}},
		FieldDescription:      {Paths: []string{"info.description", "prowler.risk"}},
		FieldVulnerabilityIDs: {Paths: []string{"template-id", "prowler.checkId"}},
		FieldSeverity:         {Paths: []string{"info.severity", "severity"}},
		FieldClass:            {Paths: []string{"prowler.kind", "source"}},
		FieldAssetType:        {Paths: []string{"prowler.resourceType"}},
		FieldAssetIdentifier:  {Paths: []string{"host", "prowler.resourceName", "ip", "matched"}},
		FieldAssetName:        {Paths: []string{"host", "prowler.resourceName", "prowler.accountName"}},
		FieldLocation:         {Paths: []string{"matched-at", "matched", "input"}},
		FieldReferences:       {Paths: []string{"info.reference", "reference"}},
		FieldScanner:          {Paths: []string{"source"}},
		FieldObservedAt:       {Paths: []string{"timestamp", "matched-at"}},
		FieldLastSeenAt:       {Paths: []string{"timestamp"}},
		FieldFirstSeenAt:      {Paths: []string{"first_seen_at"}},
	},
	SeverityScale: SeverityScaleLabelOnly,
}
