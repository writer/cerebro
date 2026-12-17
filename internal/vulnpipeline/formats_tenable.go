package vulnpipeline

import (
	"strconv"
	"strings"

	"github.com/writer/cerebro/internal/ports"
)

// tenableRecord recognizes one Tenable Vulnerability Management export
// record: an asset object, a plugin object with an ID, and a severity.
func tenableRecord(value any) bool {
	record, ok := value.(map[string]any)
	if !ok {
		return false
	}
	asset, hasAsset := record["asset"].(map[string]any)
	plugin, hasPlugin := record["plugin"].(map[string]any)
	if !hasAsset || !hasPlugin || asset == nil || text(plugin, "id") == "" {
		return false
	}
	_, hasSeverity := record["severity"]
	_, hasSeverityID := record["severity_id"]
	return hasSeverity || hasSeverityID
}

// normalizeTenable maps Tenable VM vulns-export chunk records. A chunk is a
// JSON array of records; a single record object is accepted too.
func normalizeTenable(document any) ([]Draft, error) {
	records := []any{}
	switch typed := document.(type) {
	case []any:
		records = typed
	case map[string]any:
		records = []any{typed}
	}
	if len(records) > maxRecordsPerBatch {
		return nil, errTooManyRecords
	}
	drafts := make([]Draft, 0, len(records))
	for _, value := range records {
		record, ok := value.(map[string]any)
		if !ok {
			drafts = append(drafts, Draft{Raw: value, Problem: "record is not a JSON object"})
			continue
		}
		drafts = append(drafts, tenableDraft(record))
	}
	return drafts, nil
}

func tenableDraft(record map[string]any) Draft {
	draft := Draft{Raw: record, SeverityScale: SeverityScaleLabelOnly}
	asset, _ := record["asset"].(map[string]any)
	plugin, _ := record["plugin"].(map[string]any)
	port, _ := record["port"].(map[string]any)
	scan, _ := record["scan"].(map[string]any)
	pluginID := text(plugin, "id")
	if pluginID == "" {
		draft.Problem = "record has no plugin id"
		return draft
	}
	fqdn, hostname := firstScalar(asset, "fqdn"), firstScalar(asset, "hostname")
	ipv4, ipv6 := firstScalar(asset, "ipv4"), firstScalar(asset, "ipv6")
	assetUUID := text(asset, "uuid")
	portText, protocol := text(port, "port"), text(port, "protocol")
	portNumber := parseInt(portText)

	obs := &draft.Observation
	obs.SourceRecordID = firstNonEmpty(text(record, "finding_id"), recordKey(firstNonEmpty(assetUUID, fqdn, hostname, ipv4, ipv6), pluginID, portText, protocol))
	obs.Scanner = "tenable"
	obs.Class = ClassHost
	obs.AssetType = "host"
	obs.AssetIdentifier = firstNonEmpty(fqdn, hostname, ipv4, ipv6, assetUUID)
	obs.AssetName = firstNonEmpty(hostname, firstScalar(asset, "netbios_name"), fqdn)
	obs.Title = text(plugin, "name")
	obs.Description = joinNonEmpty("\n\n", text(plugin, "synopsis"), text(plugin, "description"))
	obs.VulnerabilityIDs = scalarStrings(plugin["cve"])
	obs.CWEs = tenableCWEs(plugin)
	obs.CVSSScore, obs.CVSSVector = tenableCVSS(plugin)
	obs.References = scalarStrings(plugin["see_also"])
	if portNumber > 0 {
		obs.Location = joinNonEmpty("/", strconv.Itoa(portNumber), protocol)
	}
	obs.CheckID = pluginID

	detail := &obs.Context
	detail.CheckName = obs.Title
	detail.ScanID = text(scan, "uuid")
	if family := text(plugin, "family"); family != "" {
		detail.Tags = []string{family}
	}
	detail.ExploitAvailable = jsonBool(plugin["exploit_available"])
	if vpr, ok := plugin["vpr"].(map[string]any); ok {
		if score := number(vpr["score"]); score != nil {
			detail.VendorScore = &ports.VulnerabilityVendorScore{Name: "vpr", Score: *score}
		}
	}
	detail.Remediation = &ports.VulnerabilityRemediation{Guidance: text(plugin, "solution"), FixAvailable: jsonBool(plugin["has_patch"])}
	detail.Network = &ports.VulnerabilityNetworkContext{
		Host:     firstNonEmpty(fqdn, hostname),
		IP:       firstNonEmpty(ipv4, ipv6),
		Port:     portNumber,
		Protocol: protocol,
		Service:  text(port, "service"),
	}
	if output := text(record, "output"); output != "" {
		detail.Evidence = &ports.VulnerabilityEvidence{Detail: output}
	}

	draft.RawSeverity = text(record, "severity")
	if draft.RawSeverity == "" {
		// severity_id runs 0 (info) to 4 (critical).
		draft.RawSeverity = text(record, "severity_id")
		draft.SeverityScale = SeverityScaleZeroFour
	}
	state := text(record, "state")
	draft.RawStatus = state
	draft.RawFirstSeen = text(record, "first_found")
	draft.RawLastSeen = text(record, "last_found")
	draft.RawObservedAt = draft.RawLastSeen
	if strings.EqualFold(state, "FIXED") {
		draft.RawObservedAt = firstNonEmpty(text(record, "last_fixed"), draft.RawLastSeen)
	}
	draft.RawSourceUpdatedAt = text(record, "indexed")

	attributes := map[string]string{}
	for key, value := range map[string]string{
		"tenable.asset_uuid":       assetUUID,
		"tenable.agent_uuid":       text(asset, "agent_uuid"),
		"tenable.netbios_name":     firstScalar(asset, "netbios_name"),
		"tenable.operating_system": firstScalar(asset, "operating_system"),
		"tenable.plugin_family":    text(plugin, "family"),
		"tenable.risk_factor":      text(plugin, "risk_factor"),
		"tenable.state":            state,
	} {
		if value != "" {
			attributes[key] = value
		}
	}
	obs.Attributes = attributes
	return draft
}

// tenableCVSS prefers the CVSS v3 base score and falls back to v2. Vectors
// are objects with a raw string in exports, but plain strings are accepted.
// Tenable omits the version prefix on v3 vectors, which would make them
// indistinguishable from v2 vectors once stored, so it is added.
func tenableCVSS(plugin map[string]any) (*float64, string) {
	for _, version := range []struct{ score, vector, prefix string }{
		{"cvss3_base_score", "cvss3_vector", "CVSS:3.0/"},
		{"cvss_base_score", "cvss_vector", ""},
	} {
		score := number(plugin[version.score])
		if score == nil {
			continue
		}
		raw := ""
		switch vector := plugin[version.vector].(type) {
		case map[string]any:
			raw = text(vector, "raw")
		case string:
			raw = strings.TrimSpace(vector)
		}
		if raw != "" && version.prefix != "" && !strings.HasPrefix(strings.ToUpper(raw), "CVSS:") {
			raw = version.prefix + raw
		}
		return score, raw
	}
	return nil, ""
}

func tenableCWEs(plugin map[string]any) []string {
	cwes := scalarStrings(plugin["cwe"])
	for _, value := range list(plugin, "xrefs") {
		if xref, ok := value.(map[string]any); ok && strings.EqualFold(text(xref, "type"), "CWE") {
			cwes = append(cwes, text(xref, "id"))
		}
	}
	return cwes
}

// firstScalar returns a scalar field, or the first non-empty item of a list
// of scalars.
func firstScalar(object map[string]any, key string) string {
	if object == nil {
		return ""
	}
	for _, value := range scalarStrings(object[key]) {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// jsonBool reads a JSON boolean or a boolean-like string; anything else is
// unknown.
func jsonBool(value any) *bool {
	switch typed := value.(type) {
	case bool:
		return boolPtr(typed)
	case string:
		return parseBool(typed)
	default:
		return nil
	}
}
