package vulnpipeline

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/writer/cerebro/internal/ports"
)

// vulnviewShardVersion is the FORMAT_VERSION of the packed vulnerability view
// shard (FormatVulnview). A shard is
//
//	{version, templates: [shared fields], scans: [{scanId, records, keys}]}
//
// where every record is [templateIndex, ownFields] and keys[i] is the
// producer's lifecycle finding key for records[i]. Shards are content
// addressed, so a pull sees each one once per manifest signature; adapter
// changes reach stored observations through builtinRevisions. Decoding fails
// closed on any other version.
const vulnviewShardVersion = 1

// errVulnviewShardVersion marks a shard written with a FORMAT_VERSION the
// adapter does not know how to unpack; decoding fails closed on it.
var errVulnviewShardVersion = errors.New("unsupported vulnview shard version")

// Scanner names inferred from a vulnview record's shape. The producer keeps
// no reliable scanner field: source is empty for template and cloud checks
// and names the discovery backend (not the scanner) for subdomain records.
const (
	vulnviewScannerProwler   = "prowler"
	vulnviewScannerGitHub    = "github"
	vulnviewScannerSubfinder = "subfinder"
	vulnviewScannerNuclei    = "nuclei"
	vulnviewScannerNaabu     = "naabu"
	vulnviewOpenPortCheck    = "open-port"
)

// vulnviewInt coerces a decoded JSON number to int. Documents decoded with
// json.Decoder.UseNumber carry json.Number, not float64, so a plain float64
// assertion silently rejects (version) or coerces to zero (templateIndex).
func vulnviewInt(value any) (int, bool) {
	switch typed := value.(type) {
	case float64:
		if typed != float64(int(typed)) {
			return 0, false
		}
		return int(typed), true
	case json.Number:
		if parsed, err := typed.Int64(); err == nil {
			return int(parsed), true
		}
	}
	return 0, false
}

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

// vulnviewRecord is one rejoined shard record with its scan context and the
// finding key the producer paired with it.
type vulnviewRecord struct {
	fields map[string]any
	scanID string
	key    any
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
	drafts := []Draft{}
	var err error
	for _, scanValue := range scans {
		scan, _ := scanValue.(map[string]any)
		if scan == nil {
			if drafts, err = appendDraft(drafts, Draft{Raw: scanValue, Problem: "vulnview scan entry is not a JSON object"}); err != nil {
				return nil, err
			}
			continue
		}
		scanID := text(scan, "scanId")
		entries, _ := scan["records"].([]any)
		keys, _ := scan["keys"].([]any)
		// keys pair with records by position only. A scan whose lists differ
		// in length cannot say which key belongs to which record, and fallback
		// identities would duplicate observations stored under the producer's
		// keys, so its records are quarantined; that also keeps the shard from
		// resolving observations it may still contain.
		paired := len(keys) == len(entries)
		for i, entry := range entries {
			fields, problem := vulnviewJoin(templates, entry)
			if problem == "" && !paired {
				problem = "vulnview scan keys do not pair with its records"
			}
			if problem != "" {
				raw := any(fields)
				if fields == nil {
					raw = entry
				}
				if drafts, err = appendDraft(drafts, Draft{Raw: raw, Problem: problem}); err != nil {
					return nil, err
				}
				continue
			}
			for _, draft := range vulnviewDrafts(vulnviewRecord{fields: fields, scanID: scanID, key: keys[i]}) {
				if drafts, err = appendDraft(drafts, draft); err != nil {
					return nil, err
				}
			}
		}
	}
	return drafts, nil
}

// vulnviewJoin rejoins one [templateIndex, ownFields] entry with its shared
// template. The prowler block is split the same way, so it merges
// field-by-field into a copy that later records sharing the template never see.
func vulnviewJoin(templates []any, entry any) (map[string]any, string) {
	pair, _ := entry.([]any)
	if len(pair) != 2 {
		return nil, "vulnview record is not a [template index, fields] pair"
	}
	own, _ := pair[1].(map[string]any)
	if own == nil {
		return nil, "vulnview record fields are not a JSON object"
	}
	index, ok := vulnviewInt(pair[0])
	if !ok || index < 0 || index >= len(templates) {
		return own, "vulnview record references a missing template"
	}
	template, ok := templates[index].(map[string]any)
	if !ok {
		return own, "vulnview record references a missing template"
	}
	merged := make(map[string]any, len(template)+len(own))
	for key, value := range template {
		merged[key] = value
	}
	for key, value := range own {
		shared, sharedOK := merged[key].(map[string]any)
		ownBlock, ownOK := value.(map[string]any)
		if key == "prowler" && sharedOK && ownOK {
			block := make(map[string]any, len(shared)+len(ownBlock))
			for k, v := range shared {
				block[k] = v
			}
			for k, v := range ownBlock {
				block[k] = v
			}
			merged[key] = block
			continue
		}
		merged[key] = value
	}
	return merged, ""
}

// vulnviewDrafts builds the observations one record carries, by its shape.
// Records that describe inventory rather than a finding (a discovered
// subdomain without DNS alerts, a record with nothing to title) yield none
// instead of a quarantined draft: they are well formed, and a quarantined
// record would stop the shard from resolving absent observations.
func vulnviewDrafts(record vulnviewRecord) []Draft {
	fields := record.fields
	if prowler, ok := fields["prowler"].(map[string]any); ok {
		return vulnviewOne(vulnviewProwler(record, prowler))
	}
	if github, ok := fields["github"].(map[string]any); ok {
		return vulnviewOne(vulnviewGitHub(record, github))
	}
	if analysis, ok := fields["dns_analysis"].(map[string]any); ok {
		return vulnviewSubfinder(record, analysis)
	}
	if _, hasInfo := fields["info"].(map[string]any); hasInfo || text(fields, "template-id") != "" || text(fields, "name") != "" {
		return vulnviewOne(vulnviewTemplate(record))
	}
	if port, ok := vulnviewPort(fields["port"]); ok {
		return vulnviewOne(vulnviewOpenPort(record, port))
	}
	return nil
}

func vulnviewOne(draft Draft, ok bool) []Draft {
	if !ok {
		return nil
	}
	return []Draft{draft}
}

// vulnviewBase fills what every record shape shares: identity, timestamps,
// severity, scan context, and the template's info block.
func vulnviewBase(record vulnviewRecord, scanner string) (Draft, map[string]any) {
	fields := record.fields
	info, _ := fields["info"].(map[string]any)
	draft := Draft{Raw: fields, SeverityScale: SeverityScaleLabelOnly}
	obs := &draft.Observation
	obs.SourceRecordID = vulnviewFindingKey(record.key)
	obs.Scanner = scanner
	obs.Description = text(info, "description")
	obs.References = scalarStrings(info["reference"])
	obs.Context.CheckName = text(info, "name")
	obs.Context.ScanID = record.scanID
	obs.Context.Tags = vulnviewTags(info["tags"])
	obs.Context.Remediation = vulnviewRemediation(info["remediation"])
	draft.RawSeverity = firstText(info, "severity")
	if draft.RawSeverity == "" {
		draft.RawSeverity = text(fields, "severity")
	}
	draft.RawObservedAt = text(fields, "timestamp")
	draft.RawLastSeen = draft.RawObservedAt
	draft.RawFirstSeen = text(fields, "first_seen_at")
	attributes := map[string]string{}
	for key, name := range map[string]string{"source": "vulnview.source", "input": "vulnview.input"} {
		if value := text(fields, key); value != "" {
			attributes[name] = value
		}
	}
	obs.Attributes = attributes
	return draft, info
}

// vulnviewProwler maps a failed cloud posture check. host is the resource
// ARN (or the scanned account for account-level checks) and is the asset;
// Location stays empty because it would only repeat the ARN.
func vulnviewProwler(record vulnviewRecord, prowler map[string]any) (Draft, bool) {
	fields := record.fields
	draft, info := vulnviewBase(record, vulnviewScannerProwler)
	obs := &draft.Observation
	checkID := firstText(prowler, "checkId")
	if checkID == "" {
		checkID = text(fields, "template-id")
	}
	obs.Title = firstNonEmpty(text(info, "name"), checkID)
	if obs.Title == "" {
		return Draft{}, false
	}
	if obs.SourceRecordID == "" {
		obs.SourceRecordID = text(prowler, "findingUid")
	}
	obs.CheckID = checkID
	obs.Class = ClassCloudConfig
	obs.VulnerabilityIDs = append(scalarStrings(fields["template-id"]), scalarStrings(prowler["checkId"])...)
	resource := text(fields, "host")
	obs.AssetIdentifier = firstNonEmpty(resource, text(prowler, "resourceName"), text(fields, "ip"), text(fields, "matched"))
	obs.AssetName = firstNonEmpty(text(prowler, "resourceName"), resource)
	obs.AssetType = text(prowler, "resourceType")
	obs.Context.Impact = text(prowler, "risk")
	if obs.Description == "" {
		obs.Description = obs.Context.Impact
	}
	obs.Context.Cloud = &ports.VulnerabilityCloudContext{
		Provider:     text(prowler, "provider"),
		AccountID:    text(prowler, "accountId"),
		AccountName:  text(prowler, "accountName"),
		Region:       text(prowler, "region"),
		Service:      text(prowler, "service"),
		ResourceType: text(prowler, "resourceType"),
		ResourceID:   resource,
	}
	obs.Context.Compliance = vulnviewCompliance(prowler["compliance"])
	if detail := text(fields, "matcher-name"); detail != "" {
		obs.Context.Evidence = &ports.VulnerabilityEvidence{Detail: detail}
	}
	for key, name := range map[string]string{"kind": "vulnview.prowler_kind", "findingUid": "vulnview.prowler_finding_uid"} {
		if value := text(prowler, key); value != "" {
			obs.Attributes[name] = value
		}
	}
	return draft, true
}

// vulnviewGitHub maps a repository check. The github block carries the
// finding id the producer reconciled the record under.
func vulnviewGitHub(record vulnviewRecord, github map[string]any) (Draft, bool) {
	fields := record.fields
	draft, info := vulnviewBase(record, vulnviewScannerGitHub)
	obs := &draft.Observation
	checkID := firstText(github, "checkId")
	if checkID == "" {
		checkID = text(fields, "template-id")
	}
	obs.Title = firstNonEmpty(text(info, "name"), checkID)
	if obs.Title == "" {
		return Draft{}, false
	}
	if obs.SourceRecordID == "" {
		if id := text(github, "findingId"); id != "" {
			obs.SourceRecordID = vulnviewFindingKey(map[string]any{"id": id})
		}
	}
	repository := firstNonEmpty(text(github, "repository"), text(fields, "host"))
	location := text(github, "location")
	matchedAt := text(fields, "matched-at")
	obs.CheckID = checkID
	obs.Class = ClassCode
	obs.VulnerabilityIDs = scalarStrings(fields["template-id"])
	obs.AssetType = "repository"
	obs.AssetIdentifier = firstNonEmpty(text(fields, "host"), repository)
	obs.AssetName = repository
	obs.Location = firstNonEmpty(location, matchedAt)
	obs.Context.SourceURL = firstNonEmpty(vulnviewHTTPURL(location), vulnviewHTTPURL(matchedAt))
	code := &ports.VulnerabilityCodeContext{Repository: repository}
	if location != "" && vulnviewHTTPURL(location) == "" {
		code.File = location
	}
	obs.Context.Code = code
	if detail := text(fields, "matcher-name"); detail != "" {
		obs.Context.Evidence = &ports.VulnerabilityEvidence{Detail: detail}
	}
	for key, name := range map[string]string{"family": "vulnview.github_family", "organization": "vulnview.github_organization", "confidence": "vulnview.github_confidence"} {
		if value := text(github, key); value != "" {
			obs.Attributes[name] = value
		}
	}
	return draft, true
}

// vulnviewTemplate maps a template scanner match. Asset, title, and
// location follow the earlier declarative mapping so records without a
// producer key keep their derived identity.
func vulnviewTemplate(record vulnviewRecord) (Draft, bool) {
	fields := record.fields
	scanner := ""
	if _, hasInfo := fields["info"].(map[string]any); hasInfo || text(fields, "template-id") != "" {
		scanner = vulnviewScannerNuclei
	}
	draft, info := vulnviewBase(record, scanner)
	obs := &draft.Observation
	templateID := text(fields, "template-id")
	obs.Title = firstNonEmpty(text(info, "name"), text(fields, "name"), templateID)
	if obs.Title == "" {
		return Draft{}, false
	}
	matched := firstNonEmpty(text(fields, "matched-at"), text(fields, "matched"))
	host := text(fields, "host")
	obs.CheckID = templateID
	obs.VulnerabilityIDs = scalarStrings(fields["template-id"])
	obs.AssetIdentifier = firstNonEmpty(host, text(fields, "ip"), text(fields, "matched"))
	obs.AssetName = host
	obs.Location = firstNonEmpty(matched, text(fields, "input"))
	matchedURL := vulnviewHTTPURL(matched)
	obs.Class = ClassHost
	if matchedURL != "" {
		obs.Class = ClassWebApplication
	}
	network := vulnviewNetwork(firstNonEmpty(host, matched), text(fields, "ip"))
	network.URL = matchedURL
	if port, ok := vulnviewPortText(fields["port"]); ok {
		network.Port = port
	} else if port := vulnviewURLPort(firstNonEmpty(matchedURL, vulnviewHTTPURL(host))); port > 0 {
		network.Port = port
	}
	network.Protocol = text(fields, "protocol")
	obs.Context.Network = network
	evidence := &ports.VulnerabilityEvidence{
		Detail:       text(fields, "matcher-name"),
		Reproduction: text(fields, "curl-command"),
	}
	if !vulnviewSecretTemplate(templateID, obs.Context.Tags) {
		evidence.Extracted = scalarStrings(fields["extracted-results"])
	}
	obs.Context.Evidence = evidence
	return draft, true
}

// vulnviewOpenPort maps a port scanner result: an open port is the finding,
// at informational severity, as the producer reports it.
func vulnviewOpenPort(record vulnviewRecord, port int) (Draft, bool) {
	fields := record.fields
	host, ip := text(fields, "host"), text(fields, "ip")
	asset := firstNonEmpty(host, ip)
	if asset == "" {
		return Draft{}, false
	}
	protocol := strings.ToLower(text(fields, "protocol"))
	if protocol != "tcp" && protocol != "udp" {
		protocol = "tcp"
	}
	draft, _ := vulnviewBase(record, vulnviewScannerNaabu)
	draft.RawSeverity = SeverityInfo
	obs := &draft.Observation
	obs.Title = fmt.Sprintf("Open port %d/%s on %s", port, protocol, asset)
	obs.CheckID = vulnviewOpenPortCheck
	obs.Class = ClassHost
	obs.AssetIdentifier = asset
	obs.AssetName = host
	obs.Location = net.JoinHostPort(asset, strconv.Itoa(port))
	network := vulnviewNetwork(host, ip)
	network.Port = port
	network.Protocol = protocol
	obs.Context.Network = network
	return draft, true
}

// vulnviewSubfinder maps each DNS alert on a discovered subdomain to its own
// observation. Like the producer, informational alerts are inventory, not
// findings. Each alert takes the finding id the producer keyed it under.
func vulnviewSubfinder(record vulnviewRecord, analysis map[string]any) []Draft {
	fields := record.fields
	host := text(fields, "host")
	alerts, _ := analysis["alerts"].([]any)
	if host == "" || len(alerts) == 0 {
		return nil
	}
	keyed := map[string]string{}
	if key, ok := record.key.(map[string]any); ok {
		if ids, ok := key["alerts"].(map[string]any); ok {
			for name, id := range ids {
				if value, ok := id.(string); ok && strings.TrimSpace(value) != "" {
					keyed[name] = strings.TrimSpace(value)
				}
			}
		}
	}
	chain := scalarStrings(analysis["cname_chain"])
	drafts := []Draft{}
	seen := map[string]bool{}
	for _, value := range alerts {
		alert, ok := value.(map[string]any)
		if !ok {
			continue
		}
		name := text(alert, "alert")
		severity := text(alert, "severity")
		if level := NormalizeSeverity(severity, SeverityScaleLabelOnly, nil, nil); name == "" || seen[name] || level == SeverityInfo || level == SeverityUnknown {
			continue
		}
		seen[name] = true
		draft, _ := vulnviewBase(vulnviewRecord{fields: fields, scanID: record.scanID}, vulnviewScannerSubfinder)
		draft.RawSeverity = severity
		obs := &draft.Observation
		if id := keyed[name]; id != "" {
			obs.SourceRecordID = vulnviewFindingKey(map[string]any{"id": id})
		}
		detail := text(alert, "detail")
		obs.Title = "DNS: " + name
		obs.Description = detail
		obs.CheckID = name
		obs.Class = ClassHost
		obs.AssetType = "domain"
		obs.AssetIdentifier = host
		obs.AssetName = host
		obs.Location = host
		network := vulnviewNetwork(host, "")
		network.Service = text(alert, "service")
		obs.Context.Network = network
		extracted := chain
		if target := text(alert, "cname_target"); target != "" && !contains(chain, target) {
			extracted = append(append([]string{}, chain...), target)
		}
		obs.Context.Evidence = &ports.VulnerabilityEvidence{Detail: detail, Extracted: extracted}
		obs.Context.Tags = append([]string{"dns"}, obs.Context.Tags...)
		drafts = append(drafts, draft)
	}
	return drafts
}

// vulnviewPort accepts the integer ports the producer treats as open-port
// results; port strings are not findings there either.
func vulnviewPort(value any) (int, bool) {
	port, ok := vulnviewInt(value)
	if !ok || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

// vulnviewPortText reads a port that template records may carry as a string.
func vulnviewPortText(value any) (int, bool) {
	if port, ok := vulnviewPort(value); ok {
		return port, true
	}
	if raw, ok := value.(string); ok {
		if port, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && port >= 1 && port <= 65535 {
			return port, true
		}
	}
	return 0, false
}

// vulnviewNetwork splits a host value that may be a URL, host:port, or an
// IP address into the network block.
func vulnviewNetwork(host string, ip string) *ports.VulnerabilityNetworkContext {
	name := strings.TrimSpace(host)
	if strings.Contains(name, "://") {
		name = ""
		if parsed, err := url.Parse(strings.TrimSpace(host)); err == nil {
			name = parsed.Hostname()
		}
	} else if split, _, err := net.SplitHostPort(name); err == nil {
		name = split
	}
	network := &ports.VulnerabilityNetworkContext{IP: strings.TrimSpace(ip)}
	if net.ParseIP(name) != nil {
		if network.IP == "" {
			network.IP = name
		}
		return network
	}
	network.Host = name
	return network
}

func vulnviewHTTPURL(value string) string {
	lower := strings.ToLower(strings.TrimSpace(value))
	if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") {
		return strings.TrimSpace(value)
	}
	return ""
}

func vulnviewURLPort(raw string) int {
	if raw == "" {
		return 0
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return 0
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || port < 1 || port > 65535 {
		return 0
	}
	return port
}

// vulnviewTags reads template tags, which nuclei writes as one
// comma-separated string and other producers as a list.
func vulnviewTags(value any) []string {
	out := []string{}
	for _, item := range scalarStrings(value) {
		for _, tag := range strings.Split(item, ",") {
			if tag = strings.TrimSpace(tag); tag != "" {
				out = append(out, tag)
			}
		}
	}
	return out
}

// vulnviewSecretWords mark templates whose extracted values are credentials
// (token, key, and config exposures). Their extractions are dropped rather
// than stored: the matched value usually has no shape the redactors know.
var vulnviewSecretWords = []string{"exposure", "token", "secret", "key", "credential", "password", "leak"}

func vulnviewSecretTemplate(templateID string, tags []string) bool {
	for _, value := range append([]string{templateID}, tags...) {
		lowered := strings.ToLower(value)
		for _, word := range vulnviewSecretWords {
			if strings.Contains(lowered, word) {
				return true
			}
		}
	}
	return false
}

// vulnviewRemediation reads remediation guidance written as text, a list of
// steps, or an object with text and a link.
func vulnviewRemediation(value any) *ports.VulnerabilityRemediation {
	switch typed := value.(type) {
	case string:
		return &ports.VulnerabilityRemediation{Guidance: typed}
	case []any:
		return &ports.VulnerabilityRemediation{Guidance: strings.Join(scalarStrings(typed), "\n")}
	case map[string]any:
		return &ports.VulnerabilityRemediation{
			Guidance:     firstText(typed, "text", "description", "desc", "recommendation", "guidance"),
			FixReference: firstText(typed, "url", "link", "reference"),
		}
	}
	return nil
}

// vulnviewCompliance reads the framework -> controls map. Controls are a
// list, or a single string for frameworks with one control.
func vulnviewCompliance(value any) []ports.VulnerabilityCompliance {
	frameworks, _ := value.(map[string]any)
	if len(frameworks) == 0 {
		return nil
	}
	names := make([]string, 0, len(frameworks))
	for name := range frameworks {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]ports.VulnerabilityCompliance, 0, len(names))
	for _, name := range names {
		out = append(out, ports.VulnerabilityCompliance{Framework: name, Controls: scalarStrings(frameworks[name])})
	}
	return out
}

// vulnviewFindingKey renders the lifecycle finding key stored alongside the
// record. String keys pass through; structured keys take a stable encoding.
// Stored observation IDs derive from this encoding, so it must not change.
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
