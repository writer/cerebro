package vulnpipeline

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"

	"github.com/writer/cerebro/internal/ports"
)

// maxRecordsPerBatch bounds the records one delivery may carry. Exceeding it
// rejects the delivery instead of truncating it, because a truncated full
// snapshot would resolve every record that was dropped.
const maxRecordsPerBatch = 50000

var (
	errTooManyRecords = fmt.Errorf("delivery has more than %d records; split it into smaller deliveries", maxRecordsPerBatch)
	errTooManyValues  = fmt.Errorf("payload has more than %d JSON values; split it into smaller deliveries", maxDocumentValues)
)

// maxDocumentValues bounds how many JSON values one delivery may decode into.
// A 32 MiB payload of "1," would otherwise decode into ~16M boxed values.
const maxDocumentValues = 4_000_000

// countJSONValues is a linear, allocation-free upper bound on the number of
// values a payload decodes to: one per separator or container outside strings.
func countJSONValues(payload []byte) int {
	count := 1
	inString, escaped := false, false
	for _, b := range payload {
		if inString {
			switch {
			case escaped:
				escaped = false
			case b == '\\':
				escaped = true
			case b == '"':
				inString = false
			}
			continue
		}
		switch b {
		case '"':
			inString = true
		case ',', '[', '{':
			count++
		}
	}
	return count
}

func appendDraft(drafts []Draft, draft Draft) ([]Draft, error) {
	if len(drafts) >= maxRecordsPerBatch {
		return nil, errTooManyRecords
	}
	return append(drafts, draft), nil
}

// Formats a profile can declare. FormatAuto detects the format per delivery;
// FormatGeneric applies the profile's learned or edited mapping.
const (
	FormatAuto      = "auto"
	FormatNative    = "cerebro"
	FormatStrix     = "strix"
	FormatSARIF     = "sarif"
	FormatCycloneDX = "cyclonedx"
	FormatOSV       = "osv_scanner"
	FormatTrivy     = "trivy"
	FormatGrype     = "grype"
	FormatVulnview  = "vulnview"
	FormatTenable   = "tenable"
	FormatGeneric   = "generic"
)

// NativeSchema identifies the Cerebro generic vulnerability ingest document.
const NativeSchema = "cerebro.vulnerability/v1"

// Formats returns every declarable profile format.
func Formats() []string {
	return []string{FormatAuto, FormatNative, FormatStrix, FormatSARIF, FormatCycloneDX, FormatOSV, FormatTrivy, FormatGrype, FormatVulnview, FormatTenable, FormatGeneric}
}

func validFormat(format string) bool {
	for _, candidate := range Formats() {
		if candidate == format {
			return true
		}
	}
	return false
}

// detectFormat recognizes well-known scanner documents. It returns
// FormatGeneric when no builtin adapter claims the document.
func detectFormat(document any) string {
	switch typed := document.(type) {
	case map[string]any:
		if text(typed, "schema") == NativeSchema {
			return FormatNative
		}
		if _, ok := typed["runs"].([]any); ok && (strings.HasPrefix(text(typed, "version"), "2.") || strings.Contains(strings.ToLower(text(typed, "$schema")), "sarif")) {
			return FormatSARIF
		}
		if strings.EqualFold(text(typed, "bomFormat"), "CycloneDX") {
			return FormatCycloneDX
		}
		if _, ok := typed["Results"]; ok && (typed["SchemaVersion"] != nil || typed["ArtifactName"] != nil) {
			return FormatTrivy
		}
		if _, ok := typed["matches"].([]any); ok {
			if descriptor, ok := typed["descriptor"].(map[string]any); ok && strings.EqualFold(text(descriptor, "name"), "grype") {
				return FormatGrype
			}
		}
		if results, ok := typed["results"].([]any); ok && len(results) > 0 {
			if first, ok := results[0].(map[string]any); ok {
				if _, hasPackages := first["packages"].([]any); hasPackages {
					return FormatOSV
				}
			}
		}
		if items, ok := typed["items"].([]any); ok && len(items) > 0 && strixRecord(items[0]) {
			return FormatStrix
		}
		if strixRecord(typed) {
			return FormatStrix
		}
		if tenableRecord(typed) {
			return FormatTenable
		}
		if isVulnviewShard(typed) {
			return FormatVulnview
		}
	case []any:
		if len(typed) > 0 && strixRecord(typed[0]) {
			return FormatStrix
		}
		if len(typed) > 0 && tenableRecord(typed[0]) {
			return FormatTenable
		}
	}
	return FormatGeneric
}

func strixRecord(value any) bool {
	record, ok := value.(map[string]any)
	if !ok {
		return false
	}
	_, hasDisplay := record["display_number"]
	findingType := text(record, "finding_type")
	return record["scan_id"] != nil && (hasDisplay || findingType == "live_pentest" || findingType == "code" || findingType == "dependency")
}

// normalizeBuiltin runs the builtin adapter for a detected or declared format.
func normalizeBuiltin(format string, document any) ([]Draft, error) {
	switch format {
	case FormatNative:
		return normalizeNative(document)
	case FormatStrix:
		return normalizeStrix(document)
	case FormatSARIF:
		return normalizeSARIF(document)
	case FormatCycloneDX:
		return normalizeCycloneDX(document)
	case FormatOSV:
		return normalizeOSVScanner(document)
	case FormatTrivy:
		return normalizeTrivy(document)
	case FormatGrype:
		return normalizeGrype(document)
	case FormatVulnview:
		return normalizeVulnview(document)
	case FormatTenable:
		return normalizeTenable(document)
	default:
		return nil, fmt.Errorf("format %q has no builtin adapter", format)
	}
}

// builtinRevisions versions builtin adapters whose output changed for
// records that were already ingested. Bumping an entry makes pulls that skip
// already-delivered units (S3 cursors and manifest signatures) deliver them
// once more, so stored observations pick up the new normalization. Upserts
// are idempotent by observation ID.
var builtinRevisions = map[string]int{
	FormatVulnview: 2,
}

// normalizationRevision identifies the builtin normalization a pull's pages
// will go through, resolving the declared format the way chooseFormat does.
// An auto-detecting profile may receive any builtin document, so it carries
// every revision. It is empty when no applicable adapter has a revision.
func normalizationRevision(profileFormat string, pageFormat string) string {
	declared := FormatAuto
	for _, candidate := range []string{pageFormat, profileFormat} {
		if candidate != "" && candidate != FormatAuto {
			declared = candidate
			break
		}
	}
	parts := []string{}
	for _, format := range Formats() {
		if revision := builtinRevisions[format]; revision > 0 && (declared == FormatAuto || declared == format) {
			parts = append(parts, format+":"+strconv.Itoa(revision))
		}
	}
	return strings.Join(parts, ",")
}

var nativeMapping = &Mapping{
	RecordsPath: "observations",
	Fields: map[string]FieldRule{
		FieldSourceRecordID:   {Paths: []string{"id"}},
		FieldTitle:            {Paths: []string{"title"}},
		FieldDescription:      {Paths: []string{"description"}},
		FieldVulnerabilityIDs: {Paths: []string{"vulnerability_ids"}},
		FieldCWEs:             {Paths: []string{"cwes"}},
		FieldSeverity:         {Paths: []string{"severity"}},
		FieldCVSSScore:        {Paths: []string{"cvss_score"}},
		FieldCVSSVector:       {Paths: []string{"cvss_vector"}},
		FieldStatus:           {Paths: []string{"status"}},
		FieldClass:            {Paths: []string{"class"}},
		FieldAssetType:        {Paths: []string{"asset.type"}},
		FieldAssetIdentifier:  {Paths: []string{"asset.identifier"}},
		FieldAssetName:        {Paths: []string{"asset.name"}},
		FieldImageDigest:      {Paths: []string{"asset.image_digest"}},
		FieldPackageEcosystem: {Paths: []string{"package.ecosystem"}},
		FieldPackageName:      {Paths: []string{"package.name"}},
		FieldPackageVersion:   {Paths: []string{"package.version"}},
		FieldFixedVersion:     {Paths: []string{"package.fixed_version"}},
		FieldPackageURL:       {Paths: []string{"package.purl"}},
		FieldLocation:         {Paths: []string{"location"}},
		FieldReferences:       {Paths: []string{"references"}},
		FieldScanner:          {Paths: []string{"scanner"}},
		FieldFirstSeenAt:      {Paths: []string{"first_seen_at"}},
		FieldLastSeenAt:       {Paths: []string{"last_seen_at"}},
		FieldObservedAt:       {Paths: []string{"observed_at"}},
	},
	SeverityScale: SeverityScaleLabelOnly,
}

// nativeContext decodes the common detail model from a native record. The
// native schema uses the same JSON names as the observation API, so a
// producer can send exactly what consumers read back.
func nativeContext(record map[string]any) (string, ports.VulnerabilityContext, error) {
	detail := ports.VulnerabilityContext{}
	subset := map[string]any{}
	for _, key := range nativeContextKeys {
		if value, ok := record[key]; ok && value != nil {
			subset[key] = value
		}
	}
	checkID, _ := record["check_id"].(string)
	if len(subset) == 0 {
		return checkID, detail, nil
	}
	encoded, err := json.Marshal(subset)
	if err != nil {
		return "", detail, fmt.Errorf("record detail fields cannot be encoded")
	}
	if err := json.Unmarshal(encoded, &detail); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) && typeErr.Field != "" {
			return "", detail, fmt.Errorf("record field %q has the wrong type", typeErr.Field)
		}
		return "", detail, fmt.Errorf("record detail fields are invalid")
	}
	return checkID, detail, nil
}

var nativeContextKeys = []string{
	"check_name", "source_url", "scan_id", "impact", "tags", "exploit_available", "vendor_score",
	"remediation", "cloud", "network", "code", "compliance", "evidence",
	"status_note", "suppressed_until", "source_updated_at",
}

func normalizeNative(document any) ([]Draft, error) {
	root, _ := document.(map[string]any)
	if root == nil {
		return nil, fmt.Errorf("%s document must be a JSON object", NativeSchema)
	}
	if _, ok := root["observations"].([]any); !ok {
		return nil, fmt.Errorf("%s document requires an observations array", NativeSchema)
	}
	scanner := text(root, "scanner")
	drafts, err := nativeMapping.apply(document)
	if err != nil {
		return nil, err
	}
	for i := range drafts {
		if drafts[i].Observation.Scanner == "" {
			drafts[i].Observation.Scanner = scanner
		}
		if record, ok := drafts[i].Raw.(map[string]any); ok {
			if attributes, ok := record["attributes"].(map[string]any); ok {
				drafts[i].Observation.Attributes = stringAttributes(attributes)
			}
			checkID, detail, err := nativeContext(record)
			if err != nil {
				drafts[i].Problem = err.Error()
				continue
			}
			drafts[i].Observation.CheckID = checkID
			drafts[i].Observation.Context = detail
		}
	}
	return drafts, nil
}

func normalizeStrix(document any) ([]Draft, error) {
	records := []any{}
	switch typed := document.(type) {
	case map[string]any:
		if items, ok := typed["items"].([]any); ok {
			records = items
		} else {
			records = []any{typed}
		}
	case []any:
		records = typed
	}
	if len(records) > maxRecordsPerBatch {
		return nil, errTooManyRecords
	}
	drafts := []Draft{}
	for _, value := range records {
		record, ok := value.(map[string]any)
		if !ok {
			drafts = append(drafts, Draft{Raw: value, Problem: "record is not a JSON object"})
			continue
		}
		findingType := text(record, "finding_type")
		obs := Draft{Raw: record, SeverityScale: SeverityScaleLabelOnly}
		obs.Observation.SourceRecordID = text(record, "id")
		obs.Observation.Title = text(record, "title")
		obs.Observation.Description = firstText(record, "description", "summary", "impact")
		obs.Observation.Scanner = "strix"
		obs.Observation.AssetIdentifier = text(record, "target")
		obs.Observation.VulnerabilityIDs = scalarStrings(record["cve"])
		obs.Observation.CWEs = scalarStrings(record["cwe"])
		obs.Observation.CVSSScore = number(record["cvss"])
		obs.RawSeverity = text(record, "severity")
		obs.RawStatus = text(record, "status")
		obs.RawFirstSeen = text(record, "created_at")
		obs.RawObservedAt = firstText(record, "status_changed_at", "created_at")
		if adjustment, ok := record["cvss_adjustment"].(map[string]any); ok {
			obs.Observation.CVSSVector = text(adjustment, "vector")
		}
		if obs.Observation.CVSSVector == "" {
			obs.Observation.CVSSVector = text(record, "cvss_vector")
		}
		if obs.Observation.CVSSVector == "" {
			obs.Observation.CVSSVector = cvssVectorFromBreakdown(record["cvss_breakdown"])
		}
		switch findingType {
		case "dependency":
			obs.Observation.Class = ClassPackage
			obs.Observation.AssetType = "repository"
		case "code":
			obs.Observation.Class = ClassCode
			obs.Observation.AssetType = "repository"
		default:
			obs.Observation.Class = ClassWebApplication
			obs.Observation.AssetType = "url"
		}
		if metadata, ok := record["dependency_metadata"].(map[string]any); ok {
			obs.Observation.PackageName = firstText(metadata, "package", "package_name", "name")
			obs.Observation.PackageEcosystem = text(metadata, "ecosystem")
			obs.Observation.PackageVersion = firstText(metadata, "installed_version", "version")
			obs.Observation.FixedVersion = text(metadata, "fixed_version")
			obs.Observation.Location = text(metadata, "manifest_path")
		}
		if obs.Observation.Location == "" {
			obs.Observation.Location = firstText(record, "endpoint", "file_path", "location")
		}
		attributes := map[string]string{}
		if value := text(record, "scan_id"); value != "" {
			attributes["strix.scan_id"] = value
		}
		if value := text(record, "display_number"); value != "" {
			attributes["strix.display_id"] = "STRIX-" + value
		}
		if findingType != "" {
			attributes["strix.finding_type"] = findingType
		}
		if retest, ok := record["latest_retest"].(map[string]any); ok {
			if outcome := text(retest, "outcome"); outcome != "" {
				attributes["strix.latest_retest"] = outcome
			}
		}
		obs.Observation.Attributes = attributes
		obs.Observation.Context = strixContext(record, obs.Observation.FixedVersion)
		obs.RawSuppressedUntil = text(record, "snoozed_until")
		obs.RawSourceUpdatedAt = text(record, "updated_at")
		drafts = append(drafts, obs)
	}
	return drafts, nil
}

// strixContext maps the Strix detail fields, which only the single-finding
// endpoint returns, onto the common detail model.
func strixContext(record map[string]any, fixedVersion string) ports.VulnerabilityContext {
	detail := ports.VulnerabilityContext{
		ScanID:     text(record, "scan_id"),
		Impact:     text(record, "impact"),
		StatusNote: text(record, "status_note"),
	}
	remediation := ports.VulnerabilityRemediation{
		Guidance:     text(record, "remediation_steps"),
		FixReference: text(record, "fix_pr_url"),
		Effort:       text(record, "fix_effort"),
	}
	if remediation.FixReference != "" || fixedVersion != "" {
		remediation.FixAvailable = boolPtr(true)
	}
	if remediation != (ports.VulnerabilityRemediation{}) {
		detail.Remediation = &remediation
	}
	evidence := ports.VulnerabilityEvidence{
		Detail:       text(record, "evidence"),
		Analysis:     joinNonEmpty("\n\n", text(record, "technical_analysis"), labeled("Assumptions: ", text(record, "assumptions"))),
		Reproduction: strixReproduction(text(record, "poc_description"), text(record, "poc_script_code")),
	}
	if evidence.Detail != "" || evidence.Analysis != "" || evidence.Reproduction != "" {
		detail.Evidence = &evidence
	}
	detail.Code = strixCode(record)
	repository := ""
	if detail.Code != nil {
		repository = detail.Code.Repository
	}
	detail.Network = strixNetwork(text(record, "endpoint"), text(record, "method"), text(record, "target"), repository)
	return detail
}

func strixReproduction(description string, script string) string {
	switch {
	case script == "":
		return description
	case description == "":
		return "Proof-of-concept script:\n" + script
	default:
		return description + "\n\nProof-of-concept script:\n" + script
	}
}

// strixNetwork locates a live finding. Strix reports endpoint as a path on
// the target, so the URL is the target origin joined with that path. When the
// target is the source repository (a white-box test), the path is an
// application route, not a URL on the repository host, so no URL is built and
// the path stays in the observation's location.
func strixNetwork(endpoint string, method string, target string, repository string) *ports.VulnerabilityNetworkContext {
	network := ports.VulnerabilityNetworkContext{}
	switch {
	case absoluteHTTPURL(endpoint) != nil:
		network.URL = endpoint
	case strings.HasPrefix(endpoint, "/") && !strings.HasPrefix(endpoint, "//"):
		if origin := absoluteHTTPURL(target); origin != nil && !strixRepositoryTarget(origin, repository) {
			network.URL = origin.Scheme + "://" + origin.Host + endpoint
		}
	}
	parsed := absoluteHTTPURL(network.URL)
	if parsed == nil {
		return nil
	}
	network.Host = parsed.Hostname()
	network.Method = method
	return &network
}

var codeHostingHosts = map[string]bool{"github.com": true, "gitlab.com": true, "bitbucket.org": true, "dev.azure.com": true}

func strixRepositoryTarget(target *url.URL, repository string) bool {
	host := strings.ToLower(target.Hostname())
	if codeHostingHosts[host] {
		return true
	}
	if parsed := absoluteHTTPURL(repository); parsed != nil {
		return strings.EqualFold(parsed.Hostname(), host) && strings.Trim(parsed.Path, "/") != "" && strings.EqualFold(strings.Trim(parsed.Path, "/"), strings.Trim(target.Path, "/"))
	}
	return false
}

func absoluteHTTPURL(raw string) *url.URL {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (!strings.EqualFold(parsed.Scheme, "https") && !strings.EqualFold(parsed.Scheme, "http")) {
		return nil
	}
	return parsed
}

func strixCode(record map[string]any) *ports.VulnerabilityCodeContext {
	code := ports.VulnerabilityCodeContext{}
	if meta, ok := record["location_meta"].(map[string]any); ok {
		code.Repository = text(meta, "repo_url")
		code.Branch = text(meta, "branch")
	}
	for _, value := range list(record, "code_locations") {
		location, _ := value.(map[string]any)
		file := text(location, "file")
		if file == "" {
			continue
		}
		start, _ := wholeNumber(location["start_line"])
		end, _ := wholeNumber(location["end_line"])
		code.Locations = append(code.Locations, ports.VulnerabilityCodeLocation{
			File: file, StartLine: int(start), EndLine: int(end), Label: text(location, "label"),
		})
	}
	if code.Repository == "" && code.Branch == "" && len(code.Locations) == 0 {
		return nil
	}
	return &code
}

// cvss3Metrics are the CVSS v3 base metrics in vector order, with the value
// letters each one allows.
var cvss3Metrics = []struct{ key, abbreviation, values string }{
	{"attack_vector", "AV", "NALP"},
	{"attack_complexity", "AC", "LH"},
	{"privileges_required", "PR", "NLH"},
	{"user_interaction", "UI", "NR"},
	{"scope", "S", "UC"},
	{"confidentiality", "C", "NLH"},
	{"integrity", "I", "NLH"},
	{"availability", "A", "NLH"},
}

var cvssMetricWords = map[string]string{
	"network": "N", "adjacent": "A", "adjacent_network": "A", "local": "L", "physical": "P",
	"none": "N", "low": "L", "high": "H", "required": "R", "unchanged": "U", "changed": "C",
}

// cvssVectorFromBreakdown builds a CVSS 3.1 base vector from a metric
// breakdown, or returns "" unless every base metric has a valid value.
func cvssVectorFromBreakdown(value any) string {
	breakdown, _ := value.(map[string]any)
	if breakdown == nil {
		return ""
	}
	parts := []string{"CVSS:3.1"}
	for _, metric := range cvss3Metrics {
		raw := strings.ToLower(text(breakdown, metric.key))
		letter := strings.ToUpper(raw)
		if word, ok := cvssMetricWords[raw]; ok && len(raw) > 1 {
			letter = word
		}
		if len(letter) != 1 || !strings.Contains(metric.values, letter) {
			return ""
		}
		parts = append(parts, metric.abbreviation+":"+letter)
	}
	return strings.Join(parts, "/")
}
func normalizeSARIF(document any) ([]Draft, error) {
	root, _ := document.(map[string]any)
	drafts := []Draft{}
	var err error
	for _, runValue := range list(root, "runs") {
		run, _ := runValue.(map[string]any)
		if run == nil {
			continue
		}
		tool, _ := run["tool"].(map[string]any)
		driver, _ := tool["driver"].(map[string]any)
		scanner := text(driver, "name")
		rules := sarifRules(tool)
		repository, branch, commit := "", "", ""
		for _, provenance := range list(run, "versionControlProvenance") {
			if entry, ok := provenance.(map[string]any); ok {
				repository, branch, commit = text(entry, "repositoryUri"), text(entry, "branch"), text(entry, "revisionId")
				break
			}
		}
		for _, resultValue := range list(run, "results") {
			result, _ := resultValue.(map[string]any)
			if result == nil {
				if drafts, err = appendDraft(drafts, Draft{Raw: resultValue, Problem: "result is not a JSON object"}); err != nil {
					return nil, err
				}
				continue
			}
			ruleID := text(result, "ruleId")
			rule := rules[ruleID]
			if index, ok := result["ruleIndex"].(json.Number); ok {
				if position, err := strconv.Atoi(index.String()); err == nil {
					if byIndex := sarifRuleAt(driver, position); byIndex != nil {
						rule = byIndex
					}
				}
			}
			message, _ := result["message"].(map[string]any)
			obs := Draft{Raw: result}
			obs.Observation.Scanner = scanner
			obs.Observation.Class = ClassCode
			obs.Observation.Title = firstNonEmpty(nestedText(rule, "shortDescription", "text"), text(rule, "name"), text(message, "text"), ruleID)
			// The rule's full description describes the weakness; the result
			// message describes this occurrence, so it is kept as evidence.
			obs.Observation.Description = firstNonEmpty(nestedText(rule, "fullDescription", "text"), text(message, "text"))
			obs.Observation.CheckID = firstNonEmpty(ruleID, text(rule, "id"))
			obs.Observation.Context.CheckName = firstNonEmpty(text(rule, "name"), nestedText(rule, "shortDescription", "text"))
			if guidance := firstNonEmpty(nestedText(rule, "help", "text"), nestedText(rule, "help", "markdown")); guidance != "" {
				obs.Observation.Context.Remediation = &ports.VulnerabilityRemediation{Guidance: guidance}
			}
			ruleProperties, _ := rule["properties"].(map[string]any)
			resultProperties, _ := result["properties"].(map[string]any)
			tags := append(scalarStrings(ruleProperties["tags"]), scalarStrings(resultProperties["tags"])...)
			obs.Observation.CWEs = sarifCWEs(tags)
			obs.Observation.Context.Tags = sarifNonCWETags(tags)
			obs.Observation.VulnerabilityIDs = append(ExtractVulnerabilityIDs(ruleID), ExtractVulnerabilityIDs(tags...)...)
			if score := firstNonEmpty(text(resultProperties, "security-severity"), text(ruleProperties, "security-severity")); score != "" {
				obs.RawSeverity = score
				obs.Observation.CVSSScore = parseScore(score)
			} else {
				level := text(result, "level")
				if level == "" {
					if configuration, ok := rule["defaultConfiguration"].(map[string]any); ok {
						level = text(configuration, "level")
					}
				}
				obs.RawSeverity = firstNonEmpty(level, "warning")
			}
			uri, line := sarifLocation(result)
			obs.Observation.Location = uri
			if line != "" {
				obs.Observation.Location = uri + ":" + line
			}
			obs.Observation.Context.Code = sarifCode(result, repository, branch, commit)
			// Region snippets are not kept: for secret scanners the snippet is
			// the matched secret itself.
			if detail := text(message, "text"); detail != "" {
				obs.Observation.Context.Evidence = &ports.VulnerabilityEvidence{Detail: detail}
			}
			obs.Observation.AssetIdentifier = firstNonEmpty(repository, uri)
			obs.Observation.AssetType = "repository"
			if repository == "" {
				obs.Observation.AssetType = "file"
			}
			obs.Observation.SourceRecordID = firstNonEmpty(text(result, "guid"), sarifFingerprint(result))
			if helpURI := text(rule, "helpUri"); helpURI != "" {
				obs.Observation.References = []string{helpURI}
			}
			if suppressions := list(result, "suppressions"); len(suppressions) > 0 {
				obs.RawStatus = "suppressed"
			} else if text(result, "baselineState") == "absent" {
				obs.RawStatus = "fixed"
			}
			obs.Observation.Attributes = map[string]string{"sarif.rule_id": ruleID}
			if drafts, err = appendDraft(drafts, obs); err != nil {
				return nil, err
			}
		}
	}
	return drafts, nil
}

func sarifRules(tool map[string]any) map[string]map[string]any {
	rules := map[string]map[string]any{}
	components := []any{tool["driver"]}
	components = append(components, list(tool, "extensions")...)
	for _, componentValue := range components {
		component, _ := componentValue.(map[string]any)
		for _, ruleValue := range list(component, "rules") {
			if rule, ok := ruleValue.(map[string]any); ok {
				if id := text(rule, "id"); id != "" {
					rules[id] = rule
				}
			}
		}
	}
	return rules
}

func sarifRuleAt(driver map[string]any, index int) map[string]any {
	rules := list(driver, "rules")
	if index < 0 || index >= len(rules) {
		return nil
	}
	rule, _ := rules[index].(map[string]any)
	return rule
}

func sarifCWEs(tags []string) []string {
	out := []string{}
	for _, tag := range tags {
		lower := strings.ToLower(tag)
		if index := strings.LastIndex(lower, "cwe-"); index >= 0 {
			out = append(out, tag[index+4:])
		}
	}
	return NormalizeCWEs(out)
}

func sarifNonCWETags(tags []string) []string {
	out := []string{}
	for _, tag := range tags {
		if !strings.Contains(strings.ToLower(tag), "cwe-") {
			out = append(out, tag)
		}
	}
	return out
}

// sarifPhysical reads the artifact URI and region of a SARIF location object.
func sarifPhysical(location map[string]any) (string, map[string]any) {
	physical, _ := location["physicalLocation"].(map[string]any)
	artifact, _ := physical["artifactLocation"].(map[string]any)
	region, _ := physical["region"].(map[string]any)
	return text(artifact, "uri"), region
}

func sarifCodeLocation(location map[string]any, label string) (ports.VulnerabilityCodeLocation, bool) {
	uri, region := sarifPhysical(location)
	if uri == "" {
		return ports.VulnerabilityCodeLocation{}, false
	}
	return ports.VulnerabilityCodeLocation{
		File:      uri,
		StartLine: parseInt(text(region, "startLine")),
		EndLine:   parseInt(text(region, "endLine")),
		Label:     firstNonEmpty(label, nestedText(location, "message", "text")),
	}, true
}

// sarifCode locates a result in source: its primary location, the run's
// version control provenance, and data-flow steps plus related locations.
// Collection stops at maxCodeLocations so a huge code flow costs no more
// than a small one.
func sarifCode(result map[string]any, repository string, branch string, commit string) *ports.VulnerabilityCodeContext {
	code := &ports.VulnerabilityCodeContext{Repository: repository, Branch: branch, Commit: commit}
	for _, locationValue := range list(result, "locations") {
		location, _ := locationValue.(map[string]any)
		if primary, ok := sarifCodeLocation(location, ""); ok {
			code.File, code.StartLine, code.EndLine = primary.File, primary.StartLine, primary.EndLine
			break
		}
	}
	add := func(location map[string]any, label string) bool {
		if len(code.Locations) >= maxCodeLocations {
			return false
		}
		if entry, ok := sarifCodeLocation(location, label); ok {
			code.Locations = append(code.Locations, entry)
		}
		return true
	}
flows:
	for _, flowValue := range list(result, "codeFlows") {
		flow, _ := flowValue.(map[string]any)
		for _, threadValue := range list(flow, "threadFlows") {
			thread, _ := threadValue.(map[string]any)
			for _, stepValue := range list(thread, "locations") {
				step, _ := stepValue.(map[string]any)
				location, _ := step["location"].(map[string]any)
				if !add(location, nestedText(step, "message", "text")) {
					break flows
				}
			}
		}
	}
	for _, relatedValue := range list(result, "relatedLocations") {
		related, _ := relatedValue.(map[string]any)
		if !add(related, "") {
			break
		}
	}
	return code
}

func sarifLocation(result map[string]any) (string, string) {
	for _, locationValue := range list(result, "locations") {
		location, _ := locationValue.(map[string]any)
		physical, _ := location["physicalLocation"].(map[string]any)
		artifact, _ := physical["artifactLocation"].(map[string]any)
		region, _ := physical["region"].(map[string]any)
		if uri := text(artifact, "uri"); uri != "" {
			return uri, text(region, "startLine")
		}
	}
	return "", ""
}

func sarifFingerprint(result map[string]any) string {
	for _, key := range []string{"fingerprints", "partialFingerprints"} {
		if fingerprints, ok := result[key].(map[string]any); ok {
			for _, name := range sortedKeys(fingerprints) {
				if value := text(fingerprints, name); value != "" {
					return name + ":" + value
				}
			}
		}
	}
	return ""
}

func normalizeCycloneDX(document any) ([]Draft, error) {
	root, _ := document.(map[string]any)
	components := map[string]map[string]any{}
	var collect func(values []any)
	collect = func(values []any) {
		for _, value := range values {
			component, _ := value.(map[string]any)
			if component == nil {
				continue
			}
			if ref := text(component, "bom-ref"); ref != "" {
				components[ref] = component
			}
			collect(list(component, "components"))
		}
	}
	collect(list(root, "components"))
	metadata, _ := root["metadata"].(map[string]any)
	subject, _ := metadata["component"].(map[string]any)
	subjectID := firstNonEmpty(text(subject, "purl"), text(subject, "name"), text(subject, "bom-ref"))
	subjectDigest := digestFromText(text(subject, "purl"), text(subject, "version"))
	scanner := ""
	if tools, ok := metadata["tools"].(map[string]any); ok {
		for _, componentValue := range list(tools, "components") {
			if component, ok := componentValue.(map[string]any); ok {
				scanner = text(component, "name")
				break
			}
		}
	} else {
		for _, toolValue := range list(metadata, "tools") {
			if tool, ok := toolValue.(map[string]any); ok {
				scanner = text(tool, "name")
				break
			}
		}
	}
	drafts := []Draft{}
	var err error
	for _, vulnValue := range list(root, "vulnerabilities") {
		vuln, _ := vulnValue.(map[string]any)
		if vuln == nil {
			if drafts, err = appendDraft(drafts, Draft{Raw: vulnValue, Problem: "vulnerability is not a JSON object"}); err != nil {
				return nil, err
			}
			continue
		}
		id := text(vuln, "id")
		ids := []string{id}
		for _, reference := range list(vuln, "references") {
			if ref, ok := reference.(map[string]any); ok {
				ids = append(ids, text(ref, "id"))
			}
		}
		severity, score, vector := cyclonedxRating(list(vuln, "ratings"))
		analysis, _ := vuln["analysis"].(map[string]any)
		status := text(analysis, "state")
		fixedVersion := cyclonedxFixedVersion(vuln)
		affects := list(vuln, "affects")
		if len(affects) == 0 {
			affects = []any{map[string]any{}}
		}
		for _, affectValue := range affects {
			affect, _ := affectValue.(map[string]any)
			ref := text(affect, "ref")
			component := components[ref]
			obs := Draft{Raw: vuln, SeverityScale: SeverityScaleLabelOnly}
			obs.Observation.Scanner = scanner
			obs.Observation.Class = ClassPackage
			obs.Observation.VulnerabilityIDs = ids
			obs.Observation.CWEs = scalarStrings(vuln["cwes"])
			obs.Observation.Title = firstNonEmpty(text(vuln, "description"), id)
			obs.Observation.Description = firstNonEmpty(text(vuln, "detail"), text(vuln, "description"))
			obs.Observation.CVSSScore = score
			obs.Observation.CVSSVector = vector
			obs.RawSeverity = severity
			obs.RawStatus = cyclonedxStatus(status)
			obs.RawFirstSeen = text(vuln, "created")
			obs.RawLastSeen = text(vuln, "updated")
			obs.Observation.PackageName = joinNonEmpty("/", text(component, "group"), text(component, "name"))
			obs.Observation.PackageVersion = text(component, "version")
			obs.Observation.PackageURL = text(component, "purl")
			obs.Observation.PackageEcosystem = ecosystemFromPURL(obs.Observation.PackageURL)
			obs.Observation.FixedVersion = fixedVersion
			obs.Observation.AssetIdentifier = firstNonEmpty(subjectID, obs.Observation.PackageURL)
			obs.Observation.AssetType = text(subject, "type")
			obs.Observation.ImageDigest = subjectDigest
			if obs.Observation.ImageDigest != "" {
				obs.Observation.Class = ClassContainerImage
			}
			obs.Observation.SourceRecordID = recordKey(id, firstNonEmpty(ref, obs.Observation.PackageURL))
			if source, ok := vuln["source"].(map[string]any); ok {
				if url := text(source, "url"); url != "" {
					obs.Observation.References = []string{url}
				}
			}
			obs.Observation.References = append(obs.Observation.References, cyclonedxReferences(vuln)...)
			obs.Observation.CheckID = id
			obs.Observation.Context = cyclonedxContext(vuln, analysis)
			obs.RawSourceUpdatedAt = firstNonEmpty(text(vuln, "updated"), text(analysis, "lastUpdated"))
			if drafts, err = appendDraft(drafts, obs); err != nil {
				return nil, err
			}
		}
	}
	return drafts, nil
}

// cyclonedxContext is built per affected component, because finalize
// normalizes each observation's detail in place.
func cyclonedxContext(vuln map[string]any, analysis map[string]any) ports.VulnerabilityContext {
	detail := ports.VulnerabilityContext{
		StatusNote: joinNonEmpty(": ", text(analysis, "state"), text(analysis, "justification")),
	}
	guidance := text(vuln, "recommendation")
	if workaround := text(vuln, "workaround"); workaround != "" {
		guidance = joinNonEmpty("\n\n", guidance, "Workaround: "+workaround)
	}
	if guidance != "" {
		detail.Remediation = &ports.VulnerabilityRemediation{Guidance: guidance}
	}
	if analysisDetail := text(analysis, "detail"); analysisDetail != "" {
		detail.Evidence = &ports.VulnerabilityEvidence{Analysis: analysisDetail}
	}
	return detail
}

func cyclonedxReferences(vuln map[string]any) []string {
	out := []string{}
	for _, advisoryValue := range list(vuln, "advisories") {
		if advisory, ok := advisoryValue.(map[string]any); ok {
			if url := text(advisory, "url"); url != "" {
				out = append(out, url)
			}
		}
	}
	for _, referenceValue := range list(vuln, "references") {
		if reference, ok := referenceValue.(map[string]any); ok {
			if url := nestedText(reference, "source", "url"); url != "" {
				out = append(out, url)
			}
		}
	}
	return out
}

func cyclonedxRating(ratings []any) (string, *float64, string) {
	bestRank := -1
	severity, vector := "", ""
	var score *float64
	for _, ratingValue := range ratings {
		rating, _ := ratingValue.(map[string]any)
		label := text(rating, "severity")
		value := number(rating["score"])
		candidate := NormalizeSeverity(label, SeverityScaleLabelOnly, nil, value)
		if rank := SeverityRank(candidate); rank > bestRank {
			bestRank = rank
			severity = firstNonEmpty(label, candidate)
			score = value
			vector = text(rating, "vector")
		}
	}
	return severity, score, vector
}

func cyclonedxStatus(state string) string {
	switch strings.ToLower(state) {
	case "resolved", "resolved_with_pedigree":
		return StatusFixed
	case "false_positive":
		return StatusSuppressed
	case "not_affected":
		return StatusNotAffected
	case "in_triage":
		return StatusInProgress
	default:
		return ""
	}
}

func cyclonedxFixedVersion(vuln map[string]any) string {
	for _, affectValue := range list(vuln, "affects") {
		affect, _ := affectValue.(map[string]any)
		for _, versionValue := range list(affect, "versions") {
			version, _ := versionValue.(map[string]any)
			if strings.EqualFold(text(version, "status"), "unaffected") {
				return text(version, "version")
			}
		}
	}
	return ""
}

func normalizeOSVScanner(document any) ([]Draft, error) {
	root, _ := document.(map[string]any)
	drafts := []Draft{}
	var err error
	for _, resultValue := range list(root, "results") {
		result, _ := resultValue.(map[string]any)
		source, _ := result["source"].(map[string]any)
		sourcePath := text(source, "path")
		for _, packageValue := range list(result, "packages") {
			entry, _ := packageValue.(map[string]any)
			pkg, _ := entry["package"].(map[string]any)
			groupSeverity := map[string]string{}
			for _, groupValue := range list(entry, "groups") {
				group, _ := groupValue.(map[string]any)
				for _, id := range scalarStrings(group["ids"]) {
					groupSeverity[id] = text(group, "max_severity")
				}
			}
			for _, vulnValue := range list(entry, "vulnerabilities") {
				vuln, _ := vulnValue.(map[string]any)
				if vuln == nil {
					continue
				}
				id := text(vuln, "id")
				obs := Draft{Raw: vuln}
				obs.Observation.Scanner = "osv-scanner"
				obs.Observation.Class = ClassPackage
				obs.Observation.VulnerabilityIDs = append([]string{id}, scalarStrings(vuln["aliases"])...)
				obs.Observation.Title = firstNonEmpty(text(vuln, "summary"), id)
				obs.Observation.Description = text(vuln, "details")
				obs.Observation.PackageName = text(pkg, "name")
				obs.Observation.PackageVersion = text(pkg, "version")
				obs.Observation.PackageEcosystem = text(pkg, "ecosystem")
				obs.Observation.FixedVersion = osvFixedVersion(vuln, text(pkg, "name"))
				obs.Observation.CheckID = id
				if fixAvailable := osvFixAvailable(vuln, text(pkg, "name"), obs.Observation.FixedVersion); fixAvailable != nil {
					obs.Observation.Context.Remediation = &ports.VulnerabilityRemediation{FixAvailable: fixAvailable}
				}
				obs.RawSourceUpdatedAt = text(vuln, "modified")
				obs.Observation.Location = sourcePath
				obs.Observation.AssetIdentifier = sourcePath
				obs.Observation.AssetType = "manifest"
				if severity := groupSeverity[id]; severity != "" {
					obs.RawSeverity = severity
					obs.SeverityScale = SeverityScaleCVSS
					obs.Observation.CVSSScore = number(json.Number(severity))
				} else if specific, ok := vuln["database_specific"].(map[string]any); ok {
					obs.RawSeverity = text(specific, "severity")
				}
				for _, severityValue := range list(vuln, "severity") {
					if entry, ok := severityValue.(map[string]any); ok && strings.HasPrefix(text(entry, "score"), "CVSS:") {
						obs.Observation.CVSSVector = text(entry, "score")
						break
					}
				}
				obs.RawLastSeen = text(vuln, "modified")
				for _, referenceValue := range list(vuln, "references") {
					if reference, ok := referenceValue.(map[string]any); ok {
						obs.Observation.References = append(obs.Observation.References, text(reference, "url"))
					}
				}
				obs.Observation.SourceRecordID = recordKey(id, sourcePath, text(pkg, "ecosystem"), text(pkg, "name"), text(pkg, "version"))
				if drafts, err = appendDraft(drafts, obs); err != nil {
					return nil, err
				}
			}
		}
	}
	return drafts, nil
}

func osvFixedVersion(vuln map[string]any, packageName string) string {
	for _, affectedValue := range list(vuln, "affected") {
		affected, _ := affectedValue.(map[string]any)
		pkg, _ := affected["package"].(map[string]any)
		if packageName != "" && text(pkg, "name") != "" && text(pkg, "name") != packageName {
			continue
		}
		for _, rangeValue := range list(affected, "ranges") {
			rng, _ := rangeValue.(map[string]any)
			for _, eventValue := range list(rng, "events") {
				if event, ok := eventValue.(map[string]any); ok {
					if fixed := text(event, "fixed"); fixed != "" {
						return fixed
					}
				}
			}
		}
	}
	return ""
}

// osvFixAvailable reports false only when the package's affected ranges are
// listed and none of them has a fixed event; no ranges means unknown.
func osvFixAvailable(vuln map[string]any, packageName string, fixedVersion string) *bool {
	if fixedVersion != "" {
		return boolPtr(true)
	}
	for _, affectedValue := range list(vuln, "affected") {
		affected, _ := affectedValue.(map[string]any)
		pkg, _ := affected["package"].(map[string]any)
		if packageName != "" && text(pkg, "name") != "" && text(pkg, "name") != packageName {
			continue
		}
		if len(list(affected, "ranges")) > 0 {
			return boolPtr(false)
		}
	}
	return nil
}

func normalizeTrivy(document any) ([]Draft, error) {
	root, _ := document.(map[string]any)
	artifact := text(root, "ArtifactName")
	artifactType := text(root, "ArtifactType")
	metadata, _ := root["Metadata"].(map[string]any)
	digest := ""
	for _, repoDigest := range scalarStrings(metadata["RepoDigests"]) {
		if digest = digestFromText(repoDigest); digest != "" {
			break
		}
	}
	class := ClassPackage
	// Older Trivy reports omit ArtifactType; a repo digest still identifies an image.
	if artifactType == "container_image" || digest != "" {
		class = ClassContainerImage
	}
	drafts := []Draft{}
	var err error
	for _, resultValue := range list(root, "Results") {
		result, _ := resultValue.(map[string]any)
		target := text(result, "Target")
		for _, vulnValue := range list(result, "Vulnerabilities") {
			vuln, _ := vulnValue.(map[string]any)
			if vuln == nil {
				continue
			}
			id := text(vuln, "VulnerabilityID")
			obs := Draft{Raw: vuln, SeverityScale: SeverityScaleLabelOnly}
			obs.Observation.Scanner = "trivy"
			obs.Observation.Class = class
			obs.Observation.VulnerabilityIDs = []string{id}
			obs.Observation.Title = firstNonEmpty(text(vuln, "Title"), id)
			obs.Observation.Description = text(vuln, "Description")
			obs.Observation.CWEs = scalarStrings(vuln["CweIDs"])
			obs.Observation.PackageName = text(vuln, "PkgName")
			obs.Observation.PackageVersion = text(vuln, "InstalledVersion")
			obs.Observation.FixedVersion = text(vuln, "FixedVersion")
			if identifier, ok := vuln["PkgIdentifier"].(map[string]any); ok {
				obs.Observation.PackageURL = text(identifier, "PURL")
			}
			obs.Observation.PackageEcosystem = firstNonEmpty(ecosystemFromPURL(obs.Observation.PackageURL), text(result, "Type"))
			obs.Observation.Location = target
			obs.Observation.AssetIdentifier = firstNonEmpty(artifact, target)
			obs.Observation.AssetType = artifactType
			obs.Observation.ImageDigest = digest
			obs.RawSeverity = text(vuln, "Severity")
			obs.RawStatus = trivyStatus(text(vuln, "Status"))
			obs.RawLastSeen = text(vuln, "LastModifiedDate")
			obs.Observation.CVSSScore, obs.Observation.CVSSVector = trivyCVSS(vuln)
			obs.Observation.References = scalarStrings(vuln["References"])
			if primary := text(vuln, "PrimaryURL"); primary != "" {
				obs.Observation.References = append([]string{primary}, obs.Observation.References...)
			}
			obs.Observation.SourceRecordID = recordKey(artifact, target, id, firstNonEmpty(text(vuln, "PkgID"), obs.Observation.PackageName))
			obs.Observation.CheckID = id
			if fixAvailable := trivyFixAvailable(obs.Observation.FixedVersion, text(vuln, "Status")); fixAvailable != nil {
				obs.Observation.Context.Remediation = &ports.VulnerabilityRemediation{FixAvailable: fixAvailable}
			}
			obs.RawSourceUpdatedAt = text(vuln, "LastModifiedDate")
			if drafts, err = appendDraft(drafts, obs); err != nil {
				return nil, err
			}
		}
		for _, misconfigValue := range list(result, "Misconfigurations") {
			misconfig, _ := misconfigValue.(map[string]any)
			if misconfig == nil || !strings.EqualFold(text(misconfig, "Status"), "FAIL") {
				continue
			}
			id := firstNonEmpty(text(misconfig, "AVDID"), text(misconfig, "ID"))
			obs := Draft{Raw: trivyMisconfigRaw(misconfig), SeverityScale: SeverityScaleLabelOnly}
			obs.Observation.Scanner = "trivy"
			obs.Observation.Class = ClassCloudConfig
			obs.Observation.Title = firstNonEmpty(text(misconfig, "Title"), id)
			obs.Observation.Description = firstNonEmpty(text(misconfig, "Message"), text(misconfig, "Description"))
			obs.Observation.Location = target
			obs.Observation.AssetIdentifier = firstNonEmpty(artifact, target)
			obs.Observation.AssetType = artifactType
			obs.RawSeverity = text(misconfig, "Severity")
			obs.Observation.References = scalarStrings(misconfig["References"])
			cause, _ := misconfig["CauseMetadata"].(map[string]any)
			obs.Observation.SourceRecordID = recordKey(artifact, target, id, text(cause, "Resource"), text(cause, "StartLine"))
			obs.Observation.Attributes = map[string]string{"trivy.check_id": id}
			obs.Observation.CheckID = id
			obs.Observation.Context = trivyMisconfigContext(misconfig, cause, target)
			if drafts, err = appendDraft(drafts, obs); err != nil {
				return nil, err
			}
		}
	}
	return drafts, nil
}

// trivyFixAvailable treats a missing fixed version as "no fix" only when the
// vendor status says so; otherwise availability is unknown.
func trivyFixAvailable(fixedVersion string, status string) *bool {
	if fixedVersion != "" {
		return boolPtr(true)
	}
	switch strings.ToLower(status) {
	case "affected", "will_not_fix", "fix_deferred", "end_of_life":
		return boolPtr(false)
	}
	return nil
}

// trivyMisconfigRaw is the misconfiguration without CauseMetadata.Code, the
// offending source lines, which can hold the hardcoded credential the check
// flagged.
func trivyMisconfigRaw(misconfig map[string]any) map[string]any {
	cause, ok := misconfig["CauseMetadata"].(map[string]any)
	if !ok {
		return misconfig
	}
	if _, hasCode := cause["Code"]; !hasCode {
		return misconfig
	}
	trimmedCause := make(map[string]any, len(cause))
	for key, value := range cause {
		if key != "Code" {
			trimmedCause[key] = value
		}
	}
	raw := make(map[string]any, len(misconfig))
	for key, value := range misconfig {
		raw[key] = value
	}
	raw["CauseMetadata"] = trimmedCause
	return raw
}

// trivyMisconfigContext deliberately ignores CauseMetadata.Code, which holds
// the offending source lines and can contain credentials.
func trivyMisconfigContext(misconfig map[string]any, cause map[string]any, target string) ports.VulnerabilityContext {
	detail := ports.VulnerabilityContext{CheckName: text(misconfig, "Title")}
	if resolution := text(misconfig, "Resolution"); resolution != "" {
		detail.Remediation = &ports.VulnerabilityRemediation{Guidance: resolution}
	}
	if message := text(misconfig, "Message"); message != "" {
		detail.Evidence = &ports.VulnerabilityEvidence{Detail: message}
	}
	if startLine := parseInt(text(cause, "StartLine")); startLine > 0 {
		detail.Code = &ports.VulnerabilityCodeContext{File: target, StartLine: startLine, EndLine: parseInt(text(cause, "EndLine"))}
	}
	return detail
}

func trivyStatus(status string) string {
	switch strings.ToLower(status) {
	case "not_affected":
		return StatusNotAffected
	// Trivy's "fixed" means a fixed release exists, not that the installed
	// package is fixed, so the observation stays open.
	case "will_not_fix", "end_of_life", "fixed":
		return StatusOpen
	default:
		return ""
	}
}

func trivyCVSS(vuln map[string]any) (*float64, string) {
	cvss, _ := vuln["CVSS"].(map[string]any)
	for _, source := range append([]string{"nvd", "ghsa", "redhat"}, sortedKeys(cvss)...) {
		entry, _ := cvss[source].(map[string]any)
		if entry == nil {
			continue
		}
		if score := number(entry["V3Score"]); score != nil {
			return score, text(entry, "V3Vector")
		}
	}
	return nil, ""
}

func normalizeGrype(document any) ([]Draft, error) {
	root, _ := document.(map[string]any)
	source, _ := root["source"].(map[string]any)
	target, _ := source["target"].(map[string]any)
	subject := firstNonEmpty(text(target, "userInput"), text(source, "target"))
	digest := digestFromText(text(target, "manifestDigest"))
	if digest == "" {
		for _, repoDigest := range scalarStrings(target["repoDigests"]) {
			if digest = digestFromText(repoDigest); digest != "" {
				break
			}
		}
	}
	class := ClassPackage
	if text(source, "type") == "image" {
		class = ClassContainerImage
	}
	matches := list(root, "matches")
	if len(matches) > maxRecordsPerBatch {
		return nil, errTooManyRecords
	}
	drafts := []Draft{}
	for _, matchValue := range matches {
		match, _ := matchValue.(map[string]any)
		vuln, _ := match["vulnerability"].(map[string]any)
		artifact, _ := match["artifact"].(map[string]any)
		if vuln == nil {
			drafts = append(drafts, Draft{Raw: matchValue, Problem: "match has no vulnerability"})
			continue
		}
		id := text(vuln, "id")
		ids := []string{id}
		for _, relatedValue := range list(match, "relatedVulnerabilities") {
			if related, ok := relatedValue.(map[string]any); ok {
				ids = append(ids, text(related, "id"))
			}
		}
		obs := Draft{Raw: match, SeverityScale: SeverityScaleLabelOnly}
		obs.Observation.Scanner = "grype"
		obs.Observation.Class = class
		obs.Observation.VulnerabilityIDs = ids
		obs.Observation.Title = id
		obs.Observation.Description = text(vuln, "description")
		obs.Observation.PackageName = text(artifact, "name")
		obs.Observation.PackageVersion = text(artifact, "version")
		obs.Observation.PackageURL = text(artifact, "purl")
		obs.Observation.PackageEcosystem = firstNonEmpty(ecosystemFromPURL(obs.Observation.PackageURL), text(artifact, "type"))
		if fix, ok := vuln["fix"].(map[string]any); ok {
			if versions := scalarStrings(fix["versions"]); len(versions) > 0 {
				obs.Observation.FixedVersion = versions[0]
			}
		}
		for _, locationValue := range list(artifact, "locations") {
			if location, ok := locationValue.(map[string]any); ok {
				obs.Observation.Location = text(location, "path")
				break
			}
		}
		for _, cvssValue := range list(vuln, "cvss") {
			entry, _ := cvssValue.(map[string]any)
			metrics, _ := entry["metrics"].(map[string]any)
			if score := number(metrics["baseScore"]); score != nil {
				obs.Observation.CVSSScore = score
				obs.Observation.CVSSVector = text(entry, "vector")
				break
			}
		}
		obs.Observation.AssetIdentifier = firstNonEmpty(subject, obs.Observation.Location)
		obs.Observation.AssetType = text(source, "type")
		obs.Observation.ImageDigest = digest
		obs.RawSeverity = text(vuln, "severity")
		obs.Observation.References = scalarStrings(vuln["urls"])
		if dataSource := text(vuln, "dataSource"); dataSource != "" {
			obs.Observation.References = append([]string{dataSource}, obs.Observation.References...)
		}
		obs.Observation.CheckID = id
		obs.Observation.Context = grypeContext(vuln)
		// One package can be installed at several locations in the same subject.
		obs.Observation.SourceRecordID = recordKey(subject, id, firstNonEmpty(obs.Observation.PackageURL, obs.Observation.PackageName+"@"+obs.Observation.PackageVersion), firstNonEmpty(text(artifact, "id"), obs.Observation.Location))
		drafts = append(drafts, obs)
	}
	return drafts, nil
}

func grypeContext(vuln map[string]any) ports.VulnerabilityContext {
	detail := ports.VulnerabilityContext{}
	if fix, ok := vuln["fix"].(map[string]any); ok {
		var fixAvailable *bool
		switch strings.ToLower(text(fix, "state")) {
		case "fixed":
			fixAvailable = boolPtr(true)
		case "not-fixed", "wont-fix":
			fixAvailable = boolPtr(false)
		}
		if fixAvailable != nil {
			detail.Remediation = &ports.VulnerabilityRemediation{FixAvailable: fixAvailable}
		}
	}
	for _, epssValue := range list(vuln, "epss") {
		entry, _ := epssValue.(map[string]any)
		if score := number(entry["epss"]); score != nil {
			detail.VendorScore = &ports.VulnerabilityVendorScore{Name: "epss", Score: *score}
			break
		}
	}
	// A CISA KEV entry is positive evidence of exploitation; its absence is
	// not evidence of the opposite.
	if len(list(vuln, "knownExploited")) > 0 {
		detail.ExploitAvailable = boolPtr(true)
	}
	return detail
}

func digestFromText(values ...string) string {
	for _, value := range values {
		index := strings.Index(value, "sha256:")
		if index < 0 {
			continue
		}
		candidate := value[index:]
		if len(candidate) >= 71 {
			candidate = strings.ToLower(candidate[:71])
			if digestPattern.MatchString(candidate) {
				return candidate
			}
		}
	}
	return ""
}

func ecosystemFromPURL(purl string) string {
	if !strings.HasPrefix(purl, "pkg:") {
		return ""
	}
	rest := strings.TrimPrefix(purl, "pkg:")
	if index := strings.Index(rest, "/"); index > 0 {
		return strings.ToLower(rest[:index])
	}
	return ""
}

func text(object map[string]any, key string) string {
	if object == nil {
		return ""
	}
	values := scalarStrings(object[key])
	if len(values) == 0 {
		return ""
	}
	if _, isList := object[key].([]any); isList {
		return ""
	}
	return strings.TrimSpace(values[0])
}

func nestedText(object map[string]any, key string, child string) string {
	if object == nil {
		return ""
	}
	nested, _ := object[key].(map[string]any)
	return text(nested, child)
}

func firstText(object map[string]any, keys ...string) string {
	for _, key := range keys {
		if value := text(object, key); value != "" {
			return value
		}
	}
	return ""
}

func list(object map[string]any, key string) []any {
	if object == nil {
		return nil
	}
	values, _ := object[key].([]any)
	return values
}

func number(value any) *float64 {
	switch typed := value.(type) {
	case json.Number:
		return parseScore(typed.String())
	case float64:
		if !validScore(typed) {
			return nil
		}
		return &typed
	case string:
		return parseScore(typed)
	default:
		return nil
	}
}

// parseScore parses a 0-10 score. ParseFloat accepts "NaN" and "Inf", which
// cannot be JSON-encoded later, so they are rejected with out-of-range values.
func parseScore(raw string) *float64 {
	parsed, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || !validScore(parsed) {
		return nil
	}
	return &parsed
}

func validScore(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0 && value <= 10
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// recordKey builds a source record ID from identity parts. Parts keep their
// position even when empty and '|' or '\' inside a part are escaped, so
// distinct tuples never share a key. Keys that finalize would truncate or
// alter fall back to a hash so cleaning cannot merge distinct records.
func recordKey(parts ...string) string {
	var builder strings.Builder
	empty := true
	for i, part := range parts {
		part = strings.TrimSpace(part)
		parts[i] = part
		if part != "" {
			empty = false
		}
		if i > 0 {
			builder.WriteByte('|')
		}
		for j := 0; j < len(part); j++ {
			if part[j] == '|' || part[j] == '\\' {
				builder.WriteByte('\\')
			}
			builder.WriteByte(part[j])
		}
	}
	if empty {
		return ""
	}
	key := builder.String()
	if len(key) > maxShortFieldBytes || clean(key, maxShortFieldBytes) != key {
		return "key:" + shortHash(parts...)
	}
	return key
}

func labeled(label string, value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	return label + value
}

func joinNonEmpty(separator string, values ...string) string {
	parts := []string{}
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	return strings.Join(parts, separator)
}

func stringAttributes(values map[string]any) map[string]string {
	out := map[string]string{}
	for _, key := range sortedKeys(values) {
		if len(out) >= maxAttributes {
			break
		}
		if rendered := scalarStrings(values[key]); len(rendered) == 1 {
			out[key] = truncate(rendered[0], maxAttributeValueBytes)
		}
	}
	return out
}
