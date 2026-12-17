package vulnpipeline

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/writer/cerebro/internal/ports"
)

// Mapping target fields. Every generic mapping and every inference report is
// expressed in these names.
const (
	FieldSourceRecordID   = "source_record_id"
	FieldTitle            = "title"
	FieldDescription      = "description"
	FieldVulnerabilityIDs = "vulnerability_ids"
	FieldCWEs             = "cwes"
	FieldSeverity         = "severity"
	FieldCVSSScore        = "cvss_score"
	FieldCVSSVector       = "cvss_vector"
	FieldStatus           = "status"
	FieldClass            = "class"
	FieldAssetType        = "asset_type"
	FieldAssetIdentifier  = "asset_identifier"
	FieldAssetName        = "asset_name"
	FieldImageDigest      = "image_digest"
	FieldPackageEcosystem = "package_ecosystem"
	FieldPackageName      = "package_name"
	FieldPackageVersion   = "package_version"
	FieldFixedVersion     = "fixed_version"
	FieldPackageURL       = "package_url"
	FieldLocation         = "location"
	FieldReferences       = "references"
	FieldScanner          = "scanner"
	FieldFirstSeenAt      = "first_seen_at"
	FieldLastSeenAt       = "last_seen_at"
	FieldObservedAt       = "observed_at"

	FieldCheckID          = "check_id"
	FieldCheckName        = "check_name"
	FieldSourceURL        = "source_url"
	FieldScanID           = "scan_id"
	FieldImpact           = "impact"
	FieldTags             = "tags"
	FieldExploitAvailable = "exploit_available"
	FieldVendorScoreName  = "vendor_score_name"
	FieldVendorScore      = "vendor_score"
	FieldRemediation      = "remediation"
	FieldFixAvailable     = "fix_available"
	FieldFixReference     = "fix_reference"
	FieldFixEffort        = "fix_effort"
	FieldCloudProvider    = "cloud_provider"
	FieldCloudAccountID   = "cloud_account_id"
	FieldCloudAccountName = "cloud_account_name"
	FieldCloudRegion      = "cloud_region"
	FieldCloudService     = "cloud_service"
	FieldResourceType     = "resource_type"
	FieldResourceID       = "resource_id"
	FieldNetworkHost      = "network_host"
	FieldNetworkIP        = "network_ip"
	FieldNetworkPort      = "network_port"
	FieldNetworkProtocol  = "network_protocol"
	FieldNetworkService   = "network_service"
	FieldURL              = "url"
	FieldHTTPMethod       = "http_method"
	FieldCodeRepository   = "code_repository"
	FieldCodeBranch       = "code_branch"
	FieldCodeCommit       = "code_commit"
	FieldCodeFile         = "code_file"
	FieldCodeStartLine    = "code_start_line"
	FieldCodeEndLine      = "code_end_line"
	FieldCompliance       = "compliance"
	FieldEvidence         = "evidence"
	FieldAnalysis         = "analysis"
	FieldReproduction     = "reproduction"
	FieldStatusNote       = "status_note"
	FieldSuppressedUntil  = "suppressed_until"
	FieldSourceUpdatedAt  = "source_updated_at"
)

const (
	maxMappingBytes      = 64 * 1024
	maxValueMapEntries   = 64
	maxValueMapKeyBytes  = 64
	maxDefaultValueBytes = maxShortFieldBytes
)

var (
	// ErrInvalidMapping reports a mapping that cannot be applied.
	ErrInvalidMapping = errors.New("invalid vulnerability mapping")

	listFields = map[string]bool{
		FieldVulnerabilityIDs: true, FieldCWEs: true, FieldReferences: true,
		FieldTags: true, FieldCompliance: true, FieldEvidence: true,
	}
)

// MappingFields returns every target field a mapping may populate.
func MappingFields() []string {
	return []string{
		FieldSourceRecordID, FieldTitle, FieldDescription, FieldVulnerabilityIDs, FieldCWEs,
		FieldSeverity, FieldCVSSScore, FieldCVSSVector, FieldStatus, FieldClass,
		FieldAssetType, FieldAssetIdentifier, FieldAssetName, FieldImageDigest,
		FieldPackageEcosystem, FieldPackageName, FieldPackageVersion, FieldFixedVersion, FieldPackageURL,
		FieldLocation, FieldReferences, FieldScanner, FieldFirstSeenAt, FieldLastSeenAt, FieldObservedAt,
		FieldCheckID, FieldCheckName, FieldSourceURL, FieldScanID, FieldImpact, FieldTags,
		FieldExploitAvailable, FieldVendorScoreName, FieldVendorScore,
		FieldRemediation, FieldFixAvailable, FieldFixReference, FieldFixEffort,
		FieldCloudProvider, FieldCloudAccountID, FieldCloudAccountName, FieldCloudRegion, FieldCloudService,
		FieldResourceType, FieldResourceID,
		FieldNetworkHost, FieldNetworkIP, FieldNetworkPort, FieldNetworkProtocol, FieldNetworkService, FieldURL, FieldHTTPMethod,
		FieldCodeRepository, FieldCodeBranch, FieldCodeCommit, FieldCodeFile, FieldCodeStartLine, FieldCodeEndLine,
		FieldCompliance, FieldEvidence, FieldAnalysis, FieldReproduction,
		FieldStatusNote, FieldSuppressedUntil, FieldSourceUpdatedAt,
	}
}

var knownFields = func() map[string]bool {
	fields := map[string]bool{}
	for _, field := range MappingFields() {
		fields[field] = true
	}
	return fields
}()

func knownField(name string) bool {
	return knownFields[name]
}

// FieldRule lists candidate source paths for one target field. Scalar fields
// take the first non-empty value; list fields collect every value.
type FieldRule struct {
	Paths []string `json:"paths"`
}

// Mapping is the declarative, versioned translation from one source's native
// record shape into a normalized observation. Mappings are data, so learned
// mappings can be reviewed, edited, and replayed without code changes.
type Mapping struct {
	RecordsPath    string               `json:"records_path,omitempty"`
	Fields         map[string]FieldRule `json:"fields"`
	SeverityScale  string               `json:"severity_scale,omitempty"`
	SeverityValues map[string]string    `json:"severity_values,omitempty"`
	StatusValues   map[string]string    `json:"status_values,omitempty"`
	Defaults       map[string]string    `json:"defaults,omitempty"`
}

// ParseMapping decodes and validates a mapping document.
func ParseMapping(raw string) (*Mapping, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("%w: mapping is empty", ErrInvalidMapping)
	}
	if len(raw) > maxMappingBytes {
		return nil, fmt.Errorf("%w: mapping exceeds %d bytes", ErrInvalidMapping, maxMappingBytes)
	}
	var mapping Mapping
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&mapping); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidMapping, err)
	}
	if err := mapping.Validate(); err != nil {
		return nil, err
	}
	return &mapping, nil
}

// Validate checks paths, target names, and value maps.
func (m *Mapping) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: mapping is required", ErrInvalidMapping)
	}
	if _, err := parsePath(m.RecordsPath); err != nil {
		return fmt.Errorf("%w: records_path: %w", ErrInvalidMapping, err)
	}
	if len(m.Fields) == 0 {
		return fmt.Errorf("%w: at least one field is required", ErrInvalidMapping)
	}
	for name, rule := range m.Fields {
		if !knownField(name) {
			return fmt.Errorf("%w: unknown field %q", ErrInvalidMapping, name)
		}
		if len(rule.Paths) == 0 || len(rule.Paths) > 8 {
			return fmt.Errorf("%w: field %q needs between 1 and 8 paths", ErrInvalidMapping, name)
		}
		for _, path := range rule.Paths {
			if strings.TrimSpace(path) == "" {
				return fmt.Errorf("%w: field %q has an empty path", ErrInvalidMapping, name)
			}
			if _, err := parsePath(path); err != nil {
				return fmt.Errorf("%w: field %q: %w", ErrInvalidMapping, name, err)
			}
		}
	}
	if _, hasTitle := m.Fields[FieldTitle]; !hasTitle {
		if _, hasIDs := m.Fields[FieldVulnerabilityIDs]; !hasIDs {
			return fmt.Errorf("%w: map title or vulnerability_ids", ErrInvalidMapping)
		}
	}
	switch m.SeverityScale {
	case "", SeverityScaleCVSS, SeverityScaleZeroFour, SeverityScaleOneFive, SeverityScaleLabelOnly:
	default:
		return fmt.Errorf("%w: unknown severity_scale %q", ErrInvalidMapping, m.SeverityScale)
	}
	if err := validateValueMap("severity_values", m.SeverityValues, validSeverity); err != nil {
		return err
	}
	if err := validateValueMap("status_values", m.StatusValues, validStatus); err != nil {
		return err
	}
	for name, value := range m.Defaults {
		if !knownField(name) || listFields[name] {
			return fmt.Errorf("%w: defaults entry %q is not a scalar field", ErrInvalidMapping, name)
		}
		if len(value) > maxDefaultValueBytes {
			return fmt.Errorf("%w: defaults entry %q exceeds %d bytes", ErrInvalidMapping, name, maxDefaultValueBytes)
		}
	}
	if class, ok := m.Defaults[FieldClass]; ok && !validClass(class) {
		return fmt.Errorf("%w: default class %q is invalid", ErrInvalidMapping, class)
	}
	// Activation only validates, while ingest re-parses the stored JSON under
	// maxMappingBytes, so an oversized mapping must fail here instead.
	if len(m.JSON()) > maxMappingBytes {
		return fmt.Errorf("%w: mapping exceeds %d bytes", ErrInvalidMapping, maxMappingBytes)
	}
	return nil
}

func validateValueMap(name string, values map[string]string, valid func(string) bool) error {
	if len(values) > maxValueMapEntries {
		return fmt.Errorf("%w: %s has more than %d entries", ErrInvalidMapping, name, maxValueMapEntries)
	}
	for raw, mapped := range values {
		if strings.TrimSpace(raw) == "" || len(raw) > maxValueMapKeyBytes || !valid(mapped) {
			return fmt.Errorf("%w: %s entry %q -> %q is invalid", ErrInvalidMapping, name, truncate(raw, maxValueMapKeyBytes), mapped)
		}
	}
	return nil
}

// JSON renders the mapping with stable key order.
func (m *Mapping) JSON() string {
	if m == nil {
		return ""
	}
	payload, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	return string(payload)
}

// records selects the record list a mapping applies to. Selecting more than
// maxRecordsPerBatch records is an error rather than a truncation, because a
// truncated full snapshot would resolve the records it dropped.
func (m *Mapping) records(document any) ([]any, error) {
	segments, err := parsePath(m.RecordsPath)
	if err != nil {
		return nil, fmt.Errorf("%w: records_path: %w", ErrInvalidMapping, err)
	}
	values, overflow := resolvePathLimit(document, segments, maxRecordsPerBatch)
	if overflow {
		return nil, errTooManyRecords
	}
	out := []any{}
	for _, value := range values {
		if list, ok := value.([]any); ok {
			if len(out)+len(list) > maxRecordsPerBatch {
				return nil, errTooManyRecords
			}
			out = append(out, list...)
			continue
		}
		if len(out) >= maxRecordsPerBatch {
			return nil, errTooManyRecords
		}
		out = append(out, value)
	}
	return out, nil
}

// apply translates every record in a decoded document into a draft
// observation. Drafts are finalized and validated by the pipeline.
func (m *Mapping) apply(document any) ([]Draft, error) {
	records, err := m.records(document)
	if err != nil {
		return nil, err
	}
	drafts := []Draft{}
	for _, record := range records {
		if _, ok := record.(map[string]any); !ok {
			drafts = append(drafts, Draft{Raw: record, Problem: "record is not a JSON object"})
			continue
		}
		drafts = append(drafts, m.applyRecord(record))
	}
	return drafts, nil
}

func (m *Mapping) applyRecord(record any) Draft {
	values := map[string][]string{}
	for name, rule := range m.Fields {
		for _, path := range rule.Paths {
			found := resolveStrings(record, path)
			if len(found) == 0 {
				continue
			}
			if listFields[name] {
				values[name] = append(values[name], found...)
				continue
			}
			values[name] = []string{strings.TrimSpace(found[0])}
			break
		}
	}
	for name, fallback := range m.Defaults {
		if len(values[name]) == 0 && strings.TrimSpace(fallback) != "" {
			values[name] = []string{fallback}
		}
	}
	draft := draftFromValues(values)
	draft.Raw = record
	draft.SeverityScale = m.SeverityScale
	draft.SeverityValues = m.SeverityValues
	draft.StatusValues = m.StatusValues
	return draft
}

// Draft is a partially normalized observation plus the source record it came
// from. Builtin format adapters and generic mappings both produce drafts.
type Draft struct {
	Observation   ports.VulnerabilityObservation
	RawSeverity   string
	RawStatus     string
	RawFirstSeen  string
	RawLastSeen   string
	RawObservedAt string
	// RawSuppressedUntil and RawSourceUpdatedAt are parsed at finalize time
	// against the ingest clock, like the other raw timestamps.
	RawSuppressedUntil string
	RawSourceUpdatedAt string
	SeverityScale      string
	SeverityValues     map[string]string
	StatusValues       map[string]string
	Raw                any
	Problem            string
}

func first(values map[string][]string, name string) string {
	if list := values[name]; len(list) > 0 {
		return strings.TrimSpace(list[0])
	}
	return ""
}

func draftFromValues(values map[string][]string) Draft {
	obs := ports.VulnerabilityObservation{
		SourceRecordID: first(values, FieldSourceRecordID),
		VulnerabilityDetails: ports.VulnerabilityDetails{
			Title:            first(values, FieldTitle),
			Description:      first(values, FieldDescription),
			Class:            strings.ToLower(first(values, FieldClass)),
			VulnerabilityIDs: values[FieldVulnerabilityIDs],
			CWEs:             values[FieldCWEs],
			CVSSVector:       first(values, FieldCVSSVector),
		},
		VulnerabilityAsset: ports.VulnerabilityAsset{
			AssetType:       first(values, FieldAssetType),
			AssetIdentifier: first(values, FieldAssetIdentifier),
			AssetName:       first(values, FieldAssetName),
			ImageDigest:     first(values, FieldImageDigest),
		},
		VulnerabilityPackage: ports.VulnerabilityPackage{
			PackageEcosystem: first(values, FieldPackageEcosystem),
			PackageName:      first(values, FieldPackageName),
			PackageVersion:   first(values, FieldPackageVersion),
			FixedVersion:     first(values, FieldFixedVersion),
			PackageURL:       first(values, FieldPackageURL),
		},
		Location:   first(values, FieldLocation),
		References: values[FieldReferences],
		Scanner:    first(values, FieldScanner),
	}
	obs.CVSSScore = parseScore(first(values, FieldCVSSScore))
	obs.CheckID = first(values, FieldCheckID)
	obs.Context = contextFromValues(values)
	return Draft{
		Observation:        obs,
		RawSeverity:        first(values, FieldSeverity),
		RawStatus:          first(values, FieldStatus),
		RawFirstSeen:       first(values, FieldFirstSeenAt),
		RawLastSeen:        first(values, FieldLastSeenAt),
		RawObservedAt:      first(values, FieldObservedAt),
		RawSuppressedUntil: first(values, FieldSuppressedUntil),
		RawSourceUpdatedAt: first(values, FieldSourceUpdatedAt),
	}
}

// contextFromValues fills the common detail model from mapped values. Empty
// blocks are dropped later by normalizeContext.
func contextFromValues(values map[string][]string) ports.VulnerabilityContext {
	detail := ports.VulnerabilityContext{
		CheckName:        first(values, FieldCheckName),
		SourceURL:        first(values, FieldSourceURL),
		ScanID:           first(values, FieldScanID),
		Impact:           first(values, FieldImpact),
		Tags:             values[FieldTags],
		ExploitAvailable: parseBool(first(values, FieldExploitAvailable)),
		StatusNote:       first(values, FieldStatusNote),
		Remediation: &ports.VulnerabilityRemediation{
			Guidance:     first(values, FieldRemediation),
			FixAvailable: parseBool(first(values, FieldFixAvailable)),
			FixReference: first(values, FieldFixReference),
			Effort:       first(values, FieldFixEffort),
		},
		Cloud: &ports.VulnerabilityCloudContext{
			Provider:     first(values, FieldCloudProvider),
			AccountID:    first(values, FieldCloudAccountID),
			AccountName:  first(values, FieldCloudAccountName),
			Region:       first(values, FieldCloudRegion),
			Service:      first(values, FieldCloudService),
			ResourceType: first(values, FieldResourceType),
			ResourceID:   first(values, FieldResourceID),
		},
		Network: &ports.VulnerabilityNetworkContext{
			Host:     first(values, FieldNetworkHost),
			IP:       first(values, FieldNetworkIP),
			Port:     parseInt(first(values, FieldNetworkPort)),
			Protocol: first(values, FieldNetworkProtocol),
			Service:  first(values, FieldNetworkService),
			URL:      first(values, FieldURL),
			Method:   first(values, FieldHTTPMethod),
		},
		Code: &ports.VulnerabilityCodeContext{
			Repository: first(values, FieldCodeRepository),
			Branch:     first(values, FieldCodeBranch),
			Commit:     first(values, FieldCodeCommit),
			File:       first(values, FieldCodeFile),
			StartLine:  parseInt(first(values, FieldCodeStartLine)),
			EndLine:    parseInt(first(values, FieldCodeEndLine)),
		},
		Compliance: parseCompliance(values[FieldCompliance]),
		Evidence: &ports.VulnerabilityEvidence{
			Detail:       strings.Join(values[FieldEvidence], "\n"),
			Analysis:     first(values, FieldAnalysis),
			Reproduction: first(values, FieldReproduction),
		},
	}
	if score := parseScore(first(values, FieldVendorScore)); score != nil {
		detail.VendorScore = &ports.VulnerabilityVendorScore{Name: firstNonEmpty(first(values, FieldVendorScoreName), "vendor"), Score: *score}
	}
	return detail
}

// parseBool accepts the boolean spellings scanners use; anything else is
// unknown, which is not the same as false.
func parseBool(raw string) *bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "yes", "y", "1", "available", "exists":
		return boolPtr(true)
	case "false", "no", "n", "0", "none", "unavailable":
		return boolPtr(false)
	}
	return nil
}

func parseInt(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if value, err := strconv.Atoi(raw); err == nil {
		return value
	}
	if value, err := strconv.ParseFloat(raw, 64); err == nil && value == math.Trunc(value) && math.Abs(value) < 1e9 {
		return int(value)
	}
	return 0
}

// parseCompliance reads "Framework: control" entries; an entry without a
// control names only the framework.
func parseCompliance(values []string) []ports.VulnerabilityCompliance {
	out := []ports.VulnerabilityCompliance{}
	for _, value := range values {
		framework, control, found := strings.Cut(value, ": ")
		entry := ports.VulnerabilityCompliance{Framework: strings.TrimSpace(framework)}
		if found && strings.TrimSpace(control) != "" {
			entry.Controls = []string{strings.TrimSpace(control)}
		}
		out = append(out, entry)
	}
	return out
}
