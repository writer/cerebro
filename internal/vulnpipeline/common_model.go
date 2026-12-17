package vulnpipeline

import (
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/writer/cerebro/internal/ports"
)

// Bounds of the common detail model. Every source adapter and generic mapping
// goes through normalizeContext, so no source can store more than this.
const (
	maxCheckIDBytes        = 256
	maxProseBytes          = 8192
	maxEvidenceDetailBytes = 4096
	maxEvidenceBlockBytes  = 8192
	maxExtractedItems      = 16
	maxExtractedItemBytes  = 1024
	maxTagItems            = 32
	maxTagBytes            = 64
	maxCodeLocations       = 10
	maxComplianceItems     = 32
	maxComplianceControls  = 32
	maxStatusNoteBytes     = 2048
	maxURLBytes            = 2048
	maxResourceIDBytes     = 1024
)

// normalizeContext cleans, redacts, and bounds the common detail model in
// place. Empty blocks become nil so they are omitted from storage and views.
func normalizeContext(detail *ports.VulnerabilityContext, now time.Time) {
	detail.CheckName = clean(detail.CheckName, maxTitleBytes)
	detail.SourceURL = httpURL(detail.SourceURL)
	detail.ScanID = clean(detail.ScanID, maxCheckIDBytes)
	detail.Impact = clean(redactTokens(detail.Impact), maxProseBytes)
	detail.Tags = normalizeTags(detail.Tags)
	detail.StatusNote = clean(redactTokens(detail.StatusNote), maxStatusNoteBytes)
	if detail.SuppressedUntil != nil && detail.SuppressedUntil.IsZero() {
		detail.SuppressedUntil = nil
	}
	if detail.SuppressedUntil != nil {
		at := detail.SuppressedUntil.UTC()
		detail.SuppressedUntil = &at
	}
	if detail.SourceUpdatedAt != nil {
		at := detail.SourceUpdatedAt.UTC()
		if at.IsZero() {
			detail.SourceUpdatedAt = nil
		} else {
			if !now.IsZero() && at.After(now.Add(maxFutureSkew)) {
				at = now
			}
			detail.SourceUpdatedAt = &at
		}
	}
	if score := detail.VendorScore; score != nil {
		score.Name = clean(score.Name, 64)
		if score.Name == "" || math.IsNaN(score.Score) || math.IsInf(score.Score, 0) || score.Score < 0 || score.Score > 100 {
			detail.VendorScore = nil
		}
	}
	detail.Remediation = normalizeRemediation(detail.Remediation)
	detail.Cloud = normalizeCloud(detail.Cloud)
	detail.Network = normalizeNetwork(detail.Network)
	detail.Code = normalizeCode(detail.Code)
	detail.Compliance = normalizeCompliance(detail.Compliance)
	detail.Evidence = normalizeEvidence(detail.Evidence)
}

func normalizeRemediation(value *ports.VulnerabilityRemediation) *ports.VulnerabilityRemediation {
	if value == nil {
		return nil
	}
	value.Guidance = clean(redactTokens(value.Guidance), maxProseBytes)
	value.FixReference = httpURL(value.FixReference)
	value.Effort = strings.ToLower(clean(value.Effort, 64))
	if value.Guidance == "" && value.FixAvailable == nil && value.FixReference == "" && value.Effort == "" {
		return nil
	}
	return value
}

func normalizeCloud(value *ports.VulnerabilityCloudContext) *ports.VulnerabilityCloudContext {
	if value == nil {
		return nil
	}
	value.Provider = strings.ToLower(clean(value.Provider, 32))
	value.AccountID = clean(value.AccountID, 128)
	value.AccountName = clean(value.AccountName, 256)
	value.Region = strings.ToLower(clean(value.Region, 64))
	value.Service = clean(value.Service, 128)
	value.ResourceType = clean(value.ResourceType, 128)
	value.ResourceID = clean(value.ResourceID, maxResourceIDBytes)
	if *value == (ports.VulnerabilityCloudContext{}) {
		return nil
	}
	return value
}

func normalizeNetwork(value *ports.VulnerabilityNetworkContext) *ports.VulnerabilityNetworkContext {
	if value == nil {
		return nil
	}
	value.Host = strings.ToLower(clean(value.Host, maxShortFieldBytes))
	value.IP = clean(value.IP, 64)
	if value.IP != "" {
		if addr, err := netip.ParseAddr(value.IP); err == nil {
			value.IP = addr.String()
		} else {
			value.IP = ""
		}
	}
	if value.Port < 0 || value.Port > 65535 {
		value.Port = 0
	}
	value.Protocol = strings.ToLower(clean(value.Protocol, 16))
	value.Service = strings.ToLower(clean(value.Service, 64))
	value.URL = clean(redactTokens(value.URL), maxURLBytes)
	value.Method = strings.ToUpper(clean(value.Method, 16))
	if value.Method != "" && strings.IndexFunc(value.Method, func(r rune) bool { return r < 'A' || r > 'Z' }) >= 0 {
		value.Method = ""
	}
	if *value == (ports.VulnerabilityNetworkContext{}) {
		return nil
	}
	return value
}

func normalizeCode(value *ports.VulnerabilityCodeContext) *ports.VulnerabilityCodeContext {
	if value == nil {
		return nil
	}
	value.Repository = clean(redactTokens(value.Repository), maxShortFieldBytes)
	value.Branch = clean(value.Branch, 256)
	value.Commit = clean(value.Commit, 64)
	value.File = clean(value.File, maxResourceIDBytes)
	value.StartLine, value.EndLine = lineRange(value.StartLine, value.EndLine)
	locations := make([]ports.VulnerabilityCodeLocation, 0, min(len(value.Locations), maxCodeLocations))
	for _, location := range value.Locations {
		if len(locations) >= maxCodeLocations {
			break
		}
		location.File = clean(location.File, maxResourceIDBytes)
		location.Label = clean(location.Label, 256)
		location.StartLine, location.EndLine = lineRange(location.StartLine, location.EndLine)
		if location.File == "" {
			continue
		}
		locations = append(locations, location)
	}
	value.Locations = nil
	if len(locations) > 0 {
		value.Locations = locations
	}
	if value.File == "" && len(value.Locations) > 0 {
		value.File, value.StartLine, value.EndLine = value.Locations[0].File, value.Locations[0].StartLine, value.Locations[0].EndLine
	}
	if value.Repository == "" && value.Branch == "" && value.Commit == "" && value.File == "" && len(value.Locations) == 0 {
		return nil
	}
	return value
}

func lineRange(start int, end int) (int, int) {
	if start < 0 || start > 10_000_000 {
		start = 0
	}
	if end < start || end > 10_000_000 {
		end = start
	}
	return start, end
}

func normalizeCompliance(values []ports.VulnerabilityCompliance) []ports.VulnerabilityCompliance {
	out := []ports.VulnerabilityCompliance{}
	index := map[string]int{}
	for _, value := range values {
		framework := clean(value.Framework, 128)
		if framework == "" {
			continue
		}
		position, seen := index[framework]
		if !seen {
			if len(out) >= maxComplianceItems {
				continue
			}
			position = len(out)
			index[framework] = position
			out = append(out, ports.VulnerabilityCompliance{Framework: framework})
		}
		for _, control := range value.Controls {
			control = clean(control, 128)
			if control == "" || len(out[position].Controls) >= maxComplianceControls || contains(out[position].Controls, control) {
				continue
			}
			out[position].Controls = append(out[position].Controls, control)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeEvidence(value *ports.VulnerabilityEvidence) *ports.VulnerabilityEvidence {
	if value == nil {
		return nil
	}
	value.Detail = clean(redactEvidence(value.Detail), maxEvidenceDetailBytes)
	value.Analysis = clean(redactTokens(value.Analysis), maxProseBytes)
	value.Request = clean(redactEvidence(value.Request), maxEvidenceBlockBytes)
	value.Response = clean(redactEvidence(value.Response), maxEvidenceBlockBytes)
	value.Reproduction = clean(redactEvidence(value.Reproduction), maxEvidenceDetailBytes)
	extracted := []string{}
	for _, item := range value.Extracted {
		if len(extracted) >= maxExtractedItems {
			break
		}
		if item = clean(redactEvidence(item), maxExtractedItemBytes); item != "" {
			extracted = append(extracted, item)
		}
	}
	value.Extracted = nil
	if len(extracted) > 0 {
		value.Extracted = extracted
	}
	if value.Detail == "" && value.Analysis == "" && value.Request == "" && value.Response == "" && value.Reproduction == "" && len(value.Extracted) == 0 {
		return nil
	}
	return value
}

func normalizeTags(values []string) []string {
	out := []string{}
	for _, value := range values {
		value = strings.ToLower(clean(value, maxTagBytes))
		if value == "" || contains(out, value) {
			continue
		}
		if len(out) >= maxTagItems {
			break
		}
		out = append(out, value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// httpURL keeps only absolute http(s) URLs, with credentials redacted.
func httpURL(value string) string {
	value = clean(redactTokens(value), maxURLBytes)
	lower := strings.ToLower(value)
	if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "http://") {
		return ""
	}
	return value
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func boolPtr(value bool) *bool { return &value }

// stripListOnlyDetail returns a copy of an observation without the detail
// that only single-observation reads serve.
func stripListOnlyDetail(observation *ports.VulnerabilityObservation) *ports.VulnerabilityObservation {
	if observation == nil {
		return nil
	}
	clone := *observation
	clone.Context.Evidence = nil
	clone.RawRecord = ""
	return &clone
}
