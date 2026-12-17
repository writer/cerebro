package vulnpipeline

import (
	"encoding/json"
	"regexp"
	"strings"
	"unicode/utf8"
)

// redactedMarker replaces any value the redactors remove.
const redactedMarker = "[REDACTED]"

type redactionRule struct {
	pattern     *regexp.Regexp
	replacement string
}

// tokenRules match credential material by its shape alone, so they are safe
// to apply to prose such as descriptions and remediation guidance.
var tokenRules = []redactionRule{
	{regexp.MustCompile(`-----BEGIN[A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END[A-Z0-9 ]*PRIVATE KEY-----|$)`), redactedMarker},
	{regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9\-._~+/]{16,}=*`), "$1 " + redactedMarker},
	{regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b`), redactedMarker},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), redactedMarker},
	{regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})`), redactedMarker},
	{regexp.MustCompile(`\bxox[abposre]-[A-Za-z0-9-]{10,}`), redactedMarker},
	{regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}`), redactedMarker},
	{regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), redactedMarker},
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]{1,15}://)[^/\s:@'"]+:[^/\s@'"]+@`), "$1" + redactedMarker + "@"},
	{regexp.MustCompile(`(?i)([?&;](?:access_token|id_token|refresh_token|token|api_key|apikey|api-key|secret|client_secret|password|passwd|pwd|sig|signature|x-amz-signature|x-amz-credential|x-amz-security-token|auth|session|sessionid|jwt)=)[^&\s#'"]+`), "$1" + redactedMarker},
}

// evidenceRules additionally match key/value and header shapes. They can
// over-redact prose, so they apply to evidence and raw source records only.
var evidenceRules = []redactionRule{
	{regexp.MustCompile(`(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-amz-security-token|private-token|api-key)\s*:\s*).+$`), "$1" + redactedMarker},
	{regexp.MustCompile(`(?i)(-H\s*['"]?\s*(?:authorization|proxy-authorization|cookie|x-api-key|x-auth-token|private-token|api-key)\s*:\s*)[^'"\r\n]+`), "$1" + redactedMarker},
	{regexp.MustCompile(`(?i)(-(?:u|-user)\s+['"]?)[^\s'":]+:[^\s'"]+`), "$1" + redactedMarker},
	{regexp.MustCompile(`(?i)(-(?:b|-cookie)\s+['"]?)[^'"\r\n]+`), "$1" + redactedMarker},
	{regexp.MustCompile(`(?i)(["']?(?:password|passwd|secret|client_secret|api[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key|aws_secret_access_key|secret_access_key|session[_-]?token)["']?\s*[:=]\s*["']?)[^"'\s,&}]+`), "$1" + redactedMarker},
}

// Combined patterns let the common case (nothing to redact) cost one scan
// instead of one scan per rule.
var (
	anyTokenRule    = combinedPattern(tokenRules)
	anyEvidenceRule = combinedPattern(append(append([]redactionRule{}, tokenRules...), evidenceRules...))
)

func combinedPattern(rules []redactionRule) *regexp.Regexp {
	parts := make([]string, 0, len(rules))
	for _, rule := range rules {
		parts = append(parts, "(?:"+rule.pattern.String()+")")
	}
	return regexp.MustCompile(strings.Join(parts, "|"))
}

// minRedactableBytes is shorter than any value the rules can match.
const minRedactableBytes = 6

// redactTokens removes credential-shaped values from free text.
func redactTokens(value string) string {
	if len(value) < minRedactableBytes || !anyTokenRule.MatchString(value) {
		return value
	}
	return applyRedaction(value, tokenRules)
}

// redactEvidence removes credential-shaped values plus credential headers and
// key/value pairs from scanner evidence.
func redactEvidence(value string) string {
	if len(value) < minRedactableBytes || !anyEvidenceRule.MatchString(value) {
		return value
	}
	return applyRedaction(applyRedaction(value, tokenRules), evidenceRules)
}

func applyRedaction(value string, rules []redactionRule) string {
	for _, rule := range rules {
		value = rule.pattern.ReplaceAllString(value, rule.replacement)
	}
	return value
}

// sensitiveKeyParts are matched anywhere in a normalized key, so vendor
// variants such as share_password_hash or slack_bot_token are caught too.
// Over-redacting an informational field in the raw record is the safe error.
var sensitiveKeyParts = []string{
	"authorization", "cookie", "password", "passwd", "secret", "apikey", "privatekey", "credential",
}

// sensitiveKey reports whether a JSON object key names credential material;
// its value is replaced whole instead of being pattern-matched.
func sensitiveKey(key string) bool {
	normalized := strings.NewReplacer("-", "", "_", "", " ", "", ".", "").Replace(strings.ToLower(key))
	switch normalized {
	case "pwd", "token", "signature", "sig":
		return true
	}
	if strings.HasSuffix(normalized, "token") || strings.HasSuffix(normalized, "tokens") {
		return true
	}
	for _, part := range sensitiveKeyParts {
		if strings.Contains(normalized, part) {
			return true
		}
	}
	return false
}

const (
	maxRawRecordBytes       = 16 * 1024
	maxRawRecordDepth       = 8
	maxRawRecordStringBytes = 2048
	maxRawRecordListItems   = 50
	maxRawRecordObjectKeys  = 100
)

// boundedRawRecord renders a source record as redacted JSON within
// maxRawRecordBytes. Oversized values are pruned structurally, so the result
// stays valid JSON; a record that cannot fit is dropped.
func boundedRawRecord(record any) string {
	if record == nil {
		return ""
	}
	for _, limits := range []struct{ text, items int }{
		{maxRawRecordStringBytes, maxRawRecordListItems},
		{512, 10},
		{128, 3},
	} {
		pruned := pruneRawValue(record, 0, limits.text, limits.items)
		encoded, err := json.Marshal(pruned)
		if err != nil {
			return ""
		}
		if len(encoded) <= maxRawRecordBytes {
			if string(encoded) == "null" {
				return ""
			}
			return string(encoded)
		}
	}
	return ""
}

func pruneRawValue(value any, depth int, textLimit int, itemLimit int) any {
	if depth >= maxRawRecordDepth {
		return "[truncated]"
	}
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, min(len(typed), maxRawRecordObjectKeys))
		for _, key := range sortedKeys(typed) {
			if len(out) >= maxRawRecordObjectKeys {
				out["…"] = "[truncated]"
				break
			}
			name := rawRecordText(key, 128)
			if name == "" {
				continue
			}
			if sensitiveKey(key) {
				out[name] = redactedMarker
				continue
			}
			out[name] = pruneRawValue(typed[key], depth+1, textLimit, itemLimit)
		}
		return out
	case []any:
		limit := min(len(typed), itemLimit)
		out := make([]any, 0, limit+1)
		for _, item := range typed[:limit] {
			out = append(out, pruneRawValue(item, depth+1, textLimit, itemLimit))
		}
		if len(typed) > limit {
			out = append(out, "[truncated]")
		}
		return out
	case string:
		return rawRecordText(redactEvidence(typed), textLimit)
	case json.Number, float64, bool, nil:
		return typed
	default:
		return typed
	}
}

func rawRecordText(value string, limit int) string {
	if !utf8.ValidString(value) {
		value = strings.ToValidUTF8(value, "")
	}
	value = strings.ReplaceAll(value, "\x00", "")
	return truncate(value, limit)
}
