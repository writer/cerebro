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

// maxRedactInputBytes caps the text a redactor scans. Every caller truncates
// the result to at most 8 KiB, and adapters share one long string (a rule
// description, a template) across every record that references it, so
// scanning past this bound only multiplies cost. The margin above the largest
// field limit keeps a credential that straddles that limit matchable.
const maxRedactInputBytes = 64 << 10

// ansiEscape matches terminal color and cursor sequences, which scanners such
// as Trivy put inside highlighted source lines; left in place they split a
// key from its value and defeat the key/value rules.
var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

func redactionInput(value string) string {
	value = truncate(value, maxRedactInputBytes)
	if strings.IndexByte(value, '\x1b') >= 0 {
		value = ansiEscape.ReplaceAllString(value, "")
	}
	return value
}

// redactTokens removes credential-shaped values from free text.
func redactTokens(value string) string {
	value = redactionInput(value)
	if len(value) < minRedactableBytes || !anyTokenRule.MatchString(value) {
		return value
	}
	return applyRedaction(value, tokenRules)
}

// redactEvidence removes credential-shaped values plus credential headers and
// key/value pairs from scanner evidence.
func redactEvidence(value string) string {
	value = redactionInput(value)
	if len(value) < minRedactableBytes || !anyEvidenceRule.MatchString(value) {
		return value
	}
	return applyRedaction(applyRedaction(value, tokenRules), evidenceRules)
}

type redactionKind uint8

const (
	redactKindTokens redactionKind = iota
	redactKindEvidence
	redactKindRaw
)

const (
	// Shorter values cost less to redact than to hash and store.
	minMemoizedBytes = 256
	// Keys are substrings of the decoded payload and cost nothing extra; the
	// budget counts outputs, each at most its field limit, plus per-entry
	// overhead. Outputs of one MaxPayloadBytes payload fit, so a single batch
	// never evicts; the bound only matters for memory.
	maxMemoBytes      = 48 << 20
	memoEntryOverhead = 64
	redactMarginBytes = 1024
)

type redactionKey struct {
	kind  redactionKind
	limit int
	text  string
}

// redactor memoizes redaction for one batch. Adapters fan one long string (a
// SARIF rule description, a nuclei template, an advisory with many affected
// packages) out to every record that references it, and a redaction scan
// costs far more than a lookup, so without the memo a small payload can
// demand gigabytes of scanning. A nil redactor redacts directly.
type redactor struct {
	memo  map[redactionKey]string
	bytes int
}

func newRedactor() *redactor {
	return &redactor{memo: map[redactionKey]string{}}
}

// tokens returns clean(redactTokens(value), limit).
func (r *redactor) tokens(value string, limit int) string {
	return r.apply(redactKindTokens, value, limit)
}

// evidence returns clean(redactEvidence(value), limit).
func (r *redactor) evidence(value string, limit int) string {
	return r.apply(redactKindEvidence, value, limit)
}

// raw returns rawRecordText(redactEvidence(value), limit).
func (r *redactor) raw(value string, limit int) string {
	return r.apply(redactKindRaw, value, limit)
}

func (r *redactor) apply(kind redactionKind, value string, limit int) string {
	// The output keeps at most limit bytes, so nothing past limit plus a
	// margin (for a credential that straddles the cut) can change it. The cut
	// value is therefore an exact key, and hashing it stays cheap however
	// long the input is.
	value = truncate(value, min(maxRedactInputBytes, limit+redactMarginBytes))
	if r == nil || len(value) < minMemoizedBytes {
		return redactBounded(kind, value, limit)
	}
	key := redactionKey{kind: kind, limit: limit, text: value}
	if out, ok := r.memo[key]; ok {
		return out
	}
	out := redactBounded(kind, value, limit)
	cost := len(out) + memoEntryOverhead
	for r.bytes+cost > maxMemoBytes && len(r.memo) > 0 {
		// Evict an arbitrary entry so a string that keeps recurring is
		// still cached after the memo fills.
		for evicted, evictedOut := range r.memo {
			delete(r.memo, evicted)
			r.bytes -= len(evictedOut) + memoEntryOverhead
			break
		}
	}
	r.memo[key] = out
	r.bytes += cost
	return out
}

func redactBounded(kind redactionKind, value string, limit int) string {
	switch kind {
	case redactKindEvidence:
		return clean(redactEvidence(value), limit)
	case redactKindRaw:
		return rawRecordText(redactEvidence(value), limit)
	default:
		return clean(redactTokens(value), limit)
	}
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

// capturedSourceKeys name values that hold text a scanner copied out of the
// scanned target: SARIF snippets, highlighted source lines, and values a
// template extracted. For secret scanners that text is the secret itself,
// with no key or shape the redactors could recognize, so it is never kept.
var capturedSourceKeys = map[string]bool{
	"snippet": true, "highlighted": true, "extractedresults": true,
}

func capturedSourceKey(key string) bool {
	return capturedSourceKeys[strings.NewReplacer("-", "", "_", "", " ", "", ".", "").Replace(strings.ToLower(key))]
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
func boundedRawRecord(record any, r *redactor) string {
	if record == nil {
		return ""
	}
	for _, limits := range []struct{ text, items int }{
		{maxRawRecordStringBytes, maxRawRecordListItems},
		{512, 10},
		{128, 3},
	} {
		pruned := pruneRawValue(record, 0, limits.text, limits.items, r)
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

func pruneRawValue(value any, depth int, textLimit int, itemLimit int, r *redactor) any {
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
			if sensitiveKey(key) || capturedSourceKey(key) {
				out[name] = redactedMarker
				continue
			}
			out[name] = pruneRawValue(typed[key], depth+1, textLimit, itemLimit, r)
		}
		return out
	case []any:
		limit := min(len(typed), itemLimit)
		out := make([]any, 0, limit+1)
		for _, item := range typed[:limit] {
			out = append(out, pruneRawValue(item, depth+1, textLimit, itemLimit, r))
		}
		if len(typed) > limit {
			out = append(out, "[truncated]")
		}
		return out
	case string:
		return r.raw(typed, textLimit)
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
