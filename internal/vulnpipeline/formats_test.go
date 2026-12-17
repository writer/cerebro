package vulnpipeline

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/writer/cerebro/internal/ports"
)

func TestBuiltinFormatsDetectAndNormalize(t *testing.T) {
	cases := []struct {
		name     string
		format   string
		payload  string
		wantID   string
		severity string
		class    string
	}{
		{
			name:   "sarif",
			format: FormatSARIF,
			payload: `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"semgrep","rules":[{"id":"sqli","shortDescription":{"text":"SQL injection"},"properties":{"tags":["CWE-89"],"security-severity":"8.1"}}]}},
				"results":[{"ruleId":"sqli","ruleIndex":0,"level":"error","message":{"text":"User input reaches query"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app/db.go"},"region":{"startLine":10}}}]}]}]}`,
			severity: SeverityHigh,
			class:    ClassCode,
		},
		{
			name:   "trivy",
			format: FormatTrivy,
			payload: `{"SchemaVersion":2,"ArtifactName":"ghcr.io/acme/api:1.0","Metadata":{"RepoDigests":["ghcr.io/acme/api@sha256:` + sha64 + `"]},
				"Results":[{"Target":"ghcr.io/acme/api:1.0 (alpine 3.19)","Class":"os-pkgs","Type":"alpine","Vulnerabilities":[{"VulnerabilityID":"CVE-2024-0727","PkgName":"openssl","InstalledVersion":"3.1.4-r2","FixedVersion":"3.1.4-r5","Severity":"MEDIUM","Status":"fixed"}]}]}`,
			wantID:   "CVE-2024-0727",
			severity: SeverityMedium,
			class:    ClassContainerImage,
		},
		{
			name:   "grype",
			format: FormatGrype,
			payload: `{"descriptor":{"name":"grype"},"source":{"type":"image","target":{"userInput":"acme/api:1.0","manifestDigest":"sha256:` + sha64 + `"}},
				"matches":[{"vulnerability":{"id":"GHSA-jfh8-c2jp-5v3q","severity":"Critical","fix":{"versions":["2.17.1"],"state":"fixed"}},"relatedVulnerabilities":[{"id":"CVE-2021-44228"}],"artifact":{"name":"log4j-core","version":"2.14.1","type":"java-archive","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}}]}`,
			wantID:   "CVE-2021-44228",
			severity: SeverityCritical,
			class:    ClassContainerImage,
		},
		{
			name:   "cyclonedx",
			format: FormatCycloneDX,
			payload: `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"name":"acme-web"}},"components":[{"bom-ref":"pkg:npm/lodash@4.17.15","name":"lodash","version":"4.17.15","purl":"pkg:npm/lodash@4.17.15"}],
				"vulnerabilities":[{"id":"CVE-2021-23337","ratings":[{"severity":"high","score":7.2,"method":"CVSSv31"}],"affects":[{"ref":"pkg:npm/lodash@4.17.15"}]}]}`,
			wantID:   "CVE-2021-23337",
			severity: SeverityHigh,
			class:    ClassPackage,
		},
		{
			name:   "osv-scanner",
			format: FormatOSV,
			payload: `{"results":[{"source":{"path":"/src/go.mod","type":"lockfile"},"packages":[{"package":{"name":"golang.org/x/net","version":"0.17.0","ecosystem":"Go"},
				"vulnerabilities":[{"id":"GO-2024-2687","aliases":["CVE-2023-45288"],"summary":"HTTP/2 CONTINUATION flood","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"golang.org/x/net"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"0.23.0"}]}]}]}]}]}]}`,
			wantID:   "CVE-2023-45288",
			class:    ClassPackage,
			severity: SeverityHigh,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			document, err := decodeDocument([]byte(tc.payload), "application/json")
			if err != nil {
				t.Fatal(err)
			}
			if got := detectFormat(document); got != tc.format {
				t.Fatalf("detectFormat() = %q, want %q", got, tc.format)
			}
			drafts, err := normalizeBuiltin(tc.format, document)
			if err != nil || len(drafts) != 1 {
				t.Fatalf("normalizeBuiltin() = %d drafts, %v", len(drafts), err)
			}
			observation, problem := finalizeDraft(drafts[0], finalizeContext{TenantID: "t", ProfileID: "p", SourceID: "s", Format: tc.format, IngestedAt: time.Now()})
			if problem != "" {
				t.Fatalf("finalize problem = %q", problem)
			}
			if tc.wantID != "" && observation.PrimaryVulnerabilityID != tc.wantID {
				t.Errorf("primary id = %q, want %q (ids %v)", observation.PrimaryVulnerabilityID, tc.wantID, observation.VulnerabilityIDs)
			}
			if observation.Severity != tc.severity {
				t.Errorf("severity = %q, want %q", observation.Severity, tc.severity)
			}
			if observation.Class != tc.class {
				t.Errorf("class = %q, want %q", observation.Class, tc.class)
			}
		})
	}
}

const sha64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestNormalizeSeverityScales(t *testing.T) {
	score := 9.1
	cases := []struct {
		raw, scale string
		cvss       *float64
		want       string
	}{
		{"Critical", "", nil, SeverityCritical},
		{"MODERATE", "", nil, SeverityMedium},
		{"informational", "", nil, SeverityInfo},
		{"7.5", SeverityScaleCVSS, nil, SeverityHigh},
		{"4", SeverityScaleZeroFour, nil, SeverityCritical},
		{"1", SeverityScaleOneFive, nil, SeverityInfo},
		{"", "", &score, SeverityCritical},
		{"weird", "", nil, SeverityUnknown},
	}
	for _, tc := range cases {
		if got := NormalizeSeverity(tc.raw, tc.scale, nil, tc.cvss); got != tc.want {
			t.Errorf("NormalizeSeverity(%q, %q) = %q, want %q", tc.raw, tc.scale, got, tc.want)
		}
	}
	if got := NormalizeSeverity("P1", "", map[string]string{"p1": SeverityHigh}, nil); got != SeverityHigh {
		t.Errorf("override severity = %q", got)
	}
}

func TestInferMappingLowConfidenceIsNotReady(t *testing.T) {
	document, _ := decodeDocument([]byte(`[{"a":1,"b":"x"},{"a":2,"b":"y"}]`), "")
	_, report := inferMapping(document)
	if report.ReadyToActivate {
		t.Fatalf("an unrecognizable shape must not be ready to activate: %+v", report)
	}
}

func finalizeAll(t *testing.T, format string, payload string) []*ports.VulnerabilityObservation {
	t.Helper()
	document, err := decodeDocument([]byte(payload), "application/json")
	if err != nil {
		t.Fatal(err)
	}
	if got := detectFormat(document); got != format {
		t.Fatalf("detectFormat() = %q, want %q", got, format)
	}
	drafts, err := normalizeBuiltin(format, document)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]*ports.VulnerabilityObservation, 0, len(drafts))
	finalize := finalizeContext{TenantID: "t", ProfileID: "p", SourceID: "s", Format: format, IngestedAt: time.Now(), redact: newRedactor()}
	for _, draft := range drafts {
		observation, problem := finalizeDraft(draft, finalize)
		if problem != "" {
			t.Fatalf("finalize problem = %q", problem)
		}
		out = append(out, observation)
	}
	return out
}

func fixAvailable(observation *ports.VulnerabilityObservation) string {
	if observation.Context.Remediation == nil || observation.Context.Remediation.FixAvailable == nil {
		return "unknown"
	}
	return strconv.FormatBool(*observation.Context.Remediation.FixAvailable)
}

func TestSARIFFillsCommonModel(t *testing.T) {
	payload := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL","rules":[{"id":"go/sql-injection","name":"SqlInjection",
		"shortDescription":{"text":"SQL query built from user-controlled sources"},
		"fullDescription":{"text":"Building a SQL query from user-controlled sources is vulnerable to insertion of malicious SQL code."},
		"help":{"text":"Use parameterized queries.","markdown":"# Use parameterized queries"},"helpUri":"https://codeql.github.com/sqli",
		"properties":{"tags":["security","external/cwe/cwe-89"],"security-severity":"8.8"}}]}},
		"versionControlProvenance":[{"repositoryUri":"https://github.com/acme/api","branch":"main","revisionId":"abc123"}],
		"results":[{"ruleId":"go/sql-injection","ruleIndex":0,"guid":"g-1","message":{"text":"This query depends on a user-provided value."},
			"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app/db.go"},"region":{"startLine":10,"endLine":12,"snippet":{"text":"db.Query(q)"}}}}],
			"codeFlows":[{"threadFlows":[{"locations":[
				{"location":{"physicalLocation":{"artifactLocation":{"uri":"app/handler.go"},"region":{"startLine":3}},"message":{"text":"source"}}},
				{"location":{"physicalLocation":{"artifactLocation":{"uri":"app/db.go"},"region":{"startLine":10}},"message":{"text":"sink"}}}]}]}],
			"relatedLocations":[{"physicalLocation":{"artifactLocation":{"uri":"app/util.go"},"region":{"startLine":7}},"message":{"text":"helper"}}]}]}]}`
	observations := finalizeAll(t, FormatSARIF, payload)
	if len(observations) != 1 {
		t.Fatalf("observations = %d", len(observations))
	}
	got := observations[0]
	if got.SourceRecordID != "g-1" || got.Location != "app/db.go:10" || got.CheckID != "go/sql-injection" {
		t.Fatalf("identity/location/check = %q %q %q", got.SourceRecordID, got.Location, got.CheckID)
	}
	if got.Context.CheckName != "SqlInjection" || !strings.HasPrefix(got.Description, "Building a SQL query") {
		t.Errorf("check name = %q, description = %q", got.Context.CheckName, got.Description)
	}
	if got.Context.Remediation == nil || got.Context.Remediation.Guidance != "Use parameterized queries." {
		t.Errorf("remediation = %+v", got.Context.Remediation)
	}
	if strings.Join(got.Context.Tags, ",") != "security" || strings.Join(got.CWEs, ",") != "CWE-89" {
		t.Errorf("tags = %v, cwes = %v", got.Context.Tags, got.CWEs)
	}
	if len(got.References) != 1 || got.References[0] != "https://codeql.github.com/sqli" {
		t.Errorf("references = %v", got.References)
	}
	code := got.Context.Code
	if code == nil || code.Repository != "https://github.com/acme/api" || code.Branch != "main" || code.Commit != "abc123" ||
		code.File != "app/db.go" || code.StartLine != 10 || code.EndLine != 12 {
		t.Fatalf("code = %+v", code)
	}
	labels := []string{}
	for _, location := range code.Locations {
		labels = append(labels, location.File+":"+strconv.Itoa(location.StartLine)+":"+location.Label)
	}
	if strings.Join(labels, " ") != "app/handler.go:3:source app/db.go:10:sink app/util.go:7:helper" {
		t.Errorf("locations = %v", labels)
	}
	evidence := got.Context.Evidence
	if evidence == nil || evidence.Detail != "This query depends on a user-provided value." || len(evidence.Extracted) != 0 {
		t.Errorf("evidence = %+v", evidence)
	}
	if strings.Contains(got.RawRecord, "db.Query(q)") {
		t.Errorf("raw record keeps the region snippet: %s", got.RawRecord)
	}
}

// A secret scanner's SARIF snippet is the matched secret, in no shape the
// redactors know; it must not reach evidence or the raw record.
func TestSARIFSecretSnippetIsNotStored(t *testing.T) {
	matched := strings.Repeat("Q7v", 7)
	payload := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","rules":[{"id":"generic-api-key"}]}},
		"results":[{"ruleId":"generic-api-key","message":{"text":"generic-api-key has detected secret for file app/config.go."},
			"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app/config.go"},
				"region":{"startLine":4,"snippet":{"text":"` + matched + `"},"contextRegion":{"snippet":{"text":"key := \"` + matched + `\""}}}}}]}]}]}`
	observations := finalizeAll(t, FormatSARIF, payload)
	if len(observations) != 1 {
		t.Fatalf("observations = %d", len(observations))
	}
	encoded, err := json.Marshal(observations[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), matched) {
		t.Fatalf("observation stores the snippet secret: %s", encoded)
	}
}

// Trivy's CauseMetadata.Code holds the flagged source lines, which can carry
// the hardcoded credential; Highlighted also wraps keys in ANSI color codes.
func TestTrivyMisconfigRawRecordOmitsSourceLines(t *testing.T) {
	sourceLine := strings.Repeat("Z9k", 7)
	payload := `{"ArtifactName":"infra","ArtifactType":"filesystem","Results":[{"Target":"main.tf","Class":"config","Type":"terraform",
		"Misconfigurations":[{"ID":"AVD-AWS-0001","AVDID":"AVD-AWS-0001","Title":"Hardcoded database password","Status":"FAIL","Severity":"HIGH",
			"CauseMetadata":{"Resource":"aws_db_instance.main","StartLine":3,"EndLine":3,"Code":{"Lines":[
				{"Number":3,"Content":"  db_secret_value = \"` + sourceLine + `\"","Highlighted":"  \u001b[38;5;33mpassword\u001b[0m = \"` + sourceLine + `\""}]}}}]}]}`
	observations := finalizeAll(t, FormatTrivy, payload)
	if len(observations) != 1 {
		t.Fatalf("observations = %d", len(observations))
	}
	raw := observations[0].RawRecord
	if raw == "" || !strings.Contains(raw, "aws_db_instance.main") {
		t.Fatalf("raw record lost the cause resource: %s", raw)
	}
	if strings.Contains(raw, sourceLine) || strings.Contains(raw, `"Code"`) {
		t.Fatalf("raw record keeps the source lines: %s", raw)
	}
}

func TestSARIFCodeFlowLocationsAreBounded(t *testing.T) {
	steps := make([]string, 0, 200)
	for i := range 200 {
		steps = append(steps, `{"location":{"physicalLocation":{"artifactLocation":{"uri":"f.go"},"region":{"startLine":`+strconv.Itoa(i+1)+`}}}}`)
	}
	payload := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","message":{"text":"m"},
		"locations":[{"physicalLocation":{"artifactLocation":{"uri":"f.go"},"region":{"startLine":1}}}],
		"codeFlows":[{"threadFlows":[{"locations":[` + strings.Join(steps, ",") + `]}]}]}]}]}`
	got := finalizeAll(t, FormatSARIF, payload)[0]
	if got.Context.Code == nil || len(got.Context.Code.Locations) != maxCodeLocations {
		t.Fatalf("code = %+v", got.Context.Code)
	}
}

func TestTrivyFillsCommonModel(t *testing.T) {
	codeLine := "aws_secret_access_key = \"" + strings.Repeat("Q", 40) + "\""
	payload := `{"SchemaVersion":2,"ArtifactName":"ghcr.io/acme/api:1.0","ArtifactType":"container_image","Results":[
		{"Target":"alpine","Type":"alpine","Vulnerabilities":[
			{"VulnerabilityID":"CVE-2024-0727","PkgID":"openssl@3.1.4-r2","PkgName":"openssl","InstalledVersion":"3.1.4-r2","FixedVersion":"3.1.4-r5","Severity":"MEDIUM","Status":"fixed","LastModifiedDate":"2024-02-01T00:00:00Z"},
			{"VulnerabilityID":"CVE-2024-9999","PkgName":"busybox","InstalledVersion":"1.36","Severity":"LOW","Status":"affected"},
			{"VulnerabilityID":"CVE-2024-8888","PkgName":"zlib","InstalledVersion":"1.3","Severity":"LOW"}]},
		{"Target":"main.tf","Class":"config","Misconfigurations":[{"ID":"AWS-0086","AVDID":"AVD-AWS-0086","Title":"S3 public access block","Message":"No public access block so not blocking public acls",
			"Resolution":"Enable blocking any PUT calls with a public ACL specified","Severity":"HIGH","Status":"FAIL",
			"CauseMetadata":{"Resource":"aws_s3_bucket.logs","Provider":"AWS","Service":"s3","StartLine":4,"EndLine":9,"Code":{"Lines":[{"Number":5,"Content":"` + strings.ReplaceAll(codeLine, `"`, `\"`) + `"}]}}}]}]}`
	observations := finalizeAll(t, FormatTrivy, payload)
	if len(observations) != 4 {
		t.Fatalf("observations = %d", len(observations))
	}
	fixed, affected, unknown, misconfig := observations[0], observations[1], observations[2], observations[3]
	if fixed.SourceRecordID != "ghcr.io/acme/api:1.0|alpine|CVE-2024-0727|openssl@3.1.4-r2" || fixed.CheckID != "CVE-2024-0727" {
		t.Errorf("identity = %q, check = %q", fixed.SourceRecordID, fixed.CheckID)
	}
	if fixAvailable(fixed) != "true" || fixAvailable(affected) != "false" || fixAvailable(unknown) != "unknown" {
		t.Errorf("fix available = %s/%s/%s", fixAvailable(fixed), fixAvailable(affected), fixAvailable(unknown))
	}
	if fixed.Context.SourceUpdatedAt == nil || !fixed.Context.SourceUpdatedAt.Equal(time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("source updated at = %v", fixed.Context.SourceUpdatedAt)
	}
	if misconfig.SourceRecordID != "ghcr.io/acme/api:1.0|main.tf|AVD-AWS-0086|aws_s3_bucket.logs|4" || misconfig.CheckID != "AVD-AWS-0086" {
		t.Errorf("misconfig identity = %q, check = %q", misconfig.SourceRecordID, misconfig.CheckID)
	}
	if misconfig.Context.Remediation == nil || !strings.HasPrefix(misconfig.Context.Remediation.Guidance, "Enable blocking") {
		t.Errorf("misconfig remediation = %+v", misconfig.Context.Remediation)
	}
	if misconfig.Context.CheckName != "S3 public access block" {
		t.Errorf("misconfig check name = %q", misconfig.Context.CheckName)
	}
	if code := misconfig.Context.Code; code == nil || code.File != "main.tf" || code.StartLine != 4 || code.EndLine != 9 {
		t.Errorf("misconfig code = %+v", misconfig.Context.Code)
	}
	if evidence := misconfig.Context.Evidence; evidence == nil || strings.Contains(evidence.Detail+strings.Join(evidence.Extracted, ""), "QQQQ") {
		t.Errorf("misconfig evidence = %+v", evidence)
	}
}

func TestGrypeFillsCommonModel(t *testing.T) {
	payload := `{"descriptor":{"name":"grype"},"source":{"type":"image","target":{"userInput":"acme/api:1.0"}},"matches":[
		{"vulnerability":{"id":"GHSA-jfh8-c2jp-5v3q","severity":"Critical","fix":{"versions":["2.17.1"],"state":"fixed"},
			"epss":[{"cve":"CVE-2021-44228","epss":0.97,"percentile":0.99,"date":"2025-01-01"}],"knownExploited":[{"cve":"CVE-2021-44228","knownRansomwareCampaignUse":"Known"}]},
			"artifact":{"id":"a1","name":"log4j-core","version":"2.14.1","type":"java-archive","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}},
		{"vulnerability":{"id":"CVE-2024-1111","severity":"Low","fix":{"versions":[],"state":"wont-fix"}},"artifact":{"id":"a2","name":"bash","version":"5.2"}},
		{"vulnerability":{"id":"CVE-2024-2222","severity":"Low","fix":{"versions":[],"state":"unknown"}},"artifact":{"id":"a3","name":"zlib","version":"1.3"}}]}`
	observations := finalizeAll(t, FormatGrype, payload)
	if len(observations) != 3 {
		t.Fatalf("observations = %d", len(observations))
	}
	got := observations[0]
	if got.SourceRecordID != "acme/api:1.0|GHSA-jfh8-c2jp-5v3q|pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1|a1" || got.CheckID != "GHSA-jfh8-c2jp-5v3q" {
		t.Errorf("identity = %q, check = %q", got.SourceRecordID, got.CheckID)
	}
	if got.Context.VendorScore == nil || got.Context.VendorScore.Name != "epss" || got.Context.VendorScore.Score != 0.97 {
		t.Errorf("vendor score = %+v", got.Context.VendorScore)
	}
	if got.Context.ExploitAvailable == nil || !*got.Context.ExploitAvailable {
		t.Errorf("exploit available = %v", got.Context.ExploitAvailable)
	}
	if fixAvailable(got) != "true" || fixAvailable(observations[1]) != "false" || fixAvailable(observations[2]) != "unknown" {
		t.Errorf("fix available = %s/%s/%s", fixAvailable(got), fixAvailable(observations[1]), fixAvailable(observations[2]))
	}
	if observations[1].Context.ExploitAvailable != nil || observations[1].Context.VendorScore != nil {
		t.Errorf("absent KEV/EPSS must stay unknown: %+v", observations[1].Context)
	}
}

func TestCycloneDXFillsCommonModel(t *testing.T) {
	payload := `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"name":"acme-web"}},
		"components":[{"bom-ref":"lodash-a","name":"lodash","version":"4.17.15","purl":"pkg:npm/lodash@4.17.15"},{"bom-ref":"lodash-b","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}],
		"vulnerabilities":[{"id":"CVE-2021-23337","ratings":[{"severity":"high"}],"recommendation":"Upgrade lodash to 4.17.21 or later.","workaround":"Avoid template() with untrusted input.",
			"analysis":{"state":"not_affected","justification":"code_not_reachable","detail":"The template function is never called."},
			"advisories":[{"url":"https://github.com/advisories/GHSA-35jh-r3h4-6jhm"}],"references":[{"id":"GHSA-35jh-r3h4-6jhm","source":{"url":"https://osv.dev/GHSA-35jh-r3h4-6jhm"}}],
			"updated":"2024-03-01T00:00:00Z","affects":[{"ref":"lodash-a"},{"ref":"lodash-b"}]}]}`
	observations := finalizeAll(t, FormatCycloneDX, payload)
	if len(observations) != 2 {
		t.Fatalf("observations = %d", len(observations))
	}
	if observations[0].SourceRecordID != "CVE-2021-23337|lodash-a" || observations[1].SourceRecordID != "CVE-2021-23337|lodash-b" {
		t.Errorf("identities = %q, %q", observations[0].SourceRecordID, observations[1].SourceRecordID)
	}
	if observations[0].Context.Remediation == observations[1].Context.Remediation {
		t.Error("affected components must not share one remediation value")
	}
	for _, got := range observations {
		if got.CheckID != "CVE-2021-23337" {
			t.Errorf("check = %q", got.CheckID)
		}
		if got.Context.Remediation == nil || got.Context.Remediation.Guidance != "Upgrade lodash to 4.17.21 or later.\n\nWorkaround: Avoid template() with untrusted input." {
			t.Errorf("remediation = %+v", got.Context.Remediation)
		}
		if got.Context.StatusNote != "not_affected: code_not_reachable" || got.Status != StatusNotAffected {
			t.Errorf("status note = %q, status = %q", got.Context.StatusNote, got.Status)
		}
		if got.Context.Evidence == nil || got.Context.Evidence.Analysis != "The template function is never called." {
			t.Errorf("evidence = %+v", got.Context.Evidence)
		}
		if strings.Join(got.References, " ") != "https://github.com/advisories/GHSA-35jh-r3h4-6jhm https://osv.dev/GHSA-35jh-r3h4-6jhm" {
			t.Errorf("references = %v", got.References)
		}
		if got.Context.SourceUpdatedAt == nil || !got.Context.SourceUpdatedAt.Equal(time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("source updated at = %v", got.Context.SourceUpdatedAt)
		}
	}
}

func TestOSVScannerFillsCommonModel(t *testing.T) {
	payload := `{"results":[{"source":{"path":"/src/go.mod","type":"lockfile"},"packages":[{"package":{"name":"golang.org/x/net","version":"0.17.0","ecosystem":"Go"},"vulnerabilities":[
		{"id":"GO-2024-2687","aliases":["CVE-2023-45288"],"modified":"2024-05-01T00:00:00Z","references":[{"type":"FIX","url":"https://go.dev/cl/576155"}],
			"affected":[{"package":{"name":"golang.org/x/net"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"0.23.0"}]}]}]},
		{"id":"GO-2024-0001","affected":[{"package":{"name":"golang.org/x/net"},"ranges":[{"events":[{"introduced":"0"}]}]}]},
		{"id":"GO-2024-0002"}]}]}]}`
	observations := finalizeAll(t, FormatOSV, payload)
	if len(observations) != 3 {
		t.Fatalf("observations = %d", len(observations))
	}
	got := observations[0]
	if got.SourceRecordID != "GO-2024-2687|/src/go.mod|Go|golang.org/x/net|0.17.0" || got.CheckID != "GO-2024-2687" {
		t.Errorf("identity = %q, check = %q", got.SourceRecordID, got.CheckID)
	}
	if fixAvailable(got) != "true" || fixAvailable(observations[1]) != "false" || fixAvailable(observations[2]) != "unknown" {
		t.Errorf("fix available = %s/%s/%s", fixAvailable(got), fixAvailable(observations[1]), fixAvailable(observations[2]))
	}
	if got.Context.SourceUpdatedAt == nil || !got.Context.SourceUpdatedAt.Equal(time.Date(2024, 5, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("source updated at = %v", got.Context.SourceUpdatedAt)
	}
	if len(got.References) != 1 || got.References[0] != "https://go.dev/cl/576155" {
		t.Errorf("references = %v", got.References)
	}
}

func TestInferMappingLearnsDetailFields(t *testing.T) {
	document := mustDecode(t, `{"findings":[
		{"id":"f-1","title":"Open SSH on bastion","severity":"High","status":"open","host":"bastion-1","description":"SSH is reachable from the internet on the bastion host.",
			"solution":"Restrict the security group to the corporate range.","impact":"An attacker can brute force administrator credentials.",
			"plugin_id":"10267","plugin_name":"SSH Server Type and Version","account_id":"123456789012","region":"us-east-1","cloud_provider":"aws",
			"resource_id":"sg-0123","port":22,"protocol":"tcp","host_ip":"10.0.0.5","exploit_available":true,"fix_available":false,
			"tags":["ssh","internet"],"plugin_output":"SSH version: OpenSSH_8.9","line":14,"permalink":"https://scanner.example.com/f/1","comment":"Accepted until migration."},
		{"id":"f-2","title":"Weak TLS on api","severity":"Low","status":"open","host":"api-1","description":"The API endpoint accepts TLS 1.0 connections from clients.",
			"solution":"Disable TLS 1.0 and 1.1 on the load balancer.","impact":"Traffic could be downgraded and decrypted by an attacker.",
			"plugin_id":"104743","plugin_name":"TLS Version 1.0 Protocol Detection","account_id":"123456789012","region":"eu-west-1","cloud_provider":"aws",
			"resource_id":"lb-1","port":443,"protocol":"tcp","host_ip":"10.0.0.6","exploit_available":false,"fix_available":true,
			"tags":["tls"],"plugin_output":"TLSv1.0 is enabled","line":3,"permalink":"https://scanner.example.com/f/2","comment":"Ticket filed."}]}`)
	mapping, report := inferMapping(document)
	want := map[string]string{
		FieldSourceRecordID:   "id",
		FieldTitle:            "title",
		FieldSeverity:         "severity",
		FieldDescription:      "description",
		FieldAssetIdentifier:  "host",
		FieldRemediation:      "solution",
		FieldImpact:           "impact",
		FieldCheckID:          "plugin_id",
		FieldCheckName:        "plugin_name",
		FieldCloudAccountID:   "account_id",
		FieldCloudRegion:      "region",
		FieldCloudProvider:    "cloud_provider",
		FieldResourceID:       "resource_id",
		FieldNetworkPort:      "port",
		FieldNetworkProtocol:  "protocol",
		FieldNetworkIP:        "host_ip",
		FieldExploitAvailable: "exploit_available",
		FieldFixAvailable:     "fix_available",
		FieldTags:             "tags[*]",
		FieldEvidence:         "plugin_output",
		FieldCodeStartLine:    "line",
		FieldSourceURL:        "permalink",
		FieldStatusNote:       "comment",
	}
	for field, path := range want {
		if got := report.Fields[field].Path; got != path {
			t.Errorf("learned %s path = %q, want %q", field, got, path)
		}
	}
	if err := mapping.Validate(); err != nil {
		t.Fatalf("learned mapping must validate: %v", err)
	}
	drafts, err := mapping.apply(document)
	if err != nil || len(drafts) != 2 {
		t.Fatalf("apply() = %d drafts, %v", len(drafts), err)
	}
	got, problem := finalizeDraft(drafts[0], finalizeContext{TenantID: "t", ProfileID: "p", SourceID: "s", Format: FormatGeneric, IngestedAt: time.Now()})
	if problem != "" {
		t.Fatalf("finalize problem = %q", problem)
	}
	detail := got.Context
	if got.CheckID != "10267" || detail.Network == nil || detail.Network.Port != 22 || detail.Network.IP != "10.0.0.5" || detail.Cloud == nil || detail.Cloud.Region != "us-east-1" {
		t.Errorf("detail = %+v, check = %q", detail, got.CheckID)
	}
	if detail.Remediation == nil || detail.Remediation.FixAvailable == nil || *detail.Remediation.FixAvailable || detail.ExploitAvailable == nil || !*detail.ExploitAvailable {
		t.Errorf("remediation = %+v, exploit = %v", detail.Remediation, detail.ExploitAvailable)
	}
}

func TestInferMappingKeepsCoreFieldsWithDetailKeys(t *testing.T) {
	labels := mustDecode(t, `[{"id":"a","plugin_name":"Outdated OpenSSL package","impact":"High","description":"The installed OpenSSL release has known flaws.","solution":"Upgrade OpenSSL to the latest release."},
		{"id":"b","plugin_name":"Weak SSH key exchange","impact":"Low","description":"The SSH server allows weak key exchange algorithms.","solution":"Disable the weak algorithms in sshd_config."}]`)
	_, report := inferMapping(labels)
	for field, path := range map[string]string{FieldTitle: "plugin_name", FieldSeverity: "impact", FieldDescription: "description", FieldRemediation: "solution"} {
		if got := report.Fields[field].Path; got != path {
			t.Errorf("learned %s path = %q, want %q", field, got, path)
		}
	}
	for _, field := range []string{FieldImpact, FieldCheckName} {
		if inference, ok := report.Fields[field]; ok {
			t.Errorf("%s must not be learned here, got %+v", field, inference)
		}
	}
}
