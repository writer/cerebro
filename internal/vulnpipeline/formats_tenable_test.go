package vulnpipeline

import (
	"testing"
	"time"
)

const tenableFullRecord = `{
	"finding_id":"f-1","severity":"high","severity_id":3,"state":"REOPENED",
	"first_found":"2025-11-01T00:00:00.000Z","last_found":"2026-01-01T00:00:00.000Z","last_fixed":"2025-12-01T00:00:00.000Z","indexed":"2026-01-01T01:00:00.000Z",
	"output":"Remote version : OpenSSH_8.9p1",
	"asset":{"uuid":"asset-1","hostname":"web-1","fqdn":"web-1.example.com","ipv4":"10.0.0.5","netbios_name":"WEB1","operating_system":["Linux Kernel 5.15"],"agent_uuid":"agent-1"},
	"plugin":{"id":187201,"name":"OpenSSH < 9.6 Multiple Vulnerabilities","family":"Misc.","synopsis":"The SSH server is affected by multiple vulnerabilities.","description":"The version of OpenSSH is prior to 9.6.",
		"solution":"Upgrade to OpenSSH 9.6 or later.","see_also":["https://www.openssh.com/txt/release-9.6"],"cve":["CVE-2023-48795","CVE-2023-51385"],
		"xrefs":[{"type":"CWE","id":"354"},{"type":"IAVA","id":"2023-A-0701"}],
		"cvss3_base_score":6.5,"cvss3_vector":{"raw":"AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"},"cvss_base_score":5.0,"cvss_vector":{"raw":"AV:N/AC:L/Au:N/C:P/I:N/A:N"},
		"vpr":{"score":6.1},"exploit_available":true,"has_patch":true,"risk_factor":"Medium"},
	"port":{"port":22,"protocol":"TCP","service":"ssh"},
	"scan":{"uuid":"scan-1","schedule_uuid":"sched-1"}
}`

func TestTenableAdapterMapsExportRecord(t *testing.T) {
	document, err := decodeDocument([]byte("["+tenableFullRecord+"]"), "application/json")
	if err != nil {
		t.Fatal(err)
	}
	if got := detectFormat(document); got != FormatTenable {
		t.Fatalf("detectFormat() = %q, want %q", got, FormatTenable)
	}
	drafts, err := normalizeBuiltin(FormatTenable, document)
	if err != nil || len(drafts) != 1 {
		t.Fatalf("normalizeBuiltin() = %d drafts, %v", len(drafts), err)
	}
	observation, problem := finalizeDraft(drafts[0], finalizeContext{TenantID: "t", ProfileID: "p", SourceID: "tenable", Format: FormatTenable, IngestedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)})
	if problem != "" {
		t.Fatalf("finalize problem = %q", problem)
	}
	checks := map[string][2]string{
		"source record id": {observation.SourceRecordID, "f-1"},
		"title":            {observation.Title, "OpenSSH < 9.6 Multiple Vulnerabilities"},
		"description":      {observation.Description, "The SSH server is affected by multiple vulnerabilities.\n\nThe version of OpenSSH is prior to 9.6."},
		"check id":         {observation.CheckID, "187201"},
		"check name":       {observation.Context.CheckName, "OpenSSH < 9.6 Multiple Vulnerabilities"},
		"primary id":       {observation.PrimaryVulnerabilityID, "CVE-2023-48795"},
		"severity":         {observation.Severity, SeverityHigh},
		"status":           {observation.Status, StatusOpen},
		"source status":    {observation.SourceStatus, "REOPENED"},
		"class":            {observation.Class, ClassHost},
		"asset type":       {observation.AssetType, "host"},
		"asset":            {observation.AssetIdentifier, "web-1.example.com"},
		"asset name":       {observation.AssetName, "web-1"},
		"scanner":          {observation.Scanner, "tenable"},
		"scan id":          {observation.Context.ScanID, "scan-1"},
		"cvss vector":      {observation.CVSSVector, "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"},
		"location":         {observation.Location, "22/TCP"},
		"asset uuid attr":  {observation.Attributes["tenable.asset_uuid"], "asset-1"},
		"os attr":          {observation.Attributes["tenable.operating_system"], "Linux Kernel 5.15"},
	}
	for name, pair := range checks {
		if pair[0] != pair[1] {
			t.Errorf("%s = %q, want %q", name, pair[0], pair[1])
		}
	}
	if observation.CVSSScore == nil || *observation.CVSSScore != 6.5 {
		t.Errorf("cvss score = %v, want 6.5", observation.CVSSScore)
	}
	if len(observation.CWEs) != 1 || observation.CWEs[0] != "CWE-354" {
		t.Errorf("cwes = %v", observation.CWEs)
	}
	if len(observation.References) != 1 {
		t.Errorf("references = %v", observation.References)
	}
	detail := observation.Context
	if len(detail.Tags) != 1 || detail.Tags[0] != "misc." {
		t.Errorf("tags = %v", detail.Tags)
	}
	if detail.VendorScore == nil || detail.VendorScore.Name != "vpr" || detail.VendorScore.Score != 6.1 {
		t.Errorf("vendor score = %+v", detail.VendorScore)
	}
	if detail.ExploitAvailable == nil || !*detail.ExploitAvailable {
		t.Errorf("exploit available = %v", detail.ExploitAvailable)
	}
	if detail.Remediation == nil || detail.Remediation.Guidance != "Upgrade to OpenSSH 9.6 or later." || detail.Remediation.FixAvailable == nil || !*detail.Remediation.FixAvailable {
		t.Errorf("remediation = %+v", detail.Remediation)
	}
	if network := detail.Network; network == nil || network.Host != "web-1.example.com" || network.IP != "10.0.0.5" || network.Port != 22 || network.Protocol != "tcp" || network.Service != "ssh" {
		t.Errorf("network = %+v", detail.Network)
	}
	if detail.Evidence == nil || detail.Evidence.Detail != "Remote version : OpenSSH_8.9p1" {
		t.Errorf("evidence = %+v", detail.Evidence)
	}
	if observation.FirstSeenAt == nil || !observation.FirstSeenAt.Equal(time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("first seen = %v", observation.FirstSeenAt)
	}
	if !observation.ObservedAt.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("observed at = %v", observation.ObservedAt)
	}
	if observation.RawRecord == "" {
		t.Error("raw record was not kept")
	}
}

func TestTenableAdapterFallbacks(t *testing.T) {
	payload := `[
		{"severity_id":4,"state":"FIXED","last_found":"2025-12-01T00:00:00Z","last_fixed":"2025-12-20T00:00:00Z",
		 "asset":{"uuid":"asset-2","ipv4":"10.0.0.9"},"plugin":{"id":"19506","name":"Nessus Scan Information","cvss_base_score":"7.5","cvss_vector":"AV:N/AC:L/Au:N/C:P/I:P/A:P"},
		 "port":{"port":0,"protocol":"TCP"}},
		{"severity":"low","asset":{"uuid":"asset-3"},"plugin":{"name":"no id"}},
		"not an object"
	]`
	document, err := decodeDocument([]byte(payload), "application/json")
	if err != nil {
		t.Fatal(err)
	}
	drafts, err := normalizeTenable(document)
	if err != nil || len(drafts) != 3 {
		t.Fatalf("normalizeTenable() = %d drafts, %v", len(drafts), err)
	}
	if drafts[1].Problem == "" || drafts[2].Problem == "" {
		t.Fatalf("records without a plugin id or object shape must be quarantined: %+v", drafts[1:])
	}
	observation, problem := finalizeDraft(drafts[0], finalizeContext{TenantID: "t", ProfileID: "p", SourceID: "tenable", Format: FormatTenable, IngestedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)})
	if problem != "" {
		t.Fatalf("finalize problem = %q", problem)
	}
	if observation.SourceRecordID != "asset-2|19506|0|TCP" {
		t.Errorf("source record id = %q", observation.SourceRecordID)
	}
	if observation.AssetIdentifier != "10.0.0.9" || observation.Location != "" {
		t.Errorf("asset = %q, location = %q", observation.AssetIdentifier, observation.Location)
	}
	if observation.Severity != SeverityCritical || observation.Status != StatusFixed {
		t.Errorf("severity = %q, status = %q", observation.Severity, observation.Status)
	}
	if observation.CVSSScore == nil || *observation.CVSSScore != 7.5 || observation.CVSSVector != "AV:N/AC:L/Au:N/C:P/I:P/A:P" {
		t.Errorf("cvss = %v %q", observation.CVSSScore, observation.CVSSVector)
	}
	if !observation.ObservedAt.Equal(time.Date(2025, 12, 20, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("a fixed record is observed when it was fixed, got %v", observation.ObservedAt)
	}
}

func TestTenableDetectionIsPrecise(t *testing.T) {
	cases := map[string]string{
		"strix record array":      `[{"id":"v-1","scan_id":"s","title":"IDOR","finding_type":"live_pentest"}]`,
		"asset without plugin":    `[{"asset":{"uuid":"a"},"severity":"high"}]`,
		"plugin without id":       `[{"asset":{"uuid":"a"},"plugin":{"name":"x"},"severity":"high"}]`,
		"no severity":             `[{"asset":{"uuid":"a"},"plugin":{"id":1}}]`,
		"plugin is not an object": `{"asset":{"uuid":"a"},"plugin":"x","severity":"high"}`,
	}
	for name, payload := range cases {
		document, err := decodeDocument([]byte(payload), "application/json")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := detectFormat(document); got == FormatTenable {
			t.Errorf("%s detected as tenable", name)
		}
	}
	document, _ := decodeDocument([]byte(tenableFullRecord), "application/json")
	if got := detectFormat(document); got != FormatTenable {
		t.Errorf("single record detectFormat() = %q", got)
	}
}
