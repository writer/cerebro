package bootstrap

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/writer/cerebro/internal/ports"
)

func syntheticVulnerableAttackPathStore() *mcpAttackPathStore {
	public := ports.CloudAttackPathNode{URN: "urn:cerebro:writer:aws_public_principal:internet", EntityType: "aws.public_principal", Label: "internet"}
	exposed := ports.CloudAttackPathNode{URN: "urn:cerebro:writer:aws_ec2_instance:i-0example", EntityType: "aws.ec2.instance", Label: "web"}
	account := ports.CloudAttackPathNode{URN: "urn:cerebro:writer:cloud_account:000000000000", EntityType: "cloud.account", Label: "synthetic"}
	principal := ports.CloudAttackPathNode{URN: "urn:cerebro:writer:aws_role:web", EntityType: "aws.role", Label: "web"}
	permission := ports.CloudAttackPathNode{URN: "urn:cerebro:writer:aws_policy:admin", EntityType: "aws.policy", Label: "admin"}
	vulnerability := ports.CloudAttackPathNode{URN: "urn:cerebro:writer:vulnerability:cve-2026-0001", EntityType: "vulnerability", Label: "CVE-2026-0001"}
	return &mcpAttackPathStore{result: &ports.CloudAttackPathResult{
		TenantID: "writer",
		Counts:   ports.CloudAttackPathCounts{Paths: 1, ExposedResources: 1, PrivilegedPrincipals: 1, CloudAccounts: 1},
		Paths: []ports.CloudAttackPath{{
			PublicPrincipal: public, ExposedResource: exposed, CloudAccount: account, Principal: principal, Permission: permission,
			ReachRelation: "can_reach", AccessRelation: "can_admin", RelationChain: []string{"runs_as"},
			ExposureEdge:          ports.CloudAttackPathEdge{From: public, Relation: "can_reach", To: exposed, Direction: "forward"},
			ResourceAccountEdge:   ports.CloudAttackPathEdge{From: exposed, Relation: "belongs_to", To: account, Direction: "forward"},
			TraversalEdges:        []ports.CloudAttackPathEdge{{From: exposed, Relation: "runs_as", To: principal, Direction: "forward"}},
			PrivilegeEdge:         ports.CloudAttackPathEdge{From: principal, Relation: "can_admin", To: permission, Direction: "forward"},
			PermissionAccountEdge: ports.CloudAttackPathEdge{From: permission, Relation: "belongs_to", To: account, Direction: "forward"},
			Vulnerabilities: []ports.CloudAttackPathVulnerability{{
				StepURN: exposed.URN, Carrier: exposed, Vulnerability: vulnerability,
				VulnerabilityAttributesJSON: `{"cve_id":"CVE-2026-0001"}`,
				AffectedAttributesJSON:      `{"known_exploited":"true","package":"openssl","fixed_version":"3.0.99","severity":"critical"}`,
			}},
		}},
	}}
}

func getAttackPathJSON(t *testing.T, serverURL, path string) (int, map[string]any) {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, serverURL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer test-key")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body := map[string]any{}
	_ = json.NewDecoder(response.Body).Decode(&body)
	return response.StatusCode, body
}

func TestAttackPathHTTPRoutesForwardPivotsAndScoreWithAssetRiskModel(t *testing.T) {
	store := syntheticVulnerableAttackPathStore()
	server := newMCPTestServerWithGraph(t, &stubRuntimeStore{}, &stubGraphStore{}, store)
	defer server.Close()

	status, body := getAttackPathJSON(t, server.URL, "/platform/graph/attack-paths?tenant_id=writer&vulnerability_id=CVE-2026-0001&package=OpenSSL&exploitable_only=true&limit=5")
	if status != http.StatusOK {
		t.Fatalf("list status = %d body = %#v", status, body)
	}
	pivots := store.requests[0].Pivots
	if pivots.VulnerabilityID != "cve-2026-0001" || pivots.PackageName != "openssl" || !pivots.ExploitableOnly || !pivots.VulnerableOnly || store.requests[0].Limit != 5 {
		t.Fatalf("store request = %#v", store.requests[0])
	}
	if body["risk_model_version"] != "asset-risk-v1" {
		t.Fatalf("risk model version = %#v", body["risk_model_version"])
	}
	path := body["paths"].([]any)[0].(map[string]any)
	risk := path["risk"].(map[string]any)
	if risk["level"] == "" || risk["exploitable_vulnerabilities"] != float64(1) || len(path["vulnerabilities"].([]any)) != 1 {
		t.Fatalf("path risk = %#v vulnerabilities = %#v", risk, path["vulnerabilities"])
	}

	status, body = getAttackPathJSON(t, server.URL, "/platform/graph/attack-paths/pivots?tenant_id=writer")
	if status != http.StatusOK || body["sample_size"] != float64(1) || len(body["vulnerabilities"].([]any)) != 1 || len(body["packages"].([]any)) != 1 {
		t.Fatalf("pivots status = %d body = %#v", status, body)
	}
	if limit := store.requests[len(store.requests)-1].Limit; limit != 100 {
		t.Fatalf("pivot sample limit = %d", limit)
	}

	status, body = getAttackPathJSON(t, server.URL, "/platform/graph/attack-paths/explain?tenant_id=writer&asset_urn=urn:cerebro:writer:aws_ec2_instance:i-0example")
	if status != http.StatusOK || len(body["paths"].([]any)) != 1 {
		t.Fatalf("explain status = %d body = %#v", status, body)
	}
	remediation := body["paths"].([]any)[0].(map[string]any)["remediation"].([]any)
	if remediation[0].(map[string]any)["kind"] != "patch_vulnerability" {
		t.Fatalf("remediation = %#v", remediation)
	}
}

func TestAttackPathHTTPRoutesRejectInvalidAndCrossTenantPivots(t *testing.T) {
	store := syntheticVulnerableAttackPathStore()
	server := newMCPTestServerWithGraph(t, &stubRuntimeStore{}, &stubGraphStore{}, store)
	defer server.Close()
	for name, tc := range map[string]struct {
		path   string
		status int
	}{
		"explain without focus":  {"/platform/graph/attack-paths/explain?tenant_id=writer", http.StatusBadRequest},
		"unsafe package":         {"/platform/graph/attack-paths?tenant_id=writer&package=open%22ssl", http.StatusBadRequest},
		"invalid bool":           {"/platform/graph/attack-paths/pivots?tenant_id=writer&vulnerable_only=maybe", http.StatusBadRequest},
		"cross-tenant asset":     {"/platform/graph/attack-paths?tenant_id=writer&asset_urn=urn:cerebro:other:aws_ec2_instance:i-0example", http.StatusForbidden},
		"cross-tenant principal": {"/platform/graph/attack-paths/explain?tenant_id=writer&principal_urn=urn:cerebro:other:aws_role:web", http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			before := len(store.requests)
			status, body := getAttackPathJSON(t, server.URL, tc.path)
			if status != tc.status || len(store.requests) != before {
				t.Fatalf("status = %d want %d body = %#v store calls = %d", status, tc.status, body, len(store.requests)-before)
			}
		})
	}
}

func TestMCPAttackPathToolsListPivotAndExplain(t *testing.T) {
	store := syntheticVulnerableAttackPathStore()
	server := newMCPTestServerWithGraph(t, &stubRuntimeStore{}, &stubGraphStore{}, store)
	defer server.Close()
	call := func(id int, name string, arguments map[string]any) map[string]any {
		response, _ := postMCP(t, server, "", map[string]any{
			"jsonrpc": "2.0", "id": id, "method": "tools/call",
			"params": map[string]any{"name": name, "arguments": arguments},
		})
		if response["error"] != nil {
			t.Fatalf("%s error = %#v", name, response["error"])
		}
		result := response["result"].(map[string]any)
		if result["isError"] == true {
			t.Fatalf("%s result error = %#v", name, result)
		}
		return result["structuredContent"].(map[string]any)
	}
	list := call(1, "cerebro.attack_paths.list", map[string]any{"vulnerability_id": "CVE-2026-0001", "region": "US-EAST-1", "limit": 3})
	if len(list["paths"].([]any)) != 1 || store.requests[0].Pivots.Region != "us-east-1" || store.requests[0].Limit != 3 {
		t.Fatalf("list = %#v request = %#v", list, store.requests[0])
	}
	pivots := call(2, "cerebro.attack_paths.pivots", map[string]any{"vulnerable_only": true})
	if pivots["vulnerable_paths"] != float64(1) || !store.requests[1].Pivots.VulnerableOnly {
		t.Fatalf("pivots = %#v", pivots)
	}
	explanation := call(3, "cerebro.attack_paths.explain", map[string]any{"principal_urn": "urn:cerebro:writer:aws_role:web"})
	if len(explanation["paths"].([]any)) != 1 {
		t.Fatalf("explain = %#v", explanation)
	}

	response, _ := postMCP(t, server, "", map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "cerebro.attack_paths.list", "arguments": map[string]any{"asset_urn": "urn:cerebro:other:aws_ec2_instance:i-0example"}},
	})
	if response["result"].(map[string]any)["isError"] != true {
		t.Fatalf("cross-tenant asset pivot = %#v", response)
	}
}
