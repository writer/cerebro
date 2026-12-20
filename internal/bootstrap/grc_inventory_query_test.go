package bootstrap

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/writer/cerebro/internal/config"
	"github.com/writer/cerebro/internal/ports"
)

func inventoryTestGraph() *stubGraphStore {
	return &stubGraphStore{stubGraphCatalogState: stubGraphCatalogState{catalogRows: []ports.CypherRow{
		{Values: map[string]any{
			"urn":             "urn:cerebro:writer:aws.ec2.instance:i-web",
			"tenant_id":       "writer",
			"source_id":       "aws",
			"entity_type":     "aws.ec2.instance",
			"label":           "web",
			"attributes_json": `{"resource_arn":"arn:aws:ec2:us-east-1:111122223333:instance/i-web","environment":"prod","api_key":"synthetic-secret","provenance_class":"gitops","tag:owner":"owner@example.com","tag:api_token":"synthetic-token"}`,
		}},
		{Values: map[string]any{
			"urn":             "urn:cerebro:writer:gcp.compute.instance:vm",
			"tenant_id":       "writer",
			"source_id":       "gcp",
			"entity_type":     "gcp.compute.instance",
			"label":           "vm",
			"attributes_json": `{"project_id":"example-project","zone":"us-central1-a"}`,
		}},
		{Values: map[string]any{
			"urn":             "urn:cerebro:other:aws.ec2.instance:i-other",
			"tenant_id":       "other",
			"source_id":       "aws",
			"entity_type":     "aws.ec2.instance",
			"label":           "other",
			"attributes_json": `{}`,
		}},
	}}}
}

func inventoryTestApp(graph *stubGraphStore) *App {
	return New(config.Config{HTTPAddr: "127.0.0.1:0", ShutdownTimeout: time.Second}, Dependencies{StateStore: &stubRuntimeStore{}, GraphStore: graph, GraphReads: NewGraphReadCapabilities(graph)}, nil)
}

func serveInventoryRequest(t *testing.T, handler http.HandlerFunc, target string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, target, nil)
	request = request.WithContext(context.WithValue(request.Context(), authContextKey{}, authContext{principal: authPrincipal{TenantID: "writer"}}))
	recorder := httptest.NewRecorder()
	handler(recorder, request)
	return recorder
}

func TestGRCInventoryAssetsOmittedFiltersKeepOriginalCatalogRead(t *testing.T) {
	for _, target := range []string{"/grc/inventory/assets?tenant_id=writer&limit=20", "/grc/inventory/assets?tenant_id=writer&limit=20&surface=asset"} {
		graph := inventoryTestGraph()
		app := inventoryTestApp(graph)
		recorder := serveInventoryRequest(t, app.handleGRCInventoryAssets, target)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s status = %d body = %s", target, recorder.Code, recorder.Body.String())
		}
		if len(graph.entityRequests) != 1 || graph.entityRequests[0].Filter.RelationCounts != nil || graph.entityRequests[0].AfterAgentKey != "" {
			t.Fatalf("%s entity requests = %#v, want one plain catalog read", target, graph.entityRequests)
		}
		var body map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if _, ok := body["page"]; ok {
			t.Fatalf("%s response has page info for an unfiltered request: %s", target, recorder.Body.String())
		}
		asset := body["assets"].([]any)[0].(map[string]any)
		if asset["provider"] != "aws" || asset["account"] != "111122223333" || asset["region"] != "us-east-1" {
			t.Fatalf("%s asset canonical fields = %#v", target, asset)
		}
	}
}

func TestGRCInventoryAssetsCanonicalFilterReturnsPage(t *testing.T) {
	graph := inventoryTestGraph()
	app := inventoryTestApp(graph)
	recorder := serveInventoryRequest(t, app.handleGRCInventoryAssets, "/grc/inventory/assets?tenant_id=writer&surface=asset&provider=gcp")
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var body struct {
		Assets []map[string]any `json:"assets"`
		Page   map[string]any   `json:"page"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Assets) != 1 || body.Assets[0]["provider"] != "gcp" || body.Page["mode"] != "scan" {
		t.Fatalf("body = %s", recorder.Body.String())
	}
}

func TestGRCInventoryAssetsRejectsInvalidFilters(t *testing.T) {
	app := inventoryTestApp(inventoryTestGraph())
	for _, target := range []string{
		"/grc/inventory/assets?tenant_id=writer&vulnerable=maybe",
		"/grc/inventory/assets?tenant_id=writer&has_package=sometimes",
		"/grc/inventory/assets?tenant_id=writer&min_severity=severe",
		"/grc/inventory/assets?tenant_id=writer&provenance=terraform",
		"/grc/inventory/facets?tenant_id=writer&vulnerable=maybe",
	} {
		handler := app.handleGRCInventoryAssets
		if strings.HasPrefix(target, "/grc/inventory/facets") {
			handler = app.handleGRCInventoryFacets
		}
		if recorder := serveInventoryRequest(t, handler, target); recorder.Code != http.StatusBadRequest {
			t.Fatalf("%s status = %d body = %s, want 400", target, recorder.Code, recorder.Body.String())
		}
	}
}

func TestGRCInventoryFacetsCountsCanonicalValues(t *testing.T) {
	app := inventoryTestApp(inventoryTestGraph())
	recorder := serveInventoryRequest(t, app.handleGRCInventoryFacets, "/grc/inventory/facets?tenant_id=writer&surface=asset")
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var body struct {
		Total  int                         `json:"total"`
		Facets map[string][]map[string]any `json:"facets"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Total != 2 || len(body.Facets["provider"]) != 2 || len(body.Facets["provenance"]) != 2 {
		t.Fatalf("facets = %s", recorder.Body.String())
	}
}

func TestGRCInventoryPackagesRequiresPURLOrName(t *testing.T) {
	app := inventoryTestApp(inventoryTestGraph())
	if recorder := serveInventoryRequest(t, app.handleGRCInventoryPackages, "/grc/inventory/packages?tenant_id=writer"); recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body = %s, want 400", recorder.Code, recorder.Body.String())
	}
	recorder := serveInventoryRequest(t, app.handleGRCInventoryPackages, "/grc/inventory/packages?tenant_id=writer&purl=pkg:npm/lodash")
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", recorder.Code, recorder.Body.String())
	}
}

func TestGRCInventoryRoutesAreRegistered(t *testing.T) {
	server := newMCPTestServerWithGraph(t, &stubRuntimeStore{}, inventoryTestGraph())
	defer server.Close()
	for _, path := range []string{"/grc/inventory/facets?tenant_id=writer&surface=asset", "/grc/inventory/packages?tenant_id=writer&name=lodash"} {
		request, err := http.NewRequest(http.MethodGet, server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer test-key")
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, response.StatusCode)
		}
	}
}

func callInventoryMCPTool(t *testing.T, graph *stubGraphStore, name string, arguments map[string]any) map[string]any {
	t.Helper()
	server := newMCPTestServerWithGraph(t, &stubRuntimeStore{}, graph)
	defer server.Close()
	response, _ := postMCP(t, server, "", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": name, "arguments": arguments},
	})
	if response["error"] != nil {
		t.Fatalf("%s error = %#v", name, response["error"])
	}
	return response["result"].(map[string]any)
}

func TestMCPInventoryListNormalizesRedactsAndScopesTenant(t *testing.T) {
	graph := inventoryTestGraph()
	result := callInventoryMCPTool(t, graph, "cerebro.inventory.list", map[string]any{"provider": "aws", "surface": "asset"})
	content := result["structuredContent"].(map[string]any)
	assets := content["assets"].([]any)
	if len(assets) != 1 {
		t.Fatalf("assets = %#v", assets)
	}
	asset := assets[0].(map[string]any)
	if asset["urn"] != "urn:cerebro:writer:aws.ec2.instance:i-web" || asset["provider"] != "aws" || asset["region"] != "us-east-1" || asset["environment"] != "prod" {
		t.Fatalf("asset = %#v", asset)
	}
	if attrs := asset["attributes"].(map[string]any); attrs["api_key"] != "[redacted]" {
		t.Fatalf("attributes not redacted: %#v", attrs)
	}
	if tags := asset["tags"].(map[string]any); tags["api_token"] != "[redacted]" || tags["owner"] != "owner@example.com" {
		t.Fatalf("tags = %#v", tags)
	}
	if provenance := asset["provenance"].(map[string]any); provenance["class"] != "gitops" {
		t.Fatalf("provenance = %#v", provenance)
	}
	if page := content["page"].(map[string]any); page["mode"] != "scan" {
		t.Fatalf("page = %#v", page)
	}
	for _, request := range graph.entityRequests {
		if request.Filter.TenantID != "writer" {
			t.Fatalf("catalog request tenant = %q", request.Filter.TenantID)
		}
	}
}

func TestMCPInventoryToolsRejectOtherTenant(t *testing.T) {
	for _, name := range []string{"cerebro.inventory.list", "cerebro.inventory.facets", "cerebro.inventory.categories", "cerebro.inventory.vulnerable", "cerebro.inventory.packages"} {
		result := callInventoryMCPTool(t, inventoryTestGraph(), name, map[string]any{"tenant_id": "other", "purl": "pkg:npm/lodash"})
		if result["isError"] != true {
			t.Fatalf("%s with another tenant = %#v, want error", name, result)
		}
	}
	result := callInventoryMCPTool(t, inventoryTestGraph(), "cerebro.inventory.get", map[string]any{"urn": "urn:cerebro:other:aws.ec2.instance:i-other"})
	if result["isError"] != true {
		t.Fatalf("get another tenant = %#v, want error", result)
	}
}

func TestMCPInventoryVulnerableRequestsRelationCounts(t *testing.T) {
	graph := inventoryTestGraph()
	result := callInventoryMCPTool(t, graph, "cerebro.inventory.vulnerable", map[string]any{"min_severity": "high"})
	if result["isError"] == true {
		t.Fatalf("vulnerable error = %#v", result)
	}
	if len(graph.entityRequests) == 0 || graph.entityRequests[0].Filter.RelationCounts == nil {
		t.Fatalf("vulnerable tool must request relation counts: %#v", graph.entityRequests)
	}
	if assets := result["structuredContent"].(map[string]any)["assets"].([]any); len(assets) != 0 {
		t.Fatalf("assets without vulnerabilities returned: %#v", assets)
	}
}

func TestMCPInventoryGetIncludesVulnerabilitySummary(t *testing.T) {
	graph := inventoryTestGraph()
	graph.catalogRows = graph.catalogRows[:1]
	graph.neighborhood = &ports.EntityNeighborhood{Root: &ports.NeighborhoodNode{URN: "urn:cerebro:writer:aws.ec2.instance:i-web", EntityType: "aws.ec2.instance", Label: "web"}}
	graph.catalogRelationRows = []ports.CypherRow{{Values: map[string]any{
		"left_urn": "urn:cerebro:writer:aws.ec2.instance:i-web", "left_tenant_id": "writer", "left_entity_type": "aws.ec2.instance", "left_label": "web", "left_attributes_json": `{}`,
		"relation":  "affected_by",
		"right_urn": "urn:cerebro:writer:vulnerability:cve-2024-0001", "right_tenant_id": "writer", "right_entity_type": "vulnerability", "right_label": "CVE-2024-0001",
		"right_attributes_json":    `{"cve_id":"CVE-2024-0001","severity":"critical"}`,
		"relation_attributes_json": `{}`,
	}}}
	result := callInventoryMCPTool(t, graph, "cerebro.inventory.get", map[string]any{"urn": "urn:cerebro:writer:aws.ec2.instance:i-web"})
	if result["structuredContent"] == nil {
		t.Fatalf("get result = %#v", result)
	}
	asset := result["structuredContent"].(map[string]any)["asset"].(map[string]any)
	summary, ok := asset["vulnerabilities"].(map[string]any)
	if !ok || summary["count"] != float64(1) || summary["max_severity"] != "critical" {
		t.Fatalf("asset = %#v", asset)
	}
}
