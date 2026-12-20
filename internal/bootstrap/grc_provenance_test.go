package bootstrap

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/writer/cerebro/internal/config"
	"github.com/writer/cerebro/internal/graphquery"
	"github.com/writer/cerebro/internal/ports"
)

type provenanceHandlerCatalog struct{}

var provenanceHandlerBucket = ports.CatalogEntity{
	URN: "urn:cerebro:tenant-a:aws_s3_bucket:arn:aws:s3:::example-data", TenantID: "tenant-a", EntityType: "aws.s3.bucket", Label: "example-data",
	Attributes: map[string]string{"resource_provider": "aws", "domain": "111122223333", "tags": "pulumi:project=payments,pulumi:stack=prod"},
}

func (provenanceHandlerCatalog) ListEntities(_ context.Context, request ports.EntityCatalogPageRequest) (*ports.EntityCatalogPage, error) {
	page := &ports.EntityCatalogPage{TenantID: request.Filter.TenantID}
	if request.Filter.TenantID == "tenant-a" && (request.Filter.ExactAgentKey == "" || request.Filter.ExactAgentKey == provenanceHandlerBucket.URN) {
		page.Entities = []ports.CatalogEntity{provenanceHandlerBucket}
	}
	return page, nil
}

func (provenanceHandlerCatalog) CountEntityKinds(_ context.Context, request ports.EntityKindCountRequest) (*ports.EntityKindCountPage, error) {
	return &ports.EntityKindCountPage{TenantID: request.Filter.TenantID}, nil
}

func (provenanceHandlerCatalog) ListEntityRelations(_ context.Context, request ports.EntityRelationPageRequest) (*ports.EntityRelationPage, error) {
	return &ports.EntityRelationPage{TenantID: request.TenantID}, nil
}

func newProvenanceHandlerApp() *App {
	app := New(config.Config{HTTPAddr: "127.0.0.1:0", ShutdownTimeout: time.Second}, Dependencies{}, nil)
	app.services.graphQueries = graphquery.NewWithCapabilities(nil, provenanceHandlerCatalog{}, nil)
	return app
}

func withProvenanceTenant(request *http.Request, tenantID string) *http.Request {
	return request.WithContext(context.WithValue(request.Context(), authContextKey{}, authContext{principal: authPrincipal{TenantID: tenantID}}))
}

func TestGRCProvenanceSummaryHandler(t *testing.T) {
	app := newProvenanceHandlerApp()
	recorder := httptest.NewRecorder()
	app.handleGRCProvenanceSummary(recorder, withProvenanceTenant(httptest.NewRequest(http.MethodGet, "/grc/inventory/provenance/summary?provider=aws", nil), "tenant-a"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("summary status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var summary graphquery.ProvenanceSummaryResult
	if err := json.Unmarshal(recorder.Body.Bytes(), &summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if summary.Totals.Resources != 1 || summary.Totals.ByClass["iac_unattributed"] != 1 || len(summary.Accounts) != 1 {
		t.Fatalf("summary = %#v", summary)
	}

	recorder = httptest.NewRecorder()
	app.handleGRCProvenanceSummary(recorder, withProvenanceTenant(httptest.NewRequest(http.MethodGet, "/grc/inventory/provenance/summary?class=bogus", nil), "tenant-a"))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("invalid class status = %d, want 400", recorder.Code)
	}
}

func TestGRCProvenanceExplainHandlerEnforcesTenant(t *testing.T) {
	app := newProvenanceHandlerApp()
	recorder := httptest.NewRecorder()
	app.handleGRCProvenanceExplain(recorder, withProvenanceTenant(httptest.NewRequest(http.MethodGet, "/grc/inventory/provenance/explain?urn="+provenanceHandlerBucket.URN, nil), "tenant-a"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("explain status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	var explanation graphquery.ProvenanceExplainResult
	if err := json.Unmarshal(recorder.Body.Bytes(), &explanation); err != nil {
		t.Fatalf("decode explanation: %v", err)
	}
	if explanation.Attributes["provenance_class"] != "iac_unattributed" || explanation.Attributes["provenance_tool"] != "pulumi" || explanation.Attributes["provenance_stack"] != "payments/prod" {
		t.Fatalf("explanation attributes = %#v", explanation.Attributes)
	}

	recorder = httptest.NewRecorder()
	app.handleGRCProvenanceExplain(recorder, withProvenanceTenant(httptest.NewRequest(http.MethodGet, "/grc/inventory/provenance/explain?urn="+provenanceHandlerBucket.URN, nil), "tenant-b"))
	if recorder.Code != http.StatusForbidden && recorder.Code != http.StatusNotFound {
		t.Fatalf("foreign tenant explain status = %d, want 403 or 404", recorder.Code)
	}

	if _, err := app.mcpProvenanceExplain(withProvenanceTenant(httptest.NewRequest(http.MethodPost, "/mcp", nil), "tenant-a"), map[string]any{"urn": provenanceHandlerBucket.URN}); err != nil {
		t.Fatalf("mcpProvenanceExplain() error = %v", err)
	}
	if _, err := app.mcpProvenanceExplain(withProvenanceTenant(httptest.NewRequest(http.MethodPost, "/mcp", nil), "tenant-b"), map[string]any{"urn": provenanceHandlerBucket.URN}); err == nil {
		t.Fatal("mcpProvenanceExplain() must reject foreign tenant URNs")
	}
	if _, err := app.mcpProvenanceSummary(withProvenanceTenant(httptest.NewRequest(http.MethodPost, "/mcp", nil), "tenant-a"), map[string]any{"class": "gitops"}); err != nil {
		t.Fatalf("mcpProvenanceSummary() error = %v", err)
	}
}
