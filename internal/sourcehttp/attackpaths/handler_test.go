package attackpaths

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/writer/cerebro/internal/graphquery"
)

var errForbidden = errors.New("forbidden")

type recordingService struct {
	requests []graphquery.AttackPathRequest
	calls    []string
}

func (s *recordingService) GetAttackPaths(_ context.Context, request graphquery.AttackPathRequest) (*graphquery.AttackPathResult, error) {
	s.requests = append(s.requests, request)
	s.calls = append(s.calls, "list")
	return &graphquery.AttackPathResult{TenantID: request.TenantID, Paths: []graphquery.AttackPath{{}}}, nil
}

func (s *recordingService) GetAttackPathPivots(_ context.Context, request graphquery.AttackPathRequest) (*graphquery.AttackPathPivotSummary, error) {
	s.requests = append(s.requests, request)
	s.calls = append(s.calls, "pivots")
	return &graphquery.AttackPathPivotSummary{TenantID: request.TenantID}, nil
}

func (s *recordingService) ExplainAttackPaths(_ context.Context, request graphquery.AttackPathRequest) (*graphquery.AttackPathExplanation, error) {
	s.requests = append(s.requests, request)
	s.calls = append(s.calls, "explain")
	return &graphquery.AttackPathExplanation{TenantID: request.TenantID}, nil
}

func tenantOnly(allowed string) Scope {
	authorize := func(_ context.Context, tenantID string) error {
		if tenantID != allowed {
			return errForbidden
		}
		return nil
	}
	return Scope{
		AuthorizeTenant: authorize,
		ResolveTenant: func(ctx context.Context, tenantID string) (string, error) {
			if tenantID == "" {
				tenantID = allowed
			}
			return tenantID, authorize(ctx, tenantID)
		},
		AuthorizeURN: func(ctx context.Context, urn string) error {
			parts := strings.Split(urn, ":")
			if len(parts) < 3 {
				return errForbidden
			}
			return authorize(ctx, parts[2])
		},
	}
}

func newTestHandler(service *recordingService) Handler {
	writeError := func(w http.ResponseWriter, err error) {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, errForbidden):
			status = http.StatusForbidden
		case errors.Is(err, graphquery.ErrInvalidRequest):
			status = http.StatusBadRequest
		}
		http.Error(w, err.Error(), status)
	}
	return NewHandler(func() *recordingService { return service }, nil, tenantOnly("writer"), writeError)
}

func TestRequestFromQueryParsesPivots(t *testing.T) {
	request, err := RequestFromQuery(map[string][]string{
		"tenant_id": {" writer "}, "account_id": {"000000000000"}, "limit": {"7"},
		"asset_urn": {"urn:cerebro:writer:aws_ec2_instance:i-1"}, "principal_urn": {"urn:cerebro:writer:aws_role:web"},
		"vulnerability_id": {"CVE-2026-0001"}, "package": {"openssl"}, "region": {"us-east-1"}, "repository": {"orders"},
		"entry_entity_type": {"aws.ec2.instance"}, "vulnerable_only": {"true"}, "exploitable_only": {"1"},
	})
	if err != nil {
		t.Fatalf("RequestFromQuery() error = %v", err)
	}
	pivots := request.Pivots
	if request.TenantID != "writer" || request.AccountID != "000000000000" || request.Limit != 7 ||
		pivots.AssetURN != "urn:cerebro:writer:aws_ec2_instance:i-1" || pivots.PrincipalURN != "urn:cerebro:writer:aws_role:web" ||
		pivots.VulnerabilityID != "CVE-2026-0001" || pivots.PackageName != "openssl" || pivots.Region != "us-east-1" ||
		pivots.Repository != "orders" || pivots.EntryEntityType != "aws.ec2.instance" || !pivots.VulnerableOnly || !pivots.ExploitableOnly {
		t.Fatalf("RequestFromQuery() = %#v", request)
	}
	for _, query := range []string{"limit=0", "limit=abc", "vulnerable_only=maybe", "exploitable_only=2"} {
		values, _ := url.ParseQuery(query)
		if _, err := RequestFromQuery(values); !errors.Is(err, graphquery.ErrInvalidRequest) {
			t.Fatalf("RequestFromQuery(%s) error = %v, want invalid request", query, err)
		}
	}
}

func TestHTTPRoutesAuthorizeTenantAndURNPivotsBeforeReading(t *testing.T) {
	service := &recordingService{}
	handler := newTestHandler(service)
	cases := []struct {
		target string
		serve  http.HandlerFunc
		status int
	}{
		{"/platform/graph/attack-paths?tenant_id=writer&vulnerability_id=cve-2026-0001", handler.List, http.StatusOK},
		{"/platform/graph/attack-paths/pivots?tenant_id=writer&exploitable_only=true", handler.Pivots, http.StatusOK},
		{"/platform/graph/attack-paths/explain?tenant_id=writer&principal_urn=urn:cerebro:writer:aws_role:web", handler.Explain, http.StatusOK},
		{"/platform/graph/attack-paths?tenant_id=other", handler.List, http.StatusForbidden},
		{"/platform/graph/attack-paths?tenant_id=writer&asset_urn=urn:cerebro:other:aws_ec2_instance:i-1", handler.List, http.StatusForbidden},
		{"/platform/graph/attack-paths/explain?tenant_id=writer&principal_urn=urn:cerebro:other:aws_role:web", handler.Explain, http.StatusForbidden},
		{"/platform/graph/attack-paths?tenant_id=writer&limit=0", handler.List, http.StatusBadRequest},
	}
	for _, tc := range cases {
		recorder := httptest.NewRecorder()
		tc.serve(recorder, httptest.NewRequest(http.MethodGet, tc.target, nil))
		if recorder.Code != tc.status {
			t.Fatalf("%s status = %d, want %d: %s", tc.target, recorder.Code, tc.status, recorder.Body.String())
		}
	}
	if strings.Join(service.calls, ",") != "list,pivots,explain" {
		t.Fatalf("service calls = %v, want only the authorized reads", service.calls)
	}
	for _, request := range service.requests {
		if request.RiskModel == nil || request.RiskModelVersion == "" {
			t.Fatalf("request missing default risk model: %#v", request)
		}
	}
}

func callTool(t *testing.T, handler Handler, name string, args map[string]any) (map[string]any, int, error) {
	t.Helper()
	value, limit, err := handler.CallTool(context.Background(), name, args)
	return value, limit, err
}

func TestCallToolResolvesTenantAndBoundsLimits(t *testing.T) {
	service := &recordingService{}
	handler := newTestHandler(service)

	value, limit, err := callTool(t, handler, ToolList, map[string]any{"limit": float64(500), "package": "openssl", "exploitable_only": "yes"})
	if err != nil || limit != 100 {
		t.Fatalf("list limit = %d, err = %v", limit, err)
	}
	if paths, _ := value["paths"].([]any); len(paths) != 1 {
		t.Fatalf("list value = %#v", value)
	}
	if request := service.requests[0]; request.TenantID != "writer" || request.Limit != 100 || request.Pivots.PackageName != "openssl" || !request.Pivots.ExploitableOnly {
		t.Fatalf("list request = %#v", request)
	}
	if _, limit, err = callTool(t, handler, ToolList, map[string]any{}); err != nil || limit != 25 {
		t.Fatalf("default list limit = %d, err = %v", limit, err)
	}
	if _, limit, err = callTool(t, handler, ToolExplain, map[string]any{"limit": "50", "vulnerability_id": "cve-2026-0001"}); err != nil || limit != 10 {
		t.Fatalf("explain limit = %d, err = %v", limit, err)
	}
	if _, limit, err = callTool(t, handler, ToolPivots, map[string]any{"limit": "not-a-number"}); err != nil || limit != 0 {
		t.Fatalf("pivots limit = %d, err = %v", limit, err)
	}
	calls := len(service.calls)
	for _, args := range []map[string]any{
		{"tenant_id": "other"},
		{"asset_urn": "urn:cerebro:other:aws_ec2_instance:i-1"},
	} {
		if _, _, err := callTool(t, handler, ToolList, args); !errors.Is(err, errForbidden) {
			t.Fatalf("CallTool(%v) error = %v, want forbidden", args, err)
		}
	}
	for _, args := range []map[string]any{{"limit": float64(1.5)}, {"limit": "0"}} {
		if _, _, err := callTool(t, handler, ToolList, args); !errors.Is(err, graphquery.ErrInvalidRequest) {
			t.Fatalf("CallTool(%v) error = %v, want invalid request", args, err)
		}
	}
	if _, _, err := callTool(t, handler, "cerebro.attack_paths.delete", nil); !errors.Is(err, graphquery.ErrInvalidRequest) {
		t.Fatalf("unknown tool error = %v", err)
	}
	if len(service.calls) != calls {
		t.Fatalf("rejected calls reached the service: %v", service.calls[calls:])
	}
}

func TestToolDefinitionsAreReadOnlyPivotSchemas(t *testing.T) {
	definitions := ToolDefinitions()
	if len(definitions) != 3 {
		t.Fatalf("definitions = %d", len(definitions))
	}
	for _, definition := range definitions {
		if !IsTool(definition.Name) {
			t.Fatalf("unexpected tool %q", definition.Name)
		}
		properties, _ := definition.InputSchema["properties"].(map[string]any)
		for _, key := range []string{"tenant_id", "asset_urn", "principal_urn", "vulnerability_id", "package", "account_id", "region", "repository"} {
			if _, ok := properties[key]; !ok {
				t.Fatalf("%s schema missing %s", definition.Name, key)
			}
		}
		if _, hasLimit := properties["limit"]; hasLimit == (definition.Name == ToolPivots) {
			t.Fatalf("%s limit presence = %v", definition.Name, hasLimit)
		}
	}
}
