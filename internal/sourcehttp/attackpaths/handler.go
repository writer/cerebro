// Package attackpaths maps HTTP and MCP attack path requests onto the graph
// query service. It parses pivots, enforces tenant scope through injected
// authorizers, and scores paths with the tenant's asset risk model.
package attackpaths

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/writer/cerebro/internal/assetrisk"
	"github.com/writer/cerebro/internal/attackpath"
	"github.com/writer/cerebro/internal/graphquery"
	"github.com/writer/cerebro/internal/mcpoperations"
	"github.com/writer/cerebro/internal/ports"
)

// MCP tool names served by this package.
const (
	ToolList    = "cerebro.attack_paths.list"
	ToolPivots  = "cerebro.attack_paths.pivots"
	ToolExplain = "cerebro.attack_paths.explain"
)

// Service is the graph query surface attack path routes read from.
type Service interface {
	GetAttackPaths(context.Context, graphquery.AttackPathRequest) (*graphquery.AttackPathResult, error)
	GetAttackPathPivots(context.Context, graphquery.AttackPathRequest) (*graphquery.AttackPathPivotSummary, error)
	ExplainAttackPaths(context.Context, graphquery.AttackPathRequest) (*graphquery.AttackPathExplanation, error)
}

// Scope enforces tenant boundaries. AuthorizeTenant checks the explicit HTTP
// tenant_id, ResolveTenant defaults and checks the MCP tenant_id argument, and
// AuthorizeURN checks the tenant embedded in a URN pivot.
type Scope struct {
	AuthorizeTenant func(context.Context, string) error
	ResolveTenant   func(context.Context, string) (string, error)
	AuthorizeURN    func(context.Context, string) error
}

// ErrorWriter maps service and authorization errors onto HTTP responses.
type ErrorWriter func(http.ResponseWriter, error)

// Handler serves the attack path HTTP routes and MCP tools.
type Handler struct {
	service    func() Service
	models     assetrisk.ModelReader
	scope      Scope
	writeError ErrorWriter
}

// NewHandler builds a handler. When the optional state store can read asset
// risk models, paths are scored with the tenant's saved model.
func NewHandler[S Service](service func() S, state ports.StateStore, scope Scope, writeError ErrorWriter) Handler {
	models, _ := state.(assetrisk.ModelReader)
	return Handler{service: func() Service { return service() }, models: models, scope: scope, writeError: writeError}
}

// List serves GET /platform/graph/attack-paths.
func (h Handler) List(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, func(ctx context.Context, request graphquery.AttackPathRequest) (any, error) {
		return h.service().GetAttackPaths(ctx, request)
	})
}

// Pivots serves GET /platform/graph/attack-paths/pivots.
func (h Handler) Pivots(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, func(ctx context.Context, request graphquery.AttackPathRequest) (any, error) {
		return h.service().GetAttackPathPivots(ctx, request)
	})
}

// Explain serves GET /platform/graph/attack-paths/explain.
func (h Handler) Explain(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, func(ctx context.Context, request graphquery.AttackPathRequest) (any, error) {
		return h.service().ExplainAttackPaths(ctx, request)
	})
}

func (h Handler) serve(w http.ResponseWriter, r *http.Request, read func(context.Context, graphquery.AttackPathRequest) (any, error)) {
	request, err := RequestFromQuery(r.URL.Query())
	if err == nil {
		request, err = h.authorize(r.Context(), request)
	}
	if err != nil {
		h.writeError(w, err)
		return
	}
	result, err := read(r.Context(), request)
	if err != nil {
		h.writeError(w, err)
		return
	}
	payload, err := json.Marshal(result)
	if err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

// RequestFromQuery parses the shared attack path filters and pivots. Pivot
// values are normalized and validated later by the attack path engine.
func RequestFromQuery(query url.Values) (graphquery.AttackPathRequest, error) {
	limit, err := queryUint32(query, "limit")
	if err != nil {
		return graphquery.AttackPathRequest{}, err
	}
	vulnerableOnly, err := queryBool(query, "vulnerable_only")
	if err != nil {
		return graphquery.AttackPathRequest{}, err
	}
	exploitableOnly, err := queryBool(query, "exploitable_only")
	if err != nil {
		return graphquery.AttackPathRequest{}, err
	}
	return graphquery.AttackPathRequest{
		TenantID:  strings.TrimSpace(query.Get("tenant_id")),
		AccountID: query.Get("account_id"),
		Limit:     limit,
		Pivots: attackpath.Pivots{
			AssetURN:        query.Get("asset_urn"),
			PrincipalURN:    query.Get("principal_urn"),
			VulnerabilityID: query.Get("vulnerability_id"),
			PackageName:     query.Get("package"),
			Region:          query.Get("region"),
			Repository:      query.Get("repository"),
			EntryEntityType: query.Get("entry_entity_type"),
			VulnerableOnly:  vulnerableOnly,
			ExploitableOnly: exploitableOnly,
		},
	}, nil
}

// authorize checks the tenant and every URN pivot against the caller's scope,
// then attaches the tenant's effective asset risk model so path scores agree
// with the asset risk scoring page.
func (h Handler) authorize(ctx context.Context, request graphquery.AttackPathRequest) (graphquery.AttackPathRequest, error) {
	if err := h.scope.AuthorizeTenant(ctx, request.TenantID); err != nil {
		return graphquery.AttackPathRequest{}, err
	}
	for _, urn := range []string{request.Pivots.AssetURN, request.Pivots.PrincipalURN} {
		if strings.TrimSpace(urn) == "" {
			continue
		}
		if err := h.scope.AuthorizeURN(ctx, urn); err != nil {
			return graphquery.AttackPathRequest{}, err
		}
	}
	model, persisted, err := assetrisk.EffectiveModel(ctx, h.models, request.TenantID)
	if err != nil {
		return graphquery.AttackPathRequest{}, err
	}
	request.RiskModel = &model
	request.RiskModelVersion = assetrisk.Version(model, persisted)
	return request, nil
}

// CallTool runs one attack path MCP tool and returns its JSON object result
// with the row limit applied, which is zero for the pivot summary.
func (h Handler) CallTool(ctx context.Context, name string, args mcpoperations.StructuredContent) (mcpoperations.StructuredContent, int, error) {
	if !IsTool(name) {
		return nil, 0, fmt.Errorf("%w: unknown attack path tool %q", graphquery.ErrInvalidRequest, name)
	}
	tenantID, err := h.scope.ResolveTenant(ctx, stringArg(args, "tenant_id"))
	if err != nil {
		return nil, 0, err
	}
	query := url.Values{"tenant_id": {tenantID}}
	for _, key := range []string{"account_id", "asset_urn", "principal_urn", "vulnerability_id", "package", "region", "repository", "entry_entity_type"} {
		query.Set(key, stringArg(args, key))
	}
	request, err := RequestFromQuery(query)
	if err != nil {
		return nil, 0, err
	}
	request.Pivots.VulnerableOnly = boolArg(args, "vulnerable_only")
	request.Pivots.ExploitableOnly = boolArg(args, "exploitable_only")
	limitApplied := 0
	if name != ToolPivots {
		limit, err := uint32Arg(args, "limit")
		if err != nil {
			return nil, 0, err
		}
		switch {
		case name == ToolExplain:
			limitApplied = attackpath.NormalizeExplainLimit(limit)
		case limit == 0:
			limitApplied = attackpath.DefaultLimit
		default:
			limitApplied = min(int(limit), attackpath.MaxLimit)
		}
		request.Limit = uint32(limitApplied) //nolint:gosec // limitApplied is at most attackpath.MaxLimit.
	}
	if request, err = h.authorize(ctx, request); err != nil {
		return nil, 0, err
	}
	var value any
	switch name {
	case ToolList:
		value, err = h.service().GetAttackPaths(ctx, request)
	case ToolPivots:
		value, err = h.service().GetAttackPathPivots(ctx, request)
	default:
		value, err = h.service().ExplainAttackPaths(ctx, request)
	}
	if err != nil {
		return nil, 0, err
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return nil, 0, err
	}
	var decoded mcpoperations.StructuredContent
	if err := json.Unmarshal(payload, &decoded); err != nil {
		return nil, 0, err
	}
	return decoded, limitApplied, nil
}

// ToolDefinition describes one MCP tool's name, copy, and input schema.
type ToolDefinition struct {
	Name        string
	Title       string
	Description string
	InputSchema map[string]any
}

// ToolDefinitions lists the read-only attack path MCP tools.
func ToolDefinitions() []ToolDefinition {
	listSchema := pivotSchema()
	listSchema["limit"] = mcpoperations.LimitSchema(attackpath.MaxLimit, "attack path rows")
	explainSchema := pivotSchema()
	explainSchema["limit"] = mcpoperations.LimitSchema(attackpath.MaxExplainLimit, "explained attack paths")
	return []ToolDefinition{
		{
			Name:        ToolList,
			Title:       "List Attack Paths",
			Description: "List tenant-scoped public-exposure-to-privilege attack paths ranked by asset risk score, with open vulnerabilities on each workload step and pivots by asset, principal, CVE, package, account, region, repository, and entry type.",
			InputSchema: mcpoperations.ObjectSchema(listSchema, nil),
		},
		{
			Name:        ToolPivots,
			Title:       "Attack Path Pivots",
			Description: "Count attack paths by CVE, package, account, principal, entry type, exposed resource, and vulnerable workload over a bounded sample of the highest-risk paths.",
			InputSchema: mcpoperations.ObjectSchema(pivotSchema(), nil),
		},
		{
			Name:        ToolExplain,
			Title:       "Explain Attack Paths",
			Description: "Explain the highest-risk attack paths for an asset, principal, or vulnerability hop by hop, with score factors, workload vulnerabilities, and remediation options. Requires asset_urn, principal_urn, or vulnerability_id.",
			InputSchema: mcpoperations.ObjectSchema(explainSchema, nil),
		},
	}
}

func pivotSchema() mcpoperations.Properties {
	return mcpoperations.Properties{
		"tenant_id":         map[string]any{"type": "string"},
		"account_id":        map[string]any{"type": "string", "description": "Cloud account to scope paths to."},
		"asset_urn":         map[string]any{"type": "string", "description": "Only paths through this asset URN."},
		"principal_urn":     map[string]any{"type": "string", "description": "Only paths that reach this identity or role URN."},
		"vulnerability_id":  map[string]any{"type": "string", "description": "Only paths with an open vulnerability with this ID, such as a CVE."},
		"package":           map[string]any{"type": "string", "description": "Only paths with an open vulnerability in this package."},
		"region":            map[string]any{"type": "string", "description": "Only paths whose exposed resource is in this region."},
		"repository":        map[string]any{"type": "string", "description": "Only paths running a vulnerable image from this repository."},
		"entry_entity_type": map[string]any{"type": "string", "description": "Only paths whose exposed resource has this entity type."},
		"vulnerable_only":   map[string]any{"type": "boolean", "description": "Only paths with at least one open vulnerability."},
		"exploitable_only":  map[string]any{"type": "boolean", "description": "Only paths with a known-exploited, exploit-available, critical, or high vulnerability."},
	}
}

var errInvalidArgument = graphquery.ErrInvalidRequest

func queryUint32(query url.Values, key string) (uint32, error) {
	value := strings.TrimSpace(query.Get(key))
	if value == "" {
		return 0, nil
	}
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid %s", errInvalidArgument, key)
	}
	if parsed == 0 {
		return 0, fmt.Errorf("%w: %s must be at least 1", errInvalidArgument, key)
	}
	return uint32(parsed), nil
}

func queryBool(query url.Values, key string) (bool, error) {
	value := strings.TrimSpace(query.Get(key))
	if value == "" {
		return false, nil
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("%w: invalid %s", errInvalidArgument, key)
	}
	return parsed, nil
}

func stringArg(args mcpoperations.StructuredContent, key string) string {
	value, ok := args[key]
	if !ok || value == nil {
		return ""
	}
	if typed, ok := value.(string); ok {
		return strings.TrimSpace(typed)
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func boolArg(args mcpoperations.StructuredContent, key string) bool {
	switch typed := args[key].(type) {
	case bool:
		return typed
	case float64:
		return typed != 0
	case json.Number:
		number, err := typed.Float64()
		return err == nil && number != 0
	case string:
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "1", "true", "yes", "y", "on":
			return true
		}
	}
	return false
}

func uint32Arg(args mcpoperations.StructuredContent, key string) (uint32, error) {
	value, ok := args[key]
	if !ok || value == nil || value == "" {
		return 0, nil
	}
	raw := ""
	switch typed := value.(type) {
	case float64:
		if typed != math.Trunc(typed) {
			return 0, fmt.Errorf("%w: %s must be a positive integer", errInvalidArgument, key)
		}
		raw = strconv.FormatFloat(typed, 'f', 0, 64)
	default:
		raw = stringArg(args, key)
	}
	parsed, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || parsed == 0 {
		return 0, fmt.Errorf("%w: %s must be a positive integer", errInvalidArgument, key)
	}
	return uint32(parsed), nil
}

// IsTool reports whether name is an attack path MCP tool.
func IsTool(name string) bool {
	return name == ToolList || name == ToolPivots || name == ToolExplain
}
