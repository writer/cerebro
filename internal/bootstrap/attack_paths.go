package bootstrap

import (
	"context"
	"net/http"
	"strings"

	"github.com/writer/cerebro/internal/assetrisk"
	"github.com/writer/cerebro/internal/attackpath"
	"github.com/writer/cerebro/internal/graphquery"
)

// attackPathRequestFromHTTP reads the shared attack path filters and pivots and
// enforces that URN pivots belong to an authorized tenant.
func attackPathRequestFromHTTP(r *http.Request) (graphquery.AttackPathRequest, error) {
	query := r.URL.Query()
	tenantID := query.Get("tenant_id")
	if err := authorizeTenantID(r.Context(), tenantID); err != nil {
		return graphquery.AttackPathRequest{}, err
	}
	limit, err := uint32QueryParam(r, "limit")
	if err != nil {
		return graphquery.AttackPathRequest{}, err
	}
	vulnerableOnly, err := boolQueryParam(r, "vulnerable_only")
	if err != nil {
		return graphquery.AttackPathRequest{}, err
	}
	exploitableOnly, err := boolQueryParam(r, "exploitable_only")
	if err != nil {
		return graphquery.AttackPathRequest{}, err
	}
	request := graphquery.AttackPathRequest{
		TenantID:  tenantID,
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
	}
	if err := authorizeAttackPathPivotURNs(r.Context(), request.Pivots); err != nil {
		return graphquery.AttackPathRequest{}, err
	}
	return request, nil
}

func authorizeAttackPathPivotURNs(ctx context.Context, pivots attackpath.Pivots) error {
	for _, urn := range []string{pivots.AssetURN, pivots.PrincipalURN} {
		if strings.TrimSpace(urn) == "" {
			continue
		}
		if err := authorizeCerebroURNTenant(ctx, urn); err != nil {
			return err
		}
	}
	return nil
}

// withAttackPathRiskModel scores attack paths with the tenant's saved asset
// risk model so path scores agree with the asset risk scoring page.
func (a *App) withAttackPathRiskModel(ctx context.Context, request graphquery.AttackPathRequest) (graphquery.AttackPathRequest, error) {
	var store assetrisk.ModelReader
	if a != nil {
		if reader, ok := a.deps.StateStore.(assetrisk.ModelReader); ok {
			store = reader
		}
	}
	model, persisted, err := assetrisk.EffectiveModel(ctx, store, strings.TrimSpace(request.TenantID))
	if err != nil {
		return graphquery.AttackPathRequest{}, err
	}
	request.RiskModel = &model
	request.RiskModelVersion = assetrisk.Version(model, persisted)
	return request, nil
}

func (a *App) handleGetAttackPaths(w http.ResponseWriter, r *http.Request) {
	request, err := attackPathRequestFromHTTP(r)
	if err == nil {
		request, err = a.withAttackPathRiskModel(r.Context(), request)
	}
	if err != nil {
		writeGraphQueryError(w, err)
		return
	}
	result, err := a.graphQueryService().GetAttackPaths(r.Context(), request)
	if err != nil {
		writeGraphQueryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *App) handleGetAttackPathPivots(w http.ResponseWriter, r *http.Request) {
	request, err := attackPathRequestFromHTTP(r)
	if err == nil {
		request, err = a.withAttackPathRiskModel(r.Context(), request)
	}
	if err != nil {
		writeGraphQueryError(w, err)
		return
	}
	result, err := a.graphQueryService().GetAttackPathPivots(r.Context(), request)
	if err != nil {
		writeGraphQueryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *App) handleExplainAttackPaths(w http.ResponseWriter, r *http.Request) {
	request, err := attackPathRequestFromHTTP(r)
	if err == nil {
		request, err = a.withAttackPathRiskModel(r.Context(), request)
	}
	if err != nil {
		writeGraphQueryError(w, err)
		return
	}
	result, err := a.graphQueryService().ExplainAttackPaths(r.Context(), request)
	if err != nil {
		writeGraphQueryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (app *App) mcpAttackPathRequest(r *http.Request, args map[string]any, limit uint32) (graphquery.AttackPathRequest, error) {
	tenantID := mcpTenantArg(r, args)
	if tenantID == "" && requiresTenantFilter(r.Context()) {
		return graphquery.AttackPathRequest{}, errTenantForbidden
	}
	if err := authorizeTenantID(r.Context(), tenantID); err != nil {
		return graphquery.AttackPathRequest{}, err
	}
	request := graphquery.AttackPathRequest{
		TenantID:  tenantID,
		AccountID: mcpStringArg(args, "account_id"),
		Limit:     limit,
		Pivots: attackpath.Pivots{
			AssetURN:        mcpStringArg(args, "asset_urn"),
			PrincipalURN:    mcpStringArg(args, "principal_urn"),
			VulnerabilityID: mcpStringArg(args, "vulnerability_id"),
			PackageName:     mcpStringArg(args, "package"),
			Region:          mcpStringArg(args, "region"),
			Repository:      mcpStringArg(args, "repository"),
			EntryEntityType: mcpStringArg(args, "entry_entity_type"),
			VulnerableOnly:  mcpBoolArg(args, "vulnerable_only"),
			ExploitableOnly: mcpBoolArg(args, "exploitable_only"),
		},
	}
	if err := authorizeAttackPathPivotURNs(r.Context(), request.Pivots); err != nil {
		return graphquery.AttackPathRequest{}, err
	}
	return app.withAttackPathRiskModel(r.Context(), request)
}

func (app *App) mcpAttackPathsList(r *http.Request, args map[string]any) (any, error) {
	limit, err := mcpUint32Arg(args, "limit")
	if err != nil {
		return nil, err
	}
	limitApplied := mcpNormalizeLimitValue(limit, defaultMCPGraphLimit, maxMCPGraphLimit)
	request, err := app.mcpAttackPathRequest(r, args, boundedUint32(limitApplied))
	if err != nil {
		return nil, err
	}
	result, err := app.graphQueryService().GetAttackPaths(r.Context(), request)
	if err != nil {
		return nil, err
	}
	value, err := jsonValue(result)
	if err != nil {
		return nil, err
	}
	return mcpAddResponseMetadata(value, mcpResponseMetadata(limitApplied, mcpMapArrayCount(value, "paths"), nil)), nil
}

func (app *App) mcpAttackPathsPivots(r *http.Request, args map[string]any) (any, error) {
	request, err := app.mcpAttackPathRequest(r, args, 0)
	if err != nil {
		return nil, err
	}
	result, err := app.graphQueryService().GetAttackPathPivots(r.Context(), request)
	if err != nil {
		return nil, err
	}
	return jsonValue(result)
}

func (app *App) mcpAttackPathsExplain(r *http.Request, args map[string]any) (any, error) {
	limit, err := mcpUint32Arg(args, "limit")
	if err != nil {
		return nil, err
	}
	limitApplied := attackpath.NormalizeExplainLimit(limit)
	request, err := app.mcpAttackPathRequest(r, args, boundedUint32(limitApplied))
	if err != nil {
		return nil, err
	}
	result, err := app.graphQueryService().ExplainAttackPaths(r.Context(), request)
	if err != nil {
		return nil, err
	}
	value, err := jsonValue(result)
	if err != nil {
		return nil, err
	}
	return mcpAddResponseMetadata(value, mcpResponseMetadata(limitApplied, mcpMapArrayCount(value, "paths"), nil)), nil
}

func mcpAttackPathPivotSchema() map[string]any {
	return map[string]any{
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

func mcpAttackPathTools() []mcpTool {
	listSchema := mcpAttackPathPivotSchema()
	listSchema["limit"] = mcpLimitSchema(maxMCPGraphLimit, "attack path rows")
	explainSchema := mcpAttackPathPivotSchema()
	explainSchema["limit"] = mcpLimitSchema(attackpath.MaxExplainLimit, "explained attack paths")
	return []mcpTool{
		{
			Name:         "cerebro.attack_paths.list",
			Title:        "List Attack Paths",
			Description:  "List tenant-scoped public-exposure-to-privilege attack paths ranked by asset risk score, with open vulnerabilities on each workload step and pivots by asset, principal, CVE, package, account, region, repository, and entry type.",
			InputSchema:  mcpObjectSchema(listSchema, nil),
			OutputSchema: mcpOutputSchema(nil),
			Annotations:  mcpReadOnlyAnnotations("List Attack Paths"),
		},
		{
			Name:         "cerebro.attack_paths.pivots",
			Title:        "Attack Path Pivots",
			Description:  "Count attack paths by CVE, package, account, principal, entry type, exposed resource, and vulnerable workload over a bounded sample of the highest-risk paths.",
			InputSchema:  mcpObjectSchema(mcpAttackPathPivotSchema(), nil),
			OutputSchema: mcpOutputSchema(nil),
			Annotations:  mcpReadOnlyAnnotations("Attack Path Pivots"),
		},
		{
			Name:         "cerebro.attack_paths.explain",
			Title:        "Explain Attack Paths",
			Description:  "Explain the highest-risk attack paths for an asset, principal, or vulnerability hop by hop, with score factors, workload vulnerabilities, and remediation options. Requires asset_urn, principal_urn, or vulnerability_id.",
			InputSchema:  mcpObjectSchema(explainSchema, nil),
			OutputSchema: mcpOutputSchema(nil),
			Annotations:  mcpReadOnlyAnnotations("Explain Attack Paths"),
		},
	}
}
