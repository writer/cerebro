package bootstrap

import (
	"fmt"
	"net/http"

	"github.com/writer/cerebro/internal/graphquery"
	"github.com/writer/cerebro/internal/mcpoperations"
	"github.com/writer/cerebro/internal/ports"
)

func mcpInventoryTools() []mcpTool {
	definitions := mcpoperations.InventoryToolDefinitions()
	tools := make([]mcpTool, 0, len(definitions))
	for _, definition := range definitions {
		tools = append(tools, mcpTool{Name: definition.Name, Title: definition.Title, Description: definition.Description, InputSchema: definition.InputSchema, OutputSchema: definition.OutputSchema, Annotations: mcpReadOnlyAnnotations(definition.Title)})
	}
	return tools
}

func (app *App) mcpInventoryTool(r *http.Request, name string, args map[string]any) (any, error) {
	tenantID := mcpTenantArg(r, args)
	if tenantID == "" && requiresTenantFilter(r.Context()) {
		return nil, errTenantForbidden
	}
	if err := authorizeTenantID(r.Context(), tenantID); err != nil {
		return nil, err
	}
	switch name {
	case "cerebro.inventory.categories":
		return app.mcpInventoryCategories(r, tenantID, args)
	case "cerebro.inventory.list":
		return app.mcpInventoryList(r, tenantID, args, false)
	case "cerebro.inventory.vulnerable":
		return app.mcpInventoryList(r, tenantID, args, true)
	case "cerebro.inventory.facets":
		return app.mcpInventoryFacets(r, tenantID, args)
	case "cerebro.inventory.get":
		return app.mcpInventoryGet(r, args)
	case "cerebro.inventory.packages":
		return app.mcpInventoryPackages(r, tenantID, args)
	default:
		return nil, fmt.Errorf("%w: unknown tool %q", errInvalidHTTPRequest, name)
	}
}

func (app *App) mcpInventoryCategories(r *http.Request, tenantID string, args map[string]any) (any, error) {
	limit, err := mcpBoundedLimit(args, "limit", mcpoperations.InventoryToolDefaultLimit, mcpoperations.InventoryToolMaxLimit)
	if err != nil {
		return nil, err
	}
	categories, err := app.graphQueryService().ListInventoryCategories(r.Context(), graphquery.InventoryCategoryRequest{
		TenantID: tenantID,
		SourceID: mcpStringArg(args, "source_id"),
		Surface:  mcpStringArg(args, "surface"),
		Limit:    boundedUint32(limit),
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"categories": categories, "metadata": mcpResponseMetadata(limit, len(categories), nil)}, nil
}

func mcpInventoryAssetRequest(tenantID string, args map[string]any) graphquery.InventoryAssetRequest {
	request := graphquery.InventoryAssetRequest{
		TenantID:               tenantID,
		SourceID:               mcpStringArg(args, "source_id"),
		Surface:                mcpStringArg(args, "surface"),
		CategoryID:             mcpStringArg(args, "category_id"),
		EntityType:             mcpStringArg(args, "entity_type"),
		Query:                  mcpStringArg(args, "query"),
		Cursor:                 mcpStringArg(args, "cursor"),
		Provider:               mcpStringArg(args, "provider"),
		Account:                mcpStringArg(args, "account"),
		Region:                 mcpStringArg(args, "region"),
		Service:                mcpStringArg(args, "service"),
		ResourceType:           mcpStringArg(args, "resource_type"),
		Environment:            mcpStringArg(args, "environment"),
		Provenance:             mcpStringArg(args, "provenance"),
		MinSeverity:            mcpStringArg(args, "min_severity"),
		CVE:                    mcpStringArg(args, "cve"),
		Package:                mcpStringArg(args, "package"),
		PURL:                   mcpStringArg(args, "purl"),
		IncludeVulnerabilities: mcpBoolArg(args, "include_vulnerabilities"),
		Vulnerable:             mcpOptionalBoolArg(args, "vulnerable"),
		HasPackage:             mcpOptionalBoolArg(args, "has_package"),
	}
	return request
}

func mcpOptionalBoolArg(args map[string]any, key string) *bool {
	if value, ok := args[key]; !ok || value == nil {
		return nil
	}
	value := mcpBoolArg(args, key)
	return &value
}

func (app *App) mcpInventoryList(r *http.Request, tenantID string, args map[string]any, vulnerableOnly bool) (any, error) {
	limit, err := mcpBoundedLimit(args, "limit", mcpoperations.InventoryToolDefaultLimit, mcpoperations.InventoryToolMaxLimit)
	if err != nil {
		return nil, err
	}
	request := mcpInventoryAssetRequest(tenantID, args)
	request.Limit = boundedUint32(limit)
	if vulnerableOnly {
		vulnerable := true
		request.Vulnerable = &vulnerable
		request.IncludeVulnerabilities = true
	}
	page, err := app.graphQueryService().QueryInventoryAssets(r.Context(), request)
	if err != nil {
		return nil, err
	}
	assets := mcpRedactInventoryAssets(r, page.Assets)
	result := map[string]any{"assets": assets, "metadata": mcpResponseMetadata(limit, len(assets), nil)}
	if page.Page != nil {
		result["page"] = page.Page
	}
	return result, nil
}

func (app *App) mcpInventoryFacets(r *http.Request, tenantID string, args map[string]any) (any, error) {
	facets, err := app.graphQueryService().ListInventoryFacets(r.Context(), mcpInventoryAssetRequest(tenantID, args))
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"facets":         facets.Facets,
		"total":          facets.Total,
		"scanned":        facets.Scanned,
		"truncated":      facets.Truncated,
		"partial_facets": facets.PartialFacets,
		"metadata":       mcpResponseMetadata(0, facets.Total, nil),
	}, nil
}

func (app *App) mcpInventoryGet(r *http.Request, args map[string]any) (any, error) {
	urn := mcpStringArg(args, "urn")
	if urn == "" {
		return nil, fmt.Errorf("%w: urn is required", graphquery.ErrInvalidRequest)
	}
	if err := authorizeCerebroURNTenant(r.Context(), urn); err != nil {
		return nil, mcpNormalizeIDLookupError(err, ports.ErrGraphEntityNotFound)
	}
	detail, err := app.graphQueryService().GetInventoryAsset(r.Context(), graphquery.InventoryAssetDetailRequest{URN: urn, Limit: 1, IncludeVulnerabilities: true})
	if err != nil {
		return nil, err
	}
	assets := mcpRedactInventoryAssets(r, []graphquery.InventoryAsset{detail.Asset})
	if len(assets) == 0 {
		return nil, ports.ErrGraphEntityNotFound
	}
	return map[string]any{"asset": assets[0], "metadata": mcpResponseMetadata(0, 1, nil)}, nil
}

func (app *App) mcpInventoryPackages(r *http.Request, tenantID string, args map[string]any) (any, error) {
	limit, err := mcpBoundedLimit(args, "limit", mcpoperations.InventoryToolDefaultLimit, mcpoperations.InventoryToolMaxLimit)
	if err != nil {
		return nil, err
	}
	lookup, err := app.graphQueryService().LookupInventoryPackages(r.Context(), graphquery.InventoryPackageLookupRequest{
		TenantID:  tenantID,
		PURL:      mcpStringArg(args, "purl"),
		Name:      mcpStringArg(args, "name"),
		Ecosystem: mcpStringArg(args, "ecosystem"),
		Version:   mcpStringArg(args, "version"),
		Limit:     boundedUint32(limit),
	})
	if err != nil {
		return nil, err
	}
	resources := make([]graphquery.InventoryPackageResource, 0, len(lookup.Resources))
	for _, resource := range lookup.Resources {
		redacted := mcpRedactInventoryAssets(r, []graphquery.InventoryAsset{resource.Asset})
		if len(redacted) == 0 {
			continue
		}
		resource.Asset = redacted[0]
		resources = append(resources, resource)
	}
	return map[string]any{
		"packages":  lookup.Packages,
		"resources": resources,
		"truncated": lookup.Truncated,
		"metadata":  mcpResponseMetadata(limit, len(resources), nil),
	}, nil
}

// mcpRedactInventoryAssets drops records outside the caller's tenant and
// redacts sensitive attribute and tag values by key.
func mcpRedactInventoryAssets(r *http.Request, assets []graphquery.InventoryAsset) []graphquery.InventoryAsset {
	result := make([]graphquery.InventoryAsset, 0, len(assets))
	for _, asset := range assets {
		if !tenantAllowedByContext(r.Context(), cerebroURNTenant(asset.URN)) {
			continue
		}
		asset.Attributes = mcpRedactSensitiveAttributes(asset.Attributes)
		asset.Tags = mcpRedactSensitiveAttributes(asset.Tags)
		result = append(result, asset)
	}
	return result
}
