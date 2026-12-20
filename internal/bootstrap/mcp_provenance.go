package bootstrap

import (
	"fmt"
	"net/http"

	"github.com/writer/cerebro/internal/graphquery"
	"github.com/writer/cerebro/internal/ports"
)

const maxMCPProvenanceLimit = 2000

func (app *App) mcpProvenanceSummary(r *http.Request, args map[string]any) (any, error) {
	tenantID := mcpTenantArg(r, args)
	if tenantID == "" && requiresTenantFilter(r.Context()) {
		return nil, errTenantForbidden
	}
	if err := authorizeTenantID(r.Context(), tenantID); err != nil {
		return nil, err
	}
	limit, err := mcpBoundedLimit(args, "limit", 0, maxMCPProvenanceLimit)
	if err != nil {
		return nil, err
	}
	summary, err := app.graphQueryService().GetProvenanceSummary(r.Context(), graphquery.ProvenanceSummaryRequest{
		TenantID: tenantID,
		Account:  mcpStringArg(args, "account"),
		Provider: mcpStringArg(args, "provider"),
		Tool:     mcpStringArg(args, "tool"),
		Class:    mcpStringArg(args, "class"),
		Limit:    limit,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"summary":  summary,
		"metadata": mcpResponseMetadata(summary.Filters.Limit, summary.Totals.Resources, nil),
	}, nil
}

func (app *App) mcpProvenanceExplain(r *http.Request, args map[string]any) (any, error) {
	urn := mcpStringArg(args, "urn")
	if urn == "" {
		return nil, fmt.Errorf("%w: urn is required", graphquery.ErrInvalidRequest)
	}
	if err := authorizeCerebroURNTenant(r.Context(), urn); err != nil {
		return nil, mcpNormalizeIDLookupError(err, ports.ErrGraphEntityNotFound)
	}
	explanation, err := app.graphQueryService().ExplainProvenance(r.Context(), graphquery.ProvenanceExplainRequest{
		TenantID: cerebroURNTenant(urn),
		URN:      urn,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"explanation": explanation,
		"metadata":    mcpResponseMetadata(0, 1, nil),
	}, nil
}
