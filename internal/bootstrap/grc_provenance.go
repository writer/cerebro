package bootstrap

import (
	"net/http"
	"strings"

	"github.com/writer/cerebro/internal/graphquery"
	"github.com/writer/cerebro/internal/ports"
)

func (a *App) handleGRCProvenanceSummary(w http.ResponseWriter, r *http.Request) {
	scope, err := grcScopeFromRequest(r)
	if err != nil {
		writeGRCError(w, err)
		return
	}
	query := r.URL.Query()
	result, err := a.graphQueryService().GetProvenanceSummary(r.Context(), graphquery.ProvenanceSummaryRequest{
		TenantID:               scope.TenantID,
		ApplicationWorkspaceID: scope.ApplicationWorkspaceID,
		Account:                query.Get("account"),
		Provider:               query.Get("provider"),
		Tool:                   query.Get("tool"),
		Class:                  query.Get("class"),
		Limit:                  int(scope.Limit),
	})
	if err != nil {
		writeGRCError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *App) handleGRCProvenanceExplain(w http.ResponseWriter, r *http.Request) {
	urn := strings.TrimSpace(r.URL.Query().Get("urn"))
	if err := authorizeCerebroURNTenant(r.Context(), urn); err != nil {
		writeGRCError(w, err)
		return
	}
	scope, err := grcScopeFromRequest(r)
	if err != nil {
		writeGRCError(w, err)
		return
	}
	urnTenant := tenantIDFromCerebroURN(urn)
	if scope.TenantID != "" && urnTenant != scope.TenantID {
		writeGRCError(w, ports.ErrGraphEntityNotFound)
		return
	}
	result, err := a.graphQueryService().ExplainProvenance(r.Context(), graphquery.ProvenanceExplainRequest{
		TenantID:               urnTenant,
		ApplicationWorkspaceID: scope.ApplicationWorkspaceID,
		URN:                    urn,
	})
	if err != nil {
		writeGRCError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
