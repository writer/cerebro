package bootstrap

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	cerebrov1 "github.com/writer/cerebro/gen/cerebro/v1"
	"github.com/writer/cerebro/internal/connectorcredentials"
	"github.com/writer/cerebro/internal/ports"
	"github.com/writer/cerebro/internal/sourceretire"
	"github.com/writer/cerebro/internal/sourceruntime"
)

func (a *App) handlePatchSourceRuntime(w http.ResponseWriter, r *http.Request) {
	runtimeID := strings.TrimSpace(r.PathValue("runtimeID"))
	if err := authorizeSourceRuntimeIDTenant(r.Context(), sourceRuntimeStore(a.deps.StateStore), runtimeID); err != nil {
		writeSourceRuntimeError(w, normalizeIDLookupError(err, ports.ErrSourceRuntimeNotFound))
		return
	}
	var update sourceruntime.LifecycleUpdate
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxProtoJSONBodyBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&update); err != nil {
		writeSourceRuntimeError(w, fmt.Errorf("%w: decode source runtime lifecycle update: %w", sourceruntime.ErrInvalidRequest, err))
		return
	}
	runtime, err := a.runtimeService().UpdateLifecycle(r.Context(), runtimeID, update)
	if err != nil {
		writeSourceRuntimeError(w, err)
		return
	}
	bumpGRCCacheForRuntime(r.Context(), a.deps, runtimeID, grcCacheScopeRuntime)
	writeProtoJSON(w, http.StatusOK, &cerebrov1.GetSourceRuntimeResponse{Runtime: runtime})
}

// handleDeleteSourceRuntime retires a runtime; see package sourceretire.
func (a *App) handleDeleteSourceRuntime(w http.ResponseWriter, r *http.Request) {
	runtimeID := strings.TrimSpace(r.PathValue("runtimeID"))
	if err := authorizeSourceRuntimeIDTenant(r.Context(), sourceRuntimeStore(a.deps.StateStore), runtimeID); err != nil {
		writeSourceRuntimeError(w, normalizeIDLookupError(err, ports.ErrSourceRuntimeNotFound))
		return
	}
	retirer := sourceretire.Retirer{Runtimes: a.runtimeService(), Findings: a.findingService()}
	if connectorCredentialStore(a.deps.StateStore) != nil {
		broker, err := connectorCredentialBroker(a.cfg.ConnectorCredentials, a.deps.StateStore, a.connectorTransitKey)
		switch {
		case err == nil:
			retirer.Credentials = broker
		case !errors.Is(err, connectorcredentials.ErrUnavailable):
			// Without a vault key no stored credential can be unsealed, so
			// only an unexpected broker error blocks the delete.
			writeConnectorError(w, err)
			return
		}
	}
	result, err := retirer.Retire(r.Context(), runtimeID, connectorCredentialActor(r))
	bumpGRCCacheForRuntime(r.Context(), a.deps, runtimeID, grcCacheScopeRuntime, grcCacheScopeGraph, grcCacheScopeInventory, grcCacheScopeFindings)
	var stepErr *sourceretire.StepError
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, result)
	case errors.As(err, &stepErr) && stepErr.Step == sourceretire.StepCredentials:
		writeConnectorError(w, err)
	case errors.As(err, &stepErr) && stepErr.Step == sourceretire.StepFindings:
		writeFindingError(w, err)
	default:
		writeSourceRuntimeError(w, err)
	}
}
