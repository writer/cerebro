package assetrisk

import (
	"context"
	"errors"

	"github.com/writer/cerebro/internal/ports"
)

// ModelReader reads a tenant's saved asset risk model.
type ModelReader interface {
	GetAssetRiskModel(context.Context, string) (*ports.AssetRiskModel, error)
}

// EffectiveModel returns the tenant's saved model, or the built-in model when
// no store is configured or the tenant has not saved one. persisted reports
// which one was used so callers can stamp scores with Version.
func EffectiveModel(ctx context.Context, store ModelReader, tenantID string) (ports.AssetRiskModel, bool, error) {
	defaults := DefaultModel(tenantID)
	if store == nil {
		return defaults, false, nil
	}
	stored, err := store.GetAssetRiskModel(ctx, tenantID)
	if err != nil {
		if errors.Is(err, ports.ErrAssetRiskModelNotFound) {
			return defaults, false, nil
		}
		return ports.AssetRiskModel{}, false, err
	}
	if stored == nil {
		return defaults, false, nil
	}
	model, err := NormalizeModel(*stored)
	if err != nil {
		return ports.AssetRiskModel{}, false, err
	}
	return model, true, nil
}
