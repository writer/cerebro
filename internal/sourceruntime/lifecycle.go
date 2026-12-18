package sourceruntime

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	cerebrov1 "github.com/writer/cerebro/gen/cerebro/v1"
	"github.com/writer/cerebro/internal/ports"
	"github.com/writer/cerebro/internal/sourcehealth"
)

// LifecycleUpdate changes operator lifecycle settings on one runtime. Nil
// fields keep the current value. SyncIntervalSeconds of zero clears the
// per-runtime schedule so the runtime syncs on every orchestrator pass.
type LifecycleUpdate struct {
	Enabled             *bool  `json:"enabled,omitempty"`
	SyncIntervalSeconds *int64 `json:"sync_interval_seconds,omitempty"`
}

// UpdateLifecycle pauses, resumes, or reschedules one runtime. It does not
// contact the provider and never resets sync progress, so it works for a
// runtime whose credentials are broken.
func (s *Service) UpdateLifecycle(ctx context.Context, runtimeID string, update LifecycleUpdate) (*cerebrov1.SourceRuntime, error) {
	if update.Enabled == nil && update.SyncIntervalSeconds == nil {
		return nil, fmt.Errorf("%w: enabled or sync_interval_seconds is required", ErrInvalidRequest)
	}
	change, err := lifecycleChange(update)
	if err != nil {
		return nil, err
	}
	store, err := s.lifecycleStore()
	if err != nil {
		return nil, err
	}
	if _, err := s.lookupRuntime(ctx, runtimeID); err != nil {
		return nil, err
	}
	runtime, err := store.UpdateSourceRuntimeLifecycle(ctx, strings.TrimSpace(runtimeID), change)
	if err != nil {
		return nil, err
	}
	return redactRuntime(runtime), nil
}

// Delete removes one runtime definition. Callers retire the runtime's
// credentials and findings first. Delete fails with
// ports.ErrSourceRuntimeLeased while a sync holds the lease, and the runtime
// is left unchanged.
func (s *Service) Delete(ctx context.Context, runtimeID string) error {
	store, err := s.lifecycleStore()
	if err != nil {
		return err
	}
	if _, err := s.lookupRuntime(ctx, runtimeID); err != nil {
		return err
	}
	return store.DeleteSourceRuntime(ctx, strings.TrimSpace(runtimeID))
}

func (s *Service) lifecycleStore() (ports.SourceRuntimeLifecycleStore, error) {
	if s == nil || s.store == nil {
		return nil, ErrRuntimeUnavailable
	}
	store, ok := s.store.(ports.SourceRuntimeLifecycleStore)
	if !ok {
		return nil, fmt.Errorf("%w: source runtime lifecycle store is unavailable", ErrRuntimeUnavailable)
	}
	return store, nil
}

func lifecycleChange(update LifecycleUpdate) (ports.SourceRuntimeLifecycleUpdate, error) {
	change := ports.SourceRuntimeLifecycleUpdate{Set: map[string]string{}}
	if update.Enabled != nil {
		if *update.Enabled {
			change.Unset = append(change.Unset, sourcehealth.EnabledConfigKey)
		} else {
			change.Set[sourcehealth.EnabledConfigKey] = "false"
		}
	}
	if update.SyncIntervalSeconds != nil {
		seconds := *update.SyncIntervalSeconds
		if seconds == 0 {
			change.Unset = append(change.Unset, sourcehealth.SyncIntervalSecondsConfigKey)
		} else {
			if err := ValidateSyncInterval(seconds); err != nil {
				return ports.SourceRuntimeLifecycleUpdate{}, err
			}
			change.Set[sourcehealth.SyncIntervalSecondsConfigKey] = strconv.FormatInt(seconds, 10)
		}
	}
	return change, nil
}

// ValidateSyncInterval checks a per-runtime schedule in seconds.
func ValidateSyncInterval(seconds int64) error {
	interval := time.Duration(seconds) * time.Second
	if seconds < 0 || interval < sourcehealth.MinSyncInterval || interval > sourcehealth.MaxSyncInterval {
		return fmt.Errorf("%w: sync_interval_seconds must be 0 or between %d and %d", ErrInvalidRequest, int64(sourcehealth.MinSyncInterval/time.Second), int64(sourcehealth.MaxSyncInterval/time.Second))
	}
	return nil
}

// explicitLifecycleChange returns the lifecycle keys a full runtime write set
// explicitly. Stored lifecycle values survive ordinary writes, so a PUT that
// names them must apply them through the lifecycle store afterwards.
func explicitLifecycleChange(config map[string]string) (ports.SourceRuntimeLifecycleUpdate, bool, error) {
	change := ports.SourceRuntimeLifecycleUpdate{Set: map[string]string{}}
	found := false
	for _, key := range sourcehealth.LifecycleConfigKeys {
		value, ok := config[key]
		if !ok {
			continue
		}
		found = true
		value = strings.TrimSpace(value)
		if key == sourcehealth.SyncIntervalSecondsConfigKey && value != "" {
			seconds, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return change, false, fmt.Errorf("%w: sync_interval_seconds must be an integer", ErrInvalidRequest)
			}
			if seconds != 0 {
				if err := ValidateSyncInterval(seconds); err != nil {
					return change, false, err
				}
			}
		}
		if value == "" || (key == sourcehealth.SyncIntervalSecondsConfigKey && value == "0") {
			change.Unset = append(change.Unset, key)
			continue
		}
		change.Set[key] = value
	}
	return change, found, nil
}

func (s *Service) applyExplicitLifecycle(ctx context.Context, runtime *cerebrov1.SourceRuntime) (*cerebrov1.SourceRuntime, error) {
	store, ok := s.store.(ports.SourceRuntimeLifecycleStore)
	if !ok || runtime == nil {
		return runtime, nil
	}
	change, found, err := explicitLifecycleChange(runtime.GetConfig())
	if err != nil {
		return runtime, err
	}
	if found {
		return store.UpdateSourceRuntimeLifecycle(ctx, runtime.GetId(), change)
	}
	return s.withStoredLifecycle(ctx, runtime), nil
}

// withStoredLifecycle copies the stored lifecycle keys onto a runtime written
// without them, so the write response matches what the store kept.
func (s *Service) withStoredLifecycle(ctx context.Context, runtime *cerebrov1.SourceRuntime) *cerebrov1.SourceRuntime {
	stored, err := s.store.GetSourceRuntime(ctx, runtime.GetId())
	if err != nil || stored == nil {
		return runtime
	}
	var merged *cerebrov1.SourceRuntime
	for _, key := range sourcehealth.LifecycleConfigKeys {
		value, ok := stored.GetConfig()[key]
		if !ok {
			continue
		}
		if merged == nil {
			merged = cloneRuntime(runtime)
			if merged.Config == nil {
				merged.Config = map[string]string{}
			}
		}
		merged.Config[key] = value
	}
	if merged == nil {
		return runtime
	}
	return merged
}
