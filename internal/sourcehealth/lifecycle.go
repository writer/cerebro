package sourcehealth

import (
	"strings"
	"time"

	cerebrov1 "github.com/writer/cerebro/gen/cerebro/v1"
)

const (
	// EnabledConfigKey pauses a runtime when set to false, 0, or disabled.
	EnabledConfigKey = "enabled"
	// SyncIntervalSecondsConfigKey is the minimum time between scheduled
	// syncs of one runtime. Unset means every orchestrator pass.
	SyncIntervalSecondsConfigKey = "sync_interval_seconds"

	MinSyncInterval = 5 * time.Minute
	MaxSyncInterval = 7 * 24 * time.Hour
)

// LifecycleConfigKeys are operator lifecycle settings stored in runtime config.
// They are owned by the lifecycle API: they never describe what a source reads,
// so changing them must not reset sync progress or bypass failure backoff, and
// ordinary runtime writes (sync commits, setup re-runs) preserve stored values.
var LifecycleConfigKeys = []string{EnabledConfigKey, SyncIntervalSecondsConfigKey}

// LifecycleConfigKey reports whether key is an operator lifecycle setting.
func LifecycleConfigKey(key string) bool {
	key = strings.TrimSpace(key)
	for _, candidate := range LifecycleConfigKeys {
		if key == candidate {
			return true
		}
	}
	return false
}

// RuntimeDisabled reports whether the runtime is paused.
func RuntimeDisabled(runtime *cerebrov1.SourceRuntime) bool {
	return RuntimeEnabledState(runtime) == "disabled"
}

// RuntimeSyncInterval returns the configured per-runtime sync interval, or
// zero when the runtime follows the orchestrator cadence.
func RuntimeSyncInterval(runtime *cerebrov1.SourceRuntime) time.Duration {
	seconds := RuntimeConfigInt64(runtime, SyncIntervalSecondsConfigKey)
	if seconds <= 0 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

// RuntimeNextScheduledSync returns when the runtime is next due. A zero time
// means it is due now: no interval, no completed sync yet, or a sync still
// has pages left. LastSyncedAt advances after every page, so without the
// cursor check a page-limited sync would stall for a full interval mid-run.
func RuntimeNextScheduledSync(runtime *cerebrov1.SourceRuntime) time.Time {
	interval := RuntimeSyncInterval(runtime)
	if interval <= 0 {
		return time.Time{}
	}
	if strings.TrimSpace(runtime.GetNextCursor().GetOpaque()) != "" {
		return time.Time{}
	}
	lastSynced := timestampValue(runtime.GetLastSyncedAt())
	if lastSynced.IsZero() {
		return time.Time{}
	}
	return lastSynced.Add(interval)
}

// RuntimeSyncDue reports whether a scheduled pass should sync the runtime.
func RuntimeSyncDue(runtime *cerebrov1.SourceRuntime, now time.Time) bool {
	next := RuntimeNextScheduledSync(runtime)
	return next.IsZero() || !now.Before(next)
}
