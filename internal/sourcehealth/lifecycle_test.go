package sourcehealth

import (
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	cerebrov1 "github.com/writer/cerebro/gen/cerebro/v1"
)

func TestRuntimeDisabled(t *testing.T) {
	for value, want := range map[string]bool{
		"false":    true,
		"0":        true,
		"disabled": true,
		" FALSE ":  true,
		"true":     false,
		"":         false,
	} {
		runtime := &cerebrov1.SourceRuntime{Config: map[string]string{EnabledConfigKey: value}}
		if got := RuntimeDisabled(runtime); got != want {
			t.Fatalf("RuntimeDisabled(enabled=%q) = %v, want %v", value, got, want)
		}
	}
	if RuntimeDisabled(&cerebrov1.SourceRuntime{}) {
		t.Fatal("RuntimeDisabled(no config) = true, want false")
	}
}

func TestRuntimeSyncSchedule(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	runtime := func(interval string, lastSynced time.Time) *cerebrov1.SourceRuntime {
		r := &cerebrov1.SourceRuntime{Config: map[string]string{}}
		if interval != "" {
			r.Config[SyncIntervalSecondsConfigKey] = interval
		}
		if !lastSynced.IsZero() {
			r.LastSyncedAt = timestamppb.New(lastSynced)
		}
		return r
	}

	tests := []struct {
		name     string
		runtime  *cerebrov1.SourceRuntime
		wantNext time.Time
		wantDue  bool
	}{
		{name: "no interval", runtime: runtime("", now.Add(-time.Minute)), wantDue: true},
		{name: "never synced", runtime: runtime("3600", time.Time{}), wantDue: true},
		{name: "not yet due", runtime: runtime("3600", now.Add(-30*time.Minute)), wantNext: now.Add(30 * time.Minute), wantDue: false},
		{name: "exactly due", runtime: runtime("3600", now.Add(-time.Hour)), wantNext: now, wantDue: true},
		{name: "overdue", runtime: runtime("3600", now.Add(-2*time.Hour)), wantNext: now.Add(-time.Hour), wantDue: true},
		{name: "invalid interval", runtime: runtime("soon", now.Add(-time.Minute)), wantDue: true},
		{name: "nil runtime", runtime: nil, wantDue: true},
		{name: "pages left", runtime: withCursor(runtime("3600", now.Add(-time.Minute))), wantDue: true},
	}
	for _, tt := range tests {
		if got := RuntimeNextScheduledSync(tt.runtime); !got.Equal(tt.wantNext) {
			t.Fatalf("%s: RuntimeNextScheduledSync() = %v, want %v", tt.name, got, tt.wantNext)
		}
		if got := RuntimeSyncDue(tt.runtime, now); got != tt.wantDue {
			t.Fatalf("%s: RuntimeSyncDue() = %v, want %v", tt.name, got, tt.wantDue)
		}
	}
}

func withCursor(runtime *cerebrov1.SourceRuntime) *cerebrov1.SourceRuntime {
	runtime.NextCursor = &cerebrov1.SourceCursor{Opaque: "page-2"}
	return runtime
}

func TestLifecycleConfigKey(t *testing.T) {
	for _, key := range []string{EnabledConfigKey, SyncIntervalSecondsConfigKey, " enabled "} {
		if !LifecycleConfigKey(key) {
			t.Fatalf("LifecycleConfigKey(%q) = false, want true", key)
		}
	}
	for _, key := range []string{"token", "base_url", ""} {
		if LifecycleConfigKey(key) {
			t.Fatalf("LifecycleConfigKey(%q) = true, want false", key)
		}
	}
}
