package postgres

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	cerebrov1 "github.com/writer/cerebro/gen/cerebro/v1"
	"github.com/writer/cerebro/internal/config"
	"github.com/writer/cerebro/internal/ports"
)

func TestUpdateSourceRuntimeLifecycleRejectsUnsupportedKeys(t *testing.T) {
	store := &Store{}
	if _, err := store.UpdateSourceRuntimeLifecycle(context.Background(), "runtime", ports.SourceRuntimeLifecycleUpdate{Set: map[string]string{"token": "x"}}); err == nil {
		t.Fatal("UpdateSourceRuntimeLifecycle(set token) error = nil, want rejection")
	}
	if _, err := store.UpdateSourceRuntimeLifecycle(context.Background(), "runtime", ports.SourceRuntimeLifecycleUpdate{Unset: []string{"base_url"}}); err == nil {
		t.Fatal("UpdateSourceRuntimeLifecycle(unset base_url) error = nil, want rejection")
	}
	if _, err := store.UpdateSourceRuntimeLifecycle(context.Background(), " ", ports.SourceRuntimeLifecycleUpdate{}); err == nil {
		t.Fatal("UpdateSourceRuntimeLifecycle(missing id) error = nil, want rejection")
	}
	if err := store.DeleteSourceRuntime(context.Background(), " "); err == nil {
		t.Fatal("DeleteSourceRuntime(missing id) error = nil, want rejection")
	}
}

func TestSourceRuntimeLifecyclePostgresIntegration(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("CEREBRO_POSTGRES_DSN"))
	if dsn == "" {
		t.Skip("set CEREBRO_POSTGRES_DSN to run source runtime lifecycle integration test")
	}
	store, err := Open(config.StateStoreConfig{Driver: config.StateStoreDriverPostgres, PostgresDSN: dsn})
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	runtimeID := strings.ToLower(t.Name()) + "-" + time.Now().UTC().Format("20060102150405.000000000")
	t.Cleanup(func() {
		_, _ = store.db.ExecContext(ctx, `DELETE FROM source_runtimes WHERE id = $1`, runtimeID)
	})
	runtime := &cerebrov1.SourceRuntime{
		Id:         runtimeID,
		TenantId:   "tenant-a",
		SourceId:   "github",
		Config:     map[string]string{"org": "writer"},
		Checkpoint: &cerebrov1.SourceCheckpoint{CursorOpaque: "page-2"},
	}
	if err := store.PutSourceRuntime(ctx, runtime); err != nil {
		t.Fatalf("PutSourceRuntime() error = %v", err)
	}

	updated, err := store.UpdateSourceRuntimeLifecycle(ctx, runtimeID, ports.SourceRuntimeLifecycleUpdate{
		Set: map[string]string{"enabled": "false", "sync_interval_seconds": "3600"},
	})
	if err != nil {
		t.Fatalf("UpdateSourceRuntimeLifecycle(pause) error = %v", err)
	}
	if updated.GetConfig()["enabled"] != "false" || updated.GetConfig()["sync_interval_seconds"] != "3600" || updated.GetConfig()["org"] != "writer" {
		t.Fatalf("paused config = %#v, want lifecycle keys added and org kept", updated.GetConfig())
	}
	if updated.GetCheckpoint().GetCursorOpaque() != "page-2" {
		t.Fatalf("paused checkpoint = %#v, want progress untouched", updated.GetCheckpoint())
	}

	// A sync that loaded the runtime before the pause writes back a config
	// without lifecycle keys; the stored pause must survive it.
	runtime.Config = map[string]string{"org": "writer", "__cerebro_runtime_status": "completed"}
	if err := store.PutSourceRuntime(ctx, runtime); err != nil {
		t.Fatalf("PutSourceRuntime(stale write) error = %v", err)
	}
	stored, err := store.GetSourceRuntime(ctx, runtimeID)
	if err != nil {
		t.Fatalf("GetSourceRuntime() error = %v", err)
	}
	if stored.GetConfig()["enabled"] != "false" || stored.GetConfig()["sync_interval_seconds"] != "3600" {
		t.Fatalf("config after stale write = %#v, want pause and schedule preserved", stored.GetConfig())
	}
	if stored.GetConfig()["__cerebro_runtime_status"] != "completed" {
		t.Fatalf("config after stale write = %#v, want sync status written", stored.GetConfig())
	}

	updated, err = store.UpdateSourceRuntimeLifecycle(ctx, runtimeID, ports.SourceRuntimeLifecycleUpdate{Unset: []string{"enabled", "sync_interval_seconds"}})
	if err != nil {
		t.Fatalf("UpdateSourceRuntimeLifecycle(resume) error = %v", err)
	}
	for _, key := range []string{"enabled", "sync_interval_seconds"} {
		if value, ok := updated.GetConfig()[key]; ok {
			t.Fatalf("resumed config %s = %q, want unset", key, value)
		}
	}
	if _, err := store.UpdateSourceRuntimeLifecycle(ctx, runtimeID+"-missing", ports.SourceRuntimeLifecycleUpdate{Set: map[string]string{"enabled": "false"}}); !errors.Is(err, ports.ErrSourceRuntimeNotFound) {
		t.Fatalf("UpdateSourceRuntimeLifecycle(missing) error = %v, want ErrSourceRuntimeNotFound", err)
	}

	if _, err := store.RecordSourceRuntimeSyncFailure(ctx, ports.SourceRuntimeSyncFailure{
		RuntimeID:     runtimeID,
		TenantID:      "tenant-a",
		FailureClass:  "provider_unavailable",
		NextAttemptAt: time.Now().UTC().Add(time.Minute),
		ObservedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatalf("RecordSourceRuntimeSyncFailure() error = %v", err)
	}
	acquired, err := store.AcquireSourceRuntimeLease(ctx, runtimeID, "worker-a", time.Minute)
	if err != nil || !acquired {
		t.Fatalf("AcquireSourceRuntimeLease() = %v, %v, want acquired", acquired, err)
	}
	if err := store.DeleteSourceRuntime(ctx, runtimeID); !errors.Is(err, ports.ErrSourceRuntimeLeased) {
		t.Fatalf("DeleteSourceRuntime(leased) error = %v, want ErrSourceRuntimeLeased", err)
	}
	if _, err := store.GetSourceRuntime(ctx, runtimeID); err != nil {
		t.Fatalf("GetSourceRuntime(after refused delete) error = %v, want runtime kept", err)
	}
	if err := store.ReleaseSourceRuntimeLease(ctx, runtimeID, "worker-a"); err != nil {
		t.Fatalf("ReleaseSourceRuntimeLease() error = %v", err)
	}
	if err := store.DeleteSourceRuntime(ctx, runtimeID); err != nil {
		t.Fatalf("DeleteSourceRuntime() error = %v", err)
	}
	if _, err := store.GetSourceRuntime(ctx, runtimeID); !errors.Is(err, ports.ErrSourceRuntimeNotFound) {
		t.Fatalf("GetSourceRuntime(deleted) error = %v, want ErrSourceRuntimeNotFound", err)
	}
	if _, found, err := store.GetSourceRuntimeSyncSchedule(ctx, runtimeID); err != nil || found {
		t.Fatalf("GetSourceRuntimeSyncSchedule(deleted) = found %v err %v, want schedule removed", found, err)
	}
	if err := store.DeleteSourceRuntime(ctx, runtimeID); !errors.Is(err, ports.ErrSourceRuntimeNotFound) {
		t.Fatalf("DeleteSourceRuntime(again) error = %v, want ErrSourceRuntimeNotFound", err)
	}
}
