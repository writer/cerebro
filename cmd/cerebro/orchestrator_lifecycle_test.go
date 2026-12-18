package main

import (
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	cerebrov1 "github.com/writer/cerebro/gen/cerebro/v1"
	"github.com/writer/cerebro/internal/ports"
)

func TestRunOrchestratorIterationSkipsDisabledAndNotDueRuntimes(t *testing.T) {
	store := newScheduleRuntimeStore(&orchestratorRuntimeStore{
		runtimes: []*cerebrov1.SourceRuntime{
			{Id: "paused-runtime", SourceId: "missing-source", Config: map[string]string{"enabled": "false"}},
			{
				Id:           "scheduled-runtime",
				SourceId:     "missing-source",
				Config:       map[string]string{"sync_interval_seconds": "3600"},
				LastSyncedAt: timestamppb.New(time.Now().UTC().Add(-10 * time.Minute)),
			},
			{Id: "due-runtime", SourceId: "missing-source"},
		},
		acquired: true,
	})
	result, err := runScheduleIteration(t, store, orchestratorOptions{Filter: ports.SourceRuntimeFilter{Limit: 1}})
	if err == nil {
		t.Fatal("runOrchestratorIteration() error = nil, want due runtime sync failure")
	}
	if len(result.Runtimes) != 3 {
		t.Fatalf("runtime results = %#v, want three", result.Runtimes)
	}
	for index, want := range []struct{ id, sync, skip string }{
		{"paused-runtime", "skipped", orchestratorSyncSkipDisabled},
		{"scheduled-runtime", "skipped", orchestratorSyncSkipNotDue},
		{"due-runtime", "failed", ""},
	} {
		got := result.Runtimes[index]
		if got.RuntimeID != want.id || got.Sync != want.sync || got.syncMetrics.skipReason != want.skip {
			t.Fatalf("runtime %d = %s/%s/%s, want %s/%s/%s", index, got.RuntimeID, got.Sync, got.syncMetrics.skipReason, want.id, want.sync, want.skip)
		}
	}
	if store.leaseID != "due-runtime" {
		t.Fatalf("leased runtime = %q, want only due-runtime", store.leaseID)
	}
	if len(store.failures) != 1 || store.failures[0].RuntimeID != "due-runtime" {
		t.Fatalf("recorded failures = %#v, want only due-runtime", store.failures)
	}
}

func TestRunOrchestratorIterationExplicitRunIgnoresScheduleButNotPause(t *testing.T) {
	scheduled := &cerebrov1.SourceRuntime{
		Id:           "runtime-1",
		SourceId:     "missing-source",
		Config:       map[string]string{"sync_interval_seconds": "3600"},
		LastSyncedAt: timestamppb.New(time.Now().UTC().Add(-time.Minute)),
	}
	store := newScheduleRuntimeStore(&orchestratorRuntimeStore{runtime: scheduled, acquired: true})
	if _, err := runScheduleIteration(t, store, orchestratorOptions{Filter: ports.SourceRuntimeFilter{RuntimeID: "runtime-1"}}); err == nil {
		t.Fatal("runOrchestratorIteration() error = nil, want explicit run to attempt sync")
	}
	if store.leaseID != "runtime-1" {
		t.Fatalf("leased runtime = %q, want explicit run to sync a not-due runtime", store.leaseID)
	}

	paused := &cerebrov1.SourceRuntime{Id: "runtime-1", SourceId: "missing-source", Config: map[string]string{"enabled": "false"}}
	store = newScheduleRuntimeStore(&orchestratorRuntimeStore{runtime: paused, acquired: true})
	result, err := runScheduleIteration(t, store, orchestratorOptions{Filter: ports.SourceRuntimeFilter{RuntimeID: "runtime-1"}})
	if err != nil {
		t.Fatalf("runOrchestratorIteration(paused) error = %v", err)
	}
	if store.leaseID != "" || result.Runtimes[0].syncMetrics.skipReason != orchestratorSyncSkipDisabled {
		t.Fatalf("paused explicit run leased %q with result %#v, want disabled skip", store.leaseID, result.Runtimes[0])
	}
}
