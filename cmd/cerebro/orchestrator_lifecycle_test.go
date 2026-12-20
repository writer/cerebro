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

func notDueRuntime() *cerebrov1.SourceRuntime {
	return &cerebrov1.SourceRuntime{
		Id:           "runtime-1",
		SourceId:     "missing-source",
		Config:       map[string]string{"sync_interval_seconds": "3600"},
		LastSyncedAt: timestamppb.New(time.Now().UTC().Add(-time.Minute)),
	}
}

func TestRunOrchestratorIterationExplicitRunHonorsSchedule(t *testing.T) {
	store := newScheduleRuntimeStore(&orchestratorRuntimeStore{runtime: notDueRuntime(), acquired: true})
	for _, filter := range []ports.SourceRuntimeFilter{{RuntimeID: "runtime-1"}, {RuntimeIDs: []string{"runtime-1"}}} {
		result, err := runScheduleIteration(t, store, orchestratorOptions{Filter: filter})
		if err != nil {
			t.Fatalf("runOrchestratorIteration(%#v) error = %v", filter, err)
		}
		if store.leaseID != "" || len(result.Runtimes) != 1 || result.Runtimes[0].Sync != "skipped" || result.Runtimes[0].syncMetrics.skipReason != orchestratorSyncSkipNotDue {
			t.Fatalf("explicit run leased %q with result %#v, want not_due skip", store.leaseID, result.Runtimes)
		}
	}
}

func TestRunOrchestratorIterationExplicitRunContinuesPendingCursor(t *testing.T) {
	runtime := notDueRuntime()
	runtime.NextCursor = &cerebrov1.SourceCursor{Opaque: "page-2"}
	store := newScheduleRuntimeStore(&orchestratorRuntimeStore{runtime: runtime, acquired: true})
	if _, err := runScheduleIteration(t, store, orchestratorOptions{Filter: ports.SourceRuntimeFilter{RuntimeID: "runtime-1"}}); err == nil {
		t.Fatal("runOrchestratorIteration() error = nil, want sync attempt for a runtime with pages left")
	}
	if store.leaseID != "runtime-1" {
		t.Fatalf("leased runtime = %q, want a pending cursor to keep syncing inside the interval", store.leaseID)
	}
}

func TestRunOrchestratorIterationForceIgnoresScheduleButNotPause(t *testing.T) {
	store := newScheduleRuntimeStore(&orchestratorRuntimeStore{runtime: notDueRuntime(), acquired: true})
	if _, err := runScheduleIteration(t, store, orchestratorOptions{Filter: ports.SourceRuntimeFilter{RuntimeID: "runtime-1"}, Force: true}); err == nil {
		t.Fatal("runOrchestratorIteration() error = nil, want forced run to attempt sync")
	}
	if store.leaseID != "runtime-1" {
		t.Fatalf("leased runtime = %q, want forced run to sync a not-due runtime", store.leaseID)
	}

	paused := &cerebrov1.SourceRuntime{Id: "runtime-1", SourceId: "missing-source", Config: map[string]string{"enabled": "false"}}
	store = newScheduleRuntimeStore(&orchestratorRuntimeStore{runtime: paused, acquired: true})
	result, err := runScheduleIteration(t, store, orchestratorOptions{Filter: ports.SourceRuntimeFilter{RuntimeID: "runtime-1"}, Force: true})
	if err != nil {
		t.Fatalf("runOrchestratorIteration(paused) error = %v", err)
	}
	if store.leaseID != "" || result.Runtimes[0].syncMetrics.skipReason != orchestratorSyncSkipDisabled {
		t.Fatalf("paused forced run leased %q with result %#v, want disabled skip", store.leaseID, result.Runtimes[0])
	}
}

func TestParseOrchestratorOptionsForce(t *testing.T) {
	options, err := parseOrchestratorOptions([]string{"runtime_id=runtime-1"})
	if err != nil || options.Force {
		t.Fatalf("parseOrchestratorOptions(no force) = %#v, %v; want force off by default", options, err)
	}
	options, err = parseOrchestratorOptions([]string{"runtime_id=runtime-1", "force=true"})
	if err != nil || !options.Force {
		t.Fatalf("parseOrchestratorOptions(force=true) = %#v, %v; want force on", options, err)
	}
	if _, err := parseOrchestratorOptions([]string{"force=maybe"}); err == nil {
		t.Fatal("parseOrchestratorOptions(force=maybe) error = nil, want error")
	}
}
