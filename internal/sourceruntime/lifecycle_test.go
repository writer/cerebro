package sourceruntime

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	cerebrov1 "github.com/writer/cerebro/gen/cerebro/v1"
	"github.com/writer/cerebro/internal/ports"
	"github.com/writer/cerebro/internal/sourcehealth"
)

// lifecycleRuntimeStore mimics the Postgres store: ordinary writes keep stored
// lifecycle keys, and lifecycle updates change only those keys.
type lifecycleRuntimeStore struct {
	*runtimeStore
	leased         map[string]bool
	lifecycleCalls int
	deleted        []string
}

func newLifecycleRuntimeStore(runtimes ...*cerebrov1.SourceRuntime) *lifecycleRuntimeStore {
	store := &lifecycleRuntimeStore{runtimeStore: &runtimeStore{runtimes: map[string]*cerebrov1.SourceRuntime{}}, leased: map[string]bool{}}
	for _, runtime := range runtimes {
		store.runtimes[runtime.GetId()] = proto.Clone(runtime).(*cerebrov1.SourceRuntime)
	}
	return store
}

func (s *lifecycleRuntimeStore) PutSourceRuntime(ctx context.Context, runtime *cerebrov1.SourceRuntime) error {
	incoming := proto.Clone(runtime).(*cerebrov1.SourceRuntime)
	if existing, ok := s.runtimes[runtime.GetId()]; ok {
		for _, key := range sourcehealth.LifecycleConfigKeys {
			if value, stored := existing.GetConfig()[key]; stored {
				if incoming.Config == nil {
					incoming.Config = map[string]string{}
				}
				incoming.Config[key] = value
			}
		}
	}
	return s.runtimeStore.PutSourceRuntime(ctx, incoming)
}

func (s *lifecycleRuntimeStore) UpdateSourceRuntimeLifecycle(_ context.Context, id string, update ports.SourceRuntimeLifecycleUpdate) (*cerebrov1.SourceRuntime, error) {
	s.lifecycleCalls++
	runtime, ok := s.runtimes[id]
	if !ok {
		return nil, ports.ErrSourceRuntimeNotFound
	}
	if runtime.Config == nil {
		runtime.Config = map[string]string{}
	}
	for key, value := range update.Set {
		runtime.Config[key] = value
	}
	for _, key := range update.Unset {
		delete(runtime.Config, key)
	}
	return proto.Clone(runtime).(*cerebrov1.SourceRuntime), nil
}

func (s *lifecycleRuntimeStore) DeleteSourceRuntime(_ context.Context, id string) error {
	if _, ok := s.runtimes[id]; !ok {
		return ports.ErrSourceRuntimeNotFound
	}
	if s.leased[id] {
		return ports.ErrSourceRuntimeLeased
	}
	delete(s.runtimes, id)
	s.deleted = append(s.deleted, id)
	return nil
}

func lifecycleTestRuntime() *cerebrov1.SourceRuntime {
	return &cerebrov1.SourceRuntime{
		Id:       "writer-github",
		SourceId: "github",
		TenantId: "writer",
		Config:   map[string]string{"token": "test"},
	}
}

func boolPtr(value bool) *bool { return &value }

func int64Ptr(value int64) *int64 { return &value }

func TestUpdateLifecyclePausesResumesAndSchedules(t *testing.T) {
	store := newLifecycleRuntimeStore(lifecycleTestRuntime())
	service := New(nil, store, nil, nil)
	ctx := context.Background()

	runtime, err := service.UpdateLifecycle(ctx, "writer-github", LifecycleUpdate{Enabled: boolPtr(false), SyncIntervalSeconds: int64Ptr(3600)})
	if err != nil {
		t.Fatalf("UpdateLifecycle(pause) error = %v", err)
	}
	if !sourcehealth.RuntimeDisabled(runtime) {
		t.Fatalf("runtime config = %#v, want disabled", runtime.GetConfig())
	}
	if got := runtime.GetConfig()[sourcehealth.SyncIntervalSecondsConfigKey]; got != "3600" {
		t.Fatalf("sync_interval_seconds = %q, want 3600", got)
	}
	if got := runtime.GetConfig()["token"]; got == "test" {
		t.Fatalf("UpdateLifecycle() returned an unredacted secret")
	}

	runtime, err = service.UpdateLifecycle(ctx, " writer-github ", LifecycleUpdate{Enabled: boolPtr(true), SyncIntervalSeconds: int64Ptr(0)})
	if err != nil {
		t.Fatalf("UpdateLifecycle(resume) error = %v", err)
	}
	if _, ok := runtime.GetConfig()[sourcehealth.EnabledConfigKey]; ok {
		t.Fatalf("enabled key after resume = %q, want unset", runtime.GetConfig()[sourcehealth.EnabledConfigKey])
	}
	if _, ok := runtime.GetConfig()[sourcehealth.SyncIntervalSecondsConfigKey]; ok {
		t.Fatalf("sync_interval_seconds after clear = %q, want unset", runtime.GetConfig()[sourcehealth.SyncIntervalSecondsConfigKey])
	}
	if store.runtimes["writer-github"].GetConfig()["token"] != "test" {
		t.Fatalf("UpdateLifecycle() changed non-lifecycle config")
	}
}

func TestUpdateLifecycleRejectsInvalidRequests(t *testing.T) {
	store := newLifecycleRuntimeStore(lifecycleTestRuntime())
	service := New(nil, store, nil, nil)
	ctx := context.Background()

	for name, update := range map[string]LifecycleUpdate{
		"empty":          {},
		"negative":       {SyncIntervalSeconds: int64Ptr(-1)},
		"below minimum":  {SyncIntervalSeconds: int64Ptr(299)},
		"above maximum":  {SyncIntervalSeconds: int64Ptr(604801)},
		"invalid paused": {Enabled: boolPtr(false), SyncIntervalSeconds: int64Ptr(60)},
	} {
		if _, err := service.UpdateLifecycle(ctx, "writer-github", update); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%s: UpdateLifecycle() error = %v, want ErrInvalidRequest", name, err)
		}
	}
	if store.lifecycleCalls != 0 {
		t.Fatalf("lifecycle store calls = %d, want 0 for rejected requests", store.lifecycleCalls)
	}
	for _, seconds := range []int64{300, 604800} {
		if _, err := service.UpdateLifecycle(ctx, "writer-github", LifecycleUpdate{SyncIntervalSeconds: int64Ptr(seconds)}); err != nil {
			t.Fatalf("UpdateLifecycle(%d) error = %v, want boundary accepted", seconds, err)
		}
	}
	if _, err := service.UpdateLifecycle(ctx, "missing", LifecycleUpdate{Enabled: boolPtr(false)}); !errors.Is(err, ports.ErrSourceRuntimeNotFound) {
		t.Fatalf("UpdateLifecycle(missing) error = %v, want ErrSourceRuntimeNotFound", err)
	}
}

func TestLifecycleRequiresLifecycleStore(t *testing.T) {
	service := New(nil, &runtimeStore{runtimes: map[string]*cerebrov1.SourceRuntime{"writer-github": lifecycleTestRuntime()}}, nil, nil)
	if _, err := service.UpdateLifecycle(context.Background(), "writer-github", LifecycleUpdate{Enabled: boolPtr(false)}); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("UpdateLifecycle() error = %v, want ErrRuntimeUnavailable", err)
	}
	if err := service.Delete(context.Background(), "writer-github"); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("Delete() error = %v, want ErrRuntimeUnavailable", err)
	}
}

func TestDeleteRuntimeRefusesWhileLeased(t *testing.T) {
	store := newLifecycleRuntimeStore(lifecycleTestRuntime())
	store.leased["writer-github"] = true
	service := New(nil, store, nil, nil)

	if err := service.Delete(context.Background(), "writer-github"); !errors.Is(err, ports.ErrSourceRuntimeLeased) {
		t.Fatalf("Delete(leased) error = %v, want ErrSourceRuntimeLeased", err)
	}
	if _, ok := store.runtimes["writer-github"]; !ok {
		t.Fatal("Delete(leased) removed the runtime")
	}

	store.leased["writer-github"] = false
	if err := service.Delete(context.Background(), "writer-github"); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if _, ok := store.runtimes["writer-github"]; ok {
		t.Fatal("Delete() kept the runtime")
	}
	if err := service.Delete(context.Background(), "writer-github"); !errors.Is(err, ports.ErrSourceRuntimeNotFound) {
		t.Fatalf("Delete(again) error = %v, want ErrSourceRuntimeNotFound", err)
	}
}

func TestPutAppliesExplicitLifecycleAndPreservesStoredLifecycle(t *testing.T) {
	registry, err := newFixtureRegistry()
	if err != nil {
		t.Fatalf("newFixtureRegistry() error = %v", err)
	}
	store := newLifecycleRuntimeStore()
	service := New(registry, store, nil, nil)
	ctx := context.Background()

	resp, err := service.Put(ctx, &cerebrov1.PutSourceRuntimeRequest{Runtime: &cerebrov1.SourceRuntime{
		Id:       "writer-github",
		SourceId: "github",
		TenantId: "writer",
		Config:   map[string]string{"token": "test", "enabled": "false", "sync_interval_seconds": "900"},
	}})
	if err != nil {
		t.Fatalf("Put(explicit lifecycle) error = %v", err)
	}
	if !sourcehealth.RuntimeDisabled(resp.GetRuntime()) || resp.GetRuntime().GetConfig()[sourcehealth.SyncIntervalSecondsConfigKey] != "900" {
		t.Fatalf("Put() config = %#v, want paused with 900s schedule", resp.GetRuntime().GetConfig())
	}

	// A later write that omits lifecycle keys, such as setup re-running, keeps them.
	resp, err = service.Put(ctx, &cerebrov1.PutSourceRuntimeRequest{Runtime: &cerebrov1.SourceRuntime{
		Id:       "writer-github",
		SourceId: "github",
		Config:   map[string]string{"token": "test"},
	}})
	if err != nil {
		t.Fatalf("Put(omitted lifecycle) error = %v", err)
	}
	if !sourcehealth.RuntimeDisabled(resp.GetRuntime()) {
		t.Fatalf("Put(omitted lifecycle) config = %#v, want pause preserved", resp.GetRuntime().GetConfig())
	}

	// Explicit empty values clear the stored settings.
	resp, err = service.Put(ctx, &cerebrov1.PutSourceRuntimeRequest{Runtime: &cerebrov1.SourceRuntime{
		Id:       "writer-github",
		SourceId: "github",
		Config:   map[string]string{"token": "test", "enabled": "", "sync_interval_seconds": "0"},
	}})
	if err != nil {
		t.Fatalf("Put(clear lifecycle) error = %v", err)
	}
	for _, key := range sourcehealth.LifecycleConfigKeys {
		if value, ok := resp.GetRuntime().GetConfig()[key]; ok {
			t.Fatalf("Put(clear lifecycle) %s = %q, want unset", key, value)
		}
	}
}

func TestPutRejectsInvalidSyncIntervalBeforeWriting(t *testing.T) {
	registry, err := newFixtureRegistry()
	if err != nil {
		t.Fatalf("newFixtureRegistry() error = %v", err)
	}
	store := newLifecycleRuntimeStore()
	service := New(registry, store, nil, nil)

	for _, value := range []string{"60", "soon", "-300"} {
		_, err := service.Put(context.Background(), &cerebrov1.PutSourceRuntimeRequest{Runtime: &cerebrov1.SourceRuntime{
			Id:       "writer-github",
			SourceId: "github",
			TenantId: "writer",
			Config:   map[string]string{"token": "test", "sync_interval_seconds": value},
		}})
		if !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("Put(sync_interval_seconds=%q) error = %v, want ErrInvalidRequest", value, err)
		}
	}
	if store.putCount != 0 {
		t.Fatalf("PutSourceRuntime calls = %d, want 0", store.putCount)
	}
}

func TestPutKeepsProgressWhenOnlyLifecycleChanges(t *testing.T) {
	registry, err := newFixtureRegistry()
	if err != nil {
		t.Fatalf("newFixtureRegistry() error = %v", err)
	}
	stored := lifecycleTestRuntime()
	stored.Checkpoint = &cerebrov1.SourceCheckpoint{CursorOpaque: "1"}
	stored.NextCursor = &cerebrov1.SourceCursor{Opaque: "1"}
	stored.LastSyncedAt = timestamppb.Now()
	store := newLifecycleRuntimeStore(stored)
	service := New(registry, store, nil, nil)

	resp, err := service.Put(context.Background(), &cerebrov1.PutSourceRuntimeRequest{Runtime: &cerebrov1.SourceRuntime{
		Id:       "writer-github",
		SourceId: "github",
		Config:   map[string]string{"token": "test", "enabled": "false", "sync_interval_seconds": "3600"},
	}})
	if err != nil {
		t.Fatalf("Put() error = %v", err)
	}
	if resp.GetRuntime().GetNextCursor().GetOpaque() != "1" || resp.GetRuntime().GetCheckpoint().GetCursorOpaque() != "1" {
		t.Fatalf("Put() progress = cursor %#v checkpoint %#v, want preserved", resp.GetRuntime().GetNextCursor(), resp.GetRuntime().GetCheckpoint())
	}
}

func TestSyncConfigDigestIgnoresLifecycleKeys(t *testing.T) {
	base := lifecycleTestRuntime()
	paused := proto.Clone(base).(*cerebrov1.SourceRuntime)
	paused.Config["enabled"] = "false"
	paused.Config["sync_interval_seconds"] = "3600"
	if SyncConfigDigest(base) != SyncConfigDigest(paused) {
		t.Fatal("SyncConfigDigest() changed for lifecycle-only edits")
	}
	changed := proto.Clone(base).(*cerebrov1.SourceRuntime)
	changed.Config["org"] = "other"
	if SyncConfigDigest(base) == SyncConfigDigest(changed) {
		t.Fatal("SyncConfigDigest() ignored a source config change")
	}
}
