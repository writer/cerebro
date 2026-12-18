package bootstrap

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	cerebrov1 "github.com/writer/cerebro/gen/cerebro/v1"
	"github.com/writer/cerebro/internal/config"
	"github.com/writer/cerebro/internal/connectorcredentials"
	"github.com/writer/cerebro/internal/ports"
	"github.com/writer/cerebro/internal/sourcehealth"
	"github.com/writer/cerebro/internal/sourceretire"
)

type lifecycleTestStore struct {
	*connectorTestStore
	leased  bool
	deleted []string
}

func (s *lifecycleTestStore) UpdateSourceRuntimeLifecycle(_ context.Context, id string, update ports.SourceRuntimeLifecycleUpdate) (*cerebrov1.SourceRuntime, error) {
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

func (s *lifecycleTestStore) DeleteSourceRuntime(_ context.Context, id string) error {
	if _, ok := s.runtimes[id]; !ok {
		return ports.ErrSourceRuntimeNotFound
	}
	if s.leased {
		return ports.ErrSourceRuntimeLeased
	}
	delete(s.runtimes, id)
	s.deleted = append(s.deleted, id)
	return nil
}

func newLifecycleTestStore() *lifecycleTestStore {
	now := time.Now().UTC()
	return &lifecycleTestStore{connectorTestStore: &connectorTestStore{
		stubRuntimeStore: &stubRuntimeStore{
			runtimes: map[string]*cerebrov1.SourceRuntime{
				"writer-github": {Id: "writer-github", SourceId: "github", TenantId: "writer", Config: map[string]string{"token": "test"}},
				"writer-okta":   {Id: "writer-okta", SourceId: "okta", TenantId: "writer"},
			},
			findings: map[string]*ports.FindingRecord{
				"finding-open-1":  {ID: "finding-open-1", TenantID: "writer", RuntimeID: "writer-github", RuleID: "rule-1", Status: "open", LastObservedAt: now},
				"finding-open-2":  {ID: "finding-open-2", TenantID: "writer", RuntimeID: "writer-github", RuleID: "rule-1", Status: "open", LastObservedAt: now.Add(-time.Minute)},
				"finding-closed":  {ID: "finding-closed", TenantID: "writer", RuntimeID: "writer-github", RuleID: "rule-1", Status: "resolved", LastObservedAt: now},
				"finding-sibling": {ID: "finding-sibling", TenantID: "writer", RuntimeID: "writer-okta", RuleID: "rule-1", Status: "open", LastObservedAt: now},
			},
		},
		credentials: map[string]*ports.ConnectorCredentialRecord{
			"cred-active":  {ID: "cred-active", TenantID: "writer", SourceID: "github", RuntimeID: "writer-github", Status: connectorcredentials.StatusValid},
			"cred-revoked": {ID: "cred-revoked", TenantID: "writer", SourceID: "github", RuntimeID: "writer-github", Status: connectorcredentials.StatusRevoked},
			"cred-sibling": {ID: "cred-sibling", TenantID: "writer", SourceID: "okta", RuntimeID: "writer-okta", Status: connectorcredentials.StatusValid},
		},
	}}
}

func newLifecycleTestServer(t *testing.T, store *lifecycleTestStore) *httptest.Server {
	t.Helper()
	registry, err := newFixtureRegistry()
	if err != nil {
		t.Fatalf("newFixtureRegistry() error = %v", err)
	}
	app := New(config.Config{
		HTTPAddr:        "127.0.0.1:0",
		ShutdownTimeout: time.Second,
		ConnectorCredentials: config.ConnectorCredentialConfig{
			Key: "test-connector-vault-key",
		},
	}, Dependencies{StateStore: store}, registry)
	server := httptest.NewServer(app.Handler())
	t.Cleanup(server.Close)
	return server
}

func doLifecycleRequest(t *testing.T, server *httptest.Server, method, path, body string) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, server.URL+path, reader)
	if err != nil {
		t.Fatalf("NewRequest(%s %s) error = %v", method, path, err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s error = %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s body: %v", method, path, err)
	}
	return resp.StatusCode, payload
}

func TestPatchSourceRuntimeUpdatesLifecycle(t *testing.T) {
	store := newLifecycleTestStore()
	server := newLifecycleTestServer(t, store)

	status, body := doLifecycleRequest(t, server, http.MethodPatch, "/source-runtimes/writer-github", `{"enabled":false,"sync_interval_seconds":3600}`)
	if status != http.StatusOK {
		t.Fatalf("PATCH status = %d body = %s, want 200", status, body)
	}
	var payload struct {
		Runtime struct {
			Config map[string]string `json:"config"`
		} `json:"runtime"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode PATCH body: %v", err)
	}
	if payload.Runtime.Config["enabled"] != "false" || payload.Runtime.Config["sync_interval_seconds"] != "3600" {
		t.Fatalf("PATCH runtime config = %#v, want paused hourly", payload.Runtime.Config)
	}
	if payload.Runtime.Config["token"] == "test" {
		t.Fatal("PATCH response exposed a secret config value")
	}
	if !sourcehealth.RuntimeDisabled(store.runtimes["writer-github"]) {
		t.Fatal("stored runtime is not paused")
	}

	status, _ = doLifecycleRequest(t, server, http.MethodPatch, "/source-runtimes/writer-github", `{"enabled":true}`)
	if status != http.StatusOK || sourcehealth.RuntimeDisabled(store.runtimes["writer-github"]) {
		t.Fatalf("resume status = %d, disabled = %v, want 200 and resumed", status, sourcehealth.RuntimeDisabled(store.runtimes["writer-github"]))
	}

	for name, tt := range map[string]struct {
		path, body string
		want       int
	}{
		"unknown field":   {path: "/source-runtimes/writer-github", body: `{"config":{"token":"x"}}`, want: http.StatusBadRequest},
		"empty update":    {path: "/source-runtimes/writer-github", body: `{}`, want: http.StatusBadRequest},
		"interval floor":  {path: "/source-runtimes/writer-github", body: `{"sync_interval_seconds":60}`, want: http.StatusBadRequest},
		"missing runtime": {path: "/source-runtimes/missing", body: `{"enabled":false}`, want: http.StatusNotFound},
	} {
		if status, body := doLifecycleRequest(t, server, http.MethodPatch, tt.path, tt.body); status != tt.want {
			t.Fatalf("%s: PATCH status = %d body = %s, want %d", name, status, body, tt.want)
		}
	}
	if store.runtimes["writer-github"].GetConfig()["token"] != "test" {
		t.Fatal("rejected PATCH changed runtime config")
	}
}

func TestDeleteSourceRuntimeRetiresRuntime(t *testing.T) {
	store := newLifecycleTestStore()
	server := newLifecycleTestServer(t, store)

	status, body := doLifecycleRequest(t, server, http.MethodDelete, "/source-runtimes/writer-github", "")
	if status != http.StatusOK {
		t.Fatalf("DELETE status = %d body = %s, want 200", status, body)
	}
	var payload sourceretire.Result
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode DELETE body: %v", err)
	}
	if payload != (sourceretire.Result{RuntimeID: "writer-github", Deleted: true, CredentialsRevoked: 1, FindingsResolved: 2}) {
		t.Fatalf("DELETE payload = %+v, want 1 credential revoked and 2 findings resolved", payload)
	}
	if _, ok := store.runtimes["writer-github"]; ok {
		t.Fatal("runtime still stored after DELETE")
	}
	if got := store.credentials["cred-active"].Status; got != connectorcredentials.StatusRevoked {
		t.Fatalf("runtime credential status = %q, want revoked", got)
	}
	if got := store.credentials["cred-sibling"].Status; got != connectorcredentials.StatusValid {
		t.Fatalf("sibling credential status = %q, want untouched", got)
	}
	for _, id := range []string{"finding-open-1", "finding-open-2"} {
		if got := store.findings[id].Status; got != "resolved" {
			t.Fatalf("%s status = %q, want resolved", id, got)
		}
	}
	if got := store.findings["finding-sibling"].Status; got != "open" {
		t.Fatalf("sibling finding status = %q, want open", got)
	}
	if _, ok := store.runtimes["writer-okta"]; !ok {
		t.Fatal("DELETE removed a sibling runtime")
	}

	if status, _ := doLifecycleRequest(t, server, http.MethodDelete, "/source-runtimes/writer-github", ""); status != http.StatusNotFound {
		t.Fatalf("repeat DELETE status = %d, want 404", status)
	}
}

func TestDeleteSourceRuntimeConflictsWhileSyncHoldsLease(t *testing.T) {
	store := newLifecycleTestStore()
	store.leased = true
	server := newLifecycleTestServer(t, store)

	if status, body := doLifecycleRequest(t, server, http.MethodDelete, "/source-runtimes/writer-github", ""); status != http.StatusConflict {
		t.Fatalf("DELETE status = %d body = %s, want 409", status, body)
	}
	runtime, ok := store.runtimes["writer-github"]
	if !ok {
		t.Fatal("leased runtime was deleted")
	}
	if !sourcehealth.RuntimeDisabled(runtime) {
		t.Fatal("leased runtime was not paused, so a retry could race new syncs")
	}

	store.leased = false
	status, body := doLifecycleRequest(t, server, http.MethodDelete, "/source-runtimes/writer-github", "")
	if status != http.StatusOK {
		t.Fatalf("retry DELETE status = %d body = %s, want 200", status, body)
	}
	var payload sourceretire.Result
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode retry DELETE body: %v", err)
	}
	if !payload.Deleted || payload.CredentialsRevoked != 0 || payload.FindingsResolved != 0 {
		t.Fatalf("retry DELETE payload = %+v, want deleted with earlier work not repeated", payload)
	}
}

func TestSourceRuntimeLifecycleRoutesRequireSourceRuntimeWrite(t *testing.T) {
	connectorManager := authPrincipal{Roles: []string{roleCerebroConnectorManager}}
	sourceManager := authPrincipal{Roles: []string{roleCerebroSourceManager}}
	for _, method := range []string{http.MethodPatch, http.MethodDelete} {
		policy := httpRoutePolicyFor(method, "/source-runtimes/runtime-1")
		if policy.Scope != scopeSourceRuntimesWrite {
			t.Fatalf("%s /source-runtimes/{id} scope = %q, want %q", method, policy.Scope, scopeSourceRuntimesWrite)
		}
		if err := authorizePrincipalHTTPPolicy(connectorManager, policy); err == nil {
			t.Fatalf("connector manager authorized for %s /source-runtimes/{id}", method)
		}
		if err := authorizePrincipalHTTPPolicy(sourceManager, policy); err != nil {
			t.Fatalf("source manager rejected for %s /source-runtimes/{id}: %v", method, err)
		}
	}
}
