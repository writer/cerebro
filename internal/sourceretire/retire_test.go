package sourceretire

import (
	"context"
	"errors"
	"testing"

	cerebrov1 "github.com/writer/cerebro/gen/cerebro/v1"
	"github.com/writer/cerebro/internal/connectorcredentials"
	"github.com/writer/cerebro/internal/findings"
	"github.com/writer/cerebro/internal/ports"
	"github.com/writer/cerebro/internal/sourceruntime"
)

type fakeRuntimes struct {
	paused    bool
	deleteErr error
	deleted   bool
}

func (f *fakeRuntimes) UpdateLifecycle(_ context.Context, id string, update sourceruntime.LifecycleUpdate) (*cerebrov1.SourceRuntime, error) {
	if update.Enabled != nil && !*update.Enabled {
		f.paused = true
	}
	return &cerebrov1.SourceRuntime{Id: id, SourceId: "github", TenantId: "writer"}, nil
}

func (f *fakeRuntimes) Delete(context.Context, string) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	f.deleted = true
	return nil
}

type fakeFindings struct {
	open        map[string]bool
	conflictIDs map[string]bool
	stuck       bool
	listErr     error
}

func (f *fakeFindings) ListFindings(_ context.Context, request findings.ListRequest) (*findings.ListResult, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	result := &findings.ListResult{}
	for id, open := range f.open {
		if open {
			result.Findings = append(result.Findings, &ports.FindingRecord{ID: id, RuntimeID: request.RuntimeID, Status: "open"})
		}
	}
	return result, nil
}

func (f *fakeFindings) ResolveFindingWithOptions(_ context.Context, id string, _ string, _ findings.FindingStatusUpdateOptions) (*ports.FindingRecord, error) {
	if f.stuck {
		return nil, errors.New("store rejected update")
	}
	f.open[id] = false
	if f.conflictIDs[id] {
		return nil, ports.ErrFindingStatusPreconditionFailed
	}
	return &ports.FindingRecord{ID: id, Status: "resolved"}, nil
}

type fakeCredentials struct {
	records []*ports.ConnectorCredentialRecord
	revoked []string
}

func (f *fakeCredentials) List(context.Context, ports.ConnectorCredentialFilter) ([]*ports.ConnectorCredentialRecord, error) {
	return f.records, nil
}

func (f *fakeCredentials) Revoke(_ context.Context, request connectorcredentials.RevokeRequest) (*ports.ConnectorCredentialRecord, error) {
	f.revoked = append(f.revoked, request.CredentialID)
	return &ports.ConnectorCredentialRecord{ID: request.CredentialID, Status: connectorcredentials.StatusRevoked}, nil
}

func TestRetireCountsOnlyItsOwnChanges(t *testing.T) {
	runtimes := &fakeRuntimes{}
	credentials := &fakeCredentials{records: []*ports.ConnectorCredentialRecord{
		{ID: "active", Status: connectorcredentials.StatusValid},
		{ID: "already", Status: connectorcredentials.StatusRevoked},
		nil,
	}}
	found := &fakeFindings{open: map[string]bool{"f1": true, "f2": true}, conflictIDs: map[string]bool{"f2": true}}
	result, err := Retirer{Runtimes: runtimes, Credentials: credentials, Findings: found}.Retire(context.Background(), " runtime-1 ", "actor")
	if err != nil {
		t.Fatalf("Retire() error = %v", err)
	}
	if result != (Result{RuntimeID: "runtime-1", Deleted: true, CredentialsRevoked: 1, FindingsResolved: 1}) {
		t.Fatalf("Retire() = %+v, want one credential and one finding changed by this request", result)
	}
	if !runtimes.paused || !runtimes.deleted {
		t.Fatalf("runtime paused=%v deleted=%v, want both", runtimes.paused, runtimes.deleted)
	}
}

func TestRetireSkipsMissingStoresAndReportsFailedStep(t *testing.T) {
	result, err := Retirer{Runtimes: &fakeRuntimes{}, Findings: &fakeFindings{listErr: findings.ErrRuntimeUnavailable}}.Retire(context.Background(), "runtime-1", "")
	if err != nil || !result.Deleted {
		t.Fatalf("Retire(no stores) = %+v, %v, want deleted", result, err)
	}

	runtimes := &fakeRuntimes{deleteErr: ports.ErrSourceRuntimeLeased}
	_, err = Retirer{Runtimes: runtimes}.Retire(context.Background(), "runtime-1", "")
	var stepErr *StepError
	if !errors.As(err, &stepErr) || stepErr.Step != StepRuntime || !errors.Is(err, ports.ErrSourceRuntimeLeased) {
		t.Fatalf("Retire(leased) error = %v, want runtime step wrapping ErrSourceRuntimeLeased", err)
	}
	if !runtimes.paused {
		t.Fatal("Retire(leased) did not pause the runtime first")
	}

	_, err = Retirer{Runtimes: &fakeRuntimes{}, Findings: &fakeFindings{open: map[string]bool{"f1": true}, stuck: true}}.Retire(context.Background(), "runtime-1", "")
	if !errors.As(err, &stepErr) || stepErr.Step != StepFindings {
		t.Fatalf("Retire(stuck findings) error = %v, want findings step", err)
	}
}
