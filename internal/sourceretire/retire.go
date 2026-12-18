// Package sourceretire removes a source runtime while keeping what it already
// produced. Retiring pauses the runtime so no new sync starts, revokes its
// stored credentials, resolves its open findings, and deletes the runtime
// definition. Graph projections, claims, and evidence stay as history.
package sourceretire

import (
	"context"
	"errors"
	"fmt"
	"strings"

	cerebrov1 "github.com/writer/cerebro/gen/cerebro/v1"
	"github.com/writer/cerebro/internal/connectorcredentials"
	"github.com/writer/cerebro/internal/findings"
	"github.com/writer/cerebro/internal/ports"
	"github.com/writer/cerebro/internal/sourceruntime"
)

const (
	// FindingReason is the status reason recorded on resolved findings and
	// the detail recorded on revoked credentials.
	FindingReason = "Source runtime deleted"
	// FindingSource identifies the retire workflow in finding status history.
	FindingSource = "source_runtime_retire"
	// maxFindingPages bounds one retire request. A runtime with more open
	// findings than this returns an error and the caller retries.
	maxFindingPages = 200
)

// Step names the retire stage that failed, so callers can map errors from the
// owning service.
type Step string

const (
	StepRuntime     Step = "runtime"
	StepCredentials Step = "credentials"
	StepFindings    Step = "findings"
)

// StepError wraps a failure with the retire stage that produced it.
type StepError struct {
	Step Step
	Err  error
}

func (e *StepError) Error() string { return fmt.Sprintf("retire source runtime %s: %v", e.Step, e.Err) }

func (e *StepError) Unwrap() error { return e.Err }

// Runtimes is the runtime lifecycle surface the retire workflow needs.
type Runtimes interface {
	UpdateLifecycle(context.Context, string, sourceruntime.LifecycleUpdate) (*cerebrov1.SourceRuntime, error)
	Delete(context.Context, string) error
}

// Credentials lists and revokes stored connector credentials.
type Credentials interface {
	List(context.Context, ports.ConnectorCredentialFilter) ([]*ports.ConnectorCredentialRecord, error)
	Revoke(context.Context, connectorcredentials.RevokeRequest) (*ports.ConnectorCredentialRecord, error)
}

// Findings lists and resolves findings.
type Findings interface {
	ListFindings(context.Context, findings.ListRequest) (*findings.ListResult, error)
	ResolveFindingWithOptions(context.Context, string, string, findings.FindingStatusUpdateOptions) (*ports.FindingRecord, error)
}

// Result reports what one retire request changed.
type Result struct {
	RuntimeID          string `json:"runtime_id"`
	Deleted            bool   `json:"deleted"`
	CredentialsRevoked int    `json:"credentials_revoked"`
	FindingsResolved   int    `json:"findings_resolved"`
}

// Retirer runs the retire workflow. Credentials and Findings may be nil when
// the deployment has no credential vault or findings store.
type Retirer struct {
	Runtimes    Runtimes
	Credentials Credentials
	Findings    Findings
}

// Retire retires one runtime. Every step is safe to repeat: if a step fails,
// the runtime stays paused and a retry finishes the remaining work.
// Deleting fails with ports.ErrSourceRuntimeLeased while a sync holds the
// lease.
func (r Retirer) Retire(ctx context.Context, runtimeID string, actor string) (Result, error) {
	runtimeID = strings.TrimSpace(runtimeID)
	result := Result{RuntimeID: runtimeID}
	if r.Runtimes == nil {
		return result, &StepError{Step: StepRuntime, Err: sourceruntime.ErrRuntimeUnavailable}
	}
	disabled := false
	runtime, err := r.Runtimes.UpdateLifecycle(ctx, runtimeID, sourceruntime.LifecycleUpdate{Enabled: &disabled})
	if err != nil {
		return result, &StepError{Step: StepRuntime, Err: err}
	}
	if result.CredentialsRevoked, err = r.revokeCredentials(ctx, runtime, actor); err != nil {
		return result, &StepError{Step: StepCredentials, Err: err}
	}
	if result.FindingsResolved, err = r.resolveFindings(ctx, runtimeID); err != nil {
		return result, &StepError{Step: StepFindings, Err: err}
	}
	if err := r.Runtimes.Delete(ctx, runtimeID); err != nil {
		return result, &StepError{Step: StepRuntime, Err: err}
	}
	result.Deleted = true
	return result, nil
}

func (r Retirer) revokeCredentials(ctx context.Context, runtime *cerebrov1.SourceRuntime, actor string) (int, error) {
	if r.Credentials == nil || runtime == nil {
		return 0, nil
	}
	records, err := r.Credentials.List(ctx, ports.ConnectorCredentialFilter{
		TenantID:  strings.TrimSpace(runtime.GetTenantId()),
		SourceID:  strings.TrimSpace(runtime.GetSourceId()),
		RuntimeID: strings.TrimSpace(runtime.GetId()),
	})
	if err != nil {
		return 0, err
	}
	revoked := 0
	for _, record := range records {
		if record == nil || strings.TrimSpace(record.Status) == connectorcredentials.StatusRevoked {
			continue
		}
		if _, err := r.Credentials.Revoke(ctx, connectorcredentials.RevokeRequest{
			CredentialID: record.ID,
			TenantID:     record.TenantID,
			SourceID:     record.SourceID,
			RuntimeID:    record.RuntimeID,
			Actor:        actor,
			Detail:       FindingReason,
		}); err != nil {
			return revoked, err
		}
		revoked++
	}
	return revoked, nil
}

func (r Retirer) resolveFindings(ctx context.Context, runtimeID string) (int, error) {
	if r.Findings == nil {
		return 0, nil
	}
	resolved := 0
	for range maxFindingPages {
		page, err := r.Findings.ListFindings(ctx, findings.ListRequest{RuntimeID: runtimeID, Status: "open"})
		if errors.Is(err, findings.ErrRuntimeUnavailable) {
			return resolved, nil
		}
		if err != nil {
			return resolved, err
		}
		if page == nil || len(page.Findings) == 0 {
			return resolved, nil
		}
		progressed := false
		for _, finding := range page.Findings {
			if finding == nil {
				continue
			}
			_, err := r.Findings.ResolveFindingWithOptions(ctx, finding.ID, FindingReason, findings.FindingStatusUpdateOptions{
				ExpectedStatus: "open",
				Source:         FindingSource,
			})
			switch {
			case err == nil:
				resolved++
				progressed = true
			case errors.Is(err, ports.ErrFindingStatusPreconditionFailed):
				// Another writer changed the finding; it is no longer open.
				progressed = true
			default:
				return resolved, err
			}
		}
		if !progressed {
			return resolved, fmt.Errorf("open findings for source runtime %q could not be resolved", runtimeID)
		}
	}
	return resolved, fmt.Errorf("source runtime %q has more open findings than one request can resolve; retry the delete", runtimeID)
}
