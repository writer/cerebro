package graphquery

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/writer/cerebro/internal/attackpath"
)

type AttackPathRequest = attackpath.Request
type AttackPathResult = attackpath.Result
type AttackPathFilters = attackpath.Filters
type AttackPathCounts = attackpath.Counts
type AttackPath = attackpath.Path
type AttackPathEdge = attackpath.Edge
type AttackPathPivots = attackpath.Pivots
type AttackPathPivotSummary = attackpath.PivotSummary
type AttackPathExplanation = attackpath.Explanation

func (s *Service) GetAttackPaths(ctx context.Context, request AttackPathRequest) (*AttackPathResult, error) {
	if s == nil || s.attackPaths == nil {
		return nil, ErrRuntimeUnavailable
	}
	tenantID := strings.TrimSpace(request.TenantID)
	if tenantID == "" {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrInvalidRequest)
	}
	request.TenantID = tenantID
	result, err := attackpath.New(s.attackPaths).Traverse(ctx, request)
	return result, attackPathError(err)
}

// GetAttackPathPivots counts attack paths by vulnerability, package, account,
// principal, and entry type over a bounded sample.
func (s *Service) GetAttackPathPivots(ctx context.Context, request AttackPathRequest) (*AttackPathPivotSummary, error) {
	if s == nil || s.attackPaths == nil {
		return nil, ErrRuntimeUnavailable
	}
	tenantID := strings.TrimSpace(request.TenantID)
	if tenantID == "" {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrInvalidRequest)
	}
	request.TenantID = tenantID
	result, err := attackpath.New(s.attackPaths).Summarize(ctx, request)
	return result, attackPathError(err)
}

// ExplainAttackPaths explains the highest-risk attack paths for one pivot.
func (s *Service) ExplainAttackPaths(ctx context.Context, request AttackPathRequest) (*AttackPathExplanation, error) {
	if s == nil || s.attackPaths == nil {
		return nil, ErrRuntimeUnavailable
	}
	tenantID := strings.TrimSpace(request.TenantID)
	if tenantID == "" {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrInvalidRequest)
	}
	request.TenantID = tenantID
	result, err := attackpath.New(s.attackPaths).Explain(ctx, request)
	return result, attackPathError(err)
}

// attackPathError maps engine errors onto graph query errors so HTTP and MCP
// callers report invalid pivots as bad requests.
func attackPathError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, attackpath.ErrInvalidRequest):
		return fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	case errors.Is(err, attackpath.ErrRuntimeUnavailable):
		return fmt.Errorf("%w: %w", ErrRuntimeUnavailable, err)
	default:
		return err
	}
}
