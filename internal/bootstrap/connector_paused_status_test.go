package bootstrap

import (
	"testing"

	"github.com/writer/cerebro/internal/sourcecertification"
)

func TestApplyConnectorRuntimeCountTreatsAllDisabledAsPaused(t *testing.T) {
	for name, tt := range map[string]struct {
		count       sourcecertification.RuntimeCount
		wantStatus  string
		wantPaused  int
		wantAttend  int
		wantHealthy int
	}{
		"all paused":              {count: sourcecertification.RuntimeCount{Total: 2, Disabled: 2}, wantStatus: "paused", wantPaused: 2},
		"healthy and paused":      {count: sourcecertification.RuntimeCount{Total: 2, Healthy: 1, Disabled: 1}, wantStatus: "connected", wantPaused: 1, wantHealthy: 1},
		"failing and paused":      {count: sourcecertification.RuntimeCount{Total: 2, Disabled: 1}, wantStatus: "needs_attention", wantPaused: 1, wantAttend: 1},
		"mixed active and paused": {count: sourcecertification.RuntimeCount{Total: 3, Healthy: 1, Disabled: 1}, wantStatus: "degraded", wantPaused: 1, wantAttend: 1, wantHealthy: 1},
	} {
		state := connectorCatalogRuntimeState{Status: "available"}
		applyConnectorRuntimeCount(&state, tt.count, true)
		if state.Status != tt.wantStatus || state.PausedRuntimes != tt.wantPaused || state.NeedsAttentionRuntimes != tt.wantAttend || state.HealthyRuntimes != tt.wantHealthy {
			t.Fatalf("%s: state = %+v, want status %s paused %d attention %d healthy %d", name, state, tt.wantStatus, tt.wantPaused, tt.wantAttend, tt.wantHealthy)
		}
	}
	state := connectorCatalogRuntimeState{Status: "available"}
	applyConnectorRuntimeCount(&state, sourcecertification.RuntimeCount{Total: 1, Disabled: 1}, false)
	if state.Status != "available" || state.PausedRuntimes != 1 {
		t.Fatalf("status-preserving apply = %+v, want status unchanged with one paused runtime", state)
	}
	applyConnectorRuntimeCount(&state, sourcecertification.RuntimeCount{}, true)
	if state.Status != "available" {
		t.Fatalf("empty count changed status to %q", state.Status)
	}
}

func TestConnectorOperationsSummaryExcludesPausedConnections(t *testing.T) {
	paused := sourceRuntimeHealthRecord{RuntimeID: "paused", SourceID: "github", Status: "failing", EnabledState: "disabled"}
	healthy := sourceRuntimeHealthRecord{RuntimeID: "healthy", SourceID: "github", Status: "healthy", EnabledState: "enabled"}

	summary := connectorOperationsSummaryFromHealth(connectorCatalogEntry{}, []sourceRuntimeHealthRecord{paused})
	if summary.Status != "paused" || summary.PausedConnections != 1 || summary.NeedsAttention != 0 {
		t.Fatalf("all-paused summary = %+v, want paused with no attention", summary)
	}
	summary = connectorOperationsSummaryFromHealth(connectorCatalogEntry{}, []sourceRuntimeHealthRecord{paused, healthy})
	if summary.Status == "bad" || summary.Status == "paused" || summary.PausedConnections != 1 || summary.TotalConnections != 2 {
		t.Fatalf("mixed summary = %+v, want the paused failing runtime ignored", summary)
	}
	if got := connectorConnectionReadiness(paused); got != "paused" {
		t.Fatalf("connectorConnectionReadiness(paused) = %q, want paused", got)
	}
	if got := connectorConnectionNextAction("paused", paused); got != "resume_connection" {
		t.Fatalf("connectorConnectionNextAction(paused) = %q, want resume_connection", got)
	}
}

func TestSourceRuntimeHealthSummariesCountDisabledSeparately(t *testing.T) {
	summaries := sourceRuntimeHealthSummaries([]sourceRuntimeHealthRecord{
		{RuntimeID: "a", SourceID: "github", Status: "healthy", EnabledState: "enabled"},
		{RuntimeID: "b", SourceID: "github", Status: "failing", EnabledState: "disabled"},
		{RuntimeID: "c", SourceID: "github", Status: "stale", EnabledState: "enabled"},
	})
	if len(summaries) != 1 {
		t.Fatalf("summaries = %#v, want one source", summaries)
	}
	summary := summaries[0]
	if summary.Total != 3 || summary.Healthy != 1 || summary.Disabled != 1 || summary.Failing != 0 || summary.Stale != 1 {
		t.Fatalf("summary = %+v, want total 3 healthy 1 disabled 1 stale 1 failing 0", summary)
	}
}
