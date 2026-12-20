package bootstrap

import (
	"net/http"
	"strings"

	"github.com/writer/cerebro/internal/agentplatform"
	"github.com/writer/cerebro/internal/config"
	"github.com/writer/cerebro/internal/deviceauth"
)

const (
	apiCapabilityTokenResource = "cerebro-api"
	mcpCapabilityTokenResource = "cerebro-mcp"
)

type httpAuthRoutePolicy struct {
	Method    string
	Exact     string
	Prefix    string
	Contains  string
	Suffix    string
	Scope     string
	Static    bool
	AdminOnly bool
}

var httpAuthRoutePolicies = []httpAuthRoutePolicy{
	{Method: http.MethodPost, Exact: agentplatform.A2AJSONRPCPath, Static: true, AdminOnly: true},
	{Method: http.MethodGet, Exact: agentContextPath, Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/api/v1/agent-platform/contract", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: agentplatform.AgentServiceLifecycleContractPath, Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/api/v1/agent-platform/capabilities", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/api/v1/agent-platform/security-control-plane", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/api/v1/agent-platform/missions/contract", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: agentplatform.EventSubscriptionContractPath, Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: agentplatform.IdempotencyContractPath, Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/api/v1/agent-platform/capability-decisions", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/api/v1/agent-platform/preflight", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/api/v1/agent-platform/evidence-packets", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/api/v1/agent-platform/claims/verify", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/api/v1/agent-platform/graph/reason", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/api/v1/platform/decision-packets", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Prefix: "/api/v1/platform/decision-packets/", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodPost, Prefix: "/api/v1/agent/tasks/findings/", Suffix: "/explain", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Prefix: "/api/v1/agent/tasks/findings/", Suffix: "/triage", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Prefix: "/api/v1/agent/tasks/findings/", Suffix: "/audit-packet", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Prefix: "/api/v1/agent/tasks/source-runtimes/", Suffix: "/retry", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Prefix: "/api/v1/agent/tasks/reports/", Suffix: "/run", Scope: scopeCosmoSecurityRead, Static: true},
	{Exact: "/api/v1/mcp", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/metrics", Static: true, AdminOnly: true},
	{Method: http.MethodPost, Prefix: "/platform/append-log/dead-letters/", Suffix: "/force-purge", Static: true, AdminOnly: true},
	{Method: http.MethodPost, Prefix: "/reports/", Suffix: "/runs", Scope: scopeReportsRun, Static: true},
	{Method: http.MethodPost, Exact: "/platform/knowledge/decisions", Scope: scopeKnowledgeWrite, Static: true},
	{Method: http.MethodPost, Exact: "/platform/knowledge/actions", Scope: scopeKnowledgeWrite, Static: true},
	{Method: http.MethodPost, Exact: "/platform/knowledge/actions/recommendation", Scope: scopeKnowledgeWrite, Static: true},
	{Method: http.MethodPost, Exact: "/platform/knowledge/outcomes", Scope: scopeKnowledgeWrite, Static: true},
	{Method: http.MethodPost, Exact: "/platform/workflow/replay", Scope: scopeWorkflowReplay, Static: true},
	{Method: http.MethodGet, Exact: "/platform/audit-events", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/sources", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodGet, Prefix: "/sources/", Scope: scopeSourcesPreview, Static: true},
	{Method: http.MethodGet, Exact: "/credential-stores", Scope: scopeConnectorCredentialsRead, Static: true},
	{Method: http.MethodGet, Prefix: "/credential-stores/", Scope: scopeConnectorCredentialsRead, Static: true},
	{Method: http.MethodGet, Exact: "/connectors", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/connectors/coverage", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/connectors/credential-key", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/connector-definitions", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/connector-definitions", Scope: scopeConnectorDefinitionsWrite, Static: true},
	{Method: http.MethodPost, Exact: "/connector-definitions/plan", Scope: scopeConnectorDefinitionsWrite, Static: true},
	{Method: http.MethodPost, Exact: "/connector-definitions/preview", Scope: scopeConnectorDefinitionsWrite, Static: true},
	{Method: http.MethodPost, Exact: "/connector-definitions/validate", Scope: scopeConnectorDefinitionsWrite, Static: true},
	{Method: http.MethodGet, Prefix: "/connector-definitions/", Suffix: "/promotion-plan", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Prefix: "/connector-definitions/", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPut, Prefix: "/connector-definitions/", Scope: scopeConnectorDefinitionsWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/connector-definitions/", Suffix: "/promote", Scope: scopeConnectorDefinitionsWrite, Static: true},
	{Method: http.MethodGet, Prefix: "/connectors/", Suffix: "/activity", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Prefix: "/connectors/", Suffix: "/credentials", Scope: scopeConnectorCredentialsRead, Static: true},
	{Method: http.MethodGet, Prefix: "/connectors/", Contains: "/credentials/", Scope: scopeConnectorCredentialsRead, Static: true},
	{Method: http.MethodGet, Prefix: "/connectors/", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Prefix: "/connectors/", Suffix: "/credentials", Scope: scopeConnectorCredentialsWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/connectors/", Suffix: "/rotate", Scope: scopeConnectorCredentialsWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/connectors/", Suffix: "/revoke", Scope: scopeConnectorCredentialsWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/connectors/", Suffix: "/preflight", Scope: scopeConnectorsWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/connectors/", Suffix: "/connections", Scope: scopeConnectorsWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/connectors/", Suffix: "/deposits", Scope: scopeConnectorsWrite, Static: true},
	{Method: http.MethodGet, Exact: "/reports", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodGet, Exact: "/policy-candidates", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Prefix: "/policy-candidates/", Suffix: "/evaluation-datasets", Scope: scopePolicyEvaluationDatasetsRead},
	{Method: http.MethodGet, Prefix: "/policy-candidates/", Suffix: "/experiments", Scope: scopePolicyCandidatesWrite},
	{Method: http.MethodGet, Prefix: "/policy-candidates/", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodPost, Exact: "/policy-candidates", Scope: scopePolicyCandidatesWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/policy-candidates/", Suffix: "/evaluation-datasets", Scope: scopePolicyCandidatesWrite},
	{Method: http.MethodPost, Prefix: "/policy-candidates/", Suffix: "/experiments", Scope: scopePolicyCandidatesWrite},
	{Method: http.MethodPost, Prefix: "/policy-candidates/", Suffix: "/prove", Scope: scopePolicyCandidatesWrite},
	{Method: http.MethodPost, Prefix: "/policy-candidates/", Suffix: "/shadow", Scope: scopePolicyCandidatesWrite},
	{Method: http.MethodGet, Prefix: "/policy-evaluation-datasets/", Scope: scopePolicyEvaluationDatasetsRead},
	{Method: http.MethodPost, Prefix: "/policy-evaluation-datasets/", Suffix: "/revisions", Scope: scopePolicyCandidatesWrite},
	{Method: http.MethodGet, Prefix: "/policy-experiments/", Suffix: "/observations", Scope: scopePolicyCandidatesWrite},
	{Method: http.MethodGet, Prefix: "/policy-experiments/", Scope: scopePolicyCandidatesWrite},
	{Method: http.MethodPost, Prefix: "/policy-experiments/", Suffix: "/run", Scope: scopePolicyCandidatesWrite},
	{Method: http.MethodGet, Exact: "/finding-rules", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodGet, Exact: "/finding-rules/catalog", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Prefix: "/finding-rules/catalog/", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodPost, Exact: "/finding-rules/validate", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/finding-rules/test", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPut, Prefix: "/finding-rules/custom/", Scope: scopeFindingLifecycleWrite},
	{Method: http.MethodDelete, Prefix: "/finding-rules/custom/", Scope: scopeFindingLifecycleWrite},
	{Method: http.MethodGet, Exact: "/endpoint-vulnerability-findings", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodGet, Exact: "/source-runtimes", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodGet, Prefix: "/source-runtimes/", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodGet, Prefix: "/findings/", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodPost, Prefix: "/findings/", Suffix: "/resolve", Scope: scopeFindingLifecycleWrite},
	{Method: http.MethodPost, Prefix: "/findings/", Suffix: "/suppress", Scope: scopeFindingLifecycleWrite},
	{Method: http.MethodPut, Prefix: "/findings/", Suffix: "/assign", Scope: scopeFindingLifecycleWrite},
	{Method: http.MethodPut, Prefix: "/findings/", Suffix: "/due", Scope: scopeFindingLifecycleWrite},
	{Method: http.MethodPost, Prefix: "/findings/", Suffix: "/notes", Scope: scopeFindingLifecycleWrite},
	{Method: http.MethodPost, Prefix: "/findings/", Suffix: "/tickets", Scope: scopeFindingLifecycleWrite},
	{Method: http.MethodPost, Prefix: "/findings/", Suffix: "/external-refs", Scope: scopeFindingLifecycleWrite},
	{Method: http.MethodGet, Prefix: "/finding-candidates/", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodPost, Prefix: "/finding-candidates/", Suffix: "/promote", Scope: scopeFindingCandidatePromote},
	{Method: http.MethodPost, Prefix: "/finding-candidates/", Suffix: "/reject", Scope: scopeFindingCandidatePromote},
	{Method: http.MethodGet, Prefix: "/finding-evaluation-runs/", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodGet, Prefix: "/finding-evidence/", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodPost, Exact: "/grc/assessment-plans", Scope: scopeGRCInventoryWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/grc/assessment-plans/", Suffix: "/publish", Scope: scopeGRCInventoryWrite},
	{Method: http.MethodPost, Exact: "/grc/assessment-runs", Scope: scopeGRCInventoryWrite, Static: true},
	{Method: http.MethodPost, Exact: "/grc/assurance-decisions", Scope: scopeGRCInventoryWrite, Static: true},
	{Method: http.MethodPost, Exact: "/grc/assessment-snapshots", Scope: scopeGRCInventoryWrite, Static: true},
	{Method: http.MethodPost, Exact: "/grc/compliance-monitors", Scope: scopeGRCInventoryWrite, Static: true},
	{Method: http.MethodPut, Prefix: "/grc/compliance-monitors/", Scope: scopeGRCInventoryWrite},
	{Method: http.MethodPost, Prefix: "/grc/evidence-artifacts/", Suffix: "/versions", Scope: scopeGRCInventoryWrite},
	{Method: http.MethodPost, Exact: "/grc/evidence-claims", Scope: scopeGRCInventoryWrite, Static: true},
	{Method: http.MethodPost, Exact: "/grc/evidence-claims/compatibility", Scope: scopeGRCInventoryWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/grc/evidence-claims/", Scope: scopeGRCInventoryWrite},
	{Method: http.MethodPost, Exact: "/grc/dashboards", Scope: scopeDashboardsWrite, Static: true},
	{Method: http.MethodPatch, Prefix: "/grc/dashboards/", Scope: scopeDashboardsWrite},
	{Method: http.MethodDelete, Prefix: "/grc/dashboards/", Scope: scopeDashboardsWrite},
	{Method: http.MethodPost, Prefix: "/grc/dashboards/", Suffix: "/clone", Scope: scopeDashboardsWrite},
	{Method: http.MethodGet, Exact: "/grc/risk-scoring-config", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Prefix: "/grc/", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodPost, Exact: "/grc/work-items", Scope: scopeFindingLifecycleWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/grc/work-items/", Suffix: "/commands", Scope: scopeFindingLifecycleWrite},
	{Method: http.MethodPost, Exact: "/grc/remediation-plans", Scope: scopeFindingLifecycleWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/grc/remediation-plans/", Suffix: "/commands", Scope: scopeFindingLifecycleWrite},
	{Method: http.MethodPost, Exact: "/grc/ask", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/grc/query", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPut, Exact: "/grc/risk-scoring-config", Scope: scopeRiskScoringWrite, Static: true},
	{Method: http.MethodPut, Exact: "/grc/framework-settings", Scope: scopeGRCInventoryWrite, Static: true},
	{Method: http.MethodDelete, Exact: "/grc/risk-scoring-config", Scope: scopeRiskScoringWrite, Static: true},
	{Method: http.MethodPut, Exact: "/grc/asset-risk-model", Scope: scopeRiskScoringWrite, Static: true},
	{Method: http.MethodDelete, Exact: "/grc/asset-risk-model", Scope: scopeRiskScoringWrite, Static: true},
	{Method: http.MethodPost, Exact: "/grc/control-packets", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/grc/control-packets/export", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/grc/audit-packets", Scope: scopeGRCInventoryWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/grc/control-packs", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/grc/evidence-packets", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/grc/questionnaire-runs", Scope: scopeGRCInventoryWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/grc/questionnaire-runs/", Suffix: "/process", Scope: scopeGRCInventoryWrite},
	{Method: http.MethodPost, Prefix: "/grc/questionnaire-runs/", Suffix: "/assignments", Scope: scopeGRCInventoryWrite},
	{Method: http.MethodPost, Prefix: "/grc/questionnaire-runs/", Suffix: "/questions", Scope: scopeGRCInventoryWrite},
	{Method: http.MethodPost, Prefix: "/grc/questionnaire-runs/", Suffix: "/vendor-link", Scope: scopeGRCInventoryWrite},
	{Method: http.MethodPost, Prefix: "/grc/questionnaire-runs/", Suffix: "/decisions", Scope: scopeGRCInventoryWrite},
	{Method: http.MethodPost, Prefix: "/grc/questionnaire-runs/", Suffix: "/comments", Scope: scopeGRCInventoryWrite},
	{Method: http.MethodPost, Exact: "/grc/policy-lifecycle/actions", Scope: scopeGRCPolicyLifecycleWrite, Static: true},
	{Method: http.MethodPost, Exact: "/grc/policy-lifecycle/uploads", Scope: scopeGRCPolicyLifecycleWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/grc/policy-lifecycle/uploads/", Suffix: "/replay", Scope: scopeGRCPolicyLifecycleWrite},
	{Method: http.MethodPost, Exact: "/grc/findings/triage", Scope: scopeFindingLifecycleWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/grc/findings/", Suffix: "/security-lifecycle/reconcile", Scope: scopeFindingLifecycleWrite},
	{Method: http.MethodPost, Exact: "/grc/inventory/resource-scope", Scope: scopeGRCInventoryWrite, Static: true},
	{Method: http.MethodPost, Exact: "/grc/inventory/accountability", Scope: scopeGRCInventoryWrite, Static: true},
	{Method: http.MethodPost, Exact: "/grc/inventory/asset-reports", Scope: scopeGRCInventoryWrite, Static: true},
	{Method: http.MethodPatch, Prefix: "/grc/inventory/asset-reports/", Suffix: "/triage", Scope: scopeGRCInventoryWrite},
	{Method: http.MethodPost, Exact: "/grc/vendors", Scope: scopeGRCInventoryWrite, Static: true},
	{Method: http.MethodPost, Exact: "/grc/vendors/uploads", Scope: scopeGRCInventoryWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/grc/vendors/uploads/", Suffix: "/replay", Scope: scopeGRCInventoryWrite},
	{Method: http.MethodPost, Prefix: "/grc/vendor-discoveries/", Suffix: "/decision", Scope: scopeGRCInventoryWrite},
	{Method: http.MethodGet, Exact: "/platform/runtime-freshness", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/platform/graph/actions", Scope: scopeGraphActionsWrite, Static: true},
	{Method: http.MethodPost, Exact: "/platform/graph/actions/reconcile", Scope: scopeGraphActionsWrite, Static: true},
	{Method: http.MethodGet, Exact: "/platform/graph/impact/package", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/platform/graph/impact/asset", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Prefix: "/platform/graph/impact/", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodGet, Exact: "/platform/graph/attack-paths", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/platform/graph/attack-paths/pivots", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/platform/graph/attack-paths/explain", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/platform/graph/risk-paths", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/platform/graph/person-access-paths", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/platform/graph/effective-access-paths", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/platform/graph/aws-public-endpoint-insights", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/platform/graph/crown-jewel-rankings", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/platform/graph/ingest-health", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/platform/graph/ingest-runs", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Prefix: "/platform/graph/ingest-runs/", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodGet, Prefix: "/platform/endpoints/", Suffix: "/vulnerability-findings", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodGet, Exact: "/report-runs", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Prefix: "/report-runs/", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodGet, Exact: "/report-schedules", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/report-schedules", Scope: scopeReportsRun, Static: true},
	{Method: http.MethodPatch, Prefix: "/report-schedules/", Scope: scopeReportsRun},
	{Method: http.MethodDelete, Prefix: "/report-schedules/", Scope: scopeReportsRun},
	{Method: http.MethodGet, Exact: "/vulnerabilities", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Prefix: "/vulnerabilities/", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodPost, Exact: "/vulnerabilities/preview", Scope: scopeVulnerabilitiesWrite, Static: true},
	{Method: http.MethodPost, Exact: "/vulnerabilities/profiles", Scope: scopeVulnerabilitiesWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/vulnerabilities/profiles/", Suffix: "/ingest", Scope: scopeVulnerabilitiesIngest},
	{Method: http.MethodPost, Prefix: "/vulnerabilities/profiles/", Scope: scopeVulnerabilitiesWrite},
	{Method: http.MethodPatch, Prefix: "/vulnerabilities/profiles/", Scope: scopeVulnerabilitiesWrite},
	{Method: http.MethodDelete, Prefix: "/vulnerabilities/profiles/", Scope: scopeVulnerabilitiesWrite},
	{Method: http.MethodGet, Exact: "/ask-queries", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/ask-queries", Scope: scopeAskQueriesWrite, Static: true},
	{Method: http.MethodPatch, Prefix: "/ask-queries/", Scope: scopeAskQueriesWrite},
	{Method: http.MethodDelete, Prefix: "/ask-queries/", Scope: scopeAskQueriesWrite},
	{Method: http.MethodPost, Exact: "/platform/identity/sessions", Scope: scopeIdentitySSOService, Static: true},
	{Method: http.MethodGet, Prefix: "/platform/identity/sessions/", Scope: scopeIdentitySSOService},
	{Method: http.MethodDelete, Prefix: "/platform/identity/sessions/", Scope: scopeIdentitySSOService},
	{Method: http.MethodGet, Exact: "/platform/identity/directory/users/lookup", Scope: scopeIdentitySSOService, Static: true},
	{Method: http.MethodPost, Exact: "/platform/identity/directory/users/jit", Scope: scopeIdentitySSOService, Static: true},
	{Method: http.MethodPost, Prefix: "/platform/identity/sso/connections/", Suffix: "/test-result", Scope: scopeIdentitySSOService},
	{Method: http.MethodPost, Exact: "/platform/identity/saml/assertions", Scope: scopeIdentitySSOService, Static: true},
	{Method: http.MethodGet, Prefix: "/platform/identity/", Scope: scopeIdentitySSORead},
	{Method: http.MethodPost, Prefix: "/platform/identity/", Scope: scopeIdentitySSOWrite},
	{Method: http.MethodPut, Prefix: "/platform/identity/", Scope: scopeIdentitySSOWrite},
	{Method: http.MethodPatch, Prefix: "/platform/identity/", Scope: scopeIdentitySSOWrite},
	{Method: http.MethodDelete, Prefix: "/platform/identity/", Scope: scopeIdentitySSOWrite},
	{Method: http.MethodGet, Exact: "/identity/orgs", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/identity/users", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/user/preferences", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPut, Exact: "/user/preferences", Scope: scopeUserPreferencesWrite, Static: true},
	{Method: http.MethodPost, Exact: "/platform/jobs", Scope: scopeJobsWrite, Static: true},
	{Method: http.MethodGet, Exact: "/platform/jobs", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Prefix: "/platform/jobs/", Scope: scopeCosmoSecurityRead},
	{Method: http.MethodPost, Prefix: "/platform/jobs/", Suffix: "/cancel", Scope: scopeJobsWrite, Static: true},
	{Method: http.MethodGet, Exact: "/platform/runtime-response/capabilities", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodGet, Exact: "/platform/runtime-response/blocklist", Scope: scopeCosmoSecurityRead, Static: true},
	{Method: http.MethodPost, Exact: "/platform/runtime-response/actions", Scope: scopeRuntimeResponseWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/platform/runtime-response/blocklist/", Suffix: "/revoke", Scope: scopeRuntimeResponseWrite},
	{Method: http.MethodPut, Prefix: "/source-runtimes/", Scope: scopeSourceRuntimesWrite, Static: true},
	{Method: http.MethodPatch, Prefix: "/source-runtimes/", Scope: scopeSourceRuntimesWrite, Static: true},
	{Method: http.MethodDelete, Prefix: "/source-runtimes/", Scope: scopeSourceRuntimesWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/source-runtimes/", Suffix: "/sync", Scope: scopeSourceRuntimesWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/source-runtimes/", Suffix: "/graph-ingest-runs", Scope: scopeSourceRuntimesWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/source-runtimes/", Suffix: "/claims", Scope: scopeSourceRuntimesWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/source-runtimes/", Suffix: "/finding-candidates/evaluate", Scope: scopeSourceRuntimesWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/source-runtimes/", Suffix: "/finding-rules/evaluate", Scope: scopeSourceRuntimesWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/source-runtimes/", Suffix: "/findings/evaluate", Scope: scopeSourceRuntimesWrite, Static: true},
	{Method: http.MethodPost, Exact: "/platform/devices/enroll", Scope: deviceauth.ScopeDevicesEnroll, Static: true},
	{Method: http.MethodPost, Exact: "/platform/devices/token", Scope: deviceauth.ScopeDevicesToken, Static: true},
	{Method: http.MethodPost, Exact: "/platform/devices/bootstrap-tokens", Scope: deviceauth.ScopeDevicesBootstrapWrite, Static: true},
	{Method: http.MethodPost, Prefix: "/platform/devices/", Suffix: "/revoke", Scope: deviceauth.ScopeDevicesRevoke},
	{Method: http.MethodGet, Exact: "/platform/devices", Scope: deviceauth.ScopeDevicesRead, Static: true},
	{Method: http.MethodGet, Prefix: "/platform/devices/", Scope: deviceauth.ScopeDevicesRead},
	{Method: http.MethodPost, Exact: "/platform/telemetry/ingest", Scope: deviceauth.ScopeTelemetryIngest, Static: true},
	{Method: http.MethodGet, Exact: "/.well-known/device-jwks.json", Static: true},
}

func httpRoutePolicyForRequest(r *http.Request) httpAuthRoutePolicy {
	if r == nil || r.URL == nil {
		return httpAuthRoutePolicy{}
	}
	return httpRoutePolicyFor(r.Method, r.URL.Path)
}

func httpRoutePolicyFor(method string, path string) httpAuthRoutePolicy {
	method = strings.ToUpper(strings.TrimSpace(method))
	path = strings.TrimSpace(path)
	for _, policy := range httpAuthRoutePolicies {
		if policy.Method != "" && policy.Method != method {
			continue
		}
		if !routePolicyPathMatches(policy, path) {
			continue
		}
		return policy
	}
	return httpAuthRoutePolicy{}
}

func routePolicyPathMatches(policy httpAuthRoutePolicy, path string) bool {
	if policy.Exact != "" && path != policy.Exact {
		return false
	}
	if policy.Prefix != "" && !strings.HasPrefix(path, policy.Prefix) {
		return false
	}
	if policy.Contains != "" && !strings.Contains(path, policy.Contains) {
		return false
	}
	if policy.Suffix != "" && !strings.HasSuffix(path, policy.Suffix) {
		return false
	}
	return policy.Exact != "" || policy.Prefix != "" || policy.Contains != "" || policy.Suffix != ""
}

func httpRouteStaticAccessPathKnown(path string) bool {
	for _, policy := range httpAuthRoutePolicies {
		if policy.Static && routePolicyPathMatches(policy, strings.TrimSpace(path)) {
			return true
		}
	}
	return false
}

func tokenResourceAllowedForRequest(cfg config.AuthConfig, r *http.Request, resource string) bool {
	resource = strings.TrimSpace(resource)
	if resource == "" {
		return true
	}
	for _, allowed := range tokenResourcesForRequest(cfg, r) {
		if resource == allowed {
			return true
		}
	}
	return false
}

func tokenResourcesForRequest(cfg config.AuthConfig, r *http.Request) []string {
	if r != nil && r.URL != nil && r.URL.Path == mcpEndpointPath {
		return mcpCapabilityTokenResources(cfg, r)
	}
	return apiCapabilityTokenResources(cfg, r)
}

func apiCapabilityTokenResources(cfg config.AuthConfig, r *http.Request) []string {
	resources := []string{apiCapabilityTokenResource}
	if origin := strings.TrimRight(strings.TrimSpace(cfg.RequestOrigin.PublicOrigin), "/"); origin != "" {
		resources = append(resources, origin)
	} else if r != nil {
		resources = append(resources, strings.TrimRight(externalOrigin(r, cfg.RequestOrigin), "/"))
	}
	return normalizeAuthList(resources)
}

func mcpCapabilityTokenResources(cfg config.AuthConfig, r *http.Request) []string {
	resources := []string{mcpCapabilityTokenResource}
	if resource := strings.TrimSpace(cfg.MCPOAuth.Resource); resource != "" {
		resources = append(resources, resource)
	} else if r != nil {
		resources = append(resources, strings.TrimRight(externalOrigin(r, cfg.RequestOrigin), "/")+mcpEndpointPath)
	}
	return normalizeAuthList(resources)
}
