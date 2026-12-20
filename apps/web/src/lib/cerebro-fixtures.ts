import type {
  GRCControlArchetype,
  GRCEvidence,
  GRCEvidencePacketsResponse,
  GRCInventoryAsset,
  GRCQuestionnaireEvidenceAnswer,
  GRCQuestionnaireRun,
  GRCVendor,
  GRCVendorCreateRequest,
  GRCVendorDiscovery,
} from "@/lib/grc";
import { assetRiskFixtureResponse, resetAssetRiskFixturesForTests } from "@/lib/asset-risk-fixtures";
import { isCerebroFixtureMode } from "@/lib/fixture-mode";
import { findingRuleFixtureResponse, resetFindingRuleFixturesForTests } from "@/lib/finding-rule-fixtures";
import { inventoryGroupFor, inventoryGroupForEntityType } from "@/lib/inventory-groups";

type FixtureResponse = {
  body: string;
  headers: Record<string, string>;
  status: number;
};

type FixtureRequest = {
  body?: string;
  method: string;
  path: string;
  searchParams?: URLSearchParams;
};

const generatedAt = "2026-01-15T12:00:00.000Z";
const tenantID = "demo-tenant";
const adminURN = `urn:cerebro:${tenantID}:identity:platform-admin`;
const apiURN = `urn:cerebro:${tenantID}:service:payments-api`;
const repoURN = `urn:cerebro:${tenantID}:repository:public-demo`;
const bucketURN = `urn:cerebro:${tenantID}:storage:audit-bucket`;
const internetURN = `urn:cerebro:${tenantID}:internet:any`;
const roleURN = `urn:cerebro:${tenantID}:aws_iam_role:deploy`;
const permissionURN = `urn:cerebro:${tenantID}:aws_iam_permission:s3-write`;
const saasAppURN = `urn:cerebro:${tenantID}:application:demo-analytics`;
const secretURN = `urn:cerebro:${tenantID}:secret:deploy-token`;
const installedAppURN = `urn:cerebro:${tenantID}:sentinelone_installed_app:agent-1:browser`;
const emailAliasURN = `urn:cerebro:${tenantID}:identifier:email:platform-admin@example.com`;
const coreSsoVendorURN = `urn:cerebro:${tenantID}:vendor:core-sso`;
const paymentsProcessorVendorURN = `urn:cerebro:${tenantID}:vendor:payments-processor`;

const vendorDiscoverySourceLabels: Record<string, string> = {
  aws: "AWS",
  github: "GitHub",
  grc: "GRC",
  okta: "Okta",
};

const safeDecode = (value: string) => {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
};

const normalizePath = (path: string) => {
  const trimmed = path.trim();
  let start = 0;
  let end = trimmed.length;
  while (start < end && trimmed[start] === "/") start += 1;
  while (end > start && trimmed[end - 1] === "/") end -= 1;
  return trimmed.slice(start, end);
};

export { isCerebroFixtureMode };

const jsonFixture = (payload: unknown, status = 200): FixtureResponse => ({
  body: JSON.stringify(payload),
  status,
  headers: {
    "cache-control": "private, no-store",
    "content-type": "application/json; charset=utf-8",
    "x-cerebro-fixture": "true",
  },
});

const textFixture = (body: string, contentType = "text/plain; charset=utf-8", status = 200): FixtureResponse => ({
  body,
  status,
  headers: {
    "cache-control": "private, no-store",
    "content-type": contentType,
    "x-cerebro-fixture": "true",
  },
});

const notFoundFixture = (path: string) =>
  jsonFixture({ error: `No fixture is registered for ${path}`, generated_at: generatedAt }, 404);

const limitList = <T,>(items: T[], params?: URLSearchParams) => {
  const limit = Number.parseInt(params?.get("limit") ?? "", 10);
  return Number.isFinite(limit) && limit > 0 ? items.slice(0, limit) : items;
};

const contains = (value: string | undefined, query: string) =>
  (value ?? "").toLowerCase().includes(query.toLowerCase());

const sourceProvider = (sourceID?: string) =>
  sourceID ? vendorDiscoverySourceLabels[sourceID] ?? sourceID : undefined;

const stringField = (value: unknown) =>
  typeof value === "string" ? value.trim() : "";

const stringListField = (value: unknown) =>
  Array.isArray(value) ? value.filter((item): item is string => typeof item === "string").map((item) => item.trim()).filter(Boolean) : undefined;

const slugField = (value: string) => {
  let slug = "";
  let pendingSeparator = false;
  for (const char of value.toLowerCase()) {
    const code = char.charCodeAt(0);
    const isSlugChar = (code >= 97 && code <= 122) || (code >= 48 && code <= 57);
    if (isSlugChar) {
      if (pendingSeparator && slug) slug += "-";
      slug += char;
      pendingSeparator = false;
      if (slug.length >= 64) break;
    } else if (slug) {
      pendingSeparator = true;
    }
  }
  return slug.slice(0, 64);
};

const stringAttributes = (value: unknown): Record<string, string> => {
  if (!value || typeof value !== "object" || Array.isArray(value)) return {};
  return Object.fromEntries(
    Object.entries(value as Record<string, unknown>)
      .filter(([key, entry]) => key.trim() && entry !== undefined && entry !== null)
      .map(([key, entry]) => [key, String(entry)]),
  );
};

const findings = [
  {
    id: "demo-finding-critical",
    title: "Privileged account missing MFA",
    severity: "CRITICAL",
    status: "open",
    summary: "Privileged identity has no recent MFA proof.",
    tenant_id: tenantID,
    runtime_id: "demo-okta-runtime",
    source_id: "okta",
    entity: adminURN,
    resource_urns: [adminURN],
    rule_id: "identity.admin_without_mfa",
    policy_id: "SOC2-CC6.1",
    policy_name: "Logical Access",
    controls: [{ framework_name: "SOC 2", framework_id: "soc2", control_id: "CC6.1" }],
    attributes: { owner: "security", source: "okta" },
    risk_score: 94,
    likelihood_score: 90,
    impact_score: 95,
    confidence_score: 92,
    likelihood_level: "critical",
    impact_level: "critical",
    risk_reasons: ["Privileged access", "No recent MFA proof"],
    evidence_count: 2,
    assignee: "security-reviewer@example.com",
    owner: "Security",
    sla_status: "overdue",
    due_at: "2026-01-10T12:00:00.000Z",
    first_observed_at: "2026-01-02T12:00:00.000Z",
    last_observed_at: "2026-01-15T11:45:00.000Z",
    notes: [{ id: "demo-note-1", body: "Security owner requested updated MFA evidence.", created_at: generatedAt }],
  },
  {
    id: "demo-finding-high",
    title: "Public repository contains sensitive path",
    severity: "HIGH",
    status: "open",
    summary: "Public repository exposes a sensitive path and needs code owner review.",
    tenant_id: tenantID,
    runtime_id: "demo-github-runtime",
    source_id: "github",
    entity: repoURN,
    resource_urns: [repoURN],
    rule_id: "repo.public_sensitive",
    policy_id: "SOC2-CC7.2",
    policy_name: "Monitoring",
    controls: [{ framework_name: "SOC 2", framework_id: "soc2", control_id: "CC7.2" }],
    attributes: { owner: "appsec", source: "github" },
    risk_score: 78,
    likelihood_score: 70,
    impact_score: 82,
    confidence_score: 88,
    likelihood_level: "high",
    impact_level: "high",
    risk_reasons: ["Public visibility", "Sensitive folder pattern"],
    evidence_count: 1,
    assignee: "appsec-reviewer@example.com",
    owner: "AppSec",
    sla_status: "due_soon",
    due_at: "2026-01-18T12:00:00.000Z",
    first_observed_at: "2026-01-08T12:00:00.000Z",
    last_observed_at: "2026-01-15T11:50:00.000Z",
  },
  {
    id: "demo-finding-medium",
    title: "Audit bucket policy needs owner review",
    severity: "MEDIUM",
    status: "open",
    summary: "Storage bucket policy needs owner approval before packet export.",
    tenant_id: tenantID,
    runtime_id: "demo-aws-runtime",
    source_id: "aws",
    entity: bucketURN,
    resource_urns: [bucketURN],
    rule_id: "storage.bucket_policy_review",
    policy_id: "ISO-A.5.15",
    policy_name: "Access Control",
    controls: [
      { framework_name: "ISO 27001", framework_id: "iso27001", control_id: "A.5.15" },
      { framework_name: "CIS AWS Foundations Benchmark v2.0", control_id: "2.1.4" },
    ],
    attributes: { owner: "platform", source: "aws" },
    risk_score: 54,
    likelihood_score: 45,
    impact_score: 60,
    confidence_score: 84,
    likelihood_level: "medium",
    impact_level: "medium",
    risk_reasons: ["Owner review pending"],
    evidence_count: 1,
    owner: "Platform",
    sla_status: "on_track",
    due_at: "2026-01-28T12:00:00.000Z",
    first_observed_at: "2026-01-12T12:00:00.000Z",
    last_observed_at: "2026-01-15T11:55:00.000Z",
  },
];

const controls = [
  {
    framework_name: "SOC 2",
    framework_id: "soc2",
    framework_version: "2024",
    control_id: "CC6.1",
    title: "Logical access is authorized and protected",
    owner_domain: "Security",
    status: "failing",
    open_findings: 1,
    critical_findings: 1,
    high_findings: 0,
    evidence_items: 2,
    missing_evidence_items: 1,
    stale_evidence_items: 0,
    evidence_expectations: 3,
    evidence_score: 67,
    evidence_quality: "needs_review",
    mapped_rules: ["identity.admin_without_mfa"],
    findings: [findings[0]],
  },
  {
    framework_name: "SOC 2",
    framework_id: "soc2",
    framework_version: "2024",
    control_id: "CC7.2",
    title: "Security events are monitored",
    owner_domain: "AppSec",
    status: "manual_review",
    open_findings: 1,
    critical_findings: 0,
    high_findings: 1,
    evidence_items: 1,
    missing_evidence_items: 0,
    stale_evidence_items: 1,
    evidence_expectations: 2,
    evidence_score: 72,
    evidence_quality: "stale",
    mapped_rules: ["repo.public_sensitive"],
    findings: [findings[1]],
  },
  {
    framework_name: "ISO 27001",
    framework_id: "iso27001",
    framework_version: "2022",
    control_id: "A.5.15",
    title: "Access control",
    owner_domain: "Platform",
    status: "passing",
    open_findings: 1,
    critical_findings: 0,
    high_findings: 0,
    evidence_items: 1,
    missing_evidence_items: 0,
    stale_evidence_items: 0,
    evidence_expectations: 1,
    evidence_score: 91,
    evidence_quality: "ready",
    mapped_rules: ["storage.bucket_policy_review"],
    findings: [findings[2]],
  },
];

const evidence: GRCEvidence[] = [
  {
    id: "demo-evidence-identity-mfa",
    runtime_id: "demo-okta-runtime",
    rule_id: "identity.admin_without_mfa",
    finding_id: "demo-finding-critical",
    finding_title: "Privileged account missing MFA",
    run_id: "demo-run-identity",
    event_ids: ["demo-event-1"],
    graph_root_urns: [adminURN],
    created_at: "2026-01-15T11:45:00.000Z",
  },
  {
    id: "demo-evidence-repo-scan",
    runtime_id: "demo-github-runtime",
    rule_id: "repo.public_sensitive",
    finding_id: "demo-finding-high",
    finding_title: "Public repository contains sensitive path",
    run_id: "demo-run-code",
    event_ids: ["demo-event-2"],
    graph_root_urns: [repoURN],
    created_at: "2026-01-15T11:50:00.000Z",
  },
  {
    id: "demo-evidence-bucket-policy",
    runtime_id: "demo-aws-runtime",
    rule_id: "storage.bucket_policy_review",
    finding_id: "demo-finding-medium",
    finding_title: "Audit bucket policy needs owner review",
    run_id: "demo-run-cloud",
    event_ids: ["demo-event-3"],
    graph_root_urns: [bucketURN],
    created_at: "2026-01-15T11:55:00.000Z",
  },
];

const connectors = [
  {
    runtime_id: "demo-okta-runtime",
    source_id: "okta",
    tenant_id: tenantID,
    status: "healthy",
    freshness: "fresh",
    sync_lag_seconds: 300,
    checkpoint_watermark: "2026-01-15T11:55:00.000Z",
    last_synced_at: "2026-01-15T11:55:00.000Z",
  },
  {
    runtime_id: "demo-github-runtime",
    source_id: "github",
    tenant_id: tenantID,
    status: "needs_refresh",
    freshness: "stale",
    sync_lag_seconds: 7200,
    checkpoint_watermark: "2026-01-15T09:30:00.000Z",
    last_synced_at: "2026-01-15T09:30:00.000Z",
  },
  {
    runtime_id: "demo-aws-runtime",
    source_id: "aws",
    tenant_id: tenantID,
    status: "healthy",
    freshness: "fresh",
    sync_lag_seconds: 600,
    checkpoint_watermark: "2026-01-15T11:45:00.000Z",
    last_synced_at: "2026-01-15T11:45:00.000Z",
  },
];

type RuntimeLifecycleFixtureState = { enabled: boolean; syncIntervalSeconds: number; deleted: boolean };

// Fixture mode keeps lifecycle edits in memory so pause, schedule, and delete
// can be exercised end to end in the console without a backend.
const runtimeLifecycleFixtureState = new Map<string, RuntimeLifecycleFixtureState>();

const runtimeLifecycleFixture = (runtimeID: string): RuntimeLifecycleFixtureState =>
  runtimeLifecycleFixtureState.get(runtimeID) ?? { enabled: true, syncIntervalSeconds: 0, deleted: false };

const sourceRuntimeLifecycleFixtureResponse = (method: string, path: string, body?: string) => {
  const syncMatch = /^source-runtimes\/([^/]+)\/sync$/.exec(path);
  const itemMatch = /^source-runtimes\/([^/]+)$/.exec(path);
  const runtimeID = safeDecode((syncMatch ?? itemMatch)?.[1] ?? "");
  const runtime = connectors.find((item) => item.runtime_id === runtimeID);
  if (!syncMatch && !itemMatch) return null;
  const state = runtimeLifecycleFixture(runtimeID);
  if (!runtime || state.deleted) return jsonFixture({ error: "source runtime not found" }, 404);
  if (syncMatch && method === "POST") {
    return jsonFixture({ runtime: { id: runtimeID, source_id: runtime.source_id }, pages: state.enabled ? 1 : 0, generated_at: generatedAt });
  }
  if (itemMatch && method === "DELETE") {
    runtimeLifecycleFixtureState.set(runtimeID, { ...state, deleted: true });
    return jsonFixture({ runtime_id: runtimeID, deleted: true, credentials_revoked: 1, findings_resolved: 0 });
  }
  if (itemMatch && method === "PATCH") {
    let update: { enabled?: unknown; sync_interval_seconds?: unknown } = {};
    try {
      update = body ? JSON.parse(body) as typeof update : {};
    } catch {
      return jsonFixture({ error: "Malformed JSON request body." }, 400);
    }
    const next = { ...state };
    if (typeof update.enabled === "boolean") next.enabled = update.enabled;
    if (typeof update.sync_interval_seconds === "number") {
      const seconds = update.sync_interval_seconds;
      if (seconds !== 0 && (seconds < 300 || seconds > 604800)) {
        return jsonFixture({ error: "sync_interval_seconds must be 0 or between 300 and 604800" }, 400);
      }
      next.syncIntervalSeconds = seconds;
    }
    runtimeLifecycleFixtureState.set(runtimeID, next);
    return jsonFixture({ runtime: { id: runtimeID, source_id: runtime.source_id } });
  }
  return null;
};

const credentialStoresFixture = (params?: URLSearchParams) => {
  const requestedTenantID = params?.get("tenant_id")?.trim() || tenantID;
  const stores = [
    {
      store: {
        id: "cerebro_vault",
        label: "Managed credential vault",
        provider: "Cerebro",
        available: true,
        default: true,
        mode: "encrypted_submission",
        status: "ready",
        detail: "Encrypts connector credentials submitted from this console.",
        description: "Use for sources that accept direct credential submission.",
        reference_prefixes: [],
        reference_placeholder: "",
        native_resolution_available: true,
      },
      health: {
        status: "in_use",
        severity: "success",
        detail: "Two source runtimes resolve credentials from the managed vault.",
        next_action: "monitor_rotation",
      },
      usage: {
        connections: 2,
        credentials: 2,
        bindings: 2,
        field_references: 4,
        issues: 0,
        last_updated_at: generatedAt,
      },
      bindings: [
        {
          id: "vault-okta-binding",
          credential_store_id: "cerebro_vault",
          source_id: "okta",
          source_name: "Okta",
          runtime_id: "okta-directory-runtime",
          tenant_id: requestedTenantID,
          auth_method: "api_token",
          resolver: "cerebro_vault",
          credential_id: "cred-okta-directory",
          credential_status: "ready",
          connection_status: "healthy",
          next_action: "monitor_rotation",
          fields: ["api_token"],
          field_count: 1,
          reference_prefixes: [],
          updated_at: generatedAt,
          last_used_at: "2026-01-15T11:55:00.000Z",
          last_validated_at: "2026-01-15T11:55:00.000Z",
        },
        {
          id: "vault-github-binding",
          credential_store_id: "cerebro_vault",
          source_id: "github",
          source_name: "GitHub",
          runtime_id: "github-code-runtime",
          tenant_id: requestedTenantID,
          auth_method: "app_token",
          resolver: "cerebro_vault",
          credential_id: "cred-github-code",
          credential_status: "ready",
          connection_status: "needs_refresh",
          next_action: "run_connector_preflight",
          fields: ["app_id", "private_key", "installation_id"],
          field_count: 3,
          reference_prefixes: [],
          updated_at: generatedAt,
          last_used_at: "2026-01-15T09:30:00.000Z",
          last_validated_at: "2026-01-15T09:30:00.000Z",
        },
      ],
      issues: [],
    },
    {
      store: {
        id: "environment_managed",
        label: "Environment-managed references",
        provider: "Deployment",
        available: true,
        mode: "environment_managed",
        status: "ready",
        detail: "Resolves source credentials from deployment environment variables.",
        description: "Use when credentials are supplied outside this console.",
        reference_prefixes: ["env:"],
        reference_field_template: "env:CEREBRO_SOURCE_<SOURCE>_<FIELD>",
        reference_placeholder: "env:CEREBRO_SOURCE_AWS_ROLE_ARN",
        native_resolution_available: true,
        required_config: [
          { env: "CEREBRO_SOURCE_AWS_ROLE_ARN", label: "AWS role ARN", required: true },
        ],
      },
      health: {
        status: "in_use",
        severity: "success",
        detail: "One runtime uses environment references.",
        next_action: "run_source_check",
      },
      usage: {
        connections: 1,
        credentials: 0,
        bindings: 1,
        field_references: 2,
        issues: 0,
        last_updated_at: generatedAt,
      },
      bindings: [
        {
          id: "env-aws-binding",
          credential_store_id: "environment_managed",
          source_id: "aws",
          source_name: "AWS",
          runtime_id: "aws-inventory-runtime",
          tenant_id: requestedTenantID,
          auth_method: "role_assumption",
          resolver: "environment",
          credential_status: "reference_only",
          connection_status: "healthy",
          next_action: "run_source_check",
          fields: ["role_arn", "external_id"],
          field_count: 2,
          reference_prefixes: ["env:"],
          updated_at: generatedAt,
          last_used_at: "2026-01-15T11:45:00.000Z",
          last_validated_at: "2026-01-15T11:45:00.000Z",
        },
      ],
      issues: [],
    },
    {
      store: {
        id: "external_reference",
        label: "External secret references",
        provider: "External resolver",
        available: false,
        mode: "reference",
        status: "needs_configuration",
        detail: "No resolver is configured for external secret references.",
        description: "Use after a resolver is connected for externally managed secrets.",
        reference_prefixes: ["secret:"],
        reference_placeholder: "secret:path/to/connector",
        native_resolution_available: false,
        required_config: [
          { env: "CEREBRO_SECRET_RESOLVER_URL", label: "Resolver URL", required: true },
        ],
        setup_steps: [
          { id: "connect-resolver", label: "Connect resolver", description: "Add the resolver endpoint and run connector preflight." },
        ],
      },
      health: {
        status: "needs_configuration",
        severity: "warning",
        detail: "External references are blocked until a resolver is configured.",
        next_action: "configure_store",
      },
      usage: {
        connections: 0,
        credentials: 0,
        bindings: 0,
        field_references: 0,
        issues: 1,
        last_updated_at: generatedAt,
      },
      bindings: [],
      issues: [
        {
          id: "external-resolver-missing",
          credential_store_id: "external_reference",
          status: "warning",
          severity: "warning",
          detail: "External secret references cannot be resolved until the resolver endpoint is configured.",
          next_action: "configure_store",
        },
      ],
    },
  ];
  return {
    generated_at: generatedAt,
    tenant_id: requestedTenantID,
    runtime_store_status: "ready",
    credential_store_status: "ready",
    stores,
    issues: stores.flatMap((store) => store.issues),
  };
};

const sourceSummaries = [
  { source_id: "okta", total: 1, healthy: 1, stale: 0, failed: 0 },
  { source_id: "github", total: 1, healthy: 0, stale: 1, failed: 0, cursor_pending: 1 },
  { source_id: "aws", total: 1, healthy: 1, stale: 0, failed: 0 },
];

const graph = {
  root: { urn: adminURN, entity_type: "identity_user", label: "platform-admin", attributes: { source: "okta", owner: "Security" } },
  neighbors: [
    { urn: apiURN, entity_type: "service", label: "payments-api", attributes: { owner: "Platform", criticality: "high" } },
    { urn: repoURN, entity_type: "repository", label: "public-demo", attributes: { owner: "AppSec", visibility: "public" } },
    { urn: bucketURN, entity_type: "storage_bucket", label: "audit-bucket", attributes: { owner: "Platform", public: "false" } },
  ],
  relations: [
    { from_urn: adminURN, relation: "admin_of", to_urn: apiURN, attributes: { source: "okta" } },
    { from_urn: apiURN, relation: "deployed_from", to_urn: repoURN, attributes: { source: "github" } },
    { from_urn: apiURN, relation: "writes_to", to_urn: bucketURN, attributes: { source: "aws" } },
  ],
};

const deviceURN = `urn:cerebro:${tenantID}:endpoint:laptop-4821`;

// Mirrors crates/action-catalog/src/generated.rs. Only these kinds can be proposed.
const actionDefinitionFixtures = [
  {
    id: "identity.okta.suspend_user",
    provider: "access-approvals",
    provider_action: "suspend",
    target_kind: "identity.okta.user",
    effect: "deny_access",
    destructive: true,
    reversible_by: "identity.okta.unsuspend_user",
    definition_digest: "8786cfc15b5984021508b1ff90e9693e9d305e1b58e33a10760baddefde9871f",
  },
  {
    id: "identity.okta.unsuspend_user",
    provider: "access-approvals",
    provider_action: "unsuspend",
    target_kind: "identity.okta.user",
    effect: "restore_access",
    destructive: false,
    reversible_by: "identity.okta.suspend_user",
    definition_digest: "492f24f7b5fdf5679777201441ea963a54357d3f658359e2f554130e7797e605",
  },
  {
    id: "endpoint.cerebro.revoke_device",
    provider: "cerebro-device-auth",
    provider_action: "revoke",
    target_kind: "endpoint.cerebro.device",
    effect: "deny_device_access",
    destructive: true,
    reversible_by: "",
    definition_digest: "bfe050dbcc8e237d27996d459c12185f94ee9f4a857e6286f87455536d6a9bb8",
  },
];

const actionOperation = ({
  effect,
  findingID,
  kind,
  operationID,
  proposedAt,
  state,
  target,
  verification = "pending",
}: {
  effect: string;
  findingID: string;
  kind: string;
  operationID: string;
  proposedAt: string;
  state: string;
  target: string;
  verification?: string;
}) => ({
  proposal: {
    operation_id: operationID,
    tenant_id: tenantID,
    finding_id: findingID,
    finding_revision_digest: "fixture-finding-revision",
    finding_validation_receipt_digest: "fixture-validation-receipt",
    graph_revision: 1,
    action_kind: kind,
    action_definition_digest: actionDefinitionFixtures.find((d) => d.id === kind)?.definition_digest ?? "",
    target_id: target,
    expected_effects: [{ target_id: target, effect_kind: effect, expected_state_digest: "fixture-expected-state" }],
    rollback_ref: `fixture://actions/${operationID}/rollback`,
    idempotency_key: operationID,
    simulation_digest: "fixture-simulation",
    verification_plan_digest: "fixture-verification-plan",
    proposed_by: "agent:proposer",
    proposed_at_unix_ms: Date.parse(proposedAt),
    proposal_expires_at_unix_ms: Date.parse(proposedAt) + 86_400_000,
    proposal_digest: `fixture-proposal-${operationID}`,
  },
  state,
  version: 1,
  approval_receipt: null,
  verification_state: verification,
  verification_receipt: null,
});

const actionFixture = actionOperation({
  effect: "deny_access",
  findingID: "demo-finding-critical",
  kind: "identity.okta.suspend_user",
  operationID: "fixture-operation",
  proposedAt: "2026-01-15T11:00:00.000Z",
  state: "waiting_for_approval",
  target: adminURN,
});

const actionFixtures = [
  actionFixture,
  actionOperation({
    effect: "deny_device_access",
    findingID: "demo-finding-device",
    kind: "endpoint.cerebro.revoke_device",
    operationID: "fixture-operation-device",
    proposedAt: "2026-01-14T09:30:00.000Z",
    state: "verified",
    target: deviceURN,
    verification: "verified",
  }),
  actionOperation({
    effect: "restore_access",
    findingID: "demo-finding-offboard",
    kind: "identity.okta.unsuspend_user",
    operationID: "fixture-operation-restore",
    proposedAt: "2026-01-15T08:15:00.000Z",
    state: "executing",
    target: adminURN,
  }),
  actionOperation({
    effect: "deny_access",
    findingID: "demo-finding-stale-admin",
    kind: "identity.okta.suspend_user",
    operationID: "fixture-operation-proposed",
    proposedAt: "2026-01-15T12:45:00.000Z",
    state: "proposed",
    target: adminURN,
  }),
  actionOperation({
    effect: "deny_device_access",
    findingID: "demo-finding-device-stale",
    kind: "endpoint.cerebro.revoke_device",
    operationID: "fixture-operation-failed",
    proposedAt: "2026-01-13T16:20:00.000Z",
    state: "failed",
    target: deviceURN,
    verification: "rejected",
  }),
];

const assets = [
  {
    urn: adminURN,
    entity_type: "identity_user",
    surface: "asset",
    label: "platform-admin",
    source_id: "okta",
    runtime_id: "demo-okta-runtime",
    risk_score: 94,
    risk_level: "critical",
    risk_reasons: ["Privileged identity", "MFA evidence missing"],
    scope_state: "in_scope",
    review_disposition: { state: "needs_review", label: "Needs review", detail: "Privileged identity requires reviewer confirmation." },
    accountability: { state: "known", label: "Owner known", principal: "security@example.com" },
    attributes: { owner: "Security", provider: "Okta", email: "platform-admin@example.com", resource_type: "Privileged identity" },
  },
  {
    urn: apiURN,
    entity_type: "service",
    surface: "asset",
    label: "payments-api",
    source_id: "aws",
    runtime_id: "demo-aws-runtime",
    risk_score: 71,
    risk_level: "high",
    risk_reasons: ["Tier 1 service"],
    scope_state: "in_scope",
    review_disposition: { state: "baseline", label: "Baseline", detail: "Covered by automated runtime evidence." },
    accountability: { state: "known", label: "Owner known", principal: "platform@example.com" },
    attributes: { owner: "Platform", provider: "AWS", region: "us-east-1", account_id: "demo-account", resource_type: "Service" },
  },
  {
    urn: repoURN,
    entity_type: "repository",
    surface: "asset",
    label: "public-demo",
    source_id: "github",
    runtime_id: "demo-github-runtime",
    risk_score: 78,
    risk_level: "high",
    risk_reasons: ["Public repository"],
    scope_state: "in_scope",
    latest_asset_report_status: "submitted",
    latest_asset_report_reason: "Sensitive folder path should be reviewed",
    asset_report_count: 1,
    review_disposition: { state: "reported_issue", label: "Reported issue", detail: "A demo inventory issue is pending triage." },
    accountability: { state: "required_missing", label: "Owner required" },
    attributes: { owner: "AppSec", provider: "GitHub", org: "demo-org", visibility: "public", public: "true", resource_type: "Repository" },
  },
  {
    urn: bucketURN,
    entity_type: "storage_bucket",
    surface: "asset",
    label: "audit-bucket",
    source_id: "aws",
    runtime_id: "demo-aws-runtime",
    risk_score: 54,
    risk_level: "medium",
    risk_reasons: ["Policy review pending"],
    scope_state: "out_of_scope",
    scope_reason: "Fixture example of a scoped-out support resource",
    review_disposition: { state: "out_of_scope", label: "Scoped out", detail: "Documented as support-only in fixture mode." },
    accountability: { state: "candidate", label: "Owner candidate", candidates: [{ principal: "platform@example.com", confidence: "medium", source: "demo-fixture" }] },
    attributes: { owner: "Platform", provider: "AWS", region: "us-east-1", account_id: "demo-account", resource_type: "Storage bucket" },
  },
  {
    urn: saasAppURN,
    entity_type: "okta.application",
    surface: "asset",
    label: "Demo Analytics",
    source_id: "okta",
    runtime_id: "demo-okta-runtime",
    risk_score: 58,
    risk_level: "medium",
    risk_reasons: ["Broad OAuth scopes"],
    scope_state: "in_scope",
    review_disposition: { state: "needs_review", label: "Needs review", detail: "Third-party application access requires reviewer confirmation." },
    accountability: { state: "known", label: "Owner known", principal: "security@example.com" },
    attributes: { owner: "Security", provider: "Okta", resource_type: "SaaS application", sign_on_mode: "SAML_2_0" },
  },
  {
    urn: secretURN,
    entity_type: "secret",
    surface: "asset",
    label: "deploy-token",
    source_id: "github",
    runtime_id: "demo-github-runtime",
    risk_score: 83,
    risk_level: "high",
    risk_reasons: ["Credential past rotation window"],
    scope_state: "in_scope",
    review_disposition: { state: "needs_review", label: "Needs review", detail: "Credential age exceeds the rotation window." },
    accountability: { state: "required_missing", label: "Owner required" },
    attributes: { owner: "AppSec", provider: "GitHub", org: "demo-org", resource_type: "Secret", last_rotated_at: "2025-01-14" },
  },
  {
    urn: installedAppURN,
    entity_type: "sentinelone.installed_application",
    surface: "component",
    label: "Chrome 126",
    source_id: "sentinelone",
    runtime_id: "demo-sentinelone-runtime",
    risk_score: 12,
    risk_level: "low",
    risk_reasons: ["Endpoint software"],
    scope_state: "in_scope",
    review_disposition: { state: "baseline", label: "Baseline", detail: "Linked to related assets. Owner review is not required." },
    accountability: { state: "not_required", label: "Owner not required", reasons: [{ code: "supporting_record", label: "Supporting record" }] },
    attributes: { provider: "SentinelOne", resource_type: "Installed application", version: "126.0.0", agent_id: "agent-1" },
  },
  {
    urn: deviceURN,
    entity_type: "sentinelone.agent",
    surface: "asset",
    label: "LAPTOP-4821",
    source_id: "sentinelone",
    runtime_id: "demo-sentinelone-runtime",
    risk_score: 66,
    risk_level: "medium",
    risk_reasons: ["Agent out of date"],
    scope_state: "in_scope",
    review_disposition: { state: "baseline", label: "Baseline", detail: "Covered by endpoint agent telemetry." },
    accountability: { state: "known", label: "Owner known", principal: "jordan.lee@example.com" },
    attributes: { provider: "SentinelOne", resource_type: "Endpoint agent", computer_name: "LAPTOP-4821", user_name: "jordan.lee", serial_number: "C02DEMO4821", os_name: "macOS", agent_version: "24.1.2" },
  },
  {
    urn: `urn:cerebro:${tenantID}:kandji.device:mac-0193`,
    entity_type: "kandji.device",
    surface: "asset",
    label: "Priya's MacBook Pro",
    source_id: "kandji",
    runtime_id: "demo-kandji-runtime",
    risk_score: 22,
    risk_level: "low",
    risk_reasons: ["Managed device"],
    scope_state: "in_scope",
    review_disposition: { state: "baseline", label: "Baseline", detail: "Enrolled in MDM." },
    accountability: { state: "known", label: "Owner known", principal: "priya.shah@example.com" },
    attributes: { provider: "Kandji", resource_type: "Managed device", user_email: "priya.shah@example.com", owner_email: "priya.shah@example.com", serial_number: "C02DEMO0193", os_version: "15.1" },
  },
  {
    urn: emailAliasURN,
    entity_type: "identifier.email",
    surface: "alias",
    label: "platform-admin@example.com",
    source_id: "okta",
    runtime_id: "demo-okta-runtime",
    risk_score: 0,
    risk_level: "unknown",
    scope_state: "in_scope",
    review_disposition: { state: "baseline", label: "Baseline", detail: "Linked to related assets. Owner review is not required." },
    accountability: { state: "not_required", label: "Owner not required", reasons: [{ code: "supporting_record", label: "Supporting record" }] },
    attributes: { provider: "Okta", resource_type: "Email identifier", value: "platform-admin@example.com" },
  },
];

const baseVendors: GRCVendor[] = [
  {
    urn: coreSsoVendorURN,
    vendor_id: "core-sso",
    name: "Core SSO",
    source_id: "grc",
    runtime_id: "grc-register-runtime",
    provider: "GRC register",
    status: "active",
    category: "identity",
    website_url: "https://vendors.example.com/core-sso",
    services_provided: "Identity provider and single sign-on",
    source_status: "active",
    lifecycle_state: "restricted",
    lifecycle_reason: "Security review is overdue.",
    owner: "Security",
    security_owner_user_id: "security@example.com",
    owner_state: "assigned",
    review_state: "overdue",
    review_due_at: "2026-01-10T12:00:00.000Z",
    last_review_completed_at: "2025-10-15T12:00:00.000Z",
    risk_level: "high",
    risk_score: 86,
    risk_score_level: "high",
    risk_score_source: "vendor register",
    risk_tier: "tier_1",
    review_cadence_days: 90,
    data_sensitivity: "confidential",
    access_level: "privileged",
    criticality: "high",
    subprocessor: "yes",
    geography: "US",
    system_dependency: "production_identity",
    risk_drivers: ["Privileged access", "Confidential data"],
    dpa_status: "current",
    baa_status: "not_applicable",
    soc2_status: "current",
    iso27001_status: "missing",
    security_review_status: "overdue",
    privacy_review_status: "current",
    document_status: "needs_review",
    assessment_state: "in_progress",
    assessment_progress: 65,
    open_assessments: 1,
    completed_assessments: 2,
    assessment_types: ["security_review", "privacy_review"],
    questionnaire_state: "in_progress",
    questionnaire_progress: 70,
    last_assessment_at: "2025-10-15T12:00:00.000Z",
    next_assessment_at: "2026-01-20T12:00:00.000Z",
    evidence_freshness_state: "stale",
    evidence_freshness: [
      { id: "core-sso-soc2", label: "SOC 2 report", source: "grc", status: "stale", observed_at: "2025-09-01T12:00:00.000Z", expires_at: "2026-01-01T12:00:00.000Z", age_days: 136, stale_after_days: 90 },
    ],
    monitoring_state: "alert",
    monitoring_signals: [
      { id: "core-sso-rating", label: "External rating changed", severity: "high", source: "security-rating", observed_at: "2026-01-14T12:00:00.000Z" },
    ],
    external_rating: "B",
    external_rating_updated_at: "2026-01-14T12:00:00.000Z",
    last_material_change_at: "2026-01-14T12:00:00.000Z",
    spend_amount: "24000",
    spend_currency: "USD",
    contract_value: "96000",
    contract_currency: "USD",
    renewal_notice_at: "2026-02-01T12:00:00.000Z",
    renewal_state: "notice_due",
    primary_contact: "vendor@example.com",
    business_unit: "Security",
    cost_center: "SEC-100",
    exposure_level: "high",
    exposure_reasons: ["Privileged workforce access", "Sensitive user profile data"],
    packet_state: "needs_work",
    packet_ready_items: ["DPA", "SOC 2"],
    packet_missing_items: ["ISO 27001 certificate"],
    remediation_state: "overdue",
    remediation_due_at: "2026-01-12T12:00:00.000Z",
    open_remediation_items: 2,
    overdue_remediation_items: 1,
    offboarding_state: "not_due",
    data_deletion_state: "not_due",
    contract_start_at: "2025-01-01T12:00:00.000Z",
    contract_renewal_at: "2026-03-01T12:00:00.000Z",
    contract_count: 1,
    security_review_count: 1,
    questionnaire_count: 1,
    assurance_document_count: 2,
    open_findings: 2,
    critical_findings: 0,
    high_findings: 2,
    evidence_items: 4,
    risk_queue_rank: 1,
    queue_reasons: ["review_overdue", "stale_evidence"],
    next_actions: [
      { id: "core-sso-review", label: "Update review", reason: "Security review is overdue.", action_type: "review", target_state: "current", priority: 90 },
    ],
    close_actions: [
      { id: "core-sso-close-review", label: "Review completed", closes_when: "security_review_current" },
    ],
    attributes: { source_system: "grc_register" },
  },
  {
    urn: paymentsProcessorVendorURN,
    vendor_id: "payments-processor",
    name: "Payments Processor",
    source_id: "grc",
    runtime_id: "grc-register-runtime",
    provider: "GRC register",
    status: "active",
    category: "payments",
    website_url: "https://vendors.example.com/payments-processor",
    services_provided: "Payment processing",
    source_status: "active",
    lifecycle_state: "approved",
    lifecycle_reason: "Current review and contract.",
    business_owner_user_id: "finance@example.com",
    owner_state: "missing",
    review_state: "current",
    last_review_completed_at: "2026-01-05T12:00:00.000Z",
    risk_level: "medium",
    risk_score: 54,
    risk_score_level: "medium",
    risk_score_source: "vendor register",
    risk_tier: "tier_2",
    review_cadence_days: 180,
    data_sensitivity: "restricted",
    access_level: "limited",
    criticality: "medium",
    subprocessor: "no",
    geography: "US",
    system_dependency: "payments",
    risk_drivers: ["Cardholder data"],
    dpa_status: "current",
    baa_status: "not_applicable",
    soc2_status: "current",
    iso27001_status: "current",
    security_review_status: "current",
    privacy_review_status: "current",
    document_status: "current",
    assessment_state: "current",
    assessment_progress: 100,
    open_assessments: 0,
    completed_assessments: 1,
    assessment_types: ["security_review"],
    questionnaire_state: "complete",
    questionnaire_progress: 100,
    last_assessment_at: "2026-01-05T12:00:00.000Z",
    evidence_freshness_state: "current",
    monitoring_state: "quiet",
    monitoring_signals: [],
    renewal_state: "current",
    contract_renewal_at: "2026-09-01T12:00:00.000Z",
    exposure_level: "medium",
    exposure_reasons: ["Payment data"],
    packet_state: "ready",
    packet_ready_items: ["DPA", "SOC 2", "Security review"],
    packet_missing_items: [],
    remediation_state: "current",
    open_remediation_items: 0,
    overdue_remediation_items: 0,
    offboarding_state: "not_due",
    data_deletion_state: "not_due",
    contract_count: 1,
    security_review_count: 1,
    questionnaire_count: 1,
    assurance_document_count: 1,
    open_findings: 0,
    critical_findings: 0,
    high_findings: 0,
    evidence_items: 3,
    queue_reasons: [],
    next_actions: [],
    close_actions: [],
    attributes: { source_system: "grc_register" },
  },
];

const baseVendorDiscoveries: GRCVendorDiscovery[] = [
  {
    urn: `urn:cerebro:${tenantID}:vendor-discovery:okta-design-suite`,
    discovery_id: "okta-design-suite",
    name: "Design Suite",
    normalized_name: "design suite",
    source_id: "okta",
    source_ids: ["okta"],
    runtime_id: "demo-okta-runtime",
    provider: sourceProvider("okta"),
    source_status: "discovered",
    decision_state: "discovered",
    category: "collaboration",
    website_url: "https://vendors.example.com/design-suite",
    confidence_score: 92,
    discovery_reason: "Okta app assignments show active workforce access without a linked vendor record.",
    first_observed_at: "2026-01-12T12:00:00.000Z",
    last_observed_at: "2026-01-15T11:55:00.000Z",
    signals: [
      {
        id: "okta-design-suite-app",
        label: "Okta application assignment",
        source_id: "okta",
        runtime_id: "demo-okta-runtime",
        entity_type: "okta.application",
        entity_urn: `urn:cerebro:${tenantID}:okta_application:design-suite`,
        confidence_score: 92,
        observed_at: "2026-01-15T11:55:00.000Z",
        reason: "Active SAML app assigned to 34 users.",
      },
      {
        id: "okta-design-suite-groups",
        label: "User group access",
        source_id: "okta",
        runtime_id: "demo-okta-runtime",
        entity_type: "okta.group",
        entity_urn: `urn:cerebro:${tenantID}:okta_group:design-users`,
        confidence_score: 86,
        observed_at: "2026-01-15T11:55:00.000Z",
        reason: "Two Okta groups grant access.",
      },
    ],
    attributes: { source_system: "okta", discovery_kind: "application_access", assigned_users: "34" },
  },
  {
    urn: `urn:cerebro:${tenantID}:vendor-discovery:github-code-quality`,
    discovery_id: "github-code-quality",
    name: "Code Quality Service",
    normalized_name: "code quality service",
    source_id: "github",
    source_ids: ["github"],
    runtime_id: "demo-github-runtime",
    provider: sourceProvider("github"),
    source_status: "discovered",
    decision_state: "discovered",
    category: "engineering",
    website_url: "https://vendors.example.com/code-quality-service",
    confidence_score: 84,
    discovery_reason: "GitHub app installation and repository checks indicate a vendor integration.",
    first_observed_at: "2026-01-13T12:00:00.000Z",
    last_observed_at: "2026-01-15T09:30:00.000Z",
    signals: [
      {
        id: "github-code-quality-app",
        label: "GitHub app installation",
        source_id: "github",
        runtime_id: "demo-github-runtime",
        entity_type: "github.app_installation",
        entity_urn: `urn:cerebro:${tenantID}:github_app_installation:code-quality-service`,
        confidence_score: 84,
        observed_at: "2026-01-15T09:30:00.000Z",
        reason: "App has repository read access in three repositories.",
      },
    ],
    attributes: { source_system: "github", discovery_kind: "app_installation", repositories: "3" },
  },
  {
    urn: `urn:cerebro:${tenantID}:vendor-discovery:okta-core-sso`,
    discovery_id: "okta-core-sso",
    name: "Core SSO",
    normalized_name: "core sso",
    source_id: "okta",
    source_ids: ["okta"],
    runtime_id: "demo-okta-runtime",
    provider: sourceProvider("okta"),
    source_status: "discovered",
    decision_state: "discovered",
    category: "identity",
    website_url: "https://vendors.example.com/core-sso",
    confidence_score: 96,
    discovery_reason: "Okta application metadata matches an existing vendor record.",
    first_observed_at: "2026-01-14T12:00:00.000Z",
    last_observed_at: "2026-01-15T11:56:00.000Z",
    signals: [
      {
        id: "okta-core-sso-app",
        label: "Okta application assignment",
        source_id: "okta",
        runtime_id: "demo-okta-runtime",
        entity_type: "okta.application",
        entity_urn: `urn:cerebro:${tenantID}:okta_application:core-sso`,
        confidence_score: 96,
        observed_at: "2026-01-15T11:56:00.000Z",
        reason: "Application name and website match the vendor register.",
      },
    ],
    attributes: { source_system: "okta", discovery_kind: "application_access", duplicate_hint: coreSsoVendorURN },
  },
  {
    urn: `urn:cerebro:${tenantID}:vendor-discovery:aws-data-warehouse`,
    discovery_id: "aws-data-warehouse",
    name: "Data Warehouse",
    normalized_name: "data warehouse",
    source_id: "aws",
    source_ids: ["aws", "github"],
    runtime_id: "demo-aws-runtime",
    provider: sourceProvider("aws"),
    source_status: "discovered",
    decision_state: "linked",
    category: "data",
    website_url: "https://vendors.example.com/data-warehouse",
    confidence_score: 79,
    discovery_reason: "AWS marketplace subscription and deployment references match an existing vendor record.",
    first_observed_at: "2026-01-10T12:00:00.000Z",
    last_observed_at: "2026-01-15T11:45:00.000Z",
    linked_vendor_urn: paymentsProcessorVendorURN,
    decision_reason: "Linked from marketplace subscription review.",
    decision_updated_by: "security@example.com",
    decision_updated_at: "2026-01-15T11:50:00.000Z",
    signals: [
      {
        id: "aws-data-warehouse-marketplace",
        label: "AWS marketplace subscription",
        source_id: "aws",
        runtime_id: "demo-aws-runtime",
        entity_type: "aws.marketplace_subscription",
        entity_urn: `urn:cerebro:${tenantID}:aws_marketplace_subscription:data-warehouse`,
        confidence_score: 79,
        observed_at: "2026-01-15T11:45:00.000Z",
        reason: "Subscription is active in the production account.",
      },
      {
        id: "github-data-warehouse-deploy",
        label: "Deployment reference",
        source_id: "github",
        runtime_id: "demo-github-runtime",
        entity_type: "github.repository_file",
        entity_urn: `urn:cerebro:${tenantID}:github_repository_file:data-warehouse`,
        confidence_score: 66,
        observed_at: "2026-01-15T09:30:00.000Z",
        reason: "Deployment manifest references the service endpoint.",
      },
    ],
    attributes: { source_system: "aws", discovery_kind: "marketplace_subscription", linked_reason: "existing_vendor_match" },
  },
];

const baseQuestionnaireRuns: GRCQuestionnaireRun[] = [
  {
    id: "customer-review-acme-2026",
    run_id: "customer-review-acme-2026",
    tenant_id: tenantID,
    title: "Acme Corp security review",
    direction: "customer_security_review",
    requester: "Acme Corp",
    customer_name: "Acme Corp",
    source_filename: "acme-security-questionnaire.csv",
    source_format: "csv",
    status: "needs_input",
    owner_id: "security@example.com",
    assigned_team: "security",
    decision: "needs_input",
    decision_reason: "SOC 2 report and AI data-use answer need review.",
    due_at: "2026-01-18T12:00:00.000Z",
    created_at: "2026-01-12T12:00:00.000Z",
    updated_at: "2026-01-15T12:00:00.000Z",
    question_count: 4,
    answer_count: 4,
    ready_answer_count: 1,
    blocked_answer_count: 1,
    review_answer_count: 2,
    missing_evidence_count: 2,
    stale_evidence_count: 1,
    unassigned_count: 1,
    questions: [
      { id: "acme-q-mfa", question: "Do you enforce MFA for workforce users?", section: "Identity", required_evidence_slots: ["identity_mfa"], mapped_controls: ["SOC2-CC6.1"], answer_state: "supported", review_state: "ready", owner_id: "security@example.com" },
      { id: "acme-q-soc2", question: "Attach the latest SOC 2 report.", section: "Assurance", required_evidence_slots: ["audit_report"], mapped_controls: ["SOC2-CC7.2"], answer_state: "blocked", review_state: "blocked" },
      { id: "acme-q-encryption", question: "Is customer data encrypted at rest and in transit?", section: "Data protection", required_evidence_slots: ["encryption"], mapped_controls: ["SOC2-CC6.7"], answer_state: "partial", review_state: "needs_review", owner_id: "platform@example.com" },
      { id: "acme-q-ai", question: "Is customer data used to train AI models?", section: "AI and data use", required_evidence_slots: ["ai_data_use"], answer_state: "needs_review", review_state: "needs_review" },
    ],
    answers: [
      {
        id: "acme-a-mfa",
        question_id: "acme-q-mfa",
        question: "Do you enforce MFA for workforce users?",
        draft_answer: "Workforce MFA is enforced for SSO users. Current evidence is linked.",
        answer_state: "supported",
        review_state: "ready",
        confidence: "high",
        confidence_score: 92,
        controls: ["SOC2-CC6.1"],
        evidence_slots: [{ id: "identity_mfa", label: "MFA evidence", state: "satisfied", required: true, citation_ids: ["okta-mfa-policy"] }],
        citations: [{ id: "okta-mfa-policy", label: "Okta MFA policy", source: "okta", resource_urn: `urn:cerebro:${tenantID}:identity_policy:okta_mfa`, evidence_packet_id: "fixture-packet-1", evidence_id: "demo-evidence-identity-mfa", evidence_type: "identity_mfa", freshness_status: "current", observed_at: "2026-01-15T11:00:00.000Z" }],
        freshness: { status: "current", observed_at: "2026-01-15T11:00:00.000Z" },
      },
      {
        id: "acme-a-soc2",
        question_id: "acme-q-soc2",
        question: "Attach the latest SOC 2 report.",
        draft_answer: "No answer is ready. The current SOC 2 report is missing.",
        answer_state: "blocked",
        review_state: "blocked",
        confidence: "low",
        confidence_score: 10,
        controls: ["SOC2-CC7.2"],
        evidence_slots: [{ id: "audit_report", label: "Audit report", state: "missing", required: true, missing_reasons: ["SOC 2 report is missing."] }],
        missing_evidence: [{ id: "acme-gap-soc2", code: "missing_required_evidence", reason: "SOC 2 report is missing.", slot_id: "audit_report", review_state: "blocked" }],
        freshness: { status: "missing", reason: "Audit report is not attached." },
      },
      {
        id: "acme-a-encryption",
        question_id: "acme-q-encryption",
        question: "Is customer data encrypted at rest and in transit?",
        draft_answer: "Encryption evidence exists, but the last key rotation record is stale.",
        answer_state: "partial",
        review_state: "needs_review",
        confidence: "medium",
        confidence_score: 58,
        controls: ["SOC2-CC6.7"],
        evidence_slots: [{ id: "encryption", label: "Encryption evidence", state: "stale", required: true, citation_ids: ["kms-key-policy"] }],
        citations: [{ id: "kms-key-policy", label: "KMS key policy", source: "aws", resource_urn: `urn:cerebro:${tenantID}:aws_kms_key:customer_data`, evidence_packet_id: "fixture-packet-2", evidence_id: "demo-evidence-kms", evidence_type: "encryption", freshness_status: "stale", observed_at: "2025-10-01T00:00:00.000Z" }],
        missing_evidence: [{ id: "acme-gap-encryption", code: "stale_evidence", reason: "Key rotation evidence is older than the freshness window.", slot_id: "encryption", review_state: "needs_review" }],
        freshness: { status: "stale", observed_at: "2025-10-01T00:00:00.000Z", reason: "Key rotation evidence is stale." },
      },
      {
        id: "acme-a-ai",
        question_id: "acme-q-ai",
        question: "Is customer data used to train AI models?",
        draft_answer: "Policy language is available, but legal approval is required before sending the answer.",
        answer_state: "needs_review",
        review_state: "needs_review",
        confidence: "medium",
        confidence_score: 60,
        evidence_slots: [{ id: "ai_data_use", label: "AI and data-use evidence", state: "needs_review", required: true, citation_ids: ["ai-data-use-policy"] }],
        citations: [{ id: "ai-data-use-policy", label: "AI data-use policy", source: "policy", resource_urn: `urn:cerebro:${tenantID}:policy:ai_data_use`, evidence_packet_id: "fixture-packet-3", evidence_id: "demo-evidence-ai-policy", evidence_type: "ai_data_use", freshness_status: "current", observed_at: "2026-01-13T00:00:00.000Z" }],
        missing_evidence: [{ id: "acme-gap-ai", code: "manual_review_required", reason: "Legal approval is required before external use.", slot_id: "ai_data_use", review_state: "needs_review" }],
        freshness: { status: "current", observed_at: "2026-01-13T00:00:00.000Z" },
      },
    ],
    assignments: [
      { id: "acme-assignment-soc2", question_id: "acme-q-soc2", gap_id: "acme-gap-soc2", slot_id: "audit_report", team: "security", owner_id: "security@example.com", status: "open", reason: "Attach the current SOC 2 report.", due_at: "2026-01-17T12:00:00.000Z", created_at: "2026-01-15T11:00:00.000Z" },
      { id: "acme-assignment-ai", question_id: "acme-q-ai", gap_id: "acme-gap-ai", slot_id: "ai_data_use", team: "legal", owner_id: "legal@example.com", status: "open", reason: "Approve external AI data-use language.", due_at: "2026-01-18T12:00:00.000Z", created_at: "2026-01-15T11:05:00.000Z" },
    ],
    decisions: [],
    comments: [{ id: "acme-comment-1", question_id: "acme-q-ai", actor_id: "security@example.com", body: "Legal needs to approve the AI answer before export.", created_at: "2026-01-15T11:10:00.000Z" }],
    timeline: [
      { id: "acme-event-create", event_type: "created", actor_id: "grc@example.com", summary: "Questionnaire run created", created_at: "2026-01-12T12:00:00.000Z" },
      { id: "acme-event-process", event_type: "processed", actor_id: "security@example.com", summary: "Questionnaire answers refreshed from evidence", created_at: "2026-01-15T11:00:00.000Z" },
    ],
    attributes: { intake_format: "csv", questionnaire_urn: `urn:cerebro:${tenantID}:security_questionnaire:questionnaire_run:customer-review-acme-2026` },
  },
  {
    id: "vendor-review-core-sso-2026",
    run_id: "vendor-review-core-sso-2026",
    tenant_id: tenantID,
    title: "Core SSO vendor review",
    direction: "vendor_review",
    requester: "Core SSO",
    vendor_urn: coreSsoVendorURN,
    vendor_id: "core-sso",
    source_filename: "core-sso-security-questionnaire.csv",
    source_format: "csv",
    status: "ready_for_approval",
    owner_id: "security@example.com",
    assigned_team: "security",
    decision: "approved_with_conditions",
    decision_reason: "MFA evidence is stale and must be refreshed before renewal.",
    due_at: "2026-01-20T12:00:00.000Z",
    created_at: "2026-01-12T12:00:00.000Z",
    updated_at: "2026-01-15T12:00:00.000Z",
    question_count: 2,
    answer_count: 2,
    ready_answer_count: 1,
    blocked_answer_count: 0,
    review_answer_count: 1,
    missing_evidence_count: 1,
    stale_evidence_count: 1,
    unassigned_count: 0,
    questions: [
      { id: "core-sso-q-assurance", question: "Which assurance artifacts support the review?", section: "Assurance", required_evidence_slots: ["vendor_profile", "audit_report"], mapped_controls: ["SOC2-CC6.1"], answer_state: "supported", review_state: "ready", owner_id: "security@example.com" },
      { id: "core-sso-q-mfa", question: "Is privileged MFA evidence current?", section: "Identity", required_evidence_slots: ["vendor_profile", "identity_mfa"], mapped_controls: ["SOC2-CC6.1"], answer_state: "partial", review_state: "needs_review", owner_id: "security@example.com" },
    ],
    answers: [
      {
        id: "core-sso-a-assurance",
        question_id: "core-sso-q-assurance",
        question: "Which assurance artifacts support the review?",
        draft_answer: "SOC 2 and DPA records are linked for this vendor review.",
        answer_state: "supported",
        review_state: "ready",
        confidence: "high",
        confidence_score: 88,
        controls: ["SOC2-CC6.1"],
        evidence_slots: [{ id: "audit_report", label: "Audit report", state: "satisfied", required: true, citation_ids: ["core-sso-soc2"] }],
        citations: [{ id: "core-sso-soc2", label: "SOC 2 report", source: "graph", resource_urn: `urn:cerebro:${tenantID}:vendor_document:core_sso_soc2`, evidence_id: "evidencecas://vendor/core-sso/soc2", evidence_type: "audit_report", control_id: "SOC2-CC6.1", freshness_status: "current", observed_at: "2026-01-15T11:30:00.000Z" }],
        freshness: { status: "current", observed_at: "2026-01-15T11:30:00.000Z" },
      },
      {
        id: "core-sso-a-mfa",
        question_id: "core-sso-q-mfa",
        question: "Is privileged MFA evidence current?",
        draft_answer: "Open finding evidence indicates privileged MFA proof needs review.",
        answer_state: "partial",
        review_state: "needs_review",
        confidence: "medium",
        confidence_score: 52,
        controls: ["SOC2-CC6.1"],
        evidence_slots: [{ id: "identity_mfa", label: "MFA evidence", state: "stale", required: true, citation_ids: ["core-sso-mfa-finding"] }],
        citations: [{ id: "core-sso-mfa-finding", label: "MFA finding", source: "finding", resource_urn: `urn:cerebro:${tenantID}:finding:demo-finding-critical`, evidence_id: "demo-finding-critical", evidence_type: "identity_mfa", control_id: "SOC2-CC6.1", freshness_status: "stale", observed_at: "2026-01-15T11:45:00.000Z" }],
        missing_evidence: [{ id: "core-sso-gap-mfa", code: "stale_evidence", reason: "Privileged MFA evidence is stale.", slot_id: "identity_mfa", review_state: "needs_review" }],
        freshness: { status: "stale", observed_at: "2026-01-15T11:45:00.000Z" },
      },
    ],
    assignments: [{ id: "core-sso-run-assignment-mfa", question_id: "core-sso-q-mfa", gap_id: "core-sso-gap-mfa", slot_id: "identity_mfa", team: "security", owner_id: "security@example.com", status: "open", reason: "Refresh privileged MFA evidence.", due_at: "2026-01-18T12:00:00.000Z", created_at: "2026-01-15T11:35:00.000Z" }],
    decisions: [{ id: "core-sso-run-decision-1", actor_id: "security@example.com", decision: "approved_with_conditions", reason: "Refresh MFA proof before renewal.", created_at: "2026-01-15T12:00:00.000Z" }],
    comments: [{ id: "core-sso-run-comment-1", actor_id: "grc@example.com", body: "Vendor review is ready after MFA proof is refreshed.", created_at: "2026-01-15T11:40:00.000Z" }],
    timeline: [
      { id: "core-sso-run-event-create", event_type: "created", actor_id: "grc@example.com", summary: "Questionnaire run created", created_at: "2026-01-12T12:00:00.000Z" },
      { id: "core-sso-run-event-decision", event_type: "decision_recorded", actor_id: "security@example.com", summary: "Questionnaire decision recorded", created_at: "2026-01-15T12:00:00.000Z" },
    ],
    attributes: { legacy_review_id: "core-sso-qnr-2026", questionnaire_urn: `urn:cerebro:${tenantID}:security_questionnaire:questionnaire_run:vendor-review-core-sso-2026` },
  },
];

const cloneVendorDiscovery = (discovery: GRCVendorDiscovery): GRCVendorDiscovery => ({
  ...discovery,
  source_ids: discovery.source_ids ? [...discovery.source_ids] : undefined,
  signals: discovery.signals?.map((signal) => ({
    ...signal,
    attributes: signal.attributes ? { ...signal.attributes } : undefined,
  })),
  attributes: discovery.attributes ? { ...discovery.attributes } : undefined,
});

const cloneVendor = (vendor: GRCVendor): GRCVendor => structuredClone(vendor);
const cloneQuestionnaireRun = (run: GRCQuestionnaireRun): GRCQuestionnaireRun => structuredClone(run);

const fixtureCreatedVendors: GRCVendor[] = [];
let currentVendors: GRCVendor[] = baseVendors.map(cloneVendor);
let vendorDiscoveries: GRCVendorDiscovery[] = baseVendorDiscoveries.map(cloneVendorDiscovery);
let questionnaireRuns: GRCQuestionnaireRun[] = baseQuestionnaireRuns.map(cloneQuestionnaireRun);

export const resetCerebroFixtureStateForTests = () => {
  fixtureCreatedVendors.length = 0;
  currentVendors = baseVendors.map(cloneVendor);
  vendorDiscoveries = baseVendorDiscoveries.map(cloneVendorDiscovery);
  questionnaireRuns = baseQuestionnaireRuns.map(cloneQuestionnaireRun);
  fixtureEnabledFrameworks = null;
  resetFindingRuleFixturesForTests();
  resetAssetRiskFixturesForTests();
};

const allFixtureVendors = () => [...fixtureCreatedVendors, ...currentVendors];

const assetReports = [
  {
    id: "demo-report-1",
    tenant_id: tenantID,
    asset_urn: repoURN,
    source_id: "github",
    reason: "Sensitive folder path should be reviewed",
    reporter: "local-developer",
    triage_status: "submitted",
    attributes: { label: "public-demo", entity_type: "repository" },
    created_at: "2026-01-15T11:00:00.000Z",
    updated_at: "2026-01-15T11:00:00.000Z",
  },
];

const coverageBlindSpots = [
  {
    source_id: "github",
    dimension_id: "repo.secrets",
    dimension_type: "code_scanning",
    title: "Secret scanning needs reviewer confirmation",
    state: "warning",
    support_level: "partial",
    high_value: true,
    blind_spot: true,
    evidence_types: ["security_review"],
    control_domains: ["vulnerability_management"],
    control_refs: [{ framework_name: "SOC 2", framework_id: "soc2", control_id: "CC7.2" }],
  },
];

const coverageSummaries = [
  { source_id: "okta", total: 3, healthy: 3, stale: 0, missing: 0, blind_spots: 0 },
  { source_id: "github", total: 4, healthy: 2, stale: 1, missing: 1, blind_spots: 1 },
  { source_id: "aws", total: 5, healthy: 4, stale: 1, missing: 0, blind_spots: 0 },
];

const dashboardFixture = () => ({
  summary: {
    open_findings: 3,
    critical_findings: 1,
    high_findings: 1,
    overdue_findings: 1,
    unassigned: 1,
    controls_failing: 1,
    evidence_items: evidence.length,
    connectors: connectors.length,
    stale_connectors: 1,
  },
  findings,
  controls,
  evidence,
  connectors,
  source_summaries: sourceSummaries,
  coverage_blind_spots: coverageBlindSpots,
  coverage_summaries: coverageSummaries,
  generated_at: generatedAt,
});

const controlFamilyCount = (rows: typeof controls) =>
  new Set(rows.map((control) => control.owner_domain || control.framework_id)).size;

const frameworkReadiness = (rows: typeof controls) => {
  const auditorReady = rows.filter((control) => control.status === "passing").length;
  const needsEnrichment = rows.filter((control) => control.missing_evidence_items > 0 || control.stale_evidence_items > 0).length;
  return {
    auditor_ready_controls: auditorReady,
    needs_enrichment_controls: needsEnrichment,
    placeholder_controls: 0,
  };
};

const frameworkCoverage = (rows: typeof controls) => ({
  selected_controls: rows.length,
  mapped_controls: rows.filter((control) => control.mapped_rules.length > 0).length,
  mapped_rules: rows.reduce((total, control) => total + control.mapped_rules.length, 0),
});

const countLabel = (count: number, singular: string, plural = `${singular}s`) =>
  `${count} ${count === 1 ? singular : plural}`;

const frameworkMaturity = (rows: typeof controls) => {
  const averageScore = rows.length === 0
    ? 0
    : Math.round(rows.reduce((total, control) => total + (control.evidence_score ?? 0), 0) / rows.length);
  const openFindings = rows.reduce((total, control) => total + control.open_findings, 0);
  return {
    score: averageScore,
    status: averageScore >= 85 ? "audit_ready" : averageScore >= 70 ? "measured" : "needs_review",
    summary: `${countLabel(rows.length, "measured control")} with ${countLabel(openFindings, "open finding")}.`,
  };
};

const frameworkGapActions = (rows: typeof controls) => {
  const missing = rows.filter((control) => control.missing_evidence_items > 0).length;
  const stale = rows.filter((control) => control.stale_evidence_items > 0).length;
  return [
    missing > 0 ? { code: "collect_missing_evidence", label: "Collect missing evidence", priority: 1, count: missing } : null,
    stale > 0 ? { code: "refresh_stale_evidence", label: "Refresh stale evidence", priority: 2, count: stale } : null,
    { code: "export_audit_packet", label: "Export current packet", priority: 3, count: rows.length },
  ].filter(Boolean);
};

const normalizeFrameworkQuery = (value: string) =>
  value.trim().toLowerCase().replace(/[^a-z0-9]+/g, "");

const controlsForFrameworkParam = (params?: URLSearchParams) => {
  const framework = normalizeFrameworkQuery(params?.get("framework") ?? "");
  if (!framework) return controls;
  return controls.filter((control) =>
    [control.framework_id, control.framework_name, control.framework_version]
      .filter(Boolean)
      .some((value) => normalizeFrameworkQuery(value ?? "") === framework),
  );
};

const frameworkRecord = ({
  description,
  id,
  name,
  rows,
  version,
}: {
  description: string;
  id: string;
  name: string;
  rows: typeof controls;
  version: string;
}) => ({
  id,
  name,
  version,
  lifecycle: "active",
  description,
  controls: rows,
  family_count: controlFamilyCount(rows),
  control_count: rows.length,
  coverage: frameworkCoverage(rows),
  readiness: frameworkReadiness(rows),
  maturity: frameworkMaturity(rows),
  gap_actions: frameworkGapActions(rows),
});

const frameworksFixture = () => ({
  version: "fixture-1",
  frameworks: [
    frameworkRecord({
      id: "soc2",
      name: "SOC 2",
      version: "2024",
      description: "SOC 2 control coverage, evidence gaps, and open findings.",
      rows: controls.filter((control) => control.framework_id === "soc2"),
    }),
    frameworkRecord({
      id: "iso27001",
      name: "ISO 27001",
      version: "2022",
      description: "ISO 27001 control coverage, evidence gaps, and open findings.",
      rows: controls.filter((control) => control.framework_id === "iso27001"),
    }),
    // Catalog-only frameworks: the real catalog leaves most ids empty and
    // carries no per-control packet rows here, so neither do these.
    catalogFrameworkRecord("CIS AWS Foundations Benchmark v2.0", "2.0", "CIS AWS Foundations Benchmark configuration checks for AWS accounts.", 58, 50),
    catalogFrameworkRecord("NIST 800-53 r5", "r5", "NIST SP 800-53 Rev. 5 security and privacy controls.", 324, 687),
    catalogFrameworkRecord("PCI DSS v4.0.1", "4.0.1", "PCI DSS requirements for cardholder data environments.", 116, 413),
    catalogFrameworkRecord("CSA CCM v4.0", "4.0", "Cloud Controls Matrix. Rules are not mapped yet.", 197, 0, "upcoming"),
  ],
  generated_at: generatedAt,
});

const catalogFrameworkRecord = (name: string, version: string, description: string, controlCount: number, mappedRules: number, lifecycle = "active") => ({
  name,
  framework_version: version,
  lifecycle,
  description,
  family_count: 0,
  control_count: controlCount,
  coverage: { selected_controls: controlCount, mapped_controls: 0, unmapped_controls: controlCount, mapped_rules: mappedRules },
});

const fixtureDefaultEnabledFrameworks = ["SOC 2", "ISO 27001", "CIS AWS Foundations Benchmark v2.0"];
let fixtureEnabledFrameworks: string[] | null = null;

// Mirrors GET/PUT /grc/framework-settings: canonical names in catalog order,
// unknown or upcoming frameworks rejected, defaults until the first save.
const frameworkSettingsFixture = (method: string, body?: string) => {
  const catalog = frameworksFixture().frameworks;
  if (method === "PUT") {
    let requested: unknown;
    try {
      requested = body ? (JSON.parse(body) as { enabled_frameworks?: unknown }).enabled_frameworks : undefined;
    } catch {
      requested = undefined;
    }
    if (!Array.isArray(requested)) {
      return jsonFixture({ error: "enabled_frameworks is required" }, 400);
    }
    const wanted = new Set(requested.map((value) => String(value).trim().toLowerCase()).filter(Boolean));
    const unknown = [...wanted].filter((value) => !catalog.some((framework) => framework.lifecycle !== "upcoming" && framework.name.toLowerCase() === value));
    if (unknown.length > 0) {
      return jsonFixture({ error: `unknown compliance framework: "${unknown[0]}"` }, 400);
    }
    fixtureEnabledFrameworks = catalog.filter((framework) => wanted.has(framework.name.toLowerCase())).map((framework) => framework.name);
  }
  return jsonFixture({
    settings: {
      tenant_id: tenantID,
      enabled_frameworks: fixtureEnabledFrameworks ?? fixtureDefaultEnabledFrameworks,
      ...(fixtureEnabledFrameworks ? { updated_at: generatedAt } : {}),
    },
    persisted: fixtureEnabledFrameworks !== null,
  });
};

const reportDefinitionsFixture = () => ({
  reports: [
    {
      id: "control-evidence-packet",
      name: "Control evidence packet",
      description: "Control readiness, evidence links, findings, and export metadata.",
      parameters: [
        { id: "tenant_id", description: "Tenant identifier" },
        { id: "profile", description: "Control profile ID", required: true },
        { id: "framework", description: "Framework filter" },
      ],
    },
    {
      id: "finding-audit-packet",
      name: "Finding audit packet",
      description: "Finding detail, linked evidence, graph context, and mapped controls.",
      parameters: [
        { id: "tenant_id", description: "Tenant identifier" },
        { id: "finding_id", description: "Finding ID", required: true },
      ],
    },
  ],
  generated_at: generatedAt,
});

const reportSchedulesFixture = () => ({
  schedules: [
    {
      id: "fixture-control-packet-daily",
      tenant_id: tenantID,
      report_id: "control-evidence-packet",
      parameters: { profile: "soc2-security-core", framework: "SOC 2" },
      interval_seconds: 86400,
      enabled: true,
      next_run_at: "2026-01-16T12:00:00.000Z",
      last_run_at: "2026-01-15T12:00:00.000Z",
      created_at: "2026-01-10T12:00:00.000Z",
      updated_at: generatedAt,
    },
  ],
  generated_at: generatedAt,
});

const vulnerabilityObservationFixtures = [
  {
    id: "vobs-strix-1",
    profile_id: "strix",
    source_id: "strix",
    scanner: "strix",
    source_record_id: "strix-finding-1",
    correlation_key: "cve-2024-3094|payments-api",
    format: "strix",
    title: "Backdoored xz-utils in base image",
    class: "container_image",
    primary_vulnerability_id: "CVE-2024-3094",
    vulnerability_ids: ["CVE-2024-3094"],
    severity: "critical",
    source_severity: "CRITICAL",
    cvss_score: 10,
    status: "open",
    asset: { type: "service", identifier: "payments-api", name: "payments-api" },
    package: { ecosystem: "apk", name: "xz-libs", version: "5.6.0", fixed_version: "5.6.2" },
    first_seen_at: generatedAt,
    last_seen_at: generatedAt,
    observed_at: generatedAt,
    ingested_at: generatedAt,
  },
  {
    id: "vobs-scanner-1",
    profile_id: "internal-scanner",
    source_id: "internal-scanner",
    source_record_id: "scan-77",
    correlation_key: "cve-2024-3094|payments-api",
    format: "generic",
    title: "xz-utils supply chain compromise",
    class: "package",
    primary_vulnerability_id: "CVE-2024-3094",
    vulnerability_ids: ["CVE-2024-3094"],
    severity: "high",
    status: "open",
    asset: { type: "service", identifier: "payments-api", name: "payments-api" },
    observed_at: generatedAt,
    ingested_at: generatedAt,
  },
  {
    id: "vobs-posture-1",
    profile_id: "cloud-posture",
    source_id: "cloud-posture",
    scanner: "prowler",
    source_record_id: "posture-check-1",
    correlation_key: "s3-bucket-public-read|arn:aws:s3:::example-public-assets",
    format: "ocsf",
    title: "S3 bucket allows public read access",
    description: "The bucket policy grants s3:GetObject to every principal.",
    class: "misconfiguration",
    severity: "high",
    status: "open",
    asset: { type: "aws_s3_bucket", identifier: "arn:aws:s3:::example-public-assets", name: "example-public-assets" },
    check_id: "s3_bucket_public_read",
    check_name: "Ensure S3 buckets do not allow public read access",
    source_url: "https://scanner.example.com/findings/posture-check-1",
    scan_id: "scan-2026-01-15",
    impact: "Anyone on the internet can list and download objects stored in the bucket.",
    tags: ["public-exposure", "storage"],
    exploit_available: false,
    remediation: {
      guidance: "Remove the public principal from the bucket policy and enable S3 Block Public Access on the account.",
      fix_available: true,
      fix_reference: "https://docs.example.com/s3/block-public-access",
      effort: "low",
    },
    cloud: {
      provider: "aws",
      account_id: "123456789012",
      account_name: "example-production",
      region: "us-east-1",
      service: "s3",
      resource_type: "AWS::S3::Bucket",
      resource_id: "arn:aws:s3:::example-public-assets",
    },
    compliance: [
      { framework: "CIS AWS Foundations 3.0", controls: ["2.1.4"] },
      { framework: "SOC 2", controls: ["CC6.1", "CC6.6"] },
    ],
    references: ["https://docs.example.com/s3/bucket-policies"],
    attributes: { policy_statement_sid: "PublicRead" },
    first_seen_at: generatedAt,
    last_seen_at: generatedAt,
    observed_at: generatedAt,
    ingested_at: generatedAt,
  },];

const vulnerabilityObservationDetailFixture = (observationID: string) => {
  const observation = vulnerabilityObservationFixtures.find((candidate) => candidate.id === observationID);
  if (!observation) return null;
  if (observation.id !== "vobs-posture-1") return observation;
  return {
    ...observation,
    evidence: {
      detail: "Bucket policy statement PublicRead allows Principal \"*\".",
      analysis: "The statement is not limited by a condition, so it applies to anonymous requests.",
      extracted: ["Principal: *", "Action: s3:GetObject"],
      request: "GET /example-object HTTP/1.1\nHost: example-public-assets.s3.amazonaws.com",
      response: "HTTP/1.1 200 OK\nContent-Type: text/plain",
    },
    source_record: {
      check_id: "s3_bucket_public_read",
      status: "FAIL",
      resource_arn: "arn:aws:s3:::example-public-assets",
      account_id: "123456789012",
      region: "us-east-1",
    },
  };
};
const vulnerabilitySummaryFixture = () => ({
  total: 3,
  open: 3,
  distinct_open_vulnerabilities: 2,
  multi_source_open: 2,
  oldest_open_seen_at: generatedAt,
  by_severity: { critical: 1, high: 2, medium: 0, low: 0, info: 0, unknown: 0 },
  by_class: { container_image: 1, package: 1, misconfiguration: 1 },
  by_status: { open: 3 },
  by_scanner: { prowler: 1, strix: 1 },
  by_source: [
    { source_id: "cloud-posture", total: 1, open: 1, by_severity: { high: 1 }, last_ingest_at: generatedAt },
    { source_id: "internal-scanner", total: 1, open: 1, by_severity: { high: 1 }, last_ingest_at: generatedAt },
    { source_id: "strix", total: 1, open: 1, by_severity: { critical: 1 }, last_ingest_at: generatedAt },
  ],
  profiles: 2,
  profiles_needing_attention: 1,
});

type ProfileLifecycleFixtureState = { enabled?: boolean; pullIntervalSeconds?: number; deleted?: boolean };

const profileLifecycleFixtureState = new Map<string, ProfileLifecycleFixtureState>();

const vulnerabilityProfileFixtures = () => vulnerabilityProfileBaseFixtures()
  .filter((profile) => !profileLifecycleFixtureState.get(profile.id)?.deleted)
  .map((profile) => {
    const state = profileLifecycleFixtureState.get(profile.id);
    if (!state) return profile;
    return {
      ...profile,
      enabled: state.enabled ?? profile.enabled,
      pull_interval_seconds: profile.pull_kind ? state.pullIntervalSeconds ?? profile.pull_interval_seconds : undefined,
    };
  });

const vulnerabilityProfileLifecycleFixtureResponse = (method: string, path: string, body?: string) => {
  const match = /^vulnerabilities\/profiles\/([^/]+)(\/sync)?$/.exec(path);
  if (!match) return null;
  const profileID = safeDecode(match[1]);
  const profile = vulnerabilityProfileFixtures().find((item) => item.id === profileID);
  if (!profile) return jsonFixture({ error: "vulnerability profile not found" }, 404);
  const state = profileLifecycleFixtureState.get(profileID) ?? {};
  if (match[2] && method === "POST") {
    return jsonFixture({ profile_id: profileID, status: "queued", queued_at: generatedAt, pages: 0 });
  }
  if (match[2]) return null;
  if (method === "DELETE") {
    profileLifecycleFixtureState.set(profileID, { ...state, deleted: true });
    return jsonFixture({ deleted: true, profile_id: profileID });
  }
  if (method === "PATCH") {
    let update: { enabled?: unknown; pull?: { interval_seconds?: unknown } } = {};
    try {
      update = body ? JSON.parse(body) as typeof update : {};
    } catch {
      return jsonFixture({ error: "Malformed JSON request body." }, 400);
    }
    const next = { ...state };
    if (typeof update.enabled === "boolean") next.enabled = update.enabled;
    const interval = update.pull?.interval_seconds;
    if (typeof interval === "number") {
      if (!profile.pull_kind) return jsonFixture({ error: "unknown pull kind \"\"" }, 400);
      if (interval < 300 || interval > 604800) return jsonFixture({ error: "pull interval must be between 5m0s and 168h0m0s" }, 400);
      next.pullIntervalSeconds = interval;
    }
    profileLifecycleFixtureState.set(profileID, next);
    return jsonFixture({ ...profile, enabled: next.enabled ?? profile.enabled, pull_interval_seconds: next.pullIntervalSeconds ?? profile.pull_interval_seconds });
  }
  return null;
};

const vulnerabilityProfileBaseFixtures = () => [
  {
    tenant_id: "writer",
    id: "strix",
    source_id: "strix",
    display_name: "Strix",
    format: "strix",
    enabled: true,
    mapping_version: 0,
    transports: ["push_api", "mcp"],
    pull_kind: "strix",
    pull_interval_seconds: 3600,
    last_ingest_at: generatedAt,
    last_status: "healthy",
    created_at: generatedAt,
    updated_at: generatedAt,
  },
  {
    tenant_id: "writer",
    id: "internal-scanner",
    source_id: "internal-scanner",
    display_name: "Internal scanner",
    format: "generic",
    enabled: true,
    mapping_version: 0,
    transports: ["push_api", "mcp"],
    last_ingest_at: generatedAt,
    last_status: "pending_mapping",
    draft_created_at: generatedAt,
    draft_mapping: {
      mapping: { records_path: "results", fields: { title: { path: "name" }, severity: { path: "risk" } } },
      report: {
        detected_format: "generic",
        records_path: "results",
        sample_size: 12,
        fields: {
          asset_identifier: { path: "host", confidence: 0.82, coverage: 1, reason: "name matches asset" },
          severity: { path: "risk", confidence: 0.9, coverage: 1, reason: "values look like severities" },
          title: { path: "name", confidence: 0.95, coverage: 1, reason: "name matches title" },
        },
        confidence: 0.88,
        ready_to_activate: true,
      },
    },
    created_at: generatedAt,
    updated_at: generatedAt,
  },
];

const vulnerabilityFixtureFor = (path: string, searchParams?: URLSearchParams) => {
  if (path === "vulnerabilities/summary") return vulnerabilitySummaryFixture();
  if (path === "vulnerabilities/profiles") return { profiles: vulnerabilityProfileFixtures() };
  if (path !== "vulnerabilities") return null;
  const sourceID = searchParams?.get("source_id") ?? "";
  const severity = searchParams?.get("severity") ?? "";
  const status = searchParams?.get("status") ?? "";
  const scanners = (searchParams?.getAll("scanner") ?? []).map((value) => value.toLowerCase());
  const checkID = searchParams?.get("check_id") ?? "";
  const cloudAccountID = searchParams?.get("cloud_account_id") ?? "";
  const cloudRegion = searchParams?.get("cloud_region") ?? "";
  const exploitAvailable = searchParams?.get("exploit_available") ?? "";
  const fixAvailable = searchParams?.get("fix_available") ?? "";
  return {
    observations: vulnerabilityObservationFixtures.filter((observation) => {
      const fields = observation as { check_id?: string; cloud?: { account_id?: string; region?: string }; exploit_available?: boolean; remediation?: { fix_available?: boolean } };
      return (!sourceID || observation.source_id === sourceID) &&
        (!severity || observation.severity === severity) &&
        (!status || observation.status === status) &&
        (scanners.length === 0 || scanners.includes((observation.scanner ?? "").toLowerCase())) &&
        (!checkID || fields.check_id === checkID) &&
        (!cloudAccountID || fields.cloud?.account_id === cloudAccountID) &&
        (!cloudRegion || fields.cloud?.region === cloudRegion) &&
        (!exploitAvailable || String(fields.exploit_available) === exploitAvailable) &&
        (!fixAvailable || String(fields.remediation?.fix_available) === fixAvailable);
    }),
  };
};

const vulnerabilityObservationFixtureResponse = (path: string) => {
  const match = /^vulnerabilities\/observations\/([^/]+)$/.exec(path);
  if (!match) return null;
  const observation = vulnerabilityObservationDetailFixture(safeDecode(match[1]));
  return observation
    ? jsonFixture({ observation })
    : jsonFixture({ error: "vulnerability observation not found" }, 404);
};

const customDashboardsFixture = () => ({
  dashboards: [
    {
      id: "fixture-program-overview",
      tenant_id: tenantID,
      workspace_id: "fixture-workspace",
      owner_user_id: "local-developer",
      name: "Program overview",
      description: "Findings, framework coverage, and connector health.",
      visibility: "workspace",
      schema_version: 1,
      layout: { columns: 12 },
      widgets: [
        { id: "overview-summary", type: "summary_metrics", title: "Program summary", query: { endpoint: "/grc/dashboard", params: { limit: 100 } }, layout: { x: 0, y: 0, w: 12, h: 2 } },
        { id: "overview-findings", type: "findings_table", title: "Open findings", query: { endpoint: "/grc/findings", params: { status: "open", limit: 10 } }, layout: { x: 0, y: 2, w: 8, h: 4 } },
      ],
      filters: {},
      created_by: "local-developer",
      updated_by: "local-developer",
      created_at: "2026-01-12T12:00:00.000Z",
      updated_at: generatedAt,
    },
  ],
  generated_at: generatedAt,
});

const customDashboardDetailFixture = (dashboardID: string) => {
  const dashboard = customDashboardsFixture().dashboards.find((item) => item.id === dashboardID) ?? customDashboardsFixture().dashboards[0];
  return {
    dashboard: {
      ...dashboard,
      id: dashboardID || dashboard.id,
    },
    generated_at: generatedAt,
  };
};

const riskScoringConfigFixture = (params?: URLSearchParams) => ({
  config: {
    tenant_id: params?.get("tenant_id")?.trim() || "local",
    thresholds: { critical: 85, high: 70, medium: 40 },
    signals: {
      epss_high: 0.7,
      epss_elevated: 0.2,
      cvss_critical: 9,
      cvss_high: 7,
      private_network_likelihood_cap: 35,
    },
    relation_weights: {
      can_admin: 10,
      can_assume: 8,
      can_impersonate: 8,
      can_perform: 8,
      can_reach: 7,
      acted_on: 5,
      has_evidence: 5,
      supports: 5,
      assigned_to: 4,
      member_of: 4,
      runs_as: 4,
      has_finding: 3,
      has_identifier: 1,
      has_classification: 1,
      tagged_as: 1,
      default: 2,
    },
    factor_weights: {
      external_exposure: { likelihood: 35 },
      critical_asset: { impact: 35 },
      privileged_actor: { likelihood: 10, impact: 15 },
      known_exploited: { likelihood: 35 },
      epss_high: { likelihood: 25 },
      limited_evidence: { confidence: -15 },
    },
    model_version: "likelihood-impact-v2",
    updated_at: generatedAt,
  },
  persisted: false,
});

const controlArchetypesFixture = () => {
  const archetypes: GRCControlArchetype[] = controls.map((control) => ({
    id: `${control.framework_id}-${control.control_id.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
    family_id: slugField(control.owner_domain || control.framework_id),
    family_name: control.owner_domain || control.framework_name,
    family_description: `${control.owner_domain || control.framework_name} controls prepared for local UI development.`,
    recommended: control.status !== "passing",
    control: {
      id: `${control.framework_id}:${control.control_id}`,
      framework_id: control.framework_id,
      framework_name: control.framework_name,
      framework_version: control.framework_version,
      control_id: control.control_id,
      title: control.title,
      objective: control.title,
      owner_domain: control.owner_domain,
      freshness_sla: "30d",
      evidence_expectations: [
        {
          id: `${control.control_id}-expectation`,
          title: `${control.control_id} evidence`,
          type: "automated",
          required: true,
          status: control.status === "passing" ? "ready" : "needs_review",
          quality: control.evidence_quality,
        },
      ],
    },
  }));
  return { version: "fixture-1", archetypes, generated_at: generatedAt };
};

const controlCoverageControls = (rows = controls) => rows.map((control) => ({
  framework_id: control.framework_id,
  framework_name: control.framework_name,
  framework_version: control.framework_version,
  family_id: slugField(control.owner_domain || control.framework_id),
  family_name: control.owner_domain || control.framework_name,
  control_id: control.control_id,
  title: control.title,
  owner_domain: control.owner_domain,
  tags: [control.framework_id, slugField(control.owner_domain || "control")],
  evidence_expectation_ids: [`${control.control_id}-expectation`],
  audit_readiness: {
    status: control.status,
    score: control.evidence_score ?? 75,
  },
  coverage_status: control.mapped_rules.length > 0 ? "mapped" : "unmapped",
  rule_count: control.mapped_rules.length,
  mapped_rules: control.mapped_rules,
  evidence_plan: {
    expectations: [{
      id: `${control.control_id}-expectation`,
      title: `${control.control_id} evidence`,
      type: "automated",
      required: true,
      status: control.status === "passing" ? "ready" : "needs_review",
      quality: control.evidence_quality,
    }],
  },
}));

const controlPackSummary = (rows = controls) => ({
  archetypes: rows.length,
  controls: rows.length,
  families: controlFamilyCount(rows),
  mapped_controls: rows.filter((control) => control.mapped_rules.length > 0).length,
  unmapped_controls: rows.filter((control) => control.mapped_rules.length === 0).length,
  mapped_rules: rows.reduce((total, control) => total + control.mapped_rules.length, 0),
  auditor_ready_controls: rows.filter((control) => control.status === "passing").length,
  needs_enrichment_controls: rows.filter((control) => control.status !== "passing").length,
  placeholder_controls: 0,
});

const controlProfilesFixture = () => ({
  profiles: [
    {
      id: "soc2-security-core",
      name: "SOC 2 security core",
      description: "SOC 2 controls used by the fixture audit packet.",
      summary: {
        selected_controls: controls.filter((control) => control.framework_id === "soc2").length,
        mapped_controls: controls.filter((control) => control.framework_id === "soc2" && control.mapped_rules.length > 0).length,
        unmapped_controls: 0,
        mapped_rules: controls.filter((control) => control.framework_id === "soc2").reduce((total, control) => total + control.mapped_rules.length, 0),
        auditor_ready_controls: controls.filter((control) => control.framework_id === "soc2" && control.status === "passing").length,
        needs_enrichment_controls: controls.filter((control) => control.framework_id === "soc2" && control.status !== "passing").length,
        placeholder_controls: 0,
      },
      controls: controlCoverageControls(controls.filter((control) => control.framework_id === "soc2")),
    },
    {
      id: "iso-technology-controls",
      name: "ISO technology controls",
      description: "ISO 27001 controls used by the fixture audit packet.",
      summary: {
        selected_controls: controls.filter((control) => control.framework_id === "iso27001").length,
        mapped_controls: controls.filter((control) => control.framework_id === "iso27001" && control.mapped_rules.length > 0).length,
        unmapped_controls: 0,
        mapped_rules: controls.filter((control) => control.framework_id === "iso27001").reduce((total, control) => total + control.mapped_rules.length, 0),
        auditor_ready_controls: controls.filter((control) => control.framework_id === "iso27001" && control.status === "passing").length,
        needs_enrichment_controls: controls.filter((control) => control.framework_id === "iso27001" && control.status !== "passing").length,
        placeholder_controls: 0,
      },
      controls: controlCoverageControls(controls.filter((control) => control.framework_id === "iso27001")),
    },
  ],
  generated_at: generatedAt,
});

const controlPackPreviewFixture = () => ({
  preview: {
    version: "fixture-1",
    coverage: {
      id: "fixture-preview",
      name: "Fixture control preview",
      description: "Selected controls, mapped rules, and evidence expectations.",
      summary: controlPackSummary(),
      controls: controlCoverageControls(),
      unmapped_controls: [],
    },
    summary: controlPackSummary(),
    files: {
      "extension.yaml": "id: fixture-control-pack\nname: Fixture control pack\n",
      "controls.yaml": controls.map((control) => `- id: ${control.control_id}\n  title: ${control.title}`).join("\n"),
      "profiles.yaml": "profiles:\n  - id: soc2-security-core\n    controls: 2\n",
      "coverage.yaml": "coverage:\n  mapped_rules: 3\n  placeholder_controls: 0\n",
    },
  },
  generated_at: generatedAt,
});

const trendsFixture = () => ({
  interval: "week",
  start: "2025-12-08",
  end: "2026-01-15",
  points: [
    { date: "2025-12-08", opened: 2, opened_critical: 0, opened_high: 1, closed: 1, closed_critical: 0, closed_high: 0, closed_sla_breached: 0, avg_time_to_close_seconds: 172800, open_total: 4 },
    { date: "2025-12-15", opened: 3, opened_critical: 1, opened_high: 1, closed: 2, closed_critical: 0, closed_high: 1, closed_sla_breached: 1, avg_time_to_close_seconds: 259200, open_total: 5 },
    { date: "2025-12-22", opened: 1, opened_critical: 0, opened_high: 0, closed: 3, closed_critical: 1, closed_high: 1, closed_sla_breached: 0, avg_time_to_close_seconds: 216000, open_total: 3 },
    { date: "2025-12-29", opened: 4, opened_critical: 1, opened_high: 2, closed: 2, closed_critical: 0, closed_high: 1, closed_sla_breached: 1, avg_time_to_close_seconds: 302400, open_total: 5 },
    { date: "2026-01-05", opened: 2, opened_critical: 0, opened_high: 1, closed: 1, closed_critical: 0, closed_high: 0, closed_sla_breached: 0, avg_time_to_close_seconds: 198000, open_total: 6 },
    { date: "2026-01-12", opened: 1, opened_critical: 0, opened_high: 0, closed: 4, closed_critical: 1, closed_high: 1, closed_sla_breached: 0, avg_time_to_close_seconds: 244800, open_total: 3 },
  ],
  aging_buckets: [
    { id: "0-7", label: "0-7 days", min_days: 0, max_days: 7, count: 1 },
    { id: "8-30", label: "8-30 days", min_days: 8, max_days: 30, count: 1 },
    { id: "31+", label: "31+ days", min_days: 31, count: 1 },
  ],
  summary: {
    total_opened: 13,
    total_closed: 13,
    net: 0,
    current_open: 3,
    peak_open: 6,
    opened_critical: 2,
    opened_high: 5,
    closed_critical: 2,
    closed_high: 4,
    closed_sla_breached: 2,
    avg_time_to_close_seconds: 232200,
    closed_sla_breached_rate: 0.15,
  },
  targets: { mttr_seconds: 259200, backlog: 5, sla_days: 14 },
  comparison: {
    previous_start: "2025-10-27",
    previous_end: "2025-12-07",
    opened_delta: -2,
    closed_delta: 3,
    current_open_delta: -1,
    avg_time_to_close_seconds_delta: -28800,
    closed_sla_breached_delta: -1,
  },
  accuracy: { status_history: "fixture", caveat: "Local fixture data is deterministic and not a live operational metric." },
  generated_at: generatedAt,
});

const assetSurface = (asset: (typeof assets)[number]) => asset.surface ?? "asset";

type FixtureCanonicalFields = Pick<GRCInventoryAsset, "provider" | "account" | "region" | "service" | "resource_type" | "native_id" | "environment" | "provenance" | "vulnerabilities">;

// Synthetic canonical fields and vulnerability summaries for fixture mode; the
// live service derives these from source attributes and graph relations.
const fixtureInventoryCanonical: Record<string, FixtureCanonicalFields> = {
  [apiURN]: {
    provider: "aws",
    account: "demo-account",
    region: "us-east-1",
    service: "ecs",
    resource_type: "ecs.service",
    native_id: "payments-api",
    environment: "production",
    provenance: { class: "gitops", tool: "terraform", repository: "demo-org/infrastructure", evidence: ["tag:managed-by"] },
    vulnerabilities: { count: 2, high: 1, medium: 1, max_severity: "high", known_exploited: 1, top_cves: ["CVE-2099-0001", "CVE-2099-0002"], packages: ["demo-http"], package_count: 3 },
  },
  [bucketURN]: {
    provider: "aws",
    account: "demo-account",
    region: "us-east-1",
    service: "s3",
    resource_type: "s3.bucket",
    native_id: "audit-bucket",
    environment: "production",
    provenance: { class: "manual", actor: "console-user", evidence: ["created_by"] },
    vulnerabilities: { count: 0 },
  },
  [repoURN]: {
    provider: "github",
    account: "demo-org",
    service: "github",
    resource_type: "repository",
    native_id: "demo-org/public-demo",
    provenance: { class: "unknown" },
    vulnerabilities: { count: 1, critical: 1, max_severity: "critical", top_cves: ["CVE-2099-0003"], packages: ["demo-yaml"], package_count: 12 },
  },
  [deviceURN]: {
    provider: "sentinelone",
    service: "sentinelone",
    resource_type: "agent",
    native_id: "agent-1",
    provenance: { class: "unknown" },
    vulnerabilities: { count: 1, medium: 1, max_severity: "medium", top_cves: ["CVE-2099-0002"], packages: ["demo-http"], package_count: 1 },
  },
};

const fixtureInventoryPackages = [
  { urn: `urn:cerebro:${tenantID}:package:npm:demo-http`, name: "demo-http", ecosystem: "npm", purl: "pkg:npm/demo-http@1.2.3", version: "1.2.3", canonical: true, assets: [apiURN, deviceURN] },
  { urn: `urn:cerebro:${tenantID}:package:pypi:demo-yaml`, name: "demo-yaml", ecosystem: "pypi", purl: "pkg:pypi/demo-yaml@5.0.0", version: "5.0.0", canonical: true, assets: [repoURN] },
];

const fixtureInventoryAsset = (asset: (typeof assets)[number]) => ({
  ...asset,
  provider: asset.source_id?.toLowerCase(),
  resource_type: asset.entity_type,
  provenance: { class: "unknown" },
  vulnerabilities: { count: 0 },
  ...fixtureInventoryCanonical[asset.urn],
} as (typeof assets)[number] & FixtureCanonicalFields);

const fixtureSeverityRank = (severity?: string) => ({ critical: 4, high: 3, medium: 2, low: 1 } as Record<string, number>)[(severity ?? "").toLowerCase()] ?? 0;

const fixtureCSVMatch = (filter: string | null | undefined, value?: string) => {
  const values = (filter ?? "").split(",").map((item) => item.trim().toLowerCase()).filter(Boolean);
  return values.length === 0 || values.includes((value ?? "").trim().toLowerCase());
};

const fixturePackageAssetURNs = (params?: URLSearchParams) => {
  const name = params?.get("package")?.trim().toLowerCase() || params?.get("name")?.trim().toLowerCase();
  const purl = params?.get("purl")?.trim().toLowerCase();
  if (!name && !purl) return null;
  const matches = fixtureInventoryPackages.filter((item) => (purl ? item.purl.toLowerCase() === purl || item.purl.toLowerCase().split("@")[0] === purl : item.name.toLowerCase() === name));
  return { matches, urns: new Set(matches.flatMap((item) => item.assets)) };
};

const fixtureInventoryWantsVulnerabilities = (params?: URLSearchParams) =>
  (params?.get("include") ?? "").split(",").some((value) => value.trim().toLowerCase() === "vulnerabilities")
  || Boolean(params?.get("vulnerable") || params?.get("min_severity") || params?.get("cve"));

const fixtureInventoryCanonicalMatch = (asset: ReturnType<typeof fixtureInventoryAsset>, params?: URLSearchParams) => {
  if (!fixtureCSVMatch(params?.get("provider"), asset.provider)) return false;
  if (!fixtureCSVMatch(params?.get("account"), asset.account)) return false;
  if (!fixtureCSVMatch(params?.get("region"), asset.region)) return false;
  if (!fixtureCSVMatch(params?.get("service"), asset.service)) return false;
  if (!fixtureCSVMatch(params?.get("resource_type"), asset.resource_type)) return false;
  if (!fixtureCSVMatch(params?.get("environment"), asset.environment)) return false;
  if (!fixtureCSVMatch(params?.get("provenance"), asset.provenance?.class)) return false;
  const summary = asset.vulnerabilities;
  const vulnerable = params?.get("vulnerable")?.trim().toLowerCase();
  if (vulnerable && (summary?.count ?? 0) > 0 !== ["true", "1", "yes"].includes(vulnerable)) return false;
  const minSeverity = params?.get("min_severity")?.trim();
  if (minSeverity && ((summary?.count ?? 0) === 0 || fixtureSeverityRank(summary?.max_severity) < fixtureSeverityRank(minSeverity))) return false;
  const cve = params?.get("cve")?.trim().toLowerCase();
  if (cve && !summary?.top_cves?.some((item) => item.toLowerCase() === cve)) return false;
  const packages = fixturePackageAssetURNs(params);
  if (packages && !packages.urns.has(asset.urn)) return false;
  return true;
};

const fixtureInventoryAssets = (params?: URLSearchParams) => {
  const wantsVulnerabilities = fixtureInventoryWantsVulnerabilities(params);
  return filterAssets(params, (asset) => fixtureInventoryCanonicalMatch(fixtureInventoryAsset(asset), params))
    .map((asset) => {
      const canonical = fixtureInventoryAsset(asset);
      if (wantsVulnerabilities) return canonical;
      return { ...canonical, vulnerabilities: undefined };
    });
};

const fixtureFacetValues = (values: string[]) => {
  const counts = new Map<string, number>();
  for (const value of values) {
    const key = value.trim().toLowerCase() || "unknown";
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return [...counts.entries()].map(([value, count]) => ({ value, count })).sort((left, right) => right.count - left.count || left.value.localeCompare(right.value));
};

const inventoryFacetsFixture = (params?: URLSearchParams) => {
  const items = filterAssets(params, (asset) => fixtureInventoryCanonicalMatch(fixtureInventoryAsset(asset), params), false).map(fixtureInventoryAsset);
  return {
    total: items.length,
    scanned: items.length,
    truncated: false,
    facets: {
      provider: fixtureFacetValues(items.map((asset) => asset.provider ?? "")),
      account: fixtureFacetValues(items.map((asset) => asset.account ?? "")),
      region: fixtureFacetValues(items.map((asset) => asset.region ?? "")),
      service: fixtureFacetValues(items.map((asset) => asset.service ?? "")),
      resource_type: fixtureFacetValues(items.map((asset) => asset.resource_type ?? "")),
      environment: fixtureFacetValues(items.map((asset) => asset.environment ?? "")),
      provenance: fixtureFacetValues(items.map((asset) => asset.provenance?.class ?? "unknown")),
      vulnerable: fixtureFacetValues(items.map((asset) => ((asset.vulnerabilities?.count ?? 0) > 0 ? "true" : "false"))),
      severity: fixtureFacetValues(items.filter((asset) => (asset.vulnerabilities?.count ?? 0) > 0).map((asset) => asset.vulnerabilities?.max_severity ?? "")),
    },
    generated_at: generatedAt,
  };
};

const inventoryPackagesFixture = (params?: URLSearchParams) => {
  const packages = fixturePackageAssetURNs(params);
  if (!packages) return null;
  const resources = packages.matches.flatMap((item) => item.assets.flatMap((urn) => {
    const asset = assets.find((candidate) => candidate.urn === urn);
    return asset ? [{ asset: fixtureInventoryAsset(asset), package_urn: item.urn, version: item.version }] : [];
  }));
  return {
    packages: packages.matches.map((item) => ({ urn: item.urn, name: item.name, ecosystem: item.ecosystem, purl: item.purl, version: item.version, canonical: item.canonical })),
    resources: resources.sort((left, right) => left.asset.urn.localeCompare(right.asset.urn)),
    truncated: false,
    generated_at: generatedAt,
  };
};

const ownerTrackableAssetCount = (items: typeof assets) => items.filter((asset) => assetSurface(asset) === "asset").length;

const unassignedAssetCount = (items: typeof assets) => items.filter((asset) => assetSurface(asset) === "asset" && asset.accountability?.state === "required_missing").length;

const inventoryCategoryID = (entityType: string) => entityType.replace(/\./g, "-");

const pluralizeInventoryNoun = (noun: string) => {
  if (/[^aeiou]y$/i.test(noun)) return `${noun.slice(0, -1)}ies`;
  if (/(?:s|x|z|ch|sh)$/i.test(noun)) return `${noun}es`;
  return `${noun}s`;
};

const inventoryCategoryLabel = (entityType: string) => {
  const words = entityType.replace(/[._-]/g, " ").split(" ").filter(Boolean);
  const titleWords = words.map((part) => part.charAt(0).toUpperCase() + part.slice(1));
  const noun = titleWords.pop();
  return noun ? [...titleWords, pluralizeInventoryNoun(noun)].join(" ") : "Records";
};

const inventorySummary = (items = assets) => ({
  total_assets: items.length,
  in_scope_assets: items.filter((asset) => asset.scope_state !== "out_of_scope").length,
  out_of_scope_assets: items.filter((asset) => asset.scope_state === "out_of_scope").length,
  high_risk_assets: items.filter((asset) => (asset.risk_score ?? 0) >= 70).length,
  unassigned_assets: unassignedAssetCount(items),
  baseline_assets: items.filter((asset) => asset.review_disposition?.state === "baseline").length,
  needs_review_assets: items.filter((asset) => asset.review_disposition?.state === "needs_review").length,
  owner_required_assets: items.filter((asset) => asset.accountability?.state === "required_missing").length,
  accountable_assets: items.filter((asset) => asset.accountability?.state === "known").length,
  reported_issue_assets: items.filter((asset) => asset.review_disposition?.state === "reported_issue").length,
  org_groups: 3,
  public_assets: items.filter((asset) => asset.attributes?.public === "true").length,
  scoped_coverage_pct: items.length ? Math.round((items.filter((asset) => asset.scope_state !== "out_of_scope").length / items.length) * 100) : 0,
  assigned_coverage_pct: ownerTrackableAssetCount(items) ? Math.round(((ownerTrackableAssetCount(items) - unassignedAssetCount(items)) / ownerTrackableAssetCount(items)) * 100) : 0,
  surface_counts: items.reduce<Record<string, number>>((counts, asset) => {
    const surface = assetSurface(asset);
    counts[surface] = (counts[surface] ?? 0) + 1;
    return counts;
  }, {}),
});

const inventoryCategories = (items: typeof assets) => {
  const categories = new Map<string, { id: string; label: string; surface?: string; group?: string; group_label?: string; entity_types: string[]; count: number }>();
  for (const asset of items) {
    const id = inventoryCategoryID(asset.entity_type);
    const group = inventoryGroupForEntityType(asset.entity_type);
    const category = categories.get(id) ?? { id, label: inventoryCategoryLabel(asset.entity_type), surface: assetSurface(asset), group, group_label: inventoryGroupFor(group)?.label, entity_types: [asset.entity_type], count: 0 };
    category.count += 1;
    categories.set(id, category);
  }
  return [...categories.values()].sort((left, right) => right.count - left.count || left.label.localeCompare(right.label));
};

const filterFindings = (params?: URLSearchParams) => {
  const severity = params?.get("severity")?.trim().toUpperCase();
  const status = params?.get("status")?.trim().toLowerCase();
  const sourceID = params?.get("source_id")?.trim().toLowerCase();
  const runtimeID = params?.get("runtime_id")?.trim().toLowerCase();
  const framework = params?.get("framework")?.trim().toLowerCase();
  const query = params?.get("q")?.trim().toLowerCase();
  return limitList(findings.filter((finding) => {
    if (severity && finding.severity.toLowerCase() !== severity.toLowerCase()) return false;
    if (status && finding.status.toLowerCase() !== status) return false;
    if (sourceID && finding.source_id?.toLowerCase() !== sourceID) return false;
    if (runtimeID && finding.runtime_id?.toLowerCase() !== runtimeID) return false;
    if (framework && !finding.controls?.some((control) =>
      control.framework_name.toLowerCase() === framework ||
      control.framework_id?.toLowerCase() === framework
    )) return false;
    if (query && ![finding.title, finding.summary, finding.id, finding.owner].some((value) => contains(value, query))) return false;
    return true;
  }), params);
};

const filterAssets = (params?: URLSearchParams, matches?: (asset: (typeof assets)[number]) => boolean, limited = true) => {
  const sourceID = params?.get("source_id")?.trim().toLowerCase();
  const categoryID = params?.get("category_id")?.trim().toLowerCase();
  const entityType = params?.get("entity_type")?.trim().toLowerCase();
  const surface = params?.get("surface")?.trim().toLowerCase() || "all";
  const query = params?.get("q")?.trim().toLowerCase();
  const scopeState = params?.get("scope_state")?.trim().toLowerCase();
  const filtered = assets.filter((asset) => {
    if (sourceID && asset.source_id?.toLowerCase() !== sourceID) return false;
    if (entityType && asset.entity_type.toLowerCase() !== entityType) return false;
    if (categoryID
      && asset.entity_type.toLowerCase() !== categoryID
      && inventoryCategoryID(asset.entity_type).toLowerCase() !== categoryID
      && inventoryGroupForEntityType(asset.entity_type) !== categoryID) return false;
    if (surface && surface !== "all" && assetSurface(asset).toLowerCase() !== surface) return false;
    if (scopeState && asset.scope_state?.toLowerCase() !== scopeState) return false;
    // The catalog matches the URN, the label and every attribute value, so mirror that here.
    if (query && ![asset.label, asset.urn, asset.entity_type, asset.source_id, ...Object.values(asset.attributes ?? {})].some((value) => contains(value, query))) return false;
    return !matches || matches(asset);
  });
  return limited ? limitList(filtered, params) : filtered;
};

const filterVendors = (params?: URLSearchParams) => {
  const sourceID = params?.get("source_id")?.trim().toLowerCase();
  const query = params?.get("q")?.trim().toLowerCase();
  const riskLevel = params?.get("risk_level")?.trim().toLowerCase();
  const reviewState = params?.get("review_state")?.trim().toLowerCase();
  const ownerState = params?.get("owner_state")?.trim().toLowerCase();
  const lifecycleState = params?.get("lifecycle_state")?.trim().toLowerCase();
  const queue = params?.get("queue")?.trim().toLowerCase();
  return limitList(allFixtureVendors().filter((vendor) => {
    if (sourceID && vendor.source_id?.toLowerCase() !== sourceID) return false;
    if (riskLevel && vendor.risk_level.toLowerCase() !== riskLevel && vendor.risk_score_level?.toLowerCase() !== riskLevel) return false;
    if (reviewState && vendor.review_state.toLowerCase() !== reviewState) return false;
    if (ownerState && vendor.owner_state.toLowerCase() !== ownerState) return false;
    if (lifecycleState && vendor.lifecycle_state?.toLowerCase() !== lifecycleState) return false;
    if (queue === "true" && (vendor.queue_reasons?.length ?? 0) === 0) return false;
    if (queue === "false" && (vendor.queue_reasons?.length ?? 0) > 0) return false;
    if (query && ![
      vendor.name,
      vendor.owner,
      vendor.security_owner_user_id,
      vendor.business_owner_user_id,
      vendor.services_provided,
      vendor.category,
      vendor.provider,
    ].some((value) => contains(value, query))) return false;
    return true;
  }), params);
};

const vendorSummary = (items: GRCVendor[]) => ({
  total_vendors: items.length,
  active_vendors: items.filter((vendor) => vendor.status === "active").length,
  high_risk_vendors: items.filter((vendor) => ["critical", "high"].includes(vendor.risk_level)).length,
  owner_missing_vendors: items.filter((vendor) => vendor.owner_state === "missing").length,
  review_overdue_vendors: items.filter((vendor) => vendor.review_state === "overdue").length,
  review_due_soon_vendors: items.filter((vendor) => vendor.review_state === "due_soon").length,
  review_not_scheduled: items.filter((vendor) => vendor.review_state === "not_scheduled").length,
  risk_queue_vendors: items.filter((vendor) => (vendor.queue_reasons?.length ?? 0) > 0).length,
  stale_evidence_vendors: items.filter((vendor) => ["stale", "expired"].includes(vendor.evidence_freshness_state ?? "")).length,
  restricted_vendors: items.filter((vendor) => ["restricted", "conditionally_approved"].includes(vendor.lifecycle_state ?? "")).length,
  critical_tier_vendors: items.filter((vendor) => vendor.risk_tier === "tier_1").length,
  assessment_due_vendors: items.filter((vendor) => ["overdue", "due_soon", "in_progress"].includes(vendor.assessment_state ?? "")).length,
  monitoring_alert_vendors: items.filter((vendor) => ["alert", "critical"].includes(vendor.monitoring_state ?? "")).length,
  renewal_due_vendors: items.filter((vendor) => ["notice_due", "due_soon", "overdue"].includes(vendor.renewal_state ?? "")).length,
  packet_blocked_vendors: items.filter((vendor) => ["blocked", "needs_work"].includes(vendor.packet_state ?? "")).length,
  high_exposure_vendors: items.filter((vendor) => ["critical", "high"].includes(vendor.exposure_level ?? "")).length,
  remediation_due_vendors: items.filter((vendor) => ["overdue", "due_soon"].includes(vendor.remediation_state ?? "")).length,
  offboarding_due_vendors: items.filter((vendor) => ["overdue", "due_soon"].includes(vendor.offboarding_state ?? "")).length,
  open_findings: items.reduce((sum, vendor) => sum + (vendor.open_findings ?? 0), 0),
  critical_findings: items.reduce((sum, vendor) => sum + (vendor.critical_findings ?? 0), 0),
  high_findings: items.reduce((sum, vendor) => sum + (vendor.high_findings ?? 0), 0),
  evidence_items: items.reduce((sum, vendor) => sum + (vendor.evidence_items ?? 0), 0),
});

const questionnaireRunSummary = (items: GRCQuestionnaireRun[]) => {
  const openItems = items.filter((run) => !["approved", "rejected"].includes(run.status));
  return {
    total_runs: items.length,
    customer_runs: items.filter((run) => run.direction === "customer_security_review").length,
    vendor_runs: items.filter((run) => run.direction === "vendor_review").length,
    due_runs: openItems.filter((run) => run.due_at && Date.parse(run.due_at) <= Date.parse(generatedAt)).length,
    blocked_answers: openItems.reduce((sum, run) => sum + (run.blocked_answer_count ?? 0), 0),
    review_answers: openItems.reduce((sum, run) => sum + (run.review_answer_count ?? 0), 0),
    ready_answers: openItems.reduce((sum, run) => sum + (run.ready_answer_count ?? 0), 0),
    stale_evidence: openItems.reduce((sum, run) => sum + (run.stale_evidence_count ?? 0), 0),
    missing_evidence: openItems.reduce((sum, run) => sum + (run.missing_evidence_count ?? 0), 0),
    unassigned: openItems.reduce((sum, run) => sum + (run.unassigned_count ?? 0), 0),
  };
};

const questionnaireRunSearchValues = (run: GRCQuestionnaireRun) => [
  run.title,
  run.direction,
  run.requester,
  run.customer_name,
  run.vendor_urn,
  run.vendor_id,
  run.status,
  run.owner_id,
  run.assigned_team,
  ...(run.assignments ?? []).flatMap((assignment) => [
    assignment.owner_id,
    assignment.team,
    assignment.reason,
    assignment.status,
  ]),
  ...(run.comments ?? []).flatMap((comment) => [
    comment.actor_id,
    comment.body,
  ]),
  ...(run.answers ?? []).flatMap((answer) => [
    answer.question,
    answer.answer_state,
    answer.review_state,
    answer.draft_answer,
    ...(answer.controls ?? []),
    ...(answer.missing_evidence ?? []).map((gap) => gap.reason),
  ]),
].filter((value): value is string => typeof value === "string" && value.length > 0);

const questionnaireRunsFixture = (params?: URLSearchParams) => {
  const direction = params?.get("direction")?.trim();
  const status = params?.get("status")?.trim();
  const vendorURN = params?.get("vendor_urn")?.trim();
  const requester = params?.get("requester")?.trim().toLowerCase();
  const customer = params?.get("customer_name")?.trim().toLowerCase();
  const ownerID = params?.get("owner_id")?.trim().toLowerCase();
  const query = params?.get("q")?.trim().toLowerCase();
  return limitList(questionnaireRuns.filter((run) => {
    if (direction && run.direction !== direction) return false;
    if (status && run.status !== status) return false;
    if (vendorURN && run.vendor_urn !== vendorURN) return false;
    if (requester && !contains(run.requester ?? "", requester)) return false;
    if (customer && !contains(run.customer_name ?? "", customer)) return false;
    if (ownerID && ![run.owner_id, run.assigned_team, ...(run.assignments ?? []).flatMap((assignment) => [assignment.owner_id, assignment.team])].some((value) => contains(value ?? "", ownerID))) return false;
    if (query && !questionnaireRunSearchValues(run).some((value) => contains(value, query))) return false;
    return true;
  }).map(cloneQuestionnaireRun), params);
};

const findQuestionnaireRun = (runID: string) =>
  questionnaireRuns.find((run) => run.run_id === runID || run.id === runID);

const vendorDiscoverySourceIDs = (discovery: GRCVendorDiscovery) =>
  Array.from(new Set([
    discovery.source_id,
    ...(discovery.source_ids ?? []),
    ...(discovery.signals ?? []).map((signal) => signal.source_id),
  ].filter((value): value is string => Boolean(value))));

const vendorDiscoverySearchValues = (discovery: GRCVendorDiscovery) => [
  discovery.name,
  discovery.normalized_name,
  discovery.discovery_id,
  discovery.category,
  discovery.provider,
  discovery.source_id,
  discovery.source_status,
  discovery.discovery_reason,
  discovery.website_url,
  ...vendorDiscoverySourceIDs(discovery),
  ...Object.values(discovery.attributes ?? {}),
  ...(discovery.signals ?? []).flatMap((signal) => [
    signal.label,
    signal.source_id,
    signal.entity_type,
    signal.entity_urn,
    signal.reason,
  ]),
].filter((value): value is string => typeof value === "string" && value.length > 0);

const filterVendorDiscoveries = (params?: URLSearchParams) => {
  const sourceID = params?.get("source_id")?.trim().toLowerCase();
  const query = params?.get("q")?.trim().toLowerCase();
  return limitList(vendorDiscoveries.filter((discovery) => {
    if (sourceID && !vendorDiscoverySourceIDs(discovery).some((id) => id.toLowerCase() === sourceID)) return false;
    if (query && !vendorDiscoverySearchValues(discovery).some((value) => contains(value, query))) return false;
    return true;
  }), params);
};

const vendorDiscoverySummary = (items: GRCVendorDiscovery[]) => ({
  total_discoveries: items.length,
  discovered: items.filter((discovery) => discovery.decision_state === "discovered").length,
  approved: items.filter((discovery) => discovery.decision_state === "approved").length,
  rejected: items.filter((discovery) => discovery.decision_state === "rejected").length,
  ignored: items.filter((discovery) => discovery.decision_state === "ignored").length,
  linked: items.filter((discovery) => discovery.decision_state === "linked").length,
  source_count: new Set(items.flatMap(vendorDiscoverySourceIDs)).size,
  evidence_signals: items.reduce((sum, discovery) => sum + (discovery.signals?.length ?? 0), 0),
});

const vendorDiscoverySourceSummaries = (items: GRCVendorDiscovery[]) => {
  const summaries = new Map<string, {
    source_id: string;
    provider?: string;
    runtime_id?: string;
    status?: string;
    freshness?: string;
    total: number;
    discovered: number;
    approved: number;
    rejected: number;
    ignored: number;
    linked: number;
    failed: number;
    stale: number;
    cursor_pending: number;
    sync_lag_seconds?: number;
    last_error?: string;
    last_synced_at?: string;
  }>();
  items.forEach((discovery) => {
    vendorDiscoverySourceIDs(discovery).forEach((sourceID) => {
      const connector = connectors.find((item) => item.source_id === sourceID);
      const current = summaries.get(sourceID) ?? {
        source_id: sourceID,
        provider: sourceProvider(sourceID),
        runtime_id: connector?.runtime_id,
        status: connector?.status ?? discovery.source_status,
        freshness: connector?.freshness,
        total: 0,
        discovered: 0,
        approved: 0,
        rejected: 0,
        ignored: 0,
        linked: 0,
        failed: connector?.status === "error" ? 1 : 0,
        stale: connector?.freshness === "stale" || connector?.status === "needs_refresh" ? 1 : 0,
        cursor_pending: connector?.status === "needs_refresh" ? 1 : 0,
        sync_lag_seconds: connector?.sync_lag_seconds,
        last_error: connector?.status === "error" ? "Source sync failed." : undefined,
        last_synced_at: connector?.last_synced_at,
      };
      current.total += 1;
      if (discovery.decision_state === "approved") current.approved += 1;
      else if (discovery.decision_state === "rejected") current.rejected += 1;
      else if (discovery.decision_state === "ignored") current.ignored += 1;
      else if (discovery.decision_state === "linked") current.linked += 1;
      else current.discovered += 1;
      summaries.set(sourceID, current);
    });
  });
  return Array.from(summaries.values()).sort((left, right) => left.source_id.localeCompare(right.source_id));
};

const entityImpactFixture = (rawURN: string) => {
  const entityURN = safeDecode(rawURN);
  const relatedFindings = findings.filter((finding) =>
    finding.entity === entityURN || finding.resource_urns?.includes(entityURN)
  );
  if (!assets.some((asset) => asset.urn === entityURN) && entityURN !== adminURN) {
    return jsonFixture({ error: `No fixture entity found for ${entityURN}`, generated_at: generatedAt }, 404);
  }
  return jsonFixture({
    entity_urn: entityURN,
    graph: entityURN === adminURN
      ? graph
      : {
        root: assets.find((asset) => asset.urn === entityURN),
        neighbors: [graph.root, ...graph.neighbors.filter((node) => node.urn !== entityURN)].filter(Boolean),
        relations: graph.relations.filter((relation) => relation.from_urn === entityURN || relation.to_urn === entityURN),
      },
    findings: relatedFindings.length > 0 ? relatedFindings : findings.slice(0, 1),
    generated_at: generatedAt,
  });
};

const auditPreviewFixture = (findingID: string) => {
  const finding = findings.find((item) => item.id === safeDecode(findingID));
  if (!finding) return null;
  return {
    id: `packet-${finding.id}`,
    finding,
    evidence: evidence.filter((item) => item.finding_id === finding.id),
    graph,
    controls: finding.controls,
    recommended_action: "Validate owner, review evidence freshness, and document the remediation outcome.",
    metadata: {
      generated_by: "cerebro-web-fixture",
      generated_at: generatedAt,
      tenant_id: tenantID,
      profile: "fixture",
    },
    generated_at: generatedAt,
  };
};

const auditPacketFixture = (packetID: string) => {
  const decodedPacketID = safeDecode(packetID);
  const finding = findings.find((item) => `packet-${item.id}` === decodedPacketID);
  return finding ? auditPreviewFixture(finding.id) : null;
};

const controlPacketFixture = (params?: URLSearchParams) => {
  const rows = controlsForFrameworkParam(params);
  const byStatus = rows.reduce<Record<string, number>>((counts, control) => {
    counts[control.status] = (counts[control.status] ?? 0) + 1;
    return counts;
  }, {});
  return {
    profile: { id: "fixture", name: "Control evidence profile", description: "Control readiness profile for local UI development." },
    packet: {
      version: "fixture-1",
      generated_at: generatedAt,
      summary: { total: rows.length, by_status: byStatus },
      controls: rows.map((control) => ({
        control: {
          framework_id: control.framework_id,
          framework_name: control.framework_name,
          framework_version: control.framework_version,
          control_id: control.control_id,
          title: control.title,
          owner_domain: control.owner_domain,
        },
        status: control.status,
        reasons: ["Readiness signal"],
        tags: ["readiness"],
        mapped_rules: control.mapped_rules,
        findings: (control.findings ?? []).map((finding) => ({
          id: finding.id,
          title: finding.title,
          status: finding.status,
          severity: finding.severity,
          first_observed_at: finding.first_observed_at,
          last_observed_at: finding.last_observed_at,
        })),
        evidence: {
          summary: {
            evidence_ids: evidence.map((item) => item.id),
            evidence_expectation_ids: [`${control.control_id}-expectation`],
            latest_evidence_at: generatedAt,
          },
          expectations: [{
            id: `${control.control_id}-expectation`,
            title: `${control.control_id} evidence`,
            type: "automated",
            required: true,
            status: control.status === "passing" ? "ready" : "needs_review",
            quality: control.evidence_quality,
            evidence_ids: evidence.map((item) => item.id).slice(0, 1),
          }],
          items: evidence.map((item) => ({
            id: item.id,
            rule_id: item.rule_id,
            status: "observed",
            quality: control.evidence_quality,
            source: item.runtime_id,
            observed_at: item.created_at,
          })).slice(0, 2),
        },
        audit_readiness: {
          score: control.evidence_score ?? 75,
          rating: control.status,
          summary: "Evidence readiness summary.",
          open_findings: control.open_findings,
          evidence_items: control.evidence_items,
          required_expectations: control.evidence_expectations,
          missing_evidence: control.missing_evidence_items,
          stale_evidence: control.stale_evidence_items,
        },
      })),
    },
    controls: rows,
    metadata: { generated_by: "cerebro-web-fixture", tenant_id: tenantID, generated_at: generatedAt },
    generated_at: generatedAt,
  };
};

const evidencePacketsFixture = (params?: URLSearchParams): GRCEvidencePacketsResponse => {
  const evidenceItems = limitList(evidence, params);
  const controlRows = controls.map((control, index) => ({
    id: `fixture-control-${control.control_id.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
    framework_id: control.framework_id,
    framework_name: control.framework_name,
    framework_version: control.framework_version,
    title: control.title,
    owner_domain: control.owner_domain,
    control_id: control.control_id,
    status: control.status,
    evidence_quality: control.evidence_quality,
    evidence_score: control.evidence_score,
    open_findings: control.open_findings,
    critical_findings: control.critical_findings,
    high_findings: control.high_findings,
    evidence_items: control.evidence_items,
    missing_evidence_items: control.missing_evidence_items,
    stale_evidence_items: control.stale_evidence_items,
    mapped_rules: control.mapped_rules,
    evidence_request_ids: [`fixture-request-${index + 1}`],
    evidence_packet_ids: [`fixture-packet-${index + 1}`],
    finding_ids: control.findings.map((finding) => finding.id),
  }));
  const requests = controlRows.map((control, index) => {
    const missing = control.missing_evidence_items > 0;
    const stale = !missing && control.stale_evidence_items > 0;
    return {
      id: `fixture-request-${index + 1}`,
      control_id: control.control_id,
      framework_id: control.framework_id,
      title: `${control.control_id} evidence`,
      description: `Proof needed for ${control.title}.`,
      type: "automated",
      required: true,
      status: missing ? "missing" : stale ? "stale" : "ready",
      quality: control.evidence_quality ?? "ready",
      freshness_sla: "30d",
      assessment_methods: ["inspection"],
      accepted_from: ["runtime", "upload"],
      evidence_packet_ids: [`fixture-packet-${index + 1}`],
      review_status: missing || stale ? "needs_review" : "accepted",
      owner_domain: control.owner_domain,
      due_at: missing ? "2026-01-22T12:00:00.000Z" : undefined,
      control_test_ids: control.mapped_rules,
    };
  });
  const packets = requests.map((request, index) => {
    const item = evidenceItems[index % Math.max(1, evidenceItems.length)];
    const status = request.status === "ready" ? "ready" : "needs_review";
    return {
      id: `fixture-packet-${index + 1}`,
      request_id: request.id,
      control_id: request.control_id,
      framework_id: request.framework_id,
      evidence_type: request.type,
      status,
      quality: request.quality,
      reason: status === "ready" ? "Fixture runtime evidence is linked." : "Fixture evidence needs reviewer confirmation.",
      source: item?.runtime_id ?? "fixture",
      observed_at: item?.created_at ?? generatedAt,
      expires_at: "2026-02-14T12:00:00.000Z",
      manual: false,
      citations: {
        evidence_ids: item ? [item.id] : [],
        rule_ids: item?.rule_id ? [item.rule_id] : [],
        event_ids: item?.event_ids ?? [],
        graph_root_urns: item?.graph_root_urns ?? [],
        run_ids: item?.run_id ? [item.run_id] : [],
      },
      freshness: {
        status: request.status === "stale" ? "stale" : "fresh",
        sla: request.freshness_sla,
        observed_at: item?.created_at ?? generatedAt,
        expires_at: "2026-02-14T12:00:00.000Z",
      },
      review: {
        id: `fixture-review-${index + 1}`,
        subject_id: `fixture-packet-${index + 1}`,
        status: request.review_status,
        actor: request.review_status === "accepted" ? "auditor@example.com" : undefined,
        updated_at: generatedAt,
      },
      export_artifact: { format: "markdown", path: `/grc/evidence-packets/fixture-packet-${index + 1}.md` },
    };
  });
  const reviews = packets
    .filter((packet) => packet.review?.status !== "accepted")
    .map((packet) => packet.review!)
    .filter(Boolean);
  const sourceRows = connectors.slice(0, 3).map((connector) => ({
    id: `fixture-source-${connector.source_id}`,
    runtime_id: connector.runtime_id,
    source_id: connector.source_id,
    tenant_id: connector.tenant_id,
    status: connector.status === "healthy" ? "collected" : "stale",
    last_synced_at: connector.last_synced_at,
    finding_count: findings.filter((finding) => finding.source_id === connector.source_id).length,
    evidence_item_count: evidenceItems.filter((item) => item.runtime_id === connector.runtime_id).length,
    control_count: controlRows.filter((control) => (control.mapped_rules ?? []).length > 0).length,
  }));
  const lineage = evidenceItems.map((item, index) => ({
    id: `fixture-lineage-${index + 1}`,
    evidence_id: item.id,
    finding_id: item.finding_id,
    runtime_id: item.runtime_id,
    source_id: findings.find((finding) => finding.id === item.finding_id)?.source_id,
    rule_id: item.rule_id,
    run_ids: item.run_id ? [item.run_id] : [],
    claim_ids: item.claim_ids ?? [],
    event_ids: item.event_ids ?? [],
    graph_root_urns: item.graph_root_urns ?? [],
    evidence_request_ids: [requests[index % requests.length]?.id].filter(Boolean),
    evidence_packet_ids: [packets[index % packets.length]?.id].filter(Boolean),
    control_ids: [controlRows[index % controlRows.length]?.id].filter(Boolean),
  }));
  const sourceIDs = sourceRows.map((source) => source.source_id).filter((sourceID): sourceID is string => Boolean(sourceID));
  const questionnaireAnswers = questionnaireEvidenceAnswersFixture();

  return {
    version: "fixture-1",
    generated_at: generatedAt,
    program: {
      id: "fixture-evidence-program",
      name: "Fixture evidence program",
      profile_id: "fixture",
      status: reviews.length > 0 ? "needs_attention" : "ready",
      readiness_score: reviews.length > 0 ? 76 : 92,
      framework_count: 2,
      control_count: controlRows.length,
      evidence_request_count: requests.length,
      evidence_packet_count: packets.length,
      collection_source_count: sourceRows.length,
      evidence_item_count: evidenceItems.length,
      resource_subject_count: assets.length,
      lineage_count: lineage.length,
      claim_record_count: 0,
      evaluation_run_count: evidenceItems.length,
      graph_path_count: evidenceItems.length,
      open_review_count: reviews.length,
    },
    frameworks: [
      { id: "soc2", name: "SOC 2", version: "2024", lifecycle: "active", status: "needs_attention", control_count: 2, passing_controls: 0, needs_attention_controls: 2, missing_evidence_count: 1, stale_evidence_count: 1, evidence_score: 70 },
      { id: "iso27001", name: "ISO 27001", version: "2022", lifecycle: "active", status: "ready", control_count: 1, passing_controls: 1, needs_attention_controls: 0, missing_evidence_count: 0, stale_evidence_count: 0, evidence_score: 91 },
    ],
    controls: controlRows,
    evidence_requests: requests,
    evidence_packets: packets,
    evidence_reviews: reviews,
    activity: [
      { id: "fixture-evidence-activity-1", subject_id: requests[0]?.id ?? "fixture-request-1", type: "request.updated", message: "Fixture evidence request updated.", created_at: generatedAt },
    ],
    assessment_scope: {
      id: "fixture-evidence-scope",
      report_type: "evidence_packet",
      profile_id: "fixture",
      profile_name: "Fixture evidence program",
      generated_at: generatedAt,
      source_ids: sourceIDs,
      runtime_ids: sourceRows.map((source) => source.runtime_id),
      control_count: controlRows.length,
      finding_count: findings.length,
      evidence_count: evidenceItems.length,
      runtime_count: sourceRows.length,
      exclusion_count: 0,
      collection_policy: "fixture",
      policy_applied_before_read: true,
      filtered_before_graph_projection: true,
      redaction_mode: "share_safe",
    },
    collection_sources: sourceRows,
    evidence_items: evidenceItems.map((item) => ({
      ...item,
      source_id: findings.find((finding) => finding.id === item.finding_id)?.source_id,
      run_ids: item.run_id ? [item.run_id] : [],
      claim_ids: item.claim_ids ?? [],
      last_observed_at: item.created_at,
      observation_count: 1,
    })),
    resource_subjects: assets.map((asset) => ({
      id: asset.urn,
      urn: asset.urn,
      kind: asset.entity_type,
      evidence_ids: evidenceItems.filter((item) => item.graph_root_urns?.includes(asset.urn)).map((item) => item.id),
      last_observed_at: generatedAt,
    })),
    evidence_lineage: lineage,
    questionnaire_answers: questionnaireAnswers,
    claim_records: [],
    evaluation_runs: evidenceItems.map((item) => ({
      id: item.run_id ?? `fixture-run-${item.id}`,
      runtime_id: item.runtime_id,
      source_id: findings.find((finding) => finding.id === item.finding_id)?.source_id,
      rule_ids: item.rule_id ? [item.rule_id] : [],
      evidence_ids: [item.id],
      finding_ids: item.finding_id ? [item.finding_id] : [],
    })),
    graph_path_records: evidenceItems.map((item, index) => ({
      id: `fixture-path-${index + 1}`,
      evidence_id: item.id,
      finding_id: item.finding_id,
      from_urn: item.graph_root_urns?.[0],
      relation: "HAS_EVIDENCE",
      to_urn: item.id,
      observed_at: item.created_at,
    })),
    exceptions_acceptances: [],
    export_artifacts: [{
      id: "fixture-export-1",
      snapshot_id: "fixture-snapshot-1",
      format: "markdown",
      redaction: "share_safe",
      path: "/grc/evidence-packets/export",
      content_hash: "fixture-export-hash",
      included: true,
    }],
    export: { id: "fixture-export", formats: ["markdown", "csv"], redaction: "share_safe", path: "/grc/evidence-packets/export" },
    snapshot: {
      id: "fixture-snapshot-1",
      hash: "fixture-snapshot-hash",
      generated_at: generatedAt,
      control_count: controlRows.length,
      evidence_request_count: requests.length,
      evidence_packet_count: packets.length,
      collection_source_count: sourceRows.length,
      evidence_item_count: evidenceItems.length,
      resource_subject_count: assets.length,
      lineage_count: lineage.length,
      claim_record_count: 0,
      evaluation_run_count: evidenceItems.length,
      graph_path_count: evidenceItems.length,
      open_review_count: reviews.length,
    },
    metadata: {
      readiness: { status: reviews.length > 0 ? "needs_attention" : "ready", score: reviews.length > 0 ? 76 : 92, summary: "Fixture packet uses local evidence rows." },
      provenance: { report_type: "evidence_packet", profile_id: "fixture", profile_name: "Fixture evidence program", packet_version: "fixture-1", generated_at: generatedAt, control_count: controlRows.length, finding_count: findings.length, evidence_count: evidenceItems.length, runtime_count: sourceRows.length, source_ids: sourceIDs },
      scope: {
        source_ids: sourceIDs,
        runtime_ids: sourceRows.map((source) => source.runtime_id),
        exclusions: { total: 0, applied_to_incremental_fetch: true, filtered_before_graph_projection: true },
        incremental_fetch: { status: "fixture", policy_applied_before_read: true, event_filtering_before_projection: true, summary: "Local fixture data is already bounded." },
      },
      redaction: { default_mode: "share_safe", available_modes: ["share_safe", "internal"], summary: "Fixture data contains no production identifiers." },
    },
  };
};

const questionnaireEvidenceAnswersFixture = (): GRCQuestionnaireEvidenceAnswer[] =>
  questionnaireRuns.flatMap((run) =>
    (run.answers ?? []).map((answer) => {
      const citations = answer.citations ?? [];
      const evidencePacketIDs = Array.from(new Set(citations.map((citation) => citation.evidence_packet_id).filter((value): value is string => Boolean(value))));
      const evidenceIDs = Array.from(new Set(citations.map((citation) => citation.evidence_id).filter((value): value is string => Boolean(value))));
      return {
        id: answer.id,
        question_id: answer.question_id,
        question: answer.question ?? answer.question_id,
        answer: answer.draft_answer ?? "",
        answer_state: answer.answer_state,
        review_state: answer.review_state,
        confidence: { level: answer.confidence, score: answer.confidence_score },
        controls: (answer.controls ?? []).map((control) => ({ id: control, control_id: control, title: control })),
        source_evidence: citations.map((citation) => ({
          id: citation.evidence_id ?? citation.id,
          evidence_packet_id: citation.evidence_packet_id,
          source: citation.source,
          source_id: citation.source,
          freshness: {
            status: citation.freshness_status ?? answer.freshness.status,
            observed_at: citation.observed_at ?? answer.freshness.observed_at,
            expires_at: citation.expires_at ?? answer.freshness.expires_at,
            reason: answer.freshness.reason,
          },
          review_state: answer.review_state,
        })),
        evidence_packet_ids: evidencePacketIDs,
        citations: { evidence_ids: evidenceIDs },
        freshness: {
          status: answer.freshness.status,
          observed_at: answer.freshness.observed_at,
          expires_at: answer.freshness.expires_at,
          reason: answer.freshness.reason,
        },
        missing_evidence: (answer.missing_evidence ?? []).map((gap) => ({
          id: gap.id,
          code: gap.code,
          reason: gap.reason,
          control_id: gap.control_id,
          evidence_packet_id: gap.evidence_packet_id,
          review_state: answer.review_state,
        })),
      };
    }),
  );

const policyLifecycleFixture = () => ({
  summary: {
    policies: 4,
    templates: 4,
    lifecycle_events: 7,
    policy_documents: 4,
    risk_register_items: 3,
    draft_versions: 2,
    draft_documents: 1,
    pending_approvals: 2,
    overdue_reviews: 1,
    documents_due_for_review: 1,
    governance_gaps: 5,
    policy_document_gaps: 3,
    risk_register_gaps: 2,
    open_governance_gaps: 3,
    in_progress_governance_gaps: 1,
    acknowledged_governance_gaps: 1,
    snoozed_governance_gaps: 0,
    accepted_governance_gaps: 0,
    resolved_governance_gaps: 0,
    high_governance_gaps: 0,
    open_exceptions: 2,
    expiring_exceptions: 1,
    open_risks: 2,
    high_risks: 1,
    attestation_coverage_pct: 82,
    overdue_attestations: 6,
    next_reminders: 5,
    mapped_controls: 7,
    evidence_items: 9,
  },
  governance_rules: [
    { id: "document.owner", profile: "baseline", subject: "document", field: "owner", label: "Document owner", severity: "medium", required: true, action_id: "governance_gap.assign_owner", action: "Assign owner" },
    { id: "document.review_date", profile: "baseline", subject: "document", field: "next_review_due_at", label: "Document review date", severity: "medium", required: true, action_id: "governance_gap.set_review_date", action: "Set review date" },
    { id: "document.controls", profile: "baseline", subject: "document", field: "controls", label: "Mapped controls", severity: "low", required: true, action_id: "governance_gap.map_controls", action: "Map controls", applies_to: ["policy", "procedure", "standard", "control_narrative"] },
    { id: "risk.treatment_due", profile: "baseline", subject: "risk", field: "treatment_due_at", label: "Treatment date", severity: "medium", required: true, action_id: "governance_gap.set_treatment_date", action: "Set treatment date" },
    { id: "risk.evidence", profile: "baseline", subject: "risk", field: "evidence", label: "Risk evidence", severity: "medium", required: true, action_id: "governance_gap.attach_evidence", action: "Attach evidence" },
  ],
  templates: [
    {
      id: "tpl-access-control",
      urn: `urn:cerebro:${tenantID}:policy_template:policyops:tpl-access-control`,
      title: "Access Control Policy",
      status: "published",
      category: "Security",
      frameworks: ["SOC 2", "ISO 27001"],
      owner: "Security",
      controls: [
        { urn: `urn:cerebro:${tenantID}:policy:policyops:control:CC6.1`, control_id: "CC6.1", framework: "SOC 2", title: "Logical access" },
        { urn: `urn:cerebro:${tenantID}:policy:policyops:control:A.5.15`, control_id: "A.5.15", framework: "ISO 27001", title: "Access control" },
      ],
      evidence: [
        { urn: "evidencecas://policy/access-template", title: "Template review checklist", evidence_type: "checklist" },
      ],
    },
    {
      id: "tpl-incident-response",
      urn: `urn:cerebro:${tenantID}:policy_template:policyops:tpl-incident-response`,
      title: "Incident Response Policy",
      status: "published",
      category: "Operations",
      frameworks: ["SOC 2", "NIST CSF"],
      owner: "Security",
      controls: [
        { urn: `urn:cerebro:${tenantID}:policy:policyops:control:CC7.2`, control_id: "CC7.2", framework: "SOC 2", title: "Security event monitoring" },
      ],
    },
    {
      id: "tpl-data-retention",
      urn: `urn:cerebro:${tenantID}:policy_template:policyops:tpl-data-retention`,
      title: "Data Retention Policy",
      status: "published",
      category: "Privacy",
      frameworks: ["ISO 27001", "Privacy"],
      owner: "Legal",
      controls: [
        { urn: `urn:cerebro:${tenantID}:policy:policyops:control:A.5.34`, control_id: "A.5.34", framework: "ISO 27001", title: "Privacy and PII protection" },
      ],
    },
    {
      id: "tpl-secure-development",
      urn: `urn:cerebro:${tenantID}:policy_template:policyops:tpl-secure-development`,
      title: "Secure Development Policy",
      status: "draft",
      category: "Engineering",
      frameworks: ["SOC 2", "ISO 27001"],
      owner: "AppSec",
      controls: [
        { urn: `urn:cerebro:${tenantID}:policy:policyops:control:CC7.1`, control_id: "CC7.1", framework: "SOC 2", title: "System changes" },
        { urn: `urn:cerebro:${tenantID}:policy:policyops:control:A.8.25`, control_id: "A.8.25", framework: "ISO 27001", title: "Secure development lifecycle" },
      ],
    },
  ],
  policies: [
    {
      id: "access-control",
      urn: `urn:cerebro:${tenantID}:policy:policyops:policy:access-control`,
      title: "Access Control Policy",
      status: "approved",
      owner: "Security",
      reviewer: "GRC",
      review_cadence: "annual",
      next_review_due_at: "2026-02-15",
      latest_version: "2.1",
      version_status: "draft",
      approval_status: "pending",
      acceptance_summary: { accepted: 72, overdue: 5, pending: 11, total: 88 },
      exception_summary: { active: 1, expiring: 1, expired: 0 },
      versions: [
        {
          id: "access-control-2.1",
          urn: `urn:cerebro:${tenantID}:policy_version:policyops:access-control-2.1`,
          policy_id: "access-control",
          title: "Access Control Policy v2.1",
          version: "2.1",
          status: "draft",
          author: "security@example.com",
          owner: "Security",
          created_at: "2026-01-08T10:00:00.000Z",
          effective_at: "2026-02-01",
          change_summary: "Expanded privileged access review scope.",
          diff_summary: "Added break-glass account review, service account inventory, and quarterly owner certification.",
          diff_url: "https://cerebro.example.com/policies/access-control/compare/2.0...2.1",
          controls: [
            { urn: `urn:cerebro:${tenantID}:policy:policyops:control:CC6.1`, control_id: "CC6.1", framework: "SOC 2", title: "Logical access" },
          ],
          evidence: [
            { urn: "evidencecas://policy/access-control-draft", title: "Draft approval packet", evidence_type: "approval_packet" },
          ],
          assignments: [
            { target_urn: `urn:cerebro:${tenantID}:grc_group:policyops:employees`, target_type: "grc.group", label: "All employees", scope: "attestation" },
          ],
        },
        {
          id: "access-control-2.0",
          urn: `urn:cerebro:${tenantID}:policy_version:policyops:access-control-2.0`,
          policy_id: "access-control",
          title: "Access Control Policy v2.0",
          version: "2.0",
          status: "approved",
          author: "grc@example.com",
          owner: "Security",
          created_at: "2025-07-01T10:00:00.000Z",
          approved_at: "2025-07-12T16:00:00.000Z",
          effective_at: "2025-08-01",
          change_summary: "Annual review completed.",
        },
      ],
      approvals: [
        {
          id: "access-control-approval-2.1",
          urn: `urn:cerebro:${tenantID}:policy_approval:policyops:access-control-approval-2.1`,
          policy_id: "access-control",
          policy_version_id: "access-control-2.1",
          step: "Legal and security approval",
          status: "pending",
          approvers: ["legal@example.com", "security@example.com"],
          requested_by: "grc@example.com",
          requested_at: "2026-01-10T14:00:00.000Z",
          due_at: "2026-01-20",
        },
      ],
      attestations: [
        { id: "access-attest-accepted", urn: `urn:cerebro:${tenantID}:policy_acceptance:policyops:access-attest-accepted`, policy_id: "access-control", policy_version_id: "access-control-2.0", person: "maya@example.com", assignees: ["All employees"], status: "accepted", accepted_at: "2026-01-12T09:00:00.000Z", due_at: "2026-01-15" },
        { id: "access-attest-overdue", urn: `urn:cerebro:${tenantID}:policy_acceptance:policyops:access-attest-overdue`, policy_id: "access-control", policy_version_id: "access-control-2.0", person: "sam@example.com", assignees: ["All employees"], status: "overdue", due_at: "2026-01-11" },
        { id: "access-attest-pending", urn: `urn:cerebro:${tenantID}:policy_acceptance:policyops:access-attest-pending`, policy_id: "access-control", policy_version_id: "access-control-2.0", person: "allie@example.com", assignees: ["All employees"], status: "pending", due_at: "2026-01-22" },
      ],
      reviews: [
        { id: "access-review-2026", urn: `urn:cerebro:${tenantID}:policy_review:policyops:access-review-2026`, policy_id: "access-control", status: "scheduled", cadence: "annual", owner: "Security", reviewers: ["GRC"], review_due_at: "2026-02-15" },
      ],
      exceptions: [
        {
          id: "access-device-waiver",
          urn: `urn:cerebro:${tenantID}:policy_exception:policyops:access-device-waiver`,
          policy_id: "access-control",
          title: "Shared build host waiver",
          status: "active",
          owner: "Platform",
          approvers: ["Security"],
          targets: [{ urn: apiURN, entity_type: "service", label: "payments-api" }],
          controls: [{ urn: `urn:cerebro:${tenantID}:policy:policyops:control:CC6.1`, control_id: "CC6.1", framework: "SOC 2", title: "Logical access" }],
          reason: "Temporary access pattern while build host isolation is completed.",
          approved_at: "2026-01-02T12:00:00.000Z",
          expires_at: "2026-01-28",
        },
      ],
      events: [
        { id: "access-draft-created", urn: `urn:cerebro:${tenantID}:policy_lifecycle_event:policyops:access-draft-created`, policy_id: "access-control", policy_version_id: "access-control-2.1", record_urn: `urn:cerebro:${tenantID}:policy_version:policyops:access-control-2.1`, record_type: "policy.version", event_kind: "grc.policy_version", action: "draft.create", status: "draft", actor: "security@example.com", occurred_at: "2026-01-08T10:00:00.000Z" },
        { id: "access-approval-requested", urn: `urn:cerebro:${tenantID}:policy_lifecycle_event:policyops:access-approval-requested`, policy_id: "access-control", policy_version_id: "access-control-2.1", record_urn: `urn:cerebro:${tenantID}:policy_approval:policyops:access-control-approval-2.1`, record_type: "policy.approval", event_kind: "grc.policy_approval", action: "approval.request", status: "pending", actor: "grc@example.com", reason: "Ready for legal and security approval.", occurred_at: "2026-01-10T14:00:00.000Z" },
        { id: "access-waiver-approved", urn: `urn:cerebro:${tenantID}:policy_lifecycle_event:policyops:access-waiver-approved`, policy_id: "access-control", policy_version_id: "access-control-2.0", record_urn: `urn:cerebro:${tenantID}:policy_exception:policyops:access-device-waiver`, record_type: "policy.exception", event_kind: "grc.policy_exception", action: "exception.approve", status: "active", actor: "security@example.com", reason: "Build host isolation is in progress.", occurred_at: "2026-01-02T12:00:00.000Z" },
      ],
      actions: [
        { id: "access-control-2.1:draft.submit", action: "draft.submit", label: "Submit draft", policy_id: "access-control", policy: "Access Control Policy", policy_version_id: "access-control-2.1", record_urn: `urn:cerebro:${tenantID}:policy_version:policyops:access-control-2.1`, record_type: "policy.version", status: "draft", owner: "Security", due_at: "2026-02-01", reason: "Draft version" },
        { id: "access-control-approval-2.1:approval.approve", action: "approval.approve", label: "Approve version", policy_id: "access-control", policy: "Access Control Policy", policy_version_id: "access-control-2.1", record_urn: `urn:cerebro:${tenantID}:policy_approval:policyops:access-control-approval-2.1`, record_type: "policy.approval", status: "pending", owner: "legal@example.com", due_at: "2026-01-20", reason: "Pending approval" },
        { id: "access-control-approval-2.1:approval.reject", action: "approval.reject", label: "Reject version", policy_id: "access-control", policy: "Access Control Policy", policy_version_id: "access-control-2.1", record_urn: `urn:cerebro:${tenantID}:policy_approval:policyops:access-control-approval-2.1`, record_type: "policy.approval", status: "pending", owner: "legal@example.com", due_at: "2026-01-20", reason: "Pending approval" },
        { id: "access-attest-overdue:attestation.accept", action: "attestation.accept", label: "Record attestation", policy_id: "access-control", policy: "Access Control Policy", policy_version_id: "access-control-2.0", record_urn: `urn:cerebro:${tenantID}:policy_acceptance:policyops:access-attest-overdue`, record_type: "policy.acceptance", status: "overdue", owner: "sam@example.com", due_at: "2026-01-11", reason: "Open attestation" },
        { id: "access-attest-overdue:reminder.escalate", action: "reminder.escalate", label: "Escalate reminder", policy_id: "access-control", policy: "Access Control Policy", policy_version_id: "access-control-2.0", record_urn: `urn:cerebro:${tenantID}:policy_acceptance:policyops:access-attest-overdue`, record_type: "policy.acceptance", status: "overdue", owner: "sam@example.com", due_at: "2026-01-11", reason: "Overdue attestation" },
        { id: "access-device-waiver:exception.renew", action: "exception.renew", label: "Renew exception", policy_id: "access-control", policy: "Access Control Policy", record_urn: `urn:cerebro:${tenantID}:policy_exception:policyops:access-device-waiver`, record_type: "policy.exception", status: "active", owner: "Platform", due_at: "2026-01-28", reason: "Expiring exception" },
        { id: "access-device-waiver:exception.close", action: "exception.close", label: "Close exception", policy_id: "access-control", policy: "Access Control Policy", record_urn: `urn:cerebro:${tenantID}:policy_exception:policyops:access-device-waiver`, record_type: "policy.exception", status: "active", owner: "Platform", due_at: "2026-01-28", reason: "Open exception" },
      ],
      version_diffs: [
        { policy_id: "access-control", policy_title: "Access Control Policy", from_version_id: "access-control-2.0", from_version: "2.0", to_version_id: "access-control-2.1", to_version: "2.1", status: "draft", change_summary: "Expanded privileged access review scope.", diff_summary: "Added break-glass account review, service account inventory, and quarterly owner certification.", diff_url: "https://cerebro.example.com/policies/access-control/compare/2.0...2.1", created_at: "2026-01-08T10:00:00.000Z" },
      ],
      reminder_plan: [
        { id: "access-attest-overdue:attestation", policy_id: "access-control", policy: "Access Control Policy", record_urn: `urn:cerebro:${tenantID}:policy_acceptance:policyops:access-attest-overdue`, record_type: "policy.acceptance", action: "Attestation escalation", owner: "sam@example.com", recipients: ["All employees"], due_at: "2026-01-11", escalate_at: "2026-01-14", channel: "email", reason: "Overdue attestation" },
        { id: "access-device-waiver:exception", policy_id: "access-control", policy: "Access Control Policy", record_urn: `urn:cerebro:${tenantID}:policy_exception:policyops:access-device-waiver`, record_type: "policy.exception", action: "Exception renewal", owner: "Platform", recipients: ["Security"], due_at: "2026-01-28", escalate_at: "2026-01-31", channel: "email", reason: "Expiring exception" },
      ],
      assignments: [
        { target_urn: `urn:cerebro:${tenantID}:grc_group:policyops:employees`, target_type: "grc.group", label: "All employees", scope: "attestation" },
      ],
      controls: [
        { urn: `urn:cerebro:${tenantID}:policy:policyops:control:CC6.1`, control_id: "CC6.1", framework: "SOC 2", title: "Logical access" },
        { urn: `urn:cerebro:${tenantID}:policy:policyops:control:A.5.15`, control_id: "A.5.15", framework: "ISO 27001", title: "Access control" },
      ],
      evidence: [
        { urn: "evidencecas://policy/access-control-2.0", title: "Approved policy PDF", evidence_type: "policy_document" },
        { urn: "evidencecas://policy/access-attestations", title: "Employee attestation export", evidence_type: "attestation_export" },
      ],
    },
    {
      id: "incident-response",
      urn: `urn:cerebro:${tenantID}:policy:policyops:policy:incident-response`,
      title: "Incident Response Policy",
      status: "approved",
      owner: "Security",
      reviewer: "Compliance",
      review_cadence: "annual",
      next_review_due_at: "2026-01-12",
      latest_version: "1.4",
      version_status: "approved",
      approval_status: "approved",
      acceptance_summary: { accepted: 18, overdue: 0, pending: 0, total: 18 },
      exception_summary: { active: 0, expiring: 0, expired: 0 },
      versions: [
        { id: "incident-response-1.4", urn: `urn:cerebro:${tenantID}:policy_version:policyops:incident-response-1.4`, policy_id: "incident-response", title: "Incident Response Policy v1.4", version: "1.4", status: "approved", author: "security@example.com", owner: "Security", created_at: "2025-12-04T10:00:00.000Z", approved_at: "2025-12-15T16:00:00.000Z", effective_at: "2026-01-01", change_summary: "Updated breach notification escalation matrix." },
      ],
      approvals: [
        { id: "incident-approval-1.4", urn: `urn:cerebro:${tenantID}:policy_approval:policyops:incident-approval-1.4`, policy_id: "incident-response", policy_version_id: "incident-response-1.4", step: "Security approval", status: "approved", approvers: ["security@example.com"], requested_by: "grc@example.com", requested_at: "2025-12-10T13:00:00.000Z", approved_at: "2025-12-15T16:00:00.000Z" },
      ],
      attestations: [
        { id: "incident-team-attest", urn: `urn:cerebro:${tenantID}:policy_acceptance:policyops:incident-team-attest`, policy_id: "incident-response", policy_version_id: "incident-response-1.4", person: "security-oncall@example.com", assignees: ["Security on-call"], status: "accepted", accepted_at: "2026-01-05T09:00:00.000Z", due_at: "2026-01-07" },
      ],
      reviews: [
        { id: "incident-review-2026", urn: `urn:cerebro:${tenantID}:policy_review:policyops:incident-review-2026`, policy_id: "incident-response", status: "pending", cadence: "annual", owner: "Security", reviewers: ["Compliance"], review_due_at: "2026-01-12" },
      ],
      exceptions: [],
      assignments: [
        { target_urn: `urn:cerebro:${tenantID}:grc_group:policyops:security-on-call`, target_type: "grc.group", label: "Security on-call", scope: "training" },
      ],
      controls: [
        { urn: `urn:cerebro:${tenantID}:policy:policyops:control:CC7.2`, control_id: "CC7.2", framework: "SOC 2", title: "Security event monitoring" },
      ],
      evidence: [
        { urn: "evidencecas://policy/incident-response-1.4", title: "Approved incident response policy", evidence_type: "policy_document" },
        { urn: "evidencecas://policy/incident-review-notes", title: "Review notes", evidence_type: "review_notes" },
      ],
    },
    {
      id: "data-retention",
      urn: `urn:cerebro:${tenantID}:policy:policyops:policy:data-retention`,
      title: "Data Retention Policy",
      status: "approved",
      owner: "Legal",
      reviewer: "Privacy",
      review_cadence: "semiannual",
      next_review_due_at: "2026-05-01",
      latest_version: "3.0",
      version_status: "approved",
      approval_status: "approved",
      acceptance_summary: { accepted: 41, overdue: 1, pending: 6, total: 48 },
      exception_summary: { active: 1, expiring: 0, expired: 0 },
      versions: [
        { id: "data-retention-3.0", urn: `urn:cerebro:${tenantID}:policy_version:policyops:data-retention-3.0`, policy_id: "data-retention", title: "Data Retention Policy v3.0", version: "3.0", status: "approved", author: "privacy@example.com", owner: "Legal", created_at: "2025-10-02T10:00:00.000Z", approved_at: "2025-10-20T16:00:00.000Z", effective_at: "2025-11-01", change_summary: "Aligned retention schedule with product data classes." },
      ],
      approvals: [],
      attestations: [
        { id: "data-retention-overdue", urn: `urn:cerebro:${tenantID}:policy_acceptance:policyops:data-retention-overdue`, policy_id: "data-retention", policy_version_id: "data-retention-3.0", person: "data-owner@example.com", assignees: ["Data owners"], status: "overdue", due_at: "2026-01-14" },
      ],
      reviews: [
        { id: "data-retention-review-2026", urn: `urn:cerebro:${tenantID}:policy_review:policyops:data-retention-review-2026`, policy_id: "data-retention", status: "scheduled", cadence: "semiannual", owner: "Legal", reviewers: ["Privacy"], review_due_at: "2026-05-01" },
      ],
      exceptions: [
        { id: "retention-analytics-waiver", urn: `urn:cerebro:${tenantID}:policy_exception:policyops:retention-analytics-waiver`, policy_id: "data-retention", title: "Analytics retention waiver", status: "active", owner: "Data Platform", approvers: ["Legal"], targets: [{ urn: bucketURN, entity_type: "storage_bucket", label: "audit-bucket" }], controls: [{ urn: `urn:cerebro:${tenantID}:policy:policyops:control:A.5.34`, control_id: "A.5.34", framework: "ISO 27001", title: "Privacy and PII protection" }], reason: "Customer support analytics migration needs historical event parity.", approved_at: "2025-12-18T12:00:00.000Z", expires_at: "2026-03-31" },
      ],
      assignments: [
        { target_urn: `urn:cerebro:${tenantID}:grc_group:policyops:data-owners`, target_type: "grc.group", label: "Data owners", scope: "attestation" },
      ],
      controls: [
        { urn: `urn:cerebro:${tenantID}:policy:policyops:control:A.5.34`, control_id: "A.5.34", framework: "ISO 27001", title: "Privacy and PII protection" },
      ],
      evidence: [
        { urn: "evidencecas://policy/data-retention-3.0", title: "Approved retention policy", evidence_type: "policy_document" },
        { urn: "evidencecas://policy/retention-schedule", title: "Retention schedule", evidence_type: "schedule" },
      ],
    },
    {
      id: "secure-development",
      urn: `urn:cerebro:${tenantID}:policy:policyops:policy:secure-development`,
      title: "Secure Development Policy",
      status: "in_review",
      owner: "AppSec",
      reviewer: "Engineering",
      review_cadence: "annual",
      next_review_due_at: "2026-01-24",
      latest_version: "1.0",
      version_status: "changes_requested",
      approval_status: "pending",
      acceptance_summary: { accepted: 0, overdue: 0, pending: 42, total: 42 },
      exception_summary: { active: 0, expiring: 0, expired: 0 },
      versions: [
        { id: "secure-development-1.0", urn: `urn:cerebro:${tenantID}:policy_version:policyops:secure-development-1.0`, policy_id: "secure-development", title: "Secure Development Policy v1.0", version: "1.0", status: "changes_requested", author: "appsec@example.com", owner: "AppSec", created_at: "2026-01-06T10:00:00.000Z", effective_at: "2026-02-15", change_summary: "Initial policy for code review, dependency scanning, and release gates.", diff_summary: "Reviewer requested clearer ownership for emergency releases." },
      ],
      approvals: [
        { id: "secure-development-approval-1.0", urn: `urn:cerebro:${tenantID}:policy_approval:policyops:secure-development-approval-1.0`, policy_id: "secure-development", policy_version_id: "secure-development-1.0", step: "Engineering approval", status: "requested", approvers: ["engineering@example.com"], requested_by: "appsec@example.com", requested_at: "2026-01-13T13:00:00.000Z", due_at: "2026-01-21" },
      ],
      attestations: [],
      reviews: [
        { id: "secure-development-review-2026", urn: `urn:cerebro:${tenantID}:policy_review:policyops:secure-development-review-2026`, policy_id: "secure-development", status: "in_review", cadence: "annual", owner: "AppSec", reviewers: ["Engineering"], review_due_at: "2026-01-24" },
      ],
      exceptions: [],
      assignments: [
        { target_urn: `urn:cerebro:${tenantID}:grc_group:policyops:engineering`, target_type: "grc.group", label: "Engineering", scope: "attestation" },
      ],
      controls: [
        { urn: `urn:cerebro:${tenantID}:policy:policyops:control:CC7.1`, control_id: "CC7.1", framework: "SOC 2", title: "System changes" },
        { urn: `urn:cerebro:${tenantID}:policy:policyops:control:A.8.25`, control_id: "A.8.25", framework: "ISO 27001", title: "Secure development lifecycle" },
      ],
      evidence: [
        { urn: "evidencecas://policy/secure-development-draft", title: "Draft policy", evidence_type: "draft_document" },
      ],
    },
  ],
  documents: [
    {
      id: "risk-register-2026",
      urn: `urn:cerebro:${tenantID}:document:policyops:risk-register-2026`,
      title: "Risk Register 2026",
      document_type: "risk_register",
      document_class: "risk_register",
      status: "approved",
      owner: "GRC",
      version: "2026.1",
      review_cadence: "monthly",
      next_review_due_at: "2026-01-10",
      approved_at: "2026-01-02T16:00:00.000Z",
      effective_at: "2026-01-03",
      source_url: "/reports?document=risk-register-2026",
      policies: [{ id: "access-control", urn: `urn:cerebro:${tenantID}:policy:policyops:policy:access-control`, title: "Access Control Policy", reference: "policy" }],
      risks: [{ id: "risk-privileged-access", urn: `urn:cerebro:${tenantID}:claim:policyops:risk_scenario:risk-privileged-access`, title: "Privileged access drift", status: "open" }],
      controls: [{ urn: `urn:cerebro:${tenantID}:policy:policyops:control:CC6.1`, control_id: "CC6.1", framework: "SOC 2", title: "Logical access" }],
      evidence: [{ urn: "evidencecas://policy/risk-register-2026", title: "Risk register export", evidence_type: "risk_register" }],
    },
    {
      id: "access-control-2.0-pdf",
      urn: `urn:cerebro:${tenantID}:document:policyops:access-control-2.0-pdf`,
      title: "Access Control Policy PDF",
      document_type: "policy_pdf",
      document_class: "policy",
      status: "approved",
      owner: "Security",
      version: "2.0",
      review_cadence: "annual",
      next_review_due_at: "2026-02-15",
      approved_at: "2025-07-12T16:00:00.000Z",
      effective_at: "2025-08-01",
      source_url: "/reports?policy=access-control",
      policies: [{ id: "access-control", urn: `urn:cerebro:${tenantID}:policy:policyops:policy:access-control`, title: "Access Control Policy", reference: "policy" }],
      controls: [
        { urn: `urn:cerebro:${tenantID}:policy:policyops:control:CC6.1`, control_id: "CC6.1", framework: "SOC 2", title: "Logical access" },
        { urn: `urn:cerebro:${tenantID}:policy:policyops:control:A.5.15`, control_id: "A.5.15", framework: "ISO 27001", title: "Access control" },
      ],
      evidence: [{ urn: "evidencecas://policy/access-control-2.0", title: "Approved policy PDF", evidence_type: "policy_document" }],
    },
    {
      id: "secure-development-draft",
      urn: `urn:cerebro:${tenantID}:document:policyops:secure-development-draft`,
      title: "Secure Development Draft",
      document_type: "policy_draft",
      document_class: "policy",
      status: "draft",
      owner: "AppSec",
      version: "1.0",
      review_cadence: "annual",
      next_review_due_at: "2026-01-24",
      effective_at: "2026-02-15",
      source_url: "/reports?policy=secure-development",
      policies: [{ id: "secure-development", urn: `urn:cerebro:${tenantID}:policy:policyops:policy:secure-development`, title: "Secure Development Policy", reference: "policy" }],
      controls: [{ urn: `urn:cerebro:${tenantID}:policy:policyops:control:A.8.25`, control_id: "A.8.25", framework: "ISO 27001", title: "Secure development lifecycle" }],
      evidence: [{ urn: "evidencecas://policy/secure-development-draft", title: "Draft policy", evidence_type: "draft_document" }],
    },
    {
      id: "retention-standard",
      urn: `urn:cerebro:${tenantID}:document:policyops:retention-standard`,
      title: "Retention Standard",
      document_type: "standard",
      document_class: "standard",
      status: "approved",
      owner: "",
      version: "3.0",
      review_cadence: "semiannual",
      next_review_due_at: "",
      source_url: "/reports?policy=data-retention",
      policies: [{ id: "data-retention", urn: `urn:cerebro:${tenantID}:policy:policyops:policy:data-retention`, title: "Data Retention Policy", reference: "policy" }],
      controls: [],
      evidence: [{ urn: "evidencecas://policy/retention-schedule", title: "Retention schedule", evidence_type: "schedule" }],
    },
  ],
  risk_register: [
    {
      id: "risk-privileged-access",
      urn: `urn:cerebro:${tenantID}:claim:policyops:risk_scenario:risk-privileged-access`,
      title: "Privileged access drift",
      status: "open",
      owner: "Security",
      category: "Identity access",
      inherent_risk: "critical",
      residual_risk: "high",
      likelihood: "high",
      impact: "critical",
      treatment: "Quarterly owner certification and break-glass review",
      review_due_at: "2026-01-10",
      treatment_due_at: "2026-01-28",
      source_document_id: "risk-register-2026",
      source_document_title: "Risk Register 2026",
      policies: [{ id: "access-control", urn: `urn:cerebro:${tenantID}:policy:policyops:policy:access-control`, title: "Access Control Policy", reference: "policy" }],
      controls: [{ urn: `urn:cerebro:${tenantID}:policy:policyops:control:CC6.1`, control_id: "CC6.1", framework: "SOC 2", title: "Logical access" }],
      evidence: [{ urn: "evidencecas://policy/risk-register-2026", title: "Risk register export", evidence_type: "risk_register" }],
    },
    {
      id: "risk-incident-escalation",
      urn: `urn:cerebro:${tenantID}:claim:policyops:risk_scenario:risk-incident-escalation`,
      title: "Incident escalation misses regulator clock",
      status: "open",
      owner: "Security",
      category: "Incident response",
      inherent_risk: "high",
      residual_risk: "medium",
      likelihood: "medium",
      impact: "high",
      treatment: "Run notification tabletop and update escalation matrix",
      review_due_at: "2026-02-01",
      source_document_id: "risk-register-2026",
      source_document_title: "Risk Register 2026",
      policies: [{ id: "incident-response", urn: `urn:cerebro:${tenantID}:policy:policyops:policy:incident-response`, title: "Incident Response Policy", reference: "policy" }],
      controls: [{ urn: `urn:cerebro:${tenantID}:policy:policyops:control:CC7.2`, control_id: "CC7.2", framework: "SOC 2", title: "Security event monitoring" }],
    },
    {
      id: "risk-retention-overrun",
      urn: `urn:cerebro:${tenantID}:claim:policyops:risk_scenario:risk-retention-overrun`,
      title: "Data retention overrun",
      status: "accepted",
      owner: "Legal",
      category: "Privacy",
      inherent_risk: "medium",
      residual_risk: "low",
      likelihood: "low",
      impact: "medium",
      treatment: "Retention waiver tracked through exception register",
      review_due_at: "2026-05-01",
      source_document_id: "risk-register-2026",
      source_document_title: "Risk Register 2026",
      policies: [{ id: "data-retention", urn: `urn:cerebro:${tenantID}:policy:policyops:policy:data-retention`, title: "Data Retention Policy", reference: "policy" }],
      controls: [{ urn: `urn:cerebro:${tenantID}:policy:policyops:control:A.5.34`, control_id: "A.5.34", framework: "ISO 27001", title: "Privacy and PII protection" }],
    },
  ],
  governance_gaps: [
    {
      id: `urn:cerebro:${tenantID}:document:policyops:retention-standard:gap:owner`,
      subject: "document",
      subject_id: "retention-standard",
      title: "Retention Standard",
      status: "approved",
      severity: "medium",
      reason: "Missing owner",
      action: "Assign owner",
      action_id: "governance_gap.assign_owner",
      rule_id: "document.owner",
      gap_state: "acknowledged",
      state_reason: "Owner is pending in the source system.",
      state_updated_at: "2026-01-16T12:00:00.000Z",
      last_action: "governance_gap.acknowledge",
      last_actor: "grc@example.com",
      missing_fields: ["owner"],
      source_fields: { document_id: "retention-standard", document_class: "standard", status: "approved", policy_count: "1", control_count: "0", evidence_count: "0" },
      trace: [{ event_id: "gap-retention-owner-acknowledged", action: "governance_gap.acknowledge", actor: "grc@example.com", status: "acknowledged", occurred_at: "2026-01-16T12:00:00.000Z", reason: "Owner is pending in the source system." }],
      policy_id: "data-retention",
      document_id: "retention-standard",
    },
    {
      id: `urn:cerebro:${tenantID}:document:policyops:retention-standard:gap:review_date`,
      subject: "document",
      subject_id: "retention-standard",
      title: "Retention Standard",
      status: "approved",
      severity: "medium",
      reason: "Missing review date",
      action: "Set review date",
      action_id: "governance_gap.set_review_date",
      rule_id: "document.review_date",
      gap_state: "open",
      missing_fields: ["next_review_due_at"],
      source_fields: { document_id: "retention-standard", document_class: "standard", status: "approved", owner: "", policy_count: "1", control_count: "0", evidence_count: "0" },
      policy_id: "data-retention",
      document_id: "retention-standard",
    },
    {
      id: `urn:cerebro:${tenantID}:claim:policyops:risk_scenario:risk-incident-escalation:gap:treatment_due`,
      subject: "risk",
      subject_id: "risk-incident-escalation",
      title: "Incident escalation misses regulator clock",
      status: "open",
      owner: "Security",
      severity: "medium",
      reason: "Missing treatment date",
      action: "Set treatment date",
      action_id: "governance_gap.set_treatment_date",
      rule_id: "risk.treatment_due",
      gap_state: "open",
      missing_fields: ["treatment_due_at"],
      source_fields: { risk_id: "risk-incident-escalation", status: "open", owner: "Security", residual_risk: "medium", review_due_at: "2026-02-10", treatment_due_at: "", policy_count: "1", control_count: "1", evidence_count: "0" },
      policy_id: "incident-response",
      document_id: "risk-register-2026",
      risk_id: "risk-incident-escalation",
    },
    {
      id: `urn:cerebro:${tenantID}:claim:policyops:risk_scenario:risk-incident-escalation:gap:evidence`,
      subject: "risk",
      subject_id: "risk-incident-escalation",
      title: "Incident escalation misses regulator clock",
      status: "open",
      owner: "Security",
      severity: "medium",
      reason: "No evidence",
      action: "Attach evidence",
      action_id: "governance_gap.attach_evidence",
      rule_id: "risk.evidence",
      gap_state: "in_progress",
      due_at: "2026-01-30",
      state_reason: "Evidence request assigned to Security.",
      state_updated_at: "2026-01-17T09:30:00.000Z",
      last_action: "governance_gap.attach_evidence",
      last_actor: "security@example.com",
      missing_fields: ["evidence"],
      source_fields: { risk_id: "risk-incident-escalation", status: "open", owner: "Security", residual_risk: "medium", review_due_at: "2026-02-10", treatment_due_at: "", policy_count: "1", control_count: "1", evidence_count: "0" },
      trace: [{ event_id: "gap-incident-evidence-requested", action: "governance_gap.attach_evidence", actor: "security@example.com", status: "in_progress", occurred_at: "2026-01-17T09:30:00.000Z", reason: "Evidence request assigned to Security." }],
      policy_id: "incident-response",
      document_id: "risk-register-2026",
      risk_id: "risk-incident-escalation",
    },
    {
      id: `urn:cerebro:${tenantID}:document:policyops:retention-standard:gap:controls`,
      subject: "document",
      subject_id: "retention-standard",
      title: "Retention Standard",
      status: "approved",
      severity: "low",
      reason: "No mapped controls",
      action: "Map controls",
      action_id: "governance_gap.map_controls",
      rule_id: "document.controls",
      gap_state: "open",
      missing_fields: ["controls"],
      source_fields: { document_id: "retention-standard", document_class: "standard", status: "approved", owner: "", policy_count: "1", control_count: "0", evidence_count: "0" },
      policy_id: "data-retention",
      document_id: "retention-standard",
    },
  ],
  governance_gap_rollups: {
    by_state: [
      { key: "open", count: 3 },
      { key: "acknowledged", count: 1 },
      { key: "in_progress", count: 1 },
    ],
    by_owner: [
      { key: "Security", count: 2 },
      { key: "unassigned", count: 3 },
    ],
    by_severity: [
      { key: "medium", count: 4 },
      { key: "low", count: 1 },
    ],
    by_subject: [
      { key: "document", count: 3 },
      { key: "risk", count: 2 },
    ],
  },
  document_work_queue: [
    { id: "risk-register-2026:review", document_id: "risk-register-2026", document: "Risk Register 2026", record_urn: `urn:cerebro:${tenantID}:document:policyops:risk-register-2026`, type: "document", status: "approved", owner: "GRC", due_at: "2026-01-10", action: "Complete document review", policy_id: "access-control" },
    { id: "risk-privileged-access:risk", document_id: "risk-register-2026", document: "Risk Register 2026", record_urn: `urn:cerebro:${tenantID}:claim:policyops:risk_scenario:risk-privileged-access`, type: "risk", status: "open", owner: "Security", due_at: "2026-01-28", action: "Review risk treatment", risk_id: "risk-privileged-access" },
    { id: "secure-development-draft:draft", document_id: "secure-development-draft", document: "Secure Development Draft", record_urn: `urn:cerebro:${tenantID}:document:policyops:secure-development-draft`, type: "document", status: "draft", owner: "AppSec", due_at: "2026-02-15", action: "Review draft document", policy_id: "secure-development" },
  ],
  work_queue: [
    { id: "incident-review-2026:review", policy_id: "incident-response", policy: "Incident Response Policy", record_urn: `urn:cerebro:${tenantID}:policy_review:policyops:incident-review-2026`, type: "review", status: "pending", owner: "Security", due_at: "2026-01-12", action: "Complete owner review" },
    { id: "data-retention-overdue:attestation", policy_id: "data-retention", policy: "Data Retention Policy", record_urn: `urn:cerebro:${tenantID}:policy_acceptance:policyops:data-retention-overdue`, type: "attestation", status: "overdue", owner: "data-owner@example.com", due_at: "2026-01-14", action: "Send reminder" },
    { id: "access-control-2.1:draft", policy_id: "access-control", policy: "Access Control Policy", record_urn: `urn:cerebro:${tenantID}:policy_version:policyops:access-control-2.1`, type: "version", status: "draft", owner: "Security", due_at: "2026-02-01", action: "Review draft" },
    { id: "access-control-approval-2.1:approval", policy_id: "access-control", policy: "Access Control Policy", record_urn: `urn:cerebro:${tenantID}:policy_approval:policyops:access-control-approval-2.1`, type: "approval", status: "pending", owner: "legal@example.com", due_at: "2026-01-20", action: "Approve version" },
    { id: "secure-development-approval-1.0:approval", policy_id: "secure-development", policy: "Secure Development Policy", record_urn: `urn:cerebro:${tenantID}:policy_approval:policyops:secure-development-approval-1.0`, type: "approval", status: "requested", owner: "engineering@example.com", due_at: "2026-01-21", action: "Approve version" },
    { id: "access-device-waiver:exception", policy_id: "access-control", policy: "Access Control Policy", record_urn: `urn:cerebro:${tenantID}:policy_exception:policyops:access-device-waiver`, type: "exception", status: "active", owner: "Platform", due_at: "2026-01-28", action: "Renew or close exception" },
  ],
  reminders: [
    { id: "access-attestation-reminder", urn: `urn:cerebro:${tenantID}:policy_reminder:policyops:access-attestation-reminder`, policy_id: "access-control", policy_version_id: "access-control-2.0", title: "Access Control attestation reminder", status: "sent", channel: "email", recipients: ["All employees"], escalated_to: ["Security"], due_at: "2026-01-22", sent_at: "2026-01-15T09:00:00.000Z" },
    { id: "retention-owner-escalation", urn: `urn:cerebro:${tenantID}:policy_reminder:policyops:retention-owner-escalation`, policy_id: "data-retention", policy_version_id: "data-retention-3.0", title: "Data owner attestation escalation", status: "sent", channel: "slack", recipients: ["Data owners"], escalated_to: ["Legal"], due_at: "2026-01-14", sent_at: "2026-01-15T10:00:00.000Z" },
    { id: "secure-development-review-reminder", urn: `urn:cerebro:${tenantID}:policy_reminder:policyops:secure-development-review-reminder`, policy_id: "secure-development", policy_version_id: "secure-development-1.0", title: "Secure Development review reminder", status: "scheduled", channel: "email", recipients: ["Engineering"], escalated_to: [], due_at: "2026-01-24", sent_at: "" },
  ],
  events: [
    { id: "access-approval-requested", urn: `urn:cerebro:${tenantID}:policy_lifecycle_event:policyops:access-approval-requested`, policy_id: "access-control", policy_version_id: "access-control-2.1", record_urn: `urn:cerebro:${tenantID}:policy_approval:policyops:access-control-approval-2.1`, record_type: "policy.approval", event_kind: "grc.policy_approval", action: "approval.request", status: "pending", actor: "grc@example.com", reason: "Ready for legal and security approval.", occurred_at: "2026-01-10T14:00:00.000Z" },
    { id: "incident-review-opened", urn: `urn:cerebro:${tenantID}:policy_lifecycle_event:policyops:incident-review-opened`, policy_id: "incident-response", policy_version_id: "incident-response-1.4", record_urn: `urn:cerebro:${tenantID}:policy_review:policyops:incident-review-2026`, record_type: "policy.review", event_kind: "grc.policy_review", action: "review.open", status: "pending", actor: "compliance@example.com", occurred_at: "2026-01-02T10:00:00.000Z" },
  ],
  available_actions: [
    { id: "draft.create", label: "Create draft", event_kind: "grc.policy_version", record_type: "policy.version", status: "draft", requires_policy_id: true },
    { id: "draft.submit", label: "Submit draft", event_kind: "grc.policy_approval", record_type: "policy.approval", status: "requested", requires_policy_id: true, requires_version_id: true },
    { id: "approval.approve", label: "Approve version", event_kind: "grc.policy_approval", record_type: "policy.approval", status: "approved", requires_policy_id: true, requires_version_id: true },
    { id: "approval.reject", label: "Reject version", event_kind: "grc.policy_approval", record_type: "policy.approval", status: "rejected", requires_policy_id: true, requires_version_id: true },
    { id: "version.publish", label: "Publish version", event_kind: "grc.policy_version", record_type: "policy.version", status: "approved", requires_policy_id: true, requires_version_id: true },
    { id: "attestation.assign", label: "Assign attestation", event_kind: "grc.policy_acceptance", record_type: "policy.acceptance", status: "pending", requires_policy_id: true, requires_version_id: true },
    { id: "attestation.accept", label: "Record attestation", event_kind: "grc.policy_acceptance", record_type: "policy.acceptance", status: "accepted", requires_policy_id: true, requires_version_id: true },
    { id: "review.complete", label: "Complete review", event_kind: "grc.policy_review", record_type: "policy.review", status: "completed", requires_policy_id: true },
    { id: "exception.request", label: "Request exception", event_kind: "grc.policy_exception", record_type: "policy.exception", status: "requested", requires_policy_id: true },
    { id: "exception.renew", label: "Renew exception", event_kind: "grc.policy_exception", record_type: "policy.exception", status: "active", requires_policy_id: true },
    { id: "exception.close", label: "Close exception", event_kind: "grc.policy_exception", record_type: "policy.exception", status: "closed", requires_policy_id: true },
    { id: "reminder.send", label: "Send reminder", event_kind: "grc.policy_reminder", record_type: "policy.reminder", status: "sent", requires_policy_id: true },
    { id: "reminder.escalate", label: "Escalate reminder", event_kind: "grc.policy_reminder", record_type: "policy.reminder", status: "escalated", requires_policy_id: true },
    { id: "governance_gap.assign_owner", label: "Assign owner", event_kind: "grc.policy_lifecycle_event", record_type: "governance.gap", status: "in_progress", requires_record_id: true, requires_gap_id: true, value_field: "assigned_user_ids", value_label: "Owner" },
    { id: "governance_gap.set_review_date", label: "Set review date", event_kind: "grc.policy_lifecycle_event", record_type: "governance.gap", status: "in_progress", requires_record_id: true, requires_gap_id: true, date_field: "due_at" },
    { id: "governance_gap.link_policy", label: "Link policy", event_kind: "grc.policy_lifecycle_event", record_type: "governance.gap", status: "in_progress", requires_record_id: true, requires_gap_id: true, value_field: "target_policy_id", value_label: "Policy ID" },
    { id: "governance_gap.map_controls", label: "Map controls", event_kind: "grc.policy_lifecycle_event", record_type: "governance.gap", status: "in_progress", requires_record_id: true, requires_gap_id: true, value_field: "control_ids", value_label: "Control IDs" },
    { id: "governance_gap.set_treatment_date", label: "Set treatment date", event_kind: "grc.policy_lifecycle_event", record_type: "governance.gap", status: "in_progress", requires_record_id: true, requires_gap_id: true, date_field: "due_at" },
    { id: "governance_gap.attach_evidence", label: "Attach evidence", event_kind: "grc.policy_lifecycle_event", record_type: "governance.gap", status: "in_progress", requires_record_id: true, requires_gap_id: true, value_field: "evidence_urns", value_label: "Evidence URNs" },
    { id: "governance_gap.acknowledge", label: "Acknowledge gap", event_kind: "grc.policy_lifecycle_event", record_type: "governance.gap", status: "acknowledged", requires_record_id: true, requires_gap_id: true },
    { id: "governance_gap.resolve", label: "Resolve gap", event_kind: "grc.policy_lifecycle_event", record_type: "governance.gap", status: "resolved", requires_record_id: true, requires_gap_id: true },
  ],
  version_diffs: [
    { policy_id: "access-control", policy_title: "Access Control Policy", from_version_id: "access-control-2.0", from_version: "2.0", to_version_id: "access-control-2.1", to_version: "2.1", status: "draft", change_summary: "Expanded privileged access review scope.", diff_summary: "Added break-glass account review, service account inventory, and quarterly owner certification.", diff_url: "https://cerebro.example.com/policies/access-control/compare/2.0...2.1", created_at: "2026-01-08T10:00:00.000Z" },
    { policy_id: "secure-development", policy_title: "Secure Development Policy", from_version_id: "", from_version: "", to_version_id: "secure-development-1.0", to_version: "1.0", status: "changes_requested", change_summary: "Initial policy for code review, dependency scanning, and release gates.", diff_summary: "Reviewer requested clearer ownership for emergency releases.", created_at: "2026-01-06T10:00:00.000Z" },
  ],
  reminder_plan: [
    { id: "incident-review-2026:review", policy_id: "incident-response", policy: "Incident Response Policy", record_urn: `urn:cerebro:${tenantID}:policy_review:policyops:incident-review-2026`, record_type: "policy.review", action: "Review reminder", owner: "Security", recipients: ["Compliance"], due_at: "2026-01-12", escalate_at: "2026-01-15", channel: "email", reason: "Owner review" },
    { id: "data-retention-overdue:attestation", policy_id: "data-retention", policy: "Data Retention Policy", record_urn: `urn:cerebro:${tenantID}:policy_acceptance:policyops:data-retention-overdue`, record_type: "policy.acceptance", action: "Attestation escalation", owner: "data-owner@example.com", recipients: ["Data owners"], due_at: "2026-01-14", escalate_at: "2026-01-17", channel: "email", reason: "Overdue attestation" },
    { id: "access-device-waiver:exception", policy_id: "access-control", policy: "Access Control Policy", record_urn: `urn:cerebro:${tenantID}:policy_exception:policyops:access-device-waiver`, record_type: "policy.exception", action: "Exception renewal", owner: "Platform", recipients: ["Security"], due_at: "2026-01-28", escalate_at: "2026-01-31", channel: "email", reason: "Expiring exception" },
  ],
  mappings: [
    { policy_id: "access-control", policy_title: "Access Control Policy", source_urn: `urn:cerebro:${tenantID}:policy_version:policyops:access-control-2.1`, source_type: "policy.version", target: { urn: apiURN, entity_type: "service", label: "payments-api" }, controls: [{ urn: `urn:cerebro:${tenantID}:policy:policyops:control:CC6.1`, control_id: "CC6.1", framework: "SOC 2", title: "Logical access" }], evidence: [{ urn: "evidencecas://policy/access-control-draft", title: "Draft approval packet", evidence_type: "approval_packet" }] },
    { policy_id: "access-control", policy_title: "Access Control Policy", source_urn: `urn:cerebro:${tenantID}:policy_exception:policyops:access-device-waiver`, source_type: "policy.exception", target: { urn: apiURN, entity_type: "service", label: "payments-api" }, controls: [{ urn: `urn:cerebro:${tenantID}:policy:policyops:control:CC6.1`, control_id: "CC6.1", framework: "SOC 2", title: "Logical access" }], evidence: [{ urn: "evidencecas://policy/access-attestations", title: "Employee attestation export", evidence_type: "attestation_export" }] },
    { policy_id: "incident-response", policy_title: "Incident Response Policy", source_urn: `urn:cerebro:${tenantID}:policy_version:policyops:incident-response-1.4`, source_type: "policy.version", target: { urn: repoURN, entity_type: "repository", label: "public-demo" }, controls: [{ urn: `urn:cerebro:${tenantID}:policy:policyops:control:CC7.2`, control_id: "CC7.2", framework: "SOC 2", title: "Security event monitoring" }], evidence: [{ urn: "evidencecas://policy/incident-response-1.4", title: "Approved incident response policy", evidence_type: "policy_document" }] },
    { policy_id: "data-retention", policy_title: "Data Retention Policy", source_urn: `urn:cerebro:${tenantID}:policy_exception:policyops:retention-analytics-waiver`, source_type: "policy.exception", target: { urn: bucketURN, entity_type: "storage_bucket", label: "audit-bucket" }, controls: [{ urn: `urn:cerebro:${tenantID}:policy:policyops:control:A.5.34`, control_id: "A.5.34", framework: "ISO 27001", title: "Privacy and PII protection" }], evidence: [{ urn: "evidencecas://policy/retention-schedule", title: "Retention schedule", evidence_type: "schedule" }] },
    { policy_id: "secure-development", policy_title: "Secure Development Policy", source_urn: `urn:cerebro:${tenantID}:policy_version:policyops:secure-development-1.0`, source_type: "policy.version", target: { urn: repoURN, entity_type: "repository", label: "public-demo" }, controls: [{ urn: `urn:cerebro:${tenantID}:policy:policyops:control:A.8.25`, control_id: "A.8.25", framework: "ISO 27001", title: "Secure development lifecycle" }], evidence: [{ urn: "evidencecas://policy/secure-development-draft", title: "Draft policy", evidence_type: "draft_document" }] },
  ],
  generated_at: generatedAt,
});

const programReadinessFixture = () => ({
  profile: { id: "soc2-security-core", name: "SOC 2 Security Core" },
  summary: {
    status: "needs_attention",
    score: 76,
    controls: controls.length,
    passing_controls: 1,
    failing_controls: 1,
    missing_evidence_controls: 1,
    stale_evidence_controls: 1,
    manual_review_controls: 1,
    evidence_items: evidence.length,
    missing_evidence_items: 1,
    stale_evidence_items: 1,
    open_findings: findings.length,
    critical_findings: 1,
    high_findings: 1,
    connectors: connectors.length,
    stale_connectors: 1,
    coverage_blind_spots: 1,
    readiness_blockers: [
      { code: "missing_evidence", label: "Missing evidence", count: 1 },
      { code: "stale_evidence", label: "Stale evidence", count: 1 },
      { code: "source_gap", label: "Source coverage gap", count: 1 },
    ],
  },
  frameworks: [
    { framework_name: "SOC 2", framework_id: "soc2", framework_version: "2024", status: "needs_attention", score: 70, controls: 2, passing_controls: 0, failing_controls: 1, missing_evidence_controls: 1, stale_evidence_controls: 1, manual_review_controls: 1, open_findings: 2, evidence_items: 3 },
    { framework_name: "ISO 27001", framework_id: "iso27001", framework_version: "2022", status: "ready", score: 91, controls: 1, passing_controls: 1, failing_controls: 0, missing_evidence_controls: 0, stale_evidence_controls: 0, manual_review_controls: 0, open_findings: 1, evidence_items: 1 },
  ],
  controls: controls.map((control) => ({
    framework_name: control.framework_name,
    framework_id: control.framework_id,
    framework_version: control.framework_version,
    control_id: control.control_id,
    title: control.title,
    owner_domain: control.owner_domain,
    status: control.status,
    score: control.evidence_score ?? 75,
    open_findings: control.open_findings,
    critical_findings: control.critical_findings,
    high_findings: control.high_findings,
    evidence_items: control.evidence_items,
    missing_evidence_items: control.missing_evidence_items,
    stale_evidence_items: control.stale_evidence_items,
    evidence_expectations: control.evidence_expectations,
    evidence_quality: control.evidence_quality,
    action: control.status === "passing" ? "Keep monitoring" : "Review evidence and finding owner",
    href: `/frameworks/${control.framework_id}`,
  })),
  work_items: findings.map((finding) => ({
    id: finding.id,
    kind: "finding",
    title: finding.title,
    framework_name: finding.controls?.[0]?.framework_name,
    control_id: finding.controls?.[0]?.control_id,
    status: finding.status,
    action: "Review finding",
    assignee: finding.assignee,
    due_at: finding.due_at,
    owner_domain: finding.owner,
    severity: finding.severity,
    sla_status: finding.sla_status,
    source_id: finding.source_id,
    open_findings: 1,
    critical_findings: finding.severity === "CRITICAL" ? 1 : 0,
    href: `/findings/${finding.id}`,
    reasons: [finding.summary || "Review owner, due date, and evidence."],
  })),
  proof_bundle: {
    id: "soc2-security-core-packet",
    title: "SOC 2 control evidence packet",
    description: "1 missing evidence item, 1 stale evidence item, and 1 source coverage gap block export.",
    status: "needs_attention",
    score: 76,
    control_packet_path: "/grc/control-packets",
    export_path: "/grc/control-packets/export",
    reports_path: "/reports",
    readiness: {
      status: "needs_attention",
      score: 76,
      blockers: [
        { code: "missing_evidence", label: "Missing evidence", count: 1 },
        { code: "stale_evidence", label: "Stale evidence", count: 1 },
        { code: "source_gap", label: "Source coverage gap", count: 1 },
      ],
    },
    generated_at: generatedAt,
  },
  connectors,
  source_summaries: sourceSummaries,
  coverage_blind_spots: coverageBlindSpots,
  coverage_summaries: coverageSummaries,
  metadata: { generated_by: "cerebro-web-fixture", tenant_id: tenantID, generated_at: generatedAt },
  generated_at: generatedAt,
});

const connectorLibraryFixture = () => {
  const library = connectorLibraryBaseFixture();
  return {
    ...library,
    connectors: library.connectors.map((entry) => {
      const runtime = connectors.find((item) => item.source_id === entry.source_id);
      if (!runtime) return entry;
      const state = runtimeLifecycleFixture(runtime.runtime_id);
      if (state.deleted) return { ...entry, status: "available", configured_runtimes: 0, healthy_runtimes: 0, needs_attention_runtimes: 0 };
      if (!state.enabled) return { ...entry, status: "paused", healthy_runtimes: 0, needs_attention_runtimes: 0, paused_runtimes: 1 };
      return entry;
    }),
  };
};

const connectorLibraryBaseFixture = () => ({
  connectors: [
    {
      source_id: "okta",
      name: "Okta",
      display_name: "Okta",
      description: "Identity source with one healthy runtime.",
      emitted_kinds: ["identity_user", "application"],
      status: "connected",
      catalog_status: "catalog_ready",
      auth_model: "api_key",
      runtime_executable: true,
      catalog_categories: ["Identity"],
      configured_runtimes: 1,
      healthy_runtimes: 1,
      needs_attention_runtimes: 0,
      readiness_stage: "setup_enabled",
      access_status: "available",
      setup_allowed: true,
      scope_options: [{ id: "groups", label: "Groups" }, { id: "applications", label: "Applications" }],
      has_provider_api_contract: true,
      has_provider_api_mapping: true,
      has_provider_api_proof: true,
      provider_api_status: "verified",
      provider_api_auth: "api_key",
      provider_api_auth_mechanics: "header token",
      provider_api_spec_url: "okta-management-api-spec",
      provider_api_references: ["okta-api-reference"],
      provider_api_auth_evidence: ["api_token_header"],
      provider_api_scope_evidence: ["okta.users.read", "okta.groups.read"],
      provider_api_mapped_families: ["users", "groups", "applications"],
      provider_api_proof_score: 100,
      provider_api_proof_level: "complete",
    },
    {
      source_id: "github",
      name: "GitHub",
      display_name: "GitHub",
      description: "Code source with one runtime that needs refresh.",
      emitted_kinds: ["repository", "pull_request"],
      status: "needs_attention",
      catalog_status: "catalog_ready",
      auth_model: "bearer_token",
      runtime_executable: true,
      catalog_categories: ["Code"],
      configured_runtimes: 1,
      healthy_runtimes: 0,
      needs_attention_runtimes: 1,
      readiness_stage: "setup_enabled",
      access_status: "available",
      setup_allowed: true,
      scope_options: [{ id: "repositories", label: "Repositories" }],
      has_provider_api_contract: true,
      has_provider_api_mapping: true,
      has_provider_api_proof: false,
      provider_api_status: "mapped",
      provider_api_auth: "github_app",
      provider_api_auth_mechanics: "installation token",
      provider_api_spec_url: "https://docs.github.com/rest",
      provider_api_references: ["https://docs.github.com/rest"],
      provider_api_auth_evidence: ["installation_token"],
      provider_api_scope_evidence: ["metadata:read"],
      provider_api_mapped_families: ["repositories", "pull_requests"],
      provider_api_proof_score: 76,
      provider_api_proof_level: "partial",
      provider_api_proof_gaps: ["runtime_fixture_missing", "scope_evidence_incomplete"],
    },
    {
      source_id: "aws",
      name: "AWS",
      display_name: "AWS",
      description: "Cloud source with scoped resource inventory.",
      emitted_kinds: ["service", "storage_bucket"],
      status: "connected",
      catalog_status: "catalog_ready",
      auth_model: "external_vault",
      runtime_executable: true,
      catalog_categories: ["Cloud"],
      configured_runtimes: 1,
      healthy_runtimes: 1,
      needs_attention_runtimes: 0,
      readiness_stage: "setup_enabled",
      access_status: "available",
      setup_allowed: true,
      scope_options: [{ id: "accounts", label: "Accounts" }, { id: "regions", label: "Regions" }],
      priority: 78,
      priority_tier: "urgent",
      priority_reasons: ["cloud_infrastructure_source", "asset_inventory_family", "audit_trail_family"],
      catalog_path: "cloud-infrastructure-devops/aws.yaml",
      package_path: "sources/aws",
      missing_families: ["cloudtrail_events", "iam_roles", "s3_buckets"],
      next_action: "Find provider API reference, auth details, and operation mappings for runtime families.",
    },
    {
      source_id: "google_workspace",
      name: "Google Workspace",
      display_name: "Google Workspace",
      description: "Collect users, groups, and administrator activity for access reviews and audit evidence.",
      emitted_kinds: ["identity_user", "identity_group", "audit_event"],
      status: "available",
      catalog_status: "catalog_ready",
      auth_model: "oauth2",
      runtime_executable: true,
      catalog_categories: ["Identity"],
      configured_runtimes: 0,
      healthy_runtimes: 0,
      needs_attention_runtimes: 0,
      readiness_stage: "setup_enabled",
      access_status: "available",
      setup_allowed: true,
      scope_options: [
        { id: "directory", label: "Directory" },
        { id: "admin_activity", label: "Administrator activity" },
      ],
      resource_families: [
        { id: "users", label: "Users", projection_template: "identity" },
        { id: "groups", label: "Groups", projection_template: "identity" },
        { id: "admin_activity", label: "Administrator activity", projection_template: "audit_event" },
      ],
    },
  ],
  generated_at: generatedAt,
  tenant_id: tenantID,
  runtime_store: "fixture",
  catalog_version: "fixture-1",
  credential_transport: { available: true, algorithm: "RSA-OAEP-256+A256GCM", key_url: "/connectors/credential-key" },
  credential_vault: { available: true, detail: "Fixture credential vault only." },
  credential_stores: [
    { id: "environment_managed", label: "Environment variables", available: true, reference_namespace_template: "CEREBRO_SOURCE_<SOURCE>_*" },
    { id: "hashicorp_vault", label: "External vault", available: true, reference_namespace_template: "cerebro/<tenant>/<source>/<runtime>/credentials" },
  ],
});

const connectorDetailFixture = (sourceID: string) => {
  const library = connectorLibraryFixture();
  const connector = library.connectors.find((item) => item.source_id === sourceID) ?? library.connectors[0];
  const connection = connectors.find((item) => item.source_id === connector.source_id) ?? connectors[0];
  const lifecycle = runtimeLifecycleFixture(connection.runtime_id);
  const scheduledAt = lifecycle.syncIntervalSeconds > 0
    ? new Date(Date.parse(connection.last_synced_at) + lifecycle.syncIntervalSeconds * 1000).toISOString()
    : undefined;
  if (lifecycle.deleted) {
    return {
      generated_at: generatedAt,
      tenant_id: tenantID,
      connector,
      summary: { status: "not_configured", status_reason: "No connections are configured.", total_connections: 0, healthy_connections: 0, needs_attention: 0 },
      connections: [],
      activity: [],
      diagnostic_timeline: [],
    };
  }
  const paused = !lifecycle.enabled;
  return {
    generated_at: generatedAt,
    tenant_id: tenantID,
    connector,
    summary: {
      status: paused ? "paused" : connection.status,
      paused_connections: paused ? 1 : 0,
      status_reason: paused ? "Every connection is paused." : connection.status === "healthy" ? "Runtime is healthy." : "Runtime needs refresh.",
      top_issue: paused || connection.status === "healthy" ? undefined : "Checkpoint lag exceeds the freshness target.",
      total_connections: 1,
      healthy_connections: !paused && connection.status === "healthy" ? 1 : 0,
      needs_attention: paused || connection.status === "healthy" ? 0 : 1,
      last_activity_at: connection.last_synced_at,
      sync_frequency_seconds: 3600,
      resource_types: connector.emitted_kinds?.length ?? 0,
      emitted_kinds: connector.emitted_kinds?.length ?? 0,
    },
    connections: [{
      runtime_id: connection.runtime_id,
      source_id: connector.source_id,
      tenant_id: tenantID,
      family: connector.catalog_categories?.[0],
      status: connection.status,
      graph_status: "projected",
      contract_probe_state: "ready",
      last_activity_at: connection.last_synced_at,
      checkpoint_watermark: connection.checkpoint_watermark,
      watermark_lag_seconds: connection.sync_lag_seconds,
      records_accepted: 128,
      records_rejected: connection.status === "healthy" ? 0 : 2,
      entities_projected: 24,
      links_projected: 31,
      cursor_pending: connection.status !== "healthy",
      checkpoint_cursor_present: true,
      next_action: paused ? "resume_connection" : connection.status === "healthy" ? "Continue monitoring" : "Run a refresh in the source runtime.",
      enabled_state: paused ? "disabled" : "enabled",
      sync_interval_seconds: lifecycle.syncIntervalSeconds || undefined,
      next_scheduled_sync_at: paused ? undefined : scheduledAt,
    }],
    activity: [
      { id: `${connector.source_id}-activity-1`, runtime_id: connection.runtime_id, source_id: connector.source_id, tenant_id: tenantID, type: "sync", status: connection.status === "healthy" ? "success" : "needs_refresh", title: "Fixture sync completed", description: "Local fixture activity.", occurred_at: connection.last_synced_at, duration_seconds: 42, records_accepted: 128, records_rejected: connection.status === "healthy" ? 0 : 2, entities_projected: 24, links_projected: 31 },
    ],
    diagnostic_timeline: [
      { stage: "setup", stage_order: 1, status: "success", title: "Fixture setup present", occurred_at: generatedAt, runtime_id: connection.runtime_id },
      { stage: "graph_projection", stage_order: 2, status: connection.status === "healthy" ? "success" : "warning", title: "Fixture graph projection", occurred_at: connection.last_synced_at, runtime_id: connection.runtime_id },
    ],
  };
};

const connectorDefinitionFixture = () => ({
  generated_at: generatedAt,
  tenant_id: tenantID,
  runtime_store: "fixture",
  definitions: connectorLibraryFixture().connectors.map((connector) => ({
    id: connector.source_id,
    tenant_id: tenantID,
    source_id: connector.source_id,
    display_name: connector.display_name,
    runtime: "json_api",
    stage: "approved",
    version: 1,
    auth: { model: connector.auth_model ?? "none" },
    resource_families: (connector.emitted_kinds ?? []).map((kind) => ({ id: kind, label: kind })),
    scope_options: connector.scope_options,
    created_at: generatedAt,
    updated_at: generatedAt,
  })),
});

const connectorDefinitionPromotionPlanFixture = (definitionID: string) => {
  const definition = connectorDefinitionFixture().definitions.find((item) => item.id === definitionID) ?? connectorDefinitionFixture().definitions[0];
  const resourceFamilies = definition.resource_families ?? [];
  const scopeOptions = definition.scope_options ?? [];
  return {
    generated_at: generatedAt,
    plan: {
      generated_at: generatedAt,
      definition: { ...definition, tenant_id: definition.tenant_id ?? tenantID, runtime: "json_api" },
      status: "ready",
      summary: `${definition.display_name} is available in fixture mode and can be connected for runtime testing.`,
      next_stage: "certified",
      checklist: [
        {
          id: "definition.validation",
          title: "Definition validation",
          category: "definition",
          status: "ready",
          detail: `${resourceFamilies.length} resource families are mapped for fixture review.`,
          action: "Review definition",
        },
        {
          id: "runtime.connection",
          title: "Runtime connection",
          category: "runtime",
          status: "ready",
          detail: "Fixture connector metadata is available for setup.",
          action: "Save runtime",
        },
        {
          id: "scope.options",
          title: "Scope options",
          category: "scope",
          status: scopeOptions.length > 0 ? "ready" : "warning",
          detail: scopeOptions.length > 0 ? `${scopeOptions.length} scope options are available.` : "No scope options are defined.",
          action: "Review scope",
        },
      ],
      blockers: [],
      warnings: scopeOptions.length > 0 ? [] : ["Scope options are not defined."],
      metrics: {
        resource_families: resourceFamilies.length,
        config_fields: 0,
        credential_fields: definition.auth?.model === "none" ? 0 : 1,
        scope_options: scopeOptions.length,
        generated_files: 0,
        ready_checks: scopeOptions.length > 0 ? 3 : 2,
        warning_checks: scopeOptions.length > 0 ? 0 : 1,
        blocked_checks: 0,
      },
      scaffold: {
        source_id: definition.source_id,
        source_type: "fixture",
        auth_model: definition.auth?.model ?? "none",
        dry_run: true,
        files: [],
        next_steps: ["Save a runtime connection.", "Run one bounded sync.", "Review projected graph records."],
      },
      commands: [
        `npm run dev:fixtures -- --source=${definition.source_id}`,
      ],
    },
  };
};

const inventoryAssetDetailFixture = (params?: URLSearchParams) => {
  const urn = params?.get("urn") ? safeDecode(params.get("urn") ?? "") : adminURN;
  const asset = assets.find((item) => item.urn === urn) ?? assets[0];
  return {
    asset,
    graph: asset.urn === adminURN ? graph : {
      root: { urn: asset.urn, entity_type: asset.entity_type, label: asset.label, attributes: asset.attributes },
      neighbors: [graph.root, ...graph.neighbors.filter((node) => node.urn !== asset.urn)].filter(Boolean),
      relations: graph.relations.filter((relation) => relation.from_urn === asset.urn || relation.to_urn === asset.urn),
    },
    findings: findings.filter((finding) => finding.entity === asset.urn || finding.resource_urns?.includes(asset.urn)),
    evidence: evidence.filter((item) => item.graph_root_urns?.includes(asset.urn) || item.finding_id?.includes("demo")),
    controls,
    tests: [
      { name: "Owner attestation", owner: asset.attributes?.owner ?? "Platform", status: asset.accountability?.state === "known" ? "passing" : "needs_review", due_at: "2026-01-30T12:00:00.000Z", control_id: "CC6.1", framework: "SOC 2" },
      { name: "Evidence freshness", owner: "Security", status: "manual_review", due_at: "2026-02-05T12:00:00.000Z", control_id: "CC7.2", framework: "SOC 2" },
    ],
    vulnerabilities: [
      { id: "demo-vuln-1", title: "Demo vulnerability signal", severity: "medium", status: "open", source_id: asset.source_id, finding_id: "demo-finding-medium" },
    ],
    asset_reports: assetReports.filter((report) => report.asset_urn === asset.urn),
    timeline: [
      { at: "2026-01-15T11:00:00.000Z", kind: "evidence", title: "Fixture evidence observed", description: "Local fixture mode generated a stable timeline event.", status: "observed" },
      { at: "2026-01-15T11:30:00.000Z", kind: "scope", title: "Scope reviewed", description: "Fixture resource scope was evaluated.", status: asset.scope_state },
    ],
    actions: [
      { title: "Review owner", description: "Confirm the current accountability owner.", priority: "medium", href: "/inventory" },
      { title: "Inspect graph", description: "Open the graph for this fixture asset.", priority: "low", href: `/explore?root_urn=${encodeURIComponent(asset.urn)}` },
    ],
    generated_at: generatedAt,
  };
};

const uniqueVendorID = (requestedTenantID: string, baseID: string) => {
  const existingURNs = new Set(allFixtureVendors().map((vendor) => vendor.urn));
  const fallback = `vendor-${allFixtureVendors().length + 1}`;
  const root = slugField(baseID) || fallback;
  let candidate = root;
  let suffix = 2;
  while (existingURNs.has(`urn:cerebro:${requestedTenantID}:vendor:${candidate}`)) {
    candidate = `${root}-${suffix}`;
    suffix += 1;
  }
  return candidate;
};

const markDiscoveryDecided = (
  discoveryURN: string,
  decision: string,
  reason?: string,
  linkedVendorURN?: string,
) => {
  const discovery = vendorDiscoveries.find((item) => item.urn === discoveryURN);
  if (!discovery) return;
  discovery.decision_state = decision;
  discovery.decision_reason = reason || discovery.decision_reason;
  discovery.linked_vendor_urn = linkedVendorURN || discovery.linked_vendor_urn;
  discovery.decision_updated_by = "local-developer";
  discovery.decision_updated_at = generatedAt;
};

const createVendorFixture = (parsed: Record<string, unknown>) => {
  const request = parsed as GRCVendorCreateRequest;
  const name = stringField(request.name);
  if (!name) {
    return jsonFixture({ error: "Vendor name is required.", generated_at: generatedAt }, 400);
  }

  const requestedTenantID = stringField(request.tenant_id) || tenantID;
  const sourceID = stringField(request.source_id) || "grc";
  const vendorID = uniqueVendorID(requestedTenantID, stringField(request.vendor_id) || name);
  const owner = stringField(request.owner);
  const securityOwner = stringField(request.security_owner_user_id);
  const businessOwner = stringField(request.business_owner_user_id);
  const hasOwner = Boolean(owner || securityOwner || businessOwner);
  const riskLevel = stringField(request.risk_level) || "unknown";
  const lifecycleState = stringField(request.lifecycle_state) || "in_review";
  const reviewState = stringField(request.review_state) || "not_scheduled";
  const discoveryURN = stringField(request.discovery_urn);
  const attributes = {
    source_system: discoveryURN ? sourceID : "manual",
    ...stringAttributes(request.attributes),
    ...(discoveryURN ? { discovery_urn: discoveryURN } : {}),
  };
  const vendor: GRCVendor = {
    urn: `urn:cerebro:${requestedTenantID}:vendor:${vendorID}`,
    vendor_id: vendorID,
    name,
    source_id: sourceID,
    runtime_id: stringField(request.runtime_id) || `demo-${sourceID}-runtime`,
    provider: stringField(request.provider) || sourceProvider(sourceID) || "GRC",
    status: stringField(request.status) || "active",
    category: stringField(request.category) || "uncategorized",
    website_url: stringField(request.website_url) || undefined,
    services_provided: stringField(request.services_provided) || undefined,
    source_status: "active",
    lifecycle_state: lifecycleState,
    lifecycle_reason: "Created from vendor review.",
    owner: owner || undefined,
    security_owner_user_id: securityOwner || undefined,
    business_owner_user_id: businessOwner || undefined,
    owner_state: hasOwner ? "assigned" : "missing",
    review_state: reviewState,
    risk_level: riskLevel,
    risk_score_level: riskLevel,
    risk_score_source: "manual",
    assessment_state: reviewState === "not_scheduled" ? "not_started" : reviewState,
    assessment_progress: 0,
    open_assessments: 0,
    completed_assessments: 0,
    assessment_types: [],
    questionnaire_state: "not_started",
    questionnaire_progress: 0,
    evidence_freshness_state: "not_collected",
    monitoring_state: "quiet",
    monitoring_signals: [],
    renewal_state: "not_tracked",
    exposure_level: riskLevel === "unknown" ? "unknown" : riskLevel,
    exposure_reasons: [],
    packet_state: "not_started",
    packet_ready_items: [],
    packet_missing_items: [],
    remediation_state: "not_due",
    open_remediation_items: 0,
    overdue_remediation_items: 0,
    offboarding_state: "not_due",
    data_deletion_state: "not_due",
    contract_count: 0,
    security_review_count: 0,
    questionnaire_count: 0,
    assurance_document_count: 0,
    open_findings: 0,
    critical_findings: 0,
    high_findings: 0,
    evidence_items: 0,
    queue_reasons: hasOwner ? [] : ["owner_missing"],
    next_actions: hasOwner ? [] : [
      { id: `${vendorID}-owner`, label: "Assign owner", reason: "Vendor has no owner.", action_type: "assign_owner", priority: 50 },
    ],
    close_actions: [],
    attributes,
  };

  fixtureCreatedVendors.unshift(vendor);
  if (discoveryURN) {
    markDiscoveryDecided(discoveryURN, "approved", "Vendor created from discovery.", vendor.urn);
  }
  return jsonFixture({ vendor, generated_at: generatedAt }, 201);
};

const questionnaireQuestionsFromRequest = (parsed: Record<string, unknown>) => {
  const direct = Array.isArray(parsed.questions) ? parsed.questions as Array<Record<string, unknown>> : [];
  const rows = Array.isArray(parsed.intake_rows) ? parsed.intake_rows as Array<Record<string, unknown>> : [];
  const textRows = questionnaireRowsFromText(stringField(parsed.intake_text), stringField(parsed.intake_format) || stringField(parsed.source_format));
  return [...direct, ...rows, ...textRows].filter((question) => stringField(question.question));
};

const questionnaireRowsFromText = (value: string, format: string): Array<Record<string, unknown>> => {
  const text = value.trim();
  if (!text) return [];
  const normalizedFormat = format.toLowerCase();
  if (normalizedFormat === "portal") {
    return questionnairePortalRowsFromText(text);
  }
  if (normalizedFormat === "pdf") {
    return questionnairePromptRowsFromText(text);
  }
  if (normalizedFormat === "json" || text.startsWith("[") || text.startsWith("{")) {
    try {
      const parsed = JSON.parse(text) as unknown;
      if (Array.isArray(parsed)) return parsed.filter((item): item is Record<string, unknown> => !!item && typeof item === "object" && !Array.isArray(item));
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const record = parsed as Record<string, unknown>;
        if (Array.isArray(record.questions)) return record.questions.filter((item): item is Record<string, unknown> => !!item && typeof item === "object" && !Array.isArray(item));
        if (Array.isArray(record.intake_rows)) return record.intake_rows.filter((item): item is Record<string, unknown> => !!item && typeof item === "object" && !Array.isArray(item));
      }
    } catch {
      return [];
    }
  }
  if (normalizedFormat === "csv" || normalizedFormat === "tsv" || text.includes(",") || text.includes("\t")) {
    const delimiter = normalizedFormat === "tsv" || text.split("\t").length > text.split(",").length ? "\t" : ",";
    const lines = text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    const headers = (lines[0] ?? "").split(delimiter).map((header) => header.trim().toLowerCase().replaceAll(" ", "_"));
    const questionIndex = Math.max(headers.indexOf("question"), headers.indexOf("question_text"), headers.indexOf("prompt"));
    if (questionIndex < 0) return [];
    return lines.slice(1).map((line) => {
      const cells = line.split(delimiter).map((cell) => cell.trim());
      const value = (name: string) => {
        const index = headers.indexOf(name);
        return index >= 0 ? cells[index] ?? "" : "";
      };
      return {
        question: cells[questionIndex] ?? "",
        section: value("section") || value("category"),
        required_answer_format: value("required_answer_format") || value("answer_format"),
        required_evidence_slots: splitFixtureList(value("required_evidence_slots") || value("evidence_slots") || value("slots")),
        mapped_controls: splitFixtureList(value("mapped_controls") || value("controls") || value("control_ids")),
        owner_id: value("owner_id") || value("owner") || value("assignee"),
      };
    });
  }
  return text.split(/\r?\n/).map((line) => ({ question: line.trim().replace(/^- /, "").replace(/^\* /, "") }));
};

const questionnairePortalRowsFromText = (text: string): Array<Record<string, unknown>> => {
  let section = "";
  return text.split(/\r?\n/).flatMap((rawLine) => {
    const line = normalizeFixturePortalLine(rawLine);
    if (!line) return [];
    if (line.endsWith(":") && !line.includes("?") && line.length <= 80) {
      section = line.slice(0, -1);
      return [];
    }
    return fixtureLooksLikeQuestionnairePrompt(line) ? [{ question: line, section }] : [];
  });
};

const questionnairePromptRowsFromText = (text: string): Array<Record<string, unknown>> =>
  text.split(/\r?\n/).map(normalizeFixturePortalLine).filter(fixtureLooksLikeQuestionnairePrompt).map((line) => ({ question: line }));

const normalizeFixturePortalLine = (value: string) => {
  let line = stripFixturePortalLinePrefix(value.trim());
  line = stripFixturePortalQuestionPrefix(line);
  for (const prefix of ["question:", "field:", "prompt:"]) {
    if (line.toLowerCase().startsWith(prefix)) {
      line = line.slice(prefix.length).trim();
      break;
    }
  }
  return ["", "next", "previous", "submit", "save", "cancel", "continue", "back", "login", "log in", "sign in", "upload", "upload file"].includes(trimFixturePortalActionLabel(line).toLowerCase()) ? "" : line;
};

const stripFixturePortalLinePrefix = (value: string) => {
  let line = value;
  if (line.startsWith("- ") || line.startsWith("* ")) {
    line = line.slice(2).trimStart();
  }
  let index = 0;
  while (index < line.length && line.charCodeAt(index) >= 48 && line.charCodeAt(index) <= 57) {
    index += 1;
  }
  if (index > 0 && (line[index] === "." || line[index] === ")")) {
    line = line.slice(index + 1).trimStart();
  }
  return line;
};

const stripFixturePortalQuestionPrefix = (value: string) => {
  const lower = value.toLowerCase();
  if (!lower.startsWith("question")) return value;
  let index = "question".length;
  if (value[index] !== " ") return value;
  while (value[index] === " ") index += 1;
  const digitStart = index;
  while (index < value.length && value.charCodeAt(index) >= 48 && value.charCodeAt(index) <= 57) {
    index += 1;
  }
  if (index === digitStart) return value;
  while (value[index] === " ") index += 1;
  return value[index] === ":" ? value.slice(index + 1).trimStart() : value;
};

const trimFixturePortalActionLabel = (value: string) => {
  let end = value.length;
  while (end > 0) {
    const char = value[end - 1];
    if (char !== " " && char !== "." && char !== ":") break;
    end -= 1;
  }
  return value.slice(0, end);
};

const fixtureLooksLikeQuestionnairePrompt = (value: string) => {
  const line = value.trim();
  if (!line) return false;
  if (line.includes("?")) return true;
  const lower = line.toLowerCase();
  return ["attach ", "confirm ", "describe ", "enter ", "explain ", "identify ", "list ", "provide ", "select ", "share ", "state ", "upload "]
    .some((prefix) => lower.startsWith(prefix) || lower.startsWith(`please ${prefix}`));
};

const splitFixtureList = (value: string) =>
  value.split(/[|,;]/).map((item) => item.trim()).filter(Boolean);

const questionnaireRunAttributesFromRequest = (parsed: Record<string, unknown>, questionCount: number) => {
  const attributes = stringAttributes(parsed.attributes);
  const intakeFormat = stringField(parsed.intake_format) || stringField(parsed.source_format);
  if (intakeFormat) attributes.intake_format = intakeFormat;
  if (stringField(parsed.intake_file_base64)) {
    attributes.intake_file_attached = "true";
  }
  const contentType = stringField(parsed.intake_content_type);
  if (contentType) attributes.intake_content_type = contentType;
  const portalURL = stringField(parsed.portal_url);
  if (portalURL) {
    attributes.portal_url = portalURL;
    attributes.portal_status = questionCount > 0 ? "questions_captured" : "needs_capture";
  }
  const portalInstructions = stringField(parsed.portal_instructions);
  if (portalInstructions) attributes.portal_instructions = portalInstructions;
  return attributes;
};

const createQuestionnaireRunFixture = (parsed: Record<string, unknown>) => {
  const questions = questionnaireQuestionsFromRequest(parsed);
  if (questions.length === 0 && !questionnaireAllowsPortalCaptureWithoutQuestions(parsed)) {
    return jsonFixture({ error: "At least one question is required.", generated_at: generatedAt }, 400);
  }
  const title = stringField(parsed.title) || "Security questionnaire";
  const direction = stringField(parsed.direction) || "customer_security_review";
  const attributes = questionnaireRunAttributesFromRequest(parsed, questions.length);
  const id = `fixture-questionnaire-run-${questionnaireRuns.length + 1}`;
  const run: GRCQuestionnaireRun = {
    id,
    run_id: id,
    tenant_id: stringField(parsed.tenant_id) || tenantID,
    title,
    direction,
    requester: stringField(parsed.requester),
    customer_name: stringField(parsed.customer_name),
    vendor_urn: stringField(parsed.vendor_urn),
    vendor_id: stringField(parsed.vendor_id),
    source_filename: stringField(parsed.source_filename),
    source_format: stringField(parsed.source_format) || "json",
    status: "intake",
    owner_id: stringField(parsed.owner_id),
    assigned_team: stringField(parsed.assigned_team) || "security",
    decision: "needs_input",
    due_at: stringField(parsed.due_at),
    created_at: generatedAt,
    updated_at: generatedAt,
    question_count: questions.length,
    answer_count: 0,
    ready_answer_count: 0,
    blocked_answer_count: 0,
    review_answer_count: 0,
    missing_evidence_count: 0,
    stale_evidence_count: 0,
    unassigned_count: questions.length,
    questions: questions.map((question, index) => ({
      id: stringField(question.id) || `fixture-question-${index + 1}`,
      question: stringField(question.question) || `Question ${index + 1}`,
      section: stringField(question.section),
      required_evidence_slots: Array.isArray(question.required_evidence_slots) ? question.required_evidence_slots.filter((item): item is string => typeof item === "string") : undefined,
      mapped_controls: Array.isArray(question.mapped_controls) ? question.mapped_controls.filter((item): item is string => typeof item === "string") : undefined,
      answer_state: "blocked",
      review_state: "blocked",
    })),
    answers: [],
    assignments: [],
    decisions: [],
    comments: [],
    timeline: [{ id: `${id}-created`, event_type: "created", actor_id: "local-developer", summary: "Questionnaire run created", created_at: generatedAt }],
    attributes,
  };
  questionnaireRuns.unshift(run);
  return jsonFixture({ run: cloneQuestionnaireRun(run), generated_at: generatedAt }, 201);
};

const questionnaireAllowsPortalCaptureWithoutQuestions = (parsed: Record<string, unknown>) =>
  (stringField(parsed.intake_format) || stringField(parsed.source_format)).toLowerCase() === "portal" && Boolean(stringField(parsed.portal_url));

const processQuestionnaireRunFixture = (runID: string) => {
  const run = findQuestionnaireRun(safeDecode(runID));
  if (!run) return notFoundFixture(`grc/questionnaire-runs/${runID}/process`);
  if ((run.answers ?? []).length === 0) {
    run.answers = (run.questions ?? []).map((question) => {
      const slots = fixtureRequiredSlotsForQuestion(run, question);
      return {
        id: `${question.id}-answer`,
        question_id: question.id,
        question: question.question,
        draft_answer: slots.length ? "No answer is ready. Required evidence is missing." : "No answer is ready. No required evidence slot was provided.",
        answer_state: "blocked",
        review_state: "blocked",
        confidence: "low",
        confidence_score: 10,
        evidence_slots: slots.map((slot) => ({ id: slot, label: fixtureQuestionnaireSlotLabel(slot), state: "missing", required: true, missing_reasons: ["Required evidence is missing."] })),
        missing_evidence: slots.length
          ? [{ id: `${question.id}-gap`, code: "missing_required_evidence", reason: "Required evidence is missing." }]
          : [{ id: `${question.id}-unresolved-slot`, code: "unresolved_evidence_slot", reason: "No required evidence slot was provided for this question." }],
        freshness: { status: "missing" },
      };
    });
  }
  run.status = (run.questions ?? []).length === 0 ? "intake" : "needs_input";
  recalculateQuestionnaireRunCounts(run);
  run.updated_at = generatedAt;
  run.timeline = [{ id: `${run.run_id}-processed-${run.timeline?.length ?? 0}`, event_type: "processed", actor_id: "local-developer", summary: "Questionnaire answers refreshed from evidence", created_at: generatedAt }, ...(run.timeline ?? [])];
  return jsonFixture({ run: cloneQuestionnaireRun(run), generated_at: generatedAt });
};

const fixtureRequiredSlotsForQuestion = (run: GRCQuestionnaireRun, question: NonNullable<GRCQuestionnaireRun["questions"]>[number]) => {
  const slots = [...(question.required_evidence_slots ?? [])];
  if (run.direction === "vendor_review" && !slots.includes("vendor_profile")) slots.push("vendor_profile");
  return slots;
};

const fixtureQuestionExists = (run: GRCQuestionnaireRun, questionID: string) =>
  Boolean(questionID && (run.questions ?? []).some((question) => question.id === questionID));

const fixtureQuestionnaireSlotLabel = (slotID: string) =>
  slotID.replaceAll("_", " ");

const recalculateQuestionnaireRunCounts = (run: GRCQuestionnaireRun) => {
  const answers = run.answers ?? [];
  run.answer_count = answers.length;
  run.blocked_answer_count = answers.filter((answer) => answer.answer_state === "blocked").length;
  run.review_answer_count = answers.filter((answer) => ["needs_review", "partial"].includes(answer.answer_state)).length;
  run.ready_answer_count = answers.filter((answer) => ["supported", "not_applicable"].includes(answer.answer_state)).length;
  run.missing_evidence_count = answers.reduce((sum, answer) => sum + (answer.missing_evidence?.length ?? 0), 0);
  run.stale_evidence_count = answers.filter((answer) =>
    answer.freshness?.status === "stale" || (answer.missing_evidence ?? []).some((gap) => gap.code === "stale_evidence"),
  ).length;
  run.unassigned_count = (run.questions ?? []).filter((question) => {
    const assignment = (run.assignments ?? []).find((item) => item.question_id === question.id && (item.owner_id || item.team));
    return !question.owner_id && !assignment;
  }).length;
};

const openQuestionnaireBlockedAnswers = (run: GRCQuestionnaireRun) =>
  (run.answers ?? []).filter((answer) => answer.answer_state === "blocked").length;

const questionnaireRunQuestionFixture = (runID: string, parsed: Record<string, unknown>) => {
  const run = findQuestionnaireRun(safeDecode(runID));
  if (!run) return notFoundFixture(`grc/questionnaire-runs/${runID}/questions`);
  if (parsed.question || parsed.actor_id) return jsonFixture({ error: "Use top-level question fields; actor is assigned by the service.", generated_at: generatedAt }, 400);

  const questionID = stringField(parsed.question_id);
  const question = (run.questions ?? []).find((item) => item.id === questionID);
  if (!question) return jsonFixture({ error: "question_id does not exist on this run.", generated_at: generatedAt }, 400);

  const requiredSlots = stringListField(parsed.required_evidence_slots);
  const mappedControls = stringListField(parsed.mapped_controls);
  const clearRequiredSlots = parsed.clear_required_evidence_slots === true;
  const clearMappedControls = parsed.clear_mapped_controls === true;
  const clearOwner = parsed.clear_owner === true;
  const ownerID = stringField(parsed.owner_id);
  if (!requiredSlots && !mappedControls && !clearRequiredSlots && !clearMappedControls && !clearOwner && !ownerID) {
    return jsonFixture({ error: "At least one question field is required.", generated_at: generatedAt }, 400);
  }

  if (requiredSlots || clearRequiredSlots) question.required_evidence_slots = clearRequiredSlots ? [] : requiredSlots;
  if (mappedControls || clearMappedControls) question.mapped_controls = clearMappedControls ? [] : mappedControls;
  if (clearOwner) delete question.owner_id;
  if (ownerID) question.owner_id = ownerID;

  const answer = (run.answers ?? []).find((item) => item.question_id === questionID);
  if (answer) {
    if (mappedControls || clearMappedControls) answer.controls = question.mapped_controls ?? [];
    if (requiredSlots || clearRequiredSlots) {
      const slots = fixtureRequiredSlotsForQuestion(run, question);
      const previousSlots = answer.evidence_slots ?? [];
      answer.evidence_slots = slots.map((slot) =>
        previousSlots.find((item) => item.id === slot) ?? {
          id: slot,
          label: fixtureQuestionnaireSlotLabel(slot),
          state: "missing",
          required: true,
          missing_reasons: ["Required evidence is missing."],
        },
      );
      const missingSlots = answer.evidence_slots.filter((slot) => slot.state !== "satisfied");
      answer.missing_evidence = missingSlots.length > 0
        ? missingSlots.map((slot) => ({ id: `${question.id}-${slot.id}-gap`, code: "missing_required_evidence", reason: "Required evidence is missing.", slot_id: slot.id }))
        : [];
      if (missingSlots.length > 0) {
        answer.answer_state = "blocked";
        answer.review_state = "blocked";
        answer.freshness = { status: "missing" };
      }
    }
  }

  recalculateQuestionnaireRunCounts(run);
  if ((run.answers ?? []).length > 0) run.status = run.blocked_answer_count > 0 ? "needs_input" : "ready_for_approval";
  run.updated_at = generatedAt;
  run.timeline = [{ id: `${run.run_id}-question-${run.timeline?.length ?? 0}`, event_type: "updated", actor_id: "local-developer", summary: "Question mapping updated", created_at: generatedAt }, ...(run.timeline ?? [])];
  return jsonFixture({ run: cloneQuestionnaireRun(run), generated_at: generatedAt });
};

const questionnaireRunVendorLinkFixture = (runID: string, parsed: Record<string, unknown>) => {
  const run = findQuestionnaireRun(safeDecode(runID));
  if (!run) return notFoundFixture(`grc/questionnaire-runs/${runID}/vendor-link`);
  const attributes = { ...(run.attributes ?? {}) };
  if (parsed.unlink === true) {
    run.direction = attributes.vendor_link_previous_direction || "customer_security_review";
    delete run.vendor_urn;
    delete run.vendor_id;
    delete attributes.linked_vendor_urn;
    delete attributes.linked_vendor_id;
    delete attributes.vendor_link_previous_direction;
    attributes.vendor_link_status = "unlinked";
    const reason = stringField(parsed.reason);
    if (reason) attributes.vendor_link_reason = reason;
    else delete attributes.vendor_link_reason;
    run.attributes = attributes;
    run.updated_at = generatedAt;
    run.timeline = [{ id: `${run.run_id}-vendor-unlinked-${run.timeline?.length ?? 0}`, event_type: "vendor_linked", actor_id: "local-developer", summary: "Vendor link removed", created_at: generatedAt }, ...(run.timeline ?? [])];
    return jsonFixture({ run: cloneQuestionnaireRun(run), generated_at: generatedAt });
  }

  const vendorURN = stringField(parsed.vendor_urn);
  if (!vendorURN) return jsonFixture({ error: "vendor_urn is required.", generated_at: generatedAt }, 400);
  const vendor = allFixtureVendors().find((item) => item.urn === vendorURN);
  const vendorURNParts = vendorURN.split(":").filter(Boolean);
  attributes.vendor_link_previous_direction = attributes.vendor_link_previous_direction || run.direction || "customer_security_review";
  run.direction = "vendor_review";
  run.vendor_urn = vendorURN;
  run.vendor_id = stringField(parsed.vendor_id) || vendor?.vendor_id || vendorURNParts[vendorURNParts.length - 1];
  run.requester = run.requester || vendor?.name;
  attributes.linked_vendor_urn = vendorURN;
  if (run.vendor_id) attributes.linked_vendor_id = run.vendor_id;
  attributes.vendor_link_status = "linked";
  const reason = stringField(parsed.reason);
  if (reason) attributes.vendor_link_reason = reason;
  else delete attributes.vendor_link_reason;
  run.attributes = attributes;
  run.updated_at = generatedAt;
  run.timeline = [{ id: `${run.run_id}-vendor-linked-${run.timeline?.length ?? 0}`, event_type: "vendor_linked", actor_id: "local-developer", summary: "Vendor linked", created_at: generatedAt }, ...(run.timeline ?? [])];
  return jsonFixture({ run: cloneQuestionnaireRun(run), generated_at: generatedAt });
};

const questionnaireRunAssignmentFixture = (runID: string, parsed: Record<string, unknown>) => {
  const run = findQuestionnaireRun(safeDecode(runID));
  if (!run) return notFoundFixture(`grc/questionnaire-runs/${runID}/assignments`);
  if (parsed.assignment) return jsonFixture({ error: "Use top-level assignment fields.", generated_at: generatedAt }, 400);
  const assignment = {
    id: `fixture-assignment-${(run.assignments?.length ?? 0) + 1}`,
    question_id: stringField(parsed.question_id),
    gap_id: stringField(parsed.gap_id),
    slot_id: stringField(parsed.slot_id),
    team: stringField(parsed.team),
    owner_id: stringField(parsed.owner_id),
    status: stringField(parsed.status) || "open",
    reason: stringField(parsed.reason),
    due_at: stringField(parsed.due_at),
    created_at: generatedAt,
  };
  if (assignment.question_id && !fixtureQuestionExists(run, assignment.question_id)) return jsonFixture({ error: "question_id does not exist on this run.", generated_at: generatedAt }, 400);
  if (!assignment.owner_id && !assignment.team) return jsonFixture({ error: "owner_id or team is required.", generated_at: generatedAt }, 400);
  run.assignments = [assignment, ...(run.assignments ?? [])];
  run.updated_at = generatedAt;
  return jsonFixture({ run: cloneQuestionnaireRun(run), generated_at: generatedAt });
};

const questionnaireRunDecisionFixture = (runID: string, parsed: Record<string, unknown>) => {
  const run = findQuestionnaireRun(safeDecode(runID));
  if (!run) return notFoundFixture(`grc/questionnaire-runs/${runID}/decisions`);
  if (parsed.decision || parsed.actor_id) return jsonFixture({ error: "Use top-level decision fields; actor is assigned by the service.", generated_at: generatedAt }, 400);
  const decision = {
    id: `fixture-decision-${(run.decisions?.length ?? 0) + 1}`,
    question_id: stringField(parsed.question_id),
    actor_id: stringField(parsed.actor_id) || "local-developer",
    decision: stringField(parsed.state),
    reason: stringField(parsed.reason),
    created_at: generatedAt,
  };
  if (!["approved", "approved_with_conditions", "rejected", "needs_input"].includes(decision.decision)) return jsonFixture({ error: "state is required.", generated_at: generatedAt }, 400);
  if (decision.question_id && !fixtureQuestionExists(run, decision.question_id)) return jsonFixture({ error: "question_id does not exist on this run.", generated_at: generatedAt }, 400);
  run.decisions = [decision, ...(run.decisions ?? [])];
  run.answers = (run.answers ?? []).map((answer) => {
    if (decision.question_id && answer.question_id !== decision.question_id) return answer;
    if (decision.decision === "needs_input" || decision.decision === "rejected") {
      return { ...answer, answer_state: "blocked", review_state: decision.decision === "rejected" ? "rejected" : "blocked", reviewer_decision: decision.decision, reviewer_reason: decision.reason };
    }
    if (decision.decision === "approved" || decision.decision === "approved_with_conditions") {
      return { ...answer, review_state: "approved", reviewer_decision: decision.decision, reviewer_reason: decision.reason };
    }
    return answer;
  });
  if (!decision.question_id) {
    run.decision = decision.decision;
    run.decision_reason = decision.reason;
    recalculateQuestionnaireRunCounts(run);
    if (decision.decision === "approved" || decision.decision === "approved_with_conditions") run.status = openQuestionnaireBlockedAnswers(run) > 0 ? "needs_input" : "approved";
    if (decision.decision === "rejected") run.status = "rejected";
    if (decision.decision === "needs_input") run.status = "needs_input";
  } else {
    recalculateQuestionnaireRunCounts(run);
    run.status = run.blocked_answer_count > 0 ? "needs_input" : "ready_for_approval";
  }
  run.updated_at = generatedAt;
  run.timeline = [{ id: `${run.run_id}-decision-${run.timeline?.length ?? 0}`, event_type: "decision_recorded", actor_id: decision.actor_id, summary: "Questionnaire decision recorded", created_at: generatedAt }, ...(run.timeline ?? [])];
  return jsonFixture({ run: cloneQuestionnaireRun(run), generated_at: generatedAt });
};

const questionnaireRunCommentFixture = (runID: string, parsed: Record<string, unknown>) => {
  const run = findQuestionnaireRun(safeDecode(runID));
  if (!run) return notFoundFixture(`grc/questionnaire-runs/${runID}/comments`);
  if (parsed.comment || parsed.actor_id) return jsonFixture({ error: "Use top-level comment fields; actor is assigned by the service.", generated_at: generatedAt }, 400);
  const comment = {
    id: `fixture-comment-${(run.comments?.length ?? 0) + 1}`,
    question_id: stringField(parsed.question_id),
    actor_id: "local-developer",
    body: stringField(parsed.body),
    created_at: generatedAt,
  };
  if (comment.question_id && !fixtureQuestionExists(run, comment.question_id)) return jsonFixture({ error: "question_id does not exist on this run.", generated_at: generatedAt }, 400);
  if (!comment.body) {
    return jsonFixture({ error: "Comment body is required.", generated_at: generatedAt }, 400);
  }
  run.comments = [comment, ...(run.comments ?? [])];
  run.updated_at = generatedAt;
  run.timeline = [{ id: `${run.run_id}-comment-${run.timeline?.length ?? 0}`, event_type: "commented", actor_id: comment.actor_id, summary: "Questionnaire comment added", created_at: generatedAt }, ...(run.timeline ?? [])];
  return jsonFixture({ run: cloneQuestionnaireRun(run), generated_at: generatedAt });
};

// The risk-delta demo graph mirrors the ListCloudAttackPaths fixture: the
// internet reaches the audit bucket and the payments API, both of which can
// assume the deploy role and its S3 write permission.
const fixtureCloudAttackPath = (exposedURN: string, exposedType: string, score: number, findingID: string) => ({
  pattern: "public_exposure_to_privileged_identity",
  score,
  finding_id: findingID,
  steps: [
    { from_urn: internetURN, relation: "can_reach", to_urn: exposedURN, from_type: "internet.principal", to_type: exposedType },
    { from_urn: exposedURN, relation: "can_assume", to_urn: roleURN, from_type: exposedType, to_type: "aws.iam_role" },
    { from_urn: roleURN, relation: "can_perform", to_urn: permissionURN, from_type: "aws.iam_role", to_type: "aws.iam_permission" },
  ],
});

const fixtureAttackPaths = [
  fixtureCloudAttackPath(bucketURN, "storage_bucket", 82, "finding-public-bucket-path"),
  fixtureCloudAttackPath(apiURN, "service", 76, "finding-public-admin-path"),
  {
    pattern: "public_repository_secret_exposure",
    score: 64,
    finding_id: "finding-public-repo-secret",
    steps: [{ from_urn: repoURN, relation: "can_reach", to_urn: secretURN, from_type: "repository", to_type: "secret" }],
  },
];

const riskDeltaFixture = (parameters: Record<string, unknown>) => {
  const scenario = String(parameters.scenario_type ?? "").trim();
  const target = String(parameters.target_urn ?? "").trim();
  const scenarios = ["remove_public_exposure", "remove_privilege", "patch_vulnerability", "compromise_identity"];
  if (!scenarios.includes(scenario)) {
    return jsonFixture({ error: `report parameter "scenario_type" must be one of ${scenarios.join(", ")}`, generated_at: generatedAt }, 400);
  }
  if (!target || !String(parameters.runtime_ids ?? "").trim()) {
    return jsonFixture({ error: "report parameters \"target_urn\" and \"runtime_ids\" are required", generated_at: generatedAt }, 400);
  }
  const breaks = (relation: string) =>
    (scenario === "remove_public_exposure" && relation === "can_reach")
    || (scenario === "remove_privilege" && ["can_admin", "can_assume", "can_impersonate", "can_perform"].includes(relation));
  const removed = fixtureAttackPaths.filter((path) => path.steps.some((step) => (step.from_urn === target || step.to_urn === target) && breaks(step.relation)));
  const onDemoGraph = target.startsWith(`urn:cerebro:${tenantID}:identity:`)
    || fixtureAttackPaths.some((path) => path.steps.some((step) => step.from_urn === target || step.to_urn === target));
  const added = scenario === "compromise_identity" && onDemoGraph
    ? [{ pattern: "compromised_identity_reach", score: 71, finding_id: "finding-public-admin-path", steps: [{ from_urn: target, relation: "can_admin", to_urn: bucketURN, from_type: "identity_user", to_type: "storage_bucket" }] }]
    : [];
  const remaining = fixtureAttackPaths.filter((path) => !removed.includes(path));
  const score = (paths: typeof fixtureAttackPaths) => paths.reduce((sum, path) => sum + path.score, 0);
  const affected = [...removed, ...added].map((path) => ({
    finding_id: path.finding_id,
    rule_id: path.pattern,
    resource_urns: [target],
    before_risk_score: 90,
    after_risk_score: added.includes(path) ? 97 : 40,
    reduction: added.includes(path) ? -7 : 50,
    ...(added.includes(path) ? { added_reasons: ["compromised_identity"] } : { removed_reasons: [scenario === "remove_privilege" ? "privileged_access" : "public_exposure"] }),
  }));
  const beforeRisk = 320;
  const afterRisk = beforeRisk - affected.reduce((sum, impact) => sum + impact.reduction, 0);
  const before = { finding_count: 6, total_risk_score: beforeRisk, attack_path_count: fixtureAttackPaths.length, total_attack_path_score: score(fixtureAttackPaths) };
  const after = { finding_count: 6, total_risk_score: afterRisk, attack_path_count: remaining.length + added.length, total_attack_path_score: score(remaining) + score(added) };
  return jsonFixture({
    definition: { id: "risk-delta", name: "Risk Delta Simulation" },
    run: {
      id: `fixture-risk-delta-${scenario}`,
      report_id: "risk-delta",
      status: "completed",
      generated_at: generatedAt,
      parameters,
      result: {
        tenant_id: parameters.tenant_id,
        scenario_type: scenario,
        target_urn: target,
        graph_evidence_status: "included",
        risk_delta: {
          scenario_type: scenario,
          target_urn: target,
          before,
          after,
          risk_score_change: afterRisk - beforeRisk,
          attack_path_score_change: after.total_attack_path_score - before.total_attack_path_score,
          attack_path_count_change: after.attack_path_count - before.attack_path_count,
          affected_findings: affected,
          added_attack_paths: added,
          removed_attack_paths: removed,
          remaining_attack_paths: remaining,
          reasons: removed.length > 0 ? ["removed_graph_relation:can_reach"] : [],
        },
      },
    },
  });
};

const writeFixture = (path: string, body?: string) => {
  let parsed: Record<string, unknown> = {};
  try {
    parsed = body ? JSON.parse(body) as Record<string, unknown> : {};
  } catch {
    return jsonFixture({ error: "Malformed JSON request body.", generated_at: generatedAt }, 400);
  }

  if (path === "reports/risk-delta/runs") {
    const parameters = parsed.parameters && typeof parsed.parameters === "object" ? parsed.parameters as Record<string, unknown> : {};
    return riskDeltaFixture(parameters);
  }

  if (path === "grc/vendors") {
    return createVendorFixture(parsed);
  }

  if (path === "grc/questionnaire-runs") {
    return createQuestionnaireRunFixture(parsed);
  }

  const processRunMatch = /^grc\/questionnaire-runs\/([^/]+)\/process$/.exec(path);
  if (processRunMatch) {
    return processQuestionnaireRunFixture(processRunMatch[1]);
  }

  const runAssignmentMatch = /^grc\/questionnaire-runs\/([^/]+)\/assignments$/.exec(path);
  if (runAssignmentMatch) {
    return questionnaireRunAssignmentFixture(runAssignmentMatch[1], parsed);
  }

  const runQuestionMatch = /^grc\/questionnaire-runs\/([^/]+)\/questions$/.exec(path);
  if (runQuestionMatch) {
    return questionnaireRunQuestionFixture(runQuestionMatch[1], parsed);
  }

  const runVendorLinkMatch = /^grc\/questionnaire-runs\/([^/]+)\/vendor-link$/.exec(path);
  if (runVendorLinkMatch) {
    return questionnaireRunVendorLinkFixture(runVendorLinkMatch[1], parsed);
  }

  const runDecisionMatch = /^grc\/questionnaire-runs\/([^/]+)\/decisions$/.exec(path);
  if (runDecisionMatch) {
    return questionnaireRunDecisionFixture(runDecisionMatch[1], parsed);
  }

  const runCommentMatch = /^grc\/questionnaire-runs\/([^/]+)\/comments$/.exec(path);
  if (runCommentMatch) {
    return questionnaireRunCommentFixture(runCommentMatch[1], parsed);
  }

  if (path === "grc/inventory/resource-scope") {
    return jsonFixture({
      scope: {
        tenant_id: parsed.tenant_id ?? tenantID,
        asset_urn: parsed.asset_urn ?? adminURN,
        source_id: parsed.source_id,
        scope_state: parsed.scope_state ?? "in_scope",
        reason: parsed.reason,
        updated_by: "local-developer",
        created_at: generatedAt,
        updated_at: generatedAt,
      },
      generated_at: generatedAt,
    });
  }

  if (path === "user/preferences") {
    return jsonFixture({
      tenant_id: tenantID,
      user_id: "local-developer",
      preferences: parsed.preferences && typeof parsed.preferences === "object" ? parsed.preferences : {},
      persisted: true,
      created_at: generatedAt,
      updated_at: generatedAt,
      generated_at: generatedAt,
    });
  }

  if (path === "grc/inventory/accountability") {
    return jsonFixture({
      scope: {
        tenant_id: parsed.tenant_id ?? tenantID,
        asset_urn: parsed.asset_urn ?? adminURN,
        source_id: parsed.source_id,
        scope_state: "in_scope",
        reason: parsed.reason ?? "Fixture accountability update",
        updated_by: parsed.owner ?? "local-developer",
        attributes: { state: String(parsed.state ?? "known") },
        created_at: generatedAt,
        updated_at: generatedAt,
      },
      generated_at: generatedAt,
    });
  }

  if (path === "grc/inventory/asset-reports") {
    return jsonFixture({
      report: {
        id: "demo-report-new",
        tenant_id: parsed.tenant_id ?? tenantID,
        asset_urn: parsed.asset_urn ?? adminURN,
        source_id: parsed.source_id,
        reason: parsed.reason ?? "Fixture asset report",
        reporter: parsed.reporter ?? "local-developer",
        triage_status: "submitted",
        attributes: parsed.attributes,
        created_at: generatedAt,
        updated_at: generatedAt,
      },
      generated_at: generatedAt,
    }, 201);
  }

  const triageMatch = /^grc\/inventory\/asset-reports\/([^/]+)\/triage$/.exec(path);
  if (triageMatch) {
    return jsonFixture({
      report: {
        ...assetReports[0],
        id: safeDecode(triageMatch[1]),
        triage_status: String(parsed.triage_status ?? "in_triage"),
        triage_reason: String(parsed.triage_reason ?? "Fixture triage update"),
        triaged_by: parsed.triaged_by ?? "local-developer",
        triaged_at: generatedAt,
        updated_at: generatedAt,
      },
      generated_at: generatedAt,
    });
  }

  const vendorDiscoveryDecisionMatch = /^grc\/vendor-discoveries\/(.+)\/decision$/.exec(path);
  if (vendorDiscoveryDecisionMatch) {
    const discoveryURN = safeDecode(vendorDiscoveryDecisionMatch[1]);
    const decision = stringField(parsed.decision) || "approved";
    const reason = stringField(parsed.reason);
    const linkedVendorURN = stringField(parsed.linked_vendor_urn);
    markDiscoveryDecided(discoveryURN, decision, reason, linkedVendorURN);
    return jsonFixture({
      decision: {
        id: "fixture-vendor-discovery-decision",
        tenant_id: parsed.tenant_id ?? tenantID,
        discovery_urn: discoveryURN,
        source_id: parsed.source_id ?? "grc",
        decision,
        reason: reason || undefined,
        linked_vendor_urn: linkedVendorURN || undefined,
        updated_by: "local-developer",
        version: 1,
        created_at: generatedAt,
        updated_at: generatedAt,
      },
      generated_at: generatedAt,
    });
  }

  if (path === "grc/findings/triage" || /^findings\/[^/]+\/(assign|due|notes|tickets|external-refs|resolve|suppress)$/.test(path)) {
    return jsonFixture({ ok: true, finding: findings[0], generated_at: generatedAt });
  }

  const vulnerabilityProfileAction = /^vulnerabilities\/profiles\/([^/]+)\/(sync|mapping\/activate)$/.exec(path);
  if (vulnerabilityProfileAction) {
    const profile = vulnerabilityProfileFixtures().find((candidate) => candidate.id === safeDecode(vulnerabilityProfileAction[1]));
    if (!profile) return jsonFixture({ error: "not_found" }, 404);
    return jsonFixture(vulnerabilityProfileAction[2] === "sync"
      ? { sync: { profile_id: profile.id, source_id: profile.source_id, kind: profile.pull_kind, status: "queued", queued_at: generatedAt, pages: 0, received: 0, accepted: 0, quarantined: 0, resolved: 0, snapshot: false } }
      : { profile: { ...profile, draft_mapping: undefined, mapping_version: profile.mapping_version + 1, last_status: "healthy" }, replayed: [] });
  }

  if (path === "grc/dashboards") {
    return jsonFixture({ dashboard: { id: "fixture-dashboard", ...parsed, created_at: generatedAt, updated_at: generatedAt }, generated_at: generatedAt }, 201);
  }

  const dashboardMatch = /^grc\/dashboards\/([^/]+)(?:\/clone)?$/.exec(path);
  if (dashboardMatch) {
    return jsonFixture({ dashboard: { id: safeDecode(dashboardMatch[1]), ...parsed, updated_at: generatedAt }, generated_at: generatedAt });
  }

  if (path === "report-schedules") {
    return jsonFixture({ schedule: { id: "fixture-schedule", ...parsed, created_at: generatedAt, updated_at: generatedAt }, generated_at: generatedAt }, 201);
  }

  const reportScheduleMatch = /^report-schedules\/([^/]+)$/.exec(path);
  if (reportScheduleMatch) {
    return jsonFixture({ schedule: { id: safeDecode(reportScheduleMatch[1]), ...parsed, updated_at: generatedAt }, generated_at: generatedAt });
  }

  const connectionMatch = /^connectors\/([^/]+)\/(preflight|connections|deposits)$/.exec(path);
  if (connectionMatch) {
    return jsonFixture({
      status: "ready",
      summary: "Fixture connector operation accepted.",
      runtime_id: parsed.runtime_id ?? `demo-${safeDecode(connectionMatch[1])}-runtime`,
      tenant_id: parsed.tenant_id ?? tenantID,
      source_id: safeDecode(connectionMatch[1]),
      generated_at: generatedAt,
    });
  }

  if (/^connectors\/[^/]+\/credentials(?:\/[^/]+\/(?:rotate|revoke))?$/.test(path)) {
    return jsonFixture({
      credential: {
        id: "fixture-credential",
        tenant_id: parsed.tenant_id ?? tenantID,
        source_id: path.split("/")[1],
        runtime_id: parsed.runtime_id ?? "fixture-runtime",
        status: "valid",
        created_at: generatedAt,
        updated_at: generatedAt,
      },
      credential_references: { token: "fixture://credential/token" },
      generated_at: generatedAt,
    });
  }

  return notFoundFixture(path);
};

const ORGANIZATIONAL_GRAPH_SERVICE = "cerebro.graph.v1.OrganizationalGraphService";
const FIXTURE_GRAPH_REVISION = 184;

// CloudAttackPathNode carries a top-level urn; ContextEntity keeps it in properties.entity_urn.
const attackPathNode = (urn: string, entityKind: string, label: string) => ({ urn, entity_kind: entityKind, label });

const contextEntityFixture = (urn: string, entityKind: string, label: string) => ({
  entity_id: { value: urn },
  agent_key: urn,
  entity_kind: entityKind,
  authority: { kind: "tenant", tenant_id: tenantID },
  label,
  properties: { entity_urn: urn },
});

const attackEdge = (relation: string, sourceID: string, runtimeID: string) => ({
  relation,
  direction: "outbound",
  source_id: sourceID,
  source_runtime_id: runtimeID,
  assertion_runtime_ids: [runtimeID],
  attributes_json: "{}",
});

const accountURN = `urn:cerebro:${tenantID}:aws_account:prod`;
const oktaGroupURN = `urn:cerebro:${tenantID}:okta_group:platform`;
const personURN = `urn:cerebro:${tenantID}:person:ana-ruiz`;
const databaseURN = `urn:cerebro:${tenantID}:database:customer-records`;

const organizationalGraphPathFixtures: Record<string, () => unknown> = {
  [`${ORGANIZATIONAL_GRAPH_SERVICE}/ListCloudAttackPaths`]: () => ({
    tenant_id: tenantID,
    graph_revision: FIXTURE_GRAPH_REVISION,
    counts: { paths: 2, exposed_resources: 2, privileged_principals: 1, cloud_accounts: 1 },
    truncated: false,
    paths: [
      {
        public_principal: attackPathNode(internetURN, "internet.principal", "0.0.0.0/0"),
        exposed_resource: attackPathNode(bucketURN, "storage_bucket", "audit-bucket"),
        cloud_account: attackPathNode(accountURN, "aws.account", "prod"),
        principal: attackPathNode(roleURN, "aws.iam_role", "deploy-role"),
        permission: attackPathNode(permissionURN, "aws.iam_permission", "s3:PutObject"),
        ownerships: [{ owner: attackPathNode(adminURN, "identity_user", "platform-admin"), edge: attackEdge("owns", "okta", "rt-okta-1") }],
        reach_relation: "reachable_from",
        access_relation: "grants",
        relation_chain: ["reachable_from", "assumes", "grants"],
        exposure_edge: attackEdge("reachable_from", "aws-prod", "rt-aws-1"),
        resource_account_edge: attackEdge("contained_by", "aws-prod", "rt-aws-1"),
        traversal_edges: [attackEdge("assumes", "aws-prod", "rt-aws-1")],
        privilege_edge: attackEdge("grants", "aws-prod", "rt-aws-2"),
        permission_account_edge: attackEdge("contained_by", "aws-prod", "rt-aws-2"),
      },
      {
        public_principal: attackPathNode(internetURN, "internet.principal", "0.0.0.0/0"),
        exposed_resource: attackPathNode(apiURN, "service", "payments-api"),
        cloud_account: attackPathNode(accountURN, "aws.account", "prod"),
        principal: attackPathNode(roleURN, "aws.iam_role", "deploy-role"),
        permission: attackPathNode(permissionURN, "aws.iam_permission", "s3:PutObject"),
        ownerships: [],
        reach_relation: "reachable_from",
        access_relation: "grants",
        relation_chain: ["reachable_from", "assumes", "grants"],
        exposure_edge: attackEdge("reachable_from", "aws-prod", "rt-aws-1"),
        resource_account_edge: attackEdge("contained_by", "aws-prod", "rt-aws-1"),
        traversal_edges: [attackEdge("assumes", "aws-prod", "rt-aws-1")],
        privilege_edge: attackEdge("grants", "aws-prod", "rt-aws-2"),
        permission_account_edge: attackEdge("contained_by", "aws-prod", "rt-aws-2"),
      },
    ],
  }),
  [`${ORGANIZATIONAL_GRAPH_SERVICE}/ListEffectiveAccessPaths`]: () => ({
    tenant_id: tenantID,
    graph_revision: FIXTURE_GRAPH_REVISION,
    truncated: false,
    paths: [
      {
        identity: contextEntityFixture(adminURN, "identity_user", "platform-admin"),
        principal: contextEntityFixture(roleURN, "aws.iam_role", "deploy-role"),
        mediator: contextEntityFixture(oktaGroupURN, "okta_group", "platform"),
        access_target: contextEntityFixture(bucketURN, "storage_bucket", "audit-bucket"),
        entitlement: contextEntityFixture(permissionURN, "aws.iam_permission", "s3:PutObject"),
        capability: contextEntityFixture(`${permissionURN}:write`, "capability", "write"),
        assignment_kind: "group",
        identity_relation_chain: ["member_of", "assumes"],
        identity_edges: [attackEdge("member_of", "okta", "rt-okta-1"), attackEdge("assumes", "aws-prod", "rt-aws-1")],
        relation_chain: ["grants", "allows"],
        edges: [attackEdge("grants", "aws-prod", "rt-aws-2"), attackEdge("allows", "aws-prod", "rt-aws-2")],
      },
      {
        identity: contextEntityFixture(apiURN, "service", "payments-api"),
        principal: contextEntityFixture(roleURN, "aws.iam_role", "deploy-role"),
        mediator: null,
        access_target: contextEntityFixture(databaseURN, "database", "customer-records"),
        entitlement: contextEntityFixture(`${permissionURN}:read`, "aws.iam_permission", "rds:Connect"),
        capability: contextEntityFixture(`${permissionURN}:read-cap`, "capability", "read"),
        assignment_kind: "service_account",
        identity_relation_chain: ["assumes"],
        identity_edges: [attackEdge("assumes", "aws-prod", "rt-aws-1")],
        relation_chain: ["grants", "allows"],
        edges: [attackEdge("grants", "aws-prod", "rt-aws-2")],
      },
    ],
  }),
  [`${ORGANIZATIONAL_GRAPH_SERVICE}/ListPersonAccessPaths`]: () => ({
    tenant_id: tenantID,
    graph_revision: FIXTURE_GRAPH_REVISION,
    truncated: false,
    paths: [
      {
        person: contextEntityFixture(personURN, "person", "Ana Ruiz"),
        identity: contextEntityFixture(adminURN, "identity_user", "platform-admin"),
        principal: contextEntityFixture(roleURN, "aws.iam_role", "deploy-role"),
        access_target: contextEntityFixture(bucketURN, "storage_bucket", "audit-bucket"),
        relation_chain: ["has_identity", "assumes", "writes_to"],
      },
    ],
  }),
  [`${ORGANIZATIONAL_GRAPH_SERVICE}/ListCrownJewelPaths`]: () => ({
    tenant_id: tenantID,
    graph_revision: FIXTURE_GRAPH_REVISION,
    truncated: false,
    seeds: [contextEntityFixture(databaseURN, "database", "customer-records")],
    paths: [
      {
        seed: contextEntityFixture(databaseURN, "database", "customer-records"),
        nodes: [
          contextEntityFixture(databaseURN, "database", "customer-records"),
          contextEntityFixture(apiURN, "service", "payments-api"),
          contextEntityFixture(repoURN, "repository", "public-demo"),
        ],
        relations: ["read_by", "deployed_from"],
      },
    ],
  }),
};

export const cerebroFixtureResponseFor = ({
  body,
  method,
  path,
  searchParams,
}: FixtureRequest): FixtureResponse | null => {
  if (!isCerebroFixtureMode()) {
    return null;
  }

  const normalizedMethod = method.trim().toUpperCase();
  const normalizedPath = normalizePath(path);

  const findingRuleFixture = findingRuleFixtureResponse(normalizedMethod, normalizedPath, body);
  if (findingRuleFixture) {
    return jsonFixture(findingRuleFixture.payload, findingRuleFixture.status);
  }
  const assetRiskFixture = assetRiskFixtureResponse(normalizedMethod, normalizedPath, body);
  if (assetRiskFixture) {
    return jsonFixture(assetRiskFixture.payload, assetRiskFixture.status);
  }

  if (normalizedMethod !== "GET") {
    // A bare lookup also matches inherited keys such as "constructor", so only own keys may dispatch.
    const graphPathFixture = Object.hasOwn(organizationalGraphPathFixtures, normalizedPath)
      ? organizationalGraphPathFixtures[normalizedPath]
      : undefined;
    if (normalizedMethod === "POST" && graphPathFixture) {
      return jsonFixture(graphPathFixture());
    }
    if (normalizedMethod === "POST" && normalizedPath === "grc/control-packets") {
      return jsonFixture(controlPacketFixture(searchParams));
    }
    if (normalizedMethod === "POST" && normalizedPath === "grc/control-packets/export") {
      return textFixture("# Control Evidence Packet\n\nFixture control packet export.\n", "text/markdown; charset=utf-8");
    }
    if (normalizedMethod === "POST" && normalizedPath === "grc/control-packs/preview") {
      return jsonFixture(controlPackPreviewFixture());
    }
    if (normalizedPath === "grc/risk-scoring-config") {
      return jsonFixture(riskScoringConfigFixture(searchParams));
    }
    if (normalizedMethod === "PUT" && normalizedPath === "grc/framework-settings") {
      return frameworkSettingsFixture("PUT", body);
    }
    if (normalizedMethod === "POST" && normalizedPath === "grc/ask") {
      return textFixture("event: done\ndata: {\"answer\":\"Fixture mode is enabled.\",\"trace_id\":\"fixture-trace\"}\n\n", "text/event-stream; charset=utf-8");
    }
    if (normalizedMethod === "POST" && normalizedPath === "grc/policy-lifecycle/actions") {
      let action = "policy.lifecycle.action";
      try {
        const parsed = body ? JSON.parse(body) as { action?: string; status?: string } : {};
        action = parsed.action || action;
      } catch {
        action = "policy.lifecycle.action";
      }
      return jsonFixture({
        action,
        status: "accepted",
        event_id: `fixture-${action.replaceAll(".", "-")}`,
        event_kind: "grc.policy_lifecycle",
        schema_ref: "grc/policy/v1",
        attributes: { action, status: "accepted" },
        generated_at: generatedAt,
      });
    }
    const lifecycleFixture = sourceRuntimeLifecycleFixtureResponse(normalizedMethod, normalizedPath, body)
      ?? vulnerabilityProfileLifecycleFixtureResponse(normalizedMethod, normalizedPath, body);
    if (lifecycleFixture) return lifecycleFixture;
    return writeFixture(normalizedPath, body);
  }

  if (normalizedPath === "health" || normalizedPath === "healthz") {
    return jsonFixture({ status: "ready", components: [{ name: "fixture", status: "ready" }], generated_at: generatedAt });
  }

  if (normalizedPath === "v1/actions") {
    return jsonFixture({ actions: actionFixtures, next_page_token: null });
  }

  if (normalizedPath === "v1/action-definitions") {
    return jsonFixture(actionDefinitionFixtures);
  }

  const actionPathParts = normalizedPath.split("/");
  if (actionPathParts.length === 4 && actionPathParts[0] === "v1" && actionPathParts[1] === "actions" && actionPathParts[3] === "history") {
    return jsonFixture([{
      actor_id: "fixture-operator",
      event_kind: "action.proposed",
      operation_digest: actionFixture.proposal.proposal_digest,
      committed_at_unix_ms: actionFixture.proposal.proposed_at_unix_ms,
      operation: actionFixture,
    }]);
  }

  if (actionPathParts.length === 3 && actionPathParts[0] === "v1" && actionPathParts[1] === "actions") {
    const requested = safeDecode(actionPathParts[2]);
    const match = actionFixtures.find((action) => action.proposal.operation_id === requested);
    return match ? jsonFixture(match) : jsonFixture({ error: "Action not found" }, 404);
  }

  if (normalizedPath === "ask-queries") {
    return jsonFixture({ queries: [], generated_at: generatedAt });
  }

  if (normalizedPath === "v1/source-runtimes/health") {
    return jsonFixture({
      generated_at: generatedAt,
      runtimes: connectors,
      source_summaries: sourceSummaries,
      tenant_id: searchParams?.get("tenant_id") ?? tenantID,
    });
  }

  if (normalizedPath === "api/v1/agent-platform/contract") {
    return jsonFixture({});
  }

  if (normalizedPath === "identity/orgs") {
    return jsonFixture({
      meta: { configured: 0, limit: 100, loaded: 0, persisted: 0 },
      organizations: [],
      tenant_id: searchParams?.get("tenant_id") ?? tenantID,
    });
  }

  if (normalizedPath === "identity/users") {
    return jsonFixture({
      meta: { configured: 0, limit: 100, loaded: 0, persisted: 0 },
      tenant_id: searchParams?.get("tenant_id") ?? tenantID,
      users: [],
    });
  }

  if (normalizedPath === "platform/graph/neighborhood") {
    return jsonFixture(graph);
  }

  if (normalizedPath === "user/preferences") {
    return jsonFixture({
      tenant_id: tenantID,
      user_id: "local-developer",
      preferences: {},
      persisted: false,
      generated_at: generatedAt,
    });
  }

  const vulnerabilityObservationResponse = vulnerabilityObservationFixtureResponse(normalizedPath);
  if (vulnerabilityObservationResponse) {
    return vulnerabilityObservationResponse;
  }

  const vulnerabilityFixture = vulnerabilityFixtureFor(normalizedPath, searchParams);
  if (vulnerabilityFixture) {
    return jsonFixture(vulnerabilityFixture);
  }

  if (normalizedPath === "grc/dashboard") {
    return jsonFixture(dashboardFixture());
  }

  if (normalizedPath === "grc/dashboards") {
    return jsonFixture(customDashboardsFixture());
  }

  const dashboardDetailMatch = /^grc\/dashboards\/([^/]+)(?:\/clone)?$/.exec(normalizedPath);
  if (dashboardDetailMatch) {
    return jsonFixture(customDashboardDetailFixture(safeDecode(dashboardDetailMatch[1])));
  }

  if (normalizedPath === "grc/program-readiness") {
    return jsonFixture(programReadinessFixture());
  }

  if (normalizedPath === "grc/trends") {
    return jsonFixture(trendsFixture());
  }

  if (normalizedPath === "report-runs") {
    return jsonFixture({ runs: [], generated_at: generatedAt });
  }

  if (normalizedPath === "reports") {
    return jsonFixture(reportDefinitionsFixture());
  }

  if (normalizedPath === "report-schedules") {
    return jsonFixture(reportSchedulesFixture());
  }

  if (normalizedPath === "credential-stores") {
    return jsonFixture(credentialStoresFixture(searchParams));
  }

  if (normalizedPath === "grc/findings") {
    return jsonFixture({ findings: filterFindings(searchParams), generated_at: generatedAt });
  }

  if (normalizedPath === "grc/findings/export") {
    return textFixture("id,title,severity,status\ndemo-finding-critical,Privileged account missing MFA,CRITICAL,open\n", "text/csv; charset=utf-8");
  }

  if (normalizedPath === "grc/vendors") {
    const filteredVendors = filterVendors(searchParams);
    return jsonFixture({
      vendors: filteredVendors,
      summary: vendorSummary(filteredVendors),
      data_authority: "fixture",
      graph_revision: 0,
      generated_at: generatedAt,
    });
  }

  if (normalizedPath === "grc/questionnaire-runs") {
    const runs = questionnaireRunsFixture(searchParams);
    return jsonFixture({ runs, summary: questionnaireRunSummary(runs), generated_at: generatedAt });
  }

  const questionnaireRunMatch = /^grc\/questionnaire-runs\/([^/]+)$/.exec(normalizedPath);
  if (questionnaireRunMatch) {
    const run = findQuestionnaireRun(safeDecode(questionnaireRunMatch[1]));
    if (!run) return notFoundFixture(`grc/questionnaire-runs/${questionnaireRunMatch[1]}`);
    return jsonFixture({ run: cloneQuestionnaireRun(run), events: [], generated_at: generatedAt });
  }

  const vendorDetailMatch = /^grc\/vendors\/(.+)$/.exec(normalizedPath);
  if (vendorDetailMatch) {
    const vendorURN = safeDecode(vendorDetailMatch[1]);
    const vendor = allFixtureVendors().find((item) => item.urn === vendorURN);
    if (!vendor) {
      return jsonFixture({ error: `No fixture vendor found for ${vendorURN}`, generated_at: generatedAt }, 404);
    }
    return jsonFixture({
      vendor,
      relationships: {
        contracts: [{ urn: `${vendor.urn}:contract`, entity_type: "contract", label: `${vendor.name} contract`, source_id: vendor.source_id, runtime_id: vendor.runtime_id, relation: "contract" }],
        security_reviews: [{ urn: `${vendor.urn}:security-review`, entity_type: "security_review", label: `${vendor.name} security review`, source_id: vendor.source_id, runtime_id: vendor.runtime_id, relation: "review" }],
        owners: vendor.owner ? [{ urn: `${vendor.urn}:owner`, entity_type: "identity_user", label: vendor.owner, source_id: vendor.source_id, runtime_id: vendor.runtime_id, relation: "owner" }] : [],
      },
      findings: findings.slice(0, vendor.open_findings ?? 0),
      evidence: evidence.slice(0, vendor.evidence_items ?? 0),
      generated_at: generatedAt,
    });
  }

  if (normalizedPath === "grc/vendor-discoveries") {
    const filteredDiscoveries = filterVendorDiscoveries(searchParams);
    return jsonFixture({
      discoveries: filteredDiscoveries,
      summary: vendorDiscoverySummary(filteredDiscoveries),
      source_summaries: vendorDiscoverySourceSummaries(filteredDiscoveries),
      decisions: [],
      decision_events: [],
      generated_at: generatedAt,
    });
  }

  if (normalizedPath === "grc/controls") {
    return jsonFixture({ controls: limitList(controls, searchParams), generated_at: generatedAt });
  }

  if (normalizedPath === "grc/control-archetypes") {
    return jsonFixture(controlArchetypesFixture());
  }

  if (normalizedPath === "grc/control-profiles") {
    return jsonFixture(controlProfilesFixture());
  }

  if (normalizedPath === "grc/risk-scoring-config") {
    return jsonFixture(riskScoringConfigFixture(searchParams));
  }

  if (normalizedPath === "grc/policy-lifecycle") {
    return jsonFixture(policyLifecycleFixture());
  }

  if (normalizedPath === "grc/policy-lifecycle/export") {
    return textFixture("record_type,record_id,policy_id,policy_title,status,action\npolicy.version,access-control-2.1,access-control,Access Control Policy,draft,draft.create\npolicy.approval,access-control-approval-2.1,access-control,Access Control Policy,pending,approval.request\n", "text/csv; charset=utf-8");
  }

  if (normalizedPath === "grc/evidence") {
    return jsonFixture({ evidence: limitList(evidence, searchParams), generated_at: generatedAt });
  }

  if (normalizedPath === "grc/report-catalog") {
    return jsonFixture({ sources: [], generated_at: generatedAt });
  }

  if (normalizedPath === "grc/evidence-packets") {
    return jsonFixture(evidencePacketsFixture(searchParams));
  }

  if (normalizedPath === "grc/frameworks") {
    return jsonFixture(frameworksFixture());
  }

  if (normalizedPath === "grc/framework-settings") {
    return frameworkSettingsFixture("GET");
  }

  const impactMatch = /^grc\/entities\/(.+)\/impact$/.exec(normalizedPath);
  if (impactMatch) {
    return entityImpactFixture(impactMatch[1]);
  }

  const auditPreviewMatch = /^grc\/findings\/([^/]+)\/audit-preview$/.exec(normalizedPath);
  if (auditPreviewMatch) {
    const preview = auditPreviewFixture(auditPreviewMatch[1]);
    return preview
      ? jsonFixture(preview)
      : jsonFixture({ error: `No fixture finding found for ${safeDecode(auditPreviewMatch[1])}`, generated_at: generatedAt }, 404);
  }

  const auditPacketMatch = /^grc\/audit-packets\/([^/]+)(?:\/export)?$/.exec(normalizedPath);
  if (auditPacketMatch) {
    const packet = auditPacketFixture(auditPacketMatch[1]);
    if (!packet) {
      return jsonFixture({ error: "Audit packet not found" }, 404);
    }
    if (normalizedPath.endsWith("/export")) {
      return textFixture(`# Audit Packet\n\nFixture audit packet for ${safeDecode(auditPacketMatch[1])}.\n`, "text/markdown; charset=utf-8");
    }
    return jsonFixture(packet);
  }

  if (normalizedPath === "grc/control-packets") {
    return jsonFixture(controlPacketFixture(searchParams));
  }

  if (normalizedPath === "grc/control-packets/detail") {
    return jsonFixture(controlPacketFixture(searchParams));
  }

  if (normalizedPath === "grc/control-packets/export") {
    return textFixture("# Control Evidence Packet\n\nFixture control packet export.\n", "text/markdown; charset=utf-8");
  }

  if (normalizedPath === "grc/inventory/categories") {
    return jsonFixture({
      categories: inventoryCategories(filterAssets(searchParams)),
      generated_at: generatedAt,
    });
  }

  if (normalizedPath === "grc/inventory/assets") {
    const filteredAssets = fixtureInventoryAssets(searchParams);
    return jsonFixture({ assets: filteredAssets, summary: inventorySummary(filteredAssets), generated_at: generatedAt });
  }

  if (normalizedPath === "grc/inventory/facets") {
    return jsonFixture(inventoryFacetsFixture(searchParams));
  }

  if (normalizedPath === "grc/inventory/packages") {
    const lookup = inventoryPackagesFixture(searchParams);
    return lookup ? jsonFixture(lookup) : jsonFixture({ error: "purl or name is required" }, 400);
  }

  if (normalizedPath === "grc/inventory/assets/detail") {
    return jsonFixture(inventoryAssetDetailFixture(searchParams));
  }

  if (normalizedPath === "grc/inventory/resource-scope") {
    return jsonFixture({
      source_id: searchParams?.get("source_id") ?? "github",
      runtimes: connectors.map((connector) => ({
        runtime_id: connector.runtime_id,
        tenant_id: connector.tenant_id,
        owner: connector.source_id,
        family: connector.source_id,
        status: connector.status,
      })),
      resources: filterAssets(searchParams),
      summary: inventorySummary(filterAssets(searchParams)),
      generated_at: generatedAt,
    });
  }

  if (normalizedPath === "connectors") {
    return jsonFixture(connectorLibraryFixture());
  }

  if (normalizedPath === "connectors/credential-key") {
    return jsonFixture({
      key_id: "fixture-key",
      algorithm: "RSA-OAEP-256+A256GCM",
      jwk: {
        kty: "RSA",
        kid: "fixture-key",
        alg: "RSA-OAEP-256",
        key_ops: ["encrypt"],
        e: "AQAB",
        n: "s-gSaEY7V_7tfx6vcYvSjlRV0LL3wuBligs-qKFEjF8KG7j-bUlOI6SI9GUdpWqAnoP0PZL8jFOgaaAt9096UoVUd3A9EheGrRU_dAHDxmbY1BENlqk_CVibNtxb8Cni1M2GJRW_Q2cAcXKhCzA-DKGyJtViKXXTe22jypT-7GO1zED45kb4FNXpTzNHnZVOruVK49Adv2f3e51-4SXTbT9NKHHL97uIoQynwRNqevx4H9dLbNVXTZRs06vKMjnYKvRIgtuY9t6G2F7daC6IahnwF-kYo4nuHlCdamBbxzoXT5pOofFMzPfHr_nqY2GnS9YMBOFFMaeX2ptEc9-lDw",
      },
    });
  }

  const connectorDetailMatch = /^connectors\/([^/]+)$/.exec(normalizedPath);
  if (connectorDetailMatch) {
    return jsonFixture(connectorDetailFixture(safeDecode(connectorDetailMatch[1])));
  }

  const credentialListMatch = /^connectors\/([^/]+)\/credentials$/.exec(normalizedPath);
  if (credentialListMatch) {
    return jsonFixture({ credentials: [], generated_at: generatedAt, source_id: safeDecode(credentialListMatch[1]) });
  }

  if (normalizedPath === "connector-definitions") {
    return jsonFixture(connectorDefinitionFixture());
  }

  const connectorDefinitionPathParts = normalizedPath.split("/");
  if (connectorDefinitionPathParts.length === 2 && connectorDefinitionPathParts[0] === "connector-definitions") {
    const definitionID = safeDecode(connectorDefinitionPathParts[1]);
    const definition = connectorDefinitionFixture().definitions.find((item) => item.id === definitionID);
    return definition
      ? jsonFixture({ definition, generated_at: generatedAt })
      : jsonFixture({ error: "Connector definition not found" }, 404);
  }

  const connectorDefinitionPlanMatch = /^connector-definitions\/([^/]+)\/promotion-plan$/.exec(normalizedPath);
  if (connectorDefinitionPlanMatch) {
    return jsonFixture(connectorDefinitionPromotionPlanFixture(safeDecode(connectorDefinitionPlanMatch[1])));
  }

  if (normalizedPath === "source-runtimes") {
    return jsonFixture({ source_runtimes: connectors, generated_at: generatedAt });
  }

  if (normalizedPath === "openapi.yaml") {
    return textFixture(`openapi: 3.1.0
info:
  title: Cerebro Fixture API
  version: fixture
tags:
  - name: GRC
    description: Dashboard, controls, audit packets, evidence, and GRC finding views.
  - name: Reports
    description: Report definitions and durable report runs.
  - name: Connectors
    description: Connector library, runtime status, and credential transport metadata.
paths:
  /grc/dashboard:
    get:
      tags: [GRC]
      summary: Program dashboard
      responses:
        "200":
          description: Program dashboard payload.
          content:
            application/json:
              schema:
                type: object
  /grc/findings:
    get:
      tags: [GRC]
      summary: List findings
      parameters:
        - name: limit
          in: query
          schema:
            type: integer
      responses:
        "200":
          description: Finding worklist.
          content:
            application/json:
              schema:
                type: object
  /grc/evidence-packets:
    get:
      tags: [GRC]
      summary: Evidence packet register
      responses:
        "200":
          description: Evidence packet register.
          content:
            application/json:
              schema:
                type: object
  /grc/control-packets:
    get:
      tags: [GRC]
      summary: Control evidence packet
      responses:
        "200":
          description: Control evidence packet.
          content:
            application/json:
              schema:
                type: object
  /reports:
    get:
      tags: [Reports]
      summary: List report definitions
      responses:
        "200":
          description: Report definitions.
          content:
            application/json:
              schema:
                type: object
  /connectors:
    get:
      tags: [Connectors]
      summary: List available connectors and connection health
      responses:
        "200":
          description: Connector library.
          content:
            application/json:
              schema:
                type: object
`, "application/yaml; charset=utf-8");
  }

  return notFoundFixture(normalizedPath);
};
