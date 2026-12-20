import { grcPath } from "@/lib/grc-client";

export const PROVENANCE_CLASSES = ["gitops", "iac_unattributed", "manual", "unknown"] as const;
export const PROVENANCE_TOOLS = ["pulumi", "terraform", "cloudformation", "cdk", "github_actions", "console", "cli", "unknown"] as const;

export type ProvenanceClass = (typeof PROVENANCE_CLASSES)[number];
export type ProvenanceTool = (typeof PROVENANCE_TOOLS)[number];

export type ProvenanceCounts = {
  resources: number;
  by_class: Partial<Record<string, number>>;
  by_tool: Partial<Record<string, number>>;
};

export type ProvenanceStackSummary = {
  stack_urn?: string;
  stack: string;
  tool: string;
  repository?: string;
  counts: ProvenanceCounts;
};

export type ProvenanceAccountSummary = {
  account: string;
  counts: ProvenanceCounts;
  stacks: ProvenanceStackSummary[] | null;
};

export type ProvenanceCompleteness = {
  resources_truncated: boolean;
  changes_truncated: boolean;
  trusts_truncated: boolean;
  stacks_truncated: boolean;
};

export type ProvenanceSummaryResponse = {
  tenant_id: string;
  graph_revision: number;
  filters: { account?: string; provider: string; tool?: string; class?: string; limit: number };
  totals: ProvenanceCounts;
  accounts: ProvenanceAccountSummary[];
  completeness: ProvenanceCompleteness;
};

export type ProvenanceChange = {
  principal_urn: string;
  principal_label?: string;
  actor_class: string;
  actor_id?: string;
  event_name?: string;
  change_type?: string;
  user_agent_class?: string;
  oidc_provider?: string;
  at?: string;
  repositories?: string[];
};

export type ProvenanceExplainResponse = {
  tenant_id: string;
  resource: { urn: string; entity_type: string; label: string };
  account?: string;
  provenance: { class: string; tool: string; stack?: string; repository?: string; actor?: string; evidence: string[] | null };
  attributes?: Record<string, string>;
  stacks: Array<{ urn: string; label: string; tool?: string; relation: string; repositories?: string[] }> | null;
  changes: ProvenanceChange[] | null;
  completeness: ProvenanceCompleteness;
};

export const PROVENANCE_CLASS_LABELS: Record<ProvenanceClass, string> = {
  gitops: "GitOps",
  iac_unattributed: "IaC, no repository",
  manual: "Changed outside GitOps",
  unknown: "Unknown",
};

const TOOL_LABELS: Record<string, string> = {
  pulumi: "Pulumi",
  terraform: "Terraform",
  cloudformation: "CloudFormation",
  cdk: "AWS CDK",
  github_actions: "GitHub Actions",
  console: "Console",
  cli: "CLI",
  unknown: "Unknown",
};

export const provenanceClassLabel = (value: string) =>
  PROVENANCE_CLASS_LABELS[value as ProvenanceClass] ?? value;

export const provenanceToolLabel = (value: string) => TOOL_LABELS[value] ?? value;

export const isProvenanceClass = (value: string): value is ProvenanceClass =>
  (PROVENANCE_CLASSES as readonly string[]).includes(value);

export const isProvenanceTool = (value: string): value is ProvenanceTool =>
  (PROVENANCE_TOOLS as readonly string[]).includes(value);

export const countFor = (counts: ProvenanceCounts | undefined, key: string) => counts?.by_class?.[key] ?? 0;

// Share of resources changed by hand outside GitOps; the denominator is every
// classified resource in the same rollup.
export const manualShare = (counts: ProvenanceCounts | undefined) => {
  if (!counts || counts.resources <= 0) return 0;
  return countFor(counts, "manual") / counts.resources;
};

export const provenanceIncomplete = (completeness: ProvenanceCompleteness | undefined) =>
  Boolean(completeness && (completeness.resources_truncated || completeness.changes_truncated || completeness.trusts_truncated || completeness.stacks_truncated));

export const provenanceSummaryPath = (params: { tenant_id?: string; workspace_id?: string; account?: string; tool?: string; class?: string }) =>
  grcPath("/grc/inventory/provenance/summary", {
    ...params,
    tool: params.tool && isProvenanceTool(params.tool) ? params.tool : undefined,
    class: params.class && isProvenanceClass(params.class) ? params.class : undefined,
  });

export const provenanceExplainPath = (urn: string, params: { tenant_id?: string; workspace_id?: string }) =>
  urn.trim() ? grcPath("/grc/inventory/provenance/explain", { ...params, urn: urn.trim() }) : null;
