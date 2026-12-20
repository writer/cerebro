export type AttackPathNodeRef = {
  urn: string;
  entity_type: string;
  label: string;
};

export type AttackPathEdge = {
  from: AttackPathNodeRef;
  relation: string;
  to: AttackPathNodeRef;
  direction?: string;
  source_id?: string;
  observed_at?: string;
};

export type AttackPathVulnerability = {
  step_urn: string;
  carrier: AttackPathNodeRef;
  carrier_relation?: string;
  urn: string;
  id: string;
  label?: string;
  severity?: string;
  cvss?: number;
  epss?: number;
  known_exploited: boolean;
  exploit_available?: string;
  fix_available?: string;
  package?: string;
  package_version?: string;
  fixed_version?: string;
  status?: string;
  exploitable: boolean;
  exploit_probability: number;
  drivers?: string[];
  source_id?: string;
};

export type AttackPathHop = {
  from: AttackPathNodeRef;
  relation: string;
  to: AttackPathNodeRef;
  probability: number;
  basis: "model" | "model_exploit" | "structural" | string;
};

export type AttackPathRisk = {
  score: number;
  level: string;
  probability: number;
  value: number;
  value_drivers?: string[];
  exploit_probability: number;
  vulnerability_count: number;
  exploitable_vulnerabilities: number;
  known_exploited_vulnerabilities: number;
  hops: AttackPathHop[];
  model_version: string;
};

export type AttackPathPivots = {
  asset_urn?: string;
  principal_urn?: string;
  vulnerability_id?: string;
  package?: string;
  region?: string;
  repository?: string;
  entry_entity_type?: string;
  vulnerable_only?: boolean;
  exploitable_only?: boolean;
};

export type AttackPathFilters = {
  account_id?: string;
  limit: number;
  pivots?: AttackPathPivots;
};

export type AttackPath = {
  public_principal: AttackPathNodeRef;
  exposed_resource: AttackPathNodeRef;
  cloud_account: AttackPathNodeRef;
  principal: AttackPathNodeRef;
  permission: AttackPathNodeRef;
  reach_relation: string;
  access_relation: string;
  relation_chain?: string[];
  traversal_edges?: AttackPathEdge[];
  vulnerabilities?: AttackPathVulnerability[];
  risk: AttackPathRisk;
};

export type AttackPathResult = {
  tenant_id: string;
  filters: AttackPathFilters;
  counts: { paths: number; exposed_resources: number; privileged_principals: number; cloud_accounts: number };
  paths: AttackPath[];
  neighborhood_hint?: string;
  risk_model_version: string;
  truncated: boolean;
};

export type AttackPathPivotBucket = {
  value: string;
  label?: string;
  entity_type?: string;
  paths: number;
  max_score: number;
  exploitable?: boolean;
};

export type AttackPathPivotSummary = {
  tenant_id: string;
  filters: AttackPathFilters;
  risk_model_version: string;
  sample_size: number;
  total_paths: number;
  truncated: boolean;
  vulnerable_paths: number;
  exploitable_paths: number;
  levels: Record<string, number>;
  vulnerabilities: AttackPathPivotBucket[];
  packages: AttackPathPivotBucket[];
  accounts: AttackPathPivotBucket[];
  principals: AttackPathPivotBucket[];
  entry_types: AttackPathPivotBucket[];
  exposed_resources: AttackPathPivotBucket[];
  vulnerable_carriers: AttackPathPivotBucket[];
};

export type AttackPathStepRole = "entry" | "exposed_resource" | "traversal" | "principal" | "permission";

export type AttackPathStep = {
  node: AttackPathNodeRef;
  role: AttackPathStepRole | string;
  vulnerabilities?: AttackPathVulnerability[];
};

export type AttackPathRemediation = {
  kind: "patch_vulnerability" | "remove_exposure" | "reduce_privilege" | string;
  description: string;
  target_urn: string;
};

export type AttackPathExplanation = {
  tenant_id: string;
  filters: AttackPathFilters;
  risk_model_version: string;
  total_paths: number;
  paths: Array<{
    summary: string;
    risk: AttackPathRisk;
    steps: AttackPathStep[];
    remediation: AttackPathRemediation[];
    path: AttackPath;
  }>;
};

export type AttackGraphQuery = {
  tenantID: string;
  accountID: string;
  assetURN: string;
  principalURN: string;
  vulnerabilityID: string;
  packageName: string;
  region: string;
  repository: string;
  entryEntityType: string;
  vulnerableOnly: boolean;
  exploitableOnly: boolean;
  limit?: number;
};

// Query-string keys shared by the console URL and the attack path API.
export const ATTACK_GRAPH_PARAMS = {
  accountID: "account_id",
  assetURN: "asset_urn",
  principalURN: "principal_urn",
  vulnerabilityID: "vulnerability_id",
  packageName: "package",
  region: "region",
  repository: "repository",
  entryEntityType: "entry_entity_type",
  vulnerableOnly: "vulnerable_only",
  exploitableOnly: "exploitable_only",
} as const;

export const ATTACK_GRAPH_PATH_LIMIT = 25;
export const ATTACK_GRAPH_EXPLAIN_LIMIT = 3;

// Kept free of client-only imports so server fixture routes can share the types and builders.
const queryPath = (path: string, params: Record<string, string | number | undefined>) => {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    const normalized = value === undefined ? "" : String(value).trim();
    if (normalized) query.set(key, normalized);
  });
  const queryString = query.toString();
  return queryString ? `${path}?${queryString}` : path;
};
const attackGraphParams = (query: AttackGraphQuery) => ({
  tenant_id: query.tenantID.trim(),
  account_id: query.accountID.trim(),
  asset_urn: query.assetURN.trim(),
  principal_urn: query.principalURN.trim(),
  vulnerability_id: query.vulnerabilityID.trim().toLowerCase(),
  package: query.packageName.trim().toLowerCase(),
  region: query.region.trim().toLowerCase(),
  repository: query.repository.trim().toLowerCase(),
  entry_entity_type: query.entryEntityType.trim().toLowerCase(),
  vulnerable_only: query.vulnerableOnly || query.exploitableOnly ? "true" : undefined,
  exploitable_only: query.exploitableOnly ? "true" : undefined,
});

export const attackPathsPath = (query: AttackGraphQuery) =>
  queryPath("/platform/graph/attack-paths", { ...attackGraphParams(query), limit: query.limit ?? ATTACK_GRAPH_PATH_LIMIT });

export const attackPathPivotsPath = (query: AttackGraphQuery) =>
  queryPath("/platform/graph/attack-paths/pivots", attackGraphParams(query));

export const hasExplainPivot = (query: AttackGraphQuery) =>
  Boolean(query.assetURN.trim() || query.principalURN.trim() || query.vulnerabilityID.trim());

// The explain endpoint rejects requests without an asset, principal, or
// vulnerability pivot, so callers get null instead of a guaranteed 400.
export const attackPathExplainPath = (query: AttackGraphQuery) =>
  hasExplainPivot(query)
    ? queryPath("/platform/graph/attack-paths/explain", { ...attackGraphParams(query), limit: ATTACK_GRAPH_EXPLAIN_LIMIT })
    : null;

export const parseBooleanParam = (value: string) => value.trim().toLowerCase() === "true";

export const inventoryHref = (urn: string, tenantID = "") =>
  queryPath(`/inventory/${encodeURIComponent(urn)}`, { tenant_id: tenantID });

// The graph stores vulnerability IDs lowercased; scanners and advisories
// publish CVE IDs uppercase and GHSA IDs with an uppercase prefix only.
export const vulnerabilityDisplayID = (id: string) => {
  if (/^cve-/i.test(id)) return id.toUpperCase();
  if (/^ghsa-/i.test(id)) return `GHSA-${id.slice(5).toLowerCase()}`;
  return id;
};

export const vulnerabilityHref = (id: string, tenantID = "") =>
  queryPath("/vulnerabilities", { q: vulnerabilityDisplayID(id), tenant_id: tenantID });

export type VulnerabilityBadge = { label: string; tone: "critical" | "high" | "medium" | "low" | "neutral" };

export const vulnerabilityBadges = (vulnerability: AttackPathVulnerability): VulnerabilityBadge[] => {
  const badges: VulnerabilityBadge[] = [];
  if (vulnerability.known_exploited) badges.push({ label: "KEV", tone: "critical" });
  if (vulnerability.exploit_available === "true" || vulnerability.exploit_available === "partial") badges.push({ label: "Exploit available", tone: "high" });
  const severity = (vulnerability.severity ?? "").toLowerCase();
  if (severity === "critical" || severity === "high" || severity === "medium" || severity === "low") {
    badges.push({ label: severity === "critical" ? "Critical" : severity[0].toUpperCase() + severity.slice(1), tone: severity });
  }
  if (vulnerability.fix_available === "true") badges.push({ label: "Fix available", tone: "neutral" });
  return badges;
};

const roleLabels: Record<string, string> = {
  entry: "Entry point",
  exposed_resource: "Exposed resource",
  traversal: "Pivot",
  principal: "Privileged principal",
  permission: "Target",
};

export const attackPathStepRoleLabel = (role: string) => roleLabels[role] ?? role.replace(/_/g, " ");

// Mirrors internal/attackpath ExplainPath so list rows render the same hop
// sequence the explain endpoint returns.
export const attackPathSteps = (path: AttackPath): Array<AttackPathStep & { relation?: string }> => {
  const byStep = new Map<string, AttackPathVulnerability[]>();
  (path.vulnerabilities ?? []).forEach((vulnerability) => {
    byStep.set(vulnerability.step_urn, [...(byStep.get(vulnerability.step_urn) ?? []), vulnerability]);
  });
  const steps: Array<AttackPathStep & { relation?: string }> = [{ node: path.public_principal, role: "entry" }];
  const seen = new Set([path.public_principal.urn]);
  const append = (node: AttackPathNodeRef, role: string, relation?: string) => {
    if (!node.urn || seen.has(node.urn)) return;
    seen.add(node.urn);
    steps.push({ node, role, relation, vulnerabilities: byStep.get(node.urn) });
  };
  append(path.exposed_resource, "exposed_resource", path.reach_relation);
  (path.risk?.hops ?? []).forEach((hop) => {
    const role = hop.to.urn === path.principal.urn ? "principal" : hop.to.urn === path.permission.urn ? "permission" : "traversal";
    append(hop.to, role, hop.relation);
  });
  append(path.principal, "principal");
  append(path.permission, "permission", path.access_relation);
  return steps;
};

export const attackPathKey = (path: AttackPath) =>
  [path.public_principal.urn, path.exposed_resource.urn, path.principal.urn, path.permission.urn, path.access_relation].join("|");

export const uniquePathVulnerabilities = (path: AttackPath) => {
  const byID = new Map<string, AttackPathVulnerability>();
  (path.vulnerabilities ?? []).forEach((vulnerability) => {
    const key = vulnerability.urn || vulnerability.id;
    const existing = byID.get(key);
    if (!existing || vulnerability.exploit_probability > existing.exploit_probability) byID.set(key, vulnerability);
  });
  return Array.from(byID.values()).sort((left, right) => right.exploit_probability - left.exploit_probability || left.id.localeCompare(right.id));
};

export const probabilityLabel = (value: number) => `${Math.round(Math.max(0, Math.min(1, value)) * 100)}%`;

export type PivotBucketKind = "vulnerabilities" | "packages" | "accounts" | "principals" | "entry_types" | "exposed_resources" | "vulnerable_carriers";

export const PIVOT_BUCKET_SECTIONS: Array<{ kind: PivotBucketKind; label: string; param: keyof typeof ATTACK_GRAPH_PARAMS }> = [
  { kind: "vulnerabilities", label: "Vulnerabilities", param: "vulnerabilityID" },
  { kind: "packages", label: "Packages", param: "packageName" },
  { kind: "vulnerable_carriers", label: "Vulnerable workloads", param: "assetURN" },
  { kind: "exposed_resources", label: "Exposed resources", param: "assetURN" },
  { kind: "principals", label: "Privileged roles", param: "principalURN" },
  { kind: "accounts", label: "Accounts", param: "accountID" },
  { kind: "entry_types", label: "Entry types", param: "entryEntityType" },
];

export const pivotBucketLabel = (kind: PivotBucketKind, bucket: AttackPathPivotBucket) =>
  kind === "vulnerabilities" ? vulnerabilityDisplayID(bucket.label || bucket.value) : bucket.label || bucket.value;
