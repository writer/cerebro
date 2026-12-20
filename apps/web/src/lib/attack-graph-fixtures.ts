import {
  attackPathSteps,
  uniquePathVulnerabilities,
  type AttackPath,
  type AttackPathExplanation,
  type AttackPathNodeRef,
  type AttackPathPivotBucket,
  type AttackPathPivotSummary,
  type AttackPathPivots,
  type AttackPathResult,
  type AttackPathVulnerability,
} from "@/lib/attack-graphs";

// Synthetic attack paths for fixture mode and tests. Every identifier is
// invented and resolves to nothing outside this module.
const node = (tenantID: string, kind: string, id: string, entityType: string, label: string): AttackPathNodeRef => ({
  urn: `urn:cerebro:${tenantID}:${kind}:${id}`,
  entity_type: entityType,
  label,
});

const modelVersion = "fixture-risk-model";

const syntheticPaths = (tenantID: string): AttackPath[] => {
  const internet = node(tenantID, "internet", "any", "internet", "Internet");
  const account = node(tenantID, "aws_account", "example-sandbox", "aws.account", "example-sandbox");
  const loadBalancer = node(tenantID, "aws_elbv2_load_balancer", "checkout-public", "aws.elbv2.load_balancer", "checkout-public");
  const service = node(tenantID, "aws_ecs_service", "checkout-api", "aws.ecs.service", "checkout-api");
  const taskRole = node(tenantID, "aws_iam_role", "checkout-task", "aws.role", "checkout-task");
  const adminPolicy = node(tenantID, "aws_iam_policy", "example-admin", "aws.policy", "example-admin");
  const instance = node(tenantID, "aws_ec2_instance", "batch-worker", "aws.ec2.instance", "batch-worker");
  const instanceRole = node(tenantID, "aws_iam_role", "batch-worker", "aws.role", "batch-worker");
  const readPolicy = node(tenantID, "aws_iam_policy", "example-read", "aws.policy", "example-read");
  const image = node(tenantID, "aws_ecr_container_image", "checkout-image", "aws.ecr.container_image", "checkout@sha256:example");
  const vulnerability = (id: string, overrides: Partial<AttackPathVulnerability>): AttackPathVulnerability => ({
    step_urn: service.urn,
    carrier: image,
    carrier_relation: "depends_on",
    urn: `urn:cerebro:${tenantID}:vulnerability:${id}`,
    id,
    known_exploited: false,
    exploitable: false,
    exploit_probability: 0.05,
    status: "active",
    source_id: "aws",
    ...overrides,
  });
  return [
    {
      public_principal: internet,
      exposed_resource: loadBalancer,
      cloud_account: account,
      principal: taskRole,
      permission: adminPolicy,
      reach_relation: "can_reach",
      access_relation: "can_admin",
      relation_chain: ["routes_to", "runs_as"],
      vulnerabilities: [
        vulnerability("cve-2026-0001", {
          label: "CVE-2026-0001",
          severity: "critical",
          cvss: 9.8,
          known_exploited: true,
          exploit_available: "true",
          fix_available: "true",
          package: "openssl",
          package_version: "3.0.1",
          fixed_version: "3.0.99",
          exploitable: true,
          exploit_probability: 0.895,
          drivers: ["kev", "cvss"],
        }),
        vulnerability("cve-2026-0002", {
          label: "CVE-2026-0002",
          severity: "medium",
          cvss: 5.3,
          exploit_available: "false",
          package: "zlib",
          package_version: "1.2.11",
        }),
      ],
      risk: {
        score: 40,
        level: "high",
        probability: 0.4,
        value: 1,
        value_drivers: ["admin_permission"],
        exploit_probability: 0.895,
        vulnerability_count: 2,
        exploitable_vulnerabilities: 1,
        known_exploited_vulnerabilities: 1,
        model_version: modelVersion,
        hops: [
          { from: internet, relation: "can_reach", to: loadBalancer, probability: 0.45, basis: "model_exploit" },
          { from: loadBalancer, relation: "routes_to", to: service, probability: 1, basis: "structural" },
          { from: service, relation: "runs_as", to: taskRole, probability: 0.8, basis: "model" },
          { from: taskRole, relation: "can_admin", to: adminPolicy, probability: 0.9, basis: "model" },
        ],
      },
    },
    {
      public_principal: internet,
      exposed_resource: instance,
      cloud_account: account,
      principal: instanceRole,
      permission: readPolicy,
      reach_relation: "can_reach",
      access_relation: "can_perform",
      relation_chain: ["runs_as"],
      vulnerabilities: [],
      risk: {
        score: 1,
        level: "low",
        probability: 0.0048,
        value: 0.2,
        exploit_probability: 0,
        vulnerability_count: 0,
        exploitable_vulnerabilities: 0,
        known_exploited_vulnerabilities: 0,
        model_version: modelVersion,
        hops: [
          { from: internet, relation: "can_reach", to: instance, probability: 0.01, basis: "model_exploit" },
          { from: instance, relation: "runs_as", to: instanceRole, probability: 0.8, basis: "model" },
          { from: instanceRole, relation: "can_perform", to: readPolicy, probability: 0.6, basis: "model" },
        ],
      },
    },
  ];
};

const pivotsFrom = (searchParams?: URLSearchParams): AttackPathPivots => {
  const get = (key: string) => searchParams?.get(key)?.trim() ?? "";
  const exploitableOnly = get("exploitable_only") === "true";
  return {
    asset_urn: get("asset_urn") || undefined,
    principal_urn: get("principal_urn") || undefined,
    vulnerability_id: get("vulnerability_id").toLowerCase() || undefined,
    package: get("package").toLowerCase() || undefined,
    entry_entity_type: get("entry_entity_type").toLowerCase() || undefined,
    vulnerable_only: exploitableOnly || get("vulnerable_only") === "true" || undefined,
    exploitable_only: exploitableOnly || undefined,
  };
};

const pathMatches = (path: AttackPath, pivots: AttackPathPivots, accountID: string) => {
  const vulnerabilities = path.vulnerabilities ?? [];
  const pathURNs = [path.exposed_resource.urn, path.principal.urn, path.permission.urn, ...path.risk.hops.map((hop) => hop.to.urn), ...vulnerabilities.map((vulnerability) => vulnerability.carrier.urn)];
  if (accountID && path.cloud_account.label !== accountID) return false;
  if (pivots.asset_urn && !pathURNs.includes(pivots.asset_urn)) return false;
  if (pivots.principal_urn && path.principal.urn !== pivots.principal_urn) return false;
  if (pivots.entry_entity_type && path.exposed_resource.entity_type !== pivots.entry_entity_type) return false;
  if (pivots.vulnerability_id && !vulnerabilities.some((vulnerability) => vulnerability.id === pivots.vulnerability_id)) return false;
  if (pivots.package && !vulnerabilities.some((vulnerability) => vulnerability.package === pivots.package)) return false;
  if (pivots.vulnerable_only && vulnerabilities.length === 0) return false;
  if (pivots.exploitable_only && !vulnerabilities.some((vulnerability) => vulnerability.exploitable)) return false;
  return true;
};

const bucket = (buckets: Map<string, AttackPathPivotBucket>, value: string, path: AttackPath, extra: Partial<AttackPathPivotBucket> = {}) => {
  const existing = buckets.get(value) ?? { value, paths: 0, max_score: 0, ...extra };
  existing.paths += 1;
  existing.max_score = Math.max(existing.max_score, path.risk.score);
  existing.exploitable = existing.exploitable || extra.exploitable || undefined;
  buckets.set(value, existing);
};

const sortedBuckets = (buckets: Map<string, AttackPathPivotBucket>) =>
  Array.from(buckets.values()).sort((left, right) => right.max_score - left.max_score || right.paths - left.paths || left.value.localeCompare(right.value));

const summarize = (tenantID: string, paths: AttackPath[], filters: AttackPathResult["filters"]): AttackPathPivotSummary => {
  const groups = {
    vulnerabilities: new Map<string, AttackPathPivotBucket>(),
    packages: new Map<string, AttackPathPivotBucket>(),
    accounts: new Map<string, AttackPathPivotBucket>(),
    principals: new Map<string, AttackPathPivotBucket>(),
    entry_types: new Map<string, AttackPathPivotBucket>(),
    exposed_resources: new Map<string, AttackPathPivotBucket>(),
    vulnerable_carriers: new Map<string, AttackPathPivotBucket>(),
  };
  const levels: Record<string, number> = {};
  paths.forEach((path) => {
    levels[path.risk.level] = (levels[path.risk.level] ?? 0) + 1;
    bucket(groups.accounts, path.cloud_account.label, path, { label: path.cloud_account.label, entity_type: path.cloud_account.entity_type });
    bucket(groups.principals, path.principal.urn, path, { label: path.principal.label, entity_type: path.principal.entity_type });
    bucket(groups.entry_types, path.exposed_resource.entity_type, path);
    bucket(groups.exposed_resources, path.exposed_resource.urn, path, { label: path.exposed_resource.label, entity_type: path.exposed_resource.entity_type });
    uniquePathVulnerabilities(path).forEach((vulnerability) => {
      bucket(groups.vulnerabilities, vulnerability.id, path, { label: vulnerability.label, exploitable: vulnerability.exploitable });
      if (vulnerability.package) bucket(groups.packages, vulnerability.package, path, { exploitable: vulnerability.exploitable });
      bucket(groups.vulnerable_carriers, vulnerability.step_urn, path, { label: path.risk.hops.find((hop) => hop.to.urn === vulnerability.step_urn)?.to.label, exploitable: vulnerability.exploitable });
    });
  });
  return {
    tenant_id: tenantID,
    filters,
    risk_model_version: modelVersion,
    sample_size: paths.length,
    total_paths: paths.length,
    truncated: false,
    vulnerable_paths: paths.filter((path) => (path.vulnerabilities ?? []).length > 0).length,
    exploitable_paths: paths.filter((path) => (path.vulnerabilities ?? []).some((vulnerability) => vulnerability.exploitable)).length,
    levels,
    vulnerabilities: sortedBuckets(groups.vulnerabilities),
    packages: sortedBuckets(groups.packages),
    accounts: sortedBuckets(groups.accounts),
    principals: sortedBuckets(groups.principals),
    entry_types: sortedBuckets(groups.entry_types),
    exposed_resources: sortedBuckets(groups.exposed_resources),
    vulnerable_carriers: sortedBuckets(groups.vulnerable_carriers),
  };
};

const explain = (tenantID: string, paths: AttackPath[], filters: AttackPathResult["filters"]): AttackPathExplanation => ({
  tenant_id: tenantID,
  filters: { ...filters, limit: 3 },
  risk_model_version: modelVersion,
  total_paths: paths.length,
  paths: paths.slice(0, 3).map((path) => ({
    summary: `${path.public_principal.label} can reach ${path.exposed_resource.label}; ${path.principal.label} holds ${path.access_relation} on ${path.permission.label}. Risk ${path.risk.score} (${path.risk.level}).`,
    risk: path.risk,
    steps: attackPathSteps(path).map(({ node: stepNode, role, vulnerabilities }) => ({ node: stepNode, role, vulnerabilities })),
    remediation: [
      ...uniquePathVulnerabilities(path)
        .filter((vulnerability) => vulnerability.exploitable)
        .map((vulnerability) => ({
          kind: "patch_vulnerability",
          description: vulnerability.package && vulnerability.fixed_version
            ? `Upgrade ${vulnerability.package} to ${vulnerability.fixed_version} on ${vulnerability.carrier.label} to fix ${vulnerability.id}`
            : `Remediate ${vulnerability.id} on ${vulnerability.carrier.label}`,
          target_urn: vulnerability.carrier.urn,
        })),
      { kind: "remove_exposure", description: `Remove public reachability of ${path.exposed_resource.label}`, target_urn: path.exposed_resource.urn },
      { kind: "reduce_privilege", description: `Remove ${path.access_relation} from ${path.principal.label} on ${path.permission.label}`, target_urn: path.principal.urn },
    ],
    path,
  })),
});

export const ATTACK_GRAPH_FIXTURE_PATHS = [
  "platform/graph/attack-paths",
  "platform/graph/attack-paths/pivots",
  "platform/graph/attack-paths/explain",
] as const;

export const attackGraphFixtureFor = (path: string, tenantID: string, searchParams?: URLSearchParams) => {
  if (!(ATTACK_GRAPH_FIXTURE_PATHS as readonly string[]).includes(path)) return null;
  const tenant = searchParams?.get("tenant_id")?.trim() || tenantID;
  const pivots = pivotsFrom(searchParams);
  const accountID = searchParams?.get("account_id")?.trim() ?? "";
  const matching = syntheticPaths(tenant).filter((candidate) => pathMatches(candidate, pivots, accountID));
  const filters = { account_id: accountID || undefined, limit: Number(searchParams?.get("limit")) || 25, pivots };
  if (path.endsWith("/pivots")) return summarize(tenant, matching, filters);
  if (path.endsWith("/explain")) {
    if (!pivots.asset_urn && !pivots.principal_urn && !pivots.vulnerability_id) return null;
    return explain(tenant, matching, filters);
  }
  const result: AttackPathResult = {
    tenant_id: tenant,
    filters,
    counts: {
      paths: matching.length,
      exposed_resources: new Set(matching.map((candidate) => candidate.exposed_resource.urn)).size,
      privileged_principals: new Set(matching.map((candidate) => candidate.principal.urn)).size,
      cloud_accounts: new Set(matching.map((candidate) => candidate.cloud_account.urn)).size,
    },
    paths: matching,
    neighborhood_hint: matching[0]?.exposed_resource.urn,
    risk_model_version: modelVersion,
    truncated: false,
  };
  return result;
};
