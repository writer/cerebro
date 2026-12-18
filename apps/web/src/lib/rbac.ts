import type { CurrentUser } from "@/lib/identity";
import { normalizeProxyPath } from "@/lib/identity-write-stamp";

export type AuthorizationPermission =
  | "admin:read"
  | "agent:ask"
  | "cerebro:read"
  | "cerebro:write"
  | "identity:read"
  | "preferences:write"
  | "findings:write"
  | "grc:inventory:write"
  | "grc:policies:write"
  | "dashboards:write"
  | "connector-credentials:read"
  | "connector-credentials:write"
  | "connector-definitions:write"
  | "connectors:write"
  | "runtime-response:write"
  | "reports:run"
  | "knowledge:write"
  | "workflow:replay"
  | "sources:preview"
  | "source-runtimes:write"
  | "jobs:write"
  | "vulnerabilities:write"
  | "identity:admin";

const permissionOrder: AuthorizationPermission[] = [
  "identity:read",
  "agent:ask",
  "cerebro:read",
  "preferences:write",
  "cerebro:write",
  "findings:write",
  "grc:inventory:write",
  "grc:policies:write",
  "dashboards:write",
  "connector-credentials:read",
  "connector-credentials:write",
  "connector-definitions:write",
  "connectors:write",
  "runtime-response:write",
  "reports:run",
  "knowledge:write",
  "workflow:replay",
  "sources:preview",
  "source-runtimes:write",
  "jobs:write",
  "vulnerabilities:write",
  "identity:admin",
  "admin:read",
];

const allPermissions = permissionOrder;
const viewerPermissions: AuthorizationPermission[] = ["identity:read", "agent:ask", "cerebro:read", "preferences:write"];
const findingManagerPermissions: AuthorizationPermission[] = [
  ...viewerPermissions,
  "findings:write",
];
const grcReviewerPermissions: AuthorizationPermission[] = [
  ...viewerPermissions,
  "grc:inventory:write",
  "grc:policies:write",
  "dashboards:write",
];
const analystPermissions: AuthorizationPermission[] = [
  ...viewerPermissions,
  "findings:write",
];
const engineerPermissions: AuthorizationPermission[] = [
  ...analystPermissions,
  "connector-credentials:read",
  "connector-credentials:write",
  "connector-definitions:write",
  "connectors:write",
  "sources:preview",
  "source-runtimes:write",
  "vulnerabilities:write",
  "jobs:write",
  "runtime-response:write",
  "reports:run",
  "knowledge:write",
  "workflow:replay",
];
const compliancePermissions: AuthorizationPermission[] = [
  ...viewerPermissions,
  "grc:inventory:write",
  "grc:policies:write",
  "dashboards:write",
  "reports:run",
];

const rolePermissionBundles: Record<string, AuthorizationPermission[]> = {
  // Modern capability-oriented bundles. These are the names deployments map
  // claims to; the cerebro.* bundles below are kept as legacy aliases.
  viewer: viewerPermissions,
  analyst: analystPermissions,
  engineer: engineerPermissions,
  compliance: compliancePermissions,
  admin: allPermissions,
  // Legacy bundles, kept so existing claim mappings keep working.
  "cerebro.viewer": viewerPermissions,
  reader: viewerPermissions,
  read_only: viewerPermissions,
  "cerebro.analyst": [
    ...viewerPermissions,
    "findings:write",
    "grc:inventory:write",
    "grc:policies:write",
    "dashboards:write",
  ],
  editor: [
    ...viewerPermissions,
    "findings:write",
    "grc:inventory:write",
    "grc:policies:write",
    "dashboards:write",
  ],
  "cerebro.finding_manager": findingManagerPermissions,
  "cerebro.grc_reviewer": grcReviewerPermissions,
  "cerebro.connector_manager": [
    ...viewerPermissions,
    "connector-credentials:read",
    "connector-credentials:write",
    "connector-definitions:write",
    "connectors:write",
  ],
  "cerebro.responder": [
    ...viewerPermissions,
    "runtime-response:write",
  ],
  "cerebro.source_manager": [
    ...viewerPermissions,
    "reports:run",
    "sources:preview",
    "source-runtimes:write",
    "vulnerabilities:write",
  ],
  "cerebro.job_manager": [
    ...viewerPermissions,
    "jobs:write",
  ],
  "cerebro.admin": allPermissions,
  owner: allPermissions,
};

const canonicalRoleLabels: Record<string, string> = {
  "cerebro.viewer": "cerebro.viewer",
  viewer: "cerebro.viewer",
  reader: "cerebro.viewer",
  read_only: "cerebro.viewer",
  "cerebro.analyst": "cerebro.analyst",
  analyst: "cerebro.analyst",
  editor: "cerebro.analyst",
  "cerebro.finding_manager": "cerebro.finding_manager",
  "cerebro.grc_reviewer": "cerebro.grc_reviewer",
  "cerebro.connector_manager": "cerebro.connector_manager",
  "cerebro.responder": "cerebro.responder",
  "cerebro.source_manager": "cerebro.source_manager",
  "cerebro.job_manager": "cerebro.job_manager",
  "cerebro.admin": "cerebro.admin",
  admin: "cerebro.admin",
  owner: "cerebro.admin",
};

const explicitCerebroRoles = new Set([
  "cerebro.viewer",
  "cerebro.analyst",
  "cerebro.finding_manager",
  "cerebro.grc_reviewer",
  "cerebro.connector_manager",
  "cerebro.responder",
  "cerebro.source_manager",
  "cerebro.job_manager",
  "cerebro.admin",
]);

// Custom roles are defined per deployment in stack config
// (cerebro:webAuthzCustomRoles), rendered to CEREBRO_AUTHZ_CUSTOM_ROLES as
// JSON { role: [permission, ...] }. The server reads the env directly; the
// browser receives the same registry through /api/config and registers it
// here. Unknown permission names are dropped fail-safe: granting a name the
// product does not know is meaningless, not an escalation.
const CUSTOM_ROLES_ENV = "CEREBRO_AUTHZ_CUSTOM_ROLES";
const knownPermissions = new Set<string>(permissionOrder);
let registeredCustomRoleBundles: Record<string, AuthorizationPermission[]> = {};

const parseCustomRoleBundles = (raw: unknown): Record<string, AuthorizationPermission[]> => {
  if (typeof raw !== "string" || !raw.trim()) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {};
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
  const bundles: Record<string, AuthorizationPermission[]> = {};
  for (const [role, permissions] of Object.entries(parsed as Record<string, unknown>)) {
    const name = role.trim().toLowerCase();
    if (!name || !Array.isArray(permissions)) continue;
    const granted = permissions.filter(
      (permission): permission is AuthorizationPermission =>
        typeof permission === "string" && knownPermissions.has(permission),
    );
    if (granted.length > 0) bundles[name] = orderedPermissions(granted);
  }
  return bundles;
};

const envCustomRoleBundles = (): Record<string, AuthorizationPermission[]> => {
  if (typeof process === "undefined") return {};
  return parseCustomRoleBundles(process.env?.[CUSTOM_ROLES_ENV]);
};

const customRoleBundles = (): Record<string, AuthorizationPermission[]> => ({
  ...envCustomRoleBundles(),
  ...registeredCustomRoleBundles,
});

// The browser registers the deployment's custom roles from the public config
// payload; the server resolves them from the environment directly.
export const registerCustomAuthorizationRoleBundles = (raw: unknown) => {
  registeredCustomRoleBundles = parseCustomRoleBundles(raw);
};

export const customAuthorizationRoleCatalog = (): { permissions: AuthorizationPermission[]; role: string }[] =>
  Object.entries(customRoleBundles())
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([role, permissions]) => ({ permissions, role }));

const scopePermissionBundles: Record<string, AuthorizationPermission[]> = {
  "cerebro.cosmo.security.read": viewerPermissions,
  "cerebro.user_preferences.write": ["preferences:write"],
  "cerebro.finding_candidates.promote": ["findings:write"],
  "cerebro.findings.write": ["findings:write"],
  "cerebro.grc.inventory.write": ["grc:inventory:write"],
  "cerebro.grc.policy_lifecycle.write": ["grc:policies:write"],
  "cerebro.dashboards.write": ["dashboards:write"],
  "cerebro.connector_credentials.read": ["connector-credentials:read"],
  "cerebro.connector_credentials.write": ["connector-credentials:write"],
  "cerebro.runtime_response.write": ["runtime-response:write"],
  "cerebro.reports.run": ["reports:run"],
  "cerebro.knowledge.write": ["knowledge:write"],
  "cerebro.workflow.replay": ["workflow:replay"],
  "cerebro.sources.preview": ["sources:preview"],
  "cerebro.connector_definitions.write": ["connector-definitions:write"],
  "cerebro.connectors.write": ["connectors:write"],
  "cerebro.jobs.write": ["jobs:write"],
  "cerebro.source_runtimes.write": ["source-runtimes:write"],
  "cerebro.vulnerabilities.write": ["vulnerabilities:write"],
};

const directPermissionScopes = new Set<AuthorizationPermission>(permissionOrder);

// Connect unary graph reads arrive as POST but only read, so they must not require write permission.
const ORGANIZATIONAL_GRAPH_SERVICE = "cerebro.graph.v1.OrganizationalGraphService";

const readOnlyPostPaths = new Set([
  "grc/control-packets",
  "grc/control-packets/export",
  "grc/control-packs",
  "grc/control-packs/preview",
  "finding-rules/validate",
  "finding-rules/test",
  `${ORGANIZATIONAL_GRAPH_SERVICE}/ListCloudAttackPaths`,
  `${ORGANIZATIONAL_GRAPH_SERVICE}/ListCrownJewelPaths`,
  `${ORGANIZATIONAL_GRAPH_SERVICE}/ListEffectiveAccessPaths`,
  `${ORGANIZATIONAL_GRAPH_SERVICE}/ListPersonAccessPaths`,
]);

const cleanList = (values: string[] | undefined) =>
  Array.from(new Set((values ?? []).map((value) => value.trim().toLowerCase()).filter(Boolean)));

const orderedPermissions = (values: Iterable<AuthorizationPermission>) => {
  const actual = new Set(values);
  return permissionOrder.filter((permission) => actual.has(permission));
};

const hasPermissionScope = (scope: string): scope is AuthorizationPermission =>
  directPermissionScopes.has(scope as AuthorizationPermission);

export type RoleClaimSource = "groups" | "roles" | "scopes";

export type RoleClaimMapping = {
  claim: RoleClaimSource;
  value: string;
  roles: string[];
};

const roleClaimSources: RoleClaimSource[] = ["groups", "roles", "scopes"];

const asRoleList = (value: unknown): string[] => {
  const raw = Array.isArray(value) ? value : typeof value === "string" ? value.split(",") : [];
  const roles: string[] = [];
  for (const entry of raw) {
    const role = String(entry).trim().toLowerCase();
    if (role && Object.hasOwn(rolePermissionBundles, role) && !roles.includes(role)) {
      roles.push(role);
    }
  }
  return roles;
};

/** Parse claim-to-role mappings; an unparseable value grants nothing rather than everything. */
export const parseRoleClaimMappings = (raw: string | undefined | null): RoleClaimMapping[] => {
  const text = (raw ?? "").trim();
  if (!text) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return [];

  const mappings: RoleClaimMapping[] = [];
  for (const claim of roleClaimSources) {
    const section = (parsed as Record<string, unknown>)[claim];
    if (!section || typeof section !== "object" || Array.isArray(section)) continue;
    for (const [value, roleValue] of Object.entries(section as Record<string, unknown>)) {
      const normalized = value.trim().toLowerCase();
      const roles = asRoleList(roleValue);
      if (!normalized || roles.length === 0) continue;
      mappings.push({ claim, value: normalized, roles });
    }
  }
  return mappings;
};

/** Lowercased role names that map to a built-in permission bundle; unknown names are dropped. */
export const knownAuthorizationRoles = (roles: Iterable<string>): string[] => {
  const known: string[] = [];
  for (const entry of roles) {
    const role = String(entry).trim().toLowerCase();
    if (role && Object.hasOwn(rolePermissionBundles, role) && !known.includes(role)) known.push(role);
  }
  return known;
};

export const roleClaimMappings = (): RoleClaimMapping[] =>
  parseRoleClaimMappings(process.env.CEREBRO_AUTHZ_ROLE_CLAIM_MAPPINGS);

/**
 * Roles a user earns from mapped claim values, on top of any role claim they already carry. SSO sessions are
 * excluded: their roles come only from the signing-in connection's own role mappings.
 */
export const rolesFromClaimMappings = (
  user: CurrentUser | null | undefined,
  mappings: RoleClaimMapping[] = roleClaimMappings(),
): string[] => {
  if (mappings.length === 0 || user?.source === "sso-session") return [];
  const claimValues: Record<RoleClaimSource, string[]> = {
    groups: cleanList(user?.entitlements?.groups),
    roles: cleanList(user?.entitlements?.roles),
    scopes: cleanList(user?.entitlements?.scopes),
  };
  const roles: string[] = [];
  for (const mapping of mappings) {
    if (!claimValues[mapping.claim].includes(mapping.value)) continue;
    for (const role of mapping.roles) {
      if (!roles.includes(role)) roles.push(role);
    }
  }
  return roles;
};

export const authorizationPermissionCatalog = (): AuthorizationPermission[] => [...permissionOrder];

// Mirrors the role table in docs/reference/auth-tenancy.md.
const roleDescriptions: Record<string, string> = {
  "cerebro.admin": "Every Cerebro permission, including this admin console.",
  "cerebro.analyst":
    "Viewer access plus finding promotion, finding lifecycle writes, GRC inventory and policy writes, and dashboards.",
  "cerebro.connector_manager":
    "Viewer access plus connector credential, definition, and connection writes.",
  "cerebro.finding_manager": "Viewer access plus finding promotion and finding lifecycle writes.",
  "cerebro.grc_reviewer": "Viewer access plus GRC inventory writes, policy writes, and dashboards.",
  "cerebro.job_manager": "Viewer access plus platform job writes.",
  "cerebro.responder":
    "Viewer access plus runtime response writes: running a response action and revoking a blocklist entry.",
  "cerebro.source_manager": "Viewer access plus report runs, source previews, and source runtime writes.",
  "cerebro.viewer": "Read-only Cerebro routes, asking questions, and saving personal preferences.",
  viewer: "Read-only access: dashboards, inventory, findings, vulnerabilities, and compliance.",
  analyst: "Investigate and triage: everything viewer plus finding triage and lifecycle writes.",
  engineer: "Configure and operate: everything analyst plus integrations, vulnerability feeds, responses, jobs, and schedules.",
  compliance: "Audit and attest: GRC inventory and policy writes, dashboards, and report runs.",
};

export const authorizationRoleCatalog = (): {
  description: string;
  permissions: AuthorizationPermission[];
  role: string;
}[] =>
  Array.from(explicitCerebroRoles)
    .sort()
    .map((role) => ({
      description: roleDescriptions[role] ?? "",
      permissions: orderedPermissions(rolePermissionBundles[role] ?? []),
      role,
    }));

export const effectiveAuthorizationPermissionsForUser = (
  user: CurrentUser | null | undefined,
): AuthorizationPermission[] => {
  const permissions = new Set<AuthorizationPermission>();
  const mappedRoles = rolesFromClaimMappings(user);
  const bundles = { ...rolePermissionBundles, ...customRoleBundles() };
  for (const role of [...cleanList(user?.entitlements?.roles), ...mappedRoles]) {
    const rolePermissions = Object.hasOwn(bundles, role)
      ? bundles[role]
      : undefined;
    for (const permission of Array.isArray(rolePermissions) ? rolePermissions : []) {
      permissions.add(permission);
    }
  }
  for (const scope of cleanList(user?.entitlements?.scopes)) {
    if (hasPermissionScope(scope)) {
      permissions.add(scope);
    }
    const scopePermissions = Object.hasOwn(scopePermissionBundles, scope)
      ? scopePermissionBundles[scope]
      : undefined;
    for (const permission of Array.isArray(scopePermissions) ? scopePermissions : []) {
      permissions.add(permission);
    }
  }
  return orderedPermissions(permissions);
};

const humanizeRoleName = (role: string) =>
  role
    .split(/[-_]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");

export const authorizationRoleLabelsForUser = (user: CurrentUser | null | undefined) =>
  Array.from(
    new Set(
      cleanList(user?.entitlements?.roles).flatMap((role) => {
        if (Object.hasOwn(canonicalRoleLabels, role)) return [canonicalRoleLabels[role]];
        if (Object.hasOwn(customRoleBundles(), role)) return [humanizeRoleName(role)];
        return [];
      }),
    ),
  );

export const hasExplicitCerebroRoleOrScope = (user: CurrentUser | null | undefined) =>
  cleanList(user?.entitlements?.roles).some(
    (role) => explicitCerebroRoles.has(role) || Object.hasOwn(customRoleBundles(), role),
  ) ||
  cleanList(user?.entitlements?.scopes).some((scope) =>
    hasPermissionScope(scope) || Object.hasOwn(scopePermissionBundles, scope));

export const userHasAuthorizationPermission = (
  user: CurrentUser | null | undefined,
  permission: AuthorizationPermission,
) => effectiveAuthorizationPermissionsForUser(user).includes(permission);

export const permissionForCerebroProxyRequest = (
  method: string,
  path: string,
): AuthorizationPermission => {
  const normalizedMethod = method.trim().toUpperCase();
  const normalizedPath = normalizeProxyPath(path);

  if (normalizedMethod === "GET") {
    if (matchesConnectorCredentialPath(normalizedPath)) return "connector-credentials:read";
    if (normalizedPath.startsWith("sources/")) return "sources:preview";
    return "cerebro:read";
  }

  if (normalizedMethod === "PATCH") {
    if (normalizedPath.startsWith("grc/dashboards/")) return "dashboards:write";
    if (normalizedPath.startsWith("vulnerabilities/profiles/")) return "vulnerabilities:write";
    if (normalizedPath.startsWith("grc/inventory/")) return "grc:inventory:write";
    if (normalizedPath.startsWith("grc/policy-lifecycle/")) return "grc:policies:write";
    if (matchesSourceRuntimeItemPath(normalizedPath)) return "source-runtimes:write";
    return "cerebro:write";
  }

  if (normalizedMethod === "PUT") {
    if (normalizedPath === "user/preferences") return "preferences:write";
    if (normalizedPath.startsWith("connector-definitions/")) return "connector-definitions:write";
    if (normalizedPath.startsWith("source-runtimes/")) return "source-runtimes:write";
    if (matchesFindingLifecyclePath(normalizedPath)) return "findings:write";
    if (normalizedPath.startsWith("finding-rules/custom/")) return "findings:write";
    if (normalizedPath === "grc/framework-settings") return "grc:inventory:write";
    return "cerebro:write";
  }

  if (normalizedMethod === "DELETE") {
    if (normalizedPath.startsWith("grc/dashboards/")) return "dashboards:write";
    if (normalizedPath.startsWith("vulnerabilities/profiles/")) return "vulnerabilities:write";
    if (normalizedPath.startsWith("finding-rules/custom/")) return "findings:write";
    if (matchesSourceRuntimeItemPath(normalizedPath)) return "source-runtimes:write";
    return "cerebro:write";
  }

  if (normalizedMethod !== "POST") {
    return "cerebro:write";
  }

  if (normalizedPath === "grc/ask") return "agent:ask";
  if (normalizedPath === "vulnerabilities/preview" || normalizedPath.startsWith("vulnerabilities/profiles")) return "vulnerabilities:write";
  if (normalizedPath === "grc/dashboards") return "dashboards:write";
  if (normalizedPath.startsWith("grc/dashboards/") && normalizedPath.endsWith("/clone")) return "dashboards:write";
  if (normalizedPath === "grc/findings/triage") return "findings:write";
  if (normalizedPath === "grc/questionnaire-runs") return "grc:inventory:write";
  if (normalizedPath.startsWith("grc/questionnaire-runs/") && (
    normalizedPath.endsWith("/process") ||
    normalizedPath.endsWith("/assignments") ||
    normalizedPath.endsWith("/questions") ||
    normalizedPath.endsWith("/vendor-link") ||
    normalizedPath.endsWith("/decisions") ||
    normalizedPath.endsWith("/comments")
  )) return "grc:inventory:write";
  if (normalizedPath === "grc/vendors") return "grc:inventory:write";
  if (normalizedPath.startsWith("grc/vendor-discoveries/") && normalizedPath.endsWith("/decision")) return "grc:inventory:write";
  if (normalizedPath === "grc/policy-lifecycle/actions") return "grc:policies:write";
  if (normalizedPath === "grc/policy-lifecycle/uploads") return "grc:policies:write";
  if (normalizedPath.startsWith("grc/policy-lifecycle/uploads/") && normalizedPath.endsWith("/replay")) return "grc:policies:write";
  if (normalizedPath === "grc/vendors/uploads") return "grc:inventory:write";
  if (normalizedPath.startsWith("grc/vendors/uploads/") && normalizedPath.endsWith("/replay")) return "grc:inventory:write";
  if (readOnlyPostPaths.has(normalizedPath)) return "cerebro:read";
  if (normalizedPath.startsWith("grc/control-packs/")) return "cerebro:read";
  if (matchesReportRunPath(normalizedPath)) return "reports:run";
  if (matchesKnowledgeWritePath(normalizedPath)) return "knowledge:write";
  if (normalizedPath === "platform/workflow/replay") return "workflow:replay";
  if (matchesConnectorCredentialWritePath(normalizedPath)) return "connector-credentials:write";
  if (matchesConnectorDefinitionWritePath(normalizedPath)) return "connector-definitions:write";
  if (matchesConnectorWritePath(normalizedPath)) return "connectors:write";
  if (matchesFindingLifecyclePath(normalizedPath) || matchesFindingCandidatePath(normalizedPath)) return "findings:write";
  if (normalizedPath.startsWith("grc/inventory/")) return "grc:inventory:write";
  if (matchesRuntimeResponseWritePath(normalizedPath)) return "runtime-response:write";
  if (matchesJobWritePath(normalizedPath)) return "jobs:write";
  if (matchesSourceRuntimeWritePath(normalizedPath)) return "source-runtimes:write";
  return "cerebro:write";
};

const matchesReportRunPath = (path: string) =>
  path.startsWith("reports/") && path.endsWith("/runs");

const matchesKnowledgeWritePath = (path: string) =>
  path === "platform/knowledge/decisions" ||
  path === "platform/knowledge/actions" ||
  path === "platform/knowledge/actions/recommendation" ||
  path === "platform/knowledge/outcomes";

const matchesConnectorCredentialPath = (path: string) =>
  path.startsWith("connectors/") && (path.endsWith("/credentials") || path.includes("/credentials/"));

const matchesConnectorCredentialWritePath = (path: string) =>
  path.startsWith("connectors/") && (
    path.endsWith("/credentials") ||
    path.endsWith("/rotate") ||
    path.endsWith("/revoke")
  );

const matchesConnectorDefinitionWritePath = (path: string) =>
  path === "connector-definitions" ||
  path === "connector-definitions/plan" ||
  path === "connector-definitions/preview" ||
  path === "connector-definitions/validate" ||
  (path.startsWith("connector-definitions/") && path.endsWith("/promote"));

const matchesConnectorWritePath = (path: string) =>
  path.startsWith("connectors/") && (path.endsWith("/preflight") || path.endsWith("/connections") || path.endsWith("/deposits"));

const matchesFindingLifecyclePath = (path: string) =>
  path.startsWith("findings/") && (
    path.endsWith("/resolve") ||
    path.endsWith("/suppress") ||
    path.endsWith("/assign") ||
    path.endsWith("/due") ||
    path.endsWith("/notes") ||
    path.endsWith("/tickets") ||
    path.endsWith("/external-refs")
  );

const matchesFindingCandidatePath = (path: string) =>
  path.startsWith("finding-candidates/") && (path.endsWith("/promote") || path.endsWith("/reject"));

const matchesRuntimeResponseWritePath = (path: string) =>
  path === "platform/runtime-response/actions" ||
  (path.startsWith("platform/runtime-response/blocklist/") && path.endsWith("/revoke"));

const matchesJobWritePath = (path: string) =>
  path === "platform/jobs" ||
  (path.startsWith("platform/jobs/") && path.endsWith("/cancel"));

const matchesSourceRuntimeItemPath = (path: string) =>
  /^source-runtimes\/[^/]+$/.test(path) && path !== "source-runtimes/health";

const matchesSourceRuntimeWritePath = (path: string) =>
  path.startsWith("source-runtimes/") && (
    path.endsWith("/sync") ||
    path.endsWith("/claims") ||
    path.endsWith("/graph-ingest-runs") ||
    path.endsWith("/finding-candidates/evaluate") ||
    path.endsWith("/finding-rules/evaluate") ||
    path.endsWith("/findings/evaluate")
  );
