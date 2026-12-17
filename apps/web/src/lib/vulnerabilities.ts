import { grcPath } from "@/lib/grc-client";

export const VULNERABILITY_SEVERITIES = ["critical", "high", "medium", "low", "info", "unknown"] as const;
export const VULNERABILITY_STATUSES = ["open", "in_progress", "suppressed", "not_affected", "fixed"] as const;
export const VULNERABILITY_PAGE_LIMIT = 50;

export type VulnerabilityVendorScore = { name: string; score: number };

export type VulnerabilityRemediation = {
  guidance?: string;
  fix_available?: boolean;
  fix_reference?: string;
  effort?: string;
};

export type VulnerabilityCloudContext = {
  provider?: string;
  account_id?: string;
  account_name?: string;
  region?: string;
  service?: string;
  resource_type?: string;
  resource_id?: string;
};

export type VulnerabilityNetworkContext = {
  host?: string;
  ip?: string;
  port?: number;
  protocol?: string;
  service?: string;
  url?: string;
  method?: string;
};

export type VulnerabilityCodeLocation = {
  file: string;
  start_line?: number;
  end_line?: number;
  label?: string;
};

export type VulnerabilityCodeContext = {
  repository?: string;
  branch?: string;
  commit?: string;
  file?: string;
  start_line?: number;
  end_line?: number;
  locations?: VulnerabilityCodeLocation[];
};

export type VulnerabilityComplianceMapping = {
  framework: string;
  controls?: string[];
};

export type VulnerabilityEvidence = {
  detail?: string;
  analysis?: string;
  extracted?: string[];
  request?: string;
  response?: string;
  reproduction?: string;
};

export type VulnerabilityObservation = {
  id: string;
  profile_id: string;
  source_id: string;
  scanner?: string;
  source_record_id: string;
  correlation_key: string;
  format: string;
  title: string;
  description?: string;
  class: string;
  primary_vulnerability_id?: string;
  vulnerability_ids?: string[];
  cwes?: string[];
  severity: string;
  source_severity?: string;
  cvss_score?: number;
  cvss_vector?: string;
  status: string;
  source_status?: string;
  asset: { type?: string; identifier?: string; name?: string; image_digest?: string };
  package?: { ecosystem?: string; name?: string; version?: string; fixed_version?: string; purl?: string };
  location?: string;
  references?: string[];
  attributes?: Record<string, string>;
  first_seen_at?: string;
  last_seen_at?: string;
  observed_at: string;
  ingested_at: string;
  resolved_at?: string;
  resolution?: string;
  check_id?: string;
  check_name?: string;
  source_url?: string;
  scan_id?: string;
  impact?: string;
  tags?: string[];
  exploit_available?: boolean;
  vendor_score?: VulnerabilityVendorScore;
  remediation?: VulnerabilityRemediation;
  cloud?: VulnerabilityCloudContext;
  network?: VulnerabilityNetworkContext;
  code?: VulnerabilityCodeContext;
  compliance?: VulnerabilityComplianceMapping[];
  status_note?: string;
  suppressed_until?: string;
  source_updated_at?: string;
  // Present only on the single-observation read.
  evidence?: VulnerabilityEvidence;
  source_record?: Record<string, unknown>;
};

export type VulnerabilityObservationDetail = { observation: VulnerabilityObservation };
export type VulnerabilityObservationPage = {
  observations: VulnerabilityObservation[];
  next_cursor?: string;
};

export type VulnerabilitySourceSummary = {
  source_id: string;
  total: number;
  open: number;
  by_severity: Record<string, number>;
  last_ingest_at?: string;
};

export type VulnerabilitySummary = {
  total: number;
  open: number;
  distinct_open_vulnerabilities: number;
  multi_source_open: number;
  oldest_open_seen_at?: string;
  by_severity: Record<string, number>;
  by_class: Record<string, number>;
  by_status: Record<string, number>;
  by_scanner?: Record<string, number>;
  by_source: VulnerabilitySourceSummary[];
  profiles: number;
  profiles_needing_attention: number;
};

export type VulnerabilityFieldInference = {
  path: string;
  confidence: number;
  coverage: number;
  reason: string;
};

export type VulnerabilityInferenceReport = {
  detected_format: string;
  records_path: string;
  sample_size: number;
  fields: Record<string, VulnerabilityFieldInference>;
  confidence: number;
  ready_to_activate: boolean;
  unmapped_paths?: string[];
  warnings?: string[];
};

export type VulnerabilityProfile = {
  tenant_id: string;
  id: string;
  source_id: string;
  display_name: string;
  description?: string;
  format: string;
  enabled: boolean;
  mapping_version: number;
  mapping_activated_by?: string;
  mapping_activated_at?: string;
  draft_mapping?: { mapping: unknown; report: VulnerabilityInferenceReport };
  draft_created_at?: string;
  transports: string[];
  pull_kind?: string;
  pull_interval_seconds?: number;
  next_pull_at?: string;
  last_ingest_at?: string;
  last_status?: string;
  last_error?: string;
};

export type VulnerabilityTriState = "" | "true" | "false";

export type VulnerabilityFilters = {
  tenantID: string;
  sourceID: string;
  severity: string;
  status: string;
  query: string;
  cursor?: string;
  scanners?: string[];
  assetTypes?: string[];
  checkID?: string;
  cloudProvider?: string;
  cloudAccountID?: string;
  cloudRegion?: string;
  host?: string;
  repository?: string;
  exploitAvailable?: VulnerabilityTriState;
  fixAvailable?: VulnerabilityTriState;
};

const uniqueTrimmed = (values: string[] | undefined) =>
  Array.from(new Set((values ?? []).map((value) => value.trim()).filter(Boolean)));

// Omitted filters must stay omitted: the API treats a missing parameter as
// "no filter", while an empty or malformed one may narrow or reject the query.
export const vulnerabilityObservationsPath = (filters: VulnerabilityFilters) => {
  const query = new URLSearchParams();
  const set = (key: string, value: string | number | undefined) => {
    const normalized = value === undefined ? "" : String(value).trim();
    if (normalized) query.append(key, normalized);
  };
  set("tenant_id", filters.tenantID);
  set("source_id", filters.sourceID);
  set("severity", filters.severity);
  set("status", filters.status);
  uniqueTrimmed(filters.scanners).forEach((scanner) => query.append("scanner", scanner));
  uniqueTrimmed(filters.assetTypes).forEach((assetType) => query.append("asset_type", assetType));
  set("check_id", filters.checkID);
  set("cloud_provider", filters.cloudProvider);
  set("cloud_account_id", filters.cloudAccountID);
  set("cloud_region", filters.cloudRegion);
  set("host", filters.host);
  set("repository", filters.repository);
  set("exploit_available", parseTriState(filters.exploitAvailable));
  set("fix_available", parseTriState(filters.fixAvailable));
  set("q", filters.query);
  set("cursor", filters.cursor);
  set("limit", VULNERABILITY_PAGE_LIMIT);
  const queryString = query.toString();
  return queryString ? `/vulnerabilities?${queryString}` : "/vulnerabilities";
};

export const vulnerabilityObservationPath = (observationID: string, tenantID: string) =>
  grcPath(`/vulnerabilities/observations/${encodeURIComponent(observationID)}`, { tenant_id: tenantID });

export const parseTriState = (value: string | undefined): VulnerabilityTriState =>
  value === "true" || value === "false" ? value : "";

// Multi-value page filters are kept as one comma-separated URL parameter so
// they round-trip through the shared single-value query-param hook.
export const parseListParam = (value: string | undefined) => uniqueTrimmed((value ?? "").split(","));

export const serializeListParam = (values: string[]) => uniqueTrimmed(values).join(",");
export const vulnerabilityProfilePath = (profileID: string, action: "sync" | "mapping/activate", tenantID: string) =>
  grcPath(`/vulnerabilities/profiles/${encodeURIComponent(profileID)}/${action}`, { tenant_id: tenantID });

// Profiles with a reviewable draft or a failing delivery need an operator
// before their records flow into the dashboard.
export const profileNeedsAttention = (profile: VulnerabilityProfile) =>
  Boolean(profile.draft_mapping) || profile.last_status === "failed" || profile.last_status === "drift" || profile.last_status === "pending_mapping";

export const percentLabel = (value: number | undefined) =>
  `${Math.round(Math.max(0, Math.min(1, value ?? 0)) * 100)}%`;

export const observationAssetLabel = (observation: VulnerabilityObservation) =>
  observation.asset.name || observation.asset.identifier || observation.location || "Unknown asset";

export const observationPackageLabel = (observation: VulnerabilityObservation) => {
  const pkg = observation.package;
  if (!pkg?.name) return "";
  const version = pkg.version ? `@${pkg.version}` : "";
  const fixed = pkg.fixed_version ? ` (fix ${pkg.fixed_version})` : "";
  return `${pkg.name}${version}${fixed}`;
};

export const severityCount = (counts: Record<string, number> | undefined, severity: string) => counts?.[severity] ?? 0;

export const sortedDraftFields = (report: VulnerabilityInferenceReport) =>
  Object.entries(report.fields ?? {}).sort(([left], [right]) => left.localeCompare(right));

export const isPresent = (value: unknown): boolean => {
  if (value === undefined || value === null) return false;
  if (typeof value === "string") return value.trim() !== "";
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === "object") return Object.values(value as Record<string, unknown>).some(isPresent);
  return true;
};

export const cloudAccountLabel = (cloud: VulnerabilityCloudContext | undefined) => {
  const name = cloud?.account_name?.trim() ?? "";
  const id = cloud?.account_id?.trim() ?? "";
  if (name && id && name !== id) return `${name} (${id})`;
  return name || id;
};

export const networkEndpointLabel = (network: VulnerabilityNetworkContext | undefined) => {
  const host = network?.host?.trim() || network?.ip?.trim() || "";
  if (!host) return network?.url?.trim() ?? "";
  const port = network?.port ? `:${network.port}` : "";
  const protocol = network?.protocol?.trim() ? `/${network.protocol.trim()}` : "";
  return `${host}${port}${protocol}`;
};

export const codeLineLabel = (file: string | undefined, startLine?: number, endLine?: number) => {
  const name = file?.trim() ?? "";
  if (!name) return "";
  if (!startLine) return name;
  return endLine && endLine > startLine ? `${name}:${startLine}-${endLine}` : `${name}:${startLine}`;
};

// One compact line describing where the observation lives, preferring the
// most specific structured context the scanner reported.
export const observationContextLine = (observation: VulnerabilityObservation) => {
  const { cloud, code, network } = observation;
  if (cloud && (cloud.provider || cloud.account_id || cloud.account_name || cloud.region)) {
    return [cloud.provider?.trim(), cloudAccountLabel(cloud), cloud.region?.trim()].filter(Boolean).join(" · ");
  }
  const endpoint = networkEndpointLabel(network);
  if (endpoint) return endpoint;
  if (code && (code.repository || code.file)) {
    return [code.repository?.trim(), codeLineLabel(code.file, code.start_line)].filter(Boolean).join(" · ");
  }
  return observation.location?.trim() ?? "";
};

// Scanner-supplied URLs are untrusted; only plain web links are rendered as
// anchors so javascript:, data:, and similar schemes never become clickable.
export const safeExternalURL = (value: string | undefined) => {
  const trimmed = value?.trim();
  if (!trimmed) return null;
  try {
    const url = new URL(trimmed);
    return url.protocol === "http:" || url.protocol === "https:" ? url.href : null;
  } catch {
    return null;
  }
};

export const scannerOptions = (byScanner: Record<string, number> | undefined, selected: string[]) =>
  Array.from(new Set([...Object.keys(byScanner ?? {}), ...selected].map((value) => value.trim()).filter(Boolean)))
    .sort((left, right) => left.localeCompare(right));
