import type { GRCInventoryAsset, GRCInventoryFacetName, GRCInventoryFacetsResponse, GRCInventoryVulnerabilitySummary } from "@/lib/grc";
import { inventoryAttr } from "@/lib/inventory-review";
import { inventoryRequestSurface } from "@/lib/inventory-surface";

export type InventoryListFilters = {
  surface: string;
  provider?: string;
  account?: string;
  region?: string;
  resourceType?: string;
  provenance?: string;
  vulnerable?: boolean;
  minSeverity?: string;
  cve?: string;
  packageQuery?: string;
};

export const INVENTORY_PROVENANCE_OPTIONS = [
  { value: "gitops", label: "GitOps" },
  { value: "iac_unattributed", label: "IaC (unattributed)" },
  { value: "manual", label: "Manual" },
  { value: "unknown", label: "Unknown" },
] as const;

export const INVENTORY_SEVERITY_OPTIONS = [
  { value: "critical", label: "Critical" },
  { value: "high", label: "High or above" },
  { value: "medium", label: "Medium or above" },
  { value: "low", label: "Low or above" },
] as const;

const severityRank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };

export const inventorySeverityRank = (severity?: string) => severityRank[(severity ?? "").trim().toLowerCase()] ?? 0;

// Package searches go to the purl anchor when the value is a package URL and
// to the exact-name anchor otherwise; the API does not accept both forms in
// one parameter.
export const inventoryPackageParams = (value?: string): { package?: string; purl?: string } => {
  const trimmed = value?.trim() ?? "";
  if (!trimmed) return {};
  return trimmed.toLowerCase().startsWith("pkg:") ? { purl: trimmed } : { package: trimmed };
};

const csvValue = (value?: string) => (value ?? "").split(",").map((item) => item.trim()).filter(Boolean).join(",");

// The filter params always carry an explicit surface so the server's
// omitted-surface default (all records) never applies to the UI.
export const inventoryFilterParams = (filters: InventoryListFilters): Record<string, string> => {
  const params: Record<string, string> = {
    surface: inventoryRequestSurface(filters.surface),
    provider: csvValue(filters.provider),
    account: csvValue(filters.account),
    region: csvValue(filters.region),
    resource_type: csvValue(filters.resourceType),
    provenance: csvValue(filters.provenance),
    vulnerable: filters.vulnerable ? "true" : "",
    min_severity: inventorySeverityRank(filters.minSeverity) > 0 ? (filters.minSeverity ?? "").trim().toLowerCase() : "",
    cve: filters.cve?.trim() ?? "",
    ...inventoryPackageParams(filters.packageQuery),
  };
  return Object.fromEntries(Object.entries(params).filter(([, value]) => value !== ""));
};

export const inventoryAssetListParams = (filters: InventoryListFilters): Record<string, string> => ({
  ...inventoryFilterParams(filters),
  include: "vulnerabilities",
});

export const inventoryCanonicalFilterCount = (filters: InventoryListFilters): number => [
  filters.provider,
  filters.account,
  filters.region,
  filters.resourceType,
  filters.provenance,
  filters.minSeverity,
  filters.cve,
  filters.packageQuery,
  filters.vulnerable ? "true" : "",
].filter((value) => value?.trim()).length;

export type InventoryFacetOption = { value: string; count: number };

// "unknown" is a facet bucket for records without the field, not a value the
// API can filter on, except for provenance where it is a real class.
export const inventoryFacetOptions = (response: GRCInventoryFacetsResponse | null | undefined, name: GRCInventoryFacetName): InventoryFacetOption[] =>
  (response?.facets?.[name] ?? []).filter((item) => item.value && (name === "provenance" || item.value !== "unknown"));

export const inventoryProviderLabel = (asset: GRCInventoryAsset) =>
  asset.provider || inventoryAttr(asset, "provider", "source_system") || asset.source_id || asset.entity_type.split(".")[0] || "source";

export const inventoryAccountRegionLabel = (asset: GRCInventoryAsset) => {
  const account = asset.account || inventoryAttr(asset, "account_id", "project_id", "org", "owner_login");
  const region = asset.region || inventoryAttr(asset, "region", "zone", "location");
  if (account && region) return `${account} / ${region}`;
  return account || region || "Not set";
};

export const inventoryResourceTypeLabel = (asset: GRCInventoryAsset) =>
  asset.resource_type || inventoryAttr(asset, "resource_type", "asset_type") || asset.entity_type;

export const inventoryProvenanceLabel = (asset: GRCInventoryAsset) => {
  const provenance = asset.provenance;
  if (!provenance?.class) return "Unknown";
  const label = INVENTORY_PROVENANCE_OPTIONS.find((option) => option.value === provenance.class)?.label ?? provenance.class;
  const detail = provenance.tool || provenance.stack || provenance.repository;
  return detail ? `${label} (${detail})` : label;
};

export type InventoryVulnerabilityDisplay = {
  label: string;
  severity: string;
  detail: string;
  vulnerable: boolean;
};

export const inventoryVulnerabilityDisplay = (summary?: GRCInventoryVulnerabilitySummary): InventoryVulnerabilityDisplay => {
  if (!summary) return { label: "Not loaded", severity: "", detail: "", vulnerable: false };
  const cves = (summary.top_cves ?? []).slice(0, 3).join(", ");
  if (summary.count > 0) {
    const severity = (summary.max_severity ?? "").toLowerCase();
    const exploited = summary.known_exploited ? `${summary.known_exploited} known exploited` : "";
    return {
      label: `${summary.count.toLocaleString()} open${summary.partial ? "+" : ""}`,
      severity: severity && severity !== "unknown" ? severity : "",
      detail: [exploited, cves].filter(Boolean).join(" · "),
      vulnerable: true,
    };
  }
  if (summary.partial) return { label: "Not fully checked", severity: "", detail: cves, vulnerable: false };
  return { label: "None", severity: "", detail: "", vulnerable: false };
};
