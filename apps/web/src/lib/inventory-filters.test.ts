import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import type { GRCInventoryAsset, GRCInventoryFacetsResponse } from "./grc";
import {
  inventoryAccountRegionLabel,
  inventoryAssetListParams,
  inventoryCanonicalFilterCount,
  inventoryFacetOptions,
  inventoryFilterParams,
  inventoryPackageParams,
  inventoryProvenanceLabel,
  inventoryProviderLabel,
  inventoryResourceTypeLabel,
  inventoryVulnerabilityDisplay,
} from "./inventory-filters";

const asset = (overrides: Partial<GRCInventoryAsset> = {}): GRCInventoryAsset => ({
  urn: "urn:cerebro:demo-tenant:aws.ec2.instance:i-0abc",
  entity_type: "aws.ec2.instance",
  label: "build-runner",
  ...overrides,
});

describe("inventory filter params", () => {
  it("always sends an explicit asset surface and omits unset filters", () => {
    expect(inventoryFilterParams({ surface: "" })).toEqual({ surface: "asset" });
    expect(inventoryFilterParams({ surface: "   " })).toEqual({ surface: "asset" });
    expect(inventoryFilterParams({ surface: "all" })).toEqual({ surface: "all" });
  });

  it("asks the list for vulnerability summaries explicitly", () => {
    expect(inventoryAssetListParams({ surface: "" })).toEqual({ surface: "asset", include: "vulnerabilities" });
  });

  it("maps canonical, vulnerability, and package filters to API parameters", () => {
    expect(inventoryFilterParams({
      surface: "",
      provider: " aws ",
      account: "demo-account",
      region: "us-east-1, us-west-2 ,",
      resourceType: "ec2.instance",
      provenance: "gitops",
      vulnerable: true,
      minSeverity: "HIGH",
      cve: " CVE-2099-0001 ",
      packageQuery: "demo-http",
    })).toEqual({
      surface: "asset",
      provider: "aws",
      account: "demo-account",
      region: "us-east-1,us-west-2",
      resource_type: "ec2.instance",
      provenance: "gitops",
      vulnerable: "true",
      min_severity: "high",
      cve: "CVE-2099-0001",
      package: "demo-http",
    });
  });

  it("drops severities the API would reject", () => {
    expect(inventoryFilterParams({ surface: "", minSeverity: "unknown" })).toEqual({ surface: "asset" });
    expect(inventoryFilterParams({ surface: "", vulnerable: false })).toEqual({ surface: "asset" });
  });

  it("routes package URLs to the purl parameter", () => {
    expect(inventoryPackageParams("pkg:npm/demo-http@1.2.3")).toEqual({ purl: "pkg:npm/demo-http@1.2.3" });
    expect(inventoryPackageParams("PKG:pypi/demo-yaml")).toEqual({ purl: "PKG:pypi/demo-yaml" });
    expect(inventoryPackageParams("demo-http")).toEqual({ package: "demo-http" });
    expect(inventoryPackageParams("  ")).toEqual({});
  });

  it("counts only the canonical filters an operator applied", () => {
    expect(inventoryCanonicalFilterCount({ surface: "" })).toBe(0);
    expect(inventoryCanonicalFilterCount({ surface: "", provider: "aws", vulnerable: true, packageQuery: " " })).toBe(2);
  });
});

describe("inventory facet options", () => {
  const response: GRCInventoryFacetsResponse = {
    total: 3,
    scanned: 3,
    truncated: false,
    facets: {
      provider: [{ value: "aws", count: 2 }, { value: "unknown", count: 1 }],
      provenance: [{ value: "unknown", count: 2 }, { value: "gitops", count: 1 }],
    },
    generated_at: "2026-01-15T12:00:00.000Z",
  };

  it("drops the missing-value bucket except for provenance", () => {
    expect(inventoryFacetOptions(response, "provider")).toEqual([{ value: "aws", count: 2 }]);
    expect(inventoryFacetOptions(response, "provenance")).toEqual(response.facets.provenance);
    expect(inventoryFacetOptions(response, "region")).toEqual([]);
    expect(inventoryFacetOptions(undefined, "provider")).toEqual([]);
  });
});

describe("inventory column labels", () => {
  it("prefers canonical fields and falls back to source attributes", () => {
    const canonical = asset({ provider: "aws", account: "demo-account", region: "us-east-1", resource_type: "ec2.instance" });
    expect(inventoryProviderLabel(canonical)).toBe("aws");
    expect(inventoryAccountRegionLabel(canonical)).toBe("demo-account / us-east-1");
    expect(inventoryResourceTypeLabel(canonical)).toBe("ec2.instance");

    const legacy = asset({ source_id: "aws", attributes: { provider: "AWS", account_id: "legacy-account", zone: "us-east-1a", resource_type: "Instance" } });
    expect(inventoryProviderLabel(legacy)).toBe("AWS");
    expect(inventoryAccountRegionLabel(legacy)).toBe("legacy-account / us-east-1a");
    expect(inventoryResourceTypeLabel(legacy)).toBe("Instance");

    expect(inventoryAccountRegionLabel(asset())).toBe("Not set");
    expect(inventoryResourceTypeLabel(asset())).toBe("aws.ec2.instance");
  });

  it("labels provenance with its strongest attribution", () => {
    expect(inventoryProvenanceLabel(asset())).toBe("Unknown");
    expect(inventoryProvenanceLabel(asset({ provenance: { class: "gitops", tool: "terraform" } }))).toBe("GitOps (terraform)");
    expect(inventoryProvenanceLabel(asset({ provenance: { class: "iac_unattributed" } }))).toBe("IaC (unattributed)");
    expect(inventoryProvenanceLabel(asset({ provenance: { class: "manual", actor: "console-user" } }))).toBe("Manual");
  });

  it("summarizes vulnerabilities without hiding partial results", () => {
    expect(inventoryVulnerabilityDisplay(undefined)).toMatchObject({ label: "Not loaded", vulnerable: false });
    expect(inventoryVulnerabilityDisplay({ count: 0 })).toMatchObject({ label: "None", vulnerable: false });
    expect(inventoryVulnerabilityDisplay({ count: 0, partial: true })).toMatchObject({ label: "Not fully checked", vulnerable: false });
    expect(inventoryVulnerabilityDisplay({
      count: 4,
      max_severity: "critical",
      known_exploited: 1,
      top_cves: ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0004"],
      partial: true,
    })).toEqual({
      label: "4 open+",
      severity: "critical",
      detail: "1 known exploited · CVE-2099-0001, CVE-2099-0002, CVE-2099-0003",
      vulnerable: true,
    });
    expect(inventoryVulnerabilityDisplay({ count: 1, max_severity: "unknown" }).severity).toBe("");
  });
});

describe("inventory workspace wiring", () => {
  const source = readFileSync(join(process.cwd(), "src/components/inventory/InventoryWorkspace.tsx"), "utf8");

  it("requests vulnerability summaries and facets with an explicit surface", () => {
    expect(source).toContain("...inventoryAssetListParams(requestFilters)");
    expect(source).toContain('grcPath("/grc/inventory/facets"');
    expect(source).toContain("surface: selectedSurface");
  });

  it("shows the canonical columns and the vulnerable quick filter", () => {
    for (const heading of ["<th>Provider</th>", "<th>Account / Region</th>", "<th>Provenance</th>", "<th>Vulnerabilities</th>"]) {
      expect(source).toContain(heading);
    }
    expect(source).toContain('aria-pressed={vulnerableFilter === "true"}');
    expect(source).toContain('placeholder="Exact name or pkg: URL"');
  });
});
