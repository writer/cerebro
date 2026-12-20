import { describe, expect, it } from "vitest";

import { attackGraphFixtureFor } from "@/lib/attack-graph-fixtures";
import {
  attackPathExplainPath,
  attackPathPivotsPath,
  attackPathSteps,
  attackPathsPath,
  inventoryHref,
  uniquePathVulnerabilities,
  vulnerabilityBadges,
  vulnerabilityDisplayID,
  vulnerabilityHref,
  type AttackGraphQuery,
  type AttackPathPivotSummary,
  type AttackPathResult,
} from "./attack-graphs";

const emptyQuery: AttackGraphQuery = {
  tenantID: "",
  accountID: "",
  assetURN: "",
  principalURN: "",
  vulnerabilityID: "",
  packageName: "",
  region: "",
  repository: "",
  entryEntityType: "",
  vulnerableOnly: false,
  exploitableOnly: false,
};

const fixtureResult = () => attackGraphFixtureFor("platform/graph/attack-paths", "example-tenant") as AttackPathResult;

describe("attack graph request paths", () => {
  it("sends only set pivots with API parameter names and graph casing", () => {
    const path = attackPathsPath({
      ...emptyQuery,
      tenantID: " example-tenant ",
      vulnerabilityID: " CVE-2026-0001 ",
      packageName: "OpenSSL",
      region: "US-EAST-1",
      repository: "Checkout",
      entryEntityType: "AWS.EC2.Instance",
      assetURN: "urn:cerebro:example-tenant:aws_ecs_service:Checkout",
      exploitableOnly: true,
    });
    const url = new URL(path, "http://cerebro.local");
    expect(url.pathname).toBe("/platform/graph/attack-paths");
    expect(Object.fromEntries(url.searchParams)).toEqual({
      tenant_id: "example-tenant",
      vulnerability_id: "cve-2026-0001",
      package: "openssl",
      region: "us-east-1",
      repository: "checkout",
      entry_entity_type: "aws.ec2.instance",
      asset_urn: "urn:cerebro:example-tenant:aws_ecs_service:Checkout",
      vulnerable_only: "true",
      exploitable_only: "true",
      limit: "25",
    });
  });

  it("omits unset pivots and keeps the pivots endpoint unbounded by limit", () => {
    expect(attackPathsPath(emptyQuery)).toBe("/platform/graph/attack-paths?limit=25");
    expect(attackPathPivotsPath({ ...emptyQuery, tenantID: "example-tenant" })).toBe("/platform/graph/attack-paths/pivots?tenant_id=example-tenant");
  });

  it("only requests explanations when an asset, role, or vulnerability pivot is set", () => {
    expect(attackPathExplainPath({ ...emptyQuery, packageName: "openssl", region: "us-east-1" })).toBeNull();
    expect(attackPathExplainPath({ ...emptyQuery, principalURN: "urn:cerebro:example-tenant:aws_iam_role:checkout-task" }))
      .toBe("/platform/graph/attack-paths/explain?principal_urn=urn%3Acerebro%3Aexample-tenant%3Aaws_iam_role%3Acheckout-task&limit=3");
  });
});

describe("attack graph links", () => {
  it("links nodes to inventory detail and vulnerabilities to the vulnerability search", () => {
    expect(inventoryHref("urn:cerebro:example-tenant:aws_ecs_service:checkout-api", "example-tenant"))
      .toBe("/inventory/urn%3Acerebro%3Aexample-tenant%3Aaws_ecs_service%3Acheckout-api?tenant_id=example-tenant");
    expect(inventoryHref("urn:cerebro:t:x:y")).toBe("/inventory/urn%3Acerebro%3At%3Ax%3Ay");
    expect(vulnerabilityHref("cve-2026-0001", "example-tenant")).toBe("/vulnerabilities?q=CVE-2026-0001&tenant_id=example-tenant");
  });

  it("restores advisory casing for display", () => {
    expect(vulnerabilityDisplayID("cve-2026-0001")).toBe("CVE-2026-0001");
    expect(vulnerabilityDisplayID("ghsa-abcd-efgh-ijkl")).toBe("GHSA-abcd-efgh-ijkl");
    expect(vulnerabilityDisplayID("alas-2026-1")).toBe("alas-2026-1");
  });
});

describe("attack path presentation", () => {
  it("orders steps like the explain endpoint and attaches vulnerabilities to their workload", () => {
    const [vulnerable] = fixtureResult().paths;
    const steps = attackPathSteps(vulnerable);
    expect(steps.map((step) => step.role)).toEqual(["entry", "exposed_resource", "traversal", "principal", "permission"]);
    expect(steps.map((step) => step.relation)).toEqual([undefined, "can_reach", "routes_to", "runs_as", "can_admin"]);
    const service = steps.find((step) => step.node.entity_type === "aws.ecs.service");
    expect(service?.vulnerabilities?.map((vulnerability) => vulnerability.id)).toEqual(["cve-2026-0001", "cve-2026-0002"]);
  });

  it("dedupes vulnerabilities across carriers and ranks the most exploitable first", () => {
    const [vulnerable] = fixtureResult().paths;
    const duplicate = { ...vulnerable.vulnerabilities![0], exploit_probability: 0.5 };
    const unique = uniquePathVulnerabilities({ ...vulnerable, vulnerabilities: [...vulnerable.vulnerabilities!, duplicate] });
    expect(unique.map((vulnerability) => [vulnerability.id, vulnerability.exploit_probability])).toEqual([["cve-2026-0001", 0.895], ["cve-2026-0002", 0.05]]);
  });

  it("badges known exploited, exploit availability, severity, and fixes", () => {
    const [vulnerable] = fixtureResult().paths;
    expect(vulnerabilityBadges(vulnerable.vulnerabilities![0]).map((badge) => badge.label)).toEqual(["KEV", "Exploit available", "Critical", "Fix available"]);
    expect(vulnerabilityBadges(vulnerable.vulnerabilities![1]).map((badge) => badge.label)).toEqual(["Medium"]);
  });
});

describe("attack graph fixtures", () => {
  it("filters synthetic paths by pivot and summarizes buckets", () => {
    const exploitable = attackGraphFixtureFor("platform/graph/attack-paths", "example-tenant", new URLSearchParams({ exploitable_only: "true" })) as AttackPathResult;
    expect(exploitable.paths).toHaveLength(1);
    const summary = attackGraphFixtureFor("platform/graph/attack-paths/pivots", "example-tenant") as AttackPathPivotSummary;
    expect(summary.total_paths).toBe(2);
    expect(summary.exploitable_paths).toBe(1);
    expect(summary.vulnerabilities.map((bucket) => bucket.value)).toEqual(["cve-2026-0001", "cve-2026-0002"]);
    expect(attackGraphFixtureFor("platform/graph/attack-paths/explain", "example-tenant")).toBeNull();
    expect(attackGraphFixtureFor("platform/graph/neighborhood", "example-tenant")).toBeNull();
  });
});
