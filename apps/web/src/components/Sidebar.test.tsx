import { describe, expect, it } from "vitest";

import { MINOR_TITLE_WORDS, navigationEntries, operatorNavLinks } from "@/lib/navigation";

import { hasSidebarIcon, isSidebarGroupActive, isSidebarLinkActive, sidebarNavGroups, sidebarNavLinks, sidebarPrimaryLinks, sidebarSupportLinks, sidebarUtilityGroups, sidebarUtilityLinks } from "./Sidebar";

const links = [
  { href: "/trends" },
  { href: "/trends/dashboards" },
  { href: "/developer" },
];

describe("isSidebarLinkActive", () => {
  it("prefers the most specific visible sidebar route", () => {
    expect(isSidebarLinkActive("/trends/dashboards", "/trends", links)).toBe(false);
    expect(isSidebarLinkActive("/trends/dashboards", "/trends/dashboards", links)).toBe(true);
  });

  it("keeps parent routes active for unmatched child paths", () => {
    expect(isSidebarLinkActive("/trends/unknown", "/trends", links)).toBe(true);
  });

  it("prefers the child route for deeper child paths", () => {
    expect(isSidebarLinkActive("/trends/dashboards/example", "/trends", links)).toBe(false);
    expect(isSidebarLinkActive("/trends/dashboards/example", "/trends/dashboards", links)).toBe(true);
  });

  it("keeps every group label in title case", () => {
    for (const group of [...sidebarNavGroups, ...sidebarUtilityGroups]) {
      for (const [index, word] of group.label.split(" ").entries()) {
        if (!/^[A-Za-z]/.test(word)) continue;
        if (index > 0 && MINOR_TITLE_WORDS.has(word.toLowerCase())) {
          expect(word, `"${group.label}" should not capitalise "${word}"`).toBe(word.toLowerCase());
          continue;
        }
        expect(word.slice(0, 1), `"${group.label}" should capitalise "${word}"`).toBe(word.slice(0, 1).toUpperCase());
      }
    }
  });

  // A nested row leaves roughly 130px for text at 13px, so a label much past
  // 20 characters wraps onto a second line while its siblings do not.
  it("keeps sidebar labels short enough not to wrap", () => {
    const tooLong = sidebarNavLinks.filter((link) => link.label.length > 20).map((link) => link.label);

    expect(tooLong).toEqual([]);
  });

  it("has icons for visible sidebar routes", () => {
    const missingIcons = sidebarNavLinks
      .filter((link) => !hasSidebarIcon(link.href))
      .map((link) => link.href);

    expect(missingIcons).toEqual([]);
  });

  it("leads the inventory section with the asset register itself", () => {
    const inventoryGroup = sidebarNavGroups.find((group) => group.id === "inventory");
    const hrefs = inventoryGroup?.links.map((link) => link.href);

    expect(inventoryGroup?.label).toBe("Inventory");
    expect(inventoryGroup?.href).toBe("/inventory");
    expect(hrefs).toEqual([
      "/inventory",
      "/inventory/iam",
      "/inventory/cloud",
      "/inventory/saas",
      "/inventory/code",
      "/inventory/devices",
      "/inventory/provenance",
    ]);
  });

  it("puts Attack Graphs directly under Inventory as its own heading", () => {
    const ids = sidebarNavGroups.map((group) => group.id);
    const attackGraphs = sidebarNavGroups.find((group) => group.id === "attack-graphs");

    expect(ids.indexOf("attack-graphs")).toBe(ids.indexOf("inventory") + 1);
    expect(attackGraphs?.label).toBe("Attack Graphs");
    expect(attackGraphs?.href).toBe("/explore");
    expect(attackGraphs?.links).toEqual([]);
  });

  it("keeps finding surfaces under Risks rather than in the asset register", () => {
    const risks = sidebarNavGroups.find((group) => group.id === "risks");
    const inventory = sidebarNavGroups.find((group) => group.id === "inventory");

    expect(risks?.label).toBe("Risks");
    expect(risks?.href).toBe("/risks");
    expect(risks?.links.map((link) => link.href)).toEqual(["/verified"]);
    expect(inventory?.links.map((link) => link.href)).not.toContain("/verified");
  });

  it("gives vulnerability observations a top-level entry beside Risks", () => {
    const vulnerabilities = sidebarNavGroups.find((group) => group.id === "vulnerabilities");

    expect(vulnerabilities?.label).toBe("Vulnerabilities");
    expect(vulnerabilities?.href).toBe("/vulnerabilities");
    expect(vulnerabilities?.links).toEqual([]);
    expect(hasSidebarIcon("/vulnerabilities")).toBe(true);
  });

  it("gives rule content a home of its own", () => {
    const rules = sidebarNavGroups.find((group) => group.id === "rules");

    expect(rules?.label).toBe("Rules");
    expect(rules?.href).toBe("/rules");
    expect(rules?.links.map((link) => link.href)).toEqual(["/developer/scoring"]);
  });

  it("keeps Compliance to frameworks and the reports that export them", () => {
    const complianceGroup = sidebarNavGroups.find((group) => group.id === "compliance");

    expect(complianceGroup?.label).toBe("Compliance");
    expect(complianceGroup?.href).toBe("/grc");
    expect(complianceGroup?.links.map((link) => link.href)).toEqual(["/reports"]);
    expect(isSidebarGroupActive("/frameworks/soc-2", complianceGroup!)).toBe(true);
    expect(isSidebarGroupActive("/inventory", complianceGroup!)).toBe(false);
  });

  it("leads with daily work rather than governance records", () => {
    // Risks owns a sub-tree now, so it renders as a group below Home instead
    // of as a flat link beside it.
    expect(sidebarPrimaryLinks.map((link) => link.href)).toEqual(["/"]);
    expect(sidebarNavGroups[0]?.id).toBe("risks");
    expect(sidebarSupportLinks.map((link) => link.href)).toEqual(["/integrations"]);
  });

  it("drops the retired governance record pages from the sidebar", () => {
    const hrefs = sidebarNavLinks.map((link) => link.href);

    expect(hrefs).toContain("/reports");
    for (const retired of ["/controls", "/evidence", "/frameworks", "/policies", "/questionnaires", "/vendors", "/reports/packages"]) {
      expect(hrefs).not.toContain(retired);
    }
  });

  it("keeps trend pages outside the visible sidebar", () => {
    const sidebarHrefs = sidebarNavLinks.map((link) => link.href);
    const operatorHrefs = operatorNavLinks.map((link) => link.href);

    expect(operatorHrefs).toContain("/trends");
    expect(operatorHrefs).toContain("/trends/dashboards");
    expect(sidebarHrefs).not.toContain("/trends");
    expect(sidebarHrefs).not.toContain("/trends/dashboards");
  });
});

describe("admin sub-tree", () => {
  const adminGroup = sidebarUtilityGroups.find((group) => group.id === "admin");

  it("expands admin into the settings an administrator changes", () => {
    expect(adminGroup?.href).toBe("/admin");
    expect(adminGroup?.links.map((link) => link.href)).toEqual([
      "/admin/access",
      "/identity",
      "/developer/audit",
      "/developer",
    ]);
  });

  // Members reads auth config and the console identity store, not the graph, so
  // it describes who can reach Cerebro. Ingested principals are inventory and
  // belong to the IAM group instead.
  it("keeps console accounts in admin and ingested principals in inventory", () => {
    const inventory = sidebarNavGroups.find((group) => group.id === "inventory");

    expect(adminGroup?.links.map((link) => link.href)).toContain("/identity");
    expect(inventory?.links.map((link) => link.href)).not.toContain("/identity");
    expect(inventory?.links.map((link) => link.href)).toContain("/inventory/iam");
  });

  it("reuses the existing entry for a page rather than declaring a second one", () => {
    const duplicated = navigationEntries.filter((entry) => entry.href === "/identity");
    expect(duplicated).toHaveLength(1);
    expect(adminGroup?.links).toContain(duplicated[0]);
  });

  // Credential health is shown on each integration, so there is no separate page to link.
  it("no longer links a standalone credential stores page", () => {
    expect(navigationEntries.map((entry) => entry.href)).not.toContain("/credentials");
  });

  it("does not render a grouped page twice in the utility list", () => {
    const utilityHrefs = sidebarUtilityLinks.map((link) => link.href);
    expect(utilityHrefs).not.toContain("/admin");
    expect(utilityHrefs).not.toContain("/admin/access");
    expect(utilityHrefs).not.toContain("/developer");
  });

  it("keeps the parent inactive when a child page owns the route", () => {
    expect(isSidebarLinkActive("/admin/access", "/admin")).toBe(false);
    expect(isSidebarLinkActive("/admin/access", "/admin/access")).toBe(true);
    expect(isSidebarLinkActive("/admin", "/admin")).toBe(true);
  });
});
