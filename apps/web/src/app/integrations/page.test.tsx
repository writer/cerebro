/**
 * @vitest-environment jsdom
 */
import { act, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { VulnerabilityProfile } from "@/lib/vulnerabilities";

const mocks = vi.hoisted(() => ({
  params: {} as Record<string, string>,
  profiles: [] as unknown[],
  profilesError: null as string | null,
}));

const ready = <T,>(data: T, error: string | null = null) => ({
  data: error ? null : data,
  durationMs: null,
  error,
  lastSuccessfulAt: 1,
  loading: false,
  reload: vi.fn(),
  state: error ? "error" : "ready",
});

vi.mock("@/lib/connector-library-query", () => ({
  useConnectorLibraryQuery: () => ready({
    connectors: [
      { source_id: "okta", name: "Okta", display_name: "Okta", description: "Identity provider.", setup_allowed: true, configured_runtimes: 0 },
      { source_id: "vulnview", name: "VulnView", display_name: "VulnView", description: "VulnView attack-surface source.", setup_allowed: true, configured_runtimes: 0 },
    ],
  }),
}));

vi.mock("@/lib/grc-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/grc-client")>();
  return {
    ...actual,
    useGRCQuery: (path: string | null) => {
      if (path?.startsWith("/vulnerabilities/profiles")) return ready({ profiles: mocks.profiles }, mocks.profilesError);
      if (path?.startsWith("/v1/source-runtimes/health")) return ready({ source_summaries: [] });
      return ready(null);
    },
  };
});

vi.mock("@/lib/query-params", () => ({
  useQueryParamState: (key: string, fallback = "") => {
    const [value, setValue] = useState(mocks.params[key] ?? fallback);
    return [value, setValue] as const;
  },
}));

import IntegrationsPage from "./page";

const reactActEnvironment = globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean };

const profile = (overrides: Partial<VulnerabilityProfile>): VulnerabilityProfile => ({
  tenant_id: "tenant-a",
  id: "feed",
  source_id: "feed",
  display_name: "Feed",
  format: "auto",
  enabled: true,
  mapping_version: 1,
  transports: [],
  last_status: "healthy",
  last_ingest_at: "2026-12-01T00:00:00Z",
  ...overrides,
});

const tiles = (container: HTMLElement) =>
  Array.from(container.querySelectorAll<HTMLAnchorElement>("[data-integration]"));
const tile = (container: HTMLElement, key: string) =>
  container.querySelector<HTMLAnchorElement>(`[data-integration="${key}"]`);

describe("Integrations page", () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    mocks.params = {};
    mocks.profiles = [];
    mocks.profilesError = null;
    reactActEnvironment.IS_REACT_ACT_ENVIRONMENT = true;
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(() => {
    act(() => root.unmount());
    container.remove();
  });

  it("has no separate vulnerability feeds tab", async () => {
    await act(async () => root.render(<IntegrationsPage />));

    const tabLabels = Array.from(container.querySelectorAll('[role="tab"]')).map((tab) => tab.textContent ?? "");
    expect(tabLabels.map((label) => label.replace(/\d+$/, ""))).toEqual(["Connected", "Needs attention", "Available"]);
  });

  it("lists vulnerability integrations beside connectors, one tile per vendor", async () => {
    mocks.params = { tab: "available" };
    await act(async () => root.render(<IntegrationsPage />));

    const keys = tiles(container).map((item) => item.dataset.integration);
    expect(keys).toContain("okta");
    expect(keys).toContain("strix");
    expect(keys.filter((key) => key === "vulnview")).toHaveLength(1);

    const strix = tile(container, "strix")!;
    expect(strix.textContent).toContain("Vulnerability management");
    expect(strix.textContent).toContain("Connect");
    expect(strix.getAttribute("href")).toBe("/integrations/strix?tab=setup");

    const vulnview = tile(container, "vulnview")!;
    expect(vulnview.textContent).toContain("Vulnerability management");
    expect(vulnview.querySelector("img")?.getAttribute("alt")).toBe("VulnView logo");
    expect(vulnview.getAttribute("href")).toBe("/integrations/vulnview?tab=setup");
  });

  it("marks a vendor connected through its findings feed and surfaces feed problems", async () => {
    mocks.profiles = [
      profile({ id: "vulnview-prod", format: "vulnview", pull_kind: "s3" }),
      profile({ id: "strix-prod", display_name: "Strix prod", format: "strix", pull_kind: "strix", last_status: "failed", last_error: "token rejected" }),
    ];
    await act(async () => root.render(<IntegrationsPage />));

    const vulnview = tile(container, "vulnview")!;
    expect(vulnview.textContent).toContain("Healthy");
    expect(vulnview.textContent).toContain("1/1 healthy");
    expect(vulnview.getAttribute("href")).toBe("/integrations/vulnview");

    const strix = tile(container, "strix")!;
    expect(strix.textContent).toContain("Failing");
    expect(strix.textContent).toContain("Strix prod: token rejected");
    expect(strix.getAttribute("href")).toBe("/integrations/strix?tab=connections");
    expect(tile(container, "okta")).toBeNull();

    const attention = Array.from(container.querySelectorAll('[role="tab"]')).find((tab) => tab.textContent?.startsWith("Needs attention"));
    expect(attention?.textContent).toBe("Needs attention1");
  });

  it("finds vulnerability integrations by category search", async () => {
    mocks.params = { tab: "available", q: "vulnerability management" };
    await act(async () => root.render(<IntegrationsPage />));

    const keys = tiles(container).map((item) => item.dataset.integration);
    expect(keys).toEqual(expect.arrayContaining(["vulnview", "strix", "grype", "custom_vulnerability_feed"]));
    expect(keys).not.toContain("okta");
  });

  it("sends the legacy vulnerability tab link to available integrations", async () => {
    mocks.params = { tab: "vuln" };
    await act(async () => root.render(<IntegrationsPage />));

    const selected = container.querySelector('[role="tab"][aria-selected="true"]');
    expect(selected?.textContent).toContain("Available");
    expect(tile(container, "strix")).not.toBeNull();
  });

  it("keeps the page usable when the viewer cannot read vulnerability feeds", async () => {
    mocks.params = { tab: "available" };
    mocks.profilesError = "Cerebro request failed (403) for /vulnerabilities/profiles";
    await act(async () => root.render(<IntegrationsPage />));

    expect(container.textContent).not.toContain("could not load");
    expect(tile(container, "strix")).not.toBeNull();
  });
});
