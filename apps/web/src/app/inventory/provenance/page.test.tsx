/**
 * @vitest-environment jsdom
 */
import { act, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { ProvenanceExplainResponse, ProvenanceSummaryResponse } from "@/lib/provenance";

const mocks = vi.hoisted(() => ({
  params: {} as Record<string, string>,
  reload: vi.fn(),
  useGRCQuery: vi.fn(),
}));

vi.mock("@/components/providers", () => ({
  useCurrentUser: () => ({ actor: "analyst@example.com", error: null, loading: false, user: null }),
}));
vi.mock("@/lib/grc-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/grc-client")>();
  return {
    ...actual,
    useDebouncedValue: <T,>(value: T) => value,
    useGRCQuery: mocks.useGRCQuery,
  };
});
vi.mock("@/lib/query-params", () => ({
  useQueryParamState: (key: string, fallback = "") => useState(mocks.params[key] ?? fallback),
}));

import InventoryProvenancePage from "./page";

const resourceURN = "urn:cerebro:tenant-a:aws_s3_bucket:arn:aws:s3:::example-data";
const completeness = { resources_truncated: false, changes_truncated: false, trusts_truncated: false, stacks_truncated: false };
const summary: ProvenanceSummaryResponse = {
  tenant_id: "tenant-a",
  graph_revision: 1,
  filters: { provider: "aws", limit: 500 },
  totals: { resources: 4, by_class: { gitops: 2, iac_unattributed: 1, manual: 1 }, by_tool: { pulumi: 2, terraform: 1, console: 1 } },
  accounts: [
    {
      account: "111122223333",
      counts: { resources: 4, by_class: { gitops: 2, iac_unattributed: 1, manual: 1 }, by_tool: {} },
      stacks: [
        {
          stack_urn: "urn:cerebro:tenant-a:iac_stack:pulumi:111122223333:example-app:prod",
          stack: "example-app/prod",
          tool: "pulumi",
          repository: "github.com/example-org/example-app",
          counts: { resources: 2, by_class: { gitops: 2 }, by_tool: { pulumi: 2 } },
        },
        { stack: "", tool: "console", counts: { resources: 1, by_class: { manual: 1 }, by_tool: { console: 1 } } },
      ],
    },
  ],
  completeness,
};
const explanation: ProvenanceExplainResponse = {
  tenant_id: "tenant-a",
  resource: { urn: resourceURN, entity_type: "aws.s3_bucket", label: "example-data" },
  account: "111122223333",
  provenance: { class: "manual", tool: "console", stack: "example-app/prod", repository: "github.com/example-org/example-app", actor: "human_console", evidence: ["iac_tag", "manual_change"] },
  stacks: [],
  changes: [
    { principal_urn: "urn:cerebro:tenant-a:aws_role:arn:aws:iam::111122223333:role/ExampleAdmin", principal_label: "ExampleAdmin", actor_class: "human_console", event_name: "PutBucketPolicy", at: "2026-01-15T12:00:00Z" },
  ],
  completeness,
};

const requestedPaths = () => mocks.useGRCQuery.mock.calls.map(([path]) => path as string | null).filter((path): path is string => Boolean(path));
const ready = <T,>(data: T) => ({ data, durationMs: null, error: null, lastSuccessfulAt: 1, loading: false, reload: mocks.reload, state: "ready" });
const idle = () => ({ data: null, durationMs: null, error: null, lastSuccessfulAt: null, loading: false, reload: mocks.reload, state: "empty" });
const failed = (error: string) => ({ data: null, durationMs: null, error, lastSuccessfulAt: null, loading: false, reload: mocks.reload, state: "error" });

const reactActEnvironment = globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean };

describe("Inventory provenance page", () => {
  let container: HTMLDivElement;
  let root: Root;
  let summaryResponse: ProvenanceSummaryResponse | null;

  beforeEach(() => {
    summaryResponse = summary;
    mocks.params = { tenant_id: "tenant-a" };
    mocks.reload.mockReset().mockResolvedValue(undefined);
    mocks.useGRCQuery.mockReset().mockImplementation((path: string | null) => {
      if (!path) return idle();
      if (path.startsWith("/grc/inventory/provenance/explain")) return ready(explanation);
      if (path.startsWith("/grc/inventory/provenance/summary")) return summaryResponse ? ready(summaryResponse) : failed("Cerebro request failed (503): graph unavailable");
      return idle();
    });
    reactActEnvironment.IS_REACT_ACT_ENVIRONMENT = true;
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(() => {
    act(() => root.unmount());
    container.remove();
    document.body.innerHTML = "";
  });

  it("requests the tenant-scoped summary and renders class totals and stack rollups", async () => {
    await act(async () => root.render(<InventoryProvenancePage />));

    expect(requestedPaths()).toContain("/grc/inventory/provenance/summary?tenant_id=tenant-a");
    expect(requestedPaths().some((path) => path.startsWith("/grc/inventory/provenance/explain"))).toBe(false);
    const text = container.textContent ?? "";
    expect(text).toContain("Changed outside GitOps");
    expect(text).toContain("25% of classified resources");
    expect(text).toContain("Account 111122223333");
    expect(text).toContain("example-app/prod");
    expect(text).toContain("github.com/example-org/example-app");
    expect(text).toContain("No IaC stack");
    expect(text).not.toContain("partially loaded");
  });

  it("sends explicit filters and explains a resource from the urn parameter", async () => {
    mocks.params = { tenant_id: "tenant-a", account: "111122223333", class: "manual", tool: "console", urn: resourceURN };
    await act(async () => root.render(<InventoryProvenancePage />));

    expect(requestedPaths()).toContain("/grc/inventory/provenance/summary?tenant_id=tenant-a&account=111122223333&class=manual&tool=console");
    expect(requestedPaths()).toContain(`/grc/inventory/provenance/explain?tenant_id=tenant-a&urn=${encodeURIComponent(resourceURN)}`);
    const explain = container.querySelector("[data-provenance-explain]");
    expect(explain?.textContent).toContain("ExampleAdmin");
    expect(explain?.textContent).toContain("PutBucketPolicy");
    expect(explain?.textContent).toContain("iac_tag, manual_change");
  });

  it("tolerates null lists from the API in the explanation", async () => {
    mocks.params = { tenant_id: "tenant-a", urn: resourceURN };
    mocks.useGRCQuery.mockImplementation((path: string | null) => {
      if (!path) return idle();
      if (path.startsWith("/grc/inventory/provenance/explain")) {
        return ready({ ...explanation, stacks: null, changes: null, provenance: { ...explanation.provenance, evidence: null } });
      }
      return ready({ ...summary, accounts: [{ ...summary.accounts[0], stacks: null }] });
    });
    await act(async () => root.render(<InventoryProvenancePage />));

    expect(container.querySelector("[data-provenance-explain]")?.textContent).toContain("No attributed changes were found");
    expect(container.textContent).toContain("Account 111122223333");
  });

  it("flags truncated reads and surfaces summary errors", async () => {
    summaryResponse = { ...summary, completeness: { ...completeness, changes_truncated: true } };
    await act(async () => root.render(<InventoryProvenancePage />));
    expect(container.textContent).toContain("Provenance partially loaded");

    summaryResponse = null;
    await act(async () => root.render(<InventoryProvenancePage key="error" />));
    expect(container.textContent).not.toContain("Account 111122223333");
  });
});
