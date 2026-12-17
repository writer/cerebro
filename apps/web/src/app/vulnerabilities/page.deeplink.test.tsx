/**
 * @vitest-environment jsdom
 */
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { NuqsTestingAdapter, type UrlUpdateEvent } from "nuqs/adapters/testing";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { VulnerabilityObservation } from "@/lib/vulnerabilities";

const mocks = vi.hoisted(() => ({ useGRCQuery: vi.fn() }));

vi.mock("@/components/providers", () => ({
  useCurrentUser: () => ({ actor: "analyst@example.com", error: null, loading: false, user: null }),
}));
vi.mock("@/lib/grc-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/grc-client")>();
  return {
    ...actual,
    useDebouncedValue: <T,>(value: T) => value,
    useGRCMutation: () => ({ mutate: vi.fn(), saving: false, error: null, setError: vi.fn() }),
    useGRCQuery: mocks.useGRCQuery,
  };
});

import VulnerabilitiesPage from "./page";

const observedAt = "2026-01-15T12:00:00.000Z";
const observations: VulnerabilityObservation[] = ["o-1", "o-2"].map((id) => ({
  id, profile_id: "scanner", source_id: "scanner", source_record_id: id, correlation_key: id, format: "generic",
  title: `Finding ${id}`, class: "misconfiguration", severity: "high", status: "open", asset: { identifier: "asset-a" },
  observed_at: observedAt, ingested_at: observedAt,
}));
const ready = <T,>(data: T) => ({ data, durationMs: null, error: null, lastSuccessfulAt: 1, loading: false, reload: vi.fn(), state: "ready" });
const flushNuqsUpdates = () => new Promise((resolve) => setTimeout(resolve, 80));
const reactActEnvironment = globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean };

describe("Vulnerabilities page deep links", () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    mocks.useGRCQuery.mockReset().mockImplementation((path: string | null) => {
      if (!path) return ready(null);
      if (path.startsWith("/vulnerabilities/observations/")) {
        const id = decodeURIComponent(new URL(path, "http://cerebro.local").pathname.split("/").at(-1) ?? "");
        return ready({ observation: { ...observations.find((observation) => observation.id === id), cloud: { provider: "aws", region: "us-east-1" } } });
      }
      if (path.startsWith("/vulnerabilities/summary")) return ready({ total: 2, open: 2, by_severity: {}, by_class: {}, by_status: {}, by_source: [], profiles: 0, profiles_needing_attention: 0 });
      if (path.startsWith("/vulnerabilities/profiles")) return ready({ profiles: [] });
      return ready({ observations });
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

  it("reopens the observation named in the URL, clears it on close, and records row selections", async () => {
    const updates: UrlUpdateEvent[] = [];
    await act(async () => {
      root.render(
        <NuqsTestingAdapter hasMemory onUrlUpdate={(event) => updates.push(event)} searchParams="?tenant_id=tenant-a&observation=o-1">
          <VulnerabilitiesPage />
        </NuqsTestingAdapter>,
      );
    });

    const dialog = document.querySelector("[role='dialog']");
    expect(dialog?.querySelector("[data-vulnerability-detail='o-1']")).not.toBeNull();
    expect(mocks.useGRCQuery.mock.calls.map(([path]) => path)).toContain("/vulnerabilities/observations/o-1?tenant_id=tenant-a");

    await act(async () => {
      document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
      await flushNuqsUpdates();
    });
    expect(document.querySelector("[role='dialog']")).toBeNull();
    expect(updates.at(-1)?.searchParams.has("observation")).toBe(false);
    expect(updates.at(-1)?.searchParams.get("tenant_id")).toBe("tenant-a");

    await act(async () => {
      container.querySelector<HTMLTableRowElement>("[data-vulnerability-observation='o-2'] td")?.click();
      await flushNuqsUpdates();
    });
    expect(updates.at(-1)?.searchParams.get("observation")).toBe("o-2");
    expect(document.querySelector("[role='dialog'] [data-vulnerability-detail='o-2']")).not.toBeNull();
  });
});
