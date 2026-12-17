/**
 * @vitest-environment jsdom
 */
import { act, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { CurrentUser } from "@/lib/identity";
import type { VulnerabilityObservation, VulnerabilityObservationPage, VulnerabilityProfile, VulnerabilitySummary } from "@/lib/vulnerabilities";

const mocks = vi.hoisted(() => ({
  mutate: vi.fn(),
  params: {} as Record<string, string>,
  reload: vi.fn(),
  useGRCQuery: vi.fn(),
  user: null as CurrentUser | null,
}));

vi.mock("@/components/providers", () => ({
  useCurrentUser: () => ({ actor: "analyst@example.com", error: null, loading: false, user: mocks.user }),
}));
vi.mock("@/lib/grc-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/grc-client")>();
  return {
    ...actual,
    useDebouncedValue: <T,>(value: T) => value,
    useGRCMutation: () => ({ mutate: mocks.mutate, saving: false, error: null, setError: vi.fn() }),
    useGRCQuery: mocks.useGRCQuery,
  };
});
vi.mock("@/lib/query-params", () => ({
  useQueryParamState: (key: string, fallback = "") => useState(mocks.params[key] ?? fallback),
}));

import VulnerabilitiesPage from "./page";

const observedAt = "2026-01-15T12:00:00.000Z";
const summary: VulnerabilitySummary = {
  total: 2,
  open: 2,
  distinct_open_vulnerabilities: 1,
  multi_source_open: 2,
  by_severity: { critical: 1, high: 1 },
  by_class: {},
  by_status: { open: 2 },
  by_scanner: { strix: 1, prowler: 1 },
  by_source: [
    { source_id: "internal-scanner", total: 1, open: 1, by_severity: { high: 1 } },
    { source_id: "strix", total: 1, open: 1, by_severity: { critical: 1 } },
  ],
  profiles: 2,
  profiles_needing_attention: 1,
};
const page: VulnerabilityObservationPage = {
  observations: [
    {
      id: "o-1", profile_id: "strix", source_id: "strix", source_record_id: "s-1", correlation_key: "k", format: "strix",
      title: "Backdoored xz-utils", class: "package", primary_vulnerability_id: "CVE-2024-3094", severity: "critical", status: "open",
      asset: { identifier: "payments-api" }, package: { name: "xz-libs", version: "5.6.0", fixed_version: "5.6.2" },
      observed_at: observedAt, ingested_at: observedAt,
    },
    {
      id: "o-2", profile_id: "internal-scanner", source_id: "internal-scanner", source_record_id: "r-1", correlation_key: "k", format: "generic",
      title: "xz-utils compromise", class: "package", severity: "high", status: "open", asset: { identifier: "payments-api" },
      observed_at: observedAt, ingested_at: observedAt,
    },
  ],
};
const draftProfile: VulnerabilityProfile = {
  tenant_id: "tenant-a",
  id: "internal-scanner",
  source_id: "internal-scanner",
  display_name: "Internal scanner",
  format: "generic",
  enabled: true,
  mapping_version: 0,
  transports: ["push_api", "mcp"],
  last_status: "pending_mapping",
  draft_mapping: {
    mapping: {},
    report: {
      detected_format: "generic",
      records_path: "results",
      sample_size: 12,
      fields: { title: { path: "name", confidence: 0.95, coverage: 1, reason: "name" } },
      confidence: 0.88,
      ready_to_activate: true,
    },
  },
};

const contextBase = page.observations[1];
const contextObservations: VulnerabilityObservation[] = [
  { ...contextBase, id: "c-cloud", cloud: { provider: "aws", account_id: "123456789012", account_name: "example-prod", region: "us-east-1" } },
  { ...contextBase, id: "c-net", network: { host: "app.example.com", port: 443, protocol: "tcp" } },
  { ...contextBase, id: "c-code", code: { repository: "example/repo", file: "src/app.ts", start_line: 42 } },
  { ...contextBase, id: "c-loc", location: "/usr/lib/libexample.so" },
];
const detailFor = (id: string) => {
  const observation = page.observations.find((candidate) => candidate.id === id);
  return observation ? { ...observation, remediation: { guidance: "Rotate the base image", fix_available: true } } : null;
};

const requestedPaths = () => mocks.useGRCQuery.mock.calls.map(([path]) => path as string | null).filter((path): path is string => Boolean(path));
const observationPaths = () => requestedPaths().filter((path) => path.startsWith("/vulnerabilities?"));
const field = (label: string) => {
  const match = Array.from(document.querySelectorAll("label")).find((node) => node.firstChild?.textContent === label);
  const control = match?.querySelector<HTMLInputElement | HTMLSelectElement>("input, select");
  if (!control) throw new Error(`missing field ${label}`);
  return control;
};
const setFieldValue = (control: HTMLInputElement | HTMLSelectElement, value: string) => {
  const prototype = control instanceof HTMLSelectElement ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(prototype, "value")?.set?.call(control, value);
  control.dispatchEvent(new Event(control instanceof HTMLSelectElement ? "change" : "input", { bubbles: true }));
};

const reactActEnvironment = globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean };

const ready = <T,>(data: T) => ({ data, durationMs: null, error: null, lastSuccessfulAt: 1, loading: false, reload: mocks.reload, state: "ready" });
const failed = (error: string) => ({ data: null, durationMs: null, error, lastSuccessfulAt: null, loading: false, reload: mocks.reload, state: "error" });
const idle = () => ({ data: null, durationMs: null, error: null, lastSuccessfulAt: null, loading: false, reload: mocks.reload, state: "empty" });

describe("Vulnerabilities page", () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    mocks.user = null;
    mocks.params = { tenant_id: "tenant-a" };
    mocks.mutate.mockReset().mockResolvedValue({});
    mocks.reload.mockReset().mockResolvedValue(undefined);
    mocks.useGRCQuery.mockReset().mockImplementation((path: string | null) => {
      if (!path) return idle();
      if (path.startsWith("/vulnerabilities/observations/")) {
        const id = decodeURIComponent(new URL(path, "http://cerebro.local").pathname.split("/").at(-1) ?? "");
        const observation = detailFor(id);
        return observation ? ready({ observation }) : failed(`Cerebro request failed (404) for ${path}: not found`);
      }
      if (path.startsWith("/vulnerabilities/summary")) return ready(summary);
      if (path.startsWith("/vulnerabilities/profiles")) return ready({ profiles: [draftProfile] });
      const sourceID = new URL(path, "http://cerebro.local").searchParams.get("source_id");
      return ready({ observations: page.observations.filter((observation) => !sourceID || observation.source_id === sourceID) });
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

  it("tags every observation with its source and requests open records by default", async () => {
    await act(async () => root.render(<VulnerabilitiesPage />));

    const rows = Array.from(container.querySelectorAll("[data-vulnerability-observation]"));
    expect(rows.map((row) => row.querySelector("button[aria-label^='Filter by source']")?.textContent)).toEqual(["strix", "internal-scanner"]);
    expect(container.textContent).toContain("xz-libs@5.6.0 (fix 5.6.2)");
    const observationPath = mocks.useGRCQuery.mock.calls.map(([path]) => path as string).find((path) => path.startsWith("/vulnerabilities?"));
    expect(observationPath).toContain("status=open");
  });

  it("filters by source when a source tag is selected", async () => {
    await act(async () => root.render(<VulnerabilitiesPage />));
    const strixTag = container.querySelector<HTMLButtonElement>("[data-vulnerability-observation='o-1'] button[aria-label='Filter by source strix']");
    await act(async () => strixTag?.click());

    expect(container.querySelectorAll("[data-vulnerability-observation]")).toHaveLength(1);
    expect(mocks.useGRCQuery.mock.calls.at(-1)?.[0]).toContain("source_id=strix");
  });

  it("shows learned mappings for review and hides actions without write permission", async () => {
    await act(async () => root.render(<VulnerabilitiesPage />));

    const card = container.querySelector("[data-vulnerability-profile='internal-scanner']");
    expect(card?.textContent).toContain("Learned mapping for review");
    expect(card?.textContent).toContain("88% confidence");
    expect(card?.querySelector("button")).toBeNull();
  });

  it("activates a reviewed mapping for users who can write vulnerabilities", async () => {
    mocks.user = { actorId: "analyst", actorLabel: "Analyst", displayName: "Analyst", initials: "A", source: "sso-session", entitlements: { scopes: ["cerebro.vulnerabilities.write"] } } as CurrentUser;
    await act(async () => root.render(<VulnerabilitiesPage />));

    const activate = Array.from(container.querySelectorAll<HTMLButtonElement>("[data-vulnerability-profile='internal-scanner'] button"))
      .find((button) => button.textContent === "Activate mapping");
    await act(async () => activate?.click());

    expect(mocks.mutate).toHaveBeenCalledWith("/vulnerabilities/profiles/internal-scanner/mapping/activate?tenant_id=tenant-a", {});
    expect(mocks.reload).toHaveBeenCalled();
  });

  it("tells the user a sync was queued rather than finished", async () => {
    mocks.user = { actorId: "manager", actorLabel: "Manager", displayName: "Manager", initials: "M", source: "sso-session", entitlements: { scopes: ["cerebro.vulnerabilities.write"] } } as CurrentUser;
    const pulledProfile: VulnerabilityProfile = { ...draftProfile, id: "strix-pull", source_id: "strix", display_name: "Strix", pull_kind: "strix", draft_mapping: undefined, last_status: "failed" };
    mocks.useGRCQuery.mockImplementation((path: string) => {
      if (path.startsWith("/vulnerabilities/summary")) return ready(summary);
      if (path.startsWith("/vulnerabilities/profiles")) return ready({ profiles: [pulledProfile] });
      return ready(page);
    });
    await act(async () => root.render(<VulnerabilitiesPage />));

    const sync = Array.from(container.querySelectorAll<HTMLButtonElement>("[data-vulnerability-profile='strix-pull'] button"))
      .find((button) => button.textContent === "Sync now");
    await act(async () => sync?.click());

    expect(mocks.mutate).toHaveBeenCalledWith("/vulnerabilities/profiles/strix-pull/sync?tenant_id=tenant-a", {});
    expect(container.querySelector("[role='status']")?.textContent).toContain("Sync queued for Strix");
  });

  it("opens the detail drawer from a row click and requests the observation detail", async () => {
    await act(async () => root.render(<VulnerabilitiesPage />));
    const row = container.querySelector<HTMLTableRowElement>("[data-vulnerability-observation='o-1']");
    expect(row?.tabIndex).toBe(0);
    await act(async () => row?.querySelector("td")?.click());

    const dialog = document.querySelector("[role='dialog']");
    expect(dialog).not.toBeNull();
    expect(requestedPaths()).toContain("/vulnerabilities/observations/o-1?tenant_id=tenant-a");
    expect(dialog?.querySelector("[data-vulnerability-detail='o-1']")?.textContent).toContain("Rotate the base image");
  });

  it("opens the drawer with Enter or Space on a focused row, but not from nested controls", async () => {
    await act(async () => root.render(<VulnerabilitiesPage />));
    const row = container.querySelector<HTMLTableRowElement>("[data-vulnerability-observation='o-2']");
    const sourceTag = row?.querySelector<HTMLButtonElement>("button[aria-label^='Filter by source']");
    await act(async () => sourceTag?.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true })));
    expect(document.querySelector("[role='dialog']")).toBeNull();

    await act(async () => row?.dispatchEvent(new KeyboardEvent("keydown", { key: " ", bubbles: true })));
    expect(document.querySelector("[role='dialog']")).not.toBeNull();
    expect(requestedPaths()).toContain("/vulnerabilities/observations/o-2?tenant_id=tenant-a");

    await act(async () => document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true })));
    expect(document.querySelector("[role='dialog']")).toBeNull();

    await act(async () => row?.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true })));
    expect(document.querySelector("[role='dialog']")).not.toBeNull();
  });

  it("does not open the drawer when a source tag in the row is clicked", async () => {
    await act(async () => root.render(<VulnerabilitiesPage />));
    const strixTag = container.querySelector<HTMLButtonElement>("[data-vulnerability-observation='o-1'] button[aria-label='Filter by source strix']");
    await act(async () => strixTag?.click());
    expect(document.querySelector("[role='dialog']")).toBeNull();
  });

  it("opens the drawer for a deep-linked observation and shows a not-found state", async () => {
    mocks.params = { tenant_id: "tenant-a", observation: "missing" };
    await act(async () => root.render(<VulnerabilitiesPage />));
    const dialog = document.querySelector("[role='dialog']");
    expect(dialog).not.toBeNull();
    expect(requestedPaths()).toContain("/vulnerabilities/observations/missing?tenant_id=tenant-a");
    expect(dialog?.textContent).toContain("This observation was not found");

    await act(async () => dialog?.querySelector<HTMLButtonElement>("button[aria-label='Close']")?.click());
    expect(document.querySelector("[role='dialog']")).toBeNull();
  });

  it("shows a compact context line for cloud, network, code, and location observations", async () => {
    mocks.useGRCQuery.mockImplementation((path: string) => {
      if (path.startsWith("/vulnerabilities/summary")) return ready(summary);
      if (path.startsWith("/vulnerabilities/profiles")) return ready({ profiles: [] });
      return ready({ observations: contextObservations });
    });
    await act(async () => root.render(<VulnerabilitiesPage />));
    const contextLines = Array.from(container.querySelectorAll("[data-vulnerability-context]")).map((node) => node.textContent);
    expect(contextLines).toEqual([
      "aws · example-prod (123456789012) · us-east-1",
      "app.example.com:443/tcp",
      "example/repo · src/app.ts:42",
      "/usr/lib/libexample.so",
    ]);
  });

  it("sends only the filters the user sets, with API parameter names", async () => {
    await act(async () => root.render(<VulnerabilitiesPage />));
    const initial = new URL(observationPaths().at(-1) ?? "", "http://cerebro.local").searchParams;
    for (const key of ["scanner", "check_id", "cloud_account_id", "cloud_region", "exploit_available", "fix_available", "asset_type", "host", "repository", "cloud_provider"]) {
      expect(initial.has(key)).toBe(false);
    }

    const scannerButtons = Array.from(container.querySelectorAll<HTMLButtonElement>("[data-vulnerability-scanner-filter] button"));
    expect(scannerButtons.map((button) => button.textContent)).toEqual(["prowler1", "strix1"]);
    await act(async () => scannerButtons[0].click());
    await act(async () => container.querySelectorAll<HTMLButtonElement>("[data-vulnerability-scanner-filter] button")[1].click());
    await act(async () => setFieldValue(field("Check ID"), "s3_bucket_public_read"));
    await act(async () => setFieldValue(field("Cloud account"), "123456789012"));
    await act(async () => setFieldValue(field("Cloud region"), "us-east-1"));
    await act(async () => setFieldValue(field("Exploit available"), "true"));
    await act(async () => setFieldValue(field("Fix available"), "false"));

    const params = new URL(observationPaths().at(-1) ?? "", "http://cerebro.local").searchParams;
    expect(params.getAll("scanner")).toEqual(["prowler", "strix"]);
    expect(params.get("check_id")).toBe("s3_bucket_public_read");
    expect(params.get("cloud_account_id")).toBe("123456789012");
    expect(params.get("cloud_region")).toBe("us-east-1");
    expect(params.get("exploit_available")).toBe("true");
    expect(params.get("fix_available")).toBe("false");
    expect(params.get("status")).toBe("open");

    await act(async () => setFieldValue(field("Exploit available"), ""));
    await act(async () => container.querySelector<HTMLButtonElement>("button[aria-label='Clear Check ID filter']")?.click());
    const cleared = new URL(observationPaths().at(-1) ?? "", "http://cerebro.local").searchParams;
    expect(cleared.has("exploit_available")).toBe(false);
    expect(cleared.has("check_id")).toBe(false);
    expect(cleared.get("fix_available")).toBe("false");
  });
});
