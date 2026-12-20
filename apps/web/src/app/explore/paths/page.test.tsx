/**
 * @vitest-environment jsdom
 */
import { act, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { attackGraphFixtureFor } from "@/lib/attack-graph-fixtures";

const mocks = vi.hoisted(() => ({
  params: {} as Record<string, string>,
  reload: vi.fn(),
  useGRCQuery: vi.fn(),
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
  useQueryParamState: (key: string, fallback = "") => {
    const [value, setValue] = useState(mocks.params[key] ?? fallback);
    return [value, (next: string) => setValue(next.trim())] as const;
  },
}));

import AttackGraphsPage from "./page";

const reactActEnvironment = globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean };
const ready = <T,>(data: T) => ({ data, durationMs: null, error: null, lastSuccessfulAt: 1, loading: false, reload: mocks.reload, state: "ready" });
const idle = () => ({ data: null, durationMs: null, error: null, lastSuccessfulAt: null, loading: false, reload: mocks.reload, state: "empty" });

const requestedPaths = () => mocks.useGRCQuery.mock.calls.map(([path]) => path as string | null).filter((path): path is string => Boolean(path));
const lastRequest = (pathname: string) => {
  const match = requestedPaths().filter((path) => new URL(path, "http://cerebro.local").pathname === pathname).at(-1);
  return match ? new URL(match, "http://cerebro.local").searchParams : null;
};

describe("Attack graphs page", () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    mocks.params = { tenant_id: "example-tenant" };
    mocks.reload.mockReset().mockResolvedValue(undefined);
    mocks.useGRCQuery.mockReset().mockImplementation((path: string | null) => {
      if (!path) return idle();
      const url = new URL(path, "http://cerebro.local");
      const data = attackGraphFixtureFor(url.pathname.replace(/^\//, ""), "example-tenant", url.searchParams);
      return data ? ready(data) : idle();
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

  it("ranks paths and renders the hop flow with vulnerability badges and links", async () => {
    await act(async () => root.render(<AttackGraphsPage />));

    const cards = Array.from(container.querySelectorAll("[data-attack-path]"));
    expect(cards).toHaveLength(2);
    expect(cards[0].textContent).toContain("checkout-public");
    expect(Array.from(cards[0].querySelectorAll("[data-attack-path-step]")).map((step) => step.getAttribute("data-attack-path-step")))
      .toEqual(["entry", "exposed_resource", "traversal", "principal", "permission"]);
    const vulnerability = cards[0].querySelector("[data-attack-path-vulnerability='cve-2026-0001']");
    expect(vulnerability?.textContent).toContain("KEV");
    expect(vulnerability?.textContent).toContain("Exploit available");
    expect(vulnerability?.querySelector("a")?.getAttribute("href")).toBe("/vulnerabilities?q=CVE-2026-0001&tenant_id=example-tenant");
    const serviceLink = Array.from(cards[0].querySelectorAll("a")).find((link) => link.textContent === "checkout-api");
    expect(serviceLink?.getAttribute("href")).toBe("/inventory/urn%3Acerebro%3Aexample-tenant%3Aaws_ecs_service%3Acheckout-api?tenant_id=example-tenant");
    expect(cards[1].textContent).toContain("No open vulnerabilities");
    expect(lastRequest("/platform/graph/attack-paths/explain")).toBeNull();
  });

  it("pivots on a summary bucket and requests explanations for that vulnerability", async () => {
    await act(async () => root.render(<AttackGraphsPage />));
    const bucket = container.querySelector<HTMLButtonElement>("[data-attack-path-pivot-section='vulnerabilities'] button[aria-label='Pivot on CVE-2026-0001']");
    expect(bucket).not.toBeNull();
    await act(async () => bucket?.click());

    expect(lastRequest("/platform/graph/attack-paths")?.get("vulnerability_id")).toBe("cve-2026-0001");
    expect(lastRequest("/platform/graph/attack-paths/pivots")?.get("vulnerability_id")).toBe("cve-2026-0001");
    expect(lastRequest("/platform/graph/attack-paths/explain")?.get("vulnerability_id")).toBe("cve-2026-0001");
    expect(container.querySelectorAll("[data-attack-path]")).toHaveLength(1);
    const remediation = Array.from(container.querySelectorAll("[data-attack-path-remediation]")).map((node) => node.getAttribute("data-attack-path-remediation"));
    expect(remediation).toEqual(["patch_vulnerability", "remove_exposure", "reduce_privilege"]);
    expect(container.querySelector("[data-attack-path-explanation]")?.textContent).toContain("Upgrade openssl to 3.0.99");
  });

  it("sends exploitable-only and role pivots, and clears them", async () => {
    await act(async () => root.render(<AttackGraphsPage />));
    const exploitable = Array.from(container.querySelectorAll<HTMLButtonElement>("button")).find((button) => button.textContent === "Exploitable paths only");
    await act(async () => exploitable?.click());
    const pivotRole = Array.from(container.querySelectorAll<HTMLButtonElement>("button")).find((button) => button.textContent === "Pivot on role");
    await act(async () => pivotRole?.click());

    const params = lastRequest("/platform/graph/attack-paths");
    expect(params?.get("exploitable_only")).toBe("true");
    expect(params?.get("vulnerable_only")).toBe("true");
    expect(params?.get("principal_urn")).toBe("urn:cerebro:example-tenant:aws_iam_role:checkout-task");

    await act(async () => Array.from(container.querySelectorAll<HTMLButtonElement>("button")).find((button) => button.textContent === "Clear all")?.click());
    const cleared = lastRequest("/platform/graph/attack-paths");
    expect(cleared?.has("exploitable_only")).toBe(false);
    expect(cleared?.has("principal_urn")).toBe(false);
    expect(cleared?.get("tenant_id")).toBe("example-tenant");
  });

  it("shows an empty state when no paths match", async () => {
    mocks.params = { tenant_id: "example-tenant", vulnerability_id: "cve-2026-9999" };
    await act(async () => root.render(<AttackGraphsPage />));
    expect(container.textContent).toContain("No attack paths match these pivots.");
  });
});
