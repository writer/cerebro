/**
 * @vitest-environment jsdom
 */
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { CurrentUser } from "@/lib/identity";

const mocks = vi.hoisted(() => ({
  sourceID: "strix",
  search: "",
  connectorResponse: null as unknown,
  connectorError: null as string | null,
  requestedPaths: [] as string[],
}));

const result = <T,>(data: T, error: string | null = null) => ({
  data: error ? null : data,
  durationMs: null,
  error,
  lastSuccessfulAt: 1,
  loading: false,
  reload: vi.fn(),
  state: error ? "error" : "ready",
});

vi.mock("next/navigation", () => ({
  useParams: () => ({ sourceID: mocks.sourceID }),
  useSearchParams: () => new URLSearchParams(mocks.search),
}));

vi.mock("@/components/providers", () => ({
  useApiKey: () => ({ apiKey: null }),
  useCurrentUser: () => ({
    actor: "admin@example.com",
    error: null,
    loading: false,
    user: { actorId: "admin", actorLabel: "Admin", displayName: "Admin", initials: "A", source: "sso-session", entitlements: { scopes: ["cerebro.vulnerabilities.write"] } } as CurrentUser,
  }),
}));

vi.mock("@/components/connectors/ConnectorSetupForm", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/components/connectors/ConnectorSetupForm")>();
  return { ...actual, default: () => <div data-testid="connector-setup-form">Connector setup form</div> };
});

vi.mock("@/lib/grc-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/grc-client")>();
  return {
    ...actual,
    useDebouncedValue: (value: string) => value,
    useGRCMutation: () => ({ mutate: vi.fn(), saving: false, error: null, setError: vi.fn() }),
    useGRCQuery: (path: string | null) => {
      if (path) mocks.requestedPaths.push(path);
      if (path?.startsWith("/vulnerabilities/profiles")) {
        return result({ profiles: [{ tenant_id: "t", id: "vulnview-prod", source_id: "vulnview", display_name: "VulnView prod", format: "vulnview", enabled: true, mapping_version: 1, transports: [], pull_kind: "s3", last_status: "healthy" }] });
      }
      if (path?.startsWith("/connectors/")) return result(mocks.connectorResponse, mocks.connectorError);
      return result({ connectors: [] });
    },
  };
});

import ConnectorDetailPage from "./page";

const reactActEnvironment = globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean };

const vulnviewConnector = {
  connector: { source_id: "vulnview", name: "VulnView", display_name: "VulnView", description: "VulnView source.", setup_allowed: true },
  summary: { status: "not_configured" },
  connections: [],
  activity: [],
};

describe("integration detail page", () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    mocks.sourceID = "strix";
    mocks.search = "";
    mocks.connectorResponse = null;
    mocks.connectorError = null;
    mocks.requestedPaths = [];
    reactActEnvironment.IS_REACT_ACT_ENVIRONMENT = true;
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(() => {
    act(() => root.unmount());
    container.remove();
  });

  it("renders a feed-only vulnerability integration without loading a connector", async () => {
    mocks.search = "tab=setup";
    await act(async () => root.render(<ConnectorDetailPage />));

    expect(container.querySelector("h1")?.textContent).toBe("Strix");
    expect(container.textContent).toContain("Vulnerability management");
    expect(container.textContent).toContain("Choose Delivery Method");
    expect(container.textContent).not.toContain("Connector source was not found");
    expect(mocks.requestedPaths.some((path) => path.startsWith("/connectors/"))).toBe(false);
  });

  it("offers both the graph connector and the findings feed on a merged vendor's setup tab", async () => {
    mocks.sourceID = "vulnview";
    mocks.search = "tab=setup";
    mocks.connectorResponse = vulnviewConnector;
    await act(async () => root.render(<ConnectorDetailPage />));

    expect(container.textContent).toContain("What do you want to connect?");
    expect(container.querySelector('[data-setup-kind="connector"]')?.getAttribute("aria-checked")).toBe("true");
    expect(container.querySelector('[data-testid="connector-setup-form"]')).not.toBeNull();
    expect(container.querySelector('img[alt="VulnView logo"]')).not.toBeNull();

    await act(async () => (container.querySelector('[data-setup-kind="feed"]') as HTMLButtonElement).click());
    expect(container.querySelector('[data-testid="connector-setup-form"]')).toBeNull();
    expect(container.textContent).toContain("Add Vulnerability Feed");
    expect(container.querySelector('[data-transport="s3"]')?.getAttribute("aria-checked")).toBe("true");
  });

  it("shows a merged vendor's feeds on the connections tab", async () => {
    mocks.sourceID = "vulnview";
    mocks.search = "tab=connections";
    mocks.connectorResponse = vulnviewConnector;
    await act(async () => root.render(<ConnectorDetailPage />));

    expect(container.querySelector('[data-vulnerability-feed="vulnview-prod"]')).not.toBeNull();
    expect(container.textContent).not.toContain("This connector is not configured yet");
  });

  it("keeps a vendor's feed page usable when its connector fails to load", async () => {
    mocks.sourceID = "vulnview";
    mocks.connectorError = "Cerebro request failed (404) for /connectors/vulnview";
    await act(async () => root.render(<ConnectorDetailPage />));

    expect(container.querySelector("h1")?.textContent).toBe("VulnView");
    expect(container.textContent).toContain("The VulnView graph connector could not load");
    expect(container.textContent).toContain("Vulnerability Findings Feeds");
  });

  it("ignores a connector response for a different source", async () => {
    mocks.sourceID = "vulnview";
    mocks.connectorResponse = { ...vulnviewConnector, connector: { source_id: "okta", name: "Okta" } };
    await act(async () => root.render(<ConnectorDetailPage />));

    expect(container.querySelector("h1")?.textContent).toBe("VulnView");
    expect(container.textContent).not.toContain("Okta");
  });
});
