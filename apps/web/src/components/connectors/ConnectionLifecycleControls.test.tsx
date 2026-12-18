/**
 * @vitest-environment jsdom
 */
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { ConnectorConnectionSummary } from "@/lib/connectors";

const mocks = vi.hoisted(() => ({ mutate: vi.fn(), error: null as string | null }));

vi.mock("@/lib/grc-client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/grc-client")>();
  return {
    ...actual,
    useGRCMutation: () => ({
      mutate: (path: string, body: unknown, method = "POST") => mocks.mutate(path, body, method),
      saving: false,
      error: mocks.error,
      setError: vi.fn(),
    }),
  };
});

import { ConnectionActions, ConnectionSchedule, useConnectionLifecycle } from "./ConnectionLifecycleControls";

const reactActEnvironment = globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean };

const button = (container: HTMLElement, text: string) =>
  Array.from(container.querySelectorAll("button")).find((candidate) => candidate.textContent?.includes(text));

const connection: ConnectorConnectionSummary = {
  runtime_id: "okta-prod",
  source_id: "okta",
  status: "healthy",
  enabled_state: "enabled",
};

function Harness({ value, canWrite = true, onChanged }: { value: ConnectorConnectionSummary; canWrite?: boolean; onChanged: () => void }) {
  const lifecycle = useConnectionLifecycle(onChanged);
  return (
    <div>
      {lifecycle.notice && <div role="status">{lifecycle.notice}</div>}
      {lifecycle.error && <div role="alert">{lifecycle.error}</div>}
      <ConnectionSchedule connection={value} canWrite={canWrite} saving={lifecycle.saving} onChange={(seconds) => void lifecycle.setSchedule(value, seconds)} />
      <ConnectionActions
        connection={value}
        saving={lifecycle.saving}
        onPause={(enabled) => void lifecycle.setEnabled(value, enabled)}
        onSync={() => void lifecycle.syncNow(value)}
        onDelete={() => void lifecycle.retire(value)}
      />
    </div>
  );
}

describe("connection lifecycle controls", () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    mocks.mutate.mockReset().mockResolvedValue({});
    mocks.error = null;
    reactActEnvironment.IS_REACT_ACT_ENVIRONMENT = true;
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(() => {
    act(() => root.unmount());
    container.remove();
    vi.restoreAllMocks();
  });

  it("pauses a running connection and resumes a paused one", async () => {
    const onChanged = vi.fn();
    await act(async () => root.render(<Harness value={connection} onChanged={onChanged} />));
    await act(async () => button(container, "Pause")!.click());
    expect(mocks.mutate).toHaveBeenCalledWith("/source-runtimes/okta-prod", { enabled: false }, "PATCH");
    expect(onChanged).toHaveBeenCalledTimes(1);
    expect(container.textContent).toContain("okta-prod paused");

    await act(async () => root.render(<Harness value={{ ...connection, enabled_state: "disabled" }} onChanged={onChanged} />));
    expect(button(container, "Sync now")!.disabled).toBe(true);
    expect(container.textContent).toContain("Scheduled syncs are off");
    await act(async () => button(container, "Resume")!.click());
    expect(mocks.mutate).toHaveBeenLastCalledWith("/source-runtimes/okta-prod", { enabled: true }, "PATCH");
  });

  it("sets and clears the per-connection schedule", async () => {
    await act(async () => root.render(<Harness value={connection} onChanged={vi.fn()} />));
    const select = container.querySelector("select") as HTMLSelectElement;
    expect(select.value).toBe("0");
    await act(async () => {
      select.value = "21600";
      select.dispatchEvent(new Event("change", { bubbles: true }));
    });
    expect(mocks.mutate).toHaveBeenCalledWith("/source-runtimes/okta-prod", { sync_interval_seconds: 21600 }, "PATCH");
    expect(container.textContent).toContain("now syncs every 6 hours");

    await act(async () => root.render(<Harness value={{ ...connection, sync_interval_seconds: 21600, next_scheduled_sync_at: "2026-01-02T00:00:00Z" }} onChanged={vi.fn()} />));
    const scheduled = container.querySelector("select") as HTMLSelectElement;
    expect(scheduled.value).toBe("21600");
    expect(container.textContent).toContain("Next ");
    await act(async () => {
      scheduled.value = "0";
      scheduled.dispatchEvent(new Event("change", { bubbles: true }));
    });
    expect(mocks.mutate).toHaveBeenLastCalledWith("/source-runtimes/okta-prod", { sync_interval_seconds: 0 }, "PATCH");
  });

  it("keeps an unlisted stored interval selectable", async () => {
    await act(async () => root.render(<Harness value={{ ...connection, sync_interval_seconds: 7200 }} onChanged={vi.fn()} />));
    const select = container.querySelector("select") as HTMLSelectElement;
    expect(select.value).toBe("7200");
    expect(select.selectedOptions[0].textContent).toBe("Every 2 hours");
  });

  it("syncs one bounded page now", async () => {
    await act(async () => root.render(<Harness value={connection} onChanged={vi.fn()} />));
    await act(async () => button(container, "Sync now")!.click());
    expect(mocks.mutate).toHaveBeenCalledWith("/source-runtimes/okta-prod/sync?page_limit=1", undefined, "POST");
    expect(container.textContent).toContain("Scheduled syncs continue from there");
  });

  it("retires only after confirmation and reports what it cleaned up", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValueOnce(true);
    mocks.mutate.mockResolvedValue({ runtime_id: "okta-prod", deleted: true, credentials_revoked: 1, findings_resolved: 3 });
    await act(async () => root.render(<Harness value={connection} onChanged={vi.fn()} />));

    await act(async () => button(container, "Delete")!.click());
    expect(mocks.mutate).not.toHaveBeenCalled();
    await act(async () => button(container, "Delete")!.click());
    expect(confirm).toHaveBeenCalledTimes(2);
    expect(confirm.mock.calls[1][0]).toContain("revokes its stored credentials");
    expect(mocks.mutate).toHaveBeenCalledWith("/source-runtimes/okta-prod", undefined, "DELETE");
    expect(container.textContent).toContain("1 credential revoked, 3 findings resolved");
  });

  it("explains a lease conflict in plain words", async () => {
    mocks.error = "Cerebro request failed (409) for /source-runtimes/okta-prod: source runtime lease is held";
    await act(async () => root.render(<Harness value={connection} onChanged={vi.fn()} />));
    expect(container.querySelector("[role=alert]")?.textContent).toBe("A sync is running for this connection. Try again when it finishes.");
  });

  it("shows the schedule as text for read-only viewers", async () => {
    await act(async () => root.render(<Harness value={{ ...connection, sync_interval_seconds: 86400 }} canWrite={false} onChanged={vi.fn()} />));
    expect(container.querySelector("select")).toBeNull();
    expect(container.textContent).toContain("Daily");
  });
});
