"use client";

import { useCallback, useState } from "react";
import { Pause, Play, RefreshCw, Trash2 } from "lucide-react";

import { displayDate } from "@/lib/grc";
import { useGRCMutation } from "@/lib/grc-client";
import {
  connectionPaused,
  sourceRuntimeLifecycleErrorMessage,
  sourceRuntimePath,
  sourceRuntimeSyncIntervalLabel,
  sourceRuntimeSyncIntervalOptions,
  sourceRuntimeSyncPath,
  type ConnectorConnectionSummary,
  type SourceRuntimeLifecycleUpdate,
  type SourceRuntimeRetireResult,
} from "@/lib/connectors";

const buttonClass = "secondary-button inline-flex items-center gap-1 px-2.5 py-1.5 text-[12px] disabled:opacity-50";

function scheduleDetail(connection: ConnectorConnectionSummary) {
  if (connectionPaused(connection)) return "Scheduled syncs are off";
  if (!connection.sync_interval_seconds) return "Follows the orchestrator cadence";
  return connection.next_scheduled_sync_at ? `Next ${displayDate(connection.next_scheduled_sync_at)}` : "Due on the next pass";
}

export function ConnectionSchedule({
  connection,
  canWrite,
  saving,
  onChange,
}: {
  connection: ConnectorConnectionSummary;
  canWrite: boolean;
  saving: boolean;
  onChange: (seconds: number) => void;
}) {
  const current = connection.sync_interval_seconds ?? 0;
  const known = sourceRuntimeSyncIntervalOptions.some((option) => option.value === current);
  return (
    <div className="min-w-[170px]">
      {canWrite ? (
        <select
          aria-label={`Sync schedule for ${connection.runtime_id}`}
          className="control-input w-full px-2 py-1 text-[12px]"
          value={current}
          disabled={saving}
          onChange={(event) => onChange(Number(event.target.value))}
        >
          {!known && <option value={current}>{sourceRuntimeSyncIntervalLabel(current)}</option>}
          {sourceRuntimeSyncIntervalOptions.map((option) => (
            <option key={option.value} value={option.value}>{option.label}</option>
          ))}
        </select>
      ) : (
        <div>{sourceRuntimeSyncIntervalLabel(current)}</div>
      )}
      <div className="mt-0.5 text-[11px] text-[var(--text-muted)]">{scheduleDetail(connection)}</div>
    </div>
  );
}

export function ConnectionActions({
  connection,
  saving,
  onPause,
  onSync,
  onDelete,
}: {
  connection: ConnectorConnectionSummary;
  saving: boolean;
  onPause: (enabled: boolean) => void;
  onSync: () => void;
  onDelete: () => void;
}) {
  const paused = connectionPaused(connection);
  return (
    <div className="flex items-center gap-1.5 whitespace-nowrap">
      <button
        type="button"
        className={buttonClass}
        disabled={saving || paused}
        title={paused ? "Resume the connection to sync it" : "Sync one page now; scheduled syncs continue the rest"}
        onClick={onSync}
      >
        <RefreshCw className="h-3 w-3" />
        Sync now
      </button>
      <button type="button" className={buttonClass} disabled={saving} onClick={() => onPause(paused)}>
        {paused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
        {paused ? "Resume" : "Pause"}
      </button>
      <button
        type="button"
        className={`${buttonClass} text-red-600 dark:text-red-300`}
        disabled={saving}
        onClick={() => {
          if (!window.confirm(
            `Delete connection ${connection.runtime_id}? Cerebro stops syncing it, revokes its stored credentials, and resolves its open findings. Graph history stays.`,
          )) return;
          onDelete();
        }}
      >
        <Trash2 className="h-3 w-3" />
        Delete
      </button>
    </div>
  );
}

// useConnectionLifecycle runs the lifecycle writes for connector runtimes and
// keeps one status line for the whole table.
export function useConnectionLifecycle(onChanged: () => void) {
  const { mutate, saving, error } = useGRCMutation<unknown>();
  const [notice, setNotice] = useState("");

  const run = useCallback(async (action: () => Promise<string>) => {
    setNotice("");
    try {
      setNotice(await action());
      onChanged();
    } catch {
      // surfaced through the mutation error
    }
  }, [onChanged]);

  const setEnabled = useCallback((connection: ConnectorConnectionSummary, enabled: boolean) => run(async () => {
    const body: SourceRuntimeLifecycleUpdate = { enabled };
    await mutate(sourceRuntimePath(connection.runtime_id), body, "PATCH");
    return enabled ? `${connection.runtime_id} resumed.` : `${connection.runtime_id} paused. Scheduled syncs skip it until you resume it.`;
  }), [mutate, run]);

  const setSchedule = useCallback((connection: ConnectorConnectionSummary, seconds: number) => run(async () => {
    const body: SourceRuntimeLifecycleUpdate = { sync_interval_seconds: seconds };
    await mutate(sourceRuntimePath(connection.runtime_id), body, "PATCH");
    return `${connection.runtime_id} now syncs ${sourceRuntimeSyncIntervalLabel(seconds).toLowerCase()}.`;
  }), [mutate, run]);

  const syncNow = useCallback((connection: ConnectorConnectionSummary) => run(async () => {
    await mutate(sourceRuntimeSyncPath(connection.runtime_id, 1), undefined, "POST");
    return `Synced a page of ${connection.runtime_id}. Scheduled syncs continue from there.`;
  }), [mutate, run]);

  const retire = useCallback((connection: ConnectorConnectionSummary) => run(async () => {
    const result = (await mutate(sourceRuntimePath(connection.runtime_id), undefined, "DELETE")) as SourceRuntimeRetireResult | undefined;
    const revoked = result?.credentials_revoked ?? 0;
    const resolved = result?.findings_resolved ?? 0;
    return `${connection.runtime_id} deleted. ${revoked} credential${revoked === 1 ? "" : "s"} revoked, ${resolved} finding${resolved === 1 ? "" : "s"} resolved.`;
  }), [mutate, run]);

  return {
    saving,
    notice,
    error: error ? sourceRuntimeLifecycleErrorMessage(error) : null,
    setEnabled,
    setSchedule,
    syncNow,
    retire,
  };
}
