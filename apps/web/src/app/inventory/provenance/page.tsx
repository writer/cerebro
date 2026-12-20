"use client";

import Link from "next/link";
import { useMemo } from "react";

import { AppliedFilterChips, Badge, DataStateBanner, EmptyBlock, ErrorBlock, LoadingBlock, MetricCard, PageHeader, Panel } from "@/components/grc/Primitives";
import { useDebouncedValue, useGRCQuery } from "@/lib/grc-client";
import {
  PROVENANCE_CLASSES,
  PROVENANCE_TOOLS,
  countFor,
  manualShare,
  provenanceClassLabel,
  provenanceExplainPath,
  provenanceIncomplete,
  provenanceSummaryPath,
  provenanceToolLabel,
  type ProvenanceExplainResponse,
  type ProvenanceStackSummary,
  type ProvenanceSummaryResponse,
} from "@/lib/provenance";
import { useQueryParamState } from "@/lib/query-params";

const inputClass = "control-input mt-1 w-full px-3 py-1.5 text-[13px]";
const labelClass = "text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]";
const cellClass = "px-3 py-2 text-[13px]";

const classTone: Record<string, "success" | "warning" | "danger" | "neutral"> = {
  gitops: "success",
  iac_unattributed: "warning",
  manual: "danger",
  unknown: "neutral",
};

function StackRow({ stack }: { stack: ProvenanceStackSummary }) {
  return (
    <tr className="border-t border-[color:var(--border)]" data-provenance-stack={stack.stack_urn || stack.tool}>
      <td className={cellClass}>{stack.stack || <span className="text-[var(--text-muted)]">No IaC stack</span>}</td>
      <td className={cellClass}>{provenanceToolLabel(stack.tool)}</td>
      <td className={cellClass}>{stack.repository || <span className="text-[var(--text-muted)]">Not linked</span>}</td>
      <td className={`${cellClass} text-right`}>{stack.counts.resources.toLocaleString()}</td>
      {PROVENANCE_CLASSES.map((value) => (
        <td key={value} className={`${cellClass} text-right`}>{countFor(stack.counts, value).toLocaleString()}</td>
      ))}
    </tr>
  );
}

function ExplainPanel({ explanation }: { explanation: ProvenanceExplainResponse }) {
  const { provenance } = explanation;
  const changes = explanation.changes ?? [];
  return (
    <div className="space-y-4 p-4" data-provenance-explain>
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[14px] font-semibold">{explanation.resource.label || explanation.resource.urn}</span>
        <Badge value={provenanceClassLabel(provenance.class)} />
        <span className="text-[12px] text-[var(--text-muted)]">{provenanceToolLabel(provenance.tool)}</span>
      </div>
      <dl className="grid grid-cols-1 gap-2 text-[13px] md:grid-cols-2">
        <div><dt className={labelClass}>Stack</dt><dd>{provenance.stack || "None"}</dd></div>
        <div><dt className={labelClass}>Repository</dt><dd>{provenance.repository || "Not linked"}</dd></div>
        <div><dt className={labelClass}>Last attributed actor</dt><dd>{provenance.actor || "None"}</dd></div>
        <div><dt className={labelClass}>Evidence</dt><dd>{(provenance.evidence ?? []).join(", ") || "None"}</dd></div>
      </dl>
      {changes.length > 0 ? (
        <table className="w-full">
          <thead>
            <tr className={labelClass}>
              <th className="px-3 py-1 text-left">When</th>
              <th className="px-3 py-1 text-left">Principal</th>
              <th className="px-3 py-1 text-left">Actor class</th>
              <th className="px-3 py-1 text-left">Event</th>
              <th className="px-3 py-1 text-left">Trusted repositories</th>
            </tr>
          </thead>
          <tbody>
            {changes.map((change) => (
              <tr key={`${change.principal_urn}-${change.at ?? ""}`} className="border-t border-[color:var(--border)]">
                <td className={cellClass}>{change.at || "Unknown"}</td>
                <td className={cellClass}>{change.principal_label || change.principal_urn}</td>
                <td className={cellClass}>{change.actor_class}</td>
                <td className={cellClass}>{change.event_name || ""}</td>
                <td className={cellClass}>{(change.repositories ?? []).join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <EmptyBlock label="No attributed changes were found for this resource." />
      )}
      <Link className="text-[13px] text-[var(--primary)]" href={`/inventory/${encodeURIComponent(explanation.resource.urn)}`}>
        Open the inventory record
      </Link>
    </div>
  );
}

export default function InventoryProvenancePage() {
  const [tenantID] = useQueryParamState("tenant_id");
  const [workspaceID] = useQueryParamState("workspace_id");
  const [account, setAccount] = useQueryParamState("account");
  const [classFilter, setClassFilter] = useQueryParamState("class");
  const [toolFilter, setToolFilter] = useQueryParamState("tool");
  const [urn, setURN] = useQueryParamState("urn");
  const scope = { tenant_id: tenantID.trim() || undefined, workspace_id: workspaceID.trim() || undefined };
  const debouncedAccount = useDebouncedValue(account.trim());
  const debouncedURN = useDebouncedValue(urn.trim());

  const summaryQuery = useGRCQuery<ProvenanceSummaryResponse>(
    provenanceSummaryPath({ ...scope, account: debouncedAccount, class: classFilter, tool: toolFilter }),
  );
  const explainQuery = useGRCQuery<ProvenanceExplainResponse>(provenanceExplainPath(debouncedURN, scope));

  const summary = summaryQuery.data;
  const totals = summary?.totals;
  const accounts = useMemo(() => summary?.accounts ?? [], [summary?.accounts]);
  const metricState = summaryQuery.error ? "error" : summaryQuery.loading && !summary ? "loading" : "ready";
  const manualPercent = Math.round(manualShare(totals) * 100);

  const chips = [
    { label: "Account", value: account.trim(), onClear: () => setAccount("") },
    { label: "Class", value: classFilter ? provenanceClassLabel(classFilter) : "", onClear: () => setClassFilter("") },
    { label: "Tool", value: toolFilter ? provenanceToolLabel(toolFilter) : "", onClear: () => setToolFilter("") },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Provenance"
        description="How cloud resources were built: through GitOps, through IaC without a linked repository, or changed by hand outside GitOps."
        contractId="inventory-provenance"
      />

      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <label className="block">
          <span className={labelClass}>Account</span>
          <input className={inputClass} value={account} onChange={(event) => setAccount(event.target.value)} placeholder="Account ID" />
        </label>
        <label className="block">
          <span className={labelClass}>Class</span>
          <select className={inputClass} value={classFilter} onChange={(event) => setClassFilter(event.target.value)}>
            <option value="">All classes</option>
            {PROVENANCE_CLASSES.map((value) => <option key={value} value={value}>{provenanceClassLabel(value)}</option>)}
          </select>
        </label>
        <label className="block">
          <span className={labelClass}>Tool</span>
          <select className={inputClass} value={toolFilter} onChange={(event) => setToolFilter(event.target.value)}>
            <option value="">All tools</option>
            {PROVENANCE_TOOLS.map((value) => <option key={value} value={value}>{provenanceToolLabel(value)}</option>)}
          </select>
        </label>
      </div>
      <AppliedFilterChips filters={chips} />

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {PROVENANCE_CLASSES.map((value) => (
          <MetricCard
            key={value}
            label={provenanceClassLabel(value)}
            value={countFor(totals, value).toLocaleString()}
            detail={value === "manual" && totals?.resources ? `${manualPercent}% of classified resources` : undefined}
            intent={classTone[value]}
            state={metricState}
          />
        ))}
      </div>

      {provenanceIncomplete(summary?.completeness) ? (
        <DataStateBanner state="partial" subject="Provenance" detail="Some reads hit their bounds, so counts cover a sample of resources. Narrow by account to see more." />
      ) : null}

      {summaryQuery.error ? (
        <ErrorBlock error={summaryQuery.error} onRetry={() => void summaryQuery.reload()} />
      ) : !summary && summaryQuery.loading ? (
        <LoadingBlock label="Loading provenance..." />
      ) : accounts.length === 0 ? (
        <EmptyBlock label="No classified cloud resources match these filters." />
      ) : (
        accounts.map((entry) => (
          <Panel key={entry.account} title={`Account ${entry.account}`} description={`${entry.counts.resources.toLocaleString()} resources`}>
            <div className="overflow-x-auto">
              <table className="w-full" data-provenance-account={entry.account}>
                <thead>
                  <tr className={labelClass}>
                    <th className="px-3 py-1 text-left">Stack</th>
                    <th className="px-3 py-1 text-left">Tool</th>
                    <th className="px-3 py-1 text-left">Repository</th>
                    <th className="px-3 py-1 text-right">Resources</th>
                    {PROVENANCE_CLASSES.map((value) => <th key={value} className="px-3 py-1 text-right">{provenanceClassLabel(value)}</th>)}
                  </tr>
                </thead>
                <tbody>
                  {(entry.stacks ?? []).map((stack) => <StackRow key={stack.stack_urn || `${entry.account}-${stack.tool}`} stack={stack} />)}
                </tbody>
              </table>
            </div>
          </Panel>
        ))
      )}

      <Panel title="Explain a resource" description="Paste a resource URN to see the stack, repository, and changes behind its classification.">
        <div className="space-y-3 p-4">
          <label className="block">
            <span className={labelClass}>Resource URN</span>
            <input className={inputClass} value={urn} onChange={(event) => setURN(event.target.value)} placeholder="urn:cerebro:..." />
          </label>
          {explainQuery.error ? (
            <ErrorBlock error={explainQuery.error} onRetry={() => void explainQuery.reload()} />
          ) : explainQuery.loading && !explainQuery.data ? (
            <LoadingBlock label="Loading explanation..." />
          ) : explainQuery.data ? (
            <ExplainPanel explanation={explainQuery.data} />
          ) : null}
        </div>
      </Panel>
    </div>
  );
}
