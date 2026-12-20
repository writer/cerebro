"use client";

import Link from "next/link";
import { Fragment, useCallback, useMemo, useState } from "react";

import { AppliedFilterChips, DataStateBanner, EmptyBlock, MetricCard, PageHeader, Panel, RiskBadge } from "@/components/grc/Primitives";
import {
  ATTACK_GRAPH_PARAMS,
  PIVOT_BUCKET_SECTIONS,
  attackPathExplainPath,
  attackPathKey,
  attackPathPivotsPath,
  attackPathStepRoleLabel,
  attackPathSteps,
  attackPathsPath,
  inventoryHref,
  parseBooleanParam,
  pivotBucketLabel,
  probabilityLabel,
  uniquePathVulnerabilities,
  vulnerabilityBadges,
  vulnerabilityDisplayID,
  vulnerabilityHref,
  type AttackGraphQuery,
  type AttackPath,
  type AttackPathExplanation,
  type AttackPathPivotSummary,
  type AttackPathResult,
  type AttackPathVulnerability,
  type VulnerabilityBadge,
} from "@/lib/attack-graphs";
import { countLabel } from "@/lib/format";
import { humanize } from "@/lib/grc";
import { useDebouncedValue, useGRCQuery } from "@/lib/grc-client";
import { useQueryParamState } from "@/lib/query-params";
import type { RuntimeState } from "@/lib/runtime-state";

const inputClass = "mt-1 w-full rounded-md border border-[color:var(--border)] bg-[var(--surface)] px-3 py-1.5 text-[13px] text-[var(--text-primary)] focus:outline-none focus:ring-1 focus:ring-indigo-400/30";
const labelClass = "text-[11px] font-medium uppercase tracking-wider text-[var(--text-muted)]";
const toggleClass = (active: boolean) =>
  `inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[12px] font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/60 ${active
    ? "border-indigo-400 bg-indigo-50 text-indigo-700 dark:bg-indigo-500/15 dark:text-indigo-200"
    : "border-[color:var(--border)] text-[var(--text-secondary)] hover:border-[color:var(--border-strong)] hover:text-[var(--text-primary)]"}`;
const linkClass = "text-indigo-600 hover:text-indigo-800 dark:text-indigo-300 dark:hover:text-indigo-200";
const badgeToneClass: Record<VulnerabilityBadge["tone"], string> = {
  critical: "bg-red-100 text-red-800 dark:bg-red-500/20 dark:text-red-100",
  high: "bg-orange-100 text-orange-800 dark:bg-orange-500/20 dark:text-orange-100",
  medium: "bg-amber-100 text-amber-900 dark:bg-amber-500/20 dark:text-amber-100",
  low: "bg-slate-100 text-slate-700 dark:bg-slate-500/20 dark:text-slate-200",
  neutral: "bg-emerald-50 text-emerald-800 dark:bg-emerald-500/15 dark:text-emerald-100",
};

type PivotKey = keyof typeof ATTACK_GRAPH_PARAMS;

function VulnerabilityBadges({ vulnerability }: { vulnerability: AttackPathVulnerability }) {
  return (
    <>
      {vulnerabilityBadges(vulnerability).map((badge) => (
        <span key={badge.label} className={`inline-flex items-center rounded-full px-2 py-0.5 text-[10px] font-semibold tracking-wide ${badgeToneClass[badge.tone]}`}>
          {badge.label}
        </span>
      ))}
    </>
  );
}

function VulnerabilityRow({
  onPivot,
  tenantID,
  vulnerability,
}: {
  onPivot: (key: PivotKey, value: string) => void;
  tenantID: string;
  vulnerability: AttackPathVulnerability;
}) {
  const displayID = vulnerabilityDisplayID(vulnerability.id);
  const packageLabel = vulnerability.package
    ? `${vulnerability.package}${vulnerability.package_version ? `@${vulnerability.package_version}` : ""}${vulnerability.fixed_version ? ` (fix ${vulnerability.fixed_version})` : ""}`
    : "";
  return (
    <li className="flex flex-wrap items-center gap-2 py-1.5 text-[12px]" data-attack-path-vulnerability={vulnerability.id}>
      <Link href={vulnerabilityHref(vulnerability.id, tenantID)} className={`font-mono font-semibold ${linkClass}`}>{displayID}</Link>
      <VulnerabilityBadges vulnerability={vulnerability} />
      {vulnerability.cvss !== undefined && <span className="text-[var(--text-muted)]">CVSS {vulnerability.cvss}</span>}
      {packageLabel && (
        <button type="button" className="font-mono text-[var(--text-secondary)] hover:text-[var(--text-primary)]" onClick={() => onPivot("packageName", vulnerability.package ?? "")} aria-label={`Pivot on package ${vulnerability.package}`}>
          {packageLabel}
        </button>
      )}
      <span className="text-[var(--text-muted)]">
        on <Link href={inventoryHref(vulnerability.carrier.urn, tenantID)} className={linkClass}>{vulnerability.carrier.label || vulnerability.carrier.urn}</Link>
      </span>
      <button type="button" className={toggleClass(false)} onClick={() => onPivot("vulnerabilityID", vulnerability.id)} aria-label={`Pivot on ${displayID}`}>
        Pivot
      </button>
    </li>
  );
}

function PathFlow({ path, tenantID }: { path: AttackPath; tenantID: string }) {
  const steps = attackPathSteps(path);
  return (
    <ol className="flex flex-wrap items-stretch gap-y-3" aria-label="Attack path steps" data-attack-path-flow>
      {steps.map((step, index) => {
        const vulnerabilities = step.vulnerabilities ?? [];
        const exploitable = vulnerabilities.some((vulnerability) => vulnerability.exploitable);
        return (
          <Fragment key={step.node.urn}>
            {index > 0 && (
              <li aria-hidden="true" className="flex flex-col items-center justify-center px-2 text-[10px] text-[var(--text-muted)]">
                <span className="font-mono">{step.relation ?? ""}</span>
                <span className="text-[14px] leading-none">&rarr;</span>
              </li>
            )}
            <li
              className={`min-w-[9rem] max-w-[14rem] rounded-lg border px-3 py-2 ${exploitable ? "border-red-300 bg-red-50/60 dark:border-red-500/40 dark:bg-red-500/10" : vulnerabilities.length > 0 ? "border-amber-300 bg-amber-50/60 dark:border-amber-500/40 dark:bg-amber-500/10" : "border-[color:var(--border)] bg-[var(--surface-muted)]"}`}
              data-attack-path-step={step.role}
            >
              <div className="text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">{attackPathStepRoleLabel(step.role)}</div>
              <Link href={inventoryHref(step.node.urn, tenantID)} className={`block truncate text-[13px] font-medium ${linkClass}`} title={step.node.urn}>
                {step.node.label || step.node.urn}
              </Link>
              <div className="truncate font-mono text-[10px] text-[var(--text-muted)]">{step.node.entity_type}</div>
              {vulnerabilities.length > 0 && (
                <div className="mt-1 flex flex-wrap gap-1">
                  <span className="text-[10px] font-semibold text-[var(--text-secondary)]">{countLabel(new Set(vulnerabilities.map((vulnerability) => vulnerability.id)).size, "vulnerability", "vulnerabilities")}</span>
                  {vulnerabilities.some((vulnerability) => vulnerability.known_exploited) && <span className={`rounded-full px-1.5 text-[10px] font-semibold ${badgeToneClass.critical}`}>KEV</span>}
                </div>
              )}
            </li>
          </Fragment>
        );
      })}
    </ol>
  );
}

function PathCard({
  onPivot,
  path,
  rank,
  tenantID,
}: {
  onPivot: (key: PivotKey, value: string) => void;
  path: AttackPath;
  rank: number;
  tenantID: string;
}) {
  const vulnerabilities = uniquePathVulnerabilities(path);
  const risk = path.risk;
  return (
    <article className="rounded-lg border border-[color:var(--border)] p-4" data-attack-path={attackPathKey(path)}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <span className="text-[12px] font-semibold tabular-nums text-[var(--text-muted)]">#{rank}</span>
          <RiskBadge score={risk.score} level={risk.level} />
          <span className="text-[13px] font-semibold text-[var(--text-primary)]">
            {path.exposed_resource.label || path.exposed_resource.urn} &rarr; {path.principal.label || path.principal.urn}
          </span>
          <span className="text-[12px] text-[var(--text-muted)]">{humanize(path.access_relation)} {path.permission.label || path.permission.urn}</span>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className={toggleClass(false)} onClick={() => onPivot("assetURN", path.exposed_resource.urn)}>Pivot on asset</button>
          <button type="button" className={toggleClass(false)} onClick={() => onPivot("principalURN", path.principal.urn)}>Pivot on role</button>
        </div>
      </div>
      <div className="mt-3 overflow-x-auto">
        <PathFlow path={path} tenantID={tenantID} />
      </div>
      {vulnerabilities.length > 0 ? (
        <ul className="mt-3 divide-y divide-[color:var(--border)]" aria-label="Vulnerabilities on this path">
          {vulnerabilities.map((vulnerability) => (
            <VulnerabilityRow key={vulnerability.urn || vulnerability.id} onPivot={onPivot} tenantID={tenantID} vulnerability={vulnerability} />
          ))}
        </ul>
      ) : (
        <p className="mt-3 text-[12px] text-[var(--text-muted)]">No open vulnerabilities are linked to the workloads on this path.</p>
      )}
      <details className="mt-3 text-[12px]" data-attack-path-score>
        <summary className="cursor-pointer text-[var(--text-secondary)]">
          Score {risk.score}: {probabilityLabel(risk.probability)} likelihood &times; {probabilityLabel(risk.value)} target value
        </summary>
        <div className="mt-2 text-[var(--text-secondary)]">
          Exploit probability {probabilityLabel(risk.exploit_probability)} from {countLabel(risk.vulnerability_count, "open vulnerability", "open vulnerabilities")}
          {risk.known_exploited_vulnerabilities > 0 && <>, {risk.known_exploited_vulnerabilities} known exploited</>}. Model {risk.model_version}.
        </div>
        <table className="mt-2 w-full text-left">
          <thead className="text-[var(--text-muted)]">
            <tr><th className="py-1 font-medium">Hop</th><th className="py-1 font-medium">Relation</th><th className="py-1 font-medium">Probability</th><th className="py-1 font-medium">Basis</th></tr>
          </thead>
          <tbody>
            {risk.hops.map((hop) => (
              <tr key={`${hop.from.urn}-${hop.relation}-${hop.to.urn}`} className="border-t border-[color:var(--border)]">
                <td className="py-1">{hop.from.label || hop.from.urn} &rarr; {hop.to.label || hop.to.urn}</td>
                <td className="py-1 font-mono">{hop.relation}</td>
                <td className="py-1 tabular-nums">{probabilityLabel(hop.probability)}</td>
                <td className="py-1">{humanize(hop.basis)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <Link href="/developer/scoring" className={`mt-2 inline-block ${linkClass}`}>How paths are scored</Link>
      </details>
    </article>
  );
}

export default function AttackGraphsPage() {
  const [tenantID] = useQueryParamState("tenant_id");
  const [accountID, setAccountID] = useQueryParamState(ATTACK_GRAPH_PARAMS.accountID);
  const [assetURN, setAssetURN] = useQueryParamState(ATTACK_GRAPH_PARAMS.assetURN);
  const [principalURN, setPrincipalURN] = useQueryParamState(ATTACK_GRAPH_PARAMS.principalURN);
  const [vulnerabilityID, setVulnerabilityID] = useQueryParamState(ATTACK_GRAPH_PARAMS.vulnerabilityID);
  const [packageName, setPackageName] = useQueryParamState(ATTACK_GRAPH_PARAMS.packageName);
  const [region, setRegion] = useQueryParamState(ATTACK_GRAPH_PARAMS.region);
  const [repository, setRepository] = useQueryParamState(ATTACK_GRAPH_PARAMS.repository);
  const [entryEntityType, setEntryEntityType] = useQueryParamState(ATTACK_GRAPH_PARAMS.entryEntityType);
  const [vulnerableParam, setVulnerableOnly] = useQueryParamState(ATTACK_GRAPH_PARAMS.vulnerableOnly);
  const [exploitableParam, setExploitableOnly] = useQueryParamState(ATTACK_GRAPH_PARAMS.exploitableOnly);
  const [showAll, setShowAll] = useState(false);
  const tenant = tenantID.trim();

  const setters: Record<PivotKey, (value: string) => void> = useMemo(() => ({
    accountID: setAccountID,
    assetURN: setAssetURN,
    principalURN: setPrincipalURN,
    vulnerabilityID: setVulnerabilityID,
    packageName: setPackageName,
    region: setRegion,
    repository: setRepository,
    entryEntityType: setEntryEntityType,
    vulnerableOnly: setVulnerableOnly,
    exploitableOnly: setExploitableOnly,
  }), [setAccountID, setAssetURN, setEntryEntityType, setExploitableOnly, setPackageName, setPrincipalURN, setRegion, setRepository, setVulnerabilityID, setVulnerableOnly]);
  const pivot = useCallback((key: PivotKey, value: string) => setters[key](value), [setters]);
  const clearAll = useCallback(() => Object.values(setters).forEach((setter) => setter("")), [setters]);

  const debouncedAccountID = useDebouncedValue(accountID);
  const debouncedAssetURN = useDebouncedValue(assetURN);
  const debouncedPrincipalURN = useDebouncedValue(principalURN);
  const debouncedVulnerabilityID = useDebouncedValue(vulnerabilityID);
  const debouncedPackageName = useDebouncedValue(packageName);
  const debouncedRegion = useDebouncedValue(region);
  const debouncedRepository = useDebouncedValue(repository);
  const debouncedEntryEntityType = useDebouncedValue(entryEntityType);
  const query: AttackGraphQuery = {
    tenantID: tenant,
    accountID: debouncedAccountID,
    assetURN: debouncedAssetURN,
    principalURN: debouncedPrincipalURN,
    vulnerabilityID: debouncedVulnerabilityID,
    packageName: debouncedPackageName,
    region: debouncedRegion,
    repository: debouncedRepository,
    entryEntityType: debouncedEntryEntityType,
    vulnerableOnly: parseBooleanParam(vulnerableParam),
    exploitableOnly: parseBooleanParam(exploitableParam),
  };
  const paths = useGRCQuery<AttackPathResult>(attackPathsPath(query));
  const summary = useGRCQuery<AttackPathPivotSummary>(attackPathPivotsPath(query));
  const explanation = useGRCQuery<AttackPathExplanation>(attackPathExplainPath(query));

  const rows = paths.data?.paths ?? [];
  const visibleRows = showAll ? rows : rows.slice(0, 10);
  const top = rows[0];
  const summaryData = summary.data;
  const metricState: RuntimeState = summary.state === "stale" || summary.state === "empty" ? "ready" : summary.state;
  const exploitableOnly = parseBooleanParam(exploitableParam);
  const vulnerableOnly = exploitableOnly || parseBooleanParam(vulnerableParam);
  const textPivots: Array<{ key: PivotKey; label: string; value: string; placeholder: string }> = [
    { key: "vulnerabilityID", label: "Vulnerability", value: vulnerabilityID, placeholder: "CVE-2026-0001" },
    { key: "packageName", label: "Package", value: packageName, placeholder: "openssl" },
    { key: "assetURN", label: "Asset URN", value: assetURN, placeholder: "urn:cerebro:..." },
    { key: "principalURN", label: "Role URN", value: principalURN, placeholder: "urn:cerebro:..." },
    { key: "accountID", label: "Account", value: accountID, placeholder: "Account ID" },
    { key: "region", label: "Region", value: region, placeholder: "us-east-1" },
    { key: "repository", label: "Repository", value: repository, placeholder: "Image repository" },
    { key: "entryEntityType", label: "Entry type", value: entryEntityType, placeholder: "aws.ec2.instance" },
  ];

  return (
    <div className="space-y-6" data-grc-page="attack-paths">
      <PageHeader
        contractId="attack-paths"
        title="Vulnerable Attack Paths"
        description="Public exposure that reaches a privileged role, ranked by the exploitable vulnerabilities on the workloads along the way. Pivot by asset, vulnerability, package, account, region, role, or repository."
        action={
          <Link href={tenant ? `/explore?tenant_id=${encodeURIComponent(tenant)}` : "/explore"} className="secondary-button inline-flex items-center gap-1.5 px-3 py-1.5 text-[13px]">
            Open graph explorer
          </Link>
        }
      />
      <DataStateBanner state={paths.state} error={paths.error} lastSuccessfulAt={paths.lastSuccessfulAt} onRetry={paths.reload} subject="Attack paths" />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard label="Attack paths" value={summaryData?.total_paths ?? 0} detail={summaryData?.truncated ? `Top ${summaryData.sample_size} summarized` : "Public exposure to a privileged role"} state={metricState} />
        <MetricCard label="With vulnerabilities" value={summaryData?.vulnerable_paths ?? 0} detail="Open vulnerability on a workload along the path" intent={(summaryData?.vulnerable_paths ?? 0) > 0 ? "warning" : "success"} state={metricState} />
        <MetricCard label="Exploitable" value={summaryData?.exploitable_paths ?? 0} detail="Known exploited, exploit available, or critical/high" intent={(summaryData?.exploitable_paths ?? 0) > 0 ? "danger" : "success"} state={metricState} />
        <MetricCard label="Highest risk" value={top ? <RiskBadge score={top.risk.score} level={top.risk.level} /> : "None"} detail={top ? `${top.exposed_resource.label || top.exposed_resource.urn} to ${top.principal.label || top.principal.urn}` : "No paths match"} state={paths.state === "ready" ? "ready" : metricState} />
      </div>

      <Panel title="Pivots" description="Narrow paths to one asset, role, vulnerability, package, account, region, or image repository. Values match the graph's lowercase identifiers.">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {textPivots.map((field) => (
            <label key={field.key} className={labelClass}>{field.label}
              <input className={inputClass} value={field.value} placeholder={field.placeholder} onChange={(event) => setters[field.key](event.target.value)} />
            </label>
          ))}
        </div>
        <div className="mt-3 flex flex-wrap gap-2">
          <button type="button" className={toggleClass(vulnerableOnly)} aria-pressed={vulnerableOnly} onClick={() => setVulnerableOnly(vulnerableOnly ? "" : "true")} disabled={exploitableOnly}>
            Vulnerable paths only
          </button>
          <button type="button" className={toggleClass(exploitableOnly)} aria-pressed={exploitableOnly} onClick={() => setExploitableOnly(exploitableOnly ? "" : "true")}>
            Exploitable paths only
          </button>
        </div>
        <AppliedFilterChips
          onClearAll={clearAll}
          filters={[
            ...textPivots.map((field) => ({ label: field.label, value: field.value, onClear: () => setters[field.key]("") })),
            { label: "Vulnerable only", value: parseBooleanParam(vulnerableParam) ? "Yes" : "", onClear: () => setVulnerableOnly("") },
            { label: "Exploitable only", value: exploitableOnly ? "Yes" : "", onClear: () => setExploitableOnly("") },
          ]}
        />
        {summaryData && (
          <div className="mt-4 grid gap-4 lg:grid-cols-2" data-attack-path-pivot-summary>
            {PIVOT_BUCKET_SECTIONS.map((section) => {
              const buckets = summaryData[section.kind] ?? [];
              if (buckets.length === 0) return null;
              return (
                <fieldset key={section.kind} data-attack-path-pivot-section={section.kind}>
                  <legend className={labelClass}>{section.label}</legend>
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    {buckets.slice(0, 8).map((bucket) => {
                      const label = pivotBucketLabel(section.kind, bucket);
                      return (
                        <button
                          key={bucket.value}
                          type="button"
                          className={toggleClass(false)}
                          onClick={() => pivot(section.param, bucket.value)}
                          title={bucket.value}
                          aria-label={`Pivot on ${label}`}
                        >
                          {bucket.exploitable && <span className="h-1.5 w-1.5 rounded-full bg-red-500" aria-hidden="true" />}
                          <span className="max-w-[14rem] truncate">{label}</span>
                          <span className="tabular-nums text-[11px] opacity-75">{bucket.paths}</span>
                        </button>
                      );
                    })}
                  </div>
                </fieldset>
              );
            })}
          </div>
        )}
      </Panel>

      {explanation.data && explanation.data.paths.length > 0 && (
        <Panel title="Explanation" description="The highest-risk paths for this pivot, hop by hop, with the fixes that break them.">
          <DataStateBanner state={explanation.state} error={explanation.error} lastSuccessfulAt={explanation.lastSuccessfulAt} onRetry={explanation.reload} subject="Attack path explanation" />
          <ol className="space-y-4" data-attack-path-explanation>
            {explanation.data.paths.map((entry) => (
              <li key={attackPathKey(entry.path)} className="text-[13px]">
                <div className="flex flex-wrap items-center gap-2">
                  <RiskBadge score={entry.risk.score} level={entry.risk.level} />
                  <span className="text-[var(--text-primary)]">{entry.summary}</span>
                </div>
                <ul className="mt-2 list-disc space-y-1 pl-5 text-[12px] text-[var(--text-secondary)]">
                  {entry.remediation.map((option) => (
                    <li key={`${option.kind}-${option.target_urn}-${option.description}`} data-attack-path-remediation={option.kind}>
                      <span className="font-semibold">{humanize(option.kind)}:</span> {option.description}{" "}
                      {option.target_urn && <Link href={inventoryHref(option.target_urn, tenant)} className={linkClass}>View asset</Link>}
                    </li>
                  ))}
                </ul>
              </li>
            ))}
          </ol>
        </Panel>
      )}

      <Panel
        title="Ranked paths"
        description={paths.data ? `${countLabel(paths.data.counts.paths, "path")} across ${countLabel(paths.data.counts.privileged_principals, "privileged role")}. Scored with risk model ${paths.data.risk_model_version}.` : "Paths ranked by score."}
      >
        {paths.state !== "loading" && rows.length === 0 ? (
          <EmptyBlock label="No attack paths match these pivots." />
        ) : (
          <div className="space-y-3">
            {visibleRows.map((path, index) => (
              <PathCard key={attackPathKey(path)} onPivot={pivot} path={path} rank={index + 1} tenantID={tenant} />
            ))}
            {rows.length > visibleRows.length && (
              <button type="button" className={toggleClass(false)} onClick={() => setShowAll(true)}>Show all {rows.length} paths</button>
            )}
            {paths.data?.truncated && (
              <p className="text-[12px] text-[var(--text-muted)]">More paths match than this view loads. Add a pivot to narrow the results.</p>
            )}
          </div>
        )}
      </Panel>
    </div>
  );
}
