import type {
  AuditChainVerificationResult,
  AuditEventRecord,
  PolicyAction,
} from "@sluicewall/core";
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  FileText,
  RefreshCw,
  Search,
  ShieldCheck,
  X,
  XCircle,
} from "lucide-react";
import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import type { SluiceWallClient } from "../api/client.js";
import {
  AlertBanner,
  CopyButton,
  SkeletonTableRows,
  formatApiError,
  type FormattedError,
} from "./ui.js";

interface AuditLedgerViewProps {
  client: SluiceWallClient;
  initializingSession?: boolean;
}

type DecisionFilter = "ALL" | PolicyAction;

const DECISION_FILTERS: readonly DecisionFilter[] = [
  "ALL",
  "ALLOW",
  "BLOCK",
  "HOLD_FOR_APPROVAL",
];

const DECISION_BADGE_STYLES: Record<PolicyAction, string> = {
  ALLOW: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  BLOCK: "border-rose-500/40 bg-rose-500/10 text-rose-200",
  HOLD_FOR_APPROVAL: "border-amber-500/40 bg-amber-500/10 text-amber-200",
};

function shortHash(hash: string): string {
  return `${hash.slice(0, 10)}…${hash.slice(-6)}`;
}

export function AuditLedgerView({
  client,
  initializingSession = false,
}: AuditLedgerViewProps) {
  const [events, setEvents] = useState<AuditEventRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [filter, setFilter] = useState<DecisionFilter>("ALL");
  const [searchQuery, setSearchQuery] = useState("");
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [hasLoadedOnce, setHasLoadedOnce] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [verification, setVerification] =
    useState<AuditChainVerificationResult | null>(null);
  const [error, setError] = useState<FormattedError | null>(null);

  const fetchAudit = useCallback(async () => {
    if (!client.hasAdminToken()) {
      if (!initializingSession) {
        setError({
          title: "Session token required",
          guidance:
            "Open Connection settings in the header and provide an Admin Bearer Token to view the tamper-evident audit ledger.",
        });
      }
      return;
    }

    setLoading(true);
    try {
      const res = await client.listAudit({
        limit: 100,
        decision: filter === "ALL" ? undefined : filter,
      });
      setEvents(res.events);
      setTotal(res.total);
      setError(null);
    } catch (err) {
      setError(formatApiError(err, "Failed to load audit events"));
    } finally {
      setLoading(false);
      setHasLoadedOnce(true);
    }
  }, [client, filter, initializingSession]);

  useEffect(() => {
    void fetchAudit();
  }, [fetchAudit]);

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (q.length === 0) {
      return events;
    }
    return events.filter((evt) => {
      const target = `${evt.serverSlug}/${evt.toolName ?? ""}`.toLowerCase();
      const method = evt.mcpMethod.toLowerCase();
      const threat = (evt.threatCategory ?? "").toLowerCase();
      const seq = `#${evt.seq}`;
      return (
        target.includes(q) ||
        method.includes(q) ||
        threat.includes(q) ||
        seq.includes(q)
      );
    });
  }, [events, searchQuery]);

  const handleVerifyChain = async () => {
    setVerifying(true);
    setError(null);
    try {
      const result = await client.verifyAuditChain();
      setVerification(result);
    } catch (err) {
      setError(formatApiError(err, "Failed to verify SHA-256 chain"));
    } finally {
      setVerifying(false);
    }
  };

  const handleExportJsonl = async () => {
    setExporting(true);
    setError(null);
    try {
      const jsonl = await client.exportAuditJsonl();
      const blob = new Blob([jsonl], {
        type: "application/x-ndjson;charset=utf-8",
      });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `sluicewall-eval-audit-${new Date().toISOString().slice(0, 10)}.jsonl`;
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(formatApiError(err, "Failed to export JSONL"));
    } finally {
      setExporting(false);
    }
  };

  const hasActiveFilters = filter !== "ALL" || searchQuery.trim().length > 0;
  const showSkeleton = (initializingSession || loading) && !hasLoadedOnce;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
            <FileText className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-white">
              Tamper-Evident Audit Ledger
            </h2>
            <p className="text-xs text-slate-400 tabular-nums">
              Showing {filteredEvents.length} of {total} hash-chained event
              {total === 1 ? "" : "s"}. Click any row to inspect cryptographic
              digests.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={verifying || !client.hasAdminToken()}
            onClick={() => void handleVerifyChain()}
            className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
          >
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            {verifying ? "Verifying..." : "Verify SHA-256 Chain"}
          </button>

          <button
            type="button"
            disabled={exporting || !client.hasAdminToken()}
            onClick={() => void handleExportJsonl()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            {exporting ? "Exporting..." : "Export Eval JSONL"}
          </button>

          <button
            type="button"
            disabled={loading}
            onClick={() => void fetchAudit()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700 disabled:opacity-50"
          >
            <RefreshCw
              aria-hidden="true"
              className={`h-3.5 w-3.5 ${loading ? "animate-spin motion-reduce:animate-none" : ""}`}
            />
            Refresh
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="group"
          aria-label="Filter audit events by decision"
          className="flex flex-wrap items-center gap-2"
        >
          <span className="text-xs font-medium text-slate-300">Decision:</span>
          {DECISION_FILTERS.map((item) => (
            <button
              key={item}
              type="button"
              aria-pressed={filter === item}
              onClick={() => setFilter(item)}
              className={`rounded-md border px-2.5 py-1 font-mono text-xs transition ${
                filter === item
                  ? "border-emerald-500/60 bg-emerald-500/15 font-semibold text-emerald-200"
                  : "border-slate-800 bg-slate-900 text-slate-300 hover:border-slate-700 hover:text-white"
              }`}
            >
              {item}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-64">
          <label htmlFor="audit-search-input" className="sr-only">
            Search audit events by tool, method, or threat
          </label>
          <Search
            className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
            aria-hidden="true"
          />
          <input
            id="audit-search-input"
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search tool, method, threat…"
            className="w-full rounded-md border border-slate-700 bg-slate-900 py-1.5 pr-8 pl-8 text-xs text-slate-100 placeholder:text-slate-400 focus:border-emerald-400"
          />
          {searchQuery ? (
            <button
              type="button"
              aria-label="Clear search query"
              onClick={() => setSearchQuery("")}
              className="absolute top-1/2 right-2 -translate-y-1/2 rounded p-0.5 text-slate-400 hover:text-white"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          ) : null}
        </div>
      </div>

      {verification ? (
        verification.valid ? (
          <div
            role="status"
            aria-live="polite"
            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-500/40 bg-emerald-950/35 px-4 py-3 text-xs text-emerald-100"
          >
            <div className="flex items-center gap-2 font-semibold">
              <CheckCircle2
                className="h-4 w-4 shrink-0 text-emerald-400"
                aria-hidden="true"
              />
              <span className="tabular-nums">
                SHA-256 Audit Chain Verified ({verification.totalEntries}{" "}
                entries)
              </span>
            </div>
            <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2 font-mono text-[11px] text-emerald-200">
              <span className="break-all" title={verification.headHash}>
                headHash: {shortHash(verification.headHash)}
              </span>
              <CopyButton
                value={verification.headHash}
                label="Copy Hash"
                ariaLabel="Copy full verified headHash"
              />
            </div>
          </div>
        ) : (
          <div
            role="alert"
            className="space-y-1.5 rounded-lg border border-rose-500/50 bg-rose-950/40 px-4 py-3 text-xs text-rose-100"
          >
            <div className="flex items-center gap-2 font-semibold">
              <XCircle
                className="h-4 w-4 shrink-0 text-rose-400"
                aria-hidden="true"
              />
              <span className="tabular-nums">
                Tampering Detected at seq = {verification.brokenAtSeq}
              </span>
            </div>
            <div className="break-all font-mono text-[11px] text-rose-200">
              Expected: {verification.expectedHash} · Actual:{" "}
              {verification.actualHash}
            </div>
          </div>
        )
      ) : null}

      {error ? (
        <AlertBanner
          variant="error"
          title={error.title}
          description={error.guidance}
          technicalDetail={error.technical}
          onRetry={() => void fetchAudit()}
          retrying={loading}
        />
      ) : null}

      <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/60">
        <table className="w-full min-w-[640px] border-collapse text-left text-xs">
          <caption className="sr-only">
            Tamper-evident SHA-256 hash-chained MCP firewall audit events
          </caption>
          <thead className="bg-slate-950/90 text-[11px] uppercase tracking-wider text-slate-300">
            <tr>
              <th scope="col" className="px-3 py-2.5">
                Seq
              </th>
              <th scope="col" className="px-3 py-2.5">
                Server / Tool
              </th>
              <th scope="col" className="px-3 py-2.5">
                Decision
              </th>
              <th scope="col" className="px-3 py-2.5">
                Threat
              </th>
              <th scope="col" className="px-3 py-2.5">
                SHA-256 Chain (prev → entry)
              </th>
              <th scope="col" className="px-3 py-2.5 text-right">
                Latency
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {showSkeleton ? <SkeletonTableRows rows={5} /> : null}

            {!showSkeleton &&
              filteredEvents.map((evt) => {
                const isExpanded = expandedEventId === evt.id;
                return (
                  <Fragment key={evt.id}>
                    <tr className="transition hover:bg-slate-900/80">
                      <td className="px-3 py-2.5 font-mono text-slate-200 tabular-nums">
                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          aria-label={`${isExpanded ? "Collapse" : "Expand"} details for audit event #${evt.seq}`}
                          onClick={() =>
                            setExpandedEventId((prev) =>
                              prev === evt.id ? null : evt.id,
                            )
                          }
                          className="inline-flex items-center gap-1 rounded px-1 py-0.5 text-slate-200 hover:bg-slate-800"
                        >
                          {isExpanded ? (
                            <ChevronDown
                              className="h-3.5 w-3.5 text-emerald-400"
                              aria-hidden="true"
                            />
                          ) : (
                            <ChevronRight
                              className="h-3.5 w-3.5 text-slate-400"
                              aria-hidden="true"
                            />
                          )}
                          <span>#{evt.seq}</span>
                        </button>
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="font-mono font-semibold text-white">
                          {evt.serverSlug}/{evt.toolName ?? evt.mcpMethod}
                        </div>
                        <div className="font-mono text-[11px] text-slate-400 tabular-nums">
                          {evt.mcpMethod} ·{" "}
                          {new Date(evt.createdAtIso).toLocaleTimeString()}
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        <span
                          className={`inline-block rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${DECISION_BADGE_STYLES[evt.decision]}`}
                        >
                          {evt.decision}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-rose-200">
                        {evt.threatCategory ?? "—"}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-300">
                        <span>{shortHash(evt.prevHash)}</span>{" "}
                        <span className="text-slate-500" aria-hidden="true">
                          →
                        </span>{" "}
                        <span className="text-emerald-300">
                          {shortHash(evt.entryHash)}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 text-right font-mono text-[11px] text-slate-300 tabular-nums">
                        {evt.latencyMs}ms
                      </td>
                    </tr>

                    {isExpanded ? (
                      <tr className="bg-slate-950/90">
                        <td colSpan={6} className="px-4 py-3">
                          <div className="space-y-2.5 font-mono text-[11px]">
                            <div className="flex flex-wrap items-center justify-between gap-2 text-slate-300">
                              <span>
                                Timestamp (UTC):{" "}
                                <strong className="text-white tabular-nums">
                                  {evt.createdAtIso}
                                </strong>
                              </span>
                              {evt.ruleId ? (
                                <span>
                                  Policy Rule:{" "}
                                  <strong className="text-emerald-300">
                                    {evt.ruleId}
                                  </strong>
                                </span>
                              ) : null}
                            </div>

                            <div className="grid gap-2 sm:grid-cols-2">
                              <div className="rounded border border-slate-800 bg-slate-900/80 p-2.5">
                                <div className="mb-1 flex items-center justify-between text-slate-400">
                                  <span>Previous Hash</span>
                                  <CopyButton
                                    value={evt.prevHash}
                                    ariaLabel={`Copy previous hash for event #${evt.seq}`}
                                  />
                                </div>
                                <div className="break-all text-slate-200">
                                  {evt.prevHash}
                                </div>
                              </div>

                              <div className="rounded border border-slate-800 bg-slate-900/80 p-2.5">
                                <div className="mb-1 flex items-center justify-between text-slate-400">
                                  <span>Entry SHA-256 Hash</span>
                                  <CopyButton
                                    value={evt.entryHash}
                                    ariaLabel={`Copy entry hash for event #${evt.seq}`}
                                  />
                                </div>
                                <div className="break-all text-emerald-300">
                                  {evt.entryHash}
                                </div>
                              </div>
                            </div>

                            <div className="rounded border border-slate-800 bg-slate-900/80 p-2.5">
                              <div className="mb-1 flex items-center justify-between text-slate-400">
                                <span>Arguments SHA-256 Digest</span>
                                <CopyButton
                                  value={evt.argsDigestSha256}
                                  ariaLabel={`Copy arguments digest for event #${evt.seq}`}
                                />
                              </div>
                              <div className="break-all text-slate-200">
                                {evt.argsDigestSha256}
                              </div>
                              {evt.findings.length > 0 ? (
                                <div className="mt-2 border-t border-slate-800 pt-2">
                                  <div className="mb-1 text-slate-400">
                                    Scanner Findings
                                  </div>
                                  <ul className="space-y-1 text-slate-200">
                                    {evt.findings.map((finding, idx) => (
                                      <li key={`${evt.id}-f-${idx}`}>
                                        • {finding}
                                      </li>
                                    ))}
                                  </ul>
                                </div>
                              ) : null}
                            </div>
                          </div>
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                );
              })}

            {!showSkeleton && filteredEvents.length === 0 ? (
              <tr>
                <td
                  colSpan={6}
                  className="px-4 py-8 text-center text-xs text-slate-400"
                >
                  <p>
                    {hasActiveFilters
                      ? "No audit events match the current filter and search query."
                      : "No audit events recorded yet. Run probes in the Attack Simulator to generate hash-chained events."}
                  </p>
                  {hasActiveFilters ? (
                    <button
                      type="button"
                      onClick={() => {
                        setFilter("ALL");
                        setSearchQuery("");
                      }}
                      className="mt-3 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 transition hover:bg-slate-700"
                    >
                      Clear Filters
                    </button>
                  ) : null}
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>
    </div>
  );
}
