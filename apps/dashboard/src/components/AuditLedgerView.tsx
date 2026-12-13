import type {
  AuditChainVerificationResult,
  AuditEventRecord,
  PolicyAction,
} from "@sluicewall/core";
import {
  CheckCircle2,
  Download,
  FileText,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { SluiceWallApiError, type SluiceWallClient } from "../api/client.js";

interface AuditLedgerViewProps {
  client: SluiceWallClient;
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
  BLOCK: "border-rose-500/40 bg-rose-500/10 text-rose-300",
  HOLD_FOR_APPROVAL: "border-amber-500/40 bg-amber-500/10 text-amber-300",
};

function shortHash(hash: string): string {
  return `${hash.slice(0, 10)}…${hash.slice(-6)}`;
}

export function AuditLedgerView({ client }: AuditLedgerViewProps) {
  const [events, setEvents] = useState<AuditEventRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [filter, setFilter] = useState<DecisionFilter>("ALL");
  const [loading, setLoading] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [verification, setVerification] =
    useState<AuditChainVerificationResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const fetchAudit = useCallback(async () => {
    if (!client.hasAdminToken()) {
      setError(
        "Enter your Admin Bearer Token in the header above to view the tamper-evident audit ledger.",
      );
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
      const message =
        err instanceof SluiceWallApiError
          ? `HTTP ${err.status}: ${err.message}`
          : err instanceof Error
            ? err.message
            : "Failed to load audit events";
      setError(message);
    } finally {
      setLoading(false);
    }
  }, [client, filter]);

  useEffect(() => {
    void fetchAudit();
  }, [fetchAudit]);

  const handleVerifyChain = async () => {
    setVerifying(true);
    setError(null);
    try {
      const result = await client.verifyAuditChain();
      setVerification(result);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to verify SHA-256 chain",
      );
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
      setError(err instanceof Error ? err.message : "Failed to export JSONL");
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-md border border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
            <FileText className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-white">
              Tamper-Evident Audit Ledger
            </h2>
            <p className="text-xs text-slate-400">
              Showing {events.length} of {total} hash-chained event
              {total === 1 ? "" : "s"}.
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
            <ShieldCheck className="h-3.5 w-3.5" />
            {verifying ? "Verifying..." : "Verify SHA-256 Chain"}
          </button>

          <button
            type="button"
            disabled={exporting || !client.hasAdminToken()}
            onClick={() => void handleExportJsonl()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5" />
            {exporting ? "Exporting..." : "Export Eval JSONL"}
          </button>

          <button
            type="button"
            disabled={loading}
            onClick={() => void fetchAudit()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs font-medium text-slate-400">Filter:</span>
        {DECISION_FILTERS.map((item) => (
          <button
            key={item}
            type="button"
            onClick={() => setFilter(item)}
            className={`rounded-md border px-2.5 py-1 font-mono text-xs transition ${
              filter === item
                ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-300"
                : "border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200"
            }`}
          >
            {item}
          </button>
        ))}
      </div>

      {verification ? (
        verification.valid ? (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
            <div className="flex items-center gap-2 font-semibold">
              <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              SHA-256 Audit Chain Verified ({verification.totalEntries} entries)
            </div>
            <span className="font-mono text-[11px] text-emerald-300">
              headHash: {verification.headHash}
            </span>
          </div>
        ) : (
          <div className="space-y-1 rounded-lg border border-rose-500/50 bg-rose-500/15 px-4 py-3 text-xs text-rose-200">
            <div className="flex items-center gap-2 font-semibold">
              <XCircle className="h-4 w-4 text-rose-400" />
              Tampering Detected at seq = {verification.brokenAtSeq}
            </div>
            <div className="font-mono text-[11px]">
              Expected: {verification.expectedHash} · Actual:{" "}
              {verification.actualHash}
            </div>
          </div>
        )
      ) : null}

      {error ? (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      ) : null}

      <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/60">
        <table className="w-full border-collapse text-left text-xs">
          <thead className="bg-slate-950/90 text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-3 py-2.5">Seq</th>
              <th className="px-3 py-2.5">Server / Tool</th>
              <th className="px-3 py-2.5">Decision</th>
              <th className="px-3 py-2.5">Threat</th>
              <th className="px-3 py-2.5">SHA-256 Chain (prev → entry)</th>
              <th className="px-3 py-2.5">Latency</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {events.map((evt) => (
              <tr key={evt.id} className="hover:bg-slate-900/70">
                <td className="px-3 py-2.5 font-mono text-slate-300">
                  #{evt.seq}
                </td>
                <td className="px-3 py-2.5">
                  <div className="font-mono font-semibold text-white">
                    {evt.serverSlug}/{evt.toolName ?? evt.mcpMethod}
                  </div>
                  <div className="font-mono text-[11px] text-slate-500">
                    {evt.mcpMethod} ·{" "}
                    {new Date(evt.createdAtIso).toLocaleTimeString()}
                  </div>
                </td>
                <td className="px-3 py-2.5">
                  <span
                    className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${DECISION_BADGE_STYLES[evt.decision]}`}
                  >
                    {evt.decision}
                  </span>
                </td>
                <td className="px-3 py-2.5 font-mono text-[11px] text-rose-300">
                  {evt.threatCategory ?? "—"}
                </td>
                <td className="px-3 py-2.5 font-mono text-[11px] text-slate-400">
                  <span>{shortHash(evt.prevHash)}</span>{" "}
                  <span className="text-slate-600">→</span>{" "}
                  <span className="text-emerald-300">
                    {shortHash(evt.entryHash)}
                  </span>
                </td>
                <td className="px-3 py-2.5 font-mono text-[11px] text-slate-400">
                  {evt.latencyMs}ms
                </td>
              </tr>
            ))}

            {events.length === 0 ? (
              <tr>
                <td
                  colSpan={6}
                  className="px-4 py-8 text-center text-xs text-slate-500"
                >
                  No audit events match the selected filter yet.
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>
    </div>
  );
}
