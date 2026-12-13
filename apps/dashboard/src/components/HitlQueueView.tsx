import { SLUICE_HEADERS } from "@sluicewall/core";
import type { HitlTicket, HitlTicketStatus } from "@sluicewall/core";
import {
  Check,
  CheckCircle2,
  Clock,
  Copy,
  KeyRound,
  RefreshCw,
  Send,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  SluiceWallApiError,
  type ApproveTicketResponse,
  type McpDemoResponse,
  type SluiceWallClient,
} from "../api/client.js";

interface HitlQueueViewProps {
  client: SluiceWallClient;
}

const STATUS_BADGE_STYLES: Record<HitlTicketStatus, string> = {
  PENDING: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  APPROVED: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  DENIED: "border-rose-500/40 bg-rose-500/10 text-rose-300",
  EXPIRED: "border-slate-600 bg-slate-800/80 text-slate-400",
};

function getDefaultReplayArgs(toolName: string): string {
  if (toolName === "send_email") {
    return JSON.stringify(
      {
        to: "ops@example.com",
        subject: "Incident Report",
        body: "Approved action payload.",
      },
      null,
      2,
    );
  }
  return JSON.stringify({}, null, 2);
}

export function HitlQueueView({ client }: HitlQueueViewProps) {
  const [tickets, setTickets] = useState<HitlTicket[]>([]);
  const [loading, setLoading] = useState(false);
  const [autoPoll, setAutoPoll] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyTicketId, setBusyTicketId] = useState<string | null>(null);
  const [mintedGrants, setMintedGrants] = useState<
    Record<string, ApproveTicketResponse>
  >({});
  const [copiedTicketId, setCopiedTicketId] = useState<string | null>(null);
  const [replayArgsByTicket, setReplayArgsByTicket] = useState<
    Record<string, string>
  >({});
  const [replayResultByTicket, setReplayResultByTicket] = useState<
    Record<string, McpDemoResponse>
  >({});
  const [replayErrorByTicket, setReplayErrorByTicket] = useState<
    Record<string, string>
  >({});
  const [lastUpdatedIso, setLastUpdatedIso] = useState<string | null>(null);

  const fetchApprovals = useCallback(async () => {
    if (!client.hasAdminToken()) {
      setError(
        "Enter your Admin Bearer Token in the header above to load and manage HITL approval tickets.",
      );
      return;
    }

    setLoading(true);
    try {
      const res = await client.listApprovals();
      setTickets(res.tickets);
      setError(null);
      setLastUpdatedIso(new Date().toISOString());
    } catch (err) {
      const message =
        err instanceof SluiceWallApiError
          ? `HTTP ${err.status}: ${err.message}`
          : err instanceof Error
            ? err.message
            : "Failed to load approval queue";
      setError(message);
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void fetchApprovals();
  }, [fetchApprovals]);

  useEffect(() => {
    if (!autoPoll || !client.hasAdminToken()) {
      return;
    }
    const timer = window.setInterval(() => {
      void fetchApprovals();
    }, 4000);
    return () => window.clearInterval(timer);
  }, [autoPoll, client, fetchApprovals]);

  const handleApprove = async (ticket: HitlTicket) => {
    setBusyTicketId(ticket.ticketId);
    setError(null);
    try {
      const grant = await client.approveTicket(ticket.ticketId);
      setMintedGrants((prev) => ({
        ...prev,
        [ticket.ticketId]: grant,
      }));
      setReplayArgsByTicket((prev) => ({
        ...prev,
        [ticket.ticketId]:
          prev[ticket.ticketId] ?? getDefaultReplayArgs(ticket.toolName),
      }));
      await fetchApprovals();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to approve ticket");
    } finally {
      setBusyTicketId(null);
    }
  };

  const handleDeny = async (ticketId: string) => {
    setBusyTicketId(ticketId);
    setError(null);
    try {
      await client.denyTicket(ticketId);
      await fetchApprovals();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to deny ticket");
    } finally {
      setBusyTicketId(null);
    }
  };

  const handleCopyToken = async (ticketId: string, token: string) => {
    try {
      await navigator.clipboard.writeText(token);
      setCopiedTicketId(ticketId);
      window.setTimeout(() => {
        setCopiedTicketId((current) => (current === ticketId ? null : current));
      }, 1500);
    } catch {
      setError("Clipboard write unavailable in this browser context.");
    }
  };

  const handleReplay = async (ticket: HitlTicket, grant: ApproveTicketResponse) => {
    const rawArgs =
      replayArgsByTicket[ticket.ticketId] ?? getDefaultReplayArgs(ticket.toolName);
    let parsedArgs: Record<string, unknown>;
    try {
      const parsed = JSON.parse(rawArgs) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Arguments must be a JSON object");
      }
      parsedArgs = parsed as Record<string, unknown>;
    } catch (err) {
      setReplayErrorByTicket((prev) => ({
        ...prev,
        [ticket.ticketId]:
          err instanceof Error ? err.message : "Invalid JSON arguments",
      }));
      return;
    }

    setBusyTicketId(ticket.ticketId);
    setReplayErrorByTicket((prev) => {
      const next = { ...prev };
      delete next[ticket.ticketId];
      return next;
    });

    try {
      const res = await client.callMcpDemo(
        {
          jsonrpc: "2.0",
          id: `replay-${ticket.ticketId}`,
          method: "tools/call",
          params: {
            name: ticket.toolName,
            arguments: parsedArgs,
          },
        },
        {
          [SLUICE_HEADERS.APPROVAL_TOKEN]: grant.approvalToken,
        },
      );
      setReplayResultByTicket((prev) => ({
        ...prev,
        [ticket.ticketId]: res,
      }));
    } catch (err) {
      setReplayErrorByTicket((prev) => ({
        ...prev,
        [ticket.ticketId]:
          err instanceof Error ? err.message : "Replay request failed",
      }));
    } finally {
      setBusyTicketId(null);
    }
  };

  const pendingCount = tickets.filter((t) => t.status === "PENDING").length;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-md border border-amber-500/30 bg-amber-500/10 text-amber-300">
            <ShieldAlert className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-white">
              Live HITL Approval Queue
            </h2>
            <p className="text-xs text-slate-400">
              {pendingCount} pending · {tickets.length} total ticket
              {tickets.length === 1 ? "" : "s"}
              {lastUpdatedIso
                ? ` · Synced ${new Date(lastUpdatedIso).toLocaleTimeString()}`
                : ""}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setAutoPoll((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition ${
              autoPoll
                ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                : "border-slate-700 bg-slate-900 text-slate-400 hover:text-slate-200"
            }`}
          >
            <Clock className="h-3.5 w-3.5" />
            Auto-Poll 4s: {autoPoll ? "ON" : "OFF"}
          </button>

          <button
            type="button"
            onClick={() => void fetchApprovals()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {error ? (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      ) : null}

      {tickets.length === 0 && !error ? (
        <div className="rounded-lg border border-dashed border-slate-800 bg-slate-900/40 p-8 text-center">
          <p className="text-sm font-medium text-slate-300">
            No HITL hold tickets in queue.
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Invoke a <code className="font-mono text-amber-300">HOLD_FOR_APPROVAL</code>{" "}
            tool (such as <code className="font-mono text-slate-300">send_email</code>{" "}
            via <code className="font-mono text-slate-300">/mcp/demo</code>) to pause
            execution and mint an approval ticket.
          </p>
        </div>
      ) : null}

      <div className="space-y-3">
        {tickets.map((ticket) => {
          const grant = mintedGrants[ticket.ticketId];
          const isBusy = busyTicketId === ticket.ticketId;
          const replayResult = replayResultByTicket[ticket.ticketId];
          const replayError = replayErrorByTicket[ticket.ticketId];

          return (
            <div
              key={ticket.ticketId}
              className="rounded-lg border border-slate-800 bg-slate-900/70 p-4"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${STATUS_BADGE_STYLES[ticket.status]}`}
                    >
                      {ticket.status}
                    </span>
                    <span className="font-mono text-sm font-semibold text-white">
                      {ticket.serverSlug}/{ticket.toolName}
                    </span>
                    <span className="font-mono text-xs text-slate-500">
                      #{ticket.ticketId}
                    </span>
                  </div>
                  <p className="font-mono text-[11px] text-slate-400">
                    SHA-256 Digest:{" "}
                    <span className="text-emerald-300">
                      {ticket.argsDigestSha256.slice(0, 20)}…
                    </span>{" "}
                    · Expires {new Date(ticket.expiresAtIso).toLocaleTimeString()}
                  </p>
                </div>

                {ticket.status === "PENDING" ? (
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => void handleApprove(ticket)}
                      className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Approve
                    </button>
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => void handleDeny(ticket.ticketId)}
                      className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-xs font-semibold text-rose-200 transition hover:bg-rose-500/25 disabled:opacity-50"
                    >
                      <XCircle className="h-3.5 w-3.5" />
                      Deny
                    </button>
                  </div>
                ) : null}
              </div>

              <div className="mt-3 rounded-md border border-slate-800 bg-slate-950/80 p-3">
                <div className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  Redacted Arguments Preview
                </div>
                <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-xs text-slate-200">
                  {ticket.redactedArgsPreview || "{}"}
                </pre>
              </div>

              {grant ? (
                <div className="mt-3 space-y-3 rounded-md border border-emerald-500/30 bg-emerald-500/5 p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-xs font-semibold text-emerald-300">
                      <KeyRound className="h-4 w-4" />
                      Single-Use {SLUICE_HEADERS.APPROVAL_TOKEN} Minted (120s TTL)
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        void handleCopyToken(ticket.ticketId, grant.approvalToken)
                      }
                      className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-slate-900 px-2.5 py-1 font-mono text-[11px] text-emerald-200 hover:bg-slate-800"
                    >
                      {copiedTicketId === ticket.ticketId ? (
                        <>
                          <Check className="h-3 w-3" /> Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" /> Copy Token
                        </>
                      )}
                    </button>
                  </div>

                  <div className="break-all rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-emerald-200">
                    {grant.approvalToken}
                  </div>

                  <div className="space-y-2 border-t border-emerald-500/20 pt-2">
                    <label className="block text-[11px] font-medium text-slate-300">
                      Optional Replay Helper — Exact JSON Arguments for{" "}
                      <code className="font-mono text-emerald-300">
                        {ticket.toolName}
                      </code>
                    </label>
                    <textarea
                      rows={3}
                      value={
                        replayArgsByTicket[ticket.ticketId] ??
                        getDefaultReplayArgs(ticket.toolName)
                      }
                      onChange={(e) =>
                        setReplayArgsByTicket((prev) => ({
                          ...prev,
                          [ticket.ticketId]: e.target.value,
                        }))
                      }
                      className="w-full rounded border border-slate-700 bg-slate-950 p-2 font-mono text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
                    />
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleReplay(ticket, grant)}
                        className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
                      >
                        <Send className="h-3.5 w-3.5" />
                        Replay with Approved Token
                      </button>
                      {replayError ? (
                        <span className="text-xs text-rose-300">{replayError}</span>
                      ) : null}
                    </div>

                    {replayResult ? (
                      <div className="rounded border border-slate-800 bg-slate-950 p-2.5 font-mono text-xs">
                        <div className="mb-1 flex flex-wrap gap-2 text-[11px]">
                          <span className="text-slate-400">
                            HTTP{" "}
                            <strong className="text-white">
                              {replayResult.status}
                            </strong>
                          </span>
                          <span className="text-slate-400">
                            {SLUICE_HEADERS.DECISION}:{" "}
                            <strong className="text-emerald-300">
                              {replayResult.headers.decision ?? "—"}
                            </strong>
                          </span>
                          {replayResult.headers.threat ? (
                            <span className="text-rose-300">
                              {SLUICE_HEADERS.THREAT}: {replayResult.headers.threat}
                            </span>
                          ) : null}
                        </div>
                        <pre className="overflow-x-auto text-[11px] text-slate-300">
                          {JSON.stringify(replayResult.body, null, 2)}
                        </pre>
                      </div>
                    ) : null}
                  </div>
                </div>
              ) : null}
            </div>
          );
        })}
      </div>
    </div>
  );
}
