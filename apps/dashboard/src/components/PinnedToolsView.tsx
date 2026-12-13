import type { PinnedToolRecord } from "@sluicewall/core";
import {
  AlertTriangle,
  Lock,
  RefreshCw,
  RotateCcw,
  ScanSearch,
  ShieldCheck,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { SluiceWallApiError, type SluiceWallClient } from "../api/client.js";

interface PinnedToolsViewProps {
  client: SluiceWallClient;
}

export function PinnedToolsView({ client }: PinnedToolsViewProps) {
  const [tools, setTools] = useState<PinnedToolRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const fetchTools = useCallback(async () => {
    if (!client.hasAdminToken()) {
      setError(
        "Enter your Admin Bearer Token in the header above to inspect pinned tool schemas.",
      );
      return;
    }

    setLoading(true);
    try {
      const res = await client.listTools();
      setTools(res.tools);
      setError(null);
    } catch (err) {
      const message =
        err instanceof SluiceWallApiError
          ? `HTTP ${err.status}: ${err.message}`
          : err instanceof Error
            ? err.message
            : "Failed to load pinned tools";
      setError(message);
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void fetchTools();
  }, [fetchTools]);

  const handleRepin = async (tool: PinnedToolRecord) => {
    const key = `${tool.serverSlug}/${tool.toolName}`;
    setBusyKey(key);
    setError(null);
    setStatusMessage(null);
    try {
      const res = await client.repinTool(tool.serverSlug, tool.toolName);
      setTools((prev) =>
        prev.map((item) =>
          item.serverSlug === res.tool.serverSlug &&
          item.toolName === res.tool.toolName
            ? res.tool
            : item,
        ),
      );
      setStatusMessage(
        `Re-pinned ${res.tool.serverSlug}/${res.tool.toolName} (${res.tool.schemaHash.slice(0, 12)}…)`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to re-pin tool");
    } finally {
      setBusyKey(null);
    }
  };

  const handleScanDemoTools = async () => {
    setBusyKey("scan-demo");
    setError(null);
    setStatusMessage(null);
    try {
      const res = await client.callMcpDemo({
        jsonrpc: "2.0",
        id: "pin-scan",
        method: "tools/list",
      });
      await fetchTools();
      setStatusMessage(
        `Scanned /mcp/demo tools/list (HTTP ${res.status}, decision: ${res.headers.decision ?? "—"})`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to scan demo tools");
    } finally {
      setBusyKey(null);
    }
  };

  const quarantinedCount = tools.filter((t) => t.status === "QUARANTINED").length;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-md border border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
            <Lock className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-white">
              Pinned Tool Registry
            </h2>
            <p className="text-xs text-slate-400">
              {tools.length} pinned tool{tools.length === 1 ? "" : "s"} ·{" "}
              <span
                className={
                  quarantinedCount > 0 ? "text-rose-300" : "text-emerald-300"
                }
              >
                {quarantinedCount} quarantined
              </span>
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busyKey === "scan-demo"}
            onClick={() => void handleScanDemoTools()}
            className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 transition hover:bg-emerald-500/20 disabled:opacity-50"
          >
            <ScanSearch className="h-3.5 w-3.5" />
            Pin /mcp/demo Tools
          </button>

          <button
            type="button"
            disabled={loading}
            onClick={() => void fetchTools()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {statusMessage ? (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          {statusMessage}
        </div>
      ) : null}

      {error ? (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      ) : null}

      {tools.length === 0 && !error ? (
        <div className="rounded-lg border border-dashed border-slate-800 bg-slate-900/40 p-8 text-center">
          <p className="text-sm font-medium text-slate-300">
            No pinned tools recorded yet.
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Click <strong className="text-slate-300">Pin /mcp/demo Tools</strong>{" "}
            or run <code className="font-mono text-emerald-300">tools/list</code>{" "}
            through the proxy to pin SHA-256 tool definitions.
          </p>
        </div>
      ) : null}

      <div className="grid gap-3 md:grid-cols-2">
        {tools.map((tool) => {
          const key = `${tool.serverSlug}/${tool.toolName}`;
          const isQuarantined = tool.status === "QUARANTINED";
          const isBusy = busyKey === key;

          return (
            <div
              key={key}
              className={`rounded-lg border p-4 ${
                isQuarantined
                  ? "border-rose-500/40 bg-rose-950/20"
                  : "border-slate-800 bg-slate-900/70"
              }`}
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <span
                      className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                        isQuarantined
                          ? "border-rose-500/50 bg-rose-500/15 text-rose-200"
                          : "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                      }`}
                    >
                      {isQuarantined ? (
                        <AlertTriangle className="h-3 w-3" />
                      ) : (
                        <ShieldCheck className="h-3 w-3" />
                      )}
                      {tool.status}
                    </span>
                    <span className="font-mono text-sm font-semibold text-white">
                      {tool.serverSlug}/{tool.toolName}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-300">
                    {tool.descriptionPreview || "(no description)"}
                  </p>
                </div>

                <button
                  type="button"
                  disabled={isBusy}
                  onClick={() => void handleRepin(tool)}
                  className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition disabled:opacity-50 ${
                    isQuarantined
                      ? "bg-amber-400 text-slate-950 hover:bg-amber-300"
                      : "border border-slate-700 bg-slate-800 text-slate-200 hover:bg-slate-700"
                  }`}
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  {isBusy ? "Re-Pinning..." : "Re-Pin Tool"}
                </button>
              </div>

              {tool.diffSummary ? (
                <div className="mt-3 rounded border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                  <strong className="font-semibold">Drift Diff:</strong>{" "}
                  {tool.diffSummary}
                </div>
              ) : null}

              <div className="mt-3 space-y-1.5 rounded-md border border-slate-800 bg-slate-950/80 p-3 font-mono text-[11px]">
                <div className="flex flex-wrap justify-between gap-1 text-slate-400">
                  <span>Current SHA-256:</span>
                  <span className="text-emerald-300">
                    {tool.schemaHash.slice(0, 24)}…
                  </span>
                </div>
                {tool.previousSchemaHash ? (
                  <div className="flex flex-wrap justify-between gap-1 text-slate-400">
                    <span>Previous SHA-256:</span>
                    <span className="text-rose-300">
                      {tool.previousSchemaHash.slice(0, 24)}…
                    </span>
                  </div>
                ) : null}
                <div className="flex flex-wrap items-center gap-1.5 pt-1 text-slate-400">
                  <span>Schema Keys:</span>
                  {tool.inputSchemaKeys.length > 0 ? (
                    tool.inputSchemaKeys.map((schemaKey) => (
                      <span
                        key={schemaKey}
                        className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-slate-200"
                      >
                        {schemaKey}
                      </span>
                    ))
                  ) : (
                    <span className="text-slate-500">(none)</span>
                  )}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
