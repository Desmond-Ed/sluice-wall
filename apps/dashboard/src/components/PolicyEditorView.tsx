import { DEFAULT_DEMO_POLICY_BUNDLE } from "@sluicewall/core";
import type { PolicyAction, PolicyBundle } from "@sluicewall/core";
import {
  CheckCircle2,
  FileCode2,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldAlert,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { SluiceWallApiError, type SluiceWallClient } from "../api/client.js";
import { validatePolicyJson } from "../policy/validate.js";

interface PolicyEditorViewProps {
  client: SluiceWallClient;
}

const ACTION_BADGE_STYLES: Record<PolicyAction, string> = {
  ALLOW: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  BLOCK: "border-rose-500/40 bg-rose-500/10 text-rose-300",
  HOLD_FOR_APPROVAL: "border-amber-500/40 bg-amber-500/10 text-amber-300",
};

export function PolicyEditorView({ client }: PolicyEditorViewProps) {
  const [rawJson, setRawJson] = useState<string>(() =>
    JSON.stringify(DEFAULT_DEMO_POLICY_BUNDLE, null, 2),
  );
  const [lastValidBundle, setLastValidBundle] = useState<PolicyBundle>(
    DEFAULT_DEMO_POLICY_BUNDLE,
  );
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [apiError, setApiError] = useState<string | null>(null);
  const [saveSuccess, setSaveSuccess] = useState<string | null>(null);

  const validation = useMemo(() => validatePolicyJson(rawJson), [rawJson]);

  const previewBundle = validation.valid ? validation.bundle : lastValidBundle;

  useEffect(() => {
    if (validation.valid) {
      setLastValidBundle(validation.bundle);
    }
  }, [validation]);

  const fetchPolicy = useCallback(async () => {
    if (!client.hasAdminToken()) {
      setApiError(
        "Enter your Admin Bearer Token in the header above to fetch and update the active policy.",
      );
      return;
    }

    setLoading(true);
    setApiError(null);
    try {
      const bundle = await client.getPolicy();
      setRawJson(JSON.stringify(bundle, null, 2));
      setLastValidBundle(bundle);
    } catch (err) {
      const message =
        err instanceof SluiceWallApiError
          ? `HTTP ${err.status}: ${err.message}`
          : err instanceof Error
            ? err.message
            : "Failed to load active policy";
      setApiError(message);
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void fetchPolicy();
  }, [fetchPolicy]);

  const handleSave = async () => {
    if (!validation.valid) {
      return;
    }
    setSaving(true);
    setApiError(null);
    setSaveSuccess(null);
    try {
      const saved = await client.updatePolicy(validation.bundle);
      setRawJson(JSON.stringify(saved, null, 2));
      setLastValidBundle(saved);
      setSaveSuccess(
        `Saved policy bundle (${saved.rules.length} rule${saved.rules.length === 1 ? "" : "s"}, defaultAction: ${saved.defaultAction})`,
      );
    } catch (err) {
      const message =
        err instanceof SluiceWallApiError
          ? `HTTP ${err.status}: ${err.message}`
          : err instanceof Error
            ? err.message
            : "Failed to save policy";
      setApiError(message);
    } finally {
      setSaving(false);
    }
  };

  const handleFormat = () => {
    if (validation.valid) {
      setRawJson(JSON.stringify(validation.bundle, null, 2));
    }
  };

  const handleLoadDemoDefault = () => {
    setRawJson(JSON.stringify(DEFAULT_DEMO_POLICY_BUNDLE, null, 2));
    setSaveSuccess(null);
    setApiError(null);
  };

  const sortedRules = [...previewBundle.rules].sort(
    (a, b) => a.priority - b.priority,
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-md border border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
            <FileCode2 className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-white">
              Declarative Policy Editor
            </h2>
            <p className="text-xs text-slate-400">
              Validated in real time with{" "}
              <code className="font-mono text-emerald-300">
                PolicyBundleSchema
              </code>{" "}
              and{" "}
              <code className="font-mono text-emerald-300">
                validateSafeRegex
              </code>{" "}
              before{" "}
              <code className="font-mono text-slate-300">PUT /api/policy</code>.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleLoadDemoDefault}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Demo Preset
          </button>

          <button
            type="button"
            disabled={!validation.valid}
            onClick={handleFormat}
            className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800 disabled:opacity-50"
          >
            Format JSON
          </button>

          <button
            type="button"
            disabled={loading}
            onClick={() => void fetchPolicy()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Reload
          </button>

          <button
            type="button"
            disabled={!validation.valid || saving || !client.hasAdminToken()}
            onClick={() => void handleSave()}
            className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
          >
            <Save className="h-3.5 w-3.5" />
            {saving ? "Saving..." : "Save Policy"}
          </button>
        </div>
      </div>

      {apiError ? (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {apiError}
        </div>
      ) : null}

      {saveSuccess ? (
        <div className="flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          {saveSuccess}
        </div>
      ) : null}

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              PolicyBundle JSON
            </span>
            {validation.valid ? (
              <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-[11px] text-emerald-300">
                <CheckCircle2 className="h-3 w-3" /> Valid Schema &amp; Safe Regex
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/10 px-2.5 py-0.5 font-mono text-[11px] text-rose-300">
                <ShieldAlert className="h-3 w-3" /> {validation.errors.length}{" "}
                Error{validation.errors.length === 1 ? "" : "s"}
              </span>
            )}
          </div>

          <textarea
            rows={18}
            spellCheck={false}
            value={rawJson}
            onChange={(e) => {
              setRawJson(e.target.value);
              setSaveSuccess(null);
            }}
            className="w-full rounded-md border border-slate-700 bg-slate-950 p-3 font-mono text-xs leading-relaxed text-slate-100 focus:border-emerald-500 focus:outline-none"
          />

          {!validation.valid ? (
            <ul className="space-y-1 rounded-md border border-rose-500/40 bg-rose-500/10 p-3 font-mono text-[11px] text-rose-200">
              {validation.errors.map((errMsg) => (
                <li key={errMsg}>• {errMsg}</li>
              ))}
            </ul>
          ) : null}
        </div>

        <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Structured Rule Preview (Priority Order)
            </span>
            <span className="font-mono text-xs text-slate-300">
              defaultAction:{" "}
              <span
                className={`rounded border px-1.5 py-0.5 text-[11px] ${ACTION_BADGE_STYLES[previewBundle.defaultAction]}`}
              >
                {previewBundle.defaultAction}
              </span>
            </span>
          </div>

          <div className="overflow-x-auto rounded-md border border-slate-800">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="bg-slate-950/90 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-3 py-2">Pri</th>
                  <th className="px-3 py-2">Rule ID</th>
                  <th className="px-3 py-2">Server / Tool</th>
                  <th className="px-3 py-2">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800 bg-slate-950/40">
                {sortedRules.map((rule) => (
                  <tr key={rule.id} className="hover:bg-slate-900/60">
                    <td className="px-3 py-2 font-mono text-slate-400">
                      {rule.priority}
                    </td>
                    <td className="px-3 py-2">
                      <div className="font-mono font-semibold text-white">
                        {rule.id}
                      </div>
                      <div className="text-[11px] text-slate-400">
                        {rule.description}
                      </div>
                      {rule.argRegexBlock ? (
                        <div className="mt-1 font-mono text-[11px] text-amber-300">
                          argRegexBlock: /{rule.argRegexBlock}/i
                        </div>
                      ) : null}
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-300">
                      {rule.serverPattern} / {rule.toolPattern}
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${ACTION_BADGE_STYLES[rule.action]}`}
                      >
                        {rule.action}
                      </span>
                    </td>
                  </tr>
                ))}
                {sortedRules.length === 0 ? (
                  <tr>
                    <td
                      colSpan={4}
                      className="px-3 py-6 text-center text-xs text-slate-500"
                    >
                      No explicit rules configured. All requests fall through to{" "}
                      <code className="font-mono text-slate-300">
                        defaultAction ({previewBundle.defaultAction})
                      </code>
                      .
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
