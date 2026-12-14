import { SLUICE_HEADERS } from "@sluicewall/core";
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Loader2,
  Play,
  ShieldAlert,
  Terminal,
  XCircle,
} from "lucide-react";
import { useState } from "react";
import type { SluiceWallClient } from "../api/client.js";
import {
  ATTACK_SCENARIOS,
  executeAttackScenario,
  type AttackScenarioId,
  type AttackScenarioRunResult,
} from "../simulators/scenarios.js";
import { CopyButton } from "./ui.js";

interface AttackSimulatorViewProps {
  client: SluiceWallClient;
}

export function AttackSimulatorView({ client }: AttackSimulatorViewProps) {
  const [runningAll, setRunningAll] = useState(false);
  const [activeScenarioId, setActiveScenarioId] =
    useState<AttackScenarioId | null>(null);
  const [results, setResults] = useState<
    Partial<Record<AttackScenarioId, AttackScenarioRunResult>>
  >({});
  const [expandedPayloads, setExpandedPayloads] = useState<
    Record<string, boolean>
  >({});

  const isBusy = runningAll || activeScenarioId !== null;

  const recordResult = (
    scenarioId: AttackScenarioId,
    result: AttackScenarioRunResult,
  ) => {
    setResults((prev) => ({
      ...prev,
      [scenarioId]: result,
    }));
    // Auto-expand failed steps so errors are immediately diagnosable,
    // while keeping passing JSON payloads compact.
    setExpandedPayloads((prev) => {
      const next = { ...prev };
      for (const step of result.steps) {
        const key = `${scenarioId}:${step.stepName}`;
        if (next[key] === undefined) {
          next[key] = !step.passed;
        }
      }
      return next;
    });
  };

  const runOne = async (scenarioId: AttackScenarioId) => {
    setActiveScenarioId(scenarioId);
    const result = await executeAttackScenario(client, scenarioId);
    recordResult(scenarioId, result);
    setActiveScenarioId(null);
  };

  const runAll = async () => {
    setRunningAll(true);
    for (const scenario of ATTACK_SCENARIOS) {
      setActiveScenarioId(scenario.id);
      const result = await executeAttackScenario(client, scenario.id);
      recordResult(scenario.id, result);
    }
    setActiveScenarioId(null);
    setRunningAll(false);
  };

  const toggleStepPayload = (key: string) => {
    setExpandedPayloads((prev) => ({
      ...prev,
      [key]: !prev[key],
    }));
  };

  const completedResults = ATTACK_SCENARIOS.map((s) => results[s.id]).filter(
    (r): r is AttackScenarioRunResult => r !== undefined,
  );
  const passedCount = completedResults.filter((r) => r.passed).length;
  const failedCount = completedResults.length - passedCount;
  const totalDurationMs = completedResults.reduce(
    (sum, r) => sum + r.durationMs,
    0,
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/70 px-4 py-3.5">
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-slate-700 bg-slate-800/80 text-emerald-400">
            <ShieldAlert className="h-5 w-5" aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-white sm:text-base">
              Deterministic Attack Probes (RT-01..RT-05)
            </h2>
            <p className="text-xs leading-relaxed text-slate-400">
              Fires adversarial MCP probes against{" "}
              <code className="font-mono text-emerald-300">POST /mcp/demo</code>.
              RT-02 and RT-05 use the active session token.
            </p>
          </div>
        </div>

        <button
          type="button"
          disabled={isBusy}
          onClick={() => void runAll()}
          className="inline-flex shrink-0 items-center gap-2 rounded-md bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
        >
          {runningAll ? (
            <Loader2
              className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none"
              aria-hidden="true"
            />
          ) : (
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
          )}
          {runningAll
            ? `Running ${activeScenarioId ?? "Probes"}…`
            : "Run All Probes (RT-01..RT-05)"}
        </button>
      </div>

      {completedResults.length > 0 ? (
        <div
          role="status"
          aria-live="polite"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/50 px-4 py-2.5 text-xs"
        >
          <div className="flex flex-wrap items-center gap-3">
            <span className="font-semibold text-slate-200">
              Probe Summary:
            </span>
            <span className="inline-flex items-center gap-1 font-mono text-emerald-300 tabular-nums">
              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
              {passedCount} Passed
            </span>
            {failedCount > 0 ? (
              <span className="inline-flex items-center gap-1 font-mono text-rose-300 tabular-nums">
                <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
                {failedCount} Failed
              </span>
            ) : null}
            <span className="font-mono text-slate-400 tabular-nums">
              {completedResults.length} / {ATTACK_SCENARIOS.length} completed
            </span>
          </div>
          <span className="font-mono text-slate-300 tabular-nums">
            Total elapsed: {totalDurationMs}ms
          </span>
        </div>
      ) : null}

      <div className="space-y-3">
        {ATTACK_SCENARIOS.map((scenario) => {
          const result = results[scenario.id];
          const isScenarioRunning = activeScenarioId === scenario.id;

          return (
            <article
              key={scenario.id}
              className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 transition hover:border-slate-700/80"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-xs font-semibold text-emerald-300">
                      {scenario.id}
                    </span>
                    <h3 className="text-sm font-semibold text-white">
                      {scenario.title}
                    </h3>
                    <span className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 font-mono text-[11px] text-rose-200">
                      {scenario.threatCategory}
                    </span>
                  </div>
                  <p className="text-xs leading-relaxed text-slate-400">
                    {scenario.description}
                  </p>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  {result ? (
                    <span
                      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold tabular-nums ${
                        result.passed
                          ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                          : "border-rose-500/40 bg-rose-500/10 text-rose-200"
                      }`}
                    >
                      {result.passed ? (
                        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                      ) : (
                        <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
                      )}
                      {result.passed ? "PASS" : "FAIL"} · {result.durationMs}ms
                    </span>
                  ) : null}

                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => void runOne(scenario.id)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 transition hover:bg-slate-700 disabled:opacity-50"
                  >
                    {isScenarioRunning ? (
                      <Loader2
                        className="h-3.5 w-3.5 animate-spin text-emerald-400 motion-reduce:animate-none"
                        aria-hidden="true"
                      />
                    ) : (
                      <Play
                        className="h-3.5 w-3.5 text-emerald-400"
                        aria-hidden="true"
                      />
                    )}
                    {isScenarioRunning ? "Running..." : `Run ${scenario.id}`}
                  </button>
                </div>
              </div>

              {result?.errorMessage ? (
                <div
                  role="alert"
                  className="mt-3 rounded border border-rose-500/40 bg-rose-950/35 px-3 py-2 text-xs text-rose-200"
                >
                  {result.errorMessage}
                </div>
              ) : null}

              {result && result.steps.length > 0 ? (
                <div className="mt-4 space-y-2">
                  {result.steps.map((step) => {
                    const stepKey = `${scenario.id}:${step.stepName}`;
                    const isExpanded = Boolean(expandedPayloads[stepKey]);
                    const formattedJson = JSON.stringify(step.body, null, 2);

                    return (
                      <div
                        key={step.stepName}
                        className="rounded-md border border-slate-800 bg-slate-950/90 p-3"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex min-w-0 flex-wrap items-center gap-2 text-xs font-semibold text-slate-200">
                            <Terminal
                              className="h-3.5 w-3.5 shrink-0 text-slate-400"
                              aria-hidden="true"
                            />
                            <span>{step.stepName}</span>
                            <span className="font-mono font-normal text-slate-400">
                              ({step.requestSummary})
                            </span>
                          </div>
                          <span
                            className={`font-mono text-[11px] font-semibold ${
                              step.passed ? "text-emerald-300" : "text-rose-300"
                            }`}
                          >
                            {step.passed ? "ASSERTION OK" : "MISMATCH"} ·{" "}
                            {step.assertionNote}
                          </span>
                        </div>

                        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap gap-2 font-mono text-[11px]">
                            <span className="rounded border border-slate-800 bg-slate-900 px-2 py-0.5 text-slate-300 tabular-nums">
                              HTTP:{" "}
                              <strong className="text-white">
                                {step.status}
                              </strong>
                            </span>
                            <span className="rounded border border-slate-800 bg-slate-900 px-2 py-0.5 text-slate-300">
                              {SLUICE_HEADERS.DECISION}:{" "}
                              <strong className="text-amber-300">
                                {step.decision ?? "-"}
                              </strong>
                            </span>
                            <span className="rounded border border-slate-800 bg-slate-900 px-2 py-0.5 text-slate-300">
                              {SLUICE_HEADERS.THREAT}:{" "}
                              <strong className="text-rose-300">
                                {step.threat ?? "-"}
                              </strong>
                            </span>
                            {step.ticketId ? (
                              <span className="rounded border border-slate-800 bg-slate-900 px-2 py-0.5 text-slate-300">
                                {SLUICE_HEADERS.TICKET_ID}:{" "}
                                <strong className="text-emerald-300">
                                  {step.ticketId}
                                </strong>
                              </span>
                            ) : null}
                          </div>

                          <div className="flex items-center gap-2">
                            <button
                              type="button"
                              aria-expanded={isExpanded}
                              onClick={() => toggleStepPayload(stepKey)}
                              className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-200 transition hover:bg-slate-800"
                            >
                              {isExpanded ? (
                                <ChevronDown className="h-3 w-3" aria-hidden="true" />
                              ) : (
                                <ChevronRight className="h-3 w-3" aria-hidden="true" />
                              )}
                              {isExpanded ? "Hide JSON" : "Inspect JSON"}
                            </button>
                            {isExpanded ? (
                              <CopyButton
                                value={formattedJson}
                                label="Copy"
                                ariaLabel={`Copy JSON response for ${step.stepName}`}
                              />
                            ) : null}
                          </div>
                        </div>

                        {isExpanded ? (
                          <pre className="mt-2.5 max-h-56 overflow-auto rounded border border-slate-800/80 bg-slate-950 p-2.5 font-mono text-[11px] leading-relaxed text-slate-200">
                            {formattedJson}
                          </pre>
                        ) : null}
                      </div>
                    );
                  })}
                </div>
              ) : null}
            </article>
          );
        })}
      </div>
    </div>
  );
}
