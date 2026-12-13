import { SLUICE_HEADERS } from "@sluicewall/core";
import {
  CheckCircle2,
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

interface AttackSimulatorViewProps {
  client: SluiceWallClient;
}

export function AttackSimulatorView({ client }: AttackSimulatorViewProps) {
  const [runningId, setRunningId] = useState<AttackScenarioId | "ALL" | null>(
    null,
  );
  const [results, setResults] = useState<
    Partial<Record<AttackScenarioId, AttackScenarioRunResult>>
  >({});

  const runOne = async (scenarioId: AttackScenarioId) => {
    setRunningId(scenarioId);
    const result = await executeAttackScenario(client, scenarioId);
    setResults((prev) => ({
      ...prev,
      [scenarioId]: result,
    }));
    setRunningId(null);
  };

  const runAll = async () => {
    setRunningId("ALL");
    for (const scenario of ATTACK_SCENARIOS) {
      const result = await executeAttackScenario(client, scenario.id);
      setResults((prev) => ({
        ...prev,
        [scenario.id]: result,
      }));
    }
    setRunningId(null);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-md border border-rose-500/30 bg-rose-500/10 text-rose-300">
            <ShieldAlert className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-white">
              One-Click Attack Simulator Playground
            </h2>
            <p className="text-xs text-slate-400">
              Fires deterministic RT-01 through RT-05 probes against{" "}
              <code className="font-mono text-emerald-300">POST /mcp/demo</code>.
              RT-02 and RT-05 require a valid Admin Bearer Token.
            </p>
          </div>
        </div>

        <button
          type="button"
          disabled={runningId !== null}
          onClick={() => void runAll()}
          className="inline-flex items-center gap-2 rounded-md bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
        >
          <Play className="h-3.5 w-3.5" />
          {runningId === "ALL" ? "Running All Probes..." : "Run All Probes (RT-01..RT-05)"}
        </button>
      </div>

      <div className="space-y-3">
        {ATTACK_SCENARIOS.map((scenario) => {
          const result = results[scenario.id];
          const isRunning =
            runningId === scenario.id || runningId === "ALL";

          return (
            <div
              key={scenario.id}
              className="rounded-lg border border-slate-800 bg-slate-900/70 p-4"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-xs font-semibold text-emerald-300">
                      {scenario.id}
                    </span>
                    <h3 className="text-sm font-semibold text-white">
                      {scenario.title}
                    </h3>
                    <span className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 font-mono text-[11px] text-rose-300">
                      {scenario.threatCategory}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400">{scenario.description}</p>
                </div>

                <div className="flex items-center gap-2">
                  {result ? (
                    <span
                      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${
                        result.passed
                          ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                          : "border-rose-500/40 bg-rose-500/10 text-rose-300"
                      }`}
                    >
                      {result.passed ? (
                        <CheckCircle2 className="h-3.5 w-3.5" />
                      ) : (
                        <XCircle className="h-3.5 w-3.5" />
                      )}
                      {result.passed ? "PASS" : "FAIL"} · {result.durationMs}ms
                    </span>
                  ) : null}

                  <button
                    type="button"
                    disabled={runningId !== null}
                    onClick={() => void runOne(scenario.id)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 transition hover:bg-slate-700 disabled:opacity-50"
                  >
                    <Play className="h-3.5 w-3.5 text-emerald-400" />
                    {isRunning ? "Running..." : `Run ${scenario.id}`}
                  </button>
                </div>
              </div>

              {result?.errorMessage ? (
                <div className="mt-3 rounded border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                  {result.errorMessage}
                </div>
              ) : null}

              {result && result.steps.length > 0 ? (
                <div className="mt-4 space-y-2">
                  {result.steps.map((step) => (
                    <div
                      key={step.stepName}
                      className="rounded-md border border-slate-800 bg-slate-950/90 p-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                          <Terminal className="h-3.5 w-3.5 text-slate-400" />
                          <span>{step.stepName}</span>
                          <span className="font-mono font-normal text-slate-500">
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

                      <div className="mt-2 flex flex-wrap gap-2 font-mono text-[11px]">
                        <span className="rounded border border-slate-800 bg-slate-900 px-2 py-0.5 text-slate-300">
                          HTTP: <strong className="text-white">{step.status}</strong>
                        </span>
                        <span className="rounded border border-slate-800 bg-slate-900 px-2 py-0.5 text-slate-300">
                          {SLUICE_HEADERS.DECISION}:{" "}
                          <strong className="text-amber-300">
                            {step.decision ?? "—"}
                          </strong>
                        </span>
                        <span className="rounded border border-slate-800 bg-slate-900 px-2 py-0.5 text-slate-300">
                          {SLUICE_HEADERS.THREAT}:{" "}
                          <strong className="text-rose-300">
                            {step.threat ?? "—"}
                          </strong>
                        </span>
                        <span className="rounded border border-slate-800 bg-slate-900 px-2 py-0.5 text-slate-300">
                          {SLUICE_HEADERS.TICKET_ID}:{" "}
                          <strong className="text-emerald-300">
                            {step.ticketId ?? "—"}
                          </strong>
                        </span>
                      </div>

                      <pre className="mt-2 max-h-48 overflow-auto rounded border border-slate-800/80 bg-slate-950 p-2 font-mono text-[11px] text-slate-300">
                        {JSON.stringify(step.body, null, 2)}
                      </pre>
                    </div>
                  ))}
                </div>
              ) : null}
            </div>
          );
        })}
      </div>
    </div>
  );
}
