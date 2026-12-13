import { SUPPORTED_MCP_PROTOCOLS } from "@sluicewall/core";
import {
  Activity,
  ArrowRight,
  ExternalLink,
  Eye,
  EyeOff,
  FileCode2,
  FileText,
  Lock,
  RefreshCw,
  RotateCcw,
  Settings2,
  Shield,
  ShieldAlert,
  Sparkles,
  Swords,
} from "lucide-react";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
} from "react";
import {
  DEFAULT_PROXY_URL,
  SluiceWallClient,
  type HealthResponse,
} from "./api/client.js";
import { AttackSimulatorView } from "./components/AttackSimulatorView.js";
import { AuditLedgerView } from "./components/AuditLedgerView.js";
import { HitlQueueView } from "./components/HitlQueueView.js";
import { PinnedToolsView } from "./components/PinnedToolsView.js";
import { PolicyEditorView } from "./components/PolicyEditorView.js";
import { COMMAND_CENTER_TABS, type CommandCenterTab } from "./tabs.js";

const SESSION_URL_KEY = "sluicewall.proxyUrl";
const SESSION_TOKEN_KEY = "sluicewall.adminToken";
const GITHUB_REPO_URL = "https://github.com/Desmond-Ed/sluice-wall";

function readSessionValue(key: string, fallback: string): string {
  try {
    return window.sessionStorage.getItem(key) ?? fallback;
  } catch {
    return fallback;
  }
}

function writeSessionValue(key: string, value: string): void {
  try {
    if (value.length === 0) {
      window.sessionStorage.removeItem(key);
    } else {
      window.sessionStorage.setItem(key, value);
    }
  } catch {
    // Ignore storage unavailability.
  }
}

const TAB_ICONS: Record<CommandCenterTab["id"], typeof ShieldAlert> = {
  "hitl-queue": ShieldAlert,
  "attack-sim": Swords,
  "pinned-tools": Lock,
  "policy-editor": FileCode2,
  "audit-ledger": FileText,
};

const PIPELINE_STAGES = [
  { step: "1", label: "Origin & Header Parity" },
  { step: "2", label: "SHA-256 Tool Pin" },
  { step: "3", label: "Outbound DLP" },
  { step: "4", label: "Policy & HITL" },
  { step: "5", label: "Prompt Injection" },
  { step: "6", label: "Hash-Chained Audit" },
] as const;

const DEMO_WALKTHROUGH_STEPS: readonly {
  step: string;
  label: string;
  tabId: CommandCenterTab["id"];
}[] = [
  { step: "1", label: "Run Attack Probes (RT-01..RT-05)", tabId: "attack-sim" },
  { step: "2", label: "Inspect Pinned Tools", tabId: "pinned-tools" },
  { step: "3", label: "Verify SHA-256 Audit Chain", tabId: "audit-ledger" },
];

export function App() {
  const [activeTab, setActiveTab] =
    useState<CommandCenterTab["id"]>("hitl-queue");
  const [baseUrl, setBaseUrl] = useState<string>(() =>
    readSessionValue(SESSION_URL_KEY, DEFAULT_PROXY_URL),
  );
  const [adminToken, setAdminToken] = useState<string>(() =>
    readSessionValue(SESSION_TOKEN_KEY, ""),
  );
  const [showToken, setShowToken] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [demoAutoConnected, setDemoAutoConnected] = useState(false);
  const [resettingDemo, setResettingDemo] = useState(false);
  const [demoResetNotice, setDemoResetNotice] = useState<{
    type: "success" | "error";
    text: string;
  } | null>(null);
  const didAutoSelectDemoTab = useRef(false);
  const tabRefs = useRef<Partial<Record<CommandCenterTab["id"], HTMLButtonElement | null>>>({});

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [checkingHealth, setCheckingHealth] = useState(true);
  const [initializingSession, setInitializingSession] = useState(true);

  const client = useMemo(
    () => new SluiceWallClient({ baseUrl, adminToken }),
    [baseUrl, adminToken],
  );

  const checkHealth = useCallback(async () => {
    setCheckingHealth(true);
    try {
      const res = await client.getHealth();
      setHealth(res);
      setHealthError(null);

      if (res.demoMode) {
        if (!didAutoSelectDemoTab.current) {
          didAutoSelectDemoTab.current = true;
          setActiveTab("attack-sim");
        }
        if (adminToken.trim().length === 0) {
          try {
            const session = await client.createDemoSession();
            if (session.demoToken) {
              setAdminToken(session.demoToken);
              writeSessionValue(SESSION_TOKEN_KEY, session.demoToken);
              setDemoAutoConnected(true);
            }
          } catch {
            // Leave manual token entry available if demo session fails.
          }
        }
      }
    } catch (err) {
      setHealth(null);
      setHealthError(
        err instanceof Error ? err.message : "Proxy unreachable",
      );
    } finally {
      setCheckingHealth(false);
      setInitializingSession(false);
    }
  }, [client, adminToken]);

  useEffect(() => {
    void checkHealth();
  }, [checkHealth]);

  const handleResetDemo = async () => {
    setResettingDemo(true);
    setDemoResetNotice(null);
    try {
      const res = await client.resetDemoSandbox();
      setDemoResetNotice({
        type: "success",
        text: `Sandbox reset: ${res.pinnedTools} demo tools re-pinned & default policy restored.`,
      });
    } catch (err) {
      setDemoResetNotice({
        type: "error",
        text:
          err instanceof Error
            ? `Reset failed (${err.message}). If the edge state store is unavailable, retry shortly.`
            : "Failed to reset demo sandbox.",
      });
    } finally {
      setResettingDemo(false);
    }
  };

  const handleBaseUrlChange = (nextUrl: string) => {
    setBaseUrl(nextUrl);
    writeSessionValue(SESSION_URL_KEY, nextUrl);
  };

  const handleAdminTokenChange = (nextToken: string) => {
    setAdminToken(nextToken);
    writeSessionValue(SESSION_TOKEN_KEY, nextToken);
  };

  const handleTabKeyDown = (
    event: KeyboardEvent<HTMLButtonElement>,
    currentIndex: number,
  ) => {
    const total = COMMAND_CENTER_TABS.length;
    let nextIndex: number | null = null;

    if (event.key === "ArrowRight") {
      nextIndex = (currentIndex + 1) % total;
    } else if (event.key === "ArrowLeft") {
      nextIndex = (currentIndex - 1 + total) % total;
    } else if (event.key === "Home") {
      nextIndex = 0;
    } else if (event.key === "End") {
      nextIndex = total - 1;
    }

    if (nextIndex !== null) {
      event.preventDefault();
      const nextTab = COMMAND_CENTER_TABS[nextIndex];
      if (nextTab) {
        setActiveTab(nextTab.id);
        tabRefs.current[nextTab.id]?.focus();
      }
    }
  };

  const currentTab =
    COMMAND_CENTER_TABS.find((tab) => tab.id === activeTab) ??
    COMMAND_CENTER_TABS[0];

  return (
    <div className="flex min-h-screen flex-col bg-slate-950 text-slate-100">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-md focus:bg-emerald-500 focus:px-3.5 focus:py-2 focus:text-xs focus:font-semibold focus:text-slate-950"
      >
        Skip to main content
      </a>

      <header className="border-b border-slate-800/90 bg-slate-900/80 backdrop-blur-sm">
        <div className="mx-auto max-w-6xl space-y-3.5 px-4 py-4 sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-emerald-500/40 bg-emerald-500/15 text-emerald-300 shadow-sm shadow-emerald-950/60">
                <Shield className="h-5 w-5" aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <h1 className="text-lg font-semibold tracking-tight text-white sm:text-xl">
                    SluiceWall Command Center
                  </h1>
                  <span className="rounded border border-slate-700/80 bg-slate-800/80 px-1.5 py-0.5 font-mono text-[11px] font-medium text-emerald-300">
                    MCP {health?.protocol ?? SUPPORTED_MCP_PROTOCOLS[0]}
                  </span>
                </div>
                <p className="text-xs text-slate-400">
                  Deterministic Edge MCP Agent Firewall &amp; Human-in-the-Loop
                  Audit Console
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {checkingHealth && !health ? (
                <span
                  role="status"
                  className="inline-flex items-center gap-1.5 rounded-full border border-slate-700 bg-slate-800/80 px-3 py-1 font-mono text-xs text-slate-300"
                >
                  <Activity
                    className="h-3.5 w-3.5 animate-pulse motion-reduce:animate-none"
                    aria-hidden="true"
                  />
                  Connecting to edge…
                </span>
              ) : health ? (
                <span
                  role="status"
                  className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-3 py-1 font-mono text-xs text-emerald-300"
                >
                  <span
                    className="h-2 w-2 rounded-full bg-emerald-400"
                    aria-hidden="true"
                  />
                  /health OK · v{health.version}
                </span>
              ) : (
                <span
                  role="status"
                  title={healthError ?? "Proxy offline"}
                  className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/40 bg-rose-500/10 px-3 py-1 font-mono text-xs text-rose-200"
                >
                  <span
                    className="h-2 w-2 rounded-full bg-rose-400"
                    aria-hidden="true"
                  />
                  /health Offline
                </span>
              )}

              <button
                type="button"
                disabled={checkingHealth}
                onClick={() => void checkHealth()}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/90 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700 disabled:opacity-50"
              >
                <RefreshCw
                  aria-hidden="true"
                  className={`h-3.5 w-3.5 ${checkingHealth ? "animate-spin motion-reduce:animate-none" : ""}`}
                />
                Ping
              </button>

              {health?.demoMode ? (
                <button
                  type="button"
                  aria-expanded={showSettings}
                  aria-controls="connection-settings-panel"
                  onClick={() => setShowSettings((prev) => !prev)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/90 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700"
                >
                  <Settings2 className="h-3.5 w-3.5" aria-hidden="true" />
                  {showSettings ? "Hide Settings" : "Connection"}
                </button>
              ) : null}
            </div>
          </div>

          {health?.demoMode ? (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-500/30 bg-emerald-950/25 px-4 py-3">
              <div className="min-w-0 space-y-2">
                <div className="flex flex-wrap items-center gap-2 text-xs font-semibold text-emerald-300">
                  <Sparkles className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>Live Interactive Sandbox</span>
                  {demoAutoConnected || client.hasAdminToken() ? (
                    <span className="rounded border border-emerald-500/30 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[11px] font-medium text-emerald-200">
                      Scoped Demo Session Active
                    </span>
                  ) : null}
                </div>

                <div
                  aria-label="60-second walkthrough steps"
                  className="flex flex-wrap items-center gap-1.5 text-xs"
                >
                  {DEMO_WALKTHROUGH_STEPS.map((item, index) => {
                    const isCurrent = activeTab === item.tabId;
                    return (
                      <div key={item.step} className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => setActiveTab(item.tabId)}
                          className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-left text-xs transition ${
                            isCurrent
                              ? "border-emerald-400/60 bg-emerald-500/20 font-semibold text-white"
                              : "border-slate-700/80 bg-slate-900/70 text-slate-300 hover:border-emerald-500/40 hover:text-white"
                          }`}
                        >
                          <span className="font-mono text-[11px] text-emerald-300">
                            {item.step}.
                          </span>
                          <span>{item.label}</span>
                        </button>
                        {index < DEMO_WALKTHROUGH_STEPS.length - 1 ? (
                          <ArrowRight
                            className="hidden h-3 w-3 text-slate-500 sm:inline"
                            aria-hidden="true"
                          />
                        ) : null}
                      </div>
                    );
                  })}
                </div>

                {demoResetNotice ? (
                  <p
                    role={demoResetNotice.type === "error" ? "alert" : "status"}
                    className={`font-mono text-[11px] ${
                      demoResetNotice.type === "error"
                        ? "text-rose-300"
                        : "text-emerald-300"
                    }`}
                  >
                    {demoResetNotice.text}
                  </p>
                ) : null}
              </div>

              <button
                type="button"
                disabled={resettingDemo || !client.hasAdminToken()}
                onClick={() => void handleResetDemo()}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-medium text-emerald-100 transition hover:bg-emerald-500/25 disabled:opacity-50"
              >
                <RotateCcw
                  aria-hidden="true"
                  className={`h-3.5 w-3.5 ${resettingDemo ? "animate-spin motion-reduce:animate-none" : ""}`}
                />
                {resettingDemo ? "Resetting..." : "Reset Demo Sandbox"}
              </button>
            </div>
          ) : null}

          {!health?.demoMode || showSettings ? (
            <div
              id="connection-settings-panel"
              className="grid gap-3 rounded-lg border border-slate-800 bg-slate-950/80 p-3.5 sm:grid-cols-2"
            >
              <div>
                <label
                  htmlFor="proxy-base-url"
                  className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-slate-300"
                >
                  Proxy Worker URL
                </label>
                <input
                  id="proxy-base-url"
                  type="url"
                  value={baseUrl}
                  onChange={(e) => handleBaseUrlChange(e.target.value)}
                  placeholder={DEFAULT_PROXY_URL}
                  className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-400 focus:border-emerald-400"
                />
              </div>

              <div>
                <label
                  htmlFor="admin-bearer-token"
                  className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-slate-300"
                >
                  Admin Bearer Token (session-only)
                </label>
                <div className="flex items-center gap-1.5">
                  <input
                    id="admin-bearer-token"
                    type={showToken ? "text" : "password"}
                    value={adminToken}
                    onChange={(e) => handleAdminTokenChange(e.target.value)}
                    placeholder="ADMIN_API_TOKEN for /api/*"
                    autoComplete="off"
                    className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-400 focus:border-emerald-400"
                  />
                  <button
                    type="button"
                    onClick={() => setShowToken((prev) => !prev)}
                    aria-label={showToken ? "Hide token" : "Show token"}
                    className="rounded-md border border-slate-700 bg-slate-900 p-2 text-slate-300 transition hover:bg-slate-800 hover:text-white"
                  >
                    {showToken ? (
                      <EyeOff className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <Eye className="h-4 w-4" aria-hidden="true" />
                    )}
                  </button>
                </div>
              </div>
            </div>
          ) : null}

          <div
            aria-label="Edge inspection pipeline stages"
            className="flex items-center gap-1.5 overflow-x-auto pb-0.5 text-[11px]"
          >
            <span className="shrink-0 font-mono font-semibold uppercase tracking-wider text-slate-400">
              Edge Pipeline:
            </span>
            {PIPELINE_STAGES.map((stage, idx) => (
              <div key={stage.step} className="inline-flex shrink-0 items-center gap-1.5">
                <span className="inline-flex items-center gap-1 rounded border border-slate-800 bg-slate-950/80 px-2 py-0.5 font-mono text-slate-300">
                  <span className="text-emerald-400">{stage.step}</span>
                  <span>{stage.label}</span>
                </span>
                {idx < PIPELINE_STAGES.length - 1 ? (
                  <span className="text-slate-600" aria-hidden="true">
                    →
                  </span>
                ) : null}
              </div>
            ))}
          </div>
        </div>
      </header>

      <main
        id="main-content"
        className="mx-auto w-full max-w-6xl flex-1 space-y-5 px-4 py-6 sm:px-6"
      >
        <div
          role="tablist"
          aria-label="Command Center Views"
          className="flex flex-wrap gap-2 border-b border-slate-800 pb-4"
        >
          {COMMAND_CENTER_TABS.map((tab, index) => {
            const isSelected = tab.id === activeTab;
            const Icon = TAB_ICONS[tab.id];
            return (
              <button
                key={tab.id}
                ref={(el) => {
                  tabRefs.current[tab.id] = el;
                }}
                id={`tab-${tab.id}`}
                role="tab"
                type="button"
                aria-selected={isSelected}
                aria-controls={`panel-${tab.id}`}
                tabIndex={isSelected ? 0 : -1}
                onClick={() => setActiveTab(tab.id)}
                onKeyDown={(event) => handleTabKeyDown(event, index)}
                className={`inline-flex items-center gap-2 rounded-md border px-3.5 py-2 text-sm font-medium transition ${
                  isSelected
                    ? "border-emerald-400 bg-emerald-500 text-slate-950 shadow-sm shadow-emerald-950/60"
                    : "border-slate-800 bg-slate-900/90 text-slate-200 hover:border-slate-700 hover:bg-slate-800"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        {currentTab ? (
          <section
            id={`panel-${currentTab.id}`}
            role="tabpanel"
            aria-labelledby={`tab-${currentTab.id}`}
            className="space-y-4"
          >
            <p className="text-xs leading-relaxed text-slate-400">
              {currentTab.summary}
            </p>

            {activeTab === "hitl-queue" ? (
              <HitlQueueView
                client={client}
                initializingSession={initializingSession}
              />
            ) : null}
            {activeTab === "attack-sim" ? (
              <AttackSimulatorView client={client} />
            ) : null}
            {activeTab === "pinned-tools" ? (
              <PinnedToolsView
                client={client}
                initializingSession={initializingSession}
              />
            ) : null}
            {activeTab === "policy-editor" ? (
              <PolicyEditorView
                client={client}
                initializingSession={initializingSession}
              />
            ) : null}
            {activeTab === "audit-ledger" ? (
              <AuditLedgerView
                client={client}
                initializingSession={initializingSession}
              />
            ) : null}
          </section>
        ) : null}
      </main>

      <footer className="mt-8 border-t border-slate-800/80 bg-slate-900/40">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-4 text-xs text-slate-400 sm:px-6">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-slate-200">SluiceWall</span>
            <span aria-hidden="true">·</span>
            <span>MIT License</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-slate-300">
              MCP {health?.protocol ?? SUPPORTED_MCP_PROTOCOLS[0]}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-4">
            <a
              href={`${GITHUB_REPO_URL}/blob/main/docs/SECURITY.md`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-slate-300 transition hover:text-emerald-300"
            >
              <span>Security Model</span>
              <ExternalLink className="h-3 w-3" aria-hidden="true" />
            </a>
            <a
              href={`${GITHUB_REPO_URL}/blob/main/docs/TRADEOFFS.md`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-slate-300 transition hover:text-emerald-300"
            >
              <span>Architecture</span>
              <ExternalLink className="h-3 w-3" aria-hidden="true" />
            </a>
            <a
              href={GITHUB_REPO_URL}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 font-medium text-emerald-300 transition hover:text-emerald-200"
            >
              <span>GitHub Source</span>
              <ExternalLink className="h-3 w-3" aria-hidden="true" />
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
