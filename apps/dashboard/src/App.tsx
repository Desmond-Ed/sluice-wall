import { SUPPORTED_MCP_PROTOCOLS } from "@sluicewall/core";
import {
  Activity,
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
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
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
  const [demoResetNotice, setDemoResetNotice] = useState<string | null>(null);
  const didAutoSelectDemoTab = useRef(false);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [checkingHealth, setCheckingHealth] = useState(false);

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
      setDemoResetNotice(
        `Sandbox reset: ${res.pinnedTools} demo tools re-pinned & default policy restored.`,
      );
    } catch (err) {
      setDemoResetNotice(
        err instanceof Error ? err.message : "Failed to reset demo sandbox",
      );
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

  const currentTab =
    COMMAND_CENTER_TABS.find((tab) => tab.id === activeTab) ??
    COMMAND_CENTER_TABS[0];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/80 px-6 py-4">
        <div className="mx-auto max-w-6xl space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-emerald-500/40 bg-emerald-500/15 text-emerald-300">
                <Shield className="h-5 w-5" />
              </div>
              <div>
                <h1 className="text-xl font-semibold tracking-tight text-white">
                  SluiceWall Command Center
                </h1>
                <p className="text-xs text-slate-400">
                  MCP Agent Firewall &amp; Human-in-the-Loop Audit Console ·
                  Protocol{" "}
                  <span className="font-mono text-emerald-400">
                    {health?.protocol ?? SUPPORTED_MCP_PROTOCOLS[0]}
                  </span>
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {health ? (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-3 py-1 font-mono text-xs text-emerald-300">
                  <Activity className="h-3.5 w-3.5" />
                  /health OK · v{health.version} ({health.protocol})
                </span>
              ) : (
                <span
                  title={healthError ?? "Proxy offline"}
                  className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/40 bg-rose-500/10 px-3 py-1 font-mono text-xs text-rose-300"
                >
                  <Activity className="h-3.5 w-3.5" />
                  /health Offline
                </span>
              )}

              <button
                type="button"
                disabled={checkingHealth}
                onClick={() => void checkHealth()}
                className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-700 disabled:opacity-50"
              >
                <RefreshCw
                  className={`h-3 w-3 ${checkingHealth ? "animate-spin" : ""}`}
                />
                Ping
              </button>

              {health?.demoMode ? (
                <button
                  type="button"
                  onClick={() => setShowSettings((prev) => !prev)}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-700"
                >
                  <Settings2 className="h-3 w-3" />
                  {showSettings ? "Hide Settings" : "Connection"}
                </button>
              ) : null}
            </div>
          </div>

          {health?.demoMode ? (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-500/30 bg-emerald-950/30 px-4 py-3">
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-xs font-semibold text-emerald-300">
                  <Sparkles className="h-3.5 w-3.5" />
                  Live Interactive Portfolio Demo
                  {demoAutoConnected ? (
                    <span className="rounded bg-emerald-500/20 px-1.5 py-0.5 font-mono text-[10px] text-emerald-200">
                      Session Active
                    </span>
                  ) : null}
                </div>
                <p className="text-xs text-slate-300">
                  Quick walkthrough:{" "}
                  <span className="font-medium text-white">
                    1. Click Run All Scenarios (RT-01..RT-05)
                  </span>{" "}
                  →{" "}
                  <span className="font-medium text-white">
                    2. Inspect &amp; Re-Pin in Pinned Tools
                  </span>{" "}
                  →{" "}
                  <span className="font-medium text-white">
                    3. Click Verify SHA-256 Chain in Audit Ledger
                  </span>
                </p>
                {demoResetNotice ? (
                  <p className="font-mono text-[11px] text-emerald-300">
                    {demoResetNotice}
                  </p>
                ) : null}
              </div>
              <button
                type="button"
                disabled={resettingDemo || !client.hasAdminToken()}
                onClick={() => void handleResetDemo()}
                className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
              >
                <RotateCcw
                  className={`h-3.5 w-3.5 ${resettingDemo ? "animate-spin" : ""}`}
                />
                Reset Demo Sandbox
              </button>
            </div>
          ) : null}

          {!health?.demoMode || showSettings ? (
            <div className="grid gap-3 rounded-lg border border-slate-800 bg-slate-950/70 p-3 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="proxy-base-url"
                  className="mb-1 block text-[11px] font-semibold uppercase tracking-wider text-slate-400"
                >
                  Proxy Worker URL
                </label>
                <input
                  id="proxy-base-url"
                  type="url"
                  value={baseUrl}
                  onChange={(e) => handleBaseUrlChange(e.target.value)}
                  placeholder={DEFAULT_PROXY_URL}
                  className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="admin-bearer-token"
                  className="mb-1 block text-[11px] font-semibold uppercase tracking-wider text-slate-400"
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
                    className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowToken((prev) => !prev)}
                    aria-label={showToken ? "Hide token" : "Show token"}
                    className="rounded-md border border-slate-700 bg-slate-900 p-1.5 text-slate-400 hover:text-slate-200"
                  >
                    {showToken ? (
                      <EyeOff className="h-4 w-4" />
                    ) : (
                      <Eye className="h-4 w-4" />
                    )}
                  </button>
                </div>
              </div>
            </div>
          ) : null}
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-5 px-6 py-6">
        <nav
          aria-label="Command Center Views"
          className="flex flex-wrap gap-2 border-b border-slate-800 pb-4"
        >
          {COMMAND_CENTER_TABS.map((tab) => {
            const isSelected = tab.id === activeTab;
            const Icon = TAB_ICONS[tab.id];
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-2 rounded-md px-3.5 py-2 text-sm font-medium transition ${
                  isSelected
                    ? "bg-emerald-500 text-slate-950"
                    : "bg-slate-900 text-slate-300 hover:bg-slate-800"
                }`}
              >
                <Icon className="h-4 w-4" />
                {tab.label}
              </button>
            );
          })}
        </nav>

        {currentTab ? (
          <p className="text-xs text-slate-400">{currentTab.summary}</p>
        ) : null}

        {activeTab === "hitl-queue" ? (
          <HitlQueueView client={client} />
        ) : null}
        {activeTab === "attack-sim" ? (
          <AttackSimulatorView client={client} />
        ) : null}
        {activeTab === "pinned-tools" ? (
          <PinnedToolsView client={client} />
        ) : null}
        {activeTab === "policy-editor" ? (
          <PolicyEditorView client={client} />
        ) : null}
        {activeTab === "audit-ledger" ? (
          <AuditLedgerView client={client} />
        ) : null}
      </main>
    </div>
  );
}
