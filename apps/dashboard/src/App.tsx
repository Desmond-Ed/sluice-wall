import { SUPPORTED_MCP_PROTOCOLS } from "@sluicewall/core";
import {
  Activity,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Eye,
  EyeOff,
  FileCode2,
  FileText,
  Layers,
  Lock,
  Menu,
  RefreshCw,
  RotateCcw,
  Settings2,
  ShieldAlert,
  Swords,
  X,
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

const SIDEBAR_TAB_ORDER: readonly CommandCenterTab["id"][] = [
  "attack-sim",
  "hitl-queue",
  "pinned-tools",
  "policy-editor",
  "audit-ledger",
];

const SIDEBAR_TABS: readonly CommandCenterTab[] = SIDEBAR_TAB_ORDER.map(
  (id) => COMMAND_CENTER_TABS.find((tab) => tab.id === id)!,
);

const PIPELINE_STAGES = [
  { step: "1", label: "Origin & Header Parity" },
  { step: "2", label: "SHA-256 Tool Pin" },
  { step: "3", label: "Outbound DLP" },
  { step: "4", label: "Policy & HITL" },
  { step: "5", label: "Prompt Injection" },
  { step: "6", label: "Hash-Chained Audit" },
] as const;

export function App() {
  const [activeTab, setActiveTab] =
    useState<CommandCenterTab["id"]>("attack-sim");
  const [baseUrl, setBaseUrl] = useState<string>(() =>
    readSessionValue(SESSION_URL_KEY, DEFAULT_PROXY_URL),
  );
  const [adminToken, setAdminToken] = useState<string>(() =>
    readSessionValue(SESSION_TOKEN_KEY, ""),
  );
  const [showToken, setShowToken] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [showStatusPopover, setShowStatusPopover] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [pipelineExpanded, setPipelineExpanded] = useState(true);
  const [demoAutoConnected, setDemoAutoConnected] = useState(false);
  const [resettingDemo, setResettingDemo] = useState(false);
  const [demoResetNotice, setDemoResetNotice] = useState<{
    type: "success" | "error";
    text: string;
  } | null>(null);

  const tabRefs = useRef<
    Partial<Record<CommandCenterTab["id"], HTMLButtonElement | null>>
  >({});
  const statusPopoverRef = useRef<HTMLDivElement | null>(null);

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

      if (res.demoMode && adminToken.trim().length === 0) {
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

  useEffect(() => {
    if (!showStatusPopover) {
      return;
    }
    const handlePointerDown = (event: MouseEvent) => {
      if (
        statusPopoverRef.current &&
        !statusPopoverRef.current.contains(event.target as Node)
      ) {
        setShowStatusPopover(false);
      }
    };
    const handleKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape") {
        setShowStatusPopover(false);
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [showStatusPopover]);

  useEffect(() => {
    if (!mobileNavOpen) {
      return;
    }
    const handleKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape") {
        setMobileNavOpen(false);
      }
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [mobileNavOpen]);

  const handleResetDemo = async () => {
    setResettingDemo(true);
    setDemoResetNotice(null);
    try {
      const res = await client.resetDemoSandbox();
      setDemoResetNotice({
        type: "success",
        text: `Reset complete: ${res.pinnedTools} tools re-pinned & default policy restored.`,
      });
    } catch (err) {
      setDemoResetNotice({
        type: "error",
        text:
          err instanceof Error
            ? `Reset failed (${err.message}).`
            : "Failed to reset sandbox.",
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

  const handleSelectTab = (tabId: CommandCenterTab["id"]) => {
    setActiveTab(tabId);
    setMobileNavOpen(false);
  };

  const handleTabKeyDown = (
    event: KeyboardEvent<HTMLButtonElement>,
    currentIndex: number,
  ) => {
    const total = SIDEBAR_TABS.length;
    let nextIndex: number | null = null;

    if (event.key === "ArrowDown" || event.key === "ArrowRight") {
      nextIndex = (currentIndex + 1) % total;
    } else if (event.key === "ArrowUp" || event.key === "ArrowLeft") {
      nextIndex = (currentIndex - 1 + total) % total;
    } else if (event.key === "Home") {
      nextIndex = 0;
    } else if (event.key === "End") {
      nextIndex = total - 1;
    }

    if (nextIndex !== null) {
      event.preventDefault();
      const nextTab = SIDEBAR_TABS[nextIndex];
      if (nextTab) {
        setActiveTab(nextTab.id);
        tabRefs.current[nextTab.id]?.focus();
      }
    }
  };

  const currentTab =
    SIDEBAR_TABS.find((tab) => tab.id === activeTab) ?? SIDEBAR_TABS[0];

  const protocolVersion = health?.protocol ?? SUPPORTED_MCP_PROTOCOLS[0];
  const sessionLabel =
    health?.demoMode && (demoAutoConnected || client.hasAdminToken())
      ? "Scoped Demo Session Active"
      : client.hasAdminToken()
        ? "Admin Token Configured"
        : "Unauthenticated";

  const sidebarContent = (
    <div className="flex h-full flex-col bg-slate-900/95">
      <div className="flex h-14 shrink-0 items-center justify-between border-b border-slate-800/90 px-4">
        <div className="flex min-w-0 items-center gap-2.5">
          <img
            src="/logo.png"
            alt="SluiceWall logo"
            className="h-7 w-7 shrink-0 object-contain"
          />
          <span className="truncate text-sm font-semibold tracking-tight text-white">
            SluiceWall
          </span>
        </div>
        <button
          type="button"
          onClick={() => setMobileNavOpen(false)}
          aria-label="Close navigation menu"
          className="rounded-md p-1 text-slate-400 transition hover:bg-slate-800 hover:text-white lg:hidden"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <nav
        aria-label="Command Center Navigation"
        className="flex-1 space-y-1 overflow-y-auto px-3 py-4"
      >
        <div
          role="tablist"
          aria-label="Command Center Views"
          aria-orientation="vertical"
          className="space-y-1"
        >
          {SIDEBAR_TABS.map((tab, index) => {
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
                onClick={() => handleSelectTab(tab.id)}
                onKeyDown={(event) => handleTabKeyDown(event, index)}
                className={`flex w-full items-center gap-2.5 rounded-md border px-3 py-2 text-left text-xs font-medium transition ${
                  isSelected
                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300 shadow-sm shadow-emerald-950/40"
                    : "border-transparent text-slate-300 hover:border-slate-800 hover:bg-slate-800/70 hover:text-white"
                }`}
              >
                <Icon
                  className={`h-4 w-4 shrink-0 ${
                    isSelected ? "text-emerald-400" : "text-slate-400"
                  }`}
                  aria-hidden="true"
                />
                <span className="truncate">{tab.label}</span>
              </button>
            );
          })}
        </div>
      </nav>

      <div className="shrink-0 border-t border-slate-800/90 px-3 py-3">
        <button
          type="button"
          aria-expanded={pipelineExpanded}
          onClick={() => setPipelineExpanded((prev) => !prev)}
          className="flex w-full items-center justify-between rounded-md px-2 py-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400 transition hover:bg-slate-800/70 hover:text-slate-200"
        >
          <span className="inline-flex items-center gap-1.5">
            <Layers className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
            Edge Pipeline
          </span>
          {pipelineExpanded ? (
            <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
          ) : (
            <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
          )}
        </button>

        {pipelineExpanded ? (
          <ol
            aria-label="Edge inspection pipeline stages"
            className="mt-2 space-y-1 px-1"
          >
            {PIPELINE_STAGES.map((stage) => (
              <li
                key={stage.step}
                className="flex items-center gap-2 rounded border border-slate-800/80 bg-slate-950/60 px-2 py-1 font-mono text-[11px] text-slate-300"
              >
                <span className="w-3 shrink-0 text-center font-semibold text-emerald-400">
                  {stage.step}
                </span>
                <span className="truncate">{stage.label}</span>
              </li>
            ))}
          </ol>
        ) : null}

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 px-1 pt-2.5 text-[11px] text-slate-400">
          <a
            href={`${GITHUB_REPO_URL}/blob/main/docs/SECURITY.md`}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 transition hover:text-emerald-300"
          >
            <span>Security</span>
            <ExternalLink className="h-2.5 w-2.5" aria-hidden="true" />
          </a>
          <a
            href={`${GITHUB_REPO_URL}/blob/main/docs/TRADEOFFS.md`}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 transition hover:text-emerald-300"
          >
            <span>Docs</span>
            <ExternalLink className="h-2.5 w-2.5" aria-hidden="true" />
          </a>
          <a
            href={GITHUB_REPO_URL}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 font-medium text-slate-300 transition hover:text-emerald-300"
          >
            <span>GitHub</span>
            <ExternalLink className="h-2.5 w-2.5" aria-hidden="true" />
          </a>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen overflow-x-hidden bg-slate-950 text-slate-100">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-md focus:bg-emerald-500 focus:px-3.5 focus:py-2 focus:text-xs focus:font-semibold focus:text-slate-950"
      >
        Skip to main content
      </a>

      {/* Desktop Left Sidebar */}
      <aside className="hidden w-60 shrink-0 border-r border-slate-800/90 lg:sticky lg:top-0 lg:block lg:h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer Overlay */}
      {mobileNavOpen ? (
        <div
          className="fixed inset-0 z-40 flex lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Navigation menu"
        >
          <div
            className="fixed inset-0 bg-slate-950/75 backdrop-blur-xs"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative z-50 w-60 max-w-[80vw] shrink-0 border-r border-slate-800 shadow-2xl">
            {sidebarContent}
          </aside>
        </div>
      ) : null}

      {/* Fluid Full-Width Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-14 shrink-0 items-center justify-between gap-3 border-b border-slate-800/90 bg-slate-950/90 px-4 backdrop-blur-sm sm:px-6 lg:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-slate-800 bg-slate-900 text-slate-300 transition hover:bg-slate-800 hover:text-white lg:hidden"
            >
              <Menu className="h-4 w-4" aria-hidden="true" />
            </button>

            <div className="flex min-w-0 items-center gap-2 lg:hidden">
              <img
                src="/logo.png"
                alt="SluiceWall logo"
                className="h-6 w-6 shrink-0 object-contain"
              />
            </div>

            <div className="min-w-0">
              <h1 className="truncate text-sm font-semibold tracking-tight text-white sm:text-base">
                {currentTab?.label ?? "SluiceWall"}
              </h1>
              {currentTab?.summary ? (
                <p className="hidden truncate text-xs text-slate-400 md:block">
                  {currentTab.summary}
                </p>
              ) : null}
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              aria-expanded={showSettings}
              aria-controls="connection-settings-panel"
              onClick={() => setShowSettings((prev) => !prev)}
              className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition ${
                showSettings
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                  : "border-slate-700 bg-slate-900 text-slate-300 hover:bg-slate-800 hover:text-white"
              }`}
            >
              <Settings2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">Connection</span>
            </button>

            <div ref={statusPopoverRef} className="relative">
              <button
                type="button"
                aria-expanded={showStatusPopover}
                aria-haspopup="dialog"
                onClick={() => setShowStatusPopover((prev) => !prev)}
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 font-mono text-xs transition ${
                  checkingHealth && !health
                    ? "border-slate-700 bg-slate-900 text-slate-300 hover:bg-slate-800"
                    : health
                      ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/15"
                      : "border-rose-500/40 bg-rose-500/10 text-rose-200 hover:bg-rose-500/15"
                }`}
              >
                {checkingHealth && !health ? (
                  <>
                    <Activity
                      className="h-3 w-3 animate-pulse motion-reduce:animate-none"
                      aria-hidden="true"
                    />
                    <span>Connecting…</span>
                  </>
                ) : health ? (
                  <>
                    <span
                      className="h-2 w-2 rounded-full bg-emerald-400"
                      aria-hidden="true"
                    />
                    <span>/health OK</span>
                  </>
                ) : (
                  <>
                    <span
                      className="h-2 w-2 rounded-full bg-rose-400"
                      aria-hidden="true"
                    />
                    <span>/health Offline</span>
                  </>
                )}
                <ChevronDown
                  className="h-3 w-3 opacity-75"
                  aria-hidden="true"
                />
              </button>

              {showStatusPopover ? (
                <div
                  role="dialog"
                  aria-label="Edge proxy runtime status"
                  className="absolute right-0 mt-2 w-72 rounded-lg border border-slate-700/90 bg-slate-900 p-3.5 shadow-xl shadow-slate-950/80"
                >
                  <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
                    <span className="text-xs font-semibold text-white">
                      Runtime Status
                    </span>
                    <span
                      className={`font-mono text-[11px] font-medium ${
                        health ? "text-emerald-300" : "text-rose-300"
                      }`}
                    >
                      {health ? "HEALTHY" : "OFFLINE"}
                    </span>
                  </div>

                  <dl className="mt-2.5 space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-slate-400">Protocol</dt>
                      <dd className="font-mono text-slate-200">
                        MCP {protocolVersion}
                      </dd>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-slate-400">Version</dt>
                      <dd className="font-mono text-slate-200">
                        v{health?.version ?? "1.0.0"}
                      </dd>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-slate-400">Session</dt>
                      <dd
                        className={`truncate font-mono text-[11px] ${
                          client.hasAdminToken()
                            ? "text-emerald-300"
                            : "text-slate-400"
                        }`}
                      >
                        {sessionLabel}
                      </dd>
                    </div>
                    {healthError ? (
                      <div className="rounded border border-rose-500/35 bg-rose-950/35 px-2.5 py-1.5 font-mono text-[11px] text-rose-200">
                        {healthError}
                      </div>
                    ) : null}
                  </dl>

                  {demoResetNotice ? (
                    <p
                      role={
                        demoResetNotice.type === "error" ? "alert" : "status"
                      }
                      className={`mt-2.5 rounded border px-2.5 py-1.5 font-mono text-[11px] ${
                        demoResetNotice.type === "error"
                          ? "border-rose-500/35 bg-rose-950/35 text-rose-200"
                          : "border-emerald-500/35 bg-emerald-950/35 text-emerald-300"
                      }`}
                    >
                      {demoResetNotice.text}
                    </p>
                  ) : null}

                  <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-slate-800 pt-3">
                    <button
                      type="button"
                      disabled={checkingHealth}
                      onClick={() => void checkHealth()}
                      className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700 disabled:opacity-50"
                    >
                      <RefreshCw
                        aria-hidden="true"
                        className={`h-3.5 w-3.5 ${
                          checkingHealth
                            ? "animate-spin motion-reduce:animate-none"
                            : ""
                        }`}
                      />
                      Ping
                    </button>

                    {health?.demoMode ? (
                      <button
                        type="button"
                        disabled={resettingDemo || !client.hasAdminToken()}
                        onClick={() => void handleResetDemo()}
                        className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700 disabled:opacity-50"
                      >
                        <RotateCcw
                          aria-hidden="true"
                          className={`h-3.5 w-3.5 ${
                            resettingDemo
                              ? "animate-spin motion-reduce:animate-none"
                              : ""
                          }`}
                        />
                        {resettingDemo ? "Resetting…" : "Reset State"}
                      </button>
                    ) : null}
                  </div>
                </div>
              ) : null}
            </div>
          </div>
        </header>

        {showSettings ? (
          <div
            id="connection-settings-panel"
            className="border-b border-slate-800 bg-slate-900/70 px-4 py-3.5 sm:px-6 lg:px-8"
          >
            <div className="grid gap-3 sm:grid-cols-2">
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
                  className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-400 focus:border-emerald-400"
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
                    className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-400 focus:border-emerald-400"
                  />
                  <button
                    type="button"
                    onClick={() => setShowToken((prev) => !prev)}
                    aria-label={showToken ? "Hide token" : "Show token"}
                    className="rounded-md border border-slate-700 bg-slate-950 p-2 text-slate-300 transition hover:bg-slate-800 hover:text-white"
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
          </div>
        ) : null}

        <main
          id="main-content"
          className="min-w-0 flex-1 px-4 py-5 sm:px-6 lg:px-8"
        >
          {currentTab ? (
            <section
              id={`panel-${currentTab.id}`}
              role="tabpanel"
              aria-labelledby={`tab-${currentTab.id}`}
              className="space-y-4"
            >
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
      </div>
    </div>
  );
}
