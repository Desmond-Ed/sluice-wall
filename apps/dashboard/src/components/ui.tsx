import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  RefreshCw,
} from "lucide-react";
import { useState } from "react";
import { SluiceWallApiError } from "../api/client.js";

export interface FormattedError {
  title: string;
  guidance: string;
  technical?: string;
}

export function formatApiError(err: unknown, fallback: string): FormattedError {
  if (err instanceof SluiceWallApiError) {
    if (err.status === 401 || err.status === 403) {
      return {
        title: "Authentication required",
        guidance:
          "The proxy rejected the current Bearer token. Open Connection settings in the header to verify your Admin Bearer Token or refresh the demo session.",
        technical: `HTTP ${err.status}: ${err.message}`,
      };
    }
    if (err.status >= 500) {
      return {
        title: "Edge state store unavailable (fail-closed)",
        guidance:
          "SluiceWall enforces fail-closed security when its upstream KV/state store is unreachable or waking up. Retry in a moment or verify backend store connectivity.",
        technical: `HTTP ${err.status}: ${err.message}`,
      };
    }
    return {
      title: fallback,
      guidance: err.message,
      technical: `HTTP ${err.status}: ${err.message}`,
    };
  }

  if (err instanceof Error) {
    const isNetwork =
      err.message.toLowerCase().includes("fetch") ||
      err.message.toLowerCase().includes("network");
    return {
      title: isNetwork ? "Unable to reach SluiceWall proxy" : fallback,
      guidance: isNetwork
        ? "Check that the Worker URL in Connection settings is reachable and allows this origin."
        : err.message,
      technical: err.message,
    };
  }

  return {
    title: fallback,
    guidance: "An unexpected error occurred while communicating with the proxy.",
  };
}

interface AlertBannerProps {
  variant: "error" | "success" | "info";
  title: string;
  description?: string;
  technicalDetail?: string;
  onRetry?: () => void;
  retrying?: boolean;
}

export function AlertBanner({
  variant,
  title,
  description,
  technicalDetail,
  onRetry,
  retrying = false,
}: AlertBannerProps) {
  const [showDetail, setShowDetail] = useState(false);

  const styles =
    variant === "error"
      ? "border-rose-500/40 bg-rose-950/35 text-rose-100"
      : variant === "success"
        ? "border-emerald-500/40 bg-emerald-950/30 text-emerald-100"
        : "border-slate-700 bg-slate-900/80 text-slate-200";

  const Icon = variant === "error" ? AlertTriangle : CheckCircle2;
  const iconColor =
    variant === "error"
      ? "text-rose-400"
      : variant === "success"
        ? "text-emerald-400"
        : "text-sky-400";

  return (
    <div
      role={variant === "error" ? "alert" : "status"}
      aria-live={variant === "error" ? "assertive" : "polite"}
      className={`rounded-lg border px-4 py-3 text-xs ${styles}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 flex-1 items-start gap-2.5">
          <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${iconColor}`} />
          <div className="min-w-0 space-y-1">
            <p className="font-semibold leading-snug">{title}</p>
            {description ? (
              <p className="leading-relaxed text-slate-300">{description}</p>
            ) : null}
            {technicalDetail ? (
              <div className="pt-0.5">
                <button
                  type="button"
                  onClick={() => setShowDetail((prev) => !prev)}
                  aria-expanded={showDetail}
                  className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-300 underline decoration-slate-600 underline-offset-2 hover:text-white"
                >
                  {showDetail ? (
                    <ChevronDown className="h-3 w-3" />
                  ) : (
                    <ChevronRight className="h-3 w-3" />
                  )}
                  {showDetail ? "Hide technical detail" : "Technical detail"}
                </button>
                {showDetail ? (
                  <p className="mt-1.5 break-all rounded border border-slate-800 bg-slate-950/80 px-2.5 py-1.5 font-mono text-[11px] text-slate-300">
                    {technicalDetail}
                  </p>
                ) : null}
              </div>
            ) : null}
          </div>
        </div>

        {onRetry ? (
          <button
            type="button"
            disabled={retrying}
            onClick={onRetry}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-100 transition hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${retrying ? "animate-spin motion-reduce:animate-none" : ""}`}
            />
            {retrying ? "Retrying..." : "Retry"}
          </button>
        ) : null}
      </div>
    </div>
  );
}

interface CopyButtonProps {
  value: string;
  label?: string;
  ariaLabel?: string;
  size?: "xs" | "sm";
}

export function CopyButton({
  value,
  label = "Copy",
  ariaLabel,
  size = "xs",
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard API may be blocked in restricted contexts.
    }
  };

  return (
    <button
      type="button"
      onClick={() => void handleCopy()}
      aria-label={ariaLabel ?? `${label} to clipboard`}
      className={`inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 font-mono text-slate-200 transition hover:border-slate-600 hover:bg-slate-800 ${
        size === "sm" ? "px-2.5 py-1 text-xs" : "px-2 py-0.5 text-[11px]"
      }`}
    >
      {copied ? (
        <>
          <Check className="h-3 w-3 text-emerald-400" />
          <span className="text-emerald-300">Copied</span>
        </>
      ) : (
        <>
          <Copy className="h-3 w-3 text-slate-400" />
          <span>{label}</span>
        </>
      )}
    </button>
  );
}

export function SkeletonCards({ count = 2 }: { count?: number }) {
  return (
    <div
      aria-busy="true"
      aria-label="Loading content"
      className="grid gap-3 md:grid-cols-2"
    >
      {Array.from({ length: count }).map((_, idx) => (
        <div
          key={idx}
          className="animate-pulse rounded-lg border border-slate-800 bg-slate-900/60 p-4 motion-reduce:animate-none"
        >
          <div className="flex items-center justify-between gap-3">
            <div className="h-4 w-40 rounded bg-slate-800" />
            <div className="h-7 w-24 rounded bg-slate-800" />
          </div>
          <div className="mt-3 h-3 w-3/4 rounded bg-slate-800/80" />
          <div className="mt-4 space-y-2 rounded-md border border-slate-800/80 bg-slate-950/60 p-3">
            <div className="h-3 w-full rounded bg-slate-800/70" />
            <div className="h-3 w-2/3 rounded bg-slate-800/70" />
          </div>
        </div>
      ))}
    </div>
  );
}

export function SkeletonTableRows({ rows = 4 }: { rows?: number }) {
  return (
    <>
      {Array.from({ length: rows }).map((_, idx) => (
        <tr
          key={idx}
          aria-hidden="true"
          className="animate-pulse motion-reduce:animate-none"
        >
          <td className="px-3 py-3">
            <div className="h-3.5 w-8 rounded bg-slate-800" />
          </td>
          <td className="px-3 py-3">
            <div className="h-3.5 w-36 rounded bg-slate-800" />
            <div className="mt-1.5 h-2.5 w-24 rounded bg-slate-800/70" />
          </td>
          <td className="px-3 py-3">
            <div className="h-5 w-16 rounded bg-slate-800" />
          </td>
          <td className="px-3 py-3">
            <div className="h-3.5 w-28 rounded bg-slate-800" />
          </td>
          <td className="px-3 py-3">
            <div className="h-3.5 w-44 rounded bg-slate-800" />
          </td>
          <td className="px-3 py-3">
            <div className="h-3.5 w-12 rounded bg-slate-800" />
          </td>
        </tr>
      ))}
    </>
  );
}
