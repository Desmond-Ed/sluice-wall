export interface CommandCenterTab {
  id: "hitl-queue" | "attack-sim" | "pinned-tools" | "policy-editor" | "audit-ledger";
  label: string;
  summary: string;
}

export const COMMAND_CENTER_TABS: readonly CommandCenterTab[] = [
  {
    id: "hitl-queue",
    label: "Live HITL Queue",
    summary: "Approve or deny pending HOLD_FOR_APPROVAL tool calls bound to SHA-256 digests.",
  },
  {
    id: "attack-sim",
    label: "Attack Simulator",
    summary: "Run deterministic RT-01 through RT-05 adversarial probes against /mcp/demo.",
  },
  {
    id: "pinned-tools",
    label: "Pinned Tools",
    summary: "Inspect SHA-256 schema pins, rug-pull drift diffs, and quarantine status.",
  },
  {
    id: "policy-editor",
    label: "Policy Editor",
    summary: "Edit declarative ALLOW, BLOCK, and HOLD_FOR_APPROVAL policy bundles.",
  },
  {
    id: "audit-ledger",
    label: "Audit Ledger",
    summary: "Verify the tamper-evident SHA-256 audit chain and export eval JSONL traces.",
  },
] as const;
