#!/usr/bin/env node
import { createStdioBridge, parseBridgeArgs } from "./bridge.js";
import type { BridgeConfig } from "./bridge.js";

async function main(): Promise<void> {
  let config: BridgeConfig;
  try {
    config = parseBridgeArgs(process.argv.slice(2), process.env);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`[sluice-wall-bridge] ${message}\n`);
    process.exitCode = 1;
    return;
  }

  const bridge = createStdioBridge({
    stdin: process.stdin,
    stdout: process.stdout,
    stderr: process.stderr,
    config,
  });

  const onSignal = (): void => {
    bridge.close();
  };

  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  try {
    await bridge.done;
  } finally {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
  }
}

void main();
