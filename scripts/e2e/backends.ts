/**
 * Slice 42 — E2E_L1 backend list parsing and live endpoint probes.
 *
 * Env contract (recorded in MEMORY.md):
 *   E2E_L1                        Comma-separated backend entries. Grammar:
 *                                   cardano-node:<socket|sim>
 *                                   dingo:<socket|sim>
 *                                   gerolamo:<socket|sim>
 *                                   direct:<impl>:<socket|sim>
 *                                   blockfrost-ryo:<url|sim>
 *                                   blockfrost-hosted:<url|sim>
 *                                   blockfrost:<url|sim>
 *                                   offline | sim
 *                                 A `<socket>` may carry `?magic=<n>`; otherwise
 *                                 E2E_L1_NETWORK_MAGIC / NETWORK_MAGIC is used
 *                                 (default 42 for the e2e devnet).
 *                                 When E2E_L1 is unset the harness runs the
 *                                 four-entry simulated matrix (one lifecycle
 *                                 per L1 backend shape) so the hermetic gate is
 *                                 green; set E2E_L1_REQUIRE_LIVE=1 to make an
 *                                 unset list fail with missing_env=E2E_L1.
 *   E2E_L1_NETWORK_MAGIC          Default network magic for live direct probes.
 *   E2E_L1_REQUIRE_LIVE           1/true => an unconfigured E2E_L1 is an error.
 *   BLOCKFROST_PROJECT_ID         Live Blockfrost project id.
 *   BLOCKFROST_PROJECT_FILE       Alternative project id file (whole content).
 *
 * Probes never log keys. Direct live probes run the existing N2C smoke CLI
 * (`src/chain/direct/n2c.ts --smoke`) against the socket; Blockfrost live
 * probes issue GET <url>/api/v0/blocks/latest with the project_id header.
 */
import { readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import type { BackendSpec, ProbeResult } from "./types.ts";

const ROOT = resolve(import.meta.dir, "../..");

export class E2EMatrixConfigError extends Error {
  readonly missingEnv: string | null;
  readonly entry: string | null;

  constructor(message: string, options: { missingEnv?: string; entry?: string } = {}) {
    super(message);
    this.name = "E2EMatrixConfigError";
    this.missingEnv = options.missingEnv ?? null;
    this.entry = options.entry ?? null;
  }
}

function isTrueFlag(value: string | undefined): boolean {
  if (value === undefined) return false;
  return ["1", "true", "TRUE", "yes", "YES", "on", "ON"].includes(value.trim());
}

export function defaultBackendSpecs(): BackendSpec[] {
  return [
    simulatedDirect("cardano-node"),
    simulatedDirect("dingo"),
    simulatedDirect("gerolamo"),
    simulatedBlockfrost("ryo"),
  ];
}

function simulatedDirect(implementation: string): BackendSpec {
  return {
    name: `direct-${implementation}`,
    kind: "direct",
    implementation,
    transport: "simulated",
    target: null,
    networkMagic: null,
    raw: `${implementation}:sim`,
  };
}

function simulatedBlockfrost(implementation: string): BackendSpec {
  return {
    name: `blockfrost-${implementation}`,
    kind: "blockfrost",
    implementation,
    transport: "simulated",
    target: null,
    networkMagic: null,
    raw: `${implementation}:sim`,
  };
}

function parseTransportTarget(target: string | null): { transport: "simulated" | "live"; target: string | null } {
  if (target === null) return { transport: "simulated", target: null };
  const trimmed = target.trim();
  if (trimmed === "" || trimmed === "sim" || trimmed === "simulated" || trimmed === "sim://") {
    return { transport: "simulated", target: null };
  }
  if (trimmed === "sim://simulated") return { transport: "simulated", target: null };
  // Simulated profile with a nominal endpoint marker, e.g. sim://dingo.
  if (trimmed.startsWith("sim://")) return { transport: "simulated", target: trimmed };
  return { transport: "live", target: trimmed };
}

function parseDirectTarget(
  implementation: string,
  rawTarget: string,
  wholeEntry: string,
): BackendSpec {
  const { transport, target } = parseTransportTarget(rawTarget);
  if (transport === "simulated") {
    return {
      name: `direct-${implementation}`,
      kind: "direct",
      implementation,
      transport,
      target,
      networkMagic: null,
      raw: wholeEntry,
    };
  }
  if (target === null) {
    throw new E2EMatrixConfigError(
      `E2E_L1 entry '${wholeEntry}': direct backend needs a node-to-client socket target`,
      { missingEnv: "E2E_L1_DIRECT_SOCKET", entry: wholeEntry },
    );
  }
  const qIndex = target.indexOf("?");
  const socketPath = qIndex >= 0 ? target.slice(0, qIndex) : target;
  const query = qIndex >= 0 ? target.slice(qIndex + 1) : "";
  let networkMagic: number | null = null;
  if (query.length > 0) {
    const params = new URLSearchParams(query);
    const magicText = params.get("magic");
    if (magicText !== null) {
      if (!/^[0-9]+$/.test(magicText)) {
        throw new E2EMatrixConfigError(
          `E2E_L1 entry '${wholeEntry}': magic must be a non-negative integer`,
          { entry: wholeEntry },
        );
      }
      networkMagic = Number(magicText);
    }
  }
  if (socketPath.trim() === "") {
    throw new E2EMatrixConfigError(
      `E2E_L1 entry '${wholeEntry}': empty socket path`,
      { missingEnv: "E2E_L1_DIRECT_SOCKET", entry: wholeEntry },
    );
  }
  return {
    name: `direct-${implementation}`,
    kind: "direct",
    implementation,
    transport: "live",
    target: socketPath,
    networkMagic,
    raw: wholeEntry,
  };
}

function parseBlockfrostTarget(
  implementation: string,
  rawTarget: string,
  wholeEntry: string,
): BackendSpec {
  const { transport, target } = parseTransportTarget(rawTarget);
  if (transport === "live" && (target === null || target.trim() === "")) {
    throw new E2EMatrixConfigError(
      `E2E_L1 entry '${wholeEntry}': blockfrost backend needs a base URL target`,
      { missingEnv: "E2E_L1_BLOCKFROST_URL", entry: wholeEntry },
    );
  }
  return {
    name: `blockfrost-${implementation}`,
    kind: "blockfrost",
    implementation,
    transport,
    target,
    networkMagic: null,
    raw: wholeEntry,
  };
}

export function parseBackendEntry(entryRaw: string): BackendSpec {
  const entry = entryRaw.trim();
  if (entry === "") {
    throw new E2EMatrixConfigError("empty E2E_L1 entry", { entry });
  }
  const lower = entry.toLowerCase();
  if (lower === "offline" || lower === "sim" || lower === "simulated") {
    return {
      name: "offline",
      kind: "offline",
      implementation: "offline",
      transport: "simulated",
      target: null,
      networkMagic: null,
      raw: entry,
    };
  }
  // direct:<impl>:<target>
  if (lower.startsWith("direct:")) {
    const rest = entry.slice("direct:".length);
    const colon = rest.indexOf(":");
    if (colon < 0) {
      const impl = rest.trim().toLowerCase();
      if (!["cardano-node", "dingo", "gerolamo"].includes(impl)) {
        throw new E2EMatrixConfigError(
          `E2E_L1 entry '${entry}': direct expects cardano-node|dingo|gerolamo`,
          { entry },
        );
      }
      return parseDirectTarget(impl, "sim", entry);
    }
    const impl = rest.slice(0, colon).trim().toLowerCase();
    const target = rest.slice(colon + 1);
    if (!["cardano-node", "dingo", "gerolamo"].includes(impl)) {
      throw new E2EMatrixConfigError(
        `E2E_L1 entry '${entry}': direct expects cardano-node|dingo|gerolamo`,
        { entry },
      );
    }
    return parseDirectTarget(impl, target, entry);
  }
  // <impl>:<target> where impl is one of the direct/blockfrost names.
  const colon = entry.indexOf(":");
  const head = (colon >= 0 ? entry.slice(0, colon) : entry).trim().toLowerCase();
  const rest = colon >= 0 ? entry.slice(colon + 1) : "sim";
  if (
    head === "cardano-node" ||
    head === "dingo" ||
    head === "gerolamo" ||
    head === "direct-cardano-node" ||
    head === "direct-dingo" ||
    head === "direct-gerolamo"
  ) {
    return parseDirectTarget(head.replace("direct-", ""), rest, entry);
  }
  if (head === "blockfrost-ryo" || head === "ryo" || head === "ryo-blockfrost") {
    return parseBlockfrostTarget("ryo", rest, entry);
  }
  if (head === "blockfrost-hosted" || head === "hosted" || head === "blockfrost") {
    return parseBlockfrostTarget("hosted", rest, entry);
  }
  if (head === "direct") {
    // `direct:<impl>` with no third segment already handled above; reachable only
    // when the entry has no colon-separated target.
    return parseDirectTarget("cardano-node", rest, entry);
  }
  throw new E2EMatrixConfigError(
    `E2E_L1 entry '${entry}': unknown backend kind '${head}'`,
    { entry },
  );
}

export function resolveBackendSpecsFromEnv(
  env: Readonly<Record<string, string | undefined>>,
  options: { requireLive?: boolean } = {},
): BackendSpec[] {
  const rawList = env.E2E_L1?.trim() ?? "";
  const requireLive = options.requireLive ?? isTrueFlag(env.E2E_L1_REQUIRE_LIVE);
  if (rawList === "") {
    if (requireLive) {
      throw new E2EMatrixConfigError(
        "E2E_L1 is unset and E2E_L1_REQUIRE_LIVE=1 (no L1 backend configured)",
        { missingEnv: "E2E_L1" },
      );
    }
    return defaultBackendSpecs();
  }
  const entries = rawList
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  if (entries.length === 0) {
    if (requireLive) {
      throw new E2EMatrixConfigError(
        "E2E_L1 is empty and E2E_L1_REQUIRE_LIVE=1 (no L1 backend configured)",
        { missingEnv: "E2E_L1" },
      );
    }
    return defaultBackendSpecs();
  }
  const specs: BackendSpec[] = [];
  const names = new Set<string>();
  for (const entry of entries) {
    const spec = parseBackendEntry(entry);
    let name = spec.name;
    if (names.has(name)) {
      let suffix = 2;
      while (names.has(`${spec.name}-${suffix}`)) suffix += 1;
      name = `${spec.name}-${suffix}`;
    }
    names.add(name);
    specs.push(name === spec.name ? spec : { ...spec, name });
  }
  return specs;
}

function resolveNetworkMagic(
  spec: BackendSpec,
  env: Readonly<Record<string, string | undefined>>,
): { ok: true; magic: number } | { ok: false; missingEnv: string; detail: string } {
  if (spec.networkMagic !== null) return { ok: true, magic: spec.networkMagic };
  const raw = env.E2E_L1_NETWORK_MAGIC ?? env.NETWORK_MAGIC;
  if (raw === undefined || raw.trim() === "") {
    // Default devnet magic used by the e2e cardano-node devnet (see MEMORY.md).
    return { ok: true, magic: 42 };
  }
  if (!/^[0-9]+$/.test(raw.trim())) {
    return {
      ok: false,
      missingEnv: "E2E_L1_NETWORK_MAGIC",
      detail: `network magic must be an integer, got '${raw.trim()}'`,
    };
  }
  return { ok: true, magic: Number(raw.trim()) };
}

function isUnexposedErrno(error: unknown, code: string): boolean {
  return typeof error === "object" && error !== null && (error as { code?: unknown }).code === code;
}

function normalizedBlockfrostBase(baseUrl: string): string {
  const trimmed = baseUrl.replace(/\/+$/, "");
  if (trimmed.endsWith("/api/v0")) return trimmed;
  return `${trimmed}/api/v0`;
}

function readProjectId(env: Readonly<Record<string, string | undefined>>): { ok: true; projectId: string } | { ok: false; missingEnv: string; detail: string } {
  const direct = env.BLOCKFROST_PROJECT_ID?.trim() ?? "";
  if (direct !== "") {
    return { ok: true, projectId: direct };
  }
  const file = env.BLOCKFROST_PROJECT_FILE?.trim() ?? "";
  if (file === "") {
    return {
      ok: false,
      missingEnv: "BLOCKFROST_PROJECT_ID",
      detail: "live blockfrost backend requires BLOCKFROST_PROJECT_ID or BLOCKFROST_PROJECT_FILE",
    };
  }
  try {
    const text = readFileSync(file, "utf8").trim();
    if (text === "") {
      return {
        ok: false,
        missingEnv: "BLOCKFROST_PROJECT_ID",
        detail: `BLOCKFROST_PROJECT_FILE '${file}' is empty`,
      };
    }
    return { ok: true, projectId: text };
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    return {
      ok: false,
      missingEnv: "BLOCKFROST_PROJECT_FILE",
      detail: `cannot read BLOCKFROST_PROJECT_FILE '${file}': ${reason}`,
    };
  }
}

function probeSimulated(spec: BackendSpec): ProbeResult {
  return {
    mode: "simulated",
    ok: true,
    detail:
      spec.kind === "offline"
        ? "in-process offline L1 chain"
        : `in-process L1 chain model for ${spec.name} (no external endpoint configured)`,
  };
}

function probeLiveDirect(spec: BackendSpec, env: Readonly<Record<string, string | undefined>>): ProbeResult {
  if (spec.target === null || spec.target.trim() === "") {
    return {
      mode: "live",
      ok: false,
      missingEnv: "E2E_L1_DIRECT_SOCKET",
      detail: "direct backend requires a node-to-client socket target",
    };
  }
  const socketPath = spec.target;
  const magicResult = resolveNetworkMagic(spec, env);
  if (!magicResult.ok) {
    return { mode: "live", ok: false, missingEnv: magicResult.missingEnv, detail: magicResult.detail };
  }
  try {
    const stat = statSync(socketPath);
    if (!stat.isSocket()) {
      return { mode: "live", ok: false, detail: `target '${socketPath}' is not a Unix socket` };
    }
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    return { mode: "live", ok: false, detail: `socket not reachable '${socketPath}': ${reason}` };
  }
  // Reuse the slice-39 N2C smoke CLI so live probes test a real handshake.
  const n2cPath = join(ROOT, "src", "chain", "direct", "n2c.ts");
  const spawned = Bun.spawnSync({
    cmd: [
      "bun",
      n2cPath,
      "--smoke",
      "--socket",
      socketPath,
      "--magic",
      String(magicResult.magic),
      "--node",
      spec.implementation,
      "--timeout-ms",
      "5000",
    ],
    cwd: ROOT,
    stdout: "pipe",
    stderr: "pipe",
    timeout: 15_000,
  });
  const outputText = `${new TextDecoder().decode(spawned.stdout)}\n${new TextDecoder().decode(spawned.stderr)}`;
  if (spawned.exitCode !== 0) {
    const tail = outputText
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line.length > 0)
      .slice(-3)
      .join(" | ");
    return {
      mode: "live",
      ok: false,
      detail: `n2c smoke failed on '${socketPath}' (magic ${magicResult.magic}, exit ${spawned.exitCode}): ${tail}`,
    };
  }
  const okLine = outputText
    .split("\n")
    .map((line) => line.trim())
    .find((line) => line.startsWith("event=n2c_smoke") && line.includes("skip=false") && line.includes("ok=true"));
  return {
    mode: "live",
    ok: true,
    detail: okLine ?? `n2c handshake ok (magic ${magicResult.magic})`,
  };
}

async function probeLiveBlockfrost(spec: BackendSpec, env: Readonly<Record<string, string | undefined>>): Promise<ProbeResult> {
  if (spec.target === null || spec.target.trim() === "") {
    return {
      mode: "live",
      ok: false,
      missingEnv: "E2E_L1_BLOCKFROST_URL",
      detail: "blockfrost backend requires a base URL target",
    };
  }
  const project = readProjectId(env);
  if (!project.ok) {
    return { mode: "live", ok: false, missingEnv: project.missingEnv, detail: project.detail };
  }
  const base = normalizedBlockfrostBase(spec.target.trim());
  const url = `${base}/blocks/latest`;
  try {
    const response = await fetch(url, {
      headers: { project_id: project.projectId, accept: "application/json" },
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) {
      const body = (await response.text()).trim().slice(0, 160);
      return {
        mode: "live",
        ok: false,
        detail: `blockfrost probe HTTP ${response.status} at ${base}/blocks/latest${body ? `: ${body}` : ""}`,
      };
    }
    let tipText = "tip ok";
    try {
      const parsed = (await response.json()) as { hash?: unknown; height?: unknown; slot?: unknown };
      const parts: string[] = [];
      if (typeof parsed.hash === "string") parts.push(`hash=${parsed.hash.slice(0, 16)}`);
      if (typeof parsed.height === "number") parts.push(`height=${parsed.height}`);
      if (typeof parsed.slot === "number") parts.push(`slot=${parsed.slot}`);
      if (parts.length > 0) tipText = parts.join(" ");
    } catch {
      // body may be non-JSON on some compatible APIs; HTTP 2xx is enough.
    }
    return { mode: "live", ok: true, detail: `blockfrost probe ok at ${base}/blocks/latest (${tipText})` };
  } catch (error) {
    if (isUnexposedErrno(error, "TimeoutError") || (error instanceof Error && error.name === "TimeoutError")) {
      return { mode: "live", ok: false, detail: `blockfrost probe timed out at ${url}` };
    }
    const reason = error instanceof Error ? error.message : String(error);
    return { mode: "live", ok: false, detail: `blockfrost probe failed at ${url}: ${reason}` };
  }
}

export async function probeBackend(
  spec: BackendSpec,
  env: Readonly<Record<string, string | undefined>>,
): Promise<ProbeResult> {
  if (spec.transport === "simulated") return probeSimulated(spec);
  if (spec.kind === "direct") return probeLiveDirect(spec, env);
  if (spec.kind === "blockfrost") return probeLiveBlockfrost(spec, env);
  return probeSimulated(spec);
}

export function targetDisplay(spec: BackendSpec): string {
  if (spec.target !== null) return spec.target;
  return spec.transport === "simulated" ? `simulated://${spec.implementation}` : "(unset)";
}

export function reportMode(backends: readonly BackendSpec[]): "simulated" | "live" | "mixed" {
  const hasLive = backends.some((b) => b.transport === "live");
  const hasSim = backends.some((b) => b.transport === "simulated");
  if (hasLive && hasSim) return "mixed";
  return hasLive ? "live" : "simulated";
}


