#!/usr/bin/env bun
/**
 * Slice 42 — `bun run e2e:l1-matrix`.
 *
 * Runs one full two-node Head lifecycle per configured L1 backend (or the
 * default four-entry simulated matrix when E2E_L1 is unset), probes live
 * endpoints, writes docs/reports/e2e-l1-matrix.json, and exits non-zero on any
 * failure. Every transition is a machine-readable `event=e2e_*` line.
 */
import { join, resolve } from "node:path";
import { loadCRS, type CRS } from "../../src/accumulator/crs.ts";
import {
  E2EMatrixConfigError,
  defaultBackendSpecs,
  probeBackend,
  reportMode,
  resolveBackendSpecsFromEnv,
  targetDisplay,
} from "./backends.ts";
import { runTwoNodeLifecycle } from "./lifecycle.ts";
import { writeMatrixReport, type ReportPaths } from "./report.ts";
import type { BackendReport, BackendSpec, MatrixReport, MatrixRunOptions } from "./types.ts";

const ROOT = resolve(import.meta.dir, "../..");
const DEFAULT_REPORT_DIR = join(ROOT, "docs", "reports");

function isTrue(value: string | undefined): boolean {
  if (value === undefined) return false;
  return ["1", "true", "TRUE", "yes", "YES", "on", "ON"].includes(value.trim());
}

function errorText(error: unknown): string {
  if (error instanceof Error) return `${error.name}: ${error.message}`;
  return String(error);
}

export interface MatrixOutcome {
  readonly report: MatrixReport;
  readonly ok: boolean;
  readonly paths: ReportPaths;
}

function emptyReport(generatedAt: string, backends: readonly BackendReport[]): MatrixReport {
  const okBackends = backends.filter((b) => b.ok).length;
  const finalizedBackends = backends.filter((b) => b.lifecycle?.headIsFinalized === true).length;
  return {
    schema: "hydra-ts/e2e-l1-matrix/1",
    protocolVersion: "2.5.0",
    generatedAt,
    mode: "simulated",
    backends,
    summary: {
      backends: backends.length,
      okBackends,
      finalizedBackends,
      ok: backends.length > 0 && okBackends === backends.length && finalizedBackends === backends.length,
    },
  };
}

export async function runMatrix(options: MatrixRunOptions): Promise<MatrixOutcome> {
  const env = options.env;
  const log = options.log;
  const generatedAt = new Date().toISOString();
  let specs: BackendSpec[];
  try {
    specs = resolveBackendSpecsFromEnv(env, { requireLive: options.requireLive });
  } catch (error) {
    if (error instanceof E2EMatrixConfigError) {
      log(
        `event=e2e_matrix missing_env=${error.missingEnv ?? "none"} entry=${error.entry ?? "-"} reason="${error.message.replace(/"/g, "'")}" ok=false`,
      );
      const report = emptyReport(generatedAt, []);
      const paths = writeMatrixReport(report, options.reportDir, log);
      log(`event=e2e_matrix_result backends=0 ok=false path=${paths.jsonPath}`);
      return { report, ok: false, paths };
    }
    throw error;
  }

  let crsProfile: CRS | undefined;
  const backends: BackendReport[] = [];
  for (const spec of specs) {
    log(
      `event=e2e_backend_begin backend=${spec.name} kind=${spec.kind} implementation=${spec.implementation} transport=${spec.transport} target="${targetDisplay(spec).replace(/"/g, "'")}" ok=true`,
    );
    const probe = await probeBackend(spec, env);
    log(
      `event=e2e_probe backend=${spec.name} mode=${probe.mode} ok=${probe.ok ? "true" : "false"} detail="${probe.detail.replace(/"/g, "'")}"`,
    );
    if (probe.missingEnv !== undefined) {
      log(`event=e2e_missing_env backend=${spec.name} missing_env=${probe.missingEnv} ok=false`);
    }
    let lifecycle = null;
    let error: string | null = null;
    if (probe.ok) {
      try {
        if (crsProfile === undefined) crsProfile = loadCRS();
        lifecycle = runTwoNodeLifecycle({
          backend: spec,
          crsProfile,
          log,
        });
      } catch (caught) {
        error = errorText(caught);
        log(`event=e2e_backend_error backend=${spec.name} reason="${error.replace(/"/g, "'")}" ok=false`);
      }
    } else {
      error = probe.missingEnv !== undefined ? `missing_env=${probe.missingEnv}: ${probe.detail}` : probe.detail;
    }
    const ok = probe.ok && lifecycle !== null && lifecycle.headIsFinalized;
    backends.push({
      name: spec.name,
      kind: spec.kind,
      implementation: spec.implementation,
      transport: spec.transport,
      target: targetDisplay(spec),
      networkMagic: spec.networkMagic,
      probe,
      lifecycle,
      ok,
      error,
    });
  }
  const okBackends = backends.filter((b) => b.ok).length;
  const finalizedBackends = backends.filter((b) => b.lifecycle?.headIsFinalized === true).length;
  const allOk =
    backends.length > 0 &&
    okBackends === backends.length &&
    finalizedBackends === backends.length &&
    backends.every((b) => b.lifecycle !== null && b.lifecycle.finalized);
  const report: MatrixReport = {
    schema: "hydra-ts/e2e-l1-matrix/1",
    protocolVersion: "2.5.0",
    generatedAt,
    mode: reportMode(specs),
    backends,
    summary: {
      backends: backends.length,
      okBackends,
      finalizedBackends,
      ok: allOk,
    },
  };
  const paths = writeMatrixReport(report, options.reportDir, log);
  log(
    `event=e2e_matrix_result backends=${backends.length} ok_backends=${okBackends} finalized=${finalizedBackends} ok=${allOk ? "true" : "false"} path=${paths.jsonPath}`,
  );
  return { report, ok: allOk, paths };
}

export const HELP_TEXT = `Usage: bun scripts/e2e/l1-matrix.ts [--report-dir DIR] [--help]

Environment:
  E2E_L1                 Comma-separated backend list (direct sockets / Blockfrost URLs / sim).
                         Unset => default simulated four-backend matrix.
  E2E_L1_REQUIRE_LIVE    "1" => unset E2E_L1 fails with missing_env=E2E_L1.
  E2E_L1_NETWORK_MAGIC   Network magic for live direct probes (default 42).
  BLOCKFROST_PROJECT_ID  Live Blockfrost project id (or BLOCKFROST_PROJECT_FILE).
  E2E_REPORT_DIR         Override report directory (default docs/reports).
`;

async function main(): Promise<number> {
  const argv = process.argv.slice(2);
  let reportDir = process.env.E2E_REPORT_DIR?.trim() || DEFAULT_REPORT_DIR;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      process.stdout.write(HELP_TEXT);
      return 0;
    }
    if (arg === "--report-dir") {
      const value = argv[i + 1];
      if (value === undefined) {
        process.stderr.write(`event=e2e_matrix missing_env=E2E_REPORT_DIR reason="--report-dir requires a value" ok=false\n`);
        return 2;
      }
      reportDir = resolve(value);
      i += 1;
      continue;
    }
    process.stderr.write(`event=e2e_matrix invalid_arg=${arg} ok=false\n`);
    return 2;
  }
  const env = process.env as Record<string, string | undefined>;
  const outcome = await runMatrix({
    reportDir,
    log: (line) => {
      // Machine-readable lines only; one event per write.
      process.stdout.write(`${line}\n`);
    },
    env,
    requireLive: isTrue(env.E2E_L1_REQUIRE_LIVE),
  });
  return outcome.ok ? 0 : 1;
}

if (import.meta.main) {
  const code = await main();
  process.exit(code);
}
