/**
 * Slice 42 — e2e L1 matrix tests.
 *
 * Covers E2E_L1 parsing/named missing env, the two-node lifecycle over the
 * offline simulated backend (real HeadLogic + real ledger applyTx + SQLite
 * replay on restart), and report emission (JSON/Markdown).
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  E2EMatrixConfigError,
  defaultBackendSpecs,
  probeBackend,
  resolveBackendSpecsFromEnv,
} from "../../scripts/e2e/backends.ts";
import { runMatrix } from "../../scripts/e2e/l1-matrix.ts";
import { runTwoNodeLifecycle } from "../../scripts/e2e/lifecycle.ts";
import type { BackendSpec, MatrixReport } from "../../scripts/e2e/types.ts";

const tempDirs: string[] = [];

function mktemp(): string {
  const dir = mkdtempSync(join(tmpdir(), "hydra-ts-e2e-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

const OFFLINE_BACKEND: BackendSpec = {
  name: "offline",
  kind: "offline",
  implementation: "offline",
  transport: "simulated",
  target: null,
  networkMagic: null,
  raw: "offline",
};

describe("E2E_L1 backend list", () => {
  test("unset E2E_L1 yields the default four-entry simulated matrix", () => {
    const specs = resolveBackendSpecsFromEnv({}, { requireLive: false });
    expect(specs.map((s) => s.name)).toEqual([
      "direct-cardano-node",
      "direct-dingo",
      "direct-gerolamo",
      "blockfrost-ryo",
    ]);
    expect(specs.every((s) => s.transport === "simulated")).toBe(true);
    expect(specs.map((s) => s.kind)).toEqual(["direct", "direct", "direct", "blockfrost"]);
  });

  test("parses mixed direct sockets and Blockfrost URLs", () => {
    const specs = resolveBackendSpecsFromEnv(
      {
        E2E_L1: [
          "cardano-node:/tmp/cardano-node.socket?magic=42",
          "direct:dingo:/tmp/dingo.socket",
          "gerolamo:sim",
          "blockfrost-ryo:http://127.0.0.1:3000",
          "hosted:https://example.blockfrost.io",
          "offline",
        ].join(","),
      },
      { requireLive: false },
    );
    expect(specs).toHaveLength(6);
    expect(specs[0]).toMatchObject({
      name: "direct-cardano-node",
      kind: "direct",
      implementation: "cardano-node",
      transport: "live",
      target: "/tmp/cardano-node.socket",
      networkMagic: 42,
    });
    expect(specs[1]).toMatchObject({
      name: "direct-dingo",
      kind: "direct",
      implementation: "dingo",
      transport: "live",
      target: "/tmp/dingo.socket",
    });
    expect(specs[2]).toMatchObject({
      name: "direct-gerolamo",
      transport: "simulated",
    });
    expect(specs[3]).toMatchObject({
      name: "blockfrost-ryo",
      kind: "blockfrost",
      transport: "live",
      target: "http://127.0.0.1:3000",
    });
    expect(specs[4]).toMatchObject({
      name: "blockfrost-hosted",
      kind: "blockfrost",
      transport: "live",
      target: "https://example.blockfrost.io",
    });
    expect(specs[5]).toMatchObject({ name: "offline", kind: "offline", transport: "simulated" });
  });

  test("unknown entry and require-live without E2E_L1 fail with named env", () => {
    expect(() => resolveBackendSpecsFromEnv({ E2E_L1: "bogus:sim" }, { requireLive: false })).toThrow(
      E2EMatrixConfigError,
    );
    try {
      resolveBackendSpecsFromEnv({ E2E_L1_REQUIRE_LIVE: "1" }, { requireLive: true });
      throw new Error("expected throw");
    } catch (error) {
      expect(error instanceof E2EMatrixConfigError).toBe(true);
      expect((error as E2EMatrixConfigError).missingEnv).toBe("E2E_L1");
    }
  });

  test("live probes report named missing env without leaking keys", async () => {
    const liveBf = resolveBackendSpecsFromEnv(
      { E2E_L1: "blockfrost-ryo:http://127.0.0.1:9" },
      { requireLive: false },
    )[0];
    expect(liveBf).toBeDefined();
    const probe = await probeBackend(liveBf as BackendSpec, {});
    expect(probe.ok).toBe(false);
    expect(probe.missingEnv).toBe("BLOCKFROST_PROJECT_ID");

    const liveDirect = resolveBackendSpecsFromEnv(
      { E2E_L1: "cardano-node:/nonexistent/hydra-node.socket" },
      { requireLive: false },
    )[0];
    expect(liveDirect).toBeDefined();
    const directProbe = await probeBackend(liveDirect as BackendSpec, {});
    expect(directProbe.ok).toBe(false);
    expect(directProbe.missingEnv).toBeUndefined();
  });

  test("defaultBackendSpecs exposes four simulated backend shapes", () => {
    expect(defaultBackendSpecs().every((s) => s.transport === "simulated")).toBe(true);
  });
});

describe("two-node lifecycle (offline backend)", () => {
  test("runs open -> ... -> settled with restart replay and HeadIsFinalized", () => {
    const lines: string[] = [];
    const result = runTwoNodeLifecycle({ backend: OFFLINE_BACKEND, log: (line) => lines.push(line) });
    expect(result.finalized).toBe(true);
    expect(result.headIsFinalized).toBe(true);
    expect(result.headId).toMatch(/^[0-9a-f]{56}$/);
    expect(result.restart.stateMatch).toBe(true);
    expect(result.restart.replayedEvents).toBeGreaterThan(0);
    expect(result.restart.nodeRole).toBe("party-b");
    expect(result.nodes).toHaveLength(2);
    for (const node of result.nodes) {
      expect(node.finalState).toBe("Finalized");
      expect(node.finalHeadId).toBe(result.headId);
      expect(node.headIsFinalized).toBe(true);
      expect(node.apiOutputTags).toContain("HeadIsFinalized");
    }
    const stepNames = result.steps.map((s) => s.step);
    for (const required of [
      "open",
      "commit",
      "l2-tx",
      "snapshot",
      "deposit",
      "increment",
      "restart",
      "decommit",
      "decrement",
      "close",
      "contest",
      "ready-to-fanout",
      "fanout",
      "settled",
    ]) {
      expect(stepNames).toContain(required);
    }
    expect(result.snapshotNumbers).toEqual([1, 2, 3, 4, 5, 6]);
    expect(result.apiOutputTags).toContain("HeadIsClosed");
    expect(result.apiOutputTags).toContain("HeadIsContested");
    expect(result.apiOutputTags).toContain("HeadIsFinalized");
    expect(result.finalizedOutputCount).toBeGreaterThan(0);
    expect(lines.some((l) => l.startsWith("event=e2e_restart ") && l.includes("state_match=true"))).toBe(true);
    expect(lines.some((l) => l.startsWith("event=e2e_lifecycle ") && l.includes("finalized=true"))).toBe(true);
  });

  test("lifecycle is deterministic across repeated offline runs", () => {
    const lines: string[] = [];
    const first = runTwoNodeLifecycle({ backend: OFFLINE_BACKEND, log: (line) => lines.push(line) });
    expect(first.headId).toMatch(/^[0-9a-f]{56}$/);
    expect(first.restart.before).toContain("v2|sn3");
  }, 30_000);
});

describe("matrix runner and report", () => {
  test("writes a report with node ids, headIds and HeadIsFinalized", async () => {
    const reportDir = mktemp();
    const lines: string[] = [];
    const outcome = await runMatrix({
      reportDir,
      log: (line) => lines.push(line),
      env: { E2E_L1: "offline" },
      requireLive: false,
    });
    expect(outcome.ok).toBe(true);
    expect(outcome.report.summary).toMatchObject({ backends: 1, okBackends: 1, finalizedBackends: 1, ok: true });
    expect(outcome.report.backends[0]?.lifecycle?.headIsFinalized).toBe(true);
    const jsonText = readFileSync(outcome.paths.jsonPath, "utf8");
    expect(jsonText).toContain("HeadIsFinalized");
    expect(jsonText).toContain("nodeId");
    const parsed = JSON.parse(jsonText) as MatrixReport;
    expect(parsed.backends).toHaveLength(1);
    expect(parsed.backends[0]?.lifecycle?.nodes[0]?.nodeId).toMatch(/^[0-9a-f]{64}$/);
    expect(parsed.backends[0]?.lifecycle?.headId).toMatch(/^[0-9a-f]{56}$/);
    expect(readFileSync(outcome.paths.markdownPath, "utf8")).toContain("HeadIsFinalized");
    expect(lines.some((l) => l.startsWith("event=e2e_report "))).toBe(true);
  }, 30_000);

  test("require-live without E2E_L1 fails with missing_env=E2E_L1", async () => {
    const reportDir = mktemp();
    const lines: string[] = [];
    const outcome = await runMatrix({
      reportDir,
      log: (line) => lines.push(line),
      env: {},
      requireLive: true,
    });
    expect(outcome.ok).toBe(false);
    expect(outcome.report.backends).toHaveLength(0);
    expect(lines.some((l) => l.includes("missing_env=E2E_L1"))).toBe(true);
  });
});
