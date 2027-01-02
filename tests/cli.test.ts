/**
 * Slice 28 — CLI/config parity acceptance suite.
 *
 * Covers:
 *  1. every SPEC flag is in FLAG_DEFINITIONS and accepted with the correct type
 *     by parseCliTokens/parseCli; invalid values reject with named errors
 *     (OptionsError codes + Haskell InvalidOptions constructors);
 *  2. `src/index.ts --help` exits 0 and lists all 39 flags; `--version` prints
 *     hydra-ts + protocol 2.5.0;
 *  3. hydra-node ConfigSpec behaviour ported: YAML loading, unknown keys, peer
 *     entries with co-located keys, relative path resolution, self filtering,
 *     CLI-over-YAML overrides (lists append, backend replacement, offline seed
 *     preservation), renderConfig (/config) shape;
 *  4. key files (Hydra + Cardano normal/extended text envelopes) and protocol
 *     parameters load the same way hydra-node does; duplicate signing peers fail;
 *  5. CLI run smoke (help/version/catalogue/gen-hydra-key/run config ready).
 *
 * Upstream provenance: cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0) files read from the pinned local checkout scratch/hydra-src
 * because the slice research URLs again carried a trailing backtick (HTTP 404):
 * Hydra/Options.hs, Hydra/Config.hs, Hydra/Node/RunConfig.hs, Hydra/Network/Types.hs,
 * Hydra/NetworkVersions.hs, Hydra/Node/Util.hs, Hydra/Tx/{ContestationPeriod,
 * DepositPeriod,HeadId}.hs, test/Hydra/ConfigSpec.hs, docs/docs/configuration.md.
 */
import { describe, expect, test } from "bun:test";
import { blake2b_224, deriveEd25519PublicKey_sync, extendedToPublic } from "@harmoniclabs/crypto";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  FLAG_DEFINITIONS,
  InvalidOptionsError,
  KeyLoadError,
  OptionsError,
  applyRunOptionsOverrides,
  readCardanoKeyFile,
  defaultBlockfrostOptions,
  defaultCardanoChainConfig,
  defaultDirectOptions,
  defaultRunOptions,
  emptyChainOverrides,
  emptyOverrides,
  loadLedgerEnv,
  loadNodeKeys,
  loadProtocolParameters,
  parseCliTokens,
  parseRunConfig,
  runConfigOrThrow,
  parseNetworkTxIds,
  type CardanoChainConfig,
  type ChainBackendOptions,
  type ChainConfig,
  type OfflineChainConfig,
  type RunOptions,
  type RunOptionsOverrides,
} from "../src/config/options";
import {
  ConfigYamlError,
  isSelfAddress,
  loadConfig,
  loadConfigWithOverrides,
  renderConfig,
  resolvePaths,
} from "../src/config/configYaml";
import { parseCli, helpText, versionText } from "../src/cli";
import {
  bytesToHex,
  deriveParty,
  deriveVerificationKey,
  generateSigningKey,
  HydraSigningKey,
  type HydraVerificationKey,
} from "../src/crypto/hydraKeys";
import { LedgerParamsError } from "../src/ledger/params";

const ROOT = join(import.meta.dir, "..");
const ZERO_TXID = "0".repeat(64);
const PREVIEW_TXIDS = [
  "f968e0ee280fe2fdcc53de74aa157f22279618dd2cc81acf77813a14350c3039",
  "65041c065c296230848a380ff75bb3be87794e72e27fe54ca037518f585a2e3a",
];
const SPEC_FLAGS = [
  "--listen",
  "--advertise",
  "--peer",
  "--node-id",
  "--api-host",
  "--api-port",
  "--hydra-signing-key",
  "--hydra-verification-key",
  "--cardano-signing-key",
  "--cardano-verification-key",
  "--ledger-protocol-parameters",
  "--ledger-genesis",
  "--hydra-scripts-tx-id",
  "--hydra-script-catalogue",
  "--contestation-period",
  "--deposit-period",
  "--deposit-activation",
  "--persistence-dir",
  "--persistence-rotate-after",
  "--network",
  "--testnet-magic",
  "--mainnet",
  "--node-socket",
  "--blockfrost",
  "--blockfrost-url",
  "--use-system-etcd",
  "--monitoring-host",
  "--monitoring-port",
  "--tls-cert",
  "--tls-key",
  "--api-transaction-timeout",
  "--unsynced-period",
  "--start-chain-from",
  "--initial-utxo",
  "--offline-head-seed",
  "--output-file",
  "--config",
  "--quiet",
  "--version",
] as const;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function expectErrorCode<E extends { code?: string }>(
  fn: () => unknown,
  code: string,
  ctor: new (...args: never[]) => E,
): E {
  let caught: unknown;
  try {
    fn();
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(ctor);
  expect((caught as E).code).toBe(code);
  return caught as E;
}

function expectInvalidOptions(fn: () => unknown, code: string): InvalidOptionsError {
  return expectErrorCode(fn, code, InvalidOptionsError as unknown as new (...args: never[]) => InvalidOptionsError);
}

function runFrom(args: string[]): Extract<ReturnType<typeof parseCli>, { kind: "run" }> {
  const outcome = parseCli(args);
  if (outcome.kind !== "run") throw new Error(`expected run outcome, got ${outcome.kind}`);
  return outcome;
}

function withYaml<T>(content: string, fn: (path: string, dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "hydra-ts-cli-"));
  try {
    const path = join(dir, "config.yaml");
    writeFileSync(path, content);
    return fn(path, dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function withTempDir<T>(fn: (dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "hydra-ts-cli-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function cardanoOpts(chain: Partial<CardanoChainConfig> = {}, top: Partial<RunOptions> = {}): RunOptions {
  return {
    ...defaultRunOptions,
    ...top,
    chainConfig: {
      ...defaultCardanoChainConfig,
      hydraScriptsTxId: [ZERO_TXID],
      ...chain,
    },
  };
}

function offlineOpts(chain: Partial<OfflineChainConfig> = {}, top: Partial<RunOptions> = {}): RunOptions {
  return {
    ...defaultRunOptions,
    ...top,
    chainConfig: {
      kind: "offline",
      offlineHeadSeed: "0001",
      initialUTxOFile: "utxo.json",
      ledgerGenesisFile: null,
      ...chain,
    },
  };
}

function cliArgsFor(base: string[]): string[] {
  return base;
}

function writeCardanoEnvelope(
  path: string,
  type: string,
  rawBytes: Uint8Array,
): void {
  const hex = bytesToHex(rawBytes);
  const header =
    rawBytes.length < 256 ? `58${rawBytes.length.toString(16).padStart(2, "0")}` : "5901" + rawBytes.length.toString(16).padStart(4, "0");
  writeFileSync(
    path,
    JSON.stringify({ type, description: "", cborHex: header + hex }, null, 2),
  );
}

function protocolParamsJson(): string {
  const v3 = (JSON.parse(
    readFileSync(join(ROOT, "contracts", "genesis", "protocol-parameters-dijkstra.json"), "utf8"),
  ) as { plutusV3CostModel: number[] }).plutusV3CostModel;
  return JSON.stringify(
    {
      txFeeFixed: 0,
      txFeePerByte: 0,
      utxoCostPerByte: 4310,
      executionUnitPrices: { priceMemory: 0, priceSteps: 0 },
      collateralPercentage: 150,
      committeeMaxTermLength: 365,
      committeeMinSize: 0,
      costModels: { PlutusV3: v3 },
      dRepActivity: 20,
      dRepDeposit: 500000000,
      dRepVotingThresholds: {
        committeeNoConfidence: 0.6,
        committeeNormal: 0.67,
        hardForkInitiation: 0.6,
        motionNoConfidence: 0.67,
        ppEconomicGroup: 0.67,
        ppGovGroup: 0.75,
        ppNetworkGroup: 0.67,
        ppTechnicalGroup: 0.67,
        treasuryWithdrawal: 0.67,
        updateToConstitution: 0.75,
      },
      govActionDeposit: 100000000000,
      govActionLifetime: 30,
      maxBlockBodySize: 90112,
      maxBlockExecutionUnits: { memory: 62000000, steps: 20000000000 },
      maxBlockHeaderSize: 1100,
      maxCollateralInputs: 3,
      maxTxExecutionUnits: { memory: 14000000, steps: 10000000000 },
      maxTxSize: 10250,
      maxValueSize: 5000,
      minFeeRefScriptCostPerByte: 0,
      minPoolCost: 170000000,
      monetaryExpansion: 3.0e-3,
      poolPledgeInfluence: 0.3,
      poolRetireMaxEpoch: 18,
      poolVotingThresholds: {
        committeeNoConfidence: 0.51,
        committeeNormal: 0.51,
        hardForkInitiation: 0.51,
        motionNoConfidence: 0.51,
        ppSecurityGroup: 0.51,
      },
      protocolVersion: { major: 11, minor: 0 },
      stakeAddressDeposit: 2000000,
      stakePoolDeposit: 500000000,
      stakePoolTargetNum: 500,
      treasuryCut: 0.2,
    },
    null,
    2,
  );
}

// ---------------------------------------------------------------------------
// Flag surface / help / version
// ---------------------------------------------------------------------------

describe("flag surface", () => {
  test("FLAG_DEFINITIONS holds exactly the 39 SPEC flags", () => {
    expect(FLAG_DEFINITIONS.length).toBe(39);
    const names = new Set(FLAG_DEFINITIONS.map((d) => `--${d.name}`));
    expect(names.size).toBe(39);
    for (const flag of SPEC_FLAGS) expect(names.has(flag)).toBe(true);
  });

  test("help text lists all 39 flags and every flag definition", () => {
    const text = helpText();
    expect(text).toContain("Usage: hydra-ts");
    for (const flag of SPEC_FLAGS) expect(text).toContain(flag);
    for (const def of FLAG_DEFINITIONS) expect(text).toContain(`--${def.name}`);
  });

  test("bun src/index.ts --help exits 0 and lists all 39 flags", () => {
    const proc = Bun.spawnSync(["bun", "src/index.ts", "--help"], { cwd: ROOT });
    expect(proc.exitCode).toBe(0);
    const out = proc.stdout.toString();
    expect(out).toContain("Usage: hydra-ts");
    for (const flag of SPEC_FLAGS) expect(out).toContain(flag);
  });

  test("--version prints hydra-ts + protocol 2.5.0", () => {
    expect(versionText()).toContain("hydra-ts");
    expect(versionText()).toContain("protocol 2.5.0");
    const proc = Bun.spawnSync(["bun", "src/index.ts", "--version"], { cwd: ROOT });
    expect(proc.exitCode).toBe(0);
    const out = proc.stdout.toString();
    expect(out).toContain("hydra-ts");
    expect(out).toContain("2.5.0");
    expect(out).toContain("protocol 2.5.0");
  });

  test("no args prints usage with exit 0 (slice 00 smoke kept)", () => {
    const proc = Bun.spawnSync(["bun", "src/index.ts"], { cwd: ROOT });
    expect(proc.exitCode).toBe(0);
    expect(proc.stdout.toString()).toContain("Usage: hydra-ts");
  });

  test("docs/flags.md has one table row per SPEC flag mapped to hydra-node", () => {
    const text = readFileSync(join(ROOT, "docs", "flags.md"), "utf8");
    const rows = text.split("\n").filter((line) => line.startsWith("| `--"));
    expect(rows.length).toBe(39);
    for (const flag of SPEC_FLAGS) {
      expect(rows.some((row) => row.startsWith(`| \`${flag}\``))).toBe(true);
    }
    for (const row of rows) expect(row).toContain("Same flag");
  });

  test("--hydra-script-catalogue dumps the slice-14 catalogue JSON", () => {
    const proc = Bun.spawnSync(["bun", "src/index.ts", "--hydra-script-catalogue"], { cwd: ROOT });
    expect(proc.exitCode).toBe(0);
    const parsed = JSON.parse(proc.stdout.toString()) as Record<string, unknown>;
    expect(typeof parsed.headScriptHash).toBe("string");
    expect(typeof parsed.mintingScriptHash).toBe("string");
    expect(typeof parsed.crsScriptHash).toBe("string");
  });
});

// ---------------------------------------------------------------------------
// Flag parsing: every flag accepted with the correct type
// ---------------------------------------------------------------------------

describe("flag parsing types", () => {
  test("every run flag parses with the correct type (tokens)", () => {
    // --listen
    expect(parseCliTokens(["--listen", "192.168.1.10:9001"]).overrides.listen).toEqual({
      hostname: "192.168.1.10",
      port: 9001,
    });
    // --advertise
    expect(parseCliTokens(["--advertise", "example.com:5002"]).overrides.advertise).toEqual({
      hostname: "example.com",
      port: 5002,
    });
    // --peer (repeatable)
    expect(
      parseCliTokens(["--peer", "a:5002", "-P", "b:5003"]).overrides.peers,
    ).toEqual([
      { hostname: "a", port: 5002 },
      { hostname: "b", port: 5003 },
    ]);
    // --node-id
    expect(parseCliTokens(["-n", "n1"]).overrides.nodeId).toBe("n1");
    // --api-host
    expect(parseCliTokens(["--api-host", "0.0.0.0"]).overrides.apiHost).toBe("0.0.0.0");
    // --api-port
    expect(parseCliTokens(["--api-port", "9000"]).overrides.apiPort).toBe(9000);
    // --hydra-signing-key
    expect(parseCliTokens(["--hydra-signing-key", "alice.sk"]).overrides.hydraSigningKey).toBe("alice.sk");
    // --hydra-verification-key (repeatable)
    expect(
      parseCliTokens(["--hydra-verification-key", "a.vk", "--hydra-verification-key", "b.vk"]).overrides
        .hydraVerificationKeys,
    ).toEqual(["a.vk", "b.vk"]);
    // --cardano-signing-key
    expect(parseCliTokens(["--cardano-signing-key", "c.sk"]).overrides.chain.cardanoSigningKey).toBe("c.sk");
    // --cardano-verification-key (repeatable)
    expect(
      parseCliTokens(["--cardano-verification-key", "c1.vk", "--cardano-verification-key", "c2.vk"]).overrides
        .chain.cardanoVerificationKeys,
    ).toEqual(["c1.vk", "c2.vk"]);
    // --ledger-protocol-parameters
    expect(parseCliTokens(["--ledger-protocol-parameters", "params.json"]).overrides.ledgerProtocolParametersFile).toBe(
      "params.json",
    );
    // --ledger-genesis
    expect(parseCliTokens(["--ledger-genesis", "genesis.json"]).overrides.chain.ledgerGenesisFile).toBe(
      "genesis.json",
    );
    // --hydra-scripts-tx-id (comma list)
    const commaIds = parseCliTokens(["--hydra-scripts-tx-id", `${ZERO_TXID},${"1".repeat(64)}`]).overrides.chain
      .hydraScriptsTxId;
    expect(commaIds).toEqual([ZERO_TXID, "1".repeat(64)]);
    // --hydra-script-catalogue
    expect(parseCliTokens(["--hydra-script-catalogue"]).showCatalogue).toBe(true);
    // --contestation-period (integer seconds and fractional ceil)
    expect(parseCliTokens(["--contestation-period", "43200s"]).overrides.chain.contestationPeriod).toBe(43200);
    expect(parseCliTokens(["--contestation-period", "60.5s"]).overrides.chain.contestationPeriod).toBe(61);
    // --deposit-period
    expect(parseCliTokens(["--deposit-period", "7200s"]).overrides.chain.depositPeriod).toBe(7200);
    expect(parseCliTokens(["--deposit-period", "0.001"]).overrides.chain.depositPeriod).toBe(0.001);
    // --deposit-activation
    expect(parseCliTokens(["--deposit-activation", "1800s"]).overrides.chain.depositActivation).toBe(1800);
    expect(parseCliTokens(["--deposit-activation", "0.0005s"]).overrides.chain.depositActivation).toBe(0.0005);
    // --persistence-dir
    expect(parseCliTokens(["--persistence-dir", "state"]).overrides.persistenceDir).toBe("state");
    // --persistence-rotate-after
    expect(parseCliTokens(["--persistence-rotate-after", "100"]).overrides.persistenceRotateAfter).toBe(100);
    // --network (published preview scripts tx ids)
    expect(parseCliTokens(["--network", "preview"]).overrides.chain.hydraScriptsTxId).toEqual(PREVIEW_TXIDS);
    // --testnet-magic
    expect(parseCliTokens(["--testnet-magic", "2"]).overrides.chain.networkId).toEqual({
      type: "Testnet",
      magic: 2,
    });
    // --mainnet
    expect(parseCliTokens(["--mainnet"]).overrides.chain.networkId).toEqual({ type: "Mainnet" });
    // --node-socket
    expect(parseCliTokens(["--node-socket", "/tmp/node.socket"]).overrides.chain.nodeSocket).toBe(
      "/tmp/node.socket",
    );
    // --blockfrost / --blockfrost-url
    const bf = parseCliTokens(["--blockfrost", "project.txt", "--blockfrost-url", "https://cardano-preprod.blockfrost.io"])
      .overrides.chain;
    expect(bf.blockfrostProjectPath).toBe("project.txt");
    expect(bf.blockfrostBaseUrl).toBe("https://cardano-preprod.blockfrost.io");
    // --use-system-etcd
    expect(parseCliTokens(["--use-system-etcd"]).overrides.useSystemEtcd).toBe(true);
    // --monitoring-host
    expect(parseCliTokens(["--monitoring-host", "0.0.0.0"]).overrides.monitoringHost).toBe("0.0.0.0");
    // --monitoring-port
    expect(parseCliTokens(["--monitoring-port", "6001"]).overrides.monitoringPort).toBe(6001);
    // --tls-cert / --tls-key
    const tls = parseCliTokens(["--tls-cert", "server.pem", "--tls-key", "server.key"]).overrides;
    expect(tls.tlsCertPath).toBe("server.pem");
    expect(tls.tlsKeyPath).toBe("server.key");
    // --api-transaction-timeout
    expect(parseCliTokens(["--api-transaction-timeout", "300"]).overrides.apiTransactionTimeout).toBe(300);
    // --unsynced-period
    expect(parseCliTokens(["--unsynced-period", "3600s"]).overrides.chain.unsyncedPeriod).toBe(3600);
    // --start-chain-from (0 = genesis, slot.hash)
    expect(parseCliTokens(["--start-chain-from", "0"]).overrides.chain.startChainFrom).toEqual({ kind: "genesis" });
    const cp = parseCliTokens(["--start-chain-from", `52970883.${"ab".repeat(32)}`]).overrides.chain.startChainFrom;
    expect(cp).toEqual({ kind: "point", slot: 52970883, headerHash: "ab".repeat(32) });
    // --initial-utxo
    expect(parseCliTokens(["--initial-utxo", "utxo.json"]).overrides.chain.initialUTxOFile).toBe("utxo.json");
    // --offline-head-seed
    expect(parseCliTokens(["--offline-head-seed", "0001"]).overrides.chain.offlineHeadSeed).toBe("0001");
    expect(parseCliTokens(["--offline-head-seed", "ABcd"]).overrides.chain.offlineHeadSeed).toBe("abcd");
    // --output-file (gen-hydra-key)
    expect(parseCliTokens(["gen-hydra-key", "--output-file", "my-key"]).outputFile).toBe("my-key");
    expect(parseCliTokens(["gen-hydra-key"]).outputFile).toBe("hydra-key");
    // --config
    expect(parseCliTokens(["--config", "alice.yaml"]).configFile).toBe("alice.yaml");
    // --quiet (short -q)
    expect(parseCliTokens(["--quiet"]).overrides.quiet).toBe(true);
    expect(parseCliTokens(["-q"]).overrides.quiet).toBe(true);
    // --version
    expect(parseCliTokens(["--version"]).showVersion).toBe(true);
    expect(parseCliTokens(["-v"]).showVersion).toBe(true);
    // short forms --listen/-l, --peer/-P, --node-id/-n
    expect(parseCliTokens(["-l", "1.2.3.4:5001"]).overrides.listen).toEqual({ hostname: "1.2.3.4", port: 5001 });
    expect(parseCliTokens(["-nfoo"]).overrides.nodeId).toBe("foo");
    // --flag=value form
    expect(parseCliTokens(["--api-port=4001"]).overrides.apiPort).toBe(4001);
    expect(parseCliTokens(["--node-socket=node.socket"]).overrides.chain.nodeSocket).toBe("node.socket");
  });

  test("parseCli accepts a full Cardano invocation and fills RunOptions", () => {
    const args = [
      "--hydra-scripts-tx-id", ZERO_TXID,
      "--listen", "127.0.0.1:5001",
      "--advertise", "127.0.0.1:5001",
      "--peer", "peer2:5002",
      "--node-id", "node-1",
      "--api-host", "0.0.0.0",
      "--api-port", "9000",
      "--hydra-signing-key", "alice.sk",
      "--hydra-verification-key", "bob.vk",
      "--cardano-signing-key", "alice.cardano.sk",
      "--cardano-verification-key", "bob.cardano.vk",
      "--ledger-protocol-parameters", "params.json",
      "--contestation-period", "43200s",
      "--deposit-period", "3600s",
      "--deposit-activation", "3600s",
      "--persistence-dir", "persistence/alice",
      "--persistence-rotate-after", "100",
      "--testnet-magic", "2",
      "--node-socket", "preview/node.socket",
      "--use-system-etcd",
      "--monitoring-host", "127.0.0.1",
      "--monitoring-port", "6001",
      "--tls-cert", "server.pem",
      "--tls-key", "server.key",
      "--api-transaction-timeout", "600",
      "--unsynced-period", "21600s",
      "--start-chain-from", "0",
      "--quiet",
    ];
    const { options, runConfig } = runFrom(args);
    expect(options.nodeId).toBe("node-1");
    expect(options.listen).toEqual({ hostname: "127.0.0.1", port: 5001 });
    expect(options.advertise).toEqual({ hostname: "127.0.0.1", port: 5001 });
    expect(options.apiPort).toBe(9000);
    expect(options.apiHost).toBe("0.0.0.0");
    expect(options.verbosity).toEqual({ kind: "Quiet" });
    expect(options.hydraSigningKey).toBe("alice.sk");
    expect(options.hydraVerificationKeys).toEqual(["bob.vk"]);
    expect(options.whichEtcd).toBe("SystemEtcd");
    expect(options.monitoringPort).toBe(6001);
    expect(options.apiTransactionTimeout).toBe(600);
    expect(options.persistenceRotateAfter).toBe(100);
    expect(options.tlsCertPath).toBe("server.pem");
    expect(options.tlsKeyPath).toBe("server.key");
    const chain = options.chainConfig;
    expect(chain.kind).toBe("cardano");
    if (chain.kind !== "cardano") throw new Error("expected cardano");
    expect(chain.hydraScriptsTxId).toEqual([ZERO_TXID]);
    expect(chain.cardanoSigningKey).toBe("alice.cardano.sk");
    expect(chain.cardanoVerificationKeys).toEqual(["bob.cardano.vk"]);
    expect(chain.startChainFrom).toEqual({ kind: "genesis" });
    expect(chain.contestationPeriod).toBe(43200);
    expect(chain.depositPeriod).toBe(3600);
    expect(chain.depositActivation).toBe(3600);
    expect(chain.unsyncedPeriod).toBe(21600);
    expect(chain.chainBackendOptions).toEqual({
      kind: "direct",
      networkId: { type: "Testnet", magic: 2 },
      nodeSocket: "preview/node.socket",
    });
    expect(runConfig.tlsCredentials).toEqual({ cert: "server.pem", key: "server.key" });
    expect(runConfig.peerKeyFiles).toEqual([["bob.vk", "bob.cardano.vk"]]);
  });

  test("parseCli accepts offline-mode invocation", () => {
    const { options } = runFrom([
      "--offline-head-seed", "0001",
      "--initial-utxo", "utxo.json",
      "--ledger-genesis", "genesis.json",
      "--hydra-signing-key", "alice.sk",
      "--persistence-dir", "persistence/alice",
    ]);
    expect(options.chainConfig).toEqual({
      kind: "offline",
      offlineHeadSeed: "0001",
      initialUTxOFile: "utxo.json",
      ledgerGenesisFile: "genesis.json",
    });
    // offline mode: no cardano key pairing requirement; unsynced period unaffected
    const rc = parseRunConfig(options);
    expect(rc.ok).toBe(true);
  });

  test("parseCli accepts --network preview with matching testnet magic and rejects a mismatch", () => {
    const { options } = runFrom(["--network", "preview", "--testnet-magic", "2"]);
    const chain = options.chainConfig;
    expect(chain.kind).toBe("cardano");
    if (chain.kind === "cardano") expect(chain.hydraScriptsTxId).toEqual(PREVIEW_TXIDS);
    expectInvalidOptions(
      () => parseCli(["--network", "preview"]),
      "NetworkMismatch",
    );
    expectInvalidOptions(
      () => parseCli(["--network", "preview", "--mainnet"]),
      "NetworkMismatch",
    );
  });

  test("publish-scripts subcommand parses chain backend + signing key", () => {
    const out = parseCli([
      "publish-scripts",
      "--testnet-magic", "2",
      "--node-socket", "node.socket",
      "--cardano-signing-key", "cardano.sk",
    ]);
    expect(out.kind).toBe("publish-scripts");
    if (out.kind !== "publish-scripts") throw new Error("expected publish");
    expect(out.publish.publishSigningKey).toBe("cardano.sk");
    expect(out.publish.chainBackendOptions).toEqual({
      kind: "direct",
      networkId: { type: "Testnet", magic: 2 },
      nodeSocket: "node.socket",
    });
    const bf = parseCli([
      "publish-scripts",
      "--blockfrost", "project.txt",
      "--blockfrost-url", "https://cardano-preprod.blockfrost.io",
    ]);
    expect(bf.kind).toBe("publish-scripts");
    if (bf.kind === "publish-scripts") {
      expect(bf.publish.chainBackendOptions).toEqual({
        kind: "blockfrost",
        projectPath: "project.txt",
        baseUrl: "https://cardano-preprod.blockfrost.io",
      });
    }
    expectErrorCode(
      () => parseCli(["publish-scripts", "--blockfrost", "project.txt"]),
      "publish_blockfrost_url_missing",
      OptionsError,
    );
  });

  test("gen-hydra-key subcommand carries --output-file", () => {
    expect(parseCli(["gen-hydra-key", "--output-file", "my-key"])).toEqual({
      kind: "gen-hydra-key",
      outputFile: "my-key",
    });
    expect(parseCli(["gen-hydra-key"])).toEqual({ kind: "gen-hydra-key", outputFile: "hydra-key" });
  });
});

// ---------------------------------------------------------------------------
// Invalid values -> named errors
// ---------------------------------------------------------------------------

describe("invalid values / named errors", () => {
  test("bad flag values reject with OptionsError codes", () => {
    const cases: Array<[string[], string]> = [
      [["--listen", "not-a-host"], "invalid_host"],
      [["--listen", "h:99999"], "invalid_port"],
      [["--api-port", "abc"], "invalid_port"],
      [["--api-port", "-1"], "invalid_port"],
      [["--api-port", "65536"], "invalid_port"],
      [["--monitoring-port", "65536"], "invalid_port"],
      [["--api-host", "999.1.1.1"], "invalid_ip"],
      [["--monitoring-host", "bad"], "invalid_ip"],
      [["--peer", "x"], "invalid_host"],
      [["--hydra-scripts-tx-id", "zz"], "invalid_tx_id"],
      [["--hydra-scripts-tx-id", "ab".repeat(31)], "invalid_tx_id"],
      [["--network", "devnet"], "invalid_network"],
      [["--testnet-magic", "-1"], "invalid_network_magic"],
      [["--testnet-magic", "abc"], "invalid_network_magic"],
      [["--testnet-magic", "1.5"], "invalid_network_magic"],
      [["--contestation-period", "0"], "invalid_contestation_period"],
      [["--contestation-period", "-1s"], "invalid_contestation_period"],
      [["--contestation-period", "abc"], "invalid_duration"],
      [["--deposit-period", "-1"], "invalid_deposit_period"],
      [["--deposit-period", "0.0005"], "invalid_deposit_period"],
      [["--deposit-activation", "-1"], "invalid_deposit_activation"],
      [["--persistence-rotate-after", "0"], "invalid_rotate_after"],
      [["--persistence-rotate-after", "-1"], "invalid_rotate_after"],
      [["--persistence-rotate-after", "abc"], "invalid_rotate_after"],
      [["--blockfrost-url", ""], "invalid_blockfrost_url"],
      [["--start-chain-from", "abc"], "invalid_chain_point"],
      [["--start-chain-from", "1.xyz"], "invalid_chain_point"],
      [["--start-chain-from", "1.00"], "invalid_chain_point"],
      [["--offline-head-seed", "0"], "invalid_head_seed"],
      [["--offline-head-seed", "gg"], "invalid_head_seed"],
      [["--api-transaction-timeout", "abc"], "invalid_duration"],
      [["--unsynced-period", "abc"], "invalid_duration"],
      [["--bogus"], "unknown_option"],
      [["foo"], "unexpected_argument"],
      [["--node-id"], "missing_value"],
      [["--listen"], "missing_value"],
      [["--quiet=1"], "invalid_flag_value"],
      [["--mainnet", "--testnet-magic", "2"], "invalid_network_combination"],
      [["--testnet-magic", "2", "--mainnet"], "invalid_network_combination"],
      [["--hydra-scripts-tx-id", ZERO_TXID, "--network", "preview"], "invalid_scripts_combination"],
      [["--network", "preview", "--hydra-scripts-tx-id", ZERO_TXID], "invalid_scripts_combination"],
    ];
    for (const [args, code] of cases) {
      const err = expectErrorCode(() => parseCli(args), code, OptionsError);
      expect(err.name).toBe("OptionsError");
    }
  });

  test("override conflicts (mixed offline/cardano and backend flags) reject with OptionsError", () => {
    const mixed = [
      {
        args: ["--offline-head-seed", "0001", "--contestation-period", "200s"],
        msg: "Offline and Cardano chain flags cannot be combined",
      },
      {
        args: ["--initial-utxo", "utxo.json"],
        msg: "Offline chain flags require --offline-head-seed",
      },
      {
        args: ["--blockfrost", "project.txt", "--node-socket", "node.socket"],
        msg: "Direct and Blockfrost backend flags cannot be combined",
      },
      {
        args: ["--blockfrost-url", "https://example.org", "--node-socket", "node.socket"],
        msg: "Direct and Blockfrost backend flags cannot be combined",
      },
      {
        args: ["--blockfrost-url", "https://example.org", "--mainnet"],
        msg: "Direct and Blockfrost backend flags cannot be combined",
      },
    ] as const;
    for (const c of mixed) {
      const err = expectErrorCode(() => parseCli(c.args), "override_conflict", OptionsError);
      expect(err.message).toBe(c.msg);
    }
  });

  test("operational validation errors use Haskell InvalidOptions constructors", () => {
    expectInvalidOptions(() => parseCli(["--node-id", "x"]), "MissingHydraScriptsTxId");
    expectInvalidOptions(
      () => parseCli(["--hydra-scripts-tx-id", ZERO_TXID, "--blockfrost", "project.txt"]),
      "BlockfrostUrlMissing",
    );
    expectInvalidOptions(
      () => parseCli(["--hydra-scripts-tx-id", ZERO_TXID, "--tls-cert", "cert.pem"]),
      "InvalidTLSCredentials",
    );
    expectInvalidOptions(
      () => parseCli(["--hydra-scripts-tx-id", ZERO_TXID, "--tls-key", "key.pem"]),
      "InvalidTLSCredentials",
    );
    expectInvalidOptions(
      () => parseCli(["--hydra-scripts-tx-id", ZERO_TXID, "--api-transaction-timeout", "-1"]),
      "InvalidConfiguredPeriod",
    );
    expectInvalidOptions(
      () => parseCli(["--hydra-scripts-tx-id", ZERO_TXID, "--unsynced-period", "-1"]),
      "InvalidConfiguredPeriod",
    );
    expectInvalidOptions(
      () => parseCli(["--hydra-scripts-tx-id", ZERO_TXID, "--hydra-verification-key", "bob.vk"]),
      "CardanoAndHydraKeysMismatch",
    );
    expectInvalidOptions(
      () =>
        parseCli([
          "--hydra-scripts-tx-id", ZERO_TXID,
          "--hydra-verification-key", "a.vk",
          "--hydra-verification-key", "a.vk",
          "--cardano-verification-key", "a.cardano.vk",
          "--cardano-verification-key", "b.cardano.vk",
        ]),
      "DuplicatePeerKeys",
    );
  });

  test("DuplicatePeerKeys caught on the Cardano verification key list", () => {
    const options = cardanoOpts(
      { cardanoVerificationKeys: ["same.cardano.vk", "same.cardano.vk"] },
      { hydraVerificationKeys: ["a.vk", "b.vk"] },
    );
    expectInvalidOptions(() => runConfigOrThrow(options), "DuplicatePeerKeys");
  });

  test("MaximumNumberOfPartiesExceeded is enforced at 29 parties and 28 pass", () => {
    // 29 verification keys + self = 30 parties -> exceeded.
    const tooManyHydra = Array.from({ length: 29 }, (_, i) => `h${i}.vk`);
    const tooManyCardano = Array.from({ length: 29 }, (_, i) => `c${i}.vk`);
    expectInvalidOptions(
      () =>
        runConfigOrThrow(
          cardanoOpts(
            { cardanoVerificationKeys: tooManyCardano },
            { hydraVerificationKeys: tooManyHydra },
          ),
        ),
      "MaximumNumberOfPartiesExceeded",
    );
    const maxOkHydra = Array.from({ length: 28 }, (_, i) => `h${i}.vk`);
    const maxOkCardano = Array.from({ length: 28 }, (_, i) => `c${i}.vk`);
    const ok = parseRunConfig(
      cardanoOpts({ cardanoVerificationKeys: maxOkCardano }, { hydraVerificationKeys: maxOkHydra }),
    );
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.config.peerKeyFiles.length).toBe(28);
  });

  test("InvalidConfiguredPeriod details: contestation/deposit/unsynced/timeout", () => {
    expectInvalidOptions(
      () => runConfigOrThrow(cardanoOpts({ contestationPeriod: 0 })),
      "InvalidConfiguredPeriod",
    );
    expectErrorCode(
      () => runConfigOrThrow(cardanoOpts({ contestationPeriod: 0 })),
      "InvalidConfiguredPeriod",
      InvalidOptionsError,
    );
    const depErr = expectInvalidOptions(
      () => runConfigOrThrow(cardanoOpts({ depositPeriod: 0.0005 })),
      "InvalidConfiguredPeriod",
    );
    expect(depErr.message).toContain("deposit-period must be a non-negative whole number of milliseconds");
    const unsyncErr = expectInvalidOptions(
      () => runConfigOrThrow(cardanoOpts({ unsyncedPeriod: -1 })),
      "InvalidConfiguredPeriod",
    );
    expect(unsyncErr.message).toBe("unsynced-period must be non-negative");
    const timeoutErr = expectInvalidOptions(
      () => runConfigOrThrow(cardanoOpts({}, { apiTransactionTimeout: -1 })),
      "InvalidConfiguredPeriod",
    );
    expect(timeoutErr.message).toBe("api-transaction-timeout must be non-negative");
  });

  test("unsyncedPeriod defaults to half contestation on effective RunConfig options", () => {
    const result = parseRunConfig(cardanoOpts({ contestationPeriod: 100, unsyncedPeriod: null }));
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error("expected ok");
    const chain = result.config.options.chainConfig;
    if (chain.kind !== "cardano") throw new Error("expected cardano");
    expect(chain.unsyncedPeriod).toBe(50);
    const raw = cardanoOpts({ contestationPeriod: 100, unsyncedPeriod: null });
    const rawChain = raw.chainConfig;
    if (rawChain.kind === "cardano") expect(rawChain.unsyncedPeriod).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// YAML config loading / merge / render (Hydra.Config + ConfigSpec)
// ---------------------------------------------------------------------------

describe("YAML config (Hydra.Config)", () => {
  test("minimal '{}' uses defaults and resolves paths against the config dir", () => {
    withYaml("{}\n", (path, dir) => {
      const opts = loadConfig(path);
      expect(opts).toEqual(resolvePaths(dir, defaultRunOptions));
      expect(opts.nodeId).toBe("hydra-node-1");
      expect(opts.listen).toEqual({ hostname: "0.0.0.0", port: 5001 });
      expect(opts.apiHost).toBe("127.0.0.1");
      expect(opts.apiPort).toBe(4001);
      expect(opts.monitoringHost).toBe("127.0.0.1");
      expect(opts.monitoringPort).toBeNull();
      expect(opts.whichEtcd).toBe("EmbeddedEtcd");
      expect(opts.apiTransactionTimeout).toBe(300);
      expect(opts.hydraSigningKey).toBe(`${dir}/hydra.sk`);
      expect(opts.ledgerConfig.cardanoLedgerProtocolParametersFile).toBe(`${dir}/protocol-parameters.json`);
      const chain = opts.chainConfig;
      expect(chain.kind).toBe("cardano");
      if (chain.kind === "cardano") {
        expect(chain.cardanoSigningKey).toBe(`${dir}/cardano.sk`);
        expect(chain.contestationPeriod).toBe(43200);
        expect(chain.depositPeriod).toBe(3600);
        expect(chain.depositActivation).toBe(3600);
        expect(chain.unsyncedPeriod).toBeNull();
        expect(chain.hydraScriptsTxId).toEqual([]);
        expect(chain.startChainFrom).toBeNull();
        expect(chain.chainBackendOptions).toEqual({
          kind: "direct",
          networkId: { type: "Testnet", magic: 42 },
          nodeSocket: `${dir}/node.socket`,
        });
      }
    });
  });

  test("parses top-level fields", () => {
    withYaml(
      [
        "node-id: my-node",
        'listen: "127.0.0.1:9001"',
        'api-host: "0.0.0.0"',
        "api-port: 9000",
        'monitoring-host: "0.0.0.0"',
        "monitoring-port: 6001",
        "quiet: true",
        "hydra-signing-key: my.sk",
        "persistence-dir: /some/path",
        "ledger-protocol-parameters: my-params.json",
      ].join("\n") + "\n",
      (path, dir) => {
        const opts = loadConfig(path);
        expect(opts.nodeId).toBe("my-node");
        expect(opts.listen).toEqual({ hostname: "127.0.0.1", port: 9001 });
        expect(opts.apiHost).toBe("0.0.0.0");
        expect(opts.apiPort).toBe(9000);
        expect(opts.monitoringHost).toBe("0.0.0.0");
        expect(opts.monitoringPort).toBe(6001);
        expect(opts.verbosity).toEqual({ kind: "Quiet" });
        expect(opts.hydraSigningKey).toBe(`${dir}/my.sk`);
        expect(opts.persistenceDir).toBe("/some/path");
        expect(opts.ledgerConfig.cardanoLedgerProtocolParametersFile).toBe(`${dir}/my-params.json`);
      },
    );
  });

  test("peers: plain strings, signed entries, mirror entries, mixed formats", () => {
    withYaml(
      [
        "peers:",
        '  - "peer1:5001"',
        "  - address: peer2:5002",
        "    hydra-verification-key: peer2.hydra.vk",
        "    cardano-verification-key: peer2.cardano.vk",
        "  - address: mirror:5003",
      ].join("\n") + "\n",
      (path, dir) => {
        const opts = loadConfig(path);
        expect(opts.peers).toEqual([
          { hostname: "peer1", port: 5001 },
          { hostname: "peer2", port: 5002 },
          { hostname: "mirror", port: 5003 },
        ]);
        expect(opts.hydraVerificationKeys).toEqual([`${dir}/peer2.hydra.vk`]);
        const chain = opts.chainConfig;
        expect(chain.kind).toBe("cardano");
        if (chain.kind === "cardano") {
          expect(chain.cardanoVerificationKeys).toEqual([`${dir}/peer2.cardano.vk`]);
        }
      },
    );
  });

  test("rejects a peer entry with exactly one verification key", () => {
    for (const content of [
      "peers:\n  - address: peer1:5001\n    hydra-verification-key: peer1.hydra.vk\n",
      "peers:\n  - address: peer1:5001\n    cardano-verification-key: peer1.cardano.vk\n",
    ]) {
      withYaml(content, (path) => {
        expectErrorCode(() => loadConfig(path), "invalid_value", ConfigYamlError);
      });
    }
  });

  test("self filtering: advertise exact match, listen wildcard+loopback, loopback equivalence", () => {
    withYaml(
      [
        'listen: "0.0.0.0:5001"',
        'advertise: "127.0.0.1:5001"',
        "peers:",
        "  - address: 127.0.0.1:5001",
        "    hydra-verification-key: self.hydra.vk",
        "    cardano-verification-key: self.cardano.vk",
        "  - address: peer2:5002",
        "    hydra-verification-key: peer2.hydra.vk",
        "    cardano-verification-key: peer2.cardano.vk",
      ].join("\n") + "\n",
      (path, dir) => {
        const opts = loadConfig(path);
        expect(opts.peers).toEqual([{ hostname: "peer2", port: 5002 }]);
        expect(opts.hydraVerificationKeys).toEqual([`${dir}/peer2.hydra.vk`]);
        const c = opts.chainConfig;
        if (c.kind === "cardano") expect(c.cardanoVerificationKeys).toEqual([`${dir}/peer2.cardano.vk`]);
      },
    );
    withYaml(
      [
        "listen: 0.0.0.0:5001",
        "peers: [127.0.0.1:5001, localhost:5001, peer2:5002]",
      ].join("\n") + "\n",
      (path) => {
        const opts = loadConfig(path);
        expect(opts.peers).toEqual([{ hostname: "peer2", port: 5002 }]);
      },
    );
  });

  test("isSelfAddress truth table matches Hydra.Config.isSelfAddress", () => {
    const h = (hostname: string, port: number) => ({ hostname, port });
    expect(isSelfAddress(h("192.168.1.10", 5001), null, h("192.168.1.10", 5001))).toBe(true);
    expect(isSelfAddress(h("192.168.1.10", 5001), null, h("192.168.1.10", 5002))).toBe(false);
    expect(isSelfAddress(h("0.0.0.0", 5001), null, h("127.0.0.1", 5001))).toBe(true);
    expect(isSelfAddress(h("0.0.0.0", 5001), null, h("172.16.0.5", 5001))).toBe(false);
    expect(isSelfAddress(h("0.0.0.0", 5001), null, h("0.0.0.0", 5001))).toBe(true);
    expect(isSelfAddress(h("127.0.0.1", 5001), null, h("localhost", 5001))).toBe(true);
    expect(isSelfAddress(h("localhost", 5001), null, h("127.0.0.1", 5001))).toBe(true);
    expect(isSelfAddress(h("127.0.0.1", 5001), null, h("::1", 5001))).toBe(true);
    expect(isSelfAddress(h("127.0.0.1", 5001), null, h("example.com", 5001))).toBe(false);
    expect(isSelfAddress(h("0.0.0.0", 5001), h("node.example.com", 5001), h("node.example.com", 5001))).toBe(true);
    expect(isSelfAddress(h("0.0.0.0", 5001), h("node.example.com", 5001), h("127.0.0.1", 5001))).toBe(false);
  });

  test("chain cardano direct backend options", () => {
    withYaml(
      [
        "chain:",
        "  mode: cardano",
        "  cardano-signing-key: cardano.sk",
        "  backend:",
        "    mode: direct",
        "    testnet-magic: 2",
        "    node-socket: node.socket",
      ].join("\n") + "\n",
      (path, dir) => {
        const opts = loadConfig(path);
        const c = opts.chainConfig;
        expect(c.kind).toBe("cardano");
        if (c.kind !== "cardano") throw new Error("expected cardano");
        expect(c.cardanoSigningKey).toBe(`${dir}/cardano.sk`);
        expect(c.chainBackendOptions).toEqual({
          kind: "direct",
          networkId: { type: "Testnet", magic: 2 },
          nodeSocket: `${dir}/node.socket`,
        });
      },
    );
  });

  test("chain offline config + offline seed required", () => {
    withYaml(
      `chain:\n  mode: offline\n  offline-head-seed: "${"0".repeat(64)}"\n`,
      (path, dir) => {
        const opts = loadConfig(path);
        expect(opts.chainConfig).toEqual({
          kind: "offline",
          offlineHeadSeed: "0".repeat(64),
          initialUTxOFile: `${dir}/utxo.json`,
          ledgerGenesisFile: null,
        });
      },
    );
    withYaml("chain:\n  mode: offline\n", (path) => {
      expectErrorCode(() => loadConfig(path), "invalid_value", ConfigYamlError);
    });
  });

  test("unknown top-level key / unknown chain key / invalid chain mode / invalid listen reject", () => {
    withYaml("api-prot: 4001\n", (path) => {
      expectErrorCode(() => loadConfig(path), "unknown_key", ConfigYamlError);
    });
    withYaml("chain:\n  mode: cardano\n  unknown-key: foo\n", (path) => {
      expectErrorCode(() => loadConfig(path), "unknown_key", ConfigYamlError);
    });
    withYaml("chain:\n  mode: unknown\n", (path) => {
      expectErrorCode(() => loadConfig(path), "invalid_value", ConfigYamlError);
    });
    withYaml('listen: "not-a-host"\n', (path) => {
      expectErrorCode(() => loadConfig(path), "invalid_value", ConfigYamlError);
    });
    withYaml(":broken\n", (path) => {
      expectErrorCode(() => loadConfig(path), "invalid_value", ConfigYamlError);
    });
  });

  test("network and hydra-scripts-tx-id are mutually exclusive in YAML", () => {
    withYaml(
      [
        "chain:",
        "  mode: cardano",
        "  network: preview",
        "  hydra-scripts-tx-id:",
        `    - "${ZERO_TXID}"`,
      ].join("\n") + "\n",
      (path) => {
        expectErrorCode(() => loadConfig(path), "invalid_value", ConfigYamlError);
      },
    );
  });

  test("period validation in YAML: positive contestation, non-negative deposit/activation, whole-ms deposit", () => {
    for (const value of ["0", "-1"]) {
      withYaml(`chain:\n  mode: cardano\n  contestation-period: ${value}\n`, (path) => {
        expectErrorCode(() => loadConfig(path), "invalid_value", ConfigYamlError);
      });
    }
    for (const key of ["deposit-period", "deposit-activation"]) {
      withYaml(`chain:\n  mode: cardano\n  ${key}: -1\n`, (path) => {
        expectErrorCode(() => loadConfig(path), "invalid_value", ConfigYamlError);
      });
    }
    withYaml("chain:\n  mode: cardano\n  deposit-period: 0.0005\n", (path) => {
      expectErrorCode(() => loadConfig(path), "invalid_value", ConfigYamlError);
    });
    withYaml("chain:\n  mode: cardano\n  deposit-activation: 0.0005\n", (path) => {
      const opts = loadConfig(path);
      const c = opts.chainConfig;
      if (c.kind === "cardano") expect(c.depositActivation).toBe(0.0005);
      else throw new Error("expected cardano");
    });
    withYaml("chain:\n  mode: cardano\n  deposit-period: 0\n  contestation-period: 1\n", (path) => {
      const opts = loadConfig(path);
      const c = opts.chainConfig;
      if (c.kind === "cardano") {
        expect(c.depositPeriod).toBe(0);
        expect(c.contestationPeriod).toBe(1);
      }
    });
  });

  test("ports and persistence-rotate-after range validation in YAML", () => {
    for (const content of ["api-port: -1\n", "api-port: 65536\n", "monitoring-port: 65536\n", "persistence-rotate-after: 0\n"]) {
      withYaml(content, (path) => {
        expectErrorCode(() => loadConfig(path), "invalid_value", ConfigYamlError);
      });
    }
  });

  test("blockfrost backend YAML: project-path resolved, empty base-url fails, missing base-url fails validation", () => {
    withYaml(
      [
        "chain:",
        "  mode: cardano",
        "  cardano-signing-key: cardano.sk",
        "  backend:",
        "    mode: blockfrost",
        "    project-path: key.txt",
        "    base-url: https://example.org",
      ].join("\n") + "\n",
      (path, dir) => {
        const opts = loadConfig(path);
        const c = opts.chainConfig;
        if (c.kind !== "cardano") throw new Error("expected cardano");
        expect(c.chainBackendOptions).toEqual({
          kind: "blockfrost",
          projectPath: `${dir}/key.txt`,
          baseUrl: "https://example.org",
        });
        // missing scripts tx id -> validation fails with MissingHydraScriptsTxId after base URL ok
        const res = parseRunConfig(opts);
        expect(res.ok).toBe(false);
        if (!res.ok) expect(res.error.code).toBe("MissingHydraScriptsTxId");
      },
    );
    withYaml("chain:\n  mode: cardano\n  cardano-signing-key: cardano.sk\n  backend:\n    mode: blockfrost\n", (path) => {
      const opts = loadConfig(path);
      const res = parseRunConfig(opts);
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe("BlockfrostUrlMissing");
    });
    withYaml(
      "chain:\n  mode: cardano\n  cardano-signing-key: cardano.sk\n  backend:\n    mode: blockfrost\n    base-url: \"\"\n",
      (path) => {
        expectErrorCode(() => loadConfig(path), "invalid_value", ConfigYamlError);
      },
    );
  });
});

// ---------------------------------------------------------------------------
// CLI-over-YAML overrides (ConfigSpec "configuration overrides")
// ---------------------------------------------------------------------------

describe("CLI overrides over YAML", () => {
  test("CLI flag overrides YAML scalar; absent CLI keeps YAML value", () => {
    withYaml("node-id: from-yaml\n", (path) => {
      expect(loadConfigWithOverrides(path, emptyOverrides()).nodeId).toBe("from-yaml");
      const merged = loadConfigWithOverrides(
        path,
        { ...emptyOverrides(), nodeId: "from-cli" },
      );
      expect(merged.nodeId).toBe("from-cli");
    });
  });

  test("explicit CLI default overrides YAML (api-port / monitoring-host)", () => {
    withYaml("api-port: 4999\n", (path) => {
      const merged = loadConfigWithOverrides(path, { ...emptyOverrides(), apiPort: 4001 });
      expect(merged.apiPort).toBe(4001);
    });
    withYaml('monitoring-host: "0.0.0.0"\n', (path) => {
      const merged = loadConfigWithOverrides(
        path,
        { ...emptyOverrides(), monitoringHost: "127.0.0.1" },
      );
      expect(merged.monitoringHost).toBe("127.0.0.1");
    });
  });

  test("filters signing peers using final advertised address and keeps keys paired", () => {
    withYaml(
      [
        "advertise: alice:5001",
        "peers:",
        "  - address: alice:5001",
        "    hydra-verification-key: alice.hydra.vk",
        "    cardano-verification-key: alice.cardano.vk",
        "  - mirror:5003",
        "  - address: bob:5002",
        "    hydra-verification-key: bob.hydra.vk",
        "    cardano-verification-key: bob.cardano.vk",
      ].join("\n") + "\n",
      (path, dir) => {
        const merged = loadConfigWithOverrides(path, {
          ...emptyOverrides(),
          advertise: { hostname: "bob", port: 5002 },
          chain: { ...emptyChainOverrides(), hydraScriptsTxId: [ZERO_TXID] },
        });
        expect(merged.peers).toEqual([
          { hostname: "alice", port: 5001 },
          { hostname: "mirror", port: 5003 },
        ]);
        const rc = parseRunConfig(merged);
        expect(rc.ok).toBe(true);
        if (rc.ok) {
          expect(rc.config.peerKeyFiles).toEqual([[`${dir}/alice.hydra.vk`, `${dir}/alice.cardano.vk`]]);
        }
      },
    );
  });

  test("filters YAML and CLI peers using final listen address", () => {
    withYaml("listen: 0.0.0.0:5001\npeers: [localhost:5001, 127.0.0.1:5002, remote:5002]\n", (path) => {
      const merged = loadConfigWithOverrides(path, {
        ...emptyOverrides(),
        listen: { hostname: "0.0.0.0", port: 5002 },
        peers: [
          { hostname: "localhost", port: 5002 },
          { hostname: "remote", port: 5002 },
        ],
      });
      expect(merged.peers).toEqual([
        { hostname: "localhost", port: 5001 },
        { hostname: "remote", port: 5002 },
      ]);
    });
  });

  test("overriding only offline head seed preserves YAML initial-utxo and ledger-genesis", () => {
    const seed = "0".repeat(64);
    const replacement = "1".repeat(64);
    withYaml(
      [
        "chain:",
        "  mode: offline",
        `  offline-head-seed: "${seed}"`,
        "  initial-utxo: initial.json",
        "  ledger-genesis: genesis.json",
      ].join("\n") + "\n",
      (path, dir) => {
        const merged = loadConfigWithOverrides(path, {
          ...emptyOverrides(),
          chain: { ...emptyChainOverrides(), offlineHeadSeed: replacement },
        });
        const c = merged.chainConfig;
        if (c.kind !== "offline") throw new Error("expected offline");
        expect(c.offlineHeadSeed).toBe(replacement);
        expect(c.initialUTxOFile).toBe(`${dir}/initial.json`);
        expect(c.ledgerGenesisFile).toBe(`${dir}/genesis.json`);
      },
    );
  });

  test("combines TLS credentials across YAML and CLI after resolving YAML paths", () => {
    withYaml("tls-cert: server.pem\n", (path, dir) => {
      const merged = loadConfigWithOverrides(path, {
        ...emptyOverrides(),
        tlsKeyPath: "cli-key.pem",
        chain: { ...emptyChainOverrides(), hydraScriptsTxId: [ZERO_TXID] },
      });
      const rc = parseRunConfig(merged);
      expect(rc.ok).toBe(true);
      if (rc.ok) expect(rc.config.tlsCredentials).toEqual({ cert: `${dir}/server.pem`, key: "cli-key.pem" });
    });
  });

  test("retains signing-peer pairs when CLI keys append to YAML keys", () => {
    withYaml(
      [
        "peers:",
        "  - address: peer1:5001",
        "    hydra-verification-key: h1.vk",
        "    cardano-verification-key: c1.vk",
      ].join("\n") + "\n",
      (path, dir) => {
        const merged = loadConfigWithOverrides(path, {
          ...emptyOverrides(),
          hydraVerificationKeys: ["h2.vk"],
          chain: {
            ...emptyChainOverrides(),
            cardanoVerificationKeys: ["c2.vk"],
            hydraScriptsTxId: [ZERO_TXID],
          },
        });
        const rc = parseRunConfig(merged);
        expect(rc.ok).toBe(true);
        if (rc.ok) {
          expect(rc.config.peerKeyFiles).toEqual([
            [`${dir}/h1.vk`, `${dir}/c1.vk`],
            ["h2.vk", "c2.vk"],
          ]);
        }
      },
    );
  });

  test("backend override rules: direct flags equal defaults replace YAML blockfrost; blockfrost preserves YAML values", () => {
    const yamlBlockfrost = [
      "chain:",
      "  mode: cardano",
      "  cardano-signing-key: cardano.sk",
      "  backend:",
      "    mode: blockfrost",
      "    project-path: key.txt",
      "    base-url: https://example.org",
    ].join("\n") + "\n";
    withYaml(yamlBlockfrost, (path) => {
      // explicit direct flags equal defaults replace the YAML backend
      const direct = loadConfigWithOverrides(path, {
        ...emptyOverrides(),
        chain: {
          ...emptyChainOverrides(),
          nodeSocket: "node.socket",
          networkId: { type: "Testnet", magic: 42 },
        },
      });
      const c = direct.chainConfig;
      if (c.kind !== "cardano") throw new Error("expected cardano");
      expect(c.chainBackendOptions).toEqual(defaultDirectOptions);
    });
    withYaml(yamlBlockfrost, (path, dir) => {
      // only project-path override preserves the YAML base URL
      const merged = loadConfigWithOverrides(path, {
        ...emptyOverrides(),
        chain: { ...emptyChainOverrides(), blockfrostProjectPath: "replacement-key.txt" },
      });
      const c = merged.chainConfig;
      if (c.kind !== "cardano") throw new Error("expected cardano");
      expect(c.chainBackendOptions).toEqual({
        kind: "blockfrost",
        projectPath: "replacement-key.txt",
        baseUrl: "https://example.org",
      });
    });
    withYaml(yamlBlockfrost, (path, dir) => {
      // only base-url override preserves the YAML project path
      const merged = loadConfigWithOverrides(path, {
        ...emptyOverrides(),
        chain: { ...emptyChainOverrides(), blockfrostBaseUrl: "https://new.example.org" },
      });
      const c = merged.chainConfig;
      if (c.kind !== "cardano") throw new Error("expected cardano");
      expect(c.chainBackendOptions).toEqual({
        kind: "blockfrost",
        projectPath: `${dir}/key.txt`,
        baseUrl: "https://new.example.org",
      });
    });
    const yamlWithoutUrl = [
      "chain:",
      "  mode: cardano",
      "  cardano-signing-key: cardano.sk",
      "  backend:",
      "    mode: blockfrost",
      "    project-path: key.txt",
    ].join("\n") + "\n";
    withYaml(yamlWithoutUrl, (path, dir) => {
      const merged = loadConfigWithOverrides(path, {
        ...emptyOverrides(),
        chain: {
          ...emptyChainOverrides(),
          blockfrostBaseUrl: "https://new.example.org",
          hydraScriptsTxId: [ZERO_TXID],
        },
      });
      const rc = parseRunConfig(merged);
      expect(rc.ok).toBe(true);
      const c = merged.chainConfig;
      if (c.kind !== "cardano") throw new Error("expected cardano");
      expect(c.chainBackendOptions).toEqual({
        kind: "blockfrost",
        projectPath: `${dir}/key.txt`,
        baseUrl: "https://new.example.org",
      });
    });
    withYaml(yamlWithoutUrl, (path) => {
      const merged = loadConfigWithOverrides(path, {
        ...emptyOverrides(),
        chain: { ...emptyChainOverrides(), blockfrostProjectPath: "replacement-key.txt" },
      });
      const rc = parseRunConfig(merged);
      expect(rc.ok).toBe(false);
      if (!rc.ok) expect(rc.error.code).toBe("BlockfrostUrlMissing");
    });
  });

  test("unsynced period: explicit YAML value retained when CLI changes contestation; absent derives at validation", () => {
    withYaml("chain:\n  contestation-period: 100\n  unsynced-period: 50\n", (path) => {
      const merged = loadConfigWithOverrides(path, {
        ...emptyOverrides(),
        chain: { ...emptyChainOverrides(), contestationPeriod: 200 },
      });
      const c = merged.chainConfig;
      if (c.kind === "cardano") expect(c.unsyncedPeriod).toBe(50);
    });
    withYaml("chain:\n  contestation-period: 100\n", (path) => {
      const merged = loadConfigWithOverrides(path, {
        ...emptyOverrides(),
        chain: {
          ...emptyChainOverrides(),
          contestationPeriod: 200,
          hydraScriptsTxId: [ZERO_TXID],
        },
      });
      const c = merged.chainConfig;
      if (c.kind === "cardano") expect(c.unsyncedPeriod).toBeNull();
      const rc = parseRunConfig(merged);
      expect(rc.ok).toBe(true);
      if (rc.ok) {
        const eff = rc.config.options.chainConfig;
        if (eff.kind === "cardano") expect(eff.unsyncedPeriod).toBe(100);
      }
    });
  });

  test("renderConfig mirrors the GET /config kebab-case document with resolved paths", () => {
    withYaml(
      [
        'node-id: "1"',
        'listen: "127.0.0.1:5001"',
        'api-host: "127.0.0.1"',
        "api-port: 4001",
        "monitoring-host: 127.0.0.1",
        "hydra-signing-key: alice.sk",
        "hydra-verification-keys: [bob.vk]",
        "peers: [127.0.0.1:5002]",
        "persistence-dir: persistence/alice",
        "ledger-protocol-parameters: protocol-parameters.json",
        "api-transaction-timeout: 300",
        "chain:",
        "  mode: cardano",
        "  cardano-signing-key: alice.cardano.sk",
        "  cardano-verification-keys: [bob.cardano.vk]",
        "  contestation-period: 43200",
        "  deposit-period: 3600",
        "  deposit-activation: 3600",
        "  backend:",
        "    mode: direct",
        "    node-socket: node.socket",
        "    testnet-magic: 2",
      ].join("\n") + "\n",
      (path, dir) => {
        const merged = loadConfigWithOverrides(path, {
          ...emptyOverrides(),
          chain: { ...emptyChainOverrides(), hydraScriptsTxId: [ZERO_TXID] },
        });
        const rc = parseRunConfig(merged);
        expect(rc.ok).toBe(true);
        if (!rc.ok) throw new Error("expected ok");
        const doc = renderConfig(rc.config.options);
        expect(doc).toEqual({
          "node-id": "1",
          quiet: false,
          listen: "127.0.0.1:5001",
          "api-host": "127.0.0.1",
          "api-port": 4001,
          "monitoring-host": "127.0.0.1",
          "hydra-signing-key": `${dir}/alice.sk`,
          "hydra-verification-keys": [`${dir}/bob.vk`],
          peers: ["127.0.0.1:5002"],
          "persistence-dir": `${dir}/persistence/alice`,
          "ledger-protocol-parameters": `${dir}/protocol-parameters.json`,
          "use-system-etcd": false,
          "api-transaction-timeout": 300,
          chain: {
            mode: "cardano",
            "cardano-signing-key": `${dir}/alice.cardano.sk`,
            "cardano-verification-keys": [`${dir}/bob.cardano.vk`],
            "contestation-period": 43200,
            "deposit-period": 3600,
            "deposit-activation": 3600,
            "unsynced-period": 21600,
            backend: { mode: "direct", "node-socket": `${dir}/node.socket`, "testnet-magic": 2 },
            "hydra-scripts-tx-id": [ZERO_TXID],
          },
        });
      },
    );
  });

  test("resolvePaths resolves relative fields, leaves absolute paths unchanged", () => {
    const base = cardanoOpts(
      {
        cardanoSigningKey: "cardano.sk",
        cardanoVerificationKeys: ["c.vk", "/abs/c2.vk"],
        chainBackendOptions: { kind: "direct", networkId: { type: "Testnet", magic: 2 }, nodeSocket: "node.socket" },
      },
      {
        hydraSigningKey: "hydra.sk",
        hydraVerificationKeys: ["h.vk", "/abs/h2.vk"],
        tlsCertPath: "cert.pem",
        tlsKeyPath: "/abs/key.pem",
        persistenceDir: "/abs/persist",
      },
    );
    const resolved = resolvePaths("/etc/hydra", base);
    expect(resolved.hydraSigningKey).toBe("/etc/hydra/hydra.sk");
    expect(resolved.hydraVerificationKeys).toEqual(["/etc/hydra/h.vk", "/abs/h2.vk"]);
    expect(resolved.tlsCertPath).toBe("/etc/hydra/cert.pem");
    expect(resolved.tlsKeyPath).toBe("/abs/key.pem");
    expect(resolved.persistenceDir).toBe("/abs/persist");
    const c = resolved.chainConfig;
    if (c.kind === "cardano") {
      expect(c.cardanoSigningKey).toBe("/etc/hydra/cardano.sk");
      expect(c.cardanoVerificationKeys).toEqual(["/etc/hydra/c.vk", "/abs/c2.vk"]);
      expect(c.chainBackendOptions).toEqual({
        kind: "direct",
        networkId: { type: "Testnet", magic: 2 },
        nodeSocket: "/etc/hydra/node.socket",
      });
    }
  });

  test("applyRunOptionsOverrides returns Either with Haskell conflict strings", () => {
    const r1 = applyRunOptionsOverrides(defaultRunOptions, {
      ...emptyOverrides(),
      chain: { ...emptyChainOverrides(), offlineHeadSeed: "0001" },
    });
    expect(r1.ok).toBe(true);
    if (r1.ok) expect(r1.value.chainConfig.kind).toBe("offline");

    const r2 = applyRunOptionsOverrides(defaultRunOptions, {
      ...emptyOverrides(),
      chain: { ...emptyChainOverrides(), nodeSocket: "n.socket", blockfrostProjectPath: "p.txt" },
    });
    expect(r2.ok).toBe(false);
    if (!r2.ok) expect(r2.error).toBe("Direct and Blockfrost backend flags cannot be combined");
  });
});

// ---------------------------------------------------------------------------
// Key files + protocol params loading
// ---------------------------------------------------------------------------

describe("key files + protocol params", () => {
  test("loads Hydra + Cardano keys like initEnvironment and derives parties/participants", () => {
    withTempDir((dir) => {
      const aliceHydra = generateSigningKey("alice");
      const bobHydra = generateSigningKey("bob");
      const aliceHydraVk: HydraVerificationKey = deriveVerificationKey(aliceHydra);
      const bobHydraVk = deriveVerificationKey(bobHydra);
      writeFileSync(join(dir, "alice.sk"), aliceHydra.toJson());
      writeFileSync(join(dir, "bob.vk"), bobHydraVk.toJson());
      writeFileSync(join(dir, "alice.vk"), aliceHydraVk.toJson());

      const aliceCardanoSeed = new Uint8Array(32).fill(1);
      const bobCardanoSeed = new Uint8Array(32).fill(2);
      const aliceCardanoVk = new Uint8Array(deriveEd25519PublicKey_sync(aliceCardanoSeed));
      const bobCardanoVk = new Uint8Array(deriveEd25519PublicKey_sync(bobCardanoSeed));
      writeFileSync(
        join(dir, "alice.cardano.sk"),
        JSON.stringify({
          type: "PaymentSigningKeyShelley_ed25519",
          description: "",
          cborHex: `5820${bytesToHex(aliceCardanoSeed)}`,
        }),
      );
      writeFileSync(
        join(dir, "bob.cardano.vk"),
        JSON.stringify({
          type: "PaymentVerificationKeyShelley_ed25519",
          description: "",
          cborHex: `5820${bytesToHex(bobCardanoVk)}`,
        }),
      );

      const args = [
        "--hydra-scripts-tx-id", ZERO_TXID,
        "--hydra-signing-key", join(dir, "alice.sk"),
        "--hydra-verification-key", join(dir, "bob.vk"),
        "--cardano-signing-key", join(dir, "alice.cardano.sk"),
        "--cardano-verification-key", join(dir, "bob.cardano.vk"),
      ];
      const { runConfig } = runFrom(args);
      const keys = loadNodeKeys(runConfig);
      expect(keys.hydra.party.vkey).toBe(deriveParty(aliceHydra).vkey);
      expect(keys.hydra.otherParties.map((p) => p.vkey)).toEqual([deriveParty(bobHydraVk).vkey]);
      expect(keys.hydra.verificationKeys.length).toBe(1);
      expect(keys.cardano).not.toBeNull();
      if (keys.cardano === null) throw new Error("expected cardano");
      expect(keys.cardano.signingKey.verificationKey).toEqual(aliceCardanoVk);
      expect(keys.cardano.verificationKey).toEqual(aliceCardanoVk);
      expect(keys.cardano.participants.map((p) => p.toHex())).toEqual([
        bytesToHex(new Uint8Array(blake2b_224(aliceCardanoVk))),
        bytesToHex(new Uint8Array(blake2b_224(bobCardanoVk))),
      ]);

      // Duplicate Hydra signing peer: own key also listed as verification key.
      const dupArgs = [
        "--hydra-scripts-tx-id", ZERO_TXID,
        "--hydra-signing-key", join(dir, "alice.sk"),
        "--hydra-verification-key", join(dir, "alice.vk"),
        "--cardano-signing-key", join(dir, "alice.cardano.sk"),
        "--cardano-verification-key", join(dir, "bob.cardano.vk"),
      ];
      const dup = runFrom(dupArgs);
      const dupErr = expectErrorCode(
        () => loadNodeKeys(dup.runConfig),
        "duplicate_signing_peer_keys",
        KeyLoadError as unknown as new (...args: never[]) => KeyLoadError,
      );
      expect(dupErr.message).toBe(
        "Each signing peer must have distinct Hydra and Cardano verification keys",
      );
    });
  });

  test("supports normal and extended Cardano key envelopes and rejects wrong type/length", () => {
    withTempDir((dir) => {
      const extSecret = new Uint8Array(64);
      for (let i = 0; i < 64; i++) extSecret[i] = (i * 7 + 3) & 0xff;
      const extPub = new Uint8Array(extendedToPublic(extSecret));
      const chainCode = new Uint8Array(32).fill(0xaa);
      const xprv = new Uint8Array(96);
      xprv.set(extSecret, 0);
      xprv.set(chainCode, 64);
      const xpub = new Uint8Array(64);
      xpub.set(extPub, 0);
      xpub.set(chainCode, 32);

      // Extended signing key envelope (5860 + 96 bytes) -> public via extendedToPublic.
      writeCardanoEnvelope(
        join(dir, "ext.sk"),
        "PaymentExtendedSigningKeyShelley_ed25519_bip32",
        xprv,
      );
      const extSk = readCardanoKeyFile(join(dir, "ext.sk"), "signing");
      expect(extSk.extended).toBe(true);
      expect(extSk.rawBytes.length).toBe(96);
      expect(extSk.verificationKey).toEqual(extPub);

      // Extended verification key envelope (5840 + 64-byte XPub) -> first 32 bytes.
      writeCardanoEnvelope(
        join(dir, "ext.vk"),
        "PaymentExtendedVerificationKeyShelley_ed25519_bip32",
        xpub,
      );
      const extVk = readCardanoKeyFile(join(dir, "ext.vk"), "verification");
      expect(extVk.extended).toBe(true);
      expect(extVk.verificationKey).toEqual(extPub);
      expect(extVk.keyHash).toEqual(new Uint8Array(blake2b_224(extPub)));

      writeFileSync(
        join(dir, "wrong-type.vk"),
        JSON.stringify({
          type: "PaymentSigningKeyShelley_ed25519",
          description: "",
          cborHex: `5820${bytesToHex(new Uint8Array(32).fill(1))}`,
        }),
      );
      expectErrorCode(
        () => readCardanoKeyFile(join(dir, "wrong-type.vk"), "verification"),
        "wrong_key_type",
        KeyLoadError as unknown as new (...args: never[]) => KeyLoadError,
      );

      writeFileSync(
        join(dir, "wrong-len.sk"),
        JSON.stringify({
          type: "PaymentSigningKeyShelley_ed25519",
          description: "",
          cborHex: `581f${bytesToHex(new Uint8Array(31).fill(1))}`,
        }),
      );
      expectErrorCode(
        () => readCardanoKeyFile(join(dir, "wrong-len.sk"), "signing"),
        "wrong_key_length",
        KeyLoadError as unknown as new (...args: never[]) => KeyLoadError,
      );
    });
  });

  test("loadProtocolParameters/loadLedgerEnv map the configured file with Hydra fee delta", () => {
    withTempDir((dir) => {
      const paramsPath = join(dir, "protocol-parameters.json");
      writeFileSync(paramsPath, protocolParamsJson());
      const args = [
        "--hydra-scripts-tx-id", ZERO_TXID,
        "--ledger-protocol-parameters", paramsPath,
      ];
      const { options, runConfig } = runFrom(args);
      const pp = loadProtocolParameters(options);
      expect(pp.txFeeFixed).toBe(0);
      expect(pp.txFeePerByte).toBe(0);
      expect(pp.utxoCostPerByte).toBe(0);
      expect(pp.maxTxSize).toBe(10250);
      const models = pp.costModels as unknown as { PlutusScriptV3?: unknown[] };
      expect(models.PlutusScriptV3?.length).toBe(297);
      const env = loadLedgerEnv(options);
      expect(env.ledgerSlotNo).toBe(0);
      expect(env.ledgerPp).toEqual(pp);
      expect(runConfig.options.ledgerConfig.cardanoLedgerProtocolParametersFile).toBe(paramsPath);

      // Invalid params keep the named LedgerParamsError field.
      const broken = JSON.parse(protocolParamsJson()) as Record<string, unknown>;
      delete broken.maxTxSize;
      const brokenPath = join(dir, "broken-params.json");
      writeFileSync(brokenPath, JSON.stringify(broken));
      const brokenOpts = cardanoOpts(
        {},
        { ledgerConfig: { cardanoLedgerProtocolParametersFile: brokenPath } },
      );
      let caught: unknown;
      try {
        loadProtocolParameters(brokenOpts);
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(LedgerParamsError);
      expect((caught as LedgerParamsError).field).toBe("maxTxSize");
    });
  });

  test("YAML config resolves ledger-protocol-parameters path; parseCli --config loads it", () => {
    withTempDir((dir) => {
      writeFileSync(join(dir, "params.json"), protocolParamsJson());
      const yamlPath = join(dir, "alice.yaml");
      writeFileSync(
        yamlPath,
        [
          'node-id: "alice"',
          "hydra-signing-key: alice.sk",
          'ledger-protocol-parameters: "params.json"',
          "chain:",
          "  mode: offline",
          '  offline-head-seed: "0001"',
        ].join("\n") + "\n",
      );
      const aliceSk = generateSigningKey("alice-config");
      writeFileSync(join(dir, "alice.sk"), aliceSk.toJson());
      const { options } = runFrom(["--config", yamlPath]);
      expect(options.nodeId).toBe("alice");
      expect(options.ledgerConfig.cardanoLedgerProtocolParametersFile).toBe(join(dir, "params.json"));
      expect(options.hydraSigningKey).toBe(join(dir, "alice.sk"));
      const pp = loadProtocolParameters(options);
      expect(pp.maxTxSize).toBe(10250);
    });
  });
});


// ---------------------------------------------------------------------------
// CLI main smoke (gen-hydra-key + run config ready with event lines)
// ---------------------------------------------------------------------------

describe("CLI main smoke", () => {
  test("gen-hydra-key writes .sk/.vk text envelopes that parse as Hydra keys", () => {
    withTempDir((dir) => {
      const base = join(dir, "my-key");
      const proc = Bun.spawnSync(["bun", "src/index.ts", "gen-hydra-key", "--output-file", base], {
        cwd: ROOT,
      });
      expect(proc.exitCode).toBe(0);
      expect(proc.stderr.toString()).toContain("event=cli_gen_hydra_key");
      const skText = readFileSync(`${base}.sk`, "utf8");
      const vkText = readFileSync(`${base}.vk`, "utf8");
      const parsedSk = JSON.parse(skText) as { type: string; cborHex: string };
      const parsedVk = JSON.parse(vkText) as { type: string; cborHex: string };
      expect(parsedSk.type).toBe("HydraSigningKey_ed25519");
      expect(parsedVk.type).toBe("HydraVerificationKey_ed25519");
      expect(parsedSk.cborHex.length).toBe(68);
      expect(parsedVk.cborHex.length).toBe(68);
      const sk = HydraSigningKey.fromHex(parsedSk.cborHex.slice(4));
      expect(deriveVerificationKey(sk).toHex()).toBe(parsedVk.cborHex.slice(4));
    });
  });

  test("run mode validates, loads keys + params, prints /config JSON, emits events", () => {
    withTempDir((dir) => {
      const aliceHydra = generateSigningKey("alice-run");
      writeFileSync(join(dir, "alice.sk"), aliceHydra.toJson());
      const cardanoSeed = new Uint8Array(32).fill(9);
      writeFileSync(
        join(dir, "alice.cardano.sk"),
        JSON.stringify({
          type: "PaymentSigningKeyShelley_ed25519",
          description: "",
          cborHex: `5820${bytesToHex(cardanoSeed)}`,
        }),
      );
      writeFileSync(join(dir, "params.json"), protocolParamsJson());
      const proc = Bun.spawnSync(
        [
          "bun",
          "src/index.ts",
          "--node-id", "smoke-1",
          "--hydra-signing-key", join(dir, "alice.sk"),
          "--cardano-signing-key", join(dir, "alice.cardano.sk"),
          "--hydra-scripts-tx-id", ZERO_TXID,
          "--ledger-protocol-parameters", join(dir, "params.json"),
          "--api-transaction-timeout", "300",
        ],
        { cwd: ROOT },
      );
      expect(proc.exitCode).toBe(0);
      const stdout = proc.stdout.toString();
      const doc = JSON.parse(stdout) as Record<string, unknown>;
      expect(doc["node-id"]).toBe("smoke-1");
      expect(doc["api-transaction-timeout"]).toBe(300);
      const chain = doc.chain as Record<string, unknown>;
      expect(chain.mode).toBe("cardano");
      expect(chain["hydra-scripts-tx-id"]).toEqual([ZERO_TXID]);
      const stderr = proc.stderr.toString();
      expect(stderr).toContain("event=cli_parse command=run node_id=smoke-1 backend=direct ok=true");
      expect(stderr).toContain("event=keys_loaded party=");
      expect(stderr).toContain("cardano_participants=1 ok=true");
      expect(stderr).toContain("event=ledger_params_loaded path=");
      expect(stderr).toContain("event=cli_run_config_ready node_id=smoke-1 backend=direct ok=true");
    });
  });

  test("run mode errors exit 1 with named code event", () => {
    const proc = Bun.spawnSync(
      ["bun", "src/index.ts", "--hydra-scripts-tx-id", ZERO_TXID, "--api-port", "99999"],
      { cwd: ROOT },
    );
    expect(proc.exitCode).toBe(1);
    expect(proc.stderr.toString()).toContain("event=cli_error code=invalid_port ok=false");
  });
});
