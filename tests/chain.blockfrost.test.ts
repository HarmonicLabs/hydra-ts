/**
 * Slice 41 — Blockfrost backend acceptance tests over recorded HTTP fixtures.
 *
 * A local Bun.serve fixture server replays recorded Blockfrost-shaped HTTP
 * responses (genesis, protocol parameters, blocks, era history, tx status,
 * tx UTxOs, paginated address UTxOs, the tx submit 429/400 error responses)
 * and records every request (method, path, query, headers, body). The tests
 * mirror the Hydra.Chain.Blockfrost + Hydra.Chain.Blockfrost.Client semantics:
 *
 *  1. tx submit retries: HTTP 429 full-jitter retry (1s base, 60s cap, 10
 *     retries, submit cumulative 120s limit), rate-limit observer counts every
 *     429 including the final exhausted response, non-429 HTTP 400 returns the
 *     rendered BlockfrostError fixture and is not retried;
 *  2. status confirm: GET /txs/{hash} 404 pending -> 200 confirmed;
 *     awaitIncluded retries under awaitPolicy then returns the tx or throws
 *     TimeoutOnUTxO; awaitUTxO awaits inclusion + address endpoint visibility;
 *     queryUTxOByTxIn waits for eventual consistency or FailedUTxOForHash;
 *  3. address UTxO pages: ?page&count pagination stops on a short page, 404 ->
 *     empty (upstream allPages catch); lovelace/asset/datum hash/inline datum/
 *     reference script conversion into ledger UTxOs;
 *  4. pparams parse: full Blockfrost Conway fields mapped to ledger-ts
 *     ProtocolParameters with exact rationals/cost_models_raw, plus the
 *     DecodeError and BlockfrostClientError (DeserialiseError) fixtures;
 *  5. genesis validation, network from /genesis network_magic (never the
 *     project file), project_id header = whole stripped file content,
 *     --blockfrost-url required errors equal the Hydra.Options fixtures;
 *  6. block/slot time: tip ChainPoint, genesis blockTime 20s + 20000ms retry
 *     delay, /network/eras era history slot <-> POSIX;
 *  7. smoke script named skip (`reason=no_blockfrost_key`, exit 0) without key.
 */
import { describe, expect, test } from "bun:test";
import {
  Credential,
  Hash32,
  TxOut,
  Value,
  Address,
  Script,
} from "@harmoniclabs/cardano-ledger-ts";
import { DataI } from "@harmoniclabs/plutus-data";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  APIBlockfrostError,
  BlockfrostBackend,
  BlockfrostException,
  BlockfrostProjectFileError,
  awaitPolicy,
  blockTimeRetryDelayMs,
  blockTimeRetryPolicy,
  blockTimeSeconds,
  blockfrostApiBase,
  blockfrostBackendConfigFromRunOptions,
  blockfrostRetryPolicy,
  blockfrostTxInOf,
  eraPosixMsToSlot,
  eraSlotToPosixMs,
  genesisChainInputs,
  isRetryable,
  parseBlockfrostGenesis,
  parseBlockfrostJson,
  parseBlockfrostProtocolParameters,
  parseNetworkEras,
  projectFromFileWithBaseUrl,
  requireBlockfrostBaseUrl,
  retrying,
  retryOnBlockfrostError,
  showApiBlockfrostError,
  submissionRetryPolicy,
  toCardanoNetworkId,
  type BlockfrostBackendOptions,
} from "../src/chain/blockfrost.ts";
import {
  BLOCKFROST_URL_MISSING_MESSAGE,
  InvalidOptionsError,
  OptionsError,
  PUBLISH_BLOCKFROST_URL_MISSING_MESSAGE,
  applyRunOptionsOverridesOrThrow,
  defaultRunOptions,
  parseCliTokens,
  parseRunConfig,
  publishOptionsFromOverrides,
  type RunOptions,
} from "../src/config/options.ts";
import { utcTimeToPosixSeconds } from "../src/headLogic/types.ts";

// ProtocolParameters surfaces unions in cardano-ledger-ts; these helpers read
// the concrete mapped shapes under test without loosening the source types.
const frac = (value: unknown): { num: bigint; den: bigint } => value as { num: bigint; den: bigint };
const budget = (value: unknown): { mem: bigint; cpu: bigint } => value as { mem: bigint; cpu: bigint };
const modelLength = (value: unknown): number => (value as unknown[]).length;
const modelValue = (value: unknown, index: number): number => (value as number[])[index]!;

// ---------------------------------------------------------------------------
// Recorded values / fixtures
// ---------------------------------------------------------------------------

const TX_HASH = "a1".repeat(32);
const TX_HASH_2 = "b2".repeat(32);
const TX_HASH_3 = "c3".repeat(32);
const OTHER_TX_HASH = "d4".repeat(32);
const BLOCK_HASH = "ab".repeat(32);
const DATUM_HASH = "33".repeat(32);
const DATUM_HASH_2 = "22".repeat(32);
const ZERO_TXID = "00".repeat(32);
const POLICY_B = "bb".repeat(28);
const POLICY_C = "cc".repeat(28);
const POLICY_D = "dd".repeat(28);
const ASSET_NAME_HEX = "010203";
const ASSET_NAME_TOK = "746f6b";

/** Valid testnet enterprise address (key hash 0x11*28). */
const TEST_ADDRESS = "addr_test1vqg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygxrcya6";
const OTHER_ADDRESS = "addr_test1vqenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvc9myyf9";

const GENESIS_PREPROD_FIXTURE = `{
  "network_magic": 1,
  "epoch_length": 432000,
  "slot_length": 1,
  "system_start": 1660057617,
  "active_slots_coefficient": 0.05,
  "security_param": 2160,
  "max_lovelace_supply": "45000000000000000",
  "update_quorum": 5,
  "slots_per_kes_period": 129600,
  "max_kes_evolutions": 62,
  "key_deposit": "2000000"
}`;

const GENESIS_MAINNET_FIXTURE = `{
  "network_magic": 764824073,
  "epoch_length": 432000,
  "slot_length": 1,
  "system_start": 1506448000,
  "active_slots_coefficient": 0.05,
  "security_param": 2160,
  "max_lovelace_supply": "45000000000000000",
  "update_quorum": 5,
  "slots_per_kes_period": 129600,
  "max_kes_evolutions": 62
}`;

const BLOCK_TIP_FIXTURE = `{
  "hash": "${BLOCK_HASH}",
  "height": 12345,
  "slot": 770844,
  "time": 1700000000,
  "confirmations": 3,
  "tx_count": 2,
  "size": 1234
}`;

const BLOCK_GENESIS_TIP_FIXTURE = `{
  "hash": "${BLOCK_HASH}",
  "height": null,
  "slot": null,
  "confirmations": 0,
  "tx_count": 0
}`;

const TX_FIXTURE = `{
  "hash": "${TX_HASH}",
  "block": "${BLOCK_HASH}",
  "block_height": 12345,
  "block_time": 1700000000,
  "slot": 770844,
  "confirmations": 3
}`;

function model(n: number, firstNegative = false): number[] {
  return Array.from({ length: n }, (_, i) => (firstNegative && i === 0 ? -900 : i));
}

/** Recorded Blockfrost protocol-parameters response shape (protocol-11: 332/332/350 models). */
function pparamsFixtureText(v1 = 332, v2 = 332, v3 = 350): string {
  return `{
  "epoch": 100,
  "min_fee_a": 44,
  "min_fee_b": 155381,
  "max_block_size": 90112,
  "max_tx_size": 16384,
  "max_block_header_size": 110,
  "key_deposit": "2000000",
  "pool_deposit": "500000000",
  "e_max": 18,
  "n_opt": 150,
  "a0": 0.71,
  "rho": 0.17857142857142855,
  "tau": 0.0,
  "protocol_major_ver": 11,
  "protocol_minor_ver": 0,
  "min_pool_cost": "0",
  "coins_per_utxo_size": "4310",
  "price_mem": 0.057,
  "price_step": 0.000721,
  "max_tx_ex_mem": 10000000,
  "max_tx_ex_steps": 10000000000,
  "max_block_ex_mem": 50000000,
  "max_block_ex_steps": 40000000000,
  "max_val_size": 5000,
  "collateral_percent": 150,
  "max_collateral_inputs": 3,
  "pool_voting_thresholds": {
    "pvt_motion_no_confidence": 0.51,
    "pvt_committee_normal": 0.5,
    "pvt_committee_no_confidence": 0.5,
    "pvt_hard_fork_initiation": 0.5,
    "pvtpp_security_group": 0.5
  },
  "drep_voting_thresholds": {
    "dvt_motion_no_confidence": 0.51,
    "dvt_committee_normal": 0.5,
    "dvt_committee_no_confidence": 0.5,
    "dvt_update_to_constitution": 0.5,
    "dvt_hard_fork_initiation": 0.5,
    "dvt_p_p_network_group": 0.5,
    "dvt_p_p_economic_group": 0.5,
    "dvt_p_p_technical_group": 0.5,
    "dvt_p_p_gov_group": 0.5,
    "dvt_treasury_withdrawal": 0.5
  },
  "committee_min_size": 7,
  "committee_max_term_length": 146,
  "gov_action_lifetime": 6,
  "gov_action_deposit": "100000000000",
  "drep_deposit": "1000000000",
  "drep_activity": 100,
  "min_fee_ref_script_cost_per_byte": 0.000003,
  "cost_models_raw": {
    "PlutusV1": ${JSON.stringify(model(v1))},
    "PlutusV2": ${JSON.stringify(model(v2))},
    "PlutusV3": ${JSON.stringify(model(v3, true))}
  }
}`;
}

const ERAS_FIXTURE = `[
  {
    "era_start": {"epoch": 0, "slot": 0, "time": 0},
    "era_end": {"epoch": 0, "slot": 0, "time": 0},
    "parameters": {"epoch_length": 100, "slot_length": 1, "safe_zone": 10}
  },
  {
    "era_start": {"epoch": 0, "slot": 0, "time": 1},
    "era_end": {"epoch": 10, "slot": 1000, "time": 1001},
    "parameters": {"epoch_length": 100, "slot_length": 1, "safe_zone": 10}
  }
]`;

const TX_UTXOS_FIXTURE = `{
  "hash": "${TX_HASH}",
  "inputs": [],
  "outputs": [
    {
      "output_index": 0,
      "address": "${TEST_ADDRESS}",
      "amount": [{"unit": "lovelace", "quantity": "2000000"}],
      "data_hash": "${DATUM_HASH}",
      "inline_datum": null,
      "reference_script_hash": null
    },
    {
      "output_index": 1,
      "address": "${TEST_ADDRESS}",
      "amount": [
        {"unit": "lovelace", "quantity": "1500000"},
        {"unit": "${POLICY_D}${ASSET_NAME_TOK}", "quantity": "7"}
      ],
      "data_hash": null,
      "inline_datum": "182a",
      "reference_script_hash": null
    }
  ]
}`;

function pageEntry(
  txHash: string,
  outputIndex: number,
  lovelace: string,
  extras: { asset?: boolean; datumHash?: string } = {},
): Record<string, unknown> {
  const amount: Array<{ unit: string; quantity: string }> = [{ unit: "lovelace", quantity: lovelace }];
  if (extras.asset === true) {
    amount.push({ unit: `${POLICY_C}${ASSET_NAME_HEX}`, quantity: "9" });
  }
  return {
    tx_hash: txHash,
    output_index: outputIndex,
    address: TEST_ADDRESS,
    amount,
    data_hash: extras.datumHash ?? null,
    inline_datum: null,
    reference_script_hash: null,
  };
}

const ADDRESS_PAGE_1 = JSON.stringify([
  pageEntry(TX_HASH, 0, "1000000"),
  pageEntry(TX_HASH_2, 1, "2000000", { asset: true }),
]);
const ADDRESS_PAGE_2 = JSON.stringify([pageEntry(TX_HASH_3, 0, "500000", { datumHash: DATUM_HASH_2 })]);

const SCRIPT_HASH = "42ad9d5ffaca5d74e97c3f4ffc8f8fae8876362ed86f24db328529f3";
const SCRIPT_CBOR_HEX = "8203454401020304";
const SCRIPT_ADDRESS = "addr_test1wpp2m82llt996a8f0sl5lly037hgsa3k9mvx7fxmx2zjnucpt7zhc";

const ADDRESS_SCRIPT_PAGE = JSON.stringify([
  {
    tx_hash: TX_HASH_2,
    output_index: 0,
    address: TEST_ADDRESS,
    amount: [{ unit: "lovelace", quantity: "3000000" }],
    data_hash: null,
    inline_datum: null,
    reference_script_hash: SCRIPT_HASH,
  },
]);

// ---------------------------------------------------------------------------
// Fixture HTTP server
// ---------------------------------------------------------------------------

interface MockRequest {
  readonly method: string;
  readonly path: string;
  readonly query: Record<string, string>;
  readonly headers: Record<string, string>;
  readonly body: Uint8Array;
}

interface MockReply {
  readonly status: number;
  readonly body: string;
  readonly contentType?: string;
}

interface MockServer {
  readonly url: string;
  readonly requests: MockRequest[];
  stop(): void;
}

function ok(body: string, status = 200): MockReply {
  return { status, body };
}

function startMock(handler: (request: MockRequest) => MockReply): MockServer {
  const requests: MockRequest[] = [];
  const server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    async fetch(request: Request): Promise<Response> {
      const url = new URL(request.url);
      const body = new Uint8Array(await request.arrayBuffer());
      const headers: Record<string, string> = {};
      request.headers.forEach((value, key) => {
        headers[key.toLowerCase()] = value;
      });
      const recorded: MockRequest = {
        method: request.method,
        path: url.pathname,
        query: Object.fromEntries(url.searchParams.entries()),
        headers,
        body,
      };
      requests.push(recorded);
      const reply = handler(recorded);
      return new Response(reply.body, {
        status: reply.status,
        headers: { "content-type": reply.contentType ?? "application/json" },
      });
    },
  });
  return {
    url: `http://127.0.0.1:${String(server.port)}`,
    requests,
    stop: () => server.stop(true),
  };
}

const INSTANT_SLEEP = async (_ms: number): Promise<void> => {};

interface SilentBackendOptions extends BlockfrostBackendOptions {
  readonly logger?: (line: string) => void;
}

function makeBackend(
  projectId: string,
  baseUrl: string,
  options: SilentBackendOptions = {},
): BlockfrostBackend {
  return new BlockfrostBackend(
    { apiKey: projectId, baseUrl },
    { logger: () => {}, sleep: INSTANT_SLEEP, random: () => 0, ...options },
  );
}

async function captureAsyncError(fn: () => Promise<unknown>): Promise<Error> {
  try {
    await fn();
  } catch (error) {
    if (error instanceof Error) return error;
    return new Error(String(error));
  }
  throw new Error("expected async call to reject");
}

function captureSyncError(fn: () => unknown): Error {
  try {
    fn();
  } catch (error) {
    if (error instanceof Error) return error;
    return new Error(String(error));
  }
  throw new Error("expected call to throw");
}

// ---------------------------------------------------------------------------
// 1. Project file + network from service
// ---------------------------------------------------------------------------

describe("Blockfrost project loading and network from service", () => {
  test("project file whole stripped content is the project_id header; base URL gets /api/v0", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bf-project-"));
    const projectFile = join(dir, "project.txt");
    writeFileSync(projectFile, "  preprod-abc123  \n", "utf8");
    try {
      const project = await projectFromFileWithBaseUrl("https://cardano-preprod.blockfrost.io/", projectFile);
      expect(project.apiKey).toBe("preprod-abc123");
      expect(project.baseUrl).toBe("https://cardano-preprod.blockfrost.io/");
      expect(blockfrostApiBase(project.baseUrl)).toBe("https://cardano-preprod.blockfrost.io/api/v0");
      const mock = startMock((request) => {
        if (request.path === "/api/v0/genesis") return ok(GENESIS_PREPROD_FIXTURE);
        return ok("[]");
      });
      try {
        expect(blockfrostApiBase(`${mock.url}/api/v0/`)).toBe(`${mock.url}/api/v0`);
        const backend = new BlockfrostBackend(
          { ...project, baseUrl: mock.url },
          {
            logger: () => {},
            sleep: INSTANT_SLEEP,
            random: () => 0,
          },
        );
        const network = await backend.queryNetworkId();
        expect(network).toEqual({ type: "Testnet", magic: 1 });
        expect(mock.requests.length).toBe(1);
        const first = mock.requests[0]!;
        expect(first.method).toBe("GET");
        expect(first.path).toBe("/api/v0/genesis");
        expect(first.headers["project_id"]).toBe("preprod-abc123");
        // Cached genesis: a second network query performs no HTTP request.
        expect(await backend.queryNetworkId()).toEqual({ type: "Testnet", magic: 1 });
        expect(mock.requests.length).toBe(1);
      } finally {
        mock.stop();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("empty project file errors equal fixture", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bf-project-"));
    const projectFile = join(dir, "empty.txt");
    writeFileSync(projectFile, "  \n", "utf8");
    try {
      const error = await captureAsyncError(() => projectFromFileWithBaseUrl("https://x", projectFile));
      expect(error).toBeInstanceOf(BlockfrostProjectFileError);
      expect((error as BlockfrostProjectFileError).code).toBe("empty_project_file");
      expect(error.message).toBe(`Blockfrost project file ${projectFile} is empty`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("network comes from GET /genesis network_magic, not from the project file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bf-project-"));
    const projectFile = join(dir, "project.txt");
    // The file content looks like a network name; only the header carries it.
    writeFileSync(projectFile, "mainnet\n", "utf8");
    try {
      const mock = startMock((request) => {
        if (request.path === "/api/v0/genesis") return ok(GENESIS_PREPROD_FIXTURE);
        return ok("{}");
      });
      try {
        const backend = await BlockfrostBackend.fromProjectFile(mock.url, projectFile, {
          logger: () => {},
          sleep: INSTANT_SLEEP,
          random: () => 0,
        });
        // Service says testnet magic 1 even though the file content says "mainnet".
        expect(await backend.queryNetworkId()).toEqual({ type: "Testnet", magic: 1 });
        expect(mock.requests[0]!.headers["project_id"]).toBe("mainnet");
        expect(mock.requests[0]!.path).toBe("/api/v0/genesis");
      } finally {
        mock.stop();
      }

      const mainnetMock = startMock((request) => {
        if (request.path === "/api/v0/genesis") return ok(GENESIS_MAINNET_FIXTURE);
        return ok("{}");
      });
      try {
        const mainnetBackend = await BlockfrostBackend.fromProjectFile(mainnetMock.url, projectFile, {
          logger: () => {},
          sleep: INSTANT_SLEEP,
          random: () => 0,
        });
        expect(await mainnetBackend.queryNetworkId()).toEqual({ type: "Mainnet" });
        expect(mainnetMock.requests[0]!.headers["project_id"]).toBe("mainnet");
      } finally {
        mainnetMock.stop();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("genesis validation errors equal providerFailure fixtures; block time 20s and 20000ms delay", () => {
    const base = {
      network_magic: 1,
      epoch_length: 432000,
      slot_length: 1,
      system_start: 1660057617,
      active_slots_coefficient: "0.05",
      security_param: 2160,
      max_lovelace_supply: "45000000000000000",
      update_quorum: 5,
      slots_per_kes_period: 129600,
      max_kes_evolutions: 62,
    };
    const parse = (override: Record<string, unknown>) =>
      parseBlockfrostGenesis({ ...base, ...override });

    const catches = (override: Record<string, unknown>): APIBlockfrostError =>
      captureSyncError(() => parse(override)) as APIBlockfrostError;
    expect(catches({ security_param: 0 })).toBeInstanceOf(APIBlockfrostError);
    expect(catches({ security_param: 0 }).code).toBe("BlockfrostClientError");
    expect(catches({ security_param: 0 }).inner?.code).toBe("DeserialiseError");
    expect(catches({ security_param: 0 }).inner?.detail).toBe("security parameter must be positive");
    expect(catches({ slot_length: 0 }).inner?.detail).toBe("slot length must be positive");
    expect(catches({ epoch_length: 0 }).inner?.detail).toBe("epoch length must be positive");
    expect(catches({ active_slots_coefficient: "0" }).inner?.detail).toBe(
      "active slots coefficient must be in (0,1]",
    );
    expect(catches({ active_slots_coefficient: "1.5" }).inner?.detail).toBe(
      "active slots coefficient must be in (0,1]",
    );
    expect(catches({ max_lovelace_supply: "-1" }).inner?.detail).toBe(
      "_genesisMaxLovelaceSupply must be non-negative: -1",
    );
    expect(isRetryable(catches({ security_param: 0 }))).toBe(false);

    const genesis = parseBlockfrostGenesis(parseBlockfrostJson(GENESIS_PREPROD_FIXTURE));
    expect(genesis.networkMagic).toBe(1n);
    expect(toCardanoNetworkId(genesis.networkMagic)).toEqual({ type: "Testnet", magic: 1 });
    expect(toCardanoNetworkId(764824073n)).toEqual({ type: "Mainnet" });
    expect(toCardanoNetworkId(2)).toEqual({ type: "Testnet", magic: 2 });
    expect(blockTimeSeconds(genesis)).toBe(20);
    expect(blockTimeRetryDelayMs(genesis)).toBe(20000);
    expect(blockTimeRetryPolicy(blockTimeSeconds(genesis))).toEqual({ constantDelayMs: 20000 });
    expect(genesisChainInputs(genesis)).toEqual({
      systemStartPosixMs: 1660057617000n,
      slotLengthMs: 1000n,
      startSlotNo: 0n,
      networkMagic: 1n,
    });
  });
});

// ---------------------------------------------------------------------------
// 2. tx submit retries / error fixtures
// ---------------------------------------------------------------------------

describe("Blockfrost tx submit retries and error fixtures", () => {
  test("429 x2 then 200 retries under submissionRetryPolicy and submits", async () => {
    const txBytes = new Uint8Array([0x84, 0x0d, 0x01, 0x02]);
    let calls = 0;
    const mock = startMock((request) => {
      if (request.path !== "/api/v0/tx/submit") return ok("{}", 404);
      calls += 1;
      if (calls < 3) {
        return {
          status: 429,
          body: `{"status_code": 429, "message": "Rate limit exceeded", "error": "Too Many Requests"}`,
        };
      }
      return ok(JSON.stringify(TX_HASH));
    });
    try {
      const logs: string[] = [];
      let rateLimits = 0;
      const backend = makeBackend("preprod-key", mock.url, {
        submissionPolicy: { baseDelayMs: 1, capDelayMs: 2 },
        onRateLimit: () => {
          rateLimits += 1;
        },
        logger: (line) => logs.push(line),
      });
      const result = await backend.submitViaBlockfrost(txBytes);
      expect(result).toEqual({ ok: true, txHash: TX_HASH });
      expect(mock.requests.length).toBe(3);
      expect(rateLimits).toBe(2);
      for (const request of mock.requests) {
        expect(request.method).toBe("POST");
        expect(request.path).toBe("/api/v0/tx/submit");
        expect(request.headers["project_id"]).toBe("preprod-key");
        expect(request.headers["content-type"]).toBe("application/cbor");
        expect(Array.from(request.body)).toEqual([0x84, 0x0d, 0x01, 0x02]);
      }
      expect(logs.filter((line) => line.startsWith("event=blockfrost_rate_limit")).length).toBe(2);
      expect(logs.some((line) => line.startsWith("event=blockfrost_submit") && line.includes(`tx_hash=${TX_HASH}`))).toBe(true);
    } finally {
      mock.stop();
    }
  });

  test("exhausted 429 counts the final response and fails with the BlockfrostRateLimited fixture", async () => {
    const mock = startMock(() => ({ status: 429, body: `{"status_code":429}` }));
    try {
      let rateLimits = 0;
      const backend = makeBackend("preprod-key", mock.url, {
        submissionPolicy: { maxRetries: 2, baseDelayMs: 1, capDelayMs: 2 },
        onRateLimit: () => {
          rateLimits += 1;
        },
      });
      const result = await backend.submitViaBlockfrost(new Uint8Array([0x01]));
      expect(result).toEqual({ ok: false, failureReason: "BlockfrostRateLimited" });
      // maxRetries 2 -> initial + 2 retries = 3 requests; every 429 is counted,
      // including the final exhausted response.
      expect(mock.requests.length).toBe(3);
      expect(rateLimits).toBe(3);
    } finally {
      mock.stop();
    }
  });

  test("submission cumulative delay limit (120s policy shape) stops after the limit plus one delay", async () => {
    const sleeps: number[] = [];
    const mock = startMock(() => ({ status: 429, body: `{"status_code":429}` }));
    try {
      let rateLimits = 0;
      const backend = makeBackend("preprod-key", mock.url, {
        submissionPolicy: {
          maxRetries: 10,
          baseDelayMs: 1,
          capDelayMs: 1000,
          cumulativeDelayMs: 2,
        },
        random: () => 1,
        sleep: async (ms) => {
          sleeps.push(ms);
        },
        onRateLimit: () => {
          rateLimits += 1;
        },
      });
      const result = await backend.submitViaBlockfrost(new Uint8Array([0x02]));
      expect(result).toEqual({ ok: false, failureReason: "BlockfrostRateLimited" });
      // delays: 1 (retry 0), 2 (retry 1) -> cumulative 3 >= 2 -> stop after attempt 3.
      expect(sleeps).toEqual([1, 2]);
      expect(mock.requests.length).toBe(3);
      expect(rateLimits).toBe(3);
    } finally {
      mock.stop();
    }
  });

  test("non-429 HTTP 400 returns the rendered BlockfrostError fixture and is not retried", async () => {
    const body = `{"message":"Invalid transaction","code":400}`;
    const mock = startMock(() => ({ status: 400, body }));
    try {
      const backend = makeBackend("preprod-key", mock.url, {
        submissionPolicy: { maxRetries: 10, baseDelayMs: 1, capDelayMs: 2 },
      });
      const result = await backend.submitViaBlockfrost(new Uint8Array([0x03]));
      const expected = `BlockfrostError ${JSON.stringify(`HTTP 400: ${body}`)}`;
      expect(result).toEqual({ ok: false, failureReason: expected });
      expect(mock.requests.length).toBe(1);
      if (result.ok) throw new Error("expected submit failure");
      expect(result.failureReason).toBe(showApiBlockfrostError(new APIBlockfrostError("BlockfrostError", {
        detail: `HTTP 400: ${body}`,
        httpStatus: 400,
      })));
    } finally {
      mock.stop();
    }
  });

  test("default policy constants match Hydra (10 retries, 1s base, 60s cap, 120s submit, 300s await/10s cap)", () => {
    expect(blockfrostRetryPolicy()).toEqual({ maxRetries: 10, baseDelayMs: 1000, capDelayMs: 60000 });
    expect(submissionRetryPolicy()).toEqual({
      maxRetries: 10,
      baseDelayMs: 1000,
      capDelayMs: 60000,
      cumulativeDelayMs: 120000,
    });
    expect(awaitPolicy()).toEqual({ baseDelayMs: 1000, capDelayMs: 10000, cumulativeDelayMs: 300000 });
    expect(isRetryable(new APIBlockfrostError("BlockfrostError", { detail: "x" }))).toBe(true);
    expect(
      isRetryable(
        new APIBlockfrostError("BlockfrostClientError", {
          inner: new BlockfrostException("DeserialiseError", "x"),
        }),
      ),
    ).toBe(false);
    expect(isRetryable(new APIBlockfrostError("DecodeError", { detail: "x" }))).toBe(false);
    for (const code of [
      "IncompleteBlock",
      "MissingBlockNo",
      "MissingBlockSlot",
      "BlockfrostRateLimited",
      "MissingNextBlockHash",
      "NotEnoughBlockConfirmations",
    ] as const) {
      expect(isRetryable(new APIBlockfrostError(code, { detail: "x" }))).toBe(true);
    }
  });

  test("retrying engine honors maxRetries (total = maxRetries + 1) and cumulative delay", async () => {
    let calls = 0;
    const result = await retrying(
      { maxRetries: 2, baseDelayMs: 1, capDelayMs: 2 },
      (value) => value === "retry",
      async () => {
        calls += 1;
        return "retry";
      },
      { sleep: INSTANT_SLEEP, random: () => 0 },
    );
    expect(result).toBe("retry");
    expect(calls).toBe(3);

    const sleeps: number[] = [];
    let delayedCalls = 0;
    await retrying(
      { baseDelayMs: 1, capDelayMs: 1000, cumulativeDelayMs: 2 },
      (value) => value === "retry",
      async () => {
        delayedCalls += 1;
        return "retry";
      },
      {
        sleep: async (ms) => {
          sleeps.push(ms);
        },
        random: () => 1,
      },
    );
    expect(sleeps).toEqual([1, 2]);
    expect(delayedCalls).toBe(3);
  });

  test("retryOnBlockfrostError retries BlockfrostError only and rethrows deterministic errors", async () => {
    let transientCalls = 0;
    const value = await retryOnBlockfrostError(
      { maxRetries: 2, baseDelayMs: 1, capDelayMs: 2 },
      async () => {
        transientCalls += 1;
        if (transientCalls < 2) {
          throw new APIBlockfrostError("BlockfrostError", { detail: "transient" });
        }
        return "ok";
      },
      { sleep: INSTANT_SLEEP, random: () => 0 },
    );
    expect(value).toBe("ok");
    expect(transientCalls).toBe(2);

    let deterministicCalls = 0;
    const error = await captureAsyncError(() =>
      retryOnBlockfrostError(
        { maxRetries: 3, baseDelayMs: 1, capDelayMs: 2 },
        async () => {
          deterministicCalls += 1;
          throw new APIBlockfrostError("DecodeError", { detail: "deterministic" });
        },
        { sleep: INSTANT_SLEEP, random: () => 0 },
      ),
    );
    expect(error).toBeInstanceOf(APIBlockfrostError);
    expect((error as APIBlockfrostError).code).toBe("DecodeError");
    expect(deterministicCalls).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// 3. tx status / confirm / await
// ---------------------------------------------------------------------------

describe("Blockfrost tx status, await confirmation and visibility", () => {
  test("getTxStatus maps 404 -> pending then 200 -> confirmed", async () => {
    let confirmed = false;
    const mock = startMock((request) => {
      if (request.path === `/api/v0/txs/${TX_HASH}`) {
        if (!confirmed) return { status: 404, body: `{"error":"Not Found"}` };
        return ok(TX_FIXTURE);
      }
      return ok("{}", 404);
    });
    try {
      const logs: string[] = [];
      const backend = makeBackend("preprod-key", mock.url, { logger: (line) => logs.push(line) });
      expect(await backend.getTxStatus(TX_HASH)).toEqual({ status: "pending" });
      confirmed = true;
      const status = await backend.getTxStatus(TX_HASH);
      expect(status.status).toBe("confirmed");
      expect(mock.requests.length).toBe(2);
      expect(mock.requests[0]!.path).toBe(`/api/v0/txs/${TX_HASH}`);
      expect(logs.some((line) => line.includes("status=pending"))).toBe(true);
      expect(logs.some((line) => line.includes("status=confirmed"))).toBe(true);
    } finally {
      mock.stop();
    }
  });

  test("awaitIncluded retries 404 then returns the confirmed tx", async () => {
    let calls = 0;
    const mock = startMock(() => {
      calls += 1;
      if (calls < 3) return { status: 404, body: `{"error":"Not Found"}` };
      return ok(TX_FIXTURE);
    });
    try {
      const logs: string[] = [];
      const backend = makeBackend("preprod-key", mock.url, {
        awaitRetryPolicy: { maxRetries: 5, baseDelayMs: 1, capDelayMs: 2 },
        logger: (line) => logs.push(line),
      });
      const tx = await backend.awaitIncluded(TX_HASH);
      expect(tx.hash).toBe(TX_HASH);
      expect(mock.requests.length).toBe(3);
      for (const request of mock.requests) {
        expect(request.path).toBe(`/api/v0/txs/${TX_HASH}`);
      }
      expect(logs.some((line) => line.includes("tx_status") && line.includes("status=pending"))).toBe(true);
      expect(logs.some((line) => line.includes("tx_status") && line.includes("status=confirmed"))).toBe(true);
    } finally {
      mock.stop();
    }
  });

  test("awaitIncluded exhaustion throws the TimeoutOnUTxO fixture error", async () => {
    const mock = startMock(() => ({ status: 404, body: `{"error":"Not Found"}` }));
    try {
      const backend = makeBackend("preprod-key", mock.url, {
        awaitRetryPolicy: { maxRetries: 2, baseDelayMs: 1, capDelayMs: 2 },
      });
      const error = await captureAsyncError(() => backend.awaitIncluded(TX_HASH));
      expect(error).toBeInstanceOf(APIBlockfrostError);
      const apiError = error as APIBlockfrostError;
      expect(apiError.code).toBe("BlockfrostClientError");
      expect(apiError.inner?.code).toBe("TimeoutOnUTxO");
      expect(apiError.inner?.detail).toBe(TX_HASH);
      expect(apiError.message).toBe(`BlockfrostClientError (TimeoutOnUTxO ${JSON.stringify(TX_HASH)})`);
      expect(mock.requests.length).toBe(3);
    } finally {
      mock.stop();
    }
  });

  test("queryUTxOByTxIn waits for /txs/{hash}/utxos eventual consistency and converts outputs", async () => {
    let txUtxoAttempts = 0;
    const mock = startMock((request) => {
      if (request.path === "/api/v0/genesis") return ok(GENESIS_PREPROD_FIXTURE);
      if (request.path === `/api/v0/txs/${TX_HASH}/utxos`) {
        txUtxoAttempts += 1;
        if (txUtxoAttempts === 1) return { status: 404, body: `{"error":"Not Found"}` };
        return ok(TX_UTXOS_FIXTURE);
      }
      return ok("{}", 404);
    });
    try {
      const backend = makeBackend("preprod-key", mock.url, {
        awaitRetryPolicy: { maxRetries: 3, baseDelayMs: 1, capDelayMs: 2 },
      });
      const utxos = await backend.queryUTxOByTxIn([blockfrostTxInOf(TX_HASH, 0)]);
      expect(utxos.length).toBe(2);
      const u0 = utxos[0]!;
      const u1 = utxos[1]!;
      expect(u0.utxoRef.toString()).toBe(`${TX_HASH}#0`);
      expect(u0.resolved.value.lovelaces).toBe(2_000_000n);
      expect(u0.resolved.address.toString()).toBe(TEST_ADDRESS);
      expect(u0.resolved.datum).toBeInstanceOf(Hash32);
      expect((u0.resolved.datum as Hash32).toString()).toBe(DATUM_HASH);

      expect(u1.utxoRef.toString()).toBe(`${TX_HASH}#1`);
      expect(u1.resolved.value.lovelaces).toBe(1_500_000n);
      expect(u1.resolved.value.get(POLICY_D, Uint8Array.from([0x74, 0x6f, 0x6b]))).toBe(7n);
      expect(u1.resolved.datum).toBeInstanceOf(DataI);
      expect((u1.resolved.datum as DataI).int).toBe(42n);

      expect(txUtxoAttempts).toBe(2);
      expect(mock.requests.filter((request) => request.path === "/api/v0/genesis").length).toBe(1);
    } finally {
      mock.stop();
    }
  });

  test("queryUTxOByTxIn exhaustion throws the FailedUTxOForHash fixture error", async () => {
    const mock = startMock((request) => {
      if (request.path === "/api/v0/genesis") return ok(GENESIS_PREPROD_FIXTURE);
      return { status: 404, body: `{"error":"Not Found"}` };
    });
    try {
      const backend = makeBackend("preprod-key", mock.url, {
        awaitRetryPolicy: { maxRetries: 2, baseDelayMs: 1, capDelayMs: 2 },
      });
      const error = await captureAsyncError(() => backend.queryUTxOByTxIn([blockfrostTxInOf(TX_HASH, 0)]));
      expect(error).toBeInstanceOf(APIBlockfrostError);
      expect((error as APIBlockfrostError).code).toBe("BlockfrostClientError");
      expect((error as APIBlockfrostError).inner?.code).toBe("FailedUTxOForHash");
      expect((error as APIBlockfrostError).inner?.detail).toBe(TX_HASH);
      expect(
        mock.requests.filter((request) => request.path === `/api/v0/txs/${TX_HASH}/utxos`).length,
      ).toBe(3);
    } finally {
      mock.stop();
    }
  });

  test("awaitUTxO awaits inclusion then waits for address-endpoint visibility of wanted inputs", async () => {
    let addressCalls = 0;
    const wanted = blockfrostTxInOf(TX_HASH, 0);
    const wantedEntry = pageEntry(TX_HASH, 0, "1000000");
    const firstPage = JSON.stringify([pageEntry(OTHER_TX_HASH, 0, "999999")]);
    const visiblePage = JSON.stringify([wantedEntry]);
    const mock = startMock((request) => {
      if (request.path === `/api/v0/txs/${TX_HASH}`) return ok(TX_FIXTURE);
      if (request.path === `/api/v0/addresses/${encodeURIComponent(TEST_ADDRESS)}/utxos`) {
        addressCalls += 1;
        return ok(addressCalls === 1 ? firstPage : visiblePage);
      }
      return ok("{}", 404);
    });
    try {
      const backend = makeBackend("preprod-key", mock.url, {
        awaitRetryPolicy: { maxRetries: 5, baseDelayMs: 1, capDelayMs: 2 },
      });
      const utxos = await backend.awaitUTxO(
        { type: "Testnet", magic: 1 },
        [TEST_ADDRESS],
        TX_HASH,
        { wantedInputSet: [wanted] },
      );
      expect(utxos.length).toBe(1);
      expect(utxos[0]!.utxoRef.toString()).toBe(`${TX_HASH}#0`);
      expect(addressCalls).toBe(2);
      expect(mock.requests[0]!.path).toBe(`/api/v0/txs/${TX_HASH}`);
    } finally {
      mock.stop();
    }
  });

  test("awaitUTxO without wanted inputs only awaits inclusion and returns address UTxOs", async () => {
    const mock = startMock((request) => {
      if (request.path === `/api/v0/txs/${TX_HASH}`) return ok(TX_FIXTURE);
      if (request.path === `/api/v0/addresses/${encodeURIComponent(TEST_ADDRESS)}/utxos`) {
        return ok(ADDRESS_PAGE_1);
      }
      return ok("{}", 404);
    });
    try {
      const backend = makeBackend("preprod-key", mock.url, {
        awaitRetryPolicy: { maxRetries: 2, baseDelayMs: 1, capDelayMs: 2 },
      });
      const utxos = await backend.awaitUTxO({ type: "Testnet", magic: 1 }, [TEST_ADDRESS], TX_HASH);
      expect(utxos.length).toBe(2);
      expect(mock.requests.filter((request) => request.path.includes("/utxos")).length).toBe(1);
      expect(mock.requests.filter((request) => request.path === `/api/v0/txs/${TX_HASH}`).length).toBe(1);
    } finally {
      mock.stop();
    }
  });

  test("awaitTransaction queries network from service genesis then awaits inclusion + UTxOs", async () => {
    const mock = startMock((request) => {
      if (request.path === "/api/v0/genesis") return ok(GENESIS_PREPROD_FIXTURE);
      if (request.path === `/api/v0/txs/${TX_HASH}`) return ok(TX_FIXTURE);
      if (request.path === `/api/v0/addresses/${encodeURIComponent(TEST_ADDRESS)}/utxos`) {
        return ok(ADDRESS_PAGE_1);
      }
      return ok("{}", 404);
    });
    try {
      const backend = makeBackend("preprod-key", mock.url, {
        awaitRetryPolicy: { maxRetries: 2, baseDelayMs: 1, capDelayMs: 2 },
      });
      const utxos = await backend.awaitTransaction(TX_HASH, [TEST_ADDRESS]);
      expect(utxos.length).toBe(2);
      expect(mock.requests[0]!.path).toBe("/api/v0/genesis");
    } finally {
      mock.stop();
    }
  });
});

// ---------------------------------------------------------------------------
// 4. Address UTxO pages / conversion
// ---------------------------------------------------------------------------

describe("Blockfrost address UTxO pages and conversion", () => {
  test("pages by ?page&count until a short page; decodes lovelace, assets and datum hash", async () => {
    const mock = startMock((request) => {
      if (request.path === `/api/v0/addresses/${encodeURIComponent(TEST_ADDRESS)}/utxos`) {
        if (request.query["page"] === "1") return ok(ADDRESS_PAGE_1);
        if (request.query["page"] === "2") return ok(ADDRESS_PAGE_2);
        return ok("[]");
      }
      return ok("{}", 404);
    });
    try {
      const backend = makeBackend("preprod-key", mock.url);
      const utxos = await backend.queryAddressUTxO(
        { type: "Testnet", magic: 1 },
        TEST_ADDRESS,
        { count: 2 },
      );
      expect(utxos.length).toBe(3);
      expect(mock.requests.length).toBe(2);
      expect(mock.requests[0]!.query).toEqual({ page: "1", count: "2" });
      expect(mock.requests[1]!.query).toEqual({ page: "2", count: "2" });

      const u0 = utxos[0]!;
      const u1 = utxos[1]!;
      const u2 = utxos[2]!;
      expect(u0.utxoRef.toString()).toBe(`${TX_HASH}#0`);
      expect(u0.resolved.value.lovelaces).toBe(1_000_000n);
      expect(u0.resolved.address.toString()).toBe(TEST_ADDRESS);
      expect(u0.resolved.datum).toBeUndefined();

      expect(u1.utxoRef.toString()).toBe(`${TX_HASH_2}#1`);
      expect(u1.resolved.value.lovelaces).toBe(2_000_000n);
      expect(u1.resolved.value.get(POLICY_C, Uint8Array.from([0x01, 0x02, 0x03]))).toBe(9n);

      expect(u2.utxoRef.toString()).toBe(`${TX_HASH_3}#0`);
      expect(u2.resolved.value.lovelaces).toBe(500_000n);
      expect(u2.resolved.datum).toBeInstanceOf(Hash32);
      expect((u2.resolved.datum as Hash32).toString()).toBe(DATUM_HASH_2);
    } finally {
      mock.stop();
    }
  });

  test("address UTxO 404 returns empty (upstream allPages catch)", async () => {
    const mock = startMock(() => ({ status: 404, body: `{"error":"Not Found"}` }));
    try {
      const backend = makeBackend("preprod-key", mock.url);
      const utxos = await backend.queryAddressUTxO(
        { type: "Testnet", magic: 1 },
        TEST_ADDRESS,
        { count: 2 },
      );
      expect(utxos).toEqual([]);
      expect(mock.requests.length).toBe(1);
    } finally {
      mock.stop();
    }
  });

  test("a later page 404 yields the empty list across allPages", async () => {
    const mock = startMock((request) => {
      if (request.query["page"] === "1") return ok(ADDRESS_PAGE_1);
      return { status: 404, body: `{"error":"Not Found"}` };
    });
    try {
      const backend = makeBackend("preprod-key", mock.url);
      const utxos = await backend.queryAddressUTxO(
        { type: "Testnet", magic: 1 },
        TEST_ADDRESS,
        { count: 2 },
      );
      expect(utxos).toEqual([]);
      expect(mock.requests.length).toBe(2);
    } finally {
      mock.stop();
    }
  });

  test("reference script output fetches /scripts/{hash}/cbor and rebuilds at script address", async () => {
    const mock = startMock((request) => {
      if (request.path === `/api/v0/addresses/${encodeURIComponent(TEST_ADDRESS)}/utxos`) {
        return ok(ADDRESS_SCRIPT_PAGE);
      }
      if (request.path === `/api/v0/scripts/${SCRIPT_HASH}/cbor`) {
        return ok(JSON.stringify({ cbor: SCRIPT_CBOR_HEX }));
      }
      return ok("{}", 404);
    });
    try {
      const backend = makeBackend("preprod-key", mock.url);
      const utxos = await backend.queryAddressUTxO(
        { type: "Testnet", magic: 1 },
        TEST_ADDRESS,
        { count: 100 },
      );
      expect(utxos.length).toBe(1);
      const out = utxos[0]!;
      expect(out.resolved.address.toString()).toBe(SCRIPT_ADDRESS);
      expect(out.resolved.refScript).toBeInstanceOf(Script);
      expect((out.resolved.refScript as Script).hash.toString()).toBe(SCRIPT_HASH);
      const scriptRequest = mock.requests.find((request) => request.path.startsWith("/api/v0/scripts/"));
      expect(scriptRequest).toBeDefined();
      expect(scriptRequest!.path).toBe(`/api/v0/scripts/${SCRIPT_HASH}/cbor`);
    } finally {
      mock.stop();
    }
  });

  test("queryUTxO dedupes addresses and uses the service-derived network", async () => {
    const mock = startMock((request) => {
      if (request.path === "/api/v0/genesis") return ok(GENESIS_PREPROD_FIXTURE);
      if (request.path === `/api/v0/addresses/${encodeURIComponent(TEST_ADDRESS)}/utxos`) {
        return ok(ADDRESS_PAGE_1);
      }
      if (request.path === `/api/v0/addresses/${encodeURIComponent(OTHER_ADDRESS)}/utxos`) {
        return ok("[]");
      }
      return ok("{}", 404);
    });
    try {
      const backend = makeBackend("preprod-key", mock.url);
      const utxos = await backend.queryUTxO([TEST_ADDRESS, OTHER_ADDRESS, TEST_ADDRESS], { count: 100 });
      expect(utxos.length).toBe(2);
      expect(
        mock.requests.filter((request) => request.path.includes(encodeURIComponent(TEST_ADDRESS))).length,
      ).toBe(1);
    } finally {
      mock.stop();
    }
  });
});

// ---------------------------------------------------------------------------
// 5. Protocol parameters parse
// ---------------------------------------------------------------------------

describe("Blockfrost protocol parameters parse", () => {
  test("maps the full recorded protocol-11 response (332/332/350 models) to ledger-ts ProtocolParameters", async () => {
    const mock = startMock((request) => {
      if (request.path === "/api/v0/epochs/latest/parameters") return ok(pparamsFixtureText());
      return ok("{}", 404);
    });
    try {
      const backend = makeBackend("preprod-key", mock.url);
      const pp = await backend.queryProtocolParameters();
      expect(mock.requests.length).toBe(1);
      expect(mock.requests[0]!.path).toBe("/api/v0/epochs/latest/parameters");
      expect(mock.requests[0]!.headers["project_id"]).toBe("preprod-key");

      expect(pp.txFeePerByte).toBe(44);
      expect(pp.txFeeFixed).toBe(155381);
      expect(pp.maxBlockBodySize).toBe(90112);
      expect(pp.maxTxSize).toBe(16384);
      expect(pp.maxBlockHeaderSize).toBe(110);
      expect(pp.stakeAddressDeposit).toBe(2_000_000);
      expect(pp.stakePoolDeposit).toBe(500_000_000);
      expect(pp.poolRetireMaxEpoch).toBe(18);
      expect(pp.stakePoolTargetNum).toBe(150);
      expect(pp.minPoolCost).toBe(0);
      expect(pp.utxoCostPerByte).toBe(4310);
      expect(pp.maxValueSize).toBe(5000);
      expect(pp.collateralPercentage).toBe(150);
      expect(pp.maxCollateralInputs).toBe(3);
      expect(pp.protocolVersion).toEqual({ major: 11, minor: 0 });

      // Exact rationals (Haskell boundRational): 71/100 etc.
      const a0 = frac(pp.poolPledgeInfluence);
      expect(a0.num).toBe(71n);
      expect(a0.den).toBe(100n);
      const rho = frac(pp.monetaryExpansion);
      expect(rho.num).toBe(3571428571428571n);
      expect(rho.den).toBe(20000000000000000n);
      const tau = frac(pp.treasuryCut);
      expect(tau.num).toBe(0n);
      expect(tau.den).toBe(1n);
      const refScriptCost = frac(pp.minfeeRefScriptCostPerByte);
      expect(refScriptCost.num).toBe(3n);
      expect(refScriptCost.den).toBe(1_000_000n);

      // Execution units: memory -> mem, steps -> cpu; prices 57/1000 and 721/1e6.
      const prices = pp.executionUnitPrices as unknown as [unknown, unknown];
      expect(frac(prices[0]).num).toBe(57n);
      expect(frac(prices[0]).den).toBe(1000n);
      expect(frac(prices[1]).num).toBe(721n);
      expect(frac(prices[1]).den).toBe(1_000_000n);
      const txBudget = budget(pp.maxTxExecutionUnits);
      expect(txBudget.mem).toBe(10_000_000n);
      expect(txBudget.cpu).toBe(10_000_000_000n);
      const blockBudget = budget(pp.maxBlockExecutionUnits);
      expect(blockBudget.mem).toBe(50_000_000n);
      expect(blockBudget.cpu).toBe(40_000_000_000n);

      // Voting thresholds: 51/100 and 1/2.
      const pvtMotion = frac(pp.poolVotingThresholds.motionNoConfidence);
      expect(pvtMotion.num).toBe(51n);
      expect(pvtMotion.den).toBe(100n);
      const pvtSecurity = frac(pp.poolVotingThresholds.securityRelevantVotingThresholds);
      expect(pvtSecurity.num).toBe(1n);
      expect(pvtSecurity.den).toBe(2n);
      const dvtMotion = frac(pp.drepVotingThresholds.motionNoConfidence);
      expect(dvtMotion.num).toBe(51n);
      const dvtUpdate = frac(pp.drepVotingThresholds.updateConstitution);
      expect(dvtUpdate.num).toBe(1n);
      expect(dvtUpdate.den).toBe(2n);
      const dvtTreasury = frac(pp.drepVotingThresholds.treasuryWithdrawal);
      expect(dvtTreasury.num).toBe(1n);
      expect(dvtTreasury.den).toBe(2n);

      // Governance fields / deposits.
      expect(pp.minCommitteSize).toBe(7);
      expect(pp.committeeTermLimit).toBe(146);
      expect(pp.governanceActionValidityPeriod).toBe(6);
      expect(pp.governanceActionDeposit).toBe(100_000_000_000n);
      expect(pp.drepDeposit).toBe(1_000_000_000);
      expect(pp.drepActivityPeriod).toBe(100);

      // Cost models raw: protocol-11 extended V1/V2 332, V3 350 incl. negative -900.
      const costModels = pp.costModels as unknown as Record<string, unknown>;
      expect(modelLength(costModels.PlutusScriptV1)).toBe(332);
      expect(modelLength(costModels.PlutusScriptV2)).toBe(332);
      expect(modelLength(costModels.PlutusScriptV3)).toBe(350);
      expect(modelValue(costModels.PlutusScriptV3, 0)).toBe(-900);
    } finally {
      mock.stop();
    }
  });

  test("accepts protocol-10 297-entry V3 models and extended V1/V2 models", () => {
    const pp10 = parseBlockfrostProtocolParameters(
      parseBlockfrostJson(pparamsFixtureText(166, 175, 297)),
    );
    const cm10 = pp10.costModels as unknown as Record<string, unknown>;
    expect(modelLength(cm10.PlutusScriptV1)).toBe(166);
    expect(modelLength(cm10.PlutusScriptV2)).toBe(175);
    expect(modelLength(cm10.PlutusScriptV3)).toBe(297);
  });

  test("parseNetworkEras filters empty eras before validating parameters", () => {
    const raw = JSON.stringify([
      {
        era_start: { epoch: 0, slot: 0, time: 0 },
        era_end: { epoch: 0, slot: 0, time: 0 },
        // empty era with parameters omitted entirely must be skipped
      },
      {
        era_start: { epoch: 0, slot: 0, time: 1 },
        era_end: { epoch: 10, slot: 1000, time: 1001 },
        parameters: { epoch_length: 100, slot_length: 1, safe_zone: 10 },
      },
    ]);
    const history = parseNetworkEras(parseBlockfrostJson(raw));
    expect(history.summaries).toHaveLength(1);
    expect(history.summaries[0]!.params.epochLength).toBe(100n);
  });

  test("getGenesis retries after a failed fetch instead of caching the rejection", async () => {
    let calls = 0;
    const mock = startMock((request) => {
      if (request.path !== "/api/v0/genesis") return ok("{}", 404);
      calls += 1;
      if (calls === 1) {
        return ok(
          JSON.stringify({ status_code: 400, message: "boom", error: "Bad Request" }),
          400,
        );
      }
      return ok(GENESIS_PREPROD_FIXTURE);
    });
    try {
      const backend = makeBackend("preprod-key", mock.url);
      await expect(backend.getGenesis()).rejects.toThrow();
      const genesis = await backend.getGenesis();
      expect(calls).toBe(2);
      expect(genesis.networkMagic).toBe(1n);
    } finally {
      mock.stop();
    }
  });

  test("queryEpochProtocolMajor validates the epoch and returns protocol_major_ver", async () => {
    const mock = startMock((request) => {
      if (request.path === "/api/v0/epochs/123/parameters") {
        return ok(JSON.stringify({ epoch: 123, protocol_major_ver: 10 }));
      }
      if (request.path === "/api/v0/epochs/124/parameters") {
        return ok(JSON.stringify({ epoch: 122, protocol_major_ver: 10 }));
      }
      return ok("{}", 404);
    });
    try {
      const backend = makeBackend("preprod-key", mock.url);
      expect(await backend.queryEpochProtocolMajor(123)).toBe(10);
      const error = await captureAsyncError(() => backend.queryEpochProtocolMajor(124));
      expect(error).toBeInstanceOf(APIBlockfrostError);
      expect((error as APIBlockfrostError).code).toBe("BlockfrostClientError");
      expect((error as APIBlockfrostError).inner?.code).toBe("DeserialiseError");
      expect((error as APIBlockfrostError).inner?.detail).toBe(
        "Blockfrost returned parameters for a different epoch",
      );
    } finally {
      mock.stop();
    }
  });

  test("negative integer -> BlockfrostClientError DeserialiseError fixture", () => {
    const text = pparamsFixtureText().replace('"min_fee_a": 44', '"min_fee_a": -44');
    const error = captureSyncError(() => parseBlockfrostProtocolParameters(parseBlockfrostJson(text)));
    expect(error).toBeInstanceOf(APIBlockfrostError);
    expect((error as APIBlockfrostError).code).toBe("BlockfrostClientError");
    expect((error as APIBlockfrostError).inner?.code).toBe("DeserialiseError");
    expect((error as APIBlockfrostError).inner?.detail).toBe("min_fee_a must be non-negative: -44");
    expect(isRetryable(error as APIBlockfrostError)).toBe(false);
  });

  test("out-of-range rational (tau 1.5) -> DecodeError fixture", () => {
    const text = pparamsFixtureText().replace('"tau": 0.0', '"tau": 1.5');
    const error = captureSyncError(() => parseBlockfrostProtocolParameters(parseBlockfrostJson(text)));
    expect(error).toBeInstanceOf(APIBlockfrostError);
    expect((error as APIBlockfrostError).code).toBe("DecodeError");
    expect((error as APIBlockfrostError).detail).toBe("Could not decode some values appropriately.");
    expect((error as APIBlockfrostError).message).toBe(
      'DecodeError "Could not decode some values appropriately."',
    );
    expect(isRetryable(error as APIBlockfrostError)).toBe(false);
  });

  test("unsupported cost-model script type -> BlockfrostClientError DeserialiseError", () => {
    const text = pparamsFixtureText().replace('"PlutusV1":', '"Timelock":');
    const error = captureSyncError(() => parseBlockfrostProtocolParameters(parseBlockfrostJson(text)));
    expect(error).toBeInstanceOf(APIBlockfrostError);
    expect((error as APIBlockfrostError).code).toBe("BlockfrostClientError");
    expect((error as APIBlockfrostError).inner?.code).toBe("DeserialiseError");
    expect((error as APIBlockfrostError).inner?.detail).toBe("unsupported cost-model language");
  });

  test("exact JSON parser preserves >2^53 integers and decimal rational literal text", () => {
    const parsed = parseBlockfrostJson(
      '{"big": 9007199254740993, "neg": -900, "dec": 0.17857142857142855, "nested": [1, "x", null]}',
    ) as { big: unknown; neg: unknown; dec: unknown; nested: unknown[] };
    expect(parsed.big).toBe(9007199254740993n);
    expect(parsed.neg).toBe(-900);
    expect(parsed.dec).toBe("0.17857142857142855");
    expect(parsed.nested).toEqual([1, "x", null]);
  });
});

// ---------------------------------------------------------------------------
// 6. Block/slot time + era history
// ---------------------------------------------------------------------------

describe("Blockfrost block/slot time, tip and era history", () => {
  test("queryTip maps /blocks/latest to ChainPoint; null slot/height -> genesis", async () => {
    const mock = startMock((request) => {
      if (request.path === "/api/v0/blocks/latest") return ok(BLOCK_TIP_FIXTURE);
      return ok("{}", 404);
    });
    try {
      const backend = makeBackend("preprod-key", mock.url);
      const tip = await backend.queryTip();
      expect(tip.kind).toBe("ChainPoint");
      if (tip.kind === "ChainPoint") {
        expect(tip.slot).toBe(770844n);
        expect(Array.from(tip.hash)).toEqual(Array.from({ length: 32 }, () => 0xab));
      }
      expect(mock.requests[0]!.path).toBe("/api/v0/blocks/latest");
    } finally {
      mock.stop();
    }

    const genesisMock = startMock(() => ok(BLOCK_GENESIS_TIP_FIXTURE));
    try {
      const backend = makeBackend("preprod-key", genesisMock.url);
      expect(await backend.queryTip()).toEqual({ kind: "ChainPointAtGenesis" });
    } finally {
      genesisMock.stop();
    }
  });

  test("querySystemStart and getBlockTime use the cached genesis", async () => {
    const mock = startMock((request) => {
      if (request.path === "/api/v0/genesis") return ok(GENESIS_PREPROD_FIXTURE);
      return ok("{}", 404);
    });
    try {
      const backend = makeBackend("preprod-key", mock.url);
      const systemStart = await backend.querySystemStart();
      expect(utcTimeToPosixSeconds(systemStart)).toBe(1660057617n);
      expect(await backend.getBlockTime()).toBe(20);
      expect(mock.requests.length).toBe(1);
    } finally {
      mock.stop();
    }
  });

  test("queryEraHistory filters empty eras and converts slot <-> POSIX", async () => {
    const mock = startMock((request) => {
      if (request.path === "/api/v0/network/eras") return ok(ERAS_FIXTURE);
      return ok("{}", 404);
    });
    try {
      const backend = makeBackend("preprod-key", mock.url);
      const history = await backend.queryEraHistory();
      expect(history.summaries.length).toBe(1);
      const era = history.summaries[0]!;
      expect(era.start.slot).toBe(0n);
      expect(era.end.slot).toBe(1000n);
      expect(era.start.timeSeconds).toBe(1);
      expect(era.params.epochLength).toBe(100n);
      expect(era.params.slotLengthSeconds).toBe(1);
      expect(era.params.safeZone).toBe(10n);

      const systemStartPosixMs = 1660057617000n;
      // slot 500: start time 1s + 500 slots = 501s after system start.
      expect(eraSlotToPosixMs(history, systemStartPosixMs, 500n)).toBe(1660057617000n + 501000n);
      expect(eraPosixMsToSlot(history, systemStartPosixMs, 1660057617000n + 501000n)).toBe(500n);
      expect(eraSlotToPosixMs(history, systemStartPosixMs, 1000n)).toBeNull();
      expect(eraPosixMsToSlot(history, systemStartPosixMs, systemStartPosixMs - 1n)).toBeNull();
    } finally {
      mock.stop();
    }
  });

  test("era history validation errors (reversed bounds, empty history)", () => {
    const reversed = JSON.stringify([
      {
        era_start: { epoch: 1, slot: 100, time: 100 },
        era_end: { epoch: 0, slot: 50, time: 50 },
        parameters: { epoch_length: 100, slot_length: 1, safe_zone: 10 },
      },
    ]);
    const reversedError = captureSyncError(() => parseNetworkEras(parseBlockfrostJson(reversed)));
    expect(reversedError).toBeInstanceOf(APIBlockfrostError);
    expect((reversedError as APIBlockfrostError).code).toBe("BlockfrostClientError");
    expect((reversedError as APIBlockfrostError).inner?.code).toBe("DeserialiseError");
    expect((reversedError as APIBlockfrostError).inner?.detail).toBe("era bounds are reversed");

    const empty = JSON.stringify([
      {
        era_start: { epoch: 0, slot: 0, time: 0 },
        era_end: { epoch: 0, slot: 0, time: 0 },
        parameters: { epoch_length: 100, slot_length: 1, safe_zone: 10 },
      },
    ]);
    const emptyError = captureSyncError(() => parseNetworkEras(parseBlockfrostJson(empty)));
    expect(emptyError).toBeInstanceOf(APIBlockfrostError);
    expect((emptyError as APIBlockfrostError).code).toBe("BlockfrostClientError");
    expect((emptyError as APIBlockfrostError).inner?.code).toBe("FailedEraHistory");
  });

  test("time tooling matches fixture values", () => {
    const genesis = parseBlockfrostGenesis(parseBlockfrostJson(GENESIS_PREPROD_FIXTURE));
    expect(blockTimeSeconds(genesis)).toBe(20);
    expect(blockTimeRetryDelayMs(genesis)).toBe(20000);
    expect(blockTimeRetryPolicy(20)).toEqual({ constantDelayMs: 20000 });
    expect(Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x11))).toString()).toBe(TEST_ADDRESS);
    expect(Value.lovelaces(1n).lovelaces).toBe(1n);
    expect(new TxOut({ address: Address.fromString(TEST_ADDRESS), value: Value.lovelaces(1n) }).value.lovelaces).toBe(1n);
  });
});

// ---------------------------------------------------------------------------
// 7. --blockfrost / --blockfrost-url option handling (errors equal fixture)
// ---------------------------------------------------------------------------

describe("Blockfrost CLI/config flags: --blockfrost-url required errors equal fixtures", () => {
  const EXPECTED_URL_MISSING =
    "The Blockfrost backend needs a base URL: pass --blockfrost-url, or set base-url under chain.backend in the --config file. For Blockfrost itself use https://cardano-<network>.blockfrost.io (mainnet, preprod or preview)";
  const EXPECTED_PUBLISH_URL_MISSING =
    "--blockfrost needs --blockfrost-url. For Blockfrost itself use https://cardano-<network>.blockfrost.io (mainnet, preprod or preview)";

  function withHydraScripts(args: readonly string[]): RunOptions {
    return applyRunOptionsOverridesOrThrow(
      defaultRunOptions,
      parseCliTokens(["--hydra-scripts-tx-id", ZERO_TXID, ...args]).overrides,
    );
  }

  test("fixture messages equal Hydra.Options constants", () => {
    expect(BLOCKFROST_URL_MISSING_MESSAGE).toBe(EXPECTED_URL_MISSING);
    expect(PUBLISH_BLOCKFROST_URL_MISSING_MESSAGE).toBe(EXPECTED_PUBLISH_URL_MISSING);
  });

  test("parseRunConfig rejects missing --blockfrost-url with BlockfrostUrlMissing fixture", () => {
    const merged = withHydraScripts(["--blockfrost", "project.txt"]);
    const result = parseRunConfig(merged);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error).toBeInstanceOf(InvalidOptionsError);
      expect(result.error.code).toBe("BlockfrostUrlMissing");
      expect(result.error.message).toBe(EXPECTED_URL_MISSING);
    }
    const backendError = captureSyncError(() => blockfrostBackendConfigFromRunOptions(merged));
    expect(backendError).toBeInstanceOf(InvalidOptionsError);
    expect((backendError as InvalidOptionsError).code).toBe("BlockfrostUrlMissing");
    expect(backendError.message).toBe(EXPECTED_URL_MISSING);
  });

  test("publish-scripts rejects --blockfrost without --blockfrost-url with publish fixture", () => {
    const tokens = parseCliTokens(["publish-scripts", "--blockfrost", "project.txt"]);
    const error = captureSyncError(() => publishOptionsFromOverrides(tokens.overrides));
    expect(error).toBeInstanceOf(OptionsError);
    expect((error as OptionsError).code).toBe("publish_blockfrost_url_missing");
    expect(error.message).toBe(EXPECTED_PUBLISH_URL_MISSING);
  });

  test("empty --blockfrost-url is an invalid_blockfrost_url OptionsError", () => {
    const error = captureSyncError(() => parseCliTokens(["--blockfrost-url", ""]));
    expect(error).toBeInstanceOf(OptionsError);
    expect((error as OptionsError).code).toBe("invalid_blockfrost_url");
    expect(error.message).toBe("the URL must not be empty");
    const reqError = captureSyncError(() => requireBlockfrostBaseUrl("   "));
    expect(reqError).toBeInstanceOf(InvalidOptionsError);
    expect((reqError as InvalidOptionsError).code).toBe("BlockfrostUrlMissing");
    expect(reqError.message).toBe(EXPECTED_URL_MISSING);
    expect(requireBlockfrostBaseUrl(" https://cardano-preprod.blockfrost.io ")).toBe(
      "https://cardano-preprod.blockfrost.io",
    );
  });

  test("--blockfrost FILE + --blockfrost-url selects blockfrost backend and preserves values", () => {
    const merged = withHydraScripts([
      "--blockfrost",
      "project.txt",
      "--blockfrost-url",
      "https://cardano-preprod.blockfrost.io",
    ]);
    const result = parseRunConfig(merged);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.config.options.chainConfig.kind).toBe("cardano");
      if (result.config.options.chainConfig.kind === "cardano") {
        expect(result.config.options.chainConfig.chainBackendOptions).toEqual({
          kind: "blockfrost",
          projectPath: "project.txt",
          baseUrl: "https://cardano-preprod.blockfrost.io",
        });
      }
    }
    expect(blockfrostBackendConfigFromRunOptions(merged)).toEqual({
      projectPath: "project.txt",
      baseUrl: "https://cardano-preprod.blockfrost.io",
    });
  });

  test("BlockfrostBackend.fromRunOptions loads the project file and uses /api/v0 on the configured URL", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bf-options-"));
    const projectFile = join(dir, "project.txt");
    writeFileSync(projectFile, "preprod-from-flag\n", "utf8");
    const mock = startMock((request) => {
      if (request.path === "/api/v0/genesis") return ok(GENESIS_PREPROD_FIXTURE);
      return ok("{}", 404);
    });
    try {
      const merged = applyRunOptionsOverridesOrThrow(defaultRunOptions, {
        ...parseCliTokens([
          "--hydra-scripts-tx-id",
          ZERO_TXID,
          "--blockfrost",
          projectFile,
          "--blockfrost-url",
          `${mock.url}/`,
        ]).overrides,
      });
      const backend = await BlockfrostBackend.fromRunOptions(merged, {
        logger: () => {},
        sleep: INSTANT_SLEEP,
        random: () => 0,
      });
      expect(await backend.queryNetworkId()).toEqual({ type: "Testnet", magic: 1 });
      expect(mock.requests[0]!.path).toBe("/api/v0/genesis");
      expect(mock.requests[0]!.headers["project_id"]).toBe("preprod-from-flag");
    } finally {
      mock.stop();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------
// 8. Optional live smoke script: named skip without key
// ---------------------------------------------------------------------------

describe("Blockfrost smoke script named skip", () => {
  test("scripts/blockfrost-smoke.sh without key emits skip reason=no_blockfrost_key and exits 0", () => {
    const proc = Bun.spawnSync(["bash", "scripts/blockfrost-smoke.sh"], {
      cwd: join(import.meta.dir, ".."),
      env: {
        ...process.env,
        BLOCKFROST_PROJECT_FILE: "",
        BLOCKFROST_PROJECT_ID: "",
        BLOCKFROST_URL: "",
        BLOCKFROST_SMOKE_ADDRESS: "",
        BLOCKFROST_SMOKE_TX_CBOR: "",
      },
    });
    expect(proc.exitCode).toBe(0);
    const stdout = proc.stdout.toString();
    expect(stdout).toContain("event=blockfrost_smoke");
    expect(stdout).toContain("skip=true");
    expect(stdout).toContain("ok=true");
    expect(stdout).toContain("reason=no_blockfrost_key");
  });

  test("blockfrost.ts --smoke without key emits the same named skip and exits 0", () => {
    const proc = Bun.spawnSync(["bun", "src/chain/blockfrost.ts", "--smoke"], {
      cwd: join(import.meta.dir, ".."),
      env: {
        ...process.env,
        BLOCKFROST_PROJECT_FILE: "",
        BLOCKFROST_PROJECT_ID: "",
        BLOCKFROST_URL: "",
      },
    });
    expect(proc.exitCode).toBe(0);
    const stdout = proc.stdout.toString();
    expect(stdout).toContain("event=blockfrost_smoke");
    expect(stdout).toContain("skip=true");
    expect(stdout).toContain("reason=no_blockfrost_key");
  });

  test("script reports missing project file as bad env exit 2", () => {
    const proc = Bun.spawnSync(["bash", "scripts/blockfrost-smoke.sh"], {
      cwd: join(import.meta.dir, ".."),
      env: {
        ...process.env,
        BLOCKFROST_PROJECT_FILE: join(tmpdir(), "definitely-missing-blockfrost-project-file.txt"),
        BLOCKFROST_PROJECT_ID: "",
      },
    });
    expect(proc.exitCode).toBe(2);
    const stdout = proc.stdout.toString();
    expect(stdout).toContain("event=blockfrost_smoke");
    expect(stdout).toContain("reason=project_file_missing");
  });

  test("live smoke path works against a mock service with a project-id env (network from service)", async () => {
    const mock = startMock((request) => {
      if (request.path === "/api/v0/genesis") return ok(GENESIS_PREPROD_FIXTURE);
      if (request.path === "/api/v0/blocks/latest") return ok(BLOCK_TIP_FIXTURE);
      if (request.path === "/api/v0/epochs/latest/parameters") return ok(pparamsFixtureText());
      if (request.path === `/api/v0/addresses/${encodeURIComponent(TEST_ADDRESS)}/utxos`) {
        return ok(ADDRESS_PAGE_1);
      }
      return ok("{}", 404);
    });
    try {
      const proc = Bun.spawn(["bash", "scripts/blockfrost-smoke.sh"], {
        cwd: join(import.meta.dir, ".."),
        env: {
          ...process.env,
          BLOCKFROST_PROJECT_FILE: "",
          BLOCKFROST_PROJECT_ID: "preprod-smoke-key",
          BLOCKFROST_URL: mock.url,
          BLOCKFROST_TIMEOUT_MS: "5000",
          BLOCKFROST_SMOKE_ADDRESS: TEST_ADDRESS,
          BLOCKFROST_SMOKE_TX_CBOR: "",
        },
        stdout: "pipe",
        stderr: "pipe",
      });
      const [stdout, stderr, exitCode] = await Promise.all([
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
        proc.exited,
      ]);
      expect(stderr).toBe("");
      expect(exitCode).toBe(0);
      expect(stdout).toContain("event=blockfrost_smoke");
      expect(stdout).toContain("network_kind=Testnet");
      expect(stdout).toContain("network_magic=1");
      expect(stdout).toContain("slot=770844");
      expect(stdout).toContain("protocol_major=11");
      expect(stdout).toContain("address_utxos=2");
      expect(stdout.trim().endsWith("event=blockfrost_smoke skip=false ok=true")).toBe(true);
      const paths = mock.requests.map((request) => request.path);
      expect(paths).toContain("/api/v0/genesis");
      expect(paths).toContain("/api/v0/blocks/latest");
      expect(paths).toContain("/api/v0/epochs/latest/parameters");
      expect(paths).toContain(`/api/v0/addresses/${encodeURIComponent(TEST_ADDRESS)}/utxos`);
      for (const request of mock.requests) {
        expect(request.headers["project_id"]).toBe("preprod-smoke-key");
      }
    } finally {
      mock.stop();
    }
  });
});
