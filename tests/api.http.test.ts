/**
 * Slice 34 — HTTP API route tests (api.http).
 *
 * Validates every route response against `contracts/api.yaml` (dependency-free
 * walker adapted from conformance/vectors.test.ts), golden fixtures derived from
 * the frozen conformance vectors / upstream golden CBOR, strict bad-body 400s,
 * unknown path 400, CBOR content negotiation with canonical golden bytes, and
 * `/commit` draft response equality against the slice-16 golden fixture.
 */
import { test, expect } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  Address,
  Credential,
  UTxO,
  type ProtocolParameters,
} from "@harmoniclabs/cardano-ledger-ts";
import { Party } from "../src/crypto/hydraKeys";
import {
  HeadId,
  type HeadParameters,
  decodeTx,
  depositPeriodFromSeconds,
  encodeTx,
} from "../src/wire/headTypes";
import { HeadSeed } from "../src/headLogic/types";
import { encodeWith, decodeSingleFromBytes } from "../src/wire/encoding";
import {
  decodeConfirmedSnapshot,
  encodeConfirmedSnapshot,
  type ConfirmedSnapshot,
  writeSnapshotUTxO,
} from "../src/wire/snapshot";
import {
  FlatTokenReader,
  decodeHeadState,
  decodeHeadStateList,
  decodeSeenSnapshot,
  decodeSeenSnapshotList,
  emptyCoordinatedHeadState,
  encodeHeadState,
  initialChainPointTime,
  mkSeenSnapshot,
  openState,
  type ChainStateAt,
  type HeadState,
  type NodeState,
  type SeenSnapshot,
} from "../src/headLogic/state.ts";
import type { ClientInput } from "../src/headLogic/types.ts";
import {
  decodeConfirmedSnapshotJson,
  stringifyApiJson,
} from "../src/api/encoding.ts";
import {
  createHttpApiApp,
  startHttpApiServer,
  type ApiDispatchResponse,
  type HydraHttpApiOptions,
} from "../src/api/http.ts";
import {
  buildCommitDraft,
  DepositTooLowError,
  UnsupportedLegacyOutputError,
  mkSimpleBlueprintTx,
  parseCommitRequestJson,
} from "../src/tx/commitDraft.ts";
import { parseHydraProtocolParametersJson } from "../src/ledger/params.ts";
import { defaultRunOptions } from "../src/config/options.ts";
import { renderConfig } from "../src/config/configYaml.ts";
import { maxAccumulatorSize } from "../src/accumulator/accumulator.ts";

// ---------------------------------------------------------------------------
// Schema walker (api.yaml#/components/schemas; external refs treated as open)
// ---------------------------------------------------------------------------

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type Schema = Json | boolean;

interface ApiDoc {
  components: { schemas: Record<string, Json> };
}

const REPO_ROOT = join(import.meta.dir, "..");
const API_DOC = Bun.YAML.parse(
  readFileSync(join(REPO_ROOT, "contracts", "api.yaml"), "utf8"),
) as ApiDoc;

function resolveRef(ref: string): Schema {
  const m = /^api\.yaml#\/(.*)$/.exec(ref);
  if (!m) return true; // external cardanonical refs are not vendored; treat as open
  let cur: unknown = API_DOC;
  for (const token of (m[1] ?? "").split("/")) {
    const key = token.replace(/~1/g, "/").replace(/~0/g, "~");
    cur = (cur as Record<string, unknown> | undefined)?.[key];
    if (cur === undefined) throw new Error(`unresolved $ref ${ref} at ${key}`);
  }
  return cur as Schema;
}

function deepEqual(a: Json | undefined, b: Json | undefined): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

function jsonTypeOf(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "number") return Number.isInteger(value) ? "integer" : "number";
  return typeof value;
}

function matchesType(value: unknown, expected: string[]): boolean {
  const actual = jsonTypeOf(value);
  for (const t of expected) {
    if (t === "integer" && actual === "integer") return true;
    if (t === "number" && (actual === "number" || actual === "integer")) return true;
    if (t === actual) return true;
  }
  return false;
}

function validateSchema(value: unknown, schema: Schema, path: string): string[] {
  if (schema === true) return [];
  if (schema === false) return [`${path}: schema false`];
  if (schema === null || typeof schema !== "object" || Array.isArray(schema)) return [];
  const s = schema as Record<string, any>;
  const errors: string[] = [];

  if (typeof s.$ref === "string") {
    return validateSchema(value, resolveRef(s.$ref), path);
  }
  if (s.oneOf) {
    const branches = s.oneOf as Schema[];
    const matched = branches.filter((branch) => validateSchema(value, branch, path).length === 0);
    if (matched.length !== 1) {
      errors.push(`${path}: expected exactly one oneOf branch, matched ${matched.length}`);
    }
    return errors;
  }
  if (s.allOf) {
    for (const branch of s.allOf as Schema[]) errors.push(...validateSchema(value, branch, path));
    return errors;
  }
  if (s.anyOf) {
    if (!(s.anyOf as Schema[]).some((branch) => validateSchema(value, branch, path).length === 0)) {
      errors.push(`${path}: expected at least one anyOf branch`);
    }
    return errors;
  }
  if (s.not) {
    if (validateSchema(value, s.not as Schema, path).length === 0) {
      errors.push(`${path}: matched not schema`);
    }
    return errors;
  }
  if ("const" in s && !deepEqual(value as Json, s.const as Json)) {
    errors.push(`${path}: expected const ${JSON.stringify(s.const)}`);
    return errors;
  }
  if (s.enum && !(s.enum as Json[]).some((item) => deepEqual(value as Json, item))) {
    errors.push(`${path}: value not in enum ${JSON.stringify(s.enum)}`);
  }
  if (s.type) {
    const types: string[] = Array.isArray(s.type) ? s.type : [s.type];
    if (!matchesType(value, types)) {
      errors.push(`${path}: expected type ${types.join("|")}, got ${jsonTypeOf(value)}`);
      return errors;
    }
  }
  if (typeof value === "string") {
    if (typeof s.minLength === "number" && value.length < s.minLength) {
      errors.push(`${path}: shorter than minLength ${s.minLength}`);
    }
    if (typeof s.maxLength === "number" && value.length > s.maxLength) {
      errors.push(`${path}: longer than maxLength ${s.maxLength}`);
    }
    if (typeof s.pattern === "string" && !new RegExp(s.pattern).test(value)) {
      errors.push(`${path}: does not match pattern ${s.pattern}`);
    }
    if (s.format === "date-time") {
      const dt = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.exec(value);
      if (!dt || !Number.isFinite(Date.parse(value))) errors.push(`${path}: invalid date-time ${value}`);
    }
    if (s.contentEncoding === "base16" && !/^(?:[0-9a-fA-F]{2})*$/.test(value)) {
      errors.push(`${path}: invalid base16 string`);
    }
  }
  if (typeof value === "number") {
    if (typeof s.minimum === "number" && value < s.minimum) errors.push(`${path}: below minimum ${s.minimum}`);
    if (typeof s.maximum === "number" && value > s.maximum) errors.push(`${path}: above maximum ${s.maximum}`);
    if (typeof s.exclusiveMinimum === "number" && value <= s.exclusiveMinimum) {
      errors.push(`${path}: not above exclusiveMinimum ${s.exclusiveMinimum}`);
    }
    if (typeof s.exclusiveMaximum === "number" && value >= s.exclusiveMaximum) {
      errors.push(`${path}: not below exclusiveMaximum ${s.exclusiveMaximum}`);
    }
  }
  if (Array.isArray(value)) {
    if (typeof s.minItems === "number" && value.length < s.minItems) errors.push(`${path}: too few items`);
    if (typeof s.maxItems === "number" && value.length > s.maxItems) errors.push(`${path}: too many items`);
    if (s.items) {
      for (let i = 0; i < value.length; i += 1) {
        errors.push(...validateSchema(value[i], s.items as Schema, `${path}[${i}]`));
      }
    }
  }
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj);
    if (typeof s.minProperties === "number" && keys.length < s.minProperties) {
      errors.push(`${path}: fewer than minProperties ${s.minProperties}`);
    }
    if (typeof s.maxProperties === "number" && keys.length > s.maxProperties) {
      errors.push(`${path}: more than maxProperties ${s.maxProperties}`);
    }
    for (const req of (s.required as string[] | undefined) ?? []) {
      if (!Object.prototype.hasOwnProperty.call(obj, req)) errors.push(`${path}: missing required ${req}`);
    }
    if (s.propertyNames) {
      for (const key of keys) errors.push(...validateSchema(key, s.propertyNames as Schema, `${path}.${key}(name)`));
    }
    const props = (s.properties ?? {}) as Record<string, Schema>;
    const patterns = (s.patternProperties ?? {}) as Record<string, Schema>;
    for (const key of keys) {
      const propSchema = props[key];
      let handled = false;
      if (propSchema !== undefined) {
        handled = true;
        errors.push(...validateSchema(obj[key], propSchema, `${path}.${key}`));
      }
      for (const [pattern, patternSchema] of Object.entries(patterns)) {
        if (new RegExp(pattern).test(key)) {
          handled = true;
          errors.push(...validateSchema(obj[key], patternSchema as Schema, `${path}.${key}`));
        }
      }
      if (!handled && s.additionalProperties !== undefined) {
        if (s.additionalProperties === false) {
          errors.push(`${path}: unexpected property ${key}`);
        } else if (s.additionalProperties !== true) {
          errors.push(...validateSchema(obj[key], s.additionalProperties as Schema, `${path}.${key}`));
        }
      }
    }
  }
  return errors;
}

function schemaErrors(value: unknown, name: string): string[] {
  const schema = API_DOC.components.schemas[name];
  if (schema === undefined) throw new Error(`missing api.yaml schema ${name}`);
  return validateSchema(value, schema, "$");
}

function expectValidSchema(value: unknown, name: string): void {
  const errors = schemaErrors(value, name);
  if (errors.length > 0) {
    throw new Error(`${name} schema errors:\n${errors.slice(0, 30).join("\n")}`);
  }
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const NOOP = (_line: string): void => {};

const API_VECTORS = JSON.parse(
  readFileSync(join(REPO_ROOT, "conformance", "vectors", "api.json"), "utf8"),
) as { files: Array<{ kind: string; type: string; base64: string }> };

const WIRE_VECTORS = JSON.parse(
  readFileSync(join(REPO_ROOT, "conformance", "vectors", "wire.json"), "utf8"),
) as { files: Array<{ path: string; base64: string; bytes: number; sha256: string }> };

function vectorFile(name: string): Uint8Array {
  const entry = WIRE_VECTORS.files.find((file) => file.path === `hydra-node/golden/${name}.cbor`);
  if (entry === undefined) throw new Error(`missing wire vector ${name}`);
  return new Uint8Array(Buffer.from(entry.base64, "base64"));
}

function apiSamples(kind: string, type: string): Array<Record<string, any>> {
  const entry = API_VECTORS.files.find((file) => file.kind === kind && file.type === type);
  if (entry === undefined) throw new Error(`missing api vector ${kind}/${type}`);
  const parsed = JSON.parse(Buffer.from(entry.base64, "base64").toString("utf8")) as {
    samples: Array<Record<string, any>>;
  };
  return parsed.samples;
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function fromHex(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(text, "hex"));
}

function concatHex(parts: string[]): string {
  return parts.join("");
}

/** Parse the first flat generic sample from a golden `serialize' @[a]` CBOR list. */
function firstFlatSample<T>(listBytes: Uint8Array, decode: (reader: FlatTokenReader) => T): {
  sample: T;
  raw: Uint8Array;
} {
  expect(listBytes[0]).toBe(0x9f);
  expect(listBytes[listBytes.length - 1]).toBe(0xff);
  const inner = listBytes.subarray(1, listBytes.length - 1);
  const reader = new FlatTokenReader(inner);
  const sample = decode(reader);
  return { sample, raw: inner.subarray(0, reader.offset) };
}

// Protocol params fixture: identical to slice-16 L1 fixture (4310 utxoCostPerByte,
// zero fees/prices, protocolVersion 11.0, vendored Plutus V3 cost model).
const VENDORED_V3_COST_MODEL = (
  JSON.parse(
    readFileSync(join(REPO_ROOT, "contracts", "genesis", "protocol-parameters-dijkstra.json"), "utf8"),
  ) as { plutusV3CostModel: number[] }
).plutusV3CostModel;

const RAW_L1_PROTOCOL_PARAMETERS = {
  txFeeFixed: 0,
  txFeePerByte: 0,
  utxoCostPerByte: 4310,
  executionUnitPrices: { priceMemory: 0, priceSteps: 0 },
  collateralPercentage: 150,
  committeeMaxTermLength: 365,
  committeeMinSize: 0,
  costModels: { PlutusV3: VENDORED_V3_COST_MODEL },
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
} as const;

const RAW_L1_PROTOCOL_PARAMETERS_JSON = JSON.stringify(RAW_L1_PROTOCOL_PARAMETERS);

const L1_PROTOCOL_PARAMETERS: ProtocolParameters = parseHydraProtocolParametersJson(
  RAW_L1_PROTOCOL_PARAMETERS_JSON,
  { adjust: false },
);

const TEST_CHAIN: ChainStateAt = {
  spendableUTxO: [],
  recordedAt: null,
} as ChainStateAt;

function nodeState(headState: HeadState): NodeState {
  return {
    kind: "NodeInSync",
    headState,
    deposits: new Map(),
    chainPointTime: initialChainPointTime(TEST_CHAIN),
  };
}

const IDLE_NODE_STATE = nodeState({
  kind: "Idle",
  state: { kind: "IdleState", chainState: TEST_CHAIN },
});

const HEAD_PARAMS: HeadParameters = {
  contestationPeriod: 60n,
  depositPeriod: depositPeriodFromSeconds(3600),
  parties: [new Party("aa".repeat(32))],
};

function openNodeState(
  confirmed: ConfirmedSnapshot,
  seen: SeenSnapshot = { kind: "NoSeenSnapshot" },
): NodeState {
  const headId = confirmed.kind === "ConfirmedSnapshot" ? confirmed.snapshot.headId : confirmed.headId;
  const chs = {
    ...emptyCoordinatedHeadState(headId),
    confirmedSnapshot: confirmed,
    seenSnapshot: seen,
  };
  return nodeState(
    openState(HEAD_PARAMS, chs, TEST_CHAIN, headId, HeadSeed.fromHex("11".repeat(16))),
  );
}

// Golden SideLoadSnapshot ClientInput JSON (api.json) decoded to an internal
// ConfirmedSnapshot; its snapshot has commit/pending data for UTxO golden checks.
const GOLDEN_SIDE_LOAD = apiSamples("ClientInput", "SideLoadSnapshot")[0]!;
const GOLDEN_CONFIRMED_JSON = GOLDEN_SIDE_LOAD.snapshot as Record<string, any>;
const GOLDEN_CONFIRMED_INTERNAL = decodeConfirmedSnapshotJson(GOLDEN_CONFIRMED_JSON);
if (GOLDEN_CONFIRMED_INTERNAL.kind !== "ConfirmedSnapshot") {
  throw new Error("golden SideLoadSnapshot fixture is not ConfirmedSnapshot");
}
const GOLDEN_SNAPSHOT_INTERNAL = GOLDEN_CONFIRMED_INTERNAL.snapshot;
const GOLDEN_SNAPSHOT_JSON = GOLDEN_CONFIRMED_JSON.snapshot as Record<string, any>;

// Consistent side-load fixture: same golden snapshot but no utxoToDecommit
// alongside the paired utxoToCommit/depositTxId (admission-valid).
const CONSISTENT_CONFIRMED_JSON: Record<string, any> = JSON.parse(
  JSON.stringify(GOLDEN_CONFIRMED_JSON),
) as Record<string, any>;
CONSISTENT_CONFIRMED_JSON.snapshot.utxoToDecommit = null;
const CONSISTENT_CONFIRMED_INTERNAL = decodeConfirmedSnapshotJson(CONSISTENT_CONFIRMED_JSON);
if (CONSISTENT_CONFIRMED_INTERNAL.kind !== "ConfirmedSnapshot") {
  throw new Error("consistent snapshot fixture decode failed");
}

// Golden transaction (contracts/golden/ReasonablySized-tx-conway.json): valid
// Conway tx bytes for /transaction, /decommit, /cardano-transaction fixtures.
const GOLDEN_TX = JSON.parse(
  readFileSync(join(REPO_ROOT, "contracts", "golden", "ReasonablySized-tx-conway.json"), "utf8"),
) as { samples: Array<{ cborHex: string; description: string; txId: string; type: string }> };
const TX_ENVELOPE = GOLDEN_TX.samples[0]!;
const TX_BYTES = fromHex(TX_ENVELOPE.cborHex);

// Slice-16 commit fixture: ab#0 (OTHER_ADDR 2.5M lovelace inline datum 42) and
// cd#3 (USER_ADDR 1,234,567 lovelace + 2 TOK), simple direct UTxO map request.
const COMMIT_HEAD_ID_HEX = "a347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f";
const COMMIT_DEADLINE = 1_800_000_000n; // POSIX seconds
const COMMIT_UPPER_SLOT = 12_345n;
const COMMIT_DEADLINE_MS = COMMIT_DEADLINE * 1000n;
const COMMIT_NOW_MS = COMMIT_DEADLINE_MS - 3600n * 1000n - 2n * 3600n * 1000n;
const COMMIT_TXID = "733d465fd7256ec297fd7bb6534cba81c14ab85eb3933b77ab2f6c5ffa98ccf9";

const COMMIT_USER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x11)));
const COMMIT_OTHER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x22)));
const COMMIT_POLICY = "44".repeat(28);

const COMMIT_REQUEST_JSON: Record<string, unknown> = {
  [`${"cd".repeat(32)}#3`]: {
    address: COMMIT_USER_ADDR.toString(),
    value: { lovelace: 1_234_567, [COMMIT_POLICY]: { "544f4b": 2 } },
    datum: null,
    datumhash: null,
    inlineDatum: null,
    inlineDatumRaw: null,
    inlineDatumhash: null,
    referenceScript: null,
  },
  [`${"ab".repeat(32)}#0`]: {
    address: COMMIT_OTHER_ADDR.toString(),
    value: { lovelace: 2_500_000 },
    datum: null,
    datumhash: null,
    inlineDatum: null,
    inlineDatumRaw: "d8799f182aff",
    inlineDatumhash: null,
    referenceScript: null,
  },
};

function commitNodeState(): NodeState {
  const headId = HeadId.fromHex(COMMIT_HEAD_ID_HEX);
  const chs = emptyCoordinatedHeadState(headId);
  return nodeState(
    openState(HEAD_PARAMS, chs, TEST_CHAIN, headId, HeadSeed.fromHex("11".repeat(16))),
  );
}

// Golden /commit result (computed once from the frozen slice-16 fixture by the
// independent draft builder; pinned below to txSize/txId known golden values).
const GOLDEN_COMMIT_DRAFT = buildCommitDraft({
  network: "testnet",
  protocolParams: L1_PROTOCOL_PARAMETERS,
  headId: COMMIT_HEAD_ID_HEX,
  deadline: COMMIT_DEADLINE,
  upperSlot: COMMIT_UPPER_SLOT,
  request: COMMIT_REQUEST_JSON,
});
expect(GOLDEN_COMMIT_DRAFT.txSize).toBe(539);
expect(GOLDEN_COMMIT_DRAFT.response.txId).toBe(COMMIT_TXID);

const CONFIG_GOLDEN = renderConfig(defaultRunOptions);
const CONFIG_EXPECTED = (() => {
  const chain = CONFIG_GOLDEN.chain as Record<string, unknown> | undefined;
  if (chain === undefined || chain.mode !== "cardano" || chain["unsynced-period"] !== null) {
    return CONFIG_GOLDEN;
  }
  return {
    ...CONFIG_GOLDEN,
    chain: { ...chain, "unsynced-period": (chain["contestation-period"] as number) * 0.5 },
  };
})();

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

async function jsonResponse(
  app: ReturnType<typeof createHttpApiApp>,
  path: string,
  init?: { method?: string; headers?: Record<string, string>; body?: string | Uint8Array },
): Promise<{ status: number; contentType: string; text: string; json: any }> {
  const request = new Request(`http://api.test${path}`, {
    method: init?.method ?? "GET",
    headers: init?.headers,
    body: init?.body as unknown as ArrayBuffer | undefined,
  });
  const res = await app.handle(request);
  const text = await res.text();
  let parsed: any = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = null;
  }
  return { status: res.status, contentType: res.headers.get("content-type") ?? "", text, json: parsed };
}

async function bytesResponse(
  app: ReturnType<typeof createHttpApiApp>,
  path: string,
  init?: { method?: string; headers?: Record<string, string>; body?: string | Uint8Array },
): Promise<{ status: number; contentType: string; bytes: Uint8Array }> {
  const request = new Request(`http://api.test${path}`, {
    method: init?.method ?? "GET",
    headers: init?.headers,
    body: init?.body as unknown as ArrayBuffer | undefined,
  });
  const res = await app.handle(request);
  return {
    status: res.status,
    contentType: res.headers.get("content-type") ?? "",
    bytes: new Uint8Array(await res.arrayBuffer()),
  };
}

const baselineOptions = {
  protocolParameters: L1_PROTOCOL_PARAMETERS,
  submitClientInput: async (): Promise<ApiDispatchResponse> => ({ status: 200, body: "OK" }),
  logger: NOOP,
};

function makeApp(overrides: Partial<HydraHttpApiOptions> = {}) {
  return createHttpApiApp({
    configDoc: CONFIG_GOLDEN,
    getNodeState: () => IDLE_NODE_STATE,
    ...baselineOptions,
    ...overrides,
  });
}

// ---------------------------------------------------------------------------
// 1. GET /head — golden HeadState variants + canonical CBOR golden sample
// ---------------------------------------------------------------------------

test("GET /head returns schema-valid HeadState JSON for all golden HeadState fixtures and canonical CBOR", async () => {
  const goldenHeadBytes = vectorFile("HeadState");
  const samples = decodeHeadStateList(goldenHeadBytes);
  expect(samples.map((s) => s.kind)).toEqual(["Idle", "Open", "Closed", "FanoutProgress", "Finalized"]);

  // Verify every golden HeadState variant through the route (covers Idle/Open/
  // Closed/FanoutProgress/Finalized JSON encoders against api.yaml HeadState).
  for (const sample of samples) {
    const app = makeApp({ getNodeState: () => nodeState(sample) });
    const res = await jsonResponse(app, "/head");
    expect(res.status).toBe(200);
    expect(res.contentType).toBe("application/json");
    expectValidSchema(res.json, "HeadState");
  }

  // Canonical CBOR: first golden HeadState sample (Idle) decoded and served
  // back must equal the first flat sample bytes of HeadState.cbor exactly.
  const first = firstFlatSample(goldenHeadBytes, (reader) =>
    decodeHeadStateFromReader(reader),
  );
  expect(first.sample.kind).toBe("Idle");
  const app = makeApp({ getNodeState: () => nodeState(first.sample) });
  const cborRes = await bytesResponse(app, "/head", {
    headers: { accept: "application/cbor" },
  });
  expect(cborRes.status).toBe(200);
  expect(cborRes.contentType).toBe("application/cbor");
  expect(hex(cborRes.bytes)).toBe(hex(first.raw));
  expect(hex(cborRes.bytes)).toBe(hex(encodeHeadState(first.sample)));
  expect(cborRes.bytes.length).toBe(first.raw.length);
});

function decodeHeadStateFromReader(reader: FlatTokenReader): HeadState {
  return decodeHeadState(reader, "golden HeadState");
}

test("GET /head Idle JSON matches the upstream golden shape for empty chain state", async () => {
  const app = makeApp();
  const res = await jsonResponse(app, "/head");
  expect(res.status).toBe(200);
  expect(res.json).toEqual({
    contents: { chainState: { recordedAt: null, spendableUTxO: {} } },
    tag: "Idle",
  });
  expectValidSchema(res.json, "HeadState");
});

// ---------------------------------------------------------------------------
// 2. GET config / protocol-parameters / commits / snapshot endpoints
// ---------------------------------------------------------------------------

test("GET /config returns schema-valid NodeConfig golden JSON (renderConfig default options)", async () => {
  const app = makeApp();
  const res = await jsonResponse(app, "/config");
  expect(res.status).toBe(200);
  expect(res.contentType).toBe("application/json");
  expect(res.json).toEqual(CONFIG_EXPECTED as unknown as Json);
  expectValidSchema(res.json, "NodeConfig");
});

test("GET /protocol-parameters returns schema-valid ProtocolParameters JSON from the ledger fixture", async () => {
  const app = makeApp();
  const res = await jsonResponse(app, "/protocol-parameters");
  expect(res.status).toBe(200);
  expect(res.contentType).toBe("application/json");
  expectValidSchema(res.json, "ProtocolParameters");
  expect(res.json.protocolVersion).toEqual({ major: 11, minor: 0 });
  expect(res.json.txFeePerByte).toBe(0);
  expect(res.json.txFeeFixed).toBe(0);
  expect(res.json.utxoCostPerByte).toBe(4310);
  expect(res.json.treasuryCut).toBe(0.2);
  expect(res.json.monetaryExpansion).toBe(0.003);
  expect(res.json.poolPledgeInfluence).toBe(0.3);
  expect(res.json.executionUnitPrices).toEqual({ priceMemory: 0, priceSteps: 0 });
  expect(res.json.maxTxExecutionUnits).toEqual({ memory: 14_000_000, cpu: 10_000_000_000 });
  expect(res.json.maxBlockExecutionUnits).toEqual({ memory: 62_000_000, cpu: 20_000_000_000 });
  expect(res.json.costModels.PlutusV3).toEqual(VENDORED_V3_COST_MODEL);
});

test("GET /commits returns pending deposit TxIds sorted as JSON hex array", async () => {
  const idB = "bb".repeat(32);
  const idA = "aa".repeat(32);
  const app = makeApp({
    getPendingDeposits: async () => [fromHex(idB), idA],
  });
  const res = await jsonResponse(app, "/commits");
  expect(res.status).toBe(200);
  expect(res.json).toEqual([idA, idB]);
  for (const id of res.json) {
    expect(id).toMatch(/^[0-9a-f]{64}$/);
  }
});

test("GET /snapshot and /snapshot/utxo return 404 when head never opened, otherwise golden snapshot JSON", async () => {
  const idleApp = makeApp();
  const snapshot404 = await jsonResponse(idleApp, "/snapshot");
  expect(snapshot404.status).toBe(404);
  expect(snapshot404.json).toBe("");
  expect(snapshot404.contentType).toBe("application/json");
  const utxo404 = await jsonResponse(idleApp, "/snapshot/utxo");
  expect(utxo404.status).toBe(404);
  expect(utxo404.json).toBe("");

  const openApp = makeApp({
    getNodeState: () => openNodeState(GOLDEN_CONFIRMED_INTERNAL),
  });
  const snapshotRes = await jsonResponse(openApp, "/snapshot");
  expect(snapshotRes.status).toBe(200);
  expectValidSchema(snapshotRes.json, "ConfirmedSnapshot");
  expect(snapshotRes.json.tag).toBe("ConfirmedSnapshot");
  expect(snapshotRes.json.signatures).toEqual({ multiSignature: [] });
  const got = snapshotRes.json.snapshot;
  expect(got.headId).toBe(GOLDEN_SNAPSHOT_JSON.headId);
  expect(got.version).toBe(GOLDEN_SNAPSHOT_JSON.version);
  expect(got.number).toBe(GOLDEN_SNAPSHOT_JSON.number);
  expect(got.depositTxId).toBe(GOLDEN_SNAPSHOT_JSON.depositTxId);
  expect(got.confirmed).toEqual(GOLDEN_SNAPSHOT_JSON.confirmed);
  // accumulators are recomputed informational fields; UTxO/confirmed must be byte-compatible.
  expect(got.utxoToCommit).toEqual(GOLDEN_SNAPSHOT_JSON.utxoToCommit);
  expect(got.utxoToDecommit).toEqual(GOLDEN_SNAPSHOT_JSON.utxoToDecommit);
  expect(got.accumulator).toMatch(/^[0-9a-f]{64}$/);
  expect(got.appliedAccumulator).toMatch(/^[0-9a-f]{64}$/);

  const utxoRes = await jsonResponse(openApp, "/snapshot/utxo");
  expect(utxoRes.status).toBe(200);
  expectValidSchema(utxoRes.json, "UTxO");
  // getSnapshotUtxo = utxo <> utxoToCommit (Hydra.API.ServerOutput).
  expect(utxoRes.json).toEqual({
    ...GOLDEN_SNAPSHOT_JSON.utxo,
    ...(GOLDEN_SNAPSHOT_JSON.utxoToCommit ?? {}),
  });
});

test("GET /snapshot CBOR returns canonical golden InitialSnapshot bytes for the first ConfirmedSnapshot vector", async () => {
  const listBytes = vectorFile("ConfirmedSnapshot");
  const first = firstFlatSample(listBytes, (reader) => decodeConfirmedSnapshot(reader as never));
  if (first.sample.kind !== "InitialSnapshot") throw new Error("expected InitialSnapshot first");
  const expectJson = { tag: "InitialSnapshot", headId: first.sample.headId.toHex() };
  const app = makeApp({ getNodeState: () => openNodeState(first.sample) });
  const jsonRes = await jsonResponse(app, "/snapshot");
  expect(jsonRes.status).toBe(200);
  expect(jsonRes.json).toEqual(expectJson);
  expectValidSchema(jsonRes.json, "ConfirmedSnapshot");

  const cborRes = await bytesResponse(app, "/snapshot", { headers: { accept: "application/cbor" } });
  expect(cborRes.status).toBe(200);
  expect(cborRes.contentType).toBe("application/cbor");
  expect(hex(cborRes.bytes)).toBe(hex(first.raw));
  expect(hex(cborRes.bytes)).toBe(hex(encodeConfirmedSnapshot(first.sample)));
});

test("GET /snapshot/last-seen returns seen snapshot codecs and canonical golden CBOR", async () => {
  const idleApp = makeApp();
  const res = await jsonResponse(idleApp, "/snapshot/last-seen");
  expect(res.status).toBe(200);
  expect(res.json).toEqual({ tag: "NoSeenSnapshot" });
  expectValidSchema(res.json, "SeenSnapshot");

  const seenList = vectorFile("SeenSnapshot");
  const firstSeen = firstFlatSample(seenList, (reader) => decodeSeenSnapshot(reader, "golden SeenSnapshot"));
  expect(firstSeen.sample.kind).toBe("NoSeenSnapshot");
  const cborRes = await bytesResponse(idleApp, "/snapshot/last-seen", {
    headers: { accept: "application/cbor" },
  });
  expect(cborRes.status).toBe(200);
  expect(hex(cborRes.bytes)).toBe(hex(firstSeen.raw));

  // Other SeenSnapshot JSON variants validate against api.yaml.
  for (const seen of [
    { kind: "LastSeenSnapshot", lastSeen: 7n } as const,
    { kind: "RequestedSnapshot", lastSeen: 7n, requested: 8n } as const,
    {
      kind: "AwaitingSnapshotTransactions",
      lastSeen: 7n,
      requested: 8n,
      transactionIds: [new Uint8Array(32).fill(1)],
    } as const,
  ]) {
    const app = makeApp({
      getNodeState: () =>
        openNodeState(
          { kind: "InitialSnapshot", headId: HeadId.fromHex("00".repeat(16)) },
          seen,
        ),
    });
    const seenRes = await jsonResponse(app, "/snapshot/last-seen");
    expect(seenRes.status).toBe(200);
    expectValidSchema(seenRes.json, "SeenSnapshot");
  }

  const signatories = new Map([["aa".repeat(32), new Uint8Array(64).fill(0x33)]]);
  const seenSnap = mkSeenSnapshot(GOLDEN_SNAPSHOT_INTERNAL, signatories);
  const appSeen = makeApp({
    getNodeState: () => openNodeState(GOLDEN_CONFIRMED_INTERNAL, seenSnap),
  });
  const seenSnapRes = await jsonResponse(appSeen, "/snapshot/last-seen");
  expect(seenSnapRes.status).toBe(200);
  expect(seenSnapRes.json.tag).toBe("SeenSnapshot");
  expect(seenSnapRes.json.signatories).toEqual({ ["aa".repeat(32)]: hex(new Uint8Array(64).fill(0x33)) });
  expectValidSchema(seenSnapRes.json, "SeenSnapshot");
});

// ---------------------------------------------------------------------------
// 3. POST /snapshot — strict decoding, admission checks, JSON + CBOR responses
// ---------------------------------------------------------------------------

test("POST /snapshot accepts a valid ConfirmedSnapshot JSON and CBOR request, enforcing admission rules", async () => {
  const calls: Array<{ route: string; input: ClientInput }> = [];
  let nextResponse: ApiDispatchResponse = { status: 200, body: "OK" };
  const app = makeApp({
    getNodeState: () => openNodeState(CONSISTENT_CONFIRMED_INTERNAL),
    submitClientInput: async (route, input) => {
      calls.push({ route, input });
      return nextResponse;
    },
  });

  // Valid JSON: 200 OK text.
  const ok = await jsonResponse(app, "/snapshot", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(CONSISTENT_CONFIRMED_JSON),
  });
  expect(ok.status).toBe(200);
  expect(ok.contentType).toBe("application/json");
  expect(ok.json).toBe("OK");
  expect(calls.length).toBe(1);
  expect(calls[0]!.route).toBe("SideLoadSnapshot");
  expect(calls[0]!.input.kind).toBe("SideLoadSnapshot");
  if (calls[0]!.input.kind === "SideLoadSnapshot") {
    expect(calls[0]!.input.snapshot.kind).toBe("ConfirmedSnapshot");
  }

  // Inconsistent pending action (commit + decommit) -> 400 with reason, no dispatch.
  const inconsistent = await jsonResponse(app, "/snapshot", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(GOLDEN_CONFIRMED_JSON),
  });
  expect(inconsistent.status).toBe(400);
  expect(typeof inconsistent.json).toBe("string");
  expect(inconsistent.json).toContain("Snapshot must carry");
  expect(calls.length).toBe(1);

  // Malformed tag -> 400 with reason.
  const badTag = await jsonResponse(app, "/snapshot", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ tag: "Nope" }),
  });
  expect(badTag.status).toBe(400);
  expect(typeof badTag.json).toBe("string");
  expect(badTag.json).toContain("ConfirmedSnapshot.tag");
  expect(calls.length).toBe(1);

  // Malformed JSON body -> 400 with reason.
  const badJson = await jsonResponse(app, "/snapshot", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{not json",
  });
  expect(badJson.status).toBe(400);
  expect(typeof badJson.json).toBe("string");
  expect(badJson.json).toContain("invalid JSON");

  // Backend admission rejection -> SideLoadRequirementFailure JSON schema.
  nextResponse = {
    status: 400,
    body: { kind: "SideLoadSnNumberInvalid", requestedSn: 5n, lastSeenSn: 4n },
  };
  const rejected = await jsonResponse(app, "/snapshot", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(CONSISTENT_CONFIRMED_JSON),
  });
  expect(rejected.status).toBe(400);
  expect(rejected.json).toEqual({ tag: "SideLoadSnNumberInvalid", requestedSn: 5, lastSeenSn: 4 });
  expectValidSchema(rejected.json, "SideLoadRequirementFailure");

  // CBOR request body + JSON response.
  nextResponse = { status: 200, body: "OK" };
  const cborBody = encodeConfirmedSnapshot(CONSISTENT_CONFIRMED_INTERNAL);
  const cborReqJsonRes = await jsonResponse(app, "/snapshot", {
    method: "POST",
    headers: { "content-type": "application/cbor", accept: "application/json" },
    body: cborBody,
  });
  expect(cborReqJsonRes.status).toBe(200);
  expect(cborReqJsonRes.json).toBe("OK");

  // CBOR response body: canonical CBOR text "OK" (0x62 'O' 'K').
  const cborRes = await bytesResponse(app, "/snapshot", {
    method: "POST",
    headers: { "content-type": "application/cbor", accept: "application/cbor" },
    body: cborBody,
  });
  expect(cborRes.status).toBe(200);
  expect(cborRes.contentType).toBe("application/cbor");
  expect(hex(cborRes.bytes)).toBe("624f4b");

  // Snapshot set too large admission check -> SideLoadUTxOSetTooLarge JSON.
  const hugeJson: Record<string, any> = JSON.parse(JSON.stringify(CONSISTENT_CONFIRMED_JSON));
  const hugeAddress = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x77))).toString();
  const hugeOut = {
    address: hugeAddress,
    datum: null,
    datumhash: null,
    inlineDatum: null,
    inlineDatumRaw: null,
    inlineDatumhash: null,
    referenceScript: null,
    value: { lovelace: 1_000_000 },
  };
  const hugeUtxo: Record<string, any> = {};
  for (let i = 0; i < maxAccumulatorSize + 1; i += 1) {
    hugeUtxo[`${i.toString(16).padStart(64, "0")}#${i}`] = hugeOut;
  }
  hugeJson.snapshot.utxoToCommit = null;
  hugeJson.snapshot.depositTxId = null;
  hugeJson.snapshot.utxo = hugeUtxo;
  const beforeHugeCalls = calls.length;
  const hugeRes = await jsonResponse(app, "/snapshot", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(hugeJson),
  });
  expect(hugeRes.status).toBe(400);
  expect(hugeRes.json.tag).toBe("SideLoadUTxOSetTooLarge");
  expect(hugeRes.json.utxoCount).toBe(maxAccumulatorSize + 1);
  expect(hugeRes.json.maxAllowed).toBe(maxAccumulatorSize);
  expectValidSchema(hugeRes.json, "SideLoadRequirementFailure");
  expect(calls.length).toBe(beforeHugeCalls);
});

// ---------------------------------------------------------------------------
// 4. POST /commit — golden draft response, CBOR, errors
// ---------------------------------------------------------------------------

test("POST /commit returns the golden draft Transaction response and passes deadline/head args", async () => {
  const logs: string[] = [];
  let captured: any = null;
  const app = makeApp({
    getNodeState: () => commitNodeState(),
    environment: {
      depositPeriodSeconds: 3600,
      depositActivationSeconds: 3600,
      network: "testnet",
    },
    getCurrentTimeMs: () => COMMIT_NOW_MS,
    logger: (line) => logs.push(line),
    draftDepositTx: async (args) => {
      captured = args;
      expect(args.deadlineSeconds).toBe(COMMIT_DEADLINE);
      expect(args.deadlineMs).toBe(COMMIT_DEADLINE_MS);
      expect(args.currentSnapshot.kind).toBe("InitialSnapshot");
      expect(args.request.kind).toBe("simple");
      expect(args.environment.network).toBe("testnet");
      return {
        response: GOLDEN_COMMIT_DRAFT.response,
        txBytes: GOLDEN_COMMIT_DRAFT.txBytes,
      };
    },
  });

  const res = await jsonResponse(app, "/commit", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(COMMIT_REQUEST_JSON),
  });
  expect(res.status).toBe(200);
  expect(res.contentType).toBe("application/json");
  expect(res.json).toEqual({
    type: GOLDEN_COMMIT_DRAFT.response.type,
    description: GOLDEN_COMMIT_DRAFT.response.description,
    cborHex: GOLDEN_COMMIT_DRAFT.response.cborHex,
    txId: GOLDEN_COMMIT_DRAFT.response.txId,
  });
  expectValidSchema(res.json, "Transaction");
  expect(res.json.txId).toBe(COMMIT_TXID);
  expect(captured).not.toBeNull();
  expect(captured.rawRequest).toEqual(COMMIT_REQUEST_JSON);
  expect(
    logs.some(
      (line) =>
        line.includes("event=api_commit_draft") &&
        line.includes(`txid=${COMMIT_TXID}`) &&
        line.includes("ok=true"),
    ),
  ).toBe(true);
  expect(
    logs.some((line) => line.includes("event=api_http_request") && line.includes("path=/commit")),
  ).toBe(true);
});

test("POST /commit CBOR response wraps the draft tx as CBOR bytes and accepts a SimpleCommitRequest CBOR body", async () => {
  const app = makeApp({
    getNodeState: () => commitNodeState(),
    environment: {
      depositPeriodSeconds: 3600,
      depositActivationSeconds: 3600,
      network: "testnet",
    },
    getCurrentTimeMs: () => COMMIT_NOW_MS,
    draftDepositTx: async (args) => {
      expect(args.deadlineSeconds).toBe(COMMIT_DEADLINE);
      expect(args.request.kind).toBe("simple");
      return {
        response: GOLDEN_COMMIT_DRAFT.response,
        txBytes: GOLDEN_COMMIT_DRAFT.txBytes,
      };
    },
  });

  const parsedRequest = parseCommitRequestJson(COMMIT_REQUEST_JSON);
  if (parsedRequest.kind !== "simple") throw new Error("expected simple commit request");
  const flatRequest = encodeWith((w) => {
    w.text("SimpleCommitRequest");
    writeSnapshotUTxO(w, parsedRequest.utxoToCommit);
  });
  const cborRes = await bytesResponse(app, "/commit", {
    method: "POST",
    headers: { "content-type": "application/cbor", accept: "application/cbor" },
    body: flatRequest,
  });
  expect(cborRes.status).toBe(200);
  expect(cborRes.contentType).toBe("application/cbor");
  const decodedTx = decodeSingleFromBytes(cborRes.bytes, "DraftCommitTxResponse", (cursor) =>
    decodeTx(cursor, "DraftCommitTxResponse"),
  );
  expect(hex(decodedTx)).toBe(hex(GOLDEN_COMMIT_DRAFT.txBytes));
  expect(hex(cborRes.bytes)).toBe(hex(encodeTx(GOLDEN_COMMIT_DRAFT.txBytes)));
});

test("POST /commit rejects bad bodies and maps CannotCommit / draft deposit errors", async () => {
  // Malformed JSON -> 400 with reason.
  const app = makeApp({ getNodeState: () => commitNodeState() });
  const badJson = await jsonResponse(app, "/commit", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{broken",
  });
  expect(badJson.status).toBe(400);
  expect(typeof badJson.json).toBe("string");
  expect(badJson.json).toContain("invalid JSON");

  // Malformed CBOR bodies -> 400 (upstream decodeWire Left), not 500.
  const emptyCbor = await bytesResponse(app, "/commit", {
    method: "POST",
    headers: { "content-type": "application/cbor" },
    body: new Uint8Array(0),
  });
  expect(emptyCbor.status).toBe(400);

  const bogusTag = await bytesResponse(app, "/commit", {
    method: "POST",
    headers: { "content-type": "application/cbor" },
    body: encodeWith((w) => {
      w.text("NotACommitRequest");
    }),
  });
  expect(bogusTag.status).toBe(400);

  // FullCommitRequest with malformed changeAddress -> 400, not 500.
  const simpleReq = parseCommitRequestJson(COMMIT_REQUEST_JSON);
  if (simpleReq.kind !== "simple") throw new Error("expected simple commit request");
  const blueprintHex = Buffer.from(mkSimpleBlueprintTx(simpleReq.utxoToCommit).toCborBytes()).toString(
    "hex",
  );
  const badAddr = await jsonResponse(app, "/commit", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      blueprintTx: { cborHex: blueprintHex },
      utxo: COMMIT_REQUEST_JSON,
      changeAddress: "not-an-address",
    }),
  });
  expect(badAddr.status).toBe(400);
  expect(badAddr.json).toContain("changeAddress");

  // CannotCommit (Idle default projection) -> 400 Head is not open.
  const idleCommit = await jsonResponse(makeApp(), "/commit", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(COMMIT_REQUEST_JSON),
  });
  expect(idleCommit.status).toBe(400);
  expect(idleCommit.json).toBe("Head is not open");

  // DepositTooLow -> 400 DepositTooLow PostTxError JSON.
  const lowApp = makeApp({
    getNodeState: () => commitNodeState(),
    draftDepositTx: async () => {
      throw new DepositTooLowError({
        providedValue: 1n,
        minimumValue: 2n,
        source: "lookup_utxo",
      });
    },
  });
  const lowRes = await jsonResponse(lowApp, "/commit", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(COMMIT_REQUEST_JSON),
  });
  expect(lowRes.status).toBe(400);
  expect(lowRes.json).toEqual({
    tag: "DepositTooLow",
    providedValue: 1,
    minimumValue: 2,
  });
  expectValidSchema(lowRes.json, "PostTxError");

  // UnsupportedLegacyOutput -> 400 PostTxError JSON.
  const byronApp = makeApp({
    getNodeState: () => commitNodeState(),
    draftDepositTx: async () => {
      throw new UnsupportedLegacyOutputError("ab#0", "ByronAddr");
    },
  });
  const byronRes = await jsonResponse(byronApp, "/commit", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(COMMIT_REQUEST_JSON),
  });
  expect(byronRes.status).toBe(400);
  expect(byronRes.json).toEqual({ tag: "UnsupportedLegacyOutput", byronAddress: "ByronAddr" });
  expectValidSchema(byronRes.json, "PostTxError");

  // Unexpected builder error -> 500 UnexpectedPostTxError PostTxError JSON.
  const crashApp = makeApp({
    getNodeState: () => commitNodeState(),
    draftDepositTx: async () => {
      throw new Error("boom");
    },
  });
  const crashRes = await jsonResponse(crashApp, "/commit", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(COMMIT_REQUEST_JSON),
  });
  expect(crashRes.status).toBe(500);
  expect(crashRes.json).toEqual({ tag: "UnexpectedPostTxError", failureReason: "boom" });
  expectValidSchema(crashRes.json, "PostTxError");
});

// ---------------------------------------------------------------------------
// 5. POST /decommit /transaction /cardano-transaction + status codes
// ---------------------------------------------------------------------------

test("POST /transaction accepts golden Conway tx JSON and CBOR, validates bodies strictly, maps statuses", async () => {
  const calls: Array<{ route: string; input: ClientInput }> = [];
  let nextResponse: ApiDispatchResponse = {
    status: 200,
    body: { tag: "SubmitTxConfirmed", snapshotNumber: 2n },
  };
  const app = makeApp({
    submitClientInput: async (route, input) => {
      calls.push({ route, input });
      return nextResponse;
    },
  });

  const ok = await jsonResponse(app, "/transaction", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(TX_ENVELOPE),
  });
  expect(ok.status).toBe(200);
  expect(ok.contentType).toBe("application/json");
  expect(ok.json).toEqual({ tag: "SubmitTxConfirmed", snapshotNumber: 2 });
  expectValidSchema(ok.json, "SubmitL2TxResponse");
  expect(calls.at(-1)!.route).toBe("NewTx");
  const firstInput = calls.at(-1)!.input;
  expect(firstInput.kind).toBe("NewTx");
  if (firstInput.kind === "NewTx") {
    expect(hex(firstInput.transaction)).toBe(hex(TX_BYTES));
  }

  // Bad body: invalid cborHex -> 400 with reason, no dispatch.
  const before = calls.length;
  const badHex = await jsonResponse(app, "/transaction", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ cborHex: "zz", description: "", type: "Tx ConwayEra" }),
  });
  expect(badHex.status).toBe(400);
  expect(typeof badHex.json).toBe("string");
  expect(badHex.json).toContain("cborHex");
  expect(calls.length).toBe(before);

  // Missing Transaction envelope fields (api.yaml requires cborHex, description, type) -> 400.
  const missingType = await jsonResponse(app, "/transaction", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ cborHex: TX_ENVELOPE.cborHex }),
  });
  expect(missingType.status).toBe(400);
  expect(missingType.json).toContain("type");
  expect(calls.length).toBe(before);

  // txId mismatch -> 400 with reason, no dispatch.
  const mismatch = await jsonResponse(app, "/transaction", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ ...TX_ENVELOPE, txId: "00".repeat(32) }),
  });
  expect(mismatch.status).toBe(400);
  expect(mismatch.json).toContain("txId");
  expect(calls.length).toBe(before);

  // 202 OperationTimedOut JSON.
  nextResponse = {
    status: 202,
    body: { tag: "SubmitTxSubmitted", timeout: "Transaction submission timed out after 10 seconds" },
  };
  const timeout = await jsonResponse(app, "/transaction", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(TX_ENVELOPE),
  });
  expect(timeout.status).toBe(202);
  expect(timeout.json).toEqual({
    tag: "SubmitTxSubmitted",
    timeout: "Transaction submission timed out after 10 seconds",
  });
  expect(typeof timeout.json.tag).toBe("string");
  expect(typeof timeout.json.timeout).toBe("string");

  // 400 SubmitTxInvalid.
  nextResponse = { status: 400, body: { tag: "SubmitTxInvalid", validationError: "bad input" } };
  const invalid = await jsonResponse(app, "/transaction", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(TX_ENVELOPE),
  });
  expect(invalid.status).toBe(400);
  expect(invalid.json).toEqual({ tag: "SubmitTxInvalid", validationError: "bad input" });
  expectValidSchema(invalid.json, "SubmitL2TxResponse");

  // 503 SubmitTxRejected.
  nextResponse = { status: 503, body: { tag: "SubmitTxRejected", reason: "head not open" } };
  const rejected = await jsonResponse(app, "/transaction", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(TX_ENVELOPE),
  });
  expect(rejected.status).toBe(503);
  expect(rejected.json).toEqual({ tag: "SubmitTxRejected", reason: "head not open" });
  expectValidSchema(rejected.json, "SubmitL2TxResponse");

  // 202 SubmitTxSubmitted without timeout.
  nextResponse = { status: 202, body: { tag: "SubmitTxSubmitted" } };
  const submitted = await jsonResponse(app, "/transaction", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(TX_ENVELOPE),
  });
  expect(submitted.status).toBe(202);
  expect(submitted.json).toEqual({ tag: "SubmitTxSubmitted" });
  expectValidSchema(submitted.json, "SubmitL2TxResponse");

  // CBOR request body + canonical CBOR SubmitTxConfirmed response.
  nextResponse = { status: 200, body: { tag: "SubmitTxConfirmed", snapshotNumber: 2n } };
  const cborReq = encodeTx(TX_BYTES);
  const cborRes = await bytesResponse(app, "/transaction", {
    method: "POST",
    headers: { "content-type": "application/cbor", accept: "application/cbor" },
    body: cborReq,
  });
  expect(cborRes.status).toBe(200);
  expect(cborRes.contentType).toBe("application/cbor");
  // ToCBOR SubmitTxConfirmed: text tag + uint snapshotNumber (canonical CBOR).
  expect(hex(cborRes.bytes)).toBe("715375626d69745478436f6e6669726d656402");
  const cborInput = calls.at(-1)!.input;
  expect(cborInput.kind).toBe("NewTx");
  if (cborInput.kind === "NewTx") {
    expect(hex(cborInput.transaction)).toBe(hex(TX_BYTES));
  }
});

test("POST /decommit decodes the tx, dispatches Decommit, and returns string responses", async () => {
  const calls: Array<{ route: string; input: ClientInput }> = [];
  let nextResponse: ApiDispatchResponse = { status: 200, body: "OK" };
  const app = makeApp({
    submitClientInput: async (route, input) => {
      calls.push({ route, input });
      return nextResponse;
    },
  });
  const res = await jsonResponse(app, "/decommit", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(TX_ENVELOPE),
  });
  expect(res.status).toBe(200);
  expect(res.json).toBe("OK");
  expect(calls.at(-1)!.route).toBe("Decommit");
  const decommitInput = calls.at(-1)!.input;
  expect(decommitInput.kind).toBe("Decommit");
  if (decommitInput.kind === "Decommit") {
    expect(hex(decommitInput.decommitTx)).toBe(hex(TX_BYTES));
  }

  const bad = await jsonResponse(app, "/decommit", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ cborHex: "nothex" }),
  });
  expect(bad.status).toBe(400);
  expect(typeof bad.json).toBe("string");
  expect(bad.json.length).toBeGreaterThan(0);

  nextResponse = {
    status: 202,
    body: { tag: "DecommitSubmitted", timeout: "Operation timed out after 10 seconds" },
  };
  const timeout = await jsonResponse(app, "/decommit", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(TX_ENVELOPE),
  });
  expect(timeout.status).toBe(202);
  expect(timeout.json).toEqual({
    tag: "DecommitSubmitted",
    timeout: "Operation timed out after 10 seconds",
  });
});

test("POST /cardano-transaction submits the decoded tx, maps success and PostTxError", async () => {
  const submitted: string[] = [];
  const app = makeApp({
    submitCardanoTx: async (tx) => {
      submitted.push(hex(tx));
    },
  });
  const ok = await jsonResponse(app, "/cardano-transaction", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(TX_ENVELOPE),
  });
  expect(ok.status).toBe(200);
  expect(ok.contentType).toBe("application/json");
  expect(ok.json).toEqual({ tag: "TransactionSubmitted" });
  expect(submitted).toEqual([hex(TX_BYTES)]);

  const cborOk = await bytesResponse(app, "/cardano-transaction", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/cbor" },
    body: JSON.stringify(TX_ENVELOPE),
  });
  expect(cborOk.status).toBe(200);
  expect(cborOk.contentType).toBe("application/cbor");
  // ToCBOR TransactionSubmitted: CBOR text "TransactionSubmitted" only.
  expect(hex(cborOk.bytes)).toBe(`74${Buffer.from("TransactionSubmitted").toString("hex")}`);

  const bad = await jsonResponse(app, "/cardano-transaction", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ cborHex: "zz", description: "", type: "Tx ConwayEra" }),
  });
  expect(bad.status).toBe(400);
  expect(typeof bad.json).toBe("string");
  expect(bad.json).toContain("cborHex");

  const errApp = makeApp({
    submitCardanoTx: async (tx) => {
      throw { kind: "NoFuelUTXOFound", failingTx: tx };
    },
  });
  const errRes = await jsonResponse(errApp, "/cardano-transaction", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(TX_ENVELOPE),
  });
  expect(errRes.status).toBe(400);
  expect(errRes.json.tag).toBe("NoFuelUTXOFound");
  expect(errRes.json.failingTx.cborHex).toBe(TX_ENVELOPE.cborHex);
  expect(errRes.json.failingTx.txId).toBe(TX_ENVELOPE.txId.toLowerCase());
  expectValidSchema(errRes.json, "PostTxError");
});

// ---------------------------------------------------------------------------
// 6. DELETE /commits/{id}, unknown paths, 503/404 statuses
// ---------------------------------------------------------------------------

test("DELETE /commits/{id} parses TxId strictly, dispatches Recover, and returns status/text", async () => {
  const calls: Array<{ route: string; input: ClientInput }> = [];
  let nextResponse: ApiDispatchResponse = { status: 200, body: "OK" };
  const app = makeApp({
    submitClientInput: async (route, input) => {
      calls.push({ route, input });
      return nextResponse;
    },
  });
  const txid = "cc".repeat(32);
  const ok = await jsonResponse(app, `/commits/${txid}`, { method: "DELETE" });
  expect(ok.status).toBe(200);
  expect(ok.json).toBe("OK");
  expect(calls.at(-1)!.route).toBe("Recover");
  const recoverInput = calls.at(-1)!.input;
  expect(recoverInput.kind).toBe("Recover");
  if (recoverInput.kind === "Recover") {
    expect(hex(recoverInput.recoverTxId)).toBe(txid);
  }

  // Quoted JSON string TxId accepted (upstream tries Aeson decode first, then String).
  const quoted = `%22${txid}%22`;
  const quotedRes = await jsonResponse(app, `/commits/${quoted}`, { method: "DELETE" });
  expect(quotedRes.status).toBe(200);
  expect(calls.length).toBe(2);

  // Invalid TxId -> 400 cannot recover funds reason.
  const before = calls.length;
  const bad = await jsonResponse(app, "/commits/not-a-txid", { method: "DELETE" });
  expect(bad.status).toBe(400);
  expect(typeof bad.json).toBe("string");
  expect(bad.json).toContain("Cannot recover funds. Failed to parse TxId");
  expect(calls.length).toBe(before);

  // 202 timeout body.
  nextResponse = {
    status: 202,
    body: { tag: "RecoverSubmitted", timeout: "Operation timed out after 10 seconds" },
  };
  const timeout = await jsonResponse(app, `/commits/${txid}`, { method: "DELETE" });
  expect(timeout.status).toBe(202);
  expect(timeout.json).toEqual({
    tag: "RecoverSubmitted",
    timeout: "Operation timed out after 10 seconds",
  });

  // 503 from dispatch is passed through as JSON string.
  nextResponse = { status: 503, body: "Head is not open" };
  const unavailable = await jsonResponse(app, `/commits/${txid}`, { method: "DELETE" });
  expect(unavailable.status).toBe(503);
  expect(unavailable.json).toBe("Head is not open");
});

test("unknown path / method returns 400 Resource not found in negotiated encoding", async () => {
  const app = makeApp();
  const unknown = await jsonResponse(app, "/does-not-exist");
  expect(unknown.status).toBe(400);
  expect(unknown.json).toBe("Resource not found");
  expect(unknown.contentType).toBe("application/json");

  const wrongMethod = await jsonResponse(app, "/head", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}",
  });
  expect(wrongMethod.status).toBe(400);
  expect(wrongMethod.json).toBe("Resource not found");

  const cborUnknown = await bytesResponse(app, "/does-not-exist", {
    headers: { accept: "application/cbor" },
  });
  expect(cborUnknown.status).toBe(400);
  expect(cborUnknown.contentType).toBe("application/cbor");
  expect(hex(cborUnknown.bytes)).toBe("725265736f75726365206e6f7420666f756e64");

  const tooManyCommits = await jsonResponse(app, "/commits/x/y", { method: "DELETE" });
  expect(tooManyCommits.status).toBe(400);
  expect(tooManyCommits.json).toBe("Resource not found");
});

// ---------------------------------------------------------------------------
// 7. Real Bun.serve smoke test
// ---------------------------------------------------------------------------

test("Bun.serve serves /snapshot/last-seen over HTTP with JSON and CBOR negotiation", async () => {
  const handle = startHttpApiServer({
    configDoc: CONFIG_GOLDEN,
    getNodeState: () => IDLE_NODE_STATE,
    ...baselineOptions,
    port: 0,
    hostname: "127.0.0.1",
  });
  try {
    const res = await fetch(`${handle.url}/snapshot/last-seen`);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("application/json");
    expect(await res.json()).toEqual({ tag: "NoSeenSnapshot" });

    const seenList = vectorFile("SeenSnapshot");
    const firstSeen = firstFlatSample(seenList, (reader) => decodeSeenSnapshot(reader, "golden SeenSnapshot"));
    const cborRes = await fetch(`${handle.url}/snapshot/last-seen`, {
      headers: { accept: "application/cbor" },
    });
    expect(cborRes.status).toBe(200);
    expect(cborRes.headers.get("content-type")).toBe("application/cbor");
    expect(hex(new Uint8Array(await cborRes.arrayBuffer()))).toBe(hex(firstSeen.raw));
  } finally {
    handle.stop();
  }
});
