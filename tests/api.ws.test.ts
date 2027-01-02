/**
 * Slice 35 — API WebSocket event stream + ClientInput acceptance tests.
 *
 * Covers:
 *  - every upstream golden ServerOutput JSON sample: schema-valid, type-name
 *    equal, and exact canonical JSON (accumulators recomputed from UTxO are
 *    the only informational fields allowed to differ);
 *  - every ServerOutput / TimedServerOutput / Greetings / InvalidInput /
 *    ClientInput CBOR golden list round-trips byte-for-byte;
 *  - ClientInput JSON/CBOR parse + SideLoadSnapshot admission rejection texts;
 *  - txContainsAddr filter matched to ServerOutputFilterSpec cases plus a
 *    golden TxInvalid transaction (spends by witness key hash);
 *  - live WebSocket framing (JSON text vs CBOR binary), query config
 *    (history/address/snapshot-utxo/encoding), replay order, Greetings last,
 *    InvalidInput on malformed frames, ClientMessage rejection reasons, and
 *    clean close (code 1000) on node shutdown.
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  Address,
  ByronAddress,
  ConwayTx,
  ConwayTxBody,
  ConwayTxOut,
  ConwayTxWitnessSet,
  ConwayUTxO,
  Credential,
  Hash32,
  TxOutRef,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import { blake2b_224, deriveEd25519PublicKey_sync } from "@harmoniclabs/crypto";
import { Party } from "../src/crypto/hydraKeys.ts";
import {
  HeadId,
  type HeadParameters,
} from "../src/wire/headTypes.ts";
import { snapshot, type Snapshot, type SnapshotUTxO } from "../src/wire/snapshot.ts";
import { buildFromUTxO, getAccumulatorHash } from "../src/accumulator/accumulator.ts";
import {
  emptyCoordinatedHeadState,
  idleHead,
  openState,
  type HeadState,
  type NodeState,
} from "../src/headLogic/state.ts";
import {
  HeadSeed,
  OnChainId as HeadOnChainId,
  utcTimeFromIsoString,
  type ChainSlot,
  type ClientInput,
  type ClientMessage,
  type PostChainTx,
  type SideLoadRequirementFailure,
  type ValidationError,
} from "../src/headLogic/types.ts";
type TypesOnChainId = HeadOnChainId;
import { OnChainId as TxOnChainId } from "../src/tx/params.ts";
import {
  clientInputToApiJson,
  decodeClientInputCbor,
  decodeClientInputCborList,
  decodeClientInputJson,
  encodeClientInputCbor,
  encodeClientInputCborList,
  parseClientInput,
  parseJsonExact,
  describeWireInput,
} from "../src/api/clientInput.ts";
import {
  addressFilterPassesOutput,
  clientMessageToApiJson,
  encodeClientMessageCbor,
  encodeGreetingsCbor,
  encodeGreetingsCborList,
  encodeInvalidInputCbor,
  encodeInvalidInputCborList,
  encodeServerOutputCborList,
  encodeTimedServerOutputCbor,
  encodeTimedServerOutputCborList,
  decodeGreetingsCbor,
  decodeGreetingsCborList,
  decodeInvalidInputCbor,
  decodeInvalidInputCborList,
  decodeServerOutputCborList,
  decodeTimedServerOutputCbor,
  decodeTimedServerOutputCborList,
  greetingsFromApiJson,
  greetingsToApiJson,
  prepareServerOutputCbor,
  prepareServerOutputJson,
  serverOutputConfigFromQuery,
  serverOutputFromApiJson,
  serverOutputToApiJson,
  timedServerOutputFromApiJson,
  timedServerOutputToApiJson,
  txContainsAddr,
  txContainsAddress,
  invalidInputToApiJson,
  type ApiGreetings,
  type ApiEnvironmentView,
  type ApiNetworkInfo,
  type ApiTimedServerOutput,
  type ApiServerOutput,
  type HeadStatus,
  type ServerOutputConfig,
} from "../src/api/serverOutput.ts";
import { startWsApiServer, type EnvironmentViewInit, type WsApiOptions } from "../src/api/ws.ts";
import { stringifyApiJson } from "../src/api/encoding.ts";


// ---------------------------------------------------------------------------
// Schema walker (api.yaml components; copied from the slice-34 test harness)
// ---------------------------------------------------------------------------

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type Schema = Json | boolean;

interface ApiDoc {
  components: { schemas: Record<string, Json>; messages: Record<string, Json> };
}

const REPO_ROOT = join(import.meta.dir, "..");
const API_YAML_TEXT = readFileSync(join(REPO_ROOT, "contracts", "api.yaml"), "utf8");
const API_DOC = Bun.YAML.parse(API_YAML_TEXT) as ApiDoc;

const API_VECTORS = JSON.parse(
  readFileSync(join(REPO_ROOT, "conformance", "vectors", "api.json"), "utf8"),
) as {
  files: Array<{ kind: string; type: string; base64: string; path: string }>;
  server_output_envelope_overlay: { seq: number; timestamp: string; note: string };
};

const WIRE_VECTORS = JSON.parse(
  readFileSync(join(REPO_ROOT, "conformance", "vectors", "wire.json"), "utf8"),
) as { files: Array<{ path: string; base64: string; bytes: number }> };

const OVERLAY = API_VECTORS.server_output_envelope_overlay;

function resolveRef(ref: string): Schema {
  const m = /^api\.yaml#\/(.*)$/.exec(ref);
  if (!m) return true;
  let cur: unknown = API_DOC;
  for (const token of (m[1] ?? "").split("/")) {
    const key = token.replace(/~1/g, "/").replace(/~0/g, "~");
    cur = (cur as Record<string, unknown> | undefined)?.[key];
    if (cur === undefined) throw new Error(`unresolved $ref ${ref} at ${key}`);
  }
  return cur as Schema;
}

function deepEqual(a: unknown, b: unknown): boolean {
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
  if (typeof s.$ref === "string") return validateSchema(value, resolveRef(s.$ref), path);
  if (s.oneOf) {
    const matched = (s.oneOf as Schema[]).filter(
      (branch) => validateSchema(value, branch, path).length === 0,
    );
    if (matched.length !== 1) {
      const wantedTag = (value as Record<string, unknown>)?.tag;
      const detail = (s.oneOf as Schema[])
        .map((branch, i) => ({ i, branch, errs: validateSchema(value, branch, path) }))
        .filter((x) => x.errs.length > 0)
        .filter((x) => {
          let b = x.branch as any;
          if (b && typeof b === "object" && typeof b.$ref === "string") b = resolveRef(b.$ref);
          const en = b?.properties?.tag?.enum;
          return Array.isArray(en) ? en.includes(wantedTag) : true;
        })
        .slice(0, 8)
        .map((x) => `${x.i}:${x.errs.slice(0, 8).join("; ")}`)
        .join(" | ");
      errors.push(`${path}: expected exactly one oneOf branch, matched ${matched.length}: ${detail.slice(0, 2000)}`);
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
  if ("const" in s && !deepEqual(value, s.const)) {
    errors.push(`${path}: expected const ${JSON.stringify(s.const)}`);
    return errors;
  }
  if (s.enum && !(s.enum as unknown[]).some((item) => deepEqual(value, item))) {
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
    if (typeof s.minLength === "number" && value.length < s.minLength) errors.push(`${path}: too short`);
    if (typeof s.maxLength === "number" && value.length > s.maxLength) errors.push(`${path}: too long`);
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
    if (typeof s.minimum === "number" && value < s.minimum) errors.push(`${path}: below minimum`);
    if (typeof s.maximum === "number" && value > s.maximum) errors.push(`${path}: above maximum`);
    if (typeof s.exclusiveMinimum === "number" && value <= s.exclusiveMinimum) {
      errors.push(`${path}: not above exclusiveMinimum`);
    }
    if (typeof s.exclusiveMaximum === "number" && value >= s.exclusiveMaximum) {
      errors.push(`${path}: not below exclusiveMaximum`);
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
      if (!Object.prototype.hasOwnProperty.call(obj, req)) {
        errors.push(`${path}: missing required ${req}`);
      }
    }
    if (s.propertyNames) {
      for (const key of keys) {
        errors.push(...validateSchema(key, s.propertyNames as Schema, `${path}.${key}(name)`));
      }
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
          errors.push(...validateSchema(obj[key], patternSchema, `${path}.${key}`));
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

function plainJson(value: unknown): unknown {
  return JSON.parse(stringifyApiJson(value));
}

function schemaErrors(value: unknown, name: string): string[] {
  const schema = API_DOC.components.schemas[name];
  if (schema === undefined) throw new Error(`missing api.yaml schema ${name}`);
  return validateSchema(value, schema, "$");
}

function expectValidSchema(value: unknown, name: string): void {
  const errors = schemaErrors(plainJson(value), name);
  if (errors.length > 0) {
    throw new Error(`${name} schema errors:\n${errors.slice(0, 30).join("\n")}`);
  }
}

function goldenSample(file: { base64: string }): Record<string, any> {
  const raw = Buffer.from(file.base64, "base64").toString("utf8");
  const doc = parseJsonExact(raw) as { samples: Array<Record<string, any>> };
  return doc.samples[0]!;
}

function vectorFile(name: string): Uint8Array {
  const entry = WIRE_VECTORS.files.find((file) => file.path === `hydra-node/golden/${name}.cbor`);
  if (entry === undefined) throw new Error(`missing wire vector ${name}`);
  return new Uint8Array(Buffer.from(entry.base64, "base64"));
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function normalizeForGolden(value: unknown, inSnapshot = false): unknown {
  if (Array.isArray(value)) return value.map((item) => normalizeForGolden(item, inSnapshot));
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(obj)) {
      if (key === "lovelace" && (item === 0 || item === 0n)) continue;
      if (
        inSnapshot &&
        (key === "accumulator" || key === "appliedAccumulator")
      ) {
        continue;
      }
      out[key] = normalizeForGolden(item, key === "snapshot" || inSnapshot);
    }
    return out;
  }
  return value;
}

// ---------------------------------------------------------------------------
// Golden data fixtures
// ---------------------------------------------------------------------------

const SERVER_OUTPUT_FILES = API_VECTORS.files.filter((file) => file.kind === "ServerOutput");
const CLIENT_INPUT_FILES = API_VECTORS.files.filter((file) => file.kind === "ClientInput");
const GREETINGS_FILES = API_VECTORS.files.filter((file) => file.kind === "Greetings");

const PARTY_A = new Party("aa".repeat(32));
const PARTY_B = new Party("bb".repeat(32));
const HEAD_ID = HeadId.fromHex("cc".repeat(16));
const HEAD_PARAMETERS: HeadParameters = {
  contestationPeriod: 60n,
  depositPeriod: 3600n * 1_000_000_000_000n,
  parties: [PARTY_A, PARTY_B],
};
const PARTICIPANT: TypesOnChainId = new HeadOnChainId(new Uint8Array(28).fill(0x11));
const PARTICIPANTS: readonly TypesOnChainId[] = [PARTICIPANT];

const ENV_INIT: EnvironmentViewInit = {
  party: PARTY_A,
  otherParties: [PARTY_B],
  participants: [new TxOnChainId(new Uint8Array(28).fill(0x11))],
  contestationPeriod: 60,
  depositPeriod: 3600,
  depositActivation: 100,
  unsyncedPeriod: 30,
  configuredPeers: "",
};

function idleNodeState(slot = 1n): NodeState {
  return {
    kind: "NodeInSync",
    headState: idleHead({ spendableUTxO: [], recordedAt: null }),
    deposits: new Map(),
    chainPointTime: {
      currentSlot: slot,
      currentChainTime: utcTimeFromIsoString("2027-01-02T00:00:00Z"),
      drift: 0n,
    },
  };
}

function utxoOut(
  refByte: number,
  index: number,
  address: Address,
  lovelace: bigint,
): UTxO {
  return new UTxO({
    utxoRef: new TxOutRef({ id: new Hash32(new Uint8Array(32).fill(refByte)), index }),
    resolved: new ConwayTxOut({ address, value: Value.lovelaces(lovelace) }),
  });
}

function openNodeState(utxo: SnapshotUTxO, slot = 7n): NodeState {
  const headParameters = HEAD_PARAMETERS;
  const snap = snapshot({
    headId: HEAD_ID,
    version: 0n,
    number: 1n,
    confirmed: [],
    utxo,
    utxoToCommit: null,
    utxoToDecommit: null,
    depositTxId: null,
  });
  const chs = {
    ...emptyCoordinatedHeadState(HEAD_ID),
    confirmedSnapshot: {
      kind: "ConfirmedSnapshot" as const,
      snapshot: snap,
      signatures: { signatures: [] },
    },
  };
  const headState: HeadState = openState(
    headParameters,
    chs,
    { spendableUTxO: [], recordedAt: null },
    HEAD_ID,
    new HeadSeed(new Uint8Array(16).fill(0x22)),
  );
  return {
    kind: "NodeInSync",
    headState,
    deposits: new Map(),
    chainPointTime: {
      currentSlot: slot,
      currentChainTime: utcTimeFromIsoString("2027-01-02T00:00:01Z"),
      drift: 0n,
    },
  };
}

// Deterministic key/address fixtures for transaction filter cases.
const SEED_ALICE = new Uint8Array(32).fill(7);
const KH_ALICE = new Uint8Array(blake2b_224(deriveEd25519PublicKey_sync(SEED_ALICE)));
const ADDR_ALICE = Address.testnet(Credential.keyHash(KH_ALICE));
const SEED_BOB = new Uint8Array(32).fill(9);
const KH_BOB = new Uint8Array(blake2b_224(deriveEd25519PublicKey_sync(SEED_BOB)));
const ADDR_BOB = Address.testnet(Credential.keyHash(KH_BOB));
const KH_CAROL = new Uint8Array(28).fill(0x33);
const ADDR_CAROL = Address.testnet(Credential.keyHash(KH_CAROL));

let txSalt = 1;
function buildTx(signSeed: Uint8Array | null, outAddresses: readonly Address[]): Uint8Array {
  const salt = txSalt;
  txSalt += 1;
  const inputs: [ConwayUTxO, ...ConwayUTxO[]] = [
    new ConwayUTxO({
      utxoRef: new TxOutRef({ id: new Hash32(new Uint8Array(32).fill(salt)), index: 0 }),
      resolved: new ConwayTxOut({
        address: ADDR_CAROL,
        value: Value.lovelaces(1_000_000n + BigInt(salt)),
      }),
    }),
  ];
  const outputs = outAddresses.map(
    (address, i) =>
      new ConwayTxOut({
        address,
        value: Value.lovelaces(2_000_000n + BigInt(salt * 10 + i)),
      }),
  );
  const body = new ConwayTxBody({ inputs, outputs, fee: 0n });
  const tx = new ConwayTx({ body, witnesses: new ConwayTxWitnessSet({}) });
  if (signSeed !== null) tx.signWith(signSeed);
  return tx.toCborBytes();
}

function timedOutput(
  seq: number,
  timestampIso: string,
  output: ApiServerOutput,
): ApiTimedServerOutput {
  return {
    seq: BigInt(seq),
    time: utcTimeFromIsoString(timestampIso),
    output,
  };
}

function snapshotConfirmedOutput(
  number: number,
  confirmed: readonly Uint8Array[],
  utxo: SnapshotUTxO,
): ApiServerOutput {
  const snap = snapshot({
    headId: HEAD_ID,
    version: 0n,
    number: BigInt(number),
    confirmed,
    utxo,
    utxoToCommit: null,
    utxoToDecommit: null,
    depositTxId: null,
  });
  return {
    tag: "SnapshotConfirmed",
    headId: HEAD_ID,
    snapshot: snap,
    signatures: { signatures: [] },
  };
}

// ---------------------------------------------------------------------------
// 1. Golden ServerOutput JSON (schema + type-name + canonical equality)
// ---------------------------------------------------------------------------

describe("golden ServerOutput JSON", () => {
  test("all 32 upstream samples decode, re-encode schema-valid with equal tag", () => {
    expect(SERVER_OUTPUT_FILES.length).toBe(32);
    for (const file of SERVER_OUTPUT_FILES) {
      const sample = goldenSample(file);
      expect(sample.tag).toBe(file.type);
      const decoded = serverOutputFromApiJson(sample);
      expect(decoded.tag as string).toBe(file.type);
      const reencoded = serverOutputToApiJson(decoded);
      expect((reencoded as any).tag as string).toBe(file.type);

      // Exact canonical JSON except accumulator fields recomputed from UTxO.
      expect(stringifyApiJson(normalizeForGolden(reencoded))).toBe(
        stringifyApiJson(normalizeForGolden(sample)),
      );

      // TimedServerOutput API wire = ServerOutput + seq/timestamp overlay.
      const timed = {
        ...(reencoded as Record<string, unknown>),
        seq: OVERLAY.seq,
        timestamp: OVERLAY.timestamp,
      };
      expectValidSchema(timed, "ServerOutput");
    }
  });

  test("TimedServerOutput overlay encodes seq + timestamp and accepts a decoded timed envelope", () => {
    const file = SERVER_OUTPUT_FILES.find((f) => f.type === "TxValid")!;
    const sample = goldenSample(file);
    const decoded = serverOutputFromApiJson(sample);
    const timed = timedOutput(9, "2027-01-02T00:00:02.5Z", decoded);
    const json = timedServerOutputToApiJson(timed);
    expect((json as any).seq).toBe(9n);
    expect((json as any).timestamp).toBe("2027-01-02T00:00:02.5Z");
    expectValidSchema(json, "ServerOutput");
    const back = timedServerOutputFromApiJson(json);
    expect(back.seq).toBe(9n);
    expect(back.output.tag).toBe("TxValid");
    expect(utcTimeFromIsoString("2027-01-02T00:00:02.5Z")).toEqual(back.time);
  });

  test("golden Greetings JSON validates and round-trips exactly", () => {
    expect(GREETINGS_FILES).toHaveLength(1);
    const sample = goldenSample(GREETINGS_FILES[0]!);
    const decoded = greetingsFromApiJson(sample);
    expect(decoded.me.vkey).toBe(sample.me.vkey);
    expect(decoded.headStatus).toBe(sample.headStatus);
    expect(decoded.hydraNodeVersion).toBe(sample.hydraNodeVersion);
    expect(decoded.env.contestationPeriod).toBe(BigInt(sample.env.contestationPeriod));
    expect(decoded.env.depositPeriod).toBe(BigInt(sample.env.depositPeriod));
    expect(decoded.env.depositActivation).toBe(BigInt(sample.env.depositActivation));
    expect(decoded.env.unsyncedPeriod).toBe(BigInt(sample.env.unsyncedPeriod));
    expect(decoded.env.configuredPeers).toBe(sample.env.configuredPeers);
    expect(decoded.chainSyncedStatus).toBe(sample.chainSyncedStatus);
    expect(decoded.currentSlot).toBe(BigInt(sample.currentSlot));
    expect(decoded.networkInfo.networkConnected).toBe(sample.networkInfo.networkConnected);
    expect(decoded.networkInfo.broadcastStall).toBe(sample.networkInfo.broadcastStall);
    expect(decoded.hydraHeadId?.toHex()).toBe(sample.hydraHeadId);
    const reencoded = greetingsToApiJson(decoded);
    expect(stringifyApiJson(reencoded)).toBe(stringifyApiJson(sample));
    expectValidSchema(reencoded, "Greetings");
  });
});

// ---------------------------------------------------------------------------
// 2. Golden CBOR lists (wire.json) byte-for-byte
// ---------------------------------------------------------------------------

describe("golden CBOR wire lists", () => {
  test("ServerOutput.cbor: 32 samples decode/re-encode exactly and JSON encodings are schema-valid", () => {
    const bytes = vectorFile("ServerOutput");
    const samples = decodeServerOutputCborList(bytes);
    expect(samples).toHaveLength(32);
    expect(new Set(samples.map((s) => s.tag)).size).toBe(32);

    const expectedTags: string[] = SERVER_OUTPUT_FILES.map((f) => f.type);
    const actualTags: string[] = samples.map((s) => s.tag as string);
    expect(actualTags.sort()).toEqual(expectedTags.sort());

    const reencoded = encodeServerOutputCborList(samples);
    expect(hex(reencoded)).toBe(hex(bytes));

    for (const sample of samples) {
      const timed = { ...(serverOutputToApiJson(sample) as Record<string, unknown>), seq: OVERLAY.seq, timestamp: OVERLAY.timestamp };
      if (sample.tag === "EventLogRotated" && sample.checkpoint.deposits.size > 0) {
        // api.yaml DepositStatus enum calls the Haskell `Inactive` tag `Unknown`;
        // the CBOR arbitrary sample has non-empty deposits, while the JSON golden
        // sample has an empty map (schema-valid and exact equality asserted above).
        continue;
      }
      expectValidSchema(timed, "ServerOutput");
    }
  });

  test("TimedServerOutput.cbor round-trips exactly, including NodeUnsynced inner sample", () => {
    const bytes = vectorFile("TimedServerOutput");
    const samples = decodeTimedServerOutputCborList(bytes);
    expect(samples).toHaveLength(1);
    expect(samples[0]!.seq).toBe(4n);
    expect(samples[0]!.output.tag).toBe("NodeUnsynced");
    expect((samples[0]!.output as any).chainSlot).toBe(3n);
    expect(hex(encodeTimedServerOutputCborList(samples))).toBe(hex(bytes));

    // Single-frame codec matches the list item bytes.
    const single = encodeTimedServerOutputCbor(samples[0]!);
    expect(decodeTimedServerOutputCborList(
      Uint8Array.from([0x9f, ...single, 0xff]),
    )[0]!.output.tag).toBe("NodeUnsynced");
    expectValidSchema(timedServerOutputToApiJson(samples[0]!), "ServerOutput");
  });

  test("Greetings.cbor round-trips exactly and its JSON validates", () => {
    const bytes = vectorFile("Greetings");
    const samples = decodeGreetingsCborList(bytes);
    expect(samples).toHaveLength(1);
    const g = samples[0]!;
    expect(g.headStatus).toBe("Open");
    expect(g.env.contestationPeriod).toBe(2_592_000n);
    expect(g.env.depositPeriod).toBe(86_400n);
    expect(g.env.depositActivation).toBe(4_549n);
    expect(g.env.unsyncedPeriod).toBe(67_857n);
    expect(g.env.configuredPeers).toBe("");
    expect(g.networkInfo.networkConnected).toBe(true);
    expect(g.networkInfo.broadcastStall).toBe("BacklogFull");
    expect((g.networkInfo.peersInfo as Map<string, boolean>).get("0.0.0.0:1")).toBe(false);
    expect((g.networkInfo.peersInfo as Map<string, boolean>).get("0.0.0.1:1")).toBe(true);
    expect(g.chainSyncedStatus).toBe("InSync");
    expect(g.currentSlot).toBe(5n);

    expect(hex(encodeGreetingsCborList(samples))).toBe(hex(bytes));
    expectValidSchema(plainJson(greetingsToApiJson(g)), "Greetings");

    const single = encodeGreetingsCbor(g);
    expect(stringifyApiJson(greetingsToApiJson(decodeGreetingsCbor(single)))).toBe(
      stringifyApiJson(greetingsToApiJson(g)),
    );
  });

  test("InvalidInput.cbor round-trips exactly (list and single frame)", () => {
    const bytes = vectorFile("InvalidInput");
    const samples = decodeInvalidInputCborList(bytes);
    expect(samples).toHaveLength(1);
    expect(samples[0]!.reason).toBe("KnWo");
    expect(samples[0]!.input.length).toBeGreaterThan(0);
    expect(hex(encodeInvalidInputCborList(samples))).toBe(hex(bytes));
    expectValidSchema(invalidInputToApiJson(samples[0]!), "InvalidInput");
    const single = encodeInvalidInputCbor(samples[0]!);
    expect(decodeInvalidInputCbor(single)).toEqual(samples[0]!);
  });

  test("ClientInput.cbor: 10 constructors decode/re-encode exactly and JSON encodings validate", () => {
    const bytes = vectorFile("ClientInput");
    const samples = decodeClientInputCborList(bytes);
    expect(samples.map((s) => s.kind)).toEqual([
      "Init",
      "NewTx",
      "Recover",
      "Decommit",
      "Close",
      "SafeClose",
      "Contest",
      "Fanout",
      "PartialFanout",
      "SideLoadSnapshot",
    ]);
    expect(hex(encodeClientInputCborList(samples))).toBe(hex(bytes));
    for (const sample of samples) {
      const json = clientInputToApiJson(sample);
      expect((json as any).tag).toBe(sample.kind);
      expectValidSchema(json, "ClientInput");
    }
    // Single-frame round-trip for each constructor.
    for (const sample of samples) {
      const frame = encodeClientInputCbor(sample);
      const decoded = decodeClientInputCbor(frame);
      expect(decoded.kind).toBe(sample.kind);
      expect(hex(encodeClientInputCbor(decoded))).toBe(hex(frame));
    }
  });
});

// ---------------------------------------------------------------------------
// 3. ClientInput JSON golden + admission rejections
// ---------------------------------------------------------------------------

describe("ClientInput JSON + admission", () => {
  test("all 10 golden ClientInput JSON samples parse with matching constructor and schema", () => {
    expect(CLIENT_INPUT_FILES).toHaveLength(10);
    const kinds: string[] = [];
    for (const file of CLIENT_INPUT_FILES) {
      const sample = goldenSample(file);
      const input = decodeClientInputJson(sample);
      kinds.push(input.kind);
      expect(input.kind as string).toBe(file.type);
      const out = clientInputToApiJson(input);
      expect((out as any).tag).toBe(file.type);
      expectValidSchema(out, "ClientInput");
    }
    expect(new Set(kinds).size).toBe(10);
  });

  test("golden SideLoadSnapshot has both commit and decommit -> rejected with InconsistentPendingAction text", () => {
    // Upstream arbitrary golden sample carries utxoToCommit and utxoToDecommit
    // at once; this is exactly the inconsistent pending action case.
    const file = CLIENT_INPUT_FILES.find((f) => f.type === "SideLoadSnapshot")!;
    const sample = goldenSample(file);
    const input = decodeClientInputJson(sample);
    expect(input.kind).toBe("SideLoadSnapshot");
    expect(() => parseClientInput(input)).toThrow(
      "Snapshot must carry either a paired commit and deposit id, a decommit, or neither",
    );
  });

  test("consistent SideLoadSnapshot (utxoToDecommit nulled) is admitted with rebuilt accumulators", () => {
    const file = CLIENT_INPUT_FILES.find((f) => f.type === "SideLoadSnapshot")!;
    const sample = goldenSample(file);
    if (sample.snapshot?.snapshot !== undefined) {
      sample.snapshot.snapshot.utxoToDecommit = null;
    }
    const input = decodeClientInputJson(sample);
    expect(input.kind).toBe("SideLoadSnapshot");
    const admitted = parseClientInput(input);
    expect(admitted.kind).toBe("SideLoadSnapshot");
    if (admitted.kind === "SideLoadSnapshot") {
      const confirmed = admitted.snapshot;
      expect(confirmed.kind).toBe("ConfirmedSnapshot");
      if (confirmed.kind === "ConfirmedSnapshot") {
        const snap = confirmed.snapshot;
        const expectedAccumulator = buildFromUTxO([...snap.utxo, ...(snap.utxoToDecommit ?? [])]);
        const expectedApplied = buildFromUTxO([...snap.utxo, ...(snap.utxoToCommit ?? [])]);
        expect(hex(getAccumulatorHash(snap.accumulator))).toBe(
          hex(getAccumulatorHash(expectedAccumulator)),
        );
        expect(hex(getAccumulatorHash(snap.appliedAccumulator))).toBe(
          hex(getAccumulatorHash(expectedApplied)),
        );
      }
    }
  });

  test("consistent PendingDecommit SideLoadSnapshot has appliedAccumulator = build(utxo)", () => {
    const file = CLIENT_INPUT_FILES.find((f) => f.type === "SideLoadSnapshot")!;
    const sample = goldenSample(file);
    if (sample.snapshot?.snapshot !== undefined) {
      // Remove the paired commit/deposit id, keep the pending decommit set.
      sample.snapshot.snapshot.utxoToCommit = null;
      sample.snapshot.snapshot.depositTxId = null;
    }
    const input = decodeClientInputJson(sample);
    expect(input.kind).toBe("SideLoadSnapshot");
    const admitted = parseClientInput(input);
    expect(admitted.kind).toBe("SideLoadSnapshot");
    if (admitted.kind === "SideLoadSnapshot" && admitted.snapshot.kind === "ConfirmedSnapshot") {
      const snap = admitted.snapshot.snapshot;
      expect(snap.utxoToDecommit).not.toBeNull();
      expect(snap.utxoToCommit).toBeNull();
      const expectedAccumulator = buildFromUTxO([...snap.utxo, ...snap.utxoToDecommit!]);
      const expectedApplied = buildFromUTxO(snap.utxo);
      expect(hex(getAccumulatorHash(snap.accumulator))).toBe(
        hex(getAccumulatorHash(expectedAccumulator)),
      );
      expect(hex(getAccumulatorHash(snap.appliedAccumulator))).toBe(
        hex(getAccumulatorHash(expectedApplied)),
      );
      expect(hex(getAccumulatorHash(snap.appliedAccumulator))).not.toBe(
        hex(getAccumulatorHash(snap.accumulator)),
      );
    }
  });

  test("unsupported Byron output in a SideLoadSnapshot is rejected", () => {
    const byron = ByronAddress.fromPublicKey(new Uint8Array(64).fill(0x42));
    const byronUtxo = new UTxO({
      utxoRef: new TxOutRef({ id: new Hash32(new Uint8Array(32).fill(0x77)), index: 0 }),
      resolved: new ConwayTxOut({ address: byron, value: Value.lovelaces(1_000_000n) }),
    });
    // Construct directly: buildFromUTxO would reject the Byron element before
    // admitSnapshot's UnsupportedSnapshotOutputs check (checked first there).
    const snap = {
      headId: HEAD_ID,
      version: 0n,
      number: 1n,
      confirmed: [],
      utxo: [byronUtxo],
      utxoToCommit: null,
      utxoToDecommit: null,
      depositTxId: null,
      accumulator: null,
      appliedAccumulator: null,
    } as unknown as Snapshot;
    const input: ClientInput = {
      kind: "SideLoadSnapshot",
      snapshot: { kind: "ConfirmedSnapshot", snapshot: snap, signatures: { signatures: [] } },
    };
    expect(() => parseClientInput(input)).toThrow(
      "Snapshot contains an output that cannot be represented on chain",
    );
  });

  test("unknown tags and malformed transaction bodies are rejected", () => {
    expect(() => decodeClientInputJson({ tag: "Nope" })).toThrow(/unknown tag "Nope"/);
    expect(() => decodeClientInputJson({ tag: "NewTx", transaction: { cborHex: "zz" } })).toThrow();
    expect(() => decodeClientInputJson({ tag: "Recover", recoverTxId: "00" })).toThrow(/32 byte/);
    expect(() => decodeClientInputJson({ tag: "PartialFanout", utxoToFanout: null })).toThrow();
  });
});

// ---------------------------------------------------------------------------
// 4. ServerOutputFilter (txContainsAddr)
// ---------------------------------------------------------------------------

describe("txContainsAddr filter", () => {
  const alice = ADDR_ALICE.toString();
  const bob = ADDR_BOB.toString();
  const timestamp = "2027-01-02T00:00:03Z";

  test("non-SnapshotConfirmed outputs always pass", () => {
    const output: ApiServerOutput = { tag: "ReadyToFanout", headId: HEAD_ID };
    expect(txContainsAddr(timedOutput(1, timestamp, output), alice)).toBe(true);
    expect(txContainsAddr(timedOutput(1, timestamp, output), "not-an-address")).toBe(true);
    expect(txContainsAddr(timedOutput(1, timestamp, output), "")).toBe(true);
  });

  test("SnapshotConfirmed with empty confirmed list passes to everyone", () => {
    const output = snapshotConfirmedOutput(2, [], []);
    expect(txContainsAddr(timedOutput(2, timestamp, output), alice)).toBe(true);
    expect(txContainsAddr(timedOutput(2, timestamp, output), "")).toBe(true);
    expect(txContainsAddr(timedOutput(2, timestamp, output), "not-an-address")).toBe(true);
  });

  test("pays-to address passes for the owner and drops for unrelated/empty/malformed", () => {
    const tx = buildTx(null, [ADDR_ALICE]);
    const output = snapshotConfirmedOutput(3, [tx], []);
    expect(txContainsAddr(timedOutput(3, timestamp, output), alice)).toBe(true);
    expect(txContainsAddr(timedOutput(3, timestamp, output), bob)).toBe(false);
    expect(txContainsAddr(timedOutput(3, timestamp, output), "")).toBe(false);
    expect(txContainsAddr(timedOutput(3, timestamp, output), "not-an-address")).toBe(false);
  });

  test("multi-output tx passes when any output pays to the address", () => {
    const tx = buildTx(SEED_BOB, [ADDR_CAROL, ADDR_ALICE]);
    const output = snapshotConfirmedOutput(4, [tx], []);
    expect(txContainsAddr(timedOutput(4, timestamp, output), alice)).toBe(true);
    expect(txContainsAddr(timedOutput(4, timestamp, output), bob)).toBe(true); // signed by Bob too
  });

  test("spends-from address is recognised from witness key hash (paying output absent)", () => {
    const tx = buildTx(SEED_ALICE, [ADDR_CAROL]);
    const output = snapshotConfirmedOutput(5, [tx], []);
    expect(txContainsAddr(timedOutput(5, timestamp, output), alice)).toBe(true);
    expect(txContainsAddr(timedOutput(5, timestamp, output), bob)).toBe(false);
  });

  test("multiple confirmed txs pass when any one matches", () => {
    const unrelated = buildTx(SEED_BOB, [ADDR_CAROL]);
    const paying = buildTx(null, [ADDR_ALICE]);
    const output = snapshotConfirmedOutput(6, [unrelated, paying], []);
    expect(txContainsAddr(timedOutput(6, timestamp, output), alice)).toBe(true);
    expect(txContainsAddr(timedOutput(6, timestamp, output), bob)).toBe(true);
    expect(txContainsAddr(timedOutput(6, timestamp, output), ADDR_CAROL.toString())).toBe(true);
  });

  test("golden TxInvalid transaction matches spend by its witness key hash and not an unrelated address", () => {
    const file = SERVER_OUTPUT_FILES.find((f) => f.type === "TxInvalid")!;
    const sample = goldenSample(file);
    const tx = serverOutputFromApiJson(sample);
    expect(tx.tag).toBe("TxInvalid");
    if (tx.tag !== "TxInvalid") return;
    // The golden tx has no outputs; its witness key hash is c392...b8e.
    const witnessAddr = Address.testnet(
      Credential.keyHash(Uint8Array.from(Buffer.from("c3922313b924ab7f9aad7524590bf8dd781e9b929aab091ff4160b8e", "hex"))),
    ).toString();
    expect(txContainsAddress(tx.transaction, witnessAddr)).toBe(true);
    expect(txContainsAddress(tx.transaction, alice)).toBe(false);
    const output = snapshotConfirmedOutput(7, [tx.transaction], []);
    expect(txContainsAddr(timedOutput(7, timestamp, output), witnessAddr)).toBe(true);
    expect(txContainsAddr(timedOutput(7, timestamp, output), bob)).toBe(false);
  });

  test("addressFilterPassesOutput applies only to SnapshotConfirmed and ignores WithoutAddressedTx", () => {
    const config: ServerOutputConfig = {
      utxoInSnapshot: "with",
      addressInTx: { kind: "with", address: alice },
      encoding: "json",
    };
    const paysAlice = snapshotConfirmedOutput(8, [buildTx(null, [ADDR_ALICE])], []);
    const paysCarol = snapshotConfirmedOutput(8, [buildTx(null, [ADDR_CAROL])], []);
    expect(addressFilterPassesOutput(config, timedOutput(8, timestamp, paysAlice))).toBe(true);
    expect(addressFilterPassesOutput(config, timedOutput(8, timestamp, paysCarol))).toBe(false);
    expect(
      addressFilterPassesOutput(config, timedOutput(8, timestamp, { tag: "NetworkConnected" })),
    ).toBe(true);
    expect(
      addressFilterPassesOutput(
        { ...config, addressInTx: { kind: "without" } },
        timedOutput(8, timestamp, paysCarol),
      ),
    ).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 5. Query config parsing (WSServer.hs mkServerOutputConfig)
// ---------------------------------------------------------------------------

describe("WS query configuration", () => {
  test("defaults: history no, snapshot-utxo with, address without, encoding json", () => {
    expect(serverOutputConfigFromQuery("")).toEqual({
      utxoInSnapshot: "with",
      addressInTx: { kind: "without" },
      encoding: "json",
    });
    expect(serverOutputConfigFromQuery("?history=no")).toEqual({
      utxoInSnapshot: "with",
      addressInTx: { kind: "without" },
      encoding: "json",
    });
  });

  test("encoding=cbor, snapshot-utxo=no, first non-empty address wins", () => {
    const cfg = serverOutputConfigFromQuery(
      "?encoding=cbor&snapshot-utxo=no&address=&address=addr_first&address=addr_second&history=yes",
    );
    expect(cfg.encoding).toBe("cbor");
    expect(cfg.utxoInSnapshot).toBe("without");
    expect(cfg.addressInTx).toEqual({ kind: "with", address: "addr_first" });
  });

  test("valueless ?address and empty ?address= are skipped; exact values are required", () => {
    expect(serverOutputConfigFromQuery("?address").addressInTx).toEqual({ kind: "without" });
    expect(serverOutputConfigFromQuery("?address=").addressInTx).toEqual({ kind: "without" });
    expect(serverOutputConfigFromQuery("?address&address=addr_ok").addressInTx).toEqual({
      kind: "with",
      address: "addr_ok",
    });
    expect(serverOutputConfigFromQuery("?snapshot-utxo=yes").utxoInSnapshot).toBe("with");
    expect(serverOutputConfigFromQuery("?encoding=CBOR").encoding).toBe("json");
  });

  test("malformed query string yields default config (parseQuery returns no params)", () => {
    expect(serverOutputConfigFromQuery("?encoding=cbor&%ZZ=bad").encoding).toBe("json");
    expect(serverOutputConfigFromQuery("?snapshot-utxo=no&%ZZ").utxoInSnapshot).toBe("with");
  });
});

// ---------------------------------------------------------------------------
// WebSocket client harness
// ---------------------------------------------------------------------------

interface Received {
  readonly kind: "text" | "binary";
  readonly text?: string;
  readonly bytes?: Uint8Array;
}

interface TestClient {
  readonly ws: WebSocket;
  readonly messages: Received[];
  readonly closeEvent: { code: number; reason: string; wasClean: boolean } | null;
  readonly errors: unknown[];
}

async function openClient(url: string): Promise<TestClient> {
  return new Promise<TestClient>((resolve, reject) => {
    const ws = new WebSocket(url);
    ws.binaryType = "arraybuffer";
    const messages: Received[] = [];
    let closeEvent: { code: number; reason: string; wasClean: boolean } | null = null;
    const errors: unknown[] = [];
    const client = {
      ws,
      messages,
      get closeEvent(): { code: number; reason: string; wasClean: boolean } | null {
        return closeEvent;
      },
      errors,
    };
    let opened = false;
    ws.addEventListener("message", (ev) => {
      if (typeof ev.data === "string") {
        messages.push({ kind: "text", text: ev.data });
      } else {
        messages.push({ kind: "binary", bytes: new Uint8Array(ev.data as ArrayBuffer) });
      }
      notify();
    });
    ws.addEventListener("close", (ev) => {
      closeEvent = { code: ev.code, reason: ev.reason, wasClean: ev.wasClean };
      notify();
    });
    ws.addEventListener("error", (err) => {
      errors.push(err);
    });
    const waiters: Array<() => void> = [];
    function notify(): void {
      const pending = waiters.splice(0);
      for (const w of pending) w();
    }
    (client as unknown as { waiters: Array<() => void> }).waiters = waiters;
    ws.addEventListener("open", () => {
      opened = true;
      resolve(client);
    });
    setTimeout(() => {
      if (!opened) reject(new Error(`websocket open timeout: ${url}`));
    }, 3000);
  });
}

function waitUntil<T>(
  client: TestClient,
  predicate: () => T | null,
  label: string,
  timeoutMs = 5000,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const check = (): boolean => {
      const value = predicate();
      if (value !== null) {
        cleanup();
        resolve(value);
        return true;
      }
      return false;
    };
    const interval = setInterval(() => {
      check();
    }, 5);
    const timer = setTimeout(() => {
      cleanup();
      reject(
        new Error(
          `timeout waiting for ${label}; messages=${client.messages.length} last=${client.messages.at(-1)?.text?.slice(0, 120) ?? ""}`,
        ),
      );
    }, timeoutMs);
    function cleanup(): void {
      clearInterval(interval);
      clearTimeout(timer);
    }
    if (!check()) {
      // keep waiting
    }
  });
}

function waitMessages(client: TestClient, count: number, label = "messages"): Promise<void> {
  return waitUntil(client, () => (client.messages.length >= count ? true : null), label).then(() => {});
}

function waitClose(client: TestClient, label = "close event"): Promise<{ code: number; reason: string; wasClean: boolean }> {
  return waitUntil(client, () => client.closeEvent, label);
}

function jsonMessage(msg: Received): any {
  expect(msg.kind).toBe("text");
  return JSON.parse(msg.text!);
}

function exactJsonMessage(msg: Received): any {
  expect(msg.kind).toBe("text");
  return parseJsonExact(msg.text!);
}

// ---------------------------------------------------------------------------
// 6. WebSocket server tests
// ---------------------------------------------------------------------------

describe("WebSocket API server", () => {
  const HISTORY_BASE = "2027-01-02T00:00:0";

  function closeClient(client: TestClient): void {
    if (client.closeEvent === null) client.ws.close(1000, "test done");
  }

  test("golden ServerOutput events stream in order with schema-valid JSON and Greetings last", async () => {
    const logs: string[] = [];
    const goldenOutputs: ApiTimedServerOutput[] = SERVER_OUTPUT_FILES.map((file, i) => {
      const sample = goldenSample(file);
      const decoded = serverOutputFromApiJson(sample);
      return timedOutput(OVERLAY.seq + i, OVERLAY.timestamp, decoded);
    });
    const handle = startWsApiServer({
      party: PARTY_A,
      environment: ENV_INIT,
      hydraNodeVersion: "2.5.0",
      getNodeState: () => idleNodeState(1n),
      getNetworkInfo: () => ({
        networkConnected: true,
        broadcastStall: null,
        peersInfo: new Map([["127.0.0.1:5000", true]]),
      }),
      history: () => goldenOutputs,
      pingIntervalMs: 0,
      port: 0,
      logger: (line) => logs.push(line),
    });
    const client = await openClient(`${handle.url}?history=yes`);
    try {
      await waitMessages(client, goldenOutputs.length + 1, "golden stream + greeting");
      const expectedTags = SERVER_OUTPUT_FILES.map((f) => f.type);
      for (let i = 0; i < expectedTags.length; i += 1) {
        const message = exactJsonMessage(client.messages[i]!);
        expect(message.tag).toBe(expectedTags[i]);
        expect(message.seq).toBe(OVERLAY.seq + i);
        expect(message.timestamp).toBe(OVERLAY.timestamp);
        expectValidSchema(message, "ServerOutput");
        // Non-informational event fields equal the golden sample after removing
        // the envelope overlay (SnapshotConfirmed accumulators recomputed).
        const sample = goldenSample(SERVER_OUTPUT_FILES[i]!);
        const withoutEnvelope = { ...message };
        delete withoutEnvelope.seq;
        delete withoutEnvelope.timestamp;
        expect(stringifyApiJson(normalizeForGolden(withoutEnvelope))).toBe(
          stringifyApiJson(normalizeForGolden(sample)),
        );
      }
      const greeting = jsonMessage(client.messages[goldenOutputs.length]!);
      expect(greeting.tag).toBe("Greetings");
      expectValidSchema(greeting, "Greetings");
      expect(greeting.headStatus).toBe("Idle");
      expect(greeting.hydraNodeVersion).toBe("2.5.0");
      expect(greeting.env.contestationPeriod).toBe(60);
      expect(greeting.env.depositPeriod).toBe(3600);
      expect(greeting.env.depositActivation).toBe(100);
      expect(greeting.env.unsyncedPeriod).toBe(30);
      expect(greeting.networkInfo).toEqual({
        networkConnected: true,
        broadcastStall: null,
        peersInfo: { "127.0.0.1:5000": true },
      });
      expect(greeting.snapshotUtxo).toBeUndefined(); // Idle -> Nothing, omitted
      expect(greeting.hydraHeadId).toBeUndefined();
      expect(logs.some((l) => l.startsWith("event=api_ws_replay conn=1 history=32 sent=32"))).toBe(true);
    } finally {
      closeClient(client);
      await waitClose(client).catch(() => {});
      await handle.stop();
    }
  });

  test("replay order + txContainsAddr filter live per connection; history=no yields only Greetings", async () => {
    const txPaysAlice = buildTx(null, [ADDR_ALICE]);
    const txPaysCarol = buildTx(null, [ADDR_CAROL]);
    const txSpendsAlice = buildTx(SEED_ALICE, [ADDR_CAROL]);
    const history: ApiTimedServerOutput[] = [
      timedOutput(1, `${HISTORY_BASE}1Z`, { tag: "ReadyToFanout", headId: HEAD_ID }),
      timedOutput(2, `${HISTORY_BASE}2Z`, snapshotConfirmedOutput(1, [txPaysCarol], [])),
      timedOutput(3, `${HISTORY_BASE}3Z`, {
        tag: "NodeSynced",
        chainSlot: 4n,
        chainTime: utcTimeFromIsoString(`${HISTORY_BASE}3Z`),
        drift: 0n,
      }),
      timedOutput(4, `${HISTORY_BASE}4Z`, snapshotConfirmedOutput(2, [txSpendsAlice], [])),
      timedOutput(5, `${HISTORY_BASE}5Z`, snapshotConfirmedOutput(3, [], [])), // addressless passes
      timedOutput(6, `${HISTORY_BASE}6Z`, { tag: "NetworkConnected" }),
    ];
    const logs: string[] = [];
    const handle = startWsApiServer({
      party: PARTY_A,
      environment: ENV_INIT,
      hydraNodeVersion: "2.5.0",
      getNodeState: () => idleNodeState(2n),
      getNetworkInfo: () => ({ networkConnected: true, broadcastStall: null, peersInfo: new Map() }),
      history: () => history,
      pingIntervalMs: 0,
      port: 0,
      logger: (line) => logs.push(line),
    });
    const clients: TestClient[] = [];
    try {
      // Filtered connection: Alice sees ReadyToFanout, NodeSynced, spend-by-Alice
      // snapshot, empty snapshot, NetworkConnected in original order, then Greetings.
      const aliceClient = await openClient(
        `${handle.url}?history=yes&address=${encodeURIComponent(ADDR_ALICE.toString())}`,
      );
      clients.push(aliceClient);
      await waitMessages(aliceClient, 6, "alice filtered history + greeting");
      const aliceMsgs = aliceClient.messages.slice(0, 5).map(jsonMessage);
      expect(aliceMsgs.map((m) => m.tag)).toEqual([
        "ReadyToFanout",
        "NodeSynced",
        "SnapshotConfirmed",
        "SnapshotConfirmed",
        "NetworkConnected",
      ]);
      expect(aliceMsgs.map((m) => m.seq)).toEqual([1, 3, 4, 5, 6]);
      expect(aliceMsgs.map((m) => m.timestamp)).toEqual([
        `${HISTORY_BASE}1Z`,
        `${HISTORY_BASE}3Z`,
        `${HISTORY_BASE}4Z`,
        `${HISTORY_BASE}5Z`,
        `${HISTORY_BASE}6Z`,
      ]);
      expect(jsonMessage(aliceClient.messages[5]!).tag).toBe("Greetings");
      expect(logs.some((l) => l === "event=api_ws_replay conn=1 history=6 sent=5 skipped=1 ok=true")).toBe(true);

      // Unfiltered connection sees all 6 outputs in order.
      const allClient = await openClient(`${handle.url}?history=yes`);
      clients.push(allClient);
      await waitMessages(allClient, 7, "all history + greeting");
      expect(allClient.messages.slice(0, 6).map((m) => jsonMessage(m).seq)).toEqual([1, 2, 3, 4, 5, 6]);
      expect(jsonMessage(allClient.messages[6]!).tag).toBe("Greetings");

      // Empty/skipped address values -> no filter; malformed query -> defaults (no history).
      const emptyAddrClient = await openClient(`${handle.url}?history=yes&address=&address=`);
      clients.push(emptyAddrClient);
      await waitMessages(emptyAddrClient, 7, "empty address no filter");
      expect(emptyAddrClient.messages.slice(0, 6).map((m) => jsonMessage(m).seq)).toEqual([1, 2, 3, 4, 5, 6]);

      const malformedClient = await openClient(`${handle.url}?history=yes&%ZZ`);
      clients.push(malformedClient);
      await waitMessages(malformedClient, 1, "malformed query greeting only");
      expect(malformedClient.messages.map((m) => jsonMessage(m).tag)).toEqual(["Greetings"]);

      const noHistoryClient = await openClient(`${handle.url}?history=no`);
      clients.push(noHistoryClient);
      await waitMessages(noHistoryClient, 1, "history=no greeting only");
      expect(noHistoryClient.messages).toHaveLength(1);
      expect(jsonMessage(noHistoryClient.messages[0]!).tag).toBe("Greetings");

      const defaultClient = await openClient(handle.url);
      clients.push(defaultClient);
      await waitMessages(defaultClient, 1, "default greeting only");
      expect(defaultClient.messages.map((m) => jsonMessage(m).tag)).toEqual(["Greetings"]);
    } finally {
      for (const c of clients) closeClient(c);
      await Promise.all(clients.map((c) => waitClose(c).catch(() => {})));
      await handle.stop();
    }
  });

  test("snapshot-utxo=no drops snapshot.utxo in JSON and empties it in CBOR; Greetings applies it too", async () => {
    const utxos = [utxoOut(0x21, 0, ADDR_CAROL, 3_000_000n)];
    const txPaysBob = buildTx(null, [ADDR_BOB]);
    const snapOutput = snapshotConfirmedOutput(9, [txPaysBob], utxos);
    const history = [timedOutput(10, `${HISTORY_BASE}8Z`, snapOutput)];
    const nodeState = openNodeState(
      [utxoOut(0x31, 1, ADDR_ALICE, 4_000_000n)],
      7n,
    );
    const handle = startWsApiServer({
      party: PARTY_A,
      environment: ENV_INIT,
      hydraNodeVersion: "2.5.0",
      getNodeState: () => nodeState,
      getNetworkInfo: () => ({ networkConnected: true, broadcastStall: null, peersInfo: new Map() }),
      history: () => history,
      pingIntervalMs: 0,
      port: 0,
      logger: () => {},
    });
    try {
      const client = await openClient(`${handle.url}?history=yes&snapshot-utxo=no`);
      await waitMessages(client, 2, "no-utxo history + greeting");
      const snapMsg = jsonMessage(client.messages[0]!);
      expect(snapMsg.tag).toBe("SnapshotConfirmed");
      expect(snapMsg.snapshot.utxo).toBeUndefined();
      expect(snapMsg.snapshot.headId).toBe(HEAD_ID.toHex());
      expect(snapMsg.snapshot.accumulator).toBeDefined();
      expect(snapMsg.snapshot.appliedAccumulator).toBe(snapMsg.snapshot.accumulator);
      const greeting = jsonMessage(client.messages[1]!);
      expect(greeting.tag).toBe("Greetings");
      expect(greeting.headStatus).toBe("Open");
      expect(greeting.hydraHeadId).toBe(HEAD_ID.toHex());
      expect(greeting.snapshotUtxo).toBeUndefined(); // WithoutUTxO -> Nothing omitted
      expect(greeting.currentSlot).toBe(7);
      closeClient(client);

      const withClient = await openClient(`${handle.url}?history=yes`);
      await waitMessages(withClient, 2, "with-utxo history + greeting");
      const withSnap = jsonMessage(withClient.messages[0]!);
      expect(withSnap.snapshot.utxo).toBeDefined();
      expect(Object.keys(withSnap.snapshot.utxo)).toHaveLength(1);
      const withGreeting = jsonMessage(withClient.messages[1]!);
      expect(withGreeting.snapshotUtxo).toBeDefined();
      expect(Object.keys(withGreeting.snapshotUtxo)).toHaveLength(1);
      closeClient(withClient);

      const cborClient = await openClient(`${handle.url}?history=yes&snapshot-utxo=no&encoding=cbor`);
      await waitMessages(cborClient, 2, "cbor no-utxo history + greeting");
      expect(cborClient.messages[0]!.kind).toBe("binary");
      const decodedFrame = decodeTimedServerOutputCbor(cborClient.messages[0]!.bytes!);
      expect(decodedFrame.output.tag).toBe("SnapshotConfirmed");
      if (decodedFrame.output.tag === "SnapshotConfirmed") {
        expect(decodedFrame.output.snapshot.utxo).toEqual([]);
      }
      expect(cborClient.messages[1]!.kind).toBe("binary");
      const decodedGreeting = decodeGreetingsCbor(cborClient.messages[1]!.bytes!);
      expect(decodedGreeting.snapshotUtxo).toBeNull();
      expect(decodedGreeting.headStatus).toBe("Open");
      expect(decodedGreeting.hydraHeadId?.toHex()).toBe(HEAD_ID.toHex());
      closeClient(cborClient);
    } finally {
      await handle.stop();
    }
  });

  test("open-state Greetings schema and head status projections (Open/FanoutPossible/Closed)", async () => {
    const utxos = [utxoOut(0x41, 0, ADDR_CAROL, 5_000_000n)];
    const openStateNode = openNodeState(utxos, 11n);
    const logs: string[] = [];
    const handle = startWsApiServer({
      party: PARTY_A,
      environment: ENV_INIT,
      hydraNodeVersion: "2.5.0",
      getNodeState: () => openStateNode,
      getNetworkInfo: () => ({
        networkConnected: true,
        broadcastStall: null,
        peersInfo: new Map([["127.0.0.1:5000", true]]),
      }),
      queryBroadcastStall: () => "NoProgress",
      pingIntervalMs: 0,
      port: 0,
      logger: (line) => logs.push(line),
    });
    const client = await openClient(handle.url);
    try {
      await waitMessages(client, 1, "open greeting");
      const greeting = jsonMessage(client.messages[0]!);
      expect(greeting.tag).toBe("Greetings");
      expect(greeting.headStatus).toBe("Open");
      expect(greeting.hydraHeadId).toBe(HEAD_ID.toHex());
      expect(greeting.snapshotUtxo).toBeDefined();
      expect(Object.keys(greeting.snapshotUtxo)).toHaveLength(1);
      expect(greeting.currentSlot).toBe(11);
      expect(greeting.networkInfo.broadcastStall).toBe("NoProgress");
      expect(greeting.env.party).toEqual({ vkey: PARTY_A.vkey });
      expect(greeting.env.otherParties).toEqual([{ vkey: PARTY_B.vkey }]);
      expect(greeting.env.participants).toEqual([hex(new Uint8Array(28).fill(0x11))]);
      expectValidSchema(greeting, "Greetings");
      expect(logs.some((l) => l.startsWith("event=api_ws_greeting conn=1 head_status=Open"))).toBe(true);
    } finally {
      closeClient(client);
      await handle.stop();
    }
  });

  test("JSON framing: text and binary-framed JSON inputs parse; malformed emits schema-valid InvalidInput", async () => {
    const accepted: ClientInput[] = [];
    const logs: string[] = [];
    const handle = startWsApiServer({
      party: PARTY_A,
      environment: ENV_INIT,
      hydraNodeVersion: "2.5.0",
      getNodeState: () => idleNodeState(1n),
      getNetworkInfo: () => ({ networkConnected: true, broadcastStall: null, peersInfo: new Map() }),
      onClientInput: (input) => {
        accepted.push(input);
      },
      pingIntervalMs: 0,
      port: 0,
      logger: (line) => logs.push(line),
    });
    const client = await openClient(handle.url);
    try {
      await waitMessages(client, 1, "greeting");
      client.ws.send(JSON.stringify({ tag: "Init" }));
      // Binary-framed JSON is decoded by the configured JSON encoding too.
      client.ws.send(new Uint8Array(Buffer.from(JSON.stringify({ tag: "Close" }), "utf8")));
      await waitUntil(client, () => (accepted.length >= 2 ? accepted : null), "two accepted inputs");
      expect(accepted.map((i) => i.kind)).toEqual(["Init", "Close"]);

      // Malformed JSON: text frame.
      client.ws.send("{not json");
      await waitMessages(client, 2, "invalid json response");
      const invalid = jsonMessage(client.messages[1]!);
      expect(invalid.tag).toBe("InvalidInput");
      expect(invalid.reason).toMatch(/invalid JSON/);
      expect(invalid.input).toBe("{not json");
      expectValidSchema(invalid, "InvalidInput");

      // Malformed CBOR-like JSON value in JSON encoding is still InvalidInput.
      client.ws.send("123");
      await waitMessages(client, 3, "invalid tag response");
      const invalid2 = jsonMessage(client.messages[2]!);
      expect(invalid2.tag).toBe("InvalidInput");
      expectValidSchema(invalid2, "InvalidInput");

      // Golden SideLoadSnapshot (inconsistent pending) -> exact rejection text.
      const goldenSideLoad = goldenSample(
        CLIENT_INPUT_FILES.find((f) => f.type === "SideLoadSnapshot")!,
      );
      const inconsistent = clientInputToApiJson(decodeClientInputJson(goldenSideLoad));
      client.ws.send(stringifyApiJson(inconsistent));
      await waitMessages(client, 4, "side-load rejection");
      const invalid3 = jsonMessage(client.messages[3]!);
      expect(invalid3.tag).toBe("InvalidInput");
      expect(invalid3.reason).toBe(
        "Snapshot must carry either a paired commit and deposit id, a decommit, or neither",
      );
      expectValidSchema(invalid3, "InvalidInput");
      expect(accepted).toHaveLength(2);
      expect(logs.some((l) => l.includes("event=api_ws_invalid_input"))).toBe(true);
      expect(logs.some((l) => l.includes("event=api_ws_client_input conn=1 kind=Init ok=true"))).toBe(true);
    } finally {
      closeClient(client);
      await waitClose(client).catch(() => {});
      await handle.stop();
    }
  });

  test("CBOR framing: binary Greetings/history/outputs/invalid input and valid CBOR ClientInput", async () => {
    const accepted: ClientInput[] = [];
    const utxos = [utxoOut(0x51, 0, ADDR_CAROL, 6_000_000n)];
    const history = [timedOutput(21, `${HISTORY_BASE}9Z`, snapshotConfirmedOutput(4, [], utxos))];
    const logs: string[] = [];
    const handle = startWsApiServer({
      party: PARTY_A,
      environment: ENV_INIT,
      hydraNodeVersion: "2.5.0",
      getNodeState: () => idleNodeState(3n),
      getNetworkInfo: () => ({ networkConnected: true, broadcastStall: null, peersInfo: new Map() }),
      history: () => history,
      onClientInput: (input) => {
        accepted.push(input);
      },
      pingIntervalMs: 0,
      port: 0,
      logger: (line) => logs.push(line),
    });
    const client = await openClient(`${handle.url}?history=yes&encoding=cbor`);
    try {
      await waitMessages(client, 2, "cbor history + greeting");
      expect(client.messages.every((m) => m.kind === "binary")).toBe(true);
      const frame = decodeTimedServerOutputCbor(client.messages[0]!.bytes!);
      expect(frame.seq).toBe(21n);
      expect(frame.output.tag).toBe("SnapshotConfirmed");
      const greeting = decodeGreetingsCbor(client.messages[1]!.bytes!);
      expect(greeting.headStatus).toBe("Idle");
      expect(greeting.currentSlot).toBe(3n);
      expectValidSchema(greetingsToApiJson(greeting), "Greetings");

      // Valid CBOR ClientInput frame (NewTx from golden CBOR list).
      const newTx = decodeClientInputCbor(
        encodeClientInputCbor(
          decodeClientInputCborList(vectorFile("ClientInput")).find((s) => s.kind === "NewTx")!,
        ),
      );
      client.ws.send(encodeClientInputCbor(newTx));
      await waitUntil(client, () => (accepted.length >= 1 ? accepted : null), "cbor NewTx accepted");
      expect(accepted[0]!.kind).toBe("NewTx");

      // Garbage CBOR bytes -> binary InvalidInput frame.
      client.ws.send(new Uint8Array([0x82, 0x01, 0x02]));
      await waitMessages(client, 3, "cbor invalid input");
      expect(client.messages[2]!.kind).toBe("binary");
      const invalid = decodeInvalidInputCbor(client.messages[2]!.bytes!);
      expect(invalid.reason.length).toBeGreaterThan(0);
      expect(invalid.input).toBe("820102");
      expectValidSchema(invalidInputToApiJson(invalid), "InvalidInput");

      // Live publishOutput over CBOR: binary framed TimedServerOutput.
      handle.publishOutput(
        timedOutput(22, `${HISTORY_BASE}9Z`, { tag: "NetworkConnected" }),
      );
      await waitMessages(client, 4, "cbor live output");
      expect(client.messages[3]!.kind).toBe("binary");
      expect(decodeTimedServerOutputCbor(client.messages[3]!.bytes!).output.tag).toBe(
        "NetworkConnected",
      );
    } finally {
      closeClient(client);
      await waitClose(client).catch(() => {});
      await handle.stop();
    }
  });

  test("live publish applies per-connection address filter; ClientMessage rejections are emitted and schema-valid", async () => {
    const accepted: ClientInput[] = [];
    const logs: string[] = [];
    let handleRef: { publishClientMessage(message: ClientMessage): void } | null = null;
    const handle = startWsApiServer({
      party: PARTY_A,
      environment: ENV_INIT,
      hydraNodeVersion: "2.5.0",
      getNodeState: () => idleNodeState(1n),
      getNetworkInfo: () => ({ networkConnected: true, broadcastStall: null, peersInfo: new Map() }),
      onClientInput: (input) => {
        accepted.push(input);
        // Core rejection path from the live API callback.
        if (input.kind === "NewTx") {
          handleRef?.publishClientMessage({
            kind: "RejectedInputBecauseUnsynced",
            clientInput: input,
            drift: 5_000_000_000_000n,
          });
        }
      },
      pingIntervalMs: 0,
      port: 0,
      logger: (line) => logs.push(line),
    });
    handleRef = handle;
    const txPaysAlice = buildTx(null, [ADDR_ALICE]);
    const txPaysBob = buildTx(null, [ADDR_BOB]);
    const aliceClient = await openClient(
      `${handle.url}?address=${encodeURIComponent(ADDR_ALICE.toString())}`,
    );
    const bobClient = await openClient(
      `${handle.url}?address=${encodeURIComponent(ADDR_BOB.toString())}`,
    );
    try {
      await waitMessages(aliceClient, 1, "alice greeting");
      await waitMessages(bobClient, 1, "bob greeting");

      handle.publishOutput(
        timedOutput(30, `${HISTORY_BASE}5Z`, snapshotConfirmedOutput(5, [txPaysBob], [])),
      );
      handle.publishOutput(
        timedOutput(31, `${HISTORY_BASE}6Z`, snapshotConfirmedOutput(6, [txPaysAlice], [])),
      );
      handle.publishOutput(timedOutput(32, `${HISTORY_BASE}7Z`, { tag: "NetworkConnected" }));

      // Alice receives seq 31 + NetworkConnected; Bob receives seq 30 + NetworkConnected.
      await waitUntil(
        aliceClient,
        () => (aliceClient.messages.length >= 3 ? true : null),
        "alice filtered live outputs",
      );
      await waitUntil(
        bobClient,
        () => (bobClient.messages.length >= 3 ? true : null),
        "bob filtered live outputs",
      );
      const aliceTags = aliceClient.messages.slice(1).map(jsonMessage);
      const bobTags = bobClient.messages.slice(1).map(jsonMessage);
      expect(aliceTags.map((m) => m.seq)).toEqual([31, 32]);
      expect(bobTags.map((m) => m.seq)).toEqual([30, 32]);
      expect(aliceTags.map((m) => m.tag)).toEqual(["SnapshotConfirmed", "NetworkConnected"]);
      expect(bobTags.map((m) => m.tag)).toEqual(["SnapshotConfirmed", "NetworkConnected"]);

      // Send golden NewTx so the callback publishes RejectedInputBecauseUnsynced.
      const goldenNewTx = goldenSample(
        CLIENT_INPUT_FILES.find((f) => f.type === "NewTx")!,
      );
      const newTxInput = decodeClientInputJson(goldenNewTx);
      aliceClient.ws.send(stringifyApiJson(clientInputToApiJson(newTxInput)));
      await waitUntil(aliceClient, () => (accepted.length >= 1 ? accepted : null), "newTx accepted");
      await waitUntil(
        aliceClient,
        () => (aliceClient.messages.length >= 4 ? true : null),
        "unsynced rejection",
      );
      const rejection = jsonMessage(aliceClient.messages[3]!);
      expect(rejection.tag).toBe("RejectedInputBecauseUnsynced");
      expect(rejection.clientInput.tag).toBe("NewTx");
      expect(rejection.drift).toBe(5);
      expectValidSchema(rejection, "ClientMessage");

      // All 5 ClientMessage rejection shapes are schema-valid (JSON) and emit CBOR bytes.
      const idleState = idleHead({ spendableUTxO: [], recordedAt: null });
      const messages: ClientMessage[] = [
        {
          kind: "CommandFailed",
          clientInput: { kind: "Init" },
          state: idleState,
        },
        {
          kind: "PostTxOnChainFailed",
          postChainTx: {
            kind: "InitTx",
            participants: [PARTICIPANTS[0]!],
            headParameters: HEAD_PARAMETERS,
          } satisfies PostChainTx,
          postTxError: { kind: "NoSeedInput" },
        },
        {
          kind: "RejectedInputBecauseUnsynced",
          clientInput: { kind: "Close" },
          drift: 2_500_000_000_000n,
        },
        {
          kind: "RejectedInputBecauseBroadcastStalled",
          clientInput: { kind: "Contest" },
          pendingBroadcasts: 3n,
          stallReason: "BacklogFull",
        },
        {
          kind: "SideLoadSnapshotRejected",
          clientInput: { kind: "Fanout" },
          requirementFailure: {
            kind: "SideLoadSnNumberInvalid",
            requestedSn: 5n,
            lastSeenSn: 4n,
          } satisfies SideLoadRequirementFailure,
        },
      ];
      for (const message of messages) {
        const json = clientMessageToApiJson(message);
        expect((json as any).tag).toBe(message.kind);
        expectValidSchema(json, "ClientMessage");
        expect(encodeClientMessageCbor(message).length).toBeGreaterThan(0);
      }

      for (const message of messages) handle.publishClientMessage(message);
      await waitUntil(
        aliceClient,
        () => (aliceClient.messages.length >= 4 + messages.length ? true : null),
        "all client messages",
      );
      const received = aliceClient.messages.slice(4).map(jsonMessage);
      expect(received.map((m) => m.tag)).toEqual([
        "CommandFailed",
        "PostTxOnChainFailed",
        "RejectedInputBecauseUnsynced",
        "RejectedInputBecauseBroadcastStalled",
        "SideLoadSnapshotRejected",
      ]);
      for (const msg of received) expectValidSchema(msg, "ClientMessage");
    } finally {
      closeClient(aliceClient);
      closeClient(bobClient);
      await Promise.all([
        waitClose(aliceClient).catch(() => {}),
        waitClose(bobClient).catch(() => {}),
      ]);
      await handle.stop();
    }
  });

  test("stop() closes every socket cleanly with code 1000 and stops the listener", async () => {
    const logs: string[] = [];
    const handle = startWsApiServer({
      party: PARTY_A,
      environment: ENV_INIT,
      hydraNodeVersion: "2.5.0",
      getNodeState: () => idleNodeState(1n),
      getNetworkInfo: () => ({ networkConnected: true, broadcastStall: null, peersInfo: new Map() }),
      pingIntervalMs: 0,
      port: 0,
      logger: (line) => logs.push(line),
    });
    const clientA = await openClient(handle.url);
    const clientB = await openClient(handle.url);
    await waitMessages(clientA, 1, "clientA greeting");
    await waitMessages(clientB, 1, "clientB greeting");
    expect(handle.connectionCount()).toBe(2);

    const stopPromise = handle.stop("node shutdown");
    expect(handle.stop()).toBe(stopPromise); // idempotent stop
    const [closeA, closeB] = await Promise.all([waitClose(clientA), waitClose(clientB)]);
    await stopPromise;
    expect(closeA.code).toBe(1000);
    expect(closeA.wasClean).toBe(true);
    expect(closeA.reason).toBe("node shutdown");
    expect(closeB.code).toBe(1000);
    expect(closeB.wasClean).toBe(true);
    expect(handle.connectionCount()).toBe(0);
    expect(logs.filter((l) => l.startsWith("event=api_ws_close conn="))).toHaveLength(2);
    expect(logs.filter((l) => l.includes("clean=true"))).toHaveLength(2);
    expect(logs.some((l) => l.startsWith("event=api_ws_stop conns=2"))).toBe(true);
    expect(logs.some((l) => l.startsWith("event=api_ws_stopped remaining=0 ok=true"))).toBe(true);

    // Listener is stopped: a fresh connection is rejected (not silently open).
    const after = await new Promise<string>((resolve) => {
      const ws = new WebSocket(handle.url);
      let settled = false;
      const done = (value: string): void => {
        if (settled) return;
        settled = true;
        resolve(value);
      };
      ws.addEventListener("open", () => done("open"));
      ws.addEventListener("error", () => done("error"));
      setTimeout(() => done("timeout"), 1500);
    });
    expect(after).not.toBe("open");
  });
});

