/**
 * Slice 34 — Hydra HTTP API encodings (API json.yaml / WireFormat.hs).
 *
 * Ports `Hydra.API.WireFormat` and the JSON shapes of `contracts/api.yaml`:
 *  - content negotiation: `Accept` / `Content-Type` containing
 *    `application/cbor` selects CBOR, anything else is JSON (WireFormat.hs);
 *  - JSON is rendered with sorted object keys (matching upstream golden JSON
 *    files) and exact BigInt integer rendering for large ledger values;
 *  - CBOR responses use the same flat generic-tagged codecs as the wire slices
 *    (`encodeHeadState`, `encodeSeenSnapshot`, `encodeConfirmedSnapshot`,
 *    `writeSnapshotUTxO`, `writeTxIdList`, `encodeTx`, ledger PParams map).
 *
 * No IO here: pure conversion helpers used by `src/api/http.ts` and tests.
 */
import {
  Cbor,
  CborArray,
  CborBytes,
  CborMap,
  CborNegInt,
  CborObj,
  CborPositiveRational,
  CborSimple,
  CborText as CborTextObj,
  CborUInt,
} from "@harmoniclabs/cbor";
import { ExBudget } from "@harmoniclabs/plutus-machine";
import { blake2b_256 } from "@harmoniclabs/crypto";
import {
  Address,
  Hash32,
  Script,
  ScriptType,
  TxOut,
  Tx as LedgerTxClass,
  UTxO,
  Value,
  partialProtocolParametersToCborObj,
  type ProtocolParameters,
} from "@harmoniclabs/cardano-ledger-ts";
import {
  DataConstr,
  DataI,
  DataB,
  DataList,
  DataMap,
  dataToCbor,
  isData,
  type Data,
} from "@harmoniclabs/plutus-data";
import { bytesToHex, hexToBytes } from "../crypto/hydraKeys.ts";
import {
  HeadId as HeadIdClass,
  type HeadId,
  type HeadParameters,
  type Signature,
  type Tx,
  type TxId,
  encodeTx,
  writeTxIdList,
} from "../wire/headTypes.ts";
import {
  type ConfirmedSnapshot,
  type Snapshot,
  type SnapshotUTxO,
  snapshot as mkSnapshot,
  decodeConfirmedSnapshotBytes,
  encodeConfirmedSnapshot,
  encodeSnapshot as encodeSnapshotImpl,
  writeSnapshotUTxO,
} from "../wire/snapshot.ts";
import {
  type ChainStateAt,
  type CoordinatedHeadState,
  type FinalizedSnapshot,
  type HeadState,
  type SeenSnapshot,
  encodeHeadState,
  encodeSeenSnapshot,
} from "../headLogic/state.ts";
import {
  utcTimeToIsoString,
  type ChainPoint,
  type SideLoadRequirementFailure,
} from "../headLogic/types.ts";
import { getAccumulatorHash } from "../accumulator/accumulator.ts";
import { decodeLedgerTx } from "../ledger/applyTx.ts";
import {
  CborWriter,
  encodeWith as encodeWithImpl,
  tokenCursor,
  decodeSingleFromBytes,
  readTagText,
  readMaybe,
} from "../wire/encoding.ts";
import { decodeTx, writeTx } from "../wire/headTypes.ts";
import { decodeSnapshotUTxO, writeSnapshotUTxO as writeUtxoMap } from "../wire/snapshot.ts";
import { normalizeUtxoInput } from "../tx/commitDraft.ts";
import type { ApiResponseBody } from "../node/loop.ts";

// ---------------------------------------------------------------------------
// Public JSON value model (bigint renders as an exact JSON integer)
// ---------------------------------------------------------------------------

export type ApiJson =
  | null
  | boolean
  | number
  | bigint
  | string
  | readonly ApiJson[]
  | { readonly [key: string]: ApiJson };

export class ApiEncodingError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ApiEncodingError";
  }
}

// ---------------------------------------------------------------------------
// Content negotiation (WireFormat.hs)
// ---------------------------------------------------------------------------

export type ApiEncoding = "json" | "cbor";
export const JSON_CONTENT_TYPE = "application/json";
export const CBOR_CONTENT_TYPE = "application/cbor";

/** `responseEncodingFor`: Accept containing `application/cbor` -> CBOR else JSON. */
export function responseEncodingFor(headers: Headers | { get(name: string): string | null }): ApiEncoding {
  const accept = headers.get("accept");
  if (accept !== null && accept.toLowerCase().includes(CBOR_CONTENT_TYPE)) return "cbor";
  return "json";
}

/** `requestEncodingFor`: Content-Type containing `application/cbor` -> CBOR else JSON. */
export function requestEncodingFor(headers: Headers | { get(name: string): string | null }): ApiEncoding {
  const contentType = headers.get("content-type");
  if (contentType !== null && contentType.toLowerCase().includes(CBOR_CONTENT_TYPE)) return "cbor";
  return "json";
}

export function contentTypeFor(encoding: ApiEncoding): string {
  return encoding === "cbor" ? CBOR_CONTENT_TYPE : JSON_CONTENT_TYPE;
}

// ---------------------------------------------------------------------------
// JSON stringify: sorted keys + exact bigints
// ---------------------------------------------------------------------------

function jsonEscape(value: string): string {
  return JSON.stringify(value);
}

/** Serialize API JSON with sorted object keys and exact bigint integers. */
export function stringifyApiJson(value: unknown): string {
  return renderJsonValue(value);
}

function renderJsonValue(value: unknown): string {
  if (value === null) return "null";
  if (value === undefined) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return "null";
    if (Number.isInteger(value)) return value.toString();
    return value.toString();
  }
  if (typeof value === "string") return jsonEscape(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => renderJsonValue(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    const parts: string[] = [];
    for (const key of keys) {
      const item = obj[key];
      if (item === undefined) continue;
      parts.push(`${jsonEscape(key)}:${renderJsonValue(item)}`);
    }
    return `{${parts.join(",")}}`;
  }
  return "null";
}

export function encodeJsonBytes(value: unknown): Uint8Array {
  return new Uint8Array(Buffer.from(stringifyApiJson(value), "utf8"));
}

export function encodeTextJson(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(jsonEscape(text), "utf8"));
}

export function decodeJsonBytes(bytes: Uint8Array, context = "body"): unknown {
  const text = Buffer.from(bytes).toString("utf8");
  if (text.trim().length === 0) {
    throw new ApiEncodingError(`${context}: empty JSON body`);
  }
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new ApiEncodingError(
      `${context}: invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

// ---------------------------------------------------------------------------
// CBOR helpers
// ---------------------------------------------------------------------------

export function encodeTextCbor(text: string): Uint8Array {
  return Cbor.encode(new CborTextObj(text));
}

/** Generic JSON -> CBOR object mapping (used for GET /config CBOR). */
export function jsonValueToCborObj(value: unknown): CborObj {
  if (value === null || value === undefined) return CborSimple.null;
  if (typeof value === "boolean") return value ? CborSimple.true : CborSimple.false;
  if (typeof value === "bigint") {
    return value >= 0n ? new CborUInt(value) : new CborNegInt(value);
  }
  if (typeof value === "number") {
    if (Number.isInteger(value)) {
      return value >= 0 ? new CborUInt(BigInt(value)) : new CborNegInt(BigInt(value));
    }
    return CborSimple.float(value);
  }
  if (typeof value === "string") return new CborTextObj(value);
  if (Array.isArray(value)) return new CborArray(value.map((item) => jsonValueToCborObj(item)));
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const entries = keys.filter((k) => obj[k] !== undefined).map((k) => ({
    k: new CborTextObj(k),
    v: jsonValueToCborObj(obj[k]),
  }));
  return new CborMap(entries);
}

export function encodeJsonValueCbor(value: unknown): Uint8Array {
  return Cbor.encode(jsonValueToCborObj(value));
}

// ---------------------------------------------------------------------------
// Primitive hex helpers for strict request parsing
// ---------------------------------------------------------------------------

function requireRecord(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new ApiEncodingError(`${label}: expected JSON object`);
  }
  return value as Record<string, unknown>;
}

function requireArray(value: unknown, label: string): readonly unknown[] {
  if (!Array.isArray(value)) throw new ApiEncodingError(`${label}: expected JSON array`);
  return value;
}

function requireString(value: unknown, label: string): string {
  if (typeof value !== "string") throw new ApiEncodingError(`${label}: expected string`);
  return value;
}

function parseHexBytesStrict(value: unknown, label: string, bytes?: number): Uint8Array {
  const text = requireString(value, label).trim().replace(/^0x/, "");
  if (text.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(text)) {
    throw new ApiEncodingError(`${label}: expected even-length hex string`);
  }
  const out = new Uint8Array(Buffer.from(text, "hex"));
  if (bytes !== undefined && out.length !== bytes) {
    throw new ApiEncodingError(`${label}: expected ${bytes} byte(s), got ${out.length}`);
  }
  return out;
}

function parseNaturalJson(value: unknown, label: string): bigint {
  if (typeof value === "number") {
    if (!Number.isFinite(value) || !Number.isInteger(value) || value < 0) {
      throw new ApiEncodingError(`${label}: expected non-negative integer`);
    }
    return BigInt(value);
  }
  if (typeof value === "bigint") {
    if (value < 0n) throw new ApiEncodingError(`${label}: expected non-negative integer`);
    return value;
  }
  if (typeof value === "string" && /^[0-9]+$/.test(value)) return BigInt(value);
  throw new ApiEncodingError(`${label}: expected non-negative integer`);
}

function checkAllowedKeys(obj: Record<string, unknown>, allowed: readonly string[], label: string): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) throw new ApiEncodingError(`${label}: unknown property ${key}`);
  }
}

// ---------------------------------------------------------------------------
// Ledger Tx / TxOut / Value -> API JSON
// ---------------------------------------------------------------------------

function txIdOfRawTx(bytes: Uint8Array): string {
  return decodeLedgerTx(bytes).txId.toLowerCase();
}

/** `Transaction` text envelope JSON (api.yaml Transaction required fields + txId). */
export function apiTransactionEnvelopeJson(txBytes: Uint8Array, txIdOverride?: string): ApiJson {
  if (!(txBytes instanceof Uint8Array) || txBytes.length === 0) {
    throw new ApiEncodingError("Transaction: empty CBOR bytes");
  }
  const txId = (txIdOverride ?? txIdOfRawTx(txBytes)).toLowerCase();
  return {
    type: "Tx ConwayEra",
    description: "",
    cborHex: bytesToHex(txBytes),
    txId,
  };
}

function txIdHexOf(txBytes: Uint8Array): string {
  return txIdOfRawTx(txBytes);
}

function scriptTypeJson(type: Script["type"]): { type: string; scriptLanguage: string } {
  switch (type) {
    case ScriptType.NativeScript:
      return { type: "SimpleScript", scriptLanguage: "SimpleScriptLanguage" };
    case ScriptType.PlutusV1:
      return { type: "PlutusScriptV1", scriptLanguage: "PlutusScriptLanguage PlutusScriptV1" };
    case ScriptType.PlutusV2:
      return { type: "PlutusScriptV2", scriptLanguage: "PlutusScriptLanguage PlutusScriptV2" };
    case ScriptType.PlutusV3:
      return { type: "PlutusScriptV3", scriptLanguage: "PlutusScriptLanguage PlutusScriptV3" };
    default:
      return { type: "PlutusScriptV4", scriptLanguage: "PlutusScriptLanguage PlutusScriptV4" };
  }
}

function referenceScriptToApiJson(script: Script | undefined): ApiJson {
  if (script === undefined) return null;
  const { type, scriptLanguage } = scriptTypeJson(script.type);
  let cborHex: string;
  if (script.type === ScriptType.NativeScript) {
    cborHex = bytesToHex(script.bytes);
  } else {
    cborHex = bytesToHex(Cbor.encode(new CborBytes(script.bytes)));
  }
  return {
    script: {
      cborHex,
      description: "",
      type,
    },
    scriptLanguage,
  };
}

/** Plutus `Data` -> cardano-cli / api.yaml Plutus Data JSON. */
export function plutusDataToApiJson(data: Data): ApiJson {
  if (data instanceof DataConstr) {
    return {
      constructor: data.constr,
      fields: data.fields.map((field) => plutusDataToApiJson(field)),
    };
  }
  if (data instanceof DataI) {
    return { int: data.int };
  }
  if (data instanceof DataB) {
    return { bytes: bytesToHex(data.bytes) };
  }
  if (data instanceof DataList) {
    return { list: data.list.map((item) => plutusDataToApiJson(item)) };
  }
  if (data instanceof DataMap) {
    return {
      map: data.map.map((pair) => ({
        k: plutusDataToApiJson(pair.fst),
        v: plutusDataToApiJson(pair.snd),
      })),
    };
  }
  throw new ApiEncodingError("inline datum: unknown Plutus Data constructor");
}

/** `Value` -> api.yaml `Value` JSON (`{ lovelace, <policy>: { <asset hex>: qty } }`). */
export function valueToApiJson(value: Value): ApiJson {
  const out: Record<string, unknown> = { lovelace: value.lovelaces };
  for (const { policy, assets } of value) {
    if (policy === "") continue;
    const assetsObj: Record<string, unknown> = {};
    for (const asset of assets) {
      if (asset.quantity === 0n) continue;
      assetsObj[bytesToHex(asset.name)] = asset.quantity;
    }
    if (Object.keys(assetsObj).length > 0) out[policy.toLowerCase()] = assetsObj;
  }
  return out as ApiJson;
}

/** One ledger `TxOut` -> api.yaml TxOut JSON object (golden field presence rules). */
export function txOutToApiJson(out: TxOut): ApiJson {
  const address = out.address.toString();
  const value = valueToApiJson(out.value);
  const refScript = referenceScriptToApiJson(out.refScript);
  if (out.datum === undefined) {
    return {
      address,
      datum: null,
      datumhash: null,
      inlineDatum: null,
      inlineDatumRaw: null,
      referenceScript: refScript,
      value,
    };
  }
  if (isData(out.datum)) {
    const raw = dataToCbor(out.datum);
    const hash = blake2b_256(raw);
    return {
      address,
      datum: null,
      inlineDatum: plutusDataToApiJson(out.datum),
      inlineDatumRaw: bytesToHex(raw),
      inlineDatumhash: bytesToHex(hash),
      referenceScript: refScript,
      value,
    };
  }
  // Hash32 datum reference.
  const hash = out.datum as Hash32;
  return {
    address,
    datum: null,
    datumhash: hash.toString().toLowerCase(),
    inlineDatum: null,
    inlineDatumRaw: null,
    referenceScript: refScript,
    value,
  };
}

/** Ledger UTxO list -> api.yaml UTxO map (`<txid>#<ix>` keys). */
export function apiUtxoJson(utxos: SnapshotUTxO): ApiJson {
  const out: Record<string, unknown> = {};
  for (const entry of utxos) {
    out[entry.utxoRef.toString()] = txOutToApiJson(entry.resolved);
  }
  return out as ApiJson;
}

// ---------------------------------------------------------------------------
// ProtocolParameters -> api.yaml ProtocolParameters JSON (GET /protocol-parameters)
// ---------------------------------------------------------------------------

function integerJson(value: unknown): ApiJson {
  if (typeof value === "bigint") return value;
  if (typeof value === "number") return value;
  if (typeof value === "string" && /^-?[0-9]+$/.test(value)) return BigInt(value);
  if (value !== null && typeof value === "object") {
    const obj = value as { num?: bigint | number; den?: bigint | number };
    if (obj.num !== undefined && obj.den !== undefined) {
      return (Number(obj.num) / Number(obj.den)) as ApiJson;
    }
  }
  return 0;
}

function rationalJson(value: unknown): ApiJson {
  if (typeof value === "number") return value;
  if (typeof value === "bigint") return value;
  if (Array.isArray(value) && value.length === 2) {
    return (Number(value[0]) / Number(value[1])) as ApiJson;
  }
  if (value !== null && typeof value === "object") {
    const obj = value as { num?: bigint | number; den?: bigint | number; toNumber?: () => number };
    if (obj.num !== undefined && obj.den !== undefined) {
      return Number(obj.num) / Number(obj.den);
    }
    if (typeof obj.toNumber === "function") return obj.toNumber();
  }
  return 0;
}

function exUnitsJson(value: unknown): ApiJson {
  if (value === null || typeof value !== "object") return { memory: 0, cpu: 0 };
  const obj = value as Record<string, unknown>;
  const mem = obj.memory ?? obj.mem ?? 0n;
  const cpu = obj.cpu ?? obj.steps ?? 0n;
  return {
    memory: integerJson(mem),
    cpu: integerJson(cpu),
  };
}

/** Map a ledger-ts `ProtocolParameters` to the api.yaml ProtocolParameters JSON. */
export function apiProtocolParametersJson(pp: ProtocolParameters): ApiJson {
  const costModelsRaw = (pp.costModels ?? {}) as Record<string, unknown>;
  const costModels: Record<string, unknown> = {};
  for (const key of Object.keys(costModelsRaw)) {
    let outKey = key;
    if (outKey.startsWith("PlutusScript")) outKey = outKey.replace("PlutusScript", "Plutus");
    const model = costModelsRaw[key];
    costModels[outKey] = Array.isArray(model)
      ? model.map((entry) => integerJson(entry))
      : typeof model === "object" && model !== null && Array.isArray((model as { values?: unknown[] }).values)
        ? (model as { values: unknown[] }).values.map((entry) => integerJson(entry))
        : (model as ApiJson);
  }
  const prices = pp.executionUnitPrices as unknown;
  const executionUnitPrices: Record<string, ApiJson> = Array.isArray(prices)
    ? {
        priceMemory: rationalJson(prices[0]),
        priceSteps: rationalJson(prices[1]),
      }
    : {
        priceMemory: rationalJson((prices as { priceMemory?: unknown } | undefined)?.priceMemory),
        priceSteps: rationalJson((prices as { priceSteps?: unknown } | undefined)?.priceSteps),
      };
  const pv = pp.protocolVersion as { major?: unknown; minor?: unknown } | undefined;
  const out: Record<string, unknown> = {
    protocolVersion: {
      major: integerJson(pv?.major ?? 11),
      minor: integerJson(pv?.minor ?? 0),
    },
    maxBlockHeaderSize: integerJson(pp.maxBlockHeaderSize),
    maxBlockBodySize: integerJson(pp.maxBlockBodySize),
    maxTxSize: integerJson(pp.maxTxSize),
    txFeeFixed: integerJson(pp.txFeeFixed),
    txFeePerByte: integerJson(pp.txFeePerByte),
    stakeAddressDeposit: integerJson(pp.stakeAddressDeposit),
    stakePoolDeposit: integerJson(pp.stakePoolDeposit),
    minPoolCost: integerJson(pp.minPoolCost),
    poolRetireMaxEpoch: integerJson(pp.poolRetireMaxEpoch),
    stakePoolTargetNum: integerJson(pp.stakePoolTargetNum),
    poolPledgeInfluence: rationalJson(pp.poolPledgeInfluence),
    monetaryExpansion: rationalJson(pp.monetaryExpansion),
    treasuryCut: rationalJson(pp.treasuryCut),
    costModels,
    executionUnitPrices,
    maxTxExecutionUnits: exUnitsJson(pp.maxTxExecutionUnits),
    maxBlockExecutionUnits: exUnitsJson(pp.maxBlockExecutionUnits),
    maxValueSize: integerJson(pp.maxValueSize),
    collateralPercentage: integerJson(pp.collateralPercentage),
    maxCollateralInputs: integerJson(pp.maxCollateralInputs),
    utxoCostPerByte: integerJson(pp.utxoCostPerByte),
  };
  return out as ApiJson;
}

// ---------------------------------------------------------------------------
// Snapshot / SeenSnapshot / HeadState JSON codecs
// ---------------------------------------------------------------------------

export function apiSnapshotJson(snap: Snapshot): ApiJson {
  return {
    accumulator: bytesToHex(getAccumulatorHash(snap.accumulator)),
    appliedAccumulator: bytesToHex(getAccumulatorHash(snap.appliedAccumulator)),
    confirmed: snap.confirmed.map((tx) => apiTransactionEnvelopeJson(tx)),
    depositTxId: snap.depositTxId === null ? null : bytesToHex(snap.depositTxId),
    headId: snap.headId.toHex(),
    number: snap.number,
    utxo: apiUtxoJson(snap.utxo),
    utxoToCommit: snap.utxoToCommit === null ? null : apiUtxoJson(snap.utxoToCommit),
    utxoToDecommit: snap.utxoToDecommit === null ? null : apiUtxoJson(snap.utxoToDecommit),
    version: snap.version,
  };
}

export function apiConfirmedSnapshotJson(confirmed: ConfirmedSnapshot): ApiJson {
  switch (confirmed.kind) {
    case "InitialSnapshot":
      return { tag: "InitialSnapshot", headId: confirmed.headId.toHex() };
    case "ConfirmedSnapshot":
      return {
        tag: "ConfirmedSnapshot",
        snapshot: apiSnapshotJson(confirmed.snapshot),
        signatures: { multiSignature: confirmed.signatures.signatures.map((sig) => bytesToHex(sig)) },
      };
    default: {
      const exhaustive: never = confirmed;
      throw new ApiEncodingError(`ConfirmedSnapshot: unknown kind ${String(exhaustive)}`);
    }
  }
}

export function apiSeenSnapshotJson(seen: SeenSnapshot): ApiJson {
  switch (seen.kind) {
    case "NoSeenSnapshot":
      return { tag: "NoSeenSnapshot" };
    case "LastSeenSnapshot":
      return { tag: "LastSeenSnapshot", lastSeen: seen.lastSeen };
    case "RequestedSnapshot":
      return { tag: "RequestedSnapshot", lastSeen: seen.lastSeen, requested: seen.requested };
    case "AwaitingSnapshotTransactions":
      return {
        tag: "AwaitingSnapshotTransactions",
        lastSeen: seen.lastSeen,
        requested: seen.requested,
        transactionIds: seen.transactionIds.map((id) => bytesToHex(id)),
      };
    case "SeenSnapshot": {
      const signatories: Record<string, ApiJson> = {};
      for (const [vkey, sig] of seen.signatories) {
        signatories[vkey.toLowerCase()] = bytesToHex(sig);
      }
      return {
        tag: "SeenSnapshot",
        snapshot: apiSnapshotJson(seen.cachedSnapshot.snapshot),
        signatories,
      };
    }
    default: {
      const exhaustive: never = seen;
      throw new ApiEncodingError(`SeenSnapshot: unknown kind ${String(exhaustive)}`);
    }
  }
}

export function apiPartyJson(party: { readonly vkey?: string; readonly bytes?: Uint8Array } | string): ApiJson {
  if (typeof party === "string") return { vkey: party.toLowerCase() };
  if (party.vkey !== undefined) return { vkey: party.vkey.toLowerCase() };
  if (party.bytes !== undefined) return { vkey: bytesToHex(party.bytes) };
  return { vkey: String(party) };
}

export function apiHeadParametersJson(parameters: HeadParameters): ApiJson {
  return {
    contestationPeriod: parameters.contestationPeriod,
    // API JSON DepositPeriod is whole/partial seconds (schema number), wire is picoseconds.
    depositPeriod: Number(parameters.depositPeriod) / 1_000_000_000_000,
    parties: parameters.parties.map((party) => apiPartyJson(party)),
  };
}

function chainPointJson(point: ChainPoint | null): ApiJson {
  if (point === null) return null;
  if (point.kind === "ChainPointAtGenesis") return "genesis";
  return { slot: point.slot, hash: bytesToHex(point.hash) };
}

function chainStateToApiJson(chainState: ChainStateAt): ApiJson {
  return {
    recordedAt: chainPointJson(chainState.recordedAt),
    spendableUTxO: apiUtxoJson(chainState.spendableUTxO),
  };
}

function finalizedSnapshotToApiJson(value: FinalizedSnapshot): ApiJson {
  return {
    observedAtSlot: value.observedAtSlot,
    snapshot: apiConfirmedSnapshotJson(value.snapshot),
  };
}

function fanoutModeToApiJson(mode: { kind: string; selection?: SnapshotUTxO }): ApiJson {
  switch (mode.kind) {
    case "AutoDrain":
      return { tag: "AutoDrain" };
    case "AwaitingSelection":
      return { tag: "AwaitingSelection" };
    case "DistributingSelection":
      return { tag: "DistributingSelection", contents: apiUtxoJson(mode.selection ?? []) };
    default:
      return { tag: mode.kind };
  }
}

function apiTxListJson(txs: readonly Uint8Array[]): ApiJson {
  return txs.map((tx) => apiTransactionEnvelopeJson(tx));
}

function apiTxMapJson(allTxs: ReadonlyMap<string, Uint8Array>): ApiJson {
  const out: Record<string, unknown> = {};
  for (const [key, tx] of allTxs) {
    const txId = key.toLowerCase();
    out[txId] = apiTransactionEnvelopeJson(tx, txId);
  }
  return out as ApiJson;
}

function coordinatedHeadStateToApiJson(chs: CoordinatedHeadState): ApiJson {
  return {
    localUTxO: apiUtxoJson(chs.localUTxO),
    localTxs: apiTxListJson(chs.localTxs),
    allTxs: apiTxMapJson(chs.allTxs),
    confirmedSnapshot: apiConfirmedSnapshotJson(chs.confirmedSnapshot),
    seenSnapshot: apiSeenSnapshotJson(chs.seenSnapshot),
    currentDepositTxId: chs.currentDepositTxId === null ? null : bytesToHex(chs.currentDepositTxId),
    decommitTx: chs.decommitTx === null ? null : apiTransactionEnvelopeJson(chs.decommitTx),
    version: chs.version,
    finalizedCommit: chs.finalizedCommit === null ? null : finalizedSnapshotToApiJson(chs.finalizedCommit),
    finalizedDecommit:
      chs.finalizedDecommit === null ? null : finalizedSnapshotToApiJson(chs.finalizedDecommit),
  };
}

/** `HeadState` -> api.yaml HeadState JSON (tag/contents generic Aeson shape). */
export function apiHeadStateJson(state: HeadState): ApiJson {
  switch (state.kind) {
    case "Idle":
      return { tag: "Idle", contents: { chainState: chainStateToApiJson(state.state.chainState) } };
    case "Finalized":
      return {
        tag: "Finalized",
        contents: {
          chainState: chainStateToApiJson(state.state.chainState),
          headId: state.state.headId.toHex(),
        },
      };
    case "Open":
      return {
        tag: "Open",
        contents: {
          parameters: apiHeadParametersJson(state.state.parameters),
          coordinatedHeadState: coordinatedHeadStateToApiJson(state.state.coordinatedHeadState),
          chainState: chainStateToApiJson(state.state.chainState),
          headId: state.state.headId.toHex(),
          headSeed: state.state.headSeed.toHex(),
        },
      };
    case "Closed":
      return {
        tag: "Closed",
        contents: {
          parameters: apiHeadParametersJson(state.state.parameters),
          confirmedSnapshot: apiConfirmedSnapshotJson(state.state.confirmedSnapshot),
          contestationDeadline: utcTimeToIsoString(state.state.contestationDeadline),
          readyToFanoutSent: state.state.readyToFanoutSent,
          chainState: chainStateToApiJson(state.state.chainState),
          headId: state.state.headId.toHex(),
          headSeed: state.state.headSeed.toHex(),
          version: state.state.version,
          unconfirmedSnapshot:
            state.state.unconfirmedSnapshot === null
              ? null
              : apiSnapshotJson(state.state.unconfirmedSnapshot),
        },
      };
    case "FanoutProgress":
      return {
        tag: "FanoutProgress",
        contents: {
          parameters: apiHeadParametersJson(state.state.parameters),
          confirmedSnapshot: apiConfirmedSnapshotJson(state.state.confirmedSnapshot),
          contestationDeadline: utcTimeToIsoString(state.state.contestationDeadline),
          chainState: chainStateToApiJson(state.state.chainState),
          headId: state.state.headId.toHex(),
          headSeed: state.state.headSeed.toHex(),
          version: state.state.version,
          remainingOutputs: apiUtxoJson(state.state.remainingOutputs),
          distributedOutputs: apiUtxoJson(state.state.distributedOutputs),
          mode: fanoutModeToApiJson(state.state.mode),
          fanoutDatum: state.state.fanoutDatum,
          readyToFanoutSent: state.state.readyToFanoutSent,
          unconfirmedSnapshot:
            state.state.unconfirmedSnapshot === null
              ? null
              : apiSnapshotJson(state.state.unconfirmedSnapshot),
        },
      };
    default: {
      const exhaustive: never = state;
      throw new ApiEncodingError(`HeadState: unknown kind ${String(exhaustive)}`);
    }
  }
}

// ---------------------------------------------------------------------------
// Error / response body JSON + CBOR encoders
// ---------------------------------------------------------------------------

export function apiSideLoadFailureJson(failure: SideLoadRequirementFailure): ApiJson {
  switch (failure.kind) {
    case "SideLoadInitialSnapshotMismatch":
      return { tag: "SideLoadInitialSnapshotMismatch" };
    case "SideLoadSnNumberInvalid":
      return {
        tag: "SideLoadSnNumberInvalid",
        requestedSn: failure.requestedSn,
        lastSeenSn: failure.lastSeenSn,
      };
    case "SideLoadSvNumberInvalid":
      return {
        tag: "SideLoadSvNumberInvalid",
        requestedSv: failure.requestedSv,
        lastSeenSv: failure.lastSeenSv,
      };
    case "SideLoadUTxOToCommitInvalid":
      return {
        tag: "SideLoadUTxOToCommitInvalid",
        requestedSc: failure.requestedSc === null ? null : apiUtxoJson(failure.requestedSc),
        lastSeenSc: failure.lastSeenSc === null ? null : apiUtxoJson(failure.lastSeenSc),
      };
    case "SideLoadDepositTxIdInvalid":
      return {
        tag: "SideLoadDepositTxIdInvalid",
        requestedDeposit: failure.requestedDeposit === null ? null : bytesToHex(failure.requestedDeposit),
        lastSeenDeposit: failure.lastSeenDeposit === null ? null : bytesToHex(failure.lastSeenDeposit),
      };
    case "SideLoadUTxOToDecommitInvalid":
      return {
        tag: "SideLoadUTxOToDecommitInvalid",
        requestedSd: failure.requestedSd === null ? null : apiUtxoJson(failure.requestedSd),
        lastSeenSd: failure.lastSeenSd === null ? null : apiUtxoJson(failure.lastSeenSd),
      };
    case "SideLoadInvalidMultisignature":
      return {
        tag: "SideLoadInvalidMultisignature",
        multisig: failure.multisig,
        vkeys: failure.vkeys.map((vkey) => {
          if (typeof vkey === "string") return vkey.toLowerCase();
          if (vkey !== null && typeof vkey === "object") {
            const obj = vkey as { vkey?: unknown; bytes?: unknown };
            if (typeof obj.vkey === "string") return obj.vkey.toLowerCase();
            if (obj.bytes instanceof Uint8Array) return bytesToHex(obj.bytes);
          }
          return String(vkey);
        }),
      };
    case "SideLoadSnapshotTooLarge":
      return {
        tag: "SideLoadUTxOSetTooLarge",
        utxoCount: failure.utxoCount,
        maxAllowed: failure.maxAllowed,
      };
    default: {
      const exhaustive: never = failure;
      throw new ApiEncodingError(`SideLoadRequirementFailure: unknown kind ${String(exhaustive)}`);
    }
  }
}

/** Encode an internal `PostTxError`-like value to api.yaml PostTxError JSON. */
export function apiPostTxErrorJson(error: unknown): ApiJson {
  if (error !== null && typeof error === "object") {
    const e = error as Record<string, unknown>;
    const kind = typeof e.kind === "string" ? e.kind : typeof e.tag === "string" ? e.tag : undefined;
    if (kind === undefined) {
      if (error instanceof Error) {
        return { tag: "UnexpectedPostTxError", failureReason: error.message };
      }
      return { tag: "UnexpectedPostTxError", failureReason: String(error) };
    }
    switch (kind) {
      case "NoSeedInput":
        return { tag: "NoSeedInput" };
      case "InvalidSeed":
        return { tag: "InvalidSeed", headSeed: hexLike(e.headSeed) };
      case "InvalidHeadId":
        return { tag: "InvalidHeadId", headId: hexLike(e.headId) };
      case "UnsupportedLegacyOutput":
        return { tag: "UnsupportedLegacyOutput", byronAddress: String(e.byronAddress) };
      case "DepositTooLow":
        return {
          tag: "DepositTooLow",
          providedValue: e.providedValue as ApiJson,
          minimumValue: e.minimumValue as ApiJson,
        };
      case "DepositTooLarge":
        return {
          tag: "DepositTooLarge",
          estimatedTxSize: e.estimatedTxSize as ApiJson,
          maximumTxSize: e.maximumTxSize as ApiJson,
          estimatedValueSize: e.estimatedValueSize as ApiJson,
          maximumValueSize: e.maximumValueSize as ApiJson,
        };
      case "NotEnoughFuel":
      case "NoFuelUTXOFound":
        return { tag: kind, failingTx: txFromErrorField(e.failingTx) };
      case "FailedToConstructCloseTx":
      case "FailedToConstructContestTx":
      case "FailedToConstructDepositTx":
      case "FailedToConstructRecoverTx":
      case "FailedToConstructIncrementTx":
      case "FailedToConstructDecrementTx":
      case "ContestationDeadlineOutsideTimeHorizon":
      case "UnexpectedPostTxError":
        return { tag: kind, failureReason: String(e.failureReason ?? e.message ?? "") };
      case "FailedToConstructFanoutTx":
      case "FailedToConstructPartialFanoutTx":
      case "StalePartialFanoutTx":
        return { tag: kind };
      case "ScriptFailedInWallet":
        return {
          tag: "ScriptFailedInWallet",
          redeemerPtr: String(e.redeemerPtr ?? ""),
          failureReason: String(e.failureReason ?? ""),
          failingTx: txFromErrorField(e.failingTx),
        };
      case "InternalWalletError":
        return {
          tag: "InternalWalletError",
          failingTx: txFromErrorField(e.failingTx),
          reason: String(e.reason ?? ""),
          headUTxO: apiUtxoJson((e.headUTxO as SnapshotUTxO | undefined) ?? []),
        };
      case "FailedToPostTx":
        return {
          tag: "FailedToPostTx",
          failureReason: String(e.failureReason ?? ""),
          failingTx: txFromErrorField(e.failingTx),
        };
      case "FailedToPostL1Tx":
        return {
          tag: "FailedToPostL1Tx",
          failureReason: String(e.failureReason ?? ""),
          failingTxId: hexLike(e.failingTxId),
        };
      case "InvalidTokenRequest":
        return { tag: "InvalidTokenRequest", contents: (e.tokens ?? []) as ApiJson };
      case "InvalidStateToPost":
        return {
          tag: "InvalidStateToPost",
          txTried: (e.txTried ?? null) as ApiJson,
          chainState: (e.chainState ?? null) as ApiJson,
        };
      default:
        return { tag: kind, failureReason: String(e.failureReason ?? e.message ?? "") };
    }
  }
  if (error instanceof Error) {
    return { tag: "UnexpectedPostTxError", failureReason: error.message };
  }
  return { tag: "UnexpectedPostTxError", failureReason: String(error) };
}

function hexLike(value: unknown): ApiJson {
  if (value instanceof Uint8Array) return bytesToHex(value);
  if (typeof value === "string") return value.toLowerCase();
  if (value !== null && typeof value === "object") {
    const obj = value as { toHex?: () => string; bytes?: Uint8Array; toString?: () => string };
    if (typeof obj.toHex === "function") return obj.toHex().toLowerCase();
    if (obj.bytes instanceof Uint8Array) return bytesToHex(obj.bytes);
    if (typeof obj.toString === "function" && obj.toString !== Object.prototype.toString) {
      return obj.toString().toLowerCase();
    }
  }
  return value === null || value === undefined ? null : String(value);
}

function txFromErrorField(value: unknown): ApiJson {
  if (value instanceof Uint8Array && value.length > 0) {
    try {
      return apiTransactionEnvelopeJson(value);
    } catch {
      return { type: "Tx ConwayEra", description: "", cborHex: bytesToHex(value) };
    }
  }
  if (typeof value === "string") {
    return { type: "Tx ConwayEra", description: "", cborHex: value.toLowerCase() };
  }
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    if (typeof obj.cborHex === "string") return { ...obj } as ApiJson;
  }
  return { type: "Tx ConwayEra", description: "", cborHex: "" };
}

export function apiTimeoutBodyJson(body: ApiResponseBody): ApiJson {
  if (typeof body === "string") return body;
  if (body !== null && typeof body === "object") {
    const obj = body as Record<string, unknown>;
    if (typeof obj.tag === "string" && typeof obj.timeout === "string") {
      return { tag: obj.tag, timeout: obj.timeout };
    }
    if (typeof obj.tag === "string") {
      const out: Record<string, unknown> = { ...obj };
      return out as ApiJson;
    }
    if (typeof obj.kind === "string") return apiSideLoadFailureJson(body as SideLoadRequirementFailure);
  }
  return null;
}

// ---------------------------------------------------------------------------
// CBOR response encoders (per route)
// ---------------------------------------------------------------------------

export function encodeHeadStateCbor(state: HeadState): Uint8Array {
  return encodeHeadState(state);
}

export function encodeSeenSnapshotCbor(seen: SeenSnapshot): Uint8Array {
  return encodeSeenSnapshot(seen);
}

export function encodeConfirmedSnapshotCbor(confirmed: ConfirmedSnapshot): Uint8Array {
  return encodeConfirmedSnapshot(confirmed);
}

export function encodeSnapshotCbor(snap: Snapshot): Uint8Array {
  return encodeSnapshotImpl(snap);
}

export function encodeUtxoCbor(utxos: SnapshotUTxO): Uint8Array {
  return encodeWithImpl((w) => writeUtxoMap(w, utxos));
}

export function encodeTxIdListCbor(ids: readonly TxId[]): Uint8Array {
  return encodeWithImpl((w) => writeTxIdList(w, ids));
}

export function encodeProtocolParametersCbor(pp: ProtocolParameters): Uint8Array {
  return Cbor.encode(partialProtocolParametersToCborObj(cloneProtocolParametersForCbor(pp)));
}

function cloneRationalValue(value: unknown): unknown {
  if (value instanceof CborPositiveRational) return new CborPositiveRational(value.num, value.den);
  if (typeof value === "number") return value;
  if (Array.isArray(value) && value.length === 2) {
    return [
      cloneRationalValue(value[0]),
      cloneRationalValue(value[1]),
    ];
  }
  if (value !== null && typeof value === "object") {
    const obj = value as { num?: bigint | number; den?: bigint | number; priceMemory?: number; priceSteps?: number };
    if (obj.num !== undefined && obj.den !== undefined) {
      return new CborPositiveRational(BigInt(obj.num), BigInt(obj.den));
    }
    if (obj.priceMemory !== undefined && obj.priceSteps !== undefined) {
      return { priceMemory: obj.priceMemory, priceSteps: obj.priceSteps };
    }
  }
  return value;
}

function cloneExUnitsForCbor(value: unknown): unknown {
  if (value === null || value === undefined) return value;
  if (value instanceof ExBudget) return new ExBudget({ mem: value.mem, cpu: value.cpu });
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const mem = obj.mem ?? obj.memory ?? 0n;
    const cpu = obj.cpu ?? obj.steps ?? 0n;
    return new ExBudget({ mem: BigInt(String(mem)), cpu: BigInt(String(cpu)) });
  }
  return value;
}

/**
 * TxBuilder freezes the protocol parameters object it receives, and CBOR
 * encoding annotates CborObj instances with subCborRef; clone rationals and
 * execution budgets so GET /protocol-parameters CBOR stays encodable after a
 * `/commit` draft built from the same params object.
 */
function cloneProtocolParametersForCbor(pp: ProtocolParameters): ProtocolParameters {
  const costModelsRaw = (pp.costModels ?? {}) as Record<string, unknown>;
  const costModels: Record<string, unknown> = {};
  for (const key of Object.keys(costModelsRaw)) {
    const model = costModelsRaw[key];
    costModels[key] = Array.isArray(model) ? [...model] : model;
  }
  const prices = pp.executionUnitPrices as unknown;
  const executionUnitPrices = Array.isArray(prices)
    ? [cloneRationalValue(prices[0]), cloneRationalValue(prices[1])]
    : cloneRationalValue(prices);
  const pv = pp.protocolVersion as { major?: unknown; minor?: unknown } | undefined;
  return {
    ...pp,
    poolPledgeInfluence: cloneRationalValue(pp.poolPledgeInfluence) as ProtocolParameters["poolPledgeInfluence"],
    monetaryExpansion: cloneRationalValue(pp.monetaryExpansion) as ProtocolParameters["monetaryExpansion"],
    treasuryCut: cloneRationalValue(pp.treasuryCut) as ProtocolParameters["treasuryCut"],
    minfeeRefScriptCostPerByte: cloneRationalValue(pp.minfeeRefScriptCostPerByte) as ProtocolParameters["minfeeRefScriptCostPerByte"],
    executionUnitPrices: executionUnitPrices as ProtocolParameters["executionUnitPrices"],
    maxTxExecutionUnits: cloneExUnitsForCbor(pp.maxTxExecutionUnits) as ProtocolParameters["maxTxExecutionUnits"],
    maxBlockExecutionUnits: cloneExUnitsForCbor(pp.maxBlockExecutionUnits) as ProtocolParameters["maxBlockExecutionUnits"],
    costModels: costModels as unknown as ProtocolParameters["costModels"],
    protocolVersion: pv === undefined ? undefined : { major: Number(pv.major ?? 11), minor: Number(pv.minor ?? 0) },
  } as ProtocolParameters;
}

/** DraftCommitTxResponse tx / commit tx: CBOR byte string wrapping ledger tx bytes. */
export function encodeTxEnvelopeCbor(txBytes: Uint8Array): Uint8Array {
  return encodeTx(txBytes);
}

/** Haskell `SubmitL2TxResponse` CBOR tags + flat fields. */
export function encodeSubmitL2TxResponseCbor(body: ApiResponseBody): Uint8Array {
  return encodeWithImpl((w) => {
    if (typeof body === "string") {
      w.text(body);
      return;
    }
    if (body !== null && typeof body === "object") {
      const obj = body as Record<string, unknown>;
      if (typeof obj.tag === "string" && typeof obj.timeout === "string") {
        w.text("OperationTimedOut");
        w.text(String(obj.tag));
        w.text(String(obj.timeout));
        return;
      }
      if (typeof obj.kind === "string") {
        encodeSideLoadFailureCbor(w, body as SideLoadRequirementFailure);
        return;
      }
      const tag = typeof obj.tag === "string" ? obj.tag : "";
      w.text(tag);
      switch (tag) {
        case "SubmitTxConfirmed":
          w.uint(BigInt(obj.snapshotNumber as bigint | number));
          return;
        case "SubmitTxInvalid":
          w.text(String(obj.validationError));
          return;
        case "SubmitTxRejected":
          w.text(String(obj.reason));
          return;
        case "SubmitTxSubmitted":
          return;
        default:
          return;
      }
    }
  });
}

/** Haskell `SideLoadRequirementFailure` CBOR (generic-tagged). */
export function encodeSideLoadFailureCborBytes(failure: SideLoadRequirementFailure): Uint8Array {
  return encodeWithImpl((w) => encodeSideLoadFailureCbor(w, failure));
}

/** Haskell `SideLoadRequirementFailure` generic-tagged CBOR. */
function encodeSideLoadFailureCbor(w: CborWriter, failure: SideLoadRequirementFailure): void {
  switch (failure.kind) {
    case "SideLoadInitialSnapshotMismatch":
      w.text("SideLoadInitialSnapshotMismatch");
      return;
    case "SideLoadSnNumberInvalid":
      w.text("SideLoadSnNumberInvalid");
      w.uint(failure.requestedSn);
      w.uint(failure.lastSeenSn);
      return;
    case "SideLoadSvNumberInvalid":
      w.text("SideLoadSvNumberInvalid");
      w.uint(failure.requestedSv);
      w.uint(failure.lastSeenSv);
      return;
    case "SideLoadUTxOToCommitInvalid":
      w.text("SideLoadUTxOToCommitInvalid");
      writeMaybeUtxo(w, failure.requestedSc);
      writeMaybeUtxo(w, failure.lastSeenSc);
      return;
    case "SideLoadDepositTxIdInvalid":
      w.text("SideLoadDepositTxIdInvalid");
      writeMaybeTxId(w, failure.requestedDeposit);
      writeMaybeTxId(w, failure.lastSeenDeposit);
      return;
    case "SideLoadUTxOToDecommitInvalid":
      w.text("SideLoadUTxOToDecommitInvalid");
      writeMaybeUtxo(w, failure.requestedSd);
      writeMaybeUtxo(w, failure.lastSeenSd);
      return;
    case "SideLoadInvalidMultisignature":
      w.text("SideLoadInvalidMultisignature");
      w.text(failure.multisig);
      // vkeys list as indefinite list of raw 32-byte keys (best effort).
      w.beginIndefArray();
      for (const vkey of failure.vkeys) {
        const hex = String(vkey).replace(/^Party|^vkey /, "");
        try {
          w.bytes(hexToBytes(hex, "vkey"));
        } catch {
          w.text(String(vkey));
        }
      }
      w.endIndefArray();
      return;
    case "SideLoadSnapshotTooLarge":
      w.text("SideLoadUTxOSetTooLarge");
      w.uint(BigInt(failure.utxoCount));
      w.uint(BigInt(failure.maxAllowed));
      return;
    default: {
      const exhaustive: never = failure;
      w.text(String(exhaustive));
    }
  }
}

function writeMaybeUtxo(w: CborWriter, utxo: SnapshotUTxO | null): void {
  if (utxo === null) {
    w.arrayHeader(0);
    return;
  }
  w.arrayHeader(1);
  writeUtxoMap(w, utxo);
}

function writeMaybeTxId(w: CborWriter, txid: TxId | null): void {
  if (txid === null) {
    w.arrayHeader(0);
    return;
  }
  w.arrayHeader(1);
  w.bytes(txid);
}

/** Haskell `OperationTimedOut` JSON-only? CBOR tag for timeout bodies. */
export function encodeOperationTimedOutCbor(tag: string, timeout: string): Uint8Array {
  return encodeWithImpl((w) => {
    w.text("OperationTimedOut");
    w.text(tag);
    w.text(timeout);
  });
}

/** Haskell `TransactionSubmitted` CBOR is just the text tag. */
export function encodeTransactionSubmittedCbor(): Uint8Array {
  return encodeTextCbor("TransactionSubmitted");
}

/** Haskell `PostTxError` generic-tagged CBOR (best effort field encoding). */
export function encodePostTxErrorCbor(error: unknown): Uint8Array {
  return encodeWithImpl((w) => {
    const tagName =
      error !== null && typeof error === "object" && typeof (error as { kind?: unknown }).kind === "string"
        ? String((error as { kind: string }).kind)
        : error instanceof Error
          ? "UnexpectedPostTxError"
          : "UnexpectedPostTxError";
    w.text(tagName);
    if (error !== null && typeof error === "object") {
      const e = error as Record<string, unknown>;
      switch (tagName) {
        case "UnsupportedLegacyOutput":
          w.text(String(e.byronAddress ?? ""));
          return;
        case "DepositTooLow":
          w.uint(BigInt((e.providedValue as bigint | number | undefined) ?? 0));
          w.uint(BigInt((e.minimumValue as bigint | number | undefined) ?? 0));
          return;
        case "DepositTooLarge":
          w.uint(BigInt((e.estimatedTxSize as bigint | number | undefined) ?? 0));
          w.uint(BigInt((e.maximumTxSize as bigint | number | undefined) ?? 0));
          w.uint(BigInt((e.estimatedValueSize as bigint | number | undefined) ?? 0));
          w.uint(BigInt((e.maximumValueSize as bigint | number | undefined) ?? 0));
          return;
        case "FailedToConstructDepositTx":
        case "UnexpectedPostTxError":
        case "FailedToPostTx":
          w.text(String(e.failureReason ?? e.message ?? ""));
          if (tagName === "FailedToPostTx" && e.failingTx instanceof Uint8Array) writeTx(w, e.failingTx);
          return;
        default:
          w.text(String(e.failureReason ?? e.message ?? ""));
          return;
      }
    }
    if (error instanceof Error) w.text(error.message);
    return;
  });
}

// ---------------------------------------------------------------------------
// Request body decoders (strict JSON + CBOR)
// ---------------------------------------------------------------------------

/** Validate a raw ledger tx byte sequence; returns computed txId. */
export function validateTxBytes(bytes: Uint8Array, label = "transaction"): string {
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) {
    throw new ApiEncodingError(`${label}: empty transaction bytes`);
  }
  try {
    return decodeLedgerTx(new Uint8Array(bytes)).txId.toLowerCase();
  } catch (err) {
    throw new ApiEncodingError(
      `${label}: invalid ledger transaction CBOR: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

/**
 * Decode a JSON `Transaction` payload. Accepts a base16 CBOR string or a
 * TextEnvelope/Transaction object (`{ cborHex, description?, type?, txId? }`),
 * mirroring the api.yaml `/transaction` and `/cardano-transaction` docs.
 */
export function decodeTxJsonBody(raw: unknown, label = "transaction"): Uint8Array {
  let bytes: Uint8Array;
  let declaredTxId: string | undefined;
  if (typeof raw === "string") {
    bytes = parseHexBytesStrict(raw, label);
  } else {
    const obj = requireRecord(raw, label);
    const cborHex = obj.cborHex;
    bytes = parseHexBytesStrict(cborHex, `${label}.cborHex`);
    // api.yaml Transaction requires cborHex, description and type.
    if (obj.type === undefined) throw new ApiEncodingError(`${label}.type: required`);
    const type = requireString(obj.type, `${label}.type`);
    if (type !== "Tx ConwayEra" && type !== "Unwitnessed Tx ConwayEra" && type !== "Witnessed Tx ConwayEra") {
      throw new ApiEncodingError(`${label}.type: unsupported transaction envelope type ${type}`);
    }
    if (obj.description === undefined) throw new ApiEncodingError(`${label}.description: required`);
    requireString(obj.description, `${label}.description`);
    if (obj.txId !== undefined) {
      declaredTxId = parseHexBytesStrict(obj.txId, `${label}.txId`, 32).reduce(
        (acc, b) => acc + b.toString(16).padStart(2, "0"),
        "",
      );
    }
  }
  const txId = validateTxBytes(bytes, label);
  if (declaredTxId !== undefined && declaredTxId.toLowerCase() !== txId) {
    throw new ApiEncodingError(`${label}.txId: mismatch: given ${declaredTxId} but body hash is ${txId}`);
  }
  return bytes;
}

/** Decode a CBOR `Tx` body: a CBOR byte string wrapping the ledger tx CBOR. */
export function decodeTxCborBody(bytes: Uint8Array, label = "transaction"): Uint8Array {
  let txBytes: Tx;
  try {
    txBytes = decodeSingleFromBytes(bytes, label, (cursor) => decodeTx(cursor, label));
  } catch (err) {
    throw new ApiEncodingError(
      `${label}: invalid CBOR transaction: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  validateTxBytes(txBytes, label);
  return txBytes;
}

export function decodeApiUtxoJson(raw: unknown, label = "utxo"): SnapshotUTxO {
  if (raw instanceof Map) {
    const entries: UTxO[] = [];
    for (const [key, value] of raw.entries()) {
      if (typeof key !== "string") throw new ApiEncodingError(`${label}: UTxO key must be string`);
      entries.push(...normalizeUtxoInput({ [key]: value }, label));
    }
    return entries.sort((a, b) => UTxO.sort(a, b));
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new ApiEncodingError(`${label}: expected UTxO JSON map`);
  }
  const obj = raw as Record<string, unknown>;
  try {
    return normalizeUtxoInput(obj, label);
  } catch (err) {
    throw new ApiEncodingError(
      `${label}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

function decodeApiSignatureJson(raw: unknown, label: string): Uint8Array {
  return parseHexBytesStrict(raw, label, 64);
}

/** Decode a `ConfirmedSnapshot` API JSON payload. */
export function decodeConfirmedSnapshotJson(raw: unknown): ConfirmedSnapshot {
  const obj = requireRecord(raw, "ConfirmedSnapshot");
  const tag = requireString(obj.tag, "ConfirmedSnapshot.tag");
  if (tag === "InitialSnapshot") {
    checkAllowedKeys(obj, ["tag", "headId", "initialUTxO"], "InitialSnapshot");
    const headIdBytes = parseHexBytesStrict(obj.headId, "InitialSnapshot.headId");
    if (headIdBytes.length === 0) throw new ApiEncodingError("InitialSnapshot.headId: empty head id");
    const headId = createWireHeadId(headIdBytes);
    if (obj.initialUTxO !== undefined && obj.initialUTxO !== null) {
      decodeApiUtxoJson(obj.initialUTxO, "InitialSnapshot.initialUTxO");
    }
    return { kind: "InitialSnapshot", headId };
  }
  if (tag === "ConfirmedSnapshot") {
    checkAllowedKeys(obj, ["tag", "snapshot", "signatures"], "ConfirmedSnapshot");
    if (obj.snapshot === undefined) throw new ApiEncodingError("ConfirmedSnapshot.snapshot is required");
    if (obj.signatures === undefined) throw new ApiEncodingError("ConfirmedSnapshot.signatures is required");
    const snapshot = decodeApiSnapshotJson(obj.snapshot, "ConfirmedSnapshot.snapshot");
    const sigObj = requireRecord(obj.signatures, "ConfirmedSnapshot.signatures");
    checkAllowedKeys(sigObj, ["multiSignature"], "ConfirmedSnapshot.signatures");
    const sigsRaw = requireArray(sigObj.multiSignature, "ConfirmedSnapshot.signatures.multiSignature");
    const signatures: Signature[] = sigsRaw.map((sig, i) =>
      decodeApiSignatureJson(sig, `ConfirmedSnapshot.signatures.multiSignature[${i}]`),
    );
    return { kind: "ConfirmedSnapshot", snapshot, signatures: { signatures } };
  }
  throw new ApiEncodingError(`ConfirmedSnapshot.tag: invalid tag ${tag}`);
}

// Type parameter HeadId in Snapshot is the real wire HeadId class (`{ bytes; toHex; equals }`).
function decodeApiSnapshotJson(raw: unknown, label = "snapshot"): Snapshot {
  const obj = requireRecord(raw, label);
  const required = ["headId", "version", "number", "utxo", "confirmed"] as const;
  for (const key of required) {
    if (!(key in obj)) throw new ApiEncodingError(`${label}.${key} is required`);
  }
  const headIdBytes = parseHexBytesStrict(obj.headId, `${label}.headId`);
  if (headIdBytes.length === 0) throw new ApiEncodingError(`${label}.headId: empty head id`);
  const version = parseNaturalJson(obj.version, `${label}.version`);
  const number = parseNaturalJson(obj.number, `${label}.number`);
  const confirmedRaw = requireArray(obj.confirmed, `${label}.confirmed`);
  const confirmed = confirmedRaw.map((tx, i) => decodeTxJsonBody(tx, `${label}.confirmed[${i}]`));
  const utxo = decodeApiUtxoJson(obj.utxo, `${label}.utxo`);
  const utxoToCommit =
    obj.utxoToCommit === undefined || obj.utxoToCommit === null
      ? null
      : decodeApiUtxoJson(obj.utxoToCommit, `${label}.utxoToCommit`);
  let depositTxId: Uint8Array | null = null;
  if (obj.depositTxId !== undefined && obj.depositTxId !== null) {
    depositTxId = parseHexBytesStrict(obj.depositTxId, `${label}.depositTxId`, 32);
  }
  const utxoToDecommit =
    obj.utxoToDecommit === undefined || obj.utxoToDecommit === null
      ? null
      : decodeApiUtxoJson(obj.utxoToDecommit, `${label}.utxoToDecommit`);
  // HeadId is the real wire class in the state model (equality/compare methods used by the head logic).
  const headId = createWireHeadId(headIdBytes);
  return mkSnapshot({
    headId,
    version,
    number,
    confirmed,
    utxo,
    utxoToCommit,
    depositTxId,
    utxoToDecommit,
  });
}

export function decodeConfirmedSnapshotCbor(bytes: Uint8Array): ConfirmedSnapshot {
  try {
    return decodeConfirmedSnapshotBytes(bytes);
  } catch (err) {
    throw new ApiEncodingError(
      `ConfirmedSnapshot: invalid CBOR: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

/** Decode the CBOR `DraftCommitTxRequest` body (HTTPServer.hs custom instance). */
export interface DecodedCommitRequest {
  readonly kind: "simple" | "full";
  readonly utxoToCommit?: UTxO[];
  readonly blueprintTx?: import("@harmoniclabs/cardano-ledger-ts").Tx;
  readonly lookupUTxO?: UTxO[];
  readonly changeAddress?: Address | null;
}

export function decodeCommitRequestCbor(bytes: Uint8Array): DecodedCommitRequest {
  // Upstream `decodeWire` turns any malformed body into Left -> 400; wire cursor
  // errors (WireDecodeError etc.) must not escape as 500.
  try {
    const cursor = tokenCursor(bytes);
    const tag = readTagText(cursor, "DraftCommitTxRequest");
    if (tag === "SimpleCommitRequest") {
      const utxoToCommit = decodeSnapshotUTxO(cursor, "DraftCommitTxRequest.utxoToCommit");
      if (!cursor.isEmpty()) throw new ApiEncodingError("DraftCommitTxRequest: trailing tokens");
      return { kind: "simple", utxoToCommit };
    }
    if (tag === "FullCommitRequest") {
      const txBytes = decodeTx(cursor, "DraftCommitTxRequest.blueprintTx");
      const lookupUTxO = decodeSnapshotUTxO(cursor, "DraftCommitTxRequest.utxo");
      const changeAddress = readMaybe(cursor, "DraftCommitTxRequest.changeAddress", (child) => {
        const token = child.take("DraftCommitTxRequest.changeAddress.address");
        return Address.fromCborObj(token);
      });
      if (!cursor.isEmpty()) throw new ApiEncodingError("DraftCommitTxRequest: trailing tokens");
      let blueprintTx: LedgerTxClass;
      try {
        blueprintTx = LedgerTxClass.fromCbor(txBytes);
      } catch (err) {
        throw new ApiEncodingError(
          `DraftCommitTxRequest.blueprintTx: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      return { kind: "full", blueprintTx, lookupUTxO, changeAddress };
    }
    throw new ApiEncodingError(`DraftCommitTxRequest: invalid tag ${tag}`);
  } catch (err) {
    if (err instanceof ApiEncodingError) throw err;
    throw new ApiEncodingError(
      `DraftCommitTxRequest: invalid CBOR: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

function createWireHeadId(bytes: Uint8Array): HeadId {
  return HeadIdClass.fromBytes(bytes);
}
