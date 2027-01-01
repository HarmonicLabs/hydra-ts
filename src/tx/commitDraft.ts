/**
 * Hydra /commit draft transaction builder (slice 16).
 *
 * Ports hydra-node 2.5.0's `/commit` draft path:
 *
 *  - `Hydra.API.HTTPServer.handleDraftCommitUtxo` parses
 *      `DraftCommitTxRequest = SimpleCommitRequest { utxoToCommit }
 *                             | FullCommitRequest { blueprintTx, utxo, changeAddress }
 *                             | UTxO` (direct form) and returns `DraftCommitTxResponse`
 *      encoded as a cardano-cli `Transaction` text envelope (`cborHex`, `description`,
 *      `type`, plus `txId`).
 *  - `Hydra.Tx.Deposit.depositTx` builds the partial deposit tx:
 *       * deposits = blueprint outputs keyed `(blueprintTxId, 0..)` when the blueprint
 *         has explicit outputs, else `lookupUTxO`;
 *       * output 0 = `TxOut (depositAddress network) (UTxO.totalValue deposits)
 *         (inline DepositDatum (headId, deadline, sorted commits)) None`;
 *       * explicit blueprint outputs + `changeAddress` -> leftovers computed with
 *         `Ledger.evalBalanceTxBody` and appended as output 1 at `changeAddress`;
 *       * `invalidHereafter = upperSlot`, `invalidBefore = SNothing`;
 *       * metadata `55555: "HydraV2/DepositTx"` merged into existing aux data.
 *  - `Handlers.draftDepositTx` then:
 *       * rejects > 65536 blueprint outputs, Byron lookup outputs
 *         (`UnsupportedLegacyOutput`), and per-output min-UTxO violations
 *         (`DepositTooLow { providedValue, minimumValue }`);
 *       * derives deposit source from `blueprintTx`/`lookupUTxO` inside `depositTx`
 *         (rejecting reference-script/Byron deposit outputs);
 *       * balances fee with node wallet fuel UTxO (`balanceDraft` -> `coverFee`), signs
 *         only the wallet signer(s) required by the final tx body (`sign wallet draft`);
 *       * rejects deposits whose output had to be topped up to min-UTxO by comparing
 *         `UTxO.totalLovelace deposited < min output lovelace` -> `DepositTooLow`.
 *
 * `depositAddress` uses slice 14's `depositScriptHash` (85653f...be83, 1861 bytes)
 * from the pinned script catalogue. No API server or submission lives here (slices 34,
 * 39 handle transport). Logs: one `event=commit_draft_build ...` line per built draft.
 */
import { TxBuilder } from "@harmoniclabs/buildooor";
import { blake2b_224, signEd25519_sync } from "@harmoniclabs/crypto";
import {
  Address,
  AuxiliaryData,
  Credential,
  CredentialType,
  Hash32,
  Script,
  ScriptType,
  Signature,
  Tx,
  TxBody,
  TxMetadata,
  TxMetadatumText,
  TxOut,
  TxOutRef,
  TxWitnessSet,
  UTxO,
  Value,
  VKeyWitness,
  type ProtocolParameters,
} from "@harmoniclabs/cardano-ledger-ts";
import {
  DataConstr,
  dataFromCbor,
  dataFromJson,
  type Data,
} from "@harmoniclabs/plutus-data";
import {
  CommittedOutput,
  DepositDatumFields,
  depositDatum,
  depositDatumCbor,
  parseCommittedUTxO,
  type HeadIdLike,
} from "./commitDatum";
export { UnsupportedCommitOutputError } from "./commitDatum";
import { toTxBuilderProtocolParams } from "./params";
import { hydraScripts } from "./scriptCatalogue";
import { unitsOf } from "../ledger/rules/value";

/** Hydra metadata label (`Hydra.Tx.Utils.hydraMetadataLabel` = 55555). */
export const HYDRA_DEPOSIT_METADATA_LABEL = 55555;
/** `mkHydraHeadV2TxName "DepositTx"` = "HydraV2/DepositTx". */
export const HYDRA_DEPOSIT_TX_NAME = "HydraV2/DepositTx";
/** Maximum Cardano output index + 1 checked by handler (`maxBound Word16 + 1`). */
export const MAX_DEPOSIT_BLUEPRINT_OUTPUTS = 65536n;
/** Tagged `Tx ConwayEra` response envelope type (api.yaml `Transaction` schema). */
export const CONWAY_TX_ENVELOPE_TYPE = "Tx ConwayEra";

// ---------------------------------------------------------------------------
// Errors (named PostTxError variants where Haskell names them)
// ---------------------------------------------------------------------------

/** Base typed error for commit-draft construction failures. */
export class CommitDraftError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CommitDraftError";
  }
}

/** `DepositTooLow { providedValue, minimumValue }`: output/deposit below min-UTxO. */
export class DepositTooLowError extends CommitDraftError {
  readonly providedValue: bigint;
  readonly minimumValue: bigint;
  readonly utxoRef?: string;
  readonly source: "lookup_utxo" | "deposit_output";

  constructor(args: {
    providedValue: bigint;
    minimumValue: bigint;
    source: "lookup_utxo" | "deposit_output";
    utxoRef?: string;
  }) {
    super(
      `DepositTooLow: providedValue=${args.providedValue.toString()} minimumValue=${args.minimumValue.toString()}` +
        (args.utxoRef === undefined ? "" : ` utxo=${args.utxoRef}`),
    );
    this.name = "DepositTooLow";
    this.providedValue = args.providedValue;
    this.minimumValue = args.minimumValue;
    this.source = args.source;
    this.utxoRef = args.utxoRef;
  }
}

/** `UnsupportedLegacyOutput { byronAddress }`: a lookup UTxO has a Byron address. */
export class UnsupportedLegacyOutputError extends CommitDraftError {
  readonly byronAddress: string;
  readonly utxoRef: string;

  constructor(utxoRef: string, byronAddress: string) {
    super(`UnsupportedLegacyOutput: ${byronAddress} (utxo ${utxoRef})`);
    this.name = "UnsupportedLegacyOutput";
    this.utxoRef = utxoRef;
    this.byronAddress = byronAddress;
  }
}

/** `DepositTooLarge`: cannot fit a dry-run increment tx / value limit. */
export class DepositTooLargeError extends CommitDraftError {
  readonly estimatedTxSize: bigint;
  readonly maximumTxSize: bigint;
  readonly estimatedValueSize: bigint;
  readonly maximumValueSize: bigint;

  constructor(args: {
    estimatedTxSize: bigint;
    maximumTxSize: bigint;
    estimatedValueSize: bigint;
    maximumValueSize: bigint;
  }) {
    super(
      `DepositTooLarge: estimatedTxSize=${args.estimatedTxSize.toString()} maximumTxSize=${args.maximumTxSize.toString()} ` +
        `estimatedValueSize=${args.estimatedValueSize.toString()} maximumValueSize=${args.maximumValueSize.toString()}`,
    );
    this.name = "DepositTooLarge";
    this.estimatedTxSize = args.estimatedTxSize;
    this.maximumTxSize = args.maximumTxSize;
    this.estimatedValueSize = args.estimatedValueSize;
    this.maximumValueSize = args.maximumValueSize;
  }
}

/** `FailedToConstructDepositTx`: malformed blueprint/deposit tx construction input. */
export class FailedToConstructDepositTxError extends CommitDraftError {
  readonly failureReason: string;

  constructor(failureReason: string) {
    super(`FailedToConstructDepositTx: ${failureReason}`);
    this.name = "FailedToConstructDepositTx";
    this.failureReason = failureReason;
  }
}

/** `NotEnoughFuel`: wallet UTxOs cannot cover min fee + min change output. */
export class NotEnoughFuelError extends CommitDraftError {
  readonly requiredFee: bigint;
  readonly availableLovelace: bigint;

  constructor(requiredFee: bigint, availableLovelace: bigint) {
    super(
      `NotEnoughFuel: requiredFee=${requiredFee.toString()} availableLovelace=${availableLovelace.toString()}`,
    );
    this.name = "NotEnoughFuel";
    this.requiredFee = requiredFee;
    this.availableLovelace = availableLovelace;
  }
}

/** Invalid / unparsable `DraftCommitTxRequest` shape. */
export class InvalidCommitRequestError extends CommitDraftError {
  constructor(message: string) {
    super(message);
    this.name = "InvalidCommitRequestError";
  }
}

// ---------------------------------------------------------------------------
// Hex / value / UTxO helpers
// ---------------------------------------------------------------------------

function hexToBytes(hex: string, label = "hex"): Uint8Array {
  const clean = hex.trim().replace(/^0x/, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new InvalidCommitRequestError(`invalid ${label}: ${hex}`);
  }
  return new Uint8Array(Buffer.from(clean, "hex"));
}

function bytesToHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function utxoKey(utxo: UTxO | { utxoRef: TxOutRef; resolved: TxOut }): string {
  const idHex = utxo.utxoRef.id.toString().toLowerCase();
  return `${idHex}#${utxo.utxoRef.index}`;
}

function txInKeyFromString(key: string): { txIdHex: string; index: number } {
  const match = /^([0-9a-fA-F]{64})#([0-9]+)$/.exec(key);
  if (match === null) {
    throw new InvalidCommitRequestError(`UTxO key must be <64-hex-txid>#<index>, got ${key}`);
  }
  const txIdHex = match[1]!.toLowerCase();
  const index = Number(match[2]!);
  if (!Number.isSafeInteger(index) || index < 0 || index > 0xffff) {
    throw new InvalidCommitRequestError(`UTxO output index out of range: ${key}`);
  }
  return { txIdHex, index };
}

function txOutRefFromKey(key: string): TxOutRef {
  const { txIdHex, index } = txInKeyFromString(key);
  return new TxOutRef({ id: new Hash32(txIdHex), index });
}

function sortUtxoEntries<T extends { utxoRef: TxOutRef; resolved: TxOut }>(entries: T[]): T[] {
  return entries.sort((a, b) => {
    const aid = a.utxoRef.id.toString().toLowerCase();
    const bid = b.utxoRef.id.toString().toLowerCase();
    if (aid < bid) return -1;
    if (aid > bid) return 1;
    return a.utxoRef.index - b.utxoRef.index;
  });
}

/** Parse the api.yaml `Value` JSON shape (`{ lovelace, <policy>: { <asset hex>: qty } }` or bare int). */
export function parseApiValueJson(raw: unknown, label = "value"): Value {
  if (typeof raw === "number" || typeof raw === "bigint") {
    const n = typeof raw === "number" ? BigInt(Math.trunc(raw)) : raw;
    if (n < 0n) throw new InvalidCommitRequestError(`${label}: negative lovelace ${n.toString()}`);
    return Value.lovelaces(n);
  }
  if (typeof raw === "string" && /^[0-9]+$/.test(raw.trim())) {
    return Value.lovelaces(BigInt(raw.trim()));
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new InvalidCommitRequestError(`${label}: expected value object`);
  }
  const record = raw as Record<string, unknown>;
  let value = Value.lovelaces(0n);
  const lovelace = record["lovelace"];
  if (lovelace !== undefined && lovelace !== null) {
    const coin = parseUIntLike(lovelace, `${label}.lovelace`);
    if (coin < 0n) throw new InvalidCommitRequestError(`${label}.lovelace: negative`);
    value = Value.lovelaces(coin);
  }
  for (const policy of Object.keys(record)) {
    if (policy === "lovelace") continue;
    if (!/^[0-9a-fA-F]{56}$/.test(policy)) {
      throw new InvalidCommitRequestError(`${label}: policy id must be 56 hex chars, got ${policy}`);
    }
    const assetsRaw = record[policy];
    if (assetsRaw === null || typeof assetsRaw !== "object" || Array.isArray(assetsRaw)) {
      throw new InvalidCommitRequestError(`${label}.${policy}: expected asset map`);
    }
    const assets: { name: Uint8Array; quantity: bigint }[] = [];
    for (const [assetNameHex, qtyRaw] of Object.entries(assetsRaw as Record<string, unknown>)) {
      if (assetNameHex.length > 64 || assetNameHex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(assetNameHex)) {
        throw new InvalidCommitRequestError(`${label}.${policy}: asset name must be hex <= 32 bytes`);
      }
      const qty = parseUIntLike(qtyRaw, `${label}.${policy}.${assetNameHex}`);
      if (qty === 0n) continue;
      assets.push({ name: hexToBytes(assetNameHex, "asset name"), quantity: qty });
    }
    if (assets.length === 0) continue;
    value = Value.add(value, new Value([Value.entry(policy.toLowerCase(), assets)]));
  }
  return value;
}

function parseUIntLike(raw: unknown, label: string): bigint {
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || raw < 0) throw new InvalidCommitRequestError(`${label}: invalid uint ${raw}`);
    return BigInt(Math.trunc(raw));
  }
  if (typeof raw === "bigint") {
    if (raw < 0n) throw new InvalidCommitRequestError(`${label}: negative uint`);
    return raw;
  }
  if (typeof raw === "string" && /^[0-9]+$/.test(raw.trim())) {
    return BigInt(raw.trim());
  }
  throw new InvalidCommitRequestError(`${label}: expected uint, got ${String(raw)}`);
}

function parseReferenceScriptJson(raw: unknown, label = "referenceScript"): Script | undefined {
  if (raw === null || raw === undefined) return undefined;
  if (raw instanceof Script) return raw;
  if (typeof raw !== "object") {
    throw new InvalidCommitRequestError(`${label}: expected script object`);
  }
  const obj = raw as Record<string, unknown>;
  const scriptJson: Record<string, unknown> =
    obj["script"] !== undefined && typeof obj["script"] === "object" && obj["script"] !== null
      ? (obj["script"] as Record<string, unknown>)
      : obj;
  const type = String(scriptJson["type"] ?? "");
  const cborHex = scriptJson["cborHex"];
  if (typeof cborHex !== "string") {
    throw new InvalidCommitRequestError(`${label}: missing cborHex`);
  }
  if (type === "SimpleScript" || type === "NativeScript") {
    return new Script(ScriptType.NativeScript, hexToBytes(cborHex, `${label}.cborHex`));
  }
  if (type === "PlutusScriptV1" || type === "PlutusScriptV2" || type === "PlutusScriptV3") {
    return Script.fromJson({ type, cborHex, description: scriptJson["description"] ?? "" } as {
      type: string;
      cborHex: string;
    });
  }
  throw new InvalidCommitRequestError(`${label}: unsupported script type ${JSON.stringify(type)}`);
}

/** Parse one api.yaml `TxOut` JSON object (address, value, datum/hash/inline, refScript). */
export function parseApiTxOutJson(raw: unknown, label = "txOut"): TxOut {
  if (raw instanceof TxOut) return raw;
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new InvalidCommitRequestError(`${label}: expected TxOut object`);
  }
  const out = raw as Record<string, unknown>;
  const addressRaw = out["address"];
  if (typeof addressRaw !== "string") {
    throw new InvalidCommitRequestError(`${label}: missing address string`);
  }
  let address: Address;
  try {
    address = Address.fromString(addressRaw);
  } catch (err) {
    throw new InvalidCommitRequestError(
      `${label}: invalid address ${addressRaw}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  const value = parseApiValueJson(out["value"], `${label}.value`);

  let datum: Data | Hash32 | undefined;
  const inlineDatumRaw = out["inlineDatumRaw"];
  if (typeof inlineDatumRaw === "string" && inlineDatumRaw.length > 0) {
    try {
      datum = dataFromCbor(hexToBytes(inlineDatumRaw, `${label}.inlineDatumRaw`));
    } catch (err) {
      throw new InvalidCommitRequestError(
        `${label}.inlineDatumRaw: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  } else if (out["inlineDatum"] !== null && out["inlineDatum"] !== undefined) {
    datum = parseInlineDatumObject(out["inlineDatum"], `${label}.inlineDatum`);
  } else if (typeof out["datumhash"] === "string" && out["datumhash"].length > 0) {
    datum = new Hash32(hexToBytes(out["datumhash"], `${label}.datumhash`));
  } else if (typeof out["inlineDatumhash"] === "string" && out["inlineDatumhash"].length > 0) {
    datum = new Hash32(hexToBytes(out["inlineDatumhash"], `${label}.inlineDatumhash`));
  } else if (typeof out["datum"] === "string" && out["datum"].length > 0) {
    datum = new Hash32(hexToBytes(out["datum"], `${label}.datum`));
  } else if (out["datum"] !== null && out["datum"] !== undefined && typeof out["datum"] === "object") {
    datum = parseInlineDatumObject(out["datum"], `${label}.datum`);
  }

  const referenceScript = parseReferenceScriptJson(out["referenceScript"], `${label}.referenceScript`);
  return new TxOut({
    address,
    value,
    datum,
    refScript: referenceScript,
  });
}

function parseInlineDatumObject(raw: unknown, label: string): Data {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new InvalidCommitRequestError(`${label}: expected Plutus Data JSON object`);
  }
  try {
    return dataFromJson(normalizeDataJson(raw) as Record<string, unknown>);
  } catch (err) {
    throw new InvalidCommitRequestError(
      `${label}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

/**
 * cardano-cli / api.yaml inline-datum JSON uses `constructor` + `fields`; plutus-data's
 * `dataFromJson` expects `constr` + `fields`? Normalise recursively (also accepts list/map
 * and int/bytes variants unchanged).
 */
function normalizeDataJson(raw: unknown): unknown {
  if (raw === null || typeof raw !== "object") return raw;
  if (Array.isArray(raw)) return raw.map(normalizeDataJson);
  const obj = raw as Record<string, unknown>;
  if (obj["constructor"] !== undefined) {
    return {
      constr: obj["constructor"],
      fields: Array.isArray(obj["fields"]) ? obj["fields"].map(normalizeDataJson) : [],
    };
  }
  if (obj["constr"] !== undefined) {
    return {
      constr: obj["constr"],
      fields: Array.isArray(obj["fields"]) ? obj["fields"].map(normalizeDataJson) : [],
    };
  }
  if (obj["list"] !== undefined) {
    return { list: Array.isArray(obj["list"]) ? obj["list"].map(normalizeDataJson) : [] };
  }
  if (obj["map"] !== undefined) {
    const pairs = Array.isArray(obj["map"]) ? obj["map"] : [];
    return {
      map: pairs.map((pair) => {
        const p = pair as Record<string, unknown>;
        return { k: normalizeDataJson(p["k"]), v: normalizeDataJson(p["v"]) };
      }),
    };
  }
  return raw;
}

/** Normalise any accepted UTxO representation into sorted ledger-ts UTxO entries. */
export function normalizeUtxoInput(raw: unknown, label = "utxo"): UTxO[] {
  const byKey = new Map<string, UTxO>();

  const addEntry = (utxo: UTxO): void => {
    byKey.set(utxoKey(utxo), utxo);
  };
  const addKeyed = (key: string, value: unknown): void => {
    const ref = txOutRefFromKey(key);
    const resolved = parseApiTxOutJson(value, `${label}.${key}`);
    addEntry(new UTxO({ utxoRef: ref, resolved }));
  };

  if (raw instanceof Map) {
    for (const [key, value] of raw.entries()) {
      if (typeof key !== "string") {
        throw new InvalidCommitRequestError(`${label}: map key must be string`);
      }
      if (value instanceof UTxO) addEntry(value);
      else addKeyed(key, value);
    }
    return sortUtxoEntries([...byKey.values()]);
  }

  if (Array.isArray(raw)) {
    for (const [i, entry] of raw.entries()) {
      if (entry === null || typeof entry !== "object") {
        throw new InvalidCommitRequestError(`${label}[${i}]: expected UTxO entry`);
      }
      if (entry instanceof UTxO) {
        addEntry(entry);
        continue;
      }
      const obj = entry as Record<string, unknown>;
      if (obj["utxoRef"] !== undefined && obj["resolved"] !== undefined) {
        const refRaw = obj["utxoRef"];
        const ref =
          refRaw instanceof TxOutRef
            ? refRaw
            : typeof refRaw === "string"
              ? txOutRefFromKey(refRaw)
              : parseTxOutRefObject(refRaw, `${label}[${i}].utxoRef`);
        const resolved = parseApiTxOutJson(obj["resolved"], `${label}[${i}].resolved`);
        addEntry(new UTxO({ utxoRef: ref, resolved }));
        continue;
      }
      throw new InvalidCommitRequestError(`${label}[${i}]: expected { utxoRef, resolved }`);
    }
    return sortUtxoEntries([...byKey.values()]);
  }

  if (raw === null || typeof raw !== "object") {
    throw new InvalidCommitRequestError(`${label}: expected UTxO map, got ${String(raw)}`);
  }

  const obj = raw as Record<string, unknown>;
  if (obj["utxoRef"] !== undefined && obj["resolved"] !== undefined) {
    return normalizeUtxoInput([obj], label);
  }
  const keys = Object.keys(obj);
  if (keys.length === 0) return [];
  for (const key of keys) {
    txInKeyFromString(key);
    addKeyed(key, obj[key]);
  }
  return sortUtxoEntries([...byKey.values()]);
}

function parseTxOutRefObject(raw: unknown, label: string): TxOutRef {
  if (raw instanceof TxOutRef) return raw;
  if (raw === null || typeof raw !== "object") {
    throw new InvalidCommitRequestError(`${label}: expected TxOutRef object`);
  }
  const obj = raw as Record<string, unknown>;
  const idRaw = obj["id"] ?? obj["txId"] ?? obj["txid"];
  const indexRaw = obj["index"] ?? obj["ix"] ?? obj["outputIndex"];
  const idHex =
    typeof idRaw === "string"
      ? idRaw.toLowerCase()
      : idRaw !== null && typeof idRaw === "object" && typeof (idRaw as { toString?: unknown }).toString === "function"
        ? String((idRaw as { toString: () => string }).toString()).toLowerCase()
        : undefined;
  if (idHex === undefined || !/^[0-9a-f]{64}$/.test(idHex)) {
    throw new InvalidCommitRequestError(`${label}: invalid tx id`);
  }
  const index = Number(indexRaw);
  if (!Number.isSafeInteger(index) || index < 0 || index > 0xffff) {
    throw new InvalidCommitRequestError(`${label}: invalid output index`);
  }
  return new TxOutRef({ id: new Hash32(hexToBytes(idHex)), index });
}

/** Parse a `Tx` from CBOR bytes/hex or a text envelope object (`{ cborHex, type?, txId? }`). */
export function parseBlueprintTx(raw: unknown): Tx {
  if (raw instanceof Tx) return raw;
  let tx: Tx;
  if (raw instanceof Uint8Array) {
    tx = Tx.fromCbor(raw);
  } else if (typeof raw === "string") {
    tx = Tx.fromCbor(hexToBytes(raw, "blueprintTx"));
  } else if (raw !== null && typeof raw === "object" && !Array.isArray(raw)) {
    const obj = raw as Record<string, unknown>;
    const cborHex = obj["cborHex"];
    if (typeof cborHex !== "string") {
      throw new InvalidCommitRequestError("blueprintTx: missing cborHex text envelope field");
    }
    tx = Tx.fromCbor(hexToBytes(cborHex, "blueprintTx.cborHex"));
    if (typeof obj["txId"] === "string") {
      const expected = tx.body.hash.toString().toLowerCase();
      if (obj["txId"].toLowerCase() !== expected) {
        throw new InvalidCommitRequestError(
          `blueprintTx: txId mismatch: given ${obj["txId"]} but body hash is ${expected}`,
        );
      }
    }
  } else {
    throw new InvalidCommitRequestError("blueprintTx: expected cborHex object, hex string, or Tx");
  }
  return tx;
}

// ---------------------------------------------------------------------------
// Request parsing (api.yaml DraftCommitTxRequest oneOf)
// ---------------------------------------------------------------------------

export interface ParsedSimpleCommitRequest {
  readonly kind: "simple";
  readonly utxoToCommit: UTxO[];
}

export interface ParsedFullCommitRequest {
  readonly kind: "full";
  readonly blueprintTx: Tx;
  readonly lookupUTxO: UTxO[];
  readonly changeAddress: Address | null;
}

export type ParsedCommitRequest = ParsedSimpleCommitRequest | ParsedFullCommitRequest;

/**
 * Parse `DraftCommitTxRequest`:
 *  - direct `UTxO` map;
 *  - `SimpleCommitRequest { utxoToCommit }`;
 *  - `FullCommitRequest { blueprintTx, utxo, changeAddress? }`.
 * Also accepts an already-normalised `{ kind: "simple" | "full", ... }` object.
 */
export function parseCommitRequestJson(raw: unknown): ParsedCommitRequest {
  if (raw instanceof Map) {
    return { kind: "simple", utxoToCommit: normalizeUtxoInput(raw, "utxoToCommit") };
  }
  if (Array.isArray(raw)) {
    return { kind: "simple", utxoToCommit: normalizeUtxoInput(raw, "utxo") };
  }
  if (raw === null || typeof raw !== "object") {
    throw new InvalidCommitRequestError("DraftCommitTxRequest: expected object");
  }
  const obj = raw as Record<string, unknown>;

  if (obj["kind"] === "simple" || obj["kind"] === "full") {
    if (obj["kind"] === "simple") {
      return { kind: "simple", utxoToCommit: normalizeUtxoInput(obj["utxoToCommit"], "utxoToCommit") };
    }
    const blueprintTx = parseBlueprintTx(obj["blueprintTx"]);
    const lookupRaw = obj["lookupUTxO"] ?? obj["utxo"];
    const lookupUTxO = normalizeUtxoInput(lookupRaw, "utxo");
    const changeAddress =
      obj["changeAddress"] === undefined || obj["changeAddress"] === null
        ? null
        : typeof obj["changeAddress"] === "string"
          ? Address.fromString(obj["changeAddress"])
          : obj["changeAddress"] instanceof Address
            ? obj["changeAddress"]
            : (() => {
                throw new InvalidCommitRequestError("changeAddress: expected string, null, or Address");
              })();
    return { kind: "full", blueprintTx, lookupUTxO, changeAddress };
  }

  const hasBlueprint = obj["blueprintTx"] !== undefined;
  const hasUtxo = obj["utxo"] !== undefined;
  const hasUtxoToCommit = obj["utxoToCommit"] !== undefined;
  if (hasBlueprint || hasUtxo) {
    if (!hasBlueprint || !hasUtxo) {
      throw new InvalidCommitRequestError(
        "FullCommitRequest requires both blueprintTx and utxo",
      );
    }
    const blueprintTx = parseBlueprintTx(obj["blueprintTx"]);
    const lookupUTxO = normalizeUtxoInput(obj["utxo"], "utxo");
    let changeAddress: Address | null = null;
    if (obj["changeAddress"] !== undefined && obj["changeAddress"] !== null) {
      const rawAddr = obj["changeAddress"];
      if (typeof rawAddr === "string") changeAddress = Address.fromString(rawAddr);
      else if (rawAddr instanceof Address) changeAddress = rawAddr;
      else throw new InvalidCommitRequestError("changeAddress: expected string, null, or Address");
    }
    return { kind: "full", blueprintTx, lookupUTxO, changeAddress };
  }
  if (hasUtxoToCommit) {
    return { kind: "simple", utxoToCommit: normalizeUtxoInput(obj["utxoToCommit"], "utxoToCommit") };
  }
  // Direct UTxO form: every key must be a TxOutRef; empty object is a valid empty UTxO.
  return { kind: "simple", utxoToCommit: normalizeUtxoInput(obj, "utxo") };
}

// ---------------------------------------------------------------------------
// Blueprint helpers (Hydra.Tx.BlueprintTx + Hydra.Cardano.Api.Tx)
// ---------------------------------------------------------------------------

/** `BlueprintTx.mkSimpleBlueprintTx utxo`: body with inputs = utxo refs, no outputs, fee 0. */
export function mkSimpleBlueprintTx(utxo: readonly UTxO[]): Tx {
  if (utxo.length === 0) {
    throw new InvalidCommitRequestError("mkSimpleBlueprintTx: utxoToCommit is empty");
  }
  const inputs = sortUtxoEntries([...utxo]);
  const body = new TxBody({
    inputs: inputs as unknown as [UTxO, ...UTxO[]],
    outputs: [],
    fee: 0n,
  });
  return new Tx({
    body,
    witnesses: new TxWitnessSet({}),
    isScriptValid: true,
  });
}

interface BlueprintBodyFields {
  readonly inputs: [UTxO, ...UTxO[]];
  readonly outputs: TxOut[];
  readonly fee: bigint;
  readonly ttl: bigint;
  readonly certs?: TxBody["certs"];
  readonly withdrawals?: TxBody["withdrawals"];
  readonly protocolUpdate?: TxBody["protocolUpdate"];
  readonly auxDataHash?: TxBody["auxDataHash"];
  readonly mint?: TxBody["mint"];
  readonly scriptDataHash?: TxBody["scriptDataHash"];
  readonly collateralInputs?: TxBody["collateralInputs"];
  readonly requiredSigners?: TxBody["requiredSigners"];
  readonly network?: TxBody["network"];
  readonly collateralReturn?: TxBody["collateralReturn"];
  readonly totCollateral?: TxBody["totCollateral"];
  readonly refInputs?: TxBody["refInputs"];
  readonly votingProcedures?: TxBody["votingProcedures"];
  readonly proposalProcedures?: TxBody["proposalProcedures"];
  readonly currentTreasuryValue?: TxBody["currentTreasuryValue"];
  readonly donation?: TxBody["donation"];
}

function blueprintBodyFields(
  body: TxBody,
  outputs: TxOut[],
  ttl: bigint,
  auxDataHash: TxBody["auxDataHash"],
): BlueprintBodyFields {
  const fields: BlueprintBodyFields = {
    inputs: body.inputs as [UTxO, ...UTxO[]],
    outputs,
    fee: body.fee,
    ttl,
    auxDataHash,
  };
  // Copy optional fields explicitly (mutating/undefined-safe).
  return Object.assign(fields, {
    ...(body.certs !== undefined ? { certs: body.certs } : {}),
    ...(body.withdrawals !== undefined ? { withdrawals: body.withdrawals } : {}),
    ...(body.protocolUpdate !== undefined ? { protocolUpdate: body.protocolUpdate } : {}),
    ...(body.mint !== undefined ? { mint: body.mint } : {}),
    ...(body.scriptDataHash !== undefined ? { scriptDataHash: body.scriptDataHash } : {}),
    ...(body.collateralInputs !== undefined ? { collateralInputs: body.collateralInputs } : {}),
    ...(body.requiredSigners !== undefined ? { requiredSigners: body.requiredSigners } : {}),
    ...(body.network !== undefined ? { network: body.network } : {}),
    ...(body.collateralReturn !== undefined ? { collateralReturn: body.collateralReturn } : {}),
    ...(body.totCollateral !== undefined ? { totCollateral: body.totCollateral } : {}),
    ...(body.refInputs !== undefined ? { refInputs: body.refInputs } : {}),
    ...(body.votingProcedures !== undefined ? { votingProcedures: body.votingProcedures } : {}),
    ...(body.proposalProcedures !== undefined ? { proposalProcedures: body.proposalProcedures } : {}),
    ...(body.currentTreasuryValue !== undefined ? { currentTreasuryValue: body.currentTreasuryValue } : {}),
    ...(body.donation !== undefined ? { donation: body.donation } : {}),
  });
  return fields;
}

function cloneWitnessSet(witnesses: TxWitnessSet | undefined): TxWitnessSet {
  if (witnesses === undefined) return new TxWitnessSet({});
  return new TxWitnessSet({
    ...(witnesses.vkeyWitnesses !== undefined ? { vkeyWitnesses: witnesses.vkeyWitnesses } : {}),
    ...(witnesses.nativeScripts !== undefined ? { nativeScripts: witnesses.nativeScripts } : {}),
    ...(witnesses.bootstrapWitnesses !== undefined ? { bootstrapWitnesses: witnesses.bootstrapWitnesses } : {}),
    ...(witnesses.plutusV1Scripts !== undefined ? { plutusV1Scripts: witnesses.plutusV1Scripts } : {}),
    ...(witnesses.datums !== undefined ? { datums: witnesses.datums } : {}),
    ...(witnesses.redeemers !== undefined ? { redeemers: witnesses.redeemers } : {}),
    ...(witnesses.plutusV2Scripts !== undefined ? { plutusV2Scripts: witnesses.plutusV2Scripts } : {}),
    ...(witnesses.plutusV3Scripts !== undefined ? { plutusV3Scripts: witnesses.plutusV3Scripts } : {}),
  });
}

/** `mkHydraHeadV2TxName "DepositTx"` metadata (label 55555). */
export function hydraDepositMetadata(): TxMetadata {
  return new TxMetadata({
    [HYDRA_DEPOSIT_METADATA_LABEL]: new TxMetadatumText(HYDRA_DEPOSIT_TX_NAME),
  });
}

/**
 * `Hydra.Tx.Utils.addMetadata`: merge label 55555 text into the blueprint's aux data,
 * keeping existing metadata entries on key collision (`Map.union metadata newMetadataMap`)
 * and preserving time locks / script language maps. Sets `body.auxDataHash` to the hash
 * of the merged aux data.
 */
export function mergeHydraDepositAuxData(
  original: AuxiliaryData | null | undefined,
  includeMetadata: boolean,
): { auxiliaryData: AuxiliaryData | undefined; auxDataHash: TxBody["auxDataHash"] } {
  if (!includeMetadata) {
    return {
      auxiliaryData: original ?? undefined,
      auxDataHash: original === undefined || original === null ? undefined : original.hash,
    };
  }
  const hydraMeta = hydraDepositMetadata();
  const existingMeta = original?.metadata?.metadata;
  const mergedEntries: Record<string, TxMetadata["metadata"][string]> = {
    ...hydraMeta.metadata,
    ...(existingMeta ?? {}),
  };
  const metadata = new TxMetadata(mergedEntries);
  const auxiliaryData = new AuxiliaryData({
    metadata,
    ...(original?.nativeScripts !== undefined ? { nativeScripts: original.nativeScripts } : {}),
    ...(original?.plutusV1Scripts !== undefined ? { plutusV1Scripts: original.plutusV1Scripts } : {}),
    ...(original?.plutusV2Scripts !== undefined ? { plutusV2Scripts: original.plutusV2Scripts } : {}),
    ...(original?.plutusV3Scripts !== undefined ? { plutusV3Scripts: original.plutusV3Scripts } : {}),
  });
  return { auxiliaryData, auxDataHash: auxiliaryData.hash };
}

// ---------------------------------------------------------------------------
// Value / min-UTxO / balancing math
// ---------------------------------------------------------------------------

function unitsToValue(units: Map<string, bigint>): Value {
  let value = Value.lovelaces(units.get("lovelace") ?? 0n);
  for (const [unit, qty] of units) {
    if (unit === "lovelace" || qty <= 0n) continue;
    const policyHex = unit.slice(0, 56).toLowerCase();
    const assetNameHex = unit.slice(56);
    value = Value.add(value, Value.singleAsset(policyHex, hexToBytes(assetNameHex, "asset name"), qty));
  }
  return value;
}

function capNegativeUnits(units: Map<string, bigint>): Map<string, bigint> {
  const out = new Map<string, bigint>();
  for (const [unit, qty] of units) if (qty > 0n) out.set(unit, qty);
  return out;
}

function totalValueOfOutputs(outputs: readonly TxOut[]): Value {
  let total = Value.lovelaces(0n);
  for (const out of outputs) total = Value.add(total, out.value);
  return total;
}

function totalLovelaceOfOutputs(outputs: readonly TxOut[]): bigint {
  let total = 0n;
  for (const out of outputs) total += out.value.lovelaces;
  return total;
}

/** Value -> units for a `Value` (reuses slice 11's `unitsOf` semantics). */
function valueUnits(value: unknown): Map<string, bigint> {
  return unitsOf(value);
}

function addUnitsInto(target: Map<string, bigint>, from: Map<string, bigint>, sign: 1n | -1n): void {
  for (const [unit, qty] of from) {
    const next = (target.get(unit) ?? 0n) + qty * sign;
    if (next === 0n) target.delete(unit);
    else target.set(unit, next);
  }
}

/**
 * `Ledger.evalBalanceTxBody` leftover for the partial deposit tx:
 * consumed (resolved inputs + mint + withdrawals) - produced (outputs + fee + donation),
 * each unit capped at 0 (Haskell `capNegative . fromLedgerValue`). Certificate deposits /
 * refunds are reflected for simple key/script registrations when present.
 */
export function evalBalanceLeftover(args: {
  protocolParams: ProtocolParameters;
  resolvedInputs: readonly UTxO[];
  body: TxBody;
  outputs: readonly TxOut[];
}): Value {
  const { body } = args;
  const units = new Map<string, bigint>();
  for (const entry of args.resolvedInputs) addUnitsInto(units, valueUnits(entry.resolved.value), 1n);
  if (body.mint !== undefined) addUnitsInto(units, valueUnits(body.mint), 1n);
  if (body.withdrawals !== undefined) {
    addUnitsInto(units, valueUnits(body.withdrawals.toTotalWitdrawn()), 1n);
  }
  for (const out of args.outputs) addUnitsInto(units, valueUnits(out.value), -1n);
  addUnitsInto(units, new Map([["lovelace", body.fee]]), -1n);
  if (body.donation !== undefined) {
    addUnitsInto(units, new Map([["lovelace", body.donation]]), -1n);
  }
  return unitsToValue(capNegativeUnits(units));
}

/**
 * Fixed-point min lovelace for an output (`coinsPerUTxOByte * (160 + serialized output)`),
 * preserving the output's tokens, datum, reference script, and address. This is the
 * ledger's Babbage/CIP-55 `getMinCoinTxOut` rule used by `calculateMinimumUTxO` and
 * `rejectLowDeposits` / `rejectUnobservableDeposit`.
 */
export function minimumLovelaceForOutput(
  output: TxOut,
  coinsPerUtxoByte: bigint,
  maxIterations = 16,
): bigint {
  const units = valueUnits(output.value);
  units.delete("lovelace");
  const tokenValue = unitsToValue(units);
  let candidate = coinsPerUtxoByte * 160n;
  for (let i = 0; i < maxIterations; i += 1) {
    const measure = new TxOut({
      address: output.address,
      value: Value.add(Value.lovelaces(candidate), tokenValue),
      datum: output.datum,
      refScript: output.refScript,
    });
    const min = coinsPerUtxoByte * BigInt(160 + measure.toCborBytes().length);
    if (min === candidate) return candidate;
    candidate = min;
  }
  // Should converge within a few iterations; keep the last computed bound.
  const measure = new TxOut({
    address: output.address,
    value: Value.add(Value.lovelaces(candidate), tokenValue),
    datum: output.datum,
    refScript: output.refScript,
  });
  return coinsPerUtxoByte * BigInt(160 + measure.toCborBytes().length);
}

/** `Handlers.rejectByronAddresses`: reject lookup UTxO entries with Byron addresses. */
export function rejectByronAddresses(lookupUTxO: readonly UTxO[]): void {
  for (const entry of lookupUTxO) {
    if (entry.resolved.address.type === "byron") {
      throw new UnsupportedLegacyOutputError(utxoKey(entry), String(entry.resolved.address.toString()));
    }
  }
}

/** `Handlers.rejectLowDeposits`: per-entry minimum-ADA check -> DepositTooLow. */
export function rejectLowDeposits(
  lookupUTxO: readonly UTxO[],
  protocolParams: ProtocolParameters,
): void {
  const coinsPerUtxoByte = BigInt(protocolParams.utxoCostPerByte);
  for (const entry of lookupUTxO) {
    const providedValue = entry.resolved.value.lovelaces;
    const minimumValue = minimumLovelaceForOutput(entry.resolved, coinsPerUtxoByte);
    if (providedValue < minimumValue) {
      throw new DepositTooLowError({
        providedValue,
        minimumValue,
        utxoRef: utxoKey(entry),
        source: "lookup_utxo",
      });
    }
  }
}

/** Deposit script address `mkScriptAddress networkId depositValidatorScript`. */
export function hydraDepositAddress(network: "mainnet" | "testnet"): Address {
  const creds = Credential.script(hydraScripts().catalogue.depositScriptHash);
  return network === "mainnet" ? Address.mainnet(creds) : Address.testnet(creds);
}

/** Resolve blueprint body inputs against the supplied lookup UTxO (`resolveInputsUTxO`). */
export function resolveInputsUTxO(lookupUTxO: readonly UTxO[], blueprintTx: Tx): UTxO[] {
  const byKey = new Map<string, UTxO>();
  for (const entry of lookupUTxO) byKey.set(utxoKey(entry), entry);
  const out: UTxO[] = [];
  for (const input of blueprintTx.body.inputs) {
    const found = byKey.get(utxoKey(input));
    if (found !== undefined) out.push(found);
  }
  return out;
}

function normalizeDeadline(raw: bigint | number | Date): bigint {
  if (raw instanceof Date) return BigInt(Math.floor(raw.getTime() / 1000));
  if (typeof raw === "bigint") {
    if (raw < 0n) throw new CommitDraftError("deadline must be non-negative POSIX seconds");
    return raw;
  }
  if (typeof raw === "number" && Number.isFinite(raw) && raw >= 0) {
    return BigInt(Math.trunc(raw));
  }
  throw new CommitDraftError("deadline: expected non-negative bigint seconds, number, or Date");
}

export interface DraftDepositTxArgs {
  readonly network: "mainnet" | "testnet";
  readonly protocolParams: ProtocolParameters;
  readonly headId: HeadIdLike;
  readonly blueprintTx: Tx;
  readonly lookupUTxO: readonly UTxO[];
  readonly upperSlot: bigint | number;
  readonly deadline: bigint | number | Date;
  readonly changeAddress?: Address | string | null;
  readonly includeMetadata?: boolean;
}

/** Result of the pure `Hydra.Tx.Deposit.depositTx` partial-tx port (before wallet fee balance). */
export interface DepositDraftTx {
  readonly tx: Tx;
  readonly blueprintTxIdHex: string;
  readonly blueprintOutputs: TxOut[];
  readonly blueprintInputKeys: string[];
  readonly committed: CommittedOutput[];
  readonly committedUtxo: UTxO[];
  readonly depositOutput: TxOut;
  readonly depositChange: TxOut | undefined;
  readonly depositAddress: Address;
  readonly depositValue: Value;
  readonly depositDatum: DataConstr;
  readonly depositDatumCbor: Uint8Array;
  readonly deadline: bigint;
  readonly upperSlot: bigint;
  readonly blueprintChangeAddress: Address | null;
  readonly auxiliaryData: AuxiliaryData | undefined;
}

/**
 * Port of `Hydra.Tx.Deposit.depositTx`: build the partial deposit tx from a blueprint.
 * See module doc; throws CommitDatumError / UnsupportedCommitOutputError for output
 * representations that cannot round-trip (reference scripts, Byron addresses).
 */
export function draftDepositTx(args: DraftDepositTxArgs): DepositDraftTx {
  const blueprint = args.blueprintTx;
  const blueprintOutputs = blueprint.body.outputs;
  const blueprintTxIdHex = blueprint.body.hash.toString().toLowerCase();
  const upperSlot = BigInt(args.upperSlot);
  if (upperSlot < 0n) throw new CommitDraftError("upperSlot must be non-negative");
  const deadline = normalizeDeadline(args.deadline);
  const network = args.network;

  if (BigInt(blueprintOutputs.length) > MAX_DEPOSIT_BLUEPRINT_OUTPUTS) {
    throw new FailedToConstructDepositTxError("Too many outputs in deposit blueprint");
  }

  // Deposited UTxO: explicit blueprint outputs keyed by the blueprint tx id, else lookupUTxO.
  let depositedUtxo: UTxO[];
  if (blueprintOutputs.length > 0) {
    depositedUtxo = blueprintOutputs.map(
      (out, index) =>
        new UTxO({
          utxoRef: new TxOutRef({ id: blueprint.body.hash, index }),
          resolved: out,
        }),
    );
    depositedUtxo = sortUtxoEntries(depositedUtxo);
  } else {
    depositedUtxo = sortUtxoEntries([...args.lookupUTxO]);
  }
  const committed = parseCommittedUTxO(depositedUtxo);

  const depositAddress = hydraDepositAddress(network);
  const depositValue = totalValueOfOutputs(depositedUtxo.map((entry) => entry.resolved));
  const datum = depositDatum({
    headId: args.headId,
    deadline,
    commits: committed,
  } satisfies DepositDatumFields);
  const depositOutput = new TxOut({
    address: depositAddress,
    value: depositValue,
    datum,
  });

  let blueprintChange: TxOut | undefined;
  let outputs: TxOut[];
  if (blueprintOutputs.length === 0) {
    outputs = [depositOutput];
  } else if (args.changeAddress === undefined || args.changeAddress === null) {
    outputs = [depositOutput];
  } else {
    const changeAddr =
      typeof args.changeAddress === "string"
        ? Address.fromString(args.changeAddress)
        : args.changeAddress;
    const resolvedInputs = resolveInputsUTxO(args.lookupUTxO, blueprint);
    // `partialTx` for evalBalanceTxBody = body with outputs replaced by [depositOutput].
    const partialBody = new TxBody(
      blueprintBodyFields(blueprint.body, [depositOutput], upperSlot, blueprint.body.auxDataHash),
    );
    const partialTx = new Tx({
      body: partialBody,
      witnesses: new TxWitnessSet({}),
      isScriptValid: blueprint.isScriptValid,
    });
    const leftover = evalBalanceLeftover({
      protocolParams: args.protocolParams,
      resolvedInputs,
      body: partialTx.body,
      outputs: [depositOutput],
    });
    blueprintChange = new TxOut({
      address: changeAddr,
      value: leftover,
      datum: undefined,
      refScript: undefined,
    });
    outputs = [depositOutput, blueprintChange];
  }

  const { auxiliaryData, auxDataHash } = mergeHydraDepositAuxData(
    blueprint.auxiliaryData,
    args.includeMetadata !== false,
  );
  const body = new TxBody(
    blueprintBodyFields(blueprint.body, outputs, upperSlot, auxDataHash),
  );
  const tx = new Tx({
    body,
    witnesses: cloneWitnessSet(blueprint.witnesses),
    isScriptValid: blueprint.isScriptValid,
    auxiliaryData,
  });

  return {
    tx,
    blueprintTxIdHex,
    blueprintOutputs,
    blueprintInputKeys: blueprint.body.inputs.map((input) => utxoKey(input)),
    committed,
    committedUtxo: depositedUtxo,
    depositOutput,
    depositChange: blueprintChange,
    depositAddress,
    depositValue,
    depositDatum: datum,
    depositDatumCbor: depositDatumCbor({
      headId: args.headId,
      deadline,
      commits: committed,
    }),
    deadline,
    upperSlot,
    blueprintChangeAddress:
      args.changeAddress === undefined || args.changeAddress === null
        ? null
        : typeof args.changeAddress === "string"
          ? Address.fromString(args.changeAddress)
          : args.changeAddress,
    auxiliaryData,
  };
}

// ---------------------------------------------------------------------------
// Wallet fee balance + signer selection
// ---------------------------------------------------------------------------

export interface CommitWalletContext {
  /** Node wallet spendable UTxOs used as fee fuel (coverFee). */
  readonly utxos?: readonly UTxO[];
  /** Node wallet change address for fee change output. */
  readonly changeAddress?: Address | string;
  /** Node wallet private key(s); only signers required by the final body are added. */
  readonly signingKeys?: readonly (Uint8Array | string)[];
  /** Explicit fee override (must be >= calculated min fee). */
  readonly fee?: bigint;
}

export interface CommitDraftTx {
  readonly tx: Tx;
  readonly txBytes: Uint8Array;
  readonly txSize: number;
  readonly bodyBytes: Uint8Array;
  readonly bodySize: number;
  readonly txIdHex: string;
  readonly fee: bigint;
  readonly requestKind: "simple" | "full";
  readonly blueprintTxIdHex: string;
  readonly blueprintInputKeys: string[];
  readonly blueprintOutputs: TxOut[];
  readonly committed: CommittedOutput[];
  readonly depositOutput: TxOut;
  readonly depositOutputIndex: 0;
  readonly depositAddress: Address;
  readonly depositValue: Value;
  readonly depositDatum: DataConstr;
  readonly depositDatumCbor: Uint8Array;
  readonly blueprintChange: TxOut | undefined;
  readonly walletChange: TxOut | undefined;
  readonly walletChangeLovelaces: bigint;
  readonly walletInputKeys: string[];
  readonly selectedSignerHashes: string[];
  readonly addedWitnesses: number;
  readonly deadline: bigint;
  readonly upperSlot: bigint;
  readonly exUnits: readonly {
    readonly tag: number;
    readonly index: number;
    readonly mem: bigint;
    readonly steps: bigint;
  }[];
  readonly totalExUnitsMem: bigint;
  readonly totalExUnitsSteps: bigint;
  /** cardano-cli / api.yaml `Transaction` text envelope (`cborHex`, `description`, `type`, `txId`). */
  readonly response: {
    readonly type: string;
    readonly description: string;
    readonly cborHex: string;
    readonly txId: string;
  };
}

export interface BuildCommitDraftArgs {
  readonly network: "mainnet" | "testnet";
  readonly protocolParams: ProtocolParameters;
  readonly headId: HeadIdLike;
  readonly deadline: bigint | number | Date;
  readonly upperSlot: bigint | number;
  /** Raw DraftCommitTxRequest JSON (or already-normalised request). */
  readonly request: unknown;
  readonly wallet?: CommitWalletContext;
  readonly includeMetadata?: boolean;
  /** Reject > maxTxSize / maxValueSize early (handler uses dry-run increment; approximate size check). */
  readonly enforceMaxTxSize?: boolean;
}

function requiredSignerHashes(
  body: TxBody,
  resolutionMap: Map<string, UTxO>,
): Set<string> {
  const required = new Set<string>();
  const addAddressCred = (address: Address): void => {
    if (address.type === "byron") return;
    if (address.paymentCreds.type === CredentialType.KeyHash) {
      required.add(address.paymentCreds.hash.toString().toLowerCase());
    }
  };
  for (const input of body.inputs) {
    const resolved = resolutionMap.get(utxoKey(input));
    if (resolved !== undefined) addAddressCred(resolved.resolved.address);
  }
  for (const coll of body.collateralInputs ?? []) {
    const resolved = resolutionMap.get(utxoKey(coll));
    if (resolved !== undefined) addAddressCred(resolved.resolved.address);
  }
  for (const signer of body.requiredSigners ?? []) {
    required.add(signer.toString().toLowerCase());
  }
  if (body.withdrawals !== undefined) {
    for (const entry of body.withdrawals.map) {
      const reward = entry.rewardAccount as unknown as {
        network?: unknown;
        credentials?: { type?: CredentialType; hash?: { toString(): string } };
      };
      if (reward.network === undefined) continue;
      const cred = reward.credentials;
      if (cred !== undefined && cred.type === CredentialType.KeyHash && cred.hash !== undefined) {
        required.add(cred.hash.toString().toLowerCase());
      }
    }
  }
  return required;
}

/**
 * Select wallet signing keys whose pubkey hash is required by the final tx body and add
 * missing VKey witnesses (blueprint witnesses preserved; duplicate vkeys skipped).
 */
export function signCommitDraftWithSelection(
  tx: Tx,
  resolutionMap: Map<string, UTxO>,
  signingKeys: readonly (Uint8Array | string)[] | undefined,
): { selectedSignerHashes: string[]; addedWitnesses: number; txWithWitnesses: Tx } {
  if (signingKeys === undefined || signingKeys.length === 0) {
    return { selectedSignerHashes: [], addedWitnesses: 0, txWithWitnesses: tx };
  }
  const required = requiredSignerHashes(tx.body, resolutionMap);
  const existingVkeys = new Set(
    (tx.witnesses.vkeyWitnesses ?? []).map((w) => w.vkey.hash.toString().toLowerCase()),
  );
  const witnesses = cloneWitnessSet(tx.witnesses);
  const selected: string[] = [];
  let added = 0;
  for (const key of signingKeys) {
    const keyBytes = typeof key === "string" ? hexToBytes(key, "signingKey") : new Uint8Array(key);
    if (keyBytes.length !== 32 && keyBytes.length !== 64) {
      throw new CommitDraftError(
        `signingKey must be 32 or 64 bytes (got ${keyBytes.length})`,
      );
    }
    // Pubkey from an Ed25519 scalar seed; signing extended keys signs directly.
    const pubKey =
      keyBytes.length === 32
        ? derivePubkey(keyBytes)
        : signEd25519_sync(tx.body.hash.toBuffer(), keyBytes).pubKey;
    const vkeyHash = bytesToHex(blake2b_224(pubKey));
    if (!required.has(vkeyHash)) continue;
    if (existingVkeys.has(vkeyHash)) continue;
    const sig = signEd25519_sync(tx.body.hash.toBuffer(), keyBytes);
    witnesses.addVKeyWitness(
      new VKeyWitness({
        vkey: new Hash32(pubKey),
        signature: new Signature(sig.signature),
      }),
    );
    existingVkeys.add(vkeyHash);
    selected.push(vkeyHash);
    added += 1;
  }
  const txWithWitnesses =
    added === 0
      ? tx
      : new Tx({
          body: tx.body,
          witnesses,
          isScriptValid: tx.isScriptValid,
          auxiliaryData: tx.auxiliaryData,
        });
  return { selectedSignerHashes: selected, addedWitnesses: added, txWithWitnesses };
}

function derivePubkey(privateKey: Uint8Array): Uint8Array {
  // `signEd25519_sync` returns pubKey for both 32-byte seeds and 64-byte extended keys.
  const result = signEd25519_sync(new Uint8Array(32), privateKey);
  return result.pubKey;
}

function sumWalletUnits(utxos: readonly UTxO[]): Map<string, bigint> {
  const units = new Map<string, bigint>();
  for (const entry of utxos) addUnitsInto(units, valueUnits(entry.resolved.value), 1n);
  return units;
}

function executeScriptFee(protocolParams: ProtocolParameters, redeemers: readonly {
  readonly execUnits?: { readonly mem: bigint | number; readonly cpu: bigint | number };
}[] | undefined): bigint {
  if (redeemers === undefined || redeemers.length === 0) return 0n;
  const prices = protocolParams.executionUnitPrices;
  if (!Array.isArray(prices)) return 0n;
  let mem = 0n;
  let steps = 0n;
  for (const rdmr of redeemers) {
    const eu = rdmr.execUnits;
    if (eu === undefined) continue;
    mem += BigInt(eu.mem);
    steps += BigInt(eu.cpu);
  }
  return rationalFee(mem, prices[0]) + rationalFee(steps, prices[1]);
}

function rationalFee(units: bigint, price: { num?: bigint | number; den?: bigint | number; toString?: () => string } | undefined): bigint {
  if (price === undefined) return 0n;
  let num: bigint;
  let den: bigint;
  if (typeof price === "object" && price !== null && price.num !== undefined && price.den !== undefined) {
    num = BigInt(price.num);
    den = BigInt(price.den);
  } else {
    const text = String(price);
    const m = /^(\d+)\s*\/\s*(\d+)$/.exec(text);
    if (m !== null) {
      num = BigInt(m[1]!);
      den = BigInt(m[2]!);
    } else if (/^\d+$/.test(text)) {
      num = BigInt(text);
      den = 1n;
    } else {
      return 0n;
    }
  }
  if (den === 0n || num === 0n) return 0n;
  const product = units * num;
  return (product + den - 1n) / den; // ceil
}

function buildBodyWith(
  original: Tx,
  overrides: {
    inputs?: UTxO[];
    outputs?: TxOut[];
    fee?: bigint;
  },
): Tx {
  const body = original.body;
  const bodyInputs = overrides.inputs ?? (body.inputs as UTxO[]);
  const fields = blueprintBodyFields(
    body,
    overrides.outputs ?? body.outputs,
    body.ttl ?? 0n,
    body.auxDataHash,
  );
  // Body inputs must be a nonempty sorted set (Cardano set encoding).
  const sortedInputs = sortUtxoEntries([...bodyInputs]);
  const nextFields = Object.assign({}, fields, {
    inputs: sortedInputs as [UTxO, ...UTxO[]],
    outputs: overrides.outputs ?? body.outputs,
    fee: overrides.fee ?? body.fee,
    ...(body.ttl === undefined ? {} : { ttl: body.ttl }),
  });
  // `Object.assign` overwrites ttl with undefined-free result; strip undefined ttl if absent.
  if (body.ttl === undefined) delete (nextFields as unknown as Record<string, unknown>)["ttl"];
  return new Tx({
    body: new TxBody(nextFields as typeof fields),
    witnesses: cloneWitnessSet(original.witnesses),
    isScriptValid: original.isScriptValid,
    auxiliaryData: original.auxiliaryData,
  });
}

/**
 * Balance fee using node wallet UTxOs (Haskell `balanceDraft` -> `coverFee`) and sign only
 * the wallet signers required by the resulting tx. If fee is zero and no wallet UTxOs are
 * supplied the partial deposit tx is returned unchanged (zero-fee fixture behaviour).
 */
export function balanceCommitFeeWithWallet(args: {
  draft: DepositDraftTx;
  protocolParams: ProtocolParameters;
  lookupUTxO: readonly UTxO[];
  wallet?: CommitWalletContext;
}): {
  tx: Tx;
  walletChange: TxOut | undefined;
  walletInputKeys: string[];
  fee: bigint;
  selectedSignerHashes: string[];
  addedWitnesses: number;
} {
  const { draft, protocolParams, wallet } = args;
  const builder = new TxBuilder(toTxBuilderProtocolParams(protocolParams));
  const baseResolution = new Map<string, UTxO>();
  for (const entry of args.lookupUTxO) baseResolution.set(utxoKey(entry), entry);
  for (const entry of draft.committedUtxo) {
    const key = utxoKey(entry);
    if (!baseResolution.has(key)) baseResolution.set(key, entry);
  }
  const walletUtxos = wallet?.utxos ?? [];
  for (const entry of walletUtxos) {
    const key = utxoKey(entry);
    if (!baseResolution.has(key)) baseResolution.set(key, entry);
  }

  const partialFee = draft.tx.body.fee;
  const provisionalInputs = [...(draft.tx.body.inputs as UTxO[])];
  const walletCandidates = sortUtxoEntries([...walletUtxos]).filter(
    (entry) => !provisionalInputs.some((inp) => utxoKey(inp) === utxoKey(entry)),
  );
  const walletChangeAddr =
    wallet?.changeAddress === undefined
      ? undefined
      : typeof wallet.changeAddress === "string"
        ? Address.fromString(wallet.changeAddress)
        : wallet.changeAddress;

  // Base min fee (with existing redeemers) on a provisional tx (no wallet fuel yet).
  const scriptFee = executeScriptFee(
    protocolParams,
    (draft.tx.witnesses.redeemers ?? []) as unknown as { execUnits?: { mem: bigint | number; cpu: bigint | number } }[],
  );
  const minFeeOnDraft = builder.calcMinFee(draft.tx) + scriptFee;
  const requestedFee = wallet?.fee !== undefined && wallet.fee > minFeeOnDraft ? wallet.fee : minFeeOnDraft;
  const targetFee = requestedFee > partialFee ? requestedFee : partialFee;

  if (targetFee === 0n) {
    const signed = signCommitDraftWithSelection(
      draft.tx,
      baseResolution,
      wallet?.signingKeys,
    );
    return {
      tx: signed.txWithWitnesses,
      walletChange: undefined,
      walletInputKeys: [],
      fee: 0n,
      selectedSignerHashes: signed.selectedSignerHashes,
      addedWitnesses: signed.addedWitnesses,
    };
  }

  if (walletChangeAddr === undefined) {
    throw new CommitDraftError("wallet.changeAddress is required when fee is non-zero");
  }
  if (walletCandidates.length === 0) {
    throw new NotEnoughFuelError(targetFee, 0n);
  }

  // Select fuel UTxOs until fee + min change output can be satisfied. Multi-asset fuel
  // value is returned entirely in the wallet change output (Haskell coverFee change).
  let selectedFuel: UTxO[] = [];
  let totalUnits = new Map<string, bigint>();
  let finalFee = targetFee;
  let finalChange: TxOut | undefined;
  let finalInputs: UTxO[] = provisionalInputs;
  let finalOutputs: TxOut[] = [...draft.tx.body.outputs];

  for (let i = 0; i < walletCandidates.length; i += 1) {
    selectedFuel.push(walletCandidates[i]!);
    totalUnits = sumWalletUnits(selectedFuel);
    const fuelUnits = new Map(totalUnits);
    addUnitsInto(fuelUnits, new Map([["lovelace", targetFee]]), -1n);
    const changeUnits = capNegativeUnits(fuelUnits);
    const totalLovelace = totalUnits.get("lovelace") ?? 0n;
    if (totalLovelace < targetFee) continue; // need more fuel
    const candidateChangeValue = unitsToValue(changeUnits);
    // Iterate fee/change size dependency (fee digits + change output amount digits).
    let feeGuess = targetFee;
    for (let round = 0; round < 4; round += 1) {
      const changeOutput =
        candidateChangeValue.lovelaces === 0n && candidateChangeValue.map.length <= 1
          ? undefined
          : new TxOut({ address: walletChangeAddr, value: candidateChangeValue });
      const outputsWithChange =
        changeOutput === undefined ? [...draft.tx.body.outputs] : [...draft.tx.body.outputs, changeOutput];
      const inputsWithFuel = [...provisionalInputs, ...selectedFuel];
      const provisional = buildBodyWith(draft.tx, {
        inputs: inputsWithFuel,
        outputs: outputsWithChange,
        fee: feeGuess,
      });
      const computedMin = builder.calcMinFee(provisional) + scriptFee;
      const calc = wallet?.fee !== undefined && wallet.fee > computedMin ? wallet.fee : computedMin;
      const nextFee = calc > partialFee ? calc : partialFee;
      const nextFuelUnits = new Map(totalUnits);
      addUnitsInto(nextFuelUnits, new Map([["lovelace", nextFee]]), -1n);
      const nextChangeUnits = capNegativeUnits(nextFuelUnits);
      const nextChangeValue = unitsToValue(nextChangeUnits);
      if (nextFee === feeGuess) {
        finalFee = nextFee;
        finalChange = changeOutput;
        finalInputs = inputsWithFuel;
        finalOutputs = outputsWithChange;
        break;
      }
      feeGuess = nextFee;
      // check change lovelace enough to remain valid output; advance to round variable
      const probeOut = new TxOut({ address: walletChangeAddr, value: nextChangeValue });
      if (nextChangeValue.lovelaces > 0n) {
        const minChangeLov = minimumLovelaceForOutput(probeOut, BigInt(protocolParams.utxoCostPerByte));
        if (nextChangeValue.lovelaces < minChangeLov) {
          // will need more fuel; break to outer selection on next iteration
          feeGuess = nextFee;
        }
      }
      if (round === 3) {
        finalFee = nextFee;
        finalChange = changeOutput;
        finalInputs = inputsWithFuel;
        finalOutputs = outputsWithChange;
      }
    }
    if (finalFee === targetFee || finalFee > 0n) {
      const fuelLov = totalUnits.get("lovelace") ?? 0n;
      if (fuelLov >= finalFee) {
        // Verify change output min-UTxO if a change output is present and non-zero.
        if (finalChange !== undefined && finalChange.value.lovelaces > 0n) {
          const minChange = minimumLovelaceForOutput(
            new TxOut({ address: walletChangeAddr, value: finalChange.value }),
            BigInt(protocolParams.utxoCostPerByte),
          );
          if (finalChange.value.lovelaces < minChange) continue; // need more wallet UTxOs
        }
        break;
      }
    }
  }

  if (finalFee === 0n || finalInputs === provisionalInputs) {
    throw new NotEnoughFuelError(targetFee, totalUnits.get("lovelace") ?? 0n);
  }

  const balancedTx = buildBodyWith(draft.tx, {
    inputs: finalInputs,
    outputs: finalOutputs,
    fee: finalFee,
  });
  const signed = signCommitDraftWithSelection(balancedTx, baseResolution, wallet?.signingKeys);

  return {
    tx: signed.txWithWitnesses,
    walletChange: finalChange,
    walletInputKeys: selectedFuel.map((entry) => utxoKey(entry)),
    fee: finalFee,
    selectedSignerHashes: signed.selectedSignerHashes,
    addedWitnesses: signed.addedWitnesses,
  };
}

/** Build a /commit draft tx end-to-end and its API Transaction envelope. */
export function buildCommitDraft(args: BuildCommitDraftArgs): CommitDraftTx {
  const request = parseCommitRequestJson(args.request);
  const lookupUTxO = request.kind === "simple" ? request.utxoToCommit : request.lookupUTxO;

  rejectByronAddresses(lookupUTxO);
  rejectLowDeposits(lookupUTxO, args.protocolParams);

  let blueprintTx: Tx;
  let blueprintChangeAddress: Address | null;
  if (request.kind === "simple") {
    blueprintTx = mkSimpleBlueprintTx(request.utxoToCommit);
    blueprintChangeAddress = null;
  } else {
    blueprintTx = request.blueprintTx;
    blueprintChangeAddress = request.changeAddress;
  }

  const draft = draftDepositTx({
    network: args.network,
    protocolParams: args.protocolParams,
    headId: args.headId,
    blueprintTx,
    lookupUTxO,
    upperSlot: args.upperSlot,
    deadline: args.deadline,
    changeAddress: blueprintChangeAddress,
    includeMetadata: args.includeMetadata,
  });

  // `rejectUnobservableDeposit`: the deposit output must carry exactly the deposited
  // lovelace. If the inline datum raises the output's min-UTxO above what was deposited,
  // wallet balancing would top it up and the node would no longer observe it.
  const depositedLovelace = draft.depositValue.lovelaces;
  const depositMinLovelace = minimumLovelaceForOutput(
    draft.depositOutput,
    BigInt(args.protocolParams.utxoCostPerByte),
  );
  if (depositedLovelace < depositMinLovelace) {
    throw new DepositTooLowError({
      providedValue: depositedLovelace,
      minimumValue: depositMinLovelace,
      source: "deposit_output",
    });
  }

  const balanced = balanceCommitFeeWithWallet({
    draft,
    protocolParams: args.protocolParams,
    lookupUTxO,
    wallet: args.wallet,
  });

  if (
    args.enforceMaxTxSize === true &&
    BigInt(balanced.tx.toCborBytes().length) > BigInt(args.protocolParams.maxTxSize)
  ) {
    throw new DepositTooLargeError({
      estimatedTxSize: BigInt(balanced.tx.toCborBytes().length),
      maximumTxSize: BigInt(args.protocolParams.maxTxSize),
      estimatedValueSize: 0n,
      maximumValueSize: BigInt(args.protocolParams.maxValueSize),
    });
  }

  const tx = balanced.tx;
  const bodyBytes = new Uint8Array(tx.body.toCborBytes());
  const txBytes = new Uint8Array(tx.toCborBytes());
  const txIdHex = tx.body.hash.toString().toLowerCase();
  const redeemers = tx.witnesses.redeemers ?? [];
  const exUnits = redeemers.map((rdmr) => ({
    tag: Number(rdmr.tag),
    index: rdmr.index,
    mem: BigInt(rdmr.execUnits.mem),
    steps: BigInt(rdmr.execUnits.cpu),
  }));
  const totalExUnitsMem = exUnits.reduce((sum, e) => sum + e.mem, 0n);
  const totalExUnitsSteps = exUnits.reduce((sum, e) => sum + e.steps, 0n);
  const response = {
    type: CONWAY_TX_ENVELOPE_TYPE,
    description: "",
    cborHex: bytesToHex(txBytes),
    txId: txIdHex,
  };

  const depositOutput = tx.body.outputs[0];
  if (depositOutput === undefined) {
    throw new FailedToConstructDepositTxError("Drafted deposit transaction has no deposit output");
  }

  console.log(
    `event=commit_draft_build kind=${request.kind} txid=${txIdHex} blueprint=${draft.blueprintTxIdHex} ` +
      `commits=${draft.committed.length} outputs=${tx.body.outputs.length} inputs=${tx.body.inputs.length} ` +
      `tx_bytes=${txBytes.length} body_bytes=${bodyBytes.length} fee=${balanced.fee.toString()} ` +
      `deposit_lovelace=${draft.depositValue.lovelaces.toString()} ex_units_mem=${totalExUnitsMem.toString()} ` +
      `ex_units_steps=${totalExUnitsSteps.toString()} signers=${balanced.selectedSignerHashes.length} ok=true`,
  );

  return {
    tx,
    txBytes,
    txSize: txBytes.length,
    bodyBytes,
    bodySize: bodyBytes.length,
    txIdHex,
    fee: balanced.fee,
    requestKind: request.kind,
    blueprintTxIdHex: draft.blueprintTxIdHex,
    blueprintInputKeys: draft.blueprintInputKeys,
    blueprintOutputs: draft.blueprintOutputs,
    committed: draft.committed,
    depositOutput,
    depositOutputIndex: 0,
    depositAddress: draft.depositAddress,
    depositValue: draft.depositValue,
    depositDatum: draft.depositDatum,
    depositDatumCbor: draft.depositDatumCbor,
    blueprintChange: draft.depositChange,
    walletChange: balanced.walletChange,
    walletChangeLovelaces: balanced.walletChange?.value.lovelaces ?? 0n,
    walletInputKeys: balanced.walletInputKeys,
    selectedSignerHashes: balanced.selectedSignerHashes,
    addedWitnesses: balanced.addedWitnesses,
    deadline: draft.deadline,
    upperSlot: draft.upperSlot,
    exUnits,
    totalExUnitsMem,
    totalExUnitsSteps,
    response,
  };
}
