/**
 * Hydra API ClientInput parsing / encoding (slice 35).
 *
 * Ports `hydra-node/src/Hydra/API/ClientInput.hs`,
 * `Hydra.API.WireFormat` and the snapshot admission checks from
 * `hydra-tx/src/Hydra/Tx/Snapshot/Admission.hs` at pin 3432926.
 *
 * - JSON is the default wire format (`genericToJSON defaultOptions`): a flat
 *   object with `tag` plus constructor fields.
 * - CBOR (`?encoding=cbor`) is `genericToCBOR`: a text constructor tag
 *   followed by fields in declaration order, nested ADTs flattened.
 * - `parseClientInput` / `admitSnapshot` validate live SideLoadSnapshot inputs
 *   before they are logged or queued: capacity, pending-action shape and
 *   output representability. The AdmissionError text matches the Haskell
 *   `Show` used in the `InvalidInput` reason.
 */
import { bytesToHex, type Party } from "../crypto/hydraKeys.ts";
import type { ClientInput } from "../headLogic/types.ts";
import {
  decodeConfirmedSnapshot,
  decodeSnapshotUTxO,
  writeConfirmedSnapshot,
  writeSnapshotUTxO,
  buildSnapshotAccumulators,
  type ConfirmedSnapshot,
  type Snapshot,
  type SnapshotUTxO,
} from "../wire/snapshot.ts";
import {
  decodeTx,
  decodeTxId,
  writeTx,
  writeTxId,
  type HeadId,
  type HeadParameters as WireHeadParameters,
  type Tx,
  type TxId,
} from "../wire/headTypes.ts";
import {
  CborWriter,
  encodeWith,
  readTagText,
  decodeSingleFromBytes,
  decodeTokenList,
  type TokenCursor,
} from "../wire/encoding.ts";
import {
  ApiEncodingError,
  apiConfirmedSnapshotJson,
  apiTransactionEnvelopeJson,
  apiUtxoJson,
  decodeApiUtxoJson,
  decodeConfirmedSnapshotJson,
  decodeJsonBytes,
  decodeTxJsonBody,
  type ApiEncoding,
  type ApiJson,
} from "./encoding.ts";
import { maxAccumulatorSize, buildFromUTxO } from "../accumulator/accumulator.ts";

// ---------------------------------------------------------------------------
// Errors and admission failures
// ---------------------------------------------------------------------------

export type SnapshotAdmissionError =
  | { readonly kind: "SnapshotCapacityExceeded"; readonly utxoCount: number; readonly maxAllowed: number }
  | { readonly kind: "UnsupportedSnapshotOutputs" }
  | { readonly kind: "InconsistentPendingAction" };

export class ClientInputAdmissionError extends Error {
  readonly failure: SnapshotAdmissionError;

  constructor(failure: SnapshotAdmissionError) {
    super(admissionErrorText(failure));
    this.name = "ClientInputAdmissionError";
    this.failure = failure;
  }
}

/** `admissionError` from WSServer.hs (the InvalidInput reason text). */
export function admissionErrorText(failure: SnapshotAdmissionError): string {
  switch (failure.kind) {
    case "SnapshotCapacityExceeded":
      // Haskell derived Show of SideLoadUTxOSetTooLarge record.
      return `SideLoadUTxOSetTooLarge {utxoCount = ${failure.utxoCount}, maxAllowed = ${failure.maxAllowed}}`;
    case "UnsupportedSnapshotOutputs":
      return "Snapshot contains an output that cannot be represented on chain";
    case "InconsistentPendingAction":
      return "Snapshot must carry either a paired commit and deposit id, a decommit, or neither";
  }
}

// ---------------------------------------------------------------------------
// Snapshot admission (Hydra.Tx.Snapshot.Admission.admitSnapshot)
// ---------------------------------------------------------------------------

function outputCount(utxos: SnapshotUTxO): number {
  return utxos.length;
}

function hasUnrepresentableOutput(utxos: SnapshotUTxO): boolean {
  for (const entry of utxos) {
    if (entry.resolved.address.type === "byron") return true;
  }
  return false;
}

/**
 * `admitSnapshot`: count combined UTxO sets, validate the pending-action
 * shape, and reject unrepresentable outputs before the command is queued.
 * The accumulator caches are rebuilt from the admitted UTxO sets.
 */
export function admitSnapshot(snapshot: Snapshot): Snapshot {
  const utxo = snapshot.utxo;
  const utxoToCommit = snapshot.utxoToCommit;
  const depositTxId = snapshot.depositTxId;
  const utxoToDecommit = snapshot.utxoToDecommit;

  // `combinedUTxO utxo Nothing utxoToDecommit` and `combinedUTxO utxo utxoToCommit Nothing`
  const decommitCount = outputCount(utxo) + (utxoToDecommit === null ? 0 : outputCount(utxoToDecommit));
  const commitCount = outputCount(utxo) + (utxoToCommit === null ? 0 : outputCount(utxoToCommit));
  for (const count of [decommitCount, commitCount]) {
    if (count > maxAccumulatorSize) {
      throw new ClientInputAdmissionError({
        kind: "SnapshotCapacityExceeded",
        utxoCount: count,
        maxAllowed: maxAccumulatorSize,
      });
    }
  }

  const hasCommit = utxoToCommit !== null;
  const hasDeposit = depositTxId !== null;
  const hasDecommit = utxoToDecommit !== null;
  const validPending =
    (!hasCommit && !hasDeposit && !hasDecommit) ||
    (hasCommit && hasDeposit && !hasDecommit) ||
    (!hasCommit && !hasDeposit && hasDecommit);
  if (!validPending) {
    throw new ClientInputAdmissionError({ kind: "InconsistentPendingAction" });
  }

  // Pending sets are signed separately; any unrepresentable output rejects.
  if (hasUnrepresentableOutput(utxo)) {
    throw new ClientInputAdmissionError({ kind: "UnsupportedSnapshotOutputs" });
  }
  if (utxoToCommit !== null && hasUnrepresentableOutput(utxoToCommit)) {
    throw new ClientInputAdmissionError({ kind: "UnsupportedSnapshotOutputs" });
  }
  if (utxoToDecommit !== null && hasUnrepresentableOutput(utxoToDecommit)) {
    throw new ClientInputAdmissionError({ kind: "UnsupportedSnapshotOutputs" });
  }

  // Rebuild accumulators (capacity already checked above) with the same rule
  // as Hydra constructor: accumulator includes pending decommit, applied
  // includes pending commit; a PendingDecommit has applied = build(utxo).
  const { accumulator, appliedAccumulator } = buildSnapshotAccumulators(
    utxo,
    utxoToCommit,
    utxoToDecommit,
  );
  return { ...snapshot, accumulator, appliedAccumulator };
}

/** `parseClientInput`: only live ConfirmedSnapshot SideLoadSnapshot inputs are admitted. */
export function parseClientInput(input: ClientInput): ClientInput {
  if (input.kind !== "SideLoadSnapshot") return input;
  if (input.snapshot.kind === "InitialSnapshot") return input;
  const admitted = admitSnapshot(input.snapshot.snapshot);
  return {
    kind: "SideLoadSnapshot",
    snapshot: { kind: "ConfirmedSnapshot", snapshot: admitted, signatures: input.snapshot.signatures },
  };
}

/** `validateClientInputWith cardanoSnapshotLimits`: physical capacity only. */
export function validateClientInput(input: ClientInput): ClientInput {
  if (input.kind !== "SideLoadSnapshot" || input.snapshot.kind === "InitialSnapshot") return input;
  const snap = input.snapshot.snapshot;
  // Mirror the capacity rule from admitSnapshot; keep the input otherwise.
  const combinedCount =
    snap.utxo.length +
    Math.max(
      snap.utxoToCommit === null ? 0 : snap.utxoToCommit.length,
      snap.utxoToDecommit === null ? 0 : snap.utxoToDecommit.length,
    );
  if (combinedCount > maxAccumulatorSize) {
    throw new ClientInputAdmissionError({
      kind: "SnapshotCapacityExceeded",
      utxoCount: combinedCount,
      maxAllowed: maxAccumulatorSize,
    });
  }
  return input;
}

// ---------------------------------------------------------------------------
// JSON codec
// ---------------------------------------------------------------------------

function requireRecord(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new ApiEncodingError(`${label}: expected JSON object`);
  }
  return value as Record<string, unknown>;
}

function requireString(value: unknown, label: string): string {
  if (typeof value !== "string") throw new ApiEncodingError(`${label}: expected string`);
  return value;
}

function requireTag(obj: Record<string, unknown>, label: string): string {
  return requireString(obj["tag"], `${label}.tag`);
}

function parseHexBytesStrict(value: unknown, label: string, expectedLength?: number): Uint8Array {
  const text = requireString(value, label);
  if (!/^[0-9a-fA-F]*$/.test(text) || text.length % 2 !== 0) {
    throw new ApiEncodingError(`${label}: invalid base16 string`);
  }
  const bytes = new Uint8Array(Buffer.from(text, "hex"));
  if (expectedLength !== undefined && bytes.length !== expectedLength) {
    throw new ApiEncodingError(
      `${label}: expected ${expectedLength} byte(s), got ${bytes.length}`,
    );
  }
  return bytes;
}

function normalizeZeroLovelace(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(normalizeZeroLovelace);
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(obj)) {
      if (key === "lovelace" && (item === 0 || item === 0n)) continue;
      out[key] = normalizeZeroLovelace(item);
    }
    return out;
  }
  return value;
}

/** Internal ClientInput -> api.yaml ClientInput JSON. */
export function clientInputToApiJson(input: ClientInput): ApiJson {
  return normalizeZeroLovelace(clientInputObjectJson(input)) as ApiJson;
}

function clientInputObjectJson(input: ClientInput): ApiJson {
  switch (input.kind) {
    case "Init":
      return { tag: "Init" };
    case "NewTx":
      return { tag: "NewTx", transaction: apiTransactionEnvelopeJson(input.transaction) };
    case "Recover":
      return { tag: "Recover", recoverTxId: bytesToHex(input.recoverTxId) };
    case "Decommit":
      return { tag: "Decommit", decommitTx: apiTransactionEnvelopeJson(input.decommitTx) };
    case "Close":
      return { tag: "Close" };
    case "SafeClose":
      return { tag: "SafeClose" };
    case "Contest":
      return { tag: "Contest" };
    case "Fanout":
      return { tag: "Fanout" };
    case "PartialFanout":
      return { tag: "PartialFanout", utxoToFanout: apiUtxoJson(input.utxoToFanout) };
    case "SideLoadSnapshot":
      return { tag: "SideLoadSnapshot", snapshot: apiConfirmedSnapshotJson(input.snapshot) };
    default: {
      const exhaustive: never = input;
      throw new ApiEncodingError(`ClientInput: unknown kind ${String(exhaustive)}`);
    }
  }
}

/** Decode an API ClientInput JSON value (strict field validation). */
export function decodeClientInputJson(raw: unknown, label = "ClientInput"): ClientInput {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new ApiEncodingError(`${label}: expected JSON object`);
  }
  const obj = raw as Record<string, unknown>;
  const tag = requireTag(obj, label);
  switch (tag) {
    case "Init":
      return { kind: "Init" };
    case "Close":
      return { kind: "Close" };
    case "SafeClose":
      return { kind: "SafeClose" };
    case "Contest":
      return { kind: "Contest" };
    case "Fanout":
      return { kind: "Fanout" };
    case "NewTx": {
      if (obj["transaction"] === undefined) {
        throw new ApiEncodingError(`${label}: NewTx.transaction is required`);
      }
      return { kind: "NewTx", transaction: decodeTxJsonEnvelope(obj["transaction"], `${label}.transaction`) };
    }
    case "Decommit": {
      if (obj["decommitTx"] === undefined) {
        throw new ApiEncodingError(`${label}: Decommit.decommitTx is required`);
      }
      return {
        kind: "Decommit",
        decommitTx: decodeTxJsonEnvelope(obj["decommitTx"], `${label}.decommitTx`),
      };
    }
    case "Recover": {
      const txId = parseHexBytesStrict(obj["recoverTxId"], `${label}.recoverTxId`, 32);
      return { kind: "Recover", recoverTxId: txId };
    }
    case "PartialFanout": {
      if (obj["utxoToFanout"] === undefined) {
        throw new ApiEncodingError(`${label}: PartialFanout.utxoToFanout is required`);
      }
      return {
        kind: "PartialFanout",
        utxoToFanout: decodeApiUtxoJson(obj["utxoToFanout"], `${label}.utxoToFanout`),
      };
    }
    case "SideLoadSnapshot": {
      if (obj["snapshot"] === undefined) {
        throw new ApiEncodingError(`${label}: SideLoadSnapshot.snapshot is required`);
      }
      const snapshotRaw = normalizeConfirmedSnapshotTag(
        obj["snapshot"],
        `${label}.snapshot`,
      );
      return {
        kind: "SideLoadSnapshot",
        snapshot: decodeConfirmedSnapshotJson(snapshotRaw),
      };
    }
    default:
      throw new ApiEncodingError(`${label}: unknown tag "${tag}"`);
  }
}

/**
 * api.yaml allows `ConfirmedSnapshot` objects without an explicit `tag`
 * (the Haskell golden files omit it); normalise before strict decoding.
 */
function normalizeConfirmedSnapshotTag(raw: unknown, label: string): unknown {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return raw;
  const obj = raw as Record<string, unknown>;
  if (obj["tag"] !== undefined) return raw;
  if (obj["snapshot"] !== undefined && obj["signatures"] !== undefined) {
    return { ...obj, tag: "ConfirmedSnapshot" };
  }
  return raw;
}

function decodeTxJsonEnvelope(raw: unknown, label: string): Tx {
  return decodeTxJsonBody(raw, label);
}

// ---------------------------------------------------------------------------
// CBOR codec
// ---------------------------------------------------------------------------

function writeClientInputCbor(w: CborWriter, input: ClientInput): void {
  switch (input.kind) {
    case "Init":
      w.text("Init");
      return;
    case "NewTx":
      w.text("NewTx");
      writeTx(w, input.transaction);
      return;
    case "Recover":
      w.text("Recover");
      writeTxId(w, input.recoverTxId);
      return;
    case "Decommit":
      w.text("Decommit");
      writeTx(w, input.decommitTx);
      return;
    case "Close":
      w.text("Close");
      return;
    case "SafeClose":
      w.text("SafeClose");
      return;
    case "Contest":
      w.text("Contest");
      return;
    case "Fanout":
      w.text("Fanout");
      return;
    case "PartialFanout":
      w.text("PartialFanout");
      writeSnapshotUTxO(w, input.utxoToFanout);
      return;
    case "SideLoadSnapshot":
      w.text("SideLoadSnapshot");
      writeConfirmedSnapshot(w, input.snapshot);
      return;
    default: {
      const exhaustive: never = input;
      throw new ApiEncodingError(`ClientInput CBOR: unknown kind ${String(exhaustive)}`);
    }
  }
}

/** Encode ClientInput as flat generic-tagged CBOR. */
export function encodeClientInputCbor(input: ClientInput): Uint8Array {
  return encodeWith((w) => writeClientInputCbor(w, input));
}

function decodeClientInputCursor(cursor: TokenCursor, context = "ClientInput"): ClientInput {
  const tag = readTagText(cursor, `${context}.tag`);
  switch (tag) {
    case "Init":
      return { kind: "Init" };
    case "NewTx":
      return { kind: "NewTx", transaction: decodeTx(cursor, `${context}.transaction`) };
    case "Recover":
      return { kind: "Recover", recoverTxId: decodeTxId(cursor, `${context}.recoverTxId`) };
    case "Decommit":
      return { kind: "Decommit", decommitTx: decodeTx(cursor, `${context}.decommitTx`) };
    case "Close":
      return { kind: "Close" };
    case "SafeClose":
      return { kind: "SafeClose" };
    case "Contest":
      return { kind: "Contest" };
    case "Fanout":
      return { kind: "Fanout" };
    case "PartialFanout":
      return {
        kind: "PartialFanout",
        utxoToFanout: decodeSnapshotUTxO(cursor, `${context}.utxoToFanout`),
      };
    case "SideLoadSnapshot":
      return {
        kind: "SideLoadSnapshot",
        snapshot: decodeConfirmedSnapshot(cursor),
      };
    default:
      throw new ApiEncodingError(`${context}: unknown ClientInput tag "${tag}"`);
  }
}

/** Decode one standalone ClientInput CBOR value; rejects trailing tokens. */
export function decodeClientInputCbor(bytes: Uint8Array): ClientInput {
  try {
    return decodeSingleFromBytes(bytes, "ClientInput", (cursor) => decodeClientInputCursor(cursor));
  } catch (error) {
    if (error instanceof ApiEncodingError) throw error;
    const reason = error instanceof Error ? error.message : String(error);
    throw new ApiEncodingError(`ClientInput CBOR: ${reason}`);
  }
}

/** Decode the golden `ClientInput.cbor` sample list. */
export function decodeClientInputCborList(bytes: Uint8Array): ClientInput[] {
  return decodeTokenList(bytes, "ClientInput samples", (cursor) => decodeClientInputCursor(cursor));
}

/** Encode the golden `ClientInput.cbor` sample list. */
export function encodeClientInputCborList(samples: readonly ClientInput[]): Uint8Array {
  return encodeWith((w) => {
    w.beginIndefArray();
    for (const sample of samples) writeClientInputCbor(w, sample);
    w.endIndefArray();
  });
}

// ---------------------------------------------------------------------------
// Wire dispatch (WireFormat.hs)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Integer-preserving JSON parser (API Value quantities exceed 2^53)
// ---------------------------------------------------------------------------

/**
 * Parse API JSON preserving integer literals outside the double safe range as
 * BigInt (Aeson Scientific keeps them exact). Safe integers and fractional
 * numbers remain JS numbers; schema/object shapes are unchanged.
 */
export function parseJsonExact(text: string, label = "ClientInput"): unknown {
  let pos = 0;
  const n = text.length;
  const fail = (msg: string): never => {
    throw new ApiEncodingError(`${label}: invalid JSON: ${msg} at ${pos}`);
  };
  const skipWs = (): void => {
    while (pos < n) {
      const c = text.charCodeAt(pos)!;
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) pos += 1;
      else break;
    }
  };
  const parseString = (): string => {
    if (text[pos] !== '"') fail("expected string");
    const start = pos;
    pos += 1;
    while (pos < n) {
      const c = text[pos];
      if (c === "\\") {
        pos += 2;
        continue;
      }
      if (c === '"') {
        pos += 1;
        try {
          return JSON.parse(text.slice(start, pos)) as string;
        } catch (err) {
          fail(err instanceof Error ? err.message : "bad string");
        }
      }
      pos += 1;
    }
    return fail("unterminated string");
  };
  const parseNumber = (): number | bigint => {
    const start = pos;
    if (text[pos] === "-") pos += 1;
    while (pos < n && text.charCodeAt(pos)! >= 0x30 && text.charCodeAt(pos)! <= 0x39) pos += 1;
    let isInteger = true;
    if (text[pos] === ".") {
      isInteger = false;
      pos += 1;
      while (pos < n && text.charCodeAt(pos)! >= 0x30 && text.charCodeAt(pos)! <= 0x39) pos += 1;
    }
    if (text[pos] === "e" || text[pos] === "E") {
      isInteger = false;
      pos += 1;
      if (text[pos] === "+" || text[pos] === "-") pos += 1;
      while (pos < n && text.charCodeAt(pos)! >= 0x30 && text.charCodeAt(pos)! <= 0x39) pos += 1;
    }
    const raw = text.slice(start, pos);
    if (raw === "" || raw === "-") return fail("bad number");
    if (isInteger) {
      const big = BigInt(raw);
      const abs = big < 0n ? -big : big;
      if (abs > 9007199254740991n) return big;
      return Number(big);
    }
    const num = Number(raw);
    if (!Number.isFinite(num)) return fail("bad number");
    return num;
  };
  const parseValue = (): unknown => {
    skipWs();
    if (pos >= n) return fail("unexpected end");
    const c = text[pos];
    if (c === "{") {
      pos += 1;
      const obj: Record<string, unknown> = {};
      skipWs();
      if (text[pos] === "}") {
        pos += 1;
        return obj;
      }
      for (;;) {
        skipWs();
        const key = parseString();
        skipWs();
        if (text[pos] !== ":") fail("expected :");
        pos += 1;
        obj[key] = parseValue();
        skipWs();
        if (text[pos] === ",") {
          pos += 1;
          continue;
        }
        if (text[pos] === "}") {
          pos += 1;
          return obj;
        }
        return fail("expected , or }");
      }
    }
    if (c === "[") {
      pos += 1;
      const arr: unknown[] = [];
      skipWs();
      if (text[pos] === "]") {
        pos += 1;
        return arr;
      }
      for (;;) {
        arr.push(parseValue());
        skipWs();
        if (text[pos] === ",") {
          pos += 1;
          continue;
        }
        if (text[pos] === "]") {
          pos += 1;
          return arr;
        }
        return fail("expected , or ]");
      }
    }
    if (c === '"') return parseString();
    if (text.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    if (text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    return parseNumber();
  };
  const value = parseValue();
  skipWs();
  if (pos !== n) fail("trailing characters");
  return value;
}

/** Decode wire bytes according to the negotiated API encoding. */
export function decodeWireClientInput(encoding: ApiEncoding, bytes: Uint8Array): ClientInput {
  if (encoding === "cbor") {
    return decodeClientInputCbor(bytes);
  }
  const text = Buffer.from(bytes).toString("utf8");
  if (text.trim().length === 0) {
    throw new ApiEncodingError("ClientInput: empty JSON body");
  }
  const json = parseJsonExact(text);
  return decodeClientInputJson(json);
}

/** `describeWire`: readable received-input text for InvalidInput.input. */
export function describeWireInput(encoding: ApiEncoding, bytes: Uint8Array): string {
  if (encoding === "cbor") {
    return bytesToHex(bytes);
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

/** Decode + admission-check, returning `{ok, input}` or `{ok:false, reason}`. */
export type DecodedWireClientInput =
  | { readonly ok: true; readonly input: ClientInput }
  | { readonly ok: false; readonly reason: string };

export function decodeValidClientInput(
  encoding: ApiEncoding,
  bytes: Uint8Array,
): DecodedWireClientInput {
  let input: ClientInput;
  try {
    input = decodeWireClientInput(encoding, bytes);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    return { ok: false, reason };
  }
  try {
    return { ok: true, input: parseClientInput(input) };
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    return { ok: false, reason };
  }
}

// Keep imported types referenced for downstream consumers without changing shapes.
export type { ConfirmedSnapshot, HeadId, Party, WireHeadParameters };
