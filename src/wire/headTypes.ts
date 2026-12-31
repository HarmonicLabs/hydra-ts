/**
 * Hydra protocol head/snapshot primitive types and their CBOR codecs (slice 05).
 *
 * Upstream definitions at cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525:
 * - `hydra-tx/src/Hydra/Tx/HeadId/Types.hs`:
 *     `newtype HeadId = UnsafeHeadId ByteString` (`genericToCBOR` ->
 *     constructor tag `"UnsafeHeadId"` + CBOR bytes).
 * - `hydra-tx/src/Hydra/Tx/Party/Types.hs`: `newtype Party = Party { vkey }` with
 *     `genericToCBOR` -> `"Party"` + the raw 32-byte verification key bytes; JSON is
 *     handled by slice 04's `Party` class, reused here.
 * - `hydra-tx/src/Hydra/Tx/Snapshot.hs`:
 *     `newtype SnapshotNumber = UnsafeSnapshotNumber Natural`;
 *     `newtype SnapshotVersion = UnsafeSnapshotVersion Natural`;
 *     both `genericToCBOR` -> constructor tag + CBOR unsigned integer.
 * - `hydra-tx/src/Hydra/Tx/HeadParameters.hs`: record with fields in declaration
 *     order `contestationPeriod`, `depositPeriod`, `parties`; `genericToCBOR` ->
 *     `"HeadParameters"` + those three field encodings (parties is an indefinite
 *     array of flat `Party` tokens).
 * - `hydra-tx/src/Hydra/Tx/ContestationPeriod/Types.hs`:
 *     `newtype ContestationPeriod = UnsafeContestationPeriod Natural` ->
 *     `"UnsafeContestationPeriod"` + unsigned seconds.
 * - `hydra-tx/src/Hydra/Tx/DepositPeriod/Types.hs`:
 *     `newtype DepositPeriod = DepositPeriod NominalDiffTime`, and `Hydra.Prelude`
 *     encodes `NominalDiffTime` as `MkFixed` integer picoseconds -> tag
 *     `"DepositPeriod"` + signed integer ps.
 * - `hydra-tx/src/Hydra/Tx/Crypto/Signature.hs`:
 *     `newtype Signature a = HydraSignature (SigDSIGN Ed25519)` ->
 *     `"HydraSignature"` + 64 raw signature bytes.
 * - `hydra-tx/src/Hydra/Tx/Crypto/MultiSignature.hs`:
 *     `newtype MultiSignature a = HydraMultiSignature [Signature a]` ->
 *     `"HydraMultiSignature"` + indefinite array of flat signature tokens.
 * - `hydra-tx/src/Hydra/Tx/IsTx.hs`:
 *     `ToCBOR (Api.Tx era) = CBOR.encodeBytes . serialiseToCBOR` (a CBOR byte string
 *     wrapping the ledger transaction CBOR); `TxId` is a 32-byte raw hash encoded as
 *     CBOR bytes.
 *
 * SnapshotNumber/SnapshotVersion are modelled as `bigint` (Haskell `Natural` has no
 * 2^53 bound); encoding/decoding enforces the CBOR uint64 wire range.
 */
import { Cbor, CborText } from "@harmoniclabs/cbor";
import {
  bytesToHex,
  hexToBytes,
  Party,
} from "../crypto/hydraKeys";
import {
  CBOR_UINT64_MAX,
  CborWriter,
  WireIntegerOverflowError,
  WireShapeError,
  encodeTagged,
  encodeWith,
  readBytes,
  readInt64,
  readList,
  readTag,
  readUInt64,
  writeMaybe,
  writeTag,
  writeTagged,
  type TokenCursor,
} from "./encoding";

/** Hydra head identifier (`UnsafeHeadId ByteString`): variable raw bytes on the wire. */
export class HeadId {
  readonly bytes: Uint8Array;

  constructor(bytes: Uint8Array) {
    this.bytes = new Uint8Array(bytes);
  }

  static fromBytes(bytes: Uint8Array): HeadId {
    return new HeadId(bytes);
  }

  static fromHex(hex: string): HeadId {
    return new HeadId(hexToBytes(hex, "HeadId"));
  }

  toHex(): string {
    return bytesToHex(this.bytes);
  }

  equals(other: HeadId): boolean {
    if (this.bytes.length !== other.bytes.length) return false;
    for (let i = 0; i < this.bytes.length; i++) {
      if (this.bytes[i] !== other.bytes[i]) return false;
    }
    return true;
  }
}

/**
 * Snapshot number (`SnapshotNumber = UnsafeSnapshotNumber Natural`), represented as
 * a non-negative bigint on the wire (`uint64` range).
 */
export type SnapshotNumber = bigint;
/** Snapshot version (`SnapshotVersion = UnsafeSnapshotVersion Natural`), uint64. */
export type SnapshotVersion = bigint;

export function snapshotNumber(value: number | bigint): SnapshotNumber {
  return toWireNatural(value, "SnapshotNumber");
}

export function snapshotVersion(value: number | bigint): SnapshotVersion {
  return toWireNatural(value, "SnapshotVersion");
}

function toWireNatural(value: number | bigint, what: string): bigint {
  const n = typeof value === "number" ? BigInt(Math.trunc(value)) : value;
  if (typeof value === "number" && !Number.isInteger(value)) {
    throw new WireIntegerOverflowError(`${what}: non-integer ${value}`);
  }
  if (n < 0n) throw new WireIntegerOverflowError(`${what}: negative ${n.toString()}`);
  if (n > CBOR_UINT64_MAX) {
    throw new WireIntegerOverflowError(
      `${what}: ${n.toString()} exceeds CBOR uint64 max ${CBOR_UINT64_MAX.toString()}`,
    );
  }
  return n;
}

/** ContestationPeriod: positive/non-negative seconds (`UnsafeContestationPeriod Natural`). */
export type ContestationPeriod = bigint;

/** DepositPeriod: `NominalDiffTime` as integer picoseconds (`DepositPeriod` wrapper). */
export type DepositPeriod = bigint;

export function contestationPeriod(seconds: number | bigint): ContestationPeriod {
  return toWireNatural(seconds, "ContestationPeriod");
}

/** Build a DepositPeriod from picoseconds (the wire unit). */
export function depositPeriod(picoseconds: bigint): DepositPeriod {
  return picoseconds;
}

/** Build a DepositPeriod from whole seconds (`seconds * 10^12` picoseconds). */
export function depositPeriodFromSeconds(seconds: number | bigint): DepositPeriod {
  const whole = typeof seconds === "bigint" ? seconds : BigInt(Math.trunc(seconds));
  return whole * 1_000_000_000_000n;
}

/** ContestationPeriod seconds helper (`NominalDiffTime` represented in picoseconds). */
export function depositPeriodToSeconds(period: DepositPeriod): bigint {
  return period / 1_000_000_000_000n;
}

/** A Hydra Ed25519 signature (`Signature a` newtype), exactly 64 bytes. */
export type Signature = Uint8Array;
/** Multi-signature newtype (`HydraMultiSignature [Signature a]`). */
export interface MultiSignature {
  readonly signatures: readonly Signature[];
}

/** Transaction id (`Hydra.Tx.IsTx.txIdBytes`): 32 raw bytes on the wire. */
export type TxId = Uint8Array;
/** Cardano ledger transaction CBOR payload (`Tx` is double-CBOR encoded on the wire). */
export type Tx = Uint8Array;

/** Head parameters as established in the initial transaction. */
export interface HeadParameters {
  readonly contestationPeriod: ContestationPeriod;
  readonly depositPeriod: DepositPeriod;
  readonly parties: readonly Party[];
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

function requireByteLength(bytes: Uint8Array, expected: number, what: string): void {
  if (!(bytes instanceof Uint8Array)) {
    throw new WireShapeError(`${what}: expected Uint8Array`);
  }
  if (bytes.length !== expected) {
    throw new WireShapeError(`${what}: expected ${expected} byte(s), got ${bytes.length}`);
  }
}

// ---------------------------------------------------------------------------
// HeadId wire codec
// ---------------------------------------------------------------------------

/** Write `HeadId`: tag `"UnsafeHeadId"` + raw bytes (no length restriction upstream). */
export function writeHeadId(w: CborWriter, headId: HeadId): void {
  writeTagged(w, "UnsafeHeadId", [(w) => w.bytes(headId.bytes)]);
}

export function encodeHeadId(headId: HeadId): Uint8Array {
  return encodeWith((w) => writeHeadId(w, headId));
}

export function decodeHeadId(cursor: TokenCursor): HeadId {
  readTag(cursor, "UnsafeHeadId", "HeadId");
  return new HeadId(readBytes(cursor, "HeadId.bytes"));
}

// ---------------------------------------------------------------------------
// Party wire codec (slice 04 Party: { vkey } 32 bytes)
// ---------------------------------------------------------------------------

export { Party };

export function writeParty(w: CborWriter, party: Party): void {
  const bytes = hexToBytes(party.vkey, "Party.vkey");
  requireByteLength(bytes, 32, "Party.vkey");
  writeTagged(w, "Party", [(w) => w.bytes(bytes)]);
}

export function encodeParty(party: Party): Uint8Array {
  return encodeWith((w) => writeParty(w, party));
}

export function decodeParty(cursor: TokenCursor): Party {
  readTag(cursor, "Party", "Party");
  const vkey = readBytes(cursor, "Party.vkey", 32);
  return new Party(bytesToHex(vkey));
}

// ---------------------------------------------------------------------------
// SnapshotNumber / SnapshotVersion wire codecs
// ---------------------------------------------------------------------------

export function writeSnapshotNumber(w: CborWriter, value: SnapshotNumber): void {
  writeTagged(w, "UnsafeSnapshotNumber", [(w) => w.uint(value, "SnapshotNumber")]);
}

export function encodeSnapshotNumber(value: SnapshotNumber): Uint8Array {
  return encodeWith((w) => writeSnapshotNumber(w, value));
}

export function decodeSnapshotNumber(cursor: TokenCursor): SnapshotNumber {
  readTag(cursor, "UnsafeSnapshotNumber", "SnapshotNumber");
  return readUInt64(cursor, "SnapshotNumber");
}

export function writeSnapshotVersion(w: CborWriter, value: SnapshotVersion): void {
  writeTagged(w, "UnsafeSnapshotVersion", [(w) => w.uint(value, "SnapshotVersion")]);
}

export function encodeSnapshotVersion(value: SnapshotVersion): Uint8Array {
  return encodeWith((w) => writeSnapshotVersion(w, value));
}

export function decodeSnapshotVersion(cursor: TokenCursor): SnapshotVersion {
  readTag(cursor, "UnsafeSnapshotVersion", "SnapshotVersion");
  return readUInt64(cursor, "SnapshotVersion");
}

// ---------------------------------------------------------------------------
// ContestationPeriod / DepositPeriod
// ---------------------------------------------------------------------------

export function writeContestationPeriod(w: CborWriter, value: ContestationPeriod): void {
  writeTagged(w, "UnsafeContestationPeriod", [(w) => w.uint(value, "ContestationPeriod")]);
}

export function encodeContestationPeriod(value: ContestationPeriod): Uint8Array {
  return encodeWith((w) => writeContestationPeriod(w, value));
}

export function decodeContestationPeriod(cursor: TokenCursor): ContestationPeriod {
  readTag(cursor, "UnsafeContestationPeriod", "ContestationPeriod");
  return readUInt64(cursor, "ContestationPeriod");
}

export function writeDepositPeriod(w: CborWriter, value: DepositPeriod): void {
  writeTagged(w, "DepositPeriod", [(w) => w.int(value)]);
}

export function encodeDepositPeriod(value: DepositPeriod): Uint8Array {
  return encodeWith((w) => writeDepositPeriod(w, value));
}

export function decodeDepositPeriod(cursor: TokenCursor): DepositPeriod {
  readTag(cursor, "DepositPeriod", "DepositPeriod");
  return readInt64(cursor, "DepositPeriod");
}

// ---------------------------------------------------------------------------
// HeadParameters
// ---------------------------------------------------------------------------

/**
 * `HeadParameters`: `"HeadParameters"` + contestationPeriod + depositPeriod +
 * parties list (indefinite array of flat Party encodings).
 */
export function writeHeadParameters(w: CborWriter, params: HeadParameters): void {
  writeTag(w, "HeadParameters");
  writeContestationPeriod(w, params.contestationPeriod);
  writeDepositPeriod(w, params.depositPeriod);
  writeHeadParametersParties(w, params.parties);
}

function writeHeadParametersParties(w: CborWriter, parties: readonly Party[]): void {
  w.beginIndefArray();
  for (const party of parties) writeParty(w, party);
  w.endIndefArray();
}

export function encodeHeadParameters(params: HeadParameters): Uint8Array {
  return encodeWith((w) => writeHeadParameters(w, params));
}

export function decodeHeadParameters(cursor: TokenCursor): HeadParameters {
  readTag(cursor, "HeadParameters", "HeadParameters");
  const cp = decodeContestationPeriod(cursor);
  const dp = decodeDepositPeriod(cursor);
  const parties = readList(cursor, "HeadParameters.parties", decodeParty);
  return { contestationPeriod: cp, depositPeriod: dp, parties };
}

// ---------------------------------------------------------------------------
// Signature / MultiSignature
// ---------------------------------------------------------------------------

const SIGNATURE_BYTES = 64;
const MULTI_SIGNATURE_TAG = "HydraMultiSignature";
const SIGNATURE_TAG = "HydraSignature";

/** Write a 64-byte Ed25519 signature: `"HydraSignature"` + raw signature bytes. */
export function writeSignature(w: CborWriter, signature: Signature): void {
  requireByteLength(signature, SIGNATURE_BYTES, "Signature");
  writeTagged(w, SIGNATURE_TAG, [(w) => w.bytes(signature)]);
}

export function encodeSignature(signature: Signature): Uint8Array {
  return encodeTagged(SIGNATURE_TAG, [(w) => {
    requireByteLength(signature, SIGNATURE_BYTES, "Signature");
    w.bytes(signature);
  }]);
}

export function decodeSignature(cursor: TokenCursor): Signature {
  readTag(cursor, SIGNATURE_TAG, "Signature");
  return readBytes(cursor, "Signature.bytes", SIGNATURE_BYTES);
}

/**
 * Write `MultiSignature`: `"HydraMultiSignature"` + indefinite list of flat
 * `HydraSignature` token pairs (so a list with N signatures holds 2N raw CBOR
 * items inside the array; the Haskell decoder consumes them by schema).
 */
export function writeMultiSignature(w: CborWriter, multi: MultiSignature): void {
  writeTag(w, MULTI_SIGNATURE_TAG);
  w.beginIndefArray();
  for (const signature of multi.signatures) writeSignature(w, signature);
  w.endIndefArray();
}

export function encodeMultiSignature(multi: MultiSignature): Uint8Array {
  return encodeWith((w) => writeMultiSignature(w, multi));
}

export function decodeMultiSignature(cursor: TokenCursor): MultiSignature {
  readTag(cursor, MULTI_SIGNATURE_TAG, "MultiSignature");
  const signatures = readList(cursor, "MultiSignature.signatures", decodeSignature);
  return { signatures };
}

/** Build a validated MultiSignature from signature bytes. */
export function multiSignature(signatures: readonly Signature[]): MultiSignature {
  for (let i = 0; i < signatures.length; i++) {
    requireByteLength(signatures[i]!, SIGNATURE_BYTES, `MultiSignature[${i}]`);
  }
  return { signatures: signatures.map((sig) => new Uint8Array(sig)) };
}

// ---------------------------------------------------------------------------
// Tx / TxId wire primitives
// ---------------------------------------------------------------------------

/** Write a ledger transaction: CBOR byte string wrapping the ledger tx CBOR. */
export function writeTx(w: CborWriter, tx: Tx): void {
  if (!(tx instanceof Uint8Array) || tx.length === 0) {
    throw new WireShapeError("Tx: expected non-empty Uint8Array of ledger tx CBOR");
  }
  w.bytes(tx);
}

export function encodeTx(tx: Tx): Uint8Array {
  return encodeWith((w) => writeTx(w, tx));
}

export function decodeTx(cursor: TokenCursor, context: string): Tx {
  const payload = readBytes(cursor, context);
  if (payload.length === 0) {
    throw new WireShapeError(`${context}: empty transaction payload`);
  }
  // The Haskell `FromCBOR Tx` decodes the wrapped ledger transaction from these
  // bytes; require that the payload is exactly one valid CBOR item.
  try {
    const parsed = Cbor.parseWithOffset(payload, { keepRef: true });
    if (parsed.offset !== payload.length) {
      throw new WireShapeError(
        `${context}: transaction payload has ${payload.length - parsed.offset} trailing byte(s)`,
      );
    }
  } catch (error) {
    if (error instanceof WireShapeError) throw error;
    const reason = error instanceof Error ? error.message : String(error);
    throw new WireShapeError(`${context}: invalid transaction CBOR: ${reason}`, { cause: error });
  }
  return payload;
}

/** Write a 32-byte transaction id as CBOR bytes (no constructor tag upstream). */
export function writeTxId(w: CborWriter, txId: TxId): void {
  requireByteLength(txId, 32, "TxId");
  w.bytes(txId);
}

export function encodeTxId(txId: TxId): Uint8Array {
  return encodeWith((w) => writeTxId(w, txId));
}

export function decodeTxId(cursor: TokenCursor, context: string): TxId {
  return readBytes(cursor, context, 32);
}

/** Read a list of 32-byte transaction ids (`[TxId]` indefinite array). */
export function decodeTxIdList(cursor: TokenCursor, context: string): TxId[] {
  return readList(cursor, context, (child) => decodeTxId(child, `${context}[]`));
}

/** Write a list of transaction ids as an indefinite array of flat byte tokens. */
export function writeTxIdList(w: CborWriter, ids: readonly TxId[]): void {
  w.beginIndefArray();
  for (const id of ids) writeTxId(w, id);
  w.endIndefArray();
}

/** Write an optional transaction (`Maybe tx`) encoded into the cursor. */
export function writeTxMaybe(w: CborWriter, tx: Tx | null): void {
  writeMaybe(w, tx, writeTx);
}

/** Write an optional TxId (`Maybe TxId`) encoded into the cursor. */
export function writeTxIdMaybe(w: CborWriter, txId: TxId | null): void {
  writeMaybe(w, txId, writeTxId);
}

// Keep CborText referenced for consumers that inspect raw tag token types.
export function isTextTag(obj: unknown): obj is CborText {
  return obj instanceof CborText;
}
