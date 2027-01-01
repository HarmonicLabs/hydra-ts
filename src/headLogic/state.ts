/**
 * Hydra HeadState / NodeState / primitive state CBOR codecs and pure helpers (slice 21).
 *
 * Wire shape (hydra-node 2.5.0, `cborg-generic-tagged`):
 * - every ADT constructor is a flat CBOR text tag followed by fields in
 *   declaration order (no enclosing array);
 * - `[a]` lists are indefinite CBOR arrays (`9f ... ff`) holding flat elements;
 * - `Maybe a` is a definite array `80` (Nothing) or `81 <value>` (Just);
 * - `Map k v` is a definite CBOR map with flat key/value encodings;
 * - `UTCTime` is the cardano-binary array `[year, dayOfYear, picoseconds]`;
 * - `NominalDiffTime` is a signed integer count of picoseconds;
 * - `UTxO` maps are cardano-ledger `Map TxIn TxOut` (standard CBOR map);
 * - `Bool` is CBOR simple `f4` (false) / `f5` (true).
 *
 * `FlatTokenReader` reads raw tokens without grouping by CBOR item boundaries;
 * it also implements the legacy `TokenCursor` interface so the existing
 * Snapshot / Tx / Party decoders can consume flat streams where their fields are
 * standard single items.
 */
import { Cbor, CborArray, CborBytes, CborMap, CborObj, CborText as CborTextObj } from "@harmoniclabs/cbor";
import { TxOut, TxOutRef, UTxO } from "@harmoniclabs/cardano-ledger-ts";
import { txOutToCborObj } from "@harmoniclabs/cardano-ledger-ts/dist/tx/body/output/txOutCbor.js";
import { compareParties, Party } from "../crypto/hydraKeys";
import { bytesToHex, hexToBytes } from "../crypto/hydraKeys";
import {
  type HeadParameters,
  type HeadId,
  HeadId as HeadIdClass,
  type MultiSignature,
  type Signature,
  type TxId,
  decodeHeadId,
  decodeHeadParameters,
  decodeMultiSignature,
  decodeParty,
  decodeSignature,
  decodeSnapshotNumber,
  decodeSnapshotVersion,
  decodeTx,
  decodeTxId,
  writeHeadId,
  writeHeadParameters,
  writeMultiSignature,
  writeParty,
  writeSignature,
  writeSnapshotNumber,
  writeSnapshotVersion,
  writeTx,
  writeTxId,
} from "../wire/headTypes";
import {
  type ConfirmedSnapshot,
  type Snapshot,
  type SnapshotUTxO,
  decodeConfirmedSnapshot,
  decodeSnapshot,
  snapshot,
  writeConfirmedSnapshot,
  writeSnapshot,
  writeSnapshotUTxO,
  buildSnapshotAccumulators,
} from "../wire/snapshot";
import {
  CBOR_UINT64_MAX,
  CborWriter,
  type TokenCursor,
  WireFieldCountError,
  WireIntegerError,
  WireIntegerOverflowError,
  WireShapeError,
  WireTagError,
  encodeWith,
  readMaybe,
  readTag,
  readTagText,
  readUInt64,
  writeMaybe,
  writeTag,
} from "../wire/encoding";
import type {
  ChainPoint,
  ChainSlot,
  ChainStateAt,
  ChainPointTime,
  Deposit,
  DepositStatus,
  DecommitInvalidReason,
  FanoutMode,
  FanoutProgressMode,
  Host,
  OnChainFanoutDatum,
  OnChainId,
  PendingDeposits,
  ProtocolVersion,
  StallReason,
  TrackedDeposit,
  TrackedDeposits,
  UtcTime,
  ValidationError,
  StateChanged,
  HeadSeed,
} from "./types.ts";
import {
  HeadLogicShapeError as HeadLogicShapeErrorCtor,
  HeadSeed as HeadSeedClass,
  OnChainId as OnChainIdClass,
  applyTxToUTxO,
  awaitingSelection,
  autoDrain,
  bytesEqual,
  chainPointAtGenesis,
  chainStateSlot,
  chainSlot,
  distributingSelection,
  eventHeadId,
  host,
  initialChainTime,
  txIdKey,
  txInputsAvailable,
  utxoFromTx,
  utxoKey,
  utxoUnion,
  utxoWithoutUTxO,
  utcTime,
  utcTimeFromIsoString,
  utcTimeToIsoString,
  withoutTxInputs,
} from "./types.ts";
import { decodeLedgerTx } from "../ledger/applyTx";

export type { UtcTime, ChainSlot, ChainStateAt, ChainPoint };

// ---------------------------------------------------------------------------
// Flat CBOR token reader
// ---------------------------------------------------------------------------

const PARSE_OPTIONS = { keepRef: true } as const;
const textDecoder = new TextDecoder("utf-8", { fatal: true });

interface Header {
  readonly major: number;
  readonly ai: number;
  readonly arg: bigint | undefined;
  readonly indefinite: boolean;
}

/**
 * Reader over raw CBOR bytes. Unlike `harmoniclabs` item parsing, headers and
 * leaf values are consumed one token at a time; definite arrays/maps can be
 * walked with schema knowledge and `take` still parses a single complete item
 * for the existing wire decoders.
 */
export class FlatTokenReader implements TokenCursor {
  private pos = 0;
  readonly bytes: Uint8Array;

  constructor(bytes: Uint8Array) {
    this.bytes = new Uint8Array(bytes);
  }

  get offset(): number {
    return this.pos;
  }

  get remaining(): number {
    return this.bytes.length - this.pos;
  }

  private requireByte(context: string): number {
    if (this.pos >= this.bytes.length) {
      throw new WireFieldCountError(`${context}: unexpected end of CBOR input`);
    }
    const byte = this.bytes[this.pos]!;
    this.pos += 1;
    return byte;
  }

  private readHeader(context: string): Header {
    const initial = this.requireByte(context);
    const major = initial >> 5;
    const ai = initial & 31;
    if (ai < 24) {
      return { major, ai, arg: BigInt(ai), indefinite: false };
    }
    if (ai === 24) {
      return { major, ai, arg: BigInt(this.requireByte(context)), indefinite: false };
    }
    if (ai === 25) {
      const hi = BigInt(this.requireByte(context));
      const lo = BigInt(this.requireByte(context));
      return { major, ai, arg: (hi << 8n) | lo, indefinite: false };
    }
    if (ai === 26) {
      let arg = 0n;
      for (let i = 0; i < 4; i += 1) arg = (arg << 8n) | BigInt(this.requireByte(context));
      return { major, ai, arg, indefinite: false };
    }
    if (ai === 27) {
      let arg = 0n;
      for (let i = 0; i < 8; i += 1) arg = (arg << 8n) | BigInt(this.requireByte(context));
      return { major, ai, arg, indefinite: false };
    }
    if (ai === 31) {
      if (major === 2 || major === 3 || major === 4 || major === 5 || major === 7) {
        return { major, ai, arg: undefined, indefinite: true };
      }
      throw new WireShapeError(`${context}: unexpected CBOR indefinite marker for major type ${major}`);
    }
    throw new WireShapeError(`${context}: invalid CBOR additional information ${ai}`);
  }

  private lengthOf(arg: bigint | undefined, context: string): number {
    if (arg === undefined) {
      throw new WireShapeError(`${context}: expected definite-length container`);
    }
    if (arg > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new WireIntegerOverflowError(`${context}: CBOR length ${arg.toString()} exceeds safe range`);
    }
    return Number(arg);
  }

  readText(context: string): string {
    const header = this.readHeader(context);
    if (header.major !== 3) {
      throw new WireShapeError(`${context}: expected CBOR text (major 3), got major ${header.major}`);
    }
    if (header.indefinite) throw new WireShapeError(`${context}: chunked text unsupported`);
    const len = this.lengthOf(header.arg, context);
    if (this.pos + len > this.bytes.length) {
      throw new WireFieldCountError(`${context}: text length ${len} overruns input`);
    }
    const slice = this.bytes.subarray(this.pos, this.pos + len);
    this.pos += len;
    try {
      return textDecoder.decode(slice);
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      throw new WireShapeError(`${context}: invalid UTF-8 text: ${reason}`, { cause: error });
    }
  }

  readBytes(context: string, expectedLength?: number): Uint8Array {
    const header = this.readHeader(context);
    if (header.major !== 2) {
      throw new WireShapeError(`${context}: expected CBOR bytes (major 2), got major ${header.major}`);
    }
    if (header.indefinite) throw new WireShapeError(`${context}: chunked bytes unsupported`);
    const len = this.lengthOf(header.arg, context);
    if (this.pos + len > this.bytes.length) {
      throw new WireFieldCountError(`${context}: byte string length ${len} overruns input`);
    }
    const slice = new Uint8Array(this.bytes.subarray(this.pos, this.pos + len));
    this.pos += len;
    if (expectedLength !== undefined && len !== expectedLength) {
      throw new WireFieldCountError(
        `${context}: expected ${expectedLength} byte(s), got ${len}`,
      );
    }
    return slice;
  }

  readUInt(context: string): bigint {
    const header = this.readHeader(context);
    if (header.major !== 0) {
      throw new WireIntegerError(`${context}: expected non-negative CBOR integer, got major ${header.major}`);
    }
    const value = header.arg;
    if (value === undefined) throw new WireIntegerError(`${context}: missing integer argument`);
    if (value > CBOR_UINT64_MAX) {
      throw new WireIntegerOverflowError(`${context}: ${value.toString()} exceeds CBOR uint64 max`);
    }
    return value;
  }

  readInt(context: string): bigint {
    const header = this.readHeader(context);
    if (header.major !== 0 && header.major !== 1) {
      throw new WireIntegerError(`${context}: expected CBOR integer, got major ${header.major}`);
    }
    const value = header.arg;
    if (value === undefined) throw new WireIntegerError(`${context}: missing integer argument`);
    if (header.major === 0) {
      if (value > CBOR_UINT64_MAX) {
        throw new WireIntegerOverflowError(`${context}: ${value.toString()} exceeds CBOR uint64 max`);
      }
      return value;
    }
    const signed = -1n - value;
    if (signed < -(CBOR_UINT64_MAX + 1n)) {
      throw new WireIntegerOverflowError(`${context}: ${signed.toString()} below int64 range`);
    }
    return signed;
  }

  readBool(context: string): boolean {
    const header = this.readHeader(context);
    if (header.major !== 7) {
      throw new WireShapeError(`${context}: expected CBOR simple bool (major 7), got major ${header.major}`);
    }
    if (header.arg === 20n) return false;
    if (header.arg === 21n) return true;
    throw new WireShapeError(`${context}: expected CBOR bool f4/f5, got simple ${header.arg?.toString() ?? "break"}`);
  }

  readArrayHeader(context: string): { readonly indefinite: boolean; readonly length: number } {
    const header = this.readHeader(context);
    if (header.major !== 4) {
      throw new WireShapeError(`${context}: expected CBOR array (major 4), got major ${header.major}`);
    }
    if (header.indefinite) return { indefinite: true, length: 0 };
    return { indefinite: false, length: this.lengthOf(header.arg, context) };
  }

  readFixedArrayHeader(expected: number, context: string): void {
    const header = this.readArrayHeader(context);
    if (header.indefinite || header.length !== expected) {
      throw new WireFieldCountError(
        `${context}: expected CBOR array of ${expected} element(s), got ${
          header.indefinite ? "indefinite" : String(header.length)
        }`,
      );
    }
  }

  readMapHeader(context: string): { readonly indefinite: boolean; readonly length: number } {
    const header = this.readHeader(context);
    if (header.major !== 5) {
      throw new WireShapeError(`${context}: expected CBOR map (major 5), got major ${header.major}`);
    }
    if (header.indefinite) return { indefinite: true, length: 0 };
    return { indefinite: false, length: this.lengthOf(header.arg, context) };
  }

  /** Consume the `ff` break terminating an indefinite container; false otherwise. */
  consumeBreak(context: string): boolean {
    if (this.pos >= this.bytes.length) {
      throw new WireFieldCountError(`${context}: unexpected end of CBOR input (expected break)`);
    }
    if (this.bytes[this.pos] === 0xff) {
      this.pos += 1;
      return true;
    }
    return false;
  }

  take(context: string): CborObj {
    const item = this.tryTake();
    if (item === undefined) {
      throw new WireFieldCountError(`${context}: expected another field/token, cursor exhausted`);
    }
    return item;
  }

  tryTake(): CborObj | undefined {
    if (this.pos >= this.bytes.length) return undefined;
    let parsed: { parsed: CborObj; offset: number };
    try {
      parsed = Cbor.parseWithOffset(this.bytes.subarray(this.pos), PARSE_OPTIONS);
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      throw new WireShapeError(`invalid CBOR at byte offset ${this.pos}: ${reason}`, { cause: error });
    }
    if (parsed.offset <= 0) {
      throw new WireShapeError(`invalid CBOR: parser consumed 0 bytes at offset ${this.pos}`);
    }
    this.pos += parsed.offset;
    return parsed.parsed;
  }

  isEmpty(): boolean {
    return this.pos >= this.bytes.length;
  }
}

/** Read `Maybe a` flat: `80` -> null, `81` + fields -> value. */
export function readMaybeFlat<T>(
  reader: FlatTokenReader,
  context: string,
  decodeJust: (reader: FlatTokenReader) => T,
): T | null {
  const header = reader.readArrayHeader(context);
  if (header.indefinite) {
    throw new WireShapeError(`${context}: expected definite CBOR array for Maybe`);
  }
  if (header.length === 0) return null;
  if (header.length !== 1) {
    throw new WireFieldCountError(`${context}: Maybe must hold 0 or 1 fields, got ${header.length}`);
  }
  return decodeJust(reader);
}

/** Read a Haskell list `[a]` as an indefinite array of flat elements. */
export function readListFlat<T>(
  reader: FlatTokenReader,
  context: string,
  decodeItem: (reader: FlatTokenReader) => T,
): T[] {
  const header = reader.readArrayHeader(context);
  if (!header.indefinite) {
    throw new WireShapeError(`${context}: expected indefinite-length array for list`);
  }
  const out: T[] = [];
  while (!reader.consumeBreak(context)) {
    out.push(decodeItem(reader));
  }
  return out;
}

/** Decode an entire golden sample-list (`9f <flat samples...> ff`). */
export function decodeFlatList<T>(
  bytes: Uint8Array,
  context: string,
  decodeItem: (reader: FlatTokenReader, context: string) => T,
): T[] {
  const reader = new FlatTokenReader(bytes);
  const header = reader.readArrayHeader(context);
  if (!header.indefinite) {
    throw new WireShapeError(`${context}: expected indefinite-length CBOR sample list`);
  }
  const out: T[] = [];
  while (!reader.consumeBreak(context)) {
    out.push(decodeItem(reader, context));
  }
  if (!reader.isEmpty()) {
    throw new WireFieldCountError(
      `${context}: trailing ${reader.remaining} byte(s) after sample list`,
    );
  }
  return out;
}

function decodeSingleFlat<T>(
  bytes: Uint8Array,
  context: string,
  decodeItem: (reader: FlatTokenReader, context: string) => T,
): T {
  const reader = new FlatTokenReader(bytes);
  const value = decodeItem(reader, context);
  if (!reader.isEmpty()) {
    throw new WireFieldCountError(`${context}: trailing ${reader.remaining} byte(s) after value`);
  }
  return value;
}

export function encodeFlatList<T>(
  items: readonly T[],
  encodeItem: (w: CborWriter, item: T) => void,
): Uint8Array {
  return encodeWith((w) => {
    w.beginIndefArray();
    for (const item of items) encodeItem(w, item);
    w.endIndefArray();
  });
}

// ---------------------------------------------------------------------------
// Primitive codecs
// ---------------------------------------------------------------------------

export function writeUtcTime(w: CborWriter, time: UtcTime): void {
  w.arrayHeader(3);
  w.uint(time.year, "UTCTime.year");
  w.uint(time.dayOfYear, "UTCTime.dayOfYear");
  w.uint(time.picos, "UTCTime.picos");
}

export function decodeUtcTime(reader: FlatTokenReader, context: string): UtcTime {
  reader.readFixedArrayHeader(3, context);
  const year = reader.readUInt(`${context}.year`);
  const day = reader.readUInt(`${context}.dayOfYear`);
  const picos = reader.readUInt(`${context}.picos`);
  return utcTime(year, day, picos);
}

export function writeChainSlot(w: CborWriter, slot: ChainSlot): void {
  writeTag(w, "ChainSlot");
  w.uint(slot, "ChainSlot");
}

export function decodeChainSlot(reader: FlatTokenReader, context: string): ChainSlot {
  const tag = reader.readText(context);
  if (tag !== "ChainSlot") {
    throw new WireTagError(`${context}: expected tag "ChainSlot", got "${tag}"`);
  }
  return chainSlot(reader.readUInt(`${context}.slot`));
}

export function writeChainPoint(w: CborWriter, point: ChainPoint): void {
  if (point.kind === "ChainPointAtGenesis") {
    writeTag(w, "ChainPointAtGenesis");
    return;
  }
  writeTag(w, "ChainPoint");
  w.uint(point.slot, "ChainPoint.slot");
  w.bytes(point.hash);
}

export function decodeChainPoint(reader: FlatTokenReader, context: string): ChainPoint {
  const tag = reader.readText(context);
  if (tag === "ChainPointAtGenesis") return chainPointAtGenesis;
  if (tag !== "ChainPoint") {
    throw new WireTagError(`${context}: expected tag "ChainPointAtGenesis" or "ChainPoint", got "${tag}"`);
  }
  const slot = chainSlot(reader.readUInt(`${context}.slot`));
  const hash = reader.readBytes(`${context}.hash`, 32);
  return { kind: "ChainPoint", slot, hash };
}

function decodeUtxoMapItem(item: CborObj, context: string): UTxO[] {
  if (!(item instanceof CborMap)) {
    throw new WireShapeError(`${context}: expected CBOR map for UTxO, got ${item.constructor.name}`);
  }
  const entries: UTxO[] = [];
  const seen = new Set<string>();
  try {
    for (const pair of item.map) {
      const utxoRef = TxOutRef.fromCborObj(pair.k);
      const resolved = TxOut.fromCborObj(pair.v);
      const key = utxoRef.toString();
      if (seen.has(key)) throw new WireShapeError(`${context}: duplicate TxIn ${key}`);
      seen.add(key);
      entries.push(new UTxO({ utxoRef, resolved }));
    }
  } catch (error) {
    if (error instanceof Error && error.name === "WireShapeError") throw error;
    const reason = error instanceof Error ? error.message : String(error);
    throw new WireShapeError(`${context}: invalid UTxO map entry: ${reason}`, { cause: error });
  }
  return entries.sort((a, b) => UTxO.sort(a, b));
}

export function readUtxo(reader: FlatTokenReader, context: string): SnapshotUTxO {
  const item = reader.take(context);
  return decodeUtxoMapItem(item, context);
}

export function writeChainStateAt(w: CborWriter, state: ChainStateAt): void {
  writeTag(w, "ChainStateAt");
  writeSnapshotUTxO(w, state.spendableUTxO);
  writeMaybe(w, state.recordedAt, writeChainPoint);
}

export function decodeChainStateAt(reader: FlatTokenReader, context: string): ChainStateAt {
  const tag = reader.readText(context);
  if (tag !== "ChainStateAt") {
    throw new WireTagError(`${context}: expected tag "ChainStateAt", got "${tag}"`);
  }
  const spendableUTxO = readUtxo(reader, `${context}.spendableUTxO`);
  const recordedAt = readMaybeFlat(reader, `${context}.recordedAt`, (r) => decodeChainPoint(r, `${context}.recordedAt`));
  return { spendableUTxO, recordedAt };
}

export function writeHost(w: CborWriter, h: Host): void {
  writeTag(w, "Host");
  w.text(h.hostname);
  w.uint(h.port, "Host.port");
}

export function decodeHost(reader: FlatTokenReader, context: string): Host {
  const tag = reader.readText(context);
  if (tag !== "Host") {
    throw new WireTagError(`${context}: expected tag "Host", got "${tag}"`);
  }
  const hostname = reader.readText(`${context}.hostname`);
  const portBn = reader.readUInt(`${context}.port`);
  if (portBn > 65535n) throw new WireShapeError(`${context}.port: ${portBn.toString()} > 65535`);
  return host(hostname, Number(portBn));
}

export function writeProtocolVersion(w: CborWriter, version: ProtocolVersion): void {
  writeTag(w, "ProtocolVersion");
  w.uint(version, "ProtocolVersion");
}

export function decodeProtocolVersion(reader: FlatTokenReader, context: string): ProtocolVersion {
  const tag = reader.readText(context);
  if (tag !== "ProtocolVersion") {
    throw new WireTagError(`${context}: expected tag "ProtocolVersion", got "${tag}"`);
  }
  return reader.readUInt(`${context}.version`);
}

export function writeStallReason(w: CborWriter, reason: StallReason): void {
  writeTag(w, reason);
}

export function decodeStallReason(reader: FlatTokenReader, context: string): StallReason {
  const tag = reader.readText(context);
  if (tag === "NoProgress" || tag === "BacklogFull") return tag;
  throw new WireTagError(`${context}: unknown StallReason tag "${tag}"`);
}

export function writeValidationError(w: CborWriter, err: ValidationError): void {
  writeTag(w, "ValidationError");
  w.text(err.reason);
}

export function decodeValidationError(reader: FlatTokenReader, context: string): ValidationError {
  const tag = reader.readText(context);
  if (tag !== "ValidationError") {
    throw new WireTagError(`${context}: expected tag "ValidationError", got "${tag}"`);
  }
  return { reason: reader.readText(`${context}.reason`) };
}

export function writeDecommitInvalidReason(w: CborWriter, reason: DecommitInvalidReason): void {
  switch (reason.kind) {
    case "DecommitTxInvalid":
      writeTag(w, "DecommitTxInvalid");
      writeSnapshotUTxO(w, reason.localUTxO);
      writeValidationError(w, reason.validationError);
      return;
    case "DecommitAlreadyInFlight":
      writeTag(w, "DecommitAlreadyInFlight");
      writeTxId(w, reason.otherDecommitTxId);
      return;
    case "DepositInFlight":
      writeTag(w, "DepositInFlight");
      writeTxId(w, reason.depositTxId);
      writeSnapshotUTxO(w, reason.commitUTxO);
      return;
    default: {
      const exhaustive: never = reason;
      throw new WireTagError(`DecommitInvalidReason: unknown kind ${String(exhaustive)}`);
    }
  }
}

export function decodeDecommitInvalidReason(
  reader: FlatTokenReader,
  context: string,
): DecommitInvalidReason {
  const tag = reader.readText(context);
  switch (tag) {
    case "DecommitTxInvalid":
      return {
        kind: "DecommitTxInvalid",
        localUTxO: readUtxo(reader, `${context}.localUTxO`),
        validationError: decodeValidationError(reader, `${context}.validationError`),
      };
    case "DecommitAlreadyInFlight":
      return {
        kind: "DecommitAlreadyInFlight",
        otherDecommitTxId: reader.readBytes(`${context}.otherDecommitTxId`, 32),
      };
    case "DepositInFlight":
      return {
        kind: "DepositInFlight",
        depositTxId: reader.readBytes(`${context}.depositTxId`, 32),
        commitUTxO: readUtxo(reader, `${context}.commitUTxO`),
      };
    default:
      throw new WireTagError(`${context}: unknown DecommitInvalidReason tag "${tag}"`);
  }
}

export function writeHeadSeed(w: CborWriter, seed: HeadSeed): void {
  writeTag(w, "UnsafeHeadSeed");
  w.bytes(seed.bytes);
}

export function decodeHeadSeed(reader: FlatTokenReader, context: string): HeadSeed {
  const tag = reader.readText(context);
  if (tag !== "UnsafeHeadSeed") {
    throw new WireTagError(`${context}: expected tag "UnsafeHeadSeed", got "${tag}"`);
  }
  return new HeadSeedClass(reader.readBytes(`${context}.bytes`));
}

export function writeOnChainId(w: CborWriter, id: OnChainId): void {
  writeTag(w, "UnsafeOnChainId");
  w.bytes(id.bytes);
}

export function decodeOnChainId(reader: FlatTokenReader, context: string): OnChainId {
  const tag = reader.readText(context);
  if (tag !== "UnsafeOnChainId") {
    throw new WireTagError(`${context}: expected tag "UnsafeOnChainId", got "${tag}"`);
  }
  return new OnChainIdClass(reader.readBytes(`${context}.bytes`));
}

export function writeDepositStatus(w: CborWriter, status: DepositStatus): void {
  writeTag(w, status);
}

export function decodeDepositStatus(reader: FlatTokenReader, context: string): DepositStatus {
  const tag = reader.readText(context);
  if (tag === "Inactive" || tag === "Active" || tag === "Expired") return tag;
  throw new WireTagError(`${context}: unknown DepositStatus tag "${tag}"`);
}

export function writeDeposit(w: CborWriter, deposit: Deposit): void {
  writeTag(w, "Deposit");
  writeHeadId(w, deposit.headId);
  writeSnapshotUTxO(w, deposit.deposited);
  writeUtcTime(w, deposit.created);
  writeUtcTime(w, deposit.deadline);
  writeDepositStatus(w, deposit.status);
}

export function decodeDeposit(reader: FlatTokenReader, context: string): Deposit {
  const tag = reader.readText(context);
  if (tag !== "Deposit") {
    throw new WireTagError(`${context}: expected tag "Deposit", got "${tag}"`);
  }
  const headId = decodeHeadId(reader);
  const deposited = readUtxo(reader, `${context}.deposited`);
  const created = decodeUtcTime(reader, `${context}.created`);
  const deadline = decodeUtcTime(reader, `${context}.deadline`);
  const status = decodeDepositStatus(reader, `${context}.status`);
  return { headId, deposited, created, deadline, status };
}

export function writeTrackedDeposit(w: CborWriter, tracked: TrackedDeposit): void {
  writeTag(w, "TrackedDeposit");
  writeDeposit(w, tracked.deposit);
  writeChainSlot(w, tracked.recordedAt);
  writeMaybe(w, tracked.consumedAt, writeChainSlot);
}

export function decodeTrackedDeposit(reader: FlatTokenReader, context: string): TrackedDeposit {
  const tag = reader.readText(context);
  if (tag !== "TrackedDeposit") {
    throw new WireTagError(`${context}: expected tag "TrackedDeposit", got "${tag}"`);
  }
  const deposit = decodeDeposit(reader, `${context}.deposit`);
  const recordedAt = decodeChainSlot(reader, `${context}.recordedAt`);
  const consumedAt = readMaybeFlat(reader, `${context}.consumedAt`, (r) => decodeChainSlot(r, `${context}.consumedAt`));
  return { deposit, recordedAt, consumedAt };
}

function sortedTrackedDepositKeys(deposits: TrackedDeposits): string[] {
  return [...deposits.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

export function writeTrackedDeposits(w: CborWriter, deposits: TrackedDeposits): void {
  const keys = sortedTrackedDepositKeys(deposits);
  w.mapHeader(keys.length);
  for (const key of keys) {
    w.bytes(Uint8Array.from(Buffer.from(key, "hex")));
    writeTrackedDeposit(w, deposits.get(key)!);
  }
}

export function readTrackedDeposits(reader: FlatTokenReader, context: string): Map<string, TrackedDeposit> {
  const header = reader.readMapHeader(context);
  if (header.indefinite) throw new WireShapeError(`${context}: indefinite map unsupported for deposits`);
  const out = new Map<string, TrackedDeposit>();
  for (let i = 0; i < header.length; i += 1) {
    const txId = reader.readBytes(`${context}[${i}].key`, 32);
    const key = txIdKey(txId);
    if (out.has(key)) throw new WireShapeError(`${context}: duplicate deposit TxId ${key}`);
    out.set(key, decodeTrackedDeposit(reader, `${context}[${key}]`));
  }
  return out;
}

export function encodeTrackedDeposits(deposits: TrackedDeposits): Uint8Array {
  return encodeWith((w) => writeTrackedDeposits(w, deposits));
}

export function writeChainPointTime(w: CborWriter, time: ChainPointTime): void {
  writeTag(w, "ChainPointTime");
  writeChainSlot(w, time.currentSlot);
  writeUtcTime(w, time.currentChainTime);
  w.int(time.drift);
}

export function decodeChainPointTime(reader: FlatTokenReader, context: string): ChainPointTime {
  const tag = reader.readText(context);
  if (tag !== "ChainPointTime") {
    throw new WireTagError(`${context}: expected tag "ChainPointTime", got "${tag}"`);
  }
  const currentSlot = decodeChainSlot(reader, `${context}.currentSlot`);
  const currentChainTime = decodeUtcTime(reader, `${context}.currentChainTime`);
  const drift = reader.readInt(`${context}.drift`);
  return { currentSlot, currentChainTime, drift };
}

export function writeFanoutMode(w: CborWriter, mode: FanoutMode): void {
  switch (mode.kind) {
    case "AutoDrain":
      writeTag(w, "AutoDrain");
      return;
    case "DistributingSelection":
      writeTag(w, "DistributingSelection");
      writeSnapshotUTxO(w, mode.selection);
      return;
    case "AwaitingSelection":
      writeTag(w, "AwaitingSelection");
      return;
    default: {
      const exhaustive: never = mode;
      throw new WireTagError(`FanoutMode: unknown kind ${String(exhaustive)}`);
    }
  }
}

export function decodeFanoutMode(reader: FlatTokenReader, context: string): FanoutMode {
  const tag = reader.readText(context);
  switch (tag) {
    case "AutoDrain":
      return autoDrain;
    case "DistributingSelection":
      return distributingSelection(readUtxo(reader, `${context}.selection`));
    case "AwaitingSelection":
      return awaitingSelection;
    default:
      throw new WireTagError(`${context}: unknown FanoutMode tag "${tag}"`);
  }
}

export function writeOnChainFanoutDatum(w: CborWriter, datum: OnChainFanoutDatum): void {
  writeTag(w, datum);
}

export function decodeOnChainFanoutDatum(reader: FlatTokenReader, context: string): OnChainFanoutDatum {
  const tag = reader.readText(context);
  if (tag === "DatumClosed" || tag === "DatumFanoutProgress") return tag;
  throw new WireTagError(`${context}: unknown OnChainFanoutDatum tag "${tag}"`);
}

export function writeFanoutProgressMode(w: CborWriter, mode: FanoutProgressMode): void {
  writeTag(w, mode);
}

export function decodeFanoutProgressMode(reader: FlatTokenReader, context: string): FanoutProgressMode {
  const tag = reader.readText(context);
  if (tag === "AutoFanningOut" || tag === "AwaitingFanoutSelection") return tag;
  throw new WireTagError(`${context}: unknown FanoutProgressMode tag "${tag}"`);
}

/** `FanoutProgressMode` wire codec (Hydra.Tx.Snapshot / ServerOutput). */
export function encodeFanoutProgressMode(mode: FanoutProgressMode): Uint8Array {
  return encodeWith((w) => writeFanoutProgressMode(w, mode));
}

export function decodeFanoutProgressModeBytes(bytes: Uint8Array): FanoutProgressMode {
  return decodeSingleFlat(bytes, "FanoutProgressMode", decodeFanoutProgressMode);
}

export function decodeFanoutProgressModeList(bytes: Uint8Array): FanoutProgressMode[] {
  return decodeFlatList(bytes, "FanoutProgressMode samples", decodeFanoutProgressMode);
}

export function encodeFanoutProgressModeList(samples: readonly FanoutProgressMode[]): Uint8Array {
  return encodeFlatList(samples, (w, mode) => writeFanoutProgressMode(w, mode));
}

// ---------------------------------------------------------------------------
// Snapshot helpers / SnapshotState / settlement
// ---------------------------------------------------------------------------

export function getSnapshot(confirmed: ConfirmedSnapshot): Snapshot {
  switch (confirmed.kind) {
    case "InitialSnapshot":
      return snapshot({
        headId: confirmed.headId,
        version: snapshotVersion(0),
        number: snapshotNumber(0),
        confirmed: [],
        utxo: [],
        utxoToCommit: null,
        depositTxId: null,
        utxoToDecommit: null,
      });
    case "ConfirmedSnapshot":
      return confirmed.snapshot;
    default: {
      const exhaustive: never = confirmed;
      throw new HeadLogicShapeErrorCtor(`getSnapshot: unknown kind ${String(exhaustive)}`);
    }
  }
}

export function snapshotVersion(value: number | bigint): bigint {
  const n = typeof value === "number" ? BigInt(Math.trunc(value)) : value;
  if (n < 0n) throw new HeadLogicShapeErrorCtor(`SnapshotVersion: negative ${n.toString()}`);
  return n;
}

export function snapshotNumber(value: number | bigint): bigint {
  const n = typeof value === "number" ? BigInt(Math.trunc(value)) : value;
  if (n < 0n) throw new HeadLogicShapeErrorCtor(`SnapshotNumber: negative ${n.toString()}`);
  return n;
}

export function settledUTxO(headVersion: bigint, snap: Snapshot): SnapshotUTxO {
  if (headVersion > snap.version) {
    return utxoUnion(snap.utxo, snap.utxoToCommit ?? []);
  }
  return [...snap.utxo].sort((a, b) => UTxO.sort(a, b));
}

export function settlingDecommit(version: bigint, confirmed: ConfirmedSnapshot): boolean {
  const snap = getSnapshot(confirmed);
  return snap.version === version && snap.utxoToDecommit !== null;
}

export function matchesSnapshotDecommit(snap: Snapshot, tx: Uint8Array): boolean {
  const fromTx = utxoFromTx(tx);
  if (fromTx.length === 0) return false;
  if (snap.utxoToDecommit === null) return false;
  return utxoEqualsLists(fromTx, snap.utxoToDecommit);
}

export function finalizedDepositTxId(finalizedCommit: FinalizedSnapshot | null): Uint8Array | null {
  if (finalizedCommit === null) return null;
  return getSnapshot(finalizedCommit.snapshot).depositTxId;
}

export function retainConfirmedSettlement(
  slot: ChainSlot,
  version: bigint,
  confirmed: ConfirmedSnapshot,
  settles: boolean,
  previous: FinalizedSnapshot | null,
): FinalizedSnapshot | null {
  if (version === getSnapshot(confirmed).version + 1n && settles) {
    return { kind: "FinalizedSnapshot", snapshot: confirmed, observedAtSlot: slot };
  }
  return previous;
}

export function retainFinalizedCommit(
  slot: ChainSlot,
  depositTxId: Uint8Array,
  confirmed: ConfirmedSnapshot,
  retained: FinalizedSnapshot | null,
): FinalizedSnapshot | null {
  const claims = (s: ConfirmedSnapshot): boolean => {
    const id = getSnapshot(s).depositTxId;
    return id !== null && bytesEqual(id, depositTxId);
  };
  if (claims(confirmed)) return { kind: "FinalizedSnapshot", snapshot: confirmed, observedAtSlot: slot };
  if (retained !== null && claims(retained.snapshot)) {
    return { kind: "FinalizedSnapshot", snapshot: retained.snapshot, observedAtSlot: slot };
  }
  return retained;
}

export function retainFinalizedDecommit(
  slot: ChainSlot,
  newVersion: bigint,
  confirmed: ConfirmedSnapshot,
  retained: FinalizedSnapshot | null,
): FinalizedSnapshot | null {
  const settles = (s: ConfirmedSnapshot): boolean => {
    const snap = getSnapshot(s);
    return snap.utxoToDecommit !== null && snap.version + 1n === newVersion;
  };
  if (settles(confirmed)) return { kind: "FinalizedSnapshot", snapshot: confirmed, observedAtSlot: slot };
  if (retained !== null && settles(retained.snapshot)) {
    return { kind: "FinalizedSnapshot", snapshot: retained.snapshot, observedAtSlot: slot };
  }
  return retained;
}

export interface FinalizedSnapshot {
  readonly kind: "FinalizedSnapshot";
  readonly snapshot: ConfirmedSnapshot;
  readonly observedAtSlot: ChainSlot;
}

export function writeFinalizedSnapshot(w: CborWriter, value: FinalizedSnapshot): void {
  writeTag(w, "FinalizedSnapshot");
  writeConfirmedSnapshot(w, value.snapshot);
  writeChainSlot(w, value.observedAtSlot);
}

export function decodeFinalizedSnapshot(reader: FlatTokenReader, context: string): FinalizedSnapshot {
  const tag = reader.readText(context);
  if (tag !== "FinalizedSnapshot") {
    throw new WireTagError(`${context}: expected tag "FinalizedSnapshot", got "${tag}"`);
  }
  const snapshot = decodeConfirmedSnapshot(reader);
  const observedAtSlot = decodeChainSlot(reader, `${context}.observedAtSlot`);
  return { kind: "FinalizedSnapshot", snapshot, observedAtSlot };
}

export interface SnapshotState {
  readonly version: bigint;
  readonly chainSlot: ChainSlot;
  readonly confirmed: ConfirmedSnapshot;
  readonly seen: SeenSnapshot;
  readonly finalizedCommit: FinalizedSnapshot | null;
  readonly finalizedDecommit: FinalizedSnapshot | null;
}

// ---------------------------------------------------------------------------
// SeenSnapshot + codecs
// ---------------------------------------------------------------------------

export interface CachedSnapshot {
  readonly kind: "CachedSnapshot";
  readonly snapshot: Snapshot;
}

export function cacheSnapshot(snapshot: Snapshot): CachedSnapshot {
  return { kind: "CachedSnapshot", snapshot };
}

export function cachedSnapshotOf(seen: Extract<SeenSnapshot, { kind: "SeenSnapshot" }>): Snapshot {
  return seen.cachedSnapshot.snapshot;
}

export type SeenSnapshot =
  | { readonly kind: "NoSeenSnapshot" }
  | { readonly kind: "LastSeenSnapshot"; readonly lastSeen: bigint }
  | { readonly kind: "RequestedSnapshot"; readonly lastSeen: bigint; readonly requested: bigint }
  | {
      readonly kind: "AwaitingSnapshotTransactions";
      readonly lastSeen: bigint;
      readonly requested: bigint;
      readonly transactionIds: readonly Uint8Array[];
    }
  | {
      readonly kind: "SeenSnapshot";
      readonly cachedSnapshot: CachedSnapshot;
      readonly signatories: Signatories;
    };

/** Map Party -> Signature keyed by party vkey hex; preserves Haskell ordering via compareParties. */
export type Signatories = ReadonlyMap<string, Signature>;

export function emptySignatories(): Signatories {
  return new Map();
}

export function mkSeenSnapshot(snapshot: Snapshot, signatories: Signatories): SeenSnapshot {
  return { kind: "SeenSnapshot", cachedSnapshot: cacheSnapshot(snapshot), signatories };
}

export function seenSnapshotNumber(seen: SeenSnapshot): bigint {
  switch (seen.kind) {
    case "NoSeenSnapshot":
      return 0n;
    case "LastSeenSnapshot":
    case "RequestedSnapshot":
    case "AwaitingSnapshotTransactions":
      return seen.lastSeen;
    case "SeenSnapshot":
      return seen.cachedSnapshot.snapshot.number;
    default: {
      const exhaustive: never = seen;
      throw new HeadLogicShapeErrorCtor(`seenSnapshotNumber: unknown kind ${String(exhaustive)}`);
    }
  }
}

export function snapshotInFlight(seen: SeenSnapshot): boolean {
  switch (seen.kind) {
    case "NoSeenSnapshot":
    case "LastSeenSnapshot":
      return false;
    case "RequestedSnapshot":
    case "AwaitingSnapshotTransactions":
    case "SeenSnapshot":
      return true;
    default: {
      const exhaustive: never = seen;
      throw new HeadLogicShapeErrorCtor(`snapshotInFlight: unknown kind ${String(exhaustive)}`);
    }
  }
}

export function isCollectingAcks(seen: SeenSnapshot): boolean {
  return seen.kind === "SeenSnapshot";
}

export function writePartyMap(w: CborWriter, signatories: Signatories): void {
  const entries = [...signatories.entries()]
    .map(([vkey, signature]) => ({ party: new Party(vkey), signature }))
    .sort((a, b) => compareParties(a.party, b.party));
  w.mapHeader(entries.length);
  for (const entry of entries) {
    writeParty(w, entry.party);
    writeSignature(w, entry.signature);
  }
}

export function readPartyMap(reader: FlatTokenReader, context: string): Signatories {
  const header = reader.readMapHeader(context);
  if (header.indefinite) throw new WireShapeError(`${context}: indefinite map unsupported for signatories`);
  const out = new Map<string, Uint8Array>();
  for (let i = 0; i < header.length; i += 1) {
    const party = decodeParty(reader);
    const signature = decodeSignature(reader);
    if (out.has(party.vkey)) {
      throw new WireShapeError(`${context}: duplicate party ${party.vkey}`);
    }
    out.set(party.vkey, signature);
  }
  return out;
}

export function writeSeenSnapshot(w: CborWriter, seen: SeenSnapshot): void {
  switch (seen.kind) {
    case "NoSeenSnapshot":
      writeTag(w, "NoSeenSnapshot");
      return;
    case "LastSeenSnapshot":
      writeTag(w, "LastSeenSnapshot");
      writeSnapshotNumber(w, snapshotNumber(seen.lastSeen));
      return;
    case "RequestedSnapshot":
      writeTag(w, "RequestedSnapshot");
      writeSnapshotNumber(w, snapshotNumber(seen.lastSeen));
      writeSnapshotNumber(w, snapshotNumber(seen.requested));
      return;
    case "AwaitingSnapshotTransactions":
      writeTag(w, "AwaitingSnapshotTransactions");
      writeSnapshotNumber(w, snapshotNumber(seen.lastSeen));
      writeSnapshotNumber(w, snapshotNumber(seen.requested));
      w.beginIndefArray();
      for (const txId of seen.transactionIds) writeTxId(w, txId);
      w.endIndefArray();
      return;
    case "SeenSnapshot":
      writeTag(w, "SeenSnapshot");
      writeSnapshot(w, seen.cachedSnapshot.snapshot);
      writePartyMap(w, seen.signatories);
      return;
    default: {
      const exhaustive: never = seen;
      throw new WireTagError(`SeenSnapshot: unknown kind ${String(exhaustive)}`);
    }
  }
}

export function decodeSeenSnapshot(reader: FlatTokenReader, context: string): SeenSnapshot {
  const tag = reader.readText(context);
  switch (tag) {
    case "NoSeenSnapshot":
      return { kind: "NoSeenSnapshot" };
    case "LastSeenSnapshot": {
      const lastSeen = decodeSnapshotNumber(reader);
      return { kind: "LastSeenSnapshot", lastSeen };
    }
    case "RequestedSnapshot": {
      const lastSeen = decodeSnapshotNumber(reader);
      const requested = decodeSnapshotNumber(reader);
      return { kind: "RequestedSnapshot", lastSeen, requested };
    }
    case "AwaitingSnapshotTransactions": {
      const lastSeen = decodeSnapshotNumber(reader);
      const requested = decodeSnapshotNumber(reader);
      const transactionIds = readListFlat(reader, `${context}.transactionIds`, (r) =>
        r.readBytes(`${context}.transactionIds[]`, 32),
      );
      return { kind: "AwaitingSnapshotTransactions", lastSeen, requested, transactionIds };
    }
    case "SeenSnapshot": {
      const snap = decodeSnapshot(reader);
      const signatories = readPartyMap(reader, `${context}.signatories`);
      return mkSeenSnapshot(snap, signatories);
    }
    default:
      throw new WireTagError(`${context}: unknown SeenSnapshot tag "${tag}"`);
  }
}

export function encodeSeenSnapshot(seen: SeenSnapshot): Uint8Array {
  return encodeWith((w) => writeSeenSnapshot(w, seen));
}

export function decodeSeenSnapshotList(bytes: Uint8Array): SeenSnapshot[] {
  return decodeFlatList(bytes, "SeenSnapshot samples", decodeSeenSnapshot);
}

export function encodeSeenSnapshotList(samples: readonly SeenSnapshot[]): Uint8Array {
  return encodeFlatList(samples, (w, seen) => writeSeenSnapshot(w, seen));
}

// ---------------------------------------------------------------------------
// CoordinatedHeadState + HeadState model
// ---------------------------------------------------------------------------

export type TxMap = ReadonlyMap<string, Uint8Array>;

export interface CoordinatedHeadState {
  readonly localUTxO: SnapshotUTxO;
  readonly localTxs: readonly Uint8Array[];
  readonly allTxs: TxMap;
  readonly confirmedSnapshot: ConfirmedSnapshot;
  readonly seenSnapshot: SeenSnapshot;
  readonly currentDepositTxId: Uint8Array | null;
  readonly decommitTx: Uint8Array | null;
  readonly version: bigint;
  readonly finalizedCommit: FinalizedSnapshot | null;
  readonly finalizedDecommit: FinalizedSnapshot | null;
}

export interface IdleState {
  readonly kind: "IdleState";
  readonly chainState: ChainStateAt;
}

export interface FinalizedState {
  readonly kind: "FinalizedState";
  readonly headId: HeadId;
  readonly chainState: ChainStateAt;
}

export interface OpenState {
  readonly kind: "OpenState";
  readonly parameters: HeadParameters;
  readonly coordinatedHeadState: CoordinatedHeadState;
  readonly chainState: ChainStateAt;
  readonly headId: HeadId;
  readonly headSeed: HeadSeed;
}

export interface ClosedState {
  readonly kind: "ClosedState";
  readonly parameters: HeadParameters;
  readonly confirmedSnapshot: ConfirmedSnapshot;
  readonly contestationDeadline: UtcTime;
  readonly readyToFanoutSent: boolean;
  readonly chainState: ChainStateAt;
  readonly headId: HeadId;
  readonly headSeed: HeadSeed;
  readonly version: bigint;
  readonly unconfirmedSnapshot: Snapshot | null;
}

export interface PartialFanoutState {
  readonly kind: "PartialFanoutState";
  readonly parameters: HeadParameters;
  readonly confirmedSnapshot: ConfirmedSnapshot;
  readonly contestationDeadline: UtcTime;
  readonly chainState: ChainStateAt;
  readonly headId: HeadId;
  readonly headSeed: HeadSeed;
  readonly version: bigint;
  readonly remainingOutputs: SnapshotUTxO;
  readonly distributedOutputs: SnapshotUTxO;
  readonly mode: FanoutMode;
  readonly fanoutDatum: OnChainFanoutDatum;
  readonly readyToFanoutSent: boolean;
  readonly unconfirmedSnapshot: Snapshot | null;
}

export type HeadState =
  | { readonly kind: "Idle"; readonly state: IdleState }
  | { readonly kind: "Open"; readonly state: OpenState }
  | { readonly kind: "Closed"; readonly state: ClosedState }
  | { readonly kind: "FanoutProgress"; readonly state: PartialFanoutState }
  | { readonly kind: "Finalized"; readonly state: FinalizedState };

export function idleHead(chainState: ChainStateAt): HeadState {
  return { kind: "Idle", state: { kind: "IdleState", chainState } };
}

export function finalizedHead(headId: HeadId, chainState: ChainStateAt): HeadState {
  return { kind: "Finalized", state: { kind: "FinalizedState", headId, chainState } };
}

export function emptyCoordinatedHeadState(headId: HeadId): CoordinatedHeadState {
  return {
    localUTxO: [],
    localTxs: [],
    allTxs: new Map(),
    confirmedSnapshot: { kind: "InitialSnapshot", headId },
    seenSnapshot: { kind: "NoSeenSnapshot" },
    currentDepositTxId: null,
    decommitTx: null,
    version: 0n,
    finalizedCommit: null,
    finalizedDecommit: null,
  };
}

export function openState(
  parameters: HeadParameters,
  coordinatedHeadState: CoordinatedHeadState,
  chainState: ChainStateAt,
  headId: HeadId,
  headSeed: HeadSeed,
): HeadState {
  return {
    kind: "Open",
    state: { kind: "OpenState", parameters, coordinatedHeadState, chainState, headId, headSeed },
  };
}

export function closedToPartialFanout(
  closed: ClosedState,
  remainingOutputs: SnapshotUTxO,
  distributedOutputs: SnapshotUTxO,
  mode: FanoutMode,
  fanoutDatum: OnChainFanoutDatum,
): PartialFanoutState {
  return {
    kind: "PartialFanoutState",
    parameters: closed.parameters,
    confirmedSnapshot: closed.confirmedSnapshot,
    contestationDeadline: closed.contestationDeadline,
    chainState: closed.chainState,
    headId: closed.headId,
    headSeed: closed.headSeed,
    version: closed.version,
    remainingOutputs,
    distributedOutputs,
    mode,
    fanoutDatum,
    readyToFanoutSent: closed.readyToFanoutSent,
    unconfirmedSnapshot: closed.unconfirmedSnapshot,
  };
}

export function fanoutProgressToClosed(pfs: PartialFanoutState): ClosedState {
  return {
    kind: "ClosedState",
    parameters: pfs.parameters,
    confirmedSnapshot: pfs.confirmedSnapshot,
    contestationDeadline: pfs.contestationDeadline,
    readyToFanoutSent: pfs.readyToFanoutSent,
    chainState: pfs.chainState,
    headId: pfs.headId,
    headSeed: pfs.headSeed,
    version: pfs.version,
    unconfirmedSnapshot: pfs.unconfirmedSnapshot,
  };
}

export function getClosedState(state: HeadState): ClosedState | null {
  if (state.kind === "Closed") return state.state;
  if (state.kind === "FanoutProgress" && state.state.fanoutDatum === "DatumClosed") {
    return fanoutProgressToClosed(state.state);
  }
  return null;
}

/** `recordedSelectionMode`: AutoDrain if datum Closed and selection equals remaining outputs. */
export function recordedSelectionMode(
  datum: OnChainFanoutDatum,
  remainingOutputs: SnapshotUTxO,
  selection: SnapshotUTxO,
): FanoutMode {
  if (datum === "DatumClosed" && sameOutputs(remainingOutputs, selection)) {
    return autoDrain;
  }
  return distributingSelection(selection);
}

function outputContentKeys(utxo: SnapshotUTxO): string[] {
  return utxo.map((entry) => bytesToHex(txOutElementBytes(entry.resolved))).sort();
}

function txOutElementBytes(out: TxOut): Uint8Array {
  // Snapshot outputs are already TxOut values; hashing their CBOR encoding gives
  // content equality independent of the TxIn key.
  const encoded = encodeWith((w) => {
    const bytes = Cbor.encode((out as unknown as { toCborObj(): CborObj }).toCborObj());
    w.raw(bytes);
  });
  return encoded;
}

/** `sameOutputs`: equal content multisets, ignoring TxIn names. */
export function sameOutputs(a: SnapshotUTxO, b: SnapshotUTxO): boolean {
  if (a === b) return true;
  if (a.length !== b.length) return false;
  const ka = outputContentKeys(a);
  const kb = outputContentKeys(b);
  for (let i = 0; i < ka.length; i += 1) {
    if (ka[i] !== kb[i]) return false;
  }
  return true;
}

export function utxoEqualsLists(a: SnapshotUTxO, b: SnapshotUTxO): boolean {
  if (a.length !== b.length) return false;
  const sa = [...a].sort((x, y) => UTxO.sort(x, y));
  const sb = [...b].sort((x, y) => UTxO.sort(x, y));
  for (let i = 0; i < sa.length; i += 1) {
    if (utxoKey(sa[i]!) !== utxoKey(sb[i]!)) return false;
    if (!utxoEntryContentEqual(sa[i]!, sb[i]!)) return false;
  }
  return true;
}

function utxoEntryContentEqual(a: UTxO, b: UTxO): boolean {
  return bytesEqual(txOutElementBytes(a.resolved), txOutElementBytes(b.resolved));
}

// HeadState codecs ----------------------------------------------------------

export function writeHeadState(w: CborWriter, state: HeadState): void {
  switch (state.kind) {
    case "Idle":
      writeTag(w, "Idle");
      writeTag(w, "IdleState");
      writeChainStateAt(w, state.state.chainState);
      return;
    case "Open":
      writeTag(w, "Open");
      writeTag(w, "OpenState");
      writeHeadParameters(w, state.state.parameters);
      writeCoordinatedHeadState(w, state.state.coordinatedHeadState);
      writeChainStateAt(w, state.state.chainState);
      writeHeadId(w, state.state.headId);
      writeHeadSeed(w, state.state.headSeed);
      return;
    case "Closed":
      writeTag(w, "Closed");
      writeTag(w, "ClosedState");
      writeClosedStateBody(w, state.state);
      return;
    case "FanoutProgress":
      writeTag(w, "FanoutProgress");
      writeTag(w, "PartialFanoutState");
      writePartialFanoutStateBody(w, state.state);
      return;
    case "Finalized":
      writeTag(w, "Finalized");
      writeTag(w, "FinalizedState");
      writeHeadId(w, state.state.headId);
      writeChainStateAt(w, state.state.chainState);
      return;
    default: {
      const exhaustive: never = state;
      throw new WireTagError(`HeadState: unknown kind ${String(exhaustive)}`);
    }
  }
}

function writeCoordinatedHeadState(w: CborWriter, chs: CoordinatedHeadState): void {
  writeTag(w, "CoordinatedHeadState");
  writeSnapshotUTxO(w, chs.localUTxO);
  // localTxs :: Seq tx is a definite-length list (cardano-binary/seq instance).
  writeSeqTx(w, chs.localTxs);
  // allTxs :: Map TxId tx is a definite map.
  const allKeys = [...chs.allTxs.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  w.mapHeader(allKeys.length);
  for (const key of allKeys) {
    w.bytes(Uint8Array.from(Buffer.from(key, "hex")));
    writeTx(w, chs.allTxs.get(key)!);
  }
  writeConfirmedSnapshot(w, chs.confirmedSnapshot);
  writeSeenSnapshot(w, chs.seenSnapshot);
  writeMaybe(w, chs.currentDepositTxId, writeTxId);
  writeMaybe(w, chs.decommitTx, writeTx);
  writeSnapshotVersion(w, snapshotVersion(chs.version));
  writeMaybe(w, chs.finalizedCommit, writeFinalizedSnapshot);
  writeMaybe(w, chs.finalizedDecommit, writeFinalizedSnapshot);
}

function decodeAllTxs(reader: FlatTokenReader, context: string): Map<string, Uint8Array> {
  const header = reader.readMapHeader(context);
  if (header.indefinite) throw new WireShapeError(`${context}: indefinite map unsupported for allTxs`);
  const out = new Map<string, Uint8Array>();
  for (let i = 0; i < header.length; i += 1) {
    const id = reader.readBytes(`${context}[${i}].key`, 32);
    const key = txIdKey(id);
    const tx = decodeTx(reader, `${context}[${key}]`);
    if (out.has(key)) throw new WireShapeError(`${context}: duplicate TxId ${key}`);
    out.set(key, tx);
  }
  return out;
}

export function writeSeqTx(w: CborWriter, txs: readonly Uint8Array[]): void {
  w.arrayHeader(txs.length);
  for (const tx of txs) writeTx(w, tx);
}

export function readSeqTx(reader: FlatTokenReader, context: string): Uint8Array[] {
  const header = reader.readArrayHeader(context);
  if (header.indefinite) {
    // Accept indefinite sequences too; encoded as a list of tx items.
    const out: Uint8Array[] = [];
    while (!reader.consumeBreak(context)) out.push(decodeTx(reader, `${context}[]`));
    return out;
  }
  const out: Uint8Array[] = [];
  for (let i = 0; i < header.length; i += 1) out.push(decodeTx(reader, `${context}[${i}]`));
  return out;
}

function decodeCoordinatedHeadState(reader: FlatTokenReader, context: string): CoordinatedHeadState {
  const tag = reader.readText(context);
  if (tag !== "CoordinatedHeadState") {
    throw new WireTagError(`${context}: expected tag "CoordinatedHeadState", got "${tag}"`);
  }
  const localUTxO = readUtxo(reader, `${context}.localUTxO`);
  const localTxs = readSeqTx(reader, `${context}.localTxs`);
  const allTxs = decodeAllTxs(reader, `${context}.allTxs`);
  const confirmedSnapshot = decodeConfirmedSnapshot(reader);
  const seenSnapshot = decodeSeenSnapshot(reader, `${context}.seenSnapshot`);
  const currentDepositTxId = readMaybeFlat(reader, `${context}.currentDepositTxId`, (r) =>
    r.readBytes(`${context}.currentDepositTxId`, 32),
  );
  const decommitTx = readMaybeFlat(reader, `${context}.decommitTx`, (r) =>
    decodeTx(r, `${context}.decommitTx`),
  );
  const version = decodeSnapshotVersion(reader);
  const finalizedCommit = readMaybeFlat(reader, `${context}.finalizedCommit`, (r) =>
    decodeFinalizedSnapshot(r, `${context}.finalizedCommit`),
  );
  const finalizedDecommit = readMaybeFlat(reader, `${context}.finalizedDecommit`, (r) =>
    decodeFinalizedSnapshot(r, `${context}.finalizedDecommit`),
  );
  return {
    localUTxO,
    localTxs,
    allTxs,
    confirmedSnapshot,
    seenSnapshot,
    currentDepositTxId,
    decommitTx,
    version,
    finalizedCommit,
    finalizedDecommit,
  };
}

function writeClosedStateBody(w: CborWriter, st: ClosedState): void {
  writeHeadParameters(w, st.parameters);
  writeConfirmedSnapshot(w, st.confirmedSnapshot);
  writeUtcTime(w, st.contestationDeadline);
  w.rawByte(st.readyToFanoutSent ? 0xf5 : 0xf4);
  writeChainStateAt(w, st.chainState);
  writeHeadId(w, st.headId);
  writeHeadSeed(w, st.headSeed);
  writeSnapshotVersion(w, snapshotVersion(st.version));
  writeMaybe(w, st.unconfirmedSnapshot, writeSnapshot);
}

function decodeClosedStateBody(reader: FlatTokenReader, context: string): Omit<ClosedState, "kind"> {
  const parameters = decodeHeadParameters(reader);
  const confirmedSnapshot = decodeConfirmedSnapshot(reader);
  const contestationDeadline = decodeUtcTime(reader, `${context}.contestationDeadline`);
  const readyToFanoutSent = reader.readBool(`${context}.readyToFanoutSent`);
  const chainState = decodeChainStateAt(reader, `${context}.chainState`);
  const headId = decodeHeadId(reader);
  const headSeed = decodeHeadSeed(reader, `${context}.headSeed`);
  const version = decodeSnapshotVersion(reader);
  const unconfirmedSnapshot = readMaybeFlat(reader, `${context}.unconfirmedSnapshot`, (r) =>
    decodeSnapshot(r),
  );
  return {
    parameters,
    confirmedSnapshot,
    contestationDeadline,
    readyToFanoutSent,
    chainState,
    headId,
    headSeed,
    version,
    unconfirmedSnapshot,
  };
}

function writePartialFanoutStateBody(w: CborWriter, st: PartialFanoutState): void {
  writeHeadParameters(w, st.parameters);
  writeConfirmedSnapshot(w, st.confirmedSnapshot);
  writeUtcTime(w, st.contestationDeadline);
  writeChainStateAt(w, st.chainState);
  writeHeadId(w, st.headId);
  writeHeadSeed(w, st.headSeed);
  writeSnapshotVersion(w, snapshotVersion(st.version));
  writeSnapshotUTxO(w, st.remainingOutputs);
  writeSnapshotUTxO(w, st.distributedOutputs);
  writeFanoutMode(w, st.mode);
  writeOnChainFanoutDatum(w, st.fanoutDatum);
  w.rawByte(st.readyToFanoutSent ? 0xf5 : 0xf4);
  writeMaybe(w, st.unconfirmedSnapshot, writeSnapshot);
}

function decodePartialFanoutStateBody(reader: FlatTokenReader, context: string): Omit<PartialFanoutState, "kind"> {
  const parameters = decodeHeadParameters(reader);
  const confirmedSnapshot = decodeConfirmedSnapshot(reader);
  const contestationDeadline = decodeUtcTime(reader, `${context}.contestationDeadline`);
  const chainState = decodeChainStateAt(reader, `${context}.chainState`);
  const headId = decodeHeadId(reader);
  const headSeed = decodeHeadSeed(reader, `${context}.headSeed`);
  const version = decodeSnapshotVersion(reader);
  const remainingOutputs = readUtxo(reader, `${context}.remainingOutputs`);
  const distributedOutputs = readUtxo(reader, `${context}.distributedOutputs`);
  const mode = decodeFanoutMode(reader, `${context}.mode`);
  const fanoutDatum = decodeOnChainFanoutDatum(reader, `${context}.fanoutDatum`);
  const readyToFanoutSent = reader.readBool(`${context}.readyToFanoutSent`);
  const unconfirmedSnapshot = readMaybeFlat(reader, `${context}.unconfirmedSnapshot`, (r) =>
    decodeSnapshot(r),
  );
  return {
    parameters,
    confirmedSnapshot,
    contestationDeadline,
    chainState,
    headId,
    headSeed,
    version,
    remainingOutputs,
    distributedOutputs,
    mode,
    fanoutDatum,
    readyToFanoutSent,
    unconfirmedSnapshot,
  };
}

export function decodeHeadState(reader: FlatTokenReader, context: string): HeadState {
  const tag = reader.readText(context);
  switch (tag) {
    case "Idle": {
      const innerTag = reader.readText(`${context}.state`);
      if (innerTag !== "IdleState") {
        throw new WireTagError(`${context}.state: expected tag "IdleState", got "${innerTag}"`);
      }
      return { kind: "Idle", state: { kind: "IdleState", chainState: decodeChainStateAt(reader, `${context}.chainState`) } };
    }
    case "Open": {
      const innerTag = reader.readText(`${context}.state`);
      if (innerTag !== "OpenState") {
        throw new WireTagError(`${context}.state: expected tag "OpenState", got "${innerTag}"`);
      }
      const parameters = decodeHeadParameters(reader);
      const coordinatedHeadState = decodeCoordinatedHeadState(reader, `${context}.coordinatedHeadState`);
      const chainState = decodeChainStateAt(reader, `${context}.chainState`);
      const headId = decodeHeadId(reader);
      const headSeed = decodeHeadSeed(reader, `${context}.headSeed`);
      return {
        kind: "Open",
        state: {
          kind: "OpenState",
          parameters,
          coordinatedHeadState,
          chainState,
          headId,
          headSeed,
        },
      };
    }
    case "Closed": {
      const innerTag = reader.readText(`${context}.state`);
      if (innerTag !== "ClosedState") {
        throw new WireTagError(`${context}.state: expected tag "ClosedState", got "${innerTag}"`);
      }
      return { kind: "Closed", state: { kind: "ClosedState", ...decodeClosedStateBody(reader, `${context}.state`) } };
    }
    case "FanoutProgress": {
      const innerTag = reader.readText(`${context}.state`);
      if (innerTag !== "PartialFanoutState") {
        throw new WireTagError(`${context}.state: expected tag "PartialFanoutState", got "${innerTag}"`);
      }
      return {
        kind: "FanoutProgress",
        state: { kind: "PartialFanoutState", ...decodePartialFanoutStateBody(reader, `${context}.state`) },
      };
    }
    case "Finalized": {
      const innerTag = reader.readText(`${context}.state`);
      if (innerTag !== "FinalizedState") {
        throw new WireTagError(`${context}.state: expected tag "FinalizedState", got "${innerTag}"`);
      }
      const headId = decodeHeadId(reader);
      const chainState = decodeChainStateAt(reader, `${context}.chainState`);
      return { kind: "Finalized", state: { kind: "FinalizedState", headId, chainState } };
    }
    default:
      throw new WireTagError(`${context}: unknown HeadState tag "${tag}"`);
  }
}

export function encodeHeadState(state: HeadState): Uint8Array {
  return encodeWith((w) => writeHeadState(w, state));
}

export function decodeHeadStateBytes(bytes: Uint8Array): HeadState {
  return decodeSingleFlat(bytes, "HeadState", decodeHeadState);
}

export function decodeHeadStateList(bytes: Uint8Array): HeadState[] {
  return decodeFlatList(bytes, "HeadState samples", decodeHeadState);
}

export function encodeHeadStateList(samples: readonly HeadState[]): Uint8Array {
  return encodeFlatList(samples, (w, state) => writeHeadState(w, state));
}

// ---------------------------------------------------------------------------
// HeadState helpers (Hydra.HeadLogic.State)
// ---------------------------------------------------------------------------

export function getChainState(state: HeadState): ChainStateAt {
  switch (state.kind) {
    case "Idle":
    case "Open":
    case "Closed":
    case "FanoutProgress":
    case "Finalized":
      return state.state.chainState;
    default: {
      const exhaustive: never = state;
      throw new HeadLogicShapeErrorCtor(`getChainState: unknown kind ${String(exhaustive)}`);
    }
  }
}

export function getHeadParameters(state: HeadState): HeadParameters | null {
  switch (state.kind) {
    case "Idle":
    case "Finalized":
      return null;
    case "Open":
    case "Closed":
    case "FanoutProgress":
      return state.state.parameters;
  }
}

export function canOpenHead(state: HeadState, newHeadId: HeadId): boolean {
  switch (state.kind) {
    case "Idle":
      return true;
    case "Finalized":
      return !state.state.headId.equals(newHeadId);
    case "Open":
    case "Closed":
    case "FanoutProgress":
      return false;
  }
}

export function headIdOf(state: HeadState): HeadId | null {
  switch (state.kind) {
    case "Idle":
      return null;
    case "Open":
    case "Closed":
    case "FanoutProgress":
    case "Finalized":
      return state.state.headId;
  }
}

export function headSeedOf(state: HeadState): HeadSeed | null {
  switch (state.kind) {
    case "Open":
    case "Closed":
    case "FanoutProgress":
      return state.state.headSeed;
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------
// NodeState + deposits helpers
// ---------------------------------------------------------------------------

export type NodeState =
  | {
      readonly kind: "NodeInSync";
      readonly headState: HeadState;
      readonly deposits: TrackedDeposits;
      readonly chainPointTime: ChainPointTime;
    }
  | {
      readonly kind: "NodeCatchingUp";
      readonly headState: HeadState;
      readonly deposits: TrackedDeposits;
      readonly chainPointTime: ChainPointTime;
    };

export function nodeInSync(
  headState: HeadState,
  deposits: TrackedDeposits,
  chainPointTime: ChainPointTime,
): NodeState {
  return { kind: "NodeInSync", headState, deposits, chainPointTime };
}

export function nodeCatchingUp(
  headState: HeadState,
  deposits: TrackedDeposits,
  chainPointTime: ChainPointTime,
): NodeState {
  return { kind: "NodeCatchingUp", headState, deposits, chainPointTime };
}

export function syncedStatus(node: NodeState): "InSync" | "CatchingUp" {
  return node.kind === "NodeInSync" ? "InSync" : "CatchingUp";
}

export function initialChainPointTime(chainState: ChainStateAt): ChainPointTime {
  return {
    currentSlot: chainStateSlot(chainState),
    currentChainTime: initialChainTime,
    drift: 0n,
  };
}

export function initNodeState(chainState: ChainStateAt): NodeState {
  return {
    kind: "NodeCatchingUp",
    headState: idleHead(chainState),
    deposits: new Map(),
    chainPointTime: initialChainPointTime(chainState),
  };
}

export const depositRetentionHorizon = 129600n;

export function pruneConsumedDeposits(slot: ChainSlot, deposits: TrackedDeposits): TrackedDeposits {
  const cutoff = slot > depositRetentionHorizon ? slot - depositRetentionHorizon : 0n;
  const out = new Map<string, TrackedDeposit>();
  for (const [key, tracked] of deposits) {
    if (tracked.consumedAt === null || tracked.consumedAt > cutoff) {
      out.set(key, tracked);
    }
  }
  return out;
}

/** `Deposit.record`: re-recording resets the tracked lifecycle. */
export function recordTrackedDeposit(
  slot: ChainSlot,
  deposit: Deposit,
): (current: TrackedDeposit | undefined) => TrackedDeposit {
  return (_current) => ({ deposit, recordedAt: slot, consumedAt: null });
}

/** `Deposit.update`. */
export function updateTrackedDeposit(deposit: Deposit): (current: TrackedDeposit | undefined) => TrackedDeposit | undefined {
  return (current) => (current === undefined ? undefined : { ...current, deposit });
}

/** `Deposit.consume`: stamp consumedAt unconditionally (absent stays absent). */
export function consumeTrackedDeposit(
  slot: ChainSlot,
): (current: TrackedDeposit | undefined) => TrackedDeposit | undefined {
  return (current) => (current === undefined ? undefined : { ...current, consumedAt: slot });
}

/** `Deposit.rollback`: rewind to slot; drops deposit recorded later, filters consumedAt. */
export function rollbackTrackedDeposit(
  slot: ChainSlot,
  current: TrackedDeposit | undefined,
): TrackedDeposit | undefined {
  if (current === undefined) return undefined;
  if (current.recordedAt > slot) return undefined;
  const consumedAt =
    current.consumedAt !== null && current.consumedAt <= slot ? current.consumedAt : null;
  return { ...current, consumedAt };
}

function mapAlter<K, V>(
  map: ReadonlyMap<K, V>,
  key: K,
  fn: (current: V | undefined) => V | undefined,
): Map<K, V> {
  const out = new Map(map);
  const current = map.get(key);
  const next = fn(current);
  if (next === undefined) out.delete(key);
  else out.set(key, next);
  return out;
}

export function recordDeposit(
  slot: ChainSlot,
  depositTxId: Uint8Array,
  deposit: Deposit,
  node: NodeState,
): NodeState {
  const key = txIdKey(depositTxId);
  const pruned = pruneConsumedDeposits(slot, node.deposits);
  const deposits = mapAlter(pruned, key, recordTrackedDeposit(slot, deposit));
  return { ...node, deposits };
}

export function consumeDeposit(
  slot: ChainSlot,
  depositTxId: Uint8Array,
  node: NodeState,
): NodeState {
  const key = txIdKey(depositTxId);
  const pruned = pruneConsumedDeposits(slot, node.deposits);
  const deposits = mapAlter(pruned, key, consumeTrackedDeposit(slot));
  return { ...node, deposits };
}

export function rollbackDeposits(slot: ChainSlot, node: NodeState): NodeState {
  const deposits = new Map<string, TrackedDeposit>();
  for (const [key, tracked] of node.deposits) {
    const next = rollbackTrackedDeposit(slot, tracked);
    if (next !== undefined) deposits.set(key, next);
  }
  return { ...node, deposits };
}

export function trackedFromPending(pending: PendingDeposits): TrackedDeposits {
  const out = new Map<string, TrackedDeposit>();
  for (const [key, deposit] of pending) {
    out.set(key, { deposit, recordedAt: 0n, consumedAt: null });
  }
  return out;
}

export function pendingDeposits(node: NodeState): PendingDeposits {
  const out = new Map<string, Deposit>();
  for (const [key, tracked] of node.deposits) {
    if (tracked.consumedAt === null) out.set(key, tracked.deposit);
  }
  return out;
}

export function depositsForHead(targetHeadId: HeadId, pending: PendingDeposits): PendingDeposits {
  const out = new Map<string, Deposit>();
  for (const [key, deposit] of pending) {
    if (deposit.headId.equals(targetHeadId)) out.set(key, deposit);
  }
  return out;
}

export function depositsForHeadWithoutFinalizedCommit(
  open: OpenState,
  pending: PendingDeposits,
): PendingDeposits {
  const out = new Map(depositsForHead(open.headId, pending));
  const finalized = finalizedDepositTxId(open.coordinatedHeadState.finalizedCommit);
  if (finalized !== null) out.delete(txIdKey(finalized));
  return out;
}

// NodeState codec -----------------------------------------------------------

export function writeNodeState(w: CborWriter, node: NodeState): void {
  switch (node.kind) {
    case "NodeInSync":
      writeTag(w, "NodeInSync");
      writeHeadState(w, node.headState);
      writeTrackedDeposits(w, node.deposits);
      writeChainPointTime(w, node.chainPointTime);
      return;
    case "NodeCatchingUp":
      writeTag(w, "NodeCatchingUp");
      writeHeadState(w, node.headState);
      writeTrackedDeposits(w, node.deposits);
      writeChainPointTime(w, node.chainPointTime);
      return;
    default: {
      const exhaustive: never = node;
      throw new WireTagError(`NodeState: unknown kind ${String(exhaustive)}`);
    }
  }
}

export function decodeNodeState(reader: FlatTokenReader, context: string): NodeState {
  const tag = reader.readText(context);
  if (tag !== "NodeInSync" && tag !== "NodeCatchingUp") {
    throw new WireTagError(`${context}: unknown NodeState tag "${tag}"`);
  }
  const headState = decodeHeadState(reader, `${context}.headState`);
  const deposits = readTrackedDeposits(reader, `${context}.deposits`);
  const chainPointTime = decodeChainPointTime(reader, `${context}.chainPointTime`);
  return tag === "NodeInSync"
    ? { kind: "NodeInSync", headState, deposits, chainPointTime }
    : { kind: "NodeCatchingUp", headState, deposits, chainPointTime };
}

export function encodeNodeState(node: NodeState): Uint8Array {
  return encodeWith((w) => writeNodeState(w, node));
}

export function decodeNodeStateBytes(bytes: Uint8Array): NodeState {
  return decodeSingleFlat(bytes, "NodeState", decodeNodeState);
}

export function decodeNodeStateList(bytes: Uint8Array): NodeState[] {
  return decodeFlatList(bytes, "NodeState samples", decodeNodeState);
}

export function encodeNodeStateList(samples: readonly NodeState[]): Uint8Array {
  return encodeFlatList(samples, (w, node) => writeNodeState(w, node));
}

// ---------------------------------------------------------------------------
// Snapshot coordination runtime state types (Snapshots/State + Topology)
// ---------------------------------------------------------------------------

export type SnapshotPhase = "AwaitingRequest" | "RequestSent" | "CollectingSignatures";

export const SNAPSHOT_TOPOLOGY: ReadonlyArray<{
  readonly from: SnapshotPhase;
  readonly to: readonly SnapshotPhase[];
}> = [
  { from: "AwaitingRequest", to: ["RequestSent", "CollectingSignatures"] },
  { from: "RequestSent", to: ["AwaitingRequest", "CollectingSignatures"] },
  { from: "CollectingSignatures", to: ["AwaitingRequest"] },
];

export interface SnapshotContext {
  readonly version: bigint;
  readonly chainSlot: ChainSlot;
  readonly confirmed: ConfirmedSnapshot;
  readonly finalizedCommit: FinalizedSnapshot | null;
  readonly finalizedDecommit: FinalizedSnapshot | null;
}

export interface Candidate {
  readonly cachedSnapshot: CachedSnapshot;
  readonly parties: readonly Party[];
}

export function issueCandidate(parties: readonly Party[], snap: Snapshot): Candidate {
  return { cachedSnapshot: cacheSnapshot(snap), parties };
}

export type SnapshotCoordinationState =
  | {
      readonly phase: "AwaitingRequest";
      readonly context: SnapshotContext;
      readonly lastSeen: bigint | null;
    }
  | {
      readonly phase: "RequestSent";
      readonly context: SnapshotContext;
      readonly mode: "requested";
      readonly lastSeen: bigint;
      readonly requested: bigint;
    }
  | {
      readonly phase: "RequestSent";
      readonly context: SnapshotContext;
      readonly mode: "awaiting";
      readonly lastSeen: bigint;
      readonly requested: bigint;
      readonly transactionIds: readonly Uint8Array[];
    }
  | {
      readonly phase: "CollectingSignatures";
      readonly context: SnapshotContext;
      readonly candidate: Candidate;
      readonly signatures: Signatories;
    };

export const LIFECYCLE_TOPOLOGY: ReadonlyArray<{
  readonly from: "Idle" | "Open" | "Closed" | "PartialFanout" | "Finalized";
  readonly to: readonly ("Idle" | "Open" | "Closed" | "PartialFanout" | "Finalized")[];
}> = [
  { from: "Idle", to: ["Open"] },
  { from: "Open", to: ["Open", "Closed"] },
  { from: "Closed", to: ["Closed", "PartialFanout", "Finalized"] },
  { from: "PartialFanout", to: ["PartialFanout", "Finalized"] },
  { from: "Finalized", to: [] },
];

export const LIFECYCLE_TRANSITION_LABELS: ReadonlyArray<{
  readonly from: string;
  readonly to: string;
  readonly label: string;
}> = [
  { from: "Idle", to: "Open", label: "Init" },
  { from: "Open", to: "Open", label: "Increment / Decrement" },
  { from: "Open", to: "Closed", label: "Close" },
  { from: "Closed", to: "Closed", label: "Contest" },
  { from: "Closed", to: "PartialFanout", label: "PartialFanout" },
  { from: "Closed", to: "Finalized", label: "Fanout" },
  { from: "PartialFanout", to: "PartialFanout", label: "PartialFanout" },
  { from: "PartialFanout", to: "Finalized", label: "FinalPartialFanout" },
];

export function snapshotContextOf(state: SnapshotCoordinationState): SnapshotContext {
  return state.context;
}

export function snapshotPhaseOf(state: SnapshotCoordinationState): SnapshotPhase {
  return state.phase;
}

export function snapshotProjection(state: SnapshotCoordinationState): SnapshotState {
  const context = state.context;
  const seen: SeenSnapshot =
    state.phase === "AwaitingRequest"
      ? state.lastSeen === null
        ? { kind: "NoSeenSnapshot" }
        : { kind: "LastSeenSnapshot", lastSeen: state.lastSeen }
      : state.phase === "RequestSent" && state.mode === "requested"
        ? { kind: "RequestedSnapshot", lastSeen: state.lastSeen, requested: state.requested }
        : state.phase === "RequestSent" && state.mode === "awaiting"
          ? {
              kind: "AwaitingSnapshotTransactions",
              lastSeen: state.lastSeen,
              requested: state.requested,
              transactionIds: state.transactionIds,
            }
          : mkSeenSnapshot(state.candidate.cachedSnapshot.snapshot, state.signatures);
  return {
    version: context.version,
    chainSlot: context.chainSlot,
    confirmed: context.confirmed,
    seen,
    finalizedCommit: context.finalizedCommit,
    finalizedDecommit: context.finalizedDecommit,
  };
}

/** Snapshots.State.restore: rebuild the phase state from the persisted SnapshotState. */
export function restoreSnapshots(
  parties: readonly Party[],
  state: SnapshotState,
): SnapshotCoordinationState {
  const context: SnapshotContext = {
    version: state.version,
    chainSlot: state.chainSlot,
    confirmed: state.confirmed,
    finalizedCommit: state.finalizedCommit,
    finalizedDecommit: state.finalizedDecommit,
  };
  switch (state.seen.kind) {
    case "NoSeenSnapshot":
      return { phase: "AwaitingRequest", context, lastSeen: null };
    case "LastSeenSnapshot":
      return { phase: "AwaitingRequest", context, lastSeen: state.seen.lastSeen };
    case "RequestedSnapshot":
      return {
        phase: "RequestSent",
        mode: "requested",
        context,
        lastSeen: state.seen.lastSeen,
        requested: state.seen.requested,
      };
    case "AwaitingSnapshotTransactions":
      return {
        phase: "RequestSent",
        mode: "awaiting",
        context,
        lastSeen: state.seen.lastSeen,
        requested: state.seen.requested,
        transactionIds: state.seen.transactionIds,
      };
    case "SeenSnapshot":
      return {
        phase: "CollectingSignatures",
        context,
        candidate: { cachedSnapshot: state.seen.cachedSnapshot, parties },
        signatures: state.seen.signatories,
      };
    default: {
      const exhaustive: never = state.seen;
      throw new HeadLogicShapeErrorCtor(`restoreSnapshots: unknown seen ${String(exhaustive)}`);
    }
  }
}

// ---------------------------------------------------------------------------
// Commits runtime state (Commits.hs)
// ---------------------------------------------------------------------------

export type CommitState =
  | { readonly kind: "Unselected" }
  | { readonly kind: "Selected"; readonly depositId: Uint8Array }
  | { readonly kind: "Approved"; readonly selected: Uint8Array | null };

export type CommitPhase = "NoCommit" | "CommitSelected" | "AwaitingCommitSettlement";

export type CommitUpdate =
  | { readonly kind: "CommitUnchanged" }
  | { readonly kind: "RecomputeCommitPhase" }
  | { readonly kind: "SelectDepositIfUnselected"; readonly depositId: Uint8Array }
  | { readonly kind: "SetDepositSelection"; readonly selection: Uint8Array | null }
  | { readonly kind: "DeselectDeposit"; readonly depositId: Uint8Array };

export function commitPhase(state: CommitState): CommitPhase {
  switch (state.kind) {
    case "Unselected":
      return "NoCommit";
    case "Selected":
      return "CommitSelected";
    case "Approved":
      return "AwaitingCommitSettlement";
  }
}

export function commitSelection(state: CommitState): Uint8Array | null {
  switch (state.kind) {
    case "Unselected":
      return null;
    case "Selected":
      return state.depositId;
    case "Approved":
      return state.selected;
  }
}

export function classifyCommit(snapshots: SnapshotState, selected: Uint8Array | null): CommitState {
  const snap = getSnapshot(snapshots.confirmed);
  if (snap.version === snapshots.version && snap.utxoToCommit !== null) {
    return { kind: "Approved", selected };
  }
  return selected === null ? { kind: "Unselected" } : { kind: "Selected", depositId: selected };
}

export function updateCommit(
  snapshots: SnapshotState,
  change: CommitUpdate,
  owned: CommitState,
): CommitState {
  const selected = commitSelection(owned);
  switch (change.kind) {
    case "CommitUnchanged":
      return owned;
    case "RecomputeCommitPhase":
      return classifyCommit(snapshots, selected);
    case "SelectDepositIfUnselected":
      return classifyCommit(snapshots, selected ?? change.depositId);
    case "SetDepositSelection":
      return classifyCommit(snapshots, change.selection);
    case "DeselectDeposit":
      return classifyCommit(
        snapshots,
        selected !== null && bytesEqual(selected, change.depositId) ? null : selected,
      );
    default: {
      const exhaustive: never = change;
      throw new HeadLogicShapeErrorCtor(`updateCommit: unknown change ${String(exhaustive)}`);
    }
  }
}

// ---------------------------------------------------------------------------
// Transactions runtime state (Transactions.hs)
// ---------------------------------------------------------------------------

export type DecommitPhase = "NoDecommit" | "DecommitPending" | "AwaitingDecommitSettlement";

export const DECOMMIT_TOPOLOGY: ReadonlyArray<{
  readonly from: DecommitPhase;
  readonly to: readonly DecommitPhase[];
}> = [
  { from: "NoDecommit", to: ["DecommitPending", "AwaitingDecommitSettlement"] },
  { from: "DecommitPending", to: ["NoDecommit", "AwaitingDecommitSettlement"] },
  { from: "AwaitingDecommitSettlement", to: ["NoDecommit"] },
];

export interface TransactionState {
  readonly localUTxO: SnapshotUTxO;
  readonly localTxs: readonly Uint8Array[];
  readonly allTxs: TxMap;
}

export type TransactionPhaseState =
  | { readonly phase: "NoDecommit"; readonly state: TransactionState }
  | { readonly phase: "DecommitPending"; readonly state: TransactionState; readonly tx: Uint8Array }
  | { readonly phase: "AwaitingDecommitSettlement"; readonly state: TransactionState; readonly tx: Uint8Array | null };

export type TransactionUpdate =
  | { readonly kind: "TransactionsUnchanged" }
  | {
      readonly kind: "RebuildFromSnapshot";
      readonly snapshot: Snapshot;
      readonly txs: readonly Uint8Array[];
      readonly deposit: Uint8Array | null;
    }
  | { readonly kind: "ReconcileConfirmedSnapshot" }
  | { readonly kind: "ResetTransactionState" }
  | { readonly kind: "TrySelectDeposit"; readonly depositId: Uint8Array; readonly deposit: Deposit }
  | { readonly kind: "ClearDepositSelection"; readonly depositId: Uint8Array }
  | { readonly kind: "CommitSettled"; readonly change: "VersionAdvanced" | "VersionNotAdvanced"; readonly depositId: Uint8Array; readonly deposited: SnapshotUTxO }
  | { readonly kind: "DecommitSettled"; readonly change: "VersionAdvanced" | "VersionNotAdvanced" }
  | { readonly kind: "ReplayTransactionApplication"; readonly tx: Uint8Array }
  | { readonly kind: "ReplayPendingDecommit"; readonly tx: Uint8Array }
  | { readonly kind: "ReleaseTransactions"; readonly ids: readonly Uint8Array[] };

export function transactionPhase(state: TransactionPhaseState): DecommitPhase {
  return state.phase;
}

export function initialTransactionPhase(
  snapshots: SnapshotState,
  initial: TransactionState,
  initialDecommit: Uint8Array | null,
): TransactionPhaseState {
  if (settlingDecommit(snapshots.version, snapshots.confirmed)) {
    return { phase: "AwaitingDecommitSettlement", state: initial, tx: initialDecommit };
  }
  if (initialDecommit !== null) {
    return { phase: "DecommitPending", state: initial, tx: initialDecommit };
  }
  return { phase: "NoDecommit", state: initial };
}

/** `requestUTxO`: settled UTxO of the snapshot being collected or the confirmed one. */
export function requestUTxO(snapshots: SnapshotState): SnapshotUTxO {
  if (snapshots.seen.kind === "SeenSnapshot") {
    return settledUTxO(snapshots.version, snapshots.seen.cachedSnapshot.snapshot);
  }
  return settledUTxO(snapshots.version, getSnapshot(snapshots.confirmed));
}

export function reserveUTxO(local: TransactionState, tx: Uint8Array): TransactionState {
  // applyTxTo tx localUTxO `withoutUTxO` utxoFromTx tx
  return {
    ...local,
    localUTxO: utxoWithoutUTxO(applyTxToUTxO(tx, local.localUTxO), utxoFromTx(tx)),
  };
}

// ---------------------------------------------------------------------------
// Deposit machine (State/Deposits.hs)
// ---------------------------------------------------------------------------

export interface DepositOutput {
  readonly event: StateChanged;
  readonly deposits: TrackedDeposits;
  readonly settledDeposit: SnapshotUTxO;
}

/** `Deposits.machine`: pure deposit registry step returning updated map + settled deposit. */
export function depositMachine(event: StateChanged, deposits: TrackedDeposits): DepositOutput {
  let settledDeposit: SnapshotUTxO = [];
  if (event.kind === "CommitFinalized") {
    const tracked = deposits.get(txIdKey(event.depositTxId));
    if (tracked !== undefined && tracked.consumedAt === null) {
      settledDeposit = tracked.deposit.deposited;
    }
  }
  let updated: TrackedDeposits = deposits;
  switch (event.kind) {
    case "DepositRecorded": {
      const slot = chainStateSlot(event.chainState);
      const deposit: Deposit = {
        headId: event.headId,
        deposited: event.deposited,
        created: event.created,
        deadline: event.deadline,
        status: "Inactive",
      };
      const key = txIdKey(event.depositTxId);
      const pruned = pruneConsumedDeposits(slot, deposits);
      updated = mapAlter(pruned, key, recordTrackedDeposit(slot, deposit));
      break;
    }
    case "DepositActivated":
    case "DepositExpired": {
      const key = txIdKey(event.depositTxId);
      updated = mapAlter(deposits, key, updateTrackedDeposit(event.deposit));
      break;
    }
    case "DepositRecovered": {
      const slot = chainStateSlot(event.chainState);
      const key = txIdKey(event.depositTxId);
      const pruned = pruneConsumedDeposits(slot, deposits);
      updated = mapAlter(pruned, key, consumeTrackedDeposit(slot));
      break;
    }
    case "CommitFinalized": {
      const slot = chainStateSlot(event.chainState);
      const key = txIdKey(event.depositTxId);
      const pruned = pruneConsumedDeposits(slot, deposits);
      updated = mapAlter(pruned, key, consumeTrackedDeposit(slot));
      break;
    }
    case "ChainRolledBack": {
      const slot = chainStateSlot(event.chainState);
      const next = new Map<string, TrackedDeposit>();
      for (const [key, tracked] of deposits) {
        const rewound = rollbackTrackedDeposit(slot, tracked);
        if (rewound !== undefined) next.set(key, rewound);
      }
      updated = next;
      break;
    }
    default:
      break;
  }
  return { event, deposits: updated, settledDeposit };
}

// ---------------------------------------------------------------------------
// Coordinated replay (state-visible subset of Replay.hs + Snapshots + Transactions)
// ---------------------------------------------------------------------------

export function txIdOfTx(tx: Uint8Array): Uint8Array {
  const decoded = decodeLedgerTx(tx);
  return Uint8Array.from(Buffer.from(decoded.txId, "hex"));
}

function txIdHexOfTx(tx: Uint8Array): string {
  return bytesToHex(txIdOfTx(tx));
}

function snapshotStateOfChs(chs: CoordinatedHeadState, chainSlot: ChainSlot): SnapshotState {
  return {
    version: chs.version,
    chainSlot,
    confirmed: chs.confirmedSnapshot,
    seen: chs.seenSnapshot,
    finalizedCommit: chs.finalizedCommit,
    finalizedDecommit: chs.finalizedDecommit,
  };
}

function commitStateOfChs(chs: CoordinatedHeadState, snapshots: SnapshotState): CommitState {
  return classifyCommit(snapshots, chs.currentDepositTxId);
}

function recomputeCommitSelection(snapshots: SnapshotState, selected: Uint8Array | null): Uint8Array | null {
  return commitSelection(classifyCommit(snapshots, selected));
}

function absorbable(request: SnapshotUTxO, localTxs: readonly Uint8Array[], deposited: SnapshotUTxO): boolean {
  const held = new Set<string>();
  for (const entry of request) held.add(utxoKey(entry));
  for (const tx of localTxs) {
    for (const entry of utxoFromTx(tx)) held.add(utxoKey(entry));
  }
  for (const entry of deposited) {
    if (held.has(utxoKey(entry))) return false;
  }
  return true;
}

function rebuildLocalUTxO(snapshot: Snapshot, version: bigint, txs: readonly Uint8Array[]): SnapshotUTxO {
  let utxo = settledUTxO(version, snapshot);
  for (const tx of txs) utxo = applyTxToUTxO(tx, utxo);
  return utxo;
}

function snapshotDecommitPayload(
  snapshot: Snapshot,
  reserved: Uint8Array | null,
  allTxs: TxMap,
): Uint8Array | null {
  if (snapshot.utxoToDecommit === null || snapshot.utxoToDecommit.length === 0) return null;
  if (reserved !== null && matchesSnapshotDecommit(snapshot, reserved)) return reserved;
  for (const tx of allTxs.values()) if (matchesSnapshotDecommit(snapshot, tx)) return tx;
  return null;
}

function replayEventChs(
  settledDeposit: SnapshotUTxO,
  event: StateChanged,
  chs: CoordinatedHeadState,
  headId: HeadId,
  chainState: ChainStateAt,
): CoordinatedHeadState {
  const slot = chainStateSlot(chainState);
  switch (event.kind) {
    case "SnapshotTransactionsRequested": {
      const oldSeen = seenSnapshotNumber(chs.seenSnapshot);
      let allTxs = chs.allTxs;
      if (chs.seenSnapshot.kind === "AwaitingSnapshotTransactions") {
        const retained = new Set(chs.seenSnapshot.transactionIds.map(txIdKey));
        const nextIds = new Set(event.transactionIds.map(txIdKey));
        const applied = new Set(chs.localTxs.map(txIdHexOfTx));
        const release = [...retained].filter((id) => !nextIds.has(id) && !applied.has(id));
        if (release.length > 0) {
          const next = new Map(allTxs);
          for (const id of release) next.delete(id);
          allTxs = next;
        }
      }
      return {
        ...chs,
        allTxs,
        seenSnapshot: {
          kind: "AwaitingSnapshotTransactions",
          lastSeen: oldSeen,
          requested: event.snapshotNumber,
          transactionIds: event.transactionIds,
        },
      };
    }
    case "SnapshotRequestDecided": {
      const oldSeen = seenSnapshotNumber(chs.seenSnapshot);
      return {
        ...chs,
        seenSnapshot: {
          kind: "RequestedSnapshot",
          lastSeen: oldSeen,
          requested: event.snapshotNumber,
        },
      };
    }
    case "SnapshotRequested": {
      const snap = event.requestedSnapshot;
      const allTxs = new Map<string, Uint8Array>();
      const wanted = new Set(event.newLocalTxs.map(txIdHexOfTx));
      for (const [key, tx] of chs.allTxs) {
        if (wanted.has(key)) {
          allTxs.set(key, tx);
        } else if (snap.utxoToDecommit !== null && matchesSnapshotDecommit(snap, tx)) {
          allTxs.set(key, tx);
        }
      }
      for (const tx of event.newLocalTxs) allTxs.set(txIdHexOfTx(tx), tx);
      let localUTxO = rebuildLocalUTxO(snap, chs.version, event.newLocalTxs);
      if (chs.decommitTx !== null) {
        localUTxO = withoutTxInputsLocal(chs.decommitTx, localUTxO);
      }
      const seen: SeenSnapshot = mkSeenSnapshot(snap, new Map());
      const snapshots = { ...snapshotStateOfChs(chs, slot), seen };
      const selection = recomputeCommitSelection(snapshots, event.newCurrentDepositTxId);
      return {
        ...chs,
        localUTxO,
        localTxs: event.newLocalTxs,
        allTxs,
        seenSnapshot: seen,
        currentDepositTxId: selection,
      };
    }
    case "PartySignedSnapshot": {
      if (chs.seenSnapshot.kind !== "SeenSnapshot") return chs;
      if (chs.seenSnapshot.cachedSnapshot.snapshot.number !== event.snapshotNumber) return chs;
      const existing = chs.seenSnapshot.signatories.get(event.party.vkey);
      if (existing !== undefined && !bytesEqual(existing, event.signature)) return chs;
      const next = new Map(chs.seenSnapshot.signatories);
      next.set(event.party.vkey, event.signature);
      return { ...chs, seenSnapshot: { ...chs.seenSnapshot, signatories: next } };
    }
    case "SnapshotConfirmed": {
      let snapshot: Snapshot;
      if (event.snapshot === null) {
        if (chs.seenSnapshot.kind !== "SeenSnapshot") return chs;
        snapshot = chs.seenSnapshot.cachedSnapshot.snapshot;
      } else {
        snapshot = event.snapshot;
      }
      const signed: ConfirmedSnapshot = {
        kind: "ConfirmedSnapshot",
        snapshot,
        signatures: event.signatures,
      };
      const snapshots = snapshotStateOfChs(chs, slot);
      const finalizedCommit = retainConfirmedSettlement(
        slot,
        chs.version,
        signed,
        snapshot.utxoToCommit !== null && snapshot.depositTxId !== null,
        chs.finalizedCommit,
      );
      const finalizedDecommit = retainConfirmedSettlement(
        slot,
        chs.version,
        signed,
        snapshot.utxoToDecommit !== null,
        chs.finalizedDecommit,
      );
      // ReconcileConfirmedSnapshot (Transactions.hs): find the payload matching
      // the confirmed snapshot decommit, prune it from allTxs, then settle the
      // reservation exactly as the transaction update does.
      const payload = snapshotDecommitPayload(snapshot, chs.decommitTx, chs.allTxs);
      const prunedAllTxs =
        payload === null
          ? chs.allTxs
          : new Map(
              [...chs.allTxs].filter(([key]) => key !== txIdHexOfTx(payload)),
            );
      const settling = settlingDecommit(snapshots.version, signed);
      const authorised = settling ? payload : null;
      const rebuilt = rebuildLocalUTxO(snapshot, chs.version, chs.localTxs);
      let decommitTx = chs.decommitTx;
      let localUTxO = chs.localUTxO;
      let allTxs = prunedAllTxs;
      if (chs.decommitTx === null) {
        decommitTx = authorised;
      } else if (settling && matchesSnapshotDecommit(snapshot, chs.decommitTx)) {
        decommitTx = chs.decommitTx; // carries: reservation retained
      } else if (!settling && txInputsAvailableLocal(chs.decommitTx, rebuilt)) {
        decommitTx = chs.decommitTx; // keep reservation on latest base
      } else {
        localUTxO = rebuilt;
        decommitTx = authorised; // settle authorised payload (null when unavailable/not settling)
      }
      const nextSnapshots: SnapshotState = {
        ...snapshots,
        confirmed: signed,
        version: chs.version,
        chainSlot: slot,
        seen: { kind: "LastSeenSnapshot", lastSeen: snapshot.number },
        finalizedCommit,
        finalizedDecommit,
      };
      const selection = recomputeCommitSelection(nextSnapshots, chs.currentDepositTxId);
      return {
        ...chs,
        confirmedSnapshot: signed,
        seenSnapshot: { kind: "LastSeenSnapshot", lastSeen: snapshot.number },
        currentDepositTxId: selection,
        finalizedCommit,
        finalizedDecommit,
        decommitTx,
        localUTxO,
        allTxs,
      };
    }
    case "CommitFinalized": {
      const commit = retainFinalizedCommit(slot, event.depositTxId, chs.confirmedSnapshot, chs.finalizedCommit);
      const advanced = event.newVersion > chs.version;
      if (!advanced) {
        const selected =
          chs.currentDepositTxId !== null && bytesEqual(chs.currentDepositTxId, event.depositTxId)
            ? null
            : chs.currentDepositTxId;
        return { ...chs, finalizedCommit: commit, currentDepositTxId: selected };
      }
      const snapshots = { ...snapshotStateOfChs(chs, slot), version: chs.version };
      const selection = recomputeCommitSelection(snapshots, null);
      const seen =
        chs.seenSnapshot.kind === "SeenSnapshot"
          ? chs.seenSnapshot
          : { kind: "LastSeenSnapshot" as const, lastSeen: getSnapshot(chs.confirmedSnapshot).number };
      return {
        ...chs,
        version: event.newVersion,
        finalizedCommit: commit,
        localUTxO: utxoUnion(chs.localUTxO, settledDeposit),
        currentDepositTxId: selection,
        seenSnapshot: seen,
      };
    }
    case "DecommitFinalized": {
      const commit = retainFinalizedDecommit(slot, event.newVersion, chs.confirmedSnapshot, chs.finalizedDecommit);
      const advanced = event.newVersion > chs.version;
      if (!advanced) {
        return { ...chs, finalizedDecommit: commit };
      }
      let localUTxO = chs.localUTxO;
      if (chs.decommitTx !== null) {
        const snapshots = snapshotStateOfChs(chs, slot);
        localUTxO = rebuildLocalUTxO(getSnapshot(snapshots.confirmed), chs.version, chs.localTxs);
      }
      const snapshots = snapshotStateOfChs(chs, slot);
      const selection = recomputeCommitSelection(snapshots, chs.currentDepositTxId);
      const seen =
        chs.seenSnapshot.kind === "SeenSnapshot"
          ? chs.seenSnapshot
          : { kind: "LastSeenSnapshot" as const, lastSeen: getSnapshot(chs.confirmedSnapshot).number };
      return {
        ...chs,
        version: event.newVersion,
        finalizedDecommit: commit,
        localUTxO,
        decommitTx: null,
        currentDepositTxId: selection,
        seenSnapshot: seen,
      };
    }
    case "LocalStateCleared": {
      const confirmed = chs.confirmedSnapshot;
      const seen: SeenSnapshot =
        confirmed.kind === "InitialSnapshot"
          ? { kind: "NoSeenSnapshot" }
          : { kind: "LastSeenSnapshot", lastSeen: event.snapshotNumber };
      const snapshots = { ...snapshotStateOfChs(chs, slot), seen };
      const localUTxO =
        confirmed.kind === "InitialSnapshot"
          ? []
          : settledUTxO(chs.version, confirmed.snapshot);
      const selection = recomputeCommitSelection(snapshots, null);
      // ResetTransactionState keeps authorised payload when the confirmed snapshot is settling.
      const settling = settlingDecommit(chs.version, confirmed);
      const payload = settling ? snapshotDecommitPayload(getSnapshot(confirmed), chs.decommitTx, chs.allTxs) : null;
      return {
        ...chs,
        localUTxO,
        localTxs: [],
        allTxs: new Map(),
        seenSnapshot: seen,
        decommitTx: payload,
        currentDepositTxId: selection,
      };
    }
    case "DepositActivated": {
      const deposit = event.deposit;
      if (!deposit.headId.equals(headId)) return chs;
      if (chs.decommitTx !== null) return chs;
      const finalized = finalizedDepositTxId(chs.finalizedCommit);
      if (finalized !== null && bytesEqual(finalized, event.depositTxId)) return chs;
      const snapshots = snapshotStateOfChs(chs, slot);
      const request = requestUTxO(snapshots);
      const maxTxs = chs.localTxs.slice(0, MAX_TXS_PER_SNAPSHOT);
      if (!absorbable(request, maxTxs, deposit.deposited)) return chs;
      const selected = chs.currentDepositTxId ?? event.depositTxId;
      const nextSelection = recomputeCommitSelection(snapshots, selected);
      return { ...chs, currentDepositTxId: nextSelection };
    }
    case "DepositRecovered": {
      if (chs.currentDepositTxId === null) return chs;
      if (!bytesEqual(chs.currentDepositTxId, event.depositTxId)) return chs;
      const snapshots = snapshotStateOfChs(chs, slot);
      const nextSelection = recomputeCommitSelection(snapshots, null);
      return { ...chs, currentDepositTxId: nextSelection };
    }
    case "TransactionReceived": {
      const key = txIdHexOfTx(event.tx);
      const next = new Map(chs.allTxs);
      next.set(key, event.tx);
      return { ...chs, allTxs: next };
    }
    case "TransactionAppliedToLocalUTxO": {
      return {
        ...chs,
        localUTxO: applyTxToUTxO(event.tx, chs.localUTxO),
        localTxs: [...chs.localTxs, event.tx],
      };
    }
    case "TxInvalid": {
      const key = txIdHexOfTx(event.transaction);
      const applied = chs.localTxs.some((tx) => txIdHexOfTx(tx) === key);
      const awaited =
        chs.seenSnapshot.kind === "AwaitingSnapshotTransactions" &&
        chs.seenSnapshot.transactionIds.some((id) => txIdKey(id) === key);
      if (applied || awaited) return chs;
      const next = new Map(chs.allTxs);
      next.delete(key);
      return { ...chs, allTxs: next };
    }
    case "DecommitRecorded": {
      const reserved: TransactionState = {
        localUTxO: chs.localUTxO,
        localTxs: chs.localTxs,
        allTxs: chs.allTxs,
      };
      const next = reserveUTxO(reserved, event.decommitTx);
      return { ...chs, localUTxO: next.localUTxO, decommitTx: event.decommitTx };
    }
    case "ChainRolledBack":
      return chs;
    default:
      return chs;
  }
}

const MAX_TXS_PER_SNAPSHOT = 4000; // Hydra.HeadLogic.Snapshot.Request.maxTxsPerSnapshot

function withoutTxInputsLocal(tx: Uint8Array, utxo: SnapshotUTxO): SnapshotUTxO {
  return withoutTxInputs(tx, utxo);
}

function txInputsAvailableLocal(tx: Uint8Array, utxo: SnapshotUTxO): boolean {
  return txInputsAvailable(tx, utxo);
}

// ---------------------------------------------------------------------------
// Lifecycle + node step + aggregateNodeState (State/Head.hs, State/Node.hs)
// ---------------------------------------------------------------------------

function headMachineStep(
  headState: HeadState,
  depositOutput: DepositOutput,
): HeadState {
  const event = depositOutput.event;
  switch (headState.kind) {
    case "Idle": {
      switch (event.kind) {
        case "HeadOpened":
          return openState(
            event.parameters,
            emptyCoordinatedHeadState(event.headId),
            event.chainState,
            event.headId,
            event.headSeed,
          );
        case "ChainRolledBack":
          return idleHead(event.chainState);
        default:
          return headState;
      }
    }
    case "Open": {
      const os = headState.state;
      if (event.kind === "HeadClosed") {
        const st: ClosedState = {
          kind: "ClosedState",
          parameters: os.parameters,
          confirmedSnapshot: os.coordinatedHeadState.confirmedSnapshot,
          contestationDeadline: event.contestationDeadline,
          readyToFanoutSent: false,
          chainState: event.chainState,
          headId: os.headId,
          headSeed: os.headSeed,
          version: os.coordinatedHeadState.version,
          unconfirmedSnapshot:
            os.coordinatedHeadState.seenSnapshot.kind === "SeenSnapshot"
              ? os.coordinatedHeadState.seenSnapshot.cachedSnapshot.snapshot
              : null,
        };
        return { kind: "Closed", state: st };
      }
      const chainState =
        event.kind === "CommitFinalized" ||
        event.kind === "DecommitFinalized" ||
        event.kind === "ChainRolledBack"
          ? event.chainState
          : os.chainState;
      const chs = replayEventChs(
        depositOutput.settledDeposit,
        event,
        os.coordinatedHeadState,
        os.headId,
        chainState,
      );
      return {
        kind: "Open",
        state: { ...os, chainState, coordinatedHeadState: chs },
      };
    }
    case "Closed":
      return closedStep(headState.state, event);
    case "FanoutProgress": {
      const st = headState.state;
      if (st.fanoutDatum === "DatumClosed") {
        // PendingFanoutHead (on-chain Head still Closed).
        switch (event.kind) {
          case "HeadFanoutReverted":
            return { kind: "Closed", state: fanoutProgressToClosed(st) };
          case "HeadContested":
            return closedStep(fanoutProgressToClosed(st), event);
          case "SnapshotConfirmed":
            if (event.snapshot !== null) return closedStep(fanoutProgressToClosed(st), event);
            return { kind: "FanoutProgress", state: st };
          case "HeadIsReadyToFanout":
            return {
              kind: "FanoutProgress",
              state: { ...st, readyToFanoutSent: true },
            };
          default:
            return fanoutStep(st, event);
        }
      }
      return fanoutStep(st, event);
    }
    case "Finalized": {
      if (event.kind === "ChainRolledBack") {
        return { kind: "Finalized", state: { ...headState.state, chainState: event.chainState } };
      }
      return headState;
    }
    default: {
      const exhaustive: never = headState;
      throw new HeadLogicShapeErrorCtor(`headMachineStep: unknown kind ${String(exhaustive)}`);
    }
  }
}

function closedStep(st: ClosedState, event: StateChanged): HeadState {
  switch (event.kind) {
    case "ChainRolledBack":
      return { kind: "Closed", state: { ...st, chainState: event.chainState } };
    case "HeadContested":
      return {
        kind: "Closed",
        state: { ...st, chainState: event.chainState, contestationDeadline: event.contestationDeadline },
      };
    case "SnapshotConfirmed":
      if (event.snapshot !== null) {
        return {
          kind: "Closed",
          state: {
            ...st,
            confirmedSnapshot: {
              kind: "ConfirmedSnapshot",
              snapshot: event.snapshot,
              signatures: event.signatures,
            },
            unconfirmedSnapshot: null,
          },
        };
      }
      return { kind: "Closed", state: st };
    case "HeadIsReadyToFanout":
      return { kind: "Closed", state: { ...st, readyToFanoutSent: true } };
    case "HeadFannedOut":
      return finalizedHead(st.headId, event.chainState);
    case "HeadFanoutInitiated":
      return {
        kind: "FanoutProgress",
        state: closedToPartialFanout(st, event.remainingOutputs, [], autoDrain, "DatumClosed"),
      };
    case "HeadPartialFanoutSelected": {
      const mode = recordedSelectionMode("DatumClosed", event.remainingOutputs, event.selection);
      return {
        kind: "FanoutProgress",
        state: closedToPartialFanout(st, event.remainingOutputs, [], mode, "DatumClosed"),
      };
    }
    case "HeadPartialFannedOut": {
      const withChain: ClosedState = { ...st, chainState: event.chainState };
      return {
        kind: "FanoutProgress",
        state: closedToPartialFanout(
          withChain,
          event.remainingOutputs,
          event.distributedOutputs,
          event.mode,
          "DatumFanoutProgress",
        ),
      };
    }
    default:
      return { kind: "Closed", state: st };
  }
}

function fanoutStep(st: PartialFanoutState, event: StateChanged): HeadState {
  switch (event.kind) {
    case "ChainRolledBack":
      return { kind: "FanoutProgress", state: { ...st, chainState: event.chainState } };
    case "HeadFannedOut":
      return finalizedHead(st.headId, event.chainState);
    case "HeadFanoutInitiated":
      return {
        kind: "FanoutProgress",
        state: { ...st, mode: autoDrain, remainingOutputs: event.remainingOutputs },
      };
    case "HeadPartialFanoutSelected": {
      const mode = recordedSelectionMode(st.fanoutDatum, event.remainingOutputs, event.selection);
      return { kind: "FanoutProgress", state: { ...st, mode } };
    }
    case "HeadPartialFannedOut": {
      const distributedOutputs = utxoUnion(st.distributedOutputs, event.distributedOutputs);
      return {
        kind: "FanoutProgress",
        state: {
          ...st,
          chainState: event.chainState,
          remainingOutputs: event.remainingOutputs,
          distributedOutputs,
          mode: event.mode,
          fanoutDatum: "DatumFanoutProgress",
        },
      };
    }
    default:
      return { kind: "FanoutProgress", state: st };
  }
}

export function updateChainObservation(node: NodeState, event: StateChanged): NodeState {
  const observed = node.chainPointTime;
  switch (event.kind) {
    case "HeadOpened":
      return {
        ...node,
        chainPointTime: { ...observed, currentSlot: chainStateSlot(event.chainState) },
      };
    case "TickObserved":
      return {
        ...node,
        chainPointTime: {
          ...observed,
          currentSlot: chainPointSlotLocal(event.chainPoint),
          currentChainTime: event.chainTime,
        },
      };
    case "ChainRolledBack":
      return {
        ...node,
        chainPointTime: { ...observed, currentSlot: chainStateSlot(event.chainState) },
      };
    case "NodeSynced":
      return {
        kind: "NodeInSync",
        headState: node.headState,
        deposits: node.deposits,
        chainPointTime: {
          currentSlot: event.chainSlot,
          currentChainTime: event.chainTime,
          drift: event.drift,
        },
      };
    case "NodeUnsynced":
      return {
        kind: "NodeCatchingUp",
        headState: node.headState,
        deposits: node.deposits,
        chainPointTime: {
          currentSlot: event.chainSlot,
          currentChainTime: event.chainTime,
          drift: event.drift,
        },
      };
    default:
      return node;
  }
}

function chainPointSlotLocal(point: ChainPoint): ChainSlot {
  return point.kind === "ChainPointAtGenesis" ? 0n : point.slot;
}

/**
 * `aggregateNodeState = Machine.apply node event`: pure State.Node.step on a
 * fresh runtime started from `node`. A Checkpoint restores its embedded state
 * verbatim; a different HeadId event is dropped; a different Head can open
 * after a Finalized Head.
 */
export function aggregateNodeState(node: NodeState, event: StateChanged): NodeState {
  if (event.kind === "HeadOpened") {
    if (!canOpenHead(node.headState, event.headId)) return node;
    if (node.headState.kind === "Finalized") {
      const restarted: NodeState = {
        ...node,
        headState: idleHead(node.headState.state.chainState),
      };
      return aggregateNodeState(restarted, event);
    }
  }
  const ours = headIdOf(node.headState);
  const theirs = eventHeadId(event);
  if (ours !== null && theirs !== null && !ours.equals(theirs)) return node;
  if (event.kind === "Checkpoint") return event.state;

  const depositOutput = depositMachine(event, node.deposits);
  const headState = headMachineStep(node.headState, depositOutput);
  const updated: NodeState = { ...node, headState, deposits: depositOutput.deposits };
  return updateChainObservation(updated, event);
}

export function aggregateNodeStateEvents(
  node: NodeState,
  events: readonly StateChanged[],
): NodeState {
  let current = node;
  for (const event of events) current = aggregateNodeState(current, event);
  return current;
}

// ---------------------------------------------------------------------------
// SyncedStatus / UnsyncedPeriod codecs + convenience single/list wrappers
// ---------------------------------------------------------------------------

export type UnsyncedPeriod = bigint;

export function writeSyncedStatus(w: CborWriter, status: "InSync" | "CatchingUp"): void {
  writeTag(w, status);
}

export function decodeSyncedStatus(reader: FlatTokenReader, context: string): "InSync" | "CatchingUp" {
  const tag = reader.readText(context);
  if (tag === "InSync" || tag === "CatchingUp") return tag;
  throw new WireTagError(`${context}: unknown SyncedStatus tag "${tag}"`);
}

export function writeUnsyncedPeriod(w: CborWriter, value: UnsyncedPeriod): void {
  writeTag(w, "UnsyncedPeriod");
  w.int(value);
}

export function decodeUnsyncedPeriod(reader: FlatTokenReader, context: string): UnsyncedPeriod {
  const tag = reader.readText(context);
  if (tag !== "UnsyncedPeriod") {
    throw new WireTagError(`${context}: expected tag "UnsyncedPeriod", got "${tag}"`);
  }
  return reader.readInt(`${context}.value`);
}

function decodeSingleValue<T>(
  bytes: Uint8Array,
  context: string,
  decode: (reader: FlatTokenReader, context: string) => T,
): T {
  return decodeSingleFlat(bytes, context, decode);
}

// primitive single/list codec wrappers (golden files are `[sample]` lists)

export function encodeChainSlotBytes(value: ChainSlot): Uint8Array {
  return encodeWith((w) => writeChainSlot(w, value));
}
export function decodeChainSlotBytes(bytes: Uint8Array): ChainSlot {
  return decodeSingleValue(bytes, "ChainSlot", decodeChainSlot);
}
export function encodeChainSlotList(samples: readonly ChainSlot[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeChainSlot(w, value));
}
export function decodeChainSlotList(bytes: Uint8Array): ChainSlot[] {
  return decodeFlatList(bytes, "ChainSlot samples", decodeChainSlot);
}

export function encodeChainPointBytes(value: ChainPoint): Uint8Array {
  return encodeWith((w) => writeChainPoint(w, value));
}
export function decodeChainPointBytes(bytes: Uint8Array): ChainPoint {
  return decodeSingleValue(bytes, "ChainPoint", decodeChainPoint);
}
export function encodeChainPointList(samples: readonly ChainPoint[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeChainPoint(w, value));
}
export function decodeChainPointList(bytes: Uint8Array): ChainPoint[] {
  return decodeFlatList(bytes, "ChainPoint samples", decodeChainPoint);
}

export function encodeChainStateAtBytes(value: ChainStateAt): Uint8Array {
  return encodeWith((w) => writeChainStateAt(w, value));
}
export function decodeChainStateAtBytes(bytes: Uint8Array): ChainStateAt {
  return decodeSingleValue(bytes, "ChainStateAt", decodeChainStateAt);
}
export function encodeChainStateAtList(samples: readonly ChainStateAt[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeChainStateAt(w, value));
}
export function decodeChainStateAtList(bytes: Uint8Array): ChainStateAt[] {
  return decodeFlatList(bytes, "ChainStateAt samples", decodeChainStateAt);
}

export function encodeChainPointTimeBytes(value: ChainPointTime): Uint8Array {
  return encodeWith((w) => writeChainPointTime(w, value));
}
export function decodeChainPointTimeBytes(bytes: Uint8Array): ChainPointTime {
  return decodeSingleValue(bytes, "ChainPointTime", decodeChainPointTime);
}
export function encodeChainPointTimeList(samples: readonly ChainPointTime[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeChainPointTime(w, value));
}
export function decodeChainPointTimeList(bytes: Uint8Array): ChainPointTime[] {
  return decodeFlatList(bytes, "ChainPointTime samples", decodeChainPointTime);
}

export function encodeHostBytes(value: Host): Uint8Array {
  return encodeWith((w) => writeHost(w, value));
}
export function decodeHostBytes(bytes: Uint8Array): Host {
  return decodeSingleValue(bytes, "Host", decodeHost);
}
export function encodeHostList(samples: readonly Host[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeHost(w, value));
}
export function decodeHostList(bytes: Uint8Array): Host[] {
  return decodeFlatList(bytes, "Host samples", decodeHost);
}

export function encodeProtocolVersionBytes(value: ProtocolVersion): Uint8Array {
  return encodeWith((w) => writeProtocolVersion(w, value));
}
export function decodeProtocolVersionBytes(bytes: Uint8Array): ProtocolVersion {
  return decodeSingleValue(bytes, "ProtocolVersion", decodeProtocolVersion);
}
export function encodeProtocolVersionList(samples: readonly ProtocolVersion[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeProtocolVersion(w, value));
}
export function decodeProtocolVersionList(bytes: Uint8Array): ProtocolVersion[] {
  return decodeFlatList(bytes, "ProtocolVersion samples", decodeProtocolVersion);
}

export function encodeStallReasonBytes(value: StallReason): Uint8Array {
  return encodeWith((w) => writeStallReason(w, value));
}
export function decodeStallReasonBytes(bytes: Uint8Array): StallReason {
  return decodeSingleValue(bytes, "StallReason", decodeStallReason);
}
export function encodeStallReasonList(samples: readonly StallReason[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeStallReason(w, value));
}
export function decodeStallReasonList(bytes: Uint8Array): StallReason[] {
  return decodeFlatList(bytes, "StallReason samples", decodeStallReason);
}

export function encodeValidationErrorBytes(value: ValidationError): Uint8Array {
  return encodeWith((w) => writeValidationError(w, value));
}
export function decodeValidationErrorBytes(bytes: Uint8Array): ValidationError {
  return decodeSingleValue(bytes, "ValidationError", decodeValidationError);
}
export function encodeValidationErrorList(samples: readonly ValidationError[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeValidationError(w, value));
}
export function decodeValidationErrorList(bytes: Uint8Array): ValidationError[] {
  return decodeFlatList(bytes, "ValidationError samples", decodeValidationError);
}

export function encodeDecommitInvalidReasonBytes(value: DecommitInvalidReason): Uint8Array {
  return encodeWith((w) => writeDecommitInvalidReason(w, value));
}
export function decodeDecommitInvalidReasonBytes(bytes: Uint8Array): DecommitInvalidReason {
  return decodeSingleValue(bytes, "DecommitInvalidReason", decodeDecommitInvalidReason);
}
export function encodeDecommitInvalidReasonList(samples: readonly DecommitInvalidReason[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeDecommitInvalidReason(w, value));
}
export function decodeDecommitInvalidReasonList(bytes: Uint8Array): DecommitInvalidReason[] {
  return decodeFlatList(bytes, "DecommitInvalidReason samples", decodeDecommitInvalidReason);
}

export function encodeHeadSeedBytes(value: HeadSeed): Uint8Array {
  return encodeWith((w) => writeHeadSeed(w, value));
}
export function decodeHeadSeedBytes(bytes: Uint8Array): HeadSeed {
  return decodeSingleValue(bytes, "HeadSeed", decodeHeadSeed);
}
export function encodeHeadSeedList(samples: readonly HeadSeed[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeHeadSeed(w, value));
}
export function decodeHeadSeedList(bytes: Uint8Array): HeadSeed[] {
  return decodeFlatList(bytes, "HeadSeed samples", decodeHeadSeed);
}

export function encodeOnChainIdBytes(value: OnChainId): Uint8Array {
  return encodeWith((w) => writeOnChainId(w, value));
}
export function decodeOnChainIdBytes(bytes: Uint8Array): OnChainId {
  return decodeSingleValue(bytes, "OnChainId", decodeOnChainId);
}
export function encodeOnChainIdList(samples: readonly OnChainId[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeOnChainId(w, value));
}
export function decodeOnChainIdList(bytes: Uint8Array): OnChainId[] {
  return decodeFlatList(bytes, "OnChainId samples", decodeOnChainId);
}

export function encodeDepositStatusBytes(value: DepositStatus): Uint8Array {
  return encodeWith((w) => writeDepositStatus(w, value));
}
export function decodeDepositStatusBytes(bytes: Uint8Array): DepositStatus {
  return decodeSingleValue(bytes, "DepositStatus", decodeDepositStatus);
}
export function encodeDepositStatusList(samples: readonly DepositStatus[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeDepositStatus(w, value));
}
export function decodeDepositStatusList(bytes: Uint8Array): DepositStatus[] {
  return decodeFlatList(bytes, "DepositStatus samples", decodeDepositStatus);
}

export function encodeDepositBytes(value: Deposit): Uint8Array {
  return encodeWith((w) => writeDeposit(w, value));
}
export function decodeDepositBytes(bytes: Uint8Array): Deposit {
  return decodeSingleValue(bytes, "Deposit", decodeDeposit);
}
export function encodeDepositList(samples: readonly Deposit[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeDeposit(w, value));
}
export function decodeDepositList(bytes: Uint8Array): Deposit[] {
  return decodeFlatList(bytes, "Deposit samples", decodeDeposit);
}

export function encodeTrackedDepositBytes(value: TrackedDeposit): Uint8Array {
  return encodeWith((w) => writeTrackedDeposit(w, value));
}
export function decodeTrackedDepositBytes(bytes: Uint8Array): TrackedDeposit {
  return decodeSingleValue(bytes, "TrackedDeposit", decodeTrackedDeposit);
}
export function encodeTrackedDepositList(samples: readonly TrackedDeposit[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeTrackedDeposit(w, value));
}
export function decodeTrackedDepositList(bytes: Uint8Array): TrackedDeposit[] {
  return decodeFlatList(bytes, "TrackedDeposit samples", decodeTrackedDeposit);
}

export function encodeFanoutModeBytes(value: FanoutMode): Uint8Array {
  return encodeWith((w) => writeFanoutMode(w, value));
}
export function decodeFanoutModeBytes(bytes: Uint8Array): FanoutMode {
  return decodeSingleValue(bytes, "FanoutMode", decodeFanoutMode);
}
export function encodeFanoutModeList(samples: readonly FanoutMode[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeFanoutMode(w, value));
}
export function decodeFanoutModeList(bytes: Uint8Array): FanoutMode[] {
  return decodeFlatList(bytes, "FanoutMode samples", decodeFanoutMode);
}

export function encodeOnChainFanoutDatumBytes(value: OnChainFanoutDatum): Uint8Array {
  return encodeWith((w) => writeOnChainFanoutDatum(w, value));
}
export function decodeOnChainFanoutDatumBytes(bytes: Uint8Array): OnChainFanoutDatum {
  return decodeSingleValue(bytes, "OnChainFanoutDatum", decodeOnChainFanoutDatum);
}

export function encodeSyncedStatusBytes(value: "InSync" | "CatchingUp"): Uint8Array {
  return encodeWith((w) => writeSyncedStatus(w, value));
}
export function decodeSyncedStatusBytes(bytes: Uint8Array): "InSync" | "CatchingUp" {
  return decodeSingleValue(bytes, "SyncedStatus", decodeSyncedStatus);
}
export function encodeSyncedStatusList(samples: readonly ("InSync" | "CatchingUp")[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeSyncedStatus(w, value));
}
export function decodeSyncedStatusList(bytes: Uint8Array): ("InSync" | "CatchingUp")[] {
  return decodeFlatList(bytes, "SyncedStatus samples", decodeSyncedStatus);
}

export function encodeUnsyncedPeriodBytes(value: UnsyncedPeriod): Uint8Array {
  return encodeWith((w) => writeUnsyncedPeriod(w, value));
}
export function decodeUnsyncedPeriodBytes(bytes: Uint8Array): UnsyncedPeriod {
  return decodeSingleValue(bytes, "UnsyncedPeriod", decodeUnsyncedPeriod);
}
export function encodeUnsyncedPeriodList(samples: readonly UnsyncedPeriod[]): Uint8Array {
  return encodeFlatList(samples, (w, value) => writeUnsyncedPeriod(w, value));
}
export function decodeUnsyncedPeriodList(bytes: Uint8Array): UnsyncedPeriod[] {
  return decodeFlatList(bytes, "UnsyncedPeriod samples", decodeUnsyncedPeriod);
}

export function encodeFinalizedSnapshotBytes(value: FinalizedSnapshot): Uint8Array {
  return encodeWith((w) => writeFinalizedSnapshot(w, value));
}
export function decodeFinalizedSnapshotBytes(bytes: Uint8Array): FinalizedSnapshot {
  return decodeSingleValue(bytes, "FinalizedSnapshot", decodeFinalizedSnapshot);
}

// ---------------------------------------------------------------------------
// JSON codecs (derived/tagged object shapes; lossless roundtrip helpers)
// ---------------------------------------------------------------------------

export type JsonValue =
  | null
  | boolean
  | number
  | string
  | readonly JsonValue[]
  | { readonly [key: string]: JsonValue };

function jsonObject(value: unknown, context: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new HeadLogicShapeErrorCtor(`${context}: expected JSON object`);
  }
  return value as Record<string, unknown>;
}

function jsonArray(value: unknown, context: string): readonly unknown[] {
  if (!Array.isArray(value)) {
    throw new HeadLogicShapeErrorCtor(`${context}: expected JSON array`);
  }
  return value;
}

function jsonField(value: unknown, key: string, context: string): unknown {
  const obj = jsonObject(value, context);
  if (!(key in obj)) throw new HeadLogicShapeErrorCtor(`${context}: missing field "${key}"`);
  return obj[key];
}

function jsonString(value: unknown, context: string): string {
  if (typeof value !== "string") {
    throw new HeadLogicShapeErrorCtor(`${context}: expected JSON string`);
  }
  return value;
}

function jsonBigInt(value: unknown, context: string): bigint {
  if (typeof value === "number" && Number.isInteger(value)) return BigInt(value);
  if (typeof value === "bigint") return value;
  if (typeof value === "string") {
    try {
      return BigInt(value);
    } catch {
      throw new HeadLogicShapeErrorCtor(`${context}: invalid integer string ${value}`);
    }
  }
  throw new HeadLogicShapeErrorCtor(`${context}: expected JSON integer`);
}

function jsonInt(value: unknown, context: string): number {
  const n = jsonBigInt(value, context);
  if (n > BigInt(Number.MAX_SAFE_INTEGER) || n < BigInt(Number.MIN_SAFE_INTEGER)) {
    throw new HeadLogicShapeErrorCtor(`${context}: integer ${n.toString()} outside safe JSON range`);
  }
  return Number(n);
}

function jsonNatural(value: unknown, context: string): bigint {
  const n = jsonBigInt(value, context);
  if (n < 0n) throw new HeadLogicShapeErrorCtor(`${context}: negative integer ${n.toString()}`);
  return n;
}

function jsonBool(value: unknown, context: string): boolean {
  if (typeof value !== "boolean") {
    throw new HeadLogicShapeErrorCtor(`${context}: expected JSON boolean`);
  }
  return value;
}

function jsonHexBytes(value: unknown, context: string): Uint8Array {
  const hex = typeof value === "string" ? value : jsonString(jsonField(value, "cborHex", context), `${context}.cborHex`);
  return validateHexBytes(hex, context);
}

/** Hex string -> bytes with typed HeadLogicShapeError on malformed input. */
export function validateHexBytes(hex: string, context: string): Uint8Array {
  try {
    return hexToBytes(hex, context);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new HeadLogicShapeErrorCtor(`${context}: invalid hex: ${reason}`, { cause: error });
  }
}

function naturalToJson(value: bigint): number | string {
  if (value <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(value);
  return value.toString();
}

function driftToJsonValue(value: bigint): number | string {
  const max = BigInt(Number.MAX_SAFE_INTEGER);
  if (value <= max && value >= -max) return Number(value);
  return value.toString();
}

function driftFromJson(value: unknown, context: string): bigint {
  return jsonBigInt(value, context);
}

export function chainPointToJson(point: ChainPoint | null): JsonValue {
  if (point === null) return null;
  if (point.kind === "ChainPointAtGenesis") return "ChainPointAtGenesis";
  return { slot: Number(point.slot), hash: bytesToHex(point.hash) };
}

export function chainPointFromJson(value: unknown): ChainPoint {
  if (value === null || value === undefined) return chainPointAtGenesis;
  if (typeof value === "string") {
    if (value === "ChainPointAtGenesis" || value === "Genesis") return chainPointAtGenesis;
    throw new HeadLogicShapeErrorCtor(`ChainPoint: invalid JSON string ${value}`);
  }
  const obj = jsonObject(value, "ChainPoint");
  if ("tag" in obj && obj.tag === "ChainPointAtGenesis") return chainPointAtGenesis;
  return {
    kind: "ChainPoint",
    slot: chainSlot(jsonNatural(jsonField(obj, "slot", "ChainPoint"), "ChainPoint.slot")),
    hash: jsonHexBytes(jsonField(obj, "hash", "ChainPoint"), "ChainPoint.hash"),
  };
}

function utxoEntryToJson(entry: UTxO): JsonValue {
  return {
    refCbor: bytesToHex(Cbor.encode((entry.utxoRef as unknown as { toCborObj(): CborObj }).toCborObj())),
    outCbor: bytesToHex(Cbor.encode(txOutToCborObj(entry.resolved))),
  };
}

export function utxoToJson(entries: SnapshotUTxO): JsonValue {
  const sorted = [...entries].sort((a, b) => UTxO.sort(a, b));
  return sorted.map((entry) => utxoEntryToJson(entry));
}

export function utxoFromJson(value: unknown, context = "UTxO"): SnapshotUTxO {
  if (value === null || value === undefined) return [];
  // Our canonical shape is an array of {refCbor, outCbor}; also accept a map of
  // txid#idx -> {cborHex} and a raw UTxO CBOR map hex string for convenience.
  if (typeof value === "string") {
    const reader = new FlatTokenReader(hexToBytes(value, context));
    const mapItem = reader.take(context);
    return decodeUtxoMapItem(mapItem, context);
  }
  if (Array.isArray(value)) {
    const entries: UTxO[] = [];
    for (const item of value) {
      const obj = jsonObject(item, context);
      const refItem = Cbor.parseWithOffset(hexToBytes(jsonString(jsonField(obj, "refCbor", context), `${context}.refCbor`), `${context}.refCbor`), PARSE_OPTIONS).parsed;
      const outItem = Cbor.parseWithOffset(hexToBytes(jsonString(jsonField(obj, "outCbor", context), `${context}.outCbor`), `${context}.outCbor`), PARSE_OPTIONS).parsed;
      const utxoRef = TxOutRef.fromCborObj(refItem);
      const resolved = TxOut.fromCborObj(outItem);
      entries.push(new UTxO({ utxoRef, resolved }));
    }
    return entries.sort((a, b) => UTxO.sort(a, b));
  }
  // fallback: object map keyed by "txid#index" with {cborHex: ...}
  const obj = jsonObject(value, context);
  const entries: UTxO[] = [];
  for (const [key, v] of Object.entries(obj)) {
    const txOutItem = Cbor.parseWithOffset(jsonHexBytes(v, `${context}.${key}`), PARSE_OPTIONS).parsed;
    const hashIdx = key.split("#");
    if (hashIdx.length !== 2) throw new HeadLogicShapeErrorCtor(`${context}: invalid UTxO key ${key}`);
    const txIdHex = hashIdx[0]!;
    const index = Number(hashIdx[1]!);
    const utxoRef = new TxOutRef({ id: txIdHex, index } as unknown as { id: string; index: number });
    entries.push(new UTxO({ utxoRef, resolved: TxOut.fromCborObj(txOutItem) }));
  }
  return entries.sort((a, b) => UTxO.sort(a, b));
}

export function chainStateAtToJson(state: ChainStateAt): JsonValue {
  return {
    spendableUTxO: utxoToJson(state.spendableUTxO),
    recordedAt: chainPointToJson(state.recordedAt),
  };
}

export function chainStateAtFromJson(value: unknown): ChainStateAt {
  const obj = jsonObject(value, "ChainStateAt");
  return {
    spendableUTxO: utxoFromJson(jsonField(obj, "spendableUTxO", "ChainStateAt"), "ChainStateAt.spendableUTxO"),
    recordedAt:
      jsonField(obj, "recordedAt", "ChainStateAt") === null || jsonField(obj, "recordedAt", "ChainStateAt") === undefined
        ? null
        : chainPointFromJson(jsonField(obj, "recordedAt", "ChainStateAt")),
  };
}

export function chainPointTimeToJson(time: ChainPointTime): JsonValue {
  return {
    currentSlot: naturalToJson(time.currentSlot),
    currentChainTime: utcTimeToIsoString(time.currentChainTime),
    drift: driftToJsonValue(time.drift),
  };
}

export function chainPointTimeFromJson(value: unknown): ChainPointTime {
  const obj = jsonObject(value, "ChainPointTime");
  return {
    currentSlot: chainSlot(jsonNatural(jsonField(obj, "currentSlot", "ChainPointTime"), "ChainPointTime.currentSlot")),
    currentChainTime: utcTimeFromIsoString(jsonString(jsonField(obj, "currentChainTime", "ChainPointTime"), "ChainPointTime.currentChainTime")),
    drift: driftFromJson(jsonField(obj, "drift", "ChainPointTime"), "ChainPointTime.drift"),
  };
}

export function hostToJson(h: Host): JsonValue {
  return { hostname: h.hostname, port: h.port };
}

export function hostFromJson(value: unknown): Host {
  if (typeof value === "string") {
    const idx = value.lastIndexOf(":");
    if (idx < 0) throw new HeadLogicShapeErrorCtor(`Host: invalid string ${value}`);
    return host(value.slice(0, idx), Number(value.slice(idx + 1)));
  }
  const obj = jsonObject(value, "Host");
  return host(
    jsonString(jsonField(obj, "hostname", "Host"), "Host.hostname"),
    jsonInt(jsonField(obj, "port", "Host"), "Host.port"),
  );
}

export function partyToJson(party: Party): JsonValue {
  return { vkey: party.vkey };
}

export function partyFromJson(value: unknown): Party {
  if (typeof value === "string") return new Party(value);
  const obj = jsonObject(value, "Party");
  return new Party(jsonString(jsonField(obj, "vkey", "Party"), "Party.vkey"));
}

export function txToJson(tx: Uint8Array): JsonValue {
  return { cborHex: bytesToHex(tx) };
}

export function txFromJson(value: unknown, context = "Tx"): Uint8Array {
  if (typeof value === "string") return jsonHexBytes(value, context);
  const obj = jsonObject(value, context);
  const cborHex = jsonField(obj, "cborHex", context);
  if (cborHex !== null && cborHex !== undefined) return jsonHexBytes(cborHex, `${context}.cborHex`);
  const txId = jsonField(obj, "txId", context);
  if (typeof txId === "string") {
    // A text-envelope Tx without cborHex cannot be reconstructed; reject.
    throw new HeadLogicShapeErrorCtor(`${context}: missing cborHex`);
  }
  throw new HeadLogicShapeErrorCtor(`${context}: missing cborHex`);
}

export function validationErrorToJson(err: ValidationError): JsonValue {
  return { reason: err.reason };
}

export function validationErrorFromJson(value: unknown): ValidationError {
  if (typeof value === "string") return { reason: value };
  const obj = jsonObject(value, "ValidationError");
  return { reason: jsonString(jsonField(obj, "reason", "ValidationError"), "ValidationError.reason") };
}

export function depositStatusToJson(status: DepositStatus): JsonValue {
  return status;
}

export function depositStatusFromJson(value: unknown): DepositStatus {
  if (value === "Inactive" || value === "Active" || value === "Expired") return value;
  throw new HeadLogicShapeErrorCtor(`DepositStatus: invalid ${String(value)}`);
}

export function depositToJson(deposit: Deposit): JsonValue {
  return {
    headId: deposit.headId.toHex(),
    deposited: utxoToJson(deposit.deposited),
    created: utcTimeToIsoString(deposit.created),
    deadline: utcTimeToIsoString(deposit.deadline),
    status: depositStatusToJson(deposit.status),
  };
}

export function depositFromJson(value: unknown): Deposit {
  const obj = jsonObject(value, "Deposit");
  return {
    headId: decodeHeadIdFromJson(jsonField(obj, "headId", "Deposit")),
    deposited: utxoFromJson(jsonField(obj, "deposited", "Deposit"), "Deposit.deposited"),
    created: utcTimeFromIsoString(jsonString(jsonField(obj, "created", "Deposit"), "Deposit.created")),
    deadline: utcTimeFromIsoString(jsonString(jsonField(obj, "deadline", "Deposit"), "Deposit.deadline")),
    status: depositStatusFromJson(jsonField(obj, "status", "Deposit")),
  };
}

export function trackedDepositToJson(tracked: TrackedDeposit): JsonValue {
  return {
    deposit: depositToJson(tracked.deposit),
    recordedAt: naturalToJson(tracked.recordedAt),
    consumedAt: tracked.consumedAt === null ? null : naturalToJson(tracked.consumedAt),
  };
}

export function trackedDepositFromJson(value: unknown): TrackedDeposit {
  const obj = jsonObject(value, "TrackedDeposit");
  const consumed = jsonField(obj, "consumedAt", "TrackedDeposit");
  return {
    deposit: depositFromJson(jsonField(obj, "deposit", "TrackedDeposit")),
    recordedAt: chainSlot(jsonNatural(jsonField(obj, "recordedAt", "TrackedDeposit"), "TrackedDeposit.recordedAt")),
    consumedAt:
      consumed === null || consumed === undefined
        ? null
        : chainSlot(jsonNatural(consumed, "TrackedDeposit.consumedAt")),
  };
}

function decodeHeadIdFromJson(value: unknown): HeadId {
  return decodeHeadIdJsonValue(jsonString(value, "HeadId"));
}

export function headIdToJson(id: HeadId): JsonValue {
  return id.toHex();
}

export function headIdFromJson(value: unknown): HeadId {
  const hex = typeof value === "string" ? value : jsonString(jsonField(value, "headId", "HeadId"), "HeadId");
  return decodeHeadIdJsonValue(hex);
}

function decodeHeadIdJsonValue(hex: string): HeadId {
  const clean = hex.replace(/^0x/, "");
  return HeadIdClass.fromHex(clean);
}

export function headSeedToJson(seed: HeadSeed): JsonValue {
  return bytesToHex(seed.bytes);
}

export function headSeedFromJson(value: unknown): HeadSeed {
  const hex = typeof value === "string" ? value : jsonString(jsonField(value, "headSeed", "HeadSeed"), "HeadSeed");
  return new HeadSeedClass(hexToBytes(hex.replace(/^0x/, ""), "HeadSeed"));
}

export function onChainIdToJson(id: OnChainId): JsonValue {
  return id.toHex();
}

export function onChainIdFromJson(value: unknown): OnChainId {
  const hex = typeof value === "string" ? value : jsonString(jsonField(value, "onChainId", "OnChainId"), "OnChainId");
  return new OnChainIdClass(hexToBytes(hex.replace(/^0x/, ""), "OnChainId"));
}

export function signatureToJson(sig: Signature): JsonValue {
  return bytesToHex(sig);
}

export function signatureFromJson(value: unknown, context = "Signature"): Signature {
  return jsonHexBytes(value, context);
}

export function multiSignatureToJson(multi: MultiSignature): JsonValue {
  return { multiSignature: multi.signatures.map((sig) => bytesToHex(sig)) };
}

export function multiSignatureFromJson(value: unknown): MultiSignature {
  let entries: readonly unknown[];
  if (typeof value === "object" && value !== null && !Array.isArray(value) && "multiSignature" in (value as object)) {
    entries = jsonArray(jsonField(value, "multiSignature", "MultiSignature"), "MultiSignature.multiSignature");
  } else {
    entries = jsonArray(value, "MultiSignature");
  }
  return { signatures: entries.map((entry, i) => jsonHexBytes(entry, `MultiSignature[${i}]`)) };
}

export function headParametersToJson(params: HeadParameters): JsonValue {
  return {
    contestationPeriod: naturalToJson(params.contestationPeriod),
    depositPeriod: params.depositPeriod.toString(),
    parties: params.parties.map(partyToJson),
  };
}

export function headParametersFromJson(value: unknown): HeadParameters {
  const obj = jsonObject(value, "HeadParameters");
  return {
    contestationPeriod: jsonNatural(jsonField(obj, "contestationPeriod", "HeadParameters"), "HeadParameters.contestationPeriod"),
    depositPeriod: jsonBigInt(jsonField(obj, "depositPeriod", "HeadParameters"), "HeadParameters.depositPeriod"),
    parties: jsonArray(jsonField(obj, "parties", "HeadParameters"), "HeadParameters.parties").map(partyFromJson),
  };
}

export function snapshotToJson(snap: Snapshot): JsonValue {
  return {
    headId: snap.headId.toHex(),
    version: naturalToJson(snap.version),
    number: naturalToJson(snap.number),
    confirmed: snap.confirmed.map(txToJson),
    utxo: utxoToJson(snap.utxo),
    utxoToCommit: snap.utxoToCommit === null ? null : utxoToJson(snap.utxoToCommit),
    depositTxId: snap.depositTxId === null ? null : bytesToHex(snap.depositTxId),
    utxoToDecommit: snap.utxoToDecommit === null ? null : utxoToJson(snap.utxoToDecommit),
  };
}

export function snapshotFromJson(value: unknown): Snapshot {
  const obj = jsonObject(value, "Snapshot");
  const utxoToCommit =
    jsonField(obj, "utxoToCommit", "Snapshot") === null || jsonField(obj, "utxoToCommit", "Snapshot") === undefined
      ? null
      : utxoFromJson(jsonField(obj, "utxoToCommit", "Snapshot"), "Snapshot.utxoToCommit");
  const deposit = jsonField(obj, "depositTxId", "Snapshot");
  const depositTxId = deposit === null || deposit === undefined ? null : jsonHexBytes(deposit, "Snapshot.depositTxId");
  const utxoToDecommit =
    jsonField(obj, "utxoToDecommit", "Snapshot") === null || jsonField(obj, "utxoToDecommit", "Snapshot") === undefined
      ? null
      : utxoFromJson(jsonField(obj, "utxoToDecommit", "Snapshot"), "Snapshot.utxoToDecommit");
  return snapshot({
    headId: decodeHeadIdJsonValue(jsonString(jsonField(obj, "headId", "Snapshot"), "Snapshot.headId")),
    version: snapshotVersion(jsonNatural(jsonField(obj, "version", "Snapshot"), "Snapshot.version")),
    number: snapshotNumber(jsonNatural(jsonField(obj, "number", "Snapshot"), "Snapshot.number")),
    confirmed: jsonArray(jsonField(obj, "confirmed", "Snapshot"), "Snapshot.confirmed").map((t, i) => txFromJson(t, `Snapshot.confirmed[${i}]`)),
    utxo: utxoFromJson(jsonField(obj, "utxo", "Snapshot"), "Snapshot.utxo"),
    utxoToCommit,
    depositTxId,
    utxoToDecommit,
  });
}

export function confirmedSnapshotToJson(value: ConfirmedSnapshot): JsonValue {
  if (value.kind === "InitialSnapshot") {
    return { tag: "InitialSnapshot", headId: value.headId.toHex() };
  }
  return {
    tag: "ConfirmedSnapshot",
    snapshot: snapshotToJson(value.snapshot),
    signatures: multiSignatureToJson(value.signatures),
  };
}

export function confirmedSnapshotFromJson(value: unknown): ConfirmedSnapshot {
  const obj = jsonObject(value, "ConfirmedSnapshot");
  const tag = jsonString(jsonField(obj, "tag", "ConfirmedSnapshot"), "ConfirmedSnapshot.tag");
  if (tag === "InitialSnapshot") {
    return { kind: "InitialSnapshot", headId: decodeHeadIdJsonValue(jsonString(jsonField(obj, "headId", "ConfirmedSnapshot"), "ConfirmedSnapshot.headId")) };
  }
  if (tag === "ConfirmedSnapshot") {
    return {
      kind: "ConfirmedSnapshot",
      snapshot: snapshotFromJson(jsonField(obj, "snapshot", "ConfirmedSnapshot")),
      signatures: multiSignatureFromJson(jsonField(obj, "signatures", "ConfirmedSnapshot")),
    };
  }
  throw new HeadLogicShapeErrorCtor(`ConfirmedSnapshot: unknown tag ${tag}`);
}

export function fanoutModeToJson(mode: FanoutMode): JsonValue {
  switch (mode.kind) {
    case "AutoDrain":
      return { tag: "AutoDrain" };
    case "DistributingSelection":
      return { tag: "DistributingSelection", selection: utxoToJson(mode.selection) };
    case "AwaitingSelection":
      return { tag: "AwaitingSelection" };
  }
}

export function fanoutModeFromJson(value: unknown): FanoutMode {
  const obj = jsonObject(value, "FanoutMode");
  const tag = jsonString(jsonField(obj, "tag", "FanoutMode"), "FanoutMode.tag");
  switch (tag) {
    case "AutoDrain":
      return autoDrain;
    case "DistributingSelection":
      return distributingSelection(utxoFromJson(jsonField(obj, "selection", "FanoutMode"), "FanoutMode.selection"));
    case "AwaitingSelection":
      return awaitingSelection;
    default:
      throw new HeadLogicShapeErrorCtor(`FanoutMode: unknown tag ${tag}`);
  }
}

export function seenSnapshotToJson(seen: SeenSnapshot): JsonValue {
  switch (seen.kind) {
    case "NoSeenSnapshot":
      return { tag: "NoSeenSnapshot" };
    case "LastSeenSnapshot":
      return { tag: "LastSeenSnapshot", lastSeen: naturalToJson(seen.lastSeen) };
    case "RequestedSnapshot":
      return { tag: "RequestedSnapshot", lastSeen: naturalToJson(seen.lastSeen), requested: naturalToJson(seen.requested) };
    case "AwaitingSnapshotTransactions":
      return {
        tag: "AwaitingSnapshotTransactions",
        lastSeen: naturalToJson(seen.lastSeen),
        requested: naturalToJson(seen.requested),
        transactionIds: seen.transactionIds.map((id) => bytesToHex(id)),
      };
    case "SeenSnapshot": {
      const signatories: Record<string, JsonValue> = {};
      for (const [vkey, sig] of seen.signatories) signatories[vkey] = bytesToHex(sig);
      return {
        tag: "SeenSnapshot",
        snapshot: snapshotToJson(seen.cachedSnapshot.snapshot),
        signatories,
      };
    }
  }
}

export function seenSnapshotFromJson(value: unknown): SeenSnapshot {
  const obj = jsonObject(value, "SeenSnapshot");
  const tag = jsonString(jsonField(obj, "tag", "SeenSnapshot"), "SeenSnapshot.tag");
  switch (tag) {
    case "NoSeenSnapshot":
      return { kind: "NoSeenSnapshot" };
    case "LastSeenSnapshot":
      return { kind: "LastSeenSnapshot", lastSeen: jsonNatural(jsonField(obj, "lastSeen", "SeenSnapshot"), "SeenSnapshot.lastSeen") };
    case "RequestedSnapshot":
      return {
        kind: "RequestedSnapshot",
        lastSeen: jsonNatural(jsonField(obj, "lastSeen", "SeenSnapshot"), "SeenSnapshot.lastSeen"),
        requested: jsonNatural(jsonField(obj, "requested", "SeenSnapshot"), "SeenSnapshot.requested"),
      };
    case "AwaitingSnapshotTransactions":
      return {
        kind: "AwaitingSnapshotTransactions",
        lastSeen: jsonNatural(jsonField(obj, "lastSeen", "SeenSnapshot"), "SeenSnapshot.lastSeen"),
        requested: jsonNatural(jsonField(obj, "requested", "SeenSnapshot"), "SeenSnapshot.requested"),
        transactionIds: jsonArray(jsonField(obj, "transactionIds", "SeenSnapshot"), "SeenSnapshot.transactionIds").map(
          (id, i) => jsonHexBytes(id, `SeenSnapshot.transactionIds[${i}]`),
        ),
      };
    case "SeenSnapshot": {
      const sigObj = jsonObject(jsonField(obj, "signatories", "SeenSnapshot"), "SeenSnapshot.signatories");
      const sigs = new Map<string, Signature>();
      for (const [vkey, v] of Object.entries(sigObj)) sigs.set(vkey, jsonHexBytes(v, `SeenSnapshot.signatories.${vkey}`));
      return mkSeenSnapshot(snapshotFromJson(jsonField(obj, "snapshot", "SeenSnapshot")), sigs);
    }
    default:
      throw new HeadLogicShapeErrorCtor(`SeenSnapshot: unknown tag ${tag}`);
  }
}

export function finalizedSnapshotToJson(value: FinalizedSnapshot): JsonValue {
  return {
    snapshot: confirmedSnapshotToJson(value.snapshot),
    observedAtSlot: naturalToJson(value.observedAtSlot),
  };
}

export function finalizedSnapshotFromJson(value: unknown): FinalizedSnapshot {
  const obj = jsonObject(value, "FinalizedSnapshot");
  return {
    kind: "FinalizedSnapshot",
    snapshot: confirmedSnapshotFromJson(jsonField(obj, "snapshot", "FinalizedSnapshot")),
    observedAtSlot: chainSlot(jsonNatural(jsonField(obj, "observedAtSlot", "FinalizedSnapshot"), "FinalizedSnapshot.observedAtSlot")),
  };
}

export function coordinatedHeadStateToJson(chs: CoordinatedHeadState): JsonValue {
  const allTxs: Record<string, JsonValue> = {};
  for (const key of [...chs.allTxs.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
    allTxs[key] = txToJson(chs.allTxs.get(key)!);
  }
  return {
    localUTxO: utxoToJson(chs.localUTxO),
    localTxs: chs.localTxs.map(txToJson),
    allTxs,
    confirmedSnapshot: confirmedSnapshotToJson(chs.confirmedSnapshot),
    seenSnapshot: seenSnapshotToJson(chs.seenSnapshot),
    currentDepositTxId: chs.currentDepositTxId === null ? null : bytesToHex(chs.currentDepositTxId),
    decommitTx: chs.decommitTx === null ? null : txToJson(chs.decommitTx),
    version: naturalToJson(chs.version),
    finalizedCommit: chs.finalizedCommit === null ? null : finalizedSnapshotToJson(chs.finalizedCommit),
    finalizedDecommit: chs.finalizedDecommit === null ? null : finalizedSnapshotToJson(chs.finalizedDecommit),
  };
}

export function coordinatedHeadStateFromJson(value: unknown): CoordinatedHeadState {
  const obj = jsonObject(value, "CoordinatedHeadState");
  const allTxsObj = jsonObject(jsonField(obj, "allTxs", "CoordinatedHeadState"), "CoordinatedHeadState.allTxs");
  const allTxs = new Map<string, Uint8Array>();
  for (const [key, v] of Object.entries(allTxsObj)) allTxs.set(key, txFromJson(v, `CoordinatedHeadState.allTxs.${key}`));
  const deposit = jsonField(obj, "currentDepositTxId", "CoordinatedHeadState");
  const decommit = jsonField(obj, "decommitTx", "CoordinatedHeadState");
  const fc = jsonField(obj, "finalizedCommit", "CoordinatedHeadState");
  const fd = jsonField(obj, "finalizedDecommit", "CoordinatedHeadState");
  return {
    localUTxO: utxoFromJson(jsonField(obj, "localUTxO", "CoordinatedHeadState"), "CoordinatedHeadState.localUTxO"),
    localTxs: jsonArray(jsonField(obj, "localTxs", "CoordinatedHeadState"), "CoordinatedHeadState.localTxs").map(
      (t, i) => txFromJson(t, `CoordinatedHeadState.localTxs[${i}]`),
    ),
    allTxs,
    confirmedSnapshot: confirmedSnapshotFromJson(jsonField(obj, "confirmedSnapshot", "CoordinatedHeadState")),
    seenSnapshot: seenSnapshotFromJson(jsonField(obj, "seenSnapshot", "CoordinatedHeadState")),
    currentDepositTxId: deposit === null || deposit === undefined ? null : jsonHexBytes(deposit, "CoordinatedHeadState.currentDepositTxId"),
    decommitTx: decommit === null || decommit === undefined ? null : txFromJson(decommit, "CoordinatedHeadState.decommitTx"),
    version: snapshotVersion(jsonNatural(jsonField(obj, "version", "CoordinatedHeadState"), "CoordinatedHeadState.version")),
    finalizedCommit: fc === null || fc === undefined ? null : finalizedSnapshotFromJson(fc),
    finalizedDecommit: fd === null || fd === undefined ? null : finalizedSnapshotFromJson(fd),
  };
}

export function headStateToJson(state: HeadState): JsonValue {
  switch (state.kind) {
    case "Idle":
      return { tag: "Idle", chainState: chainStateAtToJson(state.state.chainState) };
    case "Open":
      return {
        tag: "Open",
        parameters: headParametersToJson(state.state.parameters),
        coordinatedHeadState: coordinatedHeadStateToJson(state.state.coordinatedHeadState),
        chainState: chainStateAtToJson(state.state.chainState),
        headId: state.state.headId.toHex(),
        headSeed: headSeedToJson(state.state.headSeed),
      };
    case "Closed":
      return {
        tag: "Closed",
        parameters: headParametersToJson(state.state.parameters),
        confirmedSnapshot: confirmedSnapshotToJson(state.state.confirmedSnapshot),
        contestationDeadline: utcTimeToIsoString(state.state.contestationDeadline),
        readyToFanoutSent: state.state.readyToFanoutSent,
        chainState: chainStateAtToJson(state.state.chainState),
        headId: state.state.headId.toHex(),
        headSeed: headSeedToJson(state.state.headSeed),
        version: naturalToJson(state.state.version),
        unconfirmedSnapshot: state.state.unconfirmedSnapshot === null ? null : snapshotToJson(state.state.unconfirmedSnapshot),
      };
    case "FanoutProgress": {
      const st = state.state;
      return {
        tag: "FanoutProgress",
        parameters: headParametersToJson(st.parameters),
        confirmedSnapshot: confirmedSnapshotToJson(st.confirmedSnapshot),
        contestationDeadline: utcTimeToIsoString(st.contestationDeadline),
        chainState: chainStateAtToJson(st.chainState),
        headId: st.headId.toHex(),
        headSeed: headSeedToJson(st.headSeed),
        version: naturalToJson(st.version),
        remainingOutputs: utxoToJson(st.remainingOutputs),
        distributedOutputs: utxoToJson(st.distributedOutputs),
        mode: fanoutModeToJson(st.mode),
        fanoutDatum: st.fanoutDatum,
        readyToFanoutSent: st.readyToFanoutSent,
        unconfirmedSnapshot: st.unconfirmedSnapshot === null ? null : snapshotToJson(st.unconfirmedSnapshot),
      };
    }
    case "Finalized":
      return {
        tag: "Finalized",
        headId: state.state.headId.toHex(),
        chainState: chainStateAtToJson(state.state.chainState),
      };
  }
}

export function headStateFromJson(value: unknown): HeadState {
  const obj = jsonObject(value, "HeadState");
  const tag = jsonString(jsonField(obj, "tag", "HeadState"), "HeadState.tag");
  switch (tag) {
    case "Idle":
      return idleHead(chainStateAtFromJson(jsonField(obj, "chainState", "HeadState")));
    case "Open": {
      const open = {
        kind: "OpenState" as const,
        parameters: headParametersFromJson(jsonField(obj, "parameters", "HeadState")),
        coordinatedHeadState: coordinatedHeadStateFromJson(jsonField(obj, "coordinatedHeadState", "HeadState")),
        chainState: chainStateAtFromJson(jsonField(obj, "chainState", "HeadState")),
        headId: decodeHeadIdJsonValue(jsonString(jsonField(obj, "headId", "HeadState"), "HeadState.headId")),
        headSeed: headSeedFromJson(jsonField(obj, "headSeed", "HeadState")),
      };
      return { kind: "Open", state: open };
    }
    case "Closed": {
      const unconf = jsonField(obj, "unconfirmedSnapshot", "HeadState");
      const closed: ClosedState = {
        kind: "ClosedState",
        parameters: headParametersFromJson(jsonField(obj, "parameters", "HeadState")),
        confirmedSnapshot: confirmedSnapshotFromJson(jsonField(obj, "confirmedSnapshot", "HeadState")),
        contestationDeadline: utcTimeFromIsoString(jsonString(jsonField(obj, "contestationDeadline", "HeadState"), "HeadState.contestationDeadline")),
        readyToFanoutSent: jsonBool(jsonField(obj, "readyToFanoutSent", "HeadState"), "HeadState.readyToFanoutSent"),
        chainState: chainStateAtFromJson(jsonField(obj, "chainState", "HeadState")),
        headId: decodeHeadIdJsonValue(jsonString(jsonField(obj, "headId", "HeadState"), "HeadState.headId")),
        headSeed: headSeedFromJson(jsonField(obj, "headSeed", "HeadState")),
        version: snapshotVersion(jsonNatural(jsonField(obj, "version", "HeadState"), "HeadState.version")),
        unconfirmedSnapshot: unconf === null || unconf === undefined ? null : snapshotFromJson(unconf),
      };
      return { kind: "Closed", state: closed };
    }
    case "FanoutProgress": {
      const unconf = jsonField(obj, "unconfirmedSnapshot", "HeadState");
      const pfs: PartialFanoutState = {
        kind: "PartialFanoutState",
        parameters: headParametersFromJson(jsonField(obj, "parameters", "HeadState")),
        confirmedSnapshot: confirmedSnapshotFromJson(jsonField(obj, "confirmedSnapshot", "HeadState")),
        contestationDeadline: utcTimeFromIsoString(jsonString(jsonField(obj, "contestationDeadline", "HeadState"), "HeadState.contestationDeadline")),
        chainState: chainStateAtFromJson(jsonField(obj, "chainState", "HeadState")),
        headId: decodeHeadIdJsonValue(jsonString(jsonField(obj, "headId", "HeadState"), "HeadState.headId")),
        headSeed: headSeedFromJson(jsonField(obj, "headSeed", "HeadState")),
        version: snapshotVersion(jsonNatural(jsonField(obj, "version", "HeadState"), "HeadState.version")),
        remainingOutputs: utxoFromJson(jsonField(obj, "remainingOutputs", "HeadState"), "HeadState.remainingOutputs"),
        distributedOutputs: utxoFromJson(jsonField(obj, "distributedOutputs", "HeadState"), "HeadState.distributedOutputs"),
        mode: fanoutModeFromJson(jsonField(obj, "mode", "HeadState")),
        fanoutDatum: (() => {
          const d = jsonString(jsonField(obj, "fanoutDatum", "HeadState"), "HeadState.fanoutDatum");
          if (d === "DatumClosed" || d === "DatumFanoutProgress") return d;
          throw new HeadLogicShapeErrorCtor(`HeadState.fanoutDatum: invalid ${d}`);
        })(),
        readyToFanoutSent: jsonBool(jsonField(obj, "readyToFanoutSent", "HeadState"), "HeadState.readyToFanoutSent"),
        unconfirmedSnapshot: unconf === null || unconf === undefined ? null : snapshotFromJson(unconf),
      };
      return { kind: "FanoutProgress", state: pfs };
    }
    case "Finalized":
      return finalizedHead(transcriptHeadIdFromJson(obj), chainStateAtFromJson(jsonField(obj, "chainState", "HeadState")));
    default:
      throw new HeadLogicShapeErrorCtor(`HeadState: unknown tag ${tag}`);
  }
}

function transcriptHeadIdFromJson(obj: Record<string, unknown>): HeadId {
  return decodeHeadIdJsonValue(jsonString(jsonField(obj, "headId", "HeadState"), "HeadState.headId"));
}

export function nodeStateToJson(node: NodeState): JsonValue {
  const deposits: Record<string, JsonValue> = {};
  for (const key of sortedTrackedDepositKeys(node.deposits)) {
    deposits[key] = trackedDepositToJson(node.deposits.get(key)!);
  }
  return {
    tag: node.kind,
    headState: headStateToJson(node.headState),
    deposits,
    chainPointTime: chainPointTimeToJson(node.chainPointTime),
  };
}

export function nodeStateFromJson(value: unknown): NodeState {
  const obj = jsonObject(value, "NodeState");
  const tag = jsonString(jsonField(obj, "tag", "NodeState"), "NodeState.tag");
  if (tag !== "NodeInSync" && tag !== "NodeCatchingUp") {
    throw new HeadLogicShapeErrorCtor(`NodeState: unknown tag ${tag}`);
  }
  const depositsObj = jsonObject(jsonField(obj, "deposits", "NodeState"), "NodeState.deposits");
  const deposits = new Map<string, TrackedDeposit>();
  for (const [key, v] of Object.entries(depositsObj)) deposits.set(key, trackedDepositFromJson(v));
  return {
    kind: tag,
    headState: headStateFromJson(jsonField(obj, "headState", "NodeState")),
    deposits,
    chainPointTime: chainPointTimeFromJson(jsonField(obj, "chainPointTime", "NodeState")),
  };
}

export function encodeHeadStateJson(state: HeadState): string {
  return JSON.stringify(headStateToJson(state));
}

export function decodeHeadStateJson(value: string | JsonValue): HeadState {
  return headStateFromJson(typeof value === "string" ? JSON.parse(value) : value);
}

export function encodeNodeStateJson(node: NodeState): string {
  return JSON.stringify(nodeStateToJson(node));
}

export function decodeNodeStateJson(value: string | JsonValue): NodeState {
  return nodeStateFromJson(typeof value === "string" ? JSON.parse(value) : value);
}

export function encodeSnapshotJson(snap: Snapshot): string {
  return JSON.stringify(snapshotToJson(snap));
}

export function decodeSnapshotJson(value: string | JsonValue): Snapshot {
  return snapshotFromJson(typeof value === "string" ? JSON.parse(value) : value);
}
