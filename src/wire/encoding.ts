/**
 * Hydra wire CBOR primitives (slice 05).
 *
 * The upstream codecs are Haskell `cborg-generic-tagged` `genericToCBOR` /
 * `genericFromCBOR` plus cardano-binary instances:
 *
 * - A constructor is a *flat* sequence: CBOR text tag (constructor name) followed by
 *   fields in declaration order. There is no enclosing array around an ADT value, and
 *   nested ADTs are flattened into the token stream of the enclosing container.
 * - Lists (`[a]`) are indefinite-length CBOR arrays (`9f ... ff`) holding the flat
 *   element encodings. A list of newtype/record ADTs therefore has more raw CBOR
 *   tokens than elements; decoders consume fields per known schema.
 * - `Maybe a` is a definite-length array of length 0 (`Nothing` = `80`) or 1
 *   (`Just` = `81` + value encoding).
 * - `Natural` values use minimal unsigned CBOR integers; `NominalDiffTime` is an
 *   integer count of picoseconds (`MkFixed`).
 * - Maps are definite CBOR maps; cardano ledger `UTxO` maps are keyed by `TxIn`.
 *
 * This module provides a tiny writer and a token-cursor reader. A cursor yields raw
 * CBOR items either from a byte buffer (a flat ADT value serialised on its own) or
 * from the children of a parsed CBOR array (the `serialize' @[sample]` golden files).
 *
 * The reader deliberately tracks tokens instead of trusting CBOR item boundaries for
 * ADT values, because the Haskell encoding does not group an ADT's tag/fields into
 * one CBOR item.
 */
import {
  Cbor,
  CborArray,
  CborBytes,
  CborMap,
  CborNegInt,
  CborObj,
  CborTag,
  CborText,
  CborUInt,
  type ParseOptions,
} from "@harmoniclabs/cbor";

/** Largest CBOR uint64 head value (Haskell `Natural` wire bound here). */
export const CBOR_UINT64_MAX = 0xffffffffffffffffn;

// ---------------------------------------------------------------------------
// Typed wire errors
// ---------------------------------------------------------------------------

/** Base class for every wire-model failure. */
export class HydraWireError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = new.target.name;
  }
}

/** Decoding/encoding failure against the frozen Hydra CBOR shape. */
export class WireDecodeError extends HydraWireError {}

/** Wrong CBOR major type for a field or malformed payload bytes. */
export class WireShapeError extends WireDecodeError {}

/** The expected constructor tag text was absent or a different tag was read. */
export class WireTagError extends WireDecodeError {}

/** Missing fields, an extra token, or a Maybe with more than one element. */
export class WireFieldCountError extends WireDecodeError {}

/** Integer field out of the non-negative CBOR uint64 range. */
export class WireIntegerError extends WireDecodeError {}

/** Integer value exceeds the unsigned 64-bit CBOR range (or is a bignum tag). */
export class WireIntegerOverflowError extends WireIntegerError {}

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function writeHead(w: CborWriter, major: number, value: number): void {
  // value is non-negative and <= Number.MAX_SAFE_INTEGER for lengths; for
  // integers use writeUIntHead with bigint.
  if (value <= 23) {
    w.rawByte((major << 5) | value);
  } else if (value <= 0xff) {
    w.rawByte((major << 5) | 24);
    w.rawByte(value);
  } else if (value <= 0xffff) {
    w.rawByte((major << 5) | 25);
    w.rawByte((value >>> 8) & 0xff);
    w.rawByte(value & 0xff);
  } else if (value <= 0xffffffff) {
    w.rawByte((major << 5) | 26);
    w.rawByte((value >>> 24) & 0xff);
    w.rawByte((value >>> 16) & 0xff);
    w.rawByte((value >>> 8) & 0xff);
    w.rawByte(value & 0xff);
  } else {
    throw new WireIntegerOverflowError(`CBOR length ${value} exceeds uint32`);
  }
}

function writeHeadBig(w: CborWriter, major: number, value: bigint, what: string): void {
  if (value < 0n) {
    throw new WireIntegerError(`${what}: negative integer ${value.toString()}`);
  }
  if (value > CBOR_UINT64_MAX) {
    throw new WireIntegerOverflowError(
      `${what}: integer ${value.toString()} exceeds CBOR uint64 max ${CBOR_UINT64_MAX.toString()}`,
    );
  }
  if (value <= 23n) {
    w.rawByte((major << 5) | Number(value));
  } else if (value <= 0xffn) {
    w.rawByte((major << 5) | 24);
    w.rawByte(Number(value));
  } else if (value <= 0xffffn) {
    w.rawByte((major << 5) | 25);
    w.rawUint16(Number(value));
  } else if (value <= 0xffffffffn) {
    w.rawByte((major << 5) | 26);
    w.rawUint32(Number(value));
  } else {
    w.rawByte((major << 5) | 27);
    w.writeUint64Bytes(value);
  }
}

export class CborWriter {
  private readonly chunks: Uint8Array[] = [];
  private length = 0;

  rawByte(byte: number): void {
    const chunk = new Uint8Array([byte & 0xff]);
    this.chunks.push(chunk);
    this.length += 1;
  }

  raw(chunk: Uint8Array): void {
    if (chunk.length === 0) return;
    this.chunks.push(chunk);
    this.length += chunk.length;
  }

  rawUint16(value: number): void {
    this.rawByte((value >>> 8) & 0xff);
    this.rawByte(value & 0xff);
  }

  rawUint32(value: number): void {
    this.rawByte((value >>> 24) & 0xff);
    this.rawByte((value >>> 16) & 0xff);
    this.rawByte((value >>> 8) & 0xff);
    this.rawByte(value & 0xff);
  }

  writeUint64Bytes(value: bigint): void {
    for (let shift = 56n; shift >= 0n; shift -= 8n) {
      this.rawByte(Number((value >> shift) & 0xffn));
    }
  }

  /** Minimal unsigned integer (`Natural` / CBOR major 0). */
  uint(value: bigint | number, what = "uint"): void {
    if (typeof value === "number" && !Number.isInteger(value)) {
      throw new WireIntegerError(`${what}: non-integer ${value}`);
    }
    const n = typeof value === "number" ? BigInt(value) : value;
    writeHeadBig(this, 0, n, what);
  }

  /** Minimal signed integer (CBOR major 0 for >= 0, major 1 for < 0). */
  int(value: bigint): void {
    if (value >= 0n) {
      writeHeadBig(this, 0, value, "int");
    } else {
      const magnitude = -1n - value;
      if (magnitude > CBOR_UINT64_MAX) {
        throw new WireIntegerOverflowError(`int: ${value.toString()} below int64 range`);
      }
      if (magnitude <= 23n) {
        this.rawByte((1 << 5) | Number(magnitude));
      } else if (magnitude <= 0xffn) {
        this.rawByte((1 << 5) | 24);
        this.rawByte(Number(magnitude));
      } else if (magnitude <= 0xffffn) {
        this.rawByte((1 << 5) | 25);
        this.rawUint16(Number(magnitude));
      } else if (magnitude <= 0xffffffffn) {
        this.rawByte((1 << 5) | 26);
        this.rawUint32(Number(magnitude));
      } else {
        this.rawByte((1 << 5) | 27);
        this.writeUint64Bytes(magnitude);
      }
    }
  }

  /** CBOR byte string (major 2), definite minimal-length head. */
  bytes(value: Uint8Array): void {
    if (value.length > 0xffffffff) {
      throw new WireIntegerOverflowError(`byte string length ${value.length} exceeds uint32`);
    }
    writeHead(this, 2, value.length);
    this.raw(value);
  }

  /** CBOR text string (major 3), definite UTF-8. */
  text(value: string): void {
    const bytes = textEncoder.encode(value);
    if (bytes.length > 0xffffffff) {
      throw new WireIntegerOverflowError(`text length ${bytes.length} exceeds uint32`);
    }
    writeHead(this, 3, bytes.length);
    this.raw(bytes);
  }

  /** Definite array header only; caller writes the elements. */
  arrayHeader(length: number): void {
    writeHead(this, 4, length);
  }

  /** Definite map header only; caller writes key/value pairs. */
  mapHeader(length: number): void {
    writeHead(this, 5, length);
  }

  /** Indefinite array start/end markers. */
  beginIndefArray(): void {
    this.rawByte(0x9f);
  }

  endIndefArray(): void {
    this.rawByte(0xff);
  }

  /** Current bytes (copies out of the chunk list into one contiguous buffer). */
  render(): Uint8Array {
    const out = new Uint8Array(this.length);
    let at = 0;
    for (const chunk of this.chunks) {
      out.set(chunk, at);
      at += chunk.length;
    }
    return out;
  }
}

export type WriteFn = (w: CborWriter) => void;

/** Empty writer exported for encoders that compose into one token buffer. */
export function createWriter(): CborWriter {
  return new CborWriter();
}

/** Render a closure into CBOR bytes. */
export function encodeWith(write: WriteFn): Uint8Array {
  const w = new CborWriter();
  write(w);
  return w.render();
}

/** Write a constructor tag as CBOR text. */
export function writeTag(w: CborWriter, tag: string): void {
  w.text(tag);
}

/** Write a constructor tag followed by declaration-order field encodings. */
export function writeTagged(w: CborWriter, tag: string, fields: readonly WriteFn[]): void {
  w.text(tag);
  for (const field of fields) field(w);
}

/** Encode a tagged constructor value flat. */
export function encodeTagged(tag: string, fields: readonly WriteFn[]): Uint8Array {
  return encodeWith((w) => writeTagged(w, tag, fields));
}

/** Write an indefinite-length CBOR array of flat element encodings. */
export function writeFlatList(
  w: CborWriter,
  count: number,
  writeItem: (w: CborWriter) => void,
): void {
  w.beginIndefArray();
  for (let i = 0; i < count; i++) writeItem(w);
  w.endIndefArray();
}

/**
 * Haskell `Maybe`: definite array length 0 for `Nothing`, definite array length 1
 * containing the value encoding for `Just`.
 */
export function writeMaybe<T>(
  w: CborWriter,
  value: T | null | undefined,
  writeJust: (w: CborWriter, value: T) => void,
): void {
  if (value === null || value === undefined) {
    w.arrayHeader(0);
  } else {
    w.arrayHeader(1);
    writeJust(w, value);
  }
}

/** Wrap already-encoded flat values as an indefinite list of samples (`serialize' @[a]`). */
export function encodeTokenList(encodedItems: readonly Uint8Array[]): Uint8Array {
  return encodeWith((w) => {
    w.beginIndefArray();
    for (const item of encodedItems) w.raw(item);
    w.endIndefArray();
  });
}

// ---------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------

/** A cursor over a sequence of raw CBOR items (tokens). */
export interface TokenCursor {
  /** Next raw CBOR item; throws `WireFieldCountError` when the cursor is exhausted. */
  take(context: string): CborObj;
  /** Next raw CBOR item or undefined at the end. */
  tryTake(): CborObj | undefined;
  /** True when no token remains. */
  isEmpty(): boolean;
}

class ArrayCursor implements TokenCursor {
  private index = 0;

  constructor(private readonly items: readonly CborObj[]) {}

  tryTake(): CborObj | undefined {
    const at = this.index;
    if (at >= this.items.length) return undefined;
    this.index += 1;
    return this.items[at];
  }

  take(context: string): CborObj {
    const item = this.tryTake();
    if (item === undefined) {
      throw new WireFieldCountError(`${context}: expected another field/token, cursor exhausted`);
    }
    return item;
  }

  isEmpty(): boolean {
    return this.index >= this.items.length;
  }
}

const PARSE_OPTIONS: ParseOptions = { keepRef: true };

/**
 * Cursor over raw bytes. Each `tryTake` parses exactly one CBOR item with
 * `Cbor.parseWithOffset` and advances by that item's byte length.
 */
class RawCursor implements TokenCursor {
  private offset = 0;

  constructor(private readonly bytes: Uint8Array) {}

  tryTake(): CborObj | undefined {
    if (this.offset >= this.bytes.length) return undefined;
    let parsed: { parsed: CborObj; offset: number };
    try {
      parsed = Cbor.parseWithOffset(this.bytes.subarray(this.offset), PARSE_OPTIONS);
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      throw new WireShapeError(`invalid CBOR at byte offset ${this.offset}: ${reason}`, {
        cause: error,
      });
    }
    if (parsed.offset <= 0) {
      throw new WireShapeError(`invalid CBOR: parser consumed 0 bytes at offset ${this.offset}`);
    }
    this.offset += parsed.offset;
    return parsed.parsed;
  }

  take(context: string): CborObj {
    const item = this.tryTake();
    if (item === undefined) {
      throw new WireFieldCountError(`${context}: expected another field/token, cursor exhausted`);
    }
    return item;
  }

  isEmpty(): boolean {
    return this.offset >= this.bytes.length;
  }
}

/** Build a cursor over a flat CBOR value's bytes. */
export function tokenCursor(bytes: Uint8Array): TokenCursor {
  return new RawCursor(bytes);
}

/** Build a cursor over the raw child tokens of an already-parsed array. */
export function arrayCursor(items: readonly CborObj[]): TokenCursor {
  return new ArrayCursor(items);
}

/**
 * Decode a golden sample-list (`serialize' @[sample]`): an indefinite array whose
 * tokens are the flat encodings of all samples. `decodeItem` consumes one sample's
 * tokens from the shared cursor; the loop stops when the array's tokens run out.
 */
export function decodeTokenList<T>(
  bytes: Uint8Array,
  context: string,
  decodeItem: (cursor: TokenCursor) => T,
): T[] {
  let parsed: { parsed: CborObj; offset: number };
  try {
    parsed = Cbor.parseWithOffset(bytes, PARSE_OPTIONS);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new WireShapeError(`${context}: invalid CBOR: ${reason}`, { cause: error });
  }
  if (parsed.offset !== bytes.length) {
    throw new WireFieldCountError(
      `${context}: trailing ${bytes.length - parsed.offset} byte(s) after sample list`,
    );
  }
  if (!(parsed.parsed instanceof CborArray)) {
    throw new WireShapeError(`${context}: expected CBOR array of samples`);
  }
  const cursor = arrayCursor(parsed.parsed.array);
  const out: T[] = [];
  while (!cursor.isEmpty()) {
    out.push(decodeItem(cursor));
  }
  return out;
}

/** Decode one standalone flat ADT value and reject any trailing tokens. */
export function decodeSingleFromBytes<T>(
  bytes: Uint8Array,
  context: string,
  decodeItem: (cursor: TokenCursor) => T,
): T {
  const cursor = new RawCursor(bytes);
  const value = decodeItem(cursor);
  if (!cursor.isEmpty()) {
    throw new WireFieldCountError(`${context}: trailing token(s) after value`);
  }
  return value;
}

// ---------------------------------------------------------------------------
// Field readers
// ---------------------------------------------------------------------------

/** Read a CBOR text item (`Tag text`) without matching it. */
export function readText(cursor: TokenCursor, context: string): string {
  const item = cursor.take(context);
  if (!(item instanceof CborText)) {
    throw new WireShapeError(`${context}: expected CBOR text, got ${item.constructor.name}`);
  }
  if (!item.isDefiniteLength) {
    throw new WireShapeError(`${context}: expected definite-length text, got chunked text`);
  }
  return item.text;
}

/** Read a CBOR text tag and assert its exact value. */
export function readTag(cursor: TokenCursor, expected: string, context: string): string {
  const item = cursor.take(context);
  if (!(item instanceof CborText)) {
    throw new WireTagError(
      `${context}: expected constructor tag text "${expected}", got ${item.constructor.name}`,
    );
  }
  if (!item.isDefiniteLength) {
    throw new WireTagError(`${context}: expected definite constructor tag text, got chunked text`);
  }
  if (item.text !== expected) {
    throw new WireTagError(
      `${context}: expected constructor tag "${expected}", got "${item.text}"`,
    );
  }
  return item.text;
}

/** Read a constructor tag and return it (for sum types); validate separately. */
export function readTagText(cursor: TokenCursor, context: string): string {
  const item = cursor.take(context);
  if (!(item instanceof CborText)) {
    throw new WireTagError(
      `${context}: expected constructor tag text, got ${item.constructor.name}`,
    );
  }
  if (!item.isDefiniteLength) {
    throw new WireTagError(`${context}: expected definite constructor tag text, got chunked text`);
  }
  return item.text;
}

/** Read a definite CBOR byte string, optionally requiring an exact length. */
export function readBytes(
  cursor: TokenCursor,
  context: string,
  expectedLength?: number,
): Uint8Array {
  const item = cursor.take(context);
  if (!(item instanceof CborBytes)) {
    throw new WireShapeError(`${context}: expected CBOR bytes, got ${item.constructor.name}`);
  }
  if (!item.isDefiniteLength) {
    throw new WireShapeError(`${context}: expected definite-length bytes, got chunked bytes`);
  }
  const value = item.bytes;
  if (expectedLength !== undefined && value.length !== expectedLength) {
    throw new WireShapeError(
      `${context}: expected ${expectedLength} byte(s), got ${value.length}`,
    );
  }
  return new Uint8Array(value);
}

/**
 * Read a non-negative CBOR integer in the uint64 range.
 * Negative ints, tag-2 bignums and values above `CBOR_UINT64_MAX` throw typed errors.
 */
export function readUInt64(cursor: TokenCursor, context: string): bigint {
  const item = cursor.take(context);
  if (item instanceof CborNegInt) {
    throw new WireIntegerError(`${context}: negative integer ${item.num.toString()}`);
  }
  if (!(item instanceof CborUInt)) {
    throw new WireShapeError(`${context}: expected CBOR integer, got ${item.constructor.name}`);
  }
  if (item.isBigNum()) {
    throw new WireIntegerOverflowError(
      `${context}: bignum tag encoding ${item.num.toString()} is not a plain uint64`,
    );
  }
  if (item.num > CBOR_UINT64_MAX) {
    throw new WireIntegerOverflowError(
      `${context}: integer ${item.num.toString()} exceeds CBOR uint64 max`,
    );
  }
  return item.num;
}

/** Read a signed CBOR integer in int64/uint64 range (used by NominalDiffTime). */
export function readInt64(cursor: TokenCursor, context: string): bigint {
  const item = cursor.take(context);
  if (item instanceof CborNegInt) {
    if (item.isBigNum()) {
      throw new WireIntegerOverflowError(`${context}: bignum tag encoding is not a plain integer`);
    }
    // @harmoniclabs/cbor 2.x stores the signed value directly (`0x20` -> -1n), not its magnitude.
    if (item.num < -(CBOR_UINT64_MAX + 1n)) {
      throw new WireIntegerOverflowError(`${context}: negative integer below int64 range`);
    }
    return item.num;
  }
  if (!(item instanceof CborUInt)) {
    throw new WireShapeError(`${context}: expected CBOR integer, got ${item.constructor.name}`);
  }
  if (item.isBigNum()) {
    throw new WireIntegerOverflowError(`${context}: bignum tag encoding is not a plain integer`);
  }
  if (item.num > CBOR_UINT64_MAX) {
    throw new WireIntegerOverflowError(`${context}: integer exceeds CBOR uint64 max`);
  }
  return item.num;
}

/** Read a Haskell `[a]` indefinite array, decoding flat element tokens until exhausted. */
export function readList<T>(
  cursor: TokenCursor,
  context: string,
  decodeItem: (cursor: TokenCursor) => T,
): T[] {
  const item = cursor.take(context);
  if (!(item instanceof CborArray)) {
    throw new WireShapeError(`${context}: expected CBOR array, got ${item.constructor.name}`);
  }
  const child = arrayCursor(item.array);
  const out: T[] = [];
  while (!child.isEmpty()) {
    out.push(decodeItem(child));
  }
  return out;
}

/** Read a Haskell `Maybe a`: definite array length 0 (`Nothing`) or 1 (`Just`). */
export function readMaybe<T>(
  cursor: TokenCursor,
  context: string,
  decodeJust: (cursor: TokenCursor) => T,
): T | null {
  const item = cursor.take(context);
  if (!(item instanceof CborArray)) {
    throw new WireShapeError(`${context}: expected CBOR array for Maybe, got ${item.constructor.name}`);
  }
  if (!item.indefinite && item.array.length === 0) return null;
  if (item.array.length === 0) return null;
  if (item.array.length !== 1) {
    throw new WireFieldCountError(
      `${context}: Maybe must hold 0 or 1 fields, got ${item.array.length}`,
    );
  }
  const child = arrayCursor(item.array);
  const value = decodeJust(child);
  if (!child.isEmpty()) {
    throw new WireFieldCountError(`${context}: Maybe Just value left trailing tokens`);
  }
  return value;
}

/** Validate that a parsed CborObj is a tag value (helper for tests/other codecs). */
export function isCborTag(obj: CborObj): obj is CborTag {
  return obj instanceof CborTag;
}

/** Access the underlying byte length of an already parsed object via its raw encoding. */
export function encodeCborObj(obj: CborObj): Uint8Array {
  return Cbor.encode(obj);
}

/** Build a definite CBOR map from key/value objects. */
export function encodeCborMap(entries: readonly { k: CborObj; v: CborObj }[]): Uint8Array {
  return Cbor.encode(new CborMap([...entries]));
}

/** Decode stored UTF-8 text bytes (internal helper for completeness). */
export function decodeUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}
