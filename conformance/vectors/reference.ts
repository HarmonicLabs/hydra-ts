/**
 * Standalone reference helpers for slice 03 golden vectors.
 *
 * These deliberately do not import anything from `src/**`: golden generation and the
 * vectors:check integrity checker must not reuse the implementation they are freezing.
 * The math mirrors pinned Haskell (Hydra.Tx.Accumulator / msm) using only the external
 * `@harmoniclabs/crypto` BLS12-381 primitives.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  blake2b_224,
  blake2b_256,
  bls12_381_G1_add,
  bls12_381_G1_compress,
  bls12_381_G1_scalarMul,
  bls12_381_G1_uncompress,
} from "@harmoniclabs/crypto";

export const BLS_SCALAR_PRIME =
  52435875175126190479447740508185965837690552500527637822603658699938581184513n;

export interface RefCrs {
  readonly g1Monomial: readonly Uint8Array[];
  readonly g2Monomial: readonly Uint8Array[];
}

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error(`odd hex length ${hex.length}`);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function fromHexPrefixed(hex: string): Uint8Array {
  if (!hex.startsWith("0x")) throw new Error("invalid trusted_setup point");
  return hexToBytes(hex.slice(2));
}

/** Read only what commitment/proof derivation needs (g1_monomial + g2_monomial). */
export function refLoadCrs(): RefCrs {
  const path = join(import.meta.dir, "..", "..", "contracts", "trusted_setup.json");
  const raw = JSON.parse(readFileSync(path, "utf8")) as {
    g1_monomial: string[];
    g2_monomial: string[];
  };
  const g1Monomial = raw.g1_monomial.map(fromHexPrefixed);
  const g2Monomial = raw.g2_monomial.map(fromHexPrefixed);
  if (g1Monomial.length !== 32768) throw new Error("ref crs: g1_monomial != 32768");
  if (g2Monomial.length !== 65) throw new Error("ref crs: g2_monomial != 65");
  return { g1Monomial, g2Monomial };
}

export interface RefAccEntry {
  readonly element: Uint8Array;
  readonly hash: Uint8Array;
  readonly count: number;
}

export interface RefAcc {
  readonly map: ReadonlyMap<string, RefAccEntry>;
}

const hexKey = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

/** Multiset accumulator keyed by element hex (same shape as Haskell Map Element count). */
export function refBuild(elements: readonly Uint8Array[]): RefAcc {
  const map = new Map<string, RefAccEntry>();
  for (const element of elements) {
    const key = hexKey(element);
    const current = map.get(key);
    if (current === undefined) {
      map.set(key, { element, hash: blake2b_224(element), count: 1 });
    } else {
      map.set(key, { element: current.element, hash: current.hash, count: current.count + 1 });
    }
  }
  return { map };
}

/** Remove one occurrence (no-op when absent); mirrors reference removal semantics. */
export function refRemove(acc: RefAcc, element: Uint8Array): RefAcc {
  const map = new Map(acc.map);
  const key = hexKey(element);
  const current = map.get(key);
  if (current !== undefined) {
    if (current.count > 1) {
      map.set(key, { element: current.element, hash: current.hash, count: current.count - 1 });
    } else {
      map.delete(key);
    }
  }
  return { map };
}

export function refAccSize(acc: RefAcc): number {
  let size = 0;
  for (const entry of acc.map.values()) size += entry.count;
  return size;
}

/** Big-endian bytes -> scalar mod the BLS scalar prime. */
export function refScalarFromBytes(bytes: Uint8Array): bigint {
  let n = 0n;
  for (const byte of bytes) n = (n << 8n) | BigInt(byte);
  return n % BLS_SCALAR_PRIME;
}

/** Product of (x + root) over roots, lowest degree first. */
export function refPolyFromRoots(roots: readonly bigint[]): bigint[] {
  let f: bigint[] = [1n];
  for (const root of roots) {
    const n = f.length;
    const g = new Array<bigint>(n + 1);
    g[0] = (root * f[0]!) % BLS_SCALAR_PRIME;
    for (let i = 1; i < n; i++) g[i] = (f[i - 1]! + root * f[i]!) % BLS_SCALAR_PRIME;
    g[n] = f[n - 1]!;
    f = g;
  }
  return f;
}

/** Compressed G1 commitment over monomial CRS points. */
export function refCommitG1(acc: RefAcc, crs: RefCrs): Uint8Array {
  const n = refAccSize(acc);
  if (n > 32767) throw new Error(`reference accumulator has ${n} elements, over G1 CRS limit`);
  const roots = new Array<bigint>(n);
  let at = 0;
  for (const entry of acc.map.values()) {
    for (let i = 0; i < entry.count; i++) roots[at++] = refScalarFromBytes(entry.hash);
  }
  const coefficients = refPolyFromRoots(roots);
  if (coefficients.length > crs.g1Monomial.length) throw new Error("reference CRS too short");
  let sum: ReturnType<typeof bls12_381_G1_scalarMul> | undefined;
  for (let i = 0; i < coefficients.length; i++) {
    const scalar = coefficients[i]!;
    if (scalar === 0n) continue;
    const point = bls12_381_G1_uncompress(crs.g1Monomial[i]!);
    const term = bls12_381_G1_scalarMul(scalar, point);
    sum = sum === undefined ? term : bls12_381_G1_add(sum, term);
  }
  return new Uint8Array(bls12_381_G1_compress(sum!));
}

export function refAccumulatorHash(acc: RefAcc, crs: RefCrs): Uint8Array {
  return blake2b_256(refCommitG1(acc, crs));
}

// ---------------------------------------------------------------------------
// Minimal independent Plutus Data CBOR encoder for the snapshot preimage
// (Hydra.Tx.Snapshot.Encoding encodeBytes/encodeNumber: serialise . toData).
// The checker cross-checks these bytes against @harmoniclabs/plutus-data.
// ---------------------------------------------------------------------------
function cborUnsignedHead(major: number, n: bigint): Uint8Array {
  const m = major << 5;
  if (n < 24n) return new Uint8Array([m | Number(n)]);
  if (n < 0x100n) return new Uint8Array([m | 24, Number(n)]);
  if (n < 0x10000n) return new Uint8Array([m | 25, Number((n >> 8n) & 0xffn), Number(n & 0xffn)]);
  if (n < 0x100000000n) {
    return new Uint8Array([
      m | 26,
      Number((n >> 24n) & 0xffn),
      Number((n >> 16n) & 0xffn),
      Number((n >> 8n) & 0xffn),
      Number(n & 0xffn),
    ]);
  }
  return new Uint8Array([
    m | 27,
    Number((n >> 56n) & 0xffn),
    Number((n >> 48n) & 0xffn),
    Number((n >> 40n) & 0xffn),
    Number((n >> 32n) & 0xffn),
    Number((n >> 24n) & 0xffn),
    Number((n >> 16n) & 0xffn),
    Number((n >> 8n) & 0xffn),
    Number(n & 0xffn),
  ]);
}

/** Independent serialiseData(ByteString): CBOR byte-string (major type 2). */
export function refEncodeBytes(bytes: Uint8Array): Uint8Array {
  const head = cborUnsignedHead(2, BigInt(bytes.length));
  const out = new Uint8Array(head.length + bytes.length);
  out.set(head, 0);
  out.set(bytes, head.length);
  return out;
}

/** Independent serialiseData(Integer >= 0): CBOR unsigned integer (major type 0). */
export function refEncodeNumber(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0) throw new Error(`refEncodeNumber expects non-negative integer, got ${n}`);
  return cborUnsignedHead(0, BigInt(n));
}
