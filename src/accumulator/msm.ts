/**
 * Polynomial and multi-scalar-multiplication helpers for the Hydra accumulator commitment.
 *
 * Mirrors Haskell's Plutus.Crypto.BlsUtils: roots are folded with (x + r) and the polynomial is
 * evaluated against the monomial G1 CRS (tau^i * G1). Values and order are identical to
 * getFinalPoly + getG1Commitment, which produced the hydra-tx golden commitment bytes.
 */
import {
  bls12_381_G1_add,
  bls12_381_G1_compress,
  bls12_381_G1_scalarMul,
  bls12_381_G1_uncompress,
} from "@harmoniclabs/crypto";

/** BLS12-381 scalar field order (the generator's prime order). */
export const BLS_SCALAR_PRIME = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;

/** Big-endian bytes to an integer reduced into the scalar field. */
export function scalarFromBytes(bytes: Uint8Array): bigint {
  let n = 0n;
  for (const byte of bytes) n = (n << 8n) | BigInt(byte);
  return n % BLS_SCALAR_PRIME;
}

/**
 * Coefficients of the product of (x + root) over `roots`, mod the scalar prime, lowest degree
 * first — Haskell's `getFinalPoly` (`polyMulBinom`).
 *
 * Schoolbook product: O(n^2); at the 32767-element cap this is ~30 s in Bun (see
 * docs/perf/accumulator.md) and is the first thing a production engine would move to FFT.
 */
export function polyFromRoots(roots: readonly bigint[]): bigint[] {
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

/**
 * Compressed G1 sum of `scalar_i * crsG1_i` — Haskell's `getG1Commitment`. Zero coefficients
 * are skipped; the accumulator's leading coefficient is always 1, so the result is never the
 * identity point.
 */
export function msmG1(scalars: readonly bigint[], crsG1: readonly Uint8Array[]): Uint8Array {
  if (scalars.length > crsG1.length) {
    throw new Error(`msmG1: ${scalars.length} scalars but ${crsG1.length} CRS points`);
  }
  let acc: ReturnType<typeof bls12_381_G1_scalarMul> | undefined;
  for (let i = 0; i < scalars.length; i++) {
    const scalar = scalars[i]!;
    if (scalar === 0n) continue;
    const point = bls12_381_G1_uncompress(crsG1[i]!);
    const term = bls12_381_G1_scalarMul(scalar, point);
    acc = acc === undefined ? term : bls12_381_G1_add(acc, term);
  }
  return bls12_381_G1_compress(acc!);
}
