/**
 * KZG Common Reference String (trusted setup) for the Hydra set accumulator.
 *
 * Loaded from contracts/trusted_setup.json (pinned hydra 2.5.0 artifact, 6.9 MB):
 *   g1_monomial  — 32768 compressed G1 points (48 B each), the commitment basis
 *   g1_lagrange  — 32768 compressed G1 points, Lagrange basis
 *   g2_monomial  — 65 compressed G2 points (96 B each), pairing checks / CRS datum
 *
 * Points are kept compressed; decompression happens on demand (pure noble decompress is
 * ~1 ms per G1 point, see docs/perf/crs.md — the MSM engine of slice 08 must not decode
 * 32k points one by one in JS).
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  bls12_381_G1_compress,
  bls12_381_G1_uncompress,
  bls12_381_G2_compress,
  bls12_381_G2_uncompress,
} from "@harmoniclabs/crypto";

export interface TrustedSetupJson {
  g1_monomial: string[];
  g1_lagrange: string[];
  g2_monomial: string[];
}

export interface CRS {
  /** 32768 compressed G1 points (48 bytes each). */
  readonly g1Monomial: readonly Uint8Array[];
  /** 32768 compressed G1 Lagrange points (48 bytes each). */
  readonly g1Lagrange: readonly Uint8Array[];
  /** 65 compressed G2 points (96 bytes each). */
  readonly g2Monomial: readonly Uint8Array[];
}

export const CRS_COUNTS = { g1: 32768, g1Lagrange: 32768, g2: 65 } as const;

const HEX_RE = /^0x[0-9a-fA-F]*$/;

/** Decode a `0x…` hex string into bytes; rejects odd lengths and non-hex. */
export function hexToBytes(hex: string): Uint8Array {
  if (!HEX_RE.test(hex) || hex.length <= 2 || (hex.length - 2) % 2 !== 0) {
    throw new Error(`crs: invalid hex point (len ${hex.length})`);
  }
  const n = (hex.length - 2) / 2;
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    out[i] = parseInt(hex.slice(2 + i * 2, 4 + i * 2), 16);
  }
  return out;
}

function decodeG1(hexes: string[]): Uint8Array[] {
  const out = new Array<Uint8Array>(hexes.length);
  for (let i = 0; i < hexes.length; i++) out[i] = hexToBytes(hexes[i]!);
  return out;
}

function decodeG2(hexes: string[]): Uint8Array[] {
  const out = new Array<Uint8Array>(hexes.length);
  for (let i = 0; i < hexes.length; i++) out[i] = hexToBytes(hexes[i]!);
  return out;
}

/** Default CRS location: `<repo>/contracts/trusted_setup.json`. */
export function defaultCRSPath(): string {
  return join(import.meta.dir, "..", "..", "contracts", "trusted_setup.json");
}

const cache = new Map<string, CRS>();

/** Parse and validate the trusted setup JSON into compressed byte arrays. */
export function parseCRS(hex: TrustedSetupJson): CRS {
  const g1Monomial = decodeG1(hex.g1_monomial);
  const g1Lagrange = decodeG1(hex.g1_lagrange);
  const g2Monomial = decodeG2(hex.g2_monomial);
  if (g1Monomial.length !== CRS_COUNTS.g1) throw new Error(`crs: g1_monomial ${g1Monomial.length} != 32768`);
  if (g1Lagrange.length !== CRS_COUNTS.g1Lagrange) throw new Error(`crs: g1_lagrange ${g1Lagrange.length} != 32768`);
  if (g2Monomial.length !== CRS_COUNTS.g2) throw new Error(`crs: g2_monomial ${g2Monomial.length} != 65`);
  for (const p of g1Monomial) if (p.length !== 48) throw new Error("crs: G1 point not 48 bytes");
  for (const p of g1Lagrange) if (p.length !== 48) throw new Error("crs: G1 Lagrange point not 48 bytes");
  for (const p of g2Monomial) if (p.length !== 96) throw new Error("crs: G2 point not 96 bytes");
  return { g1Monomial, g1Lagrange, g2Monomial };
}

/** Load (and memoise per path) the CRS from JSON. */
export function loadCRS(path: string = defaultCRSPath()): CRS {
  const hit = cache.get(path);
  if (hit) return hit;
  const raw = JSON.parse(readFileSync(path, "utf8")) as TrustedSetupJson;
  const crs = parseCRS(raw);
  cache.set(path, crs);
  return crs;
}

/** Decompress a compressed G1 point and re-compress; returns null if non-canonical/invalid. */
export function checkG1(compressed: Uint8Array): Uint8Array | null {
  try {
    const p = bls12_381_G1_uncompress(compressed);
    return bls12_381_G1_compress(p);
  } catch {
    return null;
  }
}

/** Decompress a compressed G2 point and re-compress; returns null if non-canonical/invalid. */
export function checkG2(compressed: Uint8Array): Uint8Array | null {
  try {
    const p = bls12_381_G2_uncompress(compressed);
    return bls12_381_G2_compress(p);
  } catch {
    return null;
  }
}
