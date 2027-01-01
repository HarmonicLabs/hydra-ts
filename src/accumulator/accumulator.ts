/**
 * Hydra set accumulator (hydra-tx Hydra.Tx.Accumulator.Core / Commitment).
 *
 * An accumulator is a multiset of element byte strings, each also storing its blake2b_224
 * digest. Building, delta update and commitments follow the Haskell model: the G1 pledge is
 * the polynomial commitment over the monomial CRS for the roots `int(hash)` of every
 * occurrence, and its blake2b_256 digest is the accumulator hash parties sign.
 */
import { blake2b_224, blake2b_256 } from "@harmoniclabs/crypto";
import type { UTxO } from "@harmoniclabs/cardano-ledger-ts";
import { loadCRS, type CRS } from "./crs";
import { utxoToElement } from "./element";
import { msmG1, polyFromRoots, scalarFromBytes } from "./msm";

/** An accumulator of n elements needs n+1 of the setup's 32768 G1 points. */
export const maxAccumulatorSize = 32767;

export class AccumulatorTooLarge extends Error {
  constructor(readonly utxoCount: number, readonly maxAllowed: number) {
    super(`accumulator has ${utxoCount} elements, exceeding the G1 CRS limit of ${maxAllowed}`);
    this.name = "AccumulatorTooLarge";
  }
}

export interface AccumulatorEntry {
  readonly element: Uint8Array;
  /** blake2b_224(element), the polynomial root bytes. */
  readonly hash: Uint8Array;
  readonly count: number;
}

/** Map keyed by hex(element); Haskell Accumulator = Map Element (Blake2bHash, Count). */
export class Accumulator {
  readonly map: ReadonlyMap<string, AccumulatorEntry>;

  constructor(map: ReadonlyMap<string, AccumulatorEntry> = new Map()) {
    this.map = map;
  }
}

const hexKey = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

function insertElement(map: Map<string, AccumulatorEntry>, element: Uint8Array): void {
  const key = hexKey(element);
  const current = map.get(key);
  if (current === undefined) {
    map.set(key, { element, hash: blake2b_224(element), count: 1 });
  } else {
    map.set(key, { element: current.element, hash: current.hash, count: current.count + 1 });
  }
}

function deleteElement(map: Map<string, AccumulatorEntry>, element: Uint8Array): void {
  const key = hexKey(element);
  const current = map.get(key);
  if (current === undefined) return;
  if (current.count > 1) map.set(key, { element: current.element, hash: current.hash, count: current.count - 1 });
  else map.delete(key);
}

/** Total multiplicity of the accumulator. */
export function accumulatorSize(acc: Accumulator): number {
  let size = 0;
  for (const entry of acc.map.values()) size += entry.count;
  return size;
}

/** Add one occurrence of an element, returning a new accumulator. */
export function addElement(acc: Accumulator, element: Uint8Array): Accumulator {
  const map = new Map(acc.map);
  insertElement(map, element);
  return new Accumulator(map);
}

/** Remove one occurrence of an element (no-op when absent or already exhausted). */
export function removeElement(acc: Accumulator, element: Uint8Array): Accumulator {
  const map = new Map(acc.map);
  deleteElement(map, element);
  return new Accumulator(map);
}

export function build(elements: readonly Uint8Array[]): Accumulator {
  const map = new Map<string, AccumulatorEntry>();
  for (const element of elements) insertElement(map, element);
  return new Accumulator(map);
}

/** Build one element per output of the UTxO list (unsupported outputs throw). */
export function buildFromUTxO(utxos: readonly UTxO[]): Accumulator {
  return build(utxos.map((utxo) => utxoToElement(utxo.resolved)));
}

function utxoByRef(utxos: readonly UTxO[]): Map<string, UTxO> {
  const map = new Map<string, UTxO>();
  for (const utxo of utxos) {
    const key = utxo.utxoRef.toString();
    if (map.has(key)) throw new Error(`applyUTxODelta: duplicate TxIn ${key}`);
    map.set(key, utxo);
  }
  return map;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/**
 * Update an accumulator from one UTxO set to the next by adding and removing only the changed
 * outputs. Falls back to a rebuild when a TxIn on both sides carries a different output, or
 * when the previous accumulator holds fewer occurrences of a removed element than the UTxO
 * difference needs (a mismatched accumulator / UTxO pair).
 */
export function applyUTxODelta(
  prevAcc: Accumulator,
  prevUTxO: readonly UTxO[],
  nextUTxO: readonly UTxO[],
): Accumulator {
  const prev = utxoByRef(prevUTxO);
  const next = utxoByRef(nextUTxO);

  let noOutputChanged = true;
  for (const [key, prevUtxo] of prev) {
    const nextUtxo = next.get(key);
    if (nextUtxo === undefined) continue;
    if (!sameBytes(utxoToElement(prevUtxo.resolved), utxoToElement(nextUtxo.resolved))) {
      noOutputChanged = false;
      break;
    }
  }

  const removedEls: Uint8Array[] = [];
  for (const [key, utxo] of prev) {
    if (!next.has(key)) removedEls.push(utxoToElement(utxo.resolved));
  }
  const addedEls: Uint8Array[] = [];
  for (const [key, utxo] of next) {
    if (!prev.has(key)) addedEls.push(utxoToElement(utxo.resolved));
  }

  const removedCounts = new Map<string, number>();
  for (const element of removedEls) {
    const key = hexKey(element);
    removedCounts.set(key, (removedCounts.get(key) ?? 0) + 1);
  }
  let removalsCovered = true;
  for (const [key, needed] of removedCounts) {
    if (needed > (prevAcc.map.get(key)?.count ?? 0)) {
      removalsCovered = false;
      break;
    }
  }

  if (!noOutputChanged || !removalsCovered) return buildFromUTxO(nextUTxO);

  const map = new Map(prevAcc.map);
  for (const element of addedEls) insertElement(map, element);
  for (const element of removedEls) deleteElement(map, element);
  return new Accumulator(map);
}

/** Number of CRS G1 points a commitment to this accumulator consumes. */
export function requiredCRSPointCount(acc: Accumulator): number {
  return accumulatorSize(acc) + 1;
}

/**
 * Compressed G1 commitment: the MSM of the polynomial with roots `int(blake2b_224(element))`
 * over the first `accumulatorSize + 1` monomial CRS points. Throws AccumulatorTooLarge when
 * the accumulator exceeds the 32767-element setup limit.
 */
export function computeG1CommitmentBytes(acc: Accumulator, crs: CRS = loadCRS()): Uint8Array {
  const n = accumulatorSize(acc);
  if (n > maxAccumulatorSize) throw new AccumulatorTooLarge(n, maxAccumulatorSize);
  const roots = new Array<bigint>(n);
  let at = 0;
  for (const entry of acc.map.values()) {
    for (let i = 0; i < entry.count; i++) roots[at++] = scalarFromBytes(entry.hash);
  }
  const coefficients = polyFromRoots(roots);
  return msmG1(coefficients, crs.g1Monomial);
}

/** blake2b_256 of the compressed G1 commitment, the accumulator hash parties sign. */
export function getAccumulatorHash(acc: Accumulator, crs: CRS = loadCRS()): Uint8Array {
  return blake2b_256(computeG1CommitmentBytes(acc, crs));
}
