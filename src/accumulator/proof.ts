/**
 * KZG membership proofs for partial fanout (slice 09).
 *
 * Mirrors pinned hydra-tx / hydra-plutus sources at commit
 * 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0):
 *
 * - `Hydra.Tx.Accumulator.createMembershipProof` (hydra-tx/src/Hydra/Tx/Accumulator.hs)
 *   = `getPolyCommitOverG1 subset (unHydraAccumulator fullAcc) crs`: every subset element
 *   must occur in the full multiset accumulator; one occurrence per subset element is removed,
 *   and the polynomial with roots `int(blake2b_224(element))` over the remaining occurrences
 *   is committed over the monomial G1 CRS (48-byte compressed G1 point).
 * - `Hydra.Tx.Accumulator.createMembershipProofFromUTxO`: maps UTxO outputs to elements
 *   first (unsupported Byron outputs fail the whole proof).
 * - `Hydra.Contract.CRS.checkMembershipPairing`: on-chain verification of
 *   `e(commitment, G2) == e(proof, P_S(tau) * G2)`. The subset polynomial `P_S(X) =
 *   prod(X + s_i)` consumes `ints.length + 1` G2 CRS points; Haskell rejects
 *   `ints.length >= crsG2.length` because `getG2Commitment`'s `zipWith` would otherwise
 *   silently verify against a truncated polynomial.
 */
import {
  blake2b_224,
  bls12_381_G1_uncompress,
  bls12_381_G2_add,
  bls12_381_G2_scalarMul,
  bls12_381_G2_uncompress,
  bls12_381_finalVerify,
  bls12_381_millerLoop,
  type BlsG1,
  type BlsG2,
} from "@harmoniclabs/crypto";
import type { UTxO } from "@harmoniclabs/cardano-ledger-ts";
import { Accumulator, accumulatorSize, computeG1CommitmentBytes } from "./accumulator";
import { loadCRS, type CRS } from "./crs";
import { parseUTxOElement } from "./element";
import { polyFromRoots, scalarFromBytes } from "./msm";

/** Substring of the Haskell `processElements` Left message frozen in proofs.json. */
export const ELEMENT_NOT_FOUND_MESSAGE = "Element not found in accumulator";

export type MembershipProofErrorCode = "element_not_found" | "crs_too_short" | "unsupported_output";

/** Typed error raised by membership proof construction (Haskell returns `Either Text`). */
export class MembershipProofError extends Error {
  readonly code: MembershipProofErrorCode;

  constructor(code: MembershipProofErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.code = code;
    this.name = "MembershipProofError";
  }
}

/** A subset element has no remaining occurrence in the full accumulator. */
export class ElementNotFoundInAccumulator extends MembershipProofError {
  /** Lower-case hex of the missing element bytes. */
  readonly elementHex: string;

  constructor(elementHex: string) {
    super("element_not_found", `${ELEMENT_NOT_FOUND_MESSAGE}: ${elementHex}`);
    this.elementHex = elementHex;
    this.name = "ElementNotFoundInAccumulator";
  }
}

/** The proof polynomial needs more monomial G1 CRS points than the prover was given. */
export class MembershipCRSTooShort extends MembershipProofError {
  /** Number of monomial G1 CRS points the proof polynomial needs. */
  readonly requiredPoints: number;
  /** Number of G1 points handed to the prover. */
  readonly availablePoints: number;

  constructor(requiredPoints: number, availablePoints: number) {
    super(
      "crs_too_short",
      `CRS too short: ${requiredPoints} G1 points required, ${availablePoints} available`,
    );
    this.requiredPoints = requiredPoints;
    this.availablePoints = availablePoints;
    this.name = "MembershipCRSTooShort";
  }
}

/** A subset UTxO carries a Byron output Haskell's `parseUTxOElement` cannot hash. */
export class MembershipUnsupportedOutput extends MembershipProofError {
  constructor() {
    super("unsupported_output", "Unsupported output in membership proof");
    this.name = "MembershipUnsupportedOutput";
  }
}

const hexKey = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

/**
 * `getPolyCommitOverG1` subset semantics: remove one occurrence of each subset element from
 * the full accumulator (throwing ElementNotFoundInAccumulator when an occurrence is absent).
 * Exported for callers that need the remaining accumulator committed separately of the proof.
 */
export function removeSubsetOccurrences(
  fullAcc: Accumulator,
  subsetElements: readonly Uint8Array[],
): Accumulator {
  const map = new Map(fullAcc.map);
  for (const element of subsetElements) {
    const key = hexKey(element);
    const entry = map.get(key);
    if (entry === undefined || entry.count === 0) {
      throw new ElementNotFoundInAccumulator(key);
    }
    if (entry.count > 1) {
      map.set(key, { element: entry.element, hash: entry.hash, count: entry.count - 1 });
    } else {
      map.delete(key);
    }
  }
  return new Accumulator(map);
}

/**
 * `Hydra.Tx.Accumulator.createMembershipProof`: compressed 48-byte G1 proof for a subset of
 * elements against the full confirmed-snapshot accumulator. Throws typed MembershipProofError
 * subclasses on absent elements or an undersized G1 CRS (the default CRS has 32768 points).
 */
export function createMembershipProof(
  subsetElements: readonly Uint8Array[],
  fullAcc: Accumulator,
  crs: CRS = loadCRS(),
): Uint8Array {
  const remaining = removeSubsetOccurrences(fullAcc, subsetElements);
  const neededPoints = accumulatorSize(remaining) + 1;
  if (neededPoints > crs.g1Monomial.length) {
    throw new MembershipCRSTooShort(neededPoints, crs.g1Monomial.length);
  }
  // The remaining roots are committed by the same polynomial/MSM the snapshot commitment uses.
  return computeG1CommitmentBytes(remaining, crs);
}

/**
 * `Hydra.Tx.Accumulator.createMembershipProofFromUTxO`: build elements from the subset UTxO
 * outputs first; any Byron output rejects the proof like Haskell's `parseUTxOElement` Left.
 */
export function createMembershipProofFromUTxO(
  subsetUTxO: readonly UTxO[],
  fullAcc: Accumulator,
  crs: CRS = loadCRS(),
): Uint8Array {
  const elements = subsetUTxO.map((utxo) => {
    const element = parseUTxOElement(utxo.resolved);
    if (element === null) throw new MembershipUnsupportedOutput();
    return element;
  });
  return createMembershipProof(elements, fullAcc, crs);
}

/** Subset scalars `int(blake2b_224(element))` in element order. */
function subsetScalars(subsetElements: readonly Uint8Array[]): bigint[] {
  return subsetElements.map((element) => scalarFromBytes(blake2b_224(element)));
}

/**
 * `getG2Commitment crsG2 (getFinalPoly ints)`: MSM over compressed G2 CRS points with the
 * coefficients of `prod(X + int_i)`. Returns the uncompressed G2 point.
 */
function msmG2(scalars: readonly bigint[], crsG2: readonly Uint8Array[]): BlsG2 {
  let sum: BlsG2 | undefined;
  for (let i = 0; i < scalars.length; i++) {
    const scalar = scalars[i]!;
    if (scalar === 0n) continue;
    const point = bls12_381_G2_uncompress(crsG2[i]!);
    const term = bls12_381_G2_scalarMul(scalar, point);
    sum = sum === undefined ? term : bls12_381_G2_add(sum, term);
  }
  if (sum === undefined) throw new Error("msmG2: empty scalar list");
  return sum;
}

function tryG1Uncompress(bytes: Uint8Array): BlsG1 | null {
  try {
    return bls12_381_G1_uncompress(bytes);
  } catch {
    return null;
  }
}

function tryG2Uncompress(bytes: Uint8Array): BlsG2 | null {
  try {
    return bls12_381_G2_uncompress(bytes);
  } catch {
    return null;
  }
}

/**
 * `Hydra.Contract.CRS.checkMembershipPairing`: verifies the on-chain pairing identity
 * `e(commitment, G2) == e(proof, P_S(tau)*G2)`.
 *
 * Rejects an empty CRS, rejects `ints.length >= crsG2.length` (the Haskell guard against
 * `getG2Commitment`'s `zipWith` truncation), and returns false for malformed compressed
 * points (the on-chain builtins would fail the validator). Default CRS is the 65-point
 * monomial G2 setup; callers checking against the published CRS datum pass its 30-point list.
 */
export function checkMembershipPairing(
  commitmentG1: Uint8Array,
  proofG1: Uint8Array,
  subsetElements: readonly Uint8Array[],
  crsG2: readonly Uint8Array[] = loadCRS().g2Monomial,
): boolean {
  if (crsG2.length === 0) return false;
  const ints = subsetScalars(subsetElements);
  if (ints.length >= crsG2.length) return false;
  const g2Base = tryG2Uncompress(crsG2[0]!);
  if (g2Base === null) return false;
  const commitment = tryG1Uncompress(commitmentG1);
  if (commitment === null) return false;
  const proofPoint = tryG1Uncompress(proofG1);
  if (proofPoint === null) return false;
  let g2Subset: BlsG2;
  try {
    g2Subset = msmG2(polyFromRoots(ints), crsG2);
  } catch {
    return false;
  }
  const lhs = bls12_381_millerLoop(commitment, g2Base);
  const rhs = bls12_381_millerLoop(proofPoint, g2Subset);
  return bls12_381_finalVerify(lhs, rhs);
}
