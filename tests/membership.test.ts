import { test, expect } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  Address,
  Credential,
  Hash32,
  TxOut,
  TxOutRef,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import {
  Accumulator,
  accumulatorSize,
  build,
  buildFromUTxO,
  computeG1CommitmentBytes,
} from "../src/accumulator/accumulator";
import { loadCRS } from "../src/accumulator/crs";
import { utxoToElement } from "../src/accumulator/element";
import {
  DEFAULT_CRS_G2_ITEMS,
  DEPLOYED_FANOUT_BATCH_SIZE,
  MAX_FANOUT_BATCH_SIZE,
  createCRSG2Datum,
  createCRSG2DatumData,
  crsG2Points,
  hashCRSDatum,
} from "../src/accumulator/g2Datum";
import {
  ELEMENT_NOT_FOUND_MESSAGE,
  ElementNotFoundInAccumulator,
  MembershipCRSTooShort,
  MembershipProofError,
  checkMembershipPairing,
  createMembershipProof,
  createMembershipProofFromUTxO,
  removeSubsetOccurrences,
} from "../src/accumulator/proof";

const ROOT = join(import.meta.dir, "..");
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

function fromHex(h: string): Uint8Array {
  if (h.length % 2 !== 0) throw new Error(`odd hex length ${h.length}`);
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

interface UtxoRecipe {
  txIdHex: string;
  txOutIndex: number;
  addressNetwork: "testnet";
  addressType: "enterprise-keyhash";
  paymentKeyHashHex: string;
  lovelace: string;
}

interface ProofCase {
  name: string;
  fullElementsBytesHex: string[];
  subsetElementsBytesHex: string[];
  fullAccumulatorCommitmentG1CompressedHex: string;
  proofG1CompressedHex: string;
  proofBytesHex: string;
  crsG1PointCount: number;
  remainingElementCount: number;
  pairingIdentity: boolean;
  utxoSet?: UtxoRecipe[];
  subsetUtxos?: UtxoRecipe[];
}

interface ProofsDoc {
  cases: ProofCase[];
  missing_element_case: {
    name: string;
    fullElementsBytesHex: string[];
    subsetElementsBytesHex: string[];
    expected_error_contains: string;
  };
  crs_g2_datum: {
    count: number;
    compressedPointsHex: string[];
    datumScriptDataBytes: number;
    datumScriptDataCborHex: string;
    hashCRSDatumBlake2b256Hex: string;
  };
}

const doc = JSON.parse(readFileSync(join(ROOT, "conformance", "vectors", "proofs.json"), "utf8")) as ProofsDoc;
const crs = loadCRS();
const datumPoints = crsG2Points(DEFAULT_CRS_G2_ITEMS);

function utxoFromRecipe(recipe: UtxoRecipe): UTxO {
  const address = Address.testnet(Credential.keyHash(fromHex(recipe.paymentKeyHashHex)));
  const resolved = new TxOut({ address, value: Value.lovelaces(BigInt(recipe.lovelace)) });
  return new UTxO({
    utxoRef: new TxOutRef({ id: new Hash32(fromHex(recipe.txIdHex)), index: recipe.txOutIndex }),
    resolved,
  });
}

for (const c of doc.cases) {
  test(`membership proof golden: ${c.name}`, () => {
    const fullElements = c.fullElementsBytesHex.map(fromHex);
    const subsetElements = c.subsetElementsBytesHex.map(fromHex);

    const fullAcc: Accumulator = build(fullElements);
    if (c.subsetUtxos) {
      const subsetUtxos = c.subsetUtxos.map(utxoFromRecipe);
      expect(subsetUtxos.map((u) => hex(utxoToElement(u.resolved)))).toEqual(c.subsetElementsBytesHex);
      expect(hex(createMembershipProofFromUTxO(subsetUtxos, fullAcc))).toBe(c.proofBytesHex);
    }

    const fullCommitment = computeG1CommitmentBytes(fullAcc);
    expect(hex(fullCommitment)).toBe(c.fullAccumulatorCommitmentG1CompressedHex);
    expect(accumulatorSize(fullAcc) + 1).toBe(c.crsG1PointCount);

    const remaining = removeSubsetOccurrences(fullAcc, subsetElements);
    expect(accumulatorSize(remaining)).toBe(c.remainingElementCount);

    const proof = createMembershipProof(subsetElements, fullAcc);
    expect(proof.length).toBe(48);
    expect(hex(proof)).toBe(c.proofBytesHex);
    expect(hex(proof)).toBe(c.proofG1CompressedHex);
    // The proof is exactly the G1 commitment of the remaining elements.
    expect(hex(computeG1CommitmentBytes(remaining))).toBe(c.proofBytesHex);

    // On-chain pairing identity e(commitment, G2) = e(proof, P_S(tau)*G2):
    // both against the published 30-point CRS datum and the full 65-point setup.
    expect(c.pairingIdentity).toBe(true);
    expect(checkMembershipPairing(fullCommitment, proof, subsetElements, datumPoints)).toBe(true);
    expect(checkMembershipPairing(fullCommitment, proof, subsetElements)).toBe(true);

    console.log(
      `event=membership_proof case="${c.name}" remaining=${c.remainingElementCount} proof=${hex(proof)} pairing=true ok=true`,
    );
  });
}

test("fixed-utxo recipes reproduce the golden full accumulator commitment", () => {
  const fixedCase = doc.cases.find((c) => c.name.startsWith("fixed-utxos"));
  expect(fixedCase?.utxoSet).toBeDefined();
  const fullUtxos = fixedCase!.utxoSet!.map(utxoFromRecipe);
  expect(fullUtxos.map((u) => hex(utxoToElement(u.resolved)))).toEqual(fixedCase!.fullElementsBytesHex);
  expect(hex(computeG1CommitmentBytes(buildFromUTxO(fullUtxos)))).toBe(
    fixedCase!.fullAccumulatorCommitmentG1CompressedHex,
  );
});

test("a tampered proof or a wrong subset rejects the pairing identity", () => {
  const c = doc.cases[0]!;
  const fullAcc = build(c.fullElementsBytesHex.map(fromHex));
  const subset = c.subsetElementsBytesHex.map(fromHex);
  const commitment = computeG1CommitmentBytes(fullAcc);
  const proof = createMembershipProof(subset, fullAcc);

  const tampered = new Uint8Array(proof);
  tampered[tampered.length - 1]! ^= 1;
  expect(checkMembershipPairing(commitment, proof, subset, datumPoints)).toBe(true);
  expect(checkMembershipPairing(commitment, tampered, subset, datumPoints)).toBe(false);

  // Prove a subset element the accumulator does not contain: same proof, different P_S.
  const wrongSubset = [...subset.slice(0, -1), fromHex(doc.missing_element_case.subsetElementsBytesHex[0]!)];
  expect(checkMembershipPairing(commitment, proof, wrongSubset, datumPoints)).toBe(false);

  // Haskell CRS guard: ints.length >= crsG2.length (and empty CRS) reject before any pairing.
  const oversized = Array.from({ length: datumPoints.length }, () => subset[0]!);
  expect(checkMembershipPairing(commitment, proof, oversized, datumPoints)).toBe(false);
  expect(checkMembershipPairing(commitment, proof, subset, [])).toBe(false);
});

test("missing-element subset returns a typed ElementNotFoundInAccumulator", () => {
  const missing = doc.missing_element_case;
  const fullAcc = build(missing.fullElementsBytesHex.map(fromHex));
  const subset = missing.subsetElementsBytesHex.map(fromHex);
  expect(missing.expected_error_contains).toBe(ELEMENT_NOT_FOUND_MESSAGE);

  let thrown: unknown;
  try {
    createMembershipProof(subset, fullAcc);
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBeInstanceOf(MembershipProofError);
  expect(thrown).toBeInstanceOf(ElementNotFoundInAccumulator);
  const error = thrown as ElementNotFoundInAccumulator;
  expect(error.code).toBe("element_not_found");
  expect(error.elementHex).toBe(missing.subsetElementsBytesHex[0]!);
  expect(error.message).toContain(missing.expected_error_contains);

  console.log(
    `event=membership_proof_missing element=${error.elementHex} error_code=${error.code} ok=true`,
  );
});

test("an undersized G1 CRS rejects with typed MembershipCRSTooShort", () => {
  const fullAcc = build([new TextEncoder().encode("element-1"), new TextEncoder().encode("element-2")]);
  const subset = [new TextEncoder().encode("element-1")];
  const shortCRS = { ...crs, g1Monomial: crs.g1Monomial.slice(0, 1) };
  let thrown: unknown;
  try {
    createMembershipProof(subset, fullAcc, shortCRS);
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBeInstanceOf(MembershipCRSTooShort);
  const error = thrown as MembershipCRSTooShort;
  expect(error.code).toBe("crs_too_short");
  expect(error.requiredPoints).toBe(2);
  expect(error.availablePoints).toBe(1);
});

test("CRS G2 datum: golden CBOR bytes, point list and canonical hash", () => {
  const datum = doc.crs_g2_datum;
  expect(datum.count).toBe(DEFAULT_CRS_G2_ITEMS);
  expect(DEPLOYED_FANOUT_BATCH_SIZE).toBe(29);
  expect(MAX_FANOUT_BATCH_SIZE).toBe(64);

  const points = crsG2Points(DEFAULT_CRS_G2_ITEMS);
  expect(points.length).toBe(30);
  expect(points.every((p) => p.length === 96)).toBe(true);
  expect(points.map(hex)).toEqual(datum.compressedPointsHex);
  expect(crsG2Points(65).length).toBe(65);
  expect(crsG2Points(100).length).toBe(65);

  const data = createCRSG2DatumData(DEFAULT_CRS_G2_ITEMS);
  expect(data.list.length).toBe(30);

  const cbor = createCRSG2Datum(DEFAULT_CRS_G2_ITEMS);
  expect(cbor.length).toBe(datum.datumScriptDataBytes);
  expect(hex(cbor)).toBe(datum.datumScriptDataCborHex);
  expect(hex(createCRSG2Datum())).toBe(datum.datumScriptDataCborHex);

  const hash = hashCRSDatum(points);
  expect(hash.length).toBe(32);
  expect(hex(hash)).toBe(datum.hashCRSDatumBlake2b256Hex);

  console.log(
    `event=crs_g2_datum points=${points.length} bytes=${cbor.length} hash=${hex(hash)} ok=true`,
  );
});
