/**
 * Snapshot signature tests (slice 06).
 *
 * Reads the frozen `conformance/vectors/snapshot-sig.json` corpus (read-only) and
 * proves:
 * - the seven-component preimage (headId, version, number, accumulatorHash,
 *   appliedAccumulatorHash, decommitOutputsHash, commitOutputsHash) byte-equals every
 *   vector `signablePreimageHex` and length-equals `signablePreimageBytes`;
 * - the derived snapshot fields match the vector's accumulator commitments (G1) and
 *   output hashes (empty hashUTxO / deposit tx id binding);
 * - deterministic Ed25519 signing with the slice 04 Hydra keys reproduces every
 *   vector `signatureHex`, including the `AckSn.signed` payload;
 * - verification accepts valid snapshots/fields and rejects a mutated snapshot
 *   version/number/headId, mutated hash fields, mutated signature and wrong key;
 * - malformed hex-length fields throw SnapshotSignatureError.
 */
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { sha2_256_sync } from "@harmoniclabs/crypto";
import {
  Address,
  Credential,
  Hash32,
  TxOut,
  TxOutRef,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import { computeG1CommitmentBytes } from "../accumulator/accumulator";
import { parseUTxOElement } from "../accumulator/element";
import { loadCRS } from "../accumulator/crs";
import {
  bytesToHex,
  hexToBytes,
  HydraSigningKey,
  HydraVerificationKey,
  HYDRA_SIGNATURE_BYTES,
  signHydraMessage,
  verifyHydraSignature,
} from "./hydraKeys";
import {
  commitOutputsHash,
  encodeSignableBytes,
  encodeSignableNumber,
  encodeSnapshotSignable,
  getSignableRepresentation,
  hashUTxO,
  signAckSn,
  signAckSnFields,
  signSnapshot,
  signSnapshotFields,
  type SnapshotSignableFields,
  SnapshotSignatureError,
  snapshotSignableFields,
  verifyAckSn,
  verifyAckSnFields,
  verifySnapshotFields,
  verifySnapshotSignature,
  verifySnapshotSignableBytes,
} from "./snapshotSignature";
import { HeadId, snapshotNumber, snapshotVersion } from "../wire/headTypes";
import { type Snapshot, snapshot } from "../wire/snapshot";

const REPO_ROOT = join(import.meta.dir, "..", "..");
const VECTORS = join(REPO_ROOT, "conformance", "vectors");

const hex = (bytes: Uint8Array): string => bytesToHex(bytes);
const h28 = (n: number): Uint8Array => new Uint8Array(28).fill(n);
const h32 = (n: number): Uint8Array => new Uint8Array(32).fill(n);

function flipByte(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes);
  out[0] = out[0]! ^ 0xff;
  return out;
}

interface SnapshotSigCase {
  name: string;
  signer: string;
  synthetic: boolean;
  headIdHex: string;
  version: number;
  number: number;
  accumulatorHashHex: string;
  appliedAccumulatorHashHex: string;
  decommitOutputsHashHex: string;
  commitOutputsHashHex: string;
  depositTxIdHex: string | null;
  utxoElementsHex: string[] | null;
  utxoToCommitElementsHex: string[] | null;
  utxoToDecommitElementsHex: string[] | null;
  accumulatorCommitmentG1CompressedHex: string | null;
  appliedAccumulatorCommitmentG1CompressedHex: string | null;
  signablePreimageHex: string;
  signablePreimageBytes: number;
  expectedParty: { vkey: string };
  signatureHex: string;
}

interface KeyFixture {
  name: string;
  signing_key_raw_hex: string;
  verification_key_raw_hex: string;
  party: { vkey: string };
}

const sigVectors = JSON.parse(readFileSync(join(VECTORS, "snapshot-sig.json"), "utf8")) as {
  cases: SnapshotSigCase[];
};
const keyFixtures = (
  JSON.parse(readFileSync(join(VECTORS, "keys.json"), "utf8")) as { keys: KeyFixture[] }
).keys;
const crs = loadCRS();

function keyFixture(name: string): KeyFixture {
  const fixture = keyFixtures.find((key) => key.name === name);
  if (fixture === undefined) throw new Error(`unknown key fixture ${name}`);
  return fixture;
}

function explicitFields(c: SnapshotSigCase): SnapshotSignableFields {
  return {
    headId: hexToBytes(c.headIdHex, "headId"),
    version: c.version,
    number: c.number,
    accumulatorHash: hexToBytes(c.accumulatorHashHex, "accumulatorHash"),
    appliedAccumulatorHash: hexToBytes(
      c.appliedAccumulatorHashHex,
      "appliedAccumulatorHash",
    ),
    decommitOutputsHash: hexToBytes(c.decommitOutputsHashHex, "decommitOutputsHash"),
    commitOutputsHash: hexToBytes(c.commitOutputsHashHex, "commitOutputsHash"),
  };
}

function snapshotFromVector(c: SnapshotSigCase): Snapshot {
  const utxoToCommit: UTxO[] | null = c.utxoToCommitElementsHex === null ? null : [];
  const utxoToDecommit: UTxO[] | null = c.utxoToDecommitElementsHex === null ? null : [];
  return snapshot({
    headId: HeadId.fromHex(c.headIdHex),
    version: snapshotVersion(c.version),
    number: snapshotNumber(c.number),
    confirmed: [],
    utxo: [],
    utxoToCommit,
    depositTxId: c.depositTxIdHex === null ? null : hexToBytes(c.depositTxIdHex, "depositTxId"),
    utxoToDecommit,
  });
}

test("snapshot-sig.json carries three golden cases", () => {
  expect(sigVectors.cases.length).toBe(3);
  expect(sigVectors.cases.map((c) => c.name)).toEqual([
    "empty-pending-snapshot",
    "pending-deposit-snapshot",
    "synthetic-hash-fields",
  ]);
});

test("encodeSignableBytes / encodeSignableNumber are Plutus Data CBOR", () => {
  expect(hex(encodeSignableBytes(new Uint8Array(28)))).toBe(`581c${"00".repeat(28)}`);
  expect(hex(encodeSignableBytes(new Uint8Array(0)))).toBe("40");
  expect(hex(encodeSignableNumber(0n))).toBe("00");
  expect(hex(encodeSignableNumber(1))).toBe("01");
  expect(hex(encodeSignableNumber(23n))).toBe("17");
  expect(hex(encodeSignableNumber(24))).toBe("1818");
  expect(hex(encodeSignableNumber(255))).toBe("18ff");
  expect(hex(encodeSignableNumber(65536))).toBe("1a00010000");
  expect(hex(encodeSignableNumber(0xffffffffffffffffn))).toBe("1bffffffffffffffff");
});

for (const c of sigVectors.cases) {
  test(`golden snapshot signature: ${c.name}`, () => {
    const fixture = keyFixture(c.signer);
    expect(fixture.party.vkey).toBe(c.expectedParty.vkey);
    const signingKey = HydraSigningKey.fromHex(fixture.signing_key_raw_hex);
    const verificationKey = HydraVerificationKey.fromHex(fixture.verification_key_raw_hex);

    const explicit = explicitFields(c);
    expect(hex(encodeSnapshotSignable(explicit))).toBe(c.signablePreimageHex);

    let fields: SnapshotSignableFields;
    let signableBytes: Uint8Array;
    let signature: Uint8Array;
    let ack: { kind: "AckSn"; signed: Uint8Array; snapshotNumber: bigint };
    let snap: Snapshot | null = null;

    if (c.synthetic) {
      fields = explicit;
      signableBytes = encodeSnapshotSignable(fields);
      signature = signSnapshotFields(signingKey, fields);
      ack = signAckSnFields(signingKey, fields);
    } else {
      snap = snapshotFromVector(c);
      fields = snapshotSignableFields(snap, crs);
      expect(hex(fields.accumulatorHash)).toBe(c.accumulatorHashHex);
      expect(hex(fields.appliedAccumulatorHash)).toBe(c.appliedAccumulatorHashHex);
      expect(hex(fields.decommitOutputsHash)).toBe(c.decommitOutputsHashHex);
      expect(hex(fields.commitOutputsHash)).toBe(c.commitOutputsHashHex);
      if (c.accumulatorCommitmentG1CompressedHex !== null) {
        expect(hex(computeG1CommitmentBytes(snap.accumulator, crs))).toBe(
          c.accumulatorCommitmentG1CompressedHex,
        );
        expect(hex(computeG1CommitmentBytes(snap.appliedAccumulator, crs))).toBe(
          c.appliedAccumulatorCommitmentG1CompressedHex!,
        );
      }
      signableBytes = getSignableRepresentation(snap, crs);
      signature = signSnapshot(signingKey, snap, crs);
      ack = signAckSn(signingKey, snap, crs);
    }

    expect(signableBytes.length).toBe(c.signablePreimageBytes);
    expect(hex(signableBytes)).toBe(c.signablePreimageHex);
    console.log(
      `event=snapshot_signable case=${c.name} bytes=${signableBytes.length} expected_bytes=${c.signablePreimageBytes} ok=${signableBytes.length === c.signablePreimageBytes && hex(signableBytes) === c.signablePreimageHex}`,
    );

    expect(signature.length).toBe(HYDRA_SIGNATURE_BYTES);
    expect(hex(signature)).toBe(c.signatureHex);
    expect(hex(ack.signed)).toBe(c.signatureHex);
    expect(ack.kind).toBe("AckSn");
    expect(ack.snapshotNumber).toBe(BigInt(c.number));

    expect(verifySnapshotFields(verificationKey, fields, signature)).toBe(true);
    expect(verifyAckSnFields(verificationKey, ack, fields)).toBe(true);
    expect(verifySnapshotSignableBytes(verificationKey, signableBytes, signature)).toBe(true);

    // valid accepted, mutations rejected
    const badSignature = flipByte(signature);
    expect(verifySnapshotFields(verificationKey, fields, badSignature)).toBe(false);
    expect(verifySnapshotSignableBytes(verificationKey, signableBytes, badSignature)).toBe(false);
    expect(verifySnapshotFields(verificationKey, { ...fields, version: Number(fields.version) + 1 }, signature)).toBe(false);
    expect(verifySnapshotFields(verificationKey, { ...fields, number: Number(fields.number) + 1 }, signature)).toBe(false);
    expect(verifySnapshotFields(verificationKey, { ...fields, accumulatorHash: flipByte(fields.accumulatorHash) }, signature)).toBe(false);
    expect(verifySnapshotFields(verificationKey, { ...fields, appliedAccumulatorHash: flipByte(fields.appliedAccumulatorHash) }, signature)).toBe(false);
    expect(verifySnapshotFields(verificationKey, { ...fields, decommitOutputsHash: flipByte(fields.decommitOutputsHash) }, signature)).toBe(false);
    expect(verifySnapshotFields(verificationKey, { ...fields, commitOutputsHash: flipByte(fields.commitOutputsHash) }, signature)).toBe(false);
    expect(verifySnapshotFields(verificationKey, { ...fields, headId: flipByte(hexToBytes(c.headIdHex)) }, signature)).toBe(false);
    expect(verifyAckSnFields(verificationKey, { ...ack, snapshotNumber: ack.snapshotNumber + 1n }, fields)).toBe(false);
    expect(
      verifySnapshotFields(
        HydraVerificationKey.fromHex(keyFixture("carol").verification_key_raw_hex),
        fields,
        signature,
      ),
    ).toBe(false);

    if (snap !== null) {
      expect(verifySnapshotSignature(verificationKey, snap, signature, crs)).toBe(true);
      expect(verifyAckSn(verificationKey, ack, snap, crs)).toBe(true);
      expect(verifySnapshotSignature(verificationKey, { ...snap, version: snap.version + 1n }, signature, crs)).toBe(false);
      expect(verifySnapshotSignature(verificationKey, { ...snap, number: snap.number + 1n }, signature, crs)).toBe(false);
      expect(
        verifySnapshotSignature(
          verificationKey,
          { ...snap, headId: new HeadId(flipByte(snap.headId.bytes)) },
          signature,
          crs,
        ),
      ).toBe(false);
      expect(verifySnapshotSignature(verificationKey, snap, flipByte(signature), crs)).toBe(false);
      expect(verifyAckSn(verificationKey, ack, { ...snap, version: snap.version + 1n }, crs)).toBe(false);
      expect(verifyAckSn(verificationKey, { ...ack, snapshotNumber: ack.snapshotNumber + 1n }, snap, crs)).toBe(false);
    }
  });
}

test("signSnapshot and signHydraMessage agree on the same signable preimage", () => {
  const c = sigVectors.cases[0]!;
  const fixture = keyFixture(c.signer);
  const signingKey = HydraSigningKey.fromHex(fixture.signing_key_raw_hex);
  const snap = snapshotFromVector(c);
  const signable = getSignableRepresentation(snap, crs);
  const direct = signHydraMessage(signingKey, signable);
  expect(hex(direct)).toBe(c.signatureHex);
  expect(hex(signSnapshot(signingKey, snap, crs))).toBe(c.signatureHex);
  expect(verifyHydraSignature(HydraVerificationKey.fromHex(fixture.verification_key_raw_hex), direct, signable)).toBe(true);
});

test("encodeSnapshotSignable and commitOutputsHash reject malformed field lengths", () => {
  const base = explicitFields(sigVectors.cases[2]!);
  expect(() => encodeSnapshotSignable({ ...base, accumulatorHash: new Uint8Array(31) })).toThrow(SnapshotSignatureError);
  expect(() => encodeSnapshotSignable({ ...base, appliedAccumulatorHash: new Uint8Array(33) })).toThrow(SnapshotSignatureError);
  expect(() => encodeSnapshotSignable({ ...base, decommitOutputsHash: new Uint8Array(0) })).toThrow(SnapshotSignatureError);
  expect(() => encodeSnapshotSignable({ ...base, commitOutputsHash: new Uint8Array(31) })).toThrow(SnapshotSignatureError);
  expect(() => commitOutputsHash([], new Uint8Array(31))).toThrow(SnapshotSignatureError);
});

function mkOut(i: number): TxOut {
  return new TxOut({
    address: Address.testnet(Credential.keyHash(h28(0x10 + i))),
    value: Value.lovelaces(BigInt(1_000_000 + i * 100_000)),
  });
}

function mkUtxo(i: number, index: number = i): UTxO {
  return new UTxO({
    utxoRef: new TxOutRef({ id: new Hash32(h32(0xb0 + i)), index }),
    resolved: mkOut(i),
  });
}

test("hashUTxO sorts by TxIn and equals canonical serialiseData digest for one output", () => {
  const a = mkUtxo(1);
  const b = mkUtxo(2);
  expect(hex(hashUTxO([a]))).toBe(hex(parseUTxOElement(a.resolved)!));
  expect(hex(hashUTxO([a, b]))).toBe(hex(hashUTxO([b, a])));
  expect(hex(hashUTxO([a, b]))).not.toBe(hex(hashUTxO([a])));
  expect(hex(commitOutputsHash([a], null))).toBe(hex(sha2_256_sync(hashUTxO([a]))));
  expect(() => hashUTxO([a, a])).toThrow(SnapshotSignatureError);
});

test("hashUTxO rejects a Byron output like Haskell toPlutusTxOut", () => {
  const byron = new Address({
    network: "mainnet",
    paymentCreds: Credential.keyHash(h28(0xff)),
    type: "byron",
  });
  const utxo = new UTxO({
    utxoRef: new TxOutRef({ id: new Hash32(h32(0xfe)), index: 0 }),
    resolved: new TxOut({ address: byron, value: Value.lovelaces(1_000_000n) }),
  });
  expect(() => hashUTxO([utxo])).toThrow(SnapshotSignatureError);
});
