import { test, expect } from "bun:test";
import {
  Address,
  Credential,
  Hash32,
  StakeCredentials,
  TxOut,
  TxOutRef,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import { DataI } from "@harmoniclabs/plutus-data";
import { blake2b_256 } from "@harmoniclabs/crypto";
import {
  Accumulator,
  AccumulatorTooLarge,
  accumulatorSize,
  applyUTxODelta,
  build,
  buildFromUTxO,
  computeG1CommitmentBytes,
  getAccumulatorHash,
  maxAccumulatorSize,
} from "../src/accumulator/accumulator";
import { parseUTxOElement, utxoToElement } from "../src/accumulator/element";

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
const h28 = (n: number): Uint8Array => new Uint8Array(28).fill(n);
const h32 = (n: number): Uint8Array => new Uint8Array(32).fill(n);

// hydra-tx/test/Hydra/Tx/AccumulatorSpec.hs goldenCases (Ethereum 32768-point setup).
const GOLDEN: [string, string[], string][] = [
  [
    "0 elements",
    [],
    "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
  ],
  [
    "1 element",
    ["element-1"],
    "b59c0b5af62047a5164e4bc004ad8421a1047fb55c70cc75d53f9ec163800192c27dcf2baf4f99ab2d81aa031fc34e0f",
  ],
  [
    "3 elements with a duplicate",
    ["element-1", "element-2", "element-1"],
    "932422a82d3c8fc5987c8af8e0a1fe30ee38ade31924b231999cefd7fdfba640cb5c3b9e729e33d858897088e724f6ae",
  ],
  [
    "100 elements",
    Array.from({ length: 100 }, (_, i) => `element-${i + 1}`),
    "ac3b3c2a928d7406e57a9f680271af5e8496af436597851e416bd400efe0ade2d7419e2ab2e8308b52c98badff931853",
  ],
  [
    "1000 elements",
    Array.from({ length: 1000 }, (_, i) => `element-${i + 1}`),
    "b0d379619c7fae41c07e7ed747d08aab3a29b188200cf8a34b14d97cc38e5b10e803b3a1b8701c9ae43db1381cd299a2",
  ],
];

const encoder = new TextEncoder();

for (const [name, elements, expected] of GOLDEN) {
  test(`golden commitment: ${name}`, () => {
    const acc = build(elements.map((e) => encoder.encode(e)));
    expect(hex(computeG1CommitmentBytes(acc))).toBe(expected);
  });
}

const baseAddr = (): Address =>
  Address.testnet(Credential.keyHash(h28(0x11)), StakeCredentials.keyHash(h28(0x22)));
const entAddr = (): Address => Address.testnet(Credential.keyHash(h28(0x33)));

test("canonical element bytes match the Haskell transTxOutV2 -> serialiseData -> sha2_256 vectors", () => {
  const vectors: [string, TxOut, string][] = [
    [
      "enterprise, ada only",
      new TxOut({ address: entAddr(), value: Value.lovelaces(1_000_000n) }),
      "d01f76a80172599a644ac3aa1e33bf4ce607bf6ad1f4c2a48361692e172fdb18",
    ],
    [
      "base address, ada only",
      new TxOut({ address: baseAddr(), value: Value.lovelaces(2_000_000n) }),
      "14b69d6ffabe39a1f983993cafe8e5247a47e16ca18c7d39785f23f3d7504560",
    ],
    [
      "inline datum",
      new TxOut({ address: baseAddr(), value: Value.lovelaces(2_000_000n), datum: new DataI(42n) }),
      "3aca5ce26a848d7af03fdefd0a7b55952c06630d7d5948bb2dd39ea8048c5c91",
    ],
    [
      "datum hash",
      new TxOut({ address: baseAddr(), value: Value.lovelaces(2_000_000n), datum: new Hash32(h32(0x33)) }),
      "5afaeaed13a0764388c103093ecaa34db579f7cb10cc962f348cd1216d02c3ba",
    ],
    [
      "multi-asset value",
      new TxOut({
        address: baseAddr(),
        value: Value.add(
          Value.lovelaces(1_500_000n),
          Value.singleAsset(h28(0x44), encoder.encode("TOK"), 5n),
        ),
      }),
      "3c841a74b86291e03329b0e98ab4c364c1078d7b1a77a3a51924e97f088b833a",
    ],
  ];
  for (const [name, out, expected] of vectors) {
    expect(hex(utxoToElement(out))).toBe(expected);
    expect(hex(parseUTxOElement(out)!)).toBe(expected);
  }
});

test("parseUTxOElement returns null for a Byron address output", () => {
  const byron = new Address({ network: "mainnet", paymentCreds: Credential.keyHash(h28(0xff)), type: "byron" });
  expect(parseUTxOElement(new TxOut({ address: byron, value: Value.lovelaces(1_000_000n) }))).toBeNull();
});

const mkOut = (i: number): TxOut =>
  new TxOut({
    address: Address.testnet(Credential.keyHash(h28(0x10 + i))),
    value: Value.lovelaces(BigInt(1_000_000 + i * 100_000)),
  });

const mkUtxo = (i: number, out: TxOut = mkOut(i), index: number = i): UTxO =>
  new UTxO({ utxoRef: new TxOutRef({ id: new Hash32(h32(0xa0 + i)), index }), resolved: out });

test("applyUTxODelta equals a fresh build across add-only, remove-only and mixed changes", () => {
  const base = [mkUtxo(0), mkUtxo(1), mkUtxo(2), mkUtxo(3)];
  const cases: [string, UTxO[]][] = [
    ["mixed add and remove", [mkUtxo(1), mkUtxo(2), mkUtxo(4, mkOut(4)), mkUtxo(5, mkOut(5))]],
    ["add only", [...base, mkUtxo(6, mkOut(6))]],
    ["remove only", [mkUtxo(1), mkUtxo(3)]],
    ["unchanged", base],
  ];
  const baseAcc = buildFromUTxO(base);
  for (const [name, next] of cases) {
    const delta = applyUTxODelta(baseAcc, base, next);
    const fresh = buildFromUTxO(next);
    expect(accumulatorSize(delta), name).toBe(accumulatorSize(fresh));
    expect(hex(computeG1CommitmentBytes(delta)), name).toBe(hex(computeG1CommitmentBytes(fresh)));
  }
});

test("applyUTxODelta falls back to a rebuild when an output changed under the same TxIn or the accumulator is mismatched", () => {
  const base = [mkUtxo(0), mkUtxo(1), mkUtxo(2)];
  // Same TxIn, different output: the TxIn-keyed difference can't see it.
  const replaced = [mkUtxo(0), mkUtxo(1, mkOut(99)), mkUtxo(2)];

  const deltaReplaced = applyUTxODelta(buildFromUTxO(base), base, replaced);
  expect(hex(computeG1CommitmentBytes(deltaReplaced))).toBe(
    hex(computeG1CommitmentBytes(buildFromUTxO(replaced))),
  );

  // Empty previous accumulator owes an element the UTxO difference removes.
  const next = [mkUtxo(1), mkUtxo(2)];
  const deltaMismatch = applyUTxODelta(new Accumulator(), base, next);
  expect(hex(computeG1CommitmentBytes(deltaMismatch))).toBe(
    hex(computeG1CommitmentBytes(buildFromUTxO(next))),
  );
});

test("getAccumulatorHash is blake2b_256 of the compressed commitment", () => {
  const acc = build([encoder.encode("element-1")]);
  const commitment = computeG1CommitmentBytes(acc);
  expect(hex(getAccumulatorHash(acc))).toBe(hex(blake2b_256(commitment)));
  expect(getAccumulatorHash(acc).length).toBe(32);
});

test("an accumulator over maxAccumulatorSize elements throws AccumulatorTooLarge", () => {
  expect(maxAccumulatorSize).toBe(32767);
  const elements = Array.from({ length: maxAccumulatorSize + 1 }, (_, i) => {
    const e = new Uint8Array(32);
    e.set([0x01], 0);
    new DataView(e.buffer).setUint32(28, i, false);
    return e;
  });
  const acc = build(elements);
  expect(accumulatorSize(acc)).toBe(32768);
  let thrown: unknown;
  try {
    computeG1CommitmentBytes(acc);
  } catch (err) {
    thrown = err;
  }
  expect(thrown).toBeInstanceOf(AccumulatorTooLarge);
  expect((thrown as AccumulatorTooLarge).utxoCount).toBe(32768);
  expect((thrown as AccumulatorTooLarge).maxAllowed).toBe(32767);
});
