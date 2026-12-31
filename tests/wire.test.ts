/**
 * Slice 05 gate: Hydra wire CBOR model byte-equality, roundtrips and typed decode errors.
 *
 * Every vector is loaded from the frozen `conformance/vectors/wire.json` (upstream
 * `hydra-node/golden/.../*.cbor`, `serialize' @[QuickCheck sample]` at pin 3432926).
 * The golden files are a CBOR list of flat generic-tagged constructor tokens; our
 * encoder reproduces those exact bytes and `decode → encode` must be byte-stable.
 */
import { test, expect } from "bun:test";
import { Cbor } from "@harmoniclabs/cbor";

import {
  CborWriter,
  WireFieldCountError,
  WireIntegerError,
  WireIntegerOverflowError,
  WireShapeError,
  WireTagError,
  decodeSingleFromBytes,
  decodeTokenList,
  encodeTokenList,
  encodeWith,
  tokenCursor,
  writeMaybe,
} from "../src/wire/encoding";
import {
  type SnapshotNumber,
  HeadId,
  Party,
  contestationPeriod,
  decodeContestationPeriod,
  decodeDepositPeriod,
  decodeHeadId,
  decodeHeadParameters,
  decodeMultiSignature,
  decodeParty,
  decodeSignature,
  decodeSnapshotNumber,
  decodeSnapshotVersion,
  decodeTxId,
  depositPeriod,
  encodeContestationPeriod,
  encodeDepositPeriod,
  encodeHeadId,
  encodeHeadParameters,
  encodeMultiSignature,
  encodeParty,
  encodeSignature,
  encodeSnapshotNumber,
  encodeSnapshotVersion,
  multiSignature,
  snapshotNumber,
  snapshotVersion,
  writeHeadId,
  writeSnapshotNumber,
  writeSnapshotVersion,
  writeTx,
  writeTxId,
  writeTxIdList,
} from "../src/wire/headTypes";
import {
  decodeMessageList,
  decodeMessageBytes,
  decodeSigned,
  decodeSignedBytes,
  decodeSignedList,
  encodeMessageList,
  encodeMessage,
  encodeSigned,
  encodeSignedList,
} from "../src/wire/messages";
import {
  decodeConfirmedSnapshotList,
  decodeSnapshot,
  decodeSnapshotBytes,
  decodeSnapshotList,
  encodeConfirmedSnapshotList,
  encodeSnapshot,
  encodeSnapshotList,
  writeSnapshotUTxO,
} from "../src/wire/snapshot";

interface WireVector {
  readonly path: string;
  readonly bytes: number;
  readonly sha256: string;
  readonly base64: string;
}

interface WireFile {
  readonly files: readonly WireVector[];
}

const wireJson = JSON.parse(await Bun.file("conformance/vectors/wire.json").text()) as WireFile;

function vector(fileStem: string): Uint8Array {
  const entry = wireJson.files.find((f) => f.path.endsWith(`/${fileStem}.cbor`));
  if (entry === undefined) throw new Error(`missing wire vector ${fileStem}.cbor`);
  const bytes = new Uint8Array(Buffer.from(entry.base64, "base64"));
  expect(bytes.length).toBe(entry.bytes);
  return bytes;
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

type ErrorCtor = new (...args: any[]) => Error;

function expectWireError(fn: () => unknown, errorClass: ErrorCtor, message?: string): Error {
  try {
    fn();
  } catch (error) {
    expect(error).toBeInstanceOf(errorClass);
    if (message !== undefined) {
      expect((error as Error).message).toContain(message);
    }
    return error as Error;
  }
  throw new Error(`expected ${errorClass.name} to be thrown, but nothing was thrown`);
}

// ---------------------------------------------------------------------------
// 1. Byte-equal encoding of every message / snapshot / primitive vector
// ---------------------------------------------------------------------------

test("HeadId.cbor roundtrips byte-equal", () => {
  const bytes = vector("HeadId");
  const samples = decodeTokenList(bytes, "HeadId samples", decodeHeadId);
  expect(samples).toHaveLength(1);
  expect(samples[0]!.bytes).toHaveLength(16);
  expect(hex(encodeTokenList(samples.map(encodeHeadId)))).toBe(hex(bytes));
});

test("Party.cbor roundtrips byte-equal", () => {
  const bytes = vector("Party");
  const samples = decodeTokenList(bytes, "Party samples", decodeParty);
  expect(samples).toHaveLength(1);
  expect(samples[0]!.vkey).toMatch(/^[0-9a-f]{64}$/);
  expect(hex(encodeTokenList(samples.map(encodeParty)))).toBe(hex(bytes));
});

test("SnapshotNumber.cbor roundtrips byte-equal", () => {
  const bytes = vector("SnapshotNumber");
  const samples = decodeTokenList(bytes, "SnapshotNumber samples", decodeSnapshotNumber);
  expect(samples).toEqual([1n] as SnapshotNumber[]);
  expect(hex(encodeTokenList(samples.map(encodeSnapshotNumber)))).toBe(hex(bytes));
});

test("SnapshotVersion.cbor roundtrips byte-equal", () => {
  const bytes = vector("SnapshotVersion");
  const samples = decodeTokenList(bytes, "SnapshotVersion samples", decodeSnapshotVersion);
  expect(samples).toEqual([1n]);
  expect(hex(encodeTokenList(samples.map(encodeSnapshotVersion)))).toBe(hex(bytes));
});

test("HeadParameters.cbor roundtrips byte-equal", () => {
  const bytes = vector("HeadParameters");
  const samples = decodeTokenList(bytes, "HeadParameters samples", decodeHeadParameters);
  expect(samples).toHaveLength(1);
  const params = samples[0]!;
  expect(params.contestationPeriod).toBe(43200n);
  expect(params.depositPeriod).toBe(78255000000000000n);
  expect(params.parties).toHaveLength(4);
  expect(params.parties.every((p) => p instanceof Party)).toBe(true);
  expect(hex(encodeTokenList(samples.map(encodeHeadParameters)))).toBe(hex(bytes));
});

test("Signature.cbor / MultiSignature.cbor roundtrip byte-equal", () => {
  const signatureBytes = vector("Signature");
  const signatures = decodeTokenList(signatureBytes, "Signature samples", decodeSignature);
  expect(signatures).toHaveLength(1);
  expect(signatures[0]!.length).toBe(64);
  expect(hex(encodeTokenList(signatures.map(encodeSignature)))).toBe(hex(signatureBytes));

  const multiBytes = vector("MultiSignature");
  const multis = decodeTokenList(multiBytes, "MultiSignature samples", decodeMultiSignature);
  expect(multis).toHaveLength(1);
  expect(multis[0]!.signatures).toHaveLength(0);
  expect(hex(encodeTokenList(multis.map(encodeMultiSignature)))).toBe(hex(multiBytes));

  const nonEmpty = multiSignature([new Uint8Array(64).fill(7)]);
  expect(encodeMultiSignature(nonEmpty)).toEqual(
    encodeWith((w) => {
      w.text("HydraMultiSignature");
      w.beginIndefArray();
      w.text("HydraSignature");
      w.bytes(new Uint8Array(64).fill(7));
      w.endIndefArray();
    }),
  );
});

test("Message.cbor byte-equal encode for ReqTx / ReqSn / AckSn / ReqDec samples", () => {
  const bytes = vector("Message");
  const samples = decodeMessageList(bytes);
  expect(samples.map((m) => m.kind)).toEqual(["ReqTx", "ReqSn", "AckSn", "ReqDec"]);

  const reqTx = samples[0]!;
  expect(reqTx.kind).toBe("ReqTx");
  if (reqTx.kind === "ReqTx") expect(reqTx.transaction.length).toBe(4622);

  const reqSn = samples[1]!;
  expect(reqSn.kind).toBe("ReqSn");
  if (reqSn.kind === "ReqSn") {
    expect(reqSn.snapshotVersion).toBe(4n);
    expect(reqSn.snapshotNumber).toBe(2n);
    expect(reqSn.transactionIds).toHaveLength(2);
    expect(reqSn.transactionIds.every((id) => id.length === 32)).toBe(true);
    expect(reqSn.decommitTx?.length).toBe(5677);
    expect(reqSn.depositTxId).toBeNull();
  }

  const ackSn = samples[2]!;
  expect(ackSn.kind).toBe("AckSn");
  if (ackSn.kind === "AckSn") {
    expect(ackSn.signed.length).toBe(64);
    expect(ackSn.snapshotNumber).toBe(0n);
  }

  const reqDec = samples[3]!;
  expect(reqDec.kind).toBe("ReqDec");
  if (reqDec.kind === "ReqDec") expect(reqDec.transaction.length).toBe(5411);

  expect(hex(encodeMessageList(samples))).toBe(hex(bytes));
  for (const sample of samples) {
    // Standalone flat `serialize' sample` (no enclosing sample-list array).
    const flat = encodeMessage(sample);
    expect(hex(encodeMessageBytesRoundtrip(flat))).toBe(hex(flat));
  }
});

function encodeMessageBytesRoundtrip(flat: Uint8Array): Uint8Array {
  return encodeMessage(decodeMessageBytes(flat));
}

test("Signed.cbor byte-equal encode for the authenticated envelope", () => {
  const bytes = vector("Signed");
  const samples = decodeSignedList(bytes);
  expect(samples).toHaveLength(1);
  const signed = samples[0]!;
  expect(signed.payload.kind).toBe("ReqTx");
  expect(signed.signature.length).toBe(64);
  expect(signed.party.vkey).toMatch(/^[0-9a-f]{64}$/);
  expect(hex(encodeSignedList(samples))).toBe(hex(bytes));

  // Standalone flat envelope decode/encode stability.
  const flat = encodeSigned(signed);
  const decodedFlat = decodeSignedBytes(flat);
  expect(hex(encodeSigned(decodedFlat))).toBe(hex(flat));
  expect(decodedFlat.payload.kind).toBe("ReqTx");
  expect(hex(decodedFlat.signature)).toBe(hex(signed.signature));
  expect(decodedFlat.party.vkey).toBe(signed.party.vkey);
});

function decodeSignedFlat(bytes: Uint8Array) {
  return decodeSingleFromBytes(bytes, "Signed", decodeSigned);
}

test("Snapshot.cbor byte-equal encode and accumulator rebuild", () => {
  const bytes = vector("Snapshot");
  const samples = decodeSnapshotList(bytes);
  expect(samples).toHaveLength(1);
  const snap = samples[0]!;
  expect(snap.headId.bytes).toHaveLength(16);
  expect(snap.version).toBe(2n);
  expect(snap.number).toBe(3n);
  expect(snap.confirmed).toHaveLength(5);
  expect(snap.utxo).toHaveLength(5);
  expect(snap.utxoToCommit).not.toBeNull();
  expect(snap.utxoToCommit!.length).toBe(5);
  expect(snap.depositTxId?.length).toBe(32);
  expect(snap.utxoToDecommit).not.toBeNull();
  expect(snap.utxoToDecommit!.length).toBe(5);
  // Accumulators rebuilt from UTxO sets like Hydra.Tx.Accumulator.buildFromSnapshotUTxOs.
  expect(snap.accumulator.map.size).toBeGreaterThanOrEqual(5);
  expect(snap.appliedAccumulator.map.size).toBeGreaterThanOrEqual(5);

  expect(hex(encodeSnapshotList(samples))).toBe(hex(bytes));

  // Standalone flat Snapshot decode/encode stability.
  const flat = encodeSnapshot(snap);
  expect(hex(encodeSnapshot(decodeSnapshotBytes(flat)))).toBe(hex(flat));

  // Verify the legacy `"Snapshot"` layout (no depositTxId) still decodes and re-encodes
  // as current Snapshot2.
  const legacy = encodeWith((w) => {
    w.text("Snapshot");
    writeHeadId(w, snap.headId);
    writeSnapshotVersion(w, snap.version);
    writeSnapshotNumber(w, snap.number);
    w.beginIndefArray();
    for (const tx of snap.confirmed) writeTx(w, tx);
    w.endIndefArray();
    writeSnapshotUTxO(w, snap.utxo);
    writeMaybe(w, snap.utxoToCommit, writeSnapshotUTxO);
    // legacy layout skips depositTxId
    writeMaybe(w, snap.utxoToDecommit, writeSnapshotUTxO);
  });
  const legacyDecoded = decodeSnapshotBytes(legacy);
  expect(legacyDecoded.depositTxId).toBeNull();
  expect(legacyDecoded.number).toBe(snap.number);
  expect(legacyDecoded.utxoToCommit?.length).toBe(5);
  const reencoded = encodeSnapshot(legacyDecoded);
  expect(hex(reencoded.subarray(0, 10))).toBe(hex(encodeWith((w) => w.text("Snapshot2"))));
});

test("ConfirmedSnapshot.cbor byte-equal encode for InitialSnapshot and ConfirmedSnapshot", () => {
  const bytes = vector("ConfirmedSnapshot");
  const samples = decodeConfirmedSnapshotList(bytes);
  expect(samples.map((s) => s.kind)).toEqual(["InitialSnapshot", "ConfirmedSnapshot"]);
  const initial = samples[0]!;
  expect(initial.kind).toBe("InitialSnapshot");
  if (initial.kind === "InitialSnapshot") expect(initial.headId.bytes).toHaveLength(16);
  const confirmed = samples[1]!;
  expect(confirmed.kind).toBe("ConfirmedSnapshot");
  if (confirmed.kind === "ConfirmedSnapshot") {
    expect(confirmed.snapshot.number).toBe(3n);
    expect(confirmed.snapshot.confirmed).toHaveLength(3);
    expect(confirmed.signatures.signatures).toHaveLength(0);
  }
  expect(hex(encodeConfirmedSnapshotList(samples))).toBe(hex(bytes));
});

test("every listed wire vector is encode(decode(bytes)) === bytes", () => {
  // Table of list wrappers built from decoders/encoders for all slice-05 vectors.
  const cases: Array<{
    name: string;
    decode: (bytes: Uint8Array) => unknown[];
    encode: (samples: unknown[]) => Uint8Array;
  }> = [
    { name: "HeadId", decode: (b) => decodeTokenList(b, "HeadId", decodeHeadId), encode: (s) => encodeTokenList(s.map((x) => encodeHeadId(x as HeadId))) },
    { name: "Party", decode: (b) => decodeTokenList(b, "Party", decodeParty), encode: (s) => encodeTokenList(s.map((x) => encodeParty(x as Party))) },
    { name: "SnapshotNumber", decode: (b) => decodeTokenList(b, "SnapshotNumber", decodeSnapshotNumber), encode: (s) => encodeTokenList(s.map((x) => encodeSnapshotNumber(x as SnapshotNumber))) },
    { name: "SnapshotVersion", decode: (b) => decodeTokenList(b, "SnapshotVersion", decodeSnapshotVersion), encode: (s) => encodeTokenList(s.map((x) => encodeSnapshotVersion(x as never))) },
    { name: "HeadParameters", decode: (b) => decodeTokenList(b, "HeadParameters", decodeHeadParameters), encode: (s) => encodeTokenList(s.map((x) => encodeHeadParameters(x as never))) },
    { name: "Signature", decode: (b) => decodeTokenList(b, "Signature", decodeSignature), encode: (s) => encodeTokenList(s.map((x) => encodeSignature(x as Uint8Array))) },
    { name: "MultiSignature", decode: (b) => decodeTokenList(b, "MultiSignature", decodeMultiSignature), encode: (s) => encodeTokenList(s.map((x) => encodeMultiSignature(x as never))) },
    { name: "Message", decode: decodeMessageList, encode: (s) => encodeMessageList(s as never) },
    { name: "Signed", decode: decodeSignedList, encode: (s) => encodeSignedList(s as never) },
    { name: "Snapshot", decode: decodeSnapshotList, encode: (s) => encodeSnapshotList(s as never) },
    { name: "ConfirmedSnapshot", decode: decodeConfirmedSnapshotList, encode: (s) => encodeConfirmedSnapshotList(s as never) },
  ];
  for (const { name, decode, encode } of cases) {
    const bytes = vector(name);
    const samples = decode(bytes);
    expect(hex(encode(samples))).toBe(hex(bytes));
  }
});

// ---------------------------------------------------------------------------
// 2. Wrong field count / tagged string / integer overflow / wrong shape errors
// ---------------------------------------------------------------------------

test("wrong-field-count decodes throw WireFieldCountError", () => {
  // Truncated ReqSn: version + number + txIds, then missing decommitTx/depositTxId.
  const truncatedReqSn = encodeWith((w) => {
    w.text("ReqSn");
    writeSnapshotVersion(w, 1n);
    writeSnapshotNumber(w, 2n);
    writeTxIdList(w, [new Uint8Array(32).fill(1)]);
  });
  expectWireError(() => decodeMessageBytes(truncatedReqSn), WireFieldCountError);

  // A Maybe with two elements (`decommitTx`) is a field-count violation.
  const twoElementMaybe = encodeWith((w) => {
    w.text("ReqSn");
    writeSnapshotVersion(w, 1n);
    writeSnapshotNumber(w, 2n);
    w.beginIndefArray();
    w.endIndefArray();
    w.arrayHeader(2);
    w.bytes(new Uint8Array(1));
    w.bytes(new Uint8Array(1));
    w.arrayHeader(0);
  });
  expectWireError(() => decodeMessageBytes(twoElementMaybe), WireFieldCountError);

  // Extra trailing field/token after a complete standalone value.
  const reqTx = decodeMessageList(vector("Message"))[0]!;
  const withExtra = concat(
    encodeMessage(reqTx),
    encodeWith((w) => {
      w.text("ReqTx");
    }),
  );
  expectWireError(() => decodeMessageBytes(withExtra), WireFieldCountError);

  // Truncated Snapshot (tag + HeadId only, missing version/number/... fields).
  const truncatedSnapshot = encodeWith((w) => {
    w.text("Snapshot2");
    writeHeadId(w, new HeadId(new Uint8Array(16).fill(3)));
  });
  expectWireError(() => decodeSnapshotBytes(truncatedSnapshot), WireFieldCountError);
});

test("tagged-string mismatches throw WireTagError", () => {
  // Unknown Message constructor tag.
  expectWireError(
    () => decodeMessageBytes(encodeWith((w) => w.text("Bogus"))),
    WireTagError,
    "unknown constructor tag",
  );

  // Wrong constructor tag for HeadId.
  expectWireError(
    () =>
      decodeSingleFromBytes(
        encodeWith((w) => {
          w.text("UnsafeHeadID");
          w.bytes(new Uint8Array(4));
        }),
        "HeadId",
        decodeHeadId,
      ),
    WireTagError,
    "UnsafeHeadId",
  );

  // A structured tag (CBOR uint) where a tag text is required.
  expectWireError(
    () => decodeSingleFromBytes(encodeWith((w) => w.uint(1n)), "Party", decodeParty),
    WireTagError,
    "expected constructor tag text",
  );

  // Wrong Snapshot tag (tagged string).
  expectWireError(
    () => decodeSnapshotBytes(encodeWith((w) => w.text("Snapshot3"))),
    WireTagError,
    "Snapshot2",
  );

  // Wrong Party tag inside HeadParameters parties list.
  const badPartyTag = encodeWith((w) => {
    w.text("HeadParameters");
    w.text("UnsafeContestationPeriod");
    w.uint(1n);
    w.text("DepositPeriod");
    w.uint(0n);
    w.beginIndefArray();
    w.text("Partyy");
    w.bytes(new Uint8Array(32));
    w.endIndefArray();
  });
  expectWireError(() => decodeSingleFromBytes(badPartyTag, "HeadParameters", decodeHeadParameters), WireTagError, "Party");
});

test("integer overflow / negative integer decodes throw typed errors", () => {
  // Bignum tag-2 carrying 2^64 in SnapshotNumber slot (value above uint64 max).
  const bignumOverflow = Uint8Array.from([0xc2, 0x49, 0x01, 0, 0, 0, 0, 0, 0, 0, 0]);
  const overflowSnapshotNumber = encodeWith((w) => {
    w.text("UnsafeSnapshotNumber");
    w.raw(bignumOverflow);
  });
  expectWireError(
    () => decodeSingleFromBytes(overflowSnapshotNumber, "SnapshotNumber", decodeSnapshotNumber),
    WireIntegerOverflowError,
    "uint64",
  );

  // Negative integer in SnapshotVersion slot (-1 encoded as 0x20).
  const negativeVersion = encodeWith((w) => {
    w.text("UnsafeSnapshotVersion");
    w.rawByte(0x20);
  });
  expectWireError(
    () => decodeSingleFromBytes(negativeVersion, "SnapshotVersion", decodeSnapshotVersion),
    WireIntegerError,
  );

  // Builder-side overflow guards.
  expectWireError(() => snapshotNumber(1n << 64n), WireIntegerOverflowError);
  expectWireError(() => snapshotVersion(1n << 64n), WireIntegerOverflowError);
  expectWireError(() => encodeWith((w) => w.uint(1n << 64n)), WireIntegerOverflowError);

  // Boundary: CBOR uint64 max decodes successfully.
  const maxValue = encodeWith((w) => {
    w.text("UnsafeSnapshotNumber");
    w.rawByte(0x1b);
    w.raw(Uint8Array.from([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]));
  });
  expect(decodeSingleFromBytes(maxValue, "SnapshotNumber", decodeSnapshotNumber)).toBe(
    0xffffffffffffffffn,
  );

  // DepositPeriod is a signed integer (NominalDiffTime picoseconds); negative still decodes.
  const negativeDeposit = encodeWith((w) => {
    w.text("DepositPeriod");
    w.int(-1n);
  });
  expect(decodeSingleFromBytes(negativeDeposit, "DepositPeriod", decodeDepositPeriod)).toBe(-1n);
});

test("wrong CBOR shapes throw WireShapeError", () => {
  // SnapshotNumber payload is text, not an integer.
  expectWireError(
    () =>
      decodeSingleFromBytes(
        encodeWith((w) => {
          w.text("UnsafeSnapshotNumber");
          w.text("1");
        }),
        "SnapshotNumber",
        decodeSnapshotNumber,
      ),
    WireShapeError,
  );

  // HeadId payload is text, not bytes.
  expectWireError(
    () =>
      decodeSingleFromBytes(
        encodeWith((w) => {
          w.text("UnsafeHeadId");
          w.text("abcd");
        }),
        "HeadId",
        decodeHeadId,
      ),
    WireShapeError,
  );

  // TxId must be 32 bytes.
  const shortTxId = encodeWith((w) => w.bytes(new Uint8Array(31)));
  expectWireError(
    () => decodeSingleFromBytes(shortTxId, "TxId", (cursor) => decodeTxId(cursor, "TxId")),
    WireShapeError,
    "32",
  );

  // Snapshot utxo field must be a CBOR map, not an integer.
  const badUtxo = encodeWith((w) => {
    w.text("Snapshot2");
    writeHeadId(w, new HeadId(new Uint8Array(16)));
    writeSnapshotVersion(w, 1n);
    writeSnapshotNumber(w, 1n);
    w.beginIndefArray();
    w.endIndefArray();
    w.uint(123n);
  });
  expectWireError(() => decodeSnapshotBytes(badUtxo), WireShapeError, "UTxO");

  // A 64-byte signature tag with the wrong payload length is a shape error.
  expectWireError(
    () =>
      decodeSingleFromBytes(
        encodeWith((w) => {
          w.text("HydraSignature");
          w.bytes(new Uint8Array(63));
        }),
        "Signature",
        decodeSignature,
      ),
    WireShapeError,
    "64",
  );

  // A transaction payload must be CBOR bytes, not an integer.
  expectWireError(
    () =>
      decodeMessageBytes(
        encodeWith((w) => {
          w.text("ReqTx");
          w.uint(42n);
        }),
      ),
    WireShapeError,
  );
});

// ---------------------------------------------------------------------------
// Builders / helpers sanity checks
// ---------------------------------------------------------------------------

test("builders construct valid wire values for simple head parameters", () => {
  const params = {
    contestationPeriod: contestationPeriod(43200n),
    depositPeriod: depositPeriod(78255000000000000n),
    parties: [
      new Party("cecc359e9302a5aea80ec515027b95e84db8d0b57ab09171b4e93f2b3c0a2b60"),
    ],
  };
  const encoded = encodeHeadParameters(params);
  const decoded = decodeSingleFromBytes(encoded, "HeadParameters", decodeHeadParameters);
  expect(decoded.contestationPeriod).toBe(43200n);
  expect(decoded.depositPeriod).toBe(78255000000000000n);
  expect(decoded.parties[0]!.vkey).toBe(
    "cecc359e9302a5aea80ec515027b95e84db8d0b57ab09171b4e93f2b3c0a2b60",
  );
  expect(encodeContestationPeriod(43200n)).toEqual(
    encodeWith((w) => {
      w.text("UnsafeContestationPeriod");
      w.uint(43200n);
    }),
  );
  expect(encodeDepositPeriod(78255000000000000n)).toEqual(
    encodeWith((w) => {
      w.text("DepositPeriod");
      w.uint(78255000000000000n);
    }),
  );
});

// Cbor import used to prove the malformed CBOR is still valid CBOR at the top level.
test("malformed values are valid CBOR documents with the wrong shape", () => {
  const overflowSnapshotNumber = encodeWith((w) => {
    w.text("UnsafeSnapshotNumber");
    w.raw(Uint8Array.from([0xc2, 0x49, 0x01, 0, 0, 0, 0, 0, 0, 0, 0]));
  });
  // Bignum payload is parseable CBOR (tag 2 + byte string) but not a plain uint64.
  expect(() => Cbor.parse(overflowSnapshotNumber, { keepRef: false })).not.toThrow();
  expectWireError(
    () => decodeSingleFromBytes(overflowSnapshotNumber, "SnapshotNumber", decodeSnapshotNumber),
    WireIntegerOverflowError,
  );
});

// Unused helper to keep CborWriter in type-check reach while documenting writer API.
const _writerTypeCheck: CborWriter = new CborWriter();
void _writerTypeCheck;
void writeTxId;
void writeTx;
void writeTxIdList;
