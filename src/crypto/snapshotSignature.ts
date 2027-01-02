/**
 * Snapshot signable representation + Ed25519 signing (slice 06).
 *
 * Ports `hydra-tx/src/Hydra/Tx/Snapshot.hs` at pinned commit
 * 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0):
 *
 * ```haskell
 * getSignableRepresentation snapshot =
 *   encodeBytes (headIdBytes headId)
 *     <> encodeNumber (toInteger version)
 *     <> encodeNumber (toInteger number)
 *     <> encodeBytes (getAccumulatorHash accumulator)
 *     <> encodeBytes (getAccumulatorHash appliedAccumulator)
 *     <> encodeBytes (decommitOutputsHash snapshot)
 *     <> encodeBytes (commitOutputsHash snapshot)
 * ```
 *
 * `Hydra.Tx.Snapshot.Encoding`:
 * - `encodeBytes = serialise . toData . toBuiltin` => CBOR byte string (major 2);
 * - `encodeNumber = serialise . toData . toBuiltin` => minimal CBOR unsigned int.
 *
 * The two output hashes mirror `Hydra.Contract.Util.hashTxOuts` over the UTxO in
 * `TxIn`-sorted order (`hashUTxO = sha2_256 (foldMap (serialiseData . toBuiltinData)
 * outputs)`); `commitOutputsHash` additionally binds `depositTxId`:
 * `sha2_256 (hashUTxO utxoToCommit <> maybe mempty depositTxId)`.
 * `decommitOutputsHash = hashUTxO utxoToDecommit`.
 *
 * `AckSn { signed :: Signature (Snapshot tx), snapshotNumber }` carries exactly
 * this signature (`signSnapshot`); helpers build/verify the AckSn payload.
 */
import { sha2_256_sync } from "@harmoniclabs/crypto";
import { TxOut, UTxO } from "@harmoniclabs/cardano-ledger-ts";
import {
  DataB,
  DataConstr,
  DataI,
  DataList,
  DataMap,
  dataToCbor,
  type Data,
} from "@harmoniclabs/plutus-data";
import { getAccumulatorHash } from "../accumulator/accumulator";
import { loadCRS, type CRS } from "../accumulator/crs";
import { encodeWith } from "../wire/encoding";
import {
  type Signature,
  type SnapshotNumber,
  type SnapshotVersion,
  HeadId,
  snapshotNumber,
} from "../wire/headTypes";
import type { Snapshot } from "../wire/snapshot";
import {
  HydraSigningKey,
  HydraVerificationKey,
  signHydraMessage,
  verifyHydraSignature,
} from "./hydraKeys";

/** Typed error for malformed snapshot-signable fields, hashes and UTxO entries. */
export class SnapshotSignatureError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SnapshotSignatureError";
  }
}

/** Size of the accumulator / output hash fields in the signable preimage. */
export const SNAPSHOT_HASH_BYTES = 32;
/** Size of a transaction id (`TxIdType tx = TxId`, 32 raw bytes). */
export const TX_ID_BYTES = 32;

/**
 * The seven components of the snapshot signable preimage (`getSignableRepresentation`).
 * The hash fields are the derived values from `Hydra.Tx.Snapshot`: accumulator hashes
 * are `Blake2b_256` of the compressed G1 commitment, and the two output hashes come
 * from `hashUTxO` / `commitOutputsHash` / `decommitOutputsHash`.
 */
export interface SnapshotSignableFields {
  readonly headId: HeadId | Uint8Array;
  readonly version: SnapshotVersion | number;
  readonly number: SnapshotNumber | number;
  readonly accumulatorHash: Uint8Array;
  readonly appliedAccumulatorHash: Uint8Array;
  readonly decommitOutputsHash: Uint8Array;
  readonly commitOutputsHash: Uint8Array;
}

/** `AckSn` message payload built by a snapshot signer (`Hydra.Network.Message.AckSn`). */
export interface SnapshotAckSn {
  readonly kind: "AckSn";
  readonly signed: Signature;
  readonly snapshotNumber: SnapshotNumber;
}

// ---------------------------------------------------------------------------
// Plutus Data serialisation helpers (without reliance on decoded cborRef bytes)
// ---------------------------------------------------------------------------

function withoutCborRef(data: Data): Data {
  if (data instanceof DataConstr) {
    return new DataConstr(data.constr, data.fields.map(withoutCborRef));
  }
  if (data instanceof DataMap) {
    return new DataMap(
      data.map.map((pair) => ({ fst: withoutCborRef(pair.fst), snd: withoutCborRef(pair.snd) })),
    );
  }
  if (data instanceof DataList) {
    return new DataList(data.list.map(withoutCborRef));
  }
  if (data instanceof DataB) {
    return new DataB(data.bytes);
  }
  if (data instanceof DataI) {
    return new DataI(data.int);
  }
  return data;
}

function concatBytes(chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const chunk of chunks) total += chunk.length;
  const out = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.length;
  }
  return out;
}

function sha256OfConcat(chunks: readonly Uint8Array[]): Uint8Array {
  return new Uint8Array(sha2_256_sync(concatBytes(chunks)));
}

function requireExactBytes(value: unknown, expected: number, what: string): Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new SnapshotSignatureError(`${what}: expected a Uint8Array of ${expected} bytes`);
  }
  if (value.length !== expected) {
    throw new SnapshotSignatureError(
      `${what}: expected ${expected} byte(s), got ${value.length}`,
    );
  }
  return new Uint8Array(value);
}

function headIdSignableBytes(headId: HeadId | Uint8Array): Uint8Array {
  if (headId instanceof HeadId) return new Uint8Array(headId.bytes);
  if (headId instanceof Uint8Array) return new Uint8Array(headId);
  throw new SnapshotSignatureError("headId: expected a HeadId or Uint8Array");
}

// ---------------------------------------------------------------------------
// Hydra.Tx.Snapshot.Encoding: encodeBytes / encodeNumber
// ---------------------------------------------------------------------------

/** `encodeBytes = serialise . toData . toBuiltin` (Plutus `ByteString` CBOR). */
export function encodeSignableBytes(bytes: Uint8Array): Uint8Array {
  return encodeWith((w) => w.bytes(bytes));
}

/** `encodeNumber = serialise . toData . toBuiltin` (Plutus `Integer` CBOR, non-negative). */
export function encodeSignableNumber(value: number | bigint, what = "Integer"): Uint8Array {
  return encodeWith((w) => w.uint(value, what));
}

// ---------------------------------------------------------------------------
// UTxO output hashes (Hydra.Contract.Util.hashTxOuts)
// ---------------------------------------------------------------------------

function serialisedTxOutData(txOut: TxOut): Uint8Array {
  if (txOut.address.type === "byron") {
    throw new SnapshotSignatureError(
      "hashUTxO: unsupported output; admit the UTxO before hashing",
    );
  }
  // `toPlutusTxOut`: Constr 0 [address, value, outputDatum, maybeRefScript], canonical re-encoding.
  return new Uint8Array(dataToCbor(withoutCborRef(txOut.toData("v2"))));
}

/**
 * `hashUTxO` = `sha2_256` over the concatenated canonical `serialiseData` bytes of the
 * outputs, sorted by `TxIn` (TxOutRef lexicographic id then index, like the ledger Map).
 */
export function hashUTxO(utxos: readonly UTxO[]): Uint8Array {
  const sorted = [...utxos].sort((a, b) => UTxO.sort(a, b));
  const seen = new Set<string>();
  const chunks: Uint8Array[] = [];
  for (const entry of sorted) {
    const key = entry.utxoRef.toString();
    if (seen.has(key)) {
      throw new SnapshotSignatureError(`hashUTxO: duplicate TxIn ${key}`);
    }
    seen.add(key);
    chunks.push(serialisedTxOutData(entry.resolved));
  }
  return sha256OfConcat(chunks);
}

/** `decommitOutputsHash`: `hashUTxO (fromMaybe mempty utxoToDecommit)`. */
export function decommitOutputsHash(utxoToDecommit: readonly UTxO[] | null): Uint8Array {
  return hashUTxO(utxoToDecommit ?? []);
}

/**
 * `commitOutputsHash`: `sha2_256 (hashUTxO (fromMaybe mempty utxoToCommit) <>
 * foldMap txIdBytes depositTxId)`. The deposit tx id is always bound when present.
 */
export function commitOutputsHash(
  utxoToCommit: readonly UTxO[] | null,
  depositTxId: Uint8Array | null,
): Uint8Array {
  const utxoHash = hashUTxO(utxoToCommit ?? []);
  if (depositTxId === null) return sha256OfConcat([utxoHash]);
  const txId = requireExactBytes(depositTxId, TX_ID_BYTES, "depositTxId");
  return sha256OfConcat([utxoHash, txId]);
}

// ---------------------------------------------------------------------------
// Signable representation
// ---------------------------------------------------------------------------

/** Encode the seven preimage fields exactly as `getSignableRepresentation` does. */
export function encodeSnapshotSignable(fields: SnapshotSignableFields): Uint8Array {
  const headIdBytes = headIdSignableBytes(fields.headId);
  const accumulatorHash = requireExactBytes(
    fields.accumulatorHash,
    SNAPSHOT_HASH_BYTES,
    "accumulatorHash",
  );
  const appliedAccumulatorHash = requireExactBytes(
    fields.appliedAccumulatorHash,
    SNAPSHOT_HASH_BYTES,
    "appliedAccumulatorHash",
  );
  const decommitHash = requireExactBytes(
    fields.decommitOutputsHash,
    SNAPSHOT_HASH_BYTES,
    "decommitOutputsHash",
  );
  const commitHash = requireExactBytes(
    fields.commitOutputsHash,
    SNAPSHOT_HASH_BYTES,
    "commitOutputsHash",
  );
  return concatBytes([
    encodeSignableBytes(headIdBytes),
    encodeSignableNumber(fields.version, "snapshot version"),
    encodeSignableNumber(fields.number, "snapshot number"),
    encodeSignableBytes(accumulatorHash),
    encodeSignableBytes(appliedAccumulatorHash),
    encodeSignableBytes(decommitHash),
    encodeSignableBytes(commitHash),
  ]);
}

/** Derive the seven signable fields from a snapshot (rebuilds accumulator hashes). */
export function snapshotSignableFields(
  snapshot: Snapshot,
  crs: CRS = loadCRS(),
): SnapshotSignableFields {
  return {
    headId: snapshot.headId,
    version: snapshot.version,
    number: snapshot.number,
    accumulatorHash: getAccumulatorHash(snapshot.accumulator, crs),
    appliedAccumulatorHash: getAccumulatorHash(snapshot.appliedAccumulator, crs),
    decommitOutputsHash: decommitOutputsHash(snapshot.utxoToDecommit),
    commitOutputsHash: commitOutputsHash(snapshot.utxoToCommit, snapshot.depositTxId),
  };
}

/**
 * `getSignableRepresentation` for a full `Snapshot` (the Hydra `SignableRepresentation`
 * instance): the bytes a party signs to acknowledge/confirm that snapshot.
 */
export function getSignableRepresentation(
  snapshot: Snapshot,
  crs: CRS = loadCRS(),
): Uint8Array {
  return encodeSnapshotSignable(snapshotSignableFields(snapshot, crs));
}

/** Alias for `getSignableRepresentation` (bytes used for cached signing). */
export const snapshotSignableBytes: typeof getSignableRepresentation = getSignableRepresentation;

// ---------------------------------------------------------------------------
// Snapshot Ed25519 signing / verification
// ---------------------------------------------------------------------------

/** Sign explicit signable fields with a Hydra signing key (deterministic Ed25519). */
export function signSnapshotFields(
  signingKey: HydraSigningKey,
  fields: SnapshotSignableFields,
): Signature {
  return signHydraMessage(signingKey, encodeSnapshotSignable(fields));
}

/** Sign a snapshot (`sign sk (getSignableRepresentation snapshot)`), 64 raw bytes. */
export function signSnapshot(
  signingKey: HydraSigningKey,
  snapshot: Snapshot,
  crs: CRS = loadCRS(),
): Signature {
  return signHydraMessage(signingKey, getSignableRepresentation(snapshot, crs));
}

/** Verify a signature over explicit signable fields. */
export function verifySnapshotFields(
  verificationKey: HydraVerificationKey,
  fields: SnapshotSignableFields,
  signature: Uint8Array,
): boolean {
  return verifyHydraSignature(verificationKey, signature, encodeSnapshotSignable(fields));
}

/** Verify a snapshot signature against the snapshot's `getSignableRepresentation`. */
export function verifySnapshotSignature(
  verificationKey: HydraVerificationKey,
  snapshot: Snapshot,
  signature: Uint8Array,
  crs: CRS = loadCRS(),
): boolean {
  return verifyHydraSignature(
    verificationKey,
    signature,
    getSignableRepresentation(snapshot, crs),
  );
}

/** Verify a signature over already-computed signable bytes (no re-encoding). */
export function verifySnapshotSignableBytes(
  verificationKey: HydraVerificationKey,
  signableBytes: Uint8Array,
  signature: Uint8Array,
): boolean {
  return verifyHydraSignature(verificationKey, signature, signableBytes);
}

// ---------------------------------------------------------------------------
// AckSn.signed helpers
// ---------------------------------------------------------------------------

/** Build the `AckSn.signed` confirmation payload for explicit signable fields. */
export function signAckSnFields(
  signingKey: HydraSigningKey,
  fields: SnapshotSignableFields,
): SnapshotAckSn {
  return {
    kind: "AckSn",
    signed: signSnapshotFields(signingKey, fields),
    snapshotNumber: snapshotNumber(fields.number),
  };
}

/** Build the `AckSn` network message (`signed = signSnapshot key snapshot`). */
export function signAckSn(
  signingKey: HydraSigningKey,
  snapshot: Snapshot,
  crs: CRS = loadCRS(),
): SnapshotAckSn {
  return {
    kind: "AckSn",
    signed: signSnapshot(signingKey, snapshot, crs),
    snapshotNumber: snapshot.number,
  };
}

/** Verify an `AckSn` against explicit signable fields, including its snapshot number. */
export function verifyAckSnFields(
  verificationKey: HydraVerificationKey,
  ackSn: SnapshotAckSn,
  fields: SnapshotSignableFields,
): boolean {
  return (
    ackSn.snapshotNumber === snapshotNumber(fields.number) &&
    verifySnapshotFields(verificationKey, fields, ackSn.signed)
  );
}

/** Verify an `AckSn` against the snapshot it acknowledges (signed + snapshot number). */
export function verifyAckSn(
  verificationKey: HydraVerificationKey,
  ackSn: SnapshotAckSn,
  snapshot: Snapshot,
  crs: CRS = loadCRS(),
): boolean {
  return (
    ackSn.snapshotNumber === snapshot.number &&
    verifySnapshotSignature(verificationKey, snapshot, ackSn.signed, crs)
  );
}
