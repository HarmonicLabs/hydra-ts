/**
 * Hydra snapshot CBOR codec (slice 05).
 *
 * Upstream `hydra-tx/src/Hydra/Tx/Snapshot.hs` at pin 3432926:
 *
 * `Snapshot` uses a hand-written layout (not generic), because the two accumulators
 * are derived data rebuilt from UTxO sets and are never transmitted:
 *
 * ```
 * toCBOR snapshot =
 *   toCBOR snapshotCBORTag                        -- Text "Snapshot2"
 *   <> toCBOR headId                              -- "UnsafeHeadId" + bytes
 *   <> toCBOR version                             -- "UnsafeSnapshotVersion" + uint
 *   <> toCBOR number                              -- "UnsafeSnapshotNumber" + uint
 *   <> toCBOR confirmed                           -- indefinite list of Tx bytes
 *   <> toCBOR utxo                                -- definite Map TxIn TxOut
 *   <> toCBOR utxoToCommit                        -- Maybe UTxO (80 / 81 + map)
 *   <> toCBOR depositTxId                         -- Maybe TxId (80 / 81 + 32 bytes)
 *   <> toCBOR utxoToDecommit                      -- Maybe UTxO
 * ```
 * The legacy layout (tagged `"Snapshot"`, without `depositTxId`) is still decoded
 * (`snapshotCBORTagV1`) for event-log replay and always re-encodes as `"Snapshot2"`.
 *
 * `UTxO` is `cardano-ledger`'s `Map TxIn TxOut`:
 * - `TxIn` = definite 2-array `[32-byte tx id, uint16 index]` (`TxOutRef`);
 * - `TxOut` = Babbage-and-later canonical encoding (`TxOutCompact` / map keyed 0..3
 *   for inline datum / reference script) as implemented by
 *   `@harmoniclabs/cardano-ledger-ts` `txOutToCborObj`.
 *
 * Accumulators are rebuilt on decode with the same rule as
 * `Hydra.Tx.Accumulator.Core.buildFromSnapshotUTxOs`:
 *   - both pending sets absent -> `accumulator = appliedAccumulator = buildFromUTxO utxo`
 *   - otherwise `accumulator = buildFromUTxO (utxo <> utxoToDecommit)`
 *     and `appliedAccumulator = buildFromUTxO (utxo <> utxoToCommit)`.
 *
 * `ConfirmedSnapshot` (`hydra-tx/src/Hydra/Tx/Snapshot.hs`) is generic-tagged:
 * `"InitialSnapshot"` + HeadId, or `"ConfirmedSnapshot"` + Snapshot + MultiSignature.
 */
import { Cbor, CborMap } from "@harmoniclabs/cbor";
import { TxOut, TxOutRef, UTxO } from "@harmoniclabs/cardano-ledger-ts";
// The Babbage-and-later canonical TxOut encoder (TxOut class `.toCborObj()` always
// returns a map; the vector TxOuts include legacy 2/3-element arrays).
import { txOutToCborObj } from "@harmoniclabs/cardano-ledger-ts/dist/tx/body/output/txOutCbor.js";
import { Accumulator, buildFromUTxO } from "../accumulator/accumulator";
import {
  type SnapshotNumber,
  type SnapshotVersion,
  type Tx,
  type TxId,
  HeadId,
  decodeHeadId,
  decodeSnapshotNumber,
  decodeSnapshotVersion,
  decodeTx,
  decodeTxId,
  encodeHeadId,
  encodeSnapshotNumber,
  encodeSnapshotVersion,
  encodeTx,
  encodeTxId,
  writeHeadId,
  writeSnapshotNumber,
  writeSnapshotVersion,
  writeTx,
  writeTxId,
} from "./headTypes";
import {
  HydraWireError,
  WireFieldCountError,
  WireShapeError,
  WireTagError,
  CborWriter,
  decodeSingleFromBytes,
  decodeTokenList,
  encodeTokenList,
  encodeWith,
  readList,
  readMaybe,
  readTag,
  readTagText,
  writeMaybe,
  writeTag,
} from "./encoding";
import {
  type MultiSignature,
  decodeMultiSignature,
  writeMultiSignature,
} from "./headTypes";

/** A snapshot's UTxO set: list of cardano-ledger `UTxO` (TxIn -> TxOut) entries. */
export type SnapshotUTxO = readonly UTxO[];

/** Snapshotted Head state; accumulators are derived on decode and never on the wire. */
export interface Snapshot {
  readonly headId: HeadId;
  readonly version: SnapshotVersion;
  readonly number: SnapshotNumber;
  readonly confirmed: readonly Tx[];
  readonly utxo: SnapshotUTxO;
  readonly utxoToCommit: SnapshotUTxO | null;
  readonly depositTxId: TxId | null;
  readonly utxoToDecommit: SnapshotUTxO | null;
  /** `buildFromUTxO (utxo <> utxoToDecommit)` (or base when nothing pending). */
  readonly accumulator: Accumulator;
  /** `buildFromUTxO (utxo <> utxoToCommit)` (or base when nothing pending). */
  readonly appliedAccumulator: Accumulator;
}

/** What a snapshot promises to hold before/after its pending L1 tx lands. */
export function buildSnapshotAccumulators(
  utxo: SnapshotUTxO,
  utxoToCommit: SnapshotUTxO | null,
  utxoToDecommit: SnapshotUTxO | null,
): { accumulator: Accumulator; appliedAccumulator: Accumulator } {
  if (utxoToCommit === null && utxoToDecommit === null) {
    const base = buildFromUTxO(utxo);
    return { accumulator: base, appliedAccumulator: base };
  }
  return {
    accumulator: buildFromUTxO([...utxo, ...(utxoToDecommit ?? [])]),
    appliedAccumulator: buildFromUTxO([...utxo, ...(utxoToCommit ?? [])]),
  };
}

/** Construct a Snapshot, rebuilding the derived accumulators (Haskell constructor). */
export function snapshot(
  fields: Omit<Snapshot, "accumulator" | "appliedAccumulator">,
): Snapshot {
  const { accumulator, appliedAccumulator } = buildSnapshotAccumulators(
    fields.utxo,
    fields.utxoToCommit,
    fields.utxoToDecommit,
  );
  return { ...fields, accumulator, appliedAccumulator };
}

// ---------------------------------------------------------------------------
// UTxO map codec (cardano-ledger Map TxIn TxOut)
// ---------------------------------------------------------------------------

function sortUtxos(entries: readonly UTxO[]): UTxO[] {
  return [...entries].sort((a, b) => UTxO.sort(a, b));
}

function utxoMapCbor(entries: readonly UTxO[]): CborMap {
  const sorted = sortUtxos(entries);
  const seen = new Set<string>();
  for (const entry of sorted) {
    const key = entry.utxoRef.toString();
    if (seen.has(key)) {
      throw new WireShapeError(`Snapshot.utxo: duplicate TxIn ${key}`);
    }
    seen.add(key);
  }
  return new CborMap(
    sorted.map((entry) => ({
      k: entry.utxoRef.toCborObj(),
      v: txOutToCborObj(entry.resolved),
    })),
  );
}

/** Write a ledger `UTxO` map (definite CBOR map of TxIn -> TxOut). */
export function writeSnapshotUTxO(w: CborWriter, entries: SnapshotUTxO): void {
  const map = utxoMapCbor(entries);
  let encoded: Uint8Array;
  try {
    encoded = Cbor.encode(map);
  } catch (error) {
    if (error instanceof HydraWireError) throw error;
    const reason = error instanceof Error ? error.message : String(error);
    throw new WireShapeError(`UTxO map: cannot encode: ${reason}`, { cause: error });
  }
  w.raw(encoded);
}

/** Decode a definite CBOR map of TxIn -> TxOut into sorted `UTxO` entries. */
export function decodeSnapshotUTxO(cursor: import("./encoding").TokenCursor, context: string): UTxO[] {
  const item = cursor.take(context);
  if (!(item instanceof CborMap)) {
    throw new WireShapeError(`${context}: expected CBOR map for UTxO, got ${item.constructor.name}`);
  }
  const entries: UTxO[] = [];
  const seen = new Set<string>();
  try {
    for (const pair of item.map) {
      const utxoRef = TxOutRef.fromCborObj(pair.k);
      const resolved = TxOut.fromCborObj(pair.v);
      const key = utxoRef.toString();
      if (seen.has(key)) throw new WireShapeError(`${context}: duplicate TxIn ${key}`);
      seen.add(key);
      entries.push(new UTxO({ utxoRef, resolved }));
    }
  } catch (error) {
    if (error instanceof HydraWireError) throw error;
    const reason = error instanceof Error ? error.message : String(error);
    throw new WireShapeError(`${context}: invalid UTxO map entry: ${reason}`, { cause: error });
  }
  return sortUtxos(entries);
}

// ---------------------------------------------------------------------------
// Snapshot codec
// ---------------------------------------------------------------------------

const SNAPSHOT_TAG_V2 = "Snapshot2";
const SNAPSHOT_TAG_V1 = "Snapshot";

function writeTxList(w: CborWriter, txs: readonly Tx[]): void {
  w.beginIndefArray();
  for (const tx of txs) writeTx(w, tx);
  w.endIndefArray();
}

/** Write `Snapshot` in the current `"Snapshot2"` layout (accumulators omitted). */
export function writeSnapshot(w: CborWriter, snap: Snapshot): void {
  writeTag(w, SNAPSHOT_TAG_V2);
  writeHeadId(w, snap.headId);
  writeSnapshotVersion(w, snap.version);
  writeSnapshotNumber(w, snap.number);
  writeTxList(w, snap.confirmed);
  writeSnapshotUTxO(w, snap.utxo);
  writeMaybe(w, snap.utxoToCommit, writeSnapshotUTxO);
  writeMaybe(w, snap.depositTxId, writeTxId);
  writeMaybe(w, snap.utxoToDecommit, writeSnapshotUTxO);
}

/** Encode one `Snapshot` as flat CBOR tokens (wire encoding). */
export function encodeSnapshot(snap: Snapshot): Uint8Array {
  return encodeWith((w) => writeSnapshot(w, snap));
}

/** Decode one `Snapshot` from a cursor; accepts `"Snapshot2"` and legacy `"Snapshot"`. */
export function decodeSnapshot(cursor: import("./encoding").TokenCursor): Snapshot {
  const tag = readTagText(cursor, "Snapshot tag");
  if (tag !== SNAPSHOT_TAG_V2 && tag !== SNAPSHOT_TAG_V1) {
    throw new WireTagError(
      `Snapshot: expected tag "${SNAPSHOT_TAG_V2}" or "${SNAPSHOT_TAG_V1}", got "${tag}"`,
    );
  }
  const hasDepositTxId = tag === SNAPSHOT_TAG_V2;
  const headId = decodeHeadId(cursor);
  const version = decodeSnapshotVersion(cursor);
  const number = decodeSnapshotNumber(cursor);
  const confirmed = readList(cursor, "Snapshot.confirmed", (child) =>
    decodeTx(child, "Snapshot.confirmed[]"),
  );
  const utxo = decodeSnapshotUTxO(cursor, "Snapshot.utxo");
  const utxoToCommit = readMaybe(cursor, "Snapshot.utxoToCommit", (child) =>
    decodeSnapshotUTxO(child, "Snapshot.utxoToCommit"),
  );
  const depositTxId = hasDepositTxId
    ? readMaybe(cursor, "Snapshot.depositTxId", (child) =>
        decodeTxId(child, "Snapshot.depositTxId"),
      )
    : null;
  const utxoToDecommit = readMaybe(cursor, "Snapshot.utxoToDecommit", (child) =>
    decodeSnapshotUTxO(child, "Snapshot.utxoToDecommit"),
  );
  const { accumulator, appliedAccumulator } = buildSnapshotAccumulators(
    utxo,
    utxoToCommit,
    utxoToDecommit,
  );
  return {
    headId,
    version,
    number,
    confirmed,
    utxo,
    utxoToCommit,
    depositTxId,
    utxoToDecommit,
    accumulator,
    appliedAccumulator,
  };
}

/** Decode a standalone flat `Snapshot` value and reject trailing tokens. */
export function decodeSnapshotBytes(bytes: Uint8Array): Snapshot {
  return decodeSingleFromBytes(bytes, "Snapshot", decodeSnapshot);
}

/** Encode `serialize' @[Snapshot]` (the `Snapshot.cbor` golden layout). */
export function encodeSnapshotList(samples: readonly Snapshot[]): Uint8Array {
  return encodeTokenList(samples.map(encodeSnapshot));
}

/** Decode a `Snapshot.cbor` golden list. */
export function decodeSnapshotList(bytes: Uint8Array): Snapshot[] {
  return decodeTokenList(bytes, "Snapshot samples", decodeSnapshot);
}

// ---------------------------------------------------------------------------
// ConfirmedSnapshot (generic-tagged sum in Hydra.Tx.Snapshot)
// ---------------------------------------------------------------------------

export type ConfirmedSnapshot =
  | { readonly kind: "InitialSnapshot"; readonly headId: HeadId }
  | {
      readonly kind: "ConfirmedSnapshot";
      readonly snapshot: Snapshot;
      readonly signatures: MultiSignature;
    };

export function writeConfirmedSnapshot(w: CborWriter, value: ConfirmedSnapshot): void {
  switch (value.kind) {
    case "InitialSnapshot": {
      writeTag(w, "InitialSnapshot");
      writeHeadId(w, value.headId);
      return;
    }
    case "ConfirmedSnapshot": {
      writeTag(w, "ConfirmedSnapshot");
      writeSnapshot(w, value.snapshot);
      writeMultiSignature(w, value.signatures);
      return;
    }
    default: {
      const exhaustive: never = value;
      throw new WireTagError(`ConfirmedSnapshot: unknown kind ${String(exhaustive)}`);
    }
  }
}

export function encodeConfirmedSnapshot(value: ConfirmedSnapshot): Uint8Array {
  return encodeWith((w) => writeConfirmedSnapshot(w, value));
}

export function decodeConfirmedSnapshot(cursor: import("./encoding").TokenCursor): ConfirmedSnapshot {
  const tag = readTagText(cursor, "ConfirmedSnapshot");
  switch (tag) {
    case "InitialSnapshot": {
      const headId = decodeHeadId(cursor);
      return { kind: "InitialSnapshot", headId };
    }
    case "ConfirmedSnapshot": {
      const snap = decodeSnapshot(cursor);
      const signatures = decodeMultiSignature(cursor);
      return { kind: "ConfirmedSnapshot", snapshot: snap, signatures };
    }
    default:
      throw new WireTagError(`ConfirmedSnapshot: unknown constructor tag "${tag}"`);
  }
}

export function decodeConfirmedSnapshotBytes(bytes: Uint8Array): ConfirmedSnapshot {
  return decodeSingleFromBytes(bytes, "ConfirmedSnapshot", decodeConfirmedSnapshot);
}

export function encodeConfirmedSnapshotList(samples: readonly ConfirmedSnapshot[]): Uint8Array {
  return encodeTokenList(samples.map(encodeConfirmedSnapshot));
}

export function decodeConfirmedSnapshotList(bytes: Uint8Array): ConfirmedSnapshot[] {
  return decodeTokenList(bytes, "ConfirmedSnapshot samples", decodeConfirmedSnapshot);
}

// Keep helpers referenced for consumers/tests that want single-field encoders.
export const snapshotWireHelpers = {
  encodeHeadId,
  encodeSnapshotNumber,
  encodeSnapshotVersion,
  encodeTx,
  encodeTxId,
};
