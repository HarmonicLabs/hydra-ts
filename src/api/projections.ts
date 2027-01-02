/**
 * Slice 36 — Hydra API projections (Hydra.API.Projection + ServerOutput helpers).
 *
 * Ports the read-model projections used by the HTTP API at pin 3432926:
 *
 * - `Hydra.API.Projection`: generic `Projection stm event model` handle with
 *   `getLatest` / `update` (https://.../hydra-node/src/Hydra/API/Projection.hs);
 * - `Hydra.API.ServerOutput` helpers `getConfirmedSnapshot`, `getSeenSnapshot`,
 *   `getSnapshotUtxo`, `headStatus`, `headId`, `fanoutProgressMode`, `CommitInfo`
 *   and `getPendingDeposits` (GET /head, /snapshot, /snapshot/utxo,
 *   /snapshot/last-seen, /commits);
 * - the HTTP route payloads for those read-only endpoints, with upstream's
 *   status/body mapping (404 with an empty JSON text body when there is no
 *   confirmed snapshot / no snapshot UTxO).
 *
 * All functions are pure over `NodeState`/`HeadState`; no IO is started here.
 */
import { bytesToHex, hexToBytes } from "../crypto/hydraKeys.ts";
import {
  fanoutProgressMode,
  utxoUnion,
  type FanoutMode,
  type FanoutProgressMode,
} from "../headLogic/types.ts";
import {
  getSnapshot,
  headIdOf,
  pendingDeposits,
  type HeadState,
  type NodeState,
  type SeenSnapshot,
} from "../headLogic/state.ts";
import type { HeadId } from "../wire/headTypes.ts";
import type { ConfirmedSnapshot, SnapshotUTxO } from "../wire/snapshot.ts";
import {
  apiConfirmedSnapshotJson,
  apiHeadStateJson,
  apiSeenSnapshotJson,
  apiUtxoJson,
  encodeConfirmedSnapshotCbor,
  encodeHeadStateCbor,
  encodeSeenSnapshotCbor,
  encodeTextCbor,
  encodeTxIdListCbor,
  encodeUtxoCbor,
  type ApiJson,
} from "./encoding.ts";

// ---------------------------------------------------------------------------
// Generic Projection handle (Hydra.API.Projection)
// ---------------------------------------------------------------------------

/** Hydra.API.Projection.Projection: latest model + pure `(model, event) -> model`. */
export interface Projection<Model, Event> {
  readonly label: string;
  getLatest(): Model;
  update(event: Event): void;
}

/** `mkProjection lbl startingModel project` (mirrors the STM TVar in Haskell). */
export function mkProjection<Model, Event>(
  label: string,
  startingModel: Model,
  project: (model: Model, event: Event) => Model,
): Projection<Model, Event> {
  let model = startingModel;
  return {
    label,
    getLatest: () => model,
    update(event: Event): void {
      model = project(model, event);
    },
  };
}

/** Feed a sequence of events into a projection and return the latest model. */
export function applyProjectionEvents<Model, Event>(
  projection: Projection<Model, Event>,
  events: readonly Event[],
): Model {
  for (const event of events) projection.update(event);
  return projection.getLatest();
}

// ---------------------------------------------------------------------------
// HeadStatus / CommitInfo projections
// ---------------------------------------------------------------------------

/** api.yaml / ServerOutput.hs `HeadStatus`. */
export type HeadStatus = "Idle" | "Open" | "Closed" | "FanoutPossible" | "FanningOut";

/** `CommitInfo`: whether `/commit` can draft a deposit and for which head. */
export interface CannotCommitInfo {
  readonly kind: "CannotCommit";
}

export interface IncrementalCommitInfo {
  readonly kind: "IncrementalCommit";
  readonly headId: HeadId;
}

export type CommitInfo = CannotCommitInfo | IncrementalCommitInfo;

/** `HeadStatus` projection from HeadState (closed with ReadyToFanout -> FanoutPossible). */
export function headStatusOf(state: HeadState): HeadStatus {
  switch (state.kind) {
    case "Idle":
    case "Finalized":
      return "Idle";
    case "Open":
      return "Open";
    case "Closed":
      return state.state.readyToFanoutSent ? "FanoutPossible" : "Closed";
    case "FanoutProgress":
      return "FanningOut";
    default: {
      const exhaustive: never = state;
      return exhaustive;
    }
  }
}

/** `HeadStatus` from a NodeState. */
export function nodeHeadStatus(node: NodeState): HeadStatus {
  return headStatusOf(node.headState);
}

/** `headId` projection: Idle -> none, Finalized -> none (upstream getHeadId Nothing; new head may start). */
export function headIdProjection(state: HeadState): HeadId | null {
  return state.kind === "Finalized" ? null : headIdOf(state);
}

/** Re-exported `fanoutProgressMode` projection (Hydra.API.ServerOutput). */
export function fanoutProgressModeOf(mode: FanoutMode): FanoutProgressMode {
  return fanoutProgressMode(mode);
}

// ---------------------------------------------------------------------------
// Snapshot helpers (Hydra.API.ServerOutput)
// ---------------------------------------------------------------------------

/**
 * `getConfirmedSnapshot`: Open/Closed/FanoutProgress carry a confirmed snapshot;
 * Idle/Finalized do not (`Nothing` -> HTTP 404 on `/snapshot`).
 */
export function getConfirmedSnapshot(headState: HeadState): ConfirmedSnapshot | null {
  switch (headState.kind) {
    case "Open":
      return headState.state.coordinatedHeadState.confirmedSnapshot;
    case "Closed":
      return headState.state.confirmedSnapshot;
    case "FanoutProgress":
      return headState.state.confirmedSnapshot;
    case "Idle":
    case "Finalized":
      return null;
    default: {
      const exhaustive: never = headState;
      return exhaustive;
    }
  }
}

/**
 * `getSeenSnapshot`:
 *  - Idle / Finalized -> NoSeenSnapshot;
 *  - Open -> coordinatedHeadState.seenSnapshot;
 *  - Closed / FanoutProgress -> LastSeenSnapshot (number of confirmed snapshot).
 */
export function getSeenSnapshot(headState: HeadState): SeenSnapshot {
  switch (headState.kind) {
    case "Idle":
    case "Finalized":
      return { kind: "NoSeenSnapshot" };
    case "Open":
      return headState.state.coordinatedHeadState.seenSnapshot;
    case "Closed": {
      return { kind: "LastSeenSnapshot", lastSeen: getSnapshot(headState.state.confirmedSnapshot).number };
    }
    case "FanoutProgress": {
      return { kind: "LastSeenSnapshot", lastSeen: getSnapshot(headState.state.confirmedSnapshot).number };
    }
    default: {
      const exhaustive: never = headState;
      return exhaustive;
    }
  }
}

/**
 * `getSnapshotUtxo`: latest confirmed UTxO.
 *  - Idle / Finalized -> null (HTTP 404 on `/snapshot/utxo`);
 *  - Open / Closed / FanoutProgress -> `utxo snapshot <> utxoToCommit snapshot`
 *    (Haskell Map union, sorted by TxIn; empty for an InitialSnapshot).
 */
export function getSnapshotUtxo(headState: HeadState): SnapshotUTxO | null {
  switch (headState.kind) {
    case "Idle":
    case "Finalized":
      return null;
    case "Open": {
      const snap = getSnapshot(headState.state.coordinatedHeadState.confirmedSnapshot);
      return utxoUnion(snap.utxo, snap.utxoToCommit ?? []);
    }
    case "Closed": {
      const snap = getSnapshot(headState.state.confirmedSnapshot);
      return utxoUnion(snap.utxo, snap.utxoToCommit ?? []);
    }
    case "FanoutProgress": {
      const snap = getSnapshot(headState.state.confirmedSnapshot);
      return utxoUnion(snap.utxo, snap.utxoToCommit ?? []);
    }
    default: {
      const exhaustive: never = headState;
      return exhaustive;
    }
  }
}

// ---------------------------------------------------------------------------
// Commit info / pending (recoverable) deposit projections
// ---------------------------------------------------------------------------

/**
 * `CommitInfo` projection: only an Open head with a confirmed snapshot can
 * draft a deposit; Idle/Closed/FanoutProgress/Finalized -> CannotCommit.
 */
export function commitInfoOf(node: NodeState): CommitInfo {
  const headState = node.headState;
  if (headState.kind === "Open" && getConfirmedSnapshot(headState) !== null) {
    return { kind: "IncrementalCommit", headId: headState.state.headId };
  }
  return { kind: "CannotCommit" };
}

function sortIdsByHex(ids: readonly Uint8Array[]): Uint8Array[] {
  return [...ids].sort((a, b) => {
    const ah = bytesToHex(a);
    const bh = bytesToHex(b);
    return ah < bh ? -1 : ah > bh ? 1 : 0;
  });
}

function normalizeTxId(value: Uint8Array | string, label: string): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.length !== 32) {
      throw new Error(`${label}: expected 32-byte TxId, got ${value.length}`);
    }
    return new Uint8Array(value);
  }
  const clean = value.trim().replace(/^0x/, "");
  if (clean.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error(`${label}: expected 64 hex TxId, got ${value}`);
  }
  return hexToBytes(clean, label);
}

/**
 * Pending deposit ids (recoverable commits). Served from NodeState's tracked
 * deposits (unconsumed): a deposit stays recoverable via `/commits` after its
 * head closes or a new head starts (changelog: deposit/recover scoped, but
 * recovery remains available in Idle/Closed).
 */
export function pendingDepositIds(node: NodeState): Uint8Array[] {
  const ids: Uint8Array[] = [];
  for (const key of pendingDeposits(node).keys()) {
    ids.push(hexToBytes(key, "deposits"));
  }
  return sortIdsByHex(ids);
}

/** Alias for the recoverable-commit ids projected by `/commits`. */
export function recoverableCommitIds(node: NodeState): Uint8Array[] {
  return pendingDepositIds(node);
}

/** Normalise a `getPendingDeposits` override (raw bytes / hex strings), sorted by hex TxId. */
export function normalizePendingDepositIds(
  values: readonly (Uint8Array | string)[],
): Uint8Array[] {
  return sortIdsByHex(values.map((value, i) => normalizeTxId(value, `pendingDeposits[${i}]`)));
}

/** JSON hex array form of the pending deposit ids. */
export function pendingDepositJson(
  node: NodeState,
  override?: readonly (Uint8Array | string)[],
): string[] {
  const ids =
    override === undefined ? pendingDepositIds(node) : normalizePendingDepositIds(override);
  return ids.map((id) => bytesToHex(id));
}

// ---------------------------------------------------------------------------
// HTTP projection payloads (GET /head, /snapshot, /snapshot/utxo, ...)
// ---------------------------------------------------------------------------

/** Body + encoded form returned by a read-only API projection route. */
export interface ApiProjectionPayload {
  readonly status: 200 | 404;
  readonly json: ApiJson;
  readonly cbor: Uint8Array;
}

/** Haskell `notFound`: status 404 with empty text body in the negotiated encoding. */
export function notFoundProjection(): ApiProjectionPayload {
  return { status: 404, json: "", cbor: encodeTextCbor("") };
}

/** GET /head: the HeadState JSON/CBOR description (always 200). */
export function projectHead(node: NodeState): ApiProjectionPayload {
  const headState = node.headState;
  return {
    status: 200,
    json: apiHeadStateJson(headState),
    cbor: encodeHeadStateCbor(headState),
  };
}

/** GET /snapshot: confirmed snapshot JSON/CBOR, or 404 when nothing was confirmed. */
export function projectSnapshot(node: NodeState): ApiProjectionPayload {
  const confirmed = getConfirmedSnapshot(node.headState);
  if (confirmed === null) return notFoundProjection();
  return {
    status: 200,
    json: apiConfirmedSnapshotJson(confirmed),
    cbor: encodeConfirmedSnapshotCbor(confirmed),
  };
}

/** GET /snapshot/utxo: latest confirmed UTxO JSON/CBOR, or 404 for Idle/Finalized. */
export function projectSnapshotUtxo(node: NodeState): ApiProjectionPayload {
  const utxo = getSnapshotUtxo(node.headState);
  if (utxo === null) return notFoundProjection();
  return {
    status: 200,
    json: apiUtxoJson(utxo),
    cbor: encodeUtxoCbor(utxo),
  };
}

/** GET /snapshot/last-seen: SeenSnapshot JSON/CBOR (always 200). */
export function projectSeenSnapshot(node: NodeState): ApiProjectionPayload {
  const seen = getSeenSnapshot(node.headState);
  return {
    status: 200,
    json: apiSeenSnapshotJson(seen),
    cbor: encodeSeenSnapshotCbor(seen),
  };
}

/** GET /commits: pending deposit TxIds as a JSON hex array / CBOR TxId list. */
export function projectCommits(
  node: NodeState,
  override?: readonly (Uint8Array | string)[],
): ApiProjectionPayload {
  const ids =
    override === undefined ? pendingDepositIds(node) : normalizePendingDepositIds(override);
  return {
    status: 200,
    json: ids.map((id) => bytesToHex(id)),
    cbor: encodeTxIdListCbor(ids),
  };
}
