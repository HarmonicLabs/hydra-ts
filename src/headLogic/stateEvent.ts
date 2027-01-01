/**
 * StateChanged / StateEvent codecs (Hydra.HeadLogic.Outcome + StateEvent).
 *
 * Persisted event format: `StateEvent { eventId, stateChanged, time }` encoded
 * as the generic-tagged record `"StateEvent" <uint eventId> <StateChanged> <UTCTime>`.
 * EventId is a plain Word64 (no constructor tag) in the golden vectors.
 */
import {
  type HeadParameters,
  decodeContestationPeriod,
  decodeHeadId,
  decodeHeadParameters,
  decodeMultiSignature,
  decodeParty,
  decodeSignature,
  decodeSnapshotNumber,
  decodeSnapshotVersion,
  decodeTx,
  writeContestationPeriod,
  writeHeadId,
  writeHeadParameters,
  writeMultiSignature,
  writeParty,
  writeSignature,
  writeSnapshotNumber,
  writeSnapshotVersion,
  writeTx,
  writeTxId,
} from "../wire/headTypes.ts";
import { writeSnapshot, decodeSnapshot, writeSnapshotUTxO } from "../wire/snapshot.ts";
import { CborWriter, WireTagError, encodeWith, writeMaybe, writeTag } from "../wire/encoding.ts";
import {
  FlatTokenReader,
  decodeChainPoint,
  decodeChainSlot,
  decodeChainStateAt,
  decodeDecommitInvalidReason,
  decodeDeposit,
  decodeHost,
  decodeNodeState,
  decodeOnChainId,
  decodeStallReason,
  decodeUtcTime,
  decodeValidationError,
  encodeFlatList,
  readListFlat,
  readMaybeFlat,
  readSeqTx,
  writeChainPoint,
  writeChainSlot,
  writeChainStateAt,
  writeDecommitInvalidReason,
  writeDeposit,
  writeHost,
  writeNodeState,
  writeOnChainId,
  writeSeqTx,
  writeStallReason,
  writeUtcTime,
  writeValidationError,
} from "./state.ts";
import * as stateModule from "./state.ts";
import type { Party } from "../crypto/hydraKeys.ts";
import type {
  FanoutMode,
  Host,
  OnChainId,
  ProtocolVersion,
  StateChanged,
  UtcTime,
} from "./types.ts";
import type { NodeState } from "./state.ts";

// Re-export aggregate helpers from state.ts so callers can import the whole
// HeadLogic state model through the stateEvent entry point as well.
export {
  aggregateNodeState,
  aggregateNodeStateEvents,
  getSnapshot,
  initNodeState,
  initialChainPointTime,
  pendingDeposits,
  trackedFromPending,
  depositsForHead,
  depositsForHeadWithoutFinalizedCommit,
  pruneConsumedDeposits,
  recordDeposit,
  consumeDeposit,
  rollbackDeposits,
  headIdOf,
} from "./state.ts";

/** `EventId` is a plain Word64 in StateEvent CBOR; model uses bigint. */
export type EventId = bigint;

export interface StateEventValue {
  readonly eventId: bigint;
  readonly stateChanged: StateChanged;
  readonly time: UtcTime;
}

/** `mkCheckpoint nodeState eventId time` (Hydra.HeadLogic.StateEvent). */
export function mkCheckpoint(nodeState: NodeState, eventId: bigint, time: UtcTime): StateEventValue {
  return {
    eventId,
    stateChanged: { kind: "Checkpoint", state: nodeState },
    time,
  };
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function writePartyList(w: CborWriter, parties: readonly Party[]): void {
  w.beginIndefArray();
  for (const party of parties) writeParty(w, party);
  w.endIndefArray();
}

function readPartyList(reader: FlatTokenReader, context: string): Party[] {
  return readListFlat(reader, context, (r) => decodeParty(r));
}

function writeTxIdList(w: CborWriter, ids: readonly Uint8Array[]): void {
  w.beginIndefArray();
  for (const id of ids) writeTxId(w, id);
  w.endIndefArray();
}

function readTxIdList(reader: FlatTokenReader, context: string): Uint8Array[] {
  return readListFlat(reader, context, (r) => r.readBytes(`${context}[]`, 32));
}

function writeOnChainIdList(w: CborWriter, ids: readonly OnChainId[]): void {
  w.beginIndefArray();
  for (const id of ids) writeOnChainId(w, id);
  w.endIndefArray();
}

function readOnChainIdList(reader: FlatTokenReader, context: string): OnChainId[] {
  return readListFlat(reader, context, (r) => decodeOnChainId(r, `${context}[]`));
}

function writeProtocolVersion(w: CborWriter, version: ProtocolVersion): void {
  writeTag(w, "ProtocolVersion");
  w.uint(version, "ProtocolVersion");
}

function decodeProtocolVersion(reader: FlatTokenReader, context: string): ProtocolVersion {
  const tag = reader.readText(context);
  if (tag !== "ProtocolVersion") {
    throw new WireTagError(`${context}: expected tag "ProtocolVersion", got "${tag}"`);
  }
  return reader.readUInt(`${context}.version`);
}

function writeFanoutMode(w: CborWriter, mode: FanoutMode): void {
  switch (mode.kind) {
    case "AutoDrain":
      writeTag(w, "AutoDrain");
      return;
    case "DistributingSelection":
      writeTag(w, "DistributingSelection");
      writeSnapshotUTxO(w, mode.selection);
      return;
    case "AwaitingSelection":
      writeTag(w, "AwaitingSelection");
      return;
  }
}

function readFanoutMode(reader: FlatTokenReader, context: string): FanoutMode {
  const tag = reader.readText(context);
  switch (tag) {
    case "AutoDrain":
      return { kind: "AutoDrain" };
    case "DistributingSelection":
      return { kind: "DistributingSelection", selection: stateModule.readUtxo(reader, `${context}.selection`) };
    case "AwaitingSelection":
      return { kind: "AwaitingSelection" };
    default:
      throw new WireTagError(`${context}: unknown FanoutMode tag "${tag}"`);
  }
}

// ---------------------------------------------------------------------------
// StateChanged codec
// ---------------------------------------------------------------------------

export function writeStateChanged(w: CborWriter, event: StateChanged): void {
  switch (event.kind) {
    case "NetworkConnected":
      writeTag(w, "NetworkConnected");
      return;
    case "NetworkDisconnected":
      writeTag(w, "NetworkDisconnected");
      return;
    case "PeerConnected":
      writeTag(w, "PeerConnected");
      writeHost(w, event.peer);
      return;
    case "PeerDisconnected":
      writeTag(w, "PeerDisconnected");
      writeHost(w, event.peer);
      return;
    case "NetworkVersionMismatch":
      writeTag(w, "NetworkVersionMismatch");
      writeProtocolVersion(w, event.ourVersion);
      writeMaybe(w, event.theirVersion, writeProtocolVersion);
      return;
    case "NetworkClusterIDMismatch":
      writeTag(w, "NetworkClusterIDMismatch");
      w.text(event.clusterPeers);
      w.text(event.misconfiguredPeers);
      return;
    case "NetworkBroadcastStalled":
      writeTag(w, "NetworkBroadcastStalled");
      w.uint(event.pendingBroadcasts, "NetworkBroadcastStalled.pendingBroadcasts");
      writeStallReason(w, event.stallReason);
      return;
    case "NetworkBroadcastResumed":
      writeTag(w, "NetworkBroadcastResumed");
      return;
    case "HeadOpened":
      writeTag(w, "HeadOpened");
      writeHeadParameters(w, event.parameters);
      writeChainStateAt(w, event.chainState);
      writeHeadId(w, event.headId);
      stateModule.writeHeadSeed(w, event.headSeed);
      writePartyList(w, event.parties);
      return;
    case "TransactionReceived":
      writeTag(w, "TransactionReceived");
      writeTx(w, event.tx);
      return;
    case "TransactionAppliedToLocalUTxO":
      writeTag(w, "TransactionAppliedToLocalUTxO");
      writeHeadId(w, event.headId);
      writeTx(w, event.tx);
      return;
    case "SnapshotTransactionsRequested":
      writeTag(w, "SnapshotTransactionsRequested");
      writeSnapshotNumber(w, event.snapshotNumber);
      writeTxIdList(w, event.transactionIds);
      return;
    case "SnapshotRequestDecided":
      writeTag(w, "SnapshotRequestDecided");
      writeSnapshotNumber(w, event.snapshotNumber);
      return;
    case "SnapshotRequested":
      writeTag(w, "SnapshotRequested");
      writeSnapshot(w, event.requestedSnapshot);
      writeSeqTx(w, event.newLocalTxs);
      writeMaybe(w, event.newCurrentDepositTxId, writeTxId);
      return;
    case "PartySignedSnapshot":
      writeTag(w, "PartySignedSnapshot");
      writeSnapshotNumber(w, event.snapshotNumber);
      writeParty(w, event.party);
      writeSignature(w, event.signature);
      return;
    case "SnapshotConfirmed":
      writeTag(w, "SnapshotConfirmed");
      writeHeadId(w, event.headId);
      writeMaybe(w, event.snapshot, writeSnapshot);
      writeMultiSignature(w, event.signatures);
      return;
    case "DepositRecorded":
      writeTag(w, "DepositRecorded");
      writeChainStateAt(w, event.chainState);
      writeHeadId(w, event.headId);
      writeTxId(w, event.depositTxId);
      writeSnapshotUTxO(w, event.deposited);
      writeUtcTime(w, event.created);
      writeUtcTime(w, event.deadline);
      return;
    case "DepositActivated":
      writeTag(w, "DepositActivated");
      writeTxId(w, event.depositTxId);
      writeUtcTime(w, event.chainTime);
      writeDeposit(w, event.deposit);
      return;
    case "DepositExpired":
      writeTag(w, "DepositExpired");
      writeTxId(w, event.depositTxId);
      writeUtcTime(w, event.chainTime);
      writeDeposit(w, event.deposit);
      return;
    case "DepositRecovered":
      writeTag(w, "DepositRecovered");
      writeChainStateAt(w, event.chainState);
      writeHeadId(w, event.headId);
      writeTxId(w, event.depositTxId);
      writeSnapshotUTxO(w, event.recovered);
      return;
    case "CommitApproved":
      writeTag(w, "CommitApproved");
      writeHeadId(w, event.headId);
      writeSnapshotUTxO(w, event.utxoToCommit);
      return;
    case "CommitFinalized":
      writeTag(w, "CommitFinalized");
      writeChainStateAt(w, event.chainState);
      writeHeadId(w, event.headId);
      writeSnapshotVersion(w, event.newVersion);
      writeTxId(w, event.depositTxId);
      return;
    case "DecommitRecorded":
      writeTag(w, "DecommitRecorded");
      writeHeadId(w, event.headId);
      writeTx(w, event.decommitTx);
      return;
    case "DecommitApproved":
      writeTag(w, "DecommitApproved");
      writeHeadId(w, event.headId);
      writeTxId(w, event.decommitTxId);
      writeSnapshotUTxO(w, event.utxoToDecommit);
      return;
    case "DecommitInvalid":
      writeTag(w, "DecommitInvalid");
      writeHeadId(w, event.headId);
      writeTx(w, event.decommitTx);
      writeDecommitInvalidReason(w, event.decommitInvalidReason);
      return;
    case "DecommitFinalized":
      writeTag(w, "DecommitFinalized");
      writeChainStateAt(w, event.chainState);
      writeHeadId(w, event.headId);
      writeSnapshotUTxO(w, event.distributedUTxO);
      writeSnapshotVersion(w, event.newVersion);
      return;
    case "HeadClosed":
      writeTag(w, "HeadClosed");
      writeHeadId(w, event.headId);
      writeSnapshotNumber(w, event.snapshotNumber);
      writeChainStateAt(w, event.chainState);
      writeUtcTime(w, event.contestationDeadline);
      return;
    case "HeadContested":
      writeTag(w, "HeadContested");
      writeHeadId(w, event.headId);
      writeChainStateAt(w, event.chainState);
      writeUtcTime(w, event.contestationDeadline);
      writeSnapshotNumber(w, event.snapshotNumber);
      return;
    case "HeadIsReadyToFanout":
      writeTag(w, "HeadIsReadyToFanout");
      writeHeadId(w, event.headId);
      return;
    case "HeadFanoutInitiated":
      writeTag(w, "HeadFanoutInitiated");
      writeHeadId(w, event.headId);
      writeSnapshotUTxO(w, event.remainingOutputs);
      return;
    case "HeadPartialFanoutSelected":
      writeTag(w, "HeadPartialFanoutSelected");
      writeHeadId(w, event.headId);
      writeSnapshotUTxO(w, event.remainingOutputs);
      writeSnapshotUTxO(w, event.selection);
      return;
    case "HeadFanoutReverted":
      writeTag(w, "HeadFanoutReverted");
      writeHeadId(w, event.headId);
      return;
    case "HeadFannedOut":
      writeTag(w, "HeadFannedOut");
      writeHeadId(w, event.headId);
      writeSnapshotUTxO(w, event.finalizedOutputs);
      writeChainStateAt(w, event.chainState);
      return;
    case "HeadPartialFannedOut":
      writeTag(w, "HeadPartialFannedOut");
      writeHeadId(w, event.headId);
      writeSnapshotUTxO(w, event.distributedOutputs);
      writeSnapshotUTxO(w, event.remainingOutputs);
      writeChainStateAt(w, event.chainState);
      writeFanoutMode(w, event.mode);
      return;
    case "ChainRolledBack":
      writeTag(w, "ChainRolledBack");
      writeChainStateAt(w, event.chainState);
      return;
    case "TickObserved":
      writeTag(w, "TickObserved");
      writeChainPoint(w, event.chainPoint);
      writeUtcTime(w, event.chainTime);
      return;
    case "IgnoredHeadInitializing":
      writeTag(w, "IgnoredHeadInitializing");
      writeHeadId(w, event.headId);
      writeContestationPeriod(w, event.contestationPeriod);
      writePartyList(w, event.parties);
      writeOnChainIdList(w, event.participants);
      return;
    case "TxInvalid":
      writeTag(w, "TxInvalid");
      writeHeadId(w, event.headId);
      writeSnapshotUTxO(w, event.utxo);
      writeTx(w, event.transaction);
      writeValidationError(w, event.validationError);
      return;
    case "LocalStateCleared":
      writeTag(w, "LocalStateCleared");
      writeHeadId(w, event.headId);
      writeSnapshotNumber(w, event.snapshotNumber);
      return;
    case "Checkpoint":
      writeTag(w, "Checkpoint");
      writeNodeState(w, event.state);
      return;
    case "NodeUnsynced":
      writeTag(w, "NodeUnsynced");
      writeChainSlot(w, event.chainSlot);
      writeUtcTime(w, event.chainTime);
      w.int(event.drift);
      return;
    case "NodeSynced":
      writeTag(w, "NodeSynced");
      writeChainSlot(w, event.chainSlot);
      writeUtcTime(w, event.chainTime);
      w.int(event.drift);
      return;
    default: {
      const exhaustive: never = event;
      throw new WireTagError(`StateChanged: unknown kind ${String(exhaustive)}`);
    }
  }
}

export function decodeStateChanged(reader: FlatTokenReader, context: string): StateChanged {
  const tag = reader.readText(context);
  switch (tag) {
    case "NetworkConnected":
      return { kind: "NetworkConnected" };
    case "NetworkDisconnected":
      return { kind: "NetworkDisconnected" };
    case "PeerConnected":
      return { kind: "PeerConnected", peer: decodeHost(reader, `${context}.peer`) };
    case "PeerDisconnected":
      return { kind: "PeerDisconnected", peer: decodeHost(reader, `${context}.peer`) };
    case "NetworkVersionMismatch": {
      const ourVersion = decodeProtocolVersion(reader, `${context}.ourVersion`);
      const theirVersion = readMaybeFlat(reader, `${context}.theirVersion`, (r) =>
        decodeProtocolVersion(r, `${context}.theirVersion`),
      );
      return { kind: "NetworkVersionMismatch", ourVersion, theirVersion };
    }
    case "NetworkClusterIDMismatch":
      return {
        kind: "NetworkClusterIDMismatch",
        clusterPeers: reader.readText(`${context}.clusterPeers`),
        misconfiguredPeers: reader.readText(`${context}.misconfiguredPeers`),
      };
    case "NetworkBroadcastStalled":
      return {
        kind: "NetworkBroadcastStalled",
        pendingBroadcasts: reader.readUInt(`${context}.pendingBroadcasts`),
        stallReason: decodeStallReason(reader, `${context}.stallReason`),
      };
    case "NetworkBroadcastResumed":
      return { kind: "NetworkBroadcastResumed" };
    case "HeadOpened":
      return {
        kind: "HeadOpened",
        parameters: decodeHeadParameters(reader),
        chainState: decodeChainStateAt(reader, `${context}.chainState`),
        headId: decodeHeadId(reader),
        headSeed: stateModule.decodeHeadSeed(reader, `${context}.headSeed`),
        parties: readPartyList(reader, `${context}.parties`),
      };
    case "TransactionReceived":
      return { kind: "TransactionReceived", tx: decodeTx(reader, `${context}.tx`) };
    case "TransactionAppliedToLocalUTxO":
      return {
        kind: "TransactionAppliedToLocalUTxO",
        headId: decodeHeadId(reader),
        tx: decodeTx(reader, `${context}.tx`),
      };
    case "SnapshotTransactionsRequested":
      return {
        kind: "SnapshotTransactionsRequested",
        snapshotNumber: decodeSnapshotNumber(reader),
        transactionIds: readTxIdList(reader, `${context}.transactionIds`),
      };
    case "SnapshotRequestDecided":
      return { kind: "SnapshotRequestDecided", snapshotNumber: decodeSnapshotNumber(reader) };
    case "SnapshotRequested":
      return {
        kind: "SnapshotRequested",
        requestedSnapshot: decodeSnapshot(reader),
        newLocalTxs: readSeqTx(reader, `${context}.newLocalTxs`),
        newCurrentDepositTxId: readMaybeFlat(reader, `${context}.newCurrentDepositTxId`, (r) =>
          r.readBytes(`${context}.newCurrentDepositTxId`, 32),
        ),
      };
    case "PartySignedSnapshot":
      return {
        kind: "PartySignedSnapshot",
        snapshotNumber: decodeSnapshotNumber(reader),
        party: decodeParty(reader),
        signature: decodeSignature(reader),
      };
    case "SnapshotConfirmed": {
      const headId = decodeHeadId(reader);
      const snapshot = readMaybeFlat(reader, `${context}.snapshot`, (r) => decodeSnapshot(r));
      const signatures = decodeMultiSignature(reader);
      return { kind: "SnapshotConfirmed", headId, snapshot, signatures };
    }
    case "DepositRecorded":
      return {
        kind: "DepositRecorded",
        chainState: decodeChainStateAt(reader, `${context}.chainState`),
        headId: decodeHeadId(reader),
        depositTxId: reader.readBytes(`${context}.depositTxId`, 32),
        deposited: stateModule.readUtxo(reader, `${context}.deposited`),
        created: decodeUtcTime(reader, `${context}.created`),
        deadline: decodeUtcTime(reader, `${context}.deadline`),
      };
    case "DepositActivated":
      return {
        kind: "DepositActivated",
        depositTxId: reader.readBytes(`${context}.depositTxId`, 32),
        chainTime: decodeUtcTime(reader, `${context}.chainTime`),
        deposit: decodeDeposit(reader, `${context}.deposit`),
      };
    case "DepositExpired":
      return {
        kind: "DepositExpired",
        depositTxId: reader.readBytes(`${context}.depositTxId`, 32),
        chainTime: decodeUtcTime(reader, `${context}.chainTime`),
        deposit: decodeDeposit(reader, `${context}.deposit`),
      };
    case "DepositRecovered":
      return {
        kind: "DepositRecovered",
        chainState: decodeChainStateAt(reader, `${context}.chainState`),
        headId: decodeHeadId(reader),
        depositTxId: reader.readBytes(`${context}.depositTxId`, 32),
        recovered: stateModule.readUtxo(reader, `${context}.recovered`),
      };
    case "CommitApproved":
      return {
        kind: "CommitApproved",
        headId: decodeHeadId(reader),
        utxoToCommit: stateModule.readUtxo(reader, `${context}.utxoToCommit`),
      };
    case "CommitFinalized":
      return {
        kind: "CommitFinalized",
        chainState: decodeChainStateAt(reader, `${context}.chainState`),
        headId: decodeHeadId(reader),
        newVersion: decodeSnapshotVersion(reader),
        depositTxId: reader.readBytes(`${context}.depositTxId`, 32),
      };
    case "DecommitRecorded":
      return {
        kind: "DecommitRecorded",
        headId: decodeHeadId(reader),
        decommitTx: decodeTx(reader, `${context}.decommitTx`),
      };
    case "DecommitApproved":
      return {
        kind: "DecommitApproved",
        headId: decodeHeadId(reader),
        decommitTxId: reader.readBytes(`${context}.decommitTxId`, 32),
        utxoToDecommit: stateModule.readUtxo(reader, `${context}.utxoToDecommit`),
      };
    case "DecommitInvalid":
      return {
        kind: "DecommitInvalid",
        headId: decodeHeadId(reader),
        decommitTx: decodeTx(reader, `${context}.decommitTx`),
        decommitInvalidReason: decodeDecommitInvalidReason(reader, `${context}.decommitInvalidReason`),
      };
    case "DecommitFinalized":
      return {
        kind: "DecommitFinalized",
        chainState: decodeChainStateAt(reader, `${context}.chainState`),
        headId: decodeHeadId(reader),
        distributedUTxO: stateModule.readUtxo(reader, `${context}.distributedUTxO`),
        newVersion: decodeSnapshotVersion(reader),
      };
    case "HeadClosed":
      return {
        kind: "HeadClosed",
        headId: decodeHeadId(reader),
        snapshotNumber: decodeSnapshotNumber(reader),
        chainState: decodeChainStateAt(reader, `${context}.chainState`),
        contestationDeadline: decodeUtcTime(reader, `${context}.contestationDeadline`),
      };
    case "HeadContested":
      return {
        kind: "HeadContested",
        headId: decodeHeadId(reader),
        chainState: decodeChainStateAt(reader, `${context}.chainState`),
        contestationDeadline: decodeUtcTime(reader, `${context}.contestationDeadline`),
        snapshotNumber: decodeSnapshotNumber(reader),
      };
    case "HeadIsReadyToFanout":
      return { kind: "HeadIsReadyToFanout", headId: decodeHeadId(reader) };
    case "HeadFanoutInitiated":
      return {
        kind: "HeadFanoutInitiated",
        headId: decodeHeadId(reader),
        remainingOutputs: stateModule.readUtxo(reader, `${context}.remainingOutputs`),
      };
    case "HeadPartialFanoutSelected":
      return {
        kind: "HeadPartialFanoutSelected",
        headId: decodeHeadId(reader),
        remainingOutputs: stateModule.readUtxo(reader, `${context}.remainingOutputs`),
        selection: stateModule.readUtxo(reader, `${context}.selection`),
      };
    case "HeadFanoutReverted":
      return { kind: "HeadFanoutReverted", headId: decodeHeadId(reader) };
    case "HeadFannedOut":
      return {
        kind: "HeadFannedOut",
        headId: decodeHeadId(reader),
        finalizedOutputs: stateModule.readUtxo(reader, `${context}.finalizedOutputs`),
        chainState: decodeChainStateAt(reader, `${context}.chainState`),
      };
    case "HeadPartialFannedOut":
      return {
        kind: "HeadPartialFannedOut",
        headId: decodeHeadId(reader),
        distributedOutputs: stateModule.readUtxo(reader, `${context}.distributedOutputs`),
        remainingOutputs: stateModule.readUtxo(reader, `${context}.remainingOutputs`),
        chainState: decodeChainStateAt(reader, `${context}.chainState`),
        mode: readFanoutMode(reader, `${context}.mode`),
      };
    case "ChainRolledBack":
      return { kind: "ChainRolledBack", chainState: decodeChainStateAt(reader, `${context}.chainState`) };
    case "TickObserved":
      return {
        kind: "TickObserved",
        chainPoint: decodeChainPoint(reader, `${context}.chainPoint`),
        chainTime: decodeUtcTime(reader, `${context}.chainTime`),
      };
    case "IgnoredHeadInitializing":
      return {
        kind: "IgnoredHeadInitializing",
        headId: decodeHeadId(reader),
        contestationPeriod: decodeContestationPeriod(reader),
        parties: readPartyList(reader, `${context}.parties`),
        participants: readOnChainIdList(reader, `${context}.participants`),
      };
    case "TxInvalid":
      return {
        kind: "TxInvalid",
        headId: decodeHeadId(reader),
        utxo: stateModule.readUtxo(reader, `${context}.utxo`),
        transaction: decodeTx(reader, `${context}.transaction`),
        validationError: decodeValidationError(reader, `${context}.validationError`),
      };
    case "LocalStateCleared":
      return {
        kind: "LocalStateCleared",
        headId: decodeHeadId(reader),
        snapshotNumber: decodeSnapshotNumber(reader),
      };
    case "Checkpoint":
      return { kind: "Checkpoint", state: decodeNodeState(reader, `${context}.state`) };
    case "NodeUnsynced":
      return {
        kind: "NodeUnsynced",
        chainSlot: decodeChainSlot(reader, `${context}.chainSlot`),
        chainTime: decodeUtcTime(reader, `${context}.chainTime`),
        drift: reader.readInt(`${context}.drift`),
      };
    case "NodeSynced":
      return {
        kind: "NodeSynced",
        chainSlot: decodeChainSlot(reader, `${context}.chainSlot`),
        chainTime: decodeUtcTime(reader, `${context}.chainTime`),
        drift: reader.readInt(`${context}.drift`),
      };
    default:
      throw new WireTagError(`${context}: unknown StateChanged tag "${tag}"`);
  }
}

// ---------------------------------------------------------------------------
// StateEvent codec
// ---------------------------------------------------------------------------

export function writeStateEvent(w: CborWriter, event: StateEventValue): void {
  writeTag(w, "StateEvent");
  w.uint(event.eventId, "StateEvent.eventId");
  writeStateChanged(w, event.stateChanged);
  writeUtcTime(w, event.time);
}

export function decodeStateEvent(reader: FlatTokenReader, context: string): StateEventValue {
  const tag = reader.readText(context);
  if (tag !== "StateEvent") {
    throw new WireTagError(`${context}: expected tag "StateEvent", got "${tag}"`);
  }
  const eventId = reader.readUInt(`${context}.eventId`);
  const stateChanged = decodeStateChanged(reader, `${context}.stateChanged`);
  const time = decodeUtcTime(reader, `${context}.time`);
  return { eventId, stateChanged, time };
}

export function encodeStateEvent(event: StateEventValue): Uint8Array {
  return encodeWith((w) => writeStateEvent(w, event));
}

export function decodeStateEventBytes(bytes: Uint8Array): StateEventValue {
  const reader = new FlatTokenReader(bytes);
  const value = decodeStateEvent(reader, "StateEvent");
  if (!reader.isEmpty()) {
    throw new WireTagError(`StateEvent: trailing ${reader.remaining} byte(s)`);
  }
  return value;
}

export function encodeStateEventList(samples: readonly StateEventValue[]): Uint8Array {
  return encodeFlatList(samples, (w, ev) => writeStateEvent(w, ev));
}

export function decodeStateEventList(bytes: Uint8Array): StateEventValue[] {
  const reader = new FlatTokenReader(bytes);
  const header = reader.readArrayHeader("StateEvent samples");
  if (!header.indefinite) {
    throw new WireTagError("StateEvent samples: expected indefinite-length array");
  }
  const out: StateEventValue[] = [];
  while (!reader.consumeBreak("StateEvent samples")) {
    out.push(decodeStateEvent(reader, "StateEvent samples[]"));
  }
  if (!reader.isEmpty()) {
    throw new WireTagError(`StateEvent samples: trailing ${reader.remaining} byte(s)`);
  }
  return out;
}

// ---------------------------------------------------------------------------
// JSON codecs for StateChanged / StateEvent
// ---------------------------------------------------------------------------

import {
  chainPointFromJson,
  chainPointToJson,
  chainStateAtFromJson,
  chainStateAtToJson,
  depositFromJson,
  depositToJson,
  fanoutModeFromJson,
  fanoutModeToJson,
  headParametersFromJson,
  headParametersToJson,
  headSeedFromJson,
  headSeedToJson,
  hostFromJson,
  hostToJson,
  multiSignatureFromJson,
  multiSignatureToJson,
  nodeStateFromJson,
  nodeStateToJson,
  onChainIdFromJson,
  onChainIdToJson,
  partyFromJson,
  partyToJson,
  signatureFromJson,
  signatureToJson,
  snapshotFromJson,
  snapshotToJson,
  txFromJson,
  txToJson,
  utxoFromJson,
  utxoToJson,
  validationErrorFromJson,
  validationErrorToJson,
  type JsonValue,
} from "./state.ts";
import { utcTimeFromIsoString, utcTimeToIsoString, HeadLogicShapeError } from "./types.ts";
import { validateHexBytes } from "./state.ts";

function obj(value: unknown, context: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new HeadLogicShapeError(`${context}: expected JSON object`);
  }
  return value as Record<string, unknown>;
}

function arr(value: unknown, context: string): readonly unknown[] {
  if (!Array.isArray(value)) throw new HeadLogicShapeError(`${context}: expected JSON array`);
  return value;
}

function fld(value: unknown, key: string, context: string): unknown {
  const o = obj(value, context);
  if (!(key in o)) throw new HeadLogicShapeError(`${context}: missing field "${key}"`);
  return o[key];
}

function opt(value: unknown, key: string, context: string): unknown {
  const o = obj(value, context);
  return key in o ? o[key] : undefined;
}

function str(value: unknown, context: string): string {
  if (typeof value !== "string") throw new HeadLogicShapeError(`${context}: expected JSON string`);
  return value;
}

function bigInt(value: unknown, context: string): bigint {
  if (typeof value === "number" && Number.isInteger(value)) return BigInt(value);
  if (typeof value === "bigint") return value;
  if (typeof value === "string") {
    try {
      return BigInt(value);
    } catch {
      throw new HeadLogicShapeError(`${context}: invalid integer string ${value}`);
    }
  }
  throw new HeadLogicShapeError(`${context}: expected JSON integer`);
}

function natural(value: unknown, context: string): bigint {
  const n = bigInt(value, context);
  if (n < 0n) throw new HeadLogicShapeError(`${context}: negative integer`);
  return n;
}

function numJson(value: bigint): number | string {
  if (value <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(value);
  return value.toString();
}

function hexBytes(value: unknown, context: string): Uint8Array {
  const hex = typeof value === "string" ? value : str(fld(value, "cborHex", context), `${context}.cborHex`);
  return validateHexBytes(hex, context);
}

function hexStr(bytes: Uint8Array): string {
  return bytesToHexLocal(bytes);
}

function bytesToHexLocal(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function decommitInvalidReasonToJson(reason: import("./types.ts").DecommitInvalidReason): JsonValue {
  const r = reason as import("./types.ts").DecommitInvalidReason;
  switch (r.kind) {
    case "DecommitTxInvalid":
      return {
        tag: "DecommitTxInvalid",
        localUTxO: utxoToJson(r.localUTxO),
        validationError: validationErrorToJson(r.validationError),
      };
    case "DecommitAlreadyInFlight":
      return { tag: "DecommitAlreadyInFlight", otherDecommitTxId: bytesToHexLocal(r.otherDecommitTxId) };
    case "DepositInFlight":
      return {
        tag: "DepositInFlight",
        depositTxId: bytesToHexLocal(r.depositTxId),
        commitUTxO: utxoToJson(r.commitUTxO),
      };
  }
}

function decommitInvalidReasonFromJson(value: unknown): import("./types.ts").DecommitInvalidReason {
  const o = obj(value, "DecommitInvalidReason");
  const tag = str(fld(o, "tag", "DecommitInvalidReason"), "DecommitInvalidReason.tag");
  switch (tag) {
    case "DecommitTxInvalid":
      return {
        kind: "DecommitTxInvalid",
        localUTxO: utxoFromJson(fld(o, "localUTxO", "DecommitInvalidReason"), "DecommitInvalidReason.localUTxO"),
        validationError: validationErrorFromJson(fld(o, "validationError", "DecommitInvalidReason")),
      };
    case "DecommitAlreadyInFlight":
      return {
        kind: "DecommitAlreadyInFlight",
        otherDecommitTxId: hexBytes(fld(o, "otherDecommitTxId", "DecommitInvalidReason"), "DecommitInvalidReason.otherDecommitTxId"),
      };
    case "DepositInFlight":
      return {
        kind: "DepositInFlight",
        depositTxId: hexBytes(fld(o, "depositTxId", "DecommitInvalidReason"), "DecommitInvalidReason.depositTxId"),
        commitUTxO: utxoFromJson(fld(o, "commitUTxO", "DecommitInvalidReason"), "DecommitInvalidReason.commitUTxO"),
      };
    default:
      throw new HeadLogicShapeError(`DecommitInvalidReason: unknown tag ${tag}`);
  }
}

function partyListToJson(ps: readonly Party[]): JsonValue {
  return ps.map((p) => partyToJson(p));
}

function partyListFromJson(value: unknown, context: string): Party[] {
  return arr(value, context).map((p, i) => partyFromJson(p));
}

function txIdListToJson(ids: readonly Uint8Array[]): JsonValue {
  return ids.map((id) => bytesToHexLocal(id));
}

function txIdListFromJson(value: unknown, context: string): Uint8Array[] {
  return arr(value, context).map((id, i) => hexBytes(id, `${context}[${i}]`));
}

function onChainIdListToJson(ids: readonly OnChainId[]): JsonValue {
  return ids.map((id) => onChainIdToJson(id));
}

function onChainIdListFromJson(value: unknown, context: string): OnChainId[] {
  return arr(value, context).map((id, i) => onChainIdFromJson(id));
}

export function stateChangedToJson(event: StateChanged): JsonValue {
  switch (event.kind) {
    case "NetworkConnected":
      return { tag: "NetworkConnected" };
    case "NetworkDisconnected":
      return { tag: "NetworkDisconnected" };
    case "PeerConnected":
      return { tag: "PeerConnected", peer: hostToJson(event.peer) };
    case "PeerDisconnected":
      return { tag: "PeerDisconnected", peer: hostToJson(event.peer) };
    case "NetworkVersionMismatch":
      return {
        tag: "NetworkVersionMismatch",
        ourVersion: numJson(event.ourVersion),
        theirVersion: event.theirVersion === null ? null : numJson(event.theirVersion),
      };
    case "NetworkClusterIDMismatch":
      return {
        tag: "NetworkClusterIDMismatch",
        clusterPeers: event.clusterPeers,
        misconfiguredPeers: event.misconfiguredPeers,
      };
    case "NetworkBroadcastStalled":
      return {
        tag: "NetworkBroadcastStalled",
        pendingBroadcasts: numJson(event.pendingBroadcasts),
        stallReason: event.stallReason,
      };
    case "NetworkBroadcastResumed":
      return { tag: "NetworkBroadcastResumed" };
    case "HeadOpened":
      return {
        tag: "HeadOpened",
        parameters: headParametersToJson(event.parameters),
        chainState: chainStateAtToJson(event.chainState),
        headId: event.headId.toHex(),
        headSeed: headSeedToJson(event.headSeed),
        parties: partyListToJson(event.parties),
      };
    case "TransactionReceived":
      return { tag: "TransactionReceived", tx: txToJson(event.tx) };
    case "TransactionAppliedToLocalUTxO":
      return { tag: "TransactionAppliedToLocalUTxO", headId: event.headId.toHex(), tx: txToJson(event.tx) };
    case "SnapshotTransactionsRequested":
      return {
        tag: "SnapshotTransactionsRequested",
        snapshotNumber: numJson(event.snapshotNumber),
        transactionIds: txIdListToJson(event.transactionIds),
      };
    case "SnapshotRequestDecided":
      return { tag: "SnapshotRequestDecided", snapshotNumber: numJson(event.snapshotNumber) };
    case "SnapshotRequested":
      return {
        tag: "SnapshotRequested",
        requestedSnapshot: snapshotToJson(event.requestedSnapshot),
        newLocalTxs: event.newLocalTxs.map(txToJson),
        newCurrentDepositTxId: event.newCurrentDepositTxId === null ? null : bytesToHexLocal(event.newCurrentDepositTxId),
      };
    case "PartySignedSnapshot":
      return {
        tag: "PartySignedSnapshot",
        snapshotNumber: numJson(event.snapshotNumber),
        party: partyToJson(event.party),
        signature: signatureToJson(event.signature),
      };
    case "SnapshotConfirmed":
      return {
        tag: "SnapshotConfirmed",
        headId: event.headId.toHex(),
        snapshot: event.snapshot === null ? null : snapshotToJson(event.snapshot),
        signatures: multiSignatureToJson(event.signatures),
      };
    case "DepositRecorded":
      return {
        tag: "DepositRecorded",
        chainState: chainStateAtToJson(event.chainState),
        headId: event.headId.toHex(),
        depositTxId: bytesToHexLocal(event.depositTxId),
        deposited: utxoToJson(event.deposited),
        created: utcTimeToIsoString(event.created),
        deadline: utcTimeToIsoString(event.deadline),
      };
    case "DepositActivated":
      return {
        tag: "DepositActivated",
        depositTxId: bytesToHexLocal(event.depositTxId),
        chainTime: utcTimeToIsoString(event.chainTime),
        deposit: depositToJson(event.deposit),
      };
    case "DepositExpired":
      return {
        tag: "DepositExpired",
        depositTxId: bytesToHexLocal(event.depositTxId),
        chainTime: utcTimeToIsoString(event.chainTime),
        deposit: depositToJson(event.deposit),
      };
    case "DepositRecovered":
      return {
        tag: "DepositRecovered",
        chainState: chainStateAtToJson(event.chainState),
        headId: event.headId.toHex(),
        depositTxId: bytesToHexLocal(event.depositTxId),
        recovered: utxoToJson(event.recovered),
      };
    case "CommitApproved":
      return { tag: "CommitApproved", headId: event.headId.toHex(), utxoToCommit: utxoToJson(event.utxoToCommit) };
    case "CommitFinalized":
      return {
        tag: "CommitFinalized",
        chainState: chainStateAtToJson(event.chainState),
        headId: event.headId.toHex(),
        newVersion: numJson(event.newVersion),
        depositTxId: bytesToHexLocal(event.depositTxId),
      };
    case "DecommitRecorded":
      return { tag: "DecommitRecorded", headId: event.headId.toHex(), decommitTx: txToJson(event.decommitTx) };
    case "DecommitApproved":
      return {
        tag: "DecommitApproved",
        headId: event.headId.toHex(),
        decommitTxId: bytesToHexLocal(event.decommitTxId),
        utxoToDecommit: utxoToJson(event.utxoToDecommit),
      };
    case "DecommitInvalid":
      return {
        tag: "DecommitInvalid",
        headId: event.headId.toHex(),
        decommitTx: txToJson(event.decommitTx),
        decommitInvalidReason: decommitInvalidReasonToJson(event.decommitInvalidReason),
      };
    case "DecommitFinalized":
      return {
        tag: "DecommitFinalized",
        chainState: chainStateAtToJson(event.chainState),
        headId: event.headId.toHex(),
        distributedUTxO: utxoToJson(event.distributedUTxO),
        newVersion: numJson(event.newVersion),
      };
    case "HeadClosed":
      return {
        tag: "HeadClosed",
        headId: event.headId.toHex(),
        snapshotNumber: numJson(event.snapshotNumber),
        chainState: chainStateAtToJson(event.chainState),
        contestationDeadline: utcTimeToIsoString(event.contestationDeadline),
      };
    case "HeadContested":
      return {
        tag: "HeadContested",
        headId: event.headId.toHex(),
        chainState: chainStateAtToJson(event.chainState),
        contestationDeadline: utcTimeToIsoString(event.contestationDeadline),
        snapshotNumber: numJson(event.snapshotNumber),
      };
    case "HeadIsReadyToFanout":
      return { tag: "HeadIsReadyToFanout", headId: event.headId.toHex() };
    case "HeadFanoutInitiated":
      return { tag: "HeadFanoutInitiated", headId: event.headId.toHex(), remainingOutputs: utxoToJson(event.remainingOutputs) };
    case "HeadPartialFanoutSelected":
      return {
        tag: "HeadPartialFanoutSelected",
        headId: event.headId.toHex(),
        remainingOutputs: utxoToJson(event.remainingOutputs),
        selection: utxoToJson(event.selection),
      };
    case "HeadFanoutReverted":
      return { tag: "HeadFanoutReverted", headId: event.headId.toHex() };
    case "HeadFannedOut":
      return {
        tag: "HeadFannedOut",
        headId: event.headId.toHex(),
        finalizedOutputs: utxoToJson(event.finalizedOutputs),
        chainState: chainStateAtToJson(event.chainState),
      };
    case "HeadPartialFannedOut":
      return {
        tag: "HeadPartialFannedOut",
        headId: event.headId.toHex(),
        distributedOutputs: utxoToJson(event.distributedOutputs),
        remainingOutputs: utxoToJson(event.remainingOutputs),
        chainState: chainStateAtToJson(event.chainState),
        mode: fanoutModeToJson(event.mode),
      };
    case "ChainRolledBack":
      return { tag: "ChainRolledBack", chainState: chainStateAtToJson(event.chainState) };
    case "TickObserved":
      return { tag: "TickObserved", chainPoint: chainPointToJson(event.chainPoint), chainTime: utcTimeToIsoString(event.chainTime) };
    case "IgnoredHeadInitializing":
      return {
        tag: "IgnoredHeadInitializing",
        headId: event.headId.toHex(),
        contestationPeriod: numJson(event.contestationPeriod),
        parties: partyListToJson(event.parties),
        participants: onChainIdListToJson(event.participants),
      };
    case "TxInvalid":
      return {
        tag: "TxInvalid",
        headId: event.headId.toHex(),
        utxo: utxoToJson(event.utxo),
        transaction: txToJson(event.transaction),
        validationError: validationErrorToJson(event.validationError),
      };
    case "LocalStateCleared":
      return { tag: "LocalStateCleared", headId: event.headId.toHex(), snapshotNumber: numJson(event.snapshotNumber) };
    case "Checkpoint":
      return { tag: "Checkpoint", state: nodeStateToJson(event.state) };
    case "NodeUnsynced":
      return {
        tag: "NodeUnsynced",
        chainSlot: numJson(event.chainSlot),
        chainTime: utcTimeToIsoString(event.chainTime),
        drift: numJson(event.drift),
      };
    case "NodeSynced":
      return {
        tag: "NodeSynced",
        chainSlot: numJson(event.chainSlot),
        chainTime: utcTimeToIsoString(event.chainTime),
        drift: numJson(event.drift),
      };
  }
}

export function stateChangedFromJson(value: unknown): StateChanged {
  const o = obj(value, "StateChanged");
  const tag = str(fld(o, "tag", "StateChanged"), "StateChanged.tag");
  const headId = (): import("../wire/headTypes.ts").HeadId => stateModule.headIdFromJson(fld(o, "headId", tag));
  switch (tag) {
    case "NetworkConnected":
      return { kind: "NetworkConnected" };
    case "NetworkDisconnected":
      return { kind: "NetworkDisconnected" };
    case "PeerConnected":
      return { kind: "PeerConnected", peer: hostFromJson(fld(o, "peer", tag)) };
    case "PeerDisconnected":
      return { kind: "PeerDisconnected", peer: hostFromJson(fld(o, "peer", tag)) };
    case "NetworkVersionMismatch": {
      const their = fld(o, "theirVersion", tag);
      return {
        kind: "NetworkVersionMismatch",
        ourVersion: bigInt(fld(o, "ourVersion", tag), `${tag}.ourVersion`),
        theirVersion: their === null || their === undefined ? null : bigInt(their, `${tag}.theirVersion`),
      };
    }
    case "NetworkClusterIDMismatch":
      return {
        kind: "NetworkClusterIDMismatch",
        clusterPeers: str(fld(o, "clusterPeers", tag), `${tag}.clusterPeers`),
        misconfiguredPeers: str(fld(o, "misconfiguredPeers", tag), `${tag}.misconfiguredPeers`),
      };
    case "NetworkBroadcastStalled": {
      const stall = str(fld(o, "stallReason", tag), `${tag}.stallReason`);
      if (stall !== "NoProgress" && stall !== "BacklogFull") {
        throw new HeadLogicShapeError(`${tag}.stallReason: invalid ${stall}`);
      }
      return {
        kind: "NetworkBroadcastStalled",
        pendingBroadcasts: natural(fld(o, "pendingBroadcasts", tag), `${tag}.pendingBroadcasts`),
        stallReason: stall,
      };
    }
    case "NetworkBroadcastResumed":
      return { kind: "NetworkBroadcastResumed" };
    case "HeadOpened":
      return {
        kind: "HeadOpened",
        parameters: headParametersFromJson(fld(o, "parameters", tag)),
        chainState: chainStateAtFromJson(fld(o, "chainState", tag)),
        headId: headId(),
        headSeed: stateModule.headSeedFromJson(fld(o, "headSeed", tag)),
        parties: partyListFromJson(fld(o, "parties", tag), `${tag}.parties`),
      };
    case "TransactionReceived":
      return { kind: "TransactionReceived", tx: txFromJson(fld(o, "tx", tag), `${tag}.tx`) };
    case "TransactionAppliedToLocalUTxO":
      return {
        kind: "TransactionAppliedToLocalUTxO",
        headId: headId(),
        tx: txFromJson(fld(o, "tx", tag), `${tag}.tx`),
      };
    case "SnapshotTransactionsRequested":
      return {
        kind: "SnapshotTransactionsRequested",
        snapshotNumber: natural(fld(o, "snapshotNumber", tag), `${tag}.snapshotNumber`),
        transactionIds: txIdListFromJson(fld(o, "transactionIds", tag), `${tag}.transactionIds`),
      };
    case "SnapshotRequestDecided":
      return { kind: "SnapshotRequestDecided", snapshotNumber: natural(fld(o, "snapshotNumber", tag), `${tag}.snapshotNumber`) };
    case "SnapshotRequested": {
      const dep = fld(o, "newCurrentDepositTxId", tag);
      return {
        kind: "SnapshotRequested",
        requestedSnapshot: snapshotFromJson(fld(o, "requestedSnapshot", tag)),
        newLocalTxs: arr(fld(o, "newLocalTxs", tag), `${tag}.newLocalTxs`).map((t, i) => txFromJson(t, `${tag}.newLocalTxs[${i}]`)),
        newCurrentDepositTxId: dep === null || dep === undefined ? null : hexBytes(dep, `${tag}.newCurrentDepositTxId`),
      };
    }
    case "PartySignedSnapshot":
      return {
        kind: "PartySignedSnapshot",
        snapshotNumber: natural(fld(o, "snapshotNumber", tag), `${tag}.snapshotNumber`),
        party: partyFromJson(fld(o, "party", tag)),
        signature: signatureFromJson(fld(o, "signature", tag), `${tag}.signature`),
      };
    case "SnapshotConfirmed": {
      const snap = fld(o, "snapshot", tag);
      return {
        kind: "SnapshotConfirmed",
        headId: headId(),
        snapshot: snap === null || snap === undefined ? null : snapshotFromJson(snap),
        signatures: multiSignatureFromJson(fld(o, "signatures", tag)),
      };
    }
    case "DepositRecorded":
      return {
        kind: "DepositRecorded",
        chainState: chainStateAtFromJson(fld(o, "chainState", tag)),
        headId: headId(),
        depositTxId: hexBytes(fld(o, "depositTxId", tag), `${tag}.depositTxId`),
        deposited: utxoFromJson(fld(o, "deposited", tag), `${tag}.deposited`),
        created: utcTimeFromIsoString(str(fld(o, "created", tag), `${tag}.created`)),
        deadline: utcTimeFromIsoString(str(fld(o, "deadline", tag), `${tag}.deadline`)),
      };
    case "DepositActivated":
      return {
        kind: "DepositActivated",
        depositTxId: hexBytes(fld(o, "depositTxId", tag), `${tag}.depositTxId`),
        chainTime: utcTimeFromIsoString(str(fld(o, "chainTime", tag), `${tag}.chainTime`)),
        deposit: depositFromJson(fld(o, "deposit", tag)),
      };
    case "DepositExpired":
      return {
        kind: "DepositExpired",
        depositTxId: hexBytes(fld(o, "depositTxId", tag), `${tag}.depositTxId`),
        chainTime: utcTimeFromIsoString(str(fld(o, "chainTime", tag), `${tag}.chainTime`)),
        deposit: depositFromJson(fld(o, "deposit", tag)),
      };
    case "DepositRecovered":
      return {
        kind: "DepositRecovered",
        chainState: chainStateAtFromJson(fld(o, "chainState", tag)),
        headId: headId(),
        depositTxId: hexBytes(fld(o, "depositTxId", tag), `${tag}.depositTxId`),
        recovered: utxoFromJson(fld(o, "recovered", tag), `${tag}.recovered`),
      };
    case "CommitApproved":
      return {
        kind: "CommitApproved",
        headId: headId(),
        utxoToCommit: utxoFromJson(fld(o, "utxoToCommit", tag), `${tag}.utxoToCommit`),
      };
    case "CommitFinalized":
      return {
        kind: "CommitFinalized",
        chainState: chainStateAtFromJson(fld(o, "chainState", tag)),
        headId: headId(),
        newVersion: natural(fld(o, "newVersion", tag), `${tag}.newVersion`),
        depositTxId: hexBytes(fld(o, "depositTxId", tag), `${tag}.depositTxId`),
      };
    case "DecommitRecorded":
      return {
        kind: "DecommitRecorded",
        headId: headId(),
        decommitTx: txFromJson(fld(o, "decommitTx", tag), `${tag}.decommitTx`),
      };
    case "DecommitApproved":
      return {
        kind: "DecommitApproved",
        headId: headId(),
        decommitTxId: hexBytes(fld(o, "decommitTxId", tag), `${tag}.decommitTxId`),
        utxoToDecommit: utxoFromJson(fld(o, "utxoToDecommit", tag), `${tag}.utxoToDecommit`),
      };
    case "DecommitInvalid":
      return {
        kind: "DecommitInvalid",
        headId: headId(),
        decommitTx: txFromJson(fld(o, "decommitTx", tag), `${tag}.decommitTx`),
        decommitInvalidReason: decommitInvalidReasonFromJson(fld(o, "decommitInvalidReason", tag)),
      };
    case "DecommitFinalized":
      return {
        kind: "DecommitFinalized",
        chainState: chainStateAtFromJson(fld(o, "chainState", tag)),
        headId: headId(),
        distributedUTxO: utxoFromJson(fld(o, "distributedUTxO", tag), `${tag}.distributedUTxO`),
        newVersion: natural(fld(o, "newVersion", tag), `${tag}.newVersion`),
      };
    case "HeadClosed":
      return {
        kind: "HeadClosed",
        headId: headId(),
        snapshotNumber: natural(fld(o, "snapshotNumber", tag), `${tag}.snapshotNumber`),
        chainState: chainStateAtFromJson(fld(o, "chainState", tag)),
        contestationDeadline: utcTimeFromIsoString(str(fld(o, "contestationDeadline", tag), `${tag}.contestationDeadline`)),
      };
    case "HeadContested":
      return {
        kind: "HeadContested",
        headId: headId(),
        chainState: chainStateAtFromJson(fld(o, "chainState", tag)),
        contestationDeadline: utcTimeFromIsoString(str(fld(o, "contestationDeadline", tag), `${tag}.contestationDeadline`)),
        snapshotNumber: natural(fld(o, "snapshotNumber", tag), `${tag}.snapshotNumber`),
      };
    case "HeadIsReadyToFanout":
      return { kind: "HeadIsReadyToFanout", headId: headId() };
    case "HeadFanoutInitiated":
      return {
        kind: "HeadFanoutInitiated",
        headId: headId(),
        remainingOutputs: utxoFromJson(fld(o, "remainingOutputs", tag), `${tag}.remainingOutputs`),
      };
    case "HeadPartialFanoutSelected":
      return {
        kind: "HeadPartialFanoutSelected",
        headId: headId(),
        remainingOutputs: utxoFromJson(fld(o, "remainingOutputs", tag), `${tag}.remainingOutputs`),
        selection: utxoFromJson(fld(o, "selection", tag), `${tag}.selection`),
      };
    case "HeadFanoutReverted":
      return { kind: "HeadFanoutReverted", headId: headId() };
    case "HeadFannedOut":
      return {
        kind: "HeadFannedOut",
        headId: headId(),
        finalizedOutputs: utxoFromJson(fld(o, "finalizedOutputs", tag), `${tag}.finalizedOutputs`),
        chainState: chainStateAtFromJson(fld(o, "chainState", tag)),
      };
    case "HeadPartialFannedOut": {
      const modeRaw = opt(o, "mode", tag);
      const mode = modeRaw === undefined || modeRaw === null ? { kind: "AwaitingSelection" as const } : fanoutModeFromJson(modeRaw);
      return {
        kind: "HeadPartialFannedOut",
        headId: headId(),
        distributedOutputs: utxoFromJson(fld(o, "distributedOutputs", tag), `${tag}.distributedOutputs`),
        remainingOutputs: utxoFromJson(fld(o, "remainingOutputs", tag), `${tag}.remainingOutputs`),
        chainState: chainStateAtFromJson(fld(o, "chainState", tag)),
        mode,
      };
    }
    case "ChainRolledBack":
      return { kind: "ChainRolledBack", chainState: chainStateAtFromJson(fld(o, "chainState", tag)) };
    case "TickObserved":
      return {
        kind: "TickObserved",
        chainPoint: chainPointFromJson(fld(o, "chainPoint", tag)),
        chainTime: utcTimeFromIsoString(str(fld(o, "chainTime", tag), `${tag}.chainTime`)),
      };
    case "IgnoredHeadInitializing":
      return {
        kind: "IgnoredHeadInitializing",
        headId: headId(),
        contestationPeriod: natural(fld(o, "contestationPeriod", tag), `${tag}.contestationPeriod`),
        parties: partyListFromJson(fld(o, "parties", tag), `${tag}.parties`),
        participants: onChainIdListFromJson(fld(o, "participants", tag), `${tag}.participants`),
      };
    case "TxInvalid":
      return {
        kind: "TxInvalid",
        headId: headId(),
        utxo: utxoFromJson(fld(o, "utxo", tag), `${tag}.utxo`),
        transaction: txFromJson(fld(o, "transaction", tag), `${tag}.transaction`),
        validationError: validationErrorFromJson(fld(o, "validationError", tag)),
      };
    case "LocalStateCleared":
      return {
        kind: "LocalStateCleared",
        headId: headId(),
        snapshotNumber: natural(fld(o, "snapshotNumber", tag), `${tag}.snapshotNumber`),
      };
    case "Checkpoint":
      return { kind: "Checkpoint", state: nodeStateFromJson(fld(o, "state", tag)) };
    case "NodeUnsynced":
      return {
        kind: "NodeUnsynced",
        chainSlot: natural(fld(o, "chainSlot", tag), `${tag}.chainSlot`),
        chainTime: utcTimeFromIsoString(str(fld(o, "chainTime", tag), `${tag}.chainTime`)),
        drift: bigInt(fld(o, "drift", tag), `${tag}.drift`),
      };
    case "NodeSynced":
      return {
        kind: "NodeSynced",
        chainSlot: natural(fld(o, "chainSlot", tag), `${tag}.chainSlot`),
        chainTime: utcTimeFromIsoString(str(fld(o, "chainTime", tag), `${tag}.chainTime`)),
        drift: bigInt(fld(o, "drift", tag), `${tag}.drift`),
      };
    default:
      throw new HeadLogicShapeError(`StateChanged: unknown tag ${tag}`);
  }
}

export function stateEventToJson(event: StateEventValue): JsonValue {
  return {
    eventId: numJson(event.eventId),
    stateChanged: stateChangedToJson(event.stateChanged),
    time: utcTimeToIsoString(event.time),
  };
}

export function stateEventFromJson(value: unknown): StateEventValue {
  const o = obj(value, "StateEvent");
  return {
    eventId: natural(fld(o, "eventId", "StateEvent"), "StateEvent.eventId"),
    stateChanged: stateChangedFromJson(fld(o, "stateChanged", "StateEvent")),
    time: utcTimeFromIsoString(str(fld(o, "time", "StateEvent"), "StateEvent.time")),
  };
}

export function encodeStateEventJson(event: StateEventValue): string {
  return JSON.stringify(stateEventToJson(event));
}

export function decodeStateEventJson(value: string | JsonValue): StateEventValue {
  return stateEventFromJson(typeof value === "string" ? JSON.parse(value) : value);
}

export function encodeStateEventListJson(samples: readonly StateEventValue[]): string {
  return JSON.stringify(samples.map(stateEventToJson));
}

export function decodeStateEventListJson(value: string | readonly JsonValue[]): StateEventValue[] {
  const parsed = typeof value === "string" ? JSON.parse(value) : value;
  return arr(parsed, "StateEvent JSON samples").map(stateEventFromJson);
}
