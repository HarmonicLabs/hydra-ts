/**
 * Slice 29 — Node wiring: hydration, input wiring, state persistence, effects.
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0), read from the pinned local checkout at scratch/hydra-src
 * because the slice research URLs again carried a trailing backtick (HTTP 404):
 *   - Hydra/Node.hs: DraftHydraNode / HydraNode, hydrate (replay fold into
 *     NodeState + ChainStateHistory from initialChainState, checkHeadState
 *     ParameterMismatch, ReplayingState to custom sinks), wireChainInput /
 *     wireClientInput / wireNetworkInput (mkNetworkInput default TTLs),
 *     connect, stepHydraNode (dequeue, refuseWhenStalled, processNextInput,
 *     processStateChanges before processEffects, Wait park/reenqueue/drop,
 *     releaseParkedWhenSynced), createNodeStateHandler (next event id),
 *     processEffects (ClientEffect -> server, NetworkEffect -> outbox,
 *     NetworkRetransmission RetryNow/RetryWhenStalled, OnChainEffect inline +
 *     PostTxError re-enqueued detached).
 *   - Hydra/Node/Input.hs: mkNetworkInput TTLs (6000 / ReqTx,ReqDec 5).
 *   - Hydra/Node/State.hs: initNodeState / initialChainPointTime / syncedStatus.
 *   - Hydra/Node/Stats.hs: nodeStats (phase, snapshotPending, missingSignatures,
 *     pendingTransactions, deposits, decommitState, fanout progress, mode).
 *   - Hydra/API/Server.hs + ServerOutput.hs: TimedServerOutput mapping
 *     (mkTimedServerOutputFromStateEvent), updateSeenSnapshot, Server sendMessage.
 *   - Hydra/HeadLogic/Retry.hs: retryDecision
 *     (ParkUntilSynced / RetryInput / DropInput).
 *
 * Hydration/step/effect execution here are synchronous deterministic glue: the
 * chain / network / server adapters are tiny interfaces whose real
 * implementations land in later slices (30-41). No IO imports beyond the shared
 * logger and ledger tx-id decoder (no node:fs / bun:*).
 */
import { compareParties, hexToBytes, type Party } from "../crypto/hydraKeys.ts";
import { decodeLedgerTx } from "../ledger/applyTx.ts";
import type { ChainStateHistory } from "../headLogic/chainHistory.ts";
import {
  aggregateChainStateHistory,
  initHistory,
} from "../headLogic/chainHistory.ts";
import type { ChainRuleEnvironment } from "../headLogic/closeContest.ts";
import {
  collectStateChanged,
  updateHeadLogic,
} from "../headLogic/index.ts";
import type { InterpreterConfig } from "../headLogic/interpreter.ts";
import {
  aggregateNodeState,
  getHeadParameters,
  getSnapshot,
  initNodeState,
  snapshotInFlight,
  type NodeState,
  type PartialFanoutState,
  type OpenState,
  type SeenSnapshot,
} from "../headLogic/state.ts";
import type { StateEventValue } from "../headLogic/stateEvent.ts";
import {
  fanoutProgressMode,
  utxoFromTx,
  type ChainEvent,
  type ChainPoint,
  type ChainStateAt,
  type ChainSlot,
  type ClientInput,
  type ClientMessage,
  type DecommitInvalidReason,
  type Deposit,
  type DepositStatus,
  type Effect,
  type Host,
  type Input,
  type LogicError,
  type NominalDiffTime,
  type OnChainId,
  type Outcome,
  type PostChainTx,
  type PostTxError,
  type ProtocolVersion,
  type StallReason,
  type StateChanged,
  type UtcTime,
  type ValidationError,
  type WaitReason,
} from "../headLogic/types.ts";
import type { Snapshot, SnapshotUTxO } from "../wire/snapshot.ts";
import type {
  HeadId,
  HeadParameters,
  MultiSignature,
  SnapshotNumber,
  Tx,
  TxId,
} from "../wire/headTypes.ts";
import type { Message } from "../wire/messages.ts";
import type { EventStore, ReplayResult } from "../storage/eventStore.ts";
import {
  createInputQueue,
  INPUT_QUEUE_CAPACITY,
  InputQueueEmptyError,
  type InputQueue,
  type Queued,
} from "./inputQueue.ts";
import {
  BROADCAST_STALL_BOUNDS,
  newOutbox,
  type Outbox,
  type OutboxAction,
  type StallBounds,
} from "./outbox.ts";

// ---------------------------------------------------------------------------
// Named errors / config
// ---------------------------------------------------------------------------

export type NodeLogger = (line: string) => void;

export const defaultLogger: NodeLogger = (line) => {
  process.stderr.write(`${line}\n`);
};

/** Default API transaction timeout (seconds): Hydra.Options default 300. */
export const DEFAULT_API_TRANSACTION_TIMEOUT_SECONDS = 300;
/** `defaultTTL = 6000` (Hydra.Node.Input). */
export const DEFAULT_TTL = 6000n;
/** `defaultTxTTL = 5` (ReqTx / ReqDec). */
export const DEFAULT_TX_TTL = 5n;
/** `waitDelay = 0.1` seconds (Hydra.Node). */
export const WAIT_DELAY_MS = 100;

/** `ParameterMismatch` constructors (Hydra.Node.ParameterMismatch). */
export type ParamMismatch =
  | {
      readonly kind: "ContestationPeriodMismatch";
      readonly loadedCp: bigint;
      readonly configuredCp: bigint;
    }
  | {
      readonly kind: "DepositPeriodMismatch";
      readonly loadedDp: bigint;
      readonly configuredDp: bigint;
    }
  | {
      readonly kind: "PartiesMismatch";
      readonly loadedParties: readonly Party[];
      readonly configuredParties: readonly Party[];
    };

/** Thrown by hydration when the persisted Head state disagrees with config. */
export class ParameterMismatchError extends Error {
  readonly mismatches: readonly ParamMismatch[];
  constructor(mismatches: readonly ParamMismatch[]) {
    super(`head state does not match configuration (${mismatches.length} mismatch(es))`);
    this.name = "ParameterMismatchError";
    this.mismatches = mismatches;
  }
}

export interface NodeConfig {
  /** Rule environment (Hydra.Node.Environment minus signing key). */
  readonly env: ChainRuleEnvironment;
  /** Interpreter config: signing key, CRS, snapshot verifier, tx application. */
  readonly interpreter: InterpreterConfig;
  /** API transaction timeout in seconds (default 300). */
  readonly apiTransactionTimeoutSeconds?: number;
  readonly logger?: NodeLogger;
}

export interface ResolvedNodeConfig {
  readonly env: ChainRuleEnvironment;
  readonly interpreter: InterpreterConfig;
  readonly apiTransactionTimeoutSeconds: number;
  readonly apiTransactionTimeoutMs: number;
  readonly logger: NodeLogger;
}

export function resolveNodeConfig(config: NodeConfig): ResolvedNodeConfig {
  const seconds = config.apiTransactionTimeoutSeconds ?? DEFAULT_API_TRANSACTION_TIMEOUT_SECONDS;
  if (!Number.isFinite(seconds) || seconds < 0) {
    throw new RangeError(`apiTransactionTimeoutSeconds must be a non-negative number, got ${seconds}`);
  }
  return {
    env: config.env,
    interpreter: config.interpreter,
    apiTransactionTimeoutSeconds: seconds,
    apiTransactionTimeoutMs: seconds * 1000,
    logger: config.logger ?? defaultLogger,
  };
}

function emit(logger: NodeLogger, line: string): void {
  logger(line);
}

// ---------------------------------------------------------------------------
// Event sinks (Data.EventSource.EventSink)
// ---------------------------------------------------------------------------

export interface EventSink {
  putEvent(event: StateEventValue): void;
  putEvents(events: readonly StateEventValue[]): void;
}

/** `mkEventSink putOne`: sequential batch implementation over putEvent. */
export function mkEventSink(putOne: (event: StateEventValue) => void): EventSink {
  return {
    putEvent: putOne,
    putEvents(events: readonly StateEventValue[]): void {
      for (const event of events) putOne(event);
    },
  };
}

/** Persistence sink backed by the SQLite event store (store is appended first). */
export function eventStoreSink(store: EventStore): EventSink {
  return {
    putEvent(event: StateEventValue): void {
      store.append(event);
    },
    putEvents(events: readonly StateEventValue[]): void {
      if (events.length > 0) store.appendMany(events);
    },
  };
}

/** `putEventsToSinks sinks events`: batches per sink in sink order. */
export function putEventsToSinks(
  sinks: readonly EventSink[],
  events: readonly StateEventValue[],
): void {
  if (events.length === 0) return;
  for (const sink of sinks) sink.putEvents(events);
}

// ---------------------------------------------------------------------------
// ParameterMismatch / checkHeadState
// ---------------------------------------------------------------------------

function samePartyList(a: readonly Party[], b: readonly Party[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i]!.vkey !== b[i]!.vkey) return false;
  }
  return true;
}

/** `checkHeadState` mismatch list (empty when the loaded state fits env). */
export function computeParamMismatches(
  env: ChainRuleEnvironment,
  headState: NodeState["headState"],
): readonly ParamMismatch[] {
  const params: HeadParameters | null = getHeadParameters(headState);
  if (params === null) return [];
  const mismatches: ParamMismatch[] = [];
  if (params.contestationPeriod !== env.contestationPeriod) {
    mismatches.push({
      kind: "ContestationPeriodMismatch",
      loadedCp: params.contestationPeriod,
      configuredCp: env.contestationPeriod,
    });
  }
  if (params.depositPeriod !== env.depositPeriod) {
    mismatches.push({
      kind: "DepositPeriodMismatch",
      loadedDp: params.depositPeriod,
      configuredDp: env.depositPeriod,
    });
  }
  const loadedParties = [...params.parties].sort(compareParties);
  const configuredParties = [env.party, ...env.otherParties].sort(compareParties);
  if (!samePartyList(loadedParties, configuredParties)) {
    mismatches.push({
      kind: "PartiesMismatch",
      loadedParties,
      configuredParties,
    });
  }
  return mismatches;
}

export function checkHeadState(
  env: ChainRuleEnvironment,
  headState: NodeState["headState"],
): void {
  const mismatches = computeParamMismatches(env, headState);
  if (mismatches.length > 0) throw new ParameterMismatchError(mismatches);
}

// ---------------------------------------------------------------------------
// NodeStateHandler (Hydra.Node.NodeStateHandler)
// ---------------------------------------------------------------------------

export interface NodeStateHandler {
  /** Run `fn` on the NodeState, store the returned state and return the value. */
  modifyNodeState<A>(fn: (state: NodeState) => readonly [A, NodeState]): A;
  queryNodeState(): NodeState;
  getNextEventId(): bigint;
}

export class NodeStateHandlerImpl implements NodeStateHandler {
  private state: NodeState;
  private nextEventId: bigint;

  constructor(lastSeenEventId: bigint | null, initialState: NodeState) {
    this.state = initialState;
    this.nextEventId = lastSeenEventId === null ? 0n : lastSeenEventId + 1n;
  }

  modifyNodeState<A>(fn: (state: NodeState) => readonly [A, NodeState]): A {
    const [result, next] = fn(this.state);
    this.state = next;
    return result;
  }

  queryNodeState(): NodeState {
    return this.state;
  }

  getNextEventId(): bigint {
    const id = this.nextEventId;
    this.nextEventId += 1n;
    return id;
  }
}

/** `createNodeStateHandler lastSeenEventId initialState`. */
export function createNodeStateHandler(
  lastSeenEventId: bigint | null,
  initialState: NodeState,
): NodeStateHandler {
  return new NodeStateHandlerImpl(lastSeenEventId, initialState);
}

// ---------------------------------------------------------------------------
// Adapters (Hydra.Chain.Chain / Hydra.Network.Network / Hydra.API.Server)
// ---------------------------------------------------------------------------

/** Chain component seam: `postTx` (real backends land in slices 37-41). */
export interface ChainAdapter {
  postTx(postChainTx: PostChainTx): void;
}

/** Network component seam: `broadcast`. */
export interface NetworkAdapter {
  broadcast(message: Message): void;
}

/** API server seam: `sendMessage` (ClientEffect -> ClientMessage channel). */
export interface ServerAdapter {
  sendMessage(clientMessage: ClientMessage): void;
}

export const noopChain: ChainAdapter = { postTx: () => {} };
export const noopNetwork: NetworkAdapter = { broadcast: () => {} };
export const noopServer: ServerAdapter = { sendMessage: () => {} };

// ---------------------------------------------------------------------------
// API ServerOutput mapping (Hydra.API.Server.mkTimedServerOutputFromStateEvent)
// ---------------------------------------------------------------------------

export type FanoutProgressMode = "AutoFanningOut" | "AwaitingFanoutSelection";

export interface ApiTimedServerOutput {
  readonly seq: bigint;
  readonly time: UtcTime;
  readonly output: ApiServerOutput;
}

/** ServerOutput constructors emitted from StateChanged (skips internal events). */
export type ApiServerOutput =
  | { readonly tag: "NetworkConnected" }
  | { readonly tag: "NetworkDisconnected" }
  | {
      readonly tag: "NetworkVersionMismatch";
      readonly ourVersion: ProtocolVersion;
      readonly theirVersion: ProtocolVersion | null;
    }
  | {
      readonly tag: "NetworkBroadcastStalled";
      readonly pendingBroadcasts: bigint;
      readonly stallReason: StallReason;
    }
  | { readonly tag: "NetworkBroadcastResumed" }
  | {
      readonly tag: "NetworkClusterIDMismatch";
      readonly clusterPeers: string;
      readonly misconfiguredPeers: string;
    }
  | { readonly tag: "PeerConnected"; readonly peer: Host }
  | { readonly tag: "PeerDisconnected"; readonly peer: Host }
  | { readonly tag: "HeadIsOpen"; readonly headId: HeadId; readonly parties: readonly Party[] }
  | {
      readonly tag: "HeadIsClosed";
      readonly headId: HeadId;
      readonly snapshotNumber: SnapshotNumber;
      readonly contestationDeadline: UtcTime;
    }
  | {
      readonly tag: "HeadIsContested";
      readonly headId: HeadId;
      readonly snapshotNumber: SnapshotNumber;
      readonly contestationDeadline: UtcTime;
    }
  | { readonly tag: "ReadyToFanout"; readonly headId: HeadId }
  | {
      readonly tag: "HeadPartiallyFannedOut";
      readonly headId: HeadId;
      readonly distributedUTxO: SnapshotUTxO;
      readonly remainingUTxO: SnapshotUTxO;
      readonly fanoutMode: FanoutProgressMode;
    }
  | {
      readonly tag: "HeadIsFinalized";
      readonly headId: HeadId;
      readonly finalizedUTxO: SnapshotUTxO;
    }
  | { readonly tag: "TxValid"; readonly headId: HeadId; readonly transactionId: TxId }
  | {
      readonly tag: "TxInvalid";
      readonly headId: HeadId;
      readonly utxo: SnapshotUTxO;
      readonly transaction: Tx;
      readonly validationError: ValidationError;
    }
  | {
      readonly tag: "SnapshotConfirmed";
      readonly headId: HeadId;
      readonly snapshot: Snapshot;
      readonly signatures: MultiSignature;
    }
  | {
      readonly tag: "IgnoredHeadInitializing";
      readonly headId: HeadId;
      readonly contestationPeriod: bigint;
      readonly parties: readonly Party[];
      readonly participants: readonly OnChainId[];
    }
  | {
      readonly tag: "DecommitRequested";
      readonly headId: HeadId;
      readonly decommitTx: Tx;
      readonly utxoToDecommit: SnapshotUTxO;
    }
  | {
      readonly tag: "DecommitInvalid";
      readonly headId: HeadId;
      readonly decommitTx: Tx;
      readonly decommitInvalidReason: DecommitInvalidReason;
    }
  | {
      readonly tag: "DecommitApproved";
      readonly headId: HeadId;
      readonly decommitTxId: TxId;
      readonly utxoToDecommit: SnapshotUTxO;
    }
  | {
      readonly tag: "DecommitFinalized";
      readonly headId: HeadId;
      readonly distributedUTxO: SnapshotUTxO;
    }
  | {
      readonly tag: "CommitRecorded";
      readonly headId: HeadId;
      readonly utxoToCommit: SnapshotUTxO;
      readonly pendingDeposit: TxId;
      readonly deadline: UtcTime;
    }
  | {
      readonly tag: "DepositActivated";
      readonly headId: HeadId;
      readonly depositTxId: TxId;
      readonly deadline: UtcTime;
      readonly chainTime: UtcTime;
    }
  | {
      readonly tag: "DepositExpired";
      readonly headId: HeadId;
      readonly depositTxId: TxId;
      readonly deadline: UtcTime;
      readonly chainTime: UtcTime;
    }
  | { readonly tag: "CommitApproved"; readonly headId: HeadId; readonly utxoToCommit: SnapshotUTxO }
  | { readonly tag: "CommitFinalized"; readonly headId: HeadId; readonly depositTxId: TxId }
  | {
      readonly tag: "CommitRecovered";
      readonly headId: HeadId;
      readonly recoveredUTxO: SnapshotUTxO;
      readonly recoveredTxId: TxId;
    }
  | {
      readonly tag: "SnapshotSideLoaded";
      readonly headId: HeadId;
      readonly snapshotNumber: SnapshotNumber;
    }
  | { readonly tag: "EventLogRotated"; readonly checkpoint: NodeState }
  | {
      readonly tag: "NodeUnsynced";
      readonly chainSlot: ChainSlot;
      readonly chainTime: UtcTime;
      readonly drift: NominalDiffTime;
    }
  | {
      readonly tag: "NodeSynced";
      readonly chainSlot: ChainSlot;
      readonly chainTime: UtcTime;
      readonly drift: NominalDiffTime;
    };

/** Lowercase hex of a tx's ledger TxId (Conway body hash). */
export function txIdHexOfTx(tx: Tx): string {
  return decodeLedgerTx(tx).txId;
}

/** `updateSeenSnapshot mSeen stateChanged` (Hydra.API.Server). */
export function updateSeenSnapshot(
  seen: Snapshot | null,
  stateChanged: StateChanged,
): Snapshot | null {
  switch (stateChanged.kind) {
    case "SnapshotRequested":
      return stateChanged.requestedSnapshot;
    case "SnapshotConfirmed":
      return null;
    default:
      return seen;
  }
}

function mapStateChangedToServerOutput(
  seen: Snapshot | null,
  event: StateChanged,
): ApiServerOutput | null {
  switch (event.kind) {
    case "HeadOpened":
      return { tag: "HeadIsOpen", headId: event.headId, parties: event.parties };
    case "HeadClosed":
      return {
        tag: "HeadIsClosed",
        headId: event.headId,
        snapshotNumber: event.snapshotNumber,
        contestationDeadline: event.contestationDeadline,
      };
    case "HeadContested":
      return {
        tag: "HeadIsContested",
        headId: event.headId,
        snapshotNumber: event.snapshotNumber,
        contestationDeadline: event.contestationDeadline,
      };
    case "HeadIsReadyToFanout":
      return { tag: "ReadyToFanout", headId: event.headId };
    case "HeadFannedOut":
      return {
        tag: "HeadIsFinalized",
        headId: event.headId,
        finalizedUTxO: event.finalizedOutputs,
      };
    case "HeadPartialFannedOut":
      return {
        tag: "HeadPartiallyFannedOut",
        headId: event.headId,
        distributedUTxO: event.distributedOutputs,
        remainingUTxO: event.remainingOutputs,
        fanoutMode: fanoutProgressMode(event.mode),
      };
    case "HeadFanoutInitiated":
    case "HeadPartialFanoutSelected":
    case "HeadFanoutReverted":
      return null;
    case "TransactionAppliedToLocalUTxO":
      return {
        tag: "TxValid",
        headId: event.headId,
        transactionId: hexToBytes(txIdHexOfTx(event.tx)),
      };
    case "TxInvalid":
      return {
        tag: "TxInvalid",
        headId: event.headId,
        utxo: event.utxo,
        transaction: event.transaction,
        validationError: event.validationError,
      };
    case "SnapshotConfirmed": {
      const snapshot = event.snapshot ?? seen;
      if (snapshot === null) return null;
      return {
        tag: "SnapshotConfirmed",
        headId: event.headId,
        snapshot,
        signatures: event.signatures,
      };
    }
    case "IgnoredHeadInitializing":
      return {
        tag: "IgnoredHeadInitializing",
        headId: event.headId,
        contestationPeriod: event.contestationPeriod,
        parties: event.parties,
        participants: event.participants,
      };
    case "DecommitRecorded":
      return {
        tag: "DecommitRequested",
        headId: event.headId,
        decommitTx: event.decommitTx,
        utxoToDecommit: utxoFromTx(event.decommitTx),
      };
    case "DecommitInvalid":
      return {
        tag: "DecommitInvalid",
        headId: event.headId,
        decommitTx: event.decommitTx,
        decommitInvalidReason: event.decommitInvalidReason,
      };
    case "DecommitApproved":
      return {
        tag: "DecommitApproved",
        headId: event.headId,
        decommitTxId: event.decommitTxId,
        utxoToDecommit: event.utxoToDecommit,
      };
    case "DecommitFinalized":
      return {
        tag: "DecommitFinalized",
        headId: event.headId,
        distributedUTxO: event.distributedUTxO,
      };
    case "DepositRecorded":
      return {
        tag: "CommitRecorded",
        headId: event.headId,
        utxoToCommit: event.deposited,
        pendingDeposit: event.depositTxId,
        deadline: event.deadline,
      };
    case "DepositActivated":
      return {
        tag: "DepositActivated",
        headId: event.deposit.headId,
        depositTxId: event.depositTxId,
        deadline: event.deposit.deadline,
        chainTime: event.chainTime,
      };
    case "DepositExpired":
      return {
        tag: "DepositExpired",
        headId: event.deposit.headId,
        depositTxId: event.depositTxId,
        deadline: event.deposit.deadline,
        chainTime: event.chainTime,
      };
    case "DepositRecovered":
      return {
        tag: "CommitRecovered",
        headId: event.headId,
        recoveredUTxO: event.recovered,
        recoveredTxId: event.depositTxId,
      };
    case "CommitApproved":
      return { tag: "CommitApproved", headId: event.headId, utxoToCommit: event.utxoToCommit };
    case "CommitFinalized":
      return { tag: "CommitFinalized", headId: event.headId, depositTxId: event.depositTxId };
    case "NetworkConnected":
      return { tag: "NetworkConnected" };
    case "NetworkDisconnected":
      return { tag: "NetworkDisconnected" };
    case "NetworkVersionMismatch":
      return {
        tag: "NetworkVersionMismatch",
        ourVersion: event.ourVersion,
        theirVersion: event.theirVersion,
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
        pendingBroadcasts: event.pendingBroadcasts,
        stallReason: event.stallReason,
      };
    case "NetworkBroadcastResumed":
      return { tag: "NetworkBroadcastResumed" };
    case "PeerConnected":
      return { tag: "PeerConnected", peer: event.peer };
    case "PeerDisconnected":
      return { tag: "PeerDisconnected", peer: event.peer };
    case "TransactionReceived":
    case "SnapshotRequested":
    case "SnapshotTransactionsRequested":
    case "SnapshotRequestDecided":
    case "PartySignedSnapshot":
    case "ChainRolledBack":
    case "TickObserved":
      return null;
    case "LocalStateCleared":
      return { tag: "SnapshotSideLoaded", headId: event.headId, snapshotNumber: event.snapshotNumber };
    case "Checkpoint":
      return { tag: "EventLogRotated", checkpoint: event.state };
    case "NodeUnsynced":
      return {
        tag: "NodeUnsynced",
        chainSlot: event.chainSlot,
        chainTime: event.chainTime,
        drift: event.drift,
      };
    case "NodeSynced":
      return {
        tag: "NodeSynced",
        chainSlot: event.chainSlot,
        chainTime: event.chainTime,
        drift: event.drift,
      };
  }
}

/** `mkTimedServerOutputFromStateEvent seen event` (Hydra.API.Server). */
export function mkTimedServerOutputFromStateEvent(
  seenSnapshot: Snapshot | null,
  event: StateEventValue,
): ApiTimedServerOutput | null {
  const output = mapStateChangedToServerOutput(seenSnapshot, event.stateChanged);
  if (output === null) return null;
  return { seq: event.eventId, time: event.time, output };
}

export interface ApiEventProjection {
  readonly sink: EventSink;
  readonly seenSnapshot: () => Snapshot | null;
  feed(event: StateEventValue): void;
}

/**
 * API event sink: maps each StateEvent to a TimedServerOutput and forwards it,
 * tracking the seen snapshot across events (SnapshotRequested -> SnapshotConfirmed).
 * Events that map to nothing (internal state changes) are still used to update the
 * seen snapshot.
 */
export function createApiEventSink(
  onTimedOutput: (output: ApiTimedServerOutput) => void,
): ApiEventProjection {
  let seen: Snapshot | null = null;
  const feed = (event: StateEventValue): void => {
    const timed = mkTimedServerOutputFromStateEvent(seen, event);
    if (timed !== null) onTimedOutput(timed);
    seen = updateSeenSnapshot(seen, event.stateChanged);
  };
  return {
    sink: mkEventSink((event) => feed(event)),
    seenSnapshot: () => seen,
    feed,
  };
}

// ---------------------------------------------------------------------------
// NodeStats (Hydra.Node.Stats.nodeStats)
// ---------------------------------------------------------------------------

export interface NodeStats {
  readonly synchronized: boolean;
  readonly phase: string;
  readonly queuedInputs: number;
  readonly parkedInputs: number;
  readonly confirmedNumber: number;
  readonly snapshotPending: boolean;
  readonly missingSignatures: number;
  readonly pendingTransactions: number;
  readonly inactiveDeposits: number;
  readonly activeDeposits: number;
  readonly expiredDeposits: number;
  readonly decommitState: string;
  readonly fanoutRemainingOutputs: number;
  readonly fanoutMode: string;
}

function countDeposits(node: NodeState, status: DepositStatus): number {
  let count = 0;
  for (const [id, tracked] of node.deposits.entries()) {
    void id;
    const deposit: Deposit = tracked.deposit;
    if (deposit.status === status) count += 1;
  }
  return count;
}

function missingSignaturesFor(seen: SeenSnapshot, partyCount: number): number {
  switch (seen.kind) {
    case "SeenSnapshot":
      return Math.max(0, partyCount - seen.signatories.size);
    case "RequestedSnapshot":
      return partyCount;
    case "AwaitingSnapshotTransactions":
      return partyCount;
    default:
      return 0;
  }
}

function withConfirmedNumber(base: NodeStats, number: bigint): NodeStats {
  return { ...base, confirmedNumber: Number(number) };
}

/** `nodeStats queuedInputs parkedInputs ns` (Hydra.Node.Stats). */
export function nodeStats(
  queuedInputs: number,
  parkedInputs: number,
  node: NodeState,
): NodeStats {
  const base: NodeStats = {
    synchronized: node.kind === "NodeInSync",
    phase: "idle",
    queuedInputs,
    parkedInputs,
    confirmedNumber: 0,
    snapshotPending: false,
    missingSignatures: 0,
    pendingTransactions: 0,
    inactiveDeposits: countDeposits(node, "Inactive"),
    activeDeposits: countDeposits(node, "Active"),
    expiredDeposits: countDeposits(node, "Expired"),
    decommitState: "none",
    fanoutRemainingOutputs: 0,
    fanoutMode: "none",
  };
  switch (node.headState.kind) {
    case "Idle":
      return base;
    case "Finalized":
      return { ...base, phase: "finalized" };
    case "Open": {
      const open: OpenState = node.headState.state;
      const chs = open.coordinatedHeadState;
      const snap: Snapshot = getSnapshot(chs.confirmedSnapshot);
      const partyCount = open.parameters.parties.length;
      const decommitState =
        snap.version === chs.version && snap.utxoToDecommit !== null
          ? "approved"
          : chs.decommitTx !== null
            ? "requested"
            : "none";
      return {
        ...withConfirmedNumber(base, snap.number),
        phase: "open",
        snapshotPending: snapshotInFlight(chs.seenSnapshot),
        missingSignatures: missingSignaturesFor(chs.seenSnapshot, partyCount),
        pendingTransactions: chs.allTxs.size,
        decommitState,
      };
    }
    case "Closed": {
      const closed = node.headState.state;
      const snap = getSnapshot(closed.confirmedSnapshot);
      return { ...withConfirmedNumber(base, snap.number), phase: "closed" };
    }
    case "FanoutProgress": {
      const fanout: PartialFanoutState = node.headState.state;
      const snap = getSnapshot(fanout.confirmedSnapshot);
      const mode = fanout.mode;
      const fanoutMode =
        mode.kind === "AutoDrain"
          ? "automatic"
          : mode.kind === "DistributingSelection"
            ? "selected"
            : "deferred";
      return {
        ...withConfirmedNumber(base, snap.number),
        phase: "fanout",
        fanoutRemainingOutputs: fanout.remainingOutputs.length,
        fanoutMode,
      };
    }
  }
}

// ---------------------------------------------------------------------------
// RetryDecision (Hydra.HeadLogic.Retry.retryDecision)
// ---------------------------------------------------------------------------

export type RetryDecision =
  | { readonly kind: "ParkUntilSynced" }
  | { readonly kind: "RetryInput"; readonly input: Input }
  | { readonly kind: "DropInput" };

/** `retryDecision reason input` (Hydra.HeadLogic.Retry). */
export function retryDecision(reason: WaitReason, input: Input): RetryDecision {
  if (input.kind === "NetworkInput" && reason.kind === "WaitOnNodeInSync") {
    return { kind: "ParkUntilSynced" };
  }
  if (
    input.kind === "NetworkInput" &&
    input.networkEvent.kind === "ReceivedMessage" &&
    input.networkEvent.msg.kind === "ReqSn" &&
    reason.kind === "WaitOnUnresolvedCommit"
  ) {
    return { kind: "RetryInput", input };
  }
  if (input.kind === "NetworkInput" && input.ttl > 0n) {
    return {
      kind: "RetryInput",
      input: {
        kind: "NetworkInput",
        ttl: input.ttl - 1n,
        networkEvent: input.networkEvent,
      },
    };
  }
  return { kind: "DropInput" };
}

// ---------------------------------------------------------------------------
// Network input default TTLs (Hydra.Node.Input.mkNetworkInput)
// ---------------------------------------------------------------------------

export function mkNetworkInput(sender: Party, msg: Message): Input {
  const ttl = msg.kind === "ReqTx" || msg.kind === "ReqDec" ? DEFAULT_TX_TTL : DEFAULT_TTL;
  return {
    kind: "NetworkInput",
    ttl,
    networkEvent: { kind: "ReceivedMessage", sender, msg },
  };
}

// ---------------------------------------------------------------------------
// Hydration + node records
// ---------------------------------------------------------------------------

export interface HydrationSummary {
  readonly eventCount: number;
  readonly lastEventId: bigint | null;
  readonly nodeState: NodeState;
  readonly chainStateHistory: ChainStateHistory;
  readonly tailCorrupt: boolean;
  readonly replayedToSinks: number;
  readonly lastKnownChainPoint: ChainPoint;
}

interface NodeCommon {
  readonly config: ResolvedNodeConfig;
  readonly nodeStateHandler: NodeStateHandler;
  readonly inputQueue: InputQueue<Input>;
  readonly eventStore: EventStore;
  readonly eventSinks: readonly EventSink[];
  readonly networkOutbox: Outbox;
  /** Runtime chain state history; advanced on every persisted StateChanged. */
  chainStateHistory: ChainStateHistory;
  readonly hydration: HydrationSummary;
}

/** Not yet connected to chain/network/server (Hydra.Node.DraftHydraNode). */
export interface DraftHydraNode extends NodeCommon {}

/** Fully wired node (Hydra.Node.HydraNode): adapters attached by `connect`. */
export interface HydraNode extends NodeCommon {
  readonly chain: ChainAdapter;
  readonly network: NetworkAdapter;
  readonly server: ServerAdapter;
}

export interface HydrateOptions {
  readonly env: ChainRuleEnvironment;
  readonly interpreter: InterpreterConfig;
  readonly initialChainState: ChainStateAt;
  readonly eventStore: EventStore;
  /** Extra sinks (API sink is added by the loop after hydration). */
  readonly eventSinks?: readonly EventSink[];
  readonly apiTransactionTimeoutSeconds?: number;
  readonly inputQueueCapacity?: number;
  readonly outboxBounds?: StallBounds;
  readonly logger?: NodeLogger;
}

/**
 * `Hydra.Node.hydrate`: replay the event store, re-aggregate NodeState and
 * ChainStateHistory from `initNodeState initialChainState`, validate the loaded
 * Head parameters, re-stream events to custom sinks in chunks of 1000, then
 * create the state handler (next event id = last + 1), bounded input queue and
 * network outbox. The event store sink is the first sink of the node; the API
 * sink is prepended later by the caller (as `addEventSink apiSink` does).
 */
export function hydrate(options: HydrateOptions): DraftHydraNode {
  const config = resolveNodeConfig({
    env: options.env,
    interpreter: options.interpreter,
    apiTransactionTimeoutSeconds: options.apiTransactionTimeoutSeconds,
    logger: options.logger,
  });
  const logger = config.logger;
  const replayed: ReplayResult = options.eventStore.replay();

  let nodeState = initNodeState(options.initialChainState);
  let history = initHistory(options.initialChainState);
  for (const event of replayed.events) {
    nodeState = aggregateNodeState(nodeState, event.stateChanged);
    history = aggregateChainStateHistory(history, event.stateChanged);
  }
  const lastEventId =
    replayed.events.length > 0 ? replayed.events[replayed.events.length - 1]!.eventId : null;
  emit(
    logger,
    `event=node_loaded_state event_id=${lastEventId === null ? "none" : lastEventId.toString()} events=${replayed.events.length} phase=${nodeState.headState.kind} sync=${nodeState.kind === "NodeInSync" ? "in_sync" : "catching_up"} ok=true`,
  );
  emit(
    logger,
    `event=node_loaded_chain_state last_known_slot=${history.lastKnown.kind === "ChainPointAtGenesis" ? "0" : history.lastKnown.slot.toString()} ok=true`,
  );

  const mismatches = computeParamMismatches(options.env, nodeState.headState);
  if (mismatches.length > 0) {
    emit(
      logger,
      `event=node_parameter_mismatch count=${mismatches.length} kinds=${mismatches.map((m) => m.kind).join(",")} ok=false`,
    );
    throw new ParameterMismatchError(mismatches);
  }

  const extraSinks = options.eventSinks ?? [];
  let replayedToSinks = 0;
  if (extraSinks.length > 0 && replayed.events.length > 0) {
    for (let i = 0; i < replayed.events.length; i += 1000) {
      const chunk = replayed.events.slice(i, i + 1000);
      putEventsToSinks(extraSinks, chunk);
      replayedToSinks += chunk.length;
    }
  }

  const nodeStateHandler = createNodeStateHandler(lastEventId, nodeState);
  const inputQueue = createInputQueue<Input>(options.inputQueueCapacity ?? INPUT_QUEUE_CAPACITY);
  const networkOutbox = newOutbox(
    options.outboxBounds ?? BROADCAST_STALL_BOUNDS,
    "network-outbox",
    logger,
  );
  const hydration: HydrationSummary = {
    eventCount: replayed.eventCount,
    lastEventId,
    nodeState,
    chainStateHistory: history,
    tailCorrupt: replayed.tailError !== null,
    replayedToSinks,
    lastKnownChainPoint: history.lastKnown,
  };
  emit(
    logger,
    `event=node_hydrate events=${replayed.eventCount} last_id=${lastEventId === null ? "none" : lastEventId.toString()} tail_corrupt=${replayed.tailError !== null} replayed_sinks=${replayedToSinks} ok=true`,
  );
  return {
    config,
    nodeStateHandler,
    inputQueue,
    eventStore: options.eventStore,
    eventSinks: [eventStoreSink(options.eventStore), ...extraSinks],
    networkOutbox,
    chainStateHistory: history,
    hydration,
  };
}

/** Prepend an event sink (`addEventSink` in Run.hs: API sink goes first). */
export function addEventSink<N extends DraftHydraNode>(node: N, sink: EventSink): N {
  return { ...node, eventSinks: [sink, ...node.eventSinks] } as N;
}

/** `Hydra.Node.connect`: attach chain, network and API server adapters. */
export function connect(
  chain: ChainAdapter,
  network: NetworkAdapter,
  server: ServerAdapter,
  draft: DraftHydraNode,
): HydraNode {
  return { ...draft, chain, network, server };
}

// ---------------------------------------------------------------------------
// Input wiring (Hydra.Node.wireChainInput / wireClientInput / wireNetworkInput)
// ---------------------------------------------------------------------------

type InputQueueHolder = { readonly inputQueue: InputQueue<Input> };

/** Enqueue a ChainInput (Tick, Observation, Rollback, PostTxError). */
export function wireChainInput(node: InputQueueHolder): (event: ChainEvent) => void {
  return (event) => {
    node.inputQueue.enqueue({ kind: "ChainInput", chainEvent: event });
  };
}

/** Enqueue a ClientInput. */
export function wireClientInput(node: InputQueueHolder): (clientInput: ClientInput) => void {
  return (clientInput) => {
    node.inputQueue.enqueue({ kind: "ClientInput", clientInput });
  };
}

type Connectivity = Extract<
  Extract<Input, { kind: "NetworkInput" }>["networkEvent"],
  { kind: "ConnectivityEvent" }
>["connectivity"];

/**
 * `Hydra.Node.wireNetworkInput`: authenticated message delivery uses
 * `mkNetworkInput` TTLs; connectivity transitions use TTL 1.
 */
export function wireNetworkInput(node: InputQueueHolder): {
  deliver(sender: Party, msg: Message): void;
  onConnectivity(connectivity: Connectivity): void;
} {
  return {
    deliver(sender, msg) {
      node.inputQueue.enqueue(mkNetworkInput(sender, msg));
    },
    onConnectivity(connectivity) {
      node.inputQueue.enqueue({
        kind: "NetworkInput",
        ttl: 1n,
        networkEvent: { kind: "ConnectivityEvent", connectivity },
      });
    },
  };
}

// ---------------------------------------------------------------------------
// Step (Hydra.Node.stepHydraNode)
// ---------------------------------------------------------------------------

export interface EffectDispatch {
  readonly effectId: number;
  readonly kind: Effect["kind"];
  /** OnChainEffect target / NetworkEffect message tag / ClientMessage tag. */
  readonly detail: string;
}

export interface StepResult {
  readonly inputId: bigint;
  readonly input: Input;
  readonly queuedAt: number;
  readonly queueWaitMs: number;
  readonly outcome: Outcome;
  readonly stateEvents: readonly StateEventValue[];
  readonly effectsProcessed: number;
  readonly dispatches: readonly EffectDispatch[];
  readonly parked: boolean;
  readonly reenqueued: boolean;
  readonly dropped: boolean;
  readonly refused: boolean;
}

/** `growsBroadcastBacklog`: client inputs that directly produce a broadcast. */
export function growsBroadcastBacklog(clientInput: ClientInput): boolean {
  return clientInput.kind === "NewTx" || clientInput.kind === "Decommit";
}

/** `inOpenHeadAndSynced`: NodeInSync with an Open head. */
export function inOpenHeadAndSynced(node: NodeState): boolean {
  return node.kind === "NodeInSync" && node.headState.kind === "Open";
}

function aggregateState(state: NodeState, outcome: Outcome): NodeState {
  let next = state;
  for (const change of collectStateChanged(outcome)) {
    next = aggregateNodeState(next, change);
  }
  return next;
}

/**
 * `refuseWhenStalled`: refuse NewTx/Decommit while the open-head network outbox
 * is stalled; everything else keeps being processed.
 */
function refuseWhenStalled(node: HydraNode, input: Input): Outcome | null {
  if (input.kind !== "ClientInput") return null;
  if (!growsBroadcastBacklog(input.clientInput)) return null;
  const ns = node.nodeStateHandler.queryNodeState();
  if (!inOpenHeadAndSynced(ns)) return null;
  const stalled = node.networkOutbox.outboxStalled();
  if (stalled === null) return null;
  return {
    kind: "Continue",
    stateChanges: [],
    effects: [
      {
        kind: "ClientEffect",
        clientMessage: {
          kind: "RejectedInputBecauseBroadcastStalled",
          clientInput: input.clientInput,
          pendingBroadcasts: BigInt(stalled.pendingActions),
          stallReason: stalled.reason,
        },
      },
    ],
  };
}

const POST_TX_ERROR_KINDS: ReadonlySet<string> = new Set([
  "NoSeedInput",
  "InvalidSeed",
  "InvalidHeadId",
  "UnsupportedLegacyOutput",
  "DepositTooLow",
  "DepositTooLarge",
  "InvalidStateToPost",
  "NotEnoughFuel",
  "NoFuelUTXOFound",
  "ScriptFailedInWallet",
  "InternalWalletError",
  "FailedToPostTx",
  "FailedToConstructCloseTx",
  "FailedToConstructContestTx",
  "FailedToConstructDepositTx",
  "FailedToConstructRecoverTx",
  "FailedToConstructIncrementTx",
  "FailedToConstructDecrementTx",
  "FailedToConstructFanoutTx",
  "FailedToConstructPartialFanoutTx",
  "StalePartialFanoutTx",
  "ContestationDeadlineOutsideTimeHorizon",
  "InvalidTokenRequest",
  "UnexpectedPostTxError",
  "FailedToPostL1Tx",
]);

export function isPostTxError(value: unknown): value is PostTxError {
  if (typeof value !== "object" || value === null) return false;
  const kind = (value as { kind?: unknown }).kind;
  return typeof kind === "string" && POST_TX_ERROR_KINDS.has(kind);
}

function effectDetail(effect: Effect): string {
  switch (effect.kind) {
    case "ClientEffect":
      return effect.clientMessage.kind;
    case "NetworkEffect":
      return effect.message.kind;
    case "NetworkRetransmission":
      return `${effect.policy.kind}/${effect.messages.length}`;
    case "OnChainEffect":
      return effect.postChainTx.kind;
  }
}

interface ProcessEffectsContext {
  readonly node: HydraNode;
  readonly inputId: bigint;
  readonly logger: NodeLogger;
}

function dispatchOnChainEffect(
  ctx: ProcessEffectsContext,
  effect: Extract<Effect, { kind: "OnChainEffect" }>,
): void {
  const txKind = effect.postChainTx.kind;
  emit(ctx.logger, `event=node_chain_post_started input_id=${ctx.inputId.toString()} tx=${txKind} ok=true`);
  try {
    ctx.node.chain.postTx(effect.postChainTx);
    emit(
      ctx.logger,
      `event=node_chain_post_finished input_id=${ctx.inputId.toString()} tx=${txKind} accepted=true ok=true`,
    );
  } catch (err) {
    if (!isPostTxError(err)) throw err;
    emit(
      ctx.logger,
      `event=node_chain_post_finished input_id=${ctx.inputId.toString()} tx=${txKind} accepted=false error=${err.kind} ok=false`,
    );
    // `enqueueDetached . ChainInput $ PostTxError{postChainTx, postTxError, failingTx = Nothing}`
    ctx.node.inputQueue.enqueueDetached({
      kind: "ChainInput",
      chainEvent: { kind: "PostTxError", postChainTx: effect.postChainTx, postTxError: err, failingTx: null },
    });
  }
}

/**
 * `Hydra.Node.processEffects`: ClientEffect -> server.sendMessage inline;
 * NetworkEffect -> outbox.submit broadcast; NetworkRetransmission -> outbox
 * submitRetry / submitStalledRetry; OnChainEffect -> postTx inline, catching
 * PostTxError into a detached ChainInput.
 */
export function processEffects(
  node: HydraNode,
  inputId: bigint,
  effects: readonly Effect[],
  _monoNowMs: number,
): readonly EffectDispatch[] {
  const logger = node.config.logger;
  const ctx: ProcessEffectsContext = { node, inputId, logger };
  const dispatches: EffectDispatch[] = [];
  for (let effectId = 0; effectId < effects.length; effectId += 1) {
    const effect = effects[effectId]!;
    const detail = effectDetail(effect);
    emit(
      logger,
      `event=node_effect input_id=${inputId.toString()} effect_id=${effectId} kind=${effect.kind} detail=${detail} ok=true`,
    );
    switch (effect.kind) {
      case "ClientEffect": {
        // NOTE: sendMessage is an unbounded channel write, cannot block; it
        // shares the channel with server outputs from the event sinks.
        node.server.sendMessage(effect.clientMessage);
        break;
      }
      case "NetworkEffect": {
        const message = effect.message;
        node.networkOutbox.submit(() => {
          node.network.broadcast(message);
        });
        break;
      }
      case "NetworkRetransmission": {
        const batch: OutboxAction[] = effect.messages.map((message) => () => {
          node.network.broadcast(message);
        });
        if (effect.policy.kind === "RetryNow") {
          node.networkOutbox.submitRetry(batch);
        } else {
          node.networkOutbox.submitStalledRetry(
            effect.policy.snapshotNumber,
            effect.policy.signatures,
            batch,
          );
        }
        break;
      }
      case "OnChainEffect": {
        dispatchOnChainEffect(ctx, effect);
        break;
      }
    }
    dispatches.push({ effectId, kind: effect.kind, detail });
  }
  return dispatches;
}

function maybeReenqueue(node: HydraNode, reason: WaitReason, queued: Queued<Input>): {
  parked: boolean;
  reenqueued: boolean;
  dropped: boolean;
} {
  const logger = node.config.logger;
  const decision = retryDecision(reason, queued.queuedItem);
  switch (decision.kind) {
    case "ParkUntilSynced": {
      node.inputQueue.park(queued);
      emit(
        logger,
        `event=node_input_parked input_id=${queued.queuedId.toString()} reason=${reason.kind} ok=true`,
      );
      return { parked: true, reenqueued: false, dropped: false };
    }
    case "RetryInput": {
      node.inputQueue.reenqueue(WAIT_DELAY_MS, {
        queuedId: queued.queuedId,
        queuedItem: decision.input,
        queuedAt: queued.queuedAt,
      });
      const ttl =
        decision.input.kind === "NetworkInput" ? decision.input.ttl.toString() : "none";
      emit(
        logger,
        `event=node_input_reenqueued input_id=${queued.queuedId.toString()} ttl=${ttl} delay_ms=${WAIT_DELAY_MS} ok=true`,
      );
      return { parked: false, reenqueued: true, dropped: false };
    }
    case "DropInput": {
      emit(
        logger,
        `event=node_input_dropped input_id=${queued.queuedId.toString()} reason=${reason.kind} ok=false`,
      );
      return { parked: false, reenqueued: false, dropped: true };
    }
  }
}

export function logPersistedStateEvent(
  logger: NodeLogger,
  event: StateEventValue,
): void {
  emit(
    logger,
    `event=node_state_event event_id=${event.eventId.toString()} tag=${event.stateChanged.kind} ok=true`,
  );
}

/**
 * `Hydra.Node.stepHydraNode`: dequeue one input and run it through the reducer,
 * persist its StateChanged values before executing any effects, and handle Wait
 * outcomes (park / reenqueue / drop). Returns null when no input is ready.
 */
export function stepHydraNode(
  node: HydraNode,
  wallTime: UtcTime,
  monoNowMs: number,
): StepResult | null {
  node.inputQueue.setClock(monoNowMs);
  node.networkOutbox.setClock(monoNowMs);
  if (node.inputQueue.queuedCount() === 0) return null;

  let queued: Queued<Input>;
  try {
    queued = node.inputQueue.dequeue();
  } catch (err) {
    if (err instanceof InputQueueEmptyError) return null;
    throw err;
  }
  const logger = node.config.logger;
  const inputId = queued.queuedId;
  const queueWaitMs = Math.max(0, monoNowMs - queued.queuedAt);
  emit(
    logger,
    `event=node_input_dequeued input_id=${inputId.toString()} wait_ms=${queueWaitMs} queued_at=${queued.queuedAt} ok=true`,
  );

  const refusedOutcome = refuseWhenStalled(node, queued.queuedItem);
  const refused = refusedOutcome !== null;
  const outcome: Outcome =
    refusedOutcome ??
    node.nodeStateHandler.modifyNodeState((state) => {
      const calculated = updateHeadLogic({
        env: node.config.env,
        config: node.config.interpreter,
        now: wallTime,
        nodeState: state,
        input: queued.queuedItem,
      });
      return [calculated, aggregateState(state, calculated)];
    });

  emit(
    logger,
    `event=node_input_outcome input_id=${inputId.toString()} outcome=${outcome.kind} changes=${collectStateChanged(outcome).length} effects=${outcome.kind === "Continue" ? outcome.effects.length : 0} ok=${outcome.kind !== "Error"}`,
  );

  let stateEvents: readonly StateEventValue[] = [];
  let dispatches: readonly EffectDispatch[] = [];
  let parked = false;
  let reenqueued = false;
  let dropped = false;

  if (outcome.kind !== "Error") {
    const changes = collectStateChanged(outcome);
    const events: StateEventValue[] = [];
    for (const change of changes) {
      const eventId = node.nodeStateHandler.getNextEventId();
      events.push({ eventId, stateChanged: change, time: wallTime });
    }
    if (events.length > 0) {
      // processStateChanges: persist first (store sink is first in the node's
      // eventSinks; custom/API sinks follow) before any effect is submitted.
      putEventsToSinks(node.eventSinks, events);
      for (const event of events) {
        logPersistedStateEvent(logger, event);
        node.chainStateHistory = aggregateChainStateHistory(
          node.chainStateHistory,
          event.stateChanged,
        );
      }
      emit(
        logger,
        `event=node_events_persisted count=${events.length} first_id=${events[0]!.eventId.toString()} last_id=${events[events.length - 1]!.eventId.toString()} ok=true`,
      );
    }
    stateEvents = events;

    if (outcome.kind === "Continue") {
      dispatches = processEffects(node, inputId, outcome.effects, monoNowMs);
      if (changes.some((change) => change.kind === "NodeSynced")) {
        const before = node.inputQueue.queueStats();
        node.inputQueue.releaseParked();
        const after = node.inputQueue.queueStats();
        emit(
          logger,
          `event=node_parked_released input_id=${inputId.toString()} parked_before=${before.parked} queued_after=${after.queued} ok=true`,
        );
      }
    } else {
      const disposition = maybeReenqueue(node, outcome.reason, queued);
      parked = disposition.parked;
      reenqueued = disposition.reenqueued;
      dropped = disposition.dropped;
    }
  } else {
    emit(
      logger,
      `event=node_input_error input_id=${inputId.toString()} error=${(outcome.error as LogicError).kind} ok=false`,
    );
  }

  return {
    inputId,
    input: queued.queuedItem,
    queuedAt: queued.queuedAt,
    queueWaitMs,
    outcome,
    stateEvents,
    effectsProcessed: outcome.kind === "Continue" ? outcome.effects.length : 0,
    dispatches,
    parked,
    reenqueued,
    dropped,
    refused,
  };
}


