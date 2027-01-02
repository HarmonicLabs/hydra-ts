/**
 * Slice 37 — pure L1 chain observation layer (chain sync + rollback + ChainInput).
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0), using `Hydra/Chain/Direct/Handlers.hs` (`chainSyncHandler`,
 * `onRollForward`, `onRollBackward`, `maybeObserveSomeTx`, `convertObservation`,
 * `hasRequiredOutput`) and `Hydra/Chain/Direct/State.hs` (`ChainStateAt` update
 * via `replaceOutputs` with compatible outputs) plus slice 20's decoded blocks
 * (`Hydra/Tx/Observe.hs` observers).
 *
 * What this layer does, purely (no sockets, no node IO):
 *
 *  - `observeBlock(state, block, { point, timeHandle })`: for each decoded tx
 *    (Conway or Dijkstra), observe the Hydra protocol tx against the current
 *    `ChainStateAt.spendableUTxO`, compute produced outputs (Conway-compatible;
 *    Dijkstra outputs carrying a Plutus V4 reference script are not
 *    compatible), apply the Haskell `hasRequiredOutput` guard (drop an
 *    observation whose required continuing/deposit output would not be
 *    retained), update `spendableUTxO` with `replaceOutputs`, push the new
 *    `ChainStateAt { spendableUTxO, recordedAt = Just point }` into the
 *    `ChainStateHistory`, and classify the observation into one `ChainInput`.
 *    A block whose txs are not Hydra protocol txs emits no `ChainInput` and
 *    pushes no chain state (only a Tick when the block point has a slot), so
 *    non-hydra blocks are no-ops for ChainState + ChainInput.
 *  - `rollBackward(state, point, { timeHandle })`: truncate the `ChainStateHistory`
 *    by the rollback ChainSlot (retaining states `<= rollback slot`, falling
 *    back to the default initial state) and rewind tracked deposits the same
 *    way, restoring the previous ChainState and emitting `Rollback`.
 *  - `queryObservationChain(state, ...)`: exposes the chain queries (script
 *    registry UTxOs, head state/datum, pending deposits, pparams, genesis,
 *    slot-time conversion inputs).
 *
 * `ChainInput` classification (Hydra protocol observation -> chain input):
 *  - Init               -> HeadOpened
 *  - Increment          -> CommitObserved (commit finalized / deposit claimed)
 *  - Deposit            -> DepositObserved
 *  - Recover            -> RecoverObserved (deposit recovery; 2.5.0 also has it)
 *  - Decrement          -> DecrementObserved
 *  - Close              -> CloseObserved
 *  - Contest            -> ContestObserved
 *  - Fanout / PartialFanout / FinalPartialFanout -> FanoutObserved
 *  - NoHeadTx           -> no input (no-op)
 *
 * `onChainTx` is carried alongside each ChainInput so HeadLogic Rule Chain can
 * consume the event directly (`chainInputToOnChainTx` is a convenience for
 * callers holding a ChainInput). Every state transition emits one
 * machine-readable `event=chain_*` log line.
 */
import {
  Hash32,
  ScriptType,
  TxOutRef,
  UTxO,
} from "@harmoniclabs/cardano-ledger-ts";

import { bytesToHex } from "../crypto/hydraKeys.ts";
import { HeadId } from "../wire/headTypes.ts";
import type {
  HeadParameters,
  MultiSignature,
  SnapshotNumber,
  SnapshotVersion,
  TxId,
} from "../wire/headTypes.ts";
import type { SnapshotUTxO } from "../wire/snapshot.ts";
import {
  chainPointSlot,
  chainStateSlot,
  utcTimeFromPosixMillis,
  type ChainEvent,
  type ChainPoint,
  type ChainSlot,
  type ChainStateAt,
  type Deposit,
  type HeadSeed,
  type OnChainId,
  type OnChainTx,
  type PendingDeposits,
  type TrackedDeposit,
  type TrackedDeposits,
  type UtcTime,
} from "../headLogic/types.ts";
import {
  OnChainId as HeadLogicOnChainId,
  HeadSeed as HeadLogicHeadSeed,
  HeadSeed as LogicSeed,
} from "../headLogic/types.ts";
import {
  consumeTrackedDeposit,
  pruneConsumedDeposits,
  recordTrackedDeposit,
  rollbackTrackedDeposit,
} from "../headLogic/state.ts";
import { slotToUtcTime, type TimeHandle } from "../headLogic/closeContest.ts";
import {
  decodeBlockTransactions,
  observeHeadTxWithReason,
  type CloseObservation,
  type ContestObservation,
  type DecodedBlock,
  type DecrementObservation,
  type DepositObservation,
  type Era,
  type FanoutObservation,
  type FinalPartialFanoutObservation,
  type HeadObservation,
  type IncrementObservation,
  type InitObservation,
  type Network,
  type NotAnInitReason,
  type ObservedMultiSignature,
  type ObservedTx,
  type PartialFanoutObservation,
  type RecoverObservation,
} from "../tx/observe.ts";
import {
  chainStateOf,
  findStateTokenOfValue,
  initialChainState,
  isHeadScriptOutput,
  observedOutputToTxOut,
  pendingFromTracked,
  queryChain,
  replaceOutputs,
  type ChainQueryInputs,
  type ChainQueryResult,
  type ChainState,
  type ChainStateAt as ChainStateAtAlias,
} from "./chainState.ts";
import {
  currentState,
  initHistory,
  pushNewState,
  rollbackHistory,
  type ChainStateHistory,
} from "./chainHistory.ts";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export class ChainObservationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ChainObservationError";
  }
}

// ---------------------------------------------------------------------------
// ChainInput classification
// ---------------------------------------------------------------------------

export interface ChainInputBase {
  /** The L1 transaction id (Conway body hash; Dijkstra block-format hash). */
  readonly txId: Uint8Array;
  /** Chain point of the block that carried the tx. */
  readonly chainPoint: ChainPoint;
  /** Chain state after applying this observation (`recordedAt = Just point`). */
  readonly chainState: ChainStateAt;
  /** Raw slice-20 observation (narrowed per kind). */
  readonly observation: HeadObservation;
  /** HeadLogic OnChainTx equivalent consumed by Rule Chain. */
  readonly onChainTx: OnChainTx;
}

export interface HeadOpenedChainInput extends ChainInputBase {
  readonly kind: "HeadOpened";
  readonly observation: InitObservation;
  readonly onChainTx: Extract<OnChainTx, { kind: "OnInitTx" }>;
  readonly headId: HeadId;
  readonly headSeed: HeadSeed;
  readonly headParameters: HeadParameters;
  readonly participants: readonly OnChainId[];
}

export interface CommitObservedChainInput extends ChainInputBase {
  readonly kind: "CommitObserved";
  readonly observation: IncrementObservation;
  readonly onChainTx: Extract<OnChainTx, { kind: "OnIncrementTx" }>;
  readonly headId: HeadId;
  readonly depositTxId: TxId;
  readonly newVersion: SnapshotVersion;
  readonly snapshotNumber: SnapshotNumber;
  readonly deposited: SnapshotUTxO;
  readonly signatures: MultiSignature;
}

export interface DepositObservedChainInput extends ChainInputBase {
  readonly kind: "DepositObserved";
  readonly observation: DepositObservation;
  readonly onChainTx: Extract<OnChainTx, { kind: "OnDepositTx" }>;
  readonly headId: HeadId;
  readonly depositTxId: TxId;
  readonly deposited: SnapshotUTxO;
  /** Validity upper bound slot (`invalidHereafter`) from the observation. */
  readonly createdSlot: ChainSlot;
  /** Slot converted through the TimeHandle (`OnDepositTx.created`). */
  readonly created: UtcTime;
  /** On-chain POSIX ms deadline. */
  readonly deadlineMs: bigint;
  /** Deadline as UTCTime (`OnDepositTx.deadline`). */
  readonly deadline: UtcTime;
}

export interface RecoverObservedChainInput extends ChainInputBase {
  readonly kind: "RecoverObserved";
  readonly observation: RecoverObservation;
  readonly onChainTx: Extract<OnChainTx, { kind: "OnRecoverTx" }>;
  readonly headId: HeadId;
  readonly recoveredTxId: TxId;
  readonly recoveredUTxO: SnapshotUTxO;
}

export interface DecrementObservedChainInput extends ChainInputBase {
  readonly kind: "DecrementObserved";
  readonly observation: DecrementObservation;
  readonly onChainTx: Extract<OnChainTx, { kind: "OnDecrementTx" }>;
  readonly headId: HeadId;
  readonly newVersion: SnapshotVersion;
  readonly distributedUTxO: SnapshotUTxO;
  readonly snapshotNumber: SnapshotNumber;
  readonly signatures: MultiSignature;
}

export interface CloseObservedChainInput extends ChainInputBase {
  readonly kind: "CloseObserved";
  readonly observation: CloseObservation;
  readonly onChainTx: Extract<OnChainTx, { kind: "OnCloseTx" }>;
  readonly headId: HeadId;
  readonly snapshotNumber: SnapshotNumber;
  readonly contestationDeadlineMs: bigint;
  readonly contestationDeadline: UtcTime;
  readonly signatures: MultiSignature;
}

export interface ContestObservedChainInput extends ChainInputBase {
  readonly kind: "ContestObserved";
  readonly observation: ContestObservation;
  readonly onChainTx: Extract<OnChainTx, { kind: "OnContestTx" }>;
  readonly headId: HeadId;
  readonly snapshotNumber: SnapshotNumber;
  readonly contestationDeadlineMs: bigint;
  readonly contestationDeadline: UtcTime;
  readonly contesters: readonly Uint8Array[];
  readonly signatures: MultiSignature;
}

export interface FanoutObservedChainInput extends ChainInputBase {
  readonly kind: "FanoutObserved";
  readonly observation: FanoutObservation | PartialFanoutObservation | FinalPartialFanoutObservation;
  readonly onChainTx: Extract<OnChainTx, { kind: "OnFanoutTx" | "OnPartialFanoutTx" }>;
  readonly variant: "Fanout" | "PartialFanout" | "FinalPartialFanout";
  readonly headId: HeadId;
  /** Full/final fanout payouts; empty for a partial fanout. */
  readonly fanoutUTxO: SnapshotUTxO;
  /** Partial-fanout distributed outputs; empty for full/final fanout. */
  readonly distributedOutputs: SnapshotUTxO;
}

export type ChainInput =
  | HeadOpenedChainInput
  | CommitObservedChainInput
  | DepositObservedChainInput
  | RecoverObservedChainInput
  | DecrementObservedChainInput
  | CloseObservedChainInput
  | ContestObservedChainInput
  | FanoutObservedChainInput;

function signaturesOf(observed: ObservedMultiSignature): MultiSignature {
  return { signatures: observed.signatures.map((sig) => new Uint8Array(sig)) };
}

/**
 * `convertObservation TimeHandle` (Hydra/Chain/Direct/Handlers.hs): map a
 * slice-20 HeadObservation to HeadLogic `OnChainTx`, or null for NoHeadTx.
 * Deposit `created` (a slot) converts to UTCTime through the TimeHandle;
 * deposit deadline is POSIX ms converted directly.
 */
export function observationToOnChainTx(
  observation: HeadObservation,
  timeHandle: TimeHandle,
): OnChainTx | null {
  switch (observation.tag) {
    case "NoHeadTx":
      return null;
    case "Init":
      return {
        kind: "OnInitTx",
        headId: new HeadId(observation.headId),
        headSeed: new HeadLogicHeadSeed(observation.headSeed),
        headParameters: observation.headParameters,
        participants: observation.participants.map((p) => new HeadLogicOnChainId(p.bytes)),
      };
    case "Deposit":
      return {
        kind: "OnDepositTx",
        headId: new HeadId(observation.headId),
        depositTxId: new Uint8Array(observation.depositTxId),
        deposited: observation.deposited,
        created: slotToUtcTime(observation.created, timeHandle),
        deadline: utcTimeFromPosixMillis(observation.deadline),
      };
    case "Recover":
      return {
        kind: "OnRecoverTx",
        headId: new HeadId(observation.headId),
        recoveredTxId: new Uint8Array(observation.recoveredTxId),
        recoveredUTxO: observation.recoveredUTxO,
      };
    case "Increment":
      return {
        kind: "OnIncrementTx",
        headId: new HeadId(observation.headId),
        newVersion: observation.newVersion,
        depositTxId: new Uint8Array(observation.depositTxId),
        snapshotNumber: observation.snapshotNumber,
        signatures: signaturesOf(observation.signatures),
      };
    case "Decrement":
      return {
        kind: "OnDecrementTx",
        headId: new HeadId(observation.headId),
        newVersion: observation.newVersion,
        distributedUTxO: observation.distributedUTxO,
        snapshotNumber: observation.snapshotNumber,
        signatures: signaturesOf(observation.signatures),
      };
    case "Close":
      return {
        kind: "OnCloseTx",
        headId: new HeadId(observation.headId),
        snapshotNumber: observation.snapshotNumber,
        contestationDeadline: utcTimeFromPosixMillis(observation.contestationDeadline),
        signatures: signaturesOf(observation.signatures),
      };
    case "Contest":
      return {
        kind: "OnContestTx",
        headId: new HeadId(observation.headId),
        snapshotNumber: observation.snapshotNumber,
        contestationDeadline: utcTimeFromPosixMillis(observation.contestationDeadline),
        signatures: signaturesOf(observation.signatures),
      };
    case "Fanout":
      return {
        kind: "OnFanoutTx",
        headId: new HeadId(observation.headId),
        fanoutUTxO: observation.fanoutUTxO,
      };
    case "FinalPartialFanout":
      return {
        kind: "OnFanoutTx",
        headId: new HeadId(observation.headId),
        fanoutUTxO: observation.fanoutUTxO,
      };
    case "PartialFanout":
      return {
        kind: "OnPartialFanoutTx",
        headId: new HeadId(observation.headId),
        distributedOutputs: observation.distributedOutputs,
      };
  }
}

export interface ChainInputContext {
  readonly txId: Uint8Array;
  readonly chainPoint: ChainPoint;
  readonly chainState: ChainStateAt;
  readonly timeHandle: TimeHandle;
}

/**
 * Classify a slice-20 HeadObservation into the chain-level ChainInput.
 * Returns null for NoHeadTx (non-hydra / phase-2-invalid tx).
 */
export function chainInputFromObservation(
  observation: HeadObservation,
  context: ChainInputContext,
): ChainInput | null {
  const onChainTx = observationToOnChainTx(observation, context.timeHandle);
  if (onChainTx === null) return null;
  const base = {
    txId: new Uint8Array(context.txId),
    chainPoint: context.chainPoint,
    chainState: context.chainState,
    observation,
    onChainTx,
  };

  switch (observation.tag) {
    case "Init":
      return {
        ...base,
        kind: "HeadOpened",
        observation,
        onChainTx: onChainTx as Extract<OnChainTx, { kind: "OnInitTx" }>,
        headId: new HeadId(observation.headId),
        headSeed: new LogicSeed(observation.headSeed),
        headParameters: observation.headParameters,
        participants: observation.participants.map((p) => new HeadLogicOnChainId(p.bytes)),
      };
    case "Increment":
      return {
        ...base,
        kind: "CommitObserved",
        observation,
        onChainTx: onChainTx as Extract<OnChainTx, { kind: "OnIncrementTx" }>,
        headId: new HeadId(observation.headId),
        depositTxId: new Uint8Array(observation.depositTxId),
        newVersion: observation.newVersion,
        snapshotNumber: observation.snapshotNumber,
        deposited: observation.deposited,
        signatures: signaturesOf(observation.signatures),
      };
    case "Deposit":
      return {
        ...base,
        kind: "DepositObserved",
        observation,
        onChainTx: onChainTx as Extract<OnChainTx, { kind: "OnDepositTx" }>,
        headId: new HeadId(observation.headId),
        depositTxId: new Uint8Array(observation.depositTxId),
        deposited: observation.deposited,
        createdSlot: observation.created,
        created: slotToUtcTime(observation.created, context.timeHandle),
        deadlineMs: observation.deadline,
        deadline: utcTimeFromPosixMillis(observation.deadline),
      };
    case "Recover":
      return {
        ...base,
        kind: "RecoverObserved",
        observation,
        onChainTx: onChainTx as Extract<OnChainTx, { kind: "OnRecoverTx" }>,
        headId: new HeadId(observation.headId),
        recoveredTxId: new Uint8Array(observation.recoveredTxId),
        recoveredUTxO: observation.recoveredUTxO,
      };
    case "Decrement":
      return {
        ...base,
        kind: "DecrementObserved",
        observation,
        onChainTx: onChainTx as Extract<OnChainTx, { kind: "OnDecrementTx" }>,
        headId: new HeadId(observation.headId),
        newVersion: observation.newVersion,
        distributedUTxO: observation.distributedUTxO,
        snapshotNumber: observation.snapshotNumber,
        signatures: signaturesOf(observation.signatures),
      };
    case "Close":
      return {
        ...base,
        kind: "CloseObserved",
        observation,
        onChainTx: onChainTx as Extract<OnChainTx, { kind: "OnCloseTx" }>,
        headId: new HeadId(observation.headId),
        snapshotNumber: observation.snapshotNumber,
        contestationDeadlineMs: observation.contestationDeadline,
        contestationDeadline: utcTimeFromPosixMillis(observation.contestationDeadline),
        signatures: signaturesOf(observation.signatures),
      };
    case "Contest":
      return {
        ...base,
        kind: "ContestObserved",
        observation,
        onChainTx: onChainTx as Extract<OnChainTx, { kind: "OnContestTx" }>,
        headId: new HeadId(observation.headId),
        snapshotNumber: observation.snapshotNumber,
        contestationDeadlineMs: observation.contestationDeadline,
        contestationDeadline: utcTimeFromPosixMillis(observation.contestationDeadline),
        contesters: observation.contesters.map((c) => new Uint8Array(c)),
        signatures: signaturesOf(observation.signatures),
      };
    case "Fanout":
      return {
        ...base,
        kind: "FanoutObserved",
        observation,
        onChainTx: onChainTx as Extract<OnChainTx, { kind: "OnFanoutTx" | "OnPartialFanoutTx" }>,
        variant: "Fanout",
        headId: new HeadId(observation.headId),
        fanoutUTxO: observation.fanoutUTxO,
        distributedOutputs: [],
      };
    case "PartialFanout":
      return {
        ...base,
        kind: "FanoutObserved",
        observation,
        onChainTx: onChainTx as Extract<OnChainTx, { kind: "OnFanoutTx" | "OnPartialFanoutTx" }>,
        variant: "PartialFanout",
        headId: new HeadId(observation.headId),
        fanoutUTxO: [],
        distributedOutputs: observation.distributedOutputs,
      };
    case "FinalPartialFanout":
      return {
        ...base,
        kind: "FanoutObserved",
        observation,
        onChainTx: onChainTx as Extract<OnChainTx, { kind: "OnFanoutTx" | "OnPartialFanoutTx" }>,
        variant: "FinalPartialFanout",
        headId: new HeadId(observation.headId),
        fanoutUTxO: observation.fanoutUTxO,
        distributedOutputs: [],
      };
    case "NoHeadTx":
      return null;
  }
}

/** Extract the OnChainTx from a classified ChainInput (frozen copy). */
export function chainInputToOnChainTx(input: ChainInput): OnChainTx {
  return input.onChainTx;
}

// ---------------------------------------------------------------------------
// Produced UTxO + hasRequiredOutput guard
// ---------------------------------------------------------------------------

/**
 * `utxoFromTx` filtered to Conway-compatible outputs (`compatibleUTxO`):
 * Conway outputs stay; a Dijkstra output carrying a Plutus V4 reference script
 * is unrepresentable in Conway and is dropped (Haskell `toHeadOutput`).
 */
export function utxoFromObservedTx(tx: ObservedTx): UTxO[] {
  const id = new Hash32(tx.txId);
  const entries: UTxO[] = [];
  for (let index = 0; index < tx.outputs.length; index += 1) {
    const out = tx.outputs[index]!;
    if (tx.era === "dijkstra" && out.refScript?.type === ScriptType.PlutusV4) continue;
    entries.push(
      new UTxO({
        utxoRef: new TxOutRef({ id, index }),
        resolved: observedOutputToTxOut(out),
      }),
    );
  }
  return entries;
}

function refKeyOf(txId: Uint8Array, index: number): string {
  return `${bytesToHex(txId)}#${index}`;
}

function utxoRefKey(entry: UTxO): string {
  return entry.utxoRef.toString().toLowerCase();
}

function producedHasDepositOutput(produced: readonly UTxO[], depositTxId: TxId): boolean {
  const wanted = refKeyOf(depositTxId, 0).toLowerCase();
  return produced.some((entry) => utxoRefKey(entry) === wanted);
}

function producedKeepsHead(produced: readonly UTxO[], headId: HeadId): boolean {
  for (const entry of produced) {
    const out = entry.resolved;
    if (!isHeadScriptOutput(out)) continue;
    const token = findStateTokenOfValue(out.value);
    if (token === null) continue;
    if (token.length === headId.bytes.length) {
      let equal = true;
      for (let i = 0; i < token.length; i += 1) {
        if (token[i] !== headId.bytes[i]) {
          equal = false;
          break;
        }
      }
      if (equal) return true;
    }
  }
  return false;
}

/**
 * `hasRequiredOutput :: OnChainTx Tx -> UTxO -> Bool`: never announce a
 * transition without retaining the output needed to follow it.
 *  - OnDepositTx: produced must contain the deposit output (depositTxId#0);
 *  - OnInit/Increment/Decrement/Close/Contest/PartialFanout: produced keeps
 *    the continuing νHead output carrying this head's state token;
 *  - OnFanoutTx (Fanout & FinalPartialFanout) and OnRecoverTx: always true.
 */
export function hasRequiredOutput(onChainTx: OnChainTx, produced: readonly UTxO[]): boolean {
  switch (onChainTx.kind) {
    case "OnDepositTx":
      return producedHasDepositOutput(produced, onChainTx.depositTxId);
    case "OnInitTx":
    case "OnIncrementTx":
    case "OnDecrementTx":
    case "OnCloseTx":
    case "OnContestTx":
    case "OnPartialFanoutTx":
      return producedKeepsHead(produced, onChainTx.headId);
    case "OnFanoutTx":
    case "OnRecoverTx":
      return true;
  }
}

// ---------------------------------------------------------------------------
// Observation state + deposit tracking (mirrors NodeState/Deposits machine)
// ---------------------------------------------------------------------------

export interface ChainObservationState {
  readonly network: Network;
  readonly history: ChainStateHistory;
  /** Tracked deposit lifecycle (DepositRecorded -> consumed on commit/recover). */
  readonly deposits: TrackedDeposits;
}

export interface InitialObservationStateArgs {
  readonly network: Network;
  readonly initialChainState?: ChainStateAt;
  readonly initialDeposits?: TrackedDeposits;
}

/** Empty chain observation state: initial ChainStateAt (empty UTxO, no point). */
export function initialObservationState(args: InitialObservationStateArgs): ChainObservationState {
  const chainState = args.initialChainState ?? initialChainState();
  return {
    network: args.network,
    history: initHistory(chainState),
    deposits: args.initialDeposits ?? new Map(),
  };
}

/** Current `ChainStateAt` (head of the history). */
export function currentObservationChainState(state: ChainObservationState): ChainStateAt {
  return currentState(state.history);
}

/** Derived on-chain ChainState (Idle/Open/Closed) from the current spendable UTxO. */
export function currentObservationChainStateModel(
  state: ChainObservationState,
  options: { readonly seedTxIn?: TxOutRef | null } = {},
): ChainState {
  return chainStateOf(currentObservationChainState(state).spendableUTxO, options);
}

/** Pending deposits view (tracked deposits not consumed yet). */
export function observationPendingDeposits(state: ChainObservationState): PendingDeposits {
  return pendingFromTracked(state.deposits);
}

/** Chain queries (registry UTxOs, head datum, pending deposits, pparams, genesis, time inputs). */
export function queryObservationChain(
  state: ChainObservationState,
  inputs: Omit<ChainQueryInputs, "chainState" | "pendingDeposits"> = {},
): ChainQueryResult {
  return queryChain({
    ...inputs,
    chainState: currentObservationChainState(state),
    pendingDeposits: observationPendingDeposits(state),
  });
}

function alterDeposits(
  deposits: TrackedDeposits,
  key: string,
  fn: (current: TrackedDeposit | undefined) => TrackedDeposit | undefined,
): TrackedDeposits {
  const out = new Map(deposits);
  const next = fn(out.get(key));
  if (next === undefined) out.delete(key);
  else out.set(key, next);
  return out;
}

function depositRecorded(
  deposits: TrackedDeposits,
  slot: ChainSlot,
  txId: TxId,
  deposit: Deposit,
): TrackedDeposits {
  const pruned = pruneConsumedDeposits(slot, deposits);
  return alterDeposits(pruned, bytesToHex(txId), recordTrackedDeposit(slot, deposit));
}

function depositConsumed(
  deposits: TrackedDeposits,
  slot: ChainSlot,
  txId: TxId,
): TrackedDeposits {
  const pruned = pruneConsumedDeposits(slot, deposits);
  return alterDeposits(pruned, bytesToHex(txId), consumeTrackedDeposit(slot));
}

function updateDepositsForInput(
  deposits: TrackedDeposits,
  input: ChainInput,
): TrackedDeposits {
  const slot = chainStateSlot(input.chainState);
  switch (input.kind) {
    case "DepositObserved":
      return depositRecorded(deposits, slot, input.depositTxId, {
        headId: input.headId,
        deposited: input.deposited,
        created: input.created,
        deadline: input.deadline,
        status: "Inactive",
      });
    case "CommitObserved":
      return depositConsumed(deposits, slot, input.depositTxId);
    case "RecoverObserved":
      return depositConsumed(deposits, slot, input.recoveredTxId);
    default:
      return deposits;
  }
}

// ---------------------------------------------------------------------------
// observeBlock (rollForward of decoded blocks)
// ---------------------------------------------------------------------------

export interface ObserveBlockOptions {
  /** Chain point of the block (slot + header hash from the backend header). */
  readonly point: ChainPoint;
  /** Slot-time conversion handle (needed for Tick + Deposit.created). */
  readonly timeHandle: TimeHandle;
  /** Block era override when passing raw block bytes is ambiguous. */
  readonly era?: Era;
}

export type DroppedReason = "unsupported_observation_output";

export interface ObservedTxResult {
  readonly txId: Uint8Array;
  readonly observation: HeadObservation;
  readonly notAnInitReason: NotAnInitReason | null;
  readonly onChainTx: OnChainTx | null;
  readonly input: ChainInput | null;
  readonly newChainState: ChainStateAt | null;
  readonly droppedReason: DroppedReason | null;
}

export interface BlockObservationResult {
  readonly block: DecodedBlock;
  readonly point: ChainPoint;
  readonly results: readonly ObservedTxResult[];
  readonly inputs: readonly ChainInput[];
  readonly chainEvents: readonly ChainEvent[];
  readonly tick: Extract<ChainEvent, { kind: "Tick" }> | null;
  readonly state: ChainObservationState;
  readonly chainState: ChainState;
}

function headIdLog(input: ChainInput | null): string {
  return input === null ? "none" : bytesToHex(input.headId.bytes);
}

/**
 * Observe every tx in a decoded Conway/Dijkstra block against the current
 * ChainStateAt. Mirrors Direct `onRollForward` + `maybeObserveSomeTx`:
 *  - each non-NoHeadTx observation that passes `hasRequiredOutput` pushes
 *    `ChainStateAt { replaceOutputs(txIns' tx) produced spendableUTxO, recordedAt = Just point }`
 *    and yields an `Observation` ChainEvent + classified ChainInput;
 *  - NoHeadTx (or a dropped unsupported-output observation) leaves the
 *    chain state and ChainInput list untouched (no-op);
 *  - after the txs, a ChainPoint emits `Tick { chainTime, chainPoint }`.
 */
export function observeBlock(
  state: ChainObservationState,
  blockInput: DecodedBlock | Uint8Array,
  options: ObserveBlockOptions,
): BlockObservationResult {
  const block =
    blockInput instanceof Uint8Array
      ? decodeBlockTransactions(blockInput, options.era)
      : blockInput;
  const point = options.point;
  if (point.kind === "ChainPoint" && point.slot !== block.slot) {
    throw new ChainObservationError(
      `block point slot ${point.slot.toString()} does not match block slot ${block.slot.toString()}`,
    );
  }

  let history = state.history;
  let deposits = state.deposits;
  const results: ObservedTxResult[] = [];
  const inputs: ChainInput[] = [];
  const chainEvents: ChainEvent[] = [];

  for (let txIndex = 0; txIndex < block.transactions.length; txIndex += 1) {
    const tx = block.transactions[txIndex]!;
    const current = currentState(history);
    const { observation, notAnInitReason } = observeHeadTxWithReason(
      state.network,
      current.spendableUTxO,
      tx,
    );
    const onChainTx = observationToOnChainTx(observation, options.timeHandle);
    if (onChainTx === null) {
      results.push({
        txId: new Uint8Array(tx.txId),
        observation,
        notAnInitReason,
        onChainTx: null,
        input: null,
        newChainState: null,
        droppedReason: null,
      });
      console.log(
        `event=chain_observe_tx era=${block.era} slot=${block.slot.toString()} ` +
          `block_no=${block.blockNumber.toString()} tx=${bytesToHex(tx.txId)} ` +
          `tag=${observation.tag} input=none head_id=none reason=none ok=true`,
      );
      continue;
    }

    const produced = utxoFromObservedTx(tx);
    if (produced.length < tx.outputs.length && !hasRequiredOutput(onChainTx, produced)) {
      results.push({
        txId: new Uint8Array(tx.txId),
        observation,
        notAnInitReason,
        onChainTx: null,
        input: null,
        newChainState: null,
        droppedReason: "unsupported_observation_output",
      });
      console.log(
        `event=chain_observe_tx era=${block.era} slot=${block.slot.toString()} ` +
          `block_no=${block.blockNumber.toString()} tx=${bytesToHex(tx.txId)} ` +
          `tag=${observation.tag} input=none head_id=none reason=unsupported_observation_output ok=false`,
      );
      continue;
    }

    const newChainState: ChainStateAt = {
      spendableUTxO: replaceOutputs(tx.inputs, produced, current.spendableUTxO),
      recordedAt: point,
    };
    history = pushNewState(newChainState, history);
    const input = chainInputFromObservation(observation, {
      txId: tx.txId,
      chainPoint: point,
      chainState: newChainState,
      timeHandle: options.timeHandle,
    });
    if (input === null) {
      throw new ChainObservationError("observationToOnChainTx returned an event but chainInput is null");
    }
    deposits = updateDepositsForInput(deposits, input);
    inputs.push(input);
    chainEvents.push({ kind: "Observation", observedTx: onChainTx, newChainState });
    results.push({
      txId: new Uint8Array(tx.txId),
      observation,
      notAnInitReason,
      onChainTx,
      input,
      newChainState,
      droppedReason: null,
    });
    console.log(
      `event=chain_observe_tx era=${block.era} slot=${block.slot.toString()} ` +
        `block_no=${block.blockNumber.toString()} tx=${bytesToHex(tx.txId)} ` +
        `tag=${observation.tag} input=${input.kind} head_id=${headIdLog(input)} ` +
        `spendable=${newChainState.spendableUTxO.length} reason=${notAnInitReason ?? "none"} ok=true`,
    );
  }

  let tick: Extract<ChainEvent, { kind: "Tick" }> | null = null;
  if (point.kind === "ChainPoint") {
    tick = {
      kind: "Tick",
      chainTime: slotToUtcTime(point.slot, options.timeHandle),
      chainPoint: point,
    };
    chainEvents.push(tick);
    console.log(
      `event=chain_tick slot=${point.slot.toString()} history=${history.history.length} ok=true`,
    );
  }

  const nextState: ChainObservationState = { network: state.network, history, deposits };
  console.log(
    `event=chain_observe_block era=${block.era} slot=${block.slot.toString()} ` +
      `block_no=${block.blockNumber.toString()} txs=${block.transactions.length} ` +
      `inputs=${inputs.length} history=${history.history.length} ok=true`,
  );

  return {
    block,
    point,
    results,
    inputs,
    chainEvents,
    tick,
    state: nextState,
    chainState: chainStateOf(currentState(history).spendableUTxO),
  };
}

// ---------------------------------------------------------------------------
// rollBackward (rollback by truncation)
// ---------------------------------------------------------------------------

export interface ChainRollbackOptions {
  /** Slot-time conversion handle for the Rollback chainTime. */
  readonly timeHandle: TimeHandle;
}

export interface RollbackObservationResult {
  readonly state: ChainObservationState;
  readonly chainEvent: Extract<ChainEvent, { kind: "Rollback" }>;
  readonly rollbackPoint: ChainPoint;
  readonly rollbackSlot: ChainSlot;
  /** Current chain state after the truncation (restored previous state). */
  readonly rolledBackChainState: ChainStateAt;
  readonly history: ChainStateHistory;
  readonly chainState: ChainState;
}

/**
 * `onRollBackward point`: truncate the ChainStateHistory by the rollback
 * ChainSlot (`dropWhile slot > rollbackSlot`, `defaultChainState` fallback) and
 * rewind tracked deposits (drop deposits recorded after the slot, clear
 * consumptions after the slot). `chainTime` is the slot start converted
 * through the TimeHandle.
 */
export function rollBackward(
  state: ChainObservationState,
  point: ChainPoint,
  options: ChainRollbackOptions,
): RollbackObservationResult {
  const rollbackSlot = chainPointSlot(point);
  const rolledBackHistory = rollbackHistory(rollbackSlot, state.history);
  const restored = currentState(rolledBackHistory);
  const chainTime = slotToUtcTime(rollbackSlot, options.timeHandle);

  const deposits = new Map<string, TrackedDeposit>();
  for (const [key, tracked] of state.deposits) {
    const next = rollbackTrackedDeposit(rollbackSlot, tracked);
    if (next !== undefined) deposits.set(key, next);
  }

  const nextState: ChainObservationState = {
    network: state.network,
    history: rolledBackHistory,
    deposits,
  };
  const chainEvent: Extract<ChainEvent, { kind: "Rollback" }> = {
    kind: "Rollback",
    chainTime,
    rolledBackChainState: restored,
  };

  console.log(
    `event=chain_rollback point_slot=${rollbackSlot.toString()} ` +
      `restored_slot=${chainStateSlot(restored).toString()} ` +
      `history=${rolledBackHistory.history.length} deposits=${deposits.size} ok=true`,
  );

  return {
    state: nextState,
    chainEvent,
    rollbackPoint: point,
    rollbackSlot,
    rolledBackChainState: restored,
    history: rolledBackHistory,
    chainState: chainStateOf(restored.spendableUTxO),
  };
}

// Re-export shared types to make the observation module a one-stop import.
export type { ChainState, ChainStateAtAlias };
