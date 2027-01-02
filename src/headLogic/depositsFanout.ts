/**
 * Slice 25 — HeadLogic deposits + fanout / settlement rules.
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0), read from the pinned local hydra-src checkout because all
 * four slice research URLs returned HTTP 404 on the trailing-backtick path:
 *   - Hydra/HeadLogic/Rules/Chain/Deposits.hs   (deposit status/activation/expiry,
 *     updateDepositStates, maybeRequestDepositSnapshot, handleDepositObservation)
 *   - Hydra/HeadLogic/Rules/Chain/Fanout.hs     (on*ChainFanoutTx, partial fanout
 *     observation, onFanoutPostTxError revert guard)
 *   - Hydra/HeadLogic/Fanout/Plan.hs            (fullPlan / closedSelectionPlan /
 *     remainingSelectionPlan / select / plan / planChange / planTransaction)
 *   - Hydra/HeadLogic/Fanout/Selection.hs       (nextFanoutStep, fanoutTransaction,
 *     effectiveCommitDecommit, mkFullFanoutTx, fanoutUTxOFromSnapshot,
 *     currentFanoutStep, matchesFanoutStep, recordedSelectionMode)
 *   - Hydra/HeadLogic/Fanout/Outputs.hs         (removeDistributedOutputs,
 *     nullOutputs, isSubMultisetOf, sameOutputs)
 *   - Hydra/HeadLogic/Rules/Fanout.hs           (emitFanoutStep, repostFanoutStep)
 *   - Hydra/HeadLogic/Rules/Client/Fanout.hs    (ValidateSelection -> RecordIntent
 *     -> PostStep -> Finished workflow)
 *   - Hydra/HeadLogic/Rules/Client/Recover.hs   (handleRecover)
 *   - Hydra/HeadLogic/Rules/Chain.hs dispatch + PostTxError handling (Stale ignored,
 *     FanoutProgress revert/report, otherwise PostTxOnChainFailed)
 *
 * Fanout batch size: the deployed CRS has 30 G2 points, so a fanout tx carries at
 * most deployedFanoutBatchSize = 29 outputs (slice 19 buildPartialFanoutTx and
 * Hydra.Chain.Direct.Handlers.findFittingFanoutTx enforce the same limit). The
 * HeadLogic planner emits the logical step; `splitFanoutBatches` /
 * `boundFanoutSelection` expose the 29-output chunking used by the chain layer.
 *
 * Purity: no IO imports; rules are Program generators over the interpreter's
 * Change / Emit / TraceBoolean / Reject instructions.
 */
import { Cbor, type CborObj } from "@harmoniclabs/cbor";
import { UTxO, type TxOut } from "@harmoniclabs/cardano-ledger-ts";
import { DEPLOYED_FANOUT_BATCH_SIZE } from "../accumulator/g2Datum";
import type { CRS } from "../accumulator/crs";
import { bytesToHex } from "../crypto/hydraKeys";
import type { HeadId, SnapshotNumber, SnapshotVersion, TxId } from "../wire/headTypes";
import type { ConfirmedSnapshot, SnapshotUTxO } from "../wire/snapshot";
import {
  awaitingSelection,
  autoDrain,
  bytesEqual,
  distributingSelection,
  sortUTxO,
  txIdKey,
  utcTimeFromPosixMillis,
  utcTimeToPosixSeconds,
  utxoUnion,
  utxoWithoutUTxO,
  type ChainEvent,
  type ChainSlot,
  type ChainStateAt,
  type ClientInput,
  type Deposit,
  type DepositStatus,
  type FanoutMode,
  type HeadSeed,
  type Input,
  type LogicError,
  type NominalDiffTime,
  type OnChainFanoutDatum,
  type OnChainTx,
  type PendingDeposits,
  type PostChainTx,
  type PostTxError,
  type StateChanged,
  type SyncedStatus,
  type UtcTime,
} from "./types";
import {
  closedToPartialFanout,
  finalizedDepositTxId,
  getSnapshot,
  sameOutputs as stateSameOutputs,
  snapshotInFlight,
  utxoEqualsLists,
  type ClosedState,
  type CoordinatedHeadState,
  type HeadState,
  type OpenState,
  type PartialFanoutState,
} from "./state";
import {
  buildRequest,
  decommitStatus,
  isLeader,
  progChange,
  progEmit,
  progReject,
  progTrace,
  requestMessage,
  settlingCommitAtPeriod,
  type ProgramGen,
  type RequestContext,
  type RuleEnvironment,
  type SnapshotRequest,
} from "./openSnapshot";
import {
  handleChainInputProgram,
  sendSnapshotProposal,
  type ChainRuleEnvironment,
} from "./closeContest";

// ---------------------------------------------------------------------------
// Constants / environment
// ---------------------------------------------------------------------------

/** Deployed fanout batch size (`deployedFanoutBatchSize = defaultItems - 1 = 29`). */
export const FANOUT_BATCH_SIZE: number = DEPLOYED_FANOUT_BATCH_SIZE;

/** Default `deposit-activation` (Hydra.Options.defaultDepositActivation = 3600s). */
export const DEFAULT_DEPOSIT_ACTIVATION: NominalDiffTime = 3_600_000_000_000_000n;

/** RuleEnvironment with the optional `depositActivation` (slice 24 ChainRuleEnvironment). */
export type DepositRuleEnvironment = RuleEnvironment & {
  readonly depositActivation?: NominalDiffTime;
};

// ---------------------------------------------------------------------------
// UTCTime arithmetic in exact NominalDiffTime picoseconds
// ---------------------------------------------------------------------------

function floorDivBig(a: bigint, b: bigint): bigint {
  const q = a / b;
  const r = a % b;
  return r !== 0n && r < 0n !== b < 0n ? q - 1n : q;
}

/** Exact POSIX picoseconds of a UTCTime (same as closeContest.utcTimeToPosixPicos). */
function utcTimeToPosixPicos(time: UtcTime): bigint {
  return utcTimeToPosixSeconds(time) * 1_000_000_000_000n + (time.picos % 1_000_000_000_000n);
}

/** `addUTCTime delta time` with full picosecond precision. */
function addUtcTimePicos(time: UtcTime, delta: NominalDiffTime): UtcTime {
  const target = utcTimeToPosixPicos(time) + delta;
  const sec = floorDivBig(target, 1_000_000_000_000n);
  const remPicos = target - sec * 1_000_000_000_000n;
  const base = utcTimeFromPosixMillis(sec * 1000n);
  return { ...base, picos: base.picos + remPicos };
}

function utcStrictlyBefore(a: UtcTime, b: UtcTime): boolean {
  return utcTimeToPosixPicos(a) < utcTimeToPosixPicos(b);
}

// ---------------------------------------------------------------------------
// Deposits (Rules/Chain/Deposits.hs)
// ---------------------------------------------------------------------------

/** `depositActivationTime env deposit = addUTCTime depositActivation deposit.created`. */
export function depositActivationTime(env: DepositRuleEnvironment, deposit: Deposit): UtcTime {
  const activation = env.depositActivation ?? DEFAULT_DEPOSIT_ACTIVATION;
  return addUtcTimePicos(deposit.created, activation);
}

/**
 * `determineStatus deposit`:
 *   chainTime > deadline - depositPeriod  -> Expired
 *   chainTime > created + depositActivation -> Active
 *   otherwise -> Inactive (strict boundaries; Expired tested first)
 */
export function nextDepositStatus(
  env: DepositRuleEnvironment,
  deposit: Deposit,
  chainTime: UtcTime,
): DepositStatus {
  const expiryBoundary = addUtcTimePicos(deposit.deadline, -env.depositPeriod);
  if (utcTimeToPosixPicos(chainTime) > utcTimeToPosixPicos(expiryBoundary)) return "Expired";
  const activationBoundary = depositActivationTime(env, deposit);
  if (utcTimeToPosixPicos(chainTime) > utcTimeToPosixPicos(activationBoundary)) return "Active";
  return "Inactive";
}

function sortedDepositKeys(pendingDeposits: PendingDeposits): string[] {
  return [...pendingDeposits.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/** `determineNextDepositStatus env pendingDeposits chainTime`. */
export function determineNextDepositStatus(
  env: DepositRuleEnvironment,
  pendingDeposits: PendingDeposits,
  chainTime: UtcTime,
): PendingDeposits {
  const next = new Map<string, Deposit>();
  for (const key of sortedDepositKeys(pendingDeposits)) {
    const deposit = pendingDeposits.get(key)!;
    next.set(key, { ...deposit, status: nextDepositStatus(env, deposit, chainTime) });
  }
  return next;
}

/**
 * `updateDepositStates env pendingDeposits chainTime`:
 * emits DepositActivated (then DepositExpired) in ascending TxId order for
 * status changes, and returns `nextActive <> nextExpired <> pendingDeposits`
 * (left-biased Haskell Map union; an unchanged pending value wins over an
 * Inactive determination, exactly as the union does).
 */
export function* updateDepositStates(
  env: DepositRuleEnvironment,
  pendingDeposits: PendingDeposits,
  chainTime: UtcTime,
): ProgramGen<PendingDeposits> {
  const keys = sortedDepositKeys(pendingDeposits);
  const nextDeposits = determineNextDepositStatus(env, pendingDeposits, chainTime);
  const newActive: Array<{ key: string; deposit: Deposit }> = [];
  const newExpired: Array<{ key: string; deposit: Deposit }> = [];
  for (const key of keys) {
    const before = pendingDeposits.get(key)!;
    const after = nextDeposits.get(key)!;
    if (after.status === "Active" && before.status !== "Active") {
      newActive.push({ key, deposit: after });
    } else if (after.status === "Expired" && before.status !== "Expired") {
      newExpired.push({ key, deposit: after });
    }
  }
  for (const { key, deposit } of newActive) {
    yield* progChange({
      kind: "DepositActivated",
      depositTxId: hexBytesOfKey(key),
      chainTime,
      deposit,
    });
  }
  for (const { key, deposit } of newExpired) {
    yield* progChange({
      kind: "DepositExpired",
      depositTxId: hexBytesOfKey(key),
      chainTime,
      deposit,
    });
  }
  const nextActive = new Map<string, Deposit>();
  const nextExpired = new Map<string, Deposit>();
  for (const key of keys) {
    const after = nextDeposits.get(key)!;
    if (after.status === "Active") nextActive.set(key, after);
    else if (after.status === "Expired") nextExpired.set(key, after);
  }
  // nextActive <> nextExpired <> pendingDeposits (left-biased union)
  const result = new Map<string, Deposit>();
  for (const key of keys) {
    const a = nextActive.get(key);
    if (a !== undefined) {
      result.set(key, a);
      continue;
    }
    const e = nextExpired.get(key);
    if (e !== undefined) {
      result.set(key, e);
      continue;
    }
    result.set(key, pendingDeposits.get(key)!);
  }
  return result;
}

function hexBytesOfKey(key: string): TxId {
  return Uint8Array.from(Buffer.from(key, "hex"));
}

function depositsWithOutputs(pendingDeposits: PendingDeposits): PendingDeposits {
  const filtered = new Map<string, Deposit>();
  for (const key of sortedDepositKeys(pendingDeposits)) {
    const deposit = pendingDeposits.get(key)!;
    if (deposit.deposited.length > 0) filtered.set(key, deposit);
  }
  return filtered;
}

function currentRequestContext(
  depositPeriod: NominalDiffTime,
  now: UtcTime,
  deposits: PendingDeposits,
  chs: CoordinatedHeadState,
): RequestContext {
  const prev = getSnapshot(chs.confirmedSnapshot);
  return {
    contextVersion: chs.version,
    contextSnapshot: prev,
    contextTransactions: [...chs.localTxs],
    contextDeposits: deposits,
    contextSelectedDeposit: chs.currentDepositTxId,
    contextDecommit: decommitStatus(chs.version, prev, chs.decommitTx),
    contextSettlingCommit: settlingCommitAtPeriod(depositPeriod, chs.version, now, deposits, prev),
  };
}

function requestDepositTxId(request: SnapshotRequest): TxId | null {
  return request.selectedDeposit;
}

/**
 * `maybeRequestDepositSnapshot env chainTime pendingDeposits open`:
 * only the leader with no snapshot in flight; ContinueCommit waits; DropCommit
 * sends the built request; otherwise a selected deposit with no decommitTx or a
 * ReadyToDecommit sends the request. Uses `fst <$> buildRequest`, ignoring the
 * `useful` flag exactly like the Haskell rule.
 */
export function* maybeRequestDepositSnapshot(
  env: DepositRuleEnvironment,
  chainTime: UtcTime,
  pendingDeposits: PendingDeposits,
  open: OpenState,
): ProgramGen<void> {
  const chs = open.coordinatedHeadState;
  const nextSn: SnapshotNumber = getSnapshot(chs.confirmedSnapshot).number + 1n;
  if (snapshotInFlight(chs.seenSnapshot) || !isLeader(open.parameters, env.party, nextSn)) {
    return;
  }
  const deposits = depositsWithOutputs(pendingDeposits);
  const context = currentRequestContext(env.depositPeriod, chainTime, deposits, chs);
  const settling = context.contextSettlingCommit;
  // Haskell laziness: `(Just (ContinueCommit _), _) -> pure ()` never forces the
  // built request (so invalid local txs do not matter while a commit settles).
  if (settling !== null && settling.kind === "ContinueCommit") return;
  const built = buildRequest(env.snapshotLimits, context);
  const request = built === null ? null : built.request;

  if (settling !== null && settling.kind === "DropCommit") {
    if (request !== null) yield* sendSnapshotProposal(request);
    return;
  }
  if (settling === null && request !== null) {
    if (requestDepositTxId(request) !== null && chs.decommitTx === null) {
      yield* sendSnapshotProposal(request);
      return;
    }
    if (context.contextDecommit.kind === "ReadyToDecommit") {
      yield* sendSnapshotProposal(request);
      return;
    }
  }
}

function sameRejectUnhandled(event: ChainEvent, headState: HeadState): LogicError {
  const input: Input = { kind: "ChainInput", chainEvent: event };
  return { kind: "UnhandledInput", input, currentHeadState: headState };
}

export interface DepositObservationArgs {
  readonly pendingDeposits: PendingDeposits;
  readonly headState: HeadState;
  readonly observedTx: Extract<OnChainTx, { kind: "OnDepositTx" | "OnRecoverTx" }>;
  readonly newChainState: ChainStateAt;
  readonly event: ChainEvent;
}

/**
 * `handleDepositObservation pendingDeposits st ev`:
 *   - OnDepositTx: Open/Closed/FanoutProgress own head -> DepositRecorded;
 *     on an Open own head with a finalizedCommit whose finalizedDepositTxId is
 *     this depositTxId, also re-emit IncrementTx (rollback erased deposit and
 *     increment; re-post after re-observation, #2741). Idle/Finalized or another
 *     head's deposit -> pure.
 *   - OnRecoverTx: node-level; a pendingDeposits member emits DepositRecovered
 *     (any head), an unrelated deposit is silently ignored.
 *   - anything else -> Reject UnhandledInput ev st.
 */
export function* handleDepositObservation(args: DepositObservationArgs): ProgramGen<void> {
  const { pendingDeposits, headState, observedTx, newChainState, event } = args;
  if (observedTx.kind === "OnDepositTx") {
    const sameHead = (ourHeadId: HeadId): boolean => ourHeadId.equals(observedTx.headId);
    switch (headState.kind) {
      case "Open": {
        const open = headState.state;
        if (!sameHead(open.headId)) return;
        yield* progChange({
          kind: "DepositRecorded",
          chainState: newChainState,
          headId: open.headId,
          depositTxId: observedTx.depositTxId,
          deposited: observedTx.deposited,
          created: observedTx.created,
          deadline: observedTx.deadline,
        });
        const finalized = open.coordinatedHeadState.finalizedCommit;
        if (finalized !== null) {
          const finalizedDeposit = finalizedDepositTxId(finalized);
          if (finalizedDeposit !== null && bytesEqual(finalizedDeposit, observedTx.depositTxId)) {
            yield* progEmit({
              kind: "OnChainEffect",
              postChainTx: {
                kind: "IncrementTx",
                headSeed: open.headSeed,
                headId: open.headId,
                headParameters: open.parameters,
                incrementingSnapshot: finalized.snapshot,
                depositTxId: observedTx.depositTxId,
              },
            });
          }
        }
        return;
      }
      case "Closed": {
        if (!sameHead(headState.state.headId)) return;
        yield* progChange({
          kind: "DepositRecorded",
          chainState: newChainState,
          headId: headState.state.headId,
          depositTxId: observedTx.depositTxId,
          deposited: observedTx.deposited,
          created: observedTx.created,
          deadline: observedTx.deadline,
        });
        return;
      }
      case "FanoutProgress": {
        if (!sameHead(headState.state.headId)) return;
        yield* progChange({
          kind: "DepositRecorded",
          chainState: newChainState,
          headId: headState.state.headId,
          depositTxId: observedTx.depositTxId,
          deposited: observedTx.deposited,
          created: observedTx.created,
          deadline: observedTx.deadline,
        });
        return;
      }
      case "Idle":
      case "Finalized":
        return;
      default:
        break;
    }
    yield* progReject(sameRejectUnhandled(event, headState));
    return;
  }
  // OnRecoverTx: pendingDeposits.member recoveredTxId
  const recoveredTxId = observedTx.recoveredTxId;
  if (pendingDeposits.has(txIdKey(recoveredTxId))) {
    yield* progChange({
      kind: "DepositRecovered",
      chainState: newChainState,
      headId: observedTx.headId,
      depositTxId: recoveredTxId,
      recovered: observedTx.recoveredUTxO,
    });
    return;
  }
  return;
}

// ---------------------------------------------------------------------------
// Fanout outputs (Fanout/Outputs.hs)
// ---------------------------------------------------------------------------

function txOutContentKey(out: TxOut): string {
  const encoded = Cbor.encode((out as unknown as { toCborObj(): CborObj }).toCborObj());
  return bytesToHex(encoded);
}

function outputsOfUTxO(utxo: SnapshotUTxO): TxOut[] {
  return utxo.map((entry) => entry.resolved as unknown as TxOut);
}

/** `removeOneOutputFromUTxO out (UTxO m)`: delete the first (smallest TxIn) equal output. */
export function removeOneOutputFromUTxO(out: TxOut, utxo: SnapshotUTxO): SnapshotUTxO {
  const sorted = sortUTxO(utxo);
  const target = txOutContentKey(out);
  const index = sorted.findIndex((entry) => txOutContentKey(entry.resolved as unknown as TxOut) === target);
  if (index < 0) return utxo;
  return [...sorted.slice(0, index), ...sorted.slice(index + 1)];
}

/** `removeDistributedOutputs outputs utxo`: fold outputs left-to-right, removing one match each. */
export function removeDistributedOutputs(outputs: readonly TxOut[], utxo: SnapshotUTxO): SnapshotUTxO {
  let remaining = sortUTxO(utxo);
  for (const out of outputs) {
    const target = txOutContentKey(out);
    const index = remaining.findIndex((entry) => txOutContentKey(entry.resolved as unknown as TxOut) === target);
    if (index >= 0) {
      remaining = [...remaining.slice(0, index), ...remaining.slice(index + 1)];
    }
  }
  return remaining;
}

/** `nullOutputs`: a UTxO with no outputs. */
export function nullOutputs(utxo: SnapshotUTxO): boolean {
  return utxo.length === 0;
}

/** `isSubMultisetOf a b`: outputs of a are a content sub-multiset of b. */
export function isSubMultisetOf(a: SnapshotUTxO, b: SnapshotUTxO): boolean {
  const removed = removeDistributedOutputs(outputsOfUTxO(a), b);
  return removed.length === b.length - a.length;
}

/** `sameOutputs a b`: equal content multisets, ignoring TxIn names (`a == b` short-circuit). */
export function sameOutputs(a: SnapshotUTxO, b: SnapshotUTxO): boolean {
  return stateSameOutputs(a, b);
}

/** `withoutUTxO`: Haskell Map difference keyed by TxIn (old keys retained on distributed sets). */
function withoutUTxO(a: SnapshotUTxO, b: SnapshotUTxO): SnapshotUTxO {
  return utxoWithoutUTxO(a, b);
}

// ---------------------------------------------------------------------------
// Fanout batch chunking (deployedFanoutBatchSize = 29)
// ---------------------------------------------------------------------------

/** Split a fanout selection into <= batchSize (29) chunks in canonical TxIn order. */
export function splitFanoutBatches<T extends UTxO>(utxos: readonly T[], batchSize: number = FANOUT_BATCH_SIZE): T[][] {
  if (!Number.isInteger(batchSize) || batchSize <= 0) {
    throw new RangeError(`splitFanoutBatches: batchSize must be a positive integer, got ${batchSize}`);
  }
  const sorted = [...utxos].sort((a, b) => UTxO.sort(a, b));
  const batches: T[][] = [];
  for (let i = 0; i < sorted.length; i += batchSize) {
    batches.push(sorted.slice(i, i + batchSize));
  }
  return batches;
}

/** Largest first fanout chunk obeying the 29-output on-chain limit, canonical TxIn order. */
export function boundFanoutSelection(utxo: SnapshotUTxO, batchSize: number = FANOUT_BATCH_SIZE): SnapshotUTxO {
  return sortUTxO(utxo).slice(0, batchSize);
}

// ---------------------------------------------------------------------------
// Fanout selection (Fanout/Selection.hs)
// ---------------------------------------------------------------------------

/** `NextFanoutStep tx` (Fanout/Selection.hs). */
export type NextFanoutStep =
  | { readonly kind: "FinalStep"; readonly stepDistribute: SnapshotUTxO }
  | { readonly kind: "FullFanoutStep" }
  | { readonly kind: "PartialStep"; readonly stepDistribute: SnapshotUTxO; readonly stepProof: SnapshotUTxO };

/**
 * `effectiveCommitDecommit onChainVersion snapshotVersion utxoToCommit utxoToDecommit`:
 * equal versions -> (Nothing, utxoToDecommit); otherwise (utxoToCommit, Nothing).
 */
export function effectiveCommitDecommit(
  onChainVersion: SnapshotVersion,
  snapshotVersion: SnapshotVersion,
  utxoToCommit: SnapshotUTxO | null,
  utxoToDecommit: SnapshotUTxO | null,
): { readonly commit: SnapshotUTxO | null; readonly decommit: SnapshotUTxO | null } {
  if (snapshotVersion === onChainVersion) {
    return { commit: null, decommit: utxoToDecommit };
  }
  return { commit: utxoToCommit, decommit: null };
}

/** `fanoutUTxOFromSnapshot confirmed version` = combinedUTxO utxo effectiveCommit effectiveDecommit. */
export function fanoutUTxOFromSnapshot(confirmed: ConfirmedSnapshot, version: SnapshotVersion): SnapshotUTxO {
  const snap = getSnapshot(confirmed);
  const { commit, decommit } = effectiveCommitDecommit(
    version,
    snap.version,
    snap.utxoToCommit,
    snap.utxoToDecommit,
  );
  return utxoUnion(snap.utxo, commit ?? [], decommit ?? []);
}

/** `computeFullFanoutUTxO ClosedState{confirmedSnapshot, version}`. */
export function computeFullFanoutUTxO(closed: ClosedState): SnapshotUTxO {
  return fanoutUTxOFromSnapshot(closed.confirmedSnapshot, closed.version);
}

/** `mkFullFanoutTx confirmedSnapshot version headSeed contestationDeadline`. */
export function mkFullFanoutTx(
  confirmed: ConfirmedSnapshot,
  version: SnapshotVersion,
  headSeed: HeadSeed,
  contestationDeadline: UtcTime,
): Extract<PostChainTx, { kind: "FanoutTx" }> {
  const snap = getSnapshot(confirmed);
  const { commit, decommit } = effectiveCommitDecommit(
    version,
    snap.version,
    snap.utxoToCommit,
    snap.utxoToDecommit,
  );
  return {
    kind: "FanoutTx",
    utxo: snap.utxo,
    utxoToCommit: commit,
    utxoToDecommit: decommit,
    headSeed,
    contestationDeadline,
  };
}

/**
 * `nextFanoutStep confirmedSnapshot version target remaining onChainDatum`:
 * target sameOutputs remaining -> FinalStep (DatumFanoutProgress) / FullFanoutStep
 * (DatumClosed); otherwise PartialStep with proofSet = full closed set (DatumClosed)
 * or remaining (DatumFanoutProgress).
 */
export function nextFanoutStep(
  confirmed: ConfirmedSnapshot,
  version: SnapshotVersion,
  target: SnapshotUTxO,
  remaining: SnapshotUTxO,
  onChainDatum: OnChainFanoutDatum,
): NextFanoutStep {
  if (sameOutputs(target, remaining)) {
    return onChainDatum === "DatumFanoutProgress"
      ? { kind: "FinalStep", stepDistribute: remaining }
      : { kind: "FullFanoutStep" };
  }
  const proofSet = onChainDatum === "DatumClosed" ? fanoutUTxOFromSnapshot(confirmed, version) : remaining;
  return { kind: "PartialStep", stepDistribute: target, stepProof: proofSet };
}

/** `fanoutTransaction step confirmedSnapshot version headSeed contestationDeadline`. */
export function fanoutTransaction(
  step: NextFanoutStep,
  confirmed: ConfirmedSnapshot,
  version: SnapshotVersion,
  headSeed: HeadSeed,
  contestationDeadline: UtcTime,
): PostChainTx {
  switch (step.kind) {
    case "FullFanoutStep":
      return mkFullFanoutTx(confirmed, version, headSeed, contestationDeadline);
    case "FinalStep":
      return {
        kind: "FinalPartialFanoutTx",
        utxoToDistribute: step.stepDistribute,
        headSeed,
        contestationDeadline,
      };
    case "PartialStep":
      return {
        kind: "PartialFanoutTx",
        utxoToDistribute: step.stepDistribute,
        utxoForProof: step.stepProof,
        headSeed,
        contestationDeadline,
      };
  }
}

/** `currentFanoutStep pfs` — the step this node currently drives, or null. */
export function currentFanoutStep(pfs: PartialFanoutState): NextFanoutStep | null {
  if (pfs.fanoutDatum === "DatumFanoutProgress" && nullOutputs(pfs.remainingOutputs)) return null;
  switch (pfs.mode.kind) {
    case "AwaitingSelection":
      return null;
    case "AutoDrain":
      return nextFanoutStep(
        pfs.confirmedSnapshot,
        pfs.version,
        pfs.remainingOutputs,
        pfs.remainingOutputs,
        pfs.fanoutDatum,
      );
    case "DistributingSelection": {
      if (nullOutputs(pfs.mode.selection)) return null;
      return nextFanoutStep(
        pfs.confirmedSnapshot,
        pfs.version,
        pfs.mode.selection,
        pfs.remainingOutputs,
        pfs.fanoutDatum,
      );
    }
  }
}

function sameUtcPicos(a: UtcTime, b: UtcTime): boolean {
  return utcTimeToPosixPicos(a) === utcTimeToPosixPicos(b);
}

function sameNullableUtxO(a: SnapshotUTxO | null, b: SnapshotUTxO | null): boolean {
  if (a === null || b === null) return a === b;
  return utxoEqualsLists(a, b);
}

function sameFanoutTx(
  a: Extract<PostChainTx, { kind: "FanoutTx" }>,
  b: Extract<PostChainTx, { kind: "FanoutTx" }>,
): boolean {
  return (
    a.headSeed.equals(b.headSeed) &&
    sameUtcPicos(a.contestationDeadline, b.contestationDeadline) &&
    utxoEqualsLists(a.utxo, b.utxo) &&
    sameNullableUtxO(a.utxoToCommit, b.utxoToCommit) &&
    sameNullableUtxO(a.utxoToDecommit, b.utxoToDecommit)
  );
}

/**
 * `matchesFanoutStep pfs step postChainTx`: compares context (seed, deadline)
 * and output sets by content; tells a failure of the step this node drives from
 * a superseded one.
 */
export function matchesFanoutStep(pfs: PartialFanoutState, step: NextFanoutStep, postChainTx: PostChainTx): boolean {
  const sameContext = (postedSeed: HeadSeed, postedDeadline: UtcTime): boolean =>
    postedSeed.equals(pfs.headSeed) && sameUtcPicos(postedDeadline, pfs.contestationDeadline);
  switch (step.kind) {
    case "FullFanoutStep": {
      if (postChainTx.kind !== "FanoutTx") return false;
      const expected = mkFullFanoutTx(
        pfs.confirmedSnapshot,
        pfs.version,
        pfs.headSeed,
        pfs.contestationDeadline,
      );
      return sameFanoutTx(postChainTx, expected);
    }
    case "FinalStep": {
      if (postChainTx.kind !== "FinalPartialFanoutTx") return false;
      return (
        sameContext(postChainTx.headSeed, postChainTx.contestationDeadline) &&
        sameOutputs(postChainTx.utxoToDistribute, step.stepDistribute)
      );
    }
    case "PartialStep": {
      if (postChainTx.kind !== "PartialFanoutTx") return false;
      return (
        sameContext(postChainTx.headSeed, postChainTx.contestationDeadline) &&
        sameOutputs(postChainTx.utxoToDistribute, step.stepDistribute) &&
        sameOutputs(postChainTx.utxoForProof, step.stepProof)
      );
    }
  }
}

/**
 * `recordedSelectionMode datum remaining selection`: AutoDrain when datum is
 * DatumClosed and the selection covers the whole remainder, else
 * DistributingSelection selection.
 */
export function recordedSelectionMode(
  datum: OnChainFanoutDatum,
  remainingOutputs: SnapshotUTxO,
  selection: SnapshotUTxO,
): FanoutMode {
  if (datum === "DatumClosed" && sameOutputs(selection, remainingOutputs)) return autoDrain;
  return distributingSelection(selection);
}

// ---------------------------------------------------------------------------
// Fanout planning (Fanout/Plan.hs)
// ---------------------------------------------------------------------------

export interface FanoutPlan {
  readonly change: StateChanged;
  readonly postChainTx: PostChainTx;
}

export function planChange(plan: FanoutPlan): StateChanged {
  return plan.change;
}

export function planTransaction(plan: FanoutPlan): PostChainTx {
  return plan.postChainTx;
}

function planFor(
  headId: HeadId,
  confirmedSnapshot: ConfirmedSnapshot,
  version: SnapshotVersion,
  headSeed: HeadSeed,
  contestationDeadline: UtcTime,
  remainingOutputs: SnapshotUTxO,
  step: NextFanoutStep,
): FanoutPlan {
  const change: StateChanged =
    step.kind === "FullFanoutStep"
      ? { kind: "HeadFanoutInitiated", headId, remainingOutputs }
      : { kind: "HeadPartialFanoutSelected", headId, remainingOutputs, selection: step.stepDistribute };
  return {
    change,
    postChainTx: fanoutTransaction(step, confirmedSnapshot, version, headSeed, contestationDeadline),
  };
}

/** `fullPlan closed` — whole remainder with DatumClosed routes to FullFanoutStep/FanoutTx. */
export function fullPlan(closed: ClosedState): FanoutPlan {
  const remaining = computeFullFanoutUTxO(closed);
  const step = nextFanoutStep(
    closed.confirmedSnapshot,
    closed.version,
    remaining,
    remaining,
    "DatumClosed",
  );
  return planFor(
    closed.headId,
    closed.confirmedSnapshot,
    closed.version,
    closed.headSeed,
    closed.contestationDeadline,
    remaining,
    step,
  );
}

/** `select snapshot version selection remaining datum`: non-empty sub-multiset guard, then nextFanoutStep. */
export function select(
  snapshot: ConfirmedSnapshot,
  version: SnapshotVersion,
  selection: SnapshotUTxO,
  remaining: SnapshotUTxO,
  datum: OnChainFanoutDatum,
): NextFanoutStep | null {
  if (nullOutputs(selection) || !isSubMultisetOf(selection, remaining)) return null;
  return nextFanoutStep(snapshot, version, selection, remaining, datum);
}

/** `closedSelectionPlan closed selection`: validated partial selection against DatumClosed. */
export function closedSelectionPlan(closed: ClosedState, selection: SnapshotUTxO): FanoutPlan | null {
  const remaining = computeFullFanoutUTxO(closed);
  const step = select(
    closed.confirmedSnapshot,
    closed.version,
    selection,
    remaining,
    "DatumClosed",
  );
  if (step === null) return null;
  return planFor(
    closed.headId,
    closed.confirmedSnapshot,
    closed.version,
    closed.headSeed,
    closed.contestationDeadline,
    remaining,
    step,
  );
}

/** `remainingSelectionPlan progress selection`: validated partial selection against FanoutProgress datum. */
export function remainingSelectionPlan(progress: PartialFanoutState, selection: SnapshotUTxO): FanoutPlan | null {
  const step = select(
    progress.confirmedSnapshot,
    progress.version,
    selection,
    progress.remainingOutputs,
    progress.fanoutDatum,
  );
  if (step === null) return null;
  return planFor(
    progress.headId,
    progress.confirmedSnapshot,
    progress.version,
    progress.headSeed,
    progress.contestationDeadline,
    progress.remainingOutputs,
    step,
  );
}

// ---------------------------------------------------------------------------
// Fanout rules (Rules/Fanout.hs)
// ---------------------------------------------------------------------------

/** `emitFanoutStep step ...`: emit OnChainEffect fanoutTransaction. */
export function* emitFanoutStep(
  step: NextFanoutStep,
  confirmedSnapshot: ConfirmedSnapshot,
  version: SnapshotVersion,
  headSeed: HeadSeed,
  contestationDeadline: UtcTime,
): ProgramGen<void> {
  yield* progEmit({
    kind: "OnChainEffect",
    postChainTx: fanoutTransaction(step, confirmedSnapshot, version, headSeed, contestationDeadline),
  });
}

/** `repostFanoutStep pfs`: emit the current step only (no state change); null -> pure. */
export function* repostFanoutStep(pfs: PartialFanoutState): ProgramGen<void> {
  const step = currentFanoutStep(pfs);
  if (step === null) return;
  yield* emitFanoutStep(
    step,
    pfs.confirmedSnapshot,
    pfs.version,
    pfs.headSeed,
    pfs.contestationDeadline,
  );
}

// ---------------------------------------------------------------------------
// Chain fanout rules (Rules/Chain/Fanout.hs)
// ---------------------------------------------------------------------------

/** `onClosedChainFanoutTx closedState newChainState fanoutUTxO` -> HeadFannedOut. */
export function* onClosedChainFanoutTx(
  closed: ClosedState,
  newChainState: ChainStateAt,
  fanoutUTxO: SnapshotUTxO,
): ProgramGen<void> {
  yield* progChange({
    kind: "HeadFannedOut",
    headId: closed.headId,
    finalizedOutputs: fanoutUTxO,
    chainState: newChainState,
  });
}

/**
 * `onClosedChainPartialFanoutTx closedState newChainState observedDistributed`:
 * removes observed outputs (by content) from the full fanout UTxO, records
 * HeadPartialFannedOut in AwaitingSelection mode.
 */
export function* onClosedChainPartialFanoutTx(
  closed: ClosedState,
  newChainState: ChainStateAt,
  observedDistributed: SnapshotUTxO,
): ProgramGen<void> {
  const fullUTxO = computeFullFanoutUTxO(closed);
  const remaining = removeDistributedOutputs(outputsOfUTxO(observedDistributed), fullUTxO);
  const distributedUTxO = withoutUTxO(fullUTxO, remaining);
  yield* progChange({
    kind: "HeadPartialFannedOut",
    headId: closed.headId,
    distributedOutputs: distributedUTxO,
    remainingOutputs: remaining,
    chainState: newChainState,
    mode: awaitingSelection,
  });
}

/**
 * `onPartialFanoutChainPartialFanoutTx pfs newChainState observedDistributed`:
 * updates remaining/distributed (old TxIn keys retained on distributed sets),
 * advances the mode, records HeadPartialFannedOut, then continues only when
 * remaining is non-empty: AutoDrain emits the next final step; a
 * DistributingSelection emits the next partial step (or becomes
 * AwaitingSelection when its selection is exhausted); AwaitingSelection waits.
 */
export function* onPartialFanoutChainPartialFanoutTx(
  pfs: PartialFanoutState,
  newChainState: ChainStateAt,
  observedDistributed: SnapshotUTxO,
): ProgramGen<void> {
  const observedOutputs = outputsOfUTxO(observedDistributed);
  const remaining = removeDistributedOutputs(observedOutputs, pfs.remainingOutputs);
  const distributedUTxO = withoutUTxO(pfs.remainingOutputs, remaining);
  let newMode: FanoutMode;
  switch (pfs.mode.kind) {
    case "AutoDrain":
      newMode = autoDrain;
      break;
    case "AwaitingSelection":
      newMode = awaitingSelection;
      break;
    case "DistributingSelection": {
      const selPrime = removeDistributedOutputs(observedOutputs, pfs.mode.selection);
      newMode = nullOutputs(selPrime) ? awaitingSelection : distributingSelection(selPrime);
      break;
    }
  }
  yield* progChange({
    kind: "HeadPartialFannedOut",
    headId: pfs.headId,
    distributedOutputs: distributedUTxO,
    remainingOutputs: remaining,
    chainState: newChainState,
    mode: newMode,
  });
  if (nullOutputs(remaining)) return;
  switch (newMode.kind) {
    case "AutoDrain":
      yield* emitFanoutStep(
        nextFanoutStep(pfs.confirmedSnapshot, pfs.version, remaining, remaining, "DatumFanoutProgress"),
        pfs.confirmedSnapshot,
        pfs.version,
        pfs.headSeed,
        pfs.contestationDeadline,
      );
      return;
    case "DistributingSelection":
      yield* emitFanoutStep(
        nextFanoutStep(
          pfs.confirmedSnapshot,
          pfs.version,
          newMode.selection,
          remaining,
          "DatumFanoutProgress",
        ),
        pfs.confirmedSnapshot,
        pfs.version,
        pfs.headSeed,
        pfs.contestationDeadline,
      );
      return;
    case "AwaitingSelection":
      return;
  }
}

/**
 * `onPartialFanoutChainFanoutTx pfs newChainState fanoutUTxO`:
 * HeadFannedOut with distributedOutputs <> fanoutUTxO (left-biased union).
 */
export function* onPartialFanoutChainFanoutTx(
  pfs: PartialFanoutState,
  newChainState: ChainStateAt,
  fanoutUTxO: SnapshotUTxO,
): ProgramGen<void> {
  yield* progChange({
    kind: "HeadFannedOut",
    headId: pfs.headId,
    finalizedOutputs: utxoUnion(pfs.distributedOutputs, fanoutUTxO),
    chainState: newChainState,
  });
}

/**
 * `onFanoutPostTxError pfs postChainTx postTxError`: revert only when
 * fanoutDatum == DatumClosed and the failed tx matches currentFanoutStep;
 * always emit ClientEffect PostTxOnChainFailed.
 */
export function* onFanoutPostTxError(
  pfs: PartialFanoutState,
  postChainTx: PostChainTx,
  postTxError: PostTxError,
): ProgramGen<void> {
  if (pfs.fanoutDatum === "DatumClosed") {
    const step = currentFanoutStep(pfs);
    if (step !== null && matchesFanoutStep(pfs, step, postChainTx)) {
      yield* progChange({ kind: "HeadFanoutReverted", headId: pfs.headId });
    }
  }
  yield* progEmit({
    kind: "ClientEffect",
    clientMessage: { kind: "PostTxOnChainFailed", postChainTx, postTxError },
  });
}

// ---------------------------------------------------------------------------
// Client Fanout workflow (Rules/Client/Fanout.hs)
// ---------------------------------------------------------------------------

export type FanoutCommand =
  | { readonly kind: "Drain"; readonly closed: ClosedState }
  | { readonly kind: "SelectClosed"; readonly closed: ClosedState; readonly selection: SnapshotUTxO }
  | { readonly kind: "SelectRemaining"; readonly progress: PartialFanoutState; readonly selection: SnapshotUTxO };

function plannedForCommand(command: FanoutCommand): FanoutPlan | null {
  switch (command.kind) {
    case "Drain":
      return fullPlan(command.closed);
    case "SelectClosed":
      return closedSelectionPlan(command.closed, command.selection);
    case "SelectRemaining":
      return remainingSelectionPlan(command.progress, command.selection);
  }
}

/**
 * `Fanout.workflow command`:
 *   ValidateSelection: trace "fanout selection is valid" planned!=null;
 *     null -> ClientEffect CommandFailed input state, finish (no change/effect);
 *   RecordIntent: change planChange;
 *   PostStep: emit OnChainEffect planTransaction;
 *   Finished.
 */
export function* fanoutWorkflow(command: FanoutCommand): ProgramGen<void> {
  const planned = plannedForCommand(command);
  yield* progTrace("fanout selection is valid", planned !== null);
  if (planned === null) {
    let input: ClientInput;
    let state: HeadState;
    switch (command.kind) {
      case "Drain":
        input = { kind: "Fanout" };
        state = { kind: "Closed", state: command.closed };
        break;
      case "SelectClosed":
        input = { kind: "PartialFanout", utxoToFanout: command.selection };
        state = { kind: "Closed", state: command.closed };
        break;
      case "SelectRemaining":
        input = { kind: "PartialFanout", utxoToFanout: command.selection };
        state = { kind: "FanoutProgress", state: command.progress };
        break;
    }
    yield* progEmit({
      kind: "ClientEffect",
      clientMessage: { kind: "CommandFailed", clientInput: input, state },
    });
    return;
  }
  yield* progChange(planChange(planned));
  yield* progEmit({ kind: "OnChainEffect", postChainTx: planTransaction(planned) });
}

/** `onClosedClientFanout closed` = workflow (Drain closed). */
export function* onClosedClientFanout(closed: ClosedState): ProgramGen<void> {
  yield* fanoutWorkflow({ kind: "Drain", closed });
}

/** `onClosedClientPartialFanout closed selection` = workflow (SelectClosed closed selection). */
export function* onClosedClientPartialFanout(
  closed: ClosedState,
  selection: SnapshotUTxO,
): ProgramGen<void> {
  yield* fanoutWorkflow({ kind: "SelectClosed", closed, selection });
}

/** `onPartialFanoutClientPartialFanout progress selection` = workflow (SelectRemaining progress selection). */
export function* onPartialFanoutClientPartialFanout(
  progress: PartialFanoutState,
  selection: SnapshotUTxO,
): ProgramGen<void> {
  yield* fanoutWorkflow({ kind: "SelectRemaining", progress, selection });
}

// ---------------------------------------------------------------------------
// Client Recover rule (Rules/Client/Recover.hs)
// ---------------------------------------------------------------------------

/** `openFinalizedDeposit`: finalized commit's depositTxId when the head is Open, else null. */
export function openFinalizedDeposit(headState: HeadState): TxId | null {
  if (headState.kind !== "Open") return null;
  return finalizedDepositTxId(headState.state.coordinatedHeadState.finalizedCommit);
}

export interface RecoverArgs {
  readonly currentSlot: ChainSlot;
  readonly pendingDeposits: PendingDeposits;
  readonly finalizedDeposit: TxId | null;
  readonly recoverTxId: TxId;
}

/**
 * `handleRecover currentSlot pendingDeposits finalizedDeposit recoverTxId`:
 * traces "deposit is registered"; Nothing -> Reject RequireFailed NoMatchingDeposit;
 * claims guard -> Reject RequireFailed RecoverBlockedByFinalizedCommit;
 * else OnChainEffect RecoverTx{headId, recoverTxId, deadline=currentSlot, recoverUTxO}.
 */
export function* handleRecover(args: RecoverArgs): ProgramGen<void> {
  const { currentSlot, pendingDeposits, finalizedDeposit, recoverTxId } = args;
  const found = pendingDeposits.get(txIdKey(recoverTxId));
  yield* progTrace("deposit is registered", found !== undefined);
  if (found === undefined) {
    yield* progReject({
      kind: "RequireFailed",
      requirementFailure: { kind: "NoMatchingDeposit" },
    });
    return;
  }
  const unclaimed = !(finalizedDeposit !== null && bytesEqual(finalizedDeposit, recoverTxId));
  yield* progTrace("deposit is not claimed by a finalized increment", unclaimed);
  if (!unclaimed) {
    yield* progReject({
      kind: "RequireFailed",
      requirementFailure: { kind: "RecoverBlockedByFinalizedCommit", depositTxId: recoverTxId },
    });
    return;
  }
  yield* progEmit({
    kind: "OnChainEffect",
    postChainTx: {
      kind: "RecoverTx",
      headId: found.headId,
      recoverTxId,
      deadline: currentSlot,
      recoverUTxO: found.deposited,
    },
  });
}

// ---------------------------------------------------------------------------
// Final HeadIsFinalized determination
// ---------------------------------------------------------------------------

/** Whether the Head has reached the Finalized phase (post HeadFannedOut fanout settlement). */
export function headIsFinalized(headState: HeadState): boolean {
  return headState.kind === "Finalized";
}

/** `headId` of a Finalized Head, else null. */
export function finalizedHeadId(headState: HeadState): HeadId | null {
  return headState.kind === "Finalized" ? headState.state.headId : null;
}

// ---------------------------------------------------------------------------
// Full Rules/Chain.hs dispatch wrapper (slice 25 cases + hooks)
// ---------------------------------------------------------------------------

export interface DepositsFanoutChainInputArgs {
  readonly env: ChainRuleEnvironment;
  readonly now: UtcTime;
  readonly pendingDeposits: PendingDeposits;
  readonly headState: HeadState;
  readonly event: ChainEvent;
  readonly syncStatus: SyncedStatus;
  readonly crs: CRS;
}

function* rejectNotOurHead(ourHeadId: HeadId, otherHeadId: HeadId): ProgramGen<void> {
  yield {
    kind: "Reject",
    error: { kind: "NotOurHead", ourHeadId, otherHeadId },
  };
}

function otherObservationProgram(args: {
  readonly observedTx: Extract<OnChainTx, { kind: "OnDepositTx" | "OnRecoverTx" | "OnFanoutTx" | "OnPartialFanoutTx" }>;
  readonly newChainState: ChainStateAt;
  readonly headState: HeadState;
  readonly pendingDeposits: PendingDeposits;
  readonly event: ChainEvent;
}): ProgramGen<void> | null {
  const { observedTx, newChainState, headState, pendingDeposits, event } = args;
  switch (observedTx.kind) {
    case "OnFanoutTx": {
      if (headState.kind === "Closed") {
        if (!headState.state.headId.equals(observedTx.headId)) {
          return rejectNotOurHead(headState.state.headId, observedTx.headId);
        }
        return onClosedChainFanoutTx(headState.state, newChainState, observedTx.fanoutUTxO);
      }
      if (headState.kind === "FanoutProgress") {
        if (!headState.state.headId.equals(observedTx.headId)) {
          return rejectNotOurHead(headState.state.headId, observedTx.headId);
        }
        return onPartialFanoutChainFanoutTx(headState.state, newChainState, observedTx.fanoutUTxO);
      }
      return null;
    }
    case "OnPartialFanoutTx": {
      if (headState.kind === "Closed") {
        if (!headState.state.headId.equals(observedTx.headId)) {
          return rejectNotOurHead(headState.state.headId, observedTx.headId);
        }
        return onClosedChainPartialFanoutTx(headState.state, newChainState, observedTx.distributedOutputs);
      }
      if (headState.kind === "FanoutProgress") {
        if (!headState.state.headId.equals(observedTx.headId)) {
          return rejectNotOurHead(headState.state.headId, observedTx.headId);
        }
        return onPartialFanoutChainPartialFanoutTx(headState.state, newChainState, observedTx.distributedOutputs);
      }
      return null;
    }
    case "OnDepositTx":
    case "OnRecoverTx":
      return handleDepositObservation({
        pendingDeposits,
        headState,
        observedTx,
        newChainState,
        event,
      });
  }
}

/**
 * Full `handleChainInput` for slice 25 additions:
 *   - PostTxError: StalePartialFanoutTx silently ignored; FanoutProgress ->
 *     onFanoutPostTxError; otherwise ClientEffect PostTxOnChainFailed.
 *   - Observation OnDepositTx/OnRecoverTx -> handleDepositObservation.
 *   - Observation OnFanoutTx/OnPartialFanoutTx in Closed/FanoutProgress -> chain
 *     fanout handlers (not-our-head guarded); in other phases falls through to
 *     UnhandledInput via closeContest.handleChainInputProgram.
 *   - Tick deposits: updateDepositStates + maybeRequestDepositSnapshot hooks.
 *   - Rollback: repostFanoutStep hook for FanoutProgress.
 * Everything else delegates to closeContest.handleChainInputProgram (slice 24).
 */
export function* handleDepositsFanoutChainInput(args: DepositsFanoutChainInputArgs): ProgramGen<void> {
  const { env, now, pendingDeposits, headState, event, syncStatus, crs } = args;
  if (event.kind === "PostTxError") {
    if (event.postTxError.kind === "StalePartialFanoutTx") return;
    if (headState.kind === "FanoutProgress") {
      yield* onFanoutPostTxError(headState.state, event.postChainTx, event.postTxError);
      return;
    }
    yield* progEmit({
      kind: "ClientEffect",
      clientMessage: {
        kind: "PostTxOnChainFailed",
        postChainTx: event.postChainTx,
        postTxError: event.postTxError,
      },
    });
    return;
  }
  yield* handleChainInputProgram({
    env,
    now,
    pendingDeposits,
    headState,
    event,
    syncStatus,
    crs,
    depositHooks: {
      updateDepositStates,
      maybeRequestDepositSnapshot,
    },
    repostFanoutStep,
    otherObservation: (obs) =>
      otherObservationProgram({
        observedTx: obs.observedTx,
        newChainState: obs.newChainState,
        headState: obs.headState,
        pendingDeposits: obs.pendingDeposits,
        event,
      }),
  });
}
