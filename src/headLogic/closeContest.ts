/**
 * Slice 24 — HeadLogic close / contest / rollback / tick / settlement rules,
 * plus the slot->POSIX-ms TimeHandle conversions used by deadline checks.
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0), using the pinned local checkout because the slice research
 * URLs returned HTTP 404 on the trailing-backtick path:
 *   - Hydra/HeadLogic/Rules/Client.hs        (onOpenClientClose / prepareClose)
 *   - Hydra/HeadLogic/Rules/Chain.hs         (ChainInput dispatch for close/contest/init/tick/rollback/settlement)
 *   - Hydra/HeadLogic/Rules/Chain/Lifecycle.hs (onIdleChainInitTx, onOpenChainCloseTx, onClosedChainContestTx)
 *   - Hydra/HeadLogic/Rules/Chain/Tick.hs    (handleTick, handleOutOfSync, notifyReadyToFanout, retransmit)
 *   - Hydra/HeadLogic/Rules/Chain/Rollback.hs (handleRollback, maybeRepostIncrementTx, maybeRepostDecrementTx)
 *   - Hydra/HeadLogic/Rules/Chain/Settlement.hs (settlementWorkflow, maybeRequestSnapshotAfterVersionBump)
 *   - Hydra/Chain/Direct/TimeHandle.hs       (slotToUTCTime / slotFromUTCTime)
 *
 * Deadline boundary contract (plutus Head validator checkContest +
 * afterContestationDeadline, same as slice 18 tx builders):
 *   - `mustBeWithinContestationPeriod`: validity upper POSIX <= deadline is
 *     accepted; strictly past the deadline is rejected (UpperBoundBeyondContestationDeadline).
 *   - `afterContestationDeadline` (fanout / lower bound): lower POSIX > deadline
 *     strictly; at the deadline itself it is not yet past.
 *   - Tick notification `HeadIsReadyToFanout` fires only when chainTime > deadline
 *     (strict), so a tick exactly AT the deadline does not notify.
 * All conversions go through the TimeHandle (slotToPosixMs), consistent with
 * the chain layer's slotToUTCTime so slot-derived chainTime and POSIX deadlines
 * cannot drift.
 *
 * Purity: this module imports no IO (`node:*`, `bun:*`); rules are Program
 * generators over the injected CRS/signature primitives.
 */
import { Value } from "@harmoniclabs/cardano-ledger-ts";
import type { CRS } from "../accumulator/crs";
import { getSignableRepresentation } from "../crypto/snapshotSignature";
import type {
  HeadId,
  HeadParameters,
  MultiSignature,
  SnapshotNumber,
  SnapshotVersion,
  Tx,
  TxId,
} from "../wire/headTypes";
import type { ConfirmedSnapshot, Snapshot, SnapshotUTxO } from "../wire/snapshot";
import { bytesToHex } from "../crypto/hydraKeys";
import type { Party } from "../crypto/hydraKeys";
import {
  bytesEqual,
  chainPointSlot,
  chainStateSlot,
  initialChainTime,
  txIdKey,
  utcTimeFromPosixMillis,
  utcTimeToPosixSeconds,
  type ChainEvent,
  type ChainPoint,
  type ChainSlot,
  type ChainStateAt,
  type ClientInput,
  type Effect,
  type HeadSeed,
  type Input,
  type LogicError,
  type NominalDiffTime,
  type OnChainId,
  type OnChainTx,
  type PendingDeposits,
  type PostChainTx,
  type StateChanged,
  type SyncedStatus,
  type UtcTime,
} from "./types";
import {
  aggregateNodeState,
  canOpenHead,
  depositsForHead,
  depositsForHeadWithoutFinalizedCommit,
  emptySignatories,
  getClosedState,
  getSnapshot,
  isCollectingAcks,
  mkSeenSnapshot,
  trackedFromPending,
  type ClosedState,
  type CoordinatedHeadState,
  type FinalizedSnapshot,
  type HeadState,
  type NodeState,
  type OpenState,
  type PartialFanoutState,
  type SeenSnapshot,
} from "./state";
import {
  chainedRequest,
  decommitStatus,
  isLeader,
  matchesSnapshotDecommitTx,
  progChange,
  progEmit,
  progSignSnapshot,
  progTrace,
  progVerifySnapshot,
  requestMessage,
  txIdOf,
  type ProgramGen,
  type RequestContext,
  type RuleEnvironment,
  type SnapshotRequest,
  type VerifyOutcome,
  type VerifiedSnapshot,
} from "./openSnapshot";

// ---------------------------------------------------------------------------
// 1. TimeHandle + contestation-period deadline helpers
// ---------------------------------------------------------------------------

/** Pure slot<->POSIX-ms converter (Hydra.Chain.Direct.TimeHandle). */
export interface TimeHandle {
  /** POSIX timestamp of chain start in milliseconds. */
  readonly systemStartPosixMs: bigint;
  /** Slot duration in milliseconds. */
  readonly slotLengthMs: bigint;
  /** Slot number at systemStartPosixMs (default 0). */
  readonly startSlotNo: bigint;
}

/** Structural shape accepted from buildooor `GenesisInfos` (both spellings). */
export interface GenesisTimeParams {
  readonly systemStartPosixMs?: number | bigint;
  readonly systemStartPOSIX?: number | bigint;
  readonly slotLengthMs?: number | bigint;
  readonly slotLengthInMilliseconds?: number | bigint;
  readonly startSlotNo?: number | bigint;
}

function asBigInt(value: number | bigint, what: string): bigint {
  if (typeof value === "number") {
    if (!Number.isInteger(value)) throw new TypeError(`${what}: non-integer ${value}`);
    return BigInt(value);
  }
  return value;
}

export function timeHandle(
  systemStartPosixMs: number | bigint,
  slotLengthMs: number | bigint,
  startSlotNo: number | bigint = 0n,
): TimeHandle {
  const slotLength = asBigInt(slotLengthMs, "timeHandle.slotLengthMs");
  if (slotLength <= 0n) throw new RangeError("timeHandle: slotLengthMs must be positive");
  return {
    systemStartPosixMs: asBigInt(systemStartPosixMs, "timeHandle.systemStartPosixMs"),
    slotLengthMs: slotLength,
    startSlotNo: asBigInt(startSlotNo, "timeHandle.startSlotNo"),
  };
}

/** Build a TimeHandle from buildooor `GenesisInfos` (same fields TxBuilder uses). */
export function timeHandleFromGenesisInfos(genesis: GenesisTimeParams): TimeHandle {
  const systemStart = genesis.systemStartPosixMs ?? genesis.systemStartPOSIX;
  const slotLength = genesis.slotLengthMs ?? genesis.slotLengthInMilliseconds;
  if (systemStart === undefined) throw new TypeError("timeHandleFromGenesisInfos: missing systemStartPosixMs");
  if (slotLength === undefined) throw new TypeError("timeHandleFromGenesisInfos: missing slotLengthMs");
  return timeHandle(systemStart, slotLength, genesis.startSlotNo ?? 0n);
}

function floorDivBig(a: bigint, b: bigint): bigint {
  const q = a / b;
  const r = a % b;
  return r !== 0n && r < 0n !== b < 0n ? q - 1n : q;
}

/** `slotToPOSIX slot gInfos`: slot start in POSIX ms. */
export function slotToPosixMs(slot: ChainSlot, handle: TimeHandle): bigint {
  return handle.systemStartPosixMs + (slot - handle.startSlotNo) * handle.slotLengthMs;
}

/** `wallclockToSlot` (floor): the slot containing the given POSIX-ms instant. */
export function posixMsToSlot(posixMs: bigint, handle: TimeHandle): ChainSlot {
  return floorDivBig(posixMs - handle.systemStartPosixMs, handle.slotLengthMs) + handle.startSlotNo;
}

/** `TimeHandle.slotToUTCTime`: POSIX ms -> UTCTime (the chainTime for a slot). */
export function slotToUtcTime(slot: ChainSlot, handle: TimeHandle): UtcTime {
  return utcTimeFromPosixMillis(slotToPosixMs(slot, handle));
}

/** `TimeHandle.slotFromUTCTime`: UTCTime -> slot (floor). */
export function utcTimeToSlot(time: UtcTime, handle: TimeHandle): ChainSlot {
  return posixMsToSlot(utcTimeToPosixMs(time), handle);
}

/** Full POSIX-ms (exact ms alignment) of a UTCTime. */
export function utcTimeToPosixMs(time: UtcTime): bigint {
  return utcTimeToPosixSeconds(time) * 1000n + (time.picos % 1_000_000_000_000n) / 1_000_000_000n;
}

/** Exact POSIX picoseconds of a UTCTime (for NominalDiffTime drift/deadline order). */
export function utcTimeToPosixPicos(time: UtcTime): bigint {
  return utcTimeToPosixSeconds(time) * 1_000_000_000_000n + (time.picos % 1_000_000_000_000n);
}

/** Strict UTCTime ordering (`a > b`); exact to the picosecond. */
export function utcTimeLaterThan(a: UtcTime, b: UtcTime): boolean {
  return utcTimeToPosixPicos(a) > utcTimeToPosixPicos(b);
}

/** `NominalDiffTime` = `a - b` in integer picoseconds. */
export function utcTimeDiff(a: UtcTime, b: UtcTime): NominalDiffTime {
  return utcTimeToPosixPicos(a) - utcTimeToPosixPicos(b);
}

/** `ContestationPeriod.toChain`: off-chain seconds -> on-chain milliseconds. */
export function contestationPeriodMs(seconds: bigint): bigint {
  if (typeof seconds !== "bigint" || seconds < 0n) {
    throw new TypeError("contestationPeriodMs: expected a non-negative bigint seconds value");
  }
  return seconds * 1000n;
}

/** `ContestationPeriod.fromChain`: only a positive whole number of seconds survives. */
export function contestationPeriodFromChainMsOrNull(ms: bigint): bigint | null {
  if (ms <= 0n || ms % 1000n !== 0n) return null;
  return ms / 1000n;
}

/** `makeContestationDeadline cperiod ctx`: validity upper POSIX ms + contestationPeriod ms. */
export function closeContestationDeadline(
  upperValiditySlot: ChainSlot,
  contestationPeriodSeconds: bigint,
  handle: TimeHandle,
): bigint {
  return slotToPosixMs(upperValiditySlot, handle) + contestationPeriodMs(contestationPeriodSeconds);
}

/** Plutus error code names emitted by the Head validator deadline checks. */
export const UPPER_BOUND_BEYOND_CONTESTATION_DEADLINE = "UpperBoundBeyondContestationDeadline";
export const CONTEST_NO_UPPER_BOUND_DEFINED = "ContestNoUpperBoundDefined";
export const LOWER_BOUND_BEFORE_CONTESTATION_DEADLINE = "LowerBoundBeforeContestationDeadline";

/**
 * `mustBeWithinContestationPeriod` (checkContest): the tx validity upper bound
 * must be finite and its POSIX time `<= contestationDeadline`. Accepted AT the
 * deadline, rejected strictly past it. `upperValiditySlot = null` means the
 * upper bound is unbounded (ContestNoUpperBoundDefined).
 */
export function mustBeWithinContestationPeriod(
  upperValiditySlot: ChainSlot | null,
  contestationDeadline: bigint,
  handle: TimeHandle,
): { readonly ok: true } | { readonly ok: false; readonly error: string } {
  if (upperValiditySlot === null) {
    return { ok: false, error: CONTEST_NO_UPPER_BOUND_DEFINED };
  }
  if (slotToPosixMs(upperValiditySlot, handle) <= contestationDeadline) {
    return { ok: true };
  }
  return { ok: false, error: UPPER_BOUND_BEYOND_CONTESTATION_DEADLINE };
}

/**
 * `afterContestationDeadline` (fanout / lower bound): validity lower bound POSIX
 * is strictly `> contestationDeadline`. A lower bound exactly AT the deadline is
 * not yet past it.
 */
export function afterContestationDeadline(
  lowerValiditySlot: ChainSlot,
  contestationDeadline: bigint,
  handle: TimeHandle,
): boolean {
  return slotToPosixMs(lowerValiditySlot, handle) > contestationDeadline;
}

/** `mustPushDeadline`: a contester filling the last party slot leaves the deadline; otherwise pushes it by one period. */
export function nextContestationDeadline(
  closedDeadline: bigint,
  contestersAfter: number,
  partiesCount: number,
  contestationPeriodSeconds: bigint,
): bigint {
  if (contestersAfter === partiesCount) return closedDeadline;
  return closedDeadline + contestationPeriodMs(contestationPeriodSeconds);
}

/** `UnsyncedPeriod.defaultUnsyncedPeriodFor`: half the contestation period, in picoseconds. */
export function defaultUnsyncedPeriodFor(contestationPeriodSeconds: bigint): NominalDiffTime {
  return (contestationPeriodSeconds * 1_000_000_000_000n) / 2n;
}

// ---------------------------------------------------------------------------
// 2. Small pure helpers
// ---------------------------------------------------------------------------

function isAdaOnlySnapshot(snap: Snapshot): boolean {
  let total = Value.lovelaces(0n);
  for (const entry of snap.utxo) {
    total = Value.add(total, (entry.resolved as unknown as { value: Value }).value);
  }
  return Value.isAdaOnly(total);
}

function snapshotUtxoOf(confirmed: ConfirmedSnapshot): SnapshotUTxO {
  return confirmed.kind === "ConfirmedSnapshot" ? confirmed.snapshot.utxo : [];
}

function sortedKey(keys: readonly string[]): string {
  return [...keys].sort().join("|");
}

function samePartySet(a: readonly Party[], b: readonly Party[]): boolean {
  if (a.length !== b.length) return false;
  return sortedKey(a.map((p) => p.vkey)) === sortedKey(b.map((p) => p.vkey));
}

function sameOnChainIdSet(a: readonly OnChainId[], b: readonly OnChainId[]): boolean {
  if (a.length !== b.length) return false;
  return sortedKey(a.map((id) => bytesToHex(id.bytes))) === sortedKey(b.map((id) => bytesToHex(id.bytes)));
}

function deleteDeposit(deposits: PendingDeposits, depositTxId: TxId): PendingDeposits {
  const out = new Map(deposits);
  out.delete(txIdKey(depositTxId));
  return out;
}

// ---------------------------------------------------------------------------
// 3. ClientInput Close / SafeClose (Rules/Client.hs)
// ---------------------------------------------------------------------------

export type CloseMode = "AllowNativeAssets" | "RequireAdaOnly";

/** `prepareClose mode openState`: CloseTx with the open version / confirmed snapshot, or null for RequireAdaOnly with native assets. */
export function prepareClose(mode: CloseMode, openState: OpenState): PostChainTx | null {
  const chs = openState.coordinatedHeadState;
  if (mode === "RequireAdaOnly") {
    const snap = getSnapshot(chs.confirmedSnapshot);
    if (!isAdaOnlySnapshot(snap)) return null;
  }
  return {
    kind: "CloseTx",
    headId: openState.headId,
    headParameters: openState.parameters,
    openVersion: chs.version,
    closingSnapshot: chs.confirmedSnapshot,
  };
}

/**
 * `onOpenClientClose input mode openState`: emit CloseTx on success, or
 * ClientEffect CommandFailed input (Open openState) when SafeClose is refused.
 */
export function* onOpenClientClose(
  input: ClientInput,
  mode: CloseMode,
  openState: OpenState,
): ProgramGen<void> {
  const tx = prepareClose(mode, openState);
  if (tx !== null) {
    yield* progEmit({ kind: "OnChainEffect", postChainTx: tx });
  } else {
    yield* progEmit({
      kind: "ClientEffect",
      clientMessage: { kind: "CommandFailed", clientInput: input, state: { kind: "Open", state: openState } },
    });
  }
}

/**
 * `handleClientInput` Close / SafeClose dispatch (Rules/Client.hs lines 75-78,
 * general fallthrough CommandFailed for non-Open heads).
 */
export function* handleClientClose(input: ClientInput, headState: HeadState): ProgramGen<void> {
  if (input.kind !== "Close" && input.kind !== "SafeClose") {
    throw new Error(`handleClientClose: expected Close/SafeClose, got ${input.kind}`);
  }
  if (headState.kind === "Open") {
    const mode: CloseMode = input.kind === "Close" ? "AllowNativeAssets" : "RequireAdaOnly";
    yield* onOpenClientClose(input, mode, headState.state);
    return;
  }
  yield* progEmit({
    kind: "ClientEffect",
    clientMessage: { kind: "CommandFailed", clientInput: input, state: headState },
  });
}

// ---------------------------------------------------------------------------
// 4. adoptSnapshot (Lifecycle.hs / Snapshot/Verification.hs)
// ---------------------------------------------------------------------------

/**
 * `adoptSnapshot parties observedNumber signatures candidate retain`:
 * when the candidate is a SeenSnapshot with the observed number, trace, verify
 * the candidate's multisignature over its signable bytes (VerifySnapshot
 * primitive), trace the result, retain evidence when valid, and return whether
 * the observation adopted the snapshot.
 */
export function* adoptSnapshot(
  parties: readonly Party[],
  observedNumber: SnapshotNumber,
  signatures: MultiSignature,
  candidate: SeenSnapshot | null,
  retain: ((evidence: VerifiedSnapshot) => ProgramGen<void>) | null,
  crs: CRS,
): ProgramGen<boolean> {
  if (
    candidate !== null &&
    candidate.kind === "SeenSnapshot" &&
    candidate.cachedSnapshot.snapshot.number === observedNumber
  ) {
    yield* progTrace("chain observation matches the unconfirmed snapshot number", true);
    const snapshot = candidate.cachedSnapshot.snapshot;
    const bytes = getSignableRepresentation(snapshot, crs);
    const verified: VerifyOutcome = yield* progVerifySnapshot(parties, signatures, bytes);
    yield* progTrace("observed snapshot signatures verify", verified.ok);
    if (verified.ok) {
      if (retain !== null) {
        yield* retain({ snapshot, signatures, verifiedKeys: parties });
      }
      return true;
    }
    return false;
  }
  yield* progTrace("chain observation matches the unconfirmed snapshot number", false);
  return false;
}

// ---------------------------------------------------------------------------
// 5. postNewerSnapshot + Chain observation Close / Contest (Lifecycle.hs)
// ---------------------------------------------------------------------------

/**
 * `postNewerSnapshot headId parameters version confirmedSnapshot observedNumber`:
 * contest with our confirmed snapshot when it is strictly newer than the one
 * observed on chain.
 */
export function* postNewerSnapshot(
  headId: HeadId,
  parameters: HeadParameters,
  version: SnapshotVersion,
  confirmedSnapshot: ConfirmedSnapshot,
  observedNumber: SnapshotNumber,
): ProgramGen<void> {
  const newer = yield* progTrace(
    "confirmed snapshot is newer than the on-chain snapshot",
    getSnapshot(confirmedSnapshot).number > observedNumber,
  );
  if (newer) {
    yield* progEmit({
      kind: "OnChainEffect",
      postChainTx: {
        kind: "ContestTx",
        headId,
        headParameters: parameters,
        openVersion: version,
        contestingSnapshot: confirmedSnapshot,
      },
    });
  }
}

/**
 * `onOpenChainCloseTx os newChainState closedNumber contestationDeadline signatures`:
 *   Adopt: adopt a matching in-flight snapshot if its multisignature verifies;
 *   Record: HeadClosed{headId, snapshotNumber, chainState, contestationDeadline};
 *   Contest: post ContestTx when the confirmed snapshot is newer than the closed one.
 */
export function* onOpenChainCloseTx(
  openState: OpenState,
  newChainState: ChainStateAt,
  closedNumber: SnapshotNumber,
  contestationDeadline: UtcTime,
  signatures: MultiSignature,
  crs: CRS,
): ProgramGen<void> {
  const chs = openState.coordinatedHeadState;
  const seen = chs.seenSnapshot;
  const candidate: SeenSnapshot | null = seen.kind === "SeenSnapshot" ? seen : null;
  const retain = function* (evidence: VerifiedSnapshot): ProgramGen<void> {
    yield* progChange({
      kind: "SnapshotConfirmed",
      headId: openState.headId,
      snapshot: evidence.snapshot,
      signatures,
    });
  };
  yield* adoptSnapshot(openState.parameters.parties, closedNumber, signatures, candidate, retain, crs);
  yield* progChange({
    kind: "HeadClosed",
    headId: openState.headId,
    snapshotNumber: closedNumber,
    chainState: newChainState,
    contestationDeadline,
  });
  yield* postNewerSnapshot(
    openState.headId,
    openState.parameters,
    chs.version,
    chs.confirmedSnapshot,
    closedNumber,
  );
}

/**
 * `onClosedChainContestTx ClosedState{..} newChainState snapshotNumber contestationDeadline signatures`:
 *   Adopt: adopt `unconfirmedSnapshot` (wrapped as a SeenSnapshot) when its
 *          multisignature verifies for the observed snapshot number;
 *   Record: HeadContested{headId, chainState, contestationDeadline, snapshotNumber};
 *   Contest: when not adopted, re-post ContestTx if confirmed is newer than observed.
 */
export function* onClosedChainContestTx(
  closedState: ClosedState,
  newChainState: ChainStateAt,
  snapshotNumber: SnapshotNumber,
  contestationDeadline: UtcTime,
  signatures: MultiSignature,
  crs: CRS,
): ProgramGen<void> {
  const candidate =
    closedState.unconfirmedSnapshot === null
      ? null
      : mkSeenSnapshot(closedState.unconfirmedSnapshot, emptySignatories());
  const retain = function* (evidence: VerifiedSnapshot): ProgramGen<void> {
    yield* progChange({
      kind: "SnapshotConfirmed",
      headId: closedState.headId,
      snapshot: evidence.snapshot,
      signatures,
    });
  };
  const adopted = yield* adoptSnapshot(
    closedState.parameters.parties,
    snapshotNumber,
    signatures,
    candidate,
    retain,
    crs,
  );
  yield* progChange({
    kind: "HeadContested",
    headId: closedState.headId,
    chainState: newChainState,
    contestationDeadline,
    snapshotNumber,
  });
  if (!adopted) {
    yield* postNewerSnapshot(
      closedState.headId,
      closedState.parameters,
      closedState.version,
      closedState.confirmedSnapshot,
      snapshotNumber,
    );
  }
}

/**
 * `onIdleChainInitTx env newChainState headId headSeed headParameters participants`:
 * open into the initialized head only when every configured party/participant
 * matches the observed init datum; otherwise emit IgnoredHeadInitializing.
 */
export function* onIdleChainInitTx(
  env: RuleEnvironment & { readonly unsyncedPeriod?: NominalDiffTime },
  newChainState: ChainStateAt,
  headId: HeadId,
  headSeed: HeadSeed,
  headParameters: HeadParameters,
  participants: readonly OnChainId[],
): ProgramGen<void> {
  const configuredParties = [env.party, ...env.otherParties];
  const initializedParties = headParameters.parties;
  const ourParty = configuredParties.some((p) => p.vkey === env.party.vkey);
  const matches =
    samePartySet(configuredParties, initializedParties) &&
    ourParty &&
    headParameters.contestationPeriod === env.contestationPeriod &&
    headParameters.depositPeriod === env.depositPeriod &&
    sameOnChainIdSet(env.participants, participants);
  if (matches) {
    yield* progChange({
      kind: "HeadOpened",
      parameters: headParameters,
      chainState: newChainState,
      headId,
      headSeed,
      parties: initializedParties,
    });
  } else {
    yield* progChange({
      kind: "IgnoredHeadInitializing",
      headId,
      contestationPeriod: headParameters.contestationPeriod,
      parties: initializedParties,
      participants,
    });
  }
}

// ---------------------------------------------------------------------------
// 6. Tick / timers / out-of-sync (Rules/Chain/Tick.hs)
// ---------------------------------------------------------------------------

export interface ChainRuleEnvironment extends RuleEnvironment {
  /** `UnsyncedPeriod` in picoseconds; defaults to half the contestation period. */
  readonly unsyncedPeriod?: NominalDiffTime;
  /** `ActivationDelay` in picoseconds (deposit rules; slice 25). */
  readonly depositActivation?: NominalDiffTime;
}

function unsyncedPeriodPicos(env: ChainRuleEnvironment): NominalDiffTime {
  return env.unsyncedPeriod ?? defaultUnsyncedPeriodFor(env.contestationPeriod);
}

/**
 * `handleOutOfSync env now chainPoint chainTime syncStatus`: emit NodeUnsynced
 * when a previously synced node's chainTime + unsyncedPeriod is strictly before
 * wall-clock now, NodeSynced when catching up becomes in sync again.
 */
export function* handleOutOfSync(
  env: ChainRuleEnvironment,
  now: UtcTime,
  chainPoint: ChainPoint,
  chainTime: UtcTime,
  syncStatus: SyncedStatus,
): ProgramGen<void> {
  const threshold = unsyncedPeriodPicos(env);
  const nowPicos = utcTimeToPosixPicos(now);
  const chainPicos = utcTimeToPosixPicos(chainTime);
  const drift = nowPicos - chainPicos;
  const nodeOutOfSync = chainPicos + threshold < nowPicos;
  const newStatus: SyncedStatus = nodeOutOfSync ? "CatchingUp" : "InSync";
  const chainSlot = chainPointSlot(chainPoint);
  if (syncStatus === "InSync" && newStatus === "CatchingUp") {
    yield* progChange({ kind: "NodeUnsynced", chainSlot, chainTime, drift });
  } else if (syncStatus === "CatchingUp" && newStatus === "InSync") {
    yield* progChange({ kind: "NodeSynced", chainSlot, chainTime, drift });
  }
}

/**
 * `retransmit policy snapshot decommitTx`: sign the snapshot and emit
 * NetworkRetransmission [ReqSn header, ReqTx*, ReqSn header, AckSn].
 */
export function* retransmit(
  policy: Extract<Effect, { kind: "NetworkRetransmission" }>["policy"],
  snapshot: Snapshot,
  decommitTx: Tx | null,
): ProgramGen<void> {
  const signed = yield* progSignSnapshot(snapshot);
  const header = {
    kind: "ReqSn" as const,
    snapshotVersion: snapshot.version,
    snapshotNumber: snapshot.number,
    transactionIds: snapshot.confirmed.map((tx) => txIdKeyOfTx(tx)),
    decommitTx,
    depositTxId: snapshot.depositTxId,
  };
  const messages = [
    header,
    ...snapshot.confirmed.map((tx) => ({ kind: "ReqTx" as const, transaction: tx })),
    header,
    { kind: "AckSn" as const, signed, snapshotNumber: snapshot.number },
  ];
  yield* progEmit({ kind: "NetworkRetransmission", policy, messages });
}

function txIdKeyOfTx(tx: Tx): TxId {
  return txIdOf(tx);
}

/**
 * `notifyReadyToFanout ClosedState`:
 * trace "fanout deadline passed and notification is unsent"
 *   (chainTime > contestationDeadline && not readyToFanoutSent);
 * emit HeadIsReadyToFanout when true. Strict `>`: at the deadline not ready.
 */
export function* notifyReadyToFanout(closed: ClosedState, chainTime: UtcTime): ProgramGen<void> {
  const shouldNotify = yield* progTrace(
    "fanout deadline passed and notification is unsent",
    utcTimeLaterThan(chainTime, closed.contestationDeadline) && !closed.readyToFanoutSent,
  );
  if (shouldNotify) {
    yield* progChange({ kind: "HeadIsReadyToFanout", headId: closed.headId });
  }
}

export interface TickDepositHooks {
  /** Slice 25 deposit tick: `updateDepositStates env deposits chainTime`. */
  readonly updateDepositStates?: (
    env: ChainRuleEnvironment,
    pendingDeposits: PendingDeposits,
    chainTime: UtcTime,
  ) => ProgramGen<PendingDeposits>;
  /** Slice 25 deposit request hook: `maybeRequestDepositSnapshot`. */
  readonly maybeRequestDepositSnapshot?: (
    env: ChainRuleEnvironment,
    chainTime: UtcTime,
    pendingDeposits: PendingDeposits,
    open: OpenState,
  ) => ProgramGen<void>;
}

/**
 * `handleTick env now pendingDeposits headState chainTime chainPoint syncStatus`:
 * change TickObserved, run handleOutOfSync, update deposits (injected, slice 25),
 * then:
 *   - Open: retransmit the in-flight ReqSn/AckSn on an in-sync tick (when leader
 *     and the cached snapshot matches the open version; find the matching
 *     decommit tx among decommitTx and allTxs), then maybeRequestDepositSnapshot;
 *   - Closed / FanoutProgress(DatumClosed): notifyReadyToFanout when past deadline.
 */
export function* handleTick(args: {
  readonly env: ChainRuleEnvironment;
  readonly now: UtcTime;
  readonly pendingDeposits: PendingDeposits;
  readonly headState: HeadState;
  readonly chainTime: UtcTime;
  readonly chainPoint: ChainPoint;
  readonly syncStatus: SyncedStatus;
  readonly depositHooks?: TickDepositHooks;
}): ProgramGen<void> {
  const { env, now, headState, chainTime, chainPoint, syncStatus } = args;
  yield* progChange({ kind: "TickObserved", chainPoint, chainTime });
  yield* handleOutOfSync(env, now, chainPoint, chainTime, syncStatus);

  let depositsAtTick = args.pendingDeposits;
  if (args.depositHooks?.updateDepositStates !== undefined) {
    depositsAtTick = yield* args.depositHooks.updateDepositStates(env, depositsAtTick, chainTime);
  }

  switch (headState.kind) {
    case "Open": {
      const open = headState.state;
      const chs = open.coordinatedHeadState;
      const seen = chs.seenSnapshot;
      if (syncStatus === "InSync" && seen.kind === "SeenSnapshot") {
        const snapshot = seen.cachedSnapshot.snapshot;
        if (isLeader(open.parameters, env.party, snapshot.number) && snapshot.version === chs.version) {
          const policy = {
            kind: "RetryWhenStalled" as const,
            snapshotNumber: snapshot.number,
            signatures: BigInt(seen.signatories.size ?? 0),
          };
          if (snapshot.utxoToDecommit === null) {
            yield* retransmit(policy, snapshot, null);
          } else {
            let decommit: Tx | null = null;
            if (chs.decommitTx !== null && matchesSnapshotDecommitTx(snapshot, chs.decommitTx)) {
              decommit = chs.decommitTx;
            }
            if (decommit === null) {
              for (const tx of chs.allTxs.values()) {
                if (matchesSnapshotDecommitTx(snapshot, tx)) {
                  decommit = tx;
                  break;
                }
              }
            }
            if (decommit !== null) {
              yield* retransmit(policy, snapshot, decommit);
            }
          }
        }
      }
      if (args.depositHooks?.maybeRequestDepositSnapshot !== undefined) {
        yield* args.depositHooks.maybeRequestDepositSnapshot(
          env,
          chainTime,
          depositsForHeadWithoutFinalizedCommit(open, depositsAtTick),
          open,
        );
      }
      return;
    }
    default: {
      const closed = getClosedState(headState);
      if (closed !== null) {
        yield* notifyReadyToFanout(closed, chainTime);
      }
      return;
    }
  }
}

// ---------------------------------------------------------------------------
// 7. Rollback (Rules/Chain/Rollback.hs)
// ---------------------------------------------------------------------------

/** `maybeRepostIncrementTx`: re-post IncrementTx after rollback erased it. */
export function* maybeRepostIncrementTx(args: {
  readonly headSeed: Extract<PostChainTx, { kind: "IncrementTx" }>["headSeed"];
  readonly headId: HeadId;
  readonly headParameters: HeadParameters;
  readonly pendingDeposits: PendingDeposits;
  readonly confirmedSnapshot: ConfirmedSnapshot;
  readonly finalizedCommit: FinalizedSnapshot | null;
  readonly rolledBackSlot: ChainSlot;
}): ProgramGen<void> {
  const repost = function* (
    incrementingSnapshot: ConfirmedSnapshot,
    depositTxId: TxId,
  ): ProgramGen<void> {
    yield* progEmit({
      kind: "OnChainEffect",
      postChainTx: {
        kind: "IncrementTx",
        headSeed: args.headSeed,
        headId: args.headId,
        headParameters: args.headParameters,
        incrementingSnapshot,
        depositTxId,
      },
    });
  };

  const confirmed = args.confirmedSnapshot;
  if (confirmed.kind === "ConfirmedSnapshot") {
    const snap = confirmed.snapshot;
    if (
      snap.utxoToCommit !== null &&
      snap.depositTxId !== null &&
      args.pendingDeposits.has(txIdKey(snap.depositTxId))
    ) {
      yield* repost(confirmed, snap.depositTxId);
      return;
    }
  }
  const finalized = args.finalizedCommit;
  if (finalized !== null && args.rolledBackSlot < finalized.observedAtSlot) {
    const depositTxId = getSnapshot(finalized.snapshot).depositTxId;
    if (depositTxId !== null) {
      yield* repost(finalized.snapshot, depositTxId);
    }
  }
}

/** `maybeRepostDecrementTx`: re-post DecrementTx after rollback erased it. */
export function* maybeRepostDecrementTx(args: {
  readonly headSeed: Extract<PostChainTx, { kind: "DecrementTx" }>["headSeed"];
  readonly headId: HeadId;
  readonly headParameters: HeadParameters;
  readonly pendingDecommitTx: Tx | null;
  readonly confirmedSnapshot: ConfirmedSnapshot;
  readonly finalizedDecommit: FinalizedSnapshot | null;
  readonly rolledBackSlot: ChainSlot;
}): ProgramGen<void> {
  const repost = function* (decrementingSnapshot: ConfirmedSnapshot): ProgramGen<void> {
    yield* progEmit({
      kind: "OnChainEffect",
      postChainTx: {
        kind: "DecrementTx",
        headSeed: args.headSeed,
        headId: args.headId,
        headParameters: args.headParameters,
        decrementingSnapshot,
      },
    });
  };
  const confirmed = args.confirmedSnapshot;
  if (
    args.pendingDecommitTx !== null &&
    confirmed.kind === "ConfirmedSnapshot" &&
    confirmed.snapshot.utxoToDecommit !== null
  ) {
    yield* repost(confirmed);
    return;
  }
  const finalized = args.finalizedDecommit;
  if (finalized !== null && args.rolledBackSlot < finalized.observedAtSlot) {
    yield* repost(finalized.snapshot);
  }
}

/**
 * `handleRollback env now pendingDeposits st rolledBackChainState chainTime syncStatus`:
 *   change ChainRolledBack{chainState = rolledBackChainState};
 *   handleOutOfSync env now (chainPoint rolledBackChainState) chainTime syncStatus;
 *   Open: maybeRepostIncrementTx ++ maybeRepostDecrementTx;
 *   FanoutProgress: injected fanout repost hook (slice 25);
 *   otherwise: no extra effect. L2 state is preserved (phase is not reverted).
 */
export function* handleRollback(args: {
  readonly env: ChainRuleEnvironment;
  readonly now: UtcTime;
  readonly pendingDeposits: PendingDeposits;
  readonly headState: HeadState;
  readonly rolledBackChainState: ChainStateAt;
  readonly chainTime: UtcTime;
  readonly syncStatus: SyncedStatus;
  readonly repostFanoutStep?: (state: PartialFanoutState) => ProgramGen<void>;
}): ProgramGen<void> {
  const { env, now, headState, rolledBackChainState, chainTime, syncStatus } = args;
  yield* progChange({ kind: "ChainRolledBack", chainState: rolledBackChainState });
  yield* handleOutOfSync(env, now, rolledBackChainState.recordedAt ?? { kind: "ChainPointAtGenesis" }, chainTime, syncStatus);
  const rolledBackSlot = chainStateSlot(rolledBackChainState);

  switch (headState.kind) {
    case "Open": {
      const open = headState.state;
      const chs = open.coordinatedHeadState;
      yield* maybeRepostIncrementTx({
        headSeed: open.headSeed,
        headId: open.headId,
        headParameters: open.parameters,
        pendingDeposits: depositsForHead(open.headId, args.pendingDeposits),
        confirmedSnapshot: chs.confirmedSnapshot,
        finalizedCommit: chs.finalizedCommit,
        rolledBackSlot,
      });
      yield* maybeRepostDecrementTx({
        headSeed: open.headSeed,
        headId: open.headId,
        headParameters: open.parameters,
        pendingDecommitTx: chs.decommitTx,
        confirmedSnapshot: chs.confirmedSnapshot,
        finalizedDecommit: chs.finalizedDecommit,
        rolledBackSlot,
      });
      return;
    }
    case "FanoutProgress": {
      if (args.repostFanoutStep !== undefined) {
        yield* args.repostFanoutStep(headState.state);
      }
      return;
    }
    default: {
      return;
    }
  }
}

// ---------------------------------------------------------------------------
// 8. Snapshot settlement workflow (Rules/Chain/Settlement.hs)
// ---------------------------------------------------------------------------

/** `Settlement tx = Increment (TxIdType tx) | Decrement (UTxOType tx)`. */
export type Settlement =
  | { readonly kind: "Increment"; readonly depositTxId: TxId }
  | { readonly kind: "Decrement"; readonly distributed: SnapshotUTxO };

function matchesSettlement(settlement: Settlement, snapshot: Snapshot): boolean {
  switch (settlement.kind) {
    case "Increment":
      return snapshot.depositTxId !== null && bytesEqual(snapshot.depositTxId, settlement.depositTxId);
    case "Decrement":
      return snapshot.utxoToDecommit !== null;
  }
}

/** `settledRequestContext version previous deposits state`. */
function settledRequestContext(
  version: SnapshotVersion,
  previous: Snapshot,
  deposits: PendingDeposits,
  chs: CoordinatedHeadState,
): RequestContext {
  return {
    contextVersion: version,
    contextSnapshot: previous,
    contextTransactions: chs.localTxs,
    contextDeposits: deposits,
    contextSelectedDeposit: chs.currentDepositTxId,
    contextDecommit: decommitStatus(version, previous, chs.decommitTx),
    contextSettlingCommit: null,
  };
}

/**
 * Re-stage the OpenState after the program's emitted changes by folding them
 * through `aggregateNodeState` (pure State.Head/Coordinated replay). Used for
 * the request context taken from the settlement's staged runtime state.
 */
function stagedOpenState(
  openState: OpenState,
  pendingDeposits: PendingDeposits,
  changes: readonly StateChanged[],
): OpenState {
  let node: NodeState = {
    kind: "NodeInSync",
    headState: { kind: "Open", state: openState },
    deposits: trackedFromPending(pendingDeposits),
    chainPointTime: {
      currentSlot: chainStateSlot(openState.chainState),
      currentChainTime: initialChainTime,
      drift: 0n,
    },
  };
  for (const change of changes) node = aggregateNodeState(node, change);
  if (node.headState.kind !== "Open") {
    throw new Error(`stagedOpenState: head left Open (${node.headState.kind})`);
  }
  return node.headState.state;
}

/**
 * `sendSnapshot runtime request`: stage requestSnapshot (SnapshotRequestDecided)
 * and broadcast the ReqSn. `requestMatches` holds because the request was built
 * from the current settled context.
 */
export function* sendSnapshotProposal(request: SnapshotRequest): ProgramGen<void> {
  const accepted = yield* progTrace("proposal matches the current snapshot context", true);
  if (accepted) {
    yield* progChange({ kind: "SnapshotRequestDecided", snapshotNumber: request.selectedNumber });
    yield* progEmit({ kind: "NetworkEffect", message: requestMessage(request) });
  }
}

/**
 * `maybeRequestSnapshotAfterVersionBump runtime parameters party nextSn request
 *   version newVersion seenSnapshot`:
 * eligible = leader for nextSn AND newVersion > old version AND not collecting acks.
 */
export function* maybeRequestSnapshotAfterVersionBump(args: {
  readonly parameters: HeadParameters;
  readonly party: Party;
  readonly nextSnapshotNumber: SnapshotNumber;
  readonly request: SnapshotRequest | null;
  readonly version: SnapshotVersion;
  readonly newVersion: SnapshotVersion;
  readonly seenSnapshot: SeenSnapshot;
}): ProgramGen<void> {
  const request = args.request;
  if (request === null) return;
  const eligible = yield* progTrace(
    "leader can request at the advanced version",
    isLeader(args.parameters, args.party, args.nextSnapshotNumber) &&
      args.newVersion > args.version &&
      !isCollectingAcks(args.seenSnapshot),
  );
  if (eligible) {
    yield* sendSnapshotProposal(request);
  }
}

/**
 * `Settlement.workflow Args`: always records finalization first
 * (CommitFinalized / DecommitFinalized), then:
 *   - records settlement and adopts the seen snapshot only when number/version/
 *     settlement match and its multisignature verifies;
 *   - requests the next snapshot on the advanced version when leader and not
 *     collecting AckSns.
 */
export function* settlementWorkflow(args: {
  readonly env: ChainRuleEnvironment;
  readonly pendingDeposits: PendingDeposits;
  readonly openState: OpenState;
  readonly newChainState: ChainStateAt;
  readonly newVersion: SnapshotVersion;
  readonly settlement: Settlement;
  readonly snapshotNumber: SnapshotNumber;
  readonly signatures: MultiSignature;
  readonly crs: CRS;
}): ProgramGen<void> {
  const { env, pendingDeposits, openState, newChainState, newVersion, settlement, snapshotNumber, signatures, crs } =
    args;
  const chs = openState.coordinatedHeadState;
  const changes: StateChanged[] = [];
  const record = function* (event: StateChanged): ProgramGen<void> {
    changes.push(event);
    yield* progChange(event);
  };

  // RecordSettlement
  switch (settlement.kind) {
    case "Increment":
      yield* record({
        kind: "CommitFinalized",
        chainState: newChainState,
        headId: openState.headId,
        newVersion,
        depositTxId: settlement.depositTxId,
      });
      break;
    case "Decrement":
      yield* record({
        kind: "DecommitFinalized",
        chainState: newChainState,
        headId: openState.headId,
        distributedUTxO: settlement.distributed,
        newVersion,
      });
      break;
  }

  // ChooseCandidate
  const previous = getSnapshot(chs.confirmedSnapshot);
  const seen = chs.seenSnapshot;
  let snapshotForRequest: Snapshot = previous;
  let seenForRequest: SeenSnapshot = seen;

  const candidateMatches =
    seen.kind === "SeenSnapshot" &&
    seen.cachedSnapshot.snapshot.number === snapshotNumber &&
    seen.cachedSnapshot.snapshot.version + 1n === newVersion &&
    matchesSettlement(settlement, seen.cachedSnapshot.snapshot);

  if (candidateMatches && seen.kind === "SeenSnapshot") {
    yield* progTrace("settlement matches the seen snapshot", true);
    const candidateSnapshot = seen.cachedSnapshot.snapshot;
    const verified: VerifyOutcome = yield* progVerifySnapshot(
      openState.parameters.parties,
      signatures,
      getSignableRepresentation(candidateSnapshot, crs),
    );
    yield* progTrace("settlement signatures verify", verified.ok);
    if (verified.ok) {
      yield* record({
        kind: "SnapshotConfirmed",
        headId: openState.headId,
        snapshot: candidateSnapshot,
        signatures,
      });
      snapshotForRequest = candidateSnapshot;
      seenForRequest = { kind: "LastSeenSnapshot", lastSeen: candidateSnapshot.number };
    }
  } else {
    yield* progTrace("settlement matches the seen snapshot", false);
  }

  // RequestNext
  const stagedChs = stagedOpenState(openState, pendingDeposits, changes).coordinatedHeadState;
  const context: RequestContext =
    settlement.kind === "Increment"
      ? settledRequestContext(
          newVersion,
          snapshotForRequest,
          deleteDeposit(pendingDeposits, settlement.depositTxId),
          { ...stagedChs, currentDepositTxId: null },
        )
      : settledRequestContext(newVersion, snapshotForRequest, pendingDeposits, stagedChs);
  const request = chainedRequest(env.snapshotLimits, context);
  yield* maybeRequestSnapshotAfterVersionBump({
    parameters: openState.parameters,
    party: env.party,
    nextSnapshotNumber: snapshotForRequest.number + 1n,
    request,
    version: chs.version,
    newVersion,
    seenSnapshot: seenForRequest,
  });
}

// ---------------------------------------------------------------------------
// 9. ChainInput dispatch for the rules owned by this slice (Rules/Chain.hs)
// ---------------------------------------------------------------------------

function rejectNotOurHead(ourHeadId: HeadId, otherHeadId: HeadId): LogicError {
  return { kind: "NotOurHead", ourHeadId, otherHeadId };
}

type UnhandledInputError = Extract<LogicError, { kind: "UnhandledInput" }>;

export interface ChainInputRuleArgs {
  readonly env: ChainRuleEnvironment;
  readonly now: UtcTime;
  readonly pendingDeposits: PendingDeposits;
  readonly headState: HeadState;
  readonly event: ChainEvent;
  readonly syncStatus: SyncedStatus;
  readonly crs: CRS;
  readonly depositHooks?: TickDepositHooks;
  readonly repostFanoutStep?: (state: PartialFanoutState) => ProgramGen<void>;
  /**
   * Optional handler for OnChainTx constructors owned by adjacent slices
   * (deposits / fanout). Return null to fall through to UnhandledInput.
   */
  readonly otherObservation?: (args: {
    readonly observedTx: Extract<OnChainTx, { kind: "OnDepositTx" | "OnRecoverTx" | "OnFanoutTx" | "OnPartialFanoutTx" }>;
    readonly newChainState: ChainStateAt;
    readonly headState: HeadState;
    readonly pendingDeposits: PendingDeposits;
  }) => ProgramGen<void> | null;
}

function* rejectUnhandled(event: ChainEvent, headState: HeadState): ProgramGen<void> {
  const input: Input = { kind: "ChainInput", chainEvent: event };
  const error: UnhandledInputError = { kind: "UnhandledInput", input, currentHeadState: headState };
  yield { kind: "Reject", error };
}

/**
 * `handleChainInput env now pendingDeposits st (ChainInput ev) syncStatus` —
 * the subset owned by slice 24: Tick, Rollback, OnInitTx, OnCloseTx, OnContestTx,
 * OnIncrementTx / OnDecrementTx (settlement). Anything else falls through to
 * UnhandledInput (or an injected adjacent-slice handler).
 */
export function* handleChainInputProgram(args: ChainInputRuleArgs): ProgramGen<void> {
  const { env, now, pendingDeposits, headState, event, syncStatus, crs } = args;
  switch (event.kind) {
    case "Tick": {
      yield* handleTick({
        env,
        now,
        pendingDeposits,
        headState,
        chainTime: event.chainTime,
        chainPoint: event.chainPoint,
        syncStatus,
        depositHooks: args.depositHooks,
      });
      return;
    }
    case "Rollback": {
      yield* handleRollback({
        env,
        now,
        pendingDeposits,
        headState,
        rolledBackChainState: event.rolledBackChainState,
        chainTime: event.chainTime,
        syncStatus,
        repostFanoutStep: args.repostFanoutStep,
      });
      return;
    }
    case "Observation": {
      const observed = event.observedTx;
      const newChainState = event.newChainState;
      switch (observed.kind) {
        case "OnInitTx": {
          if (canOpenHead(headState, observed.headId)) {
            yield* onIdleChainInitTx(
              env,
              newChainState,
              observed.headId,
              observed.headSeed,
              observed.headParameters,
              observed.participants,
            );
            return;
          }
          break;
        }
        case "OnCloseTx": {
          if (headState.kind === "Open") {
            const open = headState.state;
            if (open.headId.equals(observed.headId)) {
              yield* onOpenChainCloseTx(
                open,
                newChainState,
                observed.snapshotNumber,
                observed.contestationDeadline,
                observed.signatures,
                crs,
              );
              return;
            }
            yield* progRejectRaw(rejectNotOurHead(open.headId, observed.headId));
            return;
          }
          break;
        }
        case "OnContestTx": {
          const closed = getClosedState(headState);
          if (closed !== null) {
            if (closed.headId.equals(observed.headId)) {
              yield* onClosedChainContestTx(
                closed,
                newChainState,
                observed.snapshotNumber,
                observed.contestationDeadline,
                observed.signatures,
                crs,
              );
              return;
            }
            yield* progRejectRaw(rejectNotOurHead(closed.headId, observed.headId));
            return;
          }
          break;
        }
        case "OnIncrementTx":
        case "OnDecrementTx": {
          if (headState.kind === "Open") {
            const open = headState.state;
            if (open.headId.equals(observed.headId)) {
              const pending = depositsForHeadWithoutFinalizedCommit(open, pendingDeposits);
              const settlement: Settlement =
                observed.kind === "OnIncrementTx"
                  ? { kind: "Increment", depositTxId: observed.depositTxId }
                  : { kind: "Decrement", distributed: observed.distributedUTxO };
              yield* settlementWorkflow({
                env,
                pendingDeposits: pending,
                openState: open,
                newChainState,
                newVersion: observed.newVersion,
                settlement,
                snapshotNumber: observed.snapshotNumber,
                signatures: observed.signatures,
                crs,
              });
              return;
            }
            yield* progRejectRaw(rejectNotOurHead(open.headId, observed.headId));
            return;
          }
          break;
        }
        case "OnDepositTx":
        case "OnRecoverTx":
        case "OnFanoutTx":
        case "OnPartialFanoutTx": {
          if (args.otherObservation !== undefined) {
            const program = args.otherObservation({
              observedTx: observed,
              newChainState,
              headState,
              pendingDeposits,
            });
            if (program !== null) {
              yield* program;
              return;
            }
          }
          break;
        }
      }
      break;
    }
    case "PostTxError":
      break;
  }
  yield* rejectUnhandled(event, headState);
}

function* progRejectRaw(error: LogicError): ProgramGen<never> {
  yield { kind: "Reject", error };
  return undefined as unknown as never;
}
