/**
 * Slice 39 — Direct backend chain handlers
 * (`Hydra.Chain.Direct.Handlers` + `Hydra.Chain.Direct.withDirectChain`).
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0):
 *
 *  - `Hydra/Chain/Direct/Handlers.hs`: `L1Tx` (Conway/Dijkstra unsigned tx +
 *    tx id), `SubmissionResult { Accepted | RebuildRequired | Rejected }`,
 *    `submissionError` (`FailedToPostTx` / `FailedToPostL1Tx`), `submitSigned`
 *    (user-signed txs are forwarded once, never rebuilt), `mkChain.postTx`
 *    (`postWithOneRetry`, OnChainEffect -> node-built L1 tx ->
 *    LocalTxSubmission), `chainSyncHandler.onRollForward` /
 *    `onRollBackward` -> callback ChainEvent (Observation / Rollback / Tick),
 *    `maybeObserveSomeTx`, `convertObservation`, `hasRequiredOutput`,
 *    `StartingDecision { FromProvided | FromTip | FromPersisted }`.
 *  - `Hydra/Chain/Direct.hs`: `withDirectChain` startup prefix selection:
 *    persisted prefix points (`prefixOf chainStateHistory`), `--start-chain-from`
 *    when newer than persisted, tip fallback when the chosen head is genesis;
 *    `chainSyncFindIntersect` with that prefix (IntersectNotFound throws);
 *    `chainSyncClient` request-next loop; `txSubmissionClient` submit frames.
 *
 * Wiring over our slices:
 *  - observation = slice 37 `observeBlock` / `rollBackward` (ChainStateHistory
 *    + tracked deposits -> ChainInput / ChainEvent; Tick after block txs);
 *  - transport = slice 38 `N2cClient` (LocalChainSync 5, LocalTxSubmission 6,
 *    LocalStateQuery 7, era-history TimeHandle);
 *  - tx construction = slices 15-19 builders behind a `DirectTxBuilder` seam
 *    (wallet balancing / coin selection / signing lands in slice 40 TinyWallet;
 *    until then the builder hook lets callers supply the node-built L1 tx,
 *    e.g. `buildInitTx` result adapted by `l1TxFromBuildResult`).
 *
 * ChainComponent seam: `DirectChainComponent` implements node loop's
 * `ChainAdapter { postTx }` (slice 29) and exposes `submitPostChainTx`,
 * `submitL1Tx`, `waitForInclusion`, `syncOnce` and the startup synchronizer.
 *
 * Wait-for-inclusion (`Hydra.Chain.CardanoClient.awaitTransaction` analogue at
 * the handler layer): a submitted tx id resolves `{kind:"included"}` when its
 * observed block arrives via `onRollForward`; a `RollBackward` before inclusion
 * resolves `{kind:"timeout", reason:"rollback"}` (and a deadline resolves
 * `reason:"deadline"`); included records older than a rollback slot are dropped.
 *
 * Runtime logging: every handler state transition emits one `event=handlers_*`
 * line with the identifying tx id / slot / block number (no gate log step in
 * slice 39, so these are visible in tests/PR only).
 */
import {
  CborArray,
  CborText,
  CborUInt,
  type CborObj,
} from "@harmoniclabs/cbor";

import { bytesToHex } from "../../crypto/hydraKeys.ts";
import {
  initialObservationState,
  observeBlock,
  observationToOnChainTx,
  rollBackward,
  type BlockObservationResult,
  type ChainInput,
  type ChainObservationState,
  type RollbackObservationResult,
  type ObserveBlockOptions,
} from "../observation.ts";
import {
  chainPointSlot,
  chainStateSlot,
  type ChainContext,
  type ChainStateAt,
} from "../chainState.ts";
import {
  compareChainPoints,
  type ChainStateHistory,
} from "../chainHistory.ts";
import {
  chainPointAtGenesis,
  type ChainEvent,
  type ChainPoint,
  type ChainSlot,
  type NominalDiffTime,
  type PostChainTx,
  type PostTxError,
} from "../../headLogic/types.ts";
import type { Tx } from "../../wire/headTypes.ts";
import type { SnapshotUTxO } from "../../wire/snapshot.ts";
import type { ChainAdapter } from "../../node/node.ts";
import {
  N2cClient,
  type N2cChainPoint,
  type N2cIntersectResultFound,
  type N2cPointSpec,
  type N2cSubmitResult,
} from "./n2c.ts";
import {
  newCachedTimeHandle,
  queryTimeHandle,
  type DirectTimeHandle,
  type DirectTimeHandleFactory,
} from "./timeHandle.ts";
import { resolveScriptRegistryFromChain } from "./registry.ts";
import type { Era, Network } from "../../tx/observe.ts";

// ---------------------------------------------------------------------------
// L1Tx + SubmissionResult (Hydra.Chain.Direct.Handlers)
// ---------------------------------------------------------------------------

export type L1Era = "conway" | "dijkstra";
export const L1_ERA_INDEX: Readonly<Record<L1Era, number>> = Object.freeze({
  conway: 6,
  dijkstra: 7,
});

/** Haskell `L1Tx = ConwayTx Tx | DijkstraTx Tx`: signed L1 bytes + tx id. */
export interface L1Tx {
  readonly era: L1Era;
  /** Serialised signed/unsigned transaction bytes submitted to LocalTxSubmission. */
  readonly txBytes: Uint8Array;
  /** 32-byte L1 tx id (`l1TxId` = body hash, Conway or Dijkstra block-format hash). */
  readonly txId: Uint8Array;
}

/** Adapt a slices 15-19 builder result (`{ txBytes, tx }`) into an `L1Tx`. */
export function l1TxFromBuildResult(
  result: {
    readonly txBytes: Uint8Array;
    readonly tx: { readonly body: { readonly hash: { toBuffer(): Uint8Array } } };
  },
  era: L1Era = "conway",
): L1Tx {
  const id = result.tx.body.hash.toBuffer();
  if (id.length !== 32) {
    throw new DirectHandlersError(
      "invalid_tx_id",
      `l1TxFromBuildResult: body hash must be 32 bytes, got ${id.length}`,
    );
  }
  return {
    era,
    txBytes: new Uint8Array(result.txBytes),
    txId: new Uint8Array(id),
  };
}

/** Haskell `submissionId :: L1Tx -> TxId`. */
export function submissionId(tx: L1Tx): Uint8Array {
  return new Uint8Array(tx.txId);
}

/** Haskell `SubmissionResult = Accepted | RebuildRequired err | Rejected err`. */
export type SubmissionResult =
  | { readonly kind: "Accepted" }
  | { readonly kind: "RebuildRequired"; readonly error: PostTxError }
  | { readonly kind: "Rejected"; readonly error: PostTxError };

export class DirectHandlersError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "DirectHandlersError";
    this.code = code;
  }
}

/** Haskell `submissionError tx reason = FailedToPostTx reason signed`. */
export function submissionError(tx: L1Tx, reason: string): PostTxError {
  return {
    kind: "FailedToPostTx",
    failureReason: reason,
    failingTx: tx.txBytes as Tx,
  };
}

/** Haskell `UnexpectedPostTxError{ failureReason }`. */
export function unexpectedPostTxError(failureReason: string): PostTxError {
  return { kind: "UnexpectedPostTxError", failureReason };
}

/**
 * Detect `TxValidationEraMismatch` in a LocalTxSubmission reject payload: the
 * cardano-node encoding is `[[requestedEra, requestedName], [currentEra,
 * currentName]]` (or wrapped in a one-element list), distinct from a
 * `ConwayApplyTxError` (`[[eraIndex, [applyErrors...]]]`).
 */
export function isEraMismatchError(errorCbor: CborObj | null): boolean {
  if (errorCbor === null) return false;
  const candidate =
    errorCbor instanceof CborArray && errorCbor.array.length === 1
      ? errorCbor.array[0] ?? errorCbor
      : errorCbor;
  if (!(candidate instanceof CborArray) || candidate.array.length !== 2) return false;
  const [left, right] = candidate.array;
  if (!(left instanceof CborArray) || !(right instanceof CborArray)) return false;
  if (left.array.length !== 2 || right.array.length !== 2) return false;
  return (
    left.array[0] instanceof CborUInt &&
    left.array[1] instanceof CborText &&
    right.array[0] instanceof CborUInt &&
    right.array[1] instanceof CborText
  );
}

// ---------------------------------------------------------------------------
// LocalTxSubmission: submitNodeTx / submitSigned / requireAccepted
// ---------------------------------------------------------------------------

export interface SubmitOptions {
  readonly timeoutMs?: number;
}

/** Haskell `submitNodeTx`: LocalTxSubmission `[0,[era,#6.24(txBytes)]]`. */
export async function submitNodeTx(
  client: N2cClient,
  tx: L1Tx,
  options: SubmitOptions = {},
): Promise<SubmissionResult> {
  const era = L1_ERA_INDEX[tx.era];
  const txIdHex = bytesToHex(tx.txId);
  console.log(
    `event=handlers_submit_tx tx_id=${txIdHex} era=${tx.era} era_index=${era} ` +
      `bytes=${tx.txBytes.length} ok=true`,
  );
  let reply: N2cSubmitResult;
  try {
    reply = await client.submitTx(
      tx.txBytes,
      options.timeoutMs === undefined ? { era } : { era, timeoutMs: options.timeoutMs },
    );
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    console.log(
      `event=handlers_submit_tx tx_id=${txIdHex} era=${tx.era} accepted=false ` +
        `stage=transport reason=${encodeLogToken(reason)} ok=false`,
    );
    throw err;
  }
  if (reply.ok) {
    console.log(
      `event=handlers_submit_tx tx_id=${txIdHex} era=${tx.era} accepted=true status=Accepted ok=true`,
    );
    return { kind: "Accepted" };
  }
  const reason = `LocalTxSubmission rejected: era=${String(era)}`;
  const error = submissionError(tx, reason);
  const eraMismatch = isEraMismatchError(reply.eraError);
  console.log(
    `event=handlers_submit_tx tx_id=${txIdHex} era=${tx.era} accepted=false ` +
      `status=${eraMismatch ? "RebuildRequired" : "Rejected"} era_mismatch=${String(eraMismatch)} ok=false`,
  );
  return eraMismatch
    ? { kind: "RebuildRequired", error }
    : { kind: "Rejected", error };
}

/** Haskell `requireAccepted`: Rejected/RebuildRequired throw the PostTxError. */
export function requireAccepted(result: SubmissionResult): void {
  if (result.kind === "Accepted") return;
  throw result.error;
}

/** Haskell `submitSigned`: user-signed transactions are forwarded once, never rebuilt. */
export async function submitSigned(
  client: N2cClient,
  tx: L1Tx,
  options: SubmitOptions = {},
): Promise<void> {
  const result = await submitNodeTx(client, tx, options);
  requireAccepted(result);
}

/** Haskell `postWithOneRetry`: rebuild once on RebuildRequired, then require accepted. */
export async function postWithOneRetry(
  postOnce: () => Promise<SubmissionResult>,
): Promise<SubmissionResult> {
  const first = await postOnce();
  if (first.kind === "Accepted") return first;
  if (first.kind === "Rejected") return first;
  const second = await postOnce();
  if (second.kind === "Accepted") return second;
  if (second.kind === "Rejected") return second;
  // A second RebuildRequired aborts this step without posting: terminal rejection.
  return { kind: "Rejected", error: second.error };
}

// ---------------------------------------------------------------------------
// StartingDecision + withDirectChain startup synchronisation
// ---------------------------------------------------------------------------

/** Haskell `StartingDecision = FromProvided cp | FromTip cp | FromPersisted cp Bool`. */
export type StartingDecision =
  | { readonly kind: "FromProvided"; readonly point: ChainPoint }
  | { readonly kind: "FromTip"; readonly point: ChainPoint }
  | {
      readonly kind: "FromPersisted";
      readonly point: ChainPoint;
      /** Whether the user-provided --start-chain-from point was set but ignored. */
      readonly startChainFromSet: boolean;
    };

/** `Hydra.Options.ChainPoint` (config shape) vs headLogic ChainPoint normalizer. */
export type ConfigChainPointLike =
  | { readonly kind: "genesis" }
  | { readonly kind: "point"; readonly slot: number | bigint; readonly headerHash: string };

export function normalizeStartChainFrom(
  point: ChainPoint | ConfigChainPointLike | null | undefined,
): ChainPoint | null {
  if (point === null || point === undefined) return null;
  if (point.kind === "genesis") return chainPointAtGenesis;
  if (point.kind === "ChainPointAtGenesis") return chainPointAtGenesis;
  if (point.kind === "ChainPoint") {
    return { kind: "ChainPoint", slot: point.slot, hash: new Uint8Array(point.hash) };
  }
  return {
    kind: "ChainPoint",
    slot: BigInt(point.slot),
    hash: Uint8Array.from(Buffer.from(point.headerHash, "hex")),
  };
}

export interface StartingPrefixSelection {
  /** Candidate intersection points newest-first (Haskell NonEmpty prefix). */
  readonly points: readonly ChainPoint[];
  /** Decision when known; null means the head is genesis -> caller must query tip (FromTip). */
  readonly decision: StartingDecision | null;
  readonly needsTip: boolean;
}

/**
 * `withDirectChain` prefix selection:
 *  - persistedPoints = known chain prefix from the persisted ChainStateHistory;
 *  - `--start-chain-from` wins only when it is strictly newer than persisted head;
 *  - otherwise persisted prefix, recording whether start-chain-from was set but ignored;
 *  - if the chosen head is genesis, the caller queries the tip and uses FromTip.
 */
export function selectStartingPrefix(
  persistedPoints: readonly ChainPoint[],
  startChainFromInput: ChainPoint | ConfigChainPointLike | null = null,
): StartingPrefixSelection {
  const persisted =
    persistedPoints.length > 0 ? [...persistedPoints] : [chainPointAtGenesis];
  const startChainFrom = normalizeStartChainFrom(startChainFromInput);
  const persistedHead = persisted[0]!;

  let startFromPrefix: ChainPoint[];
  let decision: StartingDecision;
  if (startChainFrom !== null && compareChainPoints(startChainFrom, persistedHead) > 0) {
    startFromPrefix = [startChainFrom];
    decision = { kind: "FromProvided", point: startChainFrom };
  } else {
    startFromPrefix = persisted;
    decision = {
      kind: "FromPersisted",
      point: persistedHead,
      startChainFromSet: startChainFrom !== null,
    };
  }

  if (startFromPrefix[0]!.kind === "ChainPointAtGenesis") {
    return { points: startFromPrefix, decision: null, needsTip: true };
  }
  return { points: startFromPrefix, decision, needsTip: false };
}

export function chainPointFromN2c(point: N2cChainPoint): ChainPoint {
  if (point === "origin") return chainPointAtGenesis;
  return { kind: "ChainPoint", slot: point.slot, hash: new Uint8Array(point.hash) };
}

export function toN2cPointSpec(point: ChainPoint): N2cPointSpec {
  if (point.kind === "ChainPointAtGenesis") return "origin";
  return { slot: point.slot, hash: point.hash };
}

/** Haskell `IntersectionNotFoundException { requestedPoints }`. */
export class IntersectionNotFoundError extends Error {
  readonly requestedPoints: readonly ChainPoint[];

  constructor(requestedPoints: readonly ChainPoint[]) {
    super(
      `None of the requested intersection points ${requestedPoints
        .map((p) => (p.kind === "ChainPointAtGenesis" ? "genesis" : `${p.slot.toString()}`))
        .join(", ")} were found on the local node.`,
    );
    this.name = "IntersectionNotFoundError";
    this.requestedPoints = [...requestedPoints];
  }
}

export interface StartupSyncOptions {
  /** Points from `prefixOf(chainStateHistory)` (newest first). */
  readonly persistedPoints?: readonly ChainPoint[];
  readonly startChainFrom?: ChainPoint | ConfigChainPointLike | null;
  readonly timeoutMs?: number;
  readonly logger?: (line: string) => void;
}

export interface StartupSyncResult {
  readonly decision: StartingDecision;
  readonly points: readonly ChainPoint[];
  readonly intersection: N2cIntersectResultFound;
}

/**
 * `withDirectChain` startup synchronisation: pick the prefix, query the tip
 * when starting from genesis (FromTip), send `FindIntersect` with the chosen
 * points and require `IntersectFound` (else `IntersectionNotFoundError`).
 */
export async function synchronizeOnStartup(
  client: N2cClient,
  options: StartupSyncOptions = {},
): Promise<StartupSyncResult> {
  const log = options.logger ?? console.log;
  const selection = selectStartingPrefix(
    options.persistedPoints ?? [chainPointAtGenesis],
    options.startChainFrom ?? null,
  );
  let points = selection.points;
  let decision = selection.decision;
  if (selection.needsTip) {
    const tipN2c = await client.queryChainPoint(
      options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs },
    );
    const tip = chainPointFromN2c(tipN2c);
    points = [tip];
    decision = { kind: "FromTip", point: tip };
  }
  if (decision === null) {
    // selectStartingPrefix only returns null together with needsTip; defensive.
    decision = { kind: "FromTip", point: points[0] ?? chainPointAtGenesis };
  }
  log(
    `event=handlers_startup_decision kind=${decision.kind} point_slot=${chainPointSlot(decision.point).toString()} ` +
      `points=${points.length} start_chain_from_set=${decision.kind === "FromPersisted" ? String(decision.startChainFromSet) : "false"} ok=true`,
  );
  const intersect = await client.chainSyncFindIntersect(
    points.map(toN2cPointSpec),
    options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs },
  );
  if (!intersect.found) {
    log(
      `event=handlers_startup_intersect points=${points.length} found=false ` +
        `tip_block=${intersect.tip.blockNo.toString()} ok=false`,
    );
    throw new IntersectionNotFoundError(points);
  }
  log(
    `event=handlers_startup_intersect points=${points.length} found=true ` +
      `point_slot=${intersect.point === "origin" ? "0" : intersect.point.slot.toString()} ` +
      `tip_block=${intersect.tip.blockNo.toString()} kind=${decision.kind} ok=true`,
  );
  return { decision, points, intersection: intersect };
}

// ---------------------------------------------------------------------------
// Tx builder seam (slices 15-19 behind slice 40 TinyWallet balancing)
// ---------------------------------------------------------------------------

export interface DirectTxBuildInput {
  readonly postChainTx: PostChainTx;
  readonly chainState: ChainStateAt;
  readonly spendableUTxO: SnapshotUTxO;
  readonly chainContext: ChainContext | null;
  readonly timeHandle: DirectTimeHandle;
  readonly network: Network;
  readonly depositPeriod?: NominalDiffTime;
}

/** Node-built L1 tx construction (slices 15-19 + slice 40 wallet balance/sign). */
export type DirectTxBuilder = (input: DirectTxBuildInput) => L1Tx | Promise<L1Tx>;

/** `prepareTxToPost`: prepare the node-built L1 tx for a PostChainTx. */
export async function prepareTxToPost(
  input: DirectTxBuildInput,
  builder?: DirectTxBuilder,
): Promise<L1Tx> {
  if (builder === undefined) {
    throw new DirectHandlersError(
      "no_builder",
      `prepareTxToPost: no L1 tx builder wired for ${input.postChainTx.kind} (wallet balance lands in slice 40)`,
    );
  }
  const tx = await builder(input);
  console.log(
    `event=handlers_tx_built kind=${input.postChainTx.kind} tx_id=${bytesToHex(tx.txId)} ` +
      `era=${tx.era} bytes=${tx.txBytes.length} ok=true`,
  );
  return tx;
}

// ---------------------------------------------------------------------------
// Wait-for-inclusion outcomes (CardanoClient.awaitTransaction handler layer)
// ---------------------------------------------------------------------------

export type InclusionOutcome =
  | {
      readonly kind: "included";
      readonly txId: Uint8Array;
      readonly point: ChainPoint;
      readonly blockNumber: bigint;
    }
  | {
      readonly kind: "timeout";
      readonly reason: "rollback" | "deadline";
      readonly txId: Uint8Array;
      readonly point?: ChainPoint;
    };

interface InclusionRecord {
  readonly point: ChainPoint;
  readonly blockNumber: bigint;
}

interface InclusionWaiter {
  readonly txIdHex: string;
  readonly txId: Uint8Array;
  readonly resolve: (outcome: InclusionOutcome) => void;
  readonly timer: ReturnType<typeof setTimeout> | null;
}

// ---------------------------------------------------------------------------
// ChainSyncHandler (Hydra.Chain.Direct.Handlers.chainSyncHandler)
// ---------------------------------------------------------------------------

export interface ChainSyncHandlerOptions {
  readonly network: Network;
  /** ChainEvent callback (node loop: enqueue ChainInput ChainEvent). */
  readonly callback?: (event: ChainEvent) => void;
  /** Optional per-tx ChainInput callback (slice 37 classification). */
  readonly onChainInput?: (input: ChainInput, event: ChainEvent) => void;
  readonly initialChainState?: ChainStateAt;
  readonly initialDeposits?: ChainObservationState["deposits"];
  /** Fixed time handle for fixture/recorded-block operation. */
  readonly timeHandle?: DirectTimeHandle;
  /** Per-slot cached time handle factory for live chain sync (blocks rollbacks). */
  readonly getTimeHandle?: DirectTimeHandleFactory;
  /** Block era override when passing raw block bytes (else auto-detect). */
  readonly era?: Era;
  readonly logger?: (line: string) => void;
  /** Default wall-clock deadline for waitForInclusion (no timer when omitted). */
  readonly defaultWaitTimeoutMs?: number;
}

/**
 * `chainSyncHandler`: transforms LocalChainSync RollForward/RollBackward into
 * ChainEvent callbacks (Observation + Tick after txs / Rollback) and ChainInput
 * classification, keeping the local `ChainObservationState` (history +
 * deposits). Also tracks submitted tx inclusion for `waitForInclusion`.
 */
export class ChainSyncHandler {
  state: ChainObservationState;
  private readonly options: ChainSyncHandlerOptions;
  private readonly log: (line: string) => void;
  private readonly inclusions = new Map<string, InclusionRecord>();
  private readonly waiters = new Map<string, InclusionWaiter>();

  constructor(options: ChainSyncHandlerOptions) {
    this.options = options;
    this.log = options.logger ?? console.log;
    this.state = initialObservationState({
      network: options.network,
      ...(options.initialChainState === undefined
        ? {}
        : { initialChainState: options.initialChainState }),
      ...(options.initialDeposits === undefined
        ? {}
        : { initialDeposits: options.initialDeposits }),
    });
  }

  /** Current local ChainStateAt (head of the ChainStateHistory). */
  currentChainState(): ChainStateAt {
    const head = this.state.history.history[0];
    if (head === undefined) throw new DirectHandlersError("empty_history", "ChainSyncHandler: empty history");
    return head;
  }

  /** Current local ChainStateHistory (rollback aware). */
  chainStateHistory(): ChainStateHistory {
    return this.state.history;
  }

  private async acquireTimeHandle(slot: ChainSlot): Promise<DirectTimeHandle> {
    if (this.options.getTimeHandle !== undefined) return this.options.getTimeHandle(slot);
    if (this.options.timeHandle !== undefined) return this.options.timeHandle;
    throw new DirectHandlersError(
      "no_time_handle",
      `ChainSyncHandler: no TimeHandle for slot ${slot.toString()}`,
    );
  }

  /** Acquire a time handle for the current local chain slot (builder env). */
  async currentTimeHandle(): Promise<DirectTimeHandle> {
    return this.acquireTimeHandle(chainStateSlot(this.currentChainState()));
  }

  /** Haskell `onRollForward header receivedTxs`: observe block, emit events. */
  async onRollForward(
    point: ChainPoint,
    blockInput: Uint8Array | Parameters<typeof observeBlock>[1],
  ): Promise<BlockObservationResult> {
    const slot = chainPointSlot(point);
    const timeHandle = await this.acquireTimeHandle(slot);
    const options: ObserveBlockOptions = {
      point,
      timeHandle: timeHandle.toChainTimeHandle(),
      ...(this.options.era === undefined ? {} : { era: this.options.era }),
    };
    const result = observeBlock(this.state, blockInput, options);
    this.state = result.state;

    let inputIndex = 0;
    for (const event of result.chainEvents) {
      if (event.kind === "Observation") {
        const input = result.inputs[inputIndex++];
        if (input !== undefined) this.options.onChainInput?.(input, event);
      }
      this.options.callback?.(event);
    }

    this.noteIncluded(result, point);
    this.log(
      `event=handlers_roll_forward slot=${slot.toString()} block_no=${result.block.blockNumber.toString()} ` +
        `txs=${result.block.transactions.length} inputs=${result.inputs.length} ` +
        `history=${this.state.history.history.length} ok=true`,
    );
    return result;
  }

  /** Haskell `onRollBackward point`: truncate history + emit Rollback. */
  async onRollBackward(point: ChainPoint): Promise<RollbackObservationResult> {
    const slot = chainPointSlot(point);
    const timeHandle = await this.acquireTimeHandle(slot);
    const result = rollBackward(this.state, point, {
      timeHandle: timeHandle.toChainTimeHandle(),
    });
    this.state = result.state;

    this.rollbackInclusions(result.rollbackSlot, point);
    this.options.callback?.(result.chainEvent);
    this.log(
      `event=handlers_roll_backward slot=${slot.toString()} restored_slot=${chainStateSlot(result.rolledBackChainState).toString()} ` +
        `history=${this.state.history.history.length} deposits=${this.state.deposits.size} ok=true`,
    );
    return result;
  }

  private noteIncluded(result: BlockObservationResult, point: ChainPoint): void {
    for (const txResult of result.results) {
      const txId = new Uint8Array(txResult.txId);
      const hex = bytesToHex(txId);
      this.inclusions.set(hex, { point, blockNumber: result.block.blockNumber });
      const waiter = this.waiters.get(hex);
      if (waiter !== undefined) {
        this.waiters.delete(hex);
        if (waiter.timer !== null) clearTimeout(waiter.timer);
        this.log(
          `event=handlers_inclusion_resolved tx_id=${hex} outcome=included ` +
            `slot=${chainPointSlot(point).toString()} block_no=${result.block.blockNumber.toString()} ok=true`,
        );
        waiter.resolve({
          kind: "included",
          txId,
          point,
          blockNumber: result.block.blockNumber,
        });
      }
    }
  }

  private rollbackInclusions(rollbackSlot: ChainSlot, point: ChainPoint): void {
    for (const [hex, record] of [...this.inclusions.entries()]) {
      if (chainPointSlot(record.point) > rollbackSlot) this.inclusions.delete(hex);
    }
    for (const [hex, waiter] of [...this.waiters.entries()]) {
      this.waiters.delete(hex);
      if (waiter.timer !== null) clearTimeout(waiter.timer);
      this.log(
        `event=handlers_inclusion_timeout tx_id=${hex} outcome=timeout reason=rollback ` +
          `slot=${chainPointSlot(point).toString()} ok=false`,
      );
      waiter.resolve({
        kind: "timeout",
        reason: "rollback",
        txId: waiter.txId,
        point,
      });
    }
  }

  /**
   * Await L1 inclusion of `txId`. Resolves `included` when an observed block
   * contains the tx; `timeout` reason `rollback` when a RollBackward arrives
   * before inclusion (or `deadline` when the optional timeout elapses).
   */
  waitForInclusion(
    txId: Uint8Array,
    options: { readonly timeoutMs?: number; readonly point?: ChainPoint } = {},
  ): Promise<InclusionOutcome> {
    const id = new Uint8Array(txId);
    const hex = bytesToHex(id);
    const already = this.inclusions.get(hex);
    if (already !== undefined) {
      return Promise.resolve({
        kind: "included",
        txId: id,
        point: already.point,
        blockNumber: already.blockNumber,
      });
    }
    const timeoutMs = options.timeoutMs ?? this.options.defaultWaitTimeoutMs;
    return new Promise<InclusionOutcome>((resolve) => {
      const timer =
        timeoutMs === undefined || timeoutMs <= 0
          ? null
          : setTimeout(() => {
              const waiter = this.waiters.get(hex);
              if (waiter === undefined) return;
              this.waiters.delete(hex);
              this.log(
                `event=handlers_inclusion_timeout tx_id=${hex} outcome=timeout reason=deadline ok=false`,
              );
              waiter.resolve({ kind: "timeout", reason: "deadline", txId: id });
            }, timeoutMs);
      this.waiters.set(hex, {
        txIdHex: hex,
        txId: id,
        resolve,
        timer,
      });
    });
  }

  /** Number of tracked included tx ids / pending inclusion waiters (tests/ops). */
  pendingInclusionCount(): number {
    return this.waiters.size;
  }
}

/** Haskell `convertObservation TimeHandle HeadObservation -> Maybe OnChainTx`. */
export function convertObservation(
  timeHandle: Parameters<typeof observationToOnChainTx>[1],
  observation: Parameters<typeof observationToOnChainTx>[0],
): ReturnType<typeof observationToOnChainTx> {
  return observationToOnChainTx(observation, timeHandle);
}

// ---------------------------------------------------------------------------
// DirectChainComponent: ChainComponent seam to node loop (ChainAdapter.postTx)
// ---------------------------------------------------------------------------

export interface DirectChainComponentOptions extends ChainSyncHandlerOptions {
  readonly client: N2cClient;
  /** Node-built L1 tx builder (slices 15-19 + slice 40 wallet). */
  readonly txBuilder?: DirectTxBuilder;
  readonly chainContext?: ChainContext | null;
  readonly depositPeriod?: NominalDiffTime;
  /** Per-request timeout for ChainSync/LSQ/submit rounds. */
  readonly timeoutMs?: number;
}

function encodeLogToken(text: string): string {
  return text.trim().replace(/\s+/g, "_").slice(0, 120);
}

/**
 * Chain component seam for node loop slice 29: `postTx(PostChainTx)` posts a
 * node-built L1 tx (one rebuild retry on RebuildRequired, rejections delivered
 * as a `PostTxError` ChainEvent), while `syncOnce` drives LocalChainSync and
 * `waitForInclusion` follows submitted tx inclusion / rollback.
 */
export class DirectChainComponent implements ChainAdapter {
  readonly client: N2cClient;
  readonly handler: ChainSyncHandler;
  private readonly options: DirectChainComponentOptions;
  private readonly log: (line: string) => void;

  constructor(options: DirectChainComponentOptions) {
    this.options = options;
    this.client = options.client;
    this.log = options.logger ?? console.log;
    const timeOptions =
      options.timeHandle === undefined && options.getTimeHandle === undefined
        ? { getTimeHandle: newCachedTimeHandle(options.client) }
        : {};
    this.handler = new ChainSyncHandler({
      ...options,
      ...timeOptions,
    });
  }

  /** Node loop `ChainAdapter.postTx`: post a node-built L1 tx. */
  postTx(postChainTx: PostChainTx): void {
    if (this.options.txBuilder === undefined) {
      throw unexpectedPostTxError(
        `no L1 tx builder wired for ${postChainTx.kind} (wallet balance lands in slice 40)`,
      );
    }
    this.log(`event=handlers_post_tx kind=${postChainTx.kind} ok=true`);
    void this.submitPostChainTx(postChainTx).then(
      (result) => {
        if (result.kind !== "Accepted") this.deliverPostTxError(postChainTx, result.error);
      },
      (err) => {
        const error =
          err !== null && typeof err === "object" && (err as { kind?: unknown }).kind !== undefined
            ? (err as PostTxError)
            : unexpectedPostTxError(err instanceof Error ? err.message : String(err));
        this.deliverPostTxError(postChainTx, error);
      },
    );
  }

  private deliverPostTxError(postChainTx: PostChainTx, error: PostTxError): void {
    this.log(
      `event=handlers_post_tx_error kind=${postChainTx.kind} error=${error.kind} ok=false`,
    );
    this.options.callback?.({
      kind: "PostTxError",
      postChainTx,
      postTxError: error,
      failingTx: null,
    });
  }

  /** Post bytes through LocalTxSubmission (`submitNodeTx`). */
  async submitL1Tx(tx: L1Tx): Promise<SubmissionResult> {
    return submitNodeTx(
      this.client,
      tx,
      this.options.timeoutMs === undefined ? {} : { timeoutMs: this.options.timeoutMs },
    );
  }

  /** Build the node-built L1 tx (slice 15-19 builder + wallet seam) and post it. */
  async submitPostChainTx(postChainTx: PostChainTx): Promise<SubmissionResult> {
    if (this.options.txBuilder === undefined) {
      throw new DirectHandlersError("no_builder", `submitPostChainTx: no L1 tx builder for ${postChainTx.kind}`);
    }
    const result = await postWithOneRetry(async () => {
      const chainState = this.handler.currentChainState();
      const timeHandle = await this.handler.currentTimeHandle();
      const input: DirectTxBuildInput = {
        postChainTx,
        chainState,
        spendableUTxO: chainState.spendableUTxO,
        chainContext: this.options.chainContext ?? null,
        timeHandle,
        network: this.options.network,
        ...(this.options.depositPeriod === undefined
          ? {}
          : { depositPeriod: this.options.depositPeriod }),
      };
      const tx = await prepareTxToPost(input, this.options.txBuilder);
      return submitNodeTx(
        this.client,
        tx,
        this.options.timeoutMs === undefined ? {} : { timeoutMs: this.options.timeoutMs },
      );
    });
    this.log(
      `event=handlers_post_result kind=${postChainTx.kind} status=${result.kind} ` +
        `error=${result.kind === "Accepted" ? "none" : result.error.kind} ok=${String(result.kind === "Accepted")}`,
    );
    return result;
  }

  /** LocalChainSync step: RequestNext -> RollForward/RollBackward handler. */
  async syncOnce(): Promise<
    | { readonly kind: "rollForward"; readonly point: ChainPoint; readonly result: BlockObservationResult }
    | { readonly kind: "rollBackward"; readonly point: ChainPoint; readonly result: RollbackObservationResult }
    | { readonly kind: "noBlockBytes"; readonly point: ChainPoint }
    | { readonly kind: "awaitReply" }
  > {
    const next = await this.client.chainSyncRequestNext({
      ...(this.options.timeoutMs === undefined ? {} : { timeoutMs: this.options.timeoutMs }),
      returnOnAwait: true,
    });
    if (next.kind === "awaitReply") {
      this.log(`event=handlers_sync_next reply=await ok=true`);
      return { kind: "awaitReply" };
    }
    if (next.kind === "rollForward") {
      const point = chainPointFromN2c(next.tip.point);
      if (next.blockBytes === null) {
        this.log(
          `event=handlers_sync_next reply=roll_forward slot=${chainPointSlot(point).toString()} ` +
            `block_bytes=0 decoded=false ok=true`,
        );
        return { kind: "noBlockBytes", point };
      }
      const result = await this.handler.onRollForward(point, next.blockBytes);
      return { kind: "rollForward", point, result };
    }
    const point = chainPointFromN2c(next.point);
    const result = await this.handler.onRollBackward(point);
    return { kind: "rollBackward", point, result };
  }

  /** Startup prefix selection + FindIntersect intersection. */
  async synchronizeOnStartup(options: StartupSyncOptions = {}): Promise<StartupSyncResult> {
    return synchronizeOnStartup(this.client, { logger: this.log, ...options });
  }

  /** Follow a submitted tx to inclusion / rollback timeout. */
  waitForInclusion(
    txId: Uint8Array,
    options: { readonly timeoutMs?: number; readonly point?: ChainPoint } = {},
  ): Promise<InclusionOutcome> {
    return this.handler.waitForInclusion(txId, options);
  }
}

// ---------------------------------------------------------------------------
// Direct handler defaults kept explicit for callers
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Live smoke CLI (scripts/n2c-smoke.sh --handlers)
// ---------------------------------------------------------------------------

interface SmokeCliArgs {
  socketPath: string;
  networkMagic: number;
  nodeLabel: string;
  timeoutMs: number;
  hydraScriptsTxId: string[];
  network: Network;
}

function parseSmokeCli(argv: readonly string[]): SmokeCliArgs {
  let socketPath = process.env.N2C_SOCKET ?? "";
  let networkMagic = process.env.NETWORK_MAGIC !== undefined ? Number(process.env.NETWORK_MAGIC) : NaN;
  let nodeLabel = process.env.N2C_NODE ?? "node";
  let timeoutMs = process.env.N2C_TIMEOUT_MS !== undefined ? Number(process.env.N2C_TIMEOUT_MS) : 5000;
  let hydraScriptsTxId: string[] =
    (process.env.N2C_HYDRA_SCRIPTS_TX_ID ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  let network: Network = process.env.N2C_NETWORK === "mainnet" ? "mainnet" : "testnet";
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--socket" && i + 1 < argv.length) socketPath = argv[++i]!;
    else if (arg === "--magic" && i + 1 < argv.length) networkMagic = Number(argv[++i]!);
    else if (arg === "--node" && i + 1 < argv.length) nodeLabel = argv[++i]!;
    else if (arg === "--timeout-ms" && i + 1 < argv.length) timeoutMs = Number(argv[++i]!);
    else if (arg === "--hydra-scripts-tx-id" && i + 1 < argv.length) {
      hydraScriptsTxId = hydraScriptsTxId.concat(
        argv[++i]!.split(",").map((s) => s.trim()).filter((s) => s.length > 0),
      );
    } else if (arg === "--network" && i + 1 < argv.length) {
      network = argv[++i]! === "mainnet" ? "mainnet" : "testnet";
    }
  }
  return { socketPath, networkMagic, nodeLabel, timeoutMs, hydraScriptsTxId, network };
}

export interface DirectHandlersSmokeOptions {
  readonly socketPath: string;
  readonly networkMagic: number;
  readonly nodeLabel?: string;
  readonly timeoutMs?: number;
  readonly hydraScriptsTxId?: readonly string[];
  readonly network?: Network;
}

export interface DirectHandlersSmokeResult {
  readonly ok: true;
  readonly nodeLabel: string;
  readonly decisionKind: StartingDecision["kind"];
  readonly tipSlot: bigint;
  readonly timeHandleOk: boolean;
  readonly syncReply: "awaitReply" | "rollForward" | "rollBackward";
}

/**
 * Live smoke: handshake + TimeHandle (slot->POSIX ms) + startup sync
 * (prefix selection -> tip fallback -> FindIntersect) + one LocalChainSync
 * RequestNext observation + optional published script registry resolution via
 * LSQ GetUTxOByTxIn. Drives one real node-to-client socket.
 */
export async function runDirectHandlersSmoke(
  options: DirectHandlersSmokeOptions,
): Promise<DirectHandlersSmokeResult> {
  const label = options.nodeLabel ?? "node";
  const timeoutMs = options.timeoutMs ?? 5000;
  const logLine = (event: string, fields: Record<string, string | number | boolean | bigint | null>): void => {
    const parts = [`event=${event}`, `node=${label}`];
    for (const [key, value] of Object.entries(fields)) parts.push(`${key}=${value === null ? "none" : String(value)}`);
    console.log(parts.join(" "));
  };
  const client = await N2cClient.connect({
    networkMagic: options.networkMagic,
    socketPath: options.socketPath,
    timeoutMs,
    nodeLabel: label,
    onEvent: (line) => console.log(line),
  });
  try {
    const timeHandle = await queryTimeHandle(client, { timeoutMs });
    const thOk = timeHandle.currentPointInTime.ok;
    const tipSlot = timeHandle.currentPointInTime.ok
      ? timeHandle.currentPointInTime.value.slot
      : 0n;
    logLine("handlers_smoke_time_handle", {
      slot: tipSlot,
      posix_ms: thOk ? timeHandle.currentPointInTime.value.posixMs : null,
      horizon: thOk,
      ok: true,
    });

    const startup = await synchronizeOnStartup(client, { timeoutMs });
    const intersectionPoint = startup.intersection.point;
    const intersectSlot = intersectionPoint === "origin" ? 0n : intersectionPoint.slot;

    const handler = new ChainSyncHandler({
      network: options.network ?? "testnet",
      timeHandle,
    });
    const next = await client.chainSyncRequestNext({ timeoutMs, returnOnAwait: true });
    let syncReply: "awaitReply" | "rollForward" | "rollBackward" = "awaitReply";
    if (next.kind === "rollForward") {
      syncReply = "rollForward";
      const point = chainPointFromN2c(next.tip.point);
      if (next.blockBytes !== null) {
        await handler.onRollForward(point, next.blockBytes);
      } else {
        logLine("handlers_smoke_sync", {
          reply: "roll_forward",
          slot: chainPointSlot(point),
          block_bytes: 0,
          ok: true,
        });
      }
    } else if (next.kind === "rollBackward") {
      syncReply = "rollBackward";
      await handler.onRollBackward(chainPointFromN2c(next.point));
    } else {
      logLine("handlers_smoke_sync", {
        reply: "await_reply",
        slot: intersectSlot,
        ok: true,
      });
    }
    await client.chainSyncDone();

    if (options.hydraScriptsTxId !== undefined && options.hydraScriptsTxId.length > 0) {
      const registry = await resolveScriptRegistryFromChain(client, options.hydraScriptsTxId, { timeoutMs });
      logLine("handlers_smoke_registry", {
        resolved: registry.ok,
        head_ref: registry.ok ? registry.registry.headReference.utxoRef.toString() : null,
        crs_ref: registry.ok ? registry.registry.crsReference.utxoRef.toString() : null,
        ok: registry.ok,
      });
      if (!registry.ok) throw registry.error;
    }

    logLine("handlers_smoke", {
      magic: options.networkMagic,
      decision: startup.decision.kind,
      tip_slot: tipSlot,
      intersect_slot: intersectSlot,
      reply: syncReply,
      ok: true,
    });
    return {
      ok: true,
      nodeLabel: label,
      decisionKind: startup.decision.kind,
      tipSlot,
      timeHandleOk: thOk,
      syncReply,
    };
  } finally {
    client.close();
  }
}

if (import.meta.main) {
  const argv = process.argv.slice(2);
  const parsed = parseSmokeCli(argv);
  console.log(
    `event=handlers_smoke_start node=${parsed.nodeLabel} magic=${Number.isFinite(parsed.networkMagic) ? parsed.networkMagic : "invalid"} ` +
      `timeout_ms=${parsed.timeoutMs} registry_ids=${parsed.hydraScriptsTxId.length}`,
  );
  if (parsed.socketPath === "") {
    console.log(
      `event=handlers_smoke node=${parsed.nodeLabel} skip=true ok=true reason=no_n2c_socket`,
    );
    process.exit(0);
  }
  if (!Number.isFinite(parsed.networkMagic) || parsed.networkMagic < 0) {
    console.log(
      `event=handlers_smoke node=${parsed.nodeLabel} skip=false ok=false reason=missing_network_magic`,
    );
    process.exit(2);
  }
  void runDirectHandlersSmoke({
    socketPath: parsed.socketPath,
    networkMagic: parsed.networkMagic,
    nodeLabel: parsed.nodeLabel,
    timeoutMs: parsed.timeoutMs,
    hydraScriptsTxId: parsed.hydraScriptsTxId,
    network: parsed.network,
  }).then(
    () => process.exit(0),
    (err) => {
      console.log(
        `event=handlers_smoke node=${parsed.nodeLabel} ok=false ` +
          `reason=${encodeLogToken(err instanceof Error ? err.message : String(err))}`,
      );
      process.exit(1);
    },
  );
}
