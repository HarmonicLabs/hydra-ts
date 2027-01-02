/**
 * Slice 29 — single-consumer effect hand-off (Hydra.Node.Outbox).
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0), read from the pinned local checkout at scratch/hydra-src
 * because the slice research URLs again carried a trailing backtick (HTTP 404):
 *   - hydra-node/src/Hydra/Node/Outbox.hs
 *     (StallBounds{noProgressFor,maxPending}, newOutbox, submit never blocks,
 *      submitRetry in-flight batch cap, submitStalledRetry snapshot progress
 *      with exponential backoff 10s -> 20s -> 40s capped 300s, outboxStalled
 *      NoProgress first then BacklogFull maxPending then drain-rate estimate
 *      over a 1s service window, outboxBacklog, pendingActions, drainOutbox)
 *   - hydra-node/test/Hydra/Node/OutboxSpec.hs (ported cases in tests)
 *
 * Deterministic single-thread model: actions are plain synchronous closures;
 * `drainOutbox` / `completeNext` are the one consumer and run actions in
 * submission order, exactly once (Haskell runOutbox). An action throwing
 * behaves like the Haskell outbox thread dying: the count is not decremented
 * (the failed action still counts as pending), the failure is reported as a
 * named `OutboxActionError`, and remaining queued actions are untouched.
 *
 * Time unit: milliseconds on an explicit monotonic clock driven by the caller
 * (`setClock`), so the service-window / retry math is exact and deterministic.
 */
import type { StallReason } from "../headLogic/types.ts";

/** Bounds beyond which an outbox reports itself stalled (Hydra.Node.Outbox). */
export interface StallBounds {
  /** How long the outbox may complete nothing while holding work (ms). */
  readonly noProgressForMs: number;
  /** Memory backstop on queued work (inclusive; submit never blocks). */
  readonly maxPending: number;
}

/**
 * `broadcastStallBounds = StallBounds{noProgressFor = 10, maxPending = 10000}`
 * (Hydra.Node.hs) in milliseconds.
 */
export const BROADCAST_STALL_BOUNDS: StallBounds = {
  noProgressForMs: 10_000,
  maxPending: 10_000,
};

/** `retryDelay = 10` (seconds) in ms. */
export const OUTBOX_RETRY_DELAY_MS = 10_000;
/** `maxRetryDelay = 300` (seconds) in ms. */
export const OUTBOX_MAX_RETRY_DELAY_MS = 300_000;
/** `serviceWindow = 1` (second) in ms. */
export const OUTBOX_SERVICE_WINDOW_MS = 1_000;

export type OutboxAction = () => void;

export type OutboxLogger = (line: string) => void;

/** Named failure raised when a submitted effect throws during consumption. */
export class OutboxActionError extends Error {
  readonly pendingActions: number;
  readonly actionOrdinal: number;
  constructor(cause: unknown, pendingActions: number, actionOrdinal: number) {
    const message = cause instanceof Error ? cause.message : String(cause);
    super(`outbox action failed: ${message}`, { cause });
    this.name = "OutboxActionError";
    this.pendingActions = pendingActions;
    this.actionOrdinal = actionOrdinal;
  }
}

export interface OutboxStalled {
  readonly reason: StallReason;
  readonly pendingActions: number;
}

export interface OutboxBacklog {
  readonly pendingActions: number;
  readonly noProgressMs: number;
}

export interface Outbox {
  readonly bounds: StallBounds;
  readonly name: string;
  setClock(nowMs: number): void;
  clock(): number;
  /** Append an action. Never blocks (no capacity rejection). */
  submit(action: OutboxAction): void;
  /** Append a batch of retry actions unless the last batch is still pending. */
  submitRetry(actions: readonly OutboxAction[]): void;
  /**
   * Like submitRetry, once the snapshot got no new signature for retryDelay.
   * The wait doubles up to maxRetryDelay and resets on progress.
   */
  submitStalledRetry(
    snapshotNumber: bigint,
    signatures: bigint,
    actions: readonly OutboxAction[],
  ): void;
  /** Cause and queued work once the bounds are exceeded, else null. */
  outboxStalled(): OutboxStalled | null;
  /** Submitted but not yet completed, including a failed action in flight. */
  pendingActions(): number;
  /** Pending count plus time since the outbox last completed anything. */
  outboxBacklog(): OutboxBacklog;
  /**
   * Perform everything queued right now at `completedAtMs` (default clock),
   * in submission order. Throws OutboxActionError on the first failing action.
   */
  drainOutbox(completedAtMs?: number): number;
  /**
   * Perform the next queued action and report its completion at
   * `completedAtMs`; false when the queue is empty. Throws on failure.
   */
  completeNext(completedAtMs: number): boolean;
  /** True when at least one action is queued (not counting a gap after failure). */
  hasQueuedActions(): boolean;
}

interface RetrySchedule {
  readonly snapshotNumber: bigint;
  readonly signatures: bigint;
  readonly dueAtMs: number;
  readonly waitMs: number;
}

interface FailureRecord {
  readonly cause: unknown;
  readonly actionOrdinal: number;
  readonly atMs: number;
}

class OutboxImpl implements Outbox {
  readonly bounds: StallBounds;
  readonly name: string;
  private readonly logger: OutboxLogger | null;
  private nowMs = 0;
  private actions: OutboxAction[] = [];
  private count = 0;
  private retryPending = false;
  private retrySchedule: RetrySchedule | null = null;
  private progressAtMs = 0;
  private lastWindowBusyMs = 0;
  private lastWindowCompleted = 0;
  private windowBusyMs = 0;
  private windowCompleted = 0;
  private actionOrdinal = 0;
  private lastFailure: FailureRecord | null = null;

  constructor(bounds: StallBounds, name: string, logger: OutboxLogger | null) {
    this.bounds = bounds;
    this.name = name;
    this.logger = logger;
  }

  setClock(nowMs: number): void {
    this.nowMs = Math.max(this.nowMs, nowMs);
  }

  clock(): number {
    return this.nowMs;
  }

  private emit(line: string): void {
    if (this.logger !== null) this.logger(line);
  }

  submit(action: OutboxAction): void {
    const submittedAt = this.nowMs;
    if (this.count === 0) this.progressAtMs = Math.max(this.progressAtMs, submittedAt);
    this.count += 1;
    this.actions.push(action);
    this.emit(
      `event=outbox_submit name=${this.name} pending=${this.count} ok=true`,
    );
  }

  submitRetry(actions: readonly OutboxAction[]): void {
    const submittedAt = this.nowMs;
    if (this.retryPending) return;
    this.enqueueRetry(submittedAt, actions, "retry");
  }

  submitStalledRetry(
    snapshotNumber: bigint,
    signatures: bigint,
    actions: readonly OutboxAction[],
  ): void {
    const offeredAt = this.nowMs;
    const schedule = (waitMs: number): void => {
      this.retrySchedule = {
        snapshotNumber,
        signatures,
        dueAtMs: offeredAt + waitMs,
        waitMs,
      };
    };
    const current = this.retrySchedule;
    if (
      current !== null &&
      current.snapshotNumber === snapshotNumber &&
      current.signatures === signatures
    ) {
      if (offeredAt >= current.dueAtMs && !this.retryPending) {
        schedule(Math.min(OUTBOX_MAX_RETRY_DELAY_MS, 2 * current.waitMs));
        this.enqueueRetry(offeredAt, actions, "stalled_retry");
      }
      return;
    }
    schedule(OUTBOX_RETRY_DELAY_MS);
  }

  private enqueueRetry(
    submittedAt: number,
    actions: readonly OutboxAction[],
    kind: "retry" | "stalled_retry",
  ): void {
    if (actions.length === 0) return;
    this.retryPending = true;
    if (this.count === 0) this.progressAtMs = Math.max(this.progressAtMs, submittedAt);
    this.count += actions.length;
    for (let i = 0; i < actions.length - 1; i += 1) {
      this.actions.push(actions[i]!);
    }
    const last = actions[actions.length - 1]!;
    // Hydra: `last batch >> atomically (writeTVar retryPending False)`.
    this.actions.push(() => {
      last();
      this.retryPending = false;
    });
    this.emit(
      `event=outbox_retry_enqueued name=${this.name} batch=${actions.length} pending=${this.count} kind=${kind} due_ms=${this.retrySchedule?.dueAtMs ?? submittedAt} ok=true`,
    );
  }

  outboxStalled(): OutboxStalled | null {
    const n = this.count;
    if (n === 0) return null;
    const since = this.progressAtMs;
    const perAction =
      this.lastWindowCompleted === 0
        ? 0
        : (this.lastWindowBusyMs + this.windowBusyMs) /
          (this.lastWindowCompleted + this.windowCompleted);
    if (this.nowMs - since > this.bounds.noProgressForMs) {
      return { reason: "NoProgress", pendingActions: n };
    }
    if (n >= this.bounds.maxPending) {
      return { reason: "BacklogFull", pendingActions: n };
    }
    if (n * perAction > this.bounds.noProgressForMs) {
      return { reason: "BacklogFull", pendingActions: n };
    }
    return null;
  }

  pendingActions(): number {
    return this.count;
  }

  outboxBacklog(): OutboxBacklog {
    const n = this.count;
    return {
      pendingActions: n,
      noProgressMs: n === 0 ? 0 : Math.max(0, this.nowMs - this.progressAtMs),
    };
  }

  hasQueuedActions(): boolean {
    return this.actions.length > 0;
  }

  private recordCompletion(completedAtMs: number): void {
    // `perform`: count pred; idle resets both windows; a full service window
    // rolls into lastWindow; progressAt moves forward to completion.
    this.count -= 1;
    const idle = this.count === 0;
    const sample = Math.min(
      OUTBOX_SERVICE_WINDOW_MS,
      Math.max(0, completedAtMs - this.progressAtMs),
    );
    const busy = this.windowBusyMs + sample;
    const completed = this.windowCompleted + 1;
    if (idle) {
      this.lastWindowBusyMs = 0;
      this.lastWindowCompleted = 0;
      this.windowBusyMs = 0;
      this.windowCompleted = 0;
    } else if (busy >= OUTBOX_SERVICE_WINDOW_MS) {
      this.lastWindowBusyMs = busy;
      this.lastWindowCompleted = completed;
      this.windowBusyMs = 0;
      this.windowCompleted = 0;
    } else {
      this.windowBusyMs = busy;
      this.windowCompleted = completed;
    }
    this.progressAtMs = completedAtMs;
  }

  completeNext(completedAtMs: number): boolean {
    const action = this.actions.shift();
    if (action === undefined) return false;
    const ordinal = this.actionOrdinal;
    this.actionOrdinal += 1;
    try {
      action();
    } catch (cause) {
      this.lastFailure = { cause, actionOrdinal: ordinal, atMs: completedAtMs };
      this.emit(
        `event=outbox_action_failed name=${this.name} ordinal=${ordinal} pending=${this.count} ok=false`,
      );
      throw new OutboxActionError(cause, this.count, ordinal);
    }
    this.recordCompletion(completedAtMs);
    this.emit(
      `event=outbox_complete name=${this.name} ordinal=${ordinal} pending=${this.count} ok=true`,
    );
    return true;
  }

  drainOutbox(completedAtMs?: number): number {
    const at = completedAtMs ?? this.nowMs;
    let performed = 0;
    while (this.actions.length > 0) {
      this.completeNext(at);
      performed += 1;
    }
    return performed;
  }
}

export function newOutbox(
  bounds: StallBounds,
  name: string,
  logger: OutboxLogger | null = null,
): Outbox {
  return new OutboxImpl(bounds, name, logger);
}
