/**
 * Slice 29 — bounded input queue (Hydra.Node.InputQueue).
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0), using the pinned local checkout at scratch/hydra-src
 * because the slice research URLs again carried a trailing backtick (HTTP 404):
 *   - hydra-node/src/Hydra/Node/InputQueue.hs
 *     (TBQueue capacity 100, Queued{queuedId,queuedItem,queuedAt}, monotonic
 *      queue wait timestamps, tryEnqueue advisory admission, enqueueDetached
 *      async write when full, park/releaseParked ordering, reenqueue delay,
 *      queueStats queued + parked/releasing, isEmpty incl. active writers)
 *   - hydra-node/test/Hydra/Node/InputQueueSpec.hs (ported cases in tests)
 *
 * Deterministic single-thread model: the Haskell STM TBQueue blocks a writer
 * when the queue is full; here `enqueue` throws `InputQueueFullError` instead
 * and `enqueueDetached` / `reenqueue` / `releaseParked` park their write in an
 * ordered admission list that drains as `dequeue` frees slots (the async writer
 * threads of the Haskell implementation). Time is an explicit monotonic clock
 * in milliseconds driven by the caller (`setClock`).
 */
export const INPUT_QUEUE_CAPACITY = 100;

/** Named error for a blocking `enqueue` on a full bounded queue. */
export class InputQueueFullError extends Error {
  readonly capacity: number;
  constructor(capacity: number) {
    super(`input queue is full (capacity ${capacity})`);
    this.name = "InputQueueFullError";
    this.capacity = capacity;
  }
}

/** Named error for `dequeue` when no item is available (and no writer ready). */
export class InputQueueEmptyError extends Error {
  constructor() {
    super("input queue is empty");
    this.name = "InputQueueEmptyError";
  }
}

export interface Queued<T> {
  readonly queuedId: bigint;
  readonly queuedItem: T;
  readonly queuedAt: number;
}

export interface QueueStats {
  /** Items sitting in the bounded queue. */
  readonly queued: number;
  /** Parked items plus released items still awaiting readmission. */
  readonly parked: number;
}

export interface InputQueue<T> {
  readonly capacity: number;
  /** Set the simulated monotonic clock (ms, monotonic non-decreasing). */
  setClock(nowMs: number): void;
  clock(): number;
  /** Append an item; throws InputQueueFullError when the queue is full. */
  enqueue(item: T): void;
  /** Append only if there is room; returns false when full (advisory input). */
  tryEnqueue(item: T): boolean;
  /** Append immediately when there is room, else queue an async writer. */
  enqueueDetached(item: T): void;
  queueStats(): QueueStats;
  /** Schedule an async writer after `delayMs` that refreshes queuedAt. */
  reenqueue(delayMs: number, queued: Queued<T>): void;
  /** Hold an item aside until `releaseParked` moves it back onto the queue. */
  park(queued: Queued<T>): void;
  /** Move all parked items back in order, as separate writers. */
  releaseParked(): void;
  dequeue(): Queued<T>;
  isEmpty(): boolean;
  /** Earliest delayed writer due time strictly after the clock, if any. */
  nextDueAt(): number | null;
  /** Items currently in the bounded queue (before pending admissions). */
  queuedCount(): number;
}

type WriterKind = "detached" | "released" | "delayed";

interface PendingWriter<T> {
  readonly kind: WriterKind;
  /** null = ready now; otherwise ready once clock >= dueAtMs. */
  readonly dueAtMs: number | null;
  readonly items: Queued<T>[];
  /** queuedAt refreshed to admission time for released/delayed writers. */
  readonly refreshQueuedAt: boolean;
  /** Group has started admitting into the queue (unreleased items counted). */
  admittedStarted: boolean;
}

class InputQueueImpl<T> implements InputQueue<T> {
  readonly capacity: number;
  private nowMs = 0;
  private nextId = 0n;
  private queue: Queued<T>[] = [];
  private parked: Queued<T>[] = [];
  private writers: PendingWriter<T>[] = [];
  /** Released items not yet admitted (counted in parked stats). */
  private releasingRemaining = 0;

  constructor(capacity: number) {
    if (!Number.isInteger(capacity) || capacity <= 0) {
      throw new RangeError(`input queue capacity must be a positive integer, got ${capacity}`);
    }
    this.capacity = capacity;
  }

  setClock(nowMs: number): void {
    this.nowMs = Math.max(this.nowMs, nowMs);
    this.admitPending();
  }

  clock(): number {
    return this.nowMs;
  }

  private nextQueued(item: T): Queued<T> {
    const queued: Queued<T> = {
      queuedId: this.nextId,
      queuedItem: item,
      queuedAt: this.nowMs,
    };
    this.nextId += 1n;
    return queued;
  }

  /**
   * Admit pending writer items in FIFO writer order while the queue has room.
   * A ready writer with items left blocks later ready writers until a slot is
   * freed (Haskell writeTBQueue blocks its async thread).
   */
  private admitPending(): void {
    for (let i = 0; i < this.writers.length; i += 1) {
      const writer = this.writers[i]!;
      if (writer.dueAtMs !== null && writer.dueAtMs > this.nowMs) continue; // still sleeping
      while (writer.items.length > 0 && this.queue.length < this.capacity) {
        const item = writer.items.shift()!;
        const admitted: Queued<T> = writer.refreshQueuedAt
          ? { queuedId: item.queuedId, queuedItem: item.queuedItem, queuedAt: this.nowMs }
          : item;
        this.queue.push(admitted);
        if (writer.kind === "released") this.releasingRemaining -= 1;
      }
      if (writer.items.length === 0) {
        this.writers.splice(i, 1);
        i -= 1;
      } else if (writer.dueAtMs !== null && writer.dueAtMs <= this.nowMs) {
        // Ready writer blocked on a full queue gates all later ready writers.
        break;
      }
    }
  }

  enqueue(item: T): void {
    this.admitPending();
    if (this.queue.length >= this.capacity) {
      throw new InputQueueFullError(this.capacity);
    }
    this.queue.push(this.nextQueued(item));
  }

  tryEnqueue(item: T): boolean {
    this.admitPending();
    if (this.queue.length >= this.capacity) return false;
    this.queue.push(this.nextQueued(item));
    return true;
  }

  enqueueDetached(item: T): void {
    this.admitPending();
    if (this.queue.length < this.capacity) {
      this.queue.push(this.nextQueued(item));
      return;
    }
    this.writers.push({
      kind: "detached",
      dueAtMs: null,
      items: [this.nextQueued(item)],
      refreshQueuedAt: false,
      admittedStarted: false,
    });
  }

  queueStats(): QueueStats {
    return {
      queued: this.queue.length,
      parked: this.parked.length + this.releasingRemaining,
    };
  }

  reenqueue(delayMs: number, queued: Queued<T>): void {
    if (!Number.isFinite(delayMs) || delayMs < 0) {
      throw new RangeError(`reenqueue delay must be a non-negative finite number, got ${delayMs}`);
    }
    this.admitPending();
    this.writers.push({
      kind: "delayed",
      dueAtMs: this.nowMs + delayMs,
      items: [{ queuedId: queued.queuedId, queuedItem: queued.queuedItem, queuedAt: queued.queuedAt }],
      refreshQueuedAt: true,
      admittedStarted: false,
    });
    this.admitPending();
  }

  park(queued: Queued<T>): void {
    this.parked.push(queued);
  }

  releaseParked(): void {
    this.admitPending();
    if (this.parked.length === 0) return;
    const items = this.parked.slice();
    this.parked.length = 0;
    this.releasingRemaining += items.length;
    this.writers.push({
      kind: "released",
      dueAtMs: null,
      items: items.map((item) => ({
        queuedId: item.queuedId,
        queuedItem: item.queuedItem,
        queuedAt: item.queuedAt,
      })),
      refreshQueuedAt: true,
      admittedStarted: false,
    });
    this.admitPending();
  }

  dequeue(): Queued<T> {
    this.admitPending();
    const item = this.queue.shift();
    if (item === undefined) {
      throw new InputQueueEmptyError();
    }
    this.admitPending();
    return item;
  }

  isEmpty(): boolean {
    this.admitPending();
    return this.queue.length === 0 && this.writers.length === 0;
  }

  nextDueAt(): number | null {
    let due: number | null = null;
    for (const writer of this.writers) {
      if (writer.dueAtMs === null) continue;
      if (writer.dueAtMs <= this.nowMs) continue;
      if (due === null || writer.dueAtMs < due) due = writer.dueAtMs;
    }
    return due;
  }

  queuedCount(): number {
    return this.queue.length;
  }

  /** True when a writer has started admitting but still has items blocked. */
  hasBlockedWriter(): boolean {
    for (const writer of this.writers) {
      if (writer.dueAtMs === null || writer.dueAtMs <= this.nowMs) {
        if (writer.items.length > 0) return true;
      }
    }
    return false;
  }
}

export function createInputQueue<T>(capacity: number = INPUT_QUEUE_CAPACITY): InputQueue<T> {
  return new InputQueueImpl<T>(capacity);
}
