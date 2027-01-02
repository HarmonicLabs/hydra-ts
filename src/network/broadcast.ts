/**
 * Slice 32 — Hydra network protocol v2 broadcast over etcd
 * (Hydra.Network.Etcd `batchValue`, `decodeBatchValue`, `putMessage`,
 * `waitMessages`, `broadcastMessages`).
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0) `hydra-node/src/Hydra/Network/Etcd.hs`:
 *
 *   - one etcd key per sender: `msg-<host>` (host = `hostname:port`); the
 *     value is a CBOR indefinite-length list holding each message's own CBOR
 *     encoding verbatim (`batchValue`: `9f <pre-encoded item>... ff`), so one
 *     Raft write commits a whole batch (protocol v2). A watch catch-up can
 *     replay old values written before batching (a single CBOR message, not a
 *     list); `decodeBatchValue` tries the list decoding first and falls back
 *     to a single message.
 *   - `putMessage` Txn: compare mod_revision(key) == the peer's last observed
 *     mod_revision, success branch put, failure branch range(key). The
 *     baseline is seeded from `queryInitialModRev` (0 when absent); a compare
 *     failure therefore means an earlier attempt of ours already committed
 *     server-side (deadline-exceeded retry) — adopt the observed mod_revision
 *     and pop the batch without writing twice (`BroadcastDeduped`).
 *   - `broadcastMessages` batch boundary: max 50 messages and 256 KiB per put
 *     (the first item is always included even if oversized; following items
 *     are taken while they fit the remaining byte budget); the chosen batch is
 *     pinned in flight until its ack, so retries resend the exact same batch
 *     and messages queued meanwhile are not pulled into it. Popping clears
 *     exactly that pinned prefix; repeated or delayed acks cannot clear a later
 *     batch; the persistent queue capacity is 100.
 *   - `waitMessages`: watch the `msg` prefix (`msg` .. `msh`) from
 *     last-known-revision + 1, persisting every response revision; compaction
 *     cancellation falls back to `compact_revision` (slice 31) and lost local
 *     state restarts from revision 1, which etcd cancels with the current
 *     compact_revision and resumes at the earliest surviving revision.
 *   - `withEtcdNetwork` composition: broadcast sender + message watch +
 *     alive lease poller (`alive.ts`) + protocol version check (`alive.ts`).
 *     A successful batch put is one etcd CAS write = one Raft revision; the
 *     version key and alive keys contribute revisions only at startup.
 *
 * Out of scope (slice 33): Ed25519 `Signed` authentication middleware; this
 * module accepts/emits already-encoded CBOR messages through injected codecs.
 *
 * Machine-readable runtime events (one per state transition, no secrets):
 *   event=net_start host=<h> protocol_version=<n> ok=true
 *   event=net_stop host=<h> ok=true
 *   event=net_broadcast_enqueue host=<h> bytes=<n> pending=<n> ok=true
 *   event=net_broadcast_baseline host=<h> mod_rev=<n> ok=true
 *   event=net_broadcast_put host=<h> items=<n> bytes=<n> mod_rev=<n> ok=true
 *   event=net_broadcast_deduped host=<h> items=<n> previous_mod_rev=<n> mod_rev=<n> ok=true
 *   event=net_broadcast_retry host=<h> reason=<r> phase=<seed|put> ok=false
 *   event=net_broadcast_error host=<h> reason=<r> ok=false
 *   event=net_broadcast_stop host=<h> ok=true
 *   event=net_deliver key=<k> rev=<n> bytes=<n> item=<i>/<total> ok=true
 *   event=net_deliver_error key=<k> rev=<n> reason=<r> ok=false
 *   event=net_decode_failed key=<k> rev=<n> bytes=<n> reason=<r> ok=false
 */
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { Cbor, type CborObj, type ParseOptions } from "@harmoniclabs/cbor";
import {
  CborWriter,
  WireFieldCountError,
  decodeSingleFromBytes,
  type TokenCursor,
} from "../wire/encoding.ts";
import {
  ETCD_MSG_PREFIX,
  EtcdKvClient,
  EtcdKvError,
  msgKey,
  type EtcdKvLogSink,
  type EtcdWatchEvent,
  type EtcdWatchSession,
  type WatchReconnectPolicy,
} from "./etcdKv.ts";
import {
  AlivePoller,
  DEFAULT_ALIVE_POLL_INTERVAL_MS,
  DEFAULT_ALIVE_RETRY_DELAY_MS,
  DEFAULT_LEASE_TTL_SECONDS,
  DEFAULT_PROTOCOL_VERSION,
  ProtocolVersionChecker,
  errorMessage,
  sleep,
} from "./alive.ts";
import type { Connectivity, Host, ProtocolVersion } from "../headLogic/types.ts";
import { hostToString, protocolVersion } from "../headLogic/types.ts";

// ---------------------------------------------------------------------------
// Constants (Hydra.Network.Etcd broadcastMessages)
// ---------------------------------------------------------------------------

/** `maxBatchCount = 50`. */
export const MAX_BATCH_COUNT = 50;
/** `maxBatchBytes = 256 * 1024` (keeps a put below etcd's 1.5 MiB limit). */
export const MAX_BATCH_BYTES = 256 * 1024;
/** `newPersistentQueue ... 100` capacity used by hydra-node's network. */
export const DEFAULT_PENDING_CAPACITY = 100;

// ---------------------------------------------------------------------------
// Batch CBOR encoding + decoding
// ---------------------------------------------------------------------------

/** Typed decode failure for a `msg-*` batch/single value. */
export class BatchDecodeError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "BatchDecodeError";
  }
}

/**
 * `batchValue encodedItems`: indefinite-length CBOR list reusing each already
 * encoded message verbatim (`9f <item>... ff`). Same bytes as cardano-binary's
 * indefinite list encoding.
 *
 * Note the items are *flat generic-tagged token sequences*: `Signed` alone is
 * `text "Signed" text "AckSn" ...`, i.e. several CBOR items per message. A list
 * of messages is therefore not a CBOR array of one-item elements; it is an
 * indefinite array whose token stream holds the concatenated flat encodings.
 * Decoding must use a token cursor (`decodeItem: TokenCursor => T`, e.g.
 * `decodeSigned`) that consumes exactly one message's tokens per step.
 */
export function batchValue(encodedItems: readonly Uint8Array[]): Uint8Array {
  const w = new CborWriter();
  w.beginIndefArray();
  for (const item of encodedItems) w.raw(item);
  w.endIndefArray();
  return w.render();
}

interface CborHead {
  readonly major: number;
  readonly ai: number;
  readonly arg: bigint | null;
  readonly indefinite: boolean;
  readonly next: number;
}

function needBytes(bytes: Uint8Array, pos: number, count: number, limit: number, what: string): void {
  if (pos + count > limit || pos + count > bytes.length) {
    throw new BatchDecodeError(`truncated CBOR ${what}`);
  }
}

function readHead(bytes: Uint8Array, pos: number, limit: number): CborHead {
  if (pos >= limit) throw new BatchDecodeError("truncated CBOR item");
  const initial = bytes[pos]!;
  const major = initial >> 5;
  const ai = initial & 0x1f;
  let p = pos + 1;
  let arg: bigint | null = null;
  let indefinite = false;
  if (ai < 24) {
    arg = BigInt(ai);
  } else if (ai === 24) {
    needBytes(bytes, p, 1, limit, "argument");
    arg = BigInt(bytes[p]!);
    p += 1;
  } else if (ai === 25) {
    needBytes(bytes, p, 2, limit, "argument");
    arg = BigInt((bytes[p]! << 8) | bytes[p + 1]!);
    p += 2;
  } else if (ai === 26) {
    needBytes(bytes, p, 4, limit, "argument");
    let v = 0n;
    for (let i = 0; i < 4; i++) v = (v << 8n) | BigInt(bytes[p + i]!);
    arg = v;
    p += 4;
  } else if (ai === 27) {
    needBytes(bytes, p, 8, limit, "argument");
    let v = 0n;
    for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(bytes[p + i]!);
    arg = v;
    p += 8;
  } else if (ai === 31) {
    indefinite = true;
  } else {
    throw new BatchDecodeError(`invalid CBOR additional information ${ai}`);
  }
  return { major, ai, arg, indefinite, next: p };
}

function checkedCount(arg: bigint, limit: number, start: number, unitsPerElement: number, what: string): bigint {
  const remaining = limit - start;
  const maxUnits = BigInt(Math.floor(remaining / unitsPerElement));
  if (arg > maxUnits) throw new BatchDecodeError(`truncated CBOR ${what}`);
  return arg;
}

/**
 * Scan one raw CBOR item starting at `offset` and return the offset immediately
 * after it. Supports definite/indefinite arrays, maps, byte/text strings, tags
 * and simple/float values (the shapes Hydra messages and legacy values use).
 */
function scanItem(bytes: Uint8Array, offset: number, limit: number, depth = 0): number {
  if (depth > 64) throw new BatchDecodeError("CBOR nesting too deep");
  if (offset >= limit) throw new BatchDecodeError("truncated CBOR item");
  const head = readHead(bytes, offset, limit);
  let p = head.next;
  switch (head.major) {
    case 0: // unsigned int
    case 1: // negative int
      if (head.indefinite) throw new BatchDecodeError("indefinite-length integer");
      return p;
    case 2: // byte string
    case 3: // text string
      if (head.indefinite) {
        for (;;) {
          if (p >= limit) throw new BatchDecodeError("unterminated indefinite string");
          if (bytes[p] === 0xff) return p + 1;
          const chunkInitial = bytes[p]!;
          const chunkMajor = chunkInitial >> 5;
          const chunkAi = chunkInitial & 0x1f;
          if (chunkMajor !== head.major || chunkAi === 31) {
            throw new BatchDecodeError("invalid indefinite string chunk");
          }
          p = scanItem(bytes, p, limit, depth + 1);
        }
      }
      if (head.arg === null) throw new BatchDecodeError("missing string length");
      if (head.arg > BigInt(limit - p)) throw new BatchDecodeError("truncated CBOR string");
      return p + Number(head.arg);
    case 4: // array
      if (head.indefinite) {
        for (;;) {
          if (p >= limit) throw new BatchDecodeError("unterminated indefinite array");
          if (bytes[p] === 0xff) return p + 1;
          p = scanItem(bytes, p, limit, depth + 1);
        }
      }
      if (head.arg === null) throw new BatchDecodeError("missing array length");
      {
        const count = checkedCount(head.arg, limit, p, 1, "array");
        for (let i = 0n; i < count; i++) {
          p = scanItem(bytes, p, limit, depth + 1);
        }
        return p;
      }
    case 5: // map
      if (head.indefinite) {
        for (;;) {
          if (p >= limit) throw new BatchDecodeError("unterminated indefinite map");
          if (bytes[p] === 0xff) return p + 1;
          p = scanItem(bytes, p, limit, depth + 1);
          if (p >= limit || bytes[p] === 0xff) {
            throw new BatchDecodeError("truncated CBOR map value");
          }
          p = scanItem(bytes, p, limit, depth + 1);
        }
      }
      if (head.arg === null) throw new BatchDecodeError("missing map length");
      {
        const pairs = checkedCount(head.arg, limit, p, 2, "map");
        for (let i = 0n; i < pairs; i++) {
          p = scanItem(bytes, p, limit, depth + 1);
          p = scanItem(bytes, p, limit, depth + 1);
        }
        return p;
      }
    case 6: // tag
      if (head.indefinite) throw new BatchDecodeError("indefinite tag number");
      return scanItem(bytes, p, limit, depth + 1);
    case 7:
      // simple values / floats were consumed with the head argument; a bare
      // break (ai 31) is handled by container loops and is invalid here.
      if (head.indefinite) throw new BatchDecodeError("unexpected CBOR break");
      return p;
    default:
      throw new BatchDecodeError(`invalid CBOR major type ${head.major}`);
  }
}

interface FlatTokenEntry {
  readonly obj: CborObj;
  readonly start: number;
  readonly end: number;
}

interface FlatArrayEntries {
  readonly entries: readonly FlatTokenEntry[];
  /** Definite array header length (messages, per cardano list codec) or null. */
  readonly expectedCount: bigint | null;
}

const PARSE_OPTIONS: ParseOptions = { keepRef: true };

/**
 * Parse an outer CBOR list header + each flat CBOR token with its byte range.
 * Flat generic-tagged ADT fields are separate CBOR items inside the list, so
 * the token stream runs until the indefinite break (or to the end of the value
 * for a definite header; the header count is the number of messages that the
 * decoded token stream must yield, matching cardano-binary list decoding).
 */
function parseFlatArrayEntries(value: Uint8Array): FlatArrayEntries {
  if (value.length === 0) throw new BatchDecodeError("empty CBOR value");
  const head = readHead(value, 0, value.length);
  if (head.major !== 4) {
    throw new BatchDecodeError(`expected CBOR array, got major type ${head.major}`);
  }
  const boundaries: Array<{ start: number; end: number }> = [];
  let p = head.next;
  if (head.indefinite) {
    for (;;) {
      if (p >= value.length) throw new BatchDecodeError("unterminated indefinite array");
      if (value[p] === 0xff) {
        p += 1;
        break;
      }
      const end = scanItem(value, p, value.length, 0);
      boundaries.push({ start: p, end });
      p = end;
    }
    if (p !== value.length) throw new BatchDecodeError("trailing bytes after CBOR array");
  } else {
    if (head.arg === null) throw new BatchDecodeError("missing array length");
    while (p < value.length) {
      const end = scanItem(value, p, value.length, 0);
      boundaries.push({ start: p, end });
      p = end;
    }
  }
  const entries: FlatTokenEntry[] = [];
  for (const boundary of boundaries) {
    const slice = value.subarray(boundary.start, boundary.end);
    let parsed: { parsed: CborObj; offset: number };
    try {
      parsed = Cbor.parseWithOffset(slice, PARSE_OPTIONS);
    } catch (error) {
      throw new BatchDecodeError(`invalid CBOR token at byte ${boundary.start}`, {
        cause: error,
      });
    }
    if (parsed.offset !== slice.length) {
      throw new BatchDecodeError(`invalid CBOR token length at byte ${boundary.start}`);
    }
    entries.push({ obj: parsed.parsed, start: boundary.start, end: boundary.end });
  }
  return { entries, expectedCount: head.indefinite ? null : head.arg };
}

/** Token cursor over the list's flat tokens that tracks how many were read. */
class SlicingTokenCursor implements TokenCursor {
  readonly #entries: readonly FlatTokenEntry[];
  #index = 0;

  constructor(entries: readonly FlatTokenEntry[]) {
    this.#entries = entries;
  }

  get position(): number {
    return this.#index;
  }

  tryTake(): CborObj | undefined {
    const entry = this.#entries[this.#index];
    if (entry === undefined) return undefined;
    this.#index += 1;
    return entry.obj;
  }

  take(context: string): CborObj {
    const entry = this.#entries[this.#index];
    if (entry === undefined) {
      throw new WireFieldCountError(`${context}: expected another field/token, cursor exhausted`);
    }
    this.#index += 1;
    return entry.obj;
  }

  isEmpty(): boolean {
    return this.#index >= this.#entries.length;
  }

  startOf(index: number): number {
    return this.#entries[index]!.start;
  }

  endOf(indexExclusive: number): number {
    return this.#entries[indexExclusive - 1]!.end;
  }
}

export interface DecodedBatchValue<T> {
  /** True when the value parsed as a CBOR message list (protocol v2 format). */
  readonly batch: boolean;
  readonly decoded: readonly T[];
  /** Exact original byte slice of each message inside the outer list. */
  readonly slices: readonly Uint8Array[];
}

/**
 * Decode one etcd `msg-*` value with a token-cursor message decoder (e.g.
 * wire `decodeSigned`): first try the list-of-messages decoding (`batchValue`
 * output, indefinite; also accepts a definite list header counting messages)
 * and fall back to one legacy bare `msg` value. Returns decoded messages plus
 * the original byte slice for each message; throws `BatchDecodeError` when
 * both shapes fail.
 */
export function decodeBatchValueWithSlices<T>(
  value: Uint8Array,
  decodeItem: (cursor: TokenCursor) => T,
): DecodedBatchValue<T> {
  let listError: unknown = null;
  try {
    const { entries, expectedCount } = parseFlatArrayEntries(value);
    const cursor = new SlicingTokenCursor(entries);
    const decoded: T[] = [];
    const slices: Uint8Array[] = [];
    while (!cursor.isEmpty()) {
      const before = cursor.position;
      const start = cursor.startOf(before);
      const item = decodeItem(cursor);
      const after = cursor.position;
      if (after <= before) {
        throw new BatchDecodeError("message decoder consumed no CBOR tokens");
      }
      decoded.push(item);
      slices.push(value.slice(start, cursor.endOf(after)));
    }
    if (expectedCount !== null && BigInt(decoded.length) !== expectedCount) {
      throw new BatchDecodeError(
        `list length header ${expectedCount.toString()} but decoded ${decoded.length} message(s)`,
      );
    }
    return { batch: true, decoded, slices };
  } catch (error) {
    listError = error;
  }
  try {
    const single = decodeSingleFromBytes(value, "legacy message", decodeItem);
    return { batch: false, decoded: [single], slices: [value.slice()] };
  } catch (singleError) {
    throw new BatchDecodeError(
      `failed to decode msg value as CBOR message list (${errorMessage(listError)}) ` +
        `or as a single legacy message (${errorMessage(singleError)})`,
      { cause: singleError },
    );
  }
}

/**
 * Haskell `decodeBatchValue` result only: decoded messages from the list or
 * single legacy fallback, without byte slices.
 */
export function decodeBatchValue<T>(value: Uint8Array, decodeItem: (cursor: TokenCursor) => T): T[] {
  return decodeBatchValueWithSlices(value, decodeItem).decoded.slice();
}

// ---------------------------------------------------------------------------
// Batch boundary + in-flight pin/ack queue
// ---------------------------------------------------------------------------

export interface QueuedItem<T> {
  readonly index: number;
  readonly item: T;
  readonly bytes: Uint8Array;
}

export interface PendingBatch<T> {
  /** Monotonic queue index of the first item, used to pin acks. */
  readonly firstIndex: number;
  readonly count: number;
  readonly items: readonly QueuedItem<T>[];
  readonly totalBytes: number;
}

/**
 * Pure `nextPendingBatch` selection over a queue prefix:
 * the first item is always taken (even if it exceeds maxBytes), then further
 * items are added while the count stays below maxCount and the item's byte
 * length fits the remaining budget (`length > budget` stops without taking).
 */
export function selectBatch<T>(
  items: readonly QueuedItem<T>[],
  maxCount: number,
  maxBytes: number,
): QueuedItem<T>[] {
  if (maxCount <= 0) return [];
  const first = items[0];
  if (first === undefined) return [];
  const selected: QueuedItem<T>[] = [first];
  let used = first.bytes.length;
  for (let i = 1; i < items.length && selected.length < maxCount; i++) {
    const next = items[i]!;
    if (used + next.bytes.length > maxBytes) break;
    selected.push(next);
    used += next.bytes.length;
  }
  return selected;
}

export class BatchQueueClosedError extends Error {
  constructor(message = "batch queue is closed") {
    super(message);
    this.name = "BatchQueueClosedError";
  }
}

/**
 * Bounded FIFO pending-broadcast queue with the persistent-queue batch
 * boundary/clear semantics: items stay in the queue while their batch is in
 * flight; `nextBatch` pins a prefix once, `ack` clears exactly that pinned
 * prefix and clears the pin, so retries resend one immutable batch and a
 * delayed/duplicate ack cannot consume a later batch.
 */
export class BatchQueue<T> {
  readonly capacity: number;
  #items: QueuedItem<T>[] = [];
  #inFlight: PendingBatch<T> | null = null;
  #nextIndex = 1;
  #closed = false;
  #pendingWaiters: Array<() => void> = [];
  #spaceWaiters: Array<() => void> = [];

  constructor(capacity: number = DEFAULT_PENDING_CAPACITY) {
    if (!Number.isInteger(capacity) || capacity < 1) {
      throw new Error(`BatchQueue: capacity must be a positive integer, got ${String(capacity)}`);
    }
    this.capacity = capacity;
  }

  /** Current queued item count, including any in-flight batch prefix. */
  get depth(): number {
    return this.#items.length;
  }

  get inFlight(): PendingBatch<T> | null {
    return this.#inFlight;
  }

  hasPending(): boolean {
    return this.#items.length > 0 && !this.#closed;
  }

  /** Enqueue one message (CBOR bytes produced once); blocks when full. */
  async enqueue(item: T, bytes: Uint8Array): Promise<void> {
    while (this.#items.length >= this.capacity) {
      if (this.#closed) throw new BatchQueueClosedError();
      await new Promise<void>((resolve) => {
        this.#spaceWaiters.push(resolve);
      });
    }
    if (this.#closed) throw new BatchQueueClosedError();
    this.#items.push({ index: this.#nextIndex++, item, bytes: new Uint8Array(bytes) });
    this.#notifyPending();
  }

  /** Wait until at least one item is queued or the queue is closed. */
  async waitForPending(): Promise<void> {
    if (this.#closed || this.#items.length > 0) return;
    await new Promise<void>((resolve) => {
      this.#pendingWaiters.push(resolve);
    });
  }

  /**
   * Acquire the next pending batch: if a batch is already pinned in flight it
   * is returned unchanged (retry path); otherwise select the queue prefix and
   * pin it.
   */
  nextBatch(maxCount: number, maxBytes: number): PendingBatch<T> | null {
    if (this.#inFlight !== null) return this.#inFlight;
    if (this.#items.length === 0) return null;
    const selected = selectBatch(this.#items, maxCount, maxBytes);
    if (selected.length === 0) return null;
    let totalBytes = 0;
    for (const item of selected) totalBytes += item.bytes.length;
    const batch: PendingBatch<T> = {
      firstIndex: selected[0]!.index,
      count: selected.length,
      items: selected,
      totalBytes,
    };
    this.#inFlight = batch;
    return batch;
  }

  /**
   * Acknowledge the pinned batch and remove its prefix from the queue.
   * Returns the number of removed items; a stale or repeated ack returns 0.
   */
  ack(batch: PendingBatch<T>): number {
    const current = this.#inFlight;
    if (current === null) return 0;
    if (current.firstIndex !== batch.firstIndex) return 0;
    const popped = this.#items.splice(0, batch.count);
    if (popped.length !== batch.count || popped[0]?.index !== batch.firstIndex) {
      // The queue prefix no longer matches the pinned batch; put items back.
      for (let i = popped.length - 1; i >= 0; i--) this.#items.unshift(popped[i]!);
      return 0;
    }
    this.#inFlight = null;
    this.#notifySpace();
    return popped.length;
  }

  /** Close the queue: wake waiters; the sender loop can then exit. */
  close(): void {
    this.#closed = true;
    const pending = this.#pendingWaiters;
    this.#pendingWaiters = [];
    for (const resolve of pending) resolve();
    const space = this.#spaceWaiters;
    this.#spaceWaiters = [];
    for (const resolve of space) resolve();
  }

  #notifyPending(): void {
    const waiters = this.#pendingWaiters;
    this.#pendingWaiters = [];
    for (const resolve of waiters) resolve();
  }

  #notifySpace(): void {
    const waiters = this.#spaceWaiters;
    this.#spaceWaiters = [];
    for (const resolve of waiters) resolve();
  }
}

// ---------------------------------------------------------------------------
// Network component
// ---------------------------------------------------------------------------

export interface NetworkCallback<T> {
  /** Deliver a decoded received message (every message in a batch, in order). */
  readonly deliver: (msg: T) => void;
  /** Connectivity event; emitted once per observed change. */
  readonly onConnectivity: (connectivity: Connectivity) => void;
}

export interface EtcdNetworkOptions<T> {
  /** Advertised host: `msg-<host>`, `alive-<host>`, shown in connectivity events. */
  readonly host: Host;
  readonly client: EtcdKvClient;
  /** Protocol version for the `version` key check (default 2). */
  readonly protocolVersion?: ProtocolVersion | number;
  readonly callbacks: NetworkCallback<T>;
  /** Encode one network message to its flat CBOR serialisation. */
  readonly encodeMessage: (msg: T) => Uint8Array;
  /**
   * Decode one CBOR message from the shared token cursor (throws on malformed
   * tokens), e.g. `decodeSigned` from `src/wire/messages.ts`. Flat message
   * fields are multiple CBOR tokens, so batch decoding must consume from the
   * token stream rather than from pre-sliced CBOR items.
   */
  readonly decodeMessage: (cursor: TokenCursor) => T;
  /** Persistence dir; `last-known-revision` lives at `<dir>/last-known-revision`. */
  readonly persistenceDir?: string;
  readonly log?: EtcdKvLogSink;
  readonly maxBatchCount?: number;
  readonly maxBatchBytes?: number;
  readonly maxPending?: number;
  /** Delay after the first queued message before selecting a batch (default 0). */
  readonly batchDelayMs?: number;
  /** Delay used for broadcast retries (default 1000 ms). */
  readonly retryDelayMs?: number;
  readonly watchReconnect?: WatchReconnectPolicy | false;
  readonly enableWatch?: boolean;
  readonly enableBroadcast?: boolean;
  readonly enableAlive?: boolean;
  readonly enableVersion?: boolean;
  readonly pollIntervalMs?: number;
  readonly leaseTtlSeconds?: number | bigint;
}

export interface EtcdNetworkStats {
  readonly queued: number;
  readonly puts: number;
  readonly dedupes: number;
  readonly batches: number;
  readonly acked: number;
  readonly retries: number;
  readonly delivered: number;
  readonly decodeErrors: number;
  readonly deliverErrors: number;
  readonly errors: number;
  readonly queueDepth: number;
  readonly watchCreates: number;
  readonly watchReconnects: number;
  readonly compactions: number;
}

export class NetworkClosedError extends Error {
  constructor(message = "etcd network is not running") {
    super(message);
    this.name = "NetworkClosedError";
  }
}

/**
 * `withEtcdNetwork` raw (unauthenticated) transport: sends batches at
 * `msg-<host>`, delivers decoded messages from the `msg` prefix watch, polls
 * alive leases/peers, and checks the `version` key.
 */
export class EtcdNetwork<T> {
  readonly host: Host;
  readonly hostText: string;
  readonly protocolVersion: ProtocolVersion;
  readonly #client: EtcdKvClient;
  readonly #callbacks: NetworkCallback<T>;
  readonly #encode: (msg: T) => Uint8Array;
  readonly #decode: (cursor: TokenCursor) => T;
  readonly #persistenceDir: string | undefined;
  readonly #log: EtcdKvLogSink;
  readonly #maxBatchCount: number;
  readonly #maxBatchBytes: number;
  readonly #batchDelayMs: number;
  readonly #retryDelayMs: number;
  readonly #watchReconnect: WatchReconnectPolicy | false | undefined;
  readonly #enableWatch: boolean;
  readonly #enableBroadcast: boolean;
  readonly #enableAlive: boolean;
  readonly #enableVersion: boolean;
  readonly #pollIntervalMs: number;
  readonly #leaseTtlSeconds: bigint;
  readonly #queue: BatchQueue<T>;
  readonly #abort = new AbortController();
  readonly #stats = {
    queued: 0,
    puts: 0,
    dedupes: 0,
    batches: 0,
    acked: 0,
    retries: 0,
    delivered: 0,
    decodeErrors: 0,
    deliverErrors: 0,
    errors: 0,
    watchCreates: 0,
    watchReconnects: 0,
    compactions: 0,
  };

  #started = false;
  #stopped = false;
  #lastModRev: bigint | null = null;
  #watch: EtcdWatchSession | null = null;
  #alivePoller: AlivePoller | null = null;
  #versionChecker: ProtocolVersionChecker | null = null;
  #senderDone: Promise<void> | null = null;

  constructor(options: EtcdNetworkOptions<T>) {
    this.#client = options.client;
    this.#callbacks = options.callbacks;
    this.#encode = options.encodeMessage;
    this.#decode = options.decodeMessage;
    this.host = { hostname: options.host.hostname, port: options.host.port };
    this.hostText = hostToString(this.host);
    this.protocolVersion = protocolVersion(options.protocolVersion ?? DEFAULT_PROTOCOL_VERSION);
    this.#persistenceDir = options.persistenceDir;
    this.#log = options.log ?? ((line) => process.stderr.write(`${line}\n`));
    this.#maxBatchCount = options.maxBatchCount ?? MAX_BATCH_COUNT;
    this.#maxBatchBytes = options.maxBatchBytes ?? MAX_BATCH_BYTES;
    if (!Number.isInteger(this.#maxBatchCount) || this.#maxBatchCount < 1) {
      throw new Error(`EtcdNetwork: maxBatchCount must be a positive integer`);
    }
    if (!Number.isInteger(this.#maxBatchBytes) || this.#maxBatchBytes < 0) {
      throw new Error(`EtcdNetwork: maxBatchBytes must be a non-negative integer`);
    }
    this.#batchDelayMs = options.batchDelayMs ?? 0;
    this.#retryDelayMs = options.retryDelayMs ?? DEFAULT_ALIVE_RETRY_DELAY_MS;
    this.#watchReconnect = options.watchReconnect;
    this.#enableWatch = options.enableWatch ?? true;
    this.#enableBroadcast = options.enableBroadcast ?? true;
    this.#enableAlive = options.enableAlive ?? true;
    this.#enableVersion = options.enableVersion ?? true;
    this.#pollIntervalMs = options.pollIntervalMs ?? DEFAULT_ALIVE_POLL_INTERVAL_MS;
    this.#leaseTtlSeconds =
      options.leaseTtlSeconds === undefined ? DEFAULT_LEASE_TTL_SECONDS : BigInt(options.leaseTtlSeconds);
    this.#queue = new BatchQueue<T>(options.maxPending ?? DEFAULT_PENDING_CAPACITY);
  }

  get stats(): EtcdNetworkStats {
    return { ...this.#stats, queueDepth: this.#queue.depth };
  }

  get queue(): BatchQueue<T> {
    return this.#queue;
  }

  get watchSession(): EtcdWatchSession | null {
    return this.#watch;
  }

  get alivePoller(): AlivePoller | null {
    return this.#alivePoller;
  }

  get versionChecker(): ProtocolVersionChecker | null {
    return this.#versionChecker;
  }

  get lastModRev(): bigint | null {
    return this.#lastModRev;
  }

  get lastKnownRevision(): bigint {
    return this.#watch?.lastKnownRevision ?? 0n;
  }

  /** Start watch + broadcast sender + alive lease poller + version check. */
  start(): void {
    if (this.#started) return;
    this.#started = true;
    if (this.#persistenceDir !== undefined) {
      mkdirSync(this.#persistenceDir, { recursive: true });
    }
    if (this.#enableWatch) {
      const revisionFile =
        this.#persistenceDir === undefined ? undefined : join(this.#persistenceDir, "last-known-revision");
      this.#watch = this.#client.watchPrefix(ETCD_MSG_PREFIX, {
        ...(revisionFile !== undefined ? { revisionFile } : {}),
        ...(this.#watchReconnect !== undefined ? { reconnect: this.#watchReconnect } : {}),
        onEvent: (event) => this.#onWatchEvent(event),
        onCreated: () => {
          this.#stats.watchCreates += 1;
        },
        onCompaction: () => {
          this.#stats.compactions += 1;
        },
        onReconnect: () => {
          this.#stats.watchReconnects += 1;
        },
      });
    }
    if (this.#enableAlive) {
      this.#alivePoller = new AlivePoller({
        client: this.#client,
        host: this.host,
        onConnectivity: (event) => this.#callbacks.onConnectivity(event),
        log: this.#log,
        ttlSeconds: this.#leaseTtlSeconds,
        pollIntervalMs: this.#pollIntervalMs,
        retryDelayMs: this.#retryDelayMs,
      });
      this.#alivePoller.start();
    }
    if (this.#enableVersion) {
      this.#versionChecker = new ProtocolVersionChecker({
        client: this.#client,
        protocolVersion: this.protocolVersion,
        onConnectivity: (event) => this.#callbacks.onConnectivity(event),
        log: this.#log,
        retryDelayMs: this.#retryDelayMs,
      });
      this.#versionChecker.start();
    }
    if (this.#enableBroadcast) {
      this.#senderDone = this.#runSender();
    }
    emit(this.#log, "net_start", {
      host: this.hostText,
      protocol_version: this.protocolVersion.toString(),
      ok: true,
    });
  }

  /**
   * Broadcast one message: encode it once and enqueue it into the pending
   * batch queue. Resolves when the message was admitted (blocks if the bounded
   * queue is full); delivery happens asynchronously through the sender loop.
   */
  async broadcast(msg: T): Promise<void> {
    if (!this.#started || this.#stopped) throw new NetworkClosedError();
    const bytes = this.#encode(msg);
    this.#stats.queued += 1;
    emit(this.#log, "net_broadcast_enqueue", {
      host: this.hostText,
      bytes: bytes.length,
      pending: this.#queue.depth + 1,
      ok: true,
    });
    await this.#queue.enqueue(msg, bytes);
  }

  /**
   * Stop all loops, stop watching, and revoke the alive lease (removing
   * `alive-<host>` immediately, like a node shutting down its etcd member).
   */
  async stop(): Promise<void> {
    if (this.#stopped) return;
    this.#stopped = true;
    this.#abort.abort();
    this.#queue.close();
    const tasks: Promise<unknown>[] = [];
    if (this.#watch !== null) {
      this.#watch.stop();
      tasks.push(this.#watch.done);
    }
    if (this.#senderDone !== null) tasks.push(this.#senderDone);
    if (this.#versionChecker !== null) tasks.push(this.#versionChecker.stop());
    if (this.#alivePoller !== null) tasks.push(this.#alivePoller.stop());
    await Promise.allSettled(tasks);
    emit(this.#log, "net_stop", { host: this.hostText, ok: true });
  }

  #onWatchEvent(event: EtcdWatchEvent): void {
    if (event.type === "delete" || event.value === null) return;
    let decoded: T[];
    try {
      decoded = decodeBatchValue(event.value, this.#decode);
    } catch (error) {
      this.#stats.decodeErrors += 1;
      emit(this.#log, "net_decode_failed", {
        key: event.keyText,
        rev: event.revision.toString(),
        bytes: event.value.length,
        reason: errorMessage(error),
        ok: false,
      });
      return;
    }
    const total = decoded.length;
    for (let i = 0; i < total; i++) {
      const msg = decoded[i]!;
      this.#stats.delivered += 1;
      emit(this.#log, "net_deliver", {
        key: event.keyText,
        rev: event.revision.toString(),
        bytes: event.value.length,
        item: `${i + 1}/${total}`,
        ok: true,
      });
      try {
        this.#callbacks.deliver(msg);
      } catch (error) {
        this.#stats.deliverErrors += 1;
        emit(this.#log, "net_deliver_error", {
          key: event.keyText,
          rev: event.revision.toString(),
          reason: errorMessage(error),
          ok: false,
        });
      }
    }
  }

  async #runSender(): Promise<void> {
    const signal = this.#abort.signal;
    const key = msgKey(this.hostText);
    try {
      while (!signal.aborted) {
        await this.#queue.waitForPending();
        if (signal.aborted) break;
        if (this.#batchDelayMs > 0) await sleep(this.#batchDelayMs, signal);
        if (signal.aborted) break;
        // Seed the CAS baseline from etcd before the first put (0 when the key
        // does not exist yet), retrying until the cluster answers.
        if (this.#lastModRev === null) {
          let seeded = false;
          while (!signal.aborted && !seeded) {
            try {
              const res = await this.#client.range(key);
              this.#lastModRev = res.kvs[0]?.modRevision ?? 0n;
              seeded = true;
              emit(this.#log, "net_broadcast_baseline", {
                host: this.hostText,
                mod_rev: this.#lastModRev.toString(),
                ok: true,
              });
            } catch (error) {
              this.#stats.retries += 1;
              emit(this.#log, "net_broadcast_retry", {
                host: this.hostText,
                reason: errorMessage(error),
                phase: "seed",
                ok: false,
              });
              await sleep(this.#retryDelayMs, signal);
            }
          }
          if (signal.aborted) break;
        }
        const batch = this.#queue.nextBatch(this.#maxBatchCount, this.#maxBatchBytes);
        if (batch === null) continue;
        await this.#sendBatch(batch, key, signal);
      }
    } catch (error) {
      if (!signal.aborted) {
        this.#stats.errors += 1;
        emit(this.#log, "net_broadcast_error", {
          host: this.hostText,
          reason: errorMessage(error),
          ok: false,
        });
      }
    } finally {
      emit(this.#log, "net_broadcast_stop", { host: this.hostText, ok: true });
    }
  }

  async #sendBatch(batch: PendingBatch<T>, key: string, signal: AbortSignal): Promise<void> {
    const value = batchValue(batch.items.map((item) => item.bytes));
    for (;;) {
      if (signal.aborted) return;
      let result;
      try {
        result = await this.#client.casPut(key, this.#lastModRev ?? 0n, value);
      } catch (error) {
        if (error instanceof EtcdKvError && error.code === "cas_missing_key") {
          // Compare failed and etcd has no current record of our own key:
          // cluster reset / lost key (hydra-node `putMessage` fail).
          throw error;
        }
        this.#stats.retries += 1;
        emit(this.#log, "net_broadcast_retry", {
          host: this.hostText,
          reason: errorMessage(error),
          phase: "put",
          ok: false,
        });
        await sleep(this.#retryDelayMs, signal);
        continue;
      }
      if (result.succeeded) {
        const previous = this.#lastModRev ?? 0n;
        this.#lastModRev = result.modRevision;
        this.#stats.puts += 1;
        emit(this.#log, "net_broadcast_put", {
          host: this.hostText,
          items: batch.count,
          bytes: value.length,
          mod_rev: result.modRevision.toString(),
          previous_mod_rev: previous.toString(),
          ok: true,
        });
      } else if (result.deduped) {
        const previous = this.#lastModRev ?? 0n;
        this.#lastModRev = result.modRevision;
        this.#stats.dedupes += 1;
        emit(this.#log, "net_broadcast_deduped", {
          host: this.hostText,
          items: batch.count,
          previous_mod_rev: previous.toString(),
          mod_rev: result.modRevision.toString(),
          ok: true,
        });
      } else {
        this.#stats.retries += 1;
        emit(this.#log, "net_broadcast_retry", {
          host: this.hostText,
          reason: "unexpected CAS outcome",
          phase: "put",
          ok: false,
        });
        await sleep(this.#retryDelayMs, signal);
        continue;
      }
      const popped = this.#queue.ack(batch);
      this.#stats.batches += 1;
      this.#stats.acked += popped;
      return;
    }
  }
}

// ---------------------------------------------------------------------------
// Event encoding helper (same convention as slices 30/31)
// ---------------------------------------------------------------------------

function encodeEventValue(value: unknown): string {
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number" || typeof value === "bigint") return String(value);
  const text = String(value);
  return /\s/.test(text) ? JSON.stringify(text) : text;
}

function emit(sink: EtcdKvLogSink, event: string, fields: Record<string, unknown>): void {
  const parts = [`event=${event}`];
  for (const [key, value] of Object.entries(fields)) {
    parts.push(`${key}=${encodeEventValue(value)}`);
  }
  sink(parts.join(" "));
}
