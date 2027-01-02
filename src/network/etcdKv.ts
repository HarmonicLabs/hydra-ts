/**
 * Slice 31 — etcd v3 KV client for the protocol v2 network, over the etcd HTTP
 * / gRPC JSON gateway (etcd 3.6.6 subprocess spawned by slice 30).
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0) `hydra-node/src/Hydra/Network/Etcd.hs`:
 *
 *   - key namespace: `msg-<host>` (messages), `alive-<host>` (leases),
 *     `version` (protocol compatibility)
 *   - prefix watches/ranges: key `msg` .. range_end `msh`; key `alive` ..
 *     range_end `alivf` (g+1 / e+1 prefix-end arithmetic, see `prefixEnd`)
 *   - `putMessage`: etcd Txn compare `mod_revision(key) == lastModRev`, success
 *     branch `put`, failure branch `range(key)` (dedupe on retried deadline
 *     exceeded; missing key on compare failure is fatal)
 *   - `waitMessages`: watch from `lastKnownRevision + 1`, persist every
 *     response header revision atomically to `<dir>/last-known-revision`
 *     (encodeFile-style JSON number, missing file = 0, malformed file = fatal),
 *     on `canceled` set `lastKnown = max(compact_revision - 1, 0)` and resume
 *     from `compact_revision` so a compacted watcher reads fresh revisions
 *   - `pollConnectivity`: lease grant (ttl), keep-alive loop, revoke; alive key
 *     put with the lease id
 *
 * Transport: the etcd HTTP gateway (POST /v3/kv/range, /v3/kv/put, /v3/kv/txn,
 * /v3/kv/compaction, /v3/watch streaming NDJSON, /v3/lease/*) using Bun fetch +
 * streams. No protobuf/HTTP2 client dependency; see docs/decisions/etcd-client.md.
 *
 * Measured gateway JSON contract (etcd 3.6.6, grpc-gateway v2):
 *   - unary KV/lease RPCs return an unwrapped JSON object at the top level:
 *       put     -> { header: { revision: "3", ... } }
 *       range   -> { header, kvs: [{ key: b64, value: b64, create_revision:
 *                   "2", mod_revision: "3", version: "2", lease? }], count: "1" }
 *       txn     -> { header, succeeded: true?, responses: [{ response_put: ... }
 *                   | { response_range: { kvs, count } }] }   (succeeded omitted
 *                   when false; compare MOD is JSON `mod_revision`)
 *       lease grant -> { header, ID: "<int64 string>", TTL: "<int64>" }
 *     `ID`/`TTL` are literal proto field names and are upper-case; lease
 *     requests take `{"TTL": "<ttl>"}` for leaseGrant and `{"ID": "<id>"}` for
 *     leaseKeepAlive/leaseRevoke (a lower-case `ttl`/`id` is parsed as 0 and
 *     silently ignored — grant returns etcd's default 2 s TTL instead of the
 *     requested one).
 *   - streaming RPCs (`/v3/watch`, `/v3/lease/keepalive`) return one JSON line
 *     per message wrapped in `{"result": {...}}`; `/v3/lease/keepalive`
 *     answers one keep-alive response per POST (grpc-gateway does not expose a
 *     bidi stream), so keep-alive is one roundtrip per poll — hydra-node's
 *     aliveLoop also keeps alive once per poll.
 *   - bytes (`key`, `value`, `range_end`, `compact_revision`...) are base64;
 *     int64 values are decimal strings; lease ids exceed 2^53 so all int64
 *     fields are modelled as bigint.
 *
 * Watch reconnect policy: exponential backoff `initialDelayMs * multiplier ^
 * (attempt - 1)` capped at `maxDelayMs` (defaults 100 / 2 / 1000 ms), reset
 * when the watch create acknowledgement (`created: true`) arrives. The gateway
 * HTTP port is chosen randomly by etcd (`--listen-client-http-urls
 * http://127.0.0.1:0`, announced on stderr), so the endpoint can be passed as a
 * resolver function (`() => proc.httpUrl`) and is re-read before every
 * reconnect; this is what lets a watch survive an etcd child restart.
 *
 * Machine-readable runtime events (one per line, no secrets):
 *   event=etcd_kv_range key=<k> count=<n> rev=<n> ok=true
 *   event=etcd_kv_put key=<k> rev=<n> ok=true
 *   event=etcd_kv_cas key=<k> expected_mod_rev=<n> succeeded=<bool> mod_rev=<n> deduped=<bool> ok=true
 *   event=etcd_kv_compact rev=<n> ok=true
 *   event=etcd_kv_lease_grant id=<id> ttl=<n> (ttl is the granted TTL, requested via upper-case TTL field) ok=true
 *   event=etcd_kv_lease_keepalive id=<id> requested_id=<id> ttl=<n> ok=<ttl>0>
 *   event=etcd_kv_lease_revoke id=<id> ok=true
 *   event=etcd_kv_watch_start key=<k> start_rev=<n> attempt=<n> ok=true
 *   event=etcd_kv_watch_created start_rev=<n> rev=<n> ok=true
 *   event=etcd_kv_watch_event rev=<n> key=<k> type=<put|delete> ok=true
 *   event=etcd_kv_watch_compacted compact_rev=<n> resume_rev=<n> ok=true
 *   event=etcd_kv_watch_error attempt=<n> reason=<r> ok=false
 *   event=etcd_kv_watch_reconnect attempt=<n> delay_ms=<n> start_rev=<n> reason=<r> ok=true
 *   event=etcd_kv_watch_stop start_rev=<n> reconnect_attempts=<n> ok=true
 *   event=etcd_kv_error op=<op> code=<code> ok=false
 */
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

// ---------------------------------------------------------------------------
// Int64 + bytes helpers
// ---------------------------------------------------------------------------

/** etcd int64 wire values are decimal strings in JSON; model them as bigint. */
export type Int64Like = bigint | number | string;
export type EtcdKeyInput = string | Uint8Array;
export type EtcdValueInput = string | Uint8Array;

const UTF8_DECODER = new TextDecoder();
const UTF8_ENCODER = new TextEncoder();

function toBigInt(value: Int64Like, label: string): bigint {
  if (typeof value === "bigint") return value;
  if (typeof value === "number") {
    if (!Number.isInteger(value)) {
      throw new EtcdKvError("invalid_int64", `${label}: ${String(value)} is not an integer`);
    }
    return BigInt(value);
  }
  const trimmed = value.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    throw new EtcdKvError("invalid_int64", `${label}: ${JSON.stringify(value)} is not an int64`);
  }
  return BigInt(trimmed);
}

function parseOptInt64(value: unknown): bigint | undefined {
  if (typeof value === "bigint") return value;
  if (typeof value === "number") {
    return Number.isInteger(value) ? BigInt(value) : undefined;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (trimmed.length === 0 || !/^-?\d+$/.test(trimmed)) return undefined;
    return BigInt(trimmed);
  }
  return undefined;
}

function toBytes(input: EtcdKeyInput | EtcdValueInput): Uint8Array {
  return typeof input === "string" ? UTF8_ENCODER.encode(input) : input;
}

function encodeBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

function decodeBase64(text: unknown): Uint8Array {
  if (typeof text !== "string" || text.length === 0) return new Uint8Array(0);
  return Uint8Array.from(Buffer.from(text, "base64"));
}

function displayKey(key: EtcdKeyInput): string {
  return typeof key === "string" ? key : UTF8_DECODER.decode(key);
}

// ---------------------------------------------------------------------------
// etcd prefix range end (`msg` -> `msh`, `alive` -> `alivf`)
// ---------------------------------------------------------------------------

/**
 * etcd prefix range end: increment the last non-0xff byte and truncate after it
 * (clientv3 GetPrefixRangeEnd). A prefix made only of 0xff bytes maps to the
 * single zero byte, which etcd reads as "from this key to the end".
 */
export function prefixEnd(prefix: Uint8Array): Uint8Array {
  const out = prefix.slice();
  for (let i = out.length - 1; i >= 0; i--) {
    const byte = out[i];
    if (byte === undefined) break;
    if (byte < 0xff) {
      out[i] = byte + 1;
      return out.slice(0, i + 1);
    }
  }
  return new Uint8Array([0]);
}

export interface EtcdByteRange {
  readonly key: Uint8Array;
  readonly rangeEnd: Uint8Array;
}

export function prefixRange(prefix: EtcdKeyInput): EtcdByteRange {
  const key = toBytes(prefix);
  return { key, rangeEnd: prefixEnd(key) };
}

/** hydra-node keys: `msg-<host>`, `alive-<host>`, `version` (Hydra.Network.Etcd). */
export const ETCD_MSG_PREFIX = "msg";
export const ETCD_ALIVE_PREFIX = "alive";
export const ETCD_VERSION_KEY = "version";
export const ETCD_MSG_RANGE: EtcdByteRange = Object.freeze(prefixRange(ETCD_MSG_PREFIX));
export const ETCD_ALIVE_RANGE: EtcdByteRange = Object.freeze(prefixRange(ETCD_ALIVE_PREFIX));

/** `"msg-" <> show ourHost` / `"alive-" <> show advertise`. */
export function msgKey(host: string): string {
  return `${ETCD_MSG_PREFIX}-${host}`;
}

export function aliveKey(host: string): string {
  return `${ETCD_ALIVE_PREFIX}-${host}`;
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export type EtcdKvErrorCode =
  | "endpoint_unavailable"
  | "request_failed"
  | "http_error"
  | "etcd_error"
  | "decode_error"
  | "cas_missing_key"
  | "invalid_int64"
  | "invalid_last_known_revision"
  | "watch_stream";

export interface EtcdKvErrorDetails {
  readonly status?: number;
  readonly grpcCode?: bigint | null;
  readonly grpcMessage?: string;
}

export class EtcdKvError extends Error {
  readonly code: EtcdKvErrorCode;
  readonly status: number | null;
  readonly grpcCode: bigint | null;
  readonly grpcMessage: string | null;

  constructor(code: EtcdKvErrorCode, message: string, details: EtcdKvErrorDetails = {}) {
    super(message);
    this.name = "EtcdKvError";
    this.code = code;
    this.status = details.status ?? null;
    this.grpcCode = details.grpcCode ?? null;
    this.grpcMessage = details.grpcMessage ?? null;
  }
}

/** etcd error codes returned by the gateway (`{code, message}` body). */
export class EtcdLeaseNotFoundError extends EtcdKvError {
  constructor(message: string, details: EtcdKvErrorDetails = {}) {
    super("etcd_error", message, { grpcCode: 5n, ...details });
    this.name = "EtcdLeaseNotFoundError";
  }
}

/** `LastKnownRevisionException` (Hydra.Network.Etcd): malformed persisted file. */
export class InvalidLastKnownRevisionError extends EtcdKvError {
  readonly file: string;

  constructor(file: string, reason: string) {
    super(
      "invalid_last_known_revision",
      `Failed to load last known revision: ${file} does not hold a revision (${reason}). ` +
        `Delete ${file} to re-sync from the last compacted revision.`,
    );
    this.name = "InvalidLastKnownRevisionError";
    this.file = file;
  }
}

// ---------------------------------------------------------------------------
// Persisted last-known revision (`getLastKnownRevision` / `putLastKnownRevision`)
// ---------------------------------------------------------------------------

function isNodeError(error: unknown): error is NodeJS.ErrnoException {
  return error !== null && typeof error === "object" && "code" in error;
}

/**
 * Read `<revisionFile>`: missing file = 0, a file that exists but does not hold
 * a non-negative integer revision throws `InvalidLastKnownRevisionError`
 * (rewinding to 0 would silently replay from the beginning of history).
 */
export function readLastKnownRevision(file: string): bigint {
  let raw: string;
  try {
    raw = readFileSync(file, "utf8");
  } catch (error) {
    if (isNodeError(error) && error.code === "ENOENT") return 0n;
    throw new InvalidLastKnownRevisionError(file, error instanceof Error ? error.message : String(error));
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new InvalidLastKnownRevisionError(file, error instanceof Error ? error.message : String(error));
  }
  let value: bigint;
  if (typeof parsed === "number") {
    if (!Number.isInteger(parsed) || parsed < 0) {
      throw new InvalidLastKnownRevisionError(file, `expected a natural number, got ${String(parsed)}`);
    }
    value = BigInt(parsed);
  } else if (typeof parsed === "string") {
    if (!/^\d+$/.test(parsed)) {
      throw new InvalidLastKnownRevisionError(file, `expected a natural number, got ${JSON.stringify(parsed)}`);
    }
    value = BigInt(parsed);
  } else {
    throw new InvalidLastKnownRevisionError(file, `expected a natural number, got ${JSON.stringify(parsed)}`);
  }
  return value;
}

/**
 * Persist the revision atomically (temp file + rename), matching Haskell's
 * `putLastKnownRevision`; the file holds a JSON number (`encodeFile` style).
 */
export function putLastKnownRevision(file: string, revision: Int64Like): void {
  const value = toBigInt(revision, "revision");
  if (value < 0n) throw new EtcdKvError("invalid_int64", `revision ${value.toString()} must be >= 0`);
  const tmp = `${file}.tmp`;
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(tmp, value.toString());
  renameSync(tmp, file);
}

// ---------------------------------------------------------------------------
// Watch reconnect policy
// ---------------------------------------------------------------------------

export interface WatchReconnectPolicy {
  readonly initialDelayMs?: number;
  readonly maxDelayMs?: number;
  readonly multiplier?: number;
}

export const DEFAULT_WATCH_RECONNECT: Required<WatchReconnectPolicy> = Object.freeze({
  initialDelayMs: 100,
  maxDelayMs: 1000,
  multiplier: 2,
});

/** Delay before reconnect attempt `attempt` (1-based): initial * mult^(n-1), capped. */
export function reconnectDelay(attempt: number, policy: WatchReconnectPolicy = {}): number {
  const initial = policy.initialDelayMs ?? DEFAULT_WATCH_RECONNECT.initialDelayMs;
  const max = policy.maxDelayMs ?? DEFAULT_WATCH_RECONNECT.maxDelayMs;
  const multiplier = policy.multiplier ?? DEFAULT_WATCH_RECONNECT.multiplier;
  if (attempt <= 1) return Math.min(initial, max);
  const raw = initial * Math.pow(multiplier, attempt - 1);
  if (!Number.isFinite(raw) || raw > max) return max;
  return Math.round(raw);
}

// ---------------------------------------------------------------------------
// Logging sink + event encoding (same convention as slice 30)
// ---------------------------------------------------------------------------

export type EtcdKvLogSink = (line: string) => void;

const defaultLogSink: EtcdKvLogSink = (line) => {
  process.stderr.write(`${line}\n`);
};

function encodeEventValue(value: unknown): string {
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number" || typeof value === "bigint") return String(value);
  const text = String(value);
  return /\s/.test(text) ? JSON.stringify(text) : text;
}

function emitEvent(sink: EtcdKvLogSink, event: string, fields: Record<string, unknown>): void {
  const parts = [`event=${event}`];
  for (const [key, value] of Object.entries(fields)) {
    parts.push(`${key}=${encodeEventValue(value)}`);
  }
  sink(parts.join(" "));
}

// ---------------------------------------------------------------------------
// Gateway JSON parsing
// ---------------------------------------------------------------------------

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

/** Stream responses come wrapped in `{"result": {...}}`; unary ones do not. */
function unwrapGatewayMessage(value: unknown): Record<string, unknown> {
  const record = asRecord(value) ?? {};
  const inner = asRecord(record["result"]);
  if (inner !== null) return inner;
  return record;
}

export interface EtcdResponseHeader {
  readonly clusterId: bigint | null;
  readonly memberId: bigint | null;
  readonly revision: bigint | null;
  readonly raftTerm: bigint | null;
}

function parseHeader(raw: unknown): EtcdResponseHeader {
  const record = asRecord(raw) ?? {};
  return {
    clusterId: parseOptInt64(record["cluster_id"]) ?? null,
    memberId: parseOptInt64(record["member_id"]) ?? null,
    revision: parseOptInt64(record["revision"]) ?? null,
    raftTerm: parseOptInt64(record["raft_term"]) ?? null,
  };
}

export interface EtcdKeyValue {
  readonly key: Uint8Array;
  readonly keyText: string;
  readonly value: Uint8Array;
  readonly valueText: string;
  readonly createRevision: bigint;
  readonly modRevision: bigint;
  readonly version: bigint;
  readonly lease: bigint | null;
}

function parseKeyValue(raw: unknown): EtcdKeyValue | null {
  const record = asRecord(raw);
  if (record === null) return null;
  const key = decodeBase64(record["key"]);
  const value = decodeBase64(record["value"]);
  return {
    key,
    keyText: UTF8_DECODER.decode(key),
    value,
    valueText: UTF8_DECODER.decode(value),
    createRevision: parseOptInt64(record["create_revision"]) ?? 0n,
    modRevision: parseOptInt64(record["mod_revision"]) ?? 0n,
    version: parseOptInt64(record["version"]) ?? 0n,
    lease: parseOptInt64(record["lease"]) ?? null,
  };
}

// ---------------------------------------------------------------------------
// Client result types
// ---------------------------------------------------------------------------

export interface RangeOptions {
  readonly rangeEnd?: EtcdKeyInput;
  readonly limit?: Int64Like;
  readonly revision?: Int64Like;
}

export interface EtcdRangeResult {
  readonly header: EtcdResponseHeader;
  readonly revision: bigint;
  readonly kvs: readonly EtcdKeyValue[];
  readonly count: bigint;
}

export interface EtcdPutOptions {
  readonly leaseId?: Int64Like;
}

export interface EtcdPutResult {
  readonly header: EtcdResponseHeader;
  readonly revision: bigint;
}

export interface CasPutOptions {
  readonly leaseId?: Int64Like;
}

/**
 * `putMessage` Txn result: on success the new baseline is the response header
 * revision (put ran); on a compare failure `deduped` is true and the baseline
 * is the key's observed mod_revision (a previous attempt of ours committed).
 */
export interface CasPutResult {
  readonly succeeded: boolean;
  readonly modRevision: bigint;
  readonly deduped: boolean;
  readonly observedKv: EtcdKeyValue | null;
  readonly header: EtcdResponseHeader;
}

export interface LeaseGrantResult {
  readonly id: bigint;
  readonly ttl: bigint;
  readonly header: EtcdResponseHeader;
}

export interface LeaseKeepAliveResult {
  readonly id: bigint;
  readonly ttl: bigint;
  readonly header: EtcdResponseHeader;
}

export type EtcdEndpoint =
  | string
  | (() => string | null | undefined | Promise<string | null | undefined>);

export interface EtcdKvClientOptions {
  /** Per-request timeout for unary gateway calls (default 5000 ms). */
  readonly requestTimeoutMs?: number;
  /** Log sink; defaults to stderr. */
  readonly log?: EtcdKvLogSink;
}

// ---------------------------------------------------------------------------
// Watch types
// ---------------------------------------------------------------------------

export interface EtcdWatchEvent {
  readonly type: "put" | "delete";
  readonly key: Uint8Array;
  readonly keyText: string;
  readonly value: Uint8Array | null;
  readonly kv: EtcdKeyValue;
  readonly revision: bigint;
  readonly raw: unknown;
}

export interface WatchCreatedInfo {
  readonly startRevision: bigint;
  readonly revision: bigint;
}

export interface WatchCompactionInfo {
  readonly compactRevision: bigint;
  readonly resumeRevision: bigint;
}

export interface WatchReconnectInfo {
  readonly attempt: number;
  readonly delayMs: number;
  readonly startRevision: bigint;
  readonly reason: string;
}

export interface WatchErrorInfo {
  readonly attempt: number;
  readonly reason: string;
}

export interface EtcdWatchOptions {
  /**
   * Initial start revision when no `revisionFile` is given (default 1).
   * When `revisionFile` is set, the file's persisted revision + 1 wins.
   */
  readonly startRevision?: Int64Like;
  /** Atomic persisted last-known-revision file (hydra-node `<dir>/last-known-revision`). */
  readonly revisionFile?: string;
  /** Reconnect policy; `false` disables reconnect and ends the session after the stream ends. */
  readonly reconnect?: false | WatchReconnectPolicy;
  /** Timeout for establishing the /v3/watch response headers (default 5000 ms; 0 disables). */
  readonly connectTimeoutMs?: number;
  /** Sink for each watch event. */
  readonly onEvent?: (event: EtcdWatchEvent) => void | Promise<void>;
  /** Called when etcd acknowledges the watch creation (`created: true`). */
  readonly onCreated?: (info: WatchCreatedInfo) => void | Promise<void>;
  /** Called when etcd cancels the watch due to compaction; the session reconnects at `resumeRevision`. */
  readonly onCompaction?: (info: WatchCompactionInfo) => void | Promise<void>;
  /** Called after a stream failure before the reconnect delay. */
  readonly onError?: (info: WatchErrorInfo) => void | Promise<void>;
  /** Called when a reconnect has been scheduled. */
  readonly onReconnect?: (info: WatchReconnectInfo) => void | Promise<void>;
}

export interface EtcdWatchSession {
  readonly key: Uint8Array;
  readonly rangeEnd: Uint8Array;
  readonly lastKnownRevision: bigint;
  readonly connected: boolean;
  readonly reconnectAttempts: number;
  readonly compactionCount: number;
  readonly done: Promise<void>;
  stop(): void;
}

// ---------------------------------------------------------------------------
// Watch runner
// ---------------------------------------------------------------------------

interface WatchContext {
  readonly log: EtcdKvLogSink;
  readonly connectTimeoutMs: number;
  resolveBaseUrl(): Promise<string>;
}

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted || ms <= 0) return Promise.resolve();
  return new Promise<void>((resolvePromise) => {
    const onAbort = (): void => {
      clearTimeout(timer);
      signal.removeEventListener("abort", onAbort);
      resolvePromise();
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolvePromise();
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

class EtcdWatchRunner implements EtcdWatchSession {
  readonly key: Uint8Array;
  readonly rangeEnd: Uint8Array;

  readonly #context: WatchContext;
  readonly #options: EtcdWatchOptions;
  readonly #revisionFile: string | undefined;
  readonly #policy: Required<WatchReconnectPolicy> | null;
  readonly #abort = new AbortController();
  readonly #done: Promise<void>;

  #lastKnown: bigint;
  #connected = false;
  #reconnectCount = 0;
  #backoffAttempt = 0;
  #compactions = 0;

  constructor(context: WatchContext, key: Uint8Array, rangeEnd: Uint8Array, options: EtcdWatchOptions) {
    this.#context = context;
    this.key = key;
    this.rangeEnd = rangeEnd;
    this.#options = options;
    this.#revisionFile = options.revisionFile;
    if (options.revisionFile !== undefined) {
      this.#lastKnown = readLastKnownRevision(options.revisionFile);
    } else if (options.startRevision !== undefined) {
      const start = toBigInt(options.startRevision, "startRevision");
      this.#lastKnown = start > 0n ? start - 1n : 0n;
    } else {
      this.#lastKnown = 0n;
    }
    if (options.reconnect === false) {
      this.#policy = null;
    } else {
      const reconnect = options.reconnect ?? {};
      this.#policy = {
        initialDelayMs: reconnect.initialDelayMs ?? DEFAULT_WATCH_RECONNECT.initialDelayMs,
        maxDelayMs: reconnect.maxDelayMs ?? DEFAULT_WATCH_RECONNECT.maxDelayMs,
        multiplier: reconnect.multiplier ?? DEFAULT_WATCH_RECONNECT.multiplier,
      };
    }
    this.#done = this.#run();
  }

  get lastKnownRevision(): bigint {
    return this.#lastKnown;
  }

  get connected(): boolean {
    return this.#connected;
  }

  get reconnectAttempts(): number {
    return this.#reconnectCount;
  }

  get compactionCount(): number {
    return this.#compactions;
  }

  get done(): Promise<void> {
    return this.#done;
  }

  stop(): void {
    if (!this.#abort.signal.aborted) this.#abort.abort();
  }

  #persistRevision(): void {
    const file = this.#revisionFile;
    if (file === undefined) return;
    putLastKnownRevision(file, this.#lastKnown);
  }

  async #run(): Promise<void> {
    try {
      while (!this.#abort.signal.aborted) {
        const startRevision = this.#lastKnown + 1n;
        let base: string | null = null;
        let failureReason: string | null = null;
        let canceled = false;
        let createdSeen = false;

        try {
          base = await this.#context.resolveBaseUrl();
        } catch (error) {
          failureReason = error instanceof Error ? error.message : String(error);
        }

        if (base !== null) {
          emitEvent(this.#context.log, "etcd_kv_watch_start", {
            key: UTF8_DECODER.decode(this.key),
            start_rev: startRevision.toString(),
            attempt: this.#backoffAttempt + 1,
            ok: true,
          });
          const attemptAbort = new AbortController();
          const onStop = (): void => attemptAbort.abort();
          this.#abort.signal.addEventListener("abort", onStop, { once: true });
          try {
            const createRequest: Record<string, unknown> = {
              key: encodeBase64(this.key),
              start_revision: startRevision.toString(),
            };
            if (this.rangeEnd.length > 0) createRequest["range_end"] = encodeBase64(this.rangeEnd);
            let connectTimer: ReturnType<typeof setTimeout> | undefined;
            if (this.#context.connectTimeoutMs > 0) {
              connectTimer = setTimeout(() => attemptAbort.abort(), this.#context.connectTimeoutMs);
            }
            let response: Response;
            try {
              response = await fetch(`${base}/v3/watch`, {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({ create_request: createRequest }),
                signal: attemptAbort.signal,
              });
            } finally {
              if (connectTimer !== undefined) clearTimeout(connectTimer);
            }

            if (response.status !== 200) {
              const text = await response.text();
              let parsed: Record<string, unknown> = {};
              try {
                parsed = asRecord(JSON.parse(text)) ?? {};
              } catch {
                // keep empty record; message falls back to HTTP status
              }
              const grpcCode = parseOptInt64(parsed["code"]) ?? null;
              const grpcMessage =
                typeof parsed["message"] === "string" ? parsed["message"] : `HTTP ${response.status}`;
              throw new EtcdKvError("etcd_error", `watch: ${grpcMessage}`, {
                status: response.status,
                grpcCode,
                grpcMessage,
              });
            }
            const stream = response.body;
            if (stream === null) {
              throw new EtcdKvError("watch_stream", "watch response has no body stream");
            }
            const reader = stream.getReader();
            const decoder = new TextDecoder();
            let buffer = "";

            const handleLine = async (line: string): Promise<boolean> => {
              const parsedJson: unknown = JSON.parse(line);
              const message = unwrapGatewayMessage(parsedJson);
              const header = parseHeader(message["header"]);
              if (header.revision !== null) {
                this.#lastKnown = header.revision;
                this.#persistRevision();
              }
              if (message["created"] === true) {
                createdSeen = true;
                this.#connected = true;
                this.#backoffAttempt = 0;
                emitEvent(this.#context.log, "etcd_kv_watch_created", {
                  start_rev: startRevision.toString(),
                  rev: (header.revision ?? 0n).toString(),
                  ok: true,
                });
                const onCreated = this.#options.onCreated;
                if (onCreated !== undefined) {
                  await onCreated({ startRevision, revision: header.revision ?? 0n });
                }
              }
              if (message["canceled"] === true) {
                const compactRevision = parseOptInt64(message["compact_revision"]) ?? 0n;
                this.#compactions += 1;
                this.#lastKnown = compactRevision > 0n ? compactRevision - 1n : 0n;
                this.#persistRevision();
                const resumeRevision = this.#lastKnown + 1n;
                emitEvent(this.#context.log, "etcd_kv_watch_compacted", {
                  compact_rev: compactRevision.toString(),
                  resume_rev: resumeRevision.toString(),
                  ok: true,
                });
                const onCompaction = this.#options.onCompaction;
                if (onCompaction !== undefined) {
                  await onCompaction({ compactRevision, resumeRevision });
                }
                return true;
              }
              const events = Array.isArray(message["events"]) ? message["events"] : [];
              for (const rawEvent of events) {
                const record = asRecord(rawEvent);
                if (record === null) continue;
                const kv = parseKeyValue(record["kv"]);
                if (kv === null) continue;
                const typeField = record["type"];
                const isDelete =
                  typeField === "DELETE" || typeField === "delete" || typeField === 1 || typeField === "1";
                const event: EtcdWatchEvent = {
                  type: isDelete ? "delete" : "put",
                  key: kv.key,
                  keyText: kv.keyText,
                  value: isDelete ? null : kv.value,
                  kv,
                  revision: kv.modRevision,
                  raw: rawEvent,
                };
                emitEvent(this.#context.log, "etcd_kv_watch_event", {
                  rev: event.revision.toString(),
                  key: event.keyText,
                  type: event.type,
                  ok: true,
                });
                const onEvent = this.#options.onEvent;
                if (onEvent !== undefined) {
                  await onEvent(event);
                }
                if (this.#abort.signal.aborted) return false;
              }
              return false;
            };

            let streamEnded = false;
            while (!streamEnded && !canceled && !this.#abort.signal.aborted) {
              const chunk = await reader.read();
              if (chunk.done) {
                streamEnded = true;
                break;
              }
              buffer += decoder.decode(chunk.value, { stream: true });
              for (;;) {
                const newline = buffer.indexOf("\n");
                if (newline < 0) break;
                const line = buffer.slice(0, newline);
                buffer = buffer.slice(newline + 1);
                if (line.trim().length === 0) continue;
                canceled = await handleLine(line.trim());
                if (canceled || this.#abort.signal.aborted) break;
              }
            }
            if (!canceled && !streamEnded && !this.#abort.signal.aborted) {
              buffer += decoder.decode();
              if (buffer.trim().length > 0) {
                canceled = await handleLine(buffer.trim());
              }
            }
            if (canceled) {
              await reader.cancel().catch(() => undefined);
            }
            if (!canceled && !this.#abort.signal.aborted) {
              failureReason = "stream_ended";
            }
          } catch (error) {
            if (!this.#abort.signal.aborted) {
              failureReason = error instanceof Error ? error.message : String(error);
            }
          } finally {
            this.#abort.signal.removeEventListener("abort", onStop);
            attemptAbort.abort();
          }
        }

        this.#connected = false;
        if (this.#abort.signal.aborted) break;

        if (canceled) {
          // Compaction fallback: resume from compact_revision (= lastKnown + 1),
          // which is the first revision etcd still serves after compaction.
          const delayMs = 0;
          emitEvent(this.#context.log, "etcd_kv_watch_reconnect", {
            attempt: 0,
            delay_ms: delayMs,
            start_rev: (this.#lastKnown + 1n).toString(),
            reason: "compacted",
            ok: true,
          });
          await sleep(delayMs, this.#abort.signal);
          continue;
        }

        if (this.#policy === null) break;

        this.#backoffAttempt += 1;
        this.#reconnectCount += 1;
        const delayMs = reconnectDelay(this.#backoffAttempt, this.#policy);
        const nextStartRevision = this.#lastKnown + 1n;
        const reason = failureReason ?? (createdSeen ? "stream_ended" : "connect_failed");
        emitEvent(this.#context.log, "etcd_kv_watch_error", {
          attempt: this.#backoffAttempt,
          reason,
          ok: false,
        });
        const onError = this.#options.onError;
        if (onError !== undefined) {
          await onError({ attempt: this.#backoffAttempt, reason });
        }
        emitEvent(this.#context.log, "etcd_kv_watch_reconnect", {
          attempt: this.#backoffAttempt,
          delay_ms: delayMs,
          start_rev: nextStartRevision.toString(),
          reason,
          ok: true,
        });
        const onReconnect = this.#options.onReconnect;
        if (onReconnect !== undefined) {
          await onReconnect({
            attempt: this.#backoffAttempt,
            delayMs,
            startRevision: nextStartRevision,
            reason,
          });
        }
        await sleep(delayMs, this.#abort.signal);
      }
    } catch (error) {
      emitEvent(this.#context.log, "etcd_kv_watch_error", {
        attempt: this.#backoffAttempt,
        reason: error instanceof Error ? error.message : String(error),
        fatal: true,
        ok: false,
      });
    } finally {
      this.#connected = false;
      emitEvent(this.#context.log, "etcd_kv_watch_stop", {
        start_rev: (this.#lastKnown + 1n).toString(),
        reconnect_attempts: this.#reconnectCount,
        ok: true,
      });
    }
  }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

export class EtcdKvClient {
  readonly endpoint: EtcdEndpoint;
  readonly #requestTimeoutMs: number;
  readonly #log: EtcdKvLogSink;
  readonly #watchContext: WatchContext;

  constructor(endpoint: EtcdEndpoint, options: EtcdKvClientOptions = {}) {
    this.endpoint = endpoint;
    this.#requestTimeoutMs = options.requestTimeoutMs ?? 5000;
    this.#log = options.log ?? defaultLogSink;
    this.#watchContext = {
      log: this.#log,
      connectTimeoutMs: this.#requestTimeoutMs,
      resolveBaseUrl: () => this.#resolveBaseUrl(),
    };
  }

  /** Resolve the current gateway base URL (trailing slash removed). */
  async #resolveBaseUrl(): Promise<string> {
    let raw: string | null | undefined;
    try {
      raw = typeof this.endpoint === "string" ? this.endpoint : await this.endpoint();
    } catch (error) {
      throw new EtcdKvError(
        "endpoint_unavailable",
        `etcd gateway endpoint resolver failed: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    if (typeof raw !== "string" || raw.length === 0) {
      throw new EtcdKvError("endpoint_unavailable", "etcd gateway endpoint is not available");
    }
    return raw.replace(/\/+$/, "");
  }

  #emitError(op: string, code: EtcdKvErrorCode, extra: Record<string, unknown> = {}): void {
    emitEvent(this.#log, "etcd_kv_error", { op, code, ...extra, ok: false });
  }

  #etcdErrorFromBody(parsed: unknown, status: number): EtcdKvError {
    const record = asRecord(parsed) ?? {};
    const grpcCode = parseOptInt64(record["code"]) ?? null;
    const message =
      typeof record["message"] === "string"
        ? record["message"]
        : typeof record["error"] === "string"
          ? record["error"]
          : `HTTP ${status}`;
    if (status === 404 && grpcCode === 5n) {
      return new EtcdLeaseNotFoundError(message, { status, grpcCode, grpcMessage: message });
    }
    return new EtcdKvError("etcd_error", message, { status, grpcCode, grpcMessage: message });
  }

  async #postJson(op: string, path: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const base = await this.#resolveBaseUrl();
    let response: Response;
    try {
      response = await fetch(`${base}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(this.#requestTimeoutMs),
      });
    } catch (error) {
      if (error instanceof EtcdKvError) {
        this.#emitError(op, error.code);
        throw error;
      }
      const wrapped = new EtcdKvError(
        "request_failed",
        `etcd ${op} request failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      this.#emitError(op, "request_failed");
      throw wrapped;
    }
    let text: string;
    try {
      text = await response.text();
    } catch (error) {
      const wrapped = new EtcdKvError(
        "request_failed",
        `etcd ${op} response read failed: ${error instanceof Error ? error.message : String(error)}`,
        { status: response.status },
      );
      this.#emitError(op, "request_failed", { status: response.status });
      throw wrapped;
    }
    let parsed: unknown = {};
    if (text.trim().length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch (error) {
        const wrapped = new EtcdKvError(
          "decode_error",
          `etcd ${op} returned non-JSON body: ${error instanceof Error ? error.message : String(error)}`,
          { status: response.status },
        );
        this.#emitError(op, "decode_error", { status: response.status });
        throw wrapped;
      }
    }
    if (!response.ok) {
      const wrapped = this.#etcdErrorFromBody(parsed, response.status);
      this.#emitError(op, wrapped.code, {
        status: response.status,
        ...(wrapped.grpcCode !== null ? { grpc_code: wrapped.grpcCode.toString() } : {}),
      });
      throw wrapped;
    }
    return unwrapGatewayMessage(parsed);
  }

  /**
   * Stream RPC that answers a single JSON line (`/v3/lease/keepalive`): read
   * the first NDJSON line, then drop the response stream.
   */
  async #postStreamFirstLine(
    op: string,
    path: string,
    body: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    const base = await this.#resolveBaseUrl();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.#requestTimeoutMs);
    try {
      let response: Response;
      try {
        response = await fetch(`${base}${path}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
          signal: controller.signal,
        });
      } catch (error) {
        const wrapped = new EtcdKvError(
          "request_failed",
          `etcd ${op} request failed: ${error instanceof Error ? error.message : String(error)}`,
        );
        this.#emitError(op, "request_failed");
        throw wrapped;
      }
      if (!response.ok) {
        const parsed = await response.text().then((text) => {
          try {
            return JSON.parse(text) as unknown;
          } catch {
            return {};
          }
        });
        const wrapped = this.#etcdErrorFromBody(parsed, response.status);
        this.#emitError(op, wrapped.code, { status: response.status });
        throw wrapped;
      }
      const stream = response.body;
      if (stream === null) {
        const wrapped = new EtcdKvError("watch_stream", `etcd ${op} response has no body stream`, {
          status: response.status,
        });
        this.#emitError(op, "watch_stream");
        throw wrapped;
      }
      const reader = stream.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let line: string | null = null;
      try {
        while (line === null) {
          const chunk = await reader.read();
          if (chunk.done) {
            buffer += decoder.decode();
            if (buffer.trim().length > 0) line = buffer.trim();
            break;
          }
          buffer += decoder.decode(chunk.value, { stream: true });
          const newline = buffer.indexOf("\n");
          if (newline >= 0) {
            const candidate = buffer.slice(0, newline).trim();
            if (candidate.length > 0) {
              line = candidate;
              break;
            }
            buffer = buffer.slice(newline + 1);
          }
        }
      } catch (error) {
        const wrapped = new EtcdKvError(
          "request_failed",
          `etcd ${op} stream read failed: ${error instanceof Error ? error.message : String(error)}`,
        );
        this.#emitError(op, "request_failed");
        throw wrapped;
      } finally {
        await reader.cancel().catch(() => undefined);
      }
      if (line === null) return {};
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch (error) {
        const wrapped = new EtcdKvError(
          "decode_error",
          `etcd ${op} returned non-JSON stream line: ${error instanceof Error ? error.message : String(error)}`,
        );
        this.#emitError(op, "decode_error");
        throw wrapped;
      }
      return unwrapGatewayMessage(parsed);
    } finally {
      clearTimeout(timer);
      controller.abort();
    }
  }

  // -------------------------------------------------------------------------
  // KV: range / put / txn (CAS) / compaction
  // -------------------------------------------------------------------------

  async range(key: EtcdKeyInput, options: RangeOptions = {}): Promise<EtcdRangeResult> {
    const body: Record<string, unknown> = { key: encodeBase64(toBytes(key)) };
    if (options.rangeEnd !== undefined) body["range_end"] = encodeBase64(toBytes(options.rangeEnd));
    if (options.limit !== undefined) body["limit"] = toBigInt(options.limit, "limit").toString();
    if (options.revision !== undefined) body["revision"] = toBigInt(options.revision, "revision").toString();
    const response = await this.#postJson("range", "/v3/kv/range", body);
    const header = parseHeader(response["header"]);
    const kvsRaw = Array.isArray(response["kvs"]) ? response["kvs"] : [];
    const kvs: EtcdKeyValue[] = [];
    for (const raw of kvsRaw) {
      const kv = parseKeyValue(raw);
      if (kv !== null) kvs.push(kv);
    }
    const count = parseOptInt64(response["count"]) ?? BigInt(kvs.length);
    const revision = header.revision ?? 0n;
    emitEvent(this.#log, "etcd_kv_range", {
      key: displayKey(key),
      count: count.toString(),
      rev: revision.toString(),
      ok: true,
    });
    return { header, revision, kvs, count };
  }

  /** Single-key range; null when the key is absent. */
  async get(key: EtcdKeyInput): Promise<EtcdKeyValue | null> {
    const result = await this.range(key);
    return result.kvs[0] ?? null;
  }

  /** Prefix range using etcd's prefix-end arithmetic (`msg` -> `msh`, `alive` -> `alivf`). */
  async rangePrefix(prefix: EtcdKeyInput, options: Omit<RangeOptions, "rangeEnd"> = {}): Promise<EtcdRangeResult> {
    const range = prefixRange(prefix);
    return this.range(range.key, { ...options, rangeEnd: range.rangeEnd });
  }

  async put(key: EtcdKeyInput, value: EtcdValueInput, options: EtcdPutOptions = {}): Promise<EtcdPutResult> {
    const body: Record<string, unknown> = {
      key: encodeBase64(toBytes(key)),
      value: encodeBase64(toBytes(value)),
    };
    if (options.leaseId !== undefined) body["lease"] = toBigInt(options.leaseId, "leaseId").toString();
    const response = await this.#postJson("put", "/v3/kv/put", body);
    const header = parseHeader(response["header"]);
    const revision = header.revision ?? 0n;
    emitEvent(this.#log, "etcd_kv_put", {
      key: displayKey(key),
      rev: revision.toString(),
      ok: true,
    });
    return { header, revision };
  }

  /**
   * CAS put on `mod_revision`: Txn compare `mod_revision(key) == expectedModRevision`
   * (target MOD, result EQUAL), success branch `put`, failure branch `range(key)`.
   * Mirrors Hydra.Network.Etcd `putMessage`: on a compare failure the key has no
   * current value is fatal (`cas_key_missing`), otherwise `deduped: true` with
   * the observed mod_revision as the new baseline.
   */
  async casPut(
    key: EtcdKeyInput,
    expectedModRevision: Int64Like,
    value: EtcdValueInput,
    options: CasPutOptions = {},
  ): Promise<CasPutResult> {
    const keyBytes = toBytes(key);
    const expected = toBigInt(expectedModRevision, "expectedModRevision");
    const keyB64 = encodeBase64(keyBytes);
    const putRequest: Record<string, unknown> = {
      key: keyB64,
      value: encodeBase64(toBytes(value)),
    };
    if (options.leaseId !== undefined) putRequest["lease"] = toBigInt(options.leaseId, "leaseId").toString();
    const response = await this.#postJson("cas", "/v3/kv/txn", {
      compare: [
        {
          result: "EQUAL",
          target: "MOD",
          key: keyB64,
          mod_revision: expected.toString(),
        },
      ],
      success: [{ requestPut: putRequest }],
      failure: [{ requestRange: { key: keyB64 } }],
    });
    const header = parseHeader(response["header"]);
    const succeeded = response["succeeded"] === true;
    if (succeeded) {
      const revision = header.revision ?? 0n;
      emitEvent(this.#log, "etcd_kv_cas", {
        key: displayKey(key),
        expected_mod_rev: expected.toString(),
        succeeded: true,
        mod_rev: revision.toString(),
        deduped: false,
        ok: true,
      });
      return { succeeded: true, modRevision: revision, deduped: false, observedKv: null, header };
    }
    const responses = Array.isArray(response["responses"]) ? response["responses"] : [];
    let observedKv: EtcdKeyValue | null = null;
    for (const item of responses) {
      const record = asRecord(item);
      if (record === null) continue;
      const rangeResponse = asRecord(record["response_range"]);
      if (rangeResponse === null) continue;
      const rangeKvs = Array.isArray(rangeResponse["kvs"]) ? rangeResponse["kvs"] : [];
      for (const rawKv of rangeKvs) {
        const kv = parseKeyValue(rawKv);
        if (kv !== null) {
          observedKv = kv;
          break;
        }
      }
      if (observedKv !== null) break;
    }
    if (observedKv === null) {
      this.#emitError("cas", "cas_missing_key");
      throw new EtcdKvError(
        "cas_missing_key",
        `casPut: compare against mod_revision ${expected.toString()} failed but ` +
          `${displayKey(key)} has no current value in etcd`,
      );
    }
    emitEvent(this.#log, "etcd_kv_cas", {
      key: displayKey(key),
      expected_mod_rev: expected.toString(),
      succeeded: false,
      mod_rev: observedKv.modRevision.toString(),
      deduped: true,
      ok: true,
    });
    return {
      succeeded: false,
      modRevision: observedKv.modRevision,
      deduped: true,
      observedKv,
      header,
    };
  }

  /** Trigger etcd compaction (KV.Compact) — tests use it to prove watch fallback. */
  async compact(revision: Int64Like, options: { physical?: boolean } = {}): Promise<EtcdResponseHeader> {
    const rev = toBigInt(revision, "revision");
    const body: Record<string, unknown> = { revision: rev.toString() };
    if (options.physical === true) body["physical"] = true;
    const response = await this.#postJson("compact", "/v3/kv/compaction", body);
    const header = parseHeader(response["header"]);
    emitEvent(this.#log, "etcd_kv_compact", { rev: rev.toString(), ok: true });
    return header;
  }

  // -------------------------------------------------------------------------
  // Lease: grant / keepalive / revoke
  // -------------------------------------------------------------------------

  async leaseGrant(ttlSeconds: Int64Like): Promise<LeaseGrantResult> {
    const ttl = toBigInt(ttlSeconds, "ttl");
    if (ttl <= 0n) throw new EtcdKvError("invalid_int64", `lease ttl must be > 0, got ${ttl.toString()}`);
    const response = await this.#postJson("lease_grant", "/v3/lease/grant", { TTL: ttl.toString() });
    const header = parseHeader(response["header"]);
    const id = parseOptInt64(response["ID"] ?? response["id"]);
    if (id === undefined) {
      this.#emitError("lease_grant", "decode_error");
      throw new EtcdKvError("decode_error", "etcd lease grant response has no ID");
    }
    const grantedTtl = parseOptInt64(response["TTL"] ?? response["ttl"]) ?? 0n;
    emitEvent(this.#log, "etcd_kv_lease_grant", {
      id: id.toString(),
      ttl: grantedTtl.toString(),
      ok: true,
    });
    return { id, ttl: grantedTtl, header };
  }

  /**
   * Lease keep-alive roundtrip. The gateway serves `/v3/lease/keepalive` as a
   * one-response-per-POST NDJSON stream; a lost/unknown lease answers without
   * `ID`/`TTL` and is reported as `ttl: 0n` (Haskell `NoKeepAliveResponse`).
   */
  async leaseKeepAlive(leaseId: Int64Like): Promise<LeaseKeepAliveResult> {
    const id = toBigInt(leaseId, "leaseId");
    const response = await this.#postStreamFirstLine("lease_keepalive", "/v3/lease/keepalive", {
      ID: id.toString(),
    });
    const header = parseHeader(response["header"]);
    const responseId = parseOptInt64(response["ID"] ?? response["id"]);
    const ttl = parseOptInt64(response["TTL"] ?? response["ttl"]) ?? 0n;
    emitEvent(this.#log, "etcd_kv_lease_keepalive", {
      id: (responseId ?? id).toString(),
      requested_id: id.toString(),
      ttl: ttl.toString(),
      ok: ttl > 0n,
    });
    return { id: responseId ?? id, ttl, header };
  }

  /** Revoke a lease; `ID` is the literal upper-case proto field name. */
  async leaseRevoke(leaseId: Int64Like): Promise<EtcdResponseHeader> {
    const id = toBigInt(leaseId, "leaseId");
    const response = await this.#postJson("lease_revoke", "/v3/lease/revoke", { ID: id.toString() });
    const header = parseHeader(response["header"]);
    emitEvent(this.#log, "etcd_kv_lease_revoke", { id: id.toString(), ok: true });
    return header;
  }

  // -------------------------------------------------------------------------
  // Watch
  // -------------------------------------------------------------------------

  /** Watch a prefix from `lastKnownRevision + 1` with compaction fallback + reconnect policy. */
  watchPrefix(prefix: EtcdKeyInput, options: EtcdWatchOptions = {}): EtcdWatchSession {
    const range = prefixRange(prefix);
    return new EtcdWatchRunner(this.#watchContext, range.key, range.rangeEnd, options);
  }

  /** Watch an explicit byte range (key .. rangeEnd) with the same policy. */
  watchRange(key: EtcdKeyInput, rangeEnd: EtcdKeyInput, options: EtcdWatchOptions = {}): EtcdWatchSession {
    return new EtcdWatchRunner(this.#watchContext, toBytes(key), toBytes(rangeEnd), options);
  }
}
