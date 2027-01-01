/**
 * Slice 27 — SQLite event store (hydra.db) + rotation/replay.
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0), using the pinned local checkout because the slice
 * research URLs returned HTTP 404 on the trailing-backtick path:
 *   - libs/event-sourcing/src/Data/EventSource.hs (EventId, EventSource/Sink)
 *   - libs/event-sourcing/src/Data/EventSource/SQLite.hs
 *     (schema v3, WAL pragmas, events(event_id, event_data), VACUUM INTO
 *      archive to old-state/hydra-<logId>.db, rotate delete+checkpoint insert,
 *      EventDecodingException, PersistenceException IncompatibleDatabase /
 *      LegacyStateFile)
 *   - libs/event-sourcing/src/Data/EventSource/Rotation.hs
 *     (newRotatedEventStore: count derived from sourceEvents, rotate after
 *      more than RotateAfter events, checkpoint id = last persisted event id,
 *      count reset to 1, startup rotation check, rotate() no-op wrapper)
 *   - hydra-node/src/Hydra/Node/Run.hs + Hydra/Node.hs hydrate
 *     (persistenceDir/hydra.db, legacy persistenceDir/state rejected,
 *      replay folds stateChanged through aggregateNodeState +
 *      aggregateChainStateHistory from initNodeState initialChainState)
 *   - hydra-node/src/Hydra/HeadLogic/StateEvent.hs (mkCheckpoint)
 *
 * The state snapshot is persisted ONLY as a Checkpoint StateEvent inside the
 * events table (rotation writes one checkpoint row and archives the old log).
 * There is no separate state file and no dual-write: replaying the event rows
 * is the single source of truth for NodeState / ChainStateHistory.
 *
 * TS-only crash-recovery path (upstream aborts on any undecodable row):
 * a corrupt/truncated TAIL row (or a truncated SQLite file recovered by
 * zero-padding a temp copy to the declared page count) yields the last valid
 * state plus a named EventTailDecodingError on the replay result. Corruption
 * with valid rows AFTER it raises EventDecodingError (mid-log, strict).
 * A second writer is refused by a pid lock file (`hydra.db.lock`) with named
 * EventStoreLockedError; stale locks from dead pids are reclaimed.
 *
 * Runtime transitions emit one machine-readable line:
 *   event=event_store_open db=<path> rotate_after=<n|none> ok=<bool>
 *   event=event_store_append id=<n> bytes=<n> count=<n> ok=<bool>
 *   event=event_store_append_many count=<n> first_id=<n> last_id=<n> ok=<bool>
 *   event=event_store_rotate log_id=<n> archived=<path> count=<n> ok=<bool>
 *   event=event_store_replay events=<n> last_id=<n> tail_corrupt=<bool> ok=<bool>
 *   event=event_store_replay_tail_corrupt id=<n> valid=<n> total=<n> source=<s> ok=false
 *   event=event_store_corrupt_db db=<path> source=<s> ok=false
 *   event=event_store_close db=<path> ok=true
 */
import { Database } from "bun:sqlite";
import { randomUUID } from "node:crypto";
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { basename, dirname, extname, join } from "node:path";
import {
  aggregateChainStateHistory,
  initHistory,
  type ChainStateHistory,
} from "../headLogic/chainHistory.ts";
import {
  aggregateNodeState,
  encodeNodeState,
  initNodeState,
  type NodeState,
} from "../headLogic/state.ts";
import {
  decodeStateEventBytes,
  encodeStateEvent,
  mkCheckpoint,
  type StateEventValue,
} from "../headLogic/stateEvent.ts";
import {
  utcTimeFromPosixMillis,
  type ChainStateAt,
  type UtcTime,
} from "../headLogic/types.ts";

// ---------------------------------------------------------------------------
// Errors (named paths)
// ---------------------------------------------------------------------------

export type EventStoreErrorCode =
  | "persistence_format"
  | "rotation_config"
  | "locked"
  | "corrupt"
  | "closed"
  | "event_decoding"
  | "tail_decoding";

/** Base for persistence-layer failures. `name` is the concrete class name. */
export class EventStoreError extends Error {
  readonly code: EventStoreErrorCode;
  constructor(code: EventStoreErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = new.target.name;
    this.code = code;
  }
}

/** `Data.EventSource.SQLite.PersistenceException` analogue. */
export class PersistenceFormatError extends EventStoreError {
  constructor(message: string, options?: ErrorOptions) {
    super("persistence_format", message, options);
  }
}

/** `IncompatibleDatabase dbFile version`: user_version != 3 (no migration). */
export class IncompatibleDatabaseError extends PersistenceFormatError {
  readonly dbPath: string;
  readonly version: number;
  readonly expected: number;
  constructor(dbPath: string, version: number, expected: number) {
    super(
      `Incompatible persistence format in "${dbPath}": database version ${version}, expected ${expected}. No automatic migration is available.`,
    );
    this.dbPath = dbPath;
    this.version = version;
    this.expected = expected;
  }
}

/** `LegacyStateFile state`: a pre-SQLite `persistenceDir/state` file exists. */
export class LegacyStateFileError extends PersistenceFormatError {
  readonly stateFile: string;
  constructor(stateFile: string) {
    super(
      `Incompatible legacy state file "${stateFile}". No automatic migration is available.`,
    );
    this.stateFile = stateFile;
  }
}

/** Invalid rotateAfter (must be a positive integer, like mkRotationConfig). */
export class RotationConfigError extends EventStoreError {
  readonly rotateAfter: number | bigint;
  constructor(rotateAfter: number | bigint) {
    super(
      "rotation_config",
      `persistence-rotate-after must be a positive integer, got ${rotateAfter.toString()}`,
    );
    this.rotateAfter = rotateAfter;
  }
}

/** Second writer refused because a live pid holds `hydra.db.lock`. */
export class EventStoreLockedError extends EventStoreError {
  readonly lockPath: string;
  readonly holderPid: number;
  constructor(lockPath: string, holderPid: number) {
    super(
      "locked",
      `Event store is locked by writer pid ${holderPid} (lock file "${lockPath}")`,
    );
    this.lockPath = lockPath;
    this.holderPid = holderPid;
  }
}

/** A persisted event cannot be decoded (CBOR failure, id mismatch, SQLite error). */
export class EventDecodingError extends EventStoreError {
  readonly eventId: bigint;
  readonly decodeError: string;
  readonly source: "cbor" | "sqlite";
  constructor(
    eventId: bigint,
    decodeError: string,
    source: "cbor" | "sqlite",
    options?: ErrorOptions,
  ) {
    super(
      "event_decoding",
      `Event ${eventId.toString()} cannot be decoded (${source}): ${decodeError}`,
      options,
    );
    this.eventId = eventId;
    this.decodeError = decodeError;
    this.source = source;
  }
}

/**
 * Corrupt/truncated event LOG TAIL: treated as last valid state, reported as a
 * named error value on ReplayResult.tailError (thrown only in strict replay).
 */
export class EventTailDecodingError extends EventStoreError {
  readonly eventId: bigint;
  readonly decodeError: string;
  readonly source: "cbor" | "sqlite";
  readonly validEventCount: number;
  readonly totalRows: number;
  constructor(
    eventId: bigint,
    decodeError: string,
    source: "cbor" | "sqlite",
    validEventCount: number,
    totalRows: number,
    options?: ErrorOptions,
  ) {
    super(
      "tail_decoding",
      `Corrupt event log tail at event ${eventId.toString()} (${source}, ${validEventCount}/${totalRows} rows valid): ${decodeError}`,
      options,
    );
    this.eventId = eventId;
    this.decodeError = decodeError;
    this.source = source;
    this.validEventCount = validEventCount;
    this.totalRows = totalRows;
  }
}

/** Unrecoverable database corruption (bad header, unreadable recovery copy). */
export class EventStoreCorruptError extends EventStoreError {
  readonly dbPath: string;
  constructor(dbPath: string, message: string, options?: ErrorOptions) {
    super("corrupt", `${dbPath}: ${message}`, options);
    this.dbPath = dbPath;
  }
}

// ---------------------------------------------------------------------------
// Shared types
// ---------------------------------------------------------------------------

export type EventStoreLogger = (line: string) => void;

const defaultLogger: EventStoreLogger = (line) => {
  process.stderr.write(`${line}\n`);
};

export const SCHEMA_VERSION = 3;

/** Default initial chain state (`initNodeState` needs a ChainStateAt). */
export const GENESIS_CHAIN_STATE: ChainStateAt = {
  spendableUTxO: [],
  recordedAt: null,
};

function defaultNow(): UtcTime {
  return utcTimeFromPosixMillis(BigInt(Date.now()));
}

export interface ReplayResult {
  readonly events: readonly StateEventValue[];
  readonly nodeState: NodeState;
  readonly chainStateHistory: ChainStateHistory;
  readonly lastEventId: bigint;
  readonly eventCount: number;
  readonly tailError: EventTailDecodingError | null;
}

export interface ReplayOptions {
  /** Throw EventTailDecodingError instead of returning it on tailError. */
  readonly strict?: boolean;
}

export interface EventStore {
  readonly persistenceDir: string;
  readonly dbPath: string;
  readonly lockPath: string;
  readonly rotateAfter: number | null;
  readonly lastEventId: bigint;
  /** Append one event. Returns false when a stale/duplicate event id is skipped. */
  append(event: StateEventValue): boolean;
  /** Append a batch (one transaction). Returns the number of rows inserted. */
  appendMany(events: readonly StateEventValue[]): number;
  replay(options?: ReplayOptions): ReplayResult;
  /** Rotate: archive current db to old-state/hydra-<logId>.db, replace by checkpoint. */
  rotate(logId: bigint, checkpoint: StateEventValue): void;
  close(): void;
}

export interface SqliteEventStoreOptions {
  readonly persistenceDir: string;
  readonly initialChainState?: ChainStateAt;
  readonly logger?: EventStoreLogger;
  readonly lock?: boolean;
}

export interface OpenEventStoreOptions extends SqliteEventStoreOptions {
  /** rotation interval (positive); omit/null disables rotation. */
  readonly rotateAfter?: number | bigint | null;
  readonly now?: () => UtcTime;
}

export interface RotatedEventStoreConfig {
  readonly rotateAfter: number | bigint;
  readonly initialChainState?: ChainStateAt;
  readonly now?: () => UtcTime;
  readonly logger?: EventStoreLogger;
}

// ---------------------------------------------------------------------------
// Lock file (single-writer)
// ---------------------------------------------------------------------------

interface LockHandle {
  readonly lockPath: string;
  release(): void;
}

function pidIsAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    // EPERM means the process exists but belongs to another user.
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

function readLockHolderPid(lockPath: string): number | null {
  try {
    const parsed: unknown = JSON.parse(readFileSync(lockPath, "utf8"));
    if (parsed !== null && typeof parsed === "object" && "pid" in parsed) {
      const pid = (parsed as { pid?: unknown }).pid;
      if (typeof pid === "number" && Number.isFinite(pid)) return pid;
    }
  } catch {
    // unreadable lock file is treated as stale
  }
  return null;
}

function acquireWriterLock(dbPath: string, logger: EventStoreLogger): LockHandle {
  const lockPath = `${dbPath}.lock`;
  const token = randomUUID();
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const fd = openSync(lockPath, "wx", 0o600);
      try {
        writeSync(fd, JSON.stringify({ pid: process.pid, startedAt: Date.now(), token }));
      } finally {
        closeSync(fd);
      }
      let released = false;
      return {
        lockPath,
        release(): void {
          if (released) return;
          released = true;
          try {
            const parsed: unknown = JSON.parse(readFileSync(lockPath, "utf8"));
            const held =
              parsed !== null && typeof parsed === "object"
                ? (parsed as { token?: unknown }).token
                : undefined;
            if (held === token) unlinkSync(lockPath);
          } catch {
            // already gone or unreadable; lock is ours, best effort remove
            try {
              unlinkSync(lockPath);
            } catch {
              // ignore
            }
          }
        },
      };
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
      const holderPid = readLockHolderPid(lockPath);
      if (holderPid !== null && pidIsAlive(holderPid)) {
        logger(
          `event=event_store_lock_refused lock=${lockPath} holder=${holderPid} ok=false`,
        );
        throw new EventStoreLockedError(lockPath, holderPid);
      }
      // stale lock from a dead process: reclaim and retry once
      logger(`event=event_store_lock_reclaim lock=${lockPath} stale=${holderPid ?? "unknown"} ok=true`);
      try {
        unlinkSync(lockPath);
      } catch {
        // lost race; next open will see EEXIST and decide again
      }
    }
  }
  const holderPid = readLockHolderPid(lockPath);
  throw new EventStoreLockedError(lockPath, holderPid ?? process.pid);
}

// ---------------------------------------------------------------------------
// SQLite helpers
// ---------------------------------------------------------------------------

const NEXT_VERSION = SCHEMA_VERSION;

function isCorruptionError(err: unknown): boolean {
  const message = err instanceof Error ? err.message : String(err);
  return /malformed|corrupt|not a database|SQLITE_CORRUPT|SQLITE_NOTADB/i.test(
    message,
  );
}

function describeError(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

function safeCloseDb(db: Database | null): void {
  if (db === null) return;
  try {
    db.close();
  } catch {
    // malformed WAL/db may fail on close; connection is discarded
  }
}

function configurePragmas(db: Database): void {
  db.exec("PRAGMA journal_mode=WAL");
  db.exec("PRAGMA busy_timeout=5000");
  db.exec("PRAGMA synchronous=NORMAL");
  db.exec("PRAGMA cache_size=-65536");
  db.exec("PRAGMA temp_store=MEMORY");
}

function readSchemaVersion(db: Database): number {
  const row = db.query("PRAGMA user_version").get() as
    | { user_version?: number | bigint }
    | null;
  return Number(row?.user_version ?? 0);
}

function initSchema(db: Database, dbPath: string): void {
  const version = readSchemaVersion(db);
  if (version === 0) {
    const tables = db
      .query("SELECT name FROM sqlite_master WHERE type = 'table'")
      .all() as Array<{ name: string }>;
    if (tables.length > 0) {
      throw new IncompatibleDatabaseError(dbPath, 0, NEXT_VERSION);
    }
    configurePragmas(db);
    db.exec("BEGIN IMMEDIATE");
    try {
      db.exec(
        "CREATE TABLE IF NOT EXISTS events (event_id INTEGER NOT NULL PRIMARY KEY, event_data BLOB NOT NULL)",
      );
      db.exec(`PRAGMA user_version = ${NEXT_VERSION}`);
      db.exec("COMMIT");
    } catch (err) {
      try {
        db.exec("ROLLBACK");
      } catch {
        // ignore rollback failure
      }
      throw err;
    }
    return;
  }
  if (version === NEXT_VERSION) {
    configurePragmas(db);
    return;
  }
  throw new IncompatibleDatabaseError(dbPath, version, NEXT_VERSION);
}

interface DbHeader {
  readonly pageSize: number;
  readonly reserved: number;
  readonly pageCount: number;
  readonly userVersion: number;
}

function readDbHeader(dbPath: string): DbHeader {
  const bytes = readFileSync(dbPath);
  if (bytes.length < 100) {
    throw new EventStoreCorruptError(
      dbPath,
      `file too short for a SQLite header (${bytes.length} bytes)`,
    );
  }
  const magic = bytes.subarray(0, 16).toString("latin1");
  if (magic !== "SQLite format 3\u0000") {
    throw new EventStoreCorruptError(dbPath, "bad SQLite header magic");
  }
  const pageSizeRaw = bytes.readUInt16BE(16);
  const pageSize = pageSizeRaw === 1 ? 65536 : pageSizeRaw;
  if (pageSize < 512 || pageSize > 65536 || (pageSize & (pageSize - 1)) !== 0) {
    throw new EventStoreCorruptError(dbPath, `invalid page size ${pageSize}`);
  }
  const reserved = bytes[20] ?? 0;
  const pageCount = bytes.readUInt32BE(28);
  const userVersion = bytes.readUInt32BE(60);
  return { pageSize, reserved, pageCount, userVersion };
}

interface RawRow {
  readonly eventId: bigint;
  readonly data: Uint8Array | null;
}

function selectRows(db: Database): RawRow[] {
  const rows = db
    .query(
      "SELECT CAST(event_id AS TEXT) AS event_id_text, event_data FROM events ORDER BY event_id ASC",
    )
    .all() as Array<{ event_id_text: string; event_data: Uint8Array | null }>;
  return rows.map((row) => ({
    eventId: BigInt(row.event_id_text),
    data: row.event_data ?? null,
  }));
}

interface VarintResult {
  readonly value: bigint;
  readonly next: number;
}

function uint16BE(bytes: Uint8Array, offset: number): number {
  return ((bytes[offset] ?? 0) << 8) | (bytes[offset + 1] ?? 0);
}

function uint32BE(bytes: Uint8Array, offset: number): number {
  return (
    (((bytes[offset] ?? 0) << 24) |
      ((bytes[offset + 1] ?? 0) << 16) |
      ((bytes[offset + 2] ?? 0) << 8) |
      (bytes[offset + 3] ?? 0)) >>>
    0
  );
}

/** SQLite varint (big-endian, 7 bits/byte, final byte of a 9-byte varint is 8 bits). */
function readVarintAt(bytes: Uint8Array, start: number): VarintResult | null {
  let value = 0n;
  let pos = start;
  for (let i = 0; i < 8; i += 1) {
    if (pos >= bytes.length) return null;
    const b = bytes[pos]!;
    pos += 1;
    value = (value << 7n) | BigInt(b & 0x7f);
    if (b < 0x80) return { value, next: pos };
  }
  if (pos >= bytes.length) return null;
  const b = bytes[pos]!;
  pos += 1;
  return { value: (value << 8n) | BigInt(b), next: pos };
}

/**
 * Read a table-leaf cell record: local payload plus any overflow page chain.
 * Overflow page layout: 4-byte big-endian next page, then up to usableSize-4
 * bytes of payload continuation.
 */
function readCellPayload(
  bytes: Uint8Array,
  recStart: number,
  localLen: number,
  payloadLen: number,
  usableSize: number,
  pageSize: number,
): Uint8Array | null {
  if (recStart + localLen > bytes.length) return null;
  const out = new Uint8Array(payloadLen);
  const first = Math.min(localLen, payloadLen);
  out.set(bytes.subarray(recStart, recStart + first), 0);
  let filled = first;
  if (filled < payloadLen) {
    const ptrPos = recStart + localLen;
    if (ptrPos + 4 > bytes.length) return null;
    let overflowPage = uint32BE(bytes, ptrPos);
    let guard = 0;
    while (filled < payloadLen) {
      guard += 1;
      if (guard > 1024 || overflowPage === 0) return null;
      const pgStart = (overflowPage - 1) * pageSize;
      if (pgStart + 4 > bytes.length) return null;
      const nextPage = uint32BE(bytes, pgStart);
      const chunk = Math.min(usableSize - 4, payloadLen - filled);
      if (pgStart + 4 + chunk > bytes.length) return null;
      out.set(bytes.subarray(pgStart + 4, pgStart + 4 + chunk), filled);
      filled += chunk;
      overflowPage = nextPage;
    }
  }
  return out;
}

/**
 * Raw SQLite b-tree leaf scan (page 1 is sqlite_master; interior/overflow
 * pages are skipped by page-type byte). Used only when the padded-copy query
 * still sees a malformed page: contiguous tail pages are missing and SQLite's
 * b-tree root pointers reject them, while intact leaf pages remain parseable.
 * Each leaf cell carries the INTEGER PRIMARY KEY rowid (= event_id) and the
 * NOT NULL BLOB event_data record column.
 */
function scanLeafTableRows(bytes: Uint8Array, header: DbHeader): RawRow[] {
  const { pageSize, reserved } = header;
  const usableSize = pageSize - reserved;
  const minLocal = Math.max(8, Math.floor(((usableSize - 12) * 32) / 255) - 23);
  const maxLocal = usableSize - 35;
  const rows: RawRow[] = [];
  const pageSlots = Math.ceil(bytes.length / pageSize);
  for (let pageIndex = 2; pageIndex <= pageSlots; pageIndex += 1) {
    const pageStart = (pageIndex - 1) * pageSize;
    if (pageStart + 8 > bytes.length) break;
    if (bytes[pageStart] !== 0x0d) continue; // leaf table b-tree page
    const numCells = uint16BE(bytes, pageStart + 3);
    const ptrArrayStart = pageStart + 8;
    for (let c = 0; c < numCells; c += 1) {
      const ptrPos = ptrArrayStart + 2 * c;
      if (ptrPos + 2 > bytes.length) break;
      const cellOff = uint16BE(bytes, ptrPos);
      const cellStart = pageStart + cellOff;
      if (cellStart < pageStart + 8 || cellStart >= bytes.length) continue;
      const payloadVar = readVarintAt(bytes, cellStart);
      if (payloadVar === null) continue;
      const rowidVar = readVarintAt(bytes, payloadVar.next);
      if (rowidVar === null) continue;
      const payloadLen = Number(payloadVar.value);
      if (!Number.isSafeInteger(payloadLen) || payloadLen <= 0) continue;
      const localLen =
        payloadLen <= maxLocal
          ? payloadLen
          : minLocal + ((payloadLen - minLocal) % (usableSize - 4));
      const payload = readCellPayload(
        bytes,
        rowidVar.next,
        localLen,
        payloadLen,
        usableSize,
        pageSize,
      );
      if (payload === null) continue;
      const hdrSizeVar = readVarintAt(payload, 0);
      if (hdrSizeVar === null) continue;
      const headerSize = Number(hdrSizeVar.value);
      if (headerSize < 1 || headerSize >= payloadLen) continue;
      // INTEGER PRIMARY KEY alias rowid is stored as a NULL serial type (0).
      const firstSerial = readVarintAt(payload, hdrSizeVar.next);
      if (firstSerial === null || firstSerial.value !== 0n) continue;
      rows.push({
        eventId: rowidVar.value,
        data: payload.slice(headerSize),
      });
    }
  }
  rows.sort((a, b) => (a.eventId < b.eventId ? -1 : a.eventId > b.eventId ? 1 : 0));
  return rows;
}

/** Marker row for a recovered prefix: forces the named corrupted-tail path. */
function tailSentinel(rows: readonly RawRow[]): RawRow {
  const last = rows.length > 0 ? rows[rows.length - 1]!.eventId : 0n;
  return { eventId: last + 1n, data: new Uint8Array(0) };
}

let recoverSeq = 0;

/**
 * Recover valid rows from a truncated/corrupt SQLite file. First try a temp
 * copy zero-padded to the declared page count so SQLite can read intact pages;
 * if the b-tree root still rejects a partial page, fall back to a raw leaf-page
 * scan. Either way the caller receives a tail sentinel row so the lost tail is
 * reported as EventTailDecodingError (last valid state) rather than silently.
 */
function readRowsFromCorruptDatabase(dbPath: string): RawRow[] {
  const bytes = readFileSync(dbPath);
  const header = readDbHeader(dbPath);
  const expected = header.pageSize * header.pageCount;
  const targetSize = Math.max(bytes.length, expected);
  const padded = Buffer.alloc(targetSize, 0);
  Buffer.from(bytes).copy(padded);

  const unique = `${process.pid}-${Date.now()}-${(recoverSeq += 1)}`;
  const tmpPath = `${dbPath}.recover-${unique}.db`;
  const walSrc = `${dbPath}-wal`;
  const shmSrc = `${dbPath}-shm`;
  const hasWal = existsSync(walSrc);
  const cleanup = (): void => {
    for (const p of [tmpPath, `${tmpPath}-wal`, `${tmpPath}-shm`]) {
      try {
        unlinkSync(p);
      } catch {
        // ignore
      }
    }
  };

  try {
    const attempt = (withWal: boolean): RawRow[] => {
      writeFileSync(tmpPath, padded);
      for (const side of [`${tmpPath}-wal`, `${tmpPath}-shm`]) {
        try {
          unlinkSync(side);
        } catch {
          // ignore
        }
      }
      if (withWal && hasWal) {
        writeFileSync(`${tmpPath}-wal`, readFileSync(walSrc));
        if (existsSync(shmSrc)) {
          writeFileSync(`${tmpPath}-shm`, readFileSync(shmSrc));
        }
      }
      const tmpDb = new Database(tmpPath);
      try {
        return selectRows(tmpDb);
      } finally {
        safeCloseDb(tmpDb);
      }
    };
    let paddedError: unknown = null;
    try {
      const rows = attempt(hasWal);
      return [...rows, tailSentinel(rows)];
    } catch (err) {
      if (!isCorruptionError(err)) throw err;
      paddedError = err;
    }
    if (hasWal) {
      try {
        const rows = attempt(false);
        return [...rows, tailSentinel(rows)];
      } catch (retryErr) {
        if (!isCorruptionError(retryErr)) throw retryErr;
        paddedError = retryErr;
      }
    }
    // Raw leaf scan over the intact prefix pages.
    const scanned = scanLeafTableRows(bytes, header);
    if (scanned.length > 0) {
      return [...scanned, tailSentinel(scanned)];
    }
    throw new EventStoreCorruptError(
      dbPath,
      `recovery unreadable: ${describeError(paddedError)}`,
      { cause: paddedError },
    );
  } finally {
    cleanup();
  }
}

function decodeValidPrefix(
  rows: readonly RawRow[],
  source: "cbor" | "sqlite",
  logger: EventStoreLogger,
): { events: StateEventValue[]; tailError: EventTailDecodingError | null } {
  const events: StateEventValue[] = [];
  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i]!;
    const data = row.data;
    const bytesLength = data === null ? 0 : data.length;
    try {
      if (data === null) throw new Error("event_data is NULL");
      if (data.length === 0) throw new Error("event_data is empty");
      const event = decodeStateEventBytes(data);
      if (event.eventId !== row.eventId) {
        throw new Error(
          `event_id mismatch: row ${row.eventId.toString()} payload ${event.eventId.toString()}`,
        );
      }
      events.push(event);
    } catch (cause) {
      const decodeError = describeError(cause);
      // Any valid row AFTER the first undecodable one means mid-log corruption
      // (strict EventDecodingException analogue). Otherwise this is the tail.
      let laterValid = false;
      for (let j = i + 1; j < rows.length; j += 1) {
        const later = rows[j]!;
        if (later.data === null || later.data.length === 0) continue;
        try {
          const decoded = decodeStateEventBytes(later.data);
          if (decoded.eventId === later.eventId) {
            laterValid = true;
            break;
          }
        } catch {
          // still invalid
        }
      }
      if (laterValid) {
        throw new EventDecodingError(row.eventId, decodeError, source, {
          cause,
        });
      }
      const tailError = new EventTailDecodingError(
        row.eventId,
        decodeError,
        source,
        events.length,
        rows.length,
        { cause },
      );
      logger(
        `event=event_store_replay_tail_corrupt id=${row.eventId.toString()} valid=${events.length} total=${rows.length} bytes=${bytesLength} source=${source} ok=false`,
      );
      return { events, tailError };
    }
  }
  return { events, tailError: null };
}

function fileIsRegular(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

interface OpenDbState {
  readonly db: Database | null;
  readonly corrupt: boolean;
}

function openDbState(dbPath: string): OpenDbState {
  let db: Database | null = null;
  try {
    db = new Database(dbPath);
    initSchema(db, dbPath);
    return { db, corrupt: false };
  } catch (err) {
    if (err instanceof EventStoreError) {
      safeCloseDb(db);
      throw err;
    }
    if (!isCorruptionError(err)) {
      safeCloseDb(db);
      throw err;
    }
    // Truncated/corrupt database: read user_version straight from the header.
    const header = readDbHeader(dbPath);
    if (header.userVersion !== NEXT_VERSION) {
      safeCloseDb(db);
      throw new IncompatibleDatabaseError(dbPath, header.userVersion, NEXT_VERSION);
    }
    safeCloseDb(db);
    return { db: null, corrupt: true };
  }
}

// ---------------------------------------------------------------------------
// Backend rotation archive
// ---------------------------------------------------------------------------

function backupDatabase(db: Database, dbPath: string, logId: bigint): string {
  const backupDir = join(dirname(dbPath), "old-state");
  mkdirSync(backupDir, { recursive: true });
  const backupPath = join(
    backupDir,
    `${basename(dbPath, extname(dbPath))}-${logId.toString()}${extname(dbPath)}`,
  );
  if (existsSync(backupPath)) unlinkSync(backupPath);
  db.run("VACUUM INTO ?", [backupPath]);
  return backupPath;
}

function validateRotateAfter(rotateAfter: number | bigint): number {
  const n = typeof rotateAfter === "bigint" ? Number(rotateAfter) : rotateAfter;
  if (!Number.isInteger(n) || n <= 0) throw new RotationConfigError(rotateAfter);
  return n;
}

// ---------------------------------------------------------------------------
// Raw SQLite event store (EventStore.hs SQLite + rotate primitive)
// ---------------------------------------------------------------------------

export class SqliteEventStore implements EventStore {
  readonly persistenceDir: string;
  readonly dbPath: string;
  readonly lockPath: string;
  readonly rotateAfter: number | null = null;
  readonly initialChainState: ChainStateAt;
  private readonly logger: EventStoreLogger;
  private readonly lockHandle: LockHandle | null;
  private db: Database | null;
  private dbCorrupt: boolean;
  private lastSeen: bigint;
  private closed = false;

  private constructor(args: {
    persistenceDir: string;
    dbPath: string;
    lockPath: string;
    lockHandle: LockHandle | null;
    db: Database | null;
    dbCorrupt: boolean;
    lastSeen: bigint;
    initialChainState: ChainStateAt;
    logger: EventStoreLogger;
  }) {
    this.persistenceDir = args.persistenceDir;
    this.dbPath = args.dbPath;
    this.lockPath = args.lockPath;
    this.lockHandle = args.lockHandle;
    this.db = args.db;
    this.dbCorrupt = args.dbCorrupt;
    this.lastSeen = args.lastSeen;
    this.initialChainState = args.initialChainState;
    this.logger = args.logger;
  }

  static open(options: SqliteEventStoreOptions): SqliteEventStore {
    const persistenceDir = options.persistenceDir;
    const logger = options.logger ?? defaultLogger;
    const initialChainState = options.initialChainState ?? GENESIS_CHAIN_STATE;
    const dbPath = join(persistenceDir, "hydra.db");
    const stateFile = join(persistenceDir, "state");

    let lockHandle: LockHandle | null = null;
    try {
      if (fileIsRegular(stateFile)) {
        throw new LegacyStateFileError(stateFile);
      }
      mkdirSync(persistenceDir, { recursive: true });
      const useLock = options.lock !== false;
      if (useLock) lockHandle = acquireWriterLock(dbPath, logger);

      const opened = openDbState(dbPath);
      const dbCorrupt = opened.corrupt;
      let lastSeen = -1n; // fresh store: first valid event id is 0 (hydra-node boundary)
      if (opened.db !== null && !dbCorrupt) {
        try {
          const row = opened.db
            .query(
              "SELECT CAST(event_id AS TEXT) AS event_id_text FROM events ORDER BY event_id DESC LIMIT 1",
            )
            .get() as { event_id_text?: string } | null;
          if (row?.event_id_text !== undefined) lastSeen = BigInt(row.event_id_text);
          // Reconcile with the valid decoded prefix: a corrupt tail row must not
          // advance lastSeen past the last decodable event.
          const rows = selectRows(opened.db);
          const decoded = decodeValidPrefix(rows, "cbor", logger);
          if (decoded.tailError !== null) {
            lastSeen = decoded.events.length > 0 ? decoded.events[decoded.events.length - 1]!.eventId : -1n;
          }
        } catch (err) {
          if (err instanceof EventDecodingError) {
            // Mid-log corruption: open succeeds (replay throws strict), keep raw MAX for comparison.
          } else if (isCorruptionError(err)) {
            logger(`event=event_store_corrupt_db db=${dbPath} source=open_last_id ok=false`);
          } else {
            throw err;
          }
        }
      }
      const store = new SqliteEventStore({
        persistenceDir,
        dbPath,
        lockPath: lockHandle?.lockPath ?? `${dbPath}.lock`,
        lockHandle,
        db: dbCorrupt ? null : opened.db,
        dbCorrupt,
        lastSeen,
        initialChainState,
        logger,
      });
      logger(
        `event=event_store_open db=${dbPath} rotate_after=none corrupt=${dbCorrupt} ok=true`,
      );
      return store;
    } catch (err) {
      lockHandle?.release();
      throw err;
    }
  }

  get lastEventId(): bigint {
    return this.lastSeen < 0n ? 0n : this.lastSeen;
  }

  private assertOpen(op: string): void {
    if (this.closed) {
      throw new EventStoreError(
        "closed",
        `event store ${this.dbPath} is closed (${op})`,
      );
    }
  }

  private assertWritable(op: string): Database {
    this.assertOpen(op);
    if (this.dbCorrupt || this.db === null) {
      throw new EventStoreCorruptError(
        this.dbPath,
        `store is corrupt/truncated; replay still reads the last valid state, but ${op} is refused`,
      );
    }
    return this.db;
  }

  append(event: StateEventValue): boolean {
    const db = this.assertWritable("append");
    const eventId = event.eventId;
    if (eventId <= this.lastSeen) {
      return false;
    }
    const bytes = encodeStateEvent(event);
    // Remove any corrupt/unused tail rows beyond the last valid event so the
    // next event continues a clean decodable log after crash recovery.
    db.run("DELETE FROM events WHERE event_id > ?", [this.lastSeen]);
    db.run(
      "INSERT INTO events (event_id, event_data) VALUES (?, ?)",
      [eventId, bytes],
    );
    this.lastSeen = eventId;
    this.logger(
      `event=event_store_append id=${eventId.toString()} bytes=${bytes.length} count=${this.countRows(db)} ok=true`,
    );
    return true;
  }

  appendMany(events: readonly StateEventValue[]): number {
    if (events.length === 0) return 0;
    const db = this.assertWritable("appendMany");
    const encoded = events.map((event) => ({
      id: event.eventId,
      bytes: encodeStateEvent(event),
    }));
    db.exec("BEGIN IMMEDIATE");
    try {
      db.run("DELETE FROM events WHERE event_id > ?", [this.lastSeen]);
      for (const item of encoded) {
        db.run(
          "INSERT INTO events (event_id, event_data) VALUES (?, ?)",
          [item.id, item.bytes],
        );
      }
      db.exec("COMMIT");
    } catch (err) {
      try {
        db.exec("ROLLBACK");
      } catch {
        // ignore rollback failure
      }
      throw err;
    }
    const last = events[events.length - 1]!;
    this.lastSeen = last.eventId;
    this.logger(
      `event=event_store_append_many count=${events.length} first_id=${events[0]!.eventId.toString()} last_id=${last.eventId.toString()} ok=true`,
    );
    return events.length;
  }

  private countRows(db: Database): number {
    const row = db.query("SELECT COUNT(*) AS c FROM events").get() as
      | { c: number | bigint }
      | null;
    return Number(row?.c ?? 0);
  }

  private readRows(): { rows: RawRow[]; source: "cbor" | "sqlite" } {
    this.assertOpen("replay");
    if (this.db !== null && !this.dbCorrupt) {
      try {
        return { rows: selectRows(this.db), source: "cbor" };
      } catch (err) {
        if (!isCorruptionError(err)) throw err;
        this.dbCorrupt = true;
        safeCloseDb(this.db);
        this.db = null;
        this.logger(`event=event_store_corrupt_db db=${this.dbPath} source=replay ok=false`);
      }
    }
    return {
      rows: readRowsFromCorruptDatabase(this.dbPath),
      source: "sqlite",
    };
  }

  replay(options: ReplayOptions = {}): ReplayResult {
    const { rows, source } = this.readRows();
    const { events, tailError } = decodeValidPrefix(rows, source, this.logger);
    if (tailError !== null && options.strict === true) {
      throw tailError;
    }
    let nodeState = initNodeState(this.initialChainState);
    let history = initHistory(this.initialChainState);
    for (const event of events) {
      nodeState = aggregateNodeState(nodeState, event.stateChanged);
      history = aggregateChainStateHistory(history, event.stateChanged);
    }
    const lastEventId =
      events.length > 0 ? events[events.length - 1]!.eventId : 0n;
    if (tailError !== null) {
      this.lastSeen = events.length > 0 ? events[events.length - 1]!.eventId : -1n;
    }
    this.logger(
      `event=event_store_replay events=${events.length} last_id=${lastEventId.toString()} tail_corrupt=${tailError !== null} source=${source} ok=true`,
    );
    return {
      events,
      nodeState,
      chainStateHistory: history,
      lastEventId,
      eventCount: events.length,
      tailError,
    };
  }

  rotate(logId: bigint, checkpoint: StateEventValue): void {
    const db = this.assertWritable("rotate");
    const backupPath = backupDatabase(db, this.dbPath, logId);
    const bytes = encodeStateEvent(checkpoint);
    db.exec("BEGIN IMMEDIATE");
    try {
      db.run("DELETE FROM events");
      db.run(
        "INSERT INTO events (event_id, event_data) VALUES (?, ?)",
        [checkpoint.eventId, bytes],
      );
      db.exec("COMMIT");
    } catch (err) {
      try {
        db.exec("ROLLBACK");
      } catch {
        // ignore rollback failure
      }
      throw err;
    }
    this.lastSeen = checkpoint.eventId;
    this.logger(
      `event=event_store_rotate log_id=${logId.toString()} archived=${backupPath} count=${this.countRows(db)} ok=true`,
    );
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    safeCloseDb(this.db);
    this.db = null;
    this.lockHandle?.release();
    this.logger(`event=event_store_close db=${this.dbPath} ok=true`);
  }
}

export function openSqliteEventStore(
  options: SqliteEventStoreOptions,
): SqliteEventStore {
  return SqliteEventStore.open(options);
}

// ---------------------------------------------------------------------------
// Rotated wrapper (Data.EventSource.Rotation.newRotatedEventStore)
// ---------------------------------------------------------------------------

/**
 * `newRotatedEventStore config s0 aggregator checkpointer eventStore`:
 * replay existing events to derive count/aggregate/lastId; rotate on startup
 * if count > rotateAfter; after each put bump the count and rotate when
 * count > rotateAfter (strict > like upstream), writing a Checkpoint event
 * with the same event id as the last persisted event and resetting count to 1
 * (the checkpoint row itself). `rotate()` is a no-op like upstream.
 */
export class RotatedEventStore implements EventStore {
  private readonly inner: SqliteEventStore;
  private readonly rotateAfterValue: number;
  private readonly now: () => UtcTime;
  private readonly logger: EventStoreLogger;
  private aggregateState: NodeState;
  private eventCount: number;
  private lastId: bigint;
  private closed = false;

  constructor(config: RotatedEventStoreConfig, store: SqliteEventStore) {
    this.inner = store;
    this.rotateAfterValue = validateRotateAfter(config.rotateAfter);
    this.now = config.now ?? defaultNow;
    this.logger = config.logger ?? defaultLogger;

    const replayed = store.replay();
    this.aggregateState = replayed.nodeState;
    this.eventCount = replayed.eventCount;
    this.lastId = replayed.lastEventId;

    // rotation check on startup (whenM shouldRotate in Rotation.hs)
    if (this.eventCount > this.rotateAfterValue) {
      this.rotateEventLog(this.lastId);
    }
  }

  get persistenceDir(): string {
    return this.inner.persistenceDir;
  }
  get dbPath(): string {
    return this.inner.dbPath;
  }
  get lockPath(): string {
    return this.inner.lockPath;
  }
  get rotateAfter(): number | null {
    return this.rotateAfterValue;
  }
  get lastEventId(): bigint {
    return this.lastId;
  }
  get numberOfEvents(): number {
    return this.eventCount;
  }

  private rotateEventLog(lastEventId: bigint): void {
    const checkpoint = mkCheckpoint(this.aggregateState, lastEventId, this.now());
    this.inner.rotate(lastEventId, checkpoint);
    this.eventCount = 1;
    this.lastId = checkpoint.eventId;
  }

  append(event: StateEventValue): boolean {
    if (this.closed) {
      throw new EventStoreError("closed", `event store ${this.dbPath} is closed`);
    }
    const accepted = this.inner.append(event);
    if (!accepted) return false;
    this.aggregateState = aggregateNodeState(this.aggregateState, event.stateChanged);
    this.eventCount += 1;
    this.lastId = event.eventId;
    if (this.eventCount > this.rotateAfterValue) {
      this.rotateEventLog(event.eventId);
    }
    return true;
  }

  appendMany(events: readonly StateEventValue[]): number {
    if (this.closed) {
      throw new EventStoreError("closed", `event store ${this.dbPath} is closed`);
    }
    if (events.length === 0) return 0;
    const inserted = this.inner.appendMany(events);
    for (const event of events) {
      this.aggregateState = aggregateNodeState(this.aggregateState, event.stateChanged);
      this.eventCount += 1;
    }
    this.lastId = events[events.length - 1]!.eventId;
    if (this.eventCount > this.rotateAfterValue) {
      this.rotateEventLog(this.lastId);
    }
    return inserted;
  }

  replay(options?: ReplayOptions): ReplayResult {
    return this.inner.replay(options);
  }

  /** `newRotatedEventStore` overrides rotate to a no-op ("don't rotate on-demand"). */
  rotate(_logId: bigint, _checkpoint: StateEventValue): void {
    // no-op by design (upstream Rotation.hs)
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.inner.close();
  }
}

export function newRotatedEventStore(
  config: RotatedEventStoreConfig,
  store: SqliteEventStore,
): RotatedEventStore {
  return new RotatedEventStore(config, store);
}

export function openEventStore(options: OpenEventStoreOptions): EventStore {
  const raw = SqliteEventStore.open({
    persistenceDir: options.persistenceDir,
    initialChainState: options.initialChainState,
    logger: options.logger,
    lock: options.lock,
  });
  if (options.rotateAfter === undefined || options.rotateAfter === null) {
    return raw;
  }
  try {
    return new RotatedEventStore(
      {
        rotateAfter: options.rotateAfter,
        initialChainState: options.initialChainState,
        now: options.now,
        logger: options.logger,
      },
      raw,
    );
  } catch (err) {
    raw.close();
    throw err;
  }
}

export function withEventStore<T>(
  options: OpenEventStoreOptions,
  action: (store: EventStore) => T,
): T {
  const store = openEventStore(options);
  try {
    return action(store);
  } finally {
    store.close();
  }
}

/** Test/parity helper: canonical NodeState bytes for exact replay comparison. */
export function nodeStateBytes(state: NodeState): Uint8Array {
  return encodeNodeState(state);
}
