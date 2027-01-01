/**
 * Slice 27 gate — SQLite event store (hydra.db) + rotation/replay.
 *
 * Acceptance coverage:
 *   1. `bun test tests/eventStore.test.ts` exits 0: replay of N StateEvents
 *      reproduces the in-session NodeState mutation exactly; rotation leaves a
 *      compact store that replays identically (archive kept in old-state/,
 *      current log starts from a Checkpoint at the last event id).
 *   2. Corrupt/truncated tail (bad CBOR payload, or a truncated SQLite file
 *      recovered by zero-padding a temp copy) yields the last valid state plus
 *      named EventTailDecodingError; mid-log corruption raises named
 *      EventDecodingError; strict replay throws the tail error.
 *   3. Two writers refused with a pid lock (EventStoreLockedError); stale lock
 *      from a dead pid is reclaimed; legacy persistenceDir/state file rejected.
 *
 * Oracle: cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0); research URLs 404 on the trailing backtick, so semantics
 * come from the pinned local checkout libs/event-sourcing/src/Data/EventSource*
 * and Hydra/Node.hs hydrate (documented in MEMORY.md).
 */
import { afterAll, expect, describe, test } from "bun:test";
import { Database } from "bun:sqlite";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  statSync,
  truncateSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import {
  Address,
  Credential,
  ConwayTxOut,
  Hash32,
  TxOutRef,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import { deriveParty, generateSigningKey } from "../src/crypto/hydraKeys";
import {
  HeadId,
  multiSignature,
  type HeadParameters,
} from "../src/wire/headTypes";
import { snapshot } from "../src/wire/snapshot";
import {
  aggregateChainStateHistory,
  initHistory,
  type ChainStateHistory,
} from "../src/headLogic/chainHistory";
import {
  aggregateNodeState,
  chainPointToJson,
  chainStateAtToJson,
  encodeNodeState,
  initNodeState,
  type NodeState,
} from "../src/headLogic/state";
import {
  encodeStateEvent,
  mkCheckpoint,
  type StateEventValue,
} from "../src/headLogic/stateEvent";
import {
  chainPoint,
  chainSlot,
  chainState,
  HeadSeed,
  utcTimeFromPosixMillis,
  type ChainStateAt,
  type StateChanged,
  type UtcTime,
} from "../src/headLogic/types";
import {
  EventDecodingError,
  EventStoreLockedError,
  EventTailDecodingError,
  IncompatibleDatabaseError,
  LegacyStateFileError,
  RotationConfigError,
  SqliteEventStore,
  nodeStateBytes,
  openEventStore,
  openSqliteEventStore,
  type EventStoreLogger,
  type ReplayResult,
} from "../src/storage/eventStore";

// ---------------------------------------------------------------------------
// temp dirs + log capture
// ---------------------------------------------------------------------------

let tempSeq = 0;
const tempDirs: string[] = [];

function makeTempDir(label: string): string {
  const dir = join(
    tmpdir(),
    `hydra-ts-27-${label}-${process.pid}-${(tempSeq += 1)}`,
  );
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  tempDirs.push(dir);
  return dir;
}

afterAll(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function captureLogs(): { readonly lines: string[]; readonly logger: EventStoreLogger } {
  const lines: string[] = [];
  return { lines, logger: (line: string) => lines.push(line) };
}

// ---------------------------------------------------------------------------
// fixtures (no CRS needed: signatures are opaque 64-byte values in state replay)
// ---------------------------------------------------------------------------

const alice = deriveParty(generateSigningKey("alice-27-store"));
const bob = deriveParty(generateSigningKey("bob-27-store"));

const HEAD_ID = HeadId.fromHex("33".repeat(32));
const HEAD_SEED = HeadSeed.fromHex("44".repeat(32));
const PARAMS: HeadParameters = {
  contestationPeriod: 100n,
  depositPeriod: 3_600_000_000_000_000n,
  parties: [alice, bob],
};
const GENESIS: ChainStateAt = { spendableUTxO: [], recordedAt: null };
const T0 = utcTimeFromPosixMillis(10_000_000n);

const ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x33)));
const depositRef = new TxOutRef({
  id: new Hash32(new Uint8Array(32).fill(0x77)),
  index: 0,
});
const depositOut = new ConwayTxOut({
  address: ADDR,
  value: Value.lovelaces(1_100_000n),
});
const depositEntry = new UTxO({
  utxoRef: depositRef,
  resolved: depositOut as unknown as UTxO["resolved"],
});

function pointAt(slot: bigint, byte = 0x10) {
  return chainPoint(chainSlot(slot), new Uint8Array(32).fill(byte));
}

/**
 * N=14 reducer StateChanged values exercising head lifecycle, snapshot
 * state, deposits, ticks, close/contest and sync transitions. Each event is a
 * real persisted StateEvent shape (eventId + stateChanged + time).
 */
function fixtureStateChanges(): readonly StateChanged[] {
  const snap1 = snapshot({
    headId: HEAD_ID,
    version: 0n,
    number: 1n,
    confirmed: [],
    utxo: [],
    utxoToCommit: null,
    depositTxId: null,
    utxoToDecommit: null,
  });
  const sig = new Uint8Array(64).fill(0x55);
  return [
    { kind: "TickObserved", chainPoint: pointAt(0n), chainTime: T0 },
    {
      kind: "HeadOpened",
      parameters: PARAMS,
      chainState: chainState(0),
      headId: HEAD_ID,
      headSeed: HEAD_SEED,
      parties: PARAMS.parties,
    },
    {
      kind: "SnapshotTransactionsRequested",
      snapshotNumber: 1n,
      transactionIds: [new Uint8Array(32).fill(0xaa)],
    },
    { kind: "SnapshotRequestDecided", snapshotNumber: 1n },
    {
      kind: "SnapshotRequested",
      requestedSnapshot: snap1,
      newLocalTxs: [],
      newCurrentDepositTxId: null,
    },
    { kind: "PartySignedSnapshot", snapshotNumber: 1n, party: alice, signature: sig },
    {
      kind: "SnapshotConfirmed",
      headId: HEAD_ID,
      snapshot: snap1,
      signatures: multiSignature([sig]),
    },
    {
      kind: "DepositRecorded",
      chainState: chainState(3),
      headId: HEAD_ID,
      depositTxId: new Uint8Array(32).fill(0x2a),
      deposited: [depositEntry],
      created: utcTimeFromPosixMillis(10_000_000n),
      deadline: utcTimeFromPosixMillis(11_000_000n),
    },
    { kind: "TickObserved", chainPoint: pointAt(5n, 0x12), chainTime: T0 },
    {
      kind: "HeadClosed",
      headId: HEAD_ID,
      snapshotNumber: 1n,
      chainState: chainState(6),
      contestationDeadline: utcTimeFromPosixMillis(20_000_000n),
    },
    {
      kind: "HeadContested",
      headId: HEAD_ID,
      chainState: chainState(8),
      contestationDeadline: utcTimeFromPosixMillis(30_000_000n),
      snapshotNumber: 1n,
    },
    { kind: "TickObserved", chainPoint: pointAt(9n, 0x13), chainTime: T0 },
    { kind: "NodeUnsynced", chainSlot: 9n, chainTime: T0, drift: 5n },
    { kind: "NodeSynced", chainSlot: 9n, chainTime: T0, drift: 0n },
  ];
}

function stateEvents(
  changes: readonly StateChanged[],
  firstId = 1n,
): readonly StateEventValue[] {
  return changes.map((stateChanged, i) => ({
    eventId: firstId + BigInt(i),
    stateChanged,
    time: utcTimeFromPosixMillis(10_000_000n + BigInt(i + 1) * 1000n),
  }));
}

const FIXTURE_EVENTS = stateEvents(fixtureStateChanges());

interface InSession {
  readonly nodeState: NodeState;
  readonly history: ChainStateHistory;
  readonly states: readonly NodeState[];
}

function foldInSession(
  events: readonly StateEventValue[],
  initial: ChainStateAt = GENESIS,
): InSession {
  let nodeState = initNodeState(initial);
  let history = initHistory(initial);
  const states: NodeState[] = [nodeState];
  for (const event of events) {
    nodeState = aggregateNodeState(nodeState, event.stateChanged);
    history = aggregateChainStateHistory(history, event.stateChanged);
    states.push(nodeState);
  }
  return { nodeState, history, states };
}

function historyJson(history: ChainStateHistory): string {
  return JSON.stringify({
    history: history.history.map(chainStateAtToJson),
    lastKnown: chainPointToJson(history.lastKnown),
    defaultChainState: chainStateAtToJson(history.defaultChainState),
  });
}

function rowCount(dbPath: string): number {
  const db = new Database(dbPath);
  try {
    const row = db.query("SELECT COUNT(*) AS c FROM events").get() as { c: number };
    return Number(row.c);
  } finally {
    db.close();
  }
}

// ---------------------------------------------------------------------------
// schema, legacy state file, lock
// ---------------------------------------------------------------------------

describe("eventStore schema + single-writer lock", () => {
  test("fresh store creates hydra.db schema v3 and replays the empty NodeState", () => {
    const dir = makeTempDir("schema");
    const cap = captureLogs();
    const store = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: cap.logger,
    });
    expect(store.dbPath).toBe(join(dir, "hydra.db"));
    expect(existsSync(store.dbPath)).toBe(true);
    expect(store.lastEventId).toBe(0n);

    const replayed = store.replay();
    expect(replayed.events.length).toBe(0);
    expect(replayed.eventCount).toBe(0);
    expect(replayed.lastEventId).toBe(0n);
    expect(replayed.tailError).toBeNull();
    expect(nodeStateBytes(replayed.nodeState)).toEqual(
      nodeStateBytes(initNodeState(GENESIS)),
    );
    expect(historyJson(replayed.chainStateHistory)).toBe(
      historyJson(initHistory(GENESIS)),
    );
    store.close();
    expect(existsSync(`${store.dbPath}.lock`)).toBe(false);
    expect(cap.lines.some((l) => l.startsWith("event=event_store_open"))).toBe(true);
    expect(cap.lines.some((l) => l.startsWith("event=event_store_close"))).toBe(true);

    const raw = new Database(store.dbPath);
    try {
      const version = raw.query("PRAGMA user_version").get() as {
        user_version: number;
      };
      expect(version.user_version).toBe(3);
      const cols = raw.query("PRAGMA table_info(events)").all() as Array<{
        name: string;
      }>;
      expect(cols.map((c) => c.name)).toEqual(["event_id", "event_data"]);
      const mode = raw.query("PRAGMA journal_mode").get() as {
        journal_mode: string;
      };
      expect(mode.journal_mode).toBe("wal");
    } finally {
      raw.close();
    }
  });

  test("fresh store accepts eventId 0 as the first persisted event (hydra-node boundary)", () => {
    const dir = makeTempDir("first-zero");
    const cap = captureLogs();
    const store = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: cap.logger,
    });
    const first = stateEvents(fixtureStateChanges(), 0n)[0]!;
    expect(store.append(first)).toBe(true);
    expect(store.lastEventId).toBe(0n);
    const replayed = store.replay();
    expect(replayed.events.length).toBe(1);
    expect(replayed.events[0]!.eventId).toBe(0n);
    expect(replayed.lastEventId).toBe(0n);
    expect(replayed.tailError).toBeNull();
    expect(store.append(first)).toBe(false);
    store.close();
  });

  test("legacy persistenceDir/state snapshot file is rejected (no dual-write)", () => {
    const dir = makeTempDir("legacy");
    const stateFile = join(dir, "state");
    writeFileSync(stateFile, '{"legacy":true}');
    let error: unknown = null;
    try {
      openSqliteEventStore({ persistenceDir: dir, initialChainState: GENESIS });
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(LegacyStateFileError);
    if (error instanceof LegacyStateFileError) {
      expect(error.name).toBe("LegacyStateFileError");
      expect(error.code).toBe("persistence_format");
      expect(error.stateFile).toBe(stateFile);
    }
    expect(existsSync(join(dir, "hydra.db"))).toBe(false);
    expect(existsSync(join(dir, "hydra.db.lock"))).toBe(false);
  });

  test("incompatible database version is rejected with a named error", () => {
    const dir = makeTempDir("incompatible");
    const dbPath = join(dir, "hydra.db");
    const raw = new Database(dbPath);
    raw.exec("CREATE TABLE events (event_id INTEGER NOT NULL PRIMARY KEY, event_data BLOB NOT NULL)");
    raw.exec("PRAGMA user_version = 2");
    raw.close();
    let error: unknown = null;
    try {
      openSqliteEventStore({ persistenceDir: dir, initialChainState: GENESIS });
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(IncompatibleDatabaseError);
    if (error instanceof IncompatibleDatabaseError) {
      expect(error.name).toBe("IncompatibleDatabaseError");
      expect(error.code).toBe("persistence_format");
      expect(error.version).toBe(2);
      expect(error.expected).toBe(3);
    }
    expect(existsSync(join(dir, "hydra.db.lock"))).toBe(false);
  });

  test("unversioned database with existing tables is incompatible", () => {
    const dir = makeTempDir("incompatible-zero");
    const dbPath = join(dir, "hydra.db");
    const raw = new Database(dbPath);
    raw.exec("CREATE TABLE legacy (x INTEGER)");
    raw.close();
    expect(() =>
      openSqliteEventStore({ persistenceDir: dir, initialChainState: GENESIS }),
    ).toThrow(IncompatibleDatabaseError);
  });

  test("two writers on the same persistence-dir are refused with a lock", () => {
    const dir = makeTempDir("lock");
    const cap = captureLogs();
    const first = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: cap.logger,
    });
    expect(existsSync(first.lockPath)).toBe(true);

    let error: unknown = null;
    try {
      openSqliteEventStore({
        persistenceDir: dir,
        initialChainState: GENESIS,
        logger: cap.logger,
      });
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(EventStoreLockedError);
    if (error instanceof EventStoreLockedError) {
      expect(error.name).toBe("EventStoreLockedError");
      expect(error.code).toBe("locked");
      expect(error.holderPid).toBe(process.pid);
      expect(error.lockPath).toBe(`${join(dir, "hydra.db")}.lock`);
    }
    expect(cap.lines.some((l) => l.startsWith("event=event_store_lock_refused"))).toBe(
      true,
    );

    first.close();
    expect(existsSync(first.lockPath)).toBe(false);
    const second = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: cap.logger,
    });
    second.close();
  });

  test("stale lock from a dead pid is reclaimed", () => {
    const dir = makeTempDir("stale-lock");
    const lockPath = join(dir, "hydra.db.lock");
    // 999_999_999 is far above Linux pid_max; process.kill -> ESRCH.
    writeFileSync(lockPath, JSON.stringify({ pid: 999_999_999, startedAt: 0 }));
    const cap = captureLogs();
    const store = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: cap.logger,
    });
    expect(cap.lines.some((l) => l.startsWith("event=event_store_lock_reclaim"))).toBe(
      true,
    );
    store.close();
    expect(existsSync(lockPath)).toBe(false);
  });

  test("rotation interval must be positive", () => {
    const dir = makeTempDir("rotate-config");
    expect(() =>
      openEventStore({
        persistenceDir: dir,
        initialChainState: GENESIS,
        rotateAfter: 0,
      }),
    ).toThrow(RotationConfigError);
    expect(existsSync(join(dir, "hydra.db.lock"))).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// replay equals in-session state mutation
// ---------------------------------------------------------------------------

describe("eventStore replay", () => {
  test("replay of N state events reproduces the in-session NodeState exactly", () => {
    expect(FIXTURE_EVENTS.length).toBeGreaterThanOrEqual(10);
    const session = foldInSession(FIXTURE_EVENTS);
    // prove the fixture actually mutated state and accumulated distinct states
    const distinctStates = new Set(session.states.map((s) => Buffer.from(nodeStateBytes(s)).toString("hex")));
    expect(distinctStates.size).toBeGreaterThan(5);
    expect(nodeStateBytes(session.nodeState)).not.toEqual(
      nodeStateBytes(session.states[0]!),
    );

    const dir = makeTempDir("replay");
    const cap = captureLogs();
    const store = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: cap.logger,
    });
    for (const event of FIXTURE_EVENTS) {
      expect(store.append(event)).toBe(true);
    }
    // duplicate / stale event id is skipped (upstream putEvent last-seen guard)
    expect(store.append(FIXTURE_EVENTS[FIXTURE_EVENTS.length - 1]!)).toBe(false);
    expect(store.lastEventId).toBe(FIXTURE_EVENTS[FIXTURE_EVENTS.length - 1]!.eventId);
    expect(cap.lines.filter((l) => l.startsWith("event=event_store_append ")).length).toBe(
      FIXTURE_EVENTS.length,
    );
    store.close();

    const reopened = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: cap.logger,
    });
    const replayed = reopened.replay();
    expect(replayed.events.length).toBe(FIXTURE_EVENTS.length);
    expect(replayed.eventCount).toBe(FIXTURE_EVENTS.length);
    expect(replayed.lastEventId).toBe(
      FIXTURE_EVENTS[FIXTURE_EVENTS.length - 1]!.eventId,
    );
    expect(replayed.tailError).toBeNull();
    expect(replayed.events.map((e) => e.eventId)).toEqual(
      FIXTURE_EVENTS.map((e) => e.eventId),
    );
    expect(replayed.events.map((e) => e.stateChanged.kind)).toEqual(
      FIXTURE_EVENTS.map((e) => e.stateChanged.kind),
    );
    // Exact NodeState match via canonical CBOR bytes (decoded TxOuts carry cborRefs).
    expect(nodeStateBytes(replayed.nodeState)).toEqual(nodeStateBytes(session.nodeState));
    expect(historyJson(replayed.chainStateHistory)).toBe(historyJson(session.history));
    expect(cap.lines.some((l) => l.startsWith("event=event_store_replay "))).toBe(true);
    reopened.close();
  });

  test("appendMany persists a batch atomically and replays each prefix state", () => {
    const changes = fixtureStateChanges().slice(0, 5);
    const events = stateEvents(changes);
    const session = foldInSession(events);
    const dir = makeTempDir("append-many");
    const store = openSqliteEventStore({ persistenceDir: dir, initialChainState: GENESIS });
    const inserted = store.appendMany(events);
    expect(inserted).toBe(events.length);
    const replayed = store.replay();
    expect(replayed.events.length).toBe(events.length);
    expect(nodeStateBytes(replayed.nodeState)).toEqual(nodeStateBytes(session.nodeState));
    store.close();

    // reopen and verify per-prefix mutation matches the in-session sequence
    const reopened = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
    });
    for (let n = 1; n <= events.length; n += 1) {
      const prefix = foldInSession(events.slice(0, n));
      const all = reopened.replay();
      // fold only the first n replayed events
      let node = initNodeState(GENESIS);
      for (const ev of all.events.slice(0, n)) {
        node = aggregateNodeState(node, ev.stateChanged);
      }
      expect(nodeStateBytes(node)).toEqual(nodeStateBytes(prefix.nodeState));
    }
    reopened.close();
  });
});

// ---------------------------------------------------------------------------
// rotation
// ---------------------------------------------------------------------------

describe("eventStore rotation", () => {
  const FIXED_NOW = utcTimeFromPosixMillis(50_000_000n);

  test("rotate-after archives and leaves a compact store replaying identically", () => {
    const events = FIXTURE_EVENTS.slice(0, 8);
    const session = foldInSession(events);
    const dir = makeTempDir("rotate");
    const cap = captureLogs();
    const store = openEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      rotateAfter: 3,
      now: () => FIXED_NOW,
      logger: cap.logger,
    });
    expect(store.rotateAfter).toBe(3);

    for (const event of events) store.append(event);

    // strict `>` semantics: 3 rows did not rotate; the 4th did -> checkpoint id 4
    const archive4 = join(dir, "old-state", "hydra-4.db");
    const archive7 = join(dir, "old-state", "hydra-7.db");
    expect(existsSync(archive4)).toBe(true);
    expect(existsSync(archive7)).toBe(true);
    expect(rowCount(archive4)).toBe(4); // events 1..4 archived
    // after 8 Events: first rotation at 4 (count reset 1), second at 7
    // current log = Checkpoint(id 7) + Event(id 8) = 2 rows (compact vs 8)
    expect(rowCount(join(dir, "hydra.db"))).toBe(2);
    expect(existsSync(join(dir, "state"))).toBe(false);
    expect(
      cap.lines.filter((l) => l.startsWith("event=event_store_rotate ")).map(
        (l) => l.match(/log_id=([0-9]+)/)?.[1],
      ),
    ).toEqual(["4", "7"]);

    const replayed = store.replay();
    expect(replayed.events.length).toBe(2);
    expect(replayed.events[0]!.eventId).toBe(7n);
    expect(replayed.events[0]!.stateChanged.kind).toBe("Checkpoint");
    expect(replayed.events[1]!.eventId).toBe(8n);
    expect(replayed.tailError).toBeNull();
    expect(nodeStateBytes(replayed.nodeState)).toEqual(nodeStateBytes(session.nodeState));

    // checkpoint embeds the state as of event 7 (the last event persisted)
    const seven = foldInSession(events.slice(0, 7));
    const checkpointEvent = replayed.events[0]!;
    if (checkpointEvent.stateChanged.kind === "Checkpoint") {
      expect(nodeStateBytes(checkpointEvent.stateChanged.state)).toEqual(
        nodeStateBytes(seven.nodeState),
      );
      expect(checkpointEvent.eventId).toBe(events[6]!.eventId);
    }
    store.close();

    // restart: startup check sees 2 rows <= rotateAfter 3 => no new rotation
    const reopened = openEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      rotateAfter: 3,
      now: () => FIXED_NOW,
    });
    const reopenedReplay = reopened.replay();
    expect(reopenedReplay.events.length).toBe(2);
    expect(nodeStateBytes(reopenedReplay.nodeState)).toEqual(
      nodeStateBytes(session.nodeState),
    );
    reopened.close();
    expect(existsSync(join(dir, "hydra-4.db"))).toBe(false); // archive lives in old-state/
  });

  test("rotateAfter=1 rotates on the 2nd event, not the 1st (strict >)", () => {
    const events = FIXTURE_EVENTS.slice(0, 3);
    const session = foldInSession(events);
    const dir = makeTempDir("rotate-one");
    const cap = captureLogs();
    const store = openEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      rotateAfter: 1,
      now: () => FIXED_NOW,
      logger: cap.logger,
    });
    store.append(events[0]!);
    expect(rowCount(join(dir, "hydra.db"))).toBe(1);
    expect(existsSync(join(dir, "old-state", "hydra-1.db"))).toBe(false);

    store.append(events[1]!);
    expect(rowCount(join(dir, "hydra.db"))).toBe(1);
    expect(existsSync(join(dir, "old-state", "hydra-2.db"))).toBe(true);

    store.append(events[2]!);
    expect(rowCount(join(dir, "hydra.db"))).toBe(1);
    expect(existsSync(join(dir, "old-state", "hydra-3.db"))).toBe(true);
    expect(
      cap.lines.filter((l) => l.startsWith("event=event_store_rotate ")).map(
        (l) => l.match(/log_id=([0-9]+)/)?.[1],
      ),
    ).toEqual(["2", "3"]);

    const replayed = store.replay();
    expect(replayed.events.length).toBe(1);
    expect(replayed.events[0]!.stateChanged.kind).toBe("Checkpoint");
    expect(nodeStateBytes(replayed.nodeState)).toEqual(nodeStateBytes(session.nodeState));
    store.close();
  });

  test("startup rotation check rotates an oversized existing log", () => {
    const events = FIXTURE_EVENTS.slice(0, 5);
    const session = foldInSession(events);
    const dir = makeTempDir("startup-rotate");
    const raw = openSqliteEventStore({ persistenceDir: dir, initialChainState: GENESIS });
    for (const event of events) raw.append(event);
    raw.close();

    const cap = captureLogs();
    const rotated = openEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      rotateAfter: 3,
      now: () => FIXED_NOW,
      logger: cap.logger,
    });
    expect(existsSync(join(dir, "old-state", "hydra-5.db"))).toBe(true);
    expect(rowCount(join(dir, "hydra.db"))).toBe(1);
    expect(
      cap.lines.some((l) => l.startsWith("event=event_store_rotate ") && l.includes("log_id=5")),
    ).toBe(true);
    const replayed = rotated.replay();
    expect(replayed.events.length).toBe(1);
    expect(replayed.events[0]!.stateChanged.kind).toBe("Checkpoint");
    expect(nodeStateBytes(replayed.nodeState)).toEqual(nodeStateBytes(session.nodeState));
    rotated.close();
  });

  test("manual rotate archives old log and replays to the same state", () => {
    const events = FIXTURE_EVENTS.slice(0, 3);
    const session = foldInSession(events);
    const dir = makeTempDir("manual-rotate");
    const cap = captureLogs();
    const raw = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: cap.logger,
    });
    for (const event of events) raw.append(event);
    const before = raw.replay();
    expect(raw.replay().events.length).toBe(3);
    const checkpoint = mkCheckpoint(before.nodeState, before.lastEventId, FIXED_NOW);
    raw.rotate(before.lastEventId, checkpoint);

    const archive = join(dir, "old-state", "hydra-3.db");
    expect(existsSync(archive)).toBe(true);
    expect(rowCount(archive)).toBe(3);
    expect(rowCount(join(dir, "hydra.db"))).toBe(1);
    const after = raw.replay();
    expect(after.events.length).toBe(1);
    expect(after.events[0]!.stateChanged.kind).toBe("Checkpoint");
    expect(nodeStateBytes(after.nodeState)).toEqual(nodeStateBytes(session.nodeState));
    raw.close();
  });
});

// ---------------------------------------------------------------------------
// corrupt / truncated tail + mid-log corruption
// ---------------------------------------------------------------------------

describe("eventStore corruption paths", () => {
  test("truncated CBOR tail yields last valid state + named EventTailDecodingError", () => {
    const valid = FIXTURE_EVENTS.slice(0, 3);
    const session = foldInSession(valid);
    const nextEvent = FIXTURE_EVENTS[3]!;
    const dir = makeTempDir("corrupt-tail");
    const cap = captureLogs();
    const store = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: cap.logger,
    });
    for (const event of valid) store.append(event);
    store.close();

    // append a truncated final row directly through SQLite (crash partial write)
    const full = encodeStateEvent(nextEvent);
    const truncated = full.subarray(0, full.length - 9);
    const raw = new Database(join(dir, "hydra.db"));
    raw.run("INSERT INTO events (event_id, event_data) VALUES (?, ?)", [
      nextEvent.eventId,
      truncated,
    ]);
    raw.close();

    const reopened = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: cap.logger,
    });
    const replayed = reopened.replay();
    expect(replayed.events.length).toBe(3);
    expect(replayed.lastEventId).toBe(valid[2]!.eventId);
    expect(nodeStateBytes(replayed.nodeState)).toEqual(nodeStateBytes(session.nodeState));
    expect(replayed.tailError).toBeInstanceOf(EventTailDecodingError);
    if (replayed.tailError !== null) {
      expect(replayed.tailError.name).toBe("EventTailDecodingError");
      expect(replayed.tailError.code).toBe("tail_decoding");
      expect(replayed.tailError.eventId).toBe(nextEvent.eventId);
      expect(replayed.tailError.validEventCount).toBe(3);
      expect(replayed.tailError.totalRows).toBe(4);
      expect(replayed.tailError.source).toBe("cbor");
    }
    expect(
      cap.lines.some((l) => l.startsWith("event=event_store_replay_tail_corrupt ")),
    ).toBe(true);
    expect(() => reopened.replay({ strict: true })).toThrow(EventTailDecodingError);
    reopened.close();
  });

  test("after truncated tail, reopen reconciles lastEventId and append resumes a clean log", () => {
    const valid = FIXTURE_EVENTS.slice(0, 3);
    const nextEvent = FIXTURE_EVENTS[3]!;
    const dir = makeTempDir("corrupt-tail-recover");
    const cap = captureLogs();
    const store = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: cap.logger,
    });
    for (const event of valid) store.append(event);
    store.close();

    const full = encodeStateEvent(nextEvent);
    const truncated = full.subarray(0, full.length - 9);
    const raw = new Database(join(dir, "hydra.db"));
    raw.run("INSERT INTO events (event_id, event_data) VALUES (?, ?)", [
      nextEvent.eventId,
      truncated,
    ]);
    raw.close();

    const reopened = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: cap.logger,
    });
    expect(reopened.lastEventId).toBe(valid[2]!.eventId);
    const damaged = reopened.replay();
    expect(damaged.tailError).toBeInstanceOf(EventTailDecodingError);
    expect(damaged.lastEventId).toBe(valid[2]!.eventId);
    expect(reopened.lastEventId).toBe(valid[2]!.eventId);

    expect(reopened.append(nextEvent)).toBe(true);
    const recovered = reopened.replay();
    expect(recovered.tailError).toBeNull();
    expect(recovered.events.length).toBe(4);
    expect(recovered.lastEventId).toBe(nextEvent.eventId);
    expect(reopened.lastEventId).toBe(nextEvent.eventId);
    reopened.close();
  });

  test("mid-log corruption with a valid row after it raises named EventDecodingError", () => {
    const valid = FIXTURE_EVENTS.slice(0, 3);
    const dir = makeTempDir("mid-corrupt");
    const cap = captureLogs();
    const store = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: cap.logger,
    });
    for (const event of valid) store.append(event);
    store.close();

    const raw = new Database(join(dir, "hydra.db"));
    const corrupt = encodeStateEvent(valid[1]!).subarray(0, 4);
    raw.run("UPDATE events SET event_data = ? WHERE event_id = ?", [
      corrupt,
      valid[1]!.eventId,
    ]);
    raw.close();

    const reopened = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: cap.logger,
    });
    let error: unknown = null;
    try {
      reopened.replay();
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(EventDecodingError);
    if (error instanceof EventDecodingError) {
      expect(error.name).toBe("EventDecodingError");
      expect(error.code).toBe("event_decoding");
      expect(error.eventId).toBe(valid[1]!.eventId);
      expect(error.source).toBe("cbor");
    }
    reopened.close();
  });

  test("truncated SQLite file recovers the last valid prefix + named tail error", () => {
    const dir = makeTempDir("truncated-db");
    const cap = captureLogs();
    const total = 400;
    const tickEvents = Array.from({ length: total }, (_, i) => ({
      eventId: BigInt(i + 1),
      stateChanged: {
        kind: "TickObserved" as const,
        chainPoint: pointAt(BigInt(i), 0x14),
        chainTime: T0,
      },
      time: utcTimeFromPosixMillis(10_000_000n + BigInt(i) * 1000n),
    }));
    const store = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: cap.logger,
    });
    for (const event of tickEvents) store.append(event);
    store.close();

    // flush the WAL so the db file is self-contained, then truncate its tail
    const dbPath = join(dir, "hydra.db");
    const raw = new Database(dbPath);
    raw.exec("PRAGMA wal_checkpoint(TRUNCATE)");
    raw.close();
    for (const side of ["-wal", "-shm"]) {
      // wal_checkpoint(TRUNCATE) truncates the WAL; leftover files are tiny
      if (existsSync(`${dbPath}${side}`)) rmSync(`${dbPath}${side}`, { force: true });
    }
    const size = statSync(dbPath).size;
    expect(size).toBeGreaterThan(8192);
    truncateSync(dbPath, size - 5000);

    const reopenCap = captureLogs();
    const reopened = openSqliteEventStore({
      persistenceDir: dir,
      initialChainState: GENESIS,
      logger: reopenCap.logger,
    });
    const replayed = reopened.replay();
    expect(replayed.events.length).toBeGreaterThan(0);
    expect(replayed.events.length).toBeLessThan(total);
    expect(replayed.tailError).toBeInstanceOf(EventTailDecodingError);
    if (replayed.tailError !== null) {
      expect(replayed.tailError.name).toBe("EventTailDecodingError");
      expect(replayed.tailError.source).toBe("sqlite");
    }
    // the returned state equals replaying exactly the reported valid prefix
    const prefix = foldInSession(replayed.events);
    expect(nodeStateBytes(replayed.nodeState)).toEqual(nodeStateBytes(prefix.nodeState));
    expect(replayed.lastEventId).toBe(
      replayed.events[replayed.events.length - 1]!.eventId,
    );
    expect(
      reopenCap.lines.some((l) => l.startsWith("event=event_store_open") && l.includes("corrupt=true")),
    ).toBe(true);
    expect(
      reopenCap.lines.some((l) => l.startsWith("event=event_store_replay_tail_corrupt ")),
    ).toBe(true);
    expect(() => reopened.replay({ strict: true })).toThrow(EventTailDecodingError);
    reopened.close();
  });
});
