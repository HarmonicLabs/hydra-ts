/**
 * Slice 31 — etcd v3 KV client acceptance suite.
 *
 * What this file proves (against the real local etcd 3.6.6 subprocess from
 * slice 30, over its HTTP / v3 JSON gateway):
 *  1. pure key/rules parity: prefix range ends `msg` -> `msh` and `alive` ->
 *     `alivf`, `msg-<host>` / `alive-<host>` / `version` keys, persisted
 *     last-known-revision file (missing = 0, malformed = fatal), reconnect
 *     backoff policy.
 *  2. range/put roundtrips: prefix range returns only the prefix keys, values
 *     decode, header revision advances, put returns the header revision.
 *  3. CAS put on mod_revision (Hydra.Network.Etcd `putMessage`): create at
 *     baseline 0, conditional success, stale compare failure returns the
 *     observed mod_revision and does not write a second time (deadline-retry
 *     dedupe), compare failure without a key is fatal (`cas_missing_key`).
 *  4. watch from revision: NDJSON events, persisted revision updated per
 *     response header, second watcher starts at persisted+1 and receives only
 *     fresh events.
 *  5. compaction fallback: watch started below compact_revision is canceled
 *     with `compact_revision`, persists compact_revision-1, resumes at
 *     compact_revision and reads a fresh (post-compaction) revision.
 *  6. lease roundtrips: grant, put with lease, keep-alive renews TTL and the
 *     key survives past the original TTL, stopping keep-alive lets it expire,
 *     revoke drops keys immediately, keep-alive on a lost lease returns ttl 0.
 *  7. watch survives a restart of the etcd child: the stream breaks, reconnect
 *     attempts are scheduled per policy, the endpoint resolver picks up the new
 *     random gateway port, the watch resumes from last-known revision and
 *     delivers new puts without replaying old ones.
 *
 * Oracle: cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0) Hydra/Network/Etcd.hs (slice research fetch 2/2 200) and
 * etcd v3.6 gRPC gateway docs (also 200). Runtime event lines asserted below
 * are the client log; the gate recipe has no log/expect step.
 */
import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  EtcdProcess,
  peerPortToClientPort,
  type EtcdNetworkConfig,
} from "../src/network/etcdProcess";
import {
  DEFAULT_WATCH_RECONNECT,
  ETCD_ALIVE_PREFIX,
  ETCD_ALIVE_RANGE,
  ETCD_MSG_PREFIX,
  ETCD_MSG_RANGE,
  ETCD_VERSION_KEY,
  EtcdKvClient,
  EtcdKvError,
  EtcdLeaseNotFoundError,
  InvalidLastKnownRevisionError,
  aliveKey,
  msgKey,
  prefixEnd,
  prefixRange,
  putLastKnownRevision,
  readLastKnownRevision,
  reconnectDelay,
  type EtcdWatchEvent,
  type WatchCompactionInfo,
  type WatchCreatedInfo,
  type WatchErrorInfo,
  type WatchReconnectInfo,
} from "../src/network/etcdKv";

const UTF8 = new TextDecoder();

function bytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

function text(raw: Uint8Array): string {
  return UTF8.decode(raw);
}

async function captureError(action: () => Promise<unknown>): Promise<unknown> {
  try {
    await action();
    return null;
  } catch (error) {
    return error;
  }
}

async function waitUntil(
  label: string,
  predicate: () => boolean | Promise<boolean>,
  timeoutMs = 15000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await predicate()) return;
    if (Date.now() >= deadline) {
      throw new Error(`waitUntil(${label}) timed out after ${timeoutMs}ms`);
    }
    await Bun.sleep(10);
  }
}

async function waitForValue<T>(
  label: string,
  probe: () => T | null | undefined | Promise<T | null | undefined>,
  timeoutMs = 15000,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await probe();
    if (value !== null && value !== undefined) return value;
    if (Date.now() >= deadline) {
      throw new Error(`waitForValue(${label}) timed out after ${timeoutMs}ms`);
    }
    await Bun.sleep(10);
  }
}

// ---------------------------------------------------------------------------
// Local etcd fixture (one embedded node from slice 30)
// ---------------------------------------------------------------------------

function tryBind(port: number): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const server = createServer();
    server.once("error", () => resolve(false));
    server.listen({ port, host: "127.0.0.1", exclusive: true }, () => {
      server.close(() => resolve(true));
    });
  });
}

async function pickPortPair(
  exclude: readonly number[] = [],
): Promise<{ listen: number; client: number }> {
  for (let attempt = 0; attempt < 400; attempt++) {
    const listen = 30000 + Math.floor(Math.random() * 14000);
    const client = peerPortToClientPort(listen);
    if (client === listen) continue;
    if (exclude.includes(listen) || exclude.includes(client)) continue;
    if ((await tryBind(listen)) && (await tryBind(client))) {
      return { listen, client };
    }
  }
  throw new Error("no free (listen, client) port pair found");
}

interface Fixture {
  readonly root: string;
  readonly cfg: EtcdNetworkConfig;
  readonly proc: EtcdProcess;
  readonly client: EtcdKvClient;
  readonly processEvents: string[];
  readonly clientEvents: string[];
}

async function makeFixture(label: string): Promise<Fixture> {
  const root = mkdtempSync(join(tmpdir(), `hydra-ts-etcdKv-${label}-`));
  const pair = await pickPortPair();
  const host = { hostname: "127.0.0.1", port: pair.listen };
  const cfg: EtcdNetworkConfig = {
    persistenceDir: join(root, "state with spaces"),
    listen: host,
    advertise: host,
    peers: [],
    whichEtcd: "EmbeddedEtcd",
  };
  const processEvents: string[] = [];
  const clientEvents: string[] = [];
  const proc = new EtcdProcess(cfg, { log: (line) => processEvents.push(line) });
  // Dynamic path: the gateway HTTP port is random per child start, so the
  // resolver is re-read on every request/reconnect.
  const client = new EtcdKvClient(() => proc.httpUrl, {
    log: (line) => clientEvents.push(line),
    requestTimeoutMs: 3000,
  });
  return { root, cfg, proc, client, processEvents, clientEvents };
}

async function disposeFixture(fixture: Fixture): Promise<void> {
  await fixture.proc.stop().catch(() => undefined);
  rmSync(fixture.root, { recursive: true, force: true });
}

interface WatchRecorder {
  readonly events: EtcdWatchEvent[];
  readonly created: WatchCreatedInfo[];
  readonly compactions: WatchCompactionInfo[];
  readonly reconnects: WatchReconnectInfo[];
  readonly errors: WatchErrorInfo[];
}

function recorder(): WatchRecorder {
  return { events: [], created: [], compactions: [], reconnects: [], errors: [] };
}

function watchCallbacks(record: WatchRecorder): {
  onEvent: (event: EtcdWatchEvent) => void;
  onCreated: (info: WatchCreatedInfo) => void;
  onCompaction: (info: WatchCompactionInfo) => void;
  onReconnect: (info: WatchReconnectInfo) => void;
  onError: (info: WatchErrorInfo) => void;
} {
  return {
    onEvent: (event) => record.events.push(event),
    onCreated: (info) => record.created.push(info),
    onCompaction: (info) => record.compactions.push(info),
    onReconnect: (info) => record.reconnects.push(info),
    onError: (info) => record.errors.push(info),
  };
}

// ---------------------------------------------------------------------------
// 1. Pure key / prefix / revision / reconnect policy parity
// ---------------------------------------------------------------------------

describe("etcd key ranges and Hydra naming (Hydra.Network.Etcd)", () => {
  test("prefix range end: msg -> msh (0x6d 0x73 0x68), alive -> alivf", () => {
    expect(ETCD_MSG_PREFIX).toBe("msg");
    expect(ETCD_ALIVE_PREFIX).toBe("alive");
    expect(ETCD_VERSION_KEY).toBe("version");

    expect(Array.from(ETCD_MSG_RANGE.key)).toEqual([0x6d, 0x73, 0x67]);
    expect(Array.from(ETCD_MSG_RANGE.rangeEnd)).toEqual([0x6d, 0x73, 0x68]);
    expect(text(ETCD_MSG_RANGE.rangeEnd)).toBe("msh");

    expect(Array.from(ETCD_ALIVE_RANGE.key)).toEqual([0x61, 0x6c, 0x69, 0x76, 0x65]);
    expect(Array.from(ETCD_ALIVE_RANGE.rangeEnd)).toEqual([0x61, 0x6c, 0x69, 0x76, 0x66]);
    expect(text(ETCD_ALIVE_RANGE.rangeEnd)).toBe("alivf");

    // Hydra key constructors (`show advertise` = host:port).
    expect(msgKey("127.0.0.1:5001")).toBe("msg-127.0.0.1:5001");
    expect(aliveKey("127.0.0.1:5001")).toBe("alive-127.0.0.1:5001");

    // General prefix-end arithmetic: last byte + 1, truncate after it.
    expect(text(prefixEnd(bytes("msg")))).toBe("msh");
    expect(text(prefixEnd(bytes("alive")))).toBe("alivf");
    expect(text(prefixEnd(bytes("ab")))).toBe("ac");
    // trailing 0xff is dropped and the preceding byte incremented
    expect(Array.from(prefixEnd(Uint8Array.from([0x61, 0x62, 0xff])))).toEqual([0x61, 0x63]);
    // all-0xff prefix -> single zero byte (etcd "to the end" range_end)
    expect(Array.from(prefixEnd(Uint8Array.from([0xff, 0xff])))).toEqual([0]);

    const range = prefixRange("msg");
    expect(text(range.key)).toBe("msg");
    expect(text(range.rangeEnd)).toBe("msh");
  });

  test("last-known-revision file: missing = 0, atomic JSON write, malformed = fatal", async () => {
    const root = mkdtempSync(join(tmpdir(), "hydra-ts-etcdKv-revfile-"));
    try {
      const file = join(root, "state", "last-known-revision");
      // Missing file reads as 0 (fresh start; no last known revision).
      expect(readLastKnownRevision(file)).toBe(0n);

      putLastKnownRevision(file, 0n);
      expect(readLastKnownRevision(file)).toBe(0n);

      putLastKnownRevision(file, 42n);
      expect(readLastKnownRevision(file)).toBe(42n);
      // Overwrite atomically: no .tmp left behind.
      putLastKnownRevision(file, 43n);
      expect(readLastKnownRevision(file)).toBe(43n);
      expect(existsSync(`${file}.tmp`)).toBe(false);

      for (const bad of ["not json", "-5", "{}", "null", "1.5", ""]) {
        writeFileSync(file, bad);
        const err = await captureError(async () => readLastKnownRevision(file));
        expect(err).toBeInstanceOf(InvalidLastKnownRevisionError);
        const typed = err as InvalidLastKnownRevisionError;
        expect(typed.code).toBe("invalid_last_known_revision");
        expect(typed.message).toContain(`Delete ${file} to re-sync from the last compacted revision`);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("reconnect policy: exponential backoff capped, reset defaults", () => {
    expect(DEFAULT_WATCH_RECONNECT).toEqual({
      initialDelayMs: 100,
      maxDelayMs: 1000,
      multiplier: 2,
    });
    expect(reconnectDelay(1)).toBe(100);
    expect(reconnectDelay(2)).toBe(200);
    expect(reconnectDelay(3)).toBe(400);
    expect(reconnectDelay(4)).toBe(800);
    expect(reconnectDelay(5)).toBe(1000);
    expect(reconnectDelay(6)).toBe(1000);
    expect(reconnectDelay(50)).toBe(1000);

    const custom = { initialDelayMs: 50, maxDelayMs: 300, multiplier: 3 };
    expect(reconnectDelay(1, custom)).toBe(50);
    expect(reconnectDelay(2, custom)).toBe(150);
    expect(reconnectDelay(3, custom)).toBe(300);
    expect(reconnectDelay(4, custom)).toBe(300);
  });
});

// ---------------------------------------------------------------------------
// 2. Range / put roundtrips against real local etcd
// ---------------------------------------------------------------------------

describe("etcd gateway KV: range / put roundtrips", () => {
  test(
    "range prefix ends exclude boundary neighbours; put/range revisions advance",
    async () => {
      const fixture = await makeFixture("kv");
      const { client } = fixture;
      try {
        await fixture.proc.start();

        const revMsgRoot = (await client.put("msg", "root")).revision;
        const revMsgA = (await client.put("msg-hostA", "a1")).revision;
        const revMsgB = (await client.put("msg-hostB", "b1")).revision;
        await client.put("msg-zzz", "z1");
        await client.put("ms-short", "before-msg");
        await client.put("msh-out", "after-msh");
        await client.put("alive-hostA", "alive-a");
        await client.put("alive-hostB", "alive-b");
        await client.put("alivx-out", "after-alivf");
        await client.put("other", "o");
        expect(revMsgRoot).toBeLessThan(revMsgA);
        expect(revMsgA).toBeLessThan(revMsgB);

        const msgRange = await client.rangePrefix("msg");
        expect(msgRange.kvs.map((kv) => kv.keyText)).toEqual([
          "msg",
          "msg-hostA",
          "msg-hostB",
          "msg-zzz",
        ]);
        expect(msgRange.count).toBe(4n);
        expect(msgRange.kvs.length).toBe(4);
        // Header revision is the current store revision, at least the last put.
        expect(msgRange.revision).toBeGreaterThanOrEqual(revMsgB);
        const hostB = msgRange.kvs.find((kv) => kv.keyText === "msg-hostB");
        expect(hostB).toBeDefined();
        expect(hostB!.valueText).toBe("b1");
        expect(text(hostB!.value)).toBe("b1");
        expect(hostB!.modRevision).toBe(revMsgB);
        expect(hostB!.createRevision).toBe(revMsgB);
        expect(hostB!.version).toBe(1n);
        expect(hostB!.lease).toBeNull();

        const aliveRange = await client.rangePrefix("alive");
        expect(aliveRange.kvs.map((kv) => kv.keyText)).toEqual(["alive-hostA", "alive-hostB"]);

        const single = await client.get("msg-hostA");
        expect(single).not.toBeNull();
        expect(single!.valueText).toBe("a1");
        expect(single!.modRevision).toBe(revMsgA);
        expect(await client.get("msg-missing")).toBeNull();

        // Raw range_start / range_end option uses the same prefix-end bytes.
        const raw = await client.range(ETCD_MSG_RANGE.key, { rangeEnd: ETCD_MSG_RANGE.rangeEnd });
        expect(raw.kvs.map((kv) => kv.keyText)).toEqual([
          "msg",
          "msg-hostA",
          "msg-hostB",
          "msg-zzz",
        ]);
        const limited = await client.range("msg", { rangeEnd: bytes("msh").slice(0, 3), limit: 2 });
        expect(limited.kvs.length).toBe(2);

        expect(
          fixture.clientEvents.some(
            (line) => line.startsWith("event=etcd_kv_put ") && line.includes("key=msg-hostA"),
          ),
        ).toBe(true);
        expect(
          fixture.clientEvents.some(
            (line) =>
              line.startsWith("event=etcd_kv_range ") &&
              line.includes("key=msg ") &&
              line.includes("count=4"),
          ),
        ).toBe(true);
      } finally {
        await disposeFixture(fixture);
      }
    },
    45000,
  );
});

// ---------------------------------------------------------------------------
// 3. CAS put on mod_revision (putMessage semantics)
// ---------------------------------------------------------------------------

describe("etcd gateway CAS put on mod_revision", () => {
  test(
    "create at baseline 0, conditional success, stale compare read-back dedupe, missing-key fatal",
    async () => {
      const fixture = await makeFixture("cas");
      const { client } = fixture;
      try {
        await fixture.proc.start();

        // Create with baseline mod_revision 0 (absent key compares equal to 0).
        const first = await client.casPut("msg-cas", 0n, "first");
        expect(first.succeeded).toBe(true);
        expect(first.deduped).toBe(false);
        expect(first.observedKv).toBeNull();
        const firstMod = first.modRevision;
        expect(firstMod).toBeGreaterThan(0n);
        expect(first.header.revision).toBe(firstMod);
        expect((await client.get("msg-cas"))!.valueText).toBe("first");

        // Stale baseline: compare fails, failure branch reads back the current
        // value and mod_revision; nothing is written.
        const stale = await client.casPut("msg-cas", 0n, "second");
        expect(stale.succeeded).toBe(false);
        expect(stale.deduped).toBe(true);
        expect(stale.modRevision).toBe(firstMod);
        expect(stale.observedKv).not.toBeNull();
        expect(stale.observedKv!.valueText).toBe("first");
        expect(stale.observedKv!.modRevision).toBe(firstMod);
        expect((await client.get("msg-cas"))!.valueText).toBe("first");
        const revAfterStale = (await client.range("msg-cas")).revision;
        expect(revAfterStale).toBe(firstMod);

        // Retrying the same stale request (deadline-exceeded retry shape) is
        // idempotent: dedupes again without producing another revision.
        const retry = await client.casPut("msg-cas", 0n, "second");
        expect(retry.deduped).toBe(true);
        expect(retry.modRevision).toBe(firstMod);
        expect((await client.range("msg-cas")).revision).toBe(revAfterStale);
        expect((await client.get("msg-cas"))!.valueText).toBe("first");

        // Correct baseline: compare matches and the put runs.
        const second = await client.casPut("msg-cas", firstMod, "third");
        expect(second.succeeded).toBe(true);
        expect(second.deduped).toBe(false);
        const secondMod = second.modRevision;
        expect(secondMod).toBeGreaterThan(firstMod);
        expect((await client.get("msg-cas"))!.valueText).toBe("third");

        // A retry of that committed request with the old baseline dedupes
        // (compare fails, observed mod_revision is the new baseline).
        const dup = await client.casPut("msg-cas", firstMod, "third");
        expect(dup.succeeded).toBe(false);
        expect(dup.deduped).toBe(true);
        expect(dup.modRevision).toBe(secondMod);
        expect(dup.observedKv!.valueText).toBe("third");
        expect((await client.get("msg-cas"))!.valueText).toBe("third");

        // CAS create on a different absent key with baseline 0 succeeds.
        const created = await client.casPut("msg-new", 0n, "fresh");
        expect(created.succeeded).toBe(true);

        // Compare failure whose failure-branch range has no key is fatal
        // (Hydra.Network.Etcd putMessage `fail`, cluster-reset indication).
        const missingErr = await captureError(() => client.casPut("msg-absent", 5n, "x"));
        expect(missingErr).toBeInstanceOf(EtcdKvError);
        const typed = missingErr as EtcdKvError;
        expect(typed.code).toBe("cas_missing_key");
        expect(typed.message).toContain("has no current value in etcd");

        expect(
          fixture.clientEvents.some(
            (line) =>
              line.startsWith("event=etcd_kv_cas ") &&
              line.includes("key=msg-cas") &&
              line.includes("deduped=true"),
          ),
        ).toBe(true);
        expect(
          fixture.clientEvents.some(
            (line) =>
              line.startsWith("event=etcd_kv_cas ") &&
              line.includes("succeeded=true") &&
              line.includes("deduped=false"),
          ),
        ).toBe(true);
      } finally {
        await disposeFixture(fixture);
      }
    },
    45000,
  );
});

// ---------------------------------------------------------------------------
// 4. Watch from revision + persisted revision read
// ---------------------------------------------------------------------------

describe("etcd gateway watch", () => {
  test(
    "watch from revision delivers events, persists header revisions, resumes at persisted+1",
    async () => {
      const fixture = await makeFixture("watch");
      const { client } = fixture;
      try {
        await fixture.proc.start();
        const revisionFile = join(fixture.root, "state", "last-known-revision");
        const rec = recorder();
        const watch = client.watchPrefix("msg", {
          revisionFile,
          reconnect: { initialDelayMs: 50, maxDelayMs: 200, multiplier: 2 },
          ...watchCallbacks(rec),
        });

        const created = await waitForValue("first watch created", () => rec.created[0], 10000);
        expect(created.startRevision).toBe(1n); // missing file -> lastKnown 0 -> start 1
        expect(watch.connected).toBe(true);

        const revA = (await client.put("msg-a", "va")).revision;
        const revB = (await client.put("msg-b", "vb")).revision;
        await waitUntil("two watch events", () => rec.events.length >= 2, 10000);
        expect(rec.events.map((event) => event.keyText)).toEqual(["msg-a", "msg-b"]);
        expect(rec.events[0]!.type).toBe("put");
        expect(rec.events[0]!.value).not.toBeNull();
        expect(text(rec.events[0]!.value!)).toBe("va");
        expect(rec.events[0]!.revision).toBe(revA);
        expect(rec.events[1]!.revision).toBe(revB);
        expect(watch.lastKnownRevision).toBeGreaterThanOrEqual(revB);
        // Persisted file equals the watcher's revision and holds a valid number.
        expect(readLastKnownRevision(revisionFile)).toBe(watch.lastKnownRevision);

        watch.stop();
        await watch.done;
        expect(watch.connected).toBe(false);
        expect(rec.errors.length).toBe(0);
        expect(
          fixture.clientEvents.some(
            (line) => line.startsWith("event=etcd_kv_watch_event ") && line.includes("key=msg-a"),
          ),
        ).toBe(true);
        expect(
          fixture.clientEvents.some((line) => line.startsWith("event=etcd_kv_watch_created ")),
        ).toBe(true);
        expect(
          fixture.clientEvents.some((line) => line.startsWith("event=etcd_kv_watch_stop ")),
        ).toBe(true);

        // A second watcher resumes from the persisted revision + 1 and sees
        // only messages written afterwards (no replay of msg-a / msg-b).
        const persisted = readLastKnownRevision(revisionFile);
        const rec2 = recorder();
        const watch2 = client.watchPrefix("msg", {
          revisionFile,
          reconnect: { initialDelayMs: 50, maxDelayMs: 200, multiplier: 2 },
          ...watchCallbacks(rec2),
        });
        const created2 = await waitForValue("second watch created", () => rec2.created[0], 10000);
        expect(created2.startRevision).toBe(persisted + 1n);

        const revC = (await client.put("msg-c", "vc")).revision;
        expect(revC).toBeGreaterThan(revB);
        await waitUntil(
          "fresh event after persisted revision",
          () => rec2.events.some((event) => event.keyText === "msg-c"),
          10000,
        );
        expect(rec2.events.map((event) => event.keyText)).toEqual(["msg-c"]);
        expect(rec2.events[0]!.revision).toBe(revC);
        expect(watch2.lastKnownRevision).toBeGreaterThanOrEqual(revC);
        expect(readLastKnownRevision(revisionFile)).toBe(watch2.lastKnownRevision);

        watch2.stop();
        await watch2.done;
      } finally {
        await disposeFixture(fixture);
      }
    },
    45000,
  );

  test(
    "compaction fallback: canceled with compact_revision, persists compact-1, resumes at compact_revision and reads fresh events",
    async () => {
      const fixture = await makeFixture("compaction");
      const { client } = fixture;
      try {
        await fixture.proc.start();
        const revisionFile = join(fixture.root, "state", "last-known-revision");

        const oldRev = (await client.put("msg-old", "old")).revision;
        await client.put("x-1", "1");
        await client.put("x-2", "2");
        const fresh1Rev = (await client.put("msg-fresh-1", "fresh1")).revision;
        const fresh2Rev = (await client.put("msg-fresh-2", "fresh2")).revision;
        expect(fresh1Rev).toBeGreaterThan(oldRev + 2n);
        expect(fresh2Rev).toBeGreaterThan(fresh1Rev);

        // Node persisted its last-known revision before the store was compacted
        // past it: compact_revision = fresh1Rev - 1 (e.g. 4).
        const compactRev = fresh1Rev - 1n;
        expect(compactRev).toBeGreaterThan(oldRev);
        putLastKnownRevision(revisionFile, oldRev);
        await client.compact(compactRev);

        const rec = recorder();
        const persistedInCompaction: bigint[] = [];
        const watch = client.watchPrefix("msg", {
          revisionFile,
          reconnect: { initialDelayMs: 50, maxDelayMs: 200, multiplier: 2 },
          ...watchCallbacks(rec),
          onCompaction: (info) => {
            rec.compactions.push(info);
            persistedInCompaction.push(readLastKnownRevision(revisionFile));
          },
        });

        // First connection is canceled by compaction (start oldRev+1 <= compactRev).
        const compaction = await waitForValue(
          "compaction callback",
          () => rec.compactions[0],
          10000,
        );
        expect(compaction.compactRevision).toBe(compactRev);
        expect(compaction.resumeRevision).toBe(compactRev);
        expect(watch.compactionCount).toBe(1);
        // Haskell writes compactRevision - 1 (max 0) before closing the stream.
        expect(persistedInCompaction[0]).toBe(compactRev - 1n);
        expect(fixture.clientEvents.some((line) => line.startsWith("event=etcd_kv_watch_compacted "))).toBe(
          true,
        );

        // Watch reconnects at compact_revision (the first surviving revision).
        await waitUntil("resumed watch created", () => rec.created.length >= 2, 10000);
        expect(rec.created[0]!.startRevision).toBe(oldRev + 1n);
        expect(rec.created[1]!.startRevision).toBe(compactRev);

        // Fresh revisions after the compaction point are delivered...
        await waitUntil(
          "post-compaction fresh events",
          () => rec.events.some((event) => event.keyText === "msg-fresh-2"),
          10000,
        );
        const caughtKeys = rec.events.map((event) => event.keyText);
        expect(caughtKeys).toContain("msg-fresh-1");
        expect(caughtKeys).toContain("msg-fresh-2");
        // ...while the compacted-away msg-old revision is not available.
        expect(caughtKeys).not.toContain("msg-old");
        expect(
          rec.events.find((event) => event.keyText === "msg-fresh-1")!.revision,
        ).toBe(fresh1Rev);
        expect(rec.events.find((event) => event.keyText === "msg-fresh-2")!.revision).toBe(
          fresh2Rev,
        );

        // And the resumed watcher keeps tailing new revisions.
        const afterRev = (await client.put("msg-after", "after")).revision;
        expect(afterRev).toBeGreaterThan(fresh2Rev);
        await waitUntil(
          "event after resumed watch",
          () => rec.events.some((event) => event.keyText === "msg-after" && event.revision === afterRev),
          10000,
        );
        expect(watch.lastKnownRevision).toBeGreaterThanOrEqual(afterRev);
        expect(readLastKnownRevision(revisionFile)).toBe(watch.lastKnownRevision);

        watch.stop();
        await watch.done;
      } finally {
        await disposeFixture(fixture);
      }
    },
    45000,
  );
});

// ---------------------------------------------------------------------------
// 5. Lease grant / keep-alive / revoke roundtrips
// ---------------------------------------------------------------------------

describe("etcd gateway leases", () => {
  test(
    "grant, put with lease, keepalive renews past TTL, expiry after stop, revoke drops keys, lost lease ttl 0",
    async () => {
      const fixture = await makeFixture("lease");
      const { client } = fixture;
      try {
        await fixture.proc.start();

        const grant = await client.leaseGrant(2);
        expect(grant.id).toBeGreaterThan(0n);
        expect(grant.ttl).toBe(2n);
        const leaseId = grant.id;

        const putResult = await client.put("alive-host-a", "alive-host-a", { leaseId });
        expect(putResult.revision).toBeGreaterThan(0n);
        const kv = await client.get("alive-host-a");
        expect(kv).not.toBeNull();
        expect(kv!.lease).toBe(leaseId);
        expect(kv!.valueText).toBe("alive-host-a");

        // Keep-alive every 400 ms for ~2.8 s (well past the original 2 s TTL):
        // each keepalive roundtrip renews the TTL, so the key survives.
        for (let i = 0; i < 7; i++) {
          const keepAlive = await client.leaseKeepAlive(leaseId);
          expect(keepAlive.id).toBe(leaseId);
          expect(keepAlive.ttl).toBeGreaterThan(0n);
          await Bun.sleep(400);
        }
        expect(await client.get("alive-host-a")).not.toBeNull();

        // Stop keep-alive; the lease expires and the key disappears.
        await waitUntil("alive key expiry", async () => (await client.get("alive-host-a")) === null, 8000);
        expect(await client.get("alive-host-a")).toBeNull();

        // Keep-alive on the expired lease reports ttl 0 (lost lease).
        const lost = await client.leaseKeepAlive(leaseId);
        expect(lost.ttl).toBe(0n);
        expect(
          fixture.clientEvents.some(
            (line) => line.startsWith("event=etcd_kv_lease_keepalive ") && line.includes("ttl=0"),
          ),
        ).toBe(true);

        // Revoke: uppercase ID request field drops the key immediately.
        const secondGrant = await client.leaseGrant(10);
        expect(secondGrant.ttl).toBe(10n);
        await client.put("alive-host-b", "b", { leaseId: secondGrant.id });
        expect(await client.get("alive-host-b")).not.toBeNull();
        await client.leaseRevoke(secondGrant.id);
        expect(await client.get("alive-host-b")).toBeNull();

        // Revoking the already-gone lease surfaces the etcd NOT_FOUND error.
        const revokeAgain = await captureError(async () => client.leaseRevoke(secondGrant.id));
        expect(revokeAgain).toBeInstanceOf(EtcdLeaseNotFoundError);
        const typed = revokeAgain as EtcdKvError;
        expect(typed.code).toBe("etcd_error");
        expect(typed.status).toBe(404);
        expect(typed.grpcCode).toBe(5n);
        expect(typed.message).toContain("requested lease not found");

        expect(
          fixture.clientEvents.some(
            (line) => line.startsWith("event=etcd_kv_lease_grant ") && line.includes("ok=true"),
          ),
        ).toBe(true);
        expect(
          fixture.clientEvents.some(
            (line) =>
              line.startsWith("event=etcd_kv_lease_keepalive ") &&
              line.includes(`requested_id=${leaseId}`) &&
              line.includes("ok=true"),
          ),
        ).toBe(true);
        expect(
          fixture.clientEvents.some(
            (line) => line.startsWith("event=etcd_kv_lease_revoke ") && line.includes("ok=true"),
          ),
        ).toBe(true);
      } finally {
        await disposeFixture(fixture);
      }
    },
    45000,
  );
});

// ---------------------------------------------------------------------------
// 6. Watch survives an etcd child restart (reconnect per policy, new gateway port)
// ---------------------------------------------------------------------------

describe("etcd gateway watch reconnect", () => {
  test(
    "watch survives an etcd child restart: reconnects per policy, new HTTP port, resumes from last-known revision",
    async () => {
      const fixture = await makeFixture("restart");
      const { client } = fixture;
      try {
        await fixture.proc.start();
        const initialHttpUrl = fixture.proc.httpUrl;
        expect(initialHttpUrl).not.toBeNull();

        const rec = recorder();
        const watch = client.watchPrefix("msg", {
          startRevision: 1n,
          reconnect: { initialDelayMs: 50, maxDelayMs: 300, multiplier: 2 },
          connectTimeoutMs: 1500,
          ...watchCallbacks(rec),
        });

        await waitUntil("initial watch created", () => rec.created.length >= 1, 10000);
        expect(rec.created[0]!.startRevision).toBe(1n);
        expect(watch.connected).toBe(true);

        const beforeRev = (await client.put("msg-before", "before")).revision;
        await waitUntil(
          "event before restart",
          () => rec.events.some((event) => event.keyText === "msg-before"),
          10000,
        );
        expect(rec.events.find((event) => event.keyText === "msg-before")!.revision).toBe(beforeRev);
        expect(watch.lastKnownRevision).toBeGreaterThanOrEqual(beforeRev);

        // Kill the etcd child; the in-flight watch stream breaks and reconnect
        // attempts are scheduled according to the policy.
        await fixture.proc.stop();
        await waitUntil("watch noticed the disconnect", () => rec.reconnects.length >= 1, 10000);
        const firstReconnect = rec.reconnects[0]!;
        expect(firstReconnect.attempt).toBe(1);
        expect(firstReconnect.delayMs).toBe(50);
        expect(firstReconnect.startRevision).toBeGreaterThan(beforeRev);
        expect(rec.errors.length).toBeGreaterThanOrEqual(1);
        await waitUntil("watch reports disconnected", () => !watch.connected, 10000);

        // Restart the same etcd member (persisted data dir keeps the revision).
        // Its random HTTP gateway port changes; the endpoint resolver picks it up.
        await fixture.proc.start();
        const restartedHttpUrl = fixture.proc.httpUrl;
        expect(restartedHttpUrl).not.toBeNull();
        expect(restartedHttpUrl).not.toBe(initialHttpUrl);

        await waitUntil("watch reconnected", () => rec.created.length >= 2, 15000);
        expect(rec.created[1]!.startRevision).toBe(watch.lastKnownRevision + 1n);
        expect(watch.connected).toBe(true);

        // New messages after restart are delivered; old ones are not replayed.
        const afterRev = (await client.put("msg-after", "after")).revision;
        expect(afterRev).toBeGreaterThan(beforeRev);
        await waitUntil(
          "event after restart",
          () => rec.events.some((event) => event.keyText === "msg-after"),
          10000,
        );
        expect(rec.events.find((event) => event.keyText === "msg-after")!.revision).toBe(afterRev);
        expect(rec.events.filter((event) => event.keyText === "msg-before").length).toBe(1);
        expect(watch.reconnectAttempts).toBeGreaterThanOrEqual(1);
        expect(watch.lastKnownRevision).toBeGreaterThanOrEqual(afterRev);

        expect(
          fixture.clientEvents.some((line) => line.startsWith("event=etcd_kv_watch_error ")),
        ).toBe(true);
        expect(
          fixture.clientEvents.some(
            (line) =>
              line.startsWith("event=etcd_kv_watch_reconnect ") && line.includes("attempt=1"),
          ),
        ).toBe(true);

        watch.stop();
        await watch.done;
        expect(watch.connected).toBe(false);
      } finally {
        await disposeFixture(fixture);
      }
    },
    60000,
  );
});
