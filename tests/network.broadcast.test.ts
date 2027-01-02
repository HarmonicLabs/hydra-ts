/**
 * Slice 32 — Hydra network protocol v2 (broadcast batching, msg keys, alive
 * leases, version CAS, connectivity) acceptance suite.
 *
 * Oracle: cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0) Hydra/Network/Etcd.hs batched `msg-<host>` values,
 * `alive-<host>` leases, `version` key check, and NetworkSpec peer/version/
 * compaction cases. Real local etcd 3.6.6 subprocess (slice 30) + HTTP v3
 * gateway client (slice 31); two independent EtcdNetwork<Signed> instances
 * with independent clients exchange real signed CBOR `Signed` envelopes.
 *
 * What this proves:
 *  1. batchValue is the indefinite CBOR message list (`9f ... ff`);
 *     decodeBatchValue/decoder accepts it and falls back to a legacy single
 *     message; batch boundaries: 50 items / 256 KiB, first item always
 *     included, item over remaining budget deferred, pinned in-flight batch
 *     unchanged on retry, stale/repeated acks do not clear a later batch.
 *  2. two live network instances deliver batched signed messages in both
 *     directions; the `msg-<host>` value decodes to the CBOR list of messages;
 *     one burst == one CAS put == one etcd Raft revision bump; 55 messages
 *     under maxCount 50 take exactly 2 puts/revisions; legacy single values
 *     are still delivered; malformed values log a decode failure and keep the
 *     watch going.
 *  3. connectivity events are emitted once per change, no reconnect storm:
 *     stable poll cycles add nothing, peer stop -> one PeerDisconnected,
 *     restart -> one PeerConnected, external lease revoke -> one
 *     Disconnected/Connected pair after a new lease; alive-<host> values are
 *     CBOR Host; alive keys disappear when the lease is revoked.
 *  4. version key: concurrent starts with different protocol versions race
 *     the CAS create and exactly one emits VersionMismatch with the winner's
 *     version; a later different version reads the existing key and emits
 *     VersionMismatch without overwriting; corrupt value emits
 *     VersionMismatch with theirVersion null; key bytes stay untouched.
 *  5. compaction / replay: after 60 single-write messages and a compact under
 *     a stopped reader, a lost-state restart is canceled on compaction and
 *     resumes from the compacted revision (earliest surviving messages, no
 *     duplicates); a restart with the persisted last-known-revision does not
 *     replay old history but catches up an offline message.
 *
 * Runtime event lines asserted from the network log (the gate recipe has no
 * log/expect step): net_broadcast_put, net_broadcast_deduped, net_deliver,
 * net_decode_failed, net_version_match, net_version_mismatch,
 * net_version_decode_failed, net_peer, net_network, net_lease_created.
 */
import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync, unlinkSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  ETCD_ALIVE_RANGE,
  ETCD_VERSION_KEY,
  EtcdKvClient,
  aliveKey,
  msgKey,
  readLastKnownRevision,
} from "../src/network/etcdKv";
import { EtcdProcess, peerPortToClientPort, type EtcdNetworkConfig } from "../src/network/etcdProcess";
import {
  BatchDecodeError,
  BatchQueue,
  MAX_BATCH_BYTES,
  MAX_BATCH_COUNT,
  EtcdNetwork,
  batchValue,
  decodeBatchValue,
  decodeBatchValueWithSlices,
  selectBatch,
  type QueuedItem,
} from "../src/network/broadcast";
import {
  checkVersionOnce,
  decodeHostCbor,
  decodeProtocolVersionCbor,
  encodeHostCbor,
  encodeProtocolVersionCbor,
  hexOf,
  hostsEqual,
  listMinus,
} from "../src/network/alive";
import { hostToString } from "../src/headLogic/types";
import type { Connectivity, Host, ProtocolVersion } from "../src/headLogic/types";
import {
  deriveParty,
  generateSigningKey,
  signHydraMessage,
  type HydraSigningKey,
  type Party,
} from "../src/crypto/hydraKeys";
import {
  decodeSigned,
  encodeMessage,
  encodeSigned,
  type Message,
  type Signed,
} from "../src/wire/messages";

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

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

function tryBind(port: number): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const server = createServer();
    server.once("error", () => resolve(false));
    server.listen({ port, host: "127.0.0.1", exclusive: true }, () => {
      server.close(() => resolve(true));
    });
  });
}

async function pickPortPair(): Promise<{ listen: number; client: number }> {
  for (let attempt = 0; attempt < 400; attempt++) {
    const listen = 30000 + Math.floor(Math.random() * 14000);
    const client = peerPortToClientPort(listen);
    if (client === listen) continue;
    if ((await tryBind(listen)) && (await tryBind(client))) return { listen, client };
  }
  throw new Error("no free (listen, client) port pair found");
}

interface Fixture {
  readonly root: string;
  readonly proc: EtcdProcess;
  readonly client: EtcdKvClient;
  readonly procEvents: string[];
  readonly clientEvents: string[];
  dispose(): Promise<void>;
}

async function makeFixture(label: string): Promise<Fixture> {
  const root = mkdtempSync(join(tmpdir(), `hydra-ts-net-broadcast-${label}-`));
  const pair = await pickPortPair();
  const host: Host = { hostname: "127.0.0.1", port: pair.listen };
  const cfg: EtcdNetworkConfig = {
    persistenceDir: join(root, "etcd-state"),
    listen: host,
    advertise: host,
    peers: [],
    whichEtcd: "EmbeddedEtcd",
  };
  const procEvents: string[] = [];
  const proc = new EtcdProcess(cfg, { log: (line) => procEvents.push(line), startTimeoutMs: 15000 });
  await proc.start();
  const clientEvents: string[] = [];
  const client = new EtcdKvClient(() => proc.httpUrl, {
    log: (line) => clientEvents.push(line),
    requestTimeoutMs: 2000,
  });
  return {
    root,
    proc,
    client,
    procEvents,
    clientEvents,
    async dispose() {
      await proc.stop().catch(() => undefined);
      rmSync(root, { recursive: true, force: true });
    },
  };
}

const ALICE_KEY: HydraSigningKey = generateSigningKey("network-broadcast-alice");
const BOB_KEY: HydraSigningKey = generateSigningKey("network-broadcast-bob");
const ALICE_PARTY: Party = deriveParty(ALICE_KEY);
const BOB_PARTY: Party = deriveParty(BOB_KEY);

/** Build a real signed CBOR `Signed` envelope carrying an AckSn payload. */
function signedAck(key: HydraSigningKey, party: Party, snapshotNumber: bigint): Signed {
  const payload: Message = {
    kind: "AckSn",
    signed: new Uint8Array(64),
    snapshotNumber,
  };
  const signature = signHydraMessage(key, encodeMessage(payload));
  return { payload, signature, party };
}

function ackSnapshot(signed: Signed): bigint {
  if (signed.payload.kind !== "AckSn") {
    throw new Error(`expected AckSn payload, got ${signed.payload.kind}`);
  }
  return signed.payload.snapshotNumber;
}

function hasAck(delivered: readonly Signed[], n: bigint, party: Party): boolean {
  return delivered.some(
    (msg) =>
      msg.payload.kind === "AckSn" &&
      msg.payload.snapshotNumber === n &&
      msg.party.vkey === party.vkey,
  );
}

function receivedAcks(delivered: readonly Signed[], party: Party): bigint[] {
  const out: bigint[] = [];
  for (const msg of delivered) {
    if (msg.payload.kind === "AckSn" && msg.party.vkey === party.vkey) {
      out.push(msg.payload.snapshotNumber);
    }
  }
  return out;
}

function eventTag(event: Connectivity): string {
  switch (event.kind) {
    case "PeerConnected":
      return `PeerConnected:${hostToString(event.peer)}`;
    case "PeerDisconnected":
      return `PeerDisconnected:${hostToString(event.peer)}`;
    case "NetworkConnected":
      return "NetworkConnected";
    case "NetworkDisconnected":
      return "NetworkDisconnected";
    case "VersionMismatch":
      return `VersionMismatch:${event.ourVersion.toString()}->${
        event.theirVersion === null ? "none" : event.theirVersion.toString()
      }`;
    case "ClusterIDMismatch":
      return `ClusterIDMismatch:${event.clusterPeers}`;
    case "BroadcastStalled":
      return `BroadcastStalled:${event.pendingBroadcasts.toString()}`;
    case "BroadcastResumed":
      return "BroadcastResumed";
    default: {
      const exhausted: never = event;
      return String(exhausted);
    }
  }
}

function tags(events: readonly Connectivity[]): string[] {
  return events.map(eventTag);
}

function countTag(list: readonly string[], tag: string): number {
  let count = 0;
  for (const item of list) if (item === tag) count += 1;
  return count;
}

interface HarnessOptions {
  readonly protocolVersion?: ProtocolVersion | number;
  readonly persistenceDir?: string;
  readonly batchDelayMs?: number;
  readonly pollIntervalMs?: number;
  readonly retryDelayMs?: number;
  readonly maxBatchCount?: number;
  readonly maxBatchBytes?: number;
  readonly maxPending?: number;
  readonly leaseTtlSeconds?: number | bigint;
  readonly requestTimeoutMs?: number;
}

interface Harness {
  readonly net: EtcdNetwork<Signed>;
  readonly client: EtcdKvClient;
  readonly events: Connectivity[];
  readonly delivered: Signed[];
  readonly logs: string[];
  readonly clientLogs: string[];
  readonly persistenceDir: string;
  stop(): Promise<void>;
}

function startHarness(
  fx: Fixture,
  label: string,
  host: Host,
  opts: HarnessOptions = {},
): Harness {
  const events: Connectivity[] = [];
  const delivered: Signed[] = [];
  const logs: string[] = [];
  const clientLogs: string[] = [];
  const persistenceDir = opts.persistenceDir ?? join(fx.root, `${label}-state`);
  const client = new EtcdKvClient(() => fx.proc.httpUrl, {
    log: (line) => clientLogs.push(line),
    requestTimeoutMs: opts.requestTimeoutMs ?? 1000,
  });
  const net = new EtcdNetwork<Signed>({
    host,
    client,
    protocolVersion: opts.protocolVersion ?? 2n,
    persistenceDir,
    encodeMessage: encodeSigned,
    decodeMessage: decodeSigned,
    callbacks: {
      deliver: (msg) => {
        delivered.push(msg);
      },
      onConnectivity: (event) => {
        events.push(event);
      },
    },
    log: (line) => logs.push(line),
    maxBatchCount: opts.maxBatchCount,
    maxBatchBytes: opts.maxBatchBytes,
    maxPending: opts.maxPending,
    batchDelayMs: opts.batchDelayMs ?? 0,
    retryDelayMs: opts.retryDelayMs ?? 50,
    pollIntervalMs: opts.pollIntervalMs ?? 50,
    leaseTtlSeconds: opts.leaseTtlSeconds ?? 3,
    watchReconnect: { initialDelayMs: 50, maxDelayMs: 200 },
  });
  net.start();
  return {
    net,
    client,
    events,
    delivered,
    logs,
    clientLogs,
    persistenceDir,
    stop: async () => {
      await net.stop();
    },
  };
}

async function stopAll(harnesses: Array<Harness | null>): Promise<void> {
  await Promise.allSettled(
    harnesses
      .filter((item): item is Harness => item !== null)
      .map((item) => item.stop()),
  );
}

function mkItem(index: number, length: number): QueuedItem<number> {
  return { index, item: index, bytes: new Uint8Array(length) };
}

// ---------------------------------------------------------------------------
// 1. Pure protocol codecs + batch boundaries / clear semantics
// ---------------------------------------------------------------------------

describe("network protocol v2 codecs and batching (Hydra.Network.Etcd)", () => {
  test("batchValue/decodeBatchValue: CBOR message list + legacy single fallback", () => {
    const m1 = signedAck(ALICE_KEY, ALICE_PARTY, 1n);
    const m2 = signedAck(BOB_KEY, BOB_PARTY, 2n);
    const e1 = encodeSigned(m1);
    const e2 = encodeSigned(m2);

    const value = batchValue([e1, e2]);
    expect(value[0]).toBe(0x9f);
    expect(value[value.length - 1]).toBe(0xff);
    expect(hexOf(value)).toBe(`9f${hexOf(e1)}${hexOf(e2)}ff`);
    expect(hexOf(batchValue([]))).toBe("9fff");

    const detailed = decodeBatchValueWithSlices(value, decodeSigned);
    expect(detailed.batch).toBe(true);
    expect(detailed.slices.map((item) => hexOf(item))).toEqual([hexOf(e1), hexOf(e2)]);
    expect(detailed.decoded.map(ackSnapshot)).toEqual([1n, 2n]);

    const decoded = decodeBatchValue(value, decodeSigned);
    expect(decoded).toHaveLength(2);
    expect(hexOf(encodeSigned(decoded[0]!))).toBe(hexOf(e1));
    expect(hexOf(encodeSigned(decoded[1]!))).toBe(hexOf(e2));
    expect(decoded.map(ackSnapshot)).toEqual([1n, 2n]);

    // Empty batch is a valid CBOR list of zero messages.
    expect(decodeBatchValue(batchValue([]), decodeSigned)).toEqual([]);
    expect(decodeBatchValueWithSlices(batchValue([]), decodeSigned)).toEqual({
      batch: true,
      decoded: [],
      slices: [],
    });

    // Legacy bare single-message value (pre-batching history / replay).
    const legacy = encodeSigned(m1);
    const legacySlices = decodeBatchValueWithSlices(legacy, decodeSigned);
    expect(legacySlices.batch).toBe(false);
    expect(legacySlices.decoded.map(ackSnapshot)).toEqual([1n]);
    expect(legacySlices.slices.map((item) => hexOf(item))).toEqual([hexOf(legacy)]);
    expect(decodeBatchValue(legacy, decodeSigned).map(ackSnapshot)).toEqual([1n]);

    // Definite-length list header counts messages (flat tokens follow inline).
    const definite = new Uint8Array([0x82, ...e1, ...e2]);
    expect(decodeBatchValue(definite, decodeSigned).map(ackSnapshot)).toEqual([1n, 2n]);

    // Malformed list / trailing garbage falls back to single decode and fails.
    for (const bad of [new Uint8Array([0x9f]), new Uint8Array([...value, 0x00])]) {
      expect(() => decodeBatchValue(bad, decodeSigned)).toThrow(BatchDecodeError);
    }
  });

  test("alive Host / ProtocolVersion values match the golden flat tagged CBOR", () => {
    // golden Host.cbor sample list: 9f 64486f7374 67 "0.0.0.0" 02 ff
    const hostValue = encodeHostCbor({ hostname: "0.0.0.0", port: 2 });
    expect(hexOf(hostValue)).toBe("64486f737467302e302e302e3002");
    expect(hexOf(Uint8Array.from([0x9f, ...hostValue, 0xff]))).toBe(
      "9f64486f737467302e302e302e3002ff",
    );
    expect(decodeHostCbor(hostValue)).toEqual({ hostname: "0.0.0.0", port: 2 });

    // golden ProtocolVersion.cbor sample list: 9f 6f "ProtocolVersion" 01 ff
    const versionValue = encodeProtocolVersionCbor(1n);
    expect(hexOf(versionValue)).toBe("6f50726f746f636f6c56657273696f6e01");
    expect(hexOf(Uint8Array.from([0x9f, ...versionValue, 0xff]))).toBe(
      "9f6f50726f746f636f6c56657273696f6e01ff",
    );
    expect(decodeProtocolVersionCbor(versionValue)).toBe(1n);
    expect(decodeProtocolVersionCbor(encodeProtocolVersionCbor(2n))).toBe(2n);
  });

  test("selectBatch boundary: 50 items, 256 KiB, first oversized item always included", () => {
    const thirtyTwo = new Uint8Array(32 * 1000);
    const items: QueuedItem<number>[] = [];
    for (let i = 0; i < 60; i++) items.push({ index: i + 1, item: i, bytes: thirtyTwo });
    // Haskell: BS.length bytes > budget on the 50th item (49 * 32000 + 32000 > 262144).
    // 262144 / 32000 = 8.192, so only 8 items of 32 KB fit in 256 KiB.
    expect(MAX_BATCH_BYTES).toBe(256 * 1024);
    expect(MAX_BATCH_COUNT).toBe(50);
    expect(selectBatch(items, MAX_BATCH_COUNT, MAX_BATCH_BYTES)).toHaveLength(8);
    expect(selectBatch(items, 50, 8 * 32 * 1000)).toHaveLength(8);
    expect(selectBatch(items, 50, 8 * 32 * 1000 - 1)).toHaveLength(7);
    expect(selectBatch(items, 50, 9 * 32 * 1000)).toHaveLength(9);

    const countLimited: QueuedItem<number>[] = Array.from({ length: 55 }, (_, i) =>
      mkItem(i + 1, 1),
    );
    expect(selectBatch(countLimited, 50, 1_000_000).length).toBe(50);
    expect(selectBatch(countLimited, 50, 42).length).toBe(42);
    expect(selectBatch(countLimited, 1, 1_000_000).length).toBe(1);

    const tinyFirst = mkItem(1, 8);
    const tinyNext = mkItem(2, 3);
    const tinyThird = mkItem(3, 5);
    expect(
      selectBatch([tinyFirst, tinyNext, tinyThird], 10, 10).map((i) => i.index),
    ).toEqual([1]); // 8 + 3 > 10 -> next deferred
    expect(
      selectBatch([tinyFirst, tinyNext, tinyThird], 10, 11).map((i) => i.index),
    ).toEqual([1, 2]); // exact budget 11 fits
    expect(
      selectBatch([tinyFirst, tinyNext, tinyThird], 2, 100).map((i) => i.index),
    ).toEqual([1, 2]); // count boundary deferred third
    expect(
      selectBatch([mkItem(1, 20), mkItem(2, 1)], 10, 5).map((i) => i.index),
    ).toEqual([1]); // first item oversized is still taken alone
    expect(
      selectBatch([mkItem(1, 20), mkItem(2, 0)], 10, 5).map((i) => i.index),
    ).toEqual([1]); // negative budget rejects even a 0-byte following item
    expect(selectBatch([], 50, 100)).toEqual([]);
  });

  test("BatchQueue pin/ack: in-flight batch immutable, clear prefix only once, capacity wakes", async () => {
    const q = new BatchQueue<number>(2);
    await q.enqueue(1, new Uint8Array([1]));
    await q.enqueue(2, new Uint8Array([2]));
    expect(q.depth).toBe(2);

    // Queue full blocks a third enqueue until ack frees space.
    let admitted = false;
    const blocked = q.enqueue(3, new Uint8Array([3])).then(() => {
      admitted = true;
    });
    await Bun.sleep(10);
    expect(admitted).toBe(false);

    expect(q.nextBatch(2, 1000)!.count).toBe(2);
    const b1 = q.nextBatch(2, 1000)!;
    expect(b1.firstIndex).toBe(1);
    expect(b1.count).toBe(2);
    expect(q.inFlight).toBe(b1);

    expect(q.ack(b1)).toBe(2);
    await blocked;
    expect(admitted).toBe(true);
    expect(q.depth).toBe(1);

    // Repeated ack of the cleared batch cannot consume the next batch.
    expect(q.ack(b1)).toBe(0);
    expect(q.depth).toBe(1);
    expect(q.inFlight).toBeNull();

    // Pin a new batch, then enqueue another item: pinned batch does not grow.
    const b2 = q.nextBatch(1, 2)!;
    expect(b2.firstIndex).toBe(3);
    expect(b2.count).toBe(1);
    await q.enqueue(4, new Uint8Array([4]));
    expect(q.depth).toBe(2);
    expect(q.nextBatch(2, 1000)).toBe(b2);
    expect(q.nextBatch(2, 1000)!.count).toBe(1);

    // Stale b1 ack still cannot clear b2's prefix.
    expect(q.ack(b1)).toBe(0);
    expect(q.depth).toBe(2);
    expect(q.ack(b2)).toBe(1);
    expect(q.depth).toBe(1);
    expect(q.ack(b2)).toBe(0);
    expect(q.depth).toBe(1);

    const b3 = q.nextBatch(2, 1000)!;
    expect(b3.firstIndex).toBe(4);
    expect(q.ack(b3)).toBe(1);
    expect(q.depth).toBe(0);
    expect(q.nextBatch(50, 1000)).toBeNull();
  });

  test("listMinus: Haskell Data.List.\\\\ removes one Host occurrence, preserves order", () => {
    expect(listMinus([1, 2, 3, 2], [2], Object.is)).toEqual([1, 3, 2]);
    const a: Host = { hostname: "127.0.0.1", port: 5001 };
    const b: Host = { hostname: "127.0.0.1", port: 5002 };
    expect(listMinus([a, b], [a], hostsEqual)).toEqual([b]);
  });
});

// ---------------------------------------------------------------------------
// 2. Two live network instances: batched signed message exchange + put count
// ---------------------------------------------------------------------------

describe("etcd network broadcast v2 against a local etcd", () => {
  test("two TS instances exchange signed batches both ways; one Raft write per batch", async () => {
    const fx = await makeFixture("exchange");
    const hostA: Host = { hostname: "127.0.0.1", port: 45001 };
    const hostB: Host = { hostname: "127.0.0.1", port: 45002 };
    const a = startHarness(fx, "exchange-a", hostA, { batchDelayMs: 25 });
    const b = startHarness(fx, "exchange-b", hostB, { batchDelayMs: 25 });
    try {
      const tagA = hostToString(hostA);
      const tagB = hostToString(hostB);
      await waitUntil("both peers connected and version matched", () => {
        const ta = tags(a.events);
        const tb = tags(b.events);
        return (
          ta.includes("NetworkConnected") &&
          ta.includes(`PeerConnected:${tagB}`) &&
          tb.includes("NetworkConnected") &&
          tb.includes(`PeerConnected:${tagA}`) &&
          a.logs.some((line) => line.startsWith("event=net_version_match")) &&
          b.logs.some((line) => line.startsWith("event=net_version_match"))
        );
      });

      // -- A -> B burst of 5 signed messages in one batch ------------------
      const aBurst = [1n, 2n, 3n, 4n, 5n].map((n) => signedAck(ALICE_KEY, ALICE_PARTY, n));
      const revBeforeA = (await fx.client.range(ETCD_VERSION_KEY)).revision;
      const putsBeforeA = a.net.stats.puts;
      const batchesBeforeA = a.net.stats.batches;
      await Promise.all(aBurst.map((msg) => a.net.broadcast(msg)));
      await waitUntil(
        "A burst delivered to A and B",
        () =>
          aBurst.every((_, i) => hasAck(b.delivered, BigInt(i + 1), ALICE_PARTY)) &&
          aBurst.every((_, i) => hasAck(a.delivered, BigInt(i + 1), ALICE_PARTY)),
      );
      expect(receivedAcks(b.delivered, ALICE_PARTY)).toEqual([1n, 2n, 3n, 4n, 5n]);
      expect(receivedAcks(a.delivered, ALICE_PARTY)).toEqual([1n, 2n, 3n, 4n, 5n]);
      expect(a.net.stats.puts - putsBeforeA).toBe(1);
      expect(a.net.stats.batches - batchesBeforeA).toBe(1);
      expect(b.net.stats.puts).toBe(0);
      expect((await fx.client.range(ETCD_VERSION_KEY)).revision - revBeforeA).toBe(1n);

      const kvA = await fx.client.get(msgKey(tagA));
      expect(kvA).not.toBeNull();
      expect(kvA!.value[0]).toBe(0x9f);
      expect(kvA!.value[kvA!.value.length - 1]).toBe(0xff);
      expect(hexOf(kvA!.value)).toBe(hexOf(batchValue(aBurst.map(encodeSigned))));
      const rawA = decodeBatchValueWithSlices(kvA!.value, decodeSigned);
      expect(rawA.batch).toBe(true);
      expect(rawA.slices.map((item) => hexOf(item))).toEqual(
        aBurst.map((msg) => hexOf(encodeSigned(msg))),
      );
      expect(rawA.decoded.map(ackSnapshot)).toEqual([1n, 2n, 3n, 4n, 5n]);
      const decodedA = decodeBatchValue(kvA!.value, decodeSigned);
      expect(decodedA.map(ackSnapshot)).toEqual([1n, 2n, 3n, 4n, 5n]);
      expect(
        a.logs.filter((line) => line.startsWith("event=net_broadcast_put")),
      ).toHaveLength(1);
      expect(a.logs.some((line) => line.startsWith("event=net_deliver"))).toBe(true);

      // -- B -> A burst of 3 signed messages in one batch ------------------
      const bBurst = [101n, 102n, 103n].map((n) => signedAck(BOB_KEY, BOB_PARTY, n));
      const revBeforeB = (await fx.client.range(ETCD_VERSION_KEY)).revision;
      const putsBeforeB = b.net.stats.puts;
      await Promise.all(bBurst.map((msg) => b.net.broadcast(msg)));
      await waitUntil(
        "B burst delivered to A and B",
        () =>
          bBurst.every((_, i) => hasAck(a.delivered, BigInt(101 + i), BOB_PARTY)) &&
          bBurst.every((_, i) => hasAck(b.delivered, BigInt(101 + i), BOB_PARTY)),
      );
      expect(receivedAcks(a.delivered, BOB_PARTY)).toEqual([101n, 102n, 103n]);
      expect(receivedAcks(b.delivered, BOB_PARTY)).toEqual([101n, 102n, 103n]);
      expect(b.net.stats.puts - putsBeforeB).toBe(1);
      expect((await fx.client.range(ETCD_VERSION_KEY)).revision - revBeforeB).toBe(1n);
      const kvB = await fx.client.get(msgKey(tagB));
      expect(kvB).not.toBeNull();
      expect(hexOf(kvB!.value)).toBe(hexOf(batchValue(bBurst.map(encodeSigned))));
      expect(decodeBatchValue(kvB!.value, decodeSigned).map(ackSnapshot)).toEqual([
        101n,
        102n,
        103n,
      ]);

      // -- 55 messages under maxCount 50 => 2 batches => 2 Raft writes -----
      const many = Array.from({ length: 55 }, (_, i) =>
        signedAck(ALICE_KEY, ALICE_PARTY, BigInt(201 + i)),
      );
      const revBeforeMany = (await fx.client.range(ETCD_VERSION_KEY)).revision;
      const putsBeforeMany = a.net.stats.puts;
      const batchesBeforeMany = a.net.stats.batches;
      await Promise.all(many.map((msg) => a.net.broadcast(msg)));
      await waitUntil(
        "55-message burst delivered to B",
        () => many.every((_, i) => hasAck(b.delivered, BigInt(201 + i), ALICE_PARTY)),
        20000,
      );
      expect(a.net.stats.puts - putsBeforeMany).toBe(2);
      expect(a.net.stats.batches - batchesBeforeMany).toBe(2);
      expect((await fx.client.range(ETCD_VERSION_KEY)).revision - revBeforeMany).toBe(2n);
      expect(receivedAcks(b.delivered, ALICE_PARTY)).toEqual([
        1n,
        2n,
        3n,
        4n,
        5n,
        ...many.map((_, i) => BigInt(201 + i)),
      ]);
      // The final batch is 251..255 (55 = 50 + 5) and it is one CBOR list.
      const kvALast = await fx.client.get(msgKey(tagA));
      expect(kvALast).not.toBeNull();
      const rawLast = decodeBatchValueWithSlices(kvALast!.value, decodeSigned);
      expect(rawLast.batch).toBe(true);
      expect(rawLast.slices).toHaveLength(5);
      expect(
        decodeBatchValue(kvALast!.value, decodeSigned).map(ackSnapshot),
      ).toEqual([251n, 252n, 253n, 254n, 255n]);

      // -- Legacy single-message value still delivered ----------------------
      const legacyHost = "127.0.0.1:45999";
      const legacy = signedAck(ALICE_KEY, ALICE_PARTY, 999n);
      await fx.client.put(msgKey(legacyHost), encodeSigned(legacy));
      await waitUntil(
        "legacy single message delivered to both",
        () =>
          hasAck(a.delivered, 999n, ALICE_PARTY) && hasAck(b.delivered, 999n, ALICE_PARTY),
      );
      expect(
        a.logs.some(
          (line) =>
            line.startsWith("event=net_deliver") && line.includes(`key=msg-${legacyHost}`),
        ),
      ).toBe(true);

      // -- Malformed value logs a decode failure and watch continues -------
      await fx.client.put(msgKey("127.0.0.1:45998"), Uint8Array.from([0xff]));
      await waitUntil(
        "decode failure logged",
        () =>
          a.logs.some((line) => line.startsWith("event=net_decode_failed")) ||
          b.logs.some((line) => line.startsWith("event=net_decode_failed")),
      );
      expect(a.net.stats.decodeErrors + b.net.stats.decodeErrors).toBeGreaterThanOrEqual(1);
    } finally {
      await stopAll([a, b]);
      await fx.dispose();
    }
  });

  // -----------------------------------------------------------------------
  // 3. Alive leases + connectivity event sequence (no reconnect storm)
  // -----------------------------------------------------------------------

  test("alive leases emit connectivity once per change; lease revoke/refresh recovers", async () => {
    const fx = await makeFixture("connectivity");
    const hostA: Host = { hostname: "127.0.0.1", port: 45101 };
    const hostB: Host = { hostname: "127.0.0.1", port: 45102 };
    const tagA = hostToString(hostA);
    const tagB = hostToString(hostB);
    const a = startHarness(fx, "conn-a", hostA, { pollIntervalMs: 40, retryDelayMs: 40 });
    let b: Harness | null = null;
    let b2: Harness | null = null;
    try {
      b = startHarness(fx, "conn-b", hostB, { pollIntervalMs: 40, retryDelayMs: 40 });
      await waitUntil("both peers connected", () => {
        const ta = tags(a.events);
        const tb = tags(b!.events);
        return (
          ta.includes("NetworkConnected") &&
          ta.includes(`PeerConnected:${tagB}`) &&
          tb.includes("NetworkConnected") &&
          tb.includes(`PeerConnected:${tagA}`)
        );
      });
      const expectedA = ["NetworkConnected", `PeerConnected:${tagB}`];
      const expectedB = ["NetworkConnected", `PeerConnected:${tagA}`];
      expect(tags(a.events)).toEqual(expectedA);
      expect(tags(b.events)).toEqual(expectedB);

      // Several poll cycles pass with no membership change: no new events.
      const keepBeforeA = a.net.alivePoller!.stats.keepAlives;
      await Bun.sleep(320);
      expect(a.net.alivePoller!.stats.keepAlives).toBeGreaterThan(keepBeforeA);
      expect(tags(a.events)).toEqual(expectedA);
      expect(tags(b.events)).toEqual(expectedB);

      const aliveRes = await fx.client.range(ETCD_ALIVE_RANGE.key, {
        rangeEnd: ETCD_ALIVE_RANGE.rangeEnd,
      });
      expect(aliveRes.kvs.map((kv) => kv.keyText).sort()).toEqual(
        [aliveKey(tagA), aliveKey(tagB)].sort(),
      );
      for (const kv of aliveRes.kvs) {
        const decoded = decodeHostCbor(kv.value);
        expect(decoded).toEqual(kv.keyText === aliveKey(tagA) ? hostA : hostB);
      }

      // Clean stop revokes the lease: alive-<B> disappears and A sees one
      // PeerDisconnected (retries/poll cycles add nothing).
      await b.stop();
      b = null;
      await waitUntil("A sees B disconnect", () =>
        tags(a.events).includes(`PeerDisconnected:${tagB}`),
      );
      await Bun.sleep(280);
      expect(tags(a.events)).toEqual([
        "NetworkConnected",
        `PeerConnected:${tagB}`,
        `PeerDisconnected:${tagB}`,
      ]);
      expect(countTag(tags(a.events), `PeerDisconnected:${tagB}`)).toBe(1);
      const aliveAfterStop = await fx.client.range(ETCD_ALIVE_RANGE.key, {
        rangeEnd: ETCD_ALIVE_RANGE.rangeEnd,
      });
      expect(aliveAfterStop.kvs.map((kv) => kv.keyText)).toEqual([aliveKey(tagA)]);

      // Restart B (slow poll so the lease-revoke gap below is observable on A).
      b2 = startHarness(fx, "conn-b2", hostB, { pollIntervalMs: 250, retryDelayMs: 40 });
      await waitUntil("A sees B reconnect", () =>
        countTag(tags(a.events), `PeerConnected:${tagB}`) === 2,
      );
      await waitUntil("B2 sees A", () =>
        tags(b2!.events).includes(`PeerConnected:${tagA}`) &&
        tags(b2!.events).includes("NetworkConnected"),
      );
      expect(tags(a.events)).toEqual([
        "NetworkConnected",
        `PeerConnected:${tagB}`,
        `PeerDisconnected:${tagB}`,
        `PeerConnected:${tagB}`,
      ]);
      expect(tags(b2.events)).toEqual(["NetworkConnected", `PeerConnected:${tagA}`]);
      await Bun.sleep(600);
      expect(tags(a.events)).toHaveLength(4);
      expect(tags(b2.events)).toEqual(["NetworkConnected", `PeerConnected:${tagA}`]);

      // Expired lease: revoke B2's lease externally while it sleeps between
      // keep-alives; A sees the alive key vanish, B2's keep-alive returns TTL
      // 0 and it acquires a fresh lease + alive key; A sees it again once.
      const lease = b2.net.alivePoller!.activeLeaseId;
      expect(lease).not.toBeNull();
      await Bun.sleep(60);
      await fx.client.leaseRevoke(lease!);
      await waitUntil(
        "A sees expired-lease peer disappear",
        () => countTag(tags(a.events), `PeerDisconnected:${tagB}`) === 2,
        3000,
      );
      await waitUntil(
        "A sees refreshed lease peer reappear",
        () => countTag(tags(a.events), `PeerConnected:${tagB}`) === 3,
        3000,
      );
      expect(tags(a.events)).toEqual([
        "NetworkConnected",
        `PeerConnected:${tagB}`,
        `PeerDisconnected:${tagB}`,
        `PeerConnected:${tagB}`,
        `PeerDisconnected:${tagB}`,
        `PeerConnected:${tagB}`,
      ]);
      expect(b2.net.alivePoller!.stats.lowTtl).toBeGreaterThanOrEqual(1);
      expect(tags(b2.events)).toEqual(["NetworkConnected", `PeerConnected:${tagA}`]);
      await Bun.sleep(300);
      expect(tags(a.events)).toHaveLength(6);
    } finally {
      await stopAll([a, b, b2]);
      await fx.dispose();
    }
  });

  // -----------------------------------------------------------------------
  // 4. Version key CAS race / mismatch / decode-failure behaviour
  // -----------------------------------------------------------------------

  test("version CAS race emits VersionMismatch once with winner version; corrupt value -> null", async () => {
    const fx = await makeFixture("version");
    const hostA: Host = { hostname: "127.0.0.1", port: 45201 };
    const hostB: Host = { hostname: "127.0.0.1", port: 45202 };
    const hostC: Host = { hostname: "127.0.0.1", port: 45203 };
    const hostD: Host = { hostname: "127.0.0.1", port: 45204 };
    let a: Harness | null = null;
    let b: Harness | null = null;
    let c: Harness | null = null;
    let d: Harness | null = null;
    try {
      a = startHarness(fx, "version-a", hostA, { protocolVersion: 1n, pollIntervalMs: 80 });
      b = startHarness(fx, "version-b", hostB, { protocolVersion: 2n, pollIntervalMs: 80 });
      await waitUntil("both version checks settled", () => {
        const done = (h: Harness): boolean =>
          h.logs.some(
            (line) =>
              line.startsWith("event=net_version_match") ||
              line.startsWith("event=net_version_mismatch"),
          );
        return done(a!) && done(b!);
      });

      const mismatchA = a.events.filter((event) => event.kind === "VersionMismatch");
      const mismatchB = b.events.filter((event) => event.kind === "VersionMismatch");
      expect(mismatchA.length + mismatchB.length).toBe(1);
      const kvBefore = await fx.client.get(ETCD_VERSION_KEY);
      expect(kvBefore).not.toBeNull();
      const winnerVersion = decodeProtocolVersionCbor(kvBefore!.value);
      expect([1n, 2n]).toContainEqual(winnerVersion);

      const mismatch = mismatchA[0] ?? mismatchB[0]!;
      expect(mismatch.kind).toBe("VersionMismatch");
      if (mismatch.kind !== "VersionMismatch") throw new Error("unreachable");
      expect(mismatch.theirVersion).toBe(winnerVersion);
      const loserVersion = mismatch.ourVersion;
      expect(loserVersion).not.toBe(winnerVersion);
      expect([1n, 2n]).toContainEqual(loserVersion);

      const winner = winnerVersion === 1n ? a : b;
      const loser = winnerVersion === 1n ? b : a;
      expect(
        winner.logs.some(
          (line) => line.startsWith("event=net_version_match") && line.includes("created=true"),
        ),
      ).toBe(true);
      expect(loser.events.filter((event) => event.kind === "VersionMismatch")).toHaveLength(1);
      expect(
        loser.logs.some((line) => line.startsWith("event=net_version_mismatch")),
      ).toBe(true);
      expect(
        loser.logs.some(
          (line) =>
            line.startsWith("event=net_version_mismatch") &&
            line.includes(`their_version=${winnerVersion.toString()}`),
        ),
      ).toBe(true);

      // Existing key + different version: read-only mismatch, no overwrite.
      c = startHarness(fx, "version-c", hostC, { protocolVersion: 3n, pollIntervalMs: 80 });
      await waitUntil("C mismatch event", () =>
        c!.events.some((event) => event.kind === "VersionMismatch"),
      );
      const cMismatch = c.events.find((event) => event.kind === "VersionMismatch");
      expect(cMismatch?.kind).toBe("VersionMismatch");
      if (cMismatch?.kind === "VersionMismatch") {
        expect(cMismatch.ourVersion).toBe(3n);
        expect(cMismatch.theirVersion).toBe(winnerVersion);
      }
      const kvAfterC = await fx.client.get(ETCD_VERSION_KEY);
      expect(hexOf(kvAfterC!.value)).toBe(hexOf(kvBefore!.value));
      expect(kvAfterC!.modRevision).toBe(kvBefore!.modRevision);

      // Corrupt version value: decode failure -> VersionMismatch with null.
      const garbage = Uint8Array.from([0xff]);
      await fx.client.put(ETCD_VERSION_KEY, garbage);
      const kvGarbage = await fx.client.get(ETCD_VERSION_KEY);
      expect(hexOf(kvGarbage!.value)).toBe("ff");
      d = startHarness(fx, "version-d", hostD, { protocolVersion: winnerVersion, pollIntervalMs: 80 });
      await waitUntil("D mismatch null event", () =>
        d!.events.some(
          (event) => event.kind === "VersionMismatch" && event.theirVersion === null,
        ),
      );
      const dMismatch = d.events.find((event) => event.kind === "VersionMismatch");
      expect(dMismatch?.kind).toBe("VersionMismatch");
      if (dMismatch?.kind === "VersionMismatch") {
        expect(dMismatch.ourVersion).toBe(winnerVersion);
        expect(dMismatch.theirVersion).toBeNull();
      }
      expect(
        d.logs.some(
          (line) =>
            line.startsWith("event=net_version_decode_failed") &&
            line.includes("key=version") &&
            line.includes("value=ff"),
        ),
      ).toBe(true);
      const kvAfterD = await fx.client.get(ETCD_VERSION_KEY);
      expect(hexOf(kvAfterD!.value)).toBe("ff");
      expect(kvAfterD!.modRevision).toBe(kvGarbage!.modRevision);
    } finally {
      await stopAll([a, b, c, d]);
      await fx.dispose();
    }
  });

  // -----------------------------------------------------------------------
  // 5. Compaction + replay from lost / persisted last-known revision
  // -----------------------------------------------------------------------

  test("compaction cancels a lost-state watch into fresh revisions; persisted revision resumes/catches up", async () => {
    const fx = await makeFixture("replay");
    const hostA: Host = { hostname: "127.0.0.1", port: 45301 };
    const hostB: Host = { hostname: "127.0.0.1", port: 45302 };
    const tagA = hostToString(hostA);
    const tagB = hostToString(hostB);
    const readerDir = join(fx.root, "replay-reader-state");
    const revFile = join(readerDir, "last-known-revision");
    const a = startHarness(fx, "replay-a", hostA, { pollIntervalMs: 100, batchDelayMs: 0 });
    let reader: Harness | null = null;
    try {
      reader = startHarness(fx, "replay-b", hostB, {
        pollIntervalMs: 100,
        batchDelayMs: 0,
        persistenceDir: readerDir,
      });
      await waitUntil("writer + reader connected", () => {
        const ta = tags(a.events);
        const tr = tags(reader!.events);
        return (
          ta.includes("NetworkConnected") &&
          ta.includes(`PeerConnected:${tagB}`) &&
          tr.includes("NetworkConnected") &&
          tr.includes(`PeerConnected:${tagA}`)
        );
      });

      // Sequential single-message sends: each is its own batch/Raft revision.
      const sendAndWaitSelf = async (n: bigint): Promise<void> => {
        await a.net.broadcast(signedAck(ALICE_KEY, ALICE_PARTY, n));
        await waitUntil(`A self-deliver ${n}`, () => hasAck(a.delivered, n, ALICE_PARTY), 8000);
      };

      for (let n = 1n; n <= 5n; n++) await sendAndWaitSelf(n);
      await waitUntil("reader received 1..5", () =>
        [1n, 2n, 3n, 4n, 5n].every((n) => hasAck(reader!.delivered, n, ALICE_PARTY)),
      );
      expect(existsSync(revFile)).toBe(true);
      expect(readLastKnownRevision(revFile)).toBeGreaterThan(0n);

      // Stop the reader; write messages 6..60 while it is offline.
      await reader.stop();
      reader = null;
      for (let n = 6n; n <= 30n; n++) await sendAndWaitSelf(n);
      const revMid = (await fx.client.range(ETCD_VERSION_KEY)).revision;
      for (let n = 31n; n <= 60n; n++) await sendAndWaitSelf(n);
      await waitUntil("A self-deliver 60", () => hasAck(a.delivered, 60n, ALICE_PARTY), 8000);
      expect(a.net.stats.puts).toBe(60); // 60 messages == 60 single-batch puts

      // Compact at the revision after message 30: messages <= 30 are gone.
      await fx.client.compact(revMid);

      // Lost local state: remove the persisted last-known revision.
      unlinkSync(revFile);
      expect(readLastKnownRevision(revFile)).toBe(0n);
      reader = startHarness(fx, "replay-b2", hostB, {
        pollIntervalMs: 100,
        batchDelayMs: 0,
        persistenceDir: readerDir,
      });
      await waitUntil("lost-state reader caught up through 60", () =>
        hasAck(reader!.delivered, 60n, ALICE_PARTY),
        15000,
      );
      await Bun.sleep(80);
      const replayed = receivedAcks(reader.delivered, ALICE_PARTY);
      expect(reader.net.stats.compactions).toBeGreaterThanOrEqual(1);
      expect(replayed.length).toBeGreaterThan(0);
      const first = replayed[0]!;
      expect(first).toBeGreaterThan(25n); // compacted-away history was not replayed
      expect(first).toBeLessThanOrEqual(60n);
      expect(replayed).toEqual(
        Array.from({ length: Number(60n - first) + 1 }, (_, i) => first + BigInt(i)),
      );
      expect(reader.logs.some((line) => line.startsWith("event=net_deliver"))).toBe(true);

      // Fresh message 61 reaches the caught-up reader and persists its revision.
      await sendAndWaitSelf(61n);
      await waitUntil("lost-state reader gets 61", () =>
        hasAck(reader!.delivered, 61n, ALICE_PARTY),
      );
      const kv61 = await fx.client.get(msgKey(tagA));
      expect(kv61).not.toBeNull();
      const msg61Rev = kv61!.modRevision;
      await waitUntil("revision file persisted through 61", () =>
        readLastKnownRevision(revFile) >= msg61Rev,
      );

      // Restart with the persisted revision: no replay of 1..61.
      await reader.stop();
      reader = startHarness(fx, "replay-b3", hostB, {
        pollIntervalMs: 100,
        batchDelayMs: 0,
        persistenceDir: readerDir,
      });
      await waitUntil("persisted-revision reader connected", () =>
        tags(reader!.events).includes("NetworkConnected"),
      );
      await Bun.sleep(300);
      expect(receivedAcks(reader.delivered, ALICE_PARTY)).toEqual([]);

      await sendAndWaitSelf(62n);
      await waitUntil("persisted-revision reader gets 62", () =>
        hasAck(reader!.delivered, 62n, ALICE_PARTY),
      );
      await Bun.sleep(80);
      expect(receivedAcks(reader.delivered, ALICE_PARTY)).toEqual([62n]);
      expect(readLastKnownRevision(revFile)).toBeGreaterThan(msg61Rev);
      await reader.stop();
      reader = null;

      // Offline catch-up: write 63 while stopped, restart with persisted file.
      await sendAndWaitSelf(63n);
      reader = startHarness(fx, "replay-b4", hostB, {
        pollIntervalMs: 100,
        batchDelayMs: 0,
        persistenceDir: readerDir,
      });
      await waitUntil("catch-up reader gets 63", () =>
        hasAck(reader!.delivered, 63n, ALICE_PARTY),
        8000,
      );
      await Bun.sleep(200);
      expect(receivedAcks(reader.delivered, ALICE_PARTY)).toEqual([63n]);
    } finally {
      await stopAll([a, reader]);
      await fx.dispose();
    }
  });

  // -----------------------------------------------------------------------
  // 6. checkVersionOnce direct (CAS loser reads winner value, no overwrite)
  // -----------------------------------------------------------------------

  test("checkVersionOnce: creates absent key, or reads existing value with no write", async () => {
    const fx = await makeFixture("versiononce");
    try {
      // Absent: creates at mod_revision 0.
      const first = await checkVersionOnce(fx.client, 2n);
      expect(first).toEqual({ kind: "matching", created: true });
      const kv = await fx.client.get(ETCD_VERSION_KEY);
      expect(decodeProtocolVersionCbor(kv!.value)).toBe(2n);
      const revAfterFirst = kv!.modRevision;

      // Existing equal: matching, created false, key untouched.
      const same = await checkVersionOnce(fx.client, 2n);
      expect(same).toEqual({ kind: "matching", created: false });
      // Existing different: mismatch with stored version, key untouched.
      const diff = await checkVersionOnce(fx.client, 7n);
      expect(diff).toEqual({ kind: "mismatch", theirVersion: 2n });
      const kvAfter = await fx.client.get(ETCD_VERSION_KEY);
      expect(kvAfter!.modRevision).toBe(revAfterFirst);
      expect(decodeProtocolVersionCbor(kvAfter!.value)).toBe(2n);

      // Corrupt stored value: mismatch with null + decode failure detail.
      await fx.client.put(ETCD_VERSION_KEY, Uint8Array.from([0xff]));
      const bad = await checkVersionOnce(fx.client, 2n);
      expect(bad.kind).toBe("mismatch");
      if (bad.kind === "mismatch") {
        expect(bad.theirVersion).toBeNull();
        expect(bad.valueHex).toBe("ff");
        expect(bad.decodeError).toBeDefined();
      }
    } finally {
      await fx.dispose();
    }
  });
});
