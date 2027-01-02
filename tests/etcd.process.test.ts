/**
 * Slice 30 — etcd subprocess acceptance suite.
 *
 * What this file proves:
 *  1. Flag table parity with hydra-node 2.5.0 (`Hydra.Network.Etcd.etcdCmd`):
 *     exact flag order + values, `--name` advertise, `--data-dir`
 *     persistenceDir/etcd/<sha256(cbor(bytes) of clusterPeers)>, peer + advertise
 *     URLs, client port formula 2379 + listenPort - 5001 (Word16 wrap),
 *     `--listen-client-http-urls http://127.0.0.1:0`, token hydra-network-1,
 *     `--initial-cluster` advertise-first peer list; default compaction env.
 *  2. One-node embedded spawn: binary installed to persistenceDir/bin/etcd (0700,
 *     pinned sha256, path containing spaces), real `/proc/<pid>/cmdline` equals
 *     the flag table, etcd answers a health request (`GET /health` on the random
 *     HTTP listener parsed from stderr), member list reports the derived client
 *     port and a TCP listener is actually bound there, graceful SIGINT stop.
 *  3. Two-node initial-cluster cluster: both members alive and visible in
 *     `/v3/cluster/member/list`, distinct per-node data-dir hashes (advertise-first
 *     order), both stopped cleanly.
 *  4. `--use-system-etcd`: PATH stub `etcd` is executed with the same flags and
 *     no embedded binary is installed; a PATH without etcd fails `etcd_not_found`.
 *  5. `scripts/fetch-etcd.sh --check` confirms the pinned binary hash and the
 *     NOTICE/LICENSE are recorded; pinned `retryOnBusyExecutable` 21-attempt rule.
 *
 * Oracle: cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0) Hydra/Network/Etcd.hs + EtcdBinary.hs (slice research fetch
 * 2/2 HTTP 200), Hydra/Network/Types.hs, test/Hydra/Network/EtcdBinarySpec.hs.
 * etcd release v3.6.6 linux-amd64: tarball 887afaa4..., binary e3d7d295..., license
 * cfc7749b..., all re-verified from github.com/etcd-io/etcd at fetch time.
 */
import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createConnection, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  ETCD_BINARY_SHA256,
  ETCD_DEFAULT_ENV,
  ETCD_LICENSE_SHA256,
  ETCD_TARBALL_SHA256,
  ETCD_VERSION,
  EtcdProcess,
  EtcdProcessError,
  clusterPeers,
  etcdArgv,
  etcdAssetPath,
  etcdChildEnv,
  etcdClusterPeersHash,
  etcdDataDir,
  etcdFlags,
  getClientPort,
  installEmbeddedEtcd,
  peerPortToClientPort,
  resolveSystemEtcd,
  retryOnBusyExecutable,
  type EtcdFlag,
  type EtcdNetworkConfig,
} from "../src/network/etcdProcess";

const REPO_ROOT = join(import.meta.dir, "..");

/** The nine flags from Hydra.Network.Etcd etcdCmd, in exact order. */
const SPEC_FLAG_NAMES: readonly string[] = [
  "--name",
  "--data-dir",
  "--listen-peer-urls",
  "--initial-advertise-peer-urls",
  "--listen-client-urls",
  "--listen-client-http-urls",
  "--advertise-client-urls",
  "--initial-cluster-token",
  "--initial-cluster",
];

/**
 * Frozen vector: sha256 over CBOR byte-string(utf8(clusterPeers)) for
 * "127.0.0.1:5101=http://127.0.0.1:5101,127.0.0.1:5102=http://127.0.0.1:5102".
 * CBOR definite header 0x58 0x49 precedes the 73 UTF-8 bytes (not plain sha256
 * of the text, which is 95788ad1...):
 * sha256(5849 3132372e...35313032) = b28776f7...
 */
const FROZEN_CLUSTER_PEERS =
  "127.0.0.1:5101=http://127.0.0.1:5101,127.0.0.1:5102=http://127.0.0.1:5102";
const FROZEN_CLUSTER_PEERS_HASH =
  "b28776f71156ef76b4a06bd65dd5f87bb6a3d9b396d3eeeaf2888f77376b944d";

function fixedConfig(overrides: Partial<EtcdNetworkConfig> = {}): EtcdNetworkConfig {
  return {
    persistenceDir: "/tmp/hydra-ts-etcd-fixed",
    listen: { hostname: "127.0.0.1", port: 5101 },
    advertise: { hostname: "127.0.0.1", port: 5101 },
    peers: [{ hostname: "127.0.0.1", port: 5102 }],
    whichEtcd: "EmbeddedEtcd",
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Process / port helpers
// ---------------------------------------------------------------------------

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `hydra-ts-etcd-${label}-`));
}

/** Try binding a TCP listener on 127.0.0.1:port; true when it was free. */
function tryBind(port: number): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const server = createServer();
    server.once("error", () => resolve(false));
    server.listen({ port, host: "127.0.0.1", exclusive: true }, () => {
      server.close(() => resolve(true));
    });
  });
}

/** Pick a listen port whose derived etcd client port is also free. */
async function pickPortPair(exclude: readonly number[] = []): Promise<{ listen: number; client: number }> {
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

/** True when a TCP connect succeeds within timeoutMs. */
function tcpReachable(port: number, timeoutMs = 1500): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const socket = createConnection({ host: "127.0.0.1", port });
    let settled = false;
    const finish = (ok: boolean): void => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(ok);
    };
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
    setTimeout(() => finish(false), timeoutMs);
  });
}

async function captureError(action: () => Promise<unknown>): Promise<unknown> {
  try {
    await action();
    return null;
  } catch (error) {
    return error;
  }
}

function readProcArgv(pid: number): string[] {
  return readFileSync(`/proc/${pid}/cmdline`, "utf8")
    .split("\u0000")
    .filter((part) => part.length > 0);
}

interface MemberListResponse {
  readonly members: ReadonlyArray<{
    readonly name: string;
    readonly peerURLs: readonly string[];
    readonly clientURLs: readonly string[];
  }>;
}

async function memberList(httpBaseUrl: string): Promise<MemberListResponse> {
  const response = await fetch(`${httpBaseUrl}/v3/cluster/member/list`, {
    method: "POST",
    body: "{}",
    signal: AbortSignal.timeout(3000),
  });
  expect(response.status).toBe(200);
  return (await response.json()) as MemberListResponse;
}

function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

// ---------------------------------------------------------------------------
// 1. Pure mapping: Hydra.Network.Etcd etcdCmd flag table
// ---------------------------------------------------------------------------

describe("etcd flag mapping (hydra-node 2.5.0 Network.Etcd parity)", () => {
  test("client port formula: 2379 + listenPort - 5001", () => {
    expect(peerPortToClientPort(5001)).toBe(2379);
    expect(peerPortToClientPort(5101)).toBe(2479);
    expect(peerPortToClientPort(6001)).toBe(3379);
    expect(peerPortToClientPort(12345)).toBe(2379 + 12345 - 5001);
    for (const listen of [5001, 5002, 5101, 65535]) {
      expect(peerPortToClientPort(listen)).toBe(2379 + listen - 5001);
    }
    // Haskell PortNumber is Word16: 2379 + 100 - 5001 wraps to 63014.
    expect(peerPortToClientPort(100)).toBe(63014);
    expect(getClientPort(fixedConfig())).toBe(2479);
    expect(getClientPort(fixedConfig({ listen: { hostname: "0.0.0.0", port: 5001 } }))).toBe(2379);
  });

  test("clusterPeers = advertise=url,peer=url (advertise first; null advertise falls back to listen)", () => {
    expect(clusterPeers(fixedConfig())).toBe(FROZEN_CLUSTER_PEERS);
    // Advertise nullable (RunOptions default): effective advertise = listen.
    const c = fixedConfig({ advertise: null });
    expect(clusterPeers(c)).toBe(FROZEN_CLUSTER_PEERS);
    expect(etcdFlags(c)[0]).toEqual({ flag: "--name", value: "127.0.0.1:5101" });
    // Advertise host may differ from listen (NAT / port map).
    const mapped = fixedConfig({ advertise: { hostname: "10.0.0.7", port: 6001 } });
    expect(clusterPeers(mapped)).toBe(
      "10.0.0.7:6001=http://10.0.0.7:6001,127.0.0.1:5102=http://127.0.0.1:5102",
    );
    // No peers: only the advertise member.
    expect(clusterPeers(fixedConfig({ peers: [] }))).toBe("127.0.0.1:5101=http://127.0.0.1:5101");
  });

  test("data-dir = persistenceDir/etcd/sha256(CBOR byte-string(clusterPeers))", () => {
    expect(etcdClusterPeersHash(FROZEN_CLUSTER_PEERS)).toBe(FROZEN_CLUSTER_PEERS_HASH);
    // Not plain sha256 of the UTF-8 bytes (toCBOR adds the CBOR header).
    const plain = createHash("sha256").update(new TextEncoder().encode(FROZEN_CLUSTER_PEERS)).digest("hex");
    expect(plain).not.toBe(FROZEN_CLUSTER_PEERS_HASH);
    expect(plain).toBe("95788ad181c03e99387287bd8f12637b560ac4255510585438c5f31b207900b5");
    expect(etcdDataDir(fixedConfig())).toBe(
      join("/tmp/hydra-ts-etcd-fixed", "etcd", FROZEN_CLUSTER_PEERS_HASH),
    );
    // Per-node hash differs when peer order differs (advertise-first list).
    const other = fixedConfig({ advertise: { hostname: "127.0.0.1", port: 5102 }, peers: [{ hostname: "127.0.0.1", port: 5101 }] });
    expect(etcdDataDir(other)).not.toBe(etcdDataDir(fixedConfig()));
  });

  test("flag table matches the spec table (order + values), incl. client port formula", () => {
    const flags = etcdFlags(fixedConfig());
    expect(flags.map((f) => f.flag)).toEqual([...SPEC_FLAG_NAMES]);
    const expected: readonly EtcdFlag[] = [
      { flag: "--name", value: "127.0.0.1:5101" },
      { flag: "--data-dir", value: "/tmp/hydra-ts-etcd-fixed/etcd/" + FROZEN_CLUSTER_PEERS_HASH },
      { flag: "--listen-peer-urls", value: "http://127.0.0.1:5101" },
      { flag: "--initial-advertise-peer-urls", value: "http://127.0.0.1:5101" },
      { flag: "--listen-client-urls", value: "http://127.0.0.1:2479" },
      { flag: "--listen-client-http-urls", value: "http://127.0.0.1:0" },
      { flag: "--advertise-client-urls", value: "http://127.0.0.1:2479" },
      { flag: "--initial-cluster-token", value: "hydra-network-1" },
      { flag: "--initial-cluster", value: FROZEN_CLUSTER_PEERS },
    ];
    expect(flags).toEqual(expected);
    expect(etcdArgv(fixedConfig())).toEqual(expected.flatMap(({ flag, value }) => [flag, value]));
    // Client port formula independently asserted against the flags table.
    expect(flags[4]).toEqual({
      flag: "--listen-client-urls",
      value: `http://127.0.0.1:${2379 + 5101 - 5001}`,
    });
  });

  test("default env: revision auto-compaction keeping 1000 revisions; parent env wins", () => {
    expect(ETCD_DEFAULT_ENV).toEqual({
      ETCD_AUTO_COMPACTION_MODE: "revision",
      ETCD_AUTO_COMPACTION_RETENTION: "1000",
    });
    const merged = etcdChildEnv({
      ETCD_AUTO_COMPACTION_RETENTION: "5",
      HYDRA_TEST_FLAG: "x",
      UNDEFINED_VALUE: undefined,
    });
    expect(merged.ETCD_AUTO_COMPACTION_MODE).toBe("revision");
    expect(merged.ETCD_AUTO_COMPACTION_RETENTION).toBe("5");
    expect(merged.HYDRA_TEST_FLAG).toBe("x");
    expect("UNDEFINED_VALUE" in merged).toBe(false);
  });

  test("pinned etcd release constants (3.6.6, hashes from fetch-etcd.sh)", () => {
    expect(ETCD_VERSION).toBe("3.6.6");
    expect(ETCD_TARBALL_SHA256).toHaveLength(64);
    expect(ETCD_BINARY_SHA256).toHaveLength(64);
    expect(ETCD_LICENSE_SHA256).toHaveLength(64);
  });
});

// ---------------------------------------------------------------------------
// 2. Embedded install + retryOnBusyExecutable (EtcdBinary.hs)
// ---------------------------------------------------------------------------

describe("etcd binary install + retryOnBusyExecutable", () => {
  test("installEmbeddedEtcd writes persistenceDir/bin/etcd (0700, temp+rename, spaces path, restart-safe)", () => {
    const root = tempDir("install");
    try {
      const persistenceDir = join(root, "node state with spaces");
      const target = join(persistenceDir, "bin", "etcd");
      expect(existsSync(target)).toBe(false);
      const installed = installEmbeddedEtcd(persistenceDir);
      expect(installed).toBe(target);
      expect(existsSync(target)).toBe(true);
      expect(existsSync(`${target}.tmp`)).toBe(false);
      expect(statSync(target).mode & 0o777).toBe(0o700);
      expect(sha256File(target)).toBe(ETCD_BINARY_SHA256);
      // Second install replaces the file through the temp path (like installEtcd).
      const again = installEmbeddedEtcd(persistenceDir);
      expect(again).toBe(target);
      expect(existsSync(`${target}.tmp`)).toBe(false);
      expect(sha256File(target)).toBe(ETCD_BINARY_SHA256);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("installEmbeddedEtcd missing asset raises EtcdProcessError asset_missing", async () => {
    const root = tempDir("install-missing");
    try {
      const err = await captureError(async () => {
        installEmbeddedEtcd(join(root, "state"), join(root, "no-such-etcd"));
      });
      expect(err).toBeInstanceOf(EtcdProcessError);
      expect((err as EtcdProcessError).code).toBe("asset_missing");
      expect(existsSync(join(root, "state", "bin"))).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("retryOnBusyExecutable retries ETXTBSY 21 attempts total then throws; other errors once", async () => {
    const busy = Object.assign(new Error("text file busy"), { code: "ETXTBSY", errno: 26 });
    let attempts = 0;
    const err = await captureError(() =>
      retryOnBusyExecutable(() => {
        attempts += 1;
        throw busy;
      }),
    );
    expect(attempts).toBe(21);
    expect(err).toBeInstanceOf(Error);
    expect((err as { code?: string }).code).toBe("ETXTBSY");

    let nonBusyAttempts = 0;
    const nonBusy = await captureError(() =>
      retryOnBusyExecutable(() => {
        nonBusyAttempts += 1;
        throw new Error("boom");
      }),
    );
    expect(nonBusyAttempts).toBe(1);
    expect((nonBusy as Error).message).toBe("boom");

    // Success after a transient busy error returns the value.
    let transientAttempts = 0;
    const value = await retryOnBusyExecutable(() => {
      transientAttempts += 1;
      if (transientAttempts === 1) throw busy;
      return "ok";
    });
    expect(value).toBe("ok");
    expect(transientAttempts).toBe(2);
  }, 5000);
});

// ---------------------------------------------------------------------------
// 3. Spawned etcd: one-node, two-node, system PATH stub
// ---------------------------------------------------------------------------

describe("spawned etcd subprocess", () => {
  test(
    "one-node embedded etcd: health request, actual argv matches flags table, client port formula, clean stop",
    async () => {
      const root = tempDir("one");
      const persistenceDir = join(root, "node state with spaces");
      const { listen, client } = await pickPortPair();
      const cfg: EtcdNetworkConfig = {
        persistenceDir,
        listen: { hostname: "127.0.0.1", port: listen },
        advertise: { hostname: "127.0.0.1", port: listen },
        peers: [],
        whichEtcd: "EmbeddedEtcd",
      };
      const events: string[] = [];
      const proc = new EtcdProcess(cfg, { log: (line) => events.push(line) });
      try {
        await proc.start();
        const pid = proc.pid;
        expect(pid).not.toBeNull();
        expect(pid!).toBeGreaterThan(0);

        // Client port formula asserted both on API and on the real listener.
        expect(proc.clientPort).toBe(2379 + listen - 5001);
        expect(proc.clientPort).toBe(client);
        expect(proc.clientUrl).toBe(`http://127.0.0.1:${client}`);
        expect(await tcpReachable(client)).toBe(true);

        // Flags equal the spec table and are the real spawned argv (/proc).
        expect(proc.flags).toEqual(etcdFlags(cfg));
        expect(proc.flags.map((f) => f.flag)).toEqual([...SPEC_FLAG_NAMES]);
        expect(proc.binaryPath).toBe(join(persistenceDir, "bin", "etcd"));
        expect(readProcArgv(pid!)).toEqual([proc.binaryPath!, ...etcdArgv(cfg)]);
        expect(proc.flags[1]).toEqual({ flag: "--data-dir", value: proc.dataDir });
        expect(proc.flags[4]).toEqual({ flag: "--listen-client-urls", value: `http://127.0.0.1:${client}` });
        expect(proc.flags[5]).toEqual({ flag: "--listen-client-http-urls", value: "http://127.0.0.1:0" });
        expect(proc.flags[6]).toEqual({ flag: "--advertise-client-urls", value: `http://127.0.0.1:${client}` });
        expect(proc.flags[7]).toEqual({ flag: "--initial-cluster-token", value: "hydra-network-1" });
        expect(proc.flags[8]).toEqual({
          flag: "--initial-cluster",
          value: `127.0.0.1:${listen}=http://127.0.0.1:${listen}`,
        });

        // Embedded binary installed with pinned sha256 + 0700; data-dir exists.
        expect(sha256File(proc.binaryPath!)).toBe(ETCD_BINARY_SHA256);
        expect(statSync(proc.binaryPath!).mode & 0o777).toBe(0o700);
        expect(existsSync(proc.dataDir)).toBe(true);

        // Health request against the random HTTP listener.
        expect(proc.httpPort).not.toBeNull();
        expect(proc.httpPort!).toBeGreaterThan(0);
        expect(proc.httpUrl).toBe(`http://127.0.0.1:${proc.httpPort!}`);
        const health = await proc.health();
        expect(health.ok).toBe(true);
        expect(health.status).toBe(200);
        expect(JSON.parse(health.body)).toEqual({ health: "true", reason: "" });

        // Member list reports advertise name, peer URL and formula-derived client URL.
        const list = await memberList(proc.httpUrl!);
        expect(list.members).toHaveLength(1);
        expect(list.members[0]!.name).toBe(`127.0.0.1:${listen}`);
        expect([...list.members[0]!.peerURLs]).toEqual([`http://127.0.0.1:${listen}`]);
        expect([...list.members[0]!.clientURLs]).toEqual([`http://127.0.0.1:${client}`]);

        // Runtime events: install, spawn, ready, health.
        expect(events.some((l) => l.startsWith("event=etcd_install ") && l.includes("ok=true"))).toBe(true);
        expect(events.some((l) => l.startsWith("event=etcd_spawn ") && l.includes(`pid=${pid}`) && l.includes("ok=true"))).toBe(true);
        expect(events.some((l) => l.startsWith("event=etcd_ready ") && l.includes(`client_port=${client}`) && l.includes("ok=true"))).toBe(true);
        expect(events.some((l) => l.startsWith("event=etcd_health ") && l.includes("ok=true"))).toBe(true);

        // Stop kills cleanly: SIGINT, graceful etcd shutdown, listener closed.
        const stopped = await proc.stop();
        expect(stopped.clean).toBe(true);
        expect(stopped.signal).toBe("SIGINT");
        expect(stopped.code).not.toBeNull();
        expect(proc.isAlive()).toBe(false);
        expect(events.some((l) => l.startsWith("event=etcd_stop ") && l.includes("signal=SIGINT") && l.includes("ok=true"))).toBe(true);
        expect(proc.recentStderr().some((line) => line.includes("closed etcd server"))).toBe(true);
        expect((await proc.health()).ok).toBe(false);
        expect(await tcpReachable(client, 400)).toBe(false);
      } finally {
        await proc.stop().catch(() => undefined);
        rmSync(root, { recursive: true, force: true });
      }
    },
    30000,
  );

  test(
    "two-node initial-cluster: both members alive + member list, distinct data-dirs, both stop cleanly",
    async () => {
      const root = tempDir("two");
      const pairA = await pickPortPair();
      const pairB = await pickPortPair([pairA.listen, pairA.client]);
      const hostA = { hostname: "127.0.0.1", port: pairA.listen };
      const hostB = { hostname: "127.0.0.1", port: pairB.listen };
      const cfgA: EtcdNetworkConfig = {
        persistenceDir: join(root, "node-a state with spaces"),
        listen: hostA,
        advertise: hostA,
        peers: [hostB],
        whichEtcd: "EmbeddedEtcd",
      };
      const cfgB: EtcdNetworkConfig = {
        persistenceDir: join(root, "node b state with spaces"),
        listen: hostB,
        advertise: hostB,
        peers: [hostA],
        whichEtcd: "EmbeddedEtcd",
      };
      const eventsA: string[] = [];
      const eventsB: string[] = [];
      const procA = new EtcdProcess(cfgA, { log: (line) => eventsA.push(line) });
      const procB = new EtcdProcess(cfgB, { log: (line) => eventsB.push(line) });
      try {
        // Start both concurrently: a 2-member etcd cluster elects a leader only
        // once both peers are reachable (the HTTP listener announces after that).
        await Promise.all([procA.start(), procB.start()]);
        expect(procA.isAlive()).toBe(true);
        expect(procB.isAlive()).toBe(true);
        expect(procA.pid).not.toBeNull();
        expect(procB.pid).not.toBeNull();

        // Per-node clusterPeers list starts at its own advertise; hash/data-dir differ.
        expect(clusterPeers(cfgA)).toBe(
          `127.0.0.1:${pairA.listen}=http://127.0.0.1:${pairA.listen},` +
            `127.0.0.1:${pairB.listen}=http://127.0.0.1:${pairB.listen}`,
        );
        expect(clusterPeers(cfgB)).toBe(
          `127.0.0.1:${pairB.listen}=http://127.0.0.1:${pairB.listen},` +
            `127.0.0.1:${pairA.listen}=http://127.0.0.1:${pairA.listen}`,
        );
        expect(procA.dataDir).not.toBe(procB.dataDir);
        expect(existsSync(procA.dataDir)).toBe(true);
        expect(existsSync(procB.dataDir)).toBe(true);

        // Both processes carry the initial-cluster flag with both members.
        expect(readProcArgv(procA.pid!)).toEqual([procA.binaryPath!, ...etcdArgv(cfgA)]);
        expect(readProcArgv(procB.pid!)).toEqual([procB.binaryPath!, ...etcdArgv(cfgB)]);
        expect(etcdFlags(cfgA)[8]!.value).toContain(`127.0.0.1:${pairB.listen}=http://127.0.0.1:${pairB.listen}`);

        // Both answer health.
        const healthA = await procA.health();
        const healthB = await procB.health();
        expect(healthA.ok).toBe(true);
        expect(healthB.ok).toBe(true);

        // Both members visible from either node's gateway: names, peer URLs, client URLs.
        const expectedNames = [`127.0.0.1:${pairA.listen}`, `127.0.0.1:${pairB.listen}`].sort();
        const expectedPeerUrls = [
          `http://127.0.0.1:${pairA.listen}`,
          `http://127.0.0.1:${pairB.listen}`,
        ].sort();
        const expectedClientUrls = [
          `http://127.0.0.1:${pairA.client}`,
          `http://127.0.0.1:${pairB.client}`,
        ].sort();
        for (const proc of [procA, procB]) {
          const list = await memberList(proc.httpUrl!);
          expect(list.members).toHaveLength(2);
          expect(list.members.map((m) => m.name).sort()).toEqual(expectedNames);
          expect(list.members.map((m) => m.peerURLs[0]!).sort()).toEqual(expectedPeerUrls);
          expect(list.members.map((m) => m.clientURLs[0]!).sort()).toEqual(expectedClientUrls);
        }
        expect(await tcpReachable(pairA.client)).toBe(true);
        expect(await tcpReachable(pairB.client)).toBe(true);

        // Stop both cleanly.
        const [stoppedA, stoppedB] = await Promise.all([procA.stop(), procB.stop()]);
        expect(stoppedA.clean).toBe(true);
        expect(stoppedB.clean).toBe(true);
        expect(stoppedA.signal).toBe("SIGINT");
        expect(stoppedB.signal).toBe("SIGINT");
        expect(procA.isAlive()).toBe(false);
        expect(procB.isAlive()).toBe(false);
        expect(eventsA.some((l) => l.startsWith("event=etcd_stop ") && l.includes("ok=true"))).toBe(true);
        expect(eventsB.some((l) => l.startsWith("event=etcd_stop ") && l.includes("ok=true"))).toBe(true);
        expect((await procA.health()).ok).toBe(false);
        expect((await procB.health()).ok).toBe(false);
        expect(await tcpReachable(pairA.client, 400)).toBe(false);
        expect(await tcpReachable(pairB.client, 400)).toBe(false);
      } finally {
        await Promise.all([procA.stop().catch(() => undefined), procB.stop().catch(() => undefined)]);
        rmSync(root, { recursive: true, force: true });
      }
    },
    40000,
  );

  test(
    "--use-system-etcd resolves etcd on PATH (stub records argv, no embedded install)",
    async () => {
      const root = tempDir("system");
      const stubDir = join(root, "bin");
      mkdirSync(stubDir, { recursive: true });
      const realEtcd = etcdAssetPath();
      const argsLog = join(root, "stub-args.txt");
      const stubPath = join(stubDir, "etcd");
      writeFileSync(
        stubPath,
        `#!/bin/sh\nprintf '%s\\n' "$@" > "${argsLog}"\nexec "${realEtcd}" "$@"\n`,
      );
      chmodSync(stubPath, 0o755);

      const { listen, client } = await pickPortPair();
      const persistenceDir = join(root, "state");
      const cfg: EtcdNetworkConfig = {
        persistenceDir,
        listen: { hostname: "127.0.0.1", port: listen },
        advertise: { hostname: "127.0.0.1", port: listen },
        peers: [],
        whichEtcd: "SystemEtcd",
      };
      const events: string[] = [];
      const env = { ...process.env, PATH: `${stubDir}:${process.env.PATH ?? ""}` };
      const proc = new EtcdProcess(cfg, { env, log: (line) => events.push(line) });
      try {
        await proc.start();
        // Resolved through PATH, not installed under persistenceDir/bin.
        expect(proc.binaryPath).toBe(stubPath);
        expect(existsSync(join(persistenceDir, "bin", "etcd"))).toBe(false);
        expect(existsSync(join(persistenceDir, "bin"))).toBe(false);
        expect(resolveSystemEtcd(env)).toBe(stubPath);

        // The stub saw exactly the spec-table argv (flags + values).
        const stubArgs = readFileSync(argsLog, "utf8").trimEnd().split("\n");
        expect(stubArgs).toEqual([...etcdArgv(cfg)]);
        expect(stubArgs).toEqual(etcdFlags(cfg).flatMap(({ flag, value }) => [flag, value]));

        const health = await proc.health();
        expect(health.ok).toBe(true);
        expect(await tcpReachable(client)).toBe(true);
        expect(events.some((l) => l.startsWith("event=etcd_spawn ") && l.includes("which=SystemEtcd") && l.includes("ok=true"))).toBe(true);
        expect(events.some((l) => l.startsWith("event=etcd_install "))).toBe(false);

        const stopped = await proc.stop();
        expect(stopped.clean).toBe(true);
        expect(stopped.signal).toBe("SIGINT");
        expect(proc.isAlive()).toBe(false);
      } finally {
        await proc.stop().catch(() => undefined);
        rmSync(root, { recursive: true, force: true });
      }
    },
    30000,
  );

  test("--use-system-etcd fails etcd_not_found when PATH holds no etcd executable", async () => {
    const root = tempDir("empty-path");
    try {
      const emptyDir = join(root, "empty");
      mkdirSync(emptyDir, { recursive: true });
      const cfg: EtcdNetworkConfig = {
        persistenceDir: join(root, "state"),
        listen: { hostname: "127.0.0.1", port: 5555 },
        advertise: null,
        peers: [],
        whichEtcd: "SystemEtcd",
      };
      const events: string[] = [];
      const proc = new EtcdProcess(cfg, { env: { PATH: emptyDir }, log: (line) => events.push(line) });
      const err = await captureError(() => proc.start());
      expect(err).toBeInstanceOf(EtcdProcessError);
      expect((err as EtcdProcessError).code).toBe("etcd_not_found");
      expect(proc.isAlive()).toBe(false);
      expect(existsSync(join(cfg.persistenceDir, "bin"))).toBe(false);
      expect(events.some((l) => l.startsWith("event=etcd_error ") && l.includes("code=etcd_not_found") && l.includes("ok=false"))).toBe(true);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------
// 4. scripts/fetch-etcd.sh --check + NOTICE / LICENSE recorded
// ---------------------------------------------------------------------------

describe("etcd asset fetch script + notice/license", () => {
  test("scripts/fetch-etcd.sh --check exits 0 and confirms the pinned binary hash", () => {
    const script = join(REPO_ROOT, "scripts", "fetch-etcd.sh");
    expect(existsSync(script)).toBe(true);
    expect(statSync(script).mode & 0o111).not.toBe(0);

    const run = Bun.spawnSync(["bash", script, "--check"], {
      cwd: REPO_ROOT,
      stdout: "pipe",
      stderr: "pipe",
    });
    expect(run.exitCode).toBe(0);
    const out = new TextDecoder().decode(run.stdout);
    expect(out).toContain(`event=etcd_check`);
    expect(out).toContain(`version=${ETCD_VERSION}`);
    expect(out).toContain(`sha256=${ETCD_BINARY_SHA256}`);
    expect(out).toContain(`license_sha256=${ETCD_LICENSE_SHA256}`);
    expect(out).toContain("ok=true");

    // The bundled binary is the pinned release build and reports 3.6.6.
    const asset = etcdAssetPath();
    expect(existsSync(asset)).toBe(true);
    expect(statSync(asset).mode & 0o111).not.toBe(0);
    expect(sha256File(asset)).toBe(ETCD_BINARY_SHA256);
    const version = Bun.spawnSync([asset, "--version"], { stdout: "pipe", stderr: "pipe" });
    expect(version.exitCode).toBe(0);
    expect(new TextDecoder().decode(version.stdout)).toContain(`etcd Version: ${ETCD_VERSION}`);

    // SHA256SUMS + script pin the same tarball/binary/license hashes as the module.
    const sums = readFileSync(join(REPO_ROOT, "assets", "etcd", "SHA256SUMS"), "utf8");
    expect(sums).toContain(ETCD_BINARY_SHA256);
    expect(sums).toContain(ETCD_LICENSE_SHA256);
    const scriptText = readFileSync(script, "utf8");
    expect(scriptText).toContain(ETCD_TARBALL_SHA256);
    expect(scriptText).toContain(ETCD_BINARY_SHA256);
    expect(scriptText).toContain(ETCD_LICENSE_SHA256);
  });

  test("NOTICE and Apache-2.0 LICENSE are recorded with pinned files", () => {
    const assets = join(REPO_ROOT, "assets", "etcd");
    const notice = readFileSync(join(assets, "NOTICE"), "utf8");
    expect(notice.toLowerCase()).toContain("etcd");
    expect(notice).toContain(ETCD_VERSION);
    expect(notice).toContain("Apache License, Version 2.0");
    expect(notice).toContain(ETCD_TARBALL_SHA256);
    expect(notice).toContain(ETCD_BINARY_SHA256);
    expect(notice).toContain(ETCD_LICENSE_SHA256);

    const licensePath = join(assets, "LICENSE");
    expect(existsSync(licensePath)).toBe(true);
    const license = readFileSync(licensePath, "utf8");
    expect(license).toContain("Apache License");
    expect(license).toContain("Version 2.0, January 2004");
    expect(license).toContain("TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION");
    expect(sha256File(licensePath)).toBe(ETCD_LICENSE_SHA256);
  });
});
