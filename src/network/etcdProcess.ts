/**
 * Slice 30 — etcd subprocess: bundled etcd 3.6.6 binary + hydra-node 2.5.0 flags.
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0), read from the slice research fetch (2/2 URLs 200) and the
 * pinned local checkout scratch/hydra-src:
 *   - hydra-node/src/Hydra/Network/Etcd.hs (`etcdCmd`, `getClientPort`,
 *     `peerPortToClientPort`, `httpUrl`, `clusterPeers`, `defaultEnv`)
 *   - hydra-node/src/Hydra/Network/EtcdBinary.hs (`getEtcdBinary`, `installEtcd`,
 *     `retryOnBusyExecutable`, `writeBinaryFile`, `makeExecutable`)
 *   - hydra-node/src/Hydra/Network/Types.hs (`Host`, `showHost`, `WhichEtcd`)
 *   - hydra-node/test/Hydra/Network/EtcdBinarySpec.hs, NetworkSpec.hs
 *
 * Flag table (exact order and values of `etcdCmd`, Hydra.Network.Etcd lines 267-281):
 *   --name                        <show advertise>                  instance name = advertise Host
 *   --data-dir                    persistenceDir/etcd/<hash>       sha256(cbor bytes(clusterPeers))
 *   --listen-peer-urls            http://<listen>                  peer listen URL
 *   --initial-advertise-peer-urls http://<advertise>               advertise peer URL
 *   --listen-client-urls          http://127.0.0.1:<clientPort>    gRPC client listen (2379+listenPort-5001)
 *   --listen-client-http-urls     http://127.0.0.1:0               random HTTP gateway/health port
 *   --advertise-client-urls       http://127.0.0.1:<clientPort>    advertised client URL
 *   --initial-cluster-token       hydra-network-1                  fixed cluster token
 *   --initial-cluster             peer=url,...
 *
 * Default env (parent env wins, Map left-biased):
 *   ETCD_AUTO_COMPACTION_MODE=revision
 *   ETCD_AUTO_COMPACTION_RETENTION=1000
 *
 * Binary: EmbeddedEtcd installs the bundled asset to `<persistenceDir>/bin/etcd`
 * (write temp + chmod 0700 + rename, like EtcdBinary.installEtcd); SystemEtcd
 * resolves `etcd` on PATH (`--use-system-etcd`).
 *
 * Machine-readable runtime events (one per line, no secrets):
 *   event=etcd_install path=<bin> bytes=<n> ok=true
 *   event=etcd_spawn which=<EmbeddedEtcd|SystemEtcd> pid=<n> name=<host:port> client_port=<n> ok=true
 *   event=etcd_ready pid=<n> client_port=<n> http_port=<n> ok=true
 *   event=etcd_health pid=<n> http_port=<n> status=<n> ok=<bool>
 *   event=etcd_stop pid=<n> signal=<SIGINT|SIGTERM|SIGKILL> exit=<code> ok=true
 *   event=etcd_exit pid=<n> exit=<code> ok=false          (unexpected child exit)
 *   event=etcd_error code=<code> ok=false
 *
 * The etcd HTTP gateway/health port is chosen by etcd (--listen-client-http-urls
 * http://127.0.0.1:0); it is read from the JSON stderr line
 * `serving client traffic insecurely` (`"traffic":"http","address":"127.0.0.1:<port>"`).
 */
import { createHash } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  renameSync,
  statSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import type { Host, WhichEtcd } from "../config/options";

// ---------------------------------------------------------------------------
// Pinned etcd release constants (mirrored by scripts/fetch-etcd.sh)
// ---------------------------------------------------------------------------

export const ETCD_VERSION = "3.6.6";
export const ETCD_ARCH = "linux-amd64";
export const ETCD_EXECUTABLE = "etcd";
export const ETCD_TARBALL_SHA256 =
  "887afaa4a99f22d802ccdfbe65730a5e79aa5c9ce2c8799c67e9d804c50ecedb";
export const ETCD_BINARY_SHA256 =
  "e3d7d2950b4efbebb7c585a5876c2dc7db4a0c4b8ed95939121be853e0c55a27";
export const ETCD_LICENSE_SHA256 =
  "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30";

/** `hydra-node` fixed initial cluster token (`Network.Etcd` line 279). */
export const ETCD_CLUSTER_TOKEN = "hydra-network-1";
/** HTTP gateway listener URL; port 0 makes etcd pick a random local port. */
export const ETCD_CLIENT_HTTP_URL = "http://127.0.0.1:0";
/** `Hydra.Network.Etcd`: client port = 2379 + listenPort - 5001. */
export const ETCD_DEFAULT_CLIENT_PORT = 2379;
export const ETCD_DEFAULT_LISTEN_PORT = 5001;
export const ETCD_LOCAL_HOST = "127.0.0.1";

/** `defaultEnv` in `Hydra.Network.Etcd`: compaction keeps the last 1000 revisions. */
export const ETCD_DEFAULT_ENV: Readonly<Record<string, string>> = Object.freeze({
  ETCD_AUTO_COMPACTION_MODE: "revision",
  ETCD_AUTO_COMPACTION_RETENTION: "1000",
});

// ---------------------------------------------------------------------------
// Named errors
// ---------------------------------------------------------------------------

export type EtcdProcessErrorCode =
  | "invalid_port"
  | "asset_missing"
  | "install_failed"
  | "etcd_not_found"
  | "spawn_failed"
  | "start_timeout"
  | "exited"
  | "already_started"
  | "not_started";

export class EtcdProcessError extends Error {
  readonly code: EtcdProcessErrorCode;
  readonly detail: string | undefined;

  constructor(code: EtcdProcessErrorCode, message: string, detail?: string) {
    super(message);
    this.name = "EtcdProcessError";
    this.code = code;
    this.detail = detail;
  }
}

// ---------------------------------------------------------------------------
// Machine-readable event sink
// ---------------------------------------------------------------------------

export type EtcdLogSink = (line: string) => void;

const defaultLogSink: EtcdLogSink = (line) => {
  process.stderr.write(`${line}\n`);
};

function encodeEventValue(value: unknown): string {
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number" || typeof value === "bigint") return String(value);
  const text = String(value);
  return /\s/.test(text) ? JSON.stringify(text) : text;
}

function emitEvent(sink: EtcdLogSink, event: string, fields: Record<string, unknown>): void {
  const parts = [`event=${event}`];
  for (const [key, value] of Object.entries(fields)) {
    parts.push(`${key}=${encodeEventValue(value)}`);
  }
  sink(parts.join(" "));
}

// ---------------------------------------------------------------------------
// Network configuration slice used by the etcd subprocess
// ---------------------------------------------------------------------------

/**
 * The subset of `Hydra.Network.NetworkConfiguration` (TS port) the subprocess
 * needs. `advertise === null` falls back to `listen` as the CLI default does;
 * `whichEtcd` is `"SystemEtcd"` for `--use-system-etcd` and `"EmbeddedEtcd"`
 * otherwise.
 */
export interface EtcdNetworkConfig {
  readonly persistenceDir: string;
  readonly listen: Host;
  readonly advertise: Host | null;
  readonly peers: readonly Host[];
  readonly whichEtcd: WhichEtcd;
}

/** `showHost Host{hostname, port}` = `hostname:port` (Hydra.Network.Types). */
export function showHost(h: Host): string {
  return `${h.hostname}:${h.port}`;
}

/** `httpUrl (Host h p)` = `http://<hostname>:<port>` (Hydra.Network.Etcd). */
export function httpUrl(h: Host): string {
  return `http://${h.hostname}:${h.port}`;
}

/** Host actually advertised: `--advertise` defaults to `--listen`. */
export function effectiveAdvertise(config: EtcdNetworkConfig): Host {
  return config.advertise ?? config.listen;
}

/**
 * `getClientPort` / `peerPortToClientPort`: the etcd client port is offset from
 * the configured peer listen port by the same amount as 5001 is from 2379, so
 * the default listen port 5001 still yields the default client port 2379.
 * `PortNumber` is a Word16 in Haskell, so the arithmetic wraps modulo 65536.
 */
export function peerPortToClientPort(listenPort: number): number {
  if (!Number.isInteger(listenPort) || listenPort < 0 || listenPort > 65535) {
    throw new EtcdProcessError(
      "invalid_port",
      `peerPortToClientPort: invalid port ${String(listenPort)} (expected 0..65535)`,
    );
  }
  const raw = ETCD_DEFAULT_CLIENT_PORT + listenPort - ETCD_DEFAULT_LISTEN_PORT;
  return ((raw % 65536) + 65536) % 65536;
}

/** `getClientPort NetworkConfiguration{listen}`. */
export function getClientPort(config: EtcdNetworkConfig): number {
  return peerPortToClientPort(config.listen.port);
}

/**
 * `clusterPeers`: `intercalate "," (map (\h -> show h <> "=" <> httpUrl h)
 * (advertise : peers))` — advertise first, then configured peers.
 */
export function clusterPeers(config: EtcdNetworkConfig): string {
  const advertise = effectiveAdvertise(config);
  return [advertise, ...config.peers]
    .map((h) => `${showHost(h)}=${httpUrl(h)}`)
    .join(",");
}

/** CBOR definite byte-string encoding (`toCBOR @ByteString` = encodeBytes). */
function cborEncodeByteString(payload: Uint8Array): Uint8Array {
  const len = payload.length;
  let header: number[];
  if (len < 24) {
    header = [0x40 | len];
  } else if (len < 256) {
    header = [0x58, len];
  } else if (len < 65536) {
    header = [0x59, (len >> 8) & 0xff, len & 0xff];
  } else {
    header = [0x5a, (len >>> 24) & 0xff, (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff];
  }
  const out = new Uint8Array(header.length + len);
  out.set(header, 0);
  out.set(payload, header.length);
  return out;
}

/**
 * `hashToStringAsHex (hashWithSerialiser @SHA256 toCBOR (BS8.pack clusterPeers))`:
 * sha256 over the CBOR-encoded byte string of the UTF-8 `clusterPeers` text,
 * not over the raw text bytes (the `toCBOR` serialiser adds the CBOR header).
 */
export function etcdClusterPeersHash(clusterPeersText: string): string {
  const payload = new TextEncoder().encode(clusterPeersText);
  const cbor = cborEncodeByteString(payload);
  return createHash("sha256").update(cbor).digest("hex");
}

/** `--data-dir` = `persistenceDir </> "etcd" </> sha256(cbor(clusterPeers))`. */
export function etcdDataDir(config: EtcdNetworkConfig): string {
  return join(config.persistenceDir, "etcd", etcdClusterPeersHash(clusterPeers(config)));
}

export interface EtcdFlag {
  readonly flag: string;
  readonly value: string;
}

/** The exact `etcdCmd` argument table from `Hydra.Network.Etcd` (order preserved). */
export function etcdFlags(config: EtcdNetworkConfig): readonly EtcdFlag[] {
  const advertise = effectiveAdvertise(config);
  const clientHost: Host = {
    hostname: ETCD_LOCAL_HOST,
    port: getClientPort(config),
  };
  return [
    { flag: "--name", value: showHost(advertise) },
    { flag: "--data-dir", value: etcdDataDir(config) },
    { flag: "--listen-peer-urls", value: httpUrl(config.listen) },
    { flag: "--initial-advertise-peer-urls", value: httpUrl(advertise) },
    { flag: "--listen-client-urls", value: httpUrl(clientHost) },
    // Pick a random port for http api (and use above only for grpc)
    { flag: "--listen-client-http-urls", value: ETCD_CLIENT_HTTP_URL },
    // Client access only on configured 'host' interface.
    { flag: "--advertise-client-urls", value: httpUrl(clientHost) },
    { flag: "--initial-cluster-token", value: ETCD_CLUSTER_TOKEN },
    { flag: "--initial-cluster", value: clusterPeers(config) },
  ];
}

/** Flattened `etcdCmd` args (flag, value, flag, value, ...) after the binary path. */
export function etcdArgv(config: EtcdNetworkConfig): readonly string[] {
  return etcdFlags(config).flatMap(({ flag, value }) => [flag, value]);
}

/**
 * Child environment: parent process env wins over the compaction defaults
 * (Haskell `Map.toList $ envVars <> defaultEnv` is left-biased for `envVars`).
 */
export function etcdChildEnv(
  parentEnv: Record<string, string | undefined> = process.env,
): Record<string, string> {
  const merged: Record<string, string> = { ...ETCD_DEFAULT_ENV };
  for (const [key, value] of Object.entries(parentEnv)) {
    if (typeof value === "string") merged[key] = value;
  }
  return merged;
}

// ---------------------------------------------------------------------------
// Embedded binary install (Hydra.Network.EtcdBinary)
// ---------------------------------------------------------------------------

/** Path to the bundled etcd asset (`assets/etcd/etcd` at the repo root). */
export function etcdAssetPath(): string {
  return join(import.meta.dir, "..", "..", "assets", "etcd", ETCD_EXECUTABLE);
}

/**
 * `installEtcd`: create `<persistenceDir>/bin`, write the embedded binary to a
 * temp file, chmod owner-only exec (`0700`), then rename into place. Replacing
 * via rename never truncates a previous installation's inode.
 */
export function installEmbeddedEtcd(
  persistenceDir: string,
  assetPath: string = etcdAssetPath(),
): string {
  const target = join(persistenceDir, "bin", ETCD_EXECUTABLE);
  if (!existsSync(assetPath)) {
    throw new EtcdProcessError(
      "asset_missing",
      `embedded etcd asset not found at ${assetPath} (run scripts/fetch-etcd.sh --fetch)`,
      assetPath,
    );
  }
  try {
    mkdirSync(dirname(target), { recursive: true });
    const tmp = `${target}.tmp`;
    copyFileSync(assetPath, tmp);
    chmodSync(tmp, 0o700);
    renameSync(tmp, target);
  } catch (error) {
    throw new EtcdProcessError(
      "install_failed",
      `failed to install embedded etcd to ${target}: ${
        error instanceof Error ? error.message : String(error)
      }`,
      target,
    );
  }
  return target;
}

/** Resolve the `etcd` executable on PATH (`SystemEtcd` / `--use-system-etcd`). */
export function resolveSystemEtcd(
  parentEnv: Record<string, string | undefined> = process.env,
  executable: string = ETCD_EXECUTABLE,
): string {
  const pathValue = parentEnv.PATH ?? process.env.PATH ?? "";
  for (const dir of pathValue.split(":")) {
    if (dir.length === 0) continue;
    const candidate = join(resolve(dir), executable);
    try {
      const info = statSync(candidate);
      if (info.isFile() && (info.mode & 0o111) !== 0) return candidate;
    } catch {
      // Not here; keep scanning PATH.
    }
  }
  throw new EtcdProcessError(
    "etcd_not_found",
    `etcd executable not found on PATH (${pathValue || "<empty>"}) while --use-system-etcd is set`,
  );
}

/** `getEtcdBinary persistenceDir whichEtcd` — installed path or PATH lookup. */
export function getEtcdBinary(
  config: EtcdNetworkConfig,
  options: { assetPath?: string; env?: Record<string, string | undefined> } = {},
): string {
  if (config.whichEtcd === "SystemEtcd") {
    return resolveSystemEtcd(options.env ?? process.env, ETCD_EXECUTABLE);
  }
  return installEmbeddedEtcd(config.persistenceDir, options.assetPath ?? etcdAssetPath());
}

// ---------------------------------------------------------------------------
// retryOnBusyExecutable (ETXTBSY)
// ---------------------------------------------------------------------------

function isBusyExecutableError(error: unknown): boolean {
  if (error === null || typeof error !== "object") return false;
  const e = error as { code?: unknown; errno?: unknown };
  return e.code === "ETXTBSY" || e.errno === 26;
}

/**
 * Retry starting an executable while an unrelated fork still holds the
 * installer's writable descriptor (ETXTBSY), at most 20 retries of 50 ms each
 * => 21 attempts total (`retryOnBusyExecutable` in Hydra.Network.EtcdBinary).
 * Non-busy errors propagate immediately.
 */
export async function retryOnBusyExecutable<T>(
  action: () => T | Promise<T>,
  retries = 20,
  delayMs = 50,
): Promise<T> {
  let remaining = retries;
  for (;;) {
    try {
      return await action();
    } catch (error) {
      if (remaining > 0 && isBusyExecutableError(error)) {
        remaining -= 1;
        await Bun.sleep(delayMs);
        continue;
      }
      throw error;
    }
  }
}

// ---------------------------------------------------------------------------
// EtcdProcess — start/stop/health
// ---------------------------------------------------------------------------

export interface EtcdProcessOptions {
  /** Embedded etcd binary asset path; defaults to `assets/etcd/etcd`. */
  readonly assetPath?: string;
  /** Parent environment for PATH lookup + child env; defaults to `process.env`. */
  readonly env?: Record<string, string | undefined>;
  /** Event sink; defaults to stderr. */
  readonly log?: EtcdLogSink;
  /** Max wait for start readiness (random HTTP port + healthy). Default 15000. */
  readonly startTimeoutMs?: number;
  /** Poll interval while waiting for readiness. Default 25. */
  readonly pollIntervalMs?: number;
  /**
   * Max wait for graceful SIGINT shutdown before SIGTERM/SIGKILL. Default 10000:
   * an etcd leader waits ~7s for a leadership transfer timeout on SIGINT when its
   * only peer is also shutting down (mirrors hydra-node's SIGINT-then-SIGTERM
   * shutdown, which still waits for the graceful exit).
   */
  readonly stopTimeoutMs?: number;
}

export interface EtcdHealthResult {
  readonly ok: boolean;
  readonly status: number | null;
  readonly body: string;
  readonly reason: string | null;
  readonly error: string | null;
}

export interface EtcdStopResult {
  readonly code: number | null;
  readonly signal: "SIGINT" | "SIGTERM" | "SIGKILL" | null;
  readonly clean: boolean;
}

type EtcdSubprocess = Bun.Subprocess<"ignore", "pipe", "pipe">;

function waitForExit(exited: Promise<number>, ms: number): Promise<boolean> {
  return new Promise<boolean>((resolvePromise) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const finish = (value: boolean): void => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      resolvePromise(value);
    };
    exited.then(() => finish(true));
    timer = setTimeout(() => finish(false), ms);
  });
}

function signalProcessGroup(
  proc: EtcdSubprocess,
  pid: number,
  signal: "SIGINT" | "SIGTERM" | "SIGKILL",
): void {
  try {
    // detached: true made the child a process-group leader (setsid());
    // interruptProcessGroupOf sends the signal to -pid like Haskell does.
    process.kill(-pid, signal);
  } catch {
    try {
      proc.kill(signal);
    } catch {
      // Already gone; the exit promise will settle.
    }
  }
}

export class EtcdProcess {
  readonly config: EtcdNetworkConfig;
  readonly flags: readonly EtcdFlag[];
  readonly argv: readonly string[];

  readonly #log: EtcdLogSink;
  readonly #assetPath: string;
  readonly #parentEnv: Record<string, string | undefined>;
  readonly #startTimeoutMs: number;
  readonly #pollIntervalMs: number;
  readonly #stopTimeoutMs: number;

  #proc: EtcdSubprocess | null = null;
  #binaryPath: string | null = null;
  #pid: number | null = null;
  #httpPort: number | null = null;
  #exitCode: number | null = null;
  #exitSignal: string | null = null;
  #exitPromise: Promise<number> | null = null;
  #settledExit = false;
  #stopping = false;
  #drainPromise: Promise<void> | null = null;
  #recent: string[] = [];

  constructor(config: EtcdNetworkConfig, options: EtcdProcessOptions = {}) {
    this.config = config;
    this.flags = etcdFlags(config);
    this.argv = etcdArgv(config);
    this.#log = options.log ?? defaultLogSink;
    this.#assetPath = options.assetPath ?? etcdAssetPath();
    this.#parentEnv = options.env ?? process.env;
    this.#startTimeoutMs = options.startTimeoutMs ?? 15000;
    this.#pollIntervalMs = options.pollIntervalMs ?? 25;
    this.#stopTimeoutMs = options.stopTimeoutMs ?? 10000;
  }

  /** Child pid while running (null before start). */
  get pid(): number | null {
    return this.#pid;
  }

  /** etcd gRPC client port (2379 + listenPort - 5001). */
  get clientPort(): number {
    return getClientPort(this.config);
  }

  /** etcd gRPC client URL (`http://127.0.0.1:<clientPort>`). */
  get clientUrl(): string {
    return httpUrl({ hostname: ETCD_LOCAL_HOST, port: this.clientPort });
  }

  /** Random HTTP gateway port announced by etcd (`--listen-client-http-urls :0`). */
  get httpPort(): number | null {
    return this.#httpPort;
  }

  /** HTTP gateway base URL (health + `/v3/*` gateway endpoints). */
  get httpUrl(): string | null {
    return this.#httpPort === null ? null : `http://${ETCD_LOCAL_HOST}:${this.#httpPort}`;
  }

  /** `persistenceDir/etcd/<sha256(cbor(clusterPeers))>`. */
  get dataDir(): string {
    return etcdDataDir(this.config);
  }

  /** Executable path installed or resolved on PATH (null before start). */
  get binaryPath(): string | null {
    return this.#binaryPath;
  }

  /** Exit code of the child once it has exited (null while running / pre-start). */
  get exitCode(): number | null {
    return this.#exitCode;
  }

  /** Signal that ended the child, if any. */
  get exitSignal(): string | null {
    return this.#exitSignal;
  }

  /** True while the child process is running. */
  isAlive(): boolean {
    return this.#proc !== null && !this.#settledExit;
  }

  /** Recent etcd log lines, newest first, at most 20 (Hydra.Network.Etcd recentStderr). */
  recentStderr(): readonly string[] {
    return [...this.#recent];
  }

  // -------------------------------------------------------------------------
  // Lifecycle
  // -------------------------------------------------------------------------

  async start(): Promise<this> {
    if (this.isAlive()) {
      throw new EtcdProcessError("already_started", `etcd process already running (pid=${this.#pid})`);
    }
    this.#proc = null;
    this.#binaryPath = null;
    this.#pid = null;
    this.#httpPort = null;
    this.#exitCode = null;
    this.#exitSignal = null;
    this.#exitPromise = null;
    this.#settledExit = false;
    this.#stopping = false;
    this.#drainPromise = null;
    this.#recent = [];

    let binary: string;
    try {
      if (this.config.whichEtcd === "SystemEtcd") {
        binary = resolveSystemEtcd(this.#parentEnv, ETCD_EXECUTABLE);
      } else {
        binary = installEmbeddedEtcd(this.config.persistenceDir, this.#assetPath);
        let bytes = 0;
        try {
          bytes = statSync(binary).size;
        } catch {
          bytes = 0;
        }
        emitEvent(this.#log, "etcd_install", { path: binary, bytes, ok: true });
      }
    } catch (error) {
      emitEvent(this.#log, "etcd_error", {
        code: error instanceof EtcdProcessError ? error.code : "install_failed",
        ok: false,
      });
      throw error;
    }
    this.#binaryPath = binary;

    const childEnv = etcdChildEnv(this.#parentEnv);
    const argv = [binary, ...this.argv];
    let proc: EtcdSubprocess;
    try {
      proc = await retryOnBusyExecutable(
        () =>
          Bun.spawn(argv, {
            stdin: "ignore",
            stdout: "pipe",
            stderr: "pipe",
            env: childEnv,
            detached: true,
          }),
        20,
        50,
      );
    } catch (error) {
      emitEvent(this.#log, "etcd_error", { code: "spawn_failed", ok: false });
      throw new EtcdProcessError(
        "spawn_failed",
        `failed to start etcd (${binary}): ${error instanceof Error ? error.message : String(error)}`,
        binary,
      );
    }

    this.#proc = proc;
    this.#pid = proc.pid;
    const exited = proc.exited;
    this.#exitPromise = exited;
    exited.then((code) => {
      this.#exitCode = code;
      this.#exitSignal = typeof proc.signalCode === "string" ? proc.signalCode : null;
      this.#settledExit = true;
      if (!this.#stopping) {
        emitEvent(this.#log, "etcd_exit", { pid: proc.pid, exit: code, ok: false });
      }
    });

    emitEvent(this.#log, "etcd_spawn", {
      which: this.config.whichEtcd,
      pid: proc.pid,
      name: showHost(effectiveAdvertise(this.config)),
      client_port: this.clientPort,
      ok: true,
    });

    // Drain both pipes so the child never blocks on a full buffer; parse the
    // JSON stderr lines for the random HTTP traffic address.
    const stderrDrain = this.#drainStream(proc.stderr, (line) => this.#onLogLine(line));
    const stdoutDrain = this.#drainStream(proc.stdout, (line) => this.#onLogLine(line));
    this.#drainPromise = Promise.all([stderrDrain, stdoutDrain]).then(() => undefined);

    const deadline = Date.now() + this.#startTimeoutMs;
    while (Date.now() < deadline) {
      if (this.#settledExit) {
        await this.#waitDrain(100);
        emitEvent(this.#log, "etcd_error", { code: "exited", pid: proc.pid, ok: false });
        throw new EtcdProcessError("exited", this.#exitedMessage(), `pid=${proc.pid}`);
      }
      if (this.#httpPort !== null) {
        const remaining = Math.max(100, Math.min(500, deadline - Date.now()));
        const health = await this.#probeHealth(remaining);
        if (health.ok) {
          emitEvent(this.#log, "etcd_ready", {
            pid: proc.pid,
            client_port: this.clientPort,
            http_port: this.#httpPort,
            ok: true,
          });
          return this;
        }
      }
      await Bun.sleep(this.#pollIntervalMs);
    }

    const message =
      `etcd did not become healthy within ${this.#startTimeoutMs}ms (pid=${proc.pid})\n` +
      this.#recentOutputBlock();
    emitEvent(this.#log, "etcd_error", { code: "start_timeout", pid: proc.pid, ok: false });
    await this.#stopChild();
    throw new EtcdProcessError("start_timeout", message, `pid=${proc.pid}`);
  }

  /** HTTP health request against the etcd gateway listener (`GET /health`). */
  async health(timeoutMs = 2000): Promise<EtcdHealthResult> {
    const result = await this.#probeHealth(timeoutMs);
    emitEvent(this.#log, "etcd_health", {
      pid: this.#pid,
      http_port: this.#httpPort,
      status: result.status,
      ok: result.ok,
    });
    return result;
  }

  /**
   * Stop the child: SIGINT to the process group (interruptProcessGroupOf),
   * wait up to stopTimeoutMs; if still alive SIGTERM then SIGKILL. Returns the
   * exit code and whether the graceful SIGINT path alone sufficed.
   */
  async stop(): Promise<EtcdStopResult> {
    if (this.#proc === null) {
      return { code: this.#exitCode, signal: null, clean: true };
    }
    if (this.#settledExit) {
      return { code: this.#exitCode, signal: null, clean: true };
    }
    this.#stopping = true;
    const result = await this.#stopChild();
    this.#stopping = false;
    return result;
  }

  async #stopChild(): Promise<EtcdStopResult> {
    const proc = this.#proc;
    const pid = this.#pid;
    const exited = this.#exitPromise;
    if (proc === null || pid === null || exited === null) {
      return { code: this.#exitCode, signal: null, clean: true };
    }
    this.#stopping = true;

    let used: "SIGINT" | "SIGTERM" | "SIGKILL" = "SIGINT";
    let clean = false;
    signalProcessGroup(proc, pid, "SIGINT");
    if (await waitForExit(exited, this.#stopTimeoutMs)) {
      clean = true;
    } else {
      used = "SIGTERM";
      signalProcessGroup(proc, pid, "SIGTERM");
      if (!(await waitForExit(exited, Math.min(this.#stopTimeoutMs, 2000)))) {
        used = "SIGKILL";
        signalProcessGroup(proc, pid, "SIGKILL");
        await waitForExit(exited, 2000);
      }
    }
    await this.#waitDrain(100);
    emitEvent(this.#log, "etcd_stop", {
      pid,
      signal: used,
      exit: this.#exitCode,
      ok: true,
    });
    if (clean === false) {
      emitEvent(this.#log, "etcd_error", { code: "stop_escalated", pid, ok: false });
    }
    return { code: this.#exitCode, signal: used, clean };
  }

  // -------------------------------------------------------------------------
  // Internals
  // -------------------------------------------------------------------------

  async #probeHealth(timeoutMs: number): Promise<EtcdHealthResult> {
    const port = this.#httpPort;
    if (port === null) {
      return { ok: false, status: null, body: "", reason: null, error: "http_port_unknown" };
    }
    try {
      const response = await fetch(`http://${ETCD_LOCAL_HOST}:${port}/health`, {
        signal: AbortSignal.timeout(timeoutMs),
      });
      const body = await response.text();
      let healthy = false;
      let reason: string | null = null;
      try {
        const parsed = JSON.parse(body) as Record<string, unknown>;
        healthy = parsed["health"] === "true";
        if (typeof parsed["reason"] === "string") reason = parsed["reason"];
      } catch {
        healthy = false;
      }
      return {
        ok: healthy && response.status === 200,
        status: response.status,
        body,
        reason,
        error: null,
      };
    } catch (error) {
      return {
        ok: false,
        status: null,
        body: "",
        reason: null,
        error: error instanceof Error ? error.message : String(error),
      };
    }
  }

  #onLogLine(line: string): void {
    if (line.length === 0) return;
    this.#recent = [line, ...this.#recent].slice(0, 20);
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      return;
    }
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return;
    const record = parsed as Record<string, unknown>;
    // etcd: {"level":"info",...,"msg":"serving client traffic insecurely; ...","traffic":"http","address":"127.0.0.1:<port>"}
    if (record["traffic"] === "http" && typeof record["address"] === "string") {
      const match = /^127\.0\.0\.1:(\d+)$/.exec(record["address"]);
      if (match !== null && this.#httpPort === null) {
        this.#httpPort = Number(match[1]);
      }
    }
  }

  async #drainStream(
    stream: ReadableStream<Uint8Array>,
    onLine: (line: string) => void,
  ): Promise<void> {
    const decoder = new TextDecoder();
    let buffer = "";
    try {
      for await (const chunk of stream) {
        buffer += decoder.decode(chunk, { stream: true });
        let idx = buffer.indexOf("\n");
        while (idx >= 0) {
          const line = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 1);
          onLine(line);
          idx = buffer.indexOf("\n");
        }
      }
      buffer += decoder.decode();
      if (buffer.length > 0) onLine(buffer);
    } catch {
      // Pipe closed after exit; remaining lines were already emitted.
    }
  }

  async #waitDrain(ms: number): Promise<void> {
    const drain = this.#drainPromise;
    if (drain === null) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    await new Promise<void>((resolvePromise) => {
      let settled = false;
      const finish = (): void => {
        if (settled) return;
        settled = true;
        if (timer !== undefined) clearTimeout(timer);
        resolvePromise();
      };
      drain.then(finish, finish);
      timer = setTimeout(finish, ms);
    });
  }

  #recentOutputBlock(): string {
    if (this.#recent.length === 0) return "";
    // Haskell reverses its newest-first buffer so the message reads oldest first.
    return `Recent etcd output:\n${[...this.#recent].reverse().join("\n")}`;
  }

  #exitedMessage(): string {
    const head = `Sub-process etcd exited with: ${String(this.#exitCode)}`;
    const block = this.#recentOutputBlock();
    return block.length === 0 ? head : `${head}\n${block}`;
  }
}

/** Convenience: build an EtcdProcess and start it. */
export async function startEtcd(
  config: EtcdNetworkConfig,
  options: EtcdProcessOptions = {},
): Promise<EtcdProcess> {
  return new EtcdProcess(config, options).start();
}
