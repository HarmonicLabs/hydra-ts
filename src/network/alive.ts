/**
 * Slice 32 — alive-<host> leases, version compare-and-swap, connectivity events.
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0) `hydra-node/src/Hydra/Network/Etcd.hs`:
 *
 *   - `pollConnectivity`: grant a lease with TTL 3, write
 *     `alive-<advertise>` holding the CBOR `Host` value bound to that lease,
 *     keep the lease alive once per poll, read every `alive-` key (value is the
 *     CBOR `Host`, not the key), difference against our advertised host, and
 *     emit PeerConnected / PeerDisconnected for changes. NetworkConnected /
 *     NetworkDisconnected are emitted only when the connection state changes
 *     (a repeated error retry is not a new event; issue #3014). A lost/expired
 *     lease (`leaseKeepAlive` answers TTL 0) asks for a fresh lease; a failed
 *     poll resets seen peers and reports the network disconnected.
 *   - `checkVersion`: transaction get-or-create on the `version` key: if the
 *     key exists decode their `ProtocolVersion` and emit `VersionMismatch`
 *     (theirVersion `null` when the stored value fails to decode); if absent
 *     write our version (race-safe CAS on mod_revision 0) and log
 *     MatchingProtocolVersion. A mismatch does not stop the node.
 *
 * Wire values are the Haskell `serialize'` of the generic-tagged types, i.e.
 * the flat CBOR token sequence (no enclosing array): `Host` is
 * `text "Host" <text hostname> <uint port>` (golden Host.cbor is that sample
 * inside a `9f ... ff` sample list) and `ProtocolVersion` is
 * `text "ProtocolVersion" <uint n>`.
 *
 * Machine-readable runtime events (one per state transition, no secrets):
 *   event=net_lease_created host=<h> lease_id=<id> ttl=<n> ok=true
 *   event=net_alive_put key=<k> lease_id=<id> ok=true
 *   event=net_alive_low_ttl host=<h> lease_id=<id> ttl=<n> ok=false
 *   event=net_alive_no_space host=<h> lease_id=<id> ok=false
 *   event=net_alive_retry host=<h> reason=<r> ok=false
 *   event=net_alive_decode_failed key=<k> value=<hex> reason=<r> ok=false
 *   event=net_alive_revoke key=<k> lease_id=<id> ok=<bool>
 *   event=net_alive_stop host=<h> ok=true
 *   event=net_database_space_exceeded reason=<r> ok=false
 *   event=net_network connected=<bool> ok=true
 *   event=net_peer peer=<host:port> connected=<bool> ok=true
 *   event=net_version_match version=<n> created=<bool> ok=true
 *   event=net_version_mismatch our_version=<n> their_version=<n|none> ok=false
 *   event=net_version_decode_failed key=version value=<hex> reason=<r> ok=false
 *   event=net_version_check_failed version=<n> reason=<r> ok=false
 */
import {
  ETCD_ALIVE_RANGE,
  ETCD_VERSION_KEY,
  EtcdKvClient,
  type EtcdKvLogSink,
} from "./etcdKv.ts";
import {
  decodeHostBytes,
  decodeProtocolVersionBytes,
  encodeHostBytes,
  encodeProtocolVersionBytes,
} from "../headLogic/state.ts";
import type { Connectivity, Host, ProtocolVersion } from "../headLogic/types.ts";
import { hostToString, protocolVersion } from "../headLogic/types.ts";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** Protocol version 2 (Hydra network protocol v2: batched etcd values). */
export const DEFAULT_PROTOCOL_VERSION: ProtocolVersion = 2n;
/** Lease TTL granted by `pollConnectivity.createLease` (etcd grant TTL 3). */
export const DEFAULT_LEASE_TTL_SECONDS = 3n;
/** Poll interval between keep-alive / peer polls (Haskell `threadDelay 1` = 1 s). */
export const DEFAULT_ALIVE_POLL_INTERVAL_MS = 1000;
/** Retry delay after a connection-level error (Haskell `threadDelay 1` = 1 s). */
export const DEFAULT_ALIVE_RETRY_DELAY_MS = 1000;
/** Substring of etcd's NOSPACE error / alarm (`databaseSpaceExceeded`). */
export const DATABASE_SPACE_EXCEEDED_TEXT = "database space exceeded";

// ---------------------------------------------------------------------------
// Logging sink + event encoding (same convention as slices 30/31)
// ---------------------------------------------------------------------------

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
// CBOR value codecs (Host / ProtocolVersion as stored in etcd values)
// ---------------------------------------------------------------------------

/** `serialize' @Host`: flat generic-tagged `Host` tokens (no sample list). */
export function encodeHostCbor(host: Host): Uint8Array {
  return encodeHostBytes({ hostname: host.hostname, port: host.port });
}

/** Decode the CBOR `Host` stored in an `alive-<host>` value. */
export function decodeHostCbor(bytes: Uint8Array): Host {
  return decodeHostBytes(bytes);
}

/** `serialize' @ProtocolVersion`: flat generic-tagged `ProtocolVersion` tokens. */
export function encodeProtocolVersionCbor(version: ProtocolVersion): Uint8Array {
  return encodeProtocolVersionBytes(version);
}

/** Decode the CBOR `ProtocolVersion` stored in the `version` key. */
export function decodeProtocolVersionCbor(bytes: Uint8Array): ProtocolVersion {
  return decodeProtocolVersionBytes(bytes);
}

// ---------------------------------------------------------------------------
// Small shared helpers
// ---------------------------------------------------------------------------

/** Error message text independent of error class. */
export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Lower-case hex, matching Haskell `Base16.encode` in failed-decode logs. */
export function hexOf(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

/** Abortable sleep; resolves immediately when the signal is already aborted. */
export function sleep(ms: number, signal: AbortSignal): Promise<void> {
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

/** `Host` equality (`Host { hostname, port }` derived Eq). */
export function hostsEqual(a: Host, b: Host): boolean {
  return a.hostname === b.hostname && a.port === b.port;
}

/**
 * Haskell `Data.List.(\\)`: remove one occurrence of each element of `right`
 * from `left`, preserving order. Used as `alive \\ [advertise]` and for
 * connected/disconnected peer differences.
 */
export function listMinus<T>(
  left: readonly T[],
  right: readonly T[],
  equals: (a: T, b: T) => boolean = Object.is,
): T[] {
  const remaining = left.slice();
  for (const item of right) {
    const idx = remaining.findIndex((candidate) => equals(candidate, item));
    if (idx >= 0) remaining.splice(idx, 1);
  }
  return remaining;
}

// ---------------------------------------------------------------------------
// Protocol version check (Hydra.Network.Etcd `checkVersion`)
// ---------------------------------------------------------------------------

export type VersionCheckOutcome =
  | { readonly kind: "matching"; readonly created: boolean }
  | {
      readonly kind: "mismatch";
      readonly theirVersion: ProtocolVersion | null;
      readonly valueHex?: string;
      readonly decodeError?: string;
    };

function evaluateVersionValue(value: Uint8Array, ourVersion: ProtocolVersion): VersionCheckOutcome {
  try {
    const theirVersion = decodeProtocolVersionCbor(value);
    if (theirVersion === ourVersion) return { kind: "matching", created: false };
    return { kind: "mismatch", theirVersion };
  } catch (error) {
    return {
      kind: "mismatch",
      theirVersion: null,
      valueHex: hexOf(value),
      decodeError: errorMessage(error),
    };
  }
}

/**
 * One `getOrPutVersion` attempt, race-safe against concurrent starts:
 * read the `version` key; if present compare; if absent CAS-create it at
 * mod_revision 0 so only one concurrent node wins and the loser sees the
 * winner's value in the CAS failure range response.
 */
export async function checkVersionOnce(
  client: EtcdKvClient,
  ourVersionInput: ProtocolVersion | number,
): Promise<VersionCheckOutcome> {
  const ourVersion = protocolVersion(ourVersionInput);
  const existing = await client.get(ETCD_VERSION_KEY);
  if (existing !== null) {
    return evaluateVersionValue(existing.value, ourVersion);
  }
  const cas = await client.casPut(ETCD_VERSION_KEY, 0n, encodeProtocolVersionCbor(ourVersion));
  if (cas.succeeded) return { kind: "matching", created: true };
  if (cas.observedKv === null) {
    // `casPut` normally throws `cas_missing_key` before returning null here.
    return { kind: "mismatch", theirVersion: null };
  }
  return evaluateVersionValue(cas.observedKv.value, ourVersion);
}

export interface ProtocolVersionCheckerOptions {
  readonly client: EtcdKvClient;
  readonly protocolVersion: ProtocolVersion | number;
  readonly onConnectivity: (event: Connectivity) => void;
  readonly log?: EtcdKvLogSink;
  /** Retry delay after an etcd request failure (default 1000 ms). */
  readonly retryDelayMs?: number;
}

export interface ProtocolVersionCheckerStats {
  readonly attempts: number;
  readonly retries: number;
}

/**
 * `checkVersion` background thread: retries failed etcd calls until one check
 * succeeds, then emits at most one VersionMismatch connectivity event (or logs
 * `net_version_match`). A mismatch does not stop the node.
 */
export class ProtocolVersionChecker {
  readonly protocolVersion: ProtocolVersion;
  readonly #client: EtcdKvClient;
  readonly #onConnectivity: (event: Connectivity) => void;
  readonly #log: EtcdKvLogSink;
  readonly #retryDelayMs: number;
  readonly #abort = new AbortController();
  readonly #stats = { attempts: 0, retries: 0 };
  #done: Promise<void> | null = null;
  #outcome: VersionCheckOutcome | null = null;

  constructor(options: ProtocolVersionCheckerOptions) {
    this.#client = options.client;
    this.protocolVersion = protocolVersion(options.protocolVersion);
    this.#onConnectivity = options.onConnectivity;
    this.#log = options.log ?? defaultLogSink;
    this.#retryDelayMs = options.retryDelayMs ?? DEFAULT_ALIVE_RETRY_DELAY_MS;
  }

  start(): void {
    if (this.#done === null) this.#done = this.#run();
  }

  async stop(): Promise<void> {
    this.#abort.abort();
    if (this.#done !== null) await this.#done;
  }

  get done(): Promise<void> | null {
    return this.#done;
  }

  get outcome(): VersionCheckOutcome | null {
    return this.#outcome;
  }

  get stats(): ProtocolVersionCheckerStats {
    return { ...this.#stats };
  }

  async #run(): Promise<void> {
    const signal = this.#abort.signal;
    while (!signal.aborted) {
      this.#stats.attempts += 1;
      try {
        const outcome = await checkVersionOnce(this.#client, this.protocolVersion);
        this.#outcome = outcome;
        this.#emitOutcome(outcome);
        return;
      } catch (error) {
        const reason = errorMessage(error);
        this.#stats.retries += 1;
        emitEvent(this.#log, "net_version_check_failed", {
          version: this.protocolVersion.toString(),
          reason,
          ok: false,
        });
        await sleep(this.#retryDelayMs, signal);
      }
    }
  }

  #emitOutcome(outcome: VersionCheckOutcome): void {
    if (outcome.kind === "matching") {
      emitEvent(this.#log, "net_version_match", {
        version: this.protocolVersion.toString(),
        created: outcome.created,
        ok: true,
      });
      return;
    }
    if (outcome.decodeError !== undefined) {
      emitEvent(this.#log, "net_version_decode_failed", {
        key: ETCD_VERSION_KEY,
        value: outcome.valueHex ?? "",
        reason: outcome.decodeError,
        ok: false,
      });
    }
    emitEvent(this.#log, "net_version_mismatch", {
      our_version: this.protocolVersion.toString(),
      their_version: outcome.theirVersion === null ? "none" : outcome.theirVersion.toString(),
      ok: false,
    });
    this.#onConnectivity({
      kind: "VersionMismatch",
      ourVersion: this.protocolVersion,
      theirVersion: outcome.theirVersion,
    });
  }
}

// ---------------------------------------------------------------------------
// Alive lease poller (Hydra.Network.Etcd `pollConnectivity`)
// ---------------------------------------------------------------------------

export interface AlivePollerOptions {
  readonly client: EtcdKvClient;
  /** The advertised host (alive-<host> key + value, removed from peer list). */
  readonly host: Host;
  readonly onConnectivity: (event: Connectivity) => void;
  readonly log?: EtcdKvLogSink;
  /** Lease TTL requested in `leaseGrant` (default 3 s). */
  readonly ttlSeconds?: number | bigint;
  /** Delay between keep-alive/peer polls (default 1000 ms). */
  readonly pollIntervalMs?: number;
  /** Delay after a connection-level failure (default 1000 ms). */
  readonly retryDelayMs?: number;
  /** Optional etcd NOSPACE alarm probe; a throwing probe counts as no alarm. */
  readonly hasNoSpaceAlarm?: () => boolean | Promise<boolean>;
}

export interface AlivePollerStats {
  readonly leaseGrants: number;
  readonly keepAlives: number;
  readonly lowTtl: number;
  readonly retries: number;
  readonly pollCycles: number;
  readonly aliveDecodes: number;
  readonly aliveDecodeErrors: number;
  readonly networkEvents: number;
  readonly peerEvents: number;
}

/**
 * `pollConnectivity`: a lease-backed alive key plus peer polling. Emits
 * NetworkConnected/Disconnected and PeerConnected/Disconnected exactly once
 * per observed change; repeated retries while disconnected do not re-emit.
 */
export class AlivePoller {
  readonly host: Host;
  readonly #hostText: string;
  readonly #aliveKeyText: string;
  readonly #client: EtcdKvClient;
  readonly #onConnectivity: (event: Connectivity) => void;
  readonly #log: EtcdKvLogSink;
  readonly #ttlSeconds: bigint;
  readonly #pollIntervalMs: number;
  readonly #retryDelayMs: number;
  readonly #hasNoSpaceAlarm: (() => boolean | Promise<boolean>) | undefined;
  readonly #abort = new AbortController();
  readonly #stats = {
    leaseGrants: 0,
    keepAlives: 0,
    lowTtl: 0,
    retries: 0,
    pollCycles: 0,
    aliveDecodes: 0,
    aliveDecodeErrors: 0,
    networkEvents: 0,
    peerEvents: 0,
  };

  #done: Promise<void> | null = null;
  #leaseId: bigint | null = null;
  #connected: boolean | null = null;
  #noSpace = false;
  #seenAlive: Host[] = [];
  #alivePeers: Host[] = [];

  constructor(options: AlivePollerOptions) {
    if (!Number.isInteger(options.ttlSeconds ?? 3) && typeof options.ttlSeconds !== "bigint") {
      throw new Error("AlivePoller: ttlSeconds must be an integer");
    }
    const ttl = options.ttlSeconds === undefined ? DEFAULT_LEASE_TTL_SECONDS : BigInt(options.ttlSeconds);
    if (ttl <= 0n) throw new Error(`AlivePoller: ttlSeconds must be > 0, got ${ttl.toString()}`);
    this.#client = options.client;
    this.host = { hostname: options.host.hostname, port: options.host.port };
    this.#hostText = hostToString(this.host);
    this.#aliveKeyText = `alive-${this.#hostText}`;
    this.#onConnectivity = options.onConnectivity;
    this.#log = options.log ?? defaultLogSink;
    this.#ttlSeconds = ttl;
    this.#pollIntervalMs = options.pollIntervalMs ?? DEFAULT_ALIVE_POLL_INTERVAL_MS;
    this.#retryDelayMs = options.retryDelayMs ?? DEFAULT_ALIVE_RETRY_DELAY_MS;
    this.#hasNoSpaceAlarm = options.hasNoSpaceAlarm;
  }

  start(): void {
    if (this.#done === null) this.#done = this.#run();
  }

  /**
   * Stop polling and revoke the current lease so `alive-<host>` disappears
   * immediately (hydra-node stops its etcd member, dropping the lease).
   */
  async stop(): Promise<void> {
    this.#abort.abort();
    if (this.#done !== null) await this.#done;
  }

  get done(): Promise<void> | null {
    return this.#done;
  }

  /** Current lease id while a lease is held (null when none). */
  get activeLeaseId(): bigint | null {
    return this.#leaseId;
  }

  /** `Nothing` before the first report, then true/false as last reported. */
  get connected(): boolean | null {
    return this.#connected;
  }

  get seenAlive(): readonly Host[] {
    return this.#seenAlive.slice();
  }

  get alivePeers(): readonly Host[] {
    return this.#alivePeers.slice();
  }

  get stats(): AlivePollerStats {
    return { ...this.#stats };
  }

  async #run(): Promise<void> {
    const signal = this.#abort.signal;
    try {
      while (!signal.aborted) {
        try {
          await this.#pollOnce(signal);
          // A normal return here means the lease TTL hit 0 or the NOSPACE
          // alarm was seen; the outer loop immediately asks for a fresh lease.
        } catch (error) {
          this.#onConnectionLost(error);
          if (!signal.aborted) await sleep(this.#retryDelayMs, signal);
        }
      }
    } finally {
      const lease = this.#leaseId;
      if (lease !== null) {
        try {
          await this.#client.leaseRevoke(lease);
          emitEvent(this.#log, "net_alive_revoke", {
            key: this.#aliveKeyText,
            lease_id: lease.toString(),
            ok: true,
          });
        } catch (error) {
          emitEvent(this.#log, "net_alive_revoke", {
            key: this.#aliveKeyText,
            lease_id: lease.toString(),
            reason: errorMessage(error),
            ok: false,
          });
        }
        this.#leaseId = null;
      }
      emitEvent(this.#log, "net_alive_stop", { host: this.#hostText, ok: true });
    }
  }

  async #pollOnce(signal: AbortSignal): Promise<void> {
    const lease = await this.#client.leaseGrant(this.#ttlSeconds);
    this.#stats.leaseGrants += 1;
    this.#leaseId = lease.id;
    this.#noSpace = false;
    emitEvent(this.#log, "net_lease_created", {
      host: this.#hostText,
      lease_id: lease.id.toString(),
      ttl: lease.ttl.toString(),
      ok: true,
    });
    // If we can create a lease, we are connected.
    this.#reportConnectivity(true);
    await this.#client.put(this.#aliveKeyText, encodeHostCbor(this.host), { leaseId: lease.id });
    emitEvent(this.#log, "net_alive_put", {
      key: this.#aliveKeyText,
      lease_id: lease.id.toString(),
      ok: true,
    });

    while (!signal.aborted) {
      // Keep our lease alive (one gateway keep-alive per poll, like hydra).
      const keepAlive = await this.#client.leaseKeepAlive(lease.id);
      this.#stats.keepAlives += 1;
      this.#stats.pollCycles += 1;
      if (keepAlive.ttl <= 0n) {
        // The keep alive did not work: no time to live remaining. Get a new
        // lease instead of spinning on a dead one.
        this.#leaseId = null;
        this.#stats.lowTtl += 1;
        emitEvent(this.#log, "net_alive_low_ttl", {
          host: this.#hostText,
          lease_id: lease.id.toString(),
          ttl: keepAlive.ttl.toString(),
          ok: false,
        });
        return;
      }
      if (signal.aborted) return;
      if (await this.#spaceExceeded()) {
        // Stop renewing the lease so the outer loop asks for a new lease; the
        // full database rejects it and the network is reported disconnected.
        this.#leaseId = null;
        emitEvent(this.#log, "net_alive_no_space", {
          host: this.#hostText,
          lease_id: lease.id.toString(),
          ok: false,
        });
        return;
      }

      const alive = await this.#getAlive();
      const othersAlive = listMinus(alive, [this.host], hostsEqual);
      const seenAlive = this.#seenAlive;
      this.#seenAlive = othersAlive;
      this.#alivePeers = othersAlive;
      for (const peer of listMinus(othersAlive, seenAlive, hostsEqual)) {
        this.#emitPeer(peer, true);
      }
      for (const peer of listMinus(seenAlive, othersAlive, hostsEqual)) {
        this.#emitPeer(peer, false);
      }
      await sleep(this.#pollIntervalMs, signal);
    }
  }

  async #getAlive(): Promise<Host[]> {
    const res = await this.#client.range(ETCD_ALIVE_RANGE.key, { rangeEnd: ETCD_ALIVE_RANGE.rangeEnd });
    const hosts: Host[] = [];
    for (const kv of res.kvs) {
      try {
        const decoded = decodeHostCbor(kv.value);
        this.#stats.aliveDecodes += 1;
        hosts.push(decoded);
      } catch (error) {
        this.#stats.aliveDecodeErrors += 1;
        emitEvent(this.#log, "net_alive_decode_failed", {
          key: kv.keyText,
          value: hexOf(kv.value),
          reason: errorMessage(error),
          ok: false,
        });
      }
    }
    return hosts;
  }

  async #spaceExceeded(): Promise<boolean> {
    if (this.#hasNoSpaceAlarm === undefined) return false;
    try {
      return await this.#hasNoSpaceAlarm();
    } catch (error) {
      // The alarm check only adds information; a failure counts as no alarm.
      emitEvent(this.#log, "net_alive_alarm_failed", { reason: errorMessage(error), ok: false });
      return false;
    }
  }

  #onConnectionLost(error: unknown): void {
    const reason = errorMessage(error);
    const noSpace = reason.includes(DATABASE_SPACE_EXCEEDED_TEXT);
    const wasNoSpace = this.#noSpace;
    this.#noSpace = noSpace;
    if (noSpace && !wasNoSpace) {
      emitEvent(this.#log, "net_database_space_exceeded", { reason, ok: false });
    }
    // Report only changes: retries while already disconnected are silent.
    this.#reportConnectivity(false);
    this.#seenAlive = [];
    this.#alivePeers = [];
    this.#stats.retries += 1;
    emitEvent(this.#log, "net_alive_retry", {
      host: this.#hostText,
      reason,
      ok: false,
    });
  }

  #reportConnectivity(connected: boolean): void {
    if (this.#connected === connected) return;
    this.#connected = connected;
    this.#stats.networkEvents += 1;
    emitEvent(this.#log, "net_network", { connected, ok: true });
    this.#onConnectivity({ kind: connected ? "NetworkConnected" : "NetworkDisconnected" });
  }

  #emitPeer(peer: Host, connected: boolean): void {
    this.#stats.peerEvents += 1;
    emitEvent(this.#log, "net_peer", {
      peer: hostToString(peer),
      connected,
      ok: true,
    });
    this.#onConnectivity(
      connected ? { kind: "PeerConnected", peer } : { kind: "PeerDisconnected", peer },
    );
  }
}
