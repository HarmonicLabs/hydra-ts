/**
 * Hydra API WebSocket server (slice 35).
 *
 * Ports `hydra-node/src/Hydra/API/WSServer.hs` at pin 3432926:
 *
 * - `Bun.serve` upgrades `<api-root>?history=&snapshot-utxo=&address=&encoding=`
 *   into a websocket connection; JSON is text frames, `encoding=cbor` binary.
 * - On open: optional history replay (`history=yes`) filtered by `address`
 *   via `txContainsAddr`, then a `Greetings` message with current node state.
 * - Live `TimedServerOutput` messages are filtered per connection and encoded
 *   with `prepareServerOutput`; `ClientMessage` rejections are unfiltered.
 * - Inbound frames are decoded per negotiated encoding, admission-checked,
 *   and either handed to `onClientInput` or answered with `InvalidInput`.
 * - `stop()` closes every socket with code 1000 and stops the listener.
 *
 * Every state transition emits one machine-readable log line
 * (`event=api_ws_connect ...`, `event=api_ws_replay ...`, ...).
 */
import type { Server, ServerWebSocket } from "bun";
import { getSnapshot, type HeadState, type NodeState } from "../headLogic/state.ts";
import { OnChainId as HeadOnChainId, type StallReason } from "../headLogic/types.ts";
import { HeadId } from "../wire/headTypes.ts";
import { Party } from "../crypto/hydraKeys.ts";
import { UTxO } from "@harmoniclabs/cardano-ledger-ts";
import type { SnapshotUTxO } from "../wire/snapshot.ts";
import type { ClientInput, ClientMessage } from "../headLogic/types.ts";
import type { ApiTimedServerOutput } from "../node/node.ts";
import {
  encodeGreetingsCbor,
  encodeInvalidInputCbor,
  encodeClientMessageCbor,
  clientMessageJsonText,
  greetingsJsonText,
  invalidInputJsonText,
  prepareServerOutputCbor,
  prepareServerOutputText,
  addressFilterPassesOutput,
  type ApiEnvironmentView,
  type ApiGreetings,
  type ApiNetworkInfo,
  type HeadStatus,
  type WsQueryConfig,
} from "./serverOutput.ts";
import { wsQueryConfigFromQuery } from "./serverOutput.ts";
import {
  decodeValidClientInput,
  describeWireInput,
} from "./clientInput.ts";
import type { ApiEncoding } from "./encoding.ts";
import { stringifyApiJson } from "./encoding.ts";

// ---------------------------------------------------------------------------
// Public option / handle types
// ---------------------------------------------------------------------------

export interface EnvironmentViewInit {
  readonly party: Party | { readonly vkey: string } | string;
  readonly otherParties: readonly (Party | { readonly vkey: string } | string)[];
  readonly participants: readonly (HeadOnChainId | string | Uint8Array)[];
  readonly contestationPeriod: number | bigint;
  readonly depositPeriod: number | bigint;
  readonly depositActivation: number | bigint;
  readonly unsyncedPeriod: number | bigint;
  readonly configuredPeers: string;
}

export interface NetworkInfoInit {
  readonly networkConnected: boolean;
  readonly broadcastStall: StallReason | null;
  readonly peersInfo:
    | ReadonlyMap<string, boolean>
    | Readonly<Record<string, boolean>>;
}

export interface WsApiOptions {
  /** The node's party (Greetings.me). */
  readonly party: Party | { readonly vkey: string } | string;
  /** Public environment view (Greetings.env). */
  readonly environment: EnvironmentViewInit;
  /** hydra-node version string (Greetings.hydraNodeVersion). */
  readonly hydraNodeVersion: string;
  /** Current NodeState read model (Greetings head status + snapshot UTxO). */
  readonly getNodeState: () => NodeState | Promise<NodeState>;
  /** Current NetworkInfo read model. */
  readonly getNetworkInfo: () => NetworkInfoInit | Promise<NetworkInfoInit>;
  /** Live broadcast-stall override (queryBroadcastStall in WSServer.hs). */
  readonly queryBroadcastStall?: () => StallReason | null | Promise<StallReason | null>;
  /** Historical TimedServerOutputs in event-store order (replayed when history=yes). */
  readonly history?: () =>
    | readonly ApiTimedServerOutput[]
    | Promise<readonly ApiTimedServerOutput[]>;
  /** Callback for accepted ClientInput commands. */
  readonly onClientInput?: (input: ClientInput) => void | Promise<void>;
  /** Default: 30000 ms; 0 disables the ping loop. */
  readonly pingIntervalMs?: number;
  /** Default port 4001 (Hydra API default); pass 0 for an ephemeral port. */
  readonly port?: number;
  readonly hostname?: string;
  /** Machine-readable runtime event sink; defaults to console.log per line. */
  readonly logger?: (line: string) => void;
}

export interface WsApiHandle {
  readonly port: number;
  readonly url: string;
  readonly hostname: string;
  /** Broadcast one live ServerOutput to all connections (address-filtered). */
  publishOutput(timed: ApiTimedServerOutput): void;
  /** Broadcast one ClientMessage rejection to all connections (unfiltered). */
  publishClientMessage(message: ClientMessage): void;
  /** Current open connection count. */
  connectionCount(): number;
  /** Close every socket cleanly (code 1000) and stop the listener. */
  stop(reason?: string): Promise<void>;
}

export interface WsServerOptions extends WsApiOptions {
  readonly port: number;
}

// ---------------------------------------------------------------------------
// Normalisation helpers
// ---------------------------------------------------------------------------

const defaultLogger = (line: string): void => {
  console.log(line);
};

function toParty(value: Party | { readonly vkey: string } | string): Party {
  if (value instanceof Party) return value;
  if (typeof value === "string") return new Party(value);
  return new Party(value.vkey);
}

function toOnChainId(value: HeadOnChainId | string | Uint8Array): HeadOnChainId {
  if (value instanceof HeadOnChainId) return value;
  if (typeof value === "string") {
    const clean = value.trim().replace(/^0x/, "");
    return new HeadOnChainId(Uint8Array.from(Buffer.from(clean, "hex")));
  }
  if (value instanceof Uint8Array) return new HeadOnChainId(new Uint8Array(value));
  const candidate = value as { readonly bytes?: unknown; readonly toHex?: () => string };
  if (candidate.bytes instanceof Uint8Array) return new HeadOnChainId(new Uint8Array(candidate.bytes));
  if (typeof candidate.toHex === "function") {
    const clean = candidate.toHex().replace(/^0x/, "");
    return new HeadOnChainId(Uint8Array.from(Buffer.from(clean, "hex")));
  }
  return new HeadOnChainId(new Uint8Array(0));
}

function toBigInt(value: number | bigint): bigint {
  return typeof value === "bigint" ? value : BigInt(Math.trunc(value));
}

function normaliseEnvironment(env: EnvironmentViewInit): ApiEnvironmentView {
  return {
    party: toParty(env.party),
    otherParties: env.otherParties.map(toParty),
    participants: env.participants.map(toOnChainId),
    contestationPeriod: toBigInt(env.contestationPeriod),
    depositPeriod: toBigInt(env.depositPeriod),
    depositActivation: toBigInt(env.depositActivation),
    unsyncedPeriod: toBigInt(env.unsyncedPeriod),
    configuredPeers: env.configuredPeers,
  };
}

function normaliseNetworkInfo(info: NetworkInfoInit): ApiNetworkInfo {
  const peers =
    info.peersInfo instanceof Map
      ? new Map(info.peersInfo)
      : new Map(Object.entries(info.peersInfo as Record<string, boolean>));
  return {
    networkConnected: info.networkConnected,
    broadcastStall: info.broadcastStall,
    peersInfo: peers,
  };
}

// ---------------------------------------------------------------------------
// Greetings projection (getHeadStatus / getHeadId / getSnapshotUtxo)
// ---------------------------------------------------------------------------

function headStatusOf(state: HeadState): HeadStatus {
  switch (state.kind) {
    case "Idle":
    case "Finalized":
      return "Idle";
    case "Open":
      return "Open";
    case "Closed":
      return state.state.readyToFanoutSent ? "FanoutPossible" : "Closed";
    case "FanoutProgress":
      return "FanningOut";
    default: {
      const exhaustive: never = state;
      return exhaustive;
    }
  }
}

function headIdOf(state: HeadState): HeadId | null {
  switch (state.kind) {
    case "Idle":
    case "Finalized":
      return null;
    case "Open":
      return state.state.headId;
    case "Closed":
      return state.state.headId;
    case "FanoutProgress":
      return state.state.headId;
    default: {
      const exhaustive: never = state;
      return exhaustive;
    }
  }
}

function sortedUtxo(entries: SnapshotUTxO): SnapshotUTxO {
  return [...entries].sort((a, b) => UTxO.sort(a, b));
}

function snapshotUtxoOf(state: HeadState): SnapshotUTxO | null {
  switch (state.kind) {
    case "Idle":
    case "Finalized":
      return null;
    case "Open": {
      const snap = getSnapshot(state.state.coordinatedHeadState.confirmedSnapshot);
      return sortedUtxo([...snap.utxo, ...(snap.utxoToCommit ?? [])]);
    }
    case "Closed": {
      const snap = getSnapshot(state.state.confirmedSnapshot);
      return sortedUtxo([...snap.utxo, ...(snap.utxoToCommit ?? [])]);
    }
    case "FanoutProgress": {
      const snap = getSnapshot(state.state.confirmedSnapshot);
      return sortedUtxo([...snap.utxo, ...(snap.utxoToCommit ?? [])]);
    }
    default: {
      const exhaustive: never = state;
      return exhaustive;
    }
  }
}

// ---------------------------------------------------------------------------
// Frame encoding / sending
// ---------------------------------------------------------------------------

type SendFrame = (encoding: ApiEncoding, jsonText: string, cborBytes: () => Uint8Array) => void;

interface ConnectionRecord {
  readonly id: number;
  readonly config: WsQueryConfig;
  readonly ws: ServerWebSocket<WsConnectionData>;
  chain: Promise<void>;
  closed: boolean;
  pingTimer: ReturnType<typeof setInterval> | null;
  closeWaiters: Array<() => void>;
}

interface WsConnectionData {
  readonly id: number;
  readonly config: WsQueryConfig;
}

function sendTextOrBinary(
  ws: ServerWebSocket<WsConnectionData>,
  encoding: ApiEncoding,
  jsonText: string,
  cborBytes: () => Uint8Array,
): void {
  if (encoding === "cbor") {
    ws.send(cborBytes());
  } else {
    ws.send(jsonText);
  }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

export function startWsApiServer(options: WsApiOptions): WsApiHandle {
  const log = options.logger ?? defaultLogger;
  const environment = normaliseEnvironment(options.environment);
  const me = toParty(options.party);
  const pingIntervalMs = options.pingIntervalMs ?? 30_000;
  const hostname = options.hostname ?? "127.0.0.1";
  const portRequested = options.port ?? 4001;

  const connections = new Map<number, ConnectionRecord>();
  let nextId = 1;
  let stopping: Promise<void> | null = null;

  const closeWaitPromise = (conn: ConnectionRecord): Promise<void> => {
    if (conn.closed) return Promise.resolve();
    return new Promise<void>((resolve) => {
      conn.closeWaiters.push(resolve);
    });
  };

  const enqueue = (conn: ConnectionRecord, task: () => void | Promise<void>): void => {
    conn.chain = conn.chain
      .then(async () => {
        if (conn.closed) return;
        await task();
      })
      .catch((err: unknown) => {
        log(
          `event=api_ws_task_error conn=${conn.id} error=${JSON.stringify(
            err instanceof Error ? err.message : String(err),
          )}`,
        );
      });
  };

  const buildGreetings = async (config: WsQueryConfig): Promise<ApiGreetings> => {
    const nodeState = await options.getNodeState();
    const netBase = normaliseNetworkInfo(await options.getNetworkInfo());
    const stall = options.queryBroadcastStall
      ? await options.queryBroadcastStall()
      : netBase.broadcastStall;
    const networkInfo: ApiNetworkInfo = {
      ...netBase,
      broadcastStall: stall ?? null,
    };
    const headState = nodeState.headState;
    const headStatus = headStatusOf(headState);
    const hydraHeadId = headIdOf(headState);
    const snapshotUtxo =
      config.utxoInSnapshot === "with" ? snapshotUtxoOf(headState) : null;
    return {
      me,
      headStatus,
      hydraHeadId,
      snapshotUtxo,
      hydraNodeVersion: options.hydraNodeVersion,
      env: environment,
      networkInfo,
      chainSyncedStatus: nodeState.kind === "NodeInSync" ? "InSync" : "CatchingUp",
      currentSlot: nodeState.chainPointTime.currentSlot,
    };
  };

  const sendGreeting = async (conn: ConnectionRecord): Promise<void> => {
    const greeting = await buildGreetings(conn.config);
    if (conn.closed) return;
    sendTextOrBinary(
      conn.ws,
      conn.config.encoding,
      greetingsJsonText(greeting),
      () => encodeGreetingsCbor(greeting),
    );
    log(
      `event=api_ws_greeting conn=${conn.id} head_status=${greeting.headStatus} synced=${greeting.chainSyncedStatus} slot=${greeting.currentSlot.toString()} snapshot_utxo=${greeting.snapshotUtxo === null ? "none" : "with"} ok=true`,
    );
  };

  const runReplayThenGreeting = async (conn: ConnectionRecord): Promise<void> => {
    if (conn.config.history && options.history !== undefined) {
      const history = await options.history();
      let sent = 0;
      let skipped = 0;
      for (const timed of history) {
        if (conn.closed) return;
        if (!addressFilterPassesOutput(conn.config, timed)) {
          skipped += 1;
          continue;
        }
        sendOutputFrame(conn, timed);
        sent += 1;
      }
      log(
        `event=api_ws_replay conn=${conn.id} history=${history.length} sent=${sent} skipped=${skipped} ok=true`,
      );
    }
    await sendGreeting(conn);
  };

  const sendOutputFrame = (conn: ConnectionRecord, timed: ApiTimedServerOutput): void => {
    const config = conn.config;
    sendTextOrBinary(
      conn.ws,
      config.encoding,
      prepareServerOutputText(config, timed),
      () => prepareServerOutputCbor(config, timed),
    );
    log(
      `event=api_ws_output_sent conn=${conn.id} tag=${timed.output.tag} seq=${timed.seq.toString()} ok=true`,
    );
  };

  const sendInvalidInput = (conn: ConnectionRecord, reason: string, input: string): void => {
    sendTextOrBinary(
      conn.ws,
      conn.config.encoding,
      invalidInputJsonText({ reason, input }),
      () => encodeInvalidInputCbor({ reason, input }),
    );
    log(
      `event=api_ws_invalid_input conn=${conn.id} reason_len=${reason.length} input_len=${input.length} ok=false`,
    );
  };

  const server: Server<WsConnectionData> = Bun.serve<WsConnectionData>({
    port: portRequested,
    hostname,
    fetch(req, srv) {
      const url = new URL(req.url);
      if (url.pathname !== "/") {
        return new Response("Not Found", { status: 404 });
      }
      const config = wsQueryConfigFromQuery(url.search);
      const id = nextId;
      nextId += 1;
      const upgraded = srv.upgrade(req, { data: { id, config } });
      if (upgraded) return undefined;
      return new Response("Upgrade Required", {
        status: 426,
        headers: { connection: "Upgrade", upgrade: "websocket" },
      });
    },
    websocket: {
      open(ws) {
        const data = ws.data;
        const conn: ConnectionRecord = {
          id: data.id,
          config: data.config,
          ws,
          chain: Promise.resolve(),
          closed: false,
          pingTimer: null,
          closeWaiters: [],
        };
        connections.set(conn.id, conn);
        log(
          `event=api_ws_connect conn=${conn.id} history=${conn.config.history ? "yes" : "no"} address=${conn.config.addressInTx.kind === "with" ? "with" : "without"} snapshot_utxo=${conn.config.utxoInSnapshot} encoding=${conn.config.encoding} ok=true`,
        );
        if (pingIntervalMs > 0) {
          conn.pingTimer = setInterval(() => {
            if (!conn.closed) {
              try {
                ws.ping();
              } catch {
                // socket already gone; close handler cleans up
              }
            }
          }, pingIntervalMs);
          if (typeof (conn.pingTimer as { unref?: () => void }).unref === "function") {
            (conn.pingTimer as { unref: () => void }).unref();
          }
        }
        conn.chain = runReplayThenGreeting(conn).catch((err: unknown) => {
          log(
            `event=api_ws_open_error conn=${conn.id} error=${JSON.stringify(
              err instanceof Error ? err.message : String(err),
            )}`,
          );
        });
      },
      message(ws, message) {
        const data = ws.data;
        const conn = connections.get(data.id);
        if (conn === undefined) return;
        const bytes =
          typeof message === "string"
            ? new Uint8Array(Buffer.from(message, "utf8"))
            : new Uint8Array(message as Uint8Array);
        // Process inbound frames after history replay + greeting, preserving
        // the WSServer.hs receive/send loop ordering.
        enqueue(conn, async () => {
          const receivedText = describeWireInput(conn.config.encoding, bytes);
          const decoded = decodeValidClientInput(conn.config.encoding, bytes);
          if (!decoded.ok) {
            sendInvalidInput(conn, decoded.reason, receivedText);
            return;
          }
          log(
            `event=api_ws_client_input conn=${conn.id} kind=${decoded.input.kind} ok=true`,
          );
          if (options.onClientInput !== undefined) {
            try {
              await options.onClientInput(decoded.input);
            } catch (err: unknown) {
              log(
                `event=api_ws_input_callback_error conn=${conn.id} kind=${decoded.input.kind} error=${JSON.stringify(
                  err instanceof Error ? err.message : String(err),
                )}`,
              );
            }
          }
        });
      },
      close(ws, code, reason) {
        const data = ws.data;
        const conn = connections.get(data.id);
        if (conn === undefined) return;
        conn.closed = true;
        if (conn.pingTimer !== null) {
          clearInterval(conn.pingTimer);
          conn.pingTimer = null;
        }
        connections.delete(conn.id);
        log(
          `event=api_ws_close conn=${conn.id} code=${code} clean=${code === 1000} reason=${JSON.stringify(reason)}`,
        );
        const waiters = conn.closeWaiters.splice(0);
        for (const resolve of waiters) resolve();
      },
    },
  });

  const actualPort = server.port ?? portRequested;
  log(`event=api_ws_start port=${actualPort} host=${hostname} ok=true`);

  let stopped = false;

  const handle: WsApiHandle = {
    port: actualPort,
    hostname,
    url: `ws://${hostname}:${actualPort}/`,
    connectionCount: () => connections.size,
    publishOutput(timed: ApiTimedServerOutput): void {
      if (stopped) return;
      for (const conn of connections.values()) {
        if (conn.closed) continue;
        if (!addressFilterPassesOutput(conn.config, timed)) continue;
        enqueue(conn, () => {
          if (!conn.closed) sendOutputFrame(conn, timed);
        });
      }
    },
    publishClientMessage(message: ClientMessage): void {
      if (stopped) return;
      for (const conn of connections.values()) {
        if (conn.closed) continue;
        enqueue(conn, () => {
          if (conn.closed) return;
          sendTextOrBinary(
            conn.ws,
            conn.config.encoding,
            clientMessageJsonText(message),
            () => encodeClientMessageCbor(message),
          );
          log(`event=api_ws_client_message_sent conn=${conn.id} tag=${message.kind} ok=true`);
        });
      }
    },
    stop(reason = "node shutdown"): Promise<void> {
      if (stopping !== null) return stopping;
      const active = [...connections.values()];
      log(`event=api_ws_stop conns=${active.length} ok=true`);
      const waits = active.map((conn) => {
        if (!conn.closed) {
          try {
            conn.ws.close(1000, reason);
          } catch {
            // already closed
          }
        }
        return closeWaitPromise(conn);
      });
      stopping = (async () => {
        await Promise.race([
          Promise.all(waits),
          new Promise<void>((resolve) => {
            const timer = setTimeout(resolve, 2000);
            if (typeof (timer as { unref?: () => void }).unref === "function") {
              (timer as { unref: () => void }).unref();
            }
          }),
        ]);
        const remaining = connections.size;
        // If any socket ignored the close frame, stop(true) force-closes the rest;
        // the normal path finishes with stop(false) after every socket closed.
        if (remaining === 0) await server.stop(false);
        else await server.stop(true);
        stopped = true;
        log(`event=api_ws_stopped remaining=${remaining} ok=true`);
      })();
      return stopping;
    },
  };
  return handle;
}

// Re-export the query-config helper and frame codec type for callers/tests.
export { wsQueryConfigFromQuery, stringifyApiJson };
