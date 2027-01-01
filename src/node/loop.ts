/**
 * Slice 29 — deterministic node loop driver: pending API transactions, slot
 * tick timer, simulated clocks, outbox draining, stats and machine-readable
 * event= logs. Real network/API/chain adapters land in slices 30-41; here the
 * adapters are recording stubs plus hooked seams.
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0), read from the pinned local checkout at scratch/hydra-src
 * because the slice research URLs again carried a trailing backtick (HTTP 404):
 *   - Hydra/API/HTTPServer.hs: waitForTransactionResult / handleDecommit /
 *     handleRecoverCommitUtxo / handleSideLoadSnapshot matching rules,
 *     OperationTimedOut tags + timeoutMessage, describeStallReason.
 *   - Hydra/Chain/Offline.hs tickForever: aligned slot ticks (chainTime =
 *     slot start, chainPoint = slot + block hash). NodeUnsynced follows from the
 *     reducer's handleOutOfSync using env.unsyncedPeriod (half contestation
 *     period by default, slice 24), so a tick delayed by > unsyncedPeriod moves
 *     the node to NodeUnsynced and the next on-time tick moves it back.
 *   - Hydra/Node/ApiTransactionTimeout.hs: whole-second timeout value.
 *   - Hydra/Node/UnsyncedPeriod.hs: unsynced period env plumbing.
 *   - Hydra/Node/Stats.hs: logged via nodeStats / emitStats.
 *
 * No circular imports: loop.ts -> node.ts -> headLogic/storage; node.ts never
 * imports loop.ts. No IO modules (no node:fs / bun:*); time is simulated.
 */
import { bytesToHex, utf8Bytes, type Party } from "../crypto/hydraKeys.ts";
import {
  posixMsToSlot,
  slotToPosixMs,
  utcTimeToPosixMs,
  type TimeHandle,
} from "../headLogic/closeContest.ts";
import {
  chainPoint,
  utcTimeFromPosixMillis,
  type ChainEvent,
  type ChainPoint,
  type ChainSlot,
  type ChainStateAt,
  type ClientInput,
  type ClientMessage,
  type NominalDiffTime,
  type PostChainTx,
  type SideLoadRequirementFailure,
  type StallReason,
  type UtcTime,
} from "../headLogic/types.ts";
import type { InterpreterConfig } from "../headLogic/interpreter.ts";
import type { ChainRuleEnvironment } from "../headLogic/closeContest.ts";
import type { EventStore } from "../storage/eventStore.ts";
import type { Message } from "../wire/messages.ts";
import {
  addEventSink,
  connect,
  createApiEventSink,
  defaultLogger,
  hydrate,
  nodeStats,
  stepHydraNode,
  wireChainInput,
  wireClientInput,
  wireNetworkInput,
  type ApiEventProjection,
  type ApiTimedServerOutput,
  type ChainAdapter,
  type DraftHydraNode,
  type EventSink,
  type HydraNode,
  type NetworkAdapter,
  type NodeLogger,
  type NodeStats,
  type ServerAdapter,
  type StepResult,
  txIdHexOfTx,
} from "./node.ts";
import { OutboxActionError, type Outbox, type StallBounds } from "./outbox.ts";
import type { Input } from "../headLogic/types.ts";

// ---------------------------------------------------------------------------
// Pending API transactions (Hydra.API.HTTPServer wait rules)
// ---------------------------------------------------------------------------

export type ApiRoute = "NewTx" | "Decommit" | "Recover" | "SideLoadSnapshot";

export type ApiTimeoutTag =
  | "SubmitTxSubmitted"
  | "DecommitSubmitted"
  | "RecoverSubmitted"
  | "SideLoadSnapshotSubmitted";

export type SubmitResponseBody =
  | { readonly tag: "SubmitTxSubmitted" }
  | { readonly tag: "SubmitTxConfirmed"; readonly snapshotNumber: bigint }
  | { readonly tag: "SubmitTxInvalid"; readonly validationError: string }
  | { readonly tag: "SubmitTxRejected"; readonly reason: string };

/** OperationTimedOut JSON: `{tag: <Submission tag>, timeout: <message>}`. */
export interface ApiTimeoutBody {
  readonly tag: ApiTimeoutTag;
  readonly timeout: string;
}

export type ApiResponseBody =
  | SubmitResponseBody
  | ApiTimeoutBody
  | string
  | SideLoadRequirementFailure;

export interface ApiResponse {
  readonly requestId: number;
  readonly route: ApiRoute;
  readonly status: 200 | 202 | 400 | 503;
  readonly body: ApiResponseBody;
  readonly timedOut: boolean;
  readonly resolvedAtMs: number;
}

export interface ApiPendingRequest {
  readonly id: number;
  readonly route: ApiRoute;
  readonly clientInput: ClientInput;
  /** TxId hex for guard checks (NewTx / Decommit / Recover), null otherwise. */
  readonly txIdHex: string | null;
  readonly submittedAtMs: number;
  readonly dueAtMs: number;
}

export interface ApiPendingTransactionsOptions {
  readonly apiTransactionTimeoutSeconds: number;
  readonly logger?: NodeLogger;
}

export type ApiChannelEvent =
  | { readonly kind: "Output"; readonly timed: ApiTimedServerOutput }
  | { readonly kind: "ClientMessage"; readonly message: ClientMessage };

function clientInputKindToRoute(route: ApiRoute): ClientInput["kind"] {
  return route;
}

function clientInputTxIdHex(route: ApiRoute, clientInput: ClientInput): string | null {
  switch (route) {
    case "NewTx":
      return clientInput.kind === "NewTx" ? txIdHexOfTx(clientInput.transaction) : null;
    case "Decommit":
      return clientInput.kind === "Decommit" ? txIdHexOfTx(clientInput.decommitTx) : null;
    case "Recover":
      return clientInput.kind === "Recover" ? bytesToHex(clientInput.recoverTxId) : null;
    case "SideLoadSnapshot":
      return null;
  }
}

/** Haskell `show` for NominalDiffTime (picos) used in drift text. */
export function showNominalDiffTime(picos: NominalDiffTime): string {
  const negative = picos < 0n;
  const abs = negative ? -picos : picos;
  const whole = abs / 1_000_000_000_000n;
  const frac = abs % 1_000_000_000_000n;
  const sign = negative ? "-" : "";
  if (frac === 0n) return `${sign}${whole.toString()}`;
  const fracStr = frac.toString().padStart(12, "0").replace(/0+$/, "");
  return `${sign}${whole.toString()}.${fracStr}`;
}

function describeStallReason(stallReason: StallReason): string {
  return stallReason === "NoProgress"
    ? "is not draining"
    : "is backed up faster than it can send";
}

function formatTimeoutSeconds(seconds: number): string {
  return Number.isInteger(seconds) ? seconds.toString() : seconds.toString();
}

function timeoutTagForRoute(route: ApiRoute): ApiTimeoutTag {
  switch (route) {
    case "NewTx":
      return "SubmitTxSubmitted";
    case "Decommit":
      return "DecommitSubmitted";
    case "Recover":
      return "RecoverSubmitted";
    case "SideLoadSnapshot":
      return "SideLoadSnapshotSubmitted";
  }
}

function timeoutMessageForRoute(route: ApiRoute, seconds: number): string {
  const shown = formatTimeoutSeconds(seconds);
  return route === "NewTx"
    ? `Transaction submission timed out after ${shown} seconds`
    : `Operation timed out after ${shown} seconds`;
}

interface ResolvedBody {
  readonly status: 200 | 202 | 400 | 503;
  readonly body: ApiResponseBody;
}

function rejectedMessageText(
  route: ApiRoute,
  reason: string,
): string {
  switch (route) {
    case "NewTx":
      return reason;
    case "Decommit":
      return `Decommit failed because ${reason}`;
    case "Recover":
      return `Recover failed because ${reason}`;
    case "SideLoadSnapshot":
      return `Side-load snapshot failed because ${reason}`;
  }
}

function resolveOutput(pending: ApiPendingRequest, timed: ApiTimedServerOutput): ResolvedBody | null {
  const output = timed.output;
  switch (pending.route) {
    case "NewTx": {
      if (output.tag === "TxValid") {
        if (bytesToHex(output.transactionId) === pending.txIdHex) {
          return { status: 202, body: { tag: "SubmitTxSubmitted" } };
        }
        return null;
      }
      if (output.tag === "TxInvalid") {
        if (txIdHexOfTx(output.transaction) === pending.txIdHex) {
          return {
            status: 400,
            body: { tag: "SubmitTxInvalid", validationError: output.validationError.reason },
          };
        }
        return null;
      }
      if (output.tag === "SnapshotConfirmed") {
        const confirmed = output.snapshot.confirmed;
        const hit = confirmed.some((tx) => txIdHexOfTx(tx) === pending.txIdHex);
        if (hit) {
          return {
            status: 200,
            body: { tag: "SubmitTxConfirmed", snapshotNumber: output.snapshot.number },
          };
        }
      }
      return null;
    }
    case "Decommit": {
      if (output.tag === "DecommitFinalized") return { status: 200, body: "OK" };
      if (output.tag === "DecommitInvalid") return { status: 400, body: "Decommit invalid" };
      return null;
    }
    case "Recover": {
      if (output.tag === "CommitRecovered") return { status: 200, body: "OK" };
      return null;
    }
    case "SideLoadSnapshot": {
      if (output.tag === "SnapshotSideLoaded") return { status: 200, body: "OK" };
      return null;
    }
  }
}

function resolveClientMessage(
  pending: ApiPendingRequest,
  message: ClientMessage,
): ResolvedBody | null {
  switch (message.kind) {
    case "CommandFailed": {
      // NewTx wait ignores CommandFailed (`Right _ -> go`); other routes fail.
      const clientInput = message.clientInput;
      if (pending.route === "NewTx" && clientInput.kind === "NewTx") return null;
      if (clientInput.kind !== clientInputKindToRoute(pending.route)) return null;
      const text =
        pending.route === "Decommit"
          ? "Decommit failed"
          : pending.route === "Recover"
            ? "Recover failed"
            : "Side-load snapshot failed";
      return { status: 400, body: text };
    }
    case "RejectedInputBecauseUnsynced": {
      const clientInput = message.clientInput;
      if (clientInput.kind !== clientInputKindToRoute(pending.route)) return null;
      const drift = showNominalDiffTime(message.drift);
      if (pending.route === "NewTx") {
        return {
          status: 503,
          body: {
            tag: "SubmitTxRejected",
            reason: `Node is out of sync with chain, drift: ${drift}`,
          },
        };
      }
      // Haskell text keeps the doubled "because because" for Decommit
      // ("Decommit failed because " <> "because node is out of sync ...").
      const reason =
        pending.route === "Decommit"
          ? `because node is out of sync with chain, drift: ${drift}`
          : `node is out of sync with chain, drift: ${drift}`;
      return { status: 503, body: rejectedMessageText(pending.route, reason) };
    }
    case "RejectedInputBecauseBroadcastStalled": {
      // Guarded on the transaction for NewTx and Decommit (shared channel).
      if (pending.route === "NewTx" && message.clientInput.kind === "NewTx") {
        if (txIdHexOfTx(message.clientInput.transaction) !== pending.txIdHex) return null;
        const reason = `Node's outbound message queue ${describeStallReason(message.stallReason)}, ${message.pendingBroadcasts.toString()} messages pending`;
        return { status: 503, body: { tag: "SubmitTxRejected", reason } };
      }
      if (pending.route === "Decommit" && message.clientInput.kind === "Decommit") {
        if (txIdHexOfTx(message.clientInput.decommitTx) !== pending.txIdHex) return null;
        const reason = `because the node's outbound message queue ${describeStallReason(message.stallReason)}, ${message.pendingBroadcasts.toString()} messages pending`;
        return { status: 503, body: rejectedMessageText("Decommit", reason) };
      }
      return null;
    }
    case "SideLoadSnapshotRejected": {
      if (pending.route !== "SideLoadSnapshot") return null;
      if (message.clientInput.kind !== "SideLoadSnapshot") return null;
      return { status: 400, body: message.requirementFailure };
    }
    case "PostTxOnChainFailed":
      return null;
  }
}

function resolveEvent(pending: ApiPendingRequest, event: ApiChannelEvent): ResolvedBody | null {
  return event.kind === "Output"
    ? resolveOutput(pending, event.timed)
    : resolveClientMessage(pending, event.message);
}

/**
 * Pending API transaction waiters: each registered route waits on the shared
 * event channel (TimedServerOutput and ClientMessage, in emission order) using
 * the HTTPServer matching rules, and is dropped with OperationTimedOut after
 * the configured api-transaction-timeout (seconds).
 */
export class ApiPendingTransactions {
  readonly apiTransactionTimeoutSeconds: number;
  readonly responses: ApiResponse[] = [];
  private readonly logger: NodeLogger;
  private readonly timeoutMs: number;
  private nextId = 0;
  private requests: ApiPendingRequest[] = [];

  constructor(options: ApiPendingTransactionsOptions) {
    if (
      !Number.isFinite(options.apiTransactionTimeoutSeconds) ||
      options.apiTransactionTimeoutSeconds < 0
    ) {
      throw new RangeError(
        `apiTransactionTimeoutSeconds must be non-negative, got ${options.apiTransactionTimeoutSeconds}`,
      );
    }
    this.apiTransactionTimeoutSeconds = options.apiTransactionTimeoutSeconds;
    this.timeoutMs = options.apiTransactionTimeoutSeconds * 1000;
    this.logger = options.logger ?? defaultLogger;
  }

  register(route: ApiRoute, clientInput: ClientInput, nowMs: number): ApiPendingRequest {
    const request: ApiPendingRequest = {
      id: this.nextId,
      route,
      clientInput,
      txIdHex: clientInputTxIdHex(route, clientInput),
      submittedAtMs: nowMs,
      dueAtMs: nowMs + this.timeoutMs,
    };
    this.nextId += 1;
    this.requests.push(request);
    this.logger(
      `event=api_tx_pending route=${route} id=${request.id} txid=${request.txIdHex ?? "none"} timeout_ms=${this.timeoutMs} due_ms=${request.dueAtMs} ok=true`,
    );
    return request;
  }

  pending(): readonly ApiPendingRequest[] {
    return this.requests;
  }

  pendingCount(): number {
    return this.requests.length;
  }

  feedOutput(timed: ApiTimedServerOutput, nowMs: number): ApiResponse[] {
    return this.feedEvent({ kind: "Output", timed }, nowMs);
  }

  feedClientMessage(message: ClientMessage, nowMs: number): ApiResponse[] {
    return this.feedEvent({ kind: "ClientMessage", message }, nowMs);
  }

  feedEvent(event: ApiChannelEvent, nowMs: number): ApiResponse[] {
    const resolvedNow: ApiResponse[] = [];
    const remaining: ApiPendingRequest[] = [];
    for (const pending of this.requests) {
      const hit = resolveEvent(pending, event);
      if (hit === null) {
        remaining.push(pending);
        continue;
      }
      const response: ApiResponse = {
        requestId: pending.id,
        route: pending.route,
        status: hit.status,
        body: hit.body,
        timedOut: false,
        resolvedAtMs: nowMs,
      };
      resolvedNow.push(response);
      this.responses.push(response);
      this.logger(
        `event=api_tx_resolved route=${pending.route} id=${pending.id} status=${hit.status} tag=${responseTag(hit.body)} ok=true`,
      );
    }
    this.requests = remaining;
    return resolvedNow;
  }

  /** Drop every pending request whose api-transaction-timeout elapsed. */
  tick(nowMs: number): ApiResponse[] {
    const fired: ApiResponse[] = [];
    const remaining: ApiPendingRequest[] = [];
    for (const pending of this.requests) {
      if (nowMs < pending.dueAtMs) {
        remaining.push(pending);
        continue;
      }
      const body: ApiTimeoutBody = {
        tag: timeoutTagForRoute(pending.route),
        timeout: timeoutMessageForRoute(pending.route, this.apiTransactionTimeoutSeconds),
      };
      const response: ApiResponse = {
        requestId: pending.id,
        route: pending.route,
        status: 202,
        body,
        timedOut: true,
        resolvedAtMs: nowMs,
      };
      fired.push(response);
      this.responses.push(response);
      this.logger(
        `event=api_tx_timeout route=${pending.route} id=${pending.id} txid=${pending.txIdHex ?? "none"} after_ms=${nowMs - pending.submittedAtMs} tag=${body.tag} ok=false`,
      );
    }
    this.requests = remaining;
    return fired;
  }
}

function responseTag(body: ApiResponseBody): string {
  if (typeof body === "string") return "Text";
  if (typeof body === "object" && body !== null && "tag" in body) {
    return String((body as { tag: unknown }).tag);
  }
  if (typeof body === "object" && body !== null && "kind" in body) {
    return String((body as { kind: unknown }).kind);
  }
  return "Unknown";
}

// ---------------------------------------------------------------------------
// Slot tick timer (Hydra.Chain.Offline.tickForever aligned slots)
// ---------------------------------------------------------------------------

export interface SlotTickTimerOptions {
  readonly handle: TimeHandle;
  /** Start at the slot containing this wall time (offline tickForever). */
  readonly startWallMs?: bigint;
  /** Explicit first slot (takes precedence over startWallMs). */
  readonly startSlot?: ChainSlot;
  /** Deterministic 32-byte block hash per slot (default: BE64 slot + zeros). */
  readonly blockHash?: (slot: ChainSlot) => Uint8Array;
  readonly maxTicksPerPoll?: number;
}

function defaultSlotBlockHash(slot: ChainSlot): Uint8Array {
  const hash = new Uint8Array(32);
  const view = new DataView(hash.buffer);
  view.setBigUint64(0, slot, false);
  return hash;
}

/**
 * Deterministic slot tick source: emits `Tick{chainTime = slot start, chainPoint}`
 * aligned to the TimeHandle for every slot whose start time <= wallNow, with a
 * cap per poll so the driver can interleave.
 */
export class SlotTickTimer {
  private readonly handle: TimeHandle;
  private readonly blockHash: (slot: ChainSlot) => Uint8Array;
  private readonly maxTicksPerPoll: number;
  private nextSlotNo: ChainSlot;

  constructor(options: SlotTickTimerOptions) {
    this.handle = options.handle;
    this.blockHash = options.blockHash ?? defaultSlotBlockHash;
    this.maxTicksPerPoll = options.maxTicksPerPoll ?? 1000;
    if (options.startSlot !== undefined) {
      this.nextSlotNo = options.startSlot;
    } else if (options.startWallMs !== undefined) {
      this.nextSlotNo = posixMsToSlot(options.startWallMs, options.handle);
    } else {
      this.nextSlotNo = options.handle.startSlotNo;
    }
  }

  nextSlot(): ChainSlot {
    return this.nextSlotNo;
  }

  nextDuePosixMs(): bigint {
    return slotToPosixMs(this.nextSlotNo, this.handle);
  }

  /** Emit all ticks due at `wallNowMs` (at most maxTicksPerPoll). */
  poll(wallNowMs: bigint): ChainEvent[] {
    const due: ChainEvent[] = [];
    while (
      due.length < this.maxTicksPerPoll &&
      slotToPosixMs(this.nextSlotNo, this.handle) <= wallNowMs
    ) {
      const slot = this.nextSlotNo;
      const dueMs = slotToPosixMs(slot, this.handle);
      const chainTime: UtcTime = utcTimeFromPosixMillis(dueMs);
      const point: ChainPoint = chainPoint(slot, this.blockHash(slot));
      due.push({ kind: "Tick", chainTime, chainPoint: point });
      this.nextSlotNo += 1n;
    }
    return due;
  }
}

// ---------------------------------------------------------------------------
// NodeLoop: deterministic driver over the wired node
// ---------------------------------------------------------------------------

export interface NodeLoopOptions {
  readonly env: ChainRuleEnvironment;
  readonly interpreter: InterpreterConfig;
  readonly initialChainState: ChainStateAt;
  readonly eventStore: EventStore;
  /** Extra sinks replayed during hydration (API sink is added after hydrate). */
  readonly eventSinks?: readonly EventSink[];
  readonly apiTransactionTimeoutSeconds?: number;
  readonly inputQueueCapacity?: number;
  readonly outboxBounds?: StallBounds;
  readonly logger?: NodeLogger;
  /** Wall clock at start (POSIX ms); default 0. */
  readonly initialWallMs?: bigint;
  /** Monotonic sim clock at start (ms); default 0. */
  readonly initialMonoMs?: number;
  readonly tickTimer?: SlotTickTimer | null;
  readonly hooks?: {
    readonly chainPost?: (tx: PostChainTx) => void;
    readonly networkBroadcast?: (msg: Message) => void;
    readonly serverSend?: (msg: ClientMessage) => void;
  };
}

export interface PollResult {
  readonly ticks: readonly ChainEvent[];
  readonly timeouts: readonly ApiResponse[];
}

export class NodeLoop {
  readonly node: HydraNode;
  readonly apiProjection: ApiEventProjection;
  readonly apiPendingTransactions: ApiPendingTransactions;
  /** Shared channel record in emission order: outputs + client messages. */
  readonly apiChannel: ApiChannelEvent[] = [];
  /** Persisted StateEvents emitted by this run (replay events excluded). */
  readonly emittedStateEvents: import("../headLogic/stateEvent.ts").StateEventValue[] = [];
  /** Broadcasts actually performed by the outbox consumer, in order. */
  readonly emittedNetwork: Message[] = [];
  /** Chain submissions performed by OnChainEffect dispatch, in order. */
  readonly postedChainTxs: PostChainTx[] = [];
  /** ClientMessages sent to the API server, in order. */
  readonly sentClientMessages: ClientMessage[] = [];
  /** Outbox failures observed by `drainOutbox`. */
  readonly outboxFailures: OutboxActionError[] = [];
  readonly logLines: string[] = [];

  private monoMs: number;
  private wallMs: bigint;
  private readonly tickTimer: SlotTickTimer | null;
  private readonly logger: NodeLogger;
  private readonly forwardLogger: NodeLogger | undefined;
  private readonly hooks: NonNullable<NodeLoopOptions["hooks"]>;
  private readonly chainWire: (event: ChainEvent) => void;
  private readonly clientWire: (clientInput: ClientInput) => void;
  private readonly networkWire: ReturnType<typeof wireNetworkInput>;

  constructor(options: NodeLoopOptions) {
    this.monoMs = options.initialMonoMs ?? 0;
    this.wallMs = options.initialWallMs ?? 0n;
    this.tickTimer = options.tickTimer ?? null;
    this.forwardLogger = options.logger;
    this.hooks = options.hooks ?? {};
    this.logger = (line: string): void => {
      this.logLines.push(line);
      if (this.forwardLogger !== undefined) this.forwardLogger(line);
      else defaultLogger(line);
    };

    const chain: ChainAdapter = {
      postTx: (tx) => {
        this.postedChainTxs.push(tx);
        this.hooks.chainPost?.(tx);
      },
    };
    const network: NetworkAdapter = {
      broadcast: (message) => {
        this.emittedNetwork.push(message);
        this.hooks.networkBroadcast?.(message);
      },
    };
    const server: ServerAdapter = {
      sendMessage: (clientMessage) => {
        this.sentClientMessages.push(clientMessage);
        this.recordChannelClientMessage(clientMessage);
        this.hooks.serverSend?.(clientMessage);
      },
    };

    const draft: DraftHydraNode = hydrate({
      env: options.env,
      interpreter: options.interpreter,
      initialChainState: options.initialChainState,
      eventStore: options.eventStore,
      eventSinks: options.eventSinks,
      apiTransactionTimeoutSeconds: options.apiTransactionTimeoutSeconds,
      inputQueueCapacity: options.inputQueueCapacity,
      outboxBounds: options.outboxBounds,
      logger: this.logger,
    });
    // Add the API sink after hydration (addEventSink prepends it, as Run.hs).
    this.apiProjection = createApiEventSink((timed) => {
      this.recordChannelOutput(timed);
    });
    const withApi = addEventSink(draft, this.apiProjection.sink);
    this.node = connect(chain, network, server, withApi);

    this.apiPendingTransactions = new ApiPendingTransactions({
      apiTransactionTimeoutSeconds: this.node.config.apiTransactionTimeoutSeconds,
      logger: this.logger,
    });
    this.chainWire = wireChainInput(this.node);
    this.clientWire = wireClientInput(this.node);
    this.networkWire = wireNetworkInput(this.node);
  }

  get clockMs(): number {
    return this.monoMs;
  }

  get wallPosixMs(): bigint {
    return this.wallMs;
  }

  utcNow(): UtcTime {
    return utcTimeFromPosixMillis(this.wallMs);
  }

  nodeState(): import("../headLogic/state.ts").NodeState {
    return this.node.nodeStateHandler.queryNodeState();
  }

  chainStateHistory(): import("../headLogic/chainHistory.ts").ChainStateHistory {
    return this.node.chainStateHistory;
  }

  private recordChannelOutput(timed: ApiTimedServerOutput): void {
    const event: ApiChannelEvent = { kind: "Output", timed };
    this.apiChannel.push(event);
    this.apiPendingTransactions.feedOutput(timed, this.monoMs);
  }

  private recordChannelClientMessage(message: ClientMessage): void {
    const event: ApiChannelEvent = { kind: "ClientMessage", message };
    this.apiChannel.push(event);
    this.apiPendingTransactions.feedClientMessage(message, this.monoMs);
  }

  /** Advance both simulated clocks (ms); does not emit timers until pollTimers. */
  advance(ms: number): void {
    if (!Number.isFinite(ms) || ms < 0) throw new RangeError(`advance ms must be non-negative, got ${ms}`);
    const wholeMs = Math.round(ms);
    this.monoMs += wholeMs;
    this.wallMs += BigInt(wholeMs);
    this.node.inputQueue.setClock(this.monoMs);
    this.node.networkOutbox.setClock(this.monoMs);
  }

  /** Advance to an absolute simulated monotonic time, moving the wall clock. */
  advanceToMono(targetMs: number): void {
    if (targetMs < this.monoMs) throw new RangeError(`clock cannot go backwards (${targetMs} < ${this.monoMs})`);
    this.advance(targetMs - this.monoMs);
  }

  enqueueChainEvent(event: ChainEvent): void {
    this.node.inputQueue.setClock(this.monoMs);
    this.chainWire(event);
  }

  enqueueClientInput(clientInput: ClientInput): void {
    this.node.inputQueue.setClock(this.monoMs);
    this.clientWire(clientInput);
  }

  deliverNetworkMessage(sender: Party, msg: Message): void {
    this.node.inputQueue.setClock(this.monoMs);
    this.networkWire.deliver(sender, msg);
  }

  connectivity(connectivity: Parameters<typeof this.networkWire.onConnectivity>[0]): void {
    this.node.inputQueue.setClock(this.monoMs);
    this.networkWire.onConnectivity(connectivity);
  }

  /**
   * Register a pending API request for `route` and enqueue the client input
   * (HTTPServer duplicates the channel then calls putClientInput).
   */
  submitApiRequest(route: ApiRoute, clientInput: ClientInput): ApiPendingRequest {
    const request = this.apiPendingTransactions.register(route, clientInput, this.monoMs);
    this.enqueueClientInput(clientInput);
    return request;
  }

  submitTx(transaction: Extract<ClientInput, { kind: "NewTx" }>["transaction"]): ApiPendingRequest {
    return this.submitApiRequest("NewTx", { kind: "NewTx", transaction });
  }

  /**
   * Poll due slot ticks (enqueued as ChainInput Tick) and api timeouts.
   */
  pollTimers(): PollResult {
    const ticks: ChainEvent[] = [];
    const timeouts: ApiResponse[] = [];
    if (this.tickTimer !== null) {
      const due = this.tickTimer.poll(this.wallMs);
      for (const tick of due) {
        this.enqueueChainEvent(tick);
        if (tick.kind === "Tick") {
          const slot = tick.chainPoint.kind === "ChainPointAtGenesis" ? 0n : tick.chainPoint.slot;
          this.logger(
            `event=node_tick slot=${slot.toString()} chain_time_ms=${utcTimeToPosixMs(tick.chainTime).toString()} ok=true`,
          );
        }
        ticks.push(tick);
      }
    }
    const fired = this.apiPendingTransactions.tick(this.monoMs);
    for (const response of fired) timeouts.push(response);
    return { ticks, timeouts };
  }

  /**
   * Drain all queued network outbox actions at the current clock. On action
   * failure the StateEvents were already persisted (processStateChanges runs
   * before processEffects), the failure is recorded and OutboxActionError is
   * rethrown (Haskell: the outbox thread dies).
   */
  drainOutbox(): number {
    this.node.networkOutbox.setClock(this.monoMs);
    try {
      return this.node.networkOutbox.drainOutbox(this.monoMs);
    } catch (err) {
      if (err instanceof OutboxActionError) {
        this.outboxFailures.push(err);
        this.logger(
          `event=node_outbox_failure ordinal=${err.actionOrdinal} pending=${err.pendingActions} ok=false`,
        );
      }
      throw err;
    }
  }

  /**
   * Run one input through the node. When the queue has no ready item but a
   * delayed re-enqueue writer is pending, advances the sim clock to its due
   * time (deterministic waitDelay) and polls timers. Returns null when idle.
   */
  step(options?: { readonly autoDrain?: boolean; readonly autoAdvanceDelayed?: boolean }): StepResult | null {
    this.node.inputQueue.setClock(this.monoMs);
    this.node.networkOutbox.setClock(this.monoMs);
    if (this.node.inputQueue.queuedCount() === 0) {
      const due = this.node.inputQueue.nextDueAt();
      if (due !== null && (options?.autoAdvanceDelayed ?? true)) {
        this.advanceToMono(due);
        this.pollTimers();
      }
    }
    const result = stepHydraNode(this.node, this.utcNow(), this.monoMs);
    if (result === null) return null;
    for (const event of result.stateEvents) this.emittedStateEvents.push(event);
    if (options?.autoDrain ?? true) {
      this.drainOutbox();
    }
    return result;
  }

  /**
   * Deterministically drain ready inputs until none are left (and no tick timer
   * fires earlier). Polls timers once per iteration; returns step results.
   */
  runToCompletion(options?: {
    readonly maxSteps?: number;
    readonly autoDrain?: boolean;
    readonly pollTimers?: boolean;
  }): StepResult[] {
    const maxSteps = options?.maxSteps ?? 10_000;
    const results: StepResult[] = [];
    const pollTimers = options?.pollTimers ?? true;
    const autoDrain = options?.autoDrain ?? true;
    for (let i = 0; i < maxSteps; i += 1) {
      if (pollTimers) this.pollTimers();
      const result = this.step({ autoDrain, autoAdvanceDelayed: true });
      if (result === null) break;
      results.push(result);
    }
    return results;
  }

  stats(): NodeStats {
    const queue = this.node.inputQueue.queueStats();
    const stats = nodeStats(queue.queued, queue.parked, this.nodeState());
    this.logger(
      `event=node_stats phase=${stats.phase} synced=${stats.synchronized} queued=${stats.queuedInputs} parked=${stats.parkedInputs} confirmed=${stats.confirmedNumber} snapshot_pending=${stats.snapshotPending} missing_sigs=${stats.missingSignatures} pending_txs=${stats.pendingTransactions} deposits_inactive=${stats.inactiveDeposits} deposits_active=${stats.activeDeposits} deposits_expired=${stats.expiredDeposits} decommit=${stats.decommitState} fanout_remaining=${stats.fanoutRemainingOutputs} fanout_mode=${stats.fanoutMode}`,
    );
    return stats;
  }

  emitStats(): NodeStats {
    return this.stats();
  }

  /** Reference to the network outbox for direct outbox assertions. */
  outbox(): Outbox {
    return this.node.networkOutbox;
  }
}

export type { Input };
