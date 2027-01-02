/**
 * Slice 36 — Hydra HTTP API commit/decommit handlers
 * (Hydra.API.HTTPServer.handleDraftCommitUtxo / handleDecommit /
 * handleRecoverCommitUtxo at pin 3432926).
 *
 * - POST /commit: decode `DraftCommitTxRequest` (JSON Full / Simple / direct
 *   UTxO or CBOR tagged), project CommitInfo + confirmed snapshot, compute the
 *   deposit deadline (`now + depositActivation + 2 * depositPeriod`), invoke the
 *   direct-chain `draftDepositTx` capability or the buildooor fallback, and map
 *   errors (400 invalid/PostTxError, 500 unexpected, 200 Transaction envelope).
 * - POST /decommit and DELETE /commits/{txid}: put a ClientInput, subscribe to
 *   the shared response channel (duplicating the TChan before submitting), and
 *   await the matching ServerOutput / ClientMessage reply per HTTPServer.hs;
 *   202 OperationTimedOut on api-transaction-timeout.
 *
 * Each transition emits one machine-readable `event=api_*` line with the txid
 * and outcome; no secrets.
 */
import type { ProtocolParameters } from "@harmoniclabs/cardano-ledger-ts";
import type { HeadId, Tx } from "../wire/headTypes.ts";
import type { ClientInput, ClientMessage } from "../headLogic/types.ts";
import type { NodeState } from "../headLogic/state.ts";
import { bytesToHex, hexToBytes } from "../crypto/hydraKeys.ts";
import { decodeLedgerTx } from "../ledger/applyTx.ts";
import {
  DEFAULT_API_TRANSACTION_TIMEOUT,
  DEFAULT_DEPOSIT_ACTIVATION,
  DEFAULT_DEPOSIT_PERIOD,
} from "../config/options.ts";
import { showNominalDiffTime } from "../node/loop.ts";
import type { ApiServerOutput } from "../node/node.ts";
import {
  buildCommitDraft,
  DepositTooLargeError,
  DepositTooLowError,
  FailedToConstructDepositTxError,
  InvalidCommitRequestError,
  NotEnoughFuelError,
  parseCommitRequestJson,
  UnsupportedLegacyOutputError,
  type CommitDraftTx,
  type CommitWalletContext,
  type ParsedCommitRequest,
} from "../tx/commitDraft.ts";
import { commitInfoOf, getConfirmedSnapshot, type CommitInfo } from "./projections.ts";
import {
  ApiEncodingError,
  apiPostTxErrorJson,
  decodeCommitRequestCbor,
  decodeJsonBytes,
  decodeTxCborBody,
  decodeTxJsonBody,
  encodeOperationTimedOutCbor,
  encodePostTxErrorCbor,
  encodeTextCbor,
  encodeTxEnvelopeCbor,
  type ApiEncoding,
  type ApiJson,
} from "./encoding.ts";
import type {
  ApiDraftDepositArgs,
  ApiDraftDepositResult,
  ApiEnvironment,
} from "./http.ts";

// ---------------------------------------------------------------------------
// Shared handler result
// ---------------------------------------------------------------------------

export interface ApiHandlerResult {
  readonly status: number;
  readonly json: unknown;
  readonly cbor: Uint8Array;
  /** Draft commit tx bytes + id when the route returned a Transaction. */
  readonly txBytes?: Uint8Array;
  readonly txId?: string;
}

const defaultLogger = (line: string): void => {
  console.log(line);
};

function textResult(status: number, text: string): ApiHandlerResult {
  return { status, json: text, cbor: encodeTextCbor(text) };
}

function postTxErrorResult(status: number, value: unknown): ApiHandlerResult {
  return {
    status,
    json: apiPostTxErrorJson(value),
    cbor: encodePostTxErrorCbor(value),
  };
}

function timeoutResult(tag: string, timeoutSeconds: number): ApiHandlerResult {
  const timeout = `Operation timed out after ${formatTimeoutSeconds(timeoutSeconds)} seconds`;
  return {
    status: 202,
    json: { tag, timeout },
    cbor: encodeOperationTimedOutCbor(tag, timeout),
  };
}

function formatTimeoutSeconds(seconds: number): string {
  return seconds.toString();
}

function describeStallReason(stallReason: "NoProgress" | "BacklogFull"): string {
  return stallReason === "NoProgress"
    ? "is not draining"
    : "is backed up faster than it can send";
}

function safeTxIdHex(tx: Tx): string | null {
  try {
    return decodeLedgerTx(tx).txId.toLowerCase();
  } catch {
    return null;
  }
}

function headIdHex(headId: HeadId): string {
  const obj = headId as unknown as { toHex?: () => string; bytes?: Uint8Array };
  if (typeof obj.toHex === "function") return obj.toHex().toLowerCase();
  if (obj.bytes instanceof Uint8Array) return bytesToHex(obj.bytes);
  return String(headId).toLowerCase();
}

// ---------------------------------------------------------------------------
// POST /commit — DraftCommitTxRequest decode + handleDraftCommitUtxo
// ---------------------------------------------------------------------------

export interface DecodedDraftCommitRequest {
  /** Normalised builder request (simple utxoToCommit | full blueprintTx/lookupUTxO/changeAddress). */
  readonly request: ParsedCommitRequest;
  /** Raw request (JSON value for JSON bodies; normalised object for CBOR bodies). */
  readonly rawRequest: unknown;
}

function decodedCborToParsed(decoded: ReturnType<typeof decodeCommitRequestCbor>): ParsedCommitRequest {
  if (decoded.kind === "simple") {
    return { kind: "simple", utxoToCommit: decoded.utxoToCommit ?? [] };
  }
  if (decoded.blueprintTx === undefined) {
    throw new ApiEncodingError("DraftCommitTxRequest: FullCommitRequest missing blueprintTx");
  }
  return {
    kind: "full",
    blueprintTx: decoded.blueprintTx,
    lookupUTxO: decoded.lookupUTxO ?? [],
    changeAddress: decoded.changeAddress ?? null,
  };
}

function normalizedRequestForBuilder(request: ParsedCommitRequest): unknown {
  if (request.kind === "simple") {
    return { kind: "simple", utxoToCommit: request.utxoToCommit };
  }
  return {
    kind: "full",
    blueprintTx: request.blueprintTx,
    lookupUTxO: request.lookupUTxO,
    changeAddress: request.changeAddress,
  };
}

/**
 * Decode a `DraftCommitTxRequest` body: JSON `FullCommitRequest` |
 * `SimpleCommitRequest` | direct UTxO map, or CBOR tagged `SimpleCommitRequest`
 * / `FullCommitRequest`. Errors are `ApiEncodingError`/`InvalidCommitRequestError`
 * (HTTP 400).
 */
export function decodeDraftCommitRequest(
  body: Uint8Array,
  encoding: ApiEncoding,
): DecodedDraftCommitRequest {
  if (encoding === "cbor") {
    const decoded = decodeCommitRequestCbor(body);
    const request = decodedCborToParsed(decoded);
    return { request, rawRequest: normalizedRequestForBuilder(request) };
  }
  const rawRequest = decodeJsonBytes(body, "commit");
  const request = parseCommitRequestJson(rawRequest);
  return { request, rawRequest };
}

export interface DraftCommitHandlerOptions {
  readonly getNodeState: () => NodeState | Promise<NodeState>;
  readonly getCommitInfo?: () => CommitInfo | Promise<CommitInfo>;
  readonly protocolParameters:
    | ProtocolParameters
    | (() => ProtocolParameters | Promise<ProtocolParameters>);
  readonly environment?: Partial<ApiEnvironment>;
  readonly getCurrentTimeMs?: () => number | bigint | Promise<number | bigint>;
  readonly draftDepositTx?: (
    args: ApiDraftDepositArgs,
  ) => ApiDraftDepositResult | CommitDraftTx | Promise<ApiDraftDepositResult | CommitDraftTx>;
  readonly upperSlotForDeadline?: (deadlineSeconds: bigint, nowMs: bigint) => bigint;
  readonly commitWallet?: CommitWalletContext;
  readonly logger?: (line: string) => void;
}

function resolveEnvironment(partial: Partial<ApiEnvironment> | undefined): ApiEnvironment {
  const depositPeriodSeconds = partial?.depositPeriodSeconds ?? DEFAULT_DEPOSIT_PERIOD;
  const depositActivationSeconds = partial?.depositActivationSeconds ?? DEFAULT_DEPOSIT_ACTIVATION;
  const network = partial?.network ?? "testnet";
  if (!Number.isFinite(depositPeriodSeconds) || depositPeriodSeconds < 0) {
    throw new ApiEncodingError("environment.depositPeriodSeconds must be a non-negative finite number");
  }
  if (!Number.isFinite(depositActivationSeconds) || depositActivationSeconds < 0) {
    throw new ApiEncodingError(
      "environment.depositActivationSeconds must be a non-negative finite number",
    );
  }
  if (network !== "mainnet" && network !== "testnet") {
    throw new ApiEncodingError("environment.network must be mainnet or testnet");
  }
  return { depositPeriodSeconds, depositActivationSeconds, network };
}

async function resolveProtocolParameters(
  options: DraftCommitHandlerOptions,
): Promise<ProtocolParameters> {
  const value = options.protocolParameters;
  return typeof value === "function"
    ? await (value as () => ProtocolParameters | Promise<ProtocolParameters>)()
    : value;
}

async function resolveCurrentTimeMs(options: DraftCommitHandlerOptions): Promise<bigint> {
  const raw = options.getCurrentTimeMs ? await options.getCurrentTimeMs() : Date.now();
  const n = typeof raw === "bigint" ? raw : BigInt(Math.trunc(raw));
  if (n < 0n) throw new ApiEncodingError("current time must be non-negative POSIX milliseconds");
  return n;
}

/** PostTxError / DraftCommit error classification (HTTPServer.hs badRequest/500). */
export function classifyDraftCommitError(error: unknown): {
  readonly status: number;
  readonly value: Record<string, unknown>;
} {
  if (error instanceof UnsupportedLegacyOutputError) {
    return { status: 400, value: { kind: "UnsupportedLegacyOutput", byronAddress: error.byronAddress } };
  }
  if (error instanceof DepositTooLowError) {
    return {
      status: 400,
      value: {
        kind: "DepositTooLow",
        providedValue: error.providedValue,
        minimumValue: error.minimumValue,
      },
    };
  }
  if (error instanceof DepositTooLargeError) {
    return {
      status: 400,
      value: {
        kind: "DepositTooLarge",
        estimatedTxSize: error.estimatedTxSize,
        maximumTxSize: error.maximumTxSize,
        estimatedValueSize: error.estimatedValueSize,
        maximumValueSize: error.maximumValueSize,
      },
    };
  }
  if (error instanceof FailedToConstructDepositTxError) {
    return {
      status: 400,
      value: { kind: "FailedToConstructDepositTx", failureReason: error.failureReason },
    };
  }
  if (error instanceof NotEnoughFuelError) {
    // API schema requires a failingTx for NotEnoughFuel; the builder error lacks one.
    return {
      status: 500,
      value: { kind: "UnexpectedPostTxError", failureReason: error.message },
    };
  }
  if (error !== null && typeof error === "object") {
    // Anything outside the four named 400 PostTxError constructors maps to 500
    // (HTTPServer.hs badRequest only handles those; the rest is internalError).
    const obj = error as Record<string, unknown>;
    const failureReason =
      typeof obj.failureReason === "string"
        ? obj.failureReason
        : typeof obj.message === "string"
          ? obj.message
          : JSON.stringify(obj);
    return { status: 500, value: { kind: "UnexpectedPostTxError", failureReason } };
  }
  const message = error instanceof Error ? error.message : String(error);
  return { status: 500, value: { kind: "UnexpectedPostTxError", failureReason: message } };
}

function materializeDraftEnvelope(
  result: ApiDraftDepositResult | CommitDraftTx,
): { envelope: Record<string, unknown>; txBytes: Uint8Array; txId: string | undefined } {
  const response = result.response;
  if (response === undefined || typeof response !== "object") {
    throw new ApiEncodingError("draftDepositTx: missing Transaction response object");
  }
  if (
    typeof response.cborHex !== "string" ||
    !/^[0-9a-fA-F]*$/.test(response.cborHex) ||
    response.cborHex.length === 0
  ) {
    throw new ApiEncodingError("draftDepositTx: response.cborHex must be a non-empty hex string");
  }
  let txBytes = result.txBytes;
  if (txBytes === undefined) {
    txBytes = hexToBytes(response.cborHex, "draftDepositTx.response.cborHex");
  }
  if (!(txBytes instanceof Uint8Array) || txBytes.length === 0) {
    throw new ApiEncodingError("draftDepositTx: empty transaction bytes");
  }
  if (bytesToHex(txBytes).toLowerCase() !== response.cborHex.toLowerCase()) {
    throw new ApiEncodingError("draftDepositTx: response.cborHex does not match txBytes");
  }
  let txId = response.txId?.toLowerCase();
  if (txId === undefined) {
    try {
      txId = decodeLedgerTx(txBytes).txId.toLowerCase();
    } catch {
      txId = undefined;
    }
  }
  const envelope: Record<string, unknown> = {
    type: response.type ?? "Tx ConwayEra",
    description: response.description ?? "",
    cborHex: response.cborHex.toLowerCase(),
  };
  if (txId !== undefined) envelope.txId = txId;
  return { envelope, txBytes, txId };
}

/**
 * `handleDraftCommitUtxo`: POST /commit body -> DraftCommitTxResponse.
 * Returned `json` is the cardano-cli Transaction envelope and `cbor` the raw
 * ledger tx bytes (Haskell `ToCBOR (DraftCommitTxResponse tx) = toCBOR tx`).
 */
export async function handleDraftCommitUtxo(
  options: DraftCommitHandlerOptions,
  body: Uint8Array,
  reqEnc: ApiEncoding,
): Promise<ApiHandlerResult> {
  const log = options.logger ?? defaultLogger;
  let decoded: DecodedDraftCommitRequest;
  try {
    decoded = decodeDraftCommitRequest(body, reqEnc);
  } catch (err) {
    if (err instanceof ApiEncodingError || err instanceof InvalidCommitRequestError) {
      log(`event=api_commit_draft phase=invalid_input status=400 ok=false reason=${JSON.stringify(err.message)}`);
      return textResult(400, err.message);
    }
    throw err;
  }

  const nodeState = await options.getNodeState();
  const commitInfo: CommitInfo =
    options.getCommitInfo === undefined
      ? commitInfoOf(nodeState)
      : await options.getCommitInfo();
  if (commitInfo.kind === "CannotCommit") {
    log(`event=api_commit_draft phase=not_open status=400 ok=false`);
    return textResult(400, "Head is not open");
  }
  const currentSnapshot = getConfirmedSnapshot(nodeState.headState);
  if (currentSnapshot === null) {
    log(`event=api_commit_draft head=${headIdHex(commitInfo.headId)} phase=not_open status=400 ok=false`);
    return textResult(400, "Head is not open");
  }

  let protocolParams: ProtocolParameters;
  let environment: ApiEnvironment;
  let nowMs: bigint;
  try {
    protocolParams = await resolveProtocolParameters(options);
    environment = resolveEnvironment(options.environment);
    nowMs = await resolveCurrentTimeMs(options);
  } catch (err) {
    if (err instanceof ApiEncodingError) {
      log(`event=api_commit_draft phase=invalid_input status=400 ok=false reason=${JSON.stringify(err.message)}`);
      return textResult(400, err.message);
    }
    throw err;
  }
  const activationMs = BigInt(Math.round(environment.depositActivationSeconds * 1000));
  const depositPeriodMs = BigInt(Math.round(environment.depositPeriodSeconds * 1000));
  const deadlineMs = nowMs + activationMs + 2n * depositPeriodMs;
  const deadlineSeconds = deadlineMs / 1000n;

  const args: ApiDraftDepositArgs = {
    request: decoded.request,
    rawRequest: decoded.rawRequest,
    headId: commitInfo.headId,
    currentSnapshot,
    protocolParams,
    environment,
    deadlineMs,
    deadlineSeconds,
    changeAddress: decoded.request.kind === "full" ? decoded.request.changeAddress : null,
  };

  let draftResult: ApiDraftDepositResult | CommitDraftTx;
  try {
    if (options.draftDepositTx !== undefined) {
      draftResult = await options.draftDepositTx(args);
    } else {
      const upperSlot = options.upperSlotForDeadline
        ? options.upperSlotForDeadline(args.deadlineSeconds, nowMs)
        : args.deadlineSeconds;
      draftResult = buildCommitDraft({
        network: environment.network,
        protocolParams,
        headId: headIdHex(commitInfo.headId) as unknown as Parameters<typeof buildCommitDraft>[0]["headId"],
        deadline: args.deadlineSeconds,
        upperSlot,
        request: normalizedRequestForBuilder(decoded.request),
        wallet: options.commitWallet,
      });
    }
  } catch (err) {
    if (err instanceof InvalidCommitRequestError) {
      log(`event=api_commit_draft phase=invalid_input status=400 ok=false reason=${JSON.stringify(err.message)}`);
      return textResult(400, err.message);
    }
    const classified = classifyDraftCommitError(err);
    const errTag =
      typeof classified.value.kind === "string" ? classified.value.kind : "UnexpectedPostTxError";
    log(
      `event=api_commit_draft head=${headIdHex(commitInfo.headId)} phase=error status=${classified.status} error=${errTag} ok=false`,
    );
    return postTxErrorResult(classified.status, classified.value);
  }

  let materialized: { envelope: Record<string, unknown>; txBytes: Uint8Array; txId: string | undefined };
  try {
    materialized = materializeDraftEnvelope(draftResult);
  } catch (err) {
    if (err instanceof ApiEncodingError) {
      log(`event=api_commit_draft head=${headIdHex(commitInfo.headId)} phase=error status=500 ok=false`);
      return postTxErrorResult(500, { kind: "UnexpectedPostTxError", failureReason: err.message });
    }
    throw err;
  }

  const txId = materialized.txId ?? "";
  log(
    `event=api_commit_draft head=${headIdHex(commitInfo.headId)} deadline_ms=${deadlineMs.toString()} txid=${txId} kind=${decoded.request.kind} phase=ok status=200 ok=true`,
  );
  return {
    status: 200,
    json: materialized.envelope,
    cbor: encodeTxEnvelopeCbor(materialized.txBytes),
    txBytes: materialized.txBytes,
    txId: materialized.txId,
  };
}

/** Alias matching the route name (POST /commit). */
export const handleDraftCommitRequest = handleDraftCommitUtxo;

// ---------------------------------------------------------------------------
// API reply channel (dupTChan semantics) + decommit / recover handlers
// ---------------------------------------------------------------------------

export type ApiReplyEvent =
  | { readonly kind: "Output"; readonly timed: { readonly output: ApiServerOutput } }
  | { readonly kind: "ClientMessage"; readonly message: ClientMessage };

interface ChannelSubscriber {
  queue: ApiReplyEvent[];
  waiters: Array<(event: ApiReplyEvent | null) => void>;
  closed: boolean;
}

export interface ApiReplySubscription {
  /** Next event delivered after subscribing; null on channel close. */
  next(): Promise<ApiReplyEvent | null>;
  /** Stop receiving events and release any pending wait. */
  cancel(): void;
  readonly active: boolean;
}

/**
 * Broadcast channel matching an STM `TChan` + `dupTChan`: subscriptions only
 * see events published after they subscribe, and every subscriber receives all
 * of them.
 */
export class ApiReplyChannel {
  private readonly subscribers = new Set<ChannelSubscriber>();
  private closed = false;

  subscribe(): ApiReplySubscription {
    const subscriber: ChannelSubscriber = { queue: [], waiters: [], closed: this.closed };
    if (!this.closed) this.subscribers.add(subscriber);
    return {
      next: () =>
        new Promise<ApiReplyEvent | null>((resolve) => {
          if (subscriber.closed) {
            resolve(null);
            return;
          }
          const queued = subscriber.queue.shift();
          if (queued !== undefined) {
            resolve(queued);
            return;
          }
          subscriber.waiters.push(resolve);
        }),
      cancel: () => {
        if (subscriber.closed) return;
        subscriber.closed = true;
        this.subscribers.delete(subscriber);
        const waiters = subscriber.waiters.splice(0);
        for (const waiter of waiters) waiter(null);
      },
      get active() {
        return !subscriber.closed;
      },
    };
  }

  publish(event: ApiReplyEvent): void {
    for (const subscriber of [...this.subscribers]) {
      const waiter = subscriber.waiters.shift();
      if (waiter !== undefined) {
        waiter(event);
      } else {
        subscriber.queue.push(event);
      }
    }
  }

  /** Number of handlers currently subscribed (observable pending waiters). */
  subscriberCount(): number {
    return this.subscribers.size;
  }

  close(): void {
    this.closed = true;
    for (const subscriber of [...this.subscribers]) {
      subscriber.closed = true;
      this.subscribers.delete(subscriber);
      const waiters = subscriber.waiters.splice(0);
      for (const waiter of waiters) waiter(null);
    }
  }
}

export interface ClientInputHandlerOptions {
  /** Yield the ClientInput to the node (main event loop). */
  readonly putClientInput: (input: ClientInput) => void | Promise<void>;
  /** The shared API response channel (ServerOutput / ClientMessage events). */
  readonly responseChannel: ApiReplyChannel;
  /** API transaction timeout in whole seconds; default 300 (hydra-node default). */
  readonly apiTransactionTimeoutSeconds?: number;
  readonly logger?: (line: string) => void;
}

function timeoutSecondsOf(options: ClientInputHandlerOptions): number {
  const value = options.apiTransactionTimeoutSeconds ?? DEFAULT_API_TRANSACTION_TIMEOUT;
  if (!Number.isFinite(value) || value < 0) {
    throw new RangeError(
      `apiTransactionTimeoutSeconds must be a non-negative finite number, got ${value}`,
    );
  }
  return value;
}

async function waitForReply(
  subscription: ApiReplySubscription,
  match: (event: ApiReplyEvent) => ApiHandlerResult | null,
  timeoutMs: number,
): Promise<ApiHandlerResult | null> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) return null;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const event = await Promise.race<ApiReplyEvent | null>([
      subscription.next(),
      new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), remaining);
      }),
    ]);
    if (timer !== null) clearTimeout(timer);
    if (event === null) return null;
    const hit = match(event);
    if (hit !== null) return hit;
  }
}

function matchDecommitReply(event: ApiReplyEvent, submittedTxId: string | null): ApiHandlerResult | null {
  if (event.kind === "Output") {
    const tag = (event.timed.output as { readonly tag: string }).tag;
    if (tag === "DecommitFinalized") return textResult(200, "OK");
    if (tag === "DecommitInvalid") return textResult(400, "Decommit invalid");
    return null;
  }
  const message = event.message;
  if (message.kind === "CommandFailed" && message.clientInput.kind === "Decommit") {
    return textResult(400, "Decommit failed");
  }
  if (message.kind === "RejectedInputBecauseUnsynced" && message.clientInput.kind === "Decommit") {
    return textResult(
      503,
      `Decommit failed because because node is out of sync with chain, drift: ${showNominalDiffTime(message.drift)}`,
    );
  }
  if (
    message.kind === "RejectedInputBecauseBroadcastStalled" &&
    message.clientInput.kind === "Decommit"
  ) {
    const refusedTxId = safeTxIdHex(message.clientInput.decommitTx);
    if (refusedTxId !== null && refusedTxId === submittedTxId) {
      return textResult(
        503,
        `Decommit failed because the node's outbound message queue ${describeStallReason(message.stallReason)}, ${message.pendingBroadcasts.toString()} messages pending`,
      );
    }
  }
  return null;
}

/**
 * `handleDecommit`: decode the tx body, subscribe, put `Decommit{decommitTx}`,
 * then wait for DecommitFinalized (200 "OK"), DecommitInvalid (400), CommandFailed
 * (400), unsynced/broadcast-stalled (503) or api-transaction-timeout (202).
 */
export async function handleDecommitRequest(
  options: ClientInputHandlerOptions,
  body: Uint8Array,
  reqEnc: ApiEncoding,
): Promise<ApiHandlerResult> {
  const log = options.logger ?? defaultLogger;
  let decommitTx: Tx;
  try {
    decommitTx =
      reqEnc === "cbor"
        ? decodeTxCborBody(body, "decommitTx")
        : decodeTxJsonBody(decodeJsonBytes(body, "decommitTx"), "decommitTx");
  } catch (err) {
    if (err instanceof ApiEncodingError || err instanceof InvalidCommitRequestError) {
      log(`event=api_decommit_request txid=none phase=invalid_input status=400 ok=false`);
      return textResult(400, err.message);
    }
    throw err;
  }
  const txid = safeTxIdHex(decommitTx);
  const timeoutSeconds = timeoutSecondsOf(options);
  const subscription = options.responseChannel.subscribe();
  try {
    log(`event=api_decommit_request txid=${txid ?? "none"} phase=pending ok=true`);
    await options.putClientInput({ kind: "Decommit", decommitTx });
    const reply = await waitForReply(
      subscription,
      (event) => matchDecommitReply(event, txid),
      timeoutSeconds * 1000,
    );
    if (reply === null) {
      log(`event=api_decommit_request txid=${txid ?? "none"} phase=timeout status=202 ok=false`);
      return timeoutResult("DecommitSubmitted", timeoutSeconds);
    }
    log(
      `event=api_decommit_request txid=${txid ?? "none"} phase=${reply.status < 400 ? "confirmed" : "failed"} status=${reply.status} ok=${reply.status < 400}`,
    );
    return reply;
  } finally {
    subscription.cancel();
  }
}

function parseRecoverSegment(segment: string): Uint8Array {
  let raw = segment;
  try {
    const parsed = JSON.parse(segment) as unknown;
    if (typeof parsed === "string") raw = parsed;
  } catch {
    raw = segment;
  }
  const clean = raw.trim().replace(/^0x/, "");
  if (clean.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new ApiEncodingError(
      `Cannot recover funds. Failed to parse TxId: expected 32-byte hex TxId, got ${segment}`,
    );
  }
  return hexToBytes(clean, "recoverTxId");
}

function matchRecoverReply(event: ApiReplyEvent): ApiHandlerResult | null {
  if (event.kind === "Output") {
    const tag = (event.timed.output as { readonly tag: string }).tag;
    if (tag === "CommitRecovered") return textResult(200, "OK");
    return null;
  }
  const message = event.message;
  if (message.kind === "CommandFailed" && message.clientInput.kind === "Recover") {
    return textResult(400, "Recover failed");
  }
  if (message.kind === "RejectedInputBecauseUnsynced" && message.clientInput.kind === "Recover") {
    return textResult(
      503,
      `Recover failed because node is out of sync with chain, drift: ${showNominalDiffTime(message.drift)}`,
    );
  }
  return null;
}

/**
 * `handleRecoverCommitUtxo`: DELETE /commits/{txid}. Parses the TxId path
 * (raw JSON value then quoted string), subscribes, puts `Recover{recoverTxId}`
 * and waits for CommitRecovered (200 "OK"), CommandFailed (400), unsynced
 * (503) or timeout (202 OperationTimedOut "RecoverSubmitted").
 */
export async function handleRecoverRequest(
  options: ClientInputHandlerOptions,
  recoverSegment: string,
): Promise<ApiHandlerResult> {
  const log = options.logger ?? defaultLogger;
  let recoverTxId: Uint8Array;
  try {
    recoverTxId = parseRecoverSegment(recoverSegment);
  } catch (err) {
    if (err instanceof ApiEncodingError) {
      log(`event=api_recover_request txid=none phase=invalid_input status=400 ok=false`);
      return textResult(400, err.message);
    }
    throw err;
  }
  const txid = bytesToHex(recoverTxId);
  const timeoutSeconds = timeoutSecondsOf(options);
  const subscription = options.responseChannel.subscribe();
  try {
    log(`event=api_recover_request txid=${txid} phase=pending ok=true`);
    await options.putClientInput({ kind: "Recover", recoverTxId });
    const reply = await waitForReply(subscription, matchRecoverReply, timeoutSeconds * 1000);
    if (reply === null) {
      log(`event=api_recover_request txid=${txid} phase=timeout status=202 ok=false`);
      return timeoutResult("RecoverSubmitted", timeoutSeconds);
    }
    log(
      `event=api_recover_request txid=${txid} phase=${reply.status < 400 ? "confirmed" : "failed"} status=${reply.status} ok=${reply.status < 400}`,
    );
    return reply;
  } finally {
    subscription.cancel();
  }
}

// Keep the ApiJson import meaningful for downstream type consumers.
export type DraftCommitJson = ApiJson;
