/**
 * Slice 34 — Hydra HTTP API routes on Bun.serve (Hydra.API.HTTPServer).
 *
 * Routes (api.yaml / HTTPServer.hs):
 *  GET    /config                 NodeConfig JSON (effective configuration)
 *  GET    /head                   HeadState
 *  GET    /snapshot               ConfirmedSnapshot (404 if never open)
 *  GET    /snapshot/utxo          latest confirmed UTxO (404 if never open)
 *  GET    /snapshot/last-seen     SeenSnapshot
 *  GET    /commits                pending deposit TxIds
 *  GET    /protocol-parameters    ProtocolParameters
 *  POST   /snapshot               side-load ConfirmedSnapshot (admission checks)
 *  POST   /commit                 draft deposit tx (DraftCommitTxRequest -> Transaction)
 *  DELETE /commits/{id}           recover pending deposit
 *  POST   /decommit               submit decommit tx
 *  POST   /cardano-transaction    submit user L1 tx
 *  POST   /transaction            submit L2 tx (SubmitL2TxRequest -> SubmitL2TxResponse)
 *
 * Content negotiation: `Accept` / `Content-Type` containing `application/cbor`
 * selects CBOR; anything else JSON. Unknown path/method is status 400 with
 * `"Resource not found"` (upstream behavior, not 404).
 *
 * Runtime logging: one `event=api_http_request ...` line per completed request
 * plus `event=api_http_commit_draft ...` for built drafts and
 * `event=api_http_dispatch ...` for client-input routes (machine-readable, no secrets).
 */
import type { Address, ProtocolParameters } from "@harmoniclabs/cardano-ledger-ts";
import { bytesToHex, hexToBytes } from "../crypto/hydraKeys.ts";
import type { HeadId, Tx } from "../wire/headTypes.ts";
import type { ConfirmedSnapshot, SnapshotUTxO } from "../wire/snapshot.ts";
import {
  pendingDeposits,
  type CoordinatedHeadState,
  type HeadState,
  type NodeState,
  type SeenSnapshot,
} from "../headLogic/state.ts";
import type { ClientInput, SideLoadRequirementFailure } from "../headLogic/types.ts";
import { maxAccumulatorSize } from "../accumulator/accumulator.ts";
import {
  buildCommitDraft,
  parseCommitRequestJson,
  DepositTooLargeError,
  DepositTooLowError,
  FailedToConstructDepositTxError,
  InvalidCommitRequestError,
  NotEnoughFuelError,
  UnsupportedLegacyOutputError,
  type CommitDraftTx,
  type CommitWalletContext,
  type ParsedCommitRequest,
} from "../tx/commitDraft.ts";
import { DEFAULT_DEPOSIT_ACTIVATION, DEFAULT_DEPOSIT_PERIOD } from "../config/options.ts";
import type { ApiResponseBody, ApiRoute } from "../node/loop.ts";
import {
  ApiEncodingError,
  apiConfirmedSnapshotJson,
  apiHeadStateJson,
  apiPostTxErrorJson,
  apiProtocolParametersJson,
  apiSeenSnapshotJson,
  apiSideLoadFailureJson,
  apiTimeoutBodyJson,
  apiUtxoJson,
  contentTypeFor,
  decodeCommitRequestCbor,
  decodeConfirmedSnapshotCbor,
  decodeConfirmedSnapshotJson,
  decodeJsonBytes,
  decodeTxCborBody,
  decodeTxJsonBody,
  encodeConfirmedSnapshotCbor,
  encodeHeadStateCbor,
  encodeJsonBytes,
  encodeJsonValueCbor,
  encodePostTxErrorCbor,
  encodeProtocolParametersCbor,
  encodeSeenSnapshotCbor,
  encodeSideLoadFailureCborBytes,
  encodeSubmitL2TxResponseCbor,
  encodeTextCbor,
  encodeTransactionSubmittedCbor,
  encodeTxEnvelopeCbor,
  encodeTxIdListCbor,
  encodeUtxoCbor,
  requestEncodingFor,
  responseEncodingFor,
  type ApiEncoding,
} from "./encoding.ts";
import type { ApiJson } from "./encoding.ts";

// ---------------------------------------------------------------------------
// Public option / backend interfaces
// ---------------------------------------------------------------------------

/** Resolved `Environment` fields needed by the HTTP API (deadline + deposit network). */
export interface ApiEnvironment {
  readonly depositPeriodSeconds: number;
  readonly depositActivationSeconds: number;
  readonly network: "mainnet" | "testnet";
}

export interface ApiIncrementalCommitInfo {
  readonly kind: "IncrementalCommit";
  readonly headId: HeadId;
}

export interface ApiCannotCommitInfo {
  readonly kind: "CannotCommit";
}

export type ApiCommitInfo = ApiIncrementalCommitInfo | ApiCannotCommitInfo;

/** Inputs handed to the direct-chain `draftDepositTx` capability. */
export interface ApiDraftDepositArgs {
  /** Parsed DraftCommitTxRequest (JSON or CBOR). */
  readonly request: ParsedCommitRequest;
  /** Raw decoded request (JSON value for JSON bodies; normalised object for CBOR). */
  readonly rawRequest: unknown;
  readonly headId: HeadId;
  readonly currentSnapshot: ConfirmedSnapshot;
  readonly protocolParams: ProtocolParameters;
  readonly environment: ApiEnvironment;
  /** Deposit deadline in POSIX milliseconds and whole seconds (UTC now + activation + 2*depositPeriod). */
  readonly deadlineMs: bigint;
  readonly deadlineSeconds: bigint;
  readonly changeAddress: Address | null;
}

/** Result of `draftDepositTx`: cardano-cli Transaction envelope + optionally the raw tx bytes. */
export interface ApiDraftDepositResult {
  readonly response: {
    readonly type: string;
    readonly description: string;
    readonly cborHex: string;
    readonly txId?: string;
  };
  readonly txBytes?: Uint8Array;
}

/** Structurally compatible with `ApiResponse` from `src/node/loop.ts` (extra fields allowed). */
export interface ApiDispatchResponse {
  readonly status: number;
  readonly body: ApiResponseBody;
}

export interface HydraHttpApiOptions {
  /** Effective configuration document (or getter); served at GET /config. */
  readonly configDoc: unknown | (() => unknown | Promise<unknown>);
  readonly getNodeState: () => NodeState | Promise<NodeState>;
  readonly protocolParameters: ProtocolParameters | (() => ProtocolParameters | Promise<ProtocolParameters>);
  /** Environment for deadline/network; defaults to 3600/3600 testnet. */
  readonly environment?: Partial<ApiEnvironment>;
  /** Commit info projection; defaults from Open head state. */
  readonly getCommitInfo?: () => ApiCommitInfo | Promise<ApiCommitInfo>;
  /** Pending deposit ids; defaults from `pendingDeposits(nodeState)`. */
  readonly getPendingDeposits?: () => readonly (Uint8Array | string)[] | Promise<readonly (Uint8Array | string)[]>;
  /** Dispatch a client input route (NewTx/Decommit/Recover/SideLoadSnapshot) and resolve its API status. */
  readonly submitClientInput: (route: ApiRoute, clientInput: ClientInput) => ApiDispatchResponse | Promise<ApiDispatchResponse>;
  /** Chain.submitTx for POST /cardano-transaction. */
  readonly submitCardanoTx?: (tx: Tx) => void | Promise<void>;
  /** Chain.draftDepositTx for POST /commit. */
  readonly draftDepositTx?: (args: ApiDraftDepositArgs) => ApiDraftDepositResult | CommitDraftTx | Promise<ApiDraftDepositResult | CommitDraftTx>;
  /** Used only when no `draftDepositTx` callback is wired (direct builder fallback). */
  readonly upperSlotForDeadline?: (deadlineSeconds: bigint, nowMs: bigint) => bigint;
  readonly commitWallet?: CommitWalletContext;
  /** Wall clock source (POSIX ms); default `Date.now()`. */
  readonly getCurrentTimeMs?: () => number | bigint | Promise<number | bigint>;
  readonly apiTransactionTimeoutSeconds?: number;
  readonly logger?: (line: string) => void;
}

export interface HydraHttpApiApp {
  readonly options: HydraHttpApiOptions;
  handle(request: Request): Promise<Response>;
}

export interface HttpApiServerOptions extends HydraHttpApiOptions {
  readonly port?: number;
  readonly hostname?: string;
  readonly idleTimeout?: number;
}

export interface HttpApiServerHandle {
  readonly app: HydraHttpApiApp;
  readonly server: ReturnType<typeof Bun.serve>;
  readonly port: number;
  readonly url: string;
  stop(): void;
}

// ---------------------------------------------------------------------------
// HeadState projections (Hydra.API.ServerOutput helpers)
// ---------------------------------------------------------------------------

/** `getConfirmedSnapshot`: Open/Closed/FanoutProgress have a confirmed snapshot; Idle/Finalized do not. */
export function getConfirmedSnapshotOf(headState: HeadState): ConfirmedSnapshot | null {
  switch (headState.kind) {
    case "Open":
      return headState.state.coordinatedHeadState.confirmedSnapshot;
    case "Closed":
      return headState.state.confirmedSnapshot;
    case "FanoutProgress":
      return headState.state.confirmedSnapshot;
    case "Idle":
    case "Finalized":
      return null;
    default:
      return null;
  }
}

/** `getSeenSnapshot`: Open state's seen snapshot; otherwise `NoSeenSnapshot`. */
export function getSeenSnapshotOf(headState: HeadState): SeenSnapshot {
  if (headState.kind === "Open") {
    return headState.state.coordinatedHeadState.seenSnapshot;
  }
  return { kind: "NoSeenSnapshot" };
}

/**
 * `getSnapshotUtxo`: latest confirmed UTxO.
 *  - Open / Closed / FanoutProgress with a ConfirmedSnapshot -> snapshot.utxo;
 *  - Open with InitialSnapshot -> initial localUTxO;
 *  - Idle / Finalized -> null (404).
 */
export function getSnapshotUtxoOf(headState: HeadState): SnapshotUTxO | null {
  switch (headState.kind) {
    case "Open": {
      const chs: CoordinatedHeadState = headState.state.coordinatedHeadState;
      if (chs.confirmedSnapshot.kind === "ConfirmedSnapshot") return chs.confirmedSnapshot.snapshot.utxo;
      return chs.localUTxO;
    }
    case "Closed":
    case "FanoutProgress": {
      const confirmed = headState.state.confirmedSnapshot;
      return confirmed.kind === "ConfirmedSnapshot" ? confirmed.snapshot.utxo : [];
    }
    case "Idle":
    case "Finalized":
      return null;
    default:
      return null;
  }
}

/** Default commit-info projection: only an Open head with a confirmed snapshot can commit. */
export function defaultCommitInfo(nodeState: NodeState): ApiCommitInfo {
  const headState = nodeState.headState;
  if (headState.kind === "Open" && getConfirmedSnapshotOf(headState) !== null) {
    return { kind: "IncrementalCommit", headId: headState.state.headId };
  }
  return { kind: "CannotCommit" };
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function pathSegments(pathname: string): string[] {
  return pathname
    .split("/")
    .filter((segment) => segment.length > 0)
    .map((segment) => {
      try {
        return decodeURIComponent(segment);
      } catch {
        throw new ApiEncodingError(`invalid URL path segment: ${segment}`);
      }
    });
}

function isPath(segments: readonly string[], expected: readonly string[]): boolean {
  if (segments.length !== expected.length) return false;
  for (let i = 0; i < segments.length; i += 1) {
    if (segments[i] !== expected[i]) return false;
  }
  return true;
}

function textPayload(status: number, text: string): RoutePayload {
  return { status, json: text, cbor: encodeTextCbor(text) };
}

interface RoutePayload {
  readonly status: number;
  readonly json: ApiJson;
  readonly cbor: Uint8Array;
}

function sideLoadFailurePayload(status: number, failure: SideLoadRequirementFailure): RoutePayload {
  return {
    status,
    json: apiSideLoadFailureJson(failure),
    cbor: encodeSideLoadFailureCborBytes(failure),
  };
}

function postTxErrorPayload(status: number, error: unknown): RoutePayload {
  return {
    status,
    json: apiPostTxErrorJson(error),
    cbor: encodePostTxErrorCbor(error),
  };
}

function dispatchPayload(status: number, body: ApiResponseBody): RoutePayload {
  return {
    status,
    json: apiTimeoutBodyJson(body),
    cbor: encodeSubmitL2TxResponseCbor(body),
  };
}

function responseHeaders(encoding: ApiEncoding): Record<string, string> {
  return { "content-type": contentTypeFor(encoding) };
}

function headIdToHex(headId: HeadId | Uint8Array | string): string {
  if (typeof headId === "string") return headId.toLowerCase();
  if (headId instanceof Uint8Array) return bytesToHex(headId);
  const obj = headId as { toHex?: () => string; bytes?: Uint8Array };
  if (typeof obj.toHex === "function") return obj.toHex().toLowerCase();
  if (obj.bytes instanceof Uint8Array) return bytesToHex(obj.bytes);
  return String(headId).toLowerCase();
}

async function readBodyBytes(request: Request): Promise<Uint8Array> {
  const buffer = await request.arrayBuffer();
  return new Uint8Array(buffer);
}

function resolveEnvironment(partial: Partial<ApiEnvironment> | undefined): ApiEnvironment {
  const depositPeriodSeconds = partial?.depositPeriodSeconds ?? DEFAULT_DEPOSIT_PERIOD;
  const depositActivationSeconds = partial?.depositActivationSeconds ?? DEFAULT_DEPOSIT_ACTIVATION;
  const network = partial?.network ?? "testnet";
  if (!Number.isFinite(depositPeriodSeconds) || depositPeriodSeconds < 0) {
    throw new ApiEncodingError("environment.depositPeriodSeconds must be a non-negative finite number");
  }
  if (!Number.isFinite(depositActivationSeconds) || depositActivationSeconds < 0) {
    throw new ApiEncodingError("environment.depositActivationSeconds must be a non-negative finite number");
  }
  if (network !== "mainnet" && network !== "testnet") {
    throw new ApiEncodingError("environment.network must be mainnet or testnet");
  }
  return { depositPeriodSeconds, depositActivationSeconds, network };
}

async function resolveProtocolParameters(options: HydraHttpApiOptions): Promise<ProtocolParameters> {
  const value = options.protocolParameters;
  return typeof value === "function" ? await (value as () => ProtocolParameters | Promise<ProtocolParameters>)() : value;
}

async function resolveNodeState(options: HydraHttpApiOptions): Promise<NodeState> {
  return await options.getNodeState();
}

async function resolveCurrentTimeMs(options: HydraHttpApiOptions): Promise<bigint> {
  const raw = options.getCurrentTimeMs ? await options.getCurrentTimeMs() : Date.now();
  const n = typeof raw === "bigint" ? raw : BigInt(Math.trunc(raw));
  if (n < 0n) throw new ApiEncodingError("current time must be non-negative POSIX milliseconds");
  return n;
}

function parsePendingDepositId(value: unknown, label: string): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.length !== 32) throw new ApiEncodingError(`${label}: expected 32-byte TxId, got ${value.length}`);
    return new Uint8Array(value);
  }
  if (typeof value === "string") {
    const clean = value.trim().replace(/^0x/, "");
    if (clean.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(clean)) {
      throw new ApiEncodingError(`${label}: expected 64 hex TxId, got ${value}`);
    }
    return hexToBytes(clean);
  }
  throw new ApiEncodingError(`${label}: expected Uint8Array or hex string`);
}

function defaultPendingDepositIds(nodeState: NodeState): Uint8Array[] {
  const pending = pendingDeposits(nodeState);
  const ids: Uint8Array[] = [];
  for (const key of pending.keys()) {
    ids.push(parsePendingDepositId(key, "deposits"));
  }
  return ids.sort((a, b) => {
    const ah = bytesToHex(a);
    const bh = bytesToHex(b);
    return ah < bh ? -1 : ah > bh ? 1 : 0;
  });
}

async function resolvePendingDepositIds(options: HydraHttpApiOptions, nodeState: NodeState): Promise<Uint8Array[]> {
  if (options.getPendingDeposits === undefined) return defaultPendingDepositIds(nodeState);
  const raw = await options.getPendingDeposits();
  const ids = raw.map((value, i) => parsePendingDepositId(value, `pendingDeposits[${i}]`));
  // Haskell projection uses a Map built in wire key order; normalise by hex key.
  return ids.sort((a, b) => {
    const ah = bytesToHex(a);
    const bh = bytesToHex(b);
    return ah < bh ? -1 : ah > bh ? 1 : 0;
  });
}

// ---------------------------------------------------------------------------
// POST /commit helpers
// ---------------------------------------------------------------------------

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

function cbRequestToNormalized(request: ReturnType<typeof decodeCommitRequestCbor>): unknown {
  if (request.kind === "simple") {
    return { kind: "simple", utxoToCommit: request.utxoToCommit ?? [] };
  }
  return {
    kind: "full",
    blueprintTx: request.blueprintTx,
    lookupUTxO: request.lookupUTxO ?? [],
    changeAddress: request.changeAddress ?? null,
  };
}

function decodedCommitToParsed(request: ReturnType<typeof decodeCommitRequestCbor>): ParsedCommitRequest {
  if (request.kind === "simple") {
    return { kind: "simple", utxoToCommit: request.utxoToCommit ?? [] };
  }
  if (request.blueprintTx === undefined) {
    throw new ApiEncodingError("DraftCommitTxRequest: FullCommitRequest missing blueprintTx");
  }
  return {
    kind: "full",
    blueprintTx: request.blueprintTx,
    lookupUTxO: request.lookupUTxO ?? [],
    changeAddress: request.changeAddress ?? null,
  };
}

function classifyCommitError(error: unknown): { status: number; value: Record<string, unknown> } {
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
    // API schema requires a failingTx for NotEnoughFuel; the commit builder error lacks one.
    return {
      status: 500,
      value: { kind: "UnexpectedPostTxError", failureReason: error.message },
    };
  }
  if (error !== null && typeof error === "object") {
    const obj = error as Record<string, unknown>;
    if (typeof obj.kind === "string" || typeof obj.tag === "string") {
      return { status: 400, value: obj };
    }
  }
  const message = error instanceof Error ? error.message : String(error);
  return { status: 500, value: { kind: "UnexpectedPostTxError", failureReason: message } };
}

function materializeDraftEnvelope(
  result: ApiDraftDepositResult | CommitDraftTx,
): { envelope: Record<string, unknown>; txBytes: Uint8Array } {
  const response = result.response;
  if (response === undefined || typeof response !== "object") {
    throw new ApiEncodingError("draftDepositTx: missing Transaction response object");
  }
  if (typeof response.cborHex !== "string" || !/^[0-9a-fA-F]*$/.test(response.cborHex) || response.cborHex.length === 0) {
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
      txId = validateTxBytesLocal(txBytes);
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
  return { envelope, txBytes };
}

function validateTxBytesLocal(txBytes: Uint8Array): string {
  return decodeLedgerTxFn(txBytes).txId.toLowerCase();
}

import { decodeLedgerTx as decodeLedgerTxFn } from "../ledger/applyTx.ts";

// ---------------------------------------------------------------------------
// Side-load admission checks (Hydra.API.HTTPServer parseClientInput)
// ---------------------------------------------------------------------------

type AdmissionResult =
  | { readonly kind: "failure"; readonly failure: SideLoadRequirementFailure }
  | { readonly kind: "text"; readonly text: string };

function snapshotAdmissionFailure(snapshot: ConfirmedSnapshot): AdmissionResult | null {
  if (snapshot.kind === "InitialSnapshot") return null;
  const snap = snapshot.snapshot;
  const size =
    snap.utxo.length +
    Math.max(
      snap.utxoToCommit === null ? 0 : snap.utxoToCommit.length,
      snap.utxoToDecommit === null ? 0 : snap.utxoToDecommit.length,
    );
  if (size > maxAccumulatorSize) {
    return {
      kind: "failure",
      failure: { kind: "SideLoadSnapshotTooLarge", utxoCount: size, maxAllowed: maxAccumulatorSize },
    };
  }
  const outputSets: SnapshotUTxO[] = [snap.utxo];
  if (snap.utxoToCommit !== null) outputSets.push(snap.utxoToCommit);
  if (snap.utxoToDecommit !== null) outputSets.push(snap.utxoToDecommit);
  for (const set of outputSets) {
    for (const entry of set) {
      if (entry.resolved.address.type === "byron") {
        return {
          kind: "text",
          text: "Snapshot contains an output that cannot be represented on chain",
        };
      }
    }
  }
  const hasCommit = snap.utxoToCommit !== null;
  const hasDepositId = snap.depositTxId !== null;
  const hasDecommit = snap.utxoToDecommit !== null;
  if (hasCommit !== hasDepositId || (hasDecommit && (hasCommit || hasDepositId))) {
    return {
      kind: "text",
      text: "Snapshot must carry either a paired commit and deposit id, a decommit, or neither",
    };
  }
  return null;
}

// ---------------------------------------------------------------------------
// Recover path TxId parsing (parseRecoverCommitUtxo)
// ---------------------------------------------------------------------------

function parseRecoverTxId(segment: string): Uint8Array {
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
  return hexToBytes(clean);
}

// ---------------------------------------------------------------------------
// Route dispatch
// ---------------------------------------------------------------------------

async function handleGetConfig(options: HydraHttpApiOptions): Promise<RoutePayload> {
  const configDoc = options.configDoc;
  const rawDoc =
    typeof configDoc === "function"
      ? await (configDoc as () => unknown | Promise<unknown>)()
      : configDoc;
  const doc = normalizeNodeConfigDoc(rawDoc);
  return {
    status: 200,
    json: doc as ApiJson,
    cbor: encodeJsonValueCbor(doc),
  };
}

/**
 * api.yaml NodeConfig requires `chain.unsynced-period` to be a number; the
 * effective node config resolves an unset value to half the contestation
 * period (same as Hydra.Config.UnsyncedPeriod default). Normalise only that
 * effective field for the HTTP response without mutating the caller's doc.
 */
function normalizeNodeConfigDoc(doc: unknown): unknown {
  if (doc === null || typeof doc !== "object" || Array.isArray(doc)) return doc;
  const root = doc as Record<string, unknown>;
  const chain = root.chain;
  if (chain === null || typeof chain !== "object" || Array.isArray(chain)) return doc;
  const chainObj = chain as Record<string, unknown>;
  if (chainObj.mode !== "cardano") return doc;
  if (chainObj["unsynced-period"] !== null && chainObj["unsynced-period"] !== undefined) return doc;
  const contestationPeriod = chainObj["contestation-period"];
  if (typeof contestationPeriod !== "number") return doc;
  return {
    ...root,
    chain: { ...chainObj, "unsynced-period": contestationPeriod * 0.5 },
  };
}

async function handleCommit(
  options: HydraHttpApiOptions,
  reqEnc: ApiEncoding,
  respEnc: ApiEncoding,
  body: Uint8Array,
  log: (line: string) => void,
): Promise<RoutePayload> {
  let parsedRequest: ParsedCommitRequest;
  let rawRequest: unknown;
  try {
    if (reqEnc === "cbor") {
      const decoded = decodeCommitRequestCbor(body);
      parsedRequest = decodedCommitToParsed(decoded);
      rawRequest = cbRequestToNormalized(decoded);
    } else {
      rawRequest = decodeJsonBytes(body, "commit");
      parsedRequest = parseCommitRequestJson(rawRequest);
    }
  } catch (err) {
    if (err instanceof ApiEncodingError || err instanceof InvalidCommitRequestError) {
      return textPayload(400, err.message);
    }
    throw err;
  }

  const nodeState = await resolveNodeState(options);
  const commitInfo =
    options.getCommitInfo === undefined
      ? defaultCommitInfo(nodeState)
      : await options.getCommitInfo();
  if (commitInfo.kind === "CannotCommit") {
    return textPayload(400, "Head is not open");
  }
  const currentSnapshot = getConfirmedSnapshotOf(nodeState.headState);
  if (currentSnapshot === null) {
    return textPayload(400, "Head is not open");
  }
  const protocolParams = await resolveProtocolParameters(options);
  const environment = resolveEnvironment(options.environment);
  const nowMs = await resolveCurrentTimeMs(options);
  const activationMs = BigInt(Math.round(environment.depositActivationSeconds * 1000));
  const depositPeriodMs = BigInt(Math.round(environment.depositPeriodSeconds * 1000));
  const deadlineMs = nowMs + activationMs + 2n * depositPeriodMs;
  // Positive POSIX times: bigint division floors.
  const deadlineSeconds = deadlineMs / 1000n;

  const args: ApiDraftDepositArgs = {
    request: parsedRequest,
    rawRequest,
    headId: commitInfo.headId,
    currentSnapshot,
    protocolParams,
    environment,
    deadlineMs,
    deadlineSeconds,
    changeAddress: parsedRequest.kind === "full" ? parsedRequest.changeAddress : null,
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
        headId: headIdToHex(commitInfo.headId) as unknown as Parameters<typeof buildCommitDraft>[0]["headId"],
        deadline: args.deadlineSeconds,
        upperSlot,
        request: normalizedRequestForBuilder(parsedRequest),
        wallet: options.commitWallet,
      });
    }
  } catch (err) {
    if (err instanceof InvalidCommitRequestError) {
      return textPayload(400, err.message);
    }
    const classified = classifyCommitError(err);
    return postTxErrorPayload(classified.status, classified.value);
  }

  let materialized: { envelope: Record<string, unknown>; txBytes: Uint8Array };
  try {
    materialized = materializeDraftEnvelope(draftResult);
  } catch (err) {
    if (err instanceof ApiEncodingError) {
      return postTxErrorPayload(500, { kind: "UnexpectedPostTxError", failureReason: err.message });
    }
    throw err;
  }
  const txId = typeof materialized.envelope.txId === "string" ? materialized.envelope.txId : "";
  log(
    `event=api_http_commit_draft head=${headIdToHex(commitInfo.headId)} deadline_ms=${deadlineMs.toString()} txid=${txId} kind=${parsedRequest.kind} ok=true`,
  );
  return {
    status: 200,
    json: materialized.envelope as ApiJson,
    cbor: encodeTxEnvelopeCbor(materialized.txBytes),
  };
}

async function handleRequest(
  options: HydraHttpApiOptions,
  request: Request,
  log: (line: string) => void,
): Promise<RoutePayload> {
  const reqEnc = requestEncodingFor(request.headers);
  const respEnc = responseEncodingFor(request.headers);
  const url = new URL(request.url);
  const segments = pathSegments(url.pathname);
  const method = request.method.toUpperCase();

  // GET endpoints -----------------------------------------------------------
  if (method === "GET" && isPath(segments, ["config"])) {
    return handleGetConfig(options);
  }
  if (method === "GET" && isPath(segments, ["head"])) {
    const nodeState = await resolveNodeState(options);
    return {
      status: 200,
      json: apiHeadStateJson(nodeState.headState),
      cbor: encodeHeadStateCbor(nodeState.headState),
    };
  }
  if (method === "GET" && isPath(segments, ["snapshot"])) {
    const nodeState = await resolveNodeState(options);
    const confirmed = getConfirmedSnapshotOf(nodeState.headState);
    if (confirmed === null) return textPayload(404, "");
    return {
      status: 200,
      json: apiConfirmedSnapshotJson(confirmed),
      cbor: encodeConfirmedSnapshotCbor(confirmed),
    };
  }
  if (method === "GET" && isPath(segments, ["snapshot", "utxo"])) {
    const nodeState = await resolveNodeState(options);
    const utxo = getSnapshotUtxoOf(nodeState.headState);
    if (utxo === null) return textPayload(404, "");
    return {
      status: 200,
      json: apiUtxoJson(utxo),
      cbor: encodeUtxoCbor(utxo),
    };
  }
  if (method === "GET" && isPath(segments, ["snapshot", "last-seen"])) {
    const nodeState = await resolveNodeState(options);
    const seen = getSeenSnapshotOf(nodeState.headState);
    return {
      status: 200,
      json: apiSeenSnapshotJson(seen),
      cbor: encodeSeenSnapshotCbor(seen),
    };
  }
  if (method === "GET" && isPath(segments, ["commits"])) {
    const nodeState = await resolveNodeState(options);
    const ids = await resolvePendingDepositIds(options, nodeState);
    return {
      status: 200,
      json: ids.map((id) => bytesToHex(id)),
      cbor: encodeTxIdListCbor(ids),
    };
  }
  if (method === "GET" && isPath(segments, ["protocol-parameters"])) {
    const pp = await resolveProtocolParameters(options);
    return {
      status: 200,
      json: apiProtocolParametersJson(pp),
      cbor: encodeProtocolParametersCbor(pp),
    };
  }

  // POST / DELETE endpoints -------------------------------------------------
  if (method === "POST" && isPath(segments, ["snapshot"])) {
    const body = await readBodyBytes(request);
    const snapshot =
      reqEnc === "cbor"
        ? decodeConfirmedSnapshotCbor(body)
        : decodeConfirmedSnapshotJson(decodeJsonBytes(body, "snapshot"));
    const admission = snapshotAdmissionFailure(snapshot);
    if (admission !== null) {
      if (admission.kind === "failure") return sideLoadFailurePayload(400, admission.failure);
      return textPayload(400, admission.text);
    }
    const response = await options.submitClientInput("SideLoadSnapshot", {
      kind: "SideLoadSnapshot",
      snapshot,
    });
    log(
      `event=api_http_dispatch route=SideLoadSnapshot status=${response.status} ok=${response.status < 400}`,
    );
    return dispatchPayload(response.status, response.body);
  }

  if (method === "POST" && isPath(segments, ["commit"])) {
    const body = await readBodyBytes(request);
    return handleCommit(options, reqEnc, respEnc, body, log);
  }

  if (method === "DELETE" && segments.length === 2 && segments[0] === "commits") {
    // Upstream consumes the request body even though it ignores it.
    await readBodyBytes(request);
    const recoverTxId = parseRecoverTxId(segments[1]!);
    const response = await options.submitClientInput("Recover", {
      kind: "Recover",
      recoverTxId,
    });
    log(`event=api_http_dispatch route=Recover status=${response.status} ok=${response.status < 400}`);
    return dispatchPayload(response.status, response.body);
  }

  if (method === "POST" && isPath(segments, ["decommit"])) {
    const body = await readBodyBytes(request);
    const decommitTx =
      reqEnc === "cbor"
        ? decodeTxCborBody(body, "decommitTx")
        : decodeTxJsonBody(decodeJsonBytes(body, "decommitTx"), "decommitTx");
    const response = await options.submitClientInput("Decommit", {
      kind: "Decommit",
      decommitTx,
    });
    log(`event=api_http_dispatch route=Decommit status=${response.status} ok=${response.status < 400}`);
    return dispatchPayload(response.status, response.body);
  }

  if (method === "POST" && isPath(segments, ["cardano-transaction"])) {
    const body = await readBodyBytes(request);
    const tx =
      reqEnc === "cbor"
        ? decodeTxCborBody(body, "cardanoTransaction")
        : decodeTxJsonBody(decodeJsonBytes(body, "cardanoTransaction"), "cardanoTransaction");
    if (options.submitCardanoTx === undefined) {
      return postTxErrorPayload(500, {
        kind: "UnexpectedPostTxError",
        failureReason: "chain.submitTx capability not wired",
      });
    }
    try {
      await options.submitCardanoTx(tx);
    } catch (err) {
      const typed =
        err !== null && typeof err === "object" && typeof (err as { kind?: unknown }).kind === "string";
      return postTxErrorPayload(typed ? 400 : 500, err);
    }
    log(`event=api_http_cardano_tx_submit tx=${tx.length} bytes ok=true`);
    return {
      status: 200,
      json: { tag: "TransactionSubmitted" },
      cbor: encodeTransactionSubmittedCbor(),
    };
  }

  if (method === "POST" && isPath(segments, ["transaction"])) {
    const body = await readBodyBytes(request);
    const transaction =
      reqEnc === "cbor"
        ? decodeTxCborBody(body, "transaction")
        : decodeTxJsonBody(decodeJsonBytes(body, "transaction"), "transaction");
    const response = await options.submitClientInput("NewTx", {
      kind: "NewTx",
      transaction,
    });
    log(`event=api_http_dispatch route=NewTx status=${response.status} ok=${response.status < 400}`);
    return dispatchPayload(response.status, response.body);
  }

  return textPayload(400, "Resource not found");
}

// ---------------------------------------------------------------------------
// App + Bun.serve
// ---------------------------------------------------------------------------

export function createHttpApiApp(options: HydraHttpApiOptions): HydraHttpApiApp {
  const log = options.logger ?? ((line: string) => console.log(line));
  const app: HydraHttpApiApp = {
    options,
    async handle(request: Request): Promise<Response> {
      const respEnc = responseEncodingFor(request.headers);
      let payload: RoutePayload;
      try {
        payload = await handleRequest(options, request, log);
      } catch (err) {
        if (err instanceof ApiEncodingError || err instanceof InvalidCommitRequestError) {
          payload = textPayload(400, err.message);
        } else {
          const message = err instanceof Error ? err.message : String(err);
          payload = textPayload(500, message);
        }
      }
      const bytes = respEnc === "cbor" ? payload.cbor : encodeJsonBytes(payload.json);
      const url = new URL(request.url);
      log(
        `event=api_http_request method=${request.method.toUpperCase()} path=${url.pathname} status=${payload.status} encoding=${respEnc} ok=${payload.status < 400}`,
      );
      return new Response(bytes as unknown as ArrayBuffer, {
        status: payload.status,
        headers: responseHeaders(respEnc),
      });
    },
  };
  return app;
}

export function startHttpApiServer(options: HttpApiServerOptions): HttpApiServerHandle {
  const app = createHttpApiApp(options);
  const hostname = options.hostname ?? "127.0.0.1";
  const port = options.port ?? 4001;
  const server = Bun.serve({
    port,
    hostname,
    idleTimeout: options.idleTimeout,
    fetch: (request: Request) => app.handle(request),
  });
  const actualPort = server.port ?? port;
  const url = `http://${hostname}:${actualPort}`;
  return {
    app,
    server,
    port: actualPort,
    url,
    stop(): void {
      server.stop(true);
    },
  };
}

// Keep `respEnc` reachable for future hooks without changing the handler contract.
export type { ApiDraftDepositArgs as DraftDepositArgs };
