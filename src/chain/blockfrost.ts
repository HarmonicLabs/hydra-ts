/**
 * Slice 41 — Blockfrost chain backend (`Hydra.Chain.Blockfrost` +
 * `Hydra.Chain.Blockfrost.Client`).
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0), using the slice's fetched sources:
 *   - hydra-node/src/Hydra/Chain/Blockfrost.hs
 *   - hydra-node/src/Hydra/Chain/Blockfrost/Client.hs
 *
 * Scope (node-agnostic L1 backend that works against hosted Blockfrost or a
 * self-hosted blockfrost-backend-ryo; no N2C, no Direct coupling):
 *
 *  - Project loading: `--blockfrost FILE` content is the whole stripped file
 *    text, of any length, sent verbatim as the `project_id` header; the base
 *    URL comes from `--blockfrost-url` (no `/api/v0` suffix required here, the
 *    client appends it). A missing base URL is the `BlockfrostUrlMissing`
 *    invalid-options error (`Hydra.Options.blockfrostUrlMissingMessage`).
 *    NetworkId is NEVER derived from the file: it is `toCardanoNetworkId` of
 *    the service `/genesis` `network_magic` (764824073 -> Mainnet, else
 *    Testnet magic).
 *  - REST client over `fetch` (injectable for fixtures): `/genesis`,
 *    `/epochs/latest/parameters`, `/epochs/{n}/parameters`, `/blocks/latest`,
 *    `/network/eras`, `/txs/{hash}`, `/txs/{hash}/utxos`,
 *    `/addresses/{address}/utxos` (page/count pagination), `/scripts/{hash}/cbor`,
 *    `/pools`, and `POST /tx/submit` (`application/cbor` raw tx bytes).
 *  - Error/retry semantics: `APIBlockfrostError`/`BlockfrostException` tables
 *    with `isRetryable` exactly as the Haskell client; HTTP 429 is retried per
 *    request under `blockfrostRetryPolicy` (full-jitter exponential, 1s base,
 *    60s cap, max 10 retries); tx submission uses `submissionRetryPolicy`
 *    (`limitRetriesByCumulativeDelay ~120s` around the same policy so it gives
 *    up before the close/contest validity upper bound, `maxGraceTime = 200s`);
 *    eventually-consistent awaits use `awaitPolicy` (~10s per attempt cap,
 *    ~300s cumulative). The rate-limit observer is called for every HTTP 429,
 *    including the last response when a request's retries are exhausted.
 *  - Data conversion: genesis validation + `ChainGenesis` time inputs; full
 *    Conway protocol-parameters mapping into ledger-ts `ProtocolParameters`
 *    (units, exact rationals, thresholds, cost models); era history summary
 *    parser + slot <-> POSIX; tip -> ChainPoint; block time
 *    (slotLength / activeSlotsCoefficient) and its constant retry delay;
 *    Blockfrost UTxO JSON -> ledger `UTxO` (lovelace + assets, datum hash,
 *    inline datum, reference script -> script address as upstream).
 *  - Await/confirm: `getTxStatus` (404 pending, 200 confirmed), `awaitIncluded`
 *    (retry until included, else `TimeoutOnUTxO`), `awaitUTxO` (await inclusion
 *    + address endpoint visibility for a wanted input set), `queryUTxOByTxIn`
 *    (`/txs/{hash}/utxos`, eventual consistency -> `FailedUTxOForHash`).
 *  - Smoke CLI (`bun src/chain/blockfrost.ts --smoke`) and wrapper
 *    `scripts/blockfrost-smoke.sh`: optional live preprod run when a project id
 *    env is present; without key emits `skip=true reason=no_blockfrost_key` exit 0.
 *
 * Runtime logging: one machine-readable `event=blockfrost_* key=value` line per
 * state transition (key bytes length only, never the key itself).
 */
import { CborPositiveRational } from "@harmoniclabs/cbor";
import { blake2b_224 } from "@harmoniclabs/crypto";
import {
  Address,
  Credential,
  Hash32,
  Script,
  TxOut,
  TxOutRef,
  UTxO,
  Value,
  type ProtocolParameters,
} from "@harmoniclabs/cardano-ledger-ts";
import { dataFromCbor } from "@harmoniclabs/plutus-data";
import { readFile } from "node:fs/promises";

import { bytesToHex, hexToBytes } from "../crypto/hydraKeys.ts";
import {
  chainPointSlot,
  utcTimeFromPosixMillis,
  type ChainPoint,
  type ChainSlot,
  type UtcTime,
} from "../headLogic/types.ts";
import { compareChainPoints } from "../headLogic/chainHistory.ts";
import {
  timeHandleOfGenesis,
  type ChainGenesis,
} from "./chainState.ts";
import { InvalidOptionsError, type RunOptions } from "../config/options.ts";
import { mapProtocolParametersJson, LedgerParamsError } from "../ledger/params.ts";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** `Cardano.Chain.Genesis.mainnetProtocolMagicId` (764824073). */
export const MAINNET_PROTOCOL_MAGIC = 764824073n;

/** `Hydra.Chain.Blockfrost.Client.maxRetries`. */
export const DEFAULT_BLOCKFROST_MAX_RETRIES = 10;
/** `fullJitterBackoff 1_000_000` (1s base delay). */
export const DEFAULT_BLOCKFROST_BASE_DELAY_MS = 1000;
/** `capDelay 60_000_000` (60s cap). */
export const DEFAULT_BLOCKFROST_CAP_DELAY_MS = 60_000;
/** `submissionRetryPolicy` cumulative delay (`120_000_000` microseconds). */
export const DEFAULT_SUBMISSION_CUMULATIVE_DELAY_MS = 120_000;
/** `awaitPolicy` cumulative delay (`300 * 1_000_000` microseconds). */
export const DEFAULT_AWAIT_CUMULATIVE_DELAY_MS = 300_000;
/** `awaitPolicy` per-attempt cap (`10_000_000` microseconds). */
export const DEFAULT_AWAIT_CAP_DELAY_MS = 10_000;

/** Blockfrost page size default (`Page` def: count 100, page 1). */
export const DEFAULT_PAGE_SIZE = 100;

// ---------------------------------------------------------------------------
// Errors (Hydra.Chain.Blockfrost.Client APIBlockfrostError / BlockfrostException)
// ---------------------------------------------------------------------------

/** `BlockfrostException` constructors. */
export type BlockfrostExceptionCode =
  | "TimeoutOnUTxO"
  | "NoUTxOFound"
  | "FailedToDecodeAddress"
  | "ByronAddressNotSupported"
  | "FailedUTxOForHash"
  | "FailedEraHistory"
  | "DeserialiseError";

/** `Hydra.Chain.Blockfrost.Client.BlockfrostException`. */
export class BlockfrostException extends Error {
  readonly code: BlockfrostExceptionCode;
  readonly detail: string | null;

  constructor(code: BlockfrostExceptionCode, detail: string | null = null) {
    super(detail === null ? code : `${code}: ${detail}`);
    this.name = "BlockfrostException";
    this.code = code;
    this.detail = detail;
  }
}

/** `APIBlockfrostError` constructors. */
export type APIBlockfrostErrorCode =
  | "BlockfrostError"
  | "BlockfrostClientError"
  | "DecodeError"
  | "IncompleteBlock"
  | "MissingBlockNo"
  | "MissingBlockSlot"
  | "BlockfrostRateLimited"
  | "MissingNextBlockHash"
  | "NotEnoughBlockConfirmations";

export interface APIBlockfrostErrorInit {
  /** Text payload (`BlockfrostError`, `DecodeError`, `IncompleteBlock`, ...). */
  readonly detail?: string;
  /** Inner `BlockfrostException` for `BlockfrostClientError`. */
  readonly inner?: BlockfrostException;
  /** HTTP status when the error came from a response (404 marks not-found). */
  readonly httpStatus?: number | null;
}

/**
 * `Hydra.Chain.Blockfrost.Client.APIBlockfrostError` with the same
 * constructor names as `code` and the Haskell derived-Show rendering.
 */
export class APIBlockfrostError extends Error {
  readonly code: APIBlockfrostErrorCode;
  readonly detail: string | null;
  readonly inner: BlockfrostException | null;
  readonly httpStatus: number | null;

  constructor(code: APIBlockfrostErrorCode, init: APIBlockfrostErrorInit = {}) {
    super(showApiBlockfrostErrorParts(code, init));
    this.name = "APIBlockfrostError";
    this.code = code;
    this.detail = init.detail ?? null;
    this.inner = init.inner ?? null;
    this.httpStatus = init.httpStatus ?? null;
  }
}

/** `providerFailure = throwIO . BlockfrostClientError . DeserialiseError`. */
export function providerFailureError(message: string): APIBlockfrostError {
  return new APIBlockfrostError("BlockfrostClientError", {
    inner: new BlockfrostException("DeserialiseError", message),
  });
}

/** `isRetryable`: only client/deserialise errors and deterministic decode fail stop.**/
export function isRetryable(error: APIBlockfrostError): boolean {
  switch (error.code) {
    case "BlockfrostError":
      return true;
    case "BlockfrostClientError":
      return false;
    case "DecodeError":
      return false;
    case "IncompleteBlock":
    case "MissingBlockNo":
    case "MissingBlockSlot":
    case "BlockfrostRateLimited":
    case "MissingNextBlockHash":
    case "NotEnoughBlockConfirmations":
      return true;
  }
}

function showApiBlockfrostErrorParts(code: APIBlockfrostErrorCode, init: APIBlockfrostErrorInit): string {
  const quote = (text: string | undefined): string => JSON.stringify(text ?? "");
  switch (code) {
    case "BlockfrostError":
      return `BlockfrostError ${quote(init.detail)}`;
    case "BlockfrostClientError":
      return `BlockfrostClientError (${init.inner === null || init.inner === undefined ? "null" : showBlockfrostException(init.inner)})`;
    case "DecodeError":
      return `DecodeError ${quote(init.detail)}`;
    case "IncompleteBlock":
    case "MissingBlockNo":
    case "MissingBlockSlot":
    case "MissingNextBlockHash":
    case "NotEnoughBlockConfirmations":
      return `${code}${init.detail === undefined || init.detail === null ? "" : ` ${quote(init.detail)}`}`;
    case "BlockfrostRateLimited":
      return "BlockfrostRateLimited";
  }
}

function showBlockfrostException(error: BlockfrostException): string {
  switch (error.code) {
    case "ByronAddressNotSupported":
      return "ByronAddressNotSupported";
    case "FailedEraHistory":
      return "FailedEraHistory";
    case "TimeoutOnUTxO":
    case "NoUTxOFound":
    case "FailedToDecodeAddress":
    case "FailedUTxOForHash":
    case "DeserialiseError":
      return `${error.code} ${JSON.stringify(error.detail ?? "")}`;
  }
}

/** Haskell `show :: APIBlockfrostError -> String` (derived stock Show shape). */
export function showApiBlockfrostError(error: APIBlockfrostError): string {
  return error.message;
}

// ---------------------------------------------------------------------------
// Retry policies + engine (Control.Retry: fullJitterBackoff / capDelay /
// limitRetries / limitRetriesByCumulativeDelay / constantDelay)
// ---------------------------------------------------------------------------

export interface RetryPolicy {
  /** `limitRetries n`: retries after the initial attempt (undefined = unlimited). */
  readonly maxRetries?: number;
  /** Base delay in ms for `fullJitterBackoff`. */
  readonly baseDelayMs?: number;
  /** `capDelay` in ms. */
  readonly capDelayMs?: number;
  /** `limitRetriesByCumulativeDelay`: cumulative sleep limit in ms. */
  readonly cumulativeDelayMs?: number;
  /** `constantDelay`: fixed delay in ms (block-time retry policy). */
  readonly constantDelayMs?: number;
}

export interface RetryRuntime {
  readonly sleep?: (ms: number) => Promise<void>;
  readonly random?: () => number;
}

/** `blockfrostRetryPolicy` = capDelay 60s (fullJitterBackoff 1s) <> limitRetries 10. */
export function blockfrostRetryPolicy(overrides: Partial<RetryPolicy> = {}): RetryPolicy {
  return {
    maxRetries: DEFAULT_BLOCKFROST_MAX_RETRIES,
    baseDelayMs: DEFAULT_BLOCKFROST_BASE_DELAY_MS,
    capDelayMs: DEFAULT_BLOCKFROST_CAP_DELAY_MS,
    ...overrides,
  };
}

/** `submissionRetryPolicy` = limitRetriesByCumulativeDelay 120s blockfrostRetryPolicy. */
export function submissionRetryPolicy(overrides: Partial<RetryPolicy> = {}): RetryPolicy {
  return blockfrostRetryPolicy({
    cumulativeDelayMs: DEFAULT_SUBMISSION_CUMULATIVE_DELAY_MS,
    ...overrides,
  });
}

/** `awaitPolicy` = limitRetriesByCumulativeDelay 300s (capDelay 10s fullJitterBackoff 1s). */
export function awaitPolicy(overrides: Partial<RetryPolicy> = {}): RetryPolicy {
  return {
    baseDelayMs: DEFAULT_BLOCKFROST_BASE_DELAY_MS,
    capDelayMs: DEFAULT_AWAIT_CAP_DELAY_MS,
    cumulativeDelayMs: DEFAULT_AWAIT_CUMULATIVE_DELAY_MS,
    ...overrides,
  };
}

/**
 * `retryPolicy blockTime' = constantDelay (truncate blockTime' * 1000 * 1000)`
 * (microseconds -> ms: floor(blockTimeSeconds) * 1000).
 */
export function blockTimeRetryPolicy(
  blockTimeSeconds: number,
  overrides: Partial<RetryPolicy> = {},
): RetryPolicy {
  return {
    constantDelayMs: Math.trunc(blockTimeSeconds) * 1000,
    ...overrides,
  };
}

function defaultDelay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Generic `retrying`: runs `action` and asks `shouldRetry` on its result.
 * Retry delay is full-jitter exponential (`random() * min(cap, base*2^n)`), or
 * the constant policy delay. `maxRetries` bounds retry attempts (total calls =
 * maxRetries + 1); `cumulativeDelayMs` stops once the accumulated sleep reaches
 * the limit (so the worst case is the limit plus one more delay, matching
 * `limitRetriesByCumulativeDelay`).
 */
export async function retrying<T>(
  policy: RetryPolicy,
  shouldRetry: (result: T) => boolean,
  action: (attempt: number) => Promise<T>,
  runtime: RetryRuntime = {},
): Promise<T> {
  const sleep = runtime.sleep ?? defaultDelay;
  const random = runtime.random ?? Math.random;
  let retries = 0;
  let cumulative = 0;

  for (;;) {
    const result = await action(retries);
    if (!shouldRetry(result)) return result;
    if (policy.maxRetries !== undefined && retries >= policy.maxRetries) return result;
    if (policy.cumulativeDelayMs !== undefined && cumulative >= policy.cumulativeDelayMs) {
      return result;
    }
    let delayMs: number;
    if (policy.constantDelayMs !== undefined) {
      delayMs = policy.constantDelayMs;
    } else {
      const base = policy.baseDelayMs ?? DEFAULT_BLOCKFROST_BASE_DELAY_MS;
      const cap = policy.capDelayMs ?? DEFAULT_BLOCKFROST_CAP_DELAY_MS;
      delayMs = Math.floor(random() * Math.min(cap, base * 2 ** retries));
    }
    if (delayMs > 0) await sleep(delayMs);
    cumulative += delayMs;
    retries += 1;
  }
}

/** `retryOnBlockfrostError`: retry a whole action while it throws a retryable APIBlockfrostError. */
export async function retryOnBlockfrostError<T>(
  policy: RetryPolicy,
  action: (attempt: number) => Promise<T>,
  runtime: RetryRuntime = {},
): Promise<T> {
  const attempt = async (retries: number): Promise<{ ok: true; value: T } | { ok: false; error: APIBlockfrostError }> => {
    try {
      return { ok: true, value: await action(retries) };
    } catch (error) {
      if (error instanceof APIBlockfrostError && isRetryable(error)) {
        return { ok: false, error };
      }
      throw error;
    }
  };
  const result = await retrying(policy, (outcome) => !outcome.ok, attempt, runtime);
  if (!result.ok) throw result.error;
  return result.value;
}

// ---------------------------------------------------------------------------
// Project loading (projectFromFileWithBaseUrl)
// ---------------------------------------------------------------------------

export interface BlockfrostProject {
  /** Whole stripped project file content (or direct `--blockfrost` id). */
  readonly apiKey: string;
  /** Base URL without the `/api/v0` suffix (or with it; normalized on request). */
  readonly baseUrl: string;
  /** Source path when loaded from a file. */
  readonly path?: string;
}

/** Errors loading the project file (`System.IO.Error.userError` / read error). */
export class BlockfrostProjectFileError extends Error {
  readonly code: "empty_project_file" | "read_failed";
  readonly path: string;

  constructor(code: "empty_project_file" | "read_failed", path: string, message: string) {
    super(message);
    this.name = "BlockfrostProjectFileError";
    this.code = code;
    this.path = path;
  }
}

/** Read a Blockfrost project file: the whole stripped content is the project id. */
export async function readBlockfrostProjectId(path: string): Promise<string> {
  let raw: string;
  try {
    raw = await readFile(path, "utf8");
  } catch (error) {
    throw new BlockfrostProjectFileError(
      "read_failed",
      path,
      `cannot read Blockfrost project file ${path}: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  const projectId = raw.trim();
  if (projectId.length === 0) {
    throw new BlockfrostProjectFileError("empty_project_file", path, `Blockfrost project file ${path} is empty`);
  }
  return projectId;
}

/** `projectFromFileWithBaseUrl url path`: base URL + verbatim project file content. */
export async function projectFromFileWithBaseUrl(
  url: string,
  path: string,
): Promise<BlockfrostProject> {
  const apiKey = await readBlockfrostProjectId(path);
  return { apiKey, baseUrl: url, path };
}

/** Project built directly from an id (smoke env `BLOCKFROST_PROJECT_ID`). */
export function projectFromId(projectId: string, baseUrl: string): BlockfrostProject {
  const apiKey = projectId.trim();
  if (apiKey.length === 0) {
    throw new BlockfrostProjectFileError(
      "empty_project_file",
      "<project-id>",
      "Blockfrost project file <project-id> is empty",
    );
  }
  return { apiKey, baseUrl };
}

/** Normalize the base URL to the `/api/v0` API root (Haskell `CustomURL`). */
export function blockfrostApiBase(baseUrl: string): string {
  const trimmed = baseUrl.trim().replace(/\/+$/, "");
  if (trimmed.length === 0) return "";
  return trimmed.endsWith("/api/v0") ? trimmed : `${trimmed}/api/v0`;
}

// ---------------------------------------------------------------------------
// Exact JSON parsing (big quantities/rationals; floats kept as decimal text)
// ---------------------------------------------------------------------------

export class BlockfrostJsonError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BlockfrostJsonError";
  }
}

/**
 * Parse Blockfrost JSON preserving:
 *  - integer literals > 2^53 as BigInt;
 *  - decimal / exponent number literals as their exact text (Haskell Scientific
 *    rationals keep the exact scale; CSP / Blockfrost may encode a0/rho as
 *    floats with long mantissas).
 */
export function parseBlockfrostJson(text: string): unknown {
  let pos = 0;
  const n = text.length;
  const fail = (message: string): never => {
    throw new BlockfrostJsonError(`${message} at ${pos}`);
  };
  const skipWs = (): void => {
    while (pos < n) {
      const c = text.charCodeAt(pos)!;
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) pos += 1;
      else break;
    }
  };
  const parseString = (): string => {
    if (text[pos] !== '"') fail("expected string");
    const start = pos;
    pos += 1;
    while (pos < n) {
      const c = text[pos]!;
      if (c === "\\") {
        pos += 2;
        continue;
      }
      if (c === '"') {
        pos += 1;
        const raw = text.slice(start, pos);
        try {
          return JSON.parse(raw) as string;
        } catch {
          fail("invalid string escape");
        }
      }
      pos += 1;
    }
    return fail("unterminated string");
  };
  const parseNumber = (): number | bigint | string => {
    const start = pos;
    if (text[pos] === "-") pos += 1;
    if (pos >= n || text[pos]! < "0" || text[pos]! > "9") fail("invalid number");
    if (text[pos] === "0") {
      pos += 1;
      if (pos < n && text[pos]! >= "0" && text[pos]! <= "9") fail("leading zero");
    } else {
      while (pos < n && text[pos]! >= "0" && text[pos]! <= "9") pos += 1;
    }
    let isFloat = false;
    if (pos < n && text[pos] === ".") {
      isFloat = true;
      pos += 1;
      const fracStart = pos;
      while (pos < n && text[pos]! >= "0" && text[pos]! <= "9") pos += 1;
      if (pos === fracStart) fail("missing fraction digits");
    }
    if (pos < n && (text[pos] === "e" || text[pos] === "E")) {
      isFloat = true;
      pos += 1;
      if (pos < n && (text[pos] === "+" || text[pos] === "-")) pos += 1;
      const expStart = pos;
      while (pos < n && text[pos]! >= "0" && text[pos]! <= "9") pos += 1;
      if (pos === expStart) fail("missing exponent digits");
    }
    const raw = text.slice(start, pos);
    if (isFloat) return raw;
    const value = BigInt(raw);
    if (value <= BigInt(Number.MAX_SAFE_INTEGER) && value >= -BigInt(Number.MAX_SAFE_INTEGER)) {
      return Number(value);
    }
    return value;
  };
  const parseValue = (): unknown => {
    skipWs();
    if (pos >= n) return fail("unexpected end of input");
    const c = text[pos]!;
    if (c === "{") {
      pos += 1;
      const obj: Record<string, unknown> = {};
      skipWs();
      if (text[pos] === "}") {
        pos += 1;
        return obj;
      }
      for (;;) {
        skipWs();
        const key = parseString();
        skipWs();
        if (text[pos] !== ":") fail("expected ':'");
        pos += 1;
        obj[key] = parseValue();
        skipWs();
        if (text[pos] === ",") {
          pos += 1;
          continue;
        }
        if (text[pos] === "}") {
          pos += 1;
          return obj;
        }
        fail("expected ',' or '}'");
      }
    }
    if (c === "[") {
      pos += 1;
      const arr: unknown[] = [];
      skipWs();
      if (text[pos] === "]") {
        pos += 1;
        return arr;
      }
      for (;;) {
        arr.push(parseValue());
        skipWs();
        if (text[pos] === ",") {
          pos += 1;
          continue;
        }
        if (text[pos] === "]") {
          pos += 1;
          return arr;
        }
        fail("expected ',' or ']'");
      }
    }
    if (c === '"') return parseString();
    if (text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (text.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    return parseNumber();
  };
  const result = parseValue();
  skipWs();
  if (pos < n) fail("trailing characters");
  return result;
}

// ---------------------------------------------------------------------------
// Field readers / provider validation helpers
// ---------------------------------------------------------------------------

type JsonRecord = Record<string, unknown>;

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fieldOf(raw: JsonRecord, aliases: readonly string[]): { name: string; value: unknown } | null {
  for (const name of aliases) {
    if (Object.prototype.hasOwnProperty.call(raw, name) && raw[name] !== undefined) {
      return { name, value: raw[name] };
    }
  }
  return null;
}

function requireField(raw: JsonRecord, aliases: readonly string[], field: string): unknown {
  const found = fieldOf(raw, aliases);
  if (found === null) {
    throw new APIBlockfrostError("DecodeError", {
      detail: `missing field ${field}`,
    });
  }
  return found.value;
}

function describeValue(value: unknown): string {
  if (value === null) return "null";
  if (value === undefined) return "undefined";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

/** Parse an integer from a JSON number/string/bigint (Blockfrost strings for Coin). */
function readIntegerTolerant(value: unknown, field: string): bigint {
  if (typeof value === "bigint") return value;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw providerFailureError(`${field} is out of range: ${describeValue(value)}`);
    }
    return BigInt(value);
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (/^[+-]?\d+$/.test(trimmed)) return BigInt(trimmed);
  }
  throw providerFailureError(`${field} is out of range: ${describeValue(value)}`);
}

/** `nonNegativeProviderInteger`: non-negative + no wraparound past uint64. */
function nonNegativeProviderInteger(field: string, value: unknown): bigint {
  const parsed = readIntegerTolerant(value, field);
  if (parsed < 0n) {
    throw providerFailureError(`${field} must be non-negative: ${parsed.toString()}`);
  }
  if (parsed > 18446744073709551615n) {
    throw providerFailureError(`${field} is out of range: ${parsed.toString()}`);
  }
  return parsed;
}

/** `boundedProviderInteger`: within the target integral bounds. */
function boundedProviderInteger(field: string, value: unknown, min: bigint, max: bigint): bigint {
  const parsed = readIntegerTolerant(value, field);
  if (parsed < min || parsed > max) {
    throw providerFailureError(`${field} is out of range: ${parsed.toString()}`);
  }
  return parsed;
}

/** Normalize a canonical JSON integer field for `mapProtocolParametersJson`. */
function canonicalUInt(value: bigint): number | bigint {
  return value <= 0xffffffffn ? Number(value) : value;
}

interface DecimalFraction {
  readonly num: bigint;
  readonly den: bigint;
  readonly text: string;
}

function parseDecimalText(text: string, field: string): DecimalFraction {
  const trimmed = text.trim();
  const match = /^([+-]?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(trimmed);
  if (match === null) {
    throw providerFailureError(`${field} is not a decimal rational: ${describeValue(text)}`);
  }
  const sign = match[1] === "-" ? -1n : 1n;
  const intPart = match[2] ?? "0";
  const fracPart = match[3] ?? "";
  const exponent = match[4] === undefined ? 0 : Number(match[4]);
  if (!Number.isInteger(exponent) || Math.abs(exponent) > 100) {
    throw providerFailureError(`${field} rational exponent out of range: ${describeValue(text)}`);
  }
  let num = sign * BigInt(intPart + fracPart);
  let den = 1n;
  const scale = exponent - fracPart.length;
  if (scale > 0) num *= 10n ** BigInt(scale);
  else if (scale < 0) den = 10n ** BigInt(-scale);
  return { num, den, text: trimmed };
}

function rationalText(value: unknown, field: string): string {
  if (typeof value === "string") return value.trim();
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw providerFailureError(`${field} is not a finite rational: ${describeValue(value)}`);
    }
    return String(value);
  }
  if (typeof value === "bigint") return value.toString();
  throw providerFailureError(`${field} is not a rational: ${describeValue(value)}`);
}

// ---------------------------------------------------------------------------
// Genesis (Hydra.Chain.Blockfrost.Client.toCardanoGenesisParameters)
// ---------------------------------------------------------------------------

export interface BlockfrostGenesis {
  readonly networkMagic: bigint;
  readonly epochLength: bigint;
  /** `_genesisSlotLength` (seconds). */
  readonly slotLengthSeconds: bigint;
  /** `_genesisSystemStart` (POSIX seconds). */
  readonly systemStartPosixSeconds: bigint;
  readonly activeSlotsCoefficient: number;
  readonly securityParam: bigint;
  readonly maxLovelaceSupply: bigint;
  readonly updateQuorum: bigint;
  readonly slotsPerKesPeriod: bigint;
  readonly maxKesEvolutions: bigint;
}

/** `toCardanoNetworkId`: mainnetProtocolMagicId -> Mainnet, else Testnet magic. */
export function toCardanoNetworkId(
  magicValue: bigint | number,
): { readonly type: "Mainnet" } | { readonly type: "Testnet"; readonly magic: number } {
  const parsed = nonNegativeProviderInteger("network magic", magicValue);
  const magic = boundedProviderInteger("network magic", parsed, 0n, 0xffffffffn);
  if (magic === MAINNET_PROTOCOL_MAGIC) return { type: "Mainnet" };
  return { type: "Testnet", magic: Number(magic) };
}

/** Parse + validate `/genesis` JSON into the fields TimeHandle/network need. */
export function parseBlockfrostGenesis(raw: unknown): BlockfrostGenesis {
  if (!isRecord(raw)) {
    throw new APIBlockfrostError("DecodeError", {
      detail: `genesis: expected a JSON object, got ${describeValue(raw)}`,
    });
  }
  const networkMagicValue = requireField(raw, ["network_magic", "networkMagic"], "network_magic");
  const epochLengthValue = requireField(raw, ["epoch_length", "epochLength"], "epoch_length");
  const slotLengthValue = requireField(raw, ["slot_length", "slotLength"], "slot_length");
  const systemStartValue = requireField(raw, ["system_start", "systemStart"], "system_start");
  const activeSlotsValue = requireField(
    raw,
    ["active_slots_coefficient", "activeSlotsCoefficient"],
    "active_slots_coefficient",
  );
  const securityParamValue = requireField(raw, ["security_param", "securityParam"], "security_param");
  const maxLovelaceValue = requireField(
    raw,
    ["max_lovelace_supply", "maxLovelaceSupply"],
    "max_lovelace_supply",
  );
  const updateQuorumValue = requireField(raw, ["update_quorum", "updateQuorum"], "update_quorum");
  const slotsPerKesValue = requireField(
    raw,
    ["slots_per_kes_period", "slotsPerKesPeriod"],
    "slots_per_kes_period",
  );
  const maxKesValue = requireField(raw, ["max_kes_evolutions", "maxKesEvolutions"], "max_kes_evolutions");

  const networkMagic = nonNegativeProviderInteger("network magic", networkMagicValue);
  const slotsPerKesPeriod = nonNegativeProviderInteger("_genesisSlotsPerKesPeriod", slotsPerKesValue);
  const updateQuorum = nonNegativeProviderInteger("_genesisUpdateQuorum", updateQuorumValue);
  const maxLovelaceSupply = nonNegativeProviderInteger("_genesisMaxLovelaceSupply", maxLovelaceValue);
  const maxKesEvolutions = nonNegativeProviderInteger("_genesisMaxKesEvolutions", maxKesValue);
  const epochLength = nonNegativeProviderInteger("_genesisEpochLength", epochLengthValue);
  const slotLengthSeconds = readIntegerTolerant(slotLengthValue, "slot length");
  const systemStartPosixSeconds = readIntegerTolerant(systemStartValue, "_genesisSystemStart");
  const securityParam = nonNegativeProviderInteger("security parameter", securityParamValue);

  if (securityParam === 0n) {
    throw providerFailureError("security parameter must be positive");
  }
  // Network id validation also enforces Word32 range on the magic.
  const activeRaw = rationalText(activeSlotsValue, "active slots coefficient");
  const activeFraction = parseDecimalText(activeRaw, "active slots coefficient");
  const activeSlotsCoefficient = Number(activeRaw);
  if (!Number.isFinite(activeSlotsCoefficient)) {
    throw providerFailureError(`active slots coefficient is out of range: ${activeRaw}`);
  }
  if (activeFraction.num <= 0n || activeFraction.num > activeFraction.den) {
    throw providerFailureError("active slots coefficient must be in (0,1]");
  }
  if (slotLengthSeconds <= 0n) {
    throw providerFailureError("slot length must be positive");
  }
  if (epochLength <= 0n) {
    throw providerFailureError("epoch length must be positive");
  }
  // toCardanoNetworkId range check.
  boundedProviderInteger("network magic", networkMagic, 0n, 0xffffffffn);

  return {
    networkMagic,
    epochLength,
    slotLengthSeconds,
    systemStartPosixSeconds,
    activeSlotsCoefficient,
    securityParam,
    maxLovelaceSupply,
    updateQuorum,
    slotsPerKesPeriod,
    maxKesEvolutions,
  };
}

/** `toCardanoSystemStart`: SystemStart UTCTime from genesis systemStart. */
export function toCardanoSystemStart(genesis: BlockfrostGenesis): UtcTime {
  return utcTimeFromPosixMillis(genesis.systemStartPosixSeconds * 1000n);
}

/**
 * `getBlockTime`: slotLength / activeSlotsCoefficient seconds (average block
 * time used for the chain poll delay).
 */
export function blockTimeSeconds(genesis: BlockfrostGenesis): number {
  return Number(genesis.slotLengthSeconds) / genesis.activeSlotsCoefficient;
}

/** `retryPolicy blockTime'`: floor seconds -> ms (Haskell microseconds / 1000). */
export function blockTimeRetryDelayMs(genesis: BlockfrostGenesis): number {
  return Math.trunc(blockTimeSeconds(genesis)) * 1000;
}

/** Genesis >= 0, 1]. */
export function genesisChainInputs(genesis: BlockfrostGenesis): ChainGenesis {
  return {
    systemStartPosixMs: genesis.systemStartPosixSeconds * 1000n,
    slotLengthMs: genesis.slotLengthSeconds * 1000n,
    startSlotNo: 0n,
    networkMagic: genesis.networkMagic,
  };
}

/** Build the linear genesis TimeHandle (`chainState.timeHandleOfGenesis`). */
export function genesisTimeHandle(genesis: BlockfrostGenesis) {
  return timeHandleOfGenesis(genesisChainInputs(genesis));
}

// ---------------------------------------------------------------------------
// Protocol parameters (Hydra.Chain.Blockfrost.Client.queryProtocolParameters)
// ---------------------------------------------------------------------------

function thresholdRaw(
  raw: JsonRecord,
  nestedAliases: readonly string[],
  flatAliases: readonly string[],
  field: string,
): unknown {
  const nested = fieldOf(raw, nestedAliases);
  if (nested !== null && isRecord(nested.value)) {
    const inNested = fieldOf(nested.value as JsonRecord, [field, ...flatAliases]);
    if (inNested !== null) return inNested.value;
  }
  const flat = fieldOf(raw, flatAliases);
  if (flat !== null) return flat.value;
  // Flat key matching the nested API name (e.g. pvt_motion_no_confidence).
  const apiFlat = fieldOf(raw, nestedAliases.slice(1));
  if (apiFlat !== null) return apiFlat.value;
  throw new APIBlockfrostError("DecodeError", { detail: `missing field ${field}` });
}

function checkNonNegative(field: string, fraction: DecimalFraction): void {
  if (fraction.num < 0n) {
    throw new APIBlockfrostError("DecodeError", {
      detail: "Could not decode some values appropriately.",
    });
  }
}

function checkUnitInterval(field: string, fraction: DecimalFraction): void {
  if (fraction.num < 0n || fraction.num > fraction.den) {
    throw new APIBlockfrostError("DecodeError", {
      detail: "Could not decode some values appropriately.",
    });
  }
}

interface RationalFields {
  readonly a0: string;
  readonly rho: string;
  readonly tau: string;
  readonly priceMem: string;
  readonly priceSteps: string;
  readonly pvtMotionNoConfidence: string;
  readonly pvtCommitteeNormal: string;
  readonly pvtCommitteeNoConfidence: string;
  readonly pvtHardForkInitiation: string;
  readonly pvtSecurityGroup: string;
  readonly dvtMotionNoConfidence: string;
  readonly dvtCommitteeNormal: string;
  readonly dvtCommitteeNoConfidence: string;
  readonly dvtUpdateToConstitution: string;
  readonly dvtHardForkInitiation: string;
  readonly dvtPPNetworkGroup: string;
  readonly dvtPPEconomicGroup: string;
  readonly dvtPPTechnicalGroup: string;
  readonly dvtPPGovGroup: string;
  readonly dvtTreasuryWithdrawal: string;
  readonly minFeeRefScriptCostPerByte: string;
}

function readProtocolRationals(raw: JsonRecord): RationalFields {
  const poolThreshold = (flatAliases: readonly string[], field: string): string =>
    rationalText(
      thresholdRaw(
        raw,
        ["pool_voting_thresholds", "poolVotingThresholds"],
        flatAliases,
        field,
      ),
      field,
    );
  const drepThreshold = (flatAliases: readonly string[], field: string): string =>
    rationalText(
      thresholdRaw(
        raw,
        ["drep_voting_thresholds", "drepVotingThresholds", "dRepVotingThresholds"],
        flatAliases,
        field,
      ),
      field,
    );
  const rationals: RationalFields = {
    a0: rationalText(requireField(raw, ["a0"], "a0"), "a0"),
    rho: rationalText(requireField(raw, ["rho"], "rho"), "rho"),
    tau: rationalText(requireField(raw, ["tau"], "tau"), "tau"),
    priceMem: rationalText(requireField(raw, ["price_mem", "priceMem"], "price_mem"), "price_mem"),
    priceSteps: rationalText(requireField(raw, ["price_step", "priceStep"], "price_step"), "price_step"),
    pvtMotionNoConfidence: poolThreshold(["pvt_motion_no_confidence", "pvtMotionNoConfidence"], "pvt_motion_no_confidence"),
    pvtCommitteeNormal: poolThreshold(["pvt_committee_normal", "pvtCommitteeNormal"], "pvt_committee_normal"),
    pvtCommitteeNoConfidence: poolThreshold(["pvt_committee_no_confidence", "pvtCommitteeNoConfidence"], "pvt_committee_no_confidence"),
    pvtHardForkInitiation: poolThreshold(["pvt_hard_fork_initiation", "pvtHardForkInitiation"], "pvt_hard_fork_initiation"),
    pvtSecurityGroup: poolThreshold(
      ["pvtpp_security_group", "pvtppSecurityGroup", "pvt_pps_security_group", "ppSecurityGroup"],
      "pvtpp_security_group",
    ),
    dvtMotionNoConfidence: drepThreshold(["dvt_motion_no_confidence", "dvtMotionNoConfidence"], "dvt_motion_no_confidence"),
    dvtCommitteeNormal: drepThreshold(["dvt_committee_normal", "dvtCommitteeNormal"], "dvt_committee_normal"),
    dvtCommitteeNoConfidence: drepThreshold(["dvt_committee_no_confidence", "dvtCommitteeNoConfidence"], "dvt_committee_no_confidence"),
    dvtUpdateToConstitution: drepThreshold(["dvt_update_to_constitution", "dvtUpdateToConstitution"], "dvt_update_to_constitution"),
    dvtHardForkInitiation: drepThreshold(["dvt_hard_fork_initiation", "dvtHardForkInitiation"], "dvt_hard_fork_initiation"),
    dvtPPNetworkGroup: drepThreshold(
      ["dvt_p_p_network_group", "dvt_pp_network_group", "dvtPPNetworkGroup"],
      "dvt_p_p_network_group",
    ),
    dvtPPEconomicGroup: drepThreshold(
      ["dvt_p_p_economic_group", "dvt_pp_economic_group", "dvtPPEconomicGroup"],
      "dvt_p_p_economic_group",
    ),
    dvtPPTechnicalGroup: drepThreshold(
      ["dvt_p_p_technical_group", "dvt_pp_technical_group", "dvtPPTechnicalGroup"],
      "dvt_p_p_technical_group",
    ),
    dvtPPGovGroup: drepThreshold(
      ["dvt_p_p_gov_group", "dvt_pp_gov_group", "dvtPPGovGroup"],
      "dvt_p_p_gov_group",
    ),
    dvtTreasuryWithdrawal: drepThreshold(
      ["dvt_treasury_withdrawal", "dvtTreasuryWithdrawal"],
      "dvt_treasury_withdrawal",
    ),
    minFeeRefScriptCostPerByte: rationalText(
      requireField(raw, ["min_fee_ref_script_cost_per_byte", "minFeeRefScriptCostPerByte"], "min_fee_ref_script_cost_per_byte"),
      "min_fee_ref_script_cost_per_byte",
    ),
  };
  return rationals;
}

const V1_MODEL_MIN = 166;
const V2_MODEL_MIN = 175;
const V3_MODEL_MIN = 251;
const V4_MODEL_MIN = 1;
const INT64_MIN = -(2n ** 63n);
const INT64_MAX = 2n ** 63n - 1n;

/**
 * `toCardanoCostModels`: `cost_models_raw` map ScriptType -> [int] ->
 * canonical ledger-ts cost-model object (PlutusV1/V2/V3, PlutusV4 as unknown
 * language 3). Models may be extended past the minimum size (e.g. protocol-11
 * carries 332-entry V1/V2 lists, protocol-10 297-entry V3). Unknown script
 * types fail with `unsupported cost-model language`; entries are bounded Int64.
 */
function convertCostModelsRaw(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) {
    throw new APIBlockfrostError("DecodeError", { detail: "cost_models_raw: expected an object" });
  }
  const out: Record<string, unknown> = {};
  for (const [scriptType, modelRaw] of Object.entries(value)) {
    if (!Array.isArray(modelRaw)) {
      throw providerFailureError(`cost model for ${scriptType} is not an integer list`);
    }
    let outKey: string;
    let minLength: number;
    switch (scriptType) {
      case "PlutusV1":
        outKey = "PlutusV1";
        minLength = V1_MODEL_MIN;
        break;
      case "PlutusV2":
        outKey = "PlutusV2";
        minLength = V2_MODEL_MIN;
        break;
      case "PlutusV3":
        outKey = "PlutusV3";
        minLength = V3_MODEL_MIN;
        break;
      case "PlutusV4":
        outKey = "PlutusV4";
        minLength = V4_MODEL_MIN;
        break;
      default:
        throw providerFailureError("unsupported cost-model language");
    }
    if (modelRaw.length < minLength) {
      throw providerFailureError(
        `cost model ${outKey} must have at least ${minLength} parameters, got ${modelRaw.length}`,
      );
    }
    const parameters = modelRaw.map((entry) => {
      const parsed = boundedProviderInteger("cost-model parameter", entry, INT64_MIN, INT64_MAX);
      return canonicalUInt(parsed < 0n ? BigInt(parsed) : parsed);
    });
    // Negative entries must stay negative numbers for the canonical map (readInteger accepts numbers).
    out[outKey] = parameters.map((entry) => (typeof entry === "bigint" ? entry : Number(entry)));
  }
  if (Object.keys(out).length === 0) {
    throw new APIBlockfrostError("DecodeError", { detail: "cost_models_raw is empty" });
  }
  return out;
}

/**
 * Parse `GET /epochs/latest/parameters` (or `/epochs/{n}/parameters`) into a
 * cardano-ledger-ts `ProtocolParameters`, mirroring `queryProtocolParameters`
 * field by field: units, protocolVersion, cost models, voting thresholds,
 * governance deposits, ex-units; `boundRational` failures collapse to the
 * single `DecodeError "Could not decode some values appropriately."` (not
 * retryable); integer range/non-negative failures are `BlockfrostClientError
 * (DeserialiseError ...)`.
 */
export function parseBlockfrostProtocolParameters(raw: unknown): ProtocolParameters {
  if (!isRecord(raw)) {
    throw new APIBlockfrostError("DecodeError", {
      detail: `protocol parameters: expected a JSON object, got ${describeValue(raw)}`,
    });
  }
  const minorVersionRaw = requireField(raw, ["protocol_minor_ver", "protocolMinorVer"], "protocol_minor_ver");
  const majorVersionRaw = requireField(raw, ["protocol_major_ver", "protocolMajorVer"], "protocol_major_ver");
  const minorVersion = nonNegativeProviderInteger("protocol minor version", minorVersionRaw);
  const majorVersion = nonNegativeProviderInteger("protocol major version", majorVersionRaw);

  const rationalsText = readProtocolRationals(raw);
  const rationalFields = {
    a0: parseDecimalText(rationalsText.a0, "a0"),
    rho: parseDecimalText(rationalsText.rho, "rho"),
    tau: parseDecimalText(rationalsText.tau, "tau"),
    priceMem: parseDecimalText(rationalsText.priceMem, "priceMem"),
    priceSteps: parseDecimalText(rationalsText.priceSteps, "priceSteps"),
    pvtMotionNoConfidence: parseDecimalText(rationalsText.pvtMotionNoConfidence, "pvtMotionNoConfidence"),
    pvtCommitteeNormal: parseDecimalText(rationalsText.pvtCommitteeNormal, "pvtCommitteeNormal"),
    pvtCommitteeNoConfidence: parseDecimalText(rationalsText.pvtCommitteeNoConfidence, "pvtCommitteeNoConfidence"),
    pvtHardForkInitiation: parseDecimalText(rationalsText.pvtHardForkInitiation, "pvtHardForkInitiation"),
    pvtSecurityGroup: parseDecimalText(rationalsText.pvtSecurityGroup, "pvtSecurityGroup"),
    dvtMotionNoConfidence: parseDecimalText(rationalsText.dvtMotionNoConfidence, "dvtMotionNoConfidence"),
    dvtCommitteeNormal: parseDecimalText(rationalsText.dvtCommitteeNormal, "dvtCommitteeNormal"),
    dvtCommitteeNoConfidence: parseDecimalText(rationalsText.dvtCommitteeNoConfidence, "dvtCommitteeNoConfidence"),
    dvtUpdateToConstitution: parseDecimalText(rationalsText.dvtUpdateToConstitution, "dvtUpdateToConstitution"),
    dvtHardForkInitiation: parseDecimalText(rationalsText.dvtHardForkInitiation, "dvtHardForkInitiation"),
    dvtPPNetworkGroup: parseDecimalText(rationalsText.dvtPPNetworkGroup, "dvtPPNetworkGroup"),
    dvtPPEconomicGroup: parseDecimalText(rationalsText.dvtPPEconomicGroup, "dvtPPEconomicGroup"),
    dvtPPTechnicalGroup: parseDecimalText(rationalsText.dvtPPTechnicalGroup, "dvtPPTechnicalGroup"),
    dvtPPGovGroup: parseDecimalText(rationalsText.dvtPPGovGroup, "dvtPPGovGroup"),
    dvtTreasuryWithdrawal: parseDecimalText(rationalsText.dvtTreasuryWithdrawal, "dvtTreasuryWithdrawal"),
    minFeeRefScriptCostPerByte: parseDecimalText(
      rationalsText.minFeeRefScriptCostPerByte,
      "minFeeRefScriptCostPerByte",
    ),
  };

  // `boundRational`: non-negative intervals for a0/prices/ref-script cost,
  // unit intervals for rho/tau/all voting thresholds; any failure -> DecodeError.
  checkNonNegative("a0", rationalFields.a0);
  checkUnitInterval("rho", rationalFields.rho);
  checkUnitInterval("tau", rationalFields.tau);
  checkNonNegative("priceMem", rationalFields.priceMem);
  checkNonNegative("priceSteps", rationalFields.priceSteps);
  checkUnitInterval("pvtMotionNoConfidence", rationalFields.pvtMotionNoConfidence);
  checkUnitInterval("pvtCommitteeNormal", rationalFields.pvtCommitteeNormal);
  checkUnitInterval("pvtCommitteeNoConfidence", rationalFields.pvtCommitteeNoConfidence);
  checkUnitInterval("pvtHardForkInitiation", rationalFields.pvtHardForkInitiation);
  checkUnitInterval("pvtSecurityGroup", rationalFields.pvtSecurityGroup);
  checkUnitInterval("dvtMotionNoConfidence", rationalFields.dvtMotionNoConfidence);
  checkUnitInterval("dvtCommitteeNormal", rationalFields.dvtCommitteeNormal);
  checkUnitInterval("dvtCommitteeNoConfidence", rationalFields.dvtCommitteeNoConfidence);
  checkUnitInterval("dvtUpdateToConstitution", rationalFields.dvtUpdateToConstitution);
  checkUnitInterval("dvtHardForkInitiation", rationalFields.dvtHardForkInitiation);
  checkUnitInterval("dvtPPNetworkGroup", rationalFields.dvtPPNetworkGroup);
  checkUnitInterval("dvtPPEconomicGroup", rationalFields.dvtPPEconomicGroup);
  checkUnitInterval("dvtPPTechnicalGroup", rationalFields.dvtPPTechnicalGroup);
  checkUnitInterval("dvtPPGovGroup", rationalFields.dvtPPGovGroup);
  checkUnitInterval("dvtTreasuryWithdrawal", rationalFields.dvtTreasuryWithdrawal);
  checkNonNegative("minFeeRefScriptCostPerByte", rationalFields.minFeeRefScriptCostPerByte);

  const minFeeA = nonNegativeProviderInteger("min_fee_a", requireField(raw, ["min_fee_a", "minFeeA"], "min_fee_a"));
  const minFeeB = nonNegativeProviderInteger("min_fee_b", requireField(raw, ["min_fee_b", "minFeeB"], "min_fee_b"));
  const coinsPerUtxoSize = nonNegativeProviderInteger(
    "coins_per_utxo_size",
    requireField(raw, ["coins_per_utxo_size", "coinsPerUtxoSize"], "coins_per_utxo_size"),
  );
  const maxBlockSize = nonNegativeProviderInteger(
    "maxBlockSize",
    requireField(raw, ["max_block_size", "maxBlockSize"], "max_block_size"),
  );
  const maxTxSize = nonNegativeProviderInteger("maxTxSize", requireField(raw, ["max_tx_size", "maxTxSize"], "max_tx_size"));
  const maxBlockHeaderSize = nonNegativeProviderInteger(
    "maxBlockHeaderSize",
    requireField(raw, ["max_block_header_size", "maxBlockHeaderSize"], "max_block_header_size"),
  );
  const keyDeposit = nonNegativeProviderInteger(
    "keyDeposit",
    requireField(raw, ["key_deposit", "keyDeposit"], "key_deposit"),
  );
  const poolDeposit = nonNegativeProviderInteger(
    "poolDeposit",
    requireField(raw, ["pool_deposit", "poolDeposit"], "pool_deposit"),
  );
  const eMax = nonNegativeProviderInteger("eMax", requireField(raw, ["e_max", "eMax"], "e_max"));
  const nOpt = nonNegativeProviderInteger("nOpt", requireField(raw, ["n_opt", "nOpt"], "n_opt"));
  const minPoolCost = nonNegativeProviderInteger(
    "minPoolCost",
    requireField(raw, ["min_pool_cost", "minPoolCost"], "min_pool_cost"),
  );
  const collateralPercent = nonNegativeProviderInteger(
    "collateralPercent",
    requireField(raw, ["collateral_percent", "collateralPercent"], "collateral_percent"),
  );
  const maxCollateralInputs = nonNegativeProviderInteger(
    "maxCollateralInputs",
    requireField(raw, ["max_collateral_inputs", "maxCollateralInputs"], "max_collateral_inputs"),
  );
  const maxTxExMem = nonNegativeProviderInteger(
    "maxTxExMem",
    requireField(raw, ["max_tx_ex_mem", "maxTxExMem"], "max_tx_ex_mem"),
  );
  const maxTxExSteps = nonNegativeProviderInteger(
    "maxTxExSteps",
    requireField(raw, ["max_tx_ex_steps", "maxTxExSteps"], "max_tx_ex_steps"),
  );
  const maxBlockExMem = nonNegativeProviderInteger(
    "maxBlockExMem",
    requireField(raw, ["max_block_ex_mem", "maxBlockExMem"], "max_block_ex_mem"),
  );
  const maxBlockExSteps = nonNegativeProviderInteger(
    "maxBlockExSteps",
    requireField(raw, ["max_block_ex_steps", "maxBlockExSteps"], "max_block_ex_steps"),
  );
  const maxValSize = nonNegativeProviderInteger(
    "maxValSize",
    requireField(raw, ["max_val_size", "maxValSize"], "max_val_size"),
  );
  const committeeMinSize = nonNegativeProviderInteger(
    "committeeMinSize",
    requireField(raw, ["committee_min_size", "committeeMinSize"], "committee_min_size"),
  );
  const committeeMaxTermLength = nonNegativeProviderInteger(
    "committeeMaxTermLength",
    requireField(raw, ["committee_max_term_length", "committeeMaxTermLength"], "committee_max_term_length"),
  );
  const govActionLifetime = nonNegativeProviderInteger(
    "govActionLifetime",
    requireField(raw, ["gov_action_lifetime", "govActionLifetime"], "gov_action_lifetime"),
  );
  const drepActivity = nonNegativeProviderInteger(
    "drepActivity",
    requireField(raw, ["drep_activity", "drepActivity"], "drep_activity"),
  );
  const drepDeposit = nonNegativeProviderInteger(
    "drep_deposit",
    requireField(raw, ["drep_deposit", "drepDeposit"], "drep_deposit"),
  );
  const govActionDeposit = nonNegativeProviderInteger(
    "gov_action_deposit",
    requireField(raw, ["gov_action_deposit", "govActionDeposit"], "gov_action_deposit"),
  );
  const costModelsRaw = convertCostModelsRaw(
    requireField(raw, ["cost_models_raw", "costModelsRaw", "cost_models", "costModels"], "cost_models_raw"),
  );

  const canonical: Record<string, unknown> = {
    min_fee_a: canonicalUInt(minFeeA),
    min_fee_b: canonicalUInt(minFeeB),
    maxBlockBodySize: canonicalUInt(maxBlockSize),
    maxTxSize: canonicalUInt(maxTxSize),
    maxBlockHeaderSize: canonicalUInt(maxBlockHeaderSize),
    key_deposit: canonicalUInt(keyDeposit),
    pool_deposit: canonicalUInt(poolDeposit),
    poolRetireMaxEpoch: canonicalUInt(eMax),
    stakePoolTargetNum: canonicalUInt(nOpt),
    poolPledgeInfluence: rationalsText.a0,
    monetaryExpansion: rationalsText.rho,
    treasuryCut: rationalsText.tau,
    protocolVersion: { major: canonicalUInt(majorVersion), minor: canonicalUInt(minorVersion) },
    min_pool_cost: canonicalUInt(minPoolCost),
    coins_per_utxo_size: canonicalUInt(coinsPerUtxoSize),
    costModels: costModelsRaw,
    price_mem: rationalsText.priceMem,
    price_step: rationalsText.priceSteps,
    max_tx_ex_mem: canonicalUInt(maxTxExMem),
    max_tx_ex_steps: canonicalUInt(maxTxExSteps),
    max_block_ex_mem: canonicalUInt(maxBlockExMem),
    max_block_ex_steps: canonicalUInt(maxBlockExSteps),
    maxValueSize: canonicalUInt(maxValSize),
    collateralPercentage: canonicalUInt(collateralPercent),
    max_collateral_inputs: canonicalUInt(maxCollateralInputs),
    poolVotingThresholds: {
      motionNoConfidence: rationalsText.pvtMotionNoConfidence,
      committeeNormal: rationalsText.pvtCommitteeNormal,
      committeeNoConfidence: rationalsText.pvtCommitteeNoConfidence,
      hardForkInitiation: rationalsText.pvtHardForkInitiation,
      ppSecurityGroup: rationalsText.pvtSecurityGroup,
    },
    drepVotingThresholds: {
      motionNoConfidence: rationalsText.dvtMotionNoConfidence,
      committeeNormal: rationalsText.dvtCommitteeNormal,
      committeeNoConfidence: rationalsText.dvtCommitteeNoConfidence,
      updateToConstitution: rationalsText.dvtUpdateToConstitution,
      hardForkInitiation: rationalsText.dvtHardForkInitiation,
      ppNetworkGroup: rationalsText.dvtPPNetworkGroup,
      ppEconomicGroup: rationalsText.dvtPPEconomicGroup,
      ppTechnicalGroup: rationalsText.dvtPPTechnicalGroup,
      ppGovGroup: rationalsText.dvtPPGovGroup,
      treasuryWithdrawal: rationalsText.dvtTreasuryWithdrawal,
    },
    committeeMinSize: canonicalUInt(committeeMinSize),
    committeeMaxTermLength: canonicalUInt(committeeMaxTermLength),
    gov_action_lifetime: canonicalUInt(govActionLifetime),
    gov_action_deposit: canonicalUInt(govActionDeposit),
    drep_deposit: canonicalUInt(drepDeposit),
    drep_activity: canonicalUInt(drepActivity),
    min_fee_ref_script_cost_per_byte: rationalsText.minFeeRefScriptCostPerByte,
  };

  try {
    return mapProtocolParametersJson(canonical);
  } catch (error) {
    if (error instanceof LedgerParamsError) {
      throw new APIBlockfrostError("DecodeError", { detail: error.message });
    }
    throw error;
  }
}

// ---------------------------------------------------------------------------
// Era history (queryEraHistory / Blockfrost.NetworkEras)
// ---------------------------------------------------------------------------

export interface BlockfrostEraBound {
  readonly epoch: bigint;
  readonly slot: bigint;
  /** Bound time relative to system start, seconds (Haskell `RelativeTime`). */
  readonly timeSeconds: number;
}

export interface BlockfrostEraParameters {
  readonly epochLength: bigint;
  readonly slotLengthSeconds: number;
  readonly safeZone: bigint;
}

export interface BlockfrostEraSummary {
  readonly start: BlockfrostEraBound;
  readonly end: BlockfrostEraBound;
  readonly params: BlockfrostEraParameters;
}

export interface BlockfrostEraHistory {
  readonly summaries: readonly BlockfrostEraSummary[];
}

function parseEraBound(raw: unknown, label: string): BlockfrostEraBound {
  if (!isRecord(raw)) {
    throw providerFailureError(`${label}: expected an object`);
  }
  const epoch = nonNegativeProviderInteger("era epoch", requireField(raw, ["epoch"], `${label}.epoch`));
  const slot = nonNegativeProviderInteger("era slot", requireField(raw, ["slot"], `${label}.slot`));
  const timeRaw = requireField(raw, ["time"], `${label}.time`);
  const timeText = rationalText(timeRaw, "era time");
  const time = Number(timeText);
  if (!Number.isFinite(time) || time < 0) {
    throw providerFailureError("era time must be non-negative");
  }
  return { epoch, slot, timeSeconds: time };
}

function parseEraParameters(raw: unknown): BlockfrostEraParameters {
  if (!isRecord(raw)) {
    throw providerFailureError("era parameters: expected an object");
  }
  const epochLength = nonNegativeProviderInteger(
    "era epoch length",
    requireField(raw, ["epoch_length", "epochLength", "epoch_size", "epochSize"], "epoch_length"),
  );
  const slotLengthRaw = rationalText(
    requireField(raw, ["slot_length", "slotLength"], "slot_length"),
    "era slot length",
  );
  const slotLengthSeconds = Number(slotLengthRaw);
  if (epochLength === 0n || !Number.isFinite(slotLengthSeconds) || slotLengthSeconds <= 0) {
    throw providerFailureError("era epoch and slot lengths must be positive");
  }
  const safeZone = nonNegativeProviderInteger(
    "era safe zone",
    requireField(raw, ["safe_zone", "safeZone"], "safe_zone"),
  );
  return { epochLength, slotLengthSeconds, safeZone };
}

/**
 * Parse `GET /network/eras`: filter out eras with a zero boundary time
 * (`isEmptyEra`: keep only start/end time != 0), validate bounds, and throw
 * `FailedEraHistory` when nothing remains. Empty all -> client error.
 */
export function parseNetworkEras(raw: unknown): BlockfrostEraHistory {
  if (!Array.isArray(raw)) {
    throw providerFailureError("network eras: expected an array");
  }
  const summaries: BlockfrostEraSummary[] = [];
  for (const entry of raw) {
    if (!isRecord(entry)) throw providerFailureError("network era: expected an object");
    const startRaw = requireField(entry, ["era_start", "eraStart", "start"], "era_start");
    const endRaw = requireField(entry, ["era_end", "eraEnd", "end"], "era_end");
    // `isEmptyEra` keeps only eras whose start and end boundary times are non-zero.
    // Upstream applies the filter first, so empty eras (often with missing or
    // zero parameters) are skipped before any validation.
    const startTmp = isRecord(startRaw) ? fieldOf(startRaw, ["time"]) : null;
    const endTmp = isRecord(endRaw) ? fieldOf(endRaw, ["time"]) : null;
    if (startTmp === null || endTmp === null) {
      throw providerFailureError("era bound missing time");
    }
    const startTime = Number(rationalText(startTmp.value, "era time"));
    const endTime = Number(rationalText(endTmp.value, "era time"));
    if (!Number.isFinite(startTime) || !Number.isFinite(endTime)) {
      throw providerFailureError("era time must be non-negative");
    }
    if (startTime === 0 || endTime === 0) {
      // isEmptyEra filters in Haskell: `boundStart /= 0 && boundEnd /= 0` is the
      // keep predicate; names are inverted upstream. Keep when both non-zero.
      continue;
    }
    const paramsRaw = requireField(entry, ["parameters", "params"], "parameters");
    const start = parseEraBound(startRaw, "era_start");
    const end = parseEraBound(endRaw, "era_end");
    const params = parseEraParameters(paramsRaw);
    if (end.slot < start.slot || end.timeSeconds < start.timeSeconds || end.epoch < start.epoch) {
      throw providerFailureError("era bounds are reversed");
    }
    summaries.push({ start, end, params });
  }
  if (summaries.length === 0) {
    throw new APIBlockfrostError("BlockfrostClientError", {
      inner: new BlockfrostException("FailedEraHistory", null),
    });
  }
  return { summaries };
}

/** Slot -> POSIX ms through an era history (null outside the horizon). */
export function eraSlotToPosixMs(
  history: BlockfrostEraHistory,
  systemStartPosixMs: bigint,
  slot: bigint,
): bigint | null {
  for (const summary of history.summaries) {
    if (slot < summary.start.slot) continue;
    if (slot >= summary.end.slot) continue;
    const slotLengthMs = Math.trunc(summary.params.slotLengthSeconds * 1000);
    if (slotLengthMs <= 0) continue;
    const startMs = Math.trunc(summary.start.timeSeconds * 1000);
    const deltaMs = Number(slot - summary.start.slot) * slotLengthMs;
    return systemStartPosixMs + BigInt(startMs) + BigInt(deltaMs);
  }
  return null;
}

/** POSIX ms -> slot through an era history (null outside the horizon). */
export function eraPosixMsToSlot(
  history: BlockfrostEraHistory,
  systemStartPosixMs: bigint,
  posixMs: bigint,
): bigint | null {
  const relativeMs = posixMs - systemStartPosixMs;
  if (relativeMs < 0n) return null;
  for (const summary of history.summaries) {
    const slotLengthMs = Math.trunc(summary.params.slotLengthSeconds * 1000);
    if (slotLengthMs <= 0) continue;
    const startMs = BigInt(Math.trunc(summary.start.timeSeconds * 1000));
    const endMs = BigInt(Math.trunc(summary.end.timeSeconds * 1000));
    if (relativeMs < startMs) continue;
    if (relativeMs >= endMs) continue;
    return summary.start.slot + (relativeMs - startMs) / BigInt(slotLengthMs);
  }
  return null;
}

// ---------------------------------------------------------------------------
// Blocks / tip
// ---------------------------------------------------------------------------

export interface BlockfrostBlock {
  readonly hash: string;
  readonly height: bigint | null;
  readonly slot: bigint | null;
  readonly confirmations: number;
  readonly txCount: number;
}

export function parseBlockfrostBlock(raw: unknown): BlockfrostBlock {
  if (!isRecord(raw)) throw providerFailureError("block: expected an object");
  const hashRaw = requireField(raw, ["hash", "block_hash", "blockHash"], "hash");
  if (typeof hashRaw !== "string" || !/^[0-9a-fA-F]{64}$/.test(hashRaw)) {
    throw providerFailureError(`block hash is not 32-byte hex: ${describeValue(hashRaw)}`);
  }
  const heightRaw = fieldOf(raw, ["height", "block_height", "blockHeight"]);
  const slotRaw = fieldOf(raw, ["slot", "block_slot", "blockSlot"]);
  const confirmationsRaw = fieldOf(raw, ["confirmations", "block_confirmations", "blockConfirmations"]);
  const txCountRaw = fieldOf(raw, ["tx_count", "txCount", "block_tx_count", "blockTxCount"]);
  const height = heightRaw === null || heightRaw.value === null ? null : nonNegativeProviderInteger("block height", heightRaw.value);
  const slot = slotRaw === null || slotRaw.value === null ? null : nonNegativeProviderInteger("block slot", slotRaw.value);
  const confirmations =
    confirmationsRaw === null || confirmationsRaw.value === null
      ? 0
      : Number(nonNegativeProviderInteger("block confirmations", confirmationsRaw.value));
  const txCount =
    txCountRaw === null || txCountRaw.value === null ? 0 : Number(nonNegativeProviderInteger("block tx count", txCountRaw.value));
  return { hash: hashRaw.toLowerCase(), height, slot, confirmations, txCount };
}

/** `toChainPoint` from a Blockfrost block: slot (0 when absent) + header hash. */
export function chainPointOfBlock(block: BlockfrostBlock): ChainPoint {
  const slot: ChainSlot = block.slot === null ? 0n : block.slot;
  return { kind: "ChainPoint", slot, hash: hexToBytes(block.hash, "block hash") };
}

/** `queryTip`: latest block -> ChainPoint (genesis when slot/height absent). */
export function tipFromLatestBlock(block: BlockfrostBlock): ChainPoint {
  if (block.slot === null || block.height === null) return { kind: "ChainPointAtGenesis" };
  const slot = boundedProviderInteger("tip slot", block.slot, 0n, 18446744073709551615n);
  boundedProviderInteger("tip block number", block.height, 0n, 18446744073709551615n);
  return { kind: "ChainPoint", slot, hash: hexToBytes(block.hash, "tip block hash") };
}

// ---------------------------------------------------------------------------
// UTxO JSON -> ledger UTxO conversion (toCardanoUTxO / toCardanoValue)
// ---------------------------------------------------------------------------

const MAX_UINT64 = 18446744073709551615n;

export interface BlockfrostTxIn {
  readonly txId: string;
  readonly index: number;
}

/** Normalize a TxIn from hex string / bytes + index. */
export function blockfrostTxInOf(
  txId: string | Uint8Array,
  index: number | bigint,
): BlockfrostTxIn {
  const hex = typeof txId === "string" ? txId.toLowerCase() : bytesToHex(txId);
  if (!/^[0-9a-f]{64}$/.test(hex)) {
    throw providerFailureError(`invalid tx id "${hex}"`);
  }
  const idx = boundedProviderInteger("output index", index, 0n, 65535n);
  return { txId: hex, index: Number(idx) };
}

interface AmountParts {
  readonly unit: string;
  readonly quantity: bigint;
}

function parseAmounts(amountRaw: unknown): AmountParts[] {
  if (!Array.isArray(amountRaw)) {
    throw new APIBlockfrostError("DecodeError", { detail: "amount: expected an array" });
  }
  const parts: AmountParts[] = [];
  for (const entry of amountRaw) {
    if (!isRecord(entry)) {
      throw providerFailureError("amount entry: expected an object");
    }
    const unitRaw = requireField(entry, ["unit"], "unit");
    if (typeof unitRaw !== "string" || unitRaw.length === 0) {
      throw providerFailureError(`amount unit is invalid: ${describeValue(unitRaw)}`);
    }
    const quantityRaw = requireField(entry, ["quantity"], "quantity");
    const quantity = boundedProviderInteger("quantity", quantityRaw, 0n, MAX_UINT64);
    parts.push({ unit: unitRaw, quantity });
  }
  return parts;
}

function valueFromAmounts(parts: readonly AmountParts[]): Value {
  let value = Value.zero;
  for (const part of parts) {
    if (part.unit === "lovelace") {
      value = Value.add(value, Value.lovelaces(part.quantity));
      continue;
    }
    if (!/^[0-9a-fA-F]+$/.test(part.unit) || part.unit.length < 56) {
      throw providerFailureError(`asset unit is not policy+name hex: ${part.unit}`);
    }
    const policyHex = part.unit.slice(0, 56).toLowerCase();
    const nameHex = part.unit.slice(56).toLowerCase();
    if (nameHex.length % 2 !== 0 || nameHex.length > 64) {
      throw providerFailureError(`asset name hex is invalid: ${part.unit}`);
    }
    const nameBytes = nameHex.length === 0 ? new Uint8Array() : hexToBytes(nameHex, "asset name");
    value = Value.add(value, Value.singleAsset(policyHex, nameBytes, part.quantity));
  }
  return value;
}

function clientException(exception: BlockfrostException): APIBlockfrostError {
  return new APIBlockfrostError("BlockfrostClientError", { inner: exception });
}

function datumOfOutput(
  datumHashRaw: unknown,
  inlineDatumRaw: unknown,
): Hash32 | ReturnType<typeof dataFromCbor> | undefined {
  // Inline datum takes precedence over the datum hash (Haskell toCardanoTxOut).
  if (inlineDatumRaw !== undefined && inlineDatumRaw !== null) {
    let cborDatum: string;
    if (typeof inlineDatumRaw === "string") {
      cborDatum = inlineDatumRaw;
    } else if (isRecord(inlineDatumRaw)) {
      const inner = fieldOf(inlineDatumRaw, ["cbor", "datum", "inline_datum"]);
      if (inner === null || typeof inner.value !== "string") {
        throw providerFailureError("inline datum object has no cbor text");
      }
      cborDatum = inner.value;
    } else {
      throw providerFailureError(`inline datum is invalid: ${describeValue(inlineDatumRaw)}`);
    }
    if (cborDatum.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(cborDatum)) {
      throw clientException(
        new BlockfrostException("DeserialiseError", `Failed to decode inline datum ${cborDatum}: not hex`),
      );
    }
    try {
      return dataFromCbor(new Uint8Array(hexToBytes(cborDatum, "inline datum")));
    } catch (error) {
      throw clientException(
        new BlockfrostException(
          "DeserialiseError",
          `Failed to deserialise inline datum ${cborDatum}: ${error instanceof Error ? error.message : String(error)}`,
        ),
      );
    }
  }
  if (datumHashRaw !== undefined && datumHashRaw !== null) {
    if (typeof datumHashRaw !== "string" || !/^[0-9a-fA-F]{64}$/.test(datumHashRaw)) {
      throw providerFailureError(`datum hash is invalid: ${describeValue(datumHashRaw)}`);
    }
    return new Hash32(hexToBytes(datumHashRaw.toLowerCase(), "datum hash"));
  }
  return undefined;
}

interface ParsedScript {
  readonly script: Script;
  readonly hash: string;
}

function networkFromId(
  networkId: { readonly type: "Mainnet" } | { readonly type: "Testnet"; readonly magic: number },
): "mainnet" | "testnet" {
  return networkId.type === "Mainnet" ? "mainnet" : "testnet";
}

function addressFromScriptHash(
  networkId: { readonly type: "Mainnet" } | { readonly type: "Testnet"; readonly magic: number },
  scriptHashHex: string,
): Address {
  const creds = Credential.script(hexToBytes(scriptHashHex, "script hash"));
  return networkId.type === "Mainnet"
    ? Address.mainnet(creds)
    : Address.testnet(creds);
}

/**
 * Convert one Blockfrost output record (address UTxO or tx UTxO) into a ledger
 * `UTxO`. Mirrors `toCardanoUTxO`:
 *  - value: lovelace + `policy/name` units (Word64 quantities);
 *  - datum: inline CBOR datum first, else datum hash (`TxOutDatumInline` vs
 *    `TxOutDatumHash`); malformed datum -> `DeserialiseError`;
 *  - reference script: when a script is present (`queryScript`) the output is
 *    rebuilt at the script's payment-credential address (upstream's
 *    `scriptAddr`) with the script as `refScript`; absent script stays normal.
 */
async function utxoFromBlockfrostOutput(
  entry: JsonRecord,
  networkId: { readonly type: "Mainnet" } | { readonly type: "Testnet"; readonly magic: number },
  txHashHex: string,
  defaultIndex: number | null,
  queryScript: (scriptHashHex: string) => Promise<ParsedScript | null>,
  addressOverride?: string,
): Promise<UTxO> {
  const outputIndexRaw =
    fieldOf(entry, ["output_index", "outputIndex", "index"])?.value ?? defaultIndex;
  if (outputIndexRaw === null || outputIndexRaw === undefined) {
    throw providerFailureError("output_index missing");
  }
  const outputIndex = boundedProviderInteger("output index", outputIndexRaw, 0n, 65535n);
  const addressRaw =
    fieldOf(entry, ["address"])?.value ?? addressOverride;
  if (typeof addressRaw !== "string" || addressRaw.length === 0) {
    throw new BlockfrostException("FailedToDecodeAddress", "missing address");
  }
  const addressStr = addressRaw;
  const amountRaw = requireField(entry, ["amount"], "amount");
  const value = valueFromAmounts(parseAmounts(amountRaw));
  const datumHashRaw = fieldOf(entry, ["data_hash", "dataHash", "datum_hash", "datumHash"])?.value;
  const inlineDatumRaw = fieldOf(entry, ["inline_datum", "inlineDatum"])?.value;
  const datum = datumOfOutput(datumHashRaw, inlineDatumRaw);
  const referenceScriptHashRaw = fieldOf(entry, [
    "reference_script_hash",
    "referenceScriptHash",
  ])?.value;

  let txOut: TxOut;
  if (typeof referenceScriptHashRaw === "string" && referenceScriptHashRaw.length > 0) {
    // Query the script lazily through the resolver; a missing script stays a
    // normal address output (`Just script -> ...; Nothing -> ...`).
    const script = await queryScript(referenceScriptHashRaw.toLowerCase());
    if (script !== null) {
      const scriptAddr = addressFromScriptHash(networkId, script.hash);
      txOut = new TxOut({
        address: scriptAddr,
        value,
        ...(datum === undefined ? {} : { datum }),
        refScript: script.script,
      });
    } else {
      let address: Address;
      try {
        address = Address.fromString(addressStr);
      } catch {
        throw clientException(new BlockfrostException("FailedToDecodeAddress", addressStr));
      }
      txOut = new TxOut({
        address,
        value,
        ...(datum === undefined ? {} : { datum }),
      });
    }
  } else {
    let address: Address;
    try {
      address = Address.fromString(addressStr);
    } catch {
      throw clientException(new BlockfrostException("FailedToDecodeAddress", addressStr));
    }
    txOut = new TxOut({
      address,
      value,
      ...(datum === undefined ? {} : { datum }),
    });
  }

  const txIdHex = txHashHex.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(txIdHex)) {
    throw providerFailureError(`invalid tx hash: ${txHashHex}`);
  }
  return new UTxO({
    utxoRef: new TxOutRef({ id: new Hash32(txIdHex), index: Number(outputIndex) }),
    resolved: txOut,
  });
}

// ---------------------------------------------------------------------------
// Script CBOR (queryScript)
// ---------------------------------------------------------------------------

/** Decode a ledger-form Plutus script CBOR payload (`[tag, payload]`). */
export function decodePlutusScriptCbor(cborBytes: Uint8Array): Script {
  try {
    return Script.fromCbor(cborBytes);
  } catch (error) {
    throw providerFailureError(
      `script CBOR cannot be decoded: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

// ---------------------------------------------------------------------------
// Backend (BlockfrostEnv + query/await/submit methods)
// ---------------------------------------------------------------------------

export interface BlockfrostBackendOptions {
  /** fetch implementation (tests inject / default global fetch). */
  readonly fetchImpl?: typeof fetch;
  /** Overrides for the per-request 429 retry policy (`blockfrostRetryPolicy`). */
  readonly blockfrostPolicy?: Partial<RetryPolicy>;
  /** Overrides for `submissionRetryPolicy`. */
  readonly submissionPolicy?: Partial<RetryPolicy>;
  /** Overrides for `awaitPolicy`. */
  readonly awaitRetryPolicy?: Partial<RetryPolicy>;
  /** Delay hook (tests pass an immediate resolver). */
  readonly sleep?: (ms: number) => Promise<void>;
  /** Jitter RNG (default Math.random). */
  readonly random?: () => number;
  /** Called on every HTTP 429 response, including the last exhausted one. */
  readonly onRateLimit?: () => void;
  /** Line logger (default silent here; callers can pass console.log). */
  readonly logger?: (line: string) => void;
  /** Address UTxO page size (default 100). */
  readonly pageSize?: number;
  /** Per-request HTTP timeout in ms (optional). */
  readonly requestTimeoutMs?: number;
}

export interface BlockfrostSubmitAccepted {
  readonly ok: true;
  readonly txHash: string;
}

export interface BlockfrostSubmitFailed {
  readonly ok: false;
  readonly failureReason: string;
}

export type BlockfrostSubmitResult = BlockfrostSubmitAccepted | BlockfrostSubmitFailed;

export interface BlockfrostTxStatusPending {
  readonly status: "pending";
}

export interface BlockfrostTxStatusConfirmed {
  readonly status: "confirmed";
  readonly tx: JsonRecord;
}

export type BlockfrostTxStatus = BlockfrostTxStatusPending | BlockfrostTxStatusConfirmed;

export interface BlockfrostTransactionUtxos {
  readonly outputs: readonly JsonRecord[];
}

interface RawResponse {
  readonly status: number | null;
  readonly bodyText: string;
  readonly error: string | null;
}

interface RequestOptions {
  readonly policy: RetryPolicy;
  readonly method?: string;
  readonly body?: Uint8Array;
  readonly contentType?: string;
  readonly skipJson?: boolean;
  readonly path: string;
}

/**
 * REST client + chain queries over a Blockfrost project. One instance owns the
 * genesis cache (memoized genesis -> network id), the retry runtime and the
 * rate-limit observer, mirroring `BlockfrostEnv` + `runBlockfrostMWithObserver`.
 */
export class BlockfrostBackend {
  readonly project: BlockfrostProject;
  private readonly fetchImpl: typeof fetch;
  private readonly blockfrostPolicy: RetryPolicy;
  private readonly submissionPolicy: RetryPolicy;
  private readonly awaitRetryPolicy: RetryPolicy;
  private readonly sleep: ((ms: number) => Promise<void>) | undefined;
  private readonly random: (() => number) | undefined;
  private readonly onRateLimit: (() => void) | undefined;
  private readonly logger: (line: string) => void;
  private readonly pageSize: number;
  private readonly requestTimeoutMs: number | undefined;
  private genesisCache: BlockfrostGenesis | null = null;
  private genesisPromise: Promise<BlockfrostGenesis> | null = null;

  constructor(project: BlockfrostProject, options: BlockfrostBackendOptions = {}) {
    this.project = project;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.blockfrostPolicy = blockfrostRetryPolicy(options.blockfrostPolicy ?? {});
    this.submissionPolicy = submissionRetryPolicy(options.submissionPolicy ?? {});
    this.awaitRetryPolicy = awaitPolicy(options.awaitRetryPolicy ?? {});
    this.sleep = options.sleep;
    this.random = options.random;
    this.onRateLimit = options.onRateLimit;
    this.logger = options.logger ?? (() => {});
    this.pageSize = options.pageSize ?? DEFAULT_PAGE_SIZE;
    this.requestTimeoutMs = options.requestTimeoutMs;
  }

  /** `newBlockfrostEnv`: project file content + base URL; genesis cached. */
  static async fromProjectFile(
    baseUrl: string,
    path: string,
    options: BlockfrostBackendOptions = {},
  ): Promise<BlockfrostBackend> {
    const project = await projectFromFileWithBaseUrl(baseUrl, path);
    return new BlockfrostBackend(project, options);
  }

  /** `runBlockfrostBackendWithObserver`: build from RunOptions (blockfrost backend). */
  static async fromRunOptions(
    options: RunOptions,
    backendOptions: BlockfrostBackendOptions = {},
  ): Promise<BlockfrostBackend> {
    const backend = blockfrostBackendConfigFromRunOptions(options);
    const project = await projectFromFileWithBaseUrl(backend.baseUrl, backend.projectPath);
    return new BlockfrostBackend(project, backendOptions);
  }

  /** Emit one machine-readable event line (`event=blockfrost_<event> ...`). */
  logFields(event: string, fields: Record<string, string | number | bigint | boolean | null>): void {
    const parts = [`event=blockfrost_${event}`];
    for (const [key, value] of Object.entries(fields)) {
      parts.push(`${key}=${value === null ? "none" : String(value)}`);
    }
    const line = parts.join(" ");
    this.logger(line);
  }

  /** Full API URL for a path (base URL normalized with `/api/v0`). */
  apiUrl(path: string): string {
    const base = blockfrostApiBase(this.project.baseUrl);
    if (base.length === 0) {
      throw new InvalidOptionsError("BlockfrostUrlMissing");
    }
    const suffix = path.startsWith("/") ? path : `/${path}`;
    return `${base}${suffix}`;
  }

  private async fetchOnce(options: RequestOptions): Promise<RawResponse> {
    const url = this.apiUrl(options.path);
    const headers: Record<string, string> = {
      project_id: this.project.apiKey,
      accept: "application/json",
    };
    if (options.contentType !== undefined) headers["content-type"] = options.contentType;
    const init: RequestInit = {
      method: options.method ?? "GET",
      headers,
      ...(options.body === undefined ? {} : { body: options.body as unknown as RequestInit["body"] }),
    };
    if (this.requestTimeoutMs !== undefined) {
      init.signal = AbortSignal.timeout(this.requestTimeoutMs);
    }
    try {
      const response = await this.fetchImpl(url, init);
      const text = await response.text();
      return { status: response.status, bodyText: text, error: null };
    } catch (error) {
      return {
        status: null,
        bodyText: "",
        error: error instanceof Error ? error.message : String(error),
      };
    }
  }

  /**
   * One logical request: HTTP 429 responses are retried under `policy` (the
   * rate-limit policy), counting every 429 through the observer before the
   * final exhausted response is surfaced as `BlockfrostRateLimited`.
   */
  private async request(options: RequestOptions): Promise<unknown> {
    let attempts = 0;
    const action = async (): Promise<RawResponse> => {
      attempts += 1;
      const response = await this.fetchOnce(options);
      if (response.status === 429) {
        this.onRateLimit?.();
        this.logFields("rate_limit", {
          path: options.path,
          method: options.method ?? "GET",
          attempt: attempts,
          ok: false,
        });
      }
      return response;
    };
    const response = await retrying(
      options.policy,
      (result) => result.status === 429,
      action,
      {
        ...(this.sleep === undefined ? {} : { sleep: this.sleep }),
        ...(this.random === undefined ? {} : { random: this.random }),
      },
    );
    if (response.status === null) {
      throw new APIBlockfrostError("BlockfrostError", {
        detail: response.error ?? "network error",
        httpStatus: null,
      });
    }
    if (response.status === 429) {
      throw new APIBlockfrostError("BlockfrostRateLimited", { httpStatus: 429 });
    }
    if (response.status < 200 || response.status >= 300) {
      const detail = `HTTP ${response.status}: ${response.bodyText.trim()}`;
      throw new APIBlockfrostError("BlockfrostError", {
        detail,
        httpStatus: response.status,
      });
    }
    if (options.skipJson) return response.bodyText;
    if (response.bodyText.trim().length === 0) return null;
    try {
      return parseBlockfrostJson(response.bodyText);
    } catch (error) {
      throw new APIBlockfrostError("DecodeError", {
        detail: error instanceof Error ? error.message : String(error),
      });
    }
  }

  /** GET JSON with the default `blockfrostRetryPolicy` 429 handling. */
  private async getJson(path: string, policy = this.blockfrostPolicy): Promise<unknown> {
    return this.request({ path, policy });
  }

  // -- Genesis / network ----------------------------------------------------

  /** `cachedGenesis`: memoize the parsed genesis once per connection. */
  getGenesis(): Promise<BlockfrostGenesis> {
    if (this.genesisCache !== null) return Promise.resolve(this.genesisCache);
    if (this.genesisPromise !== null) return this.genesisPromise;
    const promise = (async () => {
      const raw = await this.getJson("/genesis");
      const genesis = parseBlockfrostGenesis(raw);
      this.genesisCache = genesis;
      this.logFields("genesis_loaded", {
        network_magic: genesis.networkMagic,
        epoch_length: genesis.epochLength,
        slot_length: genesis.slotLengthSeconds,
        system_start: genesis.systemStartPosixSeconds,
        active_slots_coefficient: genesis.activeSlotsCoefficient,
        ok: true,
      });
      return genesis;
    })();
    this.genesisPromise = promise;
    // Upstream memoizes only success: a transient /genesis failure must not poison the cache.
    void promise.catch(() => {
      if (this.genesisPromise === promise) this.genesisPromise = null;
    });
    return promise;
  }

  /** `queryNetworkId = cachedGenesis >>= toCardanoNetworkId . _genesisNetworkMagic`. */
  async queryNetworkId(): Promise<{ readonly type: "Mainnet" } | { readonly type: "Testnet"; readonly magic: number }> {
    const genesis = await this.getGenesis();
    const networkId = toCardanoNetworkId(genesis.networkMagic);
    this.logFields("network_id", {
      kind: networkId.type,
      magic: networkId.type === "Mainnet" ? null : networkId.magic,
      ok: true,
    });
    return networkId;
  }

  /** `querySystemStart`: SystemStart UTCTime of the cached genesis. */
  async querySystemStart(): Promise<UtcTime> {
    const genesis = await this.getGenesis();
    return toCardanoSystemStart(genesis);
  }

  /** `getBlockTime`: average block time seconds from genesis slotLength/coefficient. */
  async getBlockTime(): Promise<number> {
    const genesis = await this.getGenesis();
    const blockTime = blockTimeSeconds(genesis);
    this.logFields("block_time", {
      block_time_ms: Math.trunc(blockTime * 1000),
      retry_delay_ms: blockTimeRetryDelayMs(genesis),
      ok: true,
    });
    return blockTime;
  }

  // -- Tip / blocks -----------------------------------------------------------

  /** `getLatestBlock`: GET /blocks/latest. */
  async getLatestBlock(policy = this.blockfrostPolicy): Promise<BlockfrostBlock> {
    const raw = await this.getJson("/blocks/latest", policy);
    return parseBlockfrostBlock(raw);
  }

  /** `queryTip`: latest block -> ChainPoint (genesis when slot/height null). */
  async queryTip(policy = this.blockfrostPolicy): Promise<ChainPoint> {
    const block = await this.getLatestBlock(policy);
    const point = tipFromLatestBlock(block);
    this.logFields("tip", {
      point_kind: point.kind,
      slot: chainPointSlot(point),
      block_no: block.height === null ? null : block.height,
      hash: block.hash,
      ok: true,
    });
    return point;
  }

  // -- Era history / epoch protocol version ----------------------------------

  /** `queryEraHistory`: GET /network/eras parsed to eras + validation. */
  async queryEraHistory(policy = this.blockfrostPolicy): Promise<BlockfrostEraHistory> {
    const raw = await this.getJson("/network/eras", policy);
    const history = parseNetworkEras(raw);
    this.logFields("era_history", { eras: history.summaries.length, ok: true });
    return history;
  }

  /**
   * `queryEpochProtocolMajor`: GET /epochs/{n}/parameters, checks the returned
   * epoch matches and returns `protocol_major_ver` (block sync decode era).
   */
  async queryEpochProtocolMajor(epoch: number | bigint, policy = this.blockfrostPolicy): Promise<number> {
    const raw = await this.getJson(`/epochs/${String(epoch)}/parameters`, policy);
    if (!isRecord(raw)) {
      throw new APIBlockfrostError("DecodeError", { detail: "epoch parameters: expected an object" });
    }
    const actualEpoch = nonNegativeProviderInteger(
      "epoch",
      requireField(raw, ["epoch"], "epoch"),
    );
    const major = nonNegativeProviderInteger(
      "protocol_major_ver",
      requireField(raw, ["protocol_major_ver", "protocolMajorVer"], "protocol_major_ver"),
    );
    if (actualEpoch !== BigInt(epoch)) {
      throw providerFailureError("Blockfrost returned parameters for a different epoch");
    }
    this.logFields("epoch_protocol", {
      epoch: BigInt(epoch),
      protocol_major: major,
      ok: true,
    });
    return Number(major);
  }

  /** `queryProtocolParameters`: GET /epochs/latest/parameters -> ledger params. */
  async queryProtocolParameters(policy = this.blockfrostPolicy): Promise<ProtocolParameters> {
    const raw = await this.getJson("/epochs/latest/parameters", policy);
    const params = parseBlockfrostProtocolParameters(raw);
    const version = (params as unknown as { protocolVersion?: { major?: number; minor?: number } }).protocolVersion;
    const epochRaw = isRecord(raw) ? (fieldOf(raw, ["epoch"])?.value ?? null) : null;
    this.logFields("protocol_parameters", {
      epoch:
        epochRaw === null || epochRaw === undefined
          ? null
          : typeof epochRaw === "string" || typeof epochRaw === "number" || typeof epochRaw === "bigint"
            ? epochRaw
            : String(epochRaw),
      protocol_major: version?.major ?? null,
      protocol_minor: version?.minor ?? null,
      ok: true,
    });
    return params;
  }

  // -- Tx submission ----------------------------------------------------------

  /** Raw POST /tx/submit; returns the tx hash text; uses the blockfrost policy. */
  async submitTransaction(
    txBytes: Uint8Array,
    policy = this.blockfrostPolicy,
  ): Promise<string> {
    const raw = await this.request({
      path: "/tx/submit",
      method: "POST",
      body: txBytes,
      contentType: "application/cbor",
      policy,
      skipJson: true,
    });
    const text = typeof raw === "string" ? raw.trim() : "";
    let txHash: string;
    try {
      const parsed = typeof raw === "string" ? parseBlockfrostJson(raw) : raw;
      txHash = typeof parsed === "string" ? parsed.toLowerCase() : text.replace(/^"|"$/g, "").toLowerCase();
    } catch {
      txHash = text.replace(/^"|"$/g, "").toLowerCase();
    }
    if (!/^[0-9a-f]{64}$/.test(txHash)) {
      throw new APIBlockfrostError("DecodeError", {
        detail: `tx/submit returned an invalid tx hash: ${JSON.stringify(text)}`,
      });
    }
    this.logFields("submit", {
      tx_hash: txHash,
      bytes: txBytes.length,
      ok: true,
    });
    return txHash;
  }

  /**
   * `submitViaBlockfrost`: submits under `submissionRetryPolicy` (429s bounded
   * by the ~120s cumulative delay), rendering transport and API failures into
   * `Left failureReason` (never throws), matching Hydra's submission channel.
   */
  async submitViaBlockfrost(txBytes: Uint8Array): Promise<BlockfrostSubmitResult> {
    try {
      const txHash = await this.request({
        path: "/tx/submit",
        method: "POST",
        body: txBytes,
        contentType: "application/cbor",
        policy: this.submissionPolicy,
        skipJson: true,
      }).then((raw) => {
        const text = typeof raw === "string" ? raw.trim() : "";
        let txHash = text.replace(/^"|"$/g, "").toLowerCase();
        try {
          const parsed = typeof raw === "string" ? parseBlockfrostJson(raw) : raw;
          if (typeof parsed === "string") txHash = parsed.toLowerCase();
        } catch {
          // keep stripped text
        }
        if (!/^[0-9a-f]{64}$/.test(txHash)) {
          throw new APIBlockfrostError("DecodeError", {
            detail: `tx/submit returned an invalid tx hash: ${JSON.stringify(text)}`,
          });
        }
        return txHash;
      });
      this.logFields("submit", { tx_hash: txHash, bytes: txBytes.length, ok: true });
      return { ok: true, txHash };
    } catch (error) {
      const failureReason =
        error instanceof APIBlockfrostError
          ? showApiBlockfrostError(error)
          : error instanceof BlockfrostProjectFileError
            ? error.message
            : error instanceof Error
              ? error.message
              : String(error);
      this.logFields("submit_failed", {
        bytes: txBytes.length,
        reason: failureReason.replace(/\s+/g, "_"),
        ok: false,
      });
      return { ok: false, failureReason };
    }
  }

  // -- Tx status / confirm ----------------------------------------------------

  /** GET /txs/{hash}: returns the parsed tx record or throws APIBlockfrostError. */
  async getTx(txHash: string, policy = this.blockfrostPolicy): Promise<JsonRecord> {
    const raw = await this.getJson(`/txs/${txHash.toLowerCase()}`, policy);
    if (!isRecord(raw)) {
      throw new APIBlockfrostError("DecodeError", { detail: "tx: expected an object" });
    }
    return raw;
  }

  /**
   * Confirm tx inclusion status: HTTP 200 -> confirmed; 404 -> pending (the
   * Blockfrost indexer lags relay submission). Any other error is thrown.
   */
  async getTxStatus(txHash: string, policy = this.blockfrostPolicy): Promise<BlockfrostTxStatus> {
    try {
      const tx = await this.getTx(txHash, policy);
      this.logFields("tx_status", { tx_hash: txHash.toLowerCase(), status: "confirmed", ok: true });
      return { status: "confirmed", tx };
    } catch (error) {
      if (error instanceof APIBlockfrostError && error.httpStatus === 404) {
        this.logFields("tx_status", { tx_hash: txHash.toLowerCase(), status: "pending", ok: true });
        return { status: "pending" };
      }
      throw error;
    }
  }

  /**
   * `awaitIncluded` (`awaitOrThrow rightToMaybe (TimeoutOnUTxO txid)`): retries
   * GET /txs/{hash} under `awaitPolicy` until a response arrives; a 404 or a
   * failed request yields Nothing and is retried; exhaustion throws
   * `BlockfrostClientError (TimeoutOnUTxO txid)`.
   */
  async awaitIncluded(txHash: string): Promise<JsonRecord> {
    interface Attempt {
      readonly ok: boolean;
      readonly tx?: JsonRecord;
      readonly status?: number | null;
      readonly error?: APIBlockfrostError;
    }
    const action = async (): Promise<Attempt> => {
      try {
        const tx = await this.getTx(txHash, this.blockfrostPolicy);
        return { ok: true, tx };
      } catch (error) {
        if (error instanceof APIBlockfrostError) {
          this.logFields("tx_status", {
            tx_hash: txHash.toLowerCase(),
            status: error.httpStatus === 404 ? "pending" : "error",
            http_status: error.httpStatus,
            ok: false,
          });
          return { ok: false, status: error.httpStatus, error };
        }
        throw error;
      }
    };
    const result = await retrying(
      this.awaitRetryPolicy,
      (attempt) => !attempt.ok,
      action,
      {
        ...(this.sleep === undefined ? {} : { sleep: this.sleep }),
        ...(this.random === undefined ? {} : { random: this.random }),
      },
    );
    if (!result.ok || result.tx === undefined) {
      throw new APIBlockfrostError("BlockfrostClientError", {
        inner: new BlockfrostException("TimeoutOnUTxO", txHash.toLowerCase()),
      });
    }
    this.logFields("tx_status", { tx_hash: txHash.toLowerCase(), status: "confirmed", ok: true });
    return result.tx;
  }

  /** GET /txs/{hash}/utxos -> `{ outputs }` (tryError-style awaits by callers). */
  async getTxUtxos(txHash: string, policy = this.blockfrostPolicy): Promise<BlockfrostTransactionUtxos> {
    const raw = await this.getJson(`/txs/${txHash.toLowerCase()}/utxos`, policy);
    if (!isRecord(raw)) {
      throw new APIBlockfrostError("DecodeError", { detail: "tx utxos: expected an object" });
    }
    const outputsRaw = requireField(raw, ["outputs"], "outputs");
    if (!Array.isArray(outputsRaw)) {
      throw new APIBlockfrostError("DecodeError", { detail: "tx utxos: outputs must be an array" });
    }
    return { outputs: outputsRaw.filter(isRecord) };
  }

  /**
   * `awaitOrThrow rightToMaybe err`: retry `action` under `awaitPolicy` until
   * `project` yields a value; exhaustion throws the supplied client exception.
   */
  private async awaitOrThrow<T>(
    project: (value: unknown) => T | null,
    exception: BlockfrostException,
    action: () => Promise<unknown>,
  ): Promise<T> {
    interface Attempt {
      readonly ok: boolean;
      readonly value?: unknown;
    }
    const attempt = async (): Promise<Attempt> => {
      try {
        const value = await action();
        return { ok: true, value };
      } catch {
        // Blockfrost.tryError catches the Blockfrost error -> Left (all errors here).
        return { ok: false };
      }
    };
    const result = await retrying(
      this.awaitRetryPolicy,
      (res) => !res.ok || project(res.value) === null,
      attempt,
      {
        ...(this.sleep === undefined ? {} : { sleep: this.sleep }),
        ...(this.random === undefined ? {} : { random: this.random }),
      },
    );
    if (!result.ok) {
      throw new APIBlockfrostError("BlockfrostClientError", { inner: exception });
    }
    const value = project(result.value);
    if (value === null) {
      throw new APIBlockfrostError("BlockfrostClientError", { inner: exception });
    }
    return value;
  }

  /** Query scripts by hash -> `Maybe PlutusScript` (GET /scripts/{hash}/cbor). */
  async queryScript(scriptHashHex: string): Promise<ParsedScript | null> {
    const raw = await this.getJson(`/scripts/${scriptHashHex.toLowerCase()}/cbor`);
    if (!isRecord(raw)) {
      throw new APIBlockfrostError("DecodeError", { detail: "script cbor: expected an object" });
    }
    const cborRaw = fieldOf(raw, ["cbor"])?.value ?? null;
    if (cborRaw === null) return null;
    if (typeof cborRaw !== "string") {
      throw providerFailureError("script cbor must be a text field");
    }
    let bytes: Uint8Array;
    try {
      bytes = new Uint8Array(hexToBytes(cborRaw.trim(), "script cbor"));
    } catch (error) {
      throw providerFailureError(
        `Failed to decode script CBOR ${cborRaw}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    const script = decodePlutusScriptCbor(bytes);
    return { script, hash: script.hash.toString() };
  }

  /** Convert one tx-utxos response's outputs to ledger UTxOs (queryUTxOByTxIn). */
  private async txOutputsToUtxos(
    txHashHex: string,
    outputs: readonly JsonRecord[],
    networkId: { readonly type: "Mainnet" } | { readonly type: "Testnet"; readonly magic: number },
  ): Promise<UTxO[]> {
    const utxos: UTxO[] = [];
    for (let i = 0; i < outputs.length; i += 1) {
      const output = outputs[i]!;
      utxos.push(
        await utxoFromBlockfrostOutput(
          output,
          networkId,
          txHashHex,
          i,
          (scriptHash) => this.queryScript(scriptHash),
        ),
      );
    }
    return utxos;
  }

  /**
   * `queryUTxOByTxIn`: for each TxIn, await its tx's outputs (eventual
   * consistency, `FailedUTxOForHash`), then convert every output of that tx to
   * a ledger UTxO (upstream returns the whole tx output set per tx id).
   */
  async queryUTxOByTxIn(txIns: readonly BlockfrostTxIn[]): Promise<UTxO[]> {
    const networkId = await this.queryNetworkId();
    const utxos: UTxO[] = [];
    for (const txIn of txIns) {
      const txHash = txIn.txId.toLowerCase();
      const txUtxos = await this.awaitOrThrow(
        (value) => value as BlockfrostTransactionUtxos | null,
        new BlockfrostException("FailedUTxOForHash", txHash),
        async () => {
          const raw = await this.getJson(`/txs/${txHash}/utxos`, this.blockfrostPolicy);
          if (!isRecord(raw)) {
            throw new APIBlockfrostError("DecodeError", { detail: "tx utxos: expected an object" });
          }
          const outputsRaw = requireField(raw, ["outputs"], "outputs");
          if (!Array.isArray(outputsRaw)) {
            throw new APIBlockfrostError("DecodeError", { detail: "tx utxos: outputs must be an array" });
          }
          return { outputs: outputsRaw.filter(isRecord) };
        },
      );
      const converted = await this.txOutputsToUtxos(txHash, txUtxos.outputs, networkId);
      utxos.push(...converted);
      this.logFields("utxo_by_txin", {
        tx_hash: txHash,
        outputs: converted.length,
        ok: true,
      });
    }
    return utxos;
  }

  // -- Address UTxO pages -----------------------------------------------------

  /**
   * One address UTxO page: `GET /addresses/{address}/utxos?page=N&count=M`.
   * Returns `[]` on 404 (upstream `allPages ... catchError BlockfrostNotFound ->
   * pure []`); other errors are thrown.
   */
  async getAddressUtxosPage(
    address: string,
    page: number,
    count: number,
    policy = this.blockfrostPolicy,
  ): Promise<{ readonly rows: JsonRecord[]; readonly notFound: boolean }> {
    try {
      const raw = await this.getJson(
        `/addresses/${encodeURIComponent(address)}/utxos?page=${String(page)}&count=${String(count)}`,
        policy,
      );
      if (!Array.isArray(raw)) {
        throw new APIBlockfrostError("DecodeError", {
          detail: "address utxos: expected an array",
        });
      }
      const rows = raw.filter(isRecord);
      this.logFields("utxo_page", {
        address,
        page,
        count: rows.length,
        ok: true,
      });
      return { rows, notFound: false };
    } catch (error) {
      if (error instanceof APIBlockfrostError && error.httpStatus === 404) {
        this.logFields("utxo_page", {
          address,
          page,
          count: 0,
          ok: true,
          not_found: true,
        });
        return { rows: [], notFound: true };
      }
      throw error;
    }
  }

  /**
   * `allPages`: fetch pages until a page has fewer than `count` rows. A 404 on
   * any page yields the empty list (upstream catch wraps the whole allPages).
   */
  async getAddressUtxosAllPages(
    address: string,
    options: { readonly count?: number; readonly policy?: RetryPolicy } = {},
  ): Promise<JsonRecord[]> {
    const count = options.count ?? this.pageSize;
    const policy = options.policy ?? this.blockfrostPolicy;
    const rows: JsonRecord[] = [];
    for (let page = 1; ; page += 1) {
      const result = await this.getAddressUtxosPage(address, page, count, policy);
      if (result.notFound) return [];
      rows.push(...result.rows);
      if (result.rows.length < count) return rows;
    }
  }

  /**
   * `queryAddressUTxO networkId addr`: paginate the address UTxO endpoint and
   * convert every row to a ledger UTxO (404 -> empty list).
   */
  async queryAddressUTxO(
    networkId: { readonly type: "Mainnet" } | { readonly type: "Testnet"; readonly magic: number },
    address: string,
    options: { readonly count?: number; readonly policy?: RetryPolicy } = {},
  ): Promise<UTxO[]> {
    const rows = await this.getAddressUtxosAllPages(address, options);
    const utxos: UTxO[] = [];
    for (const row of rows) {
      const txHashRaw = fieldOf(row, ["tx_hash", "txHash"]);
      if (txHashRaw === null || typeof txHashRaw.value !== "string") {
        throw providerFailureError("address utxo tx_hash missing");
      }
      utxos.push(
        await utxoFromBlockfrostOutput(
          row,
          networkId,
          txHashRaw.value,
          null,
          (scriptHash) => this.queryScript(scriptHash),
          address,
        ),
      );
    }
    this.logFields("address_utxo", {
      address,
      rows: rows.length,
      utxos: utxos.length,
      ok: true,
    });
    return utxos;
  }

  /** `queryUTxO`: dedupe addresses (Set), union each address UTxO (network from service). */
  async queryUTxO(
    addresses: readonly string[],
    options: { readonly count?: number } = {},
  ): Promise<UTxO[]> {
    const networkId = await this.queryNetworkId();
    const unique = [...new Set(addresses)];
    const out: UTxO[] = [];
    for (const address of unique) {
      out.push(...(await this.queryAddressUTxO(networkId, address, options)));
    }
    return out;
  }

  /**
   * `queryUTxOFor`: derive the Shelley payment address from a verification key
   * (`blake2b_224` key hash) and query its UTxOs (Byron unsupported by design).
   */
  async queryUTxOFor(
    vk: Uint8Array,
    options: { readonly count?: number } = {},
  ): Promise<UTxO[]> {
    const networkId = await this.queryNetworkId();
    const keyHash = new Uint8Array(blake2b_224(vk));
    const creds = Credential.keyHash(keyHash);
    const address = networkId.type === "Mainnet" ? Address.mainnet(creds) : Address.testnet(creds);
    return this.queryAddressUTxO(networkId, address.toString(), options);
  }

  /** `awaitUTxO`: await inclusion (optional wanted-input visibility), return UTxOs paying addresses. */
  async awaitUTxO(
    networkId: { readonly type: "Mainnet" } | { readonly type: "Testnet"; readonly magic: number },
    addresses: readonly string[],
    txHash: string,
    options: {
      readonly wantedInputSet?: readonly BlockfrostTxIn[];
      readonly count?: number;
    } = {},
  ): Promise<UTxO[]> {
    await this.awaitIncluded(txHash);
    const wanted = options.wantedInputSet ?? [];
    const wantedKeys = new Set(wanted.map((ref) => `${ref.txId.toLowerCase()}#${ref.index}`));
    if (wantedKeys.size > 0) {
      // `visible`: address endpoint must reflect the tx's outputs (it lags /txs).
      return this.awaitOrThrow(
        (value) => {
          const utxos = value as UTxO[] | null;
          if (utxos === null) return null;
          const visibleKeys = new Set(utxos.map((entry) => entry.utxoRef.toString().toLowerCase()));
          for (const key of wantedKeys) {
            if (!visibleKeys.has(key)) return null;
          }
          return utxos;
        },
        new BlockfrostException("TimeoutOnUTxO", txHash.toLowerCase()),
        async () => {
          const unique = [...new Set(addresses)];
          const all: UTxO[] = [];
          for (const address of unique) {
            all.push(...(await this.queryAddressUTxO(networkId, address, { count: options.count ?? this.pageSize })));
          }
          return all;
        },
      );
    }
    const unique = [...new Set(addresses)];
    const utxos: UTxO[] = [];
    for (const address of unique) {
      utxos.push(...(await this.queryAddressUTxO(networkId, address, { count: options.count ?? this.pageSize })));
    }
    return utxos;
  }

  /** `awaitTransaction`: await inclusion, then return UTxOs paying addresses. */
  async awaitTransaction(
    txHash: string,
    addresses: readonly string[],
    options: {
      readonly wantedInputSet?: readonly BlockfrostTxIn[];
      readonly count?: number;
    } = {},
  ): Promise<UTxO[]> {
    const networkId = await this.queryNetworkId();
    return this.awaitUTxO(networkId, addresses, txHash, options);
  }

  // -- Stake pools ------------------------------------------------------------

  /** `queryStakePools`: paginate GET /pools and return pool ids (bech32 or hex strings). */
  async queryStakePools(policy = this.blockfrostPolicy): Promise<string[]> {
    const pools: string[] = [];
    const count = this.pageSize;
    for (let page = 1; ; page += 1) {
      const raw = await this.getJson(`/pools?page=${String(page)}&count=${String(count)}`, policy);
      if (!Array.isArray(raw)) {
        throw new APIBlockfrostError("DecodeError", { detail: "pools: expected an array" });
      }
      const rows = raw.filter((entry): entry is string => typeof entry === "string");
      pools.push(...rows);
      if (rows.length < count) break;
    }
    this.logFields("stake_pools", { pools: pools.length, ok: true });
    return pools;
  }
}

// ---------------------------------------------------------------------------
// Options glue (--blockfrost / --blockfrost-url)
// ---------------------------------------------------------------------------

/** Extract the configured Blockfrost backend (throws if not configured). */
export function blockfrostBackendConfigFromRunOptions(
  options: RunOptions,
): { readonly projectPath: string; readonly baseUrl: string } {
  const chainConfig = options.chainConfig;
  if (chainConfig.kind !== "cardano" || chainConfig.chainBackendOptions.kind !== "blockfrost") {
    throw new InvalidOptionsError(
      "BlockfrostUrlMissing",
      "run options are not configured for the Blockfrost backend",
    );
  }
  const backend = chainConfig.chainBackendOptions;
  if (backend.baseUrl.trim().length === 0) {
    // Exactly Hydra.Options.blockfrostUrlMissingMessage.
    throw new InvalidOptionsError("BlockfrostUrlMissing");
  }
  return { projectPath: backend.projectPath, baseUrl: backend.baseUrl };
}

/** Guard mirroring `parseRunConfig` BlockfrostUrlMissing for direct callers. */
export function requireBlockfrostBaseUrl(baseUrl: string): string {
  const trimmed = baseUrl.trim();
  if (trimmed.length === 0) throw new InvalidOptionsError("BlockfrostUrlMissing");
  return trimmed;
}

// ---------------------------------------------------------------------------
// Chain startup prefix (withBlockfrostChain startFromPrefix / first resolvable)
// ---------------------------------------------------------------------------

/**
 * `withBlockfrostChain` prefix: start-chain-from wins only when newer than the
 * persisted head; a genesis head falls back to the tip (it cannot be observed
 * from genesis on Blockfrost). Pure part: `selectBlockfrostPrefix`.
 */
export function selectBlockfrostPrefix(
  persistedPoints: readonly ChainPoint[],
  startChainFrom: ChainPoint | null,
): ChainPoint[] {
  const persisted = persistedPoints.length > 0 ? [...persistedPoints] : [{ kind: "ChainPointAtGenesis" } as ChainPoint];
  const head = persisted[0]!;
  if (startChainFrom !== null && compareChainPoints(startChainFrom, head) > 0) {
    return [startChainFrom];
  }
  return persisted;
}

/** Full startup resolution: genesis head -> query tip; otherwise the prefix. */
export async function resolveBlockfrostStartPrefix(
  backend: BlockfrostBackend,
  persistedPoints: readonly ChainPoint[],
  startChainFrom: ChainPoint | null,
): Promise<ChainPoint[]> {
  const prefix = selectBlockfrostPrefix(persistedPoints, startChainFrom);
  if (prefix[0]!.kind === "ChainPointAtGenesis") {
    const tip = await backend.queryTip();
    backend.logFields("start_prefix", {
      source: "tip",
      point_kind: tip.kind,
      slot: chainPointSlot(tip),
      ok: true,
    });
    return [tip];
  }
  backend.logFields("start_prefix", {
    source: startChainFrom !== null && compareChainPoints(startChainFrom, persistedPoints[0] ?? { kind: "ChainPointAtGenesis" }) > 0
      ? "provided"
      : "persisted",
    point_kind: prefix[0]!.kind,
    slot: chainPointSlot(prefix[0]!),
    ok: true,
  });
  return prefix;
}

// ---------------------------------------------------------------------------
// Smoke CLI (scripts/blockfrost-smoke.sh)
// ---------------------------------------------------------------------------

const DEFAULT_SMOKE_URL = "https://cardano-preprod.blockfrost.io";

interface SmokeCliArgs {
  readonly projectFile: string;
  readonly projectId: string;
  readonly url: string;
  readonly address: string;
  readonly submitCborHex: string;
  readonly timeoutMs: number;
}

class SmokeArgumentError extends Error {
  readonly reason: "unknown_argument" | "missing_argument";
  constructor(reason: "unknown_argument" | "missing_argument", message: string) {
    super(message);
    this.reason = reason;
  }
}

function parseSmokeCli(argv: readonly string[]): SmokeCliArgs {
  let projectFile = process.env.BLOCKFROST_PROJECT_FILE ?? "";
  let projectId = process.env.BLOCKFROST_PROJECT_ID ?? "";
  let url = process.env.BLOCKFROST_URL ?? "";
  let address = process.env.BLOCKFROST_SMOKE_ADDRESS ?? "";
  let submitCborHex = process.env.BLOCKFROST_SMOKE_TX_CBOR ?? "";
  let timeoutMs =
    process.env.BLOCKFROST_TIMEOUT_MS !== undefined ? Number(process.env.BLOCKFROST_TIMEOUT_MS) : 30000;
  const takeValue = (i: number, flag: string): string => {
    if (i + 1 >= argv.length) throw new SmokeArgumentError("missing_argument", `missing value for ${flag}`);
    return argv[i + 1]!;
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--smoke") continue;
    if (arg === "--project-file") {
      projectFile = takeValue(i, arg);
      i += 1;
    } else if (arg === "--project-id") {
      projectId = takeValue(i, arg);
      i += 1;
    } else if (arg === "--url") {
      url = takeValue(i, arg);
      i += 1;
    } else if (arg === "--address") {
      address = takeValue(i, arg);
      i += 1;
    } else if (arg === "--submit-cbor") {
      submitCborHex = takeValue(i, arg);
      i += 1;
    } else if (arg === "--timeout-ms") {
      timeoutMs = Number(takeValue(i, arg));
      i += 1;
    } else {
      throw new SmokeArgumentError("unknown_argument", `unknown argument ${arg}`);
    }
  }
  return {
    projectFile,
    projectId,
    url: url.trim().length === 0 ? DEFAULT_SMOKE_URL : url,
    address,
    submitCborHex,
    timeoutMs: Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : 30000,
  };
}

function smokeLog(event: string, fields: Record<string, string | number | bigint | boolean | null>): void {
  const parts = [`event=${event}`];
  for (const [key, value] of Object.entries(fields)) {
    parts.push(`${key}=${value === null ? "none" : String(value)}`);
  }
  console.log(parts.join(" "));
}

/**
 * Optional live preprod smoke: genesis (network from service), tip,
 * protocol parameters, optional address UTxO count and optional signed tx CBOR
 * submit + inclusion. Without a key env it emits the named skip and exits 0.
 */
export async function runBlockfrostSmoke(args: SmokeCliArgs): Promise<void> {
  let project: BlockfrostProject;
  if (args.projectFile.length > 0) {
    project = await projectFromFileWithBaseUrl(args.url, args.projectFile);
  } else {
    project = projectFromId(args.projectId, args.url);
  }
  smokeLog("blockfrost_smoke_start", {
    url: blockfrostApiBase(project.baseUrl),
    key_bytes: project.apiKey.length,
    timeout_ms: args.timeoutMs,
  });
  const backend = new BlockfrostBackend(project, {
    logger: (line) => console.log(line),
    requestTimeoutMs: args.timeoutMs,
  });
  await backend.getGenesis();
  const networkId = await backend.queryNetworkId();
  const tip = await backend.queryTip();
  const params = await backend.queryProtocolParameters();
  const version = (params as unknown as { protocolVersion?: { major?: number; minor?: number } }).protocolVersion;
  let utxoCount: number | null = null;
  if (args.address.length > 0) {
    const utxos = await backend.queryAddressUTxO(networkId, args.address);
    utxoCount = utxos.length;
  }
  let submittedTxHash: string | null = null;
  if (args.submitCborHex.trim().length > 0) {
    const txBytes = new Uint8Array(hexToBytes(args.submitCborHex.trim(), "smoke tx cbor"));
    const submitted = await backend.submitViaBlockfrost(txBytes);
    if (!submitted.ok) {
      throw new APIBlockfrostError("BlockfrostError", { detail: submitted.failureReason });
    }
    submittedTxHash = submitted.txHash;
    await backend.awaitIncluded(submittedTxHash);
  }
  smokeLog("blockfrost_smoke", {
    url: blockfrostApiBase(project.baseUrl),
    network_kind: networkId.type,
    network_magic: networkId.type === "Mainnet" ? null : networkId.magic,
    slot: chainPointSlot(tip),
    protocol_major: version?.major ?? null,
    protocol_minor: version?.minor ?? null,
    address_utxos: utxoCount,
    tx_hash: submittedTxHash,
    ok: true,
  });
}

if (import.meta.main) {
  const argv = process.argv.slice(2);
  let args: SmokeCliArgs;
  try {
    args = parseSmokeCli(argv);
  } catch (error) {
    const reason = error instanceof SmokeArgumentError ? error.reason : "bad_arguments";
    smokeLog("blockfrost_smoke", { skip: false, ok: false, reason });
    process.exit(2);
  }
  const hasFile = args.projectFile.trim().length > 0;
  const hasId = args.projectId.trim().length > 0;
  if (!hasFile && !hasId) {
    smokeLog("blockfrost_smoke", { skip: true, ok: true, reason: "no_blockfrost_key" });
    process.exit(0);
  }
  void runBlockfrostSmoke(args).then(
    () => process.exit(0),
    (error) => {
      const reason = error instanceof Error ? error.message.replace(/\s+/g, "_").slice(0, 160) : String(error);
      smokeLog("blockfrost_smoke", { skip: false, ok: false, reason });
      process.exit(1);
    },
  );
}
