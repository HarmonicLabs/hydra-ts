/**
 * Slice 28 — hydra-node 2.5.0 CLI options / config model + validation.
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0), read from the pinned local checkout at
 * `scratch/hydra-src` because the slice research URLs again carried a trailing
 * backtick and fetched HTTP 404:
 *   - hydra-node/src/Hydra/Options.hs (RunOptions, ChainConfig, Direct/Blockfrost
 *     backend options, OfflineChainConfig, LedgerConfig, RunOptionsOverrides,
 *     applyRunOptionsOverrides, 39 flags, defaults)
 *   - hydra-node/src/Hydra/Node/RunConfig.hs (parseRunConfig / InvalidOptions)
 *   - hydra-node/src/Hydra/Node/Run.hs (displayException messages)
 *   - hydra-node/src/Hydra/Node/ActivationDelay.hs, UnsyncedPeriod.hs,
 *     ApiTransactionTimeout.hs
 *   - hydra-node/src/Hydra/Network/Types.hs (Host, PortNumber 0..65535, NodeId)
 *   - hydra-node/src/Hydra/NetworkVersions.hs (publishedScriptsNetworks)
 *   - hydra-node/src/Hydra/Node/Util.hs (Cardano key envelopes, normal + extended)
 *   - hydra-tx/src/Hydra/Tx/{ContestationPeriod,DepositPeriod,HeadId}.hs
 *   - hydra-node/src/Hydra/Node.hs initEnvironment (key set distinctness check)
 *
 * CLI flag names/semantics/defaults match hydra-node 2.5.0; the full mapping
 * is in docs/flags.md. YAML loading/merging lives in configYaml.ts and the
 * entry point in cli.ts.
 */
import { blake2b_224, deriveEd25519PublicKey_sync, extendedToPublic } from "@harmoniclabs/crypto";
import type { ProtocolParameters } from "@harmoniclabs/cardano-ledger-ts";
import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import { join } from "node:path";
import {
  bytesToHex,
  deriveParty,
  hexToBytes,
  readHydraSigningKeyFile,
  readHydraVerificationKeyFile,
  type HydraSigningKey,
  type HydraVerificationKey,
  type Party,
} from "../crypto/hydraKeys";
import {
  loadHydraLedgerEnvFile,
  loadHydraProtocolParametersFile,
  type HydraLedgerEnv,
} from "../ledger/params";
import { OnChainId } from "../tx/params";

// ---------------------------------------------------------------------------
// Limits / constants (Hydra.Chain.Types, Hydra.Options)
// ---------------------------------------------------------------------------

/** `Hydra.Chain.Types.maximumNumberOfParties = 29`. */
export const MAXIMUM_NUMBER_OF_PARTIES = 29;

/** `Hydra.Options.defaultContestationPeriod = 43200` (12 hours, seconds). */
export const DEFAULT_CONTESTATION_PERIOD = 43200;
/** `Hydra.Options.defaultDepositPeriod = DepositPeriod 3600` (seconds). */
export const DEFAULT_DEPOSIT_PERIOD = 3600;
/** `Hydra.Options.defaultDepositActivation = ActivationDelay.seconds 3600`. */
export const DEFAULT_DEPOSIT_ACTIVATION = 3600;
/** `Hydra.Options.defaultApiTransactionTimeout = ApiTransactionTimeout 300`. */
export const DEFAULT_API_TRANSACTION_TIMEOUT = 300;
/** `Hydra.Options.defaultBlockfrostOptions.projectPath`. */
export const DEFAULT_BLOCKFROST_PROJECT_PATH = "blockfrost-project.txt";

/** `Hydra.NetworkVersions.publishedScriptsNetworks` (name -> expected NetworkId). */
export const PUBLISHED_SCRIPTS_NETWORKS = [
  { name: "mainnet", networkId: { type: "Mainnet" } as NetworkId },
  { name: "preprod", networkId: { type: "Testnet", magic: 1 } as NetworkId },
  { name: "preview", networkId: { type: "Testnet", magic: 2 } as NetworkId },
] as const;

/** `Hydra.Options.blockfrostUrlMissingMessage`. */
export const BLOCKFROST_URL_MISSING_MESSAGE =
  "The Blockfrost backend needs a base URL: pass --blockfrost-url, or set " +
  "base-url under chain.backend in the --config file. For Blockfrost itself " +
  "use https://cardano-<network>.blockfrost.io (mainnet, preprod or preview)";

/** `Hydra.Options` missing-blockfrost-url error for `publish-scripts`. */
export const PUBLISH_BLOCKFROST_URL_MISSING_MESSAGE =
  "--blockfrost needs --blockfrost-url. For Blockfrost itself use " +
  "https://cardano-<network>.blockfrost.io (mainnet, preprod or preview)";

// ---------------------------------------------------------------------------
// Named errors
// ---------------------------------------------------------------------------

export type OptionsErrorCode =
  | "missing_value"
  | "unknown_option"
  | "unexpected_argument"
  | "invalid_flag_value"
  | "invalid_host"
  | "invalid_port"
  | "invalid_ip"
  | "invalid_tx_id"
  | "invalid_chain_point"
  | "invalid_head_seed"
  | "invalid_duration"
  | "invalid_contestation_period"
  | "invalid_deposit_period"
  | "invalid_deposit_activation"
  | "invalid_rotate_after"
  | "invalid_blockfrost_url"
  | "invalid_network"
  | "invalid_network_magic"
  | "invalid_network_combination"
  | "invalid_scripts_combination"
  | "override_conflict"
  | "publish_blockfrost_url_missing";

/** Named CLI/parse error. `code` is the machine-readable error name. */
export class OptionsError extends Error {
  readonly code: OptionsErrorCode;
  readonly option: string | null;

  constructor(code: OptionsErrorCode, message: string, option: string | null = null) {
    super(message);
    this.name = "OptionsError";
    this.code = code;
    this.option = option;
  }
}

/** Haskell `InvalidOptions` constructors, used verbatim as named error codes. */
export type InvalidOptionsCode =
  | "MaximumNumberOfPartiesExceeded"
  | "CardanoAndHydraKeysMismatch"
  | "MissingHydraScriptsTxId"
  | "NetworkMismatch"
  | "BlockfrostUrlMissing"
  | "InvalidTLSCredentials"
  | "DuplicatePeerKeys"
  | "InvalidConfiguredPeriod";

export function invalidOptionsMessage(code: InvalidOptionsCode, detail?: string): string {
  switch (code) {
    case "MaximumNumberOfPartiesExceeded":
      return `Maximum number of parties is currently set to: ${MAXIMUM_NUMBER_OF_PARTIES}`;
    case "CardanoAndHydraKeysMismatch":
      return "Number of loaded cardano and hydra keys needs to match";
    case "MissingHydraScriptsTxId":
      return "Missing hydra scripts transaction id. Use --hydra-scripts-tx-id or --network.";
    case "NetworkMismatch":
      return "Published hydra scripts do not match the configured Cardano network id.";
    case "BlockfrostUrlMissing":
      return BLOCKFROST_URL_MISSING_MESSAGE;
    case "InvalidTLSCredentials":
      return "InvalidTLSCredentials: --tls-cert and --tls-key must be provided together";
    case "DuplicatePeerKeys":
      return "DuplicatePeerKeys: verification key files must not contain duplicates";
    case "InvalidConfiguredPeriod":
      return detail ?? "InvalidConfiguredPeriod";
  }
}

/** Haskell `InvalidOptions` (operational validation after config + CLI merge). */
export class InvalidOptionsError extends Error {
  readonly code: InvalidOptionsCode;
  readonly detail: string | undefined;

  constructor(code: InvalidOptionsCode, detail?: string) {
    super(invalidOptionsMessage(code, detail));
    this.name = "InvalidOptionsError";
    this.code = code;
    this.detail = detail;
  }
}

export type KeyLoadErrorCode =
  | "read_failed"
  | "invalid_envelope"
  | "wrong_key_type"
  | "wrong_key_length"
  | "invalid_cbor"
  | "duplicate_signing_peer_keys"
  | "duplicate_participants";

/** Named error for key-file loading/decoding (`Hydra.Node.Util` / `initEnvironment`). */
export class KeyLoadError extends Error {
  readonly code: KeyLoadErrorCode;
  readonly path: string | null;

  constructor(code: KeyLoadErrorCode, message: string, path: string | null = null) {
    super(message);
    this.name = "KeyLoadError";
    this.code = code;
    this.path = path;
  }
}

// ---------------------------------------------------------------------------
// Option model
// ---------------------------------------------------------------------------

export interface Host {
  readonly hostname: string;
  readonly port: number;
}

export function host(hostname: string, port: number): Host {
  return { hostname, port };
}

/** `Hydra.Network.Types.showHost`. */
export function showHost(h: Host): string {
  return `${h.hostname}:${h.port}`;
}

/** `ChainPoint`: `ChainPointAtGenesis` or `ChainPoint slot headerHash`. */
export type ChainPoint =
  | { readonly kind: "genesis" }
  | { readonly kind: "point"; readonly slot: number; readonly headerHash: string };

export const chainPointAtGenesis: ChainPoint = { kind: "genesis" };

export type NetworkId =
  | { readonly type: "Mainnet" }
  | { readonly type: "Testnet"; readonly magic: number };

export type ChainBackendOptions =
  | {
      readonly kind: "direct";
      readonly networkId: NetworkId;
      readonly nodeSocket: string;
    }
  | {
      readonly kind: "blockfrost";
      readonly projectPath: string;
      readonly baseUrl: string;
    };

export interface CardanoChainConfig {
  readonly kind: "cardano";
  readonly hydraScriptsTxId: readonly string[];
  readonly cardanoSigningKey: string;
  readonly cardanoVerificationKeys: readonly string[];
  readonly startChainFrom: ChainPoint | null;
  /** ContestationPeriod Natural seconds (>0). */
  readonly contestationPeriod: number;
  /** DepositPeriod seconds; non-negative whole milliseconds. */
  readonly depositPeriod: number;
  /** ActivationDelay seconds; non-negative, any precision. */
  readonly depositActivation: number;
  /** `Maybe UnsyncedPeriod` seconds; defaults to half the contestation period in RunConfig. */
  readonly unsyncedPeriod: number | null;
  readonly chainBackendOptions: ChainBackendOptions;
}

export interface OfflineChainConfig {
  readonly kind: "offline";
  readonly offlineHeadSeed: string;
  readonly initialUTxOFile: string;
  readonly ledgerGenesisFile: string | null;
}

export type ChainConfig = CardanoChainConfig | OfflineChainConfig;

export interface LedgerConfig {
  readonly cardanoLedgerProtocolParametersFile: string;
}

export type Verbosity =
  | { readonly kind: "Quiet" }
  | { readonly kind: "Verbose"; readonly component: string };

export const QUIET_VERBOSITY: Verbosity = { kind: "Quiet" };
export const DEFAULT_VERBOSITY: Verbosity = { kind: "Verbose", component: "HydraNode" };

export type WhichEtcd = "EmbeddedEtcd" | "SystemEtcd";

export interface RunOptions {
  readonly verbosity: Verbosity;
  readonly nodeId: string;
  readonly listen: Host;
  readonly advertise: Host | null;
  readonly peers: readonly Host[];
  readonly apiHost: string;
  readonly apiPort: number;
  readonly tlsCertPath: string | null;
  readonly tlsKeyPath: string | null;
  readonly monitoringHost: string;
  readonly monitoringPort: number | null;
  readonly hydraSigningKey: string;
  readonly hydraVerificationKeys: readonly string[];
  readonly persistenceDir: string;
  readonly persistenceRotateAfter: number | null;
  readonly chainConfig: ChainConfig;
  readonly ledgerConfig: LedgerConfig;
  readonly whichEtcd: WhichEtcd;
  readonly apiTransactionTimeout: number;
}

export const defaultDirectOptions: Extract<ChainBackendOptions, { kind: "direct" }> = {
  kind: "direct",
  networkId: { type: "Testnet", magic: 42 },
  nodeSocket: "node.socket",
};

export const defaultBlockfrostOptions: Extract<ChainBackendOptions, { kind: "blockfrost" }> = {
  kind: "blockfrost",
  projectPath: DEFAULT_BLOCKFROST_PROJECT_PATH,
  baseUrl: "",
};

export const defaultCardanoChainConfig: CardanoChainConfig = {
  kind: "cardano",
  hydraScriptsTxId: [],
  cardanoSigningKey: "cardano.sk",
  cardanoVerificationKeys: [],
  startChainFrom: null,
  contestationPeriod: DEFAULT_CONTESTATION_PERIOD,
  depositPeriod: DEFAULT_DEPOSIT_PERIOD,
  depositActivation: DEFAULT_DEPOSIT_ACTIVATION,
  unsyncedPeriod: null,
  chainBackendOptions: defaultDirectOptions,
};

export const defaultLedgerConfig: LedgerConfig = {
  cardanoLedgerProtocolParametersFile: "protocol-parameters.json",
};

export const defaultRunOptions: RunOptions = {
  verbosity: DEFAULT_VERBOSITY,
  nodeId: "hydra-node-1",
  listen: host("0.0.0.0", 5001),
  advertise: null,
  peers: [],
  apiHost: "127.0.0.1",
  apiPort: 4001,
  tlsCertPath: null,
  tlsKeyPath: null,
  monitoringHost: "127.0.0.1",
  monitoringPort: null,
  hydraSigningKey: "hydra.sk",
  hydraVerificationKeys: [],
  persistenceDir: "./",
  persistenceRotateAfter: null,
  chainConfig: defaultCardanoChainConfig,
  ledgerConfig: defaultLedgerConfig,
  whichEtcd: "EmbeddedEtcd",
  apiTransactionTimeout: DEFAULT_API_TRANSACTION_TIMEOUT,
};

// ---------------------------------------------------------------------------
// Primitive readers (Hydra.Network.Types, Data.IP, Cardano serialise-as-raw)
// ---------------------------------------------------------------------------

/** `readHost`/`readPort` from Hydra.Network.Types (port range 0..65535). */
export function parseHostString(value: string, option: string | null = null): Host {
  const idx = value.lastIndexOf(":");
  if (idx < 0) {
    throw new OptionsError("invalid_host", `invalid host "${value}": expected HOST:PORT (missing ':')`, option);
  }
  const hostname = value.slice(0, idx);
  const portText = value.slice(idx + 1);
  return { hostname, port: parsePortText(portText, option) };
}

/** `Hydra.Network.Types.parsePort`: integer within 0..65535. */
export function parsePortText(value: string, option: string | null = null): number {
  const trimmed = value.trim();
  if (!/^[+-]?\d+$/.test(trimmed)) {
    throw new OptionsError("invalid_port", `cannot read port: ${value}`, option);
  }
  return checkPortRange(Number(trimmed), value, option);
}

export function checkPortRange(n: number, valueLabel = String(n), option: string | null = null): number {
  if (!Number.isInteger(n) || n < 0 || n > 65535) {
    throw new OptionsError(
      "invalid_port",
      `readPort: ${valueLabel} not within valid port range: (0, 65535)`,
      option,
    );
  }
  return n;
}

/** `Data.IP` textual read (`isIP` rejects malformed IPv4/IPv6). */
export function parseIpString(value: string, option: string | null = null): string {
  if (isIP(value) === 0) {
    throw new OptionsError("invalid_ip", `failed to read as IP: "${value}"`, option);
  }
  return value;
}

/** `deserialiseFromRawBytesHex` for a Cardano TxId (32 bytes = 64 hex chars). */
export function parseTxIdHex(value: string, option: string | null = null): string {
  if (!/^[0-9a-fA-F]{64}$/.test(value)) {
    throw new OptionsError(
      "invalid_tx_id",
      `Invalid TxId "${value}": expected 64 hexadecimal characters (32 bytes)`,
      option,
    );
  }
  return value.toLowerCase();
}

/** `Hydra.Tx.HeadId` HeadSeed: arbitrary hex bytes, even length (demo "0001"). */
export function parseHeadSeedHex(value: string, option: string | null = null): string {
  if (value.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(value)) {
    throw new OptionsError(
      "invalid_head_seed",
      `Invalid offline-head-seed "${value}": expected an even number of hexadecimal characters`,
      option,
    );
  }
  return value.toLowerCase();
}

/** `Hydra.Options.readChainPoint`: "0" or `SLOT.HEADER_HASH` (32-byte hash hex). */
export function parseChainPointString(value: string, option: string | null = null): ChainPoint {
  if (value === "0") return chainPointAtGenesis;
  const parts = value.split(".");
  if (parts.length !== 2) {
    throw new OptionsError(
      "invalid_chain_point",
      `Invalid start-chain-from "${value}". Expected format: SLOT.HEADER_HASH`,
      option,
    );
  }
  const [slotText, hashText] = parts as [string, string];
  if (!/^\d+$/.test(slotText) || !Number.isSafeInteger(Number(slotText))) {
    throw new OptionsError(
      "invalid_chain_point",
      `Invalid slot number in start-chain-from: '${slotText}'`,
      option,
    );
  }
  if (!/^[0-9a-fA-F]{64}$/.test(hashText)) {
    throw new OptionsError(
      "invalid_chain_point",
      `Invalid block hash in start-chain-from: "${hashText}" (expected 64 hex chars)`,
      option,
    );
  }
  return { kind: "point", slot: Number(slotText), headerHash: hashText.toLowerCase() };
}

/** `Hydra.NetworkVersions` NetworkMagic: Word32 (non-negative integer). */
export function parseNetworkMagic(value: string | number, option: string | null = null): number {
  let n: number;
  if (typeof value === "number") {
    n = value;
  } else {
    const trimmed = value.trim();
    if (!/^[+-]?\d+$/.test(trimmed)) {
      throw new OptionsError("invalid_network_magic", `cannot read network magic: ${value}`, option);
    }
    n = Number(trimmed);
  }
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
    throw new OptionsError(
      "invalid_network_magic",
      `invalid network magic ${String(value)}: expected an integer 0..4294967295`,
      option,
    );
  }
  return n;
}

// ---------------------------------------------------------------------------
// Durations (NominalDiffTime seconds, exact picoseconds for whole-ms checks)
// ---------------------------------------------------------------------------

export interface ParsedDuration {
  /** NominalDiffTime seconds (decimal input value as a JS number). */
  readonly seconds: number;
  /** Exact picoseconds (NominalDiffTime resolution). */
  readonly picoseconds: bigint;
  /** Original text without the optional 's' suffix. */
  readonly text: string;
}

function expandScientific(text: string): string {
  if (!/[eE]/.test(text)) return text;
  const m = /^([+-]?)(\d+)(?:\.(\d+))?[eE]([+-]?\d+)$/.exec(text);
  if (m === null) return text;
  const sign = m[1] === "-" ? "-" : "";
  const intPart = m[2] ?? "0";
  const fracPart = m[3] ?? "";
  const exp = Number(m[4] ?? "0");
  if (!Number.isFinite(exp)) return text;
  const digits = intPart + fracPart;
  const pointPos = intPart.length + exp;
  if (pointPos <= 0) {
    return `${sign}0.${"0".repeat(-pointPos)}${digits}`;
  }
  if (pointPos >= digits.length) {
    return `${sign}${digits}${"0".repeat(pointPos - digits.length)}`;
  }
  return `${sign}${digits.slice(0, pointPos)}.${digits.slice(pointPos)}`;
}

/**
 * Parse a Haskell `auto` NominalDiffTime-ish value: plain decimal seconds, with
 * optional `s` suffix (`43200s`, `60.5s`) as documented by hydra-node. Supports
 * negative values here; period validation rejects them per caller.
 */
export function parseDurationValue(value: string, option: string | null = null): ParsedDuration {
  const raw = value.trim();
  const suffixMatch = /^(.+?)(?:sS)?$/.exec(raw);
  let numericText = raw.replace(/[sS]$/, "");
  if (suffixMatch === null || numericText.length === 0) {
    throw new OptionsError("invalid_duration", `cannot read duration: ${value}`, option);
  }
  numericText = expandScientific(numericText);
  const m = /^([+-]?)(\d+)(?:\.(\d+))?$/.exec(numericText);
  if (m === null) {
    throw new OptionsError("invalid_duration", `cannot read duration: ${value}`, option);
  }
  const signText = m[1] === "-" ? "-" : m[1] === "+" ? "" : "";
  const sign = m[1] === "-" ? -1n : 1n;
  const intPart = m[2] ?? "0";
  const fracPart = m[3] ?? "";
  if (fracPart.length > 12 && /[1-9]/.test(fracPart.slice(12))) {
    throw new OptionsError(
      "invalid_duration",
      `cannot read duration: ${value} (more than 12 fractional digits)`,
      option,
    );
  }
  const frac12 = (fracPart + "000000000000").slice(0, 12);
  const picoseconds = sign * (BigInt(intPart) * 1_000_000_000_000n + BigInt(frac12));
  const seconds = Number(`${signText}${intPart}${fracPart.length > 0 ? `.${fracPart}` : ""}`);
  if (!Number.isFinite(seconds)) {
    throw new OptionsError("invalid_duration", `cannot read duration: ${value}`, option);
  }
  return {
    seconds,
    picoseconds,
    text: `${signText}${intPart}${fracPart.length > 0 ? `.${fracPart}` : ""}`,
  };
}

export function parseDurationNumber(value: number, field: string): ParsedDuration {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new Error(`invalid ${field}: expected a number, got ${String(value)}`);
  }
  return parseDurationValue(String(value), field);
}

function ceilSecondsPositive(ps: bigint): number {
  const positive = ps > 0n ? ps : 0n;
  return Number((positive + 999_999_999_999n) / 1_000_000_000_000n);
}

/** `Hydra.Tx.ContestationPeriod.fromNominalDiffTime`: >0 then ceiling seconds. */
export function parseContestationPeriodSeconds(
  value: string,
  option: string | null = null,
): number {
  const d = parseDurationValue(value, option);
  if (d.picoseconds <= 0n) {
    throw new OptionsError(
      "invalid_contestation_period",
      `fromNominalDiffTime: contestation period <= 0: ${d.text}`,
      option,
    );
  }
  const seconds = ceilSecondsPositive(d.picoseconds);
  if (seconds <= 0) {
    throw new OptionsError(
      "invalid_contestation_period",
      `fromNominalDiffTime: contestation period <= 0: ${d.text}`,
      option,
    );
  }
  return seconds;
}

/** `Hydra.Tx.DepositPeriod.fromNominalDiffTime`: >=0 and a whole number of ms. */
export function parseDepositPeriodSeconds(value: string, option: string | null = null): number {
  const d = parseDurationValue(value, option);
  if (d.picoseconds < 0n) {
    throw new OptionsError(
      "invalid_deposit_period",
      `fromNominalDiffTime: deposit period < 0: ${d.text}`,
      option,
    );
  }
  if (d.picoseconds % 1_000_000_000n !== 0n) {
    throw new OptionsError(
      "invalid_deposit_period",
      `fromNominalDiffTime: deposit period is not a whole number of milliseconds: ${d.text}`,
      option,
    );
  }
  return d.seconds;
}

/** `ActivationDelay.fromNominalDiffTime`: non-negative, any precision. */
export function parseDepositActivationSeconds(value: string, option: string | null = null): number {
  const d = parseDurationValue(value, option);
  if (d.picoseconds < 0n) {
    throw new OptionsError(
      "invalid_deposit_activation",
      "deposit-activation must be non-negative",
      option,
    );
  }
  return d.seconds;
}

export function isWholeMillisecondsSeconds(seconds: number): boolean {
  try {
    const d = parseDurationValue(String(seconds), null);
    return d.picoseconds >= 0n && d.picoseconds % 1_000_000_000n === 0n;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Network / published script ids (Hydra.NetworkVersions + networks.json)
// ---------------------------------------------------------------------------

const NETWORKS_JSON_PATH = join(import.meta.dir, "..", "..", "contracts", "networks.json");
let networksCache: Record<string, string> | null = null;

function loadPublishedScriptsNetworks(): Record<string, string> {
  if (networksCache !== null) return networksCache;
  let text: string;
  try {
    text = readFileSync(NETWORKS_JSON_PATH, "utf8");
  } catch (error) {
    throw new OptionsError(
      "invalid_network",
      `cannot read published scripts registry ${NETWORKS_JSON_PATH}: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }
  const parsed = JSON.parse(text) as Record<string, unknown>;
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(parsed)) {
    if (typeof value === "string") {
      out[name] = value;
    } else if (typeof value === "object" && value !== null) {
      // Upstream networks.json is version-keyed per network; take the 2.5.0 entry.
      const record = value as Record<string, unknown>;
      const versioned = record["2.5.0"];
      if (typeof versioned === "string") out[name] = versioned;
    }
  }
  networksCache = out;
  return out;
}

/**
 * `Hydra.NetworkVersions.parseNetworkTxIds` for the embedded 2.5.0 registry.
 * Returns the published script TxIds for mainnet/preprod/preview.
 */
export function parseNetworkTxIds(network: string, option: string | null = null): string[] {
  const registry = loadPublishedScriptsNetworks();
  const entry = registry[network];
  if (entry === undefined) {
    throw new OptionsError("invalid_network", `Unknown network: ${network}`, option);
  }
  const ids = entry.split(",").map((id) => {
    if (!/^[0-9a-fA-F]{64}$/.test(id)) {
      throw new OptionsError(
        "invalid_network",
        `Failed to parse string to TxId: ${id} (network ${network})`,
        option,
      );
    }
    return id.toLowerCase();
  });
  return ids;
}

export function expectedNetworkIdForPublishedNetwork(network: string): NetworkId | null {
  const found = PUBLISHED_SCRIPTS_NETWORKS.find((entry) => entry.name === network);
  return found === undefined ? null : found.networkId;
}

function networkHeadersEqual(a: NetworkId, b: NetworkId): boolean {
  if (a.type === "Mainnet" || b.type === "Mainnet") return a.type === b.type;
  return a.type === "Testnet" && b.type === "Testnet" && a.magic === b.magic;
}

function sameHydraScriptsTxIds(a: readonly string[], b: readonly string[]): boolean {
  const setA = new Set(a.map((x) => x.toLowerCase()));
  const setB = new Set(b.map((x) => x.toLowerCase()));
  if (setA.size !== setB.size) return false;
  for (const x of setA) if (!setB.has(x)) return false;
  return true;
}

function publishedScriptsNetworkMismatch(
  txIds: readonly string[],
  backend: ChainBackendOptions,
): boolean {
  if (backend.kind !== "direct") return false;
  for (const { name, networkId } of PUBLISHED_SCRIPTS_NETWORKS) {
    const published = parseNetworkTxIds(name);
    if (sameHydraScriptsTxIds(txIds, published) && !networkHeadersEqual(backend.networkId, networkId)) {
      return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// Overrides (RunOptionsOverrides, ChainOverrides) + merge (Options.hs)
// ---------------------------------------------------------------------------

export interface ChainOverrides {
  readonly offlineHeadSeed: string | null;
  readonly initialUTxOFile: string | null;
  readonly ledgerGenesisFile: string | null;
  /** Haskell `Maybe [TxId]` (presence independent of empty list). */
  readonly hydraScriptsTxId: readonly string[] | null;
  readonly cardanoSigningKey: string | null;
  readonly cardanoVerificationKeys: readonly string[];
  readonly startChainFrom: ChainPoint | null;
  readonly contestationPeriod: number | null;
  readonly depositPeriod: number | null;
  readonly depositActivation: number | null;
  readonly unsyncedPeriod: number | null;
  readonly networkId: NetworkId | null;
  readonly nodeSocket: string | null;
  readonly blockfrostProjectPath: string | null;
  readonly blockfrostBaseUrl: string | null;
}

export interface RunOptionsOverrides {
  readonly quiet: boolean;
  readonly nodeId: string | null;
  readonly listen: Host | null;
  readonly advertise: Host | null;
  readonly peers: readonly Host[];
  readonly apiHost: string | null;
  readonly apiPort: number | null;
  readonly tlsCertPath: string | null;
  readonly tlsKeyPath: string | null;
  readonly monitoringHost: string | null;
  readonly monitoringPort: number | null;
  readonly hydraSigningKey: string | null;
  readonly hydraVerificationKeys: readonly string[];
  readonly persistenceDir: string | null;
  readonly persistenceRotateAfter: number | null;
  readonly ledgerProtocolParametersFile: string | null;
  readonly useSystemEtcd: boolean;
  readonly apiTransactionTimeout: number | null;
  readonly chain: ChainOverrides;
}

export function emptyChainOverrides(): ChainOverrides {
  return {
    offlineHeadSeed: null,
    initialUTxOFile: null,
    ledgerGenesisFile: null,
    hydraScriptsTxId: null,
    cardanoSigningKey: null,
    cardanoVerificationKeys: [],
    startChainFrom: null,
    contestationPeriod: null,
    depositPeriod: null,
    depositActivation: null,
    unsyncedPeriod: null,
    networkId: null,
    nodeSocket: null,
    blockfrostProjectPath: null,
    blockfrostBaseUrl: null,
  };
}

export function emptyOverrides(): RunOptionsOverrides {
  return {
    quiet: false,
    nodeId: null,
    listen: null,
    advertise: null,
    peers: [],
    apiHost: null,
    apiPort: null,
    tlsCertPath: null,
    tlsKeyPath: null,
    monitoringHost: null,
    monitoringPort: null,
    hydraSigningKey: null,
    hydraVerificationKeys: [],
    persistenceDir: null,
    persistenceRotateAfter: null,
    ledgerProtocolParametersFile: null,
    useSystemEtcd: false,
    apiTransactionTimeout: null,
    chain: emptyChainOverrides(),
  };
}

export interface EitherString<T> {
  readonly ok: true;
  readonly value: T;
}
export interface LeftString {
  readonly ok: false;
  readonly error: string;
}

/** Haskell `applyRunOptionsOverrides :: RunOptions -> RunOptionsOverrides -> Either String RunOptions`. */
export function applyRunOptionsOverrides(
  base: RunOptions,
  patch: RunOptionsOverrides,
): EitherString<RunOptions> | LeftString {
  const chainResult = applyChainOverrides(base.chainConfig, patch.chain);
  if (!chainResult.ok) return chainResult;
  return {
    ok: true,
    value: {
      verbosity: patch.quiet ? QUIET_VERBOSITY : base.verbosity,
      nodeId: patch.nodeId ?? base.nodeId,
      listen: patch.listen ?? base.listen,
      advertise: patch.advertise ?? base.advertise,
      peers: [...base.peers, ...patch.peers],
      apiHost: patch.apiHost ?? base.apiHost,
      apiPort: patch.apiPort ?? base.apiPort,
      tlsCertPath: patch.tlsCertPath ?? base.tlsCertPath,
      tlsKeyPath: patch.tlsKeyPath ?? base.tlsKeyPath,
      monitoringHost: patch.monitoringHost ?? base.monitoringHost,
      monitoringPort: patch.monitoringPort ?? base.monitoringPort,
      hydraSigningKey: patch.hydraSigningKey ?? base.hydraSigningKey,
      hydraVerificationKeys: [...base.hydraVerificationKeys, ...patch.hydraVerificationKeys],
      persistenceDir: patch.persistenceDir ?? base.persistenceDir,
      persistenceRotateAfter: patch.persistenceRotateAfter ?? base.persistenceRotateAfter,
      ledgerConfig:
        patch.ledgerProtocolParametersFile !== null
          ? { cardanoLedgerProtocolParametersFile: patch.ledgerProtocolParametersFile }
          : base.ledgerConfig,
      whichEtcd: patch.useSystemEtcd ? "SystemEtcd" : base.whichEtcd,
      apiTransactionTimeout: patch.apiTransactionTimeout ?? base.apiTransactionTimeout,
      chainConfig: chainResult.value,
    },
  };
}

export function applyRunOptionsOverridesOrThrow(
  base: RunOptions,
  patch: RunOptionsOverrides,
): RunOptions {
  const result = applyRunOptionsOverrides(base, patch);
  if (!result.ok) {
    throw new OptionsError("override_conflict", result.error);
  }
  return result.value;
}

function applyChainOverrides(
  base: ChainConfig,
  patch: ChainOverrides,
): EitherString<ChainConfig> | LeftString {
  const hasOffline =
    patch.offlineHeadSeed !== null ||
    patch.initialUTxOFile !== null ||
    patch.ledgerGenesisFile !== null;
  const hasCardano =
    patch.hydraScriptsTxId !== null ||
    patch.cardanoSigningKey !== null ||
    patch.cardanoVerificationKeys.length > 0 ||
    patch.startChainFrom !== null ||
    patch.contestationPeriod !== null ||
    patch.depositPeriod !== null ||
    patch.depositActivation !== null ||
    patch.unsyncedPeriod !== null ||
    patch.networkId !== null ||
    patch.nodeSocket !== null ||
    patch.blockfrostProjectPath !== null ||
    patch.blockfrostBaseUrl !== null;

  if (hasOffline && hasCardano) {
    return { ok: false, error: "Offline and Cardano chain flags cannot be combined" };
  }

  const offline = (seed: string, initial: string, genesis: string | null): OfflineChainConfig => ({
    kind: "offline",
    offlineHeadSeed: seed,
    initialUTxOFile: patch.initialUTxOFile ?? initial,
    ledgerGenesisFile: patch.ledgerGenesisFile ?? genesis,
  });

  if (patch.offlineHeadSeed !== null) {
    if (base.kind === "offline") {
      return {
        ok: true,
        value: offline(patch.offlineHeadSeed, base.initialUTxOFile, base.ledgerGenesisFile),
      };
    }
    return { ok: true, value: offline(patch.offlineHeadSeed, "utxo.json", null) };
  }

  if (base.kind === "offline") {
    if (hasCardano) {
      return { ok: false, error: "Cardano chain flags cannot override an offline configuration" };
    }
    return {
      ok: true,
      value: offline(base.offlineHeadSeed, base.initialUTxOFile, base.ledgerGenesisFile),
    };
  }

  if (hasOffline) {
    return { ok: false, error: "Offline chain flags require --offline-head-seed" };
  }

  const hasDirect = patch.networkId !== null || patch.nodeSocket !== null;
  const hasBlockfrost = patch.blockfrostProjectPath !== null || patch.blockfrostBaseUrl !== null;
  if (hasBlockfrost && hasDirect) {
    return { ok: false, error: "Direct and Blockfrost backend flags cannot be combined" };
  }

  let backend: ChainBackendOptions;
  if (hasBlockfrost) {
    const original =
      base.chainBackendOptions.kind === "blockfrost"
        ? base.chainBackendOptions
        : defaultBlockfrostOptions;
    backend = {
      kind: "blockfrost",
      projectPath: patch.blockfrostProjectPath ?? original.projectPath,
      baseUrl: patch.blockfrostBaseUrl ?? original.baseUrl,
    };
  } else if (hasDirect) {
    const original =
      base.chainBackendOptions.kind === "direct" ? base.chainBackendOptions : defaultDirectOptions;
    backend = {
      kind: "direct",
      networkId: patch.networkId ?? original.networkId,
      nodeSocket: patch.nodeSocket ?? original.nodeSocket,
    };
  } else {
    backend = base.chainBackendOptions;
  }

  return {
    ok: true,
    value: {
      ...base,
      hydraScriptsTxId: patch.hydraScriptsTxId ?? base.hydraScriptsTxId,
      cardanoSigningKey: patch.cardanoSigningKey ?? base.cardanoSigningKey,
      cardanoVerificationKeys: [...base.cardanoVerificationKeys, ...patch.cardanoVerificationKeys],
      startChainFrom: patch.startChainFrom ?? base.startChainFrom,
      contestationPeriod: patch.contestationPeriod ?? base.contestationPeriod,
      depositPeriod: patch.depositPeriod ?? base.depositPeriod,
      depositActivation: patch.depositActivation ?? base.depositActivation,
      unsyncedPeriod: patch.unsyncedPeriod ?? base.unsyncedPeriod,
      chainBackendOptions: backend,
    },
  };
}

// ---------------------------------------------------------------------------
// Operational validation (Hydra.Node.RunConfig.parseRunConfig)
// ---------------------------------------------------------------------------

export interface TLSCredentials {
  readonly cert: string;
  readonly key: string;
}

export interface RunConfig {
  /** Effective options (cardano unsyncedPeriod defaulted to half contestation). */
  readonly options: RunOptions;
  readonly tlsCredentials: TLSCredentials | null;
  /** Hydra and Cardano verification key files per signing peer, in order. */
  readonly peerKeyFiles: ReadonlyArray<readonly [string, string]>;
}

export interface RunConfigValidationOk {
  readonly ok: true;
  readonly config: RunConfig;
}
export interface RunConfigValidationError {
  readonly ok: false;
  readonly error: InvalidOptionsError;
}

/** `Hydra.Node.RunConfig.parseRunConfig`. */
export function parseRunConfig(
  options: RunOptions,
): RunConfigValidationOk | RunConfigValidationError {
  const hydraKeys = options.hydraVerificationKeys;
  if (hydraKeys.length + 1 > MAXIMUM_NUMBER_OF_PARTIES) {
    return { ok: false, error: new InvalidOptionsError("MaximumNumberOfPartiesExceeded") };
  }
  if (new Set(hydraKeys).size !== hydraKeys.length) {
    return { ok: false, error: new InvalidOptionsError("DuplicatePeerKeys") };
  }

  let peerKeyFiles: Array<[string, string]> = [];
  let chainConfig = options.chainConfig;

  if (options.chainConfig.kind === "cardano") {
    const cfg = options.chainConfig;
    if (cfg.chainBackendOptions.kind === "blockfrost" && cfg.chainBackendOptions.baseUrl === "") {
      return { ok: false, error: new InvalidOptionsError("BlockfrostUrlMissing") };
    }
    if (cfg.cardanoVerificationKeys.length + 1 > MAXIMUM_NUMBER_OF_PARTIES) {
      return { ok: false, error: new InvalidOptionsError("MaximumNumberOfPartiesExceeded") };
    }
    if (cfg.hydraScriptsTxId.length === 0) {
      return { ok: false, error: new InvalidOptionsError("MissingHydraScriptsTxId") };
    }
    if (cfg.cardanoVerificationKeys.length !== hydraKeys.length) {
      return { ok: false, error: new InvalidOptionsError("CardanoAndHydraKeysMismatch") };
    }
    if (publishedScriptsNetworkMismatch(cfg.hydraScriptsTxId, cfg.chainBackendOptions)) {
      return { ok: false, error: new InvalidOptionsError("NetworkMismatch") };
    }
    if (new Set(cfg.cardanoVerificationKeys).size !== cfg.cardanoVerificationKeys.length) {
      return { ok: false, error: new InvalidOptionsError("DuplicatePeerKeys") };
    }
    if (cfg.contestationPeriod <= 0) {
      return {
        ok: false,
        error: new InvalidOptionsError(
          "InvalidConfiguredPeriod",
          "contestation-period must be positive",
        ),
      };
    }
    if (!isWholeMillisecondsSeconds(cfg.depositPeriod)) {
      return {
        ok: false,
        error: new InvalidOptionsError(
          "InvalidConfiguredPeriod",
          "deposit-period must be a non-negative whole number of milliseconds",
        ),
      };
    }
    if (cfg.unsyncedPeriod !== null && cfg.unsyncedPeriod < 0) {
      return {
        ok: false,
        error: new InvalidOptionsError("InvalidConfiguredPeriod", "unsynced-period must be non-negative"),
      };
    }
    peerKeyFiles = hydraKeys.map((hydra, index) => [hydra, cfg.cardanoVerificationKeys[index]!]);
    const effectiveUnsynced = cfg.unsyncedPeriod ?? cfg.contestationPeriod * 0.5;
    chainConfig = { ...cfg, unsyncedPeriod: effectiveUnsynced };
  }

  if (options.apiTransactionTimeout < 0) {
    return {
      ok: false,
      error: new InvalidOptionsError(
        "InvalidConfiguredPeriod",
        "api-transaction-timeout must be non-negative",
      ),
    };
  }

  let tlsCredentials: TLSCredentials | null;
  const cert = options.tlsCertPath;
  const key = options.tlsKeyPath;
  if (cert === null && key === null) {
    tlsCredentials = null;
  } else if (cert !== null && key !== null) {
    tlsCredentials = { cert, key };
  } else {
    return { ok: false, error: new InvalidOptionsError("InvalidTLSCredentials") };
  }

  return {
    ok: true,
    config: {
      options: { ...options, chainConfig },
      tlsCredentials,
      peerKeyFiles,
    },
  };
}

export function runConfigOrThrow(options: RunOptions): RunConfig {
  const result = parseRunConfig(options);
  if (!result.ok) throw result.error;
  return result.config;
}

// ---------------------------------------------------------------------------
// Cardano key envelopes + Hydra key-set loading
// ---------------------------------------------------------------------------

export interface CardanoKey {
  readonly kind: "signing" | "verification";
  readonly extended: boolean;
  readonly type: string;
  /** Raw CBOR bytes from the text envelope. */
  readonly rawBytes: Uint8Array;
  /** 32-byte non-extended payment verification key (`castVerificationKey` for extended). */
  readonly verificationKey: Uint8Array;
  /** 28-byte Cardano payment key hash (`blake2b_224(vkey)` = OnChainId). */
  readonly keyHash: Uint8Array;
}

function parseEnvelopeObject(input: string | unknown, path: string): {
  type: string;
  cborHex: string;
} {
  let parsed: unknown = input;
  if (typeof input === "string") {
    try {
      parsed = JSON.parse(input) as unknown;
    } catch (error) {
      throw new KeyLoadError(
        "invalid_envelope",
        `malformed text envelope JSON in ${path}: ${
          error instanceof Error ? error.message : String(error)
        }`,
        path,
      );
    }
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new KeyLoadError("invalid_envelope", `malformed text envelope in ${path}: expected object`, path);
  }
  const obj = parsed as Record<string, unknown>;
  if (typeof obj.type !== "string" || typeof obj.cborHex !== "string") {
    throw new KeyLoadError(
      "invalid_envelope",
      `malformed text envelope in ${path}: missing string "type"/"cborHex"`,
      path,
    );
  }
  return { type: obj.type, cborHex: obj.cborHex };
}

function decodeCborBytesHex(cborHex: string, path: string): Uint8Array {
  if (cborHex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(cborHex)) {
    throw new KeyLoadError("invalid_cbor", `invalid cborHex in ${path}: not even hex`, path);
  }
  const bytes = hexToBytes(cborHex, path);
  if (bytes.length === 0) {
    throw new KeyLoadError("invalid_cbor", `invalid cborHex in ${path}: empty payload`, path);
  }
  const first = bytes[0]!;
  const major = first >> 5;
  if (major !== 2) {
    throw new KeyLoadError(
      "invalid_cbor",
      `invalid cborHex in ${path}: expected a CBOR byte string (major type 2), got major type ${major}`,
      path,
    );
  }
  const additional = first & 0x1f;
  let headerLength: number;
  let declared: number;
  if (additional < 24) {
    headerLength = 1;
    declared = additional;
  } else if (additional === 24) {
    headerLength = 2;
    declared = bytes[1] ?? 0;
  } else if (additional === 25) {
    headerLength = 3;
    declared = ((bytes[1] ?? 0) << 8) | (bytes[2] ?? 0);
  } else if (additional === 26) {
    headerLength = 5;
    declared =
      (bytes[1] ?? 0) * 0x1000000 + ((bytes[2] ?? 0) << 16) + ((bytes[3] ?? 0) << 8) + (bytes[4] ?? 0);
  } else {
    throw new KeyLoadError(
      "invalid_cbor",
      `invalid cborHex in ${path}: unsupported CBOR byte-string length encoding (additional info ${additional})`,
      path,
    );
  }
  const available = bytes.length - headerLength;
  if (available < declared) {
    throw new KeyLoadError(
      "invalid_cbor",
      `truncated cborHex in ${path}: declares ${declared} bytes, ${available} present`,
      path,
    );
  }
  if (available !== declared) {
    throw new KeyLoadError(
      "invalid_cbor",
      `invalid cborHex in ${path}: ${available - declared} trailing byte(s)`,
      path,
    );
  }
  return new Uint8Array(bytes.slice(headerLength, headerLength + declared));
}

const CARDANO_SIGNING_TYPES = [
  "PaymentSigningKeyShelley_ed25519",
  "PaymentExtendedSigningKeyShelley_ed25519_bip32",
  "PaymentSigningKeyShelley_ed25519_bip32",
] as const;

const CARDANO_VERIFICATION_TYPES = [
  "PaymentVerificationKeyShelley_ed25519",
  "PaymentExtendedVerificationKeyShelley_ed25519_bip32",
  "PaymentVerificationKeyShelley_ed25519_bip32",
] as const;

function toVerificationKeyFromCardanoSigning(
  rawBytes: Uint8Array,
  extended: boolean,
  path: string,
): Uint8Array {
  if (!extended) {
    if (rawBytes.length !== 32) {
      throw new KeyLoadError(
        "wrong_key_length",
        `wrong Cardano signing key length in ${path}: expected 32 bytes, got ${rawBytes.length}`,
        path,
      );
    }
    return new Uint8Array(deriveEd25519PublicKey_sync(rawBytes));
  }
  // Extended: 96-byte XPrv (kL||kR||chaincode) or 64-byte extended secret.
  if (rawBytes.length === 96 || rawBytes.length === 64) {
    return new Uint8Array(extendedToPublic(rawBytes.slice(0, 64)));
  }
  throw new KeyLoadError(
    "wrong_key_length",
    `wrong extended Cardano signing key length in ${path}: expected 64 or 96 bytes, got ${rawBytes.length}`,
    path,
  );
}

function toVerificationKeyFromCardanoVerification(
  rawBytes: Uint8Array,
  extended: boolean,
  path: string,
): Uint8Array {
  if (!extended) {
    if (rawBytes.length !== 32) {
      throw new KeyLoadError(
        "wrong_key_length",
        `wrong Cardano verification key length in ${path}: expected 32 bytes, got ${rawBytes.length}`,
        path,
      );
    }
    return new Uint8Array(rawBytes);
  }
  // Extended verification key = 64-byte XPub (pubkey || chaincode); castVerificationKey keeps pubkey.
  if (rawBytes.length === 64 || rawBytes.length === 96) {
    return new Uint8Array(rawBytes.slice(0, 32));
  }
  throw new KeyLoadError(
    "wrong_key_length",
    `wrong extended Cardano verification key length in ${path}: expected 64 bytes, got ${rawBytes.length}`,
    path,
  );
}

/** Read a Cardano payment signing/verification text envelope (normal or extended). */
export function parseCardanoKey(input: string | unknown, path: string, kind: "signing" | "verification"): CardanoKey {
  const envelope = parseEnvelopeObject(input, path);
  const signingTypes: readonly string[] = CARDANO_SIGNING_TYPES;
  const verificationTypes: readonly string[] = CARDANO_VERIFICATION_TYPES;
  const allowed = kind === "signing" ? signingTypes : verificationTypes;
  if (!allowed.includes(envelope.type)) {
    throw new KeyLoadError(
      "wrong_key_type",
      `wrong Cardano ${kind} key type in ${path}: got "${envelope.type}", expected one of ${allowed.join(", ")}`,
      path,
    );
  }
  const extended = envelope.type.includes("_bip32");
  const rawBytes = decodeCborBytesHex(envelope.cborHex, path);
  const verificationKey =
    kind === "signing"
      ? toVerificationKeyFromCardanoSigning(rawBytes, extended, path)
      : toVerificationKeyFromCardanoVerification(rawBytes, extended, path);
  const keyHash = new Uint8Array(blake2b_224(verificationKey));
  return { kind, extended, type: envelope.type, rawBytes, verificationKey, keyHash };
}

export function readCardanoKeyFile(path: string, kind: "signing" | "verification"): CardanoKey {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    throw new KeyLoadError(
      "read_failed",
      `cannot read Cardano ${kind} key file ${path}: ${
        error instanceof Error ? error.message : String(error)
      }`,
      path,
    );
  }
  return parseCardanoKey(text, path, kind);
}

export interface LoadedHydraKeys {
  readonly signingKey: HydraSigningKey;
  readonly party: Party;
  readonly otherParties: readonly Party[];
  readonly verificationKeys: readonly HydraVerificationKey[];
}

export interface LoadedCardanoKeys {
  readonly signingKey: CardanoKey;
  readonly verificationKey: Uint8Array;
  readonly participants: readonly OnChainId[];
}

export interface LoadedNodeKeys {
  readonly hydra: LoadedHydraKeys;
  readonly cardano: LoadedCardanoKeys | null;
  /** `Node.initEnvironment` configured peers string is not part of the key set. */
}

/**
 * Load the Hydra and Cardano key files exactly as `Hydra.Node.initEnvironment`
 * does: Hydra signing key + verification key files -> Parties; Cardano signing
 * key -> own payment verification key, plus paired peer Cardano verification
 * keys -> OnChainIds. Rejects duplicate signing peers (Hydra parties and Cardano
 * participants) with `KeyLoadError("duplicate_signing_peer_keys")`.
 */
export function loadNodeKeys(config: RunConfig): LoadedNodeKeys {
  const options = config.options;
  let hydraSigningKey: HydraSigningKey;
  try {
    hydraSigningKey = readHydraSigningKeyFile(options.hydraSigningKey);
  } catch (error) {
    throw new KeyLoadError(
      "read_failed",
      `cannot read Hydra signing key file ${options.hydraSigningKey}: ${
        error instanceof Error ? error.message : String(error)
      }`,
      options.hydraSigningKey,
    );
  }
  const hydraVerificationKeys: HydraVerificationKey[] = [];
  const otherParties: Party[] = [];
  for (const path of options.hydraVerificationKeys) {
    let vk: HydraVerificationKey;
    try {
      vk = readHydraVerificationKeyFile(path);
    } catch (error) {
      throw new KeyLoadError(
        "read_failed",
        `cannot read Hydra verification key file ${path}: ${
          error instanceof Error ? error.message : String(error)
        }`,
        path,
      );
    }
    hydraVerificationKeys.push(vk);
    otherParties.push(deriveParty(vk));
  }
  const party = deriveParty(hydraSigningKey);
  const hydraVkeys = [party.vkey, ...otherParties.map((p) => p.vkey)];
  if (new Set(hydraVkeys).size !== hydraVkeys.length) {
    throw new KeyLoadError(
      "duplicate_signing_peer_keys",
      "Each signing peer must have distinct Hydra and Cardano verification keys",
    );
  }

  let cardano: LoadedCardanoKeys | null = null;
  if (options.chainConfig.kind === "cardano") {
    const signingKey = readCardanoKeyFile(options.chainConfig.cardanoSigningKey, "signing");
    const peerCardanoVks = config.peerKeyFiles.map(([, cardanoPath]) =>
      readCardanoKeyFile(cardanoPath, "verification"),
    );
    const participants = [
      new OnChainId(new Uint8Array(blake2b_224(signingKey.verificationKey))),
      ...peerCardanoVks.map((vk) => new OnChainId(vk.keyHash)),
    ];
    const participantHexes = participants.map((p) => p.toHex());
    if (new Set(participantHexes).size !== participantHexes.length) {
      throw new KeyLoadError(
        "duplicate_signing_peer_keys",
        "Each signing peer must have distinct Hydra and Cardano verification keys",
      );
    }
    cardano = {
      signingKey,
      verificationKey: signingKey.verificationKey,
      participants,
    };
  }

  return {
    hydra: { signingKey: hydraSigningKey, party, otherParties, verificationKeys: hydraVerificationKeys },
    cardano,
  };
}

// ---------------------------------------------------------------------------
// Protocol parameters loading (same file/cardano ledger mapping as slice 10)
// ---------------------------------------------------------------------------

/** Load the configured `--ledger-protocol-parameters` file as Hydra-adjusted L2 params. */
export function loadProtocolParameters(
  options: RunOptions,
  loaderOptions: { adjust?: boolean } = {},
): ProtocolParameters {
  return loadHydraProtocolParametersFile(
    options.ledgerConfig.cardanoLedgerProtocolParametersFile,
    loaderOptions,
  );
}

/** Load the configured protocol parameters and build `Hydra.Ledger.Cardano.newLedgerEnv`. */
export function loadLedgerEnv(options: RunOptions, loaderOptions: { adjust?: boolean } = {}): HydraLedgerEnv {
  return loadHydraLedgerEnvFile(
    options.ledgerConfig.cardanoLedgerProtocolParametersFile,
    loaderOptions,
  );
}

// ---------------------------------------------------------------------------
// CLI flag surface (the 39 flags in SPEC.md)
// ---------------------------------------------------------------------------

export interface FlagDefinition {
  readonly name: string;
  readonly short?: string;
  readonly metavar?: string;
  readonly kind: "flag" | "value" | "repeat" | "info";
  readonly help: string;
}

export const FLAG_DEFINITIONS: readonly FlagDefinition[] = [
  { name: "listen", short: "l", metavar: "HOST:PORT", kind: "value", help: "Address and port to listen for Hydra network connections." },
  { name: "advertise", metavar: "HOST:PORT", kind: "value", help: "Address and port to advertise to other peers (defaults to --listen)." },
  { name: "peer", short: "P", metavar: "HOST:PORT", kind: "repeat", help: "Peer address; may be given multiple times." },
  { name: "node-id", short: "n", metavar: "NODE-ID", kind: "value", help: "Hydra node identifier on the network." },
  { name: "api-host", metavar: "IP", kind: "value", help: "Listen address for incoming client API connections." },
  { name: "api-port", metavar: "PORT", kind: "value", help: "Listen port for incoming client API connections." },
  { name: "hydra-signing-key", metavar: "FILE", kind: "value", help: "Hydra signing key used by our hydra-node." },
  { name: "hydra-verification-key", metavar: "FILE", kind: "repeat", help: "Hydra verification key of another party; repeatable." },
  { name: "cardano-signing-key", metavar: "FILE", kind: "value", help: "Cardano signing key of our hydra-node (wallet fuel)." },
  { name: "cardano-verification-key", metavar: "FILE", kind: "repeat", help: "Cardano verification key of another party; repeatable." },
  { name: "ledger-protocol-parameters", metavar: "FILE", kind: "value", help: "Path to protocol parameters used in the Hydra Head." },
  { name: "ledger-genesis", metavar: "FILE", kind: "value", help: "Offline mode: shelley genesis file for the simulated L1 chain." },
  { name: "hydra-scripts-tx-id", metavar: "TXID", kind: "repeat", help: "Tx ids holding Hydra scripts as reference scripts (comma separated or repeated)." },
  { name: "hydra-script-catalogue", kind: "info", help: "Dump the Hydra script catalogue as JSON." },
  { name: "contestation-period", metavar: "SECONDS", kind: "value", help: "Contestation period for close transactions in seconds." },
  { name: "deposit-period", metavar: "SECONDS", kind: "value", help: "Minimum time before deadline to consider deposits." },
  { name: "deposit-activation", metavar: "SECONDS", kind: "value", help: "Time a deposit must mature before it is active and can be incremented." },
  { name: "persistence-dir", metavar: "DIR", kind: "value", help: "Directory where the Hydra Head state is stored." },
  { name: "persistence-rotate-after", metavar: "NATURAL", kind: "value", help: "Number of Hydra events to trigger rotation (positive, default none)." },
  { name: "network", metavar: "NETWORK", kind: "value", help: "Use the last pre-published Hydra scripts for mainnet|preprod|preview." },
  { name: "testnet-magic", metavar: "NATURAL", kind: "value", help: "Cardano testnet network magic (default 42)." },
  { name: "mainnet", kind: "flag", help: "Use the mainnet network id." },
  { name: "node-socket", metavar: "FILE", kind: "value", help: "Path to the unix socket of the cardano node." },
  { name: "blockfrost", metavar: "FILE", kind: "value", help: "Blockfrost project path containing the api key." },
  { name: "blockfrost-url", metavar: "URL", kind: "value", help: "Blockfrost API base URL without the /api/v0 suffix." },
  { name: "use-system-etcd", kind: "flag", help: "Use the `etcd` binary on PATH instead of the embedded one." },
  { name: "monitoring-host", metavar: "IP", kind: "value", help: "Listen address for monitoring and metrics via prometheus." },
  { name: "monitoring-port", metavar: "PORT", kind: "value", help: "Listen port for monitoring and metrics (none = disabled)." },
  { name: "tls-cert", metavar: "FILE", kind: "value", help: "Path to the TLS certificate (chain); requires --tls-key." },
  { name: "tls-key", metavar: "FILE", kind: "value", help: "Path to the TLS key; requires --tls-cert." },
  { name: "api-transaction-timeout", metavar: "SECONDS", kind: "value", help: "Timeout for API transactions in seconds." },
  { name: "unsynced-period", metavar: "SECONDS", kind: "value", help: "Period after which the node is considered unsynced." },
  { name: "start-chain-from", metavar: "SLOT.HASH", kind: "value", help: "Chain point to start observing from ('0' = genesis)." },
  { name: "initial-utxo", metavar: "FILE", kind: "value", help: "Offline mode: JSON file with initial UTxO for the L2 ledger." },
  { name: "offline-head-seed", metavar: "HEX", kind: "value", help: "Offline mode: hex seed bytes to derive the offline head id." },
  { name: "output-file", metavar: "FILE", kind: "value", help: "gen-hydra-key: basename for generated .sk / .vk files." },
  { name: "config", metavar: "FILE", kind: "value", help: "Path to a YAML configuration file; CLI flags take precedence." },
  { name: "quiet", short: "q", kind: "flag", help: "Turns off logging." },
  { name: "version", short: "v", kind: "info", help: "Show version." },
];

export type CommandKind = "run" | "publish-scripts" | "gen-hydra-key";

export interface ParsedCliTokens {
  readonly command: CommandKind;
  readonly showHelp: boolean;
  readonly showVersion: boolean;
  readonly showCatalogue: boolean;
  readonly configFile: string | null;
  readonly overrides: RunOptionsOverrides;
  readonly outputFile: string;
}

interface MutableOverrides {
  quiet: boolean;
  nodeId: string | null;
  listen: Host | null;
  advertise: Host | null;
  peers: Host[];
  apiHost: string | null;
  apiPort: number | null;
  tlsCertPath: string | null;
  tlsKeyPath: string | null;
  monitoringHost: string | null;
  monitoringPort: number | null;
  hydraSigningKey: string | null;
  hydraVerificationKeys: string[];
  persistenceDir: string | null;
  persistenceRotateAfter: number | null;
  ledgerProtocolParametersFile: string | null;
  useSystemEtcd: boolean;
  apiTransactionTimeout: number | null;
  chain: {
    offlineHeadSeed: string | null;
    initialUTxOFile: string | null;
    ledgerGenesisFile: string | null;
    hydraScriptsTxId: string[] | null;
    cardanoSigningKey: string | null;
    cardanoVerificationKeys: string[];
    startChainFrom: ChainPoint | null;
    contestationPeriod: number | null;
    depositPeriod: number | null;
    depositActivation: number | null;
    unsyncedPeriod: number | null;
    networkId: NetworkId | null;
    nodeSocket: string | null;
    blockfrostProjectPath: string | null;
    blockfrostBaseUrl: string | null;
  };
}

function createMutableOverrides(): MutableOverrides {
  return {
    quiet: false,
    nodeId: null,
    listen: null,
    advertise: null,
    peers: [],
    apiHost: null,
    apiPort: null,
    tlsCertPath: null,
    tlsKeyPath: null,
    monitoringHost: null,
    monitoringPort: null,
    hydraSigningKey: null,
    hydraVerificationKeys: [],
    persistenceDir: null,
    persistenceRotateAfter: null,
    ledgerProtocolParametersFile: null,
    useSystemEtcd: false,
    apiTransactionTimeout: null,
    chain: {
      offlineHeadSeed: null,
      initialUTxOFile: null,
      ledgerGenesisFile: null,
      hydraScriptsTxId: null,
      cardanoSigningKey: null,
      cardanoVerificationKeys: [],
      startChainFrom: null,
      contestationPeriod: null,
      depositPeriod: null,
      depositActivation: null,
      unsyncedPeriod: null,
      networkId: null,
      nodeSocket: null,
      blockfrostProjectPath: null,
      blockfrostBaseUrl: null,
    },
  };
}

function freezeOverrides(m: MutableOverrides): RunOptionsOverrides {
  return {
    ...m,
    peers: m.peers,
    hydraVerificationKeys: m.hydraVerificationKeys,
    chain: {
      ...m.chain,
      hydraScriptsTxId: m.chain.hydraScriptsTxId,
      cardanoVerificationKeys: m.chain.cardanoVerificationKeys,
    },
  };
}

const SHORT_FLAGS: Record<string, { name: string; takesValue: boolean }> = {
  q: { name: "quiet", takesValue: false },
  v: { name: "version", takesValue: false },
  h: { name: "help", takesValue: false },
  l: { name: "listen", takesValue: true },
  n: { name: "node-id", takesValue: true },
  P: { name: "peer", takesValue: true },
};

/**
 * Parse the raw CLI tokens into presence-aware overrides + command. Value
 * parsers run here (host/port/IP/TxId/chain point/seed/durations), so invalid
 * values fail with a named `OptionsError`. No file IO here.
 */
export function parseCliTokens(argv: readonly string[]): ParsedCliTokens {
  const m = createMutableOverrides();
  let command: CommandKind = "run";
  let commandSeen = false;
  let showHelp = false;
  let showVersion = false;
  let showCatalogue = false;
  let configFile: string | null = null;
  let outputFile = "hydra-key";
  let mainnetSet = false;
  let testnetMagicSet = false;
  let networkNameSet = false;
  let scriptsExplicitSet = false;

  const setValue = (name: string, value: string): void => {
    const opt = `--${name}`;
    switch (name) {
      case "listen":
        m.listen = parseHostString(value, opt);
        break;
      case "advertise":
        m.advertise = parseHostString(value, opt);
        break;
      case "peer":
        m.peers.push(parseHostString(value, opt));
        break;
      case "node-id":
        m.nodeId = value;
        break;
      case "api-host":
        m.apiHost = parseIpString(value, opt);
        break;
      case "api-port":
        m.apiPort = parsePortText(value, opt);
        break;
      case "hydra-signing-key":
        m.hydraSigningKey = value;
        break;
      case "hydra-verification-key":
        m.hydraVerificationKeys.push(value);
        break;
      case "cardano-signing-key":
        m.chain.cardanoSigningKey = value;
        break;
      case "cardano-verification-key":
        m.chain.cardanoVerificationKeys.push(value);
        break;
      case "ledger-protocol-parameters":
        m.ledgerProtocolParametersFile = value;
        break;
      case "ledger-genesis":
        m.chain.ledgerGenesisFile = value;
        break;
      case "hydra-scripts-tx-id": {
        if (networkNameSet) {
          throw new OptionsError(
            "invalid_scripts_combination",
            "Both 'network' and 'hydra-scripts-tx-id' are set; they are mutually exclusive. " +
              "Use 'network' to auto-select known Hydra scripts for a network, " +
              "or 'hydra-scripts-tx-id' to pin specific transaction IDs — not both.",
            opt,
          );
        }
        const ids = value.split(",").map((part) => parseTxIdHex(part, opt));
        scriptsExplicitSet = true;
        m.chain.hydraScriptsTxId = [...(m.chain.hydraScriptsTxId ?? []), ...ids];
        break;
      }
      case "contestation-period":
        m.chain.contestationPeriod = parseContestationPeriodSeconds(value, opt);
        break;
      case "deposit-period":
        m.chain.depositPeriod = parseDepositPeriodSeconds(value, opt);
        break;
      case "deposit-activation":
        m.chain.depositActivation = parseDepositActivationSeconds(value, opt);
        break;
      case "persistence-dir":
        m.persistenceDir = value;
        break;
      case "persistence-rotate-after": {
        if (!/^[+-]?\d+$/.test(value.trim())) {
          throw new OptionsError(
            "invalid_rotate_after",
            "--persistence-rotate-after must be a positive number",
            opt,
          );
        }
        const n = Number(value.trim());
        if (!Number.isSafeInteger(n) || n <= 0) {
          throw new OptionsError(
            "invalid_rotate_after",
            "--persistence-rotate-after must be positive",
            opt,
          );
        }
        m.persistenceRotateAfter = n;
        break;
      }
      case "network": {
        if (scriptsExplicitSet) {
          throw new OptionsError(
            "invalid_scripts_combination",
            "Both 'network' and 'hydra-scripts-tx-id' are set; they are mutually exclusive. " +
              "Use 'network' to auto-select known Hydra scripts for a network, " +
              "or 'hydra-scripts-tx-id' to pin specific transaction IDs — not both.",
            opt,
          );
        }
        const ids = parseNetworkTxIds(value, opt);
        networkNameSet = true;
        m.chain.hydraScriptsTxId = ids;
        break;
      }
      case "testnet-magic": {
        if (mainnetSet) {
          throw new OptionsError(
            "invalid_network_combination",
            "Cannot combine --mainnet and --testnet-magic",
            opt,
          );
        }
        testnetMagicSet = true;
        m.chain.networkId = { type: "Testnet", magic: parseNetworkMagic(value, opt) };
        break;
      }
      case "node-socket":
        m.chain.nodeSocket = value;
        break;
      case "blockfrost":
        m.chain.blockfrostProjectPath = value;
        break;
      case "blockfrost-url":
        if (value === "") {
          throw new OptionsError("invalid_blockfrost_url", "the URL must not be empty", opt);
        }
        m.chain.blockfrostBaseUrl = value;
        break;
      case "monitoring-host":
        m.monitoringHost = parseIpString(value, opt);
        break;
      case "monitoring-port":
        m.monitoringPort = parsePortText(value, opt);
        break;
      case "tls-cert":
        m.tlsCertPath = value;
        break;
      case "tls-key":
        m.tlsKeyPath = value;
        break;
      case "api-transaction-timeout":
        m.apiTransactionTimeout = parseDurationValue(value, opt).seconds;
        break;
      case "unsynced-period":
        m.chain.unsyncedPeriod = parseDurationValue(value, opt).seconds;
        break;
      case "start-chain-from":
        m.chain.startChainFrom = parseChainPointString(value, opt);
        break;
      case "initial-utxo":
        m.chain.initialUTxOFile = value;
        break;
      case "offline-head-seed":
        m.chain.offlineHeadSeed = parseHeadSeedHex(value, opt);
        break;
      case "output-file":
        outputFile = value;
        break;
      case "config":
        configFile = value;
        break;
      default:
        throw new OptionsError("unknown_option", `unknown option --${name}`, opt);
    }
  };

  const setFlag = (name: string): void => {
    const opt = `--${name}`;
    switch (name) {
      case "help":
        showHelp = true;
        break;
      case "version":
        showVersion = true;
        break;
      case "hydra-script-catalogue":
        showCatalogue = true;
        break;
      case "quiet":
        m.quiet = true;
        break;
      case "mainnet":
        if (testnetMagicSet) {
          throw new OptionsError(
            "invalid_network_combination",
            "Cannot combine --mainnet and --testnet-magic",
            opt,
          );
        }
        mainnetSet = true;
        m.chain.networkId = { type: "Mainnet" };
        break;
      case "use-system-etcd":
        m.useSystemEtcd = true;
        break;
      default:
        throw new OptionsError("unknown_option", `unknown option --${name}`, opt);
    }
  };

  let i = 0;
  while (i < argv.length) {
    const token = argv[i]!;
    i++;
    if (token === "--") {
      // Remaining tokens are positionals.
      for (; i < argv.length; i++) {
        const positional = argv[i]!;
        if (!commandSeen && (positional === "publish-scripts" || positional === "gen-hydra-key")) {
          command = positional;
          commandSeen = true;
        } else {
          throw new OptionsError("unexpected_argument", `unexpected argument: ${positional}`);
        }
      }
      break;
    }
    if (token.startsWith("--")) {
      const body = token.slice(2);
      const eq = body.indexOf("=");
      const name = eq >= 0 ? body.slice(0, eq) : body;
      const hasInline = eq >= 0;
      const inline = hasInline ? body.slice(eq + 1) : undefined;
      const def = FLAG_DEFINITIONS.find((d) => d.name === name);
      if (name === "help") {
        if (hasInline) {
          throw new OptionsError("invalid_flag_value", "option --help does not take a value", "--help");
        }
        showHelp = true;
        continue;
      }
      if (def === undefined) {
        throw new OptionsError("unknown_option", `unknown option --${name}`, `--${name}`);
      }
      if (def.kind === "flag" || def.kind === "info") {
        if (hasInline) {
          throw new OptionsError(
            "invalid_flag_value",
            `option --${name} does not take a value`,
            `--${name}`,
          );
        }
        setFlag(name);
      } else {
        let value: string;
        if (hasInline) {
          value = inline!;
        } else {
          if (i >= argv.length) {
            throw new OptionsError("missing_value", `option --${name} requires a value`, `--${name}`);
          }
          value = argv[i]!;
          i++;
        }
        setValue(name, value);
      }
      continue;
    }
    if (token.startsWith("-") && token.length > 1) {
      const chars = token.slice(1);
      for (let c = 0; c < chars.length; c++) {
        const ch = chars[c]!;
        const shortDef = SHORT_FLAGS[ch];
        if (shortDef === undefined) {
          throw new OptionsError("unknown_option", `unknown option -${ch}`, `-${ch}`);
        }
        if (shortDef.name === "help") {
          showHelp = true;
          continue;
        }
        if (!shortDef.takesValue) {
          setFlag(shortDef.name);
          continue;
        }
        let value: string;
        if (c + 1 < chars.length) {
          value = chars.slice(c + 1);
          c = chars.length;
        } else {
          if (i >= argv.length) {
            throw new OptionsError(
              "missing_value",
              `option -${ch} requires a value`,
              `-${ch}`,
            );
          }
          value = argv[i]!;
          i++;
        }
        setValue(shortDef.name, value);
        break;
      }
      continue;
    }
    // positional
    if (!commandSeen && (token === "publish-scripts" || token === "gen-hydra-key")) {
      command = token;
      commandSeen = true;
      continue;
    }
    throw new OptionsError("unexpected_argument", `unexpected argument: ${token}`);
  }

  return {
    command,
    showHelp,
    showVersion,
    showCatalogue,
    configFile,
    overrides: freezeOverrides(m),
    outputFile,
  };
}

// ---------------------------------------------------------------------------
// Publish options
// ---------------------------------------------------------------------------

export interface PublishOptions {
  readonly chainBackendOptions: ChainBackendOptions;
  readonly publishSigningKey: string;
}

/** Build `publish-scripts` options from parsed overrides (no config file). */
export function publishOptionsFromOverrides(
  overrides: RunOptionsOverrides,
): PublishOptions {
  const chain = overrides.chain;
  const hasDirect = chain.networkId !== null || chain.nodeSocket !== null;
  const hasBlockfrost = chain.blockfrostProjectPath !== null || chain.blockfrostBaseUrl !== null;
  if (hasDirect && hasBlockfrost) {
    throw new OptionsError(
      "override_conflict",
      "Direct and Blockfrost backend flags cannot be combined",
    );
  }
  let backend: ChainBackendOptions;
  if (hasBlockfrost) {
    backend = {
      kind: "blockfrost",
      projectPath: chain.blockfrostProjectPath ?? defaultBlockfrostOptions.projectPath,
      baseUrl: chain.blockfrostBaseUrl ?? defaultBlockfrostOptions.baseUrl,
    };
  } else {
    backend = {
      kind: "direct",
      networkId: chain.networkId ?? defaultDirectOptions.networkId,
      nodeSocket: chain.nodeSocket ?? defaultDirectOptions.nodeSocket,
    };
  }
  if (backend.kind === "blockfrost" && backend.baseUrl === "") {
    throw new OptionsError(
      "publish_blockfrost_url_missing",
      PUBLISH_BLOCKFROST_URL_MISSING_MESSAGE,
    );
  }
  return {
    chainBackendOptions: backend,
    publishSigningKey: chain.cardanoSigningKey ?? defaultCardanoChainConfig.cardanoSigningKey,
  };
}
