/**
 * Slice 28 — YAML configuration file support (`--config FILE`).
 *
 * Ported from hydra-node 2.5.0 (cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525):
 *   - hydra-node/src/Hydra/Config.hs: kebab-case keys mirroring CLI flags,
 *     unknown-key rejection, peer entries with co-located verification keys,
 *     relative paths resolved against the config file's directory, list fields
 *     appended by CLI, backend replacement rules, offline seed preservation,
 *     self-filtering peers against final listen/advertise, renderConfig shape
 *     (GET /config).
 *   - docs/docs/configuration.md: YAML examples
 *     (`chain.mode`, `chain.backend.mode` direct|blockfrost, `base-url`,
 *     `project-path`, `peers` string/object entries, mirror peers).
 *   - hydra-node/test/Hydra/ConfigSpec.hs: expected parse/merge/validation behaviour.
 *
 * The slice research URLs again carried a trailing backtick (HTTP 404), so the
 * pinned local checkout `scratch/hydra-src` was read instead.
 *
 * YAML is decoded with Bun's built-in `Bun.YAML.parse` (Bun 1.5), then checked
 * against the hydra-node schema with named ConfigYamlError codes.
 */
import { readFileSync } from "node:fs";
import { isAbsolute } from "node:path";
import {
  applyRunOptionsOverrides,
  checkPortRange,
  defaultBlockfrostOptions,
  defaultCardanoChainConfig,
  defaultLedgerConfig,
  defaultRunOptions,
  host,
  isWholeMillisecondsSeconds,
  parseChainPointString,
  parseHeadSeedHex,
  parseHostString,
  parseIpString,
  parseNetworkMagic,
  parseNetworkTxIds,
  parsePortText,
  parseTxIdHex,
  showHost,
  OptionsError,
  type ChainBackendOptions,
  type ChainConfig,
  type ChainPoint,
  type CardanoChainConfig,
  type Host,
  type LedgerConfig,
  type NetworkId,
  type OfflineChainConfig,
  type RunOptions,
  type RunOptionsOverrides,
  type Verbosity,
} from "./options";

// ---------------------------------------------------------------------------
// Named errors
// ---------------------------------------------------------------------------

export type ConfigYamlErrorCode =
  | "read_error"
  | "yaml_error"
  | "invalid_value"
  | "unknown_key"
  | "unsupported";

export class ConfigYamlError extends Error {
  readonly code: ConfigYamlErrorCode;
  readonly path: string;
  readonly field: string | null;

  constructor(code: ConfigYamlErrorCode, message: string, path: string, field: string | null = null) {
    super(message);
    this.name = "ConfigYamlError";
    this.code = code;
    this.path = path;
    this.field = field;
  }
}

// ---------------------------------------------------------------------------
// YAML decoding (Bun.YAML)
// ---------------------------------------------------------------------------

interface BunYamlLike {
  parse(text: string): unknown;
}

function bunYaml(): BunYamlLike {
  const yaml = (Bun as unknown as { YAML?: BunYamlLike }).YAML;
  if (yaml === undefined) {
    throw new ConfigYamlError(
      "unsupported",
      "Bun.YAML.parse is not available in this Bun runtime (requires Bun 1.5+)",
      "<yaml>",
    );
  }
  return yaml;
}

function decodeYamlFile(path: string): unknown {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    throw new ConfigYamlError(
      "read_error",
      `Failed to read config file ${path}: ${
        error instanceof Error ? error.message : String(error)
      }`,
      path,
    );
  }
  try {
    return bunYaml().parse(text);
  } catch (error) {
    throw new ConfigYamlError(
      "yaml_error",
      `Failed to parse config file ${path} as YAML:\n  ${
        error instanceof Error ? error.message : String(error)
      }`,
      path,
    );
  }
}

// ---------------------------------------------------------------------------
// Parse helpers (Aeson-like field reading, strict typing)
// ---------------------------------------------------------------------------

type JsonObject = Record<string, unknown>;

const isObject = (value: unknown): value is JsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value);

function asObject(value: unknown, label: string, path: string): JsonObject {
  if (!isObject(value)) {
    throw new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}: expected a mapping for ${label}`,
      path,
      label,
    );
  }
  return value;
}

function checkUnknownKeys(
  obj: JsonObject,
  knownKeys: readonly string[],
  path: string,
  label: string,
): void {
  const unknown = Object.keys(obj).filter((key) => !knownKeys.includes(key));
  if (unknown.length === 0) return;
  throw new ConfigYamlError(
    "unknown_key",
    `Failed to parse config file ${path}:\n  Unknown configuration key(s): ${unknown.join(", ")}\n` +
      `Valid keys are: ${knownKeys.join(", ")}`,
    path,
    label,
  );
}

/** `o .:? key` returning null for missing or null (Aeson Maybe). */
function optionalValue(obj: JsonObject, key: string, path: string, label: string): unknown {
  if (!Object.prototype.hasOwnProperty.call(obj, key)) return null;
  const value = obj[key];
  return value === null || value === undefined ? null : value;
}

function optionalString(obj: JsonObject, key: string, path: string): string | null {
  const value = optionalValue(obj, key, path, key);
  if (value === null) return null;
  if (typeof value !== "string") {
    throw new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}:\n  '${key}' must be a string, got ${describe(value)}`,
      path,
      key,
    );
  }
  return value;
}

function stringOrDefault(obj: JsonObject, key: string, fallback: string, path: string): string {
  const value = optionalString(obj, key, path);
  return value ?? fallback;
}

function optionalBool(obj: JsonObject, key: string, path: string): boolean | null {
  const value = optionalValue(obj, key, path, key);
  if (value === null) return null;
  if (typeof value !== "boolean") {
    throw new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}:\n  '${key}' must be a boolean, got ${describe(value)}`,
      path,
      key,
    );
  }
  return value;
}

function boolOrDefault(obj: JsonObject, key: string, fallback: boolean, path: string): boolean {
  const value = optionalBool(obj, key, path);
  return value ?? fallback;
}

function optionalNumber(obj: JsonObject, key: string, path: string): number | null {
  const value = optionalValue(obj, key, path, key);
  if (value === null) return null;
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}:\n  '${key}' must be a number, got ${describe(value)}`,
      path,
      key,
    );
  }
  return value;
}

function numberOrDefault(obj: JsonObject, key: string, fallback: number, path: string): number {
  const value = optionalNumber(obj, key, path);
  return value ?? fallback;
}

function optionalStringList(obj: JsonObject, key: string, path: string): string[] | null {
  const value = optionalValue(obj, key, path, key);
  if (value === null) return null;
  if (!Array.isArray(value)) {
    throw new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}:\n  '${key}' must be a list of strings, got ${describe(value)}`,
      path,
      key,
    );
  }
  return value.map((entry, index) => {
    if (typeof entry !== "string") {
      throw new ConfigYamlError(
        "invalid_value",
        `Failed to parse config file ${path}:\n  '${key}[${index}]' must be a string, got ${describe(entry)}`,
        path,
        `${key}[${index}]`,
      );
    }
    return entry;
  });
}

function describe(value: unknown): string {
  if (value === null) return "null";
  if (value === undefined) return "undefined";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "object") {
    try {
      return JSON.stringify(value);
    } catch {
      return Object.prototype.toString.call(value);
    }
  }
  return String(value);
}

function wrapOptionsError(error: unknown, path: string, field: string): ConfigYamlError {
  if (error instanceof OptionsError) {
    return new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}:\n  Invalid '${field}': ${error.message}`,
      path,
      field,
    );
  }
  throw error;
}

function hostField(raw: string, field: string, path: string): Host {
  try {
    return parseHostString(raw, field);
  } catch (error) {
    throw wrapOptionsError(error, path, field);
  }
}

function portField(raw: number | string, field: string, path: string): number {
  if (typeof raw === "number") {
    if (!Number.isInteger(raw)) {
      throw new ConfigYamlError(
        "invalid_value",
        `Failed to parse config file ${path}:\n  '${field}' must be an integer port, got ${raw}`,
        path,
        field,
      );
    }
    try {
      return checkPortRange(raw, String(raw), field);
    } catch (error) {
      throw wrapOptionsError(error, path, field);
    }
  }
  try {
    return parsePortText(raw, field);
  } catch (error) {
    throw wrapOptionsError(error, path, field);
  }
}

function ipField(raw: string, field: string, path: string): string {
  try {
    return parseIpString(raw, field);
  } catch (error) {
    throw wrapOptionsError(error, path, field);
  }
}

function chainPointField(raw: string, field: string, path: string): ChainPoint {
  try {
    return parseChainPointString(raw, field);
  } catch (error) {
    throw wrapOptionsError(error, path, field);
  }
}

// ---------------------------------------------------------------------------
// Peer entries
// ---------------------------------------------------------------------------

export type PeerEntry =
  | { readonly kind: "observer"; readonly host: Host }
  | {
      readonly kind: "signing";
      readonly host: Host;
      readonly hydraVerificationKey: string;
      readonly cardanoVerificationKey: string;
    };

function peerHost(entry: PeerEntry): Host {
  return entry.host;
}

function parsePeerEntry(value: unknown, path: string): PeerEntry {
  if (typeof value === "string") {
    return { kind: "observer", host: hostField(value, "peers", path) };
  }
  const obj = asObject(value, "peer", path);
  checkUnknownKeys(obj, ["address", "cardano-verification-key", "hydra-verification-key"], path, "peer");
  const address = optionalString(obj, "address", path);
  if (address === null) {
    throw new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}:\n  peer entry is missing required 'address'`,
      path,
      "peers.address",
    );
  }
  const h = hostField(address, "peers.address", path);
  const cardanoVK = optionalString(obj, "cardano-verification-key", path);
  const hydraVK = optionalString(obj, "hydra-verification-key", path);
  if (cardanoVK !== null && hydraVK === null) {
    throw new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}:\n  Peer entry for '${showHost(h)}' has 'cardano-verification-key' but no ` +
        "'hydra-verification-key'. For a signing peer, provide both; for an observer/mirror peer, omit both.",
      path,
      "peers",
    );
  }
  if (cardanoVK === null && hydraVK !== null) {
    throw new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}:\n  Peer entry for '${showHost(h)}' has 'hydra-verification-key' but no ` +
        "'cardano-verification-key'. For a signing peer, provide both; for an observer/mirror peer, omit both.",
      path,
      "peers",
    );
  }
  if (cardanoVK === null && hydraVK === null) {
    return { kind: "observer", host: h };
  }
  return {
    kind: "signing",
    host: h,
    cardanoVerificationKey: cardanoVK!,
    hydraVerificationKey: hydraVK!,
  };
}

// ---------------------------------------------------------------------------
// Chain / backend parsers (Hydra.Config)
// ---------------------------------------------------------------------------

const PUBLISHED_NETWORK_NAMES = ["mainnet", "preprod", "preview"];

function parseHydraScripts(obj: JsonObject, path: string): string[] {
  const mNetwork = optionalString(obj, "network", path);
  const mTxIds = optionalStringList(obj, "hydra-scripts-tx-id", path);
  if (mNetwork !== null && mTxIds !== null) {
    throw new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}:\n  Both 'network' and 'hydra-scripts-tx-id' are set; they are mutually exclusive. ` +
        "Use 'network' to auto-select known Hydra scripts for a network, or 'hydra-scripts-tx-id' to pin specific " +
        "transaction IDs — not both.",
      path,
      "chain",
    );
  }
  if (mNetwork !== null) {
    try {
      if (!PUBLISHED_NETWORK_NAMES.includes(mNetwork)) {
        throw new OptionsError("invalid_network", `Unknown network: ${mNetwork}`);
      }
      return parseNetworkTxIds(mNetwork, "chain.network");
    } catch (error) {
      throw wrapOptionsError(error, path, "chain.network");
    }
  }
  if (mTxIds !== null) {
    return mTxIds.map((text, index) => {
      try {
        return parseTxIdHex(text, `chain.hydra-scripts-tx-id[${index}]`);
      } catch (error) {
        throw wrapOptionsError(error, path, `chain.hydra-scripts-tx-id[${index}]`);
      }
    });
  }
  return [];
}

function parseDirectOptions(obj: JsonObject, path: string): ChainBackendOptions {
  checkUnknownKeys(obj, ["mode", "mainnet", "testnet-magic", "node-socket"], path, "chain.backend");
  const mainnet = boolOrDefault(obj, "mainnet", false, path);
  let networkId: NetworkId;
  if (mainnet) {
    networkId = { type: "Mainnet" };
  } else {
    const rawMagic = numberOrDefault(obj, "testnet-magic", 42, path);
    try {
      networkId = { type: "Testnet", magic: parseNetworkMagic(rawMagic, "chain.backend.testnet-magic") };
    } catch (error) {
      throw wrapOptionsError(error, path, "chain.backend.testnet-magic");
    }
  }
  const nodeSocket = stringOrDefault(obj, "node-socket", defaultCardanoChainConfig.chainBackendOptions.kind === "direct"
    ? defaultCardanoChainConfig.chainBackendOptions.nodeSocket
    : "node.socket", path);
  return { kind: "direct", networkId, nodeSocket };
}

function parseBlockfrostOptions(obj: JsonObject, path: string): ChainBackendOptions {
  checkUnknownKeys(obj, ["mode", "project-path", "base-url"], path, "chain.backend");
  const projectPath = stringOrDefault(obj, "project-path", defaultBlockfrostOptions.projectPath, path);
  const rawBaseUrl = optionalString(obj, "base-url", path);
  if (rawBaseUrl === "") {
    throw new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}:\n  blockfrost backend 'base-url' must not be empty. For Blockfrost itself use ` +
        "https://cardano-<network>.blockfrost.io (mainnet, preprod or preview)",
      path,
      "chain.backend.base-url",
    );
  }
  return {
    kind: "blockfrost",
    projectPath,
    baseUrl: rawBaseUrl ?? defaultBlockfrostOptions.baseUrl,
  };
}

export function parseChainBackend(value: unknown, path: string): ChainBackendOptions {
  const obj = asObject(value, "backend", path);
  const mode = stringOrDefault(obj, "mode", "direct", path);
  if (mode === "direct") return parseDirectOptions(obj, path);
  if (mode === "blockfrost") return parseBlockfrostOptions(obj, path);
  throw new ConfigYamlError(
    "invalid_value",
    `Failed to parse config file ${path}:\n  Unknown backend mode '${mode}'. Expected 'direct' or 'blockfrost'.`,
    path,
    "chain.backend",
  );
}

function parseContestationPeriod(obj: JsonObject, path: string): number {
  const value = numberOrDefault(
    obj,
    "contestation-period",
    defaultCardanoChainConfig.contestationPeriod,
    path,
  );
  if (!Number.isInteger(value)) {
    throw new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}:\n  'contestation-period' must be a whole number of seconds, got ${value}`,
      path,
      "chain.contestation-period",
    );
  }
  if (value <= 0) {
    throw new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}:\n  contestation-period must be > 0, but is ${value}`,
      path,
      "chain.contestation-period",
    );
  }
  return value;
}

function parseDepositPeriod(obj: JsonObject, path: string): number {
  const value = numberOrDefault(obj, "deposit-period", defaultCardanoChainConfig.depositPeriod, path);
  if (value < 0 || !isWholeMillisecondsSeconds(value)) {
    throw new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}:\n  deposit-period must be a non-negative whole number of milliseconds, ` +
        `but is ${value}`,
      path,
      "chain.deposit-period",
    );
  }
  return value;
}

function parseDepositActivation(obj: JsonObject, path: string): number {
  const value = numberOrDefault(
    obj,
    "deposit-activation",
    defaultCardanoChainConfig.depositActivation,
    path,
  );
  if (value < 0) {
    throw new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}:\n  deposit-activation must be non-negative, but is ${value}`,
      path,
      "chain.deposit-activation",
    );
  }
  return value;
}

function parseCardanoChainConfig(obj: JsonObject, path: string): CardanoChainConfig {
  checkUnknownKeys(
    obj,
    [
      "mode",
      "network",
      "hydra-scripts-tx-id",
      "cardano-signing-key",
      "cardano-verification-keys",
      "start-chain-from",
      "contestation-period",
      "deposit-period",
      "deposit-activation",
      "unsynced-period",
      "backend",
    ],
    path,
    "chain",
  );
  const hydraScriptsTxId = parseHydraScripts(obj, path);
  const cardanoSigningKey = stringOrDefault(
    obj,
    "cardano-signing-key",
    defaultCardanoChainConfig.cardanoSigningKey,
    path,
  );
  const cardanoVerificationKeys = optionalStringList(obj, "cardano-verification-keys", path) ?? [];
  const rawStart = optionalString(obj, "start-chain-from", path);
  const startChainFrom = rawStart === null ? null : chainPointField(rawStart, "chain.start-chain-from", path);
  const contestationPeriod = parseContestationPeriod(obj, path);
  const depositPeriod = parseDepositPeriod(obj, path);
  const depositActivation = parseDepositActivation(obj, path);
  const unsyncedPeriod = optionalNumber(obj, "unsynced-period", path);
  const rawBackend = optionalValue(obj, "backend", path, "backend");
  const chainBackendOptions =
    rawBackend === null
      ? defaultCardanoChainConfig.chainBackendOptions
      : parseChainBackend(rawBackend, path);
  return {
    kind: "cardano",
    hydraScriptsTxId,
    cardanoSigningKey,
    cardanoVerificationKeys,
    startChainFrom,
    contestationPeriod,
    depositPeriod,
    depositActivation,
    unsyncedPeriod,
    chainBackendOptions,
  };
}

function parseOfflineChainConfig(obj: JsonObject, path: string): OfflineChainConfig {
  checkUnknownKeys(obj, ["mode", "offline-head-seed", "initial-utxo", "ledger-genesis"], path, "chain");
  const mSeed = optionalString(obj, "offline-head-seed", path);
  if (mSeed === null) {
    throw new ConfigYamlError(
      "invalid_value",
      `Failed to parse config file ${path}:\n  offline mode requires 'offline-head-seed'`,
      path,
      "chain.offline-head-seed",
    );
  }
  let offlineHeadSeed: string;
  try {
    offlineHeadSeed = parseHeadSeedHex(mSeed, "chain.offline-head-seed");
  } catch (error) {
    throw wrapOptionsError(error, path, "chain.offline-head-seed");
  }
  const initialUTxOFile = stringOrDefault(obj, "initial-utxo", "utxo.json", path);
  const ledgerGenesisFile = optionalString(obj, "ledger-genesis", path);
  return { kind: "offline", offlineHeadSeed, initialUTxOFile, ledgerGenesisFile };
}

export function parseChainConfig(value: unknown, path: string): ChainConfig {
  const obj = asObject(value, "chain", path);
  const mode = stringOrDefault(obj, "mode", "cardano", path);
  if (mode === "cardano") return parseCardanoChainConfig(obj, path);
  if (mode === "offline") return parseOfflineChainConfig(obj, path);
  throw new ConfigYamlError(
    "invalid_value",
    `Failed to parse config file ${path}:\n  Unknown chain mode '${mode}'. Expected 'cardano' or 'offline'.`,
    path,
    "chain",
  );
}

// ---------------------------------------------------------------------------
// Top-level RunOptions parser (Hydra.Config.parseRunOptions)
// ---------------------------------------------------------------------------

const TOP_LEVEL_KEYS = [
  "quiet",
  "node-id",
  "listen",
  "advertise",
  "peers",
  "api-host",
  "api-port",
  "tls-cert",
  "tls-key",
  "monitoring-host",
  "monitoring-port",
  "hydra-signing-key",
  "hydra-verification-keys",
  "persistence-dir",
  "persistence-rotate-after",
  "chain",
  "ledger-protocol-parameters",
  "use-system-etcd",
  "api-transaction-timeout",
] as const;

function parseRunOptionsValue(value: unknown, path: string): {
  options: RunOptions;
  entries: PeerEntry[];
} {
  const obj = asObject(value, "RunOptions", path);
  checkUnknownKeys(obj, TOP_LEVEL_KEYS, path, "RunOptions");

  const quiet = boolOrDefault(obj, "quiet", false, path);
  const verbosity: Verbosity = quiet
    ? { kind: "Quiet" }
    : { kind: "Verbose", component: "HydraNode" };
  const nodeId = stringOrDefault(obj, "node-id", "hydra-node-1", path);
  const listenRaw = stringOrDefault(obj, "listen", "0.0.0.0:5001", path);
  const listen = hostField(listenRaw, "listen", path);
  const advertiseRaw = optionalString(obj, "advertise", path);
  const advertise = advertiseRaw === null ? null : hostField(advertiseRaw, "advertise", path);
  const peersRaw = optionalValue(obj, "peers", path, "peers");
  let peerValues: unknown[] = [];
  if (peersRaw !== null) {
    if (!Array.isArray(peersRaw)) {
      throw new ConfigYamlError(
        "invalid_value",
        `Failed to parse config file ${path}:\n  'peers' must be a list, got ${describe(peersRaw)}`,
        path,
        "peers",
      );
    }
    peerValues = peersRaw;
  }
  const entries = peerValues.map((entry) => parsePeerEntry(entry, path));
  const hydraVerificationKeys = optionalStringList(obj, "hydra-verification-keys", path) ?? [];
  const apiHostRaw = stringOrDefault(obj, "api-host", "127.0.0.1", path);
  const apiHost = ipField(apiHostRaw, "api-host", path);
  const apiPort = portField(numberOrDefault(obj, "api-port", 4001, path), "api-port", path);
  const tlsCertPath = optionalString(obj, "tls-cert", path);
  const tlsKeyPath = optionalString(obj, "tls-key", path);
  const monitoringHostRaw = stringOrDefault(obj, "monitoring-host", "127.0.0.1", path);
  const monitoringHost = ipField(monitoringHostRaw, "monitoring-host", path);
  const rawMonitoringPort = optionalNumber(obj, "monitoring-port", path);
  const monitoringPort =
    rawMonitoringPort === null ? null : portField(rawMonitoringPort, "monitoring-port", path);
  const hydraSigningKey = stringOrDefault(obj, "hydra-signing-key", "hydra.sk", path);
  const persistenceDir = stringOrDefault(obj, "persistence-dir", "./", path);
  const rawRotateAfter = optionalNumber(obj, "persistence-rotate-after", path);
  let persistenceRotateAfter: number | null = null;
  if (rawRotateAfter !== null) {
    if (!Number.isInteger(rawRotateAfter) || rawRotateAfter <= 0) {
      throw new ConfigYamlError(
        "invalid_value",
        `Failed to parse config file ${path}:\n  'persistence-rotate-after' must be a positive integer, got ${rawRotateAfter}`,
        path,
        "persistence-rotate-after",
      );
    }
    persistenceRotateAfter = rawRotateAfter;
  }
  const rawChain = optionalValue(obj, "chain", path, "chain");
  const chainConfig =
    rawChain === null ? defaultRunOptions.chainConfig : parseChainConfig(rawChain, path);
  const ledgerProtocolParams = stringOrDefault(
    obj,
    "ledger-protocol-parameters",
    defaultLedgerConfig.cardanoLedgerProtocolParametersFile,
    path,
  );
  const ledgerConfig: LedgerConfig = { cardanoLedgerProtocolParametersFile: ledgerProtocolParams };
  const useSystemEtcd = boolOrDefault(obj, "use-system-etcd", false, path);
  const apiTransactionTimeout = numberOrDefault(
    obj,
    "api-transaction-timeout",
    defaultRunOptions.apiTransactionTimeout,
    path,
  );
  return {
    options: {
      verbosity,
      nodeId,
      listen,
      advertise,
      peers: [],
      apiHost,
      apiPort,
      tlsCertPath,
      tlsKeyPath,
      monitoringHost,
      monitoringPort,
      hydraSigningKey,
      hydraVerificationKeys,
      persistenceDir,
      persistenceRotateAfter,
      chainConfig,
      ledgerConfig,
      whichEtcd: useSystemEtcd ? "SystemEtcd" : "EmbeddedEtcd",
      apiTransactionTimeout,
    },
    entries,
  };
}

// ---------------------------------------------------------------------------
// Path resolution + self filtering (Hydra.Config resolvePaths/addRemotePeers)
// ---------------------------------------------------------------------------

function resolveRelative(dir: string, path: string): string {
  if (isAbsolute(path)) return path;
  if (dir === "/") return `/${path}`;
  const trimmed = dir.replace(/\/+$/, "");
  if (trimmed === "") return path;
  return `${trimmed}/${path}`;
}

/** `Hydra.Config.resolvePaths`: make relative file paths absolute against the config dir. */
export function resolvePaths(dir: string, options: RunOptions): RunOptions {
  const resolve = (path: string): string => resolveRelative(dir, path);
  const resolveChain = (chain: ChainConfig): ChainConfig => {
    if (chain.kind === "cardano") {
      const backend =
        chain.chainBackendOptions.kind === "direct"
          ? {
              ...chain.chainBackendOptions,
              nodeSocket: resolve(chain.chainBackendOptions.nodeSocket),
            }
          : {
              ...chain.chainBackendOptions,
              projectPath: resolve(chain.chainBackendOptions.projectPath),
            };
      return {
        ...chain,
        cardanoSigningKey: resolve(chain.cardanoSigningKey),
        cardanoVerificationKeys: chain.cardanoVerificationKeys.map(resolve),
        chainBackendOptions: backend,
      };
    }
    return {
      ...chain,
      initialUTxOFile: resolve(chain.initialUTxOFile),
      ledgerGenesisFile: chain.ledgerGenesisFile === null ? null : resolve(chain.ledgerGenesisFile),
    };
  };
  return {
    ...options,
    hydraSigningKey: resolve(options.hydraSigningKey),
    hydraVerificationKeys: options.hydraVerificationKeys.map(resolve),
    tlsCertPath: options.tlsCertPath === null ? null : resolve(options.tlsCertPath),
    tlsKeyPath: options.tlsKeyPath === null ? null : resolve(options.tlsKeyPath),
    persistenceDir: resolve(options.persistenceDir),
    ledgerConfig: {
      cardanoLedgerProtocolParametersFile: resolve(
        options.ledgerConfig.cardanoLedgerProtocolParametersFile,
      ),
    },
    chainConfig: resolveChain(options.chainConfig),
  };
}

function isWildcard(h: string): boolean {
  return h === "0.0.0.0" || h === "::" || h === "*";
}

function isLoopback(h: string): boolean {
  return h === "127.0.0.1" || h === "localhost" || h === "::1";
}

/** `Hydra.Config.isSelfAddress` (same matching table as ConfigSpec). */
export function isSelfAddress(listen: Host, advertise: Host | null, peer: Host): boolean {
  if (advertise !== null) {
    return advertise.port === peer.port && advertise.hostname === peer.hostname;
  }
  return (
    listen.port === peer.port &&
    (listen.hostname === peer.hostname ||
      (isWildcard(listen.hostname) && isLoopback(peer.hostname)) ||
      (isLoopback(listen.hostname) && isLoopback(peer.hostname)))
  );
}

function ordNubHosts(hosts: readonly Host[]): Host[] {
  const seen = new Set<string>();
  const out: Host[] = [];
  for (const h of hosts) {
    const key = showHost(h);
    if (!seen.has(key)) {
      seen.add(key);
      out.push(h);
    }
  }
  return out;
}

/**
 * `Hydra.Config.addRemotePeers`: filter peers matching the final listen/advertise
 * (including their co-located keys), dedup addresses, inject signing-peer keys.
 */
export function addRemotePeers(dir: string, entries: readonly PeerEntry[], opts: RunOptions): RunOptions {
  const all: PeerEntry[] = [
    ...entries,
    ...opts.peers.map((h): PeerEntry => ({ kind: "observer", host: h })),
  ];
  const remote = all.filter((entry) => !isSelfAddress(opts.listen, opts.advertise, peerHost(entry)));
  const peers = ordNubHosts(remote.map(peerHost));
  const signing = remote.filter(
    (entry): entry is Extract<PeerEntry, { kind: "signing" }> => entry.kind === "signing",
  );
  const hydraKeys = signing.map((entry) => resolveRelative(dir, entry.hydraVerificationKey));
  const cardanoKeys = signing.map((entry) => resolveRelative(dir, entry.cardanoVerificationKey));
  const hydraVerificationKeys = [...hydraKeys, ...opts.hydraVerificationKeys];
  let chainConfig = opts.chainConfig;
  if (cardanoKeys.length > 0 && chainConfig.kind === "cardano") {
    chainConfig = {
      ...chainConfig,
      cardanoVerificationKeys: [...cardanoKeys, ...chainConfig.cardanoVerificationKeys],
    };
  }
  return { ...opts, peers, hydraVerificationKeys, chainConfig };
}

// ---------------------------------------------------------------------------
// Loading + merging
// ---------------------------------------------------------------------------

function loadConfigWith(
  path: string,
  merge: (options: RunOptions) => RunOptions,
  pathDir: string,
): RunOptions {
  const value = decodeYamlFile(path);
  const parsed = parseRunOptionsValue(value, path);
  const resolved = resolvePaths(pathDir, parsed.options);
  let merged: RunOptions;
  try {
    merged = merge(resolved);
  } catch (error) {
    if (error instanceof OptionsError) {
      throw new OptionsError(error.code, `Failed to parse config file ${path}: ${error.message}`, error.option);
    }
    throw error;
  }
  return addRemotePeers(pathDir, parsed.entries, merged);
}

/** `Hydra.Config.loadConfig`: YAML file -> RunOptions (no CLI overrides). */
export function loadConfig(path: string): RunOptions {
  const pathDir = pathDirname(path);
  return loadConfigWith(path, (options) => options, pathDir);
}

/** `Hydra.Config.loadConfigWithOverrides`: YAML + CLI overrides merged per Config.hs. */
export function loadConfigWithOverrides(path: string, overrides: RunOptionsOverrides): RunOptions {
  const pathDir = pathDirname(path);
  return loadConfigWith(
    path,
    (options) => {
      const merged = applyRunOptionsOverrides(options, overrides);
      if (!merged.ok) {
        throw new OptionsError("override_conflict", merged.error);
      }
      return merged.value;
    },
    pathDir,
  );
}

function pathDirname(path: string): string {
  const slash = path.lastIndexOf("/");
  if (slash < 0) return ".";
  if (slash === 0) return "/";
  return path.slice(0, slash);
}

// ---------------------------------------------------------------------------
// Rendering (GET /config document; Hydra.Config.renderConfig)
// ---------------------------------------------------------------------------

function renderChainPoint(point: ChainPoint): string {
  if (point.kind === "genesis") return "0";
  return `${point.slot}.${point.headerHash}`;
}

function renderBackend(backend: ChainBackendOptions): Record<string, unknown> {
  if (backend.kind === "direct") {
    const out: Record<string, unknown> = {
      mode: "direct",
      "node-socket": backend.nodeSocket,
    };
    if (backend.networkId.type === "Mainnet") {
      out.mainnet = true;
    } else {
      out["testnet-magic"] = backend.networkId.magic;
    }
    return out;
  }
  return {
    mode: "blockfrost",
    "project-path": backend.projectPath,
    "base-url": backend.baseUrl,
  };
}

function renderChainConfig(chain: ChainConfig): Record<string, unknown> {
  if (chain.kind === "cardano") {
    const out: Record<string, unknown> = {
      mode: "cardano",
      "cardano-signing-key": chain.cardanoSigningKey,
      "cardano-verification-keys": [...chain.cardanoVerificationKeys],
      "contestation-period": chain.contestationPeriod,
      "deposit-period": chain.depositPeriod,
      "deposit-activation": chain.depositActivation,
      "unsynced-period": chain.unsyncedPeriod,
      backend: renderBackend(chain.chainBackendOptions),
    };
    if (chain.startChainFrom !== null) {
      out["start-chain-from"] = renderChainPoint(chain.startChainFrom);
    }
    if (chain.hydraScriptsTxId.length > 0) {
      out["hydra-scripts-tx-id"] = [...chain.hydraScriptsTxId];
    }
    return out;
  }
  const out: Record<string, unknown> = {
    mode: "offline",
    "offline-head-seed": chain.offlineHeadSeed,
    "initial-utxo": chain.initialUTxOFile,
  };
  if (chain.ledgerGenesisFile !== null) {
    out["ledger-genesis"] = chain.ledgerGenesisFile;
  }
  return out;
}

/** `Hydra.Config.renderConfig`: effective RunOptions as kebab-case JSON (GET /config). */
export function renderConfig(options: RunOptions): Record<string, unknown> {
  const out: Record<string, unknown> = {
    "node-id": options.nodeId,
    quiet: options.verbosity.kind === "Quiet",
    listen: showHost(options.listen),
    "api-host": options.apiHost,
    "api-port": options.apiPort,
    "monitoring-host": options.monitoringHost,
    "hydra-signing-key": options.hydraSigningKey,
    "hydra-verification-keys": [...options.hydraVerificationKeys],
    peers: options.peers.map(showHost),
    "persistence-dir": options.persistenceDir,
    "ledger-protocol-parameters":
      options.ledgerConfig.cardanoLedgerProtocolParametersFile,
    "use-system-etcd": options.whichEtcd === "SystemEtcd",
    "api-transaction-timeout": options.apiTransactionTimeout,
    chain: renderChainConfig(options.chainConfig),
  };
  if (options.advertise !== null) out.advertise = showHost(options.advertise);
  if (options.monitoringPort !== null) out["monitoring-port"] = options.monitoringPort;
  if (options.tlsCertPath !== null) out["tls-cert"] = options.tlsCertPath;
  if (options.tlsKeyPath !== null) out["tls-key"] = options.tlsKeyPath;
  if (options.persistenceRotateAfter !== null) {
    out["persistence-rotate-after"] = options.persistenceRotateAfter;
  }
  return out;
}
