/**
 * Hydra API ServerOutput / ClientMessage codecs (slice 35).
 *
 * Ports `hydra-node/src/Hydra/API/ServerOutput.hs`,
 * `Hydra.API.ServerOutputFilter` and `Hydra.API.WireFormat` at pin 3432926:
 *
 * - `TimedServerOutput` JSON merges `seq` and `timestamp` into the inner
 *   `ServerOutput` JSON object; CBOR is the flat generic-tagged envelope
 *   `TimedServerOutput seq time output`.
 * - `Greetings` JSON is `tagSingleConstructors` + `omitNothingFields`; CBOR
 *   carries the `Greetings` tag, the fields in declaration order and the
 *   `Environment` / `NetworkInfo` generic layouts.
 * - `InvalidInput` is `{tag, reason, input}`; CBOR is `InvalidInput` + text +
 *   text.
 * - `txContainsAddr` narrows only `SnapshotConfirmed`: empty confirmed passes,
 *   otherwise a tx must pay to the address or be signed by its payment key.
 * - `?snapshot-utxo=no` empties the snapshot UTxO: JSON drops the `utxo` key,
 *   CBOR keeps an empty UTxO map.
 */
import { bytesToHex, Party } from "../crypto/hydraKeys.ts";
import {
  Address,
  type ConwayTxBody,
  type ConwayTxOut,
  type ConwayTxWitnessSet,
} from "@harmoniclabs/cardano-ledger-ts";
import { decodeLedgerTx, type LedgerTx } from "../ledger/applyTx.ts";
import {
  HeadId,
  decodeContestationPeriod,
  decodeDepositPeriod,
  decodeHeadId,
  decodeMultiSignature,
  decodeParty,
  decodeSnapshotNumber,
  decodeSnapshotVersion,
  decodeTx,
  decodeTxId,
  writeContestationPeriod,
  writeDepositPeriod,
  writeHeadId,
  writeHeadParameters,
  writeMultiSignature,
  writeParty,
  writeSnapshotNumber,
  writeSnapshotVersion,
  writeTx,
  writeTxId,
  type HeadParameters,
  type MultiSignature,
  type SnapshotNumber,
  type Tx,
  type TxId,
} from "../wire/headTypes.ts";
import {
  decodeConfirmedSnapshot,
  decodeSnapshot,
  writeConfirmedSnapshot,
  writeSnapshot,
  writeSnapshotUTxO,
  type ConfirmedSnapshot,
  type Snapshot,
  type SnapshotUTxO,
} from "../wire/snapshot.ts";
import {
  CborWriter,
  encodeWith,
  readTagText,
  readText as readCborText,
  readUInt64,
  readBytes,
  readMaybe as readCborMaybe,
} from "../wire/encoding.ts";
import {
  FlatTokenReader,
  decodeChainSlot,
  decodeDecommitInvalidReason,
  decodeFanoutProgressMode,
  decodeHost,
  decodeNodeState,
  decodeOnChainId,
  decodeProtocolVersion,
  decodeStallReason,
  decodeUtcTime,
  decodeValidationError,
  encodeFlatList,
  readListFlat,
  readMaybeFlat,
  readUtxo,
  writeChainSlot,
  writeDecommitInvalidReason,
  writeFanoutProgressMode,
  writeHeadState,
  writeHost,
  writeNodeState,
  writeOnChainId,
  writeProtocolVersion,
  writeStallReason,
  writeUtcTime,
  writeValidationError,
  type HeadState,
  type NodeState,
} from "../headLogic/state.ts";
import {
  hostToString,
  utcTimeFromIsoString,
  utcTimeToIsoString,
  chainPointAtGenesis,
  type ChainPoint,
  type ChainSlot,
  type DecommitInvalidReason,
  type HeadSeed,
  type Host,
  type NominalDiffTime,
  OnChainId as TypesOnChainId,
  type ProtocolVersion,
  type StallReason,
  type TrackedDeposit,
  type UtcTime,
  type ValidationError,
} from "../headLogic/types.ts";
import type {
  ApiTimedServerOutput,
  ApiServerOutput,
  FanoutProgressMode,
} from "../node/node.ts";
import {
  ApiEncodingError,
  apiConfirmedSnapshotJson,
  apiHeadParametersJson,
  apiHeadStateJson,
  apiPartyJson,
  apiPostTxErrorJson,
  apiSideLoadFailureJson,
  apiSnapshotJson,
  apiTransactionEnvelopeJson,
  apiUtxoJson,
  decodeApiUtxoJson,
  decodeConfirmedSnapshotJson,
  decodeTxJsonBody,
  stringifyApiJson,
  type ApiEncoding,
  type ApiJson,
} from "./encoding.ts";
import {
  clientInputToApiJson,
  encodeClientInputCbor,
} from "./clientInput.ts";
import type {
  ClientInput,
  ClientMessage,
  PostChainTx,
  PostTxError,
  SideLoadRequirementFailure,
} from "../headLogic/types.ts";

// ---------------------------------------------------------------------------
// Query configuration (WSServer.hs)
// ---------------------------------------------------------------------------

export type UtxoInSnapshot = "with" | "without";

export type AddressFilter =
  | { readonly kind: "with"; readonly address: string }
  | { readonly kind: "without" };

export interface ServerOutputConfig {
  readonly utxoInSnapshot: UtxoInSnapshot;
  readonly addressInTx: AddressFilter;
  readonly encoding: ApiEncoding;
}

export interface WsQueryConfig extends ServerOutputConfig {
  readonly history: boolean;
}

export function parseQueryPairs(raw: string): Array<readonly [string, string | null]> {
  // WSServer.queryParamsOf: parseQuery . dropWhile (/= '?'). A malformed
  // percent-escape yields no parameters (the old modern-uri parser threw).
  let search = raw;
  const qIdx = search.indexOf("?");
  if (qIdx >= 0) search = search.slice(qIdx + 1);
  if (search === "") return [];
  const pairs: Array<readonly [string, string | null]> = [];
  for (const part of search.split("&")) {
    if (part === "") continue;
    const eq = part.indexOf("=");
    let rawKey = eq >= 0 ? part.slice(0, eq) : part;
    let rawVal: string | null = eq >= 0 ? part.slice(eq + 1) : null;
    try {
      rawKey = decodeURIComponent(rawKey.replace(/\+/g, " "));
      if (rawVal !== null) rawVal = decodeURIComponent(rawVal.replace(/\+/g, " "));
    } catch {
      return [];
    }
    pairs.push([rawKey, rawVal]);
  }
  return pairs;
}

export function serverOutputConfigFromQuery(rawQuery: string): ServerOutputConfig {
  const pairs = parseQueryPairs(rawQuery);
  const utxoInSnapshot = pairs.some(([k, v]) => k === "snapshot-utxo" && v === "no")
    ? "without"
    : "with";
  const encoding: ApiEncoding = pairs.some(([k, v]) => k === "encoding" && v === "cbor")
    ? "cbor"
    : "json";
  let address: string | null = null;
  for (const [k, v] of pairs) {
    if (k === "address" && v !== null && v !== "" && address === null) {
      address = v;
    }
  }
  return {
    utxoInSnapshot,
    addressInTx: address === null ? { kind: "without" } : { kind: "with", address },
    encoding,
  };
}

export function wsQueryConfigFromQuery(rawQuery: string): WsQueryConfig {
  const base = serverOutputConfigFromQuery(rawQuery);
  const pairs = parseQueryPairs(rawQuery);
  return {
    ...base,
    history: pairs.some(([k, v]) => k === "history" && v === "yes"),
  };
}

// ---------------------------------------------------------------------------
// ServerOutputFilter (txContainsAddr)
// ---------------------------------------------------------------------------

function txOutAddressString(out: ConwayTxOut): string | null {
  const address = (out as unknown as { address?: Address }).address;
  if (address === undefined || address === null) return null;
  if (address.type === "byron") return null;
  return address.toString();
}

function bodyOutputs(body: ConwayTxBody): readonly ConwayTxOut[] {
  const outputs = (body as unknown as { outputs?: unknown }).outputs;
  return Array.isArray(outputs) ? (outputs as readonly ConwayTxOut[]) : [];
}

function witnessKeyHashes(witnesses: ConwayTxWitnessSet): string[] {
  const out: string[] = [];
  const vkeys = (witnesses as unknown as { vkeyWitnesses?: unknown }).vkeyWitnesses;
  if (Array.isArray(vkeys)) {
    for (const witness of vkeys as Array<{ vkey?: { hash?: { toString(): string } } }>) {
      const hash = witness.vkey?.hash?.toString();
      if (typeof hash === "string") out.push(hash.toLowerCase());
    }
  }
  return out;
}

function parsedKeyHash(address: string): string | null {
  try {
    const parsed = Address.fromString(address);
    if (parsed.type === "byron") return null;
    if (Number(parsed.paymentCreds.type) !== 0) return null;
    const hash = parsed.paymentCreds.hash as unknown as { toString(): string };
    return hash.toString().toLowerCase();
  } catch {
    return null;
  }
}

function txMatchesAddress(ledgerTx: LedgerTx, address: string): boolean {
  for (const out of bodyOutputs(ledgerTx.body)) {
    if (txOutAddressString(out) === address) return true;
  }
  const payHash = parsedKeyHash(address);
  if (payHash === null) return false;
  return witnessKeyHashes(ledgerTx.witnesses).includes(payHash);
}

/** Whether a transaction pays to the address or is signed by its payment key. */
export function txContainsAddress(txBytes: Tx, address: string): boolean {
  if (address === "") return false;
  let ledger: LedgerTx;
  try {
    ledger = decodeLedgerTx(txBytes);
  } catch {
    return false;
  }
  return txMatchesAddress(ledger, address);
}

/**
 * ServerOutputFilter.serverOutputFilter:
 * `SnapshotConfirmed` confirms no tx -> passes; otherwise any confirmed tx
 * matching the address passes. Every other output passes.
 */
export function txContainsAddr(timed: ApiTimedServerOutput, address: string): boolean {
  if (timed.output.tag !== "SnapshotConfirmed") return true;
  const confirmed = timed.output.snapshot.confirmed;
  if (confirmed.length === 0) return true;
  return confirmed.some((tx) => txContainsAddress(tx, address));
}

/** Per-connection address filter over TimedServerOutput / ClientMessage. */
export function addressFilterPassesOutput(
  config: ServerOutputConfig,
  timed: ApiTimedServerOutput,
): boolean {
  if (config.addressInTx.kind === "without") return true;
  return txContainsAddr(timed, config.addressInTx.address);
}

// ---------------------------------------------------------------------------
// Snapshot UTxO inclusion (prepareServerOutput / handleUtxoInclusionTyped)
// ---------------------------------------------------------------------------

function emptySnapshotUtxo(snap: Snapshot): Snapshot {
  return { ...snap, utxo: [] };
}

export function handleUtxoInclusionTyped(
  config: ServerOutputConfig,
  timed: ApiTimedServerOutput,
): ApiTimedServerOutput {
  if (config.utxoInSnapshot === "with") return timed;
  if (timed.output.tag !== "SnapshotConfirmed") return timed;
  const out = timed.output;
  return {
    ...timed,
    output: { ...out, snapshot: emptySnapshotUtxo(out.snapshot) },
  };
}

// ---------------------------------------------------------------------------
// JSON encoding (ServerOutput.hs generic ToJSON + TimedServerOutput overlay)
// ---------------------------------------------------------------------------

function naturalJson(value: bigint): ApiJson {
  return value;
}

function nominalDiffJson(picos: NominalDiffTime): ApiJson {
  const sec = picos / 1_000_000_000_000n;
  const frac = picos % 1_000_000_000_000n;
  if (frac === 0n) {
    if (sec >= -9007199254740991n && sec <= 9007199254740991n) return Number(sec);
    return sec;
  }
  const sign = sec < 0n || picos < 0n ? "-" : "";
  const absSec = sec < 0n ? -sec : sec;
  const absFrac = frac < 0n ? -frac : frac;
  const fracText = absFrac.toString().padStart(12, "0").replace(/0+$/, "");
  const num = Number(`${sign}${absSec.toString()}.${fracText}`);
  return num;
}

function nominalDiffFromJson(value: unknown, label: string): bigint {
  if (typeof value === "bigint") return value * 1_000_000_000_000n;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new ApiEncodingError(`${label}: invalid NominalDiffTime`);
    return BigInt(Math.round(value * 1_000_000_000_000));
  }
  if (typeof value === "string") {
    const neg = value.startsWith("-");
    const clean = neg ? value.slice(1) : value;
    const [intPart = "0", fracPart = ""] = clean.split(".");
    if (!/^\d+$/.test(intPart) || !/^\d*$/.test(fracPart)) {
      throw new ApiEncodingError(`${label}: invalid NominalDiffTime ${value}`);
    }
    const frac = BigInt(fracPart.padEnd(12, "0").slice(0, 12));
    const picos = BigInt(intPart) * 1_000_000_000_000n + frac;
    return neg ? -picos : picos;
  }
  throw new ApiEncodingError(`${label}: invalid NominalDiffTime`);
}

function headIdJson(headId: HeadId): ApiJson {
  return headId.toHex().toLowerCase();
}

function hostJson(host: Host): ApiJson {
  return { hostname: host.hostname, port: host.port };
}

function validationErrorJson(err: ValidationError): ApiJson {
  return { reason: err.reason };
}

function fanoutModeJson(mode: FanoutProgressMode): ApiJson {
  return mode;
}

function decommitReasonJson(reason: DecommitInvalidReason): ApiJson {
  switch (reason.kind) {
    case "DecommitTxInvalid":
      return {
        tag: "DecommitTxInvalid",
        localUTxO: apiUtxoJson(reason.localUTxO),
        validationError: validationErrorJson(reason.validationError),
      };
    case "DecommitAlreadyInFlight":
      return {
        tag: "DecommitAlreadyInFlight",
        otherDecommitTxId: bytesToHex(reason.otherDecommitTxId),
      };
    case "DepositInFlight":
      return {
        tag: "DepositInFlight",
        depositTxId: bytesToHex(reason.depositTxId),
        commitUTxO: apiUtxoJson(reason.commitUTxO),
      };
  }
}

function depositsToApiJson(deposits: ReadonlyMap<string, TrackedDeposit>): ApiJson {
  const out: Record<string, unknown> = {};
  const keys = [...deposits.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const key of keys) {
    const tracked = deposits.get(key)!;
    const dep = tracked.deposit;
    const depositJson: Record<string, unknown> = {
      headId: dep.headId.toHex().toLowerCase(),
      deposited: apiUtxoJson(dep.deposited),
      created: utcTimeToIsoString(dep.created),
      deadline: utcTimeToIsoString(dep.deadline),
      status: { tag: dep.status },
    };
    out[key.toLowerCase()] = {
      deposit: depositJson,
      recordedAt: naturalJson(tracked.recordedAt),
      consumedAt: tracked.consumedAt === null ? null : naturalJson(tracked.consumedAt),
    };
  }
  return out as ApiJson;
}

function apiNodeStateJson(node: NodeState): ApiJson {
  return {
    tag: node.kind,
    headState: apiHeadStateJson(node.headState),
    deposits: depositsToApiJson(node.deposits),
    chainPointTime: {
      currentSlot: naturalJson(node.chainPointTime.currentSlot),
      currentChainTime: utcTimeToIsoString(node.chainPointTime.currentChainTime),
      drift: nominalDiffJson(node.chainPointTime.drift),
    },
  };
}

function onChainIdHex(id: { bytes: Uint8Array } | string | Uint8Array): string {
  if (typeof id === "string") return id.toLowerCase();
  if (id instanceof Uint8Array) return bytesToHex(id).toLowerCase();
  return bytesToHex(id.bytes).toLowerCase();
}

/** Resolve `?snapshot-utxo=no`: drop the snapshot `utxo` key from JSON. */
export function removeSnapshotUtxo(json: ApiJson): ApiJson {
  if (json === null || typeof json !== "object" || Array.isArray(json)) return json;
  const obj = json as Record<string, unknown>;
  const snapshotValue = obj["snapshot"];
  if (snapshotValue === null || typeof snapshotValue !== "object" || Array.isArray(snapshotValue)) {
    return json;
  }
  const snapObj = snapshotValue as Record<string, unknown>;
  const { utxo: _drop, ...restSnap } = snapObj;
  return { ...obj, snapshot: restSnap } as ApiJson;
}

function normalizeZeroLovelace(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(normalizeZeroLovelace);
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(obj)) {
      const normalised = normalizeZeroLovelace(item);
      if (key === "lovelace" && (item === 0 || item === 0n)) continue;
      out[key] = normalised;
    }
    return out;
  }
  return value;
}

/** Inner ServerOutput JSON object (api.yaml ServerOutput properties). */
export function serverOutputToApiJson(output: ApiServerOutput): ApiJson {
  return normalizeZeroLovelace(serverOutputObjectJson(output)) as ApiJson;
}

function serverOutputObjectJson(output: ApiServerOutput): ApiJson {
  switch (output.tag) {
    case "NetworkConnected":
      return { tag: "NetworkConnected" };
    case "NetworkDisconnected":
      return { tag: "NetworkDisconnected" };
    case "NetworkVersionMismatch":
      return {
        tag: "NetworkVersionMismatch",
        ourVersion: naturalJson(output.ourVersion),
        theirVersion: output.theirVersion === null ? null : naturalJson(output.theirVersion),
      };
    case "NetworkBroadcastStalled":
      return {
        tag: "NetworkBroadcastStalled",
        pendingBroadcasts: naturalJson(output.pendingBroadcasts),
        stallReason: output.stallReason,
      };
    case "NetworkBroadcastResumed":
      return { tag: "NetworkBroadcastResumed" };
    case "NetworkClusterIDMismatch":
      return {
        tag: "NetworkClusterIDMismatch",
        clusterPeers: output.clusterPeers,
        misconfiguredPeers: output.misconfiguredPeers,
      };
    case "PeerConnected":
      return { tag: "PeerConnected", peer: hostJson(output.peer) };
    case "PeerDisconnected":
      return { tag: "PeerDisconnected", peer: hostJson(output.peer) };
    case "HeadIsOpen":
      return {
        tag: "HeadIsOpen",
        headId: headIdJson(output.headId),
        parties: output.parties.map((party) => apiPartyJson(party)),
      };
    case "HeadIsClosed":
      return {
        tag: "HeadIsClosed",
        headId: headIdJson(output.headId),
        snapshotNumber: naturalJson(output.snapshotNumber),
        contestationDeadline: utcTimeToIsoString(output.contestationDeadline),
      };
    case "HeadIsContested":
      return {
        tag: "HeadIsContested",
        headId: headIdJson(output.headId),
        snapshotNumber: naturalJson(output.snapshotNumber),
        contestationDeadline: utcTimeToIsoString(output.contestationDeadline),
      };
    case "ReadyToFanout":
      return { tag: "ReadyToFanout", headId: headIdJson(output.headId) };
    case "HeadPartiallyFannedOut":
      return {
        tag: "HeadPartiallyFannedOut",
        headId: headIdJson(output.headId),
        distributedUTxO: apiUtxoJson(output.distributedUTxO),
        remainingUTxO: apiUtxoJson(output.remainingUTxO),
        fanoutMode: fanoutModeJson(output.fanoutMode),
      };
    case "HeadIsFinalized":
      return {
        tag: "HeadIsFinalized",
        headId: headIdJson(output.headId),
        finalizedUTxO: apiUtxoJson(output.finalizedUTxO),
      };
    case "TxValid":
      return {
        tag: "TxValid",
        headId: headIdJson(output.headId),
        transactionId: bytesToHex(output.transactionId),
      };
    case "TxInvalid":
      return {
        tag: "TxInvalid",
        headId: headIdJson(output.headId),
        utxo: apiUtxoJson(output.utxo),
        transaction: apiTransactionEnvelopeJson(output.transaction),
        validationError: validationErrorJson(output.validationError),
      };
    case "SnapshotConfirmed":
      return {
        tag: "SnapshotConfirmed",
        headId: headIdJson(output.headId),
        snapshot: apiSnapshotJson(output.snapshot),
        signatures: {
          multiSignature: output.signatures.signatures.map((sig) => bytesToHex(sig)),
        },
      };
    case "IgnoredHeadInitializing":
      return {
        tag: "IgnoredHeadInitializing",
        headId: headIdJson(output.headId),
        contestationPeriod: naturalJson(output.contestationPeriod),
        parties: output.parties.map((party) => apiPartyJson(party)),
        participants: output.participants.map((id) => onChainIdHex(id)),
      };
    case "DecommitRequested":
      return {
        tag: "DecommitRequested",
        headId: headIdJson(output.headId),
        decommitTx: apiTransactionEnvelopeJson(output.decommitTx),
        utxoToDecommit: apiUtxoJson(output.utxoToDecommit),
      };
    case "DecommitInvalid":
      return {
        tag: "DecommitInvalid",
        headId: headIdJson(output.headId),
        decommitTx: apiTransactionEnvelopeJson(output.decommitTx),
        decommitInvalidReason: decommitReasonJson(output.decommitInvalidReason),
      };
    case "DecommitApproved":
      return {
        tag: "DecommitApproved",
        headId: headIdJson(output.headId),
        decommitTxId: bytesToHex(output.decommitTxId),
        utxoToDecommit: apiUtxoJson(output.utxoToDecommit),
      };
    case "DecommitFinalized":
      return {
        tag: "DecommitFinalized",
        headId: headIdJson(output.headId),
        distributedUTxO: apiUtxoJson(output.distributedUTxO),
      };
    case "CommitRecorded":
      return {
        tag: "CommitRecorded",
        headId: headIdJson(output.headId),
        utxoToCommit: apiUtxoJson(output.utxoToCommit),
        pendingDeposit: bytesToHex(output.pendingDeposit),
        deadline: utcTimeToIsoString(output.deadline),
      };
    case "DepositActivated":
      return {
        tag: "DepositActivated",
        headId: headIdJson(output.headId),
        depositTxId: bytesToHex(output.depositTxId),
        deadline: utcTimeToIsoString(output.deadline),
        chainTime: utcTimeToIsoString(output.chainTime),
      };
    case "DepositExpired":
      return {
        tag: "DepositExpired",
        headId: headIdJson(output.headId),
        depositTxId: bytesToHex(output.depositTxId),
        deadline: utcTimeToIsoString(output.deadline),
        chainTime: utcTimeToIsoString(output.chainTime),
      };
    case "CommitApproved":
      return {
        tag: "CommitApproved",
        headId: headIdJson(output.headId),
        utxoToCommit: apiUtxoJson(output.utxoToCommit),
      };
    case "CommitFinalized":
      return {
        tag: "CommitFinalized",
        headId: headIdJson(output.headId),
        depositTxId: bytesToHex(output.depositTxId),
      };
    case "CommitRecovered":
      return {
        tag: "CommitRecovered",
        headId: headIdJson(output.headId),
        recoveredUTxO: apiUtxoJson(output.recoveredUTxO),
        recoveredTxId: bytesToHex(output.recoveredTxId),
      };
    case "SnapshotSideLoaded":
      return {
        tag: "SnapshotSideLoaded",
        headId: headIdJson(output.headId),
        snapshotNumber: naturalJson(output.snapshotNumber),
      };
    case "EventLogRotated":
      return {
        tag: "EventLogRotated",
        checkpoint: apiNodeStateJson(output.checkpoint),
      };
    case "NodeUnsynced":
      return {
        tag: "NodeUnsynced",
        chainSlot: naturalJson(output.chainSlot),
        chainTime: utcTimeToIsoString(output.chainTime),
        drift: nominalDiffJson(output.drift),
      };
    case "NodeSynced":
      return {
        tag: "NodeSynced",
        chainSlot: naturalJson(output.chainSlot),
        chainTime: utcTimeToIsoString(output.chainTime),
        drift: nominalDiffJson(output.drift),
      };
    default: {
      const exhaustive: never = output;
      throw new ApiEncodingError(`ServerOutput: unknown tag ${String(exhaustive)}`);
    }
  }
}

/** `TimedServerOutput` JSON overlay: ServerOutput + `seq` + `timestamp`. */
export function timedServerOutputToApiJson(timed: ApiTimedServerOutput): ApiJson {
  const base = serverOutputToApiJson(timed.output);
  const obj = base as Record<string, unknown>;
  return {
    ...obj,
    seq: naturalJson(timed.seq),
    timestamp: utcTimeToIsoString(timed.time),
  } as ApiJson;
}

/** `prepareServerOutput` JSON: applies the snapshot-utxo display policy. */
export function prepareServerOutputJson(
  config: ServerOutputConfig,
  timed: ApiTimedServerOutput,
): ApiJson {
  const typed = handleUtxoInclusionTyped(config, timed);
  const json = timedServerOutputToApiJson(typed);
  if (config.utxoInSnapshot === "without" && timed.output.tag === "SnapshotConfirmed") {
    return removeSnapshotUtxo(json);
  }
  return json;
}

/** `prepareServerOutput` JSON serialised text. */
export function prepareServerOutputText(
  config: ServerOutputConfig,
  timed: ApiTimedServerOutput,
): string {
  return stringifyApiJson(prepareServerOutputJson(config, timed));
}

// ---------------------------------------------------------------------------
// JSON decoding (golden ServerOutput samples -> internal structures)
// ---------------------------------------------------------------------------

function requireObj(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new ApiEncodingError(`${label}: expected JSON object`);
  }
  return value as Record<string, unknown>;
}

function reqStr(obj: Record<string, unknown>, key: string, label: string): string {
  const v = obj[key];
  if (typeof v !== "string") throw new ApiEncodingError(`${label}.${key}: expected string`);
  return v;
}

function reqNatural(obj: Record<string, unknown>, key: string, label: string): bigint {
  const v = obj[key];
  if (typeof v === "bigint") return v;
  if (typeof v === "number" && Number.isInteger(v) && v >= 0) return BigInt(v);
  if (typeof v === "string" && /^[0-9]+$/.test(v)) return BigInt(v);
  throw new ApiEncodingError(`${label}.${key}: expected non-negative integer`);
}

function reqHex(obj: Record<string, unknown>, key: string, label: string, bytes?: number): string {
  const text = reqStr(obj, key, label);
  if (!/^[0-9a-fA-F]*$/.test(text) || text.length % 2 !== 0) {
    throw new ApiEncodingError(`${label}.${key}: invalid base16 string`);
  }
  const out = text.toLowerCase();
  if (bytes !== undefined && out.length !== bytes * 2) {
    throw new ApiEncodingError(`${label}.${key}: expected ${bytes} byte(s)`);
  }
  return out;
}

function decodeHeadIdJson(obj: Record<string, unknown>, key: string, label: string): HeadId {
  const hex = reqHex(obj, key, label);
  if (hex.length === 0) throw new ApiEncodingError(`${label}.${key}: empty head id`);
  return HeadId.fromHex(hex);
}

function decodeTxIdJson(obj: Record<string, unknown>, key: string, label: string): TxId {
  const hex = reqHex(obj, key, label, 32);
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

function decodePartyJson(value: unknown, label: string): Party {
  const obj = requireObj(value, label);
  const vkey = reqStr(obj, "vkey", label);
  return new Party(vkey);
}

function decodeParties(value: unknown, label: string): Party[] {
  if (!Array.isArray(value)) throw new ApiEncodingError(`${label}: expected array`);
  return value.map((item, i) => decodePartyJson(item, `${label}[${i}]`));
}

function decodeParticipants(value: unknown, label: string): TypesOnChainId[] {
  if (!Array.isArray(value)) throw new ApiEncodingError(`${label}: expected array`);
  return value.map((item, i) => {
    if (typeof item !== "string") throw new ApiEncodingError(`${label}[${i}]: expected hex string`);
    return new TypesOnChainId(Uint8Array.from(Buffer.from(item.replace(/^0x/, ""), "hex")));
  });
}

function decodeValidationErrorJson(value: unknown, label: string): ValidationError {
  if (typeof value === "string") return { reason: value };
  const obj = requireObj(value, label);
  return { reason: reqStr(obj, "reason", label) };
}

function decodeDecommitReasonJson(value: unknown, label: string): DecommitInvalidReason {
  const obj = requireObj(value, label);
  const tag = reqStr(obj, "tag", label);
  switch (tag) {
    case "DecommitTxInvalid":
      return {
        kind: "DecommitTxInvalid",
        localUTxO: decodeApiUtxoJson(obj["localUTxO"], `${label}.localUTxO`),
        validationError: decodeValidationErrorJson(obj["validationError"], `${label}.validationError`),
      };
    case "DecommitAlreadyInFlight":
      return {
        kind: "DecommitAlreadyInFlight",
        otherDecommitTxId: decodeTxIdJson(obj, "otherDecommitTxId", label),
      };
    case "DepositInFlight":
      return {
        kind: "DepositInFlight",
        depositTxId: decodeTxIdJson(obj, "depositTxId", label),
        commitUTxO: decodeApiUtxoJson(obj["commitUTxO"], `${label}.commitUTxO`),
      };
    default:
      throw new ApiEncodingError(`${label}: unknown DecommitInvalidReason tag ${tag}`);
  }
}

function decodeHeadStatusJson(value: unknown, label: string): HeadStatus {
  const s = reqStr({ value }, "value", label);
  if (s === "Idle" || s === "Open" || s === "Closed" || s === "FanoutPossible" || s === "FanningOut") {
    return s;
  }
  throw new ApiEncodingError(`${label}: invalid HeadStatus ${s}`);
}

// HeadStatus type is declared in ServerOutput.hs; kept local for Greetings.
export type HeadStatus = "Idle" | "Open" | "Closed" | "FanoutPossible" | "FanningOut";

function decodeChainPointJson(value: unknown): ChainPoint | null {
  if (value === null || value === undefined) return null;
  if (typeof value === "string") {
    if (value === "genesis" || value === "ChainPointAtGenesis" || value === "Genesis") {
      return chainPointAtGenesis;
    }
    throw new ApiEncodingError(`ChainPoint: invalid ${value}`);
  }
  const obj = requireObj(value, "ChainPoint");
  const slotRaw = obj["slot"];
  const slot = typeof slotRaw === "bigint" ? slotRaw : BigInt(Number(slotRaw));
  const hashHex = reqStr(obj, "hash", "ChainPoint");
  return {
    kind: "ChainPoint",
    slot,
    hash: Uint8Array.from(Buffer.from(hashHex, "hex")),
  };
}

function decodeNodeStateJson(value: unknown, label: string): NodeState {
  const obj = requireObj(value, label);
  const tag = reqStr(obj, "tag", label);
  if (tag !== "NodeInSync" && tag !== "NodeCatchingUp") {
    throw new ApiEncodingError(`${label}: unknown NodeState tag ${tag}`);
  }
  const headRaw = requireObj(obj["headState"], `${label}.headState`);
  const hsTag = reqStr(headRaw, "tag", `${label}.headState`);
  let headState: HeadState;
  if (hsTag === "Idle") {
    const contents = requireObj(headRaw["contents"], `${label}.headState.contents`);
    const chainObj = requireObj(contents["chainState"], `${label}.headState.contents.chainState`);
    headState = {
      kind: "Idle",
      state: {
        kind: "IdleState",
        chainState: {
          recordedAt: decodeChainPointJson(chainObj["recordedAt"]),
          spendableUTxO: decodeApiUtxoJson(chainObj["spendableUTxO"], `${label}.spendableUTxO`),
        },
      },
    };
  } else if (hsTag === "Finalized") {
    const contents = requireObj(headRaw["contents"], `${label}.headState.contents`);
    const chainObj = requireObj(contents["chainState"], `${label}.headState.contents.chainState`);
    headState = {
      kind: "Finalized",
      state: {
        kind: "FinalizedState",
        headId: HeadId.fromHex(reqStr(contents, "headId", `${label}.headId`)),
        chainState: {
          recordedAt: decodeChainPointJson(chainObj["recordedAt"]),
          spendableUTxO: decodeApiUtxoJson(chainObj["spendableUTxO"], `${label}.spendableUTxO`),
        },
      },
    };
  } else {
    throw new ApiEncodingError(`${label}.headState: unsupported HeadState tag ${hsTag}`);
  }
  const depositsRaw = requireObj(obj["deposits"], `${label}.deposits`);
  const deposits = new Map<string, TrackedDeposit>();
  for (const [key, raw] of Object.entries(depositsRaw)) {
    const dep = requireObj(raw, `${label}.deposits.${key}`);
    const depositRaw = requireObj(dep["deposit"], `${label}.deposits.${key}.deposit`);
    const recordedAt = reqNatural(dep, "recordedAt", `${label}.deposits.${key}`);
    const consumedRaw = dep["consumedAt"];
    const consumedAt = consumedRaw === null || consumedRaw === undefined ? null : BigInt(Number(consumedRaw));
    const headId = HeadId.fromHex(reqStr(depositRaw, "headId", `${label}.deposit`));
    const deposited = decodeApiUtxoJson(depositRaw["deposited"], `${label}.deposit.deposited`);
    const created = utcTimeFromIsoString(reqStr(depositRaw, "created", `${label}.deposit`));
    const deadline = utcTimeFromIsoString(reqStr(depositRaw, "deadline", `${label}.deposit`));
    const statusField = depositRaw["status"];
    const statusRaw =
      typeof statusField === "string"
        ? statusField
        : reqStr(requireObj(statusField, `${label}.deposit.status`), "tag", `${label}.deposit.status`);
    const normalizedStatus = statusRaw === "Unknown" ? "Inactive" : statusRaw;
    if (normalizedStatus !== "Inactive" && normalizedStatus !== "Active" && normalizedStatus !== "Expired") {
      throw new ApiEncodingError(`${label}.deposit.status: invalid ${statusRaw}`);
    }
    deposits.set(key.toLowerCase(), {
      deposit: { headId, deposited, created, deadline, status: normalizedStatus },
      recordedAt,
      consumedAt,
    });
  }
  const cptRaw = requireObj(obj["chainPointTime"], `${label}.chainPointTime`);
  const chainPointTime = {
    currentSlot: reqNatural(cptRaw, "currentSlot", `${label}.chainPointTime`),
    currentChainTime: utcTimeFromIsoString(reqStr(cptRaw, "currentChainTime", `${label}.chainPointTime`)),
    drift: nominalDiffFromJson(cptRaw["drift"], `${label}.chainPointTime.drift`),
  };
  return { kind: tag, headState, deposits, chainPointTime } as NodeState;
}

/** Decode one ServerOutput JSON object (requires all required api.yaml fields). */
export function serverOutputFromApiJson(raw: unknown, label = "ServerOutput"): ApiServerOutput {
  const obj = requireObj(raw, label);
  const tag = reqStr(obj, "tag", label);
  switch (tag) {
    case "NetworkConnected":
      return { tag: "NetworkConnected" };
    case "NetworkDisconnected":
      return { tag: "NetworkDisconnected" };
    case "NetworkVersionMismatch": {
      const theirRaw = obj["theirVersion"];
      return {
        tag: "NetworkVersionMismatch",
        ourVersion: reqNatural(obj, "ourVersion", label),
        theirVersion:
          theirRaw === null || theirRaw === undefined
            ? null
            : typeof theirRaw === "bigint"
              ? theirRaw
              : BigInt(Number(theirRaw)),
      };
    }
    case "NetworkBroadcastStalled":
      return {
        tag: "NetworkBroadcastStalled",
        pendingBroadcasts: reqNatural(obj, "pendingBroadcasts", label),
        stallReason: decodeStallReasonString(reqStr(obj, "stallReason", label), label),
      };
    case "NetworkBroadcastResumed":
      return { tag: "NetworkBroadcastResumed" };
    case "NetworkClusterIDMismatch":
      return {
        tag: "NetworkClusterIDMismatch",
        clusterPeers: reqStr(obj, "clusterPeers", label),
        misconfiguredPeers: reqStr(obj, "misconfiguredPeers", label),
      };
    case "PeerConnected":
      return { tag: "PeerConnected", peer: decodeHostJson(obj["peer"], `${label}.peer`) };
    case "PeerDisconnected":
      return { tag: "PeerDisconnected", peer: decodeHostJson(obj["peer"], `${label}.peer`) };
    case "HeadIsOpen":
      return {
        tag: "HeadIsOpen",
        headId: decodeHeadIdJson(obj, "headId", label),
        parties: decodeParties(obj["parties"], `${label}.parties`),
      };
    case "HeadIsClosed":
      return {
        tag: "HeadIsClosed",
        headId: decodeHeadIdJson(obj, "headId", label),
        snapshotNumber: reqNatural(obj, "snapshotNumber", label),
        contestationDeadline: utcTimeFromIsoString(reqStr(obj, "contestationDeadline", label)),
      };
    case "HeadIsContested":
      return {
        tag: "HeadIsContested",
        headId: decodeHeadIdJson(obj, "headId", label),
        snapshotNumber: reqNatural(obj, "snapshotNumber", label),
        contestationDeadline: utcTimeFromIsoString(reqStr(obj, "contestationDeadline", label)),
      };
    case "ReadyToFanout":
      return { tag: "ReadyToFanout", headId: decodeHeadIdJson(obj, "headId", label) };
    case "HeadPartiallyFannedOut":
      return {
        tag: "HeadPartiallyFannedOut",
        headId: decodeHeadIdJson(obj, "headId", label),
        distributedUTxO: decodeApiUtxoJson(obj["distributedUTxO"], `${label}.distributedUTxO`),
        remainingUTxO: decodeApiUtxoJson(obj["remainingUTxO"], `${label}.remainingUTxO`),
        fanoutMode: decodeFanoutModeJson(reqStr(obj, "fanoutMode", label), label),
      };
    case "HeadIsFinalized":
      return {
        tag: "HeadIsFinalized",
        headId: decodeHeadIdJson(obj, "headId", label),
        finalizedUTxO: decodeApiUtxoJson(obj["finalizedUTxO"], `${label}.finalizedUTxO`),
      };
    case "TxValid":
      return {
        tag: "TxValid",
        headId: decodeHeadIdJson(obj, "headId", label),
        transactionId: decodeTxIdJson(obj, "transactionId", label),
      };
    case "TxInvalid":
      return {
        tag: "TxInvalid",
        headId: decodeHeadIdJson(obj, "headId", label),
        utxo: decodeApiUtxoJson(obj["utxo"], `${label}.utxo`),
        transaction: decodeTxJsonBody(obj["transaction"], `${label}.transaction`),
        validationError: decodeValidationErrorJson(
          obj["validationError"],
          `${label}.validationError`,
        ),
      };
    case "SnapshotConfirmed": {
      const sigRaw = obj["signatures"];
      const wrapped = {
        tag: "ConfirmedSnapshot",
        snapshot: obj["snapshot"],
        signatures: sigRaw,
      };
      const decoded = decodeConfirmedSnapshotJson(wrapped);
      if (decoded.kind !== "ConfirmedSnapshot") {
        throw new ApiEncodingError(`${label}: expected ConfirmedSnapshot`);
      }
      return {
        tag: "SnapshotConfirmed",
        headId: decodeHeadIdJson(obj, "headId", label),
        snapshot: decoded.snapshot,
        signatures: decoded.signatures,
      };
    }
    case "IgnoredHeadInitializing":
      return {
        tag: "IgnoredHeadInitializing",
        headId: decodeHeadIdJson(obj, "headId", label),
        contestationPeriod: reqNatural(obj, "contestationPeriod", label),
        parties: decodeParties(obj["parties"], `${label}.parties`),
        participants: decodeParticipants(obj["participants"], `${label}.participants`),
      };
    case "DecommitRequested":
      return {
        tag: "DecommitRequested",
        headId: decodeHeadIdJson(obj, "headId", label),
        decommitTx: decodeTxJsonBody(obj["decommitTx"], `${label}.decommitTx`),
        utxoToDecommit: decodeApiUtxoJson(obj["utxoToDecommit"], `${label}.utxoToDecommit`),
      };
    case "DecommitInvalid":
      return {
        tag: "DecommitInvalid",
        headId: decodeHeadIdJson(obj, "headId", label),
        decommitTx: decodeTxJsonBody(obj["decommitTx"], `${label}.decommitTx`),
        decommitInvalidReason: decodeDecommitReasonJson(
          obj["decommitInvalidReason"],
          `${label}.decommitInvalidReason`,
        ),
      };
    case "DecommitApproved":
      return {
        tag: "DecommitApproved",
        headId: decodeHeadIdJson(obj, "headId", label),
        decommitTxId: decodeTxIdJson(obj, "decommitTxId", label),
        utxoToDecommit: decodeApiUtxoJson(obj["utxoToDecommit"], `${label}.utxoToDecommit`),
      };
    case "DecommitFinalized":
      return {
        tag: "DecommitFinalized",
        headId: decodeHeadIdJson(obj, "headId", label),
        distributedUTxO: decodeApiUtxoJson(obj["distributedUTxO"], `${label}.distributedUTxO`),
      };
    case "CommitRecorded":
      return {
        tag: "CommitRecorded",
        headId: decodeHeadIdJson(obj, "headId", label),
        utxoToCommit: decodeApiUtxoJson(obj["utxoToCommit"], `${label}.utxoToCommit`),
        pendingDeposit: decodeTxIdJson(obj, "pendingDeposit", label),
        deadline: utcTimeFromIsoString(reqStr(obj, "deadline", label)),
      };
    case "DepositActivated":
      return {
        tag: "DepositActivated",
        headId: decodeHeadIdJson(obj, "headId", label),
        depositTxId: decodeTxIdJson(obj, "depositTxId", label),
        deadline: utcTimeFromIsoString(reqStr(obj, "deadline", label)),
        chainTime: utcTimeFromIsoString(reqStr(obj, "chainTime", label)),
      };
    case "DepositExpired":
      return {
        tag: "DepositExpired",
        headId: decodeHeadIdJson(obj, "headId", label),
        depositTxId: decodeTxIdJson(obj, "depositTxId", label),
        deadline: utcTimeFromIsoString(reqStr(obj, "deadline", label)),
        chainTime: utcTimeFromIsoString(reqStr(obj, "chainTime", label)),
      };
    case "CommitApproved":
      return {
        tag: "CommitApproved",
        headId: decodeHeadIdJson(obj, "headId", label),
        utxoToCommit: decodeApiUtxoJson(obj["utxoToCommit"], `${label}.utxoToCommit`),
      };
    case "CommitFinalized":
      return {
        tag: "CommitFinalized",
        headId: decodeHeadIdJson(obj, "headId", label),
        depositTxId: decodeTxIdJson(obj, "depositTxId", label),
      };
    case "CommitRecovered":
      return {
        tag: "CommitRecovered",
        headId: decodeHeadIdJson(obj, "headId", label),
        recoveredUTxO: decodeApiUtxoJson(obj["recoveredUTxO"], `${label}.recoveredUTxO`),
        recoveredTxId: decodeTxIdJson(obj, "recoveredTxId", label),
      };
    case "SnapshotSideLoaded":
      return {
        tag: "SnapshotSideLoaded",
        headId: decodeHeadIdJson(obj, "headId", label),
        snapshotNumber: reqNatural(obj, "snapshotNumber", label),
      };
    case "EventLogRotated":
      return {
        tag: "EventLogRotated",
        checkpoint: decodeNodeStateJson(obj["checkpoint"], `${label}.checkpoint`),
      };
    case "NodeUnsynced":
      return {
        tag: "NodeUnsynced",
        chainSlot: reqNatural(obj, "chainSlot", label),
        chainTime: utcTimeFromIsoString(reqStr(obj, "chainTime", label)),
        drift: nominalDiffFromJson(obj["drift"], `${label}.drift`),
      };
    case "NodeSynced":
      return {
        tag: "NodeSynced",
        chainSlot: reqNatural(obj, "chainSlot", label),
        chainTime: utcTimeFromIsoString(reqStr(obj, "chainTime", label)),
        drift: nominalDiffFromJson(obj["drift"], `${label}.drift`),
      };
    default:
      throw new ApiEncodingError(`${label}: unknown ServerOutput tag "${tag}"`);
  }
}

function decodeStallReasonString(value: string, label: string): StallReason {
  if (value === "NoProgress" || value === "BacklogFull") return value;
  throw new ApiEncodingError(`${label}: invalid StallReason ${value}`);
}

function decodeFanoutModeJson(value: string, label: string): FanoutProgressMode {
  if (value === "AutoFanningOut" || value === "AwaitingFanoutSelection") return value;
  throw new ApiEncodingError(`${label}: invalid FanoutProgressMode ${value}`);
}

function decodeHostJson(value: unknown, label: string): Host {
  const obj = requireObj(value, label);
  const hostname = reqStr(obj, "hostname", label);
  const portRaw = obj["port"];
  if (typeof portRaw !== "number" && typeof portRaw !== "bigint") {
    throw new ApiEncodingError(`${label}.port: expected number`);
  }
  return { hostname, port: Number(portRaw) };
}

/** Decode a TimedServerOutput JSON object (ServerOutput fields + seq/timestamp). */
export function timedServerOutputFromApiJson(raw: unknown, label = "TimedServerOutput"): ApiTimedServerOutput {
  const obj = requireObj(raw, label);
  requireObj(obj, label);
  // TimedServerOutput.parseJSON re-parses the same object as ServerOutput.
  const output = serverOutputFromApiJson(obj, label);
  const seq = reqNatural(obj, "seq", label);
  const timestamp = reqStr(obj, "timestamp", label);
  return { seq, time: utcTimeFromIsoString(timestamp), output };
}

// ---------------------------------------------------------------------------
// Greetings / EnvironmentView / NetworkInfo
// ---------------------------------------------------------------------------

export interface ApiEnvironmentView {
  readonly party: Party;
  readonly otherParties: readonly Party[];
  readonly participants: readonly TypesOnChainId[];
  readonly contestationPeriod: bigint; // seconds
  readonly depositPeriod: bigint; // seconds
  readonly depositActivation: bigint; // seconds
  readonly unsyncedPeriod: bigint; // seconds
  readonly configuredPeers: string;
}

export interface ApiNetworkInfo {
  readonly networkConnected: boolean;
  readonly broadcastStall: StallReason | null;
  readonly peersInfo: ReadonlyMap<string, boolean> | Readonly<Record<string, boolean>>;
}

export interface ApiGreetings {
  readonly me: Party;
  readonly headStatus: HeadStatus;
  readonly hydraHeadId: HeadId | null;
  readonly snapshotUtxo: SnapshotUTxO | null;
  readonly hydraNodeVersion: string;
  readonly env: ApiEnvironmentView;
  readonly networkInfo: ApiNetworkInfo;
  readonly chainSyncedStatus: "InSync" | "CatchingUp";
  readonly currentSlot: ChainSlot;
}

export interface ApiInvalidInput {
  readonly reason: string;
  readonly input: string;
}

function peersEntries(info: ApiNetworkInfo): Array<[string, boolean]> {
  if (info.peersInfo instanceof Map) {
    return [...info.peersInfo.entries()];
  }
  const rec = info.peersInfo as Record<string, boolean>;
  return Object.keys(rec).map((k) => [k, rec[k] ?? false]);
}

function networkInfoJson(info: ApiNetworkInfo): ApiJson {
  const peers: Record<string, ApiJson> = {};
  for (const [host, status] of peersEntries(info)) {
    peers[host] = status;
  }
  return {
    networkConnected: info.networkConnected,
    broadcastStall: info.broadcastStall,
    peersInfo: peers,
  };
}

export function environmentViewJson(env: ApiEnvironmentView): ApiJson {
  return {
    party: apiPartyJson(env.party),
    otherParties: env.otherParties.map((p) => apiPartyJson(p)),
    participants: env.participants.map((p) => onChainIdHex(p)),
    contestationPeriod: naturalJson(env.contestationPeriod),
    depositPeriod: naturalJson(env.depositPeriod),
    depositActivation: naturalJson(env.depositActivation),
    unsyncedPeriod: naturalJson(env.unsyncedPeriod),
    configuredPeers: env.configuredPeers,
  };
}

export function greetingsToApiJson(g: ApiGreetings): ApiJson {
  return normalizeZeroLovelace(greetingsObjectJson(g)) as ApiJson;
}

function greetingsObjectJson(g: ApiGreetings): ApiJson {
  const out: Record<string, unknown> = {
    tag: "Greetings",
    me: apiPartyJson(g.me),
    headStatus: g.headStatus,
    hydraNodeVersion: g.hydraNodeVersion,
    env: environmentViewJson(g.env),
    networkInfo: networkInfoJson(g.networkInfo),
    chainSyncedStatus: g.chainSyncedStatus,
    currentSlot: naturalJson(g.currentSlot),
  };
  if (g.hydraHeadId !== null) out["hydraHeadId"] = headIdJson(g.hydraHeadId);
  if (g.snapshotUtxo !== null) out["snapshotUtxo"] = apiUtxoJson(g.snapshotUtxo);
  return out as ApiJson;
}

export function greetingsJsonText(g: ApiGreetings): string {
  return stringifyApiJson(greetingsToApiJson(g));
}

export function greetingsFromApiJson(raw: unknown, label = "Greetings"): ApiGreetings {
  const obj = requireObj(raw, label);
  if (reqStr(obj, "tag", label) !== "Greetings") {
    throw new ApiEncodingError(`${label}: expected tag Greetings`);
  }
  const envObj = requireObj(obj["env"], `${label}.env`);
  const env: ApiEnvironmentView = {
    party: decodePartyJson(envObj["party"], `${label}.env.party`),
    otherParties: decodeParties(envObj["otherParties"], `${label}.env.otherParties`),
    participants: decodeParticipants(envObj["participants"], `${label}.env.participants`),
    contestationPeriod: reqNatural(envObj, "contestationPeriod", `${label}.env`),
    depositPeriod: reqNatural(envObj, "depositPeriod", `${label}.env`),
    depositActivation: reqNatural(envObj, "depositActivation", `${label}.env`),
    unsyncedPeriod: reqNatural(envObj, "unsyncedPeriod", `${label}.env`),
    configuredPeers: reqStr(envObj, "configuredPeers", `${label}.env`),
  };
  const netObj = requireObj(obj["networkInfo"], `${label}.networkInfo`);
  const peersObj = requireObj(netObj["peersInfo"], `${label}.networkInfo.peersInfo`);
  const peers = new Map<string, boolean>();
  for (const [k, v] of Object.entries(peersObj)) peers.set(k, Boolean(v));
  const stallRaw = netObj["broadcastStall"];
  const networkInfo: ApiNetworkInfo = {
    networkConnected: Boolean(netObj["networkConnected"]),
    broadcastStall:
      stallRaw === null || stallRaw === undefined
        ? null
        : decodeStallReasonString(String(stallRaw), `${label}.networkInfo.broadcastStall`),
    peersInfo: peers,
  };
  const hydraHeadIdRaw = obj["hydraHeadId"];
  const hydraHeadId =
    hydraHeadIdRaw === null || hydraHeadIdRaw === undefined
      ? null
      : HeadId.fromHex(String(hydraHeadIdRaw).toLowerCase());
  const snapRaw = obj["snapshotUtxo"];
  const snapshotUtxo =
    snapRaw === null || snapRaw === undefined
      ? null
      : decodeApiUtxoJson(snapRaw, `${label}.snapshotUtxo`);
  const syncedRaw = reqStr(obj, "chainSyncedStatus", label);
  if (syncedRaw !== "InSync" && syncedRaw !== "CatchingUp") {
    throw new ApiEncodingError(`${label}: invalid synced status ${syncedRaw}`);
  }
  return {
    me: decodePartyJson(obj["me"], `${label}.me`),
    headStatus: decodeHeadStatusJson(obj["headStatus"], `${label}.headStatus`),
    hydraHeadId,
    snapshotUtxo,
    hydraNodeVersion: reqStr(obj, "hydraNodeVersion", label),
    env,
    networkInfo,
    chainSyncedStatus: syncedRaw,
    currentSlot: reqNatural(obj, "currentSlot", label),
  };
}

export function invalidInputToApiJson(inp: ApiInvalidInput): ApiJson {
  return { tag: "InvalidInput", reason: inp.reason, input: inp.input };
}

export function invalidInputJsonText(inp: ApiInvalidInput): string {
  return stringifyApiJson(invalidInputToApiJson(inp));
}

// ---------------------------------------------------------------------------
// ClientMessage JSON (Hydra.API.ClientMessage)
// ---------------------------------------------------------------------------

function postChainTxToApiJson(tx: PostChainTx): ApiJson {
  switch (tx.kind) {
    case "InitTx":
      return {
        tag: "InitTx",
        participants: tx.participants.map((p) => onChainIdHex(p)),
        headParameters: apiHeadParametersJson(tx.headParameters),
      };
    case "IncrementTx":
      return {
        tag: "IncrementTx",
        headId: tx.headId.toHex().toLowerCase(),
        headSeed: tx.headSeed.toHex().toLowerCase(),
        headParameters: apiHeadParametersJson(tx.headParameters),
        incrementingSnapshot: apiConfirmedSnapshotJson(tx.incrementingSnapshot),
        depositTxId: bytesToHex(tx.depositTxId),
      };
    case "DecrementTx":
      return {
        tag: "DecrementTx",
        headId: tx.headId.toHex().toLowerCase(),
        headSeed: tx.headSeed.toHex().toLowerCase(),
        headParameters: apiHeadParametersJson(tx.headParameters),
        decrementingSnapshot: apiConfirmedSnapshotJson(tx.decrementingSnapshot),
      };
    case "CloseTx":
      return {
        tag: "CloseTx",
        headId: tx.headId.toHex().toLowerCase(),
        headParameters: apiHeadParametersJson(tx.headParameters),
        openVersion: naturalJson(tx.openVersion),
        closingSnapshot: apiConfirmedSnapshotJson(tx.closingSnapshot),
      };
    case "ContestTx":
      return {
        tag: "ContestTx",
        headId: tx.headId.toHex().toLowerCase(),
        headParameters: apiHeadParametersJson(tx.headParameters),
        openVersion: naturalJson(tx.openVersion),
        contestingSnapshot: apiConfirmedSnapshotJson(tx.contestingSnapshot),
      };
    case "RecoverTx":
      return {
        tag: "RecoverTx",
        headId: tx.headId.toHex().toLowerCase(),
        recoverTxId: bytesToHex(tx.recoverTxId),
        recoverUTxO: apiUtxoJson(tx.recoverUTxO),
        deadline: naturalJson(tx.deadline),
      };
    case "FanoutTx":
      return {
        tag: "FanoutTx",
        utxo: apiUtxoJson(tx.utxo),
        utxoToCommit: tx.utxoToCommit === null ? null : apiUtxoJson(tx.utxoToCommit),
        utxoToDecommit: tx.utxoToDecommit === null ? null : apiUtxoJson(tx.utxoToDecommit),
        headSeed: tx.headSeed.toHex().toLowerCase(),
        contestationDeadline: utcTimeToIsoString(tx.contestationDeadline),
      };
    case "PartialFanoutTx":
      return {
        tag: "PartialFanoutTx",
        utxoToDistribute: apiUtxoJson(tx.utxoToDistribute),
        utxoForProof: apiUtxoJson(tx.utxoForProof),
        headSeed: tx.headSeed.toHex().toLowerCase(),
        contestationDeadline: utcTimeToIsoString(tx.contestationDeadline),
      };
    case "FinalPartialFanoutTx":
      return {
        tag: "FinalPartialFanoutTx",
        utxoToDistribute: apiUtxoJson(tx.utxoToDistribute),
        headSeed: tx.headSeed.toHex().toLowerCase(),
        contestationDeadline: utcTimeToIsoString(tx.contestationDeadline),
      };
  }
}

export function clientMessageToApiJson(message: ClientMessage): ApiJson {
  return normalizeZeroLovelace(clientMessageObjectJson(message)) as ApiJson;
}

function clientMessageObjectJson(message: ClientMessage): ApiJson {
  switch (message.kind) {
    case "CommandFailed":
      return {
        tag: "CommandFailed",
        clientInput: clientInputToApiJson(message.clientInput),
        state: apiHeadStateJson(message.state as HeadState),
      };
    case "PostTxOnChainFailed":
      return {
        tag: "PostTxOnChainFailed",
        postChainTx: postChainTxToApiJson(message.postChainTx),
        postTxError: apiPostTxErrorJson(message.postTxError),
      };
    case "RejectedInputBecauseUnsynced":
      return {
        tag: "RejectedInputBecauseUnsynced",
        clientInput: clientInputToApiJson(message.clientInput),
        drift: nominalDiffJson(message.drift),
      };
    case "RejectedInputBecauseBroadcastStalled":
      return {
        tag: "RejectedInputBecauseBroadcastStalled",
        clientInput: clientInputToApiJson(message.clientInput),
        pendingBroadcasts: naturalJson(message.pendingBroadcasts),
        stallReason: message.stallReason,
      };
    case "SideLoadSnapshotRejected":
      return {
        tag: "SideLoadSnapshotRejected",
        clientInput: clientInputToApiJson(message.clientInput),
        requirementFailure: apiSideLoadFailureJson(message.requirementFailure),
      };
  }
}

export function clientMessageJsonText(message: ClientMessage): string {
  return stringifyApiJson(clientMessageToApiJson(message));
}

// ---------------------------------------------------------------------------
// CBOR encoding (generic-tagged wire format)
// ---------------------------------------------------------------------------

function writeCborBool(w: CborWriter, value: boolean): void {
  w.rawByte(value ? 0xf5 : 0xf4);
}

function writeMaybeProtocolVersion(
  w: CborWriter,
  value: ProtocolVersion | null,
): void {
  if (value === null) {
    w.arrayHeader(0);
  } else {
    w.arrayHeader(1);
    writeProtocolVersion(w, value);
  }
}

function writeServerOutputCbor(w: CborWriter, output: ApiServerOutput): void {
  switch (output.tag) {
    case "NetworkConnected":
      w.text("NetworkConnected");
      return;
    case "NetworkDisconnected":
      w.text("NetworkDisconnected");
      return;
    case "NetworkVersionMismatch":
      w.text("NetworkVersionMismatch");
      writeProtocolVersion(w, output.ourVersion);
      writeMaybeProtocolVersion(w, output.theirVersion);
      return;
    case "NetworkBroadcastStalled":
      w.text("NetworkBroadcastStalled");
      w.uint(output.pendingBroadcasts, "ServerOutput.pendingBroadcasts");
      writeStallReason(w, output.stallReason);
      return;
    case "NetworkBroadcastResumed":
      w.text("NetworkBroadcastResumed");
      return;
    case "NetworkClusterIDMismatch":
      w.text("NetworkClusterIDMismatch");
      w.text(output.clusterPeers);
      w.text(output.misconfiguredPeers);
      return;
    case "PeerConnected":
      w.text("PeerConnected");
      writeHost(w, output.peer);
      return;
    case "PeerDisconnected":
      w.text("PeerDisconnected");
      writeHost(w, output.peer);
      return;
    case "HeadIsOpen":
      w.text("HeadIsOpen");
      writeHeadId(w, output.headId);
      w.beginIndefArray();
      for (const party of output.parties) writeParty(w, party);
      w.endIndefArray();
      return;
    case "HeadIsClosed":
      w.text("HeadIsClosed");
      writeHeadId(w, output.headId);
      writeSnapshotNumber(w, output.snapshotNumber);
      writeUtcTime(w, output.contestationDeadline);
      return;
    case "HeadIsContested":
      w.text("HeadIsContested");
      writeHeadId(w, output.headId);
      writeSnapshotNumber(w, output.snapshotNumber);
      writeUtcTime(w, output.contestationDeadline);
      return;
    case "ReadyToFanout":
      w.text("ReadyToFanout");
      writeHeadId(w, output.headId);
      return;
    case "HeadPartiallyFannedOut":
      w.text("HeadPartiallyFannedOut");
      writeHeadId(w, output.headId);
      writeSnapshotUTxO(w, output.distributedUTxO);
      writeSnapshotUTxO(w, output.remainingUTxO);
      writeFanoutProgressMode(w, output.fanoutMode);
      return;
    case "HeadIsFinalized":
      w.text("HeadIsFinalized");
      writeHeadId(w, output.headId);
      writeSnapshotUTxO(w, output.finalizedUTxO);
      return;
    case "TxValid":
      w.text("TxValid");
      writeHeadId(w, output.headId);
      writeTxId(w, output.transactionId);
      return;
    case "TxInvalid":
      w.text("TxInvalid");
      writeHeadId(w, output.headId);
      writeSnapshotUTxO(w, output.utxo);
      writeTx(w, output.transaction);
      writeValidationError(w, output.validationError);
      return;
    case "SnapshotConfirmed":
      w.text("SnapshotConfirmed");
      writeHeadId(w, output.headId);
      writeSnapshot(w, output.snapshot);
      writeMultiSignature(w, output.signatures);
      return;
    case "IgnoredHeadInitializing":
      w.text("IgnoredHeadInitializing");
      writeHeadId(w, output.headId);
      writeContestationPeriod(w, output.contestationPeriod);
      w.beginIndefArray();
      for (const party of output.parties) writeParty(w, party);
      w.endIndefArray();
      w.beginIndefArray();
      for (const participant of output.participants) writeOnChainId(w, participant);
      w.endIndefArray();
      return;
    case "DecommitRequested":
      w.text("DecommitRequested");
      writeHeadId(w, output.headId);
      writeTx(w, output.decommitTx);
      writeSnapshotUTxO(w, output.utxoToDecommit);
      return;
    case "DecommitInvalid":
      w.text("DecommitInvalid");
      writeHeadId(w, output.headId);
      writeTx(w, output.decommitTx);
      writeDecommitInvalidReason(w, output.decommitInvalidReason);
      return;
    case "DecommitApproved":
      w.text("DecommitApproved");
      writeHeadId(w, output.headId);
      writeTxId(w, output.decommitTxId);
      writeSnapshotUTxO(w, output.utxoToDecommit);
      return;
    case "DecommitFinalized":
      w.text("DecommitFinalized");
      writeHeadId(w, output.headId);
      writeSnapshotUTxO(w, output.distributedUTxO);
      return;
    case "CommitRecorded":
      w.text("CommitRecorded");
      writeHeadId(w, output.headId);
      writeSnapshotUTxO(w, output.utxoToCommit);
      writeTxId(w, output.pendingDeposit);
      writeUtcTime(w, output.deadline);
      return;
    case "DepositActivated":
      w.text("DepositActivated");
      writeHeadId(w, output.headId);
      writeTxId(w, output.depositTxId);
      writeUtcTime(w, output.deadline);
      writeUtcTime(w, output.chainTime);
      return;
    case "DepositExpired":
      w.text("DepositExpired");
      writeHeadId(w, output.headId);
      writeTxId(w, output.depositTxId);
      writeUtcTime(w, output.deadline);
      writeUtcTime(w, output.chainTime);
      return;
    case "CommitApproved":
      w.text("CommitApproved");
      writeHeadId(w, output.headId);
      writeSnapshotUTxO(w, output.utxoToCommit);
      return;
    case "CommitFinalized":
      w.text("CommitFinalized");
      writeHeadId(w, output.headId);
      writeTxId(w, output.depositTxId);
      return;
    case "CommitRecovered":
      w.text("CommitRecovered");
      writeHeadId(w, output.headId);
      writeSnapshotUTxO(w, output.recoveredUTxO);
      writeTxId(w, output.recoveredTxId);
      return;
    case "SnapshotSideLoaded":
      w.text("SnapshotSideLoaded");
      writeHeadId(w, output.headId);
      writeSnapshotNumber(w, output.snapshotNumber);
      return;
    case "EventLogRotated":
      w.text("EventLogRotated");
      writeNodeState(w, output.checkpoint);
      return;
    case "NodeUnsynced":
      w.text("NodeUnsynced");
      writeChainSlot(w, output.chainSlot);
      writeUtcTime(w, output.chainTime);
      w.int(output.drift);
      return;
    case "NodeSynced":
      w.text("NodeSynced");
      writeChainSlot(w, output.chainSlot);
      writeUtcTime(w, output.chainTime);
      w.int(output.drift);
      return;
    default: {
      const exhaustive: never = output;
      throw new ApiEncodingError(`ServerOutput CBOR: unknown tag ${String(exhaustive)}`);
    }
  }
}

/** Encode a TimedServerOutput as generic-tagged CBOR (`TimedServerOutput seq time output`). */
export function encodeTimedServerOutputCbor(timed: ApiTimedServerOutput): Uint8Array {
  return encodeWith((w) => {
    w.text("TimedServerOutput");
    w.uint(timed.seq, "TimedServerOutput.seq");
    writeUtcTime(w, timed.time);
    writeServerOutputCbor(w, timed.output);
  });
}

/** `prepareServerOutput` CBOR: WithoutUTxO empties the snapshot UTxO in the typed value. */
export function prepareServerOutputCbor(
  config: ServerOutputConfig,
  timed: ApiTimedServerOutput,
): Uint8Array {
  return encodeTimedServerOutputCbor(handleUtxoInclusionTyped(config, timed));
}

/** Encode TimedServerOutput list (golden layout) — used by tests. */
export function encodeTimedServerOutputCborList(samples: readonly ApiTimedServerOutput[]): Uint8Array {
  return encodeWith((w) => {
    w.beginIndefArray();
    for (const sample of samples) {
      w.text("TimedServerOutput");
      w.uint(sample.seq, "TimedServerOutput.seq");
      writeUtcTime(w, sample.time);
      writeServerOutputCbor(w, sample.output);
    }
    w.endIndefArray();
  });
}

export function encodeServerOutputCborList(samples: readonly ApiServerOutput[]): Uint8Array {
  return encodeFlatList(samples, (w, output) => writeServerOutputCbor(w, output));
}

// ---------------------------------------------------------------------------
// CBOR decoding
// ---------------------------------------------------------------------------

function readProtocolVersionFlat(reader: FlatTokenReader, context: string): ProtocolVersion {
  return decodeProtocolVersion(reader, context);
}

function decodeServerOutputFlat(reader: FlatTokenReader, context = "ServerOutput"): ApiServerOutput {
  const tag = reader.readText(`${context}.tag`);
  switch (tag) {
    case "NetworkConnected":
      return { tag: "NetworkConnected" };
    case "NetworkDisconnected":
      return { tag: "NetworkDisconnected" };
    case "NetworkVersionMismatch":
      return {
        tag: "NetworkVersionMismatch",
        ourVersion: readProtocolVersionFlat(reader, `${context}.ourVersion`),
        theirVersion: readMaybeFlat(reader, `${context}.theirVersion`, (r) =>
          readProtocolVersionFlat(r, `${context}.theirVersion`),
        ),
      };
    case "NetworkBroadcastStalled":
      return {
        tag: "NetworkBroadcastStalled",
        pendingBroadcasts: reader.readUInt(`${context}.pendingBroadcasts`),
        stallReason: decodeStallReason(reader, `${context}.stallReason`),
      };
    case "NetworkBroadcastResumed":
      return { tag: "NetworkBroadcastResumed" };
    case "NetworkClusterIDMismatch":
      return {
        tag: "NetworkClusterIDMismatch",
        clusterPeers: reader.readText(`${context}.clusterPeers`),
        misconfiguredPeers: reader.readText(`${context}.misconfiguredPeers`),
      };
    case "PeerConnected":
      return { tag: "PeerConnected", peer: decodeHost(reader, `${context}.peer`) };
    case "PeerDisconnected":
      return { tag: "PeerDisconnected", peer: decodeHost(reader, `${context}.peer`) };
    case "HeadIsOpen":
      return {
        tag: "HeadIsOpen",
        headId: decodeHeadId(reader),
        parties: readListFlat(reader, `${context}.parties`, (r) => decodeParty(r)),
      };
    case "HeadIsClosed":
      return {
        tag: "HeadIsClosed",
        headId: decodeHeadId(reader),
        snapshotNumber: decodeSnapshotNumber(reader),
        contestationDeadline: decodeUtcTime(reader, `${context}.contestationDeadline`),
      };
    case "HeadIsContested":
      return {
        tag: "HeadIsContested",
        headId: decodeHeadId(reader),
        snapshotNumber: decodeSnapshotNumber(reader),
        contestationDeadline: decodeUtcTime(reader, `${context}.contestationDeadline`),
      };
    case "ReadyToFanout":
      return { tag: "ReadyToFanout", headId: decodeHeadId(reader) };
    case "HeadPartiallyFannedOut":
      return {
        tag: "HeadPartiallyFannedOut",
        headId: decodeHeadId(reader),
        distributedUTxO: readUtxo(reader, `${context}.distributedUTxO`),
        remainingUTxO: readUtxo(reader, `${context}.remainingUTxO`),
        fanoutMode: decodeFanoutProgressMode(reader, `${context}.fanoutMode`),
      };
    case "HeadIsFinalized":
      return {
        tag: "HeadIsFinalized",
        headId: decodeHeadId(reader),
        finalizedUTxO: readUtxo(reader, `${context}.finalizedUTxO`),
      };
    case "TxValid":
      return {
        tag: "TxValid",
        headId: decodeHeadId(reader),
        transactionId: decodeTxId(reader, `${context}.transactionId`),
      };
    case "TxInvalid":
      return {
        tag: "TxInvalid",
        headId: decodeHeadId(reader),
        utxo: readUtxo(reader, `${context}.utxo`),
        transaction: decodeTx(reader, `${context}.transaction`),
        validationError: decodeValidationError(reader, `${context}.validationError`),
      };
    case "SnapshotConfirmed":
      return {
        tag: "SnapshotConfirmed",
        headId: decodeHeadId(reader),
        snapshot: decodeSnapshot(reader),
        signatures: decodeMultiSignature(reader),
      };
    case "IgnoredHeadInitializing":
      return {
        tag: "IgnoredHeadInitializing",
        headId: decodeHeadId(reader),
        contestationPeriod: decodeContestationPeriod(reader),
        parties: readListFlat(reader, `${context}.parties`, (r) => decodeParty(r)),
        participants: readListFlat(reader, `${context}.participants`, (r) =>
          decodeOnChainId(r, `${context}.participants`),
        ),
      };
    case "DecommitRequested":
      return {
        tag: "DecommitRequested",
        headId: decodeHeadId(reader),
        decommitTx: decodeTx(reader, `${context}.decommitTx`),
        utxoToDecommit: readUtxo(reader, `${context}.utxoToDecommit`),
      };
    case "DecommitInvalid":
      return {
        tag: "DecommitInvalid",
        headId: decodeHeadId(reader),
        decommitTx: decodeTx(reader, `${context}.decommitTx`),
        decommitInvalidReason: decodeDecommitInvalidReason(reader, `${context}.decommitInvalidReason`),
      };
    case "DecommitApproved":
      return {
        tag: "DecommitApproved",
        headId: decodeHeadId(reader),
        decommitTxId: decodeTxId(reader, `${context}.decommitTxId`),
        utxoToDecommit: readUtxo(reader, `${context}.utxoToDecommit`),
      };
    case "DecommitFinalized":
      return {
        tag: "DecommitFinalized",
        headId: decodeHeadId(reader),
        distributedUTxO: readUtxo(reader, `${context}.distributedUTxO`),
      };
    case "CommitRecorded":
      return {
        tag: "CommitRecorded",
        headId: decodeHeadId(reader),
        utxoToCommit: readUtxo(reader, `${context}.utxoToCommit`),
        pendingDeposit: decodeTxId(reader, `${context}.pendingDeposit`),
        deadline: decodeUtcTime(reader, `${context}.deadline`),
      };
    case "DepositActivated":
      return {
        tag: "DepositActivated",
        headId: decodeHeadId(reader),
        depositTxId: decodeTxId(reader, `${context}.depositTxId`),
        deadline: decodeUtcTime(reader, `${context}.deadline`),
        chainTime: decodeUtcTime(reader, `${context}.chainTime`),
      };
    case "DepositExpired":
      return {
        tag: "DepositExpired",
        headId: decodeHeadId(reader),
        depositTxId: decodeTxId(reader, `${context}.depositTxId`),
        deadline: decodeUtcTime(reader, `${context}.deadline`),
        chainTime: decodeUtcTime(reader, `${context}.chainTime`),
      };
    case "CommitApproved":
      return {
        tag: "CommitApproved",
        headId: decodeHeadId(reader),
        utxoToCommit: readUtxo(reader, `${context}.utxoToCommit`),
      };
    case "CommitFinalized":
      return {
        tag: "CommitFinalized",
        headId: decodeHeadId(reader),
        depositTxId: decodeTxId(reader, `${context}.depositTxId`),
      };
    case "CommitRecovered":
      return {
        tag: "CommitRecovered",
        headId: decodeHeadId(reader),
        recoveredUTxO: readUtxo(reader, `${context}.recoveredUTxO`),
        recoveredTxId: decodeTxId(reader, `${context}.recoveredTxId`),
      };
    case "SnapshotSideLoaded":
      return {
        tag: "SnapshotSideLoaded",
        headId: decodeHeadId(reader),
        snapshotNumber: decodeSnapshotNumber(reader),
      };
    case "EventLogRotated":
      return {
        tag: "EventLogRotated",
        checkpoint: decodeNodeState(reader, `${context}.checkpoint`),
      };
    case "NodeUnsynced":
      return {
        tag: "NodeUnsynced",
        chainSlot: decodeChainSlot(reader, `${context}.chainSlot`),
        chainTime: decodeUtcTime(reader, `${context}.chainTime`),
        drift: reader.readInt(`${context}.drift`),
      };
    case "NodeSynced":
      return {
        tag: "NodeSynced",
        chainSlot: decodeChainSlot(reader, `${context}.chainSlot`),
        chainTime: decodeUtcTime(reader, `${context}.chainTime`),
        drift: reader.readInt(`${context}.drift`),
      };
    default:
      throw new ApiEncodingError(`${context}: unknown ServerOutput tag "${tag}"`);
  }
}

/** Decode one TimedServerOutput CBOR value; rejects trailing bytes. */
export function decodeTimedServerOutputCbor(bytes: Uint8Array): ApiTimedServerOutput {
  const reader = new FlatTokenReader(bytes);
  const timed = decodeTimedServerOutputFlat(reader, "TimedServerOutput");
  if (!reader.isEmpty()) throw new ApiEncodingError("TimedServerOutput: trailing bytes");
  return timed;
}

function decodeTimedServerOutputFlat(
  reader: FlatTokenReader,
  context = "TimedServerOutput",
): ApiTimedServerOutput {
  const tag = reader.readText(`${context}.tag`);
  if (tag !== "TimedServerOutput") {
    throw new ApiEncodingError(`${context}: expected tag TimedServerOutput, got ${tag}`);
  }
  const seq = reader.readUInt(`${context}.seq`);
  const time = decodeUtcTime(reader, `${context}.time`);
  const output = decodeServerOutputFlat(reader, `${context}.output`);
  return { seq, time, output };
}

/** Decode plain ServerOutput CBOR (no TimedServerOutput envelope). */
export function decodeServerOutputCbor(bytes: Uint8Array): ApiServerOutput {
  const reader = new FlatTokenReader(bytes);
  const output = decodeServerOutputFlat(reader);
  if (!reader.isEmpty()) throw new ApiEncodingError("ServerOutput: trailing bytes");
  return output;
}

/** Decode the golden `ServerOutput.cbor` sample list. */
export function decodeServerOutputCborList(bytes: Uint8Array): ApiServerOutput[] {
  const reader = new FlatTokenReader(bytes);
  const header = reader.readArrayHeader("ServerOutput samples");
  if (!header.indefinite) throw new ApiEncodingError("ServerOutput samples: expected indefinite list");
  const out: ApiServerOutput[] = [];
  while (!reader.consumeBreak("ServerOutput samples")) {
    out.push(decodeServerOutputFlat(reader, "ServerOutput"));
  }
  if (!reader.isEmpty()) throw new ApiEncodingError("ServerOutput samples: trailing bytes");
  return out;
}

/** Decode the golden `TimedServerOutput.cbor` sample list. */
export function decodeTimedServerOutputCborList(bytes: Uint8Array): ApiTimedServerOutput[] {
  const reader = new FlatTokenReader(bytes);
  const header = reader.readArrayHeader("TimedServerOutput samples");
  if (!header.indefinite) throw new ApiEncodingError("TimedServerOutput samples: expected indefinite list");
  const out: ApiTimedServerOutput[] = [];
  while (!reader.consumeBreak("TimedServerOutput samples")) {
    out.push(decodeTimedServerOutputFlat(reader, "TimedServerOutput"));
  }
  if (!reader.isEmpty()) throw new ApiEncodingError("TimedServerOutput samples: trailing bytes");
  return out;
}

// ---------------------------------------------------------------------------
// Greetings / InvalidInput / ClientMessage CBOR
// ---------------------------------------------------------------------------

function writeEnvironmentViewCbor(w: CborWriter, env: ApiEnvironmentView): void {
  w.text("Environment");
  writeParty(w, env.party);
  w.beginIndefArray();
  for (const party of env.otherParties) writeParty(w, party);
  w.endIndefArray();
  w.beginIndefArray();
  for (const participant of env.participants) writeOnChainId(w, participant);
  w.endIndefArray();
  writeContestationPeriod(w, env.contestationPeriod);
  writeDepositPeriod(w, env.depositPeriod * 1_000_000_000_000n);
  writeDepositPeriod(w, env.depositActivation * 1_000_000_000_000n);
  // UnsyncedPeriod newtype genericToCBOR: tag + NominalDiffTime picoseconds.
  w.text("UnsyncedPeriod");
  w.int(env.unsyncedPeriod * 1_000_000_000_000n);
  w.text(env.configuredPeers);
}

function decodeEnvironmentViewCbor(reader: FlatTokenReader, context: string): ApiEnvironmentView {
  const tag = reader.readText(`${context}.tag`);
  if (tag !== "Environment") {
    throw new ApiEncodingError(`${context}: expected tag Environment, got ${tag}`);
  }
  const party = decodeParty(reader);
  const otherParties = readListFlat(reader, `${context}.otherParties`, (r) => decodeParty(r));
  const participants = readListFlat(reader, `${context}.participants`, (r) =>
    decodeOnChainId(r, `${context}.participants`),
  );
  const contestationPeriod = decodeContestationPeriod(reader);
  const depositPeriodPicos = decodeDepositPeriod(reader);
  const activationPicos = decodeDepositPeriod(reader);
  const unsyncedTag = reader.readText(`${context}.unsyncedPeriod.tag`);
  if (unsyncedTag !== "UnsyncedPeriod") {
    throw new ApiEncodingError(
      `${context}: expected tag UnsyncedPeriod, got ${unsyncedTag}`,
    );
  }
  const unsyncedPicos = reader.readInt(`${context}.unsyncedPeriod`);
  const configuredPeers = reader.readText(`${context}.configuredPeers`);
  return {
    party,
    otherParties,
    participants,
    contestationPeriod,
    depositPeriod: depositPeriodPicos / 1_000_000_000_000n,
    depositActivation: activationPicos / 1_000_000_000_000n,
    unsyncedPeriod: unsyncedPicos / 1_000_000_000_000n,
    configuredPeers,
  };
}

function parseHostKey(key: string): Host {
  const idx = key.lastIndexOf(":");
  if (idx < 0) throw new ApiEncodingError(`Host key: missing : in ${key}`);
  return { hostname: key.slice(0, idx), port: Number(key.slice(idx + 1)) };
}

function writeNetworkInfoCbor(w: CborWriter, info: ApiNetworkInfo): void {
  w.text("NetworkInfo");
  writeCborBool(w, info.networkConnected);
  if (info.broadcastStall === null) {
    w.arrayHeader(0);
  } else {
    w.arrayHeader(1);
    writeStallReason(w, info.broadcastStall);
  }
  const entries = peersEntries(info)
    .map(([host, status]) => [parseHostKey(host), status] as const)
    .sort((a, b) => {
      if (a[0].hostname < b[0].hostname) return -1;
      if (a[0].hostname > b[0].hostname) return 1;
      return a[0].port - b[0].port;
    });
  w.mapHeader(entries.length);
  for (const [h, status] of entries) {
    writeHost(w, h);
    writeCborBool(w, status);
  }
}

function decodeNetworkInfoCbor(reader: FlatTokenReader, context: string): ApiNetworkInfo {
  const tag = reader.readText(`${context}.tag`);
  if (tag !== "NetworkInfo") {
    throw new ApiEncodingError(`${context}: expected tag NetworkInfo, got ${tag}`);
  }
  const networkConnected = reader.readBool(`${context}.networkConnected`);
  const broadcastStall = readMaybeFlat(reader, `${context}.broadcastStall`, (r) =>
    decodeStallReason(r, `${context}.broadcastStall`),
  );
  const mapHeader = reader.readMapHeader(`${context}.peersInfo`);
  if (mapHeader.indefinite) {
    throw new ApiEncodingError(`${context}.peersInfo: indefinite map unsupported`);
  }
  const peers = new Map<string, boolean>();
  for (let i = 0; i < mapHeader.length; i += 1) {
    const h = decodeHost(reader, `${context}.peersInfo.host`);
    const status = reader.readBool(`${context}.peersInfo.status`);
    peers.set(hostToString(h), status);
  }
  return { networkConnected, broadcastStall, peersInfo: peers };
}

function writeGreetingsFlat(w: CborWriter, g: ApiGreetings): void {
  w.text("Greetings");
  writeParty(w, g.me);
  w.text(g.headStatus);
  if (g.hydraHeadId === null) {
    w.arrayHeader(0);
  } else {
    w.arrayHeader(1);
    writeHeadId(w, g.hydraHeadId);
  }
  if (g.snapshotUtxo === null) {
    w.arrayHeader(0);
  } else {
    w.arrayHeader(1);
    writeSnapshotUTxO(w, g.snapshotUtxo);
  }
  w.text(g.hydraNodeVersion);
  writeEnvironmentViewCbor(w, g.env);
  writeNetworkInfoCbor(w, g.networkInfo);
  w.text(g.chainSyncedStatus);
  writeChainSlot(w, g.currentSlot);
}

export function encodeGreetingsCbor(g: ApiGreetings): Uint8Array {
  return encodeWith((w) => writeGreetingsFlat(w, g));
}

function decodeGreetingsFlat(reader: FlatTokenReader, context = "Greetings"): ApiGreetings {
  const tag = reader.readText(`${context}.tag`);
  if (tag !== "Greetings") {
    throw new ApiEncodingError(`${context}: expected tag Greetings, got ${tag}`);
  }
  const me = decodeParty(reader);
  const headStatus = decodeHeadStatusJson(reader.readText(`${context}.headStatus`), `${context}.headStatus`);
  const hydraHeadId = readMaybeFlat(reader, `${context}.hydraHeadId`, (r) => decodeHeadId(r));
  const snapshotUtxo = readMaybeFlat(reader, `${context}.snapshotUtxo`, (r) =>
    readUtxo(r, `${context}.snapshotUtxo`),
  );
  const hydraNodeVersion = reader.readText(`${context}.hydraNodeVersion`);
  const env = decodeEnvironmentViewCbor(reader, `${context}.env`);
  const networkInfo = decodeNetworkInfoCbor(reader, `${context}.networkInfo`);
  const syncedRaw = reader.readText(`${context}.chainSyncedStatus`);
  if (syncedRaw !== "InSync" && syncedRaw !== "CatchingUp") {
    throw new ApiEncodingError(`${context}.chainSyncedStatus: invalid ${syncedRaw}`);
  }
  const currentSlot = decodeChainSlot(reader, `${context}.currentSlot`);
  return {
    me,
    headStatus,
    hydraHeadId,
    snapshotUtxo,
    hydraNodeVersion,
    env,
    networkInfo,
    chainSyncedStatus: syncedRaw,
    currentSlot,
  };
}

export function decodeGreetingsCborList(bytes: Uint8Array): ApiGreetings[] {
  const reader = new FlatTokenReader(bytes);
  const header = reader.readArrayHeader("Greetings samples");
  if (!header.indefinite) throw new ApiEncodingError("Greetings samples: expected indefinite list");
  const out: ApiGreetings[] = [];
  while (!reader.consumeBreak("Greetings samples")) {
    out.push(decodeGreetingsFlat(reader));
  }
  if (!reader.isEmpty()) throw new ApiEncodingError("Greetings samples: trailing bytes");
  return out;
}

export function encodeGreetingsCborList(samples: readonly ApiGreetings[]): Uint8Array {
  return encodeWith((w) => {
    w.beginIndefArray();
    for (const sample of samples) writeGreetingsFlat(w, sample);
    w.endIndefArray();
  });
}

export function decodeGreetingsCbor(bytes: Uint8Array): ApiGreetings {
  const reader = new FlatTokenReader(bytes);
  const g = decodeGreetingsFlat(reader);
  if (!reader.isEmpty()) throw new ApiEncodingError("Greetings: trailing bytes");
  return g;
}

function writeInvalidInputFlat(w: CborWriter, inp: ApiInvalidInput): void {
  w.text("InvalidInput");
  w.text(inp.reason);
  w.text(inp.input);
}

export function encodeInvalidInputCbor(inp: ApiInvalidInput): Uint8Array {
  return encodeWith((w) => writeInvalidInputFlat(w, inp));
}

function decodeInvalidInputFlat(reader: FlatTokenReader, context = "InvalidInput"): ApiInvalidInput {
  const tag = reader.readText(`${context}.tag`);
  if (tag !== "InvalidInput") {
    throw new ApiEncodingError(`${context}: expected tag InvalidInput, got ${tag}`);
  }
  const reason = reader.readText(`${context}.reason`);
  const input = reader.readText(`${context}.input`);
  return { reason, input };
}

export function decodeInvalidInputCbor(bytes: Uint8Array): ApiInvalidInput {
  const reader = new FlatTokenReader(bytes);
  const value = decodeInvalidInputFlat(reader);
  if (!reader.isEmpty()) throw new ApiEncodingError("InvalidInput: trailing bytes");
  return value;
}

export function decodeInvalidInputCborList(bytes: Uint8Array): ApiInvalidInput[] {
  const reader = new FlatTokenReader(bytes);
  const header = reader.readArrayHeader("InvalidInput samples");
  if (!header.indefinite) throw new ApiEncodingError("InvalidInput samples: expected indefinite list");
  const out: ApiInvalidInput[] = [];
  while (!reader.consumeBreak("InvalidInput samples")) {
    out.push(decodeInvalidInputFlat(reader));
  }
  if (!reader.isEmpty()) throw new ApiEncodingError("InvalidInput samples: trailing bytes");
  return out;
}

export function encodeInvalidInputCborList(samples: readonly ApiInvalidInput[]): Uint8Array {
  return encodeWith((w) => {
    w.beginIndefArray();
    for (const sample of samples) writeInvalidInputFlat(w, sample);
    w.endIndefArray();
  });
}

// CBOR SideLoadRequirementFailure / PostChainTx / PostTxError best-effort for
// ClientMessage CBOR; the JSON path is exact api.yaml.
function writeSideLoadFailureCbor(w: CborWriter, failure: SideLoadRequirementFailure): void {
  switch (failure.kind) {
    case "SideLoadInitialSnapshotMismatch":
      w.text("SideLoadInitialSnapshotMismatch");
      return;
    case "SideLoadSnNumberInvalid":
      w.text("SideLoadSnNumberInvalid");
      writeSnapshotNumber(w, failure.requestedSn);
      writeSnapshotNumber(w, failure.lastSeenSn);
      return;
    case "SideLoadSvNumberInvalid":
      w.text("SideLoadSvNumberInvalid");
      writeSnapshotVersion(w, failure.requestedSv);
      writeSnapshotVersion(w, failure.lastSeenSv);
      return;
    case "SideLoadUTxOToCommitInvalid":
      w.text("SideLoadUTxOToCommitInvalid");
      if (failure.requestedSc === null) w.arrayHeader(0);
      else {
        w.arrayHeader(1);
        writeSnapshotUTxO(w, failure.requestedSc);
      }
      if (failure.lastSeenSc === null) w.arrayHeader(0);
      else {
        w.arrayHeader(1);
        writeSnapshotUTxO(w, failure.lastSeenSc);
      }
      return;
    case "SideLoadDepositTxIdInvalid":
      w.text("SideLoadDepositTxIdInvalid");
      if (failure.requestedDeposit === null) w.arrayHeader(0);
      else {
        w.arrayHeader(1);
        writeTxId(w, failure.requestedDeposit);
      }
      if (failure.lastSeenDeposit === null) w.arrayHeader(0);
      else {
        w.arrayHeader(1);
        writeTxId(w, failure.lastSeenDeposit);
      }
      return;
    case "SideLoadUTxOToDecommitInvalid":
      w.text("SideLoadUTxOToDecommitInvalid");
      if (failure.requestedSd === null) w.arrayHeader(0);
      else {
        w.arrayHeader(1);
        writeSnapshotUTxO(w, failure.requestedSd);
      }
      if (failure.lastSeenSd === null) w.arrayHeader(0);
      else {
        w.arrayHeader(1);
        writeSnapshotUTxO(w, failure.lastSeenSd);
      }
      return;
    case "SideLoadInvalidMultisignature":
      w.text("SideLoadInvalidMultisignature");
      w.text(failure.multisig);
      w.beginIndefArray();
      for (const vkey of failure.vkeys) {
        const hex =
          typeof vkey === "string"
            ? vkey
            : vkey !== null && typeof vkey === "object"
              ? String((vkey as { vkey?: unknown }).vkey ?? "")
              : String(vkey);
        const bytes = Uint8Array.from(Buffer.from(hex, "hex"));
        w.text("HydraVerificationKey");
        w.bytes(bytes);
      }
      w.endIndefArray();
      return;
    case "SideLoadSnapshotTooLarge":
      w.text("SideLoadUTxOSetTooLarge");
      w.int(BigInt(failure.utxoCount));
      w.int(BigInt(failure.maxAllowed));
      return;
  }
}

function writePostChainTxCbor(w: CborWriter, tx: PostChainTx): void {
  switch (tx.kind) {
    case "InitTx":
      w.text("InitTx");
      w.beginIndefArray();
      for (const p of tx.participants) writeOnChainId(w, p);
      w.endIndefArray();
      writeHeadParameters(w, tx.headParameters);
      return;
    case "IncrementTx":
      w.text("IncrementTx");
      writeHeadParameters(w, tx.headParameters);
      writeHeadId(w, tx.headId);
      w.bytes(tx.headSeed.bytes);
      writeConfirmedSnapshot(w, tx.incrementingSnapshot);
      writeTxId(w, tx.depositTxId);
      return;
    case "DecrementTx":
      w.text("DecrementTx");
      writeHeadParameters(w, tx.headParameters);
      writeHeadId(w, tx.headId);
      w.bytes(tx.headSeed.bytes);
      writeConfirmedSnapshot(w, tx.decrementingSnapshot);
      return;
    case "CloseTx":
      w.text("CloseTx");
      writeHeadParameters(w, tx.headParameters);
      writeHeadId(w, tx.headId);
      writeSnapshotVersion(w, tx.openVersion);
      writeConfirmedSnapshot(w, tx.closingSnapshot);
      return;
    case "ContestTx":
      w.text("ContestTx");
      writeHeadParameters(w, tx.headParameters);
      writeHeadId(w, tx.headId);
      writeSnapshotVersion(w, tx.openVersion);
      writeConfirmedSnapshot(w, tx.contestingSnapshot);
      return;
    case "RecoverTx":
      w.text("RecoverTx");
      writeHeadId(w, tx.headId);
      writeTxId(w, tx.recoverTxId);
      writeChainSlot(w, tx.deadline);
      writeSnapshotUTxO(w, tx.recoverUTxO);
      return;
    case "FanoutTx":
      w.text("FanoutTx");
      writeSnapshotUTxO(w, tx.utxo);
      if (tx.utxoToCommit === null) w.arrayHeader(0);
      else {
        w.arrayHeader(1);
        writeSnapshotUTxO(w, tx.utxoToCommit);
      }
      if (tx.utxoToDecommit === null) w.arrayHeader(0);
      else {
        w.arrayHeader(1);
        writeSnapshotUTxO(w, tx.utxoToDecommit);
      }
      w.bytes(tx.headSeed.bytes);
      writeUtcTime(w, tx.contestationDeadline);
      return;
    case "PartialFanoutTx":
      w.text("PartialFanoutTx");
      writeSnapshotUTxO(w, tx.utxoToDistribute);
      writeSnapshotUTxO(w, tx.utxoForProof);
      w.bytes(tx.headSeed.bytes);
      writeUtcTime(w, tx.contestationDeadline);
      return;
    case "FinalPartialFanoutTx":
      w.text("FinalPartialFanoutTx");
      writeSnapshotUTxO(w, tx.utxoToDistribute);
      w.bytes(tx.headSeed.bytes);
      writeUtcTime(w, tx.contestationDeadline);
      return;
  }
}

function writePostTxErrorCbor(w: CborWriter, error: PostTxError): void {
  // Shapes follow the PostTxError generic-tagged constructors. Rare error
  // paths; the JSON encoder (apiPostTxErrorJson) is the canonical client view.
  switch (error.kind) {
    case "NoSeedInput":
      w.text("NoSeedInput");
      return;
    case "InvalidSeed":
      w.text("InvalidSeed");
      w.bytes(error.headSeed.bytes);
      return;
    case "InvalidHeadId":
      w.text("InvalidHeadId");
      writeHeadId(w, error.headId);
      return;
    case "UnsupportedLegacyOutput":
      w.text("UnsupportedLegacyOutput");
      w.text(String(error.byronAddress));
      return;
    case "DepositTooLow":
      w.text("DepositTooLow");
      w.text(String(error.providedValue));
      w.text(String(error.minimumValue));
      return;
    case "DepositTooLarge":
      w.text("DepositTooLarge");
      w.uint(error.estimatedTxSize, "DepositTooLarge");
      w.uint(error.maximumTxSize, "DepositTooLarge");
      w.uint(error.estimatedValueSize, "DepositTooLarge");
      w.uint(error.maximumValueSize, "DepositTooLarge");
      return;
    case "InvalidStateToPost":
      w.text("InvalidStateToPost");
      w.text(String(error.chainState));
      writePostChainTxCbor(w, error.txTried);
      return;
    case "NotEnoughFuel":
      w.text("NotEnoughFuel");
      writeTx(w, error.failingTx);
      return;
    case "NoFuelUTXOFound":
      w.text("NoFuelUTXOFound");
      writeTx(w, error.failingTx);
      return;
    case "ScriptFailedInWallet":
      w.text("ScriptFailedInWallet");
      w.text(error.redeemerPtr);
      w.text(error.failureReason);
      writeTx(w, error.failingTx);
      return;
    case "InternalWalletError":
      w.text("InternalWalletError");
      writeTx(w, error.failingTx);
      w.text(error.reason);
      writeSnapshotUTxO(w, error.headUTxO);
      return;
    case "FailedToPostTx":
      w.text("FailedToPostTx");
      w.text(error.failureReason);
      writeTx(w, error.failingTx);
      return;
    case "FailedToPostL1Tx":
      w.text("FailedToPostL1Tx");
      w.text(error.failureReason);
      writeTxId(w, error.failingTxId);
      return;
    case "FailedToConstructCloseTx":
    case "FailedToConstructContestTx":
    case "FailedToConstructDepositTx":
    case "FailedToConstructRecoverTx":
    case "FailedToConstructIncrementTx":
    case "FailedToConstructDecrementTx":
      w.text(error.kind);
      w.text(error.failureReason);
      return;
    case "FailedToConstructFanoutTx":
    case "FailedToConstructPartialFanoutTx":
    case "StalePartialFanoutTx":
      w.text(error.kind);
      return;
    case "ContestationDeadlineOutsideTimeHorizon":
      w.text(error.kind);
      w.text(error.failureReason);
      return;
    case "InvalidTokenRequest":
      w.text(error.kind);
      w.beginIndefArray();
      for (const token of error.tokens) w.text(String(token));
      w.endIndefArray();
      return;
    case "UnexpectedPostTxError":
      w.text(error.kind);
      w.text(error.failureReason);
      return;
  }
}

export function encodeClientMessageCbor(message: ClientMessage): Uint8Array {
  return encodeWith((w) => {
    switch (message.kind) {
      case "CommandFailed":
        w.text("CommandFailed");
        w.raw(encodeClientInputCbor(message.clientInput));
        writeHeadState(w, message.state as HeadState);
        return;
      case "PostTxOnChainFailed":
        w.text("PostTxOnChainFailed");
        writePostChainTxCbor(w, message.postChainTx);
        writePostTxErrorCbor(w, message.postTxError);
        return;
      case "RejectedInputBecauseUnsynced":
        w.text("RejectedInputBecauseUnsynced");
        w.raw(encodeClientInputCbor(message.clientInput));
        w.int(message.drift);
        return;
      case "RejectedInputBecauseBroadcastStalled":
        w.text("RejectedInputBecauseBroadcastStalled");
        w.raw(encodeClientInputCbor(message.clientInput));
        w.uint(message.pendingBroadcasts, "pendingBroadcasts");
        writeStallReason(w, message.stallReason);
        return;
      case "SideLoadSnapshotRejected":
        w.text("SideLoadSnapshotRejected");
        w.raw(encodeClientInputCbor(message.clientInput));
        writeSideLoadFailureCbor(w, message.requirementFailure);
        return;
    }
  });
}

// Type references kept in signatures for the codec API.
export type { HeadId as HeadIdClass, HeadParameters, MultiSignature, Snapshot, SnapshotNumber, Tx, TxId, ApiTimedServerOutput, ApiServerOutput };
