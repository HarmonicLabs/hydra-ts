/**
 * Hydra HeadLogic data model + pure state helpers (slice 21).
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0):
 * - Hydra/HeadLogic/State.hs, State/Head.hs, State/Coordinated.hs,
 *   State/Coordinated/{Snapshots,Commits,Transactions,Replay}.hs
 * - Hydra/HeadLogic/State/Deposits.hs, State/Node.hs, State/Types.hs,
 *   State/ChainHistory.hs, State/Fanout.hs
 * - Hydra/Node/State.hs, Hydra/HeadLogic/Deposit.hs, Hydra/HeadLogic/Limits.hs
 * - Hydra/HeadLogic/{Input,Outcome,StateEvent}.hs, Hydra/Chain/Types.hs,
 *   Hydra/API/ClientMessage.hs, Hydra/Network/{Message,Types}.hs
 *
 * This module holds the pure data model, typed errors and UTxO/settlement
 * helpers. Codecs live in state.ts (HeadState / NodeState / primitive states)
 * and stateEvent.ts (StateChanged / StateEvent). No IO.
 */
import { UTxO } from "@harmoniclabs/cardano-ledger-ts";
import { AccumulatorTooLarge } from "../accumulator/accumulator";
import { decodeLedgerTx } from "../ledger/applyTx";
import { bytesToHex } from "../crypto/hydraKeys";
import type { Party } from "../crypto/hydraKeys";
import type {
  HeadId,
  HeadParameters,
  MultiSignature,
  Signature,
  SnapshotNumber,
  SnapshotVersion,
  Tx,
  TxId,
} from "../wire/headTypes";
import type { ConfirmedSnapshot, Snapshot, SnapshotUTxO } from "../wire/snapshot";
import type { Message } from "../wire/messages";
import type { NodeState } from "./state.ts";

export { bytesToHex };

// ---------------------------------------------------------------------------
// Typed HeadLogic state errors
// ---------------------------------------------------------------------------

/** Base class for pure state-model invariant failures. */
export class HeadLogicStateError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = new.target.name;
  }
}

/** Invalid state invariant/union shape (wrong tag or unsupported combination). */
export class HeadLogicShapeError extends HeadLogicStateError {}

/** Wrong field count in a state value or helper argument. */
export class HeadLogicFieldCountError extends HeadLogicStateError {}

// ---------------------------------------------------------------------------
// Chain state model (IsChainState Tx = ChainStateAt from Hydra.Chain.Direct.State)
// ---------------------------------------------------------------------------

/** `ChainSlot = UnsafeChainSlot Natural`; uint64 range, bigint model. */
export type ChainSlot = bigint;

export function chainSlot(value: number | bigint): ChainSlot {
  const n = typeof value === "number" ? BigInt(Math.trunc(value)) : value;
  if (n < 0n) throw new HeadLogicShapeError(`ChainSlot: negative ${n.toString()}`);
  return n;
}

export type ChainPoint =
  | { readonly kind: "ChainPointAtGenesis" }
  | {
      readonly kind: "ChainPoint";
      readonly slot: ChainSlot;
      readonly hash: Uint8Array;
    };

export const chainPointAtGenesis: ChainPoint = { kind: "ChainPointAtGenesis" };

export function chainPoint(slot: ChainSlot, hash: Uint8Array): ChainPoint {
  if (hash.length !== 32) {
    throw new HeadLogicShapeError(`ChainPoint: hash must be 32 bytes, got ${hash.length}`);
  }
  return { kind: "ChainPoint", slot, hash: new Uint8Array(hash) };
}

export function chainPointSlot(point: ChainPoint): ChainSlot {
  return point.kind === "ChainPointAtGenesis" ? 0n : point.slot;
}

/** `ChainStateType Tx = ChainStateAt { spendableUTxO, recordedAt }`. */
export interface ChainStateAt {
  readonly spendableUTxO: SnapshotUTxO;
  readonly recordedAt: ChainPoint | null;
}

export type ChainState = ChainStateAt;
export type ChainStateType = ChainStateAt;

export function chainStatePoint(state: ChainStateAt): ChainPoint {
  return state.recordedAt ?? chainPointAtGenesis;
}

export function chainStateSlot(state: ChainStateAt): ChainSlot {
  return chainPointSlot(chainStatePoint(state));
}

export function chainState(slot: ChainSlot | number, spendableUTxO: SnapshotUTxO = []): ChainStateAt {
  const s = typeof slot === "number" ? chainSlot(slot) : slot;
  return { spendableUTxO, recordedAt: { kind: "ChainPoint", slot: s, hash: new Uint8Array(32) } };
}

// ---------------------------------------------------------------------------
// UTxO algebra (Haskell Map TxIn TxOut instances used by IsTx Tx)
// ---------------------------------------------------------------------------

export function txIdKey(txId: TxId): string {
  return bytesToHex(txId);
}

export function utxoKey(entry: UTxO): string {
  return entry.utxoRef.toString();
}

export function compareUtxoEntries(a: UTxO, b: UTxO): number {
  return UTxO.sort(a, b);
}

export function sortUTxO(entries: readonly UTxO[]): UTxO[] {
  return [...entries].sort((a, b) => UTxO.sort(a, b));
}

/** Haskell `Map` union (`<>`): left-biased on duplicate TxIn keys. */
export function utxoUnion(first: SnapshotUTxO, ...rest: readonly SnapshotUTxO[]): UTxO[] {
  const byKey = new Map<string, UTxO>();
  for (const set of [first, ...rest]) {
    for (const entry of set) {
      const key = utxoKey(entry);
      if (!byKey.has(key)) byKey.set(key, entry);
    }
  }
  return sortUTxO([...byKey.values()]);
}

/** Haskell `withoutUTxO a b` = Map difference (keys of b removed from a). */
export function utxoWithoutUTxO(a: SnapshotUTxO, b: SnapshotUTxO): UTxO[] {
  const keys = new Set<string>();
  for (const entry of b) keys.add(utxoKey(entry));
  return sortUTxO(a.filter((entry) => !keys.has(utxoKey(entry))));
}

/** `txInputsAvailable`: every input/reference/collateral input resolves in the UTxO. */
export function txInputsAvailable(tx: Tx, utxo: SnapshotUTxO): boolean {
  const keys = new Set<string>();
  for (const entry of utxo) keys.add(utxoKey(entry));
  for (const ref of txInputRefs(tx)) {
    if (!keys.has(ref)) return false;
  }
  return true;
}

/** `withoutTxInputs tx utxo`: remove spending inputs; absent inputs are ignored. */
export function withoutTxInputs(tx: Tx, utxo: SnapshotUTxO): UTxO[] {
  const spending = new Set<string>(txSpendingRefs(tx));
  return sortUTxO(utxo.filter((entry) => !spending.has(utxoKey(entry))));
}

/** `applyTxTo tx utxo` pure UTxO arithmetic: remove inputs, add produced outputs. */
export function applyTxToUTxO(tx: Tx, utxo: SnapshotUTxO): UTxO[] {
  return utxoUnion(utxoWithoutInputsAndProduced(tx, utxo), txProducedUTxO(tx));
}

/** `utxoFromTx tx`: the outputs a transaction creates, keyed by txId#index. */
export function utxoFromTx(tx: Tx): UTxO[] {
  return txProducedUTxO(tx);
}

// The small ledger-backed helpers below are used only by replay-style
// transitions and require a structurally valid Conway tx.
type DecodedTx = ReturnType<typeof decodeLedgerTx>;

function decodeTxForModel(tx: Tx): DecodedTx {
  return decodeLedgerTx(tx as Uint8Array);
}

function txBodyInputKeys(tx: Tx): string[] {
  const decoded = decodeTxForModel(tx);
  const keys: string[] = [];
  // ledgers-ts ConwayTxBody exposes inputs as array of TxOutRef-like entries.
  const body = decoded.body as unknown as {
    inputs?: ReadonlyArray<{ utxoRef?: { toString(): string }; toString?: () => string }>;
    collateralInputs?: ReadonlyArray<{ utxoRef?: { toString(): string }; toString?: () => string }>;
    referenceInputs?: ReadonlyArray<{ utxoRef?: { toString(): string }; toString?: () => string }>;
  };
  const collect = (list: ReadonlyArray<{ utxoRef?: { toString(): string }; toString?: () => string }> | undefined): void => {
    if (list === undefined) return;
    for (const input of list) {
      const ref = input.utxoRef;
      keys.push(ref === undefined ? String(input.toString?.() ?? input) : ref.toString());
    }
  };
  collect(body.inputs);
  collect(body.collateralInputs);
  collect(body.referenceInputs);
  return keys;
}

function txInputRefs(tx: Tx): string[] {
  return txBodyInputKeys(tx);
}

function txSpendingRefs(tx: Tx): string[] {
  const decoded = decodeTxForModel(tx);
  const body = decoded.body as unknown as {
    inputs?: ReadonlyArray<{ utxoRef?: { toString(): string }; toString?: () => string }>;
  };
  const refs: string[] = [];
  if (body.inputs === undefined) return refs;
  for (const input of body.inputs) {
    refs.push(input.utxoRef === undefined ? String(input.toString?.() ?? input) : input.utxoRef.toString());
  }
  return refs;
}

function txProducedUTxO(tx: Tx): UTxO[] {
  const decoded = decodeTxForModel(tx);
  const txId = decoded.txId;
  const body = decoded.body as unknown as { outputs?: readonly unknown[] };
  const outputs = body.outputs ?? [];
  const result: UTxO[] = [];
  for (let index = 0; index < outputs.length; index += 1) {
    const out = outputs[index];
    if (out === undefined) continue;
    result.push({ utxoRef: txOutRefFromKey(`${txId}#${index}`), resolved: out } as unknown as UTxO);
  }
  return result;
}

function txOutRefFromKey(key: string): { toString(): string } {
  // UTxO entries only need equality by string key for pure arithmetic helpers.
  return {
    toString(): string {
      return key;
    },
  };
}

function utxoWithoutInputsAndProduced(tx: Tx, utxo: SnapshotUTxO): UTxO[] {
  const spending = new Set<string>(txSpendingRefs(tx));
  return sortUTxO(utxo.filter((entry) => !spending.has(utxoKey(entry))));
}

// ---------------------------------------------------------------------------
// UTCTime / NominalDiffTime (Hydra.Prelude + cardano-binary CBOR)
// ---------------------------------------------------------------------------

/** `UTCTime` in its cardano-binary CBOR shape `[year, dayOfYear, picoseconds]`. */
export interface UtcTime {
  readonly year: bigint;
  readonly dayOfYear: bigint;
  readonly picos: bigint;
}

/** `NominalDiffTime`: integer picoseconds (`MkFixed`). */
export type NominalDiffTime = bigint;

export function utcTime(year: number | bigint, dayOfYear: number | bigint, picos: bigint): UtcTime {
  return {
    year: typeof year === "bigint" ? year : BigInt(year),
    dayOfYear: typeof dayOfYear === "bigint" ? dayOfYear : BigInt(dayOfYear),
    picos,
  };
}

/** POSIX epoch 1970-01-01T00:00:00Z (`initialChainTime`). */
export const initialChainTime: UtcTime = utcTime(1970, 1, 0n);

export function utcTimeToPosixSeconds(time: UtcTime): bigint {
  const days = daysFromCivil(Number(time.year), 1, 1) + Number(time.dayOfYear) - 1;
  return BigInt(days) * 86400n + time.picos / 1_000_000_000_000n;
}

export function utcTimeToPosixMillis(time: UtcTime): bigint {
  return utcTimeToPosixSeconds(time) * 1000n + (time.picos % 1_000_000_000_000n) / 1_000_000_000n;
}

export function utcTimeFromPosixMillis(ms: bigint): UtcTime {
  const sec = floorDiv(ms, 1000n);
  const remMs = ms - sec * 1000n;
  const days = Number(floorDiv(sec, 86400n));
  const secOfDay = sec - BigInt(days) * 86400n;
  const [year, month, day] = civilFromDays(days);
  const dayOfYear = dayOfYearOf(year, month, day);
  return utcTime(year, dayOfYear, secOfDay * 1_000_000_000_000n + remMs * 1_000_000_000n);
}

export function utcTimeFromPosixSeconds(picos: bigint): UtcTime {
  return utcTimeFromPosixMillis(picos * 1000n);
}

export function utcTimeToIsoString(time: UtcTime): string {
  const year = Number(time.year);
  const dayOfYear = Number(time.dayOfYear);
  const monthDay = monthDayOfYear(year);
  let month = 1;
  let day = dayOfYear;
  for (; month <= 12; month += 1) {
    const dim = monthDay[month - 1] ?? 0;
    if (day <= dim) break;
    day -= dim;
  }
  const picos = time.picos;
  const totalSeconds = picos / 1_000_000_000_000n;
  const fracPicos = picos % 1_000_000_000_000n;
  const hour = totalSeconds / 3600n;
  const minute = (totalSeconds % 3600n) / 60n;
  const second = totalSeconds % 60n;
  const pad = (n: number | bigint, w: number): string => n.toString().padStart(w, "0");
  const frac = pad(fracPicos, 12).replace(/0+$/, "");
  return `${pad(year, 4)}-${pad(month, 2)}-${pad(day, 2)}T${pad(hour, 2)}:${pad(minute, 2)}:${pad(second, 2)}${frac === "" ? "" : `.${frac}`}Z`;
}

export function utcTimeFromIsoString(iso: string): UtcTime {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z$/.exec(iso);
  if (m === null) throw new HeadLogicShapeError(`UTCTime: invalid ISO-8601 string ${iso}`);
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const frac = (m[7] ?? "").padEnd(12, "0").slice(0, 12);
  const picos =
    BigInt(hour) * 3600n * 1_000_000_000_000n +
    BigInt(minute) * 60n * 1_000_000_000_000n +
    BigInt(second) * 1_000_000_000_000n +
    BigInt(frac);
  return utcTime(year, dayOfYearOf(year, month, day), picos);
}

function isLeap(year: number): boolean {
  return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
}

function monthDayOfYear(year: number): number[] {
  return [31, isLeap(year) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
}

function dayOfYearOf(year: number, month: number, day: number): number {
  const dim = monthDayOfYear(year);
  let out = day;
  for (let i = 1; i < month; i += 1) out += dim[i - 1] ?? 0;
  return out;
}

// Howard Hinnant civil-date conversions (days relative 1970-01-01).
function floorDiv(a: bigint, b: bigint): bigint {
  const q = a / b;
  const r = a % b;
  return r !== 0n && ((r < 0n) !== (b < 0n)) ? q - 1n : q;
}

function daysFromCivil(year: number, month: number, day: number): number {
  const y = month <= 2 ? year - 1 : year;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const mp = month + (month > 2 ? -3 : 9);
  const doy = Math.floor((153 * mp + 2) / 5) + day - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

function civilFromDays(z0: number): [number, number, number] {
  const z = z0 + 719468;
  const era = Math.floor(z / 146097);
  const doe = z - era * 146097;
  const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365);
  const y = yoe + era * 400;
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  const d = doy - Math.floor((153 * mp + 2) / 5) + 1;
  const m = mp < 10 ? mp + 3 : mp - 9;
  return [m <= 2 ? y + 1 : y, m, d];
}

// ---------------------------------------------------------------------------
// Host / ProtocolVersion / StallReason / network primitives
// ---------------------------------------------------------------------------

export interface Host {
  readonly hostname: string;
  readonly port: number;
}

export function host(hostname: string, port: number): Host {
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new HeadLogicShapeError(`Host: invalid port ${port}`);
  }
  return { hostname, port };
}

export function hostToString(h: Host): string {
  return `${h.hostname}:${h.port}`;
}

export function hostFromString(text: string): Host {
  const idx = text.lastIndexOf(":");
  if (idx < 0) throw new HeadLogicShapeError(`Host: missing ":" in ${text}`);
  const port = Number(text.slice(idx + 1));
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new HeadLogicShapeError(`Host: invalid port in ${text}`);
  }
  return { hostname: text.slice(0, idx), port };
}

export type ProtocolVersion = bigint;

export function protocolVersion(value: number | bigint): ProtocolVersion {
  const n = typeof value === "number" ? BigInt(Math.trunc(value)) : value;
  if (n < 0n) throw new HeadLogicShapeError(`ProtocolVersion: negative ${n.toString()}`);
  return n;
}

export type StallReason = "NoProgress" | "BacklogFull";

export interface ValidationError {
  readonly reason: string;
}

export function validationError(reason: string): ValidationError {
  return { reason };
}

// ---------------------------------------------------------------------------
// HeadSeed / OnChainId (HexBytes newtypes)
// ---------------------------------------------------------------------------

export class HeadSeed {
  readonly bytes: Uint8Array;

  constructor(bytes: Uint8Array) {
    this.bytes = new Uint8Array(bytes);
  }

  static fromHex(hex: string): HeadSeed {
    const clean = hex.trim().replace(/^0x/, "");
    if (clean.length % 2 !== 0) throw new HeadLogicShapeError(`HeadSeed: odd hex length ${hex}`);
    return new HeadSeed(Uint8Array.from(Buffer.from(clean, "hex")));
  }

  toHex(): string {
    return bytesToHex(this.bytes);
  }

  equals(other: HeadSeed): boolean {
    return bytesEqual(this.bytes, other.bytes);
  }
}

export class OnChainId {
  readonly bytes: Uint8Array;

  constructor(bytes: Uint8Array) {
    this.bytes = new Uint8Array(bytes);
  }

  static fromHex(hex: string): OnChainId {
    const clean = hex.trim().replace(/^0x/, "");
    if (clean.length % 2 !== 0) throw new HeadLogicShapeError(`OnChainId: odd hex length ${hex}`);
    return new OnChainId(Uint8Array.from(Buffer.from(clean, "hex")));
  }

  toHex(): string {
    return bytesToHex(this.bytes);
  }

  equals(other: OnChainId): boolean {
    return bytesEqual(this.bytes, other.bytes);
  }
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

// ---------------------------------------------------------------------------
// Deposit / DepositStatus / TrackedDeposit / ChainPointTime / SyncedStatus
// ---------------------------------------------------------------------------

export type DepositStatus = "Inactive" | "Active" | "Expired";

export interface Deposit {
  readonly headId: HeadId;
  readonly deposited: SnapshotUTxO;
  readonly created: UtcTime;
  readonly deadline: UtcTime;
  readonly status: DepositStatus;
}

export interface TrackedDeposit {
  readonly deposit: Deposit;
  readonly recordedAt: ChainSlot;
  readonly consumedAt: ChainSlot | null;
}

/** Map TxId -> Deposit (`PendingDeposits`). */
export type PendingDeposits = ReadonlyMap<string, Deposit>;
/** Map TxId -> TrackedDeposit (`TrackedDeposits`). */
export type TrackedDeposits = ReadonlyMap<string, TrackedDeposit>;

export interface ChainPointTime {
  readonly currentSlot: ChainSlot;
  readonly currentChainTime: UtcTime;
  readonly drift: NominalDiffTime;
}

export type SyncedStatus = "InSync" | "CatchingUp";

// ---------------------------------------------------------------------------
// Fanout datum / mode / progress mode
// ---------------------------------------------------------------------------

export type OnChainFanoutDatum = "DatumClosed" | "DatumFanoutProgress";

export type FanoutMode =
  | { readonly kind: "AutoDrain" }
  | { readonly kind: "DistributingSelection"; readonly selection: SnapshotUTxO }
  | { readonly kind: "AwaitingSelection" };

export const autoDrain: FanoutMode = { kind: "AutoDrain" };
export const awaitingSelection: FanoutMode = { kind: "AwaitingSelection" };

export function distributingSelection(selection: SnapshotUTxO): FanoutMode {
  return { kind: "DistributingSelection", selection };
}

export type FanoutProgressMode = "AutoFanningOut" | "AwaitingFanoutSelection";

export function fanoutProgressMode(mode: FanoutMode): FanoutProgressMode {
  switch (mode.kind) {
    case "AutoDrain":
    case "DistributingSelection":
      return "AutoFanningOut";
    case "AwaitingSelection":
      return "AwaitingFanoutSelection";
  }
}

// ---------------------------------------------------------------------------
// SnapshotLimits (Hydra.HeadLogic.Limits)
// ---------------------------------------------------------------------------

export interface SnapshotLimits {
  readonly count: number;
}

export const MAX_ACCUMULATOR_SIZE = 32767;

/** `snapshotLimits :: Int -> Maybe SnapshotLimits` (0..maxAccumulatorSize). */
export function snapshotLimits(count: number): SnapshotLimits | null {
  if (!Number.isInteger(count) || count < 0 || count > MAX_ACCUMULATOR_SIZE) return null;
  return { count };
}

export const maximumSnapshotLimits: SnapshotLimits = { count: MAX_ACCUMULATOR_SIZE };

export function maxSnapshotOutputs(limits: SnapshotLimits): number {
  return limits.count;
}

export type CheckOutputCount =
  | { readonly kind: "Right" }
  | { readonly kind: "Left"; readonly error: AccumulatorTooLarge };

export function checkOutputCount(limits: SnapshotLimits, count: number): CheckOutputCount {
  const limit = maxSnapshotOutputs(limits);
  if (count > limit) {
    return { kind: "Left", error: new AccumulatorTooLarge(count, limit) };
  }
  return { kind: "Right" };
}

// ---------------------------------------------------------------------------
// DecommitInvalidReason (Hydra.API.ClientMessage)
// ---------------------------------------------------------------------------

export type DecommitInvalidReason =
  | {
      readonly kind: "DecommitTxInvalid";
      readonly localUTxO: SnapshotUTxO;
      readonly validationError: ValidationError;
    }
  | {
      readonly kind: "DecommitAlreadyInFlight";
      readonly otherDecommitTxId: TxId;
    }
  | {
      readonly kind: "DepositInFlight";
      readonly depositTxId: TxId;
      readonly commitUTxO: SnapshotUTxO;
    };

// ---------------------------------------------------------------------------
// ClientInput / Connectivity / NetworkEvent / ChainEvent / Input
// ---------------------------------------------------------------------------

export type ClientInput =
  | { readonly kind: "Init" }
  | { readonly kind: "NewTx"; readonly transaction: Tx }
  | { readonly kind: "Recover"; readonly recoverTxId: TxId }
  | { readonly kind: "Decommit"; readonly decommitTx: Tx }
  | { readonly kind: "Close" }
  | { readonly kind: "SafeClose" }
  | { readonly kind: "Contest" }
  | { readonly kind: "Fanout" }
  | { readonly kind: "PartialFanout"; readonly utxoToFanout: SnapshotUTxO }
  | { readonly kind: "SideLoadSnapshot"; readonly snapshot: ConfirmedSnapshot };

export type Connectivity =
  | { readonly kind: "PeerConnected"; readonly peer: Host }
  | { readonly kind: "PeerDisconnected"; readonly peer: Host }
  | { readonly kind: "NetworkConnected" }
  | { readonly kind: "NetworkDisconnected" }
  | { readonly kind: "VersionMismatch"; readonly ourVersion: ProtocolVersion; readonly theirVersion: ProtocolVersion | null }
  | { readonly kind: "ClusterIDMismatch"; readonly clusterPeers: string }
  | { readonly kind: "BroadcastStalled"; readonly pendingBroadcasts: bigint; readonly stallReason: StallReason }
  | { readonly kind: "BroadcastResumed" };

export type NetworkEvent<Msg> =
  | { readonly kind: "ConnectivityEvent"; readonly connectivity: Connectivity }
  | { readonly kind: "ReceivedMessage"; readonly sender: Party; readonly msg: Msg };

export type PostChainTx =
  | { readonly kind: "InitTx"; readonly participants: readonly OnChainId[]; readonly headParameters: HeadParameters }
  | {
      readonly kind: "IncrementTx";
      readonly headSeed: HeadSeed;
      readonly headId: HeadId;
      readonly headParameters: HeadParameters;
      readonly incrementingSnapshot: ConfirmedSnapshot;
      readonly depositTxId: TxId;
    }
  | { readonly kind: "RecoverTx"; readonly headId: HeadId; readonly recoverTxId: TxId; readonly deadline: ChainSlot; readonly recoverUTxO: SnapshotUTxO }
  | { readonly kind: "DecrementTx"; readonly headSeed: HeadSeed; readonly headId: HeadId; readonly headParameters: HeadParameters; readonly decrementingSnapshot: ConfirmedSnapshot }
  | { readonly kind: "CloseTx"; readonly headId: HeadId; readonly headParameters: HeadParameters; readonly openVersion: SnapshotVersion; readonly closingSnapshot: ConfirmedSnapshot }
  | { readonly kind: "ContestTx"; readonly headId: HeadId; readonly headParameters: HeadParameters; readonly openVersion: SnapshotVersion; readonly contestingSnapshot: ConfirmedSnapshot }
  | {
      readonly kind: "FanoutTx";
      readonly utxo: SnapshotUTxO;
      readonly utxoToCommit: SnapshotUTxO | null;
      readonly utxoToDecommit: SnapshotUTxO | null;
      readonly headSeed: HeadSeed;
      readonly contestationDeadline: UtcTime;
    }
  | { readonly kind: "PartialFanoutTx"; readonly utxoToDistribute: SnapshotUTxO; readonly utxoForProof: SnapshotUTxO; readonly headSeed: HeadSeed; readonly contestationDeadline: UtcTime }
  | { readonly kind: "FinalPartialFanoutTx"; readonly utxoToDistribute: SnapshotUTxO; readonly headSeed: HeadSeed; readonly contestationDeadline: UtcTime };

export type OnChainTx =
  | { readonly kind: "OnInitTx"; readonly headId: HeadId; readonly headSeed: HeadSeed; readonly headParameters: HeadParameters; readonly participants: readonly OnChainId[] }
  | { readonly kind: "OnDepositTx"; readonly headId: HeadId; readonly depositTxId: TxId; readonly deposited: SnapshotUTxO; readonly created: UtcTime; readonly deadline: UtcTime }
  | { readonly kind: "OnRecoverTx"; readonly headId: HeadId; readonly recoveredTxId: TxId; readonly recoveredUTxO: SnapshotUTxO }
  | { readonly kind: "OnIncrementTx"; readonly headId: HeadId; readonly newVersion: SnapshotVersion; readonly depositTxId: TxId; readonly snapshotNumber: SnapshotNumber; readonly signatures: MultiSignature }
  | { readonly kind: "OnDecrementTx"; readonly headId: HeadId; readonly newVersion: SnapshotVersion; readonly distributedUTxO: SnapshotUTxO; readonly snapshotNumber: SnapshotNumber; readonly signatures: MultiSignature }
  | { readonly kind: "OnCloseTx"; readonly headId: HeadId; readonly snapshotNumber: SnapshotNumber; readonly contestationDeadline: UtcTime; readonly signatures: MultiSignature }
  | { readonly kind: "OnContestTx"; readonly headId: HeadId; readonly snapshotNumber: SnapshotNumber; readonly contestationDeadline: UtcTime; readonly signatures: MultiSignature }
  | { readonly kind: "OnFanoutTx"; readonly headId: HeadId; readonly fanoutUTxO: SnapshotUTxO }
  | { readonly kind: "OnPartialFanoutTx"; readonly headId: HeadId; readonly distributedOutputs: SnapshotUTxO };

export type PostTxError =
  | { readonly kind: "NoSeedInput" }
  | { readonly kind: "InvalidSeed"; readonly headSeed: HeadSeed }
  | { readonly kind: "InvalidHeadId"; readonly headId: HeadId }
  | { readonly kind: "UnsupportedLegacyOutput"; readonly byronAddress: unknown }
  | { readonly kind: "DepositTooLow"; readonly providedValue: unknown; readonly minimumValue: unknown }
  | { readonly kind: "DepositTooLarge"; readonly estimatedTxSize: bigint; readonly maximumTxSize: bigint; readonly estimatedValueSize: bigint; readonly maximumValueSize: bigint }
  | { readonly kind: "InvalidStateToPost"; readonly txTried: PostChainTx; readonly chainState: ChainStateAt }
  | { readonly kind: "NotEnoughFuel"; readonly failingTx: Tx }
  | { readonly kind: "NoFuelUTXOFound"; readonly failingTx: Tx }
  | { readonly kind: "ScriptFailedInWallet"; readonly redeemerPtr: string; readonly failureReason: string; readonly failingTx: Tx }
  | { readonly kind: "InternalWalletError"; readonly headUTxO: SnapshotUTxO; readonly reason: string; readonly failingTx: Tx }
  | { readonly kind: "FailedToPostTx"; readonly failureReason: string; readonly failingTx: Tx }
  | { readonly kind: "FailedToConstructCloseTx"; readonly failureReason: string }
  | { readonly kind: "FailedToConstructContestTx"; readonly failureReason: string }
  | { readonly kind: "FailedToConstructDepositTx"; readonly failureReason: string }
  | { readonly kind: "FailedToConstructRecoverTx"; readonly failureReason: string }
  | { readonly kind: "FailedToConstructIncrementTx"; readonly failureReason: string }
  | { readonly kind: "FailedToConstructDecrementTx"; readonly failureReason: string }
  | { readonly kind: "FailedToConstructFanoutTx" }
  | { readonly kind: "FailedToConstructPartialFanoutTx" }
  | { readonly kind: "StalePartialFanoutTx" }
  | { readonly kind: "ContestationDeadlineOutsideTimeHorizon"; readonly failureReason: string }
  | { readonly kind: "InvalidTokenRequest"; readonly tokens: readonly unknown[] }
  | { readonly kind: "UnexpectedPostTxError"; readonly failureReason: string }
  | { readonly kind: "FailedToPostL1Tx"; readonly failureReason: string; readonly failingTxId: TxId };

export type ChainEvent =
  | { readonly kind: "Observation"; readonly observedTx: OnChainTx; readonly newChainState: ChainStateAt }
  | { readonly kind: "Rollback"; readonly chainTime: UtcTime; readonly rolledBackChainState: ChainStateAt }
  | { readonly kind: "Tick"; readonly chainTime: UtcTime; readonly chainPoint: ChainPoint }
  | { readonly kind: "PostTxError"; readonly postChainTx: PostChainTx; readonly postTxError: PostTxError; readonly failingTx: Tx | null };

/** TTL counter type in NetworkInput (`Natural`). */
export type TTL = bigint;

export type Input =
  | { readonly kind: "ClientInput"; readonly clientInput: ClientInput }
  | { readonly kind: "NetworkInput"; readonly ttl: TTL; readonly networkEvent: NetworkEvent<Message> }
  | { readonly kind: "ChainInput"; readonly chainEvent: ChainEvent };

// ---------------------------------------------------------------------------
// RequirementFailure / SideLoadRequirementFailure / LogicError
// ---------------------------------------------------------------------------

export type RequirementFailure =
  | { readonly kind: "ReqSnNumberInvalid"; readonly requestedSn: SnapshotNumber; readonly lastSeenSn: SnapshotNumber }
  | { readonly kind: "ReqSvNumberInvalid"; readonly requestedSv: SnapshotVersion; readonly lastSeenSv: SnapshotVersion }
  | { readonly kind: "ReqSnNotLeader"; readonly requestedSn: SnapshotNumber; readonly leader: Party }
  | { readonly kind: "ReqSnDecommitNotSettled" }
  | { readonly kind: "ReqSnCommitNotSettled" }
  | { readonly kind: "ReqSnBothCommitAndDecommit"; readonly depositTxId: TxId; readonly decommitTxId: TxId }
  | { readonly kind: "ReqSnDecommitNoOutputs"; readonly decommitTxId: TxId }
  | { readonly kind: "InvalidMultisignature"; readonly multisig: string; readonly vkeys: readonly unknown[] }
  | { readonly kind: "SnapshotAlreadySigned"; readonly knownSignatures: readonly Party[]; readonly receivedSignature: Party }
  | { readonly kind: "AckSnNumberInvalid"; readonly requestedSn: SnapshotNumber; readonly lastSeenSn: SnapshotNumber }
  | { readonly kind: "SnapshotDoesNotApply"; readonly requestedSn: SnapshotNumber; readonly txid: TxId; readonly error: ValidationError }
  | { readonly kind: "NoMatchingDeposit" }
  | { readonly kind: "RecoverBlockedByFinalizedCommit"; readonly depositTxId: TxId }
  | { readonly kind: "ReqSnDepositBlockedByFinalizedCommit"; readonly depositTxId: TxId }
  | { readonly kind: "ReqSnDepositOutputsHeld"; readonly depositTxId: TxId }
  | { readonly kind: "RequestedDepositExpired"; readonly depositTxId: TxId }
  | { readonly kind: "RequestedDepositNotFoundLocally"; readonly depositTxId: TxId }
  | { readonly kind: "ReqSnUTxOSetTooLarge"; readonly utxoCount: number; readonly maxAllowed: number };

export type SideLoadRequirementFailure =
  | { readonly kind: "SideLoadInitialSnapshotMismatch" }
  | { readonly kind: "SideLoadSnNumberInvalid"; readonly requestedSn: SnapshotNumber; readonly lastSeenSn: SnapshotNumber }
  | { readonly kind: "SideLoadSvNumberInvalid"; readonly requestedSv: SnapshotVersion; readonly lastSeenSv: SnapshotVersion }
  | { readonly kind: "SideLoadUTxOToCommitInvalid"; readonly requestedSc: SnapshotUTxO | null; readonly lastSeenSc: SnapshotUTxO | null }
  | { readonly kind: "SideLoadDepositTxIdInvalid"; readonly requestedDeposit: TxId | null; readonly lastSeenDeposit: TxId | null }
  | { readonly kind: "SideLoadUTxOToDecommitInvalid"; readonly requestedSd: SnapshotUTxO | null; readonly lastSeenSd: SnapshotUTxO | null }
  | { readonly kind: "SideLoadInvalidMultisignature"; readonly multisig: string; readonly vkeys: readonly unknown[] }
  | { readonly kind: "SideLoadSnapshotTooLarge"; readonly utxoCount: number; readonly maxAllowed: number };

export type LogicError =
  | { readonly kind: "UnhandledInput"; readonly input: Input; readonly currentHeadState: unknown }
  | { readonly kind: "RequireFailed"; readonly requirementFailure: RequirementFailure }
  | { readonly kind: "AssertionFailed"; readonly message: string }
  | { readonly kind: "NotOurHead"; readonly ourHeadId: HeadId; readonly otherHeadId: HeadId }
  | { readonly kind: "SideLoadSnapshotFailed"; readonly sideLoadRequirementFailure: SideLoadRequirementFailure };

// ---------------------------------------------------------------------------
// ClientMessage / RetryPolicy / Effect / WaitReason / Outcome
// ---------------------------------------------------------------------------

export type ClientMessage =
  | { readonly kind: "CommandFailed"; readonly clientInput: ClientInput; readonly state: unknown }
  | { readonly kind: "PostTxOnChainFailed"; readonly postChainTx: PostChainTx; readonly postTxError: PostTxError }
  | { readonly kind: "RejectedInputBecauseUnsynced"; readonly clientInput: ClientInput; readonly drift: NominalDiffTime }
  | { readonly kind: "RejectedInputBecauseBroadcastStalled"; readonly clientInput: ClientInput; readonly pendingBroadcasts: bigint; readonly stallReason: StallReason }
  | { readonly kind: "SideLoadSnapshotRejected"; readonly clientInput: ClientInput; readonly requirementFailure: SideLoadRequirementFailure };

export type RetryPolicy =
  | { readonly kind: "RetryNow" }
  | { readonly kind: "RetryWhenStalled"; readonly snapshotNumber: SnapshotNumber; readonly signatures: bigint };

export type Effect =
  | { readonly kind: "ClientEffect"; readonly clientMessage: ClientMessage }
  | { readonly kind: "NetworkEffect"; readonly message: Message }
  | { readonly kind: "NetworkRetransmission"; readonly policy: RetryPolicy; readonly messages: readonly Message[] }
  | { readonly kind: "OnChainEffect"; readonly postChainTx: PostChainTx };

export type WaitReason =
  | { readonly kind: "WaitOnNotApplicableTx"; readonly validationError: ValidationError }
  | { readonly kind: "WaitOnSnapshotNumber"; readonly waitingForNumber: SnapshotNumber }
  | { readonly kind: "WaitOnSnapshotVersion"; readonly waitingForVersion: SnapshotVersion }
  | { readonly kind: "WaitOnSeenSnapshot" }
  | { readonly kind: "WaitOnTxs"; readonly waitingForTxIds: readonly TxId[] }
  | { readonly kind: "WaitOnContestationDeadline" }
  | { readonly kind: "WaitOnNotApplicableDecommitTx"; readonly notApplicableReason: DecommitInvalidReason }
  | { readonly kind: "WaitOnUnresolvedCommit"; readonly commitUTxO: SnapshotUTxO }
  | { readonly kind: "WaitOnUnresolvedDecommit"; readonly decommitTx: Tx }
  | { readonly kind: "WaitOnDepositObserved"; readonly depositTxId: TxId }
  | { readonly kind: "WaitOnDepositActivation"; readonly depositTxId: TxId }
  | { readonly kind: "WaitOnNodeInSync"; readonly currentSlot: ChainSlot };

export type Outcome =
  | { readonly kind: "Continue"; readonly stateChanges: readonly StateChanged[]; readonly effects: readonly Effect[] }
  | { readonly kind: "Wait"; readonly reason: WaitReason; readonly stateChanges: readonly StateChanged[] }
  | { readonly kind: "Error"; readonly error: LogicError };

export function noop(): Outcome {
  return { kind: "Continue", stateChanges: [], effects: [] };
}

// ---------------------------------------------------------------------------
// StateChanged (Hydra.HeadLogic.Outcome) — 42 constructors in declaration order
// ---------------------------------------------------------------------------

export type StateChanged =
  | { readonly kind: "NetworkConnected" }
  | { readonly kind: "NetworkDisconnected" }
  | { readonly kind: "PeerConnected"; readonly peer: Host }
  | { readonly kind: "PeerDisconnected"; readonly peer: Host }
  | { readonly kind: "NetworkVersionMismatch"; readonly ourVersion: ProtocolVersion; readonly theirVersion: ProtocolVersion | null }
  | { readonly kind: "NetworkClusterIDMismatch"; readonly clusterPeers: string; readonly misconfiguredPeers: string }
  | { readonly kind: "NetworkBroadcastStalled"; readonly pendingBroadcasts: bigint; readonly stallReason: StallReason }
  | { readonly kind: "NetworkBroadcastResumed" }
  | { readonly kind: "HeadOpened"; readonly parameters: HeadParameters; readonly chainState: ChainStateAt; readonly headId: HeadId; readonly headSeed: HeadSeed; readonly parties: readonly Party[] }
  | { readonly kind: "TransactionReceived"; readonly tx: Tx }
  | { readonly kind: "TransactionAppliedToLocalUTxO"; readonly headId: HeadId; readonly tx: Tx }
  | { readonly kind: "SnapshotTransactionsRequested"; readonly snapshotNumber: SnapshotNumber; readonly transactionIds: readonly TxId[] }
  | { readonly kind: "SnapshotRequestDecided"; readonly snapshotNumber: SnapshotNumber }
  | { readonly kind: "SnapshotRequested"; readonly requestedSnapshot: Snapshot; readonly newLocalTxs: readonly Tx[]; readonly newCurrentDepositTxId: TxId | null }
  | { readonly kind: "PartySignedSnapshot"; readonly snapshotNumber: SnapshotNumber; readonly party: Party; readonly signature: Signature }
  | { readonly kind: "SnapshotConfirmed"; readonly headId: HeadId; readonly snapshot: Snapshot | null; readonly signatures: MultiSignature }
  | { readonly kind: "DepositRecorded"; readonly chainState: ChainStateAt; readonly headId: HeadId; readonly depositTxId: TxId; readonly deposited: SnapshotUTxO; readonly created: UtcTime; readonly deadline: UtcTime }
  | { readonly kind: "DepositActivated"; readonly depositTxId: TxId; readonly chainTime: UtcTime; readonly deposit: Deposit }
  | { readonly kind: "DepositExpired"; readonly depositTxId: TxId; readonly chainTime: UtcTime; readonly deposit: Deposit }
  | { readonly kind: "DepositRecovered"; readonly chainState: ChainStateAt; readonly headId: HeadId; readonly depositTxId: TxId; readonly recovered: SnapshotUTxO }
  | { readonly kind: "CommitApproved"; readonly headId: HeadId; readonly utxoToCommit: SnapshotUTxO }
  | { readonly kind: "CommitFinalized"; readonly chainState: ChainStateAt; readonly headId: HeadId; readonly newVersion: SnapshotVersion; readonly depositTxId: TxId }
  | { readonly kind: "DecommitRecorded"; readonly headId: HeadId; readonly decommitTx: Tx }
  | { readonly kind: "DecommitApproved"; readonly headId: HeadId; readonly decommitTxId: TxId; readonly utxoToDecommit: SnapshotUTxO }
  | { readonly kind: "DecommitInvalid"; readonly headId: HeadId; readonly decommitTx: Tx; readonly decommitInvalidReason: DecommitInvalidReason }
  | { readonly kind: "DecommitFinalized"; readonly chainState: ChainStateAt; readonly headId: HeadId; readonly distributedUTxO: SnapshotUTxO; readonly newVersion: SnapshotVersion }
  | { readonly kind: "HeadClosed"; readonly headId: HeadId; readonly snapshotNumber: SnapshotNumber; readonly chainState: ChainStateAt; readonly contestationDeadline: UtcTime }
  | { readonly kind: "HeadContested"; readonly headId: HeadId; readonly chainState: ChainStateAt; readonly contestationDeadline: UtcTime; readonly snapshotNumber: SnapshotNumber }
  | { readonly kind: "HeadIsReadyToFanout"; readonly headId: HeadId }
  | { readonly kind: "HeadFanoutInitiated"; readonly headId: HeadId; readonly remainingOutputs: SnapshotUTxO }
  | { readonly kind: "HeadPartialFanoutSelected"; readonly headId: HeadId; readonly remainingOutputs: SnapshotUTxO; readonly selection: SnapshotUTxO }
  | { readonly kind: "HeadFanoutReverted"; readonly headId: HeadId }
  | { readonly kind: "HeadFannedOut"; readonly headId: HeadId; readonly finalizedOutputs: SnapshotUTxO; readonly chainState: ChainStateAt }
  | { readonly kind: "HeadPartialFannedOut"; readonly headId: HeadId; readonly distributedOutputs: SnapshotUTxO; readonly remainingOutputs: SnapshotUTxO; readonly chainState: ChainStateAt; readonly mode: FanoutMode }
  | { readonly kind: "ChainRolledBack"; readonly chainState: ChainStateAt }
  | { readonly kind: "TickObserved"; readonly chainPoint: ChainPoint; readonly chainTime: UtcTime }
  | { readonly kind: "IgnoredHeadInitializing"; readonly headId: HeadId; readonly contestationPeriod: bigint; readonly parties: readonly Party[]; readonly participants: readonly OnChainId[] }
  | { readonly kind: "TxInvalid"; readonly headId: HeadId; readonly utxo: SnapshotUTxO; readonly transaction: Tx; readonly validationError: ValidationError }
  | { readonly kind: "LocalStateCleared"; readonly headId: HeadId; readonly snapshotNumber: SnapshotNumber }
  | { readonly kind: "Checkpoint"; readonly state: NodeState }
  | { readonly kind: "NodeUnsynced"; readonly chainSlot: ChainSlot; readonly chainTime: UtcTime; readonly drift: NominalDiffTime }
  | { readonly kind: "NodeSynced"; readonly chainSlot: ChainSlot; readonly chainTime: UtcTime; readonly drift: NominalDiffTime };

/** Extract the HeadId carried by a StateChanged event, if any. */
export function eventHeadId(event: StateChanged): HeadId | null {
  switch (event.kind) {
    case "HeadOpened":
    case "TransactionAppliedToLocalUTxO":
    case "SnapshotConfirmed":
    case "LocalStateCleared":
    case "DepositRecorded":
    case "CommitApproved":
    case "CommitFinalized":
    case "DecommitRecorded":
    case "DecommitApproved":
    case "DecommitInvalid":
    case "DecommitFinalized":
    case "HeadIsReadyToFanout":
    case "HeadClosed":
    case "HeadContested":
    case "HeadFannedOut":
    case "TxInvalid":
    case "HeadPartialFannedOut":
    case "HeadFanoutInitiated":
    case "HeadPartialFanoutSelected":
    case "HeadFanoutReverted":
      return event.headId;
    default:
      return null;
  }
}
