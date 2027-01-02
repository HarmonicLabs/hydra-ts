/**
 * Slice 37 — chain-state model and queries (`Hydra.Chain.Direct.State` +
 * `Hydra.Chain.ChainState`).
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0):
 *
 *  - `Hydra/Chain/ChainState.hs`: `ChainSlot` (uint64 Natural), `IsChainState`
 *    (chainStatePoint / chainPointSlot / chainStateSlot).
 *  - `Hydra/Chain/Direct/State.hs`: `ChainStateAt { spendableUTxO, recordedAt }`,
 *    `initialChainState = ChainStateAt mempty Nothing`, `chainSlotFromPoint`
 *    (ChainPointAtGenesis -> ChainSlot 0), `ChainContext`, `utxoOfThisHead`,
 *    `HasKnownUTxO` (`getKnownUTxO`) and the on-chain `ChainState`
 *    (`Idle | Open OpenState | Closed ClosedState`).
 *  - `Hydra/Tx/Utils.hs`: `findStateToken` (policy of the HydraHeadV2 asset with
 *    quantity 1) and `isHeadToken` (any asset of the head policy with quantity 1).
 *  - `Hydra/Chain/ScriptRegistry.hs` + `Hydra/Tx/ScriptRegistry.hs`:
 *    `registryUTxO` (`ScriptRegistry` -> the two reference-script UTxOs).
 *
 * This module is pure: it never opens a socket and never reads IO. Chain backend
 * differences (cardano-node / Dingo / Gerolamo / Blockfrost) all feed the same
 * decoded blocks into `observation.ts`, so what the node observes is identical
 * regardless of the L1 backend.
 *
 * `ChainState` divergence (documented): `ClosedState.seedTxIn` is `TxOutRef |
 * null` here because a Closed datum carries no seed (only the Init Open datum
 * does); callers that know the seed (e.g. from a prior HeadOpened observation)
 * pass it via `chainStateOf(..., { seedTxIn })`. `Final` datums map to `Idle`
 * (settled terminal state, like Haskell `Idle` being the terminal state).
 */
import {
  Credential,
  Hash32,
  TxOut,
  TxOutRef,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import { isData } from "@harmoniclabs/plutus-data";
import type { ProtocolParameters } from "@harmoniclabs/cardano-ledger-ts";

import {
  bytesToHex,
  hexToBytes,
  type Party,
} from "../crypto/hydraKeys.ts";
import { HeadId } from "../wire/headTypes.ts";
import type { SnapshotUTxO } from "../wire/snapshot.ts";
import {
  chainPointAtGenesis,
  chainPointSlot,
  chainStatePoint,
  chainStateSlot,
  utcTimeFromPosixMillis,
  sortUTxO,
  type ChainPoint,
  type ChainSlot,
  type ChainStateAt,
  type NominalDiffTime,
  type PendingDeposits,
  type TrackedDeposit,
  type TrackedDeposits,
  type UtcTime,
} from "../headLogic/types.ts";
import {
  pendingDeposits as nodePendingDeposits,
  type NodeState,
} from "../headLogic/state.ts";
import {
  defaultUnsyncedPeriodFor,
  posixMsToSlot,
  slotToPosixMs as slotToPosixMsImpl,
  utcTimeToPosixMs,
  slotToUtcTime,
  timeHandle as mkTimeHandle,
  utcTimeToSlot,
  type TimeHandle,
} from "../headLogic/closeContest.ts";
import {
  decodeHeadState,
  type DecodedClosedDatum,
  type DecodedFanoutProgressDatum,
  type DecodedHeadState,
  type DecodedOpenDatum,
  type Network,
} from "../tx/observe.ts";
import { hydraScripts } from "../tx/scriptCatalogue.ts";
import {
  registryUTxO as registryUtxOImpl,
  type ScriptRegistry,
} from "../tx/scriptRegistry.ts";

// ---------------------------------------------------------------------------
// ChainStateAt / ChainSlot helpers (Hydra.Chain.Direct.State)
// ---------------------------------------------------------------------------

export type {
  ChainPoint,
  ChainSlot,
  ChainStateAt,
  UtcTime,
} from "../headLogic/types.ts";
export type { SnapshotUTxO } from "../wire/snapshot.ts";
export { chainPointAtGenesis, chainPointSlot, chainStatePoint, chainStateSlot };

/** `initialChainState :: ChainStateType Tx` = `ChainStateAt mempty Nothing`. */
export function initialChainState(): ChainStateAt {
  return { spendableUTxO: [], recordedAt: null };
}

/**
 * `chainSlotFromPoint :: ChainPoint -> ChainSlot`: genesis maps to slot 0,
 * a regular point keeps its slot (`chainPointToSlotNo`).
 */
export function chainSlotFromPoint(point: ChainPoint): ChainSlot {
  return chainPointSlot(point);
}

// ---------------------------------------------------------------------------
// ChainContext (Hydra.Chain.Direct.State)
// ---------------------------------------------------------------------------

/** ChainContext: read-only chain-specific data known to a single peer. */
export interface ChainContext {
  readonly network: Network;
  /** Verification key of this peer's Cardano signing key (optional here). */
  readonly ownVerificationKey?: Uint8Array | string | null;
  /** This peer's Hydra party, when configured. */
  readonly ownParty?: Party | null;
  /** Published νHead / νCRS reference-script UTxOs. */
  readonly scriptRegistry: ScriptRegistry;
}

/** `HasKnownUTxO ChainContext` = `registryUTxO scriptRegistry`. */
export function contextKnownUTxO(context: ChainContext): UTxO[] {
  return scriptRegistryUTxO(context.scriptRegistry);
}

// ---------------------------------------------------------------------------
// Script registry UTxOs query (Hydra.Tx.ScriptRegistry.registryUTxO)
// ---------------------------------------------------------------------------

function registryEntryToUtxo(entry: { utxoRef: TxOutRef; resolved: unknown }): UTxO {
  return new UTxO({
    utxoRef: entry.utxoRef,
    resolved: entry.resolved as unknown as TxOut,
  });
}

/**
 * `registryUTxO` as a resolved UTxO list (head + crs reference-script outputs),
 * sorted by TxIn. A missing/null registry is the empty UTxO.
 */
export function scriptRegistryUTxO(registry: ScriptRegistry | null | undefined): UTxO[] {
  if (registry === null || registry === undefined) return [];
  // Reuse the canonical two-entry map from slice 14 to keep one source of truth.
  const map = registryUtxOImpl(registry as never);
  const entries = [...map.values()];
  const utxos = [
    registryEntryToUtxo(registry.headReference),
    registryEntryToUtxo(registry.crsReference),
  ];
  // `entries` only validates the slice-14 map is well formed (two keys).
  if (entries.length !== 2) {
    throw new Error(`scriptRegistryUTxO: expected 2 registry entries, got ${entries.length}`);
  }
  return sortUTxO(utxos);
}

// ---------------------------------------------------------------------------
// Head output / datum queries (Hydra.Tx.Utils.findStateToken + HeadState)
// ---------------------------------------------------------------------------

const ST_NAME_BYTES = new TextEncoder().encode("HydraHeadV2");

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

function policyHexOf(policy: unknown): string {
  if (typeof policy === "string") return policy.toLowerCase();
  if (policy !== null && typeof policy === "object") {
    const toBuffer = (policy as { toBuffer?: () => Uint8Array }).toBuffer;
    if (typeof toBuffer === "function") {
      return bytesToHex(new Uint8Array(toBuffer.call(policy)));
    }
    return String(policy).toLowerCase();
  }
  return "";
}

interface ValueEntryLike {
  readonly policy: string;
  readonly assets: readonly { readonly name: Uint8Array; readonly quantity: bigint }[];
}

function valueEntries(value: Value): ValueEntryLike[] {
  const entries: ValueEntryLike[] = [];
  for (const entry of value) {
    entries.push({
      policy: policyHexOf(entry.policy),
      assets: entry.assets.map((asset) => ({
        name: new Uint8Array(asset.name),
        quantity: BigInt(asset.quantity),
      })),
    });
  }
  return entries;
}

/** `findStateToken`: head policy id of a `HydraHeadV2` asset with quantity 1. */
export function findStateTokenOfValue(value: Value): Uint8Array | null {
  for (const entry of valueEntries(value)) {
    if (entry.policy === "") continue;
    for (const asset of entry.assets) {
      if (asset.quantity === 1n && bytesEqual(asset.name, ST_NAME_BYTES)) {
        return hexToBytes(entry.policy);
      }
    }
  }
  return null;
}

/** `findStateToken` on an output. */
export function findStateToken(out: { readonly value: Value }): Uint8Array | null {
  return findStateTokenOfValue(out.value);
}

function headScriptHashHex(): string {
  return hydraScripts().catalogue.headScriptHash.toLowerCase();
}

/** `isScriptTxOut Head.validatorScript`: payment credential is the νHead script. */
export function isHeadScriptOutput(out: { readonly address: { readonly paymentCreds: Credential } }): boolean {
  const creds = out.address.paymentCreds;
  if (creds === undefined || Number(creds.type) !== 1) return false;
  return bytesToHex(new Uint8Array(creds.hash.toBuffer())) === headScriptHashHex();
}

/** `utxoOfThisHead policy`: outputs carrying any asset of the policy with quantity 1. */
export function utxoOfThisHead(
  policy: Uint8Array | string,
  utxo: readonly UTxO[],
): UTxO[] {
  const policyHex = typeof policy === "string" ? policy.toLowerCase() : bytesToHex(policy);
  return sortUTxO(
    utxo.filter((entry) =>
      valueEntries(entry.resolved.value).some(
        (valueEntry) =>
          valueEntry.policy === policyHex &&
          valueEntry.assets.some((asset) => asset.quantity === 1n),
      ),
    ),
  );
}

/** Query result of the on-chain head output + decoded datum. */
export interface HeadStateQuery {
  readonly kind: DecodedHeadState["kind"];
  readonly datum: DecodedHeadState;
  readonly output: UTxO;
  /** Head policy id from the datum (Open/Closed/FanoutProgress) or null (Final). */
  readonly headId: HeadId | null;
  readonly headIdBytes: Uint8Array | null;
  /** Seed TxIn from an Open datum, else null. */
  readonly seedTxIn: TxOutRef | null;
  /** POSIX millisecond contestation deadline from Closed/FanoutProgress. */
  readonly contestationDeadlineMs: bigint | null;
  /** Inline datum bytes if the output carried raw datum bytes. */
  readonly datumBytes: Uint8Array | null;
}

function datumBytesOf(output: UTxO): Uint8Array | null {
  const raw = (output.resolved as unknown as { datumBytes?: Uint8Array }).datumBytes;
  return raw === undefined ? null : new Uint8Array(raw);
}

function seedTxInOf(open: DecodedOpenDatum): TxOutRef | null {
  if (open.seedTxId.length !== 32) return null;
  if (open.seedIndex < 0n || open.seedIndex > 0xffffn) return null;
  return new TxOutRef({ id: new Hash32(open.seedTxId), index: Number(open.seedIndex) });
}

/**
 * Find and decode the current head state datum from a UTxO set:
 * the first output at νHead whose inline datum parses strictly as
 * `HeadState.State` (Haskell `findFirst` behaviour; unparseable datums are
 * skipped). With `headId`, only the output carrying that head state token is
 * considered.
 */
export function queryHeadState(
  utxo: readonly UTxO[],
  options: { readonly headId?: HeadId | Uint8Array | null } = {},
): HeadStateQuery | null {
  const wantedBytes =
    options.headId === undefined || options.headId === null
      ? null
      : options.headId instanceof Uint8Array
        ? options.headId
        : options.headId.bytes;

  for (const output of sortUTxO(utxo)) {
    const resolved = output.resolved;
    if (!isHeadScriptOutput(resolved)) continue;
    if (wantedBytes !== null) {
      const token = findStateTokenOfValue(resolved.value);
      if (token === null || !bytesEqual(token, wantedBytes)) continue;
    }
    const datum = resolved.datum;
    if (datum === undefined || !isData(datum)) continue;
    const decoded = decodeHeadState(datum);
    if (decoded === null) continue;

    let headIdBytes: Uint8Array | null = null;
    let seedTxIn: TxOutRef | null = null;
    let contestationDeadlineMs: bigint | null = null;
    if (decoded.kind === "Open") {
      headIdBytes = new Uint8Array(decoded.headId);
      seedTxIn = seedTxInOf(decoded);
    } else if (decoded.kind === "Closed") {
      headIdBytes = new Uint8Array(decoded.headId);
      contestationDeadlineMs = decoded.contestationDeadlineMs;
    } else if (decoded.kind === "FanoutProgress") {
      headIdBytes = new Uint8Array(decoded.headId);
      contestationDeadlineMs = decoded.contestationDeadlineMs;
    }
    return {
      kind: decoded.kind,
      datum: decoded,
      output,
      headId: headIdBytes === null ? null : new HeadId(headIdBytes),
      headIdBytes,
      seedTxIn,
      contestationDeadlineMs,
      datumBytes: datumBytesOf(output),
    };
  }
  return null;
}

// ---------------------------------------------------------------------------
// On-chain ChainState (Hydra.Chain.Direct.State: Idle | Open | Closed)
// ---------------------------------------------------------------------------

export interface IdleChainState {
  readonly kind: "Idle";
}

export interface OpenChainState {
  readonly kind: "Open";
  readonly openUTxO: SnapshotUTxO;
  readonly headId: HeadId;
  readonly seedTxIn: TxOutRef;
  readonly datum: DecodedOpenDatum;
}

export interface ClosedChainState {
  readonly kind: "Closed";
  readonly closedUTxO: SnapshotUTxO;
  readonly headId: HeadId;
  readonly seedTxIn: TxOutRef | null;
  readonly contestationDeadlineMs: bigint;
  readonly variant: "Closed" | "FanoutProgress";
  readonly datum: DecodedClosedDatum | DecodedFanoutProgressDatum;
}

/** `ChainState = Idle | Open OpenState | Closed ClosedState`. */
export type ChainState = IdleChainState | OpenChainState | ClosedChainState;

export const idleChainState: IdleChainState = { kind: "Idle" };

/** `HasKnownUTxO ChainState`: Idle is mempty; Open/Closed give their head UTxO. */
export function getKnownUTxO(state: ChainState): SnapshotUTxO {
  switch (state.kind) {
    case "Idle":
      return [];
    case "Open":
      return state.openUTxO;
    case "Closed":
      return state.closedUTxO;
  }
}

/**
 * Derive the on-chain `ChainState` from a spendable UTxO set (head output datum).
 * Idle when no head output is present (or only a terminal `Final` datum); Open
 * for an Open datum (seed from the datum); Closed for Closed/FanoutProgress
 * (deadline from the datum; seed from the caller when known). `openUTxO` /
 * `closedUTxO` are the head-token UTxO (`utxoOfThisHead`) of that head.
 */
export function chainStateOf(
  utxo: readonly UTxO[],
  options: { readonly seedTxIn?: TxOutRef | null; readonly headId?: HeadId | Uint8Array | null } = {},
): ChainState {
  const head = queryHeadState(utxo, options.headId === undefined ? {} : { headId: options.headId ?? null });
  if (head === null) return idleChainState;
  if (head.datum.kind === "Open") {
    const datum = head.datum;
    const seedTxIn = seedTxInOf(datum) ?? options.seedTxIn ?? null;
    if (seedTxIn === null) {
      // An unrepresentable seed (bad bytes) falls back to Idle like a missing head.
      return idleChainState;
    }
    return {
      kind: "Open",
      openUTxO: utxoOfThisHead(datum.headId, utxo),
      headId: new HeadId(datum.headId),
      seedTxIn,
      datum,
    };
  }
  if (head.datum.kind === "Closed" || head.datum.kind === "FanoutProgress") {
    const datum = head.datum;
    return {
      kind: "Closed",
      closedUTxO: utxoOfThisHead(datum.headId, utxo),
      headId: new HeadId(datum.headId),
      seedTxIn: options.seedTxIn ?? null,
      contestationDeadlineMs: datum.contestationDeadlineMs,
      variant: datum.kind === "Closed" ? "Closed" : "FanoutProgress",
      datum,
    };
  }
  // Final datum: settled terminal state.
  return idleChainState;
}

// ---------------------------------------------------------------------------
// UTxO output helpers used by chain observation
// ---------------------------------------------------------------------------

/** Convert an observed (Conway/Dijkstra) output to the generic ledger TxOut. */
export function observedOutputToTxOut(out: {
  readonly address: unknown;
  readonly value: Value;
  readonly datum?: unknown;
  readonly datumBytes?: Uint8Array;
  readonly refScript?: unknown;
}): TxOut {
  const txOut = new TxOut({
    address: out.address as never,
    value: out.value,
    datum: out.datum as never,
    refScript: out.refScript as never,
  });
  if (out.datumBytes !== undefined) {
    (txOut as unknown as { datumBytes?: Uint8Array }).datumBytes = new Uint8Array(out.datumBytes);
  }
  return txOut;
}

function utxoKey(entry: UTxO): string {
  return entry.utxoRef.toString().toLowerCase();
}

/**
 * `Hydra.Ledger.Cardano.replaceOutputs`: remove spent inputs (by TxIn key) from
 * the previous UTxO map, then union the produced outputs with Haskell
 * `Map.union` left-bias: a previous entry that survived deletion wins on a
 * duplicate key; result kept in canonical `UTxO.sort` order.
 */
export function replaceOutputs(
  spent: readonly TxOutRef[],
  produced: readonly UTxO[],
  previous: readonly UTxO[],
): UTxO[] {
  const spentKeys = new Set(spent.map((ref) => ref.toString().toLowerCase()));
  const byKey = new Map<string, UTxO>();
  for (const entry of produced) byKey.set(utxoKey(entry), entry);
  for (const entry of previous) {
    const key = utxoKey(entry);
    if (!spentKeys.has(key)) byKey.set(key, entry);
  }
  return sortUTxO([...byKey.values()]);
}

/**
 * `Hydra.Tx.Utils.txIns'`: the spending inputs of a decoded tx, sorted like the
 * Haskell input Set. Already sorted on `ObservedTx.inputs`; kept for callers.
 */
export function txInsOf(tx: { readonly inputs: readonly TxOutRef[] }): TxOutRef[] {
  return [...tx.inputs].sort((a, b) => TxOutRef.sort(a, b));
}

// ---------------------------------------------------------------------------
// Genesis / pparams / slot-time conversion inputs (chain backend queries)
// ---------------------------------------------------------------------------

/**
 * Genesis time inputs needed for slot <-> POSIX conversion (the fields of
 * cardano-api `GenesisParameters` that `TimeHandle` uses). Each L1 backend
 * (cardano-node/Dingo/Gerolamo N2C, Blockfrost) fills the same record.
 */
export interface ChainGenesis {
  readonly systemStartPosixMs: bigint;
  readonly slotLengthMs: bigint;
  readonly startSlotNo: bigint;
  readonly networkMagic?: bigint;
}

/** Build the slot-time conversion handle (`TimeHandle`) from genesis inputs. */
export function timeHandleOfGenesis(genesis: ChainGenesis | null | undefined): TimeHandle | null {
  if (genesis === null || genesis === undefined) return null;
  return mkTimeHandle(genesis.systemStartPosixMs, genesis.slotLengthMs, genesis.startSlotNo);
}

/** `slotToPOSIX`: slot start POSIX milliseconds. */
export function slotPosixMs(slot: ChainSlot, handle: TimeHandle): bigint {
  return slotToPosixMsImpl(slot, handle);
}

/** `slotToUTCTime`: slot start as UTCTime (chainTime for Tick / rollback). */
export function slotChainTime(slot: ChainSlot, handle: TimeHandle): UtcTime {
  return slotToUtcTime(slot, handle);
}

/** `slotFromUTCTime` / `wallclockToSlot` floor: containing slot of a chain time. */
export function chainTimeSlot(time: UtcTime, handle: TimeHandle): ChainSlot {
  return utcTimeToSlot(time, handle);
}

/** `posixToSlot`: containing slot of a POSIX-ms instant. */
export function posixToSlot(posixMs: bigint, handle: TimeHandle): ChainSlot {
  return posixMsToSlot(posixMs, handle);
}

/** POSIX ms -> chain UTCTime. */
export function posixMsToChainTime(posixMs: bigint): UtcTime {
  return utcTimeFromPosixMillis(posixMs);
}

/** chain UTCTime -> POSIX ms. */
export function chainTimePosixMs(time: UtcTime): bigint {
  return utcTimeToPosixMs(time);
}

/** `Hydra.Node.UnsyncedPeriod.defaultUnsyncedPeriodFor`: half contestation period. */
export function defaultUnsyncedPeriod(contestationPeriodSeconds: bigint): NominalDiffTime {
  return defaultUnsyncedPeriodFor(contestationPeriodSeconds);
}

// ---------------------------------------------------------------------------
// Pending deposits query (Hydra.Node.State.pendingDeposits)
// ---------------------------------------------------------------------------

/** Map TxId-hex -> Deposit for tracked deposits not consumed yet. */
export function pendingFromTracked(tracked: TrackedDeposits): PendingDeposits {
  const out = new Map<string, TrackedDeposit["deposit"]>();
  for (const [key, entry] of tracked) {
    if (entry.consumedAt === null) out.set(key, entry.deposit);
  }
  return out;
}

/** `pendingDeposits` query over a NodeState. */
export function queryPendingDeposits(node: NodeState): PendingDeposits {
  return nodePendingDeposits(node);
}

// ---------------------------------------------------------------------------
// Umbrella chain queries
// ---------------------------------------------------------------------------

export interface ChainQueryInputs {
  /** Current chain state (`ChainStateType Tx = ChainStateAt`). */
  readonly chainState: ChainStateAt;
  /** Pending deposits view (from HeadLogic NodeState or an observation state). */
  readonly pendingDeposits?: PendingDeposits;
  /** Published script registry, when resolved. */
  readonly scriptRegistry?: ScriptRegistry | null;
  /** L1 protocol parameters (backend query), passed through. */
  readonly protocolParams?: ProtocolParameters | null;
  /** Genesis time inputs (backend query), passed through. */
  readonly genesis?: ChainGenesis | null;
  /** Seed TxIn when known for Closed/derived state. */
  readonly seedTxIn?: TxOutRef | null;
  /** Restrict the head query to one head id. */
  readonly headId?: HeadId | Uint8Array | null;
}

export interface ChainQueryResult {
  readonly chainStateAt: ChainStateAt;
  readonly chainState: ChainState;
  readonly head: HeadStateQuery | null;
  readonly pendingDeposits: PendingDeposits;
  readonly scriptRegistryUTxO: readonly UTxO[];
  readonly protocolParams: ProtocolParameters | null;
  readonly genesis: ChainGenesis | null;
  readonly timeHandle: TimeHandle | null;
}

/**
 * The pure query surface the observation / direct layers expose:
 *  - script registry UTxOs (head + crs reference outputs);
 *  - head state/datum (first decodable νHead output, with headId/seed/deadline);
 *  - derived on-chain ChainState (Idle/Open/Closed);
 *  - pending deposits;
 *  - pparams / genesis inputs and the slot-time conversion TimeHandle.
 */
export function queryChain(inputs: ChainQueryInputs): ChainQueryResult {
  const head = queryHeadState(
    inputs.chainState.spendableUTxO,
    inputs.headId === undefined ? {} : { headId: inputs.headId ?? null },
  );
  const chainState = chainStateOf(inputs.chainState.spendableUTxO, {
    ...(inputs.seedTxIn === undefined ? {} : { seedTxIn: inputs.seedTxIn }),
    ...(inputs.headId === undefined ? {} : { headId: inputs.headId ?? null }),
  });
  const pending = inputs.pendingDeposits ?? new Map();
  const registry = inputs.scriptRegistry ?? null;
  const genesis = inputs.genesis ?? null;
  return {
    chainStateAt: inputs.chainState,
    chainState,
    head,
    pendingDeposits: pending,
    scriptRegistryUTxO: scriptRegistryUTxO(registry),
    protocolParams: inputs.protocolParams ?? null,
    genesis,
    timeHandle: timeHandleOfGenesis(genesis),
  };
}
