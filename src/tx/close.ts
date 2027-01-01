/**
 * Hydra L1 Close transaction builder (slice 18).
 *
 * Ports `hydra-tx/src/Hydra/Tx/Close.hs` (`closeTx` / `CloseRedeemer` /
 * `ClosedDatum` update) at pinned commit
 * cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0).
 *
 * Haskell body (partial L1 tx, wallet balances fee/change):
 *   - inputs: `(headInput, headWitness)`;
 *       * headWitness = `spendingWitness (PReferenceScript headScriptRef) headRedeemer`
 *         (the νHead reference script UTxO is also in `txInsReference`);
 *   - outputs: `headOutputAfter` = headInput output with datum replaced by the closed
 *     `Head.Closed ClosedDatum` (value unchanged);
 *   - required signers: `[verificationKeyHash vk]` (the authorizing participant);
 *   - validity: lower = startSlotNo, upper = endSlotNo;
 *   - metadata: label 55555 = `"HydraV2/CloseTx"`.
 *
 * Redeemer `Head.Close CloseRedeemer` (`Input` constructor index 2):
 *   - `CloseInitial` = `Constr 2 [Constr 0 []]` (initial snapshot, no signature);
 *   - `CloseAny`     = `Constr 2 [Constr 1 [signature, accumulatorHash,
 *                        appliedAccumulatorHash, decommitOutputsHash, commitOutputsHash]]`;
 *   - `CloseUnused`  = same with `Constr 2`;
 *   - `CloseUsed`    = same with `Constr 3`.
 * Selection: `pendingActionApplied openVersion snapshot` (= snapshot.version /= head
 * version) -> `CloseUsed`; else `incrementalAction` `NoThing` -> `CloseAny`; otherwise
 * `CloseUnused` (a pending increment/decrement has not landed yet).
 *
 * Closed datum (`HeadState.hs` record field order):
 *   `Constr 1 [Constr 0 [headId, parties, contestationPeriod, depositPeriod, version,
 *                         snapshotNumber, contesters, contestationDeadline,
 *                         accumulatorCommitment, headAdaOverhead]]`.
 * `contestationDeadline = upper validity slot POSIX ms + contestationPeriod ms`
 * (on-chain `makeContestationDeadline`). `headAdaOverhead = head lovelace -
 * lovelace(utxoInHead)` where `utxoInHead = utxo <> utxoToCommit` when the pending
 * action was applied (`CloseUsed`) and `utxo <> utxoToDecommit` otherwise. The
 * accumulator stored is `accumulatorInHead openVersion snapshot` (the applied
 * accumulator for `CloseUsed`, the plain snapshot accumulator for Any/Unused); the
 * 48-byte compressed G1 commitment is a `BuiltinBLS12_381_G1_Element` datum field.
 */
import { TxBuilder, type GenesisInfos } from "@harmoniclabs/buildooor";
import {
  Address,
  Hash32,
  TxMetadata,
  TxMetadatumText,
  TxOut,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import {
  DataB,
  DataConstr,
  DataI,
  DataList,
  dataToCbor,
  type Data,
} from "@harmoniclabs/plutus-data";
import type { ProtocolParameters } from "@harmoniclabs/cardano-ledger-ts";
import {
  buildFromUTxO,
  computeG1CommitmentBytes,
  getAccumulatorHash,
} from "../accumulator/accumulator";
import { Party } from "../crypto/hydraKeys";
import { commitOutputsHash, decommitOutputsHash } from "../crypto/snapshotSignature";
import type { HeadParameters } from "../wire/headTypes";
import type { ConfirmedSnapshot, Snapshot } from "../wire/snapshot";
import {
  HYDRA_METADATA_LABEL,
  byteStringData,
  currencySymbolData,
  partiesToDataList,
} from "./init";
import {
  contestationPeriodToChainMs,
  contestationPeriodToData,
  depositPeriodToChainMs,
  depositPeriodToData,
  partyFromChainData,
  toTxBuilderProtocolParams,
} from "./params";
import { hydraScriptArtifacts } from "./scriptCatalogue";
import { participantSignerHash } from "./increment";

/** `mkHydraHeadV2TxName "CloseTx"` = "HydraV2/CloseTx". */
export const HYDRA_CLOSE_TX_NAME = "HydraV2/CloseTx";

/** `Hydra.Tx.Utils.IncrementalAction` (which L1 settled tx is pending on the snapshot). */
export type IncrementalAction = "NoThing" | "ToCommit" | "ToDecommit";

/** Typed error for invalid Close tx inputs / datum construction. */
export class CloseTxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CloseTxError";
  }
}

export interface CloseRedeemerFields {
  /** Hydra snapshot signatures (64 raw bytes each), in parties order. */
  readonly signatures: readonly Uint8Array[];
  /** `Accumulator.getAccumulatorHash snapshot.accumulator` (32 bytes). */
  readonly accumulatorHash: Uint8Array;
  /** `Accumulator.getAccumulatorHash snapshot.appliedAccumulator` (32 bytes). */
  readonly appliedAccumulatorHash: Uint8Array;
  /** `decommitOutputsHash snapshot` (32 bytes). */
  readonly decommitOutputsHash: Uint8Array;
  /** `commitOutputsHash snapshot` (32 bytes). */
  readonly commitOutputsHash: Uint8Array;
}

export type CloseRedeemerKind = "CloseInitial" | "CloseAny" | "CloseUnused" | "CloseUsed";

function requireHash32(value: Uint8Array, what: string): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== 32) {
    throw new CloseTxError(`${what}: expected 32 bytes, got ${value?.length ?? typeof value}`);
  }
  return new Uint8Array(value);
}

function requireSignatures(signatures: readonly Uint8Array[]): Uint8Array[] {
  return signatures.map((signature, i) => {
    if (!(signature instanceof Uint8Array) || signature.length !== 64) {
      throw new CloseTxError(
        `signature[${i}]: expected 64 bytes, got ${signature?.length ?? typeof signature}`,
      );
    }
    return new Uint8Array(signature);
  });
}

/**
 * `Head.Close CloseRedeemer` Plutus Data. `CloseInitial` is `Constr 2 [Constr 0 []]`;
 * the signature-bearing cases share the same 5 fields under constructors 1/2/3
 * (`CloseAny` / `CloseUnused` / `CloseUsed`).
 */
export function closeRedeemer(
  kind: CloseRedeemerKind,
  fields?: CloseRedeemerFields,
): DataConstr {
  if (kind === "CloseInitial") {
    return new DataConstr(2n, [new DataConstr(0n, [])]);
  }
  if (fields === undefined) {
    throw new CloseTxError(`closeRedeemer: ${kind} requires signature/accumulator fields`);
  }
  const constructorIndex = kind === "CloseAny" ? 1n : kind === "CloseUnused" ? 2n : 3n;
  const accumulator = requireHash32(fields.accumulatorHash, "accumulatorHash");
  const applied = requireHash32(fields.appliedAccumulatorHash, "appliedAccumulatorHash");
  const decommit = requireHash32(fields.decommitOutputsHash, "decommitOutputsHash");
  const commit = requireHash32(fields.commitOutputsHash, "commitOutputsHash");
  const signatures = requireSignatures(fields.signatures);
  return new DataConstr(2n, [
    new DataConstr(constructorIndex, [
      new DataList(signatures.map((signature) => new DataB(signature))),
      new DataB(accumulator),
      new DataB(applied),
      new DataB(decommit),
      new DataB(commit),
    ]),
  ]);
}

/** Canonical CBOR bytes of the Close redeemer. */
export function closeRedeemerCbor(
  kind: CloseRedeemerKind,
  fields?: CloseRedeemerFields,
): Uint8Array {
  return new Uint8Array(dataToCbor(closeRedeemer(kind, fields)));
}

// ---------------------------------------------------------------------------
// Snapshot accumulator selection (Hydra.Tx.Snapshot)
// ---------------------------------------------------------------------------

/** `pendingActionApplied headVersion snapshot`: `version /= headVersion`. */
export function pendingActionApplied(headVersion: bigint, snapshot: Snapshot): boolean {
  return BigInt(snapshot.version) !== BigInt(headVersion);
}

/** `accumulatorInHead headVersion snapshot`: applied accumulator when the action landed. */
export function accumulatorInHead(
  headVersion: bigint,
  snapshot: Snapshot,
): Snapshot["accumulator"] {
  return pendingActionApplied(headVersion, snapshot)
    ? snapshot.appliedAccumulator
    : snapshot.accumulator;
}

/** `setIncrementalActionMaybe`: null when both commit and decommit are pending. */
export function setIncrementalActionMaybe(
  utxoToCommit: Snapshot["utxoToCommit"],
  utxoToDecommit: Snapshot["utxoToDecommit"],
): IncrementalAction | null {
  const hasCommit = utxoToCommit !== null;
  const hasDecommit = utxoToDecommit !== null;
  if (hasCommit && hasDecommit) return null;
  if (hasCommit) return "ToCommit";
  if (hasDecommit) return "ToDecommit";
  return "NoThing";
}

/** `closeTx`'s redeemer case selection from the open version and pending action. */
export function closeRedeemerKind(
  openVersion: bigint,
  snapshot: Snapshot,
  incrementalAction: IncrementalAction,
): Exclude<CloseRedeemerKind, "CloseInitial"> {
  if (pendingActionApplied(openVersion, snapshot)) return "CloseUsed";
  return incrementalAction === "NoThing" ? "CloseAny" : "CloseUnused";
}

// ---------------------------------------------------------------------------
// Closed datum (Head.Closed ClosedDatum)
// ---------------------------------------------------------------------------

export interface ClosedDatumFields {
  /** `toPlutusCurrencySymbol headId` (28 bytes). */
  readonly headId: Uint8Array;
  readonly parties: readonly Party[];
  /** `ContestationPeriod.toChain` milliseconds. */
  readonly contestationPeriodMs: bigint;
  /** `DepositPeriod.toChain` milliseconds. */
  readonly depositPeriodMs: bigint;
  readonly version: bigint;
  readonly snapshotNumber: bigint;
  /** `[toPlutusKeyHash (verificationKeyHash vk)]` (28-byte PubKeyHashes). */
  readonly contesters: readonly Uint8Array[];
  /** POSIX milliseconds. */
  readonly contestationDeadline: bigint;
  /** 48-byte compressed G1 commitment (`BuiltinBLS12_381_G1_Element`). */
  readonly accumulatorCommitment: Uint8Array;
  readonly headAdaOverhead: bigint;
}

function requireDataI(data: Data, what: string): bigint {
  if (!(data instanceof DataI)) {
    throw new CloseTxError(`${what}: expected DataI, got ${data?.constructor?.name ?? typeof data}`);
  }
  return data.int;
}

function requirePeriodMsData(data: Data, what: string): bigint {
  if (!(data instanceof DataConstr) || data.constr !== 0n || data.fields.length !== 1) {
    throw new CloseTxError(`${what}: expected Constr 0 [ms]`);
  }
  return requireDataI(data.fields[0]!, `${what}.ms`);
}

/**
 * `Head.Closed ClosedDatum` Plutus Data (`State.Closed = Constr 1`):
 * `Constr 1 [Constr 0 [headId, parties, contestationPeriod, depositPeriod, version,
 *                       snapshotNumber, contesters, contestationDeadline,
 *                       accumulatorCommitment, headAdaOverhead]]`.
 */
export function closedDatum(fields: ClosedDatumFields): DataConstr {
  if (!(fields.headId instanceof Uint8Array) || fields.headId.length !== 28) {
    throw new CloseTxError(
      `closedDatum: headId must be 28 bytes, got ${fields.headId?.length ?? typeof fields.headId}`,
    );
  }
  if (typeof fields.version !== "bigint" || fields.version < 0n) {
    throw new CloseTxError(`closedDatum: version must be a non-negative bigint`);
  }
  if (typeof fields.snapshotNumber !== "bigint" || fields.snapshotNumber < 0n) {
    throw new CloseTxError(`closedDatum: snapshotNumber must be a non-negative bigint`);
  }
  if (typeof fields.headAdaOverhead !== "bigint") {
    throw new CloseTxError(`closedDatum: headAdaOverhead must be a bigint`);
  }
  const commitment = fields.accumulatorCommitment;
  if (!(commitment instanceof Uint8Array) || commitment.length !== 48) {
    throw new CloseTxError(
      `closedDatum: accumulatorCommitment must be 48 compressed G1 bytes, got ${commitment?.length ?? typeof commitment}`,
    );
  }
  const contesters: DataB[] = fields.contesters.map((contester, i) => {
    if (!(contester instanceof Uint8Array) || contester.length !== 28) {
      throw new CloseTxError(
        `closedDatum: contester[${i}] must be 28 bytes, got ${contester?.length ?? typeof contester}`,
      );
    }
    return new DataB(new Uint8Array(contester));
  });
  const closedDatumField = new DataConstr(0n, [
    currencySymbolData(fields.headId),
    partiesToDataList(fields.parties),
    contestationPeriodToData(fields.contestationPeriodMs),
    depositPeriodToData(fields.depositPeriodMs),
    new DataI(fields.version),
    new DataI(fields.snapshotNumber),
    new DataList(contesters),
    new DataI(fields.contestationDeadline),
    byteStringData(new Uint8Array(commitment)),
    new DataI(fields.headAdaOverhead),
  ]);
  return new DataConstr(1n, [closedDatumField]);
}

/** Canonical CBOR bytes of the Closed datum. */
export function closedDatumCbor(fields: ClosedDatumFields): Uint8Array {
  return new Uint8Array(dataToCbor(closedDatum(fields)));
}

/** Decoded fields of an inline `Head.Closed ClosedDatum` datum. */
export interface DecodedClosedDatum {
  readonly headId: Uint8Array;
  readonly parties: readonly Party[];
  readonly contestationPeriodMs: bigint;
  readonly depositPeriodMs: bigint;
  readonly version: bigint;
  readonly snapshotNumber: bigint;
  readonly contesters: readonly Uint8Array[];
  readonly contestationDeadline: bigint;
  readonly accumulatorCommitment: Uint8Array;
  readonly headAdaOverhead: bigint;
}

function decodePartyList(data: Data): Party[] | null {
  if (!(data instanceof DataList)) return null;
  const out: Party[] = [];
  for (const item of data.list) {
    if (!(item instanceof DataB) || item.bytes.length !== 32) return null;
    out.push(partyFromChainData(item));
  }
  return out;
}

function decodeHash28List(data: Data): Uint8Array[] | null {
  if (!(data instanceof DataList)) return null;
  const out: Uint8Array[] = [];
  for (const item of data.list) {
    if (!(item instanceof DataB) || item.bytes.length !== 28) return null;
    out.push(new Uint8Array(item.bytes));
  }
  return out;
}

/**
 * Decode an inline `Head.Closed ClosedDatum`; returns null when the datum is absent
 * (no inline datum / hash-only) or does not match the Closed state layout.
 */
export function decodeClosedDatum(datum: Data | Hash32 | undefined): DecodedClosedDatum | null {
  if (datum === undefined || datum instanceof Hash32) return null;
  if (!(datum instanceof DataConstr) || datum.constr !== 1n || datum.fields.length !== 1) {
    return null;
  }
  const inner = datum.fields[0];
  if (!(inner instanceof DataConstr) || inner.constr !== 0n) return null;
  const f = inner.fields;
  if (f.length !== 10) return null;

  const headIdData = f[0];
  if (!(headIdData instanceof DataB) || headIdData.bytes.length !== 28) return null;
  const parties = decodePartyList(f[1]!);
  if (parties === null) return null;
  const contesters = decodeHash28List(f[6]!);
  if (contesters === null) return null;
  const commitmentData = f[8];
  if (!(commitmentData instanceof DataB) || commitmentData.bytes.length !== 48) return null;

  let contestationPeriodMs: bigint;
  let depositPeriodMs: bigint;
  let version: bigint;
  let snapshotNumber: bigint;
  let contestationDeadline: bigint;
  let headAdaOverhead: bigint;
  try {
    contestationPeriodMs = requirePeriodMsData(f[2]!, "closedDatum.contestationPeriod");
    depositPeriodMs = requirePeriodMsData(f[3]!, "closedDatum.depositPeriod");
    version = requireDataI(f[4]!, "closedDatum.version");
    snapshotNumber = requireDataI(f[5]!, "closedDatum.snapshotNumber");
    contestationDeadline = requireDataI(f[7]!, "closedDatum.contestationDeadline");
    headAdaOverhead = requireDataI(f[9]!, "closedDatum.headAdaOverhead");
  } catch {
    return null;
  }

  return {
    headId: new Uint8Array(headIdData.bytes),
    parties,
    contestationPeriodMs,
    depositPeriodMs,
    version,
    snapshotNumber,
    contesters,
    contestationDeadline,
    accumulatorCommitment: new Uint8Array(commitmentData.bytes),
    headAdaOverhead,
  };
}

// ---------------------------------------------------------------------------
// Shared build helpers
// ---------------------------------------------------------------------------

export interface TxExUnitsEntry {
  readonly tag: number;
  readonly index: number;
  readonly mem: bigint;
  readonly steps: bigint;
}

/** Lowercase hex hash of the resolved νHead reference script (or "none"). */
export function headReferenceScriptHash(headReference: UTxO): string {
  const refScript = headReference.resolved.refScript as
    | { readonly hash?: { toString(): string } }
    | undefined;
  return refScript?.hash?.toString().toLowerCase() ?? "none";
}

function txKey(utxo: UTxO): string {
  return `${utxo.utxoRef.id.toString().toLowerCase()}#${utxo.utxoRef.index}`;
}

function compareHex(a: string, b: string): number {
  const ah = a.toLowerCase();
  const bh = b.toLowerCase();
  return ah < bh ? -1 : ah > bh ? 1 : 0;
}

/** Union two UTxO lists like Haskell's left-biased Map `<>` (first set wins). */
function unionUtxos(
  first: readonly UTxO[],
  second: readonly UTxO[],
): UTxO[] {
  const byKey = new Map<string, UTxO>();
  for (const utxo of first) byKey.set(txKey(utxo), utxo);
  for (const utxo of second) {
    const key = txKey(utxo);
    if (!byKey.has(key)) byKey.set(key, utxo);
  }
  return [...byKey.values()];
}

function lovelaceOf(utxo: UTxO): bigint {
  return utxo.resolved.value.lovelaces;
}

/**
 * `closeTx`'s `utxoInHead`: what the head holds at close time. A pending decommit is
 * inside until its decrement happened, a pending commit only once its increment happened.
 */
export function utxoInHead(openVersion: bigint, snapshot: Snapshot): readonly UTxO[] {
  if (pendingActionApplied(openVersion, snapshot)) {
    return unionUtxos(snapshot.utxo, snapshot.utxoToCommit ?? []);
  }
  return unionUtxos(snapshot.utxo, snapshot.utxoToDecommit ?? []);
}

/** `headAdaOverhead` = head lovelace - lovelace(utxoInHead). */
export function headAdaOverheadOf(
  headInputValue: Value,
  openVersion: bigint,
  snapshot: Snapshot,
): bigint {
  const inHead = utxoInHead(openVersion, snapshot);
  const lovelace = inHead.reduce((n, utxo) => n + lovelaceOf(utxo), 0n);
  return headInputValue.lovelaces - lovelace;
}

function snapshotOfConfirmed(confirmed: ConfirmedSnapshot): Snapshot {
  if (confirmed.kind === "InitialSnapshot") {
    const empty = buildFromUTxO([]);
    return {
      headId: confirmed.headId,
      version: 0n,
      number: 0n,
      confirmed: [],
      utxo: [],
      utxoToCommit: null,
      depositTxId: null,
      utxoToDecommit: null,
      accumulator: empty,
      appliedAccumulator: empty,
    };
  }
  return confirmed.snapshot;
}

function signaturesOfConfirmed(confirmed: ConfirmedSnapshot): readonly Uint8Array[] {
  return confirmed.kind === "InitialSnapshot" ? [] : confirmed.signatures.signatures;
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

export interface CloseTxArgs {
  readonly network: "mainnet" | "testnet";
  /** Unadjusted L1 protocol parameters (slice 10 `mapProtocolParametersJson`). */
  readonly protocolParams: ProtocolParameters;
  /** Genesis info used to map validity slot bounds to script POSIX time. */
  readonly genesisInfos?: GenesisInfos;
  /** Hydra `ScriptRegistry.headReference`: the νHead reference-script output. */
  readonly headReference: UTxO;
  /** Head currency symbol / policy id (28 bytes). */
  readonly headId: Uint8Array;
  readonly headParameters: HeadParameters;
  /** Last known version of the open head (`openVersion` argument of `closeTx`). */
  readonly openVersion: bigint;
  /** Initial snapshot or a multi-signed confirmed snapshot. */
  readonly confirmedSnapshot: ConfirmedSnapshot;
  /** Pending L1 action (`NoThing` default; `ToCommit`/`ToDecommit` select CloseUnused). */
  readonly incrementalAction?: IncrementalAction;
  /** Head state-machine output being spent (carries the νHead Open inline datum). */
  readonly headInput: UTxO;
  readonly validityLowerSlot: bigint;
  readonly validityUpperSlot: bigint;
  /** POSIX ms of the upper validity slot (`PointInTime.utcTime` as POSIX milliseconds). */
  readonly validityUpperPosixMs: bigint;
  /** Authorizing party's cardano key hash (28 bytes) -> required signer. */
  readonly participantSigner: Uint8Array;
  /** Wallet funding UTxOs (extra key inputs to pay fee / change). */
  readonly utxos: readonly UTxO[];
  readonly changeAddress: Address | string;
  readonly fee?: bigint;
  readonly includeMetadata?: boolean;
}

export interface CloseTxBuildResult {
  readonly tx: import("@harmoniclabs/cardano-ledger-ts").Tx;
  readonly bodyBytes: Uint8Array;
  readonly bodySize: number;
  readonly txBytes: Uint8Array;
  readonly txSize: number;
  readonly fee: bigint;
  readonly changeLovelaces: bigint;
  readonly headInputIndex: number;
  readonly headOutputIndex: number;
  readonly headOutput: TxOut;
  readonly headAddress: Address;
  readonly headOutputValue: Value;
  readonly headAdaOverhead: bigint;
  readonly contestationPeriodMs: bigint;
  readonly depositPeriodMs: bigint;
  readonly contestationDeadline: bigint;
  readonly snapshotNumber: bigint;
  readonly redeemerKind: CloseRedeemerKind;
  readonly accumulatorCommitment: Uint8Array;
  readonly headDatum: DataConstr;
  readonly headDatumCbor: Uint8Array;
  readonly redeemer: DataConstr;
  readonly redeemerCbor: Uint8Array;
  readonly exUnits: readonly TxExUnitsEntry[];
  readonly totalExUnitsMem: bigint;
  readonly totalExUnitsSteps: bigint;
  readonly scriptLogs: readonly string[];
}

/**
 * Build the balanced Close transaction on a synthetic UTxO set with buildooor.
 * Mirrors Haskell `closeTx` (head reference-script witness, closed datum with
 * snapshot number / version / deadline / accumulator commitment / overhead,
 * required signer, lower+upper validity bounds, metadata `55555: "HydraV2/CloseTx"`).
 */
export function buildCloseTx(args: CloseTxArgs): CloseTxBuildResult {
  const params = args.headParameters;
  if (args.headId.length !== 28) {
    throw new CloseTxError(`buildCloseTx: headId must be 28 bytes, got ${args.headId.length}`);
  }
  if (!(args.participantSigner instanceof Uint8Array) || args.participantSigner.length !== 28) {
    throw new CloseTxError(
      `buildCloseTx: participantSigner must be 28 bytes, got ${args.participantSigner?.length ?? typeof args.participantSigner}`,
    );
  }
  const openVersion = BigInt(args.openVersion);
  if (openVersion < 0n) {
    throw new CloseTxError("buildCloseTx: openVersion must be non-negative");
  }
  const confirmed = args.confirmedSnapshot;
  const isInitial = confirmed.kind === "InitialSnapshot";
  const snapshot = snapshotOfConfirmed(confirmed);
  const signatures = signaturesOfConfirmed(confirmed);
  if (!isInitial && signatures.length !== params.parties.length) {
    throw new CloseTxError(
      `buildCloseTx: signatures (${signatures.length}) must match parties (${params.parties.length})`,
    );
  }

  if (isInitial && openVersion !== 0n) {
    throw new CloseTxError(
      `buildCloseTx: InitialSnapshot requires openVersion 0 (validator requires version == 0), got ${openVersion.toString()}`,
    );
  }

  const incrementalAction: IncrementalAction = args.incrementalAction ?? "NoThing";
  const redeemerKind: CloseRedeemerKind = isInitial
    ? "CloseInitial"
    : closeRedeemerKind(openVersion, snapshot, incrementalAction);

  const contestationPeriodMs = contestationPeriodToChainMs(params.contestationPeriod);
  const depositPeriodMs = depositPeriodToChainMs(params.depositPeriod);
  const contestationDeadline = BigInt(args.validityUpperPosixMs) + contestationPeriodMs;

  const headAdaOverhead = headAdaOverheadOf(args.headInput.resolved.value, openVersion, snapshot);
  const accumulator = accumulatorInHead(openVersion, snapshot);
  const accumulatorCommitment = new Uint8Array(computeG1CommitmentBytes(accumulator));

  const headDatum = closedDatum({
    headId: args.headId,
    parties: params.parties,
    contestationPeriodMs,
    depositPeriodMs,
    version: openVersion,
    snapshotNumber: BigInt(snapshot.number),
    contesters: [],
    contestationDeadline,
    accumulatorCommitment,
    headAdaOverhead,
  });

  const accumulatorHash = getAccumulatorHash(snapshot.accumulator);
  const appliedAccumulatorHash = getAccumulatorHash(snapshot.appliedAccumulator);
  const redeemer =
    redeemerKind === "CloseInitial"
      ? closeRedeemer("CloseInitial")
      : closeRedeemer(redeemerKind, {
          signatures,
          accumulatorHash,
          appliedAccumulatorHash,
          decommitOutputsHash: decommitOutputsHash(snapshot.utxoToDecommit),
          commitOutputsHash: commitOutputsHash(snapshot.utxoToCommit, snapshot.depositTxId),
        });

  const artifacts = hydraScriptArtifacts();
  const headScript = artifacts.head;
  const refScriptHash = headReferenceScriptHash(args.headReference);
  if (refScriptHash !== headScript.hash.toLowerCase()) {
    throw new CloseTxError(
      `buildCloseTx: headReference refScript hash ${refScriptHash} != νHead ${headScript.hash}`,
    );
  }

  const changeAddress =
    typeof args.changeAddress === "string"
      ? Address.fromString(args.changeAddress)
      : args.changeAddress;
  const headAddress = args.headInput.resolved.address;

  const builder = new TxBuilder(toTxBuilderProtocolParams(args.protocolParams), args.genesisInfos);

  const scriptLogs: string[] = [];
  const invalidLogs: string[] = [];
  let scriptFailed = false;
  let errorResultText = "";
  let resultCount = 0;

  const inputs = [
    {
      utxo: args.headInput,
      referenceScript: {
        refUtxo: args.headReference,
        datum: "inline" as const,
        redeemer,
      },
    },
    ...args.utxos.map((utxo) => ({ utxo })),
  ];

  const tx = builder.buildSync(
    {
      inputs,
      outputs: [
        {
          address: headAddress,
          value: args.headInput.resolved.value,
          datum: headDatum,
        },
      ],
      requiredSigners: [participantSignerHash(args.participantSigner)],
      invalidBefore: args.validityLowerSlot,
      invalidAfter: args.validityUpperSlot,
      metadata:
        args.includeMetadata === false
          ? undefined
          : new TxMetadata({ [HYDRA_METADATA_LABEL]: new TxMetadatumText(HYDRA_CLOSE_TX_NAME) }),
      changeAddress,
      fee: args.fee,
    },
    {
      onScriptResult: (rdmr, result, _exBudget, logs, _callArgs, _scriptHash, _tx, failure) => {
        resultCount++;
        scriptLogs.push(...logs);
        const resultObj = result as unknown as { msg?: unknown; addInfos?: unknown };
        if (typeof resultObj?.msg === "string") {
          errorResultText = `${resultObj.msg} addInfos=${JSON.stringify(resultObj.addInfos ?? null)}`;
        }
        if (failure !== undefined) {
          scriptFailed = true;
        }
      },
      onScriptInvalid: (rdmr, logs) => {
        scriptFailed = true;
        invalidLogs.push(`${rdmr.tag}/${rdmr.index}:[${logs.join(" | ")}]`);
      },
    },
  );
  if (scriptFailed) {
    console.log(
      `event=close_tx_build head=${txKey(args.headInput)} redeemer=${redeemerKind} ` +
        `snapshot=${snapshot.number.toString()} version=${openVersion.toString()} ok=false`,
    );
    throw new CloseTxError(
      `buildCloseTx: scripts rejected the Close transaction (results=${resultCount}); invalid=${invalidLogs.join(" ; ")} ${errorResultText}`,
    );
  }

  const outputs = tx.body.outputs;
  const headOutputIndex = 0;
  const headOutput = outputs[headOutputIndex];
  if (headOutput === undefined) {
    throw new CloseTxError("buildCloseTx: built tx has no head output at index 0");
  }
  const changeOutput = outputs[outputs.length - 1];
  const changeLovelaces = changeOutput?.value.lovelaces ?? 0n;

  const sortedKeys = inputs
    .map((input) => txKey(input.utxo))
    .sort((a, b) => {
      const aRef = inputs.find((i) => txKey(i.utxo) === a)!.utxo.utxoRef;
      const bRef = inputs.find((i) => txKey(i.utxo) === b)!.utxo.utxoRef;
      const cmp = compareHex(aRef.id.toString(), bRef.id.toString());
      return cmp !== 0 ? cmp : aRef.index - bRef.index;
    });
  const headInputIndex = sortedKeys.indexOf(txKey(args.headInput));

  const redeemers = tx.witnesses.redeemers ?? [];
  const exUnits: TxExUnitsEntry[] = redeemers.map((r) => ({
    tag: r.tag,
    index: r.index,
    mem: BigInt(r.execUnits.mem),
    steps: BigInt(r.execUnits.cpu),
  }));
  const totalExUnitsMem = exUnits.reduce((n, e) => n + e.mem, 0n);
  const totalExUnitsSteps = exUnits.reduce((n, e) => n + e.steps, 0n);

  const bodyBytes = new Uint8Array(tx.body.toCborBytes());
  const txBytes = new Uint8Array(tx.toCborBytes());
  const fee = BigInt(tx.body.fee);

  console.log(
    `event=close_tx_build head=${txKey(args.headInput)} redeemer=${redeemerKind} ` +
      `snapshot=${snapshot.number.toString()} version=${openVersion.toString()} ` +
      `outputs=${outputs.length} body_bytes=${bodyBytes.length} tx_bytes=${txBytes.length} ` +
      `fee=${fee.toString()} deadline=${contestationDeadline.toString()} ` +
      `overhead=${headAdaOverhead.toString()} ex_units_mem=${totalExUnitsMem.toString()} ` +
      `ex_units_steps=${totalExUnitsSteps.toString()} ok=true`,
  );

  return {
    tx,
    bodyBytes,
    bodySize: bodyBytes.length,
    txBytes,
    txSize: txBytes.length,
    fee,
    changeLovelaces,
    headInputIndex,
    headOutputIndex,
    headOutput,
    headAddress,
    headOutputValue: headOutput.value,
    headAdaOverhead,
    contestationPeriodMs,
    depositPeriodMs,
    contestationDeadline,
    snapshotNumber: BigInt(snapshot.number),
    redeemerKind,
    accumulatorCommitment,
    headDatum,
    headDatumCbor: new Uint8Array(dataToCbor(headDatum)),
    redeemer,
    redeemerCbor: new Uint8Array(dataToCbor(redeemer)),
    exUnits,
    totalExUnitsMem,
    totalExUnitsSteps,
    scriptLogs,
  };
}

