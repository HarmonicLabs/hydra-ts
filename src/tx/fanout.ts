/**
 * Hydra L1 Fanout / PartialFanout transaction builders (slice 19).
 *
 * Ports `hydra-tx/src/Hydra/Tx/Fanout.hs` (`fanoutTx`, `partialFanoutTx`,
 * `finalPartialFanoutTx` and `Hydra.Contract.HeadState` Input redeemer kinds) at
 * pinned commit cardano-scaling/hydra
 * 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0).
 *
 * Source note: the slice's research URLs carried a trailing backtick and fetched
 * 404 (`research/SOURCES.md`); the pinned Haskell sources were fetched live at the
 * same commit and read directly (Fanout.hs, HeadState.hs, Head.hs, Contract/CRS.hs,
 * Contract/Util.hs, Contract/MintAction.hs, Ledger/Cardano/Builder.hs).
 *
 * Haskell body shapes:
 *
 *  - Full `fanoutTx scriptRegistry utxo utxoToCommit utxoToDecommit (headInput,
 *    headOut) deadlineSlotNo headTokenScript`:
 *      * input `(headInput, PReferenceScript headScriptRef (Fanout redeemer))`;
 *      * reference inputs `[headScriptRef, crsScriptRef]`;
 *      * outputs = fanout outputs ++ commit outputs (commit UTxO minus utxo)
 *        ++ decommit outputs (decommit minus utxo <> commit), each group in
 *        TxIn order; the whole list is a permutation of `allToFanout`;
 *      * burns all head tokens with μHead `Burn`; NO continuing head output;
 *      * lower validity bound = `deadlineSlotNo + 1`, no upper bound;
 *      * metadata `55555: "HydraV2/FanoutTx"`;
 *      * redeemer `Head.Fanout { numberOfFanoutOutputs = size allToFanout,
 *        proof = <compressed G1 quotient commitment>, crsRef = crsReference ref }`.
 *      * `accumulator = buildFromUTxO allToFanout` (on-chain element bytes:
 *        `buildOnChainAccumulator`, see `onChainElementFromTxOut` below);
 *        `proof = createMembershipProofFromUTxO allToFanout accumulator
 *        (crsG1Points (requiredCRSPointCount accumulator))` — because the subset is
 *        the whole accumulator, this is the empty-set commitment = G1 generator
 *        (`mustDistributeAll` on-chain).
 *  - `partialFanoutTx scriptRegistry utxoToDistribute (headInput, headOut)
 *    deadlineSlotNo progressDatum remainingAccumulator`:
 *      * input `(headInput, PReferenceScript headScriptRef (PartialFanout redeemer))`;
 *      * reference inputs `[headScriptRef, crsScriptRef]`;
 *      * outputs = continuing head output (first) with datum
 *        `Head.FanoutProgress FanoutProgressDatum { headId, parties,
 *        contestationDeadline, accumulatorCommitment = getAccumulatorCommitment
 *        remainingAccumulator, headAdaOverhead }` and value `headValue <>
 *        negateValue (UTxO.totalValue utxoToDistribute)` ++ distributed outputs;
 *      * NO mint/burn; validity lower = deadlineSlotNo + 1; metadata
 *        `55555: "HydraV2/PartialFanoutTx"`;
 *      * redeemer `Head.PartialFanout { numberOfPartialOutputs = size
 *        utxoToDistribute, crsRef }`. The on-chain membership proof is the
 *        continuing output datum's new accumulator commitment (checked against the
 *        input datum's commitment via `checkMembershipPairing`); the redeemer
 *        carries only the count and CRS ref.
 *  - `finalPartialFanoutTx scriptRegistry utxoToDistribute remainingAccumulator
 *    (headInput, headOut) deadlineSlotNo headTokenScript`:
 *      * input `(headInput, PReferenceScript headScriptRef (FinalPartialFanout redeemer))`;
 *      * outputs = distributed outputs (all remaining; no head output);
 *      * burns all head tokens (μHead `Burn`);
 *      * redeemer `Head.FinalPartialFanout { numberOfPartialOutputs, proof, crsRef }`
 *        where `proof = createMembershipProofFromUTxO utxoToDistribute
 *        remainingAccumulator (crsG1Points (requiredCRSPointCount remainingAccumulator))`
 *        (G1 generator when the batch drains the accumulator);
 *      * lower validity bound = deadlineSlotNo + 1; metadata
 *        `55555: "HydraV2/FinalPartialFanoutTx"`.
 *
 * Redeemer `Head.Input` constructor indices (`makeIsDataIndexed` in HeadState.hs):
 * Increment 0, Decrement 1, Close 2, Contest 3, Fanout 4, PartialFanout 5,
 * FinalPartialFanout 6. `BuiltinBLS12_381_G1_Element` fields encode as the 48-byte
 * compressed G1 point (`DataB`), and `TxOutRef` as `Constr 0 [B txId, I ix]`.
 *
 * Datum `Head.FanoutProgress` carries `State.FanoutProgress = Constr 3` around the
 * single-constructor `FanoutProgressDatum`: `Constr 3 [Constr 0 [headId, parties,
 * contestationDeadline, accumulatorCommitment, headAdaOverhead]]`.
 *
 * Batch limit: the published CRS datum carries `KZGParameters.defaultItems = 30`
 * G2 points and `checkMembershipPairing` rejects `ints.length >= crsG2.length`, so
 * every fanout path distributes at most `deployedFanoutBatchSize = 29` outputs per
 * transaction (`Hydra.Contract.KZGParameters`). `splitFanoutBatches` splits a
 * selection above the limit in TxIn order; a single tx given more throws
 * `FanoutBatchTooLargeError` carrying the named `limit = 29`.
 */
import { TxBuilder, type GenesisInfos } from "@harmoniclabs/buildooor";
import { sha2_256_sync } from "@harmoniclabs/crypto";
import {
  Address,
  Hash32,
  TxMetadata,
  TxMetadatumText,
  TxOut,
  type TxOutRef,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import {
  DataB,
  DataConstr,
  DataI,
  DataList,
  dataFromCbor,
  dataToCbor,
  type Data,
} from "@harmoniclabs/plutus-data";
import type { ProtocolParameters } from "@harmoniclabs/cardano-ledger-ts";
import {
  build,
  computeG1CommitmentBytes,
  requiredCRSPointCount,
  type Accumulator,
  accumulatorSize,
} from "../accumulator/accumulator";
import { loadCRS, type CRS } from "../accumulator/crs";
import { createMembershipProof } from "../accumulator/proof";
import { DEFAULT_CRS_G2_ITEMS, DEPLOYED_FANOUT_BATCH_SIZE } from "../accumulator/g2Datum";
import type { Party } from "../crypto/hydraKeys";
import { mkHeadTokenScript, type AppliedHeadPolicy } from "./headId";
import {
  HYDRA_METADATA_LABEL,
  byteStringData,
  currencySymbolData,
  partiesToDataList,
  txOutRefToData,
} from "./init";
import { partyFromChainData, toTxBuilderProtocolParams } from "./params";
import { hydraScriptArtifacts } from "./scriptCatalogue";
import type { TxExUnitsEntry } from "./close";
import type { DecodedClosedDatum } from "./close";
import { serialiseDataOnChain } from "./decrement";

/** `mkHydraHeadV2TxName "FanoutTx"` = "HydraV2/FanoutTx". */
export const HYDRA_FANOUT_TX_NAME = "HydraV2/FanoutTx";
/** `mkHydraHeadV2TxName "PartialFanoutTx"` = "HydraV2/PartialFanoutTx". */
export const HYDRA_PARTIAL_FANOUT_TX_NAME = "HydraV2/PartialFanoutTx";
/** `mkHydraHeadV2TxName "FinalPartialFanoutTx"` = "HydraV2/FinalPartialFanoutTx". */
export const HYDRA_FINAL_PARTIAL_FANOUT_TX_NAME = "HydraV2/FinalPartialFanoutTx";

/** `Hydra.Contract.KZGParameters.deployedFanoutBatchSize` (max outputs per fanout tx). */
export const FANOUT_BATCH_SIZE = DEPLOYED_FANOUT_BATCH_SIZE;

/** Typed error for invalid Fanout / PartialFanout builder inputs. */
export class FanoutTxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FanoutTxError";
  }
}

/** A single fanout transaction's output count exceeds the deployed G2 CRS limit. */
export class FanoutBatchTooLargeError extends FanoutTxError {
  readonly kind: "Fanout" | "PartialFanout" | "FinalPartialFanout";
  readonly requested: number;
  readonly limit: number;

  constructor(
    kind: "Fanout" | "PartialFanout" | "FinalPartialFanout",
    requested: number,
    limit: number = FANOUT_BATCH_SIZE,
  ) {
    super(
      `${kind}: ${requested} outputs exceeds the deployed fanout batch size limit ${limit} ` +
        `(verification consumes ${requested + 1} G2 points, the deployed CRS datum carries ${DEFAULT_CRS_G2_ITEMS})`,
    );
    this.name = "FanoutBatchTooLargeError";
    this.kind = kind;
    this.requested = requested;
    this.limit = limit;
  }
}

/** `checkPartialFanout`'s `PartialFanoutZeroOutputs`: partial fanout needs > 0 outputs. */
export class PartialFanoutZeroOutputsError extends FanoutTxError {
  constructor() {
    super("PartialFanout: numberOfPartialOutputs must be > 0");
    this.name = "PartialFanoutZeroOutputsError";
  }
}

/** `checkPartialFanout`'s `PartialFanoutCannotBeLastBatch`: the last batch must be FinalPartialFanout. */
export class PartialFanoutLastBatchError extends FanoutTxError {
  constructor(remainingSize: number) {
    super(
      `PartialFanout: remaining accumulator size ${remainingSize} is empty (G1 generator commitment); ` +
        "the last batch must use FinalPartialFanout (burns head tokens)",
    );
    this.name = "PartialFanoutLastBatchError";
  }
}

/** `checkFinalPartialFanout`'s `FinalPartialFanoutZeroOutputs`: > 0 outputs required. */
export class FinalPartialFanoutZeroOutputsError extends FanoutTxError {
  constructor() {
    super("FinalPartialFanout: numberOfPartialOutputs must be > 0");
    this.name = "FinalPartialFanoutZeroOutputsError";
  }
}

function requireBytes(value: Uint8Array, length: number, what: string): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== length) {
    throw new FanoutTxError(
      `${what}: expected ${length} bytes, got ${value instanceof Uint8Array ? value.length : typeof value}`,
    );
  }
  return new Uint8Array(value);
}

/** `BuiltinBLS12_381_G1_Element` field: 48-byte compressed G1 point as `DataB`. */
export function requireG1Proof(proof: Uint8Array, what = "proof"): Uint8Array {
  return requireBytes(proof, 48, what);
}

/** `MintAction.Burn` redeemer (`makeIsDataIndexed [('Burn, 1)]` -> `Constr 1 []`; CBOR `d87a80`). */
export function mintActionBurnRedeemer(): DataConstr {
  return new DataConstr(1n, []);
}

/** Canonical CBOR bytes of the μHead Burn redeemer (`d87a80`). */
export function mintActionBurnRedeemerCbor(): Uint8Array {
  return new Uint8Array(dataToCbor(mintActionBurnRedeemer()));
}

// ---------------------------------------------------------------------------
// Redeemers (Head.Input Fanout=4 / PartialFanout=5 / FinalPartialFanout=6)
// ---------------------------------------------------------------------------

export interface FanoutRedeemerFields {
  /** `numberOfFanoutOutputs = fromIntegral (UTxO.size allToFanout)`. */
  readonly numberOfFanoutOutputs: bigint;
  /** 48-byte compressed G1 membership proof (quotient commitment). */
  readonly proof: Uint8Array;
  /** CRS reference-script `TxOutRef` (`toPlutusTxOutRef crsScriptRef`). */
  readonly crsRef: TxOutRef;
}

/** `Head.Fanout`: `Constr 4 [DataI n, 48-byte proof, crsRef]`. */
export function fanoutRedeemer(fields: FanoutRedeemerFields): DataConstr {
  if (typeof fields.numberOfFanoutOutputs !== "bigint" || fields.numberOfFanoutOutputs < 0n) {
    throw new FanoutTxError("fanoutRedeemer: numberOfFanoutOutputs must be a non-negative bigint");
  }
  const proof = requireG1Proof(fields.proof, "fanoutRedeemer.proof");
  return new DataConstr(4n, [
    new DataI(fields.numberOfFanoutOutputs),
    byteStringData(proof),
    txOutRefToData(fields.crsRef),
  ]);
}

/** Canonical CBOR bytes of the Fanout redeemer. */
export function fanoutRedeemerCbor(fields: FanoutRedeemerFields): Uint8Array {
  return new Uint8Array(dataToCbor(fanoutRedeemer(fields)));
}

export interface PartialFanoutRedeemerFields {
  /** `numberOfPartialOutputs = fromIntegral (UTxO.size utxoToDistribute)`. */
  readonly numberOfPartialOutputs: bigint;
  /** CRS reference-script `TxOutRef`. */
  readonly crsRef: TxOutRef;
}

/** `Head.PartialFanout`: `Constr 5 [DataI n, crsRef]` (proof is the new datum commitment). */
export function partialFanoutRedeemer(fields: PartialFanoutRedeemerFields): DataConstr {
  if (typeof fields.numberOfPartialOutputs !== "bigint" || fields.numberOfPartialOutputs < 0n) {
    throw new FanoutTxError("partialFanoutRedeemer: numberOfPartialOutputs must be a non-negative bigint");
  }
  return new DataConstr(5n, [
    new DataI(fields.numberOfPartialOutputs),
    txOutRefToData(fields.crsRef),
  ]);
}

/** Canonical CBOR bytes of the PartialFanout redeemer. */
export function partialFanoutRedeemerCbor(fields: PartialFanoutRedeemerFields): Uint8Array {
  return new Uint8Array(dataToCbor(partialFanoutRedeemer(fields)));
}

export interface FinalPartialFanoutRedeemerFields {
  /** `numberOfPartialOutputs = fromIntegral (UTxO.size utxoToDistribute)`. */
  readonly numberOfPartialOutputs: bigint;
  /** 48-byte compressed G1 membership proof. */
  readonly proof: Uint8Array;
  /** CRS reference-script `TxOutRef`. */
  readonly crsRef: TxOutRef;
}

/** `Head.FinalPartialFanout`: `Constr 6 [DataI n, 48-byte proof, crsRef]`. */
export function finalPartialFanoutRedeemer(
  fields: FinalPartialFanoutRedeemerFields,
): DataConstr {
  if (typeof fields.numberOfPartialOutputs !== "bigint" || fields.numberOfPartialOutputs < 0n) {
    throw new FanoutTxError(
      "finalPartialFanoutRedeemer: numberOfPartialOutputs must be a non-negative bigint",
    );
  }
  const proof = requireG1Proof(fields.proof, "finalPartialFanoutRedeemer.proof");
  return new DataConstr(6n, [
    new DataI(fields.numberOfPartialOutputs),
    byteStringData(proof),
    txOutRefToData(fields.crsRef),
  ]);
}

/** Canonical CBOR bytes of the FinalPartialFanout redeemer. */
export function finalPartialFanoutRedeemerCbor(
  fields: FinalPartialFanoutRedeemerFields,
): Uint8Array {
  return new Uint8Array(dataToCbor(finalPartialFanoutRedeemer(fields)));
}

// ---------------------------------------------------------------------------
// FanoutProgress datum (Head.FanoutProgress FanoutProgressDatum)
// ---------------------------------------------------------------------------

export interface FanoutProgressDatumFields {
  /** Head currency symbol (28 bytes). */
  readonly headId: Uint8Array;
  readonly parties: readonly Party[];
  /** POSIX milliseconds. */
  readonly contestationDeadline: bigint;
  /** 48-byte compressed G1 commitment of the remaining accumulator. */
  readonly accumulatorCommitment: Uint8Array;
  readonly headAdaOverhead: bigint;
}

function fanoutProgressDatumInner(fields: FanoutProgressDatumFields): DataConstr {
  if (!(fields.headId instanceof Uint8Array) || fields.headId.length !== 28) {
    throw new FanoutTxError(
      `fanoutProgressDatum: headId must be 28 bytes, got ${fields.headId?.length ?? typeof fields.headId}`,
    );
  }
  if (typeof fields.contestationDeadline !== "bigint" || fields.contestationDeadline < 0n) {
    throw new FanoutTxError("fanoutProgressDatum: contestationDeadline must be a non-negative bigint");
  }
  if (!(fields.accumulatorCommitment instanceof Uint8Array) || fields.accumulatorCommitment.length !== 48) {
    throw new FanoutTxError(
      `fanoutProgressDatum: accumulatorCommitment must be 48 compressed G1 bytes, got ${fields.accumulatorCommitment?.length ?? typeof fields.accumulatorCommitment}`,
    );
  }
  if (typeof fields.headAdaOverhead !== "bigint") {
    throw new FanoutTxError("fanoutProgressDatum: headAdaOverhead must be a bigint");
  }
  return new DataConstr(0n, [
    currencySymbolData(fields.headId),
    partiesToDataList(fields.parties),
    new DataI(fields.contestationDeadline),
    byteStringData(new Uint8Array(fields.accumulatorCommitment)),
    new DataI(fields.headAdaOverhead),
  ]);
}

/**
 * `Head.FanoutProgress FanoutProgressDatum` Plutus Data (`State.FanoutProgress = Constr 3`):
 * `Constr 3 [Constr 0 [headId, parties, contestationDeadline, accumulatorCommitment,
 *                       headAdaOverhead]]`.
 */
export function fanoutProgressDatum(fields: FanoutProgressDatumFields): DataConstr {
  return new DataConstr(3n, [fanoutProgressDatumInner(fields)]);
}

/** Canonical CBOR bytes of the FanoutProgress datum. */
export function fanoutProgressDatumCbor(fields: FanoutProgressDatumFields): Uint8Array {
  return new Uint8Array(dataToCbor(fanoutProgressDatum(fields)));
}

/** `progressFromClosed` off-chain helper: the fields a Progress datum inherits from Closed. */
export function fanoutProgressFromClosed(closed: DecodedClosedDatum): FanoutProgressDatumFields {
  return {
    headId: new Uint8Array(closed.headId),
    parties: closed.parties,
    contestationDeadline: closed.contestationDeadline,
    accumulatorCommitment: new Uint8Array(closed.accumulatorCommitment),
    headAdaOverhead: closed.headAdaOverhead,
  };
}

/** Decode an inline `Head.FanoutProgress FanoutProgressDatum`; null when absent/malformed. */
export function decodeFanoutProgressDatum(datum: Data | undefined): FanoutProgressDatumFields | null {
  if (datum === undefined) return null;
  let data: Data = datum;
  if (
    !(datum instanceof DataConstr) &&
    typeof (datum as unknown as { toCbor?: () => Uint8Array }).toCbor === "function"
  ) {
    try {
      data = dataFromCbor(
        new Uint8Array((datum as unknown as { toCbor(): Uint8Array }).toCbor()),
      );
    } catch {
      return null;
    }
  }
  if (!(data instanceof DataConstr) || data.constr !== 3n || data.fields.length !== 1) return null;
  const inner = data.fields[0];
  if (!(inner instanceof DataConstr) || inner.constr !== 0n) return null;
  const f = inner.fields;
  if (f.length !== 5) return null;

  const headId = f[0];
  const parties = f[1];
  const deadline = f[2];
  const commitment = f[3];
  const overhead = f[4];
  if (!(headId instanceof DataB) || headId.bytes.length !== 28) return null;
  if (!(parties instanceof DataList)) return null;
  if (!(deadline instanceof DataI) || deadline.int < 0n) return null;
  if (!(commitment instanceof DataB) || commitment.bytes.length !== 48) return null;
  if (!(overhead instanceof DataI)) return null;

  const parsedParties: Party[] = [];
  for (const item of parties.list) {
    if (!(item instanceof DataB) || item.bytes.length !== 32) return null;
    try {
      parsedParties.push(partyFromChainData(item));
    } catch {
      return null;
    }
  }
  return {
    headId: new Uint8Array(headId.bytes),
    parties: parsedParties,
    contestationDeadline: deadline.int,
    accumulatorCommitment: new Uint8Array(commitment.bytes),
    headAdaOverhead: overhead.int,
  };
}

// ---------------------------------------------------------------------------
// Batch limit helpers (deployedFanoutBatchSize = 29)
// ---------------------------------------------------------------------------

/**
 * Split a fanout selection into per-transaction batches of at most `batchSize`
 * (default `deployedFanoutBatchSize = 29`) in canonical TxIn order. Empty input
 * returns `[]`; a selection already within the limit is one batch. Callers decide
 * which batch may be the final `FinalPartialFanout` step (the one that drains the
 * remaining accumulator); a `PartialFanout` step must leave the accumulator
 * non-empty (`PartialFanoutCannotBeLastBatch`).
 */
export function splitFanoutBatches<T extends UTxO>(
  utxos: readonly T[],
  batchSize: number = FANOUT_BATCH_SIZE,
): T[][] {
  if (!Number.isInteger(batchSize) || batchSize <= 0) {
    throw new FanoutTxError(`splitFanoutBatches: batchSize must be a positive integer, got ${batchSize}`);
  }
  const sorted = [...utxos].sort((a, b) => UTxO.sort(a, b));
  const batches: T[][] = [];
  for (let i = 0; i < sorted.length; i += batchSize) {
    batches.push(sorted.slice(i, i + batchSize));
  }
  return batches;
}

function checkFanoutBatchSize(
  kind: "Fanout" | "PartialFanout" | "FinalPartialFanout",
  count: number,
): void {
  if (count > FANOUT_BATCH_SIZE) {
    console.log(
      `event=fanout_batch_limit kind=${kind} requested=${count} limit=${FANOUT_BATCH_SIZE} ok=false`,
    );
    throw new FanoutBatchTooLargeError(kind, count);
  }
}

/**
 * On-chain element bytes of a TxOut: `sha2_256` of the ledger Plutus
 * `serialiseData` of its `toData("v2")` tree (Hydra.Contract.Util.hashTxOuts).
 * Plutus `serialiseData` writes `DataMap`s with definite length while
 * @harmoniclabs/plutus-data `dataToCbor` writes indefinite maps, so the fanout
 * polynomials must use these hashes to agree with `txOutsToSubsetScalars` on-chain
 * (same trap as slice 17's `onChainDecommitOutputsHash`).
 */
export function onChainElementFromTxOut(txOut: TxOut): Uint8Array {
  return new Uint8Array(sha2_256_sync(serialiseDataOnChain(txOut.toData("v2"))));
}

/** Accumulator over UTxOs using on-chain ledger `serialiseData` element bytes. */
export function buildOnChainAccumulator(utxos: readonly UTxO[]): Accumulator {
  return build(utxos.map((utxo) => onChainElementFromTxOut(utxo.resolved)));
}

// ---------------------------------------------------------------------------
// Shared tx-building helpers
// ---------------------------------------------------------------------------

function txKey(utxo: UTxO): string {
  return `${utxo.utxoRef.id.toString().toLowerCase()}#${utxo.utxoRef.index}`;
}

function sortUtxos(entries: readonly UTxO[]): UTxO[] {
  return [...entries].sort((a, b) => UTxO.sort(a, b));
}

/** Left-biased UTxO union (Haskell `<>` on `Map TxIn TxOut`), in TxIn order. */
function unionUtxos(first: readonly UTxO[], second: readonly UTxO[] = []): UTxO[] {
  const byKey = new Map<string, UTxO>();
  for (const utxo of first) byKey.set(txKey(utxo), utxo);
  for (const utxo of second) {
    const key = txKey(utxo);
    if (!byKey.has(key)) byKey.set(key, utxo);
  }
  return sortUtxos([...byKey.values()]);
}

/** `UTxO.difference`: entries of `first` whose TxIn is not in `excluded`. */
function differenceUtxos(first: readonly UTxO[], excluded: readonly UTxO[]): UTxO[] {
  const excludedKeys = new Set(excluded.map(txKey));
  return sortUtxos(first.filter((utxo) => !excludedKeys.has(txKey(utxo))));
}

function totalValue(utxos: readonly UTxO[]): Value {
  return utxos.reduce((acc, utxo) => Value.add(acc, utxo.resolved.value), Value.zero);
}

/** Buildooor output preserving the original address, value, datum and ref script. */
function toBuildOutput(out: TxOut): {
  address: Address;
  value: Value;
  datum?: Data | Hash32;
  refScript?: TxOut["refScript"];
} {
  return {
    address: out.address,
    value: out.value,
    datum: out.datum,
    refScript: out.refScript,
  };
}

/**
 * `headTokensFromValue headTokenScript (txOutValueToValue headValue)` negated: the
 * burn value entry for every head-policy asset carried by the head input.
 */
function burnHeadTokensEntry(policyHashHex: string, headValue: Value): ReturnType<typeof Value.entry> {
  const want = policyHashHex.toLowerCase();
  const assets: { name: Uint8Array; quantity: bigint }[] = [];
  for (const entry of headValue) {
    if (entry.policy === "" || entry.policy.toLowerCase() !== want) continue;
    for (const asset of entry.assets) {
      assets.push({ name: new Uint8Array(asset.name), quantity: -BigInt(asset.quantity) });
    }
  }
  if (assets.length === 0) {
    throw new FanoutTxError(
      `buildFanoutTx: head input value carries no μHead policy ${policyHashHex} tokens to burn`,
    );
  }
  return Value.entry(policyHashHex, assets);
}

function resolveHeadTokenPolicy(args: {
  headTokenPolicy?: AppliedHeadPolicy;
  seedTxIn?: TxOutRef;
}): AppliedHeadPolicy {
  if (args.headTokenPolicy !== undefined) return args.headTokenPolicy;
  if (args.seedTxIn !== undefined) return mkHeadTokenScript(args.seedTxIn);
  throw new FanoutTxError("head token policy requires headTokenPolicy or seedTxIn");
}

function requireHeadReferenceScript(headReference: UTxO, expectedHash: string, what: string): void {
  const refScript = headReference.resolved.refScript as
    | { readonly hash?: { toString(): string } }
    | undefined;
  const actual = refScript?.hash?.toString().toLowerCase();
  if (actual !== expectedHash.toLowerCase()) {
    throw new FanoutTxError(
      `${what}: headReference refScript hash ${actual ?? "none"} != νHead ${expectedHash}`,
    );
  }
}

function compareHex(a: string, b: string): number {
  const ah = a.toLowerCase();
  const bh = b.toLowerCase();
  return ah < bh ? -1 : ah > bh ? 1 : 0;
}

function sortedInputKeys(inputs: readonly { utxo: UTxO }[]): string[] {
  return inputs
    .map((input) => txKey(input.utxo))
    .sort((a, b) => {
      const aRef = inputs.find((i) => txKey(i.utxo) === a)!.utxo.utxoRef;
      const bRef = inputs.find((i) => txKey(i.utxo) === b)!.utxo.utxoRef;
      const cmp = compareHex(aRef.id.toString(), bRef.id.toString());
      return cmp !== 0 ? cmp : aRef.index - bRef.index;
    });
}

function exUnitsOf(tx: import("@harmoniclabs/cardano-ledger-ts").Tx): TxExUnitsEntry[] {
  const redeemers = tx.witnesses.redeemers ?? [];
  return redeemers.map((r) => ({
    tag: r.tag,
    index: r.index,
    mem: BigInt(r.execUnits.mem),
    steps: BigInt(r.execUnits.cpu),
  }));
}

/** Truncated monomial G1 CRS `crsG1Points (requiredCRSPointCount acc)`. */
function truncatedG1CRS(acc: Accumulator, crs: CRS): CRS {
  const needed = requiredCRSPointCount(acc);
  if (needed > crs.g1Monomial.length) {
    throw new FanoutTxError(
      `fanout proof: accumulator needs ${needed} G1 CRS points, setup has ${crs.g1Monomial.length}`,
    );
  }
  return { ...crs, g1Monomial: crs.g1Monomial.slice(0, needed) };
}

function isG1GeneratorBytes(bytes: Uint8Array): boolean {
  const generator = computeG1CommitmentBytes(build([]));
  if (bytes.length !== generator.length) return false;
  for (let i = 0; i < bytes.length; i++) if (bytes[i] !== generator[i]) return false;
  return true;
}

// ---------------------------------------------------------------------------
// Full Fanout builder
// ---------------------------------------------------------------------------

export interface FanoutTxArgs {
  readonly network: "mainnet" | "testnet";
  /** Unadjusted L1 protocol parameters. */
  readonly protocolParams: ProtocolParameters;
  readonly genesisInfos?: GenesisInfos;
  /** Hydra `ScriptRegistry.headReference`: the νHead reference-script output. */
  readonly headReference: UTxO;
  /** Hydra `ScriptRegistry.crsReference`: the νCRS reference-script + CRS datum output. */
  readonly crsReference: UTxO;
  /** Applied μHead minting policy (or derive it via `seedTxIn`). */
  readonly headTokenPolicy?: AppliedHeadPolicy;
  readonly seedTxIn?: TxOutRef;
  /** Snapshotted L2 UTxO set (fanout group). */
  readonly utxo: readonly UTxO[];
  /** Snapshotted commit UTxO (minus `utxo` emitted in the commit group). */
  readonly utxoToCommit?: readonly UTxO[] | null;
  /** Snapshotted decommit UTxO (minus `utxo <> commit` emitted in the decommit group). */
  readonly utxoToDecommit?: readonly UTxO[] | null;
  /** Head state-machine output being spent (carries the νHead Closed inline datum). */
  readonly headInput: UTxO;
  /** Contestation deadline as slot: validity lower bound = deadlineSlotNo + 1. */
  readonly deadlineSlotNo: bigint;
  /** Wallet funding UTxOs (extra key inputs to pay fee / change). */
  readonly utxos?: readonly UTxO[];
  readonly changeAddress: Address | string;
  readonly fee?: bigint;
  readonly includeMetadata?: boolean;
}

export interface FanoutTxBuildResult {
  readonly tx: import("@harmoniclabs/cardano-ledger-ts").Tx;
  readonly bodyBytes: Uint8Array;
  readonly bodySize: number;
  readonly txBytes: Uint8Array;
  readonly txSize: number;
  readonly fee: bigint;
  readonly changeLovelaces: bigint;
  readonly headInputIndex: number;
  /** `numberOfFanoutOutputs` in the redeemer = `UTxO.size allToFanout`. */
  readonly numberOfFanoutOutputs: bigint;
  readonly fanoutOutputCount: number;
  /** Emitted payout outputs in body order (change output excluded). */
  readonly fanoutOutputs: readonly TxOut[];
  readonly allToFanoutCount: number;
  readonly accumulatedValue: Value;
  /** 48-byte compressed G1 proof (empty-set commitment for a complete fanout). */
  readonly proof: Uint8Array;
  readonly proofIsG1Generator: boolean;
  readonly redeemer: DataConstr;
  readonly redeemerCbor: Uint8Array;
  readonly exUnits: readonly TxExUnitsEntry[];
  readonly totalExUnitsMem: bigint;
  readonly totalExUnitsSteps: bigint;
  readonly scriptLogs: readonly string[];
}

/**
 * Build the balanced full Fanout transaction on a synthetic UTxO set with
 * buildooor. Mirrors Haskell `fanoutTx`: head reference-script witness + CRS
 * reference input, all owed outputs emitted in three ascending groups, μHead
 * Burn of the head tokens, lower validity bound `deadlineSlotNo + 1`, metadata
 * `55555: "HydraV2/FanoutTx"`, KZG empty-set membership proof (G1 generator).
 */
export function buildFanoutTx(args: FanoutTxArgs): FanoutTxBuildResult {
  const policy = resolveHeadTokenPolicy(args);
  requireHeadReferenceScript(args.headReference, hydraScriptArtifacts().head.hash, "buildFanoutTx");

  const utxo = sortUtxos(args.utxo);
  const utxoToCommit = args.utxoToCommit ?? [];
  const utxoToDecommit = args.utxoToDecommit ?? [];

  const allToFanout = unionUtxos(unionUtxos(utxo, utxoToCommit), utxoToDecommit);
  const orderedFanout = utxo;
  const orderedCommit = differenceUtxos(utxoToCommit, utxo);
  const orderedDecommit = differenceUtxos(utxoToDecommit, unionUtxos(utxo, utxoToCommit));
  const emitted = [...orderedFanout, ...orderedCommit, ...orderedDecommit];
  if (emitted.length !== allToFanout.length) {
    throw new FanoutTxError(
      `buildFanoutTx: emitted outputs (${emitted.length}) != UTxO.size allToFanout (${allToFanout.length}) ` +
        "(overlapping TxIn between utxo, utxoToCommit and utxoToDecommit)",
    );
  }
  const count = emitted.length;
  checkFanoutBatchSize("Fanout", count);

  const accumulator = buildOnChainAccumulator(allToFanout);
  const proof = new Uint8Array(
    createMembershipProof(
      allToFanout.map((utxo) => onChainElementFromTxOut(utxo.resolved)),
      accumulator,
      truncatedG1CRS(accumulator, loadCRS()),
    ),
  );
  const proofIsG1Generator = isG1GeneratorBytes(proof);

  const redeemer = fanoutRedeemer({
    numberOfFanoutOutputs: BigInt(count),
    proof,
    crsRef: args.crsReference.utxoRef,
  });

  const burnValue = burnHeadTokensEntry(policy.hashHex, args.headInput.resolved.value);
  const changeAddress =
    typeof args.changeAddress === "string"
      ? Address.fromString(args.changeAddress)
      : args.changeAddress;

  const extraInputs = (args.utxos ?? []).map((utxoEntry) => ({ utxo: utxoEntry }));
  const inputs = [
    {
      utxo: args.headInput,
      referenceScript: {
        refUtxo: args.headReference,
        datum: "inline" as const,
        redeemer,
      },
    },
    ...extraInputs,
  ];

  const builder = new TxBuilder(toTxBuilderProtocolParams(args.protocolParams), args.genesisInfos);
  const scriptLogs: string[] = [];
  const invalidLogs: string[] = [];
  let scriptFailed = false;
  let errorResultText = "";
  let resultCount = 0;

  const tx = builder.buildSync(
    {
      inputs,
      outputs: emitted.map((u) => toBuildOutput(u.resolved)),
      readonlyRefInputs: [args.headReference, args.crsReference],
      mints: [
        {
          value: burnValue,
          script: { inline: policy.script, redeemer: mintActionBurnRedeemer() },
        },
      ],
      invalidBefore: args.deadlineSlotNo + 1n,
      metadata:
        args.includeMetadata === false
          ? undefined
          : new TxMetadata({ [HYDRA_METADATA_LABEL]: new TxMetadatumText(HYDRA_FANOUT_TX_NAME) }),
      changeAddress,
      fee: args.fee,
    },
    {
      onScriptResult: (_rdmr, result, _exBudget, logs, callArgs, _scriptHash, _tx, failure) => {
        resultCount++;
        scriptLogs.push(...logs);
        const resultObj = result as unknown as { msg?: unknown; addInfos?: unknown };
        if (typeof resultObj?.msg === "string") {
          errorResultText = `${resultObj.msg} addInfos=${JSON.stringify(resultObj.addInfos ?? null)}`;
        }
        if (failure !== undefined) scriptFailed = true;
      },
      onScriptInvalid: (rdmr, logs) => {
        scriptFailed = true;
        invalidLogs.push(`${rdmr.tag}/${rdmr.index}:[${logs.join(" | ")}]`);
      },
    },
  );
  if (scriptFailed) {
    console.log(
      `event=fanout_tx_build head=${txKey(args.headInput)} outputs=${count} ` +
        `deadline_slot=${args.deadlineSlotNo.toString()} ok=false`,
    );
    throw new FanoutTxError(
      `buildFanoutTx: scripts rejected the Fanout transaction (results=${resultCount}); ` +
        `invalid=${invalidLogs.join(" ; ")} ${errorResultText}`,
    );
  }

  const outputs = tx.body.outputs;
  if (outputs.length < count) {
    throw new FanoutTxError(
      `buildFanoutTx: built tx has ${outputs.length} outputs, expected at least ${count}`,
    );
  }
  const fanoutOutputs = outputs.slice(0, count);
  const changeOutput = outputs[outputs.length - 1];
  const changeLovelaces = changeOutput?.value.lovelaces ?? 0n;

  const sortedKeys = sortedInputKeys(inputs);
  const headInputIndex = sortedKeys.indexOf(txKey(args.headInput));

  const exUnits = exUnitsOf(tx);
  const totalExUnitsMem = exUnits.reduce((n, e) => n + e.mem, 0n);
  const totalExUnitsSteps = exUnits.reduce((n, e) => n + e.steps, 0n);

  const bodyBytes = new Uint8Array(tx.body.toCborBytes());
  const txBytes = new Uint8Array(tx.toCborBytes());
  const fee = BigInt(tx.body.fee);

  console.log(
    `event=fanout_tx_build head=${txKey(args.headInput)} outputs=${count} ` +
      `all_to_fanout=${allToFanout.length} proof_generator=${String(proofIsG1Generator)} ` +
      `validity_lower=${(args.deadlineSlotNo + 1n).toString()} body_bytes=${bodyBytes.length} ` +
      `tx_bytes=${txBytes.length} fee=${fee.toString()} ` +
      `ex_units_mem=${totalExUnitsMem.toString()} ex_units_steps=${totalExUnitsSteps.toString()} ok=true`,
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
    numberOfFanoutOutputs: BigInt(count),
    fanoutOutputCount: count,
    fanoutOutputs,
    allToFanoutCount: allToFanout.length,
    accumulatedValue: totalValue(allToFanout),
    proof,
    proofIsG1Generator,
    redeemer,
    redeemerCbor: new Uint8Array(dataToCbor(redeemer)),
    exUnits,
    totalExUnitsMem,
    totalExUnitsSteps,
    scriptLogs,
  };
}

// ---------------------------------------------------------------------------
// PartialFanout builder (Closed|FanoutProgress -> FanoutProgress)
// ---------------------------------------------------------------------------

export interface PartialFanoutTxArgs {
  readonly network: "mainnet" | "testnet";
  readonly protocolParams: ProtocolParameters;
  readonly genesisInfos?: GenesisInfos;
  readonly headReference: UTxO;
  readonly crsReference: UTxO;
  /** Subset of UTxOs to distribute in this partial fanout (<= 29 outputs). */
  readonly utxoToDistribute: readonly UTxO[];
  /** Head state-machine output being spent (Closed or FanoutProgress datum). */
  readonly headInput: UTxO;
  /** Validity lower bound = deadlineSlotNo + 1. */
  readonly deadlineSlotNo: bigint;
  /** Fields of the current progress datum (callers convert ClosedDatum if needed). */
  readonly progressDatum: FanoutProgressDatumFields;
  /** Remaining accumulator after removing the distributed subset. */
  readonly remainingAccumulator: Accumulator;
  readonly utxos?: readonly UTxO[];
  readonly changeAddress: Address | string;
  readonly fee?: bigint;
  readonly includeMetadata?: boolean;
}

export interface PartialFanoutTxBuildResult {
  readonly tx: import("@harmoniclabs/cardano-ledger-ts").Tx;
  readonly bodyBytes: Uint8Array;
  readonly bodySize: number;
  readonly txBytes: Uint8Array;
  readonly txSize: number;
  readonly fee: bigint;
  readonly changeLovelaces: bigint;
  readonly headInputIndex: number;
  readonly headOutputIndex: number;
  readonly distributedOutputsStartIndex: number;
  readonly numberOfPartialOutputs: bigint;
  readonly distributedOutputCount: number;
  readonly headOutput: TxOut;
  readonly headAddress: Address;
  readonly headOutputValue: Value;
  readonly distributedValue: Value;
  readonly remainingAccumulatorSize: number;
  /** Continuing datum's accumulator commitment = 48-byte membership proof of this step. */
  readonly remainingAccumulatorCommitment: Uint8Array;
  readonly remainingIsG1Generator: boolean;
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
 * Build the balanced PartialFanout transaction (Closed -> FanoutProgress or
 * FanoutProgress -> FanoutProgress). Mirrors Haskell `partialFanoutTx`: continuing
 * head output first with the reduced value and updated FanoutProgress datum, the
 * distributed outputs next, no burn, lower validity bound `deadlineSlotNo + 1`,
 * metadata `55555: "HydraV2/PartialFanoutTx"`.
 */
export function buildPartialFanoutTx(args: PartialFanoutTxArgs): PartialFanoutTxBuildResult {
  requireHeadReferenceScript(args.headReference, hydraScriptArtifacts().head.hash, "buildPartialFanoutTx");

  const distributed = sortUtxos(args.utxoToDistribute);
  const count = distributed.length;
  if (count === 0) {
    console.log(
      `event=partial_fanout_tx_build head=${txKey(args.headInput)} distributed=0 limit=${FANOUT_BATCH_SIZE} ok=false`,
    );
    throw new PartialFanoutZeroOutputsError();
  }
  checkFanoutBatchSize("PartialFanout", count);

  const remainingSize = accumulatorSize(args.remainingAccumulator);
  const remainingCommitment = new Uint8Array(computeG1CommitmentBytes(args.remainingAccumulator));
  if (isG1GeneratorBytes(remainingCommitment)) {
    console.log(
      `event=partial_fanout_tx_build head=${txKey(args.headInput)} distributed=${count} ` +
        `remaining_size=${remainingSize} ok=false reason=last_batch`,
    );
    throw new PartialFanoutLastBatchError(remainingSize);
  }

  const headDatum = fanoutProgressDatum({
    ...args.progressDatum,
    accumulatorCommitment: remainingCommitment,
  });

  const distributedValue = totalValue(distributed);
  const headOutputValue = Value.sub(args.headInput.resolved.value, distributedValue);

  const redeemer = partialFanoutRedeemer({
    numberOfPartialOutputs: BigInt(count),
    crsRef: args.crsReference.utxoRef,
  });

  const changeAddress =
    typeof args.changeAddress === "string"
      ? Address.fromString(args.changeAddress)
      : args.changeAddress;

  const extraInputs = (args.utxos ?? []).map((utxoEntry) => ({ utxo: utxoEntry }));
  const inputs = [
    {
      utxo: args.headInput,
      referenceScript: {
        refUtxo: args.headReference,
        datum: "inline" as const,
        redeemer,
      },
    },
    ...extraInputs,
  ];

  const builder = new TxBuilder(toTxBuilderProtocolParams(args.protocolParams), args.genesisInfos);
  const scriptLogs: string[] = [];
  const invalidLogs: string[] = [];
  let scriptFailed = false;
  let errorResultText = "";
  let resultCount = 0;

  const tx = builder.buildSync(
    {
      inputs,
      outputs: [
        {
          address: args.headInput.resolved.address,
          value: headOutputValue,
          datum: headDatum,
        },
        ...distributed.map((u) => toBuildOutput(u.resolved)),
      ],
      readonlyRefInputs: [args.headReference, args.crsReference],
      invalidBefore: args.deadlineSlotNo + 1n,
      metadata:
        args.includeMetadata === false
          ? undefined
          : new TxMetadata({
              [HYDRA_METADATA_LABEL]: new TxMetadatumText(HYDRA_PARTIAL_FANOUT_TX_NAME),
            }),
      changeAddress,
      fee: args.fee,
    },
    {
      onScriptResult: (_rdmr, result, _exBudget, logs, _callArgs, _scriptHash, _tx, failure) => {
        resultCount++;
        scriptLogs.push(...logs);
        const resultObj = result as unknown as { msg?: unknown; addInfos?: unknown };
        if (typeof resultObj?.msg === "string") {
          errorResultText = `${resultObj.msg} addInfos=${JSON.stringify(resultObj.addInfos ?? null)}`;
        }
        if (failure !== undefined) scriptFailed = true;
      },
      onScriptInvalid: (rdmr, logs) => {
        scriptFailed = true;
        invalidLogs.push(`${rdmr.tag}/${rdmr.index}:[${logs.join(" | ")}]`);
      },
    },
  );
  if (scriptFailed) {
    console.log(
      `event=partial_fanout_tx_build head=${txKey(args.headInput)} distributed=${count} ` +
        `remaining_size=${remainingSize} deadline_slot=${args.deadlineSlotNo.toString()} ok=false`,
    );
    throw new FanoutTxError(
      `buildPartialFanoutTx: scripts rejected the PartialFanout transaction (results=${resultCount}); ` +
        `invalid=${invalidLogs.join(" ; ")} ${errorResultText}`,
    );
  }

  const outputs = tx.body.outputs;
  const headOutputIndex = 0;
  const headOutput = outputs[headOutputIndex];
  if (headOutput === undefined) {
    throw new FanoutTxError("buildPartialFanoutTx: built tx has no continuing head output at index 0");
  }
  const changeOutput = outputs[outputs.length - 1];
  const changeLovelaces = changeOutput?.value.lovelaces ?? 0n;

  const sortedKeys = sortedInputKeys(inputs);
  const headInputIndex = sortedKeys.indexOf(txKey(args.headInput));

  const exUnits = exUnitsOf(tx);
  const totalExUnitsMem = exUnits.reduce((n, e) => n + e.mem, 0n);
  const totalExUnitsSteps = exUnits.reduce((n, e) => n + e.steps, 0n);

  const bodyBytes = new Uint8Array(tx.body.toCborBytes());
  const txBytes = new Uint8Array(tx.toCborBytes());
  const fee = BigInt(tx.body.fee);

  console.log(
    `event=partial_fanout_tx_build head=${txKey(args.headInput)} distributed=${count} ` +
      `remaining_size=${remainingSize} commitment=${Buffer.from(remainingCommitment).toString("hex")} ` +
      `validity_lower=${(args.deadlineSlotNo + 1n).toString()} outputs=${outputs.length} ` +
      `body_bytes=${bodyBytes.length} tx_bytes=${txBytes.length} fee=${fee.toString()} ` +
      `ex_units_mem=${totalExUnitsMem.toString()} ex_units_steps=${totalExUnitsSteps.toString()} ok=true`,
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
    distributedOutputsStartIndex: 1,
    numberOfPartialOutputs: BigInt(count),
    distributedOutputCount: count,
    headOutput,
    headAddress: args.headInput.resolved.address,
    headOutputValue,
    distributedValue,
    remainingAccumulatorSize: remainingSize,
    remainingAccumulatorCommitment: remainingCommitment,
    remainingIsG1Generator: isG1GeneratorBytes(remainingCommitment),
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

// ---------------------------------------------------------------------------
// FinalPartialFanout builder (FanoutProgress -> Final)
// ---------------------------------------------------------------------------

export interface FinalPartialFanoutTxArgs {
  readonly network: "mainnet" | "testnet";
  readonly protocolParams: ProtocolParameters;
  readonly genesisInfos?: GenesisInfos;
  readonly headReference: UTxO;
  readonly crsReference: UTxO;
  readonly headTokenPolicy?: AppliedHeadPolicy;
  readonly seedTxIn?: TxOutRef;
  /** All remaining UTxOs to distribute in this final step (<= 29 outputs). */
  readonly utxoToDistribute: readonly UTxO[];
  /** Accumulator the head output datum commits to (exactly `utxoToDistribute`). */
  readonly remainingAccumulator: Accumulator;
  /** Head FanoutProgress output being spent. */
  readonly headInput: UTxO;
  /** Validity lower bound = deadlineSlotNo + 1. */
  readonly deadlineSlotNo: bigint;
  readonly utxos?: readonly UTxO[];
  readonly changeAddress: Address | string;
  readonly fee?: bigint;
  readonly includeMetadata?: boolean;
}

export interface FinalPartialFanoutTxBuildResult {
  readonly tx: import("@harmoniclabs/cardano-ledger-ts").Tx;
  readonly bodyBytes: Uint8Array;
  readonly bodySize: number;
  readonly txBytes: Uint8Array;
  readonly txSize: number;
  readonly fee: bigint;
  readonly changeLovelaces: bigint;
  readonly headInputIndex: number;
  readonly numberOfPartialOutputs: bigint;
  readonly distributedOutputCount: number;
  readonly distributedOutputs: readonly TxOut[];
  readonly proof: Uint8Array;
  readonly proofIsG1Generator: boolean;
  readonly redeemer: DataConstr;
  readonly redeemerCbor: Uint8Array;
  readonly exUnits: readonly TxExUnitsEntry[];
  readonly totalExUnitsMem: bigint;
  readonly totalExUnitsSteps: bigint;
  readonly scriptLogs: readonly string[];
}

/**
 * Build the balanced FinalPartialFanout transaction (FanoutProgress -> Final).
 * Mirrors Haskell `finalPartialFanoutTx`: all remaining outputs emitted from
 * index 0, μHead Burn of the head tokens, KZG proof against `remainingAccumulator`
 * (empty quotient -> G1 generator), lower validity bound `deadlineSlotNo + 1`,
 * metadata `55555: "HydraV2/FinalPartialFanoutTx"`.
 */
export function buildFinalPartialFanoutTx(
  args: FinalPartialFanoutTxArgs,
): FinalPartialFanoutTxBuildResult {
  const policy = resolveHeadTokenPolicy(args);
  requireHeadReferenceScript(
    args.headReference,
    hydraScriptArtifacts().head.hash,
    "buildFinalPartialFanoutTx",
  );

  const distributed = sortUtxos(args.utxoToDistribute);
  const count = distributed.length;
  if (count === 0) {
    console.log(
      `event=final_partial_fanout_tx_build head=${txKey(args.headInput)} distributed=0 ok=false`,
    );
    throw new FinalPartialFanoutZeroOutputsError();
  }
  checkFanoutBatchSize("FinalPartialFanout", count);

  const proof = new Uint8Array(
    createMembershipProof(
      distributed.map((utxo) => onChainElementFromTxOut(utxo.resolved)),
      args.remainingAccumulator,
      truncatedG1CRS(args.remainingAccumulator, loadCRS()),
    ),
  );
  const proofIsG1Generator = isG1GeneratorBytes(proof);

  const redeemer = finalPartialFanoutRedeemer({
    numberOfPartialOutputs: BigInt(count),
    proof,
    crsRef: args.crsReference.utxoRef,
  });

  const burnValue = burnHeadTokensEntry(policy.hashHex, args.headInput.resolved.value);
  const changeAddress =
    typeof args.changeAddress === "string"
      ? Address.fromString(args.changeAddress)
      : args.changeAddress;

  const extraInputs = (args.utxos ?? []).map((utxoEntry) => ({ utxo: utxoEntry }));
  const inputs = [
    {
      utxo: args.headInput,
      referenceScript: {
        refUtxo: args.headReference,
        datum: "inline" as const,
        redeemer,
      },
    },
    ...extraInputs,
  ];

  const builder = new TxBuilder(toTxBuilderProtocolParams(args.protocolParams), args.genesisInfos);
  const scriptLogs: string[] = [];
  const invalidLogs: string[] = [];
  let scriptFailed = false;
  let errorResultText = "";
  let resultCount = 0;

  const tx = builder.buildSync(
    {
      inputs,
      outputs: distributed.map((u) => toBuildOutput(u.resolved)),
      readonlyRefInputs: [args.headReference, args.crsReference],
      mints: [
        {
          value: burnValue,
          script: { inline: policy.script, redeemer: mintActionBurnRedeemer() },
        },
      ],
      invalidBefore: args.deadlineSlotNo + 1n,
      metadata:
        args.includeMetadata === false
          ? undefined
          : new TxMetadata({
              [HYDRA_METADATA_LABEL]: new TxMetadatumText(HYDRA_FINAL_PARTIAL_FANOUT_TX_NAME),
            }),
      changeAddress,
      fee: args.fee,
    },
    {
      onScriptResult: (_rdmr, result, _exBudget, logs, _callArgs, _scriptHash, _tx, failure) => {
        resultCount++;
        scriptLogs.push(...logs);
        const resultObj = result as unknown as { msg?: unknown; addInfos?: unknown };
        if (typeof resultObj?.msg === "string") {
          errorResultText = `${resultObj.msg} addInfos=${JSON.stringify(resultObj.addInfos ?? null)}`;
        }
        if (failure !== undefined) scriptFailed = true;
      },
      onScriptInvalid: (rdmr, logs) => {
        scriptFailed = true;
        invalidLogs.push(`${rdmr.tag}/${rdmr.index}:[${logs.join(" | ")}]`);
      },
    },
  );
  if (scriptFailed) {
    console.log(
      `event=final_partial_fanout_tx_build head=${txKey(args.headInput)} distributed=${count} ` +
        `remaining_size=${accumulatorSize(args.remainingAccumulator)} ok=false`,
    );
    throw new FanoutTxError(
      `buildFinalPartialFanoutTx: scripts rejected the FinalPartialFanout transaction (results=${resultCount}); ` +
        `invalid=${invalidLogs.join(" ; ")} ${errorResultText}`,
    );
  }

  const outputs = tx.body.outputs;
  if (outputs.length < count) {
    throw new FanoutTxError(
      `buildFinalPartialFanoutTx: built tx has ${outputs.length} outputs, expected at least ${count}`,
    );
  }
  const distributedOutputs = outputs.slice(0, count);
  const changeOutput = outputs[outputs.length - 1];
  const changeLovelaces = changeOutput?.value.lovelaces ?? 0n;

  const sortedKeys = sortedInputKeys(inputs);
  const headInputIndex = sortedKeys.indexOf(txKey(args.headInput));

  const exUnits = exUnitsOf(tx);
  const totalExUnitsMem = exUnits.reduce((n, e) => n + e.mem, 0n);
  const totalExUnitsSteps = exUnits.reduce((n, e) => n + e.steps, 0n);

  const bodyBytes = new Uint8Array(tx.body.toCborBytes());
  const txBytes = new Uint8Array(tx.toCborBytes());
  const fee = BigInt(tx.body.fee);

  console.log(
    `event=final_partial_fanout_tx_build head=${txKey(args.headInput)} distributed=${count} ` +
      `remaining_size=${accumulatorSize(args.remainingAccumulator)} ` +
      `proof_generator=${String(proofIsG1Generator)} ` +
      `validity_lower=${(args.deadlineSlotNo + 1n).toString()} outputs=${outputs.length} ` +
      `body_bytes=${bodyBytes.length} tx_bytes=${txBytes.length} fee=${fee.toString()} ` +
      `ex_units_mem=${totalExUnitsMem.toString()} ex_units_steps=${totalExUnitsSteps.toString()} ok=true`,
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
    numberOfPartialOutputs: BigInt(count),
    distributedOutputCount: count,
    distributedOutputs,
    proof,
    proofIsG1Generator,
    redeemer,
    redeemerCbor: new Uint8Array(dataToCbor(redeemer)),
    exUnits,
    totalExUnitsMem,
    totalExUnitsSteps,
    scriptLogs,
  };
}

