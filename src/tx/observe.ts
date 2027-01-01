/**
 * Hydra L1 protocol transaction observation (slice 20).
 *
 * Port of `hydra-tx/src/Hydra/Tx/Observe.hs` and the per-transaction observers
 * (`Hydra.Tx.Init`, `Deposit`, `Recover`, `Increment`, `Decrement`, `Close`,
 * `Contest`, `Fanout`) at cardano-scaling/hydra
 * 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0).
 *
 * The pinned upstream sources were read from the local checkout cache
 * (`hydra-tx/src/Hydra/Tx/Observe.hs`, `hydra-tx/src/Hydra/Tx/*.hs`,
 * `hydra-plutus/src/Hydra/Contract/HeadState.hs`) because both slice Research
 * URLs returned HTTP 404; see `research/SOURCES.md`.
 *
 * Era handling (Haskell `forall era. IsEra era` with `txOuts'`,
 * `txOutScriptData`, `toHeadOutput`):
 *  - Conway: `ConwayBlock` -> `ConwayTxBody`/`ConwayTxWitnessSet`; tx id is the
 *    blake2b_256 of the transaction body (`bodyTxL`), matching `Api.getTxId`.
 *  - Dijkstra: `DijkstraBlock` decodes block-format `[body, wits, aux, isValid]`
 *    transactions (`DijkstraTx.fromBlockTransactionCborObj`); the Dijkstra tx id
 *    is `hashTx` over those block-format bytes (`DijkstraTx.hashTx()`), as the
 *    ContractSpec "identifies a deposit by its Dijkstra transaction ID" checks.
 *    Payouts are converted to Conway-compatible outputs in `toHeadOutput`; a
 *    Dijkstra payout carrying a Plutus V4 reference script is unrepresentable in
 *    Conway and makes the payout observation fail (Haskell `toHeadOutput`).
 *
 * Observation order and semantics mirror `Observe.hs`:
 *  - `NoHeadTx` for phase-2-invalid transactions;
 *  - `Init` first, with `NotAnInitReason` diagnostics (`isMalformedInit`);
 *  - fallback order Increment, Recover, Decrement, Close, Contest,
 *    PartialFanout, Fanout, FinalPartialFanout, and finally Deposit — the
 *    Deposit observer is skipped whenever the tx spends a head output
 *    (`spendsHeadOutput`).
 *
 * Representation notes:
 *  - byte fields are raw bytes; `observationToJson` emits the flat upstream
 *    `HeadObservation` JSON shape (tag + fields, hex byte strings, UTxO objects
 *    keyed by `txid#ix`, cardano-api-style TxOut JSON).
 *  - close/contest/deadline POSIX times are kept as on-chain POSIX milliseconds
 *    (`posixToUTCTime` divides by 1000); the JSON string is ISO-8601 UTC.
 *  - deposited commits decode the DepositDatum inline data with `decodeCommitData`
 *    (slice 16 strict commit parser) and round-trip check against the ledger
 *    `serialiseData` encoding (definite maps) that Haskell
 *    `Commit.serializeCommit` produces for the on-chain
 *    `hashPreSerializedCommits == hashTxOuts` property; duplicate TxIns are
 *    rejected like the UTxO.fromList size guard. POSIX deadlines accept any
 *    Plutus Integer (pre-1970 negatives, per upstream golden sample).
 *  - cardano-scaling/hydra 2.5.0 has no separate `Commit` HeadObservation tag:
 *    commits are the deposit-datum `Commit` entries surfaced as `deposited`
 *    UTxO (and preSerializedOutputs) in Deposit, Increment and Recover.
 */

import {
  Address,
  ConwayBlock,
  ConwayTx,
  ConwayTxOut,
  ConwayTxWitnessSet,
  Credential,
  DijkstraBlock,
  DijkstraTx,
  DijkstraTxOut,
  Hash32,
  Script,
  ScriptType,
  TxOut,
  TxOutRef,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import { Cbor, CborArray, CborSimple } from "@harmoniclabs/cbor";
import {
  Data,
  DataB,
  DataConstr,
  DataI,
  DataList,
  DataMap,
  dataToCbor,
  isData,
} from "@harmoniclabs/plutus-data";
import { blake2b_256 } from "@harmoniclabs/crypto";

import {
  bytesToHex,
  hexToBytes,
  Party,
  utf8Bytes,
} from "../crypto/hydraKeys";
import { OnChainId } from "./params";
import {
  HYDRA_HEAD_V2_ASSET_NAME,
  emptyAccumulatorHash,
} from "./init";
import { mkHeadTokenScript, txInToHeadSeed } from "./headId";
import { hydraScripts } from "./scriptCatalogue";
import { decodeCommitData, type DecodedCommit } from "./commitDatum";
import { serialiseDataOnChain } from "./decrement";
import type { HeadParameters } from "../wire/headTypes";

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

export type Network = "mainnet" | "testnet";
export type Era = "conway" | "dijkstra";

/** Haskell `Hydra.Tx.Init.NotAnInitReason` (nullary constructor names). */
export type NotAnInitReason =
  | "NoHeadOutput"
  | "NotAHeadDatum"
  | "InvalidInitialVersion"
  | "InvalidInitialAccumulator"
  | "InvalidInitialHeadValue"
  | "InvalidPartyInDatum"
  | "InvalidContestationPeriodInDatum"
  | "InvalidDepositPeriodInDatum"
  | "NoSTFound"
  | "NotAHeadPolicy"
  | "NoTokensMinted";

export interface ObservedMultiSignature {
  readonly signatures: readonly Uint8Array[];
}

export interface InitObservation {
  readonly tag: "Init";
  readonly headId: Uint8Array;
  readonly headSeed: Uint8Array;
  /** Wire `HeadParameters`: contestation seconds, deposit period picoseconds. */
  readonly headParameters: HeadParameters;
  readonly participants: OnChainId[];
}

export interface DepositObservation {
  readonly tag: "Deposit";
  readonly headId: Uint8Array;
  readonly depositTxId: Uint8Array;
  readonly deposited: UTxO[];
  /** Validity upper bound slot (`invalidHereafter`), Haskell `SlotNo`. */
  readonly created: bigint;
  /** POSIX milliseconds (`POSIXTime`). */
  readonly deadline: bigint;
}

export interface RecoverObservation {
  readonly tag: "Recover";
  readonly headId: Uint8Array;
  readonly recoveredTxId: Uint8Array;
  readonly recoveredUTxO: UTxO[];
}

export interface IncrementObservation {
  readonly tag: "Increment";
  readonly headId: Uint8Array;
  readonly newVersion: bigint;
  readonly depositTxId: Uint8Array;
  readonly deposited: UTxO[];
  readonly snapshotNumber: bigint;
  readonly signatures: ObservedMultiSignature;
}

export interface DecrementObservation {
  readonly tag: "Decrement";
  readonly headId: Uint8Array;
  readonly newVersion: bigint;
  readonly distributedUTxO: UTxO[];
  readonly snapshotNumber: bigint;
  readonly signatures: ObservedMultiSignature;
}

export interface CloseObservation {
  readonly tag: "Close";
  readonly headId: Uint8Array;
  readonly snapshotNumber: bigint;
  /** POSIX milliseconds (`POSIXTime`). */
  readonly contestationDeadline: bigint;
  readonly signatures: ObservedMultiSignature;
}

export interface ContestObservation {
  readonly tag: "Contest";
  readonly headId: Uint8Array;
  readonly snapshotNumber: bigint;
  /** POSIX milliseconds (`POSIXTime`). */
  readonly contestationDeadline: bigint;
  readonly contesters: readonly Uint8Array[];
  readonly signatures: ObservedMultiSignature;
}

export interface FanoutObservation {
  readonly tag: "Fanout";
  readonly headId: Uint8Array;
  readonly fanoutUTxO: UTxO[];
}

export interface PartialFanoutObservation {
  readonly tag: "PartialFanout";
  readonly headId: Uint8Array;
  readonly distributedOutputs: UTxO[];
}

export interface FinalPartialFanoutObservation {
  readonly tag: "FinalPartialFanout";
  readonly headId: Uint8Array;
  readonly fanoutUTxO: UTxO[];
}

export interface NoHeadTxObservation {
  readonly tag: "NoHeadTx";
}

export type HeadObservation =
  | NoHeadTxObservation
  | InitObservation
  | DepositObservation
  | RecoverObservation
  | IncrementObservation
  | DecrementObservation
  | CloseObservation
  | ContestObservation
  | PartialFanoutObservation
  | FanoutObservation
  | FinalPartialFanoutObservation;

export interface ObserveHeadTxResult {
  readonly observation: HeadObservation;
  readonly notAnInitReason: NotAnInitReason | null;
}

/** Normalised output field view (Conway/Dijkstra share these members). */
export interface ObservedOutput {
  readonly address: Address;
  readonly value: Value;
  readonly datum?: Hash32 | Data;
  readonly datumBytes?: Uint8Array;
  readonly refScript?: Script;
}

export interface ObservedRedeemer {
  readonly tag: number;
  readonly index: number;
  readonly data: Data;
}

/**
 * Normalised transaction view; `decodeBlockTransactions` / `decodeObservedTx`
 * produce these from cardano-ledger-ts era transactions.
 */
export interface ObservedTx {
  readonly __hydraObservedTx: true;
  readonly era: Era;
  readonly txId: Uint8Array;
  /** Sorted ascending by `TxOutRef.sort` (Haskell input Set order). */
  readonly inputs: readonly TxOutRef[];
  /** Transaction outputs in body order (index 0..n-1). */
  readonly outputs: readonly ObservedOutput[];
  readonly redeemers: readonly ObservedRedeemer[];
  readonly mint: Value | undefined;
  readonly upperBound: bigint | undefined;
  readonly lowerBound: bigint | undefined;
  readonly isScriptValid: boolean;
}

export interface DecodedBlock {
  readonly era: Era;
  readonly slot: bigint;
  readonly blockNumber: bigint;
  /** Raw era transactions included for callers needing the original object. */
  readonly transactions: ObservedTx[];
}

export class ObserveError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ObserveError";
  }
}

// ---------------------------------------------------------------------------
// Small utilities
// ---------------------------------------------------------------------------

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function hex(bytes: Uint8Array): string {
  return bytesToHex(bytes);
}

function requireDataConstr(data: Data, tag: bigint, fieldCount?: number): DataConstr | null {
  if (!(data instanceof DataConstr)) return null;
  if (data.constr !== tag) return null;
  if (fieldCount !== undefined && data.fields.length !== fieldCount) return null;
  return data;
}

function dataI(value: Data | undefined): bigint | null {
  return value instanceof DataI ? value.int : null;
}

function dataB(value: Data | undefined): Uint8Array | null {
  return value instanceof DataB ? new Uint8Array(value.bytes) : null;
}

function dataList(value: Data | undefined): readonly Data[] | null {
  return value instanceof DataList ? value.list : null;
}

function parseBytesList(value: Data | undefined): Uint8Array[] | null {
  const list = dataList(value);
  if (list === null) return null;
  const out: Uint8Array[] = [];
  for (const item of list) {
    const bytes = dataB(item);
    if (bytes === null) return null;
    out.push(bytes);
  }
  return out;
}

function parseTxOutRefData(value: Data | undefined): { id: Uint8Array; index: bigint } | null {
  if (value === undefined || !(value instanceof DataConstr)) return null;
  if (value.constr !== 0n || value.fields.length !== 2) return null;
  const id = dataB(value.fields[0]);
  const index = dataI(value.fields[1]);
  if (id === null || index === null) return null;
  return { id, index };
}

// ---------------------------------------------------------------------------
// Data / datum decoding
// ---------------------------------------------------------------------------

export interface DecodedOpenDatum {
  readonly kind: "Open";
  readonly seedTxId: Uint8Array;
  readonly seedIndex: bigint;
  readonly headId: Uint8Array;
  readonly parties: Uint8Array[];
  readonly contestationPeriodMs: bigint;
  readonly depositPeriodMs: bigint;
  readonly version: bigint;
  readonly accumulatorHash: Uint8Array;
  readonly headAdaOverhead: bigint;
}

export interface DecodedClosedDatum {
  readonly kind: "Closed";
  readonly headId: Uint8Array;
  readonly parties: Uint8Array[];
  readonly contestationPeriodMs: bigint;
  readonly depositPeriodMs: bigint;
  readonly version: bigint;
  readonly snapshotNumber: bigint;
  readonly contesters: Uint8Array[];
  readonly contestationDeadlineMs: bigint;
  readonly accumulatorCommitment: Uint8Array;
  readonly headAdaOverhead: bigint;
}

export type DecodedHeadState =
  | DecodedOpenDatum
  | DecodedClosedDatum
  | DecodedFinalDatum
  | DecodedFanoutProgressDatum;

export interface DecodedFinalDatum {
  readonly kind: "Final";
}

export interface DecodedFanoutProgressDatum {
  readonly kind: "FanoutProgress";
  readonly headId: Uint8Array;
  readonly parties: Uint8Array[];
  readonly contestationDeadlineMs: bigint;
  readonly accumulatorCommitment: Uint8Array;
  readonly headAdaOverhead: bigint;
}

/**
 * `HeadState.State` FromData (strict): `Open = Constr 0 [OpenDatum]`,
 * `Closed = Constr 1 [ClosedDatum]`, `Final = Constr 2 []`,
 * `FanoutProgress = Constr 3 [FanoutProgressDatum]`; returns null exactly
 * when `PlutusTx.fromData State` would fail, so `matchHeadOutput` stops at the
 * first parseable head output like Haskell `findFirst`.
 */
export function decodeHeadState(data: Data): DecodedHeadState | null {
  if (!(data instanceof DataConstr)) return null;
  if (data.constr === 0n) {
    if (data.fields.length !== 1) return null;
    const inner = requireDataConstr(data.fields[0]!, 0n, 8);
    if (inner === null) return null;
    const [headSeed, headIdData, partiesData, cpData, dpData, versionData, accData, overheadData] =
      inner.fields;
    if (
      headSeed === undefined ||
      headIdData === undefined ||
      partiesData === undefined ||
      cpData === undefined ||
      dpData === undefined ||
      versionData === undefined ||
      accData === undefined ||
      overheadData === undefined
    ) {
      return null;
    }
    const seed = parseTxOutRefData(headSeed);
    if (seed === null) return null;
    const headId = dataB(headIdData);
    if (headId === null) return null;
    const parties = parseBytesList(partiesData);
    if (parties === null) return null;
    const cpInner = requireDataConstr(cpData, 0n, 1);
    const dpInner = requireDataConstr(dpData, 0n, 1);
    if (cpInner === null || dpInner === null) return null;
    const contestationPeriodMs = dataI(cpInner.fields[0]);
    const depositPeriodMs = dataI(dpInner.fields[0]);
    const version = dataI(versionData);
    const accumulatorHash = dataB(accData);
    const headAdaOverhead = dataI(overheadData);
    if (
      contestationPeriodMs === null ||
      depositPeriodMs === null ||
      version === null ||
      accumulatorHash === null ||
      headAdaOverhead === null
    ) {
      return null;
    }
    return {
      kind: "Open",
      seedTxId: seed.id,
      seedIndex: seed.index,
      headId,
      parties,
      contestationPeriodMs,
      depositPeriodMs,
      version,
      accumulatorHash,
      headAdaOverhead,
    };
  }
  if (data.constr === 1n) {
    if (data.fields.length !== 1) return null;
    const inner = requireDataConstr(data.fields[0]!, 0n, 10);
    if (inner === null) return null;
    const [
      headIdData,
      partiesData,
      cpData,
      dpData,
      versionData,
      snapshotData,
      contestersData,
      deadlineData,
      accCommitData,
      overheadData,
    ] = inner.fields;
    if (
      headIdData === undefined ||
      partiesData === undefined ||
      cpData === undefined ||
      dpData === undefined ||
      versionData === undefined ||
      snapshotData === undefined ||
      contestersData === undefined ||
      deadlineData === undefined ||
      accCommitData === undefined ||
      overheadData === undefined
    ) {
      return null;
    }
    const headId = dataB(headIdData);
    if (headId === null) return null;
    const parties = parseBytesList(partiesData);
    if (parties === null) return null;
    const cpInner = requireDataConstr(cpData, 0n, 1);
    const dpInner = requireDataConstr(dpData, 0n, 1);
    if (cpInner === null || dpInner === null) return null;
    const contestationPeriodMs = dataI(cpInner.fields[0]);
    const depositPeriodMs = dataI(dpInner.fields[0]);
    const version = dataI(versionData);
    const snapshotNumber = dataI(snapshotData);
    const contesters = parseBytesList(contestersData);
    const contestationDeadlineMs = dataI(deadlineData);
    const accumulatorCommitment = dataB(accCommitData);
    const headAdaOverhead = dataI(overheadData);
    if (
      contestationPeriodMs === null ||
      depositPeriodMs === null ||
      version === null ||
      snapshotNumber === null ||
      contesters === null ||
      contestationDeadlineMs === null ||
      accumulatorCommitment === null ||
      headAdaOverhead === null
    ) {
      return null;
    }
    return {
      kind: "Closed",
      headId,
      parties,
      contestationPeriodMs,
      depositPeriodMs,
      version,
      snapshotNumber,
      contesters,
      contestationDeadlineMs,
      accumulatorCommitment,
      headAdaOverhead,
    };
  }
  if (data.constr === 2n) {
    if (data.fields.length !== 0) return null;
    return { kind: "Final" };
  }
  if (data.constr === 3n) {
    if (data.fields.length !== 1) return null;
    const inner = requireDataConstr(data.fields[0]!, 0n, 5);
    if (inner === null) return null;
    const [headIdData, partiesData, deadlineData, accCommitData, overheadData] = inner.fields;
    if (
      headIdData === undefined ||
      partiesData === undefined ||
      deadlineData === undefined ||
      accCommitData === undefined ||
      overheadData === undefined
    ) {
      return null;
    }
    const headId = dataB(headIdData);
    const parties = parseBytesList(partiesData);
    const contestationDeadlineMs = dataI(deadlineData);
    const accumulatorCommitment = dataB(accCommitData);
    const headAdaOverhead = dataI(overheadData);
    if (
      headId === null ||
      parties === null ||
      contestationDeadlineMs === null ||
      accumulatorCommitment === null ||
      headAdaOverhead === null
    ) {
      return null;
    }
    return {
      kind: "FanoutProgress",
      headId,
      parties,
      contestationDeadlineMs,
      accumulatorCommitment,
      headAdaOverhead,
    };
  }
  return null;
}

// ---------------------------------------------------------------------------
// Redeemer decoding (`Head.Input`, `Deposit.Redeemer`)
// ---------------------------------------------------------------------------

export type DecodedHeadInput =
  | {
      readonly kind: "Increment";
      readonly signature: Uint8Array[];
      readonly snapshotNumber: bigint;
    }
  | {
      readonly kind: "Decrement";
      readonly signature: Uint8Array[];
      readonly snapshotNumber: bigint;
      readonly numberOfDecommitOutputs: bigint;
    }
  | {
      readonly kind: "Close";
      readonly closeKind: "CloseInitial" | "CloseAny" | "CloseUnused" | "CloseUsed";
      readonly signature: Uint8Array[];
    }
  | {
      readonly kind: "Contest";
      readonly contestKind: "ContestUnused" | "ContestUsed";
      readonly signature: Uint8Array[];
    }
  | { readonly kind: "Fanout"; readonly numberOfFanoutOutputs: bigint }
  | { readonly kind: "PartialFanout"; readonly numberOfPartialOutputs: bigint }
  | { readonly kind: "FinalPartialFanout"; readonly numberOfPartialOutputs: bigint };

export type DecodedDepositRedeemer =
  | { readonly kind: "Claim" }
  | { readonly kind: "Recover"; readonly count: bigint };

function parseTxOutRefField(value: Data | undefined): boolean {
  return parseTxOutRefData(value) !== null;
}

function parseSignatureField(value: Data | undefined): Uint8Array[] | null {
  return parseBytesList(value);
}

function parseCloseOrContestInner(
  inner: DataConstr,
  kinds: readonly string[],
): { kind: string; signature: Uint8Array[] } | null {
  const idx = inner.constr;
  if (idx === 0n && inner.fields.length === 0) {
    return { kind: kinds[0]!, signature: [] };
  }
  if (idx >= 1n && idx <= 3n) {
    if (kinds[Number(idx)] === undefined) return null;
    if (inner.fields.length !== 5) return null;
    const signature = parseSignatureField(inner.fields[0]);
    const acc = dataB(inner.fields[1]);
    const applied = dataB(inner.fields[2]);
    const decommit = dataB(inner.fields[3]);
    const commit = dataB(inner.fields[4]);
    if (signature === null || acc === null || applied === null || decommit === null || commit === null) {
      return null;
    }
    return { kind: kinds[Number(idx)]!, signature };
  }
  return null;
}

/**
 * Decode `HeadState.Input` (indexed Increment=0, Decrement=1, Close=2, Contest=3,
 * Fanout=4, PartialFanout=5, FinalPartialFanout=6) strictly, mirroring
 * `PlutusTx.fromData @Input` (malformed redeemer => null).
 */
export function decodeHeadInputRedeemer(data: Data): DecodedHeadInput | null {
  if (!(data instanceof DataConstr)) return null;
  switch (data.constr) {
    case 0n: {
      if (data.fields.length !== 1) return null;
      const inner = requireDataConstr(data.fields[0]!, 0n, 5);
      if (inner === null) return null;
      const signature = parseSignatureField(inner.fields[0]);
      const snapshotNumber = dataI(inner.fields[1]);
      const incrementOk = parseTxOutRefField(inner.fields[2]);
      const applied = dataB(inner.fields[3]);
      const decommit = dataB(inner.fields[4]);
      if (
        signature === null ||
        snapshotNumber === null ||
        !incrementOk ||
        applied === null ||
        decommit === null
      ) {
        return null;
      }
      return { kind: "Increment", signature, snapshotNumber };
    }
    case 1n: {
      if (data.fields.length !== 1) return null;
      const inner = requireDataConstr(data.fields[0]!, 0n, 5);
      if (inner === null) return null;
      const signature = parseSignatureField(inner.fields[0]);
      const snapshotNumber = dataI(inner.fields[1]);
      const numberOfDecommitOutputs = dataI(inner.fields[2]);
      const applied = dataB(inner.fields[3]);
      const commit = dataB(inner.fields[4]);
      if (
        signature === null ||
        snapshotNumber === null ||
        numberOfDecommitOutputs === null ||
        applied === null ||
        commit === null
      ) {
        return null;
      }
      return {
        kind: "Decrement",
        signature,
        snapshotNumber,
        numberOfDecommitOutputs,
      };
    }
    case 2n: {
      if (data.fields.length !== 1) return null;
      const innerData = data.fields[0];
      if (!(innerData instanceof DataConstr)) return null;
      const parsed = parseCloseOrContestInner(innerData, [
        "CloseInitial",
        "CloseAny",
        "CloseUnused",
        "CloseUsed",
      ]);
      if (parsed === null) return null;
      return {
        kind: "Close",
        closeKind: parsed.kind as "CloseInitial" | "CloseAny" | "CloseUnused" | "CloseUsed",
        signature: parsed.signature,
      };
    }
    case 3n: {
      if (data.fields.length !== 1) return null;
      const innerData = data.fields[0];
      if (!(innerData instanceof DataConstr)) return null;
      // ContestRedeemer constructors: ContestUnused=0, ContestUsed=1; both have
      // exactly 5 fields (no nullary initial case).
      if (innerData.constr > 1n) return null;
      if (innerData.fields.length !== 5) return null;
      const signature = parseSignatureField(innerData.fields[0]);
      const acc = dataB(innerData.fields[1]);
      const applied = dataB(innerData.fields[2]);
      const decommit = dataB(innerData.fields[3]);
      const commit = dataB(innerData.fields[4]);
      if (signature === null || acc === null || applied === null || decommit === null || commit === null) {
        return null;
      }
      return {
        kind: "Contest",
        contestKind: innerData.constr === 0n ? "ContestUnused" : "ContestUsed",
        signature,
      };
    }
    case 4n: {
      if (data.fields.length !== 3) return null;
      const numberOfFanoutOutputs = dataI(data.fields[0]);
      const proof = dataB(data.fields[1]);
      const crsOk = parseTxOutRefField(data.fields[2]);
      if (numberOfFanoutOutputs === null || proof === null || !crsOk) return null;
      return { kind: "Fanout", numberOfFanoutOutputs };
    }
    case 5n: {
      if (data.fields.length !== 2) return null;
      const numberOfPartialOutputs = dataI(data.fields[0]);
      const crsOk = parseTxOutRefField(data.fields[1]);
      if (numberOfPartialOutputs === null || !crsOk) return null;
      return { kind: "PartialFanout", numberOfPartialOutputs };
    }
    case 6n: {
      if (data.fields.length !== 3) return null;
      const numberOfPartialOutputs = dataI(data.fields[0]);
      const proof = dataB(data.fields[1]);
      const crsOk = parseTxOutRefField(data.fields[2]);
      if (numberOfPartialOutputs === null || proof === null || !crsOk) return null;
      return { kind: "FinalPartialFanout", numberOfPartialOutputs };
    }
    default:
      return null;
  }
}

/** Decode `Deposit.Redeemer` (Claim=0 `Constr 0 []`, Recover=1 `Constr 1 [I n]`). */
export function decodeDepositRedeemer(data: Data): DecodedDepositRedeemer | null {
  if (!(data instanceof DataConstr)) return null;
  if (data.constr === 0n) {
    return data.fields.length === 0 ? { kind: "Claim" } : null;
  }
  if (data.constr === 1n) {
    if (data.fields.length !== 1) return null;
    const count = dataI(data.fields[0]);
    if (count === null) return null;
    return { kind: "Recover", count };
  }
  return null;
}

function observedSignatures(signatures: readonly Uint8Array[]): ObservedMultiSignature {
  // Haskell `observedSignatures = fromMaybe mempty . fromPlutusSignatures`;
  // any malformed (not 64-byte) entry makes the whole multisignature empty.
  for (const sig of signatures) {
    if (sig.length !== 64) return { signatures: [] };
  }
  return { signatures: signatures.map((sig) => new Uint8Array(sig)) };
}

// ---------------------------------------------------------------------------
// Transaction normalization / block+tx decode (era-aware)
// ---------------------------------------------------------------------------

function observedOutputFromRaw(out: ConwayTxOut | DijkstraTxOut): ObservedOutput {
  const rawDatumBytes = (out as unknown as { datumBytes?: Uint8Array }).datumBytes;
  return {
    address: out.address,
    value: out.value,
    datum: out.datum,
    ...(rawDatumBytes !== undefined ? { datumBytes: new Uint8Array(rawDatumBytes) } : {}),
    refScript: out.refScript,
  };
}

function observedOutputFromTxOut(out: TxOut): ObservedOutput {
  const rawDatumBytes = (out as unknown as { datumBytes?: Uint8Array }).datumBytes;
  return {
    address: out.address,
    value: out.value,
    datum: out.datum,
    ...(rawDatumBytes !== undefined ? { datumBytes: new Uint8Array(rawDatumBytes) } : {}),
    refScript: out.refScript,
  };
}

function normalizeInputs(refs: readonly TxOutRef[]): TxOutRef[] {
  return [...refs].sort((a, b) => TxOutRef.sort(a, b));
}

function normalizeRedeemers(
  redeemers: readonly { tag: number | string; index: number; data: Data }[],
): ObservedRedeemer[] {
  return redeemers.map((r) => ({ tag: Number(r.tag), index: r.index, data: r.data }));
}

function observeConwayTxObject(tx: ConwayTx): ObservedTx {
  const body = tx.body;
  const txId = new Uint8Array(body.hash.toBuffer());
  return {
    __hydraObservedTx: true,
    era: "conway",
    txId,
    inputs: normalizeInputs(body.inputs.map((input) => input.utxoRef)),
    outputs: body.outputs.map(observedOutputFromRaw),
    redeemers: normalizeRedeemers(tx.witnesses.redeemers ?? []),
    mint: body.mint,
    upperBound: body.ttl,
    lowerBound: body.validityIntervalStart,
    isScriptValid: tx.isScriptValid !== false,
  };
}

function observeDijkstraTxObject(tx: DijkstraTx): ObservedTx {
  const body = tx.body;
  const txId = new Uint8Array(tx.hashTx());
  return {
    __hydraObservedTx: true,
    era: "dijkstra",
    txId,
    inputs: normalizeInputs(body.inputs.map((input) => input.utxoRef)),
    outputs: body.outputs.map(observedOutputFromRaw),
    redeemers: normalizeRedeemers(tx.witnesses.redeemers ?? []),
    mint: body.mint,
    upperBound: body.ttl,
    lowerBound: body.validityIntervalStart,
    isScriptValid: tx.isScriptValid !== false,
  };
}

/** Detect a block's era from its top-level CBOR shape (Conway 5-tuple vs Dijkstra [header, body]). */
export function detectBlockEra(blockBytes: Uint8Array): Era {
  const parsed = Cbor.parse(Uint8Array.from(blockBytes));
  if (!(parsed instanceof CborArray)) {
    throw new ObserveError("block CBOR must be an array");
  }
  if (parsed.array.length === 5) return "conway";
  if (parsed.array.length === 2) {
    const body = parsed.array[1];
    if (body instanceof CborArray && body.array.length === 3) return "dijkstra";
  }
  throw new ObserveError(`unrecognised block CBOR shape (array length ${parsed.array.length})`);
}

/**
 * Decode a Conway or Dijkstra L1 block into normalised transactions.
 * `err === "conway"` uses `ConwayBlock.fromCbor` (bodies + witness sets +
 * auxiliary data map + invalid tx indices); Dijkstra uses `DijkstraBlock.fromCbor`
 * (block-format transactions carrying their own `isValid` flag).
 */
export function decodeBlockTransactions(
  blockBytes: Uint8Array,
  era?: Era,
): DecodedBlock {
  const resolvedEra = era ?? detectBlockEra(blockBytes);
  if (resolvedEra === "conway") {
    const block = ConwayBlock.fromCbor(Uint8Array.from(blockBytes));
    const invalid = new Set((block.invalidTransactions ?? []).map((n) => Number(n)));
    const transactions: ObservedTx[] = [];
    for (let i = 0; i < block.transactionBodies.length; i++) {
      const body = block.transactionBodies[i];
      if (body === undefined) throw new ObserveError(`Conway block missing body ${i}`);
      const witnesses = block.transactionWitnessSets[i] ?? new ConwayTxWitnessSet({});
      const aux = (block.auxiliaryDataSet as unknown as Record<string, unknown>)[String(i)];
      const tx = new ConwayTx({
        body,
        witnesses,
        isScriptValid: !invalid.has(i),
        ...(aux !== undefined ? { auxiliaryData: aux } : {}),
      } as never);
      transactions.push(observeConwayTxObject(tx));
    }
    const headerBody = block.header.body;
    const out: DecodedBlock = {
      era: "conway",
      slot: BigInt(headerBody.slot),
      blockNumber: BigInt(headerBody.blockNumber),
      transactions,
    };
    console.log(
      `event=decode_block era=conway slot=${out.slot} block_no=${out.blockNumber} txs=${transactions.length} ok=true`,
    );
    return out;
  }
  const block = DijkstraBlock.fromCbor(Uint8Array.from(blockBytes));
  const transactions = block.transactions.map((tx) => observeDijkstraTxObject(tx));
  const headerBody = block.header.body;
  const out: DecodedBlock = {
    era: "dijkstra",
    slot: BigInt(headerBody.slot),
    blockNumber: BigInt(headerBody.blockNumber),
    transactions,
  };
  console.log(
    `event=decode_block era=dijkstra slot=${out.slot} block_no=${out.blockNumber} txs=${transactions.length} ok=true`,
  );
  return out;
}

/**
 * Decode a single transaction's CBOR in a named era. Conway accepts the standard
 * cardano serialisation (`ConwayTx.fromCbor`); Dijkstra accepts mempool (`[body,
 * wits, aux]` / legacy flag) and block-format (`[body, wits, aux, bool]`) forms.
 */
export function decodeObservedTx(txBytes: Uint8Array, era: Era): ObservedTx {
  const bytes = Uint8Array.from(txBytes);
  if (era === "conway") {
    return observeConwayTxObject(ConwayTx.fromCbor(bytes));
  }
  const parsed = Cbor.parse(bytes, { keepRef: true });
  if (
    parsed instanceof CborArray &&
    parsed.array.length === 4 &&
    parsed.array[3] instanceof CborSimple &&
    typeof parsed.array[3].simple === "boolean"
  ) {
    const tx = DijkstraTx.fromBlockTransactionCborObj(parsed, bytes);
    return observeDijkstraTxObject(tx);
  }
  return observeDijkstraTxObject(DijkstraTx.fromCbor(bytes));
}

export function asObservedTx(tx: ConwayTx | DijkstraTx | ObservedTx): ObservedTx {
  if ((tx as ObservedTx).__hydraObservedTx === true) return tx as ObservedTx;
  const ctorName = (tx as { constructor?: { name?: string } }).constructor?.name;
  if (tx instanceof DijkstraTx || ctorName === "DijkstraTx") {
    return observeDijkstraTxObject(tx as DijkstraTx);
  }
  if (tx instanceof ConwayTx || ctorName === "ConwayTx") {
    return observeConwayTxObject(tx as ConwayTx);
  }
  throw new ObserveError("asObservedTx: expected ConwayTx, DijkstraTx or ObservedTx");
}

// ---------------------------------------------------------------------------
// UTxO / script / output helpers
// ---------------------------------------------------------------------------

const ST_NAME_BYTES = new TextEncoder().encode(HYDRA_HEAD_V2_ASSET_NAME);

function scriptHashOfAddress(out: ObservedOutput): string | null {
  const creds = out.address.paymentCreds;
  if (creds === undefined || Number(creds.type) !== 1) return null;
  return hex(new Uint8Array(creds.hash.toBuffer()));
}

function headScriptHashHex(): string {
  return hydraScripts().catalogue.headScriptHash.toLowerCase();
}

function depositScriptHashHex(): string {
  return hydraScripts().catalogue.depositScriptHash.toLowerCase();
}

function headScriptHashBytes(): Uint8Array {
  return hexToBytes(headScriptHashHex());
}

function depositScriptHashBytes(): Uint8Array {
  return hexToBytes(depositScriptHashHex());
}

function networkScriptAddress(hashHex: string, network: Network): Address {
  const creds = Credential.script(hexToBytes(hashHex));
  return network === "mainnet" ? Address.mainnet(creds) : Address.testnet(creds);
}

function depositAddress(network: Network): Address {
  return networkScriptAddress(depositScriptHashHex(), network);
}

function isScriptOutputTo(out: ObservedOutput, hashHex: string): boolean {
  return scriptHashOfAddress(out) === hashHex.toLowerCase();
}

function resolveInputOutputs(
  utxo: readonly UTxO[],
  tx: ObservedTx,
): Array<{ utxoRef: TxOutRef; output: ObservedOutput }> {
  const byKey = new Map<string, ObservedOutput>();
  for (const entry of utxo) {
    byKey.set(entry.utxoRef.toString().toLowerCase(), observedOutputFromTxOut(entry.resolved));
  }
  const resolved: Array<{ utxoRef: TxOutRef; output: ObservedOutput }> = [];
  for (const ref of tx.inputs) {
    const out = byKey.get(ref.toString().toLowerCase());
    if (out !== undefined) resolved.push({ utxoRef: ref, output: out });
  }
  return resolved;
}

function findInputByScript(
  resolvedInputs: readonly { utxoRef: TxOutRef; output: ObservedOutput }[],
  hashHex: string,
): { utxoRef: TxOutRef; output: ObservedOutput } | null {
  for (const entry of resolvedInputs) {
    if (isScriptOutputTo(entry.output, hashHex)) return entry;
  }
  return null;
}

function findOutputByScript(
  tx: ObservedTx,
  hashHex: string,
): { index: number; utxoRef: TxOutRef; output: ObservedOutput } | null {
  const id = new Hash32(tx.txId);
  for (let i = 0; i < tx.outputs.length; i++) {
    const out = tx.outputs[i];
    if (out === undefined) continue;
    if (isScriptOutputTo(out, hashHex)) {
      return { index: i, utxoRef: new TxOutRef({ id, index: i }), output: out };
    }
  }
  return null;
}

function inlineDatumOf(out: ObservedOutput): Data | null {
  return out.datum !== undefined && isData(out.datum) ? out.datum : null;
}

function stateOfOutput(out: ObservedOutput): DecodedHeadState | null {
  const datum = inlineDatumOf(out);
  if (datum === null) return null;
  return decodeHeadState(datum);
}

function headStateTokenId(out: ObservedOutput): Uint8Array | null {
  for (const entry of out.value) {
    const policy = policyHexOf(entry.policy);
    if (policy === "") continue;
    for (const asset of entry.assets) {
      if (
        asset.quantity === 1n &&
        bytesEqual(asset.name, ST_NAME_BYTES)
      ) {
        return hexToBytes(policy);
      }
    }
  }
  return null;
}

// Value helpers -------------------------------------------------------------

function policyHexOf(policy: unknown): string {
  if (typeof policy === "string") return policy.toLowerCase();
  if (policy !== null && typeof policy === "object") {
    const toBuffer = (policy as { toBuffer?: () => Uint8Array }).toBuffer;
    if (typeof toBuffer === "function") return hex(new Uint8Array(toBuffer.call(policy)));
    return String(policy).toLowerCase();
  }
  return "";
}

interface ValueEntry {
  readonly policy: string;
  readonly assets: readonly { readonly name: Uint8Array; readonly quantity: bigint }[];
}

function valueEntries(value: Value): ValueEntry[] {
  const entries: ValueEntry[] = [];
  for (const entry of value) {
    entries.push({
      policy: policyHexOf(entry.policy),
      assets: entry.assets.map((a) => ({
        name: new Uint8Array(a.name),
        quantity: BigInt(a.quantity),
      })),
    });
  }
  return entries;
}

/** Canonical value equality signature: unit string -> nonzero quantity. */
function valueUnitMap(value: Value): Map<string, bigint> {
  const map = new Map<string, bigint>();
  for (const entry of valueEntries(value)) {
    for (const asset of entry.assets) {
      if (asset.quantity === 0n) continue;
      const unitKey = `${entry.policy}|${hex(asset.name)}`;
      map.set(unitKey, (map.get(unitKey) ?? 0n) + asset.quantity);
    }
  }
  // Drop keys that summed to zero.
  for (const [k, v] of map) if (v === 0n) map.delete(k);
  return map;
}

function valueEquals(a: Value, b: Value): boolean {
  const am = valueUnitMap(a);
  const bm = valueUnitMap(b);
  if (am.size !== bm.size) return false;
  for (const [k, v] of am) if (bm.get(k) !== v) return false;
  return true;
}

function valueAssetQty(
  value: Value | undefined,
  policyBytes: Uint8Array,
  assetNameBytes: Uint8Array,
): bigint {
  if (value === undefined) return 0n;
  const policy = hex(policyBytes);
  let total = 0n;
  for (const entry of valueEntries(value)) {
    if (entry.policy !== policy) continue;
    for (const asset of entry.assets) {
      if (bytesEqual(asset.name, assetNameBytes)) total += asset.quantity;
    }
  }
  return total;
}

/** Minted tokens under `headPolicy`, as unit map `policyHex|assetHex` -> qty. */
function tokensUnderPolicyMap(value: Value | undefined, policyBytes: Uint8Array): Map<string, bigint> {
  const map = new Map<string, bigint>();
  if (value === undefined) return map;
  const policy = hex(policyBytes);
  for (const entry of valueEntries(value)) {
    if (entry.policy !== policy) continue;
    for (const asset of entry.assets) {
      if (asset.quantity === 0n) continue;
      map.set(`${policy}|${hex(asset.name)}`, asset.quantity);
    }
  }
  return map;
}

function outputTokenMap(value: Value): Map<string, bigint> {
  const map = new Map<string, bigint>();
  for (const entry of valueEntries(value)) {
    if (entry.policy === "") continue; // ADA
    for (const asset of entry.assets) {
      if (asset.quantity === 0n) continue;
      map.set(`${entry.policy}|${hex(asset.name)}`, asset.quantity);
    }
  }
  return map;
}

function mapEquals(a: Map<string, bigint>, b: Map<string, bigint>): boolean {
  if (a.size !== b.size) return false;
  for (const [k, v] of a) if (b.get(k) !== v) return false;
  return true;
}

function mintedTokenNames(value: Value | undefined, policyBytes: Uint8Array): Uint8Array[] {
  if (value === undefined) return [];
  const policy = hex(policyBytes);
  const names: Uint8Array[] = [];
  for (const entry of valueEntries(value)) {
    if (entry.policy !== policy) continue;
    for (const asset of entry.assets) {
      if (
        asset.quantity === 1n &&
        !bytesEqual(asset.name, ST_NAME_BYTES)
      ) {
        names.push(asset.name);
      }
    }
  }
  // Haskell `toList Value` iterates AssetIds in key order; sort lexicographically
  // by asset name within the single policy.
  names.sort((a, b) => lexCompareBytes(a, b));
  return names;
}

function lexCompareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i]! < b[i]!) return -1;
    if (a[i]! > b[i]!) return 1;
  }
  return a.length - b.length;
}

// Output construction for observed UTxO entries -----------------------------

function makeGenericTxOut(out: ObservedOutput): TxOut {
  const txo = new TxOut({
    address: out.address,
    value: out.value,
    datum: out.datum,
    refScript: out.refScript,
  });
  if (out.datumBytes !== undefined) {
    (txo as unknown as { datumBytes?: Uint8Array }).datumBytes = new Uint8Array(out.datumBytes);
  }
  return txo;
}

function makeUtxoEntry(utxoRef: TxOutRef, out: ObservedOutput): UTxO {
  return new UTxO({ utxoRef, resolved: makeGenericTxOut(out) });
}

/** `Builder.fromHeadOutput`: Dijkstra -> Conway conversion, fails on Plutus V4 ref script. */
function toHeadOutput(out: ObservedOutput, era: Era): ObservedOutput | null {
  if (era === "dijkstra" && out.refScript?.type === ScriptType.PlutusV4) {
    return null;
  }
  return out;
}

function observePayouts(
  tx: ObservedTx,
  offset: number,
  count: bigint,
): UTxO[] | null {
  const out: UTxO[] = [];
  if (count <= 0n) return out;
  const id = new Hash32(tx.txId);
  let remaining = count;
  for (let i = offset; i < tx.outputs.length && remaining > 0n; i++) {
    const rawOut = tx.outputs[i];
    if (rawOut === undefined) break;
    const converted = toHeadOutput(rawOut, tx.era);
    if (converted === null) return null;
    const ref = new TxOutRef({ id, index: i });
    out.push(makeUtxoEntry(ref, converted));
    remaining -= 1n;
  }
  return out;
}

function findRedeemerData(tx: ObservedTx, inputRef: TxOutRef): Data | null {
  const key = inputRef.toString().toLowerCase();
  const sorted = tx.inputs;
  const index = sorted.findIndex((ref) => ref.toString().toLowerCase() === key);
  if (index < 0) return null;
  for (const redeemer of tx.redeemers) {
    if (redeemer.tag === 0 && redeemer.index === index) return redeemer.data;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Deposit datum decode (network-aware, round-trip guarded)
// ---------------------------------------------------------------------------

function applyNetworkToAddress(address: Address, network: Network): Address {
  if (address.type === "byron") return address;
  if (address.network === network) return address;
  return new Address({
    network,
    paymentCreds: address.paymentCreds,
    ...(address.stakeCreds !== undefined ? { stakeCreds: address.stakeCreds } : {}),
    type: address.type,
  });
}

function applyNetworkToTxOut(out: TxOut, network: Network): TxOut {
  const connected = applyNetworkToAddress(out.address, network);
  return new TxOut({
    address: connected,
    value: out.value,
    datum: out.datum,
    refScript: out.refScript,
  });
}

function txOutStructureEqual(a: ObservedOutput, b: ObservedOutput): boolean {
  if (a.address.toString() !== b.address.toString()) return false;
  if (!valueEquals(a.value, b.value)) return false;
  if (!datumEquals(a, b)) return false;
  if (!scriptEquals(a.refScript, b.refScript)) return false;
  return true;
}

function datumEquals(a: ObservedOutput, b: ObservedOutput): boolean {
  const aInline = a.datum !== undefined && isData(a.datum);
  const bInline = b.datum !== undefined && isData(b.datum);
  if (aInline || bInline) {
    if (!aInline || !bInline) return false;
    const aBytes = inlineDataBytes(a);
    const bBytes = inlineDataBytes(b);
    return bytesEqual(aBytes, bBytes);
  }
  const aHash = a.datum !== undefined ? new Uint8Array((a.datum as Hash32).toBuffer()) : null;
  const bHash = b.datum !== undefined ? new Uint8Array((b.datum as Hash32).toBuffer()) : null;
  if (aHash === null || bHash === null) return aHash === null && bHash === null;
  return bytesEqual(aHash, bHash);
}

/** Raw inline datum bytes if decoded from CBOR, else ledger `serialiseData` canonical form. */
function inlineDataBytes(out: ObservedOutput): Uint8Array {
  if (out.datumBytes !== undefined) return out.datumBytes;
  try {
    return new Uint8Array(serialiseDataOnChain(out.datum as Data));
  } catch {
    return new Uint8Array(dataToCbor(out.datum as Data));
  }
}

function scriptEquals(a: Script | undefined, b: Script | undefined): boolean {
  if (a === undefined || b === undefined) return a === undefined && b === undefined;
  if (a.type !== b.type) return false;
  return bytesEqual(new Uint8Array(a.toCborBytes()), new Uint8Array(b.toCborBytes()));
}

interface DecodedDepositObservationParts {
  readonly headId: Uint8Array;
  readonly deposited: UTxO[];
  readonly deadlineMs: bigint;
}

interface DecodedDepositDatumAnySign {
  readonly headId: Uint8Array;
  readonly deadline: bigint;
  readonly commits: DecodedCommit[];
}

/**
 * Strict `Hydra.Contract.Deposit.DepositDatum` (`Constr 0 [headId, deadline,
 * commits]`) decode. Unlike slice 16's helper this accepts any `DataI` deadline
 * (Plutus `POSIXTime` is any Integer, including pre-1970 negatives — the
 * upstream golden Deposit deadline is 1864). Commit refs are parsed by the
 * slice 16 `decodeCommitData` (32-byte TxId, Word16 index, strict DataB pre).
 */
function decodeDepositDatumAnySign(data: Data): DecodedDepositDatumAnySign | null {
  if (!(data instanceof DataConstr) || data.constr !== 0n || data.fields.length !== 3) {
    return null;
  }
  const [head, deadlineData, commitsData] = data.fields;
  if (head === undefined || deadlineData === undefined || commitsData === undefined) return null;
  const headId = dataB(head);
  if (headId === null || headId.length !== 28) return null;
  const deadline = dataI(deadlineData);
  if (deadline === null) return null;
  const commits = dataList(commitsData);
  if (commits === null) return null;
  const decodedCommits: DecodedCommit[] = [];
  for (const item of commits) {
    if (item === undefined) return null;
    const decoded = decodeCommitData(item);
    if (decoded === null) return null;
    decodedCommits.push(decoded);
  }
  return { headId, deadline, commits: decodedCommits };
}

/**
 * `Deposit.decodeDepositDatum` (Hydra/Tx/Deposit.hs:169-189): inline datum only,
 * headId 28 bytes, commits deserialize + round-trip to their exact
 * preSerializedOutput bytes (network applied to decoded addresses), and no
 * duplicate TxIn (UTxO size guard).
 */
function decodeDepositDatumObserved(
  network: Network,
  out: ObservedOutput,
): DecodedDepositObservationParts | null {
  const datum = inlineDatumOf(out);
  if (datum === null) return null;
  const decoded = decodeDepositDatumAnySign(datum);
  if (decoded === null) return null;
  const headId = new Uint8Array(decoded.headId);

  const byKey = new Map<string, UTxO>();
  for (const commit of decoded.commits) {
    if (commit.resolved === undefined) return null;
    let reencoded: Uint8Array;
    try {
      reencoded = serialiseDataOnChain(commit.resolved.toData("v2"));
    } catch {
      return null;
    }
    if (!bytesEqual(reencoded, commit.preSerializedOutput)) return null;
    const ref = new TxOutRef({ id: new Hash32(hexToBytes(commit.txIdHex)), index: commit.index });
    const resolved = network === "mainnet" ? commit.resolved : applyNetworkToTxOut(commit.resolved, network);
    const observed: ObservedOutput = observedOutputFromTxOut(resolved);
    const key = ref.toString().toLowerCase();
    byKey.set(key, makeUtxoEntry(ref, observed));
  }
  if (byKey.size !== decoded.commits.length) return null;
  const deposited = [...byKey.values()].sort((a, b) => TxOutRef.sort(a.utxoRef, b.utxoRef));
  return { headId, deposited, deadlineMs: decoded.deadline };
}

function totalValueOfUtxo(entries: readonly UTxO[]): Value {
  let total = Value.lovelaces(0n);
  for (const entry of entries) total = Value.add(total, entry.resolved.value);
  return total;
}

function observeDepositTxOut(
  network: Network,
  out: ObservedOutput,
): DecodedDepositObservationParts | null {
  const parts = decodeDepositDatumObserved(network, out);
  if (parts === null) return null;
  if (!valueEquals(out.value, totalValueOfUtxo(parts.deposited))) return null;
  return parts;
}

// ---------------------------------------------------------------------------
// Init observer
// ---------------------------------------------------------------------------

function snapshotNumberFromChain(value: bigint): bigint {
  // Hydra.Tx.Snapshot.fromChainSnapshotNumber = fromMaybe 0 . integerToNatural
  return value < 0n ? 0n : value;
}

function versionFromChain(value: bigint): bigint {
  return value < 0n ? 0n : value;
}

function isValidSeedRef(seed: { id: Uint8Array; index: bigint }): boolean {
  return seed.index >= 0n && seed.index <= 0xffffn && seed.id.length === 32;
}

interface InitDecodeAttempt {
  readonly observation: InitObservation | null;
  readonly reason: NotAnInitReason | null;
}

function observeInitTxAttempt(tx: ObservedTx): InitDecodeAttempt {
  // findFirst matchHeadOutput (txOuts' tx): first output at νHead whose inline
  // datum parses as HeadState.State (unparseable datums are skipped).
  let headOutput: ObservedOutput | null = null;
  let headState: DecodedHeadState | null = null;
  for (const out of tx.outputs) {
    if (!isScriptOutputTo(out, headScriptHashHex())) continue;
    const state = stateOfOutput(out);
    if (state === null) continue;
    headOutput = out;
    headState = state;
    break;
  }
  if (headOutput === null || headState === null) {
    return { observation: null, reason: "NoHeadOutput" };
  }
  if (headState.kind !== "Open") {
    return { observation: null, reason: "NotAHeadDatum" };
  }
  // fromPlutusCurrencySymbol headId (28 bytes) ?> NotAHeadPolicy
  if (headState.headId.length !== 28) {
    return { observation: null, reason: "NotAHeadPolicy" };
  }
  const pid = headState.headId;
  // fromPlutusTxOutRef headSeed ?> NotAHeadDatum
  if (!isValidSeedRef({ id: headState.seedTxId, index: headState.seedIndex })) {
    return { observation: null, reason: "NotAHeadDatum" };
  }
  const seedTxIn = new TxOutRef({
    id: new Hash32(headState.seedTxId),
    index: Number(headState.seedIndex),
  });

  // minted value ST check
  if (valueAssetQty(tx.mint, pid, ST_NAME_BYTES) !== 1n) {
    return { observation: null, reason: "NoTokensMinted" };
  }
  // ST present in head output
  if (valueAssetQty(headOutput.value, pid, ST_NAME_BYTES) !== 1n) {
    return { observation: null, reason: "NoSTFound" };
  }
  // same seed / policy match
  const expectedPolicy = mkHeadTokenScript(seedTxIn).hash;
  if (!bytesEqual(pid, expectedPolicy)) {
    return { observation: null, reason: "NotAHeadPolicy" };
  }

  // From here failures are malformed init datum diagnostics.
  if (headState.version !== 0n) {
    return { observation: null, reason: "InvalidInitialVersion" };
  }
  if (!bytesEqual(headState.accumulatorHash, emptyAccumulatorHash())) {
    return { observation: null, reason: "InvalidInitialAccumulator" };
  }
  // headValue == headTokens <> lovelaceToValue (Coin headAdaOverhead)
  const expectedTokens = tokensUnderPolicyMap(tx.mint, pid);
  const actualTokens = outputTokenMap(headOutput.value);
  if (
    headOutput.value.lovelaces !== headState.headAdaOverhead ||
    !mapEquals(actualTokens, expectedTokens)
  ) {
    return { observation: null, reason: "InvalidInitialHeadValue" };
  }

  const parties: Party[] = [];
  for (const partyBytes of headState.parties) {
    if (partyBytes.length !== 32) {
      return { observation: null, reason: "InvalidPartyInDatum" };
    }
    parties.push(new Party(hex(partyBytes)));
  }
  const cpMs = headState.contestationPeriodMs;
  if (cpMs <= 0n || cpMs % 1000n !== 0n) {
    return { observation: null, reason: "InvalidContestationPeriodInDatum" };
  }
  const contestationPeriod = cpMs / 1000n;
  if (headState.depositPeriodMs < 0n) {
    return { observation: null, reason: "InvalidDepositPeriodInDatum" };
  }
  const depositPeriod = headState.depositPeriodMs * 1_000_000_000n;

  const participants: OnChainId[] = mintedTokenNames(tx.mint, pid).map(
    (name) => OnChainId.fromAssetName(name),
  );

  return {
    observation: {
      tag: "Init",
      headId: new Uint8Array(pid),
      headSeed: txInToHeadSeed(seedTxIn),
      headParameters: {
        contestationPeriod,
        depositPeriod,
        parties,
      },
      participants,
    },
    reason: null,
  };
}

// ---------------------------------------------------------------------------
// Protocol observers (mirror Hydra/Tx/*.hs)
// ---------------------------------------------------------------------------

function observeIncrementTx(network: Network, utxo: readonly UTxO[], tx: ObservedTx): IncrementObservation | null {
  const resolved = resolveInputOutputs(utxo, tx);
  const headIn = findInputByScript(resolved, headScriptHashHex());
  if (headIn === null) return null;
  const depositIn = findInputByScript(resolved, depositScriptHashHex());
  if (depositIn === null) return null;
  const depositParts = decodeDepositDatumObserved(network, depositIn.output);
  if (depositParts === null) return null;
  const redeemerData = findRedeemerData(tx, headIn.utxoRef);
  if (redeemerData === null) return null;
  const redeemer = decodeHeadInputRedeemer(redeemerData);
  if (redeemer === null || redeemer.kind !== "Increment") return null;
  const oldState = stateOfOutput(headIn.output);
  if (oldState === null || oldState.kind !== "Open") return null;
  const headId = headStateTokenId(headIn.output);
  if (headId === null) return null;

  const newHead = findOutputByScript(tx, headScriptHashHex());
  if (newHead === null) return null;
  const newState = stateOfOutput(newHead.output);
  if (newState === null || newState.kind !== "Open") return null;

  return {
    tag: "Increment",
    headId,
    newVersion: versionFromChain(newState.version),
    depositTxId: new Uint8Array(depositIn.utxoRef.id.toBuffer()),
    deposited: depositParts.deposited,
    snapshotNumber: snapshotNumberFromChain(redeemer.snapshotNumber),
    signatures: observedSignatures(redeemer.signature),
  };
}

function observeRecoverTx(network: Network, utxo: readonly UTxO[], tx: ObservedTx): RecoverObservation | null {
  const resolved = resolveInputOutputs(utxo, tx);
  // A recover never spends a head output; refuse if it does.
  if (findInputByScript(resolved, headScriptHashHex()) !== null) return null;
  const depositIn = findInputByScript(resolved, depositScriptHashHex());
  if (depositIn === null) return null;
  const redeemerData = findRedeemerData(tx, depositIn.utxoRef);
  if (redeemerData === null) return null;
  const redeemer = decodeDepositRedeemer(redeemerData);
  if (redeemer === null || redeemer.kind !== "Recover") return null;
  const depositParts = decodeDepositDatumObserved(network, depositIn.output);
  if (depositParts === null) return null;

  const depositOuts: ObservedOutput[] = [];
  for (const entry of depositParts.deposited) {
    depositOuts.push(observedOutputFromTxOut(entry.resolved));
  }
  for (const depositOut of depositOuts) {
    let found = false;
    for (const rawOutput of tx.outputs) {
      const converted = toHeadOutput(rawOutput, tx.era);
      if (converted === null) continue;
      if (txOutStructureEqual(depositOut, converted)) {
        found = true;
        break;
      }
    }
    if (!found) return null;
  }
  return {
    tag: "Recover",
    headId: depositParts.headId,
    recoveredTxId: new Uint8Array(depositIn.utxoRef.id.toBuffer()),
    recoveredUTxO: depositParts.deposited,
  };
}

function observeDecrementTx(utxo: readonly UTxO[], tx: ObservedTx): DecrementObservation | null {
  const resolved = resolveInputOutputs(utxo, tx);
  const headIn = findInputByScript(resolved, headScriptHashHex());
  if (headIn === null) return null;
  const redeemerData = findRedeemerData(tx, headIn.utxoRef);
  if (redeemerData === null) return null;
  const redeemer = decodeHeadInputRedeemer(redeemerData);
  if (redeemer === null || redeemer.kind !== "Decrement") return null;
  const oldState = stateOfOutput(headIn.output);
  if (oldState === null || oldState.kind !== "Open") return null;
  const headId = headStateTokenId(headIn.output);
  if (headId === null) return null;

  const newHead = findOutputByScript(tx, headScriptHashHex());
  if (newHead === null) return null;
  const newState = stateOfOutput(newHead.output);
  if (newState === null || newState.kind !== "Open") return null;

  const distributedUTxO = observePayouts(tx, 1, redeemer.numberOfDecommitOutputs);
  if (distributedUTxO === null) return null;
  return {
    tag: "Decrement",
    headId,
    newVersion: versionFromChain(newState.version),
    distributedUTxO,
    snapshotNumber: snapshotNumberFromChain(redeemer.snapshotNumber),
    signatures: observedSignatures(redeemer.signature),
  };
}

function observeCloseTx(utxo: readonly UTxO[], tx: ObservedTx): CloseObservation | null {
  const resolved = resolveInputOutputs(utxo, tx);
  const headIn = findInputByScript(resolved, headScriptHashHex());
  if (headIn === null) return null;
  const redeemerData = findRedeemerData(tx, headIn.utxoRef);
  if (redeemerData === null) return null;
  const redeemer = decodeHeadInputRedeemer(redeemerData);
  if (redeemer === null || redeemer.kind !== "Close") return null;
  const oldState = stateOfOutput(headIn.output);
  if (oldState === null || oldState.kind !== "Open") return null;
  const headId = headStateTokenId(headIn.output);
  if (headId === null) return null;

  const newHead = findOutputByScript(tx, headScriptHashHex());
  if (newHead === null) return null;
  const newState = stateOfOutput(newHead.output);
  if (newState === null || newState.kind !== "Closed") return null;

  const signatures =
    redeemer.closeKind === "CloseInitial"
      ? { signatures: [] }
      : observedSignatures(redeemer.signature);
  return {
    tag: "Close",
    headId,
    snapshotNumber: snapshotNumberFromChain(newState.snapshotNumber),
    contestationDeadline: newState.contestationDeadlineMs,
    signatures,
  };
}

function observeContestTx(utxo: readonly UTxO[], tx: ObservedTx): ContestObservation | null {
  const resolved = resolveInputOutputs(utxo, tx);
  const headIn = findInputByScript(resolved, headScriptHashHex());
  if (headIn === null) return null;
  const redeemerData = findRedeemerData(tx, headIn.utxoRef);
  if (redeemerData === null) return null;
  const redeemer = decodeHeadInputRedeemer(redeemerData);
  if (redeemer === null || redeemer.kind !== "Contest") return null;
  const oldState = stateOfOutput(headIn.output);
  if (oldState === null || oldState.kind !== "Closed") return null;
  const headId = headStateTokenId(headIn.output);
  if (headId === null) return null;

  const newHead = findOutputByScript(tx, headScriptHashHex());
  if (newHead === null) return null;
  const newState = stateOfOutput(newHead.output);
  if (newState === null || newState.kind !== "Closed") return null;

  return {
    tag: "Contest",
    headId,
    snapshotNumber: snapshotNumberFromChain(newState.snapshotNumber),
    contestationDeadline: newState.contestationDeadlineMs,
    contesters: newState.contesters.map((c) => new Uint8Array(c)),
    signatures: observedSignatures(redeemer.signature),
  };
}

function observeFanoutTx(utxo: readonly UTxO[], tx: ObservedTx): FanoutObservation | null {
  const resolved = resolveInputOutputs(utxo, tx);
  const headIn = findInputByScript(resolved, headScriptHashHex());
  if (headIn === null) return null;
  const headId = headStateTokenId(headIn.output);
  if (headId === null) return null;
  const redeemerData = findRedeemerData(tx, headIn.utxoRef);
  if (redeemerData === null) return null;
  const redeemer = decodeHeadInputRedeemer(redeemerData);
  if (redeemer === null || redeemer.kind !== "Fanout") return null;
  const fanoutUTxO = observePayouts(tx, 0, redeemer.numberOfFanoutOutputs);
  if (fanoutUTxO === null) return null;
  return { tag: "Fanout", headId, fanoutUTxO };
}

function observePartialFanoutTx(utxo: readonly UTxO[], tx: ObservedTx): PartialFanoutObservation | null {
  const resolved = resolveInputOutputs(utxo, tx);
  const headIn = findInputByScript(resolved, headScriptHashHex());
  if (headIn === null) return null;
  const headId = headStateTokenId(headIn.output);
  if (headId === null) return null;
  const redeemerData = findRedeemerData(tx, headIn.utxoRef);
  if (redeemerData === null) return null;
  const redeemer = decodeHeadInputRedeemer(redeemerData);
  if (redeemer === null || redeemer.kind !== "PartialFanout") return null;
  const distributedOutputs = observePayouts(tx, 1, redeemer.numberOfPartialOutputs);
  if (distributedOutputs === null) return null;
  return { tag: "PartialFanout", headId, distributedOutputs };
}

function observeFinalPartialFanoutTx(
  utxo: readonly UTxO[],
  tx: ObservedTx,
): FinalPartialFanoutObservation | null {
  const resolved = resolveInputOutputs(utxo, tx);
  const headIn = findInputByScript(resolved, headScriptHashHex());
  if (headIn === null) return null;
  const headId = headStateTokenId(headIn.output);
  if (headId === null) return null;
  const redeemerData = findRedeemerData(tx, headIn.utxoRef);
  if (redeemerData === null) return null;
  const redeemer = decodeHeadInputRedeemer(redeemerData);
  if (redeemer === null || redeemer.kind !== "FinalPartialFanout") return null;
  const fanoutUTxO = observePayouts(tx, 0, redeemer.numberOfPartialOutputs);
  if (fanoutUTxO === null) return null;
  return { tag: "FinalPartialFanout", headId, fanoutUTxO };
}

function observeDepositTx(network: Network, tx: ObservedTx): DepositObservation | null {
  // findTxOutByAddress (depositAddress networkId) tx; guard depositIx == 0.
  const address = depositAddress(network);
  let depositIndex = -1;
  let depositOut: ObservedOutput | null = null;
  const depositAddressText = address.toString();
  for (let i = 0; i < tx.outputs.length; i++) {
    const out = tx.outputs[i];
    if (out === undefined) continue;
    if (out.address.toString() === depositAddressText) {
      depositIndex = i;
      depositOut = out;
      break;
    }
  }
  if (depositOut === null || depositIndex !== 0) return null;
  const parts = observeDepositTxOut(network, depositOut);
  if (parts === null) return null;
  if (tx.upperBound === undefined) return null;
  return {
    tag: "Deposit",
    headId: parts.headId,
    depositTxId: new Uint8Array(tx.txId),
    deposited: parts.deposited,
    created: tx.upperBound,
    deadline: parts.deadlineMs,
  };
}

// ---------------------------------------------------------------------------
// Umbrella observer (Hydra.Tx.Observe)
// ---------------------------------------------------------------------------

const MALFORMED_INIT_REASONS: ReadonlySet<NotAnInitReason> = new Set([
  "InvalidInitialVersion",
  "InvalidInitialAccumulator",
  "InvalidInitialHeadValue",
  "InvalidPartyInDatum",
  "InvalidContestationPeriodInDatum",
  "InvalidDepositPeriodInDatum",
]);

/** Haskell `isMalformedInit`. */
export function isMalformedInit(reason: NotAnInitReason): boolean {
  return MALFORMED_INIT_REASONS.has(reason);
}

/**
 * `observeHeadTxWithReason` (Hydra/Tx/Observe.hs:92-124). Accepts a raw
 * Conway/Dijkstra transaction or an already-decoded `ObservedTx`.
 */
export function observeHeadTxWithReason(
  network: Network,
  utxo: readonly UTxO[],
  txInput: ConwayTx | DijkstraTx | ObservedTx,
): ObserveHeadTxResult {
  const tx = asObservedTx(txInput);
  if (!tx.isScriptValid) {
    console.log(`event=observe_tx tag=NoHeadTx tx=${hex(tx.txId)} reason=none ok=true`);
    return { observation: { tag: "NoHeadTx" }, notAnInitReason: null };
  }

  const init = observeInitTxAttempt(tx);
  if (init.observation !== null) {
    console.log(
      `event=observe_tx tag=Init tx=${hex(tx.txId)} head_id=${hex(init.observation.headId)} reason=none ok=true`,
    );
    return { observation: init.observation, notAnInitReason: null };
  }
  const reason = init.reason ?? "NoHeadOutput";

  let observation: HeadObservation;
  const increment = observeIncrementTx(network, utxo, tx);
  if (increment !== null) {
    observation = increment;
  } else {
    const recover = observeRecoverTx(network, utxo, tx);
    if (recover !== null) {
      observation = recover;
    } else {
      const decrement = observeDecrementTx(utxo, tx);
      if (decrement !== null) {
        observation = decrement;
      } else {
        const close = observeCloseTx(utxo, tx);
        if (close !== null) {
          observation = close;
        } else {
          const contest = observeContestTx(utxo, tx);
          if (contest !== null) {
            observation = contest;
          } else {
            const partial = observePartialFanoutTx(utxo, tx);
            if (partial !== null) {
              observation = partial;
            } else {
              const fanout = observeFanoutTx(utxo, tx);
              if (fanout !== null) {
                observation = fanout;
              } else {
                const finalPartial = observeFinalPartialFanoutTx(utxo, tx);
                if (finalPartial !== null) {
                  observation = finalPartial;
                } else {
                  const resolved = resolveInputOutputs(utxo, tx);
                  const spendsHead = findInputByScript(resolved, headScriptHashHex()) !== null;
                  const deposit = spendsHead ? null : observeDepositTx(network, tx);
                  observation = deposit ?? { tag: "NoHeadTx" };
                }
              }
            }
          }
        }
      }
    }
  }

  const notAnInitReason = isMalformedInit(reason) ? reason : null;
  const headHint =
    observation.tag === "NoHeadTx" ? "none" : hex(observation.headId);
  console.log(
    `event=observe_tx tag=${observation.tag} tx=${hex(tx.txId)} head_id=${headHint} reason=${notAnInitReason ?? "none"} ok=true`,
  );
  return { observation, notAnInitReason };
}

export function observeHeadTx(
  network: Network,
  utxo: readonly UTxO[],
  txInput: ConwayTx | DijkstraTx | ObservedTx,
): HeadObservation {
  return observeHeadTxWithReason(network, utxo, txInput).observation;
}

// ---------------------------------------------------------------------------
// Golden JSON shape (upstream HeadObservation ToJSON; cardano-api UTxO JSON)
// ---------------------------------------------------------------------------

export function posixMsToIso(ms: bigint): string {
  // Haskell aeson UTCTime (`formatTime "%FT%T%QZ"`): trailing fractional zeros
  // are omitted and a whole second has no decimal point. POSIXTime is integral
  // milliseconds on-chain, so the fraction is the millisecond field trimmed
  // (millis=645 -> ".645Z", 120 -> ".12Z", 0 -> "Z").
  const iso = new Date(Number(ms)).toISOString(); // YYYY-MM-DDTHH:MM:SS.mmmZ
  const withoutZ = iso.slice(0, -1);
  const dot = withoutZ.indexOf(".");
  if (dot < 0) return `${withoutZ}Z`;
  const fraction = withoutZ.slice(dot + 1).replace(/0+$/, "");
  return fraction.length === 0 ? `${withoutZ.slice(0, dot)}Z` : `${withoutZ.slice(0, dot + 1)}${fraction}Z`;
}

function plutusDataToJson(data: Data): unknown {
  if (data instanceof DataConstr) {
    return {
      constructor: Number(data.constr),
      fields: data.fields.map((field) => plutusDataToJson(field)),
    };
  }
  if (data instanceof DataMap) {
    return {
      map: data.map.map((pair) => ({
        k: plutusDataToJson(pair.fst),
        v: plutusDataToJson(pair.snd),
      })),
    };
  }
  if (data instanceof DataList) {
    return { list: data.list.map((item) => plutusDataToJson(item)) };
  }
  if (data instanceof DataI) {
    return { int: Number(data.int) };
  }
  if (data instanceof DataB) {
    return { bytes: hex(data.bytes) };
  }
  return null;
}

function valueToJson(value: Value): Record<string, unknown> {
  const out: Record<string, unknown> = { lovelace: Number(value.lovelaces) };
  const policyList: Array<{ policy: string; assets: Record<string, number> }> = [];
  for (const entry of valueEntries(value)) {
    if (entry.policy === "") continue;
    const assets: Record<string, number> = {};
    const names = [...entry.assets]
      .filter((asset) => asset.quantity !== 0n)
      .sort((a, b) => lexCompareBytes(a.name, b.name));
    for (const asset of names) assets[hex(asset.name)] = Number(asset.quantity);
    if (Object.keys(assets).length > 0) policyList.push({ policy: entry.policy, assets });
  }
  policyList.sort((a, b) => (a.policy < b.policy ? -1 : a.policy > b.policy ? 1 : 0));
  for (const { policy, assets } of policyList) {
    const sortedAssets: Record<string, number> = {};
    for (const name of Object.keys(assets).sort()) sortedAssets[name] = assets[name]!;
    out[policy] = sortedAssets;
  }
  return out;
}

function referenceScriptToJson(script: Script | undefined): unknown {
  if (script === undefined) return null;
  return {
    type: script.type,
    cborHex: hex(new Uint8Array(script.toCborBytes())),
  };
}

function txOutToJson(out: ObservedOutput): Record<string, unknown> {
  const datum = out.datum;
  const inline = datum !== undefined && isData(datum);
  const base: Record<string, unknown> = {
    address: out.address.toString(),
    datum: null,
  };
  if (inline) {
    const rawBytes = inlineDataBytes(out);
    base.inlineDatum = plutusDataToJson(datum as Data);
    base.inlineDatumRaw = hex(rawBytes);
    base.inlineDatumhash = hex(new Uint8Array(blake2b_256(rawBytes)));
  } else {
    base.datumhash = datum !== undefined ? hex(new Uint8Array((datum as Hash32).toBuffer())) : null;
    base.inlineDatum = null;
    base.inlineDatumRaw = null;
  }
  base.referenceScript = referenceScriptToJson(out.refScript);
  base.value = valueToJson(out.value);
  return base;
}

function utxoToJson(entries: readonly UTxO[]): Record<string, unknown> {
  const sorted = [...entries].sort((a, b) => TxOutRef.sort(a.utxoRef, b.utxoRef));
  const out: Record<string, unknown> = {};
  for (const entry of sorted) {
    const key = `${entry.utxoRef.id.toString().toLowerCase()}#${entry.utxoRef.index}`;
    out[key] = txOutToJson(observedOutputFromTxOut(entry.resolved));
  }
  return out;
}

function depositPeriodPicosecondsToJsonNumber(picoseconds: bigint): number {
  if (picoseconds % 1_000_000_000_000n === 0n) {
    return Number(picoseconds / 1_000_000_000_000n);
  }
  return Number(picoseconds) / 1e12;
}

function signaturesToJson(signatures: ObservedMultiSignature): { multiSignature: string[] } {
  return { multiSignature: signatures.signatures.map((sig) => hex(sig)) };
}

export function observationToJson(observation: HeadObservation): Record<string, unknown> {
  switch (observation.tag) {
    case "NoHeadTx":
      return { tag: "NoHeadTx" };
    case "Init":
      return {
        tag: "Init",
        headId: hex(observation.headId),
        headSeed: hex(observation.headSeed),
        headParameters: {
          contestationPeriod: Number(observation.headParameters.contestationPeriod),
          depositPeriod: depositPeriodPicosecondsToJsonNumber(observation.headParameters.depositPeriod),
          parties: observation.headParameters.parties.map((party) => ({ vkey: party.vkey })),
        },
        participants: observation.participants.map((participant) => hex(participant.bytes)),
      };
    case "Deposit":
      return {
        tag: "Deposit",
        headId: hex(observation.headId),
        depositTxId: hex(observation.depositTxId),
        deposited: utxoToJson(observation.deposited),
        created: Number(observation.created),
        deadline: posixMsToIso(observation.deadline),
      };
    case "Recover":
      return {
        tag: "Recover",
        headId: hex(observation.headId),
        recoveredTxId: hex(observation.recoveredTxId),
        recoveredUTxO: utxoToJson(observation.recoveredUTxO),
      };
    case "Increment":
      return {
        tag: "Increment",
        headId: hex(observation.headId),
        newVersion: Number(observation.newVersion),
        depositTxId: hex(observation.depositTxId),
        deposited: utxoToJson(observation.deposited),
        snapshotNumber: Number(observation.snapshotNumber),
        signatures: signaturesToJson(observation.signatures),
      };
    case "Decrement":
      return {
        tag: "Decrement",
        headId: hex(observation.headId),
        newVersion: Number(observation.newVersion),
        distributedUTxO: utxoToJson(observation.distributedUTxO),
        snapshotNumber: Number(observation.snapshotNumber),
        signatures: signaturesToJson(observation.signatures),
      };
    case "Close":
      return {
        tag: "Close",
        headId: hex(observation.headId),
        snapshotNumber: Number(observation.snapshotNumber),
        contestationDeadline: posixMsToIso(observation.contestationDeadline),
        signatures: signaturesToJson(observation.signatures),
      };
    case "Contest":
      return {
        tag: "Contest",
        headId: hex(observation.headId),
        snapshotNumber: Number(observation.snapshotNumber),
        contestationDeadline: posixMsToIso(observation.contestationDeadline),
        contesters: observation.contesters.map((hash) => ({
          keyHash: hex(hash),
          tag: "PubKeyHash",
        })),
        signatures: signaturesToJson(observation.signatures),
      };
    case "Fanout":
      return {
        tag: "Fanout",
        headId: hex(observation.headId),
        fanoutUTxO: utxoToJson(observation.fanoutUTxO),
      };
    case "FinalPartialFanout":
      return {
        tag: "FinalPartialFanout",
        headId: hex(observation.headId),
        fanoutUTxO: utxoToJson(observation.fanoutUTxO),
      };
    case "PartialFanout":
      return {
        tag: "PartialFanout",
        headId: hex(observation.headId),
        distributedOutputs: utxoToJson(observation.distributedOutputs),
      };
  }
}

export default observeHeadTx;
