/**
 * Hydra L1 Contest transaction builder (slice 18).
 *
 * Ports `hydra-tx/src/Hydra/Tx/Contest.hs` (`contestTx` / `ContestRedeemer` /
 * `ClosedDatum` update) at pinned commit
 * cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0).
 *
 * Haskell body (partial L1 tx, wallet balances fee/change):
 *   - inputs: `(headInput, headWitness)`;
 *       * headWitness = `spendingWitness (PReferenceScript headScriptRef) headRedeemer`
 *         (the νHead reference script UTxO is also in `txInsReference`);
 *   - outputs: `headOutputAfter` = headInput output with datum replaced by the updated
 *     `Head.Closed ClosedDatum` (value unchanged);
 *   - required signers: `[verificationKeyHash vk]` (the contesting participant);
 *   - validity: upper bound only (`endSlotNo`), must lie inside the closed contestation
 *     deadline (on-chain `mustBeWithinContestationPeriod`);
 *   - metadata: label 55555 = `"HydraV2/ContestTx"`.
 *
 * Redeemer `Head.Contest ContestRedeemer` (`Input` constructor index 3):
 *   - `ContestUnused` = `Constr 3 [Constr 0 [signature, accumulatorHash,
 *                        appliedAccumulatorHash, decommitOutputsHash, commitOutputsHash]]`;
 *   - `ContestUsed`   = same with constructor `Constr 1`.
 * `pendingActionApplied openVersion snapshot` selects `ContestUsed` (the snapshot was
 * signed at openVersion - 1 and its increment/decrement landed), otherwise
 * `ContestUnused` (signed at openVersion).
 *
 * Closed datum update (`contestTx`):
 *   - `snapshotNumber = snapshot.number`, `version = openVersion`;
 *   - `contesters = contester : closedContesters` (28-byte PubKeyHash of the signer);
 *   - `contestationDeadline` stays when this contester fills the last party slot
 *     (`length (contester : closedContesters) == length closedParties`), otherwise it is
 *     pushed by one contestation period from the closed deadline;
 *   - `accumulatorCommitment = getAccumulatorCommitment (accumulatorInHead openVersion
 *     snapshot)`;
 *   - parties / depositPeriod / headId / headAdaOverhead are carried from the closed
 *     datum (the validator's `mustNotChangeParameters` / overhead checks).
 *
 * A snapshot number not strictly greater than the closed datum's snapshot number fails
 * the builder with the named `ContestTooOldSnapshotError` (`TooOldSnapshot`), matching
 * the on-chain `mustBeNewer` check.
 */
import { TxBuilder, type GenesisInfos } from "@harmoniclabs/buildooor";
import {
  Address,
  TxMetadata,
  TxMetadatumText,
  TxOut,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import {
  DataB,
  DataConstr,
  DataList,
  dataToCbor,
} from "@harmoniclabs/plutus-data";
import type { ProtocolParameters } from "@harmoniclabs/cardano-ledger-ts";
import { computeG1CommitmentBytes, getAccumulatorHash } from "../accumulator/accumulator";
import { commitOutputsHash, decommitOutputsHash } from "../crypto/snapshotSignature";
import type { Snapshot } from "../wire/snapshot";
import { HYDRA_METADATA_LABEL } from "./init";
import {
  contestationPeriodToChainMs,
  toTxBuilderProtocolParams,
} from "./params";
import { hydraScriptArtifacts } from "./scriptCatalogue";
import { participantSignerHash } from "./increment";
import {
  accumulatorInHead,
  closedDatum,
  decodeClosedDatum,
  headReferenceScriptHash,
  pendingActionApplied,
  type TxExUnitsEntry,
} from "./close";

/** `mkHydraHeadV2TxName "ContestTx"` = "HydraV2/ContestTx". */
export const HYDRA_CONTEST_TX_NAME = "HydraV2/ContestTx";

/** On-chain `HeadError` name for `mustBeNewer` (`errorCode TooOldSnapshot`). */
export const CONTEST_TOO_OLD_SNAPSHOT = "TooOldSnapshot";

/** Typed error for invalid Contest tx inputs / datum construction. */
export class ContestTxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ContestTxError";
  }
}

/** Named failure: the contesting snapshot number is not newer than the closed one. */
export class ContestTooOldSnapshotError extends Error {
  readonly code = CONTEST_TOO_OLD_SNAPSHOT;

  constructor(message: string) {
    super(message);
    this.name = "ContestTooOldSnapshotError";
  }
}

export interface ContestRedeemerFields {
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

export type ContestRedeemerKind = "ContestUnused" | "ContestUsed";

function requireHash32(value: Uint8Array, what: string): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== 32) {
    throw new ContestTxError(`${what}: expected 32 bytes, got ${value?.length ?? typeof value}`);
  }
  return new Uint8Array(value);
}

function requireSignatures(signatures: readonly Uint8Array[]): Uint8Array[] {
  return signatures.map((signature, i) => {
    if (!(signature instanceof Uint8Array) || signature.length !== 64) {
      throw new ContestTxError(
        `signature[${i}]: expected 64 bytes, got ${signature?.length ?? typeof signature}`,
      );
    }
    return new Uint8Array(signature);
  });
}

/**
 * `Head.Contest ContestRedeemer` Plutus Data (`Input` constructor index 3).
 * `ContestUnused` = constructor 0, `ContestUsed` = constructor 1; both carry the same
 * 5 fields in `HeadState.hs` record order.
 */
export function contestRedeemer(kind: ContestRedeemerKind, fields: ContestRedeemerFields): DataConstr {
  const constructorIndex = kind === "ContestUnused" ? 0n : 1n;
  const accumulator = requireHash32(fields.accumulatorHash, "accumulatorHash");
  const applied = requireHash32(fields.appliedAccumulatorHash, "appliedAccumulatorHash");
  const decommit = requireHash32(fields.decommitOutputsHash, "decommitOutputsHash");
  const commit = requireHash32(fields.commitOutputsHash, "commitOutputsHash");
  const signatures = requireSignatures(fields.signatures);
  return new DataConstr(3n, [
    new DataConstr(constructorIndex, [
      new DataList(signatures.map((signature) => new DataB(signature))),
      new DataB(accumulator),
      new DataB(applied),
      new DataB(decommit),
      new DataB(commit),
    ]),
  ]);
}

/** Canonical CBOR bytes of the Contest redeemer. */
export function contestRedeemerCbor(kind: ContestRedeemerKind, fields: ContestRedeemerFields): Uint8Array {
  return new Uint8Array(dataToCbor(contestRedeemer(kind, fields)));
}

/** `contestTx`'s redeemer case selection: applied pending action -> ContestUsed. */
export function contestRedeemerKind(
  openVersion: bigint,
  snapshot: Snapshot,
): ContestRedeemerKind {
  return pendingActionApplied(openVersion, snapshot) ? "ContestUsed" : "ContestUnused";
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

function txKey(utxo: UTxO): string {
  return `${utxo.utxoRef.id.toString().toLowerCase()}#${utxo.utxoRef.index}`;
}

export interface ContestTxArgs {
  readonly network: "mainnet" | "testnet";
  /** Unadjusted L1 protocol parameters (slice 10 `mapProtocolParametersJson`). */
  readonly protocolParams: ProtocolParameters;
  /** Genesis info used to map validity slot bounds to script POSIX time. */
  readonly genesisInfos?: GenesisInfos;
  /** Hydra `ScriptRegistry.headReference`: the νHead reference-script output. */
  readonly headReference: UTxO;
  /** Head currency symbol / policy id (28 bytes). */
  readonly headId: Uint8Array;
  /** Off-chain contestation period in seconds (`ContestationPeriod.toChain` -> ms). */
  readonly contestationPeriod: bigint;
  /** Version of the closed head (`openVersion` argument of `contestTx`). */
  readonly openVersion: bigint;
  /** Contested snapshot (must be newer than the closed datum's snapshot number). */
  readonly snapshot: Snapshot;
  /** Multi-signature of the whole snapshot, in parties order. */
  readonly signatures: readonly Uint8Array[];
  readonly validityUpperSlot: bigint;
  /** Head state-machine output being spent (carries the νHead Closed inline datum). */
  readonly headInput: UTxO;
  /** Contesting party's cardano key hash (28 bytes) -> required signer + contester. */
  readonly participantSigner: Uint8Array;
  /** Wallet funding UTxOs (extra key inputs to pay fee / change). */
  readonly utxos: readonly UTxO[];
  readonly changeAddress: Address | string;
  readonly fee?: bigint;
  readonly includeMetadata?: boolean;
}

export interface ContestTxBuildResult {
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
  readonly contestationDeadline: bigint;
  readonly snapshotNumber: bigint;
  readonly redeemerKind: ContestRedeemerKind;
  readonly contester: Uint8Array;
  readonly contesters: readonly Uint8Array[];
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
 * Build the balanced Contest transaction on a synthetic UTxO set with buildooor.
 * Mirrors Haskell `contestTx` (head reference-script witness, updated closed datum
 * with contester + pushed/stalled deadline, required signer, upper validity bound,
 * metadata `55555: "HydraV2/ContestTx"`).
 */
export function buildContestTx(args: ContestTxArgs): ContestTxBuildResult {
  if (args.headId.length !== 28) {
    throw new ContestTxError(`buildContestTx: headId must be 28 bytes, got ${args.headId.length}`);
  }
  if (!(args.participantSigner instanceof Uint8Array) || args.participantSigner.length !== 28) {
    throw new ContestTxError(
      `buildContestTx: participantSigner must be 28 bytes, got ${args.participantSigner?.length ?? typeof args.participantSigner}`,
    );
  }
  const openVersion = BigInt(args.openVersion);
  if (openVersion < 0n) {
    throw new ContestTxError("buildContestTx: openVersion must be non-negative");
  }

  const closed = decodeClosedDatum(args.headInput.resolved.datum);
  if (closed === null) {
    throw new ContestTxError(
      "buildContestTx: head input has no inline Head.Closed datum (contest spends a closed head)",
    );
  }

  const snapshotNumber = BigInt(args.snapshot.number);
  if (snapshotNumber <= closed.snapshotNumber) {
    console.log(
      `event=contest_tx_build head=${txKey(args.headInput)} snapshot=${snapshotNumber.toString()} ` +
        `closed_snapshot=${closed.snapshotNumber.toString()} ok=false reason=${CONTEST_TOO_OLD_SNAPSHOT}`,
    );
    throw new ContestTooOldSnapshotError(
      `buildContestTx: ${CONTEST_TOO_OLD_SNAPSHOT} - contesting snapshot number ${snapshotNumber.toString()} ` +
        `is not newer than the closed snapshot number ${closed.snapshotNumber.toString()}`,
    );
  }

  if (args.signatures.length !== closed.parties.length) {
    throw new ContestTxError(
      `buildContestTx: signatures (${args.signatures.length}) must match parties (${closed.parties.length})`,
    );
  }

  const snapshot = args.snapshot;
  const redeemerKind = contestRedeemerKind(openVersion, snapshot);
  const onChainContestationPeriodMs = contestationPeriodToChainMs(args.contestationPeriod);

  const contester = new Uint8Array(args.participantSigner);
  const contesters: Uint8Array[] = [contester, ...closed.contesters.map((c) => new Uint8Array(c))];

  const newContestationDeadline =
    contesters.length === closed.parties.length
      ? closed.contestationDeadline
      : closed.contestationDeadline + onChainContestationPeriodMs;

  const accumulator = accumulatorInHead(openVersion, snapshot);
  const accumulatorCommitment = new Uint8Array(computeG1CommitmentBytes(accumulator));

  const headDatum = closedDatum({
    headId: args.headId,
    parties: closed.parties,
    contestationPeriodMs: onChainContestationPeriodMs,
    depositPeriodMs: closed.depositPeriodMs,
    version: openVersion,
    snapshotNumber,
    contesters,
    contestationDeadline: newContestationDeadline,
    accumulatorCommitment,
    headAdaOverhead: closed.headAdaOverhead,
  });

  const redeemer = contestRedeemer(redeemerKind, {
    signatures: args.signatures,
    accumulatorHash: getAccumulatorHash(snapshot.accumulator),
    appliedAccumulatorHash: getAccumulatorHash(snapshot.appliedAccumulator),
    decommitOutputsHash: decommitOutputsHash(snapshot.utxoToDecommit),
    commitOutputsHash: commitOutputsHash(snapshot.utxoToCommit, snapshot.depositTxId),
  });

  const artifacts = hydraScriptArtifacts();
  const headScript = artifacts.head;
  const refScriptHash = headReferenceScriptHash(args.headReference);
  if (refScriptHash !== headScript.hash.toLowerCase()) {
    throw new ContestTxError(
      `buildContestTx: headReference refScript hash ${refScriptHash} != νHead ${headScript.hash}`,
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
      invalidAfter: args.validityUpperSlot,
      metadata:
        args.includeMetadata === false
          ? undefined
          : new TxMetadata({
              [HYDRA_METADATA_LABEL]: new TxMetadatumText(HYDRA_CONTEST_TX_NAME),
            }),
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
      `event=contest_tx_build head=${txKey(args.headInput)} redeemer=${redeemerKind} ` +
        `snapshot=${snapshotNumber.toString()} version=${openVersion.toString()} ok=false`,
    );
    throw new ContestTxError(
      `buildContestTx: scripts rejected the Contest transaction (results=${resultCount}); invalid=${invalidLogs.join(" ; ")} ${errorResultText}`,
    );
  }

  const outputs = tx.body.outputs;
  const headOutputIndex = 0;
  const headOutput = outputs[headOutputIndex];
  if (headOutput === undefined) {
    throw new ContestTxError("buildContestTx: built tx has no head output at index 0");
  }
  const changeOutput = outputs[outputs.length - 1];
  const changeLovelaces = changeOutput?.value.lovelaces ?? 0n;

  const sortedKeys = inputs
    .map((input) => txKey(input.utxo))
    .sort((a, b) => {
      const aRef = inputs.find((i) => txKey(i.utxo) === a)!.utxo.utxoRef;
      const bRef = inputs.find((i) => txKey(i.utxo) === b)!.utxo.utxoRef;
      const ah = aRef.id.toString().toLowerCase();
      const bh = bRef.id.toString().toLowerCase();
      const cmp = ah < bh ? -1 : ah > bh ? 1 : 0;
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
    `event=contest_tx_build head=${txKey(args.headInput)} redeemer=${redeemerKind} ` +
      `snapshot=${snapshotNumber.toString()} version=${openVersion.toString()} ` +
      `contesters=${contesters.length} outputs=${outputs.length} ` +
      `body_bytes=${bodyBytes.length} tx_bytes=${txBytes.length} fee=${fee.toString()} ` +
      `deadline=${newContestationDeadline.toString()} ex_units_mem=${totalExUnitsMem.toString()} ` +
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
    headAdaOverhead: closed.headAdaOverhead,
    contestationPeriodMs: onChainContestationPeriodMs,
    contestationDeadline: newContestationDeadline,
    snapshotNumber,
    redeemerKind,
    contester,
    contesters,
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
