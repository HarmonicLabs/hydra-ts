/**
 * Hydra L1 Increment transaction builder (slice 17).
 *
 * Ports `hydra-tx/src/Hydra/Tx/Increment.hs` (`incrementTx` / `IncrementRedeemer` /
 * head-datum update) at pinned commit
 * cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0).
 *
 * Haskell body (partial L1 tx, wallet balances fee/change):
 *   - inputs: `(headInput, headWitness)` + `(depositIn, depositWitness)`;
 *       * headWitness = `spendingWitness (PReferenceScript headScriptRef) headRedeemer`
 *         (the νHead reference script UTxO is also in `txInsReference`);
 *       * depositWitness = `spendingWitness (PScript depositValidatorScript)
 *         (Deposit.Claim)` (inline deposit script witness, `Constr 0 []`);
 *   - output: `headOutput'` = headInput output with datum replaced by the next
 *     `Head.Open OpenDatum` (version + 1, accumulatorHash = snapshot.accumulator)
 *     and value plus the deposited (utxoToCommit) value;
 *   - required signers: `[verificationKeyHash vk]` (the authorizing participant);
 *   - validity: upper bound = `upperValiditySlot`;
 *   - metadata: label 55555 = `"HydraV2/IncrementTx"`.
 *
 * Redeemer `Head.Increment IncrementRedeemer` (`Input` constructor index 0,
 * `IncrementRedeemer` single-constructor unstableMakeIsData index 0):
 *   `Constr 0 [Constr 0 [signatures, snapshotNumber, increment TxOutRef,
 *                        appliedAccumulatorHash, decommitOutputsHash]]`
 * where `signatures` is a list of 64-byte `BuiltinByteString`s in parties order
 * (`toPlutusSignatures`), `increment` is `Constr 0 [DataB txId, DataI ix]`, and
 * the two hashes are the snapshot's `appliedAccumulator` hash and
 * `decommitOutputsHash` (`hashUTxO utxoToDecommit`).
 *
 * buildooor's `TxBuilder.buildSync` balances the same partial body on a synthetic
 * UTxO set: it evaluates both scripts (νHead + deposit), computes L1 fee from the
 * unadjusted protocol parameters (Hydra's zeroed L2 params are for `applyTx`
 * only), and appends a change output at the requested wallet address.
 */
import { TxBuilder } from "@harmoniclabs/buildooor";
import {
  Address,
  Hash28,
  Hash32,
  TxMetadata,
  TxMetadatumText,
  TxOut,
  TxOutRef,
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
import { getAccumulatorHash } from "../accumulator/accumulator";
import type { HydraScriptArtifact } from "./scriptCatalogue";
import { hydraScriptArtifacts } from "./scriptCatalogue";
import {
  HYDRA_METADATA_LABEL,
  byteStringData,
  currencySymbolData,
  partiesToDataList,
  txOutRefToData,
} from "./init";
import {
  contestationPeriodToChainMs,
  contestationPeriodToData,
  depositPeriodToChainMs,
  depositPeriodToData,
  toTxBuilderProtocolParams,
} from "./params";
import {
  decodeDepositDatum,
  depositDatum,
  depositRedeemerClaimData,
  parseCommittedUTxO,
} from "./commitDatum";
import { decommitOutputsHash } from "../crypto/snapshotSignature";
import type { HeadParameters } from "../wire/headTypes";
import type { Snapshot } from "../wire/snapshot";

/** `mkHydraHeadV2TxName "IncrementTx"` = "HydraV2/IncrementTx". */
export const HYDRA_INCREMENT_TX_NAME = "HydraV2/IncrementTx";

/** Typed error for invalid Increment tx inputs / datum construction. */
export class IncrementTxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IncrementTxError";
  }
}

export interface IncrementRedeemerFields {
  /** Hydra snapshot signatures (64 raw bytes each), in parties order. */
  readonly signatures: readonly Uint8Array[];
  /** Snapshot number (`number` field of the snapshot). */
  readonly snapshotNumber: bigint;
  /** Claimed deposit `TxOutRef` (`toPlutusTxOutRef depositIn`). */
  readonly increment: TxOutRef;
  /** `Accumulator.getAccumulatorHash appliedAccumulator` (32 bytes). */
  readonly appliedAccumulatorHash: Uint8Array;
  /** `decommitOutputsHash snapshot` (32 bytes). */
  readonly decommitOutputsHash: Uint8Array;
}

function requireHash32(value: Uint8Array, what: string): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== 32) {
    throw new IncrementTxError(`${what}: expected 32 bytes, got ${value?.length ?? typeof value}`);
  }
  return new Uint8Array(value);
}

function requireSignatures(signatures: readonly Uint8Array[]): Uint8Array[] {
  return signatures.map((signature, i) => {
    if (!(signature instanceof Uint8Array) || signature.length !== 64) {
      throw new IncrementTxError(
        `signature[${i}]: expected 64 bytes, got ${signature?.length ?? typeof signature}`,
      );
    }
    return new Uint8Array(signature);
  });
}

/**
 * `Head.Increment IncrementRedeemer` Plutus Data:
 * `Constr 0 [Constr 0 [signature list, snapshotNumber, increment TxOutRef,
 *                      appliedAccumulatorHash, decommitOutputsHash]]`.
 */
export function incrementRedeemer(fields: IncrementRedeemerFields): DataConstr {
  if (typeof fields.snapshotNumber !== "bigint" || fields.snapshotNumber < 0n) {
    throw new IncrementTxError(
      `incrementRedeemer: snapshotNumber must be a non-negative bigint, got ${String(fields.snapshotNumber)}`,
    );
  }
  const applied = requireHash32(fields.appliedAccumulatorHash, "appliedAccumulatorHash");
  const decommit = requireHash32(fields.decommitOutputsHash, "decommitOutputsHash");
  const signatures = requireSignatures(fields.signatures);
  return new DataConstr(0n, [
    new DataConstr(0n, [
      new DataList(signatures.map((signature) => new DataB(signature))),
      new DataI(fields.snapshotNumber),
      txOutRefToData(fields.increment),
      new DataB(applied),
      new DataB(decommit),
    ]),
  ]);
}

/** Canonical CBOR bytes of the Increment redeemer. */
export function incrementRedeemerCbor(fields: IncrementRedeemerFields): Uint8Array {
  return new Uint8Array(dataToCbor(incrementRedeemer(fields)));
}

export interface IncrementHeadDatumArgs {
  readonly seedTxIn: TxOutRef;
  readonly policyId: Uint8Array;
  readonly headParameters: HeadParameters;
  /** New state version (`prevVersion + 1`). */
  readonly version: bigint;
  /** `Accumulator.getAccumulatorHash snapshot.accumulator` (32 bytes). */
  readonly accumulatorHash: Uint8Array;
  /** `prevHeadAdaOverhead` carried unchanged from the input datum. */
  readonly headAdaOverhead: bigint;
}

/**
 * `Head.Open OpenDatum` after an increment (`HeadState.hs` field order):
 * `Constr 0 [Constr 0 [headSeed, headId, parties, contestationPeriod,
 *                      depositPeriod, version, accumulatorHash, headAdaOverhead]]`.
 */
export function incrementHeadDatum(args: IncrementHeadDatumArgs): DataConstr {
  const params = args.headParameters;
  const accumulatorHash = requireHash32(args.accumulatorHash, "accumulatorHash");
  if (typeof args.version !== "bigint" || args.version < 0n) {
    throw new IncrementTxError(`incrementHeadDatum: version must be a non-negative bigint`);
  }
  if (typeof args.headAdaOverhead !== "bigint" || args.headAdaOverhead < 0n) {
    throw new IncrementTxError(`incrementHeadDatum: headAdaOverhead must be a non-negative bigint`);
  }
  const openDatum = new DataConstr(0n, [
    txOutRefToData(args.seedTxIn),
    currencySymbolData(args.policyId),
    partiesToDataList(params.parties),
    contestationPeriodToData(contestationPeriodToChainMs(params.contestationPeriod)),
    depositPeriodToData(depositPeriodToChainMs(params.depositPeriod)),
    new DataI(args.version),
    byteStringData(accumulatorHash),
    new DataI(args.headAdaOverhead),
  ]);
  return new DataConstr(0n, [openDatum]);
}

/** Canonical CBOR bytes of the updated Open datum. */
export function incrementHeadDatumCbor(args: IncrementHeadDatumArgs): Uint8Array {
  return new Uint8Array(dataToCbor(incrementHeadDatum(args)));
}

/**
 * `prevHeadAdaOverhead` in Haskell (`incrementTx` / `decrementTx`):
 * `case fromScriptData =<< txOutScriptData headOutput of Just (Head.Open
 * OpenDatum{headAdaOverhead}) -> headAdaOverhead; _ -> 0`. Reads the 8th
 * OpenDatum field (index 7) from the head input's inline datum.
 */
export function readHeadAdaOverhead(datum: Data | Hash32 | undefined): bigint {
  if (datum instanceof Hash32) return 0n;
  if (datum instanceof DataConstr && datum.constr === 0n) {
    const open = datum.fields[0];
    if (open instanceof DataConstr && open.constr === 0n) {
      const overhead = open.fields[7];
      if (overhead instanceof DataI) return overhead.int;
    }
  }
  return 0n;
}

/** `Hydra.Tx.Party.verificationKeyToOnChainId` signer hash as a cardano `Hash28`. */
export function participantSignerHash(onChainIdBytes: Uint8Array): Hash28 {
  if (onChainIdBytes.length !== 28) {
    throw new IncrementTxError(
      `participantSignerHash: expected 28-byte participant OnChainId, got ${onChainIdBytes.length}`,
    );
  }
  return new Hash28(onChainIdBytes);
}

export interface IncrementTxArgs {
  readonly network: "mainnet" | "testnet";
  /** Unadjusted L1 protocol parameters (slice 10 `mapProtocolParametersJson`). */
  readonly protocolParams: ProtocolParameters;
  /** Hydra `ScriptRegistry.headReference`: the νHead reference-script output. */
  readonly headReference: UTxO;
  readonly seedTxIn: TxOutRef;
  /** Head currency symbol / policy id (28 bytes). */
  readonly headId: Uint8Array;
  readonly headParameters: HeadParameters;
  /** Head state-machine output being spent (carries the νHead inline datum). */
  readonly headInput: UTxO;
  /** Deposit output being claimed (v_deposit address, inline DepositDatum). */
  readonly depositInput: UTxO;
  readonly snapshot: Snapshot;
  /** Snapshot signatures in parties order (`MultiSignature`). */
  readonly signatures: readonly Uint8Array[];
  /** Authorizing party's cardano key hash (28 bytes) -> required signer. */
  readonly participantSigner: Uint8Array;
  readonly upperValiditySlot: bigint;
  /** Wallet funding UTxOs (extra key inputs to pay fee / change). */
  readonly utxos: readonly UTxO[];
  readonly changeAddress: Address | string;
  readonly fee?: bigint;
  readonly includeMetadata?: boolean;
}

export interface TxExUnitsEntry {
  readonly tag: number;
  readonly index: number;
  readonly mem: bigint;
  readonly steps: bigint;
}

export interface IncrementTxBuildResult {
  readonly tx: import("@harmoniclabs/cardano-ledger-ts").Tx;
  readonly bodyBytes: Uint8Array;
  readonly bodySize: number;
  readonly txBytes: Uint8Array;
  readonly txSize: number;
  readonly fee: bigint;
  readonly changeLovelaces: bigint;
  readonly headInputIndex: number;
  readonly depositInputIndex: number;
  readonly headOutputIndex: number;
  readonly headOutput: TxOut;
  readonly headAddress: Address;
  readonly headOutputValue: Value;
  readonly depositedValue: Value;
  readonly headAdaOverhead: bigint;
  readonly depositPeriodMs: bigint;
  readonly depositDeadline: bigint;
  readonly headDatum: DataConstr;
  readonly headDatumCbor: Uint8Array;
  readonly redeemer: DataConstr;
  readonly redeemerCbor: Uint8Array;
  readonly exUnits: readonly TxExUnitsEntry[];
  readonly totalExUnitsMem: bigint;
  readonly totalExUnitsSteps: bigint;
  readonly scriptLogs: readonly string[];
}

function totalValue(utxos: readonly UTxO[]): Value {
  return utxos.reduce((acc, u) => Value.add(acc, u.resolved.value), Value.zero);
}

function txKey(utxo: UTxO): string {
  return `${utxo.utxoRef.id.toString().toLowerCase()}#${utxo.utxoRef.index}`;
}

function inlineDataOnly(datum: Data | Hash32 | undefined): Data | undefined {
  return datum === undefined || datum instanceof Hash32 ? undefined : datum;
}

function decodeInlineDepositDatum(datum: Data | Hash32 | undefined, label: string): { deadline: bigint } {
  const inline = inlineDataOnly(datum);
  if (inline === undefined) {
    throw new IncrementTxError(`${label}: deposit output has no inline datum`);
  }
  const decoded = decodeDepositDatum(inline);
  if (decoded === null) {
    throw new IncrementTxError(`${label}: deposit output datum is not a DepositDatum`);
  }
  return { deadline: decoded.deadline };
}

function requireHeadReferenceScript(headReference: UTxO, expectedHash: string): void {
  const refScript = headReference.resolved.refScript as
    | { readonly hash?: { toString(): string } }
    | undefined;
  const actual = refScript?.hash?.toString().toLowerCase();
  if (actual !== expectedHash.toLowerCase()) {
    throw new IncrementTxError(
      `buildIncrementTx: headReference refScript hash ${actual ?? "none"} != νHead ${expectedHash}`,
    );
  }
}

/**
 * Build the balanced Increment transaction on a synthetic UTxO set with
 * buildooor. Mirrors Haskell `incrementTx` (head reference-script witness,
 * deposit Claim witness, updated head output datum+value, required signer,
 * upper validity bound, metadata `55555: "HydraV2/IncrementTx"`).
 */
export function buildIncrementTx(args: IncrementTxArgs): IncrementTxBuildResult {
  const params = args.headParameters;
  if (args.signatures.length !== params.parties.length) {
    throw new IncrementTxError(
      `buildIncrementTx: signatures (${args.signatures.length}) must match parties (${params.parties.length})`,
    );
  }
  if (args.headId.length !== 28) {
    throw new IncrementTxError(`buildIncrementTx: headId must be 28 bytes, got ${args.headId.length}`);
  }
  const snapshot = args.snapshot;

  const headAddress = args.headInput.resolved.address;
  const headAdaOverhead = readHeadAdaOverhead(args.headInput.resolved.datum);

  const committed = snapshot.utxoToCommit ?? [];
  const depositedValue = totalValue(committed);

  const accumulatorHash = getAccumulatorHash(snapshot.accumulator);
  const appliedAccumulatorHash = getAccumulatorHash(snapshot.appliedAccumulator);
  const decommitHash = decommitOutputsHash(snapshot.utxoToDecommit);

  const headDatum = incrementHeadDatum({
    seedTxIn: args.seedTxIn,
    policyId: args.headId,
    headParameters: params,
    version: snapshot.version + 1n,
    accumulatorHash,
    headAdaOverhead,
  });
  const headOutputValue = Value.add(args.headInput.resolved.value, depositedValue);

  const redeemer = incrementRedeemer({
    signatures: args.signatures,
    snapshotNumber: snapshot.number,
    increment: args.depositInput.utxoRef,
    appliedAccumulatorHash,
    decommitOutputsHash: decommitHash,
  });

  // Deposit datum (already inline on the deposit UTxO) is recomputed for the
  // head validator's commitOutputsHash binding: verify the fixture's commits
  // match `snapshot.utxoToCommit` (the signed message binds them).
  const depositDatumRef = args.depositInput.resolved.datum;
  const depositDeadline = decodeInlineDepositDatum(depositDatumRef, "buildIncrementTx").deadline;
  const inlineDepositDatum = inlineDataOnly(depositDatumRef);
  if (committed.length > 0 && inlineDepositDatum !== undefined) {
    const expectedCommits = parseCommittedUTxO(committed);
    const actualDatum = depositDatum({
      headId: args.headId,
      deadline: depositDeadline,
      commits: expectedCommits,
    });
    const actualCbor = new Uint8Array(dataToCbor(actualDatum));
    const inputCbor = new Uint8Array(dataToCbor(inlineDepositDatum));
    if (!bytesEqual(actualCbor, inputCbor)) {
      throw new IncrementTxError(
        "buildIncrementTx: deposit datum commits do not match snapshot.utxoToCommit (commitOutputsHash binding)",
      );
    }
  }

  const artifacts = hydraScriptArtifacts();
  const headScript: HydraScriptArtifact = artifacts.head;
  requireHeadReferenceScript(args.headReference, headScript.hash);
  const depositScript: HydraScriptArtifact = artifacts.deposit;

  const changeAddress =
    typeof args.changeAddress === "string" ? Address.fromString(args.changeAddress) : args.changeAddress;

  const builder = new TxBuilder(toTxBuilderProtocolParams(args.protocolParams));

  const scriptLogs: string[] = [];
  const invalidLogs: string[] = [];
  let scriptFailed = false;
  let failureText = "";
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
    {
      utxo: args.depositInput,
      inputScript: {
        script: depositScript.script,
        datum: "inline" as const,
        redeemer: depositRedeemerClaimData(),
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
          value: headOutputValue,
          datum: headDatum,
        },
      ],
      requiredSigners: [participantSignerHash(args.participantSigner)],
      invalidAfter: args.upperValiditySlot,
      metadata:
        args.includeMetadata === false
          ? undefined
          : new TxMetadata({ [HYDRA_METADATA_LABEL]: new TxMetadatumText(HYDRA_INCREMENT_TX_NAME) }),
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
          failureText = logs.join(" | ") + ` failure=${String(failure)}`;
        }
      },
      onScriptInvalid: (rdmr, logs) => {
        scriptFailed = true;
        invalidLogs.push(`${rdmr.tag}/${rdmr.index}:[${logs.join(" | ")}]`);
      },
    },
  );
  if (scriptFailed) {
    throw new IncrementTxError(
      `buildIncrementTx: scripts rejected the Increment transaction (results=${resultCount}); invalid=${invalidLogs.join(" ; ")} ${errorResultText}`,
    );
  }

  const outputs = tx.body.outputs;
  const headOutputIndex = 0;
  const headOutput = outputs[headOutputIndex];
  if (headOutput === undefined) {
    throw new IncrementTxError("buildIncrementTx: built tx has no head output at index 0");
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
  const depositInputIndex = sortedKeys.indexOf(txKey(args.depositInput));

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
  const depositPeriodMs = depositPeriodToChainMs(params.depositPeriod);

  console.log(
    `event=increment_tx_build head=${txKey(args.headInput)} deposit=${txKey(args.depositInput)} ` +
      `outputs=${outputs.length} body_bytes=${bodyBytes.length} tx_bytes=${txBytes.length} ` +
      `fee=${fee.toString()} deposited_lovelace=${depositedValue.lovelaces.toString()} ` +
      `head_overhead=${headAdaOverhead.toString()} deposit_deadline=${depositDeadline.toString()} ` +
      `deposit_period_ms=${depositPeriodMs.toString()} ex_units_mem=${totalExUnitsMem.toString()} ` +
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
    depositInputIndex,
    headOutputIndex,
    headOutput,
    headAddress,
    headOutputValue,
    depositedValue,
    headAdaOverhead,
    depositPeriodMs,
    depositDeadline,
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

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function compareHex(a: string, b: string): number {
  const ah = a.toLowerCase();
  const bh = b.toLowerCase();
  return ah < bh ? -1 : ah > bh ? 1 : 0;
}
