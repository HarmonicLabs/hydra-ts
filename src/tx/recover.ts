/**
 * Hydra L1 Recover transaction builder (slice 19).
 *
 * Ports `hydra-tx/src/Hydra/Tx/Recover.hs` (`recoverTx`) and the v_deposit
 * validator's `Recover` branch at pinned commit
 * cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0).
 *
 * Source note: the slice's research URL carried a trailing backtick and fetched
 * 404 (`research/SOURCES.md`); the pinned sources (Recover.hs, Contract/Deposit.hs,
 * validators/deposit.ak, Ledger/Cardano/Builder.hs) were fetched live at the same
 * commit and read directly.
 *
 * Haskell body shape:
 *   - inputs: `[(TxIn depositTxId (TxIx 0), spendingWitness (PScript
 *     depositValidatorScript) (Deposit.recover n))]` where
 *     `n = length depositOutputs` and `depositOutputs = fromHeadOutput <$>
 *     UTxO.txOutputs deposited` (the deposited outputs in TxIn order); funding
 *     wallet key inputs are added by `Wallet.coverFee` and are reproduced here via
 *     buildooor's balancing (fee/change), change last so the first `n` outputs are
 *     exactly the recovered outputs;
 *   - outputs: `depositOutputs` (address, value, datum and ref script of each
 *     deposited output preserved);
 *   - validity: lower bound only (`setTxValidityLowerBound lowerBoundSlot`);
 *   - metadata: `55555: "HydraV2/RecoverTx"`;
 *   - no signers, no mint/burn, no reference inputs.
 *
 * Redeemer `Deposit.Recover n` (`makeIsDataIndexed [('Claim, 0), ('Recover, 1)]`):
 * `Constr 1 [DataI n]` (the `depositRedeemerRecoverData` helper of slice 16).
 *
 * On-chain rules (validators/deposit.ak):
 *   - `after_deadline`: tx lower validity POSIX ms > datum `deadline` (the datum
 *     deadline is `posixFromUTCTime` in milliseconds, so the chosen lower slot must
 *     map past it under GenesisInfos); otherwise `DepositPeriodNotReached` (D04);
 *   - `only_own_deposit_spent`: exactly one input on the deposit validator's payment
 *     credential (other funding key inputs are fine); else `MultipleDepositsRecovered`
 *     (D10);
 *   - `recover_outputs n`: `sha2_256` of the first `n` tx outputs' ledger
 *     `serialise_data` bytes equals `hashPreSerializedCommits` of the datum commits
 *     (sorted by TxIn, concatenated `preSerializedOutput`, sha2_256); else
 *     `IncorrectDepositHash` (D05).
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
import type { ProtocolParameters } from "@harmoniclabs/cardano-ledger-ts";
import {
  DataConstr,
  DataI,
  dataToCbor,
  type Data,
} from "@harmoniclabs/plutus-data";
import type { TxExUnitsEntry } from "./close";
import { depositRedeemerCbor, depositRedeemerRecoverData } from "./commitDatum";
import { HYDRA_METADATA_LABEL } from "./init";
import { toTxBuilderProtocolParams } from "./params";
import { hydraScriptArtifacts } from "./scriptCatalogue";
import type { HydraScriptArtifact } from "./scriptCatalogue";

/** `mkHydraHeadV2TxName "RecoverTx"` = "HydraV2/RecoverTx". */
export const HYDRA_RECOVER_TX_NAME = "HydraV2/RecoverTx";

/** Typed error for invalid Recover tx inputs. */
export class RecoverTxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RecoverTxError";
  }
}

function txKey(utxo: UTxO): string {
  return `${utxo.utxoRef.id.toString().toLowerCase()}#${utxo.utxoRef.index}`;
}

function sortUtxos(entries: readonly UTxO[]): UTxO[] {
  return [...entries].sort((a, b) => UTxO.sort(a, b));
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

/** Buildooor output preserving the deposited output's address, value, datum and ref script. */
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
 * `Deposit.Recover n` redeemer CBOR (`Constr 1 [DataI n]`).
 * `n = length depositOutputs = UTxO.size deposited` (the number of recovered outputs).
 */
export function recoverRedeemerCbor(count: bigint): Uint8Array {
  if (typeof count !== "bigint" || count < 0n) {
    throw new RecoverTxError("recoverRedeemerCbor: count must be a non-negative bigint");
  }
  return depositRedeemerCbor({ kind: "recover", count });
}

/** Decode a `Deposit.Recover n` redeemer; null for `Claim` or malformed shapes. */
export function decodeRecoverRedeemer(data: Data): { readonly kind: "recover"; readonly count: bigint } | null {
  if (!(data instanceof DataConstr) || data.constr !== 1n || data.fields.length !== 1) return null;
  const field = data.fields[0];
  if (!(field instanceof DataI) || field.int < 0n) return null;
  return { kind: "recover", count: field.int };
}

export interface RecoverTxArgs {
  readonly network: "mainnet" | "testnet";
  /** Unadjusted L1 protocol parameters. */
  readonly protocolParams: ProtocolParameters;
  readonly genesisInfos?: GenesisInfos;
  /**
   * Deposit output to spend: must be the v_deposit output at `TxIn depositTxId 0`
   * (the protocol identifies a deposit by its transaction id alone). Carries the
   * inline `DepositDatum { headId, deadline, commits }`.
   */
  readonly depositInput: UTxO;
  /** Deposited UTxO set to recover (`UTxO.txOutputs deposited` in TxIn order). */
  readonly deposited: readonly UTxO[];
  /** Lower bound slot number (must map past the deposit deadline via POSIX). */
  readonly lowerBoundSlot: bigint;
  /** Wallet funding UTxOs (extra key inputs to pay fee / change). */
  readonly utxos?: readonly UTxO[];
  readonly changeAddress: Address | string;
  readonly fee?: bigint;
  readonly includeMetadata?: boolean;
}

export interface RecoverTxBuildResult {
  readonly tx: import("@harmoniclabs/cardano-ledger-ts").Tx;
  readonly bodyBytes: Uint8Array;
  readonly bodySize: number;
  readonly txBytes: Uint8Array;
  readonly txSize: number;
  readonly fee: bigint;
  readonly changeLovelaces: bigint;
  readonly depositInputIndex: number;
  /** `Deposit.Recover n` argument = number of recovered outputs. */
  readonly recoveredCount: bigint;
  readonly recoveredOutputCount: number;
  /** Recovered outputs in body order (change output excluded). */
  readonly recoveredOutputs: readonly TxOut[];
  readonly recoveredValue: Value;
  readonly depositOutputIndex: number;
  readonly redeemer: DataConstr;
  readonly redeemerCbor: Uint8Array;
  readonly exUnits: readonly TxExUnitsEntry[];
  readonly totalExUnitsMem: bigint;
  readonly totalExUnitsSteps: bigint;
  readonly scriptLogs: readonly string[];
}

/**
 * Build the balanced Recover transaction on a synthetic UTxO set with buildooor.
 * Mirrors Haskell `recoverTx`: spends `depositInput` (at index 0 of its tx id),
 * emits the deposited outputs in TxIn order, sets the lower validity bound,
 * attaches metadata `55555: "HydraV2/RecoverTx"`, and evaluates the vendored
 * v_deposit script with the `Recover n` redeemer.
 */
export function buildRecoverTx(args: RecoverTxArgs): RecoverTxBuildResult {
  if (args.depositInput.utxoRef.index !== 0) {
    throw new RecoverTxError(
      `buildRecoverTx: deposit input must be the deposit transaction's output 0, got index ${args.depositInput.utxoRef.index}`,
    );
  }
  if (typeof args.lowerBoundSlot !== "bigint" || args.lowerBoundSlot < 0n) {
    throw new RecoverTxError("buildRecoverTx: lowerBoundSlot must be a non-negative bigint");
  }

  const deposited = sortUtxos(args.deposited);
  const count = deposited.length;
  if (count === 0) {
    throw new RecoverTxError("buildRecoverTx: deposited UTxO to recover is empty");
  }

  const redeemer = depositRedeemerRecoverData(BigInt(count));
  const artifact: HydraScriptArtifact = hydraScriptArtifacts().deposit;

  const changeAddress =
    typeof args.changeAddress === "string"
      ? Address.fromString(args.changeAddress)
      : args.changeAddress;

  const extraInputs = (args.utxos ?? []).map((utxoEntry) => ({ utxo: utxoEntry }));
  const inputs = [
    {
      utxo: args.depositInput,
      inputScript: {
        script: artifact.script,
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
      outputs: deposited.map((utxo) => toBuildOutput(utxo.resolved)),
      invalidBefore: args.lowerBoundSlot,
      metadata:
        args.includeMetadata === false
          ? undefined
          : new TxMetadata({ [HYDRA_METADATA_LABEL]: new TxMetadatumText(HYDRA_RECOVER_TX_NAME) }),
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
      `event=recover_tx_build deposit=${txKey(args.depositInput)} recovered=${count} ` +
        `validity_lower=${args.lowerBoundSlot.toString()} ok=false`,
    );
    throw new RecoverTxError(
      `buildRecoverTx: v_deposit rejected the Recover transaction (results=${resultCount}); ` +
        `invalid=${invalidLogs.join(" ; ")} ${errorResultText}`,
    );
  }

  const outputs = tx.body.outputs;
  if (outputs.length < count) {
    throw new RecoverTxError(
      `buildRecoverTx: built tx has ${outputs.length} outputs, expected at least ${count}`,
    );
  }
  const recoveredOutputs = outputs.slice(0, count);
  const changeOutput = outputs[outputs.length - 1];
  const changeLovelaces = changeOutput?.value.lovelaces ?? 0n;
  const recoveredValue = recoveredOutputs.reduce(
    (acc, out) => Value.add(acc, out.value),
    Value.zero,
  );

  const sortedKeys = sortedInputKeys(inputs);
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

  console.log(
    `event=recover_tx_build deposit=${txKey(args.depositInput)} recovered=${count} ` +
      `validity_lower=${args.lowerBoundSlot.toString()} outputs=${outputs.length} ` +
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
    depositInputIndex,
    recoveredCount: BigInt(count),
    recoveredOutputCount: count,
    recoveredOutputs,
    recoveredValue,
    depositOutputIndex: 0,
    redeemer,
    redeemerCbor: new Uint8Array(dataToCbor(redeemer)),
    exUnits,
    totalExUnitsMem,
    totalExUnitsSteps,
    scriptLogs,
  };
}

