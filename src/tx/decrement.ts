/**
 * Hydra L1 Decrement transaction builder (slice 17).
 *
 * Ports `hydra-tx/src/Hydra/Tx/Decrement.hs` (`decrementTx` / `DecrementRedeemer` /
 * head-datum update) at pinned commit
 * cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0).
 *
 * Haskell body (partial L1 tx, wallet balances fee/change):
 *   - inputs: `(headInput, headWitness)`;
 *       * headWitness = `spendingWitness (PReferenceScript headScriptRef) headRedeemer`
 *         (the νHead reference script UTxO is also in `txInsReference`);
 *   - outputs: `headOutput' : map Builder.fromHeadOutput decommitOutputs` — the
 *     head output first (datum replaced by next `Head.Open OpenDatum`, version + 1,
 *     accumulatorHash = snapshot.accumulator, value minus the decommitted value),
 *     then every decommit output at its own L1 address/value/datum
 *     (`UTxO.txOutputs utxoToDecommit`, TxIn-sorted);
 *   - required signers: `[verificationKeyHash vk]` (the authorizing participant);
 *   - metadata: label 55555 = `"HydraV2/DecrementTx"`.
 *
 * Redeemer `Head.Decrement DecrementRedeemer` (`Input` constructor index 1,
 * `DecrementRedeemer` single-constructor unstableMakeIsData index 0):
 *   `Constr 1 [Constr 0 [signatures, snapshotNumber, numberOfDecommitOutputs,
 *                        appliedAccumulatorHash, commitOutputsHash]]`
 * where `signatures` is a list of 64-byte `BuiltinByteString`s in parties order
 * (`toPlutusSignatures`) and the hashes are the snapshot's `appliedAccumulator`
 * hash and `commitOutputsHash` (`sha2_256 (hashUTxO utxoToCommit <> depositTxId)`).
 *
 * The on-chain validator recomputes `decommitOutputsHash` from the materialised
 * decommit outputs (positions 1..m after the head output), and the signed snapshot
 * message binds that same hash; changing any output's address, datum, value,
 * reference script, ordering or count changes the signed message.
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
  DataMap,
  dataToCbor,
  type Data,
} from "@harmoniclabs/plutus-data";
import { sha2_256_sync } from "@harmoniclabs/crypto";
import type { ProtocolParameters } from "@harmoniclabs/cardano-ledger-ts";
import { getAccumulatorHash } from "../accumulator/accumulator";
import { hydraScriptArtifacts, type HydraScriptArtifact } from "./scriptCatalogue";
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
import { commitOutputsHash } from "../crypto/snapshotSignature";
import type { HeadParameters } from "../wire/headTypes";
import type { Snapshot } from "../wire/snapshot";

/** `mkHydraHeadV2TxName "DecrementTx"` = "HydraV2/DecrementTx". */
export const HYDRA_DECREMENT_TX_NAME = "HydraV2/DecrementTx";

/** Typed error for invalid Decrement tx inputs / datum construction. */
export class DecrementTxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DecrementTxError";
  }
}

export interface DecrementRedeemerFields {
  /** Hydra snapshot signatures (64 raw bytes each), in parties order. */
  readonly signatures: readonly Uint8Array[];
  /** Snapshot number (`number` field of the snapshot). */
  readonly snapshotNumber: bigint;
  /** `maybe 0 UTxO.size utxoToDecommit` (the decommit output count). */
  readonly numberOfDecommitOutputs: bigint;
  /** `Accumulator.getAccumulatorHash appliedAccumulator` (32 bytes). */
  readonly appliedAccumulatorHash: Uint8Array;
  /** `Snapshot.commitOutputsHash snapshot` (32 bytes). */
  readonly commitOutputsHash: Uint8Array;
}

function requireHash32(value: Uint8Array, what: string): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== 32) {
    throw new DecrementTxError(`${what}: expected 32 bytes, got ${value?.length ?? typeof value}`);
  }
  return new Uint8Array(value);
}

function requireSignatures(signatures: readonly Uint8Array[]): Uint8Array[] {
  return signatures.map((signature, i) => {
    if (!(signature instanceof Uint8Array) || signature.length !== 64) {
      throw new DecrementTxError(
        `signature[${i}]: expected 64 bytes, got ${signature?.length ?? typeof signature}`,
      );
    }
    return new Uint8Array(signature);
  });
}

/**
 * `Head.Decrement DecrementRedeemer` Plutus Data:
 * `Constr 1 [Constr 0 [signature list, snapshotNumber, numberOfDecommitOutputs,
 *                      appliedAccumulatorHash, commitOutputsHash]]`.
 */
export function decrementRedeemer(fields: DecrementRedeemerFields): DataConstr {
  if (typeof fields.snapshotNumber !== "bigint" || fields.snapshotNumber < 0n) {
    throw new DecrementTxError(
      `decrementRedeemer: snapshotNumber must be a non-negative bigint, got ${String(fields.snapshotNumber)}`,
    );
  }
  if (
    typeof fields.numberOfDecommitOutputs !== "bigint" ||
    fields.numberOfDecommitOutputs < 0n
  ) {
    throw new DecrementTxError(
      `decrementRedeemer: numberOfDecommitOutputs must be a non-negative bigint, got ${String(fields.numberOfDecommitOutputs)}`,
    );
  }
  const applied = requireHash32(fields.appliedAccumulatorHash, "appliedAccumulatorHash");
  const commit = requireHash32(fields.commitOutputsHash, "commitOutputsHash");
  const signatures = requireSignatures(fields.signatures);
  return new DataConstr(1n, [
    new DataConstr(0n, [
      new DataList(signatures.map((signature) => new DataB(signature))),
      new DataI(fields.snapshotNumber),
      new DataI(fields.numberOfDecommitOutputs),
      new DataB(applied),
      new DataB(commit),
    ]),
  ]);
}

/** Canonical CBOR bytes of the Decrement redeemer. */
export function decrementRedeemerCbor(fields: DecrementRedeemerFields): Uint8Array {
  return new Uint8Array(dataToCbor(decrementRedeemer(fields)));
}

// ---------------------------------------------------------------------------
// On-chain `serialiseData` for decommit outputs
// ---------------------------------------------------------------------------

const U64 = BigInt(1) << BigInt(64);

function cborHead(out: number[], major: number, n: bigint): void {
  const m = major << 5;
  if (n < BigInt(24)) {
    out.push(m | Number(n));
    return;
  }
  let size = 8;
  let info = 27;
  if (n < BigInt(0x100)) {
    size = 1;
    info = 24;
  } else if (n < BigInt(0x10000)) {
    size = 2;
    info = 25;
  } else if (n < BigInt(0x100000000)) {
    size = 4;
    info = 26;
  }
  out.push(m | info);
  for (let i = size - 1; i >= 0; i--) {
    out.push(Number((n >> BigInt(8 * i)) & BigInt(0xff)));
  }
}

function cborBytes(out: number[], bytes: Uint8Array): void {
  if (bytes.length <= 64) {
    cborHead(out, 2, BigInt(bytes.length));
    for (const b of bytes) out.push(b);
    return;
  }
  out.push(0x5f);
  for (let at = 0; at < bytes.length; at += 64) {
    const end = Math.min(at + 64, bytes.length);
    cborHead(out, 2, BigInt(end - at));
    for (let i = at; i < end; i++) out.push(bytes[i]!);
  }
  out.push(0xff);
}

function bigMagnitude(n: bigint): Uint8Array {
  let hex = n.toString(16);
  if (hex.length % 2 === 1) hex = "0" + hex;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  }
  return bytes;
}

function cborInteger(out: number[], n: bigint): void {
  if (n >= BigInt(0)) {
    if (n < U64) {
      cborHead(out, 0, n);
    } else {
      out.push(0xc2);
      cborBytes(out, bigMagnitude(n));
    }
    return;
  }
  const m = BigInt(-1) - n;
  if (m < U64) {
    cborHead(out, 1, m);
  } else {
    out.push(0xc3);
    cborBytes(out, bigMagnitude(m));
  }
}

function cborIndefList(out: number[], items: readonly Data[]): void {
  if (items.length === 0) {
    out.push(0x80);
    return;
  }
  out.push(0x9f);
  for (const item of items) writeLedgerSerialise(out, item);
  out.push(0xff);
}

function writeLedgerSerialise(out: number[], data: Data): void {
  if (data instanceof DataConstr) {
    const index = BigInt(data.constr);
    if (index < BigInt(7)) {
      cborHead(out, 6, BigInt(121) + index);
    } else if (index < BigInt(128)) {
      cborHead(out, 6, BigInt(1280) + index - BigInt(7));
    } else {
      cborHead(out, 6, BigInt(102));
      out.push(0x82);
      cborHead(out, 0, index);
    }
    cborIndefList(out, data.fields);
    return;
  }
  if (data instanceof DataMap) {
    // Ledger `serialiseData` writes maps with a definite length; `dataToCbor`
    // writes indefinite-length maps. The difference changes hashes.
    cborHead(out, 5, BigInt(data.map.length));
    for (const entry of data.map) {
      writeLedgerSerialise(out, entry.fst);
      writeLedgerSerialise(out, entry.snd);
    }
    return;
  }
  if (data instanceof DataList) {
    cborIndefList(out, data.list);
    return;
  }
  if (data instanceof DataI) {
    cborInteger(out, BigInt(data.int));
    return;
  }
  if (data instanceof DataB) {
    cborBytes(out, data.bytes);
    return;
  }
  throw new DecrementTxError("serialiseDataOnChain: expected a Plutus Data value");
}

/**
 * Exact ledger `serialiseData` (PlutusCore.Data.encodeData) bytes of a `Data`
 * value: definite-length maps, indefinite constructor fields/lists, chunked
 * >64-byte strings. Used by `Hydra.Contract.Util.hashTxOuts`.
 */
export function serialiseDataOnChain(data: Data): Uint8Array {
  const out: number[] = [];
  writeLedgerSerialise(out, data);
  return Uint8Array.from(out);
}

/**
 * `Hydra.Contract.Util.hashTxOuts` over `UTxO.txOutputs utxoToDecommit` (TxIn
 * order): `sha2_256` of the concatenated ledger `serialiseData` bytes of each
 * `toPlutusTxOut` (`toData("v2")`). This is the `decommitOutputsHash` the
 * on-chain validators recompute; slice 06's `hashUTxO` uses `dataToCbor`, which
 * emits indefinite-length maps and therefore differs whenever an output carries
 * a multi-asset `Value` map.
 */
export function onChainDecommitOutputsHash(utxoToDecommit: readonly UTxO[] | null): Uint8Array {
  const sorted = [...(utxoToDecommit ?? [])].sort((a, b) => UTxO.sort(a, b));
  const seen = new Set<string>();
  const chunks: Uint8Array[] = [];
  for (const entry of sorted) {
    const key = entry.utxoRef.toString();
    if (seen.has(key)) {
      throw new DecrementTxError(`onChainDecommitOutputsHash: duplicate TxIn ${key}`);
    }
    seen.add(key);
    if (entry.resolved.address.type === "byron") {
      throw new DecrementTxError(
        "onChainDecommitOutputsHash: Byron output has no Plutus TxOut representation",
      );
    }
    chunks.push(serialiseDataOnChain(entry.resolved.toData("v2")));
  }
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const concat = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    concat.set(c, offset);
    offset += c.length;
  }
  return new Uint8Array(sha2_256_sync(concat));
}

export interface DecrementHeadDatumArgs {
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
 * `Head.Open OpenDatum` after a decrement (`HeadState.hs` field order):
 * `Constr 0 [Constr 0 [headSeed, headId, parties, contestationPeriod,
 *                      depositPeriod, version, accumulatorHash, headAdaOverhead]]`.
 */
export function decrementHeadDatum(args: DecrementHeadDatumArgs): DataConstr {
  const params = args.headParameters;
  const accumulatorHash = requireHash32(args.accumulatorHash, "accumulatorHash");
  if (typeof args.version !== "bigint" || args.version < 0n) {
    throw new DecrementTxError(`decrementHeadDatum: version must be a non-negative bigint`);
  }
  if (typeof args.headAdaOverhead !== "bigint" || args.headAdaOverhead < 0n) {
    throw new DecrementTxError(`decrementHeadDatum: headAdaOverhead must be a non-negative bigint`);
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
export function decrementHeadDatumCbor(args: DecrementHeadDatumArgs): Uint8Array {
  return new Uint8Array(dataToCbor(decrementHeadDatum(args)));
}

/**
 * `prevHeadAdaOverhead` in Haskell (`decrementTx`): read the 8th OpenDatum
 * field (index 7) from the head input's inline datum, defaulting to 0.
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
    throw new DecrementTxError(
      `participantSignerHash: expected 28-byte participant OnChainId, got ${onChainIdBytes.length}`,
    );
  }
  return new Hash28(onChainIdBytes);
}

export interface DecrementTxArgs {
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
  readonly snapshot: Snapshot;
  /** Snapshot signatures in parties order (`MultiSignature`). */
  readonly signatures: readonly Uint8Array[];
  /** Authorizing party's cardano key hash (28 bytes) -> required signer. */
  readonly participantSigner: Uint8Array;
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

export interface DecrementTxBuildResult {
  readonly tx: import("@harmoniclabs/cardano-ledger-ts").Tx;
  readonly bodyBytes: Uint8Array;
  readonly bodySize: number;
  readonly txSize: number;
  readonly txBytes: Uint8Array;
  readonly fee: bigint;
  readonly changeLovelaces: bigint;
  readonly headInputIndex: number;
  readonly headOutputIndex: number;
  readonly headOutput: TxOut;
  readonly headAddress: Address;
  readonly headOutputValue: Value;
  readonly decommitOutputs: readonly TxOut[];
  readonly decommittedValue: Value;
  readonly decommitOutputIndex: number;
  readonly headAdaOverhead: bigint;
  readonly depositPeriodMs: bigint;
  readonly headDatum: DataConstr;
  readonly headDatumCbor: Uint8Array;
  readonly redeemer: DataConstr;
  readonly redeemerCbor: Uint8Array;
  readonly exUnits: readonly TxExUnitsEntry[];
  readonly totalExUnitsMem: bigint;
  readonly totalExUnitsSteps: bigint;
  readonly scriptLogs: readonly string[];
}

function totalValue(txOuts: readonly TxOut[]): Value {
  return txOuts.reduce((acc, out) => Value.add(acc, out.value), Value.zero);
}

function txKey(utxo: UTxO): string {
  return `${utxo.utxoRef.id.toString().toLowerCase()}#${utxo.utxoRef.index}`;
}

/**
 * `Builder.fromHeadOutput`: pay out a validated (Conway) Head output in the current
 * L1 era. For Conway this is the identity (`fromCtxUTxOTxOut`); a reference script
 * carried by the decommit output is preserved (rejecting unsupported languages).
 */
function fromHeadOutput(out: TxOut): TxOut {
  const refScript = out.refScript as { type?: unknown } | undefined;
  if (refScript !== undefined) {
    const scriptType = (out.refScript as { type?: string }).type ?? "";
    if (
      scriptType !== "PlutusScriptV1" &&
      scriptType !== "PlutusScriptV2" &&
      scriptType !== "PlutusScriptV3" &&
      scriptType !== "NativeScript" &&
      scriptType !== "Native"
    ) {
      throw new DecrementTxError(
        `decommit output ${out.address.toString()} carries an unsupported reference script type '${scriptType}'`,
      );
    }
  }
  return out;
}

function requireHeadReferenceScript(headReference: UTxO, expectedHash: string): void {
  const refScript = headReference.resolved.refScript as
    | { readonly hash?: { toString(): string } }
    | undefined;
  const actual = refScript?.hash?.toString().toLowerCase();
  if (actual !== expectedHash.toLowerCase()) {
    throw new DecrementTxError(
      `buildDecrementTx: headReference refScript hash ${actual ?? "none"} != νHead ${expectedHash}`,
    );
  }
}

/**
 * Build the balanced Decrement transaction on a synthetic UTxO set with
 * buildooor. Mirrors Haskell `decrementTx` (head reference-script witness,
 * updated head output datum/value, decommit outputs paid out, required signer,
 * metadata `55555: "HydraV2/DecrementTx"`).
 */
export function buildDecrementTx(args: DecrementTxArgs): DecrementTxBuildResult {
  const params = args.headParameters;
  if (args.signatures.length !== params.parties.length) {
    throw new DecrementTxError(
      `buildDecrementTx: signatures (${args.signatures.length}) must match parties (${params.parties.length})`,
    );
  }
  if (args.headId.length !== 28) {
    throw new DecrementTxError(`buildDecrementTx: headId must be 28 bytes, got ${args.headId.length}`);
  }
  const snapshot = args.snapshot;

  const decommitUtxos = [...(snapshot.utxoToDecommit ?? [])].sort((a, b) => UTxO.sort(a, b));
  if (decommitUtxos.length === 0) {
    throw new DecrementTxError(
      "buildDecrementTx: snapshot has no utxoToDecommit outputs (decrement needs >= 1)",
    );
  }
  const decommitOutputs = decommitUtxos.map((utxo) => fromHeadOutput(utxo.resolved));
  const decommittedValue = totalValue(decommitOutputs);

  const headAddress = args.headInput.resolved.address;
  const headAdaOverhead = readHeadAdaOverhead(args.headInput.resolved.datum);
  const accumulatorHash = getAccumulatorHash(snapshot.accumulator);
  const appliedAccumulatorHash = getAccumulatorHash(snapshot.appliedAccumulator);
  const commitHash = commitOutputsHash(snapshot.utxoToCommit, snapshot.depositTxId);

  const headDatum = decrementHeadDatum({
    seedTxIn: args.seedTxIn,
    policyId: args.headId,
    headParameters: params,
    version: snapshot.version + 1n,
    accumulatorHash,
    headAdaOverhead,
  });
  const headOutputValue = Value.sub(args.headInput.resolved.value, decommittedValue);

  const redeemer = decrementRedeemer({
    signatures: args.signatures,
    snapshotNumber: snapshot.number,
    numberOfDecommitOutputs: BigInt(decommitUtxos.length),
    appliedAccumulatorHash,
    commitOutputsHash: commitHash,
  });

  const artifacts = hydraScriptArtifacts();
  const headScript: HydraScriptArtifact = artifacts.head;
  requireHeadReferenceScript(args.headReference, headScript.hash);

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
        ...decommitOutputs.map((out) => ({
          address: out.address,
          value: out.value,
          datum: out.datum,
          refScript: out.refScript,
        })),
      ],
      requiredSigners: [participantSignerHash(args.participantSigner)],
      metadata:
        args.includeMetadata === false
          ? undefined
          : new TxMetadata({ [HYDRA_METADATA_LABEL]: new TxMetadatumText(HYDRA_DECREMENT_TX_NAME) }),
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
    throw new DecrementTxError(
      `buildDecrementTx: scripts rejected the Decrement transaction (results=${resultCount}); invalid=${invalidLogs.join(" ; ")} ${errorResultText}`,
    );
  }

  const outputs = tx.body.outputs;
  const headOutputIndex = 0;
  const headOutput = outputs[headOutputIndex];
  if (headOutput === undefined) {
    throw new DecrementTxError("buildDecrementTx: built tx has no head output at index 0");
  }
  const changeOutput = outputs[outputs.length - 1];
  const changeLovelaces = changeOutput?.value.lovelaces ?? 0n;

  const sortedRefs = inputs
    .map((input) => input.utxo.utxoRef)
    .sort((a, b) => {
      const cmp = compareHex(a.id.toString(), b.id.toString());
      return cmp !== 0 ? cmp : a.index - b.index;
    });
  const headInputIndex = sortedRefs.findIndex((ref) => txKey({ utxoRef: ref } as UTxO) === txKey(args.headInput));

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
    `event=decrement_tx_build head=${txKey(args.headInput)} outputs=${outputs.length} ` +
      `decommit_outputs=${decommitOutputs.length} body_bytes=${bodyBytes.length} ` +
      `tx_bytes=${txBytes.length} fee=${fee.toString()} ` +
      `decommitted_lovelace=${decommittedValue.lovelaces.toString()} ` +
      `head_overhead=${headAdaOverhead.toString()} deposit_period_ms=${depositPeriodMs.toString()} ` +
      `ex_units_mem=${totalExUnitsMem.toString()} ex_units_steps=${totalExUnitsSteps.toString()} ok=true`,
  );

  return {
    tx,
    bodyBytes,
    bodySize: bodyBytes.length,
    txSize: txBytes.length,
    txBytes,
    fee,
    changeLovelaces,
    headInputIndex,
    headOutputIndex,
    headOutput,
    headAddress,
    headOutputValue,
    decommitOutputs,
    decommittedValue,
    decommitOutputIndex: 1,
    headAdaOverhead,
    depositPeriodMs,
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

function compareHex(a: string, b: string): number {
  const ah = a.toLowerCase();
  const bh = b.toLowerCase();
  return ah < bh ? -1 : ah > bh ? 1 : 0;
}
