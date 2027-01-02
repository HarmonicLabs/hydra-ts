/**
 * Hydra L1 Init transaction builder (slice 15).
 *
 * Ports `hydra-tx/src/Hydra/Tx/Init.hs` (initTx / initTxBody / mkHeadOutput /
 * worstCaseClosedDatum / openHeadDatum) at pinned commit
 * cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0).
 *
 * The Init tx body (Haskell `initTxBody`, partial L1 tx):
 *   - key input: the seed `TxIn` (the unique parameter of the μHead policy);
 *   - output: one head output at the `vHead` script address carrying
 *       value = state token `HydraHeadV2` (1) + one participant token per
 *       participant (asset name = OnChainId raw bytes, 1 each) + ADA equal to the
 *       worst-case `Closed` datum min-UTxO (`headAdaOverhead`);
 *       datum = inline `Head.Open OpenDatum { headSeed, headId = policy id,
 *       parties = partyToChain <$> parties, contestationPeriod (ms),
 *       depositPeriod (ms), version = 0, accumulatorHash (empty accumulator hash),
 *       headAdaOverhead = worstCaseMinLovelace }`;
 *   - mint: `HeadTokens.mkHeadTokenScript seed` (the vendored μHead policy applied
 *     to the seed `TxOutRef`) minting the ST + participant tokens, with the Plutus
 *     redeemer `MintAction.Mint` = `Constr 0 []` (`d87980`);
 *   - metadata: label 55555 = `HydraV2/InitTx` (`mkHydraHeadV2TxName "InitTx"`).
 *
 * Haskell leaves wallet balancing to `Wallet.coverFee`; here buildooor's
 * `TxBuilder.buildSync` balances the same partial body against the synthetic
 * UTxO set (fee from the mapped L1 protocol parameters, change at the requested
 * change address, inline script witness for μHead, script exUnits evaluated).
 * The pinned Init.hs has no reference inputs; script registry hashes are checked
 * by the test against slice 14's catalogue.
 */
import { blake2b_256 } from "@harmoniclabs/crypto";
import { TxBuilder } from "@harmoniclabs/buildooor";
import {
  Address,
  Credential,
  Hash28,
  Tx,
  TxMetadata,
  TxMetadatumText,
  TxOut,
  TxRedeemerTag,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import { DataB, DataConstr, DataI, DataList, dataToCbor } from "@harmoniclabs/plutus-data";
import { buildFromUTxO, computeG1CommitmentBytes } from "../accumulator/accumulator";
import { Party, bytesToHex } from "../crypto/hydraKeys";
import type { HeadParameters } from "../wire/headTypes";
import { mkHeadTokenScript, type AppliedHeadPolicy } from "./headId";
import {
  OnChainId,
  depositPeriodToData,
  depositPeriodToChainMs,
  contestationPeriodToData,
  contestationPeriodToChainMs,
  partyToChainData,
  toTxBuilderProtocolParams,
} from "./params";
import { hydraScripts } from "./scriptCatalogue";

/** Metadata label for Hydra protocol transactions (`Hydra.Tx.Utils.hydraMetadataLabel`). */
export const HYDRA_METADATA_LABEL = 55555;
/** `Hydra.Contract.Util.hydraHeadV2` = "HydraHeadV2" state-token asset name. */
export const HYDRA_HEAD_V2_ASSET_NAME = "HydraHeadV2";
/** `mkHydraHeadV2TxName "InitTx"` = "HydraV2/InitTx". */
export const HYDRA_INIT_TX_NAME = "HydraV2/InitTx";
/** `maxBound @Word64` used by the worst-case Closed datum. */
export const MAX_WORD64 = 18446744073709551615n;

const HYDRA_HEAD_V2_ASSET_NAME_BYTES = new Uint8Array(Buffer.from(HYDRA_HEAD_V2_ASSET_NAME, "utf8"));
const ZERO_PUBKEY_HASH_BYTES = 28;

/** Typed error for invalid Init tx inputs / datum construction. */
export class InitTxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InitTxError";
  }
}

/** Empty accumulator commitment (G1 generator, 48 compressed bytes) and its hash. */
let emptyCommitmentCache: Uint8Array | undefined;
let emptyAccumulatorHashCache: Uint8Array | undefined;

/** `Accumulator.getAccumulatorCommitment (buildFromUTxO mempty)`: 48-byte G1 generator. */
export function emptyAccumulatorCommitment(): Uint8Array {
  if (emptyCommitmentCache === undefined) {
    emptyCommitmentCache = new Uint8Array(computeG1CommitmentBytes(buildFromUTxO([])));
  }
  return new Uint8Array(emptyCommitmentCache);
}

/** `Accumulator.getAccumulatorHash (buildFromUTxO mempty)`: blake2b_256 of the commitment. */
export function emptyAccumulatorHash(): Uint8Array {
  if (emptyAccumulatorHashCache === undefined) {
    const commitment = emptyCommitmentCache ?? new Uint8Array(computeG1CommitmentBytes(buildFromUTxO([])));
    emptyCommitmentCache = new Uint8Array(commitment);
    emptyAccumulatorHashCache = new Uint8Array(blake2b_256(commitment));
  }
  return new Uint8Array(emptyAccumulatorHashCache);
}

/** `MintAction.Mint` redeemer (`makeIsDataIndexed [('Mint, 0)]` -> `Constr 0 []`). */
export function mintActionMintRedeemer(): DataConstr {
  return new DataConstr(0n, []);
}

/** CBOR bytes of the Mint redeemer (`d87980`). */
export function mintActionMintRedeemerCbor(): Uint8Array {
  return new Uint8Array(dataToCbor(mintActionMintRedeemer()));
}

/** `mkHydraHeadV2TxName "InitTx"` as cardano-ledger TxMetadata (`{55555: "HydraV2/InitTx"}`). */
export function hydraInitMetadata(): TxMetadata {
  return new TxMetadata({
    [HYDRA_METADATA_LABEL]: new TxMetadatumText(HYDRA_INIT_TX_NAME),
  });
}

/** `TxOutRef` Plutus V3 `ToData`: `Constr 0 [B txId, I ix]`. */
export function txOutRefToData(txIn: { id: { toBuffer(): Uint8Array }; index: number }): DataConstr {
  return new DataConstr(0n, [
    new DataB(new Uint8Array(txIn.id.toBuffer())),
    new DataI(BigInt(txIn.index)),
  ]);
}

/** Plutus `CurrencySymbol` datum field (`DataB` of the 28-byte policy id). */
export function currencySymbolData(policyId: Uint8Array): DataB {
  if (policyId.length !== 28) {
    throw new InitTxError(`currencySymbolData: expected 28-byte policy id, got ${policyId.length}`);
  }
  return new DataB(new Uint8Array(policyId));
}

/** Plutus `BuiltinByteString` datum field (e.g. `Hash`, `PubKeyHash`, `BuiltinBLS12_381_G1_Element`). */
export function byteStringData(bytes: Uint8Array): DataB {
  return new DataB(new Uint8Array(bytes));
}

/** `map partyToChain parties` -> list of 32-byte `DataB` fields. */
export function partiesToDataList(parties: readonly Party[]): DataList {
  return new DataList(parties.map((party) => partyToChainData(party)));
}

export interface InitialDatumBuildArgs {
  readonly seedTxIn: { id: { toBuffer(): Uint8Array }; index: number };
  readonly policyId: Uint8Array;
  readonly headParameters: HeadParameters;
  readonly headAdaOverhead: bigint;
  /** Defaults to `emptyAccumulatorHash()`. */
  readonly accumulatorHash?: Uint8Array;
}

/**
 * `Head.Open OpenDatum` Plutus Data for the Init output:
 * `Constr 0 [Constr 0 [headSeed, headId, parties, contestationPeriod,
 *                     depositPeriod, version=0, accumulatorHash, headAdaOverhead]]`.
 */
export function initialOpenDatum(args: InitialDatumBuildArgs): DataConstr {
  const params = args.headParameters;
  const accumulatorHash = args.accumulatorHash ?? emptyAccumulatorHash();
  if (accumulatorHash.length !== 32) {
    throw new InitTxError(`initialOpenDatum: accumulatorHash must be 32 bytes, got ${accumulatorHash.length}`);
  }
  const openDatum = new DataConstr(0n, [
    txOutRefToData(args.seedTxIn),
    currencySymbolData(args.policyId),
    partiesToDataList(params.parties),
    contestationPeriodToData(contestationPeriodToChainMs(params.contestationPeriod)),
    depositPeriodToData(depositPeriodToChainMs(params.depositPeriod)),
    new DataI(0n),
    byteStringData(accumulatorHash),
    new DataI(args.headAdaOverhead),
  ]);
  return new DataConstr(0n, [openDatum]);
}

export interface WorstCaseClosedDatumBuildArgs {
  readonly policyId: Uint8Array;
  readonly headParameters: HeadParameters;
  /** Number of contesters in the worst case = `length participants` in Init.hs. */
  readonly participantCount: number;
  /** Defaults to `emptyAccumulatorCommitment()`. */
  readonly accumulatorCommitment?: Uint8Array;
}

/**
 * `Head.Closed ClosedDatum` worst-case datum at the maximum possible size used
 * by `worstCaseMinLovelace`: version / snapshotNumber / contestationDeadline /
 * headAdaOverhead = maxBound Word64, N zero-PubKeyHash (28 byte) contesters,
 * empty accumulator commitment, parties/periods from the head parameters.
 */
export function worstCaseClosedDatum(args: WorstCaseClosedDatumBuildArgs): DataConstr {
  const params = args.headParameters;
  const commitment = args.accumulatorCommitment ?? emptyAccumulatorCommitment();
  if (commitment.length !== 48) {
    throw new InitTxError(
      `worstCaseClosedDatum: accumulatorCommitment must be 48 compressed bytes, got ${commitment.length}`,
    );
  }
  const contesters: DataB[] = [];
  for (let i = 0; i < args.participantCount; i++) {
    contesters.push(new DataB(new Uint8Array(ZERO_PUBKEY_HASH_BYTES)));
  }
  const closedDatum = new DataConstr(0n, [
    currencySymbolData(args.policyId),
    partiesToDataList(params.parties),
    contestationPeriodToData(contestationPeriodToChainMs(params.contestationPeriod)),
    depositPeriodToData(depositPeriodToChainMs(params.depositPeriod)),
    new DataI(MAX_WORD64),
    new DataI(MAX_WORD64),
    new DataList(contesters),
    new DataI(MAX_WORD64),
    byteStringData(commitment),
    new DataI(MAX_WORD64),
  ]);
  return new DataConstr(1n, [closedDatum]);
}

/** The `vHead` script address for the network (`mkScriptAddress networkId Head.validatorScript`). */
export function hydraHeadAddress(network: "mainnet" | "testnet"): Address {
  const headHash = hydraScripts().catalogue.headScriptHash;
  const creds = Credential.script(headHash);
  return network === "mainnet" ? Address.mainnet(creds) : Address.testnet(creds);
}

/** Build the μHead mint value entry (one policy, ST + participant tokens each qty 1). */
export function headTokenEntry(
  policyIdHex: string,
  participants: readonly OnChainId[],
): ReturnType<typeof Value.entry> {
  const assets = [
    { name: stateTokenAssetName(), quantity: 1n },
    ...participants.map((participant) => ({ name: participant.toAssetName(), quantity: 1n })),
  ];
  return Value.entry(policyIdHex, assets);
}

function stateTokenAssetName(): Uint8Array {
  return new Uint8Array(HYDRA_HEAD_V2_ASSET_NAME_BYTES);
}

function normalizeParticipants(
  participants: readonly (OnChainId | Uint8Array | string)[],
): OnChainId[] {
  return participants.map((participant) => {
    if (participant instanceof OnChainId) return participant;
    if (participant instanceof Uint8Array) return new OnChainId(participant);
    return OnChainId.fromHex(participant);
  });
}

export interface InitTxBuildArgs {
  readonly network: "mainnet" | "testnet";
  /** L1 (unadjusted) protocol parameters from slice 10 (`mapProtocolParametersJson`). */
  readonly protocolParams: import("@harmoniclabs/cardano-ledger-ts").ProtocolParameters;
  readonly headParameters: HeadParameters;
  readonly seedTxIn: import("@harmoniclabs/cardano-ledger-ts").TxOutRef;
  readonly participants: readonly (OnChainId | Uint8Array | string)[];
  /** Synthetic UTxO set containing the seed UTxO plus wallet funds. */
  readonly utxos: readonly UTxO[];
  readonly changeAddress: Address | string;
  readonly fee?: bigint;
  readonly includeMetadata?: boolean;
}

export interface HeadExUnits {
  readonly mem: bigint;
  readonly steps: bigint;
}

export interface InitTxBuildResult {
  readonly tx: Tx;
  readonly bodyBytes: Uint8Array;
  readonly bodySize: number;
  readonly txBytes: Uint8Array;
  readonly txSize: number;
  readonly fee: bigint;
  readonly changeLovelaces: bigint;
  readonly headAdaOverhead: bigint;
  readonly headOutputIndex: number;
  readonly headAddress: Address;
  readonly policy: AppliedHeadPolicy;
  readonly policyId: Uint8Array;
  readonly mintValueEntry: ReturnType<typeof Value.entry>;
  readonly tokenValue: Value;
  readonly headOutputValue: Value;
  readonly openDatum: DataConstr;
  readonly openDatumCbor: Uint8Array;
  readonly worstCaseClosedDatum: DataConstr;
  readonly worstCaseClosedDatumCbor: Uint8Array;
  readonly mintRedeemer: DataConstr;
  readonly mintRedeemerCbor: Uint8Array;
  readonly exUnits: HeadExUnits;
  readonly scriptLogs: readonly string[];
}

/**
 * Build the balanced Init transaction on a synthetic UTxO set with buildooor.
 *
 * Mirrors Haskell `initTxBody` (seed input, head output with Open datum +
 * worst-case min-UTxO, μHead mint of ST + participant tokens, metadata
 * `55555: "HydraV2/InitTx"`) and lets `TxBuilder` compute the L1 fee and change
 * output at `changeAddress` from the supplied UTxO set.
 */
export function buildInitTx(args: InitTxBuildArgs): InitTxBuildResult {
  const participants = normalizeParticipants(args.participants);
  const params = args.headParameters;
  if (participants.length !== params.parties.length) {
    throw new InitTxError(
      `buildInitTx: participants (${participants.length}) must match parties (${params.parties.length}) in the head datum`,
    );
  }
  const seedTag = `${args.seedTxIn.id.toString().toLowerCase()}#${args.seedTxIn.index}`;
  if (!args.utxos.some((u) => u.utxoRef.toString().toLowerCase() === seedTag)) {
    throw new InitTxError(`buildInitTx: seed UTxO ${seedTag} is not present in the UTxO set`);
  }

  const changeAddress =
    typeof args.changeAddress === "string" ? Address.fromString(args.changeAddress) : args.changeAddress;
  const policy = mkHeadTokenScript(args.seedTxIn);
  const policyId = new Uint8Array(policy.hash);
  const headAddress = hydraHeadAddress(args.network);

  // μHead mint value (policy => assets) and the head-output token value (coin 0).
  const mintValueEntry = headTokenEntry(policy.hashHex, participants);
  const tokenValue = new Value([mintValueEntry]);

  // worst-case Closed min-UTxO: measure the output at maxBound Word64 lovelace
  // (minUTxOValue's defaultHighEnoughValue) with the worst-case datum.
  const builder = new TxBuilder(toTxBuilderProtocolParams(args.protocolParams));
  const worstCaseDatum = worstCaseClosedDatum({
    policyId,
    headParameters: params,
    participantCount: participants.length,
  });
  const measureOut = new TxOut({
    address: headAddress,
    value: Value.add(tokenValue, Value.lovelaces(MAX_WORD64)),
    datum: worstCaseDatum,
  });
  const headAdaOverhead = builder.getMinimumOutputLovelaces(measureOut);

  const openDatum = initialOpenDatum({
    seedTxIn: args.seedTxIn,
    policyId,
    headParameters: params,
    headAdaOverhead,
  });
  const headOutputValue = Value.add(tokenValue, Value.lovelaces(headAdaOverhead));
  const mintRedeemer = mintActionMintRedeemer();

  const scriptLogs: string[] = [];
  let evaluated: HeadExUnits | undefined;
  let scriptFailed = false;
  let failureText = "";
  let errorResultText = "";
  const tx = builder.buildSync(
    {
      inputs: args.utxos.map((utxo) => utxo),
      outputs: [
        {
          address: headAddress,
          value: headOutputValue,
          datum: openDatum,
        },
      ],
      mints: [
        {
          value: mintValueEntry,
          script: { inline: policy.script, redeemer: mintRedeemer },
        },
      ],
      metadata: args.includeMetadata === false ? undefined : hydraInitMetadata(),
      changeAddress,
      fee: args.fee,
    },
    {
      onScriptResult: (_rdmr, result, exBudget, logs, _callArgs, _scriptHash, _tx, failure) => {
        evaluated = { mem: BigInt(exBudget.mem), steps: BigInt(exBudget.cpu) };
        scriptLogs.length = 0;
        scriptLogs.push(...logs);
        const resultObj = result as unknown as { msg?: unknown; addInfos?: unknown };
        if (typeof resultObj?.msg === "string") {
          errorResultText = `${resultObj.msg} addInfos=${JSON.stringify(resultObj.addInfos ?? null)} keys=${Object.keys(resultObj).join(",")}`;
        }
        if (failure !== undefined) {
          scriptFailed = true;
          failureText = logs.join(" | ") + (failureText.length === 0 ? ` failure=${String(failure)}` : "");
        }
      },
      onScriptInvalid: (_rdmr, logs) => {
        scriptFailed = true;
        failureText = logs.join(" | ");
      },
    },
  );
  if (scriptFailed) {
    throw new InitTxError(
      `buildInitTx: μHead minting policy rejected the Init transaction; logs=[${failureText}] ${errorResultText}`,
    );
  }

  const redeemers = tx.witnesses.redeemers ?? [];
  const mintRedeemerOut = redeemers.find((r) => r.tag === TxRedeemerTag.Mint && r.index === 0);
  if (mintRedeemerOut === undefined) {
    throw new InitTxError("buildInitTx: balanced tx has no μHead mint redeemer at index 0");
  }
  const exUnits: HeadExUnits = evaluated ?? {
    mem: BigInt(mintRedeemerOut.execUnits.mem),
    steps: BigInt(mintRedeemerOut.execUnits.cpu),
  };

  const outputs = tx.body.outputs;
  const headOutputIndex = 0;
  const headOutput = outputs[headOutputIndex];
  if (headOutput === undefined) {
    throw new InitTxError("buildInitTx: built tx has no head output at index 0");
  }
  const changeOutput = outputs[outputs.length - 1];
  const changeLovelaces = changeOutput?.value.lovelaces ?? 0n;

  const bodyBytes = new Uint8Array(tx.body.toCborBytes());
  const txBytes = new Uint8Array(tx.toCborBytes());
  const fee = BigInt(tx.body.fee);

  console.log(
    `event=init_tx_build seed=${seedTag} policy=${policy.hashHex} outputs=${outputs.length} ` +
      `body_bytes=${bodyBytes.length} tx_bytes=${txBytes.length} fee=${fee.toString()} ` +
      `head_overhead=${headAdaOverhead.toString()} ex_units_mem=${exUnits.mem.toString()} ` +
      `ex_units_steps=${exUnits.steps.toString()} ok=true`,
  );

  return {
    tx,
    bodyBytes,
    bodySize: bodyBytes.length,
    txBytes,
    txSize: txBytes.length,
    fee,
    changeLovelaces,
    headAdaOverhead,
    headOutputIndex,
    headAddress,
    policy,
    policyId,
    mintValueEntry,
    tokenValue,
    headOutputValue,
    openDatum,
    openDatumCbor: new Uint8Array(dataToCbor(openDatum)),
    worstCaseClosedDatum: worstCaseDatum,
    worstCaseClosedDatumCbor: new Uint8Array(dataToCbor(worstCaseDatum)),
    mintRedeemer,
    mintRedeemerCbor: new Uint8Array(dataToCbor(mintRedeemer)),
    exUnits,
    scriptLogs,
  };
}

/** Lowercase hex helper for policy ids (exported for tests/logs). */
export function policyIdHex(policyId: Uint8Array): string {
  return bytesToHex(policyId);
}

/** `Hash28` wrapper for the applied μHead policy id. */
export function headPolicyHash(policyId: Uint8Array): Hash28 {
  return new Hash28(policyId);
}
