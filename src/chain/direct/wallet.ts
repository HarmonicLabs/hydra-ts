/**
 * Slice 40 — TinyWallet (`Hydra.Chain.Direct.Wallet`).
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0):
 *
 *  - `Hydra/Chain/Direct/Wallet.hs`: `TinyWallet` (getUTxO, getSeedInput, sign,
 *    coverFee, evaluateScriptCosts, isTxWithinSizeLimits, getPParams, reset,
 *    update), `WalletInfoOnChain`, `applyTxs`, `findFuelUTxO` /
 *    `findLargestUTxO`, `coverFeeWith` / `coverFee_` (fee input = largest
 *    ADA-only fuel UTxO; fee input also serves as collateral; fee estimated on a
 *    costing tx with a 10_000_000 placeholder fee and the fuel output as
 *    placeholder change; change returned at the fuel output's address/shape),
 *    `ErrCoverFee` / `ChangeError`, `TinyWalletLog` events.
 *
 * What this TS port adds on top of the Haskell wallet surface:
 *
 *  - Chain-sync tracking + rollback: `decodeWalletBlockTxs` decodes Conway /
 *    Dijkstra block bytes into ledger tx objects (with `isScriptValid` from the
 *    block's invalid-transaction list), `applyTxs` mirrors Phase2Valid (inputs
 *    -> outputs) and Phase2Invalid (collateralInputs -> collateralReturn at
 *    index outputs.length), and `TinyWallet.rollback(point)` restores the
 *    snapshot taken at the newest applied block at or before the rollback slot
 *    (drops newer snapshots; genesis/initial snapshot fallback).
 *  - Coin selection helpers: `selectInputs` (deterministic ADA-first greedy
 *    selection; typed `insufficient_funds` error when the wallet cannot cover
 *    the target) and `selectCollateral` / `attachCollateral` (ADA-only
 *    collateral UTxOs distinct from selected inputs, return collateral via
 *    `collateralReturn` and `totCollateral` = collateral - return, per
 *    ledger/rules/utxo.ts checkCollateralStage).
 *  - Builders over `@harmoniclabs/buildooor` with protocol parameters from LSQ:
 *    `protocolParametersFromLsq` / `txBuilderParamsFromLsq` convert
 *    `N2cProtocolParameters` (queryProtocolParameters) to a ledger
 *    `ProtocolParameters` + builder subset; `queryWalletUtxosFromChain` uses
 *    LSQ `GetUTxOWhole` ([7]) filtered by the wallet address;
 *    `buildSelfTransfer` selects wallet inputs, builds fee/change with
 *    `TxBuilder.buildSync`, signs with the cardano signing key;
 *    `coverFeeTx` is the `coverFee_` port (fuel input, change, collateral,
 *    redeemers re-indexed for the added fuel input, script data hash).
 *  - Signing/submission: `signTxWithWalletKey` adds an Ed25519 VKeyWitness
 *    (vkey hash = blake2b_224(vkey)); signed tx CBOR byte-encodes via
 *    `Tx.toCborBytes()`; `submitWalletTx` maps LocalTxSubmission replies through
 *    slice 39 `submitNodeTx` (Accepted / Rejected / RebuildRequired).
 *  - CLI smoke (`bun src/chain/direct/wallet.ts --smoke`): submits and observes
 *    one self-transfer tx against a node when N2C_SOCKET + NETWORK_MAGIC +
 *    wallet signing key env are present; otherwise emits a named skip
 *    (`event=wallet_smoke ... skip=true reason=no_n2c_socket`) and exits 0.
 *
 * All runtime state transitions emit one machine-readable
 * `event=wallet_* key=value` line (never secrets).
 */
import {
  Address,
  ConwayBlock,
  ConwayTx,
  ConwayTxWitnessSet,
  Credential,
  DijkstraBlock,
  DijkstraTx,
  Hash32,
  Signature,
  Tx,
  TxBody,
  TxOut,
  TxOutRef,
  TxRedeemer,
  TxRedeemerTag,
  TxWitnessSet,
  UTxO,
  VKeyWitness,
  Value,
  defaultProtocolParameters,
  type ProtocolParameters,
  type TxOut as LedgerTxOut,
} from "@harmoniclabs/cardano-ledger-ts";
import { TxBuilder } from "@harmoniclabs/buildooor";
import { ExBudget } from "@harmoniclabs/plutus-machine";
import { blake2b_224, signEd25519_sync } from "@harmoniclabs/crypto";
import { type N2cChainPoint, N2cClient, type N2cLsqTarget, type N2cProtocolParameters, pointToSpec } from "./n2c.ts";
import {
  decodeUtxoByTxInResult,
  encodeQueryGetUTxOWhole,
} from "./registry.ts";
import {
  type L1Era,
  type L1Tx,
  type SubmissionResult,
  submitNodeTx,
} from "./handlers.ts";
import { bytesToHex, hexToBytes } from "../../crypto/hydraKeys.ts";
import { type ChainPoint, chainPointAtGenesis, chainPointSlot } from "../../headLogic/types.ts";
import { chainPoint } from "../../headLogic/types.ts";
import { toTxBuilderProtocolParams } from "../../tx/params.ts";
import { detectBlockEra, type Era } from "../../tx/observe.ts";
import { readCardanoKeyFile } from "../../config/options.ts";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export type WalletErrorCode =
  | "invalid_key"
  | "invalid_signing_key"
  | "invalid_verification_key"
  | "invalid_key_length"
  | "insufficient_funds"
  | "insufficient_collateral"
  | "no_fuel_utxo"
  | "unknown_input"
  | "script_execution_failed"
  | "missing_script"
  | "missing_execution_units"
  | "missing_protocol_params"
  | "tx_too_large"
  | "invalid_amount"
  | "invalid_utxo_cbor"
  | "build_failed";

export class WalletError extends Error {
  readonly code: WalletErrorCode;
  readonly details: Readonly<Record<string, unknown>>;

  constructor(code: WalletErrorCode, message: string, details: Record<string, unknown> = {}) {
    super(message);
    this.name = "WalletError";
    this.code = code;
    this.details = details;
  }
}

/** Haskell `ChangeError { inputBalance :: Coin, outputBalance :: Coin }`. */
export interface ChangeError {
  readonly inputBalance: bigint;
  readonly outputBalance: bigint;
}

/** Haskell `ErrCoverFee` union. */
export type CoverFeeError =
  | { readonly kind: "ErrNotEnoughFunds"; readonly changeError: ChangeError }
  | { readonly kind: "ErrNoFuelUTxOFound" }
  | { readonly kind: "ErrUnknownInput"; readonly input: string }
  | {
      readonly kind: "ErrScriptExecutionFailed";
      readonly redeemerPointer: string;
      readonly scriptFailure: string;
    }
  | { readonly kind: "ErrMissingScript"; readonly scriptHash: string; readonly purpose: string }
  | { readonly kind: "ErrMissingExecutionUnits"; readonly redeemerPointer: string };

// ---------------------------------------------------------------------------
// Keys + address
// ---------------------------------------------------------------------------

export type WalletNetwork = "mainnet" | "testnet";

export interface WalletKeyPair {
  /** 32-byte Ed25519 verification key. */
  readonly verificationKey: Uint8Array;
  /** 28-byte payment key hash = blake2b_224(verificationKey). */
  readonly keyHash: Uint8Array;
  /** Cardano signing key bytes; 32-byte seed, 64-byte extended scalar, or 96-byte XPrv. */
  readonly signingKey: Uint8Array;
  /** 32- or 64-byte secret accepted by @harmoniclabs/crypto signEd25519_sync. */
  readonly signingSecret: Uint8Array;
  /** Raw signing key byte length as provided (32, 64 or 96). */
  readonly rawSigningKeyLength: number;
}

function asBytes(input: Uint8Array | string, what: string): Uint8Array {
  if (input instanceof Uint8Array) return new Uint8Array(input);
  const text = input.startsWith("0x") || input.startsWith("0X") ? input.slice(2) : input;
  try {
    return hexToBytes(text, what);
  } catch (err) {
    throw new WalletError("invalid_key", `${what}: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * Derive/validate a wallet key pair. Accepts the raw 32-byte Ed25519 seed
 * (`PaymentSigningKeyShelley_ed25519`), 64-byte extended scalar, or 96-byte
 * XPrv (`PaymentExtendedSigningKeyShelley_ed25519_bip32` — kL||kR||chaincode).
 * If `verificationKey` is supplied it must match the pubkey derived from the
 * signing key (Haskell `newTinyWallet` receives both halves).
 */
export function deriveWalletKeyPair(
  signingKey: Uint8Array | string,
  verificationKey?: Uint8Array | string,
): WalletKeyPair {
  const raw = asBytes(signingKey, "signingKey");
  if (raw.length !== 32 && raw.length !== 64 && raw.length !== 96) {
    throw new WalletError(
      "invalid_key_length",
      `cardano signing key must be 32, 64 or 96 bytes, got ${raw.length}`,
      { length: raw.length },
    );
  }
  const secret = raw.length === 32 ? new Uint8Array(raw) : new Uint8Array(raw.slice(0, 64));
  const derived = new Uint8Array(signEd25519_sync(new Uint8Array(32), secret).pubKey);
  if (derived.length !== 32) {
    throw new WalletError("invalid_key", `derived verification key length ${derived.length}`);
  }
  let vkey: Uint8Array;
  if (verificationKey === undefined) {
    vkey = derived;
  } else {
    vkey = asBytes(verificationKey, "verificationKey");
    if (vkey.length !== 32) {
      throw new WalletError(
        "invalid_key_length",
        `cardano verification key must be 32 bytes, got ${vkey.length}`,
        { length: vkey.length },
      );
    }
    if (!bytesEqual(vkey, derived)) {
      throw new WalletError(
        "invalid_key",
        "cardano verification key does not match the public key derived from the signing key",
      );
    }
  }
  const keyHash = new Uint8Array(blake2b_224(vkey));
  if (keyHash.length !== 28) {
    throw new WalletError("invalid_key", `payment key hash length ${keyHash.length}, expected 28`);
  }
  return {
    verificationKey: vkey,
    keyHash,
    signingKey: raw,
    signingSecret: secret,
    rawSigningKeyLength: raw.length,
  };
}

/** Shelley payment address (enterprise, no stake part) from a 28-byte payment key hash. */
export function walletAddress(network: WalletNetwork, keyHash: Uint8Array): Address {
  if (keyHash.length !== 28) {
    throw new WalletError("invalid_key", `payment key hash must be 28 bytes, got ${keyHash.length}`);
  }
  const cred = Credential.keyHash(new Uint8Array(keyHash));
  return network === "mainnet" ? Address.mainnet(cred) : Address.testnet(cred);
}

// ---------------------------------------------------------------------------
// UTxO helpers
// ---------------------------------------------------------------------------

export type WalletUtxoRef = { readonly utxoRef: TxOutRef } | UTxO;

/** Canonical wallet UTxO map key (`<txIdHex>#<index>`). */
export function utxoKey(utxoOrRef: UTxO | TxOutRef | { readonly utxoRef: TxOutRef }): string {
  if ("utxoRef" in utxoOrRef) {
    const ref = utxoOrRef.utxoRef;
    return `${bytesToHex(ref.id.toBuffer())}#${ref.index}`;
  }
  const ref = utxoOrRef as TxOutRef;
  return `${bytesToHex(ref.id.toBuffer())}#${ref.index}`;
}

export function isAdaOnlyUTxO(utxo: UTxO): boolean {
  return Value.isAdaOnly(utxo.resolved.value);
}

export function walletUTxOMap(utxos: readonly UTxO[] | ReadonlyMap<string, UTxO>): Map<string, UTxO> {
  if (!Array.isArray(utxos)) {
    return new Map(utxos as ReadonlyMap<string, UTxO>);
  }
  const map = new Map<string, UTxO>();
  for (const utxo of utxos as readonly UTxO[]) map.set(utxoKey(utxo.utxoRef), utxo);
  return map;
}

function compareUtxoRefKey(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function utxoEntries(utxos: readonly UTxO[] | ReadonlyMap<string, UTxO>): Array<[string, UTxO]> {
  const map = walletUTxOMap(utxos);
  return [...map.entries()];
}

/**
 * Haskell `findLargestUTxO`: largest coin output; ties keep the smallest TxIn
 * (Map.toList order = ascending TxIn; stable sort on Down coin). We sort by
 * lovelace desc then utxo key asc, so the chosen UTxO is deterministic.
 */
export function findLargestUTxO(
  utxos: readonly UTxO[] | ReadonlyMap<string, UTxO>,
): UTxO | null {
  const entries = utxoEntries(utxos).sort((a, b) => {
    const al = a[1].resolved.value.lovelaces;
    const bl = b[1].resolved.value.lovelaces;
    if (al !== bl) return al > bl ? -1 : 1;
    return compareUtxoRefKey(a[0], b[0]);
  });
  return entries[0]?.[1] ?? null;
}

/** Haskell `findFuelUTxO`: largest ADA-only wallet UTxO (the fee/collateral fuel). */
export function findFuelUTxO(
  utxos: readonly UTxO[] | ReadonlyMap<string, UTxO>,
): UTxO | null {
  const adaOnly = utxoEntries(utxos)
    .filter(([, utxo]) => isAdaOnlyUTxO(utxo))
    .map(([, utxo]) => utxo);
  return findLargestUTxO(adaOnly);
}

// ---------------------------------------------------------------------------
// Chain-sync block decoding + applyTxs
// ---------------------------------------------------------------------------

export type WalletTx = ConwayTx | DijkstraTx;

function isDijkstraTx(tx: WalletTx | { constructor?: { name?: string } }): boolean {
  return (
    tx instanceof DijkstraTx ||
    (tx as { constructor?: { name?: string } })?.constructor?.name === "DijkstraTx"
  );
}

export function txIdBytes(tx: WalletTx): Uint8Array {
  if (isDijkstraTx(tx)) return new Uint8Array((tx as DijkstraTx).hashTx());
  return new Uint8Array((tx as ConwayTx).body.hash.toBuffer());
}

function isOursAddress(address: Address, target: Address | ((address: Address) => boolean)): boolean {
  if (typeof target === "function") return target(address);
  return bytesEqual(address.toBuffer(), target.toBuffer());
}

function bodyOutputsAddressMatches(
  out: TxOut,
  target: Address | ((address: Address) => boolean),
): boolean {
  return isOursAddress(out.address, target);
}

/**
 * Haskell `applyTxs`: apply block txs to a wallet UTxO map.
 *  - Phase2Valid: spent = body inputs, produced = body outputs (index i);
 *  - Phase2Invalid (`isScriptValid === false`): spent = collateral inputs,
 *    produced = collateral return (key index = outputs.length, matching
 *    slice 11 applyTx and cardano-ledger `collOuts`).
 * Produced outputs whose address is ours are added; spent keys are removed.
 */
export function applyTxs(
  txs: readonly WalletTx[],
  isOurs: Address | ((address: Address) => boolean),
  utxo: ReadonlyMap<string, UTxO>,
): Map<string, UTxO> {
  const next = new Map(utxo);
  for (const tx of txs) {
    const txIdHex = bytesToHex(txIdBytes(tx));
    const body = tx.body as {
      inputs: ReadonlyArray<{ utxoRef: TxOutRef }>;
      outputs: ReadonlyArray<TxOut>;
      collateralInputs?: ReadonlyArray<{ utxoRef: TxOutRef }>;
      collateralReturn?: TxOut;
    };
    const phase2Valid = tx.isScriptValid !== false;
    if (phase2Valid) {
      for (const input of body.inputs) next.delete(utxoKey(input.utxoRef));
      for (let index = 0; index < body.outputs.length; index += 1) {
        const out = body.outputs[index];
        if (out === undefined) continue;
        if (!bodyOutputsAddressMatches(out, isOurs)) continue;
        const ref = new TxOutRef({ id: new Hash32(txIdHex), index });
        const resolved = out as unknown as LedgerTxOut;
        next.set(utxoKey(ref), new UTxO({ utxoRef: ref, resolved }));
      }
    } else {
      for (const input of body.collateralInputs ?? []) next.delete(utxoKey(input.utxoRef));
      const collReturn = body.collateralReturn;
      if (collReturn !== undefined && bodyOutputsAddressMatches(collReturn, isOurs)) {
        const index = body.outputs.length;
        const ref = new TxOutRef({ id: new Hash32(txIdHex), index });
        const resolved = collReturn as unknown as LedgerTxOut;
        next.set(utxoKey(ref), new UTxO({ utxoRef: ref, resolved }));
      }
    }
  }
  return next;
}

export interface DecodedWalletBlock {
  readonly era: Era;
  readonly slot: bigint;
  readonly blockNumber: bigint;
  readonly txs: WalletTx[];
}

/**
 * Decode raw block bytes into Conway/Dijkstra ledger tx objects for wallet
 * tracking. Conway block txs get `isScriptValid` from the invalid tx index
 * list; Dijkstra block txs carry `isScriptValid` already from
 * `DijkstraBlock.fromCbor`.
 */
export function decodeWalletBlockTxs(blockBytes: Uint8Array, era?: Era): DecodedWalletBlock {
  const resolvedEra = era ?? detectBlockEra(blockBytes);
  if (resolvedEra === "conway") {
    const block = ConwayBlock.fromCbor(Uint8Array.from(blockBytes));
    const invalid = new Set((block.invalidTransactions ?? []).map((n) => Number(n)));
    const txs: WalletTx[] = [];
    for (let i = 0; i < block.transactionBodies.length; i += 1) {
      const body = block.transactionBodies[i];
      if (body === undefined) throw new WalletError("build_failed", `Conway block missing body ${i}`);
      const witnesses = block.transactionWitnessSets[i] ?? new ConwayTxWitnessSet({});
      const aux = (block.auxiliaryDataSet as unknown as Record<string, unknown>)[String(i)];
      const tx = new ConwayTx({
        body,
        witnesses,
        isScriptValid: !invalid.has(i),
        ...(aux !== undefined ? { auxiliaryData: aux } : {}),
      } as never);
      txs.push(tx);
    }
    const headerBody = block.header.body;
    const decoded: DecodedWalletBlock = {
      era: "conway",
      slot: BigInt(headerBody.slot),
      blockNumber: BigInt(headerBody.blockNumber),
      txs,
    };
    console.log(
      `event=wallet_decode_block era=conway slot=${decoded.slot} block_no=${decoded.blockNumber} txs=${txs.length} ok=true`,
    );
    return decoded;
  }
  const block = DijkstraBlock.fromCbor(Uint8Array.from(blockBytes));
  const headerBody = block.header.body;
  const decoded: DecodedWalletBlock = {
    era: "dijkstra",
    slot: BigInt(headerBody.slot),
    blockNumber: BigInt(headerBody.blockNumber),
    txs: block.transactions as WalletTx[],
  };
  console.log(
    `event=wallet_decode_block era=dijkstra slot=${decoded.slot} block_no=${decoded.blockNumber} txs=${decoded.txs.length} ok=true`,
  );
  return decoded;
}

// ---------------------------------------------------------------------------
// Protocol parameters from LSQ
// ---------------------------------------------------------------------------

/**
 * Convert an LSQ `GetCurrentPParams` answer (`N2cProtocolParameters`) into a
 * full ledger `ProtocolParameters` (defaults from cardano-ledger-ts filled in,
 * protocolVersion from the decoded `[major, minor]` pair) ready for
 * `toTxBuilderProtocolParams`.
 */
export function protocolParametersFromLsq(
  np: N2cProtocolParameters,
): ProtocolParameters {
  const protocolVersion = {
    major: Number(np.protocolVersion?.major ?? 11n),
    minor: Number(np.protocolVersion?.minor ?? 0n),
  };
  return {
    ...defaultProtocolParameters,
    ...np.params,
    protocolVersion,
  } as unknown as ProtocolParameters;
}

/** LSQ pparams -> buildooor `BuildooorProtocolParams` subset. */
export function txBuilderParamsFromLsq(
  np: N2cProtocolParameters,
): ReturnType<typeof toTxBuilderProtocolParams> {
  return toTxBuilderProtocolParams(protocolParametersFromLsq(np));
}

function newTxBuilder(protocolParams: ProtocolParameters): TxBuilder {
  return new TxBuilder(toTxBuilderProtocolParams(protocolParams));
}

// ---------------------------------------------------------------------------
// Chain queries (LSQ UTxO whole + tip + system start)
// ---------------------------------------------------------------------------

function n2cPointToChainPoint(point: N2cChainPoint): ChainPoint {
  if (point === "origin") return chainPointAtGenesis;
  return chainPoint(point.slot, new Uint8Array(point.hash));
}

/** Normalize an `N2cChainPoint` (`origin` | `{slot, hash}`) to the slice-37 ChainPoint. */
export function toChainPoint(point: N2cChainPoint): ChainPoint {
  return n2cPointToChainPoint(point);
}

/**
 * Query the full UTxO set from the node (`QueryUTxO QueryUTxOWhole`, era query
 * `[7]`; the same answer shape as GetUTxOByTxIn, a CBOR map TxIn -> TxOut) and
 * keep outputs addressed to `address`.
 */
export async function queryWalletUtxosFromChain(
  client: N2cClient,
  address: Address,
  options: { era?: number | bigint; timeoutMs?: number; target?: N2cLsqTarget | { slot: number | bigint; hash: Uint8Array | string } } = {},
): Promise<UTxO[]> {
  const era = options.era ?? (await client.queryCurrentEra(options));
  const target = options.target ?? "tip";
  await client.lsqAcquire(target as N2cLsqTarget, options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs });
  try {
    const result = await client.lsqQuery(
      encodeQueryGetUTxOWhole(era),
      {
        ...(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }),
        label: "utxo_whole",
      },
    );
    let entries: Array<{ utxoRef: TxOutRef; resolved: { address: Address } }>;
    try {
      entries = decodeUtxoByTxInResult(result) as Array<{
        utxoRef: TxOutRef;
        resolved: { address: Address };
      }>;
    } catch (err) {
      throw new WalletError(
        "invalid_utxo_cbor",
        `GetUTxOWhole answer cannot be decoded: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    const ours: UTxO[] = [];
    for (const entry of entries) {
      if (!bytesEqual(entry.resolved.address.toBuffer(), address.toBuffer())) continue;
      ours.push(
        new UTxO({
          utxoRef: entry.utxoRef,
          resolved: entry.resolved as unknown as LedgerTxOut,
        }),
      );
    }
    console.log(
      `event=wallet_query_utxo kind=whole era=${Number(era)} entries=${entries.length} ` +
        `utxos=${ours.length} target=${typeof target === "string" ? target : `point_${String(target.slot)}`} ok=true`,
    );
    return ours;
  } catch (err) {
    console.log(
      `event=wallet_query_utxo kind=whole era=${Number(era)} target=${typeof target === "string" ? target : `point_${String(target.slot)}`} ok=false ` +
        `reason=${err instanceof Error ? err.message.replace(/\s+/g, "_") : "unknown"}`,
    );
    throw err;
  } finally {
    await client.lsqRelease();
    await client.lsqDone();
  }
}

export interface WalletInfoOnChain {
  readonly walletUTxO: Map<string, UTxO>;
  readonly systemStartPosixMs: bigint;
  readonly tip: ChainPoint;
}

/** Query wallet UTxO set + chain tip + system start (N2cClient LSQ). */
export async function queryWalletInfoFromChain(
  client: N2cClient,
  address: Address,
  options: { era?: number | bigint; timeoutMs?: number } = {},
): Promise<WalletInfoOnChain> {
  const utxos = await queryWalletUtxosFromChain(client, address, options);
  const tipN2c = await client.queryChainPoint(options);
  const systemStart = await client.querySystemStart(options);
  return {
    walletUTxO: walletUTxOMap(utxos),
    systemStartPosixMs: systemStart.posixMs,
    tip: toChainPoint(tipN2c),
  };
}

/** Query L1 protocol parameters from the node through the slice-38 LSQ client. */
export async function queryWalletProtocolParameters(
  client: N2cClient,
  options: { era?: number; timeoutMs?: number } = {},
): Promise<{
  readonly era: number;
  readonly np: N2cProtocolParameters;
  readonly protocolParams: ProtocolParameters;
  readonly builderParams: ReturnType<typeof toTxBuilderProtocolParams>;
}> {
  const era = options.era ?? (await client.queryCurrentEra(options));
  const np = await client.queryProtocolParameters(era, options);
  const protocolParams = protocolParametersFromLsq(np);
  const builderParams = txBuilderParamsFromLsq(np);
  console.log(
    `event=wallet_pparams era=${era} fields=${np.fieldCount} ` +
      `fee_per_byte=${String(builderParams.txFeePerByte)} fee_fixed=${String(builderParams.txFeeFixed)} ` +
      `utxo_cost=${String(builderParams.utxoCostPerByte)} ok=true`,
  );
  return { era, np, protocolParams, builderParams };
}

// ---------------------------------------------------------------------------
// Coin selection / collateral selection / change
// ---------------------------------------------------------------------------

export interface SelectInputsOptions {
  /** Exclude these wallet UTxO keys (already-spent / already-used inputs). */
  readonly excludeKeys?: readonly string[];
  /** Prefer ADA-only UTxOs before token-bearing ones (default true). */
  readonly preferAdaOnly?: boolean;
}

export interface InputSelection {
  readonly selected: readonly UTxO[];
  readonly totalLovelaces: bigint;
  readonly remainingLovelaces: bigint;
  readonly requiredLovelaces: bigint;
}

export type SelectionResult =
  | { readonly ok: true; readonly selection: InputSelection }
  | { readonly ok: false; readonly error: WalletError };

function sortCandidates(
  utxos: readonly UTxO[] | ReadonlyMap<string, UTxO>,
  options: SelectInputsOptions,
): UTxO[] {
  const excluded = new Set(options.excludeKeys ?? []);
  const preferAdaOnly = options.preferAdaOnly !== false;
  const entries = utxoEntries(utxos).filter(([key]) => !excluded.has(key));
  const compare = ([ak, au]: [string, UTxO], [bk, bu]: [string, UTxO]): number => {
    if (preferAdaOnly) {
      const aAda = isAdaOnlyUTxO(au);
      const bAda = isAdaOnlyUTxO(bu);
      if (aAda !== bAda) return aAda ? -1 : 1;
    }
    const al = au.resolved.value.lovelaces;
    const bl = bu.resolved.value.lovelaces;
    if (al !== bl) return al > bl ? -1 : 1;
    return compareUtxoRefKey(ak, bk);
  };
  return entries
    .sort(compare)
    .map(([, utxo]) => utxo);
}

/**
 * Deterministic greedy input selection for a lovelace target. ADA-only UTxOs
 * are considered first (largest coin desc, tie key asc), then multi-asset
 * UTxOs. Never returns a negative remainder: when funds are insufficient it
 * fails cleanly with `WalletError("insufficient_funds")` carrying
 * `{ required, available }` (or the `{ ok: false, error }` union via
 * `trySelectInputs`).
 */
export function selectInputs(
  walletUtxos: readonly UTxO[] | ReadonlyMap<string, UTxO>,
  requiredLovelaces: bigint,
  options: SelectInputsOptions = {},
): InputSelection {
  if (requiredLovelaces < 0n) {
    throw new WalletError("invalid_amount", `required lovelaces must be >= 0, got ${requiredLovelaces.toString()}`);
  }
  const candidates = sortCandidates(walletUtxos, options);
  const available = candidates.reduce((sum, utxo) => sum + utxo.resolved.value.lovelaces, 0n);
  if (requiredLovelaces > available) {
    throw new WalletError(
      "insufficient_funds",
      `insufficient funds: required ${requiredLovelaces.toString()} lovelace, available ${available.toString()}`,
      { required: requiredLovelaces, available },
    );
  }
  const selected: UTxO[] = [];
  let total = 0n;
  for (const utxo of candidates) {
    if (total >= requiredLovelaces) break;
    selected.push(utxo);
    total += utxo.resolved.value.lovelaces;
  }
  if (total < requiredLovelaces) {
    throw new WalletError(
      "insufficient_funds",
      `insufficient funds: required ${requiredLovelaces.toString()} lovelace, available ${available.toString()}`,
      { required: requiredLovelaces, available },
    );
  }
  console.log(
    `event=wallet_select_inputs required=${requiredLovelaces.toString()} selected=${selected.length} ` +
      `total=${total.toString()} remaining=${(total - requiredLovelaces).toString()} ok=true`,
  );
  return {
    selected,
    totalLovelaces: total,
    remainingLovelaces: total - requiredLovelaces,
    requiredLovelaces,
  };
}

/** Non-throwing `selectInputs`: `{ ok: false, error }` when funds are insufficient. */
export function trySelectInputs(
  walletUtxos: readonly UTxO[] | ReadonlyMap<string, UTxO>,
  requiredLovelaces: bigint,
  options: SelectInputsOptions = {},
): SelectionResult {
  try {
    return { ok: true, selection: selectInputs(walletUtxos, requiredLovelaces, options) };
  } catch (err) {
    if (err instanceof WalletError) return { ok: false, error: err };
    throw err;
  }
}

/** Ledger collateral rule: ceil(fee * collateralPercentage / 100). */
export function collateralRequiredLovelace(fee: bigint, collateralPercentage: bigint): bigint {
  if (fee <= 0n || collateralPercentage <= 0n) return 0n;
  return (fee * collateralPercentage + 99n) / 100n;
}

/** Minimum output lovelaces from pparams (`coinsPerUtxoByte * (160 + cbor size)`). */
export function minimumOutputLovelaces(
  protocolParams: ProtocolParameters,
  out: TxOut,
): bigint {
  const coinsPerByte = BigInt(protocolParams.utxoCostPerByte ?? 0);
  if (coinsPerByte <= 0n) return 0n;
  return coinsPerByte * (BigInt(160) + BigInt(out.toCborBytes().length));
}

function cloneTxOutWithValue(out: TxOut, value: Value): TxOut {
  return new TxOut({
    address: out.address,
    value,
    ...(out.datum !== undefined ? { datum: out.datum } : {}),
    ...(out.refScript !== undefined ? { refScript: out.refScript } : {}),
  } as never);
}

export interface CollateralSelection {
  readonly collateral: readonly UTxO[];
  readonly totalLovelaces: bigint;
  readonly requiredLovelaces: bigint;
  /** Net collateral at risk = min(required, total) (repo ledger rule totCollateral). */
  readonly netLovelaces: bigint;
  /** Returned collateral output (wallet address) when the excess meets min-UTxO. */
  readonly collateralReturn?: TxOut;
  /** `totCollateral` body field: set iff `collateralReturn` is present (equals netLovelaces). */
  readonly totCollateral?: bigint;
}

export interface SelectCollateralOptions {
  /** UTxO keys already used as regular inputs (collateral must be distinct). */
  readonly excludeKeys?: readonly string[];
  /** Max collateral inputs; defaults to pparams.maxCollateralInputs (0/undefined = unlimited). */
  readonly maxCollateralInputs?: number;
}

/**
 * Select ADA-only collateral UTxOs distinct from regular inputs, and return
 * the excess correctly: total collateral - return = `totCollateral` =
 * ceil(fee * collateralPercentage / 100). The return output goes back to the
 * wallet address when its lovelaces are at least the min-UTxO threshold for
 * that output; otherwise no return is attached (`totCollateral` omitted, net =
 * full collateral value).
 */
export function selectCollateral(
  walletUtxos: readonly UTxO[] | ReadonlyMap<string, UTxO>,
  walletAddr: Address,
  fee: bigint,
  protocolParams: ProtocolParameters,
  options: SelectCollateralOptions = {},
): CollateralSelection {
  const required = collateralRequiredLovelace(
    fee,
    BigInt(protocolParams.collateralPercentage ?? 0),
  );
  const excluded = new Set(options.excludeKeys ?? []);
  const configuredMax = options.maxCollateralInputs ?? Number(protocolParams.maxCollateralInputs ?? 0);
  const maxInputs = configuredMax > 0 ? configuredMax : Number.MAX_SAFE_INTEGER;
  const candidates = utxoEntries(walletUtxos)
    .filter(([key, utxo]) => !excluded.has(key) && isAdaOnlyUTxO(utxo))
    .sort((a, b) => {
      const al = a[1].resolved.value.lovelaces;
      const bl = b[1].resolved.value.lovelaces;
      if (al !== bl) return al > bl ? -1 : 1;
      return compareUtxoRefKey(a[0], b[0]);
    })
    .map(([, utxo]) => utxo);
  const available = candidates.reduce((sum, utxo) => sum + utxo.resolved.value.lovelaces, 0n);
  const collateral: UTxO[] = [];
  let total = 0n;
  for (const utxo of candidates) {
    if (total >= required || collateral.length >= maxInputs) break;
    collateral.push(utxo);
    total += utxo.resolved.value.lovelaces;
  }
  if (collateral.length === 0 || total < required) {
    throw new WalletError(
      "insufficient_collateral",
      `insufficient ADA-only collateral: required ${required.toString()} lovelace, available ${available.toString()}`,
      { required, available, maxCollateralInputs: configuredMax },
    );
  }
  const excess = total - required;
  let collateralReturn: TxOut | undefined;
  let totCollateral: bigint | undefined;
  let net = total;
  if (excess > 0n) {
    const candidateReturn = new TxOut({
      address: walletAddr,
      value: Value.lovelaces(excess),
    });
    const minReturn = minimumOutputLovelaces(protocolParams, candidateReturn);
    if (excess >= minReturn && excess > 0n) {
      collateralReturn = candidateReturn;
      totCollateral = required;
      net = required;
    }
  }
  console.log(
    `event=wallet_select_collateral fee=${fee.toString()} pct=${String(protocolParams.collateralPercentage ?? 0)} ` +
      `required=${required.toString()} inputs=${collateral.length} total=${total.toString()} ` +
      `net=${net.toString()} return=${excess > 0n && collateralReturn !== undefined ? excess.toString() : "0"} ok=true`,
  );
  return {
    collateral,
    totalLovelaces: total,
    requiredLovelaces: required,
    netLovelaces: net,
    ...(collateralReturn !== undefined ? { collateralReturn } : {}),
    ...(totCollateral !== undefined ? { totCollateral } : {}),
  };
}

// ---------------------------------------------------------------------------
// Body / witness rebuilding helpers
// ---------------------------------------------------------------------------

function cloneBodyFields(body: TxBody): Record<string, unknown> {
  const fields: Record<string, unknown> = {
    inputs: body.inputs,
    outputs: body.outputs,
    fee: body.fee,
  };
  const optional: Array<[string, unknown]> = [
    ["ttl", body.ttl],
    ["certs", body.certs],
    ["withdrawals", body.withdrawals],
    ["protocolUpdate", body.protocolUpdate],
    ["auxDataHash", body.auxDataHash],
    ["validityIntervalStart", body.validityIntervalStart],
    ["mint", body.mint],
    ["scriptDataHash", body.scriptDataHash],
    ["collateralInputs", body.collateralInputs],
    ["requiredSigners", body.requiredSigners],
    ["network", body.network],
    ["collateralReturn", body.collateralReturn],
    ["totCollateral", body.totCollateral],
    ["refInputs", body.refInputs],
    ["votingProcedures", body.votingProcedures],
    ["proposalProcedures", body.proposalProcedures],
    ["currentTreasuryValue", body.currentTreasuryValue],
    ["donation", body.donation],
  ];
  for (const [key, value] of optional) {
    if (value !== undefined) fields[key] = value;
  }
  return fields;
}

function makeTxBody(fields: Record<string, unknown>): TxBody {
  const cleaned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(fields)) {
    if (value !== undefined) cleaned[key] = value;
  }
  return new TxBody(cleaned as never);
}

function cloneWitnessFieldsWithRedeemers(
  witnesses: TxWitnessSet,
  redeemers: readonly TxRedeemer[] | undefined,
): TxWitnessSet {
  const fields: Record<string, unknown> = {};
  const optional: Array<[string, unknown]> = [
    ["vkeyWitnesses", witnesses.vkeyWitnesses],
    ["nativeScripts", witnesses.nativeScripts],
    ["bootstrapWitnesses", witnesses.bootstrapWitnesses],
    ["plutusV1Scripts", witnesses.plutusV1Scripts],
    ["datums", witnesses.datums],
    ["plutusV2Scripts", witnesses.plutusV2Scripts],
    ["plutusV3Scripts", witnesses.plutusV3Scripts],
  ];
  for (const [key, value] of optional) {
    if (value !== undefined && Array.isArray(value) && value.length > 0) fields[key] = value;
  }
  if (redeemers !== undefined && redeemers.length > 0) fields.redeemers = [...redeemers];
  return new TxWitnessSet(fields as never);
}

function rebuildTx(tx: Tx, body: TxBody, witnesses?: TxWitnessSet): Tx {
  return new Tx({
    body,
    witnesses: witnesses ?? tx.witnesses,
    isScriptValid: tx.isScriptValid,
    ...(tx.auxiliaryData !== undefined ? { auxiliaryData: tx.auxiliaryData } : {}),
  } as never);
}

function definedAux(tx: Tx): { auxiliaryData?: Tx["auxiliaryData"] } {
  return tx.auxiliaryData !== undefined && tx.auxiliaryData !== null
    ? { auxiliaryData: tx.auxiliaryData }
    : {};
}

/**
 * Rebuild a tx body attaching collateral inputs + collateral return + the
 * `totCollateral` field (total - return = net at risk). Leaves the body's
 * other fields untouched; fails cleanly when the selection is inconsistent.
 */
export function attachCollateral(
  tx: Tx,
  selection: CollateralSelection,
): Tx {
  if (selection.collateral.length === 0) {
    throw new WalletError("insufficient_collateral", "collateral selection is empty");
  }
  if (selection.collateralReturn !== undefined && selection.totCollateral === undefined) {
    throw new WalletError(
      "insufficient_collateral",
      "collateralReturn requires totCollateral (= collateral - return)",
    );
  }
  const fields = cloneBodyFields(tx.body);
  fields.collateralInputs = selection.collateral.map(
    (utxo) => new UTxO({ utxoRef: utxo.utxoRef, resolved: utxo.resolved }),
  );
  if (selection.collateralReturn !== undefined && selection.totCollateral !== undefined) {
    fields.collateralReturn = selection.collateralReturn;
    fields.totCollateral = selection.totCollateral;
  } else {
    delete fields.collateralReturn;
    delete fields.totCollateral;
  }
  return rebuildTx(tx, makeTxBody(fields));
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

/**
 * Add the wallet's Ed25519 VKeyWitness over the tx body hash. Supports 32-byte
 * seeds, 64-byte extended scalars and 96-byte XPrv (first 64 bytes kL||kR).
 * Existing witnesses are preserved; duplicate wallet witness is skipped.
 */
export function signTxWithWalletKey(tx: Tx, keyPair: WalletKeyPair): Tx {
  const bodyHash = tx.body.hash.toBuffer();
  const existing = tx.witnesses.vkeyWitnesses ?? [];
  const ourHashHex = bytesToHex(keyPair.keyHash);
  const alreadySigned = existing.some((wit) => {
    const vkeyBytes = new Uint8Array(wit.vkey.toBuffer());
    return bytesToHex(blake2b_224(vkeyBytes)) === ourHashHex;
  });
  if (alreadySigned) return tx;
  const sig = signEd25519_sync(bodyHash, keyPair.signingSecret);
  const witnesses = new TxWitnessSet({
    vkeyWitnesses: [
      ...existing,
      new VKeyWitness({
        vkey: new Hash32(keyPair.verificationKey),
        signature: new Signature(sig.signature),
      }),
    ],
    ...(tx.witnesses.nativeScripts !== undefined ? { nativeScripts: tx.witnesses.nativeScripts } : {}),
    ...(tx.witnesses.bootstrapWitnesses !== undefined
      ? { bootstrapWitnesses: tx.witnesses.bootstrapWitnesses }
      : {}),
    ...(tx.witnesses.plutusV1Scripts !== undefined
      ? { plutusV1Scripts: tx.witnesses.plutusV1Scripts }
      : {}),
    ...(tx.witnesses.datums !== undefined ? { datums: tx.witnesses.datums } : {}),
    ...(tx.witnesses.redeemers !== undefined ? { redeemers: tx.witnesses.redeemers } : {}),
    ...(tx.witnesses.plutusV2Scripts !== undefined
      ? { plutusV2Scripts: tx.witnesses.plutusV2Scripts }
      : {}),
    ...(tx.witnesses.plutusV3Scripts !== undefined
      ? { plutusV3Scripts: tx.witnesses.plutusV3Scripts }
      : {}),
  } as never);
  const signed = new Tx({
    body: tx.body,
    witnesses,
    isScriptValid: tx.isScriptValid,
    ...definedAux(tx),
  } as never);
  console.log(
    `event=wallet_sign tx_id=${tx.body.hash.toString()} vkey_hash=${ourHashHex} ` +
      `witnesses=${witnesses.vkeyWitnesses?.length ?? 0} bytes=${signed.toCborBytes().length} ok=true`,
  );
  return signed;
}

// ---------------------------------------------------------------------------
// Fee / script execution helpers
// ---------------------------------------------------------------------------

function parseRationalFeePart(
  price: { num?: bigint | number; den?: bigint | number; toString?: () => string } | undefined,
): { num: bigint; den: bigint } | null {
  if (price === undefined) return null;
  if (typeof price === "object" && price !== null && price.num !== undefined && price.den !== undefined) {
    return { num: BigInt(price.num), den: BigInt(price.den) };
  }
  const text = String(price);
  const m = /^(\d+)\s*\/\s*(\d+)$/.exec(text);
  if (m !== null && m[1] !== undefined && m[2] !== undefined) {
    return { num: BigInt(m[1]), den: BigInt(m[2]) };
  }
  if (/^\d+$/.test(text)) return { num: BigInt(text), den: 1n };
  return null;
}

function rationalFeeCeil(units: bigint, price: unknown): bigint {
  const part = parseRationalFeePart(price as { num?: bigint; den?: bigint } | undefined);
  if (part === null || part.den === 0n || part.num === 0n) return 0n;
  const product = units * part.num;
  return (product + part.den - 1n) / part.den;
}

/** Ledger `exUnits` fee = ceil(mem * priceMemory) + ceil(steps * priceSteps). */
export function executionUnitsFee(
  protocolParams: ProtocolParameters,
  redeemers: readonly { readonly execUnits?: { readonly mem?: bigint | number; readonly cpu?: bigint | number; readonly steps?: bigint | number } }[] | undefined,
): bigint {
  if (redeemers === undefined || redeemers.length === 0) return 0n;
  const prices = protocolParams.executionUnitPrices;
  if (!Array.isArray(prices)) return 0n;
  let mem = 0n;
  let steps = 0n;
  for (const rdmr of redeemers) {
    const eu = rdmr.execUnits;
    if (eu === undefined) continue;
    if (eu.mem !== undefined) mem += BigInt(eu.mem);
    const stepUnits = eu.steps ?? eu.cpu;
    if (stepUnits !== undefined) steps += BigInt(stepUnits);
  }
  return rationalFeeCeil(mem, prices[0]) + rationalFeeCeil(steps, prices[1]);
}

// ---------------------------------------------------------------------------
// coverFee_ port
// ---------------------------------------------------------------------------

export interface CoverFeeArgs {
  /** L1 ledger params (not Hydra-adjusted; fees must be non-zero). */
  readonly protocolParams: ProtocolParameters;
  /** Wallet fuel UTxO set (keyed map as TinyWallet.getUTxO). */
  readonly walletUTxO: ReadonlyMap<string, UTxO>;
  /** External UTxOs referenced by the partial tx inputs. */
  readonly lookupUTxO?: readonly UTxO[];
  /** Partial tx to balance (fee/change/collateral added). */
  readonly partialTx: Tx;
  readonly builder?: TxBuilder;
}

export type CoverFeeResult =
  | {
      readonly ok: true;
      readonly tx: Tx;
      readonly fee: bigint;
      readonly change: TxOut;
      readonly changeLovelaces: bigint;
      readonly fuelInput: TxOutRef;
      readonly collateralInputs: readonly TxOutRef[];
      readonly inputs: readonly UTxO[];
      readonly txBytes: Uint8Array;
    }
  | { readonly ok: false; readonly error: CoverFeeError };

export function coverFeeErrorToWalletError(error: CoverFeeError): WalletError {
  switch (error.kind) {
    case "ErrNotEnoughFunds":
      return new WalletError(
        "insufficient_funds",
        `not enough funds to cover fee: input ${error.changeError.inputBalance.toString()}, output ${error.changeError.outputBalance.toString()}`,
        { ...error.changeError },
      );
    case "ErrNoFuelUTxOFound":
      return new WalletError("no_fuel_utxo", "no ADA-only fuel UTxO found in wallet");
    case "ErrUnknownInput":
      return new WalletError(
        "unknown_input",
        `partial tx input ${error.input} is not resolvable from lookupUTxO or walletUTxO`,
        { input: error.input },
      );
    case "ErrScriptExecutionFailed":
      return new WalletError(
        "script_execution_failed",
        `script execution failed at ${error.redeemerPointer}: ${error.scriptFailure}`,
        { redeemerPointer: error.redeemerPointer, scriptFailure: error.scriptFailure },
      );
    case "ErrMissingScript":
      return new WalletError(
        "missing_script",
        `missing script ${error.scriptHash} for ${error.purpose}`,
        { scriptHash: error.scriptHash, purpose: error.purpose },
      );
    case "ErrMissingExecutionUnits":
      return new WalletError(
        "missing_execution_units",
        `missing execution units for redeemer ${error.redeemerPointer}`,
        { redeemerPointer: error.redeemerPointer },
      );
  }
}

function sortUtxoRefList(refs: readonly TxOutRef[]): TxOutRef[] {
  const seen = new Set<string>();
  const unique: TxOutRef[] = [];
  for (const ref of refs) {
    const key = utxoKey(ref);
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(ref);
    }
  }
  unique.sort((a, b) => {
    const ak = utxoKey(a);
    const bk = utxoKey(b);
    return compareUtxoRefKey(ak, bk);
  });
  return unique;
}

const HYDRA_FEE_PLACEHOLDER = 10_000_000n;

function languageViewOptsForWitnesses(witnesses: TxWitnessSet): {
  mustHaveV1: boolean;
  mustHaveV2: boolean;
  mustHaveV3: boolean;
} {
  return {
    mustHaveV1: (witnesses.plutusV1Scripts ?? []).length > 0,
    mustHaveV2: (witnesses.plutusV2Scripts ?? []).length > 0,
    mustHaveV3: (witnesses.plutusV3Scripts ?? []).length > 0,
  };
}

/**
 * Haskell `coverFee_`: balance a partial tx with the wallet's fuel UTxO.
 *
 *  1. Fuel = largest ADA-only wallet UTxO (`findFuelUTxO`);
 *  2. newInputs = body.inputs ∪ {fuel}, resolved from lookupUTxO ∪ walletUTxO
 *     (unknown input -> ErrUnknownInput);
 *  3. outputs ensured at min-coin; spending redeemers re-indexed for the
 *     sorted final inputs;
 *  4. scripts estimated on the tx with fuel + fuel-output placeholder
 *     (`validatePhaseTwoVerbose`), producing final ExUnits;
 *  5. script integrity hash computed from adjusted redeemers + used scripts;
 *  6. fee = builder.calcMinFee(costingTx with fee=10_000_000, outputs +
 *     fuel output placeholder) + exUnits fee;
 *  7. change = totalIn - (otherOutputs + fee), must be > 0 and >= min-UTxO,
 *     otherwise ErrNotEnoughFunds ChangeError{inputBalance, outputBalance};
 *  8. collateralInputs = {fuel} (same fuel input; no collateral return, as in
 *     upstream TinyWallet).
 */
export function coverFeeTx(args: CoverFeeArgs): CoverFeeResult {
  const { protocolParams, walletUTxO, partialTx } = args;
  const builder = args.builder ?? newTxBuilder(protocolParams);
  const fuel = findFuelUTxO(walletUTxO);
  if (fuel === null) return { ok: false, error: { kind: "ErrNoFuelUTxOFound" } };
  const fuelKey = utxoKey(fuel.utxoRef);
  const fuelOut = fuel.resolved;
  const fuelRef = fuel.utxoRef;

  const resolvedMap = new Map<string, UTxO>();
  for (const [key, utxo] of walletUTxO) resolvedMap.set(key, utxo);
  for (const utxo of args.lookupUTxO ?? []) {
    const key = utxoKey(utxo.utxoRef);
    if (!resolvedMap.has(key)) resolvedMap.set(key, utxo);
  }

  const initialInputs = partialTx.body.inputs as unknown as readonly UTxO[];
  const initialRefs = initialInputs.map((input) => input.utxoRef);
  const initialKeys = initialRefs.map((ref) => utxoKey(ref));
  const finalRefs = sortUtxoRefList([...initialRefs, fuelRef]);
  const finalKeys = finalRefs.map((ref) => utxoKey(ref));

  const resolvedInputs: UTxO[] = [];
  for (const ref of finalRefs) {
    const key = utxoKey(ref);
    const known = resolvedMap.get(key);
    if (known === undefined) return { ok: false, error: { kind: "ErrUnknownInput", input: key } };
    resolvedInputs.push(new UTxO({ utxoRef: ref, resolved: known.resolved }));
  }

  const rawOutputs = partialTx.body.outputs as unknown as readonly TxOut[];
  const txOuts: TxOut[] = [];
  for (const out of rawOutputs) {
    const minLovelace = builder.getMinimumOutputLovelaces(out);
    if (out.value.lovelaces < minLovelace) {
      const delta = minLovelace - out.value.lovelaces;
      txOuts.push(
        cloneTxOutWithValue(out, Value.add(out.value, Value.lovelaces(delta))),
      );
    } else {
      txOuts.push(out);
    }
  }

  // Redeemers: adjust spending indices for the sorted final input set.
  const originalRedeemers = partialTx.witnesses.redeemers ?? [];
  const adjustedRedeemers: TxRedeemer[] = originalRedeemers.map((rdmr) => {
    if (Number(rdmr.tag) !== Number(TxRedeemerTag.Spend)) return rdmr;
    const oldKey = initialKeys[rdmr.index];
    if (oldKey === undefined) return rdmr;
    const newIndex = finalKeys.indexOf(oldKey);
    if (newIndex < 0) return rdmr;
    return new TxRedeemer({
      tag: rdmr.tag,
      index: newIndex,
      data: rdmr.data,
      execUnits: rdmr.execUnits,
    });
  });

  const fuelUtxo = new UTxO({ utxoRef: fuelRef, resolved: fuelOut });

  // Evaluate scripts with the fuel input included and feeTxOut as placeholder
  // change (exactly Haskell txForEstimation).
  let finalRedeemers = adjustedRedeemers;
  if (adjustedRedeemers.length > 0) {
    const estimationFields = cloneBodyFields(partialTx.body);
    estimationFields.inputs = resolvedInputs;
    estimationFields.outputs = [...txOuts, fuelOut];
    estimationFields.collateralInputs = [fuelUtxo];
    estimationFields.fee = partialTx.body.fee;
    let estimationTx = rebuildTx(
      partialTx,
      makeTxBody(estimationFields),
      cloneWitnessFieldsWithRedeemers(partialTx.witnesses, adjustedRedeemers),
    );
    const opts = languageViewOptsForWitnesses(partialTx.witnesses);
    const hasScripts = opts.mustHaveV1 || opts.mustHaveV2 || opts.mustHaveV3;
    if (hasScripts) {
      estimationTx = builder.overrideTxRedeemers(estimationTx, adjustedRedeemers, opts);
    }
    const results = builder.validatePhaseTwoVerbose(estimationTx);
    const budgets = new Map<string, { mem: bigint; cpu: bigint }>();
    let firstFailure: { pointer: string; failure: string } | undefined;
    for (const result of results) {
      const key = `${Number(result.rdmr.tag)}:${result.rdmr.index}`;
      if (result.failure !== undefined) {
        firstFailure = {
          pointer: key,
          failure:
            typeof result.failure === "string"
              ? result.failure
              : JSON.stringify(result.failure).slice(0, 200),
        };
        break;
      }
      budgets.set(key, {
        mem: BigInt(result.budgetSpent.mem),
        cpu: BigInt(result.budgetSpent.cpu),
      });
    }
    if (firstFailure !== undefined) {
      return {
        ok: false,
        error: {
          kind: "ErrScriptExecutionFailed",
          redeemerPointer: firstFailure.pointer,
          scriptFailure: firstFailure.failure,
        },
      };
    }
    finalRedeemers = adjustedRedeemers.map((rdmr) => {
      const key = `${Number(rdmr.tag)}:${rdmr.index}`;
      const budget = budgets.get(key);
      if (budget === undefined) return rdmr;
      return new TxRedeemer({
        tag: rdmr.tag,
        index: rdmr.index,
        data: rdmr.data,
        execUnits: new ExBudget({ mem: budget.mem, cpu: budget.cpu }),
      });
    });
  }

  const finalWitnesses = cloneWitnessFieldsWithRedeemers(
    partialTx.witnesses,
    finalRedeemers,
  );

  // scriptDataHash from the adjusted redeemers + scripts needed (language views
  // selected from available witness scripts). Only scripts actually needed
  // matter; a simple witness-set mask matches the upstream builder path.
  let scriptDataHash: TxBody["scriptDataHash"] | undefined = partialTx.body.scriptDataHash;
  if (finalRedeemers.length > 0) {
    const opts = languageViewOptsForWitnesses(finalWitnesses);
    const seedFields = cloneBodyFields(partialTx.body);
    seedFields.inputs = resolvedInputs;
    seedFields.outputs = txOuts;
    seedFields.collateralInputs = [fuelUtxo];
    const seedTx = rebuildTx(partialTx, makeTxBody(seedFields), finalWitnesses);
    const withHash = builder.overrideTxRedeemers(seedTx, finalRedeemers, opts);
    scriptDataHash = withHash.body.scriptDataHash;
  }

  const scriptFee = executionUnitsFee(protocolParams, finalRedeemers as unknown as {
    readonly execUnits?: { readonly mem: bigint | number; readonly cpu: bigint | number };
  }[]);

  // Costing tx: outputs + fuel output placeholder, fee 10_000_000.
  const costingFields = cloneBodyFields(partialTx.body);
  costingFields.inputs = resolvedInputs;
  costingFields.outputs = [...txOuts, fuelOut];
  costingFields.fee = HYDRA_FEE_PLACEHOLDER;
  costingFields.collateralInputs = [fuelUtxo];
  if (scriptDataHash !== undefined) costingFields.scriptDataHash = scriptDataHash;
  else delete costingFields.scriptDataHash;
  const costingTx = rebuildTx(
    partialTx,
    makeTxBody(costingFields),
    finalWitnesses,
  );
  const fee = builder.calcMinFee(costingTx) + scriptFee;

  const totalIn = resolvedInputs.reduce((sum, utxo) => sum + utxo.resolved.value.lovelaces, 0n);
  const totalOut =
    txOuts.reduce((sum, out) => sum + out.value.lovelaces, 0n) + fee;
  if (totalIn <= totalOut) {
    return {
      ok: false,
      error: {
        kind: "ErrNotEnoughFunds",
        changeError: { inputBalance: totalIn, outputBalance: totalOut },
      },
    };
  }
  const changeLovelaces = totalIn - totalOut;
  const change = cloneTxOutWithValue(fuelOut, Value.lovelaces(changeLovelaces));
  const minChange = builder.getMinimumOutputLovelaces(change);
  if (changeLovelaces < minChange) {
    return {
      ok: false,
      error: {
        kind: "ErrNotEnoughFunds",
        changeError: { inputBalance: totalIn, outputBalance: totalOut },
      },
    };
  }

  // Final tx: unbalancedBody + change output + fee.
  const finalFields = cloneBodyFields(partialTx.body);
  finalFields.inputs = resolvedInputs;
  finalFields.outputs = [...txOuts, change];
  finalFields.fee = fee;
  finalFields.collateralInputs = [fuelUtxo];
  if (scriptDataHash !== undefined) finalFields.scriptDataHash = scriptDataHash;
  else delete finalFields.scriptDataHash;
  const finalTx = rebuildTx(partialTx, makeTxBody(finalFields), finalWitnesses);
  const txBytes = finalTx.toCborBytes();
  console.log(
    `event=wallet_cover_fee tx_id=${finalTx.body.hash.toString()} inputs=${resolvedInputs.length} ` +
      `fee=${fee.toString()} change=${changeLovelaces.toString()} fuel_input=${fuelKey} ` +
      `collateral_inputs=${1} size=${txBytes.length} ok=true`,
  );
  return {
    ok: true,
    tx: finalTx,
    fee,
    change,
    changeLovelaces,
    fuelInput: fuelRef,
    collateralInputs: [fuelRef],
    inputs: resolvedInputs,
    txBytes,
  };
}

export function coverFeeTxOrThrow(args: CoverFeeArgs): Extract<CoverFeeResult, { ok: true }> {
  const result = coverFeeTx(args);
  if (!result.ok) throw coverFeeErrorToWalletError(result.error);
  return result;
}

// ---------------------------------------------------------------------------
// Self-transfer build with buildooor
// ---------------------------------------------------------------------------

export interface WalletBuildResult {
  /** Balanced unsigned tx. */
  readonly tx: Tx;
  /** Signed tx (wallet VKeyWitness added). */
  readonly signedTx: Tx;
  /** Signed tx CBOR bytes (what goes to LocalTxSubmission). */
  readonly txBytes: Uint8Array;
  /** 32-byte tx id = body hash. */
  readonly txId: Uint8Array;
  readonly fee: bigint;
  readonly txSize: number;
  readonly inputs: readonly UTxO[];
  readonly outputs: readonly TxOut[];
  readonly change: TxOut | undefined;
  readonly changeLovelaces: bigint;
}

export interface BuildSelfTransferArgs {
  readonly wallet: TinyWallet;
  readonly to: Address | string;
  readonly amountLovelaces: bigint;
  readonly protocolParams: ProtocolParameters;
  readonly fee?: bigint;
  readonly builder?: TxBuilder;
}

function addressFromInput(input: Address | string): Address {
  return typeof input === "string" ? Address.fromString(input) : input;
}

/**
 * Build a self-transfer / wallet payment tx: select wallet inputs by
 * deterministic greedy coin selection, let buildooor compute fee + change at
 * the wallet address, enforce the signed-size minimum fee (bump + rebuild when
 * the builder's fee is below the linear+exUnits minimum), sign with the wallet
 * key, and byte-encode.
 */
export function buildWalletPayment(args: BuildSelfTransferArgs): WalletBuildResult {
  const { wallet, protocolParams } = args;
  if (args.amountLovelaces <= 0n) {
    throw new WalletError("invalid_amount", `amount must be > 0, got ${args.amountLovelaces.toString()}`);
  }
  const to = addressFromInput(args.to);
  const builder = args.builder ?? newTxBuilder(protocolParams);
  const candidates = sortCandidates(wallet.getUTxO(), {});
  if (candidates.length === 0) {
    throw new WalletError("insufficient_funds", "wallet has no UTxOs", {
      required: args.amountLovelaces,
      available: 0n,
    });
  }
  const available = candidates.reduce((sum, utxo) => sum + utxo.resolved.value.lovelaces, 0n);
  let lastError: unknown;
  let selected: UTxO[] | undefined;
  let built: Tx | undefined;
  for (let count = 1; count <= candidates.length; count += 1) {
    const prefix = candidates.slice(0, count);
    const prefixTotal = prefix.reduce((sum, utxo) => sum + utxo.resolved.value.lovelaces, 0n);
    if (prefixTotal < args.amountLovelaces) {
      lastError = new WalletError(
        "insufficient_funds",
        `insufficient funds: required ${args.amountLovelaces.toString()} lovelace, available ${available.toString()}`,
        { required: args.amountLovelaces, available: prefixTotal },
      );
      continue;
    }
    try {
      const tx = builder.buildSync({
        inputs: prefix,
        outputs: [{ address: to, value: Value.lovelaces(args.amountLovelaces) }],
        changeAddress: wallet.address,
        ...(args.fee !== undefined ? { fee: args.fee } : {}),
      });
      selected = prefix;
      built = tx;
      break;
    } catch (err) {
      lastError = err;
    }
  }
  if (built === undefined || selected === undefined) {
    const message =
      lastError instanceof Error ? lastError.message : lastError === undefined ? "no build attempt" : String(lastError);
    throw new WalletError(
      "insufficient_funds",
      `insufficient funds to build payment of ${args.amountLovelaces.toString()} lovelace: ${message}`,
      { required: args.amountLovelaces, available },
    );
  }
  let tx = built;
  let signedTx = wallet.sign(tx);
  let signedBytes = signedTx.toCborBytes();
  const scriptFee = executionUnitsFee(
    protocolParams,
    (tx.witnesses.redeemers ?? []) as unknown as {
      readonly execUnits?: { readonly mem: bigint | number; readonly cpu: bigint | number };
    }[],
  );
  const minFeeForSize = (size: number): bigint =>
    BigInt(size) * BigInt(protocolParams.txFeePerByte ?? 0) +
    BigInt(protocolParams.txFeeFixed ?? 0) +
    scriptFee;
  for (let attempt = 0; attempt < 4; attempt += 1) {
    const minimum = minFeeForSize(signedBytes.length);
    if (tx.body.fee >= minimum) break;
    const nextFee = minimum + 1n;
    tx = builder.buildSync({
      inputs: selected,
      outputs: [{ address: to, value: Value.lovelaces(args.amountLovelaces) }],
      changeAddress: wallet.address,
      fee: nextFee,
    });
    signedTx = wallet.sign(tx);
    signedBytes = signedTx.toCborBytes();
  }
  const finalMinimum = minFeeForSize(signedBytes.length);
  if (tx.body.fee < finalMinimum) {
    throw new WalletError(
      "build_failed",
      `fee ${tx.body.fee.toString()} below minimum ${finalMinimum.toString()} after rebuilds (size ${signedBytes.length})`,
      { fee: tx.body.fee, minimum: finalMinimum, size: signedBytes.length },
    );
  }
  const maxTxSize = BigInt(protocolParams.maxTxSize ?? 0);
  if (maxTxSize > 0n && BigInt(signedBytes.length) > maxTxSize) {
    throw new WalletError(
      "tx_too_large",
      `tx size ${signedBytes.length} exceeds maxTxSize ${maxTxSize.toString()}`,
      { size: signedBytes.length, maxTxSize },
    );
  }
  const outputs = tx.body.outputs as unknown as readonly TxOut[];
  const change = outputs[outputs.length - 1];
  const requestedCount = 1;
  const changeOut = outputs.length > requestedCount ? change : undefined;
  const txId = new Uint8Array(tx.body.hash.toBuffer());
  console.log(
    `event=wallet_build_transfer tx_id=${bytesToHex(txId)} inputs=${selected.length} ` +
      `fee=${tx.body.fee.toString()} change=${changeOut?.value.lovelaces.toString() ?? "0"} ` +
      `size=${signedBytes.length} ok=true`,
  );
  return {
    tx,
    signedTx,
    txBytes: signedBytes,
    txId,
    fee: tx.body.fee,
    txSize: signedBytes.length,
    inputs: selected,
    outputs,
    change: changeOut,
    changeLovelaces: changeOut?.value.lovelaces ?? 0n,
  };
}

export type BuildSelfTransferResult = WalletBuildResult;

// ---------------------------------------------------------------------------
// TinyWallet (stateful tracker + signer)
// ---------------------------------------------------------------------------

export interface TinyWalletOptions {
  readonly network: WalletNetwork;
  readonly signingKey: Uint8Array | string;
  readonly verificationKey?: Uint8Array | string;
  readonly initialUtxos?: readonly UTxO[];
  readonly initialPoint?: ChainPoint;
  readonly initialSystemStartMs?: bigint;
  /** Wallet info query used by `reset()` (Haskell initialize/queryWalletInfo). */
  readonly queryWalletInfo?: () => Promise<WalletInfoOnChain>;
  /** L1 pparams query used by `getPParams()` (Haskell querySomePParams). */
  readonly queryPParams?: () => Promise<ProtocolParameters>;
  /** Logger sink; defaults to console.log. */
  readonly logger?: (line: string) => void;
}

export interface WalletSnapshot {
  readonly point: ChainPoint;
  readonly utxos: Map<string, UTxO>;
}

function compareWalletPoints(a: ChainPoint, b: ChainPoint): number {
  const as = chainPointSlot(a);
  const bs = chainPointSlot(b);
  if (as !== bs) return as < bs ? -1 : 1;
  if (a.kind !== "ChainPoint" || b.kind !== "ChainPoint") return 0;
  for (let i = 0; i < Math.min(a.hash.length, b.hash.length); i += 1) {
    if (a.hash[i] !== b.hash[i]) return (a.hash[i] ?? 0) < (b.hash[i] ?? 0) ? -1 : 1;
  }
  if (a.hash.length !== b.hash.length) return a.hash.length < b.hash.length ? -1 : 1;
  return 0;
}

function pointLabel(point: ChainPoint): string {
  return point.kind === "ChainPointAtGenesis" ? "genesis" : `slot_${point.slot.toString()}`;
}

/**
 * TinyWallet: single-address wallet for the cardano signing key.
 *
 * Tracks wallet UTxOs across chain-sync updates (roll-forward + rollback
 * snapshots), exposes the seed/fuel input (largest ADA-only), signs with the
 * cardano key, and balances partial txs with `coverFeeTx`.
 */
export class TinyWallet {
  readonly network: WalletNetwork;
  readonly keyPair: WalletKeyPair;
  readonly address: Address;
  private readonly queryWalletInfo: (() => Promise<WalletInfoOnChain>) | undefined;
  private readonly queryPParamsFn: (() => Promise<ProtocolParameters>) | undefined;
  private readonly log: (line: string) => void;
  private utxos: Map<string, UTxO>;
  private tip: ChainPoint;
  private systemStartPosixMs: bigint;
  private initialSnapshot: WalletSnapshot;
  private history: WalletSnapshot[];

  constructor(options: TinyWalletOptions) {
    this.network = options.network;
    this.keyPair = deriveWalletKeyPair(options.signingKey, options.verificationKey);
    this.address = walletAddress(options.network, this.keyPair.keyHash);
    this.queryWalletInfo = options.queryWalletInfo;
    this.queryPParamsFn = options.queryPParams;
    this.log = options.logger ?? ((line) => console.log(line));
    this.utxos = walletUTxOMap(options.initialUtxos ?? []);
    this.tip = options.initialPoint ?? chainPointAtGenesis;
    this.systemStartPosixMs = options.initialSystemStartMs ?? 0n;
    this.initialSnapshot = { point: this.tip, utxos: new Map(this.utxos) };
    this.history = [this.initialSnapshot];
  }

  /** Wallet UTxO map (`Map<TxInKey, UTxO>`); read-only view. */
  getUTxO(): ReadonlyMap<string, UTxO> {
    return this.utxos;
  }

  getUTxOList(): UTxO[] {
    return [...this.utxos.values()];
  }

  /** Haskell `getSeedInput`: `fmap fromLedgerTxIn . findFuelUTxO`. */
  getSeedInput(): TxOutRef | null {
    const fuel = findFuelUTxO(this.utxos);
    return fuel === null ? null : fuel.utxoRef;
  }

  /** The fuel UTxO itself (largest ADA-only) or null. */
  getFuelUTxO(): UTxO | null {
    return findFuelUTxO(this.utxos);
  }

  getTip(): ChainPoint {
    return this.tip;
  }

  getSystemStartPosixMs(): bigint {
    return this.systemStartPosixMs;
  }

  /** Haskell `sign`: add the cardano wallet witness. */
  sign(tx: Tx): Tx {
    return signTxWithWalletKey(tx, this.keyPair);
  }

  /** Haskell `coverFee`: balance a partial tx with the wallet fuel input. */
  coverFee(
    protocolParams: ProtocolParameters,
    lookupUTxO: readonly UTxO[],
    partialTx: Tx,
  ): CoverFeeResult {
    return coverFeeTx({
      protocolParams,
      walletUTxO: this.utxos,
      lookupUTxO,
      partialTx,
    });
  }

  /** Haskell `isTxWithinSizeLimits`: serialized tx bytes <= pparams.maxTxSize. */
  isTxWithinSizeLimits(protocolParams: ProtocolParameters, tx: Tx): boolean {
    const max = BigInt(protocolParams.maxTxSize ?? 0);
    if (max <= 0n) return true;
    return BigInt(tx.toCborBytes().length) <= max;
  }

  /** Haskell `getPParams`: query current L1 params through the configured callback. */
  async getPParams(): Promise<ProtocolParameters> {
    if (this.queryPParamsFn === undefined) {
      throw new WalletError("missing_protocol_params", "no protocol parameter query configured");
    }
    return this.queryPParamsFn();
  }

  /** Haskell `reset` / initialize: replace state from the configured chain query. */
  async reset(): Promise<void> {
    if (this.queryWalletInfo === undefined) {
      throw new WalletError("missing_protocol_params", "no wallet info query configured for reset");
    }
    this.log(`event=wallet_begin_initialize`);
    const info = await this.queryWalletInfo();
    this.loadInfo(info, "initialize");
  }

  loadInfo(info: WalletInfoOnChain, label = "load_info"): void {
    this.utxos = new Map(info.walletUTxO);
    this.tip = info.tip;
    this.systemStartPosixMs = info.systemStartPosixMs;
    this.initialSnapshot = { point: this.tip, utxos: new Map(this.utxos) };
    this.history = [this.initialSnapshot];
    this.log(
      `event=wallet_end_${label} utxos=${this.utxos.size} tip=${pointLabel(this.tip)} ` +
        `system_start_ms=${this.systemStartPosixMs.toString()} ok=true`,
    );
  }

  /**
   * Haskell `update`: apply a block's txs. Skips when `point < tip`; otherwise
   * applies `applyTxs` to the tracked set, moves the tip and records a
   * rollback snapshot for this block.
   */
  update(point: ChainPoint, txs: readonly WalletTx[]): ReadonlyMap<string, UTxO> {
    if (compareWalletPoints(point, this.tip) < 0) {
      this.log(`event=wallet_skip_update point=${pointLabel(point)} tip=${pointLabel(this.tip)} ok=true`);
      return this.utxos;
    }
    this.log(`event=wallet_begin_update point=${pointLabel(point)} txs=${txs.length}`);
    const next = applyTxs(txs, this.address, this.utxos);
    this.utxos = next;
    this.tip = point;
    this.history.push({ point, utxos: new Map(next) });
    this.log(
      `event=wallet_end_update point=${pointLabel(point)} utxos=${this.utxos.size} txs=${txs.length} ok=true`,
    );
    return this.utxos;
  }

  /** Decode raw block bytes (Conway/Dijkstra) and apply them at `point`. */
  updateFromBlockBytes(
    point: ChainPoint,
    blockBytes: Uint8Array,
    era?: Era,
  ): { readonly block: DecodedWalletBlock; readonly utxos: ReadonlyMap<string, UTxO> } {
    const block = decodeWalletBlockTxs(blockBytes, era);
    const utxos = this.update(point, block.txs);
    return { block, utxos };
  }

  /**
   * Handle a chain-sync `RollBackward point`: drop snapshots from blocks newer
   * than the rollback slot, restore the newest remaining snapshot (or the
   * initial snapshot when none remains), remove rolled-back outputs from the
   * wallet set, and move the tip to `point`.
   */
  rollback(point: ChainPoint): ReadonlyMap<string, UTxO> {
    const rollbackSlot = chainPointSlot(point);
    const kept = this.history.filter((snapshot) => chainPointSlot(snapshot.point) <= rollbackSlot);
    const restored = kept[kept.length - 1] ?? this.initialSnapshot;
    this.history = kept.length > 0 ? kept : [this.initialSnapshot];
    this.utxos = new Map(restored.utxos);
    this.tip = point;
    this.log(
      `event=wallet_rollback point=${pointLabel(point)} restored=${pointLabel(restored.point)} ` +
        `utxos=${this.utxos.size} ok=true`,
    );
    return this.utxos;
  }
}

/** Async constructor: build TinyWallet and run `initialize` when a query is set. */
export async function newTinyWallet(options: TinyWalletOptions): Promise<TinyWallet> {
  const wallet = new TinyWallet(options);
  if (options.queryWalletInfo !== undefined) {
    await wallet.reset();
  }
  return wallet;
}

// ---------------------------------------------------------------------------
// Submission through LocalTxSubmission
// ---------------------------------------------------------------------------

export interface SubmitWalletTxOptions {
  readonly era?: L1Era;
  readonly timeoutMs?: number;
}

export function l1TxFromSignedWalletTx(signedTx: Tx, era: L1Era = "conway"): L1Tx {
  return {
    era,
    txBytes: signedTx.toCborBytes(),
    txId: new Uint8Array(signedTx.body.hash.toBuffer()),
  };
}

/**
 * Submit a wallet-signed tx via slice-39 `submitNodeTx` (LocalTxSubmission
 * `[0,[era,#6.24(txBytes)]]` with Accepted / Rejected / RebuildRequired
 * mapping). Logs one `event=wallet_submit` line with the outcome.
 */
export async function submitWalletTx(
  client: N2cClient,
  signedTx: Tx,
  options: SubmitWalletTxOptions = {},
): Promise<SubmissionResult> {
  const era = options.era ?? "conway";
  const l1 = l1TxFromSignedWalletTx(signedTx, era);
  const txIdHex = bytesToHex(l1.txId);
  let result: SubmissionResult;
  try {
    result = await submitNodeTx(
      client,
      l1,
      options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs },
    );
  } catch (err) {
    console.log(
      `event=wallet_submit tx_id=${txIdHex} era=${era} accepted=false status=error ok=false ` +
        `reason=${err instanceof Error ? err.message.replace(/\s+/g, "_") : "unknown"}`,
    );
    throw err;
  }
  const accepted = result.kind === "Accepted";
  console.log(
    `event=wallet_submit tx_id=${txIdHex} era=${era} accepted=${accepted ? "true" : "false"} ` +
      `status=${result.kind} bytes=${l1.txBytes.length} ok=${accepted ? "true" : "false"}`,
  );
  return result;
}

// ---------------------------------------------------------------------------
// Smoke: submit + observe one self-transfer on a live node (env-gated)
// ---------------------------------------------------------------------------

export interface WalletSmokeOptions {
  readonly socketPath: string;
  readonly networkMagic: number;
  readonly nodeLabel: string;
  readonly timeoutMs: number;
  readonly inclusionTimeoutMs: number;
  readonly signingKeyFile?: string;
  readonly signingKeyHex?: string;
  readonly verificationKeyFile?: string;
  readonly network: WalletNetwork;
  readonly amountLovelaces: bigint;
}

export interface WalletSmokeResult {
  readonly txId: string;
  readonly submitted: true;
  readonly included: boolean;
  readonly observedVia: "block" | "mempool";
  readonly slot?: string;
}

function formatWalletSmokeSkip(nodeLabel: string, reason: string): string {
  return `event=wallet_smoke node=${nodeLabel} skip=true ok=true reason=${reason}`;
}

function resolveSmokeKey(options: WalletSmokeOptions): {
  readonly signingKey: Uint8Array;
  readonly verificationKey?: Uint8Array;
} {
  if (options.signingKeyFile !== undefined) {
    const key = readCardanoKeyFile(options.signingKeyFile, "signing");
    let verificationKey: Uint8Array | undefined = key.verificationKey;
    if (options.verificationKeyFile !== undefined) {
      const vk = readCardanoKeyFile(options.verificationKeyFile, "verification");
      verificationKey = vk.verificationKey;
    }
    return { signingKey: key.rawBytes, verificationKey };
  }
  if (options.signingKeyHex !== undefined) {
    const signingKey = asBytes(options.signingKeyHex, "signingKeyHex");
    let verificationKey: Uint8Array | undefined;
    if (options.verificationKeyFile !== undefined) {
      const vk = readCardanoKeyFile(options.verificationKeyFile, "verification");
      verificationKey = vk.verificationKey;
    }
    return { signingKey, ...(verificationKey !== undefined ? { verificationKey } : {}) };
  }
  throw new WalletError(
    "invalid_key",
    "wallet smoke requires N2C_WALLET_SIGNING_KEY (file) or N2C_WALLET_SIGNING_KEY_HEX",
  );
}

/**
 * Live smoke: connect to the node, query wallet UTxOs / pparams via LSQ, build
 * and sign a self-transfer tx, submit via LocalTxSubmission, then observe the
 * tx either in a rolled-forward block (chain sync) or in the mempool
 * (LocalTxMonitor) before the inclusion timeout.
 */
export async function runWalletSmoke(options: WalletSmokeOptions): Promise<WalletSmokeResult> {
  const key = resolveSmokeKey(options);
  const wallet = new TinyWallet({
    network: options.network,
    signingKey: key.signingKey,
    ...(key.verificationKey !== undefined ? { verificationKey: key.verificationKey } : {}),
  });
  let client: N2cClient;
  try {
    client = await N2cClient.connect({
      socketPath: options.socketPath,
      networkMagic: options.networkMagic,
      nodeLabel: options.nodeLabel,
      timeoutMs: options.timeoutMs,
    });
  } catch (err) {
    console.log(
      `event=wallet_smoke node=${options.nodeLabel} stage=connect skip=false ok=false ` +
        `reason=${err instanceof Error ? err.message.replace(/\s+/g, "_") : "unknown"}`,
    );
    throw err;
  }
  try {
    const era = await client.queryCurrentEra({ timeoutMs: options.timeoutMs });
    const { protocolParams } = await queryWalletProtocolParameters(client, {
      era,
      timeoutMs: options.timeoutMs,
    });
    const utxos = await queryWalletUtxosFromChain(client, wallet.address, {
      era,
      timeoutMs: options.timeoutMs,
    });
    wallet.loadInfo({
      walletUTxO: walletUTxOMap(utxos),
      systemStartPosixMs: (await client.querySystemStart({ timeoutMs: options.timeoutMs })).posixMs,
      tip: toChainPoint(await client.queryChainPoint({ timeoutMs: options.timeoutMs })),
    }, "smoke_initialize");
    const spendable = wallet
      .getUTxOList()
      .filter(isAdaOnlyUTxO)
      .reduce((sum, utxo) => sum + utxo.resolved.value.lovelaces, 0n);
    if (spendable <= options.amountLovelaces) {
      throw new WalletError(
        "insufficient_funds",
        `wallet ${wallet.address.toString()} has ${spendable.toString()} lovelace, ` +
          `cannot self-transfer ${options.amountLovelaces.toString()}`,
        { required: options.amountLovelaces, available: spendable },
      );
    }
    const prefix = toChainPoint(await client.queryChainPoint({ timeoutMs: options.timeoutMs }));
    let built: WalletBuildResult;
    try {
      built = buildWalletPayment({
        wallet,
        to: wallet.address,
        amountLovelaces: options.amountLovelaces,
        protocolParams,
      });
    } catch (err) {
      console.log(
        `event=wallet_smoke node=${options.nodeLabel} stage=build skip=false ok=false ` +
          `reason=${err instanceof Error ? err.message.replace(/\s+/g, "_") : "unknown"}`,
      );
      throw err;
    }
    const submitEra: L1Era = era === 7 ? "dijkstra" : "conway";
    if (submitEra === "dijkstra") {
      throw new WalletError(
        "build_failed",
        `node current era is Dijkstra (${era}); wallet smoke builds Conway txs only`,
      );
    }
    const submitted = await submitWalletTx(client, built.signedTx, {
      era: submitEra,
      timeoutMs: options.timeoutMs,
    });
    if (submitted.kind !== "Accepted") {
      const detail =
        submitted.kind === "Rejected" && submitted.error.kind === "FailedToPostTx"
          ? submitted.error.failureReason
          : submitted.kind;
      console.log(
        `event=wallet_smoke node=${options.nodeLabel} tx_id=${bytesToHex(built.txId)} ` +
          `stage=submit skip=false ok=false status=${submitted.kind} reason=${String(detail).replace(/\s+/g, "_")}`,
      );
      throw new WalletError("build_failed", `LocalTxSubmission not accepted: ${submitted.kind} ${String(detail)}`);
    }

    // Observe: first try chain-sync inclusion, then fall back to mempool.
    const inclusionDeadline = Date.now() + options.inclusionTimeoutMs;
    let included = false;
    let slot: string | undefined;
    try {
      const intersect = await client.chainSyncFindIntersect(
        [pointToSpec(prefix.kind === "ChainPointAtGenesis" ? "origin" : { slot: prefix.slot, hash: prefix.hash })],
        { timeoutMs: options.timeoutMs },
      );
      if (intersect.found) {
        while (Date.now() < inclusionDeadline && !included) {
          const remaining = Math.max(100, inclusionDeadline - Date.now());
          let next;
          try {
            next = await client.chainSyncRequestNext({ timeoutMs: remaining });
          } catch (err) {
            if (err instanceof Error && (err.name === "N2cTimeoutError" || err.message.includes("timeout"))) {
              break;
            }
            throw err;
          }
          if (next.kind === "rollForward") {
            if (next.blockBytes !== undefined && next.blockBytes !== null) {
              const block = decodeWalletBlockTxs(next.blockBytes);
              const blockPoint =
                next.tip.point === "origin"
                  ? chainPointAtGenesis
                  : chainPoint(next.tip.point.slot, new Uint8Array(next.tip.point.hash ?? new Uint8Array(32)));
              wallet.update(blockPoint, block.txs);
              const wanted = bytesToHex(built.txId);
              const found = block.txs.some((tx) => bytesToHex(txIdBytes(tx)) === wanted);
              if (found) {
                included = true;
                slot = block.slot.toString();
              }
            }
          }
        }
      }
    } catch (err) {
      console.log(
        `event=wallet_smoke node=${options.nodeLabel} tx_id=${bytesToHex(built.txId)} ` +
          `stage=observe_block skip=false ok=false reason=${err instanceof Error ? err.message.replace(/\s+/g, "_") : "unknown"}`,
      );
    }

    let observedVia: "block" | "mempool" = "block";
    if (!included) {
      // LocalTxMonitor: observe the submitted tx in the mempool snapshot.
      // Scan NextTx (HasTx reply handling on devnet nodes closes the socket)
      // and match the submitted tx by bytes or tx id.
      let observed = false;
      await client.txMonitorAcquire({ timeoutMs: options.timeoutMs });
      try {
        for (let index = 0; index < 256; index += 1) {
          const nextTx = await client.txMonitorNextTx({ timeoutMs: options.timeoutMs });
          if (nextTx.txBytes === null || nextTx.txBytes === undefined) break;
          const candidate = nextTx.txBytes;
          if (
            candidate.length === built.txBytes.length &&
            candidate.every((byte, i) => byte === built.txBytes[i])
          ) {
            observed = true;
            break;
          }
          try {
            const idHex =
              nextTx.era === 7
                ? bytesToHex(DijkstraTx.hashTxBytes(candidate))
                : bytesToHex(Tx.fromCbor(candidate).body.hash.toBuffer());
            if (idHex === bytesToHex(built.txId)) {
              observed = true;
              break;
            }
          } catch {
            // undecodable mempool entry: keep scanning
          }
        }
      } finally {
        await client.txMonitorRelease();
        await client.txMonitorDone();
      }
      if (observed) {
        observedVia = "mempool";
      } else {
        console.log(
          `event=wallet_smoke node=${options.nodeLabel} tx_id=${bytesToHex(built.txId)} ` +
            `stage=observe skip=false ok=false reason=not_included_or_mempool`,
        );
        throw new WalletError(
          "build_failed",
          `tx ${bytesToHex(built.txId)} submitted but not observed on chain or in mempool within timeout`,
        );
      }
    }

    const txIdHex = bytesToHex(built.txId);
    console.log(
      `event=wallet_smoke node=${options.nodeLabel} tx_id=${txIdHex} inputs=${built.inputs.length} ` +
        `fee=${built.fee.toString()} change=${built.changeLovelaces.toString()} ` +
        `submitted=true included=${included ? "true" : "false"} observed_via=${observedVia} ` +
        `${slot === undefined ? "" : `slot=${slot} `}ok=true`,
    );
    return {
      txId: txIdHex,
      submitted: true,
      included,
      observedVia,
      ...(slot === undefined ? {} : { slot }),
    };
  } finally {
    client.close();
  }
}

// ---------------------------------------------------------------------------
// CLI smoke entrypoint (bun src/chain/direct/wallet.ts --smoke)
// ---------------------------------------------------------------------------

export interface ParsedWalletSmokeArgs {
  readonly smoke: boolean;
  readonly socketPath?: string;
  readonly networkMagic?: number;
  readonly nodeLabel?: string;
  readonly timeoutMs?: number;
  readonly inclusionTimeoutMs?: number;
  readonly signingKeyFile?: string;
  readonly signingKeyHex?: string;
  readonly verificationKeyFile?: string;
  readonly network?: WalletNetwork;
  readonly amountLovelaces?: bigint;
  readonly help: boolean;
}

function parseIntegerArg(value: string, what: string): number {
  if (!/^[0-9]+$/.test(value)) {
    throw new WalletError("build_failed", `invalid ${what}: expected unsigned integer, got "${value}"`);
  }
  return Number(value);
}

function parseWalletSmokeCli(argv: readonly string[]): ParsedWalletSmokeArgs {
  let smoke = false;
  let help = false;
  let socketPath: string | undefined;
  let networkMagic: number | undefined;
  let nodeLabel: string | undefined;
  let timeoutMs: number | undefined;
  let inclusionTimeoutMs: number | undefined;
  let signingKeyFile: string | undefined;
  let signingKeyHex: string | undefined;
  let verificationKeyFile: string | undefined;
  let network: WalletNetwork | undefined;
  let amountLovelaces: bigint | undefined;
  let i = 0;
  while (i < argv.length) {
    const arg = argv[i];
    const next = (): string => {
      const value = argv[i + 1];
      if (value === undefined) throw new WalletError("build_failed", `missing value for ${String(arg)}`);
      i += 1;
      return value;
    };
    switch (arg) {
      case "--smoke":
        smoke = true;
        break;
      case "--help":
      case "-h":
        help = true;
        break;
      case "--socket":
        socketPath = next();
        break;
      case "--magic":
        networkMagic = parseIntegerArg(next(), "--magic");
        break;
      case "--node":
        nodeLabel = next();
        break;
      case "--timeout-ms":
        timeoutMs = parseIntegerArg(next(), "--timeout-ms");
        break;
      case "--inclusion-timeout-ms":
        inclusionTimeoutMs = parseIntegerArg(next(), "--inclusion-timeout-ms");
        break;
      case "--signing-key":
        signingKeyFile = next();
        break;
      case "--signing-key-hex":
        signingKeyHex = next();
        break;
      case "--verification-key":
        verificationKeyFile = next();
        break;
      case "--network": {
        const value = next();
        if (value !== "mainnet" && value !== "testnet") {
          throw new WalletError("build_failed", `invalid --network: "${value}" (expected mainnet|testnet)`);
        }
        network = value;
        break;
      }
      case "--amount-lovelaces": {
        const value = next();
        if (!/^[0-9]+$/.test(value)) {
          throw new WalletError("build_failed", `invalid --amount-lovelaces: "${value}"`);
        }
        amountLovelaces = BigInt(value);
        break;
      }
      default:
        throw new WalletError("build_failed", `unknown argument: ${String(arg)}`);
    }
    i += 1;
  }
  return {
    smoke,
    ...(socketPath !== undefined ? { socketPath } : {}),
    ...(networkMagic !== undefined ? { networkMagic } : {}),
    ...(nodeLabel !== undefined ? { nodeLabel } : {}),
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    ...(inclusionTimeoutMs !== undefined ? { inclusionTimeoutMs } : {}),
    ...(signingKeyFile !== undefined ? { signingKeyFile } : {}),
    ...(signingKeyHex !== undefined ? { signingKeyHex } : {}),
    ...(verificationKeyFile !== undefined ? { verificationKeyFile } : {}),
    ...(network !== undefined ? { network } : {}),
    ...(amountLovelaces !== undefined ? { amountLovelaces } : {}),
    help,
  };
}

const WALLET_SMOKE_USAGE =
  "Usage: bun src/chain/direct/wallet.ts --smoke [--socket PATH] [--magic N] [--node LABEL] " +
  "[--timeout-ms N] [--signing-key FILE | --signing-key-hex HEX] [--network mainnet|testnet] " +
  "[--amount-lovelaces N]\n" +
  "Env fallback: N2C_SOCKET, NETWORK_MAGIC, N2C_NODE, N2C_TIMEOUT_MS, N2C_WALLET_TIMEOUT_MS, " +
  "N2C_WALLET_SIGNING_KEY, N2C_WALLET_SIGNING_KEY_HEX, N2C_WALLET_VERIFICATION_KEY, " +
  "N2C_WALLET_NETWORK, N2C_WALLET_AMOUNT_LOVELACES. Without N2C_SOCKET the smoke prints a " +
  "named skip (reason=no_n2c_socket) and exits 0.";

function envString(name: string): string | undefined {
  const value = process.env[name];
  return value === undefined || value === "" ? undefined : value;
}

function envInteger(name: string): number | undefined {
  const value = envString(name);
  if (value === undefined) return undefined;
  if (!/^[0-9]+$/.test(value)) {
    throw new WalletError("build_failed", `invalid env ${name}: "${value}"`);
  }
  return Number(value);
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  let parsed: ParsedWalletSmokeArgs;
  try {
    parsed = parseWalletSmokeCli(argv);
  } catch (err) {
    console.log(
      `event=wallet_smoke node=${envString("N2C_NODE") ?? "node"} skip=true ok=false ` +
        `reason=${err instanceof Error ? err.message.replace(/\s+/g, "_") : "invalid_args"}`,
    );
    console.error(WALLET_SMOKE_USAGE);
    return 2;
  }
  if (parsed.help || !parsed.smoke) {
    console.log(WALLET_SMOKE_USAGE);
    return 0;
  }
  const nodeLabel = parsed.nodeLabel ?? envString("N2C_NODE") ?? "node";
  const socketPath = parsed.socketPath ?? envString("N2C_SOCKET");
  if (socketPath === undefined) {
    console.log(formatWalletSmokeSkip(nodeLabel, "no_n2c_socket"));
    return 0;
  }
  let options: WalletSmokeOptions;
  try {
    const magicValue = parsed.networkMagic ?? envInteger("NETWORK_MAGIC");
    if (magicValue === undefined) {
      console.log(
        `event=wallet_smoke node=${nodeLabel} skip=false ok=false reason=missing_network_magic`,
      );
      return 2;
    }
    const timeoutMs = parsed.timeoutMs ?? envInteger("N2C_TIMEOUT_MS") ?? 5000;
    const inclusionTimeoutMs =
      parsed.inclusionTimeoutMs ?? envInteger("N2C_WALLET_TIMEOUT_MS") ?? 6000;
    const signingKeyFile = parsed.signingKeyFile ?? envString("N2C_WALLET_SIGNING_KEY");
    const signingKeyHex = parsed.signingKeyHex ?? envString("N2C_WALLET_SIGNING_KEY_HEX");
    if (signingKeyFile === undefined && signingKeyHex === undefined) {
      console.log(
        `event=wallet_smoke node=${nodeLabel} skip=false ok=false reason=missing_wallet_signing_key`,
      );
      return 2;
    }
    const verificationKeyFile =
      parsed.verificationKeyFile ?? envString("N2C_WALLET_VERIFICATION_KEY");
    const networkValue = parsed.network ?? envString("N2C_WALLET_NETWORK") ?? "testnet";
    if (networkValue !== "mainnet" && networkValue !== "testnet") {
      console.log(
        `event=wallet_smoke node=${nodeLabel} skip=false ok=false reason=invalid_wallet_network`,
      );
      return 2;
    }
    const amountValue =
      parsed.amountLovelaces ?? (envString("N2C_WALLET_AMOUNT_LOVELACES") === undefined
        ? 2_000_000n
        : BigInt(envString("N2C_WALLET_AMOUNT_LOVELACES") as string));
    options = {
      socketPath,
      networkMagic: magicValue,
      nodeLabel,
      timeoutMs,
      inclusionTimeoutMs,
      ...(signingKeyFile !== undefined ? { signingKeyFile } : {}),
      ...(signingKeyHex !== undefined ? { signingKeyHex } : {}),
      ...(verificationKeyFile !== undefined ? { verificationKeyFile } : {}),
      network: networkValue,
      amountLovelaces: amountValue,
    };
  } catch (err) {
    console.log(
      `event=wallet_smoke node=${nodeLabel} skip=false ok=false ` +
        `reason=${err instanceof Error ? err.message.replace(/\s+/g, "_") : "invalid_env"}`,
    );
    return 2;
  }
  try {
    await runWalletSmoke(options);
    return 0;
  } catch (err) {
    console.log(
      `event=wallet_smoke node=${nodeLabel} skip=false ok=false ` +
        `reason=${err instanceof Error ? err.message.replace(/\s+/g, "_") : "unknown"}`,
    );
    return 1;
  }
}

if (import.meta.main) {
  const code = await main();
  process.exit(code);
}
