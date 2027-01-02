/**
 * Hydra head parameters / on-chain datums + buildooor protocol parameter mapping (slice 15).
 *
 * Ports the off-chain -> on-chain parameter conversions used by
 * `hydra-tx/src/Hydra/Tx/Init.hs` at pinned commit
 * cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0):
 *
 *  - `Hydra.Tx.Party.partyToChain`: `Party { vkey :: 32 bytes }` -> `DataB` (raw vkey bytes);
 *  - `Hydra.Tx.OnChainId`: participant asset name bytes (cardano payment key hash =
 *    blake2b_224(vkey), 28 bytes; the asset name is `onChainIdToAssetName` = raw bytes);
 *  - `Hydra.Tx.ContestationPeriod.toChain`: seconds -> milliseconds (`truncate (s * 1000)`);
 *    `fromChain` accepts only a positive whole number of seconds;
 *  - `Hydra.Tx.DepositPeriod.toChain`: NominalDiffTime seconds -> milliseconds;
 *    the wire HeadParameters stores picoseconds, so datum ms = truncate(ps / 1e9)
 *    (sub-millisecond precision is rejected by the smart constructor upstream, and
 *    our `depositPeriodFromChainMs` returns the wire picosecond form again);
 *  - `Hydra.Contract.HeadState.OpenDatum` / `ClosedDatum` Plutus Data constructor field order
 *    (the `makeIsDataIndexed` instance numbers State Open=0, Closed=1).
 *
 * Also maps slice 10's ledger-ts `ProtocolParameters` to buildooor's
 * `TxBuilderProtocolParams` for L1 tx construction. The L1 tx uses the *unadjusted*
 * protocol parameters (real utxoCostPerByte 4310 etc; Hydra's zeroed L2 params are
 * only for `applyTx`), so callers pass the slice-10 `mapProtocolParametersJson`
 * result without `applyHydraLedgerAdjustments`.
 */
import { CborPositiveRational } from "@harmoniclabs/cbor";
import { blake2b_224 } from "@harmoniclabs/crypto";
import { DataConstr, DataB, DataI, type Data } from "@harmoniclabs/plutus-data";
import type { ProtocolParameters } from "@harmoniclabs/cardano-ledger-ts";
import { TxBuilder, toCostModelV3 } from "@harmoniclabs/buildooor";
import { bytesToHex, hexToBytes, Party } from "../crypto/hydraKeys";
import type { HeadParameters } from "../wire/headTypes";

/** Maximum Cardano asset-name length (`unsafeAssetName` rejects >32 bytes). */
export const MAX_ASSET_NAME_BYTES = 32;

/** Hydra on-chain participant id (`Hydra.Tx.OnChainId.UnsafeOnChainId ByteString`). */
export class OnChainId {
  readonly bytes: Uint8Array;

  constructor(bytes: Uint8Array) {
    if (!(bytes instanceof Uint8Array) || bytes.length === 0 || bytes.length > MAX_ASSET_NAME_BYTES) {
      throw new TypeError(
        `OnChainId: expected 1..${MAX_ASSET_NAME_BYTES} raw bytes, got ${bytes instanceof Uint8Array ? bytes.length : typeof bytes}`,
      );
    }
    this.bytes = new Uint8Array(bytes);
  }

  static fromBytes(bytes: Uint8Array): OnChainId {
    return new OnChainId(bytes);
  }

  static fromHex(hex: string): OnChainId {
    return new OnChainId(hexToBytes(hex, "OnChainId"));
  }

  /** Haskell `verificationKeyToOnChainId`: `blake2b_224(vkey)` (Cardano key hash). */
  static fromParty(party: Party): OnChainId {
    return new OnChainId(new Uint8Array(blake2b_224(hexToBytes(party.vkey, "Party.vkey"))));
  }

  static fromAssetName(assetName: Uint8Array): OnChainId {
    return new OnChainId(assetName);
  }

  toHex(): string {
    return bytesToHex(this.bytes);
  }

  /** `onChainIdToAssetName`: the raw OnChainId bytes as the token asset name. */
  toAssetName(): Uint8Array {
    return new Uint8Array(this.bytes);
  }

  equals(other: OnChainId): boolean {
    if (this.bytes.length !== other.bytes.length) return false;
    for (let i = 0; i < this.bytes.length; i++) {
      if (this.bytes[i] !== other.bytes[i]) return false;
    }
    return true;
  }
}

export function onChainIdToAssetName(id: OnChainId): Uint8Array {
  return id.toAssetName();
}

export function assetNameToOnChainId(assetName: Uint8Array): OnChainId {
  return OnChainId.fromAssetName(assetName);
}

/** `Hydra.Tx.Party.partyToChain`: raw 32-byte verification key bytes as `DataB`. */
export function partyToChainData(party: Party): DataB {
  const vkey = hexToBytes(party.vkey, "Party.vkey");
  if (vkey.length !== 32) {
    throw new TypeError(`partyToChainData: expected 32-byte vkey, got ${vkey.length} bytes`);
  }
  return new DataB(vkey);
}

/** Inverse of `partyToChainData` (Haskell `partyFromChain` rejects non-32-byte vkeys). */
export function partyFromChainData(data: Data): Party {
  if (!(data instanceof DataB)) {
    throw new TypeError("partyFromChainData: expected a DataB verification key");
  }
  return new Party(bytesToHex(data.bytes));
}

/** `Hydra.Data.Party` list -> Plutus data list (array of 32-byte vkeys). */
export interface ChainHeadParameters {
  readonly contestationPeriodMs: bigint;
  readonly depositPeriodMs: bigint;
  readonly parties: readonly DataB[];
}

/**
 * Hydra `ContestationPeriod.toChain`: seconds (Natural on the wire) -> milliseconds.
 * The on-chain representation is a signed number of milliseconds; `fromChain`
 * accepts only a positive whole number of seconds.
 */
export function contestationPeriodToChainMs(seconds: bigint): bigint {
  if (typeof seconds !== "bigint" || seconds < 0n) {
    throw new TypeError("contestationPeriodToChainMs: expected a non-negative bigint seconds value");
  }
  return seconds * 1000n;
}

export function contestationPeriodFromChainMs(ms: bigint): bigint {
  if (ms <= 0n || ms % 1000n !== 0n) {
    throw new RangeError(
      `contestation period is not a positive whole number of seconds: ${ms.toString()}ms`,
    );
  }
  return ms / 1000n;
}

/**
 * Hydra `DepositPeriod.toChain`: the off-chain `DepositPeriod` is a NominalDiffTime
 * (whole seconds on the wire: picoseconds / 1e12); the on-chain datum stores
 * milliseconds, so ms = truncate(ps / 1e9). Non-negative; zero is allowed.
 */
export function depositPeriodToChainMs(picoseconds: bigint): bigint {
  if (typeof picoseconds !== "bigint" || picoseconds < 0n) {
    throw new TypeError("depositPeriodToChainMs: expected a non-negative bigint picoseconds value");
  }
  return picoseconds / 1_000_000_000n;
}

/** Inverse of `depositPeriodToChainMs`: on-chain milliseconds -> wire picoseconds. */
export function depositPeriodFromChainMs(ms: bigint): bigint {
  if (ms < 0n) {
    throw new RangeError(`deposit period is negative: ${ms.toString()}ms`);
  }
  return ms * 1_000_000_000n;
}

/**
 * Convert the wire `HeadParameters` (party vkeys, contestationPeriod seconds,
 * depositPeriod picoseconds) into the on-chain datum fields:
 * `Hydra.Tx.Init`'s `map partyToChain parties`, `ContestationPeriod.toChain`,
 * `DepositPeriod.toChain` wrapped in `DataB` / `DataI` by `HeadState`.
 */
export function headParametersToChain(params: HeadParameters): ChainHeadParameters {
  if (params.contestationPeriod <= 0n) {
    throw new RangeError(
      `headParametersToChain: contestationPeriod must be positive seconds, got ${params.contestationPeriod.toString()}`,
    );
  }
  return {
    contestationPeriodMs: contestationPeriodToChainMs(params.contestationPeriod),
    depositPeriodMs: depositPeriodToChainMs(params.depositPeriod),
    parties: params.parties.map((party) => partyToChainData(party)),
  };
}

/**
 * `Hydra.Data.ContestationPeriod` `PlutusTx.unstableMakeIsData` encoding: a
 * `Constr 0 [DataI ms]` wrapper (makeIsData does not erase the newtype).
 */
export function contestationPeriodToData(ms: bigint): DataConstr {
  return new DataConstr(0n, [new DataI(ms)]);
}

/**
 * `Hydra.Data.DepositPeriod` `PlutusTx.unstableMakeIsData` encoding: a
 * `Constr 0 [DataI ms]` wrapper (makeIsData does not erase the newtype).
 */
export function depositPeriodToData(ms: bigint): DataConstr {
  return new DataConstr(0n, [new DataI(ms)]);
}

export type BuildooorProtocolParams = NonNullable<ConstructorParameters<typeof TxBuilder>[0]>;

/**
 * `Hydra.Tx.Init` receives `PParams (ShelleyLedgerEra era)` from L1 and hands it to
 * buildooor's `TxBuilder`. Map slice-10's ledger-ts `ProtocolParameters` into
 * buildooor's validated parameter subset (same field names; cost models are
 * structurally identical `@harmoniclabs/cardano-costmodels-ts` values).
 */
export function toTxBuilderProtocolParams(pp: ProtocolParameters): BuildooorProtocolParams {
  // cardano-costmodels-ts (via buildooor) spreads `PlutusScriptV3` into the machine
  // cost table, so a raw 297-entry array must first become the named V3 model object.
  const rawModels = pp.costModels as unknown as {
    PlutusScriptV3?: unknown;
    [key: string]: unknown;
  };
  let costModels = pp.costModels;
  if (Array.isArray(rawModels.PlutusScriptV3)) {
    costModels = {
      ...rawModels,
      PlutusScriptV3: toCostModelV3(rawModels.PlutusScriptV3 as never),
    } as unknown as ProtocolParameters["costModels"];
  }
  return {
    txFeePerByte: pp.txFeePerByte,
    txFeeFixed: pp.txFeeFixed,
    utxoCostPerByte: pp.utxoCostPerByte,
    maxTxSize: pp.maxTxSize,
    maxTxExecutionUnits: pp.maxTxExecutionUnits,
    maxCollateralInputs: pp.maxCollateralInputs,
    collateralPercentage: pp.collateralPercentage,
    minfeeRefScriptCostPerByte: pp.minfeeRefScriptCostPerByte,
    stakeAddressDeposit: pp.stakeAddressDeposit,
    drepDeposit: pp.drepDeposit,
    executionUnitPrices: pp.executionUnitPrices as [
      CborPositiveRational,
      CborPositiveRational,
    ],
    costModels: costModels as BuildooorProtocolParams["costModels"],
  };
}
