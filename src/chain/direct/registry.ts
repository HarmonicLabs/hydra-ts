/**
 * Slice 39 — Direct script registry resolution
 * (`Hydra.Chain.ScriptRegistry.queryScriptRegistry` + `Hydra.Tx.ScriptRegistry.newScriptRegistry`).
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0):
 *
 *  - `Hydra/Chain/ScriptRegistry.hs`:
 *
 *      queryScriptRegistry queryInputs txIds = do
 *        utxo <- queryInputs candidates
 *        case newScriptRegistry utxo of
 *          Left e  -> throwIO e
 *          Right sr -> pure sr
 *        where candidates = map (\txid -> TxIn txid (TxIx 0)) txIds
 *
 *    The published `--hydra-scripts-tx-id` list (`contracts/networks.json`)
 *    names the transactions whose output index 0 carries the reference scripts;
 *    the backend answers `QueryUTxOByTxIn` (cardano-node LocalStateQuery
 *    tagged `(len 2, tag 15)`: GetUTxOByTxIn, era-CBOR Set TxIn) with a CBOR map
 *    `TxIn -> TxOut`. `newScriptRegistry` (slice 14) folds those outputs by
 *    reference-script hash and picks the νHead + νCRS entries; missing scripts
 *    surface `MissingScriptError` (name/hash/discovered list).
 *
 *  - `QueryIfCurrent` wraps an era query as `[era, q]` and a Right answer is
 *    wrapped in a one-element list (`unwrapIfCurrentResult`), a wrong-era answer
 *    is `[[qEra,name],[curEra,name]]` -> `N2cEraMismatchError`.
 *
 * LSQ target: tip by default; callers that have synchronized at a specific
 * registry point (startup intersection or a persisted chain point) can pass it
 * as `target` (`encodeLsqAcquire(point)`), which is the "at the registry point"
 * query mode. Every query emits `event=script_registry_query ...`.
 */
import {
  ConwayTxOut,
  Hash32,
  TxOutRef,
} from "@harmoniclabs/cardano-ledger-ts";
import {
  CborArray,
  CborBytes,
  CborMap,
  CborUInt,
  type CborObj,
} from "@harmoniclabs/cbor";

import { bytesToHex } from "../../crypto/hydraKeys.ts";
import {
  MissingScriptError,
  newScriptRegistry,
  type NewScriptRegistryResult,
  type ScriptRegistry,
  type ScriptRegistryOutputLike,
  type ScriptRegistryUtxoEntry,
} from "../../tx/scriptRegistry.ts";
import {
  hydraScriptCatalogue,
  type HydraScriptCatalogue,
} from "../../tx/scriptCatalogue.ts";
import {
  queryIfCurrent,
  unwrapIfCurrentResult,
  type N2cClient,
  type N2cLsqTarget,
  type N2cPointSpec,
} from "./n2c.ts";

export class ScriptRegistryQueryError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "ScriptRegistryQueryError";
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// Candidate TxIns + QueryUTxOByTxIn codec
// ---------------------------------------------------------------------------

/** Haskell `candidates = map (\txid -> TxIn txid (TxIx 0)) txIds`. */
export function candidateScriptRegistryTxOutRefs(
  txIds: readonly string[],
): TxOutRef[] {
  // The Haskell list order is preserved; duplicate tx ids keep their first
  // candidate (newScriptRegistry folds and picks the smallest TxIn per hash).
  return txIds.map((txId, i) => {
    const normalized = txId.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(normalized)) {
      throw new ScriptRegistryQueryError(
        "invalid_tx_id",
        `candidateScriptRegistryTxOutRefs[${i}]: expected 64 hex chars, got '${txId}'`,
      );
    }
    return new TxOutRef({ id: new Hash32(normalized), index: 0 });
  });
}

/** `ToCBOR TxIn` = `[bytes32 txId, uint index]` (cardano-ledger EncCBOR TxIn). */
export function encodeTxInCbor(ref: TxOutRef): CborArray {
  return new CborArray([
    new CborBytes(new Uint8Array(ref.id.toBuffer())),
    new CborUInt(ref.index),
  ]);
}

/** `Set TxIn` epoch/era-CBOR: a CBOR array of TxIn entries. */
export function encodeSetTxIn(inputs: readonly TxOutRef[]): CborArray {
  return new CborArray(inputs.map(encodeTxInCbor));
}

/**
 * `QueryUTxO (QueryUTxOByTxIn txins)` inside `QueryIfCurrent era`:
 * era query = `[15, Set TxIn]` (GetUTxOByTxIn codec `(list 2, word 15)`,
 * ouroboros-consensus Shelley/Ledger/Query.hs `encodeShelleyQuery`).
 */
export function encodeQueryGetUTxOByTxIn(
  era: number | bigint,
  inputs: readonly TxOutRef[],
): CborObj {
  return queryIfCurrent(
    Number(era),
    new CborArray([new CborUInt(15n), encodeSetTxIn(inputs)]),
  );
}

/** `QueryUTxO QueryUTxOWhole`: era query `[7]`. */
export function encodeQueryGetUTxOWhole(era: number | bigint): CborObj {
  return queryIfCurrent(Number(era), new CborArray([new CborUInt(7n)]));
}

function requireUIntField(cbor: CborObj, what: string): bigint {
  if (!(cbor instanceof CborUInt)) {
    throw new ScriptRegistryQueryError("invalid_utxo_cbor", `${what}: expected CBOR uint`);
  }
  return cbor.num;
}

function decodeTxInKey(key: CborObj): TxOutRef {
  if (!(key instanceof CborArray) || key.array.length !== 2) {
    throw new ScriptRegistryQueryError(
      "invalid_utxo_cbor",
      "UTxO key must be a CBOR array [txId bytes, index]",
    );
  }
  const idCbor = key.array[0];
  if (!(idCbor instanceof CborBytes) || idCbor.bytes.length !== 32) {
    throw new ScriptRegistryQueryError(
      "invalid_utxo_cbor",
      "UTxO key txId must be 32 raw bytes",
    );
  }
  const index = decodeTxInKeyIndex(key.array[1]);
  return new TxOutRef({ id: new Hash32(bytesToHex(idCbor.bytes)), index });
}

function decodeTxInKeyIndex(indexCbor: CborObj | undefined): number {
  const value = requireUIntField(indexCbor ?? new CborUInt(0n), "UTxO key index");
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new ScriptRegistryQueryError("invalid_utxo_cbor", `UTxO key index out of range: ${value.toString()}`);
  }
  return Number(value);
}

/**
 * Decode a `GetUTxOByTxIn` LSQ answer (`Right UTxO = [map]`, or bare map) into
 * resolved registry entries. Each value is decoded as a Conway/Babbage
 * `TxOut` through slice 14's ledger-ts codec (`refScript` becomes `Script`
 * with its 28-byte hash, the value `newScriptRegistry` inspects).
 */
export function decodeUtxoByTxInResult(
  result: CborObj,
): ScriptRegistryUtxoEntry<ConwayTxOut>[] {
  const unwrapped = unwrapIfCurrentResult(result);
  if (!(unwrapped instanceof CborMap)) {
    throw new ScriptRegistryQueryError(
      "invalid_utxo_cbor",
      "GetUTxOByTxIn answer must be a CBOR map (TxIn -> TxOut)",
    );
  }
  const map = unwrapped;
  const entries: ScriptRegistryUtxoEntry<ConwayTxOut>[] = [];
  for (const entry of map.map) {
    const utxoRef = decodeTxInKey(entry.k);
    let resolved: ConwayTxOut;
    try {
      resolved = ConwayTxOut.fromCborObj(entry.v);
    } catch (err) {
      throw new ScriptRegistryQueryError(
        "invalid_utxo_cbor",
        `cannot decode UTxO output for ${utxoRef.toString()}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    entries.push({ utxoRef, resolved });
  }
  return entries;
}

// ---------------------------------------------------------------------------
// LSQ queries
// ---------------------------------------------------------------------------

export interface ScriptRegistryQueryOptions {
  readonly timeoutMs?: number;
  /** LSQ acquire target; default `"tip"` (volatile tip). */
  readonly target?: N2cLsqTarget | N2cPointSpec;
}

/** Query `GetUTxOByTxIn` at the target and decode the resolved outputs. */
export async function queryUtxoByTxIn(
  client: N2cClient,
  era: number | bigint,
  inputs: readonly TxOutRef[],
  options: ScriptRegistryQueryOptions = {},
): Promise<ScriptRegistryUtxoEntry<ConwayTxOut>[]> {
  const target: N2cLsqTarget = options.target ?? "tip";
  const query = encodeQueryGetUTxOByTxIn(era, inputs);
  await client.lsqAcquire(target, options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs });
  try {
    const result = await client.lsqQuery(
      query,
      {
        ...(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }),
        label: "utxo_by_txin",
      },
    );
    const entries = decodeUtxoByTxInResult(result);
    console.log(
      `event=script_registry_query kind=utxo_by_txin era=${Number(era)} inputs=${inputs.length} ` +
        `entries=${entries.length} target=${typeof target === "string" ? target : `point_${String(target.slot)}`} ok=true`,
    );
    return entries;
  } catch (err) {
    console.log(
      `event=script_registry_query kind=utxo_by_txin era=${Number(era)} inputs=${inputs.length} ` +
        `target=${typeof target === "string" ? target : `point_${String(target.slot)}`} ok=false ` +
        `reason=${err instanceof Error ? err.message.replace(/\s+/g, "_") : "unknown"}`,
    );
    throw err;
  } finally {
    await client.lsqRelease();
    await client.lsqDone();
  }
}

// ---------------------------------------------------------------------------
// queryScriptRegistry (Hydra.Chain.ScriptRegistry)
// ---------------------------------------------------------------------------

/** Backend query function shape: candidate TxIns -> resolved UTxO outputs. */
export type ScriptRegistryUtxoQuery = (
  candidates: readonly TxOutRef[],
) =>
  | Promise<readonly ScriptRegistryUtxoEntry<ScriptRegistryOutputLike>[]>
  | readonly ScriptRegistryUtxoEntry<ScriptRegistryOutputLike>[];

/**
 * Haskell `queryScriptRegistry queryInputs txIds` as a result union (like
 * slice 14 `newScriptRegistry`; never throws for a missing script). The
 * caller may pass the slice-14 `MissingScriptError` to `throw`.
 */
export async function queryScriptRegistry(
  queryInputs: ScriptRegistryUtxoQuery,
  txIds: readonly string[],
  catalogue: HydraScriptCatalogue = hydraScriptCatalogue(),
): Promise<NewScriptRegistryResult<ScriptRegistryOutputLike>> {
  const candidates = candidateScriptRegistryTxOutRefs(txIds);
  const entries = await queryInputs(candidates);
  const result = newScriptRegistry(entries, catalogue);
  console.log(
    `event=script_registry_query kind=resolve tx_ids=${txIds.length} candidates=${candidates.length} ` +
      `entries=${entries.length} ok=${String(result.ok)} missing=${result.ok ? "none" : result.error.scriptName}`,
  );
  return result;
}

/** Haskell throwing variant: missing script -> `MissingScriptError`. */
export async function queryScriptRegistryOrThrow(
  queryInputs: ScriptRegistryUtxoQuery,
  txIds: readonly string[],
  catalogue: HydraScriptCatalogue = hydraScriptCatalogue(),
): Promise<ScriptRegistry<ScriptRegistryOutputLike>> {
  const result = await queryScriptRegistry(queryInputs, txIds, catalogue);
  if (!result.ok) throw result.error;
  return result.registry;
}

/** Resolve the registry from an explicit fixture UTxO entry list (non-LSQ). */
export function newScriptRegistryFromEntries(
  entries: readonly ScriptRegistryUtxoEntry<ScriptRegistryOutputLike>[],
  catalogue: HydraScriptCatalogue = hydraScriptCatalogue(),
): NewScriptRegistryResult<ScriptRegistryOutputLike> {
  return newScriptRegistry(entries, catalogue);
}

/** Resolve the registry from an already-decoded UTxO map/record (published ids). */
export function newScriptRegistryFromMap(
  utxo: ReadonlyMap<string, ScriptRegistryOutputLike> | Readonly<Record<string, ScriptRegistryOutputLike>>,
  catalogue: HydraScriptCatalogue = hydraScriptCatalogue(),
): NewScriptRegistryResult<ScriptRegistryOutputLike> {
  return newScriptRegistry(utxo, catalogue);
}

export interface ResolveScriptRegistryOptions extends ScriptRegistryQueryOptions {
  /** Era index for QueryIfCurrent: 6 Conway, 7 Dijkstra; queried when absent. */
  readonly era?: number;
  readonly catalogue?: HydraScriptCatalogue;
}

/**
 * Full Direct path: resolve `--hydra-scripts-tx-id` published script tx ids
 * through LocalStateQuery (`GetUTxOByTxIn` at the target tip/point) and fold
 * the returned outputs through `newScriptRegistry` (νHead + νCRS reference UTxOs).
 */
export async function resolveScriptRegistryFromChain(
  client: N2cClient,
  txIds: readonly string[],
  options: ResolveScriptRegistryOptions = {},
): Promise<NewScriptRegistryResult<ScriptRegistryOutputLike>> {
  const era = options.era ?? (await client.queryCurrentEra(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }));
  const candidates = candidateScriptRegistryTxOutRefs(txIds);
  const entries = await queryUtxoByTxIn(client, era, candidates, options);
  const result = newScriptRegistry(entries, options.catalogue ?? hydraScriptCatalogue());
  console.log(
    `event=script_registry_resolve_chain era=${era} tx_ids=${txIds.length} entries=${entries.length} ` +
      `ok=${String(result.ok)} missing=${result.ok ? "none" : result.error.scriptName}`,
  );
  return result;
}

/** Throwing variant of `resolveScriptRegistryFromChain`. */
export async function resolveScriptRegistryFromChainOrThrow(
  client: N2cClient,
  txIds: readonly string[],
  options: ResolveScriptRegistryOptions = {},
): Promise<ScriptRegistry<ScriptRegistryOutputLike>> {
  const result = await resolveScriptRegistryFromChain(client, txIds, options);
  if (!result.ok) throw result.error;
  return result.registry;
}

/** Re-export slice-14 error for callers catching a missing published script. */
export { MissingScriptError };
