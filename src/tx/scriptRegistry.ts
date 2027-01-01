/**
 * Hydra ScriptRegistry resolution (slice 14) — port of
 * `hydra-tx/src/Hydra/Tx/ScriptRegistry.hs` at pinned commit
 * cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node
 * 2.5.0).
 *
 * Haskell semantics:
 *
 *  - `ScriptRegistry { headReference, crsReference }` holds the two UTxO entries
 *    (TxIn, TxOut) whose outputs carry the published reference scripts;
 *  - `newScriptRegistry` folds a UTxO set into a Map ScriptHash (TxIn, TxOut)
 *    from outputs with a reference script (`txOutReferenceScript`), then looks
 *    up the hydra-plutus catalogue `headScriptHash` (νHead) and `crsScriptHash`
 *    (νCRS). A miss stops with `MissingScript { scriptName, scriptHash,
 *    discoveredScripts }` (head checked first, so an empty UTxO reports νHead);
 *  - `registryUTxO` turns a ScriptRegistry back into the two-element UTxO set,
 *    so `newScriptRegistry (registryUTxO r) === Right r`.
 *
 * Like the Haskell fold (`Map.foldMapWithKey` over a left-biased union), a
 * duplicated reference-script hash resolves to the smallest TxIn in cardano's
 * `(txId, txIx)` order. UTxO inputs accept the same shapes as `applyTx`
 * (`Map<refKey, out>`, a record keyed by `<txId>#<index>`, or a resolved
 * `{ utxoRef, resolved }[]` list).
 *
 * Every resolution emits one machine-readable event line:
 * `event=script_registry_resolve outputs=<n> ... ok=<bool> ...`.
 */
import { Hash32, TxOutRef, type ConwayTxOut } from "@harmoniclabs/cardano-ledger-ts";
import {
  HYDRA_SCRIPT_TITLES,
  hydraScriptCatalogue,
  type HydraScriptCatalogue,
} from "./scriptCatalogue";

/** Anything a UTxO output that may carry a reference script needs to expose. */
export interface ScriptRegistryOutputLike {
  /** ledger-ts `ConwayTxOut.refScript` (Babbage/Conway reference script). */
  readonly refScript?: unknown;
  /** Optional alias used by chain-observation/Blockfrost shapes. */
  readonly referenceScript?: unknown;
}

export interface ScriptRegistryReference<TOut extends ScriptRegistryOutputLike = ConwayTxOut> {
  readonly utxoRef: TxOutRef;
  readonly resolved: TOut;
}

export interface ScriptRegistry<TOut extends ScriptRegistryOutputLike = ConwayTxOut> {
  readonly headReference: ScriptRegistryReference<TOut>;
  readonly crsReference: ScriptRegistryReference<TOut>;
}

export type ScriptRegistryTxOutRefLike =
  | TxOutRef
  | string
  | { readonly id: string | Hash32; readonly index: number | bigint };

export interface ScriptRegistryUtxoEntry<TOut extends ScriptRegistryOutputLike = ConwayTxOut> {
  readonly utxoRef: ScriptRegistryTxOutRefLike;
  readonly resolved: TOut;
}

export type ScriptRegistryUtxoInput<TOut extends ScriptRegistryOutputLike = ConwayTxOut> =
  | ReadonlyMap<string, TOut>
  | Readonly<Record<string, TOut>>
  | ReadonlyArray<ScriptRegistryUtxoEntry<TOut>>;

/** Haskell `NewScriptRegistryException = MissingScript { scriptName, scriptHash, discoveredScripts }`. */
export class MissingScriptError extends Error {
  readonly code = "missing_script" as const;
  readonly role: "head" | "crs";
  readonly scriptName: "νHead" | "νCRS";
  readonly scriptHash: string;
  readonly discoveredScripts: readonly string[];

  constructor(
    role: "head" | "crs",
    scriptName: "νHead" | "νCRS",
    scriptHash: string,
    discoveredScripts: readonly string[],
  ) {
    const listed = discoveredScripts.length === 0 ? "[]" : `[${discoveredScripts.join(", ")}]`;
    super(
      `MissingScript ${scriptName}: script hash ${scriptHash} not found among reference scripts; discoveredScripts=${listed}`,
    );
    this.name = "MissingScriptError";
    this.role = role;
    this.scriptName = scriptName;
    this.scriptHash = scriptHash;
    this.discoveredScripts = [...discoveredScripts];
  }
}

export type NewScriptRegistryResult<TOut extends ScriptRegistryOutputLike = ConwayTxOut> =
  | { readonly ok: true; readonly registry: ScriptRegistry<TOut> }
  | { readonly ok: false; readonly error: MissingScriptError };

interface NormalizedEntry<TOut extends ScriptRegistryOutputLike> {
  readonly ref: TxOutRef;
  readonly out: TOut;
}

function parseTxOutRef(input: ScriptRegistryTxOutRefLike): TxOutRef {
  if (typeof input === "string") {
    const match = /^([0-9a-fA-F]{64})#([0-9]+)$/.exec(input.trim());
    const idHex = match?.[1];
    const indexText = match?.[2];
    if (idHex === undefined || indexText === undefined) {
      throw new TypeError(`scriptRegistry: invalid TxOutRef string '${input}'`);
    }
    const index = Number(indexText);
    if (!Number.isSafeInteger(index)) {
      throw new TypeError(`scriptRegistry: TxOutRef index out of range in '${input}'`);
    }
    return new TxOutRef({ id: new Hash32(idHex), index });
  }
  if (typeof input === "object" && input !== null && "id" in input && "index" in input) {
    const rawId = (input as { readonly id: string | Hash32 }).id;
    const rawIndex = (input as { readonly index: number | bigint }).index;
    const index = Number(rawIndex);
    if (!Number.isSafeInteger(index) || index < 0) {
      throw new TypeError("scriptRegistry: TxOutRef index must be a non-negative integer");
    }
    return new TxOutRef({ id: new Hash32(rawId), index });
  }
  throw new TypeError("scriptRegistry: invalid TxOutRef value");
}

function compareTxOutRefs(a: TxOutRef, b: TxOutRef): number {
  const aId = a.id.toString().toLowerCase();
  const bId = b.id.toString().toLowerCase();
  if (aId < bId) return -1;
  if (aId > bId) return 1;
  return a.index - b.index;
}

function refKey(ref: TxOutRef): string {
  return `${ref.id.toString().toLowerCase()}#${ref.index.toString()}`;
}

function normalizeEntries<TOut extends ScriptRegistryOutputLike>(
  input: ScriptRegistryUtxoInput<TOut>,
): NormalizedEntry<TOut>[] {
  const entries: NormalizedEntry<TOut>[] = [];
  if (Array.isArray(input)) {
    for (const entry of input) {
      if (entry === null || typeof entry !== "object" || !("utxoRef" in entry) || !("resolved" in entry)) {
        throw new TypeError("scriptRegistry: array UTxO entries need { utxoRef, resolved }");
      }
      entries.push({ ref: parseTxOutRef(entry.utxoRef), out: entry.resolved });
    }
  } else if (input instanceof Map) {
    for (const [key, out] of input as ReadonlyMap<string, TOut>) {
      entries.push({ ref: parseTxOutRef(key), out });
    }
  } else if (typeof input === "object" && input !== null) {
    for (const [key, out] of Object.entries(input as Readonly<Record<string, TOut>>)) {
      entries.push({ ref: parseTxOutRef(key), out });
    }
  } else {
    throw new TypeError("scriptRegistry: UTxO input must be a Map, record, or resolved array");
  }
  entries.sort((a, b) => compareTxOutRefs(a.ref, b.ref));
  return entries;
}

function referenceScriptHashOf(out: ScriptRegistryOutputLike): string | undefined {
  const script = out.refScript ?? out.referenceScript;
  if (script === undefined || script === null) return undefined;
  // Structural access rather than `instanceof Script`: ledger-ts can be loaded
  // through two module instances (see slice 13 note), but the object always
  // exposes `hash: Hash28` with a hex `toString()`.
  const hashObj = (script as { readonly hash?: { toString?: () => string } }).hash;
  if (hashObj === undefined || typeof hashObj.toString !== "function") {
    throw new TypeError("scriptRegistry: refScript is not a cardano-ledger-ts Script (missing hash)");
  }
  const hex = hashObj.toString().toLowerCase();
  if (!/^[0-9a-f]{56}$/.test(hex)) {
    throw new TypeError(`scriptRegistry: refScript hash is not a 28-byte hex value: '${hex}'`);
  }
  return hex;
}

function emitResolveEvent<TOut extends ScriptRegistryOutputLike>(
  outputs: number,
  discovered: readonly string[],
  headFound: boolean,
  crsFound: boolean,
  headHash: string,
  crsHash: string,
  result: NewScriptRegistryResult<TOut>,
): void {
  const error = result.ok ? undefined : result.error;
  console.log(
    `event=script_registry_resolve outputs=${outputs} discovered=${discovered.length} ` +
      `head=${headFound ? "found" : "missing"} crs=${crsFound ? "found" : "missing"} ` +
      `head_hash=${headHash} crs_hash=${crsHash} ok=${String(result.ok)} ` +
      `missing_script=${error?.role ?? "none"} missing_name=${error?.scriptName ?? "none"} ` +
      `missing_hash=${error?.scriptHash ?? "none"} ` +
      `discovered_scripts=${discovered.length === 0 ? "none" : discovered.join(",")}`,
  );
}

/**
 * Resolve the Hydra `ScriptRegistry` from a UTxO set containing reference
 * script outputs. Returns left/right as `{ ok: true, registry }` or
 * `{ ok: false, error }`, mirroring Haskell `Either NewScriptRegistryException
 * ScriptRegistry` without throwing for a missing script.
 */
export function newScriptRegistry<TOut extends ScriptRegistryOutputLike = ConwayTxOut>(
  utxoInput: ScriptRegistryUtxoInput<TOut>,
  catalogue: HydraScriptCatalogue = hydraScriptCatalogue(),
): NewScriptRegistryResult<TOut> {
  const entries = normalizeEntries(utxoInput);
  const collected = new Map<string, NormalizedEntry<TOut>>();
  for (const entry of entries) {
    const hash = referenceScriptHashOf(entry.out);
    if (hash === undefined) continue;
    if (!collected.has(hash)) collected.set(hash, entry);
  }
  const discoveredScripts = [...collected.keys()].sort();

  const headHash = catalogue.headScriptHash.toLowerCase();
  const crsHash = catalogue.crsScriptHash.toLowerCase();
  const headEntry = collected.get(headHash);
  const crsEntry = collected.get(crsHash);
  const headFound = headEntry !== undefined;
  const crsFound = crsEntry !== undefined;

  if (headEntry === undefined) {
    const error = new MissingScriptError("head", HYDRA_SCRIPT_TITLES.head, headHash, discoveredScripts);
    const result: NewScriptRegistryResult<TOut> = { ok: false, error };
    emitResolveEvent(entries.length, discoveredScripts, headFound, crsFound, headHash, crsHash, result);
    return result;
  }
  if (crsEntry === undefined) {
    const error = new MissingScriptError("crs", HYDRA_SCRIPT_TITLES.crs, crsHash, discoveredScripts);
    const result: NewScriptRegistryResult<TOut> = { ok: false, error };
    emitResolveEvent(entries.length, discoveredScripts, headFound, crsFound, headHash, crsHash, result);
    return result;
  }

  const registry: ScriptRegistry<TOut> = {
    headReference: { utxoRef: headEntry.ref, resolved: headEntry.out },
    crsReference: { utxoRef: crsEntry.ref, resolved: crsEntry.out },
  };
  const result: NewScriptRegistryResult<TOut> = { ok: true, registry };
  emitResolveEvent(entries.length, discoveredScripts, headFound, crsFound, headHash, crsHash, result);
  return result;
}

/**
 * Haskell `registryUTxO :: ScriptRegistry -> UTxO`: the two reference-script
 * outputs keyed by their canonical `<txId>#<index>` UTxO key.
 */
export function registryUTxO<TOut extends ScriptRegistryOutputLike = ConwayTxOut>(
  registry: ScriptRegistry<TOut>,
): Map<string, TOut> {
  const utxo = new Map<string, TOut>();
  utxo.set(refKey(registry.headReference.utxoRef), registry.headReference.resolved);
  utxo.set(refKey(registry.crsReference.utxoRef), registry.crsReference.resolved);
  return utxo;
}