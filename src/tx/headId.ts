/**
 * Hydra HeadId / HeadSeed + applied head-token minting policy (slice 15).
 *
 * Ports `hydra-tx/src/Hydra/Tx/HeadId.hs` and
 * `hydra-plutus/src/Hydra/Contract/HeadTokens.hs` at pinned commit
 * cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0):
 *
 *  - `headPolicyId = scriptPolicyId . PlutusScript . mkHeadTokenScript`
 *    `scriptPolicyId` = `hashScript`: `blake2b_224(0x03 || CBOR(program))` where
 *    `CBOR(program)` is the ledger `PlutusBinary` byte string (`serialiseCompiledCode`
 *    payload) around the flat UPLC program.
 *  - `mkHeadTokenScript seed = mintingPolicyScript seed`
 *    = `serialiseCompiledCode (unappliedMintingPolicy `unsafeApplyCode` liftCode seed)`.
 *    The vendored `contracts/scripts/mHead.plutus` payload is `unappliedMintingPolicy`
 *    with `Head.validatorScript` already applied (`Application(case, 28-byte vHead hash)`).
 *    `unsafeApplyCode` is `UPLC.applyProgram`: `Program v (Apply ann t1 t2)` where `t2` is
 *    the lifted `TxOutRef` (`Const Data (Constr 0 [B txId, I ix])`); flat encoding a
 *    parsed program reproduces the vendored bytes exactly.
 *  - `mkHeadId = UnsafeHeadId . serialiseToRawBytes` (the 28 raw policy-id bytes).
 *  - `txInToHeadSeed txin = UnsafeHeadSeed (Aeson.encode txin)`: cardano-api's `TxIn`
 *    JSON is the string `"<txid hex>#<txIx>"`; `headSeedToTxIn` parses that JSON back.
 *
 * Applying a script emits one machine-readable line per resolution:
 * `event=head_policy_applied seed=<txid>#<ix> flat_bytes=<n> payload_bytes=<n> hash=<hex>`.
 */
import { blake2b_224 } from "@harmoniclabs/crypto";
import { Cbor, CborBytes } from "@harmoniclabs/cbor";
import {
  Application,
  compileUPLC,
  Constr,
  parseUPLC,
  UPLCConst,
  UPLCProgram,
} from "@harmoniclabs/buildooor";
import { DataB } from "@harmoniclabs/plutus-data";
import { Hash32, Script, TxOutRef } from "@harmoniclabs/cardano-ledger-ts";
import { bytesToHex, hexToBytes } from "../crypto/hydraKeys";
import { HeadId } from "../wire/headTypes";
import { hydraScripts } from "./scriptCatalogue";

/** Typed failure for HeadId / HeadSeed decoding or applied-policy hashing. */
export class HeadIdError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HeadIdError";
  }
}

/** The applied head-token minting script (`HeadTokens.mkHeadTokenScript seed`). */
export interface AppliedHeadPolicy {
  readonly seedTxIn: TxOutRef;
  /** Flat UPLC program bytes (without the CBOR byte-string wrapper). */
  readonly flatProgram: Uint8Array;
  /** Ledger `PlutusBinary` payload = `CBOR(flatProgram)` = `serialiseCompiledCode`. */
  readonly payload: Uint8Array;
  /** 28-byte policy id / script hash = `blake2b_224(0x03 || payload)`. */
  readonly hash: Uint8Array;
  readonly hashHex: string;
  /** cardano-ledger-ts `Script` (Plutus V3) for inline script witnesses. */
  readonly script: Script;
  /** Applied UPLC program (`mHead` applied to seed `TxOutRef`). */
  readonly program: UPLCProgram;
}

const policyCache = new Map<string, AppliedHeadPolicy>();

/** Hex of a 28-byte script hash / policy id (lowercase). */
function hashHex(hash: Uint8Array): string {
  return bytesToHex(hash);
}

/** `blake2b_224(0x03 || payload)` — cardano-ledger Plutus V3 `hashScript`. */
export function hashPlutusV3Payload(payload: Uint8Array): Uint8Array {
  const preimage = new Uint8Array(payload.length + 1);
  preimage[0] = 0x03;
  preimage.set(payload, 1);
  return new Uint8Array(blake2b_224(preimage));
}

/**
 * `Hydra.Contract.HeadTokens.mkHeadTokenScript`: apply the vendored unapplied
 * μHead policy (already applied to the vHead validator hash) to the seed
 * `TxOutRef`, re-serialise it to flat, wrap it in the ledger CBOR byte string,
 * and compute the resulting Plutus V3 policy id.
 */
export function mkHeadTokenScript(seedTxIn: TxOutRef): AppliedHeadPolicy {
  if (!(seedTxIn instanceof TxOutRef)) {
    const candidate = seedTxIn as unknown as { id?: { toBuffer?: () => Uint8Array }; index?: number };
    if (
      candidate === null ||
      typeof candidate !== "object" ||
      typeof candidate.id?.toBuffer !== "function" ||
      typeof candidate.index !== "number"
    ) {
      throw new HeadIdError("mkHeadTokenScript: seed must be a TxOutRef");
    }
  }
  const cacheKey = seedTxIn.toString().toLowerCase();
  const cached = policyCache.get(cacheKey);
  if (cached !== undefined) return cached;

  const artifact = hydraScripts().artifacts.minting;
  const unapplied = parseUPLC(artifact.programBytes, "flat");
  // Re-encoding the parsed program must be byte-identical to the vendored flat bytes.
  const roundtrip = compileUPLC(unapplied);
  if (!bytesEqual(roundtrip, artifact.programBytes)) {
    throw new HeadIdError(
      `mkHeadTokenScript: vendored mHead flat program does not round-trip (${roundtrip.length} vs ${artifact.programBytes.length})`,
    );
  }

  // `PlutusTx.liftCode` of TxOutRef (makeLift) builds a UPLC `Constr` data term
  // `Constr 0 [Const ByteString txId, Const Integer ix]`, which the CEK reduces to a
  // constructor value; `Case` over that value is then legal on UPLC 1.1 (Plutus V3).
  const seedTerm = new Constr(0n, [
    UPLCConst.byteString(new Uint8Array(seedTxIn.id.toBuffer())),
    UPLCConst.int(BigInt(seedTxIn.index)),
  ]);
  const appliedProgram = new UPLCProgram(
    unapplied.version,
    new Application(unapplied.body, seedTerm),
  );
  const flatProgram = compileUPLC(appliedProgram);
  const payload = new Uint8Array(Cbor.encode(new CborBytes(flatProgram)));
  const hash = hashPlutusV3Payload(payload);

  // Script built from flat bytes must agree with the payload hash (and witness form).
  const script = Script.plutusV3(flatProgram);
  const scriptHash = script.hash.toBuffer();
  if (!bytesEqual(scriptHash, hash)) {
    throw new HeadIdError(
      `mkHeadTokenScript: applied policy hash mismatch: payload=${hashHex(hash)} script=${bytesToHex(scriptHash)}`,
    );
  }

  const result: AppliedHeadPolicy = {
    seedTxIn,
    flatProgram,
    payload,
    hash,
    hashHex: hashHex(hash),
    script,
    program: appliedProgram,
  };
  policyCache.set(cacheKey, result);
  console.log(
    `event=head_policy_applied seed=${cacheKey} flat_bytes=${flatProgram.length} ` +
      `payload_bytes=${payload.length} hash=${result.hashHex} ok=true`,
  );
  return result;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/** `HeadTokens.headPolicyId seed`: the 28-byte policy id / head id of a Head. */
export function headPolicyId(seedTxIn: TxOutRef): Uint8Array {
  return new Uint8Array(mkHeadTokenScript(seedTxIn).hash);
}

/** Lowercase hex of `headPolicyId seed`. */
export function headPolicyIdHex(seedTxIn: TxOutRef): string {
  return mkHeadTokenScript(seedTxIn).hashHex;
}

// ---------------------------------------------------------------------------
// HeadId (Hydra.Tx.HeadId)
// ---------------------------------------------------------------------------

/** `Hydra.Tx.HeadId.mkHeadId`: wraps raw policy-id bytes as a `HeadId`. */
export function mkHeadId(policyId: Uint8Array | string): HeadId {
  const bytes = typeof policyId === "string" ? hexToBytes(policyId, "HeadId policy id") : policyId;
  if (bytes.length === 0) {
    throw new HeadIdError("mkHeadId: empty policy-id bytes");
  }
  return new HeadId(new Uint8Array(bytes));
}

/** `Hydra.Tx.HeadId.headIdToPolicyId`: raw 28-byte policy id from a `HeadId`. */
export function headIdToPolicyId(headId: HeadId): Uint8Array {
  if (headId.bytes.length !== 28) {
    throw new HeadIdError(
      `headIdToPolicyId: HeadId must carry 28 bytes, got ${headId.bytes.length}`,
    );
  }
  return new Uint8Array(headId.bytes);
}

/** `Hydra.Tx.HeadId.headIdToCurrencySymbol`: the raw bytes as Plutus `CurrencySymbol`. */
export function headIdToCurrencySymbol(headId: HeadId): Uint8Array {
  return new Uint8Array(headId.bytes);
}

/** `Hydra.Tx.HeadId.currencySymbolToHeadId`: Plutus `CurrencySymbol` bytes -> `HeadId`. */
export function currencySymbolToHeadId(currencySymbol: Uint8Array): HeadId {
  return mkHeadId(currencySymbol);
}

/** `HeadId` as the on-chain `CurrencySymbol` datum field (`DataB`). */
export function headIdToCurrencySymbolData(headId: HeadId): DataB {
  return new DataB(new Uint8Array(headId.bytes));
}

/** Derive the `HeadId` of the Head opened from `seedTxIn` (initiator seed input). */
export function headIdFromSeed(seedTxIn: TxOutRef): HeadId {
  return mkHeadId(headPolicyId(seedTxIn));
}

// ---------------------------------------------------------------------------
// HeadSeed (Hydra.Tx.HeadId)
// ---------------------------------------------------------------------------

const SEED_JSON_RE = /^"([0-9a-fA-F]{64})#([0-9]+)"$/;

/** Render a `TxIn` exactly as cardano-api's `ToJSON TxIn` does. */
export function txInToText(txIn: TxOutRef): string {
  return `${txIn.id.toString().toLowerCase()}#${txIn.index}`;
}

/**
 * `Hydra.Tx.HeadId.txInToHeadSeed txin = UnsafeHeadSeed (toStrict (Aeson.encode txin))`.
 * cardano-api encodes `TxIn` as the JSON string `"<txid>#<txIx>"` (Aeson adds quotes).
 */
export function txInToHeadSeed(txIn: TxOutRef): Uint8Array {
  const text = JSON.stringify(txInToText(txIn));
  return new Uint8Array(Buffer.from(text, "utf8"));
}

/**
 * `Hydra.Tx.HeadId.headSeedToTxIn`: decode the stored JSON string back into a `TxIn`.
 * Rejects malformed JSON, wrong shape or a txIx outside the Word16 range.
 */
export function headSeedToTxIn(headSeed: Uint8Array): TxOutRef {
  const text = Buffer.from(headSeed).toString("utf8");
  const match = SEED_JSON_RE.exec(text);
  if (match === null) {
    throw new HeadIdError(`headSeedToTxIn: HeadSeed is not an Aeson TxIn string: ${text}`);
  }
  const txIdHex = match[1]!;
  const indexText = match[2]!;
  const index = Number(indexText);
  if (!Number.isSafeInteger(index) || index < 0 || index > 0xffff) {
    throw new HeadIdError(`headSeedToTxIn: TxIx out of Word16 range: ${indexText}`);
  }
  return new TxOutRef({ id: new Hash32(txIdHex), index });
}

/** Convenience: seed hex from a `HeadSeed` byte array. */
export function headSeedToHex(headSeed: Uint8Array): string {
  return bytesToHex(headSeed);
}

/** Convenience: `HeadSeed` bytes from a hex string. */
export function headSeedFromHex(hex: string): Uint8Array {
  return hexToBytes(hex, "HeadSeed");
}
