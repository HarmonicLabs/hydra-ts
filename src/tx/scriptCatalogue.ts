/**
 * Hydra script catalogue (slice 14).
 *
 * Hashes and sizes of the compiled Plutus V3 validators vendored under
 * `contracts/` (hydra-plutus at cardano-scaling/hydra
 * 343292628ec5f2b0c4306e108378cc46b906b525, hydra-node 2.5.0). Script bytes are
 * reused as compiled; nothing is recompiled.
 *
 * A Plutus V3 script hash is cardano-ledger's `hashScript`:
 *
 *     blake2b_224(0x03 || CBOR(bytes))
 *
 * where `0x03` is the PlutusScriptV3 language tag and `CBOR(bytes)` is the
 * ledger `PlutusBinary` payload (the CBOR byte string wrapping the flat
 * program, i.e. the `.plutus` file's `cborHex` or `plutus.json` `compiledCode`
 * bytes decoded). Sizes are cardano-ledger `serialiseToRawBytes` lengths,
 * which for a `.plutus` artifact is the decoded `cborHex` byte length.
 *
 * Haskell source at the pinned commit:
 *  - hydra-plutus/src/Hydra/Contract.hs: `HydraScriptCatalogue`
 *    (minting/head/deposit/crs hash + size; size = `BS.length .
 *    serialiseToRawBytes`)
 *  - hydra-plutus/src/Hydra/Plutus.hs: `depositValidatorScript` =
 *    `plutus.json` `validators[0].compiledCode` hex
 *  - contracts/scripts/vHead.plutus, mHead.plutus, vCRS.plutus (vendored)
 *
 * Pinned source-pin hashes (docs/contracts.md, tests/contracts.test.ts):
 *  - head    (vHead): 89b3a80b70c0978c01c6123c6b685cda7adb4540e3693e58c207480b / 10427 bytes
 *  - minting (mHead): 3eef2622d989c589a22eb8c5f141c3a1a7fc27cf34ff4b9562a1b2d2 / 3525 bytes
 *    (the vendored compiled policy before applying the seed TxOutRef; the Docker
 *    2.5.0 image `--hydra-script-catalogue` oracle reports its default-seed-applied
 *    policy 6fc8b28cae7c8bc7e37e11af6cb0327e01a4196ceafa4970f03c9af4 / 3564 bytes,
 *    see docs/ref-harness.md image-vs-source caveat)
 *  - crs     (vCRS): 74be3f1cceed792db9fcb21101f8cfb61876853b8e61f5057cf7fc6d / 1515 bytes
 *  - deposit        85653fecc2d185c67b90ad223021df0c5c170f20b91628c09e42be83 / 1861 bytes
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Cbor, CborBytes } from "@harmoniclabs/cbor";
import { Script } from "@harmoniclabs/cardano-ledger-ts";
import { blake2b_224 } from "@harmoniclabs/crypto";

/** Haskell `Hydra.Contract` names for the four scripts. */
export const HYDRA_SCRIPT_TITLES = {
  minting: "μHead",
  head: "νHead",
  deposit: "deposit",
  crs: "νCRS",
} as const;

export type HydraScriptRole = keyof typeof HYDRA_SCRIPT_TITLES;

/** Fields match Haskell `HydraScriptCatalogue` (aeson record names). */
export interface HydraScriptCatalogue {
  readonly mintingScriptHash: string;
  readonly mintingScriptSize: number;
  readonly headScriptHash: string;
  readonly headScriptSize: number;
  readonly depositScriptHash: string;
  readonly depositScriptSize: number;
  readonly crsScriptHash: string;
  readonly crsScriptSize: number;
}

export interface HydraScriptArtifact {
  readonly role: HydraScriptRole;
  /** Haskell contract name (`νHead`, `μHead`, `νCRS`, `deposit`). */
  readonly scriptName: string;
  /** Repo-relative source of the compiled bytes. */
  readonly source: string;
  readonly description: string;
  readonly type: "PlutusScriptV3";
  readonly cborHex: string;
  /** 28-byte script hash hex, `blake2b_224(0x03 || payloadBytes)`. */
  readonly hash: string;
  /** `serialiseToRawBytes` length = `payloadBytes.length`. */
  readonly size: number;
  /** Flat program bytes (the content of the CBOR byte string). */
  readonly programBytes: Uint8Array;
  /** Exact ledger `PlutusBinary` = decoded cborHex = `CBOR(programBytes)`. */
  readonly payloadBytes: Uint8Array;
  /** cardano-ledger-ts Script value usable as an output reference script. */
  readonly script: Script;
}

export interface HydraScriptArtifacts {
  readonly minting: HydraScriptArtifact;
  readonly head: HydraScriptArtifact;
  readonly deposit: HydraScriptArtifact;
  readonly crs: HydraScriptArtifact;
}

export interface HydraScripts {
  readonly catalogue: HydraScriptCatalogue;
  readonly artifacts: HydraScriptArtifacts;
}

interface PlutusFileJson {
  readonly type: string;
  readonly description?: string;
  readonly cborHex: string;
}

const DEFAULT_CONTRACTS_ROOT = join(import.meta.dir, "..", "..", "contracts");
const cache = new Map<string, HydraScripts>();

function hexToBytes(hex: string): Uint8Array {
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error(`scriptCatalogue: invalid hex payload (length ${hex.length})`);
  }
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

function bytesToHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

/**
 * Plutus V3 script hash trap: `blake2b_224(0x03 || payload)` where payload is
 * the ledger `PlutusBinary` (`CBOR(bytes)` around the flat program).
 */
export function hashPlutusV3ScriptPayload(payload: Uint8Array): string {
  if (!(payload instanceof Uint8Array) || payload.length === 0) {
    throw new TypeError("scriptCatalogue: Plutus V3 payload must be a non-empty Uint8Array");
  }
  const preimage = new Uint8Array(payload.length + 1);
  preimage[0] = 0x03;
  preimage.set(payload, 1);
  return bytesToHex(blake2b_224(preimage));
}

/** Cardano `hashScriptInAnyLang` for a cardano-ledger-ts Script value (lowercase hex). */
export function cardanoScriptHashHex(script: Script): string {
  return script.hash.toString().toLowerCase();
}

function parsePlutusScriptArtifact(
  role: HydraScriptRole,
  source: string,
  json: PlutusFileJson,
): HydraScriptArtifact {
  if (json.type !== "PlutusScriptV3") {
    throw new Error(`scriptCatalogue: ${source} type is ${String(json.type)}, expected PlutusScriptV3`);
  }
  if (typeof json.cborHex !== "string" || !/^[0-9a-fA-F]+$/.test(json.cborHex) || json.cborHex.length % 2 !== 0) {
    throw new Error(`scriptCatalogue: ${source} has invalid cborHex`);
  }
  const payloadBytes = hexToBytes(json.cborHex);
  const decoded = Cbor.parse(payloadBytes);
  if (!(decoded instanceof CborBytes)) {
    throw new Error(`scriptCatalogue: ${source} cborHex is not a CBOR byte string`);
  }
  const programBytes = decoded.buffer;
  const hash = hashPlutusV3ScriptPayload(payloadBytes);
  const script = Script.fromJson(json as unknown as { type: string }) as Script;
  const libraryHash = cardanoScriptHashHex(script);
  if (libraryHash !== hash) {
    throw new Error(
      `scriptCatalogue: ${source} hash mismatch: blake2b(0x03||payload)=${hash} vs Script.hash=${libraryHash}`,
    );
  }
  return {
    role,
    scriptName: HYDRA_SCRIPT_TITLES[role],
    source,
    description: json.description ?? "",
    type: "PlutusScriptV3",
    cborHex: json.cborHex,
    hash,
    size: payloadBytes.length,
    programBytes,
    payloadBytes,
    script,
  };
}

interface BlueprintValidator {
  readonly title?: string;
  readonly compiledCode?: string;
  readonly hash?: string;
}

interface BlueprintJson {
  readonly validators?: readonly BlueprintValidator[];
}

function readJsonFile<T>(path: string, source: string): T {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    throw new Error(`scriptCatalogue: cannot read ${source}: ${(error as Error).message}`);
  }
  return JSON.parse(text) as T;
}

function buildHydraScripts(contractsRoot: string): HydraScripts {
  const headJson = readJsonFile<PlutusFileJson>(join(contractsRoot, "scripts", "vHead.plutus"), "contracts/scripts/vHead.plutus");
  const mintingJson = readJsonFile<PlutusFileJson>(join(contractsRoot, "scripts", "mHead.plutus"), "contracts/scripts/mHead.plutus");
  const crsJson = readJsonFile<PlutusFileJson>(join(contractsRoot, "scripts", "vCRS.plutus"), "contracts/scripts/vCRS.plutus");

  const blueprint = readJsonFile<BlueprintJson>(join(contractsRoot, "plutus.json"), "contracts/plutus.json");
  const depositValidator = blueprint.validators?.[0];
  if (depositValidator === undefined || typeof depositValidator.compiledCode !== "string") {
    throw new Error("scriptCatalogue: contracts/plutus.json validators[0].compiledCode is missing");
  }
  const depositJson: PlutusFileJson = {
    type: "PlutusScriptV3",
    description: depositValidator.title ?? "deposit.deposit.spend",
    cborHex: depositValidator.compiledCode,
  };

  const artifacts: HydraScriptArtifacts = {
    minting: parsePlutusScriptArtifact("minting", "contracts/scripts/mHead.plutus", mintingJson),
    head: parsePlutusScriptArtifact("head", "contracts/scripts/vHead.plutus", headJson),
    deposit: parsePlutusScriptArtifact("deposit", "contracts/plutus.json#validators[0]", depositJson),
    crs: parsePlutusScriptArtifact("crs", "contracts/scripts/vCRS.plutus", crsJson),
  };

  const declaredDepositHash = depositValidator.hash?.toLowerCase();
  if (declaredDepositHash !== undefined && declaredDepositHash !== artifacts.deposit.hash) {
    throw new Error(
      `scriptCatalogue: plutus.json validators[0].hash ${declaredDepositHash} != computed ${artifacts.deposit.hash}`,
    );
  }

  const catalogue: HydraScriptCatalogue = {
    mintingScriptHash: artifacts.minting.hash,
    mintingScriptSize: artifacts.minting.size,
    headScriptHash: artifacts.head.hash,
    headScriptSize: artifacts.head.size,
    depositScriptHash: artifacts.deposit.hash,
    depositScriptSize: artifacts.deposit.size,
    crsScriptHash: artifacts.crs.hash,
    crsScriptSize: artifacts.crs.size,
  };

  console.log(
    `event=script_catalogue head=${catalogue.headScriptHash} head_bytes=${catalogue.headScriptSize} ` +
      `minting=${catalogue.mintingScriptHash} minting_bytes=${catalogue.mintingScriptSize} ` +
      `crs=${catalogue.crsScriptHash} crs_bytes=${catalogue.crsScriptSize} ` +
      `deposit=${catalogue.depositScriptHash} deposit_bytes=${catalogue.depositScriptSize} ok=true`,
  );

  return { catalogue, artifacts };
}

/** Load and hash the vendored Hydra scripts (memoised per contracts root). */
export function hydraScripts(contractsRoot: string = DEFAULT_CONTRACTS_ROOT): HydraScripts {
  const cached = cache.get(contractsRoot);
  if (cached !== undefined) return cached;
  const built = buildHydraScripts(contractsRoot);
  cache.set(contractsRoot, built);
  return built;
}

/** Haskell-shaped `HydraScriptCatalogue` computed from the vendored artifacts. */
export function hydraScriptCatalogue(contractsRoot: string = DEFAULT_CONTRACTS_ROOT): HydraScriptCatalogue {
  return hydraScripts(contractsRoot).catalogue;
}

/** Full script artifacts (bytes + lenient cardano-ledger-ts Script values). */
export function hydraScriptArtifacts(contractsRoot: string = DEFAULT_CONTRACTS_ROOT): HydraScriptArtifacts {
  return hydraScripts(contractsRoot).artifacts;
}
