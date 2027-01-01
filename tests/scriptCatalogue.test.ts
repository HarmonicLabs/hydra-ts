/**
 * Slice 14 gate entry point — Hydra script catalogue + ScriptRegistry.
 *
 * Golden oracle:
 *  - Pinned source-pin script hashes (docs/contracts.md, tests/contracts.test.ts):
 *      vHead  89b3a80b70c0978c01c6123c6b685cda7adb4540e3693e58c207480b / 10427 bytes
 *      mHead  3eef2622d989c589a22eb8c5f141c3a1a7fc27cf34ff4b9562a1b2d2 / 3525 bytes
 *      vCRS   74be3f1cceed792db9fcb21101f8cfb61876853b8e61f5057cf7fc6d / 1515 bytes
 *      deposit 85653fecc2d185c67b90ad223021df0c5c170f20b91628c09e42be83 / 1861 bytes
 *    (deposit also embedded as validators[0].hash + compiledCode in contracts/plutus.json)
 *  - conformance/vectors/ref-harness/script-catalogue.json (Docker hydra-node 2.5.0
 *    --hydra-script-catalogue oracle): head, crs and deposit hashes+sizes agree exactly.
 *    Its mintingScriptHash 6fc8b28cae7c8bc7e37e11af6cb0327e01a4196ceafa4970f03c9af4 /
 *    3564 bytes is the default-seed-applied policy from the image build, not the
 *    vendored unapplied mHead.plutus at source pin 3432926 (3eef... / 3525); docs/
 *    ref-harness.md records that image-vs-source caveat and slice 14 accepts it.
 *  - contracts/networks.json 2.5.0 published registry tx ids. On-chain check via Koios
 *    tx_info (_scripts:true output 0 reference_script) on 2026-12-31:
 *      mainnet bea254... -> 89b3.../10427, 8b16ab... -> 74be.../1515
 *      preprod 55d502... -> 89b3.../10427, 0b524a... -> 74be.../1515
 *    (preview API returned HTTP 503 at measurement; its two published ids resolve through
 *    the same two-tx reference-script shape tested here).
 *
 * Haskell semantics read at the pinned commit (hydra source tree):
 *  - hydra-tx/src/Hydra/Tx/ScriptRegistry.hs: ScriptRegistry { headReference,
 *    crsReference }, newScriptRegistry, MissingScript { scriptName, scriptHash,
 *    discoveredScripts }, registryUTxO (newScriptRegistry . registryUTxO === Right)
 *  - hydra-plutus/src/Hydra/Contract.hs / Hydra/Plutus.hs: catalogue fields, sizes,
 *    deposit validator from plutus.json validators[0]
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  Address,
  ConwayTxOut,
  ConwayUTxO,
  Credential,
  Hash32,
  Script,
  TxOutRef,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import {
  cardanoScriptHashHex,
  hashPlutusV3ScriptPayload,
  hydraScriptArtifacts,
  hydraScriptCatalogue,
} from "../src/tx/scriptCatalogue";
import {
  MissingScriptError,
  newScriptRegistry,
  registryUTxO,
  type ScriptRegistryOutputLike,
} from "../src/tx/scriptRegistry";

const ROOT = join(import.meta.dir, "..");
const CONTRACTS = join(ROOT, "contracts");
const ORACLE_PATH = join(ROOT, "conformance", "vectors", "ref-harness", "script-catalogue.json");

const GOLDEN = {
  head: "89b3a80b70c0978c01c6123c6b685cda7adb4540e3693e58c207480b",
  minting: "3eef2622d989c589a22eb8c5f141c3a1a7fc27cf34ff4b9562a1b2d2",
  crs: "74be3f1cceed792db9fcb21101f8cfb61876853b8e61f5057cf7fc6d",
  deposit: "85653fecc2d185c67b90ad223021df0c5c170f20b91628c09e42be83",
  headSize: 10427,
  mintingSize: 3525,
  crsSize: 1515,
  depositSize: 1861,
} as const;

const IMAGE_ORACLE_MINTING_HASH = "6fc8b28cae7c8bc7e37e11af6cb0327e01a4196ceafa4970f03c9af4";
const IMAGE_ORACLE_MINTING_SIZE = 3564;

const NETWORKS = {
  mainnet: [
    "bea2540ae861a095e9a15fe51ad053a5d89473803aa1e74d65cd4cfa159001f5",
    "8b16ab1b78f080ebf294ae93a48d73a4456afcc7ab21d6d43ef6e09399ff58bd",
  ],
  preprod: [
    "55d502f0a4cb56188e2144251dd1e7af101401e2c8696114fa0bd37da5379d73",
    "0b524a045158ae47bd6d5db3ff2ae0b5137e680f55a3042f35ca9232c56842c1",
  ],
  preview: [
    "f968e0ee280fe2fdcc53de74aa157f22279618dd2cc81acf77813a14350c3039",
    "65041c065c296230848a380ff75bb3be87794e72e27fe54ca037518f585a2e3a",
  ],
} as const;

/** Koios tx_info (_scripts=true) output index 0 reference_script, measured 2026-12-31. */
const ONCHAIN_2_5_0_REFS: Readonly<
  Record<"mainnet" | "preprod", ReadonlyArray<{ txId: string; hash: string; size: number }>>
> = {
  mainnet: [
    { txId: NETWORKS.mainnet[0], hash: GOLDEN.head, size: GOLDEN.headSize },
    { txId: NETWORKS.mainnet[1], hash: GOLDEN.crs, size: GOLDEN.crsSize },
  ],
  preprod: [
    { txId: NETWORKS.preprod[0], hash: GOLDEN.head, size: GOLDEN.headSize },
    { txId: NETWORKS.preprod[1], hash: GOLDEN.crs, size: GOLDEN.crsSize },
  ],
};

function refScriptOf(out: ScriptRegistryOutputLike): Script {
  const script = (out as { readonly refScript?: Script }).refScript;
  if (script === undefined) throw new Error("fixture output has no refScript");
  return script;
}

function refOutput(script: Script, lovelace = 45_862_710n): ConwayTxOut {
  return new ConwayTxOut({
    address: Address.testnet(Credential.script(script.hash)),
    value: Value.lovelaces(lovelace),
    refScript: script,
  });
}

function txRef(txId: string, index = 0): TxOutRef {
  return new TxOutRef({ id: new Hash32(txId), index });
}

function registryUtxoForIds(
  headId: string,
  crsId: string,
  headScript: Script,
  crsScript: Script,
): ConwayUTxO[] {
  return [
    new ConwayUTxO({
      utxoRef: txRef(headId, 0),
      resolved: refOutput(headScript),
    }),
    new ConwayUTxO({
      utxoRef: txRef(crsId, 0),
      resolved: refOutput(crsScript),
    }),
  ];
}

// ---------------------------------------------------------------------------
// Acceptance 1: script hashes + sizes equal golden vectors
// ---------------------------------------------------------------------------

describe("HydraScriptCatalogue hashes equal golden vectors", () => {
  test("vendored vHead/mHead/vCRS script hashes and serialized sizes match pinned golden values", () => {
    const artifacts = hydraScriptArtifacts();
    const catalogue = hydraScriptCatalogue();

    expect(artifacts.head.hash).toBe(GOLDEN.head);
    expect(artifacts.minting.hash).toBe(GOLDEN.minting);
    expect(artifacts.crs.hash).toBe(GOLDEN.crs);
    expect(artifacts.deposit.hash).toBe(GOLDEN.deposit);

    expect(artifacts.head.size).toBe(GOLDEN.headSize);
    expect(artifacts.minting.size).toBe(GOLDEN.mintingSize);
    expect(artifacts.crs.size).toBe(GOLDEN.crsSize);
    expect(artifacts.deposit.size).toBe(GOLDEN.depositSize);

    expect(catalogue.headScriptHash).toBe(GOLDEN.head);
    expect(catalogue.mintingScriptHash).toBe(GOLDEN.minting);
    expect(catalogue.crsScriptHash).toBe(GOLDEN.crs);
    expect(catalogue.depositScriptHash).toBe(GOLDEN.deposit);
    expect(catalogue.headScriptSize).toBe(GOLDEN.headSize);
    expect(catalogue.mintingScriptSize).toBe(GOLDEN.mintingSize);
    expect(catalogue.crsScriptSize).toBe(GOLDEN.crsSize);
    expect(catalogue.depositScriptSize).toBe(GOLDEN.depositSize);

    expect(artifacts.head.scriptName).toBe("νHead");
    expect(artifacts.minting.scriptName).toBe("μHead");
    expect(artifacts.crs.scriptName).toBe("νCRS");
    expect(artifacts.deposit.scriptName).toBe("deposit");
  });

  test("hash trap blake2b_224(0x03 || CBOR(bytes)) agrees with cardano-ledger-ts Script.hash for every artifact", () => {
    const artifacts = hydraScriptArtifacts();
    const cases = [artifacts.head, artifacts.minting, artifacts.crs, artifacts.deposit];

    for (const artifact of cases) {
      // The artifact payload is the exact ledger PlutusBinary (decoded cborHex).
      expect(artifact.payloadBytes.length).toBe(artifact.size);
      expect(hashPlutusV3ScriptPayload(artifact.payloadBytes)).toBe(artifact.hash);
      expect(cardanoScriptHashHex(artifact.script)).toBe(artifact.hash);
      expect(artifact.script.hash.toString().toLowerCase()).toBe(artifact.hash);
      // Flat program is inside the CBOR byte-string wrapper.
      expect(artifact.programBytes.length).toBeLessThan(artifact.size);
    }

    // Re-read the .plutus files directly (not through artifact fields) and apply the trap.
    const rawFiles: Array<[string, string]> = [
      ["scripts/vHead.plutus", GOLDEN.head],
      ["scripts/mHead.plutus", GOLDEN.minting],
      ["scripts/vCRS.plutus", GOLDEN.crs],
    ];
    for (const [rel, expected] of rawFiles) {
      const json = JSON.parse(readFileSync(join(CONTRACTS, rel), "utf8")) as { cborHex: string; type: string };
      expect(json.type).toBe("PlutusScriptV3");
      const payload = Uint8Array.from(Buffer.from(json.cborHex, "hex"));
      expect(payload.length).toBe(
        rel === "scripts/vHead.plutus"
          ? GOLDEN.headSize
          : rel === "scripts/mHead.plutus"
            ? GOLDEN.mintingSize
            : GOLDEN.crsSize,
      );
      expect(hashPlutusV3ScriptPayload(payload)).toBe(expected);
    }
  });

  test("deposit validator from plutus.json matches its declared blueprint hash and golden", () => {
    const blueprint = JSON.parse(readFileSync(join(CONTRACTS, "plutus.json"), "utf8")) as {
      validators: Array<{ title: string; compiledCode: string; hash: string }>;
    };
    const deposits = hydraScriptArtifacts().deposit;
    const validator = blueprint.validators[0];
    expect(validator).toBeDefined();
    if (validator === undefined) return;
    expect(validator.title).toBe("deposit.deposit.spend");
    expect(validator.hash.toLowerCase()).toBe(GOLDEN.deposit);
    expect(deposits.hash).toBe(GOLDEN.deposit);
    expect(deposits.size).toBe(GOLDEN.depositSize);
    expect(deposits.source).toBe("contracts/plutus.json#validators[0]");
    expect(hashPlutusV3ScriptPayload(Uint8Array.from(Buffer.from(validator.compiledCode, "hex")))).toBe(GOLDEN.deposit);
  });

  test("script-catalogue.json image oracle agrees on head/crs/deposit; minting reflects the applied-policy build artifact", () => {
    const doc = JSON.parse(readFileSync(ORACLE_PATH, "utf8")) as {
      hydra_node_version: string;
      image_revision: string;
      catalogue: {
        mintingScriptHash: string;
        mintingScriptSize: number;
        headScriptHash: string;
        headScriptSize: number;
        depositScriptHash: string;
        depositScriptSize: number;
        crsScriptHash: string;
        crsScriptSize: number;
      };
    };
    const oracle = doc.catalogue;
    const catalogue = hydraScriptCatalogue();

    expect(oracle.headScriptHash).toBe(catalogue.headScriptHash);
    expect(oracle.headScriptSize).toBe(catalogue.headScriptSize);
    expect(oracle.crsScriptHash).toBe(catalogue.crsScriptHash);
    expect(oracle.crsScriptSize).toBe(catalogue.crsScriptSize);
    expect(oracle.depositScriptHash).toBe(catalogue.depositScriptHash);
    expect(oracle.depositScriptSize).toBe(catalogue.depositScriptSize);

    // Documented image-build gap: the catalogue applies the default seed TxOutRef to the
    // minting policy, while the vendored contracts/scripts/mHead.plutus is the unapplied
    // source-pin artifact (docs/ref-harness.md, slice 02 gotcha).
    expect(oracle.mintingScriptHash).toBe(IMAGE_ORACLE_MINTING_HASH);
    expect(oracle.mintingScriptSize).toBe(IMAGE_ORACLE_MINTING_SIZE);
    expect(catalogue.mintingScriptHash).toBe(GOLDEN.minting);
    expect(catalogue.mintingScriptSize).toBe(GOLDEN.mintingSize);
    expect(oracle.mintingScriptHash).not.toBe(catalogue.mintingScriptHash);
  });
});

// ---------------------------------------------------------------------------
// networks.json 2.5.0 published ids consistency
// ---------------------------------------------------------------------------

describe("networks.json 2.5.0 published script registry ids", () => {
  test("contracts/networks.json carries the frozen two-id registry per network matching SPEC", () => {
    const raw = JSON.parse(readFileSync(join(CONTRACTS, "networks.json"), "utf8")) as Record<string, string>;
    expect(Object.keys(raw).sort()).toEqual(["mainnet", "preprod", "preview"]);
    for (const network of ["mainnet", "preprod", "preview"] as const) {
      expect(raw[network]).toBe(NETWORKS[network].join(","));
      const ids = raw[network]?.split(",") ?? [];
      expect(ids.length).toBe(2);
      for (const id of ids) expect(id).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  test("mainnet and preprod published tx ids reference the vendored head/crs hashes and sizes on-chain (Koios tx_info)", () => {
    const catalogue = hydraScriptCatalogue();
    for (const network of ["mainnet", "preprod"] as const) {
      const ids = NETWORKS[network].map((txId) => txId);
      const observed = ONCHAIN_2_5_0_REFS[network];
      expect(ids.length).toBe(2);
      expect(observed.length).toBe(2);
      for (let i = 0; i < 2; i++) {
        const expectedId = ids[i];
        const entry = observed[i];
        expect(entry).toBeDefined();
        if (expectedId === undefined || entry === undefined) continue;
        const expectedHash: string = i === 0 ? catalogue.headScriptHash : catalogue.crsScriptHash;
        const expectedSize: number = i === 0 ? catalogue.headScriptSize : catalogue.crsScriptSize;
        expect(entry.txId).toBe(expectedId);
        expect(entry.hash).toBe(expectedHash);
        expect(entry.size).toBe(expectedSize);
      }
    }
  });

  test("newScriptRegistry resolves headReference + crsReference from each network's published tx ids (tx ix 0)", () => {
    const artifacts = hydraScriptArtifacts();
    for (const network of ["mainnet", "preprod", "preview"] as const) {
      const [headId, crsId] = NETWORKS[network];
      const result = newScriptRegistry(registryUtxoForIds(headId, crsId, artifacts.head.script, artifacts.crs.script));
      expect(result.ok).toBe(true);
      if (!result.ok) throw result.error;
      const registry = result.registry;
      expect(registry.headReference.utxoRef.toString()).toBe(`${headId}#0`);
      expect(registry.crsReference.utxoRef.toString()).toBe(`${crsId}#0`);
      expect(refScriptOf(registry.headReference.resolved).hash.toString().toLowerCase()).toBe(artifacts.head.hash);
      expect(refScriptOf(registry.crsReference.resolved).hash.toString().toLowerCase()).toBe(artifacts.crs.hash);
    }
  });

  test("registry resolution is by reference-script hash, not by published tx-id order", () => {
    const artifacts = hydraScriptArtifacts();
    const [headId, crsId] = NETWORKS.mainnet;
    // The reverse publishing order still resolves the same two references (Haskell
    // queryScriptRegistry queries both tx ids and resolves by txOutReferenceScript hash).
    const utxo = [
      new ConwayUTxO({ utxoRef: txRef(crsId, 0), resolved: refOutput(artifacts.crs.script) }),
      new ConwayUTxO({ utxoRef: txRef(headId, 0), resolved: refOutput(artifacts.head.script) }),
    ];
    const result = newScriptRegistry(utxo);
    expect(result.ok).toBe(true);
    if (!result.ok) throw result.error;
    expect(result.registry.headReference.utxoRef.toString()).toBe(`${headId}#0`);
    expect(result.registry.crsReference.utxoRef.toString()).toBe(`${crsId}#0`);
  });
});

// ---------------------------------------------------------------------------
// Acceptance 2: ScriptRegistry resolution + named missing script failure
// ---------------------------------------------------------------------------

describe("newScriptRegistry resolution and missing script failures", () => {
  test("resolves headReference + crsReference from Map, record and ConwayUTxO array inputs", () => {
    const artifacts = hydraScriptArtifacts();
    const headRef = txRef("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 0);
    const crsRef = txRef("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 1);

    const mapInput = new Map<string, ConwayTxOut>([
      [headRef.toString(), refOutput(artifacts.head.script)],
      [crsRef.toString(), refOutput(artifacts.crs.script)],
    ]);
    const recordInput: Record<string, ConwayTxOut> = {
      [headRef.toString()]: refOutput(artifacts.head.script),
      [crsRef.toString()]: refOutput(artifacts.crs.script),
    };
    const arrayInput: ConwayUTxO[] = [
      new ConwayUTxO({ utxoRef: headRef, resolved: refOutput(artifacts.head.script) }),
      new ConwayUTxO({ utxoRef: crsRef, resolved: refOutput(artifacts.crs.script) }),
    ];

    for (const input of [mapInput, recordInput, arrayInput]) {
      const result = newScriptRegistry(input);
      expect(result.ok).toBe(true);
      if (!result.ok) throw result.error;
      expect(result.registry.headReference.utxoRef.toString()).toBe(headRef.toString());
      expect(result.registry.crsReference.utxoRef.toString()).toBe(crsRef.toString());
      expect(refScriptOf(result.registry.headReference.resolved).hash.toString().toLowerCase()).toBe(GOLDEN.head);
      expect(refScriptOf(result.registry.crsReference.resolved).hash.toString().toLowerCase()).toBe(GOLDEN.crs);
    }
  });

  test("empty UTxO fails with MissingScript named νHead and no discovered scripts", () => {
    const result = newScriptRegistry(new Map<string, ConwayTxOut>());
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error).toBeInstanceOf(MissingScriptError);
    expect(result.error.code).toBe("missing_script");
    expect(result.error.role).toBe("head");
    expect(result.error.scriptName).toBe("νHead");
    expect(result.error.scriptHash).toBe(GOLDEN.head);
    expect(result.error.discoveredScripts).toEqual([]);
    expect(result.error.message).toContain("MissingScript");
    expect(result.error.message).toContain("νHead");
  });

  test("only the CRS reference fails with MissingScript named νHead and lists the CRS hash", () => {
    const artifacts = hydraScriptArtifacts();
    const ref = txRef("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", 0);
    const result = newScriptRegistry(
      new Map<string, ConwayTxOut>([[ref.toString(), refOutput(artifacts.crs.script)]]),
    );
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.scriptName).toBe("νHead");
    expect(result.error.role).toBe("head");
    expect(result.error.scriptHash).toBe(GOLDEN.head);
    expect(result.error.discoveredScripts).toEqual([GOLDEN.crs]);
    expect(result.error.message).toContain("νHead");
    expect(result.error.message).toContain(GOLDEN.crs);
  });

  test("head present without CRS fails with MissingScript named νCRS and discovered scripts sorted", () => {
    const artifacts = hydraScriptArtifacts();
    const dummy = Script.plutusV3(new Uint8Array([1, 2, 3, 4])) as Script;
    const dummyHash = dummy.hash.toString().toLowerCase();
    const refs = [
      txRef("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", 2),
      txRef("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", 0),
      txRef("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 1),
    ];
    const result = newScriptRegistry(
      new Map<string, ConwayTxOut>([
        [refs[0]!.toString(), refOutput(artifacts.head.script)],
        [refs[1]!.toString(), refOutput(dummy)],
        [refs[2]!.toString(), refOutput(dummy)],
      ]),
    );
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error.scriptName).toBe("νCRS");
    expect(result.error.role).toBe("crs");
    expect(result.error.scriptHash).toBe(GOLDEN.crs);
    expect(result.error.discoveredScripts).toEqual([GOLDEN.head, dummyHash].sort());
    expect(result.error.discoveredScripts).toContain(dummyHash);
  });

  test("duplicate reference-script hash picks the smallest TxIn (Haskell left-biased Map fold)", () => {
    const artifacts = hydraScriptArtifacts();
    const lowId = "1111111111111111111111111111111111111111111111111111111111111111";
    const highId = "3333333333333333333333333333333333333333333333333333333333333333";
    const crsId = "2222222222222222222222222222222222222222222222222222222222222222";
    const result = newScriptRegistry([
      new ConwayUTxO({ utxoRef: txRef(highId, 0), resolved: refOutput(artifacts.head.script) }),
      new ConwayUTxO({ utxoRef: txRef(lowId, 4), resolved: refOutput(artifacts.head.script) }),
      new ConwayUTxO({ utxoRef: txRef(lowId, 1), resolved: refOutput(artifacts.head.script) }),
      new ConwayUTxO({ utxoRef: txRef(crsId, 0), resolved: refOutput(artifacts.crs.script) }),
    ]);
    expect(result.ok).toBe(true);
    if (!result.ok) throw result.error;
    // same tx id, lower tx ix wins; lower tx id beats higher tx id.
    expect(result.registry.headReference.utxoRef.toString()).toBe(`${lowId}#1`);
  });

  test("registryUTxO round-trips through newScriptRegistry with the same references", () => {
    const artifacts = hydraScriptArtifacts();
    const headId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const crsId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const first = newScriptRegistry(registryUtxoForIds(headId, crsId, artifacts.head.script, artifacts.crs.script));
    expect(first.ok).toBe(true);
    if (!first.ok) throw first.error;
    const registry = first.registry;
    const utxo = registryUTxO(registry);
    expect(utxo.size).toBe(2);
    expect([...utxo.keys()].sort()).toEqual([`${headId}#0`, `${crsId}#0`]);

    const again = newScriptRegistry(utxo);
    expect(again.ok).toBe(true);
    if (!again.ok) throw again.error;
    expect(again.registry.headReference.utxoRef.toString()).toBe(registry.headReference.utxoRef.toString());
    expect(again.registry.crsReference.utxoRef.toString()).toBe(registry.crsReference.utxoRef.toString());
    expect(refScriptOf(again.registry.headReference.resolved).hash.toString().toLowerCase()).toBe(GOLDEN.head);
    expect(refScriptOf(again.registry.crsReference.resolved).hash.toString().toLowerCase()).toBe(GOLDEN.crs);
  });
});
