import { test, expect } from "bun:test";
import { readFileSync } from "node:fs";
import { Script } from "@harmoniclabs/cardano-ledger-ts";

const ROOT = `${import.meta.dir}/..`;
const CONTRACTS = `${ROOT}/contracts`;
const VERSION = readFileSync(`${CONTRACTS}/VERSION`, "utf8");

const SHA_HEAD = "89b3a80b70c0978c01c6123c6b685cda7adb4540e3693e58c207480b";
const SHA_MHEAD = "3eef2622d989c589a22eb8c5f141c3a1a7fc27cf34ff4b9562a1b2d2";
const SHA_VCRS = "74be3f1cceed792db9fcb21101f8cfb61876853b8e61f5057cf7fc6d";

test("VERSION pins hydra 2.5.0 at the frozen upstream commit", () => {
  expect(VERSION).toContain("upstream: cardano-scaling/hydra");
  expect(VERSION).toContain("commit: 343292628ec5f2b0c4306e108378cc46b906b525");
  expect(VERSION).toContain("hydra-node: 2.5.0");
  expect(VERSION).toContain("network protocol version: 2");
});

test("SHA256SUMS verifies every vendored artifact", () => {
  const proc = Bun.spawnSync(["sha256sum", "-c", "SHA256SUMS"], { cwd: CONTRACTS });
  expect(proc.exitCode).toBe(0);
  const out = proc.stdout.toString();
  expect(out).toContain("trusted_setup.json");
});

test("vendored Plutus V3 scripts parse and keep their pinned hashes", () => {
  const expected: [string, string, number, number][] = [
    ["scripts/vHead.plutus", SHA_HEAD, 10424, 20961],
    ["scripts/mHead.plutus", SHA_MHEAD, 3522, 7157],
    ["scripts/vCRS.plutus", SHA_VCRS, 1512, 3136],
  ];
  for (const [file, hash, byteLen, fileLen] of expected) {
    const raw = readFileSync(`${CONTRACTS}/${file}`, "utf8");
    expect(raw.length).toBe(fileLen);
    const json = JSON.parse(raw);
    expect(json.type).toBe("PlutusScriptV3");
    expect(json.cborHex.length).toBeGreaterThan(0);
    const script = Script.fromJson(json);
    expect(script.bytes.length).toBe(byteLen);
    expect(script.hash.toString()).toBe(hash);
  }
});

test("KZG trusted setup has 32768 G1 / 32768 Lagrange / 65 G2 compressed points", () => {
  const crs = JSON.parse(readFileSync(`${CONTRACTS}/trusted_setup.json`, "utf8"));
  expect(crs.g1_monomial.length).toBe(32768);
  expect(crs.g1_lagrange.length).toBe(32768);
  expect(crs.g2_monomial.length).toBe(65);
  const hex = /^0x[0-9a-f]+$/i;
  expect(crs.g1_monomial[0]).toMatch(hex);
  expect(crs.g1_monomial[0].length).toBe(98); // 48-byte compressed + 0x
  expect(crs.g2_monomial[0]).toMatch(hex);
  expect(crs.g2_monomial[0].length).toBe(194); // 96-byte compressed + 0x
});

test("api.yaml parses as an AsyncAPI document carrying the Hydra message schema", () => {
  const doc = Bun.YAML.parse(readFileSync(`${CONTRACTS}/api.yaml`, "utf8")) as {
    asyncapi?: string;
    channels?: Record<string, unknown>;
    components?: { messages?: Record<string, unknown>; schemas?: Record<string, unknown> };
  };
  expect(doc.asyncapi).toBeTruthy();
  expect(Object.keys(doc.channels ?? {}).length).toBeGreaterThan(0);
  expect(Object.keys(doc.components?.messages ?? {}).length).toBeGreaterThan(0);
  expect(Object.keys(doc.components?.schemas ?? {}).length).toBeGreaterThan(0);
  expect(readFileSync(`${CONTRACTS}/common.yaml`, "utf8").length).toBeGreaterThan(0);
});

test("networks.json carries the 2.5.0 published script tx ids for mainnet/preprod/preview", () => {
  const nets = JSON.parse(readFileSync(`${CONTRACTS}/networks.json`, "utf8"));
  expect(Object.keys(nets).sort()).toEqual(["mainnet", "preprod", "preview"]);
  expect(nets.mainnet).toBe(
    "bea2540ae861a095e9a15fe51ad053a5d89473803aa1e74d65cd4cfa159001f5,8b16ab1b78f080ebf294ae93a48d73a4456afcc7ab21d6d43ef6e09399ff58bd",
  );
  expect(nets.preprod).toBe(
    "55d502f0a4cb56188e2144251dd1e7af101401e2c8696114fa0bd37da5379d73,0b524a045158ae47bd6d5db3ff2ae0b5137e680f55a3042f35ca9232c56842c1",
  );
  expect(nets.preview).toBe(
    "f968e0ee280fe2fdcc53de74aa157f22279618dd2cc81acf77813a14350c3039,65041c065c296230848a380ff75bb3be87794e72e27fe54ca037518f585a2e3a",
  );
});

test("golden tx sample parses (5 Conway-era samples with cborHex)", () => {
  const g = JSON.parse(readFileSync(`${CONTRACTS}/golden/ReasonablySized-tx-conway.json`, "utf8"));
  expect(g.samples.length).toBe(5);
  for (const s of g.samples) {
    expect(s.cborHex).toMatch(/^[0-9a-f]+$/);
    expect(s.txId).toMatch(/^[0-9a-f]{64}$/);
  }
});

test("plutus.json blueprint parses (2 validators) and genesis cost model has 297 entries", () => {
  const b = JSON.parse(readFileSync(`${CONTRACTS}/plutus.json`, "utf8"));
  expect(b.validators.length).toBe(2);
  expect(b.validators[0].title).toBe("deposit.deposit.spend");
  const p = JSON.parse(readFileSync(`${CONTRACTS}/genesis/protocol-parameters-dijkstra.json`, "utf8"));
  expect(p.plutusV3CostModel.length).toBe(297);
  expect(p.plutusV3CostModel.every((n: unknown) => Number.isInteger(n))).toBe(true);
});

test("upstream Apache-2.0 LICENSE is vendored", () => {
  const lic = readFileSync(`${CONTRACTS}/LICENSE`, "utf8");
  expect(lic).toContain("Apache License");
  expect(lic).toContain("Version 2.0");
});
