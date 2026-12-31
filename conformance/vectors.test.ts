/**
 * Standing check for the frozen golden vector corpus (slice 03).
 *
 * `bun run vectors:check` runs this file. It reads committed files under conformance/vectors/
 * (plus the independent conformance/vectors/reference.ts helpers, contracts/api.yaml and the
 * vendored upstream lock); it never imports src/** and must not be run with a mutation of the
 * vectors.
 */
import { expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import {
  blake2b_224,
  blake2b_256,
  bls12_381_G1_uncompress,
  bls12_381_G2_add,
  bls12_381_G2_compress,
  bls12_381_G2_scalarMul,
  bls12_381_G2_uncompress,
  bls12_381_finalVerify,
  bls12_381_millerLoop,
  deriveEd25519PublicKey_sync,
  sha2_256_sync,
  verifyEd25519Signature_sync,
} from "@harmoniclabs/crypto";
import { DataB, DataI, DataList, dataToCbor } from "@harmoniclabs/plutus-data";
import {
  refAccSize,
  refAccumulatorHash,
  refBuild,
  refCommitG1,
  refLoadCrs,
  refPolyFromRoots,
  refRemove,
  refScalarFromBytes,
} from "./vectors/reference";

const REPO_ROOT = join(import.meta.dir, "..");
const VECTORS_DIR = join(import.meta.dir, "vectors");
const COMMIT = "343292628ec5f2b0c4306e108378cc46b906b525";

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type JsonObject = { [key: string]: Json };

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(Buffer.from(bytes)).digest("hex");
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function fromHex(h: string): Uint8Array {
  if (h.length % 2 !== 0) throw new Error(`odd hex length ${h.length}`);
  return new Uint8Array(Buffer.from(h, "hex"));
}

function listJsonFiles(dir: string, relPrefix: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith(".")) continue;
    const rel = `${relPrefix}/${entry.name}`;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listJsonFiles(full, rel));
    else if (entry.isFile() && entry.name.endsWith(".json")) out.push(rel);
  }
  return out;
}

interface SumEntry {
  hash: string;
  path: string;
}

function parseSha256Sums(): SumEntry[] {
  const text = readFileSync(join(VECTORS_DIR, "SHA256SUMS"), "utf8");
  return text
    .split("\n")
    .filter((line) => line.length > 0)
    .map((line) => {
      const m = /^([0-9a-f]{64}) {2}(.+)$/.exec(line);
      if (!m) throw new Error(`malformed SHA256SUMS line: ${line}`);
      return { hash: m[1]!, path: m[2]! };
    });
}

const JSON_FILES = listJsonFiles(VECTORS_DIR, "conformance/vectors").sort();
const SUMS = parseSha256Sums();
const REF_CRS = refLoadCrs();

test("SHA256SUMS lists every vector JSON file exactly once and verifies via sha256sum -c", () => {
  expect(SUMS.map((e) => e.path).sort()).toEqual(JSON_FILES);
  expect(SUMS.length).toBe(JSON_FILES.length);
  for (const entry of SUMS) {
    const bytes = new Uint8Array(readFileSync(join(REPO_ROOT, entry.path)));
    expect(sha256Hex(bytes)).toBe(entry.hash);
  }
  const proc = spawnSync("sha256sum", ["-c", "conformance/vectors/SHA256SUMS"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  expect(proc.status).toBe(0);
  for (const line of proc.stdout.trim().split("\n")) expect(line).toEndWith(": OK");
});

const PARSED = new Map<string, JsonObject>();
test("every vector file parses as JSON and pins the upstream commit where present", () => {
  for (const rel of JSON_FILES) {
    const text = readFileSync(join(REPO_ROOT, rel), "utf8");
    const value = JSON.parse(text) as Json;
    expect(value !== null && typeof value === "object" && !Array.isArray(value)).toBe(true);
    const obj = value as JsonObject;
    PARSED.set(rel, obj);
    if ("upstream_commit" in obj) expect(obj.upstream_commit).toBe(COMMIT);
  }
  const manifest = PARSED.get("conformance/vectors/ref-harness/manifest.json")!;
  const entries = manifest.files as Json[];
  expect(entries.length).toBe(6);
  for (const entry of entries) {
    const file = entry as JsonObject;
    const rel = `conformance/vectors/ref-harness/${String(file.file)}`;
    const bytes = new Uint8Array(readFileSync(join(REPO_ROOT, rel)));
    expect(bytes.length).toBe(Number(file.bytes));
    expect(sha256Hex(bytes)).toBe(String(file.sha256));
  }
  expect(
    readFileSync(join(VECTORS_DIR, "acc.json")).equals(readFileSync(join(VECTORS_DIR, "ref-harness", "commitments.json"))),
  ).toBe(true);
  expect(
    readFileSync(join(VECTORS_DIR, "ledger.json")).equals(readFileSync(join(VECTORS_DIR, "ref-harness", "ledger.json"))),
  ).toBe(true);
});

test("hydra keys and signatures match deterministic Ed25519 derivation", () => {
  const doc = PARSED.get("conformance/vectors/keys.json")!;
  const keys = doc.keys as JsonObject[];
  expect(keys.length).toBe(4);
  const byName = new Map<string, JsonObject>();
  for (const k of keys) {
    const name = String(k.name);
    byName.set(name, k);
    const seed = new Uint8Array(Buffer.from(String(k.seed_sha256_hex), "hex"));
    expect(sha256Hex(new Uint8Array(Buffer.from(name, "utf8")))).toBe(String(k.seed_sha256_hex));
    const derived = new Uint8Array(deriveEd25519PublicKey_sync(seed));
    expect(hex(derived)).toBe(String(k.verification_key_raw_hex));
    expect((k.party as JsonObject).vkey).toBe(String(k.verification_key_raw_hex));
    expect(String(k.signing_key_cbor_hex)).toBe(`5820${String(k.signing_key_raw_hex)}`);
    const env = k.signing_key_text_envelope as JsonObject;
    expect(env.type).toBe("HydraSigningKey_ed25519");
    expect(env.cborHex).toBe(`5820${String(k.signing_key_raw_hex)}`);
  }
  const alice = byName.get("alice")!;
  expect(String(alice.verification_key_raw_hex)).toStartWith("d5bf4a3fcce717b03");
  const signatures = doc.signatures as JsonObject[];
  expect(signatures).toHaveLength(8);
  for (const s of signatures) {
    const key = byName.get(String(s.key))!;
    const msg = fromHex(String(s.message_hex));
    const sig = fromHex(String(s.signature_hex));
    const vk = fromHex(String((key.party as JsonObject).vkey));
    expect(sig.length).toBe(64);
    expect(verifyEd25519Signature_sync(sig as any, msg as any, vk as any)).toBe(true);
  }
});

function snapshotEncodeBytes(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(dataToCbor(new DataB(new Uint8Array(bytes))));
}
function snapshotEncodeNumber(n: number): Uint8Array {
  return new Uint8Array(dataToCbor(new DataI(BigInt(n))));
}

test("snapshot signing preimages and Ed25519 signatures match vectors", () => {
  const doc = PARSED.get("conformance/vectors/snapshot-sig.json")!;
  const cases = doc.cases as JsonObject[];
  expect(cases.length).toBe(3);
  const emptyAccHash = refAccumulatorHash(refBuild([]), REF_CRS);
  const emptyHashUTxO = sha2_256_sync(new Uint8Array());
  const emptyCommitHash = sha2_256_sync(emptyHashUTxO);
  for (const c of cases) {
    const headId = fromHex(String(c.headIdHex));
    const accumulatorHash = fromHex(String(c.accumulatorHashHex));
    const appliedAccumulatorHash = fromHex(String(c.appliedAccumulatorHashHex));
    const decommitOutputsHash = fromHex(String(c.decommitOutputsHashHex));
    const commitOutputsHash = fromHex(String(c.commitOutputsHashHex));
    const parts = [
      snapshotEncodeBytes(headId),
      snapshotEncodeNumber(Number(c.version)),
      snapshotEncodeNumber(Number(c.number)),
      snapshotEncodeBytes(accumulatorHash),
      snapshotEncodeBytes(appliedAccumulatorHash),
      snapshotEncodeBytes(decommitOutputsHash),
      snapshotEncodeBytes(commitOutputsHash),
    ];
    const preimage = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const part of parts) {
      preimage.set(part, at);
      at += part.length;
    }
    expect(hex(preimage)).toBe(String(c.signablePreimageHex));
    expect(preimage.length).toBe(Number(c.signablePreimageBytes));
    const sig = fromHex(String(c.signatureHex));
    const vkey = fromHex(String((c.expectedParty as JsonObject).vkey));
    expect(verifyEd25519Signature_sync(sig as any, preimage as any, vkey as any)).toBe(true);
    if (c.name === "empty-pending-snapshot") {
      expect(hex(accumulatorHash)).toBe(hex(emptyAccHash));
      expect(hex(appliedAccumulatorHash)).toBe(hex(emptyAccHash));
      expect(hex(decommitOutputsHash)).toBe(hex(emptyHashUTxO));
      expect(hex(commitOutputsHash)).toBe(hex(emptyCommitHash));
    }
    if (c.name === "pending-deposit-snapshot") {
      const depositTxId = fromHex(String(c.depositTxIdHex));
      const joined = new Uint8Array(emptyHashUTxO.length + depositTxId.length);
      joined.set(emptyHashUTxO, 0);
      joined.set(depositTxId, emptyHashUTxO.length);
      expect(hex(commitOutputsHash)).toBe(hex(sha2_256_sync(joined)));
    }
  }
});

function msmG2(scalars: readonly bigint[], crsG2: readonly Uint8Array[]): Uint8Array {
  let acc: ReturnType<typeof bls12_381_G2_scalarMul> | undefined;
  for (let i = 0; i < scalars.length; i++) {
    const scalar = scalars[i]!;
    if (scalar === 0n) continue;
    const point = bls12_381_G2_uncompress(crsG2[i]! as any);
    const term = bls12_381_G2_scalarMul(scalar, point);
    acc = acc === undefined ? term : bls12_381_G2_add(acc, term);
  }
  return new Uint8Array(bls12_381_G2_compress(acc!));
}

test("membership proofs recompute independently, pairing identity holds, and CRS datum bytes match", () => {
  const doc = PARSED.get("conformance/vectors/proofs.json")!;
  const cases = doc.cases as JsonObject[];
  expect(cases.length).toBe(3);
  for (const c of cases) {
    const full = (c.fullElementsBytesHex as Json[]).map((x) => fromHex(String(x)));
    const subset = (c.subsetElementsBytesHex as Json[]).map((x) => fromHex(String(x)));
    const fullAcc = refBuild(full);
    let remaining = fullAcc;
    for (const element of subset) remaining = refRemove(remaining, element);
    const fullCommit = refCommitG1(fullAcc, REF_CRS);
    const proof = refCommitG1(remaining, REF_CRS);
    expect(hex(fullCommit)).toBe(String(c.fullAccumulatorCommitmentG1CompressedHex));
    expect(hex(proof)).toBe(String(c.proofG1CompressedHex));
    expect(hex(proof)).toBe(String(c.proofBytesHex));
    expect(Number(c.remainingElementCount)).toBe(refAccSize(remaining));
    expect(Number(c.crsG1PointCount)).toBe(refAccSize(fullAcc) + 1);
    const roots = subset.map((el) => refScalarFromBytes(blake2b_224(el as any)));
    const subsetPoly = refPolyFromRoots(roots);
    const g2Base = bls12_381_G2_uncompress(REF_CRS.g2Monomial[0]! as any);
    const g2Subset = bls12_381_G2_uncompress(msmG2(subsetPoly, REF_CRS.g2Monomial) as any);
    const lhs = bls12_381_millerLoop(bls12_381_G1_uncompress(fullCommit as any) as any, g2Base as any);
    const rhs = bls12_381_millerLoop(bls12_381_G1_uncompress(proof as any) as any, g2Subset as any);
    expect(bls12_381_finalVerify(lhs as any, rhs as any)).toBe(true);
  }
  const missing = doc.missing_element_case as JsonObject;
  const fullAcc = refBuild((missing.fullElementsBytesHex as Json[]).map((x) => fromHex(String(x))));
  const missingElement = fromHex(String((missing.subsetElementsBytesHex as Json[])[0]!));
  expect(fullAcc.map.has(hex(missingElement))).toBe(false);
  expect(String(missing.expected_error_contains)).toContain("Element not found in accumulator");

  const datum = doc.crs_g2_datum as JsonObject;
  expect(Number(datum.count)).toBe(30);
  const points = (datum.compressedPointsHex as Json[]).map((x) => fromHex(String(x)));
  expect(points.length).toBe(30);
  expect(points.every((p) => p.length === 96)).toBe(true);
  const encoded = new Uint8Array(dataToCbor(new DataList(points.map((p) => new DataB(new Uint8Array(p))))));
  expect(hex(encoded)).toBe(String(datum.datumScriptDataCborHex));
  expect(encoded.length).toBe(Number(datum.datumScriptDataBytes));
  expect(hex(new Uint8Array(blake2b_256(Buffer.from(Buffer.concat(points.map((p) => Buffer.from(p))))))))
    .toBe(String(datum.hashCRSDatumBlake2b256Hex));
});

// ---------------------------------------------------------------------------
// Dependency-free JSON-schema walker for contracts/api.yaml
// ---------------------------------------------------------------------------
type Schema = Json | boolean;

function resolveRef(ref: string, root: any): Schema {
  const m = /^api\.yaml#\/(.*)$/.exec(ref);
  if (!m) throw new Error(`unsupported $ref ${ref}`);
  let cur: any = root;
  for (const token of (m[1] ?? "").split("/")) {
    const key = token.replace(/~1/g, "/").replace(/~0/g, "~");
    cur = cur?.[key];
    if (cur === undefined) throw new Error(`unresolved $ref ${ref} at ${key}`);
  }
  return cur as Schema;
}

function deepEqual(a: Json | undefined, b: Json | undefined): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

function jsonTypeOf(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "number") return Number.isInteger(value) ? "integer" : "number";
  return typeof value;
}

function matchesType(value: unknown, expected: string[]): boolean {
  const actual = jsonTypeOf(value);
  for (const t of expected) {
    if (t === "integer" && actual === "integer") return true;
    if (t === "number" && (actual === "number" || actual === "integer")) return true;
    if (t === actual) return true;
  }
  return false;
}

function validateSchema(value: unknown, schema: Schema, root: any, path: string): string[] {
  if (schema === true) return [];
  if (schema === false) return [`${path}: schema false`];
  if (schema === null || typeof schema !== "object" || Array.isArray(schema)) return [];
  const s = schema as any;
  const errors: string[] = [];

  if (typeof s.$ref === "string") {
    return validateSchema(value, resolveRef(s.$ref, root), root, path);
  }
  if (s.oneOf) {
    const branches = s.oneOf as Schema[];
    const matched = branches.filter((branch) => validateSchema(value, branch, root, path).length === 0);
    if (matched.length !== 1) {
      errors.push(`${path}: expected exactly one oneOf branch, matched ${matched.length}`);
    }
    return errors;
  }
  if (s.allOf) {
    for (const branch of s.allOf as Schema[]) errors.push(...validateSchema(value, branch, root, path));
    return errors;
  }
  if (s.anyOf) {
    if (!(s.anyOf as Schema[]).some((branch) => validateSchema(value, branch, root, path).length === 0)) {
      errors.push(`${path}: expected at least one anyOf branch`);
    }
    return errors;
  }
  if (s.not) {
    if (validateSchema(value, s.not as Schema, root, path).length === 0) {
      errors.push(`${path}: matched not schema`);
    }
    return errors;
  }
  if ("const" in s && !deepEqual(value as Json, s.const as Json)) {
    errors.push(`${path}: expected const ${JSON.stringify(s.const)}`);
    return errors;
  }
  if (s.enum && !(s.enum as Json[]).some((item) => deepEqual(value as Json, item))) {
    errors.push(`${path}: value not in enum ${JSON.stringify(s.enum)}`);
  }
  if (s.type) {
    const types: string[] = Array.isArray(s.type) ? s.type : [s.type];
    if (!matchesType(value, types)) {
      errors.push(`${path}: expected type ${types.join("|")}, got ${jsonTypeOf(value)}`);
      return errors;
    }
  }
  if (typeof value === "string") {
    if (typeof s.minLength === "number" && value.length < s.minLength) {
      errors.push(`${path}: shorter than minLength ${s.minLength}`);
    }
    if (typeof s.maxLength === "number" && value.length > s.maxLength) {
      errors.push(`${path}: longer than maxLength ${s.maxLength}`);
    }
    if (typeof s.pattern === "string" && !new RegExp(s.pattern).test(value)) {
      errors.push(`${path}: does not match pattern ${s.pattern}`);
    }
    if (s.format === "date-time") {
      const dt = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.exec(value);
      if (!dt || !Number.isFinite(Date.parse(value))) errors.push(`${path}: invalid date-time ${value}`);
    }
    if (s.contentEncoding === "base16" && !/^(?:[0-9a-fA-F]{2})*$/.test(value)) {
      errors.push(`${path}: invalid base16 string`);
    }
  }
  if (typeof value === "number") {
    if (typeof s.minimum === "number" && value < s.minimum) errors.push(`${path}: below minimum ${s.minimum}`);
    if (typeof s.maximum === "number" && value > s.maximum) errors.push(`${path}: above maximum ${s.maximum}`);
    if (typeof s.exclusiveMinimum === "number" && value <= s.exclusiveMinimum) {
      errors.push(`${path}: not above exclusiveMinimum ${s.exclusiveMinimum}`);
    }
    if (typeof s.exclusiveMaximum === "number" && value >= s.exclusiveMaximum) {
      errors.push(`${path}: not below exclusiveMaximum ${s.exclusiveMaximum}`);
    }
  }
  if (Array.isArray(value)) {
    if (typeof s.minItems === "number" && value.length < s.minItems) errors.push(`${path}: too few items`);
    if (typeof s.maxItems === "number" && value.length > s.maxItems) errors.push(`${path}: too many items`);
    if (s.items) {
      for (let i = 0; i < value.length; i++) {
        errors.push(...validateSchema(value[i], s.items as Schema, root, `${path}[${i}]`));
      }
    }
  }
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj);
    if (typeof s.minProperties === "number" && keys.length < s.minProperties) {
      errors.push(`${path}: fewer than minProperties ${s.minProperties}`);
    }
    if (typeof s.maxProperties === "number" && keys.length > s.maxProperties) {
      errors.push(`${path}: more than maxProperties ${s.maxProperties}`);
    }
    for (const req of (s.required as string[] | undefined) ?? []) {
      if (!Object.prototype.hasOwnProperty.call(obj, req)) errors.push(`${path}: missing required ${req}`);
    }
    if (s.propertyNames) {
      for (const key of keys) errors.push(...validateSchema(key, s.propertyNames as Schema, root, `${path}.${key}(name)`));
    }
    const props = (s.properties ?? {}) as Record<string, Schema>;
    const patterns = (s.patternProperties ?? {}) as Record<string, Schema>;
    for (const key of keys) {
      const propSchema = props[key];
      let handled = false;
      if (propSchema) {
        handled = true;
        errors.push(...validateSchema(obj[key], propSchema, root, `${path}.${key}`));
      }
      for (const [pattern, patternSchema] of Object.entries(patterns)) {
        if (new RegExp(pattern).test(key)) {
          handled = true;
          errors.push(...validateSchema(obj[key], patternSchema as Schema, root, `${path}.${key}`));
        }
      }
      if (!handled && s.additionalProperties !== undefined) {
        if (s.additionalProperties === false) {
          errors.push(`${path}: unexpected property ${key}`);
        } else if (s.additionalProperties !== true) {
          errors.push(...validateSchema(obj[key], s.additionalProperties as Schema, root, `${path}.${key}`));
        }
      }
    }
  }
  return errors;
}

interface ApiDocSchema {
  components: { schemas: Record<string, Json> };
}

test("api.json ClientInput/ServerOutput/Greetings samples validate against contracts/api.yaml", () => {
  const api = Bun.YAML.parse(readFileSync(join(REPO_ROOT, "contracts", "api.yaml"), "utf8")) as ApiDocSchema;
  const schemas = api.components.schemas;
  const apiDoc = PARSED.get("conformance/vectors/api.json")!;
  const overlay = apiDoc.server_output_envelope_overlay as JsonObject;
  const files = apiDoc.files as JsonObject[];
  const upstreamLock = JSON.parse(
    readFileSync(join(REPO_ROOT, "scripts", "ref", "upstream.lock.json"), "utf8"),
  ) as { groups: Record<string, string[]> };
  expect(files.length).toBe(upstreamLock.groups["api-json"]!.length);

  let clientCount = 0;
  let serverCount = 0;
  for (const entry of files) {
    const kind = String(entry.kind);
    const type = String(entry.type);
    if (kind !== "ClientInput" && kind !== "ServerOutput" && kind !== "Greetings") continue;
    const raw = Buffer.from(String(entry.base64), "base64");
    expect(sha256Hex(new Uint8Array(raw))).toBe(String(entry.sha256));
    const parsed = JSON.parse(raw.toString("utf8")) as { samples: JsonObject[] };
    expect(parsed.samples.length).toBeGreaterThan(0);
    for (const sample of parsed.samples) {
      if (kind === "ClientInput") {
        clientCount++;
        expect(validateSchema(sample, { $ref: `api.yaml#/components/schemas/${type}` }, api, `ClientInput/${type}`)).toEqual([]);
        expect(validateSchema(sample, { $ref: "api.yaml#/components/schemas/ClientInput" }, api, `ClientInput/${type}`)).toEqual([]);
      } else if (kind === "ServerOutput") {
        serverCount++;
        const timed: JsonObject = { ...sample, seq: overlay.seq!, timestamp: overlay.timestamp! };
        expect(validateSchema(timed, { $ref: `api.yaml#/components/schemas/${type}` }, api, `ServerOutput/${type}`)).toEqual([]);
        expect(validateSchema(timed, { $ref: "api.yaml#/components/schemas/ServerOutput" }, api, `ServerOutput/${type}`)).toEqual([]);
      } else {
        expect(validateSchema(sample, { $ref: `api.yaml#/components/schemas/Greetings` }, api, "Greetings")).toEqual([]);
      }
      expect(sample.tag).toBe(type);
    }
  }
  expect(clientCount).toBeGreaterThanOrEqual(10);
  expect(serverCount).toBeGreaterThanOrEqual(32);

  const coverage = apiDoc.coverage as JsonObject;
  const clientMissing = coverage.client_input_missing_types as Json[];
  const serverMissing = coverage.server_output_missing_types as Json[];
  expect(clientMissing).toEqual([]);
  expect(serverMissing).toEqual(["InvalidInput"]);
  const schemaTypes = (name: string) =>
    (schemas[name] as JsonObject).oneOf as JsonObject[];
  expect((schemaTypes("ClientInput").length)).toBe(10);
  expect((schemaTypes("ServerOutput").length)).toBe(33);

  // Sanity: the validator must reject a wrong tag and a missing required field.
  const headOpenEntry = files.find((file) => file.kind === "ServerOutput" && file.type === "HeadIsOpen")!;
  const headOpenParsed = JSON.parse(
    Buffer.from(String(headOpenEntry.base64), "base64").toString("utf8"),
  ) as { samples: JsonObject[] };
  const headOpenSample = headOpenParsed.samples[0]!;
  const timedHeadOpen: JsonObject = { ...headOpenSample, seq: overlay.seq!, timestamp: overlay.timestamp! };
  expect(
    validateSchema({ ...timedHeadOpen, tag: "HeadIsClosed" }, { $ref: "api.yaml#/components/schemas/ServerOutput" }, api, "negative"),
  ).not.toEqual([]);
  const missingParties = { ...timedHeadOpen };
  delete missingParties.parties;
  expect(
    validateSchema(missingParties, { $ref: "api.yaml#/components/schemas/ServerOutput" }, api, "negative"),
  ).not.toEqual([]);
});

test("conformance/vectors/README.md records every vector file, generator command, and pinned commit", () => {
  const readme = readFileSync(join(VECTORS_DIR, "README.md"), "utf8");
  expect(readme).toContain(COMMIT);
  for (const rel of JSON_FILES) {
    // Slice 13 is allowed to append ledger*.json vectors without touching this README;
    // the original ledger.json still has its row and every other file must have one.
    const futureLedgerAppend = rel !== "conformance/vectors/ledger.json" && /^conformance\/vectors\/ledger[^/]*\.json$/.test(rel);
    if (futureLedgerAppend) continue;
    expect(readme).toContain(rel);
    const row = readme
      .split("\n")
      .find((line) => line.startsWith("|") && line.includes(`\`${rel}\``));
    expect(row, `README table row for ${rel}`).toBeDefined();
    expect(row!).toContain(COMMIT);
    expect(
      row!.includes("scripts/ref/run.sh --selftest") || row!.includes("conformance/vectors/generate.ts"),
      `README row for ${rel} names a generator`,
    ).toBe(true);
  }
  expect(readme).toContain("scripts/ref/run.sh --selftest");
  expect(readme).toContain("bun conformance/vectors/generate.ts");
});
