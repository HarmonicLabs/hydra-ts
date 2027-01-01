/**
 * Hydra key tests (slice 04).
 *
 * Reads the frozen vector corpus at conformance/vectors/keys.json (read-only) and the
 * text-envelope fixtures under tests/fixtures/hydra-keys/, and checks:
 * - deterministic signing key generation (seed string -> SHA256 -> Ed25519 seed) and
 *   verification key derivation match every keys.json fixture;
 * - signHydraMessage reproduces every signature_hex in keys.json and verifies against the
 *   vector public key; tampered messages/signatures fail verification;
 * - text-envelope parsing/serialisation round-trips, malformed JSON / wrong envelope type /
 *   bad cborHex / wrong key lengths / trailing bytes throw HydraKeyError with clear messages;
 * - Party derivation equals each vector party value, Party JSON is { vkey }, and Party
 *   ordering follows Blake2b_256(vkey) like Haskell Ord Party.
 */
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { blake2b_256, verifyEd25519Signature_sync } from "@harmoniclabs/crypto";
import {
  bytesToHex,
  compareParties,
  deriveParty,
  deriveVerificationKey,
  generateSigningKey,
  hexToBytes,
  HydraKeyError,
  HydraSigningKey,
  HydraVerificationKey,
  HYDRA_KEY_BYTES,
  HYDRA_SIGNATURE_BYTES,
  HYDRA_SIGNING_KEY_TYPE,
  HYDRA_VERIFICATION_KEY_TYPE,
  Party,
  parseHydraSigningKey,
  parseHydraVerificationKey,
  parseTextEnvelope,
  readHydraSigningKeyFile,
  readHydraVerificationKeyFile,
  signHydraMessage,
  utf8Bytes,
  verifyHydraSignature,
  verificationKeyHash,
} from "./hydraKeys";

const REPO_ROOT = join(import.meta.dir, "..", "..");
const FIXTURES = join(REPO_ROOT, "tests", "fixtures", "hydra-keys");
const KEYS_VECTOR_PATH = join(REPO_ROOT, "conformance", "vectors", "keys.json");

interface KeyVector {
  name: string;
  seed_string: string;
  seed_sha256_hex: string;
  signing_key_raw_hex: string;
  signing_key_cbor_hex: string;
  signing_key_text_envelope: { type: string; description: string; cborHex: string };
  verification_key_raw_hex: string;
  verification_key_cbor_hex: string;
  verification_key_text_envelope: { type: string; description: string; cborHex: string };
  party: { vkey: string };
}

interface SignatureVector {
  name: string;
  key: string;
  message_utf8: string;
  message_hex: string;
  signature_hex: string;
}

interface KeysVector {
  keys: KeyVector[];
  signatures: SignatureVector[];
  derivation_evidence: { alice_vkey_prefix_expected: string };
  text_envelope_types: { signing_key: string; verification_key: string };
}

const vectors = JSON.parse(readFileSync(KEYS_VECTOR_PATH, "utf8")) as KeysVector;

function fixtureText(name: string): string {
  return readFileSync(join(FIXTURES, name), "utf8");
}

function expectHydraKeyError(fn: () => unknown, pattern: RegExp): HydraKeyError {
  let caught: unknown;
  try {
    fn();
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(HydraKeyError);
  const error = caught as HydraKeyError;
  expect(error.name).toBe("HydraKeyError");
  expect(error.message).toMatch(pattern);
  return error;
}

test("keys.json pins the expected text-envelope types and alice vkey prefix", () => {
  expect(vectors.keys.length).toBe(4);
  expect(vectors.signatures.length).toBe(8);
  expect(vectors.text_envelope_types.signing_key).toBe(HYDRA_SIGNING_KEY_TYPE);
  expect(vectors.text_envelope_types.verification_key).toBe(HYDRA_VERIFICATION_KEY_TYPE);
  expect(HYDRA_KEY_BYTES).toBe(32);
  expect(HYDRA_SIGNATURE_BYTES).toBe(64);
  const alice = vectors.keys.find((k) => k.name === "alice")!;
  expect(alice.party.vkey.startsWith(vectors.derivation_evidence.alice_vkey_prefix_expected)).toBe(
    true,
  );
});

test("generateSigningKey and deriveVerificationKey reproduce every vector key fixture", () => {
  for (const fixture of vectors.keys) {
    const signingKey = generateSigningKey(fixture.seed_string);
    expect(signingKey.toHex()).toBe(fixture.seed_sha256_hex);
    expect(signingKey.toHex()).toBe(fixture.signing_key_raw_hex);
    expect(signingKey.rawBytes().length).toBe(32);
    expect(signingKey.toTextEnvelope()).toEqual(fixture.signing_key_text_envelope);
    expect(signingKey.toTextEnvelope().cborHex).toBe(`5820${fixture.signing_key_raw_hex}`);

    const verificationKey = deriveVerificationKey(signingKey);
    expect(verificationKey.toHex()).toBe(fixture.verification_key_raw_hex);
    expect(verificationKey.rawBytes().length).toBe(32);
    expect(verificationKey.toTextEnvelope()).toEqual(fixture.verification_key_text_envelope);
    expect(verificationKey.toTextEnvelope().cborHex).toBe(
      `5820${fixture.verification_key_raw_hex}`,
    );
  }
});

test("generateSigningKey is deterministic and sensitive to seeds larger than 32 bytes", () => {
  const keyA = generateSigningKey("alice");
  const keyB = generateSigningKey("alice");
  expect(keyA.toHex()).toBe(keyB.toHex());
  expect(bytesToHex(keyA.rawBytes())).toBe(bytesToHex(keyB.rawBytes()));

  const longA = generateSigningKey(`${"x".repeat(32)}a`);
  const longB = generateSigningKey(`${"x".repeat(32)}b`);
  expect(deriveVerificationKey(longA).toHex()).not.toBe(deriveVerificationKey(longB).toHex());

  const fromBytes = generateSigningKey(utf8Bytes("alice"));
  expect(fromBytes.toHex()).toBe(keyA.toHex());
});

test("signHydraMessage reproduces every keys.json signature and verifies", () => {
  for (const signatureVector of vectors.signatures) {
    const keyFixture = vectors.keys.find((k) => k.name === signatureVector.key)!;
    const message = hexToBytes(signatureVector.message_hex, "message_hex");
    expect(bytesToHex(message)).toBe(signatureVector.message_hex);
    expect(bytesToHex(utf8Bytes(signatureVector.message_utf8))).toBe(signatureVector.message_hex);

    const signingKey = parseHydraSigningKey(JSON.stringify(keyFixture.signing_key_text_envelope));
    const verificationKey = parseHydraVerificationKey(
      JSON.stringify(keyFixture.verification_key_text_envelope),
    );

    const signature = signHydraMessage(signingKey, message);
    expect(signature.length).toBe(64);
    expect(bytesToHex(signature)).toBe(signatureVector.signature_hex);
    expect(verifyHydraSignature(verificationKey, signature, message)).toBe(true);
    expect(verifyEd25519Signature_sync(signature, message, verificationKey.rawBytes())).toBe(true);

    // Deterministic: signing the same bytes again yields the exact same signature.
    expect(bytesToHex(signHydraMessage(signingKey, message))).toBe(signatureVector.signature_hex);

    // Wrong message and wrong signature bytes must fail verification.
    const tamperedMessage = new Uint8Array(message);
    tamperedMessage[0] = (tamperedMessage[0]! ^ 0x01) & 0xff;
    expect(verifyHydraSignature(verificationKey, signature, tamperedMessage)).toBe(false);
    expect(verifyHydraSignature(verificationKey, signature, new Uint8Array())).toBe(false);

    const tamperedSignature = new Uint8Array(signature);
    tamperedSignature[63] = (tamperedSignature[63]! ^ 0x01) & 0xff;
    expect(verifyHydraSignature(verificationKey, tamperedSignature, message)).toBe(false);
  }
});

test("text-envelope fixture files parse, round-trip, and match the vectors", () => {
  const alice = vectors.keys.find((k) => k.name === "alice")!;
  const bob = vectors.keys.find((k) => k.name === "bob")!;

  const aliceSigning = readHydraSigningKeyFile(join(FIXTURES, "alice-signing-key.json"));
  expect(aliceSigning.toHex()).toBe(alice.signing_key_raw_hex);
  expect(aliceSigning.toTextEnvelope()).toEqual(alice.signing_key_text_envelope);
  expect(parseHydraSigningKey(fixtureText("alice-signing-key.json")).toHex()).toBe(
    alice.signing_key_raw_hex,
  );

  const aliceVerification = readHydraVerificationKeyFile(
    join(FIXTURES, "alice-verification-key.json"),
  );
  expect(aliceVerification.toHex()).toBe(alice.verification_key_raw_hex);
  expect(aliceVerification.toTextEnvelope()).toEqual(alice.verification_key_text_envelope);
  expect(parseHydraVerificationKey(fixtureText("alice-verification-key.json")).toHex()).toBe(
    alice.verification_key_raw_hex,
  );
  expect(deriveVerificationKey(aliceSigning).toHex()).toBe(aliceVerification.toHex());

  const bobSigning = parseHydraSigningKey(fixtureText("bob-signing-key.json"));
  expect(bobSigning.toHex()).toBe(bob.signing_key_raw_hex);
  const bobVerification = parseHydraVerificationKey(fixtureText("bob-verification-key.json"));
  expect(bobVerification.toHex()).toBe(bob.verification_key_raw_hex);

  // Serialise -> parse round-trip through the text-envelope JSON.
  const reserialisedSigning = HydraSigningKey.fromRawBytes(aliceSigning.rawBytes());
  expect(reserialisedSigning.toJson()).toBe(aliceSigning.toJson());
  expect(parseHydraSigningKey(reserialisedSigning.toJson()).toHex()).toBe(
    alice.signing_key_raw_hex,
  );
  const reserialisedVerification = HydraVerificationKey.fromRawBytes(
    aliceVerification.rawBytes(),
  );
  expect(reserialisedVerification.toJson()).toBe(aliceVerification.toJson());
  expect(parseHydraVerificationKey(reserialisedVerification.toJson()).toHex()).toBe(
    alice.verification_key_raw_hex,
  );

  // Envelope parse/serialise from hex helpers.
  expect(HydraSigningKey.fromHex(alice.signing_key_raw_hex).toHex()).toBe(alice.signing_key_raw_hex);
  expect(HydraVerificationKey.fromHex(alice.verification_key_raw_hex).toHex()).toBe(
    alice.verification_key_raw_hex,
  );

  // Signing key Show is redacted (no key bytes leak through String()).
  expect(aliceSigning.toString()).toBe("<HydraSigningKey redacted>");
  expect(aliceSigning.toString()).not.toContain(alice.signing_key_raw_hex);

  // Generic envelope parse keeps the exact fields.
  expect(parseTextEnvelope(fixtureText("alice-signing-key.json"))).toEqual(
    alice.signing_key_text_envelope,
  );
  expect(parseTextEnvelope(aliceVerification.toTextEnvelope())).toEqual(
    alice.verification_key_text_envelope,
  );
});

test("malformed envelopes and wrong-length keys are rejected with clear errors", () => {
  // Malformed JSON text and fixture files.
  expectHydraKeyError(() => parseHydraSigningKey("{ not json"), /malformed text envelope JSON/);
  expectHydraKeyError(
    () => parseHydraSigningKey(fixtureText("malformed-signing-key.json")),
    /malformed text envelope JSON/,
  );
  expectHydraKeyError(
    () => parseHydraSigningKey(fixtureText("garbage-signing-key.json")),
    /malformed text envelope JSON/,
  );

  // Missing or mistyped envelope fields.
  expectHydraKeyError(
    () => parseHydraSigningKey(fixtureText("missing-fields-signing-key.json")),
    /missing "description"/,
  );
  expectHydraKeyError(
    () => parseHydraSigningKey('{"type":"HydraSigningKey_ed25519","description":""}'),
    /missing "cborHex"/,
  );
  expectHydraKeyError(
    () => parseHydraSigningKey('{"type":42,"description":"","cborHex":"5820"}'),
    /"type" must be a string/,
  );
  expectHydraKeyError(() => parseHydraSigningKey("[]"), /expected a JSON object/);
  expectHydraKeyError(() => parseHydraSigningKey("null"), /expected a JSON object, got null/);

  // Wrong envelope type for the requested key kind.
  expectHydraKeyError(
    () => parseHydraSigningKey(fixtureText("wrong-type-signing-key.json")),
    /wrong text envelope type .*expected "HydraSigningKey_ed25519", got "HydraVerificationKey_ed25519"/,
  );
  expectHydraKeyError(
    () => parseHydraVerificationKey(fixtureText("alice-signing-key.json")),
    /wrong text envelope type .*expected "HydraVerificationKey_ed25519"/,
  );

  // Bad cborHex: non-hex, odd length, empty, not a CBOR byte string.
  expectHydraKeyError(
    () => parseHydraSigningKey(fixtureText("wrong-cbor-signing-key.json")),
    /expected a CBOR byte string \(major type 2\)/,
  );
  expectHydraKeyError(
    () => parseHydraSigningKey('{"type":"HydraSigningKey_ed25519","description":"","cborHex":"zz"}'),
    /non-hex characters/,
  );
  expectHydraKeyError(
    () => parseHydraSigningKey('{"type":"HydraSigningKey_ed25519","description":"","cborHex":"582"}'),
    /odd hex length/,
  );
  expectHydraKeyError(
    () => parseHydraSigningKey('{"type":"HydraSigningKey_ed25519","description":"","cborHex":""}'),
    /empty payload/,
  );
  expectHydraKeyError(
    () => parseHydraSigningKey('{"type":"HydraSigningKey_ed25519","description":"","cborHex":"58"}'),
    /truncated Hydra signing key cborHex/,
  );
  expectHydraKeyError(
    () =>
      parseHydraSigningKey(
        '{"type":"HydraSigningKey_ed25519","description":"","cborHex":"5c2bd8"}',
      ),
    /unsupported CBOR byte-string length encoding/,
  );

  // Wrong-length keys from fixtures: 31 bytes for a signing key, 33 bytes for a verification key.
  expectHydraKeyError(
    () => parseHydraSigningKey(fixtureText("wrong-length-signing-key.json")),
    /wrong Hydra signing key length: expected 32 bytes, got 31 bytes/,
  );
  expectHydraKeyError(
    () => parseHydraVerificationKey(fixtureText("wrong-length-verification-key.json")),
    /wrong Hydra verification key length: expected 32 bytes, got 33 bytes/,
  );

  // Truncated payload and trailing bytes after the key.
  expectHydraKeyError(
    () => parseHydraSigningKey(fixtureText("truncated-signing-key.json")),
    /wrong Hydra signing key length: expected 32 bytes, cborHex declares 32 bytes but only 31 present/,
  );
  expectHydraKeyError(
    () => parseHydraSigningKey(fixtureText("trailing-bytes-signing-key.json")),
    /1 trailing byte\(s\) after the 32-byte key/,
  );

  // Raw-byte constructor / hex length validation.
  expectHydraKeyError(
    () => HydraSigningKey.fromRawBytes(new Uint8Array(31)),
    /wrong Hydra signing key length: expected 32 bytes, got 31 bytes/,
  );
  expectHydraKeyError(
    () => HydraSigningKey.fromRawBytes(new Uint8Array(33)),
    /wrong Hydra signing key length: expected 32 bytes, got 33 bytes/,
  );
  expectHydraKeyError(
    () => HydraVerificationKey.fromRawBytes(new Uint8Array(31)),
    /wrong Hydra verification key length: expected 32 bytes, got 31 bytes/,
  );
  expectHydraKeyError(
    () => HydraSigningKey.fromHex("2bd806"),
    /wrong Hydra signing key length: expected 32 bytes, got 3 bytes/,
  );
  expectHydraKeyError(
    () => HydraVerificationKey.fromHex("zz".repeat(32)),
    /non-hex characters/,
  );
  expectHydraKeyError(
    () => verifyHydraSignature(
      HydraVerificationKey.fromRawBytes(new Uint8Array(32).fill(1)),
      new Uint8Array(63),
      new Uint8Array(),
    ),
    /wrong Hydra signature length: expected 64 bytes, got 63 bytes/,
  );

  // Missing key file is reported clearly.
  expectHydraKeyError(
    () => readHydraSigningKeyFile(join(FIXTURES, "does-not-exist.json")),
    /cannot read Hydra signing key file .*does-not-exist\.json/,
  );
});

test("Party derivation equals the vector party value for every fixture key", () => {
  for (const fixture of vectors.keys) {
    const signingKey = parseHydraSigningKey(JSON.stringify(fixture.signing_key_text_envelope));
    const verificationKey = parseHydraVerificationKey(
      JSON.stringify(fixture.verification_key_text_envelope),
    );

    const fromSigning = deriveParty(signingKey);
    const fromVerification = deriveParty(verificationKey);
    expect(fromSigning.vkey).toBe(fixture.party.vkey);
    expect(fromVerification.vkey).toBe(fixture.party.vkey);
    expect(fromSigning.equals(fromVerification)).toBe(true);
    expect(Party.fromVerificationKey(verificationKey).vkey).toBe(fixture.party.vkey);
    expect(new Party(fixture.party.vkey).vkey).toBe(fixture.party.vkey);
    expect(Party.fromJson(fixture.party).vkey).toBe(fixture.party.vkey);
    expect(Party.fromJson(JSON.stringify(fixture.party)).vkey).toBe(fixture.party.vkey);

    // Party JSON wire form is exactly { "vkey": "<hex>" }.
    expect(fromSigning.toJSON()).toEqual(fixture.party);
    expect(JSON.parse(JSON.stringify(fromSigning))).toEqual(fixture.party);
    expect(fromSigning.toVerificationKey().toHex()).toBe(fixture.verification_key_raw_hex);

    // HydraKeyHash = Blake2b_256(vkey raw bytes); Party ordering compares those digest bytes.
    const expectedHash = new Uint8Array(blake2b_256(verificationKey.rawBytes()));
    expect(bytesToHex(verificationKeyHash(verificationKey))).toBe(bytesToHex(expectedHash));
    expect(bytesToHex(fromSigning.hash())).toBe(bytesToHex(expectedHash));
    expect(fromSigning.hashHex()).toBe(bytesToHex(expectedHash));
    expect(verificationKey.hashHex()).toBe(bytesToHex(expectedHash));
  }

  // The alice fixture file itself derives the vector party value.
  const aliceFixture = readHydraSigningKeyFile(join(FIXTURES, "alice-signing-key.json"));
  const aliceVector = vectors.keys.find((k) => k.name === "alice")!;
  expect(deriveParty(aliceFixture).vkey).toBe(aliceVector.party.vkey);
  expect(deriveParty(aliceFixture).toJSON()).toEqual(aliceVector.party);

  // Invalid Party JSON and sizes are rejected clearly.
  expectHydraKeyError(() => Party.fromJson("{bad"), /malformed Party JSON/);
  expectHydraKeyError(() => Party.fromJson('{"vkey":42}'), /"vkey" must be a hex string/);
  expectHydraKeyError(() => Party.fromJson('{"other":"aa"}'), /"vkey" must be a hex string/);
  expectHydraKeyError(() => new Party("d5bf"), /wrong Party verification key length: expected 32 bytes, got 2 bytes/);
});

test("compareParties orders by Blake2b_256(vkey) digest like Haskell Ord Party", () => {
  const parties = vectors.keys.map((fixture) => new Party(fixture.party.vkey));
  expect(compareParties(parties[0]!, parties[0]!)).toBe(0);

  const sortedByHash = [...parties].sort((a, b) => a.hashHex().localeCompare(b.hashHex()));
  const sortedByComparator = [...parties].sort(compareParties);
  expect(sortedByComparator.map((p) => p.vkey)).toEqual(sortedByHash.map((p) => p.vkey));

  for (const a of parties) {
    for (const b of parties) {
      const diff = compareParties(a, b);
      const expected =
        a.hashHex() === b.hashHex() ? 0 : a.hashHex() < b.hashHex() ? -1 : 1;
      expect(diff).toBe(expected);
      expect(compareParties(b, a)).toBe(diff === 0 ? 0 : -diff);
    }
  }
});
