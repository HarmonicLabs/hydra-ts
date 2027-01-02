/**
 * Hydra key handling (slice 04).
 *
 * Mirrors the pinned hydra-tx modules:
 * - `hydra-tx/src/Hydra/Tx/Crypto/Signature.hs` at commit
 *   343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0): `HydraSigningKey` is an
 *   Ed25519 `SignKeyDSIGN` whose raw serialisation is the 32-byte RFC 8032 seed;
 *   `HydraVerificationKey` is the derived 32-byte `VerKeyDSIGN`; `generateSigningKey seed` is
 *   `SHA256(seed) -> genKeyDSIGN`; `sign`/`verify` are deterministic Ed25519
 *   (`signDSIGN`/`verifyDSIGN`, libsodium detached).
 * - `hydra-tx/src/Hydra/Tx/Party/Types.hs`: `Party = Party { vkey }`, JSON `{ "vkey": "<hex>" }`,
 *   `Ord` compares `verificationKeyHash` = Blake2b_256 of the verification key bytes.
 *
 * The cardano text-envelope files used by hydra-node (`--hydra-signing-key`,
 * `--hydra-verification-key`) are JSON `{ type, description, cborHex }` with `cborHex` a CBOR
 * byte string (`58 20 ...`) holding the 32 raw key bytes.
 *
 * `generateSigningKey` is deterministic and test-only (same as Haskell: insecure in production).
 */
import {
  blake2b_256,
  deriveEd25519PublicKey_sync,
  sha2_256_sync,
  signEd25519_sync,
  verifyEd25519Signature_sync,
} from "@harmoniclabs/crypto";
import { readFileSync } from "node:fs";

/** Ed25519 signing key / verification key raw size in bytes (`seedSizeDSIGN` = 32). */
export const HYDRA_KEY_BYTES = 32;
/** Ed25519 detached signature size in bytes. */
export const HYDRA_SIGNATURE_BYTES = 64;
/** Text-envelope `type` for Hydra signing keys (`HydraSigningKey_` <> "ed25519"). */
export const HYDRA_SIGNING_KEY_TYPE = "HydraSigningKey_ed25519";
/** Text-envelope `type` for Hydra verification keys. */
export const HYDRA_VERIFICATION_KEY_TYPE = "HydraVerificationKey_ed25519";

/** Typed error for malformed envelopes and wrong-length key/signature bytes. */
export class HydraKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HydraKeyError";
  }
}

/** Cardano text-envelope JSON shape (`HasTextEnvelope` in cardano-api). */
export interface HydraTextEnvelope {
  readonly type: string;
  readonly description: string;
  readonly cborHex: string;
}

/** JSON shape of a `Party` (`{ vkey: "<hex>" }` per Hydra.Tx.Party.Types). */
export interface PartyJson {
  readonly vkey: string;
}

const textEncoder = new TextEncoder();

/** UTF-8 bytes of a string (the `ByteString` message/signable representation). */
export function utf8Bytes(text: string): Uint8Array {
  return textEncoder.encode(text);
}

/** Lower-case hex string of bytes (Haskell `Base16.encode`). */
export function bytesToHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

/** Decode a hex string into bytes; strict about odd length and non-hex characters. */
export function hexToBytes(hex: string, label = "hex"): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new HydraKeyError(`invalid ${label}: odd hex length ${hex.length}`);
  }
  if (!/^[0-9a-fA-F]*$/.test(hex)) {
    throw new HydraKeyError(`invalid ${label}: contains non-hex characters`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function requireLength(bytes: Uint8Array, expected: number, label: string): Uint8Array {
  if (bytes.length !== expected) {
    throw new HydraKeyError(
      `wrong ${label} length: expected ${expected} bytes, got ${bytes.length} bytes`,
    );
  }
  return bytes;
}

/**
 * Hydra signing key: 32 raw bytes (the RFC 8032 seed, `rawSerialiseSignKeyDSIGN`).
 *
 * Haskell forbids Show/JSON on the signing key to avoid leaking it; `toString` here only
 * returns a redacted marker. `toTextEnvelope` is the on-disk file form only.
 */
export class HydraSigningKey {
  private readonly bytes: Uint8Array;

  private constructor(bytes: Uint8Array) {
    this.bytes = new Uint8Array(bytes);
  }

  /** Construct from exactly 32 raw seed bytes (`deserialiseFromRawBytes`). */
  static fromRawBytes(bytes: Uint8Array): HydraSigningKey {
    requireLength(bytes, HYDRA_KEY_BYTES, "Hydra signing key");
    return new HydraSigningKey(bytes);
  }

  /** Construct from a 64-character hex string (no 0x prefix). */
  static fromHex(hex: string): HydraSigningKey {
    return HydraSigningKey.fromRawBytes(hexToBytes(hex, "Hydra signing key hex"));
  }

  /** Copy of the 32 raw seed bytes. */
  rawBytes(): Uint8Array {
    return new Uint8Array(this.bytes);
  }

  /** Lower-case hex of the raw seed bytes. */
  toHex(): string {
    return bytesToHex(this.bytes);
  }

  /** Cardano text-envelope object (`HasTextEnvelope` of `SigningKey HydraKey`). */
  toTextEnvelope(description = ""): HydraTextEnvelope {
    return {
      type: HYDRA_SIGNING_KEY_TYPE,
      description,
      cborHex: `5820${this.toHex()}`,
    };
  }

  /** JSON text of the text-envelope object (what `hydra-signing-key` files hold). */
  toJson(description = ""): string {
    return JSON.stringify(this.toTextEnvelope(description), null, 2);
  }

  /** Redacted representation (`Show` is forbidden upstream to avoid leaking the key). */
  toString(): string {
    return "<HydraSigningKey redacted>";
  }
}

/**
 * Hydra verification key: 32 raw bytes (Ed25519 public key, `rawSerialiseVerKeyDSIGN`).
 */
export class HydraVerificationKey {
  private readonly bytes: Uint8Array;

  private constructor(bytes: Uint8Array) {
    this.bytes = new Uint8Array(bytes);
  }

  /** Construct from exactly 32 raw public key bytes. */
  static fromRawBytes(bytes: Uint8Array): HydraVerificationKey {
    requireLength(bytes, HYDRA_KEY_BYTES, "Hydra verification key");
    return new HydraVerificationKey(bytes);
  }

  /** Construct from a 64-character hex string (no 0x prefix). */
  static fromHex(hex: string): HydraVerificationKey {
    return HydraVerificationKey.fromRawBytes(hexToBytes(hex, "Hydra verification key hex"));
  }

  /** Copy of the 32 raw public key bytes. */
  rawBytes(): Uint8Array {
    return new Uint8Array(this.bytes);
  }

  /** Lower-case hex of the public key bytes (`isString` / JSON form). */
  toHex(): string {
    return bytesToHex(this.bytes);
  }

  /** Cardano text-envelope object (`HasTextEnvelope` of `VerificationKey HydraKey`). */
  toTextEnvelope(description = ""): HydraTextEnvelope {
    return {
      type: HYDRA_VERIFICATION_KEY_TYPE,
      description,
      cborHex: `5820${this.toHex()}`,
    };
  }

  /** JSON text of the text-envelope object (what `hydra-verification-key` files hold). */
  toJson(description = ""): string {
    return JSON.stringify(this.toTextEnvelope(description), null, 2);
  }

  /** Hydra key hash `HydraKeyHash = Blake2b_256(verification key bytes)`. */
  hash(): Uint8Array {
    return new Uint8Array(blake2b_256(this.bytes));
  }

  /** Hex of `hash()`, used to order `Party` values like Haskell `Ord Party`. */
  hashHex(): string {
    return bytesToHex(this.hash());
  }
}

/**
 * Hydra party identity: `Party { vkey }` where `vkey` is the 32-byte verification key hex.
 *
 * JSON is `{ "vkey": "<hex>" }` (vector `party` fields). Ordering (`compareParties`) follows
 * the Haskell `Ord` instance: by `Blake2b_256(vkey)` digest bytes, not by key hex.
 */
export class Party {
  readonly vkey: string;

  constructor(vkeyHex: string) {
    const bytes = hexToBytes(vkeyHex, "Party vkey");
    requireLength(bytes, HYDRA_KEY_BYTES, "Party verification key");
    this.vkey = bytesToHex(bytes);
  }

  /** Derive a Party from a verification key (`Party . getVerificationKey`). */
  static fromVerificationKey(vkey: HydraVerificationKey): Party {
    return new Party(vkey.toHex());
  }

  /** Parse a `Party` JSON object (`{ "vkey": "<hex>" }`). */
  static fromJson(value: string | PartyJson): Party {
    let parsed: unknown = value;
    if (typeof value === "string") {
      try {
        parsed = JSON.parse(value);
      } catch (error) {
        const reason = error instanceof Error ? error.message : String(error);
        throw new HydraKeyError(`malformed Party JSON: ${reason}`);
      }
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw new HydraKeyError("malformed Party JSON: expected an object with a \"vkey\" field");
    }
    const vkey = (parsed as { vkey?: unknown }).vkey;
    if (typeof vkey !== "string") {
      throw new HydraKeyError("malformed Party JSON: \"vkey\" must be a hex string");
    }
    return new Party(vkey);
  }

  /** The verification key (`partyFromChain`, with the fixed 32-byte length guaranteed). */
  toVerificationKey(): HydraVerificationKey {
    return HydraVerificationKey.fromHex(this.vkey);
  }

  /** `HydraKeyHash` bytes used for Party ordering. */
  hash(): Uint8Array {
    return new Uint8Array(blake2b_256(hexToBytes(this.vkey, "Party vkey")));
  }

  hashHex(): string {
    return bytesToHex(this.hash());
  }

  /** JSON wire form: `{ "vkey": "<64 hex>" }`. */
  toJSON(): PartyJson {
    return { vkey: this.vkey };
  }

  equals(other: Party): boolean {
    return this.vkey === other.vkey;
  }
}

/**
 * Derive the verification key from a signing key (`getVerificationKey` of `SigningKey HydraKey`),
 * via Ed25519 base-point scalar multiplication over the 32-byte seed.
 */
export function deriveVerificationKey(signingKey: HydraSigningKey): HydraVerificationKey {
  const seed = signingKey.rawBytes();
  return HydraVerificationKey.fromRawBytes(new Uint8Array(deriveEd25519PublicKey_sync(seed)));
}

/**
 * Deterministic test-only Hydra signing key generation, matching Haskell
 * `generateSigningKey seed = mkSecret . HydraSigningKey . genKeyDSIGN $ mkSeedFromBytes hashOfSeed`
 * where `hashOfSeed = SHA256(seed)` and Ed25519 `genKeyDSIGN` takes those 32 digest bytes as the
 * RFC 8032 seed. NOT secure for production keys (same warning as upstream).
 */
export function generateSigningKey(seed: string | Uint8Array): HydraSigningKey {
  const seedBytes = typeof seed === "string" ? utf8Bytes(seed) : new Uint8Array(seed);
  return HydraSigningKey.fromRawBytes(new Uint8Array(sha2_256_sync(seedBytes)));
}

/**
 * Sign a signable-representation byte message with a Hydra signing key.
 * Deterministic RFC 8032 Ed25519 (`signDSIGN () msg sk`).
 */
export function signHydraMessage(
  signingKey: HydraSigningKey,
  message: Uint8Array,
): Uint8Array {
  const signed = signEd25519_sync(new Uint8Array(message), signingKey.rawBytes());
  const signature = new Uint8Array(signed.signature);
  requireLength(signature, HYDRA_SIGNATURE_BYTES, "Hydra signature");
  return signature;
}

/**
 * Verify a Hydra Ed25519 signature over a signable-representation byte message.
 * Returns false for a wrong message or signature; throws `HydraKeyError` for a signature whose
 * length is not 64 bytes (`verifyDSIGN` / libsodium detached verification semantics).
 */
export function verifyHydraSignature(
  verificationKey: HydraVerificationKey,
  signature: Uint8Array,
  message: Uint8Array,
): boolean {
  requireLength(signature, HYDRA_SIGNATURE_BYTES, "Hydra signature");
  return verifyEd25519Signature_sync(
    new Uint8Array(signature),
    new Uint8Array(message),
    verificationKey.rawBytes(),
  );
}

/**
 * Hash of a verification key as used by `HydraKeyHash`: `Blake2b_256(vkey raw bytes)`.
 * This is the Party ordering key (`Ord Party` compares `verificationKeyHash`), not the party id.
 */
export function verificationKeyHash(vkey: HydraVerificationKey): Uint8Array {
  return vkey.hash();
}

/**
 * Derive a `Party` from a signing key or verification key (`deriveParty = Party . getVerificationKey`
 * for signing keys; the verification key itself for an already-derived key).
 */
export function deriveParty(key: HydraSigningKey | HydraVerificationKey): Party {
  if (key instanceof HydraSigningKey) {
    return Party.fromVerificationKey(deriveVerificationKey(key));
  }
  return Party.fromVerificationKey(key);
}

/** Haskell `Ord Party` (`<=` on `verificationKeyHash`), comparing digest bytes lexicographically. */
export function compareParties(a: Party, b: Party): number {
  const ha = a.hash();
  const hb = b.hash();
  for (let i = 0; i < ha.length; i++) {
    const x = ha[i]!;
    const y = hb[i]!;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

// ---------------------------------------------------------------------------
// Text envelope parsing (`Hydra.Cardano.Api` text envelope JSON)
// ---------------------------------------------------------------------------

function typeNameOf(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

/**
 * Parse the generic cardano text-envelope JSON (`type`, `description`, `cborHex`).
 * Accepts either raw JSON text or an already-parsed value; rejects malformed JSON and missing or
 * wrongly-typed fields with `HydraKeyError`.
 */
export function parseTextEnvelope(input: string | unknown): HydraTextEnvelope {
  let parsed: unknown = input;
  if (typeof input === "string") {
    try {
      parsed = JSON.parse(input);
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      throw new HydraKeyError(`malformed text envelope JSON: ${reason}`);
    }
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new HydraKeyError(
      `malformed text envelope: expected a JSON object, got ${typeNameOf(parsed)}`,
    );
  }
  const object = parsed as Record<string, unknown>;
  for (const field of ["type", "description", "cborHex"] as const) {
    if (!(field in object)) {
      throw new HydraKeyError(`malformed text envelope: missing "${field}" field`);
    }
    if (typeof object[field] !== "string") {
      throw new HydraKeyError(
        `malformed text envelope: "${field}" must be a string, got ${typeNameOf(object[field])}`,
      );
    }
  }
  return {
    type: object.type as string,
    description: object.description as string,
    cborHex: object.cborHex as string,
  };
}

/**
 * Decode the `cborHex` of a Hydra key text envelope: it must be a single CBOR byte string
 * (`decodeFull'` of the raw key) of exactly 32 bytes with no trailing bytes.
 */
function decodeCborKeyBytes(cborHex: string, label: string): Uint8Array {
  const bytes = hexToBytes(cborHex, `${label} cborHex`);
  if (bytes.length === 0) {
    throw new HydraKeyError(`invalid ${label} cborHex: empty payload`);
  }
  const first = bytes[0]!;
  const major = first >> 5;
  if (major !== 2) {
    throw new HydraKeyError(
      `invalid ${label} cborHex: expected a CBOR byte string (major type 2), got major type ${major}`,
    );
  }
  const additional = first & 0x1f;
  let headerLength: number;
  let declared: number;
  if (additional < 24) {
    headerLength = 1;
    declared = additional;
  } else if (additional === 24) {
    headerLength = 2;
    if (bytes.length < headerLength) throw new HydraKeyError(`truncated ${label} cborHex`);
    declared = bytes[1]!;
  } else if (additional === 25) {
    headerLength = 3;
    if (bytes.length < headerLength) throw new HydraKeyError(`truncated ${label} cborHex`);
    declared = (bytes[1]! << 8) | bytes[2]!;
  } else if (additional === 26) {
    headerLength = 5;
    if (bytes.length < headerLength) throw new HydraKeyError(`truncated ${label} cborHex`);
    declared =
      (bytes[1]! * 0x1000000) + (bytes[2]! << 16) + (bytes[3]! << 8) + bytes[4]!;
  } else {
    throw new HydraKeyError(
      `invalid ${label} cborHex: unsupported CBOR byte-string length encoding (additional info ${additional})`,
    );
  }
  const available = bytes.length - headerLength;
  if (available < declared) {
    throw new HydraKeyError(
      `wrong ${label} length: expected ${HYDRA_KEY_BYTES} bytes, cborHex declares ${declared} bytes but only ${available} present`,
    );
  }
  if (declared !== HYDRA_KEY_BYTES) {
    throw new HydraKeyError(
      `wrong ${label} length: expected ${HYDRA_KEY_BYTES} bytes, got ${declared} bytes`,
    );
  }
  if (available !== declared) {
    throw new HydraKeyError(
      `invalid ${label} cborHex: ${available - declared} trailing byte(s) after the ${declared}-byte key`,
    );
  }
  const key = bytes.slice(headerLength, headerLength + declared);
  return new Uint8Array(key);
}

function requireEnvelopeType(actual: string, expected: string, label: string): void {
  if (actual !== expected) {
    throw new HydraKeyError(
      `wrong text envelope type for ${label}: expected "${expected}", got "${actual}"`,
    );
  }
}

/**
 * Parse a `hydra-signing-key` text-envelope file/JSON (`HydraSigningKey_ed25519`).
 * Rejects malformed JSON, the wrong envelope type, bad `cborHex`, and keys that are not 32 bytes.
 */
export function parseHydraSigningKey(input: string | unknown): HydraSigningKey {
  const envelope = parseTextEnvelope(input);
  requireEnvelopeType(envelope.type, HYDRA_SIGNING_KEY_TYPE, "Hydra signing key");
  return HydraSigningKey.fromRawBytes(decodeCborKeyBytes(envelope.cborHex, "Hydra signing key"));
}

/**
 * Parse a `hydra-verification-key` text-envelope file/JSON (`HydraVerificationKey_ed25519`).
 * Rejects malformed JSON, the wrong envelope type, bad `cborHex`, and keys that are not 32 bytes.
 */
export function parseHydraVerificationKey(input: string | unknown): HydraVerificationKey {
  const envelope = parseTextEnvelope(input);
  requireEnvelopeType(envelope.type, HYDRA_VERIFICATION_KEY_TYPE, "Hydra verification key");
  return HydraVerificationKey.fromRawBytes(
    decodeCborKeyBytes(envelope.cborHex, "Hydra verification key"),
  );
}

/** Read and parse a `hydra-signing-key` file from disk. */
export function readHydraSigningKeyFile(path: string): HydraSigningKey {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new HydraKeyError(`cannot read Hydra signing key file ${path}: ${reason}`);
  }
  return parseHydraSigningKey(text);
}

/** Read and parse a `hydra-verification-key` file from disk. */
export function readHydraVerificationKeyFile(path: string): HydraVerificationKey {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new HydraKeyError(`cannot read Hydra verification key file ${path}: ${reason}`);
  }
  return parseHydraVerificationKey(text);
}
