/**
 * Slice 33 — Hydra.Network.Authenticate acceptance suite (Signed envelopes +
 * peer auth `withAuthentication`).
 *
 * Oracle: cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0), `hydra-node/src/Hydra/Network/Authenticate.hs` and
 * `hydra-node/test/Hydra/Network/AuthenticateSpec.hs`.
 *
 * What this proves:
 *  1. Golden signatures: auth's Ed25519 payload signing reproduces every
 *     `conformance/vectors/keys.json` signature and verifies with the vector
 *     party vkey; signing the golden `Message.cbor` AckSn payload with alice
 *     yields the frozen signature + `Signed` envelope bytes (envelope encoding
 *     also re-encodes the frozen `Signed.cbor` golden byte-for-byte).
 *  2. Haskell withAuthentication semantics:
 *     - outgoing Message -> Signed {payload, signature, party=me} over
 *       encodeMessage(payload) (SignableRepresentation = serialize');
 *     - incoming Signed accepted iff signature verifies against the claimed
 *       party vkey AND party is in allParties = me : otherParties;
 *     - tampered signature, tampered party, tampered payload, foreign party,
 *       missing/unsigned envelope, wrong-length signature are all discarded;
 *     - only Authenticated {payload, party} reaches the consumer callback
 *       (no Signed envelope / signature leaks through);
 *     - MessageDropped AuthLog shape matches hydra-node/golden/AuthLog.json
 *       (`tag`, `message`, `signature` = "HydraSignature <hex>", `party`),
 *       and runtime events net_auth_signed/accept/drop/connectivity fire.
 *  3. peers.ts peer list (`allParties` membership by vkey) + connectivity
 *     outputs NetworkConnected / NetworkDisconnected / VersionMismatch
 *     (theirsVersion null case too) are forwarded unchanged by the wrapper.
 *  4. Live etcd transport composition (slice 32): two Authenticator-wrapped
 *     EtcdNetwork<Signed> nodes exchange signed envelopes both ways, accept
 *     only configured parties, and drop a tampered signature + foreign party
 *     injected through a real `msg-<host>` etcd key.
 */
import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  HydraSigningKey,
  Party,
  bytesToHex,
  deriveParty,
  generateSigningKey,
  hexToBytes,
  utf8Bytes,
} from "../src/crypto/hydraKeys";
import {
  decodeMessageList,
  decodeSigned,
  decodeSignedBytes,
  decodeSignedList,
  encodeMessage,
  encodeSigned,
  encodeSignedList,
  type Message,
  type Signed,
} from "../src/wire/messages";
import {
  Authenticator,
  authMessageJsonText,
  mkAuthLog,
  signMessage,
  signPayloadBytes,
  signatureShow,
  verifyPayloadBytes,
  verifySignedMessage,
  withAuthentication,
  type AuthDrop,
  type AuthDropReason,
  type Authenticated,
} from "../src/network/auth";
import {
  PeerList,
  configuredParties,
  connectivityTag,
  isConfiguredParty,
  isNetworkLevelConnectivity,
  networkConnected,
  networkDisconnected,
  peerConnected,
  peerDisconnected,
  versionMismatch,
  type Network,
  type NetworkCallback,
  type NetworkComponent,
} from "../src/network/peers";
import { EtcdKvClient, msgKey } from "../src/network/etcdKv";
import { EtcdProcess, peerPortToClientPort, type EtcdNetworkConfig } from "../src/network/etcdProcess";
import { EtcdNetwork } from "../src/network/broadcast";
import { hostToString, type Connectivity, type Host, type ProtocolVersion } from "../src/headLogic/types";

// ---------------------------------------------------------------------------
// Golden vectors (conformance/vectors is read-only)
// ---------------------------------------------------------------------------

interface KeyFixture {
  readonly name: string;
  readonly party: { readonly vkey: string };
  readonly seed_string: string;
  readonly seed_sha256_hex: string;
  readonly signing_key_raw_hex: string;
  readonly verification_key_raw_hex: string;
}

interface SignatureVector {
  readonly key: string;
  readonly name: string;
  readonly message_utf8: string;
  readonly message_hex: string;
  readonly signature_hex: string;
}

interface KeysFile {
  readonly keys: readonly KeyFixture[];
  readonly signatures: readonly SignatureVector[];
}

interface WireEntry {
  readonly path: string;
  readonly bytes: number;
  readonly sha256: string;
  readonly base64: string;
}

interface WireFile {
  readonly files: readonly WireEntry[];
}

interface ApiEntry {
  readonly path: string;
  readonly bytes: number;
  readonly base64: string;
}

interface ApiFile {
  readonly files: readonly ApiEntry[];
}

const keysFile = JSON.parse(
  await Bun.file("conformance/vectors/keys.json").text(),
) as KeysFile;
const wireFile = JSON.parse(
  await Bun.file("conformance/vectors/wire.json").text(),
) as WireFile;
const apiFile = JSON.parse(
  await Bun.file("conformance/vectors/api.json").text(),
) as ApiFile;

function wireBytes(stem: string): Uint8Array {
  const entry = wireFile.files.find((file) => file.path.endsWith(`/${stem}.cbor`));
  if (entry === undefined) throw new Error(`missing wire vector ${stem}.cbor`);
  const bytes = new Uint8Array(Buffer.from(entry.base64, "base64"));
  expect(bytes.length).toBe(entry.bytes);
  return bytes;
}

function apiJson(stem: string): { samples: readonly Record<string, unknown>[] } {
  const entry = apiFile.files.find((file) => file.path.endsWith(`/${stem}.json`));
  if (entry === undefined) throw new Error(`missing api vector ${stem}.json`);
  return JSON.parse(Buffer.from(entry.base64, "base64").toString("utf8")) as {
    samples: readonly Record<string, unknown>[];
  };
}

// Frozen from the golden Message.cbor AckSn sample signed with keys.json alice
// (seed SHA256("alice"), vkey d5bf4a3f...ac4); Ed25519 signature independently
// verified with Python `cryptography` Ed25519PublicKey.verify over
// GOLDEN_PAYLOAD_HEX.
const GOLDEN_PAYLOAD_HEX =
  "6541636b536e6e48796472615369676e617475726558400a5d1d6bb9e38c691739baad0a12f486aac5d21e43d2ff0db6781ec64baa750716576daf0309385eeee9de963dc31fde83221a6bc264b4ebdf9671bd3d8c300b74556e73616665536e617073686f744e756d62657200";
const GOLDEN_SIGNATURE_HEX =
  "17e611d06a8d7966b3a042ea6e65b14293ca744eb99f9f6e7f3df105d8b51ab03e5ac4e155afbb286a0c7623c80c66d2c4fda8c8045b3326a65dbea1b936ec02";
const GOLDEN_SIGNED_ENVELOPE_HEX =
  "665369676e65646541636b536e6e48796472615369676e617475726558400a5d1d6bb9e38c691739baad0a12f486aac5d21e43d2ff0db6781ec64baa750716576daf0309385eeee9de963dc31fde83221a6bc264b4ebdf9671bd3d8c300b74556e73616665536e617073686f744e756d626572006e48796472615369676e6174757265584017e611d06a8d7966b3a042ea6e65b14293ca744eb99f9f6e7f3df105d8b51ab03e5ac4e155afbb286a0c7623c80c66d2c4fda8c8045b3326a65dbea1b936ec026550617274795820d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac4";

// ---------------------------------------------------------------------------
// Fixture helpers
// ---------------------------------------------------------------------------

const aliceFixture = keysFile.keys.find((key) => key.name === "alice")!;
const bobFixture = keysFile.keys.find((key) => key.name === "bob")!;
const carolFixture = keysFile.keys.find((key) => key.name === "carol")!;
const zcarolFixture = keysFile.keys.find((key) => key.name === "zcarol")!;

/** Rebuild a fixture key from its seed string and assert the vector fields. */
function fixtureKey(fixture: KeyFixture): { key: HydraSigningKey; party: Party } {
  const key = generateSigningKey(fixture.seed_string);
  expect(bytesToHex(key.rawBytes())).toBe(fixture.seed_sha256_hex);
  expect(fixture.signing_key_raw_hex).toBe(fixture.seed_sha256_hex);
  const party = deriveParty(key);
  expect(party.toJSON()).toEqual(fixture.party);
  expect(party.toVerificationKey().toHex()).toBe(fixture.verification_key_raw_hex);
  return { key, party };
}

const alice = fixtureKey(aliceFixture);
const bob = fixtureKey(bobFixture);
const carol = fixtureKey(carolFixture);
const zcarol = fixtureKey(zcarolFixture);

/** Golden AckSn payload from the frozen Message.cbor sample list. */
const ackSnPayload: Message = (() => {
  const messages = decodeMessageList(wireBytes("Message"));
  const payload = messages.find((message) => message.kind === "AckSn");
  if (payload === undefined) throw new Error("Message.cbor has no AckSn sample");
  return payload;
})();

function signedBy(key: HydraSigningKey, payload: Message): Signed {
  return signMessage(key, payload);
}

function tamperSignature(signature: Uint8Array): Uint8Array {
  const out = new Uint8Array(signature);
  out[0] = out[0]! ^ 0x01;
  return out;
}

interface AuthHarness {
  readonly rawCallback: NetworkCallback<Signed>;
  readonly network: Network<Message>;
  readonly sent: Signed[];
  readonly delivered: Authenticated[];
  readonly connectivity: Connectivity[];
  readonly drops: AuthDrop[];
  readonly logs: string[];
}

/**
 * Wire `withAuthentication` around a fake raw network (in-memory): the raw
 * component captures its callback + outbound `Network<Signed>` so tests can
 * push incoming envelopes / connectivity events and observe broadcasts.
 */
function startAuthHarness(
  signingKey: HydraSigningKey,
  otherParties: readonly Party[],
  logSink?: (line: string) => void,
  onDrop?: (drop: AuthDrop) => void,
): AuthHarness {
  const sent: Signed[] = [];
  const delivered: Authenticated[] = [];
  const connectivity: Connectivity[] = [];
  const drops: AuthDrop[] = [];
  const logs: string[] = [];
  let rawCallback: NetworkCallback<Signed> | null = null;
  let network: Network<Message> | null = null;

  const rawComponent: NetworkComponent<Signed, Signed, void> = (callback, action) => {
    rawCallback = callback;
    return action({ broadcast: (signed) => void sent.push(signed) });
  };
  const wrapped = withAuthentication(
    {
      signingKey,
      otherParties,
      log: (line) => {
        logs.push(line);
        logSink?.(line);
      },
      onDrop: (drop) => {
        drops.push(drop);
        onDrop?.(drop);
      },
    },
    rawComponent,
  );
  wrapped(
    {
      deliver: (auth) => void delivered.push(auth),
      onConnectivity: (event) => void connectivity.push(event),
    },
    (outbound) => {
      network = outbound;
    },
  );
  if (rawCallback === null || network === null) {
    throw new Error("withAuthentication did not install raw callback/network");
  }
  return { rawCallback, network, sent, delivered, connectivity, drops, logs };
}

// Live etcd helpers (same strategy as slice 32's network.broadcast suite).

async function waitUntil(
  label: string,
  predicate: () => boolean | Promise<boolean>,
  timeoutMs = 15000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await predicate()) return;
    if (Date.now() >= deadline) {
      throw new Error(`waitUntil(${label}) timed out after ${timeoutMs}ms`);
    }
    await Bun.sleep(10);
  }
}

function tryBind(port: number): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const server = createServer();
    server.once("error", () => resolve(false));
    server.listen({ port, host: "127.0.0.1", exclusive: true }, () => {
      server.close(() => resolve(true));
    });
  });
}

async function pickPortPair(): Promise<{ listen: number; client: number }> {
  for (let attempt = 0; attempt < 400; attempt++) {
    const listen = 30000 + Math.floor(Math.random() * 14000);
    const client = peerPortToClientPort(listen);
    if (client === listen) continue;
    if ((await tryBind(listen)) && (await tryBind(client))) return { listen, client };
  }
  throw new Error("no free (listen, client) port pair found");
}

// ---------------------------------------------------------------------------
// 1. Golden signatures + Signed envelope bytes
// ---------------------------------------------------------------------------

describe("auth golden signatures and Signed envelope bytes", () => {
  test("keys.json signatures are reproduced and verified over their message bytes", () => {
    expect(keysFile.signatures.length).toBe(8);
    for (const vector of keysFile.signatures) {
      const fixture = keysFile.keys.find((key) => key.name === vector.key)!;
      const { key, party } = fixtureKey(fixture);
      const messageBytes = hexToBytes(vector.message_hex, "message_hex");
      expect(bytesToHex(utf8Bytes(vector.message_utf8))).toBe(vector.message_hex);

      const signature = signPayloadBytes(key, messageBytes);
      expect(signature.length).toBe(64);
      expect(bytesToHex(signature)).toBe(vector.signature_hex);
      expect(verifyPayloadBytes(party, signature, messageBytes)).toBe(true);
      // Auth's own signMessage signs serialize' payload = encodeMessage(payload);
      // over arbitrary bytes it must agree with the golden signature derivation.
      expect(bytesToHex(signPayloadBytes(key, utf8Bytes(vector.message_utf8)))).toBe(
        vector.signature_hex,
      );
    }
  });

  test("signing the golden Message.cbor AckSn payload matches frozen signature + Signed envelope bytes", () => {
    const payloadBytes = encodeMessage(ackSnPayload);
    expect(bytesToHex(payloadBytes)).toBe(GOLDEN_PAYLOAD_HEX);

    const signed = signedBy(alice.key, ackSnPayload);
    expect(signed.party).toEqual(alice.party);
    expect(signed.signature.length).toBe(64);
    expect(bytesToHex(signed.signature)).toBe(GOLDEN_SIGNATURE_HEX);
    expect(verifySignedMessage(signed)).toBe(true);
    expect(verifyPayloadBytes(alice.party, signed.signature, payloadBytes)).toBe(true);

    const envelope = encodeSigned(signed);
    expect(bytesToHex(envelope)).toBe(GOLDEN_SIGNED_ENVELOPE_HEX);
    expect(envelope.length).toBe(237);
    expect(bytesToHex(envelope)).toContain("5369676e6564"); // "Signed" CBOR text tag
    const decoded = decodeSignedBytes(envelope);
    expect(decoded.payload).toEqual(signed.payload);
    expect(bytesToHex(decoded.signature)).toBe(GOLDEN_SIGNATURE_HEX);
    expect(decoded.party.toJSON()).toEqual(alice.party.toJSON());
    expect(bytesToHex(encodeSigned(decoded))).toBe(GOLDEN_SIGNED_ENVELOPE_HEX);
  });

  test("Signed.cbor golden list re-encodes byte-equal; tamper cases fail verification", () => {
    const golden = wireBytes("Signed");
    const samples = decodeSignedList(golden);
    expect(samples.length).toBe(1);
    expect(bytesToHex(encodeSignedList(samples))).toBe(bytesToHex(golden));
    const sample = samples[0]!;
    const flat = encodeSigned(sample);
    expect(bytesToHex(encodeSigned(decodeSignedBytes(flat)))).toBe(bytesToHex(flat));

    // Frozen golden sample signature is not a valid signature over its payload
    // (QuickCheck random sample) -> verify returns false, not throw.
    expect(verifySignedMessage(sample)).toBe(false);

    const valid = signedBy(bob.key, ackSnPayload);
    expect(verifySignedMessage(valid)).toBe(true);
    expect(
      verifySignedMessage({ ...valid, signature: tamperSignature(valid.signature) }),
    ).toBe(false);
    expect(
      verifySignedMessage({
        ...valid,
        party: new Party(carol.party.vkey),
      }),
    ).toBe(false);
    expect(
      verifySignedMessage({ ...valid, signature: new Uint8Array(63) }),
    ).toBe(false);
    expect(
      verifySignedMessage({
        ...valid,
        payload: { ...(ackSnPayload as Extract<Message, { kind: "AckSn" }>), snapshotNumber: 1n },
      }),
    ).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// 2. withAuthentication semantics: accept valid, drop invalid/foreign
// ---------------------------------------------------------------------------

describe("withAuthentication middleware (Hydra.Network.Authenticate)", () => {
  test("valid Signed from self and configured peer is delivered as Authenticated", () => {
    const harness = startAuthHarness(alice.key, [bob.party]);

    // Haskell AuthenticateSpec "pass the authenticated messages around".
    harness.rawCallback.deliver(signedBy(bob.key, ackSnPayload));
    expect(harness.delivered).toEqual([
      { payload: ackSnPayload, party: bob.party } satisfies Authenticated,
    ]);
    expect(harness.drops).toEqual([]);

    // Own message observed via the watch loopback is authenticated too
    // (allParties = me : parties, so `me` is a member).
    harness.rawCallback.deliver(signedBy(alice.key, ackSnPayload));
    expect(harness.delivered).toHaveLength(2);
    expect(harness.delivered[1]!.party).toEqual(alice.party);
    expect(harness.delivered.every((auth) => !("signature" in auth))).toBe(true);
    expect(
      harness.logs.filter((line) => line.startsWith("event=net_auth_accept")),
    ).toHaveLength(2);
  });

  test("Haskell AuthenticateSpec: unknown party dropped, valid configured parties accepted", () => {
    // `drop message coming from unknown party`: alice signed self, bob signed,
    // carol signed but only [bob] configured.
    const harness = startAuthHarness(alice.key, [bob.party]);
    harness.rawCallback.deliver(signedBy(alice.key, ackSnPayload));
    harness.rawCallback.deliver(signedBy(bob.key, ackSnPayload));
    harness.rawCallback.deliver(signedBy(carol.key, ackSnPayload));
    harness.rawCallback.deliver(signedBy(zcarol.key, ackSnPayload));

    expect(harness.delivered.map((auth) => auth.party.vkey)).toEqual([
      alice.party.vkey,
      bob.party.vkey,
    ]);
    expect(harness.drops).toHaveLength(2);
    expect(harness.drops.every((drop) => drop.reason === "foreign_party")).toBe(true);
    expect(harness.drops.every((drop) => drop.log.party.vkey.length === 64)).toBe(true);
  });

  test("tampered signature / tampered party / tampered payload / unsigned / malformed all discarded", () => {
    const harness = startAuthHarness(alice.key, [bob.party, carol.party]);
    const valid = signedBy(bob.key, ackSnPayload);

    const cases: Array<{
      readonly label: string;
      readonly wire: unknown;
      readonly reason: AuthDropReason;
    }> = [
      {
        label: "tampered signature byte",
        wire: { ...valid, signature: tamperSignature(valid.signature) },
        reason: "bad_signature",
      },
      {
        label: "wrong signature length",
        wire: { ...valid, signature: new Uint8Array(63) },
        reason: "bad_signature",
      },
      {
        label: "all-zero signature",
        wire: { ...valid, signature: new Uint8Array(64) },
        reason: "bad_signature",
      },
      {
        label: "tampered party field (signature still bob's)",
        wire: { ...valid, party: new Party(carol.party.vkey) },
        reason: "bad_signature",
      },
      {
        label: "Haskell wrong signature case (carol sig claiming bob)",
        wire: {
          payload: ackSnPayload,
          signature: signPayloadBytes(carol.key, encodeMessage(ackSnPayload)),
          party: bob.party,
        },
        reason: "bad_signature",
      },
      {
        label: "tampered payload (bob sig, mutated snapshotNumber)",
        wire: {
          ...valid,
          payload: {
            ...(ackSnPayload as Extract<Message, { kind: "AckSn" }>),
            snapshotNumber: 1n,
          },
        },
        reason: "bad_signature",
      },
      {
        label: "unsigned envelope (no signature field)",
        wire: { payload: ackSnPayload, party: bob.party },
        reason: "bad_signature",
      },
      {
        label: "raw unauthenticated Message delivered as envelope",
        wire: ackSnPayload,
        reason: "invalid_party",
      },
      {
        label: "party vkey not 32 bytes",
        wire: { ...valid, party: { vkey: "abc" } as unknown as Party },
        reason: "invalid_party",
      },
      {
        label: "malformed payload object (party intact, payload garbage)",
        wire: { payload: { kind: "AckSn" }, signature: new Uint8Array(64), party: bob.party },
        reason: "malformed_payload",
      },
    ];

    for (const testCase of cases) {
      harness.rawCallback.deliver(testCase.wire as Signed);
    }
    expect(harness.delivered).toEqual([]);
    expect(harness.drops).toHaveLength(cases.length);
    expect(harness.drops.map((drop) => drop.reason)).toEqual(cases.map((c) => c.reason));
    expect(harness.logs.every((line) => !line.startsWith("event=net_auth_accept"))).toBe(true);

    // A valid message still passes after all the drops; only Authenticated shape delivered.
    harness.rawCallback.deliver(signedBy(carol.key, ackSnPayload));
    expect(harness.delivered).toEqual([{ payload: ackSnPayload, party: carol.party }]);
    expect(harness.delivered[0]!).not.toHaveProperty("signature");
    expect(verifySignedMessage(valid)).toBe(true);

    // Foreign party with a cryptographically valid signature is a distinct drop reason.
    const foreign = startAuthHarness(alice.key, [bob.party]);
    foreign.rawCallback.deliver(signedBy(carol.key, ackSnPayload));
    foreign.rawCallback.deliver(signedBy(zcarol.key, ackSnPayload));
    expect(foreign.delivered).toEqual([]);
    expect(foreign.drops.map((drop) => drop.reason)).toEqual(["foreign_party", "foreign_party"]);
  });

  test("outgoing Message is signed into Signed {payload, signature, party=me} matching golden bytes", async () => {
    // Haskell "authenticate the message to broadcast": key alice, others [].
    const harness = startAuthHarness(alice.key, []);
    expect(harness.sent).toEqual([]);
    await harness.network.broadcast(ackSnPayload);

    expect(harness.sent).toHaveLength(1);
    const sent = harness.sent[0]!;
    expect(sent.payload).toEqual(ackSnPayload);
    expect(sent.party).toEqual(alice.party);
    expect(bytesToHex(sent.signature)).toBe(GOLDEN_SIGNATURE_HEX);
    expect(bytesToHex(encodeSigned(sent))).toBe(GOLDEN_SIGNED_ENVELOPE_HEX);
    expect(verifySignedMessage(sent)).toBe(true);

    // The signed envelope round-trips through the wire codec unchanged.
    expect(decodeSignedBytes(encodeSigned(sent)).party.toJSON()).toEqual(alice.party.toJSON());
    expect(
      harness.logs.some(
        (line) =>
          line.startsWith("event=net_auth_signed") &&
          line.includes(`party=${alice.party.vkey}`) &&
          line.includes("ok=true"),
      ),
    ).toBe(true);
  });

  test("dropped message logs MessageDropped AuthLog shape + net_auth_drop event", () => {
    const harness = startAuthHarness(alice.key, [bob.party, carol.party]);
    // Haskell "logs dropped messages": signature=carolSk but party claimed bob.
    const signature = signPayloadBytes(carol.key, encodeMessage(ackSnPayload));
    const signedMsg: Signed = { payload: ackSnPayload, signature, party: bob.party };
    harness.rawCallback.deliver(signedMsg);

    expect(harness.delivered).toEqual([]);
    expect(harness.drops).toHaveLength(1);
    const drop = harness.drops[0]!;
    expect(drop.reason).toBe("bad_signature");
    expect(drop.log).toEqual({
      tag: "MessageDropped",
      message: authMessageJsonText(ackSnPayload),
      signature: signatureShow(signature),
      party: { vkey: bob.party.vkey },
    });
    expect(drop.log).toEqual(mkAuthLog(signedMsg));
    expect(drop.log.signature).toBe(`HydraSignature ${bytesToHex(signature)}`);
    expect(JSON.parse(drop.log.message)).toEqual(
      JSON.parse(authMessageJsonText(ackSnPayload)),
    );

    // Golden AuthLog.json shape (`tagSingleConstructors` record): same keys.
    const goldens = apiJson("AuthLog").samples;
    expect(goldens.length).toBeGreaterThan(0);
    expect(Object.keys(drop.log).sort()).toEqual(Object.keys(goldens[0]!).sort());
    expect(goldens[0]!.tag).toBe("MessageDropped");
    expect(drop.log.tag).toBe("MessageDropped");
    expect(drop.log.party).toEqual({ vkey: bob.party.vkey });

    // onDrop callback (captured into harness.drops) and machine-readable log line.
    expect(harness.drops[0]!.log).toEqual(drop.log);
    expect(
      harness.logs.some(
        (line) =>
          line.startsWith("event=net_auth_drop") &&
          line.includes(`party=${bob.party.vkey}`) &&
          line.includes("reason=bad_signature") &&
          line.includes("ok=false"),
      ),
    ).toBe(true);
    // Signing key seed/secret never appears in log lines.
    expect(harness.logs.some((line) => line.includes(alice.key.toHex()))).toBe(false);
  });

  test("Authenticator stats + direct deliver/check split", () => {
    const logs: string[] = [];
    const auth = new Authenticator({
      signingKey: alice.key,
      otherParties: [bob.party],
      log: (line) => logs.push(line),
    });
    expect(auth.me).toEqual(alice.party);
    expect(auth.allParties).toEqual([alice.party, bob.party]);
    const sent = auth.sign(ackSnPayload);
    expect(sent.party).toEqual(alice.party);
    expect(auth.check(sent)).toMatchObject({ ok: true, authenticated: { party: alice.party } });
    expect(auth.check({ ...sent, party: carol.party })).toMatchObject({
      ok: false,
      reason: "bad_signature",
    });
    expect(auth.stats).toEqual({ signed: 1, accepted: 1, dropped: 1 });
    expect(logs.some((line) => line.startsWith("event=net_auth_signed"))).toBe(true);
    expect(logs.some((line) => line.startsWith("event=net_auth_accept"))).toBe(true);
    expect(logs.some((line) => line.startsWith("event=net_auth_drop"))).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 3. Peer list + connectivity outputs wired through withAuthentication
// ---------------------------------------------------------------------------

describe("peers list and connectivity outputs", () => {
  test("PeerList: allParties = me : otherParties, membership by vkey", () => {
    const list = new PeerList(alice.party, [bob.party, carol.party]);
    expect(list.me).toEqual(alice.party);
    expect(list.peers).toEqual([bob.party, carol.party]);
    expect(list.allParties).toEqual([alice.party, bob.party, carol.party]);
    expect(list.size).toBe(3);
    expect(configuredParties(alice.party, [bob.party, carol.party])).toEqual(
      list.allParties,
    );
    expect(list.isSelf(alice.party)).toBe(true);
    expect(list.isSelf(bob.party)).toBe(false);
    for (const party of list.allParties) {
      expect(list.contains(party)).toBe(true);
      expect(isConfiguredParty(party, list.allParties)).toBe(true);
    }
    expect(list.contains(zcarol.party)).toBe(false);
    expect(isConfiguredParty(zcarol.party, list.allParties)).toBe(false);
    // Haskell withAuthentication constructor order is `me : parties`.
    expect(configuredParties(alice.party, [])).toEqual([alice.party]);
  });

  test("connectivity event constructors: NetworkConnected / NetworkDisconnected / VersionMismatch + peer events", () => {
    const events: Connectivity[] = [
      networkConnected(),
      networkDisconnected(),
      versionMismatch(2n, 1n),
      versionMismatch(2n, null),
      peerConnected({ hostname: "127.0.0.1", port: 5002 }),
      peerDisconnected({ hostname: "127.0.0.1", port: 5002 }),
    ];
    expect(events[0]).toEqual({ kind: "NetworkConnected" });
    expect(events[1]).toEqual({ kind: "NetworkDisconnected" });
    expect(events[2]).toEqual({
      kind: "VersionMismatch",
      ourVersion: 2n satisfies ProtocolVersion,
      theirVersion: 1n,
    });
    expect(events[3]).toEqual({
      kind: "VersionMismatch",
      ourVersion: 2n,
      theirVersion: null,
    });
    expect(connectivityTag(events[0]!)).toBe("NetworkConnected");
    expect(connectivityTag(events[1]!)).toBe("NetworkDisconnected");
    expect(connectivityTag(events[2]!)).toBe("VersionMismatch:2->1");
    expect(connectivityTag(events[3]!)).toBe("VersionMismatch:2->none");
    expect(connectivityTag(events[4]!)).toBe("PeerConnected:127.0.0.1:5002");
    expect(connectivityTag(events[5]!)).toBe("PeerDisconnected:127.0.0.1:5002");
    expect(events.map(isNetworkLevelConnectivity)).toEqual([
      true,
      true,
      true,
      true,
      false,
      false,
    ]);
  });

  test("withAuthentication forwards NetworkConnected / NetworkDisconnected / VersionMismatch unchanged", () => {
    const harness = startAuthHarness(alice.key, [bob.party]);
    const host: Host = { hostname: "127.0.0.1", port: 5002 };
    const rawEvents: Connectivity[] = [
      networkConnected(),
      peerConnected(host),
      peerDisconnected(host),
      versionMismatch(2n, 1n),
      networkDisconnected(),
      networkConnected(),
      versionMismatch(2n, null),
      peerConnected({ hostname: "127.0.0.1", port: 5003 }),
    ];
    for (const event of rawEvents) {
      harness.rawCallback.onConnectivity(event);
    }
    expect(harness.connectivity).toEqual(rawEvents);
    expect(harness.connectivity.filter(isNetworkLevelConnectivity).map(connectivityTag)).toEqual([
      "NetworkConnected",
      "VersionMismatch:2->1",
      "NetworkDisconnected",
      "NetworkConnected",
      "VersionMismatch:2->none",
    ]);
    expect(harness.logs.filter((line) => line.startsWith("event=net_auth_connectivity"))).toEqual([
      `event=net_auth_connectivity kind=NetworkConnected our_version=none their_version=none ok=true`,
      `event=net_auth_connectivity kind=PeerConnected our_version=none their_version=none ok=true`,
      `event=net_auth_connectivity kind=PeerDisconnected our_version=none their_version=none ok=true`,
      `event=net_auth_connectivity kind=VersionMismatch our_version=2 their_version=1 ok=true`,
      `event=net_auth_connectivity kind=NetworkDisconnected our_version=none their_version=none ok=true`,
      `event=net_auth_connectivity kind=NetworkConnected our_version=none their_version=none ok=true`,
      `event=net_auth_connectivity kind=VersionMismatch our_version=2 their_version=none ok=true`,
      `event=net_auth_connectivity kind=PeerConnected our_version=none their_version=none ok=true`,
    ]);
    // Connectivity events never manufacture deliveries.
    expect(harness.delivered).toEqual([]);
    expect(harness.sent).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 4. Live etcd composition: authenticated middleware over slice 32 transport
// ---------------------------------------------------------------------------

describe("authenticated network over live etcd v2 transport", () => {
  test(
    "two authenticated nodes exchange Signed envelopes; tampered/foreign etcd values dropped",
    async () => {
      const root = mkdtempSync(join(tmpdir(), "hydra-ts-net-auth-live-"));
      const pair = await pickPortPair();
      const hostA: Host = { hostname: "127.0.0.1", port: pair.listen };
      const hostB: Host = { hostname: "127.0.0.1", port: pair.listen + 1 };
      const cfg: EtcdNetworkConfig = {
        persistenceDir: join(root, "etcd-state"),
        listen: hostA,
        advertise: hostA,
        peers: [],
        whichEtcd: "EmbeddedEtcd",
      };
      const proc = new EtcdProcess(cfg, { log: () => {}, startTimeoutMs: 15000 });
      await proc.start();
      const client = new EtcdKvClient(() => proc.httpUrl, {
        log: () => {},
        requestTimeoutMs: 2000,
      });

      const liveAliceKey = generateSigningKey("network-auth-live-alice");
      const liveBobKey = generateSigningKey("network-auth-live-bob");
      const liveCarolKey = generateSigningKey("network-auth-live-carol");
      const liveAlice = deriveParty(liveAliceKey);
      const liveBob = deriveParty(liveBobKey);
      const liveCarol = deriveParty(liveCarolKey);

      const startNode = (label: string, key: HydraSigningKey, others: readonly Party[], host: Host) => {
        const delivered: Authenticated[] = [];
        const connectivity: Connectivity[] = [];
        const drops: AuthDrop[] = [];
        const authLogs: string[] = [];
        const auth = new Authenticator({
          signingKey: key,
          otherParties: others,
          log: (line) => authLogs.push(line),
          onDrop: (drop) => drops.push(drop),
        });
        const rawCallback = auth.wrapCallback({
          deliver: (msg) => void delivered.push(msg),
          onConnectivity: (event) => void connectivity.push(event),
        });
        const net = new EtcdNetwork<Signed>({
          host,
          client,
          protocolVersion: 2n,
          persistenceDir: join(root, `${label}-state`),
          encodeMessage: encodeSigned,
          decodeMessage: decodeSigned,
          callbacks: rawCallback,
          log: () => {},
          pollIntervalMs: 40,
          retryDelayMs: 40,
          batchDelayMs: 0,
          leaseTtlSeconds: 3,
          watchReconnect: { initialDelayMs: 50, maxDelayMs: 200 },
        });
        net.start();
        return {
          net,
          auth,
          delivered,
          connectivity,
          drops,
          authLogs,
          wrapped: auth.wrapNetwork({
            broadcast: (signed: Signed) => net.broadcast(signed),
          }),
        };
      };

      const a = startNode("live-a", liveAliceKey, [liveBob], hostA);
      const b = startNode("live-b", liveBobKey, [liveAlice], hostB);
      try {
        await waitUntil("both authenticated nodes connected to peers", () => {
          const tagA = hostToString(hostA);
          const tagB = hostToString(hostB);
          return (
            a.connectivity.some((event) => event.kind === "NetworkConnected") &&
            b.connectivity.some((event) => event.kind === "NetworkConnected") &&
            a.connectivity.some(
              (event) => event.kind === "PeerConnected" && hostToString(event.peer) === tagB,
            ) &&
            b.connectivity.some(
              (event) => event.kind === "PeerConnected" && hostToString(event.peer) === tagA,
            )
          );
        });

        // Alice broadcasts one Message; its Signed envelope reaches both nodes
        // (own watch loopback + bob) and only Authenticated lands in consumers.
        await a.wrapped.broadcast(ackSnPayload);
        await waitUntil(
          "alice's authenticated message delivered to both nodes",
          () =>
            a.delivered.some((msg) => msg.party.vkey === liveAlice.vkey) &&
            b.delivered.some((msg) => msg.party.vkey === liveAlice.vkey),
        );
        expect(a.delivered[0]).toEqual({ payload: ackSnPayload, party: liveAlice });
        expect(b.delivered[0]).toEqual({ payload: ackSnPayload, party: liveAlice });
        expect(a.delivered.every((msg) => !("signature" in msg))).toBe(true);
        expect(b.delivered.every((msg) => !("signature" in msg))).toBe(true);

        // The raw etcd value at msg-<alice> is the signed envelope batch.
        const rawValue = await client.get(msgKey(hostToString(hostA)));
        expect(rawValue).not.toBeNull();
        expect(rawValue!.value[0]).toBe(0x9f);
        expect(rawValue!.value[rawValue!.value.length - 1]).toBe(0xff);
        expect(Buffer.from(rawValue!.value).toString("hex")).toContain(
          Buffer.from(encodeSigned(signedBy(liveAliceKey, ackSnPayload))).toString("hex"),
        );

        // Bob broadcasts back: authenticated by Alice's configured party list.
        await b.wrapped.broadcast(ackSnPayload);
        await waitUntil(
          "bob's authenticated message delivered to alice",
          () => a.delivered.some((msg) => msg.party.vkey === liveBob.vkey),
        );
        expect(a.delivered.some((msg) => msg.party.vkey === liveBob.vkey)).toBe(true);
        expect(b.auth.stats.dropped).toBe(0);

        // Tampered signature + foreign party (carol, valid signature) injected raw.
        const tampered = {
          ...signedBy(liveAliceKey, ackSnPayload),
          signature: tamperSignature(
            signMessage(liveAliceKey, ackSnPayload).signature,
          ),
        };
        await client.put(msgKey("127.0.0.1:45997"), encodeSigned(tampered));
        const foreign: Signed = {
          payload: ackSnPayload,
          signature: signPayloadBytes(liveCarolKey, encodeMessage(ackSnPayload)),
          party: liveCarol,
        };
        await client.put(msgKey("127.0.0.1:45996"), encodeSigned(foreign));

        await waitUntil(
          "tampered and foreign drops observed",
          () =>
            b.drops.some((drop) => drop.reason === "bad_signature") &&
            a.drops.some((drop) => drop.reason === "bad_signature") &&
            b.drops.some((drop) => drop.reason === "foreign_party") &&
            a.drops.some((drop) => drop.reason === "foreign_party"),
        );
        expect(a.drops.some((drop) => drop.reason === "bad_signature")).toBe(true);
        expect(a.drops.some((drop) => drop.reason === "foreign_party")).toBe(true);
        // No drop ever delivered to consumers; delivered parties stay configured only.
        expect(
          [...a.delivered, ...b.delivered].every(
            (msg) => msg.party.vkey === liveAlice.vkey || msg.party.vkey === liveBob.vkey,
          ),
        ).toBe(true);
        expect(
          [...a.delivered, ...b.delivered].every((msg) => !("signature" in msg)),
        ).toBe(true);
        expect(
          a.authLogs.some(
            (line) =>
              line.startsWith("event=net_auth_drop") &&
              line.includes("reason=foreign_party") &&
              line.includes(`party=${liveCarol.vkey}`),
          ),
        ).toBe(true);
      } finally {
        await Promise.allSettled([a.net.stop(), b.net.stop()]);
        await proc.stop().catch(() => undefined);
        rmSync(root, { recursive: true, force: true });
      }
    },
    30000,
  );
});


