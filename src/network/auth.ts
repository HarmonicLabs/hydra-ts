/**
 * Slice 33 — authenticated network component (`Hydra.Network.Authenticate`).
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0) `hydra-node/src/Hydra/Network/Authenticate.hs`:
 *
 *   data Signed msg = Signed {payload, signature, party}
 *   data Authenticated msg = Authenticated {payload, party}
 *   withAuthentication signingKey parties raw:
 *     - outgoing `broadcast msg` -> `broadcast (Signed msg (sign signingKey msg) me)`
 *       where `me = deriveParty signingKey`; signing is over
 *       `getSignableRepresentation msg = serialize' msg` (the Message CBOR bytes).
 *     - incoming `Signed msg sig party@Party{vkey}` is delivered as
 *       `Authenticated msg party` iff `verify partyVkey sig msg` AND
 *       `party \`elem\` allParties` with `allParties = me : parties`; otherwise
 *       it is dropped and logged as `MessageDropped {message, signature, party}`.
 *     - raw `onConnectivity` (NetworkConnected / NetworkDisconnected /
 *       VersionMismatch / peer events) is forwarded unchanged to the consumer.
 *
 * `Signed` wire CBOR is slice 05 (`src/wire/messages.ts`), Hydra Ed25519 keys
 * are slice 04 (`src/crypto/hydraKeys.ts`), golden vectors are
 * `conformance/vectors/keys.json` (signatures) + `wire.json` (Signed.cbor) +
 * `api.json` (AuthLog.json shape).
 *
 * Machine-readable runtime events (one per transition, no secrets — party
 * vkeys and payload kinds are public; the signing key is never logged):
 *   event=net_auth_signed party=<vkey> payload=<kind> bytes=<n> ok=true
 *   event=net_auth_accept party=<vkey> payload=<kind> ok=true
 *   event=net_auth_drop party=<vkey|none> payload=<kind|unknown> reason=<r> ok=false
 *   event=net_auth_connectivity kind=<kind> our_version=<n|none> their_version=<n|none> ok=true
 */
import {
  HydraVerificationKey,
  Party,
  bytesToHex,
  deriveParty,
  signHydraMessage,
  verifyHydraSignature,
  type HydraSigningKey,
} from "../crypto/hydraKeys.ts";
import { encodeMessage, type Message, type Signed } from "../wire/messages.ts";
import { txToJson } from "../headLogic/state.ts";
import type { Connectivity } from "../headLogic/types.ts";
import {
  PeerList,
  type Network,
  type NetworkCallback,
  type NetworkComponent,
} from "./peers.ts";

// ---------------------------------------------------------------------------
// Types + logging sink
// ---------------------------------------------------------------------------

/** `Authenticated msg = Authenticated {payload, party}`. */
export interface Authenticated<Msg = Message> {
  readonly payload: Msg;
  readonly party: Party;
}

/** `MessageDropped {message :: Text, signature :: Text, party :: Party}`. */
export interface AuthLog {
  readonly tag: "MessageDropped";
  /** `decodeUtf8 (Aeson.encode msg)` — JSON text of the dropped payload. */
  readonly message: string;
  /** `show signature` = `"HydraSignature <hex>"` (`Hydra.Tx.Crypto.Signature`). */
  readonly signature: string;
  /** Claimed party (`{vkey}` JSON shape). */
  readonly party: { readonly vkey: string };
}

export type AuthDropReason =
  | "bad_signature"
  | "foreign_party"
  | "invalid_party"
  | "malformed_payload";

export interface AuthDrop {
  readonly reason: AuthDropReason;
  readonly signed: Signed;
  readonly log: AuthLog;
}

export interface AuthCheckAccepted {
  readonly ok: true;
  readonly authenticated: Authenticated;
}

export interface AuthCheckDropped {
  readonly ok: false;
  readonly reason: AuthDropReason;
  readonly log: AuthLog;
}

export type AuthCheck = AuthCheckAccepted | AuthCheckDropped;

/** Log sink: one machine-readable line per state transition. */
export type AuthLogSink = (line: string) => void;

const defaultLogSink: AuthLogSink = (line) => {
  process.stderr.write(`${line}\n`);
};

function encodeEventValue(value: unknown): string {
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number" || typeof value === "bigint") return String(value);
  const text = String(value);
  return /\s/.test(text) ? JSON.stringify(text) : text;
}

function emitEvent(sink: AuthLogSink, event: string, fields: Record<string, unknown>): void {
  const parts = [`event=${event}`];
  for (const [key, value] of Object.entries(fields)) {
    parts.push(`${key}=${encodeEventValue(value)}`);
  }
  sink(parts.join(" "));
}

// ---------------------------------------------------------------------------
// AuthLog JSON (Haskell Aeson genericToJSON with tagSingleConstructors)
// ---------------------------------------------------------------------------

function jsonNumber(value: bigint): number | string {
  if (value <= BigInt(Number.MAX_SAFE_INTEGER) && value >= BigInt(Number.MIN_SAFE_INTEGER)) {
    return Number(value);
  }
  return value.toString();
}

/** `Aeson.encode` of a `Message tx` (generic tagged JSON shape). */
export function authMessageJsonText(message: Message): string {
  switch (message.kind) {
    case "ReqTx":
      return JSON.stringify({ tag: "ReqTx", transaction: txToJson(message.transaction) });
    case "ReqSn":
      return JSON.stringify({
        tag: "ReqSn",
        snapshotVersion: jsonNumber(message.snapshotVersion),
        snapshotNumber: jsonNumber(message.snapshotNumber),
        transactionIds: message.transactionIds.map(bytesToHex),
        decommitTx: message.decommitTx === null ? null : txToJson(message.decommitTx),
        depositTxId: message.depositTxId === null ? null : bytesToHex(message.depositTxId),
      });
    case "AckSn":
      return JSON.stringify({
        tag: "AckSn",
        signed: bytesToHex(message.signed),
        snapshotNumber: jsonNumber(message.snapshotNumber),
      });
    case "ReqDec":
      return JSON.stringify({ tag: "ReqDec", transaction: txToJson(message.transaction) });
    default: {
      const exhausted: never = message;
      return JSON.stringify(exhausted);
    }
  }
}

/** `show @(Signature a)`: `"HydraSignature " <> Base16.encode rawSig`. */
export function signatureShow(signature: Uint8Array): string {
  return `HydraSignature ${bytesToHex(signature)}`;
}

/** Smart constructor for `MessageDropped` (`mkAuthLog`). */
export function mkAuthLog(signed: Signed): AuthLog {
  return {
    tag: "MessageDropped",
    message: authMessageJsonText(signed.payload),
    signature: signatureShow(signed.signature),
    party: { vkey: signed.party.vkey },
  };
}

// ---------------------------------------------------------------------------
// Hydra Ed25519 signing over payload bytes
// ---------------------------------------------------------------------------

/** Sign arbitrary signable-representation bytes, matching keys.json vectors. */
export function signPayloadBytes(
  signingKey: HydraSigningKey,
  payloadBytes: Uint8Array,
): Uint8Array {
  return signHydraMessage(signingKey, payloadBytes);
}

/** Verify a signature over arbitrary signable-representation bytes; false on bad shape. */
export function verifyPayloadBytes(
  party: Party,
  signature: Uint8Array,
  payloadBytes: Uint8Array,
): boolean {
  try {
    return verifyHydraSignature(party.toVerificationKey(), signature, payloadBytes);
  } catch {
    return false;
  }
}

/**
 * Sign one `Message` into its `Signed` envelope:
 * `Signed msg (sign signingKey msg) (deriveParty signingKey)`, where `sign`
 * signs `serialize' msg` = `encodeMessage(msg)` (Hydra.Network.Message
 * `SignableRepresentation`).
 */
export function signMessage(signingKey: HydraSigningKey, payload: Message): Signed {
  const signature = signPayloadBytes(signingKey, encodeMessage(payload));
  return { payload, signature, party: deriveParty(signingKey) };
}

/**
 * `verify partyVkey sig msg`: signature over `serialize' msg` verified against
 * the party's 32-byte Ed25519 verification key. Returns false for a wrong
 * message, wrong party key, tampered signature, or malformed key/sig length.
 */
export function verifySignedMessage(signed: Signed): boolean {
  try {
    const partyBytes = (signed as { party?: { vkey?: unknown } }).party;
    if (partyBytes === undefined || typeof partyBytes.vkey !== "string") return false;
    const vkey = HydraVerificationKey.fromHex(partyBytes.vkey);
    return verifyHydraSignature(vkey, signed.signature, encodeMessage(signed.payload));
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Authenticator middleware (withAuthentication closure state)
// ---------------------------------------------------------------------------

export interface AuthenticateOptions {
  /** The party signing key (`Secret (SigningKey HydraKey)` in Haskell). */
  readonly signingKey: HydraSigningKey;
  /** Configured other party members; `allParties = me : otherParties`. */
  readonly otherParties?: readonly Party[];
  readonly log?: AuthLogSink;
  /** Called with the `MessageDropped` record when a message is discarded. */
  readonly onDrop?: (drop: AuthDrop) => void;
}

/**
 * Stateful `withAuthentication` core: `me`, `allParties = me : parties`,
 * signature verification and the `MessageDropped` trace. The class is exposed
 * so callers/tests can inspect stats and wrap callbacks/networks directly;
 * `withAuthentication` below builds the Haskell continuation shape on top.
 */
export class Authenticator {
  readonly signingKey: HydraSigningKey;
  readonly me: Party;
  readonly peers: PeerList;
  readonly #log: AuthLogSink;
  readonly #onDrop: ((drop: AuthDrop) => void) | undefined;
  #signed = 0;
  #accepted = 0;
  #dropped = 0;

  constructor(options: AuthenticateOptions) {
    this.signingKey = options.signingKey;
    this.me = deriveParty(options.signingKey);
    this.peers = new PeerList(this.me, options.otherParties);
    this.#log = options.log ?? defaultLogSink;
    this.#onDrop = options.onDrop;
  }

  /** `allParties = me : parties` configured for this middleware. */
  get allParties(): readonly Party[] {
    return this.peers.allParties;
  }

  get stats(): { readonly signed: number; readonly accepted: number; readonly dropped: number } {
    return { signed: this.#signed, accepted: this.#accepted, dropped: this.#dropped };
  }

  /** Sign and wrap an outgoing message: `Signed msg (sign sk msg) me`. */
  sign(payload: Message): Signed {
    const payloadBytes = encodeMessage(payload);
    const signature = signPayloadBytes(this.signingKey, payloadBytes);
    const signed: Signed = { payload, signature, party: this.me };
    this.#signed += 1;
    emitEvent(this.#log, "net_auth_signed", {
      party: this.me.vkey,
      payload: payload.kind,
      bytes: payloadBytes.length,
      ok: true,
    });
    return signed;
  }

  /**
   * `checkSignature`: verify the claimed party's vkey over the payload bytes,
   * then require the party to be in `me : otherParties`. Never throws on
   * malformed/unsigned input; a rejected message emits `MessageDropped` and a
   * `net_auth_drop` event instead of reaching the consumer.
   */
  check(signed: Signed): AuthCheck {
    const raw = signed as unknown as {
      readonly payload?: Message;
      readonly signature?: unknown;
      readonly party?: { readonly vkey?: unknown };
    };
    const payload = raw.payload;
    const namedPartyVkey =
      raw.party !== undefined && raw.party !== null && typeof raw.party.vkey === "string"
        ? raw.party.vkey
        : null;
    const kind = payload !== undefined && typeof payload === "object" && "kind" in payload
      ? String((payload as { kind: unknown }).kind)
      : "unknown";

    // 1. Structural party vkey (32-byte hex). Non-string / wrong length is not a party.
    let party: Party | null = null;
    if (namedPartyVkey !== null) {
      try {
        party = new Party(namedPartyVkey);
      } catch {
        party = null;
      }
    }
    if (party === null) {
      return this.#drop("invalid_party", signed, namedPartyVkey, kind);
    }

    // 2. verify partyVkey sig msg (signature is over serialize' payload).
    let payloadBytes: Uint8Array;
    try {
      payloadBytes = encodeMessage(payload as Message);
    } catch {
      return this.#drop("malformed_payload", signed, party.vkey, kind);
    }
    let verified = false;
    try {
      verified = verifyHydraSignature(
        party.toVerificationKey(),
        raw.signature as Uint8Array,
        payloadBytes,
      );
    } catch {
      verified = false;
    }
    if (!verified) {
      return this.#drop("bad_signature", signed, party.vkey, kind);
    }

    // 3. party `elem` allParties (me : configured other parties).
    if (!this.peers.contains(party)) {
      return this.#drop("foreign_party", signed, party.vkey, kind);
    }

    const authenticated: Authenticated = { payload: payload as Message, party };
    this.#accepted += 1;
    emitEvent(this.#log, "net_auth_accept", {
      party: party.vkey,
      payload: kind,
      ok: true,
    });
    return { ok: true, authenticated };
  }

  /**
   * Haskell `checkSignature` deliver hook: deliver `Authenticated msg party`
   * only when `check` accepts; invalid messages never reach `consumer`.
   */
  deliver(
    signed: Signed,
    consumer: (msg: Authenticated) => void | Promise<void>,
  ): void | Promise<void> {
    const result = this.check(signed);
    if (!result.ok) return;
    return consumer(result.authenticated);
  }

  /**
   * Wrap a raw `NetworkCallback (Signed inbound)` into the authenticated
   * callback. `deliver` filters; `onConnectivity` (NetworkConnected,
   * NetworkDisconnected, VersionMismatch, peer events) is forwarded unchanged.
   */
  wrapCallback(callback: NetworkCallback<Authenticated>): NetworkCallback<Signed> {
    return {
      deliver: (signed) => this.deliver(signed, callback.deliver),
      onConnectivity: (event) => {
        emitEvent(this.#log, "net_auth_connectivity", {
          kind: event.kind,
          our_version:
            event.kind === "VersionMismatch" ? event.ourVersion.toString() : "none",
          their_version:
            event.kind === "VersionMismatch"
              ? event.theirVersion === null
                ? "none"
                : event.theirVersion.toString()
              : "none",
          ok: true,
        });
        return callback.onConnectivity(event);
      },
    };
  }

  /**
   * Wrap the raw outbound `Network (Signed)` into the authenticated
   * `Network (Message)`; every broadcast is signed with this node's key.
   */
  wrapNetwork(raw: Network<Signed>): Network<Message> {
    return {
      broadcast: (msg) => raw.broadcast(this.sign(msg)),
    };
  }

  #drop(reason: AuthDropReason, signed: Signed, partyVkey: string | null, kind: string): AuthCheckDropped {
    this.#dropped += 1;
    // Safe log shape even when the incoming object is malformed/unsigned.
    let log: AuthLog;
    try {
      const hasShape =
        signed !== null &&
        signed !== undefined &&
        typeof signed === "object" &&
        (signed as { party?: unknown }).party !== undefined &&
        (signed as { signature?: unknown }).signature instanceof Uint8Array &&
        (signed as { payload?: unknown }).payload !== undefined;
      log = hasShape
        ? mkAuthLog(signed)
        : {
            tag: "MessageDropped",
            message: kind,
            signature: "HydraSignature ",
            party: { vkey: partyVkey ?? "" },
          };
    } catch {
      log = {
        tag: "MessageDropped",
        message: kind,
        signature: "HydraSignature ",
        party: { vkey: partyVkey ?? "" },
      };
    }
    emitEvent(this.#log, "net_auth_drop", {
      party: partyVkey ?? "none",
      payload: kind,
      reason,
      ok: false,
    });
    const drop: AuthDrop = { reason, signed, log };
    this.#onDrop?.(drop);
    return { ok: false, reason, log };
  }
}

/**
 * Haskell `withAuthentication`:
 *
 *   withAuthentication signingKey parties raw $ Network{broadcast} ->
 *     withRawNetwork (callback{deliver = checkSignature, onConnectivity})
 *       (\rawNet -> action (Network{broadcast = msg -> rawNet.broadcast (Signed msg (sign sk msg) me)}))
 *
 * Returned component takes the authenticated consumer callback and the action
 * over `Network Message`; dropped Signed envelopes (bad signature, wrong party
 * key, foreign party, unauthenticated shape) never reach that callback.
 */
export function withAuthentication<Result = void>(
  options: AuthenticateOptions,
  rawNetwork: NetworkComponent<Signed, Signed, Result>,
): NetworkComponent<Authenticated, Message, Result> {
  const authenticator = new Authenticator(options);
  return (callback, action) =>
    rawNetwork(authenticator.wrapCallback(callback), (raw) =>
      action(authenticator.wrapNetwork(raw)),
    );
}
