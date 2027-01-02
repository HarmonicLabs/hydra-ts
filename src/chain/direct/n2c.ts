/**
 * Slice 38 — Direct backend node-to-client (N2C) client.
 *
 * Ported against cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0):
 *  - `Hydra.Chain.Direct` client imports: LocalChainSync (mini-protocol 5),
 *    LocalTxSubmission (6), LocalStateQuery (7), LocalTxMonitor (9), NetworkMagic,
 *    QueryTip, LocalChainSyncClient/MsgRollForward/MsgRollBackward/MsgFindIntersect.
 *  - `Hydra.Chain.Direct.TimeHandle`: TimeHandle { currentPointInTime,
 *    slotFromUTCTime, slotToUTCTime }, mkTimeHandle currentSlot systemStart
 *    eraHistory, queryTimeHandle (tip slot, system start, era history), cached
 *    variant that re-queries era history when the horizon was outrun.
 *
 * Also cross-checked against live cardano-node 11.0.1 captures (devnet magic 42)
 * and Gerolamo's N2C hosts (HandshakeResponder / LocalStateQueryHost /
 * LocalChainSyncHost / pparamsCbor / eraHistory) so the codec is not tied to a
 * single node implementation's dialect:
 *  - handshake offer is a CBOR map with extended N2C version keys (0x8000 | v,
 *    versions 16..19) and N2C VersionData [networkMagic, query]. The node picks
 *    the highest common version (cardano-node 11.0.1 accepted v19 = 0x8013).
 *    A wrong network magic is refused either with RefuseReasonRefuse (tag 2,
 *    text "version data mismatch: ... networkMagic ...") or errors out in a
 *    decoded accept whose VersionData magic != expected magic; both are rejected.
 *  - LocalChainSync is mini-protocol 5; RollForward carries serialised block
 *    bytes wrapped as tag 24 (`#6.24(bytes)`) and a ChainTip [point, blockNo].
 *  - LocalTxSubmission submits [0, [era, #6.24(txBytes)]] and answers accept
 *    [1] or reject [2, ConwayApplyTxError] (ergo response).
 *  - LocalStateQuery: acquire volatile tip [8] / immutable [10] / point
 *    [0, point], re-acquire [9] / [11] / [6, point], release [5], done [7];
 *    queries: GetSystemStart [1], GetChainBlockNo [2], GetChainPoint [3],
 *    QueryHardFork GetCurrentEra [0,[2,[1]]], GetInterpreter (era history)
 *    [0,[2,[0]]], QueryIfCurrent era (GetLedgerTip [0], GetEpochNo [1],
 *    GetCurrentPParams [3], GetGenesisConfig [11]). QueryIfCurrent answers wrap
 *    the era answer in a single-element list (`Right r = [r]`); a wrong era
 *    decodes as `[[qEra, name], [curEra, name]]`.
 *  - LocalTxMonitor replies are slot-acquired [2, slot], ReplyNextTx [6(, tx)],
 *    ReplyHasTx [8, bool], ReplyGetSizes [10, [capacity, size, nTxs]].
 *
 * Runtime logging: every state transition emits one machine-readable
 * `event=<name> key=value ...` line through the optional `onEvent` sink (the
 * smoke CLI passes console.log). No secrets and no multi-line dumps. The gate
 * recipe for slice 38 has no log/expect step, so these events are visible in
 * tests/PR only.
 */
import { createConnection } from "node:net";
import {
  Cbor,
  CborArray,
  CborBytes,
  CborMap,
  CborSimple,
  CborTag,
  CborText,
  CborUInt,
  type CborObj,
} from "@harmoniclabs/cbor";
import {
  MiniProtocol,
  Multiplexer,
  type MultiplexerConfig,
} from "@harmoniclabs/ouroboros-miniprotocols-ts";
import {
  partialConwayProtocolParametersFromCborObj,
  withDefaultDecodeVersion,
  type ConwayProtocolParameters,
} from "@harmoniclabs/cardano-ledger-ts";

import { timeHandle as mkLinearTimeHandle, type TimeHandle } from "../../headLogic/closeContest.ts";
import type { ChainGenesis } from "../chainState.ts";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export type N2cHandshakeFailureReason =
  | "network_magic"
  | "version_mismatch"
  | "decode_error"
  | "refused"
  | "unexpected_message"
  | "version_not_offered";

export class N2cError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "N2cError";
    this.code = code;
  }
}

export class N2cHandshakeError extends N2cError {
  readonly reason: N2cHandshakeFailureReason;
  readonly validVersions: readonly number[] | null;
  readonly errorMessage: string | null;

  constructor(
    reason: N2cHandshakeFailureReason,
    message: string,
    options: { validVersions?: readonly number[]; errorMessage?: string } = {},
  ) {
    super("handshake_failed", message);
    this.name = "N2cHandshakeError";
    this.reason = reason;
    this.validVersions = options.validVersions ?? null;
    this.errorMessage = options.errorMessage ?? null;
  }
}

export class N2cTimeoutError extends N2cError {
  readonly protocol: number;
  readonly timeoutMs: number;

  constructor(protocol: number, timeoutMs: number) {
    super("timeout", `node-to-client protocol ${protocol} timed out after ${timeoutMs}ms`);
    this.name = "N2cTimeoutError";
    this.protocol = protocol;
    this.timeoutMs = timeoutMs;
  }
}

export class N2cConnectionError extends N2cError {
  constructor(code: string, message: string) {
    super(code, message);
    this.name = "N2cConnectionError";
  }
}

export class N2cProtocolError extends N2cError {
  constructor(code: string, message: string) {
    super(code, message);
    this.name = "N2cProtocolError";
  }
}

export type N2cAcquireFailureKind = "point_too_old" | "point_not_on_chain";

export class N2cAcquireError extends N2cError {
  readonly reason: N2cAcquireFailureKind;
  readonly reasonCode: number;

  constructor(reason: N2cAcquireFailureKind, reasonCode: number) {
    super("acquire_failed", `LocalStateQuery acquire failed: ${reason}`);
    this.name = "N2cAcquireError";
    this.reason = reason;
    this.reasonCode = reasonCode;
  }
}

export class N2cEraMismatchError extends N2cError {
  readonly requestedEra: number;
  readonly requestedEraName: string;
  readonly currentEra: number;
  readonly currentEraName: string;

  constructor(requestedEra: number, requestedEraName: string, currentEra: number, currentEraName: string) {
    super(
      "era_mismatch",
      `LocalStateQuery QueryIfCurrent era ${requestedEra} (${requestedEraName}) was not available: node is in era ${currentEra} (${currentEraName})`,
    );
    this.name = "N2cEraMismatchError";
    this.requestedEra = requestedEra;
    this.requestedEraName = requestedEraName;
    this.currentEra = currentEra;
    this.currentEraName = currentEraName;
  }
}

// ---------------------------------------------------------------------------
// Small byte / CBOR helpers
// ---------------------------------------------------------------------------

const HEX_RE = /^(?:[0-9a-fA-F]{2})*$/;

export function hexToBytes(hex: string): Uint8Array {
  const h = hex.trim();
  if (!HEX_RE.test(h)) throw new N2cProtocolError("invalid_hex", `invalid hex string: ${hex}`);
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(h.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) out += bytes[i]!.toString(16).padStart(2, "0");
  return out;
}

function toBytes(value: Uint8Array | string): Uint8Array {
  return typeof value === "string" ? hexToBytes(value) : value;
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length === 0) return b.slice();
  if (b.length === 0) return a.slice();
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

function parseCbor(bytes: Uint8Array): CborObj {
  try {
    return Cbor.parse(bytes);
  } catch (err) {
    throw new N2cProtocolError(
      "invalid_cbor",
      `invalid CBOR from node-to-client peer: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

function requireArray(cbor: CborObj, what: string): CborArray {
  if (!(cbor instanceof CborArray)) throw new N2cProtocolError("invalid_cbor", `${what}: expected CBOR array`);
  return cbor;
}

function requireMap(cbor: CborObj, what: string): CborMap {
  if (!(cbor instanceof CborMap)) throw new N2cProtocolError("invalid_cbor", `${what}: expected CBOR map`);
  return cbor;
}

function requireUInt(cbor: CborObj, what: string): bigint {
  if (!(cbor instanceof CborUInt)) throw new N2cProtocolError("invalid_cbor", `${what}: expected CBOR uint`);
  return cbor.num;
}

function requireBytes(cbor: CborObj, what: string): Uint8Array {
  if (!(cbor instanceof CborBytes)) throw new N2cProtocolError("invalid_cbor", `${what}: expected CBOR bytes`);
  return cbor.bytes;
}

function requireText(cbor: CborObj, what: string): string {
  if (!(cbor instanceof CborText)) throw new N2cProtocolError("invalid_cbor", `${what}: expected CBOR text`);
  return cbor.text;
}

function requireSimpleBool(cbor: CborObj, what: string): boolean {
  if (cbor instanceof CborSimple && typeof cbor.simple === "boolean") return cbor.simple;
  throw new N2cProtocolError("invalid_cbor", `${what}: expected CBOR bool`);
}

function uint(n: number | bigint): CborUInt {
  return new CborUInt(typeof n === "bigint" ? n : BigInt(n));
}

function asBigInt(n: number | bigint, what: string): bigint {
  if (typeof n === "number") {
    if (!Number.isSafeInteger(n)) throw new N2cProtocolError("invalid_number", `${what}: non-integer ${n}`);
    return BigInt(n);
  }
  return n;
}

function uintToSafeNumber(n: bigint, what: string): number {
  if (n > BigInt(Number.MAX_SAFE_INTEGER) || n < 0n) {
    throw new N2cProtocolError("invalid_number", `${what}: uint ${n.toString()} exceeds safe integer`);
  }
  return Number(n);
}

interface Ip256 {
  readonly num: bigint;
  readonly den: bigint;
}

function decodeRationalPair(cbor: CborObj, what: string): Ip256 {
  if (cbor instanceof CborTag && Number(cbor.tag) === 30) {
    const arr = requireArray(cbor.data, `${what} rational`);
    const num = requireUInt(arr.array[0] ?? new CborUInt(0), `${what} numerator`);
    const den = requireUInt(arr.array[1] ?? new CborUInt(1), `${what} denominator`);
    return { num, den };
  }
  const arr = requireArray(cbor, what);
  return {
    num: requireUInt(arr.array[0] ?? new CborUInt(0), `${what} numerator`),
    den: requireUInt(arr.array[1] ?? new CborUInt(1), `${what} denominator`),
  };
}

function decodeBigUIntField(cbor: CborObj | undefined, what: string): bigint {
  if (cbor === undefined) throw new N2cProtocolError("invalid_cbor", `${what}: missing field`);
  return requireUInt(cbor, what);
}

// ---------------------------------------------------------------------------
// Pure CBOR item boundary scanner (frames are split/concatenated mux-buffered)
// ---------------------------------------------------------------------------

/**
 * Returns the index just past the first complete CBOR item starting at
 * `offset`, or -1 when the bytes are not yet a complete item (or malformed).
 */
export function cborItemEnd(bytes: Uint8Array, offset = 0, limit = bytes.length): number {
  const parseItem = (o: number): number => {
    if (o < 0 || o >= limit) return -1;
    const b = bytes[o]!;
    const major = b >> 5;
    const ai = b & 0x1f;
    // CBOR break token 0xff (only valid inside indefinite-length containers)
    if (major === 7 && ai === 31) return o + 1;

    let headerLen = 0;
    let small = 0;
    let bigLen: bigint | null = null;

    if (ai < 24) {
      headerLen = 1;
      small = ai;
    } else if (ai === 24) {
      if (o + 1 >= limit) return -1;
      headerLen = 2;
      small = bytes[o + 1]!;
    } else if (ai === 25) {
      if (o + 2 >= limit) return -1;
      headerLen = 3;
      small = (bytes[o + 1]! << 8) | bytes[o + 2]!;
    } else if (ai === 26) {
      if (o + 4 >= limit) return -1;
      headerLen = 5;
      // uint32; computed as bigint to keep noUnchecked arithmetic simple
      bigLen = BigInt(bytes[o + 1]!) * 0x1000000n + BigInt(bytes[o + 2]!) * 0x10000n + BigInt(bytes[o + 3]!) * 0x100n + BigInt(bytes[o + 4]!);
      small = Number(bigLen);
    } else if (ai === 27) {
      if (o + 8 >= limit) return -1;
      headerLen = 9;
      let v = 0n;
      for (let i = 1; i <= 8; i += 1) v = (v << 8n) | BigInt(bytes[o + i]!);
      bigLen = v;
      // Int64 values (major 0/1/7) are fine with full 64-bit magnitude; only
      // container lengths need the safe-integer bound below.
      small = v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : 0;
    } else if (ai === 31) {
      if (major === 2 || major === 3) {
        // indefinite byte/text string: chunks until break
        let pos = o + 1;
        for (;;) {
          if (pos >= limit) return -1;
          if (bytes[pos] === 0xff) return pos + 1;
          const end = parseItem(pos);
          if (end < 0) return -1;
          pos = end;
        }
      }
      if (major === 4) {
        let pos = o + 1;
        for (;;) {
          if (pos >= limit) return -1;
          if (bytes[pos] === 0xff) return pos + 1;
          const end = parseItem(pos);
          if (end < 0) return -1;
          pos = end;
        }
      }
      if (major === 5) {
        let pos = o + 1;
        let expectKey = true;
        for (;;) {
          if (pos >= limit) return -1;
          if (bytes[pos] === 0xff) {
            if (!expectKey) return -1;
            return pos + 1;
          }
          const end = parseItem(pos);
          if (end < 0) return -1;
          pos = end;
          expectKey = !expectKey;
        }
      }
      return -1; // indefinite tag/uint is invalid
    } else {
      return -1; // ai 28..30 reserved
    }

    const pos = o + headerLen;
    switch (major) {
      case 0:
      case 1:
        return pos;
      case 2:
      case 3: {
        if (bigLen !== null && bigLen > BigInt(Number.MAX_SAFE_INTEGER)) return -1;
        const len = bigLen === null ? small : Number(bigLen);
        if (len < 0 || pos + len > limit) return -1;
        return pos + len;
      }
      case 4: {
        if (bigLen !== null && bigLen > BigInt(Number.MAX_SAFE_INTEGER)) return -1;
        const len = bigLen === null ? small : Number(bigLen);
        if (len < 0) return -1;
        let cur = pos;
        for (let i = 0; i < len; i += 1) {
          cur = parseItem(cur);
          if (cur < 0) return -1;
        }
        return cur;
      }
      case 5: {
        if (bigLen !== null && bigLen > BigInt(Number.MAX_SAFE_INTEGER)) return -1;
        const len = bigLen === null ? small : Number(bigLen);
        if (len < 0) return -1;
        let cur = pos;
        for (let i = 0; i < len * 2; i += 1) {
          cur = parseItem(cur);
          if (cur < 0) return -1;
        }
        return cur;
      }
      case 6:
        return parseItem(pos);
      case 7:
        return pos;
      default:
        return -1;
    }
  };
  return parseItem(offset);
}

// ---------------------------------------------------------------------------
// Handshake (mini-protocol 0)
// ---------------------------------------------------------------------------

/** N2C protocol versions offered by default (extended keys 0x8000 | v). */
export const N2C_PROTOCOL_VERSIONS: readonly number[] = Object.freeze([16, 17, 18, 19]);

/** Extended N2C version key (`0x8000 | v`) used in the handshake table. */
export function n2cExtendedVersion(version: number): number {
  return (0x8000 | version) & 0xffff;
}

/** Strip the N2C direction bit from an extended handshake version number. */
export function n2cPlainVersion(extendedVersion: number | bigint): number {
  return Number(extendedVersion) & 0x7fff;
}

export interface N2cVersionEntry {
  readonly version: number;
  readonly extendedVersion: number;
  readonly networkMagic: number;
  readonly query: boolean;
  readonly rawVersionData: CborObj;
}

function parseN2cVersionData(cbor: CborObj): { networkMagic: number; query: boolean } | null {
  if (cbor instanceof CborUInt) {
    const n = Number(cbor.num);
    if (!Number.isSafeInteger(n)) return null;
    return { networkMagic: n, query: false };
  }
  if (cbor instanceof CborArray) {
    const first = cbor.array[0];
    if (!(first instanceof CborUInt)) return null;
    const magic = Number(first.num);
    if (!Number.isSafeInteger(magic)) return null;
    const second = cbor.array[1];
    let query = false;
    if (second instanceof CborSimple && typeof second.simple === "boolean") query = second.simple;
    else if (second instanceof CborUInt && (second.num === 0n || second.num === 1n)) query = second.num === 1n;
    return { networkMagic: magic, query };
  }
  if (cbor instanceof CborMap) {
    // Defensive: an object-shaped VersionData {networkMagic, query} map
    for (const entry of cbor.map) {
      if (entry.k instanceof CborText && entry.k.text === "networkMagic" && entry.v instanceof CborUInt) {
        return { networkMagic: Number(entry.v.num), query: false };
      }
    }
  }
  return null;
}

/**
 * Encode an N2C handshake proposal (`MsgProposeVersions`) exactly as the wire
 * expects: `[0, { 0x8000|v: [networkMagic, query], ... }]`. Versions >= 15 carry
 * the N2C `[networkMagic, query]` VersionData; older versions (not offered by
 * default) would carry just the network magic uint.
 */
export function encodeN2cProposeVersions(
  networkMagic: number,
  versions: readonly number[] = N2C_PROTOCOL_VERSIONS,
  query = false,
): Uint8Array {
  if (!Number.isSafeInteger(networkMagic) || networkMagic < 0) {
    throw new N2cError("invalid_network_magic", `network magic must be a non-negative safe integer: ${networkMagic}`);
  }
  if (versions.length === 0) throw new N2cError("invalid_versions", "at least one N2C protocol version must be offered");
  const entries = versions.map((v) => {
    if (!Number.isSafeInteger(v) || v < 0 || v > 0x7fff) throw new N2cError("invalid_versions", `invalid N2C version ${v}`);
    const data: CborObj =
      v <= 14 ? uint(networkMagic) : new CborArray([uint(networkMagic), new CborSimple(query)]);
    return { k: uint(n2cExtendedVersion(v)), v: data };
  });
  return Cbor.encode(new CborArray([uint(0), new CborMap(entries)]));
}

function decodeVersionTableEntries(mapCbor: CborObj): N2cVersionEntry[] {
  const map = requireMap(mapCbor, "handshake version table");
  const entries: N2cVersionEntry[] = [];
  for (const entry of map.map) {
    if (!(entry.k instanceof CborUInt)) {
      throw new N2cProtocolError("invalid_handshake", "version table key is not a uint");
    }
    const ext = uintToSafeNumber(entry.k.num, "handshake version");
    const vd = parseN2cVersionData(entry.v);
    if (vd === null) throw new N2cProtocolError("invalid_handshake", "invalid VersionData in version table");
    entries.push({
      version: n2cPlainVersion(ext),
      extendedVersion: ext,
      networkMagic: vd.networkMagic,
      query: vd.query,
      rawVersionData: entry.v,
    });
  }
  return entries;
}

export type N2cRefuseKind = "version_mismatch" | "decode_error" | "refused" | "unknown";

export interface N2cRefuseMessage {
  readonly kind: "refuse";
  readonly refuseKind: N2cRefuseKind;
  readonly errorMessage: string | null;
  readonly validVersions: readonly number[] | null;
  readonly rawReason: CborObj;
}

export type N2cHandshakeMessage =
  | { readonly kind: "propose"; readonly versions: readonly N2cVersionEntry[] }
  | {
      readonly kind: "accept";
      readonly version: number;
      readonly extendedVersion: number;
      readonly networkMagic: number;
      readonly query: boolean;
      readonly rawVersionData: CborObj;
    }
  | N2cRefuseMessage
  | { readonly kind: "queryReply"; readonly versions: readonly N2cVersionEntry[] };

function decodeRefuseReason(reasonCbor: CborObj): N2cRefuseMessage {
  const reasonArr = reasonCbor instanceof CborArray ? reasonCbor.array : null;
  if (reasonArr === null || !(reasonArr[0] instanceof CborUInt)) {
    return { kind: "refuse", refuseKind: "unknown", errorMessage: null, validVersions: null, rawReason: reasonCbor };
  }
  const tag = Number(reasonArr[0].num);
  if (tag === 0) {
    // RefuseReasonVersionMismatch [0, [version...]]
    const list = reasonArr[1];
    let validVersions: number[] | null = null;
    if (list instanceof CborArray) {
      const arr: number[] = [];
      for (const item of list.array) {
        if (item instanceof CborUInt) arr.push(n2cPlainVersion(Number(item.num)));
      }
      validVersions = arr;
    }
    return {
      kind: "refuse",
      refuseKind: "version_mismatch",
      errorMessage: null,
      validVersions,
      rawReason: reasonCbor,
    };
  }
  if (tag === 1) {
    // RefuseReasonHandshakeDecodeError [1, extendedVersion, text]
    const text = reasonArr[2] instanceof CborText ? reasonArr[2].text : null;
    return {
      kind: "refuse",
      refuseKind: "decode_error",
      errorMessage: text,
      validVersions: null,
      rawReason: reasonCbor,
    };
  }
  if (tag === 2) {
    // RefuseReasonRefuse [2, extendedVersion, text]
    const text = reasonArr[2] instanceof CborText ? reasonArr[2].text : null;
    return {
      kind: "refuse",
      refuseKind: "refused",
      errorMessage: text,
      validVersions: null,
      rawReason: reasonCbor,
    };
  }
  return { kind: "refuse", refuseKind: "unknown", errorMessage: null, validVersions: null, rawReason: reasonCbor };
}

export function decodeHandshakeMessage(bytes: Uint8Array): N2cHandshakeMessage {
  const root = parseCbor(bytes);
  const arr = requireArray(root, "handshake message");
  const idx = Number(requireUInt(arr.array[0] ?? new CborUInt(-1n), "handshake tag"));
  if (idx === 0) {
    return { kind: "propose", versions: decodeVersionTableEntries(arr.array[1] ?? new CborArray([])) };
  }
  if (idx === 1) {
    const extRaw = arr.array[1];
    const dataRaw = arr.array[2];
    if (!(extRaw instanceof CborUInt) || dataRaw === undefined) {
      throw new N2cProtocolError("invalid_handshake", "handshake accept is missing version/version data");
    }
    const ext = Number(extRaw.num);
    if (!Number.isSafeInteger(ext)) throw new N2cProtocolError("invalid_handshake", "handshake accept version overflow");
    const vd = parseN2cVersionData(dataRaw);
    if (vd === null) throw new N2cProtocolError("invalid_handshake", "handshake accept has invalid VersionData");
    return {
      kind: "accept",
      version: n2cPlainVersion(ext),
      extendedVersion: ext,
      networkMagic: vd.networkMagic,
      query: vd.query,
      rawVersionData: dataRaw,
    };
  }
  if (idx === 2) {
    return decodeRefuseReason(arr.array[1] ?? new CborArray([]));
  }
  if (idx === 3) {
    return { kind: "queryReply", versions: decodeVersionTableEntries(arr.array[1] ?? new CborArray([])) };
  }
  throw new N2cProtocolError("invalid_handshake", `unknown handshake message tag ${idx}`);
}

export interface N2cHandshakeSuccess {
  readonly kind: "accepted";
  readonly version: number;
  readonly extendedVersion: number;
  readonly networkMagic: number;
  readonly query: boolean;
  readonly rawVersionData: CborObj;
}

export interface N2cNegotiateOptions {
  readonly expectedMagic: number;
  readonly offeredVersions?: readonly number[];
}

/**
 * Validate a server handshake reply: accepts only an Accept-Version whose
 * VersionData network magic matches `expectedMagic` and whose selected version
 * was offered; converts any Refuse into a typed N2cHandshakeError.
 */
export function negotiateHandshakeResponse(
  bytes: Uint8Array,
  options: N2cNegotiateOptions,
): N2cHandshakeSuccess {
  const msg = decodeHandshakeMessage(bytes);
  if (msg.kind === "refuse") {
    let reason: N2cHandshakeFailureReason;
    if (msg.refuseKind === "version_mismatch") reason = "version_mismatch";
    else if (msg.refuseKind === "decode_error") reason = "decode_error";
    else if (msg.errorMessage !== null && /network\s*magic|networkMagic/i.test(msg.errorMessage)) {
      reason = "network_magic";
    } else if (msg.refuseKind === "refused") reason = "refused";
    else reason = "unexpected_message";
    throw new N2cHandshakeError(reason, msg.errorMessage ?? `handshake refused (${msg.refuseKind})`, {
      ...(msg.validVersions !== null ? { validVersions: msg.validVersions } : {}),
      ...(msg.errorMessage !== null ? { errorMessage: msg.errorMessage } : {}),
    });
  }
  if (msg.kind !== "accept") {
    throw new N2cHandshakeError("unexpected_message", `expected Accept-Version or Refuse, got ${msg.kind}`);
  }
  if (msg.networkMagic !== options.expectedMagic) {
    throw new N2cHandshakeError(
      "network_magic",
      `node-to-client handshake network magic mismatch: expected ${options.expectedMagic}, node accepted ${msg.networkMagic}`,
      { errorMessage: `expected ${options.expectedMagic}, got ${msg.networkMagic}` },
    );
  }
  const offered = options.offeredVersions ?? N2C_PROTOCOL_VERSIONS;
  if (!offered.includes(msg.version)) {
    throw new N2cHandshakeError(
      "version_not_offered",
      `node accepted N2C version ${msg.version}, which was not offered (${offered.join(",")})`,
    );
  }
  return {
    kind: "accepted",
    version: msg.version,
    extendedVersion: msg.extendedVersion,
    networkMagic: msg.networkMagic,
    query: msg.query,
    rawVersionData: msg.rawVersionData,
  };
}

// ---------------------------------------------------------------------------
// ChainSync codecs (mini-protocol 5 LocalChainSync / 2 ChainSync)
// ---------------------------------------------------------------------------

export interface N2cRealPoint {
  readonly slot: bigint;
  readonly hash: Uint8Array;
}

/** "origin" is `[]`; a real point is `[slot, blockHeaderHash]`. */
export type N2cChainPoint = "origin" | N2cRealPoint;

/** Input point spec accepting convenient number/hex forms for callers/tests. */
export type N2cPointSpec = "origin" | { readonly slot: number | bigint; readonly hash: Uint8Array | string };

export interface N2cChainTip {
  readonly point: N2cChainPoint;
  readonly blockNo: bigint;
}

export function encodeN2cPoint(point: N2cPointSpec): CborArray {
  if (point === "origin") return new CborArray([]);
  return new CborArray([uint(asBigInt(point.slot, "point slot")), new CborBytes(toBytes(point.hash))]);
}

export function decodeN2cPoint(cbor: CborObj): N2cChainPoint {
  const arr = requireArray(cbor, "chain point");
  if (arr.array.length === 0) return "origin";
  const slotRaw = arr.array[0];
  const hashRaw = arr.array[1];
  if (!(slotRaw instanceof CborUInt) || !(hashRaw instanceof CborBytes)) {
    throw new N2cProtocolError("invalid_cbor", "chain point must be [] or [slot, hash]");
  }
  return { slot: slotRaw.num, hash: hashRaw.bytes };
}

function encodeN2cTip(tip: N2cChainTip): CborArray {
  return new CborArray([encodeN2cPoint(tip.point), uint(tip.blockNo)]);
}

function decodeN2cTip(cbor: CborObj): N2cChainTip {
  const arr = requireArray(cbor, "chain tip");
  if (arr.array.length !== 2) throw new N2cProtocolError("invalid_cbor", "chain tip must be [point, blockNo]");
  return {
    point: decodeN2cPoint(arr.array[0] ?? new CborArray([])),
    blockNo: requireUInt(arr.array[1] ?? new CborUInt(-1n), "chain tip blockNo"),
  };
}

export function pointToSpec(point: N2cChainPoint): N2cPointSpec {
  return point === "origin" ? "origin" : { slot: point.slot, hash: point.hash };
}

export function chainPointsEqual(a: N2cChainPoint, b: N2cChainPoint): boolean {
  if (a === "origin" || b === "origin") return a === b;
  return a.slot === b.slot && bytesEqual(a.hash, b.hash);
}

export function encodeChainSyncFindIntersect(points: readonly N2cPointSpec[]): Uint8Array {
  return Cbor.encode(new CborArray([uint(4), new CborArray(points.map((p) => encodeN2cPoint(p)))]));
}

export function encodeChainSyncRequestNext(): Uint8Array {
  return Cbor.encode(new CborArray([uint(0)]));
}

export function encodeChainSyncDone(): Uint8Array {
  return Cbor.encode(new CborArray([uint(7)]));
}

/** Server-side MsgIntersectFound `[5, point, tip]`. */
export function encodeChainSyncIntersectFound(point: N2cPointSpec, tip: N2cChainTip): Uint8Array {
  return Cbor.encode(new CborArray([uint(5), encodeN2cPoint(point), encodeN2cTip(tip)]));
}

/** Server-side MsgIntersectNotFound `[6, tip]`. */
export function encodeChainSyncIntersectNotFound(tip: N2cChainTip): Uint8Array {
  return Cbor.encode(new CborArray([uint(6), encodeN2cTip(tip)]));
}

/** Server-side MsgAwaitReply `[1]`. */
export function encodeChainSyncAwaitReply(): Uint8Array {
  return Cbor.encode(new CborArray([uint(1)]));
}

/**
 * Server-side MsgRollForward `[2, #6.24(blockBytes), tip]`. N2C delivers the
 * full serialised block (not just a header) wrapped in tag 24.
 */
export function encodeChainSyncRollForward(blockBytes: Uint8Array, tip: N2cChainTip): Uint8Array {
  return Cbor.encode(
    new CborArray([uint(2), new CborTag(24, new CborBytes(blockBytes)), encodeN2cTip(tip)]),
  );
}

/** Server-side MsgRollBackward `[3, point, tip]`. */
export function encodeChainSyncRollBackward(point: N2cPointSpec, tip: N2cChainTip): Uint8Array {
  return Cbor.encode(new CborArray([uint(3), encodeN2cPoint(point), encodeN2cTip(tip)]));
}

export interface N2cRollForward {
  readonly kind: "rollForward";
  readonly blockBytes: Uint8Array | null;
  /** Raw data field as received (tag-24 wrapped block, bytes, or a header object). */
  readonly blockCbor: CborObj;
  readonly tip: N2cChainTip;
}

export interface N2cRollBackward {
  readonly kind: "rollBackward";
  readonly point: N2cChainPoint;
  readonly tip: N2cChainTip;
}

export interface N2cIntersectFound {
  readonly kind: "intersectFound";
  readonly point: N2cChainPoint;
  readonly tip: N2cChainTip;
}

export interface N2cIntersectNotFound {
  readonly kind: "intersectNotFound";
  readonly tip: N2cChainTip;
}

export type N2cChainSyncMessage =
  | { readonly kind: "requestNext" }
  | { readonly kind: "awaitReply" }
  | N2cRollForward
  | N2cRollBackward
  | { readonly kind: "findIntersect"; readonly points: readonly N2cChainPoint[] }
  | N2cIntersectFound
  | N2cIntersectNotFound
  | { readonly kind: "done" };

function decodeRollForwardData(data: CborObj): Uint8Array | null {
  if (data instanceof CborTag) {
    if (Number(data.tag) === 24 && data.data instanceof CborBytes) return data.data.bytes;
    return null;
  }
  if (data instanceof CborBytes) return data.bytes;
  return null;
}

export function decodeChainSyncMessage(bytes: Uint8Array): N2cChainSyncMessage {
  const root = parseCbor(bytes);
  const arr = requireArray(root, "chain sync message");
  const idx = Number(requireUInt(arr.array[0] ?? new CborUInt(-1n), "chain sync tag"));
  switch (idx) {
    case 0:
      return { kind: "requestNext" };
    case 1:
      return { kind: "awaitReply" };
    case 2: {
      const data = arr.array[1] ?? new CborBytes(new Uint8Array(0));
      return {
        kind: "rollForward",
        blockBytes: decodeRollForwardData(data),
        blockCbor: data,
        tip: decodeN2cTip(arr.array[2] ?? new CborArray([])),
      };
    }
    case 3:
      return {
        kind: "rollBackward",
        point: decodeN2cPoint(arr.array[1] ?? new CborArray([])),
        tip: decodeN2cTip(arr.array[2] ?? new CborArray([])),
      };
    case 4: {
      const pointsArr = requireArray(arr.array[1] ?? new CborArray([]), "findIntersect points");
      return { kind: "findIntersect", points: pointsArr.array.map((p) => decodeN2cPoint(p)) };
    }
    case 5:
      return {
        kind: "intersectFound",
        point: decodeN2cPoint(arr.array[1] ?? new CborArray([])),
        tip: decodeN2cTip(arr.array[2] ?? new CborArray([])),
      };
    case 6:
      return { kind: "intersectNotFound", tip: decodeN2cTip(arr.array[1] ?? new CborArray([])) };
    case 7:
      return { kind: "done" };
    default:
      throw new N2cProtocolError("invalid_chain_sync", `unknown chain sync message tag ${idx}`);
  }
}

// ---------------------------------------------------------------------------
// LocalTxSubmission codecs (mini-protocol 6)
// ---------------------------------------------------------------------------

export const N2C_CONWAY_ERA = 6;
export const N2C_DIJKSTRA_ERA = 7;

export interface N2cTxSubmitMessage {
  readonly kind: "submit";
  readonly era: number;
  readonly txBytes: Uint8Array;
}

export interface N2cTxAccepted {
  readonly kind: "accepted";
}

export interface N2cTxRejected {
  readonly kind: "rejected";
  /** `ConwayApplyTxError` (or Dijkstra error) payload as sent by the node: `[era, [ledgerFailure...]]` list. */
  readonly eraError: CborObj;
}

export interface N2cTxSubmitDone {
  readonly kind: "done";
}

export type N2cLocalTxSubmitMessage = N2cTxSubmitMessage | N2cTxAccepted | N2cTxRejected | N2cTxSubmitDone;

/** Encode `MsgSubmitTx` = `[0, [era, #6.24(txBytes)]]`. */
export function encodeLocalTxSubmit(txBytes: Uint8Array, era: number = N2C_CONWAY_ERA): Uint8Array {
  return Cbor.encode(
    new CborArray([uint(0), new CborArray([uint(era), new CborTag(24, new CborBytes(txBytes))])]),
  );
}

/** Server-side `MsgAcceptTx` = `[1]`. */
export function encodeLocalTxSubmitAccept(): Uint8Array {
  return Cbor.encode(new CborArray([uint(1)]));
}

/** Server-side `MsgRejectTx` = `[2, eraError]`. */
export function encodeLocalTxSubmitReject(eraError: CborObj): Uint8Array {
  return Cbor.encode(new CborArray([uint(2), eraError]));
}

/** Server-side `MsgDone` = `[3]`. */
export function encodeLocalTxSubmitDone(): Uint8Array {
  return Cbor.encode(new CborArray([uint(3)]));
}

function decodeTxBytesFromSubmit(txData: CborObj): { era: number; txBytes: Uint8Array } {
  if (txData instanceof CborArray) {
    const era = Number(requireUInt(txData.array[0] ?? new CborUInt(-1), "submit era"));
    const wrapped = txData.array[1];
    if (wrapped instanceof CborTag && Number(wrapped.tag) === 24 && wrapped.data instanceof CborBytes) {
      return { era, txBytes: wrapped.data.bytes };
    }
    if (wrapped instanceof CborBytes) return { era, txBytes: wrapped.bytes };
    throw new N2cProtocolError("invalid_tx_submit", "submit tx data is not tagged/bytes");
  }
  if (txData instanceof CborTag && Number(txData.tag) === 24 && txData.data instanceof CborBytes) {
    return { era: N2C_CONWAY_ERA, txBytes: txData.data.bytes };
  }
  if (txData instanceof CborBytes) return { era: N2C_CONWAY_ERA, txBytes: txData.bytes };
  throw new N2cProtocolError("invalid_tx_submit", "invalid tx submit payload");
}

export function decodeLocalTxSubmitMessage(bytes: Uint8Array): N2cLocalTxSubmitMessage {
  const root = parseCbor(bytes);
  const arr = requireArray(root, "local tx submit message");
  const idx = Number(requireUInt(arr.array[0] ?? new CborUInt(-1n), "local tx submit tag"));
  if (idx === 0) {
    const data = arr.array[1] ?? new CborArray([]);
    const { era, txBytes } = decodeTxBytesFromSubmit(data);
    return { kind: "submit", era, txBytes };
  }
  if (idx === 1) return { kind: "accepted" };
  if (idx === 2) {
    if (arr.array[1] === undefined) throw new N2cProtocolError("invalid_tx_submit", "reject has no error payload");
    return { kind: "rejected", eraError: arr.array[1]! };
  }
  if (idx === 3) return { kind: "done" };
  throw new N2cProtocolError("invalid_tx_submit", `unknown local tx submit message tag ${idx}`);
}

/** The ergo response result of LocalTxSubmission. */
export type N2cSubmitResult =
  | { readonly ok: true; readonly status: "accepted"; readonly eraError: null }
  | { readonly ok: false; readonly status: "rejected"; readonly eraError: CborObj };

export function decodeLocalTxSubmitReply(bytes: Uint8Array): N2cSubmitResult {
  const msg = decodeLocalTxSubmitMessage(bytes);
  if (msg.kind === "accepted") return { ok: true, status: "accepted", eraError: null };
  if (msg.kind === "rejected") return { ok: false, status: "rejected", eraError: msg.eraError };
  throw new N2cProtocolError("invalid_tx_submit", `expected accept/reject response, got ${msg.kind}`);
}

// ---------------------------------------------------------------------------
// LocalStateQuery codecs (mini-protocol 7)
// ---------------------------------------------------------------------------

/** LSQ target: volatile tip (`[8]`), immutable tip (`[10]`) or a point (`[0, point]`). */
export type N2cLsqTarget = "tip" | "immutable" | N2cPointSpec;

export function encodeLsqAcquire(target: N2cLsqTarget, options: { reAcquire?: boolean } = {}): Uint8Array {
  const reAcquire = options.reAcquire === true;
  if (target === "tip") return Cbor.encode(new CborArray([uint(reAcquire ? 9 : 8)]));
  if (target === "immutable") return Cbor.encode(new CborArray([uint(reAcquire ? 11 : 10)]));
  return Cbor.encode(new CborArray([uint(reAcquire ? 6 : 0), encodeN2cPoint(target)]));
}

export function encodeLsqRelease(): Uint8Array {
  return Cbor.encode(new CborArray([uint(5)]));
}

export function encodeLsqDone(): Uint8Array {
  return Cbor.encode(new CborArray([uint(7)]));
}

// Query builders. Query = [0, BlockQuery] | [1] GetSystemStart | [2] GetChainBlockNo
// | [3] GetChainPoint | [4] DebugLedgerConfig; BlockQuery = [0, [era, q]]
// QueryIfCurrent | [1, [0], era] QueryAnytime GetEraStart |
// [2, [0]] GetInterpreter | [2, [1]] GetCurrentEra.
export function queryGetSystemStart(): CborObj {
  return new CborArray([uint(1)]);
}

export function queryGetChainBlockNo(): CborObj {
  return new CborArray([uint(2)]);
}

export function queryGetChainPoint(): CborObj {
  return new CborArray([uint(3)]);
}

export function queryGetCurrentEra(): CborObj {
  return new CborArray([uint(0), new CborArray([uint(2), new CborArray([uint(1)])])]);
}

export function queryGetEraHistory(): CborObj {
  return new CborArray([uint(0), new CborArray([uint(2), new CborArray([uint(0)])])]);
}

export function queryIfCurrent(era: number, eraQuery: CborObj): CborObj {
  const e = asBigInt(era, "era index");
  return new CborArray([uint(0), new CborArray([uint(0), new CborArray([uint(e), eraQuery])])]);
}

export function queryCurrentEraGetLedgerTip(era: number): CborObj {
  return queryIfCurrent(era, new CborArray([uint(0)]));
}

export function queryCurrentEraGetEpochNo(era: number): CborObj {
  return queryIfCurrent(era, new CborArray([uint(1)]));
}

export function queryCurrentEraGetPParams(era: number): CborObj {
  return queryIfCurrent(era, new CborArray([uint(3)]));
}

export function queryCurrentEraGetGenesisConfig(era: number): CborObj {
  return queryIfCurrent(era, new CborArray([uint(11)]));
}

export function encodeLsqQuery(query: CborObj): Uint8Array {
  return Cbor.encode(new CborArray([uint(3), query]));
}

export interface N2cLsqAcquired {
  readonly kind: "acquired";
}

export interface N2cLsqFailure {
  readonly kind: "failure";
  readonly reason: N2cAcquireFailureKind;
  readonly reasonCode: number;
}

export interface N2cLsqResult {
  readonly kind: "result";
  readonly result: CborObj;
}

export interface N2cLsqAcquireMessage {
  readonly kind: "acquire";
  readonly target: N2cLsqTarget;
  readonly reAcquire: boolean;
}

export interface N2cLsqQueryMessage {
  readonly kind: "query";
  readonly query: CborObj;
}

export type N2cLsqMessage =
  | N2cLsqAcquired
  | N2cLsqFailure
  | N2cLsqResult
  | N2cLsqAcquireMessage
  | N2cLsqQueryMessage
  | { readonly kind: "release" }
  | { readonly kind: "done" };

function decodeLsqAcquireTarget(idx: number, pointCbor: CborObj | undefined): N2cLsqAcquireMessage {
  if (idx === 8 || idx === 9) return { kind: "acquire", target: "tip", reAcquire: idx === 9 };
  if (idx === 10 || idx === 11) return { kind: "acquire", target: "immutable", reAcquire: idx === 11 };
  const point = decodeN2cPoint(pointCbor ?? new CborArray([]));
  return { kind: "acquire", target: point, reAcquire: idx === 6 };
}

export function decodeLsqMessage(bytes: Uint8Array): N2cLsqMessage {
  const root = parseCbor(bytes);
  const arr = requireArray(root, "local state query message");
  const idx = Number(requireUInt(arr.array[0] ?? new CborUInt(-1n), "lsq tag"));
  switch (idx) {
    case 0:
    case 6:
    case 8:
    case 9:
    case 10:
    case 11:
      return decodeLsqAcquireTarget(idx, arr.array[1]);
    case 1:
      return { kind: "acquired" };
    case 2: {
      const reasonCode = Number(requireUInt(arr.array[1] ?? new CborUInt(-1n), "lsq failure reason"));
      const reason: N2cAcquireFailureKind =
        reasonCode === 0 ? "point_too_old" : "point_not_on_chain";
      return { kind: "failure", reason, reasonCode };
    }
    case 3:
      return { kind: "query", query: arr.array[1] ?? new CborArray([]) };
    case 4:
      return { kind: "result", result: arr.array[1] ?? new CborArray([]) };
    case 5:
      return { kind: "release" };
    case 7:
      return { kind: "done" };
    default:
      throw new N2cProtocolError("invalid_lsq", `unknown local state query message tag ${idx}`);
  }
}

/** Decode a `MsgResult` (`[4, result]`) reply and return the raw result CborObj. */
export function decodeLsqResultMessage(bytes: Uint8Array): CborObj {
  const msg = decodeLsqMessage(bytes);
  if (msg.kind !== "result") throw new N2cProtocolError("invalid_lsq", `expected MsgResult, got ${msg.kind}`);
  return msg.result;
}

// ---------------------------------------------------------------------------
// LSQ result decoding: pparams / genesis / era history / time handle
// ---------------------------------------------------------------------------

function looksLikeEraMismatch(result: CborArray): boolean {
  if (result.array.length !== 2) return false;
  return result.array.every((x) => {
    return (
      x instanceof CborArray &&
      x.array.length === 2 &&
      x.array[0] instanceof CborUInt &&
      x.array[1] instanceof CborText
    );
  });
}

/**
 * QueryIfCurrent answers are `Right r = [r]`. Unwrap that single-element list,
 * pass bare answers through, and raise N2cEraMismatchError on the
 * `[[qEra, name], [curEra, name]]` mismatch shape.
 */
export function unwrapIfCurrentResult(result: CborObj): CborObj {
  if (!(result instanceof CborArray)) return result;
  if (result.array.length === 1) return result.array[0]!;
  if (looksLikeEraMismatch(result)) {
    const left = result.array[0] as CborArray;
    const right = result.array[1] as CborArray;
    const requestedEra = Number(requireUInt(left.array[0]!, "requested era"));
    const requestedEraName = requireText(left.array[1]!, "requested era name");
    const currentEra = Number(requireUInt(right.array[0]!, "current era"));
    const currentEraName = requireText(right.array[1]!, "current era name");
    throw new N2cEraMismatchError(requestedEra, requestedEraName, currentEra, currentEraName);
  }
  return result;
}

// --- Protocol parameters (Conway 31 fields / Dijkstra 54 fields) -------------

/** Stats and decoded values of an LSQ `GetCurrentPParams` answer. */
export interface N2cProtocolParameters {
  /** Era index passed by the caller (the query's QueryIfCurrent era), null when unknown. */
  readonly era: number | null;
  /** Number of positional fields returned by the node (31 Conway, 54 Dijkstra). */
  readonly fieldCount: number;
  /** Protocol version pair at field 12 ([major, minor]) when present. */
  readonly protocolVersion: { readonly major: bigint; readonly minor: bigint } | null;
  /** Conway fields decoded via cardano-ledger-ts (all 30 Conway PParams fields). */
  readonly params: Partial<ConwayProtocolParameters>;
  /** Raw positional fields as returned by the node. */
  readonly fields: readonly CborObj[];
  /** Dijkstra extra 23 fields (fields 31..53); empty for Conway. */
  readonly dijkstraExtra: readonly CborObj[];
}

const CONWAY_PARAMS_MAP_KEYS: readonly number[] = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
  // field 12 (protocolVersion) is not a Conway PParamsUpdate key in ledger-ts
  16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33,
];

function decodeProtocolVersionField(cbor: CborObj | undefined): { major: bigint; minor: bigint } | null {
  if (cbor instanceof CborArray && cbor.array.length >= 2) {
    const major = cbor.array[0];
    const minor = cbor.array[1];
    if (major instanceof CborUInt && minor instanceof CborUInt) return { major: major.num, minor: minor.num };
  }
  return null;
}

export function decodeProtocolParametersResult(result: CborObj, era: number | null = null): N2cProtocolParameters {
  const unwrapped = unwrapIfCurrentResult(result);
  const list = requireArray(unwrapped, "protocol parameters");
  const fields = list.array;
  if (fields.length < 31) {
    throw new N2cProtocolError("invalid_pparams", `protocol parameters list has ${fields.length} fields, expected >= 31`);
  }
  const entries: { k: CborUInt; v: CborObj }[] = [];
  // CONWAY_PARAMS_MAP_KEYS is [0..11, 16..33]; list index 12 (protocolVersion)
  // has no PParamsUpdate key in cardano-ledger-ts, so field positions are
  // list[0..11] then list[13..30].
  for (let i = 0; i < CONWAY_PARAMS_MAP_KEYS.length; i += 1) {
    const fieldIndex = i < 12 ? i : i + 1;
    entries.push({ k: uint(CONWAY_PARAMS_MAP_KEYS[i]!), v: fields[fieldIndex]! });
  }
  const map = new CborMap(entries);
  const params = withDefaultDecodeVersion(11, () => partialConwayProtocolParametersFromCborObj(map));
  return {
    era,
    fieldCount: fields.length,
    protocolVersion: decodeProtocolVersionField(fields[12]),
    params,
    fields,
    dijkstraExtra: fields.slice(31),
  };
}

// --- Genesis config (Shelley genesis, 15 outer fields) -----------------------

export interface N2cShelleyProtocolParams {
  readonly minFeeA: bigint;
  readonly minFeeB: bigint;
  readonly maxBlockBodySize: bigint;
  readonly maxTxSize: bigint;
  readonly maxBlockHeaderSize: bigint;
  readonly keyDeposit: bigint;
  readonly poolDeposit: bigint;
  readonly eMax: bigint;
  readonly nOpt: bigint;
  readonly a0: Ip256;
  readonly rho: Ip256;
  readonly tau: Ip256;
  readonly decentralisationParam: Ip256;
  readonly extraEntropy: CborObj;
  readonly protocolVersion: { readonly major: bigint; readonly minor: bigint };
  readonly minUtxoValue: bigint;
  readonly minPoolCost: bigint;
}

export interface N2cSystemStart {
  readonly year: number;
  readonly dayOfYear: number;
  readonly picos: bigint;
  /** POSIX milliseconds of system start (picos truncated to ms). */
  readonly posixMs: bigint;
}

export interface N2cShelleyGenesis {
  readonly systemStart: N2cSystemStart;
  readonly systemStartPosixMs: bigint;
  readonly networkMagic: bigint;
  readonly networkId: number;
  readonly activeSlotsCoeff: Ip256;
  readonly securityParam: bigint;
  readonly epochLength: bigint;
  readonly slotsPerKESPeriod: bigint;
  readonly maxKESEvolutions: bigint;
  /** Shelley genesis slotLength (microseconds in genesis, ms here). */
  readonly slotLengthMs: bigint;
  readonly updateQuorum: bigint;
  readonly maxLovelaceSupply: bigint;
  readonly protocolParams: N2cShelleyProtocolParams;
  /** Era index passed by the caller (the query's QueryIfCurrent era), null when unknown. */
  readonly era: number | null;
  /** Raw outer genesis fields (15 for GetGenesisConfig) for any future fields. */
  readonly rawFields: readonly CborObj[];
}

export function decodeUtcTime(cbor: CborObj): N2cSystemStart {
  const arr = requireArray(cbor, "UTCTime");
  const yearRaw = arr.array[0];
  const dayRaw = arr.array[1];
  const picosRaw = arr.array[2];
  if (!(yearRaw instanceof CborUInt) || !(dayRaw instanceof CborUInt) || !(picosRaw instanceof CborUInt)) {
    throw new N2cProtocolError("invalid_cbor", "UTCTime must be [year, dayOfYear, picoseconds]");
  }
  const year = uintToSafeNumber(yearRaw.num, "UTCTime year");
  const dayOfYear = uintToSafeNumber(dayRaw.num, "UTCTime day");
  const picos = picosRaw.num;
  const baseMs = BigInt(Date.UTC(year, 0, 1)) + BigInt(dayOfYear - 1) * 86_400_000n;
  const posixMs = baseMs + picos / 1_000_000_000n;
  return { year, dayOfYear, picos, posixMs };
}

function decodeShelleyProtocolParams(cbor: CborObj): N2cShelleyProtocolParams {
  const arr = requireArray(cbor, "genesis protocol params");
  const f = arr.array;
  if (f.length < 17) {
    throw new N2cProtocolError("invalid_genesis", `genesis protocol params has ${f.length} fields, expected 17 or 18`);
  }
  const u = (i: number, what: string) => decodeBigUIntField(f[i], what);
  const extraEntropy = f[13] ?? new CborArray([uint(0)]);
  const nestedPv = f[14] instanceof CborArray ? (f[14] as CborArray) : null;
  const major = nestedPv ? requireUInt(nestedPv.array[0] ?? new CborUInt(-1n), "protocol major") : u(14, "protocol major");
  const minor = nestedPv ? requireUInt(nestedPv.array[1] ?? new CborUInt(-1n), "protocol minor") : u(15, "protocol minor");
  const minUtxoValue = nestedPv ? u(15, "minUtxoValue") : u(16, "minUtxoValue");
  const minPoolCost = nestedPv ? u(16, "minPoolCost") : u(17, "minPoolCost");
  return {
    minFeeA: u(0, "minFeeA"),
    minFeeB: u(1, "minFeeB"),
    maxBlockBodySize: u(2, "maxBlockBodySize"),
    maxTxSize: u(3, "maxTxSize"),
    maxBlockHeaderSize: u(4, "maxBlockHeaderSize"),
    keyDeposit: u(5, "keyDeposit"),
    poolDeposit: u(6, "poolDeposit"),
    eMax: u(7, "eMax"),
    nOpt: u(8, "nOpt"),
    a0: decodeRationalPair(f[9] ?? new CborArray([]), "a0"),
    rho: decodeRationalPair(f[10] ?? new CborArray([]), "rho"),
    tau: decodeRationalPair(f[11] ?? new CborArray([]), "tau"),
    decentralisationParam: decodeRationalPair(f[12] ?? new CborArray([]), "decentralisationParam"),
    extraEntropy,
    protocolVersion: { major, minor },
    minUtxoValue,
    minPoolCost,
  };
}

export function decodeGenesisConfigResult(result: CborObj, era: number | null = null): N2cShelleyGenesis {
  const unwrapped = unwrapIfCurrentResult(result);
  const outer = requireArray(unwrapped, "genesis config");
  // The answer is either [genesis15] (QueryIfCurrent Right wrapper already
  // unwrapped above leaves the genesis list) or a 15-field list directly.
  let list: CborArray;
  if (outer.array.length === 1 && outer.array[0] instanceof CborArray) {
    list = outer.array[0] as CborArray;
  } else {
    list = outer;
  }
  const f = list.array;
  if (f.length < 15) {
    throw new N2cProtocolError("invalid_genesis", `genesis config list has ${f.length} fields, expected 15`);
  }
  const systemStart = decodeUtcTime(f[0] ?? new CborArray([]));
  const networkMagic = requireUInt(f[1] ?? new CborUInt(-1n), "genesis networkMagic");
  const networkId = uintToSafeNumber(requireUInt(f[2] ?? new CborUInt(0), "genesis networkId"), "networkId");
  const activeSlotsCoeff = decodeRationalPair(f[3] ?? new CborArray([]), "activeSlotsCoeff");
  const slotLenMicros = requireUInt(f[8] ?? new CborUInt(0), "genesis slotLength");
  const protocolParams = decodeShelleyProtocolParams(f[11] ?? new CborArray([]));
  return {
    era,
    systemStart,
    systemStartPosixMs: systemStart.posixMs,
    networkMagic,
    networkId,
    activeSlotsCoeff,
    securityParam: requireUInt(f[4] ?? new CborUInt(0), "genesis securityParam"),
    epochLength: requireUInt(f[5] ?? new CborUInt(0), "genesis epochLength"),
    slotsPerKESPeriod: requireUInt(f[6] ?? new CborUInt(0), "genesis slotsPerKESPeriod"),
    maxKESEvolutions: requireUInt(f[7] ?? new CborUInt(0), "genesis maxKESEvolutions"),
    slotLengthMs: slotLenMicros / 1000n,
    updateQuorum: requireUInt(f[9] ?? new CborUInt(0), "genesis updateQuorum"),
    maxLovelaceSupply: requireUInt(f[10] ?? new CborUInt(0), "genesis maxLovelaceSupply"),
    protocolParams,
    rawFields: f,
  };
}

/** Convert a decoded GetGenesisConfig answer into slice-37 `ChainGenesis` inputs. */
export function genesisToChainGenesis(genesis: N2cShelleyGenesis): ChainGenesis {
  return {
    systemStartPosixMs: genesis.systemStartPosixMs,
    slotLengthMs: genesis.slotLengthMs,
    startSlotNo: 0n,
    networkMagic: genesis.networkMagic,
  };
}

// --- Era history (GetInterpreter) and Hydra TimeHandle ------------------------

export interface N2cEraBound {
  /** Relative time since system start, in picoseconds. */
  readonly relativeTimePicos: bigint;
  /** Absolute slot number at this era boundary. */
  readonly slot: bigint;
  readonly epoch: bigint;
}

export interface N2cEraParams {
  readonly epochSize: bigint;
  readonly slotLengthMs: bigint;
  /** Raw safe-zone encoding (kept for callers that decode the safe zone). */
  readonly safeZone: CborObj;
  readonly genesisWindow: bigint;
}

export interface N2cEraSummary {
  readonly start: N2cEraBound;
  readonly end: N2cEraBound | null;
  readonly params: N2cEraParams;
}

export interface N2cEraHistory {
  readonly summaries: readonly N2cEraSummary[];
}

function decodeEraBound(cbor: CborObj): N2cEraBound {
  const arr = requireArray(cbor, "era bound");
  if (arr.array.length < 3) {
    throw new N2cProtocolError("invalid_era_history", "era bound must be [relativeTimePicos, slot, epoch]");
  }
  return {
    relativeTimePicos: requireUInt(arr.array[0] ?? new CborUInt(0), "era bound relative time"),
    slot: requireUInt(arr.array[1] ?? new CborUInt(0), "era bound slot"),
    epoch: requireUInt(arr.array[2] ?? new CborUInt(0), "era bound epoch"),
  };
}

function decodeOptionalEraBound(cbor: CborObj): N2cEraBound | null {
  if (cbor instanceof CborArray && cbor.array.length === 0) return null;
  if (cbor instanceof CborArray && cbor.array.length >= 3) {
    const b = cbor.array;
    if (b[0] instanceof CborUInt && b[1] instanceof CborUInt && b[2] instanceof CborUInt) {
      return { relativeTimePicos: b[0].num, slot: b[1].num, epoch: b[2].num };
    }
  }
  return null;
}

export function decodeEraHistoryResult(result: CborObj): N2cEraHistory {
  const arr = requireArray(result, "era history");
  const summaries = arr.array.map((summaryCbor) => {
    const summary = requireArray(summaryCbor, "era summary");
    const startCbor = summary.array[0] ?? new CborArray([]);
    const endCbor = summary.array[1] ?? new CborArray([]);
    const paramsCbor = requireArray(summary.array[2] ?? new CborArray([]), "era params");
    const pf = paramsCbor.array;
    if (pf.length < 4) {
      throw new N2cProtocolError("invalid_era_history", "era params must be [epochSize, slotLengthMs, safeZone, genesisWindow]");
    }
    const start =
      startCbor instanceof CborArray && startCbor.array.length === 0
        ? { relativeTimePicos: 0n, slot: 0n, epoch: 0n }
        : decodeEraBound(startCbor);
    const end = decodeOptionalEraBound(endCbor);
    return {
      start,
      end,
      params: {
        epochSize: requireUInt(pf[0] ?? new CborUInt(0), "era epochSize"),
        slotLengthMs: requireUInt(pf[1] ?? new CborUInt(0), "era slotLength"),
        safeZone: pf[2] ?? new CborArray([]),
        genesisWindow: requireUInt(pf[3] ?? new CborUInt(0), "era genesisWindow"),
      },
    };
  });
  return { summaries };
}

const PICOS_PER_MS = 1_000_000_000n;

function eraIndexForSlot(history: N2cEraHistory, slot: bigint): number | null {
  for (let i = 0; i < history.summaries.length; i += 1) {
    const s = history.summaries[i]!;
    if (slot < s.start.slot) continue;
    if (s.end !== null && slot >= s.end.slot) continue;
    if (s.params.slotLengthMs <= 0n) continue;
    return i;
  }
  return null;
}

/**
 * Interpret `slotToWallclock` over the era history: returns the relative time
 * since system start (picos) and the slot length of the era containing `slot`,
 * or null when the slot is past the horizon (outside the safe zone).
 */
export function slotToWallclock(
  history: N2cEraHistory,
  slot: bigint,
): { eraIndex: number; relativeTimePicos: bigint; slotLengthMs: bigint } | null {
  const i = eraIndexForSlot(history, slot);
  if (i === null) return null;
  const s = history.summaries[i]!;
  const slotLengthMs = s.params.slotLengthMs;
  const deltaSlots = slot - s.start.slot;
  const relativeTimePicos = s.start.relativeTimePicos + deltaSlots * slotLengthMs * PICOS_PER_MS;
  return { eraIndex: i, relativeTimePicos, slotLengthMs };
}

/**
 * Interpret `wallclockToSlot`: map relative time (picos since system start) to
 * its slot and time spent/left in that slot, or null when past the horizon.
 */
export function wallclockToSlot(
  history: N2cEraHistory,
  relativeTimePicos: bigint,
): {
  eraIndex: number;
  slot: bigint;
  timeSpentInSlotPicos: bigint;
  timeLeftInSlotPicos: bigint;
  slotLengthMs: bigint;
} | null {
  if (relativeTimePicos < 0n) return null;
  for (let i = 0; i < history.summaries.length; i += 1) {
    const s = history.summaries[i]!;
    const slotLengthMs = s.params.slotLengthMs;
    if (slotLengthMs <= 0n) continue;
    if (relativeTimePicos < s.start.relativeTimePicos) continue;
    if (s.end !== null && relativeTimePicos >= s.end.relativeTimePicos) continue;
    const slotLenPicos = slotLengthMs * PICOS_PER_MS;
    const delta = relativeTimePicos - s.start.relativeTimePicos;
    const slotsIntoEra = delta / slotLenPicos;
    const spent = delta % slotLenPicos;
    return {
      eraIndex: i,
      slot: s.start.slot + slotsIntoEra,
      timeSpentInSlotPicos: spent,
      timeLeftInSlotPicos: slotLenPicos - spent,
      slotLengthMs,
    };
  }
  return null;
}

export interface N2cPointInTime {
  readonly slot: bigint;
  readonly posixMs: bigint;
}

export interface N2cTimeHandle {
  readonly systemStartPosixMs: bigint;
  readonly eraHistory: N2cEraHistory;
  /** `Right PointInTime` at `currentSlot`, null (Left) when past the horizon. */
  readonly currentPointInTime: N2cPointInTime | null;
  /** `slotToUTCTime`: POSIX ms of the slot start; throws N2cError("past_horizon") outside safe zone. */
  slotToUTCTime(slot: bigint): bigint;
  /** `slotFromUTCTime`: slot containing a POSIX-ms wall-clock time; throws N2cError("past_horizon") past horizon. */
  slotFromUTCTime(posixMs: bigint): bigint;
  slotToPosixMs(slot: bigint): bigint | null;
  posixMsToSlot(posixMs: bigint): bigint | null;
  /** Linear current-era TimeHandle adapter for slices 24/37 (`slotToPOSIX`). */
  toChainTimeHandle(): TimeHandle;
}

export function slotToPosixMs(
  history: N2cEraHistory,
  systemStartPosixMs: bigint,
  slot: bigint,
): bigint | null {
  const wc = slotToWallclock(history, slot);
  if (wc === null) return null;
  return systemStartPosixMs + wc.relativeTimePicos / PICOS_PER_MS;
}

export function posixMsToSlot(
  history: N2cEraHistory,
  systemStartPosixMs: bigint,
  posixMs: bigint,
): bigint | null {
  const rel = (posixMs - systemStartPosixMs) * PICOS_PER_MS;
  const wc = wallclockToSlot(history, rel);
  return wc === null ? null : wc.slot;
}

function lastActiveEraSummary(history: N2cEraHistory): N2cEraSummary | null {
  for (let i = history.summaries.length - 1; i >= 0; i -= 1) {
    const s = history.summaries[i]!;
    if (s.params.slotLengthMs <= 0n) continue;
    const nonEmpty = s.end === null || s.end.slot > s.start.slot || s.end.relativeTimePicos > s.start.relativeTimePicos;
    if (nonEmpty) return s;
  }
  return history.summaries[history.summaries.length - 1] ?? null;
}

/**
 * `mkTimeHandle currentSlotNo systemStart eraHistory` from
 * Hydra.Chain.Direct.TimeHandle: slot<->UTCTime through the era history
 * interpreter and a `currentPointInTime` computed from the current tip slot.
 */
export function mkN2cTimeHandle(
  currentSlot: bigint | number,
  systemStartPosixMs: bigint,
  eraHistory: N2cEraHistory,
): N2cTimeHandle {
  const current = asBigInt(currentSlot, "currentSlot");
  const currentPosix = slotToPosixMs(eraHistory, systemStartPosixMs, current);
  const currentPointInTime = currentPosix === null ? null : { slot: current, posixMs: currentPosix };
  const toChain = (): TimeHandle => {
    const active = lastActiveEraSummary(eraHistory);
    if (active === null) {
      return mkLinearTimeHandle(systemStartPosixMs, 1000n, 0n);
    }
    const eraStartPosix = systemStartPosixMs + active.start.relativeTimePicos / PICOS_PER_MS;
    return mkLinearTimeHandle(eraStartPosix, active.params.slotLengthMs, active.start.slot);
  };
  return {
    systemStartPosixMs,
    eraHistory,
    currentPointInTime,
    slotToPosixMs(slot: bigint): bigint | null {
      return slotToPosixMs(eraHistory, systemStartPosixMs, slot);
    },
    posixMsToSlot(posixMs: bigint): bigint | null {
      return posixMsToSlot(eraHistory, systemStartPosixMs, posixMs);
    },
    slotToUTCTime(slot: bigint): bigint {
      const out = slotToPosixMs(eraHistory, systemStartPosixMs, slot);
      if (out === null) throw new N2cError("past_horizon", `slot ${slot.toString()} is past the era history horizon`);
      return out;
    },
    slotFromUTCTime(posixMs: bigint): bigint {
      const out = posixMsToSlot(eraHistory, systemStartPosixMs, posixMs);
      if (out === null) throw new N2cError("past_horizon", `wall-clock time ${posixMs.toString()} is past the era history horizon`);
      return out;
    },
    toChainTimeHandle: toChain,
  };
}

// --- Simple LSQ result decoders ---------------------------------------------

export function decodeSystemStartResult(result: CborObj): N2cSystemStart {
  return decodeUtcTime(result);
}

export function decodeCurrentEraResult(result: CborObj): number {
  const v =
    result instanceof CborArray && result.array.length === 1 && result.array[0] instanceof CborUInt
      ? result.array[0]
      : result;
  return uintToSafeNumber(requireUInt(v, "current era"), "current era");
}

export function decodeChainPointResult(result: CborObj): N2cChainPoint {
  const v =
    result instanceof CborArray &&
    result.array.length === 1 &&
    result.array[0] instanceof CborArray &&
    (result.array[0].array.length === 0 || result.array[0].array.length === 2)
      ? result.array[0]
      : result;
  return decodeN2cPoint(v);
}

export function decodeLedgerTipResult(result: CborObj): N2cChainPoint {
  return decodeN2cPoint(unwrapIfCurrentResult(result));
}

export function decodeChainBlockNoResult(result: CborObj): bigint | null {
  // WithOrigin BlockNo: [1, blockNo] | [0]
  if (result instanceof CborUInt) return result.num;
  const arr = requireArray(result, "chain blockNo");
  if (arr.array.length === 0) return null;
  const tag = requireUInt(arr.array[0] ?? new CborUInt(0), "chain blockNo tag");
  if (tag === 0n) return null;
  if (tag === 1n) return requireUInt(arr.array[1] ?? new CborUInt(0), "chain blockNo value");
  throw new N2cProtocolError("invalid_chain_block_no", `unexpected chain blockNo shape tag ${tag.toString()}`);
}

export function decodeEpochNoResult(result: CborObj): bigint {
  return requireUInt(unwrapIfCurrentResult(result), "epoch no");
}

// ---------------------------------------------------------------------------
// LocalTxMonitor codecs (mini-protocol 9)
// ---------------------------------------------------------------------------

export interface N2cTxMonitorAcquired {
  readonly kind: "acquired";
  readonly slot: bigint;
}

export interface N2cTxMonitorReplyNextTx {
  readonly kind: "replyNextTx";
  readonly txBytes: Uint8Array | null;
  readonly era: number | null;
}

export interface N2cTxMonitorReplyHasTx {
  readonly kind: "replyHasTx";
  readonly hasTx: boolean;
}

export interface N2cTxMonitorReplyGetSizes {
  readonly kind: "replyGetSizes";
  readonly mempoolCapacity: bigint;
  readonly mempoolSize: bigint;
  readonly nTxs: bigint;
}

export type N2cTxMonitorMessage =
  | { readonly kind: "done" }
  | { readonly kind: "acquire" }
  | N2cTxMonitorAcquired
  | { readonly kind: "release" }
  | { readonly kind: "nextTx" }
  | N2cTxMonitorReplyNextTx
  | { readonly kind: "hasTx"; readonly txId: Uint8Array }
  | N2cTxMonitorReplyHasTx
  | { readonly kind: "getSizes" }
  | N2cTxMonitorReplyGetSizes;

export function encodeTxMonitorAcquire(): Uint8Array {
  return Cbor.encode(new CborArray([uint(1)]));
}

export function encodeTxMonitorNextTx(): Uint8Array {
  return Cbor.encode(new CborArray([uint(5)]));
}

export function encodeTxMonitorHasTx(txId: Uint8Array): Uint8Array {
  return Cbor.encode(new CborArray([uint(7), new CborBytes(txId)]));
}

export function encodeTxMonitorGetSizes(): Uint8Array {
  return Cbor.encode(new CborArray([uint(9)]));
}

export function encodeTxMonitorRelease(): Uint8Array {
  return Cbor.encode(new CborArray([uint(3)]));
}

export function encodeTxMonitorDone(): Uint8Array {
  return Cbor.encode(new CborArray([uint(0)]));
}

export function encodeTxMonitorAcquiredReply(slot: bigint): Uint8Array {
  return Cbor.encode(new CborArray([uint(2), uint(slot)]));
}

export function encodeTxMonitorReplyNextTx(txBytes: Uint8Array | null, era: number = N2C_CONWAY_ERA): Uint8Array {
  const arr: CborObj[] = [uint(6)];
  if (txBytes !== null) arr.push(new CborArray([uint(era), new CborTag(24, new CborBytes(txBytes))]));
  return Cbor.encode(new CborArray(arr));
}

export function encodeTxMonitorReplyHasTx(hasTx: boolean): Uint8Array {
  return Cbor.encode(new CborArray([uint(8), new CborSimple(hasTx)]));
}

export function encodeTxMonitorReplyGetSizes(capacity: bigint, size: bigint, nTxs: bigint): Uint8Array {
  return Cbor.encode(new CborArray([uint(10), new CborArray([uint(capacity), uint(size), uint(nTxs)])]));
}

export function decodeTxMonitorMessage(bytes: Uint8Array): N2cTxMonitorMessage {
  const root = parseCbor(bytes);
  const arr = requireArray(root, "local tx monitor message");
  const idx = Number(requireUInt(arr.array[0] ?? new CborUInt(-1n), "tx monitor tag"));
  switch (idx) {
    case 0:
      return { kind: "done" };
    case 1:
      return { kind: "acquire" };
    case 2:
      return { kind: "acquired", slot: requireUInt(arr.array[1] ?? new CborUInt(0), "tx monitor acquired slot") };
    case 3:
      return { kind: "release" };
    case 5:
      return { kind: "nextTx" };
    case 6: {
      const txData = arr.array[1];
      if (txData === undefined) return { kind: "replyNextTx", txBytes: null, era: null };
      if (txData instanceof CborArray) {
        const era = Number(requireUInt(txData.array[0] ?? new CborUInt(N2C_CONWAY_ERA), "tx monitor era"));
        const wrapped = txData.array[1];
        if (wrapped instanceof CborTag && Number(wrapped.tag) === 24 && wrapped.data instanceof CborBytes) {
          return { kind: "replyNextTx", txBytes: wrapped.data.bytes, era };
        }
        if (wrapped instanceof CborBytes) return { kind: "replyNextTx", txBytes: wrapped.bytes, era };
        throw new N2cProtocolError("invalid_tx_monitor", "invalid ReplyNextTx tx payload");
      }
      if (txData instanceof CborTag && Number(txData.tag) === 24 && txData.data instanceof CborBytes) {
        return { kind: "replyNextTx", txBytes: txData.data.bytes, era: N2C_CONWAY_ERA };
      }
      if (txData instanceof CborBytes) return { kind: "replyNextTx", txBytes: txData.bytes, era: N2C_CONWAY_ERA };
      throw new N2cProtocolError("invalid_tx_monitor", "invalid ReplyNextTx payload");
    }
    case 7:
      return { kind: "hasTx", txId: requireBytes(arr.array[1] ?? new CborBytes(new Uint8Array(0)), "tx monitor txId") };
    case 8:
      return { kind: "replyHasTx", hasTx: requireSimpleBool(arr.array[1] ?? new CborSimple(false), "ReplyHasTx") };
    case 9:
      return { kind: "getSizes" };
    case 10: {
      const sizes = requireArray(arr.array[1] ?? new CborArray([]), "ReplyGetSizes");
      if (sizes.array.length !== 3) throw new N2cProtocolError("invalid_tx_monitor", "ReplyGetSizes must have 3 fields");
      return {
        kind: "replyGetSizes",
        mempoolCapacity: requireUInt(sizes.array[0] ?? new CborUInt(0), "sizes capacity"),
        mempoolSize: requireUInt(sizes.array[1] ?? new CborUInt(0), "sizes size"),
        nTxs: requireUInt(sizes.array[2] ?? new CborUInt(0), "sizes nTxs"),
      };
    }
    default:
      throw new N2cProtocolError("invalid_tx_monitor", `unknown local tx monitor message tag ${idx}`);
  }
}

// ---------------------------------------------------------------------------
// Runtime event logging
// ---------------------------------------------------------------------------

export type N2cEventSink = (line: string) => void;

type EventValue = string | number | bigint | boolean | null | undefined;

function formatEventValue(value: EventValue): string {
  return String(value).trim().replace(/\s+/g, "_").replace(/=/g, ":");
}

export function formatN2cEvent(name: string, node: string, fields: Record<string, EventValue> = {}): string {
  const parts = [`event=${name}`, `node=${formatEventValue(node)}`];
  for (const key of Object.keys(fields)) {
    const v = fields[key];
    if (v === null || v === undefined || v === "") continue;
    parts.push(`${key}=${formatEventValue(v)}`);
  }
  return parts.join(" ");
}

// ---------------------------------------------------------------------------
// Live N2cClient over @harmoniclabs/ouroboros-miniprotocols-ts Multiplexer
// ---------------------------------------------------------------------------

interface FrameWaiter {
  readonly resolveFrame: (frame: Uint8Array) => void;
  readonly rejectFrame: (err: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

interface ProtoChannel {
  buffer: Uint8Array;
  queue: Uint8Array[];
  waiters: FrameWaiter[];
}

/** Minimal node SocketLike surface required by the library Multiplexer (Unix socket or fake transport). */
export interface N2cTransport {
  address(): unknown;
  readonly destroyed: boolean;
  readonly connecting: boolean;
  readonly pending: boolean;
  write(buffer: Uint8Array | string, ...args: any[]): unknown;
  end(...args: any[]): unknown;
  on(event: string, listener: (...args: any[]) => void): unknown;
  removeListener(event: string, listener: (...args: any[]) => void): unknown;
}

type LibrarySocketLike = ReturnType<MultiplexerConfig["connect"]>;

export interface N2cClientOptions {
  readonly networkMagic: number;
  readonly versions?: readonly number[];
  readonly query?: boolean;
  readonly socketPath?: string;
  readonly timeoutMs?: number;
  readonly nodeLabel?: string;
  /** Test/in-memory transport; defaults to a Unix domain socket at socketPath. */
  readonly connect?: () => N2cTransport;
  readonly onEvent?: N2cEventSink;
}

export interface N2cIntersectResultFound {
  readonly found: true;
  readonly point: N2cChainPoint;
  readonly tip: N2cChainTip;
}

export interface N2cIntersectResultNotFound {
  readonly found: false;
  readonly tip: N2cChainTip;
}

export type N2cIntersectResult = N2cIntersectResultFound | N2cIntersectResultNotFound;

export type N2cChainSyncNext =
  | N2cRollForward
  | N2cRollBackward
  | { readonly kind: "awaitReply" };

const P_HANDSHAKE = MiniProtocol.Handshake;
const P_LOCAL_CHAIN_SYNC = MiniProtocol.LocalChainSync;
const P_LOCAL_TX_SUBMIT = MiniProtocol.LocalTxSubmission;
const P_LOCAL_STATE_QUERY = MiniProtocol.LocalStateQuery;
const P_LOCAL_TX_MONITOR = MiniProtocol.LocalTxMonitor;

const ALL_PROTOCOLS: readonly MiniProtocol[] = [
  P_HANDSHAKE,
  P_LOCAL_CHAIN_SYNC,
  P_LOCAL_TX_SUBMIT,
  P_LOCAL_STATE_QUERY,
  P_LOCAL_TX_MONITOR,
];

const DEFAULT_TIMEOUT_MS = 10_000;

export class N2cClient {
  readonly networkMagic: number;
  readonly versions: readonly number[];
  readonly timeoutMs: number;
  readonly nodeLabel: string;

  private readonly queryField: boolean;
  private readonly onEvent: N2cEventSink | undefined;
  private readonly rawSocket: N2cTransport;
  private readonly mplexer: Multiplexer;
  private readonly channels = new Map<number, ProtoChannel>();
  private closedError: Error | null = null;
  private handshakeSuccessValue: N2cHandshakeSuccess | null = null;

  private constructor(options: N2cClientOptions, rawSocket: N2cTransport) {
    this.networkMagic = options.networkMagic;
    this.versions = options.versions ?? N2C_PROTOCOL_VERSIONS;
    this.queryField = options.query ?? false;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.nodeLabel = options.nodeLabel ?? "node";
    this.onEvent = options.onEvent;
    this.rawSocket = rawSocket;
    this.mplexer = new Multiplexer({
      protocolType: "node-to-client",
      connect: () => rawSocket as unknown as LibrarySocketLike,
    });
    this.attachMultiplexer();
  }

  /**
   * Open a node-to-client connection and complete the handshake. Rejects with
   * N2cHandshakeError (network_magic / version_mismatch / refused / decode_error)
   * when the handshake is refused or the accepted network magic is wrong.
   */
  static async connect(options: N2cClientOptions): Promise<N2cClient> {
    const rawSocket = openRawSocket(options);
    const client = new N2cClient(options, rawSocket);
    await client.performHandshake();
    return client;
  }

  get handshake(): N2cHandshakeSuccess | null {
    return this.handshakeSuccessValue;
  }

  get version(): number | null {
    return this.handshakeSuccessValue?.version ?? null;
  }

  get maxVersion(): number | null {
    // Highest N2C version understood by this client; actual negotiated version is `version`.
    return this.versions.length > 0 ? Math.max(...this.versions) : null;
  }

  private attachMultiplexer(): void {
    for (const proto of ALL_PROTOCOLS) {
      this.mplexer.on(proto, (payload: Uint8Array) => {
        this.onProtocolChunk(proto, payload);
      });
    }
    this.mplexer.on("error", (err: Error) => {
      this.failConnection(new N2cConnectionError("socket_error", err.message));
    });
    this.rawSocket.on("close", () => {
      this.failConnection(new N2cConnectionError("connection_closed", "node-to-client socket closed"));
    });
  }

  private channel(proto: number): ProtoChannel {
    let ch = this.channels.get(proto);
    if (ch === undefined) {
      ch = { buffer: new Uint8Array(0), queue: [], waiters: [] };
      this.channels.set(proto, ch);
    }
    return ch;
  }

  private onProtocolChunk(proto: number, chunk: Uint8Array): void {
    const ch = this.channel(proto);
    ch.buffer = concatBytes(ch.buffer, chunk);
    for (;;) {
      if (ch.buffer.length === 0) break;
      const end = cborItemEnd(ch.buffer, 0, ch.buffer.length);
      if (end < 0) break;
      const frame = ch.buffer.slice(0, end);
      ch.buffer = ch.buffer.slice(end);
      const waiter = ch.waiters.shift();
      if (waiter !== undefined) {
        clearTimeout(waiter.timer);
        waiter.resolveFrame(frame);
      } else {
        ch.queue.push(frame);
      }
    }
  }

  private failConnection(err: Error): void {
    if (this.closedError === null) this.closedError = err;
    const fixed = this.closedError;
    for (const ch of this.channels.values()) {
      const waiters = ch.waiters.splice(0, ch.waiters.length);
      for (const w of waiters) {
        clearTimeout(w.timer);
        w.rejectFrame(fixed);
      }
    }
  }

  private readFrame(proto: MiniProtocol, timeoutMs: number): Promise<Uint8Array> {
    const ch = this.channel(proto);
    const queued = ch.queue.shift();
    if (queued !== undefined) return Promise.resolve(queued);
    if (this.closedError !== null) return Promise.reject(this.closedError);
    return new Promise<Uint8Array>((resolve, reject) => {
      const waiter: FrameWaiter = {
        resolveFrame: resolve,
        rejectFrame: reject,
        timer: setTimeout(() => {
          const idx = ch.waiters.findIndex((w) => w === waiter);
          if (idx >= 0) ch.waiters.splice(idx, 1);
          reject(new N2cTimeoutError(proto, timeoutMs));
        }, timeoutMs),
      };
      ch.waiters.push(waiter);
    });
  }

  private sendFrame(proto: MiniProtocol, payload: Uint8Array): void {
    if (this.closedError !== null) throw this.closedError;
    this.mplexer.send(payload, { protocol: proto, hasAgency: true });
  }

  private emit(name: string, fields: Record<string, EventValue> = {}): void {
    if (this.onEvent === undefined) return;
    this.onEvent(formatN2cEvent(name, this.nodeLabel, fields));
  }

  private async performHandshake(): Promise<N2cHandshakeSuccess> {
    const proposal = encodeN2cProposeVersions(this.networkMagic, this.versions, this.queryField);
    try {
      this.sendFrame(P_HANDSHAKE, proposal);
      const reply = await this.readFrame(P_HANDSHAKE, this.timeoutMs);
      const outcome = negotiateHandshakeResponse(reply, {
        expectedMagic: this.networkMagic,
        offeredVersions: this.versions,
      });
      this.handshakeSuccessValue = outcome;
      this.emit("n2c_handshake", {
        magic: this.networkMagic,
        version: outcome.version,
        query: outcome.query,
        ok: true,
      });
      return outcome;
    } catch (err) {
      const reason =
        err instanceof N2cHandshakeError
          ? err.reason
          : err instanceof N2cError
            ? err.code
            : "unknown";
      this.emit("n2c_handshake", {
        magic: this.networkMagic,
        version: this.version ?? null,
        ok: false,
        reason,
      });
      this.close();
      throw err;
    }
  }

  // --- LocalChainSync -------------------------------------------------------

  async chainSyncFindIntersect(
    points: readonly N2cPointSpec[],
    options: { timeoutMs?: number } = {},
  ): Promise<N2cIntersectResult> {
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    this.sendFrame(P_LOCAL_CHAIN_SYNC, encodeChainSyncFindIntersect(points));
    const reply = await this.readFrame(P_LOCAL_CHAIN_SYNC, timeoutMs);
    const msg = decodeChainSyncMessage(reply);
    let result: N2cIntersectResult;
    if (msg.kind === "intersectFound") {
      result = { found: true, point: msg.point, tip: msg.tip };
    } else if (msg.kind === "intersectNotFound") {
      result = { found: false, tip: msg.tip };
    } else {
      throw new N2cProtocolError("invalid_chain_sync", `expected IntersectFound/NotFound, got ${msg.kind}`);
    }
    this.emit("n2c_chain_sync_find", {
      points: points.length,
      found: result.found,
      tip_slot: result.tip.point === "origin" ? null : result.tip.point.slot,
      tip_block: result.tip.blockNo,
      ok: true,
    });
    return result;
  }

  async chainSyncRequestNext(
    options: { timeoutMs?: number; returnOnAwait?: boolean } = {},
  ): Promise<N2cChainSyncNext> {
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    const returnOnAwait = options.returnOnAwait === true;
    this.sendFrame(P_LOCAL_CHAIN_SYNC, encodeChainSyncRequestNext());
    for (;;) {
      const reply = await this.readFrame(P_LOCAL_CHAIN_SYNC, timeoutMs);
      const msg = decodeChainSyncMessage(reply);
      if (msg.kind === "awaitReply") {
        if (returnOnAwait) {
          this.emit("n2c_chain_sync_next", { reply: "await", ok: true });
          return { kind: "awaitReply" };
        }
        continue;
      }
      if (msg.kind === "rollForward") {
        this.emit("n2c_chain_sync_next", {
          reply: "roll_forward",
          block_bytes: msg.blockBytes?.length ?? null,
          tip_slot: msg.tip.point === "origin" ? null : msg.tip.point.slot,
          tip_block: msg.tip.blockNo,
          ok: true,
        });
        return msg;
      }
      if (msg.kind === "rollBackward") {
        this.emit("n2c_chain_sync_next", {
          reply: "roll_backward",
          point: msg.point === "origin" ? "origin" : `slot_${msg.point.slot.toString()}`,
          tip_slot: msg.tip.point === "origin" ? null : msg.tip.point.slot,
          tip_block: msg.tip.blockNo,
          ok: true,
        });
        return msg;
      }
      throw new N2cProtocolError("invalid_chain_sync", `expected RollForward/RollBackward/AwaitReply, got ${msg.kind}`);
    }
  }

  async chainSyncDone(): Promise<void> {
    this.sendFrame(P_LOCAL_CHAIN_SYNC, encodeChainSyncDone());
    this.emit("n2c_chain_sync_done", { ok: true });
  }

  // --- LocalTxSubmission ----------------------------------------------------

  async submitTx(
    txBytes: Uint8Array,
    options: { era?: number; timeoutMs?: number } = {},
  ): Promise<N2cSubmitResult> {
    const era = options.era ?? N2C_CONWAY_ERA;
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    this.sendFrame(P_LOCAL_TX_SUBMIT, encodeLocalTxSubmit(txBytes, era));
    const reply = await this.readFrame(P_LOCAL_TX_SUBMIT, timeoutMs);
    const result = decodeLocalTxSubmitReply(reply);
    this.emit("n2c_submit_tx", {
      era,
      tx_len: txBytes.length,
      accepted: result.ok,
      ok: true,
    });
    return result;
  }

  // --- LocalStateQuery ------------------------------------------------------

  async lsqAcquire(target: N2cLsqTarget, options: { timeoutMs?: number } = {}): Promise<void> {
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    this.sendFrame(P_LOCAL_STATE_QUERY, encodeLsqAcquire(target, { reAcquire: false }));
    const reply = await this.readFrame(P_LOCAL_STATE_QUERY, timeoutMs);
    const msg = decodeLsqMessage(reply);
    if (msg.kind === "acquired") {
      this.emit("n2c_lsq_acquire", { target: lsqTargetLabel(target), ok: true });
      return;
    }
    if (msg.kind === "failure") {
      this.emit("n2c_lsq_acquire", {
        target: lsqTargetLabel(target),
        reason: msg.reason,
        ok: false,
      });
      throw new N2cAcquireError(msg.reason, msg.reasonCode);
    }
    throw new N2cProtocolError("invalid_lsq", `expected MsgAcquired/MsgFailure, got ${msg.kind}`);
  }

  async lsqReAcquire(target: N2cLsqTarget, options: { timeoutMs?: number } = {}): Promise<void> {
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    this.sendFrame(P_LOCAL_STATE_QUERY, encodeLsqAcquire(target, { reAcquire: true }));
    const reply = await this.readFrame(P_LOCAL_STATE_QUERY, timeoutMs);
    const msg = decodeLsqMessage(reply);
    if (msg.kind === "acquired") {
      this.emit("n2c_lsq_reacquire", { target: lsqTargetLabel(target), ok: true });
      return;
    }
    if (msg.kind === "failure") {
      this.emit("n2c_lsq_reacquire", { target: lsqTargetLabel(target), reason: msg.reason, ok: false });
      throw new N2cAcquireError(msg.reason, msg.reasonCode);
    }
    throw new N2cProtocolError("invalid_lsq", `expected MsgAcquired/MsgFailure, got ${msg.kind}`);
  }

  async lsqQuery(query: CborObj, options: { timeoutMs?: number; label?: string } = {}): Promise<CborObj> {
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    const label = options.label ?? "custom";
    this.sendFrame(P_LOCAL_STATE_QUERY, encodeLsqQuery(query));
    const reply = await this.readFrame(P_LOCAL_STATE_QUERY, timeoutMs);
    const msg = decodeLsqMessage(reply);
    if (msg.kind === "result") {
      this.emit("n2c_lsq_query", {
        query: label,
        reply_bytes: reply.length,
        ok: true,
      });
      return msg.result;
    }
    if (msg.kind === "failure") {
      this.emit("n2c_lsq_query", { query: label, reason: msg.reason, ok: false });
      throw new N2cAcquireError(msg.reason, msg.reasonCode);
    }
    throw new N2cProtocolError("invalid_lsq", `expected MsgResult, got ${msg.kind}`);
  }

  async lsqRelease(): Promise<void> {
    this.sendFrame(P_LOCAL_STATE_QUERY, encodeLsqRelease());
    this.emit("n2c_lsq_release", { ok: true });
  }

  async lsqDone(): Promise<void> {
    this.sendFrame(P_LOCAL_STATE_QUERY, encodeLsqDone());
    this.emit("n2c_lsq_done", { ok: true });
  }

  private async withAcquired<T>(target: N2cLsqTarget, fn: () => Promise<T>): Promise<T> {
    await this.lsqAcquire(target);
    try {
      return await fn();
    } finally {
      await this.lsqRelease();
    }
  }

  async querySystemStart(options: { timeoutMs?: number } = {}): Promise<N2cSystemStart> {
    return this.withAcquired("tip", async () => {
      const result = await this.lsqQuery(queryGetSystemStart(), { ...options, label: "system_start" });
      return decodeSystemStartResult(result);
    });
  }

  async queryCurrentEra(options: { timeoutMs?: number } = {}): Promise<number> {
    return this.withAcquired("tip", async () => {
      const result = await this.lsqQuery(queryGetCurrentEra(), { ...options, label: "current_era" });
      return decodeCurrentEraResult(result);
    });
  }

  async queryEraHistory(options: { timeoutMs?: number } = {}): Promise<N2cEraHistory> {
    return this.withAcquired("tip", async () => {
      const result = await this.lsqQuery(queryGetEraHistory(), { ...options, label: "era_history" });
      return decodeEraHistoryResult(result);
    });
  }

  async queryChainPoint(options: { timeoutMs?: number } = {}): Promise<N2cChainPoint> {
    return this.withAcquired("tip", async () => {
      const result = await this.lsqQuery(queryGetChainPoint(), { ...options, label: "chain_point" });
      return decodeChainPointResult(result);
    });
  }

  async queryChainBlockNo(options: { timeoutMs?: number } = {}): Promise<bigint | null> {
    return this.withAcquired("tip", async () => {
      const result = await this.lsqQuery(queryGetChainBlockNo(), { ...options, label: "chain_block_no" });
      return decodeChainBlockNoResult(result);
    });
  }

  async queryProtocolParameters(
    era?: number,
    options: { timeoutMs?: number } = {},
  ): Promise<N2cProtocolParameters> {
    return this.withAcquired("tip", async () => {
      let e = era;
      if (e === undefined) {
        const cur = await this.lsqQuery(queryGetCurrentEra(), { ...options, label: "current_era" });
        e = decodeCurrentEraResult(cur);
      }
      const result = await this.lsqQuery(queryCurrentEraGetPParams(e), {
        ...options,
        label: `pparams:${e}`,
      });
      return decodeProtocolParametersResult(result, e);
    });
  }

  async queryGenesisConfig(era?: number, options: { timeoutMs?: number } = {}): Promise<N2cShelleyGenesis> {
    return this.withAcquired("tip", async () => {
      let e = era;
      if (e === undefined) {
        const cur = await this.lsqQuery(queryGetCurrentEra(), { ...options, label: "current_era" });
        e = decodeCurrentEraResult(cur);
      }
      const result = await this.lsqQuery(queryCurrentEraGetGenesisConfig(e), {
        ...options,
        label: `genesis:${e}`,
      });
      return decodeGenesisConfigResult(result, e);
    });
  }

  async queryEpochNo(era: number, options: { timeoutMs?: number } = {}): Promise<bigint> {
    return this.withAcquired("tip", async () => {
      const result = await this.lsqQuery(queryCurrentEraGetEpochNo(era), {
        ...options,
        label: `epoch_no:${era}`,
      });
      return decodeEpochNoResult(result);
    });
  }

  async queryLedgerTip(era: number, options: { timeoutMs?: number } = {}): Promise<N2cChainPoint> {
    return this.withAcquired("tip", async () => {
      const result = await this.lsqQuery(queryCurrentEraGetLedgerTip(era), {
        ...options,
        label: `ledger_tip:${era}`,
      });
      return decodeLedgerTipResult(result);
    });
  }

  /**
   * `queryTimeHandle` (Hydra.Chain.Direct.TimeHandle): query the tip point's
   * slot (genesis -> 0), system start and era history, then build mkTimeHandle.
   */
  async queryTimeHandle(options: { timeoutMs?: number } = {}): Promise<N2cTimeHandle> {
    return this.withAcquired("tip", async () => {
      const tipResult = await this.lsqQuery(queryGetChainPoint(), { ...options, label: "chain_point" });
      const systemStartResult = await this.lsqQuery(queryGetSystemStart(), { ...options, label: "system_start" });
      const eraHistoryResult = await this.lsqQuery(queryGetEraHistory(), { ...options, label: "era_history" });
      const tip = decodeChainPointResult(tipResult);
      const systemStart = decodeSystemStartResult(systemStartResult);
      const eraHistory = decodeEraHistoryResult(eraHistoryResult);
      const currentSlot = tip === "origin" ? 0n : tip.slot;
      return mkN2cTimeHandle(currentSlot, systemStart.posixMs, eraHistory);
    });
  }

  /**
   * Cached time handle factory (`newCachedTimeHandle`): system start is queried
   * once; era history is cached and re-queried when the demanded slot is past
   * the cached horizon.
   */
  cachedTimeHandle(): (slot: bigint | number) => Promise<N2cTimeHandle> {
    return newN2cTimeHandleCache(
      () => this.querySystemStart(),
      () => this.queryEraHistory(),
    );
  }

  // --- LocalTxMonitor -------------------------------------------------------

  async txMonitorAcquire(options: { timeoutMs?: number } = {}): Promise<N2cTxMonitorAcquired> {
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    this.sendFrame(P_LOCAL_TX_MONITOR, encodeTxMonitorAcquire());
    const reply = await this.readFrame(P_LOCAL_TX_MONITOR, timeoutMs);
    const msg = decodeTxMonitorMessage(reply);
    if (msg.kind !== "acquired") {
      throw new N2cProtocolError("invalid_tx_monitor", `expected TxMonitor acquired reply, got ${msg.kind}`);
    }
    this.emit("n2c_monitor_acquire", { slot: msg.slot, ok: true });
    return msg;
  }

  async txMonitorNextTx(options: { timeoutMs?: number } = {}): Promise<N2cTxMonitorReplyNextTx> {
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    this.sendFrame(P_LOCAL_TX_MONITOR, encodeTxMonitorNextTx());
    const reply = await this.readFrame(P_LOCAL_TX_MONITOR, timeoutMs);
    const msg = decodeTxMonitorMessage(reply);
    if (msg.kind !== "replyNextTx") {
      throw new N2cProtocolError("invalid_tx_monitor", `expected ReplyNextTx, got ${msg.kind}`);
    }
    this.emit("n2c_monitor_next_tx", {
      tx_len: msg.txBytes?.length ?? 0,
      era: msg.era,
      ok: true,
    });
    return msg;
  }

  async txMonitorHasTx(txId: Uint8Array, options: { timeoutMs?: number } = {}): Promise<boolean> {
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    this.sendFrame(P_LOCAL_TX_MONITOR, encodeTxMonitorHasTx(txId));
    const reply = await this.readFrame(P_LOCAL_TX_MONITOR, timeoutMs);
    const msg = decodeTxMonitorMessage(reply);
    if (msg.kind !== "replyHasTx") {
      throw new N2cProtocolError("invalid_tx_monitor", `expected ReplyHasTx, got ${msg.kind}`);
    }
    this.emit("n2c_monitor_has_tx", { tx_id: bytesToHex(txId), has: msg.hasTx, ok: true });
    return msg.hasTx;
  }

  async txMonitorGetSizes(options: { timeoutMs?: number } = {}): Promise<N2cTxMonitorReplyGetSizes> {
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    this.sendFrame(P_LOCAL_TX_MONITOR, encodeTxMonitorGetSizes());
    const reply = await this.readFrame(P_LOCAL_TX_MONITOR, timeoutMs);
    const msg = decodeTxMonitorMessage(reply);
    if (msg.kind !== "replyGetSizes") {
      throw new N2cProtocolError("invalid_tx_monitor", `expected ReplyGetSizes, got ${msg.kind}`);
    }
    this.emit("n2c_monitor_get_sizes", {
      capacity: msg.mempoolCapacity,
      size: msg.mempoolSize,
      n_txs: msg.nTxs,
      ok: true,
    });
    return msg;
  }

  async txMonitorRelease(): Promise<void> {
    this.sendFrame(P_LOCAL_TX_MONITOR, encodeTxMonitorRelease());
    this.emit("n2c_monitor_release", { ok: true });
  }

  async txMonitorDone(): Promise<void> {
    this.sendFrame(P_LOCAL_TX_MONITOR, encodeTxMonitorDone());
    this.emit("n2c_monitor_done", { ok: true });
  }

  /** Close the multiplexer and underlying socket. Subsequent reads reject. */
  close(): void {
    this.failConnection(new N2cConnectionError("client_closed", "N2cClient closed"));
    this.mplexer.close({ closeSocket: true });
  }
}

/**
 * Cached TimeHandle factory (`newTimeHandleCache` in TimeHandle.hs): query
 * system start once, cache era history, and re-query it when the demanded slot
 * is past the cached horizon. A freshly queried horizon that still does not
 * cover the slot leaves `currentPointInTime` null so callers see the failure.
 */
export function newN2cTimeHandleCache(
  querySystemStart: () => Promise<N2cSystemStart>,
  queryEraHistory: () => Promise<N2cEraHistory>,
): (slot: bigint | number) => Promise<N2cTimeHandle> {
  let systemStartPromise: Promise<N2cSystemStart> | null = null;
  let eraHistoryPromise: Promise<N2cEraHistory> | null = null;
  return async (slot: bigint | number): Promise<N2cTimeHandle> => {
    const ss = await (systemStartPromise ??= querySystemStart());
    let eh = await (eraHistoryPromise ??= queryEraHistory());
    let handle = mkN2cTimeHandle(slot, ss.posixMs, eh);
    if (handle.currentPointInTime === null) {
      eh = await queryEraHistory();
      eraHistoryPromise = Promise.resolve(eh);
      handle = mkN2cTimeHandle(slot, ss.posixMs, eh);
    }
    return handle;
  };
}

function lsqTargetLabel(target: N2cLsqTarget): string {
  if (target === "tip" || target === "immutable" || target === "origin") return target;
  return `point_${asBigInt(target.slot, "point slot").toString()}`;
}

function openRawSocket(options: N2cClientOptions): N2cTransport {
  if (options.connect !== undefined) return options.connect();
  if (options.socketPath === undefined || options.socketPath === "") {
    throw new N2cError("missing_socket", "N2cClient requires options.socketPath or options.connect");
  }
  // Node's net.Socket.address() is {} for a Unix domain socket; wrapSocket
  // therefore classifies it as node-to-client (N2C) rather than N2N.
  return createConnection({ path: options.socketPath }) as unknown as N2cTransport;
}

// ---------------------------------------------------------------------------
// Smoke runner (used by scripts/n2c-smoke.sh through this module's CLI)
// ---------------------------------------------------------------------------

export interface N2cSmokeOptions {
  readonly socketPath: string;
  readonly networkMagic: number;
  readonly nodeLabel?: string;
  readonly timeoutMs?: number;
  readonly checkWrongMagic?: boolean;
  readonly monitor?: boolean;
  readonly onEvent?: N2cEventSink;
}

export interface N2cSmokeResult {
  readonly ok: boolean;
  readonly nodeLabel: string;
  readonly version: number;
  readonly pparamsFields: number;
  readonly era: number;
  readonly tipSlot: bigint | null;
  readonly tipBlock: bigint | null;
  readonly systemStartPosixMs: bigint;
}

async function openSmokeClient(options: N2cSmokeOptions): Promise<N2cClient> {
  return N2cClient.connect({
    networkMagic: options.networkMagic,
    socketPath: options.socketPath,
    timeoutMs: options.timeoutMs,
    nodeLabel: options.nodeLabel,
    onEvent: options.onEvent,
  });
}

/**
 * Prove handshake + LocalChainSync intersect/next + LocalStateQuery
 * (system start, current era, era history, pparams, genesis, epoch, chain point)
 * against a live node-to-client socket. Optionally probes wrong-magic refusal
 * and LocalTxMonitor.
 */
export async function runN2cSmoke(options: N2cSmokeOptions): Promise<N2cSmokeResult> {
  const label = options.nodeLabel ?? "node";
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const emit = options.onEvent;
  const log = (name: string, fields: Record<string, EventValue> = {}): void => {
    if (emit !== undefined) emit(formatN2cEvent(name, label, fields));
  };
  const client = await openSmokeClient(options);
  try {
    const found = await client.chainSyncFindIntersect(["origin"], { timeoutMs });
    if (!found.found) {
      throw new N2cError("intersect_not_found", "origin point did not intersect the node chain");
    }
    const next = await client.chainSyncRequestNext({ timeoutMs, returnOnAwait: true });
    await client.chainSyncDone();
    log("n2c_smoke_chain_sync", { reply: next.kind, ok: true });

    await client.lsqAcquire("tip", { timeoutMs });
    const sysStartResult = await client.lsqQuery(queryGetSystemStart(), { timeoutMs, label: "system_start" });
    const currentEraResult = await client.lsqQuery(queryGetCurrentEra(), { timeoutMs, label: "current_era" });
    const eraHistoryResult = await client.lsqQuery(queryGetEraHistory(), { timeoutMs, label: "era_history" });
    const systemStart = decodeSystemStartResult(sysStartResult);
    const era = decodeCurrentEraResult(currentEraResult);
    const eraHistory = decodeEraHistoryResult(eraHistoryResult);
    const pparamsResult = await client.lsqQuery(queryCurrentEraGetPParams(era), { timeoutMs, label: "pparams" });
    const pparams = decodeProtocolParametersResult(pparamsResult, era);
    const genesisResult = await client.lsqQuery(queryCurrentEraGetGenesisConfig(era), { timeoutMs, label: "genesis" });
    const genesis = decodeGenesisConfigResult(genesisResult, era);
    const epochResult = await client.lsqQuery(queryCurrentEraGetEpochNo(era), { timeoutMs, label: "epoch_no" });
    const epoch = decodeEpochNoResult(epochResult);
    const tipResult = await client.lsqQuery(queryGetChainPoint(), { timeoutMs, label: "chain_point" });
    const tip = decodeChainPointResult(tipResult);
    const tipSlot = tip === "origin" ? null : tip.slot;
    const timeHandle = mkN2cTimeHandle(tipSlot ?? 0n, systemStart.posixMs, eraHistory);
    log("n2c_smoke_time_handle", {
      slot: tipSlot ?? 0,
      posix_ms: timeHandle.currentPointInTime?.posixMs ?? null,
      horizon: timeHandle.currentPointInTime === null ? false : true,
      ok: true,
    });
    log("n2c_smoke_genesis", {
      network_magic: genesis.networkMagic,
      network_id: genesis.networkId,
      epoch: epoch,
      pparams_fields: pparams.fieldCount,
      ok: true,
    });
    await client.lsqRelease();
    await client.lsqDone();

    if (options.monitor === true) {
      try {
        const mon = await client.txMonitorAcquire({ timeoutMs });
        const sizes = await client.txMonitorGetSizes({ timeoutMs });
        const nextTx = await client.txMonitorNextTx({ timeoutMs });
        await client.txMonitorRelease();
        await client.txMonitorDone();
        log("n2c_smoke_monitor", {
          slot: mon.slot,
          capacity: sizes.mempoolCapacity,
          size: sizes.mempoolSize,
          n_txs: sizes.nTxs,
          next_tx_len: nextTx.txBytes?.length ?? 0,
          ok: true,
        });
      } catch (err) {
        log("n2c_smoke_monitor", {
          ok: false,
          reason: err instanceof N2cError ? err.code : "unknown",
        });
        throw err;
      }
    }

    if (options.checkWrongMagic === true) {
      const wrongMagic = options.networkMagic === 0 ? 1 : options.networkMagic + 1;
      let rejected = false;
      let reason: string | null = null;
      try {
        const other = await N2cClient.connect({
          networkMagic: wrongMagic,
          socketPath: options.socketPath,
          timeoutMs,
          nodeLabel: label,
          onEvent: options.onEvent,
        });
        await other.close();
      } catch (err) {
        rejected = err instanceof N2cHandshakeError;
        reason =
          err instanceof N2cHandshakeError
            ? err.reason
            : err instanceof N2cError
              ? err.code
              : "unknown";
      }
      log("n2c_smoke_wrong_magic", {
        offered_magic: wrongMagic,
        rejected,
        reason: reason ?? null,
        ok: rejected,
      });
      if (!rejected) throw new N2cError("wrong_magic_not_refused", `node did not refuse wrong network magic ${wrongMagic}`);
    }

    const version = client.version ?? 0;
    const tipBlockNo = found.tip.blockNo;
    log("n2c_smoke_done", {
      magic: options.networkMagic,
      version,
      era,
      tip_slot: tipSlot ?? 0,
      tip_block: tipBlockNo,
      queries: 7,
      ok: true,
    });
    await client.close();
    return {
      ok: true,
      nodeLabel: label,
      version,
      pparamsFields: pparams.fieldCount,
      era,
      tipSlot,
      tipBlock: tipBlockNo,
      systemStartPosixMs: systemStart.posixMs,
    };
  } catch (err) {
    await client.close();
    log("n2c_smoke", {
      magic: options.networkMagic,
      ok: false,
      reason:
        err instanceof N2cError
          ? (err instanceof N2cHandshakeError ? err.reason : err.code)
          : "unknown",
    });
    throw err;
  }
}

// ---------------------------------------------------------------------------
// CLI (-smoke): used by scripts/n2c-smoke.sh
// ---------------------------------------------------------------------------

interface SmokeCliArgs {
  readonly smoke: boolean;
  readonly socketPath: string | null;
  readonly magic: number | null;
  readonly nodeLabel: string;
  readonly timeoutMs: number;
  readonly checkWrongMagic: boolean;
  readonly monitor: boolean;
}

function parseSmokeCli(argv: readonly string[]): SmokeCliArgs {
  let smoke = false;
  let socketPath: string | null = null;
  let magic: number | null = null;
  let nodeLabel = "node";
  let timeoutMs = DEFAULT_TIMEOUT_MS;
  let checkWrongMagic = false;
  let monitor = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--smoke") {
      smoke = true;
    } else if (arg === "--socket") {
      socketPath = argv[i + 1] ?? null;
      i += 1;
    } else if (arg === "--magic") {
      const raw = argv[i + 1] ?? null;
      i += 1;
      if (raw === null || !/^[0-9]+$/.test(raw)) {
        throw new N2cError("cli_usage", `--magic requires a non-negative integer, got ${raw ?? "<missing>"}`);
      }
      magic = Number(raw);
    } else if (arg === "--node") {
      nodeLabel = argv[i + 1] ?? "node";
      i += 1;
    } else if (arg === "--timeout-ms") {
      const raw = argv[i + 1] ?? null;
      i += 1;
      if (raw === null || !/^[0-9]+$/.test(raw) || Number(raw) <= 0) {
        throw new N2cError("cli_usage", `--timeout-ms requires a positive integer, got ${raw ?? "<missing>"}`);
      }
      timeoutMs = Number(raw);
    } else if (arg === "--wrong-magic") {
      checkWrongMagic = true;
    } else if (arg === "--monitor") {
      monitor = true;
    } else {
      throw new N2cError("cli_usage", `unknown argument ${arg}`);
    }
  }
  return { smoke, socketPath, magic, nodeLabel, timeoutMs, checkWrongMagic, monitor };
}

async function n2cCliMain(argv: readonly string[]): Promise<void> {
  let args: SmokeCliArgs;
  try {
    args = parseSmokeCli(argv);
  } catch (err) {
    console.error(formatN2cEvent("n2c_smoke", "cli", {
      ok: false,
      reason: err instanceof N2cError ? err.code : "unknown",
    }));
    process.exitCode = 2;
    return;
  }
  if (!args.smoke || args.socketPath === null || args.magic === null) {
    console.error("usage: bun src/chain/direct/n2c.ts --smoke --socket <path> --magic <n> [--node <label>] [--timeout-ms <ms>] [--wrong-magic] [--monitor]");
    process.exitCode = 2;
    return;
  }
  try {
    await runN2cSmoke({
      socketPath: args.socketPath,
      networkMagic: args.magic,
      nodeLabel: args.nodeLabel,
      timeoutMs: args.timeoutMs,
      checkWrongMagic: args.checkWrongMagic,
      monitor: args.monitor,
      onEvent: (line) => console.log(line),
    });
  } catch (err) {
    console.log(
      formatN2cEvent("n2c_smoke", args.nodeLabel, {
        magic: args.magic,
        ok: false,
        reason: err instanceof N2cError ? (err instanceof N2cHandshakeError ? err.reason : err.code) : "unknown",
      }),
    );
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  }
}

if (import.meta.main) {
  void n2cCliMain(process.argv.slice(2));
}
