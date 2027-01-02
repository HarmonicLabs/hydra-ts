/**
 * Slice 38 — Direct N2C client tests.
 *
 * All vectors are fixture protocol messages captured from cardano-node 11.0.1
 * (devnet network magic 42) or pinned encoder vectors; no socket is needed.
 * Fixtures include:
 *  - handshake accept (version 19 / 0x8013, magic 42) and wrong-magic refuse
 *    ("version data mismatch: ... networkMagic = NetworkMagic 42 !/=
 *    NetworkMagic 43"); synthetic accept/refuse vectors for other magic/versions.
 *  - devnet LSQ answers: GetSystemStart, GetCurrentEra, GetInterpreter (era
 *    history), GetCurrentPParams (31 Conway fields), GetGenesisConfig (15
 *    fields), GetEpochNo, GetChainPoint, GetLedgerTip, GetChainBlockNo and the
 *    wrong-era QueryIfCurrent answer ([[5,"Babbage"],[6,"Conway"]]).
 *  - LocalChainSync: IntersectFound/NotFound, AwaitReply, RollForward (#6.24
 *    block bytes + tip), RollBackward, RequestNext/FindIntersect/Done.
 *  - LocalTxSubmission: submit `[0,[era,#6.24(tx)]]`, accept `[1]`, reject
 *    `[2, [[6, []]]]`.
 *  - LocalTxMonitor: acquired [2, slot], ReplyNextTx, ReplyHasTx,
 *    ReplyGetSizes and client request vectors.
 *  - The in-memory FakeSocket drives the real N2cClient/Multiplexer protocol
 *    loop over those fixture messages, proving the handshake, LSQ, ChainSync,
 *    TxSubmit and TxMonitor state machines without a node socket.
 */
import { describe, expect, test } from "bun:test";
import { Cbor, CborArray, CborTag, CborUInt } from "@harmoniclabs/cbor";
import { MiniProtocol, wrapMultiplexerMessage } from "@harmoniclabs/ouroboros-miniprotocols-ts";

import {
  N2cAcquireError,
  N2cClient,
  N2cEraMismatchError,
  N2cError,
  N2cHandshakeError,
  N2cProtocolError,
  N2cTimeoutError,
  type N2cChainPoint,
  type N2cTimeHandle,
  type N2cTransport,
  bytesToHex,
  cborItemEnd,
  chainPointsEqual,
  decodeChainBlockNoResult,
  decodeChainPointResult,
  decodeChainSyncMessage,
  decodeCurrentEraResult,
  decodeEpochNoResult,
  decodeEraHistoryResult,
  decodeGenesisConfigResult,
  decodeHandshakeMessage,
  decodeLedgerTipResult,
  decodeLocalTxSubmitMessage,
  decodeLocalTxSubmitReply,
  decodeLsqMessage,
  decodeLsqResultMessage,
  decodeProtocolParametersResult,
  decodeSystemStartResult,
  decodeTxMonitorMessage,
  encodeChainSyncAwaitReply,
  encodeChainSyncDone,
  encodeChainSyncFindIntersect,
  encodeChainSyncIntersectFound,
  encodeChainSyncIntersectNotFound,
  encodeChainSyncRequestNext,
  encodeChainSyncRollBackward,
  encodeChainSyncRollForward,
  encodeLocalTxSubmit,
  encodeLocalTxSubmitAccept,
  encodeLocalTxSubmitDone,
  encodeLocalTxSubmitReject,
  encodeLsqAcquire,
  encodeLsqDone,
  encodeLsqQuery,
  encodeLsqRelease,
  encodeN2cProposeVersions,
  encodeTxMonitorAcquire,
  encodeTxMonitorAcquiredReply,
  encodeTxMonitorDone,
  encodeTxMonitorGetSizes,
  encodeTxMonitorHasTx,
  encodeTxMonitorNextTx,
  encodeTxMonitorRelease,
  encodeTxMonitorReplyGetSizes,
  encodeTxMonitorReplyHasTx,
  encodeTxMonitorReplyNextTx,
  genesisToChainGenesis,
  hexToBytes,
  mkN2cTimeHandle,
  negotiateHandshakeResponse,
  newN2cTimeHandleCache,
  n2cExtendedVersion,
  n2cPlainVersion,
  posixMsToSlot,
  queryCurrentEraGetEpochNo,
  queryCurrentEraGetGenesisConfig,
  queryCurrentEraGetLedgerTip,
  queryCurrentEraGetPParams,
  queryGetChainBlockNo,
  queryGetChainPoint,
  queryGetCurrentEra,
  queryGetEraHistory,
  queryGetSystemStart,
  slotToPosixMs,
  slotToWallclock,
  wallclockToSlot,
  type N2cEraHistory,
} from "../src/chain/direct/n2c.ts";

const fromHex = (hex: string): Uint8Array => hexToBytes(hex);
const toHex = (bytes: Uint8Array): string => bytesToHex(bytes);

// ---------------------------------------------------------------------------
// Fixture protocol message constants
// ---------------------------------------------------------------------------

const HEX_PROPOSE_42 =
  "8200a419801082182af419801182182af419801282182af419801382182af4";

const HEX_ACCEPT_42 = "830119801382182af4"; // [1, 0x8013, [42, false]]
const HEX_ACCEPT_WRONG_MAGIC = "8301198013821801f4"; // [1, 0x8013, [1, false]]
const HEX_REFUSE_MAGIC_42_VS_43 =
  "8202830219801378a976657273696f6e2064617461206d69736d617463683a204e6f6465546f436c69656e7456657273696f6e44617461207b6e6574776f726b4d61676963203d204e6574776f726b4d616769632034322c207175657279203d2046616c73657d202f3d204e6f6465546f436c69656e7456657273696f6e44617461207b6e6574776f726b4d61676963203d204e6574776f726b4d616769632034332c207175657279203d2046616c73657d";
const HEX_REFUSE_VERSION_MISMATCH = "8202820082198010198011"; // [2, [0, [0x8010, 0x8011]]]

const HEX_SYSTEM_START =
  "8204831907ea19016d1b001d151fa621a000"; // [4, [2026, 365, 8186000000000000]]
const HEX_CURRENT_ERA = "820406"; // [4, 6]
const HEX_ERA_HISTORY =
  "82049f8383000000830000008419546018fa83001910e081001910e0838300000083000000840518648300191950810019195083830000008300000084051864830019195081001919508383000000830000008405186483001919508100191950838300000083000000840518648300191950810019195083830000008300000084051864830019195081001919508383000000831b0114294c0200c8001a000bdc6d1a00025f498405186483001919508100191950ff";
const HEX_CHAIN_POINT =
  "8204821a000bc31c5820a8733e000c8463207a7f00edd94a43d2af875c7ee18d16fd9a39b1d144e32f49";
const HEX_CHAIN_BLOCK_NO = "820482011a000bbef7"; // [4, [1, 769783]]
const HEX_EPOCH_NO = "82048100"; // [4, [0]]
const HEX_LEDGER_TIP =
  "820481821a000bc31c5820a8733e000c8463207a7f00edd94a43d2af875c7ee18d16fd9a39b1d144e32f49";
const HEX_WRONG_ERA =
  "82048282056742616262616765820666436f6e776179"; // [4, [[5,Babbage],[6,Conway]]]
const HEX_ACQUIRE_FAIL_NOT_ON_CHAIN = "820201"; // [2, 1] pointNotOnChain

const HEX_PPARAMS =
  "820481981f182c1a00025ef51a0001000019400019044c0000121864d81e820001d81e82010ad81e82010a820b00001910d6a2009f1a0003236119032c01011903e819023b00011903e8195e7104011903e818201a0001ca761928eb041959d818641959d818641959d818641959d818641959d818641959d81864186418641959d81864194c5118201a0002acfa182019b551041a000363151901ff00011a00015c3518201a000797751936f404021a0002ff941a0006ea7818dc0001011903e8196ff604021a0003bd081a00034ec5183e011a00102e0f19312a011a00032e801901a5011a0002da781903e819cf06011a00013a34182019a8f118201903e818201a00013aac0119e143041903e80a1a00030219189c011a00030219189c011a0003207c1901d9011a000330001901ff0119ccf3182019fd40182019ffd5182019581e18201940b318201a00012adf18201a0002ff941a0006ea7818dc0001011a00010f92192da7000119eabb18201a0002ff941a0006ea7818dc0001011a0002ff941a0006ea7818dc0001011a000c504e197712041a001d6af61a0001425b041a00040c660004001a00014fab18201a0003236119032c010119a0de18201a00033d7618201979f41820197fb8182019a95d1820197df718201995aa18201a0374f693194a1f0aff029f1a000189b41901a401011903e818ad00011903e819ea350401192baf18201a000312591920a404193e801864193e801864193e801864193e801864193e801864193e80186418641864193e8018641a000170a718201a00020782182019f016041a0001194a18b2000119568718201a0001643519030104021a00014f581a0001e143191c893903831906b419022518391a00014f580001011903e819a7a90402195fe419733a1826011a000db464196a8f0119ca3f19022e011999101903e819ecb2011a00022a4718201a000144ce1820193bc318201a0001291101193371041956540a197147184a01197147184a0119a9151902280119aecd19021d0119843c18201a00010a9618201a00011aaa1820191c4b1820191cdf1820192d1a18201a00014f581a0001e143191c893903831906b419022518391a00014f5800011a0001614219020700011a000122c118201a00014f581a0001e143191c893903831906b419022518391a00014f580001011a00014f581a0001e143191c893903831906b419022518391a00014f5800011a000e94721a0003414000021a0004213c19583c041a00163cad19fc3604194ff30104001a00022aa818201a000189b41901a401011a00013eff182019e86a1820194eae182019600c1820195108182019654d182019602f18201a0290f1e70a1a032e93af1937fd0a1a0298e40b1966c40a193e801864193e8018641a000eaf1f121a002a6e06061a0006be98011a0321aac7190eac121a00041699121a048e466e1922a4121a0327ec9a121a001e743c18241a0031410f0c1a000dbf9e011a09f2f6d31910d318241a0004578218241a096e44021967b518241a0473cee818241a13e62472011a0f23d40118481a00212c5618481a0022814619fc3b041a00032b00192076041a0013be0419702c183f00011a000f59d919aa6718fb0001ff82d81e82190241192710d81e821902d11a00989680821a00d59f801b00000002540be400821a03b20b801b00000009502f900019138818960385d81e8218331864d81e8218331864d81e8218331864d81e8218331864d81e82183318648ad81e8218431864d81e8218431864d81e820305d81e820304d81e820305d81e8218431864d81e8218431864d81e8218431864d81e820304d81e8218431864071892061b000000174876e8001a1dcd650014d81e820f01";

const HEX_GENESIS =
  "8204818f831907ea19016d1b001d151fa621a000182a00820101190870051a0001fa40183c1a000186a0021b000001d1a94a200092182c1a00025ef51a0001000019400019044c0000121864d81e820001d81e82010ad81e82010ad81e82000181000b000000a0a082a0a0";

// LocalChainSync fixture vectors (point slot 5, hash deadbeef, tip block 7).
const HEX_CS_FIND_ORIGIN = "82048180";
const HEX_CS_FIND_POINT = "820481820544deadbeef";
const HEX_CS_REQUEST_NEXT = "8100";
const HEX_CS_DONE = "8107";
const HEX_CS_AWAIT_REPLY = "8101";
const HEX_CS_INTERSECT_FOUND = "83058082820544deadbeef07";
const HEX_CS_INTERSECT_NOT_FOUND = "820682820544deadbeef07";
const HEX_CS_ROLL_FORWARD = "8302d81844deadbeef82820544deadbeef07";
const HEX_CS_ROLL_BACKWARD = "83038082820544deadbeef07";

// LocalTxSubmission fixture vectors.
const HEX_TX_SUBMIT_DEADBEEF = "82008206d81844deadbeef";
const HEX_TX_ACCEPT = "8101";
const HEX_TX_REJECT = "820281820680"; // [2, [[6, []]]]

// LocalTxMonitor fixture vectors.
const HEX_MON_ACQUIRED = "82021a000bc31d"; // [2, 770845]
const HEX_MON_SIZES = "820a831a0001f8000000"; // [10, [129024, 0, 0]]
const HEX_MON_NEXT_TX_NONE = "8106";
const HEX_MON_NEXT_TX = "82068206d81844deadbeef"; // [6, [6, #6.24(deadbeef)]]

// ---------------------------------------------------------------------------
// Fake in-memory node-to-client transport
// ---------------------------------------------------------------------------

class FakeEmitter {
  private readonly listeners = new Map<string, Array<(...args: any[]) => void>>();

  on(event: string, listener: (...args: any[]) => void): this {
    const list = this.listeners.get(event);
    if (list === undefined) this.listeners.set(event, [listener]);
    else list.push(listener);
    return this;
  }

  removeListener(event: string, listener: (...args: any[]) => void): this {
    const list = this.listeners.get(event);
    if (list !== undefined) {
      const idx = list.indexOf(listener);
      if (idx >= 0) list.splice(idx, 1);
    }
    return this;
  }

  protected emitLocal(event: string, ...args: any[]): void {
    const list = this.listeners.get(event);
    if (list === undefined) return;
    for (const listener of [...list]) listener(...args);
  }
}

class FakeSocket extends FakeEmitter implements N2cTransport {
  destroyed = false;
  connecting = false;
  pending = false;
  onFrame: (proto: number, payload: Uint8Array) => void = () => undefined;

  address(): unknown {
    return {};
  }

  write(buffer: Uint8Array | string, ..._args: any[]): unknown {
    if (typeof buffer === "string") throw new Error("FakeSocket: expected binary mux frame");
    if (buffer.length < 8) throw new Error("FakeSocket: short mux header");
    const dv = new DataView(buffer.buffer, buffer.byteOffset, 8);
    const proto = dv.getUint16(4) & 0x7fff;
    const length = dv.getUint16(6);
    const payload = buffer.slice(8, 8 + length);
    this.onFrame(proto, payload);
    return true;
  }

  end(..._args: any[]): unknown {
    this.destroyed = true;
    return this;
  }

  sendFromServer(proto: MiniProtocol, payload: Uint8Array): void {
    const frame = wrapMultiplexerMessage(payload, { protocol: proto, hasAgency: false });
    this.emitLocal("data", frame);
  }

  closeFromServer(): void {
    this.destroyed = true;
    this.emitLocal("close", false);
  }
}

const P_HANDSHAKE = MiniProtocol.Handshake;
const P_CHAIN_SYNC = MiniProtocol.LocalChainSync;
const P_TX_SUBMIT = MiniProtocol.LocalTxSubmission;
const P_LSQ = MiniProtocol.LocalStateQuery;
const P_TX_MONITOR = MiniProtocol.LocalTxMonitor;

const TIP_5_DEADBEEF = {
  point: { slot: 5n, hash: fromHex("deadbeef") } as const,
  blockNo: 7n,
};

// Pinned query message hex keys -> node fixture answers (body of MsgResult [4, r]).
const LSQ_QUERY_FIXTURES: ReadonlyMap<string, Uint8Array> = new Map([
  ["82038101", fromHex(HEX_SYSTEM_START)],
  ["82038102", fromHex(HEX_CHAIN_BLOCK_NO)],
  ["82038103", fromHex(HEX_CHAIN_POINT)],
  ["8203820082028101", fromHex(HEX_CURRENT_ERA)],
  ["8203820082028100", fromHex(HEX_ERA_HISTORY)],
  ["82038200820082068103", fromHex(HEX_PPARAMS)],
  ["8203820082008206810b", fromHex(HEX_GENESIS)],
  ["82038200820082068101", fromHex(HEX_EPOCH_NO)],
  ["82038200820082068100", fromHex(HEX_LEDGER_TIP)],
  ["82038200820082058103", fromHex(HEX_WRONG_ERA)],
]);

// ---------------------------------------------------------------------------
// Handshake
// ---------------------------------------------------------------------------

describe("N2C handshake", () => {
  test("encodeN2cProposeVersions emits extended N2C version keys and VersionData", () => {
    expect(toHex(encodeN2cProposeVersions(42))).toBe(HEX_PROPOSE_42);
    const msg = decodeHandshakeMessage(encodeN2cProposeVersions(42));
    expect(msg.kind).toBe("propose");
    if (msg.kind !== "propose") throw new Error("expected propose");
    expect(msg.versions.map((v) => v.version)).toEqual([16, 17, 18, 19]);
    expect(msg.versions.map((v) => v.extendedVersion)).toEqual([
      0x8010, 0x8011, 0x8012, 0x8013,
    ]);
    expect(msg.versions.every((v) => v.networkMagic === 42 && v.query === false)).toBe(true);
  });

  test("n2cExtendedVersion / n2cPlainVersion round-trip", () => {
    for (const v of [16, 17, 18, 19, 23]) {
      expect(n2cPlainVersion(n2cExtendedVersion(v))).toBe(v);
    }
    // Plain wire version without the direction bit is still decoded.
    expect(n2cPlainVersion(19)).toBe(19);
  });

  test("accept fixture [1, 0x8013, [42, false]] negotiates version 19 / magic 42", () => {
    const msg = decodeHandshakeMessage(fromHex(HEX_ACCEPT_42));
    expect(msg.kind).toBe("accept");
    if (msg.kind !== "accept") throw new Error("expected accept");
    expect(msg.version).toBe(19);
    expect(msg.extendedVersion).toBe(0x8013);
    expect(msg.networkMagic).toBe(42);
    expect(msg.query).toBe(false);

    const accepted = negotiateHandshakeResponse(fromHex(HEX_ACCEPT_42), {
      expectedMagic: 42,
      offeredVersions: [16, 17, 18, 19],
    });
    expect(accepted.kind).toBe("accepted");
    expect(accepted.version).toBe(19);
    expect(accepted.extendedVersion).toBe(0x8013);
    expect(accepted.networkMagic).toBe(42);
  });

  test("handshake rejects wrong network magic in an accept fixture", () => {
    let err: unknown;
    try {
      negotiateHandshakeResponse(fromHex(HEX_ACCEPT_WRONG_MAGIC), { expectedMagic: 42 });
      throw new Error("expected rejection");
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(N2cHandshakeError);
    expect((err as N2cHandshakeError).code).toBe("handshake_failed");
    expect((err as N2cHandshakeError).reason).toBe("network_magic");
    expect((err as N2cHandshakeError).message).toContain("expected 42");
  });

  test("handshake rejects wrong network magic in the captured RefuseReasonRefuse fixture", () => {
    const msg = decodeHandshakeMessage(fromHex(HEX_REFUSE_MAGIC_42_VS_43));
    expect(msg.kind).toBe("refuse");
    if (msg.kind !== "refuse") throw new Error("expected refuse");
    expect(msg.refuseKind).toBe("refused");
    expect(msg.errorMessage).toContain("version data mismatch");
    expect(msg.errorMessage).toContain("NetworkMagic 42");
    expect(msg.errorMessage).toContain("NetworkMagic 43");

    let err: unknown;
    try {
      negotiateHandshakeResponse(fromHex(HEX_REFUSE_MAGIC_42_VS_43), {
        expectedMagic: 43,
        offeredVersions: [16, 17, 18, 19],
      });
      throw new Error("expected rejection");
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(N2cHandshakeError);
    expect((err as N2cHandshakeError).reason).toBe("network_magic");
    expect((err as N2cHandshakeError).errorMessage).toContain("version data mismatch");
  });

  test("handshake decodes RefuseReasonVersionMismatch with valid versions", () => {
    const msg = decodeHandshakeMessage(fromHex(HEX_REFUSE_VERSION_MISMATCH));
    expect(msg.kind).toBe("refuse");
    if (msg.kind !== "refuse") throw new Error("expected refuse");
    expect(msg.refuseKind).toBe("version_mismatch");
    expect(msg.validVersions).toEqual([16, 17]);

    let err: unknown;
    try {
      negotiateHandshakeResponse(fromHex(HEX_REFUSE_VERSION_MISMATCH), { expectedMagic: 42 });
      throw new Error("expected rejection");
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(N2cHandshakeError);
    expect((err as N2cHandshakeError).reason).toBe("version_mismatch");
    expect((err as N2cHandshakeError).validVersions).toEqual([16, 17]);
  });

  test("negotiate rejects a version that was not offered", () => {
    let err: unknown;
    try {
      negotiateHandshakeResponse(fromHex(HEX_ACCEPT_42), {
        expectedMagic: 42,
        offeredVersions: [16, 17, 18],
      });
      throw new Error("expected rejection");
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(N2cHandshakeError);
    expect((err as N2cHandshakeError).reason).toBe("version_not_offered");
  });
});

// ---------------------------------------------------------------------------
// ChainSync vectors
// ---------------------------------------------------------------------------

describe("LocalChainSync codecs (protocol 5)", () => {
  test("client encoders match pinned vectors", () => {
    expect(toHex(encodeChainSyncFindIntersect(["origin"]))).toBe(HEX_CS_FIND_ORIGIN);
    expect(toHex(encodeChainSyncFindIntersect([{ slot: 5, hash: "deadbeef" }]))).toBe(HEX_CS_FIND_POINT);
    expect(toHex(encodeChainSyncRequestNext())).toBe(HEX_CS_REQUEST_NEXT);
    expect(toHex(encodeChainSyncDone())).toBe(HEX_CS_DONE);
    expect(toHex(encodeChainSyncAwaitReply())).toBe(HEX_CS_AWAIT_REPLY);
  });

  test("server fixture encoders match pinned vectors and decode back", () => {
    expect(toHex(encodeChainSyncIntersectFound("origin", TIP_5_DEADBEEF))).toBe(
      HEX_CS_INTERSECT_FOUND,
    );
    expect(toHex(encodeChainSyncIntersectNotFound(TIP_5_DEADBEEF))).toBe(
      HEX_CS_INTERSECT_NOT_FOUND,
    );
    expect(toHex(encodeChainSyncRollForward(fromHex("deadbeef"), TIP_5_DEADBEEF))).toBe(
      HEX_CS_ROLL_FORWARD,
    );
    expect(toHex(encodeChainSyncRollBackward("origin", TIP_5_DEADBEEF))).toBe(
      HEX_CS_ROLL_BACKWARD,
    );

    const found = decodeChainSyncMessage(fromHex(HEX_CS_INTERSECT_FOUND));
    expect(found.kind).toBe("intersectFound");
    if (found.kind !== "intersectFound") throw new Error("expected intersectFound");
    expect(found.point).toBe("origin");
    expect(chainPointsEqual(found.tip.point, TIP_5_DEADBEEF.point)).toBe(true);
    expect(found.tip.blockNo).toBe(7n);

    const notFound = decodeChainSyncMessage(fromHex(HEX_CS_INTERSECT_NOT_FOUND));
    expect(notFound.kind).toBe("intersectNotFound");
    if (notFound.kind !== "intersectNotFound") throw new Error("expected intersectNotFound");
    expect(notFound.tip.blockNo).toBe(7n);

    const rollForward = decodeChainSyncMessage(fromHex(HEX_CS_ROLL_FORWARD));
    expect(rollForward.kind).toBe("rollForward");
    if (rollForward.kind !== "rollForward") throw new Error("expected rollForward");
    expect(toHex(rollForward.blockBytes ?? new Uint8Array())).toBe("deadbeef");
    expect(rollForward.blockCbor).toBeInstanceOf(CborTag);
    expect(rollForward.tip.blockNo).toBe(7n);

    const rollBackward = decodeChainSyncMessage(fromHex(HEX_CS_ROLL_BACKWARD));
    expect(rollBackward.kind).toBe("rollBackward");
    if (rollBackward.kind !== "rollBackward") throw new Error("expected rollBackward");
    expect(rollBackward.point).toBe("origin");
    expect(rollBackward.tip.blockNo).toBe(7n);
  });

  test("AwaitReply, RequestNext, Done, FindIntersect decode from fixtures", () => {
    expect(decodeChainSyncMessage(fromHex(HEX_CS_AWAIT_REPLY)).kind).toBe("awaitReply");
    expect(decodeChainSyncMessage(fromHex(HEX_CS_REQUEST_NEXT)).kind).toBe("requestNext");
    expect(decodeChainSyncMessage(fromHex(HEX_CS_DONE)).kind).toBe("done");

    const findOrigin = decodeChainSyncMessage(fromHex(HEX_CS_FIND_ORIGIN));
    expect(findOrigin.kind).toBe("findIntersect");
    if (findOrigin.kind !== "findIntersect") throw new Error("expected findIntersect");
    expect(findOrigin.points).toEqual(["origin"]);

    const findPoint = decodeChainSyncMessage(fromHex(HEX_CS_FIND_POINT));
    expect(findPoint.kind).toBe("findIntersect");
    if (findPoint.kind !== "findIntersect") throw new Error("expected findIntersect");
    const point = findPoint.points[0];
    expect(point).not.toBeUndefined();
    if (point === undefined || point === "origin") throw new Error("expected real point");
    expect(point.slot).toBe(5n);
    expect(toHex(point.hash)).toBe("deadbeef");
  });
});

// ---------------------------------------------------------------------------
// LocalTxSubmission vectors
// ---------------------------------------------------------------------------

describe("LocalTxSubmission codecs (protocol 6)", () => {
  test("submit encoding matches pinned vector and decodes back", () => {
    const bytes = encodeLocalTxSubmit(fromHex("deadbeef"), 6);
    expect(toHex(bytes)).toBe(HEX_TX_SUBMIT_DEADBEEF);
    const msg = decodeLocalTxSubmitMessage(bytes);
    expect(msg.kind).toBe("submit");
    if (msg.kind !== "submit") throw new Error("expected submit");
    expect(msg.era).toBe(6);
    expect(toHex(msg.txBytes)).toBe("deadbeef");
  });

  test("accept/reject replies match pinned vectors and decode ergo responses", () => {
    expect(toHex(encodeLocalTxSubmitAccept())).toBe(HEX_TX_ACCEPT);
    expect(toHex(encodeLocalTxSubmitDone())).toBe("8103");
    expect(
      toHex(
        encodeLocalTxSubmitReject(
          new CborArray([new CborArray([new CborUInt(6n), new CborArray([])])]),
        ),
      ),
    ).toBe(HEX_TX_REJECT);

    const accepted = decodeLocalTxSubmitReply(fromHex(HEX_TX_ACCEPT));
    expect(accepted).toEqual({ ok: true, status: "accepted", eraError: null });

    const rejected = decodeLocalTxSubmitReply(fromHex(HEX_TX_REJECT));
    expect(rejected.ok).toBe(false);
    expect(rejected.status).toBe("rejected");
    if (rejected.ok) throw new Error("expected rejected");
    expect(toHex(Cbor.encode(rejected.eraError))).toBe("81820680");
  });
});

// ---------------------------------------------------------------------------
// LocalStateQuery codecs and fixture decoding
// ---------------------------------------------------------------------------

describe("LocalStateQuery codecs (protocol 7)", () => {
  test("acquire/reacquire/release/done vectors", () => {
    expect(toHex(encodeLsqAcquire("tip"))).toBe("8108");
    expect(toHex(encodeLsqAcquire("tip", { reAcquire: true }))).toBe("8109");
    expect(toHex(encodeLsqAcquire("immutable"))).toBe("810a");
    expect(toHex(encodeLsqAcquire("immutable", { reAcquire: true }))).toBe("810b");
    expect(toHex(encodeLsqAcquire("origin"))).toBe("820080");
    expect(toHex(encodeLsqAcquire({ slot: 5, hash: "deadbeef" }))).toBe("8200820544deadbeef");
    expect(toHex(encodeLsqAcquire({ slot: 5, hash: "deadbeef" }, { reAcquire: true }))).toBe(
      "8206820544deadbeef",
    );
    expect(toHex(encodeLsqRelease())).toBe("8105");
    expect(toHex(encodeLsqDone())).toBe("8107");
  });

  test("query builders match pinned cardano-node query wire vectors", () => {
    expect(toHex(encodeLsqQuery(queryGetSystemStart()))).toBe("82038101");
    expect(toHex(encodeLsqQuery(queryGetChainBlockNo()))).toBe("82038102");
    expect(toHex(encodeLsqQuery(queryGetChainPoint()))).toBe("82038103");
    expect(toHex(encodeLsqQuery(queryGetCurrentEra()))).toBe("8203820082028101");
    expect(toHex(encodeLsqQuery(queryGetEraHistory()))).toBe("8203820082028100");
    expect(toHex(encodeLsqQuery(queryCurrentEraGetPParams(6)))).toBe(
      "82038200820082068103",
    );
    expect(toHex(encodeLsqQuery(queryCurrentEraGetGenesisConfig(6)))).toBe(
      "8203820082008206810b",
    );
    expect(toHex(encodeLsqQuery(queryCurrentEraGetEpochNo(6)))).toBe(
      "82038200820082068101",
    );
    expect(toHex(encodeLsqQuery(queryCurrentEraGetLedgerTip(6)))).toBe(
      "82038200820082068100",
    );
  });

  test("decodeLsqMessage handles acquire/query/release/done/acquired/failure/result vectors", () => {
    const tip = decodeLsqMessage(fromHex("8108"));
    expect(tip).toEqual({ kind: "acquire", target: "tip", reAcquire: false });
    const reAcq = decodeLsqMessage(fromHex("8206820544deadbeef"));
    expect(reAcq.kind).toBe("acquire");
    if (reAcq.kind !== "acquire") throw new Error("expected acquire");
    expect(reAcq.reAcquire).toBe(true);
    if (reAcq.target === "origin" || reAcq.target === "tip" || reAcq.target === "immutable") {
      throw new Error("expected real point target");
    }
    expect(reAcq.target.slot).toBe(5n);
    if (typeof reAcq.target.hash === "string") {
      expect(reAcq.target.hash).toBe("deadbeef");
    } else {
      expect(toHex(reAcq.target.hash)).toBe("deadbeef");
    }

    expect(decodeLsqMessage(fromHex("8105"))).toEqual({ kind: "release" });
    expect(decodeLsqMessage(fromHex("8107"))).toEqual({ kind: "done" });
    expect(decodeLsqMessage(fromHex("8101"))).toEqual({ kind: "acquired" });

    const queryMsg = decodeLsqMessage(fromHex("82038101"));
    expect(queryMsg.kind).toBe("query");
    expect(decodeLsqMessage(fromHex(HEX_ACQUIRE_FAIL_NOT_ON_CHAIN))).toEqual({
      kind: "failure",
      reason: "point_not_on_chain",
      reasonCode: 1,
    });
  });

  test("acquire failure PointTooOld [2, 0] and PointNotOnChain [2, 1] decode", () => {
    expect(decodeLsqMessage(fromHex("820200"))).toEqual({
      kind: "failure",
      reason: "point_too_old",
      reasonCode: 0,
    });
    expect(decodeLsqMessage(fromHex(HEX_ACQUIRE_FAIL_NOT_ON_CHAIN))).toEqual({
      kind: "failure",
      reason: "point_not_on_chain",
      reasonCode: 1,
    });
    // The live devnet capture for an off-chain point was 82 02 01.
    let err: unknown;
    try {
      throw new N2cAcquireError("point_not_on_chain", 1);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(N2cAcquireError);
    expect((err as N2cAcquireError).reason).toBe("point_not_on_chain");
  });

  test("GetCurrentEra fixture [4, 6] decodes era 6", () => {
    const result = decodeLsqResultMessage(fromHex(HEX_CURRENT_ERA));
    expect(decodeCurrentEraResult(result)).toBe(6);
  });

  test("GetSystemStart fixture decodes 2026-12-31T02:16:26Z", () => {
    const result = decodeLsqResultMessage(fromHex(HEX_SYSTEM_START));
    const ss = decodeSystemStartResult(result);
    expect(ss.year).toBe(2026);
    expect(ss.dayOfYear).toBe(365);
    expect(ss.picos).toBe(8_186_000_000_000_000n);
    expect(ss.posixMs).toBe(1_798_683_386_000n);
    expect(new Date(Number(ss.posixMs)).toISOString()).toBe("2026-12-31T02:16:26.000Z");
  });

  test("GetChainPoint / GetLedgerTip fixtures decode slot 770844 + block hash", () => {
    const hashHex = "a8733e000c8463207a7f00edd94a43d2af875c7ee18d16fd9a39b1d144e32f49";
    const point = decodeChainPointResult(decodeLsqResultMessage(fromHex(HEX_CHAIN_POINT)));
    if (point === "origin") throw new Error("expected real point");
    expect(point.slot).toBe(770844n);
    expect(toHex(point.hash)).toBe(hashHex);

    const ledgerTip = decodeLedgerTipResult(decodeLsqResultMessage(fromHex(HEX_LEDGER_TIP)));
    if (ledgerTip === "origin") throw new Error("expected real point");
    expect(ledgerTip.slot).toBe(770844n);
    expect(toHex(ledgerTip.hash)).toBe(hashHex);
  });

  test("GetChainBlockNo / GetEpochNo fixtures decode", () => {
    expect(decodeChainBlockNoResult(decodeLsqResultMessage(fromHex(HEX_CHAIN_BLOCK_NO)))).toBe(
      769783n,
    );
    expect(decodeEpochNoResult(decodeLsqResultMessage(fromHex(HEX_EPOCH_NO)))).toBe(0n);
  });

  test("wrong-era QueryIfCurrent answer raises N2cEraMismatchError (Babbage vs Conway)", () => {
    const result = decodeLsqResultMessage(fromHex(HEX_WRONG_ERA));
    let err: unknown;
    try {
      decodeProtocolParametersResult(result, 5);
      throw new Error("expected era mismatch");
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(N2cEraMismatchError);
    const mismatch = err as N2cEraMismatchError;
    expect(mismatch.code).toBe("era_mismatch");
    expect(mismatch.requestedEra).toBe(5);
    expect(mismatch.requestedEraName).toBe("Babbage");
    expect(mismatch.currentEra).toBe(6);
    expect(mismatch.currentEraName).toBe("Conway");
  });
});

describe("LSQ fixture decoding: pparams / genesis / era history", () => {
  test("devnet Conway pparams (31 fields) decode via cardano-ledger-ts", () => {
    const result = decodeLsqResultMessage(fromHex(HEX_PPARAMS));
    const pp = decodeProtocolParametersResult(result, 6);
    expect(pp.era).toBe(6);
    expect(pp.fieldCount).toBe(31);
    expect(pp.dijkstraExtra).toEqual([]);
    expect(pp.protocolVersion).toEqual({ major: 11n, minor: 0n });
    expect(pp.params.txFeePerByte).toBe(44n);
    expect(pp.params.txFeeFixed).toBe(155381n);
    expect(pp.params.maxBlockBodySize).toBe(65536n);
    expect(pp.params.maxTxSize).toBe(16384n);
    expect(pp.params.utxoCostPerByte).toBe(4310n);
    expect(pp.params.stakeAddressDeposit).toBe(0n);
    expect(pp.params.stakePoolDeposit).toBe(0n);
    expect(pp.params.poolRetireMaxEpoch).toBe(18n);
    expect(pp.params.stakePoolTargetNum).toBe(100n);
    const maxTxEx = pp.params.maxTxExecutionUnits as unknown as { cpu: bigint; mem: bigint };
    expect(maxTxEx.mem).toBe(14_000_000n);
    expect(maxTxEx.cpu).toBe(10_000_000_000n);
    expect(pp.params.costModels).toBeDefined();
    const costModels = pp.params.costModels as unknown as Record<string, unknown>;
    expect(costModels["PlutusScriptV1"]).toBeDefined();
    expect(costModels["PlutusScriptV3"]).toBeDefined();
    expect(
      (costModels["PlutusScriptV1"] as Record<string, unknown> | undefined)?.[
        "addInteger-cpu-arguments-intercept"
      ],
    ).toBe(205665n);
  });

  test("Dijkstra-shaped pparams (31 Conway + 23 extra fields = 54) keep extra fields", () => {
    const raw = decodeLsqResultMessage(fromHex(HEX_PPARAMS));
    const list31 = (raw as CborArray).array[0] as CborArray;
    const fields54 = new CborArray([
      ...list31.array,
      ...Array.from({ length: 23 }, (_, i) => new CborUInt(BigInt(1000 + i))),
    ]);
    const wrapped = new CborArray([fields54]); // Right r = [r]
    const pp = decodeProtocolParametersResult(wrapped, 7);
    expect(pp.era).toBe(7);
    expect(pp.fieldCount).toBe(54);
    expect(pp.params.txFeePerByte).toBe(44n);
    expect(pp.dijkstraExtra).toHaveLength(23);
    expect(pp.dijkstraExtra[0]).toBeInstanceOf(CborUInt);
    expect((pp.dijkstraExtra[0] as CborUInt).num).toBe(1000n);
  });

  test("devnet getGenesisConfig fixture (15 fields) decodes all typed fields", () => {
    const result = decodeLsqResultMessage(fromHex(HEX_GENESIS));
    const gen = decodeGenesisConfigResult(result, 6);
    expect(gen.era).toBe(6);
    expect(gen.rawFields).toHaveLength(15);
    expect(gen.systemStartPosixMs).toBe(1_798_683_386_000n);
    expect(gen.systemStart.year).toBe(2026);
    expect(gen.networkMagic).toBe(42n);
    expect(gen.networkId).toBe(0);
    expect(gen.activeSlotsCoeff).toEqual({ num: 1n, den: 1n });
    expect(gen.securityParam).toBe(2160n);
    expect(gen.epochLength).toBe(5n);
    expect(gen.slotsPerKESPeriod).toBe(129600n);
    expect(gen.maxKESEvolutions).toBe(60n);
    // genesis slotLength is in microseconds (100000us -> 100ms)
    expect(gen.slotLengthMs).toBe(100n);
    expect(gen.updateQuorum).toBe(2n);
    expect(gen.maxLovelaceSupply).toBe(2_000_000_000_000n);

    const pp = gen.protocolParams;
    expect(pp.minFeeA).toBe(44n);
    expect(pp.minFeeB).toBe(155381n);
    expect(pp.maxBlockBodySize).toBe(65536n);
    expect(pp.maxTxSize).toBe(16384n);
    expect(pp.maxBlockHeaderSize).toBe(1100n);
    expect(pp.keyDeposit).toBe(0n);
    expect(pp.poolDeposit).toBe(0n);
    expect(pp.eMax).toBe(18n);
    expect(pp.nOpt).toBe(100n);
    expect(pp.a0).toEqual({ num: 0n, den: 1n });
    expect(pp.rho).toEqual({ num: 1n, den: 10n });
    expect(pp.tau).toEqual({ num: 1n, den: 10n });
    expect(pp.decentralisationParam).toEqual({ num: 0n, den: 1n });
    expect(pp.protocolVersion).toEqual({ major: 11n, minor: 0n });
    expect(pp.minUtxoValue).toBe(0n);
    expect(pp.minPoolCost).toBe(0n);
    // NeutralNonce [0]
    expect(toHex(Cbor.encode(pp.extraEntropy))).toBe("8100");

    const chainGenesis = genesisToChainGenesis(gen);
    expect(chainGenesis).toEqual({
      systemStartPosixMs: 1_798_683_386_000n,
      slotLengthMs: 100n,
      startSlotNo: 0n,
      networkMagic: 42n,
    });
  });

  test("genesis decoder also accepts the nested protocol-version shape (17 protocol-param fields)", () => {
    const result = decodeLsqResultMessage(fromHex(HEX_GENESIS));
    const outer = (result as CborArray).array[0] as CborArray;
    const f = [...outer.array];
    const pp18 = (f[11] as CborArray).array;
    // Rebuild protocolParams as 17 fields: fields 0..13, nested [major, minor],
    // minUTxOValue, minPoolCost (Gerolamo's genesis writer shape).
    const nested = new CborArray([
      ...pp18.slice(0, 14),
      new CborArray([pp18[14]!, pp18[15]!]),
      pp18[16]!,
      pp18[17]!,
    ]);
    expect(nested.array).toHaveLength(17);
    f[11] = nested;
    const synthetic = new CborArray([
      new CborArray([...f]),
    ]);
    const gen = decodeGenesisConfigResult(synthetic, 6);
    expect(gen.protocolParams.protocolVersion).toEqual({ major: 11n, minor: 0n });
    expect(gen.protocolParams.minUtxoValue).toBe(0n);
    expect(gen.protocolParams.minPoolCost).toBe(0n);
    expect(gen.networkMagic).toBe(42n);
  });

  test("devnet era history fixture decodes era summaries and horizon", () => {
    const result = decodeLsqResultMessage(fromHex(HEX_ERA_HISTORY));
    const eh = decodeEraHistoryResult(result);
    expect(eh.summaries).toHaveLength(7);
    expect(eh.summaries[0]!.params.epochSize).toBe(21600n);
    expect(eh.summaries[0]!.params.slotLengthMs).toBe(250n);
    expect(eh.summaries[0]!.params.genesisWindow).toBe(4320n);
    expect(eh.summaries[1]!.params.epochSize).toBe(5n);
    expect(eh.summaries[1]!.params.slotLengthMs).toBe(100n);
    const last = eh.summaries[6]!;
    expect(last.start).toEqual({ relativeTimePicos: 0n, slot: 0n, epoch: 0n });
    expect(last.end).toEqual({
      relativeTimePicos: 77_732_500_000_000_000n,
      slot: 777_325n,
      epoch: 155_465n,
    });
    expect(last.params.slotLengthMs).toBe(100n);
  });

  test("devnet era history + systemStart -> TimeHandle slot conversions", () => {
    const systemStart = decodeSystemStartResult(
      decodeLsqResultMessage(fromHex(HEX_SYSTEM_START)),
    );
    const eh = decodeEraHistoryResult(decodeLsqResultMessage(fromHex(HEX_ERA_HISTORY)));

    // slot 770844 in the last era (100ms slots from relative time 0)
    expect(slotToPosixMs(eh, systemStart.posixMs, 770844n)).toBe(1_798_760_470_400n);
    expect(posixMsToSlot(eh, systemStart.posixMs, 1_798_760_470_400n)).toBe(770844n);
    // horizon slot 777325 is past (end bound is exclusive)
    expect(slotToPosixMs(eh, systemStart.posixMs, 777_325n)).toBeNull();
    expect(wallclockToSlot(eh, 77_732_500_000_000_000n)).toBeNull();

    const th = mkN2cTimeHandle(770844n, systemStart.posixMs, eh);
    expect(th.currentPointInTime).toEqual({
      slot: 770844n,
      posixMs: 1_798_760_470_400n,
    });
    expect(th.slotToUTCTime(770844n)).toBe(1_798_760_470_400n);
    expect(th.slotFromUTCTime(1_798_760_470_400n)).toBe(770844n);
    expect(() => th.slotToUTCTime(777_325n)).toThrow(N2cError);
    expect((th as N2cTimeHandle).posixMsToSlot(1_798_760_470_400n)).toBe(770844n);
    const linear = th.toChainTimeHandle();
    expect(linear.slotLengthMs).toBe(100n);
    expect(linear.startSlotNo).toBe(0n);
    expect(linear.systemStartPosixMs).toBe(systemStart.posixMs);

    // A current slot past horizon yields null currentPointInTime (Left).
    const past = mkN2cTimeHandle(800_000n, systemStart.posixMs, eh);
    expect(past.currentPointInTime).toBeNull();
  });

  test("multi-era history selects era slot length by slot/time (Byron -> Shelley)", () => {
    const byronLenMs = 20_000n;
    const shelleyLenMs = 1_000n;
    const byronEndSlot = 2_000n;
    const byronEndRel = byronEndSlot * byronLenMs * 1_000_000_000n; // 4e16 ps
    const shelleyEndSlot = 3_000n;
    const shelleyEndRel =
      byronEndRel + (shelleyEndSlot - byronEndSlot) * shelleyLenMs * 1_000_000_000n;
    const history: N2cEraHistory = {
      summaries: [
        {
          start: { relativeTimePicos: 0n, slot: 0n, epoch: 0n },
          end: { relativeTimePicos: byronEndRel, slot: byronEndSlot, epoch: 100n },
          params: {
            epochSize: 21600n,
            slotLengthMs: byronLenMs,
            safeZone: new CborArray([]),
            genesisWindow: 4320n,
          },
        },
        {
          start: { relativeTimePicos: byronEndRel, slot: byronEndSlot, epoch: 100n },
          end: { relativeTimePicos: shelleyEndRel, slot: shelleyEndSlot, epoch: 110n },
          params: {
            epochSize: 432000n,
            slotLengthMs: shelleyLenMs,
            safeZone: new CborArray([]),
            genesisWindow: 129600n,
          },
        },
      ],
    };
    const sysStart = 1_000_000n; // arbitrary POSIX ms

    // slot 1999 (last Byron slot) uses 20s slot length
    const byronWc = slotToWallclock(history, 1999n);
    expect(byronWc?.eraIndex).toBe(0);
    expect(byronWc?.relativeTimePicos).toBe(1999n * 20_000n * 1_000_000_000n);
    expect(slotToPosixMs(history, sysStart, 1999n)).toBe(
      sysStart + 1999n * 20_000n,
    );

    // boundary slot 2000 is Shelley, 1s slots
    const shelleyWc = slotToWallclock(history, 2000n);
    expect(shelleyWc?.eraIndex).toBe(1);
    expect(shelleyWc?.relativeTimePicos).toBe(byronEndRel);
    expect(slotToPosixMs(history, sysStart, 2500n)).toBe(
      sysStart + byronEndSlot * 20_000n + 500n * 1_000n,
    );
    expect(posixMsToSlot(history, sysStart, sysStart + byronEndSlot * 20_000n + 500n * 1_000n)).toBe(
      2500n,
    );

    // wallclock boundary time 4e16 ps -> Shelley slot 2000
    const boundary = wallclockToSlot(history, byronEndRel);
    expect(boundary?.eraIndex).toBe(1);
    expect(boundary?.slot).toBe(2000n);
    expect(boundary?.timeLeftInSlotPicos).toBe(1_000n * 1_000_000_000n);

    // horizon at Shelley end (slot 3000) exclusive
    expect(slotToWallclock(history, 3000n)).toBeNull();
    expect(wallclockToSlot(history, shelleyEndRel)).toBeNull();

    // Linear TimeHandle adapter pins the current (last) era boundaries
    const th = mkN2cTimeHandle(2500n, sysStart, history);
    expect(th.currentPointInTime?.posixMs).toBe(
      sysStart + byronEndSlot * 20_000n + 500n * 1_000n,
    );
    const linear = th.toChainTimeHandle();
    expect(linear.systemStartPosixMs).toBe(sysStart + byronEndSlot * 20_000n);
    expect(linear.startSlotNo).toBe(2000n);
    expect(linear.slotLengthMs).toBe(1_000n);
    expect(
      linear.systemStartPosixMs + (2500n - linear.startSlotNo) * linear.slotLengthMs,
    ).toBe(sysStart + byronEndSlot * 20_000n + 500n * 1_000n);
  });
});

// ---------------------------------------------------------------------------
// LocalTxMonitor vectors
// ---------------------------------------------------------------------------

describe("LocalTxMonitor codecs (protocol 9)", () => {
  test("client encoders match pinned vectors", () => {
    expect(toHex(encodeTxMonitorAcquire())).toBe("8101");
    expect(toHex(encodeTxMonitorNextTx())).toBe("8105");
    expect(toHex(encodeTxMonitorHasTx(fromHex("0102")))).toBe("8207420102");
    expect(toHex(encodeTxMonitorGetSizes())).toBe("8109");
    expect(toHex(encodeTxMonitorRelease())).toBe("8103");
    expect(toHex(encodeTxMonitorDone())).toBe("8100");
  });

  test("node reply fixtures decode", () => {
    expect(toHex(encodeTxMonitorAcquiredReply(770_845n))).toBe(HEX_MON_ACQUIRED);
    const acquired = decodeTxMonitorMessage(fromHex(HEX_MON_ACQUIRED));
    expect(acquired).toEqual({ kind: "acquired", slot: 770_845n });

    expect(toHex(encodeTxMonitorReplyGetSizes(129_024n, 0n, 0n))).toBe(HEX_MON_SIZES);
    const sizes = decodeTxMonitorMessage(fromHex(HEX_MON_SIZES));
    expect(sizes).toEqual({
      kind: "replyGetSizes",
      mempoolCapacity: 129_024n,
      mempoolSize: 0n,
      nTxs: 0n,
    });

    expect(toHex(encodeTxMonitorReplyNextTx(null))).toBe(HEX_MON_NEXT_TX_NONE);
    expect(decodeTxMonitorMessage(fromHex(HEX_MON_NEXT_TX_NONE))).toEqual({
      kind: "replyNextTx",
      txBytes: null,
      era: null,
    });

    expect(toHex(encodeTxMonitorReplyNextTx(fromHex("deadbeef"), 6))).toBe(HEX_MON_NEXT_TX);
    const next = decodeTxMonitorMessage(fromHex(HEX_MON_NEXT_TX));
    expect(next.kind).toBe("replyNextTx");
    if (next.kind !== "replyNextTx") throw new Error("expected replyNextTx");
    expect(next.era).toBe(6);
    expect(toHex(next.txBytes ?? new Uint8Array())).toBe("deadbeef");

    expect(toHex(encodeTxMonitorReplyHasTx(true))).toBe("8208f5");
    expect(toHex(encodeTxMonitorReplyHasTx(false))).toBe("8208f4");
    expect(decodeTxMonitorMessage(fromHex("8208f5"))).toEqual({
      kind: "replyHasTx",
      hasTx: true,
    });
    expect(decodeTxMonitorMessage(fromHex("8208f4"))).toEqual({
      kind: "replyHasTx",
      hasTx: false,
    });
    expect(decodeTxMonitorMessage(fromHex("8207420102"))).toEqual({
      kind: "hasTx",
      txId: fromHex("0102"),
    });
  });
});

// ---------------------------------------------------------------------------
// Frame scanner (mux chunk reassembly)
// ---------------------------------------------------------------------------

describe("cborItemEnd frame scanner", () => {
  test("scans all fixture replies to their exact byte length", () => {
    for (const hex of [
      HEX_ACCEPT_42,
      HEX_REFUSE_MAGIC_42_VS_43,
      HEX_SYSTEM_START,
      HEX_ERA_HISTORY,
      HEX_PPARAMS,
      HEX_GENESIS,
      HEX_CHAIN_POINT,
      HEX_CHAIN_BLOCK_NO,
      HEX_CS_INTERSECT_FOUND,
      HEX_CS_ROLL_FORWARD,
      HEX_TX_SUBMIT_DEADBEEF,
    ]) {
      const bytes = fromHex(hex);
      expect(cborItemEnd(bytes)).toBe(bytes.length);
    }
  });

  test("large pparams reply split into arbitrary mux chunks stays incomplete until the last byte", () => {
    const bytes = fromHex(HEX_PPARAMS);
    for (const chunkSize of [1, 7, 64, 12288]) {
      let buf = new Uint8Array(0);
      for (let i = 0; i < bytes.length; i += chunkSize) {
        const next = bytes.subarray(i, Math.min(bytes.length, i + chunkSize));
        const merged = new Uint8Array(buf.length + next.length);
        merged.set(buf, 0);
        merged.set(next, buf.length);
        buf = merged;
        if (i + chunkSize < bytes.length) {
          expect(cborItemEnd(buf)).toBe(-1);
        }
      }
      expect(cborItemEnd(buf)).toBe(bytes.length);
    }
  });

  test("token boundary parser handles indefinite lists, maps, tags and byte strings", () => {
    expect(cborItemEnd(fromHex("9f010281f4ff"))).toBe(6);
    expect(cborItemEnd(fromHex("d81844deadbeef"))).toBe(7);
    expect(cborItemEnd(fromHex("a1616100"))).toBe(4);
    expect(cborItemEnd(fromHex("83830000008300000083000000"))).toBe(13);
  });
});

// ---------------------------------------------------------------------------
// In-memory duplex client flow over fixture protocol vectors (no socket)
// ---------------------------------------------------------------------------

describe("N2cClient over FakeSocket fixtures (no socket)", () => {
  test("handshake + LocalStateQuery + TimeHandle flow over pinned fixture replies", async () => {
    const events: string[] = [];
    const seen: Array<{ proto: number; hex: string }> = [];
    const fake = new FakeSocket();
    fake.onFrame = (proto, payload) => {
      const hex = toHex(payload);
      seen.push({ proto, hex });
      if (proto === P_HANDSHAKE) {
        expect(hex).toBe(HEX_PROPOSE_42);
        fake.sendFromServer(P_HANDSHAKE, fromHex(HEX_ACCEPT_42));
        return;
      }
      if (proto === P_LSQ) {
        if (hex === "8108") {
          fake.sendFromServer(P_LSQ, fromHex("8101"));
          return;
        }
        if (hex === "8105" || hex === "8107") return;
        const reply = LSQ_QUERY_FIXTURES.get(hex);
        if (reply === undefined) throw new Error(`fake node: unexpected LSQ message ${hex}`);
        fake.sendFromServer(P_LSQ, reply);
        return;
      }
      throw new Error(`fake node: unexpected protocol ${proto} payload ${hex}`);
    };

    const client = await N2cClient.connect({
      networkMagic: 42,
      connect: () => fake,
      nodeLabel: "fixture-node",
      timeoutMs: 500,
      onEvent: (line) => events.push(line),
    });
    expect(client.version).toBe(19);
    expect(client.handshake?.query).toBe(false);
    expect(client.maxVersion).toBe(19);

    await client.lsqAcquire("tip");
    const sysStart = decodeSystemStartResult(
      await client.lsqQuery(queryGetSystemStart(), { label: "system_start" }),
    );
    const era = decodeCurrentEraResult(
      await client.lsqQuery(queryGetCurrentEra(), { label: "current_era" }),
    );
    const eraHistory = decodeEraHistoryResult(
      await client.lsqQuery(queryGetEraHistory(), { label: "era_history" }),
    );
    const pparams = decodeProtocolParametersResult(
      await client.lsqQuery(queryCurrentEraGetPParams(era), { label: "pparams" }),
      era,
    );
    const genesis = decodeGenesisConfigResult(
      await client.lsqQuery(queryCurrentEraGetGenesisConfig(era), { label: "genesis" }),
      era,
    );
    const epoch = decodeEpochNoResult(
      await client.lsqQuery(queryCurrentEraGetEpochNo(era), { label: "epoch_no" }),
    );
    const ledgerTip = decodeLedgerTipResult(
      await client.lsqQuery(queryCurrentEraGetLedgerTip(era), { label: "ledger_tip" }),
    );
    const blockNo = decodeChainBlockNoResult(
      await client.lsqQuery(queryGetChainBlockNo(), { label: "chain_block_no" }),
    );
    const point = decodeChainPointResult(
      await client.lsqQuery(queryGetChainPoint(), { label: "chain_point" }),
    );
    await client.lsqRelease();
    await client.lsqDone();

    expect(era).toBe(6);
    expect(sysStart.posixMs).toBe(1_798_683_386_000n);
    expect(eraHistory.summaries).toHaveLength(7);
    expect(pparams.fieldCount).toBe(31);
    expect(pparams.params.utxoCostPerByte).toBe(4310n);
    expect(genesis.networkMagic).toBe(42n);
    expect(genesis.slotLengthMs).toBe(100n);
    expect(epoch).toBe(0n);
    expect(blockNo).toBe(769_783n);
    expect(point).not.toBe("origin");
    if (point === "origin") throw new Error("expected real chain point");
    expect(point.slot).toBe(770_844n);
    expect(ledgerTip).not.toBe("origin");
    if (ledgerTip === "origin") throw new Error("expected real ledger tip");
    expect(ledgerTip.slot).toBe(770_844n);

    const th = mkN2cTimeHandle(point.slot, sysStart.posixMs, eraHistory);
    expect(th.currentPointInTime?.posixMs).toBe(1_798_760_470_400n);
    expect(th.slotToUTCTime(770_844n)).toBe(1_798_760_470_400n);

    // The fake node only accepted the exact pinned query vectors.
    expect(seen.some((m) => m.proto === P_LSQ && m.hex === "82038101")).toBe(true);
    expect(seen.some((m) => m.proto === P_LSQ && m.hex === "82038200820082068103")).toBe(true);
    expect(events.some((l) => l.startsWith("event=n2c_handshake node=fixture-node"))).toBe(true);
    expect(events.some((l) => l === "event=n2c_handshake node=fixture-node magic=42 version=19 query=false ok=true")).toBe(true);
    expect(events.some((l) => l.startsWith("event=n2c_lsq_query node=fixture-node query=pparams"))).toBe(true);

    client.close();
  });

  test("N2cClient.connect rejects wrong magic and surfaces Refuse fixture errors", async () => {
    // Accept fixture carries magic 42; client expects 1 -> network_magic.
    const acceptFake = new FakeSocket();
    acceptFake.onFrame = (proto, _payload) => {
      if (proto === P_HANDSHAKE) {
        acceptFake.sendFromServer(P_HANDSHAKE, fromHex(HEX_ACCEPT_42));
      }
    };
    let acceptErr: unknown;
    try {
      await N2cClient.connect({
        networkMagic: 1,
        connect: () => acceptFake,
        timeoutMs: 500,
        onEvent: () => undefined,
      });
      throw new Error("expected rejection");
    } catch (e) {
      acceptErr = e;
    }
    expect(acceptErr).toBeInstanceOf(N2cHandshakeError);
    expect((acceptErr as N2cHandshakeError).reason).toBe("network_magic");

    // Refuse fixture from the node (client 43 vs node magic 42).
    const refuseFake = new FakeSocket();
    refuseFake.onFrame = (proto) => {
      if (proto === P_HANDSHAKE) {
        refuseFake.sendFromServer(P_HANDSHAKE, fromHex(HEX_REFUSE_MAGIC_42_VS_43));
      }
    };
    let refuseErr: unknown;
    try {
      await N2cClient.connect({
        networkMagic: 43,
        connect: () => refuseFake,
        timeoutMs: 500,
        onEvent: () => undefined,
      });
      throw new Error("expected rejection");
    } catch (e) {
      refuseErr = e;
    }
    expect(refuseErr).toBeInstanceOf(N2cHandshakeError);
    expect((refuseErr as N2cHandshakeError).reason).toBe("network_magic");
    expect((refuseErr as N2cHandshakeError).errorMessage).toContain("version data mismatch");
  });

  test("ChainSync flow: findIntersect -> AwaitReply loop -> RollForward / RollBackward / Done", async () => {
    const fake = new FakeSocket();
    let nextCount = 0;
    fake.onFrame = (proto, payload) => {
      if (proto === P_HANDSHAKE) {
        fake.sendFromServer(P_HANDSHAKE, fromHex(HEX_ACCEPT_42));
        return;
      }
      if (proto !== P_CHAIN_SYNC) throw new Error(`unexpected protocol ${proto}`);
      const hex = toHex(payload);
      if (hex === HEX_CS_FIND_ORIGIN) {
        fake.sendFromServer(P_CHAIN_SYNC, fromHex(HEX_CS_INTERSECT_FOUND));
      } else if (hex === HEX_CS_REQUEST_NEXT) {
        nextCount += 1;
        if (nextCount === 1) {
          // first RequestNext: only AwaitReply (returnOnAwait path)
          fake.sendFromServer(P_CHAIN_SYNC, fromHex(HEX_CS_AWAIT_REPLY));
        } else if (nextCount === 2) {
          // second RequestNext: AwaitReply then RollForward (default loop path)
          fake.sendFromServer(P_CHAIN_SYNC, fromHex(HEX_CS_AWAIT_REPLY));
          fake.sendFromServer(P_CHAIN_SYNC, fromHex(HEX_CS_ROLL_FORWARD));
        } else if (nextCount === 3) {
          // third RequestNext: AwaitReply then RollBackward
          fake.sendFromServer(P_CHAIN_SYNC, fromHex(HEX_CS_AWAIT_REPLY));
          fake.sendFromServer(P_CHAIN_SYNC, fromHex(HEX_CS_ROLL_BACKWARD));
        }
      } else if (hex === HEX_CS_DONE) {
        // no reply expected
      } else {
        throw new Error(`fake chain sync: unexpected message ${hex}`);
      }
    };
    const events: string[] = [];
    const client = await N2cClient.connect({
      networkMagic: 42,
      connect: () => fake,
      timeoutMs: 500,
      onEvent: (line) => events.push(line),
    });

    const found = await client.chainSyncFindIntersect(["origin"]);
    expect(found.found).toBe(true);
    if (!found.found) throw new Error("expected intersect found");
    expect(found.point).toBe("origin");
    expect(found.tip.blockNo).toBe(7n);

    const awaitReply = await client.chainSyncRequestNext({ returnOnAwait: true });
    expect(awaitReply.kind).toBe("awaitReply");

    const rollForward = await client.chainSyncRequestNext();
    expect(rollForward.kind).toBe("rollForward");
    if (rollForward.kind !== "rollForward") throw new Error("expected rollForward");
    expect(toHex(rollForward.blockBytes ?? new Uint8Array())).toBe("deadbeef");
    expect(rollForward.tip.blockNo).toBe(7n);

    const rollBackward = await client.chainSyncRequestNext();
    expect(rollBackward.kind).toBe("rollBackward");
    if (rollBackward.kind !== "rollBackward") throw new Error("expected rollBackward");
    expect(rollBackward.point).toBe("origin");
    expect(rollBackward.tip.blockNo).toBe(7n);

    await client.chainSyncDone();
    expect(events.some((l) => l.includes("event=n2c_chain_sync_find"))).toBe(true);
    expect(events.some((l) => l.includes("event=n2c_chain_sync_next node=node reply=await"))).toBe(true);
    expect(events.some((l) => l.includes("event=n2c_chain_sync_next node=node reply=roll_forward"))).toBe(true);
    expect(events.some((l) => l.includes("event=n2c_chain_sync_next node=node reply=roll_backward"))).toBe(true);
    expect(events.some((l) => l.includes("event=n2c_chain_sync_done"))).toBe(true);
    client.close();
  });

  test("LocalTxSubmission accept/reject flow and LocalTxMonitor flow", async () => {
    const fake = new FakeSocket();
    fake.onFrame = (proto, payload) => {
      const hex = toHex(payload);
      if (proto === P_HANDSHAKE) {
        fake.sendFromServer(P_HANDSHAKE, fromHex(HEX_ACCEPT_42));
        return;
      }
      if (proto === P_TX_SUBMIT) {
        if (hex === HEX_TX_SUBMIT_DEADBEEF) {
          fake.sendFromServer(P_TX_SUBMIT, fromHex(HEX_TX_ACCEPT));
        } else if (hex === "82008206d81842cafe") {
          fake.sendFromServer(P_TX_SUBMIT, fromHex(HEX_TX_REJECT));
        } else {
          throw new Error(`fake tx submit: unexpected message ${hex}`);
        }
        return;
      }
      if (proto === P_TX_MONITOR) {
        if (hex === "8101") {
          fake.sendFromServer(P_TX_MONITOR, fromHex(HEX_MON_ACQUIRED));
        } else if (hex === "8109") {
          fake.sendFromServer(P_TX_MONITOR, fromHex(HEX_MON_SIZES));
        } else if (hex === "8105") {
          fake.sendFromServer(P_TX_MONITOR, fromHex(HEX_MON_NEXT_TX_NONE));
        } else if (hex === "8207420102") {
          fake.sendFromServer(P_TX_MONITOR, fromHex("8208f5"));
        } else if (hex === "8103" || hex === "8100") {
          // release/done, no reply
        } else {
          throw new Error(`fake tx monitor: unexpected message ${hex}`);
        }
        return;
      }
      throw new Error(`fake node: unexpected protocol ${proto} payload ${hex}`);
    };
    const events: string[] = [];
    const client = await N2cClient.connect({
      networkMagic: 42,
      connect: () => fake,
      timeoutMs: 500,
      nodeLabel: "tx-node",
      onEvent: (line) => events.push(line),
    });

    const accepted = await client.submitTx(fromHex("deadbeef"), { era: 6 });
    expect(accepted).toEqual({ ok: true, status: "accepted", eraError: null });

    const rejected = await client.submitTx(fromHex("cafe"), { era: 6 });
    expect(rejected.ok).toBe(false);
    expect(rejected.status).toBe("rejected");
    if (rejected.ok) throw new Error("expected rejected");
    expect(toHex(Cbor.encode(rejected.eraError))).toBe("81820680");

    const acquired = await client.txMonitorAcquire();
    expect(acquired).toEqual({ kind: "acquired", slot: 770_845n });
    const sizes = await client.txMonitorGetSizes();
    expect(sizes.mempoolCapacity).toBe(129_024n);
    expect(sizes.mempoolSize).toBe(0n);
    expect(sizes.nTxs).toBe(0n);
    const nextTx = await client.txMonitorNextTx();
    expect(nextTx.txBytes).toBeNull();
    const hasTx = await client.txMonitorHasTx(fromHex("0102"));
    expect(hasTx).toBe(true);
    await client.txMonitorRelease();
    await client.txMonitorDone();

    expect(events.some((l) => l.includes("event=n2c_submit_tx node=tx-node era=6 tx_len=4 accepted=true ok=true"))).toBe(true);
    expect(events.some((l) => l.includes("event=n2c_submit_tx node=tx-node era=6 tx_len=2 accepted=false ok=true"))).toBe(true);
    expect(events.some((l) => l.includes("event=n2c_monitor_acquire node=tx-node slot=770845 ok=true"))).toBe(true);
    expect(events.some((l) => l.includes("event=n2c_monitor_get_sizes node=tx-node capacity=129024 size=0 n_txs=0 ok=true"))).toBe(true);
    expect(events.some((l) => l.includes("event=n2c_monitor_has_tx node=tx-node tx_id=0102 has=true ok=true"))).toBe(true);
    client.close();
  });

  test("connection close rejects a pending read with connection_closed", async () => {
    const fake = new FakeSocket();
    fake.onFrame = (proto) => {
      if (proto === P_HANDSHAKE) {
        fake.sendFromServer(P_HANDSHAKE, fromHex(HEX_ACCEPT_42));
      }
      // no response for LSQ acquire -> close connection to force rejection
    };
    const client = await N2cClient.connect({
      networkMagic: 42,
      connect: () => fake,
      timeoutMs: 5_000,
      onEvent: () => undefined,
    });
    const pending = client.lsqAcquire("tip");
    fake.closeFromServer();
    let err: unknown;
    try {
      await pending;
      throw new Error("expected rejection");
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(N2cError);
    expect((err as N2cError).code).toBe("connection_closed");
  });

  test("LSQ timeout uses N2cTimeoutError", async () => {
    const fake = new FakeSocket();
    fake.onFrame = (proto) => {
      if (proto === P_HANDSHAKE) fake.sendFromServer(P_HANDSHAKE, fromHex(HEX_ACCEPT_42));
      // LSQ acquire unanswered -> timeout
    };
    const client = await N2cClient.connect({
      networkMagic: 42,
      connect: () => fake,
      timeoutMs: 30,
      onEvent: () => undefined,
    });
    let err: unknown;
    try {
      await client.lsqAcquire("tip");
      throw new Error("expected timeout");
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(N2cTimeoutError);
    expect((err as N2cTimeoutError).protocol).toBe(7);
    client.close();
  });

  test("parse errors on malformed server CBOR use N2cProtocolError", () => {
    expect(() => decodeChainSyncMessage(fromHex("8209"))).toThrow(N2cProtocolError);
    expect(() => decodeHandshakeMessage(fromHex("ff"))).toThrow(N2cProtocolError);
  });
});

// ---------------------------------------------------------------------------
// Cached TimeHandle factory (TimeHandle.hs newTimeHandleCache semantics)
// ---------------------------------------------------------------------------

describe("newN2cTimeHandleCache", () => {
  test("queries system start once and refreshes era history only when horizon outrun", async () => {
    const sysStart = decodeSystemStartResult(decodeLsqResultMessage(fromHex(HEX_SYSTEM_START)));
    const eh = decodeEraHistoryResult(decodeLsqResultMessage(fromHex(HEX_ERA_HISTORY)));
    let systemStartCalls = 0;
    let eraHistoryCalls = 0;
    const cached = newN2cTimeHandleCache(
      async () => {
        systemStartCalls += 1;
        return sysStart;
      },
      async () => {
        eraHistoryCalls += 1;
        // Return the devnet history; on the second query extend it so the
        // previously past-horizon slot becomes covered.
        if (eraHistoryCalls === 1) return eh;
        const extended: N2cEraHistory = {
          summaries: [
            ...eh.summaries.slice(0, 6),
            {
              ...eh.summaries[6]!,
              end: {
                relativeTimePicos: 80_000_000_000_000_000n,
                slot: 800_000n,
                epoch: 160_000n,
              },
            },
          ],
        };
        return extended;
      },
    );

    const before = await cached(770_844n);
    expect(before.currentPointInTime?.posixMs).toBe(1_798_760_470_400n);
    expect(systemStartCalls).toBe(1);
    expect(eraHistoryCalls).toBe(1);

    // Within cached horizon: no new queries.
    const alsoBefore = await cached(770_000n);
    expect(alsoBefore.currentPointInTime?.posixMs).toBe(1_798_760_386_000n);
    expect(systemStartCalls).toBe(1);
    expect(eraHistoryCalls).toBe(1);

    // Past cached horizon (>= 777325): re-queries era history once and succeeds.
    const after = await cached(780_000n);
    expect(after.currentPointInTime?.posixMs).toBe(
      sysStart.posixMs + 780_000n * 100n,
    );
    expect(systemStartCalls).toBe(1);
    expect(eraHistoryCalls).toBe(2);
  });
});

// ---------------------------------------------------------------------------
// Extra small sanity: encode/decode helpers not covered above
// ---------------------------------------------------------------------------

describe("small codec sanity", () => {
  test("point encoding origin / real point round-trips", () => {
    const origin = decodeChainSyncMessage(fromHex(HEX_CS_INTERSECT_FOUND));
    expect(origin.kind).toBe("intersectFound");
    const real: N2cChainPoint = { slot: 9n, hash: fromHex("0011") };
    const msg = decodeLsqMessage(encodeLsqAcquire(real));
    expect(msg.kind).toBe("acquire");
    if (msg.kind !== "acquire") throw new Error("expected acquire");
    if (msg.target === "tip" || msg.target === "origin" || msg.target === "immutable") {
      throw new Error("expected real point");
    }
    expect(msg.target.slot).toBe(9n);
    if (typeof msg.target.hash === "string") {
      expect(msg.target.hash).toBe("0011");
    } else {
      expect(toHex(msg.target.hash)).toBe("0011");
    }
  });

  test("local tx submit message decoding of accept/reject/done tags", () => {
    expect(decodeLocalTxSubmitMessage(fromHex(HEX_TX_ACCEPT)).kind).toBe("accepted");
    expect(decodeLocalTxSubmitMessage(fromHex(HEX_TX_REJECT)).kind).toBe("rejected");
    expect(decodeLocalTxSubmitMessage(fromHex("8103")).kind).toBe("done");
  });
});
