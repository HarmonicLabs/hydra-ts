/**
 * Slice 39 — Direct backend handlers acceptance tests.
 *
 * Recorded chain fixtures (Conway Init block built deterministically from
 * canonical ledger classes, decoded through slice 20 `decodeBlockTransactions`)
 * exercise:
 *  - submit flow -> LocalTxSubmission wire frame (`encodeLocalTxSubmit`) mapping,
 *    accept/reject/RebuildRequired, submitSigned forwarding;
 *  - observe flow -> `ChainInput` + ChainEvent callbacks via ChainSyncHandler;
 *  - wait-for-inclusion resolves on the observed block and times out on rollback
 *    (and on a deadline);
 *  - script registry resolution finds νHead + νCRS refs from a fixture UTxO set
 *    keyed by the published `contracts/networks.json` preview tx ids (pure fixture
 *    + LSQ `GetUTxOByTxIn` wire fake answering (2,15) with a CBOR map);
 *  - time handle slot<->POSIX conversions over the N2C era-history interpreter
 *    (mkTimeHandle / newTimeHandleCache refresh / queryTimeHandle) and
 *    UnsyncedPeriod resolution (half contestation / configured / offline maxInt);
 *  - startup synchronisation (StartingDecision prefix selection + FindIntersect
 *    over a FakeSocket node).
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Cbor, CborArray, CborBytes, CborMap, CborText, CborUInt, type CborObj } from "@harmoniclabs/cbor";
import {
  Address,
  ConwayBlock,
  ConwayHeader,
  ConwayHeaderBody,
  ConwayTx,
  ConwayTxBody,
  ConwayTxOut,
  ConwayTxWitnessSet,
  ConwayUTxO,
  Credential,
  Hash32,
  PoolOperationalCert,
  ProtocolVersion,
  TxOut,
  TxOutRef,
  UTxO,
  Value,
  VrfCert,
} from "@harmoniclabs/cardano-ledger-ts";
import { type Data, DataB, DataConstr, DataI, DataList } from "@harmoniclabs/plutus-data";
import { MiniProtocol, wrapMultiplexerMessage } from "@harmoniclabs/ouroboros-miniprotocols-ts";

import {
  bytesToHex,
  deriveParty,
  generateSigningKey,
  hexToBytes,
  type Party,
} from "../src/crypto/hydraKeys";
import {
  OnChainId,
  contestationPeriodToChainMs,
  contestationPeriodToData,
  depositPeriodToChainMs,
  depositPeriodToData,
  partyToChainData,
} from "../src/tx/params";
import {
  HYDRA_HEAD_V2_ASSET_NAME,
  buildInitTx,
  emptyAccumulatorHash,
  hydraHeadAddress,
} from "../src/tx/init";
import { mkHeadTokenScript, txInToHeadSeed } from "../src/tx/headId";
import { hydraScripts } from "../src/tx/scriptCatalogue";
import { newScriptRegistry } from "../src/tx/scriptRegistry";
import { depositPeriodFromSeconds, type HeadParameters } from "../src/wire/headTypes";
import { parseHydraProtocolParametersJson } from "../src/ledger/params";
import type { Network } from "../src/tx/observe";
import { timeHandleOfGenesis, type ChainGenesis } from "../src/chain/chainState";
import { txOutRefToData } from "../src/tx/commitDatum";
import { chainPointSlot } from "../src/chain/chainState";
import { slotToUtcTime } from "../src/headLogic/closeContest";
import { utcTimeFromPosixMillis, type ChainPoint } from "../src/headLogic/types";
import type { PostChainTx } from "../src/headLogic/types";
import type { ScriptRegistry } from "../src/tx/scriptRegistry";
import type { ScriptRegistryUtxoEntry } from "../src/tx/scriptRegistry";
import {
  N2cClient,
  decodeChainSyncMessage,
  decodeLocalTxSubmitMessage,
  decodeLsqMessage,
  encodeChainSyncIntersectFound,
  encodeLocalTxSubmit,
  encodeLsqQuery,
  queryCurrentEraGetEpochNo,
  queryGetChainPoint,
  queryGetCurrentEra,
  queryGetEraHistory,
  queryGetSystemStart,
  type N2cChainTip,
  type N2cEraHistory,
  type N2cTransport,
} from "../src/chain/direct/n2c";
import {
  ChainSyncHandler,
  DirectChainComponent,
  convertObservation,
  isEraMismatchError,
  l1TxFromBuildResult,
  selectStartingPrefix,
  submitNodeTx,
  submitSigned,
  synchronizeOnStartup,
} from "../src/chain/direct/handlers";
import {
  OFFLINE_UNSYNCED_PERIOD,
  defaultUnsyncedPeriodFor,
  mkTimeHandle,
  newTimeHandleCache,
  queryTimeHandle,
  resolveUnsyncedPeriod,
  type DirectTimeHandle,
} from "../src/chain/direct/timeHandle";
import {
  candidateScriptRegistryTxOutRefs,
  decodeUtxoByTxInResult,
  encodeQueryGetUTxOByTxIn,
  queryScriptRegistry,
  resolveScriptRegistryFromChain,
} from "../src/chain/direct/registry";

// ---------------------------------------------------------------------------
// Fake in-memory node-to-client transport (same as tests/n2c.test.ts)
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

const HEX_ACCEPT_42 = "830119801382182af4";
const HEX_TX_ACCEPT = "8101";
const HEX_TX_REJECT_APPLY = "820281820680"; // [2, [[6, []]]]

const fromHex = (hex: string): Uint8Array => hexToBytes(hex);
const toHex = (bytes: Uint8Array): string => bytesToHex(bytes);

function lsqAcquiredReply(): Uint8Array {
  return Cbor.encode(new CborArray([new CborUInt(1n)]));
}
function lsqResultReply(body: CborObj): Uint8Array {
  return Cbor.encode(new CborArray([new CborUInt(4n), body]));
}
function own(...items: CborObj[]): CborObj {
  return new CborArray(items);
}
function uint(value: number | bigint): CborObj {
  return new CborUInt(BigInt(value));
}

function makeFakeNode(onProto?: (proto: number, payload: Uint8Array, socket: FakeSocket) => boolean): FakeSocket {
  const fake = new FakeSocket();
  fake.onFrame = (proto, payload) => {
    if (proto === P_HANDSHAKE) {
      fake.sendFromServer(P_HANDSHAKE, fromHex(HEX_ACCEPT_42));
      return;
    }
    if (onProto !== undefined && onProto(proto, payload, fake)) return;
  };
  return fake;
}

async function connectFake(
  fake: FakeSocket,
  networkMagic = 42,
): Promise<N2cClient> {
  return N2cClient.connect({
    networkMagic,
    timeoutMs: 1500,
    connect: () => fake,
  });
}

// ---------------------------------------------------------------------------
// Deterministic fixtures (Conway Init block + published script registry)
// ---------------------------------------------------------------------------

const NETWORK: Network = "testnet";

const ST_NAME_BYTES = new TextEncoder().encode(HYDRA_HEAD_V2_ASSET_NAME);
const ADA_OVERHEAD = 2_700_000n;
const SEED_REF = new TxOutRef({ id: new Hash32("ca".repeat(32)), index: 1 });
const HEAD_POLICY = mkHeadTokenScript(SEED_REF);
const HEAD_ID = HEAD_POLICY.hash;
const HEAD_ID_HEX = toHex(HEAD_ID);
const PARTY_KEYS = [
  { signingKey: generateSigningKey("alice"), seed: "alice" },
  { signingKey: generateSigningKey("bob"), seed: "bob" },
];
const PARTIES = PARTY_KEYS.map((entry) => deriveParty(entry.signingKey));
const PARTICIPANTS = PARTIES.map((party) => OnChainId.fromParty(party));
const HEAD_PARAMS: HeadParameters = {
  contestationPeriod: 10n,
  depositPeriod: depositPeriodFromSeconds(100),
  parties: PARTIES,
};
const HEAD_ADDR = hydraHeadAddress(NETWORK);
const USER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x21)));
const HEAD_REF = new TxOutRef({ id: new Hash32("11".repeat(32)), index: 0 });
const WALLET_REF = new TxOutRef({ id: new Hash32("33".repeat(32)), index: 0 });

function pointOf(slot: bigint, fill: number): ChainPoint {
  return { kind: "ChainPoint", slot, hash: new Uint8Array(32).fill(fill) };
}

function tokensUnderHeadPolicy(): Value {
  const assets = [
    { name: ST_NAME_BYTES, quantity: 1n },
    ...PARTICIPANTS.map((id) => ({ name: id.toAssetName(), quantity: 1n })),
  ];
  return new Value([Value.entry(HEAD_ID_HEX, assets)]);
}

function headConwayOut(datum: Data) {
  return new ConwayTxOut({
    address: HEAD_ADDR,
    value: Value.add(tokensUnderHeadPolicy(), Value.lovelaces(ADA_OVERHEAD)),
    datum,
  } as never);
}

function openDatum(version: bigint, overhead = ADA_OVERHEAD): DataConstr {
  return new DataConstr(0n, [
    new DataConstr(0n, [
      txOutRefToData(SEED_REF),
      new DataB(HEAD_ID),
      new DataList(HEAD_PARAMS.parties.map((party) => partyToChainData(party))),
      contestationPeriodToData(contestationPeriodToChainMs(HEAD_PARAMS.contestationPeriod)),
      depositPeriodToData(depositPeriodToChainMs(HEAD_PARAMS.depositPeriod)),
      new DataI(version),
      new DataB(emptyAccumulatorHash()),
      new DataI(overhead),
    ]),
  ]);
}

function makeConwayHeader(slot: bigint, blockNumber: bigint): ConwayHeader {
  const body = new ConwayHeaderBody({
    blockNumber,
    slot,
    prevHash: new Uint8Array(32).fill(0),
    issuerPubKey: new Uint8Array(32).fill(1),
    vrfPubKey: new Uint8Array(32).fill(2),
    vrfResult: new VrfCert({
      proofHash: new Uint8Array(64).fill(3),
      proof: new Uint8Array(80).fill(4),
    } as never),
    blockBodySize: 100,
    blockBodyHash: new Uint8Array(32).fill(5),
    opCert: new PoolOperationalCert({
      kesPubKey: new Uint8Array(32).fill(6),
      sequenceNumber: 0n,
      kesPeriod: 0n,
      signature: new Uint8Array(64).fill(7),
    }),
    protocolVersion: new ProtocolVersion({ major: 11, minor: 0 }),
  });
  return new ConwayHeader({ body, kesSignature: new Uint8Array(448).fill(8) });
}

function makeConwayInitTx(): ConwayTx {
  const body = new ConwayTxBody({
    inputs: [new ConwayUTxO({ utxoRef: SEED_REF, resolved: headConwayOut(openDatum(0n)) }) as never],
    outputs: [headConwayOut(openDatum(0n))] as never,
    fee: 0n,
    mint: tokensUnderHeadPolicy(),
  });
  return new ConwayTx({ body, witnesses: new ConwayTxWitnessSet({}), isScriptValid: true } as never);
}

function conwayBlockBytesAt(txs: readonly ConwayTx[], slot: bigint, blockNumber: bigint): Uint8Array {
  const block = new ConwayBlock({
    header: makeConwayHeader(slot, blockNumber),
    transactionBodies: txs.map((tx) => tx.body),
    transactionWitnessSets: txs.map((tx) => tx.witnesses),
    auxiliaryDataSet: {},
    invalidTransactions: [],
  } as never);
  return new Uint8Array(block.toCborBytes());
}

// Time-handle fixture: single era slot length 1000 ms, system start 1_000_000 ms.
const GENESIS_TIME: ChainGenesis = {
  systemStartPosixMs: 1_000_000n,
  slotLengthMs: 1000n,
  startSlotNo: 0n,
  networkMagic: 42n,
};
const LINEAR_TIME_HANDLE = timeHandleOfGenesis(GENESIS_TIME)!;

function singleEraHistory(options: { endSlot?: bigint } = {}): N2cEraHistory {
  return {
    summaries: [
      {
        start: { relativeTimePicos: 0n, slot: 0n, epoch: 0n },
        end:
          options.endSlot === undefined
            ? null
            : {
                relativeTimePicos: options.endSlot * 1000n * 1_000_000_000n,
                slot: options.endSlot,
                epoch: 1n,
              },
        params: {
          epochSize: 432_000n,
          slotLengthMs: 1000n,
          safeZone: new CborArray([]),
          genesisWindow: 0n,
        },
      },
    ],
  };
}

function directTimeHandleFixture(arg?: { currentSlot?: bigint; endSlot?: bigint }): DirectTimeHandle {
  return mkTimeHandle(
    arg?.currentSlot ?? 42n,
    1_000_000n,
    singleEraHistory(arg?.endSlot === undefined ? {} : { endSlot: arg.endSlot }),
  );
}

// Published ids from contracts/networks.json (preview) and registry outputs.
const NETWORKS = JSON.parse(
  readFileSync(join(import.meta.dir, "..", "contracts", "networks.json"), "utf8"),
) as Record<string, string>;
const PUBLISHED_PREVIEW_IDS = NETWORKS.preview!.split(",");
const PUBLISHED_ID_HEAD = PUBLISHED_PREVIEW_IDS[0]!;
const PUBLISHED_ID_CRS = PUBLISHED_PREVIEW_IDS[1]!;

function registryOutputsFixture(): {
  headRef: TxOutRef;
  crsRef: TxOutRef;
  headOut: ConwayTxOut;
  crsOut: ConwayTxOut;
  entries: ScriptRegistryUtxoEntry<ConwayTxOut>[];
} {
  const artifacts = hydraScripts().artifacts;
  const headRef = new TxOutRef({ id: new Hash32(PUBLISHED_ID_HEAD), index: 0 });
  const crsRef = new TxOutRef({ id: new Hash32(PUBLISHED_ID_CRS), index: 0 });
  const headOut = new ConwayTxOut({
    address: Address.testnet(Credential.script(artifacts.head.hash)),
    value: Value.lovelaces(2_000_000n),
    refScript: artifacts.head.script,
  });
  const crsOut = new ConwayTxOut({
    address: Address.testnet(Credential.script(artifacts.crs.hash)),
    value: Value.lovelaces(2_000_000n),
    refScript: artifacts.crs.script,
  });
  return {
    headRef,
    crsRef,
    headOut,
    crsOut,
    entries: [
      { utxoRef: headRef, resolved: headOut },
      { utxoRef: crsRef, resolved: crsOut },
    ],
  };
}

// ---------------------------------------------------------------------------
// 1. Time handle + unsynced period
// ---------------------------------------------------------------------------

describe("Direct TimeHandle (Hydra.Chain.Direct.TimeHandle)", () => {
  test("mkTimeHandle: slot -> POSIX ms/UTCTime and back; past-horizon Left", () => {
    const th = directTimeHandleFixture();
    expect(th.currentPointInTime.ok).toBe(true);
    if (!th.currentPointInTime.ok) throw new Error("expected Right currentPointInTime");
    expect(th.currentPointInTime.value.slot).toBe(42n);
    expect(th.currentPointInTime.value.posixMs).toBe(1_042_000n);
    expect(th.currentPointInTime.value.utcTime).toEqual(utcTimeFromPosixMillis(1_042_000n));

    const slotTime = th.slotToUTCTime(42n);
    expect(slotTime.ok).toBe(true);
    if (!slotTime.ok) throw new Error("expected Right slotToUTCTime");
    expect(slotTime.value).toEqual(slotToUtcTime(42n, LINEAR_TIME_HANDLE));

    const back = th.slotFromUTCTime(slotTime.value);
    expect(back.ok && back.value === 42n).toBe(true);

    const ms = th.slotToUTCTimeMs(42n);
    expect(ms.ok && ms.value === 1_042_000n).toBe(true);
    expect(th.toChainTimeHandle()).toEqual(LINEAR_TIME_HANDLE);

    // Horizon at slot 100: slot 42 inside, slot 150 past horizon -> Left Text.
    const shortHorizon = directTimeHandleFixture({ currentSlot: 42n, endSlot: 100n });
    expect(shortHorizon.slotToUTCTime(42n).ok).toBe(true);
    const past = shortHorizon.slotToUTCTime(150n);
    expect(past.ok).toBe(false);
    if (past.ok) throw new Error("expected Left");
    expect(past.error).toContain("past the era history horizon");
    expect(() => shortHorizon.requireSlotToUTCTime(150n)).toThrow();
    expect(shortHorizon.slotFromUTCTimeMs(1_000_000n + 150n * 1000n).ok).toBe(false);
  });

  test("newTimeHandleCache: system start queried once; era history refreshed when outrun", async () => {
    let systemStartCalls = 0;
    let eraCalls = 0;
    const factory = newTimeHandleCache(
      async () => {
        systemStartCalls += 1;
        return {
          year: 2026n,
          dayOfYear: 365n,
          picos: 1_000_000_000n,
          posixMs: 1_000_000n,
        } as never;
      },
      async () => {
        eraCalls += 1;
        return eraCalls === 1
          ? singleEraHistory({ endSlot: 100n })
          : singleEraHistory();
      },
    );
    const before = await factory(42n);
    expect(before.slotToUTCTime(42n).ok).toBe(true);
    expect(systemStartCalls).toBe(1);
    expect(eraCalls).toBe(1);
    const refreshed = await factory(250n);
    expect(refreshed.slotToUTCTime(250n).ok).toBe(true);
    expect(systemStartCalls).toBe(1); // system start cached
    expect(eraCalls).toBe(2); // era history re-queried on horizon outrun
  });

  test("queryTimeHandle over FakeSocket LSQ (chainPoint + systemStart + eraHistory)", async () => {
    const fake = makeFakeNode((proto, payload, socket) => {
      if (proto !== P_LSQ) return false;
      const msg = decodeLsqMessage(payload);
      if (msg.kind === "acquire") {
        socket.sendFromServer(P_LSQ, lsqAcquiredReply());
        return true;
      }
      if (msg.kind !== "query") return false;
      const hex = toHex(payload);
      const queryProto = (q: CborObj): string => toHex(encodeLsqQuery(q));
      if (hex === queryProto(queryGetChainPoint())) {
        // [slot 100, hash aa..]
        socket.sendFromServer(
          P_LSQ,
          lsqResultReply(new CborArray([uint(100n), new CborBytes(new Uint8Array(32).fill(0xaa))])),
        );
        return true;
      }
      if (hex === queryProto(queryGetSystemStart())) {
        socket.sendFromServer(P_LSQ, lsqResultReply(own(uint(1970), uint(1), new CborUInt(1_000_000_000_000_000n))));
        return true;
      }
      if (hex === queryProto(queryGetEraHistory())) {
        // one era summary: [[[0,0,0], [], [432000, 1000, [], 0]]]
        socket.sendFromServer(
          P_LSQ,
          lsqResultReply(
            own(
              own(
                own(uint(0), uint(0), uint(0)),
                own(),
                own(uint(432_000), uint(1000), own(), uint(0)),
              ),
            ),
          ),
        );
        return true;
      }
      return false;
    });
    const client = await connectFake(fake);
    const th = await queryTimeHandle(client);
    expect(th.currentPointInTime.ok).toBe(true);
    if (!th.currentPointInTime.ok) throw new Error("expected Right");
    expect(th.currentPointInTime.value.slot).toBe(100n);
    expect(th.currentPointInTime.value.posixMs).toBe(1_000_000n + 100n * 1000n);
    client.close();
  });

  test("UnsyncedPeriod: default half contestation, configured seconds, offline maxBound Int", () => {
    expect(resolveUnsyncedPeriod({ kind: "offline" })).toBe(OFFLINE_UNSYNCED_PERIOD);
    expect(OFFLINE_UNSYNCED_PERIOD).toBe(9_223_372_036_854_775_807n);
    expect(resolveUnsyncedPeriod({ kind: "cardano", unsyncedPeriod: null, contestationPeriod: 10 })).toBe(
      defaultUnsyncedPeriodFor(10n),
    );
    expect(defaultUnsyncedPeriodFor(10n)).toBe(5_000_000_000_000n);
    expect(resolveUnsyncedPeriod({ kind: "cardano", unsyncedPeriod: 2.5, contestationPeriod: 10 })).toBe(
      2_500_000_000_000n,
    );
  });
});

// ---------------------------------------------------------------------------
// 2. Script registry resolution (published ids + LSQ GetUTxOByTxIn wire)
// ---------------------------------------------------------------------------

describe("Direct script registry resolution (Hydra.Chain.ScriptRegistry)", () => {
  test("fixture UTxO set with published ids finds head + crs reference UTxOs", async () => {
    const fx = registryOutputsFixture();
    expect(candidateScriptRegistryTxOutRefs([PUBLISHED_ID_HEAD, PUBLISHED_ID_CRS]).map((r) => r.toString())).toEqual([
      `${PUBLISHED_ID_HEAD}#0`,
      `${PUBLISHED_ID_CRS}#0`,
    ]);

    // Query function shape: candidate TxIns -> resolved fixture outputs.
    const result = await queryScriptRegistry(
      async (candidates) => fx.entries.filter((entry) => candidates.some((c) => c.toString().toLowerCase() === entry.utxoRef.toString().toLowerCase())),
      [PUBLISHED_ID_HEAD, PUBLISHED_ID_CRS],
    );
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error(`registry missing script: ${result.error.scriptName}`);
    const registry = result.registry as ScriptRegistry<ConwayTxOut>;
    expect(registry.headReference.utxoRef.toString().toLowerCase()).toBe(fx.headRef.toString().toLowerCase());
    expect(registry.crsReference.utxoRef.toString().toLowerCase()).toBe(fx.crsRef.toString().toLowerCase());
    expect((registry.headReference.resolved.refScript as { hash?: { toString(): string } }).hash?.toString()).toBe(
      hydraScripts().artifacts.head.hash,
    );
    expect((registry.crsReference.resolved.refScript as { hash?: { toString(): string } }).hash?.toString()).toBe(
      hydraScripts().artifacts.crs.hash,
    );

    // Missing script: MissingScriptError lists discovered ref scripts.
    const missing = await queryScriptRegistry(
      async () => fx.entries,
      [PUBLISHED_ID_HEAD, PUBLISHED_ID_CRS],
      { ...hydraScripts().catalogue, crsScriptHash: "ff".repeat(28) },
    );
    expect(missing.ok).toBe(false);
    if (missing.ok) throw new Error("expected missing crs script");
    expect(missing.error.scriptName).toBe("νCRS");
    expect(missing.error.discoveredScripts).toContain(hydraScripts().artifacts.crs.hash);
  });

  test("encodeQueryGetUTxOByTxIn matches consensus (len 2, tag 15) and decodes a CBOR UTxO map", async () => {
    const fx = registryOutputsFixture();
    const candidates = candidateScriptRegistryTxOutRefs([PUBLISHED_ID_HEAD, PUBLISHED_ID_CRS]);
    const query = encodeQueryGetUTxOByTxIn(6, candidates);
    // QueryIfCurrent 6 -> era query [15, [ [txid0,0], [txid1,0] ]].
    expect(query).toEqual(
      own(
        uint(0),
        own(
          uint(0),
          own(
            uint(6),
            own(
              uint(15),
              own(
                own(new CborBytes(new Uint8Array(new TxOutRef({ id: new Hash32(PUBLISHED_ID_HEAD), index: 0 }).id.toBuffer())), uint(0)),
                own(new CborBytes(new Uint8Array(new TxOutRef({ id: new Hash32(PUBLISHED_ID_CRS), index: 0 }).id.toBuffer())), uint(0)),
              ),
            ),
          ),
        ),
      ),
    );

    // Fake node answers the LSQ query with a CBOR map TxIn -> TxOut.
    const expectedQueryHex = toHex(encodeLsqQuery(query));
    const map = new CborMap(
      candidates.map((ref, i) => ({
        k: own(new CborBytes(new Uint8Array(ref.id.toBuffer())), uint(ref.index)),
        v: fx.entries[i]!.resolved.toCborObj(),
      })),
    );
    const fake = makeFakeNode((proto, payload, socket) => {
      if (proto !== P_LSQ) return false;
      const msg = decodeLsqMessage(payload);
      if (msg.kind === "acquire") {
        socket.sendFromServer(P_LSQ, lsqAcquiredReply());
        return true;
      }
      if (msg.kind !== "query") return false;
      if (toHex(payload) === expectedQueryHex) {
        // QueryIfCurrent Right UTxO = [map].
        socket.sendFromServer(P_LSQ, lsqResultReply(own(map)));
        return true;
      }
      if (toHex(payload) === toHex(encodeLsqQuery(queryGetCurrentEra()))) {
        socket.sendFromServer(P_LSQ, lsqResultReply(uint(6)));
        return true;
      }
      return false;
    });
    const client = await connectFake(fake);
    // Direct decode path first.
    const decoded = decodeUtxoByTxInResult(own(map));
    expect(decoded.length).toBe(2);
    expect(decoded[0]!.utxoRef.toString().toLowerCase()).toBe(`${PUBLISHED_ID_HEAD}#0`);
    expect(decoded[1]!.utxoRef.toString().toLowerCase()).toBe(`${PUBLISHED_ID_CRS}#0`);

    const result = await resolveScriptRegistryFromChain(client, [PUBLISHED_ID_HEAD, PUBLISHED_ID_CRS]);
    expect(result.ok).toBe(true);
    if (!result.ok) throw result.error;
    expect(result.registry.headReference.utxoRef.toString().toLowerCase()).toBe(
      `${PUBLISHED_ID_HEAD}#0`,
    );
    expect(result.registry.crsReference.utxoRef.toString().toLowerCase()).toBe(
      `${PUBLISHED_ID_CRS}#0`,
    );
    client.close();
  });
});

// ---------------------------------------------------------------------------
// 3. Observe flow -> ChainInput + ChainEvent callbacks
// ---------------------------------------------------------------------------

function initBlockFixture(): { bytes: Uint8Array; txIdHex: string; point: ChainPoint } {
  const initTx = makeConwayInitTx();
  const txIdHex = toHex(initTx.body.hash.toBuffer());
  const point = pointOf(42n, 0xaa);
  return { bytes: conwayBlockBytesAt([initTx], 42n, 1n), txIdHex, point };
}

describe("Direct chainSyncHandler observe flow", () => {
  test("RollForward Init block emits ChainInput HeadOpened + Observation/Tick ChainEvents", async () => {
    const fixture = initBlockFixture();
    const events: unknown[] = [];
    const inputs: unknown[] = [];
    const handler = new ChainSyncHandler({
      network: NETWORK,
      timeHandle: directTimeHandleFixture(),
      callback: (event) => events.push(event),
      onChainInput: (input, event) => inputs.push(`${event.kind}:${input.kind}`),
    });
    expect(handler.state.history.history[0]!.recordedAt).toBeNull();

    const result = await handler.onRollForward(fixture.point, fixture.bytes);
    expect(result.block.era).toBe("conway");
    expect(result.inputs.length).toBe(1);
    expect(inputs).toEqual(["Observation:HeadOpened"]);
    expect(events.length).toBe(2);
    expect((events[0] as { kind: string }).kind).toBe("Observation");
    expect((events[1] as { kind: string }).kind).toBe("Tick");
    const input = result.inputs[0]!;
    expect(input.kind).toBe("HeadOpened");
    if (input.kind !== "HeadOpened") throw new Error("expected HeadOpened");
    expect(input.headId.toHex()).toBe(HEAD_ID_HEX);
    expect(input.chainPoint).toEqual(fixture.point);
    expect(input.chainState.recordedAt).toEqual(fixture.point);
    expect(toHex(input.txId)).toBe(fixture.txIdHex);
    expect(handler.state.history.history.length).toBe(2);
    expect(handler.currentChainState().recordedAt).toEqual(fixture.point);

    // convertObservation port maps the HeadObservation to OnInitTx.
    const converted = convertObservation(LINEAR_TIME_HANDLE, input.observation);
    expect(converted?.kind).toBe("OnInitTx");
    expect((converted as { headId: { toHex(): string } }).headId.toHex()).toBe(HEAD_ID_HEX);

    // Rollback to slot 40 restores the initial (Idle) state.
    const rolled = await handler.onRollBackward(pointOf(40n, 0xbb));
    expect(rolled.chainEvent.kind).toBe("Rollback");
    expect(handler.state.history.history.length).toBe(1);
    expect(handler.currentChainState().recordedAt).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// 4. wait-for-inclusion: resolves on block, times out on rollback / deadline
// ---------------------------------------------------------------------------

describe("Direct wait-for-inclusion (submitted tx inclusion + rollback timeout)", () => {
  test("resolves included on the observed RollForward block carrying the tx", async () => {
    const fixture = initBlockFixture();
    const handler = new ChainSyncHandler({
      network: NETWORK,
      timeHandle: directTimeHandleFixture(),
    });
    const wait = handler.waitForInclusion(fromHex(fixture.txIdHex), { timeoutMs: 500 });
    expect(handler.pendingInclusionCount()).toBe(1);
    await handler.onRollForward(fixture.point, fixture.bytes);
    const outcome = await wait;
    expect(outcome.kind).toBe("included");
    if (outcome.kind !== "included") throw new Error("expected included");
    expect(outcome.point).toEqual(fixture.point);
    expect(outcome.blockNumber).toBe(1n);
    expect(handler.pendingInclusionCount()).toBe(0);
  });

  test("resolves timeout reason=rollback on RollBackward before inclusion", async () => {
    const fixture = initBlockFixture();
    const handler = new ChainSyncHandler({
      network: NETWORK,
      timeHandle: directTimeHandleFixture(),
    });
    const txId = fromHex("ab".repeat(32));
    const wait = handler.waitForInclusion(txId, { timeoutMs: 500 });
    await handler.onRollBackward(pointOf(40n, 0xbb));
    const outcome = await wait;
    expect(outcome.kind).toBe("timeout");
    if (outcome.kind !== "timeout") throw new Error("expected timeout");
    expect(outcome.reason).toBe("rollback");
    expect(outcome.point).toEqual(pointOf(40n, 0xbb));
    expect(handler.pendingInclusionCount()).toBe(0);
    // Sanity: the init tx was never included.
    expect(fixture.txIdHex.length).toBe(64);
  });

  test("resolves timeout reason=deadline when no block arrives", async () => {
    const handler = new ChainSyncHandler({
      network: NETWORK,
      timeHandle: directTimeHandleFixture(),
    });
    const outcome = await handler.waitForInclusion(fromHex("cd".repeat(32)), { timeoutMs: 20 });
    expect(outcome.kind).toBe("timeout");
    if (outcome.kind !== "timeout") throw new Error("expected timeout");
    expect(outcome.reason).toBe("deadline");
  });
});

// ---------------------------------------------------------------------------
// 5. Submit flow -> LocalTxSubmission wire frames
// ---------------------------------------------------------------------------

/** L1 protocol parameters shape (hydra-cluster/config/protocol-parameters.json). */
const RAW_L1_PROTOCOL_PARAMETERS = {
  txFeeFixed: 0,
  txFeePerByte: 0,
  utxoCostPerByte: 4310,
  executionUnitPrices: { priceMemory: 0, priceSteps: 0 },
  collateralPercentage: 150,
  committeeMaxTermLength: 365,
  committeeMinSize: 0,
  costModels: {
    PlutusV3: (
      JSON.parse(
        readFileSync(
          join(import.meta.dir, "..", "contracts", "genesis", "protocol-parameters-dijkstra.json"),
          "utf8",
        ),
      ) as { plutusV3CostModel: number[] }
    ).plutusV3CostModel,
  },
  dRepActivity: 20,
  dRepDeposit: 500000000,
  dRepVotingThresholds: {
    committeeNoConfidence: 0.6,
    committeeNormal: 0.67,
    hardForkInitiation: 0.6,
    motionNoConfidence: 0.67,
    ppEconomicGroup: 0.67,
    ppGovGroup: 0.75,
    ppNetworkGroup: 0.67,
    ppTechnicalGroup: 0.67,
    treasuryWithdrawal: 0.67,
    updateToConstitution: 0.75,
  },
  govActionDeposit: 100000000000,
  govActionLifetime: 30,
  maxBlockBodySize: 90112,
  maxBlockExecutionUnits: { memory: 62000000, steps: 20000000000 },
  maxBlockHeaderSize: 1100,
  maxCollateralInputs: 3,
  maxTxExecutionUnits: { memory: 14000000, steps: 10000000000 },
  maxTxSize: 10250,
  maxValueSize: 5000,
  minFeeRefScriptCostPerByte: 0,
  minPoolCost: 170000000,
  monetaryExpansion: 3.0e-3,
  poolPledgeInfluence: 0.3,
  poolRetireMaxEpoch: 18,
  poolVotingThresholds: {
    committeeNoConfidence: 0.51,
    committeeNormal: 0.51,
    hardForkInitiation: 0.51,
    motionNoConfidence: 0.51,
    ppSecurityGroup: 0.51,
  },
  protocolVersion: { major: 11, minor: 0 },
  stakeAddressDeposit: 2000000,
  stakePoolDeposit: 500000000,
  stakePoolTargetNum: 500,
  treasuryCut: 0.2,
} as const;

const L1_PROTOCOL_PARAMETERS = parseHydraProtocolParametersJson(
  JSON.stringify(RAW_L1_PROTOCOL_PARAMETERS),
  { adjust: false },
);

let builtInitCache: ReturnType<typeof buildInitTx> | null = null;

/** Build the node-built L1 Init tx (slice 15 builder) for the submit-flow tests. */
function builtInitTx(): ReturnType<typeof buildInitTx> {
  if (builtInitCache !== null) return builtInitCache;
  const walletAddress = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x11)));
  const seedUtxo = new UTxO({
    utxoRef: SEED_REF,
    resolved: new TxOut({ address: walletAddress, value: Value.lovelaces(5_000_000n) }),
  });
  const fundingRef = new TxOutRef({ id: new Hash32("cd".repeat(32)), index: 1 });
  const fundingUtxo = new UTxO({
    utxoRef: fundingRef,
    resolved: new TxOut({ address: walletAddress, value: Value.lovelaces(50_000_000n) }),
  });
  builtInitCache = buildInitTx({
    network: "testnet",
    protocolParams: L1_PROTOCOL_PARAMETERS,
    headParameters: HEAD_PARAMS,
    seedTxIn: SEED_REF,
    participants: PARTICIPANTS,
    utxos: [seedUtxo, fundingUtxo],
    changeAddress: walletAddress,
  });
  return builtInitCache;
}

describe("Direct LocalTxSubmission submit flow", () => {
  test("node-built Init L1 tx maps to lsLocalTxSubmit wire frame and Accepted", async () => {
    const frames: string[] = [];
    const fake = makeFakeNode((proto, payload, socket) => {
      if (proto !== P_TX_SUBMIT) return false;
      frames.push(toHex(payload));
      socket.sendFromServer(P_TX_SUBMIT, fromHex(HEX_TX_ACCEPT));
      return true;
    });
    const client = await connectFake(fake);
    const init = builtInitTx();
    const l1 = l1TxFromBuildResult(init, "conway");
    expect(toHex(l1.txId)).toBe(toHex(init.tx.body.hash.toBuffer()));
    expect(l1.era).toBe("conway");

    const result = await submitNodeTx(client, l1);
    expect(result.kind).toBe("Accepted");
    expect(frames.length).toBe(1);
    expect(frames[0]!).toBe(toHex(encodeLocalTxSubmit(init.txBytes, 6)));
    // Decoded frame is [0, [6, #6.24(txInMode)]], as a node expects.
    expect(decodeLocalTxSubmitMessage(fromHex(frames[0]!)).kind).toBe("submit");
    client.close();
  });

  test("rejected apply error -> Rejected PostTxError; era mismatch -> RebuildRequired", async () => {
    // Reject frame [2, [[6, []]]] is a Conway apply error, not an era mismatch.
    const applyErrFrame = fromHex(HEX_TX_REJECT_APPLY);
    expect(isEraMismatchError(decodeLocalTxSubmitMessage(applyErrFrame).kind === "rejected"
      ? (decodeLocalTxSubmitMessage(applyErrFrame) as { eraError: CborObj }).eraError
      : null)).toBe(false);

    const fakeApply = makeFakeNode((proto, payload, socket) => {
      if (proto !== P_TX_SUBMIT) return false;
      socket.sendFromServer(P_TX_SUBMIT, applyErrFrame);
      return true;
    });
    const clientA = await connectFake(fakeApply);
    const init = builtInitTx();
    const l1 = l1TxFromBuildResult(init);
    const rejected = await submitNodeTx(clientA, l1);
    expect(rejected.kind).toBe("Rejected");
    if (rejected.kind === "Accepted") throw new Error("expected rejected");
    expect(rejected.error.kind).toBe("FailedToPostTx");
    await expect(submitSigned(clientA, l1)).rejects.toMatchObject({ kind: "FailedToPostTx" });
    clientA.close();

    // Era mismatch frame [2, [[6, "Conway"], [7, "Dijkstra"]]].
    const eraMismatchFrame = Cbor.encode(
      own(
        uint(2),
        own(own(uint(6), new CborText("Conway")), own(uint(7), new CborText("Dijkstra"))),
      ),
    );
    const parsedEra = decodeLocalTxSubmitMessage(eraMismatchFrame);
    expect(parsedEra.kind).toBe("rejected");
    if (parsedEra.kind !== "rejected") throw new Error("expected rejected frame");
    expect(isEraMismatchError(parsedEra.eraError)).toBe(true);

    const fakeEra = makeFakeNode((proto, payload, socket) => {
      if (proto !== P_TX_SUBMIT) return false;
      socket.sendFromServer(P_TX_SUBMIT, eraMismatchFrame);
      return true;
    });
    const clientB = await connectFake(fakeEra);
    const rebuilt = await submitNodeTx(clientB, l1);
    expect(rebuilt.kind).toBe("RebuildRequired");
    clientB.close();
  });

  test("DirectChainComponent.submitPostChainTx builds via txBuilder then submits the wire frame", async () => {
    const frames: string[] = [];
    const fake = makeFakeNode((proto, payload, socket) => {
      if (proto !== P_TX_SUBMIT) return false;
      frames.push(toHex(payload));
      socket.sendFromServer(P_TX_SUBMIT, fromHex(HEX_TX_ACCEPT));
      return true;
    });
    const client = await connectFake(fake);
    const init = builtInitTx();
    const l1 = l1TxFromBuildResult(init);
    const postChainTx: PostChainTx = {
      kind: "InitTx",
      participants: PARTICIPANTS,
      headParameters: HEAD_PARAMS,
    };
    const saw = { kind: null as string | null };
    const component = new DirectChainComponent({
      client,
      network: NETWORK,
      timeHandle: directTimeHandleFixture(),
      txBuilder: async (input) => {
        saw.kind = input.postChainTx.kind;
        expect(input.chainContext).toBeNull();
        expect(input.chainState.recordedAt).toBeNull();
        return l1;
      },
    });
    expect(typeof component.postTx).toBe("function");
    const result = await component.submitPostChainTx(postChainTx);
    expect(result.kind).toBe("Accepted");
    expect(saw.kind).toBe("InitTx");
    expect(frames.length).toBe(1);
    expect(frames[0]!).toBe(toHex(encodeLocalTxSubmit(init.txBytes, 6)));
    client.close();
  });
});

// ---------------------------------------------------------------------------
// 6. Startup synchronisation (prefix selection + FindIntersect)
// ---------------------------------------------------------------------------

describe("Direct startup synchronisation (StartingDecision + FindIntersect)", () => {
  test("selectStartingPrefix: persisted / provided / genesis->tip fallback", () => {
    const persisted = [pointOf(10n, 0x01), pointOf(5n, 0x02)];
    expect(selectStartingPrefix([])).toEqual({
      points: [{ kind: "ChainPointAtGenesis" }],
      decision: null,
      needsTip: true,
    });

    const fromPersisted = selectStartingPrefix(persisted, null);
    expect(fromPersisted.needsTip).toBe(false);
    expect(fromPersisted.points).toEqual(persisted);
    expect(fromPersisted.decision).toEqual({
      kind: "FromPersisted",
      point: pointOf(10n, 0x01),
      startChainFromSet: false,
    });

    const ignoredGenesis = selectStartingPrefix(persisted, { kind: "genesis" });
    expect(ignoredGenesis.decision).toEqual({
      kind: "FromPersisted",
      point: pointOf(10n, 0x01),
      startChainFromSet: true,
    });

    const olderProvided = selectStartingPrefix(persisted, {
      kind: "point",
      slot: 7,
      headerHash: "0c".repeat(32),
    });
    expect(olderProvided.decision).toEqual({
      kind: "FromPersisted",
      point: pointOf(10n, 0x01),
      startChainFromSet: true,
    });

    const newerProvidedPoint: ChainPoint = pointOf(20n, 0x03);
    const provided = selectStartingPrefix(persisted, newerProvidedPoint);
    expect(provided.needsTip).toBe(false);
    expect(provided.points).toEqual([newerProvidedPoint]);
    expect(provided.decision).toEqual({ kind: "FromProvided", point: newerProvidedPoint });
  });

  test("synchronizeOnStartup sends FindIntersect with persisted prefix and requires IntersectFound", async () => {
    const persistedPoint = { slot: 10n, hash: new Uint8Array(32).fill(0x01) };
    const tip: N2cChainTip = {
      point: { slot: 10n, hash: new Uint8Array(32).fill(0x01) },
      blockNo: 7n,
    };
    const seenFrames: string[] = [];
    const fake = makeFakeNode((proto, payload, socket) => {
      if (proto !== P_CHAIN_SYNC) return false;
      seenFrames.push(toHex(payload));
      const msg = decodeChainSyncMessage(payload);
      if (msg.kind === "findIntersect") {
        socket.sendFromServer(
          P_CHAIN_SYNC,
          encodeChainSyncIntersectFound({ slot: 10n, hash: persistedPoint.hash }, tip),
        );
        return true;
      }
      return false;
    });
    const client = await connectFake(fake);
    const result = await synchronizeOnStartup(client, {
      persistedPoints: [{ kind: "ChainPoint", slot: 10n, hash: persistedPoint.hash }],
      startChainFrom: null,
    });
    expect(result.decision.kind).toBe("FromPersisted");
    expect(result.intersection.found).toBe(true);
    expect(seenFrames.length).toBe(1);
    client.close();

    // IntersectNotFound -> IntersectionNotFoundError.
    const fakeNotFound = makeFakeNode((proto, payload, socket) => {
      if (proto !== P_CHAIN_SYNC) return false;
      const msg = decodeChainSyncMessage(payload);
      if (msg.kind === "findIntersect") {
        socket.sendFromServer(
          P_CHAIN_SYNC,
          Cbor.encode(own(uint(6), own(own(), uint(7)))),
        );
        return true;
      }
      return false;
    });
    const clientNotFound = await connectFake(fakeNotFound);
    await expect(
      synchronizeOnStartup(clientNotFound, {
        persistedPoints: [{ kind: "ChainPoint", slot: 10n, hash: persistedPoint.hash }],
      }),
    ).rejects.toMatchObject({ name: "IntersectionNotFoundError" });
    clientNotFound.close();
  });

  test("synchronizeOnStartup from genesis queries LSQ tip (FromTip) then intersects the tip point", async () => {
    const tipPoint = { slot: 100n, hash: new Uint8Array(32).fill(0xaa) };
    const fake = makeFakeNode((proto, payload, socket) => {
      if (proto === P_LSQ) {
        const msg = decodeLsqMessage(payload);
        if (msg.kind === "acquire") {
          socket.sendFromServer(P_LSQ, lsqAcquiredReply());
          return true;
        }
        if (msg.kind === "query" && toHex(payload) === toHex(encodeLsqQuery(queryGetChainPoint()))) {
          socket.sendFromServer(
            P_LSQ,
            lsqResultReply(own(uint(100n), new CborBytes(tipPoint.hash))),
          );
          return true;
        }
      }
      if (proto === P_CHAIN_SYNC) {
        const msg = decodeChainSyncMessage(payload);
        if (msg.kind === "findIntersect") {
          socket.sendFromServer(
            P_CHAIN_SYNC,
            encodeChainSyncIntersectFound(tipPoint, { point: tipPoint, blockNo: 9n }),
          );
          return true;
        }
      }
      return false;
    });
    const client = await connectFake(fake);
    const result = await synchronizeOnStartup(client, {
      persistedPoints: [{ kind: "ChainPointAtGenesis" }],
    });
    expect(result.decision.kind).toBe("FromTip");
    expect(result.decision.kind === "FromTip" && chainPointSlot(result.decision.point)).toBe(100n);
    expect(result.points.length).toBe(1);
    client.close();
  });
});
