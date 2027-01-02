/**
 * Slice 29 gate — node loop wiring acceptance.
 *
 * What this file proves:
 *   1. A scripted init -> open -> snapshot-confirmation trace driven through the
 *      real node loop (hydrate + input queue + stepHydraNode + Outbox consumer)
 *      yields the same ordered Outcome and persisted StateEvent sequence as the
 *      pure reducer trace (golden scenario `init_open_snapshot`), with every
 *      effect executed once in order (no reduction in effect count).
 *   2. API pending transactions follow the HTTPServer re-rules for every route
 *      (NewTx / Decommit / Recover / SideLoadSnapshot), and api-transaction-
 *      timeout drops pending requests with OperationTimedOut per rule.
 *   3. Restart / replay from the SQLite hydra.db resumes with identical state
 *      and event ids, continuing the trace identically to an uninterrupted run.
 *   4. An outbox action failure does not lose already-persisted StateEvents;
 *      persistence happens before effects are submitted and the order is asserted.
 *   5. Node wiring: tick timer drives NodeSynced -> NodeUnsynced -> NodeSynced
 *      via env.unsyncedPeriod; stats; no circular imports; ported Haskell
 *      InputQueueSpec / OutboxSpec cases.
 *
 * Oracle: cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0), read from the pinned local checkout scratch/hydra-src
 * because slice research URLs 404ed on the trailing backtick (0/4 usable).
 */
import { afterAll, describe, expect, test } from "bun:test";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
} from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomUUID } from "node:crypto";
import {
  Address,
  Credential,
  ConwayTx,
  ConwayTxBody,
  ConwayTxOut,
  ConwayTxWitnessSet,
  Hash32,
  TxOutRef,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import {
  bytesToHex,
  deriveParty,
  generateSigningKey,
  hexToBytes,
  type HydraSigningKey,
  type Party,
} from "../src/crypto/hydraKeys";
import { signSnapshot } from "../src/crypto/snapshotSignature";
import { loadCRS } from "../src/accumulator/crs";
import { decodeLedgerTx } from "../src/ledger/applyTx";
import { snapshot, type Snapshot, type SnapshotUTxO } from "../src/wire/snapshot";
import { HeadId, multiSignature, type HeadParameters, type Signature, type Tx, type TxId } from "../src/wire/headTypes";
import type { Message } from "../src/wire/messages";
import {
  chainPoint,
  chainSlot,
  chainState,
  HeadSeed,
  initialChainTime,
  maximumSnapshotLimits,
  OnChainId,
  utcTimeFromPosixMillis,
  validationError,
  type ChainEvent,
  type ChainPoint,
  type ChainStateAt,
  type ClientInput,
  type ClientMessage,
  type Input,
  type OnChainTx,
  type Outcome,
  type PostChainTx,
  type UtcTime,
} from "../src/headLogic/types";
import {
  aggregateNodeState,
  encodeNodeState,
  getSnapshot,
  initNodeState,
  nodeStateToJson,
  type NodeState,
} from "../src/headLogic/state";
import {
  aggregateChainStateHistory,
  initHistory,
  type ChainStateHistory,
} from "../src/headLogic/chainHistory";
import {
  collectStateChanged,
  outcomeToJson,
  runHeadLogicTrace,
  type HeadLogicTraceStep,
} from "../src/headLogic/index";
import {
  mkInterpreterConfig,
  type InterpreterConfig,
} from "../src/headLogic/interpreter";
import {
  applyTxTo,
  inputsAvailable,
  type ApplyOutcome,
  type RuleEnvironment,
} from "../src/headLogic/openSnapshot";
import {
  DEFAULT_DEPOSIT_ACTIVATION,
} from "../src/headLogic/depositsFanout";
import type { ChainRuleEnvironment } from "../src/headLogic/closeContest";
import {
  stateEventToJson,
  type StateEventValue,
} from "../src/headLogic/stateEvent";
import {
  openEventStore,
  GENESIS_CHAIN_STATE,
  type EventStore,
  type ReplayResult,
} from "../src/storage/eventStore";
import {
  createInputQueue,
  InputQueueFullError,
  INPUT_QUEUE_CAPACITY,
  type Queued,
} from "../src/node/inputQueue";
import {
  newOutbox,
  OutboxActionError,
  type OutboxAction,
  type StallBounds,
} from "../src/node/outbox";
import {
  addEventSink,
  connect,
  createApiEventSink,
  hydrate,
  mkEventSink,
  nodeStats,
  ParameterMismatchError,
  stepHydraNode,
  txIdHexOfTx,
  type ApiServerOutput,
  type ApiTimedServerOutput,
  type EventSink,
  type HydraNode,
} from "../src/node/node";
import {
  ApiPendingTransactions,
  NodeLoop,
  SlotTickTimer,
  showNominalDiffTime,
  type ApiResponse,
  type ApiRoute,
} from "../src/node/loop";
import { timeHandle } from "../src/headLogic/closeContest";

// ---------------------------------------------------------------------------
// Fixtures (same shape as tests/headLogic.trace.test.ts)
// ---------------------------------------------------------------------------

const crs = loadCRS();
const aliceSk = generateSigningKey("alice-29-loop");
const bobSk = generateSigningKey("bob-29-loop");
const carolSk = generateSigningKey("carol-29-loop");
const alice = deriveParty(aliceSk);
const bob = deriveParty(bobSk);
const carol = deriveParty(carolSk);
const parties: readonly Party[] = [alice, bob, carol];
const signingKeys: readonly HydraSigningKey[] = [aliceSk, bobSk, carolSk];

const HEAD_ID = HeadId.fromHex("11".repeat(32));
const HEAD_SEED = HeadSeed.fromHex("22".repeat(32));
const HEAD_PARAMS: HeadParameters = {
  contestationPeriod: 100n,
  depositPeriod: 3_600_000_000_000_000n,
  parties,
};
const PARTICIPANTS: readonly OnChainId[] = [
  OnChainId.fromHex("a0".repeat(32)),
  OnChainId.fromHex("b0".repeat(32)),
];

const CHAIN_STATE: ChainStateAt = { spendableUTxO: [], recordedAt: null };
const ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x33)));

function conwayOut(q: bigint): ConwayTxOut {
  return new ConwayTxOut({ address: ADDR, value: Value.lovelaces(q) });
}

function refOf(seedByte: number, index = 0): TxOutRef {
  return new TxOutRef({ id: new Hash32(new Uint8Array(32).fill(seedByte)), index });
}

function entry(ref: TxOutRef, resolved: ConwayTxOut): UTxO {
  return new UTxO({ utxoRef: ref, resolved: resolved as unknown as UTxO["resolved"] });
}

function buildTx(
  inputs: readonly { ref: TxOutRef; resolved: ConwayTxOut }[],
  outputs: readonly ConwayTxOut[],
): Tx {
  const body = new ConwayTxBody({
    inputs: inputs.map((i) => new UTxO({ utxoRef: i.ref, resolved: i.resolved })) as unknown as [
      UTxO,
      ...UTxO[],
    ],
    outputs: [...outputs],
    fee: 0n,
  });
  const tx = new ConwayTx({ body, witnesses: new ConwayTxWitnessSet({}) });
  return tx.toCborBytes();
}

function txIdHex(tx: Tx): string {
  return decodeLedgerTx(tx).txId;
}

const tx0 = buildTx([], [conwayOut(700_000n)]);
const tx0IdHex = txIdHex(tx0);
const tx0Out = conwayOut(700_000n);
const OUT0_REF = new TxOutRef({ id: new Hash32(hexToBytes(tx0IdHex)), index: 0 });
const OUT0_ENTRY = entry(OUT0_REF, tx0Out);
const tx1 = buildTx([], [conwayOut(800_000n)]);
const tx1IdHex = txIdHex(tx1);
const DEPOSIT_TXID = new Uint8Array(32).fill(0x2a);

function sig(sk: HydraSigningKey, snap: Snapshot): Signature {
  return signSnapshot(sk, snap, crs);
}

function multiSig(snap: Snapshot): ReturnType<typeof multiSignature> {
  return multiSignature(signingKeys.map((sk) => sig(sk, snap)));
}

function snapFixture(number: bigint, confirmed: readonly Tx[], utxo: SnapshotUTxO): Snapshot {
  return snapshot({
    headId: HEAD_ID,
    version: 0n,
    number,
    confirmed,
    utxo,
    utxoToCommit: null,
    depositTxId: null,
    utxoToDecommit: null,
  });
}

const snap1 = snapFixture(1n, [tx0], [OUT0_ENTRY]);

function makeEnv(overrides: Partial<ChainRuleEnvironment> = {}): ChainRuleEnvironment {
  return {
    snapshotLimits: maximumSnapshotLimits,
    party: alice,
    otherParties: [bob, carol],
    participants: PARTICIPANTS,
    contestationPeriod: HEAD_PARAMS.contestationPeriod,
    depositPeriod: HEAD_PARAMS.depositPeriod,
    depositActivation: DEFAULT_DEPOSIT_ACTIVATION,
    configuredPeers: "alice@127.0.0.1:6001,bob@127.0.0.1:6002,carol@127.0.0.1:6003",
    ...overrides,
  };
}

function simpleLedger(_slot: bigint, utxo: SnapshotUTxO, tx: Tx): ApplyOutcome {
  if (!inputsAvailable(tx, utxo)) {
    return { ok: false, error: validationError("transaction inputs are not available to the head") };
  }
  return { ok: true, utxo: applyTxTo(tx, utxo) };
}

function configFor(sk: HydraSigningKey = aliceSk): InterpreterConfig {
  return mkInterpreterConfig({
    signingKey: sk,
    party: deriveParty(sk),
    transactionApplication: simpleLedger,
    crs,
  });
}

// Message fixtures ---------------------------------------------------------

function reqTxMsg(tx: Tx): Message {
  return { kind: "ReqTx", transaction: tx } as unknown as Message;
}

function reqSnMsg(
  snapshotNumber: bigint,
  transactionIds: readonly TxId[],
): Message {
  return {
    kind: "ReqSn",
    snapshotVersion: 0n,
    snapshotNumber,
    transactionIds,
    decommitTx: null,
    depositTxId: null,
  } as unknown as Message;
}

function ackSnMsg(signed: Signature, snapshotNumber: bigint): Message {
  return { kind: "AckSn", signed, snapshotNumber } as unknown as Message;
}

function clientInputToInput(ci: ClientInput): Input {
  return { kind: "ClientInput", clientInput: ci };
}

function observeInput(observedTx: OnChainTx, cs: ChainStateAt): Input {
  return { kind: "ChainInput", chainEvent: { kind: "Observation", observedTx, newChainState: cs } };
}

function tickInput(chainTime: UtcTime, slot: bigint, hashByte: number): Input {
  return {
    kind: "ChainInput",
    chainEvent: {
      kind: "Tick",
      chainTime,
      chainPoint: chainPoint(chainSlot(slot), new Uint8Array(32).fill(hashByte)),
    },
  };
}

function networkInput(ttl: bigint, sender: Party, msg: Message): Input {
  return { kind: "NetworkInput", ttl, networkEvent: { kind: "ReceivedMessage", sender, msg } };
}

/** Golden scenario steps (same inputs as headLogic.trace `init_open_snapshot`). */
const goldenSteps: HeadLogicTraceStep[] = [
  {
    label: "tick-catches-up",
    now: initialChainTime,
    input: tickInput(initialChainTime, 0n, 0),
  },
  {
    label: "client-init",
    now: initialChainTime,
    input: clientInputToInput({ kind: "Init" }),
  },
  {
    label: "observe-init",
    now: initialChainTime,
    input: observeInput(
      {
        kind: "OnInitTx",
        headId: HEAD_ID,
        headSeed: HEAD_SEED,
        headParameters: HEAD_PARAMS,
        participants: PARTICIPANTS,
      },
      chainState(1),
    ),
  },
  {
    label: "client-newtx",
    now: initialChainTime,
    input: clientInputToInput({ kind: "NewTx", transaction: tx0 }),
  },
  {
    label: "reqtx-from-bob",
    now: initialChainTime,
    input: networkInput(1n, bob, reqTxMsg(tx0)),
  },
  {
    label: "reqsn-from-alice",
    now: initialChainTime,
    input: networkInput(1n, alice, reqSnMsg(1n, [hexToBytes(tx0IdHex)])),
  },
  {
    label: "acksn-from-bob",
    now: initialChainTime,
    input: networkInput(1n, bob, ackSnMsg(sig(bobSk, snap1), 1n)),
  },
  {
    label: "acksn-from-carol",
    now: initialChainTime,
    input: networkInput(1n, carol, ackSnMsg(sig(carolSk, snap1), 1n)),
  },
  {
    label: "acksn-from-alice",
    now: initialChainTime,
    input: networkInput(1n, alice, ackSnMsg(sig(aliceSk, snap1), 1n)),
  },
];

function enqueueInput(loop: NodeLoop, input: Input): void {
  switch (input.kind) {
    case "ChainInput":
      loop.enqueueChainEvent(input.chainEvent);
      return;
    case "ClientInput":
      loop.enqueueClientInput(input.clientInput);
      return;
    case "NetworkInput":
      if (input.networkEvent.kind === "ReceivedMessage") {
        loop.deliverNetworkMessage(input.networkEvent.sender, input.networkEvent.msg);
      } else {
        loop.connectivity(input.networkEvent.connectivity);
      }
      return;
  }
}

// In-memory EventStore for deterministic loop scenarios (no file IO) --------

class MemoryEventStore implements EventStore {
  readonly persistenceDir = "memory";
  readonly dbPath = ":memory:";
  readonly lockPath = "";
  readonly rotateAfter = null;
  readonly events: StateEventValue[];
  private readonly initialChainState: ChainStateAt;
  private readonly onAppend: ((events: readonly StateEventValue[]) => void) | null;

  constructor(
    events: StateEventValue[] = [],
    initialChainState: ChainStateAt = CHAIN_STATE,
    onAppend: ((events: readonly StateEventValue[]) => void) | null = null,
  ) {
    this.events = [...events];
    this.initialChainState = initialChainState;
    this.onAppend = onAppend;
  }

  get lastEventId(): bigint {
    return this.events.length > 0 ? this.events[this.events.length - 1]!.eventId : 0n;
  }

  append(event: StateEventValue): boolean {
    if (this.events.length > 0 && event.eventId <= this.lastEventId) return false;
    this.onAppend?.([event]);
    this.events.push(event);
    return true;
  }

  appendMany(events: readonly StateEventValue[]): number {
    if (events.length === 0) return 0;
    const fresh = events.filter(
      (e) => this.events.length === 0 || e.eventId > this.lastEventId || e.eventId > events[0]!.eventId,
    );
    // Simple sequential insert for strictly increasing ids.
    let inserted = 0;
    const newly: StateEventValue[] = [];
    for (const event of events) {
      if (this.events.length > 0 && event.eventId <= this.lastEventId) continue;
      this.events.push(event);
      newly.push(event);
      inserted += 1;
    }
    void fresh;
    if (inserted > 0) this.onAppend?.(newly);
    return inserted;
  }

  replay(): ReplayResult {
    let nodeState = initNodeState(this.initialChainState);
    let history = initHistory(this.initialChainState);
    for (const event of this.events) {
      nodeState = aggregateNodeState(nodeState, event.stateChanged);
      history = aggregateChainStateHistory(history, event.stateChanged);
    }
    return {
      events: [...this.events],
      nodeState,
      chainStateHistory: history,
      lastEventId: this.lastEventId,
      eventCount: this.events.length,
      tailError: null,
    };
  }

  rotate(_logId: bigint, _checkpoint: StateEventValue): void {}

  close(): void {}
}

const silentLogger = (_line: string): void => {};

function loopWithMemoryStore(
  store: MemoryEventStore,
  options?: {
    readonly env?: ChainRuleEnvironment;
    readonly interpreter?: InterpreterConfig;
    readonly eventSinks?: readonly EventSink[];
    readonly initialWallMs?: bigint;
    readonly tickTimer?: SlotTickTimer | null;
    readonly apiTransactionTimeoutSeconds?: number;
    readonly hooks?: {
      readonly chainPost?: (tx: PostChainTx) => void;
      readonly networkBroadcast?: (msg: Message) => void;
      readonly serverSend?: (msg: ClientMessage) => void;
    };
  },
): NodeLoop {
  return new NodeLoop({
    env: options?.env ?? makeEnv(),
    interpreter: options?.interpreter ?? configFor(),
    initialChainState: CHAIN_STATE,
    eventStore: store,
    eventSinks: options?.eventSinks,
    apiTransactionTimeoutSeconds: options?.apiTransactionTimeoutSeconds,
    logger: silentLogger,
    initialWallMs: options?.initialWallMs,
    tickTimer: options?.tickTimer,
    hooks: options?.hooks,
  });
}

// ---------------------------------------------------------------------------
// 1. Scripted golden trace through the real node loop
// ---------------------------------------------------------------------------

describe("node loop golden scenario (init_open_snapshot)", () => {
  test("scripted input trace yields the reducer outcomes and ordered effects", () => {
    const store = new MemoryEventStore();
    const loop = loopWithMemoryStore(store);
    for (const step of goldenSteps) enqueueInput(loop, step.input);
    const results = loop.runToCompletion({ pollTimers: false });
    expect(results.length).toBe(goldenSteps.length);
    expect(results.every((r) => r.outcome.kind === "Continue")).toBe(true);

    // Pure reducer oracle on the same inputs (golden mechanics).
    const trace = runHeadLogicTrace({
      env: makeEnv(),
      config: configFor(),
      initialState: initNodeState(CHAIN_STATE),
      steps: goldenSteps,
    });
    expect(results.map((r) => outcomeToJson(r.outcome))).toEqual(
      trace.outcomes.map(outcomeToJson),
    );

    // Persisted StateEvents: identical sequence and ids to the reducer trace.
    expect(loop.emittedStateEvents.map(stateEventToJson)).toEqual(
      trace.stateEvents.map(stateEventToJson),
    );
    expect(store.replay().events.map(stateEventToJson)).toEqual(
      trace.stateEvents.map(stateEventToJson),
    );
    expect(store.replay().events.every((e, i) => e.eventId === BigInt(i))).toBe(true);

    // Effects executed exactly once, in order, no reduction vs golden count.
    const reducerEffectCount = trace.outcomes.reduce(
      (sum, outcome) => sum + (outcome.kind === "Continue" ? outcome.effects.length : 0),
      0,
    );
    expect(reducerEffectCount).toBe(4);
    expect(results.reduce((sum, r) => sum + r.effectsProcessed, 0)).toBe(4);
    expect(loop.postedChainTxs.map((tx) => tx.kind)).toEqual(["InitTx"]);
    expect(loop.emittedNetwork.map((m) => m.kind)).toEqual(["ReqTx", "ReqSn", "AckSn"]);
    expect(loop.sentClientMessages).toEqual([]);
    expect(
      loop.postedChainTxs.length + loop.emittedNetwork.length + loop.sentClientMessages.length,
    ).toBe(reducerEffectCount);

    // API ServerOutput emissions in StateEvent order (internal events skipped).
    const outputTags = loop.apiChannel.map((event) => {
      expect(event.kind).toBe("Output");
      return event.kind === "Output" ? event.timed.output.tag : "?";
    });
    expect(outputTags).toEqual(["NodeSynced", "HeadIsOpen", "TxValid", "SnapshotConfirmed"]);
    const snapshotOutput = loop.apiChannel.find(
      (e) => e.kind === "Output" && e.timed.output.tag === "SnapshotConfirmed",
    );
    expect(snapshotOutput?.kind).toBe("Output");
    if (snapshotOutput?.kind === "Output" && snapshotOutput.timed.output.tag === "SnapshotConfirmed") {
      expect(snapshotOutput.timed.output.snapshot.number).toBe(1n);
      expect(snapshotOutput.timed.output.snapshot.confirmed.length).toBe(1);
    }

    // Stats after the confirmed snapshot.
    const stats = loop.stats();
    expect(stats.phase).toBe("open");
    expect(stats.synchronized).toBe(true);
    expect(stats.queuedInputs).toBe(0);
    expect(stats.parkedInputs).toBe(0);
    expect(stats.confirmedNumber).toBe(1);
    expect(stats.snapshotPending).toBe(false);
    expect(stats.missingSignatures).toBe(0);
    expect(stats.decommitState).toBe("none");
    expect(stats.fanoutMode).toBe("none");

    // Machine-readable logs include hydration, input, persist and outbox events.
    const lines = loop.logLines;
    expect(lines.some((l) => l.startsWith("event=node_hydrate"))).toBe(true);
    expect(lines.some((l) => l.startsWith("event=node_state_event"))).toBe(true);
    expect(lines.some((l) => l.startsWith("event=outbox_submit"))).toBe(true);
    expect(lines.some((l) => l.startsWith("event=outbox_complete"))).toBe(true);
    expect(lines.some((l) => l.startsWith("event=node_stats"))).toBe(true);
  });

  test("InputSnapshotConfirmed resolution rule: snapshot confirmed tx matches API submit", () => {
    const manager = new ApiPendingTransactions({ apiTransactionTimeoutSeconds: 300, logger: silentLogger });
    const req = manager.register("NewTx", { kind: "NewTx", transaction: tx0 }, 0);
    const hit = manager.feedOutput(
      outputWith({
        tag: "SnapshotConfirmed",
        headId: HEAD_ID,
        snapshot: snap1,
        signatures: multiSig(snap1),
      }),
      1000,
    );
    expect(hit.length).toBe(1);
    expect(hit[0]!.requestId).toBe(req.id);
    expect(hit[0]!.status).toBe(200);
    expect(hit[0]!.body).toEqual({ tag: "SubmitTxConfirmed", snapshotNumber: 1n });
    expect(manager.pendingCount()).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// 2. API pending transactions: rules + timeout drops pending per route
// ---------------------------------------------------------------------------

function outputWith(output: ApiServerOutput): ApiTimedServerOutput {
  return { seq: 1n, time: utcTimeFromPosixMillis(0n), output };
}

function clientMessage(msg: ClientMessage): ClientMessage {
  return msg;
}

describe("API pending transactions (HTTPServer wait rules)", () => {
  test("timeout drops every pending route with OperationTimedOut tag and message", () => {
    const manager = new ApiPendingTransactions({
      apiTransactionTimeoutSeconds: 2,
      logger: silentLogger,
    });
    const sideLoadInput: ClientInput = { kind: "SideLoadSnapshot", snapshot: { kind: "ConfirmedSnapshot", snapshot: snap1, signatures: multiSig(snap1) } } as unknown as ClientInput;
    const requests = [
      manager.register("NewTx", { kind: "NewTx", transaction: tx0 }, 0),
      manager.register("Decommit", { kind: "Decommit", decommitTx: tx1 }, 0),
      manager.register("Recover", { kind: "Recover", recoverTxId: DEPOSIT_TXID }, 0),
      manager.register("SideLoadSnapshot", sideLoadInput, 0),
    ];
    expect(manager.pendingCount()).toBe(4);
    expect(manager.tick(1999)).toEqual([]);
    expect(manager.pendingCount()).toBe(4);
    const fired = manager.tick(2000);
    expect(fired.length).toBe(4);
    expect(manager.pendingCount()).toBe(0);
    expect(fired.map((r) => r.status)).toEqual([202, 202, 202, 202]);
    expect(fired.map((r) => r.timedOut)).toEqual([true, true, true, true]);
    expect(fired.map((r) => r.requestId)).toEqual(requests.map((r) => r.id));
    expect(fired[0]!.body).toEqual({
      tag: "SubmitTxSubmitted",
      timeout: "Transaction submission timed out after 2 seconds",
    });
    expect(fired[1]!.body).toEqual({
      tag: "DecommitSubmitted",
      timeout: "Operation timed out after 2 seconds",
    });
    expect(fired[2]!.body).toEqual({
      tag: "RecoverSubmitted",
      timeout: "Operation timed out after 2 seconds",
    });
    expect(fired[3]!.body).toEqual({
      tag: "SideLoadSnapshotSubmitted",
      timeout: "Operation timed out after 2 seconds",
    });
    // Dropped: later ticks never re-fire them.
    expect(manager.tick(5000)).toEqual([]);
    expect(manager.responses.length).toBe(4);
  });

  test("resolved pending request before timeout is removed and not timed out", () => {
    const manager = new ApiPendingTransactions({ apiTransactionTimeoutSeconds: 5, logger: silentLogger });
    manager.register("NewTx", { kind: "NewTx", transaction: tx0 }, 0);
    const hit = manager.feedOutput(
      outputWith({
        tag: "TxValid",
        headId: HEAD_ID,
        transactionId: hexToBytes(tx0IdHex),
      }),
      1000,
    );
    expect(hit[0]!.status).toBe(202);
    expect(hit[0]!.body).toEqual({ tag: "SubmitTxSubmitted" });
    expect(manager.pendingCount()).toBe(0);
    expect(manager.tick(5000)).toEqual([]);
  });

  test("NewTx rules: TxInvalid, unsynced, stalled (tx-guarded) and SnapshotConfirmed", () => {
    const manager = new ApiPendingTransactions({ apiTransactionTimeoutSeconds: 5, logger: silentLogger });
    // TxInvalid with another tx does not resolve.
    manager.register("NewTx", { kind: "NewTx", transaction: tx0 }, 0);
    const otherInvalid = manager.feedOutput(
      outputWith({
        tag: "TxInvalid",
        headId: HEAD_ID,
        utxo: [],
        transaction: tx1,
        validationError: validationError("other tx invalid"),
      }),
      100,
    );
    expect(otherInvalid).toEqual([]);
    expect(manager.pendingCount()).toBe(1);
    const invalid = manager.feedOutput(
      outputWith({
        tag: "TxInvalid",
        headId: HEAD_ID,
        utxo: [],
        transaction: tx0,
        validationError: validationError("insufficient lovelace"),
      }),
      200,
    );
    expect(invalid[0]!.status).toBe(400);
    expect(invalid[0]!.body).toEqual({ tag: "SubmitTxInvalid", validationError: "insufficient lovelace" });

    // Unsynced refusal resolves any NewTx waiter with 503.
    manager.register("NewTx", { kind: "NewTx", transaction: tx1 }, 0);
    const unsynced = manager.feedClientMessage(
      {
        kind: "RejectedInputBecauseUnsynced",
        clientInput: { kind: "NewTx", transaction: tx1 },
        drift: 5_000_000_000_000n,
      },
      300,
    );
    expect(unsynced[0]!.status).toBe(503);
    expect(unsynced[0]!.body).toEqual({
      tag: "SubmitTxRejected",
      reason: "Node is out of sync with chain, drift: 5",
    });

    // Broadcast stalled is guarded on the transaction.
    manager.register("NewTx", { kind: "NewTx", transaction: tx0 }, 0);
    const otherStalled = manager.feedClientMessage(
      {
        kind: "RejectedInputBecauseBroadcastStalled",
        clientInput: { kind: "NewTx", transaction: tx1 },
        pendingBroadcasts: 42n,
        stallReason: "NoProgress",
      },
      400,
    );
    expect(otherStalled).toEqual([]);
    expect(manager.pendingCount()).toBe(1);
    const stalled = manager.feedClientMessage(
      {
        kind: "RejectedInputBecauseBroadcastStalled",
        clientInput: { kind: "NewTx", transaction: tx0 },
        pendingBroadcasts: 42n,
        stallReason: "NoProgress",
      },
      500,
    );
    expect(stalled[0]!.status).toBe(503);
    expect(stalled[0]!.body).toEqual({
      tag: "SubmitTxRejected",
      reason: "Node's outbound message queue is not draining, 42 messages pending",
    });
  });

  test("Decommit rules: final/invalid/CommandFailed/unsynced/stalled tx guard", () => {
    const manager = new ApiPendingTransactions({ apiTransactionTimeoutSeconds: 5, logger: silentLogger });
    manager.register("Decommit", { kind: "Decommit", decommitTx: tx0 }, 0);
    const ok = manager.feedOutput(
      outputWith({ tag: "DecommitFinalized", headId: HEAD_ID, distributedUTxO: [] }),
      100,
    );
    expect(ok[0]!.status).toBe(200);
    expect(ok[0]!.body).toBe("OK");

    manager.register("Decommit", { kind: "Decommit", decommitTx: tx0 }, 0);
    const invalid = manager.feedOutput(
      outputWith({
        tag: "DecommitInvalid",
        headId: HEAD_ID,
        decommitTx: tx0,
        decommitInvalidReason: { kind: "DecommitAlreadyInFlight", otherDecommitTxId: new Uint8Array(32) },
      }),
      100,
    );
    expect(invalid[0]!.status).toBe(400);
    expect(invalid[0]!.body).toBe("Decommit invalid");

    manager.register("Decommit", { kind: "Decommit", decommitTx: tx1 }, 0);
    const failed = manager.feedClientMessage(
      { kind: "CommandFailed", clientInput: { kind: "Decommit", decommitTx: tx1 }, state: {} },
      100,
    );
    expect(failed[0]!.status).toBe(400);
    expect(failed[0]!.body).toBe("Decommit failed");

    manager.register("Decommit", { kind: "Decommit", decommitTx: tx0 }, 0);
    const unsynced = manager.feedClientMessage(
      {
        kind: "RejectedInputBecauseUnsynced",
        clientInput: { kind: "Decommit", decommitTx: tx0 },
        drift: 1_500_000_000_000n,
      },
      100,
    );
    expect(unsynced[0]!.status).toBe(503);
    expect(unsynced[0]!.body).toBe(
      "Decommit failed because because node is out of sync with chain, drift: 1.5",
    );

    manager.register("Decommit", { kind: "Decommit", decommitTx: tx0 }, 0);
    const otherStalled = manager.feedClientMessage(
      {
        kind: "RejectedInputBecauseBroadcastStalled",
        clientInput: { kind: "Decommit", decommitTx: tx1 },
        pendingBroadcasts: 7n,
        stallReason: "BacklogFull",
      },
      100,
    );
    expect(otherStalled).toEqual([]);
    expect(manager.pendingCount()).toBe(1);
    const stalled = manager.feedClientMessage(
      {
        kind: "RejectedInputBecauseBroadcastStalled",
        clientInput: { kind: "Decommit", decommitTx: tx0 },
        pendingBroadcasts: 7n,
        stallReason: "BacklogFull",
      },
      200,
    );
    expect(stalled[0]!.status).toBe(503);
    expect(stalled[0]!.body).toBe(
      "Decommit failed because because the node's outbound message queue is backed up faster than it can send, 7 messages pending",
    );
  });

  test("Recover and SideLoadSnapshot rules", () => {
    const manager = new ApiPendingTransactions({ apiTransactionTimeoutSeconds: 5, logger: silentLogger });
    // Recover.
    manager.register("Recover", { kind: "Recover", recoverTxId: DEPOSIT_TXID }, 0);
    const recovered = manager.feedOutput(
      outputWith({
        tag: "CommitRecovered",
        headId: HEAD_ID,
        recoveredUTxO: [],
        recoveredTxId: DEPOSIT_TXID,
      }),
      100,
    );
    expect(recovered[0]!.status).toBe(200);
    expect(recovered[0]!.body).toBe("OK");

    manager.register("Recover", { kind: "Recover", recoverTxId: DEPOSIT_TXID }, 0);
    const recoverFailed = manager.feedClientMessage(
      { kind: "CommandFailed", clientInput: { kind: "Recover", recoverTxId: DEPOSIT_TXID }, state: {} },
      100,
    );
    expect(recoverFailed[0]!.status).toBe(400);
    expect(recoverFailed[0]!.body).toBe("Recover failed");

    // SideLoadSnapshot.
    const sideInput: ClientInput = {
      kind: "SideLoadSnapshot",
      snapshot: { kind: "ConfirmedSnapshot", snapshot: snap1, signatures: multiSig(snap1) },
    } as unknown as ClientInput;
    manager.register("SideLoadSnapshot", sideInput, 0);
    const sideLoaded = manager.feedOutput(
      outputWith({ tag: "SnapshotSideLoaded", headId: HEAD_ID, snapshotNumber: 1n }),
      100,
    );
    expect(sideLoaded[0]!.status).toBe(200);
    expect(sideLoaded[0]!.body).toBe("OK");

    manager.register("SideLoadSnapshot", sideInput, 0);
    const rejected = manager.feedClientMessage(
      clientMessage({
        kind: "SideLoadSnapshotRejected",
        clientInput: sideInput,
        requirementFailure: {
          kind: "SideLoadSnNumberInvalid",
          requestedSn: 5n,
          lastSeenSn: 3n,
        },
      }),
      100,
    );
    expect(rejected[0]!.status).toBe(400);
    expect(rejected[0]!.body).toEqual({
      kind: "SideLoadSnNumberInvalid",
      requestedSn: 5n,
      lastSeenSn: 3n,
    });

    manager.register("SideLoadSnapshot", sideInput, 0);
    const unsynced = manager.feedClientMessage(
      {
        kind: "RejectedInputBecauseUnsynced",
        clientInput: sideInput,
        drift: 2_000_000_000_000n,
      },
      100,
    );
    expect(unsynced[0]!.status).toBe(503);
    expect(unsynced[0]!.body).toBe(
      "Side-load snapshot failed because node is out of sync with chain, drift: 2",
    );
  });

  test("loop integration: pending NewTx waits through CommandFailed and times out", () => {
    const store = new MemoryEventStore();
    const loop = loopWithMemoryStore(store, { apiTransactionTimeoutSeconds: 5 });
    // Bring the idle node in sync first.
    loop.enqueueChainEvent({ kind: "Tick", chainTime: initialChainTime, chainPoint: chainPoint(0n, new Uint8Array(32)) });
    loop.step();
    // Idle NewTx: emits CommandFailed (which does not resolve SubmitTx), stays pending.
    const req = loop.submitTx(tx0);
    loop.step();
    expect(loop.apiPendingTransactions.pendingCount()).toBe(1);
    expect(loop.sentClientMessages.at(-1)?.kind).toBe("CommandFailed");
    // Decommit in idle resolves immediately with 400 CommandFailed (not pending).
    const decReq = loop.submitApiRequest("Decommit", { kind: "Decommit", decommitTx: tx1 });
    loop.step();
    const decResponse = loop.apiPendingTransactions.responses.find((r) => r.requestId === decReq.id);
    expect(decResponse?.status).toBe(400);
    expect(decResponse?.body).toBe("Decommit failed");
    // Advance past the 5 second API timeout: the NewTx waiter is dropped.
    loop.advance(5000);
    const polled = loop.pollTimers();
    expect(polled.timeouts.length).toBe(1);
    expect(polled.timeouts[0]!.requestId).toBe(req.id);
    expect(polled.timeouts[0]!.status).toBe(202);
    expect(polled.timeouts[0]!.body).toEqual({
      tag: "SubmitTxSubmitted",
      timeout: "Transaction submission timed out after 5 seconds",
    });
    expect(loop.apiPendingTransactions.pendingCount()).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// 3. Restart / replay from SQLite hydra.db resumes with identical state
// ---------------------------------------------------------------------------

describe("restart / replay (SQLite hydra.db)", () => {
  const restartDir = join(tmpdir(), `hydra-ts-node-loop-${randomUUID()}`);
  afterAll(() => {
    rmSync(restartDir, { recursive: true, force: true });
  });

  test("prefix persisted, reopened, replayed to sinks, continuation equals uninterrupted", () => {
    // Uninterrupted run (memory store) for exact comparison.
    const fullStore = new MemoryEventStore();
    const fullLoop = loopWithMemoryStore(fullStore);
    for (const step of goldenSteps) enqueueInput(fullLoop, step.input);
    fullLoop.runToCompletion({ pollTimers: false });
    const fullState = fullLoop.nodeState();
    const fullHistory = fullLoop.chainStateHistory();
    const fullEventsJson = fullStore.replay().events.map(stateEventToJson);
    const fullStateBytes = encodeNodeState(fullState);

    // First run persisted prefix (steps 0..2) into a real SQLite store.
    mkdirSync(restartDir, { recursive: true });
    const store1 = openEventStore({
      persistenceDir: restartDir,
      initialChainState: CHAIN_STATE,
      logger: silentLogger,
    });
    const loop1 = new NodeLoop({
      env: makeEnv(),
      interpreter: configFor(),
      initialChainState: CHAIN_STATE,
      eventStore: store1,
      logger: silentLogger,
      initialWallMs: 0n,
    });
    for (const step of goldenSteps.slice(0, 3)) enqueueInput(loop1, step.input);
    loop1.runToCompletion({ pollTimers: false });
    const prefixEvents = store1.replay().events;
    expect(prefixEvents.length).toBe(3);
    expect(loop1.nodeState().headState.kind).toBe("Open");
    const prefixStateBytes = encodeNodeState(loop1.nodeState());
    const prefixHistory = loop1.chainStateHistory();
    store1.close();

    // Reopen: hydrate replays events into custom sinks and resumes identical state.
    const replaySinkEvents: StateEventValue[] = [];
    const replaySink = mkEventSink((event) => replaySinkEvents.push(event));
    const store2 = openEventStore({
      persistenceDir: restartDir,
      initialChainState: CHAIN_STATE,
      logger: silentLogger,
    });
    const loop2 = new NodeLoop({
      env: makeEnv(),
      interpreter: configFor(),
      initialChainState: CHAIN_STATE,
      eventStore: store2,
      eventSinks: [replaySink],
      logger: silentLogger,
      initialWallMs: 0n,
    });
    expect(loop2.node.hydration.eventCount).toBe(3);
    expect(loop2.node.hydration.lastEventId).toBe(2n);
    expect(loop2.node.hydration.replayedToSinks).toBe(3);
    expect(replaySinkEvents.map(stateEventToJson)).toEqual(prefixEvents.map(stateEventToJson));
    expect(encodeNodeState(loop2.nodeState())).toEqual(prefixStateBytes);
    expect(loop2.chainStateHistory().history[0]!.spendableUTxO).toEqual(
      prefixHistory.history[0]!.spendableUTxO,
    );
    expect(loop2.chainStateHistory().lastKnown).toEqual(prefixHistory.lastKnown);
    expect(loop2.nodeState().headState.kind).toBe("Open");

    // Continue the remaining steps; event ids continue from the replayed last id.
    for (const step of goldenSteps.slice(3)) enqueueInput(loop2, step.input);
    loop2.runToCompletion({ pollTimers: false });
    expect(loop2.emittedStateEvents.length).toBeGreaterThan(0);
    expect(loop2.emittedStateEvents[0]!.eventId).toBe(3n);
    expect(encodeNodeState(loop2.nodeState())).toEqual(fullStateBytes);
    expect(encodeNodeState(loop2.nodeState())).toEqual(encodeNodeState(fullState));
    expect(loop2.chainStateHistory().lastKnown).toEqual(fullHistory.lastKnown);
    expect(loop2.chainStateHistory().history[0]!.spendableUTxO).toEqual(
      fullHistory.history[0]!.spendableUTxO,
    );
    expect(store2.replay().events.map(stateEventToJson)).toEqual(fullEventsJson);
    expect(fullStore.replay().events.map(stateEventToJson)).toEqual(fullEventsJson);
    store2.close();
  });
});

// ---------------------------------------------------------------------------
// 4. Outbox failure does not lose persisted StateEvent; order asserted
// ---------------------------------------------------------------------------

describe("outbox failure ordering", () => {
  test("persisted StateEvent survives a failing broadcast action (order asserted)", () => {
    const order: string[] = [];
    const store = new MemoryEventStore([], CHAIN_STATE, (events) => {
      order.push(`persist:${events.map((e) => e.eventId.toString()).join(",")}`);
    });
    let failBroadcasts = true;
    const loop = loopWithMemoryStore(store, {
      hooks: {
        chainPost: (tx) => order.push(`chain:${tx.kind}`),
        networkBroadcast: (msg) => {
          order.push(`broadcast:${msg.kind}`);
          if (failBroadcasts && msg.kind === "ReqSn") {
            order.push("broadcast-fail:ReqSn");
            throw new Error("network down");
          }
        },
      },
    });
    for (const step of goldenSteps.slice(0, 4)) enqueueInput(loop, step.input);
    loop.runToCompletion({ pollTimers: false });
    // Step 4 (reqtx-from-bob) both persists 3 state changes and emits ReqSn.
    const failStepIndex = goldenSteps[4]!;
    enqueueInput(loop, failStepIndex.input);
    const failingStep = loop.step({ autoDrain: false });
    expect(failingStep).not.toBeNull();
    expect(failingStep!.stateEvents.length).toBe(3);
    expect(failingStep!.outcome.kind === "Continue" && failingStep!.outcome.effects[0]?.kind === "NetworkEffect").toBe(true);
    expect(loop.node.networkOutbox.pendingActions()).toBe(1);

    // StateEvent persisted BEFORE the outbox action is submitted/drained.
    const persistedIds = failingStep!.stateEvents.map((e) => e.eventId);
    expect(persistedIds).toEqual([3n, 4n, 5n]);
    const persistMark = `persist:${persistedIds.join(",")}`;
    const failMark = "broadcast-fail:ReqSn";
    // At this point persistence happened and the effect is still queued (not drained).
    expect(order).toContain(persistMark);
    expect(order).not.toContain(failMark);
    expect(order.indexOf(persistMark)).toBeLessThan(order.length);

    // Draining the outbox fails; the failure is surfaced as OutboxActionError.
    expect(() => loop.drainOutbox()).toThrow(OutboxActionError);
    expect(loop.outboxFailures.length).toBe(1);
    expect(loop.outboxFailures[0]!.pendingActions).toBe(1);
    expect(order.indexOf(persistMark)).toBeLessThan(order.indexOf(failMark));
    expect(order).toContain("chain:InitTx");
    expect(order).toContain("broadcast:ReqTx");

    // Persisted events are intact in the store, in order.
    const replayed = store.replay().events;
    expect(replayed.length).toBe(6);
    expect(replayed.map((e) => e.eventId)).toEqual([0n, 1n, 2n, 3n, 4n, 5n]);
    expect(replayed.slice(3).map((e) => e.stateChanged.kind)).toEqual([
      "TransactionReceived",
      "TransactionAppliedToLocalUTxO",
      "SnapshotRequestDecided",
    ]);
    // Replaying the persisted events after the outbox failure restores the state
    // the node held when it crashed (no event was lost to the effect failure).
    const recoveredStore = new MemoryEventStore([...replayed], CHAIN_STATE);
    const recoveredDraft = hydrate({
      env: makeEnv(),
      interpreter: configFor(),
      initialChainState: CHAIN_STATE,
      eventStore: recoveredStore,
      logger: silentLogger,
    });
    expect(recoveredDraft.hydration.nodeState.headState.kind).toBe("Open");
    expect(recoveredStore.replay().events.map(stateEventToJson)).toEqual(
      store.replay().events.map(stateEventToJson),
    );
    const recoveredHead = recoveredDraft.hydration.nodeState.headState;
    const liveHead = loop.nodeState().headState;
    if (
      recoveredHead.kind === "Open" &&
      liveHead.kind === "Open"
    ) {
      expect(recoveredHead.state.coordinatedHeadState.localUTxO.length).toBe(
        liveHead.state.coordinatedHeadState.localUTxO.length,
      );
      expect(recoveredHead.state.coordinatedHeadState.allTxs.size).toBe(
        liveHead.state.coordinatedHeadState.allTxs.size,
      );
      expect(
        getSnapshot(recoveredHead.state.coordinatedHeadState.confirmedSnapshot).number,
      ).toBe(getSnapshot(liveHead.state.coordinatedHeadState.confirmedSnapshot).number);
    } else {
      throw new Error("expected Open head after replay");
    }
    expect(loop.outbox().pendingActions()).toBe(1);
    expect(loop.outbox().hasQueuedActions()).toBe(false);
    failBroadcasts = false;
    void order;
  });
});

// ---------------------------------------------------------------------------
// 5. Tick timer + unsynced period + stats + hydrate guards
// ---------------------------------------------------------------------------

describe("tick timer / unsynced period / stats", () => {
  test("slot ticks drive catching-up -> synced -> unsynced -> synced", () => {
    const handle = timeHandle(0n, 1000n, 0n); // slot 0 at POSIX 0, 1s slots
    const timer = new SlotTickTimer({
      handle,
      startSlot: 0n,
      maxTicksPerPoll: 1,
    });
    // Unsynced period = 10s (explicit), contestationPeriod 100s.
    const env = makeEnv({ unsyncedPeriod: 10_000_000_000_000n });
    const store = new MemoryEventStore();
    const loop = new NodeLoop({
      env,
      interpreter: configFor(),
      initialChainState: CHAIN_STATE,
      eventStore: store,
      logger: silentLogger,
      initialWallMs: 0n,
      tickTimer: timer,
    });
    // At wall 0, tick slot 0 arrives: node becomes synced (catching up -> synced).
    const p0 = loop.pollTimers();
    expect(p0.ticks.length).toBe(1);
    expect(p0.ticks[0]!.kind).toBe("Tick");
    loop.step();
    expect(loop.nodeState().kind).toBe("NodeInSync");
    expect(loop.stats().synchronized).toBe(true);

    // Jump 20s wall while the chain tick is stale at slot 1 (chainTime 1s):
    // drift 19s > unsyncedPeriod 10s -> NodeUnsynced.
    loop.advance(20_000);
    const p1 = loop.pollTimers();
    expect(p1.ticks.length).toBe(1);
    loop.step();
    expect(loop.nodeState().kind).toBe("NodeCatchingUp");
    expect(
      loop.emittedStateEvents.some((e) => e.stateChanged.kind === "NodeUnsynced"),
    ).toBe(true);

    // While unsynced, a client NewTx is refused with a client message.
    loop.enqueueClientInput({ kind: "NewTx", transaction: tx0 });
    const refusedStep = loop.step();
    expect(refusedStep?.outcome.kind).toBe("Continue");
    expect(loop.sentClientMessages.at(-1)?.kind).toBe("RejectedInputBecauseUnsynced");
    const refusal = loop.sentClientMessages.at(-1);
    if (refusal?.kind === "RejectedInputBecauseUnsynced") {
      expect(showNominalDiffTime(refusal.drift)).toBe("19");
    }

    // Polling ticks one per step catches up; slot 20 (chainTime 20s) syncs again.
    const steps = loop.runToCompletion({ pollTimers: true, maxSteps: 100 });
    expect(steps.length).toBeGreaterThanOrEqual(19);
    expect(loop.nodeState().kind).toBe("NodeInSync");
    const kinds = loop.emittedStateEvents.map((e) => e.stateChanged.kind);
    expect(kinds).toContain("NodeUnsynced");
    expect(kinds.lastIndexOf("NodeSynced")).toBeGreaterThan(kinds.indexOf("NodeUnsynced"));
    expect(loop.logLines.some((l) => l.startsWith("event=node_tick slot="))).toBe(true);
    expect(loop.stats().phase).toBe("idle");
  });

  test("stats cover Open and FanoutProgress / decommit / signatures", () => {
    // Open with pending snapshot -> snapshotPending / missingSignatures.
    const initial = snapFixture(0n, [], []);
    const openHead = {
      kind: "Open" as const,
      state: {
        kind: "OpenState" as const,
        parameters: HEAD_PARAMS,
        coordinatedHeadState: {
          localUTxO: [OUT0_ENTRY],
          localTxs: [tx0],
          allTxs: new Map([[tx0IdHex, tx0]]),
          confirmedSnapshot: {
            kind: "ConfirmedSnapshot" as const,
            snapshot: initial,
            signatures: multiSig(initial),
          },
          seenSnapshot: {
            kind: "AwaitingSnapshotTransactions" as const,
            lastSeen: 0n,
            requested: 1n,
            transactionIds: [hexToBytes(tx0IdHex)],
          },
          currentDepositTxId: null,
          decommitTx: null,
          version: 0n,
          finalizedCommit: null,
          finalizedDecommit: null,
        },
        chainState: CHAIN_STATE,
        headId: HEAD_ID,
        headSeed: HEAD_SEED,
      },
    };
    const openNode = { ...initNodeState(CHAIN_STATE), kind: "NodeInSync" as const, headState: openHead };
    const openStats = nodeStats(2, 1, openNode);
    expect(openStats.phase).toBe("open");
    expect(openStats.queuedInputs).toBe(2);
    expect(openStats.parkedInputs).toBe(1);
    expect(openStats.snapshotPending).toBe(true);
    expect(openStats.missingSignatures).toBe(3);
    expect(openStats.pendingTransactions).toBe(1);
    expect(openStats.confirmedNumber).toBe(0);

    // FanoutProgress mode + remaining outputs.
    const fanoutHead = {
      kind: "FanoutProgress" as const,
      state: {
        kind: "PartialFanoutState" as const,
        parameters: HEAD_PARAMS,
        confirmedSnapshot: {
          kind: "ConfirmedSnapshot" as const,
          snapshot: initial,
          signatures: multiSig(initial),
        },
        contestationDeadline: utcTimeFromPosixMillis(0n),
        chainState: CHAIN_STATE,
        headId: HEAD_ID,
        headSeed: HEAD_SEED,
        version: 0n,
        remainingOutputs: [OUT0_ENTRY],
        distributedOutputs: [],
        mode: { kind: "AwaitingSelection" as const },
        fanoutDatum: null,
        readyToFanoutSent: false,
        unconfirmedSnapshot: null,
      },
    };
    const fanoutNode = { ...initNodeState(CHAIN_STATE), headState: fanoutHead as unknown as NodeState["headState"] };
    const fanoutStats = nodeStats(0, 0, fanoutNode);
    expect(fanoutStats.phase).toBe("fanout");
    expect(fanoutStats.fanoutRemainingOutputs).toBe(1);
    expect(fanoutStats.fanoutMode).toBe("deferred");
  });

  test("hydrate rejects head parameter mismatch; addEventSink prepends", () => {
    const initial = snapFixture(0n, [], []);
    const openParams = { ...HEAD_PARAMS, contestationPeriod: 999n };
    const openHead = {
      kind: "Open" as const,
      state: {
        kind: "OpenState" as const,
        parameters: openParams,
        coordinatedHeadState: {
          localUTxO: [],
          localTxs: [],
          allTxs: new Map(),
          confirmedSnapshot: {
            kind: "ConfirmedSnapshot" as const,
            snapshot: initial,
            signatures: multiSig(initial),
          },
          seenSnapshot: { kind: "NoSeenSnapshot" as const },
          currentDepositTxId: null,
          decommitTx: null,
          version: 0n,
          finalizedCommit: null,
          finalizedDecommit: null,
        },
        chainState: CHAIN_STATE,
        headId: HEAD_ID,
        headSeed: HEAD_SEED,
      },
    };
    const mismatchedState = { ...initNodeState(CHAIN_STATE), kind: "NodeInSync" as const, headState: openHead as unknown as NodeState["headState"] };
    // Persist a HeadOpened event carrying the mismatched parameters.
    const store = new MemoryEventStore();
    store.append({
      eventId: 0n,
      time: utcTimeFromPosixMillis(0n),
      stateChanged: {
        kind: "HeadOpened",
        headId: HEAD_ID,
        headSeed: HEAD_SEED,
        parameters: openParams,
        parties,
        chainState: CHAIN_STATE,
      },
    });
    expect(() =>
      hydrate({
        env: makeEnv(),
        interpreter: configFor(),
        initialChainState: CHAIN_STATE,
        eventStore: store,
        logger: silentLogger,
      }),
    ).toThrow(ParameterMismatchError);
    void mismatchedState;

    // addEventSink puts the API sink first, then persistence, then extras.
    const draft = hydrate({
      env: makeEnv(),
      interpreter: configFor(),
      initialChainState: CHAIN_STATE,
      eventStore: new MemoryEventStore(),
      logger: silentLogger,
    });
    const apiSink = mkEventSink(() => {});
    const extraSink = mkEventSink(() => {});
    // [api, extra, store] after prepending (addEventSink prepends).
    const draftWithExtra = addEventSink(draft, extraSink);
    expect(draftWithExtra.eventSinks.length).toBe(2); // [extra, store]
    expect(draftWithExtra.eventSinks[0]).toBe(extraSink);
    const withApi = addEventSink(draftWithExtra, apiSink);
    expect(withApi.eventSinks.length).toBe(3);
    expect(withApi.eventSinks[0]).toBe(apiSink);
    expect(withApi.eventSinks[1]).toBe(extraSink);
    expect(withApi.eventSinks[2]).not.toBe(apiSink);
    expect(withApi.eventSinks[2]).not.toBe(extraSink);
  });
});

// ---------------------------------------------------------------------------
// 6. Ported Haskell InputQueueSpec / OutboxSpec cases
// ---------------------------------------------------------------------------

describe("InputQueue (ported InputQueueSpec)", () => {
  test("samples a full queue and refuses advisory admission without blocking", () => {
    const q = createInputQueue<number>();
    expect(q.capacity).toBe(INPUT_QUEUE_CAPACITY);
    for (let i = 1; i <= 100; i += 1) q.enqueue(i);
    const admitted = q.tryEnqueue(101);
    const stats = q.queueStats();
    const first = q.dequeue();
    q.park(first);
    const parked = q.queueStats();
    expect(admitted).toBe(false);
    expect(stats).toEqual({ queued: 100, parked: 0 });
    expect(parked).toEqual({ queued: 99, parked: 1 });
  });

  test("enqueues in order without starting a thread when there is room", () => {
    const q = createInputQueue<number>();
    q.enqueueDetached(1);
    q.enqueue(2);
    expect(q.dequeue().queuedItem).toBe(1);
    expect(q.dequeue().queuedItem).toBe(2);
  });

  test("enqueues detached into a full queue without blocking the caller", () => {
    const q = createInputQueue<number>();
    for (let i = 1; i <= 100; i += 1) q.enqueue(i);
    q.enqueueDetached(101);
    expect(q.isEmpty()).toBe(false);
    const items: number[] = [];
    for (let i = 0; i < 101; i += 1) items.push(q.dequeue().queuedItem);
    expect(items).toEqual(Array.from({ length: 101 }, (_, i) => i + 1));
    expect(q.isEmpty()).toBe(true);
  });

  test("adds sequential id to all enqueued items", () => {
    const q = createInputQueue<number>();
    const ids: bigint[] = [];
    for (let i = 0; i < 5; i += 1) {
      q.enqueue(i);
      ids.push(q.dequeue().queuedId);
    }
    expect(ids).toEqual([0n, 1n, 2n, 3n, 4n]);
    for (let i = 1; i < ids.length; i += 1) {
      expect(ids[i]! > ids[i - 1]!).toBe(true);
    }
  });

  test("enqueue on a full queue throws InputQueueFullError", () => {
    const q = createInputQueue<number>(2);
    q.enqueue(1);
    q.enqueue(2);
    expect(() => q.enqueue(3)).toThrow(InputQueueFullError);
    expect(q.queueStats().queued).toBe(2);
  });

  test("reenqueue delays, refreshes queuedAt and preserves the queuedId", () => {
    const q = createInputQueue<number>();
    q.setClock(0);
    q.enqueue(7);
    const queued = q.dequeue();
    q.reenqueue(100, queued);
    expect(q.queueStats().queued).toBe(0);
    expect(q.isEmpty()).toBe(false);
    expect(q.nextDueAt()).toBe(100);
    q.setClock(99);
    expect(q.queuedCount()).toBe(0);
    q.setClock(100);
    expect(q.queuedCount()).toBe(1);
    const got = q.dequeue();
    expect(got.queuedId).toBe(queued.queuedId);
    expect(got.queuedItem).toBe(7);
    expect(got.queuedAt).toBe(100);
    expect(q.isEmpty()).toBe(true);
  });

  test("parked items stay aside until releaseParked restores order", () => {
    const q = createInputQueue<number>();
    q.enqueue(1);
    q.enqueue(2);
    q.enqueue(3);
    const a = q.dequeue();
    const b = q.dequeue();
    const c = q.dequeue();
    q.park(b);
    q.park(a);
    q.park(c);
    expect(q.isEmpty()).toBe(true); // parked items do not count toward isEmpty
    expect(q.queueStats().parked).toBe(3);
    q.releaseParked();
    expect(q.isEmpty()).toBe(false);
    const released: number[] = [];
    while (!q.isEmpty()) released.push(q.dequeue().queuedItem);
    expect(released).toEqual([2, 1, 3]);
  });
});

const outboxBounds: StallBounds = { noProgressForMs: 10_000, maxPending: 100 };

describe("Outbox (ported OutboxSpec, ms-scaled)", () => {
  test("never blocks the producer, whatever the bounds and with no consumer", () => {
    const ob = newOutbox({ ...outboxBounds, maxPending: 3 }, "spec");
    for (let i = 0; i < 500; i += 1) ob.submit(() => {});
    expect(ob.pendingActions()).toBe(500);
  });

  test("performs everything submitted, once each, in submission order", () => {
    const done: number[] = [];
    const ob = newOutbox(outboxBounds, "spec");
    for (let i = 1; i <= 10; i += 1) ob.submit(() => done.push(i));
    ob.drainOutbox();
    expect(done).toEqual(Array.from({ length: 10 }, (_, i) => i + 1));
    expect(ob.pendingActions()).toBe(0);
  });

  test("bounds retries while a batch is in flight and admits another after completion", () => {
    const log: string[] = [];
    const ob = newOutbox(outboxBounds, "spec");
    ob.submitRetry([() => log.push("first"), () => log.push("second")]);
    expect(ob.pendingActions()).toBe(2);
    ob.completeNext(0);
    const inFlight = ob.pendingActions();
    for (let i = 0; i < 100; i += 1) ob.submitRetry([() => log.push("ignored")]);
    expect(ob.pendingActions()).toBe(inFlight);
    expect(ob.pendingActions()).toBe(1);
    ob.submit(() => log.push("ordinary"));
    const withOrdinary = ob.pendingActions();
    expect(withOrdinary).toBe(2);
    ob.completeNext(0); // last retry batch action -> clears retryPending
    ob.completeNext(0); // ordinary action
    expect(ob.pendingActions()).toBe(0);
    ob.submitRetry([() => log.push("next-retry")]);
    expect(ob.pendingActions()).toBe(1);
    expect(log).toEqual(["first", "second", "ordinary"]);
  });

  test("retries a snapshot only after it stalls, and less often each time", () => {
    const runOffers = (offers: readonly (readonly [bigint, bigint])[]): number[] => {
      const sent: number[] = [];
      const ob = newOutbox(outboxBounds, "spec");
      offers.forEach(([number, signatures], elapsed) => {
        ob.setClock(elapsed * 1000);
        ob.submitStalledRetry(number, signatures, [
          () => sent.push(elapsed),
        ]);
        ob.drainOutbox();
      });
      return sent;
    };
    expect(runOffers(Array.from({ length: 80 }, () => [1n, 1n] as const))).toEqual([10, 30, 70]);
    expect(
      runOffers([
        ...Array.from({ length: 9 }, () => [1n, 0n] as const),
        ...Array.from({ length: 9 }, () => [1n, 1n] as const),
        ...Array.from({ length: 9 }, () => [2n, 1n] as const),
      ]),
    ).toEqual([]);
    expect(
      runOffers([
        ...Array.from({ length: 31 }, () => [1n, 0n] as const),
        ...Array.from({ length: 11 }, () => [1n, 1n] as const),
      ]),
    ).toEqual([10, 30, 41]);
  });

  test("reports no stall while nothing is pending", () => {
    const ob = newOutbox(outboxBounds, "spec");
    ob.setClock(60_000);
    expect(ob.outboxStalled()).toBeNull();
  });

  test("reports a stall once nothing has completed for the stall period", () => {
    const ob = newOutbox(outboxBounds, "spec");
    ob.submit(() => {});
    ob.setClock(5_000);
    expect(ob.outboxStalled()).toBeNull();
    ob.setClock(15_000);
    expect(ob.outboxStalled()).toEqual({ reason: "NoProgress", pendingActions: 1 });
  });

  test("does not report a stall on the first submission after a long idle period", () => {
    const ob = newOutbox(outboxBounds, "spec");
    ob.setClock(60_000);
    ob.submit(() => {});
    expect(ob.outboxStalled()).toBeNull();
  });

  test("reports a stall at maxPending before the stall period has elapsed", () => {
    const ob = newOutbox({ ...outboxBounds, maxPending: 3 }, "spec");
    ob.submit(() => {});
    ob.submit(() => {});
    expect(ob.outboxStalled()).toBeNull();
    ob.submit(() => {});
    expect(ob.outboxStalled()).toEqual({ reason: "BacklogFull", pendingActions: 3 });
  });

  test("reports a backlog that would take longer than the stall period to drain", () => {
    const ob = newOutbox(outboxBounds, "spec");
    for (let i = 0; i < 20; i += 1) ob.submit(() => {});
    ob.completeNext(1000); // one 1s action completes
    ob.setClock(1500);
    expect(ob.outboxStalled()).toEqual({ reason: "BacklogFull", pendingActions: 19 });
    // Full backlog vs no-progress reason order: NoProgress wins after period.
    ob.setClock(11_500);
    expect(ob.outboxStalled()).toEqual({ reason: "NoProgress", pendingActions: 19 });
  });

  test("outboxBacklog reports pending work and time since last completion", () => {
    const ob = newOutbox(outboxBounds, "spec");
    for (let i = 0; i < 10; i += 1) ob.submit(() => {});
    ob.completeNext(1000);
    ob.setClock(4000);
    expect(ob.outboxBacklog()).toEqual({ pendingActions: 9, noProgressMs: 3000 });
    ob.drainOutbox(4000);
    expect(ob.outboxBacklog()).toEqual({ pendingActions: 0, noProgressMs: 0 });
  });

  test("failing action keeps pending count and raises OutboxActionError", () => {
    const ob = newOutbox(outboxBounds, "spec");
    ob.submit(() => {
      throw new Error("boom");
    });
    ob.submit(() => {});
    let error: OutboxActionError | null = null;
    try {
      ob.drainOutbox(0);
    } catch (err) {
      error = err as OutboxActionError;
    }
    expect(error).toBeInstanceOf(OutboxActionError);
    expect(error!.cause).toBeInstanceOf(Error);
    expect(error!.pendingActions).toBe(2);
    expect(ob.pendingActions()).toBe(2); // failed action still counted, like Haskell
    expect(ob.hasQueuedActions()).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 7. No circular imports
// ---------------------------------------------------------------------------

describe("node module graph", () => {
  test("no circular import among src/node files and loop -> node -> primitives", () => {
    const nodeDir = join(import.meta.dir, "..", "src", "node");
    const files = ["node.ts", "loop.ts", "outbox.ts", "inputQueue.ts"] as const;
    const graph = new Map<string, string[]>();
    const importRx = /from\s+["'](\.\/[^"']+)["']/g;
    for (const file of files) {
      const source = readFileSync(join(nodeDir, file), "utf8");
      const deps: string[] = [];
      let match: RegExpExecArray | null;
      while ((match = importRx.exec(source)) !== null) {
        const spec = match[1]!;
        const rel = spec.slice(2); // strip "./"
        const target = rel.endsWith(".ts") ? rel : `${rel}.ts`;
        if ((files as readonly string[]).includes(target)) deps.push(target);
      }
      graph.set(file, deps);
    }
    // Explicit direction check: loop.ts imports node.ts; node.ts never imports loop.ts.
    expect(graph.get("loop.ts")).toContain("node.ts");
    expect(graph.get("node.ts")).not.toContain("loop.ts");
    // Cycle detection (DFS grey/black).
    const state = new Map<string, "white" | "grey" | "black">();
    for (const f of files) state.set(f, "white");
    const visit = (file: string): void => {
      state.set(file, "grey");
      for (const dep of graph.get(file) ?? []) {
        const depState = state.get(dep) ?? "white";
        if (depState === "grey") throw new Error(`circular import: ${file} -> ${dep}`);
        if (depState === "white") visit(dep);
      }
      state.set(file, "black");
    };
    for (const f of files) if (state.get(f) === "white") visit(f);
    expect(existsSync(join(nodeDir, "node.ts"))).toBe(true);
  });
});
