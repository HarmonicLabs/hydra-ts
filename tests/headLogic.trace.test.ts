/**
 * Slice 26 gate — HeadLogic trace conformance + ported Haskell test suite.
 *
 * Oracle: cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0). Sources read from the pinned local hydra-src checkout;
 * slice prompt attached no `## Research` URLs.
 *
 * What this file proves:
 *   1. Scripted input traces driven through `src/headLogic/index.ts`
 *      (`updateHeadLogic` / `runHeadLogicTrace`) yield the frozen outcome JSON
 *      sequence (outcomeToJson) and the frozen persisted StateEvent JSON sequence
 *      (stateEventToJson, monotonic eventIds, aggregateNodeState applied per
 *      event) exactly. Trace goldens are embedded below because conformance/vectors
 *      is read-only for this slice and the box has no Haskell dumper (documented
 *      in docs/headlogic-parity.md); the expected mechanics come from the pinned
 *      Haskell rule sources and test cases.
 *   2. Representative Haskell HeadLogic tests are ported one-to-one (names kept)
 *      and the ported-case count is asserted >= 15.
 *   3. Every reducer output StateEvent round-trips its CBOR codec.
 *
 * Trace format: hydra-ts/headlogic-trace/1; JSON projection is
 * `{ outcomes: OutcomeJson[], stateEvents: StateEventJson[] }` in step order.
 */
import { test, expect, describe } from "bun:test";
import {
  Address,
  Credential,
  ConwayTx,
  ConwayTxBody,
  ConwayTxOut,
  ConwayTxWitnessSet,
  ConwayUTxO,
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
  Party,
} from "../src/crypto/hydraKeys";
import { signSnapshot } from "../src/crypto/snapshotSignature";
import { loadCRS } from "../src/accumulator/crs";
import { decodeLedgerTx } from "../src/ledger/applyTx";
import {
  snapshot,
  type ConfirmedSnapshot,
  type Snapshot,
  type SnapshotUTxO,
} from "../src/wire/snapshot";
import {
  HeadId,
  multiSignature,
  type HeadParameters,
  type MultiSignature,
  type Signature,
  type Tx,
  type TxId,
} from "../src/wire/headTypes";
import {
  chainPoint,
  chainSlot,
  chainState,
  initialChainTime,
  maximumSnapshotLimits,
  OnChainId,
  HeadSeed,
  utcTimeFromPosixMillis,
  utcTimeToPosixMillis,
  validationError,
  type ChainStateAt,
  type ChainEvent,
  type ClientInput,
  type Deposit,
  type Effect,
  type Input,
  type LogicError,
  type NominalDiffTime,
  type OnChainTx,
  type Outcome,
  type PendingDeposits,
  type PostChainTx,
  type StateChanged,
  type TrackedDeposits,
  type UtcTime,
} from "../src/headLogic/types";
import {
  aggregateNodeState,
  emptyCoordinatedHeadState,
  initNodeState,
  nodeInSync,
  pendingDeposits,
  syncedStatus,
  trackedFromPending,
  type ClosedState,
  type CoordinatedHeadState,
  type HeadState,
  type NodeState,
  type OpenState,
  type PartialFanoutState,
  type SeenSnapshot,
} from "../src/headLogic/state";
import {
  decodeStateEventBytes,
  encodeStateEvent,
  stateEventToJson,
  type StateEventValue,
} from "../src/headLogic/stateEvent";
import {
  applyTxTo,
  assertionFailed,
  buildRequest,
  changeLabel,
  chainedRequest,
  effectLabel,
  inputsAvailable,
  progApplyTransaction,
  progChange,
  progEmit,
  progReject,
  progSignSnapshot,
  progSuspend,
  progTrace,
  progVerifySnapshot,
  reqTxWorkflow,
  type ApplyOutcome,
  type Instruction,
  type ProgramGen,
  type RuleEnvironment,
  type TraceStep,
  type VerifyOutcome,
} from "../src/headLogic/openSnapshot";
import {
  mkInterpreterConfig,
  outcomeToJson,
  type InterpreterConfig,
  type SnapshotSigner,
} from "../src/headLogic/interpreter";
import {
  DEFAULT_DEPOSIT_ACTIVATION,
  updateDepositStates,
  maybeRequestDepositSnapshot,
  handleDepositObservation,
} from "../src/headLogic/depositsFanout";
import {
  maybeRepostDecrementTx,
  settlementWorkflow,
  type ChainRuleEnvironment,
  type Settlement,
  handleClientClose,
} from "../src/headLogic/closeContest";
import * as HeadLogic from "../src/headLogic/index.ts";
import {
  HEAD_LOGIC_TRACE_SCHEMA,
  headLogicTraceResultJson,
  runHeadLogicTrace,
  updateHeadLogic,
  updateHeadLogicTraced,
  type HeadLogicEnvironment,
  type HeadLogicTraceResult,
  type HeadLogicTraceStep,
} from "../src/headLogic/index.ts";

// ---------------------------------------------------------------------------
// Fixtures (Test.Hydra.HeadLogic.Scenario + SnapshotProgramSpec analog)
// ---------------------------------------------------------------------------

const crs = loadCRS();

const aliceSk = generateSigningKey("alice-26-trace");
const bobSk = generateSigningKey("bob-26-trace");
const carolSk = generateSigningKey("carol-26-trace");
const alice = deriveParty(aliceSk);
const bob = deriveParty(bobSk);
const carol = deriveParty(carolSk);
const parties: readonly Party[] = [alice, bob, carol];
const signingKeys: readonly HydraSigningKey[] = [aliceSk, bobSk, carolSk];

const HEAD_ID = HeadId.fromHex("11".repeat(32));
const OTHER_HEAD_ID = HeadId.fromHex("cc".repeat(32));
const HEAD_SEED = HeadSeed.fromHex("22".repeat(32));
const HEAD_PARAMS: HeadParameters = {
  contestationPeriod: 100n,
  depositPeriod: 3_600_000_000_000_000n,
  parties,
};
const SINGLE_PARAMS: HeadParameters = {
  contestationPeriod: 100n,
  depositPeriod: 60_000_000_000_000n,
  parties: [alice],
};
const PARTICIPANTS: readonly OnChainId[] = [
  OnChainId.fromHex("a0".repeat(32)),
  OnChainId.fromHex("b0".repeat(32)),
];

const CHAIN_STATE: ChainStateAt = { spendableUTxO: [], recordedAt: null };
const CHAIN_TIME = {
  currentSlot: 0n,
  currentChainTime: initialChainTime,
  drift: 0n,
} as const;

const ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x33)));
const conwayOut = (q: bigint) => new ConwayTxOut({ address: ADDR, value: Value.lovelaces(q) });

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
    inputs: inputs.map((i) => new ConwayUTxO({ utxoRef: i.ref, resolved: i.resolved })) as unknown as [
      ConwayUTxO,
      ...ConwayUTxO[],
    ],
    outputs: [...outputs],
    fee: 0n,
  });
  const tx = new ConwayTx({ body, witnesses: new ConwayTxWitnessSet({}) });
  return tx.toCborBytes();
}

function txIdOf(tx: Tx): Uint8Array {
  return hexToBytes(decodeLedgerTx(tx).txId, "txId");
}

const INIT_OUT = conwayOut(1_100_000n);
const INIT_REF = refOf(0x01);
const INIT_ENTRY = entry(INIT_REF, INIT_OUT);

// tx1: init -> out1; tx2: out1 -> out2; tx3: out2 -> out3 (ordered dependency chain).
const tx1 = buildTx([{ ref: INIT_REF, resolved: INIT_OUT }], [conwayOut(1_000_000n)]);
const tx1Id = txIdOf(tx1);
const OUT1 = { ref: new TxOutRef({ id: new Hash32(tx1Id), index: 0 }), resolved: conwayOut(1_000_000n) };
const OUT1_ENTRY = entry(OUT1.ref, OUT1.resolved);

const tx2 = buildTx([{ ref: OUT1.ref, resolved: OUT1.resolved }], [conwayOut(900_000n)]);
const tx2Id = txIdOf(tx2);
const OUT2 = { ref: new TxOutRef({ id: new Hash32(tx2Id), index: 0 }), resolved: conwayOut(900_000n) };
const OUT2_ENTRY = entry(OUT2.ref, OUT2.resolved);

const tx3 = buildTx([{ ref: OUT2.ref, resolved: OUT2.resolved }], [conwayOut(800_000n)]);
const tx3Id = txIdOf(tx3);
const OUT3 = { ref: new TxOutRef({ id: new Hash32(tx3Id), index: 0 }), resolved: conwayOut(800_000n) };
const OUT3_ENTRY = entry(OUT3.ref, OUT3.resolved);

// Input-less transaction used after an Idle -> Open init, where the freshly
// opened head localUTxO is empty until commits/deposits land.
const tx0 = buildTx([], [conwayOut(700_000n)]);
const tx0Id = txIdOf(tx0);
const OUT0 = { ref: new TxOutRef({ id: new Hash32(tx0Id), index: 0 }), resolved: conwayOut(700_000n) };
const OUT0_ENTRY = entry(OUT0.ref, OUT0.resolved);

// Missing-input transaction (not applicable to any fixture UTxO).
const MISSING_REF = refOf(0x03);
const MISSING_OUT = conwayOut(500_000n);
const txMissing = buildTx([{ ref: MISSING_REF, resolved: MISSING_OUT }], [conwayOut(400_000n)]);

// Deposit transaction id 42 (0x2a) with its named UTxO and the spend that consumes it.
const DEPOSIT_TXID: TxId = new Uint8Array(32).fill(0x2a);
const DEPOSIT_REF = refOf(0x77);
const DEPOSIT_OUT = conwayOut(600_000n);
const DEPOSIT_ENTRY = entry(DEPOSIT_REF, DEPOSIT_OUT);
const spendDeposit = buildTx(
  [{ ref: DEPOSIT_REF, resolved: DEPOSIT_OUT }],
  [conwayOut(500_000n)],
);
const spendDepositId = txIdOf(spendDeposit);

// A second deposit transaction id used for the "other head" filter case.
const OTHER_DEPOSIT_TXID: TxId = new Uint8Array(32).fill(0x2b);
const OTHER_DEPOSIT_REF = refOf(0x78);
const OTHER_DEPOSIT_OUT = conwayOut(650_000n);
const OTHER_DEPOSIT_ENTRY = entry(OTHER_DEPOSIT_REF, OTHER_DEPOSIT_OUT);
const SECOND_DEPOSIT_TXID: TxId = new Uint8Array(32).fill(0x2e);
const SECOND_DEPOSIT_REF = refOf(0x79);
const SECOND_DEPOSIT_OUT = conwayOut(700_000n);
const SECOND_DEPOSIT_ENTRY = entry(SECOND_DEPOSIT_REF, SECOND_DEPOSIT_OUT);

function sig(sk: HydraSigningKey, snap: Snapshot): Signature {
  return signSnapshot(sk, snap, crs);
}

function multiSig(snap: Snapshot, keys: readonly HydraSigningKey[] = signingKeys): MultiSignature {
  return { signatures: keys.map((sk) => sig(sk, snap)) };
}

function noSig(): MultiSignature {
  return multiSignature([]);
}

const initialSnapshot: Snapshot = snapshot({
  headId: HEAD_ID,
  version: 0n,
  number: 0n,
  confirmed: [],
  utxo: [INIT_ENTRY],
  utxoToCommit: null,
  depositTxId: null,
  utxoToDecommit: null,
});

type Confirmed = Extract<ConfirmedSnapshot, { kind: "ConfirmedSnapshot" }>;

const initialConfirmed: Confirmed = {
  kind: "ConfirmedSnapshot",
  snapshot: initialSnapshot,
  signatures: multiSig(initialSnapshot),
};

function snapFixture(
  number: bigint,
  version = 0n,
  confirmed: readonly Tx[] = [],
  utxo: SnapshotUTxO = [],
  extra: Partial<Pick<Snapshot, "utxoToCommit" | "depositTxId" | "utxoToDecommit">> = {},
): Snapshot {
  return snapshot({
    headId: HEAD_ID,
    version,
    number,
    confirmed,
    utxo,
    utxoToCommit: extra.utxoToCommit ?? null,
    depositTxId: extra.depositTxId ?? null,
    utxoToDecommit: extra.utxoToDecommit ?? null,
  });
}

function confirmed(snap: Snapshot, sigs: MultiSignature = multiSig(snap)): Confirmed {
  return { kind: "ConfirmedSnapshot", snapshot: snap, signatures: sigs };
}

function baseChs(overrides: Partial<CoordinatedHeadState> = {}): CoordinatedHeadState {
  return {
    ...emptyCoordinatedHeadState(HEAD_ID),
    localUTxO: [INIT_ENTRY],
    confirmedSnapshot: initialConfirmed,
    seenSnapshot: { kind: "NoSeenSnapshot" },
    ...overrides,
  };
}

function emptyChs(overrides: Partial<CoordinatedHeadState> = {}): CoordinatedHeadState {
  return {
    ...emptyCoordinatedHeadState(HEAD_ID),
    ...overrides,
  };
}

function openHeadWith(
  chs: CoordinatedHeadState,
  params: HeadParameters = HEAD_PARAMS,
  chainStateAt: ChainStateAt = CHAIN_STATE,
): HeadState {
  return {
    kind: "Open",
    state: {
      kind: "OpenState",
      parameters: params,
      coordinatedHeadState: chs,
      chainState: chainStateAt,
      headId: HEAD_ID,
      headSeed: HEAD_SEED,
    },
  };
}

function openCore(headState: HeadState): OpenState {
  if (headState.kind !== "Open") throw new Error("expected Open head state");
  return headState.state;
}

function closedHeadWith(
  confirmedSnapshot: Confirmed = confirmed(snapFixture(0n, 0n, [], [])),
  deadline: UtcTime = utcTimeFromPosixMillis(10_000_000n),
  overrides: Partial<ClosedState> = {},
): HeadState {
  return {
    kind: "Closed",
    state: {
      kind: "ClosedState",
      parameters: HEAD_PARAMS,
      confirmedSnapshot,
      contestationDeadline: deadline,
      readyToFanoutSent: false,
      chainState: CHAIN_STATE,
      headId: HEAD_ID,
      headSeed: HEAD_SEED,
      version: 0n,
      unconfirmedSnapshot: null,
      ...overrides,
    },
  };
}

function idleHeadState(chainStateAt: ChainStateAt = CHAIN_STATE): HeadState {
  return { kind: "Idle", state: { kind: "IdleState", chainState: chainStateAt } };
}

function finalizedState(chainStateAt: ChainStateAt = CHAIN_STATE): HeadState {
  return { kind: "Finalized", state: { kind: "FinalizedState", headId: HEAD_ID, chainState: chainStateAt } };
}

function nodeWith(
  headState: HeadState,
  deposits: TrackedDeposits = new Map(),
  sync: "InSync" | "CatchingUp" = "InSync",
  cpTime: { readonly currentSlot: bigint; readonly currentChainTime: UtcTime; readonly drift: bigint } = CHAIN_TIME,
): NodeState {
  return {
    kind: sync === "InSync" ? "NodeInSync" : "NodeCatchingUp",
    headState,
    deposits,
    chainPointTime: cpTime,
  };
}

function makeEnv(
  partyIndex = 0,
  overrides: Partial<HeadLogicEnvironment> = {},
): HeadLogicEnvironment {
  const party = parties[partyIndex]!;
  return {
    snapshotLimits: maximumSnapshotLimits,
    party,
    otherParties: parties.filter((p) => p.vkey !== party.vkey),
    participants: PARTICIPANTS,
    contestationPeriod: HEAD_PARAMS.contestationPeriod,
    depositPeriod: HEAD_PARAMS.depositPeriod,
    depositActivation: DEFAULT_DEPOSIT_ACTIVATION,
    configuredPeers: "alice@127.0.0.1:6001,bob@127.0.0.1:6002,carol@127.0.0.1:6003",
    ...overrides,
  };
}

function singleEnv(overrides: Partial<HeadLogicEnvironment> = {}): HeadLogicEnvironment {
  return {
    snapshotLimits: maximumSnapshotLimits,
    party: alice,
    otherParties: [],
    participants: [PARTICIPANTS[0]!],
    contestationPeriod: SINGLE_PARAMS.contestationPeriod,
    depositPeriod: SINGLE_PARAMS.depositPeriod,
    depositActivation: 60_000_000_000_000n,
    configuredPeers: "alice@127.0.0.1:6001",
    ...overrides,
  };
}

function simpleLedger(slot: bigint, utxo: SnapshotUTxO, tx: Tx): ApplyOutcome {
  if (!inputsAvailable(tx, utxo)) {
    return { ok: false, error: validationError("transaction inputs are not available to the head") };
  }
  return { ok: true, utxo: applyTxTo(tx, utxo) };
}

function configFor(sk: HydraSigningKey = aliceSk, ledger = simpleLedger): InterpreterConfig {
  return mkInterpreterConfig({
    signingKey: sk,
    party: deriveParty(sk),
    transactionApplication: ledger,
    crs,
  });
}

function configWith(
  sk: HydraSigningKey,
  ledger: InterpreterConfig["transactionApplication"],
  verifier?: InterpreterConfig["snapshotVerifier"],
): InterpreterConfig {
  return mkInterpreterConfig({
    signingKey: sk,
    party: deriveParty(sk),
    transactionApplication: ledger,
    crs,
    snapshotVerifier: verifier,
  });
}

function client(ci: ClientInput): Input {
  return { kind: "ClientInput", clientInput: ci };
}

function reqTxMsg(tx: Tx): { readonly kind: "ReqTx"; readonly transaction: Tx } {
  return { kind: "ReqTx", transaction: tx };
}

function reqSnMsg(
  snapshotNumber: bigint,
  transactionIds: readonly TxId[],
  decommitTx: Tx | null = null,
  depositTxId: TxId | null = null,
  snapshotVersion = 0n,
): { readonly kind: "ReqSn"; readonly snapshotVersion: bigint; readonly snapshotNumber: bigint; readonly transactionIds: readonly TxId[]; readonly decommitTx: Tx | null; readonly depositTxId: TxId | null } {
  return {
    kind: "ReqSn",
    snapshotVersion,
    snapshotNumber,
    transactionIds,
    decommitTx,
    depositTxId,
  };
}

function ackSnMsg(signed: Signature, snapshotNumber: bigint): {
  readonly kind: "AckSn";
  readonly signed: Signature;
  readonly snapshotNumber: bigint;
} {
  return { kind: "AckSn", signed, snapshotNumber };
}

function reqDecMsg(tx: Tx): { readonly kind: "ReqDec"; readonly transaction: Tx } {
  return { kind: "ReqDec", transaction: tx };
}

function netReqTx(ttl: bigint, sender: Party, tx: Tx): Input {
  return { kind: "NetworkInput", ttl, networkEvent: { kind: "ReceivedMessage", sender, msg: reqTxMsg(tx) } };
}

function chainInput(event: ChainEvent): Input {
  return { kind: "ChainInput", chainEvent: event };
}

function tick(chainTime: UtcTime, slot = 0n, hashByte = 0): Input {
  return chainInput({
    kind: "Tick",
    chainTime,
    chainPoint: chainPoint(chainSlot(slot), new Uint8Array(32).fill(hashByte)),
  });
}

function observe(observedTx: OnChainTx, newChainState: ChainStateAt = CHAIN_STATE): Input {
  return chainInput({ kind: "Observation", observedTx, newChainState });
}

function rollback(chainTime: UtcTime, rolledBack: ChainStateAt): Input {
  return chainInput({ kind: "Rollback", chainTime, rolledBackChainState: rolledBack });
}

function utcMs(ms: bigint): UtcTime {
  return utcTimeFromPosixMillis(ms);
}

const SEC = 1000n;
const T0_MS = 10_000_000n; // 1970-01-01T02:46:40Z

// ---------------------------------------------------------------------------
// Ported-case registry: every ported Haskell test case is wrapped by
// `portedCase(name, fn)`, which records the exact Haskell `it` name so the
// suite asserts the count from the ported list itself.
// ---------------------------------------------------------------------------

const PORTED_CASES: string[] = [];

function portedCase(name: string, fn: () => void | Promise<void>): void {
  PORTED_CASES.push(name);
  test(name, fn);
}

function hasStateChanged(outcome: Outcome, kind: StateChanged["kind"]): boolean {
  return outcome.kind !== "Error" && outcome.stateChanges.some((e) => e.kind === kind);
}

function stateChangesOf(outcome: Outcome): readonly StateChanged[] {
  return outcome.kind === "Error" ? [] : outcome.stateChanges;
}

function effectsOf(outcome: Outcome): readonly Effect[] {
  return outcome.kind === "Continue" ? outcome.effects : [];
}

// ===========================================================================
// Group 1 — full Input.workflow (rules/Input.hs + Hydra.Node.HeadLogic.update)
// ===========================================================================

describe("complete input workflow (ported)", () => {
  portedCase("checks size before sync admission, and admits chain inputs while catching up", () => {
    // InputWorkflowSpec.hs:69
    const baseNode = nodeWith(openHeadWith(baseChs()));
    const env = makeEnv(0, { snapshotLimits: { count: 1 } });
    const closeInput = client({ kind: "Close" });
    const reqTxInput = netReqTx(1n, alice, tx1);
    const tickInput = tick(initialChainTime, 0n);
    const oversizedSnap = confirmed(snapFixture(1n, 0n, [], [INIT_ENTRY, OUT1_ENTRY]));
    const oversized = client({ kind: "SideLoadSnapshot", snapshot: oversizedSnap });

    const tag = (synced: boolean, input: Input): number => {
      const node = synced ? baseNode : nodeWith(openHeadWith(baseChs()), new Map(), "CatchingUp");
      const outcome = updateHeadLogic({
        env,
        config: configFor(),
        now: initialChainTime,
        nodeState: node,
        input,
      });
      if (outcome.kind === "Error" && outcome.error.kind === "SideLoadSnapshotFailed") return 1;
      if (
        outcome.kind === "Continue" &&
        outcome.stateChanges.length === 0 &&
        outcome.effects.length === 1 &&
        outcome.effects[0]!.kind === "ClientEffect" &&
        outcome.effects[0]!.clientMessage.kind === "RejectedInputBecauseUnsynced"
      ) {
        return 2;
      }
      if (outcome.kind === "Wait" && outcome.reason.kind === "WaitOnNodeInSync") return 3;
      return 0;
    };

    expect(tag(true, closeInput)).toBe(0);
    expect(tag(true, reqTxInput)).toBe(0);
    expect(tag(true, tickInput)).toBe(0);
    expect(tag(false, tickInput)).toBe(0);
    expect(tag(false, closeInput)).toBe(2);
    expect(tag(false, reqTxInput)).toBe(3);
    expect(tag(true, oversized)).toBe(1);
    expect(tag(false, oversized)).toBe(1);

    // Size check fires before sync: trace shows the size Boolean and no sync probe.
    const traced = updateHeadLogicTraced({
      env,
      config: configFor(),
      now: initialChainTime,
      nodeState: nodeWith(openHeadWith(baseChs()), new Map(), "CatchingUp"),
      input: oversized,
    });
    expect(traced.outcome).toEqual({
      kind: "Error",
      error: {
        kind: "SideLoadSnapshotFailed",
        sideLoadRequirementFailure: {
          kind: "SideLoadSnapshotTooLarge",
          utxoCount: 2,
          maxAllowed: 1,
        },
      },
    });
    expect(traced.trace).toEqual([
      { kind: "BooleanTraced", label: "client input fits the accumulator", answer: false },
      { kind: "Rejected" },
    ]);
  });

  portedCase("preserves client decommit failure priority", () => {
    // InputWorkflowSpec.hs:84
    const open = openHeadWith(
      baseChs({ decommitTx: tx2, confirmedSnapshot: initialConfirmed }),
    );
    const node = nodeWith(open);
    const env = makeEnv(0);

    const run = (existing: boolean, applies: boolean, outputs: boolean): Outcome => {
      const chs = baseChs({
        decommitTx: existing ? tx2 : null,
        confirmedSnapshot: initialConfirmed,
      });
      const head = openHeadWith(chs);
      const tx =
        outputs
          ? tx1
          : buildTx([], []);
      const ledger = (slot: bigint, utxo: SnapshotUTxO, t: Tx): ApplyOutcome => {
        if (!applies) return { ok: false, error: validationError("controlled ledger failure") };
        return simpleLedger(slot, utxo, t);
      };
      const config = configWith(aliceSk, ledger);
      const outcome = updateHeadLogic({
        env,
        config,
        now: initialChainTime,
        nodeState: nodeWith(head),
        input: client({ kind: "Decommit", decommitTx: tx }),
      });
      return outcome;
    };

    // tag 0: existing decommit in flight wins over ledger/outputs failures
    const existing = run(true, false, false);
    expect(existing.kind).toBe("Continue");
    expect(stateChangesOf(existing)[0]!.kind).toBe("DecommitInvalid");
    const existingReason = (stateChangesOf(existing)[0] as Extract<StateChanged, { kind: "DecommitInvalid" }>).decommitInvalidReason;
    expect(existingReason.kind).toBe("DecommitAlreadyInFlight");
    expect(effectsOf(existing)).toEqual([]);

    // tag 1: ledger failure is reported before output emptiness
    const ledgerFails = run(false, false, false);
    expect(ledgerFails.kind).toBe("Continue");
    expect(stateChangesOf(ledgerFails).map((e) => e.kind)).toEqual(["DecommitInvalid"]);
    const ledgerReason = (stateChangesOf(ledgerFails)[0] as Extract<StateChanged, { kind: "DecommitInvalid" }>).decommitInvalidReason;
    expect(ledgerReason.kind).toBe("DecommitTxInvalid");
    if (ledgerReason.kind === "DecommitTxInvalid") {
      expect(ledgerReason.validationError).toEqual(validationError("controlled ledger failure"));
      expect(ledgerReason.localUTxO).toEqual([INIT_ENTRY]);
    }

    // tag 2: applies but materializes no outputs
    const noOutputs = run(false, true, false);
    expect(noOutputs.kind).toBe("Continue");
    expect(stateChangesOf(noOutputs).map((e) => e.kind)).toEqual(["DecommitInvalid"]);
    const noOutReason = (stateChangesOf(noOutputs)[0] as Extract<StateChanged, { kind: "DecommitInvalid" }>).decommitInvalidReason;
    expect(noOutReason.kind).toBe("DecommitTxInvalid");
    if (noOutReason.kind === "DecommitTxInvalid") {
      expect(noOutReason.validationError.reason).toContain("no outputs");
    }

    // tag 3: valid decommit emits ReqDec (no state change; the network request
    // carries the decommit)
    const valid = run(false, true, true);
    expect(valid.kind).toBe("Continue");
    expect(stateChangesOf(valid)).toEqual([]);
    expect(effectsOf(valid).length).toBe(1);
    const validEffect = effectsOf(valid)[0]!;
    expect(validEffect.kind).toBe("NetworkEffect");
    if (validEffect.kind === "NetworkEffect") {
      expect(validEffect.message.kind).toBe("ReqDec");
    }
  });

  portedCase("adopts exactly the matching signed settlement and always records finalization first", () => {
    // InputWorkflowSpec.hs:109
    const run = (
      settlementKind: "Increment" | "Decrement",
      observed: bigint,
      newVersion: bigint,
      matches: boolean,
      valid: boolean,
    ): Outcome => {
      const prev = snapFixture(0n, 0n, [], [INIT_ENTRY]);
      const seenBase = snapFixture(1n, 0n, [], [INIT_ENTRY], {
        utxoToCommit: settlementKind === "Increment" && matches ? [DEPOSIT_ENTRY] : null,
        depositTxId: settlementKind === "Increment" && matches ? DEPOSIT_TXID : null,
        utxoToDecommit: settlementKind === "Decrement" && matches ? [OUT1_ENTRY] : null,
      });
      const seen: SeenSnapshot = {
        kind: "SeenSnapshot",
        cachedSnapshot: { kind: "CachedSnapshot", snapshot: seenBase },
        signatories: new Map(),
      };
      const chs = baseChs({
        localUTxO: [INIT_ENTRY],
        confirmedSnapshot: confirmed(prev),
        seenSnapshot: seen,
      });
      const open = openCore(openHeadWith(chs));
      const settlement: Settlement =
        settlementKind === "Increment"
          ? { kind: "Increment", depositTxId: DEPOSIT_TXID }
          : { kind: "Decrement", distributed: [OUT1_ENTRY] };
      const sigs: MultiSignature = valid
        ? multiSig(seenBase)
        : noSig();
      const pending: PendingDeposits =
        settlementKind === "Increment"
          ? new Map([[bytesToHex(DEPOSIT_TXID), depositActive(DEPOSIT_TXID, [DEPOSIT_ENTRY], 0n)]])
          : new Map();
      const program = settlementWorkflow({
        env: makeEnv(0),
        pendingDeposits: pending,
        openState: open,
        newChainState: chainState(2),
        newVersion,
        settlement,
        snapshotNumber: observed,
        signatures: sigs,
        crs,
      });
      return HeadLogic.runProgram(configFor(), program);
    };

    const firstChangeIsFinalization = (
      kind: "Increment" | "Decrement",
      observed: bigint,
      newVersion: bigint,
      matches: boolean,
      valid: boolean,
    ) => {
      const outcome = run(kind, observed, newVersion, matches, valid);
      expect(outcome.kind).toBe("Continue");
      const changes = stateChangesOf(outcome);
      expect(changes.length).toBeGreaterThan(0);
      expect(changes[0]!.kind).toBe(kind === "Increment" ? "CommitFinalized" : "DecommitFinalized");
      const shouldAdopt =
        matches &&
        valid &&
        observed === 1n &&
        newVersion === 1n;
      const hasConfirmed = changes.some((e) => e.kind === "SnapshotConfirmed");
      expect(hasConfirmed).toBe(shouldAdopt);
      return outcome;
    };

    // All combinations of the 72-case Haskell test matrix collapse to the same
    // predicate; run representative cross-product (2*3*3*2*2 = 72 cells).
    for (const kind of ["Increment", "Decrement"] as const) {
      for (const observed of [0n, 1n, 2n]) {
        for (const newVersion of [0n, 1n, 2n]) {
          for (const matches of [false, true]) {
            for (const valid of [false, true]) {
              const outcome = firstChangeIsFinalization(kind, observed, newVersion, matches, valid);
              // Every cell must have exactly one SnapshotConfirmed or zero —
              // and the first state change is always finalization.
              expect(outcome.kind === "Continue").toBe(true);
            }
          }
        }
      }
    }
  });

  portedCase("reposts retained settlement only strictly before its observation slot", () => {
    // InputWorkflowSpec.hs:155
    const snapshot = snapFixture(2n, 1n, [], [INIT_ENTRY], { utxoToDecommit: [OUT1_ENTRY] });
    const finalized = { kind: "FinalizedSnapshot" as const, snapshot: confirmed(snapshot), observedAtSlot: 4n };
    const confirmedNow = confirmed(snapshot);
    const makeArgs = (rolledBackSlot: bigint, pendingDecommit: Tx | null = tx1) => ({
      headSeed: HEAD_SEED,
      headId: HEAD_ID,
      headParameters: HEAD_PARAMS,
      pendingDecommitTx: pendingDecommit,
      confirmedSnapshot: confirmedNow,
      finalizedDecommit: finalized,
      rolledBackSlot,
    });

    const run = (slot: bigint, pending: Tx | null = tx1): Outcome => {
      const program = maybeRepostDecrementTx(makeArgs(slot, pending));
      return HeadLogic.runProgram(configFor(), program);
    };

    // Pending decommit wins over the observation-slot guard.
    const pendingAtSlot = run(4n, tx1);
    expect(pendingAtSlot.kind).toBe("Continue");
    expect(effectsOf(pendingAtSlot).some((e) => e.kind === "OnChainEffect" && e.postChainTx.kind === "DecrementTx")).toBe(true);

    // Without a pending decommit, repost only strictly before observedAtSlot.
    const before = run(3n, null);
    expect(before.kind).toBe("Continue");
    expect(effectsOf(before).some((e) => e.kind === "OnChainEffect" && e.postChainTx.kind === "DecrementTx")).toBe(true);

    const at = run(4n, null);
    expect(at.kind).toBe("Continue");
    expect(effectsOf(at).length).toBe(0);

    const past = run(5n, null);
    expect(past.kind).toBe("Continue");
    expect(effectsOf(past).length).toBe(0);
  });
});

// ===========================================================================
// Group 2 — HeadLogicSpec cases (head phase transitions + waits/errors)
// ===========================================================================

describe("HeadLogicSpec ported cases (state / snapshot / close-contest)", () => {
  portedCase("signals sync status only on a transition (#2749)", () => {
    // Hydra.HeadLogicSpec.hs:4363 (#2749)
    const isoNow = utcMs(T0_MS + 60n * SEC);
    const threshold: NominalDiffTime = 1_500_000_000_000n; // 1.5 s
    const env = makeEnv(0, { unsyncedPeriod: threshold });
    const node = nodeWith(openHeadWith(baseChs()));
    const startCpTime = {
      currentSlot: 0n,
      currentChainTime: utcMs(T0_MS),
      drift: 0n,
    };
    const runTicks = (drifts: readonly number[]): ("InSync" | "CatchingUp")[] => {
      const steps: HeadLogicTraceStep[] = drifts.map((driftSecs, i) => ({
        label: `tick-${i + 1}`,
        now: isoNow,
        eventTime: isoNow,
        input: tick(utcMs(T0_MS + 60n * SEC - BigInt(Math.round(driftSecs * 1000))), BigInt(i + 1)),
      }));
      const result = runHeadLogicTrace({
        env,
        config: configFor(),
        initialState: nodeWith(openHeadWith(baseChs()), new Map(), "InSync", startCpTime),
        steps,
      });
      const transitions: ("InSync" | "CatchingUp")[] = [];
      for (const ev of result.stateEvents) {
        if (ev.stateChanged.kind === "NodeUnsynced") transitions.push("CatchingUp");
        else if (ev.stateChanged.kind === "NodeSynced") transitions.push("InSync");
      }
      return transitions;
    };

    expect(runTicks([1.3, 1.3, 1.3, 1.3, 1.3, 1.3, 1.3, 1.3, 1.3, 1.3])).toEqual([]);
    expect(runTicks([2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0])).toEqual(["CatchingUp"]);
    expect(runTicks([0.5, 2.0, 2.0, 0.5, 0.5])).toEqual(["CatchingUp", "InSync"]);
  });

  portedCase("reports if a requested tx is expired", () => {
    // Hydra.HeadLogicSpec.hs:167
    const s0 = nodeWith(openHeadWith(emptyChs()));
    const reqTx = netReqTx(0n, alice, txMissing);
    const outcome = updateHeadLogic({
      env: makeEnv(1),
      config: configFor(bobSk),
      now: initialChainTime,
      nodeState: s0,
      input: reqTx,
    });
    expect(outcome.kind).toBe("Continue");
    const invalid = stateChangesOf(outcome).find((e) => e.kind === "TxInvalid");
    expect(invalid).toBeDefined();
    if (invalid?.kind === "TxInvalid") {
      expect(Array.from(invalid.transaction)).toEqual(Array.from(txMissing));
    }
  });

  portedCase("waits if a requested tx is not (yet) applicable", () => {
    // Hydra.HeadLogicSpec.hs:179
    const s0 = nodeWith(openHeadWith(emptyChs()));
    const reqTx = netReqTx(1n, alice, txMissing);
    const outcome = updateHeadLogic({
      env: makeEnv(1),
      config: configFor(bobSk),
      now: initialChainTime,
      nodeState: s0,
      input: reqTx,
    });
    expect(outcome.kind).toBe("Wait");
    if (outcome.kind === "Wait") {
      expect(outcome.reason).toEqual({
        kind: "WaitOnNotApplicableTx",
        validationError: validationError("transaction inputs are not available to the head"),
      });
    }
  });

  portedCase("confirms snapshot given it receives AckSn from all parties", () => {
    // Hydra.HeadLogicSpec.hs:545
    const snap1 = snapFixture(1n, 0n, [], []);
    const s0 = nodeWith(openHeadWith(emptyChs()));
    const env = makeEnv(1); // bob receives the request + acks
    const cfg = configFor(bobSk);

    const reqSn = { kind: "NetworkInput" as const, ttl: 1n, networkEvent: { kind: "ReceivedMessage" as const, sender: alice, msg: reqSnMsg(1n, []) } };
    const ackFrom = (sk: HydraSigningKey, party: Party) => ({
      kind: "NetworkInput" as const,
      ttl: 1n,
      networkEvent: {
        kind: "ReceivedMessage" as const,
        sender: party,
        msg: ackSnMsg(sig(sk, snap1), 1n),
      },
    });

    const r1 = runHeadLogicTrace({
      env,
      config: cfg,
      initialState: s0,
      steps: [
        { now: initialChainTime, input: reqSn },
        { now: initialChainTime, input: ackFrom(carolSk, carol) },
        { now: initialChainTime, input: ackFrom(aliceSk, alice) },
      ],
    });
    expect(confirmedSnapshotOf(r1.nodeState)).toBeNull();

    const r2 = runHeadLogicTrace({
      env,
      config: cfg,
      initialState: r1.nodeState,
      steps: [{ now: initialChainTime, input: ackFrom(bobSk, bob) }],
    });
    const confirmedSnap = confirmedSnapshotOf(r2.nodeState);
    expect(confirmedSnap).not.toBeNull();
    if (confirmedSnap !== null) {
      expect(confirmedSnap.snapshot.number).toBe(1n);
      expect(confirmedSnap.snapshot.utxo).toEqual([]);
    }
  });

  portedCase("prunes local txs in order", () => {
    // Hydra.HeadLogicSpec.hs:565
    const s0 = nodeWith(openHeadWith(baseChs()));
    const env = makeEnv(1); // bob follower
    const cfg = configFor(bobSk);
    const result = runHeadLogicTrace({
      env,
      config: cfg,
      initialState: s0,
      steps: [
        { now: initialChainTime, input: netReqTx(3n, alice, tx1) },
        { now: initialChainTime, input: netReqTx(3n, alice, tx2) },
        { now: initialChainTime, input: netReqTx(3n, alice, tx3) },
        {
          now: initialChainTime,
          input: {
            kind: "NetworkInput",
            ttl: 3n,
            networkEvent: { kind: "ReceivedMessage", sender: alice, msg: reqSnMsg(1n, [tx1Id]) },
          },
        },
      ],
    });
    const head = result.nodeState.headState;
    expect(head.kind).toBe("Open");
    if (head.kind === "Open") {
      const localTxs = head.state.coordinatedHeadState.localTxs.map((t) => bytesToHex(t));
      expect(localTxs).toEqual([bytesToHex(tx2), bytesToHex(tx3)]);
    }
  });

  portedCase("ignores in-flight ReqTx when closed", () => {
    // Hydra.HeadLogicSpec.hs:4098
    const s0 = nodeWith(closedHeadWith());
    const input = netReqTx(1n, alice, tx1);
    const outcome = updateHeadLogic({
      env: makeEnv(1),
      config: configFor(bobSk),
      now: initialChainTime,
      nodeState: s0,
      input,
    });
    expect(outcome.kind).toBe("Error");
    if (outcome.kind === "Error") {
      expect(outcome.error.kind).toBe("UnhandledInput");
      if (outcome.error.kind === "UnhandledInput") {
        expect(outcome.error.input).toEqual(input);
        expect(outcome.error.currentHeadState).toBe(s0.headState);
      }
    }
  });

  portedCase("ignores in-flight ReqDec when closed", () => {
    // Hydra.HeadLogicSpec.hs:4104
    const s0 = nodeWith(closedHeadWith());
    const input = {
      kind: "NetworkInput" as const,
      ttl: 1n,
      networkEvent: { kind: "ReceivedMessage" as const, sender: alice, msg: reqDecMsg(tx1) },
    };
    const outcome = updateHeadLogic({
      env: makeEnv(1),
      config: configFor(bobSk),
      now: initialChainTime,
      nodeState: s0,
      input,
    });
    expect(outcome.kind).toBe("Error");
    if (outcome.kind === "Error") {
      expect(outcome.error.kind).toBe("UnhandledInput");
      if (outcome.error.kind === "UnhandledInput") {
        expect(outcome.error.input).toEqual(input);
        expect(outcome.error.currentHeadState).toBe(s0.headState);
      }
    }
  });

  portedCase("notifies user on head closing and when passing the contestation deadline", () => {
    // Hydra.HeadLogicSpec.hs:4110
    const deadline = utcMs(T0_MS + 500n * SEC);
    const s0 = nodeWith(openHeadWith(emptyChs()));
    const env = makeEnv(1);
    const cfg = configFor(bobSk);
    const observeClose = observe(
      {
        kind: "OnCloseTx",
        headId: HEAD_ID,
        snapshotNumber: 0n,
        contestationDeadline: deadline,
        signatures: noSig(),
      },
      chainState(3),
    );
    const r1 = runHeadLogicTrace({
      env,
      config: cfg,
      initialState: s0,
      steps: [{ now: initialChainTime, input: observeClose }],
    });
    expect(r1.outcomes[0]!.kind).toBe("Continue");
    expect(hasStateChanged(r1.outcomes[0]!, "HeadClosed")).toBe(true);
    expect(hasStateChanged(r1.outcomes[0]!, "HeadIsReadyToFanout")).toBe(false);
    expect(r1.nodeState.headState.kind).toBe("Closed");

    const tickPast = tick(utcMs(T0_MS + 501n * SEC), 5n, 3);
    const r2 = runHeadLogicTrace({
      env,
      config: cfg,
      initialState: r1.nodeState,
      steps: [{ now: utcMs(T0_MS + 501n * SEC), input: tickPast }],
    });
    const ready = stateChangesOf(r2.outcomes[0]!).find((e) => e.kind === "HeadIsReadyToFanout");
    expect(ready).toBeDefined();
    if (ready?.kind === "HeadIsReadyToFanout") {
      expect(ready.headId.equals(HEAD_ID)).toBe(true);
    }
  });

  portedCase("contests when detecting close with old snapshot", () => {
    // Hydra.HeadLogicSpec.hs:4143
    const snap2 = snapFixture(2n, 0n, [], []);
    const latestConfirmed = confirmed(snap2, noSig());
    const s0 = nodeWith(openHeadWith(baseChs({ confirmedSnapshot: latestConfirmed })));
    const deadline = utcMs(T0_MS + 500n * SEC);
    const outcome = updateHeadLogic({
      env: makeEnv(1),
      config: configFor(bobSk),
      now: initialChainTime,
      nodeState: s0,
      input: observe(
        { kind: "OnCloseTx", headId: HEAD_ID, snapshotNumber: 0n, contestationDeadline: deadline, signatures: noSig() },
        chainState(3),
      ),
    });
    expect(outcome.kind).toBe("Continue");
    const contest = effectsOf(outcome).find((e) => e.kind === "OnChainEffect" && e.postChainTx.kind === "ContestTx");
    expect(contest).toBeDefined();
    if (contest?.kind === "OnChainEffect" && contest.postChainTx.kind === "ContestTx") {
      expect(contest.postChainTx.openVersion).toBe(0n);
      if (contest.postChainTx.contestingSnapshot.kind === "ConfirmedSnapshot") {
        expect(contest.postChainTx.contestingSnapshot.snapshot.number).toBe(2n);
      } else {
        throw new Error("expected ConfirmedSnapshot");
      }
    }
    const r = runHeadLogicTrace({
      env: makeEnv(1),
      config: configFor(bobSk),
      initialState: s0,
      steps: [
        { now: initialChainTime, input: observe({ kind: "OnCloseTx", headId: HEAD_ID, snapshotNumber: 0n, contestationDeadline: deadline, signatures: noSig() }, chainState(3)) },
      ],
    });
    expect(r.nodeState.headState.kind).toBe("Closed");
  });

  portedCase("re-contests when detecting contest with old snapshot", () => {
    // Hydra.HeadLogicSpec.hs:4161
    const snap2 = snapFixture(2n, 0n, [], []);
    const latestConfirmed = confirmed(snap2, noSig());
    const s0 = nodeWith(closedHeadWith(latestConfirmed));
    const deadline = utcMs(T0_MS + 500n * SEC);
    const outcome = updateHeadLogic({
      env: makeEnv(1),
      config: configFor(bobSk),
      now: initialChainTime,
      nodeState: s0,
      input: observe(
        { kind: "OnContestTx", headId: HEAD_ID, snapshotNumber: 1n, contestationDeadline: deadline, signatures: noSig() },
        chainState(4),
      ),
    });
    expect(outcome.kind).toBe("Continue");
    const contest = effectsOf(outcome).find((e) => e.kind === "OnChainEffect" && e.postChainTx.kind === "ContestTx");
    expect(contest).toBeDefined();
    if (contest?.kind === "OnChainEffect" && contest.postChainTx.kind === "ContestTx") {
      if (contest.postChainTx.contestingSnapshot.kind === "ConfirmedSnapshot") {
        expect(contest.postChainTx.contestingSnapshot.snapshot.number).toBe(2n);
      } else {
        throw new Error("expected ConfirmedSnapshot");
      }
    }
  });

  portedCase("on tick, ignores deposits from other heads when picking the next active deposit for ReqSn", () => {
    // Hydra.HeadLogicSpec.hs:588
    const created1 = utcMs(T0_MS + 1n * SEC);
    const created2 = utcMs(T0_MS + 2n * SEC);
    const deadline = utcMs(T0_MS + 5000n * SEC);
    const otherHeadDeposit: Deposit = {
      headId: OTHER_HEAD_ID,
      deposited: [OTHER_DEPOSIT_ENTRY],
      created: created1,
      deadline,
      status: "Active",
    };
    const ownDeposit: Deposit = {
      headId: HEAD_ID,
      deposited: [DEPOSIT_ENTRY],
      created: created2,
      deadline,
      status: "Active",
    };
    const deposits = new Map<string, { deposit: Deposit; recordedAt: bigint; consumedAt: null }>([
      [bytesToHex(DEPOSIT_TXID), { deposit: ownDeposit, recordedAt: 0n, consumedAt: null }],
      [bytesToHex(OTHER_DEPOSIT_TXID), { deposit: otherHeadDeposit, recordedAt: 0n, consumedAt: null }],
    ]);
    const singleParamsDeposit: HeadParameters = {
      contestationPeriod: 100n,
      depositPeriod: 3_600_000_000_000_000n,
      parties: [alice],
    };
    const s0 = nodeWith(
      openHeadWith(emptyChs(), singleParamsDeposit),
      deposits,
      "InSync",
    );
    const outcome = updateHeadLogic({
      env: singleEnv({ depositPeriod: 3_600_000_000_000_000n }),
      config: configFor(),
      now: created2,
      nodeState: s0,
      input: tick(utcMs(T0_MS + 3n * SEC), 3n, 0),
    });
    expect(outcome.kind).toBe("Continue");
    const reqSn = effectsOf(outcome).find(
      (e) => e.kind === "NetworkEffect" && e.message.kind === "ReqSn" && e.message.depositTxId !== null,
    );
    expect(reqSn).toBeDefined();
    if (reqSn?.kind === "NetworkEffect" && reqSn.message.kind === "ReqSn") {
      expect(Array.from(reqSn.message.depositTxId!)).toEqual(Array.from(DEPOSIT_TXID));
    }
  });

  portedCase("rejects a ReqSn whose requested txs spend the pending deposit", () => {
    // Hydra.HeadLogicSpec.hs:700
    const created = utcMs(T0_MS + 1n * SEC);
    const deadline = utcMs(T0_MS + 600n * SEC);
    const deposit: Deposit = {
      headId: HEAD_ID,
      deposited: [DEPOSIT_ENTRY],
      created,
      deadline,
      status: "Inactive",
    };
    const s0 = nodeWith(openHeadWith(emptyChs(), SINGLE_PARAMS));
    const env = singleEnv();
    const cfg = configFor(aliceSk);

    const r1 = runHeadLogicTrace({
      env,
      config: cfg,
      initialState: s0,
      steps: [
        {
          now: created,
          input: observe(
            {
              kind: "OnDepositTx",
              headId: HEAD_ID,
              depositTxId: DEPOSIT_TXID,
              deposited: [DEPOSIT_ENTRY],
              created,
              deadline,
            },
            chainState(1),
          ),
        },
        {
          now: utcMs(T0_MS + 2n * SEC),
          input: tick(utcMs(T0_MS + 62n * SEC), 2n, 0),
        },
      ],
    });
    // A follower rejects a snapshot claiming txs that spend the pending deposit
    // before the increment has landed: ReqTx records the tx (Wait), then ReqSn
    // finds it in the known transaction map and fails SnapshotDoesNotApply.
    expect(r1.nodeState.deposits.size).toBe(1);
    expect(pendingDeposits(r1.nodeState).size).toBe(1);
    const r2 = runHeadLogicTrace({
      env,
      config: cfg,
      initialState: r1.nodeState,
      steps: [
        {
          label: "reqtx-spend-deposit",
          now: utcMs(T0_MS + 3n * SEC),
          input: netReqTx(1n, alice, spendDeposit),
        },
        {
          label: "reqsn-spend-deposit",
          now: utcMs(T0_MS + 3n * SEC),
          input: {
            kind: "NetworkInput",
            ttl: 1n,
            networkEvent: {
              kind: "ReceivedMessage",
              sender: alice,
              msg: reqSnMsg(1n, [spendDepositId], null, DEPOSIT_TXID),
            },
          },
        },
      ],
    });
    expect(r2.outcomes[0]!.kind).toBe("Wait");
    const outcome = r2.outcomes[1]!;
    expect(outcome.kind).toBe("Error");
    if (outcome.kind === "Error") {
      const failure = outcome.error;
      expect(failure.kind).toBe("RequireFailed");
      if (failure.kind === "RequireFailed") {
        expect(failure.requirementFailure.kind).toBe("SnapshotDoesNotApply");
        if (failure.requirementFailure.kind === "SnapshotDoesNotApply") {
          expect(failure.requirementFailure.requestedSn).toBe(1n);
          expect(bytesToHex(failure.requirementFailure.txid)).toBe(bytesToHex(spendDepositId));
        }
      }
    }
  });

  portedCase("makes a deposit spendable on L2 only after its on-chain increment", () => {
    // Hydra.HeadLogicSpec.hs:678
    const created = utcMs(T0_MS + 1n * SEC);
    const deadline = utcMs(T0_MS + 600n * SEC);
    const env = singleEnv();
    const cfg = configFor(aliceSk);
    const s0 = nodeWith(openHeadWith(emptyChs(), SINGLE_PARAMS));

    const r1 = runHeadLogicTrace({
      env,
      config: cfg,
      initialState: s0,
      steps: [
        {
          now: created,
          input: observe(
            {
              kind: "OnDepositTx",
              headId: HEAD_ID,
              depositTxId: DEPOSIT_TXID,
              deposited: [DEPOSIT_ENTRY],
              created,
              deadline,
            },
            chainState(1),
          ),
        },
        {
          now: utcMs(T0_MS + 2n * SEC),
          input: tick(utcMs(T0_MS + 62n * SEC), 2n, 0),
        },
        {
          now: utcMs(T0_MS + 2n * SEC),
          input: {
            kind: "NetworkInput",
            ttl: 1n,
            networkEvent: {
              kind: "ReceivedMessage",
              sender: alice,
              msg: reqSnMsg(1n, [], null, DEPOSIT_TXID),
            },
          },
        },
      ],
    });

    // Before the increment lands, spending the deposit waits on applicability.
    const before = updateHeadLogic({
      env,
      config: cfg,
      now: utcMs(T0_MS + 3n * SEC),
      nodeState: r1.nodeState,
      input: netReqTx(1n, alice, spendDeposit),
    });
    expect(before.kind).toBe("Wait");
    if (before.kind === "Wait") {
      expect(before.reason.kind).toBe("WaitOnNotApplicableTx");
      if (before.reason.kind === "WaitOnNotApplicableTx") {
        expect(before.reason.validationError.reason).toBe(
          "transaction inputs are not available to the head",
        );
      }
    }

    const r2 = runHeadLogicTrace({
      env,
      config: cfg,
      initialState: r1.nodeState,
      steps: [
        {
          now: utcMs(T0_MS + 3n * SEC),
          input: observe(
            {
              kind: "OnIncrementTx",
              headId: HEAD_ID,
              newVersion: 1n,
              depositTxId: DEPOSIT_TXID,
              snapshotNumber: 1n,
              signatures: noSig(),
            },
            chainState(3),
          ),
        },
      ],
    });
    const after = updateHeadLogic({
      env,
      config: cfg,
      now: utcMs(T0_MS + 3n * SEC),
      nodeState: r2.nodeState,
      input: netReqTx(1n, alice, spendDeposit),
    });
    expect(hasStateChanged(after, "TransactionAppliedToLocalUTxO")).toBe(true);
    const applied = stateChangesOf(after).find((e) => e.kind === "TransactionAppliedToLocalUTxO");
    if (applied?.kind === "TransactionAppliedToLocalUTxO") {
      expect(bytesToHex(applied.tx)).toBe(bytesToHex(spendDeposit));
    }
  });
});

// ===========================================================================
// Group 3 — RulesSpec recovery + Program/Interpreter primitive cases
// ===========================================================================

describe("RulesSpec / InterpreterSpec / ProgramSpec ported cases", () => {
  portedCase("removes a previous head deposit after its recovery is observed", () => {
    // Hydra/HeadLogic/RulesSpec.hs:65
    const deposited: Deposit = {
      headId: OTHER_HEAD_ID,
      deposited: [DEPOSIT_ENTRY],
      created: utcMs(T0_MS),
      deadline: utcMs(T0_MS + 1000n * SEC),
      status: "Active",
    };
    const before = nodeWith(
      idleHeadState(),
      new Map([[bytesToHex(DEPOSIT_TXID), { deposit: deposited, recordedAt: 0n, consumedAt: null }]]),
    );
    const outcome = updateHeadLogic({
      env: makeEnv(0),
      config: configFor(),
      now: initialChainTime,
      nodeState: before,
      input: observe(
        {
          kind: "OnRecoverTx",
          headId: OTHER_HEAD_ID,
          recoveredTxId: DEPOSIT_TXID,
          recoveredUTxO: [DEPOSIT_ENTRY],
        },
        chainState(7),
      ),
    });
    expect(outcome).toEqual({
      kind: "Continue",
      stateChanges: [
        {
          kind: "DepositRecovered",
          chainState: chainState(7),
          headId: OTHER_HEAD_ID,
          depositTxId: DEPOSIT_TXID,
          recovered: [DEPOSIT_ENTRY],
        },
      ],
      effects: [],
    });
    let node = before;
    for (const change of stateChangesOf(outcome)) node = aggregateNodeState(node, change);
    expect(pendingDeposits(node).has(bytesToHex(DEPOSIT_TXID))).toBe(false);
    expect(node.deposits.has(bytesToHex(DEPOSIT_TXID))).toBe(true);
    expect(node.deposits.get(bytesToHex(DEPOSIT_TXID))!.consumedAt).toBe(7n);
  });

  portedCase("preserves change and effect order on completion", () => {
    // Hydra/HeadLogic/InterpreterSpec.hs:43
    const received: StateChanged = { kind: "NetworkConnected" };
    const applied: StateChanged = { kind: "NetworkDisconnected" };
    const firstEffect: Effect = {
      kind: "ClientEffect",
      clientMessage: { kind: "CommandFailed", clientInput: { kind: "Init" }, state: null },
    };
    const secondEffect: Effect = {
      kind: "NetworkEffect",
      message: { kind: "ReqTx", transaction: tx1 },
    };
    function* program(): ProgramGen<void> {
      yield* progChange(received);
      yield* progEmit(firstEffect);
      yield* progChange(applied);
      yield* progEmit(secondEffect);
    }
    const evaluated = HeadLogic.evaluateProgram(configFor(), program());
    expect(evaluated.result).toBeUndefined();
    expect(evaluated.outcome).toEqual({
      kind: "Continue",
      stateChanges: [received, applied],
      effects: [firstEffect, secondEffect],
    });
    expect(evaluated.trace).toEqual([
      { kind: "Changed", label: changeLabel(received) },
      { kind: "Emitted", label: effectLabel(firstEffect) },
      { kind: "Changed", label: changeLabel(applied) },
      { kind: "Emitted", label: effectLabel(secondEffect) },
      { kind: "Finished" },
    ]);
  });

  portedCase("commits the change prefix and discards effects when suspended", () => {
    // Hydra/HeadLogic/InterpreterSpec.hs:53
    const received: StateChanged = { kind: "NetworkConnected" };
    const applied: StateChanged = { kind: "NetworkDisconnected" };
    const firstEffect: Effect = {
      kind: "ClientEffect",
      clientMessage: { kind: "CommandFailed", clientInput: { kind: "Init" }, state: null },
    };
    const waitReason = { kind: "WaitOnSnapshotNumber" as const, waitingForNumber: 1n };
    function* program(): ProgramGen<void> {
      yield* progChange(received);
      yield* progEmit(firstEffect);
      yield* progChange(applied);
      yield* progSuspend(waitReason);
      throw new Error("suspension evaluates its continuation");
    }
    const evaluated = HeadLogic.evaluateProgram(configFor(), program());
    expect(evaluated.outcome).toEqual({
      kind: "Wait",
      reason: waitReason,
      stateChanges: [received, applied],
    });
    expect(evaluated.trace.at(-1)).toEqual({ kind: "Suspended" });
  });

  portedCase("discards all changes and effects when rejected", () => {
    // Hydra/HeadLogic/InterpreterSpec.hs:64
    const rejection = assertionFailed("test rejection");
    const received: StateChanged = { kind: "NetworkConnected" };
    const firstEffect: Effect = {
      kind: "ClientEffect",
      clientMessage: { kind: "CommandFailed", clientInput: { kind: "Init" }, state: null },
    };
    const applied: StateChanged = { kind: "NetworkDisconnected" };
    function* program(): ProgramGen<void> {
      yield* progChange(received);
      yield* progEmit(firstEffect);
      yield* progChange(applied);
      yield* progReject(rejection);
      throw new Error("rejection evaluates its continuation");
    }
    const evaluated = HeadLogic.evaluateProgram(configFor(), program());
    expect(evaluated.outcome).toEqual({ kind: "Error", error: rejection });
    expect(evaluated.trace.map((s) => s.kind)).toEqual(["Changed", "Emitted", "Changed", "Rejected"]);
  });

  portedCase("does not evaluate a rejection after suspension", () => {
    // Hydra/HeadLogic/InterpreterSpec.hs:74
    const waitReason = { kind: "WaitOnSeenSnapshot" as const };
    const rejection = assertionFailed("rejection-after-suspension");
    const received: StateChanged = { kind: "NetworkConnected" };
    function* program(): ProgramGen<void> {
      yield* progChange(received);
      yield* progSuspend(waitReason);
      yield* progReject(rejection);
    }
    const evaluated = HeadLogic.evaluateProgram(configFor(), program());
    expect(evaluated.outcome).toEqual({
      kind: "Wait",
      reason: waitReason,
      stateChanges: [received],
    });
    expect(evaluated.trace).toEqual([
      { kind: "Changed", label: changeLabel(received) },
      { kind: "Suspended" },
    ]);
  });

  portedCase("traces tentative work and the disposition that discards it", () => {
    // Hydra/HeadLogic/InterpreterSpec.hs:115
    const received: StateChanged = { kind: "TransactionReceived", tx: tx1 };
    const firstEffect: Effect = {
      kind: "NetworkEffect",
      message: { kind: "ReqTx", transaction: tx1 },
    };
    const rejection = assertionFailed("tentative rejection");
    function* program(): ProgramGen<void> {
      yield* progChange(received);
      yield* progEmit(firstEffect);
      yield* progReject(rejection);
    }
    const evaluated = HeadLogic.evaluateProgram(configFor(), program());
    expect(evaluated.outcome).toEqual({ kind: "Error", error: rejection });
    expect(evaluated.trace).toEqual([
      { kind: "Changed", label: changeLabel(received) },
      { kind: "Emitted", label: effectLabel(firstEffect) },
      { kind: "Rejected" },
    ]);
    expect(HeadLogic.outcomeToJson(evaluated.outcome)).toEqual({
      outcome: "Error",
      error: { tag: "AssertionFailed", message: "tentative rejection" },
    });
  });

  portedCase("passes the requested slot, UTxO, and transaction to the ledger", () => {
    // Hydra/HeadLogic/InterpreterSpec.hs:91
    const oldUTxO = [INIT_ENTRY];
    const returnedUTxO = [OUT1_ENTRY];
    const ledger: InterpreterConfig["transactionApplication"] = (slot, utxo, tx) => {
      if (slot === 7n && bytesToHex(utxo[0]!.utxoRef.toCborBytes()) === bytesToHex(oldUTxO[0]!.utxoRef.toCborBytes()) && bytesToHex(tx) === bytesToHex(tx1)) {
        return { ok: true, utxo: returnedUTxO };
      }
      throw new Error("ledger query arguments differ from the instruction");
    };
    const applied: StateChanged = { kind: "NetworkConnected" };
    const rejection = assertionFailed("bad ledger reply");
    function* program(): ProgramGen<void> {
      const result = yield* progApplyTransaction(7n, oldUTxO, tx1);
      if (result.ok && result.utxo === returnedUTxO) yield* progChange(applied);
      else yield* progReject(rejection);
    }
    const outcome = HeadLogic.runProgram(configWith(aliceSk, ledger), program());
    expect(outcome).toEqual({ kind: "Continue", stateChanges: [applied], effects: [] });
  });

  portedCase("returns ledger failures to the rule without rejecting the attempt", () => {
    // Hydra/HeadLogic/InterpreterSpec.hs:106
    const ledgerFailure = validationError("ledger failure");
    const received: StateChanged = { kind: "TransactionReceived", tx: txMissing };
    const rejection = assertionFailed("unexpected");
    const rejectingLedger: InterpreterConfig["transactionApplication"] = () => ({
      ok: false,
      error: ledgerFailure,
    });
    function* program(): ProgramGen<void> {
      const result = yield* progApplyTransaction(0n, [], txMissing);
      if (!result.ok && result.error.reason === ledgerFailure.reason) yield* progChange(received);
      else yield* progReject(rejection);
    }
    const outcome = HeadLogic.runProgram(configWith(aliceSk, rejectingLedger), program());
    expect(outcome).toEqual({ kind: "Continue", stateChanges: [received], effects: [] });
  });

  portedCase("uses the configured signer and verifier", () => {
    // Hydra/HeadLogic/InterpreterSpec.hs:125
    const fixedSig = new Uint8Array(64).fill(0x5a);
    const snapshotToSign = snapFixture(1n, 0n, [], []);
    const verifierCalls: Array<{ vkeys: readonly Party[]; signatures: MultiSignature; bytes: Uint8Array }> = [];
    const signer: SnapshotSigner = {
      signOne: () => fixedSig,
      signingIdentity: alice,
    };
    const verifier: InterpreterConfig["snapshotVerifier"] = (vkeys, signatures, bytes) => {
      verifierCalls.push({ vkeys, signatures, bytes });
      return { ok: true };
    };
    const config: InterpreterConfig = {
      transactionApplication: simpleLedger,
      snapshotSigner: signer,
      snapshotVerifier: verifier,
      crs,
    };
    function* program(): ProgramGen<{ readonly s: Signature; readonly identity: Party; readonly verify: VerifyOutcome }> {
      const s = yield* progSignSnapshot(snapshotToSign);
      const r = yield* progVerifySnapshot(parties, multiSig(snapshotToSign), new Uint8Array([1, 2, 3]));
      return { s, identity: config.snapshotSigner.signingIdentity, verify: r };
    }
    const evaluated = HeadLogic.evaluateProgram(config, program());
    expect(evaluated.result.s).toEqual(fixedSig);
    expect(evaluated.result.identity).toBe(alice);
    expect(evaluated.result.verify).toEqual({ ok: true });
    expect(verifierCalls.length).toBe(1);
    expect(verifierCalls[0]!.bytes).toEqual(new Uint8Array([1, 2, 3]));
    expect(evaluated.trace).toEqual([
      { kind: "PrimitiveCalled", name: "sign snapshot" },
      { kind: "PrimitiveCalled", name: "verify multisignature" },
      { kind: "Finished" },
    ]);
  });

  portedCase("returns configured verification failures to the rule without rejecting the attempt", () => {
    // Hydra/HeadLogic/InterpreterSpec.hs:149
    const snapshotToSign = snapFixture(1n, 0n, [], []);
    const verifier: InterpreterConfig["snapshotVerifier"] = () => ({
      ok: false,
      error: { kind: "InvalidSignatures", vkeys: [bob] },
    });
    const config: InterpreterConfig = {
      transactionApplication: simpleLedger,
      snapshotSigner: { signOne: () => new Uint8Array(64).fill(0x11), signingIdentity: alice },
      snapshotVerifier: verifier,
      crs,
    };
    const accepted: StateChanged = { kind: "NetworkConnected" };
    const rejected: StateChanged = { kind: "NetworkDisconnected" };
    function* program(): ProgramGen<void> {
      const r = yield* progVerifySnapshot([alice], noSig(), new Uint8Array([9]));
      if (!r.ok && r.error.kind === "InvalidSignatures") yield* progChange(accepted);
      else yield* progChange(rejected);
    }
    const outcome = HeadLogic.runProgram(config, program());
    expect(outcome).toEqual({ kind: "Continue", stateChanges: [accepted], effects: [] });
  });

  portedCase("a follower applies the transaction without requesting a snapshot", () => {
    // Hydra/HeadLogic/ProgramSpec.hs:133
    const open = openCore(openHeadWith(baseChs()));
    const program = reqTxWorkflow({
      env: makeEnv(1),
      chainPointTime: CHAIN_TIME,
      openState: open,
      ttl: 1n,
      pendingDeposits: new Map(),
      transaction: tx1,
      crs,
    });
    const outcome = HeadLogic.runProgram(configFor(bobSk), program);
    expect(outcome).toEqual({
      kind: "Continue",
      stateChanges: [
        { kind: "TransactionReceived", tx: tx1 },
        { kind: "TransactionAppliedToLocalUTxO", headId: HEAD_ID, tx: tx1 },
      ],
      effects: [],
    });
  });

  portedCase("a leader records the request before broadcasting its transaction IDs", () => {
    // Hydra/HeadLogic/ProgramSpec.hs:137
    const open = openCore(openHeadWith(baseChs()));
    const program = reqTxWorkflow({
      env: makeEnv(0),
      chainPointTime: CHAIN_TIME,
      openState: open,
      ttl: 1n,
      pendingDeposits: new Map(),
      transaction: tx1,
      crs,
    });
    const outcome = HeadLogic.runProgram(configFor(aliceSk), program);
    expect(outcome.kind).toBe("Continue");
    expect(stateChangesOf(outcome).map((e) => e.kind)).toEqual([
      "TransactionReceived",
      "TransactionAppliedToLocalUTxO",
      "SnapshotRequestDecided",
    ]);
    expect(effectsOf(outcome).length).toBe(1);
    const leaderEffect = effectsOf(outcome)[0]!;
    expect(leaderEffect.kind).toBe("NetworkEffect");
    if (leaderEffect.kind === "NetworkEffect") {
      expect(leaderEffect.message.kind).toBe("ReqSn");
      if (leaderEffect.message.kind === "ReqSn") {
        expect(leaderEffect.message.transactionIds.map(bytesToHex)).toEqual([bytesToHex(tx1Id)]);
      }
    }
  });

  portedCase("a controlled ledger failure retains the transaction while waiting", () => {
    // Hydra/HeadLogic/ProgramSpec.hs:143
    const open = openCore(openHeadWith(baseChs()));
    const failingLedger: InterpreterConfig["transactionApplication"] = () => ({
      ok: false,
      error: validationError("controlled ledger failure"),
    });
    const program = reqTxWorkflow({
      env: makeEnv(0),
      chainPointTime: CHAIN_TIME,
      openState: open,
      ttl: 1n,
      pendingDeposits: new Map(),
      transaction: tx1,
      crs,
    });
    const outcome = HeadLogic.runProgram(configWith(aliceSk, failingLedger), program);
    expect(outcome).toEqual({
      kind: "Wait",
      reason: {
        kind: "WaitOnNotApplicableTx",
        validationError: validationError("controlled ledger failure"),
      },
      stateChanges: [{ kind: "TransactionReceived", tx: tx1 }],
    });
  });

  portedCase("an exhausted request records invalidation and finishes normally", () => {
    // Hydra/HeadLogic/ProgramSpec.hs:150
    const open = openCore(openHeadWith(baseChs()));
    const failingLedger: InterpreterConfig["transactionApplication"] = () => ({
      ok: false,
      error: validationError("controlled ledger failure"),
    });
    const program = reqTxWorkflow({
      env: makeEnv(0),
      chainPointTime: CHAIN_TIME,
      openState: open,
      ttl: 0n,
      pendingDeposits: new Map(),
      transaction: tx1,
      crs,
    });
    const outcome = HeadLogic.runProgram(configWith(aliceSk, failingLedger), program);
    expect(outcome.kind).toBe("Continue");
    expect(stateChangesOf(outcome).map((e) => e.kind)).toEqual(["TransactionReceived", "TxInvalid"]);
    const invalid = stateChangesOf(outcome).find((e) => e.kind === "TxInvalid");
    if (invalid?.kind === "TxInvalid") {
      expect(invalid.transaction).toEqual(tx1);
      expect(invalid.validationError.reason).toBe("controlled ledger failure");
    }
    expect(effectsOf(outcome)).toEqual([]);
  });

  portedCase("queries the ledger once on both acceptance and ledger rejection", () => {
    // Hydra/HeadLogic/ProgramSpec.hs:163
    const open = openCore(openHeadWith(baseChs()));
    let calls = 0;
    const countingLedger: InterpreterConfig["transactionApplication"] = (slot, utxo, tx) => {
      calls += 1;
      return simpleLedger(slot, utxo, tx);
    };
    const accepted = HeadLogic.runProgram(
      configWith(aliceSk, countingLedger),
      reqTxWorkflow({
        env: makeEnv(1),
        chainPointTime: CHAIN_TIME,
        openState: open,
        ttl: 1n,
        pendingDeposits: new Map(),
        transaction: tx1,
        crs,
      }),
    );
    expect(calls).toBe(1);
    expect(hasStateChanged(accepted, "TransactionAppliedToLocalUTxO")).toBe(true);

    let rejectCalls = 0;
    const rejectingLedger: InterpreterConfig["transactionApplication"] = () => {
      rejectCalls += 1;
      return { ok: false, error: validationError("ledger rejected") };
    };
    const rejected = HeadLogic.runProgram(
      configWith(aliceSk, rejectingLedger),
      reqTxWorkflow({
        env: makeEnv(1),
        chainPointTime: CHAIN_TIME,
        openState: open,
        ttl: 1n,
        pendingDeposits: new Map(),
        transaction: tx1,
        crs,
      }),
    );
    expect(rejectCalls).toBe(1);
    expect(rejected.kind).toBe("Wait");
    if (rejected.kind === "Wait") {
      expect(rejected.reason.kind).toBe("WaitOnNotApplicableTx");
    }
  });

  portedCase("rejects an output collision before querying the ledger", () => {
    // Hydra/HeadLogic/ProgramSpec.hs:168
    const collidedChs = baseChs({ localUTxO: [INIT_ENTRY, OUT1_ENTRY] });
    const open = openCore(openHeadWith(collidedChs));
    let ledgerCalls = 0;
    const explodingLedger: InterpreterConfig["transactionApplication"] = () => {
      ledgerCalls += 1;
      throw new Error("ledger queried despite output collision");
    };
    const outcome = HeadLogic.runProgram(
      configWith(aliceSk, explodingLedger),
      reqTxWorkflow({
        env: makeEnv(1),
        chainPointTime: CHAIN_TIME,
        openState: open,
        ttl: 1n,
        pendingDeposits: new Map(),
        transaction: tx1,
        crs,
      }),
    );
    expect(ledgerCalls).toBe(0);
    expect(outcome.kind).toBe("Wait");
    if (outcome.kind === "Wait" && outcome.reason.kind === "WaitOnNotApplicableTx") {
      expect(outcome.reason.validationError.reason).toBe(
        "transaction creates an output the head already holds",
      );
    }
  });
});

// ---------------------------------------------------------------------------
// Helpers used by tests
// ---------------------------------------------------------------------------

function depositActive(txId: TxId, deposited: SnapshotUTxO, createdMs: bigint): Deposit {
  return {
    headId: HEAD_ID,
    deposited,
    created: utcMs(createdMs),
    deadline: utcMs(createdMs + 3600n * SEC),
    status: "Active",
  };
}

function confirmedSnapshotOf(node: NodeState): Confirmed | null {
  const hs = node.headState;
  if (hs.kind !== "Open") return null;
  const cs = hs.state.coordinatedHeadState.confirmedSnapshot;
  return cs.kind === "ConfirmedSnapshot" ? cs : null;
}

// ===========================================================================
// Golden input traces (outcome sequence + persisted StateEvent sequence)
// ===========================================================================

const TRACE_GOLDENS: Record<string, string> = {
  init_open_snapshot: String.raw`{"outcomes":[{"outcome":"Continue","stateChanges":[{"tag":"TickObserved","chainPoint":{"slot":0,"hash":"0000000000000000000000000000000000000000000000000000000000000000"},"chainTime":"1970-01-01T00:00:00Z"},{"tag":"NodeSynced","chainSlot":0,"chainTime":"1970-01-01T00:00:00Z","drift":0}],"effects":[]},{"outcome":"Continue","stateChanges":[],"effects":[{"kind":"OnChainEffect","postChainTx":{"tag":"InitTx","participants":["a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0","b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"],"headParameters":{"contestationPeriod":100,"depositPeriod":"3600000000000000","parties":[{"vkey":"c32342dd8db869ee19c54d129ba30e74dbff3d188abe8745c0726ffe8a77aadd"},{"vkey":"3d88c19d13cc737ae102fd6ac9c78749eebad58d962304e8be73327265bbafd0"},{"vkey":"fda3ed5ae318c92b5a29768d6a9bcb3d97c987f74ee426bd2cd1cd0136778fe2"}]}}}]},{"outcome":"Continue","stateChanges":[{"tag":"HeadOpened","parameters":{"contestationPeriod":100,"depositPeriod":"3600000000000000","parties":[{"vkey":"c32342dd8db869ee19c54d129ba30e74dbff3d188abe8745c0726ffe8a77aadd"},{"vkey":"3d88c19d13cc737ae102fd6ac9c78749eebad58d962304e8be73327265bbafd0"},{"vkey":"fda3ed5ae318c92b5a29768d6a9bcb3d97c987f74ee426bd2cd1cd0136778fe2"}]},"chainState":{"spendableUTxO":[],"recordedAt":{"slot":1,"hash":"0000000000000000000000000000000000000000000000000000000000000000"}},"headId":"1111111111111111111111111111111111111111111111111111111111111111","headSeed":"2222222222222222222222222222222222222222222222222222222222222222","parties":[{"vkey":"c32342dd8db869ee19c54d129ba30e74dbff3d188abe8745c0726ffe8a77aadd"},{"vkey":"3d88c19d13cc737ae102fd6ac9c78749eebad58d962304e8be73327265bbafd0"},{"vkey":"fda3ed5ae318c92b5a29768d6a9bcb3d97c987f74ee426bd2cd1cd0136778fe2"}]}],"effects":[]},{"outcome":"Continue","stateChanges":[],"effects":[{"kind":"NetworkEffect","message":{"tag":"ReqTx","transaction":{"cborHex":"84a30080018182581d60333333333333333333333333333333333333333333333333333333331a000aae600200a0f5f6"}}}]},{"outcome":"Continue","stateChanges":[{"tag":"TransactionReceived","tx":{"cborHex":"84a30080018182581d60333333333333333333333333333333333333333333333333333333331a000aae600200a0f5f6"}},{"tag":"TransactionAppliedToLocalUTxO","headId":"1111111111111111111111111111111111111111111111111111111111111111","tx":{"cborHex":"84a30080018182581d60333333333333333333333333333333333333333333333333333333331a000aae600200a0f5f6"}},{"tag":"SnapshotRequestDecided","snapshotNumber":1}],"effects":[{"kind":"NetworkEffect","message":{"tag":"ReqSn","snapshotVersion":"0","snapshotNumber":"1","transactionIds":["450974f94a3b497f5e7309b5a5328bc657dd59137901d7d61851054c58f70d68"],"decommitTx":null,"depositTxId":null}}]},{"outcome":"Continue","stateChanges":[{"tag":"SnapshotRequested","requestedSnapshot":{"headId":"1111111111111111111111111111111111111111111111111111111111111111","version":0,"number":1,"confirmed":[{"cborHex":"84a30080018182581d60333333333333333333333333333333333333333333333333333333331a000aae600200a0f5f6"}],"utxo":[{"refCbor":"825820450974f94a3b497f5e7309b5a5328bc657dd59137901d7d61851054c58f70d6800","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a000aae60"}],"utxoToCommit":null,"depositTxId":null,"utxoToDecommit":null},"newLocalTxs":[],"newCurrentDepositTxId":null}],"effects":[{"kind":"NetworkEffect","message":{"tag":"AckSn","signed":"577ee2f50e1d531941404b6d14ece2e0de488f3b920186ec823bb3b47eefbed3f5281d77e039c5d704817fec9af9f6ce390edbae08f4a45e36a9b4afb024f501","snapshotNumber":"1"}}]},{"outcome":"Continue","stateChanges":[{"tag":"PartySignedSnapshot","snapshotNumber":1,"party":{"vkey":"3d88c19d13cc737ae102fd6ac9c78749eebad58d962304e8be73327265bbafd0"},"signature":"a0cabe98c1206720f68e2cb3bee02cee5869d56b4497c4d1039afcc4c9dbe66eabf1bd16585ee66c08dc1cefa4c2ef5db04fbd87df4c9cab64fa84225df37d0e"}],"effects":[]},{"outcome":"Continue","stateChanges":[{"tag":"PartySignedSnapshot","snapshotNumber":1,"party":{"vkey":"fda3ed5ae318c92b5a29768d6a9bcb3d97c987f74ee426bd2cd1cd0136778fe2"},"signature":"a785be146f7a5718cac25cfb2a3bc485a510fe2ff73d24da8d1359c9f4752debc5b1d7e0528745614752304765ce199f43a6995083185c3e66e1fa5ec88b5800"}],"effects":[]},{"outcome":"Continue","stateChanges":[{"tag":"PartySignedSnapshot","snapshotNumber":1,"party":{"vkey":"c32342dd8db869ee19c54d129ba30e74dbff3d188abe8745c0726ffe8a77aadd"},"signature":"577ee2f50e1d531941404b6d14ece2e0de488f3b920186ec823bb3b47eefbed3f5281d77e039c5d704817fec9af9f6ce390edbae08f4a45e36a9b4afb024f501"},{"tag":"SnapshotConfirmed","headId":"1111111111111111111111111111111111111111111111111111111111111111","snapshot":null,"signatures":{"multiSignature":["577ee2f50e1d531941404b6d14ece2e0de488f3b920186ec823bb3b47eefbed3f5281d77e039c5d704817fec9af9f6ce390edbae08f4a45e36a9b4afb024f501","a0cabe98c1206720f68e2cb3bee02cee5869d56b4497c4d1039afcc4c9dbe66eabf1bd16585ee66c08dc1cefa4c2ef5db04fbd87df4c9cab64fa84225df37d0e","a785be146f7a5718cac25cfb2a3bc485a510fe2ff73d24da8d1359c9f4752debc5b1d7e0528745614752304765ce199f43a6995083185c3e66e1fa5ec88b5800"]}}],"effects":[]}],"stateEvents":[{"eventId":0,"stateChanged":{"tag":"TickObserved","chainPoint":{"slot":0,"hash":"0000000000000000000000000000000000000000000000000000000000000000"},"chainTime":"1970-01-01T00:00:00Z"},"time":"1970-01-01T00:00:00Z"},{"eventId":1,"stateChanged":{"tag":"NodeSynced","chainSlot":0,"chainTime":"1970-01-01T00:00:00Z","drift":0},"time":"1970-01-01T00:00:00Z"},{"eventId":2,"stateChanged":{"tag":"HeadOpened","parameters":{"contestationPeriod":100,"depositPeriod":"3600000000000000","parties":[{"vkey":"c32342dd8db869ee19c54d129ba30e74dbff3d188abe8745c0726ffe8a77aadd"},{"vkey":"3d88c19d13cc737ae102fd6ac9c78749eebad58d962304e8be73327265bbafd0"},{"vkey":"fda3ed5ae318c92b5a29768d6a9bcb3d97c987f74ee426bd2cd1cd0136778fe2"}]},"chainState":{"spendableUTxO":[],"recordedAt":{"slot":1,"hash":"0000000000000000000000000000000000000000000000000000000000000000"}},"headId":"1111111111111111111111111111111111111111111111111111111111111111","headSeed":"2222222222222222222222222222222222222222222222222222222222222222","parties":[{"vkey":"c32342dd8db869ee19c54d129ba30e74dbff3d188abe8745c0726ffe8a77aadd"},{"vkey":"3d88c19d13cc737ae102fd6ac9c78749eebad58d962304e8be73327265bbafd0"},{"vkey":"fda3ed5ae318c92b5a29768d6a9bcb3d97c987f74ee426bd2cd1cd0136778fe2"}]},"time":"1970-01-01T00:00:00Z"},{"eventId":3,"stateChanged":{"tag":"TransactionReceived","tx":{"cborHex":"84a30080018182581d60333333333333333333333333333333333333333333333333333333331a000aae600200a0f5f6"}},"time":"1970-01-01T00:00:00Z"},{"eventId":4,"stateChanged":{"tag":"TransactionAppliedToLocalUTxO","headId":"1111111111111111111111111111111111111111111111111111111111111111","tx":{"cborHex":"84a30080018182581d60333333333333333333333333333333333333333333333333333333331a000aae600200a0f5f6"}},"time":"1970-01-01T00:00:00Z"},{"eventId":5,"stateChanged":{"tag":"SnapshotRequestDecided","snapshotNumber":1},"time":"1970-01-01T00:00:00Z"},{"eventId":6,"stateChanged":{"tag":"SnapshotRequested","requestedSnapshot":{"headId":"1111111111111111111111111111111111111111111111111111111111111111","version":0,"number":1,"confirmed":[{"cborHex":"84a30080018182581d60333333333333333333333333333333333333333333333333333333331a000aae600200a0f5f6"}],"utxo":[{"refCbor":"825820450974f94a3b497f5e7309b5a5328bc657dd59137901d7d61851054c58f70d6800","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a000aae60"}],"utxoToCommit":null,"depositTxId":null,"utxoToDecommit":null},"newLocalTxs":[],"newCurrentDepositTxId":null},"time":"1970-01-01T00:00:00Z"},{"eventId":7,"stateChanged":{"tag":"PartySignedSnapshot","snapshotNumber":1,"party":{"vkey":"3d88c19d13cc737ae102fd6ac9c78749eebad58d962304e8be73327265bbafd0"},"signature":"a0cabe98c1206720f68e2cb3bee02cee5869d56b4497c4d1039afcc4c9dbe66eabf1bd16585ee66c08dc1cefa4c2ef5db04fbd87df4c9cab64fa84225df37d0e"},"time":"1970-01-01T00:00:00Z"},{"eventId":8,"stateChanged":{"tag":"PartySignedSnapshot","snapshotNumber":1,"party":{"vkey":"fda3ed5ae318c92b5a29768d6a9bcb3d97c987f74ee426bd2cd1cd0136778fe2"},"signature":"a785be146f7a5718cac25cfb2a3bc485a510fe2ff73d24da8d1359c9f4752debc5b1d7e0528745614752304765ce199f43a6995083185c3e66e1fa5ec88b5800"},"time":"1970-01-01T00:00:00Z"},{"eventId":9,"stateChanged":{"tag":"PartySignedSnapshot","snapshotNumber":1,"party":{"vkey":"c32342dd8db869ee19c54d129ba30e74dbff3d188abe8745c0726ffe8a77aadd"},"signature":"577ee2f50e1d531941404b6d14ece2e0de488f3b920186ec823bb3b47eefbed3f5281d77e039c5d704817fec9af9f6ce390edbae08f4a45e36a9b4afb024f501"},"time":"1970-01-01T00:00:00Z"},{"eventId":10,"stateChanged":{"tag":"SnapshotConfirmed","headId":"1111111111111111111111111111111111111111111111111111111111111111","snapshot":null,"signatures":{"multiSignature":["577ee2f50e1d531941404b6d14ece2e0de488f3b920186ec823bb3b47eefbed3f5281d77e039c5d704817fec9af9f6ce390edbae08f4a45e36a9b4afb024f501","a0cabe98c1206720f68e2cb3bee02cee5869d56b4497c4d1039afcc4c9dbe66eabf1bd16585ee66c08dc1cefa4c2ef5db04fbd87df4c9cab64fa84225df37d0e","a785be146f7a5718cac25cfb2a3bc485a510fe2ff73d24da8d1359c9f4752debc5b1d7e0528745614752304765ce199f43a6995083185c3e66e1fa5ec88b5800"]}},"time":"1970-01-01T00:00:00Z"}]}`,
  close_rollback_fanout: String.raw`{"outcomes":[{"outcome":"Continue","stateChanges":[{"tag":"HeadClosed","headId":"1111111111111111111111111111111111111111111111111111111111111111","snapshotNumber":0,"chainState":{"spendableUTxO":[],"recordedAt":{"slot":5,"hash":"0000000000000000000000000000000000000000000000000000000000000000"}},"contestationDeadline":"1970-01-01T03:03:20Z"}],"effects":[]},{"outcome":"Continue","stateChanges":[{"tag":"TickObserved","chainPoint":{"slot":6,"hash":"0606060606060606060606060606060606060606060606060606060606060606"},"chainTime":"1970-01-01T03:03:21Z"},{"tag":"HeadIsReadyToFanout","headId":"1111111111111111111111111111111111111111111111111111111111111111"}],"effects":[]},{"outcome":"Continue","stateChanges":[{"tag":"ChainRolledBack","chainState":{"spendableUTxO":[],"recordedAt":{"slot":4,"hash":"0000000000000000000000000000000000000000000000000000000000000000"}}}],"effects":[]},{"outcome":"Continue","stateChanges":[{"tag":"HeadFanoutInitiated","headId":"1111111111111111111111111111111111111111111111111111111111111111","remainingOutputs":[{"refCbor":"825820010101010101010101010101010101010101010101010101010101010101010100","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a0010c8e0"}]}],"effects":[{"kind":"OnChainEffect","postChainTx":{"tag":"FanoutTx","utxo":[{"refCbor":"825820010101010101010101010101010101010101010101010101010101010101010100","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a0010c8e0"}],"utxoToCommit":null,"utxoToDecommit":null}}]},{"outcome":"Continue","stateChanges":[{"tag":"HeadFannedOut","headId":"1111111111111111111111111111111111111111111111111111111111111111","finalizedOutputs":[{"refCbor":"825820010101010101010101010101010101010101010101010101010101010101010100","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a0010c8e0"}],"chainState":{"spendableUTxO":[],"recordedAt":{"slot":7,"hash":"0000000000000000000000000000000000000000000000000000000000000000"}}}],"effects":[]},{"outcome":"Continue","stateChanges":[],"effects":[{"kind":"OnChainEffect","postChainTx":{"tag":"InitTx","participants":["a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0","b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"],"headParameters":{"contestationPeriod":100,"depositPeriod":"3600000000000000","parties":[{"vkey":"c32342dd8db869ee19c54d129ba30e74dbff3d188abe8745c0726ffe8a77aadd"},{"vkey":"3d88c19d13cc737ae102fd6ac9c78749eebad58d962304e8be73327265bbafd0"},{"vkey":"fda3ed5ae318c92b5a29768d6a9bcb3d97c987f74ee426bd2cd1cd0136778fe2"}]}}}]}],"stateEvents":[{"eventId":0,"stateChanged":{"tag":"HeadClosed","headId":"1111111111111111111111111111111111111111111111111111111111111111","snapshotNumber":0,"chainState":{"spendableUTxO":[],"recordedAt":{"slot":5,"hash":"0000000000000000000000000000000000000000000000000000000000000000"}},"contestationDeadline":"1970-01-01T03:03:20Z"},"time":"1970-01-01T02:46:50Z"},{"eventId":1,"stateChanged":{"tag":"TickObserved","chainPoint":{"slot":6,"hash":"0606060606060606060606060606060606060606060606060606060606060606"},"chainTime":"1970-01-01T03:03:21Z"},"time":"1970-01-01T03:03:21Z"},{"eventId":2,"stateChanged":{"tag":"HeadIsReadyToFanout","headId":"1111111111111111111111111111111111111111111111111111111111111111"},"time":"1970-01-01T03:03:21Z"},{"eventId":3,"stateChanged":{"tag":"ChainRolledBack","chainState":{"spendableUTxO":[],"recordedAt":{"slot":4,"hash":"0000000000000000000000000000000000000000000000000000000000000000"}}},"time":"1970-01-01T02:47:00Z"},{"eventId":4,"stateChanged":{"tag":"HeadFanoutInitiated","headId":"1111111111111111111111111111111111111111111111111111111111111111","remainingOutputs":[{"refCbor":"825820010101010101010101010101010101010101010101010101010101010101010100","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a0010c8e0"}]},"time":"1970-01-01T02:47:01Z"},{"eventId":5,"stateChanged":{"tag":"HeadFannedOut","headId":"1111111111111111111111111111111111111111111111111111111111111111","finalizedOutputs":[{"refCbor":"825820010101010101010101010101010101010101010101010101010101010101010100","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a0010c8e0"}],"chainState":{"spendableUTxO":[],"recordedAt":{"slot":7,"hash":"0000000000000000000000000000000000000000000000000000000000000000"}}},"time":"1970-01-01T02:47:02Z"}]}`,
  deposit_recovery: String.raw`{"outcomes":[{"outcome":"Continue","stateChanges":[{"tag":"DepositRecorded","chainState":{"spendableUTxO":[],"recordedAt":{"slot":10,"hash":"0000000000000000000000000000000000000000000000000000000000000000"}},"headId":"1111111111111111111111111111111111111111111111111111111111111111","depositTxId":"2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a","deposited":[{"refCbor":"825820777777777777777777777777777777777777777777777777777777777777777700","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a000927c0"}],"created":"1970-01-01T02:46:50Z","deadline":"1970-01-01T05:46:50Z"}],"effects":[]},{"outcome":"Continue","stateChanges":[{"tag":"TickObserved","chainPoint":{"slot":11,"hash":"0101010101010101010101010101010101010101010101010101010101010101"},"chainTime":"1970-01-01T04:16:50Z"},{"tag":"DepositActivated","depositTxId":"2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a","chainTime":"1970-01-01T04:16:50Z","deposit":{"headId":"1111111111111111111111111111111111111111111111111111111111111111","deposited":[{"refCbor":"825820777777777777777777777777777777777777777777777777777777777777777700","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a000927c0"}],"created":"1970-01-01T02:46:50Z","deadline":"1970-01-01T05:46:50Z","status":"Active"}},{"tag":"SnapshotRequestDecided","snapshotNumber":1}],"effects":[{"kind":"NetworkEffect","message":{"tag":"ReqSn","snapshotVersion":"0","snapshotNumber":"1","transactionIds":[],"decommitTx":null,"depositTxId":"2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a"}}]},{"outcome":"Continue","stateChanges":[],"effects":[{"kind":"OnChainEffect","postChainTx":{"tag":"RecoverTx","headId":"1111111111111111111111111111111111111111111111111111111111111111","recoverTxId":"2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a","deadline":"11"}}]},{"outcome":"Continue","stateChanges":[{"tag":"DepositRecovered","chainState":{"spendableUTxO":[],"recordedAt":{"slot":12,"hash":"0000000000000000000000000000000000000000000000000000000000000000"}},"headId":"1111111111111111111111111111111111111111111111111111111111111111","depositTxId":"2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a","recovered":[{"refCbor":"825820777777777777777777777777777777777777777777777777777777777777777700","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a000927c0"}]}],"effects":[]}],"stateEvents":[{"eventId":0,"stateChanged":{"tag":"DepositRecorded","chainState":{"spendableUTxO":[],"recordedAt":{"slot":10,"hash":"0000000000000000000000000000000000000000000000000000000000000000"}},"headId":"1111111111111111111111111111111111111111111111111111111111111111","depositTxId":"2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a","deposited":[{"refCbor":"825820777777777777777777777777777777777777777777777777777777777777777700","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a000927c0"}],"created":"1970-01-01T02:46:50Z","deadline":"1970-01-01T05:46:50Z"},"time":"1970-01-01T02:46:50Z"},{"eventId":1,"stateChanged":{"tag":"TickObserved","chainPoint":{"slot":11,"hash":"0101010101010101010101010101010101010101010101010101010101010101"},"chainTime":"1970-01-01T04:16:50Z"},"time":"1970-01-01T04:16:50Z"},{"eventId":2,"stateChanged":{"tag":"DepositActivated","depositTxId":"2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a","chainTime":"1970-01-01T04:16:50Z","deposit":{"headId":"1111111111111111111111111111111111111111111111111111111111111111","deposited":[{"refCbor":"825820777777777777777777777777777777777777777777777777777777777777777700","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a000927c0"}],"created":"1970-01-01T02:46:50Z","deadline":"1970-01-01T05:46:50Z","status":"Active"}},"time":"1970-01-01T04:16:50Z"},{"eventId":3,"stateChanged":{"tag":"SnapshotRequestDecided","snapshotNumber":1},"time":"1970-01-01T04:16:50Z"},{"eventId":4,"stateChanged":{"tag":"DepositRecovered","chainState":{"spendableUTxO":[],"recordedAt":{"slot":12,"hash":"0000000000000000000000000000000000000000000000000000000000000000"}},"headId":"1111111111111111111111111111111111111111111111111111111111111111","depositTxId":"2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a","recovered":[{"refCbor":"825820777777777777777777777777777777777777777777777777777777777777777700","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a000927c0"}]},"time":"1970-01-01T04:16:52Z"}]}`,
  catching_up_sync: String.raw`{"outcomes":[{"outcome":"Continue","stateChanges":[],"effects":[{"kind":"ClientEffect","clientMessage":{"tag":"RejectedInputBecauseUnsynced","clientInput":{"tag":"Init"},"drift":"0"}}]},{"outcome":"Wait","reason":{"tag":"WaitOnNodeInSync","currentSlot":"0"},"stateChanges":[]},{"outcome":"Continue","stateChanges":[{"tag":"TickObserved","chainPoint":{"slot":0,"hash":"0000000000000000000000000000000000000000000000000000000000000000"},"chainTime":"1970-01-01T00:00:00Z"},{"tag":"NodeSynced","chainSlot":0,"chainTime":"1970-01-01T00:00:00Z","drift":0}],"effects":[]},{"outcome":"Continue","stateChanges":[],"effects":[{"kind":"OnChainEffect","postChainTx":{"tag":"InitTx","participants":["a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0","b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"],"headParameters":{"contestationPeriod":100,"depositPeriod":"3600000000000000","parties":[{"vkey":"c32342dd8db869ee19c54d129ba30e74dbff3d188abe8745c0726ffe8a77aadd"},{"vkey":"3d88c19d13cc737ae102fd6ac9c78749eebad58d962304e8be73327265bbafd0"},{"vkey":"fda3ed5ae318c92b5a29768d6a9bcb3d97c987f74ee426bd2cd1cd0136778fe2"}]}}}]}],"stateEvents":[{"eventId":0,"stateChanged":{"tag":"TickObserved","chainPoint":{"slot":0,"hash":"0000000000000000000000000000000000000000000000000000000000000000"},"chainTime":"1970-01-01T00:00:00Z"},"time":"1970-01-01T00:00:00Z"},{"eventId":1,"stateChanged":{"tag":"NodeSynced","chainSlot":0,"chainTime":"1970-01-01T00:00:00Z","drift":0},"time":"1970-01-01T00:00:00Z"}]}`,
};

const CAPTURE = process.env.HEADLOGIC_TRACE_CAPTURE === "1";
const captured: Record<string, string> = {};

function checkTraceGolden(name: string, result: HeadLogicTraceResult): string {
  const json = headLogicTraceResultJson(result);
  // Every persisted StateEvent must round-trip its frozen CBOR codec.
  for (const ev of result.stateEvents) {
    const bytes = encodeStateEvent(ev);
    const decoded = decodeStateEventBytes(bytes);
    expect(stateEventToJson(decoded)).toEqual(stateEventToJson(ev));
  }
  expect(result.stateEvents.every((ev, i) => ev.eventId === BigInt(i))).toBe(true);
  // EventIds are strictly sequential and only Continue/Wait outcomes persist.
  let nextId = 0n;
  for (const step of result.steps) {
    for (const ev of step.stateEvents) {
      expect(ev.eventId).toBe(nextId);
      nextId += 1n;
    }
    expect(step.stateEvents.length).toBe(step.outcome.kind === "Error" ? 0 : step.outcome.stateChanges.length);
  }
  expect(nextId).toBe(result.nextEventId);
  if (TRACE_GOLDENS[name] === undefined) {
    if (CAPTURE) {
      captured[name] = json;
      return json;
    }
    throw new Error(`missing frozen trace golden for ${name}`);
  }
  expect(json).toBe(TRACE_GOLDENS[name]!);
  return json;
}

describe("golden input traces (hydra-ts/headlogic-trace/1)", () => {
  test("trace schema is declared for vector consumers", () => {
    expect(HEAD_LOGIC_TRACE_SCHEMA).toBe("hydra-ts/headlogic-trace/1");
  });

  test("golden trace: init -> open -> coordinated snapshot confirmation", () => {
    const env = makeEnv(0);
    const cfg = configFor(aliceSk);
    const snap1 = snapFixture(1n, 0n, [tx0], [OUT0_ENTRY]);
    const steps: HeadLogicTraceStep[] = [
      {
        label: "tick-catches-up",
        now: initialChainTime,
        input: tick(initialChainTime, 0n),
      },
      {
        label: "client-init",
        now: initialChainTime,
        input: client({ kind: "Init" }),
      },
      {
        label: "observe-init",
        now: initialChainTime,
        input: observe(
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
        input: client({ kind: "NewTx", transaction: tx0 }),
      },
      {
        label: "reqtx-from-bob",
        now: initialChainTime,
        input: netReqTx(1n, bob, tx0),
      },
      {
        label: "reqsn-from-alice",
        now: initialChainTime,
        input: {
          kind: "NetworkInput",
          ttl: 1n,
          networkEvent: {
            kind: "ReceivedMessage",
            sender: alice,
            msg: reqSnMsg(1n, [tx0Id]),
          },
        },
      },
      {
        label: "acksn-from-bob",
        now: initialChainTime,
        input: {
          kind: "NetworkInput",
          ttl: 1n,
          networkEvent: {
            kind: "ReceivedMessage",
            sender: bob,
            msg: ackSnMsg(sig(bobSk, snap1), 1n),
          },
        },
      },
      {
        label: "acksn-from-carol",
        now: initialChainTime,
        input: {
          kind: "NetworkInput",
          ttl: 1n,
          networkEvent: {
            kind: "ReceivedMessage",
            sender: carol,
            msg: ackSnMsg(sig(carolSk, snap1), 1n),
          },
        },
      },
      {
        label: "acksn-from-alice",
        now: initialChainTime,
        input: {
          kind: "NetworkInput",
          ttl: 1n,
          networkEvent: {
            kind: "ReceivedMessage",
            sender: alice,
            msg: ackSnMsg(sig(aliceSk, snap1), 1n),
          },
        },
      },
    ];
    const result = runHeadLogicTrace({
      env,
      config: cfg,
      initialState: initNodeState(CHAIN_STATE),
      steps,
    });
    expect(result.outcomes[0]!.kind).toBe("Continue");
    expect(hasStateChanged(result.outcomes[0]!, "NodeSynced")).toBe(true);
    expect(result.outcomes[3]!.kind).toBe("Continue");
    expect(result.outcomes[4]!.kind).toBe("Continue");
    expect(result.outcomes[5]!.kind).toBe("Continue");
    expect(stateChangesOf(result.outcomes[8]!).some((e) => e.kind === "SnapshotConfirmed")).toBe(true);
    checkTraceGolden("init_open_snapshot", result);
  });

  test("golden trace: close -> ready-to-fanout tick -> rollback -> fanout -> finalized", () => {
    const env = makeEnv(0);
    const cfg = configFor(aliceSk);
    const deadline = utcMs(T0_MS + 1000n * SEC);
    const steps: HeadLogicTraceStep[] = [
      {
        label: "observe-close",
        now: utcMs(T0_MS + 10n * SEC),
        input: observe(
          {
            kind: "OnCloseTx",
            headId: HEAD_ID,
            snapshotNumber: 0n,
            contestationDeadline: deadline,
            signatures: noSig(),
          },
          chainState(5),
        ),
      },
      {
        label: "tick-past-deadline",
        now: utcMs(T0_MS + 1001n * SEC),
        input: tick(utcMs(T0_MS + 1001n * SEC), 6n, 6),
      },
      {
        label: "rollback-to-slot4",
        now: utcMs(T0_MS + 20n * SEC),
        input: rollback(utcMs(T0_MS + 20n * SEC), chainState(4)),
      },
      {
        label: "client-fanout",
        now: utcMs(T0_MS + 21n * SEC),
        input: client({ kind: "Fanout" }),
      },
      {
        label: "observe-fanout",
        now: utcMs(T0_MS + 22n * SEC),
        input: observe(
          { kind: "OnFanoutTx", headId: HEAD_ID, fanoutUTxO: [INIT_ENTRY] },
          chainState(7),
        ),
      },
      {
        label: "client-init-after-finalized",
        now: utcMs(T0_MS + 23n * SEC),
        input: client({ kind: "Init" }),
      },
    ];
    const result = runHeadLogicTrace({
      env,
      config: cfg,
      initialState: nodeWith(openHeadWith(baseChs()), new Map(), "InSync", {
        currentSlot: 4n,
        currentChainTime: utcMs(T0_MS + 4n * SEC),
        drift: 0n,
      }),
      steps,
    });
    expect(stateChangesOf(result.outcomes[0]!).some((e) => e.kind === "HeadClosed")).toBe(true);
    expect(result.nodeState.headState.kind).toBe("Finalized");
    expect(stateChangesOf(result.outcomes[5]!).some((e) => e.kind === "NetworkConnected")).toBe(false);
    checkTraceGolden("close_rollback_fanout", result);
  });

  test("golden trace: deposit activation -> recovery removal", () => {
    const env = makeEnv(0);
    const cfg = configFor(aliceSk);
    const created = utcMs(T0_MS + 10n * SEC);
    const deadline = utcMs(T0_MS + 10n * SEC + 3n * 3600n * SEC);
    const steps: HeadLogicTraceStep[] = [
      {
        label: "observe-deposit",
        now: created,
        input: observe(
          {
            kind: "OnDepositTx",
            headId: HEAD_ID,
            depositTxId: DEPOSIT_TXID,
            deposited: [DEPOSIT_ENTRY],
            created,
            deadline,
          },
          chainState(10),
        ),
      },
      {
        label: "tick-activates-deposit",
        now: utcMs(T0_MS + 10n * SEC + 5400n * SEC),
        input: tick(utcMs(T0_MS + 10n * SEC + 5400n * SEC), 11n, 1),
      },
      {
        label: "client-recover",
        now: utcMs(T0_MS + 10n * SEC + 5401n * SEC),
        input: client({ kind: "Recover", recoverTxId: DEPOSIT_TXID }),
      },
      {
        label: "observe-recover",
        now: utcMs(T0_MS + 10n * SEC + 5402n * SEC),
        input: observe(
          {
            kind: "OnRecoverTx",
            headId: HEAD_ID,
            recoveredTxId: DEPOSIT_TXID,
            recoveredUTxO: [DEPOSIT_ENTRY],
          },
          chainState(12),
        ),
      },
    ];
    const result = runHeadLogicTrace({
      env,
      config: cfg,
      initialState: nodeWith(openHeadWith(emptyChs()), new Map(), "InSync", {
        currentSlot: 9n,
        currentChainTime: created,
        drift: 0n,
      }),
      steps,
    });
    expect(result.stateEvents.some((e) => e.stateChanged.kind === "DepositRecorded")).toBe(true);
    expect(result.stateEvents.some((e) => e.stateChanged.kind === "DepositActivated")).toBe(true);
    expect(result.stateEvents.some((e) => e.stateChanged.kind === "DepositRecovered")).toBe(true);
    expect(pendingDeposits(result.nodeState).size).toBe(0);
    checkTraceGolden("deposit_recovery", result);
  });

  test("golden trace: catching-up checks -> sync -> init", () => {
    const env = makeEnv(0);
    const cfg = configFor(aliceSk);
    const steps: HeadLogicTraceStep[] = [
      {
        label: "client-init-catchup",
        now: initialChainTime,
        input: client({ kind: "Init" }),
      },
      {
        label: "network-reqtx-catchup",
        now: initialChainTime,
        input: netReqTx(1n, bob, tx1),
      },
      {
        label: "tick-sync",
        now: initialChainTime,
        input: tick(initialChainTime, 0n),
      },
      {
        label: "client-init-synced",
        now: initialChainTime,
        input: client({ kind: "Init" }),
      },
    ];
    const result = runHeadLogicTrace({
      env,
      config: cfg,
      initialState: initNodeState(CHAIN_STATE),
      steps,
    });
    expect(result.outcomes[0]!.kind).toBe("Continue");
    expect(
      effectsOf(result.outcomes[0]!).some(
        (e) => e.kind === "ClientEffect" && e.clientMessage.kind === "RejectedInputBecauseUnsynced",
      ),
    ).toBe(true);
    expect(result.outcomes[1]!.kind).toBe("Wait");
    if (result.outcomes[1]!.kind === "Wait") {
      expect(result.outcomes[1]!.reason.kind).toBe("WaitOnNodeInSync");
    }
    expect(result.steps[0]!.trace[0]).toEqual({
      kind: "BooleanTraced",
      label: "client input fits the accumulator",
      answer: true,
    });
    expect(result.steps[0]!.trace).toContainEqual({
      kind: "BooleanTraced",
      label: "node is in sync",
      answer: false,
    });
    expect(syncedStatus(result.nodeState)).toBe("InSync");
    expect(result.outcomes[3]!.kind).toBe("Continue");
    expect(effectsOf(result.outcomes[3]!).some((e) => e.kind === "OnChainEffect" && e.postChainTx.kind === "InitTx")).toBe(true);
    checkTraceGolden("catching_up_sync", result);
  });
});

// ---------------------------------------------------------------------------
// Acceptance assertion: ported Haskell case count
// ---------------------------------------------------------------------------

describe("ported Haskell case count", () => {
  test("at least 15 ported Haskell HeadLogic cases are registered and unique", () => {
    expect(PORTED_CASES.length).toBeGreaterThanOrEqual(15);
    expect(new Set(PORTED_CASES).size).toBe(PORTED_CASES.length);
  });

  test("closing: golden trace capture/compare helper output (run with HEADLOGIC_TRACE_CAPTURE=1)", () => {
    if (CAPTURE) {
      for (const [name, json] of Object.entries(captured)) {
        console.log(`@@TRACE_GOLDEN@@${name}@@${json}`);
      }
    }
  });
});
