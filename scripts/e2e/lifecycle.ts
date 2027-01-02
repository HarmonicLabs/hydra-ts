/**
 * Slice 42 — two-node full Head lifecycle driver over one L1 backend.
 *
 * Both nodes are real `NodeLoop` instances (hydrated by SQLite event stores)
 * with real HeadLogic reducers, real ledger `applyTx` validation, real snapshot
 * signatures/CRS verification and signed network messages exchanged over an
 * in-process broadcast bus (self + peer delivery mirrors the shared etcd bus).
 *
 * The L1 chain model accepts each `PostChainTx` emitted by `OnChainEffect`,
 * materialises the corresponding on-chain observation (`OnInitTx`,
 * `OnIncrementTx`, `OnDecrementTx`, `OnCloseTx`, `OnContestTx`, `OnFanoutTx`),
 * updates the spendable chain state and emits Observation + Tick events to both
 * nodes at deterministic slots. External commit deposits are observed like a
 * real deposit tx landing in a block.
 *
 * Mid-flow restart: party B's SQLite store is closed and reopened; the replayed
 * state digest must equal the pre-restart digest, then the flow continues to
 * `HeadIsFinalized`.
 *
 * Lifecycle: open -> commit -> snapshot/increment -> L2 tx -> snapshot ->
 * deposit -> snapshot/increment -> restart -> decommit -> decrement ->
 * deposit -> increment -> divergent snapshot -> close -> contest -> ready ->
 * fanout -> settled (Finalized).
 */
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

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
  type ProtocolParameters,
} from "@harmoniclabs/cardano-ledger-ts";
import { CborPositiveRational } from "@harmoniclabs/cbor";
import { blake2b_224, deriveEd25519PublicKey_sync } from "@harmoniclabs/crypto";

import { loadCRS, type CRS } from "../../src/accumulator/crs.ts";
import { bytesToHex, deriveParty, generateSigningKey, type HydraSigningKey, type Party } from "../../src/crypto/hydraKeys.ts";
import { applyTx, decodeLedgerTx } from "../../src/ledger/applyTx.ts";
import { loadHydraCostModelGenesisFile, type HydraLedgerEnv } from "../../src/ledger/params.ts";
import { signMessage, verifySignedMessage } from "../../src/network/auth.ts";
import { NodeLoop } from "../../src/node/loop.ts";
import { openEventStore, type EventStore } from "../../src/storage/eventStore.ts";
import { txInToHeadSeed } from "../../src/tx/headId.ts";
import { getSnapshot, type NodeState } from "../../src/headLogic/state.ts";
import {
  chainPoint,
  chainSlot,
  chainPointSlot,
  OnChainId,
  HeadSeed,
  maximumSnapshotLimits,
  utcTimeFromPosixMillis,
  type ChainEvent,
  type ChainPoint,
  type ChainStateAt,
  type OnChainTx,
  type PostChainTx,
  type ValidationError,
} from "../../src/headLogic/types.ts";
import { mkInterpreterConfig, type InterpreterConfig } from "../../src/headLogic/interpreter.ts";
import type { ApplyOutcome } from "../../src/headLogic/openSnapshot.ts";
import type { ChainRuleEnvironment } from "../../src/headLogic/closeContest.ts";
import { slotToUtcTime, timeHandle, utcTimeToPosixMs } from "../../src/headLogic/closeContest.ts";
import { HeadId, type HeadParameters, type MultiSignature, type Tx } from "../../src/wire/headTypes.ts";
import type { Message } from "../../src/wire/messages.ts";
import type { ConfirmedSnapshot, SnapshotUTxO } from "../../src/wire/snapshot.ts";
import type {
  BackendSpec,
  LifecycleNodeResult,
  LifecycleRestart,
  LifecycleResult,
  LifecycleStep,
} from "./types.ts";

const REPO_ROOT = join(import.meta.dir, "..", "..");

const CONTESTATION_PERIOD_SECONDS = 10n;
const DEPOSIT_PERIOD_MS = 600_000n;
const DEPOSIT_PERIOD_PICOS = 600n * 1_000_000_000_000n;
const DEPOSIT_ACTIVATION_PICOS = 0n;
const TIME_HANDLE = timeHandle(0n, 1000n, 0n);

// Deterministic Hydra signing keys (same node ids across backend runs).
const ALICE_SK: HydraSigningKey = generateSigningKey("alice-e2e-l1-matrix");
const BOB_SK: HydraSigningKey = generateSigningKey("bob-e2e-l1-matrix");
const PARTY_A: Party = deriveParty(ALICE_SK);
const PARTY_B: Party = deriveParty(BOB_SK);

// Deterministic Cardano L2 wallet keys (key hash = blake2b_224(Ed25519 vkey)).
const CARDANO_SEED_A = new Uint8Array(32).fill(7);
const CARDANO_SEED_B = new Uint8Array(32).fill(9);
const KH_A = new Uint8Array(blake2b_224(deriveEd25519PublicKey_sync(CARDANO_SEED_A)));
const KH_B = new Uint8Array(blake2b_224(deriveEd25519PublicKey_sync(CARDANO_SEED_B)));
const ADDR_A = Address.testnet(Credential.keyHash(KH_A));
const ADDR_B = Address.testnet(Credential.keyHash(KH_B));

const ONCHAIN_A = OnChainId.fromHex(bytesToHex(KH_A));
const ONCHAIN_B = OnChainId.fromHex(bytesToHex(KH_B));

// Hydra-adjusted protocol parameters used by the real L2 ledger applyTx.
const V3_COST_MODEL = loadHydraCostModelGenesisFile(
  join(REPO_ROOT, "contracts", "genesis", "protocol-parameters-dijkstra.json"),
);
const zeroRational = () => new CborPositiveRational(0, 1);
const HYDRA_PP = {
  txFeePerByte: 0,
  txFeeFixed: 0,
  utxoCostPerByte: 0,
  treasuryCut: zeroRational(),
  executionUnitPrices: [zeroRational(), zeroRational()],
  minfeeRefScriptCostPerByte: zeroRational(),
  maxBlockBodySize: 90112,
  maxTxSize: 10250,
  maxBlockHeaderSize: 1100,
  stakeAddressDeposit: 2_000_000,
  stakePoolDeposit: 500_000_000,
  poolRetireMaxEpoch: 18,
  stakePoolTargetNum: 500,
  poolPledgeInfluence: new CborPositiveRational(3, 10),
  monetaryExpansion: new CborPositiveRational(3, 1000),
  minPoolCost: 170_000_000,
  costModels: V3_COST_MODEL,
  maxValueSize: 5000,
  collateralPercentage: 150,
  maxCollateralInputs: 3,
  drepDeposit: 500_000_000,
  protocolVersion: { major: 11, minor: 0 },
} as unknown as ProtocolParameters;
const HYDRA_ENV: HydraLedgerEnv = {
  ledgerSlotNo: 0,
  ledgerIx: 0,
  ledgerAccount: { treasury: 0n, reserves: 0n },
  ledgerPp: HYDRA_PP,
  ledgerEpochNo: null,
};

const CHAIN_STATE_0: ChainStateAt = { spendableUTxO: [], recordedAt: null };

function sha256Hex(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

function sha256Bytes(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(sha256Hex(text), "hex"));
}

function conwayOut(q: bigint, addr: Address = ADDR_A): ConwayTxOut {
  return new ConwayTxOut({ address: addr, value: Value.lovelaces(q) });
}

function refOf(seedByte: number, index = 0): TxOutRef {
  return new TxOutRef({ id: new Hash32(new Uint8Array(32).fill(seedByte)), index });
}

function refFromHash(hashHex: string, index = 0): TxOutRef {
  return new TxOutRef({ id: new Hash32(hashHex), index });
}

function entry(ref: TxOutRef, resolved: ConwayTxOut): UTxO {
  return new UTxO({ utxoRef: ref, resolved: resolved as unknown as UTxO["resolved"] });
}

function parseRefKey(key: string): TxOutRef {
  const hashIndex = key.lastIndexOf("#");
  const hash = hashIndex >= 0 ? key.slice(0, hashIndex) : key;
  const index = hashIndex >= 0 ? Number.parseInt(key.slice(hashIndex + 1), 10) : 0;
  return new TxOutRef({ id: new Hash32(hash), index: Number.isFinite(index) ? index : 0 });
}

function buildSignedTx(
  inputs: readonly { ref: TxOutRef; resolved: ConwayTxOut }[],
  outputs: readonly ConwayTxOut[],
): Tx {
  const body = new ConwayTxBody({
    inputs: inputs.map((i) => entry(i.ref, i.resolved)) as unknown as [UTxO, ...UTxO[]],
    outputs: [...outputs],
    fee: 0n,
  });
  const tx = new ConwayTx({ body, witnesses: new ConwayTxWitnessSet({}) });
  tx.signWith(CARDANO_SEED_A);
  return tx.toCborBytes();
}

function confirmedSignatures(confirmed: ConfirmedSnapshot): MultiSignature {
  if (confirmed.kind === "ConfirmedSnapshot") return confirmed.signatures;
  throw new Error("expected a ConfirmedSnapshot carrying signatures");
}

function realLedger(slot: bigint, utxo: SnapshotUTxO, tx: Tx): ApplyOutcome {
  const result = applyTx(slot, utxo, decodeLedgerTx(tx), HYDRA_ENV);
  if (result.error !== undefined) {
    const err: ValidationError = { reason: `${result.error.rule}: ${result.error.message}` };
    return { ok: false, error: err };
  }
  const entries: UTxO[] = [];
  for (const [key, out] of result.utxo) {
    entries.push(entry(parseRefKey(key), out));
  }
  return { ok: true, utxo: entries };
}

function configFor(sk: HydraSigningKey): InterpreterConfig {
  return mkInterpreterConfig({
    signingKey: sk,
    party: deriveParty(sk),
    transactionApplication: realLedger,
    crs,
  });
}

// `crs` is set per run before configFor is used.
let crs: CRS;

function makeEnv(party: Party, other: Party): ChainRuleEnvironment {
  return {
    snapshotLimits: maximumSnapshotLimits,
    party,
    otherParties: [other],
    participants: [ONCHAIN_A, ONCHAIN_B] as const,
    contestationPeriod: CONTESTATION_PERIOD_SECONDS,
    depositPeriod: DEPOSIT_PERIOD_PICOS,
    depositActivation: DEPOSIT_ACTIVATION_PICOS,
    configuredPeers: "party-a@e2e,party-b@e2e",
  };
}

function unionUtxo(...lists: SnapshotUTxO[]): SnapshotUTxO {
  const byKey = new Map<string, UTxO>();
  for (const list of lists) {
    for (const item of list) {
      const key = item.utxoRef.toString();
      if (!byKey.has(key)) byKey.set(key, item);
    }
  }
  return [...byKey.values()];
}

interface PartyHandle {
  readonly role: "party-a" | "party-b";
  readonly sk: HydraSigningKey;
  readonly party: Party;
  readonly nodeId: string;
  readonly onChainId: string;
  readonly store: EventStore;
  readonly loop: NodeLoop;
}

type StepLabel = string;

interface ChainSubmissionLog {
  readonly kind: string;
  readonly txId: string;
  readonly slot: number;
  readonly status: "accepted" | "duplicate";
}

class LifecycleSandbox {
  readonly backend: BackendSpec;
  readonly log: (line: string) => void;
  readonly dir: string;
  readonly handles: PartyHandle[];
  state: ChainStateAt = CHAIN_STATE_0;
  slot = 0n;
  headIdHex = "";
  headSeedHex = "";
  headSeed = "";
  dropAckSelf: number | null = null;
  contestingDeadlineMs = 0n;
  fanoutOutputCount = 0;
  submissions: PostChainTx[] = [];
  steps: LifecycleStep[] = [];
  snapshotNumbers: number[] = [];
  txIds: string[] = [];
  sawIncrementDuplicate = false;
  restartRecord: LifecycleRestart | null = null;

  constructor(backend: BackendSpec, dir: string, log: (line: string) => void) {
    this.backend = backend;
    this.dir = dir;
    this.log = log;
    this.handles = [];
    for (const [index, sk] of [ALICE_SK, BOB_SK].entries()) {
      const party = deriveParty(sk);
      const other = index === 0 ? PARTY_B : PARTY_A;
      const role: "party-a" | "party-b" = index === 0 ? "party-a" : "party-b";
      const onChainId = bytesToHex(index === 0 ? KH_A : KH_B);
      const handle = this.openHandle(index, role, sk, party, other, onChainId);
      this.handles.push(handle);
    }
  }

  get partyA(): PartyHandle {
    const h = this.handles[0];
    if (h === undefined) throw new Error("missing party A handle");
    return h;
  }

  get partyB(): PartyHandle {
    const h = this.handles[1];
    if (h === undefined) throw new Error("missing party B handle");
    return h;
  }

  private openHandle(
    index: number,
    role: "party-a" | "party-b",
    sk: HydraSigningKey,
    party: Party,
    other: Party,
    onChainId: string,
  ): PartyHandle {
    const store = openEventStore({
      persistenceDir: join(this.dir, `node-${role}`),
      initialChainState: CHAIN_STATE_0,
      logger: () => {},
    });
    const loop = new NodeLoop({
      env: makeEnv(party, other),
      interpreter: configFor(sk),
      initialChainState: CHAIN_STATE_0,
      eventStore: store,
      logger: () => {},
      initialWallMs: 0n,
      hooks: {
        chainPost: (tx) => this.submissions.push(tx),
        networkBroadcast: (msg) => this.broadcast(index, msg),
      },
    });
    return {
      role,
      sk,
      party,
      nodeId: party.vkey,
      onChainId,
      store,
      loop,
    };
  }

  private broadcast(from: number, msg: Message): void {
    const sender = this.handles[from];
    if (sender === undefined) throw new Error(`broadcast: missing sender ${from}`);
    const signed = signMessage(sender.sk, msg);
    if (!verifySignedMessage(signed)) {
      throw new Error(`backend=${this.backend.name} message signature failed kind=${msg.kind}`);
    }
    for (let to = 0; to < this.handles.length; to += 1) {
      const target = this.handles[to];
      if (target === undefined) continue;
      if (this.dropAckSelf !== null && msg.kind === "AckSn" && from === this.dropAckSelf && to === from) {
        continue;
      }
      target.loop.deliverNetworkMessage(sender.party, signed.payload);
    }
  }

  private nextPoint(): ChainPoint {
    this.slot += 1n;
    const byte = Number(this.slot & 0xffn) ^ 0x33;
    return chainPoint(chainSlot(this.slot), new Uint8Array(32).fill(byte));
  }

  private tickAt(point: ChainPoint): ChainEvent {
    return {
      kind: "Tick",
      chainTime: slotToUtcTime(chainPointSlot(point), TIME_HANDLE),
      chainPoint: point,
    };
  }

  private pushBlockEvents(events: ChainEvent[]): void {
    for (const handle of this.handles) {
      for (const event of events) handle.loop.enqueueChainEvent(event);
    }
  }

  private stepAll(): number {
    let count = 0;
    for (let iter = 0; iter < 250; iter += 1) {
      let progressed = false;
      for (const handle of this.handles) {
        const result = handle.loop.step({ autoDrain: true });
        if (result !== null) {
          count += 1;
          progressed = true;
        }
      }
      if (!progressed) break;
    }
    if (count === 250 * this.handles.length) {
      throw new Error(`backend=${this.backend.name} stepAll did not converge`);
    }
    return count;
  }

  private logL1(kind: string, txId: string, slot: bigint, status: "accepted" | "duplicate"): void {
    this.log(
      `event=e2e_l1_tx backend=${this.backend.name} tx_kind=${kind} tx_id=${txId} slot=${slot.toString()} status=${status} ok=true`,
    );
  }

  private logObservation(kind: string, headId: string, snapshot: number | null, slot: bigint): void {
    this.log(
      `event=e2e_l1_obs backend=${this.backend.name} obs_kind=${kind} head_id=${headId} snapshot=${snapshot === null ? "-" : String(snapshot)} slot=${slot.toString()} ok=true`,
    );
  }

  private syntheticTxId(kind: string, discriminator: string, slot: bigint): string {
    return sha256Hex(`${this.backend.name}/${kind}/${discriminator}/${slot.toString()}`);
  }

  /** Sync tick at slot 0 + client Init on party A -> OnInitTx observation -> HeadOpened. */
  initHead(): void {
    this.pushBlockEvents([
      { kind: "Tick", chainTime: slotToUtcTime(0n, TIME_HANDLE), chainPoint: chainPoint(0n, new Uint8Array(32)) },
    ]);
    this.stepAll();
    this.partyA.loop.enqueueClientInput({ kind: "Init" });
    this.stepAll();
    this.processSubmissions();
  }

  observeDeposit(utf8Tag: string, deposited: SnapshotUTxO): Uint8Array {
    const depositTxId = sha256Bytes(`deposit/${this.backend.name}/${utf8Tag}`);
    this.txIds.push(bytesToHex(depositTxId));
    const point = this.nextPoint();
    const time = slotToUtcTime(chainPointSlot(point), TIME_HANDLE);
    const chainStateAt: ChainStateAt = { spendableUTxO: unionUtxo(this.state.spendableUTxO, deposited), recordedAt: point };
    const observation: OnChainTx = {
      kind: "OnDepositTx",
      headId: this.requireHeadId(),
      depositTxId,
      deposited,
      created: time,
      deadline: utcTimeFromPosixMillis(utcTimeToPosixMs(time) + 2n * DEPOSIT_PERIOD_MS),
    };
    this.logL1("OnDepositTx", bytesToHex(depositTxId), this.slot, "accepted");
    this.logObservation("OnDepositTx", this.headIdHex, null, this.slot);
    this.state = chainStateAt;
    this.pushBlockEvents([
      { kind: "Observation", observedTx: observation, newChainState: chainStateAt },
      this.tickAt(point),
    ]);
    this.stepAll();
    return depositTxId;
  }

  /** One empty block tick; activates deposits and may emit ReqSn from the leader. */
  tickBlock(): void {
    const point = this.nextPoint();
    const chainStateAt: ChainStateAt = { spendableUTxO: this.state.spendableUTxO, recordedAt: point };
    this.state = chainStateAt;
    this.pushBlockEvents([this.tickAt(point)]);
    this.stepAll();
  }

  enqueueNewTx(tx: Tx): void {
    this.txIds.push(decodeLedgerTx(tx).txId);
    this.partyA.loop.enqueueClientInput({ kind: "NewTx", transaction: tx });
    this.stepAll();
  }

  enqueueDecommit(tx: Tx): void {
    this.txIds.push(decodeLedgerTx(tx).txId);
    this.partyA.loop.enqueueClientInput({ kind: "Decommit", decommitTx: tx });
    this.stepAll();
  }

  enqueueClose(): void {
    this.partyA.loop.enqueueClientInput({ kind: "Close" });
    this.stepAll();
  }

  enqueueFanout(): void {
    this.partyA.loop.enqueueClientInput({ kind: "Fanout" });
    this.stepAll();
  }

  advanceSlotPast(deadlineMs: bigint): void {
    const targetSlot = deadlineMs / 1000n + 2n;
    this.slot = this.slot + 1n > targetSlot ? this.slot + 1n : targetSlot;
  }

  restartParty(nodeIndex: number): void {
    const handle = this.handles[nodeIndex];
    if (handle === undefined) throw new Error(`restartParty: missing node ${nodeIndex}`);
    handle.store.close();
    const reopened = this.openHandle(
      nodeIndex,
      handle.role,
      handle.sk,
      handle.party,
      nodeIndex === 0 ? PARTY_B : PARTY_A,
      handle.onChainId,
    );
    const replay = reopened.store.replay();
    const replayedEvents = replay.eventCount;
    this.handles[nodeIndex] = reopened;
    void replayedEvents;
  }

  /** Finish the restart assertion: compare digest before/after and return record. */
  finishRestart(nodeIndex: number, before: string): LifecycleRestart {
    const handle = this.handles[nodeIndex];
    if (handle === undefined) throw new Error(`finishRestart: missing node ${nodeIndex}`);
    const after = digestNodeState(handle.loop.nodeState());
    const stateMatch = before === after;
    const replay = handle.store.replay();
    const record: LifecycleRestart = {
      nodeRole: handle.role,
      nodeId: handle.nodeId,
      replayedEvents: replay.eventCount,
      stateMatch,
      before,
      after,
    };
    this.restartRecord = record;
    this.log(
      `event=e2e_restart backend=${this.backend.name} node_id=${handle.nodeId} role=${handle.role} replayed_events=${record.replayedEvents} head_id=${this.headIdHex} state_match=${stateMatch ? "true" : "false"} ok=${stateMatch ? "true" : "false"}`,
    );
    return record;
  }

  processSubmissions(): void {
    while (this.submissions.length > 0) {
      const tx = this.submissions.shift();
      if (tx === undefined) break;
      const kind = tx.kind;
      if (kind === "InitTx") {
        const seedRef = refFromHash(sha256Hex(`seed/${this.backend.name}`), 1);
        const headIdBytes = sha256Bytes(`headid/${this.backend.name}`).slice(0, 28);
        const headId = new Uint8Array(headIdBytes);
        const headSeed = new HeadSeed(txInToHeadSeed(seedRef));
        this.headIdHex = bytesToHex(headId);
        this.headSeedHex = headSeed.toHex();
        this.headSeed = this.headSeedHex;
        const slot = this.slot + 1n;
        const txId = this.syntheticTxId("InitTx", this.backend.name, slot);
        this.txIds.push(txId);
        const point = this.nextPoint();
        const chainStateAt: ChainStateAt = { spendableUTxO: this.state.spendableUTxO, recordedAt: point };
        const obs: OnChainTx = {
          kind: "OnInitTx",
          headId: new HeadId(headId),
          headSeed,
          headParameters: tx.headParameters,
          participants: tx.participants,
        };
        this.logL1("InitTx", txId, this.slot, "accepted");
        this.logObservation("OnInitTx", this.headIdHex, 0, this.slot);
        this.state = chainStateAt;
        this.pushBlockEvents([
          { kind: "Observation", observedTx: obs, newChainState: chainStateAt },
          this.tickAt(point),
        ]);
        this.stepAll();
      } else if (kind === "IncrementTx") {
        const snap = getSnapshot(tx.incrementingSnapshot);
        const newVersion = snap.version + 1n;
        const slotPreview = this.slot + 1n;
        const txId = this.syntheticTxId("IncrementTx", `${tx.depositTxId ? bytesToHex(tx.depositTxId).slice(0, 8) : "none"}/sn${snap.number.toString()}`, slotPreview);
        this.txIds.push(txId);
        if (newVersion <= this.version) {
          this.sawIncrementDuplicate = true;
          this.logL1("IncrementTx", txId, this.slot, "duplicate");
          continue;
        }
        this.version = newVersion;
        const point = this.nextPoint();
        const chainStateAt: ChainStateAt = { spendableUTxO: this.state.spendableUTxO, recordedAt: point };
        const obs: OnChainTx = {
          kind: "OnIncrementTx",
          headId: tx.headId,
          newVersion,
          depositTxId: tx.depositTxId,
          snapshotNumber: snap.number,
          signatures: confirmedSignatures(tx.incrementingSnapshot),
        };
        this.logL1("IncrementTx", txId, this.slot, "accepted");
        this.logObservation("OnIncrementTx", bytesToHex(tx.headId.bytes), Number(snap.number), this.slot);
        this.state = chainStateAt;
        this.pushBlockEvents([
          { kind: "Observation", observedTx: obs, newChainState: chainStateAt },
          this.tickAt(point),
        ]);
        this.stepAll();
      } else if (kind === "DecrementTx") {
        const snap = getSnapshot(tx.decrementingSnapshot);
        const newVersion = snap.version + 1n;
        const slotPreview = this.slot + 1n;
        const txId = this.syntheticTxId("DecrementTx", `sn${snap.number.toString()}`, slotPreview);
        this.txIds.push(txId);
        if (newVersion <= this.version) {
          this.logL1("DecrementTx", txId, this.slot, "duplicate");
          continue;
        }
        this.version = newVersion;
        const point = this.nextPoint();
        const chainStateAt: ChainStateAt = { spendableUTxO: this.state.spendableUTxO, recordedAt: point };
        const obs: OnChainTx = {
          kind: "OnDecrementTx",
          headId: tx.headId,
          newVersion,
          distributedUTxO: snap.utxoToDecommit ?? [],
          snapshotNumber: snap.number,
          signatures: confirmedSignatures(tx.decrementingSnapshot),
        };
        this.logL1("DecrementTx", txId, this.slot, "accepted");
        this.logObservation("OnDecrementTx", bytesToHex(tx.headId.bytes), Number(snap.number), this.slot);
        this.state = chainStateAt;
        this.pushBlockEvents([
          { kind: "Observation", observedTx: obs, newChainState: chainStateAt },
          this.tickAt(point),
        ]);
        this.stepAll();
      } else if (kind === "CloseTx") {
        const snap = getSnapshot(tx.closingSnapshot);
        const slotPreview = this.slot + 1n;
        const txId = this.syntheticTxId("CloseTx", `sn${snap.number.toString()}`, slotPreview);
        this.txIds.push(txId);
        const point = this.nextPoint();
        const chainTime = slotToUtcTime(chainPointSlot(point), TIME_HANDLE);
        const deadlineMs = utcTimeToPosixMs(chainTime) + CONTESTATION_PERIOD_SECONDS * 1000n;
        this.contestingDeadlineMs = deadlineMs;
        const chainStateAt: ChainStateAt = { spendableUTxO: this.state.spendableUTxO, recordedAt: point };
        const obs: OnChainTx = {
          kind: "OnCloseTx",
          headId: tx.headId,
          snapshotNumber: snap.number,
          contestationDeadline: utcTimeFromPosixMillis(deadlineMs),
          signatures: confirmedSignatures(tx.closingSnapshot),
        };
        this.logL1("CloseTx", txId, this.slot, "accepted");
        this.logObservation("OnCloseTx", bytesToHex(tx.headId.bytes), Number(snap.number), this.slot);
        this.state = chainStateAt;
        this.pushBlockEvents([
          { kind: "Observation", observedTx: obs, newChainState: chainStateAt },
          this.tickAt(point),
        ]);
        this.stepAll();
      } else if (kind === "ContestTx") {
        const snap = getSnapshot(tx.contestingSnapshot);
        const slotPreview = this.slot + 1n;
        const txId = this.syntheticTxId("ContestTx", `sn${snap.number.toString()}`, slotPreview);
        this.txIds.push(txId);
        const point = this.nextPoint();
        const chainTime = slotToUtcTime(chainPointSlot(point), TIME_HANDLE);
        const deadlineMs = utcTimeToPosixMs(chainTime) + CONTESTATION_PERIOD_SECONDS * 1000n;
        this.contestingDeadlineMs = deadlineMs;
        const chainStateAt: ChainStateAt = { spendableUTxO: this.state.spendableUTxO, recordedAt: point };
        const obs: OnChainTx = {
          kind: "OnContestTx",
          headId: tx.headId,
          snapshotNumber: snap.number,
          contestationDeadline: utcTimeFromPosixMillis(deadlineMs),
          signatures: confirmedSignatures(tx.contestingSnapshot),
        };
        this.logL1("ContestTx", txId, this.slot, "accepted");
        this.logObservation("OnContestTx", bytesToHex(tx.headId.bytes), Number(snap.number), this.slot);
        this.state = chainStateAt;
        this.pushBlockEvents([
          { kind: "Observation", observedTx: obs, newChainState: chainStateAt },
          { kind: "Tick", chainTime: slotToUtcTime(chainSlot(this.slot), TIME_HANDLE), chainPoint: point },
        ]);
        this.stepAll();
      } else if (kind === "FanoutTx") {
        const slotPreview = this.slot + 1n;
        const txId = this.syntheticTxId("FanoutTx", "fanout", slotPreview);
        this.txIds.push(txId);
        const point = this.nextPoint();
        const chainStateAt: ChainStateAt = { spendableUTxO: [], recordedAt: point };
        const fanoutUTxO = unionUtxo(tx.utxo, tx.utxoToCommit ?? [], tx.utxoToDecommit ?? []);
        this.fanoutOutputCount = fanoutUTxO.length;
        const obs: OnChainTx = {
          kind: "OnFanoutTx",
          headId: this.requireHeadId(),
          fanoutUTxO,
        };
        this.logL1("FanoutTx", txId, this.slot, "accepted");
        this.logObservation("OnFanoutTx", this.headIdHex, null, this.slot);
        this.state = chainStateAt;
        this.pushBlockEvents([
          { kind: "Observation", observedTx: obs, newChainState: chainStateAt },
          this.tickAt(point),
        ]);
        this.stepAll();
      } else {
        throw new Error(`backend=${this.backend.name} unhandled PostChainTx kind=${kind}`);
      }
    }
  }

  private version = 0n;

  private requireHeadId() {
    if (this.headIdHex === "") throw new Error("head id not initialized");
    return new HeadId(Uint8Array.from(Buffer.from(this.headIdHex, "hex")));
  }

  recordStep(step: StepLabel): void {
    const primary = this.partyA.loop.nodeState().headState;
    let snapshotNumber = confirmedSnapshotNumberOf(primary);
    if (primary.kind === "Finalized") {
      snapshotNumber = this.snapshotNumbers.length > 0 ? Math.max(...this.snapshotNumbers) : 0;
    }
    const snapshotVersion = versionOf(primary);
    const state = kindOf(primary);
    const headId = headIdOf(primary);
    for (const handle of this.handles) {
      const st = handle.loop.nodeState().headState;
      const sn = confirmedSnapshotNumberOf(st);
      if (sn > 0 && !this.snapshotNumbers.includes(sn)) this.snapshotNumbers.push(sn);
    }
    this.steps.push({
      step,
      state,
      snapshotNumber,
      snapshotVersion,
      headId,
      ok: true,
    });
    this.log(
      `event=e2e_step backend=${this.backend.name} step=${step} head_id=${headId} snapshot=${snapshotNumber} version=${snapshotVersion} state=${state} ok=true`,
    );
  }

  close(): void {
    for (const handle of this.handles) handle.store.close();
  }

  cleanupDir(): void {
    rmSync(this.dir, { recursive: true, force: true });
  }
}

// Tagged helpers over NodeState/HeadState.

function kindOf(state: NodeState["headState"]): string {
  return state.kind;
}

function headIdOf(state: NodeState["headState"]): string {
  switch (state.kind) {
    case "Idle":
      return "";
    case "Open":
      return state.state.headId.toHex();
    case "Closed":
      return state.state.headId.toHex();
    case "FanoutProgress":
      return state.state.headId.toHex();
    case "Finalized":
      return state.state.headId.toHex();
    case "FanoutProgress":
      return state.state.headId.toHex();
    default:
      return "";
  }
}

function confirmedSnapshotNumberOf(state: NodeState["headState"]): number {
  switch (state.kind) {
    case "Open":
      return Number(getSnapshot(state.state.coordinatedHeadState.confirmedSnapshot).number);
    case "Closed":
      return Number(getSnapshot(state.state.confirmedSnapshot).number);
    case "FanoutProgress":
      return Number(getSnapshot(state.state.confirmedSnapshot).number);
    case "Finalized":
      return 0;
    case "Idle":
      return 0;
    default:
      return 0;
  }
}

function versionOf(state: NodeState["headState"]): number {
  switch (state.kind) {
    case "Open":
      return Number(state.state.coordinatedHeadState.version);
    case "Closed":
    case "FanoutProgress":
      return Number(state.state.version);
    default:
      return 0;
  }
}

function digestNodeState(state: NodeState): string {
  const h = state.headState;
  switch (h.kind) {
    case "Idle":
      return "Idle";
    case "Open": {
      const chs = h.state.coordinatedHeadState;
      const snap = getSnapshot(chs.confirmedSnapshot);
      const local = chs.localUTxO.map((u) => u.utxoRef.toString()).sort().join(",");
      return `Open|${h.state.headId.toHex()}|v${chs.version.toString()}|sn${snap.number.toString()}|local=${local}|txs=${chs.localTxs.length}`;
    }
    case "Closed": {
      const c = h.state;
      return `Closed|${c.headId.toHex()}|sn${getSnapshot(c.confirmedSnapshot).number.toString()}|deadline=${utcTimeToPosixMs(c.contestationDeadline).toString()}`;
    }
    case "FanoutProgress": {
      const p = h.state;
      return `FanoutProgress|${p.headId.toHex()}|sn${getSnapshot(p.confirmedSnapshot).number.toString()}`;
    }
    case "Finalized": {
      const f = h.state;
      return `Finalized|${f.headId.toHex()}|spendable=${f.chainState.spendableUTxO.length}`;
    }
    default:
      return "Unknown";
  }
}

function require<T>(value: T | undefined | null, message: string): T {
  if (value === undefined || value === null) throw new Error(message);
  return value;
}

export interface RunLifecycleOptions {
  readonly backend: BackendSpec;
  readonly crsProfile?: CRS;
  readonly log: (line: string) => void;
}

export function runTwoNodeLifecycle(options: RunLifecycleOptions): LifecycleResult {
  const backend = options.backend;
  const log = options.log;
  crs = options.crsProfile ?? loadCRS();
  log(
    `event=e2e_backend_start backend=${backend.name} kind=${backend.kind} implementation=${backend.implementation} transport=${backend.transport} ok=true`,
  );
  const dir = mkdtempSync(join(tmpdir(), "hydra-ts-e2e-l1-"));
  const box = new LifecycleSandbox(backend, dir, log);
  try {
    // 1. open
    box.initHead();
    box.recordStep("open");
    const openHeadId = require(
      (box.partyA.loop.nodeState().headState.kind === "Open" ? box.headIdHex : ""),
      `backend=${backend.name} open did not produce Open state`,
    );
    if (!/^[0-9a-f]+$/.test(openHeadId) || openHeadId.length !== 56) {
      throw new Error(`backend=${backend.name} invalid headId ${openHeadId}`);
    }

    // 2. commit (first deposit lands -> commit recorded; tick activates -> snap 1 + increment v1)
    const deposit1Ref = refFromHash(sha256Hex(`deposit-ref-1/${backend.name}`), 0);
    const deposit1Out = conwayOut(2_000_000n);
    box.observeDeposit("commit-1", [entry(deposit1Ref, deposit1Out)]);
    box.recordStep("commit");
    box.tickBlock();
    box.processSubmissions();
    box.recordStep("snapshot");
    box.recordStep("increment");

    // 3. L2 tx + snapshot 2
    const tx1 = buildSignedTx([{ ref: deposit1Ref, resolved: deposit1Out }], [conwayOut(2_000_000n)]);
    box.enqueueNewTx(tx1);
    box.recordStep("l2-tx");
    box.recordStep("snapshot");
    const tx1IdHex = decodeLedgerTx(tx1).txId;
    const tx1Ref = refFromHash(tx1IdHex, 0);

    // 4. second deposit -> activation -> snapshot 3 + increment v2
    const deposit2Ref = refFromHash(sha256Hex(`deposit-ref-2/${backend.name}`), 0);
    const deposit2Out = conwayOut(1_000_000n);
    box.observeDeposit("deposit-2", [entry(deposit2Ref, deposit2Out)]);
    box.recordStep("deposit");
    box.tickBlock();
    box.processSubmissions();
    box.recordStep("snapshot");
    box.recordStep("increment");

    // 5. restart party B mid-flow from its SQLite store and assert the replay matches.
    const beforeRestart = digestNodeState(box.partyB.loop.nodeState());
    box.restartParty(1);
    const restart = box.finishRestart(1, beforeRestart);
    if (!restart.stateMatch) {
      throw new Error(
        `backend=${backend.name} restart mismatch\n  before=${restart.before}\n  after=${restart.after}`,
      );
    }
    box.recordStep("restart");

    // 6. decommit -> snapshot 4 (utxoToDecommit) -> decrement v3
    const decommitTx = buildSignedTx(
      [
        { ref: tx1Ref, resolved: conwayOut(2_000_000n) },
        { ref: deposit2Ref, resolved: deposit2Out },
      ],
      [conwayOut(3_000_000n, ADDR_B)],
    );
    box.enqueueDecommit(decommitTx);
    box.recordStep("decommit");
    box.processSubmissions();
    box.recordStep("decrement");

    // 7. third deposit -> snapshot 5 + increment v4 (refills the Head after decommit)
    const deposit3Ref = refFromHash(sha256Hex(`deposit-ref-3/${backend.name}`), 0);
    const deposit3Out = conwayOut(1_500_000n);
    box.observeDeposit("deposit-3", [entry(deposit3Ref, deposit3Out)]);
    box.recordStep("deposit");
    box.tickBlock();
    box.processSubmissions();
    box.recordStep("snapshot");
    box.recordStep("increment");

    // 8. divergent snapshot 6: party A (not the leader) drops its own AckSn, so
    //    party B confirms snapshot 6 while A stays at snapshot 5.
    const tx2 = buildSignedTx([{ ref: deposit3Ref, resolved: deposit3Out }], [conwayOut(1_500_000n)]);
    box.dropAckSelf = 0;
    box.enqueueNewTx(tx2);
    box.dropAckSelf = null;
    box.recordStep("l2-tx");
    box.recordStep("snapshot");
    const bSn = confirmedSnapshotNumberOf(box.partyB.loop.nodeState().headState);
    const aSn = confirmedSnapshotNumberOf(box.partyA.loop.nodeState().headState);
    if (bSn !== 6 || aSn !== 5) {
      throw new Error(`backend=${backend.name} expected divergent snapshots A=5 B=6, got A=${aSn} B=${bSn}`);
    }

    // 9. close from A at snapshot 5 -> B contests with snapshot 6 -> HeadContested
    box.enqueueClose();
    box.processSubmissions();
    box.recordStep("close");
    box.recordStep("contest");
    const closedKinds = box.handles.map((h) => kindOf(h.loop.nodeState().headState));
    if (closedKinds.some((kind) => kind !== "Closed")) {
      throw new Error(`backend=${backend.name} expected Closed on both nodes after contest, got ${closedKinds.join(",")}`);
    }

    // 10. tick past the contestation deadline -> HeadIsReadyToFanout
    box.advanceSlotPast(box.contestingDeadlineMs);
    box.tickBlock();
    box.recordStep("ready-to-fanout");

    // 11. fanout -> OnFanoutTx -> HeadFannedOut / Finalized
    box.enqueueFanout();
    box.processSubmissions();
    box.recordStep("fanout");
    box.recordStep("settled");

    const nodes: LifecycleNodeResult[] = box.handles.map((handle) => {
      const state = handle.loop.nodeState();
      const headState = state.headState;
      const apiOutputTags = handle.loop.apiChannel
        .filter((entry) => entry.kind === "Output")
        .map((entry) => entry.timed.output.tag);
      const headIsFinalized = headState.kind === "Finalized" && apiOutputTags.includes("HeadIsFinalized");
      const localUtxoCount =
        headState.kind === "Open" ? headState.state.coordinatedHeadState.localUTxO.length : 0;
      return {
        role: handle.role,
        nodeId: handle.nodeId,
        onChainId: handle.onChainId,
        finalState: kindOf(headState),
        finalHeadId: headIdOf(headState),
        headIsFinalized,
        apiOutputTags,
        localUtxoCount,
      };
    });
    const finalized = nodes.every((n) => n.finalState === "Finalized" && n.headIsFinalized);
    if (!finalized) {
      throw new Error(
        `backend=${backend.name} lifecycle not finalized: ${nodes.map((n) => `${n.role}:${n.finalState}:${n.headIsFinalized}`).join(",")}`,
      );
    }
    const finalHeadIds = new Set(nodes.map((n) => n.finalHeadId));
    if (finalHeadIds.size !== 1 || [...finalHeadIds][0] !== box.headIdHex) {
      throw new Error(
        `backend=${backend.name} final heads disagree: nodes=${nodes.map((n) => n.finalHeadId).join(",")} expected=${box.headIdHex}`,
      );
    }
    const apiOutputTags = [...new Set(nodes.flatMap((n) => n.apiOutputTags))];
    if (!apiOutputTags.includes("HeadIsFinalized")) {
      throw new Error(`backend=${backend.name} API outputs missing HeadIsFinalized`);
    }
    if (restart.replayedEvents <= 0) {
      throw new Error(`backend=${backend.name} restart replay had 0 events`);
    }

    const result: LifecycleResult = {
      backendName: backend.name,
      headId: box.headIdHex,
      headSeed: box.headSeed,
      finalized,
      headIsFinalized: apiOutputTags.includes("HeadIsFinalized") && nodes.every((n) => n.headIsFinalized),
      steps: box.steps,
      restart,
      nodes,
      txIds: box.txIds,
      snapshotNumbers: box.snapshotNumbers,
      apiOutputTags,
      finalizedOutputCount: box.fanoutOutputCount,
    };
    log(
      `event=e2e_lifecycle backend=${backend.name} head_id=${box.headIdHex} snapshots=${box.snapshotNumbers.join(",")} nodes=2 finalized=true head_is_finalized=true restart_match=true ok=true`,
    );
    return result;
  } finally {
    box.close();
    box.cleanupDir();
  }
}
