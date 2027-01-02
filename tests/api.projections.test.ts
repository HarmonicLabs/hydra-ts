/**
 * Slice 36 — API projections + commit/decommit handler tests.
 *
 * Covers:
 *  - Hydra.API.Projection handle (mkProjection update/getLatest);
 *  - /head state description golden JSON over all 5 HeadState golden samples,
 *    plus HeadStatus / headId / fanout mode projections;
 *  - /snapshot, /snapshot/utxo, /snapshot/last-seen helpers against the golden
 *    SideLoadSnapshot JSON (utxo <> utxoToCommit union, LastSeenSnapshot on
 *    Closed/FanoutProgress), 404 mapping when nothing was confirmed;
 *  - /commits pending deposit ids (unconsumed only, sorted hex, /commits JSON);
 *  - POST /commit draft flow (Simple/Full JSON + CBOR) giving the slice-16
 *    golden Transaction txId/cborHex, deadline + head args, and 400/500 error
 *    mappings;
 *  - POST /decommit pending then confirmed replies (DecommitRequested then
 *    DecommitFinalized -> 200 OK), invalid input 400, invalid/failed/unsynced
 *    503/400, timeout 202, plus DELETE /commits/{txid} recover replies.
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  Address,
  Credential,
  UTxO,
  type ProtocolParameters,
} from "@harmoniclabs/cardano-ledger-ts";
import { Party } from "../src/crypto/hydraKeys.ts";
import { bytesToHex, hexToBytes } from "../src/crypto/hydraKeys.ts";
import {
  HeadId,
  depositPeriodFromSeconds,
  encodeTx,
  type HeadParameters,
} from "../src/wire/headTypes.ts";
import {
  HeadSeed,
  initialChainTime,
  type ChainStateAt,
  type ClientMessage,
  type Deposit,
  type NominalDiffTime,
  type TrackedDeposit,
} from "../src/headLogic/types.ts";
import {
  decodeHeadStateList,
  emptyCoordinatedHeadState,
  getSnapshot,
  idleHead,
  initialChainPointTime,
  mkSeenSnapshot,
  openState,
  type HeadState,
  type NodeState,
  type SeenSnapshot,
} from "../src/headLogic/state.ts";
import type { Snapshot } from "../src/wire/snapshot.ts";
import { encodeWith } from "../src/wire/encoding.ts";
import { writeSnapshotUTxO } from "../src/wire/snapshot.ts";
import {
  apiHeadStateJson,
  decodeConfirmedSnapshotJson,
  stringifyApiJson,
} from "../src/api/encoding.ts";
import { parseJsonExact } from "../src/api/clientInput.ts";
import type { ApiServerOutput } from "../src/node/node.ts";
import {
  applyProjectionEvents,
  commitInfoOf,
  fanoutProgressModeOf,
  getConfirmedSnapshot,
  getSeenSnapshot,
  getSnapshotUtxo,
  headIdProjection,
  headStatusOf,
  mkProjection,
  pendingDepositIds,
  pendingDepositJson,
  projectCommits,
  projectHead,
  projectSeenSnapshot,
  projectSnapshot,
  projectSnapshotUtxo,
  recoverableCommitIds,
  type HeadStatus,
} from "../src/api/projections.ts";
import {
  ApiReplyChannel,
  decodeDraftCommitRequest,
  handleDecommitRequest,
  handleDraftCommitUtxo,
  handleRecoverRequest,
  type ApiHandlerResult,
} from "../src/api/commitDraft.ts";
import {
  buildCommitDraft,
  DepositTooLowError,
  mkSimpleBlueprintTx,
  parseCommitRequestJson,
  UnsupportedLegacyOutputError,
} from "../src/tx/commitDraft.ts";
import { parseHydraProtocolParametersJson } from "../src/ledger/params.ts";
import { decodeLedgerTx } from "../src/ledger/applyTx.ts";

// ---------------------------------------------------------------------------
// Vector loading
// ---------------------------------------------------------------------------

const REPO_ROOT = join(import.meta.dir, "..");

const WIRE_VECTORS = JSON.parse(
  readFileSync(join(REPO_ROOT, "conformance", "vectors", "wire.json"), "utf8"),
) as { files: Array<{ path: string; base64: string; bytes: number }> };

const API_VECTORS = JSON.parse(
  readFileSync(join(REPO_ROOT, "conformance", "vectors", "api.json"), "utf8"),
) as {
  files: Array<{ kind: string; type: string; path: string; base64: string; bytes: number }>;
};

function vectorFile(name: string): Uint8Array {
  const entry = WIRE_VECTORS.files.find((file) => file.path === `hydra-node/golden/${name}.cbor`);
  if (entry === undefined) throw new Error(`missing wire vector ${name}`);
  return new Uint8Array(Buffer.from(entry.base64, "base64"));
}

function apiSampleText(kind: string, type: string): string {
  const entry = API_VECTORS.files.find((file) => file.kind === kind && file.type === type);
  if (entry === undefined) throw new Error(`missing api vector ${kind}/${type}`);
  return Buffer.from(entry.base64, "base64").toString("utf8");
}

function apiSamples(kind: string, type: string): Array<Record<string, any>> {
  const parsed = JSON.parse(apiSampleText(kind, type)) as {
    samples: Array<Record<string, any>>;
  };
  return parsed.samples;
}

function fromHex(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(text, "hex"));
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

// ---------------------------------------------------------------------------
// Golden fixtures
// ---------------------------------------------------------------------------

const GOLDEN_HEADS = decodeHeadStateList(vectorFile("HeadState"));
expect(GOLDEN_HEADS.map((s) => s.kind)).toEqual([
  "Idle",
  "Open",
  "Closed",
  "FanoutProgress",
  "Finalized",
]);

const GOLDEN_SIDE_LOAD_TEXT = apiSampleText("ClientInput", "SideLoadSnapshot");
const GOLDEN_SIDE_LOAD_EXACT = parseJsonExact(GOLDEN_SIDE_LOAD_TEXT) as {
  samples: Array<{ snapshot: any }>;
};
const GOLDEN_CONFIRMED_EXACT = GOLDEN_SIDE_LOAD_EXACT.samples[0]!.snapshot;
const GOLDEN_SNAPSHOT_EXACT = GOLDEN_CONFIRMED_EXACT.snapshot as Record<string, any>;
const GOLDEN_CONFIRMED_INTERNAL = decodeConfirmedSnapshotJson(GOLDEN_CONFIRMED_EXACT);
if (GOLDEN_CONFIRMED_INTERNAL.kind !== "ConfirmedSnapshot") {
  throw new Error("golden SideLoadSnapshot fixture is not ConfirmedSnapshot");
}

const TEST_CHAIN = {
  spendableUTxO: [],
  recordedAt: null,
} as unknown as ChainStateAt;

function nodeFor(headState: HeadState, deposits = new Map()): NodeState {
  return {
    kind: "NodeInSync",
    headState,
    deposits,
    chainPointTime: initialChainPointTime(TEST_CHAIN),
  };
}

const IDLE_NODE = nodeFor(idleHead(TEST_CHAIN));

const HEAD_PARAMS: HeadParameters = {
  contestationPeriod: 60n,
  depositPeriod: depositPeriodFromSeconds(3600),
  parties: [new Party("aa".repeat(32))],
};

function openNodeState(
  confirmed: typeof GOLDEN_CONFIRMED_INTERNAL,
  seen: SeenSnapshot = { kind: "NoSeenSnapshot" },
): NodeState {
  const headId = confirmed.kind === "ConfirmedSnapshot" ? confirmed.snapshot.headId : confirmed.headId;
  const chs = {
    ...emptyCoordinatedHeadState(headId),
    confirmedSnapshot: confirmed,
    seenSnapshot: seen,
  };
  return nodeFor(openState(HEAD_PARAMS, chs, TEST_CHAIN, headId, HeadSeed.fromHex("11".repeat(16))));
}

function snapshotOfSample(sample: HeadState): Snapshot | null {
  switch (sample.kind) {
    case "Idle":
    case "Finalized":
      return null;
    case "Open":
      return getSnapshot(sample.state.coordinatedHeadState.confirmedSnapshot);
    case "Closed":
      return getSnapshot(sample.state.confirmedSnapshot);
    case "FanoutProgress":
      return getSnapshot(sample.state.confirmedSnapshot);
  }
}

function expectedSnapshotUtxo(snap: Snapshot): UTxO[] {
  const byKey = new Map<string, UTxO>();
  for (const entry of snap.utxo) byKey.set(entry.utxoRef.toString(), entry);
  for (const entry of snap.utxoToCommit ?? []) {
    const key = entry.utxoRef.toString();
    if (!byKey.has(key)) byKey.set(key, entry);
  }
  return [...byKey.values()].sort((a, b) => UTxO.sort(a, b));
}

function depositFixture(status: Deposit["status"] = "Active"): Deposit {
  return {
    headId: HeadId.fromHex("01".repeat(16)),
    deposited: [],
    created: initialChainTime,
    deadline: initialChainTime,
    status,
  };
}

function trackedDeposit(
  status: Deposit["status"],
  recordedAt: bigint,
  consumedAt: bigint | null,
): TrackedDeposit {
  return { deposit: depositFixture(status), recordedAt, consumedAt };
}

// Golden /commit draft fixture (slice 16: ab#0 2.5M inline datum 42, cd#3 1,234,567 + 2 TOK).
const COMMIT_HEAD_ID_HEX = "a347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f";
const COMMIT_DEADLINE = 1_800_000_000n;
const COMMIT_UPPER_SLOT = 12_345n;
const COMMIT_DEADLINE_MS = COMMIT_DEADLINE * 1000n;
const COMMIT_NOW_MS = COMMIT_DEADLINE_MS - 3600n * 1000n - 2n * 3600n * 1000n;
const COMMIT_TXID = "733d465fd7256ec297fd7bb6534cba81c14ab85eb3933b77ab2f6c5ffa98ccf9";

const COMMIT_USER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x11)));
const COMMIT_OTHER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x22)));
const COMMIT_POLICY = "44".repeat(28);

const COMMIT_REQUEST_JSON: Record<string, unknown> = {
  [`${"cd".repeat(32)}#3`]: {
    address: COMMIT_USER_ADDR.toString(),
    value: { lovelace: 1_234_567, [COMMIT_POLICY]: { "544f4b": 2 } },
    datum: null,
    datumhash: null,
    inlineDatum: null,
    inlineDatumRaw: null,
    inlineDatumhash: null,
    referenceScript: null,
  },
  [`${"ab".repeat(32)}#0`]: {
    address: COMMIT_OTHER_ADDR.toString(),
    value: { lovelace: 2_500_000 },
    datum: null,
    datumhash: null,
    inlineDatum: null,
    inlineDatumRaw: "d8799f182aff",
    inlineDatumhash: null,
    referenceScript: null,
  },
};

const VENDORED_V3_COST_MODEL = (
  JSON.parse(
    readFileSync(
      join(REPO_ROOT, "contracts", "genesis", "protocol-parameters-dijkstra.json"),
      "utf8",
    ),
  ) as { plutusV3CostModel: number[] }
).plutusV3CostModel;

const L1_PROTOCOL_PARAMETERS: ProtocolParameters = parseHydraProtocolParametersJson(
  JSON.stringify({
    txFeeFixed: 0,
    txFeePerByte: 0,
    utxoCostPerByte: 4310,
    executionUnitPrices: { priceMemory: 0, priceSteps: 0 },
    collateralPercentage: 150,
    committeeMaxTermLength: 365,
    committeeMinSize: 0,
    costModels: { PlutusV3: VENDORED_V3_COST_MODEL },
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
  }),
  { adjust: false },
);

const GOLDEN_COMMIT_DRAFT = buildCommitDraft({
  network: "testnet",
  protocolParams: L1_PROTOCOL_PARAMETERS,
  headId: COMMIT_HEAD_ID_HEX,
  deadline: COMMIT_DEADLINE,
  upperSlot: COMMIT_UPPER_SLOT,
  request: COMMIT_REQUEST_JSON,
});
expect(GOLDEN_COMMIT_DRAFT.txSize).toBe(539);
expect(GOLDEN_COMMIT_DRAFT.response.txId).toBe(COMMIT_TXID);

function commitNodeState(): NodeState {
  const headId = HeadId.fromHex(COMMIT_HEAD_ID_HEX);
  const chs = emptyCoordinatedHeadState(headId);
  return nodeFor(openState(HEAD_PARAMS, chs, TEST_CHAIN, headId, HeadSeed.fromHex("11".repeat(16))));
}

// Golden Conway transaction (contracts/golden/ReasonablySized-tx-conway.json).
const GOLDEN_TX = JSON.parse(
  readFileSync(join(REPO_ROOT, "contracts", "golden", "ReasonablySized-tx-conway.json"), "utf8"),
) as { samples: Array<{ cborHex: string; description: string; txId: string; type: string }> };
const TX_ENVELOPE = GOLDEN_TX.samples[0]!;
const TX_BYTES = fromHex(TX_ENVELOPE.cborHex);
const TX_ID_HEX = decodeLedgerTx(TX_BYTES).txId.toLowerCase();

function jsonBody(value: unknown): Uint8Array {
  return new Uint8Array(Buffer.from(JSON.stringify(value), "utf8"));
}

function outputEvent(tag: string, extra: Record<string, unknown> = {}): { kind: "Output"; timed: { output: ApiServerOutput } } {
  return {
    kind: "Output",
    timed: { output: { tag, ...extra } as unknown as ApiServerOutput },
  };
}

// ---------------------------------------------------------------------------
// 1. Generic Projection handle
// ---------------------------------------------------------------------------

describe("Hydra.API.Projection handle", () => {
  test("mkProjection tracks latest model through update(model, event)", () => {
    const projection = mkProjection<string, string>("head-status", "Idle", (model, event) =>
      event === "open" ? "Open" : event === "close" ? "Closed" : model,
    );
    expect(projection.label).toBe("head-status");
    expect(projection.getLatest()).toBe("Idle");
    projection.update("open");
    expect(projection.getLatest()).toBe("Open");
    projection.update("noop");
    expect(projection.getLatest()).toBe("Open");
    expect(applyProjectionEvents(projection, ["close", "open", "close"])).toBe("Closed");
  });
});

// ---------------------------------------------------------------------------
// 2. Head projections (golden HeadState -> JSON / HeadStatus / headId)
// ---------------------------------------------------------------------------

describe("head projections", () => {
  test("golden HeadState samples project to the canonical HeadState JSON snippets", () => {
    for (const sample of GOLDEN_HEADS) {
      const payload = projectHead(nodeFor(sample));
      expect(payload.status).toBe(200);
      const json = payload.json as Record<string, any>;
      expect(json.tag).toBe(sample.kind);
      // The projection equals the canonical API JSON derived from the golden CBOR sample.
      expect(stringifyApiJson(payload.json)).toBe(stringifyApiJson(apiHeadStateJson(sample)));

      const contents = json.contents as Record<string, any>;
      const chainState = sample.state.chainState;
      const recordedAt = contents.chainState.recordedAt;
      if (chainState.recordedAt === null) {
        expect(recordedAt).toBeNull();
      } else if (chainState.recordedAt.kind === "ChainPointAtGenesis") {
        expect(recordedAt).toBe("genesis");
      } else {
        expect(String((recordedAt as { slot: unknown }).slot)).toBe(
          String(chainState.recordedAt.slot),
        );
        expect((recordedAt as { hash: string }).hash).toBe(hex(chainState.recordedAt.hash));
      }
      if ("headId" in sample.state) {
        expect(contents.headId).toBe(sample.state.headId.toHex());
      }
    }
  });

  test("idle head JSON matches the upstream golden empty-chain shape", () => {
    const payload = projectHead(IDLE_NODE);
    expect(payload.status).toBe(200);
    expect(payload.json).toEqual({
      contents: { chainState: { recordedAt: null, spendableUTxO: {} } },
      tag: "Idle",
    });
  });

  test("headStatus, headId and fanout mode projections follow ServerOutput.hs", () => {
    const closedSample = GOLDEN_HEADS[2]!;
    const closedStatus: HeadStatus =
      closedSample.kind === "Closed" && closedSample.state.readyToFanoutSent
        ? "FanoutPossible"
        : "Closed";
    const expectedStatus: Record<HeadState["kind"], HeadStatus> = {
      Idle: "Idle",
      Open: "Open",
      Closed: closedStatus,
      FanoutProgress: "FanningOut",
      Finalized: "Idle",
    };
    for (const sample of GOLDEN_HEADS) {
      expect(headStatusOf(sample)).toBe(expectedStatus[sample.kind]);
      if (sample.kind === "Idle" || sample.kind === "Finalized") {
        // Upstream getHeadId returns Nothing for Idle and Finalized.
        expect(headIdProjection(sample)).toBeNull();
      } else {
        expect(headIdProjection(sample)!.toHex()).toBe(sample.state.headId.toHex());
      }
    }
    expect(fanoutProgressModeOf({ kind: "AutoDrain" })).toBe("AutoFanningOut");
    expect(fanoutProgressModeOf({ kind: "DistributingSelection", selection: [] })).toBe(
      "AutoFanningOut",
    );
    expect(fanoutProgressModeOf({ kind: "AwaitingSelection" })).toBe("AwaitingFanoutSelection");
    expect(
      headStatusOf(
        { kind: "Open", state: { ...GOLDEN_HEADS[1]!.state } } as HeadState,
      ),
    ).toBe("Open");
  });

  test("Closed readyToFanoutSent projects head status FanoutPossible and seen LastSeenSnapshot", () => {
    const closed = GOLDEN_HEADS[2]!;
    if (closed.kind !== "Closed") throw new Error("expected golden Closed sample");
    const toFanout: HeadState = { kind: "Closed", state: { ...closed.state, readyToFanoutSent: true } };
    expect(headStatusOf(toFanout)).toBe("FanoutPossible");
    expect(headStatusOf(closed)).toBe("Closed");
    const seen = getSeenSnapshot(toFanout);
    const snapNumber = getSnapshot(toFanout.state.confirmedSnapshot).number;
    expect(seen).toEqual({ kind: "LastSeenSnapshot", lastSeen: snapNumber });
  });
});

// ---------------------------------------------------------------------------
// 3. Snapshot helpers (+ 404 mapping)
// ---------------------------------------------------------------------------

describe("snapshot projections", () => {
  test("golden ConfirmedSnapshot JSON snippet matches /snapshot projection (accumulators derived)", () => {
    const payload = projectSnapshot(openNodeState(GOLDEN_CONFIRMED_INTERNAL));
    expect(payload.status).toBe(200);
    const got = parseJsonExact(stringifyApiJson(payload.json)) as {
      tag: string;
      signatures: unknown;
      snapshot: Record<string, unknown>;
    };
    expect(got.tag).toBe(GOLDEN_CONFIRMED_EXACT.tag);
    expect(stringifyApiJson(got.signatures)).toBe(
      stringifyApiJson(GOLDEN_CONFIRMED_EXACT.signatures),
    );
    expect(String(got.snapshot.accumulator)).toMatch(/^[0-9a-f]{64}$/);
    expect(String(got.snapshot.appliedAccumulator)).toMatch(/^[0-9a-f]{64}$/);
    const { accumulator: _gotAcc, appliedAccumulator: _gotApplied, ...gotRest } = got.snapshot;
    const {
      accumulator: _goldAcc,
      appliedAccumulator: _goldApplied,
      ...goldenRest
    } = GOLDEN_SNAPSHOT_EXACT;
    expect(stringifyApiJson(gotRest)).toBe(stringifyApiJson(goldenRest));
  });

  test("golden /snapshot/utxo equals utxo <> utxoToCommit (Haskell Map union, sorted TxIn)", () => {
    expect(GOLDEN_SNAPSHOT_EXACT.utxoToCommit).not.toBeNull();
    const payload = projectSnapshotUtxo(openNodeState(GOLDEN_CONFIRMED_INTERNAL));
    expect(payload.status).toBe(200);
    const gotUtxo = parseJsonExact(stringifyApiJson(payload.json)) as Record<string, unknown>;
    const expected: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(GOLDEN_SNAPSHOT_EXACT.utxo as Record<string, unknown>)) {
      expected[key] = value;
    }
    for (const [key, value] of Object.entries(
      GOLDEN_SNAPSHOT_EXACT.utxoToCommit as Record<string, unknown>,
    )) {
      if (!(key in expected)) expected[key] = value;
    }
    expect(stringifyApiJson(gotUtxo)).toBe(stringifyApiJson(expected));
  });

  test("golden HeadState snapshot helpers match utxo union, seen and confirmed projections", () => {
    for (const sample of GOLDEN_HEADS) {
      const snap = snapshotOfSample(sample);
      const confirmed = getConfirmedSnapshot(sample);
      const seen = getSeenSnapshot(sample);
      const utxo = getSnapshotUtxo(sample);
      if (snap === null) {
        expect(confirmed).toBeNull();
        expect(seen).toEqual({ kind: "NoSeenSnapshot" });
        expect(utxo).toBeNull();
        continue;
      }
      expect(confirmed).not.toBeNull();
      if (sample.kind === "Open") {
        expect(confirmed).toBe(sample.state.coordinatedHeadState.confirmedSnapshot);
        expect(seen).toEqual(sample.state.coordinatedHeadState.seenSnapshot);
      } else {
        expect(seen).toEqual({ kind: "LastSeenSnapshot", lastSeen: snap.number });
      }
      const expected = expectedSnapshotUtxo(snap);
      expect(utxo!.map((entry) => entry.utxoRef.toString())).toEqual(
        expected.map((entry) => entry.utxoRef.toString()),
      );
    }
  });

  test("404 when nothing is confirmed (Idle/Finalized) and empty body in both encodings", () => {
    const finalized = GOLDEN_HEADS[4]!;
    for (const node of [IDLE_NODE, nodeFor(finalized)]) {
      const snapshot = projectSnapshot(node);
      expect(snapshot.status).toBe(404);
      expect(snapshot.json).toBe("");
      // Haskell `notFound = respondApi status404 ("": Text)`: CBOR text "" = 0x60.
      expect(hex(snapshot.cbor)).toBe("60");
      const utxo = projectSnapshotUtxo(node);
      expect(utxo.status).toBe(404);
      expect(utxo.json).toBe("");
      expect(hex(utxo.cbor)).toBe("60");
    }
  });

  test("Closed golden sample projects its confirmed snapshot and LastSeenSnapshot", () => {
    const closed = GOLDEN_HEADS[2]!;
    if (closed.kind !== "Closed") throw new Error("expected golden Closed sample");
    const snapPayload = projectSnapshot(nodeFor(closed));
    expect(snapPayload.status).toBe(200);
    expect((snapPayload.json as Record<string, any>).tag).toBe(
      closed.state.confirmedSnapshot.kind === "ConfirmedSnapshot"
        ? "ConfirmedSnapshot"
        : "InitialSnapshot",
    );
    const seenPayload = projectSeenSnapshot(nodeFor(closed));
    expect(seenPayload.status).toBe(200);
    expect((seenPayload.json as Record<string, any>).tag).toBe("LastSeenSnapshot");
    const expectedNumber = getSnapshot(closed.state.confirmedSnapshot).number;
    expect(String((seenPayload.json as { lastSeen: unknown }).lastSeen)).toBe(
      String(expectedNumber),
    );
  });

  test("Open seen snapshot variants project SeenSnapshot JSON", () => {
    const signatories = new Map([["aa".repeat(32), new Uint8Array(64).fill(0x22)]]);
    const seenSnap = mkSeenSnapshot(GOLDEN_CONFIRMED_INTERNAL.snapshot, signatories);
    const payload = projectSeenSnapshot(openNodeState(GOLDEN_CONFIRMED_INTERNAL, seenSnap));
    expect(payload.status).toBe(200);
    expect((payload.json as Record<string, any>).tag).toBe("SeenSnapshot");
    expect((payload.json as Record<string, any>).signatories).toEqual({
      ["aa".repeat(32)]: "22".repeat(64),
    });
    expect(projectSeenSnapshot(IDLE_NODE).json).toEqual({ tag: "NoSeenSnapshot" });
  });
});

// ---------------------------------------------------------------------------
// 4. CommitInfo / pending & recoverable deposit projections
// ---------------------------------------------------------------------------

describe("commit info and pending deposit projections", () => {
  test("commitInfoOf is IncrementalCommit only for an Open head", () => {
    const openHead = projectHead(openNodeState(GOLDEN_CONFIRMED_INTERNAL)).json as Record<string, any>;
    expect(openHead.tag).toBe("Open");
    expect(commitInfoOf(openNodeState(GOLDEN_CONFIRMED_INTERNAL))).toMatchObject({
      kind: "IncrementalCommit",
    });
    expect(commitInfoOf(IDLE_NODE)).toEqual({ kind: "CannotCommit" });
    const closed = GOLDEN_HEADS[2]!;
    expect(commitInfoOf(nodeFor(closed))).toEqual({ kind: "CannotCommit" });
    const finalized = GOLDEN_HEADS[4]!;
    expect(commitInfoOf(nodeFor(finalized))).toEqual({ kind: "CannotCommit" });
  });

  test("pending/recoverable commits include only unconsumed deposits, sorted by TxId hex", () => {
    const idA = "aa".repeat(32);
    const idB = "bb".repeat(32);
    const idConsumed = "cc".repeat(32);
    const deposits = new Map<string, TrackedDeposit>([
      [idB, trackedDeposit("Active", 1n, null)],
      [idA, trackedDeposit("Expired", 2n, null)],
      [idConsumed, trackedDeposit("Active", 3n, 5n)],
    ]);
    const node = nodeFor(idleHead(TEST_CHAIN), deposits);

    expect(pendingDepositIds(node).map(hex)).toEqual([idA, idB]);
    expect(recoverableCommitIds(node).map(hex)).toEqual([idA, idB]);
    expect(pendingDepositJson(node)).toEqual([idA, idB]);

    const payload = projectCommits(node);
    expect(payload.status).toBe(200);
    expect(payload.json).toEqual([idA, idB]);
    expect(payload.cbor.length).toBeGreaterThan(1);

    // Explicit getter override is normalised/sorted the same way as Haskell maps.
    const override = projectCommits(node, [idB, idA]);
    expect(override.json).toEqual([idA, idB]);

    // Empty commits projection (all consumed) -> 200 [].
    const consumedOnly = nodeFor(idleHead(TEST_CHAIN), new Map([[idConsumed, trackedDeposit("Active", 1n, 2n)]]));
    expect(projectCommits(consumedOnly).json).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 5. POST /commit draft flow + error mapping
// ---------------------------------------------------------------------------

describe("draft commit handler", () => {
  test("Simple direct-UTxO JSON request returns the golden draft Transaction and deadline args", async () => {
    const logs: string[] = [];
    let captured: any = null;
    const result = await handleDraftCommitUtxo(
      {
        getNodeState: () => commitNodeState(),
        protocolParameters: L1_PROTOCOL_PARAMETERS,
        environment: {
          depositPeriodSeconds: 3600,
          depositActivationSeconds: 3600,
          network: "testnet",
        },
        getCurrentTimeMs: () => COMMIT_NOW_MS,
        logger: (line) => logs.push(line),
        draftDepositTx: async (args) => {
          captured = args;
          return {
            response: GOLDEN_COMMIT_DRAFT.response,
            txBytes: GOLDEN_COMMIT_DRAFT.txBytes,
          };
        },
      },
      jsonBody(COMMIT_REQUEST_JSON),
      "json",
    );
    expect(result.status).toBe(200);
    expect(result.json).toEqual({
      type: GOLDEN_COMMIT_DRAFT.response.type,
      description: GOLDEN_COMMIT_DRAFT.response.description,
      cborHex: GOLDEN_COMMIT_DRAFT.response.cborHex,
      txId: GOLDEN_COMMIT_DRAFT.response.txId,
    });
    expect(result.txId).toBe(COMMIT_TXID);
    expect(hex(result.txBytes!)).toBe(hex(GOLDEN_COMMIT_DRAFT.txBytes));
    expect(hex(result.cbor)).toBe(hex(encodeTx(GOLDEN_COMMIT_DRAFT.txBytes)));
    expect(captured.deadlineSeconds).toBe(COMMIT_DEADLINE);
    expect(captured.deadlineMs).toBe(COMMIT_DEADLINE_MS);
    expect(captured.currentSnapshot.kind).toBe("InitialSnapshot");
    expect(captured.request.kind).toBe("simple");
    expect(captured.environment.network).toBe("testnet");
    expect(logs.some((line) => line.includes("event=api_commit_draft") && line.includes(`txid=${COMMIT_TXID}`) && line.includes("phase=ok"))).toBe(true);
  });

  test("builder fallback (no draftDepositTx callback) gives the same golden tx", async () => {
    const result = await handleDraftCommitUtxo(
      {
        getNodeState: () => commitNodeState(),
        protocolParameters: L1_PROTOCOL_PARAMETERS,
        environment: {
          depositPeriodSeconds: 3600,
          depositActivationSeconds: 3600,
          network: "testnet",
        },
        getCurrentTimeMs: () => COMMIT_NOW_MS,
        upperSlotForDeadline: () => COMMIT_UPPER_SLOT,
        logger: () => {},
      },
      jsonBody(COMMIT_REQUEST_JSON),
      "json",
    );
    expect(result.status).toBe(200);
    expect(result.txId).toBe(COMMIT_TXID);
    expect(hex(result.txBytes!)).toBe(hex(GOLDEN_COMMIT_DRAFT.txBytes));
    expect(hex(result.cbor)).toBe(hex(encodeTx(GOLDEN_COMMIT_DRAFT.txBytes)));
  });

  test("FullCommitRequest JSON passes blueprintTx/utxo/changeAddress to draftDepositTx", async () => {
    const simple = parseCommitRequestJson(COMMIT_REQUEST_JSON);
    if (simple.kind !== "simple") throw new Error("expected simple fixture");
    const blueprintHex = hex(mkSimpleBlueprintTx(simple.utxoToCommit).toCborBytes());
    let captured: any = null;
    const fullRequest = {
      blueprintTx: { cborHex: blueprintHex },
      utxo: COMMIT_REQUEST_JSON,
      changeAddress: COMMIT_USER_ADDR.toString(),
    };
    const result = await handleDraftCommitUtxo(
      {
        getNodeState: () => commitNodeState(),
        protocolParameters: L1_PROTOCOL_PARAMETERS,
        environment: { depositPeriodSeconds: 3600, depositActivationSeconds: 3600, network: "testnet" },
        getCurrentTimeMs: () => COMMIT_NOW_MS,
        logger: () => {},
        draftDepositTx: (args) => {
          captured = args;
          return { response: GOLDEN_COMMIT_DRAFT.response, txBytes: GOLDEN_COMMIT_DRAFT.txBytes };
        },
      },
      jsonBody(fullRequest),
      "json",
    );
    expect(result.status).toBe(200);
    expect(result.txId).toBe(COMMIT_TXID);
    expect(captured.request.kind).toBe("full");
    expect(captured.request.blueprintTx.toCborBytes().length).toBeGreaterThan(0);
    expect(captured.request.lookupUTxO.length).toBe(2);
    expect(captured.request.changeAddress.toString()).toBe(COMMIT_USER_ADDR.toString());
  });

  test("SimpleCommitRequest CBOR body decodes and returns the golden tx", async () => {
    const parsedRequest = parseCommitRequestJson(COMMIT_REQUEST_JSON);
    if (parsedRequest.kind !== "simple") throw new Error("expected simple fixture");
    const flatRequest = encodeWith((w) => {
      w.text("SimpleCommitRequest");
      writeSnapshotUTxO(w, parsedRequest.utxoToCommit);
    });
    const decoded = decodeDraftCommitRequest(flatRequest, "cbor");
    expect(decoded.request.kind).toBe("simple");
    if (decoded.request.kind === "simple") {
      expect(decoded.request.utxoToCommit.length).toBe(2);
    }
    const result = await handleDraftCommitUtxo(
      {
        getNodeState: () => commitNodeState(),
        protocolParameters: L1_PROTOCOL_PARAMETERS,
        environment: { depositPeriodSeconds: 3600, depositActivationSeconds: 3600, network: "testnet" },
        getCurrentTimeMs: () => COMMIT_NOW_MS,
        logger: () => {},
        draftDepositTx: () => ({
          response: GOLDEN_COMMIT_DRAFT.response,
          txBytes: GOLDEN_COMMIT_DRAFT.txBytes,
        }),
      },
      flatRequest,
      "cbor",
    );
    expect(result.status).toBe(200);
    expect(result.txId).toBe(COMMIT_TXID);
    expect(hex(result.cbor)).toBe(hex(encodeTx(GOLDEN_COMMIT_DRAFT.txBytes)));
  });

  test("invalid input -> 400; CannotCommit -> 400 Head is not open; PostTxError -> 400/500", async () => {
    const baseOptions = {
      protocolParameters: L1_PROTOCOL_PARAMETERS,
      environment: { depositPeriodSeconds: 3600, depositActivationSeconds: 3600, network: "testnet" },
      getCurrentTimeMs: () => COMMIT_NOW_MS,
      logger: () => {},
    } as const;

    // Malformed JSON body.
    const badJson = await handleDraftCommitUtxo(
      { ...baseOptions, getNodeState: () => commitNodeState() },
      new TextEncoder().encode("{broken"),
      "json",
    );
    expect(badJson.status).toBe(400);
    expect(typeof badJson.json).toBe("string");
    expect(String(badJson.json)).toContain("invalid JSON");

    // Malformed CBOR body.
    const badCbor = await handleDraftCommitUtxo(
      { ...baseOptions, getNodeState: () => commitNodeState() },
      new Uint8Array(0),
      "cbor",
    );
    expect(badCbor.status).toBe(400);
    expect(typeof badCbor.json).toBe("string");

    // Invalid full request (blueprintTx missing).
    const missingBlueprint = await handleDraftCommitUtxo(
      { ...baseOptions, getNodeState: () => commitNodeState() },
      jsonBody({ utxo: COMMIT_REQUEST_JSON }),
      "json",
    );
    expect(missingBlueprint.status).toBe(400);
    expect(String(missingBlueprint.json)).toContain("FullCommitRequest");

    // Invalid changeAddress.
    const simple = parseCommitRequestJson(COMMIT_REQUEST_JSON);
    if (simple.kind !== "simple") throw new Error("expected simple fixture");
    const badAddr = await handleDraftCommitUtxo(
      { ...baseOptions, getNodeState: () => commitNodeState() },
      jsonBody({
        blueprintTx: { cborHex: hex(mkSimpleBlueprintTx(simple.utxoToCommit).toCborBytes()) },
        utxo: COMMIT_REQUEST_JSON,
        changeAddress: "not-an-address",
      }),
      "json",
    );
    expect(badAddr.status).toBe(400);
    expect(String(badAddr.json)).toContain("changeAddress");

    // Idle node -> CannotCommit -> 400 Head is not open.
    const notOpen = await handleDraftCommitUtxo(
      { ...baseOptions, getNodeState: () => IDLE_NODE },
      jsonBody(COMMIT_REQUEST_JSON),
      "json",
    );
    expect(notOpen.status).toBe(400);
    expect(notOpen.json).toBe("Head is not open");

    // PostTxError variants from the deposit builder/direct chain.
    const depositTooLow = await handleDraftCommitUtxo(
      {
        ...baseOptions,
        getNodeState: () => commitNodeState(),
        draftDepositTx: () => {
          throw new DepositTooLowError({ providedValue: 1n, minimumValue: 2n, source: "lookup_utxo" });
        },
      },
      jsonBody(COMMIT_REQUEST_JSON),
      "json",
    );
    expect(depositTooLow.status).toBe(400);
    expect(parseJsonExact(stringifyApiJson(depositTooLow.json))).toEqual({
      tag: "DepositTooLow",
      providedValue: 1,
      minimumValue: 2,
    });

    const legacy = await handleDraftCommitUtxo(
      {
        ...baseOptions,
        getNodeState: () => commitNodeState(),
        draftDepositTx: () => {
          throw new UnsupportedLegacyOutputError("ab#0", "ByronAddr");
        },
      },
      jsonBody(COMMIT_REQUEST_JSON),
      "json",
    );
    expect(legacy.status).toBe(400);
    expect(legacy.json).toEqual({ tag: "UnsupportedLegacyOutput", byronAddress: "ByronAddr" });

    const unexpected = await handleDraftCommitUtxo(
      {
        ...baseOptions,
        getNodeState: () => commitNodeState(),
        draftDepositTx: () => {
          throw new Error("boom");
        },
      },
      jsonBody(COMMIT_REQUEST_JSON),
      "json",
    );
    expect(unexpected.status).toBe(500);
    expect(unexpected.json).toEqual({ tag: "UnexpectedPostTxError", failureReason: "boom" });
  });
});

// ---------------------------------------------------------------------------
// 6. Decommit / recover reply handlers
// ---------------------------------------------------------------------------

describe("decommit and recover handlers", () => {
  test("decommit shows pending then confirmed response: DecommitRequested keeps waiting, DecommitFinalized -> 200 OK", async () => {
    const channel = new ApiReplyChannel();
    const dispatched: string[] = [];
    const logs: string[] = [];
    const promise = handleDecommitRequest(
      {
        putClientInput: async (input) => {
          dispatched.push(input.kind);
        },
        responseChannel: channel,
        apiTransactionTimeoutSeconds: 5,
        logger: (line) => logs.push(line),
      },
      jsonBody(TX_ENVELOPE),
      "json",
    );
    let settled = false;
    void promise.then(() => {
      settled = true;
    });
    await Promise.resolve();
    await Promise.resolve();
    expect(dispatched).toEqual(["Decommit"]);
    expect(channel.subscriberCount()).toBe(1);
    expect(logs.some((line) => line.includes("phase=pending"))).toBe(true);
    expect(settled).toBe(false);

    // Pending server output (DecommitRequested): the request must keep waiting.
    channel.publish(outputEvent("DecommitRequested", { headId: null, decommitTx: TX_BYTES, utxoToDecommit: [] }));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(settled).toBe(false);
    expect(channel.subscriberCount()).toBe(1);

    // Confirmed output resolves the request with 200 "OK".
    channel.publish(outputEvent("DecommitFinalized", { headId: null, distributedUTxO: [] }));
    const result = await promise;
    expect(result.status).toBe(200);
    expect(result.json).toBe("OK");
    expect(channel.subscriberCount()).toBe(0);
    const pendingIndex = logs.findIndex((line) => line.includes("phase=pending"));
    const confirmedIndex = logs.findIndex((line) => line.includes("phase=confirmed"));
    expect(pendingIndex).toBeGreaterThanOrEqual(0);
    expect(confirmedIndex).toBeGreaterThan(pendingIndex);
  });

  test("decommit invalid input -> 400; DecommitInvalid/CommandFailed -> 400; unsynced/stalled -> 503; timeout -> 202", async () => {
    // Invalid tx body -> 400 before dispatching.
    const badBody = await handleDecommitRequest(
      {
        putClientInput: () => {},
        responseChannel: new ApiReplyChannel(),
        apiTransactionTimeoutSeconds: 5,
        logger: () => {},
      },
      jsonBody({ cborHex: "nothex", type: "Tx ConwayEra", description: "" }),
      "json",
    );
    expect(badBody.status).toBe(400);
    expect(typeof badBody.json).toBe("string");
    expect(String(badBody.json)).toContain("cborHex");

    const runReply = async (
      publish: (channel: ApiReplyChannel) => void,
      timeoutSeconds = 5,
    ): Promise<ApiHandlerResult> => {
      const channel = new ApiReplyChannel();
      const promise = handleDecommitRequest(
        {
          putClientInput: () => {},
          responseChannel: channel,
          apiTransactionTimeoutSeconds: timeoutSeconds,
          logger: () => {},
        },
        jsonBody(TX_ENVELOPE),
        "json",
      );
      await Promise.resolve();
      await Promise.resolve();
      publish(channel);
      return promise;
    };

    const invalid = await runReply((channel) =>
      channel.publish(outputEvent("DecommitInvalid", { headId: null, decommitTx: TX_BYTES, decommitInvalidReason: null })),
    );
    expect(invalid.status).toBe(400);
    expect(invalid.json).toBe("Decommit invalid");

    const failed = await runReply((channel) =>
      channel.publish({
        kind: "ClientMessage",
        message: {
          kind: "CommandFailed",
          clientInput: { kind: "Decommit", decommitTx: TX_BYTES },
          state: null,
        } as ClientMessage,
      }),
    );
    expect(failed.status).toBe(400);
    expect(failed.json).toBe("Decommit failed");

    const drift = 1_500_000_000_000n as NominalDiffTime;
    const unsynced = await runReply((channel) =>
      channel.publish({
        kind: "ClientMessage",
        message: {
          kind: "RejectedInputBecauseUnsynced",
          clientInput: { kind: "Decommit", decommitTx: TX_BYTES },
          drift,
        } as ClientMessage,
      }),
    );
    expect(unsynced.status).toBe(503);
    expect(unsynced.json).toBe(
      "Decommit failed because because node is out of sync with chain, drift: 1.5",
    );

    const stalled = await runReply((channel) =>
      channel.publish({
        kind: "ClientMessage",
        message: {
          kind: "RejectedInputBecauseBroadcastStalled",
          clientInput: { kind: "Decommit", decommitTx: TX_BYTES },
          pendingBroadcasts: 7n,
          stallReason: "BacklogFull",
        } as ClientMessage,
      }),
    );
    expect(stalled.status).toBe(503);
    expect(stalled.json).toBe(
      "Decommit failed because the node's outbound message queue is backed up faster than it can send, 7 messages pending",
    );

    const timeout = await runReply(() => {}, 0);
    expect(timeout.status).toBe(202);
    expect(timeout.json).toEqual({
      tag: "DecommitSubmitted",
      timeout: "Operation timed out after 0 seconds",
    });
  });

  test("DELETE /commits/{txid} recover handler: 200 OK on CommitRecovered, invalid TxId 400, timeout 202", async () => {
    const channel = new ApiReplyChannel();
    const inputs: string[] = [];
    const promise = handleRecoverRequest(
      {
        putClientInput: async (input) => {
          inputs.push(input.kind);
        },
        responseChannel: channel,
        apiTransactionTimeoutSeconds: 5,
        logger: () => {},
      },
      "aa".repeat(32),
    );
    await Promise.resolve();
    await Promise.resolve();
    expect(inputs).toEqual(["Recover"]);
    expect(channel.subscriberCount()).toBe(1);
    channel.publish(outputEvent("CommitRecovered", { headId: null, recoveredUTxO: [], recoveredTxId: TX_BYTES }));
    const ok = await promise;
    expect(ok.status).toBe(200);
    expect(ok.json).toBe("OK");

    const quoted = await handleRecoverRequest(
      {
        putClientInput: () => {},
        responseChannel: new ApiReplyChannel(),
        apiTransactionTimeoutSeconds: 0,
        logger: () => {},
      },
      `"${"bb".repeat(32)}"`,
    );
    expect(quoted.status).toBe(202);
    expect(quoted.json).toEqual({
      tag: "RecoverSubmitted",
      timeout: "Operation timed out after 0 seconds",
    });

    const bad = await handleRecoverRequest(
      {
        putClientInput: () => {},
        responseChannel: new ApiReplyChannel(),
        apiTransactionTimeoutSeconds: 5,
        logger: () => {},
      },
      "not-a-txid",
    );
    expect(bad.status).toBe(400);
    expect(String(bad.json)).toContain("Cannot recover funds. Failed to parse TxId");
  });

  test("ApiReplyChannel mirrors dupTChan: future-only fan-out to every subscriber", async () => {
    const channel = new ApiReplyChannel();
    const subA = channel.subscribe();
    const subB = channel.subscribe();
    expect(channel.subscriberCount()).toBe(2);
    channel.publish(outputEvent("CommitRecovered"));
    const [a, b] = await Promise.all([subA.next(), subB.next()]);
    expect((a as { kind: string }).kind).toBe("Output");
    expect((b as { kind: string }).kind).toBe("Output");
    subA.cancel();
    subB.cancel();
    expect(channel.subscriberCount()).toBe(0);
    const late = channel.subscribe();
    channel.publish(outputEvent("DecommitFinalized"));
    expect((await late.next())?.kind).toBe("Output");
    late.cancel();
  });
});
