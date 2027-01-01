/**
 * Slice 20 — tx Observe (L1 block/tx decode, era-aware Hydra protocol tx classification).
 *
 * Acceptance coverage:
 *  1. every golden observation vector (Init, Deposit, Recover, Increment,
 *     Decrement, Close, Contest, PartialFanout, Fanout, FinalPartialFanout,
 *     NoHeadTx) classifies and every field equals the expected upstream
 *     HeadObservation JSON shape;
 *  2. a non-hydra transaction decodes to NoHeadTx without false positives (and a
 *     deposit-shaped output in a tx spending a head output is not observed as a
 *     deposit);
 *  3. a Dijkstra-era block fixture decodes and classifies (Close parity, Deposit
 *     Dijkstra tx id, and a fanout payout with a Plutus V4 reference script is
 *     rejected instead of silently dropping it).
 *
 * Golden provenance: pinned cardano-scaling/hydra
 * 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0) hydra-tx sources.
 * The slice Research URLs returned 404; the pinned sources were read from the
 * local checkout cache (`hydra-tx/src/Hydra/Tx/{Observe,Init,Deposit,Recover,
 * Increment,Decrement,Close,Contest,Fanout,Utils}.hs`,
 * `hydra-plutus/src/Hydra/Contract/HeadState.hs`).
 *
 * The golden blocks are built deterministically from canonical era classes,
 * serialised, decoded back through the observer's era decoders, and the observed
 * JSON is compared field-for-field to expected values independent of observe.ts.
 * Each observation emits one machine-readable `event=observe_tx ...` line.
 */
import { test, expect } from "bun:test";
import {
  Address,
  ConwayBlock,
  ConwayHeader,
  ConwayHeaderBody,
  ConwayTx,
  ConwayTxBody,
  ConwayTxOut,
  ConwayTxRedeemer,
  ConwayTxWitnessSet,
  ConwayUTxO,
  Credential,
  DijkstraBlock,
  DijkstraHeader,
  DijkstraHeaderBody,
  DijkstraTx,
  DijkstraTxBody,
  DijkstraTxOut,
  DijkstraTxRedeemer,
  DijkstraTxWitnessSet,
  DijkstraUTxO,
  Hash32,
  PoolOperationalCert,
  ProtocolVersion,
  Script,
  ScriptType,
  TxOutRef,
  UTxO,
  Value,
  VrfCert,
} from "@harmoniclabs/cardano-ledger-ts";
import { CborMap } from "@harmoniclabs/cbor";
import {
  Data,
  DataB,
  DataConstr,
  DataI,
  DataList,
  dataFromCbor,
  dataToCbor,
} from "@harmoniclabs/plutus-data";
import { ExBudget } from "@harmoniclabs/plutus-machine";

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
  emptyAccumulatorCommitment,
  emptyAccumulatorHash,
  hydraHeadAddress,
  initialOpenDatum,
} from "../src/tx/init";
import { mkHeadTokenScript, txInToHeadSeed } from "../src/tx/headId";
import { hydraScripts } from "../src/tx/scriptCatalogue";
import {
  closedDatum,
  closeRedeemer,
} from "../src/tx/close";
import { contestRedeemer } from "../src/tx/contest";
import { incrementRedeemer } from "../src/tx/increment";
import { decrementRedeemer, serialiseDataOnChain } from "../src/tx/decrement";
import {
  fanoutRedeemer,
  partialFanoutRedeemer,
  finalPartialFanoutRedeemer,
} from "../src/tx/fanout";
import {
  depositDatum,
  depositRedeemerData,
  txOutRefToData,
} from "../src/tx/commitDatum";
import { depositPeriodFromSeconds, type HeadParameters } from "../src/wire/headTypes";
import {
  decodeBlockTransactions,
  decodeHeadState,
  decodeObservedTx,
  observeHeadTx,
  observeHeadTxWithReason,
  observationToJson,
  isMalformedInit,
  type Network,
  type ObservedTx,
} from "../src/tx/observe";

// ---------------------------------------------------------------------------
// Deterministic fixture
// ---------------------------------------------------------------------------

const NETWORK: Network = "testnet";
const hex = bytesToHex;

const ST_NAME_BYTES = new TextEncoder().encode(HYDRA_HEAD_V2_ASSET_NAME);
const ADA_OVERHEAD = 2_700_000n;

const SEED_REF = new TxOutRef({ id: new Hash32("ca".repeat(32)), index: 1 });
const HEAD_POLICY = mkHeadTokenScript(SEED_REF);
const HEAD_ID = HEAD_POLICY.hash;
const HEAD_ID_HEX = hex(HEAD_ID);

const PARTY_KEYS = [
  { signingKey: generateSigningKey("alice"), seed: "alice" },
  { signingKey: generateSigningKey("bob"), seed: "bob" },
];
const PARTIES = PARTY_KEYS.map((entry) => deriveParty(entry.signingKey));
const PARTICIPANTS = PARTIES.map((party) => OnChainId.fromParty(party));
const PARTICIPANT_HEX = PARTICIPANTS.map((id) => hex(id.bytes));

const HEAD_PARAMS: HeadParameters = {
  contestationPeriod: 10n,
  depositPeriod: depositPeriodFromSeconds(100),
  parties: PARTIES,
};

const HEAD_ADDR = hydraHeadAddress(NETWORK);
const DEPOSIT_ADDR = Address.testnet(
  Credential.script(hydraScripts().catalogue.depositScriptHash),
);
const USER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x21)));
const OTHER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x33)));

const HEAD_REF = new TxOutRef({ id: new Hash32("11".repeat(32)), index: 0 });
const DEPOSIT_INPUT_REF = new TxOutRef({ id: new Hash32("22".repeat(32)), index: 0 });
const WALLET_REF = new TxOutRef({ id: new Hash32("33".repeat(32)), index: 0 });
const CRS_REF = new TxOutRef({ id: new Hash32("44".repeat(32)), index: 0 });

const SIG_A = new Uint8Array(64).fill(0x41);
const SIG_B = new Uint8Array(64).fill(0x42);

function tokensUnderHeadPolicy(): Value {
  const assets = [
    { name: ST_NAME_BYTES, quantity: 1n },
    ...PARTICIPANTS.map((id) => ({ name: id.toAssetName(), quantity: 1n })),
  ];
  return new Value([Value.entry(HEAD_ID_HEX, assets)]);
}

function headOutputValue(): Value {
  return Value.add(tokensUnderHeadPolicy(), Value.lovelaces(ADA_OVERHEAD));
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

function closedDatumValue(args: {
  snapshotNumber: bigint;
  contestationDeadlineMs: bigint;
  contesters: readonly Uint8Array[];
  version?: bigint;
  overhead?: bigint;
}): DataConstr {
  return closedDatum({
    headId: HEAD_ID,
    parties: HEAD_PARAMS.parties,
    contestationPeriodMs: contestationPeriodToChainMs(HEAD_PARAMS.contestationPeriod),
    depositPeriodMs: depositPeriodToChainMs(HEAD_PARAMS.depositPeriod),
    version: args.version ?? 0n,
    snapshotNumber: args.snapshotNumber,
    contesters: args.contesters,
    contestationDeadline: args.contestationDeadlineMs,
    accumulatorCommitment: emptyAccumulatorCommitment(),
    headAdaOverhead: args.overhead ?? ADA_OVERHEAD,
  });
}

function fanoutProgressDatumValue(deadlineMs: bigint): DataConstr {
  return new DataConstr(3n, [
    new DataConstr(0n, [
      new DataB(HEAD_ID),
      new DataList(HEAD_PARAMS.parties.map((party) => partyToChainData(party))),
      new DataI(deadlineMs),
      new DataB(emptyAccumulatorCommitment()),
      new DataI(ADA_OVERHEAD),
    ]),
  ]);
}

function headConwayOut(datum: DataConstr): ConwayTxOut {
  return new ConwayTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum,
  });
}

function utxoFromConway(ref: TxOutRef, out: ConwayTxOut): UTxO {
  return new UTxO({ utxoRef: ref, resolved: out });
}

function conwayHeader(): ConwayHeader {
  const body = new ConwayHeaderBody({
    blockNumber: 1n,
    slot: 42n,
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

function dijkstraHeader(): DijkstraHeader {
  const body = new DijkstraHeaderBody({
    blockNumber: 1n,
    slot: 43n,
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
    protocolVersion: new ProtocolVersion({ major: 12, minor: 0 }),
  });
  return new DijkstraHeader({ body, kesSignature: new Uint8Array(448).fill(8) });
}

interface RedeemerSpec {
  readonly tag: 0 | 1;
  readonly index: number;
  readonly data: Data;
}

interface ConwayTxSpec {
  readonly inputs: readonly TxOutRef[];
  readonly outputs: readonly ConwayTxOut[];
  readonly fee?: bigint;
  readonly ttl?: bigint;
  readonly mint?: Value;
  readonly redeemers?: readonly RedeemerSpec[];
  readonly isScriptValid?: boolean;
}

function makeConwayTx(spec: ConwayTxSpec): ConwayTx {
  const dummy = spec.outputs[0] ?? headConwayOut(openDatum(0n));
  const body = new ConwayTxBody({
    inputs: spec.inputs.map(
      (ref) => new ConwayUTxO({ utxoRef: ref, resolved: dummy }),
    ) as never,
    outputs: spec.outputs as never,
    fee: spec.fee ?? 0n,
    ...(spec.ttl !== undefined ? { ttl: spec.ttl } : {}),
    ...(spec.mint !== undefined ? { mint: spec.mint } : {}),
  });
  const redeemers = spec.redeemers?.map(
    (r) =>
      new ConwayTxRedeemer({
        tag: r.tag as never,
        index: r.index,
        data: r.data,
        execUnits: new ExBudget({ cpu: 1n, mem: 1n }),
      }),
  );
  const witnesses = new ConwayTxWitnessSet(
    redeemers !== undefined && redeemers.length > 0 ? { redeemers } : {},
  );
  return new ConwayTx({
    body,
    witnesses,
    isScriptValid: spec.isScriptValid ?? true,
  } as never);
}

function conwayBlockBytes(txs: readonly ConwayTx[], invalid: number[] = []): Uint8Array {
  const block = new ConwayBlock({
    header: conwayHeader(),
    transactionBodies: txs.map((tx) => tx.body),
    transactionWitnessSets: txs.map((tx) => tx.witnesses),
    auxiliaryDataSet: {},
    invalidTransactions: invalid,
  });
  return new Uint8Array(block.toCborBytes());
}

function observeConwayFixture(
  tx: ConwayTx,
  utxo: UTxO[],
  options: { invalid?: number[] } = {},
): { observedTx: ObservedTx; observation: ReturnType<typeof observeHeadTx>; result: ReturnType<typeof observeHeadTxWithReason> } {
  const bytes = conwayBlockBytes([tx], options.invalid ?? []);
  const decoded = decodeBlockTransactions(bytes);
  expect(decoded.era).toBe("conway");
  expect(decoded.transactions.length).toBe(1);
  const observedTx = decoded.transactions[0]!;
  expect(hex(observedTx.txId)).toBe(hex(tx.body.hash.toBuffer()));
  const result = observeHeadTxWithReason(NETWORK, utxo, observedTx);
  return { observedTx, observation: result.observation, result };
}

// Expected JSON helpers independent of observe.ts ---------------------------

function expectedValueJson(value: Value): Record<string, unknown> {
  const out: Record<string, unknown> = { lovelace: Number(value.lovelaces) };
  for (const entry of value) {
    const policy =
      typeof entry.policy === "string"
        ? entry.policy.toLowerCase()
        : bytesToHex(new Uint8Array((entry.policy as { toBuffer: () => Uint8Array }).toBuffer()));
    if (policy === "") continue;
    const assets: Record<string, number> = {};
    for (const asset of entry.assets) {
      if (asset.quantity === 0n) continue;
      assets[hex(asset.name)] = Number(asset.quantity);
    }
    out[policy] = assets;
  }
  return out;
}

function expectedPlainOutJson(address: Address, value: Value): Record<string, unknown> {
  return {
    address: address.toString(),
    datum: null,
    datumhash: null,
    inlineDatum: null,
    inlineDatumRaw: null,
    referenceScript: null,
    value: expectedValueJson(value),
  };
}

function expectedUtxoJson(
  entries: Array<{ ref: TxOutRef; address: Address; value: Value }>,
): Record<string, unknown> {
  const sorted = [...entries].sort((a, b) => TxOutRef.sort(a.ref, b.ref));
  const out: Record<string, unknown> = {};
  for (const entry of sorted) {
    out[`${entry.ref.id.toString().toLowerCase()}#${entry.ref.index}`] = expectedPlainOutJson(
      entry.address,
      entry.value,
    );
  }
  return out;
}

function expectedSigJson(sigs: readonly Uint8Array[]): { multiSignature: string[] } {
  return { multiSignature: sigs.map(hex) };
}

/** Haskell aeson UTCTime: ISO-8601 UTC with trailing fractional zeros trimmed. */
function expectedIso(ms: bigint): string {
  const iso = new Date(Number(ms)).toISOString();
  const withoutZ = iso.slice(0, -1);
  const dot = withoutZ.indexOf(".");
  if (dot < 0) return `${withoutZ}Z`;
  const fraction = withoutZ.slice(dot + 1).replace(/0+$/, "");
  return fraction.length === 0
    ? `${withoutZ.slice(0, dot)}Z`
    : `${withoutZ.slice(0, dot + 1)}${fraction}Z`;
}

function txOutIdHex(tx: ConwayTx): string {
  return hex(tx.body.hash.toBuffer());
}

// ---------------------------------------------------------------------------
// 1. Init golden observation vector
// ---------------------------------------------------------------------------

test("Init golden vector: Conway block decodes and classifies head opening with fields equal expected", () => {
  const headOut = new ConwayTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: openDatum(0n),
  });
  const tx = makeConwayTx({
    inputs: [SEED_REF],
    outputs: [headOut],
    mint: tokensUnderHeadPolicy(),
  });
  const decoded = decodeBlockTransactions(conwayBlockBytes([tx]));
  expect(decoded.era).toBe("conway");
  expect(decoded.slot).toBe(42n);
  expect(decoded.blockNumber).toBe(1n);
  const observedTx = decoded.transactions[0]!;
  expect(hex(observedTx.txId)).toBe(txOutIdHex(tx));

  // Direct `decodeObservedTx` (individual Conway tx bytes) produces the same view.
  const direct = decodeObservedTx(tx.toCborBytes(), "conway");
  expect(observationToJson(observeHeadTx(NETWORK, [utxoFromConway(SEED_REF, headOut)], direct))).toEqual(
    observationToJson(observeHeadTx(NETWORK, [], observedTx)),
  );

  const result = observeHeadTxWithReason(NETWORK, [], observedTx);
  expect(result.notAnInitReason).toBeNull();
  expect(result.observation.tag).toBe("Init");
  if (result.observation.tag !== "Init") throw new Error("expected Init");

  const expected = {
    tag: "Init",
    headId: HEAD_ID_HEX,
    headSeed: hex(txInToHeadSeed(SEED_REF)),
    headParameters: {
      contestationPeriod: 10,
      depositPeriod: 100,
      parties: PARTIES.map((party) => ({ vkey: party.vkey })),
    },
    participants: [...PARTICIPANT_HEX].sort(),
  };
  expect(observationToJson(result.observation)).toEqual(expected);
  expect(result.observation.headId).toEqual(HEAD_ID);
  expect(result.observation.participants.map((p) => hex(p.bytes))).toEqual(
    [...PARTICIPANT_HEX].sort(),
  );
});

test("Init malformed datum reports NotAnInitReason but still observes fallback", () => {
  // version = 1 on an otherwise honest init-shaped mint (only Init sees minted ST)
  const headOut = new ConwayTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: openDatum(1n),
  });
  const tx = makeConwayTx({
    inputs: [SEED_REF],
    outputs: [headOut],
    mint: tokensUnderHeadPolicy(),
  });
  const { result } = observeConwayFixture(tx, []);
  expect(result.observation.tag).toBe("NoHeadTx");
  expect(result.notAnInitReason).toBe("InvalidInitialVersion");
  expect(isMalformedInit(result.notAnInitReason!)).toBe(true);
});

test("decodeHeadState parses Final/FanoutProgress; first parseable non-Open head datum blocks Init (NotAHeadDatum)", () => {
  expect(decodeHeadState(new DataConstr(2n, []))?.kind).toBe("Final");
  expect(decodeHeadState(new DataConstr(2n, [new DataI(0n)]))).toBeNull();

  const progressDatum = fanoutProgressDatumValue(1_900_000_000_000n);
  const parsedProgress = decodeHeadState(progressDatum);
  expect(parsedProgress?.kind).toBe("FanoutProgress");
  if (parsedProgress?.kind !== "FanoutProgress") throw new Error("expected FanoutProgress");
  expect(parsedProgress.headId).toEqual(HEAD_ID);
  expect(parsedProgress.parties.length).toBe(HEAD_PARAMS.parties.length);
  expect(parsedProgress.contestationDeadlineMs).toBe(1_900_000_000_000n);
  expect(parsedProgress.accumulatorCommitment).toEqual(emptyAccumulatorCommitment());
  expect(parsedProgress.headAdaOverhead).toBe(ADA_OVERHEAD);
  expect(decodeHeadState(new DataConstr(3n, [new DataConstr(0n, [new DataB(HEAD_ID)])]))).toBeNull();

  // Haskell findFirst stops at output 0 because Constr 3 parses as HeadState.State;
  // its kind is not Open, so Init returns NotAHeadDatum instead of scanning on to output 1.
  const progressOut = new ConwayTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: progressDatum,
  });
  const validOpenLater = new ConwayTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: openDatum(0n),
  });
  const multiOutTx = makeConwayTx({
    inputs: [SEED_REF],
    outputs: [progressOut, validOpenLater],
    mint: tokensUnderHeadPolicy(),
  });
  const { observation, result: multiResult } = observeConwayFixture(multiOutTx, []);
  expect(observation.tag).toBe("NoHeadTx");
  expect(multiResult.notAnInitReason).toBeNull();
});

// ---------------------------------------------------------------------------
// Shared deposit/output fixture
// ---------------------------------------------------------------------------

const COMMIT_A_REF = new TxOutRef({ id: new Hash32("a1".repeat(32)), index: 0 });
const COMMIT_B_REF = new TxOutRef({ id: new Hash32("b2".repeat(32)), index: 3 });
const COMMIT_A_OUT = new ConwayTxOut({
  address: USER_ADDR,
  value: Value.lovelaces(2_000_000n),
});
const COMMIT_B_OUT = new ConwayTxOut({
  address: OTHER_ADDR,
  value: Value.add(
    Value.lovelaces(1_500_000n),
    Value.singleAsset("5c".repeat(28), new Uint8Array([0xab, 0xcd]), 7n),
  ),
});

function makeCommit(ref: TxOutRef, out: ConwayTxOut) {
  // Corrected on-chain preSerializedOutput: ledger `serialiseData` definite maps
  // (slice 19 MEMORY correction; matches Haskell `serialise . toData` / hashTxOuts).
  const preSerializedOutput = new Uint8Array(serialiseDataOnChain(out.toData("v2")));
  const commitData = new DataConstr(0n, [
    txOutRefToData(ref),
    new DataB(new Uint8Array(preSerializedOutput)),
  ]);
  return {
    utxoRef: ref,
    key: `${ref.id.toString().toLowerCase()}#${ref.index}`,
    preSerializedOutput,
    commitData,
  };
}

const COMMITS = [makeCommit(COMMIT_A_REF, COMMIT_A_OUT), makeCommit(COMMIT_B_REF, COMMIT_B_OUT)];
const DEPOSIT_DEADLINE_MS = 1_700_000_000_000n;
const DEPOSIT_DATUM = depositDatum({
  headId: HEAD_ID,
  deadline: DEPOSIT_DEADLINE_MS,
  commits: COMMITS,
});
const DEPOSITED_TOTAL = Value.add(COMMIT_A_OUT.value, COMMIT_B_OUT.value);
const DEPOSIT_OUT = new ConwayTxOut({
  address: DEPOSIT_ADDR,
  value: DEPOSITED_TOTAL,
  datum: DEPOSIT_DATUM,
});

function expectedDepositedJson(): Record<string, unknown> {
  return expectedUtxoJson([
    { ref: COMMIT_A_REF, address: USER_ADDR, value: COMMIT_A_OUT.value },
    { ref: COMMIT_B_REF, address: OTHER_ADDR, value: COMMIT_B_OUT.value },
  ]);
}

function hash32(fill: number): Uint8Array {
  return new Uint8Array(32).fill(fill);
}

function payoutOut(address: Address, value: Value): ConwayTxOut {
  return new ConwayTxOut({ address, value });
}

// ---------------------------------------------------------------------------
// 2. Deposit golden observation vector
// ---------------------------------------------------------------------------

test("Deposit golden vector: deposit output at index 0, deadline POSIX ms, created from TTL", () => {
  const change = new ConwayTxOut({ address: USER_ADDR, value: Value.lovelaces(5_000_000n) });
  const tx = makeConwayTx({
    inputs: [WALLET_REF],
    outputs: [DEPOSIT_OUT, change],
    ttl: 250n,
  });
  const ctx = [utxoFromConway(WALLET_REF, new ConwayTxOut({ address: USER_ADDR, value: Value.lovelaces(10_000_000n) }))];
  const { observation, result } = observeConwayFixture(tx, ctx);
  expect(result.notAnInitReason).toBeNull();
  expect(observation.tag).toBe("Deposit");
  if (observation.tag !== "Deposit") throw new Error("expected Deposit");

  expect(observationToJson(observation)).toEqual({
    tag: "Deposit",
    headId: HEAD_ID_HEX,
    depositTxId: txOutIdHex(tx),
    deposited: expectedDepositedJson(),
    created: 250,
    deadline: expectedIso(DEPOSIT_DEADLINE_MS),
  });
  expect(observation.created).toBe(250n);
  expect(observation.deadline).toBe(DEPOSIT_DEADLINE_MS);
  expect(observation.depositTxId).toEqual(hexToBytes(txOutIdHex(tx)));
});

test("Deposit is not observed for a deposit-shaped output when the tx spends a head output", () => {
  const headIn = headConwayOut(openDatum(0n));
  const tx = makeConwayTx({
    inputs: [HEAD_REF],
    outputs: [DEPOSIT_OUT],
    ttl: 250n,
  });
  const ctx = [utxoFromConway(HEAD_REF, headIn)];
  const { result } = observeConwayFixture(tx, ctx);
  // No redeemers on the head input -> no head fallback matches; deposit observer
  // must be skipped because the tx spends a head output.
  expect(result.observation.tag).toBe("NoHeadTx");
  expect(result.notAnInitReason).toBeNull();
});

// ---------------------------------------------------------------------------
// 3. Increment golden observation vector
// ---------------------------------------------------------------------------

test("Increment golden vector: Open -> Open version bump and deposit observation", () => {
  const headOld = headConwayOut(openDatum(0n));
  const redeemer = incrementRedeemer({
    signatures: [SIG_A],
    snapshotNumber: 1n,
    increment: DEPOSIT_INPUT_REF,
    appliedAccumulatorHash: hash32(0xaa),
    decommitOutputsHash: hash32(0xbb),
  });
  const newHead = headConwayOut(openDatum(1n));
  const tx = makeConwayTx({
    inputs: [HEAD_REF, DEPOSIT_INPUT_REF],
    outputs: [newHead],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
  const ctx = [
    utxoFromConway(HEAD_REF, headOld),
    utxoFromConway(DEPOSIT_INPUT_REF, DEPOSIT_OUT),
  ];
  const { observation, result } = observeConwayFixture(tx, ctx);
  expect(result.notAnInitReason).toBeNull();
  expect(observation.tag).toBe("Increment");
  if (observation.tag !== "Increment") throw new Error("expected Increment");

  expect(observationToJson(observation)).toEqual({
    tag: "Increment",
    headId: HEAD_ID_HEX,
    newVersion: 1,
    depositTxId: hex(DEPOSIT_INPUT_REF.id.toBuffer()),
    deposited: expectedDepositedJson(),
    snapshotNumber: 1,
    signatures: expectedSigJson([SIG_A]),
  });
  expect(observation.newVersion).toBe(1n);
  expect(observation.depositTxId).toEqual(hexToBytes(hex(DEPOSIT_INPUT_REF.id.toBuffer())));
});

// ---------------------------------------------------------------------------
// 4. Decrement golden observation vector
// ---------------------------------------------------------------------------

test("Decrement golden vector: Open -> Open version bump and decommit payouts at offset 1", () => {
  const headOld = headConwayOut(openDatum(0n));
  const redeemer = decrementRedeemer({
    signatures: [SIG_A, SIG_B],
    snapshotNumber: 2n,
    numberOfDecommitOutputs: 2n,
    appliedAccumulatorHash: hash32(0xcc),
    commitOutputsHash: hash32(0xdd),
  });
  const newHead = headConwayOut(openDatum(1n));
  const payoutA = payoutOut(USER_ADDR, Value.lovelaces(1_800_000n));
  const payoutB = payoutOut(OTHER_ADDR, Value.lovelaces(900_000n));
  const tx = makeConwayTx({
    inputs: [HEAD_REF],
    outputs: [newHead, payoutA, payoutB],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
  const ctx = [utxoFromConway(HEAD_REF, headOld)];
  const { observation } = observeConwayFixture(tx, ctx);
  expect(observation.tag).toBe("Decrement");
  if (observation.tag !== "Decrement") throw new Error("expected Decrement");

  const txId = new Hash32(tx.body.hash.toBuffer());
  expect(observationToJson(observation)).toEqual({
    tag: "Decrement",
    headId: HEAD_ID_HEX,
    newVersion: 1,
    distributedUTxO: expectedUtxoJson([
      { ref: new TxOutRef({ id: txId, index: 1 }), address: USER_ADDR, value: payoutA.value },
      { ref: new TxOutRef({ id: txId, index: 2 }), address: OTHER_ADDR, value: payoutB.value },
    ]),
    snapshotNumber: 2,
    signatures: expectedSigJson([SIG_A, SIG_B]),
  });
});

// ---------------------------------------------------------------------------
// 5. Close golden observation vector
// ---------------------------------------------------------------------------

const CLOSE_DEADLINE_MS = 1_900_000_000_000n;

test("Close golden vector: Open -> Closed with snapshot and deadline", () => {
  const headOld = headConwayOut(openDatum(0n));
  const closed = closedDatumValue({
    snapshotNumber: 3n,
    contestationDeadlineMs: CLOSE_DEADLINE_MS,
    contesters: [new Uint8Array(28).fill(0x66)],
  });
  const newHead = new ConwayTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: closed,
  });
  const redeemer = closeRedeemer("CloseUsed", {
    signatures: [SIG_A, SIG_B],
    accumulatorHash: hash32(0x11),
    appliedAccumulatorHash: hash32(0x22),
    decommitOutputsHash: hash32(0x33),
    commitOutputsHash: hash32(0x44),
  });
  const tx = makeConwayTx({
    inputs: [HEAD_REF],
    outputs: [newHead],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
  const { observation } = observeConwayFixture(tx, [utxoFromConway(HEAD_REF, headOld)]);
  expect(observation.tag).toBe("Close");
  if (observation.tag !== "Close") throw new Error("expected Close");

  expect(observationToJson(observation)).toEqual({
    tag: "Close",
    headId: HEAD_ID_HEX,
    snapshotNumber: 3,
    contestationDeadline: expectedIso(CLOSE_DEADLINE_MS),
    signatures: expectedSigJson([SIG_A, SIG_B]),
  });
});

test("CloseInitial redeemer yields an empty multisignature", () => {
  const headOld = headConwayOut(openDatum(0n));
  const closed = closedDatumValue({
    snapshotNumber: 0n,
    contestationDeadlineMs: CLOSE_DEADLINE_MS,
    contesters: [],
  });
  const newHead = new ConwayTxOut({ address: HEAD_ADDR, value: headOutputValue(), datum: closed });
  const tx = makeConwayTx({
    inputs: [HEAD_REF],
    outputs: [newHead],
    redeemers: [{ tag: 0, index: 0, data: closeRedeemer("CloseInitial") }],
  });
  const { observation } = observeConwayFixture(tx, [utxoFromConway(HEAD_REF, headOld)]);
  expect(observation.tag).toBe("Close");
  if (observation.tag !== "Close") throw new Error("expected Close");
  expect(observation.signatures.signatures).toEqual([]);
  expect((observationToJson(observation) as { signatures: unknown }).signatures).toEqual({ multiSignature: [] });
});

// ---------------------------------------------------------------------------
// 6. Contest golden observation vector
// ---------------------------------------------------------------------------

const CONTEST_DEADLINE_MS = 1_950_000_000_000n;

test("Contest golden vector: Closed -> Closed with new snapshot, deadline and contesters", () => {
  const oldClosed = closedDatumValue({
    snapshotNumber: 1n,
    contestationDeadlineMs: 1_800_000_000_000n,
    contesters: [],
  });
  const headOld = new ConwayTxOut({ address: HEAD_ADDR, value: headOutputValue(), datum: oldClosed });
  const pkA = new Uint8Array(28).fill(0x66);
  const pkB = new Uint8Array(28).fill(0x77);
  const newClosed = closedDatumValue({
    snapshotNumber: 4n,
    contestationDeadlineMs: CONTEST_DEADLINE_MS,
    contesters: [pkA, pkB],
  });
  const newHead = new ConwayTxOut({ address: HEAD_ADDR, value: headOutputValue(), datum: newClosed });
  const redeemer = contestRedeemer("ContestUsed", {
    signatures: [SIG_A],
    accumulatorHash: hash32(0x51),
    appliedAccumulatorHash: hash32(0x52),
    decommitOutputsHash: hash32(0x53),
    commitOutputsHash: hash32(0x54),
  });
  const tx = makeConwayTx({
    inputs: [HEAD_REF],
    outputs: [newHead],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
  const { observation } = observeConwayFixture(tx, [utxoFromConway(HEAD_REF, headOld)]);
  expect(observation.tag).toBe("Contest");
  if (observation.tag !== "Contest") throw new Error("expected Contest");

  expect(observationToJson(observation)).toEqual({
    tag: "Contest",
    headId: HEAD_ID_HEX,
    snapshotNumber: 4,
    contestationDeadline: expectedIso(CONTEST_DEADLINE_MS),
    contesters: [
      { keyHash: hex(pkA), tag: "PubKeyHash" },
      { keyHash: hex(pkB), tag: "PubKeyHash" },
    ],
    signatures: expectedSigJson([SIG_A]),
  });
});

// ---------------------------------------------------------------------------
// 7. Fanout / PartialFanout / FinalPartialFanout golden observation vectors
// ---------------------------------------------------------------------------

test("Fanout golden vector: redeemers counts payouts from output index 0", () => {
  const headOld = new ConwayTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: closedDatumValue({
      snapshotNumber: 5n,
      contestationDeadlineMs: CLOSE_DEADLINE_MS,
      contesters: [],
    }),
  });
  const payoutA = payoutOut(USER_ADDR, Value.lovelaces(1_200_000n));
  const payoutB = payoutOut(OTHER_ADDR, Value.lovelaces(2_300_000n));
  const redeemer = fanoutRedeemer({
    numberOfFanoutOutputs: 2n,
    proof: new Uint8Array(emptyAccumulatorCommitment()),
    crsRef: CRS_REF,
  });
  const tx = makeConwayTx({
    inputs: [HEAD_REF],
    outputs: [payoutA, payoutB],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
  const { observation } = observeConwayFixture(tx, [utxoFromConway(HEAD_REF, headOld)]);
  expect(observation.tag).toBe("Fanout");
  if (observation.tag !== "Fanout") throw new Error("expected Fanout");

  const txId = new Hash32(tx.body.hash.toBuffer());
  expect(observationToJson(observation)).toEqual({
    tag: "Fanout",
    headId: HEAD_ID_HEX,
    fanoutUTxO: expectedUtxoJson([
      { ref: new TxOutRef({ id: txId, index: 0 }), address: USER_ADDR, value: payoutA.value },
      { ref: new TxOutRef({ id: txId, index: 1 }), address: OTHER_ADDR, value: payoutB.value },
    ]),
  });
});

test("PartialFanout golden vector: continuing head output at 0, payouts from index 1", () => {
  const headOld = new ConwayTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: closedDatumValue({
      snapshotNumber: 5n,
      contestationDeadlineMs: CLOSE_DEADLINE_MS,
      contesters: [],
    }),
  });
  const progressDatum = closedDatumValue({
    snapshotNumber: 5n,
    contestationDeadlineMs: CLOSE_DEADLINE_MS,
    contesters: [],
  });
  const continuing = new ConwayTxOut({ address: HEAD_ADDR, value: headOutputValue(), datum: progressDatum });
  const payout = payoutOut(USER_ADDR, Value.lovelaces(1_100_000n));
  const redeemer = partialFanoutRedeemer({
    numberOfPartialOutputs: 1n,
    crsRef: CRS_REF,
  });
  const tx = makeConwayTx({
    inputs: [HEAD_REF],
    outputs: [continuing, payout],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
  const { observation } = observeConwayFixture(tx, [utxoFromConway(HEAD_REF, headOld)]);
  expect(observation.tag).toBe("PartialFanout");
  if (observation.tag !== "PartialFanout") throw new Error("expected PartialFanout");

  const txId = new Hash32(tx.body.hash.toBuffer());
  expect(observationToJson(observation)).toEqual({
    tag: "PartialFanout",
    headId: HEAD_ID_HEX,
    distributedOutputs: expectedUtxoJson([
      { ref: new TxOutRef({ id: txId, index: 1 }), address: USER_ADDR, value: payout.value },
    ]),
  });
});

test("FinalPartialFanout golden vector: no continuing head output, payouts from index 0", () => {
  const headOld = new ConwayTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: closedDatumValue({
      snapshotNumber: 6n,
      contestationDeadlineMs: CLOSE_DEADLINE_MS,
      contesters: [],
    }),
  });
  const payoutA = payoutOut(USER_ADDR, Value.lovelaces(700_000n));
  const payoutB = payoutOut(OTHER_ADDR, Value.lovelaces(800_000n));
  const redeemer = finalPartialFanoutRedeemer({
    numberOfPartialOutputs: 2n,
    proof: new Uint8Array(emptyAccumulatorCommitment()),
    crsRef: CRS_REF,
  });
  const tx = makeConwayTx({
    inputs: [HEAD_REF],
    outputs: [payoutA, payoutB],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
  const { observation } = observeConwayFixture(tx, [utxoFromConway(HEAD_REF, headOld)]);
  expect(observation.tag).toBe("FinalPartialFanout");
  if (observation.tag !== "FinalPartialFanout") throw new Error("expected FinalPartialFanout");

  const txId = new Hash32(tx.body.hash.toBuffer());
  expect(observationToJson(observation)).toEqual({
    tag: "FinalPartialFanout",
    headId: HEAD_ID_HEX,
    fanoutUTxO: expectedUtxoJson([
      { ref: new TxOutRef({ id: txId, index: 0 }), address: USER_ADDR, value: payoutA.value },
      { ref: new TxOutRef({ id: txId, index: 1 }), address: OTHER_ADDR, value: payoutB.value },
    ]),
  });
});

// ---------------------------------------------------------------------------
// 8. Recover golden observation vector
// ---------------------------------------------------------------------------

test("Recover golden vector: deposit Recover redeemer and outputs present", () => {
  const tx = makeConwayTx({
    inputs: [DEPOSIT_INPUT_REF],
    outputs: [
      payoutOut(USER_ADDR, COMMIT_A_OUT.value),
      payoutOut(OTHER_ADDR, COMMIT_B_OUT.value),
    ],
    redeemers: [{ tag: 0, index: 0, data: depositRedeemerData({ kind: "recover", count: 2n }) }],
  });
  const ctx = [utxoFromConway(DEPOSIT_INPUT_REF, DEPOSIT_OUT)];
  const { observation } = observeConwayFixture(tx, ctx);
  expect(observation.tag).toBe("Recover");
  if (observation.tag !== "Recover") throw new Error("expected Recover");

  expect(observationToJson(observation)).toEqual({
    tag: "Recover",
    headId: HEAD_ID_HEX,
    recoveredTxId: hex(DEPOSIT_INPUT_REF.id.toBuffer()),
    recoveredUTxO: expectedDepositedJson(),
  });
});

test("Recover is not observed when the Claim redeemer is used or a deposit output is missing", () => {
  const claimTx = makeConwayTx({
    inputs: [DEPOSIT_INPUT_REF],
    outputs: [
      payoutOut(USER_ADDR, COMMIT_A_OUT.value),
      payoutOut(OTHER_ADDR, COMMIT_B_OUT.value),
    ],
    redeemers: [{ tag: 0, index: 0, data: depositRedeemerData({ kind: "claim" }) }],
  });
  const { observation: claimObs } = observeConwayFixture(claimTx, [
    utxoFromConway(DEPOSIT_INPUT_REF, DEPOSIT_OUT),
  ]);
  expect(claimObs.tag).toBe("NoHeadTx");

  const missingTx = makeConwayTx({
    inputs: [DEPOSIT_INPUT_REF],
    outputs: [payoutOut(USER_ADDR, COMMIT_A_OUT.value)],
    redeemers: [{ tag: 0, index: 0, data: depositRedeemerData({ kind: "recover", count: 2n }) }],
  });
  const { observation: missingObs } = observeConwayFixture(missingTx, [
    utxoFromConway(DEPOSIT_INPUT_REF, DEPOSIT_OUT),
  ]);
  expect(missingObs.tag).toBe("NoHeadTx");
});

// ---------------------------------------------------------------------------
// 9. NoHeadTx golden vector / non-hydra transaction / phase-2 invalid
// ---------------------------------------------------------------------------

test("non-hydra payment transaction decodes to NoHeadTx with no reason", () => {
  const tx = makeConwayTx({
    inputs: [WALLET_REF],
    outputs: [payoutOut(USER_ADDR, Value.lovelaces(1_500_000n))],
  });
  const ctx = [utxoFromConway(WALLET_REF, payoutOut(OTHER_ADDR, Value.lovelaces(2_000_000n)))];
  const { observation, result } = observeConwayFixture(tx, ctx);
  expect(result.notAnInitReason).toBeNull();
  expect(observation.tag).toBe("NoHeadTx");
  expect(observationToJson(observation)).toEqual({ tag: "NoHeadTx" });
});

test("phase-2-invalid transaction is NoHeadTx even when it looks like a valid init", () => {
  const headOut = new ConwayTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: openDatum(0n),
  });
  const tx = makeConwayTx({
    inputs: [SEED_REF],
    outputs: [headOut],
    mint: tokensUnderHeadPolicy(),
  });
  const bytes = conwayBlockBytes([tx], [0]);
  const decoded = decodeBlockTransactions(bytes);
  expect(decoded.era).toBe("conway");
  const observedTx = decoded.transactions[0]!;
  expect(observedTx.isScriptValid).toBe(false);
  const result = observeHeadTxWithReason(NETWORK, [], observedTx);
  expect(result.observation.tag).toBe("NoHeadTx");
  expect(result.notAnInitReason).toBeNull();
});

// ---------------------------------------------------------------------------
// Dijkstra-era fixtures (acceptance 3)
// ---------------------------------------------------------------------------

interface DijkstraTxSpec {
  readonly inputs: readonly TxOutRef[];
  readonly outputs: readonly DijkstraTxOut[];
  readonly fee?: bigint;
  readonly ttl?: bigint;
  readonly mint?: Value;
  readonly redeemers?: readonly RedeemerSpec[];
  readonly isScriptValid?: boolean;
}

function makeDijkstraTx(spec: DijkstraTxSpec): DijkstraTx {
  const dummy = spec.outputs[0] ?? new DijkstraTxOut({
    address: USER_ADDR,
    value: Value.lovelaces(1_000_000n),
  });
  const body = new DijkstraTxBody({
    inputs: spec.inputs.map(
      (ref) => new DijkstraUTxO({ utxoRef: ref, resolved: dummy }),
    ) as never,
    outputs: spec.outputs as never,
    fee: spec.fee ?? 0n,
    ...(spec.ttl !== undefined ? { ttl: spec.ttl } : {}),
    ...(spec.mint !== undefined ? { mint: spec.mint } : {}),
  });
  let witnesses: DijkstraTxWitnessSet;
  if (spec.redeemers !== undefined && spec.redeemers.length > 0) {
    const redeemers = spec.redeemers.map(
      (r) =>
        new DijkstraTxRedeemer({
          tag: r.tag as never,
          index: r.index,
          data: r.data,
          execUnits: new ExBudget({ cpu: 1n, mem: 1n }),
        }),
    );
    // Dijkstra protocol v12 encodes redeemers as a CBOR map; the library's
    // constructed witness encoder defaults to list form unless sourceFields[5]
    // carries the map field (decoded Dijkstra txs preserve their source field).
    const map = new CborMap(redeemers.map((r) => r.toCborMapEntry()));
    const sourceFields = new Array(9).fill(undefined);
    sourceFields[5] = map;
    witnesses = new DijkstraTxWitnessSet(
      { redeemers },
      undefined,
      undefined,
      sourceFields as never,
    );
  } else {
    witnesses = new DijkstraTxWitnessSet({});
  }
  return new DijkstraTx({
    body,
    witnesses,
    isScriptValid: spec.isScriptValid ?? true,
  } as never);
}

function dijkstraBlockBytes(txs: readonly DijkstraTx[]): Uint8Array {
  const block = new DijkstraBlock({
    header: dijkstraHeader(),
    transactions: txs as never,
    leiosCertificate: null,
    perasCertificate: null,
  } as never);
  return new Uint8Array(block.toCborBytes());
}

function utxoFromDijkstra(ref: TxOutRef, out: DijkstraTxOut): UTxO {
  return new UTxO({ utxoRef: ref, resolved: out });
}

function dijkstraHeadOut(datum: DataConstr): DijkstraTxOut {
  return new DijkstraTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum,
  });
}

test("Dijkstra block fixture: Close decodes, classifies and preserves the Conway observation", () => {
  const headOld = dijkstraHeadOut(openDatum(0n));
  const newClosed = closedDatumValue({
    snapshotNumber: 7n,
    contestationDeadlineMs: CLOSE_DEADLINE_MS,
    contesters: [new Uint8Array(28).fill(0x66)],
  });
  const newHead = new DijkstraTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: newClosed,
  });
  const redeemer = closeRedeemer("CloseAny", {
    signatures: [SIG_A, SIG_B],
    accumulatorHash: hash32(0x11),
    appliedAccumulatorHash: hash32(0x22),
    decommitOutputsHash: hash32(0x33),
    commitOutputsHash: hash32(0x44),
  });
  const dtx = makeDijkstraTx({
    inputs: [HEAD_REF],
    outputs: [newHead],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
  const blockBytes = dijkstraBlockBytes([dtx]);
  const decoded = decodeBlockTransactions(blockBytes);
  expect(decoded.era).toBe("dijkstra");
  expect(decoded.slot).toBe(43n);
  expect(decoded.blockNumber).toBe(1n);
  expect(decoded.transactions.length).toBe(1);
  const observedTx = decoded.transactions[0]!;
  const rawBlock = DijkstraBlock.fromCbor(blockBytes);
  const expectedTxId = hex(rawBlock.transactions[0]!.hashTx());
  expect(hex(observedTx.txId)).toBe(expectedTxId);
  expect(expectedTxId).not.toBe(hex(dtx.body.hash.toBuffer()));

  const expected = {
    tag: "Close",
    headId: HEAD_ID_HEX,
    snapshotNumber: 7,
    contestationDeadline: expectedIso(CLOSE_DEADLINE_MS),
    signatures: expectedSigJson([SIG_A, SIG_B]),
  };
  const ctx = [utxoFromDijkstra(HEAD_REF, headOld)];
  const observation = observeHeadTx(NETWORK, ctx, observedTx);
  expect(observation.tag).toBe("Close");
  expect(observationToJson(observation)).toEqual(expected);

  // Individual Dijkstra tx decode (mempool 3-element form) classifies the same.
  const directTx = decodeObservedTx(dtx.toCborBytes(), "dijkstra");
  expect(hex(directTx.txId)).toBe(expectedTxId);
  expect(observationToJson(observeHeadTx(NETWORK, ctx, directTx))).toEqual(expected);
});

test("Dijkstra block fixture: Deposit uses the Dijkstra block-format tx id", () => {
  const depositDijkstraOut = new DijkstraTxOut({
    address: DEPOSIT_ADDR,
    value: DEPOSITED_TOTAL,
    datum: DEPOSIT_DATUM,
  });
  const dtx = makeDijkstraTx({
    inputs: [WALLET_REF],
    outputs: [depositDijkstraOut],
    ttl: 251n,
  });
  const blockBytes = dijkstraBlockBytes([dtx]);
  const decoded = decodeBlockTransactions(blockBytes);
  expect(decoded.era).toBe("dijkstra");
  const observedTx = decoded.transactions[0]!;
  const rawBlock = DijkstraBlock.fromCbor(blockBytes);
  const expectedTxId = hex(rawBlock.transactions[0]!.hashTx());
  expect(hex(observedTx.txId)).toBe(expectedTxId);
  expect(expectedTxId).not.toBe(hex(dtx.body.hash.toBuffer()));

  const observation = observeHeadTx(NETWORK, [], observedTx);
  expect(observation.tag).toBe("Deposit");
  if (observation.tag !== "Deposit") throw new Error("expected Deposit");
  expect(observationToJson(observation)).toEqual({
    tag: "Deposit",
    headId: HEAD_ID_HEX,
    depositTxId: expectedTxId,
    deposited: expectedDepositedJson(),
    created: 251,
    deadline: expectedIso(DEPOSIT_DEADLINE_MS),
  });
  expect(hex(observation.depositTxId)).toBe(expectedTxId);
  expect(hex(observation.depositTxId)).not.toBe(hex(dtx.body.hash.toBuffer()));
});

test("Dijkstra block fixture: fanout payout carrying a Plutus V4 reference script is rejected", () => {
  const headOld = dijkstraHeadOut(
    closedDatumValue({
      snapshotNumber: 8n,
      contestationDeadlineMs: CLOSE_DEADLINE_MS,
      contesters: [],
    }),
  );
  const redeemer = fanoutRedeemer({
    numberOfFanoutOutputs: 1n,
    proof: new Uint8Array(emptyAccumulatorCommitment()),
    crsRef: CRS_REF,
  });
  const v4Script = Script.plutusV4(new Uint8Array([0xde, 0xad, 0xbe, 0xef]));
  const payout = new DijkstraTxOut({
    address: USER_ADDR,
    value: Value.lovelaces(1_000_000n),
    refScript: v4Script,
  });
  const dtx = makeDijkstraTx({
    inputs: [HEAD_REF],
    outputs: [payout],
    redeemers: [{ tag: 0, index: 0, data: redeemer }],
  });
  const blockBytes = dijkstraBlockBytes([dtx]);
  const decoded = decodeBlockTransactions(blockBytes);
  expect(decoded.era).toBe("dijkstra");
  const observedTx = decoded.transactions[0]!;
  expect(observedTx.outputs[0]!.refScript?.type).toBe(ScriptType.PlutusV4);
  const ctx = [utxoFromDijkstra(HEAD_REF, headOld)];
  const result = observeHeadTxWithReason(NETWORK, ctx, observedTx);
  expect(result.observation.tag).toBe("NoHeadTx");
  expect(result.notAnInitReason).toBeNull();
});

// ---------------------------------------------------------------------------
// POSIX negative deadline (pre-1970 Plutus Integer) and malformed signatures
// ---------------------------------------------------------------------------

test("Deposit deadline accepts negative POSIX milliseconds (pre-1970 DataI)", () => {
  const NEG_DEADLINE_MS = -3_345_000_000_000n;
  const datum = new DataConstr(0n, [
    new DataB(HEAD_ID),
    new DataI(NEG_DEADLINE_MS),
    new DataList(COMMITS.map((commit) => commit.commitData)),
  ]);
  const out = new ConwayTxOut({ address: DEPOSIT_ADDR, value: DEPOSITED_TOTAL, datum });
  const tx = makeConwayTx({ inputs: [WALLET_REF], outputs: [out], ttl: 300n });
  const { observation } = observeConwayFixture(tx, []);
  expect(observation.tag).toBe("Deposit");
  if (observation.tag !== "Deposit") throw new Error("expected Deposit");
  expect(observation.deadline).toBe(NEG_DEADLINE_MS);
  expect((observationToJson(observation) as { deadline: string }).deadline).toBe(
    expectedIso(NEG_DEADLINE_MS),
  );
  // Raw datum bytes survive decode and the negative POSIX ms formats as 1864-ish UTC.
  expect((observationToJson(observation) as { deadline: string }).deadline.startsWith("1864-")).toBe(
    true,
  );
});

test("malformed snapshot signatures (not 64 bytes) yield an empty multisignature", () => {
  const badSig = new Uint8Array(63).fill(0x77);
  // CloseAny inner redeemer with a 63-byte signature (FromData still parses the bytes;
  // observedSignatures rejects the length and yields mempty).
  const rawCloseRedeemer = new DataConstr(2n, [
    new DataConstr(1n, [
      new DataList([new DataB(badSig)]),
      new DataB(hash32(1)),
      new DataB(hash32(2)),
      new DataB(hash32(3)),
      new DataB(hash32(4)),
    ]),
  ]);
  const headOld = headConwayOut(openDatum(0n));
  const newHead = new ConwayTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: closedDatumValue({
      snapshotNumber: 9n,
      contestationDeadlineMs: CLOSE_DEADLINE_MS,
      contesters: [],
    }),
  });
  const tx = makeConwayTx({
    inputs: [HEAD_REF],
    outputs: [newHead],
    redeemers: [{ tag: 0, index: 0, data: rawCloseRedeemer }],
  });
  const { observation } = observeConwayFixture(tx, [utxoFromConway(HEAD_REF, headOld)]);
  expect(observation.tag).toBe("Close");
  if (observation.tag !== "Close") throw new Error("expected Close");
  expect(observation.signatures.signatures).toEqual([]);
});

// ---------------------------------------------------------------------------
// Dijkstra Init parity (Dijkstra outputs + mint field)
// ---------------------------------------------------------------------------

test("Dijkstra block fixture: Init decodes with minted head tokens and preserves Conway observation", () => {
  const headOut = new DijkstraTxOut({
    address: HEAD_ADDR,
    value: headOutputValue(),
    datum: openDatum(0n),
  });
  const dtx = makeDijkstraTx({
    inputs: [SEED_REF],
    outputs: [headOut],
    mint: tokensUnderHeadPolicy(),
  });
  const decoded = decodeBlockTransactions(dijkstraBlockBytes([dtx]));
  expect(decoded.era).toBe("dijkstra");
  const observedTx = decoded.transactions[0]!;
  const result = observeHeadTxWithReason(NETWORK, [], observedTx);
  expect(result.notAnInitReason).toBeNull();
  expect(result.observation.tag).toBe("Init");
  expect(observationToJson(result.observation)).toEqual({
    tag: "Init",
    headId: HEAD_ID_HEX,
    headSeed: hex(txInToHeadSeed(SEED_REF)),
    headParameters: {
      contestationPeriod: 10,
      depositPeriod: 100,
      parties: PARTIES.map((party) => ({ vkey: party.vkey })),
    },
    participants: [...PARTICIPANT_HEX].sort(),
  });
});
