/**
 * Slice 24 gate — HeadLogic close / contest / rollback / tick / settlement rules.
 *
 * Ported Haskell cases (cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525,
 * hydra-node 2.5.0, local checkout because the slice research URLs returned HTTP 404):
 *   - Hydra/HeadLogic/Rules/Chain.hs + Lifecycle.hs + Tick.hs + Rollback.hs + Settlement.hs
 *   - Hydra/Chain/Types.hs + HeadHistory (ChainStateHistory)
 *   - Hydra/HeadLogic/Rules/Client.hs (Close / SafeClose)
 *   - Hydra.HeadLogicSpec / LifecycleSpec / InputWorkflowSpec ported scenarios:
 *       * close observation with old snapshot contests; contest with old snapshot re-contests
 *       * withheld AckSn: adopt in-flight snapshot on close/contest only when multisig verifies
 *       * bogus multisig keeps confirmed/unconfirmed snapshot
 *       * notifies when passing the contestation deadline (strictly past; at deadline no)
 *       * rollback preserves Closed phase and restores previous chain state
 *       * re-post retained Increment/Decrement strictly before its observation slot
 *       * settlement always records finalization first, then adopts matching signed settlement
 *
 * Acceptance coverage:
 *   1. `bun test tests/headlogic.closeContest.test.ts` exits 0: ported cases match pinned
 *      `outcomeToJson` goldens; deadline boundary (accept at deadline, reject past) asserted;
 *   2. rollback of an observed close/contest restores previous state per rules (ChainHistory
 *      truncation + event replay + Closed phase retained with restored chainState);
 *   3. no IO imports in the rules modules (source check below).
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  Address,
  ConwayTx,
  ConwayTxBody,
  ConwayTxOut,
  ConwayTxWitnessSet,
  ConwayUTxO,
  Credential,
  Hash32,
  TxOutRef,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import { blake2b_224, deriveEd25519PublicKey_sync } from "@harmoniclabs/crypto";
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
import { snapshot, type Snapshot } from "../src/wire/snapshot";
import { HeadId, type HeadParameters, type MultiSignature, type Tx, type TxId } from "../src/wire/headTypes";
import {
  OnChainId,
  HeadSeed,
  maximumSnapshotLimits,
  utcTimeFromPosixMillis,
  chainPoint,
  initialChainTime,
  type ChainEvent,
  type ChainSlot,
  type ChainStateAt,
  type Effect,
  type Outcome,
  type PendingDeposits,
  type StateChanged,
  type UtcTime,
} from "../src/headLogic/types";
import {
  aggregateNodeState,
  aggregateNodeStateEvents,
  closedToPartialFanout,
  emptyCoordinatedHeadState,
  getSnapshot,
  idleHead,
  mkSeenSnapshot,
  openState,
  type ClosedState,
  type CoordinatedHeadState,
  type HeadState,
  type NodeState,
  type OpenState,
  type SeenSnapshot,
  type Signatories,
} from "../src/headLogic/state";
import { type Deposit } from "../src/headLogic/types";
import { mkInterpreterConfig, outcomeToJson, runProgram, type InterpreterConfig } from "../src/headLogic/interpreter";
import {
  aggregateChainStateHistory,
  compareChainPoints,
  currentState,
  initHistory,
  prefixOf,
  pushNewState,
  rollbackHistory,
  rollbackObservedEvents,
  setLastKnown,
  type ChainStateHistory,
} from "../src/headLogic/chainHistory";
import {
  afterContestationDeadline,
  closeContestationDeadline,
  contestationPeriodFromChainMsOrNull,
  contestationPeriodMs,
  defaultUnsyncedPeriodFor,
  handleChainInputProgram,
  handleClientClose,
  maybeRepostDecrementTx,
  maybeRepostIncrementTx,
  maybeRequestSnapshotAfterVersionBump,
  mustBeWithinContestationPeriod,
  nextContestationDeadline,
  posixMsToSlot,
  slotToPosixMs,
  slotToUtcTime,
  timeHandle,
  timeHandleFromGenesisInfos,
  UPPER_BOUND_BEYOND_CONTESTATION_DEADLINE,
  CONTEST_NO_UPPER_BOUND_DEFINED,
  utcTimeLaterThan,
  utcTimeToPosixMs,
  utcTimeToSlot,
  type ChainRuleEnvironment,
  type TimeHandle,
} from "../src/headLogic/closeContest";
import { producedUTxO, type RuleEnvironment } from "../src/headLogic/openSnapshot";

const ROOT = join(import.meta.dir, "..");

// ---------------------------------------------------------------------------
// Golden capture: first run prints unknown goldens; embedded below.
// ---------------------------------------------------------------------------
const GOLDENS: Record<string, string> = {
  "client_close": "{\"outcome\":\"Continue\",\"stateChanges\":[],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"CloseTx\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"headParameters\":{\"contestationPeriod\":100,\"depositPeriod\":\"3600000000000000\",\"parties\":[{\"vkey\":\"a45039966656b9710badcaab30137f6c910930d4d8ec7d73463a40abd33653cd\"},{\"vkey\":\"21c6f7450670d17c9acd512348a05be40eedce21b551bb66f989d3c1f9cd8fbd\"},{\"vkey\":\"639e7fdcf42e35499ba5138c3febd7f90e56bd57dcbb02c7fa0af2e10a71a82e\"}]},\"openVersion\":\"0\",\"closingSnapshot\":{\"tag\":\"ConfirmedSnapshot\",\"snapshot\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"version\":0,\"number\":0,\"confirmed\":[],\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"utxoToCommit\":null,\"depositTxId\":null,\"utxoToDecommit\":null},\"signatures\":{\"multiSignature\":[]}}}}]}",
  "close_observed_adopts_inflight": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"SnapshotConfirmed\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"snapshot\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"version\":0,\"number\":1,\"confirmed\":[],\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"utxoToCommit\":null,\"depositTxId\":null,\"utxoToDecommit\":null},\"signatures\":{\"multiSignature\":[\"82f4f59d00e5be5a06462d89df6a46ba4e435c59189725d336640a7b6a0158e0557a9d0a913aaab8e4c9f8595dd8e15c9aaa3f0ae2bdca0673713b22eba42d0f\",\"f708babd234ea7070f625fcdcb540978bbb57e36de1ed4ddb3fa302ca8367bd7ae87e07aace236b2c9397dec0748739d5ce5ed36c3e7498b4a7dfbc2b3ef380d\",\"050a320079e93ebe1b0400724daea6b496136bcdbebb95bd2eb9567c8236123884dbd4b0bdbeb3f56fd0cb40576e0c22d7e0c7eaf27e8a2c960bfddc4cd8eb0a\"]}},{\"tag\":\"HeadClosed\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"snapshotNumber\":1,\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":5,\"hash\":\"0505050505050505050505050505050505050505050505050505050505050505\"}},\"contestationDeadline\":\"2020-09-13T12:28:24Z\"}],\"effects\":[]}",
  "close_observed_bogus_sigs": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadClosed\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"snapshotNumber\":1,\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":5,\"hash\":\"0505050505050505050505050505050505050505050505050505050505050505\"}},\"contestationDeadline\":\"2020-09-13T12:28:24Z\"}],\"effects\":[]}",
  "close_observed_contests": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadClosed\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"snapshotNumber\":0,\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":5,\"hash\":\"0505050505050505050505050505050505050505050505050505050505050505\"}},\"contestationDeadline\":\"2020-09-13T12:28:24Z\"}],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"ContestTx\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"headParameters\":{\"contestationPeriod\":100,\"depositPeriod\":\"3600000000000000\",\"parties\":[{\"vkey\":\"a45039966656b9710badcaab30137f6c910930d4d8ec7d73463a40abd33653cd\"},{\"vkey\":\"21c6f7450670d17c9acd512348a05be40eedce21b551bb66f989d3c1f9cd8fbd\"},{\"vkey\":\"639e7fdcf42e35499ba5138c3febd7f90e56bd57dcbb02c7fa0af2e10a71a82e\"}]},\"openVersion\":\"0\",\"contestingSnapshot\":{\"tag\":\"ConfirmedSnapshot\",\"snapshot\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"version\":0,\"number\":2,\"confirmed\":[],\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"utxoToCommit\":null,\"depositTxId\":null,\"utxoToDecommit\":null},\"signatures\":{\"multiSignature\":[]}}}}]}",
  "close_observed_other_head": "{\"outcome\":\"Error\",\"error\":{\"tag\":\"NotOurHead\",\"ourHeadId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"otherHeadId\":\"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\"}}",
  "close_observed_plain": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadClosed\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"snapshotNumber\":0,\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":5,\"hash\":\"0505050505050505050505050505050505050505050505050505050505050505\"}},\"contestationDeadline\":\"2020-09-13T12:28:24Z\"}],\"effects\":[]}",
  "close_on_idle_rejected": "{\"outcome\":\"Continue\",\"stateChanges\":[],\"effects\":[{\"kind\":\"ClientEffect\",\"clientMessage\":{\"tag\":\"CommandFailed\",\"clientInput\":{\"tag\":\"Close\"},\"state\":{\"tag\":\"Idle\",\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":1,\"hash\":\"0101010101010101010101010101010101010101010101010101010101010101\"}}}}}]}",
  "contest_observed_adopts_withheld": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"SnapshotConfirmed\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"snapshot\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"version\":0,\"number\":1,\"confirmed\":[],\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"utxoToCommit\":null,\"depositTxId\":null,\"utxoToDecommit\":null},\"signatures\":{\"multiSignature\":[\"82f4f59d00e5be5a06462d89df6a46ba4e435c59189725d336640a7b6a0158e0557a9d0a913aaab8e4c9f8595dd8e15c9aaa3f0ae2bdca0673713b22eba42d0f\",\"f708babd234ea7070f625fcdcb540978bbb57e36de1ed4ddb3fa302ca8367bd7ae87e07aace236b2c9397dec0748739d5ce5ed36c3e7498b4a7dfbc2b3ef380d\",\"050a320079e93ebe1b0400724daea6b496136bcdbebb95bd2eb9567c8236123884dbd4b0bdbeb3f56fd0cb40576e0c22d7e0c7eaf27e8a2c960bfddc4cd8eb0a\"]}},{\"tag\":\"HeadContested\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":6,\"hash\":\"0606060606060606060606060606060606060606060606060606060606060606\"}},\"contestationDeadline\":\"2020-09-13T12:28:24Z\",\"snapshotNumber\":1}],\"effects\":[]}",
  "contest_observed_bogus_sigs": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadContested\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":6,\"hash\":\"0606060606060606060606060606060606060606060606060606060606060606\"}},\"contestationDeadline\":\"2020-09-13T12:28:24Z\",\"snapshotNumber\":1}],\"effects\":[]}",
  "contest_observed_contests": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadContested\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":6,\"hash\":\"0606060606060606060606060606060606060606060606060606060606060606\"}},\"contestationDeadline\":\"2020-09-13T12:28:24Z\",\"snapshotNumber\":1}],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"ContestTx\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"headParameters\":{\"contestationPeriod\":100,\"depositPeriod\":\"3600000000000000\",\"parties\":[{\"vkey\":\"a45039966656b9710badcaab30137f6c910930d4d8ec7d73463a40abd33653cd\"},{\"vkey\":\"21c6f7450670d17c9acd512348a05be40eedce21b551bb66f989d3c1f9cd8fbd\"},{\"vkey\":\"639e7fdcf42e35499ba5138c3febd7f90e56bd57dcbb02c7fa0af2e10a71a82e\"}]},\"openVersion\":\"0\",\"contestingSnapshot\":{\"tag\":\"ConfirmedSnapshot\",\"snapshot\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"version\":0,\"number\":2,\"confirmed\":[],\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"utxoToCommit\":null,\"depositTxId\":null,\"utxoToDecommit\":null},\"signatures\":{\"multiSignature\":[]}}}}]}",
  "init_ignored": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"IgnoredHeadInitializing\",\"headId\":\"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\",\"contestationPeriod\":50,\"parties\":[{\"vkey\":\"a45039966656b9710badcaab30137f6c910930d4d8ec7d73463a40abd33653cd\"},{\"vkey\":\"21c6f7450670d17c9acd512348a05be40eedce21b551bb66f989d3c1f9cd8fbd\"},{\"vkey\":\"639e7fdcf42e35499ba5138c3febd7f90e56bd57dcbb02c7fa0af2e10a71a82e\"}],\"participants\":[\"a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0\",\"b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0\",\"c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0\"]}],\"effects\":[]}",
  "init_opened": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadOpened\",\"parameters\":{\"contestationPeriod\":100,\"depositPeriod\":\"3600000000000000\",\"parties\":[{\"vkey\":\"a45039966656b9710badcaab30137f6c910930d4d8ec7d73463a40abd33653cd\"},{\"vkey\":\"21c6f7450670d17c9acd512348a05be40eedce21b551bb66f989d3c1f9cd8fbd\"},{\"vkey\":\"639e7fdcf42e35499ba5138c3febd7f90e56bd57dcbb02c7fa0af2e10a71a82e\"}]},\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":1,\"hash\":\"0101010101010101010101010101010101010101010101010101010101010101\"}},\"headId\":\"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\",\"headSeed\":\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\",\"parties\":[{\"vkey\":\"a45039966656b9710badcaab30137f6c910930d4d8ec7d73463a40abd33653cd\"},{\"vkey\":\"21c6f7450670d17c9acd512348a05be40eedce21b551bb66f989d3c1f9cd8fbd\"},{\"vkey\":\"639e7fdcf42e35499ba5138c3febd7f90e56bd57dcbb02c7fa0af2e10a71a82e\"}]}],\"effects\":[]}",
  "maybe_request_advanced_version": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"SnapshotRequestDecided\",\"snapshotNumber\":1}],\"effects\":[{\"kind\":\"NetworkEffect\",\"message\":{\"tag\":\"ReqSn\",\"snapshotVersion\":\"1\",\"snapshotNumber\":\"1\",\"transactionIds\":[],\"decommitTx\":null,\"depositTxId\":null}}]}",
  "rollback_closed_phase_retained": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"ChainRolledBack\",\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":2,\"hash\":\"0202020202020202020202020202020202020202020202020202020202020202\"}}}],\"effects\":[]}",
  "rollback_decrement_before_observation": "{\"outcome\":\"Continue\",\"stateChanges\":[],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"DecrementTx\",\"headSeed\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"headParameters\":{\"contestationPeriod\":100,\"depositPeriod\":\"3600000000000000\",\"parties\":[{\"vkey\":\"a45039966656b9710badcaab30137f6c910930d4d8ec7d73463a40abd33653cd\"},{\"vkey\":\"21c6f7450670d17c9acd512348a05be40eedce21b551bb66f989d3c1f9cd8fbd\"},{\"vkey\":\"639e7fdcf42e35499ba5138c3febd7f90e56bd57dcbb02c7fa0af2e10a71a82e\"}]},\"decrementingSnapshot\":{\"tag\":\"ConfirmedSnapshot\",\"snapshot\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"version\":0,\"number\":1,\"confirmed\":[],\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"utxoToCommit\":null,\"depositTxId\":null,\"utxoToDecommit\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a001e8480\"}]},\"signatures\":{\"multiSignature\":[\"230a402fd464453cf0e4aacf1eadfd4431c47ee3b2900a986b1f484bf26b570249737d4189336b38403ffe0e7e57e3d193dfc369d4a2c327a48d200e470acc0f\",\"2fb5cddc9bb01318116d0ed09a82d9bee9d2009da3542b0743433a37c7be581f1dd0e682cae9fb98059f5056213ffb20d359922a4434263374059f954eae3b07\",\"11f604c3f35b68a8e094a80426573476ea899cadaa1a31281a51157f7fb122c975f395b4dc4f97cc6f14232a4215304267be30c4982f32f6f3c77c8e1996570a\"]}}}}]}",
  "rollback_increment_before_observation": "{\"outcome\":\"Continue\",\"stateChanges\":[],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"IncrementTx\",\"headSeed\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"headParameters\":{\"contestationPeriod\":100,\"depositPeriod\":\"3600000000000000\",\"parties\":[{\"vkey\":\"a45039966656b9710badcaab30137f6c910930d4d8ec7d73463a40abd33653cd\"},{\"vkey\":\"21c6f7450670d17c9acd512348a05be40eedce21b551bb66f989d3c1f9cd8fbd\"},{\"vkey\":\"639e7fdcf42e35499ba5138c3febd7f90e56bd57dcbb02c7fa0af2e10a71a82e\"}]},\"incrementingSnapshot\":{\"tag\":\"ConfirmedSnapshot\",\"snapshot\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"version\":0,\"number\":1,\"confirmed\":[],\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"utxoToCommit\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a001e8480\"}],\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\",\"utxoToDecommit\":null},\"signatures\":{\"multiSignature\":[\"9ca2a93c9357dd224a496e0c56d10d858b75237cb065a7ce190fab8f1007daf0e62f1c7664c9cbccf8edf5f9837bd6869118b19c16e42c84dcd8fe4a47bf4700\",\"9b9fb233638b541c9b4850835f21426b602e7c6dd462c9eb424fef0794d7eeafa2692db8a916a8fd4510dc3cee9982efa48dad5fdf2eddac280eb200ae7ac205\",\"7d40cf3ab3e8589df1f1a1296398065ded05e75d907eff36c56c76ed22b990cd5fb5168e35846355238620b3a670b06fa6dce71bb653fa8581d463ad318cea0f\"]}},\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\"}}]}",
  "rollback_open_reposts_increment": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"ChainRolledBack\",\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":4,\"hash\":\"0404040404040404040404040404040404040404040404040404040404040404\"}}}],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"IncrementTx\",\"headSeed\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"headParameters\":{\"contestationPeriod\":100,\"depositPeriod\":\"3600000000000000\",\"parties\":[{\"vkey\":\"a45039966656b9710badcaab30137f6c910930d4d8ec7d73463a40abd33653cd\"},{\"vkey\":\"21c6f7450670d17c9acd512348a05be40eedce21b551bb66f989d3c1f9cd8fbd\"},{\"vkey\":\"639e7fdcf42e35499ba5138c3febd7f90e56bd57dcbb02c7fa0af2e10a71a82e\"}]},\"incrementingSnapshot\":{\"tag\":\"ConfirmedSnapshot\",\"snapshot\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"version\":0,\"number\":1,\"confirmed\":[],\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"utxoToCommit\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a001e8480\"}],\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\",\"utxoToDecommit\":null},\"signatures\":{\"multiSignature\":[\"9ca2a93c9357dd224a496e0c56d10d858b75237cb065a7ce190fab8f1007daf0e62f1c7664c9cbccf8edf5f9837bd6869118b19c16e42c84dcd8fe4a47bf4700\",\"9b9fb233638b541c9b4850835f21426b602e7c6dd462c9eb424fef0794d7eeafa2692db8a916a8fd4510dc3cee9982efa48dad5fdf2eddac280eb200ae7ac205\",\"7d40cf3ab3e8589df1f1a1296398065ded05e75d907eff36c56c76ed22b990cd5fb5168e35846355238620b3a670b06fa6dce71bb653fa8581d463ad318cea0f\"]}},\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\"}}]}",
  "safeclose_ada_only": "{\"outcome\":\"Continue\",\"stateChanges\":[],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"CloseTx\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"headParameters\":{\"contestationPeriod\":100,\"depositPeriod\":\"3600000000000000\",\"parties\":[{\"vkey\":\"a45039966656b9710badcaab30137f6c910930d4d8ec7d73463a40abd33653cd\"},{\"vkey\":\"21c6f7450670d17c9acd512348a05be40eedce21b551bb66f989d3c1f9cd8fbd\"},{\"vkey\":\"639e7fdcf42e35499ba5138c3febd7f90e56bd57dcbb02c7fa0af2e10a71a82e\"}]},\"openVersion\":\"0\",\"closingSnapshot\":{\"tag\":\"ConfirmedSnapshot\",\"snapshot\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"version\":0,\"number\":0,\"confirmed\":[],\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"utxoToCommit\":null,\"depositTxId\":null,\"utxoToDecommit\":null},\"signatures\":{\"multiSignature\":[]}}}}]}",
  "safeclose_native_asset_rejected": "{\"outcome\":\"Continue\",\"stateChanges\":[],\"effects\":[{\"kind\":\"ClientEffect\",\"clientMessage\":{\"tag\":\"CommandFailed\",\"clientInput\":{\"tag\":\"SafeClose\"},\"state\":{\"tag\":\"Open\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"snapshotNumber\":\"0\"}}}]}",
  "settlement_decrement_adopts": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"DecommitFinalized\",\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":8,\"hash\":\"0808080808080808080808080808080808080808080808080808080808080808\"}},\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"distributedUTxO\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a001e8480\"}],\"newVersion\":1},{\"tag\":\"SnapshotConfirmed\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"snapshot\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"version\":0,\"number\":1,\"confirmed\":[],\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"utxoToCommit\":null,\"depositTxId\":null,\"utxoToDecommit\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a001e8480\"}]},\"signatures\":{\"multiSignature\":[\"230a402fd464453cf0e4aacf1eadfd4431c47ee3b2900a986b1f484bf26b570249737d4189336b38403ffe0e7e57e3d193dfc369d4a2c327a48d200e470acc0f\",\"2fb5cddc9bb01318116d0ed09a82d9bee9d2009da3542b0743433a37c7be581f1dd0e682cae9fb98059f5056213ffb20d359922a4434263374059f954eae3b07\",\"11f604c3f35b68a8e094a80426573476ea899cadaa1a31281a51157f7fb122c975f395b4dc4f97cc6f14232a4215304267be30c4982f32f6f3c77c8e1996570a\"]}}],\"effects\":[]}",
  "settlement_decrement_mismatch": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"DecommitFinalized\",\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":8,\"hash\":\"0808080808080808080808080808080808080808080808080808080808080808\"}},\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"distributedUTxO\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a001e8480\"}],\"newVersion\":1}],\"effects\":[]}",
  "settlement_increment_adopts": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"CommitFinalized\",\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":8,\"hash\":\"0808080808080808080808080808080808080808080808080808080808080808\"}},\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"newVersion\":1,\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\"},{\"tag\":\"SnapshotConfirmed\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"snapshot\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"version\":0,\"number\":1,\"confirmed\":[],\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"utxoToCommit\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a001e8480\"}],\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\",\"utxoToDecommit\":null},\"signatures\":{\"multiSignature\":[\"9ca2a93c9357dd224a496e0c56d10d858b75237cb065a7ce190fab8f1007daf0e62f1c7664c9cbccf8edf5f9837bd6869118b19c16e42c84dcd8fe4a47bf4700\",\"9b9fb233638b541c9b4850835f21426b602e7c6dd462c9eb424fef0794d7eeafa2692db8a916a8fd4510dc3cee9982efa48dad5fdf2eddac280eb200ae7ac205\",\"7d40cf3ab3e8589df1f1a1296398065ded05e75d907eff36c56c76ed22b990cd5fb5168e35846355238620b3a670b06fa6dce71bb653fa8581d463ad318cea0f\"]}}],\"effects\":[]}",
  "settlement_increment_invalid_sigs": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"CommitFinalized\",\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":8,\"hash\":\"0808080808080808080808080808080808080808080808080808080808080808\"}},\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"newVersion\":1,\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\"}],\"effects\":[]}",
  "settlement_increment_mismatch": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"CommitFinalized\",\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":8,\"hash\":\"0808080808080808080808080808080808080808080808080808080808080808\"}},\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"newVersion\":1,\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\"}],\"effects\":[]}",
  "tick_at_deadline_no_ready": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"TickObserved\",\"chainPoint\":{\"slot\":1600000104,\"hash\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"},\"chainTime\":\"2020-09-13T12:28:24Z\"}],\"effects\":[]}",
  "tick_past_deadline_ready": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"TickObserved\",\"chainPoint\":{\"slot\":1600000105,\"hash\":\"abababababababababababababababababababababababababababababababab\"},\"chainTime\":\"2020-09-13T12:28:25Z\"},{\"tag\":\"HeadIsReadyToFanout\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\"}],\"effects\":[]}",
  "tick_retransmit": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"TickObserved\",\"chainPoint\":{\"slot\":1600000100,\"hash\":\"7777777777777777777777777777777777777777777777777777777777777777\"},\"chainTime\":\"2020-09-13T12:28:20Z\"}],\"effects\":[{\"kind\":\"NetworkRetransmission\",\"policy\":{\"tag\":\"RetryNow\"},\"messages\":[{\"tag\":\"ReqSn\",\"snapshotVersion\":\"0\",\"snapshotNumber\":\"1\",\"transactionIds\":[],\"decommitTx\":null,\"depositTxId\":null},{\"tag\":\"ReqSn\",\"snapshotVersion\":\"0\",\"snapshotNumber\":\"1\",\"transactionIds\":[],\"decommitTx\":null,\"depositTxId\":null},{\"tag\":\"AckSn\",\"signed\":\"82f4f59d00e5be5a06462d89df6a46ba4e435c59189725d336640a7b6a0158e0557a9d0a913aaab8e4c9f8595dd8e15c9aaa3f0ae2bdca0673713b22eba42d0f\",\"snapshotNumber\":\"1\"}]}]}",
  "tick_unsynced": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"TickObserved\",\"chainPoint\":{\"slot\":1600000200,\"hash\":\"0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c\"},\"chainTime\":\"2020-09-13T12:30:00Z\"},{\"tag\":\"NodeUnsynced\",\"chainSlot\":1600000200,\"chainTime\":\"2020-09-13T12:30:00Z\",\"drift\":50001000000000}],\"effects\":[]}",
};

function checkGolden(name: string, outcome: Outcome): void {
  const json = JSON.stringify(outcomeToJson(outcome));
  const pinned = GOLDENS[name];
  if (pinned === undefined) {
    console.log(`GOLDEN_OUT ${name} ${JSON.stringify(json)}`);
    return;
  }
  expect(json).toBe(pinned);
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------
const crs = loadCRS();
const aliceSk = generateSigningKey("alice-24-close-contest");
const bobSk = generateSigningKey("bob-24-close-contest");
const carolSk = generateSigningKey("carol-24-close-contest");
const alice = deriveParty(aliceSk);
const bob = deriveParty(bobSk);
const carol = deriveParty(carolSk);
const parties: readonly Party[] = [alice, bob, carol];
const signingKeys: readonly HydraSigningKey[] = [aliceSk, bobSk, carolSk];

const HEAD_ID = HeadId.fromHex("11".repeat(32));
const OTHER_HEAD_ID = HeadId.fromHex("cc".repeat(32));
const HEAD_SEED = HeadSeed.fromHex("22".repeat(32));
const parameters: HeadParameters = {
  contestationPeriod: 100n,
  depositPeriod: 3_600_000_000_000_000n,
  parties,
};

const participants: readonly OnChainId[] = [
  OnChainId.fromHex("a0".repeat(28)),
  OnChainId.fromHex("b0".repeat(28)),
  OnChainId.fromHex("c0".repeat(28)),
];

const env: ChainRuleEnvironment = {
  snapshotLimits: maximumSnapshotLimits,
  party: alice,
  otherParties: [bob, carol],
  participants,
  contestationPeriod: parameters.contestationPeriod,
  depositPeriod: parameters.depositPeriod,
  configuredPeers: "",
};

const config: InterpreterConfig = mkInterpreterConfig({
  signingKey: aliceSk,
  party: alice,
  transactionApplication: () => ({ ok: true, utxo: [] }),
  crs,
});

// Chain slots/points for ChainHistory tests.
const point = (slot: ChainSlot, hashByte: number) => chainPoint(slot, new Uint8Array(32).fill(hashByte));
const csAt = (slot: ChainSlot, hashByte: number, utxo: UTxO[] = []): ChainStateAt => ({
  spendableUTxO: utxo,
  recordedAt: point(slot, hashByte),
});

// Time handle: system start 2020-09-22-ish; slot length 1000ms; mainnet-like start slot.
const START_SLOT = 1_600_000_000n; // slot whose POSIX ms == 1_600_000_000_000
const GENESIS_TH = timeHandleFromGenesisInfos({
  systemStartPosixMs: 1_600_000_000_000,
  slotLengthMs: 1000,
  startSlotNo: START_SLOT,
});

// A close whose upper validity slot is CLOSE_UPPER_SLOT yields a deadline exactly
// at DEADLINE_SLOT (same POSIX ms) with a 2 second contestation period.
const DEADLINE_CP_SECONDS = 2n;
const CLOSE_UPPER_SLOT = START_SLOT + 102n;
const DEADLINE_SLOT = START_SLOT + 104n;
const DEADLINE_POSIX_MS = slotToPosixMs(CLOSE_UPPER_SLOT, GENESIS_TH) + contestationPeriodMs(DEADLINE_CP_SECONDS);
const DEADLINE_UTC = utcTimeFromPosixMillis(DEADLINE_POSIX_MS);
const DEADLINE_NEXT_SLOT_UTC = slotToUtcTime(START_SLOT + 105n, GENESIS_TH);

// Addresses / UTxO fixtures (same shapes as slice 23 tests).
const SEED_A = new Uint8Array(32).fill(7);
const PUB_A = deriveEd25519PublicKey_sync(SEED_A);
const KH_A = new Uint8Array(blake2b_224(PUB_A));
const ADDR_A = Address.testnet(Credential.keyHash(KH_A));
const SEED_B = new Uint8Array(32).fill(9);
const PUB_B = deriveEd25519PublicKey_sync(SEED_B);
const KH_B = new Uint8Array(blake2b_224(PUB_B));
const ADDR_B = Address.testnet(Credential.keyHash(KH_B));

const lovelace = (q: bigint) => Value.lovelaces(q);
const outA = (q: bigint) => new ConwayTxOut({ address: ADDR_A, value: lovelace(q) });
const outB = (q: bigint) => new ConwayTxOut({ address: ADDR_B, value: lovelace(q) });
const TOKEN_POLICY = new Uint8Array(28).fill(0xaa);
const TOKEN_NAME = new Uint8Array([0x41]);
const outToken = () =>
  new ConwayTxOut({
    address: ADDR_A,
    value: Value.add(lovelace(2_000_000n), Value.singleAsset(TOKEN_POLICY, TOKEN_NAME, 1n)),
  });

function refOf(seedByte: number, index = 0): TxOutRef {
  return new TxOutRef({ id: new Hash32(new Uint8Array(32).fill(seedByte)), index });
}

function entry(ref: TxOutRef, resolved: ConwayTxOut): UTxO {
  return new UTxO({ utxoRef: ref, resolved: resolved as unknown as UTxO["resolved"] });
}

const ENTRY_A = entry(refOf(0x41), outA(2_000_000n));
const ENTRY_B = entry(refOf(0x42), outB(2_000_000n));
const ENTRY_TOKEN = entry(refOf(0x43), outToken());

const noSigs: MultiSignature = { signatures: [] };
const fullSigs = (snap: Snapshot): MultiSignature => ({
  signatures: signingKeys.map((sk) => signSnapshot(sk, snap, crs)),
});

const snap0: Snapshot = snapshot({
  headId: HEAD_ID,
  version: 0n,
  number: 0n,
  confirmed: [],
  utxo: [ENTRY_A],
  utxoToCommit: null,
  depositTxId: null,
  utxoToDecommit: null,
});
const snap1: Snapshot = snapshot({
  headId: HEAD_ID,
  version: 0n,
  number: 1n,
  confirmed: [],
  utxo: [ENTRY_A],
  utxoToCommit: null,
  depositTxId: null,
  utxoToDecommit: null,
});
const snapOther1: Snapshot = snapshot({
  headId: HEAD_ID,
  version: 0n,
  number: 1n,
  confirmed: [],
  utxo: [ENTRY_B],
  utxoToCommit: null,
  depositTxId: null,
  utxoToDecommit: null,
});
const snap2: Snapshot = snapshot({
  headId: HEAD_ID,
  version: 0n,
  number: 2n,
  confirmed: [],
  utxo: [ENTRY_A],
  utxoToCommit: null,
  depositTxId: null,
  utxoToDecommit: null,
});
const snapToken: Snapshot = snapshot({
  headId: HEAD_ID,
  version: 0n,
  number: 0n,
  confirmed: [],
  utxo: [ENTRY_TOKEN],
  utxoToCommit: null,
  depositTxId: null,
  utxoToDecommit: null,
});

const confirmed0 = { kind: "ConfirmedSnapshot" as const, snapshot: snap0, signatures: noSigs };
const confirmed2 = { kind: "ConfirmedSnapshot" as const, snapshot: snap2, signatures: noSigs };
const confirmedToken = { kind: "ConfirmedSnapshot" as const, snapshot: snapToken, signatures: noSigs };
const confirmedSnap1 = { kind: "ConfirmedSnapshot" as const, snapshot: snap1, signatures: fullSigs(snap1) };

function chsWith(
  overrides: Partial<CoordinatedHeadState>,
): CoordinatedHeadState {
  return { ...emptyCoordinatedHeadState(HEAD_ID), ...overrides };
}

function openAt(
  candidate: CoordinatedHeadState,
  chainState: ChainStateAt = csAt(0n, 0x00),
): OpenState {
  return {
    kind: "OpenState",
    parameters,
    coordinatedHeadState: candidate,
    chainState,
    headId: HEAD_ID,
    headSeed: HEAD_SEED,
  };
}

function openNode(candidate: OpenState): NodeState {
  return {
    kind: "NodeInSync",
    headState: { kind: "Open", state: candidate },
    deposits: new Map(),
    chainPointTime: { currentSlot: 0n, currentChainTime: initialChainTime, drift: 0n },
  };
}

function applyChanges(node: NodeState, changes: readonly StateChanged[]): NodeState {
  return aggregateNodeStateEvents(node, changes);
}

function deposit(idHex: string, headId = HEAD_ID): [string, Deposit] {
  const depositTxId = hexToBytes(idHex, "depositTxId");
  return [
    bytesToHex(depositTxId),
    {
      headId,
      deposited: [ENTRY_B],
      created: initialChainTime,
      deadline: utcTimeFromPosixMillis(10_000_000_000n),
      status: "Active",
    },
  ];
}

const DEP_TX_ID = hexToBytes("77".repeat(32), "depTxId");
const DEP_ID_HEX = "77".repeat(32);

function effectsOf(outcome: Outcome): readonly Effect[] {
  return outcome.kind === "Continue" ? outcome.effects : [];
}

function incSnapshot(depositTxId: TxId): Snapshot {
  return snapshot({
    headId: HEAD_ID,
    version: 0n,
    number: 1n,
    confirmed: [],
    utxo: [ENTRY_A],
    utxoToCommit: [ENTRY_B],
    depositTxId,
    utxoToDecommit: null,
  });
}

function decSnapshot(): Snapshot {
  return snapshot({
    headId: HEAD_ID,
    version: 0n,
    number: 1n,
    confirmed: [],
    utxo: [ENTRY_A],
    utxoToCommit: null,
    depositTxId: null,
    utxoToDecommit: [ENTRY_B],
  });
}

function partialSeen(snap: Snapshot): SeenSnapshot {
  const signatories: Signatories = new Map(
    [
      [alice.vkey, signSnapshot(aliceSk, snap, crs)],
      [bob.vkey, signSnapshot(bobSk, snap, crs)],
    ] as const,
  );
  return mkSeenSnapshot(snap, signatories);
}

// `handleChainInputProgram` call helper with a fully configured env/node.
function chainInput(args: {
  readonly headState: HeadState;
  readonly event: ChainEvent;
  readonly now?: UtcTime;
  readonly syncStatus?: "InSync" | "CatchingUp";
  readonly pendingDeposits?: PendingDeposits;
  readonly env?: ChainRuleEnvironment;
}): Outcome {
  return runProgram(
    config,
    handleChainInputProgram({
      env: args.env ?? env,
      now: args.now ?? initialChainTime,
      pendingDeposits: args.pendingDeposits ?? new Map(),
      headState: args.headState,
      event: args.event,
      syncStatus: args.syncStatus ?? "InSync",
      crs,
    }),
  );
}

// ---------------------------------------------------------------------------
// 1. TimeHandle + contestation deadline boundary
// ---------------------------------------------------------------------------
describe("time handle: slot -> POSIX ms consistent conversions", () => {
  test("slotToPosixMs / posixMsToSlot / slotToUtcTime round-trip", () => {
    expect(slotToPosixMs(START_SLOT + 100n, GENESIS_TH)).toBe(1_600_000_100_000n);
    expect(posixMsToSlot(1_600_000_100_000n, GENESIS_TH)).toBe(START_SLOT + 100n);
    expect(posixMsToSlot(1_600_000_100_999n, GENESIS_TH)).toBe(START_SLOT + 100n);
    const utc = slotToUtcTime(START_SLOT + 100n, GENESIS_TH);
    expect(utcTimeToPosixMs(utc)).toBe(1_600_000_100_000n);
    expect(utcTimeToSlot(utc, GENESIS_TH)).toBe(START_SLOT + 100n);
  });

  test("time handle accepts buildooor GenesisInfos shape", () => {
    const th: TimeHandle = timeHandleFromGenesisInfos({
      systemStartPosixMs: 1_600_000_000_000,
      slotLengthMs: 1000,
      startSlotNo: START_SLOT,
    });
    expect(th).toEqual(GENESIS_TH);
    // legacy spellings
    const legacy = timeHandleFromGenesisInfos({
      systemStartPOSIX: 1_600_000_000_000,
      slotLengthInMilliseconds: 1000,
    });
    expect(legacy.slotLengthMs).toBe(1000n);
    expect(legacy.startSlotNo).toBe(0n);
    expect(slotToPosixMs(10n, legacy)).toBe(1_600_000_010_000n);
  });

  test("contestation period units: seconds -> ms and fromChain strict whole seconds", () => {
    expect(contestationPeriodMs(4n)).toBe(4000n);
    expect(contestationPeriodFromChainMsOrNull(4000n)).toBe(4n);
    expect(contestationPeriodFromChainMsOrNull(4500n)).toBeNull();
    expect(contestationPeriodFromChainMsOrNull(0n)).toBeNull();
    expect(contestationPeriodFromChainMsOrNull(-1000n)).toBeNull();
  });

  test("deadline boundary: upper bound AT the deadline is accepted, one slot past is rejected", () => {
    const deadline = closeContestationDeadline(CLOSE_UPPER_SLOT, DEADLINE_CP_SECONDS, GENESIS_TH);
    expect(deadline).toBe(DEADLINE_POSIX_MS);
    // slot DEADLINE_SLOT maps exactly to deadline POSIX ms (slot->ms consistency).
    expect(slotToPosixMs(DEADLINE_SLOT, GENESIS_TH)).toBe(deadline);

    expect(mustBeWithinContestationPeriod(DEADLINE_SLOT, deadline, GENESIS_TH)).toEqual({ ok: true });
    expect(mustBeWithinContestationPeriod(DEADLINE_SLOT + 1n, deadline, GENESIS_TH)).toEqual({
      ok: false,
      error: UPPER_BOUND_BEYOND_CONTESTATION_DEADLINE,
    });
    expect(mustBeWithinContestationPeriod(null, deadline, GENESIS_TH)).toEqual({
      ok: false,
      error: CONTEST_NO_UPPER_BOUND_DEFINED,
    });

    // fanout lower bound: strictly after deadline; at deadline not past.
    expect(afterContestationDeadline(DEADLINE_SLOT, deadline, GENESIS_TH)).toBe(false);
    expect(afterContestationDeadline(DEADLINE_SLOT + 1n, deadline, GENESIS_TH)).toBe(true);
  });

  test("contestation deadline pushed unless contester fills the party slots", () => {
    const closed = DEADLINE_POSIX_MS;
    expect(nextContestationDeadline(closed, 1, 3, DEADLINE_CP_SECONDS)).toBe(closed + 2000n);
    expect(nextContestationDeadline(closed, 2, 3, DEADLINE_CP_SECONDS)).toBe(closed + 2000n);
    expect(nextContestationDeadline(closed, 3, 3, DEADLINE_CP_SECONDS)).toBe(closed);
  });
});

// ---------------------------------------------------------------------------
// 2. ChainStateHistory + rollback
// ---------------------------------------------------------------------------
describe("ChainStateHistory: push / lastKnown / rollback truncation", () => {
  test("initHistory / pushNewState / currentState / prefixOf", () => {
    const cs1 = csAt(1n, 0x01);
    const cs5 = csAt(5n, 0x05);
    const h0 = initHistory(cs1);
    expect(h0.history).toHaveLength(1);
    expect(currentState(h0)).toBe(cs1);
    expect(h0.lastKnown).toEqual(point(1n, 0x01));
    expect(h0.defaultChainState).toBe(cs1);

    const h1 = pushNewState(cs5, h0);
    expect(h1.history).toEqual([cs5, cs1]);
    expect(currentState(h1)).toBe(cs5);
    expect(h1.lastKnown).toEqual(point(5n, 0x05));
    expect(prefixOf(h1)).toEqual([point(5n, 0x05), point(1n, 0x01)]);

    const h2 = setLastKnown(point(7n, 0x07), h1);
    expect(h2.lastKnown).toEqual(point(7n, 0x07));
    expect(prefixOf(h2)).toEqual([point(7n, 0x07), point(5n, 0x05), point(1n, 0x01)]);

    expect(compareChainPoints(point(1n, 0x01), point(5n, 0x05))).toBe(-1);
    expect(compareChainPoints({ kind: "ChainPointAtGenesis" }, point(1n, 0x01))).toBe(-1);
    expect(compareChainPoints(point(2n, 0x02), point(2n, 0x01))).toBe(1);
  });

  test("rollback of an observed close restores the previous chain state (strictly later states dropped)", () => {
    const cs1 = csAt(1n, 0x01);
    let history = initHistory(cs1);
    // Observe a close at slot 5: HeadClosed pushes the new ChainStateAt.
    history = aggregateChainStateHistory(history, {
      kind: "HeadClosed",
      headId: HEAD_ID,
      snapshotNumber: 0n,
      chainState: csAt(5n, 0x05),
      contestationDeadline: DEADLINE_UTC,
    });
    expect(history.history.map((cs) => cs.recordedAt)).toEqual([point(5n, 0x05), point(1n, 0x01)]);

    // Rollback to slot 2 (< 5): the close observation is dropped; previous state restored.
    history = aggregateChainStateHistory(history, {
      kind: "ChainRolledBack",
      chainState: csAt(2n, 0x02),
    });
    expect(history.history.map((cs) => cs.recordedAt)).toEqual([point(1n, 0x01)]);
    expect(currentState(history)).toBe(cs1);
    expect(history.lastKnown).toEqual(point(1n, 0x01));
    expect(prefixOf(history)).toEqual([point(1n, 0x01)]);

    // Rollback point is the last common block: an observation AT the rollback slot is retained.
    const h5 = pushNewState(csAt(5n, 0x05), initHistory(cs1));
    expect(rollbackHistory(5n, h5).history.map((cs) => cs.recordedAt)).toEqual([point(5n, 0x05), point(1n, 0x01)]);
    expect(rollbackHistory(4n, h5).history.map((cs) => cs.recordedAt)).toEqual([point(1n, 0x01)]);
  });

  test("rollback of an observed contest restores the previous (closed) chain state", () => {
    const cs1 = csAt(1n, 0x01);
    const cs3 = csAt(3n, 0x03);
    const cs4 = csAt(4n, 0x04);
    let history = initHistory(cs1);
    history = aggregateChainStateHistory(history, {
      kind: "HeadClosed",
      headId: HEAD_ID,
      snapshotNumber: 0n,
      chainState: cs3,
      contestationDeadline: DEADLINE_UTC,
    });
    history = aggregateChainStateHistory(history, {
      kind: "HeadContested",
      headId: HEAD_ID,
      chainState: cs4,
      contestationDeadline: DEADLINE_UTC,
      snapshotNumber: 1n,
    });
    expect(history.history.map((cs) => cs.recordedAt)).toEqual([point(4n, 0x04), point(3n, 0x03), point(1n, 0x01)]);

    // Rollback to slot 3 erases the contest observation (4 > 3), keeping the close state at slot 3.
    const rolled = aggregateChainStateHistory(history, { kind: "ChainRolledBack", chainState: csAt(3n, 0x03) });
    expect(rolled.history.map((cs) => cs.recordedAt)).toEqual([point(3n, 0x03), point(1n, 0x01)]);
    expect(currentState(rolled)).toBe(cs3);
    expect(rolled.lastKnown).toEqual(point(3n, 0x03));
  });

  test("rollback past every recorded state falls back to defaultChainState", () => {
    const cs1 = csAt(1n, 0x01);
    const h = pushNewState(csAt(5n, 0x05), initHistory(cs1));
    const rolled = rollbackHistory(0n, h);
    expect(rolled.history).toEqual([cs1]);
    expect(currentState(rolled)).toBe(cs1);
    expect(rolled.lastKnown).toEqual(point(1n, 0x01));
  });

  test("event-sourcing rollback replay restores the state from before an observed close / contest", () => {
    const cs1 = csAt(1n, 0x01);
    const cs3 = csAt(3n, 0x03);
    const cs4 = csAt(4n, 0x04);
    const base = idleHead(cs1);
    const opened: StateChanged = {
      kind: "HeadOpened",
      parameters,
      chainState: cs1,
      headId: HEAD_ID,
      headSeed: HEAD_SEED,
      parties,
    };
    const closed: StateChanged = {
      kind: "HeadClosed",
      headId: HEAD_ID,
      snapshotNumber: 0n,
      chainState: cs3,
      contestationDeadline: DEADLINE_UTC,
    };
    const contested: StateChanged = {
      kind: "HeadContested",
      headId: HEAD_ID,
      chainState: cs4,
      contestationDeadline: DEADLINE_UTC,
      snapshotNumber: 1n,
    };
    const nodeAt = (events: readonly StateChanged[]): NodeState =>
      aggregateNodeStateEvents(
        { kind: "NodeInSync", headState: base, deposits: new Map(), chainPointTime: { currentSlot: 1n, currentChainTime: initialChainTime, drift: 0n } },
        events,
      );

    const afterClose = nodeAt([opened, closed]);
    expect(afterClose.headState.kind).toBe("Closed");
    // Rollback to slot 2 drops the close observation (3 > 2); replay restores Open.
    const restoredAfterClose = nodeAt(rollbackObservedEvents([opened, closed], 2n));
    expect(restoredAfterClose.headState.kind).toBe("Open");

    const afterContest = nodeAt([opened, closed, contested]);
    expect(afterContest.headState.kind).toBe("Closed");
    expect((afterContest.headState as { state: ClosedState }).state.contestationDeadline).toEqual(DEADLINE_UTC);
    // Rollback to slot 3 drops the contest observation (4 > 3); replay restores Closed.
    const restoredAfterContest = nodeAt(rollbackObservedEvents([opened, closed, contested], 3n));
    expect(restoredAfterContest.headState.kind).toBe("Closed");
    expect((restoredAfterContest.headState as { state: ClosedState }).state.chainState.recordedAt).toEqual(point(3n, 0x03));
  });

  test("TickObserved moves lastKnown and Checkpoint resets history from head chain state", () => {
    const cs1 = csAt(1n, 0x01);
    const h = aggregateChainStateHistory(initHistory(cs1), {
      kind: "TickObserved",
      chainPoint: point(9n, 0x09),
      chainTime: DEADLINE_UTC,
    });
    expect(h.lastKnown).toEqual(point(9n, 0x09));
    expect(h.history).toEqual([cs1]);

    const checkpointState: NodeState = {
      kind: "NodeInSync",
      headState: idleHead(csAt(11n, 0x0b)),
      deposits: new Map(),
      chainPointTime: { currentSlot: 11n, currentChainTime: initialChainTime, drift: 0n },
    };
    const reset = aggregateChainStateHistory(h, { kind: "Checkpoint", state: checkpointState });
    expect(reset.history).toEqual([csAt(11n, 0x0b)]);
    expect(reset.lastKnown).toEqual(point(11n, 0x0b));
  });
});

// ---------------------------------------------------------------------------
// 3. ClientInput Close / SafeClose
// ---------------------------------------------------------------------------
describe("ClientInput Close / SafeClose (Rules/Client.hs)", () => {
  test("Close on an open head emits CloseTx(openVersion, closingSnapshot)", () => {
    const os = openAt(chsWith({ confirmedSnapshot: confirmed0 }));
    const outcome = runProgram(config, handleClientClose({ kind: "Close" }, { kind: "Open", state: os }));
    checkGolden("client_close", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: { kind: "CloseTx", headId: HEAD_ID, headParameters: parameters, openVersion: 0n, closingSnapshot: confirmed0 },
      },
    ]);
    expect(outcome.stateChanges).toEqual([]);
  });

  test("SafeClose allowed when confirmed snapshot is ada-only", () => {
    const os = openAt(chsWith({ confirmedSnapshot: confirmed0 }));
    const outcome = runProgram(config, handleClientClose({ kind: "SafeClose" }, { kind: "Open", state: os }));
    checkGolden("safeclose_ada_only", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.effects[0]).toMatchObject({ kind: "OnChainEffect", postChainTx: { kind: "CloseTx" } });
  });

  test("SafeClose refused when confirmed snapshot holds native assets -> CommandFailed", () => {
    const os = openAt(chsWith({ confirmedSnapshot: confirmedToken }));
    const outcome = runProgram(config, handleClientClose({ kind: "SafeClose" }, { kind: "Open", state: os }));
    checkGolden("safeclose_native_asset_rejected", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([]);
    expect(outcome.effects).toEqual([
      {
        kind: "ClientEffect",
        clientMessage: { kind: "CommandFailed", clientInput: { kind: "SafeClose" }, state: { kind: "Open", state: os } },
      },
    ]);
  });

  test("Close on a non-open head -> CommandFailed", () => {
    const idle: HeadState = idleHead(csAt(1n, 0x01));
    const outcome = runProgram(config, handleClientClose({ kind: "Close" }, idle));
    checkGolden("close_on_idle_rejected", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.effects).toEqual([
      {
        kind: "ClientEffect",
        clientMessage: { kind: "CommandFailed", clientInput: { kind: "Close" }, state: idle },
      },
    ]);
  });
});

// ---------------------------------------------------------------------------
// 4. Chain observation Close
// ---------------------------------------------------------------------------
describe("Chain observation Close (Lifecycle.onOpenChainCloseTx)", () => {
  test("plain close observation: HeadClosed only, no contest when confirmed == observed", () => {
    const os = openAt(chsWith({ confirmedSnapshot: confirmed0 }));
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnCloseTx",
        headId: HEAD_ID,
        snapshotNumber: 0n,
        contestationDeadline: DEADLINE_UTC,
        signatures: noSigs,
      },
      newChainState: csAt(5n, 0x05),
    };
    const outcome = chainInput({ headState: { kind: "Open", state: os }, event, now: DEADLINE_UTC });
    checkGolden("close_observed_plain", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["HeadClosed"]);
    expect(outcome.effects).toEqual([]);

    const node = applyChanges(openNode(os), outcome.stateChanges);
    expect(node.headState.kind).toBe("Closed");
    const closed = (node.headState as { state: ClosedState }).state;
    expect(closed.contestationDeadline).toEqual(DEADLINE_UTC);
    expect(closed.chainState.recordedAt).toEqual(point(5n, 0x05));
    expect(closed.unconfirmedSnapshot).toBeNull();
    expect(getSnapshot(closed.confirmedSnapshot).number).toBe(0n);
  });

  test("close with old snapshot: HeadClosed then ContestTx(openVersion, confirmed newer)", () => {
    const os = openAt(chsWith({ confirmedSnapshot: confirmed2 }));
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnCloseTx",
        headId: HEAD_ID,
        snapshotNumber: 0n,
        contestationDeadline: DEADLINE_UTC,
        signatures: noSigs,
      },
      newChainState: csAt(5n, 0x05),
    };
    const outcome = chainInput({ headState: { kind: "Open", state: os }, event, now: DEADLINE_UTC });
    checkGolden("close_observed_contests", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["HeadClosed"]);
    expect(outcome.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: {
          kind: "ContestTx",
          headId: HEAD_ID,
          headParameters: parameters,
          openVersion: 0n,
          contestingSnapshot: confirmed2,
        },
      },
    ]);
  });

  test("close carrying the in-flight snapshot's full multisig adopts it (no ContestTx)", () => {
    const os = openAt(
      chsWith({
        localUTxO: [ENTRY_A],
        confirmedSnapshot: confirmed0,
        seenSnapshot: partialSeen(snap1),
      }),
    );
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnCloseTx",
        headId: HEAD_ID,
        snapshotNumber: 1n,
        contestationDeadline: DEADLINE_UTC,
        signatures: fullSigs(snap1),
      },
      newChainState: csAt(5n, 0x05),
    };
    const outcome = chainInput({ headState: { kind: "Open", state: os }, event, now: DEADLINE_UTC });
    checkGolden("close_observed_adopts_inflight", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["SnapshotConfirmed", "HeadClosed"]);
    expect(outcome.effects).toEqual([]);

    const node = applyChanges(openNode(os), outcome.stateChanges);
    const closed = (node.headState as { state: ClosedState }).state;
    expect(getSnapshot(closed.confirmedSnapshot).number).toBe(1n);
    expect(closed.confirmedSnapshot).toMatchObject({ kind: "ConfirmedSnapshot", signatures: fullSigs(snap1) });
    expect(closed.unconfirmedSnapshot).toBeNull();
  });

  test("close whose multisig does not verify keeps confirmed + unconfirmed snapshot", () => {
    const os = openAt(
      chsWith({
        localUTxO: [ENTRY_A],
        confirmedSnapshot: confirmed0,
        seenSnapshot: partialSeen(snap1),
      }),
    );
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnCloseTx",
        headId: HEAD_ID,
        snapshotNumber: 1n,
        contestationDeadline: DEADLINE_UTC,
        signatures: fullSigs(snapOther1), // complete, but over a different snapshot
      },
      newChainState: csAt(5n, 0x05),
    };
    const outcome = chainInput({ headState: { kind: "Open", state: os }, event, now: DEADLINE_UTC });
    checkGolden("close_observed_bogus_sigs", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["HeadClosed"]);
    expect(outcome.effects).toEqual([]);

    const node = applyChanges(openNode(os), outcome.stateChanges);
    const closed = (node.headState as { state: ClosedState }).state;
    expect(getSnapshot(closed.confirmedSnapshot).number).toBe(0n);
    expect(closed.unconfirmedSnapshot).not.toBeNull();
    expect(getSnapshot({ kind: "ConfirmedSnapshot", snapshot: closed.unconfirmedSnapshot!, signatures: noSigs }).number).toBe(1n);
  });

  test("close observation for another head is rejected NotOurHead", () => {
    const os = openAt(chsWith({ confirmedSnapshot: confirmed0 }));
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnCloseTx",
        headId: OTHER_HEAD_ID,
        snapshotNumber: 0n,
        contestationDeadline: DEADLINE_UTC,
        signatures: noSigs,
      },
      newChainState: csAt(5n, 0x05),
    };
    const outcome = chainInput({ headState: { kind: "Open", state: os }, event, now: DEADLINE_UTC });
    checkGolden("close_observed_other_head", outcome);
    expect(outcome).toEqual({ kind: "Error", error: { kind: "NotOurHead", ourHeadId: HEAD_ID, otherHeadId: OTHER_HEAD_ID } });
  });
});

// ---------------------------------------------------------------------------
// 5. Chain observation Contest
// ---------------------------------------------------------------------------
describe("Chain observation Contest (Lifecycle.onClosedChainContestTx)", () => {
  const closedStateWith = (overrides: Partial<ClosedState>): HeadState => ({
    kind: "Closed",
    state: {
      kind: "ClosedState",
      parameters,
      confirmedSnapshot: confirmed0,
      contestationDeadline: DEADLINE_UTC,
      readyToFanoutSent: false,
      chainState: csAt(5n, 0x05),
      headId: HEAD_ID,
      headSeed: HEAD_SEED,
      version: 0n,
      unconfirmedSnapshot: null,
      ...overrides,
    },
  });

  test("re-contests when observing a contest with an old snapshot", () => {
    const st = closedStateWith({ confirmedSnapshot: confirmed2, contestationDeadline: utcTimeFromPosixMillis(DEADLINE_POSIX_MS + 1000n) });
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnContestTx",
        headId: HEAD_ID,
        snapshotNumber: 1n,
        contestationDeadline: DEADLINE_UTC,
        signatures: noSigs,
      },
      newChainState: csAt(6n, 0x06),
    };
    const outcome = chainInput({ headState: st, event, now: DEADLINE_UTC });
    checkGolden("contest_observed_contests", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["HeadContested"]);
    expect(outcome.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: {
          kind: "ContestTx",
          headId: HEAD_ID,
          headParameters: parameters,
          openVersion: 0n,
          contestingSnapshot: confirmed2,
        },
      },
    ]);
  });

  test("contest carrying the withheld snapshot's full multisig adopts it (no re-contest)", () => {
    // Close with snapshot 0 first; in-flight snapshot 1 stays as unconfirmedSnapshot.
    const os = openAt(
      chsWith({
        localUTxO: [ENTRY_A],
        confirmedSnapshot: confirmed0,
        seenSnapshot: partialSeen(snap1),
      }),
    );
    const closeEvent: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnCloseTx",
        headId: HEAD_ID,
        snapshotNumber: 0n,
        contestationDeadline: utcTimeFromPosixMillis(DEADLINE_POSIX_MS + 1000n),
        signatures: noSigs,
      },
      newChainState: csAt(5n, 0x05),
    };
    const closeOutcome = chainInput({ headState: { kind: "Open", state: os }, event: closeEvent, now: DEADLINE_UTC });
    if (closeOutcome.kind !== "Continue") throw new Error("expected Continue");
    const afterClose = applyChanges(openNode(os), closeOutcome.stateChanges);
    expect(afterClose.headState.kind).toBe("Closed");
    expect((afterClose.headState as { state: ClosedState }).state.unconfirmedSnapshot).not.toBeNull();

    const contestEvent: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnContestTx",
        headId: HEAD_ID,
        snapshotNumber: 1n,
        contestationDeadline: DEADLINE_UTC,
        signatures: fullSigs(snap1),
      },
      newChainState: csAt(6n, 0x06),
    };
    const outcome = chainInput({ headState: afterClose.headState, event: contestEvent, now: DEADLINE_UTC });
    checkGolden("contest_observed_adopts_withheld", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["SnapshotConfirmed", "HeadContested"]);
    expect(outcome.effects).toEqual([]);

    const node = applyChanges(afterClose, outcome.stateChanges);
    const closed = (node.headState as { state: ClosedState }).state;
    expect(getSnapshot(closed.confirmedSnapshot).number).toBe(1n);
    expect(closed.confirmedSnapshot).toMatchObject({ kind: "ConfirmedSnapshot", signatures: fullSigs(snap1) });
    expect(closed.unconfirmedSnapshot).toBeNull();
    expect(closed.contestationDeadline).toEqual(DEADLINE_UTC);
  });

  test("contest whose multisig does not verify keeps the confirmed snapshot", () => {
    const st = closedStateWith({ unconfirmedSnapshot: snap1 });
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnContestTx",
        headId: HEAD_ID,
        snapshotNumber: 1n,
        contestationDeadline: DEADLINE_UTC,
        signatures: fullSigs(snapOther1),
      },
      newChainState: csAt(6n, 0x06),
    };
    const outcome = chainInput({ headState: st, event, now: DEADLINE_UTC });
    checkGolden("contest_observed_bogus_sigs", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["HeadContested"]);
    expect(outcome.effects).toEqual([]);
    const node = applyChanges(
      { kind: "NodeInSync", headState: st, deposits: new Map(), chainPointTime: { currentSlot: 5n, currentChainTime: initialChainTime, drift: 0n } },
      outcome.stateChanges,
    );
    const closed = (node.headState as { state: ClosedState }).state;
    expect(getSnapshot(closed.confirmedSnapshot).number).toBe(0n);
    expect(closed.unconfirmedSnapshot).not.toBeNull();
  });

  test("contest observation for another head is rejected NotOurHead", () => {
    const st = closedStateWith({});
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnContestTx",
        headId: OTHER_HEAD_ID,
        snapshotNumber: 1n,
        contestationDeadline: DEADLINE_UTC,
        signatures: noSigs,
      },
      newChainState: csAt(6n, 0x06),
    };
    const outcome = chainInput({ headState: st, event, now: DEADLINE_UTC });
    expect(outcome).toEqual({ kind: "Error", error: { kind: "NotOurHead", ourHeadId: HEAD_ID, otherHeadId: OTHER_HEAD_ID } });
  });
});

// ---------------------------------------------------------------------------
// 6. Tick / timers / out-of-sync / retransmit
// ---------------------------------------------------------------------------
describe("Tick / timers (Rules/Chain/Tick.hs)", () => {
  const closedHead = (overrides: Partial<ClosedState> = {}): HeadState => ({
    kind: "Closed",
    state: {
      kind: "ClosedState",
      parameters,
      confirmedSnapshot: confirmed0,
      contestationDeadline: DEADLINE_UTC,
      readyToFanoutSent: false,
      chainState: csAt(5n, 0x05),
      headId: HEAD_ID,
      headSeed: HEAD_SEED,
      version: 0n,
      unconfirmedSnapshot: null,
      ...overrides,
    },
  });

  test("tick exactly AT the contestation deadline does not notify readiness", () => {
    // The slot at the deadline converts via TimeHandle to the deadline UTCTime.
    const atDeadline = slotToUtcTime(DEADLINE_SLOT, GENESIS_TH);
    expect(utcTimeToPosixMs(atDeadline)).toBe(DEADLINE_POSIX_MS);
    const event: ChainEvent = {
      kind: "Tick",
      chainTime: atDeadline,
      chainPoint: point(DEADLINE_SLOT, 0xaa),
    };
    const outcome = chainInput({ headState: closedHead(), event, now: atDeadline, syncStatus: "InSync" });
    checkGolden("tick_at_deadline_no_ready", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["TickObserved"]);
    expect(outcome.effects).toEqual([]);
  });

  test("tick one slot past the deadline emits HeadIsReadyToFanout (strictly past)", () => {
    const event: ChainEvent = {
      kind: "Tick",
      chainTime: DEADLINE_NEXT_SLOT_UTC,
      chainPoint: point(START_SLOT + 105n, 0xab),
    };
    const outcome = chainInput({ headState: closedHead(), event, now: DEADLINE_NEXT_SLOT_UTC, syncStatus: "InSync" });
    checkGolden("tick_past_deadline_ready", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["TickObserved", "HeadIsReadyToFanout"]);
    expect(outcome.stateChanges[1]).toEqual({ kind: "HeadIsReadyToFanout", headId: HEAD_ID });
    expect(outcome.effects).toEqual([]);
  });

  test("ready-to-fanout notification is sent only once", () => {
    const event: ChainEvent = {
      kind: "Tick",
      chainTime: DEADLINE_NEXT_SLOT_UTC,
      chainPoint: point(START_SLOT + 105n, 0xab),
    };
    const outcome = chainInput({
      headState: closedHead({ readyToFanoutSent: true }),
      event,
      now: DEADLINE_NEXT_SLOT_UTC,
      syncStatus: "InSync",
    });
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["TickObserved"]);
  });

  test("tick inside the unsynced period stays synced; strictly past it becomes unsynced with exact drift", () => {
    const threshold = defaultUnsyncedPeriodFor(parameters.contestationPeriod); // 50s in ps
    expect(threshold).toBe(50_000_000_000_000n);
    const chainTime = slotToUtcTime(START_SLOT + 200n, GENESIS_TH);
    const atThresholdMs = 50_000n;

    // now = chainTime + threshold exactly: NOT strictly past -> stays InSync (no NodeUnsynced).
    const atNow = utcTimeFromPosixMillis(utcTimeToPosixMs(chainTime) + atThresholdMs);
    const stillInSync = chainInput({
      headState: idleHead(csAt(10n, 0x0a)),
      event: { kind: "Tick", chainTime, chainPoint: point(START_SLOT + 200n, 0x0c) },
      now: atNow,
      syncStatus: "InSync",
    });
    if (stillInSync.kind !== "Continue") throw new Error("expected Continue");
    expect(stillInSync.stateChanges.map((e) => e.kind)).toEqual(["TickObserved"]);

    // one millisecond past the threshold -> NodeUnsynced with drift = threshold + 1ms in picoseconds.
    const pastNow = utcTimeFromPosixMillis(utcTimeToPosixMs(chainTime) + atThresholdMs + 1n);
    const unsynced = chainInput({
      headState: idleHead(csAt(10n, 0x0a)),
      event: { kind: "Tick", chainTime, chainPoint: point(START_SLOT + 200n, 0x0c) },
      now: pastNow,
      syncStatus: "InSync",
    });
    checkGolden("tick_unsynced", unsynced);
    if (unsynced.kind !== "Continue") throw new Error("expected Continue");
    expect(unsynced.stateChanges.map((e) => e.kind)).toEqual(["TickObserved", "NodeUnsynced"]);
    expect(unsynced.stateChanges[1]).toEqual({
      kind: "NodeUnsynced",
      chainSlot: START_SLOT + 200n,
      chainTime,
      drift: threshold + 1_000_000_000n,
    });

    // catching up -> in sync when chainTime + threshold >= now (at equality).
    const synced = chainInput({
      headState: idleHead(csAt(10n, 0x0a)),
      event: { kind: "Tick", chainTime, chainPoint: point(START_SLOT + 200n, 0x0c) },
      now: atNow,
      syncStatus: "CatchingUp",
    });
    if (synced.kind !== "Continue") throw new Error("expected Continue");
    expect(synced.stateChanges.map((e) => e.kind)).toEqual(["TickObserved", "NodeSynced"]);
  });

  test("in-sync tick retransmits in-flight ReqSn/AckSn when leader owns the seen snapshot", () => {
    // alice is leader for snapshot 1, snapshot.version == open version 0.
    const os = openAt(chsWith({ confirmedSnapshot: confirmed0, seenSnapshot: partialSeen(snap1) }));
    const event: ChainEvent = {
      kind: "Tick",
      chainTime: slotToUtcTime(START_SLOT + 100n, GENESIS_TH),
      chainPoint: point(START_SLOT + 100n, 0x77),
    };
    const outcome = chainInput({ headState: { kind: "Open", state: os }, event, now: event.chainTime, syncStatus: "InSync" });
    checkGolden("tick_retransmit", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["TickObserved"]);
    expect(outcome.effects).toHaveLength(1);
    const effect = outcome.effects[0] as Extract<Effect, { kind: "NetworkRetransmission" }>;
    expect(effect.kind).toBe("NetworkRetransmission");
    expect(effect.policy).toEqual({ kind: "RetryWhenStalled", snapshotNumber: 1n, signatures: 2n });
    const kinds = effect.messages.map((m) => m.kind);
    expect(kinds).toEqual(["ReqSn", "ReqSn", "AckSn"]); // confirmed is empty -> header, header, AckSn
    expect(effect.messages[0]).toMatchObject({
      kind: "ReqSn",
      snapshotVersion: 0n,
      snapshotNumber: 1n,
      transactionIds: [],
      decommitTx: null,
      depositTxId: null,
    });
    const ack = effect.messages[2] as Extract<Effect, { kind: "NetworkRetransmission" }>["messages"][number] & { kind: "AckSn" };
    expect(ack.kind).toBe("AckSn");
    expect(bytesToHex(ack.signed)).toBe(bytesToHex(signSnapshot(aliceSk, snap1, crs)));
  });

  test("in-sync tick does not retransmit when the party is not the leader", () => {
    // bob is leader for snapshot 2, alice is not; snapshot2 version 0.
    const os = openAt(chsWith({ confirmedSnapshot: confirmed0, seenSnapshot: partialSeen(snap2) }));
    const event: ChainEvent = {
      kind: "Tick",
      chainTime: slotToUtcTime(START_SLOT + 100n, GENESIS_TH),
      chainPoint: point(START_SLOT + 100n, 0x77),
    };
    const outcome = chainInput({ headState: { kind: "Open", state: os }, event, now: event.chainTime, syncStatus: "InSync" });
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.effects).toEqual([]);
  });

  test("in-sync tick does not retransmit while catching up", () => {
    const os = openAt(chsWith({ confirmedSnapshot: confirmed0, seenSnapshot: partialSeen(snap1) }));
    const event: ChainEvent = {
      kind: "Tick",
      chainTime: slotToUtcTime(START_SLOT + 100n, GENESIS_TH),
      chainPoint: point(START_SLOT + 100n, 0x77),
    };
    const outcome = chainInput({
      headState: { kind: "Open", state: os },
      event,
      now: event.chainTime,
      syncStatus: "CatchingUp",
    });
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.effects).toEqual([]);
  });

  test("in-sync tick retransmits the matching decommit tx from allTxs / decommitTx", () => {
    // Build a decommit tx with one output, and a seen snapshot whose utxoToDecommit equals its produced UTxO.
    const body = new ConwayTxBody({
      inputs: [new ConwayUTxO({ utxoRef: ENTRY_A.utxoRef as TxOutRef, resolved: ENTRY_A.resolved as never })] as unknown as [
        ConwayUTxO,
        ...ConwayUTxO[],
      ],
      outputs: [outB(2_000_000n)],
      fee: 0n,
    });
    const tx = new ConwayTx({ body, witnesses: new ConwayTxWitnessSet({}) });
    tx.signWith(SEED_A);
    const decommitTx = tx.toCborBytes() as Tx;
    const txId = hexToBytes((tx as unknown as { id?: () => string }).id?.() ?? "", "txId");
    void txId;
    // Snapshot decommit set: the tx's produced output (same key/out shape as producedUTxO(tx)).
    const txBodyCbor = decommitTx;
    // Use producedUTxO via txDecommit's exported helper? Simpler: decode tx and build matching produced entry.
    // producedUTxO is imported from openSnapshot (same helper used by snapshot decode).
    // Build snapshot via a tx with confirmed? Use local produced helper from openSnapshot.
    const produced = producedUTxO(decommitTx);
    expect(produced).toHaveLength(1);
    const snapDecommit = snapshot({
      headId: HEAD_ID,
      version: 0n,
      number: 1n,
      confirmed: [],
      utxo: [ENTRY_A],
      utxoToCommit: null,
      depositTxId: null,
      utxoToDecommit: produced,
    });
    const seen = partialSeen(snapDecommit);
    const chs = chsWith({
      confirmedSnapshot: confirmed0,
      seenSnapshot: seen,
      allTxs: new Map([[bytesToHex(new Uint8Array(32).fill(0x99)), decommitTx]]),
      localTxs: [],
    });
    const os = openAt(chs);
    const event: ChainEvent = {
      kind: "Tick",
      chainTime: slotToUtcTime(START_SLOT + 100n, GENESIS_TH),
      chainPoint: point(START_SLOT + 100n, 0x77),
    };
    const outcome = chainInput({ headState: { kind: "Open", state: os }, event, now: event.chainTime, syncStatus: "InSync" });
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.effects).toHaveLength(1);
    const effect = outcome.effects[0] as Extract<Effect, { kind: "NetworkRetransmission" }>;
    expect(effect.kind).toBe("NetworkRetransmission");
    const header = effect.messages[0] as Extract<Effect, { kind: "NetworkRetransmission" }>["messages"][number] & { kind: "ReqSn" };
    expect(header.kind).toBe("ReqSn");
    expect(header.decommitTx).not.toBeNull();
    expect(bytesToHex(header.decommitTx as Uint8Array)).toBe(bytesToHex(decommitTx as Uint8Array));
    void txBodyCbor;
  });
});

// ---------------------------------------------------------------------------
// 7. Rollback (Rules/Chain/Rollback.hs)
// ---------------------------------------------------------------------------
describe("Rollback: re-post retained settlement + preserve phase (Rollback.hs)", () => {
  const finalizedAt = (snap: Snapshot, observedAtSlot: ChainSlot) => ({
    kind: "FinalizedSnapshot" as const,
    snapshot: { kind: "ConfirmedSnapshot" as const, snapshot: snap, signatures: fullSigs(snap) },
    observedAtSlot,
  });

  test("maybeRepostIncrementTx re-posts retained finalized settlement strictly before its observation slot", () => {
    const testIncrement = incSnapshot(DEP_TX_ID);
    const finalized = finalizedAt(testIncrement, 3n);
    void testIncrement;
    const mk = (rollbackSlot: ChainSlot) => {
      const outcome = runProgram(
        config,
        maybeRepostIncrementTx({
          headSeed: HEAD_SEED,
          headId: HEAD_ID,
          headParameters: parameters,
          pendingDeposits: new Map(),
          confirmedSnapshot: confirmed0,
          finalizedCommit: finalized,
          rolledBackSlot: rollbackSlot,
        }),
      );
      return outcome;
    };
    const before = mk(2n);
    checkGolden("rollback_increment_before_observation", before);
    if (before.kind !== "Continue") throw new Error("expected Continue");
    expect(before.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: {
          kind: "IncrementTx",
          headSeed: HEAD_SEED,
          headId: HEAD_ID,
          headParameters: parameters,
          incrementingSnapshot: finalized.snapshot,
          depositTxId: DEP_TX_ID,
        },
      },
    ]);

    // at the observation slot or later: NOT strictly before -> inert.
    expect(effectsOf(mk(3n))).toEqual([]);
    expect(effectsOf(mk(4n))).toEqual([]);
  });

  test("maybeRepostIncrementTx re-posts a confirmed increment whose deposit is still pending", () => {
    const confirmedInc = { kind: "ConfirmedSnapshot" as const, snapshot: incSnapshot(DEP_TX_ID), signatures: fullSigs(incSnapshot(DEP_TX_ID)) };
    const outcome = runProgram(
      config,
      maybeRepostIncrementTx({
        headSeed: HEAD_SEED,
        headId: HEAD_ID,
        headParameters: parameters,
        pendingDeposits: new Map([deposit("77".repeat(32))]),
        confirmedSnapshot: confirmedInc,
        finalizedCommit: null,
        rolledBackSlot: 0n,
      }),
    );
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: {
          kind: "IncrementTx",
          headSeed: HEAD_SEED,
          headId: HEAD_ID,
          headParameters: parameters,
          incrementingSnapshot: confirmedInc,
          depositTxId: DEP_TX_ID,
        },
      },
    ]);
  });

  test("maybeRepostDecrementTx re-posts retained finalized settlement strictly before observation slot", () => {
    const confirmedDec = { kind: "ConfirmedSnapshot" as const, snapshot: decSnapshot(), signatures: fullSigs(decSnapshot()) };
    const finalized = finalizedAt(confirmedDec.snapshot, 3n);
    const mk = (rollbackSlot: ChainSlot) =>
      runProgram(
        config,
        maybeRepostDecrementTx({
          headSeed: HEAD_SEED,
          headId: HEAD_ID,
          headParameters: parameters,
          pendingDecommitTx: null,
          confirmedSnapshot: confirmed0,
          finalizedDecommit: finalized,
          rolledBackSlot: rollbackSlot,
        }),
      );
    const before = mk(2n);
    checkGolden("rollback_decrement_before_observation", before);
    if (before.kind !== "Continue") throw new Error("expected Continue");
    expect(before.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: {
          kind: "DecrementTx",
          headSeed: HEAD_SEED,
          headId: HEAD_ID,
          headParameters: parameters,
          decrementingSnapshot: confirmedDec,
        },
      },
    ]);
    expect(effectsOf(mk(3n))).toEqual([]);
  });

  test("maybeRepostDecrementTx re-posts pending decommit with matching utxoToDecommit", () => {
    const confirmedDec = { kind: "ConfirmedSnapshot" as const, snapshot: decSnapshot(), signatures: fullSigs(decSnapshot()) };
    const outcome = runProgram(
      config,
      maybeRepostDecrementTx({
        headSeed: HEAD_SEED,
        headId: HEAD_ID,
        headParameters: parameters,
        pendingDecommitTx: new Uint8Array(64).fill(1) as Tx,
        confirmedSnapshot: confirmedDec,
        finalizedDecommit: null,
        rolledBackSlot: 1n,
      }),
    );
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: {
          kind: "DecrementTx",
          headSeed: HEAD_SEED,
          headId: HEAD_ID,
          headParameters: parameters,
          decrementingSnapshot: confirmedDec,
        },
      },
    ]);
  });

  test("rollback of an observed close: Closed phase retained with restored chainState and no effects", () => {
    const closedSt: HeadState = {
      kind: "Closed",
      state: {
        kind: "ClosedState",
        parameters,
        confirmedSnapshot: confirmed0,
        contestationDeadline: DEADLINE_UTC,
        readyToFanoutSent: false,
        chainState: csAt(5n, 0x05),
        headId: HEAD_ID,
        headSeed: HEAD_SEED,
        version: 0n,
        unconfirmedSnapshot: null,
      },
    };
    const rolledBackChainState = csAt(2n, 0x02);
    const event: ChainEvent = {
      kind: "Rollback",
      chainTime: slotToUtcTime(START_SLOT + 2n, GENESIS_TH),
      rolledBackChainState,
    };
    const outcome = chainInput({
      headState: closedSt,
      event,
      now: event.chainTime,
      syncStatus: "InSync",
    });
    checkGolden("rollback_closed_phase_retained", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([{ kind: "ChainRolledBack", chainState: rolledBackChainState }]);
    expect(outcome.effects).toEqual([]);

    const node = applyChanges(
      { kind: "NodeInSync", headState: closedSt, deposits: new Map(), chainPointTime: { currentSlot: 5n, currentChainTime: initialChainTime, drift: 0n } },
      outcome.stateChanges,
    );
    expect(node.headState.kind).toBe("Closed");
    const closed = (node.headState as { state: ClosedState }).state;
    expect(closed.chainState).toBe(rolledBackChainState);
    // ChainHistory truncation restores the state before the close observation.
    const history = aggregateChainStateHistory(initHistory(csAt(1n, 0x01)), {
      kind: "HeadClosed",
      headId: HEAD_ID,
      snapshotNumber: 0n,
      chainState: csAt(5n, 0x05),
      contestationDeadline: DEADLINE_UTC,
    });
    const afterRollback = aggregateChainStateHistory(history, {
      kind: "ChainRolledBack",
      chainState: rolledBackChainState,
    });
    expect(currentState(afterRollback).recordedAt).toEqual(point(1n, 0x01));
    expect((afterRollback.history as readonly ChainStateAt[]).map((cs) => cs.recordedAt)).toEqual([point(1n, 0x01)]);
  });

  test("rollback of an observed contest (closed head) keeps Closed with restored chainState", () => {
    const closedSt: HeadState = {
      kind: "Closed",
      state: {
        kind: "ClosedState",
        parameters,
        confirmedSnapshot: confirmed0,
        contestationDeadline: DEADLINE_UTC,
        readyToFanoutSent: false,
        chainState: csAt(6n, 0x06),
        headId: HEAD_ID,
        headSeed: HEAD_SEED,
        version: 0n,
        unconfirmedSnapshot: null,
      },
    };
    const rolledBackChainState = csAt(3n, 0x03);
    const event: ChainEvent = {
      kind: "Rollback",
      chainTime: slotToUtcTime(START_SLOT + 3n, GENESIS_TH),
      rolledBackChainState,
    };
    const outcome = chainInput({ headState: closedSt, event, now: event.chainTime, syncStatus: "InSync" });
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    const node = applyChanges(
      { kind: "NodeInSync", headState: closedSt, deposits: new Map(), chainPointTime: { currentSlot: 6n, currentChainTime: initialChainTime, drift: 0n } },
      outcome.stateChanges,
    );
    const closed = (node.headState as { state: ClosedState }).state;
    expect(node.headState.kind).toBe("Closed");
    expect(closed.chainState).toBe(rolledBackChainState);
  });

  test("rollback in an open head re-posts matching increment/decrement and emits ChainRolledBack", () => {
    const confirmedInc = { kind: "ConfirmedSnapshot" as const, snapshot: incSnapshot(DEP_TX_ID), signatures: fullSigs(incSnapshot(DEP_TX_ID)) };
    const os = openAt(chsWith({ confirmedSnapshot: confirmedInc, finalizedCommit: null, finalizedDecommit: null }));
    const event: ChainEvent = {
      kind: "Rollback",
      chainTime: slotToUtcTime(START_SLOT + 100n, GENESIS_TH),
      rolledBackChainState: csAt(4n, 0x04),
    };
    const outcome = chainInput({
      headState: { kind: "Open", state: os },
      event,
      now: event.chainTime,
      syncStatus: "InSync",
      pendingDeposits: new Map([deposit("77".repeat(32))]),
    });
    checkGolden("rollback_open_reposts_increment", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([{ kind: "ChainRolledBack", chainState: csAt(4n, 0x04) }]);
    expect(outcome.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: {
          kind: "IncrementTx",
          headSeed: HEAD_SEED,
          headId: HEAD_ID,
          headParameters: parameters,
          incrementingSnapshot: confirmedInc,
          depositTxId: DEP_TX_ID,
        },
      },
    ]);
  });
});

// ---------------------------------------------------------------------------
// 8. Snapshot settlement workflow (Settlement.hs)
// ---------------------------------------------------------------------------
describe("snapshot settlement: record finalization first, adopt matching signed settlement", () => {
  test("increment settlement records CommitFinalized first, then adopts a matching verified seen snapshot", () => {
    const openChs = chsWith({
      confirmedSnapshot: confirmed0,
      seenSnapshot: partialSeen(incSnapshot(DEP_TX_ID)),
      version: 0n,
    });
    const os = openAt(openChs);
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnIncrementTx",
        headId: HEAD_ID,
        newVersion: 1n,
        depositTxId: DEP_TX_ID,
        snapshotNumber: 1n,
        signatures: fullSigs(incSnapshot(DEP_TX_ID)),
      },
      newChainState: csAt(8n, 0x08),
    };
    const outcome = chainInput({ headState: { kind: "Open", state: os }, event, now: DEADLINE_UTC });
    checkGolden("settlement_increment_adopts", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["CommitFinalized", "SnapshotConfirmed"]);
    expect(outcome.stateChanges[0]).toEqual({
      kind: "CommitFinalized",
      chainState: csAt(8n, 0x08),
      headId: HEAD_ID,
      newVersion: 1n,
      depositTxId: DEP_TX_ID,
    });
    expect(outcome.effects).toEqual([]);
  });

  test("increment settlement without a matching seen snapshot records only CommitFinalized", () => {
    // seen snapshot carries a different depositTxId -> settlement does not match.
    const otherDep = hexToBytes("88".repeat(32), "otherDep");
    const openChs = chsWith({
      confirmedSnapshot: confirmed0,
      seenSnapshot: partialSeen(incSnapshot(otherDep)),
      version: 0n,
    });
    const os = openAt(openChs);
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnIncrementTx",
        headId: HEAD_ID,
        newVersion: 1n,
        depositTxId: DEP_TX_ID,
        snapshotNumber: 1n,
        signatures: fullSigs(incSnapshot(otherDep)),
      },
      newChainState: csAt(8n, 0x08),
    };
    const outcome = chainInput({ headState: { kind: "Open", state: os }, event, now: DEADLINE_UTC });
    checkGolden("settlement_increment_mismatch", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["CommitFinalized"]);
    expect(outcome.effects).toEqual([]);
  });

  test("increment settlement with invalid signatures records finalization first but does not adopt", () => {
    const openChs = chsWith({
      confirmedSnapshot: confirmed0,
      seenSnapshot: partialSeen(incSnapshot(DEP_TX_ID)),
      version: 0n,
    });
    const os = openAt(openChs);
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnIncrementTx",
        headId: HEAD_ID,
        newVersion: 1n,
        depositTxId: DEP_TX_ID,
        snapshotNumber: 1n,
        signatures: fullSigs(snapOther1),
      },
      newChainState: csAt(8n, 0x08),
    };
    const outcome = chainInput({ headState: { kind: "Open", state: os }, event, now: DEADLINE_UTC });
    checkGolden("settlement_increment_invalid_sigs", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["CommitFinalized"]);
  });

  test("decrement settlement records DecommitFinalized first, then adopts matching signed seen snapshot", () => {
    const openChs = chsWith({
      confirmedSnapshot: confirmed0,
      seenSnapshot: partialSeen(decSnapshot()),
      version: 0n,
    });
    const os = openAt(openChs);
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnDecrementTx",
        headId: HEAD_ID,
        newVersion: 1n,
        distributedUTxO: [ENTRY_B],
        snapshotNumber: 1n,
        signatures: fullSigs(decSnapshot()),
      },
      newChainState: csAt(8n, 0x08),
    };
    const outcome = chainInput({ headState: { kind: "Open", state: os }, event, now: DEADLINE_UTC });
    checkGolden("settlement_decrement_adopts", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["DecommitFinalized", "SnapshotConfirmed"]);
    expect(outcome.stateChanges[0]).toEqual({
      kind: "DecommitFinalized",
      chainState: csAt(8n, 0x08),
      headId: HEAD_ID,
      distributedUTxO: [ENTRY_B],
      newVersion: 1n,
    });
  });

  test("decrement settlement without utxoToDecommit in the seen snapshot does not adopt", () => {
    const openChs = chsWith({
      confirmedSnapshot: confirmed0,
      seenSnapshot: partialSeen(snap1),
      version: 0n,
    });
    const os = openAt(openChs);
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnDecrementTx",
        headId: HEAD_ID,
        newVersion: 1n,
        distributedUTxO: [ENTRY_B],
        snapshotNumber: 1n,
        signatures: fullSigs(snap1),
      },
      newChainState: csAt(8n, 0x08),
    };
    const outcome = chainInput({ headState: { kind: "Open", state: os }, event, now: DEADLINE_UTC });
    checkGolden("settlement_decrement_mismatch", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["DecommitFinalized"]);
  });

  test("settlement observation for another head is rejected NotOurHead", () => {
    const os = openAt(chsWith({ confirmedSnapshot: confirmed0, seenSnapshot: partialSeen(incSnapshot(DEP_TX_ID)) }));
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnIncrementTx",
        headId: OTHER_HEAD_ID,
        newVersion: 1n,
        depositTxId: DEP_TX_ID,
        snapshotNumber: 1n,
        signatures: fullSigs(incSnapshot(DEP_TX_ID)),
      },
      newChainState: csAt(8n, 0x08),
    };
    const outcome = chainInput({ headState: { kind: "Open", state: os }, event, now: DEADLINE_UTC });
    expect(outcome).toEqual({ kind: "Error", error: { kind: "NotOurHead", ourHeadId: HEAD_ID, otherHeadId: OTHER_HEAD_ID } });
  });

  test("maybeRequestSnapshotAfterVersionBump: leader requests only on advanced version and not collecting acks", () => {
    const request = {
      selectedHeadId: HEAD_ID,
      selectedVersion: 1n,
      selectedNumber: 1n,
      selectedTransactions: [] as Tx[],
      selectedDecommit: null,
      selectedDeposit: null,
    };
    const mk = (args: {
      party: Party;
      nextSnapshotNumber: bigint;
      version: bigint;
      newVersion: bigint;
      seenSnapshot: SeenSnapshot;
    }) =>
      runProgram(
        config,
        maybeRequestSnapshotAfterVersionBump({
          parameters,
          party: args.party,
          nextSnapshotNumber: args.nextSnapshotNumber,
          request,
          version: args.version,
          newVersion: args.newVersion,
          seenSnapshot: args.seenSnapshot,
        }),
      );
    const leader = mk({
      party: alice,
      nextSnapshotNumber: 1n, // alice is leader for snapshot 1
      version: 0n,
      newVersion: 1n,
      seenSnapshot: { kind: "LastSeenSnapshot", lastSeen: 0n },
    });
    checkGolden("maybe_request_advanced_version", leader);
    if (leader.kind !== "Continue") throw new Error("expected Continue");
    expect(leader.stateChanges).toEqual([{ kind: "SnapshotRequestDecided", snapshotNumber: 1n }]);
    expect(leader.effects).toHaveLength(1);
    expect(leader.effects[0]).toMatchObject({ kind: "NetworkEffect", message: { kind: "ReqSn", snapshotNumber: 1n } });

    // version not advanced
    expect(
      effectsOf(mk({ party: alice, nextSnapshotNumber: 1n, version: 1n, newVersion: 1n, seenSnapshot: { kind: "LastSeenSnapshot", lastSeen: 0n } })),
    ).toEqual([]);
    // collecting acks blocks the request
    expect(
      effectsOf(
        mk({
          party: alice,
          nextSnapshotNumber: 1n,
          version: 0n,
          newVersion: 1n,
          seenSnapshot: partialSeen(snap1),
        }),
      ),
    ).toEqual([]);
    // not leader for snapshot 2
    expect(
      effectsOf(mk({ party: alice, nextSnapshotNumber: 2n, version: 0n, newVersion: 1n, seenSnapshot: { kind: "LastSeenSnapshot", lastSeen: 1n } })),
    ).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 9. OnInitTx observation (Lifecycle.onIdleChainInitTx)
// ---------------------------------------------------------------------------
describe("Chain observation Init (Lifecycle.onIdleChainInitTx)", () => {
  test("matching parties/participants/period opens the head", () => {
    const initHeadId = HeadId.fromHex("dd".repeat(32));
    const headSeed = HeadSeed.fromHex("ee".repeat(32));
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnInitTx",
        headId: initHeadId,
        headSeed,
        headParameters: parameters,
        participants,
      },
      newChainState: csAt(1n, 0x01),
    };
    const idle: HeadState = idleHead(csAt(0n, 0x00));
    const outcome = chainInput({ headState: idle, event });
    checkGolden("init_opened", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([
      { kind: "HeadOpened", parameters, chainState: csAt(1n, 0x01), headId: initHeadId, headSeed, parties },
    ]);
  });

  test("mismatched contestation period is ignored (IgnoredHeadInitializing)", () => {
    const initHeadId = HeadId.fromHex("dd".repeat(32));
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnInitTx",
        headId: initHeadId,
        headSeed: HEAD_SEED,
        headParameters: { ...parameters, contestationPeriod: 50n },
        participants,
      },
      newChainState: csAt(1n, 0x01),
    };
    const idle: HeadState = idleHead(csAt(0n, 0x00));
    const outcome = chainInput({ headState: idle, event });
    checkGolden("init_ignored", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([
      { kind: "IgnoredHeadInitializing", headId: initHeadId, contestationPeriod: 50n, parties, participants },
    ]);
  });

  test("OnInitTx on an already-open head falls through to UnhandledInput", () => {
    const os = openAt(chsWith({ confirmedSnapshot: confirmed0 }));
    const event: ChainEvent = {
      kind: "Observation",
      observedTx: {
        kind: "OnInitTx",
        headId: HeadId.fromHex("dd".repeat(32)),
        headSeed: HEAD_SEED,
        headParameters: parameters,
        participants,
      },
      newChainState: csAt(1n, 0x01),
    };
    const st: HeadState = { kind: "Open", state: os };
    const outcome = chainInput({ headState: st, event });
    expect(outcome).toEqual({
      kind: "Error",
      error: {
        kind: "UnhandledInput",
        input: { kind: "ChainInput", chainEvent: event },
        currentHeadState: st,
      },
    });
  });
});

// ---------------------------------------------------------------------------
// 10. No IO in rules (acceptance 3)
// ---------------------------------------------------------------------------
describe("purity: rules modules import no IO", () => {
  const RULE_FILES = [
    "src/headLogic/closeContest.ts",
    "src/headLogic/chainHistory.ts",
    "src/headLogic/openSnapshot.ts",
    "src/headLogic/interpreter.ts",
    "src/headLogic/types.ts",
    "src/headLogic/state.ts",
    "src/headLogic/stateEvent.ts",
    "src/headLogic/txDecommit.ts",
  ];
  const IO_IMPORT = /from\s+["'](node:|bun:|fs|os|path|child_process|worker_threads)/;
  const IO_REQUIRE = /require\s*\(/;
  test("no rule module imports node:*/bun:* IO modules", () => {
    for (const file of RULE_FILES) {
      const text = readFileSync(join(ROOT, file), "utf8");
      expect(IO_IMPORT.test(text)).toBe(false);
      expect(IO_REQUIRE.test(text)).toBe(false);
    }
  });
});
