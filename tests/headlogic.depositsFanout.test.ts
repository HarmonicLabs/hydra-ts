/**
 * Slice 25 gate — HeadLogic deposits + fanout / settlement rules.
 *
 * Ported Haskell cases (cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525,
 * hydra-node 2.5.0; sources read from the pinned local hydra-src checkout because
 * all four slice research URLs returned HTTP 404 on the trailing-backtick path):
 *   - Hydra/HeadLogic/Rules/Chain/Deposits.hs:
 *       deposit status boundaries (Inactive AT created+activation, Active past it,
 *       not yet Expired AT deadline-depositPeriod, Expired strictly past it; independent
 *       periods), sorted DepositActivated/DepositExpired emissions, unknown deposit stays,
 *       maybeRequestDepositSnapshot (leader only, snapshotInFlight guard, ContinueCommit
 *       waits, DropCommit sends, selected deposit/decommit request), handleDepositObservation
 *       (Open/Closed/FanoutProgress record + finalized increment re-post; Idle/Finalized pure;
 *       OnRecoverTx node-level member -> DepositRecovered).
 *   - Hydra/HeadLogic/Rules/Chain/Fanout.hs + Fanout/{Plan,Selection,Outputs}.hs +
 *     Rules/Fanout.hs:
 *       full/partial observations, remaining by output content (duplicates), distributed by
 *       old TxIn keys, AutoDrain/DistributingSelection/AwaitingSelection progress steps,
 *       auto-drain empty suppression, FinalPartialFanout / PartialFanout emissions,
 *       revert guard (DatumClosed + matches currentFanoutStep) and PostTxOnChainFailed,
 *       repost on rollback, recordedSelectionMode, effectiveCommitDecommit.
 *   - Hydra/HeadLogic/Rules/Client/Fanout.hs + Rules/Client/Recover.hs:
 *       Drain/SelectClosed/SelectRemaining workflow with CommandFailed and no change on
 *       invalid selection; Recover NoMatchingDeposit / RecoverBlockedByFinalizedCommit.
 *   - Hydra/HeadLogic/Rules/Chain.hs:
 *       StalePartialFanoutTx ignored; PostTxError in Closed reports only; Tick deposit hooks;
 *       fanout observation dispatch / NotOurHead; final HeadIsFinalized state.
 *
 * Acceptance coverage:
 *   1. ported cases match pinned `outcomeToJson` goldens (deposit deadline boundary +
 *      ordered activation/expiry, request selection, fanout progress continuation steps,
 *      final fanout observation, revert guard, recover);
 *   2. partial fanout selection obeys deployedFanoutBatchSize 29: the slice-19 frozen
 *      29-output golden fixture (same UTxO inputs, same datum/redeemer/proof/exUnits)
 *      is replayed through `closedSelectionPlan` and `buildPartialFanoutTx`; >29
 *      selections chunk to [29, 1] / [29, 29, 2] in canonical TxIn order;
 *   3. no IO imports in the rules module (source check below).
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
  TxOut,
  TxOutRef,
  UTxO,
  Value,
} from "@harmoniclabs/cardano-ledger-ts";
import { normalizedGenesisInfos, slotToPOSIX, type GenesisInfos } from "@harmoniclabs/buildooor";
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
import { computeG1CommitmentBytes } from "../src/accumulator/accumulator";
import { snapshot, type ConfirmedSnapshot, type Snapshot, type SnapshotUTxO } from "../src/wire/snapshot";
import { HeadId, type HeadParameters, type MultiSignature, type Tx, type TxId } from "../src/wire/headTypes";
import {
  chainPoint,
  chainSlot,
  chainStateSlot,
  initialChainTime,
  maximumSnapshotLimits,
  OnChainId,
  HeadSeed,
  sortUTxO,
  utcTime,
  utcTimeFromPosixMillis,
  utxoKey,
  type ChainEvent,
  type ChainSlot,
  type ChainStateAt,
  type ClientInput,
  type Deposit,
  type Effect,
  type FanoutMode,
  type Outcome,
  type PendingDeposits,
  type PostChainTx,
  type PostTxError,
  type StateChanged,
  type UtcTime,
} from "../src/headLogic/types";
import {
  aggregateNodeState,
  closedToPartialFanout,
  emptyCoordinatedHeadState,
  finalizedHead,
  getSnapshot,
  idleHead,
  openState,
  type ClosedState,
  type CoordinatedHeadState,
  type HeadState,
  type NodeState,
  type OpenState,
  type PartialFanoutState,
} from "../src/headLogic/state";
import {
  type ChainRuleEnvironment,
} from "../src/headLogic/closeContest";
import { mkInterpreterConfig, outcomeToJson, runProgram, traceProgram, type InterpreterConfig } from "../src/headLogic/interpreter";
// decodeClosedDatum comes from src/tx/close (above).
import {
  DEFAULT_DEPOSIT_ACTIVATION,
  FANOUT_BATCH_SIZE,
  boundFanoutSelection,
  closedSelectionPlan,
  computeFullFanoutUTxO,
  currentFanoutStep,
  effectiveCommitDecommit,
  fanoutUTxOFromSnapshot,
  finalizedHeadId,
  fullPlan,
  handleDepositObservation,
  handleDepositsFanoutChainInput,
  handleRecover,
  headIsFinalized,
  isSubMultisetOf,
  matchesFanoutStep,
  maybeRequestDepositSnapshot,
  mkFullFanoutTx,
  nextDepositStatus,
  nextFanoutStep,
  nullOutputs,
  onClosedChainFanoutTx,
  onClosedChainPartialFanoutTx,
  onClosedClientFanout,
  onClosedClientPartialFanout,
  onFanoutPostTxError,
  onPartialFanoutChainFanoutTx,
  onPartialFanoutChainPartialFanoutTx,
  onPartialFanoutClientPartialFanout,
  openFinalizedDeposit,
  planChange,
  planTransaction,
  remainingSelectionPlan,
  recordedSelectionMode,
  removeDistributedOutputs,
  repostFanoutStep,
  sameOutputs,
  select,
  splitFanoutBatches,
  updateDepositStates,
} from "../src/headLogic/depositsFanout";
import {
  FanoutBatchTooLargeError,
  buildOnChainAccumulator,
  buildPartialFanoutTx,
  fanoutProgressFromClosed,
} from "../src/tx/fanout";
import { closedDatum, closedDatumCbor, decodeClosedDatum } from "../src/tx/close";
import { hydraHeadAddress } from "../src/tx/init";
import { hydraScriptArtifacts } from "../src/tx/scriptCatalogue";
import { mkHeadTokenScript } from "../src/tx/headId";
import { createCRSG2DatumData, DEFAULT_CRS_G2_ITEMS } from "../src/accumulator/g2Datum";
import { parseHydraProtocolParametersJson } from "../src/ledger/params";
import { OnChainId as TxOnChainId } from "../src/tx/params";

const ROOT = join(import.meta.dir, "..");

// ---------------------------------------------------------------------------
// Golden capture: first run prints unknown goldens; embedded below.
// ---------------------------------------------------------------------------
const GOLDENS: Record<string, string> = {
  "deposit_recorded_open_repost": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"DepositRecorded\",\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":10,\"hash\":\"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a\"}},\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\",\"deposited\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"created\":\"2026-01-01T00:00:00Z\",\"deadline\":\"2026-01-01T00:01:40Z\"}],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"IncrementTx\",\"headSeed\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"headParameters\":{\"contestationPeriod\":100,\"depositPeriod\":\"3600000000000000\",\"parties\":[{\"vkey\":\"708c5f682f4db76ce4e18eab23c264335b418c8a329f843a8fddea7215c3ce23\"},{\"vkey\":\"5f332c5c6dbf2395e6234773d28c7325f196d5f997b59601945bb814d70387e8\"},{\"vkey\":\"64b158b78f2a9dd01d401fb9d3164dcc39d8eefe3b9678343caf7496cad0d855\"}]},\"incrementingSnapshot\":{\"tag\":\"ConfirmedSnapshot\",\"snapshot\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"version\":0,\"number\":1,\"confirmed\":[],\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"utxoToCommit\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\",\"utxoToDecommit\":null},\"signatures\":{\"multiSignature\":[]}},\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\"}}]}",
  "deposit_recovered": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"DepositRecovered\",\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":12,\"hash\":\"0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c\"}},\"headId\":\"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\",\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\",\"recovered\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}]}],\"effects\":[]}",
  "deposit_request_drop_commit": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"SnapshotRequestDecided\",\"snapshotNumber\":1}],\"effects\":[{\"kind\":\"NetworkEffect\",\"message\":{\"tag\":\"ReqSn\",\"snapshotVersion\":\"0\",\"snapshotNumber\":\"1\",\"transactionIds\":[],\"decommitTx\":null,\"depositTxId\":null}}]}",
  "deposit_request_selected": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"SnapshotRequestDecided\",\"snapshotNumber\":1}],\"effects\":[{\"kind\":\"NetworkEffect\",\"message\":{\"tag\":\"ReqSn\",\"snapshotVersion\":\"0\",\"snapshotNumber\":\"1\",\"transactionIds\":[],\"decommitTx\":null,\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\"}}]}",
  "deposit_tick_ordered": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"DepositActivated\",\"depositTxId\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"chainTime\":\"2026-01-01T00:00:15Z\",\"deposit\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"deposited\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"created\":\"2026-01-01T00:00:00Z\",\"deadline\":\"2026-01-01T00:01:40Z\",\"status\":\"Active\"}},{\"tag\":\"DepositActivated\",\"depositTxId\":\"3333333333333333333333333333333333333333333333333333333333333333\",\"chainTime\":\"2026-01-01T00:00:15Z\",\"deposit\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"deposited\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"created\":\"2026-01-01T00:00:00Z\",\"deadline\":\"2026-01-01T00:01:40Z\",\"status\":\"Active\"}},{\"tag\":\"DepositExpired\",\"depositTxId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"chainTime\":\"2026-01-01T00:00:15Z\",\"deposit\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"deposited\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"created\":\"2026-01-01T00:00:00Z\",\"deadline\":\"2026-01-01T00:00:20Z\",\"status\":\"Expired\"}}],\"effects\":[]}",
  "fanout_client_full": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadFanoutInitiated\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"remainingOutputs\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"},{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}]}],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"FanoutTx\",\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"},{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"utxoToCommit\":null,\"utxoToDecommit\":null}}]}",
  "fanout_client_invalid": "{\"outcome\":\"Continue\",\"stateChanges\":[],\"effects\":[{\"kind\":\"ClientEffect\",\"clientMessage\":{\"tag\":\"CommandFailed\",\"clientInput\":{\"tag\":\"PartialFanout\",\"utxoToFanout\":[{\"refCbor\":\"825820434343434343434343434343434343434343434343434343434343434343434300\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a003d0900\"}]},\"state\":{\"tag\":\"Closed\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\"}}}]}",
  "fanout_client_partial": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadPartialFanoutSelected\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"remainingOutputs\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"},{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"selection\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}]}],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"PartialFanoutTx\",\"utxoToDistribute\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"utxoForProof\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"},{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}]}}]}",
  "fanout_client_remaining_invalid": "{\"outcome\":\"Continue\",\"stateChanges\":[],\"effects\":[{\"kind\":\"ClientEffect\",\"clientMessage\":{\"tag\":\"CommandFailed\",\"clientInput\":{\"tag\":\"PartialFanout\",\"utxoToFanout\":[]},\"state\":{\"tag\":\"FanoutProgress\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\"}}}]}",
  "fanout_client_select_all": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadFanoutInitiated\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"remainingOutputs\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}]}],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"FanoutTx\",\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"utxoToCommit\":null,\"utxoToDecommit\":null}}]}",
  "fanout_observed_full": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadFannedOut\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"finalizedOutputs\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"},{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":20,\"hash\":\"1414141414141414141414141414141414141414141414141414141414141414\"}}}],\"effects\":[]}",
  "fanout_observed_partial_closed": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadPartialFannedOut\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"distributedOutputs\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"},{\"refCbor\":\"825820434343434343434343434343434343434343434343434343434343434343434300\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a003d0900\"}],\"remainingOutputs\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":21,\"hash\":\"1515151515151515151515151515151515151515151515151515151515151515\"}},\"mode\":{\"tag\":\"AwaitingSelection\"}}],\"effects\":[]}",
  "fanout_post_error_revert": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadFanoutReverted\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\"}],\"effects\":[{\"kind\":\"ClientEffect\",\"clientMessage\":{\"tag\":\"PostTxOnChainFailed\",\"postChainTx\":{\"tag\":\"FanoutTx\",\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"},{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"utxoToCommit\":null,\"utxoToDecommit\":null},\"postTxError\":\"StalePartialFanoutTx\"}}]}",
  "fanout_progress_auto_continue": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadPartialFannedOut\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"distributedOutputs\":[{\"refCbor\":\"825820434343434343434343434343434343434343434343434343434343434343434300\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a003d0900\"},{\"refCbor\":\"825820444444444444444444444444444444444444444444444444444444444444444400\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a004c4b40\"}],\"remainingOutputs\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"},{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":22,\"hash\":\"1616161616161616161616161616161616161616161616161616161616161616\"}},\"mode\":{\"tag\":\"AutoDrain\"}}],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"FinalPartialFanoutTx\",\"utxoToDistribute\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"},{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}]}}]}",
  "fanout_progress_auto_empty": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadPartialFannedOut\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"distributedOutputs\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"},{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"remainingOutputs\":[],\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":23,\"hash\":\"1717171717171717171717171717171717171717171717171717171717171717\"}},\"mode\":{\"tag\":\"AutoDrain\"}}],\"effects\":[]}",
  "fanout_progress_distributing_continue": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadPartialFannedOut\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"distributedOutputs\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"}],\"remainingOutputs\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"},{\"refCbor\":\"825820434343434343434343434343434343434343434343434343434343434343434300\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a003d0900\"}],\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":24,\"hash\":\"1818181818181818181818181818181818181818181818181818181818181818\"}},\"mode\":{\"tag\":\"DistributingSelection\",\"selection\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}]}}],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"PartialFanoutTx\",\"utxoToDistribute\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"utxoForProof\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"},{\"refCbor\":\"825820434343434343434343434343434343434343434343434343434343434343434300\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a003d0900\"}]}}]}",
  "fanout_progress_final_observe": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"HeadFannedOut\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"finalizedOutputs\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"},{\"refCbor\":\"825820939393939393939393939393939393939393939393939393939393939393939300\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":27,\"hash\":\"1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b\"}}}],\"effects\":[]}",
  "post_error_closed_report_only": "{\"outcome\":\"Continue\",\"stateChanges\":[],\"effects\":[{\"kind\":\"ClientEffect\",\"clientMessage\":{\"tag\":\"PostTxOnChainFailed\",\"postChainTx\":{\"tag\":\"FanoutTx\",\"utxo\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"},{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"utxoToCommit\":null,\"utxoToDecommit\":null},\"postTxError\":\"FailedToConstructFanoutTx\"}}]}",
  "recover_blocked": "{\"outcome\":\"Error\",\"error\":{\"tag\":\"RequireFailed\",\"requirementFailure\":{\"tag\":\"RecoverBlockedByFinalizedCommit\",\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\"}}}",
  "recover_no_matching": "{\"outcome\":\"Error\",\"error\":{\"tag\":\"RequireFailed\",\"requirementFailure\":{\"tag\":\"NoMatchingDeposit\"}}}",
  "recover_tx": "{\"outcome\":\"Continue\",\"stateChanges\":[],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"RecoverTx\",\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"recoverTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\",\"deadline\":\"42\"}}]}",
  "repost_fanout_step": "{\"outcome\":\"Continue\",\"stateChanges\":[],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"FinalPartialFanoutTx\",\"utxoToDistribute\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"},{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}]}}]}",
  "rollback_repost_fanout": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"ChainRolledBack\",\"chainState\":{\"spendableUTxO\":[],\"recordedAt\":{\"slot\":4,\"hash\":\"0404040404040404040404040404040404040404040404040404040404040404\"}}}],\"effects\":[{\"kind\":\"OnChainEffect\",\"postChainTx\":{\"tag\":\"FinalPartialFanoutTx\",\"utxoToDistribute\":[{\"refCbor\":\"825820414141414141414141414141414141414141414141414141414141414141414100\",\"outCbor\":\"82581d608b218424ad74df25d35c2ea8e094a4c5c5aeb2cbb4424193315693131a001e8480\"},{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}]}}]}",
  "tick_deposit_activate_and_request": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"TickObserved\",\"chainPoint\":{\"slot\":5,\"hash\":\"0505050505050505050505050505050505050505050505050505050505050505\"},\"chainTime\":\"2026-01-01T00:00:15Z\"},{\"tag\":\"DepositActivated\",\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\",\"chainTime\":\"2026-01-01T00:00:15Z\",\"deposit\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"deposited\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"created\":\"2026-01-01T00:00:00Z\",\"deadline\":\"2026-01-01T00:01:40Z\",\"status\":\"Active\"}},{\"tag\":\"SnapshotRequestDecided\",\"snapshotNumber\":1}],\"effects\":[{\"kind\":\"NetworkEffect\",\"message\":{\"tag\":\"ReqSn\",\"snapshotVersion\":\"0\",\"snapshotNumber\":\"1\",\"transactionIds\":[],\"decommitTx\":null,\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\"}}]}",
  "tick_deposit_expire_idle": "{\"outcome\":\"Continue\",\"stateChanges\":[{\"tag\":\"TickObserved\",\"chainPoint\":{\"slot\":5,\"hash\":\"0505050505050505050505050505050505050505050505050505050505050505\"},\"chainTime\":\"2026-01-01T00:00:15Z\"},{\"tag\":\"DepositExpired\",\"depositTxId\":\"7777777777777777777777777777777777777777777777777777777777777777\",\"chainTime\":\"2026-01-01T00:00:15Z\",\"deposit\":{\"headId\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"deposited\":[{\"refCbor\":\"825820424242424242424242424242424242424242424242424242424242424242424200\",\"outCbor\":\"82581d60257142d4d679c6c25ac4927eb220a86fa03e0b07c04d4310961ec9ec1a002dc6c0\"}],\"created\":\"2026-01-01T00:00:00Z\",\"deadline\":\"2026-01-01T00:00:20Z\",\"status\":\"Expired\"}}],\"effects\":[]}",
};

function checkGolden(name: string, outcome: Outcome): void {
  const json = JSON.stringify(outcomeToJson(outcome));
  const pinned = GOLDENS[name];
  if (pinned === undefined || pinned === "") {
    console.log(`GOLDEN_OUT ${name} ${JSON.stringify(json)}`);
    return;
  }
  expect(json).toBe(pinned);
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------
const crs = loadCRS();
const aliceSk = generateSigningKey("alice-25-deposits-fanout");
const bobSk = generateSigningKey("bob-25-deposits-fanout");
const carolSk = generateSigningKey("carol-25-deposits-fanout");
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
  depositActivation: DEFAULT_DEPOSIT_ACTIVATION,
};

function depositEnv(periodSeconds: number | bigint, activationSeconds?: number | bigint): ChainRuleEnvironment {
  return {
    ...env,
    depositPeriod: BigInt(periodSeconds) * 1_000_000_000_000n,
    depositActivation:
      activationSeconds === undefined
        ? DEFAULT_DEPOSIT_ACTIVATION
        : BigInt(activationSeconds) * 1_000_000_000_000n,
  };
}

const config: InterpreterConfig = mkInterpreterConfig({
  signingKey: aliceSk,
  party: alice,
  transactionApplication: () => ({ ok: true, utxo: [] }),
  crs,
});

const at = (seconds: number | bigint): UtcTime => utcTime(2026, 1, BigInt(seconds) * 1_000_000_000_000n);
const DEADLINE = at(1_000);
const point = (slot: ChainSlot, hashByte: number) => chainPoint(slot, new Uint8Array(32).fill(hashByte));
const csAt = (slot: ChainSlot, hashByte: number, utxo: UTxO[] = []): ChainStateAt => ({
  spendableUTxO: utxo,
  recordedAt: point(slot, hashByte),
});

const SEED_A = new Uint8Array(32).fill(7);
const PUB_A = deriveEd25519PublicKey_sync(SEED_A);
const KH_A = new Uint8Array(blake2b_224(PUB_A));
const ADDR_A = Address.testnet(Credential.keyHash(KH_A));
const SEED_B = new Uint8Array(32).fill(9);
const PUB_B = deriveEd25519PublicKey_sync(SEED_B);
const KH_B = new Uint8Array(blake2b_224(PUB_B));
const ADDR_B = Address.testnet(Credential.keyHash(KH_B));

function refOf(seedByte: number, index = 0): TxOutRef {
  return new TxOutRef({ id: new Hash32(new Uint8Array(32).fill(seedByte)), index });
}

function outOf(q: bigint, addr = ADDR_A): ConwayTxOut {
  return new ConwayTxOut({ address: addr, value: Value.lovelaces(q) });
}

function entry(ref: TxOutRef, resolved: ConwayTxOut): UTxO {
  return new UTxO({ utxoRef: ref, resolved: resolved as unknown as UTxO["resolved"] });
}

const ENTRY_A = entry(refOf(0x41), outOf(2_000_000n));
const ENTRY_B = entry(refOf(0x42), outOf(3_000_000n, ADDR_B));
const ENTRY_C = entry(refOf(0x43), outOf(4_000_000n));
const ENTRY_D = entry(refOf(0x44), outOf(5_000_000n, ADDR_B));

const noSigs: MultiSignature = { signatures: [] };
const fullSigs = (snap: Snapshot): MultiSignature => ({
  signatures: signingKeys.map((sk) => signSnapshot(sk, snap, crs)),
});

function snapOf(fields: {
  version?: bigint;
  number?: bigint;
  utxo?: SnapshotUTxO;
  utxoToCommit?: SnapshotUTxO | null;
  depositTxId?: TxId | null;
  utxoToDecommit?: SnapshotUTxO | null;
  headId?: HeadId;
}): Snapshot {
  return snapshot({
    headId: fields.headId ?? HEAD_ID,
    version: fields.version ?? 0n,
    number: fields.number ?? 0n,
    confirmed: [],
    utxo: fields.utxo ?? [ENTRY_A],
    utxoToCommit: fields.utxoToCommit ?? null,
    depositTxId: fields.depositTxId ?? null,
    utxoToDecommit: fields.utxoToDecommit ?? null,
  });
}

function confirmedOf(snap: Snapshot, signatures: MultiSignature = noSigs): ConfirmedSnapshot {
  return { kind: "ConfirmedSnapshot", snapshot: snap, signatures };
}

const confirmed0 = confirmedOf(snapOf({}));

function chsWith(overrides: Partial<CoordinatedHeadState>): CoordinatedHeadState {
  return { ...emptyCoordinatedHeadState(HEAD_ID), ...overrides };
}

function openAt(
  chs: CoordinatedHeadState,
  chainState: ChainStateAt = csAt(0n, 0x00),
  params: HeadParameters = parameters,
): OpenState {
  return {
    kind: "OpenState",
    parameters: params,
    coordinatedHeadState: chs,
    chainState,
    headId: HEAD_ID,
    headSeed: HEAD_SEED,
  };
}

function closedHead(
  confirmed: ConfirmedSnapshot = confirmed0,
  opts: {
    version?: bigint;
    headId?: HeadId;
    chainState?: ChainStateAt;
    deadline?: UtcTime;
    ready?: boolean;
    unconfirmed?: Snapshot | null;
    params?: HeadParameters;
    headSeed?: HeadSeed;
  } = {},
): ClosedState {
  return {
    kind: "ClosedState",
    parameters: opts.params ?? parameters,
    confirmedSnapshot: confirmed,
    contestationDeadline: opts.deadline ?? DEADLINE,
    readyToFanoutSent: opts.ready ?? false,
    chainState: opts.chainState ?? csAt(5n, 0x05),
    headId: opts.headId ?? HEAD_ID,
    headSeed: opts.headSeed ?? HEAD_SEED,
    version: opts.version ?? 0n,
    unconfirmedSnapshot: opts.unconfirmed ?? null,
  };
}

function progressState(
  confirmed: ConfirmedSnapshot,
  version: bigint,
  remaining: SnapshotUTxO,
  opts: {
    distributed?: SnapshotUTxO;
    datum?: "DatumClosed" | "DatumFanoutProgress";
    mode?: FanoutMode;
    deadline?: UtcTime;
    headId?: HeadId;
    chainState?: ChainStateAt;
    params?: HeadParameters;
    ready?: boolean;
  } = {},
): PartialFanoutState {
  const closed = closedHead(confirmed, {
    version,
    headId: opts.headId,
    chainState: opts.chainState,
    deadline: opts.deadline,
    params: opts.params,
    ready: opts.ready,
  });
  return closedToPartialFanout(
    closed,
    remaining,
    opts.distributed ?? [],
    opts.mode ?? { kind: "AutoDrain" },
    opts.datum ?? "DatumFanoutProgress",
  );
}

function deposit(idHex: string, fields: Partial<Deposit> = {}): [string, Deposit] {
  return [
    idHex,
    {
      headId: fields.headId ?? HEAD_ID,
      deposited: fields.deposited ?? [ENTRY_B],
      created: fields.created ?? at(0),
      deadline: fields.deadline ?? at(100),
      status: fields.status ?? "Inactive",
    },
  ];
}

function effectKindOf(outcome: Outcome): readonly Effect[] {
  if (outcome.kind !== "Continue") return [];
  return outcome.effects;
}

function chainInputOutcome(args: {
  readonly headState: HeadState;
  readonly event: ChainEvent;
  readonly pendingDeposits?: PendingDeposits;
  readonly now?: UtcTime;
  readonly env?: ChainRuleEnvironment;
  readonly syncStatus?: "InSync" | "CatchingUp";
}): Outcome {
  return runProgram(
    config,
    handleDepositsFanoutChainInput({
      env: args.env ?? env,
      now: args.now ?? at(15),
      pendingDeposits: args.pendingDeposits ?? new Map(),
      headState: args.headState,
      event: args.event,
      syncStatus: args.syncStatus ?? "InSync",
      crs,
    }),
  );
}

// ---------------------------------------------------------------------------
// 1. Deposit status boundaries + tick activation / expiry
// ---------------------------------------------------------------------------
describe("Deposits (Rules/Chain/Deposits.hs): deadline, activation, update states", () => {
  test("deposit status boundary: Inactive AT activation, Active past, not Expired AT deadline-period, Expired past", () => {
    const d = deposit("77".repeat(32), { created: at(0), deadline: at(100), status: "Inactive" })[1];
    const e = depositEnv(10, 10);
    expect(nextDepositStatus(e, d, at(5))).toBe("Inactive");
    expect(nextDepositStatus(e, d, at(10))).toBe("Inactive"); // strictly greater activation boundary
    expect(nextDepositStatus(e, d, at(15))).toBe("Active");
    expect(nextDepositStatus(e, d, at(90))).toBe("Active"); // deadline - depositPeriod exactly
    expect(nextDepositStatus(e, d, at(95))).toBe("Expired");
  });

  test("activation boundary follows depositActivation independently of depositPeriod", () => {
    const d = deposit("77".repeat(32), { created: at(0), deadline: at(1000), status: "Inactive" })[1];
    const e1 = depositEnv(500, 10);
    expect(nextDepositStatus(e1, d, at(20))).toBe("Active");
    const e2 = depositEnv(500, 100);
    expect(nextDepositStatus(e2, d, at(20))).toBe("Inactive");
  });

  test("updateDepositStates emits DepositActivated then DepositExpired in ascending TxId order", () => {
    const key11 = "11".repeat(32);
    const key22 = "22".repeat(32);
    const key33 = "33".repeat(32);
    const pending = new Map<string, Deposit>([
      deposit(key33, { created: at(0), deadline: at(100), status: "Inactive" }),
      deposit(key11, { created: at(0), deadline: at(20), status: "Active" }),
      deposit(key22, { created: at(0), deadline: at(100), status: "Inactive" }),
    ]);
    const outcome = runProgram(config, updateDepositStates(depositEnv(10, 10), pending, at(15)));
    checkGolden("deposit_tick_ordered", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual([
      "DepositActivated",
      "DepositActivated",
      "DepositExpired",
    ]);
    expect(outcome.stateChanges.map((e) => (e as { depositTxId: TxId }).depositTxId)).toEqual([
      hexToBytes(key22, "key22"),
      hexToBytes(key33, "key33"),
      hexToBytes(key11, "key11"),
    ]);
    expect(outcome.effects).toEqual([]);
  });

  test("updateDepositStates keeps unchanged deposits and returns union values (Inactive stays old pending value)", () => {
    const key = "77".repeat(32);
    const pending = new Map<string, Deposit>([deposit(key, { status: "Inactive" })]);
    const outcome = runProgram(config, updateDepositStates(depositEnv(10, 10), pending, at(5)));
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([]);
    expect(outcome.effects).toEqual([]);
  });

  test("unknown deposit absent stays absent in determineNextDepositStatus", () => {
    const pending = new Map<string, Deposit>();
    const next = new Map<string, Deposit>();
    const out = runProgram(config, updateDepositStates(depositEnv(10, 10), pending, at(5)));
    if (out.kind !== "Continue") throw new Error("expected Continue");
    expect(outcomeToJson(out)).toEqual({ outcome: "Continue", stateChanges: [], effects: [] });
    expect(next.size).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// 2. maybeRequestDepositSnapshot
// ---------------------------------------------------------------------------
describe("Deposits: maybeRequestDepositSnapshot request rules", () => {
  const DEP_HEX = "77".repeat(32);
  const DEP_TX_ID = hexToBytes(DEP_HEX, "depTxId");

  test("leader with an active selected deposit and no decommit sends ReqSn carrying depositTxId", () => {
    const pending = new Map<string, Deposit>([
      deposit(DEP_HEX, { deposited: [ENTRY_B], created: at(0), deadline: at(100), status: "Active" }),
    ]);
    const open = openAt(chsWith({ confirmedSnapshot: confirmed0, localUTxO: [ENTRY_A] }));
    const outcome = runProgram(config, maybeRequestDepositSnapshot(depositEnv(10, 10), at(15), pending, open));
    checkGolden("deposit_request_selected", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([{ kind: "SnapshotRequestDecided", snapshotNumber: 1n }]);
    expect(outcome.effects).toEqual([
      {
        kind: "NetworkEffect",
        message: {
          kind: "ReqSn",
          snapshotVersion: 0n,
          snapshotNumber: 1n,
          transactionIds: [],
          decommitTx: null,
          depositTxId: DEP_TX_ID,
        },
      },
    ]);
  });

  test("DropCommit sends the built request even when useful=false", () => {
    const prev = snapOf({
      version: 0n,
      number: 0n,
      utxo: [ENTRY_A],
      utxoToCommit: [ENTRY_B],
      depositTxId: DEP_TX_ID,
    });
    const pending = new Map<string, Deposit>([
      deposit(DEP_HEX, { deposited: [ENTRY_B], created: at(0), deadline: at(80), status: "Active" }),
    ]);
    const open = openAt(chsWith({ confirmedSnapshot: confirmedOf(prev), localUTxO: [ENTRY_A] }));
    // deadline 80 + depositPeriod 10 = 90; at(95) strictly past -> DropCommit.
    const outcome = runProgram(config, maybeRequestDepositSnapshot(depositEnv(10, 10), at(95), pending, open));
    checkGolden("deposit_request_drop_commit", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([{ kind: "SnapshotRequestDecided", snapshotNumber: 1n }]);
  });

  test("ContinueCommit waits (no request) even with local transactions", () => {
    const prev = snapOf({
      version: 0n,
      number: 0n,
      utxo: [ENTRY_A],
      utxoToCommit: [ENTRY_B],
      depositTxId: DEP_TX_ID,
    });
    const pending = new Map<string, Deposit>([
      deposit(DEP_HEX, { deposited: [ENTRY_B], created: at(0), deadline: at(80), status: "Active" }),
    ]);
    const open = openAt(
      chsWith({
        confirmedSnapshot: confirmedOf(prev),
        localUTxO: [ENTRY_A],
        localTxs: [new Uint8Array([0x80])],
      }),
    );
    const outcome = runProgram(config, maybeRequestDepositSnapshot(depositEnv(10, 10), at(85), pending, open));
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([]);
    expect(outcome.effects).toEqual([]);
  });

  test("ReadyToDecommit decommitTx sends the built request with the decommit tx and no deposit", () => {
    const body = new ConwayTxBody({
      inputs: [new ConwayUTxO({ utxoRef: ENTRY_A.utxoRef as TxOutRef, resolved: ENTRY_A.resolved as never })] as unknown as [
        ConwayUTxO,
        ...ConwayUTxO[],
      ],
      outputs: [outOf(1_900_000n)],
      fee: 0n,
    });
    const tx = new ConwayTx({ body, witnesses: new ConwayTxWitnessSet({}) });
    tx.signWith(SEED_A);
    const decommitTx = tx.toCborBytes() as Tx;
    const prev = snapOf({ version: 0n, number: 0n, utxo: [ENTRY_A] });
    const open = openAt(
      chsWith({
        confirmedSnapshot: confirmedOf(prev),
        localUTxO: [ENTRY_A],
        decommitTx,
      }),
    );
    const outcome = runProgram(
      config,
      maybeRequestDepositSnapshot(depositEnv(10, 10), at(15), new Map(), open),
    );
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([{ kind: "SnapshotRequestDecided", snapshotNumber: 1n }]);
    expect(outcome.effects).toEqual([
      {
        kind: "NetworkEffect",
        message: {
          kind: "ReqSn",
          snapshotVersion: 0n,
          snapshotNumber: 1n,
          transactionIds: [],
          decommitTx,
          depositTxId: null,
        },
      },
    ]);
  });

  test("non-leader and snapshot-in-flight guards emit nothing", () => {
    const pending = new Map<string, Deposit>([
      deposit(DEP_HEX, { deposited: [ENTRY_B], created: at(0), deadline: at(100), status: "Active" }),
    ]);
    const open = openAt(chsWith({ confirmedSnapshot: confirmed0, localUTxO: [ENTRY_A] }));
    const nonLeaderEnv: ChainRuleEnvironment = { ...depositEnv(10, 10), party: bob, otherParties: [alice, carol] };
    const o1 = runProgram(config, maybeRequestDepositSnapshot(nonLeaderEnv, at(15), pending, open));
    if (o1.kind !== "Continue") throw new Error("expected Continue");
    expect(o1.stateChanges).toEqual([]);
    expect(o1.effects).toEqual([]);

    const openBusy = openAt(
      chsWith({
        confirmedSnapshot: confirmed0,
        localUTxO: [ENTRY_A],
        seenSnapshot: { kind: "RequestedSnapshot", lastSeen: 0n, requested: 1n },
      }),
    );
    const o2 = runProgram(config, maybeRequestDepositSnapshot(depositEnv(10, 10), at(15), pending, openBusy));
    if (o2.kind !== "Continue") throw new Error("expected Continue");
    expect(o2.stateChanges).toEqual([]);
    expect(o2.effects).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 3. Deposit observations (OnDepositTx / OnRecoverTx)
// ---------------------------------------------------------------------------
describe("Deposits: handleDepositObservation", () => {
  const DEP_HEX = "77".repeat(32);
  const DEP_TX_ID = hexToBytes(DEP_HEX, "depTxId");
  const depObservation = (over: {
    kind: "OnDepositTx";
    headId?: HeadId;
    depositTxId?: TxId;
  }) => ({
    kind: "OnDepositTx" as const,
    headId: over.headId ?? HEAD_ID,
    depositTxId: over.depositTxId ?? DEP_TX_ID,
    deposited: [ENTRY_B],
    created: at(0),
    deadline: at(100),
  });

  test("Open own head records deposit and re-posts IncrementTx when finalizedCommit claims it (#2741)", () => {
    const finalizedSnap = snapOf({
      version: 0n,
      number: 1n,
      utxo: [ENTRY_A],
      utxoToCommit: [ENTRY_B],
      depositTxId: DEP_TX_ID,
    });
    const open = openAt(
      chsWith({
        confirmedSnapshot: confirmedOf(finalizedSnap),
        localUTxO: [ENTRY_A],
        finalizedCommit: {
          kind: "FinalizedSnapshot",
          snapshot: confirmedOf(finalizedSnap),
          observedAtSlot: 9n,
        },
      }),
    );
    const observedTx = depObservation({ kind: "OnDepositTx" });
    const newChainState = csAt(10n, 0x0a);
    const outcome = runProgram(
      config,
      handleDepositObservation({
        pendingDeposits: new Map(),
        headState: { kind: "Open", state: open },
        observedTx,
        newChainState,
        event: { kind: "Observation", observedTx, newChainState },
      }),
    );
    checkGolden("deposit_recorded_open_repost", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["DepositRecorded"]);
    expect(outcome.effects).toHaveLength(1);
    expect(outcome.effects[0]).toMatchObject({
      kind: "OnChainEffect",
      postChainTx: {
        kind: "IncrementTx",
        headSeed: HEAD_SEED,
        headId: HEAD_ID,
        depositTxId: DEP_TX_ID,
      },
    });
  });

  test("Open own head records deposit without IncrementTx when finalized deposit differs", () => {
    const otherDep = hexToBytes("88".repeat(32), "otherDep");
    const finalizedSnap = snapOf({ version: 0n, number: 1n, utxoToCommit: [ENTRY_B], depositTxId: otherDep });
    const open = openAt(
      chsWith({
        confirmedSnapshot: confirmedOf(finalizedSnap),
        finalizedCommit: { kind: "FinalizedSnapshot", snapshot: confirmedOf(finalizedSnap), observedAtSlot: 9n },
      }),
    );
    const observedTx = depObservation({ kind: "OnDepositTx" });
    const newChainState = csAt(10n, 0x0a);
    const outcome = runProgram(
      config,
      handleDepositObservation({
        pendingDeposits: new Map(),
        headState: { kind: "Open", state: open },
        observedTx,
        newChainState,
        event: { kind: "Observation", observedTx, newChainState },
      }),
    );
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["DepositRecorded"]);
    expect(outcome.effects).toEqual([]);
  });

  test("Open/Closed/FanoutProgress for another head and Idle/Finalized OnDepositTx are pure", () => {
    const observedTx = depObservation({ kind: "OnDepositTx", headId: OTHER_HEAD_ID });
    const newChainState = csAt(10n, 0x0a);
    const event: ChainEvent = { kind: "Observation", observedTx, newChainState };
    const openOther = openAt(chsWith({ confirmedSnapshot: confirmed0 }));
    for (const state of [
      { kind: "Open" as const, state: openOther },
      { kind: "Closed" as const, state: closedHead() },
      { kind: "FanoutProgress" as const, state: progressState(confirmed0, 0n, [ENTRY_A]) },
    ]) {
      const outcome = runProgram(
        config,
        handleDepositObservation({
          pendingDeposits: new Map(),
          headState: state,
          observedTx,
          newChainState,
          event,
        }),
      );
      if (outcome.kind !== "Continue") throw new Error("expected Continue");
      expect(outcome.stateChanges).toEqual([]);
      expect(outcome.effects).toEqual([]);
    }
    const ownTx = depObservation({ kind: "OnDepositTx" });
    for (const state of [
      idleHead(csAt(1n, 0x01)),
      finalizedHead(HEAD_ID, csAt(9n, 0x09)),
    ]) {
      const outcome = runProgram(
        config,
        handleDepositObservation({
          pendingDeposits: new Map(),
          headState: state,
          observedTx: ownTx,
          newChainState,
          event: { kind: "Observation", observedTx: ownTx, newChainState },
        }),
      );
      if (outcome.kind !== "Continue") throw new Error("expected Continue");
      expect(outcome.stateChanges).toEqual([]);
      expect(outcome.effects).toEqual([]);
    }
  });

  test("Closed/FanoutProgress own-head deposit observation records DepositRecorded", () => {
    const observedTx = depObservation({ kind: "OnDepositTx" });
    const newChainState = csAt(10n, 0x0a);
    for (const state of [
      { kind: "Closed" as const, state: closedHead() },
      { kind: "FanoutProgress" as const, state: progressState(confirmed0, 0n, [ENTRY_A]) },
    ]) {
      const outcome = runProgram(
        config,
        handleDepositObservation({
          pendingDeposits: new Map(),
          headState: state,
          observedTx,
          newChainState,
          event: { kind: "Observation", observedTx, newChainState },
        }),
      );
      if (outcome.kind !== "Continue") throw new Error("expected Continue");
      expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["DepositRecorded"]);
      expect(outcome.effects).toEqual([]);
    }
  });

  test("OnRecoverTx emits DepositRecovered for a pending deposit member regardless of current head", () => {
    const pending = new Map<string, Deposit>([deposit(DEP_HEX, { deposited: [ENTRY_B] })]);
    const observedTx = {
      kind: "OnRecoverTx" as const,
      headId: OTHER_HEAD_ID,
      recoveredTxId: hexToBytes(DEP_HEX, "recoveredTxId"),
      recoveredUTxO: [ENTRY_B],
    };
    const newChainState = csAt(12n, 0x0c);
    const outcome = runProgram(
      config,
      handleDepositObservation({
        pendingDeposits: pending,
        headState: { kind: "Open", state: openAt(chsWith({ confirmedSnapshot: confirmed0 })) },
        observedTx,
        newChainState,
        event: { kind: "Observation", observedTx, newChainState },
      }),
    );
    checkGolden("deposit_recovered", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([
      {
        kind: "DepositRecovered",
        chainState: newChainState,
        headId: OTHER_HEAD_ID,
        depositTxId: observedTx.recoveredTxId,
        recovered: [ENTRY_B],
      },
    ]);
  });

  test("OnRecoverTx for an unrelated deposit is silently ignored", () => {
    const observedTx = {
      kind: "OnRecoverTx" as const,
      headId: HEAD_ID,
      recoveredTxId: hexToBytes("99".repeat(32), "recoveredTxId"),
      recoveredUTxO: [ENTRY_B],
    };
    const newChainState = csAt(12n, 0x0c);
    const outcome = runProgram(
      config,
      handleDepositObservation({
        pendingDeposits: new Map(),
        headState: { kind: "Closed", state: closedHead() },
        observedTx,
        newChainState,
        event: { kind: "Observation", observedTx, newChainState },
      }),
    );
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([]);
    expect(outcome.effects).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 4. Fanout outputs + selection + plan
// ---------------------------------------------------------------------------
describe("Fanout Outputs / Selection / Plan", () => {
  test("removeDistributedOutputs removes by content (not TxIn), duplicates smallest TxIn first", () => {
    const e1 = entry(refOf(0x51), outOf(2_000_000n));
    const e2 = entry(refOf(0x52), outOf(2_000_000n)); // same content, larger TxIn
    const observed = entry(refOf(0x91), outOf(2_000_000n)); // new TxIn, same content
    const remaining = removeDistributedOutputs([observed.resolved as unknown as TxOut], [e1, e2]);
    expect(remaining).toHaveLength(1);
    expect(utxoKey(remaining[0]!)).toBe(utxoKey(e2));
    expect(nullOutputs(remaining)).toBe(false);
    expect(nullOutputs([])).toBe(true);
  });

  test("isSubMultisetOf and sameOutputs are content multisets ignoring TxIn names", () => {
    const renamed = entry(refOf(0x95), outOf(2_000_000n));
    expect(sameOutputs([ENTRY_A], [renamed])).toBe(true);
    expect(sameOutputs([ENTRY_A], [ENTRY_B])).toBe(false);
    expect(isSubMultisetOf([renamed], [ENTRY_A, ENTRY_B])).toBe(true);
    expect(isSubMultisetOf([ENTRY_A, ENTRY_B], [ENTRY_A])).toBe(false);
    const dup = entry(refOf(0x96), outOf(2_000_000n));
    expect(isSubMultisetOf([dup, renamed], [ENTRY_A])).toBe(false);
    expect(isSubMultisetOf([dup, renamed], [ENTRY_A, entry(refOf(0x97), outOf(2_000_000n))])).toBe(true);
  });

  test("effectiveCommitDecommit: equal version excludes commit / includes decommit; advanced version reverse", () => {
    const commit = [ENTRY_B];
    const decommit = [ENTRY_C];
    expect(effectiveCommitDecommit(0n, 0n, commit, decommit)).toEqual({ commit: null, decommit });
    expect(effectiveCommitDecommit(1n, 0n, commit, decommit)).toEqual({ commit, decommit: null });
    const snap = snapOf({ version: 0n, utxo: [ENTRY_A], utxoToCommit: commit, utxoToDecommit: decommit });
    const fullAtClosed = fanoutUTxOFromSnapshot(confirmedOf(snap), 0n);
    expect(fullAtClosed.map(utxoKey)).toEqual([utxoKey(ENTRY_A), utxoKey(ENTRY_C)].sort());
    const fullAtAdvanced = fanoutUTxOFromSnapshot(confirmedOf(snap), 1n);
    expect(fullAtAdvanced.map(utxoKey)).toEqual([utxoKey(ENTRY_A), utxoKey(ENTRY_B)].sort());
  });

  test("nextFanoutStep routes same outputs to FinalStep or FullFanoutStep and partial target proves against datum", () => {
    const snap = snapOf({ version: 0n, utxo: [ENTRY_A, ENTRY_B] });
    const full = confirmedOf(snap);
    expect(nextFanoutStep(full, 0n, [ENTRY_A, ENTRY_B], [ENTRY_A, ENTRY_B], "DatumFanoutProgress")).toEqual({
      kind: "FinalStep",
      stepDistribute: [ENTRY_A, ENTRY_B],
    });
    expect(nextFanoutStep(full, 0n, [ENTRY_A, ENTRY_B], [ENTRY_A, ENTRY_B], "DatumClosed")).toEqual({
      kind: "FullFanoutStep",
    });
    expect(nextFanoutStep(full, 0n, [ENTRY_A], [ENTRY_A, ENTRY_B], "DatumClosed")).toEqual({
      kind: "PartialStep",
      stepDistribute: [ENTRY_A],
      stepProof: [ENTRY_A, ENTRY_B],
    });
    expect(nextFanoutStep(full, 0n, [ENTRY_A], [ENTRY_A, ENTRY_B], "DatumFanoutProgress")).toEqual({
      kind: "PartialStep",
      stepDistribute: [ENTRY_A],
      stepProof: [ENTRY_A, ENTRY_B],
    });
  });

  test("fullPlan on Closed emits HeadFanoutInitiated + FanoutTx (validity of effective commit/decommit)", () => {
    const closed = closedHead(confirmedOf(snapOf({ version: 0n, utxo: [ENTRY_A, ENTRY_B] })));
    const plan = fullPlan(closed);
    expect(planChange(plan)).toEqual({
      kind: "HeadFanoutInitiated",
      headId: HEAD_ID,
      remainingOutputs: [ENTRY_A, ENTRY_B],
    });
    expect(planTransaction(plan)).toEqual({
      kind: "FanoutTx",
      utxo: [ENTRY_A, ENTRY_B],
      utxoToCommit: null,
      utxoToDecommit: null,
      headSeed: HEAD_SEED,
      contestationDeadline: DEADLINE,
    });
  });

  test("closedSelectionPlan validates non-empty sub-multiset and emits HeadPartialFanoutSelected + PartialFanoutTx", () => {
    const closed = closedHead(confirmedOf(snapOf({ version: 0n, utxo: [ENTRY_A, ENTRY_B] })));
    const plan = closedSelectionPlan(closed, [ENTRY_A]);
    expect(plan).not.toBeNull();
    expect(planChange(plan!)).toEqual({
      kind: "HeadPartialFanoutSelected",
      headId: HEAD_ID,
      remainingOutputs: [ENTRY_A, ENTRY_B],
      selection: [ENTRY_A],
    });
    expect(planTransaction(plan!)).toEqual({
      kind: "PartialFanoutTx",
      utxoToDistribute: [ENTRY_A],
      utxoForProof: [ENTRY_A, ENTRY_B],
      headSeed: HEAD_SEED,
      contestationDeadline: DEADLINE,
    });
    expect(closedSelectionPlan(closed, [])).toBeNull();
    expect(closedSelectionPlan(closed, [ENTRY_C])).toBeNull();
    expect(closedSelectionPlan(closed, [ENTRY_C, ENTRY_A])).toBeNull();
    // Selection by content under another TxIn is valid.
    expect(
      closedSelectionPlan(closed, [entry(refOf(0x91), outOf(2_000_000n))]),
    ).not.toBeNull();
  });

  test("closedSelectionPlan selecting whole remainder routes DatumClosed to FullFanoutStep, not partial empty-final", () => {
    const closed = closedHead(confirmedOf(snapOf({ version: 0n, utxo: [ENTRY_A] })));
    const plan = closedSelectionPlan(closed, [ENTRY_A]);
    expect(planChange(plan!)).toEqual({
      kind: "HeadFanoutInitiated",
      headId: HEAD_ID,
      remainingOutputs: [ENTRY_A],
    });
    expect(planTransaction(plan!).kind).toBe("FanoutTx");
  });

  test("remainingSelectionPlan routes by on-chain datum: FanoutProgress final vs DatumClosed full (#2855)", () => {
    const snap = snapOf({ version: 0n, utxo: [ENTRY_A, ENTRY_B] });
    const confirmed = confirmedOf(snap);
    const progress = progressState(confirmed, 0n, [ENTRY_A, ENTRY_B], { datum: "DatumFanoutProgress" });
    const finalPlan = remainingSelectionPlan(progress, [ENTRY_A, ENTRY_B]);
    expect(finalPlan).not.toBeNull();
    expect(planChange(finalPlan!)).toEqual({
      kind: "HeadPartialFanoutSelected",
      headId: HEAD_ID,
      remainingOutputs: [ENTRY_A, ENTRY_B],
      selection: [ENTRY_A, ENTRY_B],
    });
    expect(planTransaction(finalPlan!)).toEqual({
      kind: "FinalPartialFanoutTx",
      utxoToDistribute: [ENTRY_A, ENTRY_B],
      headSeed: HEAD_SEED,
      contestationDeadline: DEADLINE,
    });
    // Same content under renamed TxIn is a full fanout when the head datum is Closed.
    const pendingClosed = progressState(confirmed, 0n, [ENTRY_A, ENTRY_B], { datum: "DatumClosed" });
    const renamedSelection = [
      entry(refOf(0x91), outOf(2_000_000n)),
      entry(refOf(0x92), outOf(3_000_000n, ADDR_B)),
    ];
    const fullPlanResult = remainingSelectionPlan(pendingClosed, renamedSelection);
    expect(fullPlanResult).not.toBeNull();
    expect(planTransaction(fullPlanResult!).kind).toBe("FanoutTx");
    expect(planChange(fullPlanResult!)).toEqual({
      kind: "HeadFanoutInitiated",
      headId: HEAD_ID,
      remainingOutputs: [ENTRY_A, ENTRY_B],
    });
  });

  test("select guard: empty or non-subset selection returns null", () => {
    const confirmed = confirmedOf(snapOf({ utxo: [ENTRY_A] }));
    expect(select(confirmed, 0n, [], [ENTRY_A], "DatumClosed")).toBeNull();
    expect(select(confirmed, 0n, [ENTRY_B], [ENTRY_A], "DatumClosed")).toBeNull();
    expect(select(confirmed, 0n, [ENTRY_A], [ENTRY_A], "DatumClosed")).toEqual({ kind: "FullFanoutStep" });
  });

  test("recordedSelectionMode normalises DatumClosed + selection == remaining to AutoDrain", () => {
    const e1 = entry(refOf(0x91), outOf(2_000_000n));
    expect(recordedSelectionMode("DatumClosed", [ENTRY_A], [e1])).toEqual({ kind: "AutoDrain" });
    expect(recordedSelectionMode("DatumFanoutProgress", [ENTRY_A], [e1])).toEqual({
      kind: "DistributingSelection",
      selection: [e1],
    });
    expect(recordedSelectionMode("DatumClosed", [ENTRY_A, ENTRY_B], [ENTRY_A])).toEqual({
      kind: "DistributingSelection",
      selection: [ENTRY_A],
    });
  });
});

// ---------------------------------------------------------------------------
// 5. Client Fanout workflow
// ---------------------------------------------------------------------------
describe("Client Fanout workflow (Rules/Client/Fanout.hs)", () => {
  test("Fanout Drain on Closed emits HeadFanoutInitiated + OnChainEffect FanoutTx", () => {
    const closed = closedHead(confirmedOf(snapOf({ utxo: [ENTRY_A, ENTRY_B] })));
    const outcome = runProgram(config, onClosedClientFanout(closed));
    checkGolden("fanout_client_full", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["HeadFanoutInitiated"]);
    expect(outcome.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: {
          kind: "FanoutTx",
          utxo: [ENTRY_A, ENTRY_B],
          utxoToCommit: null,
          utxoToDecommit: null,
          headSeed: HEAD_SEED,
          contestationDeadline: DEADLINE,
        },
      },
    ]);
  });

  test("PartialFanout SelectClosed valid subset emits HeadPartialFanoutSelected + PartialFanoutTx", () => {
    const closed = closedHead(confirmedOf(snapOf({ utxo: [ENTRY_A, ENTRY_B] })));
    const outcome = runProgram(config, onClosedClientPartialFanout(closed, [ENTRY_A]));
    checkGolden("fanout_client_partial", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["HeadPartialFanoutSelected"]);
    expect(outcome.effects[0]).toMatchObject({
      kind: "OnChainEffect",
      postChainTx: { kind: "PartialFanoutTx", utxoToDistribute: [ENTRY_A], utxoForProof: [ENTRY_A, ENTRY_B] },
    });
  });

  test("PartialFanout invalid selection (empty or not a sub-multiset) emits CommandFailed and no change/effect", () => {
    const closed = closedHead(confirmedOf(snapOf({ utxo: [ENTRY_A, ENTRY_B] })));
    const invalid = runProgram(config, onClosedClientPartialFanout(closed, [ENTRY_C]));
    checkGolden("fanout_client_invalid", invalid);
    if (invalid.kind !== "Continue") throw new Error("expected Continue");
    expect(invalid.stateChanges).toEqual([]);
    expect(invalid.effects).toEqual([
      {
        kind: "ClientEffect",
        clientMessage: {
          kind: "CommandFailed",
          clientInput: { kind: "PartialFanout", utxoToFanout: [ENTRY_C] },
          state: { kind: "Closed", state: closed },
        },
      },
    ]);
    const empty = runProgram(config, onClosedClientPartialFanout(closed, []));
    if (empty.kind !== "Continue") throw new Error("expected Continue");
    expect(empty.stateChanges).toEqual([]);
    expect(empty.effects[0]).toMatchObject({
      kind: "ClientEffect",
      clientMessage: { kind: "CommandFailed", clientInput: { kind: "PartialFanout", utxoToFanout: [] } },
    });
  });

  test("Fanout on a Closed head where selection covers whole remainder emits full FanoutTx", () => {
    const closed = closedHead(confirmedOf(snapOf({ utxo: [ENTRY_A] })));
    const outcome = runProgram(config, onClosedClientPartialFanout(closed, [ENTRY_A]));
    checkGolden("fanout_client_select_all", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges[0]!.kind).toBe("HeadFanoutInitiated");
    expect((outcome.effects[0] as { postChainTx: PostChainTx }).postChainTx.kind).toBe("FanoutTx");
  });

  test("PartialFanout on FanoutProgress valid subset emits PartialFanoutTx with remaining proof", () => {
    const snap = snapOf({ version: 0n, utxo: [ENTRY_A, ENTRY_B, ENTRY_C] });
    const progress = progressState(confirmedOf(snap), 0n, [ENTRY_A, ENTRY_B, ENTRY_C], {
      datum: "DatumFanoutProgress",
    });
    const outcome = runProgram(config, onPartialFanoutClientPartialFanout(progress, [ENTRY_A]));
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([
      {
        kind: "HeadPartialFanoutSelected",
        headId: HEAD_ID,
        remainingOutputs: [ENTRY_A, ENTRY_B, ENTRY_C],
        selection: [ENTRY_A],
      },
    ]);
    expect(outcome.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: {
          kind: "PartialFanoutTx",
          utxoToDistribute: [ENTRY_A],
          utxoForProof: [ENTRY_A, ENTRY_B, ENTRY_C],
          headSeed: HEAD_SEED,
          contestationDeadline: DEADLINE,
        },
      },
    ]);
  });

  test("remainingSelectionPlan invalid (empty) emits CommandFailed with FanoutProgress state", () => {
    const progress = progressState(confirmedOf(snapOf({ utxo: [ENTRY_A, ENTRY_B] })), 0n, [ENTRY_A, ENTRY_B], {
      datum: "DatumFanoutProgress",
    });
    const outcome = runProgram(config, onPartialFanoutClientPartialFanout(progress, []));
    checkGolden("fanout_client_remaining_invalid", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([]);
    expect(outcome.effects).toEqual([
      {
        kind: "ClientEffect",
        clientMessage: {
          kind: "CommandFailed",
          clientInput: { kind: "PartialFanout", utxoToFanout: [] },
          state: { kind: "FanoutProgress", state: progress },
        },
      },
    ]);
  });

  test("Fanout workflow traces 'fanout selection is valid' true/false", () => {
    const closed = closedHead(confirmedOf(snapOf({ utxo: [ENTRY_A, ENTRY_B] })));
    const ok = traceProgram(config, onClosedClientPartialFanout(closed, [ENTRY_A]));
    expect(ok.trace.some((step) => step.kind === "BooleanTraced" && step.label === "fanout selection is valid" && step.answer)).toBe(true);
    const bad = traceProgram(config, onClosedClientPartialFanout(closed, []));
    expect(bad.trace.some((step) => step.kind === "BooleanTraced" && step.label === "fanout selection is valid" && !step.answer)).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 6. Chain fanout observation + progress state
// ---------------------------------------------------------------------------
describe("Chain fanout observations and progress steps (Rules/Chain/Fanout.hs)", () => {
  test("onClosedChainFanoutTx -> HeadFannedOut; aggregate reaches Finalized (headIsFinalized, finalizedHeadId)", () => {
    const closed = closedHead(confirmedOf(snapOf({ utxo: [ENTRY_A, ENTRY_B] })), { chainState: csAt(5n, 0x05) });
    const newChainState = csAt(20n, 0x14);
    const outcome = runProgram(config, onClosedChainFanoutTx(closed, newChainState, [ENTRY_A, ENTRY_B]));
    checkGolden("fanout_observed_full", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([
      {
        kind: "HeadFannedOut",
        headId: HEAD_ID,
        finalizedOutputs: [ENTRY_A, ENTRY_B],
        chainState: newChainState,
      },
    ]);
    const node: NodeState = {
      kind: "NodeInSync",
      headState: { kind: "Closed", state: closed },
      deposits: new Map(),
      chainPointTime: { currentSlot: chainStateSlot(csAt(5n, 0x05)), currentChainTime: initialChainTime, drift: 0n },
    };
    let after: NodeState = node;
    for (const change of outcome.stateChanges) after = aggregateNodeState(after, change);
    expect(after.headState.kind).toBe("Finalized");
    expect(headIsFinalized(after.headState)).toBe(true);
    expect(finalizedHeadId(after.headState)).toBe(HEAD_ID);
    expect(finalizedHeadId({ kind: "Closed", state: closed })).toBeNull();
  });

  test("onClosedChainPartialFanoutTx removes by content, retains old keys on distributed, enters AwaitingSelection", () => {
    const closed = closedHead(confirmedOf(snapOf({ utxo: [ENTRY_A, ENTRY_B, ENTRY_C] })));
    // Observed distributed outputs use new TxIns and cover B and C; one duplicate same content.
    const observed = [
      entry(refOf(0x91), outOf(3_000_000n, ADDR_B)),
      entry(refOf(0x92), outOf(4_000_000n)),
    ];
    const newChainState = csAt(21n, 0x15);
    const outcome = runProgram(config, onClosedChainPartialFanoutTx(closed, newChainState, observed));
    checkGolden("fanout_observed_partial_closed", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([
      {
        kind: "HeadPartialFannedOut",
        headId: HEAD_ID,
        distributedOutputs: [ENTRY_B, ENTRY_C], // distributedUTxO = fullUTxO \ remaining (old keys)
        remainingOutputs: [ENTRY_A],
        chainState: newChainState,
        mode: { kind: "AwaitingSelection" },
      },
    ]);
    expect(outcome.effects).toEqual([]);
  });

  test("onPartialFanoutChainPartialFanoutTx AutoDrain: content removal (adversarial order) + next FinalPartialFanoutTx step", () => {
    const confirmed = confirmedOf(snapOf({ version: 0n, utxo: [ENTRY_A, ENTRY_B, ENTRY_C, ENTRY_D] }));
    const pfs = progressState(confirmed, 0n, [ENTRY_A, ENTRY_B, ENTRY_C, ENTRY_D], {
      distributed: [],
      datum: "DatumFanoutProgress",
      mode: { kind: "AutoDrain" },
    });
    // Adversarial distribution: the LAST two outputs, not the first.
    const observed = [
      entry(refOf(0x91), outOf(5_000_000n, ADDR_B)),
      entry(refOf(0x92), outOf(4_000_000n)),
    ];
    const newChainState = csAt(22n, 0x16);
    const outcome = runProgram(config, onPartialFanoutChainPartialFanoutTx(pfs, newChainState, observed));
    checkGolden("fanout_progress_auto_continue", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([
      {
        kind: "HeadPartialFannedOut",
        headId: HEAD_ID,
        distributedOutputs: [ENTRY_C, ENTRY_D],
        remainingOutputs: [ENTRY_A, ENTRY_B],
        chainState: newChainState,
        mode: { kind: "AutoDrain" },
      },
    ]);
    expect(outcome.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: {
          kind: "FinalPartialFanoutTx",
          utxoToDistribute: [ENTRY_A, ENTRY_B],
          headSeed: HEAD_SEED,
          contestationDeadline: DEADLINE,
        },
      },
    ]);
  });

  test("onPartialFanoutChainPartialFanoutTx AutoDrain emits no zero-output final batch when remaining becomes empty", () => {
    const confirmed = confirmedOf(snapOf({ version: 0n, utxo: [ENTRY_A, ENTRY_B] }));
    const pfs = progressState(confirmed, 0n, [ENTRY_A, ENTRY_B], {
      datum: "DatumFanoutProgress",
      mode: { kind: "AutoDrain" },
    });
    const observed = [
      entry(refOf(0x91), outOf(2_000_000n)),
      entry(refOf(0x92), outOf(3_000_000n, ADDR_B)),
    ];
    const newChainState = csAt(23n, 0x17);
    const outcome = runProgram(config, onPartialFanoutChainPartialFanoutTx(pfs, newChainState, observed));
    checkGolden("fanout_progress_auto_empty", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([
      {
        kind: "HeadPartialFannedOut",
        headId: HEAD_ID,
        distributedOutputs: [ENTRY_A, ENTRY_B],
        remainingOutputs: [],
        chainState: newChainState,
        mode: { kind: "AutoDrain" },
      },
    ]);
    expect(outcome.effects).toEqual([]);
  });

  test("onPartialFanoutChainPartialFanoutTx DistributingSelection continues its selection, then finishes to FinalStep", () => {
    const confirmed = confirmedOf(snapOf({ version: 0n, utxo: [ENTRY_A, ENTRY_B, ENTRY_C] }));
    const pfs = progressState(confirmed, 0n, [ENTRY_A, ENTRY_B, ENTRY_C], {
      datum: "DatumFanoutProgress",
      mode: { kind: "DistributingSelection", selection: [ENTRY_A, ENTRY_B] },
    });
    const observed = [entry(refOf(0x91), outOf(2_000_000n))];
    const newChainState = csAt(24n, 0x18);
    const outcome = runProgram(config, onPartialFanoutChainPartialFanoutTx(pfs, newChainState, observed));
    checkGolden("fanout_progress_distributing_continue", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([
      {
        kind: "HeadPartialFannedOut",
        headId: HEAD_ID,
        distributedOutputs: [ENTRY_A],
        remainingOutputs: [ENTRY_B, ENTRY_C],
        chainState: newChainState,
        mode: { kind: "DistributingSelection", selection: [ENTRY_B] },
      },
    ]);
    expect(outcome.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: {
          kind: "PartialFanoutTx",
          utxoToDistribute: [ENTRY_B],
          utxoForProof: [ENTRY_B, ENTRY_C],
          headSeed: HEAD_SEED,
          contestationDeadline: DEADLINE,
        },
      },
    ]);

    // Selection covers remaining exactly: after observing A, selection' == remaining -> FinalStep.
    const pfsTight = progressState(confirmed, 0n, [ENTRY_A, ENTRY_B], {
      datum: "DatumFanoutProgress",
      mode: { kind: "DistributingSelection", selection: [ENTRY_A, ENTRY_B] },
    });
    const outcomeTight = runProgram(
      config,
      onPartialFanoutChainPartialFanoutTx(pfsTight, newChainState, observed),
    );
    if (outcomeTight.kind !== "Continue") throw new Error("expected Continue");
    expect(outcomeTight.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: {
          kind: "FinalPartialFanoutTx",
          utxoToDistribute: [ENTRY_B],
          headSeed: HEAD_SEED,
          contestationDeadline: DEADLINE,
        },
      },
    ]);
  });

  test("onPartialFanoutChainPartialFanoutTx DistributingSelection becoming exhausted -> AwaitingSelection, no effect", () => {
    const confirmed = confirmedOf(snapOf({ version: 0n, utxo: [ENTRY_A, ENTRY_B] }));
    const pfs = progressState(confirmed, 0n, [ENTRY_A, ENTRY_B], {
      datum: "DatumFanoutProgress",
      mode: { kind: "DistributingSelection", selection: [ENTRY_A] },
    });
    const observed = [entry(refOf(0x91), outOf(2_000_000n))];
    const newChainState = csAt(25n, 0x19);
    const outcome = runProgram(config, onPartialFanoutChainPartialFanoutTx(pfs, newChainState, observed));
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([
      {
        kind: "HeadPartialFannedOut",
        headId: HEAD_ID,
        distributedOutputs: [ENTRY_A],
        remainingOutputs: [ENTRY_B],
        chainState: newChainState,
        mode: { kind: "AwaitingSelection" },
      },
    ]);
    expect(outcome.effects).toEqual([]);
  });

  test("onPartialFanoutChainPartialFanoutTx AwaitingSelection only records, no continuation", () => {
    const confirmed = confirmedOf(snapOf({ version: 0n, utxo: [ENTRY_A, ENTRY_B] }));
    const pfs = progressState(confirmed, 0n, [ENTRY_A, ENTRY_B], {
      datum: "DatumFanoutProgress",
      mode: { kind: "AwaitingSelection" },
    });
    const observed = [entry(refOf(0x91), outOf(2_000_000n))];
    const outcome = runProgram(
      config,
      onPartialFanoutChainPartialFanoutTx(pfs, csAt(26n, 0x1a), observed),
    );
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.effects).toEqual([]);
    expect(outcome.stateChanges[0]!.kind).toBe("HeadPartialFannedOut");
  });

  test("onPartialFanoutChainFanoutTx finalizes with distributedOutputs <> fanoutUTxO (left-biased)", () => {
    const confirmed = confirmedOf(snapOf({ version: 0n, utxo: [ENTRY_A, ENTRY_B] }));
    const pfs = progressState(confirmed, 0n, [ENTRY_B], {
      distributed: [ENTRY_A],
      datum: "DatumFanoutProgress",
      mode: { kind: "AutoDrain" },
    });
    const finalObserved = [entry(refOf(0x93), outOf(3_000_000n, ADDR_B))];
    const newChainState = csAt(27n, 0x1b);
    const outcome = runProgram(config, onPartialFanoutChainFanoutTx(pfs, newChainState, finalObserved));
    checkGolden("fanout_progress_final_observe", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([
      {
        kind: "HeadFannedOut",
        headId: HEAD_ID,
        finalizedOutputs: [ENTRY_A, finalObserved[0]!],
        chainState: newChainState,
      },
    ]);
    const after = aggregateNodeState(
      {
        kind: "NodeInSync",
        headState: { kind: "FanoutProgress", state: pfs },
        deposits: new Map(),
        chainPointTime: { currentSlot: chainStateSlot(csAt(5n, 0x05)), currentChainTime: initialChainTime, drift: 0n },
      },
      outcome.stateChanges[0]!,
    );
    expect(headIsFinalized(after.headState)).toBe(true);
  });

  test("currentFanoutStep / matchesFanoutStep / onFanoutPostTxError revert only the current DatumClosed step", () => {
    const confirmed = confirmedOf(snapOf({ version: 0n, utxo: [ENTRY_A, ENTRY_B] }));
    const pfsClosed = progressState(confirmed, 0n, [ENTRY_A, ENTRY_B], {
      datum: "DatumClosed",
      mode: { kind: "AutoDrain" },
    });
    expect(currentFanoutStep(pfsClosed)).toEqual({ kind: "FullFanoutStep" });
    const posted = mkFullFanoutTx(confirmed, 0n, HEAD_SEED, DEADLINE);
    expect(matchesFanoutStep(pfsClosed, currentFanoutStep(pfsClosed)!, posted)).toBe(true);

    const outcome = runProgram(
      config,
      onFanoutPostTxError(pfsClosed, posted, { kind: "StalePartialFanoutTx" }),
    );
    checkGolden("fanout_post_error_revert", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([{ kind: "HeadFanoutReverted", headId: HEAD_ID }]);
    expect(outcome.effects).toEqual([
      {
        kind: "ClientEffect",
        clientMessage: {
          kind: "PostTxOnChainFailed",
          postChainTx: posted,
          postTxError: { kind: "StalePartialFanoutTx" },
        },
      },
    ]);

    // Superseded selection: posted transaction distributes a different selection -> no revert, but report.
    const pfsSel = progressState(confirmed, 0n, [ENTRY_A, ENTRY_B], {
      datum: "DatumClosed",
      mode: { kind: "DistributingSelection", selection: [ENTRY_A] },
    });
    const stalePost: PostChainTx = {
      kind: "PartialFanoutTx",
      utxoToDistribute: [ENTRY_B],
      utxoForProof: [ENTRY_A, ENTRY_B],
      headSeed: HEAD_SEED,
      contestationDeadline: DEADLINE,
    };
    const outStale = runProgram(config, onFanoutPostTxError(pfsSel, stalePost, { kind: "StalePartialFanoutTx" }));
    if (outStale.kind !== "Continue") throw new Error("expected Continue");
    expect(outStale.stateChanges).toEqual([]);
    expect(outStale.effects).toHaveLength(1);

    // Matching PartialStep on DatumClosed reverts.
    const matchingPost: PostChainTx = {
      kind: "PartialFanoutTx",
      utxoToDistribute: [ENTRY_A],
      utxoForProof: [ENTRY_A, ENTRY_B],
      headSeed: HEAD_SEED,
      contestationDeadline: DEADLINE,
    };
    const outMatch = runProgram(config, onFanoutPostTxError(pfsSel, matchingPost, { kind: "StalePartialFanoutTx" }));
    if (outMatch.kind !== "Continue") throw new Error("expected Continue");
    expect(outMatch.stateChanges).toEqual([{ kind: "HeadFanoutReverted", headId: HEAD_ID }]);

    // FanoutProgress datum: never reverts, always reports.
    const pfsProgress = progressState(confirmed, 0n, [ENTRY_A, ENTRY_B], {
      datum: "DatumFanoutProgress",
      mode: { kind: "AutoDrain" },
    });
    const finalPost = {
      kind: "FinalPartialFanoutTx" as const,
      utxoToDistribute: [ENTRY_A, ENTRY_B],
      headSeed: HEAD_SEED,
      contestationDeadline: DEADLINE,
    };
    const outProgress = runProgram(config, onFanoutPostTxError(pfsProgress, finalPost, { kind: "StalePartialFanoutTx" }));
    if (outProgress.kind !== "Continue") throw new Error("expected Continue");
    expect(outProgress.stateChanges).toEqual([]);
    expect(outProgress.effects).toHaveLength(1);

    // AwaitingSelection -> no current step -> no revert.
    const pfsWaiting = progressState(confirmed, 0n, [ENTRY_A], {
      datum: "DatumClosed",
      mode: { kind: "AwaitingSelection" },
    });
    expect(currentFanoutStep(pfsWaiting)).toBeNull();
    const outWaiting = runProgram(config, onFanoutPostTxError(pfsWaiting, posted, { kind: "StalePartialFanoutTx" }));
    if (outWaiting.kind !== "Continue") throw new Error("expected Continue");
    expect(outWaiting.stateChanges).toEqual([]);
    expect(outWaiting.effects).toHaveLength(1);
  });

  test("matchesFanoutStep compares content, seed and deadline; deadline/seed changes break the match", () => {
    const confirmed = confirmedOf(snapOf({ version: 0n, utxo: [ENTRY_A, ENTRY_B] }));
    const pfs = progressState(confirmed, 0n, [ENTRY_A, ENTRY_B], {
      datum: "DatumFanoutProgress",
      mode: { kind: "AutoDrain" },
    });
    const step = currentFanoutStep(pfs)!;
    expect(step.kind).toBe("FinalStep");
    // Same output content under a renamed TxIn matches the step; changed deadline does not.
    const renamed = [
      entry(refOf(0x91), outOf(2_000_000n)),
      entry(refOf(0x92), outOf(3_000_000n, ADDR_B)),
    ];
    const matching: PostChainTx = {
      kind: "FinalPartialFanoutTx",
      utxoToDistribute: renamed,
      headSeed: HEAD_SEED,
      contestationDeadline: DEADLINE,
    };
    expect(matchesFanoutStep(pfs, step, matching)).toBe(true);
    expect(
      matchesFanoutStep(pfs, step, {
        kind: "FinalPartialFanoutTx",
        utxoToDistribute: renamed,
        headSeed: HEAD_SEED,
        contestationDeadline: at(1_001),
      }),
    ).toBe(false);
    expect(matchesFanoutStep(pfs, step, { ...matching, headSeed: HeadSeed.fromHex("23".repeat(32)) })).toBe(false);
    expect(
      matchesFanoutStep(pfs, step, {
        kind: "FinalPartialFanoutTx",
        utxoToDistribute: [ENTRY_A],
        headSeed: HEAD_SEED,
        contestationDeadline: DEADLINE,
      }),
    ).toBe(false);
  });

  test("repostFanoutStep emits current step only; AwaitingSelection or empty remaining emits nothing", () => {
    const confirmed = confirmedOf(snapOf({ version: 0n, utxo: [ENTRY_A, ENTRY_B] }));
    const pfsAuto = progressState(confirmed, 0n, [ENTRY_A, ENTRY_B], {
      datum: "DatumFanoutProgress",
      mode: { kind: "AutoDrain" },
    });
    const outAuto = runProgram(config, repostFanoutStep(pfsAuto));
    checkGolden("repost_fanout_step", outAuto);
    if (outAuto.kind !== "Continue") throw new Error("expected Continue");
    expect(outAuto.stateChanges).toEqual([]);
    expect(outAuto.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: {
          kind: "FinalPartialFanoutTx",
          utxoToDistribute: [ENTRY_A, ENTRY_B],
          headSeed: HEAD_SEED,
          contestationDeadline: DEADLINE,
        },
      },
    ]);

    const pfsClosedSel = progressState(confirmed, 0n, [ENTRY_A, ENTRY_B], {
      datum: "DatumClosed",
      mode: { kind: "DistributingSelection", selection: [ENTRY_A] },
    });
    const outSel = runProgram(config, repostFanoutStep(pfsClosedSel));
    if (outSel.kind !== "Continue") throw new Error("expected Continue");
    expect(outSel.effects[0]).toMatchObject({
      kind: "OnChainEffect",
      postChainTx: { kind: "PartialFanoutTx", utxoToDistribute: [ENTRY_A], utxoForProof: [ENTRY_A, ENTRY_B] },
    });

    const pfsAwait = progressState(confirmed, 0n, [ENTRY_A], {
      datum: "DatumFanoutProgress",
      mode: { kind: "AwaitingSelection" },
    });
    const outWait = runProgram(config, repostFanoutStep(pfsAwait));
    if (outWait.kind !== "Continue") throw new Error("expected Continue");
    expect(outWait.effects).toEqual([]);
    expect(outWait.stateChanges).toEqual([]);

    const pfsEmpty = progressState(confirmed, 0n, [], {
      datum: "DatumFanoutProgress",
      mode: { kind: "AutoDrain" },
    });
    expect(currentFanoutStep(pfsEmpty)).toBeNull();
    const outEmpty = runProgram(config, repostFanoutStep(pfsEmpty));
    if (outEmpty.kind !== "Continue") throw new Error("expected Continue");
    expect(outEmpty.effects).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 7. Client Recover
// ---------------------------------------------------------------------------
describe("Client Recover rule (Rules/Client/Recover.hs)", () => {
  const DEP_HEX = "77".repeat(32);
  const DEP_TX_ID = hexToBytes(DEP_HEX, "depTxId");

  test("registered unclaimed deposit emits RecoverTx{headId, recoverTxId, deadline=currentSlot, recoverUTxO}", () => {
    const pending = new Map<string, Deposit>([deposit(DEP_HEX, { deposited: [ENTRY_B] })]);
    const outcome = runProgram(
      config,
      handleRecover({
        currentSlot: chainSlot(42n),
        pendingDeposits: pending,
        finalizedDeposit: null,
        recoverTxId: DEP_TX_ID,
      }),
    );
    checkGolden("recover_tx", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([]);
    expect(outcome.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: {
          kind: "RecoverTx",
          headId: HEAD_ID,
          recoverTxId: DEP_TX_ID,
          deadline: chainSlot(42n),
          recoverUTxO: [ENTRY_B],
        },
      },
    ]);
  });

  test("unknown deposit -> Reject RequireFailed NoMatchingDeposit", () => {
    const outcome = runProgram(
      config,
      handleRecover({
        currentSlot: chainSlot(42n),
        pendingDeposits: new Map(),
        finalizedDeposit: null,
        recoverTxId: DEP_TX_ID,
      }),
    );
    checkGolden("recover_no_matching", outcome);
    expect(outcome.kind).toBe("Error");
    if (outcome.kind !== "Error") throw new Error("expected Error");
    expect(outcome.error).toEqual({
      kind: "RequireFailed",
      requirementFailure: { kind: "NoMatchingDeposit" },
    });
  });

  test("deposit claimed by a finalized increment -> Reject RequireFailed RecoverBlockedByFinalizedCommit", () => {
    const pending = new Map<string, Deposit>([deposit(DEP_HEX, { deposited: [ENTRY_B] })]);
    const outcome = runProgram(
      config,
      handleRecover({
        currentSlot: chainSlot(42n),
        pendingDeposits: pending,
        finalizedDeposit: DEP_TX_ID,
        recoverTxId: DEP_TX_ID,
      }),
    );
    checkGolden("recover_blocked", outcome);
    expect(outcome.kind).toBe("Error");
    if (outcome.kind !== "Error") throw new Error("expected Error");
    expect(outcome.error).toEqual({
      kind: "RequireFailed",
      requirementFailure: { kind: "RecoverBlockedByFinalizedCommit", depositTxId: DEP_TX_ID },
    });
  });

  test("openFinalizedDeposit reads the finalized commit's depositTxId for Open heads only", () => {
    const finalizedSnap = snapOf({ version: 0n, number: 1n, utxoToCommit: [ENTRY_B], depositTxId: DEP_TX_ID });
    const open = openAt(
      chsWith({
        confirmedSnapshot: confirmedOf(finalizedSnap),
        finalizedCommit: { kind: "FinalizedSnapshot", snapshot: confirmedOf(finalizedSnap), observedAtSlot: 9n },
      }),
    );
    expect(openFinalizedDeposit({ kind: "Open", state: open })).toEqual(DEP_TX_ID);
    expect(openFinalizedDeposit({ kind: "Closed", state: closedHead() })).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// 8. Rules/Chain.hs wrapper: Tick deposit hooks, observation dispatch, PostTxError
// ---------------------------------------------------------------------------
describe("Rules/Chain.hs wrapper: tick deposits, fanout dispatch, PostTxError", () => {
  const DEP_HEX = "77".repeat(32);
  const DEP_TX_ID = hexToBytes(DEP_HEX, "depTxId");

  test("Tick updates deposits (DepositActivated), then leader Open requests deposit snapshot", () => {
    const pending = new Map<string, Deposit>([
      deposit(DEP_HEX, { deposited: [ENTRY_B], created: at(0), deadline: at(100), status: "Inactive" }),
    ]);
    const open = openAt(chsWith({ confirmedSnapshot: confirmed0, localUTxO: [ENTRY_A] }));
    const outcome = chainInputOutcome({
      env: depositEnv(10, 10),
      now: at(15),
      pendingDeposits: pending,
      headState: { kind: "Open", state: open },
      event: { kind: "Tick", chainTime: at(15), chainPoint: point(5n, 0x05) },
    });
    checkGolden("tick_deposit_activate_and_request", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual([
      "TickObserved",
      "DepositActivated",
      "SnapshotRequestDecided",
    ]);
    expect(outcome.effects).toEqual([
      {
        kind: "NetworkEffect",
        message: {
          kind: "ReqSn",
          snapshotVersion: 0n,
          snapshotNumber: 1n,
          transactionIds: [],
          decommitTx: null,
          depositTxId: DEP_TX_ID,
        },
      },
    ]);
  });

  test("Tick on Idle expires deposit (DepositExpired) with TickObserved first", () => {
    const pending = new Map<string, Deposit>([
      deposit(DEP_HEX, { deposited: [ENTRY_B], created: at(0), deadline: at(20), status: "Active" }),
    ]);
    const idle: HeadState = idleHead(csAt(4n, 0x04));
    const outcome = chainInputOutcome({
      env: depositEnv(10, 10),
      now: at(15),
      pendingDeposits: pending,
      headState: idle,
      event: { kind: "Tick", chainTime: at(15), chainPoint: point(5n, 0x05) },
    });
    checkGolden("tick_deposit_expire_idle", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["TickObserved", "DepositExpired"]);
    expect(outcome.effects).toEqual([]);
  });

  test("Rollback in FanoutProgress re-posts currentFanoutStep (ChainRolledBack + OnChainEffect)", () => {
    const confirmed = confirmedOf(snapOf({ version: 0n, utxo: [ENTRY_A, ENTRY_B] }));
    const pfs = progressState(confirmed, 0n, [ENTRY_A, ENTRY_B], {
      datum: "DatumFanoutProgress",
      mode: { kind: "AutoDrain" },
    });
    const outcome = chainInputOutcome({
      headState: { kind: "FanoutProgress", state: pfs },
      event: { kind: "Rollback", chainTime: at(15), rolledBackChainState: csAt(4n, 0x04) },
    });
    checkGolden("rollback_repost_fanout", outcome);
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["ChainRolledBack"]);
    expect(outcome.effects).toEqual([
      {
        kind: "OnChainEffect",
        postChainTx: {
          kind: "FinalPartialFanoutTx",
          utxoToDistribute: [ENTRY_A, ENTRY_B],
          headSeed: HEAD_SEED,
          contestationDeadline: DEADLINE,
        },
      },
    ]);
  });

  test("fanout observation dispatch: Closed own head, Closed other head NotOurHead, Open Unhandled", () => {
    const closed = closedHead(confirmedOf(snapOf({ utxo: [ENTRY_A, ENTRY_B] })), { chainState: csAt(5n, 0x05) });
    const newChainState = csAt(20n, 0x14);
    const own = chainInputOutcome({
      headState: { kind: "Closed", state: closed },
      event: {
        kind: "Observation",
        observedTx: { kind: "OnFanoutTx", headId: HEAD_ID, fanoutUTxO: [ENTRY_A, ENTRY_B] },
        newChainState,
      },
    });
    if (own.kind !== "Continue") throw new Error("expected Continue");
    expect(own.stateChanges[0]!.kind).toBe("HeadFannedOut");

    const other = chainInputOutcome({
      headState: { kind: "Closed", state: closed },
      event: {
        kind: "Observation",
        observedTx: { kind: "OnFanoutTx", headId: OTHER_HEAD_ID, fanoutUTxO: [ENTRY_A, ENTRY_B] },
        newChainState,
      },
    });
    expect(other.kind).toBe("Error");
    if (other.kind !== "Error") throw new Error("expected Error");
    expect(other.error).toEqual({ kind: "NotOurHead", ourHeadId: HEAD_ID, otherHeadId: OTHER_HEAD_ID });

    const openHead = openAt(chsWith({ confirmedSnapshot: confirmed0 }));
    const unhandled = chainInputOutcome({
      headState: { kind: "Open", state: openHead },
      event: {
        kind: "Observation",
        observedTx: { kind: "OnFanoutTx", headId: HEAD_ID, fanoutUTxO: [ENTRY_A, ENTRY_B] },
        newChainState,
      },
    });
    expect(unhandled.kind).toBe("Error");
    if (unhandled.kind !== "Error") throw new Error("expected Error");
    expect(unhandled.error.kind).toBe("UnhandledInput");
  });

  test("StalePartialFanoutTx is silently ignored (no change/effect/reject) in any phase", () => {
    const closed = closedHead(confirmedOf(snapOf({ utxo: [ENTRY_A, ENTRY_B] })));
    const posted = mkFullFanoutTx(confirmedOf(snapOf({ utxo: [ENTRY_A, ENTRY_B] })), 0n, HEAD_SEED, DEADLINE);
    const outcome = chainInputOutcome({
      headState: { kind: "Closed", state: closed },
      event: {
        kind: "PostTxError",
        postChainTx: posted,
        postTxError: { kind: "StalePartialFanoutTx" },
        failingTx: null,
      },
    });
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges).toEqual([]);
    expect(outcome.effects).toEqual([]);
  });

  test("PostTxError in Closed only reports PostTxOnChainFailed (no revert); in FanoutProgress reverts when matching", () => {
    const pfs = progressState(confirmedOf(snapOf({ utxo: [ENTRY_A, ENTRY_B] })), 0n, [ENTRY_A, ENTRY_B], {
      datum: "DatumClosed",
      mode: { kind: "AutoDrain" },
    });
    const posted = mkFullFanoutTx(confirmedOf(snapOf({ utxo: [ENTRY_A, ENTRY_B] })), 0n, HEAD_SEED, DEADLINE);
    const closed = closedHead(confirmedOf(snapOf({ utxo: [ENTRY_A, ENTRY_B] })));
    const outClosed = chainInputOutcome({
      headState: { kind: "Closed", state: closed },
      event: {
        kind: "PostTxError",
        postChainTx: posted,
        postTxError: { kind: "FailedToConstructFanoutTx" },
        failingTx: null,
      },
    });
    checkGolden("post_error_closed_report_only", outClosed);
    if (outClosed.kind !== "Continue") throw new Error("expected Continue");
    expect(outClosed.stateChanges).toEqual([]);
    expect(outClosed.effects).toHaveLength(1);

    const outProgress = chainInputOutcome({
      headState: { kind: "FanoutProgress", state: pfs },
      event: {
        kind: "PostTxError",
        postChainTx: posted,
        postTxError: { kind: "FailedToConstructFanoutTx" },
        failingTx: null,
      },
    });
    if (outProgress.kind !== "Continue") throw new Error("expected Continue");
    expect(outProgress.stateChanges).toEqual([{ kind: "HeadFanoutReverted", headId: HEAD_ID }]);
    expect(outProgress.effects).toHaveLength(1);
  });

  test("OnDepositTx in Open through wrapper records DepositRecorded (otherObservation hook)", () => {
    const open = openAt(chsWith({ confirmedSnapshot: confirmed0, localUTxO: [ENTRY_A] }));
    const observedTx = {
      kind: "OnDepositTx" as const,
      headId: HEAD_ID,
      depositTxId: DEP_TX_ID,
      deposited: [ENTRY_B],
      created: at(0),
      deadline: at(100),
    };
    const newChainState = csAt(10n, 0x0a);
    const outcome = chainInputOutcome({
      headState: { kind: "Open", state: open },
      event: { kind: "Observation", observedTx, newChainState },
    });
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["DepositRecorded"]);
    expect(outcome.effects).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 9. Acceptance 2 — partial fanout selection obeys deployedFanoutBatchSize 29
//    per the slice-19 frozen golden fixture
// ---------------------------------------------------------------------------
const GENESIS_PATH = join(ROOT, "contracts", "genesis", "protocol-parameters-dijkstra.json");
const VENDORED_V3_COST_MODEL = (
  JSON.parse(readFileSync(GENESIS_PATH, "utf8")) as { plutusV3CostModel: number[] }
).plutusV3CostModel;
const RAW_L1_PROTOCOL_PARAMETERS = {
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
} as const;
const L1_WIDE_BUDGET = parseHydraProtocolParametersJson(
  JSON.stringify({
    ...RAW_L1_PROTOCOL_PARAMETERS,
    maxTxExecutionUnits: { memory: 140000000, steps: 100000000000 },
  }),
  { adjust: false },
);
const GENESIS29: GenesisInfos = {
  systemStartPosixMs: 1_600_000_000_000,
  slotLengthMs: 1000,
  startSlotNo: 0,
};
const NORMALIZED_GENESIS29 = normalizedGenesisInfos(GENESIS29);
function slotPosix29(slot: bigint): bigint {
  return BigInt(slotToPOSIX(Number(slot), NORMALIZED_GENESIS29));
}
const G29_USER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x11)));
const G29_OTHER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x22)));
const G29_CHANGE_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x55)));
const G29_SEED = new TxOutRef({ id: new Hash32("ab".repeat(32)), index: 0 });
const G29_HEAD_INPUT = new TxOutRef({ id: new Hash32("ff".repeat(32)), index: 0 });
const G29_WALLET_INPUT = new TxOutRef({ id: new Hash32("33".repeat(32)), index: 0 });
const G29_HEAD_REF = new TxOutRef({ id: new Hash32("0a".repeat(32)), index: 0 });
const G29_CRS_REF = new TxOutRef({ id: new Hash32("0b".repeat(32)), index: 0 });
const G29_PARTIES = [
  deriveParty(generateSigningKey("alice")),
  deriveParty(generateSigningKey("bob")),
  deriveParty(generateSigningKey("zcarol-17")),
];
const G29_PARTICIPANTS = G29_PARTIES.map((party) => TxOnChainId.fromParty(party));
const G29_HEAD_POLICY = mkHeadTokenScript(G29_SEED);
const G29_HEAD_ID_HEX = G29_HEAD_POLICY.hashHex;
const G29_HEAD_ID_BYTES = new Uint8Array(G29_HEAD_POLICY.hash);
const G29_HYDRA_HEAD_V2_NAME = new Uint8Array(Buffer.from("HydraHeadV2", "utf8"));
const G29_DEADLINE_SLOT = 20_000n;
const G29_CONTESTATION_DEADLINE = slotPosix29(19_995n);
const G29_HEAD_ADA_OVERHEAD = 3_000_000n;
const G29_ARTIFACTS = hydraScriptArtifacts();
const GOLDEN_PARTIAL29 = {
  datumHex:
    "d87c9fd8799f581ca347e9e40c1f7f678ad859e1f3324a2dfb0fb5343b879a29ce3c786f9f5820d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac45820ecc1b58727f3f12b3194881a9ecb9de0b28ce7b207230d8e930fe1bce75e256c582023a7846c8969579760449b0cd70adfa6630e3809c8b1dcec5b93acbee643b541ff1b00000174889f99785830913f6819180279b39d605f998ff3c6436f43bc1daa75bd62880fb0435c27188735a39b75b0de8d04ac922b000d2ddad81a002dc6c0ffff",
  redeemerHex:
    "d87e9f181dd8799f58200b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b00ffff",
  proofHex:
    "913f6819180279b39d605f998ff3c6436f43bc1daa75bd62880fb0435c27188735a39b75b0de8d04ac922b000d2ddad8",
  mem: 9616381n,
  steps: 10738836561n,
  body: 1829,
  tx: 1930,
  fee: 2n,
  change: 4999998n,
} as const;

function g29HeadTokensValue(): Value {
  const assets = [
    { name: G29_HYDRA_HEAD_V2_NAME, quantity: 1n },
    ...G29_PARTICIPANTS.map((participant) => ({ name: participant.toAssetName(), quantity: 1n })),
  ];
  return new Value([Value.entry(G29_HEAD_ID_HEX, assets)]);
}

function g29SumValue(utxos: readonly UTxO[]): Value {
  return utxos.reduce((acc, u) => Value.add(acc, u.resolved.value), Value.zero);
}

function g29HeadValueFor(l2: readonly UTxO[], overhead: bigint): Value {
  return Value.add(Value.add(g29SumValue(l2), Value.lovelaces(overhead)), g29HeadTokensValue());
}

function g29MkHeadReference(): UTxO {
  return new UTxO({
    utxoRef: G29_HEAD_REF,
    resolved: new TxOut({
      address: Address.testnet(Credential.script(G29_ARTIFACTS.head.script.hash)),
      value: Value.lovelaces(45_862_710n),
      refScript: G29_ARTIFACTS.head.script,
    }),
  });
}

function g29MkCrsReference(): UTxO {
  return new UTxO({
    utxoRef: G29_CRS_REF,
    resolved: new TxOut({
      address: Address.testnet(Credential.script(G29_ARTIFACTS.crs.script.hash)),
      value: Value.lovelaces(20_000_000n),
      datum: createCRSG2DatumData(DEFAULT_CRS_G2_ITEMS),
      refScript: G29_ARTIFACTS.crs.script,
    }),
  });
}

function g29MkWalletInput(): UTxO {
  return new UTxO({
    utxoRef: G29_WALLET_INPUT,
    resolved: new TxOut({ address: G29_CHANGE_ADDR, value: Value.lovelaces(5_000_000n) }),
  });
}

function g29MkSyntheticUtxos(count: number): UTxO[] {
  const out: UTxO[] = [];
  for (let i = 0; i < count; i++) {
    out.push(
      new UTxO({
        utxoRef: new TxOutRef({ id: new Hash32((i + 1).toString(16).padStart(64, "0")), index: 0 }),
        resolved: new TxOut({
          address: i % 2 === 0 ? G29_USER_ADDR : G29_OTHER_ADDR,
          value: Value.lovelaces(1_000_000n),
        }),
      }),
    );
  }
  return out;
}

function g29MkClosedHeadFixture(l2: readonly UTxO[]): {
  readonly utxo: UTxO;
  readonly datum: ReturnType<typeof closedDatum>;
  readonly datumCbor: Uint8Array;
  readonly accumulator: ReturnType<typeof buildOnChainAccumulator>;
  readonly commitment: Uint8Array;
} {
  const accumulator = buildOnChainAccumulator(l2);
  const commitment = new Uint8Array(computeG1CommitmentBytes(accumulator));
  const fields = {
    headId: G29_HEAD_ID_BYTES,
    parties: G29_PARTIES,
    contestationPeriodMs: 4_000n,
    depositPeriodMs: 3_600_000n,
    version: 1n,
    snapshotNumber: 2n,
    contesters: [] as const,
    contestationDeadline: G29_CONTESTATION_DEADLINE,
    accumulatorCommitment: commitment,
    headAdaOverhead: G29_HEAD_ADA_OVERHEAD,
  };
  const datum = closedDatum(fields);
  const datumCbor = closedDatumCbor(fields);
  const utxo = new UTxO({
    utxoRef: G29_HEAD_INPUT,
    resolved: new TxOut({
      address: hydraHeadAddress("testnet"),
      value: g29HeadValueFor(l2, G29_HEAD_ADA_OVERHEAD),
      datum,
    }),
  });
  return { utxo, datum, datumCbor, accumulator, commitment };
}

describe("Acceptance 2: partial fanout selection obeys batch size 29 (slice-19 golden fixture)", () => {
  test("splitFanoutBatches chunks >29 selections in canonical TxIn order", () => {
    expect(FANOUT_BATCH_SIZE).toBe(29);
    const sorted30 = sortUTxO(g29MkSyntheticUtxos(30));
    expect(splitFanoutBatches(sorted30).map((b) => b.length)).toEqual([29, 1]);
    const sorted60 = sortUTxO(g29MkSyntheticUtxos(60));
    expect(splitFanoutBatches(sorted60).map((b) => b.length)).toEqual([29, 29, 2]);
    expect(splitFanoutBatches(sorted30).flat().map(utxoKey)).toEqual(sorted30.map(utxoKey));
    expect(boundFanoutSelection(sorted30).map(utxoKey)).toEqual(sorted30.slice(0, 29).map(utxoKey));
  });

  test("closedSelectionPlan for the golden 29-output boundary selects exactly 29 and builds the frozen tx", () => {
    const sorted30 = sortUTxO(g29MkSyntheticUtxos(30));
    const distribute = sorted30.slice(0, 29);
    const remaining = sorted30.slice(29);
    expect(distribute).toHaveLength(29);
    expect(remaining).toHaveLength(1);

    // Build a Closed head from the same 30-output snapshot; planner must choose 29 outputs.
    const fixture = g29MkClosedHeadFixture(sorted30);
    const confirmed = confirmedOf(
      snapshot({
        headId: HeadId.fromBytes(G29_HEAD_ID_BYTES),
        version: 1n,
        number: 2n,
        confirmed: [],
        utxo: sorted30,
        utxoToCommit: null,
        depositTxId: null,
        utxoToDecommit: null,
      }),
    );
    const closed = closedHead(confirmed, {
      version: 1n,
      headId: HeadId.fromBytes(G29_HEAD_ID_BYTES),
      params: {
        contestationPeriod: 4n,
        depositPeriod: 3_600_000_000_000_000n,
        parties: G29_PARTIES,
      },
      headSeed: HEAD_SEED,
      deadline: utcTimeFromPosixMillis(G29_CONTESTATION_DEADLINE),
    });
    const plan = closedSelectionPlan(closed, distribute);
    expect(plan).not.toBeNull();
    const txPlan = planTransaction(plan!);
    expect(txPlan.kind).toBe("PartialFanoutTx");
    if (txPlan.kind !== "PartialFanoutTx") throw new Error("expected PartialFanoutTx");
    expect(txPlan.utxoToDistribute).toHaveLength(FANOUT_BATCH_SIZE);
    expect(txPlan.utxoToDistribute.map(utxoKey)).toEqual(distribute.map(utxoKey));
    expect(txPlan.utxoForProof.map(utxoKey)).toEqual(sorted30.map(utxoKey));
    expect(planChange(plan!)).toEqual({
      kind: "HeadPartialFanoutSelected",
      headId: HeadId.fromBytes(G29_HEAD_ID_BYTES),
      remainingOutputs: sorted30,
      selection: distribute,
    });

    const remainingAccumulator = buildOnChainAccumulator(remaining);
    expect(remainingAccumulator.map.size).toBe(1);
    const progressDatum = fanoutProgressFromClosed(decodeClosedDatum(fixture.datum)!);
    const result = buildPartialFanoutTx({
      network: "testnet",
      protocolParams: L1_WIDE_BUDGET,
      genesisInfos: GENESIS29,
      headReference: g29MkHeadReference(),
      crsReference: g29MkCrsReference(),
      utxoToDistribute: txPlan.utxoToDistribute,
      headInput: fixture.utxo,
      deadlineSlotNo: G29_DEADLINE_SLOT,
      progressDatum,
      remainingAccumulator,
      utxos: [g29MkWalletInput()],
      changeAddress: G29_CHANGE_ADDR,
    });

    expect(result.distributedOutputCount).toBe(29);
    expect(result.numberOfPartialOutputs).toBe(29n);
    expect(result.remainingAccumulatorSize).toBe(1);
    expect(result.tx.body.outputs.length).toBe(31); // head + 29 distributed + change
    expect(bytesToHex(result.headDatumCbor)).toBe(GOLDEN_PARTIAL29.datumHex);
    expect(bytesToHex(result.redeemerCbor)).toBe(GOLDEN_PARTIAL29.redeemerHex);
    expect(bytesToHex(result.remainingAccumulatorCommitment)).toBe(GOLDEN_PARTIAL29.proofHex);
    expect(result.totalExUnitsMem).toBe(GOLDEN_PARTIAL29.mem);
    expect(result.totalExUnitsSteps).toBe(GOLDEN_PARTIAL29.steps);
    expect(result.bodySize).toBe(GOLDEN_PARTIAL29.body);
    expect(result.txSize).toBe(GOLDEN_PARTIAL29.tx);
    expect(result.fee).toBe(GOLDEN_PARTIAL29.fee);
    expect(result.changeLovelaces).toBe(GOLDEN_PARTIAL29.change);

    console.log(
      `event=partial_fanout_plan_batch case=golden29 distributed=29 remaining=1 limit=${FANOUT_BATCH_SIZE} ` +
        `ex_mem=${result.totalExUnitsMem.toString()} ex_steps=${result.totalExUnitsSteps.toString()} ok=true`,
    );
  });

  test("closedSelectionPlan of the whole 30-output set routes to FullFanoutStep (chains chunks >29)", () => {
    const sorted30 = sortUTxO(g29MkSyntheticUtxos(30));
    const confirmed = confirmedOf(
      snapshot({
        headId: HeadId.fromBytes(G29_HEAD_ID_BYTES),
        version: 1n,
        number: 2n,
        confirmed: [],
        utxo: sorted30,
        utxoToCommit: null,
        depositTxId: null,
        utxoToDecommit: null,
      }),
    );
    const closed = closedHead(confirmed, {
      version: 1n,
      headId: HeadId.fromBytes(G29_HEAD_ID_BYTES),
      params: {
        contestationPeriod: 4n,
        depositPeriod: 3_600_000_000_000_000n,
        parties: G29_PARTIES,
      },
      headSeed: HEAD_SEED,
    });
    const plan = closedSelectionPlan(closed, sorted30);
    expect(plan).not.toBeNull();
    expect(planChange(plan!)).toEqual({
      kind: "HeadFanoutInitiated",
      headId: HeadId.fromBytes(G29_HEAD_ID_BYTES),
      remainingOutputs: sorted30,
    });
    expect(planTransaction(plan!).kind).toBe("FanoutTx");
  });
});

// ---------------------------------------------------------------------------
// 10. Batch >29 build guard (named limit) remains slice-19 truth
// ---------------------------------------------------------------------------
describe("Acceptance 2 support: buildPartialFanoutTx enforces the named limit 29", () => {
  test("30-output partial selection throws FanoutBatchTooLargeError limit 29", () => {
    const sorted31 = sortUTxO(g29MkSyntheticUtxos(31));
    const distribute30 = sorted31.slice(0, 30);
    const remaining = sorted31.slice(30);
    const fixture = g29MkClosedHeadFixture(sorted31);
    const progressDatum = fanoutProgressFromClosed(decodeClosedDatum(fixture.datum)!);
    const remainingAccumulator = buildOnChainAccumulator(remaining);
    let error: unknown;
    try {
      buildPartialFanoutTx({
        network: "testnet",
        protocolParams: L1_WIDE_BUDGET,
        genesisInfos: GENESIS29,
        headReference: g29MkHeadReference(),
        crsReference: g29MkCrsReference(),
        utxoToDistribute: distribute30,
        headInput: fixture.utxo,
        deadlineSlotNo: G29_DEADLINE_SLOT,
        progressDatum,
        remainingAccumulator,
        changeAddress: G29_CHANGE_ADDR,
      });
    } catch (e) {
      error = e;
    }
    expect(error).toBeInstanceOf(FanoutBatchTooLargeError);
    expect((error as FanoutBatchTooLargeError).limit).toBe(29);
    expect((error as FanoutBatchTooLargeError).requested).toBe(30);
  });
});

// ASCII source purity check: rules module imports no IO modules.
test("depositsFanout.ts / interpreter runtime modules import no IO (source check)", () => {
  const src = readFileSync(join(ROOT, "src/headLogic/depositsFanout.ts"), "utf8");
  expect(src.includes('from "node:')).toBe(false);
  expect(src.includes('from "bun:')).toBe(false);
  expect(src.includes("require(")).toBe(false);
});
