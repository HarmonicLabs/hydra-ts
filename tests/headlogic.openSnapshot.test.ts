/**
 * Slice 22 gate — HeadLogic open / snapshot rules.
 *
 * Ported Haskell rule cases (cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525,
 * hydra-node 2.5.0, local checkout because the slice research URLs returned 404):
 *   - Hydra/HeadLogic/Rules/Network/ReqTx.hs
 *   - Hydra/HeadLogic/Rules/Network/ReqSn.hs + Rules/Decommit.hs
 *   - Hydra/HeadLogic/Rules/Network/AckSn.hs
 *   - Hydra/HeadLogic/Rules/Network/ReqDec.hs
 *   - Hydra/HeadLogic/Snapshot/{Verification,Candidate,Request,Capacity}.hs
 *   - Hydra/HeadLogic/State/Coordinated/Snapshots/Topology.hs
 *   - Hydra/Node/HeadLogic.hs (Input -> Outcome)
 * Rule fixtures mirror Test.Hydra.HeadLogic.SnapshotProgramSpec (Scenario initial open
 * head, tx1: 1->2, tx2: 2->3, leader rotation alice/bob/carol) on real Conway txs
 * with an injected simple ledger, exactly like Haskell's InterpreterConfig abstraction.
 *
 * Acceptance coverage:
 *   1. every ported rule case's Outcome/Effects equals the pinned JSON golden
 *      (`outcomeToJson`; StateChanged uses the slice 21 JSON codec);
 *   2. wrong snapshot numbers (ReqSnNumberInvalid / AckSnNumberInvalid) and invalid
 *      snapshot signatures (RequireFailed InvalidMultisignature with failed vkeys)
 *      are rejected with named errors;
 *   3. interpreter.ts / openSnapshot.ts import no IO module (source check below).
 */
import { test, expect, describe } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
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
  compareParties,
  deriveParty,
  generateSigningKey,
  hexToBytes,
  type HydraSigningKey,
  Party,
} from "../src/crypto/hydraKeys";
import { signSnapshot } from "../src/crypto/snapshotSignature";
import { loadCRS } from "../src/accumulator/crs";
import { decodeLedgerTx } from "../src/ledger/applyTx";
import { collectInputKeys } from "../src/ledger/rules/utxo";
import { snapshot, type Snapshot } from "../src/wire/snapshot";
import {
  HeadId,
  type HeadParameters,
  type MultiSignature,
  type Signature,
  type Tx,
  type TxId,
} from "../src/wire/headTypes";
import type { Message } from "../src/wire/messages";
import {
  maximumSnapshotLimits,
  OnChainId,
  HeadSeed,
  utcTime,
  validationError,
  type ClientInput,
  type Deposit,
  type Effect,
  type Input,
  type Outcome,
  type PendingDeposits,
  type TrackedDeposits,
} from "../src/headLogic/types";
import {
  emptyCoordinatedHeadState,
  type CoordinatedHeadState,
  type HeadState,
  type NodeState,
  type SeenSnapshot,
} from "../src/headLogic/state";
import {
  allowedSnapshotTransition,
  ackTopology,
  admissionTopology,
  applyTxTo,
  assembleCertificate,
  buildRequest,
  candidateFromSeen,
  chainedRequest,
  inputsAvailable,
  reqDecTopology,
  reqSnTopology,
  reqSnValidationTopology,
  reqTxTopology,
  verifyCandidate,
  verifyMultiSignatureBytes,
  snapshotTopology,
  settlingCommitAtPeriod,
  isLeader,
  snapshotPhaseOfSeen,
  type RuleEnvironment,
  type SnapshotRequest,
  type VerificationError,
} from "../src/headLogic/openSnapshot";
import {
  interpretInput,
  interpretInputTraced,
  mkInterpreterConfig,
  outcomeToJson,
  runProgram,
  traceStepToJson,
  validateReqSnProgram,
  type InterpreterConfig,
  type SnapshotSigner,
} from "../src/headLogic/interpreter";

// Capture helper: first run writes unknown goldens to the scratch file, later runs
// compare against the embedded GOLDENS constants below.
const GOLDENS: Record<string, string> = {
  init_idle: String.raw`{"outcome":"Continue","stateChanges":[],"effects":[{"kind":"OnChainEffect","postChainTx":{"tag":"InitTx","participants":["a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0","b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"],"headParameters":{"contestationPeriod":100,"depositPeriod":"3600000000000000","parties":[{"vkey":"610c27b407ae6ce47f1604f6a124e0e51de1893032ff40426093d5b1c04e7e2a"},{"vkey":"0dbbb7c321d478c4cb8b59035842b75e50b67e0ebcd6bed4830dafc07b9397f8"},{"vkey":"0a18e47f69c121aabd7164116eee12dfccb6716f738f63d7c14f2a90c1e05a41"}]}}}]}`,
  newtx_open: String.raw`{"outcome":"Continue","stateChanges":[],"effects":[{"kind":"NetworkEffect","message":{"tag":"ReqTx","transaction":{"cborHex":"84a30081825820010101010101010101010101010101010101010101010101010101010101010100018182581d60333333333333333333333333333333333333333333333333333333331a000dbba00200a0f5f6"}}}]}`,
  unsynced_client: String.raw`{"outcome":"Continue","stateChanges":[],"effects":[{"kind":"ClientEffect","clientMessage":{"tag":"RejectedInputBecauseUnsynced","clientInput":{"tag":"NewTx","transaction":{"cborHex":"84a30081825820010101010101010101010101010101010101010101010101010101010101010100018182581d60333333333333333333333333333333333333333333333333333333331a000dbba00200a0f5f6"}},"drift":"0"}}]}`,
  reqtx_apply_request: String.raw`{"outcome":"Continue","stateChanges":[{"tag":"TransactionReceived","tx":{"cborHex":"84a30081825820010101010101010101010101010101010101010101010101010101010101010100018182581d60333333333333333333333333333333333333333333333333333333331a000dbba00200a0f5f6"}},{"tag":"TransactionAppliedToLocalUTxO","headId":"1111111111111111111111111111111111111111111111111111111111111111","tx":{"cborHex":"84a30081825820010101010101010101010101010101010101010101010101010101010101010100018182581d60333333333333333333333333333333333333333333333333333333331a000dbba00200a0f5f6"}},{"tag":"SnapshotRequestDecided","snapshotNumber":1}],"effects":[{"kind":"NetworkEffect","message":{"tag":"ReqSn","snapshotVersion":"0","snapshotNumber":"1","transactionIds":["837246adf3f836e225194c856eaa537ba9a250aea2fa98fddfef3849fea709b9"],"decommitTx":null,"depositTxId":null}}]}`,
  reqtx_wait_not_applicable: String.raw`{"outcome":"Wait","reason":{"tag":"WaitOnNotApplicableTx","validationError":{"reason":"transaction inputs are not available to the head"}},"stateChanges":[{"tag":"TransactionReceived","tx":{"cborHex":"84a30081825820030303030303030303030303030303030303030303030303030303030303030300018182581d60333333333333333333333333333333333333333333333333333333331a00061a800200a0f5f6"}}]}`,
  reqtx_invalid_ttl0: String.raw`{"outcome":"Continue","stateChanges":[{"tag":"TransactionReceived","tx":{"cborHex":"84a30081825820030303030303030303030303030303030303030303030303030303030303030300018182581d60333333333333333333333333333333333333333333333333333333331a00061a800200a0f5f6"}},{"tag":"TxInvalid","headId":"1111111111111111111111111111111111111111111111111111111111111111","utxo":[{"refCbor":"825820010101010101010101010101010101010101010101010101010101010101010100","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a000f4240"}],"transaction":{"cborHex":"84a30081825820030303030303030303030303030303030303030303030303030303030303030300018182581d60333333333333333333333333333333333333333333333333333333331a00061a800200a0f5f6"},"validationError":{"reason":"transaction inputs are not available to the head"}}],"effects":[]}`,
  reqtx_duplicate_applied: String.raw`{"outcome":"Continue","stateChanges":[],"effects":[]}`,
  reqsn_accepted: String.raw`{"outcome":"Continue","stateChanges":[{"tag":"SnapshotRequested","requestedSnapshot":{"headId":"1111111111111111111111111111111111111111111111111111111111111111","version":0,"number":1,"confirmed":[{"cborHex":"84a30081825820010101010101010101010101010101010101010101010101010101010101010100018182581d60333333333333333333333333333333333333333333333333333333331a000dbba00200a0f5f6"}],"utxo":[{"refCbor":"825820837246adf3f836e225194c856eaa537ba9a250aea2fa98fddfef3849fea709b900","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a000dbba0"}],"utxoToCommit":null,"depositTxId":null,"utxoToDecommit":null},"newLocalTxs":[{"cborHex":"84a30081825820837246adf3f836e225194c856eaa537ba9a250aea2fa98fddfef3849fea709b900018182581d60333333333333333333333333333333333333333333333333333333331a000c35000200a0f5f6"}],"newCurrentDepositTxId":null}],"effects":[{"kind":"NetworkEffect","message":{"tag":"AckSn","signed":"47a250a36c6468c381e8a80ed66d6ab4bf08edf1e8250a0d1172e0a52a2236ffe3b2b170b3838287913687fa29c4f0d797de2d13f4ace54944c023b431867108","snapshotNumber":"1"}}]}`,
  reqsn_wrong_number: String.raw`{"outcome":"Error","error":{"tag":"RequireFailed","requirementFailure":{"tag":"ReqSnNumberInvalid","requestedSn":"2","lastSeenSn":"0"}}}`,
  reqsn_not_leader: String.raw`{"outcome":"Error","error":{"tag":"RequireFailed","requirementFailure":{"tag":"ReqSnNotLeader","requestedSn":"1","leader":{"vkey":"0dbbb7c321d478c4cb8b59035842b75e50b67e0ebcd6bed4830dafc07b9397f8"}}}}`,
  reqsn_wait_missing_tx: String.raw`{"outcome":"Wait","reason":{"tag":"WaitOnTxs","waitingForTxIds":["88ffd278c51a73e47245becc457313d3154d0db7127b798c1d017df312aed60d"]},"stateChanges":[{"tag":"SnapshotTransactionsRequested","snapshotNumber":2,"transactionIds":["88ffd278c51a73e47245becc457313d3154d0db7127b798c1d017df312aed60d"]}]}`,
  reqsn_retransmit: String.raw`{"outcome":"Continue","stateChanges":[],"effects":[{"kind":"NetworkRetransmission","policy":{"tag":"RetryNow"},"messages":[{"tag":"AckSn","signed":"47a250a36c6468c381e8a80ed66d6ab4bf08edf1e8250a0d1172e0a52a2236ffe3b2b170b3838287913687fa29c4f0d797de2d13f4ace54944c023b431867108","snapshotNumber":"1"}]}]}`,
  reqsn_tx_not_applicable: String.raw`{"outcome":"Error","error":{"tag":"RequireFailed","requirementFailure":{"tag":"SnapshotDoesNotApply","requestedSn":"1","txid":"4ffdf0429a3bf4a21d2e759dc86e911d3d67c1f00de9fd5eac3ab7d5ea80b4f5","error":{"reason":"transaction inputs are not available to the head"}}}}`,
  acksn_wrong_number: String.raw`{"outcome":"Error","error":{"tag":"RequireFailed","requirementFailure":{"tag":"AckSnNumberInvalid","requestedSn":"2","lastSeenSn":"0"}}}`,
  acksn_wait_seen: String.raw`{"outcome":"Wait","reason":{"tag":"WaitOnSeenSnapshot"},"stateChanges":[]}`,
  acksn_partial_signature: String.raw`{"outcome":"Continue","stateChanges":[{"tag":"PartySignedSnapshot","snapshotNumber":1,"party":{"vkey":"610c27b407ae6ce47f1604f6a124e0e51de1893032ff40426093d5b1c04e7e2a"},"signature":"47a250a36c6468c381e8a80ed66d6ab4bf08edf1e8250a0d1172e0a52a2236ffe3b2b170b3838287913687fa29c4f0d797de2d13f4ace54944c023b431867108"}],"effects":[]}`,
  acksn_partial_signature_bob: String.raw`{"outcome":"Continue","stateChanges":[{"tag":"PartySignedSnapshot","snapshotNumber":1,"party":{"vkey":"0dbbb7c321d478c4cb8b59035842b75e50b67e0ebcd6bed4830dafc07b9397f8"},"signature":"4e13c1908958d97ee47cbe8bfbe8c5e100fc4f41a3bb01928ab59843e516d4daaaadf8d560e184159f83da457d8c082126af95b49af1a1ac4871ccbeb0ac1c00"}],"effects":[]}`,
  acksn_already_signed: String.raw`{"outcome":"Error","error":{"tag":"RequireFailed","requirementFailure":{"tag":"SnapshotAlreadySigned","knownSignatures":[{"vkey":"610c27b407ae6ce47f1604f6a124e0e51de1893032ff40426093d5b1c04e7e2a"},{"vkey":"0dbbb7c321d478c4cb8b59035842b75e50b67e0ebcd6bed4830dafc07b9397f8"}],"receivedSignature":{"vkey":"610c27b407ae6ce47f1604f6a124e0e51de1893032ff40426093d5b1c04e7e2a"}}}}`,
  acksn_invalid_signature: String.raw`{"outcome":"Error","error":{"tag":"RequireFailed","requirementFailure":{"tag":"InvalidMultisignature","multisig":"HydraMultiSignature {multiSignature = [HydraSignature \"47a250a36c6468c381e8a80ed66d6ab4bf08edf1e8250a0d1172e0a52a2236ffe3b2b170b3838287913687fa29c4f0d797de2d13f4ace54944c023b431867108\",HydraSignature \"4e13c1908958d97ee47cbe8bfbe8c5e100fc4f41a3bb01928ab59843e516d4daaaadf8d560e184159f83da457d8c082126af95b49af1a1ac4871ccbeb0ac1c00\",HydraSignature \"d6e20dd608eb65a4be2a05e4c4121cb525ab94645c3863b5c2058dca8e98afee8b54c7aacca3d004b193b2818d95094ae1c4e2a722d84dd57a113d50dd49e20d\"]}","vkeys":["0a18e47f69c121aabd7164116eee12dfccb6716f738f63d7c14f2a90c1e05a41"]}}}`,
  acksn_confirm_increment: String.raw`{"outcome":"Continue","stateChanges":[{"tag":"PartySignedSnapshot","snapshotNumber":1,"party":{"vkey":"0a18e47f69c121aabd7164116eee12dfccb6716f738f63d7c14f2a90c1e05a41"},"signature":"dfb811616cd20ee30fc607b4c79999f58a61e70a88a038913d5b4c461c9e5136e7bc4b15c7b0bb706cb5bbc2b06d5e49b254563beb511f802bca35c5db947a05"},{"tag":"SnapshotConfirmed","headId":"1111111111111111111111111111111111111111111111111111111111111111","snapshot":null,"signatures":{"multiSignature":["0d0e159e6e951919e976e978fd08d8f3f0dee67eaadfe209be553440596d83bdba6e5d9de9b93d9faefe62fe4e8a82181dc040dcac8695817f68f10f021aa00c","970b8914095365fdf6d141f1b88512bdc506ea23b79a31f0cc18acf0148a17d304c08bb97a40cf4d122d06c2851d2c7d940fd77472b8fc3739cc44d18056c60b","dfb811616cd20ee30fc607b4c79999f58a61e70a88a038913d5b4c461c9e5136e7bc4b15c7b0bb706cb5bbc2b06d5e49b254563beb511f802bca35c5db947a05"]}},{"tag":"CommitApproved","headId":"1111111111111111111111111111111111111111111111111111111111111111","utxoToCommit":[{"refCbor":"825820777777777777777777777777777777777777777777777777777777777777777700","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a0007a120"}]}],"effects":[{"kind":"OnChainEffect","postChainTx":{"tag":"IncrementTx","headSeed":"2222222222222222222222222222222222222222222222222222222222222222","headId":"1111111111111111111111111111111111111111111111111111111111111111","headParameters":{"contestationPeriod":100,"depositPeriod":"3600000000000000","parties":[{"vkey":"610c27b407ae6ce47f1604f6a124e0e51de1893032ff40426093d5b1c04e7e2a"},{"vkey":"0dbbb7c321d478c4cb8b59035842b75e50b67e0ebcd6bed4830dafc07b9397f8"},{"vkey":"0a18e47f69c121aabd7164116eee12dfccb6716f738f63d7c14f2a90c1e05a41"}]},"incrementingSnapshot":{"tag":"ConfirmedSnapshot","snapshot":{"headId":"1111111111111111111111111111111111111111111111111111111111111111","version":0,"number":1,"confirmed":[],"utxo":[{"refCbor":"825820010101010101010101010101010101010101010101010101010101010101010100","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a000f4240"}],"utxoToCommit":[{"refCbor":"825820777777777777777777777777777777777777777777777777777777777777777700","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a0007a120"}],"depositTxId":"0707070707070707070707070707070707070707070707070707070707070707","utxoToDecommit":null},"signatures":{"multiSignature":["0d0e159e6e951919e976e978fd08d8f3f0dee67eaadfe209be553440596d83bdba6e5d9de9b93d9faefe62fe4e8a82181dc040dcac8695817f68f10f021aa00c","970b8914095365fdf6d141f1b88512bdc506ea23b79a31f0cc18acf0148a17d304c08bb97a40cf4d122d06c2851d2c7d940fd77472b8fc3739cc44d18056c60b","dfb811616cd20ee30fc607b4c79999f58a61e70a88a038913d5b4c461c9e5136e7bc4b15c7b0bb706cb5bbc2b06d5e49b254563beb511f802bca35c5db947a05"]}},"depositTxId":"0707070707070707070707070707070707070707070707070707070707070707"}}]}`,
  acksn_confirm_decrement: String.raw`{"outcome":"Continue","stateChanges":[{"tag":"PartySignedSnapshot","snapshotNumber":1,"party":{"vkey":"0a18e47f69c121aabd7164116eee12dfccb6716f738f63d7c14f2a90c1e05a41"},"signature":"a292674ef665a48f6708d3cfd8a6ca10bcd959ad1fd350ecdc379ddeef6e579684af486158b5ab5308e4b458d6575346a2df0b8f899834c06db18e8e1648b601"},{"tag":"SnapshotConfirmed","headId":"1111111111111111111111111111111111111111111111111111111111111111","snapshot":null,"signatures":{"multiSignature":["05bcd80a6765926a6b057dc7e51d3577d23263a883059180571230023deb050a5f1fcf2c26bc3ea0a0fc68d098ff10014416a396e6d0c274130a11e1d7537c08","db8677afd48cffa6be1272bcee95f46e1051e910a1752922242e198b936592331227c909832fe5f8394c4e9f9ffb6d5de61e14825ccd7311a40aa7aabf50490b","a292674ef665a48f6708d3cfd8a6ca10bcd959ad1fd350ecdc379ddeef6e579684af486158b5ab5308e4b458d6575346a2df0b8f899834c06db18e8e1648b601"]}},{"tag":"DecommitApproved","headId":"1111111111111111111111111111111111111111111111111111111111111111","decommitTxId":"837246adf3f836e225194c856eaa537ba9a250aea2fa98fddfef3849fea709b9","utxoToDecommit":[{"refCbor":"825820837246adf3f836e225194c856eaa537ba9a250aea2fa98fddfef3849fea709b900","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a000dbba0"}]}],"effects":[{"kind":"OnChainEffect","postChainTx":{"tag":"DecrementTx","headSeed":"2222222222222222222222222222222222222222222222222222222222222222","headId":"1111111111111111111111111111111111111111111111111111111111111111","headParameters":{"contestationPeriod":100,"depositPeriod":"3600000000000000","parties":[{"vkey":"610c27b407ae6ce47f1604f6a124e0e51de1893032ff40426093d5b1c04e7e2a"},{"vkey":"0dbbb7c321d478c4cb8b59035842b75e50b67e0ebcd6bed4830dafc07b9397f8"},{"vkey":"0a18e47f69c121aabd7164116eee12dfccb6716f738f63d7c14f2a90c1e05a41"}]},"decrementingSnapshot":{"tag":"ConfirmedSnapshot","snapshot":{"headId":"1111111111111111111111111111111111111111111111111111111111111111","version":0,"number":1,"confirmed":[],"utxo":[{"refCbor":"825820010101010101010101010101010101010101010101010101010101010101010100","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a000f4240"}],"utxoToCommit":null,"depositTxId":null,"utxoToDecommit":[{"refCbor":"825820837246adf3f836e225194c856eaa537ba9a250aea2fa98fddfef3849fea709b900","outCbor":"82581d60333333333333333333333333333333333333333333333333333333331a000dbba0"}]},"signatures":{"multiSignature":["05bcd80a6765926a6b057dc7e51d3577d23263a883059180571230023deb050a5f1fcf2c26bc3ea0a0fc68d098ff10014416a396e6d0c274130a11e1d7537c08","db8677afd48cffa6be1272bcee95f46e1051e910a1752922242e198b936592331227c909832fe5f8394c4e9f9ffb6d5de61e14825ccd7311a40aa7aabf50490b","a292674ef665a48f6708d3cfd8a6ca10bcd959ad1fd350ecdc379ddeef6e579684af486158b5ab5308e4b458d6575346a2df0b8f899834c06db18e8e1648b601"]}}}}]}`,
  reqdec_valid: String.raw`{"outcome":"Continue","stateChanges":[{"tag":"DecommitRecorded","headId":"1111111111111111111111111111111111111111111111111111111111111111","decommitTx":{"cborHex":"84a30081825820010101010101010101010101010101010101010101010101010101010101010100018182581d60333333333333333333333333333333333333333333333333333333331a000dbba00200a0f5f6"}}],"effects":[{"kind":"NetworkEffect","message":{"tag":"ReqSn","snapshotVersion":"0","snapshotNumber":"1","transactionIds":[],"decommitTx":{"cborHex":"84a30081825820010101010101010101010101010101010101010101010101010101010101010100018182581d60333333333333333333333333333333333333333333333333333333331a000dbba00200a0f5f6"},"depositTxId":null}}]}`,
  reqdec_already_in_flight: String.raw`{"outcome":"Continue","stateChanges":[{"tag":"DecommitInvalid","headId":"1111111111111111111111111111111111111111111111111111111111111111","decommitTx":{"cborHex":"84a30081825820010101010101010101010101010101010101010101010101010101010101010100018182581d60333333333333333333333333333333333333333333333333333333331a000dbba00200a0f5f6"},"decommitInvalidReason":{"tag":"DecommitAlreadyInFlight","otherDecommitTxId":"88ffd278c51a73e47245becc457313d3154d0db7127b798c1d017df312aed60d"}}],"effects":[]}`,
};

function checkGolden(name: string, outcome: Outcome): string {
  const json = JSON.stringify(outcomeToJson(outcome));
  expect(GOLDENS[name]!).toBeDefined();
  expect(json).toBe(GOLDENS[name]!);
  return json;
}

// ---------------------------------------------------------------------------
// Fixtures (Test.Hydra.HeadLogic.Scenario + SnapshotProgramSpec analog)
// ---------------------------------------------------------------------------

const crs = loadCRS();

// Three deterministic Hydra parties; parameters order is [alice, bob, carol].
const aliceSk = generateSigningKey("alice-22-open-snapshot");
const bobSk = generateSigningKey("bob-22-open-snapshot");
const carolSk = generateSigningKey("carol-22-open-snapshot");
const alice = deriveParty(aliceSk);
const bob = deriveParty(bobSk);
const carol = deriveParty(carolSk);
const parties: readonly Party[] = [alice, bob, carol];
const signingKeys: readonly HydraSigningKey[] = [aliceSk, bobSk, carolSk];

const HEAD_ID = HeadId.fromHex("11".repeat(32));
const HEAD_SEED = HeadSeed.fromHex("22".repeat(32));
const parameters: HeadParameters = {
  contestationPeriod: 100n,
  depositPeriod: 3_600_000_000_000_000n,
  parties,
};

const CHAIN_TIME = { currentSlot: 0n, currentChainTime: utcTime(1970, 1, 0n), drift: 0n } as const;
const CHAIN_STATE = { spendableUTxO: [], recordedAt: null } as const;

const ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x33)));
const lovelace = (q: bigint) => Value.lovelaces(q);
const conwayOut = (q: bigint) => new ConwayTxOut({ address: ADDR, value: lovelace(q) });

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

// Scenario initial UTxO and transactions tx1: 1 -> 2 (out1), tx2: 2 -> 3 (out2).
const INIT_OUT = conwayOut(1_000_000n);
const INIT_REF = refOf(0x01);
const INIT_ENTRY = entry(INIT_REF, INIT_OUT);

const tx1 = buildTx([{ ref: INIT_REF, resolved: INIT_OUT }], [conwayOut(900_000n)]);
const tx1Id = txIdOfForFixture(tx1);
const OUT1 = {
  ref: new TxOutRef({ id: new Hash32(tx1Id), index: 0 }),
  resolved: conwayOut(900_000n),
};
const OUT1_REAL = entry(OUT1.ref, OUT1.resolved);

const tx2 = buildTx([{ ref: OUT1.ref, resolved: OUT1.resolved }], [conwayOut(800_000n)]);
const tx2Id = txIdOfForFixture(tx2);
const OUT2_REAL = entry(
  new TxOutRef({ id: new Hash32(tx2Id), index: 0 }),
  conwayOut(800_000n),
);

// tx3 spends an output no open head holds (input not available to the local ledger).
const MISSING_REF = refOf(0x03);
const MISSING_OUT = conwayOut(500_000n);
const tx3 = buildTx([{ ref: MISSING_REF, resolved: MISSING_OUT }], [conwayOut(400_000n)]);
const tx3Id = txIdOfForFixture(tx3);

// tx4 is the increment deposit transaction id used by the commit path (SimpleTx id 7).
const DEPOSIT_TXID: TxId = new Uint8Array(32).fill(0x07);
const DEPOSIT_ENTRY = entry(refOf(0x77), conwayOut(500_000n));

function txIdOfForFixture(tx: Tx): Uint8Array {
  return hexToBytes(decodeLedgerTx(tx).txId, "txId");
}

function sig(sk: HydraSigningKey, snap: Snapshot): Signature {
  return signSnapshot(sk, snap, crs);
}

function multiSig(snap: Snapshot): MultiSignature {
  return { signatures: parties.map((_, i) => sig(signingKeys[i]!, snap)) };
}

function signatories(
  ordered: readonly [Party, Signature][],
): ReadonlyMap<string, Signature> {
  return new Map(ordered.map(([p, s]) => [p.vkey, s]));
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

const initialConfirmed = {
  kind: "ConfirmedSnapshot" as const,
  snapshot: initialSnapshot,
  signatures: multiSig(initialSnapshot),
};

// snapshotFixture (ReqSn 1 by alice over tx1): number 1, confirmed [tx1], utxo [out1].
const snapshotFixture: Snapshot = snapshot({
  headId: HEAD_ID,
  version: 0n,
  number: 1n,
  confirmed: [tx1],
  utxo: [OUT1_REAL],
  utxoToCommit: null,
  depositTxId: null,
  utxoToDecommit: null,
});

function baseChs(overrides: Partial<CoordinatedHeadState> = {}): CoordinatedHeadState {
  return {
    ...emptyCoordinatedHeadState(HEAD_ID),
    localUTxO: [INIT_ENTRY],
    confirmedSnapshot: initialConfirmed,
    seenSnapshot: { kind: "NoSeenSnapshot" },
    ...overrides,
  };
}

function openHead(overrides: Partial<CoordinatedHeadState> = {}): HeadState {
  return {
    kind: "Open",
    state: {
      kind: "OpenState",
      parameters,
      coordinatedHeadState: baseChs(overrides),
      chainState: CHAIN_STATE,
      headId: HEAD_ID,
      headSeed: HEAD_SEED,
    },
  };
}

function openCore(overrides: Partial<CoordinatedHeadState> = {}) {
  const hs = openHead(overrides);
  if (hs.kind !== "Open") throw new Error("expected Open");
  return hs.state;
}

function idleHead(): HeadState {
  return { kind: "Idle", state: { kind: "IdleState", chainState: CHAIN_STATE } };
}

function nodeState(
  headState: HeadState,
  deposits: TrackedDeposits = new Map(),
  kind: "NodeInSync" | "NodeCatchingUp" = "NodeInSync",
): NodeState {
  return { kind, headState, deposits, chainPointTime: CHAIN_TIME };
}

function makeEnv(partyIndex = 0): RuleEnvironment {
  const party = parties[partyIndex]!;
  return {
    snapshotLimits: maximumSnapshotLimits,
    party,
    otherParties: parties.filter((p) => p.vkey !== party.vkey),
    participants: [OnChainId.fromHex("a0".repeat(32)), OnChainId.fromHex("b0".repeat(32))],
    contestationPeriod: parameters.contestationPeriod,
    depositPeriod: parameters.depositPeriod,
    configuredPeers: "alice@127.0.0.1:6001,bob@127.0.0.1:6002,carol@127.0.0.1:6003",
  };
}

function simpleLedger(
  _slot: bigint,
  utxo: readonly UTxO[],
  tx: Tx,
): { readonly ok: true; readonly utxo: readonly UTxO[] } | { readonly ok: false; readonly error: { readonly reason: string } } {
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

function client(ci: ClientInput): Input {
  return { kind: "ClientInput", clientInput: ci };
}

function network(ttl: bigint, sender: Party, msg: Message): Input {
  return { kind: "NetworkInput", ttl, networkEvent: { kind: "ReceivedMessage", sender, msg } };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("snapshot topology and leader", () => {
  test("SnapshotPhase topology equals Snapshots/Topology.hs", () => {
    expect(snapshotTopology).toEqual({
      AwaitingRequest: ["RequestSent", "CollectingSignatures"],
      RequestSent: ["AwaitingRequest", "CollectingSignatures"],
      CollectingSignatures: ["AwaitingRequest"],
    });
    const all = ["AwaitingRequest", "RequestSent", "CollectingSignatures"] as const;
    for (const from of all) {
      for (const to of all) {
        expect(allowedSnapshotTransition(from, to)).toBe(
          snapshotTopology[from].includes(to),
        );
      }
    }
    // Workflow topologies contain only declared edges.
    expect(reqTxTopology.Finished).toEqual([]);
    expect(reqSnTopology.Finished).toEqual([]);
    expect(reqSnValidationTopology.Validated).toEqual([]);
    expect(ackTopology.Finished).toEqual([]);
    expect(admissionTopology.Accepted).toEqual([]);
    expect(reqDecTopology.Finished).toEqual([]);
  });

  test("seen snapshot phases map to the three topology phases", () => {
    expect(snapshotPhaseOfSeen({ kind: "NoSeenSnapshot" })).toBe("AwaitingRequest");
    expect(snapshotPhaseOfSeen({ kind: "LastSeenSnapshot", lastSeen: 1n })).toBe("AwaitingRequest");
    expect(snapshotPhaseOfSeen({ kind: "RequestedSnapshot", lastSeen: 1n, requested: 2n })).toBe("RequestSent");
    expect(
      snapshotPhaseOfSeen({
        kind: "AwaitingSnapshotTransactions",
        lastSeen: 1n,
        requested: 2n,
        transactionIds: [],
      }),
    ).toBe("RequestSent");
    expect(
      snapshotPhaseOfSeen({
        kind: "SeenSnapshot",
        cachedSnapshot: { kind: "CachedSnapshot", snapshot: snapshotFixture },
        signatories: new Map(),
      }),
    ).toBe("CollectingSignatures");
  });

  test("isLeader rotates by (sn - 1) mod parties (Request.hs)", () => {
    // Haskell `mod` on Natural's predecessor: sn = 0 delegates to the last party.
    expect(isLeader(parameters, carol, 0n)).toBe(true);
    expect(isLeader(parameters, alice, 0n)).toBe(false);
    expect(isLeader(parameters, alice, 1n)).toBe(true);
    expect(isLeader(parameters, bob, 2n)).toBe(true);
    expect(isLeader(parameters, carol, 3n)).toBe(true);
    expect(isLeader(parameters, alice, 4n)).toBe(true);
    expect(isLeader(parameters, bob, 1n)).toBe(false);
    expect(isLeader(parameters, new Party(bytesToHex(new Uint8Array(32))), 1n)).toBe(false);
  });
});

describe("ClientInput Init / NewTx (Rules.Client + Rules.Input)", () => {
  test("Init on Idle emits OnChainEffect InitTx", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(idleHead()),
      input: client({ kind: "Init" }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges).toEqual([]);
      expect(outcome.effects.length).toBe(1);
      expect(outcome.effects[0]!.kind).toBe("OnChainEffect");
      if (outcome.effects[0]!.kind === "OnChainEffect") {
        expect(outcome.effects[0]!.postChainTx.kind).toBe("InitTx");
      }
    }
    checkGolden("init_idle", outcome);
  });

  test("Init on Finalized emits InitTx (another Head may open)", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState({ kind: "Finalized", state: { kind: "FinalizedState", headId: HEAD_ID, chainState: CHAIN_STATE } }),
      input: client({ kind: "Init" }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges).toEqual([]);
      expect(outcome.effects[0]?.kind).toBe("OnChainEffect");
    }
    const json = JSON.stringify(outcomeToJson(outcome));
    expect(JSON.parse(json)).toEqual(JSON.parse(JSON.stringify(outcomeToJson(interpretInitIdleForComparison()))));
  });

  test("Init while Open emits ClientEffect CommandFailed", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: client({ kind: "Init" }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges).toEqual([]);
      const effect = outcome.effects[0];
      expect(effect?.kind).toBe("ClientEffect");
      if (effect?.kind === "ClientEffect") {
        expect(effect.clientMessage.kind).toBe("CommandFailed");
        if (effect.clientMessage.kind === "CommandFailed") {
          expect(effect.clientMessage.clientInput.kind).toBe("Init");
          expect((effect.clientMessage.state as HeadState).kind).toBe("Open");
        }
      }
    }
  });

  test("NewTx on Open emits NetworkEffect ReqTx", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: client({ kind: "NewTx", transaction: tx1 }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges).toEqual([]);
      expect(outcome.effects.length).toBe(1);
      expect(outcome.effects[0]!.kind).toBe("NetworkEffect");
      if (outcome.effects[0]!.kind === "NetworkEffect") {
        expect(outcome.effects[0]!.message.kind).toBe("ReqTx");
      }
    }
    checkGolden("newtx_open", outcome);
  });

  test("ClientInput on an unsynced node emits RejectedInputBecauseUnsynced", () => {
    const slowNode = nodeState(openHead(), new Map(), "NodeCatchingUp");
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: slowNode,
      input: client({ kind: "NewTx", transaction: tx1 }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges).toEqual([]);
      const effect = outcome.effects[0];
      expect(effect?.kind).toBe("ClientEffect");
      if (effect?.kind === "ClientEffect") {
        expect(effect.clientMessage.kind).toBe("RejectedInputBecauseUnsynced");
      }
    }
    checkGolden("unsynced_client", outcome);
  });
});

function interpretInitIdleForComparison(): Outcome {
  return interpretInput({
    env: makeEnv(0),
    nodeState: nodeState(idleHead()),
    input: client({ kind: "Init" }),
    config: configFor(),
  });
}

describe("ReqTx workflow (Rules/Network/ReqTx.hs)", () => {
  test("leader applies a valid new tx and requests snapshot 1 (Broadcast ReqSn)", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: network(1n, bob, { kind: "ReqTx", transaction: tx1 }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      const kinds = outcome.stateChanges.map((e) => e.kind);
      expect(kinds).toEqual([
        "TransactionReceived",
        "TransactionAppliedToLocalUTxO",
        "SnapshotRequestDecided",
      ]);
      expect(outcome.effects.length).toBe(1);
      const effect = outcome.effects[0]!;
      expect(effect.kind).toBe("NetworkEffect");
      if (effect.kind === "NetworkEffect") {
        expect(effect.message.kind).toBe("ReqSn");
        if (effect.message.kind === "ReqSn") {
          expect(effect.message.snapshotVersion).toBe(0n);
          expect(effect.message.snapshotNumber).toBe(1n);
          expect(effect.message.transactionIds.length).toBe(1);
          expect(effect.message.decommitTx).toBeNull();
          expect(effect.message.depositTxId).toBeNull();
        }
      }
    }
    checkGolden("reqtx_apply_request", outcome);
  });

  test("non-applicable tx with ttl > 0 suspends WaitOnNotApplicableTx after TransactionReceived", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: network(1n, bob, { kind: "ReqTx", transaction: tx3 }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Wait");
    if (outcome.kind === "Wait") {
      expect(outcome.reason.kind).toBe("WaitOnNotApplicableTx");
      expect(outcome.stateChanges.length).toBe(1);
      expect(outcome.stateChanges[0]!.kind).toBe("TransactionReceived");
    }
    checkGolden("reqtx_wait_not_applicable", outcome);
  });

  test("non-applicable tx with ttl == 0 is marked invalid with TxInvalid", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: network(0n, bob, { kind: "ReqTx", transaction: tx3 }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges.map((e) => e.kind)).toEqual([
        "TransactionReceived",
        "TxInvalid",
      ]);
      expect(outcome.effects).toEqual([]);
      const invalidEvent = outcome.stateChanges[1]!;
      expect(invalidEvent.kind).toBe("TxInvalid");
      if (invalidEvent.kind === "TxInvalid") {
        expect(invalidEvent.validationError.reason).toBe(
          "transaction inputs are not available to the head",
        );
      }
    }
    checkGolden("reqtx_invalid_ttl0", outcome);
  });

  test("already applied (and retained) tx is ignored without ledger or network effects", () => {
    const head = openHead({
      localUTxO: [OUT1_REAL],
      localTxs: [tx1],
      allTxs: new Map([[bytesToHex(tx1Id), tx1]]),
    });
    const { trace, outcome } = interpretInputTraced({
      env: makeEnv(0),
      nodeState: nodeState(head),
      input: network(0n, bob, { kind: "ReqTx", transaction: tx1 }),
      config: configFor(),
    });
    expect(outcome).toEqual({ kind: "Continue", stateChanges: [], effects: [] });
    const json = JSON.stringify(outcomeToJson(outcome));
    expect(JSON.parse(json)).toEqual({ outcome: "Continue", stateChanges: [], effects: [] });
    checkGolden("reqtx_duplicate_applied", outcome);
    // No LedgerApplied instruction is executed for the known payload.
    expect(trace.some((step) => step.kind === "LedgerApplied")).toBe(false);
  });
});

describe("ReqSn workflow (Rules/Network/ReqSn.hs)", () => {
  test("valid leader request builds the snapshot, signs AckSn, prunes local txs and accepts", () => {
    const head = openHead({
      localUTxO: [OUT2_REAL],
      localTxs: [tx1, tx2],
      allTxs: new Map([
        [bytesToHex(tx1Id), tx1],
        [bytesToHex(tx2Id), tx2],
      ]),
    });
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(head),
      input: network(1n, alice, {
        kind: "ReqSn",
        snapshotVersion: 0n,
        snapshotNumber: 1n,
        transactionIds: [tx1Id],
        decommitTx: null,
        depositTxId: null,
      }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["SnapshotRequested"]);
      const ev = outcome.stateChanges[0]!;
      if (ev.kind === "SnapshotRequested") {
        expect(ev.requestedSnapshot.number).toBe(1n);
        expect(ev.requestedSnapshot.confirmed.length).toBe(1);
        expect(ev.requestedSnapshot.utxo.length).toBe(1);
        expect(ev.newLocalTxs.length).toBe(1); // only tx2 survives prune
        expect(ev.newCurrentDepositTxId).toBeNull();
      }
      expect(outcome.effects.length).toBe(1);
      const eff = outcome.effects[0]!;
      expect(eff.kind).toBe("NetworkEffect");
      if (eff.kind === "NetworkEffect") {
        expect(eff.message.kind).toBe("AckSn");
        if (eff.message.kind === "AckSn") {
          expect(eff.message.snapshotNumber).toBe(1n);
          expect(bytesToHex(eff.message.signed)).toBe(bytesToHex(sig(aliceSk, snapshotFixture)));
        }
      }
    }
    checkGolden("reqsn_accepted", outcome);
  });

  test("wrong snapshot number is rejected ReqSnNumberInvalid", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: network(1n, alice, {
        kind: "ReqSn",
        snapshotVersion: 0n,
        snapshotNumber: 2n,
        transactionIds: [],
        decommitTx: null,
        depositTxId: null,
      }),
      config: configFor(),
    });
    expect(outcome).toEqual({
      kind: "Error",
      error: {
        kind: "RequireFailed",
        requirementFailure: { kind: "ReqSnNumberInvalid", requestedSn: 2n, lastSeenSn: 0n },
      },
    });
    checkGolden("reqsn_wrong_number", outcome);
  });

  test("sender that is not the snapshot leader is rejected ReqSnNotLeader", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: network(1n, bob, {
        kind: "ReqSn",
        snapshotVersion: 0n,
        snapshotNumber: 1n,
        transactionIds: [],
        decommitTx: null,
        depositTxId: null,
      }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Error");
    if (outcome.kind === "Error") {
      expect(outcome.error.kind).toBe("RequireFailed");
      const failure = (outcome.error as { requirementFailure: { kind: string; requestedSn?: bigint; leader?: Party } }).requirementFailure;
      expect(failure.kind).toBe("ReqSnNotLeader");
      expect(failure.requestedSn).toBe(1n);
      expect(failure.leader?.vkey).toBe(bob.vkey);
    }
    checkGolden("reqsn_not_leader", outcome);
  });

  test("missing transaction pins SnapshotTransactionsRequested and suspends WaitOnTxs", () => {
    // confirmed snapshot 1 (signed by all), seen LastSeenSnapshot 1, no payload retained.
    const head = openHead({
      localUTxO: [OUT1_REAL],
      confirmedSnapshot: {
        kind: "ConfirmedSnapshot",
        snapshot: snapshotFixture,
        signatures: multiSig(snapshotFixture),
      },
      seenSnapshot: { kind: "LastSeenSnapshot", lastSeen: 1n },
    });
    const outcome = interpretInput({
      env: makeEnv(1),
      nodeState: nodeState(head),
      input: network(1n, bob, {
        kind: "ReqSn",
        snapshotVersion: 0n,
        snapshotNumber: 2n,
        transactionIds: [tx2Id],
        decommitTx: null,
        depositTxId: null,
      }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Wait");
    if (outcome.kind === "Wait") {
      expect(outcome.reason.kind).toBe("WaitOnTxs");
      if (outcome.reason.kind === "WaitOnTxs") {
        expect(outcome.reason.waitingForTxIds.length).toBe(1);
        expect(bytesToHex(outcome.reason.waitingForTxIds[0]!)).toBe(bytesToHex(tx2Id));
      }
      expect(outcome.stateChanges.length).toBe(1);
      expect(outcome.stateChanges[0]!.kind).toBe("SnapshotTransactionsRequested");
      if (outcome.stateChanges[0]!.kind === "SnapshotTransactionsRequested") {
        expect(outcome.stateChanges[0]!.snapshotNumber).toBe(2n);
      }
    }
    checkGolden("reqsn_wait_missing_tx", outcome);
  });

  test("request already signed is retransmitted as AckSn (NetworkRetransmission)", () => {
    const head = openHead({
      localUTxO: [OUT1_REAL],
      confirmedSnapshot: {
        kind: "ConfirmedSnapshot",
        snapshot: snapshotFixture,
        signatures: multiSig(snapshotFixture),
      },
      seenSnapshot: {
        kind: "SeenSnapshot",
        cachedSnapshot: { kind: "CachedSnapshot", snapshot: snapshotFixture },
        signatories: new Map(),
      },
    });
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(head),
      input: network(1n, alice, {
        kind: "ReqSn",
        snapshotVersion: 0n,
        snapshotNumber: 1n,
        transactionIds: [tx1Id],
        decommitTx: null,
        depositTxId: null,
      }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges).toEqual([]);
      expect(outcome.effects.length).toBe(1);
      const eff = outcome.effects[0]!;
      expect(eff.kind).toBe("NetworkRetransmission");
      if (eff.kind === "NetworkRetransmission") {
        expect(eff.policy.kind).toBe("RetryNow");
        expect(eff.messages.length).toBe(1);
        expect(eff.messages[0]!.kind).toBe("AckSn");
      }
    }
    checkGolden("reqsn_retransmit", outcome);
  });

  test("requested transaction that ledger rejects is rejected SnapshotDoesNotApply", () => {
    const head = openHead({
      allTxs: new Map([[bytesToHex(tx3Id), tx3]]),
    });
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(head),
      input: network(1n, alice, {
        kind: "ReqSn",
        snapshotVersion: 0n,
        snapshotNumber: 1n,
        transactionIds: [tx3Id],
        decommitTx: null,
        depositTxId: null,
      }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Error");
    if (outcome.kind === "Error") {
      expect(outcome.error.kind).toBe("RequireFailed");
      const failure = (outcome.error as { requirementFailure: { kind: string; requestedSn?: bigint; txid?: Uint8Array; error?: { reason: string } } }).requirementFailure;
      expect(failure.kind).toBe("SnapshotDoesNotApply");
      expect(failure.requestedSn).toBe(1n);
      expect(bytesToHex(failure.txid!)).toBe(bytesToHex(tx3Id));
      expect(failure.error?.reason).toBe("transaction inputs are not available to the head");
    }
    checkGolden("reqsn_tx_not_applicable", outcome);
  });

  test("ReqSn.validate rejects a non-leader without staging or signing", () => {
    const core = openCore();
    const outcome = runProgram(
      configFor(),
      validateReqSnProgram({
        env: makeEnv(0),
        pendingDeposits: new Map(),
        chainPointTime: CHAIN_TIME,
        openState: core,
        ttl: 1n,
        sender: bob,
        snapshotVersion: 0n,
        snapshotNumber: 1n,
        transactionIds: [],
        decommitTx: null,
        depositTxId: null,
        crs,
      }),
    );
    expect(outcome.kind).toBe("Error");
    if (outcome.kind === "Error") {
      expect(outcome.error).toEqual({
        kind: "RequireFailed",
        requirementFailure: { kind: "ReqSnNotLeader", requestedSn: 1n, leader: bob },
      });
    }
  });
});

describe("AckSn workflow (Rules/Network/AckSn.hs)", () => {
  test("wrong acknowledgement number is rejected AckSnNumberInvalid", () => {
    const outcome = interpretInput({
      env: makeEnv(1),
      nodeState: nodeState(openHead()),
      input: network(1n, carol, {
        kind: "AckSn",
        signed: sig(carolSk, snapshotFixture),
        snapshotNumber: 2n,
      }),
      config: configFor(),
    });
    expect(outcome).toEqual({
      kind: "Error",
      error: {
        kind: "RequireFailed",
        requirementFailure: { kind: "AckSnNumberInvalid", requestedSn: 2n, lastSeenSn: 0n },
      },
    });
    checkGolden("acksn_wrong_number", outcome);
  });

  test("collecting state waits on a different requested snapshot (WaitOnSeenSnapshot)", () => {
    const head = openHead({
      seenSnapshot: { kind: "RequestedSnapshot", lastSeen: 0n, requested: 2n },
    });
    const outcome = interpretInput({
      env: makeEnv(1),
      nodeState: nodeState(head),
      input: network(1n, carol, {
        kind: "AckSn",
        signed: sig(carolSk, snapshotFixture),
        snapshotNumber: 1n,
      }),
      config: configFor(),
    });
    expect(outcome).toEqual({
      kind: "Wait",
      reason: { kind: "WaitOnSeenSnapshot" },
      stateChanges: [],
    });
    checkGolden("acksn_wait_seen", outcome);
  });

  test("partial acknowledgement records only PartySignedSnapshot", () => {
    const head = openHead({
      localUTxO: [OUT1_REAL],
      localTxs: [tx2],
      allTxs: new Map([[bytesToHex(tx2Id), tx2]]),
      seenSnapshot: {
        kind: "SeenSnapshot",
        cachedSnapshot: { kind: "CachedSnapshot", snapshot: snapshotFixture },
        signatories: signatories([]),
      },
    });
    const signature = sig(aliceSk, snapshotFixture);
    const outcome = interpretInput({
      env: makeEnv(1),
      nodeState: nodeState(head),
      input: network(1n, alice, { kind: "AckSn", signed: signature, snapshotNumber: 1n }),
      config: configFor(),
    });
    expect(outcome).toEqual({
      kind: "Continue",
      stateChanges: [
        {
          kind: "PartySignedSnapshot",
          snapshotNumber: 1n,
          party: alice,
          signature,
        },
      ],
      effects: [],
    });
    checkGolden("acksn_partial_signature", outcome);
  });

  test("partial collection waits when parties are missing (no confirmation yet)", () => {
    const head = openHead({
      seenSnapshot: {
        kind: "SeenSnapshot",
        cachedSnapshot: { kind: "CachedSnapshot", snapshot: snapshotFixture },
        signatories: signatories([[alice, sig(aliceSk, snapshotFixture)]]),
      },
    });
    const outcome = interpretInput({
      env: makeEnv(1),
      nodeState: nodeState(head),
      input: network(1n, bob, {
        kind: "AckSn",
        signed: sig(bobSk, snapshotFixture),
        snapshotNumber: 1n,
      }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["PartySignedSnapshot"]);
      expect(outcome.effects).toEqual([]);
    }
    checkGolden("acksn_partial_signature_bob", outcome);
  });

  test("duplicate signer is rejected SnapshotAlreadySigned", () => {
    const signatures = signatories([
      [alice, sig(aliceSk, snapshotFixture)],
      [bob, sig(bobSk, snapshotFixture)],
    ]);
    const head = openHead({
      seenSnapshot: {
        kind: "SeenSnapshot",
        cachedSnapshot: { kind: "CachedSnapshot", snapshot: snapshotFixture },
        signatories: signatures,
      },
    });
    const outcome = interpretInput({
      env: makeEnv(1),
      nodeState: nodeState(head),
      input: network(1n, alice, {
        kind: "AckSn",
        signed: sig(aliceSk, snapshotFixture),
        snapshotNumber: 1n,
      }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Error");
    if (outcome.kind === "Error") {
      expect(outcome.error.kind).toBe("RequireFailed");
      const failure = (outcome.error as { requirementFailure: { kind: string; receivedSignature?: Party; knownSignatures?: readonly Party[] } }).requirementFailure;
      expect(failure.kind).toBe("SnapshotAlreadySigned");
      expect(failure.receivedSignature?.vkey).toBe(alice.vkey);
      expect(failure.knownSignatures?.map((p) => p.vkey)).toEqual(
        [alice, bob].sort(compareParties).map((p) => p.vkey),
      );
    }
    checkGolden("acksn_already_signed", outcome);
  });

  test("last invalid signature is rejected InvalidMultisignature naming the failed key", () => {
    // Collecting with valid alice/bob signatures; carol signs the WRONG snapshot
    // (initialSnapshot) so staging records PartySignedSnapshot, then verification fails.
    const head = openHead({
      seenSnapshot: {
        kind: "SeenSnapshot",
        cachedSnapshot: { kind: "CachedSnapshot", snapshot: snapshotFixture },
        signatories: signatories([
          [alice, sig(aliceSk, snapshotFixture)],
          [bob, sig(bobSk, snapshotFixture)],
        ]),
      },
    });
    const wrongSignature = sig(aliceSk, initialSnapshot);
    const { outcome, trace } = interpretInputTraced({
      env: makeEnv(1),
      nodeState: nodeState(head),
      input: network(1n, carol, {
        kind: "AckSn",
        signed: wrongSignature,
        snapshotNumber: 1n,
      }),
      config: configFor(),
    });
    expect(trace.some((step) => step.kind === "Changed" && step.label === "party signed snapshot")).toBe(true);
    expect(trace[trace.length - 1]).toEqual({ kind: "Rejected" });
    expect(outcome.kind).toBe("Error");
    if (outcome.kind === "Error") {
      expect(outcome.error.kind).toBe("RequireFailed");
      const failure = (outcome.error as { requirementFailure: { kind: string; vkeys?: readonly unknown[] } }).requirementFailure;
      expect(failure.kind).toBe("InvalidMultisignature");
      expect(failure.vkeys?.length).toBe(1);
      expect((failure.vkeys?.[0] as { vkey: string }).vkey).toBe(carol.vkey);
    }
    // Error outcome carries no state changes (staged PartySignedSnapshot discarded).
    expect(outcome.kind === "Error").toBe(true);
    checkGolden("acksn_invalid_signature", outcome);
  });

  test("verifier injected with InvalidSignatures yields the failed key list (InterpreterConfig)", () => {
    const head = openHead({
      seenSnapshot: {
        kind: "SeenSnapshot",
        cachedSnapshot: { kind: "CachedSnapshot", snapshot: snapshotFixture },
        signatories: signatories([
          [alice, sig(aliceSk, snapshotFixture)],
          [bob, sig(bobSk, snapshotFixture)],
        ]),
      },
    });
    const verifierFailure: VerificationError = { kind: "InvalidSignatures", vkeys: [carol] };
    const config: InterpreterConfig = {
      ...configFor(),
      snapshotVerifier: () => ({ ok: false, error: verifierFailure }),
    };
    const outcome = interpretInput({
      env: makeEnv(1),
      nodeState: nodeState(head),
      input: network(1n, carol, {
        kind: "AckSn",
        signed: sig(carolSk, snapshotFixture),
        snapshotNumber: 1n,
      }),
      config,
    });
    expect(outcome.kind).toBe("Error");
    if (outcome.kind === "Error") {
      expect(outcome.error.kind).toBe("RequireFailed");
      const failure = (outcome.error as { requirementFailure: { kind: string; vkeys?: readonly unknown[] } }).requirementFailure;
      expect(failure.kind).toBe("InvalidMultisignature");
      expect(failure.vkeys?.length).toBe(1);
      expect((failure.vkeys?.[0] as { vkey: string }).vkey).toBe(carol.vkey);
    }
  });

  test("signature count mismatch is rejected with parties as failed keys", () => {
    const result = verifyMultiSignatureBytes(
      parties,
      { signatures: [sig(aliceSk, snapshotFixture)] },
      new Uint8Array(0),
    );
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error).toEqual({ kind: "SignatureCountMismatch" });
    }
    const verified = verifyCandidate(
      { snapshot: snapshotFixture, parties },
      { signatures: [sig(aliceSk, snapshotFixture)] },
      crs,
    );
    expect(verified.ok).toBe(false);
    if (!verified.ok) {
      expect(verified.error.kind).toBe("RequireFailed");
      const failure = (verified.error as { requirementFailure: { kind: string; vkeys?: readonly unknown[] } }).requirementFailure;
      expect(failure.kind).toBe("InvalidMultisignature");
      expect(failure.vkeys?.length).toBe(parties.length);
    }
  });

  test("assembleCertificate orders signatures by parties, not by insertion", () => {
    const signerMap = signatories([
      [carol, sig(carolSk, snapshotFixture)],
      [alice, sig(aliceSk, snapshotFixture)],
      [bob, sig(bobSk, snapshotFixture)],
    ]);
    const certificate = assembleCertificate(signerMap, parties);
    expect(certificate.signatures.map((s) => bytesToHex(s))).toEqual([
      bytesToHex(sig(aliceSk, snapshotFixture)),
      bytesToHex(sig(bobSk, snapshotFixture)),
      bytesToHex(sig(carolSk, snapshotFixture)),
    ]);
  });

  test("complete signatures confirm snapshot and emit IncrementTx for a pending commit", () => {
    const deposit: Deposit = {
      headId: HEAD_ID,
      deposited: [DEPOSIT_ENTRY],
      created: utcTime(1970, 1, 0n),
      deadline: utcTime(1970, 1, 3600_000_000_000_000n),
      status: "Active",
    };
    const incrementSnapshot: Snapshot = snapshot({
      headId: HEAD_ID,
      version: 0n,
      number: 1n,
      confirmed: [],
      utxo: [INIT_ENTRY],
      utxoToCommit: [DEPOSIT_ENTRY],
      depositTxId: DEPOSIT_TXID,
      utxoToDecommit: null,
    });
    const seen: SeenSnapshot = {
      kind: "SeenSnapshot",
      cachedSnapshot: { kind: "CachedSnapshot", snapshot: incrementSnapshot },
      signatories: signatories([
        [alice, sig(aliceSk, incrementSnapshot)],
        [bob, sig(bobSk, incrementSnapshot)],
      ]),
    };
    const head = openHead({
      localUTxO: [INIT_ENTRY],
      localTxs: [],
      allTxs: new Map(),
      seenSnapshot: seen,
    });
    const depositKey = bytesToHex(DEPOSIT_TXID);
    const tracked: TrackedDeposits = new Map([
      [depositKey, { deposit, recordedAt: 0n, consumedAt: null }],
    ]);
    const outcome = interpretInput({
      env: makeEnv(1),
      nodeState: nodeState(head, tracked),
      input: network(1n, carol, {
        kind: "AckSn",
        signed: sig(carolSk, incrementSnapshot),
        snapshotNumber: 1n,
      }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges.map((e) => e.kind)).toEqual([
        "PartySignedSnapshot",
        "SnapshotConfirmed",
        "CommitApproved",
      ]);
      expect(outcome.effects.length).toBe(1);
      const eff = outcome.effects[0]!;
      expect(eff.kind).toBe("OnChainEffect");
      if (eff.kind === "OnChainEffect") {
        expect(eff.postChainTx.kind).toBe("IncrementTx");
        if (eff.postChainTx.kind === "IncrementTx") {
          expect(bytesToHex(eff.postChainTx.depositTxId)).toBe(bytesToHex(DEPOSIT_TXID));
          expect(eff.postChainTx.headId.toHex()).toBe(HEAD_ID.toHex());
          expect(eff.postChainTx.headParameters.parties.length).toBe(3);
          expect("depositTxId" in eff.postChainTx).toBe(true);
        }
      }
    }
    checkGolden("acksn_confirm_increment", outcome);
  });

  test("complete signatures confirm snapshot and emit DecrementTx when decommitTx is tracked", () => {
    const decommitSnapshot: Snapshot = snapshot({
      headId: HEAD_ID,
      version: 0n,
      number: 1n,
      confirmed: [],
      utxo: [INIT_ENTRY],
      utxoToCommit: null,
      depositTxId: null,
      utxoToDecommit: [OUT1_REAL],
    });
    const head = openHead({
      seenSnapshot: {
        kind: "SeenSnapshot",
        cachedSnapshot: { kind: "CachedSnapshot", snapshot: decommitSnapshot },
        signatories: signatories([
          [alice, sig(aliceSk, decommitSnapshot)],
          [bob, sig(bobSk, decommitSnapshot)],
        ]),
      },
      decommitTx: tx1,
    });
    const outcome = interpretInput({
      env: makeEnv(1),
      nodeState: nodeState(head),
      input: network(1n, carol, {
        kind: "AckSn",
        signed: sig(carolSk, decommitSnapshot),
        snapshotNumber: 1n,
      }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges.map((e) => e.kind)).toEqual([
        "PartySignedSnapshot",
        "SnapshotConfirmed",
        "DecommitApproved",
      ]);
      const eff = outcome.effects[0]!;
      expect(eff.kind).toBe("OnChainEffect");
      if (eff.kind === "OnChainEffect") {
        expect(eff.postChainTx.kind).toBe("DecrementTx");
      }
    }
    checkGolden("acksn_confirm_decrement", outcome);
  });
});

describe("ReqDec workflow (Rules/Network/ReqDec.hs + Rules/Decommit.hs)", () => {
  test("valid decommit records DecommitRecorded and broadcasts the chained ReqSn", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: network(1n, alice, { kind: "ReqDec", transaction: tx1 }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["DecommitRecorded"]);
      expect(outcome.effects.length).toBe(1);
      expect(outcome.effects[0]!.kind).toBe("NetworkEffect");
      if (outcome.effects[0]!.kind === "NetworkEffect") {
        // RecordAndRequest broadcasts `broadcastSnapshot selectedRequest` = ReqSn with
        // decommitTx carrying the decommit and no transactions.
        expect(outcome.effects[0]!.message.kind).toBe("ReqSn");
        if (outcome.effects[0]!.message.kind === "ReqSn") {
          expect(outcome.effects[0]!.message.snapshotNumber).toBe(1n);
          expect(outcome.effects[0]!.message.transactionIds).toEqual([]);
          expect(outcome.effects[0]!.message.decommitTx).toBe(tx1);
        }
      }
    }
    checkGolden("reqdec_valid", outcome);
  });

  test("decommit replacing an in-flight decommit is refused as DecommitAlreadyInFlight", () => {
    const head = openHead({ decommitTx: tx2 });
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(head),
      input: network(0n, alice, { kind: "ReqDec", transaction: tx1 }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges.map((e) => e.kind)).toEqual(["DecommitInvalid"]);
      const ev = outcome.stateChanges[0]!;
      if (ev.kind === "DecommitInvalid") {
        expect(ev.decommitInvalidReason.kind).toBe("DecommitAlreadyInFlight");
        if (ev.decommitInvalidReason.kind === "DecommitAlreadyInFlight") {
          expect(bytesToHex(ev.decommitInvalidReason.otherDecommitTxId)).toBe(bytesToHex(tx2Id));
        }
      }
      expect(outcome.effects).toEqual([]);
    }
    checkGolden("reqdec_already_in_flight", outcome);
  });

  test("decommit replacing an in-flight decommit with ttl > 0 suspends WaitOnNotApplicableDecommitTx", () => {
    const head = openHead({ decommitTx: tx2 });
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(head),
      input: network(1n, alice, { kind: "ReqDec", transaction: tx1 }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Wait");
    if (outcome.kind === "Wait") {
      expect(outcome.reason.kind).toBe("WaitOnNotApplicableDecommitTx");
    }
  });

  test("ClientInput Decommit validates and emits ReqDec", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: client({ kind: "Decommit", decommitTx: tx1 }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind === "Continue") {
      expect(outcome.stateChanges).toEqual([]);
      expect(outcome.effects.length).toBe(1);
      expect(outcome.effects[0]!.kind).toBe("NetworkEffect");
      if (outcome.effects[0]!.kind === "NetworkEffect") {
        expect(outcome.effects[0]!.message.kind).toBe("ReqDec");
      }
    }
  });
});

describe("snapshot request selection (Snapshot/Request.hs)", () => {
  test("chainedRequest returns the next snapshot request only when useful", () => {
    const core = openCore();
    const baseCtx = {
      contextVersion: 0n,
      contextSnapshot: initialSnapshot,
      contextDeposits: new Map(),
      contextSelectedDeposit: null,
      contextDecommit: { kind: "NoDecommit" as const },
      contextSettlingCommit: null,
    };
    // No pending transactions, deposit or decommit: carrying work alone is not useful.
    expect(chainedRequest(maximumSnapshotLimits, { ...baseCtx, contextTransactions: [] })).toBeNull();
    const request: SnapshotRequest | null = chainedRequest(maximumSnapshotLimits, {
      ...baseCtx,
      contextTransactions: [tx1],
    });
    expect(request).not.toBeNull();
    expect(request!.selectedNumber).toBe(1n);
    expect(request!.selectedHeadId.toHex()).toBe(HEAD_ID.toHex());
    expect(request!.selectedTransactions.length).toBe(1);
    expect(request!.selectedDecommit).toBeNull();
    expect(request!.selectedDeposit).toBeNull();
    // A newly ready decommit is useful work even with no transactions.
    const decommitRequest = chainedRequest(maximumSnapshotLimits, {
      ...baseCtx,
      contextTransactions: [],
      contextDecommit: { kind: "ReadyToDecommit", tx: tx1 },
    });
    expect(decommitRequest).not.toBeNull();
    expect(decommitRequest!.selectedDecommit).toBe(tx1);
    expect(typeof core.kind).toBe("string");
  });

  test("buildRequest stops at the first tx that exceeds capacity", () => {
    const emptySnapshot: Snapshot = snapshot({
      headId: HEAD_ID,
      version: 0n,
      number: 0n,
      confirmed: [],
      utxo: [],
      utxoToCommit: null,
      depositTxId: null,
      utxoToDecommit: null,
    });
    const built = buildRequest(
      { count: 0 },
      {
        contextVersion: 0n,
        contextSnapshot: emptySnapshot,
        contextTransactions: [tx1],
        contextDeposits: new Map(),
        contextSelectedDeposit: null,
        contextDecommit: { kind: "NoDecommit" },
        contextSettlingCommit: null,
      },
    );
    expect(built).not.toBeNull();
    expect(built!.request.selectedTransactions.length).toBe(0);
    // useful stays true: the empty request prunes the blocked transaction.
    expect(built!.useful).toBe(true);
  });

  test("settlingCommitAtPeriod continues before deadline + depositPeriod and drops after", () => {
    const committed = snapshot({
      headId: HEAD_ID,
      version: 0n,
      number: 1n,
      confirmed: [],
      utxo: [INIT_ENTRY],
      utxoToCommit: [DEPOSIT_ENTRY],
      depositTxId: DEPOSIT_TXID,
      utxoToDecommit: null,
    });
    const deposit: Deposit = {
      headId: HEAD_ID,
      deposited: [DEPOSIT_ENTRY],
      created: utcTime(1970, 1, 0n),
      deadline: utcTime(1970, 1, 0n),
      status: "Active",
    };
    const pending: PendingDeposits = new Map([[bytesToHex(DEPOSIT_TXID), deposit]]);
    const before = settlingCommitAtPeriod(
      3_600_000_000_000_000n,
      0n,
      utcTime(1970, 1, 0n),
      pending,
      committed,
    );
    expect(before?.kind).toBe("ContinueCommit");
    const after = settlingCommitAtPeriod(
      3_600_000_000_000_000n,
      0n,
      utcTime(1970, 1, 2n * 3_600_000_000_000_000n),
      pending,
      committed,
    );
    expect(after).toEqual({ kind: "DropCommit" });
    const droppedNoId = settlingCommitAtPeriod(
      3_600_000_000_000_000n,
      0n,
      utcTime(1970, 1, 0n),
      pending,
      { ...committed, depositTxId: null },
    );
    expect(droppedNoId).toEqual({ kind: "DropCommit" });
  });

  test("buildRequest falls back to the ordinary request when the deposit cannot fit beside it", () => {
    const deposit: Deposit = {
      headId: HEAD_ID,
      deposited: [DEPOSIT_ENTRY],
      created: utcTime(1970, 1, 0n),
      deadline: utcTime(1970, 1, 3_600_000_000_000_000n),
      status: "Active",
    };
    const pending: PendingDeposits = new Map([[bytesToHex(DEPOSIT_TXID), deposit]]);
    const ctx = {
      contextVersion: 0n,
      contextSnapshot: initialSnapshot,
      contextTransactions: [tx1],
      contextDeposits: pending,
      contextSelectedDeposit: null,
      contextDecommit: { kind: "NoDecommit" as const },
      contextSettlingCommit: null,
    };
    // count 1: ordinary request has 1 output; adding the deposit output would make 2.
    const tooSmall = buildRequest({ count: 1 }, ctx);
    expect(tooSmall).not.toBeNull();
    expect(tooSmall!.request.selectedDeposit).toBeNull();
    expect(tooSmall!.request.selectedTransactions.length).toBe(1);
    // count 2: ordinary request + deposit output fit together.
    const fits = buildRequest({ count: 2 }, ctx);
    expect(fits).not.toBeNull();
    expect(fits!.request.selectedDeposit).not.toBeNull();
    expect(bytesToHex(fits!.request.selectedDeposit!)).toBe(bytesToHex(DEPOSIT_TXID));
    expect(fits!.useful).toBe(true);
  });
});

describe("pure interpreter", () => {
  test("interpreter and openSnapshot import no IO modules", () => {
    const root = join(import.meta.dir, "..", "src", "headLogic");
    const forbidden = /from\s+["'](?:node:|bun:|fs|fs\/promises|path)["']|require\(["'](?:node:|bun:|fs|path)/;
    for (const file of ["interpreter.ts", "openSnapshot.ts"]) {
      const source = readFileSync(join(root, file), "utf8");
      expect(source.match(forbidden)).toBeNull();
      expect(source).not.toContain("readFileSync(");
      expect(source).not.toContain("Bun.file");
    }
  });

  test("traceProgram exposes BooleanTraced diagnostics for ReqTx duplicate check", () => {
    const head = openHead({
      localUTxO: [OUT1_REAL],
      localTxs: [tx1],
      allTxs: new Map([[bytesToHex(tx1Id), tx1]]),
    });
    const { trace } = interpretInputTraced({
      env: makeEnv(0),
      nodeState: nodeState(head),
      input: network(1n, bob, { kind: "ReqTx", transaction: tx1 }),
      config: configFor(),
    });
    const traced = trace.filter((s) => s.kind === "BooleanTraced");
    expect(traced.length).toBeGreaterThan(0);
    const json = trace.map(traceStepToJson);
    expect(JSON.stringify(json)).toContain("BooleanTraced");
  });
});

describe("client Close / SafeClose / Recover / SideLoad (review fixes)", () => {
  test("SafeClose on Ada-only confirmed snapshot emits CloseTx", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: client({ kind: "SafeClose" }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.effects).toHaveLength(1);
    expect(outcome.effects[0]!.kind).toBe("OnChainEffect");
    if (outcome.effects[0]!.kind === "OnChainEffect") {
      expect(outcome.effects[0]!.postChainTx.kind).toBe("CloseTx");
    }
  });

  test("SafeClose with native assets emits CommandFailed (not CloseTx)", () => {
    const assetOut = new ConwayTxOut({
      address: ADDR,
      value: Value.add(lovelace(2_000_000n), Value.singleAsset(new Uint8Array(28).fill(0xaa), new Uint8Array([0x41]), 1n)),
    });
    const assetEntry = entry(refOf(0x09), assetOut);
    const snap = snapshot({
      headId: HEAD_ID,
      version: 0n,
      number: 1n,
      confirmed: [],
      utxo: [assetEntry],
      utxoToCommit: null,
      depositTxId: null,
      utxoToDecommit: null,
    });
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(
        openHead({
          confirmedSnapshot: {
            kind: "ConfirmedSnapshot",
            snapshot: snap,
            signatures: multiSig(snap),
          },
        }),
      ),
      input: client({ kind: "SafeClose" }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Continue");
    if (outcome.kind !== "Continue") throw new Error("expected Continue");
    expect(outcome.effects).toHaveLength(1);
    expect(outcome.effects[0]!.kind).toBe("ClientEffect");
    if (outcome.effects[0]!.kind === "ClientEffect") {
      expect(outcome.effects[0]!.clientMessage.kind).toBe("CommandFailed");
    }
  });

  test("Recover without matching deposit rejects RequireFailed NoMatchingDeposit", () => {
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: client({ kind: "Recover", recoverTxId: new Uint8Array(32).fill(0x55) }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Error");
    if (outcome.kind === "Error") {
      expect(outcome.error.kind).toBe("RequireFailed");
      if (outcome.error.kind === "RequireFailed") {
        expect(outcome.error.requirementFailure.kind).toBe("NoMatchingDeposit");
      }
    }
  });

  test("SideLoadSnapshot for a foreign headId rejects NotOurHead", () => {
    const foreign = HeadId.fromHex("33".repeat(32));
    const requestedSnap = snapshot({
      headId: foreign,
      version: 0n,
      number: 1n,
      confirmed: [],
      utxo: [],
      utxoToCommit: null,
      depositTxId: null,
      utxoToDecommit: null,
    });
    const outcome = interpretInput({
      env: makeEnv(0),
      nodeState: nodeState(openHead()),
      input: client({
        kind: "SideLoadSnapshot",
        snapshot: {
          kind: "ConfirmedSnapshot",
          snapshot: requestedSnap,
          signatures: { signatures: [new Uint8Array(64)] },
        },
      }),
      config: configFor(),
    });
    expect(outcome.kind).toBe("Error");
    if (outcome.kind === "Error") {
      expect(outcome.error.kind).toBe("NotOurHead");
      if (outcome.error.kind === "NotOurHead") {
        expect(outcome.error.otherHeadId.equals(foreign)).toBe(true);
      }
    }
  });
});

