# HeadLogic parity — hydra-ts ↔ cardano-scaling/hydra (hydra-node 2.5.0)

Oracle pin: `cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525`
(hydra-node 2.5.0, 2026-12-30). The pinned Haskell tree was read from the local
checkout `scratch/hydra-src`; slice 26 carried no `## Research` URLs and the
research URLs used by earlier slices returned 404 (trailing-backtick trap), so
every mapping below was checked against the actual files in that tree.

Acceptance suite: `tests/headLogic.trace.test.ts`
(`bun test tests/headLogic.trace.test.ts`).

* The suite owns **33 ported Haskell HeadLogic test cases** (asserted in the
  test file: `PORTED_CASES.length >= 15` and uniqueness). Sources:
  `InputWorkflowSpec.hs` (4), `HeadLogicSpec.hs` (13), `RulesSpec.hs` (1),
  `InterpreterSpec.hs` (9), `ProgramSpec.hs` (6).
* It drives four frozen golden input traces through
  `updateHeadLogic` / `runHeadLogicTrace` (`src/headLogic/index.ts`), comparing
  `{ outcomes: outcomeToJson[], stateEvents: stateEventToJson[] }` byte-for-byte
  with embedded goldens (`hydra-ts/headlogic-trace/1`):
  `init_open_snapshot`, `close_rollback_fanout`, `deposit_recovery`,
  `catching_up_sync`.
* Every persisted StateEvent is also encoded/decoded through the frozen CBOR
  codec (`encodeStateEvent` → `decodeStateEventBytes`) and JSON-roundtripped by
  `stateEventToJson`; eventIds are asserted strictly sequential (0..n-1) and
  equal to the aggregate of `Continue`/`Wait` stateChanges only (`Error`
  persists nothing), matching `Hydra/Node.hs processStateChanges`.

Golden provenance (documented divergence in tooling, not behaviour): this box
has no Haskell toolchain (see `conformance/vectors/README.md`), so the golden
trace JSON was frozen from the TS reducer via
`HEADLOGIC_TRACE_CAPTURE=1 bun test tests/headLogic.trace.test.ts` and
cross-checked with the ported Haskell cases + the pinned rule modules below.
`conformance/vectors/**` is read-only for this slice, so the goldens live in
the acceptance test file. Re-dump from a Haskell ref harness when one is
available; the JSON projection is stable (`outcomeToJson` + `stateEventToJson`).

## Rules modules → TS file → test oracle

| Haskell `Hydra/HeadLogic/...` | TypeScript implementation | Test oracle |
| --- | --- | --- |
| `Rules/Input.hs` | `src/headLogic/index.ts` (`updateHeadLogic` / `updateHeadLogicTraced`: CheckSize → CheckSync → phase dispatch), `src/headLogic/interpreter.ts` (`inputProgram`) | `tests/headLogic.trace.test.ts` ported "checks size before sync admission, and admits chain inputs while catching up" (`InputWorkflowSpec.hs:69`) + trace `catching_up_sync`; `tests/headlogic.openSnapshot.test.ts` "ClientInput Init / NewTx (Rules.Client + Rules.Input)" |
| `Rules/Environment.hs` | `src/headLogic/openSnapshot.ts` (`RuleEnvironment`, `headParametersFor`) | `tests/headlogic.openSnapshot.test.ts` "snapshot topology and leader"; `tests/headLogic.trace.test.ts` golden traces |
| `Rules/Chain.hs` | `src/headLogic/closeContest.ts` (`handleChainInputProgram`), `src/headLogic/depositsFanout.ts` (`handleDepositsFanoutChainInput`, wrapper hooks) | `tests/headlogic.depositsFanout.test.ts` "Rules/Chain.hs wrapper: tick deposits, fanout dispatch, PostTxError"; `tests/headlogic.closeContest.test.ts` chain-observation suites |
| `Rules/Chain/Deposits.hs` | `src/headLogic/depositsFanout.ts` (`depositActivationTime`, `nextDepositStatus`, `determineNextDepositStatus`, `updateDepositStates`, `maybeRequestDepositSnapshot`, `handleDepositObservation`) | `tests/headlogic.depositsFanout.test.ts` "Deposits (Rules/Chain/Deposits.hs): deadline, activation, update states", "maybeRequestDepositSnapshot request rules", "handleDepositObservation"; `tests/headLogic.trace.test.ts` ported "on tick, ignores deposits from other heads…" (`HeadLogicSpec.hs:588`), "rejects a ReqSn whose requested txs spend the pending deposit" (`HeadLogicSpec.hs:700`), "makes a deposit spendable on L2 only after its on-chain increment" (`HeadLogicSpec.hs:678`) + trace `deposit_recovery` |
| `Rules/Chain/Fanout.hs` | `src/headLogic/depositsFanout.ts` (`onClosedChainFanoutTx`, `onClosedChainPartialFanoutTx`, `onPartialFanoutChainPartialFanoutTx`, `onPartialFanoutChainFanoutTx`, `onFanoutPostTxError`) | `tests/headlogic.depositsFanout.test.ts` "Chain fanout observations and progress steps (Rules/Chain/Fanout.hs)"; `tests/headLogic.trace.test.ts` trace `close_rollback_fanout` |
| `Rules/Chain/Lifecycle.hs` | `src/headLogic/closeContest.ts` (`onIdleChainInitTx`, `onOpenChainCloseTx`, `onClosedChainContestTx`, `maybeContestWorkflow`, `adoptSnapshot`, `postNewerSnapshot`, `maybeContest`) | `tests/headlogic.closeContest.test.ts` "Chain observation Close (Lifecycle.onOpenChainCloseTx)", "Chain observation Contest (Lifecycle.onClosedChainContestTx)", "Chain observation Init (Lifecycle.onIdleChainInitTx)"; `tests/headLogic.trace.test.ts` ported "notifies user on head closing and when passing the contestation deadline" (`HeadLogicSpec.hs:4110`), "contests when detecting close with old snapshot" (`HeadLogicSpec.hs:4143`), "re-contests when detecting contest with old snapshot" (`HeadLogicSpec.hs:4161`) + trace `init_open_snapshot` / `close_rollback_fanout` |
| `Rules/Chain/Rollback.hs` | `src/headLogic/closeContest.ts` (`maybeRepostIncrementTx`, `maybeRepostDecrementTx`, `handleRollback`) | `tests/headlogic.closeContest.test.ts` "Rollback: re-post retained settlement + preserve phase (Rollback.hs)"; `tests/headLogic.trace.test.ts` ported "reposts retained settlement only strictly before its observation slot" (`InputWorkflowSpec.hs:155`) + trace `close_rollback_fanout` |
| `Rules/Chain/Settlement.hs` | `src/headLogic/closeContest.ts` (`settlementWorkflow`, `maybeRequestSnapshotAfterVersionBump`, `sendSnapshotProposal`) | `tests/headlogic.closeContest.test.ts` "snapshot settlement: record finalization first, adopt matching signed settlement"; `tests/headLogic.trace.test.ts` ported "adopts exactly the matching signed settlement and always records finalization first" (`InputWorkflowSpec.hs:109`) |
| `Rules/Chain/Synchronisation.hs` | `src/headLogic/closeContest.ts` (`handleOutOfSync`) | `tests/headlogic.closeContest.test.ts` "Tick / timers (Rules/Chain/Tick.hs)" out-of-sync ticks; `tests/headLogic.trace.test.ts` ported "signals sync status only on a transition (#2749)" (`HeadLogicSpec.hs:4363`) + trace `catching_up_sync` |
| `Rules/Chain/Tick.hs` | `src/headLogic/closeContest.ts` (`handleTick`, `timeHandle` / `timeHandleFromGenesisInfos`) | `tests/headlogic.closeContest.test.ts` "Tick / timers (Rules/Chain/Tick.hs)" and "time handle: slot -> POSIX ms consistent conversions"; `tests/headLogic.trace.test.ts` ported "notifies user on head closing and when passing the contestation deadline" + `deposit_recovery` / `close_rollback_fanout` |
| `Rules/Client.hs` | `src/headLogic/closeContest.ts` (`handleClientInput`, `onIdleClientInit`, `prepareClose`, `onOpenClientClose`, close/safeclose helpers), `src/headLogic/openSnapshot.ts` (`onOpenClientNewTx`) | `tests/headlogic.closeContest.test.ts` "ClientInput Close / SafeClose (Rules/Client.hs)"; `tests/headlogic.openSnapshot.test.ts` "ClientInput Init / NewTx (Rules.Client + Rules.Input)" |
| `Rules/Client/Decommit.hs` | `src/headLogic/openSnapshot.ts` (`clientDecommitWorkflow`, `validateAdmission`), `src/headLogic/txDecommit.ts` (`validateDecommit`) | `tests/headlogic.openSnapshot.test.ts` "ClientInput Decommit validates and emits ReqDec"; `tests/headlogic.txDecommit.test.ts` "Rules/Decommit.hs admission (real ledger)"; `tests/headLogic.trace.test.ts` ported "preserves client decommit failure priority" (`InputWorkflowSpec.hs:84`) |
| `Rules/Client/Fanout.hs` | `src/headLogic/depositsFanout.ts` (`onClosedClientFanout`, `onClosedClientPartialFanout`, `onPartialFanoutClientPartialFanout`) | `tests/headlogic.depositsFanout.test.ts` "Client Fanout workflow (Rules/Client/Fanout.hs)" |
| `Rules/Client/Recover.hs` | `src/headLogic/depositsFanout.ts` (`handleRecover`, recover admission) | `tests/headlogic.depositsFanout.test.ts` "Client Recover rule (Rules/Client/Recover.hs)"; `tests/headLogic.trace.test.ts` trace `deposit_recovery` |
| `Rules/Client/SideLoad.hs` | `src/headLogic/index.ts` (`validateClientInputWith` CheckSize → `SideLoadSnapshotFailed`), `src/headLogic/interpreter.ts` / `openSnapshot.ts` (`onOpenClientSideLoadSnapshot` admission) | `tests/headLogic.trace.test.ts` ported "checks size before sync admission…" (`InputWorkflowSpec.hs:69`); `tests/headlogic.openSnapshot.test.ts` "client Close / SafeClose / Recover / SideLoad (review fixes)" |
| `Rules/Coordinated.hs` | `src/headLogic/openSnapshot.ts` (`sendSnapshotProposal` / `reqSnWorkflow` broadcast, `applyTransactionsProgram` staged updates; request staging), `src/headLogic/closeContest.ts` (`sendSnapshotProposal`) | `tests/headlogic.openSnapshot.test.ts` "ReqSn workflow (Rules/Network/ReqSn.hs)" and "snapshot topology and leader"; `tests/headLogic.trace.test.ts` trace `init_open_snapshot` |
| `Rules/Decommit.hs` | `src/headLogic/txDecommit.ts` (`validateDecommit`, `decrementEffectFrom`, `evaluateTxProgram`), `src/headLogic/openSnapshot.ts` (`reqDecWorkflow`) | `tests/headlogic.txDecommit.test.ts` "Rules/Decommit.hs admission (real ledger)", "decommit pending -> confirmed transition + decrement effect"; `tests/headlogic.openSnapshot.test.ts` "ReqDec workflow (Rules/Network/ReqDec.hs + Rules/Decommit.hs)" |
| `Rules/Fanout.hs` | `src/headLogic/depositsFanout.ts` (`repostFanoutStep` / `emitFanoutStep`), `src/headLogic/closeContest.ts` (`handleRollback` fanout hook) | `tests/headlogic.depositsFanout.test.ts` "Rules/Chain.hs wrapper: tick deposits, fanout dispatch, PostTxError"; `tests/headLogic.trace.test.ts` trace `close_rollback_fanout` |
| `Rules/Network.hs` | `src/headLogic/interpreter.ts` (`inputProgram` network dispatch), `src/headLogic/openSnapshot.ts` (`reqTxWorkflow`, `reqSnWorkflow`, `ackSnWorkflow`, `reqDecWorkflow`) | `tests/headlogic.openSnapshot.test.ts` "ReqTx/ReqSn/AckSn/ReqDec workflow" suites; `tests/headLogic.trace.test.ts` golden traces |
| `Rules/Network/AckSn.hs` | `src/headLogic/openSnapshot.ts` (`ackSnWorkflow`, `validateAdmission`, signature collection → `SnapshotConfirmed`) | `tests/headlogic.openSnapshot.test.ts` "AckSn workflow (Rules/Network/AckSn.hs)"; `tests/headLogic.trace.test.ts` ported "confirms snapshot given it receives AckSn from all parties" (`HeadLogicSpec.hs:545`) + trace `init_open_snapshot` |
| `Rules/Network/ReqDec.hs` | `src/headLogic/openSnapshot.ts` (`reqDecWorkflow`, `clientDecommitWorkflow`), `src/headLogic/txDecommit.ts` (`validateDecommit`) | `tests/headlogic.openSnapshot.test.ts` "ReqDec workflow (Rules/Network/ReqDec.hs + Rules/Decommit.hs)"; `tests/headlogic.txDecommit.test.ts` decommit admission |
| `Rules/Network/ReqSn.hs` | `src/headLogic/openSnapshot.ts` (`validateReqSnProgram`, `reqSnWorkflow`, `resolveTransactions`, `pruneTransactions` + `applyTransactionsProgram`) | `tests/headlogic.openSnapshot.test.ts` "ReqSn workflow (Rules/Network/ReqSn.hs)"; `tests/headLogic.trace.test.ts` ported "prunes local txs in order" (`HeadLogicSpec.hs:565`), "rejects a ReqSn whose requested txs spend the pending deposit" (`HeadLogicSpec.hs:700`) |
| `Rules/Network/ReqTx.hs` | `src/headLogic/openSnapshot.ts` (`reqTxWorkflow`, `checkTransactionOutputs`, `validateTransaction`) | `tests/headlogic.openSnapshot.test.ts` "ReqTx workflow (Rules/Network/ReqTx.hs)"; `tests/headlogic.txDecommit.test.ts` "L2 tx submission (Client NewTx + Rules/Network/ReqTx.hs)"; `tests/headLogic.trace.test.ts` ported "reports if a requested tx is expired" (`HeadLogicSpec.hs:167`), "waits if a requested tx is not (yet) applicable" (`HeadLogicSpec.hs:179`), "ignores in-flight ReqTx when closed" (`HeadLogicSpec.hs:4098`), plus ProgramSpec ported cases |
| `Rules/Transactions.hs` | `src/headLogic/openSnapshot.ts` (`checkTransactionOutputs`, `validateTransaction`, `applyTransactionsProgram`, `pruneTransactions`) and `src/headLogic/txDecommit.ts` (`validateTransaction`, `checkTransactionOutputs`, `applyTransactionsProgram`, `pruneTransactions`) | `tests/headlogic.txDecommit.test.ts` "Rules/Transactions.hs helpers (real ledger application)"; `tests/headlogic.openSnapshot.test.ts` "pure interpreter"; `tests/headLogic.trace.test.ts` InterpreterSpec / ProgramSpec ported cases |

## State modules → TS file → test oracle

| Haskell `Hydra/HeadLogic/...` | TypeScript implementation | Test oracle |
| --- | --- | --- |
| `State/ChainHistory.hs` | `src/headLogic/chainHistory.ts` (`aggregateChainStateHistory`, `initHistory`, `pushNewState`, `setLastKnown`, `rollbackHistory`, `prefixOf`) | `tests/headlogic.closeContest.test.ts` "ChainStateHistory: push / lastKnown / rollback truncation" |
| `State/Coordinated.hs` | `src/headLogic/state.ts` (`replayEventChs`, coordinated state event application incl. `TransactionReceived`, `TransactionAppliedToLocalUTxO`, `MarkTransactionInvalid`, `SnapshotRequestDecided`, `SnapshotRequested`, `PartySignedSnapshot`, `SnapshotConfirmed`, `DecommitRecorded`, settlement retention) | `tests/headlogic.state.test.ts` "aggregateNodeState (Hydra.Node.State / State.Node)"; `tests/headlogic.openSnapshot.test.ts` snapshot confirmation tests; `tests/headLogic.trace.test.ts` all golden traces |
| `State/Coordinated/Commits.hs` | `src/headLogic/state.ts` (`recomputeCommitSelection`, commit selection/finalization in coordinated replay), `src/headLogic/openSnapshot.ts` (`advanceCommitments`, `checkCommitmentCapacity`) | `tests/headlogic.openSnapshot.test.ts` "complete signatures confirm snapshot and emit IncrementTx for a pending commit"; `tests/headLogic.trace.test.ts` ProgramSpec/InterpreterSpec ported cases |
| `State/Coordinated/Replay.hs` | `src/headLogic/state.ts` (`replayEventChs`) | `tests/headlogic.state.test.ts` aggregate replay tests; `tests/headLogic.trace.test.ts` golden traces |
| `State/Coordinated/Snapshots.hs` | `src/headLogic/state.ts` (seen-snapshot machine, `mkSeenSnapshot`/confirmation replay), `src/headLogic/openSnapshot.ts` (`candidateFromSeen`, `sameCandidate`) | `tests/headlogic.openSnapshot.test.ts` "snapshot topology and leader"; `tests/headLogic.trace.test.ts` ported "confirms snapshot given it receives AckSn from all parties" |
| `State/Coordinated/Snapshots/State.hs` | `src/headLogic/state.ts` (`seenSnapshotNumber`, `snapshotInFlight`, `isCollectingAcks`, snapshot phase events), `src/headLogic/openSnapshot.ts` (`snapshotPhaseOfSeen`, `allowedSnapshotTransition`) | `tests/headlogic.state.test.ts` aggregate/node state tests; `tests/headLogic.trace.test.ts` golden traces |
| `State/Coordinated/Snapshots/Topology.hs` | `src/headLogic/openSnapshot.ts` (`snapshotTopology`, `allowedSnapshotTransition`, `reqTxTopology`, `reqSnTopology`, `reqSnValidationTopology`, `ackTopology`, `admissionTopology`, `reqDecTopology`) | `tests/headlogic.openSnapshot.test.ts` "snapshot topology and leader"; `tests/headLogic.trace.test.ts` traces |
| `State/Coordinated/Transactions.hs` | `src/headLogic/state.ts` (transaction-state event machine, `pruneTransactions` replay), `src/headLogic/openSnapshot.ts` (`applyTransactionsProgram`, `pruneTransactions`), `src/headLogic/txDecommit.ts` (`pruneTransactions`) | `tests/headlogic.txDecommit.test.ts` "Rules/Transactions.hs helpers", decommit pending → confirmed transition; `tests/headLogic.trace.test.ts` ported "prunes local txs in order" + ProgramSpec cases |
| `State/Deposits.hs` | `src/headLogic/state.ts` (`depositMachine`, `recordDeposit`, `consumeDeposit`, `rollbackDeposits`, `pruneConsumedDeposits`, `pendingDeposits`, `trackedFromPending`) | `tests/headlogic.state.test.ts` "deposit registry helpers and events (Hydra.Node.State / Deposit)"; `tests/headLogic.trace.test.ts` ported "removes a previous head deposit after its recovery is observed" (`RulesSpec.hs:65`) + trace `deposit_recovery` |
| `State/Fanout.hs` | `src/headLogic/state.ts` (`closedToPartialFanout`, `fanoutProgressToClosed`, `getClosedState`), `src/headLogic/openSnapshot.ts` (`closedFanoutPlan`, `closedSelectionPlan`, `partialSelectionPlan`, `fanoutUTxOFromSnapshot`) | `tests/headlogic.depositsFanout.test.ts` "Fanout Outputs / Selection / Plan", "Acceptance 2: partial fanout selection obeys batch size 29", "Acceptance 2 support: buildPartialFanoutTx enforces the named limit 29"; `tests/headLogic.trace.test.ts` trace `close_rollback_fanout` |
| `State/Head.hs` | `src/headLogic/state.ts` (`headMachineStep`, `openState`, `idleHead`, `finalizedHead`, `canOpenHead`, `headIdOf`, `getHeadParameters`, `getChainState`) | `tests/headlogic.state.test.ts` aggregateNodeState tests; `tests/headLogic.trace.test.ts` traces `init_open_snapshot`, `close_rollback_fanout` |
| `State/Node.hs` | `src/headLogic/state.ts` (`aggregateNodeState`, `aggregateNodeStateEvents`, `nodeInSync`, `nodeCatchingUp`, `syncedStatus`, `depositMachine` + `updateChainObservation`), `src/headLogic/index.ts` (`runHeadLogicTrace` persists events sequentially) | `tests/headlogic.state.test.ts` aggregateNodeState tests; `tests/headLogic.trace.test.ts` all golden traces + eventId/B/CBOR assertions |
| `State/Types.hs` | `src/headLogic/types.ts` (Input/Outcome/StateChanged/Error/Limits/Deposit/UtcTime/UTxO algebra types), codecs in `src/headLogic/state.ts` / `stateEvent.ts` | `tests/headlogic.state.test.ts` "golden state CBOR codecs", "golden state JSON roundtrips", "typed decode errors"; `tests/headLogic.trace.test.ts` StateEvent CBOR round-trip assertions |

## Supporting reducer modules (slice 26 scope)

| Haskell `Hydra/HeadLogic/...` | TypeScript implementation | Test oracle |
| --- | --- | --- |
| `Interpreter.hs` | `src/headLogic/interpreter.ts` (`evaluateProgram`, `runProgram`, `traceProgram`, `mkInterpreterConfig`) | `tests/headlogic.openSnapshot.test.ts` "pure interpreter"; `tests/headLogic.trace.test.ts` InterpreterSpec ported cases (order, suspend prefix, reject discard/priority, configured signer/verifier, ledger/verify failures) |
| `Program.hs` | `src/headLogic/openSnapshot.ts` (`Instruction`, `ProgramGen`, `progChange`/`progEmit`/`progTrace`/`progApplyTransaction`/`progSignSnapshot`/`progVerifySnapshot`/`progSuspend`/`progReject`) | `tests/headLogic.trace.test.ts` InterpreterSpec / ProgramSpec ported cases |
| `Outcome.hs` / `Trace.hs` / `Limits.hs` | `src/headLogic/types.ts` (`noop` etc.), `src/headLogic/openSnapshot.ts` (`changeLabel`, `effectLabel`, `maxTxsPerSnapshot`), `src/headLogic/types.ts` (`snapshotLimits`, `maximumSnapshotLimits`, `checkOutputCount`) | `tests/headlogic.state.test.ts`; `tests/headLogic.trace.test.ts` trace-step assertions |
| `Snapshot/Request.hs`, `Snapshot/Candidate.hs`, `Snapshot/Verification.hs`, `Snapshot/Capacity.hs`, `Snapshot/Settlement.hs`, `Snapshot/Cached.hs` | `src/headLogic/openSnapshot.ts` (`buildRequest`, `chainedRequest`, `requestMessage`, `requestMatches`, `settlingCommitAtPeriod`, `verifySignedSnapshot`, `verifyCandidate`, `verifySeenSnapshot`, `checkSnapshotCapacity`, `checkDecommitCapacity`, `matchesSnapshotDecommit`, `retainConfirmedSettlement`, `retainFinalizedCommit`, `retainFinalizedDecommit`, `settledUTxO`) | `tests/headlogic.openSnapshot.test.ts` "snapshot request selection (Snapshot/Request.hs)", "ReqSn/AckSn workflow", "buildRequest stops at the first tx that exceeds capacity"; `tests/headLogic.trace.test.ts` ported "adopts exactly the matching signed settlement…" |
| `Workflow.hs` | `src/headLogic/index.ts` (`updateHeadLogicTraced`: workflow-level CheckSize/CheckSync/trace labels), `src/headLogic/interpreter.ts` (`inputProgram` dispatch) | `tests/headLogic.trace.test.ts` InputWorkflowSpec ported case + `catching_up_sync` trace |

## Divergences

Behavioural reducer divergences: **none** (33 ported Haskell cases and 4 frozen
traces agree with the mapped rules; event ordering, Wait/Error/Continue shape,
snapshot-confirmation `snapshot = null`, `HeadClosed`/`HeadIsContested` state
changes, deposit active/expiry strict boundaries, settlement finalization-first
ordering, and rollback repost strict-slot guard all match the pinned sources).

Documented non-behavioural / surface divergences:

1. **SideLoad size error tag name.** TS
   `SideLoadSnapshotFailed.sideLoadRequirementFailure.kind` is
   `SideLoadSnapshotTooLarge {utxoCount, maxAllowed}`; Haskell spells the
   constructor `SideLoadUTxOSetTooLarge {utxoCount, maxAllowed}`. Same
   semantics and trigger (CheckSize before CheckSync); only the TS union tag
   differs. Covered by ported `InputWorkflowSpec.hs:69` (tag 1 check).
2. **Trace/Outcome JSON projection is TS-local.** Haskell has no JSON codec for
   `Outcome`; `outcomeToJson`/`stateEventToJson`/`traceStepToJson` project the
   frozen slice-21 StateChanged JSON codec plus effects/wait/error fields for
   golden comparison. `HEAD_LOGIC_TRACE_SCHEMA = "hydra-ts/headlogic-trace/1"`
   (not an upstream wire format; `conformance/vectors/**` is read-only here).
3. **Golden trace source.** No Haskell toolchain on this box
   (`conformance/vectors/README.md`), so the 4 trace JSONs are frozen from the
   TS reducer capture mode and validated against the ported Haskell cases and
   pinned rule source instead of an executed Haskell dumper.
4. **Explicit inputs for clock and CRS.** `updateHeadLogic` takes `now`
   explicitly and `InterpreterConfig` injects the CRS/ledger application
   (`src/headLogic/index.ts`, `interpreter.ts`), mirroring
   `Hydra.Node.HeadLogic.update env ledger now st input`; no global clock/CRS
   inside the pure reducer.
5. **Fixture-adapted capacity limit in the ported InputWorkflowSpec case.** The
   Haskell test uses `cardanoSnapshotLimits` (32767); the TS port sets
   `snapshotLimits.count = 1` and builds a 2-entry snapshot (no accumulator
   construction blast) to keep the ported case fast. The predicate/tag
   (`SideLoadSnapshotTooLarge → 1` before sync) is identical; production default
   is `maximumSnapshotLimits` (`count: 32767`).
6. **UnhandledInput carries full `HeadState`.** TS
   `LogicError.UnhandledInput { input, currentHeadState }` holds the union
   (`{kind:"Closed", state: ClosedState}`), so ported HeadLogicSpec:4098/4104
   asserts `outcome.error.currentHeadState === s0.headState` and input equality
   rather than rebuilding a ClosedState object; Haskell compares
   `NodeState.headState` by value. No behavioural difference.
