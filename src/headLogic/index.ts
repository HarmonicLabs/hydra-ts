/**
 * Slice 26 — HeadLogic reducer entry point (full `Input -> Outcome`).
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0):
 *   - Hydra/Node/HeadLogic.hs (`update = runProgram $ Workflow.run $ Input.workflow`)
 *   - Hydra/HeadLogic/Rules/Input.hs (CheckSize -> CheckSynchronisation ->
 *     head-phase dispatch)
 *   - Hydra/HeadLogic/Interpreter.hs (runProgram/traceProgram)
 *   - Hydra/Node.hs `processStateChanges` / `processNextInput` (persist each
 *     StateChanged as a StateEvent with monotonic EventId and aggregate the
 *     NodeState through State.Node.step)
 *
 * The rule bodies live in the slice 22-25 modules (`openSnapshot.ts`,
 * `txDecommit.ts`, `closeContest.ts`, `depositsFanout.ts`, `chainHistory.ts`);
 * this module composes them into one pure reducer and adds the trace runner
 * that feeds scripted input traces and returns the ordered outcome sequence
 * and the persisted StateEvent sequence. No IO imports.
 */
import {
  type ChainRuleEnvironment,
  handleChainInputProgram,
} from "./closeContest.ts";
import {
  handleDepositsFanoutChainInput,
} from "./depositsFanout.ts";
import {
  type InterpreterConfig,
  interpretInputTraced,
  outcomeToJson,
  traceProgram,
  traceStepToJson,
} from "./interpreter.ts";
import { checkSnapshotCapacity, type TraceStep } from "./openSnapshot.ts";
import {
  aggregateNodeState,
  getSnapshot,
  pendingDeposits as nodePendingDeposits,
  syncedStatus,
  type NodeState,
} from "./state.ts";
import { stateEventToJson, type StateEventValue } from "./stateEvent.ts";
import {
  type Input,
  type LogicError,
  type Outcome,
  type PendingDeposits,
  type StateChanged,
  type UtcTime,
  type WaitReason,
} from "./types.ts";

export * from "./types.ts";
export {
  aggregateNodeState,
  aggregateNodeStateEvents,
  initNodeState,
  initialChainPointTime,
  nodeInSync,
  nodeCatchingUp,
  pendingDeposits,
  trackedFromPending,
  depositsForHead,
  depositsForHeadWithoutFinalizedCommit,
  getSnapshot,
  getClosedState,
  getHeadParameters,
  getChainState,
  headIdOf,
  headSeedOf,
  canOpenHead,
  encodeHeadState,
  decodeHeadStateBytes,
  encodeNodeState,
  decodeNodeStateBytes,
  headStateToJson,
  headStateFromJson,
  nodeStateToJson,
  nodeStateFromJson,
  chainStateAtToJson,
  chainStateAtFromJson,
  type NodeState,
  type HeadState,
} from "./state.ts";
export {
  encodeStateEvent,
  decodeStateEventBytes,
  encodeStateEventList,
  decodeStateEventList,
  stateChangedToJson,
  stateChangedFromJson,
  stateEventToJson,
  stateEventFromJson,
  encodeStateEventJson,
  decodeStateEventJson,
  encodeStateEventListJson,
  decodeStateEventListJson,
  mkCheckpoint,
  type StateEventValue,
  type EventId,
} from "./stateEvent.ts";
export {
  evaluateProgram,
  runProgram,
  traceProgram,
  interpretInput,
  interpretInputTraced,
  mkInterpreterConfig,
  defaultSnapshotVerifier,
  outcomeToJson,
  traceStepToJson,
  type InterpreterConfig,
  type SnapshotSigner,
  type ProgramTrace,
  type InterpretInputArgs,
} from "./interpreter.ts";
export {
  initHistory,
  pushNewState,
  setLastKnown,
  rollbackHistory,
  prefixOf,
  aggregateChainStateHistory,
  rollbackObservedEvents,
} from "./chainHistory.ts";
export {
  handleDepositsFanoutChainInput,
  updateDepositStates,
  maybeRequestDepositSnapshot,
  handleDepositObservation,
  FANOUT_BATCH_SIZE,
  DEFAULT_DEPOSIT_ACTIVATION,
} from "./depositsFanout.ts";
export {
  handleChainInputProgram,
  handleClientClose,
  handleTick,
  handleRollback,
  settlementWorkflow,
  handleOutOfSync,
  timeHandle,
  timeHandleFromGenesisInfos,
  slotToPosixMs,
  posixMsToSlot,
  slotToUtcTime,
  utcTimeToSlot,
  type ChainRuleEnvironment,
  type TimeHandle,
} from "./closeContest.ts";

/** Full Rules.Input environment: RuleEnvironment + chain rule timings. */
export type HeadLogicEnvironment = ChainRuleEnvironment;

export interface HeadLogicUpdateArgs {
  readonly env: HeadLogicEnvironment;
  readonly config: InterpreterConfig;
  /** Wall-clock UTCTime (`Hydra.Node.HeadLogic.update` `now`). */
  readonly now: UtcTime;
  readonly nodeState: NodeState;
  readonly input: Input;
  readonly pendingDeposits?: PendingDeposits;
}

/**
 * `Hydra.Node.HeadLogic.update`: full `Rules.Input.workflow` composed with the
 * interpreter primitives. Differences from calling `interpreter.interpretInput`
 * directly:
 *   - CheckSize (`validateClientInputWith`): an oversized SideLoadSnapshot is
 *     rejected before phase dispatch as `SideLoadSnapshotFailed
 *     SideLoadUTxOSetTooLarge`.
 *   - ChainInput is dispatched through `handleDepositsFanoutChainInput`
 *     (Rules/Chain.hs with slice 25 hooks) instead of `UnhandledInput`.
 *   - Workflow `traceB` steps ("client input fits the accumulator", "node is in
 *     sync", "input is admitted while at this sync status") are emitted in the
 *     diagnostic trace; protocol outcomes are identical.
 */
/** Terminal trace step appended by `foldProgram`/`evaluateProgram`. */
function terminalTraceStep(outcome: Outcome): TraceStep {
  switch (outcome.kind) {
    case "Continue":
      return { kind: "Finished" };
    case "Wait":
      return { kind: "Suspended" };
    case "Error":
      return { kind: "Rejected" };
  }
}

export function updateHeadLogicTraced(args: HeadLogicUpdateArgs): {
  readonly outcome: Outcome;
  readonly trace: readonly TraceStep[];
} {
  const { env, config, now, nodeState, input } = args;
  const workflowTrace: TraceStep[] = [];
  const finish = (outcome: Outcome, innerTrace: readonly TraceStep[] = []): {
    readonly outcome: Outcome;
    readonly trace: readonly TraceStep[];
  } => ({
    outcome,
    trace:
      innerTrace.length > 0
        ? [...workflowTrace, ...innerTrace]
        : [...workflowTrace, terminalTraceStep(outcome)],
  });

  // -- CheckSize (Rules/Input.hs) -----------------------------------------
  if (input.kind === "ClientInput") {
    let sizeFailure: { utxoCount: number; maxAllowed: number } | null = null;
    if (input.clientInput.kind === "SideLoadSnapshot") {
      const snap = getSnapshot(input.clientInput.snapshot);
      const capacity = checkSnapshotCapacity(
        env.snapshotLimits,
        snap.utxo,
        snap.utxoToCommit,
        snap.utxoToDecommit,
      );
      if (!capacity.ok) {
        sizeFailure = {
          utxoCount: capacity.error.utxoCount,
          maxAllowed: capacity.error.maxAllowed,
        };
      }
    }
    workflowTrace.push({ kind: "BooleanTraced", label: "client input fits the accumulator", answer: sizeFailure === null });
    if (sizeFailure !== null) {
      return finish({
        kind: "Error",
        error: {
          kind: "SideLoadSnapshotFailed",
          sideLoadRequirementFailure: {
            kind: "SideLoadSnapshotTooLarge",
            utxoCount: sizeFailure.utxoCount,
            maxAllowed: sizeFailure.maxAllowed,
          },
        } satisfies LogicError,
      });
    }
  }

  // -- CheckSynchronisation (Rules/Input.hs) ------------------------------
  const syncStatus = syncedStatus(nodeState);
  const chainPointTime = nodeState.chainPointTime;
  if (syncStatus === "CatchingUp" && input.kind !== "ChainInput") {
    workflowTrace.push({ kind: "BooleanTraced", label: "node is in sync", answer: false });
    if (input.kind === "ClientInput") {
      workflowTrace.push({ kind: "Emitted", label: "client effect" });
      return finish({
        kind: "Continue",
        stateChanges: [],
        effects: [
          {
            kind: "ClientEffect",
            clientMessage: {
              kind: "RejectedInputBecauseUnsynced",
              clientInput: input.clientInput,
              drift: chainPointTime.drift,
            },
          },
        ],
      });
    }
    return finish({
      kind: "Wait",
      reason: { kind: "WaitOnNodeInSync", currentSlot: chainPointTime.currentSlot } satisfies WaitReason,
      stateChanges: [],
    });
  }
  workflowTrace.push({ kind: "BooleanTraced", label: "input is admitted while at this sync status", answer: true });

  // -- Dispatch by input kind / head phase --------------------------------
  if (input.kind === "ChainInput") {
    const pending = args.pendingDeposits ?? nodePendingDeposits(nodeState);
    const program = handleDepositsFanoutChainInput({
      env,
      now,
      pendingDeposits: pending,
      headState: nodeState.headState,
      event: input.chainEvent,
      syncStatus,
      crs: config.crs,
    });
    const traced = traceProgram(config, program);
    return finish(traced.outcome, traced.trace);
  }

  // ClientInput / NetworkInput: same per-rule programs as interpreter.ts.
  // CatchingUp Client/Network already returned above, so this is InSync only.
  const inner = interpretInputTraced({
    env,
    nodeState,
    input,
    pendingDeposits: args.pendingDeposits ?? nodePendingDeposits(nodeState),
    config,
  });
  return finish(inner.outcome, inner.trace);
}

export function updateHeadLogic(args: HeadLogicUpdateArgs): Outcome {
  return updateHeadLogicTraced(args).outcome;
}

/** Haskell `collectStateChanged`: Error carries no persisted changes. */
export function collectStateChanged(outcome: Outcome): readonly StateChanged[] {
  switch (outcome.kind) {
    case "Error":
      return [];
    case "Wait":
    case "Continue":
      return outcome.stateChanges;
  }
}

/** One persisted event with its assigned EventId and wall-clock time. */
export function stateEventsForOutcome(
  outcome: Outcome,
  startEventId: bigint,
  time: UtcTime,
): readonly StateEventValue[] {
  const events: StateEventValue[] = [];
  let id = startEventId;
  for (const stateChanged of collectStateChanged(outcome)) {
    events.push({ eventId: id, stateChanged, time });
    id += 1n;
  }
  return events;
}

export interface HeadLogicStepResult {
  readonly label: string | null;
  readonly outcome: Outcome;
  readonly trace: readonly TraceStep[];
  readonly stateEvents: readonly StateEventValue[];
  readonly nodeState: NodeState;
  readonly nextEventId: bigint;
}

export interface HeadLogicTraceStep {
  readonly label?: string;
  /** Wall clock time passed as `update`'s `now` (`Hydra.Node.HeadLogic.update`). */
  readonly now: UtcTime;
  /**
   * Time recorded on persisted StateEvents. Defaults to `now` (deterministic
   * trace convention; the Haskell node calls getCurrentTime per event at
   * persistence time).
   */
  readonly eventTime?: UtcTime;
  readonly input: Input;
}

export interface HeadLogicTraceResult {
  readonly steps: readonly HeadLogicStepResult[];
  readonly outcomes: readonly Outcome[];
  readonly stateEvents: readonly StateEventValue[];
  readonly nodeState: NodeState;
  readonly nextEventId: bigint;
}

/**
 * Drive the reducer over a scripted input sequence the way the node loop does:
 * each `update` produces an Outcome; every StateChanged in Continue/Wait is
 * persisted as a StateEvent with the next monotonic EventId; the NodeState is
 * advanced by folding those StateChanged values through `aggregateNodeState`
 * (`processNextInput` + `aggregateState`).
 */
export function runHeadLogicTrace(args: {
  readonly env: HeadLogicEnvironment;
  readonly config: InterpreterConfig;
  readonly initialState: NodeState;
  readonly steps: readonly HeadLogicTraceStep[];
  readonly firstEventId?: bigint;
}): HeadLogicTraceResult {
  let nodeState = args.initialState;
  let nextEventId = args.firstEventId ?? 0n;
  const steps: HeadLogicStepResult[] = [];
  const outcomes: Outcome[] = [];
  const stateEvents: StateEventValue[] = [];

  for (const step of args.steps) {
    const traced = updateHeadLogicTraced({
      env: args.env,
      config: args.config,
      now: step.now,
      nodeState,
      input: step.input,
    });
    const events = stateEventsForOutcome(
      traced.outcome,
      nextEventId,
      step.eventTime ?? step.now,
    );
    nextEventId += BigInt(events.length);
    for (const event of events) {
      nodeState = aggregateNodeState(nodeState, event.stateChanged);
    }
    stateEvents.push(...events);
    outcomes.push(traced.outcome);
    steps.push({
      label: step.label ?? null,
      outcome: traced.outcome,
      trace: traced.trace,
      stateEvents: events,
      nodeState,
      nextEventId,
    });
  }

  return { steps, outcomes, stateEvents, nodeState, nextEventId };
}

/**
 * Canonical golden-trace JSON projection (field order fixed):
 * `outcomes` = outcomeToJson per step, `stateEvents` = stateEventToJson per
 * persisted event. `JSON.stringify` of the returned object is compared
 * byte-for-byte against frozen trace goldens.
 */
export function headLogicTraceResultToJson(result: HeadLogicTraceResult): {
  outcomes: readonly unknown[];
  stateEvents: readonly unknown[];
} {
  return {
    outcomes: result.outcomes.map(outcomeToJson),
    stateEvents: result.stateEvents.map(stateEventToJson),
  };
}

/** Same as headLogicTraceResultToJson, serialized once. */
export function headLogicTraceResultJson(result: HeadLogicTraceResult): string {
  return JSON.stringify(headLogicTraceResultToJson(result));
}

/** Diagnostic trace JSON for one reducer step (Trace.hs TraceStep). */
export function headLogicStepTraceJson(result: HeadLogicStepResult): readonly unknown[] {
  return result.trace.map(traceStepToJson);
}

/** Trace format version tag for golden-trace fixtures. */
export const HEAD_LOGIC_TRACE_SCHEMA = "hydra-ts/headlogic-trace/1" as const;
