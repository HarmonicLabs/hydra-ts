/**
 * Slice 22 — HeadLogic Interpreter entry point.
 *
 * Maps `Input -> Outcome` (Hydra.Node.HeadLogic.update):
 *   - ClientInput: Init / NewTx / Close / SafeClose / Decommit (Client rules)
 *   - NetworkInput: ReqTx / ReqSn / AckSn / ReqDec + connectivity events
 *   - ChainInput: not wired yet (slices 24-26 own close/contest/deposit/fanout)
 *
 * The rules themselves (`openSnapshot.ts`) are pure generators yielding
 * `Instruction`s; `runProgram` / `traceProgram` here answer ApplyTransaction,
 * SignSnapshot, VerifySnapshot, fold Change/Emit lists and stop on Suspend /
 * Reject exactly like `Hydra.HeadLogic.Interpreter.evaluateProgram`.
 *
 * Purity: this module imports no IO (`node:fs`, `bun:*`, etc.). Snapshot
 * signing and verification primitives come from the pure crypto modules; the
 * default transaction application is injected (slice 12 `applyTx` adapter).
 */
import { Value } from "@harmoniclabs/cardano-ledger-ts";
import { signSnapshot } from "../crypto/snapshotSignature";
import type { CRS } from "../accumulator/crs";
import { bytesToHex, type Party } from "../crypto/hydraKeys";
import type { MultiSignature, Signature, SnapshotNumber, SnapshotVersion, Tx, TxId } from "../wire/headTypes";
import type { Snapshot, SnapshotUTxO } from "../wire/snapshot";
import type { Message } from "../wire/messages";
import {
  depositsForHeadWithoutFinalizedCommit,
  pendingDeposits as nodePendingDeposits,
  validationErrorToJson,
  chainStateAtToJson,
  confirmedSnapshotToJson,
  headParametersToJson,
  headSeedToJson,
  getClosedState,
  finalizedDepositTxId,
  getSnapshot,
  onChainIdToJson,
  partyToJson,
  snapshotToJson,
  txToJson,
  utxoToJson,
  type HeadState,
  type NodeState,
} from "./state";
import { stateChangedToJson } from "./stateEvent";
import {
  type ClientMessage,
  type ClientInput,
  type ChainSlot,
  type ChainPointTime,
  type ChainStateAt,
  type Connectivity,
  type DecommitInvalidReason,
  type Effect,
  type Input,
  type LogicError,
  type NetworkEvent,
  type OnChainId,
  type Outcome,
  type PendingDeposits,
  type PostChainTx,
  type RequirementFailure,
  type SideLoadRequirementFailure,
  type StateChanged,
  type UtcTime,
  type WaitReason,
  txIdKey,
} from "./types";
import {
  type ProgramGen,
  type Instruction,
  type TraceStep,
  type ApplyOutcome,
  type VerifyOutcome,
  type VerificationError,
  type SnapshotRequest,
  type RuleEnvironment,
  type ReqTxArgs,
  type ReqSnArgs,
  type AckSnArgs,
  type ReqDecArgs,
  changeLabel,
  effectLabel,
  verifyMultiSignatureBytes,
  reqTxWorkflow,
  reqSnWorkflow,
  validateReqSnProgram,
  ackSnWorkflow,
  reqDecWorkflow,
  clientDecommitWorkflow,
  headParametersFor,
  isLeader,
  matchesSnapshotDecommitTx,
  producedUTxO,
  verifySignedSnapshot,
  showMultiSignature,
  checkSnapshotCapacity,
  closedFanoutPlan,
  closedSelectionPlan,
  partialSelectionPlan,
  utxoSetEqual,
  progTrace,
} from "./openSnapshot";


// ---------------------------------------------------------------------------
// InterpreterConfig (Hydra.HeadLogic.Interpreter.InterpreterConfig)
// ---------------------------------------------------------------------------

export interface SnapshotSigner {
  readonly signOne: (snapshot: Snapshot) => Signature;
  readonly signingIdentity: Party;
}

export interface InterpreterConfig {
  /** `InterpreterConfig.transactionApplication`. */
  readonly transactionApplication: (slot: ChainSlot, utxo: SnapshotUTxO, tx: Tx) => ApplyOutcome;
  readonly snapshotSigner: SnapshotSigner;
  readonly snapshotVerifier: (
    vkeys: readonly Party[],
    signatures: MultiSignature,
    bytes: Uint8Array,
  ) => VerifyOutcome;
  readonly crs: CRS;
}

/** Default verifier: `verifyMultiSignatureBytes` (Hydra.Tx.Crypto). */
export function defaultSnapshotVerifier(
  vkeys: readonly Party[],
  signatures: MultiSignature,
  bytes: Uint8Array,
): VerifyOutcome {
  return verifyMultiSignatureBytes(vkeys, signatures, bytes);
}

/** Interpreter config with a real signing key and CRS; ledger application is injected. */
export function mkInterpreterConfig(options: {
  readonly signingKey: Parameters<typeof signSnapshot>[0];
  readonly party: Party;
  readonly transactionApplication: InterpreterConfig["transactionApplication"];
  readonly crs: CRS;
  readonly snapshotVerifier?: InterpreterConfig["snapshotVerifier"];
}): InterpreterConfig {
  const crs = options.crs;
  return {
    transactionApplication: options.transactionApplication,
    snapshotSigner: {
      signOne: (snapshot) => signSnapshot(options.signingKey, snapshot, crs),
      signingIdentity: options.party,
    },
    snapshotVerifier: options.snapshotVerifier ?? defaultSnapshotVerifier,
    crs,
  };
}

// ---------------------------------------------------------------------------
// Program evaluation (Hydra.HeadLogic.Interpreter.evaluateProgram)
// ---------------------------------------------------------------------------

export interface ProgramTrace<A> {
  readonly result: A;
  readonly trace: readonly TraceStep[];
}

export function evaluateProgram<A>(
  config: InterpreterConfig,
  program: ProgramGen<A>,
): { readonly outcome: Outcome; readonly result: A; readonly trace: readonly TraceStep[] } {
  const changes: StateChanged[] = [];
  const effects: Effect[] = [];
  const trace: TraceStep[] = [];
  let next = program.next();

  while (!next.done) {
    const instruction = next.value;
    switch (instruction.kind) {
      case "ApplyTransaction": {
        const result = config.transactionApplication(
          instruction.slot,
          instruction.utxo,
          instruction.tx,
        );
        trace.push({ kind: "LedgerApplied", ok: result.ok });
        next = program.next(result);
        break;
      }
      case "SignSnapshot": {
        const signature = config.snapshotSigner.signOne(instruction.snapshot);
        trace.push({ kind: "PrimitiveCalled", name: "sign snapshot" });
        next = program.next(signature);
        break;
      }
      case "VerifySnapshot": {
        const result = config.snapshotVerifier(
          instruction.vkeys,
          instruction.signatures,
          instruction.bytes,
        );
        trace.push({ kind: "PrimitiveCalled", name: "verify multisignature" });
        next = program.next(result);
        break;
      }
      case "Change": {
        changes.push(instruction.event);
        trace.push({ kind: "Changed", label: changeLabel(instruction.event) });
        next = program.next(undefined);
        break;
      }
      case "Emit": {
        effects.push(instruction.effect);
        trace.push({ kind: "Emitted", label: effectLabel(instruction.effect) });
        next = program.next(undefined);
        break;
      }
      case "TraceBoolean": {
        trace.push({
          kind: "BooleanTraced",
          label: instruction.label,
          answer: instruction.answer,
        });
        next = program.next(instruction.answer);
        break;
      }
      case "Suspend": {
        return {
          outcome: {
            kind: "Wait",
            reason: instruction.reason,
            stateChanges: [...changes],
          },
          result: undefined as unknown as A,
          trace: [...trace, { kind: "Suspended" }],
        };
      }
      case "Reject": {
        return {
          outcome: { kind: "Error", error: instruction.error },
          result: undefined as unknown as A,
          trace: [...trace, { kind: "Rejected" }],
        };
      }
    }
  }

  return {
    outcome: { kind: "Continue", stateChanges: [...changes], effects: [...effects] },
    result: next.value,
    trace: [...trace, { kind: "Finished" }],
  };
}

/** `Interpreter.runProgram`: outcome only (traces dropped). */
export function runProgram<A>(config: InterpreterConfig, program: ProgramGen<A>): Outcome {
  return evaluateProgram(config, program).outcome;
}

/** `Interpreter.traceProgram`: outcome + trace steps. */
export function traceProgram<A>(
  config: InterpreterConfig,
  program: ProgramGen<A>,
): { readonly outcome: Outcome; readonly trace: readonly TraceStep[] } {
  const evaluated = evaluateProgram(config, program);
  return { outcome: evaluated.outcome, trace: evaluated.trace };
}

// ---------------------------------------------------------------------------
// Input -> Outcome wiring (Hydra.Node.HeadLogic.update + Rules.Input/Network/Client)
// ---------------------------------------------------------------------------

function connectivityStateChanges(connectivity: Connectivity, env: RuleEnvironment): StateChanged[] {
  switch (connectivity.kind) {
    case "NetworkConnected":
      return [{ kind: "NetworkConnected" }];
    case "NetworkDisconnected":
      return [{ kind: "NetworkDisconnected" }];
    case "PeerConnected":
      return [{ kind: "PeerConnected", peer: connectivity.peer }];
    case "PeerDisconnected":
      return [{ kind: "PeerDisconnected", peer: connectivity.peer }];
    case "VersionMismatch":
      return [
        {
          kind: "NetworkVersionMismatch",
          ourVersion: connectivity.ourVersion,
          theirVersion: connectivity.theirVersion,
        },
      ];
    case "ClusterIDMismatch":
      return [
        {
          kind: "NetworkClusterIDMismatch",
          clusterPeers: connectivity.clusterPeers,
          misconfiguredPeers: env.configuredPeers,
        },
      ];
    case "BroadcastStalled":
      return [
        {
          kind: "NetworkBroadcastStalled",
          pendingBroadcasts: connectivity.pendingBroadcasts,
          stallReason: connectivity.stallReason,
        },
      ];
    case "BroadcastResumed":
      return [{ kind: "NetworkBroadcastResumed" }];
  }
}

function isAdaOnlyUtxo(utxo: SnapshotUTxO): boolean {
  let total = Value.lovelaces(0n);
  for (const entry of utxo) {
    total = Value.add(total, (entry.resolved as unknown as { value: Value }).value);
  }
  return Value.isAdaOnly(total);
}

function sameBytesOrNull(a: Uint8Array | null, b: Uint8Array | null): boolean {
  if (a === null || b === null) return a === b;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

function sameUtxoSetOrNull(a: SnapshotUTxO | null, b: SnapshotUTxO | null): boolean {
  if (a === null || b === null) return a === b;
  return utxoSetEqual(a, b);
}

function* clientInputProgram(
  env: RuleEnvironment,
  chainPointTime: ChainPointTime,
  pendingDeposits: PendingDeposits,
  headState: HeadState,
  clientInput: ClientInput,
  config: InterpreterConfig,
): ProgramGen<void> {
  switch (clientInput.kind) {
    case "Init": {
      if (headState.kind === "Idle" || headState.kind === "Finalized") {
        const headParameters = headParametersFor(env);
        yield {
          kind: "Emit",
          effect: {
            kind: "OnChainEffect",
            postChainTx: {
              kind: "InitTx",
              participants: env.participants,
              headParameters,
            },
          },
        };
        return;
      }
      break;
    }
    case "NewTx": {
      if (headState.kind === "Open") {
        yield {
          kind: "Emit",
          effect: {
            kind: "NetworkEffect",
            message: { kind: "ReqTx", transaction: clientInput.transaction },
          },
        };
        return;
      }
      break;
    }
    case "Decommit": {
      if (headState.kind === "Open") {
        const open = headState.state;
        yield* clientDecommitWorkflow({
          snapshotLimits: env.snapshotLimits,
          headId: open.headId,
          currentSlot: chainPointTime.currentSlot,
          coordinatedHeadState: open.coordinatedHeadState,
          decommitTx: clientInput.decommitTx,
        });
        return;
      }
      break;
    }
    case "Close":
    case "SafeClose": {
      if (headState.kind === "Open") {
        const open = headState.state;
        const closingSnapshot = open.coordinatedHeadState.confirmedSnapshot;
        const allowed =
          clientInput.kind === "Close" ||
          isAdaOnlyUtxo(getSnapshotUtxo(closingSnapshot));
        if (allowed) {
          yield {
            kind: "Emit",
            effect: {
              kind: "OnChainEffect",
              postChainTx: {
                kind: "CloseTx",
                headId: open.headId,
                headParameters: open.parameters,
                openVersion: open.coordinatedHeadState.version,
                closingSnapshot,
              },
            },
          };
          return;
        }
      }
      break;
    }
    case "Recover": {
      const found = pendingDeposits.get(txIdKey(clientInput.recoverTxId));
      yield* progTrace("deposit is registered", found !== undefined);
      if (found === undefined) {
        yield {
          kind: "Reject",
          error: {
            kind: "RequireFailed",
            requirementFailure: { kind: "NoMatchingDeposit" },
          },
        };
        return;
      }
      const finalized = headState.kind === "Open"
        ? finalizedDepositTxId(headState.state.coordinatedHeadState.finalizedCommit)
        : null;
      const unclaimed = !(finalized !== null && sameBytesOrNull(finalized, clientInput.recoverTxId));
      yield* progTrace("deposit is not claimed by a finalized increment", unclaimed);
      if (!unclaimed) {
        yield {
          kind: "Reject",
          error: {
            kind: "RequireFailed",
            requirementFailure: {
              kind: "RecoverBlockedByFinalizedCommit",
              depositTxId: clientInput.recoverTxId,
            },
          },
        };
        return;
      }
      yield {
        kind: "Emit",
        effect: {
          kind: "OnChainEffect",
          postChainTx: {
            kind: "RecoverTx",
            headId: found.headId,
            recoverTxId: clientInput.recoverTxId,
            deadline: chainPointTime.currentSlot,
            recoverUTxO: found.deposited,
          },
        },
      };
      return;
    }
    case "Fanout": {
      if (headState.kind !== "Closed") break;
      const plan = closedFanoutPlan(headState.state);
      yield { kind: "Change", event: plan.change };
      yield { kind: "Emit", effect: { kind: "OnChainEffect", postChainTx: plan.postChainTx } };
      return;
    }
    case "PartialFanout": {
      let plan = null;
      if (headState.kind === "Closed") {
        plan = closedSelectionPlan(headState.state, clientInput.utxoToFanout);
      } else if (headState.kind === "FanoutProgress") {
        plan = partialSelectionPlan(headState.state, clientInput.utxoToFanout);
      }
      if (plan === null) break;
      yield { kind: "Change", event: plan.change };
      yield { kind: "Emit", effect: { kind: "OnChainEffect", postChainTx: plan.postChainTx } };
      return;
    }
    case "SideLoadSnapshot": {
      if (headState.kind !== "Open") break;
      const open = headState.state;
      const requested = clientInput.snapshot;
      const requestedSnap = getSnapshot(requested);
      const currentSnap = getSnapshot(open.coordinatedHeadState.confirmedSnapshot);
      if (!requestedSnap.headId.equals(open.headId)) {
        yield {
          kind: "Reject",
          error: { kind: "NotOurHead", ourHeadId: open.headId, otherHeadId: requestedSnap.headId },
        };
        return;
      }
      const capacity = checkSnapshotCapacity(
        env.snapshotLimits,
        requestedSnap.utxo,
        requestedSnap.utxoToCommit,
        requestedSnap.utxoToDecommit,
      );
      if (!capacity.ok) {
        yield {
          kind: "Emit",
          effect: {
            kind: "ClientEffect",
            clientMessage: {
              kind: "SideLoadSnapshotRejected",
              clientInput,
              requirementFailure: {
                kind: "SideLoadSnapshotTooLarge",
                utxoCount: capacity.error.utxoCount,
                maxAllowed: capacity.error.maxAllowed,
              },
            },
          },
        };
        return;
      }
      let failure: SideLoadRequirementFailure | null = null;
      if (requested.kind === "InitialSnapshot") {
        const equal =
          currentSnap.headId.equals(requestedSnap.headId) &&
          currentSnap.version === requestedSnap.version &&
          currentSnap.number === requestedSnap.number &&
          sameUtxoSetOrNull(currentSnap.utxoToCommit, requestedSnap.utxoToCommit) &&
          sameBytesOrNull(currentSnap.depositTxId, requestedSnap.depositTxId) &&
          sameUtxoSetOrNull(currentSnap.utxoToDecommit, requestedSnap.utxoToDecommit) &&
          utxoSetEqual(currentSnap.utxo, requestedSnap.utxo);
        if (!equal) failure = { kind: "SideLoadInitialSnapshotMismatch" };
      } else {
        if (requestedSnap.number < currentSnap.number) {
          failure = {
            kind: "SideLoadSnNumberInvalid",
            requestedSn: requestedSnap.number,
            lastSeenSn: currentSnap.number,
          };
        } else if (requestedSnap.version !== currentSnap.version) {
          failure = {
            kind: "SideLoadSvNumberInvalid",
            requestedSv: requestedSnap.version,
            lastSeenSv: currentSnap.version,
          };
        } else if (!sameUtxoSetOrNull(requestedSnap.utxoToCommit, currentSnap.utxoToCommit)) {
          failure = {
            kind: "SideLoadUTxOToCommitInvalid",
            requestedSc: requestedSnap.utxoToCommit,
            lastSeenSc: currentSnap.utxoToCommit,
          };
        } else if (!sameBytesOrNull(requestedSnap.depositTxId, currentSnap.depositTxId)) {
          failure = {
            kind: "SideLoadDepositTxIdInvalid",
            requestedDeposit: requestedSnap.depositTxId,
            lastSeenDeposit: currentSnap.depositTxId,
          };
        } else if (!sameUtxoSetOrNull(requestedSnap.utxoToDecommit, currentSnap.utxoToDecommit)) {
          failure = {
            kind: "SideLoadUTxOToDecommitInvalid",
            requestedSd: requestedSnap.utxoToDecommit,
            lastSeenSd: currentSnap.utxoToDecommit,
          };
        }
      }
      if (failure !== null) {
        yield {
          kind: "Emit",
          effect: {
            kind: "ClientEffect",
            clientMessage: { kind: "SideLoadSnapshotRejected", clientInput, requirementFailure: failure },
          },
        };
        return;
      }
      if (requested.kind === "InitialSnapshot") {
        yield {
          kind: "Change",
          event: { kind: "LocalStateCleared", headId: open.headId, snapshotNumber: requestedSnap.number },
        };
        return;
      }
      const verified = verifySignedSnapshot(open.parameters.parties, requestedSnap, requested.signatures, config.crs);
      if (!verified.ok) {
        const vkeys =
          verified.error.kind === "InvalidSignatures"
            ? [...verified.error.vkeys]
            : [...open.parameters.parties];
        yield {
          kind: "Emit",
          effect: {
            kind: "ClientEffect",
            clientMessage: {
              kind: "SideLoadSnapshotRejected",
              clientInput,
              requirementFailure: {
                kind: "SideLoadInvalidMultisignature",
                multisig: showMultiSignature(requested.signatures),
                vkeys,
              },
            },
          },
        };
        return;
      }
      yield {
        kind: "Change",
        event: { kind: "SnapshotConfirmed", headId: open.headId, snapshot: requestedSnap, signatures: requested.signatures },
      };
      yield {
        kind: "Change",
        event: { kind: "LocalStateCleared", headId: open.headId, snapshotNumber: requestedSnap.number },
      };
      return;
    }
    default:
      break;
  }
  // General fallback: emit . ClientEffect $ CommandFailed clientInput st
  yield {
    kind: "Emit",
    effect: {
      kind: "ClientEffect",
      clientMessage: { kind: "CommandFailed", clientInput, state: headState },
    },
  };
}

function getSnapshotUtxo(confirmed: { readonly kind: string; readonly snapshot?: Snapshot; readonly headId?: unknown }): SnapshotUTxO {
  if (confirmed.kind === "ConfirmedSnapshot" && confirmed.snapshot !== undefined) {
    return confirmed.snapshot.utxo;
  }
  return [];
}

function* networkInputProgram(
  env: RuleEnvironment,
  chainPointTime: ChainPointTime,
  pendingDeposits: PendingDeposits,
  headState: HeadState,
  ttl: bigint,
  input: Input,
  networkEvent: NetworkEvent<Message>,
  config: InterpreterConfig,
): ProgramGen<void> {
  if (networkEvent.kind === "ConnectivityEvent") {
    for (const event of connectivityStateChanges(networkEvent.connectivity, env)) {
      yield { kind: "Change", event };
    }
    return;
  }
  const { sender, msg } = networkEvent;
  if (headState.kind !== "Open") {
    yield {
      kind: "Reject",
      error: { kind: "UnhandledInput", input, currentHeadState: headState },
    };
    return;
  }
  const openState = headState.state;
  const deposits = depositsForHeadWithoutFinalizedCommit(openState, pendingDeposits);

  switch (msg.kind) {
    case "ReqTx": {
      const args: ReqTxArgs = {
        env,
        chainPointTime,
        openState,
        ttl,
        pendingDeposits: deposits,
        transaction: msg.transaction,
        crs: config.crs,
      };
      yield* reqTxWorkflow(args);
      return;
    }
    case "ReqSn": {
      const args: ReqSnArgs = {
        env,
        pendingDeposits: deposits,
        chainPointTime,
        openState,
        ttl,
        sender,
        snapshotVersion: msg.snapshotVersion,
        snapshotNumber: msg.snapshotNumber,
        transactionIds: msg.transactionIds,
        decommitTx: msg.decommitTx,
        depositTxId: msg.depositTxId,
        crs: config.crs,
      };
      yield* reqSnWorkflow(args);
      return;
    }
    case "AckSn": {
      const args: AckSnArgs = {
        env,
        chainPointTime,
        pendingDeposits: deposits,
        openState,
        sender,
        signed: msg.signed,
        snapshotNumber: msg.snapshotNumber,
        crs: config.crs,
      };
      yield* ackSnWorkflow(args);
      return;
    }
    case "ReqDec": {
      const args: ReqDecArgs = {
        env,
        ttl,
        chainPointTime,
        pendingDeposits: deposits,
        openState,
        transaction: msg.transaction,
      };
      yield* reqDecWorkflow(args);
      return;
    }
  }
}

function* inputProgram(args: {
  readonly env: RuleEnvironment;
  readonly nodeState: NodeState;
  readonly pendingDeposits: PendingDeposits;
  readonly input: Input;
  readonly config: InterpreterConfig;
}): ProgramGen<void> {
  const { env, nodeState, pendingDeposits, input, config } = args;
  const chainPointTime = nodeState.chainPointTime;
  if (nodeState.kind === "NodeCatchingUp") {
    if (input.kind === "ClientInput") {
      yield {
        kind: "Emit",
        effect: {
          kind: "ClientEffect",
          clientMessage: {
            kind: "RejectedInputBecauseUnsynced",
            clientInput: input.clientInput,
            drift: chainPointTime.drift,
          },
        },
      };
      return;
    }
    if (input.kind === "NetworkInput") {
      yield {
        kind: "Suspend",
        reason: {
          kind: "WaitOnNodeInSync",
          currentSlot: chainPointTime.currentSlot,
        },
      };
      return;
    }
  }
  switch (input.kind) {
    case "ClientInput": {
      yield* clientInputProgram(
        env,
        chainPointTime,
        pendingDeposits,
        nodeState.headState,
        input.clientInput,
        config,
      );
      return;
    }
    case "NetworkInput": {
      yield* networkInputProgram(
        env,
        chainPointTime,
        pendingDeposits,
        nodeState.headState,
        input.ttl,
        input,
        input.networkEvent,
        config,
      );
      return;
    }
    case "ChainInput": {
      // Chain observation rules (close/contest/deposit/fanout) are slices 24-26.
      yield {
        kind: "Reject",
        error: { kind: "UnhandledInput", input, currentHeadState: nodeState.headState },
      };
      return;
    }
  }
}

export interface InterpretInputArgs {
  readonly env: RuleEnvironment;
  readonly nodeState: NodeState;
  /**
   * Pending deposits for the input. Defaults to `pendingDeposits(nodeState)`
   * (`NodeState.deposits` filtered to unconsumed tracked entries).
   */
  readonly pendingDeposits?: PendingDeposits;
  readonly input: Input;
  readonly config: InterpreterConfig;
}

/**
 * `Hydra.Node.HeadLogic.update`: the single interpreter entry point mapping an
 * `Input` to an `Outcome` (state changes / effects / wait / error).
 */
export function interpretInput(args: InterpretInputArgs): Outcome {
  const pending = args.pendingDeposits ?? nodePendingDeposits(args.nodeState);
  return runProgram(
    args.config,
    inputProgram({
      env: args.env,
      nodeState: args.nodeState,
      pendingDeposits: pending,
      input: args.input,
      config: args.config,
    }),
  );
}

/** Same as `interpretInput` but also returns the diagnostic trace steps. */
export function interpretInputTraced(args: InterpretInputArgs): {
  readonly outcome: Outcome;
  readonly trace: readonly TraceStep[];
} {
  const pending = args.pendingDeposits ?? nodePendingDeposits(args.nodeState);
  return traceProgram(
    args.config,
    inputProgram({
      env: args.env,
      nodeState: args.nodeState,
      pendingDeposits: pending,
      input: args.input,
      config: args.config,
    }),
  );
}

// ---------------------------------------------------------------------------
// Outcome / Effect / Error JSON projection for golden comparison tests
//
// stateChanges use the frozen slice 21 StateChanged JSON codec; effects and
// errors are projected field-by-field. All byte-like fields are lowercase hex.
// ---------------------------------------------------------------------------

function hexBytes(value: Uint8Array): string {
  return bytesToHex(value);
}

function hexOrNull(value: Uint8Array | null): string | null {
  return value === null ? null : bytesToHex(value);
}

function numJson(value: bigint): string {
  return value.toString();
}

function txIdListToJson(ids: readonly TxId[]): string[] {
  return ids.map((id) => bytesToHex(id));
}

function snapshotRefToJson(snap: Snapshot): unknown {
  return snapshotToJson(snap);
}

function messageToJson(message: Message): unknown {
  switch (message.kind) {
    case "ReqTx":
      return { tag: "ReqTx", transaction: txToJson(message.transaction) };
    case "ReqSn":
      return {
        tag: "ReqSn",
        snapshotVersion: numJson(message.snapshotVersion),
        snapshotNumber: numJson(message.snapshotNumber),
        transactionIds: txIdListToJson(message.transactionIds),
        decommitTx: message.decommitTx === null ? null : txToJson(message.decommitTx),
        depositTxId: hexOrNull(message.depositTxId),
      };
    case "AckSn":
      return {
        tag: "AckSn",
        signed: hexBytes(message.signed),
        snapshotNumber: numJson(message.snapshotNumber),
      };
    case "ReqDec":
      return { tag: "ReqDec", transaction: txToJson(message.transaction) };
  }
}

function clientInputToJson(input: ClientInput): unknown {
  switch (input.kind) {
    case "Init":
      return { tag: "Init" };
    case "NewTx":
      return { tag: "NewTx", transaction: txToJson(input.transaction) };
    case "Recover":
      return { tag: "Recover", recoverTxId: hexBytes(input.recoverTxId) };
    case "Decommit":
      return { tag: "Decommit", decommitTx: txToJson(input.decommitTx) };
    case "Close":
      return { tag: "Close" };
    case "SafeClose":
      return { tag: "SafeClose" };
    case "Contest":
      return { tag: "Contest" };
    case "Fanout":
      return { tag: "Fanout" };
    case "PartialFanout":
      return { tag: "PartialFanout", utxoToFanout: utxoToJson(input.utxoToFanout) };
    case "SideLoadSnapshot":
      return { tag: "SideLoadSnapshot", snapshot: confirmedSnapshotToJson(input.snapshot) };
  }
}

function headStateSummary(headState: HeadState): unknown {
  switch (headState.kind) {
    case "Idle":
      return { tag: "Idle", chainState: chainStateAtToJson(headState.state.chainState) };
    case "Open":
      return {
        tag: "Open",
        headId: headState.state.headId.toHex(),
        snapshotNumber: numJson(
          headState.state.coordinatedHeadState.confirmedSnapshot.kind === "ConfirmedSnapshot"
            ? headState.state.coordinatedHeadState.confirmedSnapshot.snapshot.number
            : 0n,
        ),
      };
    case "Closed":
      return { tag: "Closed", headId: headState.state.headId.toHex() };
    case "FanoutProgress":
      return { tag: "FanoutProgress", headId: headState.state.headId.toHex() };
    case "Finalized":
      return { tag: "Finalized", headId: headState.state.headId.toHex() };
  }
}

function clientMessageToJson(message: ClientMessage): unknown {
  switch (message.kind) {
    case "CommandFailed":
      return {
        tag: "CommandFailed",
        clientInput: clientInputToJson(message.clientInput),
        state: headStateSummary(message.state as HeadState),
      };
    case "RejectedInputBecauseUnsynced":
      return {
        tag: "RejectedInputBecauseUnsynced",
        clientInput: clientInputToJson(message.clientInput),
        drift: numJson(message.drift),
      };
    case "RejectedInputBecauseBroadcastStalled":
      return {
        tag: "RejectedInputBecauseBroadcastStalled",
        clientInput: clientInputToJson(message.clientInput),
        pendingBroadcasts: numJson(message.pendingBroadcasts),
        stallReason: message.stallReason,
      };
    case "SideLoadSnapshotRejected":
      return {
        tag: "SideLoadSnapshotRejected",
        clientInput: clientInputToJson(message.clientInput),
        requirementFailure: sideLoadFailureToJson(message.requirementFailure),
      };
    case "PostTxOnChainFailed":
      return {
        tag: "PostTxOnChainFailed",
        postChainTx: postChainTxToJson(message.postChainTx),
        postTxError: message.postTxError.kind,
      };
  }
}

function postChainTxToJson(tx: PostChainTx): unknown {
  switch (tx.kind) {
    case "InitTx":
      return {
        tag: "InitTx",
        participants: tx.participants.map((p) => onChainIdToJson(p)),
        headParameters: headParametersToJson(tx.headParameters),
      };
    case "IncrementTx":
      return {
        tag: "IncrementTx",
        headSeed: headSeedToJson(tx.headSeed),
        headId: tx.headId.toHex(),
        headParameters: headParametersToJson(tx.headParameters),
        incrementingSnapshot: confirmedSnapshotToJson(tx.incrementingSnapshot),
        depositTxId: hexBytes(tx.depositTxId),
      };
    case "DecrementTx":
      return {
        tag: "DecrementTx",
        headSeed: headSeedToJson(tx.headSeed),
        headId: tx.headId.toHex(),
        headParameters: headParametersToJson(tx.headParameters),
        decrementingSnapshot: confirmedSnapshotToJson(tx.decrementingSnapshot),
      };
    case "CloseTx":
      return {
        tag: "CloseTx",
        headId: tx.headId.toHex(),
        headParameters: headParametersToJson(tx.headParameters),
        openVersion: numJson(tx.openVersion),
        closingSnapshot: confirmedSnapshotToJson(tx.closingSnapshot),
      };
    case "ContestTx":
      return {
        tag: "ContestTx",
        headId: tx.headId.toHex(),
        headParameters: headParametersToJson(tx.headParameters),
        openVersion: numJson(tx.openVersion),
        contestingSnapshot: confirmedSnapshotToJson(tx.contestingSnapshot),
      };
    case "RecoverTx":
      return {
        tag: "RecoverTx",
        headId: tx.headId.toHex(),
        recoverTxId: hexBytes(tx.recoverTxId),
        deadline: numJson(BigInt(tx.deadline)),
      };
    case "FanoutTx":
      return {
        tag: "FanoutTx",
        utxo: utxoToJson(tx.utxo),
        utxoToCommit: tx.utxoToCommit === null ? null : utxoToJson(tx.utxoToCommit),
        utxoToDecommit: tx.utxoToDecommit === null ? null : utxoToJson(tx.utxoToDecommit),
      };
    case "PartialFanoutTx":
      return {
        tag: "PartialFanoutTx",
        utxoToDistribute: utxoToJson(tx.utxoToDistribute),
        utxoForProof: utxoToJson(tx.utxoForProof),
      };
    case "FinalPartialFanoutTx":
      return {
        tag: "FinalPartialFanoutTx",
        utxoToDistribute: utxoToJson(tx.utxoToDistribute),
      };
  }
}

function effectToJson(effect: Effect): unknown {
  switch (effect.kind) {
    case "ClientEffect":
      return { kind: "ClientEffect", clientMessage: clientMessageToJson(effect.clientMessage) };
    case "NetworkEffect":
      return { kind: "NetworkEffect", message: messageToJson(effect.message) };
    case "NetworkRetransmission":
      return {
        kind: "NetworkRetransmission",
        policy: { tag: "RetryNow" },
        messages: effect.messages.map(messageToJson),
      };
    case "OnChainEffect":
      return { kind: "OnChainEffect", postChainTx: postChainTxToJson(effect.postChainTx) };
  }
}

function requirementFailureToJson(failure: RequirementFailure): unknown {
  switch (failure.kind) {
    case "ReqSnNumberInvalid":
      return { tag: "ReqSnNumberInvalid", requestedSn: numJson(failure.requestedSn), lastSeenSn: numJson(failure.lastSeenSn) };
    case "ReqSvNumberInvalid":
      return { tag: "ReqSvNumberInvalid", requestedSv: numJson(failure.requestedSv), lastSeenSv: numJson(failure.lastSeenSv) };
    case "ReqSnNotLeader":
      return { tag: "ReqSnNotLeader", requestedSn: numJson(failure.requestedSn), leader: partyToJson(failure.leader) };
    case "ReqSnDecommitNotSettled":
      return { tag: "ReqSnDecommitNotSettled" };
    case "ReqSnCommitNotSettled":
      return { tag: "ReqSnCommitNotSettled" };
    case "ReqSnBothCommitAndDecommit":
      return {
        tag: "ReqSnBothCommitAndDecommit",
        depositTxId: hexBytes(failure.depositTxId),
        decommitTxId: hexBytes(failure.decommitTxId),
      };
    case "ReqSnDecommitNoOutputs":
      return { tag: "ReqSnDecommitNoOutputs", decommitTxId: hexBytes(failure.decommitTxId) };
    case "InvalidMultisignature":
      return {
        tag: "InvalidMultisignature",
        multisig: failure.multisig,
        vkeys: failure.vkeys.map((vk) => partyKeyOf(vk)),
      };
    case "SnapshotAlreadySigned":
      return {
        tag: "SnapshotAlreadySigned",
        knownSignatures: failure.knownSignatures.map(partyToJson),
        receivedSignature: partyToJson(failure.receivedSignature),
      };
    case "AckSnNumberInvalid":
      return { tag: "AckSnNumberInvalid", requestedSn: numJson(failure.requestedSn), lastSeenSn: numJson(failure.lastSeenSn) };
    case "SnapshotDoesNotApply":
      return {
        tag: "SnapshotDoesNotApply",
        requestedSn: numJson(failure.requestedSn),
        txid: hexBytes(failure.txid),
        error: validationErrorToJson(failure.error),
      };
    case "NoMatchingDeposit":
      return { tag: "NoMatchingDeposit" };
    case "RecoverBlockedByFinalizedCommit":
      return { tag: "RecoverBlockedByFinalizedCommit", depositTxId: hexBytes(failure.depositTxId) };
    case "ReqSnDepositBlockedByFinalizedCommit":
      return { tag: "ReqSnDepositBlockedByFinalizedCommit", depositTxId: hexBytes(failure.depositTxId) };
    case "ReqSnDepositOutputsHeld":
      return { tag: "ReqSnDepositOutputsHeld", depositTxId: hexBytes(failure.depositTxId) };
    case "RequestedDepositExpired":
      return { tag: "RequestedDepositExpired", depositTxId: hexBytes(failure.depositTxId) };
    case "RequestedDepositNotFoundLocally":
      return { tag: "RequestedDepositNotFoundLocally", depositTxId: hexBytes(failure.depositTxId) };
    case "ReqSnUTxOSetTooLarge":
      return { tag: "ReqSnUTxOSetTooLarge", utxoCount: failure.utxoCount, maxAllowed: failure.maxAllowed };
  }
}

function partyKeyOf(vk: unknown): string {
  if (typeof vk === "string") return vk;
  const party = vk as { vkey?: string; toVerificationKey?: () => { rawBytes?: () => Uint8Array } };
  if (party.vkey !== undefined) return party.vkey;
  if (typeof party.toVerificationKey === "function") {
    const raw = party.toVerificationKey().rawBytes?.();
    if (raw !== undefined) return bytesToHex(raw);
  }
  return String(vk);
}

function sideLoadFailureToJson(failure: SideLoadRequirementFailure): unknown {
  switch (failure.kind) {
    case "SideLoadInitialSnapshotMismatch":
      return { tag: "SideLoadInitialSnapshotMismatch" };
    case "SideLoadSnNumberInvalid":
      return { tag: "SideLoadSnNumberInvalid", requestedSn: numJson(failure.requestedSn), lastSeenSn: numJson(failure.lastSeenSn) };
    case "SideLoadSvNumberInvalid":
      return { tag: "SideLoadSvNumberInvalid", requestedSv: numJson(failure.requestedSv), lastSeenSv: numJson(failure.lastSeenSv) };
    case "SideLoadUTxOToCommitInvalid":
      return {
        tag: "SideLoadUTxOToCommitInvalid",
        requestedSc: failure.requestedSc === null ? null : utxoToJson(failure.requestedSc),
        lastSeenSc: failure.lastSeenSc === null ? null : utxoToJson(failure.lastSeenSc),
      };
    case "SideLoadDepositTxIdInvalid":
      return {
        tag: "SideLoadDepositTxIdInvalid",
        requestedDeposit: hexOrNull(failure.requestedDeposit),
        lastSeenDeposit: hexOrNull(failure.lastSeenDeposit),
      };
    case "SideLoadUTxOToDecommitInvalid":
      return {
        tag: "SideLoadUTxOToDecommitInvalid",
        requestedSd: failure.requestedSd === null ? null : utxoToJson(failure.requestedSd),
        lastSeenSd: failure.lastSeenSd === null ? null : utxoToJson(failure.lastSeenSd),
      };
    case "SideLoadInvalidMultisignature":
      return {
        tag: "SideLoadInvalidMultisignature",
        multisig: failure.multisig,
        vkeys: failure.vkeys.map(partyKeyOf),
      };
    case "SideLoadSnapshotTooLarge":
      return { tag: "SideLoadSnapshotTooLarge", utxoCount: failure.utxoCount, maxAllowed: failure.maxAllowed };
  }
}

function waitReasonToJson(reason: WaitReason): unknown {
  switch (reason.kind) {
    case "WaitOnNotApplicableTx":
      return { tag: "WaitOnNotApplicableTx", validationError: validationErrorToJson(reason.validationError) };
    case "WaitOnSnapshotNumber":
      return { tag: "WaitOnSnapshotNumber", waitingForNumber: numJson(reason.waitingForNumber) };
    case "WaitOnSnapshotVersion":
      return { tag: "WaitOnSnapshotVersion", waitingForVersion: numJson(reason.waitingForVersion) };
    case "WaitOnSeenSnapshot":
      return { tag: "WaitOnSeenSnapshot" };
    case "WaitOnTxs":
      return { tag: "WaitOnTxs", waitingForTxIds: txIdListToJson(reason.waitingForTxIds) };
    case "WaitOnContestationDeadline":
      return { tag: "WaitOnContestationDeadline" };
    case "WaitOnNotApplicableDecommitTx":
      return {
        tag: "WaitOnNotApplicableDecommitTx",
        notApplicableReason: decommitReasonToJson(reason.notApplicableReason),
      };
    case "WaitOnUnresolvedCommit":
      return { tag: "WaitOnUnresolvedCommit", commitUTxO: utxoToJson(reason.commitUTxO) };
    case "WaitOnUnresolvedDecommit":
      return { tag: "WaitOnUnresolvedDecommit", decommitTx: txToJson(reason.decommitTx) };
    case "WaitOnDepositObserved":
      return { tag: "WaitOnDepositObserved", depositTxId: hexBytes(reason.depositTxId) };
    case "WaitOnDepositActivation":
      return { tag: "WaitOnDepositActivation", depositTxId: hexBytes(reason.depositTxId) };
    case "WaitOnNodeInSync":
      return { tag: "WaitOnNodeInSync", currentSlot: numJson(reason.currentSlot) };
  }
}

function decommitReasonToJson(reason: DecommitInvalidReason): unknown {
  switch (reason.kind) {
    case "DecommitTxInvalid":
      return {
        tag: "DecommitTxInvalid",
        validationError: validationErrorToJson(reason.validationError),
      };
    case "DecommitAlreadyInFlight":
      return { tag: "DecommitAlreadyInFlight", otherDecommitTxId: hexBytes(reason.otherDecommitTxId) };
    case "DepositInFlight":
      return {
        tag: "DepositInFlight",
        depositTxId: hexBytes(reason.depositTxId),
        commitUTxO: utxoToJson(reason.commitUTxO),
      };
  }
}

function logicErrorToJson(error: LogicError): unknown {
  switch (error.kind) {
    case "UnhandledInput":
      return {
        tag: "UnhandledInput",
        inputKind: (error.input as Input).kind,
        currentHeadState: headStateSummary(error.currentHeadState as HeadState),
      };
    case "RequireFailed":
      return { tag: "RequireFailed", requirementFailure: requirementFailureToJson(error.requirementFailure) };
    case "AssertionFailed":
      return { tag: "AssertionFailed", message: error.message };
    case "NotOurHead":
      return {
        tag: "NotOurHead",
        ourHeadId: error.ourHeadId.toHex(),
        otherHeadId: error.otherHeadId.toHex(),
      };
    case "SideLoadSnapshotFailed":
      return {
        tag: "SideLoadSnapshotFailed",
        sideLoadRequirementFailure: sideLoadFailureToJson(error.sideLoadRequirementFailure),
      };
  }
}

export function outcomeToJson(outcome: Outcome): unknown {
  switch (outcome.kind) {
    case "Continue":
      return {
        outcome: "Continue",
        stateChanges: outcome.stateChanges.map(stateChangedToJson),
        effects: outcome.effects.map(effectToJson),
      };
    case "Wait":
      return {
        outcome: "Wait",
        reason: waitReasonToJson(outcome.reason),
        stateChanges: outcome.stateChanges.map(stateChangedToJson),
      };
    case "Error":
      return {
        outcome: "Error",
        error: logicErrorToJson(outcome.error),
      };
  }
}

export function traceStepToJson(step: TraceStep): unknown {
  switch (step.kind) {
    case "LedgerApplied":
      return { tag: "LedgerApplied", ok: step.ok };
    case "PrimitiveCalled":
      return { tag: "PrimitiveCalled", name: step.name };
    case "Changed":
      return { tag: "Changed", label: step.label };
    case "Emitted":
      return { tag: "Emitted", label: step.label };
    case "BooleanTraced":
      return { tag: "BooleanTraced", label: step.label, answer: step.answer };
    case "Finished":
      return { tag: "Finished" };
    case "Suspended":
      return { tag: "Suspended" };
    case "Rejected":
      return { tag: "Rejected" };
  }
}

export { validateReqSnProgram, isLeader, matchesSnapshotDecommitTx, producedUTxO };
export type { SnapshotRequest, VerificationError, RuleEnvironment, UtcTime, ChainStateAt, OnChainId };
