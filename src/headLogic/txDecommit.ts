/**
 * Slice 23 — HeadLogic L2 transactions + decommit rules, ledger application.
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0) using the pinned local checkout (slice research URLs
 * returned HTTP 404 on the trailing-backtick path):
 *   - Hydra/HeadLogic/Rules/Transactions.hs
 *   - Hydra/HeadLogic/Rules/Decommit.hs (re-exported admission below)
 *   - Hydra/HeadLogic/Rules/Client/Decommit.hs (re-exported client workflow)
 *   - Hydra/HeadLogic/Rules/Network/ReqTx.hs + ReqDec.hs (re-exported workflows)
 *   - Hydra/Ledger/Cardano.hs (applyTx -> ValidationError mapping)
 *
 * The ledger application is slice 11/12 `applyTx` (pure). A rejection maps to
 * the named rule code prefixed onto the ValidationError reason:
 *   `unknown_input: BadInputsUTxO: ...`
 * so rule cases ("invalid tx rejected with named error") are observable without
 * re-running the ledger.
 *
 * Purity: no IO imports (no node:fs, node:os, bun:*, etc.). `applyTx` itself
 * emits its own one-line `event=apply_tx` trace; this module stays pure.
 */
import {
  Hash32,
  TxOutRef,
  UTxO,
  type ConwayTxOut,
  type ConwayUTxO,
} from "@harmoniclabs/cardano-ledger-ts";
import { hexToBytes } from "../crypto/hydraKeys";
import {
  applyTx,
  decodeLedgerTx,
  type ApplyTxError,
  type ApplyTxOptions,
  type ApplyTxRule,
} from "../ledger/applyTx";
import type { HydraLedgerEnv } from "../ledger/params";
import type {
  HeadId,
  HeadParameters,
  Tx,
  TxId,
} from "../wire/headTypes";
import type { ConfirmedSnapshot } from "../wire/snapshot";
import {
  getSnapshot,
  settledUTxO,
  settlingDecommit,
  type CoordinatedHeadState,
} from "./state";
import {
  sortUTxO,
  validationError,
  type ChainSlot,
  type Effect,
  type HeadSeed,
  type LogicError,
  type StateChanged,
  type ValidationError,
  type WaitReason,
} from "./types";
import {
  changeLabel,
  checkDecommitCapacity,
  checkSnapshotCapacity,
  namesNoneOf,
  producedUTxO,
  progApplyTransaction,
  progChange,
  progEmit,
  progSuspend,
  progTrace,
  txIdOf,
  type ApplyOutcome,
  type ProgramGen,
  type TraceStep,
} from "./openSnapshot";
import type { SnapshotUTxO } from "../wire/snapshot";

// ---------------------------------------------------------------------------
// Ledger application (Hydra.Ledger.Cardano.applyTx -> InterpreterConfig)
// ---------------------------------------------------------------------------

/** Map an `applyTx` failure to the HeadLogic `ValidationError`, named by rule. */
export function applyTxValidationError(error: ApplyTxError): ValidationError {
  return validationError(`${error.rule}: ${error.message}`);
}

/** Convert a ledger `<txIdHex>#<index>` UTxO map to a sorted Head UTxO set. */
export function ledgerUtxoToSnapshot(utxo: ReadonlyMap<string, ConwayTxOut>): SnapshotUTxO {
  const entries: UTxO[] = [];
  for (const [key, out] of utxo) {
    const hashIndex = key.lastIndexOf("#");
    const txid = hashIndex < 0 ? key : key.slice(0, hashIndex);
    const index = hashIndex < 0 ? 0 : Number.parseInt(key.slice(hashIndex + 1), 10);
    entries.push(
      new UTxO({
        utxoRef: new TxOutRef({ id: new Hash32(hexToBytes(txid, "txId")), index }),
        resolved: out as unknown as UTxO["resolved"],
      }),
    );
  }
  return sortUTxO(entries);
}

export type LedgerTxApplyResult =
  | { readonly ok: true; readonly utxo: SnapshotUTxO; readonly rule: null }
  | {
      readonly ok: false;
      readonly utxo: SnapshotUTxO;
      readonly rule: ApplyTxRule;
      readonly error: ApplyTxError;
    };

/**
 * `Hydra.Ledger.Cardano.applyTx slot utxo tx`: apply one L2 transaction to a
 * Head UTxO set through slice 11/12 phase-1+2 rules. On rejection the input set
 * is returned unchanged (Haskell `Left`).
 */
export function applyLedgerTx(
  slot: ChainSlot,
  utxo: SnapshotUTxO,
  tx: Tx,
  env: HydraLedgerEnv,
  options: ApplyTxOptions = {},
): LedgerTxApplyResult {
  const decoded = decodeLedgerTx(tx);
  const result = applyTx(
    BigInt(slot),
    utxo as unknown as ReadonlyArray<ConwayUTxO>,
    decoded,
    env,
    options,
  );
  if (result.error === undefined) {
    return { ok: true, utxo: ledgerUtxoToSnapshot(result.utxo), rule: null };
  }
  return { ok: false, utxo: sortUTxO(utxo), rule: result.error.rule, error: result.error };
}

/** Interpreter `transactionApplication` backed by the real L2 ledger. */
export function ledgerTransactionApplication(
  env: HydraLedgerEnv,
  options: ApplyTxOptions = {},
): (slot: ChainSlot, utxo: SnapshotUTxO, tx: Tx) => ApplyOutcome {
  return (slot, utxo, tx) => {
    const result = applyLedgerTx(slot, utxo, tx, env, options);
    if (result.ok) return { ok: true, utxo: result.utxo };
    return { ok: false, error: applyTxValidationError(result.error) };
  };
}

// ---------------------------------------------------------------------------
// Transactions.hs — validateTransaction / checkTransactionOutputs /
// applyTransactionsProgram / pruneTransactions
// ---------------------------------------------------------------------------

/** A transaction admitted by the ledger after the output-collision check. */
export interface ValidatedTransaction {
  readonly tx: Tx;
  readonly after: SnapshotUTxO;
}

export type ValidationResult<A> =
  | { readonly ok: true; readonly value: A }
  | { readonly ok: false; readonly error: ValidationError };

/** `checkTransactionOutputs utxo tx`. */
export function checkTransactionOutputs(utxo: SnapshotUTxO, tx: Tx): ValidationError | null {
  if (namesNoneOf(producedUTxO(tx), utxo)) return null;
  return validationError("transaction creates an output the head already holds");
}

/** `validateTransaction decision slot before tx`. */
export function* validateTransaction(
  decision: string,
  slot: ChainSlot,
  before: SnapshotUTxO,
  tx: Tx,
): ProgramGen<ValidationResult<ValidatedTransaction>> {
  const collision = checkTransactionOutputs(before, tx);
  yield* progTrace(decision, collision === null);
  if (collision !== null) return { ok: false, error: collision };
  const applied = yield* progApplyTransaction(slot, before, tx);
  if (!applied.ok) return { ok: false, error: applied.error };
  return { ok: true, value: { tx, after: applied.utxo } };
}

/**
 * `applyTransactionsProgram slot utxo txs`: validate each snapshot member in
 * order against the running UTxO and stop at the first invalid transaction.
 */
export function* applyTransactionsProgram(
  slot: ChainSlot,
  utxo: SnapshotUTxO,
  txs: readonly Tx[],
): ProgramGen<
  | { readonly ok: true; readonly utxo: SnapshotUTxO }
  | { readonly ok: false; readonly tx: Tx; readonly error: ValidationError }
> {
  let current = utxo;
  for (const tx of txs) {
    const result = yield* validateTransaction("snapshot transaction outputs are fresh", slot, current, tx);
    if (!result.ok) return { ok: false, tx, error: result.error };
    current = result.value.after;
  }
  return { ok: true, utxo: current };
}

/**
 * `pruneTransactions limits slot commit decommit utxo txs`: keep transactions
 * that apply after every preceding retained transaction, whose outputs avoid
 * the carried deposit, and that fit both fanout alternatives.
 */
export function* pruneTransactions(
  limits: { readonly count: number },
  slot: ChainSlot,
  commit: SnapshotUTxO | null,
  decommit: SnapshotUTxO | null,
  utxo: SnapshotUTxO,
  txs: readonly Tx[],
): ProgramGen<readonly Tx[]> {
  const kept: Tx[] = [];
  let current = utxo;
  const carried = commit ?? [];
  for (const tx of txs) {
    const result = yield* applyTransactionsProgram(slot, current, [tx]);
    if (!result.ok) continue;
    const after = result.utxo;
    const disjoint = namesNoneOf(producedUTxO(tx), carried);
    yield* progTrace("pending transaction outputs avoid the carried deposit", disjoint);
    const fits = checkSnapshotCapacity(limits, after, commit, decommit).ok;
    yield* progTrace("pending transaction fits both fanout alternatives", fits);
    if (disjoint && fits) {
      kept.push(tx);
      current = after;
    }
  }
  return kept;
}

// ---------------------------------------------------------------------------
// PublishIncrementalEffects — decrement effect from a confirmed snapshot
// ---------------------------------------------------------------------------

export interface DecrementEffect {
  readonly change: StateChanged;
  readonly effect: Effect;
}

/**
 * AckSn `PublishIncrementalEffects` decrement branch: a confirmed snapshot that
 * carries `utxoToDecommit` while a decommit transaction is reserved emits
 * `DecommitApproved` + `OnChainEffect DecrementTx`. Returns null otherwise.
 */
export function decrementEffectFrom(
  headSeed: HeadSeed,
  headId: HeadId,
  headParameters: HeadParameters,
  decrementingSnapshot: ConfirmedSnapshot,
  decommitTx: Tx | null,
): DecrementEffect | null {
  if (decommitTx === null) return null;
  const utxoToDecommit = getSnapshot(decrementingSnapshot).utxoToDecommit;
  if (utxoToDecommit === null) return null;
  return {
    change: {
      kind: "DecommitApproved",
      headId,
      decommitTxId: txIdOf(decommitTx),
      utxoToDecommit,
    },
    effect: {
      kind: "OnChainEffect",
      postChainTx: {
        kind: "DecrementTx",
        headSeed,
        headId,
        headParameters,
        decrementingSnapshot,
      },
    },
  };
}

// ---------------------------------------------------------------------------
// Decommit admission helpers (Rules/Decommit.hs) bound to the ledger
// ---------------------------------------------------------------------------

export interface DecommitAdmissionOk {
  readonly ok: true;
  readonly tx: Tx;
  readonly after: SnapshotUTxO;
}

export interface DecommitAdmissionRefused {
  readonly ok: false;
  readonly failure: {
    readonly kind: "NotApplicable" | "Invalid";
    readonly reason:
      | { readonly kind: "DecommitTxInvalid"; readonly localUTxO: SnapshotUTxO; readonly validationError: ValidationError }
      | { readonly kind: "DecommitAlreadyInFlight"; readonly otherDecommitTxId: TxId }
      | { readonly kind: "DepositInFlight"; readonly depositTxId: TxId; readonly commitUTxO: SnapshotUTxO };
  };
}

export type DecommitAdmissionResult = DecommitAdmissionOk | DecommitAdmissionRefused;

/**
 * `Rules/Decommit.hs` admission workflow against `localUTxO` with the real
 * ledger: CheckPending -> ApplyLedger -> CheckOutputs -> CheckCapacity.
 * `settledConfirmed` = `settledUTxO state.version (getSnapshot state.confirmedSnapshot)`.
 */
export function* validateDecommit(
  limits: { readonly count: number },
  slot: ChainSlot,
  chs: CoordinatedHeadState,
  tx: Tx,
): ProgramGen<DecommitAdmissionResult> {
  const settledConfirmed = settledUTxO(chs.version, getSnapshot(chs.confirmedSnapshot));
  const txInvalid = (error: ValidationError) => ({
    kind: "DecommitTxInvalid" as const,
    localUTxO: chs.localUTxO,
    validationError: error,
  });

  // CheckPending ------------------------------------------------------------
  if (chs.decommitTx !== null) {
    yield* progTrace("no decommit is in flight", false);
    return {
      ok: false,
      failure: {
        kind: "NotApplicable",
        reason: { kind: "DecommitAlreadyInFlight", otherDecommitTxId: txIdOf(chs.decommitTx) },
      },
    };
  }
  if (settlingDecommit(chs.version, chs.confirmedSnapshot)) {
    yield* progTrace("no decommit is in flight", false);
    return {
      ok: false,
      failure: {
        kind: "NotApplicable",
        reason: txInvalid(validationError("confirmed decommit awaits settlement")),
      },
    };
  }
  yield* progTrace("no decommit is in flight", true);

  // ApplyLedger -------------------------------------------------------------
  const applied = yield* progApplyTransaction(slot, chs.localUTxO, tx);
  if (!applied.ok) {
    return {
      ok: false,
      failure: { kind: "NotApplicable", reason: txInvalid(applied.error) },
    };
  }
  const after = applied.utxo;

  // CheckOutputs ------------------------------------------------------------
  const produces = producedUTxO(tx).length > 0;
  yield* progTrace("decommit produces outputs", produces);
  if (!produces) {
    return {
      ok: false,
      failure: { kind: "Invalid", reason: txInvalid(validationError("decommit transaction has no outputs")) },
    };
  }

  // CheckCapacity -----------------------------------------------------------
  const capacityError = checkDecommitCapacity(limits, after, settledConfirmed, tx);
  yield* progTrace("decommit fits local and confirmed capacity", capacityError === null);
  if (capacityError !== null) {
    return {
      ok: false,
      failure: { kind: "Invalid", reason: txInvalid(capacityError) },
    };
  }
  return { ok: true, tx, after };
}

// ---------------------------------------------------------------------------
// Program evaluation for transaction/decommit rules (no signing/IO)
// ---------------------------------------------------------------------------

export interface TxProgramEvaluation<A> {
  readonly result: A | undefined;
  readonly trace: readonly TraceStep[];
  readonly changes: readonly StateChanged[];
  readonly effects: readonly Effect[];
  readonly wait: WaitReason | null;
  readonly error: LogicError | null;
  readonly suspended: boolean;
  readonly rejected: boolean;
}

/**
 * Drive a Transactions.hs / Decommit.hs `Program` with a transaction
 * application only. Mirrors `Hydra.HeadLogic.Interpreter.evaluateProgram`:
 * Suspend / Reject stop and keep the collected changes/effects (Interpreter
 * returns early from the loop; later effects are discarded).
 */
export function evaluateTxProgram<A>(
  apply: (slot: ChainSlot, utxo: SnapshotUTxO, tx: Tx) => ApplyOutcome,
  program: ProgramGen<A>,
): TxProgramEvaluation<A> {
  const changes: StateChanged[] = [];
  const effects: Effect[] = [];
  const trace: TraceStep[] = [];
  let step = program.next();
  while (!step.done) {
    const instruction = step.value;
    switch (instruction.kind) {
      case "ApplyTransaction": {
        const outcome = apply(instruction.slot, instruction.utxo, instruction.tx);
        trace.push({ kind: "LedgerApplied", ok: outcome.ok });
        step = program.next(outcome);
        break;
      }
      case "TraceBoolean": {
        trace.push({
          kind: "BooleanTraced",
          label: instruction.label,
          answer: instruction.answer,
        });
        step = program.next(instruction.answer);
        break;
      }
      case "Change": {
        changes.push(instruction.event);
        trace.push({ kind: "Changed", label: changeLabel(instruction.event) });
        step = program.next(undefined);
        break;
      }
      case "Emit": {
        effects.push(instruction.effect);
        trace.push({ kind: "Emitted", label: "effect" });
        step = program.next(undefined);
        break;
      }
      case "Suspend": {
        return {
          result: undefined,
          trace: [...trace, { kind: "Suspended" }],
          changes,
          effects,
          wait: instruction.reason,
          error: null,
          suspended: true,
          rejected: false,
        };
      }
      case "Reject": {
        return {
          result: undefined,
          trace: [...trace, { kind: "Rejected" }],
          changes: [],
          effects: [],
          wait: null,
          error: instruction.error,
          suspended: false,
          rejected: true,
        };
      }
      case "SignSnapshot":
      case "VerifySnapshot":
        throw new Error(`evaluateTxProgram: unexpected ${instruction.kind} in transaction rules`);
    }
  }
  return {
    result: step.value as A,
    trace: [...trace, { kind: "Finished" }],
    changes,
    effects,
    wait: null,
    error: null,
    suspended: false,
    rejected: false,
  };
}

// Re-exports of the ported decommit/tx workflows (Rules/Decommit.hs,
// Rules/Client/Decommit.hs, Rules/Network/{ReqTx,ReqDec}.hs live in openSnapshot).
export {
  validateAdmission as validateDecommitAdmission,
  clientDecommitWorkflow,
  reqDecWorkflow,
  reqTxWorkflow,
} from "./openSnapshot";
