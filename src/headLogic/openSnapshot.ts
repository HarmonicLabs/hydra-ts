/**
 * Slice 22 — HeadLogic open / commit / snapshot rules.
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0), pure functions only (no IO import):
 *
 * - Hydra/HeadLogic/Rules/Coordinated.hs        (stage, sendSnapshot, broadcastSnapshot)
 * - Hydra/HeadLogic/Rules/Network/ReqTx.hs      (ReqTxTopology + workflow)
 * - Hydra/HeadLogic/Rules/Network/ReqSn.hs      (ReqSn validation + workflow)
 * - Hydra/HeadLogic/Rules/Network/AckSn.hs      (AckTopology + workflow)
 * - Hydra/HeadLogic/Rules/Network/ReqDec.hs     (ReqDecTopology + workflow)
 * - Hydra/HeadLogic/Rules/Decommit.hs           (Admission workflow)
 * - Hydra/HeadLogic/Snapshot/Verification.hs    (candidate + multisignature verification)
 * - Hydra/HeadLogic/Snapshot/Candidate.hs, Cached.hs
 * - Hydra/HeadLogic/Snapshot/Request.hs         (leader, request context, buildRequest)
 * - Hydra/HeadLogic/Snapshot/Capacity.hs, Settlement.hs
 * - Hydra/HeadLogic/State/Coordinated/Snapshots/Topology.hs
 * - Hydra/HeadLogic/State/Coordinated/Snapshots/State.hs (accept / record / confirm)
 * - Hydra/HeadLogic/State/Coordinated/Transactions.hs (staging side effects)
 * - Hydra/HeadLogic/Program.hs / Interpreter.hs (the generator instruction runtime)
 * - Hydra/HeadLogic/Workflow.hs, Hydra/HeadLogic/Trace.hs
 *
 * The Haskell `Program tx a` free monad is modelled as a generator yielding
 * `Instruction` values; `runProgram`/`traceProgram` live in interpreter.ts and
 * are the only consumers of the generator. Rules stay pure: signing, ledger
 * application and multisignature verification are instructions answered by an
 * `InterpreterConfig`.
 */
import { UTxO, TxOutRef, Hash32 } from "@harmoniclabs/cardano-ledger-ts";
import {
  Accumulator,
  AccumulatorTooLarge,
  accumulatorSize,
  applyUTxODelta,
} from "../accumulator/accumulator";
import type { CRS } from "../accumulator/crs";
import {
  Party,
  bytesToHex,
  hexToBytes,
  verifyHydraSignature,
  compareParties,
} from "../crypto/hydraKeys";
import { getSignableRepresentation } from "../crypto/snapshotSignature";
import { decodeLedgerTx } from "../ledger/applyTx";
import { utxoToElement } from "../accumulator/element";
import { collectInputKeys, utxoRefKey } from "../ledger/rules/utxo";
import type {
  HeadId,
  HeadParameters,
  MultiSignature,
  Signature,
  SnapshotNumber,
  SnapshotVersion,
  Tx,
  TxId,
} from "../wire/headTypes";
import {
  snapshot as mkSnapshot,
  type ConfirmedSnapshot,
  type Snapshot,
  type SnapshotUTxO,
} from "../wire/snapshot";
import type { Message } from "../wire/messages";
import {
  getSnapshot,
  seenSnapshotNumber,
  snapshotInFlight,
  settledUTxO,
  settlingDecommit,
  finalizedDepositTxId,
  retainConfirmedSettlement,
  emptySignatories,
  type CachedSnapshot,
  type SeenSnapshot,
  type Signatories,
  type CoordinatedHeadState,
  type OpenState,
  type HeadState,
  type ClosedState,
  type PartialFanoutState,
  sameOutputs,
} from "./state";
import {
  utxoUnion,
  utxoWithoutUTxO,
  utxoKey,
  sortUTxO,
  validationError,
  type LogicError,
  type RequirementFailure,
  type StateChanged,
  type Effect,
  type WaitReason,
  type Outcome,
  type ValidationError,
  type UtcTime,
  type DecommitInvalidReason,
  type Deposit,
  type PendingDeposits,
  type ChainSlot,
  type ChainStateAt,
  type ChainPointTime,
  type PostChainTx,
  type SideLoadRequirementFailure,
  type OnChainId,
  type OnChainFanoutDatum,
  type HeadSeed,
} from "./types";

// Re-exported types used by interpreter.ts and tests.
export type { Snapshot, SnapshotUTxO };
export { emptySignatories };

// ---------------------------------------------------------------------------
// RuleEnvironment (Hydra.HeadLogic.Rules.Environment + Node.Environment)
// ---------------------------------------------------------------------------

export interface RuleEnvironment {
  readonly snapshotLimits: { readonly count: number };
  readonly party: Party;
  readonly otherParties: readonly Party[];
  readonly participants: readonly OnChainId[];
  readonly contestationPeriod: bigint;
  readonly depositPeriod: bigint;
  readonly configuredPeers: string;
}

/** `headParametersFor env`: parties are `party : otherParties` (order matters). */
export function headParametersFor(env: RuleEnvironment): HeadParameters {
  return {
    contestationPeriod: env.contestationPeriod,
    depositPeriod: env.depositPeriod,
    parties: [env.party, ...env.otherParties],
  };
}

// ---------------------------------------------------------------------------
// Pure transaction / UTxO algebra (Hydra.Tx.IsTx + Hydra.Ledger.Cardano)
// ---------------------------------------------------------------------------

const DECODED_CACHE = new WeakMap<Uint8Array, ReturnType<typeof decodeLedgerTx>>();

function decodedTx(tx: Tx): ReturnType<typeof decodeLedgerTx> {
  const hit = DECODED_CACHE.get(tx);
  if (hit !== undefined) return hit;
  const decoded = decodeLedgerTx(tx);
  DECODED_CACHE.set(tx, decoded);
  return decoded;
}

export function txIdHex(tx: Tx): string {
  return decodedTx(tx).txId;
}

export function txIdOf(tx: Tx): Uint8Array {
  return hexToBytes(txIdHex(tx), "txId");
}

/** `utxoFromTx tx` on a structurally valid Conway tx (real TxOutRef keys). */
export function producedUTxO(tx: Tx): UTxO[] {
  const decoded = decodedTx(tx);
  const id = hexToBytes(decoded.txId, "txId");
  const body = decoded.body as unknown as { outputs?: readonly unknown[] };
  const outputs = body.outputs ?? [];
  const result: UTxO[] = [];
  for (let index = 0; index < outputs.length; index += 1) {
    const resolved = outputs[index];
    if (resolved === undefined) continue;
    result.push(
      new UTxO({
        utxoRef: new TxOutRef({ id: new Hash32(id), index }),
        resolved: resolved as unknown as UTxO["resolved"],
      }),
    );
  }
  return result;
}

/** `txInputsAvailable tx utxo`: every spent, collateral and reference input resolves. */
export function inputsAvailable(tx: Tx, utxo: SnapshotUTxO): boolean {
  const keys = new Set<string>();
  for (const entry of utxo) keys.add(utxoKey(entry));
  const required = collectInputKeys(decodedTx(tx).body).all;
  for (const key of required) if (!keys.has(key)) return false;
  return true;
}

/** `withoutTxInputs tx utxo`: remove the inputs a transaction spends (and only those). */
export function withoutTxInputs(tx: Tx, utxo: SnapshotUTxO): SnapshotUTxO {
  const spent = new Set(collectInputKeys(decodedTx(tx).body).spent);
  return sortUTxO(utxo.filter((entry) => !spent.has(utxoKey(entry))));
}

/** `applyTxTo tx utxo = withoutTxInputs tx utxo <> utxoFromTx tx`. */
export function applyTxTo(tx: Tx, utxo: SnapshotUTxO): SnapshotUTxO {
  return utxoUnion(withoutTxInputs(tx, utxo), producedUTxO(tx));
}

/** `namesNoneOf deposited utxo` — no output reference of `deposited` is held by `utxo`. */
export function namesNoneOf(deposited: SnapshotUTxO, utxo: SnapshotUTxO): boolean {
  const keys = new Set<string>();
  for (const entry of utxo) keys.add(utxoKey(entry));
  for (const entry of deposited) if (keys.has(utxoKey(entry))) return false;
  return true;
}

export function utxoSetEqual(a: SnapshotUTxO, b: SnapshotUTxO): boolean {
  if (a.length !== b.length) return false;
  const sa = sortUTxO(a);
  const sb = sortUTxO(b);
  for (let i = 0; i < sa.length; i += 1) {
    const ea = sa[i]!;
    const eb = sb[i]!;
    if (utxoKey(ea) !== utxoKey(eb)) return false;
    const elemA = utxoToElement(ea.resolved);
    const elemB = utxoToElement(eb.resolved);
    if (bytesToHex(elemA) !== bytesToHex(elemB)) return false;
  }
  return true;
}

/** `combinedUTxO a b c` — left-biased map union of the three UTxO sets. */
export function combinedUTxO(
  a: SnapshotUTxO,
  b: SnapshotUTxO | null,
  c: SnapshotUTxO | null,
): SnapshotUTxO {
  return utxoUnion(a, b ?? [], c ?? []);
}

// ---------------------------------------------------------------------------
// Accumulator advance + capacity (Hydra.HeadLogic.Cardano + Snapshot.Capacity)
// ---------------------------------------------------------------------------

export interface Commitments {
  readonly accumulator: Accumulator;
  readonly appliedAccumulator: Accumulator;
}

/**
 * `advanceCommitments previous after commit decommit`:
 * the snapshot's signed accumulators are the previous accumulator moved by the
 * new UTxO sets (union with pending commit / decommit outputs).
 */
export function advanceCommitments(
  previous: Snapshot,
  after: SnapshotUTxO,
  commit: SnapshotUTxO | null,
  decommit: SnapshotUTxO | null,
): Commitments {
  const accumulator = applyUTxODelta(
    previous.accumulator,
    combinedUTxO(previous.utxo, null, previous.utxoToDecommit),
    combinedUTxO(after, null, decommit),
  );
  const appliedAccumulator =
    commit === null && decommit === null
      ? accumulator
      : applyUTxODelta(
          previous.appliedAccumulator,
          combinedUTxO(previous.utxo, previous.utxoToCommit, null),
          combinedUTxO(after, commit, null),
        );
  return { accumulator, appliedAccumulator };
}

export function checkCommitmentCapacity(
  limits: { readonly count: number },
  accumulator: Accumulator,
): { readonly ok: true } | { readonly ok: false; readonly error: AccumulatorTooLarge } {
  const size = accumulatorSize(accumulator);
  if (size > limits.count) {
    return { ok: false, error: new AccumulatorTooLarge(size, limits.count) };
  }
  return { ok: true };
}

/** `checkSnapshotCapacity limits active commit decommit`. */
export function checkSnapshotCapacity(
  limits: { readonly count: number },
  active: SnapshotUTxO,
  commit: SnapshotUTxO | null,
  decommit: SnapshotUTxO | null,
): { readonly ok: true } | { readonly ok: false; readonly error: AccumulatorTooLarge } {
  if (commit === null && decommit === null) {
    if (active.length > limits.count) {
      return { ok: false, error: new AccumulatorTooLarge(active.length, limits.count) };
    }
    return { ok: true };
  }
  const settled = combinedUTxO(active, null, decommit);
  if (settled.length > limits.count) {
    return { ok: false, error: new AccumulatorTooLarge(settled.length, limits.count) };
  }
  const applied = combinedUTxO(active, commit, null);
  if (applied.length > limits.count) {
    return { ok: false, error: new AccumulatorTooLarge(applied.length, limits.count) };
  }
  return { ok: true };
}

/** `checkDecommitCapacity limits validatedLocalAfter confirmed tx`. */
export function checkDecommitCapacity(
  limits: { readonly count: number },
  validatedLocalAfter: SnapshotUTxO,
  confirmed: SnapshotUTxO,
  tx: Tx,
): ValidationError | null {
  const first = checkSnapshotCapacity(limits, validatedLocalAfter, null, null);
  if (!first.ok) return capacityError(first.error);
  const next = checkSnapshotCapacity(limits, applyTxTo(tx, confirmed), null, null);
  if (!next.ok) return capacityError(next.error);
  return null;

  function capacityError(err: AccumulatorTooLarge): ValidationError {
    return validationError(
      `decommit exceeds the head's accumulator capacity: ${err.utxoCount} outputs (maximum ${err.maxAllowed})`,
    );
  }
}

// ---------------------------------------------------------------------------
// Leader + snapshot phase topology
// ---------------------------------------------------------------------------

export type SnapshotPhase = "AwaitingRequest" | "RequestSent" | "CollectingSignatures";

export const snapshotTopology: Readonly<Record<SnapshotPhase, readonly SnapshotPhase[]>> = {
  AwaitingRequest: ["RequestSent", "CollectingSignatures"],
  RequestSent: ["AwaitingRequest", "CollectingSignatures"],
  CollectingSignatures: ["AwaitingRequest"],
};

export function allowedSnapshotTransition(from: SnapshotPhase, to: SnapshotPhase): boolean {
  return snapshotTopology[from].includes(to);
}

export function snapshotPhaseOfSeen(seen: SeenSnapshot): SnapshotPhase {
  switch (seen.kind) {
    case "NoSeenSnapshot":
    case "LastSeenSnapshot":
      return "AwaitingRequest";
    case "RequestedSnapshot":
    case "AwaitingSnapshotTransactions":
      return "RequestSent";
    case "SeenSnapshot":
      return "CollectingSignatures";
  }
}

export function snapshotPhaseOf(chs: CoordinatedHeadState): SnapshotPhase {
  return snapshotPhaseOfSeen(chs.seenSnapshot);
}

/** `isLeader HeadParameters{parties} p sn` — party at `(sn - 1) mod |parties|`. */
export function isLeader(parameters: HeadParameters, party: Party, sn: SnapshotNumber): boolean {
  const n = parameters.parties.length;
  if (n === 0) return false;
  const index = parameters.parties.findIndex((p) => p.vkey === party.vkey);
  if (index < 0) return false;
  const m = BigInt(n);
  const rotated = (((sn - 1n) % m) + m) % m;
  return rotated === BigInt(index);
}

// ---------------------------------------------------------------------------
// Snapshot candidate + verification (Verification.hs, Candidate.hs, Cached.hs)
// ---------------------------------------------------------------------------

export interface Candidate {
  readonly snapshot: Snapshot;
  readonly parties: readonly Party[];
}

export interface VerifiedSnapshot {
  readonly snapshot: Snapshot;
  readonly signatures: MultiSignature;
  readonly verifiedKeys: readonly Party[];
}

export interface VerifiedCandidate {
  readonly candidate: Candidate;
  readonly evidence: VerifiedSnapshot;
}

export type VerificationError =
  | { readonly kind: "InvalidSignatures"; readonly vkeys: readonly Party[] }
  | { readonly kind: "SignatureCountMismatch" };

export type VerifyOutcome =
  | { readonly ok: true }
  | { readonly ok: false; readonly error: VerificationError };

export function partiesEqual(a: readonly Party[], b: readonly Party[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i]!.vkey !== b[i]!.vkey) return false;
  return true;
}

/** `Cached.closeSnapshot`: whether the snapshot confirms the transaction id. */
export function confirmsTransaction(snapshot: Snapshot, txId: TxId): boolean {
  const idHex = bytesToHex(txId);
  return snapshot.confirmed.some((tx) => txIdHex(tx) === idHex);
}

export function candidateFromSeen(headId: HeadId, seen: SeenSnapshot, parties: readonly Party[]): Candidate | null {
  if (seen.kind !== "SeenSnapshot") return null;
  if (!seen.cachedSnapshot.snapshot.headId.equals(headId)) return null;
  return { snapshot: seen.cachedSnapshot.snapshot, parties };
}

/** `sameCandidate expected supplied` (headId, version, number, parties, signing bytes). */
export function sameCandidate(expected: Candidate, supplied: Candidate, crs: CRS): boolean {
  const a = expected.snapshot;
  const b = supplied.snapshot;
  return (
    a.headId.equals(b.headId) &&
    a.version === b.version &&
    a.number === b.number &&
    partiesEqual(expected.parties, supplied.parties) &&
    bytesToHex(getSignableRepresentation(a, crs)) === bytesToHex(getSignableRepresentation(b, crs))
  );
}

/** `show` for `MultiSignature` as Haskell derives it (`HydraMultiSignature {multiSignature = [...]}`). */
export function showMultiSignature(multi: MultiSignature): string {
  const sigs = multi.signatures.map((sig) => `HydraSignature "${bytesToHex(sig)}"`).join(",");
  return `HydraMultiSignature {multiSignature = [${sigs}]}`;
}

/** `verifyMultiSignatureBytes` over party verification keys, in order. */
export function verifyMultiSignatureBytes(
  vkeys: readonly Party[],
  multi: MultiSignature,
  bytes: Uint8Array,
): VerifyOutcome {
  if (vkeys.length !== multi.signatures.length) {
    return { ok: false, error: { kind: "SignatureCountMismatch" } };
  }
  const failures: Party[] = [];
  for (let i = 0; i < vkeys.length; i += 1) {
    const vk = vkeys[i]!;
    const signature = multi.signatures[i]!;
    if (!verifyHydraSignature(vk.toVerificationKey(), signature, bytes)) failures.push(vk);
  }
  if (failures.length > 0) {
    return { ok: false, error: { kind: "InvalidSignatures", vkeys: failures } };
  }
  return { ok: true };
}

/** `verificationError parties signatures failure` → `RequireFailed InvalidMultisignature`. */
export function verificationFailure(
  parties: readonly Party[],
  signatures: MultiSignature,
  failure: VerificationError,
): RequirementFailure {
  const vkeys =
    failure.kind === "InvalidSignatures" ? [...failure.vkeys] : [...parties];
  return {
    kind: "InvalidMultisignature",
    multisig: showMultiSignature(signatures),
    vkeys,
  };
}

export function verifiedFor(
  expectedHead: HeadId,
  expectedKeys: readonly Party[],
  evidence: VerifiedSnapshot,
): boolean {
  return (
    evidence.snapshot.headId.equals(expectedHead) &&
    partiesEqual(evidence.verifiedKeys, expectedKeys)
  );
}

export function verifySignedSnapshot(
  vkeys: readonly Party[],
  snapshot: Snapshot,
  signatures: MultiSignature,
  crs: CRS,
): { readonly ok: true; readonly evidence: VerifiedSnapshot } | { readonly ok: false; readonly error: VerificationError } {
  const bytes = getSignableRepresentation(snapshot, crs);
  const result = verifyMultiSignatureBytes(vkeys, signatures, bytes);
  if (!result.ok) return result;
  return {
    ok: true,
    evidence: { snapshot, signatures, verifiedKeys: vkeys },
  };
}

/** `verifyCandidate candidate signatures` → `Either (LogicError tx) (VerifiedCandidate tx)`. */
export function verifyCandidate(
  candidate: Candidate,
  signatures: MultiSignature,
  crs: CRS,
): { readonly ok: true; readonly verified: VerifiedCandidate } | { readonly ok: false; readonly error: LogicError } {
  const bytes = getSignableRepresentation(candidate.snapshot, crs);
  const result = verifyMultiSignatureBytes(candidate.parties, signatures, bytes);
  if (!result.ok) {
    return {
      ok: false,
      error: {
        kind: "RequireFailed",
        requirementFailure: verificationFailure(candidate.parties, signatures, result.error),
      },
    };
  }
  return {
    ok: true,
    verified: {
      candidate,
      evidence: { snapshot: candidate.snapshot, signatures, verifiedKeys: candidate.parties },
    },
  };
}

/** `verifySeenSnapshot parties seen signatures`: null means suspend WaitOnSeenSnapshot. */
export function verifySeenSnapshot(
  parties: readonly Party[],
  seen: SeenSnapshot,
  signatures: MultiSignature,
  crs: CRS,
):
  | { readonly kind: "WaitOnSeenSnapshot" }
  | { readonly kind: "Ok"; readonly evidence: VerifiedSnapshot }
  | { readonly kind: "Error"; readonly error: LogicError } {
  if (seen.kind !== "SeenSnapshot") return { kind: "WaitOnSeenSnapshot" };
  const result = verifySignedSnapshot(parties, seen.cachedSnapshot.snapshot, signatures, crs);
  if (!result.ok) {
    return {
      kind: "Error",
      error: {
        kind: "RequireFailed",
        requirementFailure: verificationFailure(parties, signatures, result.error),
      },
    };
  }
  return { kind: "Ok", evidence: result.evidence };
}

/** `assembleCertificate` / `aggregateInOrder`: signatures ordered by `parties`. */
export function assembleCertificate(
  signatures: ReadonlyMap<string, Signature>,
  parties: readonly Party[],
): MultiSignature {
  const ordered: Signature[] = [];
  for (const party of parties) {
    const sig = signatures.get(party.vkey);
    if (sig !== undefined) ordered.push(sig);
  }
  return { signatures: ordered };
}

export function partyMapKeysSorted(signatories: Signatories): Party[] {
  return [...signatories.keys()].map((vkey) => new Party(vkey)).sort(compareParties);
}

// ---------------------------------------------------------------------------
// Request context / snapshot request selection (Snapshot/Request.hs)
// ---------------------------------------------------------------------------

export const maxTxsPerSnapshot = 4000;

export type DecommitStatus =
  | { readonly kind: "NoDecommit" }
  | { readonly kind: "AwaitingInputs"; readonly tx: Tx }
  | { readonly kind: "ReadyToDecommit"; readonly tx: Tx }
  | { readonly kind: "CarryDecommit"; readonly tx: Tx };

export type SettlingCommit =
  | { readonly kind: "ContinueCommit"; readonly depositTxId: TxId; readonly deposit: Deposit }
  | { readonly kind: "DropCommit" };

export interface RequestContext {
  readonly contextVersion: SnapshotVersion;
  readonly contextSnapshot: Snapshot;
  readonly contextTransactions: readonly Tx[];
  readonly contextDeposits: PendingDeposits;
  readonly contextSelectedDeposit: TxId | null;
  readonly contextDecommit: DecommitStatus;
  readonly contextSettlingCommit: SettlingCommit | null;
}

export interface SnapshotRequest {
  readonly selectedHeadId: HeadId;
  readonly selectedVersion: SnapshotVersion;
  readonly selectedNumber: SnapshotNumber;
  readonly selectedTransactions: readonly Tx[];
  readonly selectedDecommit: Tx | null;
  readonly selectedDeposit: TxId | null;
}

function depositKey(txId: TxId): string {
  return bytesToHex(txId);
}

export function existingDeposit(
  pendingDeposits: PendingDeposits,
  currentDeposit: TxId | null,
): { readonly depositTxId: TxId; readonly deposit: Deposit } | null {
  if (currentDeposit === null) return null;
  const deposit = pendingDeposits.get(depositKey(currentDeposit));
  if (deposit === undefined) return null;
  if (deposit.status === "Expired") return null;
  return { depositTxId: currentDeposit, deposit };
}

export function nextActiveDepositId(
  absorbableHere: (deposited: SnapshotUTxO) => boolean,
  deposits: PendingDeposits,
): TxId | null {
  let best: { key: string; created: UtcTime } | null = null;
  for (const [key, deposit] of deposits) {
    if (deposit.deposited.length === 0) continue;
    if (deposit.status !== "Active") continue;
    if (!absorbableHere(deposit.deposited)) continue;
    if (best === null || utcBefore(deposit.created, best.created)) {
      best = { key, created: deposit.created };
    }
  }
  return best === null ? null : hexToBytes(best.key, "depositTxId");
}

function utcBefore(a: UtcTime, b: UtcTime): boolean {
  if (a.year !== b.year) return a.year < b.year;
  if (a.dayOfYear !== b.dayOfYear) return a.dayOfYear < b.dayOfYear;
  return a.picos < b.picos;
}

export function selectNextDeposit(
  absorbableHere: (deposited: SnapshotUTxO) => boolean,
  pendingDeposits: PendingDeposits,
  currentDepositTxId: TxId | null,
  mDecommitTx: Tx | null,
): TxId | null {
  const tracked = existingDeposit(pendingDeposits, currentDepositTxId);
  if (tracked !== null && tracked.deposit.deposited.length > 0 && absorbableHere(tracked.deposit.deposited)) {
    return tracked.depositTxId;
  }
  if (mDecommitTx !== null) return null;
  return nextActiveDepositId(absorbableHere, pendingDeposits);
}

export function decommitStatus(
  headVersion: SnapshotVersion,
  prev: Snapshot,
  tx: Tx | null,
): DecommitStatus {
  if (tx === null) return { kind: "NoDecommit" };
  const outputs = producedUTxO(tx);
  if (headVersion === prev.version && prev.utxoToDecommit !== null && utxoSetEqual(prev.utxoToDecommit, outputs)) {
    return { kind: "CarryDecommit", tx };
  }
  if (inputsAvailable(tx, settledUTxO(headVersion, prev))) {
    return { kind: "ReadyToDecommit", tx };
  }
  return { kind: "AwaitingInputs", tx };
}

export function pendingDecommitTx(status: DecommitStatus): Tx | null {
  switch (status.kind) {
    case "NoDecommit":
      return null;
    case "AwaitingInputs":
    case "ReadyToDecommit":
    case "CarryDecommit":
      return status.tx;
  }
}

export function settlingCommitAtPeriod(
  depositPeriod: bigint,
  version: SnapshotVersion,
  chainTime: UtcTime,
  pendingDeposits: PendingDeposits,
  prev: Snapshot,
): SettlingCommit | null {
  if (version !== prev.version || prev.utxoToCommit === null) return null;
  if (prev.depositTxId !== null) {
    const deposit = pendingDeposits.get(depositKey(prev.depositTxId));
    if (deposit !== undefined) {
      // chainTime <= addUTCTime (toNominalDiffTime depositPeriod) deadline
      if (utcEpochPicos(chainTime) <= utcEpochPicos(deposit.deadline) + depositPeriod) {
        return {
          kind: "ContinueCommit",
          depositTxId: prev.depositTxId,
          deposit,
        };
      }
    }
  }
  return { kind: "DropCommit" };
}

/** Seconds since 1970-01-01 (UTC dayOfYear is 1-based) as exact picoseconds. */
function utcEpochPicos(time: UtcTime): bigint {
  const days = daysFromCivilNumber(Number(time.year), 1, 1) + Number(time.dayOfYear) - 1;
  return BigInt(days) * 86_400_000_000_000_000n + time.picos;
}

function daysFromCivilNumber(y0: number, m: number, d: number): number {
  const y = m <= 2 ? y0 - 1 : y0;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const mp = m + (m > 2 ? -3 : 9);
  const doy = Math.floor((153 * mp + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

function currentRequestContext(
  depositPeriod: bigint,
  now: UtcTime,
  deposits: PendingDeposits,
  chs: CoordinatedHeadState,
): RequestContext {
  const prev = getSnapshot(chs.confirmedSnapshot);
  const base: RequestContext = {
    contextVersion: chs.version,
    contextSnapshot: prev,
    contextTransactions: [...chs.localTxs],
    contextDeposits: deposits,
    contextSelectedDeposit: chs.currentDepositTxId,
    contextDecommit: decommitStatus(chs.version, prev, chs.decommitTx),
    contextSettlingCommit: null,
  };
  return {
    ...base,
    contextSettlingCommit: settlingCommitAtPeriod(depositPeriod, chs.version, now, deposits, prev),
  };
}

function absorbable(utxo: SnapshotUTxO, txs: readonly Tx[], deposited: SnapshotUTxO): boolean {
  const created: SnapshotUTxO = txs.flatMap((tx) => producedUTxO(tx));
  return namesNoneOf(deposited, utxo) && namesNoneOf(deposited, created);
}

/**
 * `buildSnapshotRequest limits version previous localTxs deposits selected decommit settling`
 * → `{ request, useful }` (or null when no request is admissible).
 */
export function buildRequest(
  limits: { readonly count: number },
  ctx: RequestContext,
): { readonly request: SnapshotRequest; readonly useful: boolean } | null {
  const {
    contextVersion: version,
    contextSnapshot: prev,
    contextTransactions: localTxs,
    contextDeposits: pendingDeposits,
    contextSelectedDeposit: currentDepositTxId,
    contextDecommit: decommit,
    contextSettlingCommit: settling,
  } = ctx;
  const utxo = settledUTxO(version, prev);
  const candidates = localTxs.slice(0, maxTxsPerSnapshot);
  const hasPending = candidates.length > 0;

  if (version === prev.version && prev.utxoToDecommit !== null) {
    if (decommit.kind === "CarryDecommit" && matchesSnapshotDecommitTx(prev, decommit.tx)) {
      return build(null, decommit.tx, hasPending);
    }
    return null;
  }
  if (settling !== null) {
    if (settling.kind === "ContinueCommit") {
      return build(
        { depositTxId: settling.depositTxId, deposited: settling.deposit.deposited },
        null,
        hasPending,
      );
    }
    return withoutDeposit();
  }
  const canAbsorb = (deposited: SnapshotUTxO): boolean => {
    if (!absorbable(utxo, candidates, deposited)) return false;
    const ordinary = requestable(utxo, null, null);
    return checkSnapshotCapacity(limits, ordinary.after, deposited, null).ok;
  };
  const selected = selectNextDeposit(
    canAbsorb,
    pendingDeposits,
    currentDepositTxId,
    pendingDecommitTx(decommit),
  );
  if (selected !== null) {
    const deposit = pendingDeposits.get(depositKey(selected));
    if (deposit !== undefined) {
      const ordinary = requestable(utxo, null, null);
      return {
        request: makeRequest(ordinary.txs, null, selected),
        useful: true,
      };
    }
  }
  return withoutDeposit();

  function withoutDeposit(): { request: SnapshotRequest; useful: boolean } | null {
    switch (decommit.kind) {
      case "ReadyToDecommit":
        return build(null, decommit.tx, true);
      case "CarryDecommit":
        return build(null, decommit.tx, hasPending);
      default:
        return build(null, null, hasPending);
    }
  }

  function build(
    commit: { depositTxId: TxId; deposited: SnapshotUTxO } | null,
    decommitTx: Tx | null,
    useful: boolean,
  ): { request: SnapshotRequest; useful: boolean } | null {
    const commitUTxO = commit === null ? null : commit.deposited;
    const decommitUTxO = decommitTx === null ? null : producedUTxO(decommitTx);
    const active =
      decommitTx === null
        ? utxo
        : utxoWithoutUTxO(applyTxTo(decommitTx, utxo), producedUTxO(decommitTx));
    if (!checkSnapshotCapacity(limits, active, commitUTxO, decommitUTxO).ok) return null;
    const requested = requestable(active, commitUTxO, decommitUTxO);
    return {
      request: makeRequest(requested.txs, decommitTx, commit === null ? null : commit.depositTxId),
      useful,
    };
  }

  function makeRequest(
    txs: readonly Tx[],
    decommitTx: Tx | null,
    depositTxId: TxId | null,
  ): SnapshotRequest {
    return {
      selectedHeadId: prev.headId,
      selectedVersion: version,
      selectedNumber: prev.number + 1n,
      selectedTransactions: txs,
      selectedDecommit: decommitTx,
      selectedDeposit: depositTxId,
    };
  }

  function requestable(
    active: SnapshotUTxO,
    commit: SnapshotUTxO | null,
    decommitUTxO: SnapshotUTxO | null,
  ): { txs: readonly Tx[]; after: SnapshotUTxO } {
    const held = utxoUnion(utxo, commit ?? []);
    const txs: Tx[] = [];
    let u = active;
    for (const tx of candidates) {
      if (!namesNoneOf(producedUTxO(tx), held)) break;
      const next = applyTxTo(tx, u);
      if (!checkSnapshotCapacity(limits, next, commit, decommitUTxO).ok) break;
      txs.push(tx);
      u = next;
      const rest = candidates.slice(txs.length);
      if (rest.length === 0) break;
    }
    return { txs, after: u };
  }
}

/** `chainedRequest limits context` = usefulRequest (buildRequest limits context). */
export function chainedRequest(
  limits: { readonly count: number },
  ctx: RequestContext,
): SnapshotRequest | null {
  const built = buildRequest(limits, ctx);
  if (built === null || !built.useful) return null;
  return built.request;
}

export function requestMessage(request: SnapshotRequest): Message {
  return {
    kind: "ReqSn",
    snapshotVersion: request.selectedVersion,
    snapshotNumber: request.selectedNumber,
    transactionIds: request.selectedTransactions.map((tx) => txIdOf(tx)),
    decommitTx: request.selectedDecommit,
    depositTxId: request.selectedDeposit,
  };
}

export function requestMatches(
  headId: HeadId,
  version: SnapshotVersion,
  prev: Snapshot,
  request: SnapshotRequest,
): boolean {
  return (
    request.selectedHeadId.equals(headId) &&
    request.selectedVersion === version &&
    request.selectedNumber === prev.number + 1n &&
    (version !== prev.version ||
      prev.utxoToDecommit === null ||
      (request.selectedDeposit === null &&
        (request.selectedDecommit !== null ? matchesSnapshotDecommitTx(prev, request.selectedDecommit) : false)))
  );
}

export function matchesSnapshotDecommitTx(snap: Snapshot, tx: Tx): boolean {
  const outputs = producedUTxO(tx);
  if (outputs.length === 0) return false;
  if (snap.utxoToDecommit === null) return false;
  return utxoSetEqual(outputs, snap.utxoToDecommit);
}

// ---------------------------------------------------------------------------
// Program instruction runtime (Hydra.HeadLogic.Program)
// ---------------------------------------------------------------------------

export type Instruction =
  | { readonly kind: "Change"; readonly event: StateChanged }
  | { readonly kind: "Emit"; readonly effect: Effect }
  | { readonly kind: "TraceBoolean"; readonly label: string; readonly answer: boolean }
  | {
      readonly kind: "ApplyTransaction";
      readonly slot: ChainSlot;
      readonly utxo: SnapshotUTxO;
      readonly tx: Tx;
    }
  | { readonly kind: "SignSnapshot"; readonly snapshot: Snapshot }
  | {
      readonly kind: "VerifySnapshot";
      readonly vkeys: readonly Party[];
      readonly signatures: MultiSignature;
      readonly bytes: Uint8Array;
    }
  | { readonly kind: "Suspend"; readonly reason: WaitReason }
  | { readonly kind: "Reject"; readonly error: LogicError };

export type ProgramGen<T> = Generator<Instruction, T, any>;

export type TraceStep =
  | { readonly kind: "LedgerApplied"; readonly ok: boolean }
  | { readonly kind: "PrimitiveCalled"; readonly name: string }
  | { readonly kind: "Changed"; readonly label: string }
  | { readonly kind: "Emitted"; readonly label: string }
  | { readonly kind: "BooleanTraced"; readonly label: string; readonly answer: boolean }
  | { readonly kind: "Finished" }
  | { readonly kind: "Suspended" }
  | { readonly kind: "Rejected" };

export type ApplyOutcome =
  | { readonly ok: true; readonly utxo: SnapshotUTxO }
  | { readonly ok: false; readonly error: ValidationError };

export function* progChange(event: StateChanged): ProgramGen<void> {
  yield { kind: "Change", event };
}

export function* progEmit(effect: Effect): ProgramGen<void> {
  yield { kind: "Emit", effect };
}

export function* progTrace(label: string, answer: boolean): ProgramGen<boolean> {
  return (yield { kind: "TraceBoolean", label, answer }) as boolean;
}

export function* progApplyTransaction(
  slot: ChainSlot,
  utxo: SnapshotUTxO,
  tx: Tx,
): ProgramGen<ApplyOutcome> {
  return (yield { kind: "ApplyTransaction", slot, utxo, tx }) as ApplyOutcome;
}

export function* progSignSnapshot(snapshot: Snapshot): ProgramGen<Signature> {
  return (yield { kind: "SignSnapshot", snapshot }) as Signature;
}

export function* progVerifySnapshot(
  vkeys: readonly Party[],
  signatures: MultiSignature,
  bytes: Uint8Array,
): ProgramGen<VerifyOutcome> {
  return (yield { kind: "VerifySnapshot", vkeys, signatures, bytes }) as VerifyOutcome;
}

export function* progSuspend<T>(reason: WaitReason): ProgramGen<T> {
  yield { kind: "Suspend", reason };
  return undefined as unknown as T;
}

export function* progReject<T>(error: LogicError): ProgramGen<T> {
  yield { kind: "Reject", error };
  return undefined as unknown as T;
}

export function requireFailed(requirementFailure: RequirementFailure): LogicError {
  return { kind: "RequireFailed", requirementFailure };
}

export function assertionFailed(message: string): LogicError {
  return { kind: "AssertionFailed", message };
}

/** `Trace.changeLabel`. */
export function changeLabel(event: StateChanged): string {
  switch (event.kind) {
    case "TransactionReceived":
      return "transaction received";
    case "TransactionAppliedToLocalUTxO":
      return "transaction applied to local state";
    case "SnapshotTransactionsRequested":
      return "snapshot transactions requested";
    case "SnapshotRequestDecided":
      return "snapshot request decided";
    case "SnapshotRequested":
      return "snapshot requested";
    case "PartySignedSnapshot":
      return "party signed snapshot";
    case "SnapshotConfirmed":
      return "snapshot confirmed";
    case "CommitApproved":
      return "commit approved";
    case "DecommitApproved":
      return "decommit approved";
    case "TxInvalid":
      return "tx invalid";
    case "HeadOpened":
      return "head opened";
    case "IgnoredHeadInitializing":
      return "ignored head initializing";
    case "LocalStateCleared":
      return "local state cleared";
    case "DepositRecorded":
      return "deposit recorded";
    case "DepositActivated":
      return "deposit activated";
    case "DepositExpired":
      return "deposit expired";
    case "DepositRecovered":
      return "deposit recovered";
    case "CommitFinalized":
      return "commit finalized";
    case "DecommitRecorded":
      return "decommit recorded";
    case "DecommitInvalid":
      return "decommit invalid";
    case "DecommitFinalized":
      return "decrement finalized";
    case "HeadClosed":
      return "head closed";
    case "HeadContested":
      return "head contested";
    case "HeadIsReadyToFanout":
      return "head is ready to fanout";
    case "HeadFanoutInitiated":
      return "head fanout initiated";
    case "HeadPartialFanoutSelected":
      return "partial fanout selected";
    case "HeadPartialFannedOut":
      return "head partially fanned out";
    case "HeadFannedOut":
      return "head fanned out";
    case "HeadFanoutReverted":
      return "head fanout reverted";
    case "TickObserved":
      return "tick observed";
    case "ChainRolledBack":
      return "chain rolled back";
    case "NodeSynced":
      return "node in sync";
    case "NodeUnsynced":
      return "node out of sync";
    case "Checkpoint":
      return "checkpoint restored";
    case "NetworkConnected":
      return "network connected";
    case "NetworkDisconnected":
      return "network disconnected";
    case "NetworkVersionMismatch":
      return "network version mismatch";
    case "NetworkClusterIDMismatch":
      return "network cluster ID mismatch";
    case "NetworkBroadcastStalled":
      return "network broadcast stalled";
    case "NetworkBroadcastResumed":
      return "network broadcast resumed";
    case "PeerConnected":
      return "peer connected";
    case "PeerDisconnected":
      return "peer disconnected";
  }
}

/** `Trace.effectLabel`. */
export function effectLabel(effect: Effect): string {
  switch (effect.kind) {
    case "NetworkEffect":
      switch (effect.message.kind) {
        case "AckSn":
          return "broadcast AckSn";
        case "ReqSn":
          return "broadcast ReqSn";
        case "ReqTx":
          return "broadcast ReqTx";
        case "ReqDec":
          return "broadcast ReqDec";
      }
      break;
    case "NetworkRetransmission":
      return "retransmit snapshot messages";
    case "ClientEffect":
      return "client effect";
    case "OnChainEffect":
      switch (effect.postChainTx.kind) {
        case "InitTx":
          return "post init";
        case "CloseTx":
          return "post close";
        case "ContestTx":
          return "post contest";
        case "IncrementTx":
          return "post increment";
        case "DecrementTx":
          return "post decrement";
        case "RecoverTx":
          return "post recovery";
        case "FanoutTx":
          return "post full fanout";
        case "PartialFanoutTx":
          return "post partial fanout";
        case "FinalPartialFanoutTx":
          return "post final fanout";
      }
      break;
  }
  return "effect";
}

// ---------------------------------------------------------------------------
// Snapshot coordination staging (State/Coordinated/Snapshots/State.hs +
// State/Coordinated/Transactions.hs) — pure state transition helpers.
// ---------------------------------------------------------------------------

export interface StageResult {
  readonly chs: CoordinatedHeadState;
  readonly events: readonly StateChanged[];
  readonly refusal?: string;
}

function stageReceiveTransaction(chs: CoordinatedHeadState, tx: Tx): StageResult {
  const id = txIdHex(tx);
  const next = new Map(chs.allTxs);
  next.set(id, tx);
  return {
    chs: { ...chs, allTxs: next },
    events: [{ kind: "TransactionReceived", tx }],
  };
}

function stageApplyValidatedTransaction(
  headId: HeadId,
  chs: CoordinatedHeadState,
  tx: Tx,
  after: SnapshotUTxO,
): StageResult {
  return {
    chs: {
      ...chs,
      localUTxO: sortUTxO(after),
      localTxs: [...chs.localTxs, tx],
    },
    events: [{ kind: "TransactionAppliedToLocalUTxO", headId, tx }],
  };
}

function stageMarkTransactionInvalid(
  headId: HeadId,
  chs: CoordinatedHeadState,
  utxo: SnapshotUTxO,
  tx: Tx,
  err: ValidationError,
): StageResult {
  const id = txIdHex(tx);
  const awaited =
    chs.seenSnapshot.kind === "AwaitingSnapshotTransactions" &&
    chs.seenSnapshot.transactionIds.some((txId) => bytesToHex(txId) === id);
  if (chs.localTxs.some((t) => txIdHex(t) === id) || awaited) {
    return { chs, events: [] };
  }
  const next = new Map(chs.allTxs);
  next.delete(id);
  return {
    chs: { ...chs, allTxs: next },
    events: [{ kind: "TxInvalid", headId, utxo, transaction: tx, validationError: err }],
  };
}

function stageRecordPendingDecommit(
  headId: HeadId,
  chs: CoordinatedHeadState,
  tx: Tx,
): StageResult {
  const outputs = producedUTxO(tx);
  const nextLocal = utxoWithoutUTxO(applyTxTo(tx, chs.localUTxO), outputs);
  return {
    chs: { ...chs, localUTxO: sortUTxO(nextLocal), decommitTx: tx },
    events: [{ kind: "DecommitRecorded", headId, decommitTx: tx }],
  };
}

function stageAwaitSnapshotTransactions(
  chs: CoordinatedHeadState,
  snapshotNumber: SnapshotNumber,
  transactionIds: readonly TxId[],
): StageResult {
  const oldSeen = chs.seenSnapshot;
  const lastSeen = seenSnapshotNumber(oldSeen);
  const nextSeen: SeenSnapshot = {
    kind: "AwaitingSnapshotTransactions",
    lastSeen,
    requested: snapshotNumber,
    transactionIds: [...transactionIds],
  };
  let nextAll = new Map(chs.allTxs);
  if (oldSeen.kind === "AwaitingSnapshotTransactions") {
    const applied = new Set(chs.localTxs.map((tx) => txIdHex(tx)));
    const newIds = new Set(transactionIds.map((id) => bytesToHex(id)));
    for (const retained of oldSeen.transactionIds) {
      const key = bytesToHex(retained);
      if (!newIds.has(key) && !applied.has(key)) nextAll.delete(key);
    }
  }
  return {
    chs: { ...chs, allTxs: nextAll, seenSnapshot: nextSeen },
    events: [
      {
        kind: "SnapshotTransactionsRequested",
        snapshotNumber,
        transactionIds: [...transactionIds],
      },
    ],
  };
}

function stageRequestSnapshot(
  headId: HeadId,
  chs: CoordinatedHeadState,
  version: SnapshotVersion,
  previous: Snapshot,
  request: SnapshotRequest,
): StageResult | null {
  const seen = chs.seenSnapshot;
  if (seen.kind !== "NoSeenSnapshot" && seen.kind !== "LastSeenSnapshot") return null;
  if (!requestMatches(headId, version, previous, request)) return null;
  const lastSeen = seenSnapshotNumber(seen);
  return {
    chs: {
      ...chs,
      seenSnapshot: {
        kind: "RequestedSnapshot",
        lastSeen,
        requested: request.selectedNumber,
      },
    },
    events: [{ kind: "SnapshotRequestDecided", snapshotNumber: request.selectedNumber }],
  };
}

function nextRoundOk(
  headId: HeadId,
  chs: CoordinatedHeadState,
  snapshot: Snapshot,
): boolean {
  const previous = getSnapshot(chs.confirmedSnapshot);
  return (
    snapshot.headId.equals(headId) &&
    snapshot.version === chs.version &&
    snapshot.number === previous.number + 1n &&
    seenSnapshotNumber(chs.seenSnapshot) === previous.number
  );
}

function stageAcceptSnapshot(
  headId: HeadId,
  parties: readonly Party[],
  chs: CoordinatedHeadState,
  snap: Snapshot,
  txs: readonly Tx[],
): StageResult | null {
  const seen = chs.seenSnapshot;
  if (seen.kind === "SeenSnapshot") return null;
  if (!nextRoundOk(headId, chs, snap)) return null;
  if (seen.kind === "RequestedSnapshot" || seen.kind === "AwaitingSnapshotTransactions") {
    if (snap.number !== seen.requested) return null;
  }
  // Rebuild local ledger from the settled snapshot plus the requested txs.
  let rebuilt = settledUTxO(chs.version, snap);
  for (const tx of txs) rebuilt = applyTxTo(tx, rebuilt);
  const reserved = chs.decommitTx;
  const nextLocal = reserved === null ? rebuilt : withoutTxInputs(reserved, rebuilt);
  const keptTxIds = new Set(txs.map((tx) => txIdHex(tx)));
  const nextAll = new Map<string, Tx>();
  const retainedPayload =
    snap.utxoToDecommit !== null
      ? [...chs.allTxs.values()].filter((tx) => matchesSnapshotDecommitTx(snap, tx))
      : [];
  if (snap.utxoToDecommit !== null) {
    for (const tx of retainedPayload) nextAll.set(txIdHex(tx), tx);
  }
  for (const tx of txs) nextAll.set(txIdHex(tx), tx);
  void keptTxIds;
  const nextSeen: SeenSnapshot = {
    kind: "SeenSnapshot",
    cachedSnapshot: { kind: "CachedSnapshot", snapshot: snap },
    signatories: emptySignatories(),
  };
  return {
    chs: {
      ...chs,
      localUTxO: sortUTxO(nextLocal),
      localTxs: [...txs],
      allTxs: nextAll,
      seenSnapshot: nextSeen,
      currentDepositTxId: snap.depositTxId,
    },
    events: [
      {
        kind: "SnapshotRequested",
        requestedSnapshot: snap,
        newLocalTxs: [...txs],
        newCurrentDepositTxId: snap.depositTxId,
      },
    ],
  };
}

function stageRecordSignature(
  headId: HeadId,
  parties: readonly Party[],
  chs: CoordinatedHeadState,
  sender: Party,
  signature: Signature,
  crs: CRS,
): StageResult | null {
  const seen = chs.seenSnapshot;
  if (seen.kind !== "SeenSnapshot") return null;
  const owned: Candidate = {
    snapshot: seen.cachedSnapshot.snapshot,
    parties,
  };
  void headId;
  const existing = seen.signatories.get(sender.vkey);
  if (existing !== undefined && bytesToHex(existing) !== bytesToHex(signature)) return null;
  if (!parties.some((p) => p.vkey === sender.vkey)) return null;
  const nextSignatories = new Map<string, Signature>(seen.signatories);
  nextSignatories.set(sender.vkey, signature);
  void owned;
  void crs;
  return {
    chs: {
      ...chs,
      seenSnapshot: { ...seen, signatories: nextSignatories },
    },
    events: [
      {
        kind: "PartySignedSnapshot",
        snapshotNumber: seen.cachedSnapshot.snapshot.number,
        party: sender,
        signature,
      },
    ],
  };
}

function stageConfirmSnapshot(
  headId: HeadId,
  parties: readonly Party[],
  chainSlot: ChainSlot,
  chs: CoordinatedHeadState,
  verified: VerifiedCandidate,
  crs: CRS,
): StageResult | null {
  const seen = chs.seenSnapshot;
  if (seen.kind !== "SeenSnapshot") return null;
  const owned: Candidate = {
    snapshot: seen.cachedSnapshot.snapshot,
    parties,
  };
  if (!sameCandidate(owned, verified.candidate, crs)) return null;
  if (!verifiedFor(headId, parties, verified.evidence)) return null;
  const snap = verified.evidence.snapshot;
  const signatures = verified.evidence.signatures;
  const signed: ConfirmedSnapshot = { kind: "ConfirmedSnapshot", snapshot: snap, signatures };
  const finalizedCommit =
    snap.utxoToCommit !== null && snap.depositTxId !== null
      ? retainConfirmedSettlement(chainSlot, chs.version, signed, true, chs.finalizedCommit)
      : retainConfirmedSettlement(chainSlot, chs.version, signed, false, chs.finalizedCommit);
  const finalizedDecommit =
    snap.utxoToDecommit !== null
      ? retainConfirmedSettlement(chainSlot, chs.version, signed, true, chs.finalizedDecommit)
      : retainConfirmedSettlement(chainSlot, chs.version, signed, false, chs.finalizedDecommit);
  return {
    chs: {
      ...chs,
      confirmedSnapshot: signed,
      seenSnapshot: { kind: "LastSeenSnapshot", lastSeen: snap.number },
      finalizedCommit,
      finalizedDecommit,
    },
    events: [
      {
        kind: "SnapshotConfirmed",
        headId,
        snapshot: null,
        signatures,
      },
    ],
  };
}

// ---------------------------------------------------------------------------
// ReqTx workflow (Rules/Network/ReqTx.hs)
// ---------------------------------------------------------------------------

export type ReqTxStage =
  | "CheckDuplicate"
  | "CheckOutputs"
  | "CheckDeposits"
  | "SelectSnapshot"
  | "RetryOrInvalidate"
  | "Finished";

export const reqTxTopology: Readonly<Record<ReqTxStage, readonly ReqTxStage[]>> = {
  CheckDuplicate: ["CheckOutputs", "Finished"],
  CheckOutputs: ["CheckDeposits", "RetryOrInvalidate"],
  CheckDeposits: ["SelectSnapshot", "RetryOrInvalidate"],
  SelectSnapshot: ["Finished"],
  RetryOrInvalidate: ["Finished"],
  Finished: [],
};

export interface ReqTxArgs {
  readonly env: RuleEnvironment;
  readonly chainPointTime: ChainPointTime;
  readonly openState: OpenState;
  readonly ttl: bigint;
  readonly pendingDeposits: PendingDeposits;
  readonly transaction: Tx;
  readonly crs: CRS;
}

function checkTransactionOutputs(utxo: SnapshotUTxO, tx: Tx): ValidationError | null {
  if (namesNoneOf(producedUTxO(tx), utxo)) return null;
  return validationError("transaction creates an output the head already holds");
}

function depositsInPlay(
  pendingDeposits: PendingDeposits,
  settling: SettlingCommit | null,
): SnapshotUTxO {
  const out: UTxO[] = [];
  for (const deposit of pendingDeposits.values()) {
    if (deposit.status !== "Expired") out.push(...deposit.deposited);
  }
  if (settling !== null && settling.kind === "ContinueCommit") {
    out.push(...settling.deposit.deposited);
  }
  return sortUTxO(out);
}

export function* reqTxWorkflow(args: ReqTxArgs): ProgramGen<void> {
  const { env, chainPointTime, ttl, pendingDeposits, transaction } = args;
  const os = args.openState;
  const headId = os.headId;
  const parameters = os.parameters;
  let chs = os.coordinatedHeadState;
  const previous = getSnapshot(chs.confirmedSnapshot);
  const txKey = txIdHex(transaction);

  // --- CheckDuplicate -----------------------------------------------------
  const inputsSpent = !inputsAvailable(transaction, chs.localUTxO);
  const seen0 = chs.seenSnapshot;
  if (
    inputsSpent &&
    seen0.kind === "SeenSnapshot" &&
    confirmsTransaction(seen0.cachedSnapshot.snapshot, txIdOf(transaction))
  ) {
    yield* progTrace("transaction belongs to the retained candidate", true);
    return;
  }
  if (inputsSpent && previous.confirmed.some((t) => txIdHex(t) === txKey)) {
    yield* progTrace("transaction is already confirmed", true);
    return;
  }
  if (
    seen0.kind === "SeenSnapshot" &&
    seen0.cachedSnapshot.snapshot.utxoToDecommit !== null
  ) {
    const known = chs.allTxs.get(txKey);
    if (known !== undefined && matchesSnapshotDecommitTx(seen0.cachedSnapshot.snapshot, known)) {
      yield* progTrace("transaction is retained by the candidate decommit", true);
      return;
    }
  }
  if (chs.allTxs.has(txKey) && chs.localTxs.some((t) => txIdHex(t) === txKey)) {
    yield* progTrace("transaction is already applied locally", true);
    return;
  }
  yield* progTrace("transaction is already applied locally", false);
  // Staging.stage (Coordinated.start openState) $ Coordinated.receiveTransaction transaction
  const received = stageReceiveTransaction(chs, transaction);
  chs = received.chs;
  for (const ev of received.events) yield* progChange(ev);

  // --- OutputCheck --------------------------------------------------------
  const collision = checkTransactionOutputs(chs.localUTxO, transaction);
  yield* progTrace("outputs do not collide with the local UTxO", collision === null);
  let retryErr: ValidationError | null = null;
  if (collision !== null) {
    retryErr = collision;
  } else {
    const applied = yield* progApplyTransaction(chainPointTime.currentSlot, chs.localUTxO, transaction);
    if (!applied.ok) {
      retryErr = applied.error;
    } else {
      // --- DepositCheck ---------------------------------------------------
      const settling = settlingCommitAtPeriod(
        env.depositPeriod,
        chs.version,
        chainPointTime.currentChainTime,
        pendingDeposits,
        previous,
      );
      const named = depositsInPlay(pendingDeposits, settling);
      const noCollision = namesNoneOf(producedUTxO(transaction), named);
      yield* progTrace("outputs do not collide with pending deposits", noCollision);
      if (!noCollision) {
        retryErr = validationError("transaction creates an output a pending deposit names");
      } else {
        const appliedStage = stageApplyValidatedTransaction(headId, chs, transaction, applied.utxo);
        chs = appliedStage.chs;
        for (const ev of appliedStage.events) yield* progChange(ev);

        // --- SelectSnapshot ------------------------------------------------
        const noSnapshot = !snapshotInFlight(chs.seenSnapshot);
        yield* progTrace("no snapshot is in flight", noSnapshot);
        if (noSnapshot) {
          const leader = isLeader(parameters, env.party, previous.number + 1n);
          yield* progTrace("this party leads the next snapshot", leader);
          if (leader) {
            const context = currentRequestContext(
              env.depositPeriod,
              chainPointTime.currentChainTime,
              pendingDeposits,
              chs,
            );
            const request = chainedRequest(env.snapshotLimits, context);
            if (request === null) {
              yield* progTrace("snapshot request has useful work", false);
            } else {
              yield* progTrace("snapshot request has useful work", true);
              const accepted = stageRequestSnapshot(headId, chs, chs.version, previous, request);
              if (accepted !== null) {
                chs = accepted.chs;
                for (const ev of accepted.events) yield* progChange(ev);
                yield* progEmit({ kind: "NetworkEffect", message: requestMessage(request) });
              }
            }
          }
        }
        return;
      }
    }
  }

  // --- RetryOrInvalidate ---------------------------------------------------
  const canRetry = ttl > 0n;
  yield* progTrace("retry budget remains", canRetry);
  if (canRetry) {
    yield* progSuspend<void>({
      kind: "WaitOnNotApplicableTx",
      validationError: retryErr ?? validationError("transaction not applicable"),
    });
    return;
  }
  const marked = stageMarkTransactionInvalid(
    headId,
    chs,
    chs.localUTxO,
    transaction,
    retryErr ?? validationError("transaction not applicable"),
  );
  for (const ev of marked.events) yield* progChange(ev);
}

// ---------------------------------------------------------------------------
// Transactions helpers (Rules/Transactions.hs)
// ---------------------------------------------------------------------------

export interface ValidatedTransaction {
  readonly tx: Tx;
  readonly after: SnapshotUTxO;
}

function* validateTransaction(
  label: string,
  slot: ChainSlot,
  before: SnapshotUTxO,
  tx: Tx,
): ProgramGen<{ readonly ok: true; readonly validated: ValidatedTransaction } | { readonly ok: false; readonly error: ValidationError }> {
  const collision = checkTransactionOutputs(before, tx);
  yield* progTrace(label, collision === null);
  if (collision !== null) return { ok: false, error: collision };
  const applied = yield* progApplyTransaction(slot, before, tx);
  if (!applied.ok) return { ok: false, error: applied.error };
  return { ok: true, validated: { tx, after: applied.utxo } };
}

export function* applyTransactionsProgram(
  slot: ChainSlot,
  utxo: SnapshotUTxO,
  txs: readonly Tx[],
): ProgramGen<{ readonly ok: true; readonly utxo: SnapshotUTxO } | { readonly ok: false; readonly tx: Tx; readonly error: ValidationError }> {
  let u = utxo;
  for (const tx of txs) {
    const result = yield* validateTransaction("snapshot transaction outputs are fresh", slot, u, tx);
    if (!result.ok) return { ok: false, tx, error: result.error };
    u = result.validated.after;
  }
  return { ok: true, utxo: u };
}

function* pruneTransactions(
  limits: { readonly count: number },
  slot: ChainSlot,
  commit: SnapshotUTxO | null,
  decommit: SnapshotUTxO | null,
  base: SnapshotUTxO,
  localTxs: readonly Tx[],
): ProgramGen<readonly Tx[]> {
  const out: Tx[] = [];
  let utxo = base;
  for (const tx of localTxs) {
    const result = yield* applyTransactionsProgram(slot, utxo, [tx]);
    if (!result.ok) continue;
    const after = result.utxo;
    const disjoint = namesNoneOf(producedUTxO(tx), commit ?? []);
    yield* progTrace("pending transaction outputs avoid the carried deposit", disjoint);
    const fits = checkSnapshotCapacity(limits, after, commit, decommit).ok;
    yield* progTrace("pending transaction fits both fanout alternatives", fits);
    if (disjoint && fits) {
      out.push(tx);
      utxo = after;
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// ReqSn validation + workflow (Rules/Network/ReqSn.hs)
// ---------------------------------------------------------------------------

export class SnapshotAdmissionError extends Error {
  constructor(readonly reason: string) {
    super(reason);
    this.name = "SnapshotAdmissionError";
  }
}

export type PendingAction =
  | { readonly kind: "NoPendingAction" }
  | { readonly kind: "PendingCommit"; readonly depositTxId: TxId; readonly deposited: SnapshotUTxO }
  | { readonly kind: "PendingDecommit"; readonly utxoToDecommit: SnapshotUTxO };

export function pendingActionFields(pending: PendingAction): {
  readonly utxoToCommit: SnapshotUTxO | null;
  readonly depositTxId: TxId | null;
  readonly utxoToDecommit: SnapshotUTxO | null;
} {
  switch (pending.kind) {
    case "NoPendingAction":
      return { utxoToCommit: null, depositTxId: null, utxoToDecommit: null };
    case "PendingCommit":
      return {
        utxoToCommit: pending.deposited,
        depositTxId: pending.depositTxId,
        utxoToDecommit: null,
      };
    case "PendingDecommit":
      return {
        utxoToCommit: null,
        depositTxId: null,
        utxoToDecommit: pending.utxoToDecommit,
      };
  }
}

export type ReqSnStage = "ValidateRequest" | "SignAndAcknowledge" | "PruneLocalTransactions" | "Finished";

export const reqSnTopology: Readonly<Record<ReqSnStage, readonly ReqSnStage[]>> = {
  ValidateRequest: ["SignAndAcknowledge", "Finished"],
  SignAndAcknowledge: ["PruneLocalTransactions"],
  PruneLocalTransactions: ["Finished"],
  Finished: [],
};

export type ReqSnValidationStage =
  | "CheckRequest"
  | "ResolveDecommit"
  | "ResolveDeposit"
  | "ResolveTransactions"
  | "ApplyTransactions"
  | "BuildSnapshot"
  | "Validated";

export const reqSnValidationTopology: Readonly<Record<ReqSnValidationStage, readonly ReqSnValidationStage[]>> = {
  CheckRequest: ["ResolveDecommit"],
  ResolveDecommit: ["ResolveDeposit"],
  ResolveDeposit: ["ResolveTransactions"],
  ResolveTransactions: ["ApplyTransactions"],
  ApplyTransactions: ["BuildSnapshot"],
  BuildSnapshot: ["Validated"],
  Validated: [],
};

export interface ReqSnArgs {
  readonly env: RuleEnvironment;
  readonly pendingDeposits: PendingDeposits;
  readonly chainPointTime: ChainPointTime;
  readonly openState: OpenState;
  readonly ttl: bigint;
  readonly sender: Party;
  readonly snapshotVersion: SnapshotVersion;
  readonly snapshotNumber: SnapshotNumber;
  readonly transactionIds: readonly TxId[];
  readonly decommitTx: Tx | null;
  readonly depositTxId: TxId | null;
  readonly crs: CRS;
  readonly withPinRequest?: boolean;
}

interface ReqSnLocals {
  readonly env: RuleEnvironment;
  readonly pendingDeposits: PendingDeposits;
  readonly chainPointTime: ChainPointTime;
  readonly openState: OpenState;
  readonly ttl: bigint;
  readonly sender: Party;
  readonly snapshotVersion: SnapshotVersion;
  readonly snapshotNumber: SnapshotNumber;
  readonly transactionIds: readonly TxId[];
  readonly decommitTx: Tx | null;
  readonly depositTxId: TxId | null;
  readonly crs: CRS;
  readonly previous: Snapshot;
  readonly chs: CoordinatedHeadState;
  readonly withPinRequest: boolean;
}

function* resolveTransactions(
  locals: ReqSnLocals,
): ProgramGen<readonly Tx[]> {
  const { transactionIds, chs } = locals;
  const missing: TxId[] = [];
  for (const id of transactionIds) {
    const key = bytesToHex(id);
    let found = chs.allTxs.get(key);
    if (found === undefined) found = chs.localTxs.find((tx) => txIdHex(tx) === key);
    if (found === undefined) {
      if (!missing.some((m) => bytesToHex(m) === key)) missing.push(id);
    }
  }
  if (missing.length > 0) {
    if (locals.withPinRequest !== false) {
      const pinned = stageAwaitSnapshotTransactions(
        chs,
        locals.snapshotNumber,
        transactionIds,
      );
      for (const ev of pinned.events) yield* progChange(ev);
    }
    yield* progSuspend<readonly Tx[]>({ kind: "WaitOnTxs", waitingForTxIds: missing });
    return [];
  }
  const out: Tx[] = [];
  for (const id of transactionIds) {
    const key = bytesToHex(id);
    let found = chs.allTxs.get(key);
    if (found === undefined) found = chs.localTxs.find((tx) => txIdHex(tx) === key);
    if (found !== undefined) out.push(found);
  }
  return out;
}

function* validateReqSn(locals: ReqSnLocals): ProgramGen<Snapshot> {
  const {
    env,
    pendingDeposits,
    chainPointTime,
    openState,
    ttl,
    sender,
    snapshotVersion,
    snapshotNumber,
    transactionIds,
    decommitTx,
    depositTxId,
    chs,
    previous,
  } = locals;

  // CheckRequest ----------------------------------------------------------
  const seenSn = seenSnapshotNumber(chs.seenSnapshot);
  const validNumber = snapshotNumber === seenSn + 1n;
  yield* progTrace("request is the next snapshot", validNumber);
  if (!validNumber) {
    return yield* progReject<Snapshot>(
      requireFailed({
        kind: "ReqSnNumberInvalid",
        requestedSn: snapshotNumber,
        lastSeenSn: seenSn,
      }),
    );
  }
  const leader = isLeader(openState.parameters, sender, snapshotNumber);
  yield* progTrace("sender leads this snapshot", leader);
  if (!leader) {
    return yield* progReject<Snapshot>(
      requireFailed({
        kind: "ReqSnNotLeader",
        requestedSn: snapshotNumber,
        leader: sender,
      }),
    );
  }
  const confSn =
    chs.confirmedSnapshot.kind === "InitialSnapshot" ? 0n : previous.number;
  const confirmed = confSn === seenSn;
  yield* progTrace("previous snapshot is confirmed", confirmed);
  if (!confirmed) {
    return yield* progSuspend<Snapshot>({ kind: "WaitOnSnapshotNumber", waitingForNumber: seenSn });
  }
  const matchesVersion = chs.version === snapshotVersion;
  yield* progTrace("snapshot version matches", matchesVersion);
  if (!matchesVersion) {
    return yield* progSuspend<Snapshot>({
      kind: "WaitOnSnapshotVersion",
      waitingForVersion: snapshotVersion,
    });
  }

  // Confirmed snapshot context -------------------------------------------
  const confVersion = previous.version;
  const confUTxOToCommit =
    chs.confirmedSnapshot.kind === "InitialSnapshot" ? null : previous.utxoToCommit;
  const confDepositTxId =
    chs.confirmedSnapshot.kind === "InitialSnapshot" ? null : previous.depositTxId;
  const confUTxOToDecommit =
    chs.confirmedSnapshot.kind === "InitialSnapshot" ? null : previous.utxoToDecommit;
  const confirmedUTxO = settledUTxO(chs.version, previous);

  // ResolveDecommit -------------------------------------------------------
  let active: SnapshotUTxO = confirmedUTxO;
  let decommitOutputs: SnapshotUTxO | null = null;
  if (decommitTx === null) {
    if (snapshotVersion === confVersion && confUTxOToDecommit !== null) {
      yield* progReject<Snapshot>(requireFailed({ kind: "ReqSnDecommitNotSettled" }));
    }
    active = confirmedUTxO;
    decommitOutputs = null;
  } else {
    const decommitId = txIdOf(decommitTx);
    if (depositTxId !== null) {
      yield* progReject<Snapshot>(
        requireFailed({
          kind: "ReqSnBothCommitAndDecommit",
          depositTxId,
          decommitTxId: decommitId,
        }),
      );
    }
    const outputs = producedUTxO(decommitTx);
    if (outputs.length === 0) {
      yield* progReject<Snapshot>(
        requireFailed({ kind: "ReqSnDecommitNoOutputs", decommitTxId: decommitId }),
      );
    }
    if (snapshotVersion === confVersion && confUTxOToDecommit !== null) {
      if (utxoSetEqual(confUTxOToDecommit, outputs)) {
        active = confirmedUTxO;
        decommitOutputs = confUTxOToDecommit;
      } else {
        yield* progReject<Snapshot>(requireFailed({ kind: "ReqSnDecommitNotSettled" }));
      }
    } else {
      const applied = yield* progApplyTransaction(chainPointTime.currentSlot, confirmedUTxO, decommitTx);
      if (!applied.ok) {
        return yield* progReject<Snapshot>(
          requireFailed({
            kind: "SnapshotDoesNotApply",
            requestedSn: snapshotNumber,
            txid: decommitId,
            error: applied.error,
          }),
        );
      }
      active = utxoWithoutUTxO(applied.utxo, outputs);
      decommitOutputs = outputs;
    }
  }

  // ResolveDeposit --------------------------------------------------------
  let pending: PendingAction = { kind: "NoPendingAction" };
  if (depositTxId === null) {
    const settling = settlingCommitAtPeriod(
      env.depositPeriod,
      chs.version,
      chainPointTime.currentChainTime,
      pendingDeposits,
      previous,
    );
    if (settling !== null && settling.kind === "ContinueCommit") {
      yield* progSuspend<Snapshot>({
        kind: "WaitOnUnresolvedCommit",
        commitUTxO: settling.deposit.deposited,
      });
    }
    pending =
      decommitOutputs === null
        ? { kind: "NoPendingAction" }
        : { kind: "PendingDecommit", utxoToDecommit: decommitOutputs };
  } else {
    const finalized = finalizedDepositTxId(chs.finalizedCommit);
    if (finalized !== null && bytesToHex(finalized) === bytesToHex(depositTxId)) {
      yield* progReject<Snapshot>(
        requireFailed({
          kind: "ReqSnDepositBlockedByFinalizedCommit",
          depositTxId,
        }),
      );
    }
    const deposit = pendingDeposits.get(bytesToHex(depositTxId));
    if (deposit === undefined) {
      if (ttl > 0n) {
        yield* progSuspend<Snapshot>({
          kind: "WaitOnDepositObserved",
          depositTxId,
        });
      } else {
        yield* progReject<Snapshot>(
          requireFailed({
            kind: "RequestedDepositNotFoundLocally",
            depositTxId,
          }),
        );
      }
    }
    if (deposit !== undefined) {
      if (deposit.status === "Inactive") {
        yield* progSuspend<Snapshot>({
          kind: "WaitOnDepositActivation",
          depositTxId,
        });
      }
      if (
        snapshotVersion === confVersion &&
        confUTxOToCommit !== null
      ) {
        const sameCommit =
          utxoSetEqual(confUTxOToCommit, deposit.deposited) &&
          confDepositTxId !== null &&
          bytesToHex(confDepositTxId) === bytesToHex(depositTxId);
        if (sameCommit) {
          pending = {
            kind: "PendingCommit",
            depositTxId,
            deposited: deposit.deposited,
          };
        } else {
          yield* progReject<Snapshot>(requireFailed({ kind: "ReqSnCommitNotSettled" }));
        }
      } else if (deposit.status === "Expired") {
        yield* progReject<Snapshot>(
          requireFailed({ kind: "RequestedDepositExpired", depositTxId }),
        );
      } else {
        pending = { kind: "PendingCommit", depositTxId, deposited: deposit.deposited };
      }
    }
  }

  // ResolveTransactions ---------------------------------------------------
  const txs = yield* resolveTransactions(locals);

  // ApplyTransactions -----------------------------------------------------
  if (pending.kind === "PendingCommit") {
    const absorbableHere = absorbable(active, txs, pending.deposited);
    if (!absorbableHere) {
      yield* progReject<Snapshot>(
        requireFailed({
          kind: "ReqSnDepositOutputsHeld",
          depositTxId: pending.depositTxId,
        }),
      );
    }
  }
  for (const tx of txs) {
    const err = checkTransactionOutputs(active, tx);
    if (err !== null) {
      yield* progReject<Snapshot>(
        requireFailed({
          kind: "SnapshotDoesNotApply",
          requestedSn: snapshotNumber,
          txid: txIdOf(tx),
          error: err,
        }),
      );
    }
  }
  const appliedTxs = yield* applyTransactionsProgram(chainPointTime.currentSlot, active, txs);
  if (!appliedTxs.ok) {
    return yield* progReject<Snapshot>(
      requireFailed({
        kind: "SnapshotDoesNotApply",
        requestedSn: snapshotNumber,
        txid: txIdOf(appliedTxs.tx),
        error: appliedTxs.error,
      }),
    );
  }
  const after = appliedTxs.utxo;

  // BuildSnapshot ---------------------------------------------------------
  const fields = pendingActionFields(pending);
  const advanced = advanceCommitments(
    previous,
    after,
    fields.utxoToCommit,
    fields.utxoToDecommit,
  );
  yield* progTrace(
    "unsettled fanout fits accumulator capacity",
    checkCommitmentCapacity(env.snapshotLimits, advanced.accumulator).ok,
  );
  const unsettled = checkCommitmentCapacity(env.snapshotLimits, advanced.accumulator);
  if (!unsettled.ok) {
    yield* progReject<Snapshot>(
      requireFailed({
        kind: "ReqSnUTxOSetTooLarge",
        utxoCount: unsettled.error.utxoCount,
        maxAllowed: unsettled.error.maxAllowed,
      }),
    );
  }
  yield* progTrace(
    "settled fanout fits accumulator capacity",
    checkCommitmentCapacity(env.snapshotLimits, advanced.appliedAccumulator).ok,
  );
  const settledCheck = checkCommitmentCapacity(env.snapshotLimits, advanced.appliedAccumulator);
  if (!settledCheck.ok) {
    yield* progReject<Snapshot>(
      requireFailed({
        kind: "ReqSnUTxOSetTooLarge",
        utxoCount: settledCheck.error.utxoCount,
        maxAllowed: settledCheck.error.maxAllowed,
      }),
    );
  }
  return mkSnapshot({
    headId: openState.headId,
    version: chs.version,
    number: snapshotNumber,
    confirmed: [...txs],
    utxo: after,
    utxoToCommit: fields.utxoToCommit,
    depositTxId: fields.depositTxId,
    utxoToDecommit: fields.utxoToDecommit,
  });
}

/** `ReqSn.validate`: validate without signing or changing live state. */
export function* validateReqSnProgram(args: ReqSnArgs): ProgramGen<Snapshot> {
  const os = args.openState;
  const chs = os.coordinatedHeadState;
  return yield* validateReqSn({
    env: args.env,
    pendingDeposits: args.pendingDeposits,
    chainPointTime: args.chainPointTime,
    openState: os,
    ttl: args.ttl,
    sender: args.sender,
    snapshotVersion: args.snapshotVersion,
    snapshotNumber: args.snapshotNumber,
    transactionIds: args.transactionIds,
    decommitTx: args.decommitTx,
    depositTxId: args.depositTxId,
    crs: args.crs,
    previous: getSnapshot(chs.confirmedSnapshot),
    chs,
    withPinRequest: false,
  });
}

function snapshotRequestedMatches(args: ReqSnArgs, snap: Snapshot): boolean {
  return (
    isLeader(args.openState.parameters, args.sender, args.snapshotNumber) &&
    snap.number === args.snapshotNumber &&
    snap.version === args.snapshotVersion &&
    snap.confirmed.length === args.transactionIds.length &&
    snap.confirmed.every((tx, i) => bytesToHex(txIdOf(tx)) === bytesToHex(args.transactionIds[i]!)) &&
    ((snap.depositTxId === null && args.depositTxId === null) ||
      (snap.depositTxId !== null &&
        args.depositTxId !== null &&
        bytesToHex(snap.depositTxId) === bytesToHex(args.depositTxId))) &&
    equalDecommitField(snap.utxoToDecommit, args.decommitTx)
  );
}

function equalDecommitField(utxoToDecommit: SnapshotUTxO | null, tx: Tx | null): boolean {
  if (utxoToDecommit === null && tx === null) return true;
  if (utxoToDecommit === null || tx === null) return false;
  return utxoSetEqual(utxoToDecommit, producedUTxO(tx));
}

export function* reqSnWorkflow(args: ReqSnArgs): ProgramGen<void> {
  const os = args.openState;
  const chs = os.coordinatedHeadState;
  const previous = getSnapshot(chs.confirmedSnapshot);

  // alreadySigned ---------------------------------------------------------
  const candidates: Snapshot[] = [];
  if (chs.seenSnapshot.kind === "SeenSnapshot") {
    candidates.push(chs.seenSnapshot.cachedSnapshot.snapshot);
  }
  if (chs.confirmedSnapshot.kind === "ConfirmedSnapshot") {
    candidates.push(chs.confirmedSnapshot.snapshot);
  }
  const already = candidates.find((candidate) => snapshotRequestedMatches(args, candidate));
  if (already !== undefined) {
    const signed = yield* progSignSnapshot(already);
    yield* progEmit({
      kind: "NetworkRetransmission",
      policy: { kind: "RetryNow" },
      messages: [{ kind: "AckSn", signed, snapshotNumber: args.snapshotNumber }],
    });
    return;
  }

  // ValidateRequest -------------------------------------------------------
  const locals: ReqSnLocals = {
    env: args.env,
    pendingDeposits: args.pendingDeposits,
    chainPointTime: args.chainPointTime,
    openState: os,
    ttl: args.ttl,
    sender: args.sender,
    snapshotVersion: args.snapshotVersion,
    snapshotNumber: args.snapshotNumber,
    transactionIds: args.transactionIds,
    decommitTx: args.decommitTx,
    depositTxId: args.depositTxId,
    crs: args.crs,
    previous,
    chs,
    withPinRequest: true,
  };
  const checked = yield* validateReqSn(locals);

  // SignAndAcknowledge ----------------------------------------------------
  const signed = yield* progSignSnapshot(checked);
  yield* progEmit({
    kind: "NetworkEffect",
    message: {
      kind: "AckSn",
      signed,
      snapshotNumber: args.snapshotNumber,
    },
  });

  // PruneLocalTransactions ------------------------------------------------
  const newLocalTxs = yield* pruneTransactions(
    args.env.snapshotLimits,
    args.chainPointTime.currentSlot,
    checked.utxoToCommit,
    checked.utxoToDecommit,
    checked.utxo,
    chs.localTxs,
  );

  // retainSnapshotDecommit + acceptSnapshot
  let runtime = chs;
  if (args.decommitTx !== null) {
    const tx = args.decommitTx;
    const known = runtime.allTxs.get(txIdHex(tx));
    const alreadyRetained =
      (runtime.decommitTx !== null &&
        utxoSetEqual(producedUTxO(runtime.decommitTx), producedUTxO(tx))) ||
      (known !== undefined && bytesToHex(known) === bytesToHex(tx));
    if (!alreadyRetained) {
      runtime = { ...runtime, allTxs: new Map(runtime.allTxs).set(txIdHex(tx), tx) };
      // RetainSnapshotDecommit only inserts the payload and emits TransactionReceived
      // when the payload was not retained before.
      yield* progChange({ kind: "TransactionReceived", tx });
    }
  }
  const accepted = stageAcceptSnapshot(
    os.headId,
    os.parameters.parties,
    runtime,
    checked,
    newLocalTxs,
  );
  if (accepted !== null) {
    for (const ev of accepted.events) yield* progChange(ev);
  }
}

// ---------------------------------------------------------------------------
// AckSn workflow (Rules/Network/AckSn.hs)
// ---------------------------------------------------------------------------

export type AckStage =
  | "CheckNumber"
  | "FindSnapshot"
  | "CollectSignature"
  | "CheckComplete"
  | "ConfirmSnapshot"
  | "PublishIncrementalEffects"
  | "RequestNext"
  | "Finished";

export const ackTopology: Readonly<Record<AckStage, readonly AckStage[]>> = {
  CheckNumber: ["FindSnapshot"],
  FindSnapshot: ["CollectSignature", "Finished"],
  CollectSignature: ["CheckComplete"],
  CheckComplete: ["ConfirmSnapshot", "Finished"],
  ConfirmSnapshot: ["PublishIncrementalEffects"],
  PublishIncrementalEffects: ["RequestNext"],
  RequestNext: ["Finished"],
  Finished: [],
};

export interface AckSnArgs {
  readonly env: RuleEnvironment;
  readonly chainPointTime: ChainPointTime;
  readonly pendingDeposits: PendingDeposits;
  readonly openState: OpenState;
  readonly sender: Party;
  readonly signed: Signature;
  readonly snapshotNumber: SnapshotNumber;
  readonly crs: CRS;
}

function equalSignatories(a: Signatories, b: Signatories): boolean {
  if (a.size !== b.size) return false;
  for (const [key, sig] of a) {
    const other = b.get(key);
    if (other === undefined || bytesToHex(other) !== bytesToHex(sig)) return false;
  }
  return true;
}

export function* ackSnWorkflow(args: AckSnArgs): ProgramGen<void> {
  const { env, chainPointTime, pendingDeposits, openState, sender, signed, snapshotNumber, crs } = args;
  const headId = openState.headId;
  const parameters = openState.parameters;
  const parties = parameters.parties;
  let chs = openState.coordinatedHeadState;
  const lastSeenSn = seenSnapshotNumber(chs.seenSnapshot);

  // CheckNumber ----------------------------------------------------------
  const admissible = snapshotNumber === lastSeenSn || snapshotNumber === lastSeenSn + 1n;
  yield* progTrace("acknowledgement number is admissible", admissible);
  if (!admissible) {
    return yield* progReject<void>(
      requireFailed({
        kind: "AckSnNumberInvalid",
        requestedSn: snapshotNumber,
        lastSeenSn,
      }),
    );
  }

  // FindSnapshot ---------------------------------------------------------
  const seen = chs.seenSnapshot;
  if (seen.kind === "LastSeenSnapshot" && snapshotNumber <= seen.lastSeen) {
    return;
  }
  if (seen.kind !== "SeenSnapshot" || seenSnapshotNumber(seen) !== snapshotNumber) {
    return yield* progSuspend<void>({ kind: "WaitOnSeenSnapshot" });
  }

  // CollectSignature -----------------------------------------------------
  const fresh = !seen.signatories.has(sender.vkey);
  yield* progTrace("party has not signed this snapshot", fresh);
  if (!fresh) {
    return yield* progReject<void>(
      requireFailed({
        kind: "SnapshotAlreadySigned",
        knownSignatures: partyMapKeysSorted(seen.signatories),
        receivedSignature: sender,
      }),
    );
  }
  const owned = candidateFromSeen(headId, seen, parties);
  if (owned === null) {
    return yield* progReject<void>(assertionFailed("snapshot owner has no current candidate"));
  }
  const recorded = stageRecordSignature(headId, parties, chs, sender, signed, crs);
  if (recorded === null) {
    return yield* progReject<void>(assertionFailed("signature does not belong to this candidate or replaces a retained signature"));
  }
  chs = recorded.chs;
  for (const ev of recorded.events) yield* progChange(ev);

  // CheckComplete --------------------------------------------------------
  const seenAfter = chs.seenSnapshot;
  if (seenAfter.kind !== "SeenSnapshot") {
    return yield* progReject<void>(assertionFailed("snapshot owner has no current candidate"));
  }
  const allSignatures = seenAfter.signatories;
  const allPartiesSigned =
    allSignatures.size === parties.length &&
    parties.every((p) => allSignatures.has(p.vkey));
  yield* progTrace("all parties have signed", allPartiesSigned);
  if (!allPartiesSigned) return;

  const candidate = candidateFromSeen(headId, seenAfter, parties);
  if (candidate === null) {
    return yield* progReject<void>(assertionFailed("snapshot owner has no current candidate"));
  }
  const certificate = assembleCertificate(allSignatures, parties);
  if (certificate.signatures.length !== parties.length) {
    // aggregateInOrder drops absent parties; verification rejects the short count.
  }
  const signingBytes = getSignableRepresentation(candidate.snapshot, crs);
  const verifiedResult = yield* progVerifySnapshot(parties, certificate, signingBytes);
  if (!verifiedResult.ok) {
    return yield* progReject<void>(
      requireFailed(verificationFailure(parties, certificate, verifiedResult.error)),
    );
  }
  const verified: VerifiedCandidate = {
    candidate,
    evidence: { snapshot: candidate.snapshot, signatures: certificate, verifiedKeys: parties },
  };

  // ConfirmSnapshot ------------------------------------------------------
  const slot = slotOfChainState(openState.chainState);
  const confirmed = stageConfirmSnapshot(headId, parties, slot, chs, verified, crs);
  if (confirmed === null) {
    return yield* progReject<void>(assertionFailed("confirmation evidence does not match this Head, parties and candidate"));
  }
  chs = confirmed.chs;
  for (const ev of confirmed.events) yield* progChange(ev);

  // PublishIncrementalEffects --------------------------------------------
  const snapshot = verified.evidence.snapshot;
  const signatures = verified.evidence.signatures;
  const confirming = { kind: "ConfirmedSnapshot" as const, snapshot, signatures };
  if (snapshot.depositTxId !== null && snapshot.utxoToCommit !== null) {
    const deposit = pendingDeposits.get(bytesToHex(snapshot.depositTxId));
    if (deposit !== undefined) {
      yield* progChange({
        kind: "CommitApproved",
        headId,
        utxoToCommit: deposit.deposited,
      });
      yield* progEmit({
        kind: "OnChainEffect",
        postChainTx: {
          kind: "IncrementTx",
          headSeed: openState.headSeed,
          headId,
          headParameters: parameters,
          incrementingSnapshot: confirming,
          depositTxId: snapshot.depositTxId,
        },
      });
    }
  }
  if (chs.decommitTx !== null && snapshot.utxoToDecommit !== null) {
    yield* progChange({
      kind: "DecommitApproved",
      headId,
      decommitTxId: txIdOf(chs.decommitTx),
      utxoToDecommit: snapshot.utxoToDecommit,
    });
    yield* progEmit({
      kind: "OnChainEffect",
      postChainTx: {
        kind: "DecrementTx",
        headSeed: openState.headSeed,
        headId,
        headParameters: parameters,
        decrementingSnapshot: confirming,
      },
    });
  }

  // RequestNext ----------------------------------------------------------
  const nextSn = snapshot.number + 1n;
  if (isLeader(parameters, env.party, nextSn)) {
    const context = currentRequestContext(
      env.depositPeriod,
      chainPointTime.currentChainTime,
      pendingDeposits,
      chs,
    );
    const request = chainedRequest(env.snapshotLimits, context);
    if (request !== null) {
      const prev = getSnapshot(chs.confirmedSnapshot);
      const accepted = stageRequestSnapshot(headId, chs, chs.version, prev, request);
      if (accepted !== null) {
        chs = accepted.chs;
        for (const ev of accepted.events) yield* progChange(ev);
        yield* progEmit({ kind: "NetworkEffect", message: requestMessage(request) });
      }
    }
  }
  void equalSignatories;
}

function slotOfChainState(chainState: ChainStateAt): ChainSlot {
  if (chainState.recordedAt === null) return 0n;
  return chainState.recordedAt.kind === "ChainPointAtGenesis" ? 0n : chainState.recordedAt.slot;
}

// ---------------------------------------------------------------------------
// Decommit admission (Rules/Decommit.hs) + ReqDec workflow
// ---------------------------------------------------------------------------

export type AdmissionStage =
  | "CheckPending"
  | "ApplyLedger"
  | "CheckOutputs"
  | "CheckCapacity"
  | "Accepted"
  | "Refused";

export const admissionTopology: Readonly<Record<AdmissionStage, readonly AdmissionStage[]>> = {
  CheckPending: ["ApplyLedger", "Refused"],
  ApplyLedger: ["CheckOutputs", "Refused"],
  CheckOutputs: ["CheckCapacity", "Refused"],
  CheckCapacity: ["Accepted", "Refused"],
  Accepted: [],
  Refused: [],
};

export type AdmissionFailure =
  | { readonly kind: "NotApplicable"; readonly reason: DecommitInvalidReason }
  | { readonly kind: "Invalid"; readonly reason: DecommitInvalidReason };

export function* validateAdmission(
  limits: { readonly count: number },
  slot: ChainSlot,
  chs: CoordinatedHeadState,
  tx: Tx,
): ProgramGen<{ readonly ok: true; readonly tx: Tx } | { readonly ok: false; readonly failure: AdmissionFailure }> {
  const invalid = (message: string): DecommitInvalidReason => ({
    kind: "DecommitTxInvalid",
    localUTxO: chs.localUTxO,
    validationError: validationError(message),
  });

  // CheckPending ---------------------------------------------------------
  if (chs.decommitTx !== null) {
    yield* progTrace("no decommit is in flight", false);
    return {
      ok: false,
      failure: {
        kind: "NotApplicable",
        reason: {
          kind: "DecommitAlreadyInFlight",
          otherDecommitTxId: txIdOf(chs.decommitTx),
        },
      },
    };
  }
  if (settlingDecommit(chs.version, chs.confirmedSnapshot)) {
    yield* progTrace("no decommit is in flight", false);
    return {
      ok: false,
      failure: { kind: "NotApplicable", reason: invalid("confirmed decommit awaits settlement") },
    };
  }
  yield* progTrace("no decommit is in flight", true);

  // ApplyLedger ----------------------------------------------------------
  const applied = yield* progApplyTransaction(slot, chs.localUTxO, tx);
  if (!applied.ok) {
    return {
      ok: false,
      failure: {
        kind: "NotApplicable",
        reason: {
          kind: "DecommitTxInvalid",
          localUTxO: chs.localUTxO,
          validationError: applied.error,
        },
      },
    };
  }
  const after = applied.utxo;

  // CheckOutputs ---------------------------------------------------------
  const produces = producedUTxO(tx).length > 0;
  yield* progTrace("decommit produces outputs", produces);
  if (!produces) {
    return { ok: false, failure: { kind: "Invalid", reason: invalid("decommit transaction has no outputs") } };
  }

  // CheckCapacity --------------------------------------------------------
  const confirmed = settledUTxO(chs.version, getSnapshot(chs.confirmedSnapshot));
  const capacityError = checkDecommitCapacity(limits, after, confirmed, tx);
  yield* progTrace("decommit fits local and confirmed capacity", capacityError === null);
  if (capacityError !== null) {
    return {
      ok: false,
      failure: {
        kind: "Invalid",
        reason: {
          kind: "DecommitTxInvalid",
          localUTxO: chs.localUTxO,
          validationError: capacityError,
        },
      },
    };
  }
  return { ok: true, tx };
}

export type ReqDecStage = "CheckCommit" | "ValidateDecommit" | "RecordAndRequest" | "Finished";

export const reqDecTopology: Readonly<Record<ReqDecStage, readonly ReqDecStage[]>> = {
  CheckCommit: ["ValidateDecommit", "Finished"],
  ValidateDecommit: ["RecordAndRequest", "Finished"],
  RecordAndRequest: ["Finished"],
  Finished: [],
};

export interface ReqDecArgs {
  readonly env: RuleEnvironment;
  readonly ttl: bigint;
  readonly chainPointTime: ChainPointTime;
  readonly pendingDeposits: PendingDeposits;
  readonly openState: OpenState;
  readonly transaction: Tx;
}

export function* reqDecWorkflow(args: ReqDecArgs): ProgramGen<void> {
  const { env, ttl, chainPointTime, pendingDeposits, openState, transaction } = args;
  const headId = openState.headId;
  const parameters = openState.parameters;
  const chs = openState.coordinatedHeadState;
  const previous = getSnapshot(chs.confirmedSnapshot);

  // selectedRequest built on the current state with the decommit tx attached.
  const context = currentRequestContext(
    env.depositPeriod,
    chainPointTime.currentChainTime,
    pendingDeposits,
    { ...chs, decommitTx: transaction },
  );
  const selectedRequest = buildRequest(env.snapshotLimits, context);
  const selectedDeposit = selectedRequest === null ? null : selectedRequest.request.selectedDeposit;

  // CheckCommit ----------------------------------------------------------
  if (selectedDeposit !== null) {
    const deposit = pendingDeposits.get(bytesToHex(selectedDeposit));
    if (deposit !== undefined) {
      yield* progTrace("next snapshot carries a deposit", true);
      const canRetry = ttl > 0n;
      yield* progTrace("retry budget remains", canRetry);
      if (canRetry) {
        yield* progSuspend<void>({
          kind: "WaitOnUnresolvedCommit",
          commitUTxO: deposit.deposited,
        });
        return;
      }
      yield* progChange({
        kind: "DecommitInvalid",
        headId,
        decommitTx: transaction,
        decommitInvalidReason: {
          kind: "DepositInFlight",
          depositTxId: selectedDeposit,
          commitUTxO: deposit.deposited,
        },
      });
      return;
    }
  }
  yield* progTrace("next snapshot carries a deposit", false);

  // ValidateDecommit -----------------------------------------------------
  const admission = yield* validateAdmission(
    env.snapshotLimits,
    chainPointTime.currentSlot,
    chs,
    transaction,
  );
  if (!admission.ok) {
    if (admission.failure.kind === "NotApplicable") {
      const canRetry = ttl > 0n;
      yield* progTrace("retry budget remains", canRetry);
      if (canRetry) {
        yield* progSuspend<void>({
          kind: "WaitOnNotApplicableDecommitTx",
          notApplicableReason: admission.failure.reason,
        });
        return;
      }
    }
    yield* progChange({
      kind: "DecommitInvalid",
      headId,
      decommitTx: transaction,
      decommitInvalidReason: admission.failure.reason,
    });
    return;
  }

  // RecordAndRequest -----------------------------------------------------
  const recorded = stageRecordPendingDecommit(headId, chs, admission.tx);
  for (const ev of recorded.events) yield* progChange(ev);

  const noSnapshot = !snapshotInFlight(chs.seenSnapshot);
  yield* progTrace("no snapshot is in flight", noSnapshot);
  if (noSnapshot) {
    const leader = isLeader(parameters, env.party, previous.number + 1n);
    yield* progTrace("this party leads the next snapshot", leader);
    if (leader) {
      const useful = selectedRequest !== null && selectedRequest.useful;
      yield* progTrace("snapshot request has useful work", useful);
      if (useful && selectedRequest !== null) {
        yield* progEmit({
          kind: "NetworkEffect",
          message: requestMessage(selectedRequest.request),
        });
      }
    }
  }
}

/** `Client/Rules.Decommit.workflow`: client Decommit validates admission and broadcasts ReqDec. */
export function* clientDecommitWorkflow(args: {
  readonly snapshotLimits: { readonly count: number };
  readonly headId: HeadId;
  readonly currentSlot: ChainSlot;
  readonly coordinatedHeadState: CoordinatedHeadState;
  readonly decommitTx: Tx;
}): ProgramGen<void> {
  const admission = yield* validateAdmission(
    args.snapshotLimits,
    args.currentSlot,
    args.coordinatedHeadState,
    args.decommitTx,
  );
  if (!admission.ok) {
    yield* progChange({
      kind: "DecommitInvalid",
      headId: args.headId,
      decommitTx: args.decommitTx,
      decommitInvalidReason: admission.failure.reason,
    });
    return;
  }
  yield* progEmit({
    kind: "NetworkEffect",
    message: { kind: "ReqDec", transaction: args.decommitTx },
  });
}

// ---------------------------------------------------------------------------
// applyTx hook for the default interpreter configuration
// ---------------------------------------------------------------------------

export type TransactionApplication = (
  slot: ChainSlot,
  utxo: SnapshotUTxO,
  tx: Tx,
) => ApplyOutcome;

// ---------------------------------------------------------------------------
// Client fanout plans (Hydra.HeadLogic.Fanout.Plan / Selection)
// ---------------------------------------------------------------------------

export interface FanoutPlan {
  readonly change: StateChanged;
  readonly postChainTx: PostChainTx;
}

type FanoutStep =
  | { readonly kind: "FullFanoutStep" }
  | { readonly kind: "FinalStep"; readonly stepDistribute: SnapshotUTxO }
  | { readonly kind: "PartialStep"; readonly stepDistribute: SnapshotUTxO; readonly stepProof: SnapshotUTxO };

function fanoutEffectiveCommitDecommit(
  onChainVersion: SnapshotVersion,
  confirmed: ConfirmedSnapshot,
): { readonly commit: SnapshotUTxO | null; readonly decommit: SnapshotUTxO | null } {
  const snap = getSnapshot(confirmed);
  if (snap.version === onChainVersion) {
    return { commit: null, decommit: snap.utxoToDecommit };
  }
  return { commit: snap.utxoToCommit, decommit: null };
}

/** `fanoutUTxOFromSnapshot confirmed version`: the fan-out-able snapshot UTxO. */
export function fanoutUTxOFromSnapshot(confirmed: ConfirmedSnapshot, version: SnapshotVersion): SnapshotUTxO {
  const snap = getSnapshot(confirmed);
  const { commit, decommit } = fanoutEffectiveCommitDecommit(version, confirmed);
  return combinedUTxO(snap.utxo, commit, decommit);
}

function fanoutMkFullTx(
  confirmed: ConfirmedSnapshot,
  version: SnapshotVersion,
  headSeed: HeadSeed,
  contestationDeadline: UtcTime,
): PostChainTx {
  const snap = getSnapshot(confirmed);
  const { commit, decommit } = fanoutEffectiveCommitDecommit(version, confirmed);
  return {
    kind: "FanoutTx",
    utxo: snap.utxo,
    utxoToCommit: commit,
    utxoToDecommit: decommit,
    headSeed,
    contestationDeadline,
  };
}

function fanoutNextStep(
  confirmed: ConfirmedSnapshot,
  version: SnapshotVersion,
  target: SnapshotUTxO,
  remaining: SnapshotUTxO,
  datum: OnChainFanoutDatum,
): FanoutStep {
  if (sameOutputs(target, remaining)) {
    return datum === "DatumFanoutProgress"
      ? { kind: "FinalStep", stepDistribute: remaining }
      : { kind: "FullFanoutStep" };
  }
  const proofSet = datum === "DatumClosed" ? fanoutUTxOFromSnapshot(confirmed, version) : remaining;
  return { kind: "PartialStep", stepDistribute: target, stepProof: proofSet };
}

function fanoutTxForStep(
  step: FanoutStep,
  confirmed: ConfirmedSnapshot,
  version: SnapshotVersion,
  headSeed: HeadSeed,
  contestationDeadline: UtcTime,
): PostChainTx {
  switch (step.kind) {
    case "FullFanoutStep":
      return fanoutMkFullTx(confirmed, version, headSeed, contestationDeadline);
    case "FinalStep":
      return {
        kind: "FinalPartialFanoutTx",
        utxoToDistribute: step.stepDistribute,
        headSeed,
        contestationDeadline,
      };
    case "PartialStep":
      return {
        kind: "PartialFanoutTx",
        utxoToDistribute: step.stepDistribute,
        utxoForProof: step.stepProof,
        headSeed,
        contestationDeadline,
      };
  }
}

function fanoutPlanFromStep(
  headId: HeadId,
  confirmed: ConfirmedSnapshot,
  version: SnapshotVersion,
  headSeed: HeadSeed,
  contestationDeadline: UtcTime,
  remainingOutputs: SnapshotUTxO,
  step: FanoutStep,
): FanoutPlan {
  const postChainTx = fanoutTxForStep(step, confirmed, version, headSeed, contestationDeadline);
  const change: StateChanged =
    step.kind === "FullFanoutStep"
      ? { kind: "HeadFanoutInitiated", headId, remainingOutputs }
      : step.kind === "FinalStep"
        ? { kind: "HeadPartialFanoutSelected", headId, remainingOutputs, selection: step.stepDistribute }
        : { kind: "HeadPartialFanoutSelected", headId, remainingOutputs, selection: step.stepDistribute };
  return { change, postChainTx };
}

function contentCounts(utxo: SnapshotUTxO): Map<string, number> {
  const counts = new Map<string, number>();
  for (const entry of utxo) {
    const key = bytesToHex(utxoToElement(entry.resolved));
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return counts;
}

function fanoutIsSubMultisetOf(a: SnapshotUTxO, b: SnapshotUTxO): boolean {
  const ca = contentCounts(a);
  const cb = contentCounts(b);
  for (const [key, count] of ca) {
    if ((cb.get(key) ?? 0) < count) return false;
  }
  return true;
}

function fanoutSelectionVerifies(selection: SnapshotUTxO, remaining: SnapshotUTxO): boolean {
  if (selection.length === 0) return false;
  if (sameOutputs(selection, remaining)) return true;
  return fanoutIsSubMultisetOf(selection, remaining);
}

/** `onClosedClientFanout`: full automatic fanout plan of a Closed head. */
export function closedFanoutPlan(closed: ClosedState): FanoutPlan {
  const remaining = fanoutUTxOFromSnapshot(closed.confirmedSnapshot, closed.version);
  const step = fanoutNextStep(closed.confirmedSnapshot, closed.version, remaining, remaining, "DatumClosed");
  return fanoutPlanFromStep(
    closed.headId,
    closed.confirmedSnapshot,
    closed.version,
    closed.headSeed,
    closed.contestationDeadline,
    remaining,
    step,
  );
}

/** `closedSelectionPlan`: validated partial selection against a Closed datum. */
export function closedSelectionPlan(closed: ClosedState, selection: SnapshotUTxO): FanoutPlan | null {
  const remaining = fanoutUTxOFromSnapshot(closed.confirmedSnapshot, closed.version);
  if (selection.length !== 0 && !fanoutSelectionVerifies(selection, remaining)) return null;
  if (selection.length === 0) return null;
  const step = fanoutNextStep(closed.confirmedSnapshot, closed.version, selection, remaining, "DatumClosed");
  return fanoutPlanFromStep(
    closed.headId,
    closed.confirmedSnapshot,
    closed.version,
    closed.headSeed,
    closed.contestationDeadline,
    remaining,
    step,
  );
}

/** `remainingSelectionPlan`: validated partial selection against FanoutProgress datum. */
export function partialSelectionPlan(progress: PartialFanoutState, selection: SnapshotUTxO): FanoutPlan | null {
  const remaining = progress.remainingOutputs;
  if (selection.length !== 0 && !fanoutSelectionVerifies(selection, remaining)) return null;
  if (selection.length === 0) return null;
  const step = fanoutNextStep(
    progress.confirmedSnapshot,
    progress.version,
    selection,
    remaining,
    progress.fanoutDatum,
  );
  return fanoutPlanFromStep(
    progress.headId,
    progress.confirmedSnapshot,
    progress.version,
    progress.headSeed,
    progress.contestationDeadline,
    remaining,
    step,
  );
}
