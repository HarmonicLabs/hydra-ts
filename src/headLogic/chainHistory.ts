/**
 * Slice 24 — ChainStateHistory (pure state) + event rollback filter.
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0), using the pinned local checkout because the slice
 * research URLs returned HTTP 404 on the trailing-backtick path:
 *   - Hydra/Chain/Types.hs (ChainStateHistory, initHistory, pushNewState,
 *     setLastKnown, rollbackHistory, prefixOf)
 *   - Hydra/HeadLogic/State/ChainHistory.hs (aggregateChainStateHistory)
 *
 * A ChainStateHistory holds a non-empty sequence of ChainStateAt ordered from
 * most recent to oldest, the last known ChainPoint, and the default chain state
 * used when a rollback reaches beyond every recorded state. Chain history is
 * fed from StateChanged events: observations that carry a new ChainStateAt push
 * it, TickObserved moves lastKnown, ChainRolledBack truncates the history
 * (`dropWhile (slot > rollbackChainSlot)`, falling back to defaultChainState),
 * and a Checkpoint resets it from the embedded head chain state.
 *
 * No IO: this module only imports pure headLogic modules.
 */
import {
  chainStatePoint,
  chainStateSlot,
  type ChainPoint,
  type ChainSlot,
  type ChainStateAt,
  type StateChanged,
} from "./types";
import { getChainState } from "./state";

/** `ChainStateHistory tx` (Hydra.Chain.Types). `history` is non-empty. */
export interface ChainStateHistory {
  /** The sequence of known chain states, ordered from most recent to oldest. */
  readonly history: readonly ChainStateAt[];
  /** Last known chain point (`setLastKnown` / `pushNewState`). */
  readonly lastKnown: ChainPoint;
  /** Fallback when rolling back beyond known history. */
  readonly defaultChainState: ChainStateAt;
}

/** `Ord ChainPoint`: genesis < points; points compare by slot then header hash. */
export function compareChainPoints(a: ChainPoint, b: ChainPoint): number {
  if (a.kind === "ChainPointAtGenesis" && b.kind === "ChainPointAtGenesis") return 0;
  if (a.kind === "ChainPointAtGenesis") return -1;
  if (b.kind === "ChainPointAtGenesis") return 1;
  if (a.slot !== b.slot) return a.slot < b.slot ? -1 : 1;
  const len = Math.max(a.hash.length, b.hash.length);
  for (let i = 0; i < len; i += 1) {
    const x = a.hash[i] ?? 0;
    const y = b.hash[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

export function chainPointEquals(a: ChainPoint, b: ChainPoint): boolean {
  return compareChainPoints(a, b) === 0;
}

function maxChainPoint(a: ChainPoint, b: ChainPoint): ChainPoint {
  return compareChainPoints(a, b) >= 0 ? a : b;
}

/** `initHistory cs`: one element, lastKnown = point, defaultChainState = cs. */
export function initHistory(chainState: ChainStateAt): ChainStateHistory {
  return {
    history: [chainState],
    lastKnown: chainStatePoint(chainState),
    defaultChainState: chainState,
  };
}

/** `ChainStateHistory.currentState`: the head of history (most recent). */
export function currentState(history: ChainStateHistory): ChainStateAt {
  const head = history.history[0];
  if (head === undefined) {
    throw new Error("ChainStateHistory: empty history (invariant violated)");
  }
  return head;
}

/** `pushNewState cs h`: prepend cs, lift lastKnown to max(lastKnown, point cs). */
export function pushNewState(chainState: ChainStateAt, history: ChainStateHistory): ChainStateHistory {
  return {
    history: [chainState, ...history.history],
    lastKnown: maxChainPoint(history.lastKnown, chainStatePoint(chainState)),
    defaultChainState: history.defaultChainState,
  };
}

/** `setLastKnown cp h`: replace lastKnown only. */
export function setLastKnown(point: ChainPoint, history: ChainStateHistory): ChainStateHistory {
  return { ...history, lastKnown: point };
}

/**
 * `rollbackHistory rollbackChainSlot h`:
 * `NE.dropWhile (\cs -> chainStateSlot cs > rollbackChainSlot) history`, with
 * `defaultChainState :| []` when everything is dropped; lastKnown becomes the
 * point of the restored head.
 *
 * The rollback point is the last common block, so an observation AT the
 * rollback slot is retained (strict `>` removes only later observations).
 */
export function rollbackHistory(rollbackChainSlot: ChainSlot, history: ChainStateHistory): ChainStateHistory {
  let firstKept = -1;
  for (let i = 0; i < history.history.length; i += 1) {
    const cs = history.history[i]!;
    if (chainStateSlot(cs) <= rollbackChainSlot) {
      firstKept = i;
      break;
    }
  }
  const rolledBack = firstKept >= 0 ? history.history.slice(firstKept) : [history.defaultChainState];
  const head = rolledBack[0]!;
  return {
    history: rolledBack,
    lastKnown: chainStatePoint(head),
    defaultChainState: history.defaultChainState,
  };
}

/** `prefixOf ch`: known chain prefix (lastKnown prepended when it differs from head). */
export function prefixOf(history: ChainStateHistory): readonly ChainPoint[] {
  const historyPoints = history.history.map((cs) => chainStatePoint(cs));
  const headPoint = historyPoints[0] ?? chainStatePoint(currentState(history));
  if (chainPointEquals(history.lastKnown, headPoint)) return historyPoints;
  return [history.lastKnown, ...historyPoints];
}

/** StateChanged constructors that carry a new ChainStateAt (aggregateChainStateHistory). */
export function stateChangeChainState(event: StateChanged): ChainStateAt | null {
  switch (event.kind) {
    case "HeadOpened":
    case "DepositRecorded":
    case "DepositRecovered":
    case "CommitFinalized":
    case "DecommitFinalized":
    case "HeadClosed":
    case "HeadContested":
    case "HeadFannedOut":
    case "HeadPartialFannedOut":
    case "ChainRolledBack":
      return event.chainState;
    default:
      return null;
  }
}

export function stateChangeSlot(event: StateChanged): ChainSlot | null {
  const cs = stateChangeChainState(event);
  return cs === null ? null : chainStateSlot(cs);
}

/**
 * `aggregateChainStateHistory history event`: pure fold over StateChanged.
 * Exact port of Hydra/HeadLogic/State/ChainHistory.hs at the pinned commit.
 */
export function aggregateChainStateHistory(
  history: ChainStateHistory,
  event: StateChanged,
): ChainStateHistory {
  switch (event.kind) {
    case "HeadOpened":
    case "DepositRecorded":
    case "DepositRecovered":
    case "CommitFinalized":
    case "DecommitFinalized":
    case "HeadClosed":
    case "HeadContested":
    case "HeadFannedOut":
    case "HeadPartialFannedOut":
      return pushNewState(event.chainState, history);
    case "ChainRolledBack":
      return rollbackHistory(chainStateSlot(event.chainState), history);
    case "TickObserved":
      return setLastKnown(event.chainPoint, history);
    case "Checkpoint":
      return initHistory(getChainState(event.state.headState));
    default:
      return history;
  }
}

/**
 * Event-sourcing rollback filter: drop events whose observed ChainStateAt is
 * strictly after the rollback point; events at the rollback slot are retained
 * (the rollback point is the last common block). Non-chain events are kept in
 * order. Replaying the retained events restores the state from before the
 * rolled-back observation (e.g. an HeadClosed/HeadContested at a later slot).
 */
export function rollbackObservedEvents<const E extends StateChanged>(
  events: readonly E[],
  rollbackChainSlot: ChainSlot,
): E[] {
  return events.filter((event) => {
    const slot = stateChangeSlot(event);
    return slot === null || slot <= rollbackChainSlot;
  });
}
