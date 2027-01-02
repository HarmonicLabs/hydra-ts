/**
 * Slice 37 — chain-state history for the observation / chain-sync layer.
 *
 * Re-exports the slice-24 chain state history (Hydra.Chain.Types
 * `ChainStateHistory`, `initHistory`, `pushNewState`, `setLastKnown`,
 * `rollbackHistory`, `prefixOf`, `aggregateChainStateHistory`,
 * `rollbackObservedEvents`) and adds the small pure wrappers the chain sync
 * layer needs:
 *
 *  - `newHistory` / `pushHistory`: push each observed `ChainStateAt` (from a
 *    Hydra protocol observation) as the new current state;
 *  - `rollbackToSlot` / `rollbackToPoint`: truncate by the rollback ChainSlot
 *    (`dropWhile (\cs -> chainStateSlot cs > rollbackChainSlot)`, falling back
 *    to `defaultChainState`) and return the restored current state.
 *
 * `chainSlotFromPoint` maps `ChainPointAtGenesis` to ChainSlot 0, so rolling
 * back to genesis restores the initial `ChainStateAt` (empty spendableUTxO,
 * recordedAt Nothing) unless a state was recorded at slot 0.
 *
 * Pure module: no IO, imports only pure chain/headLogic modules.
 */
import {
  type ChainPoint,
  type ChainSlot,
  type ChainStateAt,
} from "../headLogic/types.ts";
import {
  type ChainStateHistory,
  currentState,
  initHistory,
  pushNewState,
  rollbackHistory,
} from "../headLogic/chainHistory.ts";
import { chainSlotFromPoint } from "./chainState.ts";

export {
  compareChainPoints,
  chainPointEquals,
  initHistory,
  currentState,
  pushNewState,
  setLastKnown,
  rollbackHistory,
  prefixOf,
  aggregateChainStateHistory,
  rollbackObservedEvents,
} from "../headLogic/chainHistory.ts";
export type { ChainStateHistory } from "../headLogic/chainHistory.ts";

/** `initHistory` with `initialChainState()` as the default initial value. */
export function newHistory(chainState: ChainStateAt): ChainStateHistory {
  return initHistory(chainState);
}

/** `pushNewState`: prepend the freshly observed chain state. */
export function pushHistory(
  history: ChainStateHistory,
  chainState: ChainStateAt,
): ChainStateHistory {
  return pushNewState(chainState, history);
}

export interface RollbackOutcome {
  readonly history: ChainStateHistory;
  /** The restored current chain state (`currentState` of the rolled-back history). */
  readonly chainState: ChainStateAt;
}

/** `rollbackHistory` by ChainSlot, returning both history and restored state. */
export function rollbackToSlot(
  history: ChainStateHistory,
  rollbackChainSlot: ChainSlot,
): RollbackOutcome {
  const next = rollbackHistory(rollbackChainSlot, history);
  return { history: next, chainState: currentState(next) };
}

/** Roll back to a chain point (genesis -> slot 0). */
export function rollbackToPoint(
  history: ChainStateHistory,
  point: ChainPoint,
): RollbackOutcome {
  return rollbackToSlot(history, chainSlotFromPoint(point));
}
