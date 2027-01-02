/**
 * Slice 39 — Direct backend time handle + unsynced period
 * (`Hydra.Chain.Direct.TimeHandle` + `Hydra.Node.UnsyncedPeriod`).
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0):
 *
 *  - `Hydra/Chain/Direct/TimeHandle.hs`: `TimeHandle { currentPointInTime,
 *    slotFromUTCTime, slotToUTCTime }`; `mkTimeHandle currentSlot systemStart
 *    eraHistory`; `queryTimeHandle` (tip slot, system start, era history);
 *    `newTimeHandleCache` (system start queried once, era history cached and
 *    re-queried when the demanded slot outruns its horizon).
 *  - `Hydra/Node/UnsyncedPeriod.hs`: `UnsyncedPeriod` (NominalDiffTime picos),
 *    `defaultUnsyncedPeriodFor cp = cp * 0.5` in picoseconds; offline mode uses
 *    `maxBound Int` picoseconds to disable the check (`Hydra.Node.mkRunOptions`).
 *
 * The Either Text results of the Haskell functions are kept as
 * `TimeEither<T>` values (`{ ok: true, value } | { ok: false, error }`); the
 * throwing convenience methods raise `TimeConversionException`, matching the
 * exception `chainSyncHandler` throws when a block/rollback slot cannot be
 * converted. The underlying era-history interpreter is slice 38's
 * `N2cTimeHandle` (`mkN2cTimeHandle` / `N2cClient.queryTimeHandle`).
 *
 * Runtime logging: every handle construction / cache refresh / query emits one
 * machine-readable `event=time_handle_* ...` line (no gate log step in slice 39,
 * so these are visible in tests/PR only).
 */
import {
  utcTimeFromPosixMillis,
  type ChainSlot,
  type NominalDiffTime,
  type UtcTime,
} from "../../headLogic/types.ts";
import {
  defaultUnsyncedPeriodFor as defaultUnsyncedPeriodForImpl,
  utcTimeToPosixMs,
  type TimeHandle,
} from "../../headLogic/closeContest.ts";
import {
  N2cError,
  mkN2cTimeHandle,
  type N2cChainPoint,
  type N2cClient,
  type N2cEraHistory,
  type N2cSystemStart,
  type N2cTimeHandle,
} from "./n2c.ts";

// ---------------------------------------------------------------------------
// Either Text / PointInTime / errors
// ---------------------------------------------------------------------------

/** Haskell `Either Text a` as a plain discriminated union. */
export type TimeEither<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: string };

function right<T>(value: T): TimeEither<T> {
  return { ok: true, value };
}

function left<T>(error: string): TimeEither<T> {
  return { ok: false, error };
}

/** `Hydra.Tx.Close.PointInTime = (SlotNo, UTCTime)`: slot start + POSIX ms. */
export interface PointInTime {
  readonly slot: ChainSlot;
  readonly utcTime: UtcTime;
  readonly posixMs: bigint;
}

/** Haskell `TimeConversionException { slotNo, reason }`. */
export class TimeConversionException extends Error {
  readonly slotNo: ChainSlot;
  readonly reason: string;

  constructor(slotNo: ChainSlot, reason: string) {
    super(`TimeConversionException: slot ${slotNo.toString()}: ${reason}`);
    this.name = "TimeConversionException";
    this.slotNo = slotNo;
    this.reason = reason;
  }
}

/** Haskell `DirectTimeHandle` contract over the N2C era-history interpreter. */
export interface DirectTimeHandle {
  /** Slice-38 N2C handle (era-history interpreter + posix ms conversions). */
  readonly n2c: N2cTimeHandle;
  /** `currentPointInTime :: Either Text PointInTime` at the handle's slot. */
  readonly currentPointInTime: TimeEither<PointInTime>;
  /** `slotToUTCTime :: SlotNo -> Either Text UTCTime`. */
  slotToUTCTime(slot: ChainSlot | number | bigint): TimeEither<UtcTime>;
  /** `slotToUTCTimeWith` in POSIX milliseconds (used by close/contest builders). */
  slotToUTCTimeMs(slot: ChainSlot | number | bigint): TimeEither<bigint>;
  /** `slotFromUTCTime :: UTCTime -> Either Text SlotNo`. */
  slotFromUTCTime(time: UtcTime): TimeEither<ChainSlot>;
  /** `slotFromUTCTimeWith` from POSIX milliseconds. */
  slotFromUTCTimeMs(posixMs: bigint): TimeEither<ChainSlot>;
  /** `slotToWallclock` lookups (null outside the horizon). */
  slotToPosixMs(slot: ChainSlot | number | bigint): bigint | null;
  posixMsToSlot(posixMs: bigint): ChainSlot | null;
  /** Linear active-era TimeHandle adapter for headLogic rules (slice 24/37). */
  toChainTimeHandle(): TimeHandle;
  /** Throwing wrappers used by chainSyncHandler. */
  requireSlotToUTCTime(slot: ChainSlot | number | bigint): UtcTime;
  requireSlotFromUTCTimeMs(posixMs: bigint): ChainSlot;
}

function asBigInt(value: number | bigint, what: string): bigint {
  if (typeof value === "number") {
    if (!Number.isInteger(value)) throw new TypeError(`${what}: non-integer ${value}`);
    return BigInt(value);
  }
  return value;
}

// ---------------------------------------------------------------------------
// DirectTimeHandle over N2cTimeHandle
// ---------------------------------------------------------------------------

/** Wrap a slice-38 `N2cTimeHandle` in the Direct Haskell Either interface. */
export function wrapN2cTimeHandle(n2c: N2cTimeHandle): DirectTimeHandle {
  let currentPointInTime: TimeEither<PointInTime>;
  if (n2c.currentPointInTime === null) {
    currentPointInTime = left("current slot is past the era history horizon");
  } else {
    const { slot, posixMs } = n2c.currentPointInTime;
    currentPointInTime = right({
      slot,
      posixMs,
      utcTime: utcTimeFromPosixMillis(posixMs),
    });
  }

  const slotToUTCTimeMs = (slot: ChainSlot | number | bigint): TimeEither<bigint> => {
    const s = asBigInt(slot, "slot");
    const out = n2c.slotToPosixMs(s);
    if (out === null) return left(`slot ${s.toString()} is past the era history horizon`);
    return right(out);
  };

  const slotFromUTCTimeMs = (posixMs: bigint): TimeEither<ChainSlot> => {
    const out = n2c.posixMsToSlot(posixMs);
    if (out === null) {
      return left(`wall-clock time ${posixMs.toString()} is past the era history horizon`);
    }
    return right(out);
  };

  const slotToUTCTime = (slot: ChainSlot | number | bigint): TimeEither<UtcTime> => {
    const res = slotToUTCTimeMs(slot);
    if (!res.ok) return left(res.error);
    return right(utcTimeFromPosixMillis(res.value));
  };

  return {
    n2c,
    currentPointInTime,
    slotToUTCTime,
    slotToUTCTimeMs,
    slotFromUTCTime(time: UtcTime): TimeEither<ChainSlot> {
      return slotFromUTCTimeMs(utcTimeToPosixMs(time));
    },
    slotFromUTCTimeMs,
    slotToPosixMs(slot: ChainSlot | number | bigint): bigint | null {
      return n2c.slotToPosixMs(asBigInt(slot, "slot"));
    },
    posixMsToSlot(posixMs: bigint): ChainSlot | null {
      return n2c.posixMsToSlot(posixMs);
    },
    toChainTimeHandle(): TimeHandle {
      return n2c.toChainTimeHandle();
    },
    requireSlotToUTCTime(slot: ChainSlot | number | bigint): UtcTime {
      const s = asBigInt(slot, "slot");
      const res = slotToUTCTime(s);
      if (!res.ok) throw new TimeConversionException(s, res.error);
      return res.value;
    },
    requireSlotFromUTCTimeMs(posixMs: bigint): ChainSlot {
      const res = slotFromUTCTimeMs(posixMs);
      if (!res.ok) {
        // The requested slot is unknown when the conversion fails; report 0.
        throw new TimeConversionException(0n, res.error);
      }
      return res.value;
    },
  };
}

/**
 * `mkTimeHandle currentSlotNo systemStart eraHistory` from
 * Hydra.Chain.Direct.TimeHandle. `systemStartPosixMs` is the system start in
 * POSIX milliseconds (the `SystemStart` UTCTime); `eraHistory` is the slice-38
 * decoded interpreter.
 */
export function mkTimeHandle(
  currentSlotNo: ChainSlot | number | bigint,
  systemStartPosixMs: bigint,
  eraHistory: N2cEraHistory,
): DirectTimeHandle {
  const n2c = mkN2cTimeHandle(currentSlotNo, systemStartPosixMs, eraHistory);
  const handle = wrapN2cTimeHandle(n2c);
  const slot = asBigInt(currentSlotNo, "currentSlot");
  console.log(
    `event=time_handle kind=mk slot=${slot.toString()} system_start_ms=${systemStartPosixMs.toString()} ` +
      `eras=${eraHistory.summaries.length} horizon=${handle.currentPointInTime.ok ? "true" : "false"} ` +
      `posix_ms=${handle.currentPointInTime.ok ? handle.currentPointInTime.value.posixMs.toString() : "none"} ok=true`,
  );
  return handle;
}

export type DirectTimeHandleFactory = (
  slot: ChainSlot | number | bigint,
) => Promise<DirectTimeHandle>;

/**
 * `newTimeHandleCache`: query system start once, cache era history, and
 * re-query the era history only when the demanded slot cannot be converted
 * with it any more (its horizon was outrun, e.g. after a hard fork or a
 * long-lived cache). A freshly queried era history that still does not cover
 * the slot leaves `currentPointInTime` Left (the failure is reported to the
 * consumer).
 */
export function newTimeHandleCache(
  querySystemStart: () => Promise<N2cSystemStart>,
  queryEraHistory: () => Promise<N2cEraHistory>,
): DirectTimeHandleFactory {
  let systemStartPromise: Promise<N2cSystemStart> | null = null;
  let eraHistoryPromise: Promise<N2cEraHistory> | null = null;
  return async (slot: ChainSlot | number | bigint): Promise<DirectTimeHandle> => {
    const slotBig = asBigInt(slot, "slot");
    const systemStart = await (systemStartPromise ??= querySystemStart());
    let eraHistory = await (eraHistoryPromise ??= queryEraHistory());
    let handle = mkTimeHandle(slotBig, systemStart.posixMs, eraHistory);
    if (!handle.slotToUTCTime(slotBig).ok) {
      eraHistory = await queryEraHistory();
      eraHistoryPromise = Promise.resolve(eraHistory);
      handle = mkTimeHandle(slotBig, systemStart.posixMs, eraHistory);
      console.log(
        `event=time_handle_cache_refresh slot=${slotBig.toString()} eras=${eraHistory.summaries.length} ` +
          `horizon=${handle.currentPointInTime.ok ? "true" : "false"} ok=true`,
      );
    }
    return handle;
  };
}

/** `newCachedTimeHandle` over an N2C client (system start once, era history cached). */
export function newCachedTimeHandle(client: N2cClient): DirectTimeHandleFactory {
  return newTimeHandleCache(
    () => client.querySystemStart(),
    () => client.queryEraHistory(),
  );
}

/** `queryTimeHandle`: tip slot (genesis -> 0), system start, era history. */
export async function queryTimeHandle(
  client: N2cClient,
  options: { timeoutMs?: number } = {},
): Promise<DirectTimeHandle> {
  const n2c = await client.queryTimeHandle(options);
  const handle = wrapN2cTimeHandle(n2c);
  console.log(
    `event=time_handle_query kind=query horizon=${handle.currentPointInTime.ok ? "true" : "false"} ` +
      `slot=${handle.currentPointInTime.ok ? handle.currentPointInTime.value.slot.toString() : "none"} ` +
      `posix_ms=${handle.currentPointInTime.ok ? handle.currentPointInTime.value.posixMs.toString() : "none"} ok=true`,
  );
  return handle;
}

/** `chainPointToSlotNo` for an N2C chain point (origin -> 0). */
export function n2cPointSlot(point: N2cChainPoint): ChainSlot {
  return point === "origin" ? 0n : point.slot;
}

/** Catch a slice-38 `past_horizon` N2cError as a Left Text. */
export function timeConversionError(error: unknown): TimeEither<never> {
  const reason = error instanceof N2cError ? error.message : String(error);
  return left(reason);
}

// ---------------------------------------------------------------------------
// UnsyncedPeriod (Hydra.Node.UnsyncedPeriod) + RunConfig resolution
// ---------------------------------------------------------------------------

/** `UnsyncedPeriod defaultUnsyncedPeriodFor cp = toNominalDiffTime cp * 0.5` (picos). */
export function defaultUnsyncedPeriodFor(contestationPeriodSeconds: bigint | number): NominalDiffTime {
  return defaultUnsyncedPeriodForImpl(asBigInt(contestationPeriodSeconds, "contestationPeriod"));
}

/** `UnsyncedPeriod` value in picoseconds -> seconds (fractional allowed). */
export function unsyncedPeriodToSeconds(periodPicos: NominalDiffTime): number {
  return Number(periodPicos) / 1_000_000_000_000;
}

/** `Hydra.Options` seconds -> NominalDiffTime picoseconds (`realToFrac`). */
export function unsyncedPeriodFromSeconds(seconds: number | bigint): NominalDiffTime {
  // For fractional seconds keep picosecond precision (options parse duration seconds).
  if (typeof seconds === "number") {
    return BigInt(Math.round(seconds * 1_000_000_000_000));
  }
  return seconds * 1_000_000_000_000n;
}

/**
 * Offline chain config disables the unsynced check with `maxBound :: Int`
 * picoseconds (`Hydra.Node.mkRunOptions` offline branch).
 */
export const OFFLINE_UNSYNCED_PERIOD: NominalDiffTime = 9_223_372_036_854_775_807n;

/** Structural chain config slice of `CardanoChainConfig` / `OfflineChainConfig`. */
export type UnsyncedPeriodConfigLike =
  | { readonly kind: "offline" }
  | {
      readonly kind: "cardano";
      /** `Maybe UnsyncedPeriod` in seconds; null -> default half contestation. */
      readonly unsyncedPeriod: number | null;
      readonly contestationPeriod: number | bigint;
    };

/**
 * `Hydra.Node.mkRunOptions` effective unsynced period:
 *  - offline -> `maxBound Int` (check disabled);
 *  - cardano (explicit) -> configured seconds as NominalDiffTime;
 *  - cardano (unset) -> `defaultUnsyncedPeriodFor contestationPeriod`.
 */
export function resolveUnsyncedPeriod(config: UnsyncedPeriodConfigLike): NominalDiffTime {
  if (config.kind === "offline") return OFFLINE_UNSYNCED_PERIOD;
  if (config.unsyncedPeriod === null) return defaultUnsyncedPeriodFor(config.contestationPeriod);
  return unsyncedPeriodFromSeconds(config.unsyncedPeriod);
}
