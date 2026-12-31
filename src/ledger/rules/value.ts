/**
 * Multi-asset value arithmetic for L2 applyTx phase-1 (slice 11).
 *
 * Mirrors cardano-ledger's `MaryValue` balance (`consumed == produced`) and the
 * Babbage/Conway output-size measurements used by gerolamo's
 * `consensus/rules/value.ts` + `ledgerChecks.ts` (`serializedValueSize`,
 * `coinsPerUtxoByte * (160 + size)`).
 *
 * Units are `"lovelace"` or lowercase `policyHex + assetNameHex`; zero
 * quantities are removed so equal maps compare exact balances.
 */
import type { ConwayTxOut } from "@harmoniclabs/cardano-ledger-ts";

export type UnitMap = Map<string, bigint>;

export interface ValueUnitLike {
  readonly unit: string;
  readonly quantity: bigint | number | string;
}

interface RawValueLike {
  toUnits?: () => readonly ValueUnitLike[];
  map?: readonly {
    readonly policy: unknown;
    readonly assets: readonly {
      readonly name: unknown;
      readonly quantity: bigint | number | string;
    }[];
  }[];
}

const toBigInt = (value: bigint | number | string): bigint => {
  if (typeof value === "bigint") return value;
  if (typeof value === "number") return BigInt(Math.trunc(value));
  return BigInt(value);
};

/** Exact units of a cardano-ledger-ts `Value` (or bare lovelace number). */
export function unitsOf(value: unknown): UnitMap {
  const out: UnitMap = new Map();
  if (value === null || value === undefined) return out;
  if (typeof value === "bigint" || typeof value === "number") {
    const q = toBigInt(value);
    if (q !== 0n) out.set("lovelace", q);
    return out;
  }
  const raw = value as RawValueLike;
  if (typeof raw.toUnits === "function") {
    try {
      for (const entry of raw.toUnits()) {
        addUnit(out, normalizeUnit(entry.unit), toBigInt(entry.quantity));
      }
      return out;
    } catch {
      // fall through to the raw `map` shape
    }
  }
  if (Array.isArray(raw.map)) {
    for (const entry of raw.map) {
      const policy = policyHex(entry.policy);
      for (const asset of entry.assets) {
        const q = toBigInt(asset.quantity);
        if (q === 0n) continue;
        const name = typeof asset.name === "string"
          ? asset.name.toLowerCase()
          : asset.name instanceof Uint8Array
            ? Buffer.from(asset.name).toString("hex")
            : "";
        addUnit(out, policy === "" ? "lovelace" : (policy + name).toLowerCase(), q);
      }
    }
  }
  return out;
}

function normalizeUnit(unit: string): string {
  if (unit === "" || unit === "lovelace") return "lovelace";
  return unit.toLowerCase();
}

function policyHex(policy: unknown): string {
  if (policy === null || policy === undefined) return "";
  if (typeof policy === "string") return policy.toLowerCase();
  const stringable = policy as { toString?: () => string };
  if (typeof stringable.toString === "function") {
    const text = stringable.toString().toLowerCase();
    return text === "[object object]" ? "" : text;
  }
  return "";
}

/** Sorted policy ids minted/burned by a `mint` Value. */
export function mintPolicies(mint: unknown): string[] {
  const policies = new Set<string>();
  if (mint === null || mint === undefined) return [];
  const raw = mint as RawValueLike;
  if (typeof raw.toUnits === "function") {
    for (const fromUnits of [raw.toUnits()]) {
      for (const entry of fromUnits) {
        if (entry.unit === "lovelace" || entry.unit === "") continue;
        policies.add(entry.unit.toLowerCase().slice(0, 56));
      }
    }
  }
  if (Array.isArray(raw.map)) {
    for (const entry of raw.map) {
      const p = policyHex(entry.policy);
      if (p !== "") policies.add(p);
    }
  }
  return [...policies].sort();
}

export function addUnit(map: UnitMap, unit: string, quantity: bigint): void {
  const next = (map.get(unit) ?? 0n) + quantity;
  if (next === 0n) map.delete(unit);
  else map.set(unit, next);
}

export function addAll(into: UnitMap, from: UnitMap, sign: 1n | -1n = 1n): void {
  for (const [unit, quantity] of from) addUnit(into, unit, quantity * sign);
}

export function unitsEqual(a: UnitMap, b: UnitMap): boolean {
  if (a.size !== b.size) return false;
  for (const [unit, quantity] of a) {
    if (b.get(unit) !== quantity) return false;
  }
  return true;
}

/** Human-readable difference of consumed vs produced units (gerolamo style). */
export function diffUnits(consumed: UnitMap, produced: UnitMap): string {
  const units = new Set<string>([...consumed.keys(), ...produced.keys()]);
  const parts: string[] = [];
  for (const unit of units) {
    const c = consumed.get(unit) ?? 0n;
    const p = produced.get(unit) ?? 0n;
    if (c !== p) {
      parts.push(`${unit === "lovelace" ? "lovelace" : `${unit.slice(0, 12)}…`}: consumed ${c} ≠ produced ${p}`);
    }
  }
  return parts.slice(0, 4).join("; ");
}

const cborHeadSize = (n: bigint): number =>
  n < 24n ? 1 : n < 256n ? 2 : n < 65536n ? 3 : n < 4294967296n ? 5 : 9;

/** Ledger encodes maps with >23 entries indefinite: 2 header bytes, not 3/4. */
const ledgerMapHeadSize = (n: number): number => (n > 23 ? 2 : cborHeadSize(BigInt(n)));

/** cardano-ledger's own serialised Mary value byte size (maxValSize check). */
export function serializedValueSize(units: UnitMap): number {
  const coin = units.get("lovelace") ?? 0n;
  const policies = new Map<string, Array<{ nameLen: number; q: bigint }>>();
  for (const [unit, q] of units) {
    if (unit === "lovelace" || q === 0n) continue;
    const policy = unit.slice(0, 56);
    const list = policies.get(policy) ?? [];
    policies.set(policy, list);
    list.push({ nameLen: (unit.length - 56) / 2, q });
  }
  const coinSize = cborHeadSize(coin < 0n ? -coin - 1n : coin);
  if (policies.size === 0) return coinSize;
  let size = 1 + coinSize + ledgerMapHeadSize(policies.size);
  for (const assets of policies.values()) {
    size += 2 + 28 + ledgerMapHeadSize(assets.length);
    for (const asset of assets) {
      const abs = asset.q < 0n ? -asset.q - 1n : asset.q;
      size += cborHeadSize(BigInt(asset.nameLen)) + asset.nameLen + cborHeadSize(abs);
    }
  }
  return size;
}

/** Babbage+ min-UTxO: `coinsPerUTxOByte * (160 + serialized output bytes)`. */
export function minUtxoForOutput(out: ConwayTxOut, coinsPerUtxoByte: bigint): bigint {
  const size = out.toCborBytes().length;
  return coinsPerUtxoByte * BigInt(160 + size);
}

/** Units with a negative quantity (valid output values must be non-negative). */
export function negativeUnits(units: UnitMap): Array<{ unit: string; quantity: bigint }> {
  const out: Array<{ unit: string; quantity: bigint }> = [];
  for (const [unit, quantity] of units) {
    if (quantity < 0n) out.push({ unit, quantity });
  }
  return out;
}
