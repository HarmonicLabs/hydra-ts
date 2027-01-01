/**
 * L2 applyTx phase-2 (slice 12): Plutus script context + evaluation.
 *
 * Ports cardano-ledger's Conway script-context translation and phase-2
 * evaluation (`Cardano.Ledger.Conway.TxInfo`, `Botany`/`Alonzo` Plutus
 * script evaluation) using `@harmoniclabs/plutus-machine` as the CEK machine
 * with the ledger cost models from the Hydra-adjusted protocol parameters.
 *
 * Semantics (mirrors hydra-node 2.5.0 `Hydra.Ledger.Cardano.applyTx` and
 * hydra-tx `Hydra.Ledger.Cardano.Evaluate`):
 *
 *  - a redeemer points at a `ScriptPurpose` (spending / minting / certifying /
 *    rewarding / voting / proposing) via `redeemerPointerInverse`; the script is
 *    found in the witness set or in a reference script on a spent/reference
 *    input (all inputs resolved against the Head UTxO);
 *  - contexts are built from the transaction's own bytes exactly as carried
 *    (inputs/outputs sorted as ledger sets, witnesses datums hashed over their
 *    bytes, inline datums decoded from the output bytes, validity bounds
 *    translated with the era clock);
 *  - V1/V2 validators receive `[datum?, redeemer, ScriptContext]` (datum only
 *    for spending, resolved inline first then witness map by hash); V3 gets the
 *    single `ScriptContext` data argument and must return unit;
 *  - the per-redeemer evaluator budget is the declared exUnits in applyTx
 *    validation (`budgetMode: "declared"`); evaluation reports the actual
 *    units spent (`budgetMode: "max"` uses maxTxExecutionUnits as the budget);
 *  - a script that fails (error, V3 non-unit, or budget exhausted) makes phase-2
 *    fail: the ledger accepts that only when `is_valid = false` (then the tx
 *    spends collateral and returns its change, handled in applyTx.ts) and
 *    rejects when the flag disagrees (`ValidationTagMismatch`);
 *  - budget exhaustion names the limit (`exunits_steps_exceeded` /
 *    `exunits_mem_exceeded`).
 *
 * Golden provenance: the preview tx fixtures used by `tests/applytx.phase2.test.ts`
 * carry execution-unit figures independently checked with aiken's `uplc` crate
 * (`tools/uplc-ref eval-tx`, same figures pinned by gerolamo's phase2 tests).
 * `conformance/vectors/ledger.json` is inputs-only until slice 13 appends
 * result vectors (slice 12 must not touch conformance/vectors).
 */
import { blake2b_224, blake2b_256 } from "@harmoniclabs/crypto";
import { toHex } from "@harmoniclabs/uint8array-utils";
import {
  DataConstr,
  DataMap,
  DataList,
  DataB,
  DataI,
  dataFromCbor,
  dataToCbor,
  type Data,
} from "@harmoniclabs/plutus-data";
import { Application, UPLCConst, UPLCBuiltinTag, UPLCDecoder, type UPLCTerm, type UPLCProgram } from "@harmoniclabs/uplc";
import { CEKConst, CEKError, ExBudget, Machine } from "@harmoniclabs/plutus-machine";
import { toCostModelV1, toCostModelV2, toCostModelV3 } from "@harmoniclabs/cardano-costmodels-ts";
import type { ProtocolParameters } from "@harmoniclabs/cardano-ledger-ts";
import { integerOf, protocolMajorOf } from "./rules/params";

// ---------------------------------------------------------------------------
// Ledger cost-model semantics layer
//
// A cost model is a positional list of integers; what is computed from them is
// fixed by the protocol version's *semantics variant* (PlutusLedgerApi.V*.
// EvaluationContext: A/B for pre-Chang V1/V2, D from protocol 11, C/E for V3).
// The bundled `plutus-machine` only knows two shapes (pre-V3 and V3) and its
// `costModelV2ToFakeV3` replaces V1/V2 divide/mod parameters with V3 defaults,
// so for V1/V2 protocol >=9 (verifyEd25519 linear in the message not the
// signature, multiplyInteger on the product of the sizes, own divide/mod
// model) and for the extended 332/350-entry lists it diverges from the ledger.
//
// The compact gzip+base64 blob below carries the language parameter-name
// tables (V1 343, V2 343, V3 361 names, longest protocol-11 lists) and the
// per-variant builtin cost shapes; at evaluation time the machine's builtin
// cost lookup is replaced with functions compiled from the raw lists exactly
// as cardano-ledger's evaluation context does. Machine step costs and CEK
// semantics stay with plutus-machine. (The table is generated from
// cardano-ledger's builtinCostModel*.json / ParamName enumerations; it is
// constant data, not a dependency on gerolamo at runtime.)
// ---------------------------------------------------------------------------

const COST_BUNDLE_B64 =
[
  "H4sIAAAAAAAAA+ybwW7bOBCG3yXnBrCYTdHtLXHTIkDdDeo0l8XCYCQ6JkKRKkV1bfTlt5ZLSpJmhvSeddV8/8wMOZIkSvx5oXkp",
  "6ov3Py8ebr7erDZfblZ3681TdvH+7wteFPfaiRdhL/OqueT2pSmFdvWl1E7YXFTu4g0O1cpUYgiUojT2EHc04YKvqhK6uD04sXZW",
  "6hcqLxpFPdI5Rumh38QsEzJMzy6W2fMH7vgwVjg6Fh0Nir8K9rxh12+JOnAqhO0RQJhcvN5UlTosTe0uxf62KV6EWz58w0yr1sXJ",
  "ettI5aSGpZCxL14aXTtYOjX1hR+E4gdYODX1hR+NzQUsnJr6ws+8hGVjQ1+0dty6poKFkLEvfuIWFo4NnWhnTC3AFuuZoAZorZ9l",
  "7RBha0KF37TEhK0JEhpdJ11KSND39wgiT9QY2/fpLDyYnQkorRC5KcQ3t31HlIVCPnwPIMuhuOBL/pCFgO8UbS1cuwhWmkIoLIUz",
  "dHBKdIU0Wkoty6aMgz600Anzg0KAFzJ7igu+vjdc4V3em6IIOQhMo2hsoKNPzPRUAOIB0DASdtacrHATTcPA3DAS1ggBSBvsxIFO",
  "GGR8gLe1e+ByVE7vOCDZCV6AF+xgAEQSvJydjkL49nEn9J2qxVTTmSChLsQeaz3ADrhQQr+43V9bwguAgI7q+nHHddJJE4X9jAIg",
  "Efsu/bRNlIzzmODRbOKnWgoP50Gceh5MD58WmAopawc2fjAAopJXoMYfhyTtQ+tUcToMCr5IBUcJFkz2wKXFpcEKygktKTTI22bv",
  "moky1ANEsshPek8wzhNzTDw3UFSI2CgnK3WIty1NYv7oMmKw96obpcCbQjAA0/q9MU4K7aJzS4PUBJ+n9NWMVeQYReFuvqOoT8CK",
  "kh9vVTY6NBGSGpszpWhu5OjE6W544qzPod5xBqw69AMjyMQD0Je/bFdx71e09yvUu5K5SLoj02SINaLI6YjCwasuwAdDfxwqrHl2",
  "lucufqWiyZDCiKILi8Heq+MSvlI5LtEr1dH19FH0dBTAG30L3uX8cVCyxF/7B0ZQfI/o7nHJsVZEFUygcMUrROctgOyHsHJ7uCvY",
  "9XX251q+aO4aOxrSwYQmCfykIjDUpMJKriS0WDUIT3E+6pCh25NGR3XkRc3XIq/Y9dvXDKk9SqOTsM532lgbCwDMRqpyWA6uAlL0",
  "C7DICiRg6xYhf5l5LRDh2BJkz6rO2ObqXbb5lG14UUyGeQIAaQ+Y3JSVFfX0gRymYu7ad3ja1wmJOdrxevdoPlnTVMRUJ0r8HKN4",
  "LBstRnc0CIg5qXOuuF01KrUgTACW08GxPBqdNumNTpx2FmvFExBzkpIV2yTnFG1FltSK7PxWpCTA3LEzWpHFWpEltCI7txVxAVhO",
  "aiuyxFYccKTLrdRcPbVXcsJhnyLdlVIpYT8bM5pFDKKdNWqlvoq6UdPnOZgC3L2KPOevkQd+FPKz1QOo76nsDyIITvkofQJc/myf",
  "fh8NvqS/SMOyNIwh2Di3QZlJglBxYB4N8ja8SMOyNIwhGFlSkiB829dF0vsfxbW+shSITSCykgjqazA2qQRj4xXEGDZmyPxp0qe/",
  "T8x/n1LAPqWCfXoJEbT7TlxWShyPJZWSgJOeyZTTFN0SEi9ugS/3/jhwZfvXSidupRvd1AZJYIwP29nJWgisK6BSMueuXUohMqI4",
  "2BeZWQTtVp/kNq0naBLzR+YYhUPdxv2uJJpmBEU9konG6e50aLRbCxdpPwIDPUGfY6UuPkpb/2aIYDTp440pIKSVlSiLTfZ2QURD",
  "IR+oBwAxxL5amQJbyxbbrcyl0G6xSGez7AyWTViyMyKor7mwppquJA48IcjEA/EZ+sZafhjqJ1bk0+OjAcSD/HDKp9gnyEEjQe+t",
  "/fwOhBuaxvLxS3T7VWqNvD31c0pX+QQpRezF6/+kxc5OiyWkJXUtrFsaqYksUKibrACQM09xoY2MeW2qSEYoBHgBV6al0U9cNWLy",
  "grAgzRltXmS0emQmx4riwqrp0bw02nGpa/zLH4WNv931UzhHFx5xzxaxiQiYsRYAFtgn6QLMYLTgVXXYDTrujX5CYuUL2pzRZjYy",
  "k4mSoE/1uBokoG7se0IhwAuZEsUNfiu4Ry7vpwGMIFkcYQBCZh6Fwyt5XQu3PD6dDWMOTUALV0YdHzLG50Q/CQTxoYOZrASnTn7+",
  "eTPcysHmrRzzVo55K8e8lWPeyjFv5Zi3csxbOeatHPNWjnkrx7yVY97KMW/l8LL/2jeD5TZ1MIy+i9ddGDrtIrs27aKLdtc1Q2ya",
  "MuOAa+w0yR2/+7XBIBAII36RxOnZpNNB+hBCGKGjUzkXqByNdpqCe+YNfaVM6oV52PaXNOWhcqByWHVOq229vXO+tOqe82W7N1G/",
  "tg3ZiCaIJogmFyiaTKtQnNFS6uNlUAV7j8VOyHgRlaNrm2cHFmIz6otuRkW4QbhBuEG4QbhBuEG4sRVuUDlQOVA5UDlQOVA5UDlQ",
  "OVA5UDlQOVA5/kWVA5UDlQOVw73K8R6VA5Vjm/VKGvVTm0tVp0XlQOUoD6Fy9JZF5Riyo2wxn1vX8Kxr+LY1vLl1DetW+bbnGCyb",
  "ILAgsCCwILAgsCCwILC8RYGlmDZZFPfsivtWxb25XXG7xvhW6WpCU6ui347Gk9JXrnxOdAnG/Nz1lzTlvT0DpxihtnW8EXV8+zre",
  "fESdEW3z7c9jYQpdrIFUjA3rSt6YSv6ISt58TKUxzfNHnEndyVbF3iGCWoVahVqFWoVaNajCm1SrkHaQdpB2kHaQdpB2kHZspZ0u",
  "5bdjkxNi8ouKyahVqFWoVahVqFWoVahVqFWoVahVqFWoVahVqFWoVahVo9Sqfc5111E2u/pv9un4R6lOx/8t1rvjP9vZ1ewufAiy",
  "+Cma7d/Nirj2kb22EqBFrOIkCjdBnASPQZgsg6d2lipyTH18KjLX66gn9tDkaJm3IGsHNg5WWQ5yqhuspZQ/tsEizbbtHO3w/qQ3",
  "iUPUEp+x0x+sgj58lAY1AZj8CjswmNPQHEI4TazhBIed2ZzKOQxOolunl59N0MZdMsG99x0PUD+YpJGuB6g/yQD1pxqgvuMB6gfZ",
  "BG2cYoDWOJm7UIXLHGYqaCYObcMRLfLPLlxuwm28yGcUfXOJw8F9XfKUtk1Zn26SfiaxPKljMd1mWDcO5nlJNmQmd36qpHxQ+TWq",
  "lVCba2snKS9U0kcNubDr4oLwJr2PgmUc3qZJuDp+XFSz5mL7e9zoqubpyg2AjSLl8p/s+qPExfXnL6SzoyRNVAcMaVqlBOpfIHFi",
  "+AIxhXTfGfscl1dXXybWEg/Hgrt0aXgcVOcXX0XaMr1sPJykQukDWnqG0pzcPhSHVDqiOKlaDHCSZHxgRsSVq6jG279r5zQO7ju3",
  "VvS9ajs/27fRJlwVn/bpJtDHqtrnIhumDYIh7by2KipP1AVQwU+PyeJ0Fin/dSzzHCTF2dbFM18DSpIXm2IGxpSnIc25C9curqqw",
  "ReUpP+KVm+bUbFJ5mLOkdPm8UzFtoVj4eaL5kJLFyVKMlPZounG+llsuSUueTk31e6a7fdpnJO1T3Vd7ttbXdgFJOl9t2rBJ6egH",
  "bSeNpE2KNdl8p+oPYEPUEzXnJOLJOqgU7qQp8S9HKwKaaGfzZtTngyflTvosaYbcOGK1DWMnP5a5OicNOel08phrZ4suu+Sbm5hj",
  "J7tJ+u5mWlWj5n3v7gGPhtqhoQX9jbe/gxzJHoZpnCZ5lfyF+Xj+Nd7YCmH5nqi1sDzdgB65N/SH1e9Er+kovWfd3qLNb5Ep02gc",
  "2rxT2uHVxuBxr6aiSx+cz8QOoZ/h/fB+eD+8H94P74f3w/vh/fB+eD+8H94P74f3w/vh/fB+eD+8H97//Ly/3UagP9Af6A/0B/oD",
  "/YH+QH+gv8XPPtD/BP2vgf5Af6A/0B/oD/QH+gP9gf5Af6D/RNC/MXrN32SAf8A/4B/wD/gH/AP+Af+A/2nA/8DpmP5NkX/qwv0v",
  "kfsPvOOvmP2PHLOgf9A/6B/0D/oH/YP+Qf8H9P8F9A/6B/2D/kH/oH/QP+gf9A/6B/2PRP/Fp9hxmnsTrdK/Tr0d0D/oH/QP+gf9",
  "g/5B/6B/0P9Z9O9oOlab+Pqw/8tm/+3uvCTuP2awAv2B/kB/oD/QH+gP9Af6H6D/V6A/0B/oD/QH+gP9gf5Af6A/0B/oPyH0b4xg",
  "83cZ4B/wD/gH/AP+Af+Af8A/4H868D9wStaYAMP+L5n9D7zjr5j/jxyzbAFgCwBbANgCwBYAtgCwBeAf3wJw3AKw3/8P3XcVnt84",
  "AQA="
].join("");

const MAX_COST = 9223372036854775807n;

interface CShape {
  readonly t: string;
  readonly m?: CShape;
}
interface ShapeEntry {
  readonly cpu: CShape;
  readonly memory: CShape;
}
type ShapeTable = Record<string, ShapeEntry>;
interface CostBundle {
  readonly names: {
    readonly PARAM_NAMES_V1: readonly string[];
    readonly PARAM_NAMES_V2: readonly string[];
    readonly PARAM_NAMES_V3: readonly string[];
  };
  readonly shapes: Readonly<Record<"A" | "B" | "C" | "D" | "E", ShapeTable>>;
}

let costBundleCache: CostBundle | null = null;
function loadCostBundle(): CostBundle {
  if (costBundleCache) return costBundleCache;
  const zipped = Uint8Array.from(Buffer.from(COST_BUNDLE_B64, "base64"));
  const raw = (Bun as unknown as { gunzipSync(bytes: Uint8Array): Uint8Array }).gunzipSync(zipped);
  costBundleCache = JSON.parse(utf8.decode(raw)) as CostBundle;
  return costBundleCache;
}

function namesForLang(lang: 1 | 2 | 3): readonly string[] {
  const b = loadCostBundle();
  return lang === 1 ? b.names.PARAM_NAMES_V1 : lang === 2 ? b.names.PARAM_NAMES_V2 : b.names.PARAM_NAMES_V3;
}

function namedParams(lang: 1 | 2 | 3, values: readonly number[]): Map<string, bigint> {
  const names = namesForLang(lang);
  const out = new Map<string, bigint>();
  for (let i = 0; i < names.length; i += 1) {
    out.set(names[i]!, i < values.length ? BigInt(values[i]!) : MAX_COST);
  }
  return out;
}

function semanticsVariant(lang: 1 | 2 | 3, pv: number): "A" | "B" | "C" | "D" | "E" {
  if (lang === 3) return pv < 11 ? "C" : "E";
  return pv < 9 ? "A" : pv < 11 ? "B" : "D";
}

/** Compile one cost-shape expression over argument sizes (plutus-core CostingFun semantics). */
function compileShape(
  shape: CShape,
  prefix: string,
  named: Map<string, bigint>,
): (x: bigint, y: bigint, z: bigint, u: bigint) => bigint {
  const p = (k: string): bigint => {
    const key = k ? `${prefix}-${k}` : prefix;
    const v = named.get(key);
    if (v === undefined) throw new Error(`cost model lacks ${key}`);
    return v;
  };
  const at = shape.t;
  switch (at) {
    case "constant_cost": {
      const c = p("");
      return () => c;
    }
    case "linear_in_x": {
      const i = p("intercept");
      const s = p("slope");
      return (x) => i + s * x;
    }
    case "linear_in_y":
    case "linear_in_y2": {
      const i = p("intercept");
      const s = p("slope");
      return (_x, y) => i + s * y;
    }
    case "linear_in_z": {
      const i = p("intercept");
      const s = p("slope");
      return (_x, _y, z) => i + s * z;
    }
    case "linear_in_u": {
      const i = p("intercept");
      const s = p("slope");
      return (_x, _y, _z, u) => i + s * u;
    }
    case "added_sizes": {
      const i = p("intercept");
      const s = p("slope");
      return (x, y) => i + s * (x + y);
    }
    case "subtracted_sizes": {
      const i = p("intercept");
      const s = p("slope");
      const m = p("minimum");
      return (x, y) => i + s * (x - y > m ? x - y : m);
    }
    case "multiplied_sizes": {
      const i = p("intercept");
      const s = p("slope");
      return (x, y) => i + s * (x * y);
    }
    case "min_size": {
      const i = p("intercept");
      const s = p("slope");
      return (x, y) => i + s * (x < y ? x : y);
    }
    case "max_size": {
      const i = p("intercept");
      const s = p("slope");
      return (x, y) => i + s * (x > y ? x : y);
    }
    case "linear_in_x_and_y": {
      const i = p("intercept");
      const s1 = p("slope1");
      const s2 = p("slope2");
      return (x, y) => i + s1 * x + s2 * y;
    }
    case "linear_in_y_and_z": {
      const i = p("intercept");
      const s1 = p("slope1");
      const s2 = p("slope2");
      return (_x, y, z) => i + s1 * y + s2 * z;
    }
    case "linear_in_max_yz": {
      const i = p("intercept");
      const s = p("slope");
      return (_x, y, z) => i + s * (y > z ? y : z);
    }
    case "linear_on_diagonal": {
      const i = p("intercept");
      const s = p("slope");
      const c = p("constant");
      return (x, y) => (x === y ? i + s * x : c);
    }
    case "literal_in_y_or_linear_in_z": {
      const i = p("intercept");
      const s = p("slope");
      return (_x, y, z) => (y === 0n ? i + s * z : y);
    }
    case "quadratic_in_x": {
      const c0 = p("c0");
      const c1 = p("c1");
      const c2 = p("c2");
      return (x) => c0 + c1 * x + c2 * x * x;
    }
    case "quadratic_in_y": {
      const c0 = p("c0");
      const c1 = p("c1");
      const c2 = p("c2");
      return (_x, y) => c0 + c1 * y + c2 * y * y;
    }
    case "quadratic_in_z": {
      const c0 = p("c0");
      const c1 = p("c1");
      const c2 = p("c2");
      return (_x, _y, z) => c0 + c1 * z + c2 * z * z;
    }
    case "quadratic_in_x_and_y": {
      const c00 = p("c00");
      const c10 = p("c10");
      const c01 = p("c01");
      const c20 = p("c20");
      const c11 = p("c11");
      const c02 = p("c02");
      const m = p("minimum");
      return (x, y) => {
        const r = c00 + c10 * x + c01 * y + c20 * x * x + c11 * x * y + c02 * y * y;
        return r < m ? m : r;
      };
    }
    case "exp_mod_cost": {
      const c00 = p("coefficient00");
      const c11 = p("coefficient11");
      const c12 = p("coefficient12");
      return (x, y, z) => {
        const c0 = c00 + c11 * y * z + c12 * y * z * z;
        return x <= z ? c0 : c0 + c0 / 2n;
      };
    }
    case "with_interaction_in_x_and_y": {
      const c00 = p("c00");
      const c10 = p("c10");
      const c01 = p("c01");
      const c11 = p("c11");
      return (x, y) => c00 + c10 * x + c01 * y + c11 * x * y;
    }
    case "const_above_diagonal": {
      const c = p("constant");
      const inner = compileShape(shape.m!, `${prefix}-model-arguments`, named);
      return (x, y, z, u) => (x < y ? c : inner(x, y, z, u));
    }
    case "above_and_below_diagonal": {
      const inner = compileShape(shape.m!, `${prefix}-model-arguments`, named);
      return (x, y, z, u) => inner(x > y ? x : y, x > y ? y : x, z, u);
    }
  }
  throw new Error(`unsupported cost shape ${at}`);
}

function clampCost(v: bigint): bigint {
  if (v < 0n) return 0n;
  return v > MAX_COST ? MAX_COST : v;
}

interface CompiledCostFn {
  readonly at: (x: bigint, y?: bigint, z?: bigint, u?: bigint) => bigint;
}
interface CompiledBuiltinCost {
  readonly cpu: CompiledCostFn;
  readonly mem: CompiledCostFn;
}

const BUILTIN_NAME_BY_TAG: Array<string | undefined> = [];
for (const [name, value] of Object.entries(UPLCBuiltinTag as unknown as Record<string, string | number>)) {
  if (typeof value === "number") BUILTIN_NAME_BY_TAG[value] = name;
}

const costTableCache = new WeakMap<object, Map<string, Map<number, CompiledBuiltinCost>>>();

function compiledCostTable(lang: 1 | 2 | 3, pv: number, raw: readonly number[]): Map<number, CompiledBuiltinCost> {
  const variant = semanticsVariant(lang, pv);
  let byKey = costTableCache.get(raw);
  if (!byKey) {
    byKey = new Map();
    costTableCache.set(raw, byKey);
  }
  const key = `${lang}:${variant}`;
  const hit = byKey.get(key);
  if (hit) return hit;
  const shapes = loadCostBundle().shapes[variant];
  const named = namedParams(lang, raw);
  const table = new Map<number, CompiledBuiltinCost>();
  for (let tag = 0; tag < BUILTIN_NAME_BY_TAG.length; tag += 1) {
    const name = BUILTIN_NAME_BY_TAG[tag];
    if (!name) continue;
    const entry = shapes[name];
    if (!entry) continue;
    try {
      const cpu = compileShape(entry.cpu, `${name}-cpu-arguments`, named);
      const mem = compileShape(entry.memory, `${name}-memory-arguments`, named);
      table.set(tag, {
        cpu: { at: (x, y = 0n, z = 0n, u = 0n) => clampCost(cpu(x, y, z, u)) },
        mem: { at: (x, y = 0n, z = 0n, u = 0n) => clampCost(mem(x, y, z, u)) },
      });
    } catch {
      // parameter set of this language lacks the builtin (builtin not available to it)
    }
  }
  byKey.set(key, table);
  return table;
}

/** Replace plutus-machine's builtin cost lookup with ledger-semantics costs. */
function patchMachineCosts(machine: Machine, lang: 1 | 2 | 3, pv: number, raw: readonly number[]): void {
  const ev = (machine as unknown as {
    builtinEvaluator?: {
      getBuiltinCostFunc?: (tag: number) => unknown;
      appendString?: (a: unknown, b: unknown) => unknown;
      equalsString?: (a: unknown, b: unknown) => unknown;
      encodeUtf8?: (a: unknown) => unknown;
      machineBudget?: { sub(cost: { mem: bigint; cpu: bigint }): void };
    };
  }).builtinEvaluator;
  if (!ev || typeof ev.getBuiltinCostFunc !== "function") return;
  const original = ev.getBuiltinCostFunc.bind(ev) as (tag: number) => unknown;
  const table = compiledCostTable(lang, pv, raw);
  ev.getBuiltinCostFunc = (tag: number): unknown => {
    const cost = table.get(tag);
    if (!cost) return original(tag);
    const wrap = (fn: CompiledCostFn): { at: (x: bigint, y: bigint, z?: bigint, u?: bigint) => bigint } => ({
      at: (x, y, z, u) => fn.at(x, y, z, u),
    });
    return { cpu: wrap(cost.cpu), mem: wrap(cost.mem) };
  };
  // Protocol 11 semantics variants D/E (and F/G): TextCostedByByteLength —
  // `appendString` / `equalsString` / `encodeUtf8` measure text by UTF-8 bytes
  // `quot` 4 (`floor(byteLength / 4)`), not by code points as plutus-machine does.
  if (pv >= 11 && ev.appendString && ev.equalsString && ev.encodeUtf8 && ev.machineBudget) {
    const evAny = ev as unknown as {
      appendString: (a: unknown, b: unknown) => unknown;
      equalsString: (a: unknown, b: unknown) => unknown;
      encodeUtf8: (a: unknown) => unknown;
      machineBudget: { sub(cost: { mem: bigint; cpu: bigint }): void };
      getBuiltinCostFunc: (tag: number) => unknown;
    };
    const origAppendString = evAny.appendString;
    const origEqualsString = evAny.equalsString;
    const origEncodeUtf8 = evAny.encodeUtf8;
    const textWords = (s: string): bigint => BigInt(Math.floor(Buffer.byteLength(s, "utf8") / 4));
    const strOf = (v: unknown): string | undefined => {
      const c = v as { tag?: number; value?: unknown } | undefined;
      return c !== undefined && c.tag === 0 && typeof c.value === "string" ? c.value : undefined;
    };
    const charge = (tag: number, sizes: readonly bigint[]): void => {
      const f = evAny.getBuiltinCostFunc(tag) as {
        cpu: { at: (...args: bigint[]) => bigint };
        mem: { at: (...args: bigint[]) => bigint };
      };
      evAny.machineBudget.sub({
        mem: f.mem.at(...(sizes as bigint[])),
        cpu: f.cpu.at(...(sizes as bigint[])),
      });
    };
    evAny.appendString = (a, b) => {
      const x = strOf(a);
      const y = strOf(b);
      if (x === undefined || y === undefined) return origAppendString(a, b);
      charge(UPLCBuiltinTag.appendString as number, [textWords(x), textWords(y)]);
      return CEKConst.str(x + y);
    };
    evAny.equalsString = (a, b) => {
      const x = strOf(a);
      const y = strOf(b);
      if (x === undefined || y === undefined) return origEqualsString(a, b);
      charge(UPLCBuiltinTag.equalsString as number, [textWords(x), textWords(y)]);
      return CEKConst.bool(x === y);
    };
    evAny.encodeUtf8 = (a) => {
      const x = strOf(a);
      if (x === undefined) return origEncodeUtf8(a);
      charge(UPLCBuiltinTag.encodeUtf8 as number, [textWords(x)]);
      return CEKConst.byteString(Uint8Array.from(Buffer.from(x, "utf8")));
    };
  }
}

// ---------------------------------------------------------------------------
// Minimal span-preserving CBOR reader (same shape as gerolamo's context reader)
// ---------------------------------------------------------------------------

type CNode =
  | { t: "u"; v: bigint; s: number; e: number }
  | { t: "n"; v: bigint; s: number; e: number }
  | { t: "b"; v: Uint8Array; s: number; e: number }
  | { t: "s"; v: string; s: number; e: number }
  | { t: "a"; v: CNode[]; s: number; e: number }
  | { t: "m"; v: Array<[CNode, CNode]>; s: number; e: number }
  | { t: "tag"; tag: number; v: CNode; s: number; e: number }
  | { t: "simple"; v: number | boolean | null | undefined; s: number; e: number };

const SMALL: bigint[] = [];
for (let n = 0; n < 256; n += 1) SMALL.push(BigInt(n));
const utf8 = new TextDecoder();

function parseCbor(b: Uint8Array): CNode {
  let p = 0;
  const len = b.length;
  const arg = (ai: number): number | bigint => {
    if (ai < 24) return ai;
    if (ai === 24) {
      if (p + 1 > len) throw new Error("cbor: out of input");
      return b[p++]!;
    }
    if (ai === 25) {
      if (p + 2 > len) throw new Error("cbor: out of input");
      const v = (b[p]! << 8) | b[p + 1]!;
      p += 2;
      return v;
    }
    if (ai === 26) {
      if (p + 4 > len) throw new Error("cbor: out of input");
      const v = ((b[p]! << 24) >>> 0) + ((b[p + 1]! << 16) | (b[p + 2]! << 8) | b[p + 3]!);
      p += 4;
      return v;
    }
    if (ai === 27) {
      if (p + 8 > len) throw new Error("cbor: out of input");
      const hi = ((b[p]! << 24) >>> 0) + ((b[p + 1]! << 16) | (b[p + 2]! << 8) | b[p + 3]!);
      const lo = ((b[p + 4]! << 24) >>> 0) + ((b[p + 5]! << 16) | (b[p + 6]! << 8) | b[p + 7]!);
      p += 8;
      return hi < 0x200000 ? hi * 4294967296 + lo : (BigInt(hi) << 32n) | BigInt(lo);
    }
    if (ai === 31) return -1;
    throw new Error(`cbor: additional info ${ai}`);
  };
  const big = (v: number | bigint): bigint => (typeof v === "bigint" ? v : v < 256 ? SMALL[v]! : BigInt(v));
  const count = (v: number | bigint): number => {
    if (typeof v !== "number") throw new Error("cbor: out of input");
    return v;
  };
  const atBreak = (): boolean => {
    if (p >= len) throw new Error("cbor: out of input");
    if (b[p] !== 0xff) return false;
    p += 1;
    return true;
  };
  const item = (): CNode => {
    const s = p;
    if (p >= len) throw new Error("cbor: out of input");
    const ib = b[p++]!;
    const major = ib >> 5;
    const ai = ib & 31;
    switch (major) {
      case 0: {
        const v = arg(ai);
        if (v === -1) throw new Error("cbor: indefinite uint");
        return { t: "u", v: big(v), s, e: p };
      }
      case 1: {
        const v = arg(ai);
        if (v === -1) throw new Error("cbor: indefinite nint");
        return { t: "n", v: -1n - big(v), s, e: p };
      }
      case 2:
      case 3: {
        const n = count(arg(ai));
        let bytes: Uint8Array;
        if (n !== -1) {
          if (p + n > len) throw new Error("cbor: out of input");
          bytes = b.subarray(p, p + n);
          p += n;
        } else {
          const parts: Uint8Array[] = [];
          let total = 0;
          while (!atBreak()) {
            const c = item();
            const x = c.t === "b" ? c.v : new TextEncoder().encode((c as { v: string }).v);
            parts.push(x);
            total += x.length;
          }
          bytes = new Uint8Array(total);
          let o = 0;
          for (const x of parts) {
            bytes.set(x, o);
            o += x.length;
          }
        }
        return major === 2 ? { t: "b", v: bytes, s, e: p } : { t: "s", v: utf8.decode(bytes), s, e: p };
      }
      case 4: {
        const n = count(arg(ai));
        const v: CNode[] = [];
        if (n === -1) {
          while (!atBreak()) v.push(item());
        } else {
          for (let i = 0; i < n; i += 1) v.push(item());
        }
        return { t: "a", v, s, e: p };
      }
      case 5: {
        const n = count(arg(ai));
        const v: Array<[CNode, CNode]> = [];
        if (n === -1) {
          while (!atBreak()) {
            const k = item();
            v.push([k, item()]);
          }
        } else {
          for (let i = 0; i < n; i += 1) {
            const k = item();
            v.push([k, item()]);
          }
        }
        return { t: "m", v, s, e: p };
      }
      case 6: {
        const tag = Number(arg(ai));
        return { t: "tag", tag, v: item(), s, e: p };
      }
      case 7: {
        if (ai === 20) return { t: "simple", v: false, s, e: p };
        if (ai === 21) return { t: "simple", v: true, s, e: p };
        if (ai === 22) return { t: "simple", v: null, s, e: p };
        if (ai === 23) return { t: "simple", v: undefined, s, e: p };
        if (ai === 24) {
          if (p + 1 > len) throw new Error("cbor: out of input");
          p += 1;
          return { t: "simple", v: b[p - 1]!, s, e: p };
        }
        if (ai === 25) {
          p += 2;
          return { t: "simple", v: NaN, s, e: p };
        }
        if (ai === 26) {
          p += 4;
          return { t: "simple", v: NaN, s, e: p };
        }
        if (ai === 27) {
          p += 8;
          return { t: "simple", v: NaN, s, e: p };
        }
        return { t: "simple", v: ai, s, e: p };
      }
      default:
        throw new Error("cbor: unreachable");
    }
  };
  return item();
}

function arr(n: CNode | undefined): CNode[] {
  if (!n) return [];
  if (n.t === "tag") return arr(n.v);
  if (n.t === "a") return n.v;
  throw new Error(`cbor: expected array, got ${n.t}`);
}

function map(n: CNode | undefined): Array<[CNode, CNode]> {
  if (!n) return [];
  if (n.t === "tag") return map(n.v);
  if (n.t === "m") return n.v;
  throw new Error(`cbor: expected map, got ${n.t}`);
}

function uintOf(n: CNode | undefined): bigint {
  if (n?.t !== "u") throw new Error(`cbor: expected uint, got ${n?.t}`);
  return n.v;
}

function intOf(n: CNode | undefined): bigint {
  if (n?.t === "u" || n?.t === "n") return n.v;
  throw new Error(`cbor: expected int, got ${n?.t}`);
}

function bytesOf(n: CNode | undefined): Uint8Array {
  if (n?.t !== "b") throw new Error(`cbor: expected bytes, got ${n?.t}`);
  return n.v;
}

function isNull(n: CNode | undefined): boolean {
  return !n || (n.t === "simple" && (n.v === null || n.v === undefined));
}

function field(m: Array<[CNode, CNode]>, k: number): CNode | undefined {
  for (const [key, v] of m) {
    if (key.t === "u" && key.v === BigInt(k)) return v;
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Plutus Data helpers (root @harmoniclabs/plutus-data instances)
// ---------------------------------------------------------------------------

const C = (tag: number | bigint, fields: Data[] = []): Data => new DataConstr(BigInt(tag), fields);
const I = (n: bigint | number): Data => new DataI(BigInt(n));
const B = (b: Uint8Array): Data => new DataB(b);
const L = (xs: Data[]): Data => new DataList(xs);
const M = (ps: Array<[Data, Data]>): Data => new DataMap(ps.map(([fst, snd]) => ({ fst, snd })));
const NOTHING = C(1);
const Just = (d: Data): Data => C(0, [d]);
const EMPTY = new Uint8Array(0);
const hx = (h: string): Uint8Array => new Uint8Array(Buffer.from(h, "hex"));
const hexOf = (b: Uint8Array): string => Buffer.from(b).toString("hex");

function decodeData(bytes: Uint8Array): Data {
  return dataFromCbor(hexOf(bytes));
}
function encodeDataBytes(d: Data): Uint8Array {
  return dataToCbor(d);
}
function dataEq(a: Data, b: Data): boolean {
  const ab = encodeDataBytes(a);
  const bb = encodeDataBytes(b);
  return ab.length === bb.length && Buffer.compare(Buffer.from(ab), Buffer.from(bb)) === 0;
}
function dMapPairs(d: Data): Array<[Data, Data]> {
  return d instanceof DataMap ? d.map.map((e) => [e.fst, e.snd] as [Data, Data]) : [];
}
function dListItems(d: Data): Data[] {
  return d instanceof DataList ? d.list : [];
}

function cmpBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i += 1) {
    if (a[i] !== b[i]) return a[i]! - b[i]!;
  }
  return a.length - b.length;
}

interface Cred {
  readonly script: boolean;
  readonly hash: Uint8Array;
}
const cmpCred = (a: Cred, b: Cred): number =>
  a.script === b.script ? cmpBytes(a.hash, b.hash) : a.script ? -1 : 1;
const credData = (c: Cred): Data => C(c.script ? 1 : 0, [B(c.hash)]);

function credOf(n: CNode): Cred {
  const [k, h] = arr(n);
  return { script: uintOf(k) === 1n, hash: bytesOf(h) };
}

function rewardCred(b: Uint8Array): Cred {
  return { script: (b[0]! & 0x10) !== 0, hash: b.subarray(1, 29) };
}

function credFromData(d: Data): Cred {
  if (!(d instanceof DataConstr)) throw new Error("credential key is not a constructor");
  const f = d.fields;
  return { script: d.constr === 1n, hash: (f[0] as DataB).bytes };
}

/** Union credential-keyed quantity maps (Dijkstra sub-tx only; kept for completeness). */
function mergeCredMap(list: Array<Data | null | undefined>): Data {
  const m = new Map<string, [Data, bigint]>();
  for (const d of list) {
    if (!d) continue;
    for (const [k, v] of dMapPairs(d)) {
      if (!(v instanceof DataI)) continue;
      const q = v.int;
      const e = m.get(hexOf(encodeDataBytes(k)));
      if (e) e[1] += q;
      else m.set(hexOf(encodeDataBytes(k)), [k, q]);
    }
  }
  return M(
    [...m.values()]
      .sort((a, b) => cmpBytes(encodeDataBytes(a[0]), encodeDataBytes(b[0])))
      .map(([k, q]) => [k, I(q)]),
  );
}

function mergeDataMap(list: Array<Data | null | undefined>, laterWins = false): Data {
  const m = new Map<string, [Data, Data]>();
  for (const d of list) {
    if (!d) continue;
    for (const [k, v] of dMapPairs(d)) {
      const h = hexOf(encodeDataBytes(k));
      if (!m.has(h) || laterWins) m.set(h, [k, v]);
    }
  }
  return M([...m.values()].sort((a, b) => cmpBytes(encodeDataBytes(a[0]), encodeDataBytes(b[0]))));
}

function gcd(a: bigint, b: bigint): bigint {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x;
}

function rational(n: CNode): [bigint, bigint] {
  const inner = n.t === "tag" ? n.v : n;
  const [a, b] = arr(inner);
  let num = intOf(a);
  let den = intOf(b);
  if (den < 0n) {
    num = -num;
    den = -den;
  }
  const g = gcd(num, den) || 1n;
  return [num / g, den / g];
}

// ── addresses and values ──

function varNat(b: Uint8Array, p: { i: number }): bigint {
  let v = 0n;
  for (;;) {
    const x = b[p.i++];
    if (x === undefined) return v;
    v = (v << 7n) | BigInt(x & 0x7f);
    if ((x & 0x80) === 0) return v;
  }
}

function addressData(raw: Uint8Array): Data | null {
  const type = raw[0]! >> 4;
  if (type > 7) return null;
  const pay: Cred = { script: (type & 1) === 1, hash: raw.subarray(1, 29) };
  let stake: Data = NOTHING;
  if (type <= 3) {
    stake = Just(C(0, [credData({ script: (type & 2) === 2, hash: raw.subarray(29, 57) })]));
  } else if (type <= 5) {
    const p = { i: 29 };
    const s = varNat(raw, p);
    const t = varNat(raw, p);
    const c = varNat(raw, p);
    stake = Just(C(1, [I(s), I(t), I(c)]));
  }
  return C(0, [credData(pay), stake]);
}

function paymentScriptHash(raw: Uint8Array | null): string | null {
  if (!raw || raw[0] === undefined) return null;
  const type = raw[0] >> 4;
  return type <= 7 && (type & 1) === 1 ? toHex(raw.subarray(1, 29)) : null;
}

type Assets = Map<string, Map<string, bigint>>; // policy hex → asset hex → qty

function valueData(coin: bigint | null, assets: Assets): Data {
  const ps: Array<[Data, Data]> = [];
  if (coin !== null) ps.push([B(EMPTY), M([[B(EMPTY), I(coin)]])]);
  const pols = [...assets.keys()].sort((a, b) => cmpBytes(hx(a), hx(b)));
  for (const p of pols) {
    const as = assets.get(p)!;
    const names = [...as.keys()].sort((a, b) => cmpBytes(hx(a), hx(b)));
    ps.push([B(hx(p)), M(names.map((n) => [B(hx(n)), I(as.get(n)!)]))]);
  }
  return M(ps);
}

function multiAssetOf(n: CNode | undefined): Assets {
  const out: Assets = new Map();
  for (const [p, as] of map(n)) {
    const m = new Map<string, bigint>();
    for (const [a, q] of map(as)) {
      const v = intOf(q);
      if (v !== 0n) m.set(toHex(bytesOf(a)), v);
    }
    if (m.size) out.set(toHex(bytesOf(p)), m);
  }
  return out;
}

function valueOf(n: CNode): { coin: bigint; assets: Assets } {
  if (n.t === "u") return { coin: n.v, assets: new Map() };
  const [c, ma] = arr(n);
  return { coin: uintOf(c), assets: multiAssetOf(ma) };
}

const scriptHashOf = (kind: number, bytes: Uint8Array): Uint8Array => {
  const pre = new Uint8Array(bytes.length + 1);
  pre[0] = kind;
  pre.set(bytes, 1);
  return blake2b_224(pre);
};

/** A resolved output as the context translation needs it. */
export interface OutView {
  readonly raw: Uint8Array | null;
  readonly coin: bigint;
  readonly assets: Assets;
  readonly datumHash: Uint8Array | null;
  readonly inlineDatum: Uint8Array | null;
  readonly refScriptHash: Uint8Array | null;
  readonly refScriptLang: number | null;
  readonly refScriptBytes: Uint8Array | null;
}

function outOfCbor(n: CNode, lang: (hashPrefix: number, bytes: Uint8Array) => Uint8Array): OutView {
  if (n.t === "a") {
    const [a, v, dh] = n.v;
    const val = valueOf(v!);
    const raw = bytesOf(a);
    return {
      raw: raw[0]! >> 4 === 8 ? null : raw,
      ...val,
      datumHash: dh ? bytesOf(dh) : null,
      inlineDatum: null,
      refScriptHash: null,
      refScriptLang: null,
      refScriptBytes: null,
    };
  }
  const m = map(n);
  const raw = bytesOf(field(m, 0));
  const val = valueOf(field(m, 1)!);
  let datumHash: Uint8Array | null = null;
  let inlineDatum: Uint8Array | null = null;
  let refScriptHash: Uint8Array | null = null;
  let refScriptLang: number | null = null;
  let refScriptBytes: Uint8Array | null = null;
  const d = field(m, 2);
  if (d) {
    const [k, v] = arr(d);
    if (uintOf(k) === 0n) datumHash = bytesOf(v);
    else inlineDatum = bytesOf((v as { t?: string }).t === "tag" ? (v as { t: "tag"; v: CNode }).v : v);
  }
  const sr = field(m, 3);
  if (sr) {
    const inner = parseCbor(bytesOf(sr.t === "tag" ? sr.v : sr));
    const [k, body] = arr(inner);
    const kind = Number(uintOf(k));
    const bytes =
      kind === 0
        ? (sr.t === "tag" ? bytesOf(sr.v) : bytesOf(sr)).subarray(body!.s - inner.s, body!.e - inner.s)
        : bytesOf(body);
    refScriptHash = lang(kind, bytes);
    refScriptLang = kind >= 1 && kind <= 3 ? kind : null;
    refScriptBytes = kind >= 1 && kind <= 3 ? bytes : null;
  }
  return {
    raw: raw[0]! >> 4 === 8 ? null : raw,
    ...val,
    datumHash,
    inlineDatum,
    refScriptHash,
    refScriptLang,
    refScriptBytes,
  };
}

export type Purpose =
  | { tag: 0; ref: [Uint8Array, bigint]; key: string }
  | { tag: 1; policy: Uint8Array }
  | { tag: 2; ix: number; cert: CNode }
  | { tag: 3; cred: Cred }
  | { tag: 4; voterTag: number; cred: Cred }
  | { tag: 5; ix: number; proposal: CNode };

export interface Redeemer {
  tag: number;
  index: number;
  data: Data;
  mem: bigint;
  cpu: bigint;
}

export interface ContextInput {
  era: number;
  /** Major protocol version of the epoch. */
  pv: number;
  bodyBytes: Uint8Array;
  witnessSetBytes: Uint8Array;
  /** Resolved inputs keyed `<txIdHex>:<index>`. */
  resolved: Map<string, OutView>;
  /** Slot → POSIX milliseconds (Hydra L2 default: `slot * 1000`). */
  slotToPosixMs: (slot: bigint) => bigint | null;
}

export class ContextError extends Error {}

/** Missing datum for a V1/V2 spending redeemer (a collect error). */
export class MissingDatumError extends ContextError {}

function cerr(m: string): never {
  throw new ContextError(m);
}

// ---------------------------------------------------------------------------
// Script context translation (Conway era, V1/V2/V3; Dijkstra guards omitted)
// ---------------------------------------------------------------------------

export class TxContext {
  readonly era: number;
  readonly pv: number;
  readonly txId: Uint8Array;
  readonly body: Array<[CNode, CNode]>;
  readonly wits: Array<[CNode, CNode]>;
  readonly redeemers: Redeemer[];
  readonly inputs: Array<[Uint8Array, bigint]>;
  readonly refInputs: Array<[Uint8Array, bigint]>;
  readonly policies: Uint8Array[];
  readonly certs: CNode[];
  readonly withdrawals: Array<{ cred: Cred; amount: bigint }>;
  readonly voters: Array<{ voterTag: number; cred: Cred; votes: Array<{ id: [Uint8Array, bigint]; vote: number }> }>;
  readonly proposals: CNode[];
  readonly datums: Map<string, { hash: Uint8Array; data: Data }>;
  /** Witness-set Plutus scripts keyed by script hash hex: language + payload bytes as carried. */
  readonly witnessScripts = new Map<string, { lang: 1 | 2 | 3; bytes: Uint8Array }>();
  private readonly input: ContextInput;
  private infoCache = new Map<number, Data | ContextError>();

  constructor(input: ContextInput) {
    input = { ...input, bodyBytes: Uint8Array.from(input.bodyBytes), witnessSetBytes: Uint8Array.from(input.witnessSetBytes) };
    this.input = input;
    this.era = input.era;
    this.pv = input.pv;
    this.txId = blake2b_256(input.bodyBytes);
    this.body = map(parseCbor(input.bodyBytes));
    this.wits = map(parseCbor(input.witnessSetBytes));
    const refs = (n: CNode | undefined): Array<[Uint8Array, bigint]> => {
      const out = arr(n).map((x) => {
        const [id, ix] = arr(x);
        return [bytesOf(id), uintOf(ix)] as [Uint8Array, bigint];
      });
      out.sort((a, b) => cmpBytes(a[0], b[0]) || (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
      return out.filter(
        (x, i) => i === 0 || cmpBytes(x[0], out[i - 1]![0]) !== 0 || x[1] !== out[i - 1]![1],
      );
    };
    this.inputs = refs(field(this.body, 0));
    this.refInputs = refs(field(this.body, 18));
    this.policies = [...multiAssetOf(field(this.body, 9)).keys()].map(hx).sort(cmpBytes);
    this.certs = arr(field(this.body, 4));
    this.withdrawals = map(field(this.body, 5))
      .map(([ra, amt]) => ({ cred: rewardCred(bytesOf(ra)), amount: uintOf(amt) }))
      .sort((a, b) => cmpCred(a.cred, b.cred));
    this.voters = map(field(this.body, 19))
      .map(([v, ballots]) => {
        const [k, h] = arr(v);
        const kt = Number(uintOf(k));
        const voterTag = kt <= 1 ? 0 : kt <= 3 ? 1 : 2;
        const votes = map(ballots)
          .map(([gid, proc]) => {
            const [id, ix] = arr(gid);
            return {
              id: [bytesOf(id), uintOf(ix)] as [Uint8Array, bigint],
              vote: Number(uintOf(arr(proc)[0])),
            };
          })
          .sort((a, b) => cmpBytes(a.id[0], b.id[0]) || (a.id[1] < b.id[1] ? -1 : a.id[1] > b.id[1] ? 1 : 0));
        return { voterTag, cred: { script: kt === 1 || kt === 3, hash: bytesOf(h) }, votes };
      })
      .sort((a, b) => a.voterTag - b.voterTag || cmpCred(a.cred, b.cred));
    this.proposals = arr(field(this.body, 20));
    // witness datums by hash (hashed over their bytes as carried)
    this.datums = new Map();
    for (const d of arr(field(this.wits, 4))) {
      const bytes = input.witnessSetBytes.subarray(d.s, d.e);
      const hash = blake2b_256(bytes);
      this.datums.set(toHex(hash), { hash, data: decodeData(bytes) });
    }
    const scriptKeys: ReadonlyArray<readonly [number, 1 | 2 | 3]> = [
      [3, 1],
      [6, 2],
      [7, 3],
    ];
    for (const [key, lang] of scriptKeys) {
      for (const s of arr(field(this.wits, key))) {
        const b = bytesOf(s);
        this.witnessScripts.set(toHex(scriptHashOf(lang, b)), { lang, bytes: b });
      }
    }
    const rs = new Map<string, Redeemer>();
    const rn = field(this.wits, 5);
    if (rn && (rn.t === "a" || (rn.t === "tag" && rn.v.t === "a"))) {
      for (const r of arr(rn)) {
        const [t, ix, d, eu] = arr(r);
        const [m, c] = arr(eu);
        const bytes = input.witnessSetBytes.subarray(d!.s, d!.e);
        rs.set(`${uintOf(t)}:${uintOf(ix)}`, {
          tag: Number(uintOf(t)),
          index: Number(uintOf(ix)),
          data: decodeData(bytes),
          mem: uintOf(m),
          cpu: uintOf(c),
        });
      }
    } else if (rn) {
      for (const [k, v] of map(rn)) {
        const [t, ix] = arr(k);
        const [d, eu] = arr(v);
        const [m, c] = arr(eu);
        const bytes = input.witnessSetBytes.subarray(d!.s, d!.e);
        rs.set(`${uintOf(t)}:${uintOf(ix)}`, {
          tag: Number(uintOf(t)),
          index: Number(uintOf(ix)),
          data: decodeData(bytes),
          mem: uintOf(m),
          cpu: uintOf(c),
        });
      }
    }
    this.redeemers = [...rs.values()].sort((a, b) => a.tag - b.tag || a.index - b.index);
  }

  resolvedOut(ref: [Uint8Array, bigint]): OutView | undefined {
    return this.input.resolved.get(`${toHex(ref[0])}:${ref[1]}`);
  }

  purposeOf(r: { tag: number; index: number }): Purpose | null {
    switch (r.tag) {
      case 0: {
        const ref = this.inputs[r.index];
        return ref ? { tag: 0, ref, key: `${toHex(ref[0])}:${ref[1]}` } : null;
      }
      case 1: {
        const p = this.policies[r.index];
        return p ? { tag: 1, policy: p } : null;
      }
      case 2: {
        const c = this.certs[r.index];
        return c ? { tag: 2, ix: r.index, cert: c } : null;
      }
      case 3: {
        const w = this.withdrawals[r.index];
        return w ? { tag: 3, cred: w.cred } : null;
      }
      case 4: {
        const v = this.voters[r.index];
        return v ? { tag: 4, voterTag: v.voterTag, cred: v.cred } : null;
      }
      case 5: {
        const p = this.proposals[r.index];
        return p ? { tag: 5, ix: r.index, proposal: p } : null;
      }
      default:
        return null;
    }
  }

  scriptHashOfPurpose(p: Purpose): string | null {
    switch (p.tag) {
      case 0: {
        const u = this.resolvedOut(p.ref);
        return u ? paymentScriptHash(u.raw) : null;
      }
      case 1:
        return toHex(p.policy);
      case 2: {
        const c = certCredential(p.cert);
        return c?.script ? toHex(c.hash) : null;
      }
      case 3:
        return p.cred.script ? toHex(p.cred.hash) : null;
      case 4:
        return p.cred.script && p.voterTag !== 2 ? toHex(p.cred.hash) : null;
      case 5: {
        const g = proposalPolicy(p.proposal);
        return g ? toHex(g) : null;
      }
    }
  }

  /** The spending input's datum (inline, or by hash from the witness map), or null. */
  spendingDatum(p: Purpose): Data | null {
    if (p.tag !== 0) return null;
    const u = this.resolvedOut(p.ref);
    if (!u) return null;
    if (u.inlineDatum) return decodeData(u.inlineDatum);
    if (u.datumHash) return this.datums.get(toHex(u.datumHash).toLowerCase())?.data ?? null;
    return null;
  }

  /** Whether the spending input's datum came from an inline datum or the witness map. */
  datumSource(p: Purpose): "inline" | "witness" | "none" {
    if (p.tag !== 0) return "none";
    const u = this.resolvedOut(p.ref);
    if (!u) return "none";
    if (u.inlineDatum) return "inline";
    if (u.datumHash && this.datums.has(toHex(u.datumHash).toLowerCase())) return "witness";
    return "none";
  }

  // ── translation ──
  private txOutRef(ref: [Uint8Array, bigint], lang: number): Data {
    return lang === 3 ? C(0, [B(ref[0]), I(ref[1])]) : C(0, [C(0, [B(ref[0])]), I(ref[1])]);
  }

  private txOut(o: OutView, lang: number, source: string): Data | null {
    if (!o.raw) {
      cerr(`ByronTxOutInContext (${source})`);
    }
    const addr = addressData(o.raw!);
    if (!addr) cerr(`ByronTxOutInContext (${source})`);
    const value = valueData(o.coin, o.assets);
    if (lang === 1) {
      if (this.era === 6 && o.refScriptHash) cerr(`ReferenceScriptsNotSupported (${source})`);
      if (o.inlineDatum) cerr(`InlineDatumsNotSupported (${source})`);
      return C(0, [addr, value, o.datumHash ? Just(B(o.datumHash)) : NOTHING]);
    }
    const datum = o.inlineDatum
      ? C(2, [decodeData(o.inlineDatum)])
      : o.datumHash
        ? C(1, [B(o.datumHash)])
        : C(0);
    return C(0, [addr, value, datum, o.refScriptHash ? Just(B(o.refScriptHash)) : NOTHING]);
  }

  private txInInfo(ref: [Uint8Array, bigint], lang: number): Data | null {
    const u = this.resolvedOut(ref);
    if (!u) cerr(`TranslationLogicMissingInput ${toHex(ref[0])}#${ref[1]}`);
    const out = this.txOut(u!, lang, `input ${toHex(ref[0]).slice(0, 12)}#${ref[1]}`);
    return out ? C(0, [this.txOutRef(ref, lang), out]) : null;
  }

  private posix(slot: bigint): bigint {
    const ms = this.input.slotToPosixMs(slot);
    if (ms === null) throw new ContextError(`TimeTranslationPastHorizon: slot ${slot} is outside the known era history`);
    return ms;
  }

  private rangeData(lowerMs: bigint | undefined, upperMs: bigint | undefined): Data {
    const lower = lowerMs !== undefined ? C(0, [C(1, [I(lowerMs)]), C(1)]) : C(0, [C(0), C(1)]);
    const upperClosed = this.era < 7 && lowerMs === undefined;
    const upper = upperMs !== undefined ? C(0, [C(1, [I(upperMs)]), upperClosed ? C(1) : C(0)]) : C(0, [C(2), C(1)]);
    return C(0, [lower, upper]);
  }

  private validRange(): Data {
    const lo = field(this.body, 8);
    const hi = field(this.body, 3);
    const lower = lo ? this.posix(uintOf(lo)) : undefined;
    const upper = hi ? this.posix(uintOf(hi)) : undefined;
    return this.rangeData(lower, upper);
  }

  private dcert(c: CNode): Data {
    const f = arr(c);
    const k = Number(uintOf(f[0]));
    const sc = (): Data => C(0, [credData(credOf(f[1]!))]);
    switch (k) {
      case 0:
      case 7:
        return C(0, [sc()]);
      case 1:
      case 8:
        return C(1, [sc()]);
      case 2:
        return C(2, [sc(), B(bytesOf(f[2]))]);
      case 3:
        return C(3, [B(bytesOf(f[1])), B(bytesOf(f[2]))]);
      case 4:
        return C(4, [B(bytesOf(f[1])), I(uintOf(f[2]))]);
      case 5:
        if (this.era < 7) return C(5);
        break;
      case 6:
        if (this.era < 7) return C(6);
        break;
    }
    return cerr(`CertificateNotSupported (certificate type ${k})`);
  }

  private txCertV3(c: CNode): Data {
    const f = arr(c);
    const k = Number(uintOf(f[0]));
    const cred = (n: CNode): Data => credData(credOf(n));
    const pool = (n: CNode): Data => B(bytesOf(n));
    const bootstrap = this.pv === 9;
    switch (k) {
      case 0:
        return C(0, [cred(f[1]!), NOTHING]);
      case 1:
        return C(1, [cred(f[1]!), NOTHING]);
      case 2:
        return C(2, [cred(f[1]!), C(0, [pool(f[2]!)])]);
      case 3:
        return C(7, [pool(f[1]!), B(bytesOf(f[2]))]);
      case 4:
        return C(8, [pool(f[1]!), I(uintOf(f[2]))]);
      case 7:
        return C(0, [cred(f[1]!), bootstrap ? NOTHING : Just(I(uintOf(f[2])))]);
      case 8:
        return C(1, [cred(f[1]!), bootstrap ? NOTHING : Just(I(uintOf(f[2])))]);
      case 9:
        return C(2, [cred(f[1]!), C(1, [drep(f[2]!)])]);
      case 10:
        return C(2, [cred(f[1]!), C(2, [pool(f[2]!), drep(f[3]!)])]);
      case 11:
        return C(3, [cred(f[1]!), C(0, [pool(f[2]!)]), I(uintOf(f[3]))]);
      case 12:
        return C(3, [cred(f[1]!), C(1, [drep(f[2]!)]), I(uintOf(f[3]))]);
      case 13:
        return C(3, [cred(f[1]!), C(2, [pool(f[2]!), drep(f[3]!)]), I(uintOf(f[4]))]);
      case 14:
        return C(9, [cred(f[1]!), cred(f[2]!)]);
      case 15:
        return C(10, [cred(f[1]!)]);
      case 16:
        return C(4, [cred(f[1]!), I(uintOf(f[2]))]);
      case 17:
        return C(6, [cred(f[1]!), I(uintOf(f[2]))]);
      case 18:
        return C(5, [cred(f[1]!)]);
    }
    return cerr(`CertificateNotSupported (certificate type ${k})`);
  }

  private voterData(v: { voterTag: number; cred: Cred }): Data {
    return v.voterTag === 2 ? C(2, [B(v.cred.hash)]) : C(v.voterTag, [credData(v.cred)]);
  }

  private proposalData(p: CNode): Data {
    const [dep, ra, ga] = arr(p);
    const fields = [I(uintOf(dep)), credData(rewardCred(bytesOf(ra))), govActionData(ga!)];
    return C(0, fields);
  }

  purposeData(p: Purpose, lang: number): Data {
    if (lang === 3) {
      switch (p.tag) {
        case 0:
          return C(1, [this.txOutRef(p.ref, 3)]);
        case 1:
          return C(0, [B(p.policy)]);
        case 2:
          return C(3, [I(p.ix), this.txCertV3(p.cert)]);
        case 3:
          return C(2, [credData(p.cred)]);
        case 4:
          return C(4, [this.voterData(p)]);
        case 5:
          return C(5, [I(p.ix), this.proposalData(p.proposal)]);
      }
    }
    switch (p.tag) {
      case 0:
        return C(1, [this.txOutRef(p.ref, lang)]);
      case 1:
        return C(0, [B(p.policy)]);
      case 2:
        return C(3, [this.dcert(p.cert)]);
      case 3:
        return C(2, [C(0, [credData(p.cred)])]);
    }
    return cerr(`PlutusPurposeNotSupported (tag ${p.tag}) in Plutus V${lang}`);
  }

  scriptInfoData(p: Purpose): Data {
    const sp = this.purposeData(p, 3);
    if (p.tag !== 0) return sp; // same constructors and fields as ScriptPurpose
    if (!(sp instanceof DataConstr)) return cerr("ScriptInfo spending purpose is not a constructor");
    const d = this.spendingDatum(p);
    return C(1, [sp.fields[0]!, d ? Just(d) : NOTHING]);
  }

  txInfo(lang: 1 | 2 | 3): Data {
    const hit = this.infoCache.get(lang);
    if (hit instanceof ContextError) throw hit;
    if (hit) return hit;
    try {
      const d = this.buildTxInfo(lang);
      this.infoCache.set(lang, d);
      return d;
    } catch (e) {
      if (e instanceof ContextError) this.infoCache.set(lang, e);
      throw e;
    }
  }

  private buildTxInfo(lang: 1 | 2 | 3): Data {
    const conway = this.era >= 7;
    if (conway && lang !== 3) {
      if (this.voters.length) cerr("VotingProceduresFieldNotSupported");
      if (this.proposals.length) cerr("ProposalProceduresFieldNotSupported");
      const don = field(this.body, 22);
      if (don && uintOf(don) !== 0n) cerr("TreasuryDonationFieldNotSupported");
      if (field(this.body, 21)) cerr("CurrentTreasuryFieldNotSupported");
    }
    if (lang === 1 && this.era === 6 && this.refInputs.length) cerr("ReferenceInputsNotSupported");
    if (lang === 3 && this.pv >= 11) {
      const ins = new Set(this.inputs.map((r) => `${toHex(r[0])}:${r[1]}`));
      if (this.refInputs.some((r) => ins.has(`${toHex(r[0])}:${r[1]}`))) {
        cerr("ReferenceInputsNotDisjointFromInputs");
      }
    }
    const range = this.validRange();
    const inputs = this.inputs.map((r) => this.txInInfo(r, lang)).filter((x): x is Data => x !== null);
    const refIns = this.refInputs.map((r) => this.txInInfo(r, lang)).filter((x): x is Data => x !== null);
    const outputs = arr(field(this.body, 1))
      .map((o, i) => this.txOut(outOfCbor(o, scriptHashOf), lang, `output ${i}`))
      .filter((x): x is Data => x !== null);
    const fee = uintOf(field(this.body, 2));
    const mintAssets = multiAssetOf(field(this.body, 9));
    const certs = lang === 3 ? this.certs.map((c) => this.txCertV3(c)) : this.certs.map((c) => this.dcert(c));
    const sigs = arr(field(this.body, 14))
      .map(bytesOf)
      .sort(cmpBytes)
      .filter((x, i, all) => i === 0 || cmpBytes(x, all[i - 1]!) !== 0)
      .map(B);
    const datums = [...this.datums.values()].sort((a, b) => cmpBytes(a.hash, b.hash));
    const txId = lang === 3 ? B(this.txId) : C(0, [B(this.txId)]);
    if (lang === 1) {
      return C(0, [
        L(inputs),
        L(outputs),
        valueData(fee, new Map()),
        valueData(0n, mintAssets),
        L(certs),
        L(this.withdrawals.map((w) => C(0, [C(0, [credData(w.cred)]), I(w.amount)]))),
        range,
        L(sigs),
        L(datums.map((d) => C(0, [B(d.hash), d.data]))),
        txId,
      ]);
    }
    const redeemers = M(
      this.redeemers.map((r) => {
        const p = this.purposeOf(r);
        if (!p) cerr(`RedeemerPointerPointsToNothing ${r.tag}:${r.index}`);
        return [this.purposeData(p!, lang), r.data] as [Data, Data];
      }),
    );
    if (lang === 2) {
      return C(0, [
        L(inputs),
        L(refIns),
        L(outputs),
        valueData(fee, new Map()),
        valueData(0n, mintAssets),
        L(certs),
        M(this.withdrawals.map((w) => [C(0, [credData(w.cred)]), I(w.amount)] as [Data, Data])),
        range,
        L(sigs),
        redeemers,
        M(datums.map((d) => [B(d.hash), d.data] as [Data, Data])),
        txId,
      ]);
    }
    const treasury = field(this.body, 21);
    const donation = field(this.body, 22);
    return C(0, [
      L(inputs),
      L(refIns),
      L(outputs),
      I(fee),
      valueData(null, mintAssets),
      L(certs),
      M(this.withdrawals.map((w) => [credData(w.cred), I(w.amount)] as [Data, Data])),
      range,
      L(sigs),
      redeemers,
      M(datums.map((d) => [B(d.hash), d.data] as [Data, Data])),
      txId,
      M(
        this.voters.map(
          (v) =>
            [
              this.voterData(v),
              M(v.votes.map((b) => [C(0, [B(b.id[0]), I(b.id[1])]), C(b.vote)] as [Data, Data])),
            ] as [Data, Data],
        ),
      ),
      L(this.proposals.map((p) => this.proposalData(p))),
      treasury ? Just(I(uintOf(treasury))) : NOTHING,
      donation && uintOf(donation) !== 0n ? Just(I(uintOf(donation))) : NOTHING,
    ]);
  }
}

/** Credential that must witness a certificate (stake / DRep / cold), if any. */
export function certCredential(c: CNode): Cred | null {
  const f = arr(c);
  const k = Number(uintOf(f[0]));
  if (k === 0 || k === 3 || k === 4 || k === 5 || k === 6) return null;
  return f[1] && f[1].t === "a" ? credOf(f[1]) : null;
}

function drep(n: CNode): Data {
  const f = arr(n);
  const k = Number(uintOf(f[0]));
  if (k === 0) return C(0, [credData({ script: false, hash: bytesOf(f[1]) })]);
  if (k === 1) return C(0, [credData({ script: true, hash: bytesOf(f[1]) })]);
  return k === 2 ? C(1) : C(2);
}

export function proposalPolicy(p: CNode): Uint8Array | null {
  const ga = arr(arr(p)[2]);
  const k = Number(uintOf(ga[0]));
  const pol = k === 0 ? ga[3] : k === 2 ? ga[2] : undefined;
  return pol && !isNull(pol) ? bytesOf(pol) : null;
}

function gaid(n: CNode | undefined): Data {
  if (isNull(n)) return NOTHING;
  const [id, ix] = arr(n);
  return Just(C(0, [B(bytesOf(id)), I(uintOf(ix))]));
}
const maybeHash = (n: CNode | undefined): Data => (isNull(n) ? NOTHING : Just(B(bytesOf(n))));

function govActionData(n: CNode): Data {
  const f = arr(n);
  const k = Number(uintOf(f[0]));
  switch (k) {
    case 0:
      return C(0, [gaid(f[1]), changedParams(f[2]!), maybeHash(f[3])]);
    case 1: {
      const [maj, min] = arr(f[2]);
      return C(1, [gaid(f[1]), C(0, [I(uintOf(maj)), I(uintOf(min))])]);
    }
    case 2: {
      const ws = map(f[1])
        .map(([ra, amt]) => ({ cred: rewardCred(bytesOf(ra)), amt: uintOf(amt) }))
        .sort((a, b) => cmpCred(a.cred, b.cred));
      return C(2, [M(ws.map((w) => [credData(w.cred), I(w.amt)] as [Data, Data])), maybeHash(f[2])]);
    }
    case 3:
      return C(3, [gaid(f[1])]);
    case 4: {
      const removed = arr(f[2]).map(credOf).sort(cmpCred);
      const added = map(f[3])
        .map(([c, e]) => ({ cred: credOf(c), epoch: uintOf(e) }))
        .sort((a, b) => cmpCred(a.cred, b.cred));
      const [num, den] = rational(f[4]!);
      return C(4, [
        gaid(f[1]),
        L(removed.map(credData)),
        M(added.map((a) => [credData(a.cred), I(a.epoch)] as [Data, Data])),
        C(0, [I(num), I(den)]),
      ]);
    }
    case 5: {
      const [, pol] = arr(f[2]);
      return C(5, [gaid(f[1]), C(0, [maybeHash(pol)])]);
    }
    case 6:
      return C(6);
  }
  return cerr(`unknown governance action ${k}`);
}

function changedParams(n: CNode): Data {
  const RATIONAL = new Set([9, 10, 11, 33]);
  const THRESHOLDS = new Set([25, 26]);
  const entries = map(n)
    .map(([k, v]) => [Number(uintOf(k)), v] as [number, CNode])
    .sort((a, b) => a[0] - b[0]);
  const rat = (x: CNode): Data => {
    const [a, b] = rational(x);
    return L([I(a), I(b)]);
  };
  return M(
    entries.map(([k, v]): [Data, Data] => {
      let d: Data;
      if (RATIONAL.has(k)) d = rat(v);
      else if (THRESHOLDS.has(k)) d = L(arr(v).map(rat));
      else if (k === 18) {
        d = M(
          map(v)
            .map(([l, ps]) => [I(uintOf(l)), L(arr(ps).map((p) => I(intOf(p))))] as [Data, Data])
            .sort((a, b) => Number((a[0] as DataI).int - (b[0] as DataI).int)),
        );
      } else if (k === 19) d = L(arr(v).map(rat));
      else if (k === 20 || k === 21) d = L(arr(v).map((x) => I(uintOf(x))));
      else if (k === 14) {
        const [maj, min] = arr(v);
        d = L([I(uintOf(maj)), I(uintOf(min))]);
      } else d = I(intOf(v));
      return [I(k), d];
    }),
  );
}

// ---------------------------------------------------------------------------
// Phase-2 evaluation API
// ---------------------------------------------------------------------------

export type Phase2Rule =
  | "script_failed"
  | "validation_tag_mismatch"
  | "exunits_steps_exceeded"
  | "exunits_mem_exceeded"
  | "script_context_error"
  | "missing_datum"
  | "missing_script"
  | "malformed_script"
  | "missing_cost_model"
  | "redeemer_pointer_invalid";

export interface Phase2Failure {
  readonly rule: Phase2Rule;
  readonly class: Phase2Rule;
  readonly message: string;
  readonly details?: Readonly<Record<string, unknown>>;
}

export interface Phase2Units {
  readonly mem: bigint;
  readonly steps: bigint;
}

export interface Phase2RedeemerResult {
  readonly tag: number;
  readonly index: number;
  readonly scriptHash: string | null;
  readonly language: 1 | 2 | 3 | null;
  readonly declared: Phase2Units;
  readonly used?: Phase2Units;
  readonly ok: boolean;
  readonly failure?: Phase2Failure;
  readonly logs?: readonly string[];
}

export interface Phase2Evaluation {
  /** No collect error, every script succeeded (within declared budget), totals within max. */
  readonly ok: boolean;
  /** Present when context construction or a redeemer's script/datum lookup failed. */
  readonly collectFailure?: Phase2Failure;
  readonly failures: readonly Phase2Failure[];
  readonly redeemers: readonly Phase2RedeemerResult[];
  readonly totalUsed: Phase2Units;
}

export interface Phase2Tx {
  readonly body: unknown;
  readonly witnesses: unknown;
  readonly isScriptValid: boolean;
  readonly txBytes: Uint8Array;
  readonly txId: string;
}

export interface Phase2Options {
  readonly era?: number;
  readonly protocolVersion?: number;
  readonly slot?: bigint | number;
  readonly slotToPosixMs?: (slot: bigint) => bigint | null;
  /** "declared": evaluator budget = redeemer's declared exUnits (applyTx validation).
   *  "max": evaluator budget = protocol maxTxExecutionUnits (estimation/goldens). */
  readonly budgetMode?: "declared" | "max";
}

function maxUnitsOf(pp: ProtocolParameters): Phase2Units {
  const mx = (pp as { maxTxExecutionUnits?: unknown }).maxTxExecutionUnits;
  if (mx === null || mx === undefined) return { mem: 14_000_000n, steps: 10_000_000_000n };
  const m = mx as { mem?: unknown; cpu?: unknown; memory?: unknown; steps?: unknown };
  const mem = m.mem !== undefined ? integerOf(m.mem) : integerOf(m.memory);
  const steps = m.cpu !== undefined ? integerOf(m.cpu) : integerOf(m.steps);
  return { mem, steps };
}

function costModelRaw(pp: ProtocolParameters, lang: 1 | 2 | 3): readonly number[] | null {
  const cms = (pp as { costModels?: unknown }).costModels as
    | {
        PlutusScriptV1?: readonly number[];
        PlutusScriptV2?: readonly number[];
        PlutusScriptV3?: readonly number[];
      }
    | undefined;
  if (!cms) return null;
  if (lang === 1) return cms.PlutusScriptV1 ?? null;
  if (lang === 2) return cms.PlutusScriptV2 ?? null;
  return cms.PlutusScriptV3 ?? null;
}

/**
 * Normalise a ledger cost-model list to the keyed form the machine constructor
 * recognises by language. The ledger lists are positional and grew over time
 * (V1 166→332, V2 175→332, V3 251→297→350); the machine classifies a raw
 * list by length alone (≥251 looks like V3, ≥350 like V4), so a long V1/V2
 * list must be zipped with its own key names first. Values past the baseline
 * key count (new builtins appended by later protocol versions) are kept for
 * V3; V1/V2 extras are only needed by builtins the machine costs from V3
 * defaults (see `machineCostModel`).
 */
function machineCostModel(pp: ProtocolParameters, lang: 1 | 2 | 3): unknown | null {
  const raw = costModelRaw(pp, lang);
  if (!raw) return null;
  if (lang === 1) return toCostModelV1(raw.slice(0, 166) as never);
  if (lang === 2) return toCostModelV2(raw.slice(0, 175) as never);
  return toCostModelV3(raw as never);
}

function txSlices(txBytes: Uint8Array): { bodyBytes: Uint8Array; witnessSetBytes: Uint8Array } {
  const root = parseCbor(txBytes);
  if (root.t !== "a" || root.v.length < 2) throw new ContextError("transaction CBOR is not [body, witnesses, ...]");
  const body = root.v[0]!;
  const wits = root.v[1]!;
  return {
    bodyBytes: txBytes.subarray(body.s, body.e),
    witnessSetBytes: txBytes.subarray(wits.s, wits.e),
  };
}

function outViewOfConwayTxOut(out: { toCborBytes?: () => Uint8Array }): OutView {
  if (typeof out.toCborBytes !== "function") throw new ContextError("resolved output cannot be re-encoded to CBOR");
  const bytes = out.toCborBytes();
  return outOfCbor(parseCbor(bytes), scriptHashOf);
}

/**
 * Build the resolved-input view keyed `<txid>:<index>` from the canonical
 * `<txid>#<index>` UTxO map used by applyTx.
 */
function resolvedViews(utxo: ReadonlyMap<string, unknown>): Map<string, OutView> {
  const out = new Map<string, OutView>();
  for (const [key, value] of utxo) {
    const hashIndex = key.lastIndexOf("#");
    if (hashIndex < 0) continue;
    const txid = key.slice(0, hashIndex).toLowerCase();
    const index = Number.parseInt(key.slice(hashIndex + 1), 10);
    if (!Number.isFinite(index)) continue;
    try {
      out.set(`${txid}:${index}`, outViewOfConwayTxOut(value as { toCborBytes?: () => Uint8Array }));
    } catch {
      // malformed output: leave absent so the context reports TranslationLogicMissingInput
    }
  }
  return out;
}

/** Build the script context and the resolved map (exposed for datum-resolution tests). */
export function buildScriptContext(
  tx: Phase2Tx,
  utxo: ReadonlyMap<string, unknown>,
  options: Phase2Options = {},
): { context: TxContext; resolved: Map<string, OutView>; bodyBytes: Uint8Array; witnessSetBytes: Uint8Array } {
  const { bodyBytes, witnessSetBytes } = txSlices(tx.txBytes);
  const resolved = resolvedViews(utxo);
  const era = options.era ?? 7;
  const pv = options.protocolVersion ?? 11;
  const slotToPosixMs = options.slotToPosixMs ?? ((slot: bigint): bigint => slot * 1000n);
  const context = new TxContext({ era, pv, bodyBytes, witnessSetBytes, resolved, slotToPosixMs });
  return { context, resolved, bodyBytes, witnessSetBytes };
}

/** Resolution of one spending input's datum (inline vs witness map). */
export interface DatumResolution {
  readonly source: "inline" | "witness" | "none";
  readonly datum?: Data;
  readonly datumCborHex?: string;
  readonly hash?: string;
}

/**
 * Resolve a spending input's datum as the ledger does: inline datum first,
 * otherwise witness datum map by the output's datum hash.
 */
export function resolveSpendingDatum(
  tx: Phase2Tx,
  utxo: ReadonlyMap<string, unknown>,
  inputTxId: string,
  inputIndex: number | bigint,
  options: Phase2Options = {},
): DatumResolution {
  const { context, resolved } = buildScriptContext(tx, utxo, options);
  const key = `${inputTxId.toLowerCase()}:${BigInt(inputIndex).toString()}`;
  const out = resolved.get(key);
  if (!out) return { source: "none" };
  if (out.inlineDatum) {
    const datum = decodeData(out.inlineDatum);
    return { source: "inline", datum, datumCborHex: hexOf(out.inlineDatum) };
  }
  if (out.datumHash) {
    const hash = toHex(out.datumHash);
    const entry = context.datums.get(hash.toLowerCase());
    if (entry) {
      return { source: "witness", datum: entry.data, datumCborHex: hexOf(encodeDataBytes(entry.data)), hash };
    }
  }
  return { source: "none" };
}

function scriptsForContext(
  ctx: TxContext,
  resolved: Map<string, OutView>,
): Map<string, { lang: 1 | 2 | 3; bytes: Uint8Array }> {
  const scripts = new Map(ctx.witnessScripts);
  for (const ref of [...ctx.inputs, ...ctx.refInputs]) {
    const u = resolved.get(`${toHex(ref[0])}:${ref[1]}`);
    if (!u || !u.refScriptLang || !u.refScriptBytes || !u.refScriptHash) continue;
    if (u.refScriptLang < 1 || u.refScriptLang > 3) continue;
    scripts.set(toHex(u.refScriptHash), { lang: u.refScriptLang as 1 | 2 | 3, bytes: u.refScriptBytes });
  }
  return scripts;
}

function applyProgramArgs(program: UPLCProgram, args: Data[]): UPLCTerm {
  let term: UPLCTerm = program.body;
  for (const arg of args) term = new Application(term, UPLCConst.data(arg));
  return term;
}

interface SingleEval {
  readonly used: Phase2Units;
  readonly ok: boolean;
  readonly failure?: Phase2Failure;
  readonly logs?: readonly string[];
}

function isUnitResult(value: unknown): boolean {
  if (!(value instanceof CEKConst)) return false;
  return value.typeTag === CEKConst.unit.typeTag && value.value === undefined;
}

function budgetFailure(
  kind: "declared" | "max_tx",
  limit: "steps" | "memory",
  budget: bigint,
  used: bigint,
): Phase2Failure {
  const rule: Phase2Rule = limit === "steps" ? "exunits_steps_exceeded" : "exunits_mem_exceeded";
  const label = limit === "steps" ? "steps" : "memory";
  return {
    rule,
    class: rule,
    message:
      kind === "max_tx"
        ? `TransactionBudgetOverspent: ${label} limit ${budget} exceeded (used ${used})`
        : `Plutus validation failed: ExUnitsExceeded (${label} limit ${budget} exceeded, used ${used})`,
    details: { limit, scope: kind, budget: budget.toString(), used: used.toString() },
  };
}

function evaluateProgram(
  term: UPLCTerm,
  lang: 1 | 2 | 3,
  model: unknown,
  rawModel: readonly number[],
  pv: number,
  budget: Phase2Units,
): SingleEval {
  const machine = new Machine(
    model as never,
    new ExBudget({ cpu: budget.steps, mem: budget.mem }),
    { majorProtocolVersion: pv },
  );
  patchMachineCosts(machine, lang, pv, rawModel);
  let result: unknown;
  let spent: ExBudget;
  let logs: readonly string[] = [];
  try {
    const out = machine.eval(term);
    result = out.result;
    spent = out.budgetSpent;
    logs = out.logs;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      used: { mem: 0n, steps: 0n },
      ok: false,
      failure: {
        rule: "script_failed",
        class: "script_failed",
        message: `Plutus validation failed: evaluator error: ${message}`,
        details: { reason: message },
      },
    };
  }
  const used: Phase2Units = { mem: BigInt(spent.mem), steps: BigInt(spent.cpu) };
  if (result instanceof CEKError) {
    const msg = result.msg ?? "explicit error from uplc";
    if (msg === "out of budget") {
      const overSteps = used.steps > budget.steps;
      const overMem = used.mem > budget.mem;
      if (overSteps && overMem) {
        const stepOver = used.steps - budget.steps;
        const memOver = used.mem - budget.mem;
        const limit: "steps" | "memory" = stepOver >= memOver ? "steps" : "memory";
        return {
          used,
          ok: false,
          logs,
          failure: budgetFailure("declared", limit, limit === "steps" ? budget.steps : budget.mem, limit === "steps" ? used.steps : used.mem),
        };
      }
      if (overSteps) {
        return {
          used,
          ok: false,
          logs,
          failure: budgetFailure("declared", "steps", budget.steps, used.steps),
        };
      }
      if (overMem) {
        return {
          used,
          ok: false,
          logs,
          failure: budgetFailure("declared", "memory", budget.mem, used.mem),
        };
      }
      return {
        used,
        ok: false,
        logs,
        failure: {
          rule: "script_failed",
          class: "script_failed",
          message: "Plutus validation failed: out of budget",
          details: { reason: "out of budget" },
        },
      };
    }
    return {
      used,
      ok: false,
      logs,
      failure: {
        rule: "script_failed",
        class: "script_failed",
        message: `Plutus validation failed: ${msg}`,
        details: { reason: msg },
      },
    };
  }
  if (lang === 3 && !isUnitResult(result)) {
    return {
      used,
      ok: false,
      logs,
      failure: {
        rule: "script_failed",
        class: "script_failed",
        message: "Plutus validation failed: a Plutus V3 script must return unit",
        details: { reason: "non-unit result" },
      },
    };
  }
  return { used, ok: true, logs };
}

/**
 * Evaluate every redeemer in the transaction (the ledger's
 * `collectPlutusScriptsWithContext` + `evalScripts`).
 *
 * In `budgetMode: "declared"` (applyTx) the evaluator runs each script with the
 * redeemer's declared exUnits as budget; a script exhausting it fails phase-2
 * with `exunits_steps_exceeded` / `exunits_mem_exceeded`. In `budgetMode: "max"`
 * the budget is maxTxExecutionUnits and the report carries actual units spent.
 */
export function evaluateTxScripts(
  tx: Phase2Tx,
  utxo: ReadonlyMap<string, unknown>,
  pp: ProtocolParameters,
  options: Phase2Options = {},
): Phase2Evaluation {
  const empty: Phase2Units = { mem: 0n, steps: 0n };
  let sliced: { bodyBytes: Uint8Array; witnessSetBytes: Uint8Array };
  try {
    sliced = txSlices(tx.txBytes);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const failure: Phase2Failure = {
      rule: "script_context_error",
      class: "script_context_error",
      message: `CollectErrors: transaction decoding failed: ${message}`,
      details: { reason: message },
    };
    return { ok: false, collectFailure: failure, failures: [failure], redeemers: [], totalUsed: empty };
  }
  const resolved = resolvedViews(utxo);
  const era = options.era ?? 7;
  const pv = options.protocolVersion ?? protocolMajorOf(pp) ?? 11;
  const slotToPosixMs = options.slotToPosixMs ?? ((slot: bigint): bigint => slot * 1000n);
  let ctx: TxContext;
  try {
    ctx = new TxContext({
      era,
      pv,
      bodyBytes: sliced.bodyBytes,
      witnessSetBytes: sliced.witnessSetBytes,
      resolved,
      slotToPosixMs,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const failure: Phase2Failure = {
      rule: "script_context_error",
      class: "script_context_error",
      message: `CollectErrors: transaction decoding failed: ${message}`,
      details: { reason: message },
    };
    return { ok: false, collectFailure: failure, failures: [failure], redeemers: [], totalUsed: empty };
  }

  const budgetMode = options.budgetMode ?? "declared";
  const maxTx = maxUnitsOf(pp);
  const scripts = scriptsForContext(ctx, resolved);
  const outcomes: Phase2RedeemerResult[] = [];
  const failures: Phase2Failure[] = [];
  let collectFailure: Phase2Failure | undefined;
  const totalUsed: { mem: bigint; steps: bigint } = { mem: 0n, steps: 0n };

  for (const r of ctx.redeemers) {
    const declared: Phase2Units = { mem: r.mem, steps: r.cpu };
    const p = ctx.purposeOf(r);
    if (!p) {
      const failure: Phase2Failure = {
        rule: "redeemer_pointer_invalid",
        class: "redeemer_pointer_invalid",
        message: `CollectErrors: redeemer ${r.tag}:${r.index} points to nothing`,
        details: { tag: r.tag, index: r.index },
      };
      outcomes.push({ tag: r.tag, index: r.index, scriptHash: null, language: null, declared, ok: false, failure });
      failures.push(failure);
      collectFailure = failure;
      break;
    }
    const hash = ctx.scriptHashOfPurpose(p);
    if (!hash) {
      const failure: Phase2Failure = {
        rule: "redeemer_pointer_invalid",
        class: "redeemer_pointer_invalid",
        message: `CollectErrors: redeemer ${r.tag}:${r.index} is not for a script-locked item`,
        details: { tag: r.tag, index: r.index },
      };
      outcomes.push({ tag: r.tag, index: r.index, scriptHash: null, language: null, declared, ok: false, failure });
      failures.push(failure);
      collectFailure = failure;
      break;
    }
    const script = scripts.get(hash);
    if (!script) {
      const failure: Phase2Failure = {
        rule: "missing_script",
        class: "missing_script",
        message: `CollectErrors: script ${hash.slice(0, 12)}… for redeemer ${r.tag}:${r.index} not found (or not Plutus)`,
        details: { scriptHash: hash, tag: r.tag, index: r.index },
      };
      outcomes.push({
        tag: r.tag,
        index: r.index,
        scriptHash: hash,
        language: null,
        declared,
        ok: false,
        failure,
      });
      failures.push(failure);
      collectFailure = failure;
      break;
    }
    const language = script.lang;
    const rawModel = costModelRaw(pp, language);
    const model = rawModel ? machineCostModel(pp, language) : null;
    if (!rawModel || !model) {
      const failure: Phase2Failure = {
        rule: "missing_cost_model",
        class: "missing_cost_model",
        message: `CollectErrors: no cost model for Plutus V${language}`,
        details: { language },
      };
      outcomes.push({
        tag: r.tag,
        index: r.index,
        scriptHash: hash,
        language,
        declared,
        ok: false,
        failure,
      });
      failures.push(failure);
      collectFailure = failure;
      break;
    }
    let program: UPLCProgram;
    try {
      program = UPLCDecoder.parse(script.bytes, "cbor");
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      const failure: Phase2Failure = {
        rule: "malformed_script",
        class: "malformed_script",
        message: `CollectErrors: script ${hash.slice(0, 12)}… does not decode: ${message}`,
        details: { scriptHash: hash, reason: message },
      };
      outcomes.push({
        tag: r.tag,
        index: r.index,
        scriptHash: hash,
        language,
        declared,
        ok: false,
        failure,
      });
      failures.push(failure);
      collectFailure = failure;
      break;
    }
    let args: Data[];
    try {
      const info = ctx.txInfo(language);
      if (language === 3) {
        args = [C(0, [info, r.data, ctx.scriptInfoData(p)])];
      } else {
        const sc = C(0, [info, ctx.purposeData(p, language)]);
        const a: Data[] = [];
        if (p.tag === 0) {
          const d = ctx.spendingDatum(p);
          if (!d) {
            const failure: Phase2Failure = {
              rule: "missing_datum",
              class: "missing_datum",
              message: `CollectErrors: no datum for spend redeemer ${r.tag}:${r.index}`,
              details: { tag: r.tag, index: r.index },
            };
            outcomes.push({
              tag: r.tag,
              index: r.index,
              scriptHash: hash,
              language,
              declared,
              ok: false,
              failure,
            });
            failures.push(failure);
            collectFailure = failure;
            break;
          }
          a.push(d);
        }
        a.push(r.data, sc);
        args = a;
      }
    } catch (error) {
      if (error instanceof MissingDatumError) {
        const failure: Phase2Failure = {
          rule: "missing_datum",
          class: "missing_datum",
          message: error.message,
        };
        outcomes.push({ tag: r.tag, index: r.index, scriptHash: hash, language, declared, ok: false, failure });
        failures.push(failure);
        collectFailure = failure;
        break;
      }
      const message = error instanceof Error ? error.message : String(error);
      const failure: Phase2Failure = {
        rule: "script_context_error",
        class: "script_context_error",
        message: error instanceof ContextError ? `Plutus validation failed: script context: ${message}` : `Collection error: ${message}`,
        details: { reason: message },
      };
      outcomes.push({ tag: r.tag, index: r.index, scriptHash: hash, language, declared, ok: false, failure });
      failures.push(failure);
      collectFailure = failure;
      break;
    }
    const term = applyProgramArgs(program, args);
    const budget = budgetMode === "max" ? maxTx : declared;
    const single = evaluateProgram(term, language, model, rawModel, pv, budget);
    totalUsed.mem += single.used.mem;
    totalUsed.steps += single.used.steps;
    const outcome: Phase2RedeemerResult = {
      tag: r.tag,
      index: r.index,
      scriptHash: hash,
      language,
      declared,
      used: single.used,
      ok: single.ok,
      ...(single.failure ? { failure: single.failure } : {}),
      ...(options && single.logs && single.logs.length > 0 ? { logs: single.logs } : {}),
    };
    outcomes.push(outcome);
    if (!single.ok && single.failure) failures.push(single.failure);
  }

  // checkBudget over the whole tx when every script succeeded (Evaluate.checkBudget)
  if (!collectFailure && outcomes.every((o) => o.ok)) {
    if (totalUsed.steps > maxTx.steps) {
      failures.push(budgetFailure("max_tx", "steps", maxTx.steps, totalUsed.steps));
    }
    if (totalUsed.mem > maxTx.mem) {
      failures.push(budgetFailure("max_tx", "memory", maxTx.mem, totalUsed.mem));
    }
  }

  return {
    ok: failures.length === 0,
    ...(collectFailure ? { collectFailure } : {}),
    failures,
    redeemers: outcomes,
    totalUsed,
  };
}

export type { UPLCProgram };
export { dataEq };
