/**
 * Typed L2 applyTx failures (slice 11).
 *
 * Each failure names the rule (`rule`) and the error class (`class`, the same
 * canonical code used by golden-vector expectations). `message` carries the
 * upstream cardano-ledger / gerolamo style text where it is observed by API
 * clients (e.g. `MissingVKeyWitnessesUTXOW` is matched by hydra-node's
 * `TxInvalid` reason — see hydra-node/test/Hydra/Ledger/CardanoSpec.hs
 * `rejectsUnwitnessedTransaction`).
 */
export type ApplyTxRule =
  | "malformed_tx"
  | "unknown_input"
  | "empty_inputs"
  | "duplicate_input"
  | "validity_expired"
  | "validity_not_yet_valid"
  | "tx_too_big"
  | "negative_output"
  | "min_utxo_violation"
  | "output_too_big"
  | "unbalanced_value"
  | "fee_below_min"
  | "missing_collateral"
  | "too_many_collateral_inputs"
  | "bad_collateral"
  | "collateral_too_small"
  | "bad_total_collateral"
  | "nondisjoint_ref_inputs"
  | "missing_witness"
  | "missing_bootstrap_witness"
  | "invalid_witness_signature"
  | "missing_script_witness"
  | "extraneous_script_witness"
  | "native_script_failed"
  | "reference_script_too_big"
  | "reused_output_name"
  | "unrepresentable_output";

/** One rule violation. `class` mirrors `rule` for vector comparison. */
export interface ApplyTxFailure {
  readonly rule: ApplyTxRule;
  readonly class: ApplyTxRule;
  readonly message: string;
  readonly details?: Readonly<Record<string, unknown>>;
}

/** Resulting error object: primary failure plus every failure of that stage. */
export interface ApplyTxError extends ApplyTxFailure {
  readonly failures: readonly ApplyTxFailure[];
}

export function ruleFailure(
  rule: ApplyTxRule,
  message: string,
  details?: Readonly<Record<string, unknown>>,
): ApplyTxFailure {
  return details === undefined
    ? { rule, class: rule, message }
    : { rule, class: rule, message, details };
}

export function applyTxError(failures: readonly ApplyTxFailure[]): ApplyTxError {
  const primary = failures[0];
  if (primary === undefined) {
    throw new Error("applyTxError requires at least one failure");
  }
  return {
    rule: primary.rule,
    class: primary.class,
    message: primary.message,
    ...(primary.details === undefined ? {} : { details: primary.details }),
    failures,
  };
}
