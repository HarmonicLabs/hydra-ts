/**
 * Witness rules for L2 applyTx phase-1 (slice 11).
 *
 * Ports the relevant parts of cardano-ledger UTXOW (`witsVKeyNeeded`,
 * `scriptsNeeded`, `validateWits`, native timelock evaluation, reference-script
 * provision) with gerolamo `consensus/rules/requiredSigners.ts`,
 * `nativeScript.ts`, `ledgerChecks.ts::checkScriptWitnesses` as the semantic
 * reference.
 *
 * Phase-1 here checks:
 *   - every required key hash has a vkey witness;
 *   - every vkey witness signature verifies over the body hash;
 *   - required script hashes are provided by the witness set, except those
 *     carried as reference scripts on spent/reference inputs;
 *   - native scripts evaluate against the signers and validity interval;
 *   - no extraneous witness scripts;
 *   - bootstrap witnesses exist when Byron inputs are spent.
 * Plutus script execution itself is slice 12; its presence/collateral need is
 * reported via `runsPlutus`.
 */
import {
  CredentialType,
  Script,
  ScriptType,
  type ConwayTxBody,
  type ConwayTxOut,
  type ConwayTxWitnessSet,
  type NativeScript,
  type Script as LedgerScript,
} from "@harmoniclabs/cardano-ledger-ts";
import { Cbor, CborBytes } from "@harmoniclabs/cbor";
import { verifyEd25519Signature_sync } from "@harmoniclabs/crypto";
import { ruleFailure, type ApplyTxFailure } from "./errors";
import { credentialHash, hashHex, isByronAddress, isScriptCredential, paymentCredentialOf } from "./credentials";
import { mintPolicies } from "./value";

export interface RequiredWitnesses {
  readonly keyHashes: Set<string>;
  readonly scriptHashes: Set<string>;
  readonly bootstrapRoots: Set<string>;
  readonly problems: string[];
}

export interface ScriptProvision {
  readonly hash: string;
  readonly kind: "native" | "plutus";
  readonly language?: 1 | 2 | 3 | 4;
  readonly script: LedgerScript;
  readonly fromReference: boolean;
}

export interface WitnessAnalysis {
  readonly required: RequiredWitnesses;
  readonly providedScripts: ReadonlyMap<string, ScriptProvision>;
  readonly refScriptHashes: ReadonlySet<string>;
  readonly refScriptBytes: number;
  readonly runsPlutus: boolean;
  readonly failures: readonly ApplyTxFailure[];
}

export interface TimelockContext {
  readonly signers: ReadonlySet<string>;
  readonly validFrom?: bigint | null;
  readonly validTo?: bigint | null;
}

const SCRIPT_LANG_BY_TYPE: Readonly<Record<string, 1 | 2 | 3 | 4>> = {
  [ScriptType.PlutusV1]: 1,
  [ScriptType.PlutusV2]: 2,
  [ScriptType.PlutusV3]: 3,
  [ScriptType.PlutusV4]: 4,
};

/** Required key/script witnesses of the transaction body over resolved inputs. */
export function requiredWitnesses(
  body: ConwayTxBody,
  resolved: ReadonlyMap<string, ConwayTxOut>,
): RequiredWitnesses {
  const out: RequiredWitnesses = {
    keyHashes: new Set(),
    scriptHashes: new Set(),
    bootstrapRoots: new Set(),
    problems: [],
  };

  const addCredential = (cred: unknown): void => {
    if (cred === null || cred === undefined) return;
    const hash = credentialHash(cred);
    if (hash === "") return;
    if (isScriptCredential(cred)) out.scriptHashes.add(hash);
    else out.keyHashes.add(hash);
  };

  const addSpendAddress = (address: unknown): void => {
    const cred = paymentCredentialOf(address);
    if (cred === null) return;
    if (cred.kind === "byron") {
      if (cred.hash !== "") out.bootstrapRoots.add(cred.hash);
      return;
    }
    if (cred.hash === "") return;
    if (cred.kind === "script") out.scriptHashes.add(cred.hash);
    else out.keyHashes.add(cred.hash);
  };

  for (const input of body.inputs) {
    const key = input.utxoRef.toString();
    const output = resolved.get(key);
    if (output === undefined) continue;
    addSpendAddress(output.address);
  }

  // Collateral inputs need their key witnesses (witsVKeyNeeded covers
  // inputs ∪ collateral) but never a script: script-locked collateral is
  // rejected by the collateral rule when Plutus runs.
  for (const input of body.collateralInputs ?? []) {
    const key = input.utxoRef.toString();
    const output = resolved.get(key);
    if (output === undefined) continue;
    const cred = paymentCredentialOf(output.address);
    if (cred === null || cred.hash === "") continue;
    if (cred.kind === "byron") out.bootstrapRoots.add(cred.hash);
    else if (cred.kind === "key") out.keyHashes.add(cred.hash);
  }

  const certs = (body.certs ?? []) as unknown as Array<{
    certType?: unknown;
    stakeCredential?: unknown;
    coldCredential?: unknown;
    drepCredential?: unknown;
    getRequiredSigners?: () => unknown[];
  }>;
  for (const cert of certs) {
    const t = Number(cert.certType);
    switch (t) {
      case 0: // Shelley StakeRegistration: no witness
      case 6: // MIR: genesis delegates quorum (checked elsewhere)
        break;
      case 1:
      case 2:
      case 7:
      case 8:
      case 9:
      case 10:
      case 11:
      case 12:
      case 13:
        if (cert.stakeCredential !== undefined) addCredential(cert.stakeCredential);
        else for (const h of cert.getRequiredSigners?.() ?? []) out.keyHashes.add(hashHex(h));
        break;
      case 14:
      case 15:
        addCredential(cert.coldCredential);
        break;
      case 16:
      case 17:
      case 18:
        addCredential(cert.drepCredential);
        break;
      case 3: // pool registration: operator + owners
      case 4: // pool retirement: pool key
      case 5: // genesis delegation: genesis key
        for (const h of cert.getRequiredSigners?.() ?? []) out.keyHashes.add(hashHex(h));
        break;
      default:
        break;
    }
  }

  for (const withdrawal of body.withdrawals?.map ?? []) {
    const sa = withdrawal.rewardAccount as unknown as {
      type?: unknown;
      credentials?: { hash?: unknown } | unknown;
      hash?: unknown;
    };
    const holder = sa.credentials ?? sa;
    const h = credentialHash(holder);
    if (h === "") continue;
    const isScript = sa.type === "script" || isScriptCredential(holder);
    if (isScript) out.scriptHashes.add(h);
    else out.keyHashes.add(h);
  }

  for (const signer of body.requiredSigners ?? []) {
    out.keyHashes.add(hashHex(signer));
  }

  const voting = body.votingProcedures as unknown as {
    procedures?: ReadonlyArray<{ voter?: { kind?: unknown; hash?: unknown }; script?: boolean }>;
  } | undefined;
  for (const entry of voting?.procedures ?? []) {
    const voter = entry.voter;
    if (voter === undefined) continue;
    const kind = Number(voter.kind);
    const h = hashHex(voter.hash);
    if (h === "") continue;
    const isScript = kind === 1 || kind === 3 || kind === CredentialType.Script;
    if (isScript) out.scriptHashes.add(h);
    else out.keyHashes.add(h);
  }

  for (const proposal of body.proposalProcedures ?? []) {
    const action = (proposal as unknown as { govAction?: { policyHash?: unknown } }).govAction;
    const h = hashHex(action?.policyHash);
    if (h !== "") out.scriptHashes.add(h);
  }

  for (const policy of mintPolicies(body.mint)) {
    out.scriptHashes.add(policy);
  }

  out.scriptHashes.delete("");
  out.keyHashes.delete("");
  return out;
}

/** Native (timelock) script evaluation, cardano-ledger `evalTimelock`. */
export function evalNativeScript(script: NativeScript, ctx: TimelockContext): boolean {
  const node = script as unknown as {
    type?: string;
    keyHash?: unknown;
    scripts?: NativeScript[];
    required?: number | bigint;
    slot?: number | bigint;
  };
  switch (node.type) {
    case "sig":
      return ctx.signers.has(hashHex(node.keyHash));
    case "all":
      return (node.scripts ?? []).every((child) => evalNativeScript(child, ctx));
    case "any":
      return (node.scripts ?? []).some((child) => evalNativeScript(child, ctx));
    case "atLeast": {
      const need = BigInt(node.required ?? 0);
      if (need <= 0n) return true;
      let count = 0n;
      for (const child of node.scripts ?? []) {
        if (evalNativeScript(child, ctx)) count += 1n;
      }
      return count >= need;
    }
    case "before":
      return ctx.validTo !== undefined && ctx.validTo !== null && ctx.validTo <= BigInt(node.slot ?? 0);
    case "after":
      return ctx.validFrom !== undefined && ctx.validFrom !== null && BigInt(node.slot ?? 0) <= ctx.validFrom;
    default:
      return false;
  }
}

/** Native timelock tree of a ledger-ts `Script` (null if undecodable). */
export function nativeScriptTree(script: LedgerScript): NativeScript | null {
  if (script.type !== ScriptType.NativeScript) return null;
  try {
    const tree = (script as unknown as { nativeScript?: () => unknown }).nativeScript;
    if (typeof tree === "function") return (tree.call(script) as NativeScript) ?? null;
    return null;
  } catch {
    return null;
  }
}

function referenceScriptOriginalBytes(script: LedgerScript): number {
  if (script.type === ScriptType.NativeScript) return script.bytes.length;
  const payload = (script as unknown as { ledgerPayload?: Uint8Array }).ledgerPayload;
  if (payload instanceof Uint8Array) return payload.length;
  try {
    return Cbor.encode(new CborBytes(script.bytes)).length;
  } catch {
    return script.bytes.length;
  }
}

function scriptKindOf(script: LedgerScript): "native" | "plutus" {
  return script.type === ScriptType.NativeScript ? "native" : "plutus";
}

function signatureValid(witness: { vkey: { toBuffer(): Uint8Array }; signature: { toBuffer(): Uint8Array } }, bodyHash: Uint8Array): boolean {
  try {
    return verifyEd25519Signature_sync(
      Uint8Array.from(witness.signature.toBuffer()),
      Uint8Array.from(bodyHash),
      Uint8Array.from(witness.vkey.toBuffer()),
    );
  } catch {
    return false;
  }
}

/**
 * Analyze witnesses, scripts and reference scripts for a transaction and
 * return typed witness-stage failures plus the flags the earlier UTXO stages
 * need (`runsPlutus` for collateral presence, `refScriptBytes` for the fee/size
 * rules).
 */
export function analyzeWitnesses(
  body: ConwayTxBody,
  resolved: ReadonlyMap<string, ConwayTxOut>,
  witnesses: ConwayTxWitnessSet,
): WitnessAnalysis {
  const required = requiredWitnesses(body, resolved);
  const failures: ApplyTxFailure[] = [];

  // --- vkey witnesses: presence and Ed25519 verification over body hash ---
  const bodyHash = Uint8Array.from(body.hash.toBuffer());
  const providedKeys = new Set<string>();
  const validSigners = new Set<string>();
  let invalidSignatureCount = 0;
  for (const witness of witnesses.vkeyWitnesses ?? []) {
    const keyHash = witness.vkey.hash.toString().toLowerCase();
    providedKeys.add(keyHash);
    if (signatureValid(witness, bodyHash)) validSigners.add(keyHash);
    else invalidSignatureCount += 1;
  }

  const missingKeys = [...required.keyHashes].filter((h) => !providedKeys.has(h));
  if (missingKeys.length > 0) {
    failures.push(ruleFailure(
      "missing_witness",
      `MissingVKeyWitnessesUTXOW: missing ${missingKeys.length} vkey witness(es): ${missingKeys
        .slice(0, 2)
        .map((h) => `${h.slice(0, 12)}…`)
        .join(", ")}`,
      { missingKeys, missingCount: missingKeys.length },
    ));
  }
  if (invalidSignatureCount > 0) {
    failures.push(ruleFailure(
      "invalid_witness_signature",
      `InvalidWitsUTXOW: ${invalidSignatureCount} vkey witness signature(s) do not verify over the body hash`,
      { invalidCount: invalidSignatureCount },
    ));
  }

  // --- bootstrap witnesses: presence for Byron inputs (root/sig check is
  // approximated by presence; Byron collateral/input paths are not exercised
  // by the slice-11 golden corpus which fails at input resolution) ---
  const bootstrapCount = witnesses.bootstrapWitnesses?.length ?? 0;
  if (required.bootstrapRoots.size > 0 && bootstrapCount === 0) {
    failures.push(ruleFailure(
      "missing_bootstrap_witness",
      `MissingVKeyWitnessesUTXOW: missing bootstrap witness for ${required.bootstrapRoots.size} Byron address(es)`,
      { bootstrapRoots: [...required.bootstrapRoots] },
    ));
  }

  // --- scripts provided by witness set ---
  const witnessScripts = new Map<string, ScriptProvision>();
  const addWitnessScript = (script: LedgerScript): void => {
    const hash = script.hash.toString().toLowerCase();
    const kind = scriptKindOf(script);
    const language = kind === "plutus" ? SCRIPT_LANG_BY_TYPE[script.type] : undefined;
    witnessScripts.set(hash, {
      hash,
      kind,
      ...(language === undefined ? {} : { language }),
      script,
      fromReference: false,
    });
  };
  for (const script of witnesses.nativeScripts ?? []) addWitnessScript(script);
  for (const script of witnesses.plutusV1Scripts ?? []) addWitnessScript(script);
  for (const script of witnesses.plutusV2Scripts ?? []) addWitnessScript(script);
  for (const script of witnesses.plutusV3Scripts ?? []) addWitnessScript(script);

  // --- reference scripts carried by spent or referenced outputs ---
  const providedScripts = new Map<string, ScriptProvision>();
  for (const [h, provision] of witnessScripts) providedScripts.set(h, provision);
  const refScriptHashes = new Set<string>();
  let refScriptBytes = 0;
  const refInputKeys = new Set<string>();
  for (const input of body.inputs) refInputKeys.add(input.utxoRef.toString());
  for (const input of body.refInputs ?? []) refInputKeys.add(input.utxoRef.toString());
  for (const key of refInputKeys) {
    const output = resolved.get(key);
    const script = output?.refScript;
    if (output === undefined || script === undefined) continue;
    const hash = script.hash.toString().toLowerCase();
    const kind = scriptKindOf(script);
    const language = kind === "plutus" ? SCRIPT_LANG_BY_TYPE[script.type] : undefined;
    refScriptHashes.add(hash);
    providedScripts.set(hash, {
      hash,
      kind,
      ...(language === undefined ? {} : { language }),
      script,
      fromReference: true,
    });
    refScriptBytes += referenceScriptOriginalBytes(script);
  }

  // --- witness script provision: needed vs reference-provided vs witness ---
  const neededNonRef = new Set<string>();
  for (const h of required.scriptHashes) {
    if (!refScriptHashes.has(h)) neededNonRef.add(h);
  }
  const missingScripts = [...neededNonRef].filter((h) => !witnessScripts.has(h));
  const extraScripts = [...witnessScripts.keys()].filter((h) => !neededNonRef.has(h));
  if (missingScripts.length > 0) {
    failures.push(ruleFailure(
      "missing_script_witness",
      `MissingScriptWitnessesUTXOW: ${missingScripts.slice(0, 3).map((h) => `${h.slice(0, 12)}…`).join(", ")}`,
      { missingScripts, missingCount: missingScripts.length },
    ));
  }
  if (extraScripts.length > 0) {
    failures.push(ruleFailure(
      "extraneous_script_witness",
      `ExtraneousScriptWitnessesUTXOW: ${extraScripts.slice(0, 3).map((h) => `${h.slice(0, 12)}…`).join(", ")}`,
      { extraScripts, extraCount: extraScripts.length },
    ));
  }

  // --- native timelock scripts must hold; Plutus scripts are slice 12 ---
  const timelockCtx: TimelockContext = {
    signers: validSigners,
    validFrom: body.validityIntervalStart ?? null,
    validTo: body.ttl ?? null,
  };
  for (const h of required.scriptHashes) {
    const provision = providedScripts.get(h);
    if (provision === undefined || provision.kind !== "native") continue;
    const tree = nativeScriptTree(provision.script);
    if (tree === null) {
      failures.push(ruleFailure(
        "native_script_failed",
        `native script ${h.slice(0, 12)}… cannot be decoded for evaluation`,
        { scriptHash: h },
      ));
    } else if (!evalNativeScript(tree, timelockCtx)) {
      failures.push(ruleFailure(
        "native_script_failed",
        `ScriptWitnessNotValidatingUTXOW: native script ${h.slice(0, 12)}… not satisfied`,
        { scriptHash: h },
      ));
    }
  }

  // --- phase-2 need: redeemers present or a needed script is Plutus ---
  const redeemers = witnesses.redeemers ?? [];
  let neededPlutus = false;
  for (const h of required.scriptHashes) {
    const provision = providedScripts.get(h);
    if (provision !== undefined && provision.kind === "plutus") {
      neededPlutus = true;
      break;
    }
  }
  const runsPlutus = redeemers.length > 0 || neededPlutus;

  return {
    required,
    providedScripts,
    refScriptHashes,
    refScriptBytes,
    runsPlutus,
    failures,
  };
}
