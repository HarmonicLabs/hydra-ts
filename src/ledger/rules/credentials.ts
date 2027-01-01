/**
 * Credential / address helpers shared by the L2 phase-1 rules (slice 11).
 *
 * A resolved UTxO output carries a ledger-ts `Address`: Shelley addresses have
 * a `paymentCreds` `Credential` (key hash or script hash); Byron addresses are
 * `ByronAddress` (root hash, no Shelley credential). Reward accounts are
 * `StakeAddress` with `type` `"stakeKey"` or `"script"` and `credentials`.
 */
import { CredentialType } from "@harmoniclabs/cardano-ledger-ts";

/** Lowercase hex of a ledger-ts Hash-like (Hash28/Hash32/PubKeyHash) or string. */
export function hashHex(hash: unknown): string {
  if (typeof hash === "string") return hash.toLowerCase();
  if (hash === null || hash === undefined) return "";
  const stringable = hash as { toString?: () => string };
  if (typeof stringable.toString === "function") {
    const text = stringable.toString().toLowerCase().replace(/^0x/, "");
    if (text === "[object object]") return "";
    return text;
  }
  return "";
}

export function isScriptCredential(cred: unknown): boolean {
  if (cred === null || cred === undefined) return false;
  const t = (cred as { type?: unknown }).type;
  return t === CredentialType.Script || t === 1 || t === "script";
}

export function credentialHash(cred: unknown): string {
  if (cred === null || cred === undefined) return "";
  const holder = cred as { hash?: unknown };
  const h = holder.hash !== undefined ? holder.hash : cred;
  return hashHex(h);
}

/** True for a Byron (bootstrap) address object decoded by ledger-ts. */
export function isByronAddress(address: unknown): boolean {
  if (address === null || address === undefined) return false;
  const a = address as { type?: unknown; rootHash?: unknown };
  if (a.rootHash instanceof Uint8Array) return true;
  return typeof a.type === "string" && a.type.toLowerCase() === "byron";
}

export interface PaymentCredential {
  readonly kind: "key" | "script" | "byron";
  readonly hash: string;
}

/** Payment credential of a Shelley address (Byron → bootstrap root hash). */
export function paymentCredentialOf(address: unknown): PaymentCredential | null {
  if (address === null || address === undefined) return null;
  if (isByronAddress(address)) {
    const root = (address as { rootHash?: Uint8Array }).rootHash;
    return { kind: "byron", hash: root instanceof Uint8Array ? Buffer.from(root).toString("hex") : "" };
  }
  const creds = (address as { paymentCreds?: unknown }).paymentCreds;
  if (creds === null || creds === undefined) return null;
  const hash = credentialHash(creds);
  return { kind: isScriptCredential(creds) ? "script" : "key", hash };
}
