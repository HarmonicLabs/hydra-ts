/**
 * Hydra deposit (commit) datum + commit entries for the /commit draft tx (slice 16).
 *
 * Ports the on-chain serialisation that locks user funds in the v_deposit script at
 * pinned commit cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0). In 2.5.0 "commit" is a deposit transaction:
 *
 *  - `Hydra.Contract.Commit.Commit = Commit { input :: TxOutRef, preSerializedOutput :: BuiltinByteString }`;
 *    `serializeCommit (txIn, txOut)` = `Constr 0 [TxOutRef data, DataB (serialise . toData <$> toPlutusTxOut) ]`
 *    (`toPlutusTxOut` is cardano-ledger's Plutus V2 TxOut translation, the same tree
 *    slice 11/12 already serialise canonically via `TxOut.toData("v2")`).
 *  - `Hydra.Contract.Deposit.DepositDatum = (CurrencySymbol, POSIXTime, [Commit])`
 *    encodes as `Constr 0 [DataB headPolicy, DataI deadlineSeconds, DataList commits]`
 *    (the on-chain Aiken `Datum { head_id, deadline, commits }` record).
 *  - `Hydra.Contract.Deposit.Redeemer = Claim | Recover(Int)` indexed 0/1:
 *    `Constr 0 []` (`d87980`) and `Constr 1 [DataI n]`.
 *
 * `serialise . toData` for `Data` is Plutus `encodeData`, whose canonical CBOR form is
 * what `@harmoniclabs/plutus-data`'s `dataToCbor` emits after stripping source `cborRef`
 * (indefinite constructor field lists when non-empty, 64-byte chunked bytes, minimal
 * integers). Source pin fetched live from GitHub at the pinned commit (slice URLs had a
 * trailing backtick; see research/SOURCES.md): Hydra/Tx/BlueprintTx.hs,
 * Hydra/Contract/Commit.hs, Hydra/Contract/Deposit.hs, Hydra/Tx/Deposit.hs.
 */
import {
  Hash32,
  TxOut,
  type TxOutRef,
} from "@harmoniclabs/cardano-ledger-ts";
import {
  DataB,
  DataConstr,
  DataI,
  DataList,
  DataMap,
  dataToCbor,
  dataFromCbor,
  type Data,
} from "@harmoniclabs/plutus-data";

/** Hydra deposit datum field: `headId` policy id width (28 bytes / 56 hex chars). */
export const HEAD_ID_BYTES = 28;

/** Typed error for invalid commit/deposit datum inputs. */
export class CommitDatumError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CommitDatumError";
  }
}

/**
 * `Commit.serializeCommit` returns `Nothing` (or off-chain `parseCommittedUTxO` / the
 * validators fail) when an output cannot be represented as a Plutus V2 TxOut:
 * a Byron address (`transTxOutV2` fails) or an output carrying a reference script
 * (`parseCommittedUTxO` rejects `ReferenceScript{}`; `fromPlutusTxOut` drops it).
 */
export class UnsupportedCommitOutputError extends CommitDatumError {
  readonly utxoRef: string;
  readonly reason: "byron_address" | "reference_script";

  constructor(utxoRef: string, reason: "byron_address" | "reference_script") {
    super(`Unsupported output in deposit: ${utxoRef} (${reason})`);
    this.name = "UnsupportedCommitOutputError";
    this.utxoRef = utxoRef;
    this.reason = reason;
  }
}

/** Strip `cborRef` sidecar from a decoded Data tree so `dataToCbor` emits canonical CBOR. */
export function withoutCborRef(data: Data): Data {
  if (data instanceof DataConstr) {
    return new DataConstr(data.constr, data.fields.map(withoutCborRef));
  }
  if (data instanceof DataMap) {
    return new DataMap(
      data.map.map((pair) => ({ fst: withoutCborRef(pair.fst), snd: withoutCborRef(pair.snd) })),
    );
  }
  if (data instanceof DataList) {
    return new DataList(data.list.map(withoutCborRef));
  }
  if (data instanceof DataB) {
    return new DataB(data.bytes);
  }
  if (data instanceof DataI) {
    return new DataI(data.int);
  }
  return data;
}

/** Canonical Plutus `serialiseData` bytes of a Data value (no source cborRef). */
export function canonicalDataCbor(data: Data): Uint8Array {
  return new Uint8Array(dataToCbor(withoutCborRef(data)));
}

export interface TxOutRefLike {
  readonly id: { toBuffer(): Uint8Array } | string;
  readonly index: number;
}

function txInKey(txIn: TxOutRefLike): string {
  const idHex =
    typeof txIn.id === "string" ? txIn.id.toLowerCase() : Buffer.from(txIn.id.toBuffer()).toString("hex");
  return `${idHex}#${txIn.index}`;
}

function txInBytes(txIn: TxOutRefLike): Uint8Array {
  const bytes = typeof txIn.id === "string" ? hexToBytes(txIn.id) : new Uint8Array(txIn.id.toBuffer());
  if (bytes.length !== 32) {
    throw new CommitDatumError(`TxOutRef id must be 32 bytes, got ${bytes.length}`);
  }
  return bytes;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new CommitDatumError(`invalid hex string: ${hex}`);
  }
  return new Uint8Array(Buffer.from(clean, "hex"));
}

/** `TxOutRef` Plutus Data: `Constr 0 [DataB txId, DataI index]` (same as slice 15). */
export function txOutRefToData(txIn: TxOutRefLike): DataConstr {
  if (!Number.isInteger(txIn.index) || txIn.index < 0 || txIn.index > 0xffff) {
    throw new CommitDatumError(`TxOutRef index out of range: ${String(txIn.index)}`);
  }
  return new DataConstr(0n, [new DataB(txInBytes(txIn)), new DataI(BigInt(txIn.index))]);
}

/**
 * One deposit commit entry (`Hydra.Contract.Commit.Commit`):
 * `Constr 0 [TxOutRef, DataB preSerializedOutput]`.
 */
export interface CommittedOutput {
  readonly utxoRef: TxOutRef;
  readonly key: string;
  readonly preSerializedOutput: Uint8Array;
  readonly commitData: DataConstr;
}

/** `toPlutusTxOut` -> `serialise . toData`: canonical CBOR of the Plutus V2 TxOut tree. */
export function serializePreSerializedOutput(txOut: TxOut): Uint8Array {
  return canonicalDataCbor(txOut.toData("v2"));
}

/** `Commit.serializeCommit` for one `(TxIn, TxOut)` entry (throws UnsupportedCommitOutputError). */
export function serializeCommit(txIn: TxOutRefLike, txOut: TxOut): CommittedOutput {
  const key = txInKey(txIn);
  if (txOut.refScript !== undefined) {
    throw new UnsupportedCommitOutputError(key, "reference_script");
  }
  if (txOut.address.type === "byron") {
    throw new UnsupportedCommitOutputError(key, "byron_address");
  }
  const preSerializedOutput = serializePreSerializedOutput(txOut);
  const commitData = new DataConstr(0n, [
    txOutRefToData(txIn),
    new DataB(new Uint8Array(preSerializedOutput)),
  ]);
  return {
    utxoRef: txIn as TxOutRef,
    key,
    preSerializedOutput,
    commitData,
  };
}

/** Normalisable UTxO entry (ledger-ts `UTxO`, map entry, or `{utxoRef,resolved}`). */
export interface CommitUtxoEntry {
  readonly utxoRef: TxOutRefLike;
  readonly resolved: TxOut;
}

function keyOfEntry(entry: CommitUtxoEntry): string {
  return txInKey(entry.utxoRef);
}

/**
 * `parseCommittedUTxO`: sort entries by `TxIn` (Map order: txId then index) and
 * produce `Commit.serializeCommit` for each. Duplicate inputs collide like
 * `UTxO.fromList` (last wins).
 */
export function parseCommittedUTxO(utxos: readonly CommitUtxoEntry[]): CommittedOutput[] {
  const byKey = new Map<string, CommittedOutput>();
  for (const entry of utxos) {
    const txIn = entry.utxoRef ?? (entry as unknown as TxOutRefLike);
    const key = txInKey(txIn);
    const output = serializeCommit(txIn, entry.resolved);
    byKey.set(key, output);
  }
  return [...byKey.values()].sort((a, b) => {
    const idCmp = compareHexBytes(a.utxoRef.id, b.utxoRef.id);
    if (idCmp !== 0) return idCmp;
    return a.utxoRef.index - b.utxoRef.index;
  });
}

function compareHexBytes(a: { toBuffer(): Uint8Array } | string, b: { toBuffer(): Uint8Array } | string): number {
  const ah = typeof a === "string" ? a.toLowerCase() : Buffer.from(a.toBuffer()).toString("hex");
  const bh = typeof b === "string" ? b.toLowerCase() : Buffer.from(b.toBuffer()).toString("hex");
  return ah < bh ? -1 : ah > bh ? 1 : 0;
}

export type HeadIdLike =
  | Uint8Array
  | string
  | { readonly bytes?: Uint8Array; readonly toBuffer?: () => Uint8Array };

/** Normalise a 28-byte head policy id given as bytes, hex, HeadId{.bytes}, or {toBuffer}. */
export function normalizeHeadIdBytes(headId: HeadIdLike): Uint8Array {
  const bytes =
    headId instanceof Uint8Array
      ? new Uint8Array(headId)
      : typeof headId === "string"
        ? hexToBytes(headId)
        : headId.bytes instanceof Uint8Array
          ? new Uint8Array(headId.bytes)
          : typeof headId.toBuffer === "function"
            ? new Uint8Array(headId.toBuffer())
            : new Uint8Array(0);
  if (bytes.length !== HEAD_ID_BYTES) {
    throw new CommitDatumError(`headId must be exactly ${HEAD_ID_BYTES} bytes, got ${bytes.length}`);
  }
  return bytes;
}

export interface DepositDatumFields {
  /** Head policy id (`CurrencySymbol`, 28 bytes); accepts bytes, hex, HeadId, or {toBuffer}. */
  readonly headId: HeadIdLike;
  /** Absolute recovery deadline in POSIX seconds (`POSIXTime`). */
  readonly deadline: bigint;
  /** `Commit.serializeCommit` entries in TxIn-sorted order. */
  readonly commits: readonly CommittedOutput[];
}

/** `Hydra.Contract.Deposit.DepositDatum`: `Constr 0 [headId, deadline, commits]`. */
export function depositDatum(fields: DepositDatumFields): DataConstr {
  if (typeof fields.deadline !== "bigint" || fields.deadline < 0n) {
    throw new CommitDatumError("deadline must be a non-negative bigint POSIX seconds value");
  }
  const headBytes = normalizeHeadIdBytes(fields.headId);
  return new DataConstr(0n, [
    new DataB(headBytes),
    new DataI(fields.deadline),
    new DataList(fields.commits.map((commit) => commit.commitData)),
  ]);
}

/** Canonical CBOR bytes of the inline deposit datum (`serialise . toData`). */
export function depositDatumCbor(fields: DepositDatumFields): Uint8Array {
  return canonicalDataCbor(depositDatum(fields));
}

/** `Hydra.Contract.Deposit.Redeemer` variant (`Claim` index 0, `Recover` index 1). */
export type DepositRedeemer =
  | { readonly kind: "claim" }
  | { readonly kind: "recover"; readonly count: bigint };

/** Deposit redeemer Plutus Data (`Claim = Constr 0 []`; `Recover n = Constr 1 [DataI n]`). */
export function depositRedeemerData(redeemer: DepositRedeemer): DataConstr {
  if (redeemer.kind === "claim") {
    return new DataConstr(0n, []);
  }
  if (typeof redeemer.count !== "bigint" || redeemer.count < 0n) {
    throw new CommitDatumError("Recover redeemer count must be a non-negative bigint");
  }
  return new DataConstr(1n, [new DataI(redeemer.count)]);
}

/** Canonical CBOR bytes of the deposit redeemer (`d87980` for Claim). */
export function depositRedeemerCbor(redeemer: DepositRedeemer): Uint8Array {
  return canonicalDataCbor(depositRedeemerData(redeemer));
}

/** `Deposit.Claim` redeemer (`Constr 0 []`). */
export function depositRedeemerClaimData(): DataConstr {
  return new DataConstr(0n, []);
}

/** `Deposit.Recover n` redeemer (`Constr 1 [DataI n]`). */
export function depositRedeemerRecoverData(count: bigint): DataConstr {
  if (typeof count !== "bigint" || count < 0n) {
    throw new CommitDatumError("Recover redeemer count must be a non-negative bigint");
  }
  return new DataConstr(1n, [new DataI(count)]);
}

/** `Hydra.Contract.Util.hashPreSerializedCommits`: sha2_256 over sorted preSerializedOutput bytes. */
export function concatenatedPreSerializedOutputs(commits: readonly CommittedOutput[]): Uint8Array {
  const sorted = [...commits].sort((a, b) => {
    const idCmp = compareHexBytes(a.utxoRef.id, b.utxoRef.id);
    if (idCmp !== 0) return idCmp;
    return a.utxoRef.index - b.utxoRef.index;
  });
  const total = sorted.reduce((n, c) => n + c.preSerializedOutput.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const commit of sorted) {
    out.set(commit.preSerializedOutput, offset);
    offset += commit.preSerializedOutput.length;
  }
  return out;
}

/** Deterministic string tag for a commit entry (used by logs/tests). */
export function commitOutputKey(commit: CommittedOutput): string {
  return `${Buffer.from(commit.utxoRef.id.toBuffer()).toString("hex")}#${commit.utxoRef.index}`;
}

// ---------------------------------------------------------------------------
// Decoding (observation parity for slices 17+ / tests). Strict shape checks
// mirror `fromData` in Haskell; malformed data returns null.
// ---------------------------------------------------------------------------

export interface DecodedCommit {
  readonly txIdHex: string;
  readonly index: number;
  readonly preSerializedOutput: Uint8Array;
  /** Present when preSerializedOutput decodes to a Plutus V2 TxOut tree. */
  readonly resolved?: TxOut;
  readonly commitData: DataConstr;
}

export interface DecodedDepositDatum {
  readonly headIdHex: string;
  readonly deadline: bigint;
  readonly commits: DecodedCommit[];
}

function decodeTxOutRefData(data: Data): { txIdHex: string; index: number } | null {
  if (!(data instanceof DataConstr) || data.constr !== 0n || data.fields.length !== 2) return null;
  const id = data.fields[0];
  const index = data.fields[1];
  if (id === undefined || index === undefined) return null;
  if (!(id instanceof DataB) || id.bytes.length !== 32) return null;
  if (!(index instanceof DataI) || index.int < 0n || index.int > 0xffffn) return null;
  return { txIdHex: Buffer.from(id.bytes).toString("hex"), index: Number(index.int) };
}

/**
 * Decode one commit entry (`Constr 0 [TxOutRef, DataB preSerializedOutput]`) and
 * recover its `TxOut` with `TxOut.fromData(..., "v2")` where the bytes decode.
 */
export function decodeCommitData(data: Data): DecodedCommit | null {
  if (!(data instanceof DataConstr) || data.constr !== 0n || data.fields.length !== 2) return null;
  const refData = data.fields[0];
  const preOut = data.fields[1];
  if (refData === undefined || preOut === undefined) return null;
  const ref = decodeTxOutRefData(refData);
  if (ref === null || !(preOut instanceof DataB)) return null;
  const preSerializedOutput = new Uint8Array(preOut.bytes);
  let resolved: TxOut | undefined;
  try {
    const decodedData = dataFromCbor(preSerializedOutput);
    resolved = TxOut.fromData(decodedData, "v2");
  } catch {
    resolved = undefined;
  }
  return {
    txIdHex: ref.txIdHex,
    index: ref.index,
    preSerializedOutput,
    resolved,
    commitData: data as DataConstr,
  };
}

/** Decode `Hydra.Contract.Deposit.DepositDatum` (`Constr 0 [headId, deadline, commits]`). */
export function decodeDepositDatum(data: Data): DecodedDepositDatum | null {
  if (!(data instanceof DataConstr) || data.constr !== 0n || data.fields.length !== 3) return null;
  const head = data.fields[0];
  const deadline = data.fields[1];
  const commits = data.fields[2];
  if (head === undefined || deadline === undefined || commits === undefined) return null;
  if (!(head instanceof DataB) || head.bytes.length !== 28) return null;
  if (!(deadline instanceof DataI) || deadline.int < 0n) return null;
  if (!(commits instanceof DataList)) return null;
  const decodedCommits: DecodedCommit[] = [];
  for (const commit of commits.list) {
    if (commit === undefined) return null;
    const decoded = decodeCommitData(commit);
    if (decoded === null) return null;
    decodedCommits.push(decoded);
  }
  return {
    headIdHex: Buffer.from(head.bytes).toString("hex"),
    deadline: deadline.int,
    commits: decodedCommits,
  };
}

/** Decode deposit datum from its canonical CBOR bytes. */
export function decodeDepositDatumCbor(cbor: Uint8Array): DecodedDepositDatum | null {
  return decodeDepositDatum(dataFromCbor(cbor));
}

/** `deserializeRoundTripping` check: a commit survives round-trip iff re-serialising equals its bytes. */
export function commitRoundTrips(commit: DecodedCommit): boolean {
  if (commit.resolved === undefined) return false;
  try {
    const reencoded = serializeCommit({ id: new Hash32(hexToBytes(commit.txIdHex)), index: commit.index }, commit.resolved);
    return bytesEqual(reencoded.preSerializedOutput, commit.preSerializedOutput);
  } catch {
    return false;
  }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}
