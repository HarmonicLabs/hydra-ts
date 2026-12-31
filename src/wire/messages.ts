/**
 * Hydra network message + authenticated envelope CBOR (slice 05).
 *
 * Upstream:
 * - `hydra-node/src/Hydra/Network/Message.hs`:
 *   ```
 *   data Message tx
 *     = ReqTx { transaction :: tx }
 *     | ReqSn { snapshotVersion :: SnapshotVersion
 *             , snapshotNumber :: SnapshotNumber
 *             , transactionIds :: [TxIdType tx]
 *             , decommitTx :: Maybe tx
 *             , depositTxId :: Maybe (TxIdType tx) }
 *     | AckSn { signed :: Signature (Snapshot tx), snapshotNumber :: SnapshotNumber }
 *     | ReqDec { transaction :: tx }
 *   ```
 *   `ToCBOR`/`FromCBOR` are `genericToCBOR`/`genericFromCBOR` from
 *   `Codec.CBOR.Generic.Tagged` (flat constructor tag + fields in declaration order).
 * - `hydra-node/src/Hydra/Network/Authenticate.hs`:
 *   ```
 *   data Signed msg = Signed { payload :: msg, signature :: Signature msg, party :: Party }
 *   ```
 *   `genericToCBOR` on the same flat token model.
 *
 * Golden `Message.cbor` is `serialize' @[Message Tx]` (one sample per constructor:
 * ReqTx, ReqSn, AckSn, ReqDec); `Signed.cbor` is `serialize' @[Signed (Message Tx)]`.
 */
import { Party } from "../crypto/hydraKeys";
import {
  CborWriter,
  WireTagError,
  decodeSingleFromBytes,
  decodeTokenList,
  encodeTokenList,
  encodeWith,
  readMaybe,
  readTag,
  readTagText,
  writeTag,
  type TokenCursor,
} from "./encoding";
import {
  type HeadParameters,
  type MultiSignature,
  type Signature,
  type SnapshotNumber,
  type SnapshotVersion,
  type Tx,
  type TxId,
  decodeParty,
  decodeSignature,
  decodeSnapshotNumber,
  decodeSnapshotVersion,
  decodeTx,
  decodeTxId,
  decodeTxIdList,
  writeParty,
  writeSignature,
  writeSnapshotNumber,
  writeSnapshotVersion,
  writeTx,
  writeTxIdMaybe,
  writeTxIdList,
  writeTxMaybe,
} from "./headTypes";

/** Hydra network message (unauthenticated payload inside `Signed`). */
export type Message =
  | { readonly kind: "ReqTx"; readonly transaction: Tx }
  | {
      readonly kind: "ReqSn";
      readonly snapshotVersion: SnapshotVersion;
      readonly snapshotNumber: SnapshotNumber;
      readonly transactionIds: readonly TxId[];
      readonly decommitTx: Tx | null;
      readonly depositTxId: TxId | null;
    }
  | {
      readonly kind: "AckSn";
      readonly signed: Signature;
      readonly snapshotNumber: SnapshotNumber;
    }
  | { readonly kind: "ReqDec"; readonly transaction: Tx };

/** Authenticated envelope: `Signed { payload, signature, party }`. */
export interface Signed {
  readonly payload: Message;
  readonly signature: Signature;
  readonly party: Party;
}

// ---------------------------------------------------------------------------
// Message codec
// ---------------------------------------------------------------------------

export function writeMessage(w: CborWriter, message: Message): void {
  switch (message.kind) {
    case "ReqTx": {
      writeTag(w, "ReqTx");
      writeTx(w, message.transaction);
      return;
    }
    case "ReqSn": {
      writeTag(w, "ReqSn");
      writeSnapshotVersion(w, message.snapshotVersion);
      writeSnapshotNumber(w, message.snapshotNumber);
      writeTxIdList(w, message.transactionIds);
      writeTxMaybe(w, message.decommitTx);
      writeTxIdMaybe(w, message.depositTxId);
      return;
    }
    case "AckSn": {
      writeTag(w, "AckSn");
      writeSignature(w, message.signed);
      writeSnapshotNumber(w, message.snapshotNumber);
      return;
    }
    case "ReqDec": {
      writeTag(w, "ReqDec");
      writeTx(w, message.transaction);
      return;
    }
    default: {
      const exhaustive: never = message;
      throw new WireTagError(`Message: unsupported message kind ${String(exhaustive)}`);
    }
  }
}

/** Encode one `Message` as its flat generic-tagged CBOR tokens. */
export function encodeMessage(message: Message): Uint8Array {
  return encodeWith((w) => writeMessage(w, message));
}

/** Decode one `Message` from a token cursor (consumes its tag + field tokens). */
export function decodeMessage(cursor: import("./encoding.ts").TokenCursor): Message {
  const tag = readTagText(cursor, "Message");
  switch (tag) {
    case "ReqTx": {
      return { kind: "ReqTx", transaction: decodeTx(cursor, "ReqTx.transaction") };
    }
    case "ReqSn": {
      const version = decodeSnapshotVersion(cursor);
      const number = decodeSnapshotNumber(cursor);
      const transactionIds = decodeTxIdList(cursor, "ReqSn.transactionIds");
      const decommitTx = readMaybe(cursor, "ReqSn.decommitTx", (child) =>
        decodeTx(child, "ReqSn.decommitTx.transaction"),
      );
      const depositTxId = readMaybe(cursor, "ReqSn.depositTxId", (child) =>
        decodeTxId(child, "ReqSn.depositTxId"),
      );
      return {
        kind: "ReqSn",
        snapshotVersion: version,
        snapshotNumber: number,
        transactionIds,
        decommitTx,
        depositTxId,
      };
    }
    case "AckSn": {
      const signed = decodeSignature(cursor);
      const number = decodeSnapshotNumber(cursor);
      return { kind: "AckSn", signed, snapshotNumber: number };
    }
    case "ReqDec": {
      return { kind: "ReqDec", transaction: decodeTx(cursor, "ReqDec.transaction") };
    }
    default:
      throw new WireTagError(`Message: unknown constructor tag "${tag}"`);
  }
}

/** Decode a standalone flat `Message` value and reject trailing tokens. */
export function decodeMessageBytes(bytes: Uint8Array): Message {
  return decodeSingleFromBytes(bytes, "Message", decodeMessage);
}

/** Encode `serialize' @[Message]` (the `Message.cbor` golden layout). */
export function encodeMessageList(messages: readonly Message[]): Uint8Array {
  return encodeTokenList(messages.map(encodeMessage));
}

/** Decode a `Message.cbor` golden list into its constructor samples. */
export function decodeMessageList(bytes: Uint8Array): Message[] {
  return decodeTokenList(bytes, "Message samples", decodeMessage);
}

// ---------------------------------------------------------------------------
// Signed envelope codec
// ---------------------------------------------------------------------------

export function writeSigned(w: CborWriter, signed: Signed): void {
  writeTag(w, "Signed");
  writeMessage(w, signed.payload);
  writeSignature(w, signed.signature);
  writeParty(w, signed.party);
}

/** Encode one `Signed` envelope as flat generic-tagged CBOR tokens. */
export function encodeSigned(signed: Signed): Uint8Array {
  return encodeWith((w) => writeSigned(w, signed));
}

export function decodeSigned(cursor: import("./encoding.ts").TokenCursor): Signed {
  readTag(cursor, "Signed", "Signed");
  const payload = decodeMessage(cursor);
  const signature = decodeSignature(cursor);
  const party = decodeParty(cursor);
  return { payload, signature, party };
}

/** Decode a standalone flat `Signed` value and reject trailing tokens. */
export function decodeSignedBytes(bytes: Uint8Array): Signed {
  return decodeSingleFromBytes(bytes, "Signed", decodeSigned);
}

/** Encode `serialize' @[Signed]` (the `Signed.cbor` golden layout). */
export function encodeSignedList(samples: readonly Signed[]): Uint8Array {
  return encodeTokenList(samples.map(encodeSigned));
}

/** Decode a `Signed.cbor` golden list. */
export function decodeSignedList(bytes: Uint8Array): Signed[] {
  return decodeTokenList(bytes, "Signed samples", decodeSigned);
}

// Re-export head parameter type for consumers that only import messages.
export type { HeadParameters, MultiSignature };
