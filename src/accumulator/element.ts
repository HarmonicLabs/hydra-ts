/**
 * Canonical element bytes for the Hydra set accumulator.
 *
 * Haskell (Hydra.Tx.IsTx): `utxoToElement = hashTxOuts . pure . toPlutusTxOut` where
 * `hashTxOuts = sha2_256 . serialiseData` and `toPlutusTxOut` is the ledger's Plutus V2
 * TxOut translation: `Constr 0 [address, value, outputDatum, maybeRefScript]`.
 *
 * `@harmoniclabs/plutus-data` re-emits the source bytes of a decoded node (`cborRef`), the
 * way cardano-ledger keeps them, while Haskell `serialiseData` re-encodes canonically.
 * Rebuild the Data tree without refs before serialising.
 */
import { TxOut } from "@harmoniclabs/cardano-ledger-ts";
import { sha2_256_sync } from "@harmoniclabs/crypto";
import {
  DataB,
  DataConstr,
  DataI,
  DataList,
  DataMap,
  dataToCbor,
  type Data,
} from "@harmoniclabs/plutus-data";

function withoutCborRef(data: Data): Data {
  if (data instanceof DataConstr) {
    return new DataConstr(data.constr, data.fields.map(withoutCborRef));
  }
  if (data instanceof DataMap) {
    return new DataMap(data.map.map((pair) => ({ fst: withoutCborRef(pair.fst), snd: withoutCborRef(pair.snd) })));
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

/**
 * Element bytes of a Plutus TxOut Data value: `sha2_256` of its canonical serialised Data.
 * The input is the `toData("v2")` tree of a Shelley/Babbage-era TxOut.
 */
export function elementFromTxOutData(txOutData: Data): Uint8Array {
  return sha2_256_sync(dataToCbor(withoutCborRef(txOutData)));
}

/** Element bytes for one output, or `null` where Haskell's `transTxOutV2` fails (Byron address). */
export function parseUTxOElement(txOut: TxOut): Uint8Array | null {
  if (txOut.address.type === "byron") return null;
  return elementFromTxOutData(txOut.toData("v2"));
}

/** Element bytes for one output; throws on unsupported (Byron) outputs like Haskell's `utxoToElement`. */
export function utxoToElement(txOut: TxOut): Uint8Array {
  const element = parseUTxOElement(txOut);
  if (element === null) {
    throw new Error("utxoToElement: unsupported output; admit the UTxO before hashing");
  }
  return element;
}
