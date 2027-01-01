/**
 * CRS G2 datum for partial fanout membership proof checks (slice 09).
 *
 * Mirrors pinned sources at commit 343292628ec5f2b0c4306e108378cc46b906b525:
 *
 * - `Hydra.Tx.Accumulator.Commitment.crsG2Points n = take n g2Points` (first n compressed
 *   powers of tau from the Ethereum 32768-point trusted setup).
 * - `Hydra.Tx.Accumulator.createCRSG2Datum n = TxOutDatumInline BabbageEraOnwardsConway $
 *   toScriptData (bls12_381_G2_uncompress . toBuiltin . blsCompress <$> crsG2Points n)`:
 *   the inline datum is a Plutus Data list of the compressed 96-byte G2 points, serialised
 *   with Plutus `serialiseData` (indefinite list, each 96-byte point chunked 64+32 bytes).
 * - `Hydra.Contract.KZGParameters.defaultItems = 30` (published CRS datum points) and
 *   `deployedFanoutBatchSize = defaultItems - 1 = 29`; `maxFanoutBatchSize = 64`.
 * - `Hydra.Contract.Head.hashCRSDatum = blake2b_256 . foldMap bls12_381_G2_compress`:
 *   BLAKE2b-256 of the concatenated compressed G2 points (the canonical CRS datum hash
 *   baked into the head validator).
 */
import { blake2b_256 } from "@harmoniclabs/crypto";
import { DataB, DataList, dataToCbor } from "@harmoniclabs/plutus-data";
import { loadCRS, type CRS } from "./crs";

/** KZGParameters.defaultItems: G2 points in the published CRS datum. */
export const DEFAULT_CRS_G2_ITEMS = 30;
/** KZGParameters.deployedFanoutBatchSize: maximum partial-fanout batch (needs n+1 G2 points). */
export const DEPLOYED_FANOUT_BATCH_SIZE = DEFAULT_CRS_G2_ITEMS - 1;
/** KZGParameters.maxFanoutBatchSize: full 65-point setup limit. */
export const MAX_FANOUT_BATCH_SIZE = 64;

/** Typed error for malformed datum requests. */
export class CRSG2DatumError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CRSG2DatumError";
  }
}

/**
 * First `n` compressed G2 powers of tau (`take n`, silent truncation past the setup's 65).
 * Returns copies so datum construction cannot alias the memoised CRS buffers.
 */
export function crsG2Points(n: number = DEFAULT_CRS_G2_ITEMS, crs: CRS = loadCRS()): Uint8Array[] {
  if (!Number.isInteger(n) || n < 0) {
    throw new CRSG2DatumError(`crsG2Points: expected a non-negative integer, got ${n}`);
  }
  const out = new Array<Uint8Array>(Math.min(n, crs.g2Monomial.length));
  for (let i = 0; i < out.length; i++) out[i] = new Uint8Array(crs.g2Monomial[i]!);
  return out;
}

/** Plutus `Data` tree for the CRS datum: `DataList` of 96-byte `DataB` points. */
export function createCRSG2DatumData(
  n: number = DEFAULT_CRS_G2_ITEMS,
  crs: CRS = loadCRS(),
): DataList {
  return new DataList(crsG2Points(n, crs).map((point) => new DataB(point)));
}

/**
 * `Hydra.Tx.Accumulator.createCRSG2Datum`: serialised inline datum CBOR for the first `n`
 * (default 30) G2 points — Plutus Data CBOR of `DataList [DataB point…]`.
 */
export function createCRSG2Datum(
  n: number = DEFAULT_CRS_G2_ITEMS,
  crs: CRS = loadCRS(),
): Uint8Array {
  return new Uint8Array(dataToCbor(createCRSG2DatumData(n, crs)));
}

/**
 * `Hydra.Contract.Head.hashCRSDatum`: BLAKE2b-256 of the concatenated compressed G2 points.
 * The points are already compressed (96 bytes each); take the first 30 via crsG2Points for
 * the canonical published datum.
 */
export function hashCRSDatum(points: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const point of points) total += point.length;
  const joined = new Uint8Array(total);
  let at = 0;
  for (const point of points) {
    joined.set(point, at);
    at += point.length;
  }
  return blake2b_256(joined);
}
