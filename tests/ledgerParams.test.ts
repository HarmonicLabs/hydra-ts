/**
 * Slice 10 gate entry point: `bun test tests/ledgerParams.test.ts` runs the full Hydra ledger
 * parameters test suite defined in src/ledger/params.test.ts (bun dedupes the module when the
 * whole suite runs in one go, so tests execute once).
 */
import "../src/ledger/params.test.ts";
