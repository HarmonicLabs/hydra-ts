/**
 * Slice 04 gate entry point: `bun test tests/hydraKeys.test.ts` runs the full Hydra key test
 * suite defined in src/crypto/hydraKeys.test.ts (bun dedupes the module when the whole suite
 * runs in one go, so tests execute once).
 */
import "../src/crypto/hydraKeys.test.ts";
