/**
 * Slice 06 gate entry point: `bun test tests/snapshotSignature.test.ts` runs the full
 * snapshot signing test suite defined in src/crypto/snapshotSignature.test.ts (bun
 * dedupes the module when the whole suite runs in one go, so tests execute once).
 */
import "../src/crypto/snapshotSignature.test.ts";
