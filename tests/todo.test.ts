import { test } from "bun:test";

// Red behaviour seed for the first real slice (04-hydra-keys): signing a network
// envelope with a Hydra Ed25519 key must reproduce the Haskell golden signature.
// Skipped until slice 03 lands the golden vectors.
test.skip("hydra key signs a network envelope and matches the Haskell golden", () => {
  // slices 04-06 fill this in; the gate must stay green until then.
});
