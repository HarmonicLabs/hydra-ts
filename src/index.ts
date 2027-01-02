#!/usr/bin/env bun
/**
 * hydra-ts CLI entry (slice 28): hydra-node 2.5.0 flag/config surface.
 * Implementation lives in src/cli.ts; constants re-exported for existing imports.
 */

export {
  HYDRA_PROTOCOL_VERSION,
  HYDRA_TS_VERSION,
  NETWORK_PROTOCOL_VERSION,
  HELP_TEXT,
  helpText,
  main,
  parseCli,
  versionText,
} from "./cli";
export type { CliOutcome } from "./cli";

import { main } from "./cli";

if (import.meta.main) {
  process.exitCode = main(process.argv.slice(2));
}
