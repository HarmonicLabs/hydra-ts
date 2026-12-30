#!/usr/bin/env bun
/**
 * hydra-ts CLI — walking skeleton (slice 00).
 * Real flags, node loop and adapters land in later slices (SPEC.md, PLAN.md).
 */

export const HYDRA_TS_VERSION = "0.1.0";
/** Hydra node protocol line this port targets (hydra-node 2.5.0). */
export const HYDRA_PROTOCOL_VERSION = "2.5.0";
/** Hydra network protocol version (etcd value batching). */
export const NETWORK_PROTOCOL_VERSION = 2;

const USAGE = `hydra-ts — standalone Hydra node in TypeScript (protocol ${HYDRA_PROTOCOL_VERSION})

Usage: hydra-ts [--version] [--help]

Skeleton build: the full hydra-node 2.5.0 flag surface arrives with slice 28
(docs/flags.md).`;

function main(argv: string[]): void {
  if (argv.includes("--version") || argv.includes("-v")) {
    console.log(`hydra-ts ${HYDRA_TS_VERSION} (hydra-node protocol ${HYDRA_PROTOCOL_VERSION})`);
    return;
  }
  console.log(USAGE);
}

if (import.meta.main) {
  main(process.argv.slice(2));
}
