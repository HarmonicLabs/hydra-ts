/**
 * Slice 28 — hydra-ts CLI entry point (hydra-node 2.5.0 flag surface).
 *
 * Flags/config/validation live in src/config/options.ts + src/config/configYaml.ts;
 * this file owns the `--help` / `--version` / `--hydra-script-catalogue` outputs,
 * the `gen-hydra-key` key-pair files, and the run-mode smoke that validates the
 * merged options, loads the configured key files and ledger protocol params the
 * same way hydra-node does, then prints the effective /config document. No node
 * loop is started here (slice 29).
 *
 * Machine-readable runtime events (stderr, no secrets):
 *   event=cli_help flags=39 ok=true
 *   event=cli_version version=0.1.0 protocol=2.5.0 ok=true
 *   event=cli_script_catalogue ok=true
 *   event=cli_gen_hydra_key output=<file> ok=true
 *   event=cli_parse command=run node_id=<id> backend=<kind> ok=true
 *   event=keys_loaded party=<hydra-key-hash-hex> other_parties=<n> cardano_participants=<n> ok=true
 *   event=ledger_params_loaded path=<file> max_tx_size=<n> ok=true
 *   event=cli_run_config_ready node_id=<id> backend=<kind> ok=true
 *   event=cli_error code=<named-code> ok=false
 */
import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import {
  applyRunOptionsOverridesOrThrow,
  defaultRunOptions,
  FLAG_DEFINITIONS,
  loadLedgerEnv,
  loadNodeKeys,
  parseCliTokens,
  parseRunConfig,
  publishOptionsFromOverrides,
  type PublishOptions,
  type RunConfig,
  type RunOptions,
} from "./config/options";
import { loadConfigWithOverrides, renderConfig } from "./config/configYaml";
import {
  deriveVerificationKey,
  HydraSigningKey,
  type HydraVerificationKey,
} from "./crypto/hydraKeys";
import { hydraScriptCatalogue, type HydraScriptCatalogue } from "./tx/scriptCatalogue";

/** hydra-ts package version. */
export const HYDRA_TS_VERSION = "0.1.0";
/** Hydra node protocol line this port targets (hydra-node 2.5.0). */
export const HYDRA_PROTOCOL_VERSION = "2.5.0";
/** Hydra network protocol version (etcd value batching). */
export const NETWORK_PROTOCOL_VERSION = 2;

// ---------------------------------------------------------------------------
// Help text (all 39 SPEC flags + --help)
// ---------------------------------------------------------------------------

function formatFlagLine(name: string, short: string | undefined, metavar: string | undefined, help: string): string {
  const shortPart = short !== undefined ? `-${short}, ` : "    ";
  const metaPart = metavar !== undefined ? ` ${metavar}` : "";
  const left = `  ${shortPart}--${name}${metaPart}`;
  return `${left.padEnd(42)}${help}`;
}

export function helpText(): string {
  const lines: string[] = [
    `hydra-ts — standalone Hydra node in TypeScript (hydra-node protocol ${HYDRA_PROTOCOL_VERSION})`,
    "",
    "Usage: hydra-ts [COMMAND] [FLAGS]",
    "",
    "Commands:",
    "  publish-scripts           Publish Hydra scripts on chain (L1 backend; parsed here)",
    "  gen-hydra-key             Generate Hydra keys: <output-file>.sk / .vk",
    "",
    "Flags:",
  ];
  for (const def of FLAG_DEFINITIONS) {
    lines.push(formatFlagLine(def.name, def.short, def.metavar, def.help));
  }
  lines.push(formatFlagLine("help", "h", undefined, "Show this help."));
  return `${lines.join("\n")}\n`;
}

export const HELP_TEXT = helpText();

export function versionText(): string {
  return `hydra-ts ${HYDRA_TS_VERSION} (hydra-node protocol ${HYDRA_PROTOCOL_VERSION})`;
}

// ---------------------------------------------------------------------------
// Parsed CLI outcome
// ---------------------------------------------------------------------------

export type CliOutcome =
  | { readonly kind: "help" }
  | { readonly kind: "version" }
  | { readonly kind: "catalogue" }
  | { readonly kind: "run"; readonly options: RunOptions; readonly runConfig: RunConfig }
  | { readonly kind: "gen-hydra-key"; readonly outputFile: string }
  | { readonly kind: "publish-scripts"; readonly publish: PublishOptions };

/**
 * Parse argv into the effective command/options. Valid values only: per-value
 * parse errors throw `OptionsError`, merge conflicts throw `OptionsError`, and
 * operational option mismatches throw `InvalidOptionsError` (Haskell
 * `InvalidOptions` names as `code`).
 */
export function parseCli(argv: readonly string[]): CliOutcome {
  const tokens = parseCliTokens(argv);
  if (tokens.showVersion) return { kind: "version" };
  if (tokens.showCatalogue) return { kind: "catalogue" };
  if (tokens.showHelp) return { kind: "help" };
  if (argv.length === 0) return { kind: "help" };

  switch (tokens.command) {
    case "gen-hydra-key":
      return { kind: "gen-hydra-key", outputFile: tokens.outputFile };
    case "publish-scripts":
      return {
        kind: "publish-scripts",
        publish: publishOptionsFromOverrides(tokens.overrides),
      };
    case "run": {
      const options =
        tokens.configFile !== null
          ? loadConfigWithOverrides(tokens.configFile, tokens.overrides)
          : applyRunOptionsOverridesOrThrow(defaultRunOptions, tokens.overrides);
      const result = parseRunConfig(options);
      if (!result.ok) throw result.error;
      return { kind: "run", options: result.config.options, runConfig: result.config };
    }
  }
}

// ---------------------------------------------------------------------------
// gen-hydra-key
// ---------------------------------------------------------------------------

function generateHydraKeyPair(base: string): void {
  const seed = new Uint8Array(randomBytes(32));
  const sk = HydraSigningKey.fromRawBytes(seed);
  const vk = deriveVerificationKey(sk);
  try {
    writeFileSync(`${base}.sk`, sk.toJson());
    writeFileSync(`${base}.vk`, vk.toJson());
  } catch (error) {
    throw new Error(
      `cannot write Hydra key files ${base}.sk / ${base}.vk: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }
}

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------

function encodeEventValue(value: unknown): string {
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number" || typeof value === "bigint") return String(value);
  const text = String(value);
  return /\s/.test(text) ? JSON.stringify(text) : text;
}

export function emitEvent(
  event: string,
  fields: Record<string, unknown>,
  sink: (line: string) => void = (line) => process.stderr.write(`${line}\n`),
): void {
  const parts = [`event=${event}`];
  for (const [key, value] of Object.entries(fields)) {
    parts.push(`${key}=${encodeEventValue(value)}`);
  }
  sink(parts.join(" "));
}

function backendName(options: RunOptions): string {
  if (options.chainConfig.kind === "offline") return "offline";
  return options.chainConfig.chainBackendOptions.kind;
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

const stdout = (line: string): void => {
  process.stdout.write(`${line}\n`);
};

export function main(argv: readonly string[]): number {
  try {
    const outcome = parseCli(argv);
    switch (outcome.kind) {
      case "help":
        process.stdout.write(HELP_TEXT);
        emitEvent("cli_help", { flags: FLAG_DEFINITIONS.length, ok: true });
        return 0;
      case "version":
        stdout(versionText());
        emitEvent("cli_version", {
          version: HYDRA_TS_VERSION,
          protocol: HYDRA_PROTOCOL_VERSION,
          ok: true,
        });
        return 0;
      case "catalogue": {
        // scriptCatalogue's slice-14 event line is console.log'd; capture it so
        // the --hydra-script-catalogue stdout stays valid JSON, and re-emit it
        // on stderr as a machine-readable event line.
        const captured: string[] = [];
        const originalLog = console.log;
        console.log = (...args: unknown[]) => {
          captured.push(args.map((arg) => String(arg)).join(" "));
        };
        let catalogue: HydraScriptCatalogue;
        try {
          catalogue = hydraScriptCatalogue();
        } finally {
          console.log = originalLog;
        }
        for (const line of captured) process.stderr.write(`${line}\n`);
        stdout(JSON.stringify(catalogue, null, 2));
        emitEvent("cli_script_catalogue", { ok: true });
        return 0;
      }
      case "gen-hydra-key":
        generateHydraKeyPair(outcome.outputFile);
        emitEvent("cli_gen_hydra_key", { output: outcome.outputFile, ok: true });
        return 0;
      case "publish-scripts":
        emitEvent("cli_publish_scripts", {
          backend: outcome.publish.chainBackendOptions.kind,
          ok: true,
        });
        process.stderr.write(
          "hydra-ts: publish-scripts options parsed; on-chain submission lands with the L1 backend slices\n",
        );
        return 0;
      case "run": {
        const options = outcome.options;
        emitEvent("cli_parse", {
          command: "run",
          node_id: options.nodeId,
          backend: backendName(options),
          ok: true,
        });
        const keys = loadNodeKeys(outcome.runConfig);
        emitEvent("keys_loaded", {
          party: keys.hydra.party.hashHex(),
          other_parties: keys.hydra.otherParties.length,
          cardano_participants: keys.cardano === null ? 0 : keys.cardano.participants.length,
          ok: true,
        });
        const env = loadLedgerEnv(options);
        emitEvent("ledger_params_loaded", {
          path: options.ledgerConfig.cardanoLedgerProtocolParametersFile,
          max_tx_size: env.ledgerPp.maxTxSize,
          ok: true,
        });
        const rendered = renderConfig(outcome.runConfig.options);
        stdout(JSON.stringify(rendered, null, 2));
        emitEvent("cli_run_config_ready", {
          node_id: options.nodeId,
          backend: backendName(options),
          ok: true,
        });
        return 0;
      }
    }
  } catch (error) {
    const code =
      error !== null && typeof error === "object" && "code" in error
        ? String((error as { code: unknown }).code)
        : error instanceof Error
          ? error.name
          : "error";
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`hydra-ts: ${message}\n`);
    emitEvent("cli_error", { code, ok: false });
    return 1;
  }
}

export type { HydraScriptCatalogue, HydraVerificationKey };
