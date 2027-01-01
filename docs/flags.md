# hydra-ts CLI flags — hydra-node 2.5.0 parity

Port of the **hydra-node 2.5.0** command-line/config surface
(`cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525`).
Every flag below exists with the same name, type, default and semantics as its
Haskell counterpart (`hydra-node/src/Hydra/Options.hs`, `Hydra/Config.hs`,
`Hydra/Node/RunConfig.hs`, `Hydra/Network/Types.hs`, `Hydra/NetworkVersions.hs`).

The slice research URLs (`Hydra Options.hs`, `docs configuration` on
`raw.githubusercontent.com`) again carried a trailing backtick and fetched
HTTP 404, so all mappings were checked against the pinned local checkout
`scratch/hydra-src` (same commit). Implementation lives in `src/config/options.ts`,
`src/config/configYaml.ts` and `src/cli.ts`; acceptance suite is `tests/cli.test.ts`.

The 39 flags of SPEC.md map 1:1 to the hydra-node 2.5.0 flags of the same name
(`hydra-node --help`). `--help` / `-h` is the standard optparse helper option;
`--version` / `-v` prints `hydra-ts <version> (hydra-node protocol 2.5.0)`.

## Flag table

| Flag | Type / metavar | Default (hydra-node 2.5.0) | hydra-node 2.5.0 equivalent / semantics |
| --- | --- | --- | --- |
| `--listen` | `HOST:PORT` (`-l`) | `0.0.0.0:5001` | Same flag: address:port listened on for Hydra network connections (`Hydra.Network.Types.Host`, port 0..65535). |
| `--advertise` | `HOST:PORT` | `null` (falls back to `--listen`) | Same flag: address:port advertised to peers; used to filter self peers. |
| `--peer` | `HOST:PORT` (`-P`), repeatable | `[]` | Same flag: remote Hydra network peer, repeatable; CLI peers append to YAML peers and are self-filtered/deduped (see YAML). |
| `--node-id` | `NODE-ID` (`-n`) | `hydra-node-1` | Same flag: Hydra node network identifier. |
| `--api-host` | `IP` | `127.0.0.1` | Same flag: listen address for client API connections (IPv4/IPv6 validated). |
| `--api-port` | `PORT` | `4001` | Same flag: listen port for client API connections (0..65535). |
| `--hydra-signing-key` | `FILE` | `hydra.sk` (YAML: resolved against config dir) | Same flag: Hydra signing key file of this node (`HydraSigningKey_ed25519` text envelope). |
| `--hydra-verification-key` | `FILE`, repeatable | `[]` | Same flag: verification key of another Hydra party; appended with YAML/peer keys in order. |
| `--cardano-signing-key` | `FILE` | `cardano.sk` (YAML: resolved) | Same flag: Cardano payment signing key (normal `PaymentSigningKeyShelley_ed25519` or extended `PaymentExtendedSigningKeyShelley_ed25519_bip32` envelope). |
| `--cardano-verification-key` | `FILE`, repeatable | `[]` | Same flag: Cardano verification key of another party; count must match hydra verification keys. |
| `--ledger-protocol-parameters` | `FILE` | `protocol-parameters.json` (YAML: resolved) | Same flag: protocol parameters JSON handed to the Hydra L2 ledger (loaded with the slice-10 Hydra fee-less mapping). |
| `--ledger-genesis` | `FILE` | `null` | Same flag: offline mode shelley genesis file (requires `--offline-head-seed`; resolved against config dir in YAML). |
| `--hydra-scripts-tx-id` | `TXID[,TXID]`, repeatable | `[]` | Same flag: TxId(s) of published Hydra scripts; comma-separated or repeated; 64-hex validated. Mutually exclusive with `--network` / YAML `network`. |
| `--hydra-script-catalogue` | flag (info) | — | Same flag: dump the Hydra script catalogue as JSON (slice-14 hashes/sizes for minting/head/deposit/crs) and exit 0. |
| `--contestation-period` | `SECONDS` | `43200s` | Same flag: positive contestation period; accepts fractional seconds and `s` suffix and rounds up to whole seconds (`60.5s` -> `61`) like `ContestationPeriod.fromNominalDiffTime`. |
| `--deposit-period` | `SECONDS` | `3600s` | Same flag: non-negative whole number of milliseconds; `DepositPeriod.fromNominalDiffTime` rejects negatives and sub-ms fractions. |
| `--deposit-activation` | `SECONDS` | `3600s` | Same flag: local deposit maturation delay; non-negative, arbitrary precision accepted. |
| `--persistence-dir` | `DIR` | `./` (YAML: resolved) | Same flag: event-store/persistence directory (`hydra.db` lives here in slice 27). |
| `--persistence-rotate-after` | `NATURAL` | `null` (no rotation) | Same flag: positive integer event count after which the event store rotates (`--persistence-rotate-after 0` / negative rejected). |
| `--network` | `NETWORK` | unset | Same flag: `mainnet\|preprod\|preview`; fills `hydra-scripts-tx-id` from the embedded 2.5.0 `networks.json`; mismatched Cardano network id fails `NetworkMismatch`. |
| `--testnet-magic` | `NATURAL` | `42` | Same flag: Cardano testnet magic (Word32); cannot be combined with `--mainnet`; YAML `mainnet: true` wins over `testnet-magic`. |
| `--mainnet` | flag | unset | Same flag: use Cardano mainnet network id; cannot be combined with `--testnet-magic`. |
| `--node-socket` | `FILE` | `node.socket` (YAML: resolved) | Same flag: cardano-node unix socket path for the Direct (N2C) backend. |
| `--blockfrost` | `FILE` | `blockfrost-project.txt` (YAML: resolved) | Same flag: Blockfrost project path file; selects the Blockfrost backend (`chain.backend.mode: blockfrost` in YAML). |
| `--blockfrost-url` | `URL` | unset (`""`; YAML `base-url` under `chain.backend`) | Same flag: Blockfrost API base URL (non-empty); selects the Blockfrost backend. A missing URL fails `BlockfrostUrlMissing` (publish-scripts fails at parse). |
| `--use-system-etcd` | flag | unset (`EmbeddedEtcd`) | Same flag: use system `etcd` binary instead of embedded etcd (`use-system-etcd` YAML key). |
| `--monitoring-host` | `IP` | `127.0.0.1` | Same flag: prometheus/monitoring listen address. |
| `--monitoring-port` | `PORT` | `null` (monitoring disabled) | Same flag: monitoring port (0..65535); absent/null disables monitoring. |
| `--tls-cert` | `FILE` | `null` | Same flag: TLS certificate chain path; must be paired with `--tls-key` (`InvalidTLSCredentials` otherwise). YAML path resolved against config dir; CLI path left as given. |
| `--tls-key` | `FILE` | `null` | Same flag: TLS key path; must be paired with `--tls-cert`. |
| `--api-transaction-timeout` | `SECONDS` | `300` | Same flag: API transaction timeout; negative fails `InvalidConfiguredPeriod` (`api-transaction-timeout must be non-negative`). |
| `--unsynced-period` | `SECONDS` | `null` (effective default: half `contestation-period`) | Same flag: unsynced timeout; negative fails `InvalidConfiguredPeriod`; explicit YAML value is retained when CLI overrides contestation. |
| `--start-chain-from` | `SLOT.HASH` | `null` (no start point) | Same flag: chain point to start observing from; `0` = genesis; otherwise `<slot>.<32-byte header hash hex>` (invalid rejected). |
| `--initial-utxo` | `FILE` | `utxo.json` (YAML: resolved) | Same flag: offline mode initial L2 UTxO JSON; requires `--offline-head-seed` / YAML offline chain. |
| `--offline-head-seed` | `HEX` | unset (offline mode required) | Same flag: offline-mode head seed hex bytes (even-length hex; demo `0001`); presence selects offline chain mode, preserves YAML initial-utxo/ledger-genesis. |
| `--output-file` | `FILE` | `hydra-key` | Same flag for the `gen-hydra-key` subcommand: basename written as `<output-file>.sk` and `.vk`. |
| `--config` | `FILE` | unset | Same flag: YAML config file; CLI flags override YAML, list fields append, relative YAML paths resolve against the config file directory. |
| `--quiet` | flag (`-q`) | verbose (`HydraNode`) | Same flag: disables logging (`quiet: true` in YAML). |
| `--version` | flag (info, `-v` alias) | — | Same flag: print version and exit 0; hydra-ts prints `hydra-ts 0.1.0 (hydra-node protocol 2.5.0)`. |

## Subcommands

hydra-node invokes `publish-scripts` and `gen-hydra-key` as subcommands; the same
invocations parse here:

- `hydra-ts gen-hydra-key [--output-file FILE]` — writes `FILE.sk` and `FILE.vk`
  Hydra text envelopes.
- `hydra-ts publish-scripts [--mainnet | --testnet-magic N] [--node-socket FILE]
  [--blockfrost FILE --blockfrost-url URL] [--cardano-signing-key FILE]` — parses
  and validates its backend options; on-chain submission lands with the L1
  backend slices (a missing `--blockfrost-url` rejects with
  `publish_blockfrost_url_missing`).

## YAML configuration (`--config FILE`)

Mirrors `Hydra.Config` / `docs/docs/configuration.md` (kebab-case keys):

```yaml
node-id: hydra-node-1
listen: "0.0.0.0:5001"
advertise: "127.0.0.1:5001"
api-host: "127.0.0.1"
api-port: 4001
monitoring-host: "127.0.0.1"
monitoring-port: 6001
quiet: false
hydra-signing-key: alice.sk
hydra-verification-keys: []
peers:
  - address: bob:5002
    hydra-verification-key: bob.hydra.vk
    cardano-verification-key: bob.cardano.vk
  - mirror:5003
persistence-dir: persistence/alice
ledger-protocol-parameters: protocol-parameters.json
chain:
  mode: cardano
  cardano-signing-key: alice.cardano.sk
  cardano-verification-keys: []
  contestation-period: 43200
  deposit-period: 3600
  deposit-activation: 3600
  # unsynced-period: 21600
  # start-chain-from: "52970883.<64-hex-hash>"
  # network: preview          # OR hydra-scripts-tx-id: [...]
  backend:
    mode: direct              # or blockfrost
    testnet-magic: 2          # or mainnet: true
    node-socket: node.socket
```

Blockfrost backend form:

```yaml
chain:
  mode: cardano
  backend:
    mode: blockfrost
    project-path: blockfrost-project.txt
    base-url: https://cardano-preprod.blockfrost.io
```

Offline chain form:

```yaml
chain:
  mode: offline
  offline-head-seed: "0001"
  initial-utxo: utxo.json
  ledger-genesis: genesis.json
```

Rules implemented (ConfigSpec parity):

- Unknown keys are rejected at every mapping level (`ConfigYamlError` code `unknown_key`).
- Relative paths in YAML resolve against the config file's directory; absolute paths
  are unchanged. CLI override paths are not resolved (they stay relative to cwd).
- CLI flags override YAML scalars (including explicit CLI defaults). List fields
  (`--hydra-verification-key`, `--cardano-verification-key`) append after YAML/peer
  keys, preserving Hydra/Cardano pairing; peer keys are injected before top-level
  verification keys so `peerKeyFiles` pairs align.
- Peer entries: plain `HOST:PORT` string = observer/mirror; mapping with both
  `hydra-verification-key` and `cardano-verification-key` = signing peer; one key
  without the other is rejected.
- Self peers (matching final `listen`/`advertise`, wildcard/loopback rules in
  `Hydra.Config.isSelfAddress`) are filtered along with their co-located keys;
  remaining peer addresses are deduplicated while preserving order.
- Backend override: explicit direct flags (`--node-socket`, `--testnet-magic`)
  replace a YAML blockfrost backend and vice versa; blockfrost overrides preserve
  the other YAML blockfrost field; direct + blockfrost flags together conflict.
- `--offline-head-seed` overrides the seed while preserving YAML
  `initial-utxo` / `ledger-genesis`; offline and Cardano flags cannot be mixed.
- YAML contestation period must be a positive whole number; deposit period must be
  a non-negative whole number of milliseconds (0 allowed); deposit activation must
  be non-negative (fractional allowed, e.g. `0.0005`).
- `api-port` / `monitoring-port` 0..65535; `persistence-rotate-after` strictly
  positive; blockfrost `base-url` may be omitted (validation `BlockfrostUrlMissing`)
  but an empty string is rejected at parse.
- `renderConfig` (`GET /config` shape) emits the same kebab-case JSON document as
  hydra-node with effective defaults applied (`unsynced-period` derived from half
  the contestation period when absent).

## Operational validation (`parseRunConfig`, Haskell `InvalidOptions` names)

| Error code | Condition | Message (hydra-node `displayException`) |
| --- | --- | --- |
| `MaximumNumberOfPartiesExceeded` | hydra keys + 1 > 29, or cardano keys + 1 > 29 | `Maximum number of parties is currently set to: 29` |
| `DuplicatePeerKeys` | duplicate hydra verification keys or duplicate cardano verification keys | `DuplicatePeerKeys: verification key files must not contain duplicates` |
| `CardanoAndHydraKeysMismatch` | cardano verification key count != hydra verification key count | `Number of loaded cardano and hydra keys needs to match` |
| `MissingHydraScriptsTxId` | cardano chain with no `--hydra-scripts-tx-id` / `--network` / YAML tx ids | `Missing hydra scripts transaction id. Use --hydra-scripts-tx-id or --network.` |
| `NetworkMismatch` | Hydra script tx ids are a published network set whose Cardano network id differs from the configured Direct network id | `Published hydra scripts do not match the configured Cardano network id.` |
| `BlockfrostUrlMissing` | Blockfrost backend with empty base URL | `Hydra.Options.blockfrostUrlMissingMessage` |
| `InvalidTLSCredentials` | exactly one of `--tls-cert` / `--tls-key` provided | `InvalidTLSCredentials: --tls-cert and --tls-key must be provided together` |
| `InvalidConfiguredPeriod` | contestation <= 0; deposit negative or not whole ms; unsynced negative; api timeout negative | detail string, e.g. `unsynced-period must be non-negative` |

Named parse errors (`OptionsError.code`): `missing_value`, `unknown_option`,
`unexpected_argument`, `invalid_flag_value`, `invalid_host`, `invalid_port`,
`invalid_ip`, `invalid_tx_id`, `invalid_chain_point`, `invalid_head_seed`,
`invalid_duration`, `invalid_contestation_period`, `invalid_deposit_period`,
`invalid_deposit_activation`, `invalid_rotate_after`, `invalid_blockfrost_url`,
`invalid_network`, `invalid_network_magic`, `invalid_network_combination`,
`invalid_scripts_combination`, `override_conflict`,
`publish_blockfrost_url_missing`.

## Key files + protocol parameters

- Hydra keys: `HydraSigningKey_ed25519` / `HydraVerificationKey_ed25519`
  text envelopes; parties derived as `deriveParty`, duplicate signing peers rejected
  (`KeyLoadError` code `duplicate_signing_peer_keys`).
- Cardano keys: normal `PaymentSigningKeyShelley_ed25519` /
  `PaymentVerificationKeyShelley_ed25519` (32 bytes) and extended bip32
  envelopes (`PaymentExtendedSigningKeyShelley_ed25519_bip32` /
  `PaymentExtendedVerificationKeyShelley_ed25519_bip32`); participants are
  `blake2b_224` payment verification key hashes (`OnChainId`), with duplicate
  participant rejection like `Hydra.Node.initEnvironment`.
- Protocol parameters: `loadProtocolParameters` / `loadLedgerEnv` read the
  `--ledger-protocol-parameters` file through `src/ledger/params.ts` (Hydra L2
  fee-less adjustment, `newHydraLedgerEnv`); field errors keep the named
  `LedgerParamsError.field`.

## Runtime events (stderr, one line per transition, no secrets)

- `event=cli_help flags=39 ok=true`
- `event=cli_version version=0.1.0 protocol=2.5.0 ok=true`
- `event=script_catalogue head=<hash> ... ok=true` (re-emitted from slice-14)
- `event=cli_script_catalogue ok=true`
- `event=cli_gen_hydra_key output=<file> ok=true`
- `event=cli_publish_scripts backend=<direct|blockfrost> ok=true`
- `event=cli_parse command=run node_id=<id> backend=<direct|blockfrost|offline> ok=true`
- `event=keys_loaded party=<hydra-key-hash-hex> other_parties=<n> cardano_participants=<n> ok=true`
- `event=ledger_params_loaded path=<file> max_tx_size=<n> ok=true`
- `event=cli_run_config_ready node_id=<id> backend=<kind> ok=true`
- `event=cli_error code=<named-code> ok=false`

Run mode in slice 28 is a smoke path (no node loop; slice 29): it validates the
merged options, loads configured keys + protocol params, and prints the effective
`/config` JSON document on stdout.
