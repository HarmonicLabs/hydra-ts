# Reference harness (`scripts/ref/`) — Haskell oracle for hydra-ts vectors

Slice 02. A **dev-only** Docker/harvest oracle for the wire-format vectors. It is never a
runtime dependency of `hydra-ts`.

## Pinned artifacts

| What | Pin |
|---|---|
| Upstream source | `cardano-scaling/hydra` @ `343292628ec5f2b0c4306e108378cc46b906b525` (hydra-node 2.5.0, 2026-12-30) — recorded in `contracts/VERSION` |
| Docker image (tag) | `ghcr.io/cardano-scaling/hydra-node:2.5.0` |
| Docker image digest / local image ID | `sha256:efa208bcefdc4dfcb786af50829db0cbbb138ff0127811eebc37494ce345d1be` |
| OCI label `org.opencontainers.image.revision` | `d72a30e6445006ad50510fc2a1a9358dc9cb163e` |
| `hydra-node --version` | `2.5.0-d72a30e6445006ad50510fc2a1a9358dc9cb163e` |

**Image-vs-source caveat (measured 2026-12-31).** The published `2.5.0` image was built at
revision `d72a30e…`, not at the source pin `3432926…` used for harvested test goldens. Proof:
`docker run --rm ghcr.io/cardano-scaling/hydra-node:2.5.0 --hydra-script-catalogue` prints
minting script hash `6fc8b28cae7c8bc7e37e11af6cb0327e01a4196ceafa4970f03c9af4`, while the
vendored `contracts/scripts/mHead.plutus` (source pin `3432926…`) hashes
`3eef2622d989c589a22eb8c5f141c3a1a7fc27cf34ff4b9562a1b2d2`. Head and CRS hashes match
(`89b3a80b…` / `74be3f1c…`). So `script-catalogue.json` is an **image-build** oracle, while
every harvested vector below is a **source-pin `3432926…`** oracle. Slice 14 settles the
published script question against the on-chain UTxO.

### What the image contains

The image is a minimal Nix/musl image with only
`/nix/store/01643hhjrznc6jkhqxq4kfbyg9jdk3yi-hydra-node-x86_64-unknown-linux-musl/bin/hydra-node`
(as entrypoint). It does **not** ship `hydra-tx`. Upstream `hydra-tx.cabal` does define
`executable hydra-tx` (`deposit` / `recover` subcommands, sources `hydra-tx/exe/Main.hs`), but
`docker pull ghcr.io/cardano-scaling/hydra-tx:2.5.0` was denied (not published at that tag,
2026-12-31), and this host has no `ghc`, `cabal`, `stack`, `nix`, or `runghc`.

**Method chosen:** no Haskell dumper can be built in this environment, so the harness runs
`hydra-node` from the pinned Docker image for direct binary output (`--version`,
`--hydra-script-catalogue`) and **harvests the hard-coded golden values from upstream test
sources** at the pinned commit for the other classes. The vendored files are pinned by
size + sha256 in `scripts/ref/upstream.lock.json` (`113` files, `585,642` bytes); the harness
never needs the network at selftest time (`python3 scripts/ref/harvest.py --refresh` can
re-download all 113 from `raw.githubusercontent.com` at the pinned commit to prove provenance;
run 2026-12-31: 113/113 `ok`, exit 0).

### Research URL trap

`research/SOURCES.md` reports 0/2 sources fetched because both `## Research` URLs in the card
carry a trailing backtick (``...hydra-node.cabal` `` / ``...hydra-tx.cabal` ``) and therefore
returned HTTP 404. The paths at the pinned commit are valid:
`hydra-node/hydra-node.cabal` and `hydra-tx/hydra-tx.cabal` (verified HTTP 200 via curl at
`3432926…`). Facts taken from them: `hydra-node.cabal` builds executable `hydra-node`
(plus `head-logic-diagrams`) and the library; `hydra-tx.cabal` builds `executable hydra-tx`
with `deposit`/`recover` subcommands plus `benchmark accumulator-bench` and `test-suite tests`.

## Methods per vector class

Output lives under `conformance/vectors/ref-harness/` and always includes `manifest.json`
(sha256 + byte length of every emitted file).

| Class | Emitted file | Method | Source |
|---|---|---|---|
| `script-catalogue` | `script-catalogue.json` | Run `docker run --rm ghcr.io/cardano-scaling/hydra-node:2.5.0 --hydra-script-catalogue`; parse, canonicalise, store with `--version`, OCI revision and image digest. | Image `ghcr.io/cardano-scaling/hydra-node:2.5.0` (digest/revision above). Deterministic JSON: two runs byte-identical. |
| `cbor` | `cbor.json` | Harvest all 56 upstream `hydra-node/golden/**/*.cbor` files (goldenCBOR: `serialize'` of QuickCheck samples, fixed seed 42 at commit). Store exact bytes as base64 + sha256. | Source pin `3432926…`, `hydra-node/golden/` (e.g. `Message.cbor`, `Signed.cbor`, `Snapshot.cbor`, `HeadId.cbor`, `Party.cbor`, `ClientInput.cbor`, `ServerOutput.cbor`, …). |
| `signatures` | `signatures.json` | Harvest `Signature.cbor`, `MultiSignature.cbor`, `Signed.cbor` (CBOR wire formats incl. fixed signature bytes) plus `AuthLog.json`, `VerificationKey HydraKey.json`, `Party.json`. | Source pin `3432926…`. Snapshot signing-preimage + expected Ed25519 signature pairs are **not** hard-coded upstream (CryptoSpec/Snapshot tests are property-based); they need a Haskell dumper (`Hydra.Tx.Crypto.sign` / `getSignableRepresentation`) when GHC/nix is available. Not emitted here. |
| `json` | `api-json.json` | Harvest 55 upstream golden JSON files: `ClientInput/*.json` (10), `ServerOutput/*.json` (32), `Message/*.json` (4), `Greetings/Greetings.json`, core type goldens (`Party.json`, `VerificationKey HydraKey.json`, `PubKeyHash.json`, `AssetName.json`, `AuthLog.json`) and `ReasonablySized OperationTimedOut/SubmitL2TxResponse/TransactionSubmitted.json`. Exact bytes base64 + sha256. | Source pin `3432926…`, `hydra-node/golden/`. Schema validation against `contracts/api.yaml` happens in slice 03. |
| `commitments` | `commitments.json` | Parse hard-coded `goldenCases` in `hydra-tx/test/Hydra/Tx/AccumulatorSpec.hs` (lines 274–281) — 5 deterministic element sets (`element-1..n`, incl. duplicate case) with expected compressed G1 hex. Emit element strings + their UTF-8 byte hex + expected hex. | Source pin `3432926…`, `hydra-tx/test/Hydra/Tx/AccumulatorSpec.hs` (`source_sha256` in the vector). This is the same oracle slice 08 uses. |
| `ledger` | `ledger.json` | Harvest the fixed Conway tx corpus from `hydra-tx/golden/ReasonablySized (Tx ConwayEra).json` (5 samples: `txId`, `type`, `cborHex`); exact source bytes embedded. **Inputs only**: upstream ledger tests (`applyTxWithFullValidation`, EvaluateSpec) are property-based with generated fixtures, so deterministic applyTx result/exUnits vectors need a Haskell dumper. | Source pin `3432926…`, `hydra-tx/golden/`. Dumper method when GHC/cabal/nix exists: build `hydra-tx:hydra-tx`/testlib at `3432926…` and emit `applyTxWithFullValidation` results (`applyWithFullUTxO` semantics) and `evaluateTx` exUnits for the 5 corpus txs (and deposit/increment/decrement cases in slice 13). Until then slice 13 must supply the dumper or mark `needs-decision`. |

Everything the harness emits today is: `script-catalogue.json`, `cbor.json`, `signatures.json`,
`api-json.json` (class `json`), `commitments.json`, `ledger.json`, plus `manifest.json`.

## Commands

```bash
bash scripts/ref/run.sh --selftest          # full proof + writes conformance/vectors/ref-harness/
bash scripts/ref/run.sh --emit              # preflight + emit once into the same directory
bash scripts/ref/run.sh --verify-image      # check contracts commit + image digest/revision/version
bash scripts/ref/run.sh --check             # verify vendored upstream files vs upstream.lock.json
bash scripts/ref/run.sh --refresh           # re-fetch all locked files at pinned commit (network)
bash scripts/ref/run.sh --run --version     # run hydra-node in the image with arbitrary args
bash scripts/ref/run.sh --run --hydra-script-catalogue
python3 scripts/ref/harvest.py --print-groups
```

Direct harness pieces:
- `scripts/ref/harvest.py` — SHA-256 lock check (`--check`) and pinned re-fetch (`--refresh`).
- `scripts/ref/emit.py` — deterministic vector generator; takes the Docker catalogue output and
  vendored upstream files.
- `scripts/ref/upstream.lock.json` — repo/commit + group lists + per-file bytes/sha256.
- `scripts/ref/upstream/` — exact upstream bytes pinned at `3432926…`.

## Determinism (twice-run-diff discipline)

`--selftest` does, in order:

1. verifies `contracts/VERSION` commit equals `343292628ec5f2b0c4306e108378cc46b906b525`;
2. verifies all 113 vendored upstream files against the lock (sha256 + size);
3. verifies Docker is reachable, pulls the image if missing, and pins image digest
   `sha256:efa208…`, OCI revision `d72a30e…`, and `hydra-node --version` output;
4. emits the vector directory twice into separate temp dirs (each emission runs the Docker
   `--hydra-script-catalogue` command afresh), then `diff -r` the two dirs — any byte
   difference fails the selftest;
5. verifies every `manifest.json` entry (size + sha256) against the emitted files;
6. writes the canonical output to `conformance/vectors/ref-harness/` (overwriting), then prints
   relative-name sha256 lines.

No timestamps, host names, temp paths, or randomness enter the emitted files: JSON is written
with sorted keys, `indent=2`, trailing newline, and upstream binary/JSON bytes are stored as
base64 of the exact bytes. Running `bash scripts/ref/run.sh --selftest` twice yields identical
bytes (`diff -r` of two runs is empty) — verified 2026-12-31.

Log lines are one-event-per-line with identifiers only, no secrets:
`event=ref.preflight step=image image=<tag> digest=<digest> revision=<rev> version=<ver> ok=true`,
`event=ref.selftest step=diff ok=true`, `event=ref.emit out=conformance/vectors/ref-harness ok=true`.

Environment overrides for a different operator box: `REF_IMAGE`, `REF_ALLOW_IMAGE_CHANGE=1`
(skip digest/revision/version pin check; use only when intentional), `DOCKER`, `PYTHON`.

## Fallbacks / when the oracle is unavailable

- **No Docker daemon / image not pullable:** harvested vectors (`cbor`, `signatures`, `json`,
  `commitments`, `ledger`) are still emitted by `emit.py` from `scripts/ref/upstream/`; only
  `script-catalogue.json` and the pinned-image preflight need Docker. `--selftest` fails loudly
  if Docker is unreachable (dev tool assumption in slice 02), never silently.
- **No nix (this env):** no Haskell dumper; harvest method stands. With nix/cabal on another
  host, the remaining classes are a small Haskell dumper against the libraries at `3432926…`:
  - snapshot signing preimage + expected Ed25519 signature (`Hydra.Tx.Snapshot` /
    `Hydra.Tx.Crypto.sign`), fixed party seed "alice";
  - ledger `applyTxWithFullValidation` results + `evaluateTx` exUnits for fixed tx fixtures;
  - optionally `hydra-tx deposit/recover` CLI tx outputs for deposit/recover vectors.
- **`hydra-tx` CLI:** not in the image (see above). If a runnable binary appears later, invoke it
  with a UTxO JSON + protocol parameters file; current vectors only need the library goldens.
