# MEMORY — why, not what

Committed on purpose. The git log says what changed; this says why the other option was rejected, what was already
tried, and which trap this environment hides.

**Append-only.** Add lines. Never rewrite or delete one — a memory that can be edited to fit today's story is worse
than no memory, and the run fails when a line disappears.

Sections: **Decisions** (chosen, with the reason), **Dead ends** (tried, failed, do not retry), **Gotchas**
(environment traps), **Open questions** (unresolved, for a human).


## Decisions
- 2026-12-31 · hydra-ts · ref-harness (slice 02) method chosen: no Haskell dumper can be built here (no ghc/cabal/stack/nix; hydra-tx ghcr tag pull denied; image ships only hydra-node) -> harness = Docker hydra-node `--hydra-script-catalogue` oracle + SHA-locked harvest of upstream golden test artifacts at pinned commit 3432926 (56 .cbor, 55 JSON, 5 accumulator goldenCases, fixed Conway tx corpus); ledger applyTx results are property-based upstream so deterministic result vectors still need a Haskell dumper in slice 13
- 2026-12-30 · hydra-ts · full interop is the target, not standalone-only: the TS node must be a drop-in peer for Haskell hydra-node 2.5.0 (network protocol v2, API, published scripts) and a Direct L1 client for cardano-node, Dingo and Gerolamo; standalone-only was the smaller option but needs its own network
- 2026-12-30 · hydra-ts · reuse the compiled Plutus V3 scripts (vHead/mHead/vCRS) rather than porting validators — script hashes are the on-chain contract and recompiling changes nothing
- 2026-12-30 · hydra-ts · upstream reference pinned at cardano-scaling/hydra 343292628ec5f2b0c4306e108378cc46b906b525 (hydra-node 2.5.0); wire formats frozen in contracts/ and conformance/vectors/
- 2026-12-31 · default · 02-ref-harness · gate 6d79a896b8e98b94 · passed
- 2026-12-31 · hydra-ts · 03-golden-vectors · no Haskell dumper still (no ghc/cabal/nix, hydra-tx image denied): keys/snapshot-signatures/membership-proofs frozen from pinned Haskell source rules with self-checks (alice vkey prefix d5bf4a3fcce717b03, Ed25519 verify, @harmoniclabs/crypto finalVerify pairing e(commitment,G2)=e(proof,P_S(τ)·G2)); ledger applyTx result vectors stay inputs-only for slice 13 which is allowed to append ledger*.json
- 2026-12-31 · hydra-ts · 03-golden-vectors · API validation overlay needed: upstream ServerOutput golden samples are untimed while contracts/api.yaml ServerOutput includes seq+timestamp (TimedServerOutput JSON merge); validate with overlay seq=0,timestamp=1864-05-08T05:28:53.992054083031Z. ServerOutput/InvalidInput.json absent upstream at pin 3432926 (only InvalidInput.cbor); ClientInput all 10 types present
- 2026-12-31 · default · 03-golden-vectors · gate e82e7b18a4c3c8d7 · passed
- 2026-12-31 · hydra-ts · 04-hydra-keys · identity model: Party is the raw 32-byte Ed25519 verification key (`Party { vkey }`, JSON `{ "vkey": "<hex>" }`); `HydraKeyHash`/`Ord Party` is `Blake2b_256(vkey raw bytes)` (hash orders parties, it is not the party id); Hydra signing key raw bytes are the 32-byte RFC 8032 seed, generateSigningKey seed = SHA256(seedString); cardano text envelopes are type HydraSigningKey_ed25519 / HydraVerificationKey_ed25519 with cborHex `5820` + 32 bytes and strict `decodeFull'` rejection (wrong length / trailing bytes)
- 2026-12-31 · default · 04-hydra-keys · gate e214d2495f82d731 · passed
- 2026-12-31 · default · 04-hydra-keys · gate d0924b66e412edd3 · passed
- 2026-12-31 · hydra-ts · 06-snapshot-signatures · snapshot preimage = concat(encodeBytes(headId), encodeNumber(version), encodeNumber(number), encodeBytes(accumulatorHash), encodeBytes(appliedAccumulatorHash), encodeBytes(decommitOutputsHash), encodeBytes(commitOutputsHash)) using slice 05 CborWriter; commitOutputsHash always re-hashes (even depositTxId null -> sha2_256(hashUTxO [])=5df6e0...), hashUTxO sorts by TxOutRef then sha2_256(concat canonical serialiseData(toData("v2")) bytes) matching element.ts; AckSn.signed == signSnapshot(sk, snapshot) and verification binds snapshotNumber too.
- 2026-12-31 · default · 06-snapshot-signatures · gate 5d5b246a73f3e62a · passed
- 2026-12-31 · hydra-ts · 09-membership-proofs · createMembershipProof = getPolyCommitOverG1 subset semantics: remove one occurrence per subset element (absent -> typed ElementNotFoundInAccumulator code element_not_found, message prefix "Element not found in accumulator"), then commit the remaining roots over monomial G1 CRS (computeG1CommitmentBytes); checkMembershipPairing mirrors CRS.hs guard (reject empty CRS and ints.length >= crsG2.length so zipWith cannot truncate) then finalVerify over millerLoop(commitment,G2) and millerLoop(proof,P_S(tau)*G2); malformed compressed points return false.
- 2026-12-31 · hydra-ts · 09-membership-proofs · CRS G2 datum = DataList of 30 DataB 96-byte points via dataToCbor (3062 bytes; indefinite list + 64/32 chunked bytes); hashCRSDatum = blake2b_256 of concatenated raw compressed points (not the CBOR datum); KZGParameters defaultItems=30, deployedFanoutBatchSize=29, max 64.
- 2026-12-31 · default · 09-membership-proofs · gate 2d544da7e9ced978 · passed
- 2026-12-31 · default · 09-membership-proofs · gate 96dfe69720de399e · passed

## Dead ends


## Gotchas
- 2026-12-31 · hydra-ts · 02-ref-harness `## Research` URLs carry a trailing backtick in the task card, so the runner prefetch got HTTP 404 on both; the actual paths at pin 3432926 are `hydra-node/hydra-node.cabal` and `hydra-tx/hydra-tx.cabal` (curl HTTP 200). hydra-tx cabal defines `executable hydra-tx` (deposit/recover subcommands), not shipped in the hydra-node image.
- 2026-12-31 · hydra-ts · Docker `ghcr.io/cardano-scaling/hydra-node:2.5.0` is a published build at OCI revision d72a30e6445006ad50510fc2a1a9358dc9cb163e (digest sha256:efa208bcefdc4dfcb786af50829db0cbbb138ff0127811eebc37494ce345d1be), not the 3432926 source pin: its `--hydra-script-catalogue` mintingScriptHash is 6fc8b28cae7c8bc7e37e11af6cb0327e01a4196ceafa4970f03c9af4, while vendored contracts/scripts/mHead.plutus @3432926 hashes 3eef2622d989c589a22eb8c5f141c3a1a7fc27cf34ff4b9562a1b2d2 (head/crs hashes match 89b3/74be); treat script-catalogue as an image-build oracle only. `ghcr.io/cardano-scaling/hydra-tx:2.5.0` pull is denied.
- 2026-12-31 · hydra-ts · 04-hydra-keys · `## Research` URLs again carried a trailing backtick (prefetch 404, same trap as slice 02); exact upstream paths Hydra/Tx/Crypto/Signature.hs and Hydra/Tx/Party.hs curl 200 and Hydra/Tx/Party/Types.hs pins Party = { vkey }. Slice card Files lists `src/crypto/hydraKeys.test.ts` while Acceptance/Gate require `tests/hydraKeys.test.ts`; suite lives in src/crypto/hydraKeys.test.ts and tests/hydraKeys.test.ts imports it (bun test dedupes the module on a full run, and the gate path runs all tests).
- 2026-12-31 · hydra-ts · 04-hydra-keys · @harmoniclabs/crypto `deriveEd25519PublicKey_sync` treats a 64-byte input as an extended key instead of hashing a 32-byte seed (and `signEd25519_sync` likewise branches on 64) — always pass exactly 32 seed bytes; `verifyEd25519Signature_sync` throws on non-64 sig / non-32 key so wrappers pre-validate and raise HydraKeyError.
- 2026-12-31 · hydra-ts · 06-snapshot-signatures · `## Research` URL again carried a trailing backtick (prefetch 404); exact upstream hydra-tx/src/Hydra/Tx/Snapshot.hs, Snapshot/Encoding.hs, IsTx.hs fetched 200 directly. Slice card Files lists src/crypto/snapshotSignature.test.ts while Acceptance/Gate require tests/snapshotSignature.test.ts; suite lives in src/crypto and tests/snapshotSignature.test.ts re-exports it (same mismatch as slice 04; bun dedupes on full runs).
- 2026-12-31 · hydra-ts · 06-snapshot-signatures · `harbor gate hydra-ts` run from a worktree defaults to the recipe's primary repo path (60 pass/9 files, pre-slice base); to gate the worktree branch itself run `harbor gate hydra-ts --repo .` from the worktree (reported 69 pass/11 files, digest 1a4fe8bc54faea11).
- 2026-12-31 · hydra-ts · 09-membership-proofs · `## Research` URLs again carried a trailing backtick (prefetch 404, same trap as slices 02/04/06); direct upstream hydra-tx/src/Hydra/Tx/Accumulator.hs, Accumulator/Commitment.hs (crsG2Points = take n g2Points), hydra-plutus/src/Hydra/Contract/CRS.hs, KZGParameters.hs and Head.hs curl 200. proofs.json duplicate-case `utxoSet` recipes (recipeFor(1, mkOut(0)) omits the shared output fields) do NOT reproduce the duplicate elements frozen in fullElementsBytesHex; only fullElementsBytesHex + subsetUtxos are authoritative there (vectors frozen) — fixed-utxos recipes do match and are tested.
- 2026-12-31 · hydra-ts · 09-membership-proofs · noble `bls12_381_G1_uncompress` throws on tampered/out-of-subgroup compressed points ("bad point: not in prime-order subgroup"), so checkMembershipPairing decodes with try/catch and treats malformed compressed commitment/proof/G2 CRS as false (on-chain builtins fail the validator).


## Open questions
- 2026-12-30 · hydra-ts · KZG MSM engine (pure noble vs WASM/bun:ffi) unmeasured against the 32,768-point CRS — decide in slice 08 with numbers
- 2026-12-30 · hydra-ts · etcd client path (HTTP gateway /v3/* vs gRPC) — decide in slice 31 spike
- 2026-12-30 · hydra-ts · Dijkstra-era gaps in @harmoniclabs/buildooor and cardano-ledger-ts — confirm in slice 00/37 before tx slices
- 2026-12-31 · hydra-ts · accumulator commitment on pure noble measures 92.6 s at 30,000 elements (57.5 s MSM + 34.9 s schoolbook poly; 169 ms hashing) — exceeds the 10 s/commit threshold: NEEDS-DECISION on WASM/bun:ffi blst MSM + FFT product tree (see docs/perf/accumulator.md)
