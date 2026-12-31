#!/usr/bin/env python3
"""Emit deterministic reference-vector bundles for the hydra-ts ref harness.

Method (see docs/ref-harness.md):
  * script-catalogue: run hydra-node in the pinned Docker image with
    --hydra-script-catalogue (provided to this script as --catalogue).
  * cbor / signatures / json: harvest hard-coded golden test artifacts from the
    pinned upstream commit (vendored under scripts/ref/upstream/ with sha256
    lock) -- exact upstream bytes, base64 in the bundle.
  * commitments: parse the hard-coded `goldenCases` from upstream
    hydra-tx/test/Hydra/Tx/AccumulatorSpec.hs.
  * ledger: fixed Conway tx corpus from upstream hydra-tx/golden
    (inputs only; applyTx expected results need a Haskell dumper).

Output is canonical JSON (sorted keys, indent=2, trailing newline) with no
timestamps or host-specific paths, so two runs produce byte-identical files.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LOCK_PATH = os.path.join(HERE, "upstream.lock.json")
UPSTREAM_DIR = os.path.join(HERE, "upstream")
SCHEMA = "hydra-ts/ref-harness/1"

METHODS = {
    "script-catalogue": "docker: ghcr.io/cardano-scaling/hydra-node:2.5.0 --hydra-script-catalogue",
    "cbor": "harvest: upstream hydra-node/golden/**/*.cbor (goldenCBOR, QuickCheck seed 42)",
    "signatures": "harvest: upstream Signature/MultiSignature/Signed .cbor + AuthLog.json + Hydra verification key/Party JSON goldens",
    "json": "harvest: upstream hydra-node/golden JSON samples (ClientInput/ServerOutput/Message/Greetings + core types)",
    "commitments": "harvest: hard-coded goldenCases in hydra-tx/test/Hydra/Tx/AccumulatorSpec.hs",
    "ledger": "harvest: fixed Conway tx corpus hydra-tx/golden/ReasonablySized (Tx ConwayEra).json (inputs only; applyTx results need dumper)",
}


def load_lock() -> dict:
    with open(LOCK_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def read_bytes(rel: str) -> bytes:
    with open(os.path.join(UPSTREAM_DIR, rel), "rb") as f:
        return f.read()


def lock_meta(lock: dict, rel: str) -> dict:
    meta = lock["files"][rel]
    data = read_bytes(rel)
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != meta["bytes"] or digest != meta["sha256"]:
        raise SystemExit(f"vendored upstream mismatch for {rel}: run python3 scripts/ref/harvest.py --refresh")
    return {"bytes": len(data), "sha256": digest}


def file_entry(lock: dict, rel: str) -> dict:
    data = read_bytes(rel)
    meta = lock_meta(lock, rel)
    return {
        "path": rel,
        "bytes": meta["bytes"],
        "sha256": meta["sha256"],
        "base64": base64.b64encode(data).decode("ascii"),
    }


def parse_golden_elements(expr: str) -> list[str]:
    """Evaluate the tiny Haskell expressions used in AccumulatorSpec.goldenCases."""
    expr = " ".join(expr.split())

    def golden_elements(n: int) -> list[str]:
        return [f"element-{i}" for i in range(1, n + 1)]

    m = re.fullmatch(r"goldenElements (\d+)", expr)
    if m:
        return golden_elements(int(m.group(1)))
    m = re.fullmatch(r"goldenElements (\d+) <> take (\d+) \(goldenElements (\d+)\)", expr)
    if m:
        return golden_elements(int(m.group(1))) + golden_elements(int(m.group(3)))[: int(m.group(2))]
    raise SystemExit(f"unsupported goldenCases element expression: {expr!r}")


def parse_commitments(lock: dict) -> dict:
    rel = lock["groups"]["commitments"][0]
    meta = lock_meta(lock, rel)
    text = read_bytes(rel).decode("utf-8")
    start = text.index("goldenCases ::")
    end = text.index("goldenElements ::", start)
    block = text[start:end]
    pairs = re.findall(r'\(\s*"([^"]+)",\s*(.*?),\s*"([0-9a-fA-F]{96})"\s*\)', block, re.S)
    if len(pairs) < 1:
        raise SystemExit("no goldenCases found in AccumulatorSpec.hs")
    cases = []
    for name, expr, expected in pairs:
        elements = parse_golden_elements(expr)
        cases.append(
            {
                "name": name,
                "elements": elements,
                "elementsBytesHex": [e.encode("utf-8").hex() for e in elements],
                "sourceExpression": " ".join(expr.split()),
                "expectedG1CompressedHex": expected.lower(),
            }
        )
    required = {"0 elements", "1 element", "3 elements with a duplicate", "100 elements", "1000 elements"}
    got = {c["name"] for c in cases}
    if not required.issubset(got):
        raise SystemExit(f"goldenCases names changed: missing {sorted(required - got)}")
    return {
        "schema": SCHEMA,
        "class": "commitments",
        "method": METHODS["commitments"],
        "upstream_commit": lock["commit"],
        "source": rel,
        "source_sha256": meta["sha256"],
        "source_block": "goldenCases (lines 274-281 in upstream file)",
        "element_encoding": "elements are UTF-8 bytes of the listed strings; elementsBytesHex is the hex of those bytes",
        "cases": cases,
    }


def canonical_json(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def write_file(out: str, name: str, obj) -> dict:
    data = canonical_json(obj)
    path = os.path.join(out, name)
    with open(path, "wb") as f:
        f.write(data)
    return {"file": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--catalogue", required=True, help="stdout of docker hydra-node --hydra-script-catalogue")
    parser.add_argument("--hydra-node-version", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--image-digest", required=True)
    parser.add_argument("--image-revision", required=True)
    args = parser.parse_args()

    lock = load_lock()
    # Verify every vendored file up front (cheap: ~0.6 MB total).
    for rel in sorted(lock["files"]):
        lock_meta(lock, rel)

    with open(args.catalogue, "r", encoding="utf-8") as f:
        catalogue = json.load(f)
    for key in ("crsScriptHash", "depositScriptHash", "headScriptHash", "mintingScriptHash"):
        if key not in catalogue:
            raise SystemExit(f"script catalogue missing key {key}")

    version = args.hydra_node_version.strip()
    os.makedirs(args.out, exist_ok=True)

    # script catalogue (Docker binary oracle)
    catalogue_doc = {
        "schema": SCHEMA,
        "class": "script-catalogue",
        "method": METHODS["script-catalogue"],
        "upstream_commit": lock["commit"],
        "image": args.image,
        "image_digest": args.image_digest,
        "image_revision": args.image_revision,
        "hydra_node_version": version,
        "image_vs_source_pin": (
            "the 2.5.0 image was built from revision "
            + args.image_revision
            + "; harvested test goldens are vendored at pinned source commit "
            + lock["commit"]
            + " -- the binary catalogue is an image-build oracle, not a source-tree oracle"
        ),
        "notes": [
            "hydra-node --version prints " + version,
            "hydra-node --hydra-script-catalogue output is parsed, canonicalised and stored under 'catalogue'",
            "the image catalogue mintingScriptHash differs from contracts mHead hash at the source pin; see docs/ref-harness.md",
        ],
        "catalogue": catalogue,
    }
    meta_entries = []
    meta_entries.append(write_file(args.out, "script-catalogue.json", catalogue_doc))

    # CBOR golden corpus
    cbor_paths = sorted(lock["groups"]["cbor"])
    cbor_doc = {
        "schema": SCHEMA,
        "class": "cbor",
        "method": METHODS["cbor"],
        "upstream_commit": lock["commit"],
        "encoding": "base64 of the exact upstream golden file bytes; sha256 is over those bytes",
        "count": len(cbor_paths),
        "files": [file_entry(lock, rel) for rel in cbor_paths],
    }
    meta_entries.append(write_file(args.out, "cbor.json", cbor_doc))

    # signature-format goldens
    sig_paths = sorted(lock["groups"]["signatures"])
    sig_doc = {
        "schema": SCHEMA,
        "class": "signatures",
        "method": METHODS["signatures"],
        "upstream_commit": lock["commit"],
        "encoding": "base64 of the exact upstream golden file bytes",
        "count": len(sig_paths),
        "files": [file_entry(lock, rel) for rel in sig_paths],
        "note": (
            "covers the Haskell CBOR/JSON encodings of Signature, MultiSignature, Signed and AuthLog "
            "plus Hydra verification-key/Party samples; Snapshot signing-preimage + Ed25519 signature "
            "pairs are not hard-coded upstream (property-based only) and need a Haskell dumper when GHC/cabal "
            "or nix is available; see docs/ref-harness.md"
        ),
    }
    meta_entries.append(write_file(args.out, "signatures.json", sig_doc))

    # API JSON golden samples
    json_paths = sorted(lock["groups"]["api-json"])
    json_doc = {
        "schema": SCHEMA,
        "class": "json",
        "method": METHODS["json"],
        "upstream_commit": lock["commit"],
        "encoding": "base64 of the exact upstream golden file bytes; sha256 is over those bytes",
        "count": len(json_paths),
        "files": [file_entry(lock, rel) for rel in json_paths],
    }
    meta_entries.append(write_file(args.out, "api-json.json", json_doc))

    # accumulator commitment goldens (parsed from Haskell test source)
    commitments_doc = parse_commitments(lock)
    meta_entries.append(write_file(args.out, "commitments.json", commitments_doc))

    # ledger tx corpus (inputs only; results need a Haskell dumper)
    ledger_rel = lock["groups"]["ledger"][0]
    ledger_meta = lock_meta(lock, ledger_rel)
    ledger_raw = read_bytes(ledger_rel)
    ledger_source = json.loads(ledger_raw.decode("utf-8"))
    samples = []
    for sample in ledger_source.get("samples", []):
        samples.append(
            {
                "txId": sample["txId"],
                "type": sample["type"],
                "cborHex": sample["cborHex"],
                "cborBytes": len(bytes.fromhex(sample["cborHex"])),
            }
        )
    ledger_doc = {
        "schema": SCHEMA,
        "class": "ledger",
        "method": METHODS["ledger"],
        "status": "inputs-only",
        "upstream_commit": lock["commit"],
        "source": ledger_rel,
        "source_sha256": ledger_meta["sha256"],
        "source_base64": base64.b64encode(ledger_raw).decode("ascii"),
        "note": (
            "fixed inputs only: 5 Conway-era tx samples from upstream hydra-tx/golden; "
            "upstream tests for applyTx results are property-based, so deterministic applyTx "
            "result vectors require a Haskell dumper (not available in this env: no GHC/cabal/nix, "
            "hydra-tx image not published/denied); see docs/ref-harness.md"
        ),
        "count": len(samples),
        "samples": samples,
    }
    meta_entries.append(write_file(args.out, "ledger.json", ledger_doc))

    # manifest (does not include itself)
    manifest = {
        "schema": SCHEMA,
        "upstream_commit": lock["commit"],
        "image": args.image,
        "image_digest": args.image_digest,
        "image_revision": args.image_revision,
        "hydra_node_version": version,
        "note": "deterministic reference vectors for the hydra-ts reference harness; generated by scripts/ref/emit.py",
        "files": [
            {
                "file": e["file"],
                "bytes": e["bytes"],
                "sha256": e["sha256"],
            }
            for e in sorted(meta_entries, key=lambda e: e["file"])
        ],
        "classes": {
            "script-catalogue": ["script-catalogue.json"],
            "cbor": ["cbor.json"],
            "signatures": ["signatures.json"],
            "json": ["api-json.json"],
            "commitments": ["commitments.json"],
            "ledger": ["ledger.json"],
        },
    }
    write_file(args.out, "manifest.json", manifest)

    print("emitted " + ", ".join(e["file"] for e in sorted(meta_entries, key=lambda e: e["file"])) + ", manifest.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
