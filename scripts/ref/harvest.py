#!/usr/bin/env python3
"""Harvest pinned upstream hydra reference files into scripts/ref/upstream/.

The lock file (scripts/ref/upstream.lock.json) pins every vendored upstream file
by path, byte length and sha256 to the hydra source commit recorded in
contracts/VERSION.  `--check` verifies the vendored tree offline; `--refresh`
re-downloads every locked path from raw.githubusercontent.com at the pinned
commit and verifies the bytes, which proves the vendored copies came from that
commit.  Network is only needed by `--refresh`; normal harness runs are offline.

Usage:
  python3 scripts/ref/harvest.py --check
  python3 scripts/ref/harvest.py --refresh          # needs network
  python3 scripts/ref/harvest.py --print-groups     # machine-readable listing
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LOCK_PATH = os.path.join(HERE, "upstream.lock.json")
UPSTREAM_DIR = os.path.join(HERE, "upstream")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_lock() -> dict:
    with open(LOCK_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def check(lock: dict, quiet: bool = False) -> list[str]:
    errors: list[str] = []
    files = lock["files"]
    for rel in sorted(files):
        meta = files[rel]
        path = os.path.join(UPSTREAM_DIR, rel)
        if not os.path.isfile(path):
            errors.append(f"missing {rel}")
            continue
        size = os.path.getsize(path)
        if size != meta["bytes"]:
            errors.append(f"size mismatch {rel}: {size} != {meta['bytes']}")
        digest = sha256_file(path)
        if digest != meta["sha256"]:
            errors.append(f"sha256 mismatch {rel}: {digest} != {meta['sha256']}")
    if not quiet:
        status = "ok" if not errors else "FAIL"
        print(f"harvest check: {status} files={len(files)} commit={lock['commit']}")
    return errors


def raw_url(lock: dict, rel: str) -> str:
    quoted = urllib.parse.quote(rel, safe="/")
    return f"https://raw.githubusercontent.com/{lock['repo']}/{lock['commit']}/{quoted}"


def refresh(lock: dict, dry_run: bool = False) -> int:
    files = lock["files"]
    bad = 0
    for rel in sorted(files):
        meta = files[rel]
        url = raw_url(lock, rel)
        with urllib.request.urlopen(url, timeout=60) as resp:
            data = resp.read()
        digest = hashlib.sha256(data).hexdigest()
        ok = len(data) == meta["bytes"] and digest == meta["sha256"]
        if not ok:
            print(f"DIFF {rel} bytes={len(data)}/{meta['bytes']} sha={digest}/{meta['sha256']}", file=sys.stderr)
            bad = 1
            continue
        if not dry_run:
            dest = os.path.join(UPSTREAM_DIR, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as f:
                f.write(data)
        print(f"ok   {rel}")
    return bad


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--refresh", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--print-groups", action="store_true")
    args = parser.parse_args()
    lock = load_lock()
    if args.print_groups:
        print(json.dumps(lock["groups"], sort_keys=True, indent=2))
        return 0
    rc = 0
    if args.check:
        errors = check(lock)
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        rc = 1 if errors else 0
    if args.refresh:
        rc = max(rc, refresh(lock, dry_run=args.dry_run))
    if not (args.check or args.refresh or args.print_groups):
        parser.print_help()
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
