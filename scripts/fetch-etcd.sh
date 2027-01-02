#!/usr/bin/env bash
# Fetch or verify the pinned etcd 3.6.6 linux-amd64 binary bundled with hydra-ts.
#
#   scripts/fetch-etcd.sh --check    (default) verify assets/etcd/etcd, LICENSE and NOTICE
#                                    match the pinned sha256 values
#   scripts/fetch-etcd.sh --fetch    re-download the pinned etcd v3.6.6 linux-amd64 release
#                                    tarball + upstream LICENSE, verify both hashes, install
#
# Source:  https://github.com/etcd-io/etcd/releases/download/v3.6.6/etcd-v3.6.6-linux-amd64.tar.gz
# License: Apache-2.0 (assets/etcd/LICENSE + assets/etcd/NOTICE record the terms)
# Log lines are one-event-per-line and contain no secrets.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ASSETS="$HERE/assets/etcd"

VERSION="3.6.6"
ARCH="linux-amd64"
TARBALL="etcd-v${VERSION}-${ARCH}.tar.gz"
URL="https://github.com/etcd-io/etcd/releases/download/v${VERSION}/${TARBALL}"
LICENSE_URL="https://raw.githubusercontent.com/etcd-io/etcd/v${VERSION}/LICENSE"

TARBALL_SHA256="887afaa4a99f22d802ccdfbe65730a5e79aa5c9ce2c8799c67e9d804c50ecedb"
BIN_SHA256="e3d7d2950b4efbebb7c585a5876c2dc7db4a0c4b8ed95939121be853e0c55a27"
LICENSE_SHA256="cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"

MODE="${1:---check}"
TMP=""
cleanup() { if [[ -n "$TMP" ]]; then rm -rf "$TMP"; fi; }
trap cleanup EXIT

sha256_of() { sha256sum "$1" | cut -d' ' -f1; }

die() {
  echo "fetch-etcd: ERROR: $*" >&2
  echo "event=etcd_fetch ok=false reason=\"$*\"" >&2
  exit 1
}

check() {
  [[ -f "$ASSETS/etcd" ]] || die "missing $ASSETS/etcd (run scripts/fetch-etcd.sh --fetch)"
  [[ -x "$ASSETS/etcd" ]] || die "not executable: $ASSETS/etcd"
  local got; got="$(sha256_of "$ASSETS/etcd")"
  [[ "$got" == "$BIN_SHA256" ]] || die "binary hash mismatch: got $got want $BIN_SHA256"
  [[ -f "$ASSETS/LICENSE" ]] || die "missing $ASSETS/LICENSE"
  local lic; lic="$(sha256_of "$ASSETS/LICENSE")"
  [[ "$lic" == "$LICENSE_SHA256" ]] || die "license hash mismatch: got $lic want $LICENSE_SHA256"
  [[ -f "$ASSETS/NOTICE" ]] || die "missing $ASSETS/NOTICE"
  grep -q "Apache" "$ASSETS/NOTICE" || die "NOTICE does not record the Apache-2.0 license"
  grep -q "$VERSION" "$ASSETS/NOTICE" || die "NOTICE does not record etcd $VERSION"
  local v; v="$("$ASSETS/etcd" --version 2>&1 | head -1)"
  [[ "$v" == *"etcd Version: $VERSION"* ]] || die "binary --version mismatch: $v"
  echo "event=etcd_check version=$VERSION arch=$ARCH sha256=$got license_sha256=$lic ok=true"
}

fetch() {
  TMP="$(mktemp -d)"
  echo "event=etcd_fetch_start version=$VERSION arch=$ARCH url=$URL"
  curl -fsSL --retry 3 "$URL" -o "$TMP/$TARBALL"
  local tsha; tsha="$(sha256_of "$TMP/$TARBALL")"
  [[ "$tsha" == "$TARBALL_SHA256" ]] || die "tarball hash mismatch: got $tsha want $TARBALL_SHA256"
  tar -xzf "$TMP/$TARBALL" -C "$TMP" "etcd-v${VERSION}-${ARCH}/etcd"
  local bsha; bsha="$(sha256_of "$TMP/etcd-v${VERSION}-${ARCH}/etcd")"
  [[ "$bsha" == "$BIN_SHA256" ]] || die "extracted binary hash mismatch: got $bsha want $BIN_SHA256"
  curl -fsSL --retry 3 "$LICENSE_URL" -o "$TMP/LICENSE"
  local lsha; lsha="$(sha256_of "$TMP/LICENSE")"
  [[ "$lsha" == "$LICENSE_SHA256" ]] || die "license hash mismatch: got $lsha want $LICENSE_SHA256"
  mkdir -p "$ASSETS"
  # Replace atomically (temp + chmod + rename) so an installed etcd never sees a truncated file.
  cp "$TMP/etcd-v${VERSION}-${ARCH}/etcd" "$ASSETS/etcd.tmp"
  chmod 755 "$ASSETS/etcd.tmp"
  mv -f "$ASSETS/etcd.tmp" "$ASSETS/etcd"
  cp "$TMP/LICENSE" "$ASSETS/LICENSE"
  echo "event=etcd_fetch_install tarball_sha256=$tsha binary_sha256=$bsha license_sha256=$lsha ok=true"
  check
}

case "$MODE" in
  --check) check ;;
  --fetch) fetch ;;
  *) echo "usage: scripts/fetch-etcd.sh [--check|--fetch]" >&2; exit 2 ;;
esac
