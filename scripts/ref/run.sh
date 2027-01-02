#!/usr/bin/env bash
# hydra-ts reference harness (slice 02) -- Docker-driven oracle for wire vectors.
#
#   bash scripts/ref/run.sh --selftest   preflight + emit twice + diff + write vectors (default)
#   bash scripts/ref/run.sh --emit       preflight + emit once into conformance/vectors/ref-harness/
#   bash scripts/ref/run.sh --verify-image  check pinned commit / image digest / label / --version
#   bash scripts/ref/run.sh --check      verify vendored upstream files against scripts/ref/upstream.lock.json
#   bash scripts/ref/run.sh --refresh    re-download every locked upstream file from the pinned commit (needs network)
#   bash scripts/ref/run.sh --run ARGS...  run the image's hydra-node binary with ARGS (e.g. --run --version)
#
# Determinism: no timestamps, canonical sorted JSON, fixed upstream bytes pinned by sha256.
# Log lines are one-event-per-line and contain no secrets: event=ref.<step> ...
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REF_DIR="$ROOT/scripts/ref"
OUT_DEFAULT="$ROOT/conformance/vectors/ref-harness"
LOCK="$REF_DIR/upstream.lock.json"
IMAGE="${REF_IMAGE:-ghcr.io/cardano-scaling/hydra-node:2.5.0}"

EXPECTED_COMMIT="343292628ec5f2b0c4306e108378cc46b906b525"
EXPECTED_IMAGE_ID="sha256:efa208bcefdc4dfcb786af50829db0cbbb138ff0127811eebc37494ce345d1be"
EXPECTED_REVISION="d72a30e6445006ad50510fc2a1a9358dc9cb163e"
EXPECTED_VERSION="2.5.0-d72a30e6445006ad50510fc2a1a9358dc9cb163e"

PYTHON="${PYTHON:-python3}"
DOCKER="${DOCKER:-docker}"
TMP_A=""
TMP_B=""

cleanup() {
  if [[ -n "$TMP_A" ]]; then rm -rf "$TMP_A"; fi
  if [[ -n "$TMP_B" ]]; then rm -rf "$TMP_B"; fi
}
trap cleanup EXIT

die() {
  echo "ref: ERROR: $*" >&2
  exit 1
}

usage() {
  sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

IMAGE_ID=""
IMAGE_REVISION=""
HYDRA_VERSION=""
COMMIT=""

preflight() {
  [[ -f "$ROOT/contracts/VERSION" ]] || die "missing contracts/VERSION"
  COMMIT="$(sed -n 's/^commit: //p' "$ROOT/contracts/VERSION" | tr -d '\r' | head -n1)"
  [[ "$COMMIT" == "$EXPECTED_COMMIT" ]] || die "contracts/VERSION commit=$COMMIT expected=$EXPECTED_COMMIT"

  "$PYTHON" "$REF_DIR/harvest.py" --check >/dev/null || die "vendored upstream files do not match lock"
  "$PYTHON" - "$LOCK" "$COMMIT" <<'PY'
import json, sys
lock = json.load(open(sys.argv[1], encoding="utf-8"))
commit = sys.argv[2]
if lock.get("commit") != commit:
    raise SystemExit(f"upstream.lock.json commit={lock.get('commit')} contracts/VERSION commit={commit}")
PY
  echo "event=ref.preflight step=lock commit=$COMMIT ok=true"

  command -v "$DOCKER" >/dev/null 2>&1 || die "docker binary not found; install docker (dev tool, never a runtime dependency)"
  "$DOCKER" info >/dev/null 2>&1 || die "docker daemon not reachable"

  if ! "$DOCKER" image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "event=ref.preflight step=pull image=$IMAGE ok=pending"
    "$DOCKER" pull "$IMAGE" >/dev/null 2>&1 || die "docker pull $IMAGE failed"
  fi
  IMAGE_ID="$("$DOCKER" image inspect "$IMAGE" --format '{{.Id}}')"
  IMAGE_REVISION="$("$DOCKER" image inspect "$IMAGE" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')"
  if [[ "${REF_ALLOW_IMAGE_CHANGE:-0}" != "1" ]]; then
    [[ "$IMAGE_ID" == "$EXPECTED_IMAGE_ID" ]] || die "image digest=$IMAGE_ID expected=$EXPECTED_IMAGE_ID (tag moved; set REF_ALLOW_IMAGE_CHANGE=1 to override)"
    [[ "$IMAGE_REVISION" == "$EXPECTED_REVISION" ]] || die "image revision=$IMAGE_REVISION expected=$EXPECTED_REVISION"
  fi
  HYDRA_VERSION="$("$DOCKER" run --rm "$IMAGE" --version 2>/dev/null | tr -d '\r' | head -n1)"
  [[ -n "$HYDRA_VERSION" ]] || die "could not read hydra-node --version from $IMAGE"
  if [[ "${REF_ALLOW_IMAGE_CHANGE:-0}" != "1" ]]; then
    [[ "$HYDRA_VERSION" == "$EXPECTED_VERSION" ]] || die "hydra-node version=$HYDRA_VERSION expected=$EXPECTED_VERSION"
  fi
  echo "event=ref.preflight step=image image=$IMAGE digest=$IMAGE_ID revision=$IMAGE_REVISION version=$HYDRA_VERSION ok=true"
}

emit_into() {
  local outdir="$1"
  local tmp
  tmp="$(mktemp -d)"
  mkdir -p "$outdir"
  if ! "$DOCKER" run --rm "$IMAGE" --hydra-script-catalogue 2>/dev/null | tr -d '\r' > "$tmp/catalogue.json"; then
    rm -rf "$tmp"
    die "docker run $IMAGE --hydra-script-catalogue failed"
  fi
  [[ -s "$tmp/catalogue.json" ]] || { rm -rf "$tmp"; die "empty hydra-script-catalogue output"; }
  if ! "$PYTHON" "$REF_DIR/emit.py" \
      --out "$outdir" \
      --catalogue "$tmp/catalogue.json" \
      --hydra-node-version "$HYDRA_VERSION" \
      --image "$IMAGE" \
      --image-digest "$IMAGE_ID" \
      --image-revision "$IMAGE_REVISION" >/dev/null; then
    rm -rf "$tmp"
    die "emit.py failed"
  fi
  rm -rf "$tmp"
}

verify_manifest() {
  local dir="$1"
  "$PYTHON" - "$dir" <<'PY'
import hashlib, json, os, sys
out = sys.argv[1]
with open(os.path.join(out, "manifest.json"), encoding="utf-8") as f:
    man = json.load(f)
entries = man.get("files") or []
if not entries:
    raise SystemExit("manifest has no vector files")
for e in entries:
    path = os.path.join(out, e["file"])
    with open(path, "rb") as f:
        data = f.read()
    if len(data) != e["bytes"]:
        raise SystemExit(f"manifest size mismatch for {e['file']}")
    if hashlib.sha256(data).hexdigest() != e["sha256"]:
        raise SystemExit(f"manifest sha256 mismatch for {e['file']}")
print(f"event=ref.selftest step=manifest count={len(entries)} ok=true")
PY
}

selftest() {
  preflight

  TMP_A="$(mktemp -d)"
  TMP_B="$(mktemp -d)"
  emit_into "$TMP_A"
  echo "event=ref.selftest step=emit run=1 ok=true"
  emit_into "$TMP_B"
  echo "event=ref.selftest step=emit run=2 ok=true"

  if ! diff -r "$TMP_A" "$TMP_B" >/dev/null; then
    diff -r "$TMP_A" "$TMP_B" >&2 || true
    die "two emission runs differ"
  fi
  echo "event=ref.selftest step=diff ok=true"

  verify_manifest "$TMP_A"
  [[ -f "$TMP_A/script-catalogue.json" ]] || die "missing script-catalogue.json"

  # Install the deterministic output under conformance/vectors/ (at least one reference vector file).
  rm -rf "$OUT_DEFAULT"
  mkdir -p "$OUT_DEFAULT"
  cp -a "$TMP_A"/. "$OUT_DEFAULT"/
  printf 'event=ref.selftest step=write out=conformance/vectors/ref-harness ok=true\n'

  # Print deterministic relative-name hashes (evidence for diffing runs).
  "$PYTHON" - "$OUT_DEFAULT" <<'PY'
import hashlib, os, sys
root = sys.argv[1]
for name in sorted(os.listdir(root)):
    p = os.path.join(root, name)
    if os.path.isfile(p):
        with open(p, "rb") as f:
            b = f.read()
        print(f"{hashlib.sha256(b).hexdigest()}  conformance/vectors/ref-harness/{name}")
PY
}

mode="${1:---selftest}"
case "$mode" in
  --selftest)
    selftest
    ;;
  --emit)
    preflight
    emit_into "$OUT_DEFAULT"
    echo "event=ref.emit out=conformance/vectors/ref-harness ok=true"
    ;;
  --verify-image)
    preflight
    ;;
  --check)
    "$PYTHON" "$REF_DIR/harvest.py" --check
    ;;
  --refresh)
    "$PYTHON" "$REF_DIR/harvest.py" --refresh
    "$PYTHON" "$REF_DIR/harvest.py" --check
    ;;
  --run)
    shift
    "$DOCKER" run --rm "$IMAGE" "$@"
    ;;
  --help|-h)
    usage
    ;;
  *)
    usage >&2
    die "unknown mode: $mode"
    ;;
esac
