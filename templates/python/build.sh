#!/usr/bin/env bash
# Build the python template offline layer using Docker.
#
# Runtime never uses Docker: this script only exports a rootfs tar and writes
# <out>/rootfs + manifest.json + seccomp/profile.yaml.
#
# Usage: templates/python/build.sh [output-dir]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$SCRIPT_DIR/build}"
IMAGE="${AIRLOCK_TEMPLATE_IMAGE:-airlock-python-template:local}"

need() { command -v "$1" >/dev/null 2>&1 || { echo "build.sh: missing $1" >&2; exit 1; }; }
need docker
need tar

echo "==> docker build $IMAGE"
docker build -t "$IMAGE" -f "$SCRIPT_DIR/Dockerfile" "$SCRIPT_DIR"

echo "==> exporting rootfs"
CID="$(docker create "$IMAGE" /bin/true)"
cleanup() { docker rm -f "$CID" >/dev/null 2>&1 || true; }
trap cleanup EXIT

rm -rf "$OUT"
mkdir -p "$OUT/rootfs" "$OUT/seccomp"

# Export and extract with numeric ownership. Device nodes / setuid bits are
# stripped by the sandbox init and here (best effort) to keep layers safe.
docker export "$CID" | tar -x -C "$OUT/rootfs" --numeric-owner --exclude 'dev/*' || {
  echo "build.sh: extraction with --numeric-owner failed; retrying without it" >&2
  docker export "$CID" | tar -x -C "$OUT/rootfs" --exclude 'dev/*'
}

# Keep /dev as an empty directory: __init binds only the allow-listed devices.
if [ -d "$OUT/rootfs/dev" ]; then
  find "$OUT/rootfs/dev" -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true
else
  mkdir -p "$OUT/rootfs/dev"
fi
# Strip setuid/setgid bits in the extracted layer.
find "$OUT/rootfs" -xdev -type f -perm -4000 -exec chmod u-s {} + 2>/dev/null || true
find "$OUT/rootfs" -xdev -type f -perm -2000 -exec chmod g-s {} + 2>/dev/null || true

cp "$SCRIPT_DIR/manifest.json" "$OUT/manifest.json"
cp "$SCRIPT_DIR/seccomp/profile.yaml" "$OUT/seccomp/profile.yaml"

# Compute the rootfs digest and record it in manifest.json.
DIGEST="$(tar -C "$OUT/rootfs" -cf - . | { sha256sum 2>/dev/null || shasum -a 256; } | awk '{print $1}')"
if command -v python3 >/dev/null 2>&1; then
  python3 - "$OUT/manifest.json" "$DIGEST" <<'PY'
import json, sys
path, digest = sys.argv[1], sys.argv[2]
with open(path) as f:
    m = json.load(f)
m["rootfs_sha256"] = digest
m["layers"] = ["rootfs"]
with open(path, "w") as f:
    json.dump(m, f, indent=2, sort_keys=True)
    f.write("\n")
PY
fi
printf '%s  rootfs\n' "$DIGEST" > "$OUT/rootfs.sha256"
echo "==> template ready at $OUT (rootfs sha256=$DIGEST)"
