#!/usr/bin/env bash
set -euo pipefail

IMAGE="${1:-wasi-sandbox:v1}"
MAX_BYTES=$((120 * 1024 * 1024))

echo "[AT-9.1] Checking image footprint for $IMAGE..."
SIZE_BYTES="$(docker image inspect "$IMAGE" --format '{{.Size}}')"
SIZE_MB="$(awk -v b="$SIZE_BYTES" 'BEGIN { printf "%.2f", b / 1048576 }')"
echo "Image size: ${SIZE_MB} MB (${SIZE_BYTES} bytes)"
if [ "$SIZE_BYTES" -ge "$MAX_BYTES" ]; then
  echo "FAIL: Image size ${SIZE_MB} MB exceeds 120 MB limit" >&2
  exit 1
fi

echo "[AT-9.2] Verifying nonroot user (65532)..."
IMG_USER="$(docker image inspect "$IMAGE" --format '{{.Config.User}}')"
echo "Configured User: $IMG_USER"
case "$IMG_USER" in
  65532|65532:65532|nonroot) ;;
  *)
    echo "FAIL: Expected UID 65532 / nonroot, got '$IMG_USER'" >&2
    exit 1
    ;;
esac

echo "[AT-9.2] Scanning container filesystem for forbidden toolchains/shells..."
TMP_CID="$(docker create "$IMAGE")"
trap 'docker rm -f "$TMP_CID" >/dev/null 2>&1 || true' EXIT
TAR_LIST="$(docker export "$TMP_CID" | tar -t)"

FORBIDDEN_REGEX='(^|/)(rustc|cargo|gcc|clang|python[0-9.]*|node|npm|npx|sh|bash|dash|ash|apt|apt-get|dpkg)$'
if printf '%s\n' "$TAR_LIST" | grep -E "$FORBIDDEN_REGEX" >/tmp/forbidden_bins.txt; then
  echo "FAIL: Found forbidden compiler/shell/package manager binaries in runtime image:" >&2
  cat /tmp/forbidden_bins.txt >&2
  rm -f /tmp/forbidden_bins.txt
  exit 1
fi
rm -f /tmp/forbidden_bins.txt
docker rm -f "$TMP_CID" >/dev/null 2>&1 || true

echo "[AT-9.3] Running hardened --read-only --cap-drop=ALL E2E smoke test..."
CID="$(docker run -d --rm -p 18080:8080 --read-only --cap-drop=ALL --security-opt=no-new-privileges:true "$IMAGE")"
trap 'docker stop "$CID" >/dev/null 2>&1 || true' EXIT

for _ in $(seq 1 40); do
  if curl -fsS http://127.0.0.1:18080/api/v1/health >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done

curl -fsS -o /dev/null -w "GET / -> HTTP %{http_code}\n" http://127.0.0.1:18080/
curl -fsS http://127.0.0.1:18080/api/v1/health | grep -q '"status":"ok"'
PRESET_COUNT="$(curl -fsS http://127.0.0.1:18080/api/v1/presets | python3 -c 'import sys,json; print(len(json.load(sys.stdin)["presets"]))')"
echo "Loaded presets: $PRESET_COUNT"
if [ "$PRESET_COUNT" -ne 7 ]; then
  echo "FAIL: Expected 7 presets, got $PRESET_COUNT" >&2
  exit 1
fi

for preset in compute-bench vfs-scratchpad redteam-path-traversal redteam-memory-bomb redteam-infinite-loop redteam-ssrf-probe; do
  STATUS="$(curl -fsS -X POST http://127.0.0.1:18080/api/v1/runs \
    -H 'Content-Type: application/json' \
    -d "{\"preset_id\":\"$preset\"}" | python3 -c 'import sys,json; print(json.load(sys.stdin)["report"]["status"]["type"])')"
  echo "Executed $preset -> $STATUS"
done

docker stop "$CID" >/dev/null 2>&1 || true
trap - EXIT

echo "PASS: Container passed AT-9.1, AT-9.2, and AT-9.3!"
