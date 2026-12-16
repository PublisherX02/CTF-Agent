#!/bin/sh
# Join install.sh and the built wheel into one file to send: dist/install-ctfa.sh
set -e
cd "$(dirname "$0")/.."
whl=$(ls dist/*.whl | head -1)
out=dist/install-ctfa.sh
{
  head -1 packaging/install.sh
  echo "WHEEL_NAME=$(basename "$whl")"
  echo 'PATH_AT_START="$PATH"'
  tail -n +2 packaging/install.sh
  echo "__WHEEL__"
  base64 "$whl"
} | tr -d '\r' > "$out"
echo "$out"
