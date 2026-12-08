#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

python3 -m venv "$WORK/venv"

PY="$WORK/venv/bin/python"

"$PY" -m pip install -r "$ROOT/requirements.lock"

git clone --quiet \
  https://github.com/LHMisme420/mcp-siu.git \
  "$WORK/siu"

git -C "$WORK/siu" checkout --quiet \
  "$(cat "$ROOT/research/SIU-REVISION.txt")"

"$PY" -m pip install --no-deps "$WORK/siu"

mkdir -p "$WORK/asef"

git -C "$ROOT" archive HEAD | tar -x -C "$WORK/asef"

mkdir -p "$WORK/asef/fixtures/authscan"

for name in \
  authscan_1.1.56_loopback_signed_v6.json \
  authscan_2026.11.30.2_loopback.json \
  authscan_2026.11.30.2_loopback_signed.json \
  test-keys.json
do
  cp "$WORK/siu/fixtures/$name" \
    "$WORK/asef/fixtures/authscan/$name"
done

cd "$WORK/asef"

export ASEF_SIU_SOURCE="$WORK/siu"
export PYTHONPATH="$PWD/src:$PWD/tests"

"$PY" -m pip check
"$PY" -m unittest discover -s tests -q
"$PY" src/cli.py --help

echo "ASEF_REPRODUCTION=PASS"
