#!/usr/bin/env bash
# Run the tests of the library `rtos` that its binary of the same name does not have, so that none is
# left out and none is run twice. The first argument filters by name; the others are given to cargo.
set -euo pipefail

name=${1?"the first argument is a part of a name or empty"}
shift

names() {
    sed -n 's/: test$//p' | LC_ALL=C sort
}

library=$(cargo test --lib --package rtos "$@" -- --list | names)
# All binaries are asked for as `make test-rtos-bins` does: for one of them cargo chooses other features
# and builds it again.
program=$(cargo test --bins "$@" --no-run --message-format=json-render-diagnostics | python3 -c '
import json, sys

for line in sys.stdin:
    if line.startswith("{"):
        built = json.loads(line)
        if built.get("executable") and built["target"]["name"] == "rtos" and built["profile"]["test"]:
            print(built["executable"])
')
if [[ ! -x "$program" ]]; then
    echo "the tests of the binary were not found: $program" >&2
    exit 1
fi
binary=$("$program" --list | names)
only=$(LC_ALL=C comm -23 <(printf '%s\n' "$library") <(printf '%s\n' "$binary"))
if [[ -z "$library" || -z "$binary" || -z "$only" ]]; then
    echo "the tests of the library or of the binary were not found" >&2
    exit 1
fi
if [[ -n "$name" ]]; then
    only=$(grep -F -- "$name" <<<"$only") || { echo "no test of the library alone has this name"; exit 0; }
fi
mapfile -t tests <<<"$only"
echo "${#tests[@]} tests are in the library alone"
exec cargo test --lib --package rtos "$@" -- --exact --nocapture "${tests[@]}"
