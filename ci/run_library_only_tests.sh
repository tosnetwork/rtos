#!/usr/bin/env bash
# Run the tests of the library `rtos` that its binary of the same name does not have, so that none is
# left out and none is run twice. The first argument filters by name; the others are given to cargo.
set -euo pipefail

name=${1-}
shift

listed() {
    cargo test "$@" -- --list | sed -n 's/: test$//p' | LC_ALL=C sort
}

library=$(listed --lib "$@")
binary=$(listed --bin rtos "$@")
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
exec cargo test --lib "$@" -- --exact --nocapture "${tests[@]}"
