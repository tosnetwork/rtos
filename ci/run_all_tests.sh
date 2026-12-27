#!/usr/bin/env bash
# Run every `make test` target even when an earlier one fails, or those of the one
# group named in RTOS_TEST_GROUP (see `test_groups` in the Makefile), then list the
# failed targets and tests and exit with make's status. The full log is kept
# beside the resource evidence.
set -uo pipefail

task_log_dir=${CI_RESOURCE_DIR:-${RUNNER_TEMP:-/tmp}/rtos-ci-resources}
mkdir -p -- "$task_log_dir"
task_log="$task_log_dir/full-tests.log"

task_target=test${RTOS_TEST_GROUP:+s-$RTOS_TEST_GROUP}
make -k "$task_target" "$@" 2>&1 | tee -- "$task_log"
task_status=${PIPESTATUS[0]}

if (( task_status != 0 )); then
    echo
    echo "==== Failed test targets ===="
    grep -E '^make(\[[0-9]+\])?: \*\*\* \[' -- "$task_log" || echo "(none reported by make)"
    echo "==== Failed tests ===="
    # cargo lists the failed tests, one per indented line, between its last
    # `failures:` header and the `test result:` line of each test binary.
    awk '/^failures:$/ {listing = 1; next}
         /^test result:/ {listing = 0}
         listing && /^    [^ ]+$/ {sub(/^    /, ""); print}' "$task_log" | sort -u
fi
exit "$task_status"
