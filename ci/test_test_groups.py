#!/usr/bin/env python3
"""Check that the groups of tests in CI are all of `make test`, and that `make test` leaves out no target
and no package without a reason. The packages with a feature `ci_run` must be tested with it. A package that
is tested both with and without that feature needs only the first to pass this check. Conditions on single
steps in ci.yml are not looked at."""

import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Packages without a target of their own, and why.
NOT_IN_A_GROUP = {
    "compat_test": "needs a build of the C++ node and is run by hand",
}

# Targets that `make test` does not reach, and why.
NOT_IN_MAKE_TEST = {
    "test-overlay": "the tests of test-adnl-overlay again, one at a time, for use by hand",
}


def commands(target):
    """The test commands of a make target, without running them."""
    output = subprocess.run(
        ["make", "--no-print-directory", "-n", target], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout
    lines = output.replace("\\\n", " ").splitlines()
    return [" ".join(line.split()) for line in lines if line.startswith(("cargo test ", "bash "))]


def main():
    makefile = (ROOT / "Makefile").read_text()
    in_make = re.search(r"^test_groups = (.+)$", makefile, re.MULTILINE)
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    in_ci = re.search(r"^        group: \[(.+)\]$", workflow, re.MULTILINE)
    if in_make is None or in_ci is None:
        sys.exit("the groups were not found in the Makefile or in ci.yml")
    groups = in_make[1].split()
    if sorted(groups) != sorted(name.strip() for name in in_ci[1].split(",")):
        sys.exit(f"the groups differ: the Makefile has {in_make[1]}; ci.yml has {in_ci[1]}")
    if "RTOS_TEST_GROUP=${{ matrix.group }} bash ci/run_all_tests.sh" not in workflow or "exclude:" in workflow:
        sys.exit("ci.yml does not run each group of its matrix")

    by_group = [command for group in groups for command in commands(f"tests-{group}")]
    twice = sorted({command for command in by_group if by_group.count(command) > 1})
    if twice:
        sys.exit("in more than one group:\n" + "\n".join(twice))

    whole = commands("test")
    if sorted(by_group) != sorted(whole):
        differ = sorted(set(by_group) ^ set(whole))
        sys.exit("only in `make test` or only in a group:\n" + "\n".join(differ))
    targets = set(re.findall(r"^(test-[\w-]+):", makefile, re.MULTILINE))
    left_out = sorted(name for name in targets - set(NOT_IN_MAKE_TEST) if not set(commands(name)) <= set(whole))
    if left_out:
        sys.exit("`make test` does not reach: " + ", ".join(left_out))

    metadata = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
            cwd=ROOT, check=True, capture_output=True, text=True,
        ).stdout
    )
    tested = set(re.findall(r"--package (\S+)", "\n".join(by_group)))
    if any("--bins" in command for command in by_group):
        tested.add("rtos")
    packages = {package["name"] for package in metadata["packages"]}
    missing = sorted(packages - tested - set(NOT_IN_A_GROUP))
    if missing:
        sys.exit("in no group: " + ", ".join(missing))
    with_feature = {
        name for command in by_group if '"ci_run"' in command for name in re.findall(r"--package (\S+)", command)
    }
    needs_feature = {package["name"] for package in metadata["packages"] if "ci_run" in package["features"]}
    # The commands of the node name no package.
    if all('"ci_run"' in command for command in by_group if "--package" not in command):
        with_feature.add("rtos")
    without = sorted(needs_feature - with_feature)
    if without:
        sys.exit("tested without the feature ci_run: " + ", ".join(without))
    unknown = sorted((tested | set(NOT_IN_A_GROUP)) - packages)
    if unknown:
        sys.exit("not a package: " + ", ".join(unknown))
    print(f"{len(groups)} groups, {len(by_group)} commands, {len(tested)} packages")


if __name__ == "__main__":
    main()
