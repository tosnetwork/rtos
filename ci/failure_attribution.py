#!/usr/bin/env python3
"""Attribute build and test failures to the change and open item behind them.

    failure_attribution.py [--base REV] LOG [LOG ...]
    failure_attribution.py --coverage

For every failing test in a cargo test log, and every compiler error location
in a cargo build log, this prints one record:

- `path`: the source file that defines the failing test, or that the error
  points at;
- `origin`: `U0` when the test (or file) already exists in the upstream tree
  U0 under the 2026-10-10 path rules, otherwise `RTOS`;
- `introduced_by`: the commit that added the test or file, with its pull
  request number;
- `open_items`: the plan task ids that commit names, such as `P1-02.03`.
  When the introducing commit names no pull request or task, `named_by` is
  the newest first-parent commit to the file that does, and its numbers are
  used;
- `group`: the responsibility group of the path, from the table in
  docs/upstream-baseline.md;
- `u0_known`: true when docs/upstream-baseline.md lists the test as a
  pre-existing U0 failure;
- `implicated`: with `--base`, the files changed since `REV` that the failure
  output names, which is usually the change that broke a ledger or guard.

`--coverage` resolves every Rust source file added since U0 the same way and
reports how each one resolved. The exit status is 1 when a file resolves to
none of a commit naming a pull request or task and a responsibility group.
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
U0 = "60298de36047b21b5cdaed7e4998aa6d579f661d"
BASELINE = ROOT / "docs/upstream-baseline.md"
TASK = re.compile(r"\bP\d-\d{2}(?:\.\d{2})?\b")
PR = re.compile(r"\(#(\d+)\)")
PULL = re.compile(r"Merge pull request #(\d+)")
# Directory prefix rules of the naming migration, longest first; RTOS -> U0.
RULES = [
    ("rtosctl/rtosctl/", "src/node-control/nodectl/"),
    ("rtosctl/rtos-http-api-client/", "src/node-control/ton-http-api-client/"),
    ("rtosctl/", "src/node-control/"),
    ("tl/rtos_api/", "src/tl/ton_api/"),
    ("tl/rtos_tl_codegen/", "src/tl/ton_tl_codegen/"),
    ("rtos/", "src/node/"),
    ("", "src/"),
]
RUNNING = re.compile(r"^\s*Running (?:unittests )?(\S+) \(([^)]+)\)")
FAILED = re.compile(r"^test (\S+) \.\.\. FAILED")
ERROR_AT = re.compile(r"^\s*--> ([\w./-]+\.rs):(\d+):\d+")


def git(*args, check=True):
    result = subprocess.run(
        ["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=False
    )
    if check and result.returncode != 0:
        raise SystemExit(f"git {' '.join(args)}: {result.stderr.strip()}")
    return result.stdout


def u0_path(path):
    for new, old in RULES:
        if path.startswith(new):
            return (old + path[len(new) :]).replace("rtosctl", "nodectl")
    return path


def u0_text(path):
    return git("show", f"{U0}:{u0_path(path)}", check=False)


def u0_known_failures():
    text = BASELINE.read_text() if BASELINE.exists() else ""
    section = text.split("## U0 results", 1)[-1].split("## Toolchain upgrade", 1)[0]
    return {name.rsplit("::", 1)[-1] for name in re.findall(r"`([\w:]+)`", section)}


GROUPS_BEGIN = "<!-- attribution-groups:begin -->"
GROUPS_END = "<!-- attribution-groups:end -->"


def responsibility_groups():
    """Path prefix -> responsibility group, longest prefix first."""
    text = BASELINE.read_text() if BASELINE.exists() else ""
    section = text.split(GROUPS_BEGIN, 1)[-1].split(GROUPS_END, 1)[0]
    rows = re.findall(r"^\| `([^`]+)` \| ([\w-]+) \|", section, re.MULTILINE)
    return sorted(rows, key=lambda row: len(row[0]), reverse=True)


def group_of(path, groups):
    for prefix, group in groups:
        if path.startswith(prefix):
            return group
    return None


def latest_named_commit(path):
    """The newest first-parent commit touching `path` that names a PR or task."""
    log = git("log", "--first-parent", "--format=%H%x01%s%n%b%x00", "HEAD", "--", path)
    for entry in log.split("\x00"):
        commit, _, message = entry.strip().partition("\x01")
        if commit and (
            TASK.search(message) or PR.search(message) or PULL.search(message)
        ):
            return commit
    return None


def commit_record(commit):
    if not commit:
        return {"introduced_by": None, "pull_request": None, "open_items": []}
    message = git("show", "-s", "--format=%h%n%s%n%b", commit)
    short, subject, *body = message.split("\n")
    pr = PR.search(subject) or PULL.search(subject)
    items = sorted(set(TASK.findall(subject + "\n" + "\n".join(body))))
    return {
        "introduced_by": f"{short} {subject}",
        "pull_request": int(pr.group(1)) if pr else None,
        "open_items": items,
    }


def introducing_commit(path, needle=None):
    args = ["log", "--reverse", "--format=%H", f"{U0}..HEAD"]
    if needle:
        args += ["-S", needle]
    else:
        args += ["--diff-filter=A"]
    commits = git(*args, "--", path).split()
    return commits[0] if commits else None


def source_of_test(crate_dir, name):
    leaf = name.rsplit("::", 1)[-1]
    pattern = re.compile(rf"\bfn {re.escape(leaf)}\s*[(<]")
    for path in sorted((ROOT / crate_dir).rglob("*.rs")):
        if "target" in path.parts:
            continue
        try:
            if pattern.search(path.read_text(errors="replace")):
                return path.relative_to(ROOT).as_posix(), leaf
        except OSError:
            continue
    return None, leaf


def crate_dir_of(binary_path, source):
    """The crate directory a `Running` line belongs to; "." when unknown."""
    if source.startswith("tests/"):
        homes = [
            path.parent.parent.relative_to(ROOT).as_posix()
            for path in ROOT.glob(f"**/{source}")
            if "target" not in path.parts
        ]
        if len(homes) == 1:
            return homes[0] or "."
    name = Path(binary_path).name.rsplit("-", 1)[0].replace("_", "-")
    for manifest in ROOT.glob("**/Cargo.toml"):
        if "target" in manifest.parts:
            continue
        text = manifest.read_text(errors="replace")
        match = re.search(r'^name\s*=\s*["\']([^"\']+)["\']', text, re.MULTILINE)
        if match and match.group(1).replace("_", "-") == name:
            return manifest.parent.relative_to(ROOT).as_posix() or "."
    return "."


def changed_since(base):
    return set(git("diff", "--name-only", f"{base}...HEAD").split())


def failure_detail(lines, name):
    """The captured output libtest prints for a failed test."""
    header = f"---- {name} stdout ----"
    try:
        start = lines.index(header)
    except ValueError:
        return ""
    out = []
    for line in lines[start + 1 :]:
        if line.startswith("---- ") or line == "failures:":
            break
        out.append(line)
    return "\n".join(out)


def attribute_log(text, base):
    known = u0_known_failures()
    changed = changed_since(base) if base else set()
    records = []
    crate = "."
    lines = text.splitlines()
    for index, line in enumerate(lines):
        running = RUNNING.match(line)
        if running:
            crate = crate_dir_of(running.group(2), running.group(1))
            continue
        failed = FAILED.match(line)
        located = ERROR_AT.match(line)
        if failed:
            name = failed.group(1)
            path, leaf = source_of_test(crate, name)
            in_u0 = bool(path) and re.search(
                rf"\bfn {re.escape(leaf)}\b", u0_text(path) or ""
            )
            commit = (
                None if in_u0 or not path else introducing_commit(path, f"fn {leaf}")
            )
            record = {"kind": "test", "name": name, "path": path}
        elif located and any(
            prior.startswith(("error[", "error:"))
            for prior in lines[max(0, index - 3) : index]
        ):
            path = located.group(1)
            in_u0 = bool(u0_text(path))
            blame = git(
                "blame",
                "-L",
                f"{located.group(2)},+1",
                "--porcelain",
                "--",
                path,
                check=False,
            )
            commit = blame.split(" ", 1)[0] if blame else None
            record = {
                "kind": "build",
                "name": f"{path}:{located.group(2)}",
                "path": path,
            }
            leaf = None
        else:
            continue
        record["origin"] = "U0" if in_u0 else "RTOS"
        record.update(resolve(record["path"], commit))
        record["u0_known"] = bool(leaf) and leaf in known
        if changed:
            detail = failure_detail(lines, record["name"]) if failed else line
            record["implicated"] = sorted(p for p in changed if p in detail)
        records.append(record)
    return records


def resolve(path, commit):
    """The record of a file or test: introducing commit, then the newest
    commit that names a PR or task, then the path's responsibility group."""
    record = commit_record(commit)
    if record["pull_request"] is None and not record["open_items"]:
        later = latest_named_commit(path) if path else None
        if later:
            named = commit_record(later)
            record["named_by"] = named["introduced_by"]
            record["pull_request"] = named["pull_request"]
            record["open_items"] = named["open_items"]
    record["group"] = group_of(path, responsibility_groups()) if path else None
    return record


def coverage():
    u0_files = set(git("ls-tree", "-r", "--name-only", U0).split())
    head_files = git("ls-tree", "-r", "--name-only", "HEAD").split()
    added = [
        path
        for path in head_files
        if path.endswith(".rs") and u0_path(path) not in u0_files
    ]
    counts = {"by_introducing_commit": 0, "by_later_commit": 0, "by_group_only": 0}
    group_only = []
    unmapped = []
    for path in added:
        record = resolve(path, introducing_commit(path))
        if record["group"] is None:
            unmapped.append({"path": path, **record})
        elif "named_by" in record:
            counts["by_later_commit"] += 1
        elif record["pull_request"] is not None or record["open_items"]:
            counts["by_introducing_commit"] += 1
        else:
            counts["by_group_only"] += 1
            group_only.append(
                {
                    "path": path,
                    "group": record["group"],
                    "introduced_by": record["introduced_by"],
                }
            )
    return {
        "added": len(added),
        **counts,
        "group_only": group_only,
        "unmapped": unmapped,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--base")
    parser.add_argument(
        "--repo", type=Path, help="repository to read (default: this one)"
    )
    parser.add_argument("--coverage", action="store_true")
    parser.add_argument("logs", nargs="*", type=Path)
    args = parser.parse_args()
    if args.repo:
        global ROOT, BASELINE
        ROOT = args.repo.resolve()
        BASELINE = ROOT / "docs/upstream-baseline.md"
    if args.coverage:
        report = coverage()
        print(json.dumps(report, indent=1))
        return 1 if report["unmapped"] else 0
    if not args.logs:
        parser.error("give at least one log, or --coverage")
    records = []
    for log in args.logs:
        records += attribute_log(log.read_text(errors="replace"), args.base)
    print(json.dumps(records, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
