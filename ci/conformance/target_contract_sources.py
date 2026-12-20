#!/usr/bin/env python3
"""Rebuild every target contract code from its source and check target-contract-sources.json.

`target_contract_sources.py --tos TOS --func FUNC --fift FIFT --codes OUT --scratch DIR`

- TOS is a TOS checkout that contains every revision the file names. FUNC and
  FIFT are built at the file's toolchain revision.
- OUT is the output of the `target_contract_opcodes` executor example run over
  the local, epoch-8 and harness zero states, plus the live codes.

For every `func` entry, the script exports `crypto/smartcont` at the first and
the last revision it names. It compiles the source with the GenFif rule,
assembles it with Fift, and requires the code hash. A `fift` entry must be a
code of the harness zero state, which tostester generated at the toolchain
revision from the named source. Every code found in OUT must have an entry,
and every deployment must name an account that holds that code there.
"""

from __future__ import annotations

import argparse
import io
import json
import subprocess
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
HASH_SCRIPT = """"Asm.fif" include
$1 include hashu ."HASH " 64 0x._ cr
"""


def export(tos: Path, revision: str, target: Path) -> Path:
    tree = target / revision
    if not tree.exists():
        archive = subprocess.run(
            ["git", "-C", str(tos), "archive", revision, "crypto/smartcont"],
            check=True,
            capture_output=True,
        ).stdout
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(tree, filter="data")
    return tree


def build(args, revision: str, source: str) -> str:
    tree = export(args.tos, revision, args.scratch)
    # crypto/smartcont/NAME.fc or a contract directory below it, such as
    # crypto/smartcont/single-nominator-pool/NAME.fc; both compile against
    # crypto/smartcont/stdlib.fc.
    relative = Path(source).relative_to("crypto")
    name = relative.stem
    fif = args.scratch / f"{revision}-{name}.fif"
    subprocess.run(
        [
            args.func,
            "-PS",
            "-o",
            str(fif),
            "smartcont/stdlib.fc",
            str(relative),
        ],
        cwd=tree / "crypto",
        check=True,
        capture_output=True,
    )
    script = args.scratch / "hash.fif"
    script.write_text(HASH_SCRIPT)
    lib = args.tos / "crypto/fift/lib"
    out = subprocess.run(
        [args.fift, "-I", str(lib), "-s", str(script), str(fif)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    for line in out.splitlines():
        if line.startswith("HASH "):
            return line.split()[1].lower().rjust(64, "0")
    raise SystemExit(f"no hash for {source} at {revision}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tos", type=Path, required=True)
    parser.add_argument("--func", required=True)
    parser.add_argument("--fift", required=True)
    parser.add_argument("--codes", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument(
        "--sources", type=Path, default=HERE / "target-contract-sources.json"
    )
    args = parser.parse_args()
    args.scratch.mkdir(parents=True, exist_ok=True)
    mapping = json.loads(args.sources.read_text())
    found = json.loads((args.codes / "targets.json").read_text())
    owners = {
        code: {Path(owner).name.split(".", 1)[0].upper() for owner in accounts}
        for code, accounts in found["owners"].items()
    }
    entries = {entry["code_hash"]: entry for entry in mapping["codes"]}
    failures = []
    for code in sorted(set(owners) - set(entries)):
        failures.append(f"code {code} has no source entry")
    checked = []
    for code, entry in entries.items():
        if entry["build"] == "func":
            for which in ("first", "last"):
                revision = entry["revisions"][which]
                got = build(args, revision, entry["source"])
                if got != code:
                    failures.append(
                        f"{entry['source']} at {revision} builds {got}, not {code}"
                    )
                checked.append({"code": code, "revision": revision, "built": got})
        elif entry["build"] == "fift":
            harness = {
                a["code"]
                for a in found.get("accounts", [])
                if "harness" in a["zerostate"]
            }
            if code not in harness:
                failures.append(
                    f"{entry['name']} {code} is not a harness zero state code"
                )
            checked.append({"code": code, "harness_zero_state": code in harness})
        else:
            failures.append(f"unknown build {entry['build']}")
        for deployment in entry["deployments"]:
            account = deployment["account"].split(":", 1)[1].upper()
            if account not in owners.get(code, set()):
                failures.append(f"{account} does not hold {code} in the scanned codes")
    print(
        json.dumps(
            {"codes": len(entries), "checked": checked, "failures": failures}, indent=1
        )
    )
    if failures:
        raise SystemExit(f"{len(failures)} source mapping failures")


if __name__ == "__main__":
    main()
