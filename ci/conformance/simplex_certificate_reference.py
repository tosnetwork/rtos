#!/usr/bin/env python3
"""Judge the Simplex wire certificate matrix with the pinned native verifier
and write the fixture the Rust quorum matrix replays.

The Rust test `generate_native_certificate_cases` (rtos/simplex, ignored by
default) writes the case list: every signer subset of every committee shape
in both orders for the Notarize, Finalize and Skip roles, and every
malformed and rotated variant (duplicate, out-of-range and negative signer,
corrupted or empty signature, a signature for another role, slot, block or
session, and the certificate carried into the next session or another
committee). The probe (`simplex_certificate_reference.cpp`) feeds each
certificate's bytes and committee to native `Certificate<Vote>::from_tl`,
which pool ingress applies to every certificate inside its slot window.

The fixture keeps the cases, the signature pool, the SHA-256 of each
certificate's bytes and the native verdict. The Rust replay rebuilds the same
bytes, checks the digest and requires its verdict to equal the native one.

Usage: simplex_certificate_reference.py --cpp-build BUILD --out NEW_DIR
         [--fixture rtos/simplex/src/tests/data/certificate-quorum-native.json]
The build must be a Ninja build of a clean checkout at VECTOR_REFERENCE with
its validator-engine target built; the probe links that target's libraries.
CARGO_TARGET_DIR is honoured for the Rust case generator.
"""

import argparse
import hashlib
import json
import os
import shlex
import subprocess
from pathlib import Path

from liteserver_frame_reference import check_reference

REPO = Path(__file__).resolve().parents[2]


def build_probe(build, out, source, log):
    """Compile and link `source` with the native validator-engine's flags and libraries."""
    commands = subprocess.check_output(
        ["ninja", "-C", str(build), "-t", "commands", "validator-engine"], text=True
    ).splitlines()
    compile_args = shlex.split(
        next(
            line
            for line in commands
            if "validator-engine.cpp.o" in line and " -c " in line
        )
    )
    compiler = (
        compile_args[1]
        if Path(compile_args[0]).name in {"ccache", "sccache"}
        else compile_args[0]
    )
    flags = []
    for index, arg in enumerate(compile_args):
        if arg.startswith(("-I", "-D", "-std=")):
            flags.append(arg)
        elif arg == "-isystem":
            flags += [arg, compile_args[index + 1]]
    compile_command = [
        compiler,
        *flags,
        "-O1",
        "-c",
        str(source),
        "-o",
        str(out / "probe.o"),
    ]
    subprocess.run(
        compile_command, cwd=build, stdout=log, stderr=subprocess.STDOUT, check=True
    )
    link_args = shlex.split(
        next(
            line
            for line in commands
            if " -o validator-engine/validator-engine " in line
        )
    )
    libraries = [
        arg for arg in link_args if arg.endswith((".a", ".so")) or arg.startswith("-l")
    ]
    missing = [
        lib
        for lib in libraries
        if not lib.startswith("-l") and not (build / lib).exists()
    ]
    if missing:
        raise SystemExit(
            f"build the native validator-engine first; missing {missing[:3]}"
        )
    link_command = [
        compiler,
        str(out / "probe.o"),
        "-o",
        str(out / "probe"),
        "-Wl,--start-group",
        *libraries,
        "-Wl,--end-group",
        "-lpthread",
        "-ldl",
    ]
    subprocess.run(
        link_command, cwd=build, stdout=log, stderr=subprocess.STDOUT, check=True
    )
    return compile_command, link_command


def generate_cases(out, log):
    cases = out / "cases"
    command = [
        "cargo",
        "test",
        "--release",
        "-p",
        "simplex",
        "--lib",
        "tests::test_quorum_matrix::generate_native_certificate_cases",
        "--",
        "--ignored",
        "--exact",
    ]
    env = dict(os.environ, RTOS_NATIVE_CERTIFICATE_CASES=str(cases))
    subprocess.run(
        command, cwd=REPO, env=env, stdout=log, stderr=subprocess.STDOUT, check=True
    )
    if not (cases / "probe-input.txt").exists():
        raise SystemExit("the Rust case generator wrote no cases")
    return cases, command


def certificate_digests(probe_input):
    """Each case's name and the SHA-256 of the certificate bytes the probe reads."""
    digests = []
    name = None
    for line in probe_input.splitlines():
        if line.startswith("case "):
            name = line.split(" ", 1)[1]
        elif line.startswith("cert"):
            hex_bytes = line.split(" ", 1)[1] if " " in line else ""
            digests.append((name, hashlib.sha256(bytes.fromhex(hex_bytes)).hexdigest()))
    return digests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpp-build", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--fixture", type=Path)
    args = parser.parse_args()
    build = args.cpp_build.resolve()
    out = args.out.resolve()
    source = Path(__file__).with_suffix(".cpp").resolve()
    source_root, revision = check_reference(build)
    out.mkdir(parents=True, exist_ok=False)
    with (out / "build.log").open("w") as log:
        cases_dir, generate_command = generate_cases(out, log)
        compile_command, link_command = build_probe(build, out, source, log)
    probe_input = (cases_dir / "probe-input.txt").read_text()
    native = subprocess.run(
        [str(out / "probe")],
        input=probe_input,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    (out / "native.tsv").write_text(native)
    verdicts = [line.split("\t", 1) for line in native.splitlines()]
    fixture = json.loads((cases_dir / "cases.json").read_text())
    digests = certificate_digests(probe_input)
    names = [case["name"] for case in fixture["cases"]]
    if [name for name, _ in verdicts] != names or [
        name for name, _ in digests
    ] != names:
        raise SystemExit("native verdicts do not follow the case list")
    for case, (_, verdict), (_, digest) in zip(fixture["cases"], verdicts, digests):
        case["certificate_sha256"] = digest
        case["native"] = verdict
    fixture["reference_commit"] = revision
    text = json.dumps(fixture, indent=1, sort_keys=True) + "\n"
    (out / "certificate-quorum-native.json").write_text(text)
    if args.fixture:
        args.fixture.write_text(text)
    accepted = sum(1 for _, verdict in verdicts if verdict == "accept")
    receipt = {
        "reference_commit": revision,
        "native_source": str(source_root),
        "native_build": str(build),
        "cases": len(names),
        "accepted": accepted,
        "refused": len(names) - accepted,
        "fixture_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "runner_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "probe_source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "probe_binary_sha256": hashlib.sha256((out / "probe").read_bytes()).hexdigest(),
        "generate_command": generate_command,
        "compile_command": compile_command,
        "link_command": link_command,
    }
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(
        f"{len(names)} certificates: {accepted} accepted; fixture {receipt['fixture_sha256']}"
    )


if __name__ == "__main__":
    main()
