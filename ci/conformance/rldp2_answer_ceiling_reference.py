#!/usr/bin/env python3
"""Probe the native RLDP2 answer ceiling and retain its verdicts.

Each case line of `rldp2_answer_ceiling_context.tsv` is `payload limit
timeout`: a native requester declares `limit` as max_answer_size and a native
answerer replies with `payload` bytes. The probe
(`rldp2_answer_ceiling_reference.cpp`) prints, per case, the framed size of
the serialized rldp.answer and whether the requester got the payload.

Usage: rldp2_answer_ceiling_reference.py --cpp-build BUILD --out NEW_DIR
The build must be a Ninja build of a clean checkout at VECTOR_REFERENCE; the
probe links the libraries of its test-rldp2-refusal-lifetime target.
"""

import argparse
import hashlib
import json
import shlex
import subprocess
from pathlib import Path

from liteserver_frame_reference import check_reference

TARGET = "test-rldp2-refusal-lifetime"


def build_probe(build, out, source, log):
    subprocess.run(
        ["ninja", "-C", str(build), "-j32", TARGET], stdout=log, stderr=log, check=True
    )
    commands = subprocess.check_output(
        ["ninja", "-C", str(build), "-t", "commands", TARGET], text=True
    ).splitlines()
    compile_args = shlex.split(
        next(line for line in commands if f"{TARGET}.cpp.o" in line and " -c " in line)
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
        if arg == "-isystem":
            flags.extend([arg, compile_args[index + 1]])
    compile_command = [compiler, *flags, "-O1", "-c", str(source), "-o", str(out / "probe.o")]
    subprocess.run(compile_command, cwd=build, stdout=log, stderr=log, check=True)
    link_args = shlex.split(next(line for line in commands if f" -o {TARGET} " in line))
    libraries = [arg for arg in link_args if arg.endswith(".a") or arg.startswith("-l")]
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
    subprocess.run(link_command, cwd=build, stdout=log, stderr=log, check=True)
    return compile_command, link_command


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpp-build", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    build = args.cpp_build.resolve()
    out = args.out.resolve()
    here = Path(__file__).resolve().parent
    source = here / "rldp2_answer_ceiling_reference.cpp"
    cases = here / "rldp2_answer_ceiling_context.tsv"
    source_root, revision = check_reference(build)
    out.mkdir(parents=True, exist_ok=False)
    with (out / "build.log").open("w") as log:
        compile_command, link_command = build_probe(build, out, source, log)
    with (out / "effects.jsonl").open("w") as effects, (out / "native.log").open(
        "w"
    ) as log, cases.open() as inputs:
        result = subprocess.run(
            [str(out / "probe")],
            cwd=out,
            stdin=inputs,
            stdout=effects,
            stderr=log,
            check=False,
            timeout=600,
        )
    receipt = {
        "reference_commit": revision,
        "native_source": str(source_root),
        "native_build": str(build),
        "cases_sha256": hashlib.sha256(cases.read_bytes()).hexdigest(),
        "effects_sha256": hashlib.sha256((out / "effects.jsonl").read_bytes()).hexdigest(),
        "runner_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "probe_source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "probe_binary_sha256": hashlib.sha256((out / "probe").read_bytes()).hexdigest(),
        "exit": result.returncode,
        "compile_command": compile_command,
        "link_command": link_command,
    }
    (out / "metadata.json").write_text(json.dumps(receipt, indent=2) + "\n")
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
