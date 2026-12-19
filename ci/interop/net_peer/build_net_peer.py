#!/usr/bin/env python3
"""Build the native reference network peer against a pinned reference build tree.

The peer source (net-peer.cpp) is compiled with the exact flags the reference
build uses for its own network sources. The reference node does not link
RLDP2, so its sources are compiled from the same checkout with their recorded
flags. The executable links the validator engine's library set.

The reference checkout must be clean and at the revision pinned in
ci/conformance/VECTOR_REFERENCE. A manifest with the compiler commands and
the hashes of every input is written next to the executable.
"""

import argparse
import hashlib
import json
import shlex
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIN = HERE.parent.parent / "conformance" / "VECTOR_REFERENCE"
SOURCE = HERE / "net-peer.cpp"
# Reference sources whose include paths the peer needs.
INCLUDE_DONORS = (
    "dht-server/dht-server.cpp",
    "overlay/overlay-manager.cpp",
    "quic/quic-sender.cpp",
    "rldp2/rldp.cpp",
)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def source_root(build):
    for line in (build / "CMakeCache.txt").read_text().splitlines():
        if line.startswith("CMAKE_HOME_DIRECTORY:INTERNAL="):
            return Path(line.split("=", 1)[1])
    raise SystemExit("reference build has no CMAKE_HOME_DIRECTORY")


def check_reference(root):
    pin = PIN.read_text().strip()
    revision = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
    ).strip()
    if revision != pin:
        raise SystemExit(f"reference checkout is {revision}, pinned {pin}")
    dirty = subprocess.check_output(
        ["git", "-C", str(root), "status", "--porcelain"], text=True
    ).strip()
    if dirty:
        raise SystemExit("reference checkout is not clean")
    return revision


def compile_entries(build):
    entries = json.loads((build / "compile_commands.json").read_text())
    by_file = {}
    for entry in entries:
        by_file[entry["file"]] = entry
    return by_file


def split_command(entry):
    if "arguments" in entry:
        return list(entry["arguments"])
    return shlex.split(entry["command"])


def strip_output(args):
    """Drop -o <file>, -c <file> and the source path from a compile command."""
    out = []
    skip = False
    for index, arg in enumerate(args):
        if skip:
            skip = False
            continue
        if arg in ("-o", "-c"):
            skip = True
            continue
        if index > 0 and arg.endswith((".cpp", ".cc", ".c")):
            continue
        out.append(arg)
    return out


def peer_command(entries, root):
    base = None
    includes = []
    for donor in INCLUDE_DONORS:
        entry = entries.get(str(root / donor))
        if entry is None:
            raise SystemExit(f"reference build has no compile command for {donor}")
        args = strip_output(split_command(entry))
        if base is None:
            base = args
        index = 0
        while index < len(args):
            arg = args[index]
            if arg in ("-isystem", "-I") and index + 1 < len(args):
                pair = [arg, args[index + 1]]
                if pair not in includes:
                    includes.append(pair)
                index += 2
                continue
            if arg.startswith("-I") and len(arg) > 2 and [arg] not in includes:
                includes.append([arg])
            index += 1
    flags = [
        arg
        for arg in base
        if not arg.startswith("-I") and arg not in ("-fPIE", "-fPIC")
    ]
    # Drop the donor's own -isystem pairs; they are in the merged list.
    cleaned = []
    index = 0
    while index < len(flags):
        if flags[index] == "-isystem":
            index += 2
            continue
        cleaned.append(flags[index])
        index += 1
    compiler = cleaned[0]
    rest = cleaned[1:]
    merged = [item for pair in includes for item in pair]
    return compiler, rest + merged + ["-fPIE", "-Wno-conversion", "-Wno-shadow"]


def link_inputs(build):
    text = (build / "build.ninja").read_text()
    marker = "build validator-engine/validator-engine:"
    start = text.index(marker)
    block = text[start : text.index("\n\n", start)]
    values = {}
    for line in block.splitlines()[1:]:
        line = line.strip()
        if " = " in line:
            key, value = line.split(" = ", 1)
            values[key] = value
    libraries = shlex.split(values["LINK_LIBRARIES"])
    libraries = [
        lib if lib.startswith(("-", "/")) else str(build / lib) for lib in libraries
    ]
    return shlex.split(values.get("LINK_FLAGS", "")), libraries


def gsl_libraries(build):
    """RLDP2's loss sender needs GSL; link it the way the reference build does."""
    cache = {}
    for line in (build / "CMakeCache.txt").read_text().splitlines():
        if ":" in line and "=" in line and not line.startswith(("//", "#")):
            key, value = line.split("=", 1)
            cache[key.split(":", 1)[0]] = value
    if cache.get("TOS_STATIC_GSL") == "ON" and cache.get("TOS_GSL_STATIC_LIBRARY"):
        return [
            cache["TOS_GSL_STATIC_LIBRARY"],
            cache.get("GSL_CBLAS_LIBRARY", "-lgslcblas"),
        ]
    return [
        cache.get("GSL_LIBRARY", "-lgsl"),
        cache.get("GSL_CBLAS_LIBRARY", "-lgslcblas"),
    ]


def run(command, log):
    log.write(shlex.join(command) + "\n")
    log.flush()
    subprocess.run(command, check=True, stdout=log, stderr=subprocess.STDOUT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpp-build", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()
    build = args.cpp_build.resolve()
    out = args.out.resolve()
    root = source_root(build)
    revision = check_reference(root)
    entries = compile_entries(build)
    objects = out / "obj"
    objects.mkdir(parents=True, exist_ok=True)
    manifest = {
        "reference_revision": revision,
        "cpp_build": str(build),
        "peer_source_sha256": sha256_file(SOURCE),
        "commands": [],
    }
    with (out / "build.log").open("w") as log:
        jobs = []
        rldp_objects = []
        for path, entry in sorted(entries.items()):
            if f"{root}/rldp2/" not in path:
                continue
            obj = objects / (Path(path).stem + ".o")
            command = strip_output(split_command(entry)) + ["-o", str(obj), "-c", path]
            jobs.append(command)
            rldp_objects.append(str(obj))
        compiler, flags = peer_command(entries, root)
        peer_object = objects / "net-peer.o"
        jobs.append([compiler] + flags + ["-o", str(peer_object), "-c", str(SOURCE)])
        running = []
        for command in jobs:
            manifest["commands"].append(command)
            log.write(shlex.join(command) + "\n")
            running.append(
                subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
            )
            if len(running) >= args.jobs and running.pop(0).wait() != 0:
                raise SystemExit("compilation failed; see build.log")
        for process in running:
            if process.wait() != 0:
                raise SystemExit("compilation failed; see build.log")
        link_flags, libraries = link_inputs(build)
        target = out / "net-peer"
        link = (
            [compiler, "-O3", "-march=x86-64-v2"]
            + link_flags
            + [str(peer_object)]
            + rldp_objects
            + ["-o", str(target)]
            + libraries
            + gsl_libraries(build)
            + ["-ldl", "-lrt", "-lpthread"]
        )
        manifest["commands"].append(link)
        run(link, log)
    manifest["libraries"] = {
        lib: sha256_file(lib)
        for lib in libraries
        if lib.startswith("/") and Path(lib).is_file()
    }
    manifest["net_peer_sha256"] = sha256_file(target)
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    print(target)


if __name__ == "__main__":
    main()
