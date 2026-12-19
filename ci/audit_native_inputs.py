#!/usr/bin/env python3
"""Audit the native link inputs and runtime load paths of a release build.

Reads the output of `cargo build -vv` and the produced ELF binaries, and checks
them against docs/native-build-inputs.md:

* every native library a build script links is either built inside the target
  directory from the crate's own sources, or is one of the recorded system
  libraries;
* every package that links native code is recorded;
* no build script adds a link search path outside the target directory;
* no environment variable a build script consulted (compiler, flags, library
  directory overrides) was set;
* each binary needs only the recorded shared libraries, carries no RPATH or
  RUNPATH, imports only the recorded dynamic-loader functions, and contains
  none of the `RTOS_*` environment variables that test and harness hooks read.

Usage: audit_native_inputs.py --log build.log --target-dir /target \
           --binary path [--binary path ...] [--json out.json] \
           [--allow-env NAME ...] [--allow-search PREFIX ...]

A cross build names the variables it sets and its sysroot with --allow-env and
--allow-search; everything else is checked as for a native build.
Exit status 0 when the build matches the record, 1 otherwise.
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

LINE = re.compile(r"^\[(?P<package>[A-Za-z0-9_.-]+) (?P<version>[^\]]+)\] cargo:{1,2}(?P<key>[a-z-]+)=(?P<value>.*)$")
# Environment lookups that build scripts print: the cc crate writes
# "NAME = None" or "NAME = Some(value)", openssl-sys writes "NAME unset" or
# "NAME = value".
ENV_LOOKUP = re.compile(r"^\[(?P<package>[A-Za-z0-9_.-]+) [^\]]+\] (?P<name>[A-Z][A-Z0-9_]*(?:_[a-z0-9_-]+)?) (?:= (?P<value>.*)|unset)$")

# Packages whose build scripts compile and statically link native code from
# their own sources (registry crates pinned by Cargo.lock checksums, or
# workspace crates whose sources are in this repository).
STATIC_NATIVE = {
    "aws-lc-sys": {"aws_lc_0_39_0_crypto"},
    "blst": {"blst"},
    "bzip2-sys": {"bz2"},
    "librocksdb-sys": {"rocksdb", "snappy"},
    "libz-sys": {"z"},
    "lz4-sys": {"lz4"},
    "ring": {"ring_core_0_17_14_", "ring_core_0_17_14__test"},
    "rtos_pq_consensus": {
        "rtos_pq_consensus_signer",
        "rtos_pq_consensus65_signer",
        "rtos_pq_consensus87_signer",
    },
    "rtos_pq_crypto": {
        "rtos_mldsa44_verify",
        "rtos_mldsa65_verify",
        "rtos_mldsa87_verify",
        "rtos_falcon512_verify",
        "rtos_slhdsa128s_verify",
    },
    "secp256k1-sys": {"secp256k1"},
    "tikv-jemalloc-sys": {"jemalloc_pic"},
    "zstd-sys": {"zstd"},
}

# Shared system libraries a build script may ask the linker for.
SYSTEM_LINK = {
    "openssl-sys": {"ssl", "crypto"},
    "librocksdb-sys": {"stdc++"},
}

# Shared objects a binary may need at run time.
ALLOWED_NEEDED = {
    "libc.so.6",
    "libm.so.6",
    "libgcc_s.so.1",
    "libstdc++.so.6",
    "libssl.so.3",
    "libcrypto.so.3",
    "ld-linux-x86-64.so.2",
    "ld-linux-aarch64.so.1",
}

# Binaries linking RocksDB import dlopen, dlclose and dlerror through its
# Env::LoadLibrary, which RTOS never calls; dlsym is imported by Rust std and
# jemalloc.
DL_IMPORTS = {"dlsym", "dlopen", "dlclose", "dlerror"}


def env_overrides(text):
    """Return (lookups, overrides): how many build-time environment lookups
    were printed, and those that found a value."""
    lookups, overrides = 0, []
    for line in text.splitlines():
        match = ENV_LOOKUP.match(line.strip())
        if not match:
            continue
        lookups += 1
        value = match["value"]
        if value is not None and value != "None":
            overrides.append(f"{match['package']}: {match['name']} = {value}")
    return lookups, sorted(set(overrides))


def parse_log(text):
    packages = {}
    for line in text.splitlines():
        match = LINE.match(line.strip())
        if not match:
            continue
        entry = packages.setdefault(
            match["package"], {"link_lib": set(), "link_search": set(), "link_arg": set()}
        )
        key, value = match["key"], match["value"]
        if key == "rustc-link-lib":
            entry["link_lib"].add(value)
        elif key == "rustc-link-search":
            entry["link_search"].add(value)
        elif key in ("rustc-link-arg", "rustc-cdylib-link-arg", "rustc-link-arg-bins"):
            entry["link_arg"].add(value)
    return packages


def check_packages(packages, target_dir, allowed_search=()):
    problems = []
    target = target_dir.rstrip("/") + "/"
    roots = [target] + [prefix.rstrip("/") + "/" for prefix in allowed_search]
    for name, entry in sorted(packages.items()):
        for search in sorted(entry["link_search"]):
            path = search.split("=", 1)[1] if "=" in search else search
            if not any(path.startswith(root) for root in roots):
                problems.append(f"{name}: link search outside the target directory: {search}")
        for lib in sorted(entry["link_lib"]):
            kind, _, base = lib.rpartition("=")
            kind = kind or "dylib"
            if kind == "static":
                if base not in STATIC_NATIVE.get(name, set()):
                    problems.append(f"{name}: unrecorded static native library {base}")
            elif base not in SYSTEM_LINK.get(name, set()):
                problems.append(f"{name}: unrecorded system library {lib}")
        for arg in sorted(entry["link_arg"]):
            if arg != "-pthread":
                problems.append(f"{name}: unrecorded link argument {arg}")
    return problems


def elf_view(binary):
    dynamic = subprocess.run(
        ["readelf", "-d", "-W", binary], check=True, capture_output=True, text=True
    ).stdout
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", dynamic)
    paths = re.findall(r"\((?:RPATH|RUNPATH)\)\s+Library r(?:un)?path: \[([^\]]*)\]", dynamic)
    symbols = subprocess.run(
        ["nm", "-D", "--undefined-only", binary], check=True, capture_output=True, text=True
    ).stdout
    imports = sorted(
        {
            m.group(1)
            for m in re.finditer(r"\bU (dl[a-z]+)(?:@\S+)?$", symbols, re.MULTILINE)
        }
    )
    interp = subprocess.run(
        ["readelf", "-p", ".interp", binary], check=False, capture_output=True, text=True
    ).stdout
    interpreter = re.findall(r"\]\s+(\S+)", interp)
    hooks = sorted(
        {m.group(0).decode() for m in re.finditer(rb"RTOS_[A-Z0-9_]{3,}", Path(binary).read_bytes())}
    )
    return {
        "test_hooks": hooks,
        "needed": needed,
        "rpath_runpath": paths,
        "dl_imports": imports,
        "interpreter": interpreter[0] if interpreter else None,
    }


def check_binary(name, view):
    problems = []
    for lib in view["needed"]:
        if lib not in ALLOWED_NEEDED:
            problems.append(f"{name}: unrecorded runtime library {lib}")
    if view["rpath_runpath"]:
        problems.append(f"{name}: carries RPATH/RUNPATH {view['rpath_runpath']}")
    for hook in view.get("test_hooks", []):
        problems.append(f"{name}: carries test hook variable {hook}")
    for symbol in view["dl_imports"]:
        if symbol not in DL_IMPORTS:
            problems.append(f"{name}: unrecorded dynamic loader import {symbol}")
    return problems


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--log", action="append", required=True)
    parser.add_argument("--target-dir", required=True)
    parser.add_argument("--binary", action="append", default=[])
    parser.add_argument("--json")
    parser.add_argument(
        "--allow-env",
        action="append",
        default=[],
        help="a build variable a cross build sets on purpose (for example the target CC)",
    )
    parser.add_argument(
        "--allow-search",
        action="append",
        default=[],
        help="a link search prefix a cross build points at on purpose (its sysroot)",
    )
    args = parser.parse_args(argv)
    packages = {}
    lookups, overrides = 0, []
    for log in args.log:
        text = Path(log).read_text(errors="replace")
        count, found = env_overrides(text)
        lookups += count
        overrides += [
            item for item in found if item.split(": ", 1)[1].split(" = ", 1)[0] not in args.allow_env
        ]
        for name, entry in parse_log(text).items():
            merged = packages.setdefault(
                name, {"link_lib": set(), "link_search": set(), "link_arg": set()}
            )
            for key in merged:
                merged[key] |= entry[key]
    problems = check_packages(packages, args.target_dir, args.allow_search)
    problems += [f"build environment override: {item}" for item in sorted(set(overrides))]
    binaries = {}
    for binary in args.binary:
        view = elf_view(binary)
        binaries[Path(binary).name] = view
        problems += check_binary(Path(binary).name, view)
    linked = {name for name, entry in packages.items() if entry["link_lib"]}
    report = {
        "packages_linking_native_code": {
            name: {key: sorted(value) for key, value in packages[name].items()}
            for name in sorted(linked)
        },
        "binaries": binaries,
        "environment_lookups": lookups,
        "environment_overrides": sorted(set(overrides)),
        "allowed_environment": sorted(args.allow_env),
        "allowed_search": sorted(args.allow_search),
        "problems": problems,
    }
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=1, sort_keys=True) + "\n")
    for problem in problems:
        print(f"native-input: {problem}", file=sys.stderr)
    print(
        f"native-input: {len(linked)} linking packages, {len(binaries)} binaries, "
        f"{lookups} environment lookups, {len(problems)} problems"
    )
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
