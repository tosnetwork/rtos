#!/usr/bin/env python3
"""Check that audit_native_inputs.py accepts the recorded build and refuses
each kind of unrecorded native input or runtime load path."""

import importlib.util
import shutil
import sys
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "audit_native_inputs", Path(__file__).with_name("audit_native_inputs.py")
)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)

GOOD = """\
[zstd-sys 2.0.16+zstd.1.5.7] cargo:rustc-link-lib=static=zstd
[zstd-sys 2.0.16+zstd.1.5.7] cargo:rustc-link-search=native=/target/release/build/zstd-sys/1/out
[zstd-sys 2.0.16+zstd.1.5.7] CFLAGS = None
[openssl-sys 0.9.112] OPENSSL_DIR unset
[openssl-sys 0.9.112] cargo:rustc-link-lib=ssl
[openssl-sys 0.9.112] cargo:rustc-link-lib=crypto
[tikv-jemalloc-sys 0.6.1] cargo:rustc-link-arg=-pthread
[tikv-jemalloc-sys 0.6.1] cargo:rustc-link-lib=static=jemalloc_pic
"""


def problems(text):
    found = audit.check_packages(audit.parse_log(text), "/target")
    found += [item for item in audit.env_overrides(text)[1]]
    return found


def expect(name, text, fragment):
    found = problems(text)
    if not any(fragment in item for item in found):
        raise SystemExit(f"{name}: expected a problem containing {fragment!r}, got {found}")


def main():
    if problems(GOOD):
        raise SystemExit(f"recorded build refused: {problems(GOOD)}")
    lookups, overrides = audit.env_overrides(GOOD)
    if lookups != 2 or overrides:
        raise SystemExit(f"environment lookups miscounted: {lookups} {overrides}")
    expect(
        "external search path",
        GOOD + "[zstd-sys 2.0.16] cargo:rustc-link-search=native=/opt/zstd/lib\n",
        "link search outside the target directory",
    )
    expect(
        "unrecorded static library",
        GOOD + "[zstd-sys 2.0.16] cargo:rustc-link-lib=static=zstd_legacy\n",
        "unrecorded static native library zstd_legacy",
    )
    expect(
        "unrecorded native package",
        GOOD + "[newnative-sys 1.0.0] cargo:rustc-link-lib=static=newnative\n",
        "newnative-sys: unrecorded static native library",
    )
    expect(
        "system library switch",
        GOOD + "[zstd-sys 2.0.16] cargo:rustc-link-lib=zstd\n",
        "unrecorded system library zstd",
    )
    expect(
        "link argument",
        GOOD + "[ring 0.17.14] cargo:rustc-link-arg=-Wl,-rpath,/opt/lib\n",
        "unrecorded link argument",
    )
    expect(
        "compiler override",
        GOOD + "[blst 0.3.16] CC = Some(/opt/cc)\n",
        "blst: CC = Some(/opt/cc)",
    )
    expect(
        "library directory override",
        GOOD + "[openssl-sys 0.9.112] OPENSSL_LIB_DIR = /opt/ssl/lib\n",
        "OPENSSL_LIB_DIR = /opt/ssl/lib",
    )
    cross = GOOD + "[openssl-sys 0.9.112] cargo:rustc-link-search=native=/sysroot/usr/lib\n"
    if audit.check_packages(audit.parse_log(cross), "/target", ["/sysroot"]):
        raise SystemExit("allowed sysroot search path refused")
    if not audit.check_packages(audit.parse_log(cross), "/target", ["/sys"]):
        raise SystemExit("a prefix that is not a directory boundary was accepted")
    view = {"needed": ["libc.so.6"], "rpath_runpath": [], "dl_imports": ["dlsym"]}
    if audit.check_binary("ok", view):
        raise SystemExit("recorded binary refused")
    for bad, fragment in [
        ({**view, "needed": ["libc.so.6", "libtcmalloc.so.4"]}, "unrecorded runtime library"),
        ({**view, "rpath_runpath": ["$ORIGIN/lib"]}, "RPATH/RUNPATH"),
        ({**view, "dl_imports": ["dlsym", "dlvsym"]}, "dynamic loader import dlvsym"),
        ({**view, "test_hooks": ["RTOS_CRASH_CUT"]}, "test hook variable RTOS_CRASH_CUT"),
    ]:
        found = audit.check_binary("bad", bad)
        if not any(fragment in item for item in found):
            raise SystemExit(f"binary check missed {fragment!r}: {found}")
    if shutil.which("readelf") and shutil.which("nm"):
        true = shutil.which("true")
        if true:
            elf = audit.elf_view(true)
            if "libc.so.6" not in elf["needed"]:
                raise SystemExit(f"readelf view lacks libc: {elf}")
    print("audit_native_inputs: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
