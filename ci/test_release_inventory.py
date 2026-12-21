#!/usr/bin/env python3
"""Check release_inventory.py: license file recognition, the license text
fallback, drift detection against the committed inventory, the completeness
of the committed inventory, staging, and the runtime package record."""

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("release_inventory", HERE / "release_inventory.py")
inventory = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inventory)

# Native sources bundled in this repository whose licenses must ship.
IN_REPOSITORY_NATIVE = [
    "source/pq-crypto/native/mldsa-native/LICENSE",
    "source/pq-crypto/native/slhdsa-c/LICENSE",
    "source/pq-crypto/native/slhdsa-c/NOTICE",
    "source/pq-crypto/native/falcon-reference/LICENSE",
    "source/block/src/poseidon2_licenses/NOTICE",
    "source/adnl/raptorq/LICENSE",
    "source/common/LICENSE",
    "source/lockfree/LICENSE",
    "source/assembler/LICENSE",
]
# Statically linked C code and the license file of its bundled sources.
BUNDLED_NATIVE = {
    "aws-lc-sys": "aws-lc/LICENSE",
    "librocksdb-sys": "rocksdb/LICENSE.Apache",
    "zstd-sys": "zstd/LICENSE",
    "lz4-sys": "liblz4/LICENSE",
    "bzip2-sys": "bzip2-1.0.8/LICENSE",
    "libz-sys": "src/zlib/LICENSE",
    "tikv-jemalloc-sys": "jemalloc/COPYING",
    "secp256k1-sys": "depend/secp256k1/COPYING",
    "ring": "LICENSE-BoringSSL",
}


class Recognition(unittest.TestCase):
    def test_license_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSES").mkdir()
            names = {
                "LICENSE-MIT": True,
                "COPYING": True,
                "NOTICE": True,
                "license.rs": False,
                "LICENSE.json": False,
                "README.md": False,
                "LICENSES/MIT.txt": True,
            }
            for name in names:
                (root / name).write_text("text\n")
            for name, expected in names.items():
                self.assertEqual(inventory.is_notice(root / name), expected, name)
            self.assertFalse(inventory.is_notice(root / "LICENSES"), "a directory")

    def test_spdx_identifiers(self):
        self.assertEqual(inventory.spdx_ids("MIT/Apache-2.0"), ["Apache-2.0", "MIT"])
        self.assertEqual(
            inventory.spdx_ids("Apache-2.0 WITH LLVM-exception OR (MIT AND Zlib)"),
            ["Apache-2.0", "LLVM-exception", "MIT", "Zlib"],
        )
        self.assertEqual(inventory.spdx_ids(None), [])

    def test_standard_text_fallback(self):
        self.assertEqual(
            inventory.spdx_texts("MIT OR Apache-2.0"),
            ["LICENSES/Apache-2.0.txt", "LICENSES/MIT.txt"],
        )
        self.assertEqual(inventory.spdx_texts("Unknown-License"), [])

    def test_authors_drop_addresses(self):
        package = {"authors": ["A Person <a@example.org>", "A Person", "Other"]}
        self.assertEqual(inventory.authors(package), ["A Person", "Other"])


class Committed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.generated = inventory.build()
        cls.committed = json.loads(inventory.INVENTORY.read_text())

    def test_committed_inventory_matches_cargo_lock(self):
        self.assertTrue(inventory.check(inventory.render(self.generated)))

    def test_drift_is_refused(self):
        for mutate in (
            lambda d: d["crates"].pop(),
            lambda d: d["crates"][0].update(version="0.0.0"),
            lambda d: d["crates"][0].update(license="MIT"),
            lambda d: d["crates"][0]["license_files"].append("crates/x/LICENSE"),
        ):
            changed = json.loads(json.dumps(self.generated))
            mutate(changed)
            self.assertFalse(inventory.check(inventory.render(changed)))

    def test_every_crate_ships_a_license(self):
        for crate in self.committed["crates"]:
            name = f"{crate['name']} {crate['version']}"
            self.assertTrue(crate["license"], name)
            self.assertTrue(crate["license_files"], name)
            self.assertTrue(crate["images"], name)

    def test_static_native_licenses(self):
        crates = {c["name"]: c for c in self.committed["crates"]}
        for name in inventory.static_native_crates():
            self.assertTrue(crates[name]["static_native"], name)
        for name, path in BUNDLED_NATIVE.items():
            crate = crates[name]
            expected = f"crates/{name}-{crate['version']}/{path}"
            self.assertIn(expected, crate["license_files"], name)
        self.assertEqual(crates["blst"]["license_files"], ["LICENSES/Apache-2.0.txt"])

    def test_repository_native_licenses(self):
        listed = set(self.committed["repository_license_files"])
        for path in IN_REPOSITORY_NATIVE:
            self.assertIn(path, listed)

    def test_no_absolute_paths(self):
        text = inventory.INVENTORY.read_text()
        self.assertNotIn('"/home', text)
        for crate in self.committed["crates"]:
            for path in crate["license_files"]:
                self.assertFalse(path.startswith("/"), path)
                self.assertNotIn("..", Path(path).parts, path)

    def test_image_roots_and_binaries(self):
        self.assertEqual(self.committed["images"], inventory.IMAGES)
        names = {c["name"] for c in self.committed["crates"]}
        for spec in inventory.IMAGES.values():
            for root in spec["roots"]:
                self.assertIn(root, names)

    def test_stage_copies_every_listed_file(self):
        packages = inventory.metadata()
        with tempfile.TemporaryDirectory() as tmp:
            for image in inventory.IMAGES:
                target = Path(tmp) / image
                inventory.stage(self.committed, packages, target, image)
                for name in ["LICENSE", "THIRD_PARTY_NOTICES.md", inventory.INVENTORY.name]:
                    self.assertTrue((target / name).is_file(), name)
                for path in self.committed["repository_license_files"]:
                    self.assertTrue((target / path).is_file(), path)
                for crate in self.committed["crates"]:
                    shipped = all((target / p).is_file() for p in crate["license_files"])
                    if crate["license_files_from"] == "crate":
                        # A crate's own files ship only in the images it is in.
                        self.assertEqual(shipped, image in crate["images"], crate["name"])
                    elif image in crate["images"]:
                        self.assertTrue(shipped, crate["name"])


@unittest.skipUnless(shutil.which("dpkg") and shutil.which("ldd"), "needs dpkg and ldd")
class RuntimePackages(unittest.TestCase):
    script = HERE / "runtime_package_notices.sh"

    def test_records_the_owner_of_every_library(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(["sh", str(self.script), tmp, "/bin/sh"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = (Path(tmp) / "RUNTIME_PACKAGES.txt").read_text().splitlines()
            self.assertTrue(any(line.endswith(" libc6") for line in lines), lines)

    def test_skips_diversion_lines(self):
        # On a merged-/usr system dpkg answers a diverted path with diversion
        # lines only; the owner comes from the next candidate path.
        loader = next(
            (
                lib
                for lib in subprocess.run(["ldd", "/bin/sh"], capture_output=True, text=True).stdout.split()
                if lib.startswith("/lib64/") and Path(lib).exists()
            ),
            None,
        )
        if loader is None:
            self.skipTest("/bin/sh loads no /lib64 loader")
        real = shutil.which("dpkg")
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "bin"
            fake.mkdir()
            (fake / "dpkg").write_text(
                "#!/bin/sh\n"
                f'if [ "$2" = "{loader}" ]; then\n'
                f'    echo "diversion by libc6 from: {loader}"\n'
                f'    echo "diversion by libc6 to: {loader}.usr-is-merged"\n'
                "    exit 0\n"
                "fi\n"
                f'exec {real} "$@"\n'
            )
            (fake / "dpkg").chmod(0o755)
            doc = Path(tmp) / "doc"
            doc.mkdir()
            env = {"PATH": f"{fake}:/usr/bin:/bin"}
            result = subprocess.run(
                ["sh", str(self.script), str(doc), "/bin/sh"], capture_output=True, text=True, env=env
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = (doc / "RUNTIME_PACKAGES.txt").read_text().splitlines()
            self.assertIn(f"{loader} libc6", lines)
            self.assertFalse(any("diversion" in line for line in lines), lines)

    def test_refuses_a_non_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                ["sh", str(self.script), tmp, str(HERE / "release_inventory.py.missing")],
                capture_output=True,
            )
            self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
