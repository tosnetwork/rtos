#!/usr/bin/env python3
"""Dependency and license inventory of the released container images.

The inventory lists every crate compiled into the binaries of an image, as
Cargo resolves them from Cargo.lock for the release target, with its version,
source, declared license expression, whether its build script statically links
native code into the binary, and the license and notice files that are shipped
for it. It also lists the license and notice files of this repository.

    release_inventory.py            write DEPENDENCY_INVENTORY.json
    release_inventory.py --check    fail when the committed inventory differs
                                    from what Cargo.lock and the crate sources give
    release_inventory.py --stage DIR --image NAME
                                    check, then copy the root license,
                                    LICENSES/, THIRD_PARTY_NOTICES.md, the
                                    inventory, the repository's license files
                                    and those of every crate of image NAME
                                    into DIR (the image's /usr/share/doc/rtos)

The crate set of an image is the union of
`cargo tree -p ROOT -e normal,build --target x86_64-unknown-linux-gnu` over its
root packages; `cargo metadata` gives each crate's declared license and source
directory. A crate reached only through build dependencies runs at build time
and is not linked into the binary; it is listed with `build_only` for that image.

Every license file path in the inventory is the path below the image's
documentation directory: `source/<path>` for a file of this repository and
`crates/<name>-<version>/<path>` for a file of a registry crate. For a crate
whose build script compiles bundled C or C++ sources (the `static_native`
crates) every license, copying and notice file anywhere in its source tree is
shipped, so the licenses of the bundled native code travel with the binary.
"""

import argparse
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INVENTORY = ROOT / "DEPENDENCY_INVENTORY.json"
TARGET = "x86_64-unknown-linux-gnu"
EDGES = "normal,build"

# Images built from this repository: their Dockerfile, the packages whose
# binaries they ship, and those binaries.
IMAGES = {
    "rtos": {
        "dockerfile": "Dockerfile",
        "roots": ["rtos", "secrets-vault"],
        "binaries": ["rtos", "console", "secrets-vault-cli"],
    },
    "rtosctl": {
        "dockerfile": "Dockerfile.rtosctl",
        "roots": ["rtosctl"],
        "binaries": ["rtosctl"],
    },
}

# Files of the repository shipped as they are, besides the license files found
# by name.
REPOSITORY_DOCUMENTS = ["LICENSE", "THIRD_PARTY_NOTICES.md"]
REPOSITORY_LICENSE_DIR = "LICENSES"

LICENSE_NAME = re.compile(
    r"^(licen[cs]e|copying|notice|copyright|unlicense|patents)([-._ ].*)?$", re.IGNORECASE
)
# A file named like a license but holding code or build input is not a notice.
NOT_A_NOTICE = {
    ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".py", ".pl", ".sh", ".go", ".js",
    ".json", ".toml", ".yml", ".yaml", ".cmake", ".in", ".am", ".s", ".asm",
}
TREE_LINE = re.compile(r"^(?P<name>[A-Za-z0-9_.-]+) v(?P<version>\S+)(?: \((?P<rest>[^)]*)\))?")


def native_record():
    """The native build input record of ci/audit_native_inputs.py."""
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(
        "audit_native_inputs", ROOT / "ci" / "audit_native_inputs.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def static_native_crates():
    """Packages whose build scripts statically link native code they compile
    from their own sources, as the native build input record lists them."""
    return set(native_record().STATIC_NATIVE)


def system_link_crates():
    """Packages whose build scripts link shared system libraries."""
    return {name: sorted(libs) for name, libs in native_record().SYSTEM_LINK.items()}


def run(command):
    result = subprocess.run(
        command, cwd=ROOT, check=False, capture_output=True, text=True
    )
    if result.returncode != 0:
        raise SystemExit(f"{' '.join(command)} failed:\n{result.stderr}")
    return result.stdout


def tree(roots, edges):
    """(name, version) of every crate `cargo tree` reaches from `roots`."""
    command = ["cargo", "tree", "--locked", "--target", TARGET, "-e", edges]
    command += ["--prefix", "none", "-f", "{p}"]
    for root in roots:
        command += ["-p", root]
    found = set()
    for line in run(command).splitlines():
        line = line.strip()
        if not line:
            continue
        match = TREE_LINE.match(line)
        if match is None:
            raise SystemExit(f"Unparsed cargo tree line: {line}")
        found.add((match["name"], match["version"]))
    if not found:
        raise SystemExit(f"cargo tree found no crate for {roots}")
    return found


def metadata():
    """Every package of the locked resolve, keyed by (name, version)."""
    data = json.loads(
        run(["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", TARGET])
    )
    packages = {}
    for package in data["packages"]:
        key = (package["name"], package["version"])
        if key in packages:
            raise SystemExit(f"Two packages share the name and version {key}")
        packages[key] = package
    return packages


def is_notice(path):
    """A license, copying or notice file, by its name or by a parent
    directory named like one (a REUSE `LICENSES/` directory)."""
    if not path.is_file() or path.suffix.lower() in NOT_A_NOTICE:
        return False
    return LICENSE_NAME.match(path.name) is not None or is_notice_dir(path.parent)


def is_notice_dir(path):
    return LICENSE_NAME.match(path.name) is not None or path.name.lower() == "licenses"


def spdx_ids(expression):
    """The license identifiers of an SPDX expression, including the legacy
    `A/B` form some manifests use."""
    words = re.split(r"[\s()/]+", expression or "")
    return sorted({w for w in words if w and w not in ("OR", "AND", "WITH")})


def spdx_texts(expression):
    """License texts of this repository's LICENSES/ directory for the
    identifiers of `expression`, for a crate that ships no license file."""
    return [
        f"{REPOSITORY_LICENSE_DIR}/{ident}.txt"
        for ident in spdx_ids(expression)
        if (ROOT / REPOSITORY_LICENSE_DIR / f"{ident}.txt").is_file()
    ]


def authors(package):
    """Authors named by the manifest, without contact addresses."""
    names = []
    for author in package.get("authors") or []:
        name = re.sub(r"\s*<[^>]*>", "", author).strip()
        if name and name not in names:
            names.append(name)
    return names


def repository_files():
    """Tracked license and notice files of this repository, relative paths."""
    if (ROOT / ".git").exists():
        listed = run(["git", "ls-files", "-z"]).split("\0")
    else:
        # A container build context has no Git metadata: every file of the
        # context outside build output and hidden directories.
        listed = [
            path.relative_to(ROOT).as_posix()
            for path in ROOT.rglob("*")
            if path.is_file()
            and not any(part.startswith(".") for part in path.relative_to(ROOT).parts)
        ]
    found = []
    for name in listed:
        if not name:
            continue
        path = Path(name)
        if "target" in path.parts:
            continue
        if path.parts[0] == REPOSITORY_LICENSE_DIR or name in REPOSITORY_DOCUMENTS:
            continue
        if is_notice(ROOT / path):
            found.append(name)
    return sorted(found)


def package_dir(package):
    return Path(package["manifest_path"]).parent


def crate_files(package, recursive):
    """License and notice files of a registry crate, relative to its root."""
    root = package_dir(package)
    if recursive:
        candidates = root.rglob("*")
    else:
        # Top-level files, and those of a top-level license directory.
        candidates = [
            path
            for top in root.iterdir()
            for path in ([top] if not top.is_dir() else top.iterdir())
            if top.is_file() or is_notice_dir(top)
        ]
    found = {path.relative_to(root).as_posix() for path in candidates if is_notice(path)}
    declared = package.get("license_file")
    if declared:
        path = (root / declared).resolve()
        if not path.is_file():
            raise SystemExit(f"{package['name']} {package['version']}: missing {declared}")
        try:
            found.add(path.relative_to(root.resolve()).as_posix())
        except ValueError:
            raise SystemExit(
                f"{package['name']} {package['version']}: license file outside the crate"
            ) from None
    return sorted(found)


def workspace_files(package, repository, member_dirs):
    """Repository license files that belong to a workspace crate: those in its
    directory and not in a nested member's directory; the root license when
    it has none of its own."""
    crate_dir = package_dir(package).resolve().relative_to(ROOT).as_posix()
    nested = [d for d in member_dirs if d != crate_dir and d.startswith(crate_dir + "/")]
    own = [
        name
        for name in repository
        if (crate_dir == "." or name.startswith(crate_dir + "/"))
        and not any(name.startswith(d + "/") for d in nested)
    ]
    files = [f"source/{name}" for name in own]
    if not files or "GPL-3.0" in (package.get("license") or ""):
        files.insert(0, "LICENSE")
    return files


def source_kind(package):
    source = package.get("source")
    if source is None:
        return "workspace"
    if source.startswith("registry+"):
        return "crates.io" if "crates.io" in source else source.split("+", 1)[1]
    if source.startswith("git+"):
        return source
    return source


def build():
    packages = metadata()
    static = static_native_crates()
    system = system_link_crates()
    repository = repository_files()
    member_dirs = sorted(
        package_dir(p).resolve().relative_to(ROOT).as_posix()
        for p in packages.values()
        if p.get("source") is None
    )
    usage = {}
    for image, spec in IMAGES.items():
        linked = tree(spec["roots"], "normal")
        every = tree(spec["roots"], EDGES)
        if not linked <= every:
            raise SystemExit(f"{image}: the normal tree is not part of the {EDGES} tree")
        for key in every:
            usage.setdefault(key, {})[image] = "build_only" if key not in linked else "linked"
    crates = []
    for key in sorted(usage):
        package = packages.get(key)
        if package is None:
            raise SystemExit(f"cargo tree crate {key} is absent from cargo metadata")
        name, version = key
        kind = source_kind(package)
        is_static = name in static
        if kind == "workspace":
            files = workspace_files(package, repository, member_dirs)
            origin = "repository"
        else:
            prefix = f"crates/{name}-{version}"
            files = [f"{prefix}/{path}" for path in crate_files(package, is_static)]
            origin = "crate"
        if not files:
            # The crate ships no license file: the standard text of its
            # declared license, with its manifest authors as the holders.
            files = spdx_texts(package.get("license"))
            origin = "license_text"
        if not files:
            raise SystemExit(
                f"{name} {version}: no license file and no text for {package.get('license')} "
                f"in {REPOSITORY_LICENSE_DIR}/; add the standard text there"
            )
        entry = {
            "name": name,
            "version": version,
            "source": kind,
            "license": package.get("license"),
            "authors": authors(package),
            "static_native": is_static,
            "images": dict(sorted(usage[key].items())),
            "license_files_from": origin,
            "license_files": files,
        }
        if name in system:
            entry["system_shared_libraries"] = system[name]
        crates.append(entry)
    missing_static = sorted(static - {c["name"] for c in crates})
    if missing_static:
        raise SystemExit(f"Recorded static native crates outside every image: {missing_static}")
    return {
        "schema": 1,
        "generated_by": "ci/release_inventory.py",
        "target": TARGET,
        "edges": EDGES,
        "images": IMAGES,
        "documentation_dir": "/usr/share/doc/rtos",
        "repository_documents": REPOSITORY_DOCUMENTS + [REPOSITORY_LICENSE_DIR + "/"],
        "repository_license_files": [f"source/{name}" for name in repository],
        "crates": crates,
        "summary": summary(crates),
    }


def summary(crates):
    linked = [c for c in crates if "linked" in c["images"].values()]
    return {
        "crates": len(crates),
        "linked_crates": len(linked),
        "static_native_crates": sorted(c["name"] for c in crates if c["static_native"]),
        "crates_with_standard_license_text_only": sorted(
            f"{c['name']}-{c['version']}" for c in crates if c["license_files_from"] == "license_text"
        ),
        "crates_without_license_expression": sorted(
            f"{c['name']}-{c['version']}" for c in crates if not c["license"]
        ),
    }


def render(inventory):
    return json.dumps(inventory, indent=1, sort_keys=False) + "\n"


def check(expected_text):
    if not INVENTORY.is_file():
        print(f"{INVENTORY.name} is missing; run ci/release_inventory.py", file=sys.stderr)
        return False
    committed = INVENTORY.read_text()
    if committed == expected_text:
        return True
    old = {(c["name"], c["version"]): c for c in json.loads(committed).get("crates", [])}
    new = {(c["name"], c["version"]): c for c in json.loads(expected_text)["crates"]}
    for key in sorted(old.keys() - new.keys()):
        print(f"removed: {key[0]} {key[1]}", file=sys.stderr)
    for key in sorted(new.keys() - old.keys()):
        print(f"added: {key[0]} {key[1]}", file=sys.stderr)
    for key in sorted(old.keys() & new.keys()):
        if old[key] != new[key]:
            print(f"changed: {key[0]} {key[1]}", file=sys.stderr)
    print(
        f"{INVENTORY.name} differs from Cargo.lock and the crate sources; "
        "run ci/release_inventory.py and commit the result",
        file=sys.stderr,
    )
    return False


def stage(inventory, packages, destination, image):
    """Copy the documents `image` ships into `destination`: those of the
    repository and of every crate of that image. A missing file is refused."""
    destination.mkdir(parents=True, exist_ok=False)
    for name in REPOSITORY_DOCUMENTS:
        shutil.copy2(ROOT / name, destination / name)
    shutil.copytree(ROOT / REPOSITORY_LICENSE_DIR, destination / REPOSITORY_LICENSE_DIR)
    shutil.copy2(INVENTORY, destination / INVENTORY.name)
    copied = 0
    for listed in inventory["repository_license_files"]:
        source = ROOT / listed.removeprefix("source/")
        target = destination / listed
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        copied += 1
    for crate in inventory["crates"]:
        if image not in crate["images"]:
            continue
        if crate["license_files_from"] != "crate":
            for listed in crate["license_files"]:
                if not (destination / listed).is_file():
                    raise SystemExit(f"{crate['name']}: {listed} was not staged")
            continue
        root = package_dir(packages[(crate["name"], crate["version"])])
        prefix = f"crates/{crate['name']}-{crate['version']}/"
        for listed in crate["license_files"]:
            source = root / listed.removeprefix(prefix)
            target = destination / listed
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
            copied += 1
    print(f"staged {copied} license and notice files into {destination}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="compare with the committed inventory")
    mode.add_argument("--stage", type=Path, metavar="DIR", help="check, then copy all documents")
    parser.add_argument("--image", choices=sorted(IMAGES), help="the image --stage prepares")
    args = parser.parse_args()
    if (args.stage is None) != (args.image is None):
        parser.error("--stage and --image go together")
    inventory = build()
    text = render(inventory)
    if args.check or args.stage:
        if not check(text):
            return 1
        if args.stage:
            stage(inventory, metadata(), args.stage, args.image)
        else:
            print(f"{INVENTORY.name} matches: {inventory['summary']['crates']} crates")
        return 0
    INVENTORY.write_text(text)
    print(f"wrote {INVENTORY.name}: {inventory['summary']['crates']} crates")
    return 0


if __name__ == "__main__":
    sys.exit(main())
