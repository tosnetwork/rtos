#!/usr/bin/env python3
# Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
"""Write the full network TL constructor and public key domain contexts.

The contexts come from the reference schemas of a TOS checkout
(tl/generate/scheme/tos_api.tl and lite_api.tl). Every combinator of both
schemas gets a deterministic instance: one with every conditional field
absent and, if it has any, one with every conditional field present. Each
instance is read as its own schema and kind (it must be accepted and stored
again with identical bytes) and as the opposite kind, the other schema, with
its last byte removed and with four trailing bytes (each must be rejected
with the reference's reason class).

The public key domain covers every PublicKey and PrivateKey constructor of
the reference schema. A public key is bound to its short id, its serialized
form and its ADNL text. A private key is bound to the public key and the
short id it derives. The negatives give private keys, other constructors,
truncated and padded keys where a public key is expected. (A public key
given as a private key is a harness refusal of the reference, not an
effect, so it is not a fixture.)

The script writes context files for the pinned runner's create command,
which fills the effects from the reference build:

  tl_domain_matrix.py --tos "$TOS_REFERENCE" --out DIR
  conformance.py create --reference "$CPP" --harness tl \
      --family constructor-domain-matrix --source authored \
      DIR/tl-contexts.jsonl tl/.../constructor-domain-matrix.jsonl
  conformance.py create --reference "$CPP" --harness net \
      --family public-key-domain-matrix --source authored \
      DIR/net-contexts.jsonl adnl/.../public-key-domain-matrix.jsonl

Combinators the target does not decode are listed, each with a network or
local class, in tl_domain_gaps.json; they get no contexts, and the ledger
must name only reference combinators and record the reference totals.

Each constructor id is computed from its combinator text (CRC-32 of the
normalized declaration) and, when --headers names the generated C++
headers, must equal the id the reference generator assigned.
"""

import argparse
import hashlib
import json
import re
import struct
import sys
import zlib
from pathlib import Path

BUILTIN_SCALARS = {
    "int": 4,
    "long": 8,
    "double": 8,
    "int128": 16,
    "int256": 32,
}
BYTES_TYPES = {"string", "bytes", "secureString", "secureBytes"}
BOOL_TRUE = 0x997275B5
# Declarations of the TL builtins, which every schema repeats.
BUILTIN_NAMES = {
    "int",
    "long",
    "double",
    "string",
    "object",
    "function",
    "bytes",
    "true",
    "boolTrue",
    "boolFalse",
    "vector",
    "int128",
    "int256",
}
MAX_DEPTH = 6
SCHEMAS = ("tos_api", "lite_api")


class SchemaError(ValueError):
    pass


def combinators(text):
    """(section, declaration) pairs of a TL schema, whitespace normalized."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = "\n".join(line.split("//")[0] for line in text.split("\n"))
    section = "types"
    out = []
    for chunk in re.split(r"(---\w+---|;)", text):
        line = chunk.strip()
        if not line or line == ";":
            continue
        if line.startswith("---"):
            if line not in ("---types---", "---functions---"):
                raise SchemaError(f"unknown section {line}")
            section = "functions" if line == "---functions---" else "types"
            continue
        out.append((section, re.sub(r"\s+", " ", line)))
    return out


def split_fields(args):
    """Field (name, type) pairs; a parenthesized type stays one token."""
    fields = []
    i = 0
    while i < len(args):
        if args[i] == " ":
            i += 1
            continue
        if args[i] == "{":
            end = args.index("}", i)
            fields.append(("{generic}", args[i + 1 : end]))
            i = end + 1
            continue
        colon = args.index(":", i)
        name = args[i:colon]
        j = colon + 1
        space = args.find(" ", j)
        space = len(args) if space < 0 else space
        paren = args.find("(", j, space)
        prefix = ""
        if paren > j:
            # A conditional parenthesized type, flags.N?(vector T).
            prefix = args[j:paren]
            j = paren
        if j < len(args) and args[j] == "(":
            depth = 0
            k = j
            while True:
                if args[k] == "(":
                    depth += 1
                elif args[k] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                k += 1
            ftype = prefix + args[j + 1 : k]
            i = k + 1
        else:
            k = args.find(" ", j)
            k = len(args) if k < 0 else k
            ftype = args[j:k]
            i = k
        fields.append((name, ftype))
    return fields


class Schema:
    def __init__(self, name, text):
        self.name = name
        self.by_name = {}
        self.by_type = {}
        self.order = []
        for section, decl in combinators(text):
            head, _, result = decl.rpartition(" = ")
            if not head and "=" in decl:
                head, _, result = decl.partition("=")
            head = head.strip()
            result = result.strip()
            cname, _, args = head.partition(" ")
            cname, _, explicit = cname.partition("#")
            if cname in BUILTIN_NAMES:
                continue
            if explicit:
                cid = int(explicit, 16)
            else:
                norm = re.sub(
                    r"\s+", " ", decl.replace("(", "").replace(")", "")
                ).strip()
                cid = zlib.crc32(norm.encode())
            entry = {
                "name": cname,
                "id": cid,
                "fields": split_fields(args),
                "result": result,
                "function": section == "functions",
            }
            if cname in self.by_name:
                raise SchemaError(f"{name}: duplicate combinator {cname}")
            self.by_name[cname] = entry
            self.order.append(cname)
            if section == "types":
                self.by_type.setdefault(result, []).append(cname)

    def check_header(self, header_text):
        ids = {
            m.group(1): int(m.group(2)) & 0xFFFFFFFF
            for m in re.finditer(
                r"class (\w+) final[^{]*\{.*?static const std::int32_t ID = (-?\d+);",
                header_text,
                re.DOTALL,
            )
        }
        checked = 0
        for cname in self.order:
            key = cname.replace(".", "_")
            if key not in ids:
                raise SchemaError(f"{self.name}: {cname} has no generated class")
            if ids[key] != self.by_name[cname]["id"]:
                raise SchemaError(
                    f"{self.name}: id of {cname} differs from the generated one"
                )
            checked += 1
        return checked


class Encoder:
    """Deterministic instances; every scalar differs so a reordered field shows."""

    def __init__(self, schema, present):
        self.schema = schema
        self.present = present
        self.counter = 0
        self.simple_object = self._simple(function=False)
        self.simple_function = self._simple(function=True)

    def _simple(self, function):
        for cname in self.schema.order:
            entry = self.schema.by_name[cname]
            if entry["function"] != function:
                continue
            if all(
                t in BUILTIN_SCALARS or t in BYTES_TYPES for _, t in entry["fields"]
            ):
                return cname
        raise SchemaError(
            f"{self.schema.name}: no plain {'function' if function else 'object'}"
        )

    def _next(self):
        self.counter += 1
        return self.counter

    def scalar(self, ftype):
        n = self._next()
        if ftype == "int":
            return struct.pack("<i", n)
        if ftype == "long":
            return struct.pack("<q", n * 1_000_003)
        if ftype == "double":
            return struct.pack("<d", n + 0.5)
        return bytes((n + i) & 0xFF for i in range(BUILTIN_SCALARS[ftype]))

    def tl_bytes(self, payload):
        if len(payload) >= 254:
            raise SchemaError("long payloads are not generated")
        out = bytes([len(payload)]) + payload
        return out + b"\0" * (-len(out) % 4)

    def value(self, ftype, depth):
        if depth > MAX_DEPTH * 2:
            raise SchemaError(f"recursion through {ftype}")
        if ftype in BUILTIN_SCALARS:
            return self.scalar(ftype)
        if ftype in BYTES_TYPES:
            n = self._next()
            return self.tl_bytes(f"v{n}".encode())
        if ftype == "Bool":
            return struct.pack("<I", BOOL_TRUE)
        if ftype == "true":
            return b""
        if ftype.startswith("vector "):
            inner = ftype[len("vector ") :].strip()
            if inner.startswith("(") and inner.endswith(")"):
                inner = inner[1:-1]
            if depth >= MAX_DEPTH:
                return struct.pack("<I", 0)
            return struct.pack("<I", 1) + self.value(inner, depth + 1)
        if ftype in ("object", "Object"):
            return self.combinator(self.simple_object, depth + 1, boxed=True)
        if ftype in ("function", "Function") or ftype.startswith("!"):
            return self.combinator(self.simple_function, depth + 1, boxed=True)
        if ftype in self.schema.by_type:
            names = self.schema.by_type[ftype]
            if depth >= MAX_DEPTH:
                names = sorted(
                    names, key=lambda c: len(self.schema.by_name[c]["fields"])
                )
            return self.combinator(names[0], depth + 1, boxed=True)
        if ftype in self.schema.by_name:
            return self.combinator(ftype, depth + 1, boxed=False)
        raise SchemaError(f"{self.schema.name}: unknown type {ftype}")

    def combinator(self, cname, depth, boxed):
        entry = self.schema.by_name[cname]
        flags = {}
        for _, ftype in entry["fields"]:
            m = re.fullmatch(r"(\w+)\.(\d+)\?.*", ftype)
            if m and self.present:
                flags[m.group(1)] = flags.get(m.group(1), 0) | (1 << int(m.group(2)))
        values = {}
        out = struct.pack("<I", entry["id"]) if boxed else b""
        for name, ftype in entry["fields"]:
            if name == "{generic}":
                continue
            if ftype == "#":
                values[name] = flags.get(name, 0)
                out += struct.pack("<I", values[name])
                continue
            m = re.fullmatch(r"(\w+)\.(\d+)\?(.*)", ftype)
            if m:
                if not values.get(m.group(1), 0) >> int(m.group(2)) & 1:
                    continue
                ftype = m.group(3)
            if name == "shard" and ftype == "long":
                # A shard id is a prefix of at most 60 bits with its tag bit;
                # the target reads it as a shard ident, so the instance uses
                # the root shard (prefix-length negatives are in other families).
                out += struct.pack("<q", -(1 << 63))
                continue
            out += self.value(ftype, depth)
        return out


def has_conditionals(entry):
    return any(re.fullmatch(r"\w+\.\d+\?.*", t) for _, t in entry["fields"])


def load_gaps(path, schemas):
    """The reference combinators the target does not decode, each with its class."""
    ledger = json.loads(path.read_text())
    gaps = ledger["gaps"]
    for key, reason in gaps.items():
        schema, _, cname = key.partition("/")
        if schema not in schemas or cname not in schemas[schema].by_name:
            raise SchemaError(f"gap {key} is not a reference combinator")
        if not reason.startswith(("network: ", "local: ")):
            raise SchemaError(f"gap {key} has no network/local class")
    expected = {n: len(s.order) for n, s in schemas.items()}
    if ledger.get("reference_combinators") != expected:
        raise SchemaError(
            f"gap ledger counts {ledger.get('reference_combinators')} != {expected}"
        )
    return set(gaps)


def tl_contexts(schemas, gaps=frozenset()):
    contexts = []
    skipped = []
    for schema_name in SCHEMAS:
        schema = schemas[schema_name]
        other = SCHEMAS[1 - SCHEMAS.index(schema_name)]
        for cname in schema.order:
            if f"{schema_name}/{cname}" in gaps:
                continue
            entry = schema.by_name[cname]
            kind = "function" if entry["function"] else "object"
            opposite = "object" if entry["function"] else "function"
            variants = [("min", False)]
            if has_conditionals(entry):
                variants.append(("max", True))
            for label, present in variants:
                try:
                    wire = Encoder(schema, present).combinator(cname, 0, boxed=True)
                except SchemaError as error:
                    skipped.append(f"{schema_name}/{cname}: {error}")
                    continue
                base = f"{schema_name}-{kind}-{cname}-{label}"

                def ctx(data, schema=schema_name, kind=kind):
                    return {"schema": schema, "kind": kind, "bytes": data.hex()}

                contexts.append({"fixture_id": base, "context": ctx(wire)})
                contexts.append(
                    {
                        "fixture_id": f"{base}-as-{opposite}",
                        "context": ctx(wire, kind=opposite),
                    }
                )
                contexts.append(
                    {
                        "fixture_id": f"{base}-in-{other}",
                        "context": ctx(wire, schema=other),
                    }
                )
                contexts.append(
                    {"fixture_id": f"{base}-truncated", "context": ctx(wire[:-1])}
                )
                contexts.append(
                    {
                        "fixture_id": f"{base}-trailing",
                        "context": ctx(wire + b"\0\0\0\0"),
                    }
                )
    return contexts, skipped


def key_material(label, size):
    out = b""
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(f"{label}/{counter}".encode()).digest()
        counter += 1
    return out[:size]


def key_contexts(schema):
    publics = schema.by_type.get("PublicKey", [])
    privates = schema.by_type.get("PrivateKey", [])
    if not publics or not privates:
        raise SchemaError("tos_api has no PublicKey or PrivateKey constructors")
    encoder = Encoder(schema, False)
    contexts = []

    def add(fixture_id, op, field, data):
        contexts.append(
            {"fixture_id": fixture_id, "context": {"op": op, field: data.hex()}}
        )

    def instance(cname, payloads):
        entry = schema.by_name[cname]
        out = struct.pack("<I", entry["id"])
        for (_, ftype), payload in zip(entry["fields"], payloads, strict=True):
            if ftype == "int256":
                out += payload
            elif ftype in BYTES_TYPES:
                out += (
                    encoder.tl_bytes(payload)
                    if len(payload) < 254
                    else long_bytes(payload)
                )
            else:
                raise SchemaError(f"key field type {ftype}")
        return out

    def payload_sets(cname):
        entry = schema.by_name[cname]
        if [t for _, t in entry["fields"]] == ["int256"]:
            return [
                (f"seed{i}", [key_material(f"{cname}/{i}", 32)]) for i in range(3)
            ] + [
                ("zero", [bytes(32)]),
                ("ones", [b"\xff" * 32]),
            ]
        return [
            ("empty", [b""]),
            ("short", [key_material(f"{cname}/s", 7)]),
            ("long", [key_material(f"{cname}/l", 300)]),
        ]

    for cname in publics:
        for label, payload in payload_sets(cname):
            wire = instance(cname, payload)
            add(f"public-key-{cname}-{label}", "public_key", "public_key", wire)
            add(
                f"public-key-{cname}-{label}-truncated",
                "public_key",
                "public_key",
                wire[:-1],
            )
            add(
                f"public-key-{cname}-{label}-trailing",
                "public_key",
                "public_key",
                wire + b"\0\0\0\0",
            )
    for cname in privates:
        for label, payload in payload_sets(cname):
            wire = instance(cname, payload)
            add(f"private-key-{cname}-{label}", "private_key", "private_key", wire)
            add(
                f"private-key-{cname}-{label}-as-public",
                "public_key",
                "public_key",
                wire,
            )
    # Constructors of other domains given where a public key is expected.
    for cname in ("adnl.id.short", "overlay.node", "tosNode.blockIdExt", "dht.node"):
        if cname in schema.by_name:
            wire = encoder.combinator(cname, 0, boxed=True)
            add(f"public-key-cross-{cname}", "public_key", "public_key", wire)
    add(
        "public-key-unknown-constructor",
        "public_key",
        "public_key",
        b"\x01\x02\x03\x04" + bytes(32),
    )
    add("public-key-empty", "public_key", "public_key", b"")
    add("public-key-constructor-only", "public_key", "public_key", b"\x01\x02\x03")
    return contexts


def long_bytes(payload):
    out = b"\xfe" + struct.pack("<I", len(payload))[:3] + payload
    return out + b"\0" * (-len(out) % 4)


def write(path, contexts):
    with path.open("w") as stream:
        for entry in contexts:
            stream.write(
                json.dumps(entry, separators=(",", ":"), sort_keys=True) + "\n"
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--tos", type=Path, required=True, help="TOS checkout at the pin"
    )
    parser.add_argument("--out", type=Path, required=True, help="new directory")
    parser.add_argument(
        "--headers", type=Path, help="generated auto/tl directory to cross-check ids"
    )
    parser.add_argument(
        "--gaps",
        type=Path,
        default=Path(__file__).with_name("tl_domain_gaps.json"),
        help="ledger of reference combinators the target does not decode",
    )
    args = parser.parse_args()
    scheme = args.tos / "tl/generate/scheme"
    schemas = {
        name: Schema(name, (scheme / f"{name}.tl").read_text()) for name in SCHEMAS
    }
    checked = {}
    if args.headers:
        for name, schema in schemas.items():
            checked[name] = schema.check_header(
                (args.headers / f"{name}.h").read_text()
            )
    args.out.mkdir(parents=True, exist_ok=False)
    gaps = load_gaps(args.gaps, schemas)
    tl, skipped = tl_contexts(schemas, gaps)
    net = key_contexts(schemas["tos_api"])
    write(args.out / "tl-contexts.jsonl", tl)
    write(args.out / "net-contexts.jsonl", net)
    summary = {
        "combinators": {n: len(s.order) for n, s in schemas.items()},
        "ids_checked_against_headers": checked,
        "gaps": len(gaps),
        "tl_contexts": len(tl),
        "net_contexts": len(net),
        "skipped": skipped,
    }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    return 1 if skipped else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, SchemaError) as error:
        print(f"tl_domain_matrix: {error}", file=sys.stderr)
        raise SystemExit(1) from error
