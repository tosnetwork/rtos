#!/usr/bin/env python3
"""Differential bag-of-cells depth-limit probe against the clean native reference.

The native reference refuses every data cell whose depth at any level exceeds
1024, including the depths stored in a pruned branch ("Depth is too big"). This
script builds bags of cells that sit on both sides of that limit, runs them
through the `codec` harness of the native reference CLI and of this repository's
codec conformance target, requires every verdict to agree, and freezes the
native effects as codec fixture rows.

Cases (type `cell`, so only bag decoding and re-serialization run):
- `chain-depth-N`: an ordinary chain of N+1 empty cells, depth N.
- `proof-chain-depth-N`: a Merkle proof over an ordinary chain of depth N-1,
  so the proof root has depth N.
- `proof-pruned-stored-N`: a Merkle proof over a level-1 pruned branch whose
  stored level-0 depth is N; the proof root itself has depth 1.
- `stored-leaf-depth-N`: a leaf cell carrying stored hashes whose stored
  depth is N (0 is the true depth).
- `chain-stored-root-depth-N`: a chain of depth N whose root carries its true
  stored hash and depth.

    boc_depth_limit_reference.py --reference-cli <clean CLI> \
        --target-cli <codec_conformance example> --out <new fixture file>
"""

import argparse
import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FAMILY = "boc-depth-limit"


def sha(data):
    return hashlib.sha256(data).digest()


class Raw:
    """One serialized cell: descriptor bytes, payload, reference indices."""

    def __init__(self, d1, d2, data, refs, stored=b""):
        self.d1, self.d2, self.data, self.refs, self.stored = d1, d2, data, refs, stored


def bag(cells):
    """Bag with one root (index 0), 2-byte references and no index or CRC."""
    body = b""
    for c in cells:
        body += bytes([c.d1, c.d2]) + c.stored + c.data
        body += b"".join(r.to_bytes(2, "big") for r in c.refs)
    off = max(1, (len(body).bit_length() + 7) // 8)
    head = bytes.fromhex("b5ee9c72") + bytes([0x02, off])
    head += len(cells).to_bytes(2, "big") + (1).to_bytes(2, "big") + (0).to_bytes(2, "big")
    head += len(body).to_bytes(off, "big") + (0).to_bytes(2, "big")
    return base64.b64encode(head + body).decode()


def chain_cells(depth, first_index=0):
    """Ordinary empty-cell chain; returns (cells, hash, depth) of its top cell."""
    n = depth + 1
    cells = [None] * n
    h, d = None, 0
    for i in reversed(range(n)):
        if i == n - 1:
            cells[i] = Raw(0x00, 0x00, b"", [])
            h, d = sha(bytes([0x00, 0x00])), 0
        else:
            cells[i] = Raw(0x01, 0x00, b"", [first_index + i + 1])
            h = sha(bytes([0x01, 0x00]) + d.to_bytes(2, "big") + h)
            d += 1
    return cells, h, d


def proof_cell(child_hash, child_depth):
    data = bytes([0x03]) + child_hash + child_depth.to_bytes(2, "big")
    return Raw(0x09, 2 * len(data), data, [1])


def chain(depth):
    return bag(chain_cells(depth)[0])


def proof_chain(depth):
    cells, h, d = chain_cells(depth - 1, first_index=1)
    return bag([proof_cell(h, d)] + cells)


def proof_pruned(stored_depth):
    data = bytes([0x01, 0x01]) + bytes(range(32)) + stored_depth.to_bytes(2, "big")
    pruned = Raw(0x28, 2 * len(data), data, [])
    return bag([proof_cell(bytes(range(32)), stored_depth), pruned])


def stored_leaf(stored_depth):
    true_hash = sha(bytes([0x00, 0x00]))
    return bag([Raw(0x10, 0x00, b"", [], true_hash + stored_depth.to_bytes(2, "big"))])


def chain_stored_root(depth):
    cells, h, d = chain_cells(depth)
    top = cells[0]
    cells[0] = Raw(top.d1 | 0x10, top.d2, top.data, top.refs, h + d.to_bytes(2, "big"))
    return bag(cells)


def cases():
    out = []
    for n in (1023, 1024, 1025, 1026, 2048, 2049):
        out.append((f"chain-depth-{n}", chain(n)))
    for n in (1024, 1025):
        out.append((f"proof-chain-depth-{n}", proof_chain(n)))
    for n in (1023, 1024, 1025, 2048):
        out.append((f"proof-pruned-stored-{n}", proof_pruned(n)))
    for n in (0, 1025):
        out.append((f"stored-leaf-depth-{n}", stored_leaf(n)))
    for n in (1024, 1025):
        out.append((f"chain-stored-root-depth-{n}", chain_stored_root(n)))
    return out


def run_cli(cli, contexts):
    wire = "".join(json.dumps(c, separators=(",", ":")) + "\n" for c in contexts)
    out = subprocess.run(
        [cli, "codec"], input=wire, capture_output=True, text=True, check=True
    )
    effects = [json.loads(line) for line in out.stdout.splitlines()]
    if len(effects) != len(contexts):
        raise SystemExit(f"{cli} returned {len(effects)} effects for {len(contexts)}")
    return effects


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-cli", type=Path, required=True)
    parser.add_argument("--target-cli", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    revision = (ROOT / "ci/conformance/VECTOR_REFERENCE").read_text().strip()
    reference = str(args.reference_cli.resolve())
    info = json.loads(subprocess.check_output([reference, "--info"], text=True))
    if info.get("reference_commit") != revision or info.get("dirty") is not False:
        parser.error(f"requires the clean {revision} native reference CLI")
    if args.out.exists():
        parser.error("output must be new")
    named = cases()
    contexts = [{"type": "cell", "boc": b64} for _, b64 in named]
    ref = run_cli(reference, contexts)
    target = run_cli(str(args.target_cli.resolve()), contexts)
    rows, differ = [], []
    for (name, _), ctx, a, b in zip(named, contexts, ref, target, strict=True):
        if "harness_error" in a:
            raise SystemExit(f"the reference refused context {name}: {a}")
        if a != b:
            differ.append({"case": name, "reference": a, "target": b})
        rows.append(
            {
                "context": ctx,
                "effects": a,
                "metadata": {
                    "family": FAMILY,
                    "fixture_id": name,
                    "harness": "codec",
                    "harness_version": 1,
                    "reference_commit": revision,
                    "source": "authored",
                },
            }
        )
    verdicts = {name: e.get("outcome") for (name, _), e in zip(named, ref, strict=True)}
    print(json.dumps({"cases": len(rows), "mismatches": differ, "reference": verdicts}))
    if differ:
        sys.exit(1)
    args.out.write_text(
        "".join(
            json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in rows
        )
    )


if __name__ == "__main__":
    main()
