#!/usr/bin/env python3
"""Tie the contract corpus sends to the transactions the real blocks carry.

`contract_corpus_report.py --steps STEPS --replay REPLAY --report OUT [--codes DIR]`

- STEPS is `contract-corpus/steps.json` of a `mixed_matrix.py --contract-corpus`
  run: every send and the accounts the corpus deployed.
- REPLAY is the output of `local_network_txn_replay` over the captured window:
  every transaction of the window with its account and the phases of the
  block's transaction, already equal to the block.

For each contract kind the report lists the phase outcomes its accounts went
through (compute exit codes, action results, bounces, status changes) and
requires the outcomes the corpus is meant to reach: the deployment paths, the
send modes and action failures of the wallets, the pool's owner and
controller refusals, the Agent Account's owner refusals and its failure after
acceptance, and the Task Escrow's refusals. A missing outcome fails the
report, so a corpus that stopped short cannot pass. With `--codes`, the code
of every deployed account is written as `ACCOUNT.code.boc` for
`target_contract_opcodes` and `target_contract_sources.py`.
"""

import argparse
import base64
import json
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
CODES = HERE.parent / "interop" / "contract-corpus-codes.json"
KINDS = {
    "5829bd66ea5884eef70788d0609acad76af5c418aed2fc17709def2224cf9164": "wallet v3",
    "babebe93ee699d0f43a5719e5cb5bb379151d7e8bccdca654838a83cabed01ca": "simple wallet",
    "b5d248787a09c019271f6c475f67a1a96def5eb0187cbf4461c3ab2bdd531755": "single-nominator pool",
    "53600f89a4849412001f3c075b8f02fe2845ff6de60866fb65dc2b6b98fa1dd1": "agent account",
    "0b39a86f1d2974981b4669981b17f9aff285e10d19c007292cac7dae920d2be5": "task escrow",
}
# Outcomes each contract kind must reach on the real blocks.
REQUIRED = {
    "wallet v3": [
        "status:nonexist->uninit",
        "status:uninit->active",
        "compute:vm:ok:exit0:activated",
        "action:fail:37:nofunds",
        "action:ok:1msgs",
        "action:ok:4msgs",
        "destroyed",
        "status:active->nonexist",
        "bounced-in",
    ],
    "simple wallet": ["action:ok:1msgs", "bounced-in"],
    "single-nominator pool": [
        "status:nonexist->active",
        "compute:vm:ok:exit0",
        "compute:vm:fail:exit8193",
        "compute:vm:fail:exit8196",
        "compute:vm:fail:exit8197",
        "compute:vm:fail:exit9",
        "bounce:ok",
        "bounced-in",
        "action:ok:1msgs",
    ],
    "agent account": [
        "status:nonexist->active",
        "compute:vm:ok:exit0",
        "compute:vm:fail:exit1701",
        "compute:vm:fail:exit1702",
        "compute:vm:fail:exit1703",
        # Thrown after commit(): the committed state (the sequence advance)
        # stands, so the compute phase counts as successful with exit 1711.
        "compute:vm:ok:exit1711",
        "bounce:ok",
        "bounced-in",
        "action:ok:1msgs",
    ],
    "task escrow": [
        "status:nonexist->active",
        "compute:vm:ok:exit0",
        "action:ok:1msgs",
        "action:ok:2msgs",
        *(
            f"compute:vm:fail:exit{code}"
            for code in (100, 103, 105, 106, 107, 109, 111, 115, 121, 124, 127, 130, 132, 133)
        ),
        "bounce:ok",
    ],
}


def outcomes(phases, bounced_in):
    found = {f"compute:{phases['compute']}", f"status:{phases['status']}"}
    if phases.get("kind") == "ordinary":
        found.add(f"action:{phases['action']}")
        found.add(f"bounce:{phases['bounce']}")
        if phases.get("destroyed"):
            found.add("destroyed")
    if bounced_in:
        found.add("bounced-in")
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--steps", type=Path, required=True)
    parser.add_argument("--replay", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--codes", type=Path)
    args = parser.parse_args()
    if args.report.exists() or (args.codes is not None and args.codes.exists()):
        parser.error("report and codes must be new paths")
    steps = json.loads(args.steps.read_text())
    rows = [json.loads(line) for line in (args.replay / "contexts.jsonl").open()]
    summary = json.loads((args.replay / "summary.json").read_text())
    if summary["stopped_accounts"] or summary["transactions_matching_the_blocks"] != len(rows):
        raise SystemExit("the replay does not match every transaction of the window")

    by_account = defaultdict(list)
    for row in rows:
        by_account[row["account"].upper()].append(row)
    report = {"steps": len(steps["steps"]), "kinds": {}, "accounts": {}, "missing": []}
    reached = defaultdict(set)
    for name, account in sorted(steps["accounts"].items()):
        address = account["address"].split(":", 1)[1].upper()
        kind = KINDS.get(account["code"], "unknown")
        transactions = by_account.get(address, [])
        found = Counter()
        for row in transactions:
            inbound = row.get("inbound") or {}
            for outcome in outcomes(row["phases"], inbound.get("bounced") is True):
                found[outcome] += 1
        reached[kind].update(found)
        report["accounts"][name] = {
            "address": account["address"],
            "kind": kind,
            "transactions": len(transactions),
            "outcomes": dict(sorted(found.items())),
        }
        if not transactions:
            report["missing"].append(f"{name}: no transaction in the window")
    for kind, required in REQUIRED.items():
        missing = [outcome for outcome in required if outcome not in reached[kind]]
        report["kinds"][kind] = {
            "outcomes": sorted(reached[kind]),
            "required": required,
            "missing": missing,
        }
        report["missing"].extend(f"{kind}: {outcome}" for outcome in missing)
    report["window_transactions"] = len(rows)
    report["corpus_transactions"] = sum(
        a["transactions"] for a in report["accounts"].values()
    )
    args.report.write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps({k: report[k] for k in ("steps", "window_transactions",
                                             "corpus_transactions", "missing")}))
    if args.codes is not None:
        table = json.loads(CODES.read_text())["codes"]
        by_hash = {entry["code_hash"]: entry["boc_base64"] for entry in table.values()}
        args.codes.mkdir(parents=True)
        for name, account in steps["accounts"].items():
            boc = by_hash.get(account["code"])
            if boc is None or not report["accounts"][name]["transactions"]:
                continue
            address = account["address"].split(":", 1)[1].upper()
            (args.codes / f"{address}.code.boc").write_bytes(base64.b64decode(boc))
    if report["missing"]:
        raise SystemExit(f"{len(report['missing'])} corpus outcomes are missing")


if __name__ == "__main__":
    main()
