"""Leader-window performance of the mixed role-matrix committee.

The performance profile reuses the frozen role-matrix Genesis, committee and
20/30/25/15 weights with a fixed roundtrip transaction load, but injects no
stall or network fault. This module:

- samples RSS and CPU time of every process of one run from /proc (`sample`);
- restarts native member 1 and Rust member 2 alternately on their own
  databases after the traffic phase and times each restart until a native
  certificate carries the member's signature again (the live fixture);
- analyzes a finished run (`analyze`): per masterchain slot, the native
  views' final, notarization and skip certificate times, candidate arrival
  and collation durations, classified by the implementation of the slot's
  scheduled leader, with the D10 comparisons over three time groups.

Timing comes only from native log stamps, which carry wall-clock time of
the same host for every member, so Rust-led and native-led slots are
measured by the same observers.
"""

import argparse
import base64
import hashlib
import json
import math
import re
import statistics
import sys
import time
from pathlib import Path

from role_matrix_fixture import ANSI, native_certificates

PERFORMANCE_PLAN = {
    "restart_members": [1, 2],
    "restart_pairs": 8,
    "restart_budget_seconds": 180,
    "settle_seconds": 10,
}
STAMP = r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\]"
CANDIDATE_RECEIVED = re.compile(
    STAMP + r"\[BusRuntime\.h:\d+\]\[!valgroup\(-1,8000000000000000\)\.(\d+)\.\w+\]\s+"
    r"Published event tos::validator::consensus::CandidateReceived@\S+"
    r"\{candidate=Candidate\{id=\{(\d+), [A-Za-z0-9+/=]+, [^}]*\}, .*?"
    r"leader=validator (\d+), block=BlockCandidate\{id=\(-1,8000000000000000,(\d+)\)",
)
COLLATOR = re.compile(
    STAMP + r"\[collator\.cpp:\d+\]\[!collate\(-1,8000000000000000\):(\d+)\]\s+"
    r"(Collator for shard \(-1,8000000000000000\) started|sending new BlockCandidate to Promise)"
)
# The collator's own attempt time (data import, preparation and collation),
# the span the native collator logs between start and candidate hand-off.
# The node logs it in milliseconds with microsecond decimals; older builds
# logged whole (truncated) milliseconds, which the pattern still accepts.
RUST_COLLATION = re.compile(
    r"^-1:8000000000000000, (\d+): ASYNC COLLATED SIZE: \d+ ESTIMATEED SIZE: \d+ GAS: \d+ "
    r"TIME: (\d+(?:\.\d+)?)ms",
    re.MULTILINE,
)
FINALIZE_RATIO = 1.10
SKIP_POINTS = 0.02
EXEC_MEDIAN = 1.25
EXEC_P95 = 1.50
RSS_RATIO = 1.5
RESTART_RATIO = 2.0
RESTART_CEILING = 120.0
# Seconds from the stop signal to the end of a Rust process. The reference
# engine ends within a tenth of a second; the Rust node finishes its durable
# writes first and must still end well inside one runtime shutdown bound (5 s).
STOP_CEILING = 2.5


def performance_plan(profile, cpp_count):
    """The declared performance window, or None when the profile has none."""
    plan = profile.get("performance_window")
    if plan is None:
        return None
    if cpp_count not in (2, 4) or profile.get("validator_count") != 4:
        raise ValueError(
            "The performance window runs four members: two native and two Rust, or four native"
        )
    if profile.get("role_matrix") is not None or profile.get("adversary_matrix") is not None:
        raise ValueError("The performance window injects no stall or fault")
    if type(plan) is not dict or plan != PERFORMANCE_PLAN:
        raise ValueError("The performance window differs from the declared plan")
    return plan


def stamp_seconds(text):
    """A native log stamp as Unix seconds; native logs print host local time."""
    head, fraction = text.split(".")
    parsed = time.strptime(head, "%Y-%m-%d %H:%M:%S")
    return time.mktime(parsed) + int(fraction) / 10 ** len(fraction)


def member_id(i):
    return base64.b64encode(hashlib.sha256(f"n6-validator-id-{i}".encode()).digest()).decode()


def session_orders_from_checks(paths, count):
    """Catchain seqno -> session order of members, from verified final certificates."""
    member_of = {member_id(i): i for i in range(count)}
    orders = {}
    for path in paths:
        checked = json.loads(Path(path).read_text())
        for cert in checked.get("verified_final_certificates", []):
            order = [member_of[m["validator_id"]] for m in cert["session_validators"]]
            if sorted(order) != list(range(count)):
                raise RuntimeError("A verified session order differs from the committee")
            cc = checked["gen_catchain_seqno"]
            if orders.setdefault(cc, order) != order:
                raise RuntimeError("One catchain session has two verified orders")
    return orders


def native_candidates(text):
    rows = []
    for stamp, cc, slot, leader, seqno in CANDIDATE_RECEIVED.findall(ANSI.sub("", text)):
        rows.append(
            {
                "time": stamp_seconds(stamp),
                "catchain_seqno": int(cc),
                "slot": int(slot),
                "leader_index": int(leader),
                "seqno": int(seqno),
            }
        )
    return rows


def native_collations(text):
    """Masterchain collation durations of one native member, keyed by seqno."""
    started, durations = {}, []
    for stamp, seqno, event in COLLATOR.findall(ANSI.sub("", text)):
        seqno = int(seqno)
        if event.startswith("Collator"):
            started[seqno] = stamp_seconds(stamp)
        elif seqno in started:
            durations.append(
                {"seqno": seqno, "ms": round((stamp_seconds(stamp) - started.pop(seqno)) * 1000, 3)}
            )
    return durations


def rust_collations(text):
    return [{"seqno": int(seqno), "ms": float(ms)} for seqno, ms in RUST_COLLATION.findall(text)]


def nearest_rank(values, q):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def summary(values):
    if not values:
        return {"count": 0}
    return {
        "count": len(values),
        "median": round(statistics.median(values), 4),
        "p95": round(nearest_rank(values, 0.95), 4),
        "p99": round(nearest_rank(values, 0.99), 4),
        "max": round(max(values), 4),
    }


def slot_table(certificates, candidates, orders, spw, cpp_count, start, end):
    """One row per (catchain, slot) this native view resolved inside [start, end)."""
    slots = {}
    for row in certificates:
        cc = row["catchain_seqno"]
        if cc not in orders:
            continue
        t = stamp_seconds(row["time"])
        entry = slots.setdefault((cc, row["slot"]), {})
        entry.setdefault(row["kind"], t)
    for row in candidates:
        key = (row["catchain_seqno"], row["slot"])
        if row["catchain_seqno"] in orders:
            slots.setdefault(key, {}).setdefault("received", row["time"])
    table = []
    for (cc, slot), events in sorted(slots.items()):
        resolved = events.get("finalize", events.get("skip"))
        if resolved is None or not start <= resolved < end:
            continue
        order = orders[cc]
        leader = order[slot // spw % len(order)]
        table.append(
            {
                "catchain_seqno": cc,
                "slot": slot,
                "leader": leader,
                "language": "cpp" if leader < cpp_count else "rust",
                **events,
            }
        )
    return table


def slot_metrics(table):
    """Finalize interval, skip, candidate-after-parent and notarization latency per slot."""
    by_key = {(r["catchain_seqno"], r["slot"]): r for r in table}
    finals = sorted(
        ((r["catchain_seqno"], r["slot"]), r["finalize"]) for r in table if "finalize" in r
    )
    out = {lang: {"finalize_interval_s": [], "candidate_after_parent_s": [],
                  "notarize_after_candidate_s": [], "slots": 0, "skipped": 0}
           for lang in ("cpp", "rust")}
    previous = None
    for key, t in finals:
        if previous is not None and previous[0][0] == key[0] and t >= previous[1]:
            out[by_key[key]["language"]]["finalize_interval_s"].append(t - previous[1])
        previous = (key, t)
    for row in table:
        lang = out[row["language"]]
        lang["slots"] += 1
        if "finalize" not in row and "skip" in row:
            lang["skipped"] += 1
        parent = by_key.get((row["catchain_seqno"], row["slot"] - 1))
        if "received" in row and parent is not None and "notarize" in parent:
            lang["candidate_after_parent_s"].append(row["received"] - parent["notarize"])
        if "received" in row and "notarize" in row and row["notarize"] >= row["received"]:
            lang["notarize_after_candidate_s"].append(row["notarize"] - row["received"])
    return out


def merged_metrics(views, lo, hi):
    """Slot metrics of each native view inside [lo, hi), pooled across views.

    Intervals are taken within one view only: a slot seen by two views is two
    observations, never a near-zero interval between the views.
    """
    merged = {lang: {"finalize_interval_s": [], "candidate_after_parent_s": [],
                     "notarize_after_candidate_s": [], "slots": 0, "skipped": 0}
              for lang in ("cpp", "rust")}
    for view in views:
        rows = [r for r in view if lo <= r.get("finalize", r.get("skip", -1)) < hi]
        for lang, values in slot_metrics(rows).items():
            for key, value in values.items():
                merged[lang][key] += value
    return {
        lang: {
            "slots": values["slots"],
            "skipped": values["skipped"],
            "skip_rate": round(values["skipped"] / values["slots"], 4) if values["slots"] else None,
            **{k: summary(values[k]) for k in ("finalize_interval_s", "candidate_after_parent_s",
                                                "notarize_after_candidate_s")},
        }
        for lang, values in merged.items()
    }


def compare_groups(views, start, end, groups=3):
    """Split the window into equal time groups and apply the D10 live comparisons."""
    width = (end - start) / groups
    results = []
    for g in range(groups):
        lo, hi = start + g * width, start + (g + 1) * width
        entry = {"group": g, "from": lo, "to": hi, **merged_metrics(views, lo, hi)}
        cpp, rust = entry["cpp"], entry["rust"]
        if cpp["finalize_interval_s"].get("count") and rust["finalize_interval_s"].get("count"):
            ratio = rust["finalize_interval_s"]["median"] / cpp["finalize_interval_s"]["median"]
            entry["finalize_median_ratio"] = round(ratio, 4)
            entry["finalize_exceeds"] = ratio > FINALIZE_RATIO
        if cpp["skip_rate"] is not None and rust["skip_rate"] is not None:
            entry["skip_points"] = round(rust["skip_rate"] - cpp["skip_rate"], 4)
            entry["skip_exceeds"] = rust["skip_rate"] > cpp["skip_rate"] + SKIP_POINTS
        results.append(entry)
    return results


def exec_compare(cpp_values, rust_values):
    if not cpp_values or not rust_values:
        return None
    c, r = summary(cpp_values), summary(rust_values)
    median = r["median"] / c["median"] if c["median"] else None
    p95 = r["p95"] / c["p95"] if c["p95"] else None
    return {
        "cpp": c,
        "rust": r,
        "median_ratio": None if median is None else round(median, 4),
        "p95_ratio": None if p95 is None else round(p95, 4),
        "exceeds": median is None or p95 is None or median > EXEC_MEDIAN or p95 > EXEC_P95,
    }


def collation_groups(cpp_rows, rust_rows, groups=3):
    seqnos = sorted({r["seqno"] for r in cpp_rows + rust_rows})
    if not seqnos:
        return []
    lo, hi = seqnos[0], seqnos[-1] + 1
    width = (hi - lo) / groups
    out = []
    for g in range(groups):
        a, b = lo + g * width, lo + (g + 1) * width
        out.append(
            {
                "group": g,
                "seqno_from": math.ceil(a),
                "seqno_to": math.ceil(b),
                **(exec_compare([r["ms"] for r in cpp_rows if a <= r["seqno"] < b],
                                [r["ms"] for r in rust_rows if a <= r["seqno"] < b]) or {}),
            }
        )
    return out


def resources(path, cpp_count, start, end):
    """Peak RSS and CPU seconds per member inside the window, from a sampler file."""
    if path is None or not Path(path).exists():
        return None
    per = {}
    for line in Path(path).read_text().splitlines():
        row = json.loads(line)
        if row.get("member") is None:
            continue
        m = per.setdefault(row["member"], {"rss": [], "cpu": []})
        if start <= row["time"] < end:
            m["rss"].append(row["rss_kib"])
            m["cpu"].append((row["time"], row["cpu_s"], row["pid"]))
    out = {}
    for member, values in sorted(per.items()):
        cpu = values["cpu"]
        same_pid = [c for c in cpu if cpu and c[2] == cpu[0][2]]
        used = (same_pid[-1][1] - same_pid[0][1]) if len(same_pid) > 1 else None
        span = (same_pid[-1][0] - same_pid[0][0]) if len(same_pid) > 1 else None
        out[str(member)] = {
            "language": "cpp" if member < cpp_count else "rust",
            "peak_rss_kib": max(values["rss"]) if values["rss"] else None,
            "cpu_cores": round(used / span, 4) if used is not None and span else None,
        }
    peaks = {lang: [v["peak_rss_kib"] for v in out.values() if v["language"] == lang and v["peak_rss_kib"]]
             for lang in ("cpp", "rust")}
    if peaks["cpp"] and peaks["rust"]:
        ratio = max(peaks["rust"]) / max(peaks["cpp"])
        out["peak_rss_ratio"] = round(ratio, 4)
        out["peak_rss_exceeds"] = ratio > RSS_RATIO
    return out


def restart_verdict(receipt):
    rows = receipt.get("restarts", [])
    by = {lang: [r["recovery_s"] for r in rows if r["language"] == lang and r.get("recovery_s") is not None]
          for lang in ("cpp", "rust")}
    failed = [r for r in rows if r.get("recovery_s") is None]
    out = {lang: summary(v) for lang, v in by.items()}
    out["unrecovered"] = len(failed)
    stops = {lang: [r["stop_seconds"] for r in rows
                    if r["language"] == lang and r.get("stop_seconds") is not None]
             for lang in ("cpp", "rust")}
    out["stop_seconds"] = {lang: summary(v) for lang, v in stops.items()}
    out["slow_rust_stops"] = sum(v > STOP_CEILING for v in stops["rust"])
    if by["cpp"] and by["rust"]:
        ratio = statistics.median(by["rust"]) / statistics.median(by["cpp"])
        out["median_ratio"] = round(ratio, 4)
        out["exceeds"] = (
            bool(failed) or ratio > RESTART_RATIO or max(by["rust"]) > RESTART_CEILING
            or out["slow_rust_stops"] > 0
        )
    return out


def analyze(run, cpp_count, spw, warmup, resource_file=None):
    run = Path(run)
    count = 4
    orders = session_orders_from_checks(sorted(run.glob("checks/*/checked.json")), count)
    if not orders:
        raise RuntimeError("The run retained no verified final certificate")
    texts = {}
    for i in range(cpp_count):
        before = run / "performance" / f"node{i + 1}-before-restarts.log"
        path = before if before.exists() else run / "network" / f"node{i + 1}" / "log"
        texts[i] = path.read_text(errors="replace")
    traffic = run / "workchain-roundtrip" / "traffic.json"
    certs = {i: native_certificates(t) for i, t in texts.items()}
    candidates = {i: native_candidates(t) for i, t in texts.items()}
    finals = [stamp_seconds(r["time"]) for rows in certs.values() for r in rows if r["kind"] == "finalize"]
    window = None
    if traffic.exists():
        data = json.loads(traffic.read_text())
        if "started_at_unix" in data and "finished_at_unix" in data:
            window = (data["started_at_unix"] + warmup, data["finished_at_unix"])
    if window is None:
        window = (min(finals) + warmup, max(finals))
    start, end = window
    views = [slot_table(certs[i], candidates[i], orders, spw, cpp_count, start, end) for i in texts]
    cpp_collations = [row for t in texts.values() for row in native_collations(t)]
    rust_collations_rows = []
    for i in range(cpp_count, count):
        path = run / f"rust-{i}" / "node.log"
        if path.exists():
            rust_collations_rows += rust_collations(path.read_text(errors="replace"))
    in_window = {r["seqno"] for view_c in candidates.values() for r in view_c if start <= r["time"] < end}
    cpp_collations = [r for r in cpp_collations if r["seqno"] in in_window]
    rust_collations_rows = [r for r in rust_collations_rows if r["seqno"] in in_window]
    report = {
        "run": str(run),
        "cpp_count": cpp_count,
        "slots_per_leader_window": spw,
        "window": {"from_unix": start, "to_unix": end, "seconds": round(end - start, 3)},
        "sessions": {str(k): v for k, v in orders.items()},
        "native_views": len(views),
        "whole_window": merged_metrics(views, start, end),
        "groups": compare_groups(views, start, end),
        "collation_ms": {
            "whole": exec_compare([r["ms"] for r in cpp_collations], [r["ms"] for r in rust_collations_rows]),
            "native": summary([r["ms"] for r in cpp_collations]),
            "groups": collation_groups(cpp_collations, rust_collations_rows),
        },
        "resources": resources(resource_file, cpp_count, start, end),
    }
    restart = run / "performance" / "restart-recovery.json"
    if restart.exists():
        report["restart_recovery"] = restart_verdict(json.loads(restart.read_text()))
    groups = report["groups"]
    if cpp_count < count:
        report["finalize_fails"] = sum(bool(g.get("finalize_exceeds")) for g in groups) >= 2
        report["skip_fails"] = sum(bool(g.get("skip_exceeds")) for g in groups) >= 2
        cg = report["collation_ms"]["groups"]
        report["collation_fails"] = sum(bool(g.get("exceeds")) for g in cg) >= 2
    return report


class LogTail:
    """Native certificates appended to one log since the last read."""

    def __init__(self, path):
        self.path = Path(path)
        self.offset = 0
        self.partial = ""

    def read(self):
        with self.path.open("rb") as stream:
            stream.seek(self.offset)
            data = stream.read()
        self.offset += len(data)
        text = self.partial + data.decode(errors="replace")
        complete, _, self.partial = text.rpartition("\n")
        return native_certificates(complete + "\n") if complete else []


def signed_after(rows, orders, member, floor, started_at):
    """The first certificate row carrying `member`'s signature for a slot past `floor`."""
    for row in rows:
        cc = row["catchain_seqno"]
        if cc not in orders or row["slot"] <= floor.get(cc, -1):
            continue
        if stamp_seconds(row["time"]) < started_at:
            continue
        order = orders[cc]
        if member in [order[i] for i in row["signers"]]:
            return row
    return None


async def exercise_performance_window(args, root, cpp_nodes, cpp_options, rust_nodes, profile):
    """Restart native member 1 and Rust member 2 alternately on their own databases.

    Each restart is timed from the new process start until native member 0, which
    is never restarted, obtains a certificate that carries the restarted
    member's signature for a slot it had not resolved before the stop.
    """
    import asyncio
    import shutil

    from mixed_matrix import launch_rust, stop_rust, write

    plan = performance_plan(profile, args.cpp_count)
    directory = root / "performance"
    directory.mkdir()
    for i, node in enumerate(cpp_nodes):
        shutil.copyfile(node.log_path, directory / f"node{i + 1}-before-restarts.log")
    count = len(cpp_nodes) + len(rust_nodes)
    rust = {node["index"]: node for node in rust_nodes}
    observer = LogTail(cpp_nodes[0].log_path)
    receipt = {"plan": plan, "observer_member": 0, "restarts": []}
    history = observer.read()

    def orders():
        return session_orders_from_checks(sorted(root.glob("checks/*/checked.json")), count)

    known = orders()
    for pair in range(plan["restart_pairs"]):
        sequence = list(plan["restart_members"])
        if pair % 2:
            sequence.reverse()
        for member in sequence:
            history += observer.read()
            floor = {}
            for row in history:
                floor[row["catchain_seqno"]] = max(floor.get(row["catchain_seqno"], -1), row["slot"])
            language = "cpp" if member < args.cpp_count else "rust"
            stopped_at = time.time()
            if language == "cpp":
                node = cpp_nodes[member]
                await node.stop()
                started_at = time.time()
                await node.run(cpp_options[member])
            else:
                node = rust[member]
                code = await stop_rust(node)
                if code != 0:
                    raise RuntimeError(f"Rust {member} stopped with {code} before its restart")
                started_at = time.time()
                node["process"], node["start_ticks"] = await launch_rust(
                    args, node["directory"], member, restart=True
                )
            deadline = time.monotonic() + plan["restart_budget_seconds"]
            entry = {
                "pair": pair,
                "member": member,
                "language": language,
                "stopped_at_unix": stopped_at,
                "started_at_unix": started_at,
                "stop_seconds": round(started_at - stopped_at, 3),
                "recovery_s": None,
            }
            while time.monotonic() < deadline:
                rows = observer.read()
                history += rows
                if any(r["catchain_seqno"] not in known for r in rows):
                    known = orders()
                hit = signed_after(rows, known, member, floor, started_at)
                if hit is not None:
                    signed = stamp_seconds(hit["time"])
                    entry.update(
                        recovery_s=round(signed - started_at, 3),
                        first_signed={"time": hit["time"], "kind": hit["kind"],
                                      "catchain_seqno": hit["catchain_seqno"], "slot": hit["slot"]},
                    )
                    break
                if language == "rust" and node["process"].returncode is not None:
                    raise RuntimeError(f"Rust {member} exited {node['process'].returncode} after restart")
                await asyncio.sleep(0.25)
            receipt["restarts"].append(entry)
            write(directory / "restart-recovery.json", receipt)
            if entry["recovery_s"] is None:
                receipt["verdict"] = restart_verdict(receipt)
                write(directory / "restart-recovery.json", receipt)
                raise RuntimeError(f"Member {member} did not sign again within the restart budget")
            # Keep the history bounded: older slots never decide a later floor.
            history = history[-4096:]
            await asyncio.sleep(plan["settle_seconds"])
    receipt["verdict"] = restart_verdict(receipt)
    write(directory / "restart-recovery.json", receipt)
    if receipt["verdict"]["slow_rust_stops"]:
        slow = [r["stop_seconds"] for r in receipt["restarts"]
                if r["language"] == "rust" and r["stop_seconds"] > STOP_CEILING]
        raise RuntimeError(f"Rust stops over {STOP_CEILING} s after the stop signal: {slow}")
    return receipt["verdict"]


def process_member(cmdline, run):
    """The committee member a process of `run` serves, or None."""
    text = "\0".join(cmdline)
    if str(run) not in text:
        return None
    match = re.search(re.escape(str(run)) + r"/rust-(\d+)\b", text)
    if match:
        return int(match.group(1))
    match = re.search(re.escape(str(run)) + r"/network/node(\d+)/config\.json", text)
    if match and "validator-engine" in cmdline[0]:
        return int(match.group(1)) - 1
    return None


def sample(run, out, interval, idle_limit):
    """Append one row per member process every `interval` seconds until the run ends."""
    run = Path(run).resolve()
    tick = 100.0
    seen = False
    idle = 0.0
    with open(out, "a") as stream:
        while True:
            rows = []
            for proc in Path("/proc").iterdir():
                if not proc.name.isdigit():
                    continue
                try:
                    cmdline = (proc / "cmdline").read_bytes().decode(errors="replace").split("\0")
                    member = process_member(cmdline, run)
                    if member is None:
                        continue
                    stat = (proc / "stat").read_text().rsplit(")", 1)[1].split()
                    status = (proc / "status").read_text()
                except (FileNotFoundError, ProcessLookupError, PermissionError):
                    continue
                rss = int(re.search(r"VmRSS:\s+(\d+)", status).group(1)) if "VmRSS" in status else 0
                rows.append({"time": time.time(), "pid": int(proc.name), "member": member,
                             "rss_kib": rss, "cpu_s": (int(stat[11]) + int(stat[12])) / tick})
            stream.writelines(json.dumps(row) + "\n" for row in rows)
            stream.flush()
            if rows:
                seen, idle = True, 0.0
            else:
                idle += interval
                # Before the first member starts, wait for the whole Genesis
                # preparation; afterwards a short gap means the run ended.
                if idle >= (idle_limit if seen else max(idle_limit, 600.0)):
                    return
            time.sleep(interval)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("sample")
    s.add_argument("--run", type=Path, required=True)
    s.add_argument("--output", type=Path, required=True)
    s.add_argument("--interval", type=float, default=1.0)
    s.add_argument("--idle-limit", type=float, default=900.0)
    a = sub.add_parser("analyze")
    a.add_argument("--run", type=Path, required=True)
    a.add_argument("--cpp-count", type=int, choices=(2, 4), required=True)
    a.add_argument("--slots-per-leader-window", type=int, default=4)
    a.add_argument("--warmup-seconds", type=float, default=0.0)
    a.add_argument("--resources", type=Path)
    a.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "sample":
        sample(args.run, args.output, args.interval, args.idle_limit)
        return
    report = analyze(args.run, args.cpp_count, args.slots_per_leader_window,
                     args.warmup_seconds, args.resources)
    args.output.write_text(json.dumps(report, indent=1) + "\n")
    json.dump({k: report.get(k) for k in ("window", "finalize_fails", "skip_fails", "collation_fails")},
              sys.stdout)
    print()


if __name__ == "__main__":
    main()
