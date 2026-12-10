#!/usr/bin/env python3
"""Attack traffic generator (Phase 5, paper Sections 2.5.1 and 2.6).

Drives sqlmap (a public tool) against ONE lab configuration, one run per technique (B,E,U,S,T,Q)
for each endpoint, and repeats the runs with sqlmap tamper scripts for the evasion category.
Every run is labelled with its ground truth and its raw sqlmap output is kept. This script runs
no payloads of its own; sqlmap generates them, and only the lab's own containers are targeted.

Run inside the tools container, e.g.:
    docker compose exec tools python tools/attack_traffic.py --config C0 --repeat 1 --set base
    docker compose exec tools python tools/attack_traffic.py --config C1 --repeat 1 --set test
"""
from __future__ import annotations

import argparse
import csv
import os
import subprocess
import time
import uuid

import lab_lib

RUNS_CSV = "/lab/results/runs.csv"
RUNS_HEADER = ["timestamp_utc", "repeat", "config", "target", "endpoint", "method", "param",
               "technique", "category", "tamper", "set", "batch", "label",
               "returncode", "injectable", "timed_out", "duration_s", "output_dir"]


def parse_injectable(stdout: str) -> str:
    s = stdout.lower()
    if "does not seem to be injectable" in s or "all tested parameters do not appear to be injectable" in s:
        return "no"
    if "is vulnerable" in s or "sqlmap identified the following injection point" in s \
            or "the back-end dbms is" in s or "appears to be" in s and "injectable" in s:
        return "yes"
    return "unknown"


def append_run(row: dict):
    os.makedirs(os.path.dirname(RUNS_CSV), exist_ok=True)
    new = not os.path.exists(RUNS_CSV) or os.path.getsize(RUNS_CSV) == 0
    with open(RUNS_CSV, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=RUNS_HEADER)
        if new:
            w.writeheader()
        w.writerow(row)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True, choices=list(lab_lib.CONFIGS))
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--set", default="base", choices=["base", "tuning", "test", "all"])
    ap.add_argument("--endpoints", default="all", help="endpoints for Category A (base) runs")
    ap.add_argument("--evasion-endpoints", default="product,search",
                    help="endpoints for Category B (tamper) runs; evasion is heavy, so fewer by default")
    ap.add_argument("--techniques", default="BEUSTQ")
    ap.add_argument("--level", type=int, default=2)
    ap.add_argument("--risk", type=int, default=1)
    ap.add_argument("--timeout", type=int, default=180, help="wall-clock seconds per sqlmap run")
    ap.add_argument("--dry-run", action="store_true", help="print the commands, do not run sqlmap")
    args = ap.parse_args()

    cfg = lab_lib.CONFIGS[args.config]
    target = lab_lib.assert_lab_target(cfg["target"])
    endpoints = list(lab_lib.ENDPOINTS) if args.endpoints == "all" else args.endpoints.split(",")
    evasion_eps = set(lab_lib.ENDPOINTS) if args.evasion_endpoints == "all" else set(args.evasion_endpoints.split(","))
    techniques = list(args.techniques)

    base_out = f"/lab/results/raw/repeat{args.repeat}/{args.config}"
    total, injectable = 0, 0
    for endpoint in endpoints:
        for technique in techniques:
            for tamper in lab_lib.tampers_for(args.set):
                if tamper != "none" and endpoint not in evasion_eps:
                    continue
                set_name = args.set if args.set != "all" else ("base" if tamper == "none" else
                           ("tuning" if tamper in lab_lib.TAMPERS["tuning"] else "test"))
                cat = lab_lib.SET_CATEGORY[set_name]
                batch = uuid.uuid4().hex[:8]
                label = lab_lib.build_label(
                    role="mal", config=args.config, endpoint=endpoint,
                    param=lab_lib.ENDPOINTS[endpoint]["param"], technique=technique,
                    category=cat, tamper=tamper, set=set_name, repeat=args.repeat, batch=batch)
                out_dir = f"{base_out}/{endpoint}_{technique}_{tamper}_r{args.repeat}"
                cmd = lab_lib.sqlmap_command(target, endpoint, technique, tamper, label,
                                             args.level, args.risk, out_dir)
                total += 1
                if args.dry_run:
                    print(" ".join(cmd))
                    continue
                t0 = time.time()
                timed_out = "no"
                try:
                    p = subprocess.run(cmd, capture_output=True, text=True, timeout=args.timeout)
                    out, rc = p.stdout + p.stderr, p.returncode
                except subprocess.TimeoutExpired as e:
                    out, rc, timed_out = (e.stdout or "") + " [timeout]", -1, "yes"
                inj = parse_injectable(out)
                injectable += 1 if inj == "yes" else 0
                append_run({
                    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "repeat": args.repeat, "config": args.config, "target": target,
                    "endpoint": endpoint, "method": lab_lib.ENDPOINTS[endpoint]["method"],
                    "param": lab_lib.ENDPOINTS[endpoint]["param"], "technique": technique,
                    "category": cat, "tamper": tamper, "set": set_name, "batch": batch,
                    "label": label, "returncode": rc, "injectable": inj,
                    "timed_out": timed_out, "duration_s": f"{time.time()-t0:.1f}",
                    "output_dir": out_dir})
                print(f"{args.config} {endpoint:<8} tech={technique} tamper={tamper:<12} "
                      f"-> injectable={inj} ({time.time()-t0:.0f}s)")
    verb = "would run" if args.dry_run else "ran"
    print(f"\n{args.config} set={args.set}: {verb} {total} sqlmap runs"
          + ("" if args.dry_run else f", {injectable} reported injectable"))


if __name__ == "__main__":
    main()
