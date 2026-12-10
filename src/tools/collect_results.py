#!/usr/bin/env python3
"""Results collector (bridge from Phase 5 to Phase 6).

Reads the raw logs produced during the experiment and writes consolidated, labelled CSVs into
results/. It splits the X-Lab-Label of every request into columns so that Phase 6 can build the
confusion matrices directly. It computes no metrics itself.

Inputs (mounted read-only in the tools container):
    /lab/logs/app/requests-*.csv        per-service request logs (detector decision per request)
    /lab/logs/waf/audit.log             ModSecurity/CRS JSON audit log (C2 detection)
    /lab/results/runs.csv               the sqlmap run manifest (from attack_traffic.py)
Outputs:
    /lab/results/requests_all.csv       every request, label split into columns
    /lab/results/waf_all.csv            every WAF audit entry, label + whether a rule matched

Run: docker compose exec tools python tools/collect_results.py
"""
from __future__ import annotations

import csv
import glob
import json
import os

import lab_lib

APP_LOGS = "/lab/logs/app/requests-*.csv"
WAF_LOG = "/lab/logs/waf/audit.log"
OUT_REQUESTS = "/lab/results/requests_all.csv"
OUT_WAF = "/lab/results/waf_all.csv"

LABEL_COLS = ["role", "config", "endpoint", "technique", "category", "tamper", "set", "repeat", "batch", "kind", "param"]


def collect_requests():
    rows, fields = [], None
    for path in sorted(glob.glob(APP_LOGS)):
        if ".old-" in path:
            continue
        with open(path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            fields = reader.fieldnames
            for row in reader:
                lbl = lab_lib.parse_label(row.get("lab_label", ""))
                row["source_log"] = os.path.basename(path)
                for c in LABEL_COLS:
                    row["lbl_" + c] = lbl.get(c, "")
                rows.append(row)
    if not rows:
        print("no app request logs found (did the experiment run?)")
        return
    out_fields = (fields or []) + ["source_log"] + ["lbl_" + c for c in LABEL_COLS]
    os.makedirs(os.path.dirname(OUT_REQUESTS), exist_ok=True)
    with open(OUT_REQUESTS, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=out_fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {OUT_REQUESTS}: {len(rows)} requests")


def collect_waf():
    if not os.path.exists(WAF_LOG):
        print(f"no WAF audit log at {WAF_LOG} (C2 not run yet) - skipping")
        return
    out = []
    with open(WAF_LOG, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                tx = json.loads(line).get("transaction", {})
            except json.JSONDecodeError:
                continue
            req = tx.get("request", {})
            headers = {k.lower(): v for k, v in (req.get("headers", {}) or {}).items()}
            lbl = lab_lib.parse_label(headers.get("x-lab-label", ""))
            msgs = tx.get("messages", []) or []
            rule_ids = []
            for m in msgs:
                rid = (m.get("details", {}) or {}).get("ruleId")
                if rid:
                    rule_ids.append(str(rid))
            summary = (tx.get("producer", {}) or {})
            out.append({
                "time": tx.get("time_stamp", ""),
                "uri": req.get("uri", ""),
                "method": req.get("method", ""),
                "matched": "yes" if msgs else "no",
                "n_rules": len(msgs),
                "rule_ids": ";".join(rule_ids[:20]),
                "x_request_id": headers.get("x-request-id", ""),
                **{"lbl_" + c: lbl.get(c, "") for c in LABEL_COLS},
            })
    if not out:
        print("WAF audit log present but no parseable entries")
        return
    os.makedirs(os.path.dirname(OUT_WAF), exist_ok=True)
    with open(OUT_WAF, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        w.writeheader()
        w.writerows(out)
    print(f"wrote {OUT_WAF}: {len(out)} WAF audit entries")


def main():
    collect_requests()
    collect_waf()
    if os.path.exists("/lab/results/runs.csv"):
        with open("/lab/results/runs.csv", encoding="utf-8") as f:
            n = sum(1 for _ in f) - 1
        print(f"sqlmap run manifest: results/runs.csv ({n} runs)")
    print("done. Next: Phase 6 analysis on results/requests_all.csv + results/waf_all.csv + results/runs.csv")


if __name__ == "__main__":
    main()
