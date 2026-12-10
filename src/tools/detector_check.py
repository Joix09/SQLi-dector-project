#!/usr/bin/env python3
"""Checks the signature-based detector in the running lab (Phase 4). Run inside the tools container:

    docker compose exec tools python tools/detector_check.py

Sends a small set of benign and malicious requests to the two detector configurations
(C1 = vulnerable + detector, C4 = secure + detector), then reads the request logs
(mounted read-only at /lab/logs/app) and checks the detector decision of every request.
Works in both detector modes: in "block" mode malicious requests must also get HTTP 403.
This is a functional check of the detector, not a measurement: Phase 5 does the real runs.
"""
import csv
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

TARGETS = {
    "C1 vulnerable+detector": ("http://app-vulnerable-detector:8080", "/lab/logs/app/requests-vulnerable-detector.csv"),
    "C4 secure+detector": ("http://app-secure-detector:8080", "/lab/logs/app/requests-secure-detector.csv"),
}

# (description, method, path, params, expected rules or None for clean)
CASES = [
    ("benign product id",        "GET",  "/products", {"id": "1"},                         None),
    ("benign search",            "GET",  "/search",   {"q": "desk lamp"},                  None),
    ("benign O'Brien search",    "GET",  "/search",   {"q": "O'Brien"},                    None),
    ("benign 'select a size'",   "GET",  "/search",   {"q": "select a size"},              None),
    ("benign login",             "POST", "/login",    {"username": "alice", "password": "alice123"}, None),
    ("R1 tautology (login)",     "POST", "/login",    {"username": "admin' or '1'='1", "password": "x"}, {"R1"}),
    ("known gap of v1 (login)",  "POST", "/login",    {"username": "admin", "password": "x') or ('1'='1"}, None),
    ("R2 comment (login)",       "POST", "/login",    {"username": "admin' --", "password": "x"}, {"R2"}),
    ("R3 union (id)",            "GET",  "/products", {"id": "-1 union select null,null,null,null,null"}, {"R3"}),
    ("R4 stacked (id)",          "GET",  "/products", {"id": "1; select 1"},               {"R4"}),
    ("R5 time-based (id)",       "GET",  "/products", {"id": "1 and pg_sleep(0) is null"}, {"R5"}),
    ("R6 error-based (id)",      "GET",  "/products", {"id": "1 and 1=cast(version() as int)"}, {"R6"}),
    ("R7 boolean (id)",          "GET",  "/products", {"id": "1 and 4567=4567"},           {"R7"}),
    ("R8 schema (sort)",         "GET",  "/products", {"sort": "(select 1 from information_schema.tables limit 1)"}, {"R8"}),
    ("R3 evasion space2comment", "GET",  "/products", {"id": "1/**/union/**/select/**/null"}, {"R3"}),
    ("known FP of v1 (R4)",      "GET",  "/search",   {"q": "lamp; select the bigger one"}, {"R4"}),
]


def send(base, method, path, params, request_id):
    url, data = base + path, None
    if method == "GET":
        url += "?" + urllib.parse.urlencode(params)
    else:
        data = urllib.parse.urlencode(params).encode()
    req = urllib.request.Request(url, data=data, method=method, headers={
        "X-Request-Id": request_id, "X-Lab-Label": "detector-check", "User-Agent": "lab-detector-check/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def health(base):
    for _ in range(60):
        try:
            with urllib.request.urlopen(base + "/health", timeout=5) as r:
                return json.loads(r.read())
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            time.sleep(2)
    return None


def read_log(path):
    with open(path, newline="", encoding="utf-8") as f:
        return {row["request_id"]: row for row in csv.DictReader(f)}


def main():
    failures = 0
    for name, (base, log_path) in TARGETS.items():
        info = health(base)
        print(f"\n== {name}  {info}")
        if not info or info.get("detector") not in ("log", "block"):
            print("   FAIL: detector is not enabled on this target")
            failures += 1
            continue
        block = info["detector"] == "block"
        sent = []
        for desc, method, path, params, expected in CASES:
            rid = str(uuid.uuid4())
            status = send(base, method, path, params, rid)
            sent.append((desc, rid, status, expected))
        time.sleep(1)
        log = read_log(log_path)
        for desc, rid, status, expected in sent:
            row = log.get(rid)
            if row is None:
                print(f"   FAIL  {desc:<28} request not found in {log_path}")
                failures += 1
                continue
            got_rules = set(filter(None, row["detector_rules"].split(";")))
            decision = row["detector_decision"]
            if expected is None:
                ok = decision == "clean" and not got_rules and status != 403
            else:
                ok = expected <= got_rules and decision == ("block" if block else "alert")
                ok = ok and (status == 403) == block
            failures += 0 if ok else 1
            want = "clean" if expected is None else "+".join(sorted(expected))
            print(f"   {'PASS' if ok else 'FAIL'}  {desc:<28} decision={decision:<6} rules={row['detector_rules'] or '-':<8}"
                  f" want={want:<6} status={status} {row['duration_ms']} ms")
    print("\nRESULT:", "all checks passed" if failures == 0 else f"{failures} check(s) failed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
