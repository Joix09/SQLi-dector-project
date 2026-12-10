#!/usr/bin/env python3
"""Benign traffic generator (Phase 5, paper Section 2.5.2).

Sends realistic legitimate requests plus "tricky but harmless" ones (O'Brien, "select a size",
a review containing a semicolon, ...). Every request carries an X-Lab-Label marking it benign,
so the false-positive rate can be measured. These are ordinary requests, not attacks.

Run inside the tools container, e.g.:
    docker compose exec tools python tools/benign_traffic.py --config C1 --repeat 1
"""
from __future__ import annotations

import argparse
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

import lab_lib


def send(target, method, path, params, label):
    url = target + path
    data = None
    if method == "GET":
        url += "?" + urllib.parse.urlencode(params)
    else:
        data = urllib.parse.urlencode(params).encode()
    req = urllib.request.Request(url, data=data, method=method, headers={
        "X-Lab-Label": label,
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    })
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, TimeoutError) as e:
        return f"ERR {e}"


def iter_requests():
    """Yields (endpoint, method, path, params, kind, detail)."""
    N, T = lab_lib.BENIGN_NORMAL, lab_lib.BENIGN_TRICKY
    for p in N["product"]:   yield "product", "GET",  "/products", p, "normal", "id"
    for p in N["search"]:    yield "search",  "GET",  "/search",   p, "normal", "term"
    for p in N["sort"]:      yield "sort",    "GET",  "/products", p, "normal", "sort"
    for p in N["login"]:     yield "login",   "POST", "/login",    p, "normal", "login"
    for p in N["reviews"]:   yield "reviews", "GET",  "/reviews",  p, "normal", "reviews"
    for p in T["search"]:    yield "search",  "GET",  "/search",   p, "tricky", p["q"][:20]
    for p in T["login"]:     yield "login",   "POST", "/login",    p, "tricky", p["username"]
    for p in T["newreview"]: yield "newreview","POST","/reviews",  p, "tricky", p["author"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True, choices=list(lab_lib.CONFIGS))
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--rounds", type=int, default=2, help="how many times to loop the benign set")
    ap.add_argument("--delay", type=float, default=0.0)
    args = ap.parse_args()

    target = lab_lib.assert_lab_target(lab_lib.CONFIGS[args.config]["target"])
    batch = uuid.uuid4().hex[:8]
    sent = 0
    for _ in range(args.rounds):
        for endpoint, method, path, params, kind, detail in iter_requests():
            label = lab_lib.build_label(role="benign", config=args.config, endpoint=endpoint,
                                        kind=kind, repeat=args.repeat, batch=batch)
            send(target, method, path, params, label)
            sent += 1
            if args.delay:
                time.sleep(args.delay)
    print(f"benign: sent {sent} requests to {args.config} ({target}) batch={batch}")


if __name__ == "__main__":
    main()
