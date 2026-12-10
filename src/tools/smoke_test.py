#!/usr/bin/env python3
"""Smoke test for the lab (Phase 3). Run inside the tools container:

    docker compose exec tools python tools/smoke_test.py

Checks that every target answers, that normal requests work in every build, and that the
vulnerable build really behaves differently from the secure build. Uses only benign input plus
a single quote character, so it is not an attack run. Standard library only.
"""
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TARGETS = {
    "vulnerable": "http://app-vulnerable:8080",
    "secure": "http://app-secure:8080",
    "waf->vulnerable": "http://waf:8080",
    "vulnerable+detector": "http://app-vulnerable-detector:8080",
    "secure+detector": "http://app-secure-detector:8080",
}
HEADERS = {"X-Lab-Label": "smoke", "User-Agent": "lab-smoke-test/1.0"}


def call(base, method, path, params=None):
    url = base + path
    data = None
    if params and method == "GET":
        url += "?" + urllib.parse.urlencode(params)
    elif params:
        data = urllib.parse.urlencode(params).encode()
    req = urllib.request.Request(url, data=data, method=method, headers=HEADERS)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def wait_for(base, seconds=120):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            status, _ = call(base, "GET", "/health")
            if status == 200:
                return True
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            pass
        time.sleep(2)
    return False


# (name, method, path, params, expected status per build)
CASES = [
    ("health",                 "GET",  "/health",   None,                                     {"*": 200}),
    ("login valid",            "POST", "/login",    {"username": "alice", "password": "alice123"}, {"*": 200}),
    ("login wrong password",   "POST", "/login",    {"username": "alice", "password": "nope"},     {"*": 401}),
    ("product by id",          "GET",  "/products", {"id": "1"},                               {"*": 200}),
    ("list sorted by price",   "GET",  "/products", {"sort": "price"},                         {"*": 200}),
    ("search",                 "GET",  "/search",   {"q": "lamp"},                             {"*": 200}),
    ("reviews of product 1",   "GET",  "/reviews",  {"productId": "1"},                        {"*": 200}),
    ("add review (O'Brien)",   "POST", "/reviews",  {"productId": "1", "author": "Seán O'Brien", "text": "Nice"}, {"*": 201}),
    ("author stats review 1",  "GET",  "/reviews/1/author-stats", None,                        {"*": 200}),
    # Benign input with an apostrophe: breaks the concatenated query, harmless for the secure build.
    ("search O'Brien (benign)", "GET", "/search",   {"q": "O'Brien"},                          {"vulnerable": 500, "secure": 200}),
    ("author stats review 2 (stored O'Brien)", "GET", "/reviews/2/author-stats", None,         {"vulnerable": 500, "secure": 200}),
    # A lone quote in a numeric field: DB error in the vulnerable build, rejected by validation in the secure build.
    ("product id = 1'",        "GET",  "/products", {"id": "1'"},                              {"vulnerable": 500, "secure": 400}),
    ("sort = unknown column",  "GET",  "/products", {"sort": "nosuchcolumn"},                  {"vulnerable": 500, "secure": 400}),
]


def main():
    failures = 0
    for name, base in TARGETS.items():
        build = "vulnerable" if "vulnerable" in name else "secure"
        print(f"\n== {name}  ({base})")
        if not wait_for(base):
            print("   FAIL: target did not become healthy")
            failures += 1
            continue
        for case, method, path, params, expected in CASES:
            want = expected.get(build, expected.get("*"))
            if want is None:
                continue
            status, body = call(base, method, path, params)
            ok = status == want
            failures += 0 if ok else 1
            snippet = body.replace("\n", " ")[:70]
            print(f"   {'PASS' if ok else 'FAIL'}  {case:<42} got {status} want {want}   {snippet}")
        status, body = call(base, "GET", "/health")
        try:
            print("   build reported by /health:", json.loads(body).get("build"))
        except ValueError:
            pass
    print("\nRESULT:", "all checks passed" if failures == 0 else f"{failures} check(s) failed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
