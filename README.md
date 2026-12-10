# SQLi-detector-project

**Analysis and Automated Detection of SQL Injection Vulnerabilities: Signature-Based Detection versus Input Validation**
Semester project, Vilnius University, Faculty of Mathematics and Informatics (Erasmus exchange, 2026).
Author: Josh Daniel P. Arbiol. Supervisor: Eduardas Kutka.

This repository contains the isolated, reproducible lab used for the experiment in the paper:
a deliberately vulnerable web shop, a secure build of the same shop, a ModSecurity + OWASP CRS
baseline, and the tools container used to generate traffic.

> **Ethics / safety.** The vulnerable build is insecure on purpose. It only runs on an internal
> Docker network without internet access and without published ports. Attack tools are only ever
> pointed at containers of this lab. See [`doc/ethics.md`](doc/ethics.md).

---

## Lab architecture

```
                     Docker network "labnet"  (internal: no internet, no published ports)
 ┌──────────────────────────────────────────────────────────────────────────────────────────┐
 │                                                                                          │
 │  tools (sqlmap, Python) ──┬──────────────────────────► app-vulnerable :8080 ──┐          │
 │                           │                             (profile vulnerable)  │          │
 │                           ├──► waf :8080 ─────────────► app-vulnerable        ├──► db    │
 │                           │    (ModSecurity + CRS)                            │  (Postgres 16:
 │                           └──────────────────────────► app-secure :8080 ──────┘  shop_vuln,
 │                                                         (profile secure)          shop_secure)
 │  logs/app  requests-*.csv   logs/waf  audit.log   logs/db  postgresql.csv                │
 └──────────────────────────────────────────────────────────────────────────────────────────┘
```

| Service | Role in the experiment | Config ID (paper, Table 6) |
|---|---|---|
| `app-vulnerable` | Shop with string-concatenated queries | C0 |
| `waf` | ModSecurity + OWASP CRS in front of `app-vulnerable` | C2 |
| `app-vulnerable-detector` | Vulnerable build + signature-based detector | C1 |
| `app-secure` | Same shop with parameterized queries + allow-list validation | C3 |
| `app-secure-detector` | Secure build + signature-based detector (defence in depth) | C4 |
| `db` | PostgreSQL 16, two identical databases, fresh on every `up` (tmpfs) | – |
| `tools` | sqlmap and the traffic scripts | – |
| `dvwa` | Optional second, well-known target (`--profile dvwa`) | – |

## Target application (`src/target-app`)

One Spring Boot 3.5 / Java 21 code base, two builds selected by Spring profile. The controller and
the data are identical; only the repository class differs, so **query construction is the only
variable** between the builds.

| Endpoint | Injection context | Vulnerable build | Secure build |
|---|---|---|---|
| `POST /login` (`username`, `password`) | string, two parameters | `... WHERE username = '<u>' AND password_hash = md5('<p>')` | `?` parameters + username allow-list |
| `GET /products?id=` | numeric | `... WHERE id = <id>` | `?` + digits-only check |
| `GET /search?q=` | string inside LIKE | `... WHERE name ILIKE '%<q>%'` | `?` + LIKE wildcard escaping + length limit |
| `GET /products?sort=` | ORDER BY identifier | `... ORDER BY <sort>` | fixed allow-list of sort keys |
| `POST /reviews` → `GET /reviews/{id}/author-stats` | second-order | stored author reused in a concatenated query | stored value also bound as `?` |
| `GET /reviews?productId=` | – (parameterized in both) | | |
| `GET /health` | – | returns `{"build": "vulnerable"}` | returns `{"build": "secure"}` |

Other design choices:

* **Error messages:** the vulnerable build returns the database error text (common misconfiguration
  that enables error-based injection); the secure build returns a generic message.
* **Least privilege in both builds:** the app user `shop_app` can only `SELECT/INSERT/UPDATE`, so
  stacked `DROP TABLE` fails in both builds. This is identical for both builds and does not affect the comparison.
* **Request log:** every request is written to `logs/app/requests-<build>.csv` with a UTC timestamp,
  request ID, parameters, status code and processing time in ms (for latency). The `X-Lab-Label`
  header sent by the traffic scripts is logged as ground truth; the detector must never read it.
* **Statement log:** PostgreSQL logs every executed statement to `logs/db/postgresql.csv`, used to
  verify whether an injected query really reached the database (attack success vs. detection).
* **Fake data only:** `src/db/sql/seed.sql` (users, 20 products, reviews, a fake `payment_cards` table
  as the data-extraction target).

## Signature-based detector (Phase 4)

A servlet filter in the app (`lab.sqli.shop.detector`) normalizes every input (decoding, lower case,
comments, whitespace) and matches it against a **versioned rule set** (`rules-v1.tsv`, rules R1–R8,
each mapped to an attack class from the literature). It runs in `log` mode (alert only) or `block`
mode (HTTP 403). The decision and the matching rule IDs are written to the request log
(`detector_decision`, `detector_rules`). Full rule documentation, known gaps and the tuning procedure:
[`doc/detector-rules.md`](doc/detector-rules.md).

| Setting (`src/.env`) | Values | Effect |
|---|---|---|
| `DETECTOR_MODE` | `log` (default) / `block` | alert only / return 403 |
| `DETECTOR_RULES` | `v1` (default), later `v2`, ... | which rule set file is loaded |

`GET /health` shows the running configuration, e.g. `{"build":"vulnerable","detector":"log","rules":"v1"}`.

## Running the experiment

End-to-end procedure to reproduce the measurement from a fresh clone. The full design (test matrix,
labelling, fairness notes) is in [`doc/experiment-plan.md`](doc/experiment-plan.md).

### 1. Requirements

* **Docker Desktop** (or Docker **Engine**) with **Compose v2** (the `docker compose` subcommand, not
  the old `docker-compose`).
* **Internet access only once**, to pull the base images and build the app and tools images. The lab
  network itself is `internal` (no internet, no published ports) once everything is built.
* **A few GB of free RAM**: the stack runs five Spring Boot containers plus PostgreSQL and the
  ModSecurity/CRS WAF at the same time.
* **On Windows, run every script from Git Bash or WSL.** The scripts are bash and set
  `MSYS_NO_PATHCONV=1` so Git Bash does not rewrite container paths.

### 2. One-time setup

```bash
cd src
./scripts/prepare.sh            # creates .env (from .env.example) and the logs/ + results/ folders
docker compose build            # builds the app image (runs the 31 unit tests) and the tools image
docker compose up -d            # db, app-vulnerable, app-vulnerable-detector, waf,
                                #   app-secure, app-secure-detector, tools
./scripts/record-versions.sh    # writes doc/lab-notebook/versions.md (exact image + tool versions)
```

**Pin the WAF image for reproducibility.** The first pull of `owasp/modsecurity-crs:nginx-alpine`
gives whatever tag is current. `record-versions.sh` resolves and prints the exact digest it used, in
the **ModSecurity/CRS image** row of its output (and of `doc/lab-notebook/versions.md`), e.g.
`owasp/modsecurity-crs@sha256:…`. Copy that into `src/.env` as
`CRS_IMAGE=owasp/modsecurity-crs@sha256:…` and re-up the WAF (`docker compose up -d waf`) so every
later run uses the same build.

### 3. Verify the lab before measuring

```bash
./scripts/smoke-test.sh         # every target behaves as expected; expect "all checks passed"
./scripts/detector-check.sh     # detector fires the right rules on C1 and C4; expect "all checks passed"
```

If either script does not end with `RESULT: all checks passed`, fix the lab before collecting any
numbers: the comparison is only meaningful once the vulnerable builds are actually exploitable and the
detector matches as designed.

### 4. The five configurations

Each configuration is one lab service. Every request is labelled with its `config=`, so builds that
share a database and a log file (C0 and C2) stay unambiguous (paper, Table 6).

| Config | Service | What it is | Detection source | Request log |
|---|---|---|---|---|
| **C0** | `app-vulnerable` | vulnerable, no protection (baseline) | – (shows the attacks work) | `logs/app/requests-vulnerable.csv` |
| **C1** | `app-vulnerable-detector` | vulnerable + signature detector | app log: `detector_decision`, `detector_rules` | `logs/app/requests-vulnerable-detector.csv` |
| **C2** | `waf` | vulnerable + ModSecurity/CRS (reverse proxy to `app-vulnerable`) | WAF audit log → `results/waf_all.csv` | `logs/app/requests-vulnerable.csv` (shared with C0) |
| **C3** | `app-secure` | secure: parameterized queries + allow-list validation | – (prevention) | `logs/app/requests-secure.csv` |
| **C4** | `app-secure-detector` | secure + signature detector (defence in depth) | app log: `detector_decision`, `detector_rules` | `logs/app/requests-secure-detector.csv` |

The WAF writes its JSON audit log to `logs/waf/audit.log`; PostgreSQL logs every statement to
`logs/db/postgresql.csv`, used to confirm whether an injected query actually reached the database.

### 5. Running the experiment, quick to full

```bash
./scripts/run-experiment.sh 1 "base"              # sanity check: Category A, 1 repeat
./scripts/run-experiment.sh 1 "base tuning"       # tuning set, to build detector rules-v2
./scripts/run-experiment.sh                       # full default: 3 repeats, "base test", C0–C4
```

`run-experiment.sh` takes three positional arguments, all optional:

| Position | Argument | Default | Meaning |
|---|---|---|---|
| 1 | `REPEATS` | `3` | how many times the whole matrix is repeated (gives the latency variance) |
| 2 | `SETS` | `"base test"` | which traffic sets: `base` = Category A (no tamper); `tuning` / `test` = Category B evasion, with **different** tamper scripts each |
| 3 | `CONFIGS` | `"C0 C1 C2 C3 C4"` | which configurations to run |

Before each run the script resets both databases to the seed data, sends labelled benign traffic,
then the sqlmap matrix (one run per technique B/E/U/S/T/Q). `base` is 4 endpoints × 6 techniques =
**24 runs**; `test` is product + search × 6 techniques × 3 test tampers = **36 runs**. So the full
default is `(24 + 36) × 5 configs × 3 repeats ≈ 900 sqlmap runs` — at the 180 s per-run timeout, an
**overnight job**. Evasion is limited to two endpoints by default to keep the runtime sane; append
`--evasion-endpoints all` (passed through to `attack_traffic.py`) for the complete evasion matrix.

**Detector / WAF modes.** Detection is measured in *log* mode: the attacker sees no difference, so the
tool behaves identically with and without the defence. For the blocking / attack-success runs, switch
the defences on and re-up the affected services:

```bash
# detector blocking (C1, C4): in src/.env set DETECTOR_MODE=block, then
docker compose up -d app-vulnerable-detector app-secure-detector

# WAF blocking (C2): in src/.env set MODSEC_RULE_ENGINE=On, then
docker compose up -d waf
```

Set them back (`DETECTOR_MODE=log`, `MODSEC_RULE_ENGINE=DetectionOnly`) and re-up the same services
for the detection runs. The CRS paranoia level is `CRS_PARANOIA` in the same file (default `1`).

### 6. Where the data lands

At the end of a run, `collect_results.py` consolidates the raw logs into three labelled CSVs — the
input to Phase 6:

| File | One row per | Committed? |
|---|---|---|
| `results/runs.csv` | sqlmap run (config × endpoint × technique × tamper × repeat, with `injectable`) | yes |
| `results/requests_all.csv` | HTTP request, with the detector decision and the label split into `lbl_*` columns | yes |
| `results/waf_all.csv` | ModSecurity/CRS audit entry, with the label and which rules matched | yes |
| `results/raw/…` | raw sqlmap output per run | no — git-ignored, regenerable |
| `logs/…` | raw app / WAF / DB logs | no — git-ignored, regenerable |

Phase 6 computes the confusion matrices and metrics from the three committed CSVs. To rebuild them
from logs that already exist (without re-sending traffic), run `./scripts/collect-results.sh`.

### 7. Reproduce from scratch (quick reference)

```bash
git clone https://github.com/Joix09/SQLi-dector-project.git && cd SQLi-dector-project/src
./scripts/prepare.sh                  # .env + logs/ and results/ folders
docker compose build                  # app (+ unit tests) and tools images
docker compose up -d                  # bring up the whole lab
./scripts/record-versions.sh          # record versions; pin CRS_IMAGE in .env, then: docker compose up -d waf
./scripts/smoke-test.sh               # expect "all checks passed"
./scripts/detector-check.sh           # expect "all checks passed"
./scripts/run-experiment.sh 1 "base"  # sanity check first
./scripts/run-experiment.sh           # full run (overnight) -> results/*.csv
```

Housekeeping while iterating:

```bash
docker compose ps                               # service status
docker compose logs -f app-vulnerable           # follow a service's logs
./scripts/reset-db.sh                           # reset both databases to the seed data
docker compose exec tools sqlmap --version      # tools only ever run inside the isolated network
docker compose down                             # stop (the tmpfs databases are discarded)
```


### 8. Safety

The vulnerable build and every attack stay on the `internal` Docker network with no published ports;
the tools container only ever targets the lab's own containers (enforced by
`lab_lib.assert_lab_target`). See [`doc/ethics.md`](doc/ethics.md).

## Manual testing with a browser or Burp Suite (optional)

Measured runs always happen inside the isolated network. For exploring the app by hand, start the
debug override, which publishes the targets on **127.0.0.1 only**:

```bash
docker compose -f docker-compose.yml -f compose.debug.yml up -d
```

| Target | URL |
|---|---|
| vulnerable build | http://127.0.0.1:8081 |
| secure build | http://127.0.0.1:8082 |
| WAF → vulnerable | http://127.0.0.1:8083 |
| vulnerable + detector | http://127.0.0.1:8084 |
| secure + detector | http://127.0.0.1:8085 |

Burp Suite: keep Burp's proxy listener on its default `127.0.0.1:8080` (no clash with the ports
above), open Burp's built-in browser and browse to one of the URLs. Useful for:

* seeing exactly how each build responds to a request (Repeater), e.g. compare `id=1'` on 8081 vs 8082;
* saving a request to a file (right click → *Copy to file*) so that sqlmap can replay it with `-r`;
* inspecting what the WAF blocks or lets through on 8083.

Switch back to the normal compose file (`docker compose up -d`) before measured runs, because the
debug network gives the containers outbound access.


## Summary of ommands ran for each phases

One-time setup 
```bash
cd src
./scripts/prepare.sh          # creates .env and the log folders
docker compose build          # builds the app (runs the unit tests) and the tools image
docker compose up -d          # starts all containers
./scripts/record-versions.sh  # writes doc/lab-notebook/versions.md
```
Phase 3 (verify the lab)

```bash
./scripts/smoke-test.sh       # expect "RESULT: all checks passed"
./scripts/reset-db.sh         # reset both databases to the seed data (use between runs)
```
Phase 4 (verify the detector)

```bash
./scripts/detector-check.sh   # expect "all checks passed" (log mode)

# block mode: edit src/.env -> DETECTOR_MODE=block, then
docker compose up -d app-vulnerable-detector app-secure-detector
./scripts/detector-check.sh   # malicious cases now return 403
# switch back: set DETECTOR_MODE=log in .env, then re-run the up -d line above
```
Phase 5 (run the experiment)

```bash
./scripts/run-experiment.sh 1 "base"          # quick sanity check: 1 repeat, Category A only
./scripts/run-experiment.sh                    # full default: 3 repeats, "base test", C0-C4 (~overnight)

# the three arguments are: REPEATS, SETS, CONFIGS
./scripts/run-experiment.sh 1 "base tuning"   # when tuning the detector for rules-v2
./scripts/run-experiment.sh 3 "base tuning test" "C0 C1 C2 C3 C4"   # everything

./scripts/collect-results.sh                   # re-merge logs into results/ CSVs (if needed)
```
Check the Phase 5 output

```bash
docker compose exec -T tools sh -c 'wc -l /lab/results/runs.csv'
# in results/runs.csv: C0, C1, C2 should have many injectable=yes; C3, C4 almost none
```
View the web app in a browser / Burp (optional)

```bash
docker compose -f docker-compose.yml -f compose.debug.yml up -d
# 8081 vulnerable, 8082 secure, 8083 WAF, 8084 vulnerable+detector, 8085 secure+detector
docker compose up -d           # switch back to the isolated setup before any measured run
```
Stop the lab

```bash
docker compose down            # stops everything (databases are discarded)
```


## Repository layout (mirrors the VU submission archive)

```
README.md        this file
doc/             paper (PDF + DOCX/TEX + figures), lab notebook, ethics paragraph
bin/             (later) built prototype + run instructions
src/
  docker-compose.yml, compose.debug.yml, .env.example
  target-app/    Spring Boot shop (vulnerable + secure builds), Dockerfile, unit tests
  db/            schema, seed data, init script
  tools/         sqlmap image, smoke test, detector check, traffic generators + collector
  scripts/       prepare, reset-db, smoke-test, detector-check, run-experiment, collect-results, record-versions
  results/       labelled experiment output (CSV)
```

