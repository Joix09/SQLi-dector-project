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

## Quick start

Requirements: Docker Desktop (or Docker Engine) with Compose v2. Internet access is needed only once,
to pull and build the images.

```bash
cd src
./scripts/prepare.sh            # creates .env and the log folders
docker compose build            # builds the app (runs the unit tests) and the tools image
docker compose up -d            # starts db, app-vulnerable, app-secure, waf, tools
./scripts/smoke-test.sh         # checks every target; expect "all checks passed"
./scripts/detector-check.sh     # checks the detector on C1 and C4; expect "all checks passed"
./scripts/record-versions.sh    # writes doc/lab-notebook/versions.md
```

On Windows, run the scripts from Git Bash or WSL.

Useful commands:

```bash
docker compose ps                               # status
docker compose logs -f app-vulnerable           # app logs
./scripts/reset-db.sh                           # reset both databases to the seed data
docker compose exec tools sqlmap --version      # tools run inside the isolated network
docker compose down                             # stop (databases are discarded)
```

Switching the WAF to blocking mode or paranoia level 2: edit `MODSEC_RULE_ENGINE=On` or
`CRS_PARANOIA=2` in `src/.env`, then `docker compose up -d waf`.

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

## Repository layout (mirrors the VU submission archive)

```
README.md        this file
doc/             paper (PDF + DOCX/TEX + figures), lab notebook, ethics paragraph
bin/             (later) built prototype + run instructions
src/
  docker-compose.yml, compose.debug.yml, .env.example
  target-app/    Spring Boot shop (vulnerable + secure builds), Dockerfile, unit tests
  db/            schema, seed data, init script
  tools/         tools image (sqlmap), smoke test, detector check; later traffic generators
  scripts/       prepare, reset-db, smoke-test, detector-check, record-versions
```

## Project phases

- [x] Phase 3 – lab
- [x] Phase 4 – signature-based detector (servlet filter, rule set v1, unit tests)
- [ ] Phase 5 – traffic generation and experiment runs
- [ ] Phase 6 – analysis
