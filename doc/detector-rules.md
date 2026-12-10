# Signature-based detector – rule documentation

The detector (`src/target-app/src/main/java/lab/sqli/shop/detector/`) is a servlet filter that
normalizes every input and matches it against a versioned rule set. Every rule is grounded in an
attack class from the literature chapter (paper, Section 1.3) – this file is the documentation the
paper refers to in Section 2.4.3 and Table 5.

## Coverage of the attack classes

| Attack class (roadmap) | Rule |
|---|---|
| Tautologies | R1 |
| Comment injection | R2 |
| UNION-based | R3 |
| Stacked (piggy-backed) queries | R4 |
| Time-based blind | R5 |
| Error-based | R6 |
| Boolean-based blind | R7 |
| (extra) Schema enumeration – attacker intent "determining the schema" | R8 |

## Rule set v1

File: `src/target-app/src/main/resources/detector/rules-v1.tsv`. The regexes are identical to
Table 5 of the paper.

| ID | Attack class (taxonomy, paper Table 1) | sqlmap technique | Signature (regex on normalized input) | Example caught |
|---|---|---|---|---|
| R1 | tautology | B (with string context) | `'\s*(or\|and)\s+['"]?\w+['"]?\s*=\s*['"]?\w+` | `admin' or '1'='1` |
| R2 | comment injection | all (payload terminator) | `['"]\s*(--\|#\|/\*)` | `admin' --` |
| R3 | union query | U | `\bunion\b(\s+all)?\s+select\b` | `-1 union select null,...` |
| R4 | piggy-backed / stacked queries | S | `;\s*(select\|insert\|update\|delete\|drop\|create\|alter\|copy)\b` | `1; drop table users` |
| R5 | inference (time-based) | T | `\b(pg_sleep\|sleep\|benchmark)\s*\(\|waitfor\s+delay` | `1 and pg_sleep(5) is null` |
| R6 | illegal / logically incorrect queries (error-based) | E | `\b(cast\|convert)\s*\(.*\bas\b\|\b(extractvalue\|updatexml)\s*\(` | `1 and 1=cast(version() as int)` |
| R7 | inference (boolean-based) | B | `\b(and\|or)\s+\(?\s*\d+\s*[=<>]\s*\d+` | `1 and 4567=4567` |
| R8 | schema enumeration | enumeration after any technique | `\b(information_schema\|pg_catalog\|pg_tables)\b` | `... from information_schema.tables` |

### Why each rule exists

**R1 – tautology.** Closes a string literal and adds an always-true comparison (e.g. ' or '1'='1) to make the WHERE clause match every row; classic authentication bypass. *Based on:* Halfond et al. 2006 [14] (tautologies); OWASP CRS REQUEST-942 (SQLi tautology detection).

**R2 – comment injection.** Closes a string literal and starts a comment so the rest of the original query (e.g. the password check) is ignored, as in admin' --. *Based on:* Clarke 2012 [9]; Halfond et al. 2006 [14]; OWASP CRS REQUEST-942 (comment sequences).

**R3 – union query.** Appends a second SELECT with UNION so the attacker's query result is returned with the normal result (data extraction). *Based on:* Halfond et al. 2006 [14] (union query); sqlmap technique U [10]; OWASP CRS REQUEST-942.

**R4 – piggy-backed / stacked queries.** A semicolon followed by a new SQL statement: a second query is piggy-backed on the original one. *Based on:* Halfond et al. 2006 [14] (piggy-backed queries); sqlmap technique S [10].

**R5 – inference (time-based).** Calls a delay function so the attacker can infer true/false from the response time (time-based blind). *Based on:* Halfond et al. 2006 [14] (inference/timing); sqlmap technique T [10].

**R6 – illegal / logically incorrect queries (error-based).** Forces a type-conversion or XML error whose message leaks data (e.g. cast(version() as int)). *Based on:* Halfond et al. 2006 [14] (illegal/logically incorrect queries); sqlmap technique E [10].

**R7 – inference (boolean-based).** Numeric true/false probe (e.g. and 1=1 vs and 1=2) used to infer data from differences in the page (boolean-based blind). *Based on:* Halfond et al. 2006 [14] (inference); sqlmap technique B [10].

**R8 – schema enumeration.** References to system catalogues, used to discover table and column names before extracting data. *Based on:* Halfond et al. 2006 [14] (attacker intent: determining the database schema); OWASP CRS REQUEST-942.

## Normalization (applied before every rule)

1. Percent-decode repeatedly (max. 3 rounds) – undoes double/triple URL encoding.
2. Replace control characters (null bytes) with a space.
3. Lower-case.
4. Keep the content of MySQL executable comments `/*!50000 ... */`.
5. Replace other inline comments `/* ... */` with a space.
6. Collapse whitespace and trim.

This mirrors the CRS transformation functions `t:urlDecodeUni, t:lowercase, t:replaceComments,
t:compressWhitespace` (OWASP CRS [16]) and handles the sqlmap tamper scripts `space2comment`,
`randomcase`, `charencode`/double encoding and whitespace tricks.

## What is inspected

Request path (catches path variables such as `/reviews/{id}/author-stats`), every parameter name and
value (query string and form body), cookies, and the headers `User-Agent`, `Referer`,
`X-Forwarded-For`. The experiment labels `X-Lab-Label` and `X-Request-Id` are **never** inspected.

## Modes

| Mode | Behaviour | Used for |
|---|---|---|
| `log` (default) | records `detector_decision=alert` and the rule IDs in the request log; request continues | detection measurements (RQ1–RQ3) – the attacker sees no difference |
| `block` | returns HTTP 403 `{"error":"Request blocked"}` (no rule ID revealed) | attack success with blocking (RQ4) |

Switch with `DETECTOR_MODE=log|block` in `src/.env`, then `docker compose up -d app-vulnerable-detector app-secure-detector`.

## Known limits of v1 (unit-tested, targets for tuning)

| Input | Result in v1 | Why | Possible v2 change |
|---|---|---|---|
| `x') or ('1'='1` (login password field, inside `md5('...')`) | **missed** | R1 expects `or` right after the quote; here a `)` comes first | allow `\)*` between the quote and `or`/`and` |
| `1 and 5 not between 0 and 4` (tamper `between`) | **missed** | R7 only knows `= < >` | add `between`/`like` to R7 |
| `1 and 1234=(select 1234)` | **missed** | R7 needs a number on the right side | allow a sub-query `\(\s*select` |
| `un/**/ion select` (keyword fragmentation) | **missed** | comments become a space, so "un ion" | also test a version with comments removed without a space |
| `1 or true` | **missed** | boolean literal, not a comparison | add `(and|or)\s+(true|false)\b` |
| `Great lamp; select the bigger one` (benign review) | **false positive** (R4) | semicolon + SQL keyword in normal text | require a statement shape after `;` (e.g. `select ... from`) |

Every change must be checked against the benign set: tightening a rule can fix a false positive but
create a miss, and the other way round (Appelt et al. [4]; Axelsson [6]).

## How to make v2 (tuning procedure)

1. Run the **tuning set** only (Phase 5) and list misses and false positives per rule.
2. Copy `rules-v1.tsv` to `rules-v2.tsv` and change it. **Never edit v1** after it was used for measurements.
3. Move the cases that v2 now handles from `knownGapsOfV1` / `knownFalsePositiveOfV1` into the normal
   tests (add a `SignatureDetectorV2Test`), and run `docker compose build app-vulnerable`.
4. Set `DETECTOR_RULES=v2` in `src/.env`, `docker compose up -d app-vulnerable-detector app-secure-detector`.
5. Record the change in the changelog below and in the lab notebook. Evaluate on the **test set**.

## Changelog

| Version | Date | Change |
|---|---|---|
| v1 | 2026-12-10 | Initial rule set R1–R8 from the literature (paper Table 5). |

## Note for Phase 5 (fair comparison with ModSecurity/CRS)

sqlmap's default User-Agent contains "sqlmap", which CRS can flag as a scanner regardless of the
payload. My detector does not look at tool names. To compare payload detection fairly, run sqlmap
with `--random-agent` (or a fixed browser User-Agent) in every configuration.
