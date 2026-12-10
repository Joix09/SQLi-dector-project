# Phase 3: lab built

## Goal
Isolated, reproducible lab with a vulnerable and a secure build of the same target app.

## What I did
- Designed the target app: Spring Boot shop with 5 injection contexts (login, numeric id, LIKE search,
  ORDER BY, second-order review author). Vulnerable and secure builds selected by Spring profile.
- Docker Compose lab on an internal network: db, app-vulnerable, app-secure, waf (ModSecurity + CRS), tools.
- Request log (CSV, UTC timestamps, latency) and PostgreSQL statement log.

## Decisions and why
- One code base, two profiles -> query construction is the only difference between the builds.
- Same least-privilege DB user in both builds -> privilege does not influence the comparison.
- tmpfs database -> every run starts from the same seed data.
- WAF starts in DetectionOnly mode, matching the log-only measurement mode of the detector.

## Results / observations
- (fill in) output of ./scripts/smoke-test.sh
- (fill in) versions.md recorded

## Problems and fixes
- **Form parameters decoded as ISO-8859-1.** The smoke test stored the review author "Seán O'Brien" as
  "SeÃ¡n O'Brien" in the vulnerable build. The secure build returned 400 because `InputValidator.authorName`
  rejected the mojibake character "¡". Cause: `RequestLoggingFilter` had `@Order(HIGHEST_PRECEDENCE)` and called
  `getParameterMap()` before Spring Boot's `CharacterEncodingFilter` ran. Tomcat therefore parsed the body with
  the servlet default (ISO-8859-1) and kept that encoding. Fix: the filter sets UTF-8 if no encoding is set, and
  its order is now `HIGHEST_PRECEDENCE + 10`, so it runs after `CharacterEncodingFilter`. The detector filter must
  use a later order (e.g. `+ 20`). I also set `server.servlet.encoding` (charset UTF-8, force true) in
  `application.yml`. The validator is unchanged: names with apostrophes and accents stay allowed.
- **Scripts broke in Git Bash (Windows).** `reset-db.sh` failed with
  `C:/Program Files/Git/docker-entrypoint-initdb.d/01-init.sh: No such file or directory`. Cause: MSYS
  rewrites arguments that look like Unix paths before passing them to `docker.exe`. Fix: every script in
  `src/scripts/` now runs `export MSYS_NO_PATHCONV=1` right after `set ... pipefail`. This has no effect on
  Linux/macOS.
- After the fixes, `reset-db.sh` runs and `smoke-test.sh` gives "RESULT: all checks passed". All three targets
  now store "Seán O'Brien" correctly.

