# Evidence log

Only real, observed results go here. **Local** results (Compose on the developer laptop) are kept separate from **AWS** results. Store screenshots in `evidence/` after redacting account IDs, IPs, ALB hostnames, the RDS endpoint, emails and secrets. Raw drill output goes to `evidence/raw/`, which is git-ignored.

## Local: observed on 2026-12-18 (macOS Intel, Docker Desktop, Python 3.12, Node 24 in a container)

| Item | Command | Observed result |
|---|---|---|
| Offline unit + API tests | `make test` | **157 passed**, 13 deselected (the DB-marked tests) |
| Real PostgreSQL 17 integration tests | `make test-db` | **13 passed**, including restricted-role DROP/DELETE/UPDATE/TRUNCATE/CREATE/ALTER denied, migrations repeatable, and no email marker or raw IP stored |
| Frontend tests | `make frontend-test` | **11 passed** (Vitest + Testing Library). Production build: 233 KB JS (73 KB gzip) |
| Lint | `make lint` | ruff check + format clean (backend and scripts) |
| Terraform | `make tf-check` | fmt OK; validate "Success! The configuration is valid."; `terraform test` **9 passed, 0 failed** (mocked provider, no AWS calls), including per-AZ NAT routing, no public IP, Multi-AZ default. A deliberately cross-wired NAT route was confirmed to fail the test |
| Shell scripts | `shellcheck scripts/*.sh` + rendered user data | clean; user data 7,649 bytes (limit 16,384); `bash -n` OK |
| CLI fixtures | `python -m app.cli samples/<f>` | neutral **0 Low risk**, medium **25 Suspicious**, high-risk **70 Likely phishing** (25 + 20 + 10 + 15); exit code 0 |
| Image | `docker compose build app` | linux/amd64, about 59 MB, runs as UID 10001, no tests or pytest inside |
| Compose stack | `make up` | db healthy (5432 not published), migrate exit 0 (`applied=['001']`), app healthy on 127.0.0.1:8000 |
| Smoke test | `make smoke` | PASSED: health, ready, 3 scans with expected scores, list, detail, 415, 422 |
| History survives an app restart | `docker compose restart app` then list | 3 earlier scans still listed |
| DB outage, short (about 10 s) | `docker compose stop db` … `start db` | `/health` 200 in 5 ms; `/ready` 503 (`db_pool_timeout`) in 2.0 s; scan 200, score 70, `history_saved=false`, warning; history 503 `history_unavailable`; CLI still works. After restart: `/ready` 200 within about 1 s, new scan saved, **no app restart** |
| DB outage, about 45 s (before fix) | same | **Bug found:** after DB restart, saves intermittent (`T F T F T T`), `db_pool_timeout` in logs, caused by pool reconnect backoff |
| DB outage, about 45 s (after fix) | same | 3 unsaved during the outage; **12/12 saved** immediately after restart; `/ready` 200 six times out of six |
| Hardened container flags (as on EC2) | `docker run --read-only --cap-drop ALL --security-opt no-new-privileges --memory 640m --pids-limit 256 …` | health 200, scan 200, 138 MiB, 7 PIDs |

### Local performance (bonus experiment)

Same synthetic upload (`samples/high-risk.txt`), reputation off, history on (local PostgreSQL), 2 uvicorn workers. `scripts/perf.py` ran on the same laptop as the container, so client and server shared the CPU.

| Requests | Concurrency | Throughput | p50 | p95 | Errors | Unsaved |
|---:|---:|---:|---:|---:|---:|---:|
| 50 | 1 | 107 req/s | 8.9 ms | 12.0 ms | 0 | 0 |
| 50 | 5 | 140 req/s | 33.9 ms | 48.4 ms | 0 | 0 |
| 200 | 1 | 135 req/s | 6.8 ms | 9.2 ms | 0 | 0 |
| 200 | 5 | 334 req/s | 14.1 ms | 21.6 ms | 0 | 0 |

App memory was about 140 MiB. **Limitations:** the samples are small, and the 50-request runs include warm-up, which is why they are slower than the 200-request runs. Throughput at concurrency 5 is bounded by 2 workers and a shared laptop CPU. A `t3.micro` (2 vCPU, burstable) will differ, and its CPU credits matter under sustained load. **Conclusion:** there is no measured need for a cache. Each scan's own analysis and its single insert dominate, and there is no repeated read hotspot.

## AWS: pending (nothing deployed yet)

| # | Evidence | How to capture | Status |
|---|---|---|---|
| 1 | Account and region check | `aws sts get-caller-identity` (redact the account ID) | pending |
| 2 | Terraform plan and apply of the app tier | terminal recording or screenshot of the plan summary and "Apply complete" | pending |
| 3 | Two healthy targets in **different AZs**, same release | `describe-target-health` + ASG instances with AZ + `node_check.sh` digest on both | pending |
| 4 | Instances not internet-addressable, ALB path works | `describe-instances` shows no `PublicIpAddress` and private app subnets for both nodes; `curl $ALB/health` 200 | pending |
| 4a | One NAT gateway per AZ, both available | `describe-nat-gateways` (2 × available, different public subnets); NAT widgets on the dashboard | pending |
| 4b | RDS is Multi-AZ | `describe-db-instances` → `MultiAZ True`, primary and secondary AZs differ | pending |
| 5 | UI upload through the ALB (neutral + high-risk) | browser screenshot showing verdict, reasons, breakdown, saved, request ID | pending |
| 6 | Shared history across nodes | `scripts/probe_shared.sh` output: writer node ≠ reader node, same scan_id | pending |
| 7 | Smoke test against the ALB | `scripts/smoke.sh $ALB` | pending |
| 8 | Dashboard answering the five questions | screenshot of each section with real data | pending |
| 9 | Request trace | request ID from the UI → saved query 1 → node, status, `db_ms` | pending |
| 10 | Target 4xx vs. ELB 5xx explanation | 415 upload in `HTTPCode_Target_4XX_Count` | pending |
| 11 | Logs from both nodes | query 2 grouped by `node_id` | pending |
| 12 | Instance-loss drill timeline | `drill_instance.sh` CSV summary: failed probes, replacement ID and AZ, time back to 2 healthy targets; scaling activity | pending |
| 13 | Alarm transition during the drill | `healthy-targets-below-2` ALARM → OK in alarm history | pending |
| 14 | Measured bootstrap time | bootstrap log first to last step; tune `asg_health_check_grace_period` | pending |
| 15 | Destroy plan and apply | screenshot of the plan summary and "Destroy complete" | pending |
| 16 | Post-destroy verification | `scripts/post_destroy_check.sh <suffix>` → "no project resources found" (plus a re-run later) | pending |
| 12a | DB failover drill | `drill_db_failover.sh` summary: primary AZ before → after, unsaved-scan window, non-200 count (expected 0), RDS events; scans saved again without restart | pending |
| 17 | Actual cost | Billing, 24 h after each rehearsal → [cost.md](cost.md) | pending |

Rule: never present expected output or a local simulation as an AWS observation. If the live demo falls back to rehearsal screenshots, label them with the date.
