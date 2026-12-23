# Email Phishing Detector on AWS

Upload an email (`.txt` or `.eml`) and get a transparent risk score: which observations led to it, which checks were unavailable, and whether the scan was saved. The same scanner runs as an offline CLI, a FastAPI + React web app, and a two-node AWS deployment behind an Application Load Balancer, with shared PostgreSQL history, CloudWatch monitoring and runbooks for failures.

**Synthetic data only.** Never upload real personal email, credentials or customer data.

```text
Local                                        AWS (one Region, two AZs)
CLI ──> scanner                              Browser ──> ALB (allowed CIDRs only, public subnets)
Browser ──> Compose app ──> PostgreSQL 17             /            \
                                              EC2 (AZ a)        EC2 (AZ b)    private subnets, no public IP,
                                                      \            /           outbound via one NAT per AZ;
                                                                               one ASG, same image digest
                                     RDS PostgreSQL 17 primary ══ standby     Multi-AZ, private, automatic failover
                                    CloudWatch: metrics, agent memory/disk, app logs, alarms, dashboard
```

More detail is in [docs/architecture.md](docs/architecture.md).

## Quick start (local, no AWS account needed)

**Prerequisites:**
- [uv](https://docs.astral.sh/uv/). It installs Python 3.12 for you.
- Docker with Compose v2.
- `make` and `curl`.
- Node.js 24 LTS (optional; without it, `make frontend-test` runs in a `node:24-alpine` container).

On macOS, Docker Desktop's CLI may not be on `PATH`. The Makefile finds it at `/Applications/Docker.app/Contents/Resources/bin`. For manual commands, run `export PATH="/Applications/Docker.app/Contents/Resources/bin:$PATH"`.

```bash
make setup                                   # backend/.venv from uv.lock (Python 3.12)
make test                                    # offline unit + API tests
make scan FILE=samples/high-risk.txt         # standalone CLI: no database, no network
make up                                      # docker compose up --build -d --wait (db, migrate, app)
make smoke                                   # end-to-end checks against http://localhost:8000
open http://localhost:8000                   # the UI (or visit it in any browser)
make down                                    # stop; the database volume is kept
```

### Example: `samples/high-risk.txt`

```text
$ make scan FILE=samples/high-risk.txt
Verdict: LIKELY PHISHING  (score 70/100, rules v2)
Avoid interacting and verify through a trusted channel.

Findings:
  +25  SENDER_LOOKALIKE  [sender] Sender differs from a trusted domain by one character.
        - examp1e[.]org resembles example[.]org
  +20  LINK_IP           [links] Link uses a numeric IP address instead of a domain name.
        - 192[.]0[.]2[.]10
  +10  URGENCY           [wording] Message pressures you to act immediately.
        - "act now"
  +15  CREDENTIALS       [wording] Message requests a password, code or other sensitive data.
        - "confirm your password"

Score breakdown (category points, capped):
  sender        25 / cap 35
  links         20 / cap 35
  wording       25 / cap 25
  attachments    0 / cap 35
  reputation     0 / cap 30
  total         70 / 100

Coverage: links checked, sender checked, wording checked, attachments none found, reputation disabled, authentication none
Reputation: disabled
Sender authentication: none - A text file has no signature to check.
History: not recorded (CLI scans are not saved; use the web UI or API for action history)
```

`samples/neutral.txt` scores **0** (Low risk) and `samples/medium.txt` scores **25** (Suspicious).

### Verified safe (beyond the brief)

A score of 0 alone is only "Low risk". The scanner says **Verified safe** only with positive evidence:
- it checked the sender's DKIM signature itself and the signature matches the From domain;
- the sender is on the trusted list;
- every link stays on trusted domains;
- any attachments are real documents;
- nothing was skipped.

The result lists that evidence, or what is missing. The synthetic demo uses a public test key:

```text
$ cd backend && DKIM_TEST_KEYS_FILE=../samples/dkim-test-keys.json .venv/bin/python -m app.cli ../samples/verified.eml
Verdict: VERIFIED SAFE  (score 0/100, rules v2)
The sender is proven and trusted, and nothing in the message leads elsewhere. Stay alert: a trusted account can still be compromised.
...
Sender authentication: verified - DKIM signature from northwindbank[.]example verified by this scanner (synthetic test key); it matches the From address.
Why it is verified safe:
  + DKIM signature from northwindbank[.]example verified by this scanner (synthetic test key); it matches the From address.
  + The sender northwindbank[.]example is on the trusted list.
  + All 2 link(s) stay on the sender's or trusted domains.
  + The message has no attachments.
  + Every check completed and found no warning signs.
```

Changing one word in that file after signing (`samples/verified-tampered.eml`) gives **Suspicious, 35, `SENDER_SPOOFED`**. In the browser, start the stack with `docker compose -f compose.yaml -f compose.samples.yaml up --build -d` to load the test key, then upload `samples/verified.eml`. The overlay needs Docker Desktop to have file access to this folder. This is a deliberate deviation from the brief's "never promise safe"; the reasons and limits are in [docs/detection.md](docs/detection.md#verified-safe-positive-evidence-not-just-a-low-score). Add `--json` for machine-readable output. Exit codes: 0 = scan completed (any verdict), 2 = input error, 1 = unexpected failure. All rules, the scoring arithmetic and known limitations are in [docs/detection.md](docs/detection.md).

### The API

```bash
curl -fsS http://localhost:8000/health                                  # liveness (no DB dependency)
curl -fsS http://localhost:8000/ready                                   # history storage reachable?
curl -fsS -F 'file=@samples/high-risk.txt' http://localhost:8000/api/scans
curl -fsS 'http://localhost:8000/api/scans?limit=10'                    # newest first, limit 1–100
curl -fsS http://localhost:8000/api/scans/<scan_id>
```

| Route | Behavior |
|---|---|
| `GET /` | React UI |
| `POST /api/scans` | multipart field `file`; returns the result plus `history_saved`. A failed DB write still returns the verdict, with `history_saved: false` and a warning |
| `GET /api/scans?limit=20` | stored summaries, newest first (stable tie-breaker) |
| `GET /api/scans/{id}` | one summary with findings, or 404. Original email content is never stored |
| `GET /health` | 200 if this process can scan. Used by the ALB |
| `GET /ready` | 200 if history storage works and the schema is current, otherwise 503 |

Every response has an `X-Request-ID`. Errors use `{"error": {"code", "message", "request_id"}}` with status 400 (empty or unreadable), 413 (too large, default 2 MiB), 415 (not `.txt`/`.eml`), 422 (missing field or bad parameter), 503 (history unavailable) or 500 (sanitized).

Scanning a file inside the container: the image intentionally contains no samples, so stream one in:

```bash
docker compose exec -T app python -m app.cli - --name high-risk.txt < samples/high-risk.txt
```

(Mounting `samples/` at `/samples` is available with `compose.samples.yaml`, if Docker Desktop is allowed to access this folder.)

## Tests

| Command | What it runs |
|---|---|
| `make test` | Offline unit + API tests: parser, every rule (positive and negative), scoring bounds, CLI, reputation mocks, API errors, degraded DB behavior, privacy marker |
| `make test-db` | Integration tests against a throwaway PostgreSQL 17: migrations, ordering, restricted role cannot DROP/DELETE/UPDATE, end-to-end API |
| `make frontend-test` | Type check + Vitest component tests |
| `make lint` | ruff on backend and scripts |
| `make tf-check` | `terraform fmt`, `init -backend=false`, `validate`, and `terraform test` (mocked plans, no AWS calls) |
| `make smoke` | End-to-end against a running stack (`BASE_URL=...` for the ALB) |
| `make perf` | Small bounded load test (concurrency 1 and 5) |

The latest observed results are recorded in [docs/evidence.md](docs/evidence.md).

## Deploying to AWS

The deployment uses Terraform in [infra/](infra) with a two-stage apply: a foundation with Multi-AZ RDS, then an app tier pinned to an image digest. The app tier runs in private subnets behind one NAT gateway per AZ. It includes an SSM tunnel for private-RDS migrations, operator scripts in [scripts/](scripts), and a CloudWatch dashboard and alarms. **Every AWS step changes resources and costs money.** Read these first:

- [docs/deployment.md](docs/deployment.md): prerequisites, stage 1 and stage 2, release, rollback
- [docs/cost.md](docs/cost.md): estimate (about $0.22/hour for the full stack with NAT per AZ and Multi-AZ RDS; unverified prices)
- [docs/security.md](docs/security.md): network, IAM, secrets, tradeoffs (HTTP-only ALB unless a certificate is supplied)
- [docs/monitoring.md](docs/monitoring.md): the dashboard's five questions, logs, alarms
- [docs/troubleshooting.md](docs/troubleshooting.md): runbook and command sheet
- [docs/demo.md](docs/demo.md): timed interview walkthrough
- [docs/teardown.md](docs/teardown.md): destroy and verify
- [docs/checklist.md](docs/checklist.md): requirement → code → test → evidence

Local files you create (all git-ignored, none contain secrets): `deploy.local.env` (from `deploy.local.env.example`) and `infra/terraform.tfvars` (from `infra/terraform.tfvars.example`).

## Repository layout

```text
backend/app/scanner/   parser, links, senders, wording, attachments, scoring, rules (one config file)
backend/app/           cli, main (FastAPI), storage (psycopg pool), settings, reputation, migrate, logging
backend/migrations/    versioned SQL
backend/tests/         pytest (offline + `-m db`)
frontend/              React + Vite + TypeScript UI and tests
samples/               synthetic .txt / .eml inputs and expected.json
infra/                 Terraform root, templates (user data, CloudWatch agent), mocked tests
scripts/               smoke, perf, release, tunnel, db_init, probes, drills (instance loss, DB failover), node checks, post-destroy check
docs/                  architecture, detection, deployment, security, cost, monitoring, troubleshooting, demo, teardown, evidence
```

## Limits and scope

- **The score is a sum of explainable rule matches, not a probability.** A low score does not prove an email is safe. A text-only gift-card scam scores 20 (Low risk), and a training email that quotes phishing phrases scores 25. Both are documented in [docs/detection.md](docs/detection.md).
- **Verified safe is narrow and not a guarantee.** It needs an aligned DKIM signature checked by the scanner (one DNS query per signature, `SENDER_AUTH=dns`), a trusted sender, on-domain links and genuine documents. A compromised trusted account would still pass. `.txt` files can never be verified.
- **Links and attachments are never visited, opened or executed.**
- VirusTotal lookups are **off by default** and are never enabled on the shared AWS nodes.
- No authentication: shared history assumes one trusted reviewer group behind an IP allow-list. A public service would need auth, per-user authorization, a retention policy and HTTPS everywhere.
