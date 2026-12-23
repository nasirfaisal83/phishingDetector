# Security: boundaries, permissions, secrets and tradeoffs

## Network

| Security group | Inbound | Outbound |
|---|---|---|
| ALB | TCP 80 (and 443 only if `certificate_arn` is set) **from `allowed_cidrs` only** | TCP 8000 to the app SG |
| App (EC2) | TCP 8000 **from the ALB SG only**, which covers health checks too | TCP 443 to anywhere, leaving through the same-AZ NAT gateway (dnf, ECR, SSM, CloudWatch, Secrets Manager, RDS CA bundle); TCP 5432 to the DB SG |
| DB (RDS) | TCP 5432 **from the app SG only** | none |

- The VPC's default security group is emptied by Terraform.
- No SSH key, port 22, bastion, public DB endpoint or debug endpoint exists. Operator access goes through SSM, which is IAM-authenticated and logged.
- `allowed_cidrs` is validated: non-empty, valid CIDRs, never `0.0.0.0/0` or `::/0`, prefix /16 or longer.
- **App instances run in private subnets with no public IP.** Their only route to the internet is outbound through the NAT gateway in their own AZ, and NAT does not accept connections initiated from outside. So the instances cannot be reached from the internet even if a security group were misconfigured; the ALB is the only way in.
- DB subnets have only a local route, and RDS has `publicly_accessible = false`. The Multi-AZ standby sits in the other DB subnet under the same rules.
- The ALB uses `drop_invalid_header_fields = true`. There are no sticky sessions and no CORS, since UI and API share one origin.
- Proof to collect live: `describe-instances` shows no `PublicIpAddress` for either app instance, while the same `/health` path through the ALB works.

## Identity

**Two identities that never mix:**

1. **Operator (laptop):** a short-lived CLI profile runs Terraform, pushes to ECR, reads the RDS master secret and opens SSM sessions. It is checked against `EXPECTED_ACCOUNT_ID` by every script and by the provider's `allowed_account_ids`.
2. **Instance role (runtime):** `AmazonSSMManagedInstanceCore` plus one inline policy:

| Statement | Actions | Resource | Why the wildcard, if any |
|---|---|---|---|
| EcrAuthToken | `ecr:GetAuthorizationToken` | `*` | This API has no resource-level permissions |
| EcrPullProjectRepoOnly | `BatchGetImage`, `GetDownloadUrlForLayer`, `BatchCheckLayerAvailability` | this repository | No push, no other repositories |
| WriteOwnLogStreams | `CreateLogStream`, `PutLogEvents`, `DescribeLogStreams` | the two project log groups | Groups are created by Terraform, not the instance |
| AgentMetricsOnly | `cloudwatch:PutMetricData` | `*` with condition `cloudwatch:namespace = CWAgent` | `PutMetricData` has no resource ARNs, so the condition scopes it |
| AgentDimensionLookup | `ec2:DescribeTags` | `*` | Read-only, no resource-level support. Lets the agent add the ASG dimension |
| ReadAppDbSecretOnly | `secretsmanager:GetSecretValue` | the app secret only | Cannot read the RDS master secret |

The app cannot push images, change infrastructure, modify IAM or read the master credential.

**Instance metadata:** IMDSv2 is required with hop limit 1. Containers on the bridge network therefore cannot reach the instance credentials. The container also never needs AWS credentials, because the host reads the secret.

## Secrets flow

```text
RDS-managed master secret ── read only by scripts/db_init.py on the operator laptop (migrations, role setup)
App secret (empty at creation) ── db_init.py secret: CSPRNG value written straight to Secrets Manager, never printed
          │
          └── phishing-prestart on each node, on every service (re)start:
              instance role → /run/phishing/db_password (tmpfs, 0400, UID 10001) → mounted read-only → DB_PASSWORD_FILE
```

- No secret value is ever stored in Terraform variables, state, outputs or user data, in the image or environment variables, or in Git. The Terraform `sensitive` flag alone would not keep values out of state, so the value is never given to Terraform at all.
- `alarm_email` is marked sensitive and lives only in the git-ignored tfvars.
- The VirusTotal key, if ever used, is read from a file (`VIRUSTOTAL_API_KEY_FILE`) and is never on AWS nodes, because `REPUTATION_MODE=off` there.

## Database privileges

The runtime login `phishing_app` has `CONNECT`, `USAGE` on schema `public`, `SELECT, INSERT` on `scans`, `SELECT` on `schema_migrations`, `CONNECTION LIMIT 40` and `statement_timeout 5s`. `CREATE` on `public` is revoked from `PUBLIC`.

The real-PostgreSQL test `test_runtime_role_cannot_modify_schema_or_data` proves that `DROP`, `DELETE`, `UPDATE`, `TRUNCATE`, `CREATE` and `ALTER` are denied. `db_init.py migrate` re-checks that `DELETE` is denied on the live database.

Connections use **TLS `verify-full`** against the RDS CA bundle. The parameter group sets `rds.force_ssl = 1`, so the server refuses plaintext.

## Data minimization

- Stored per scan: UUIDs, time, request ID, format, score, verdict, rules version, sanitized findings and breakdown, reputation status, warning codes, duration and node alias.
- **Never stored or logged:** email bodies, headers, subjects, addresses, filenames, full URLs, file hashes, attachment bytes, source IPs, API keys or connection strings.
- A unique synthetic marker test checks storage rows and captured logs (`test_email_content_never_reaches_storage_or_logs`, `test_api_end_to_end_with_real_database`).
- Logs use an allow-list formatter (`ALLOWED_FIELDS`). Third-party library records are reduced to their message template, so interpolated arguments such as connection details never reach CloudWatch.
- Error responses are an envelope `{error: {code, message, request_id}}`. Validation errors name fields only and never echo file data. 500s never include stack traces, hostnames or exception text.

## Application hardening

- Uploads are streamed with a hard cap even without a trustworthy `Content-Length`, at most 3 multipart parts and exactly one `file` field. Nothing is written to disk.
- HTML is parsed as data and never rendered. The UI shows evidence as plain text and defanged (`example[.]org`), with no clickable links from messages.
- Response headers: `Content-Security-Policy` (self only), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on API routes.
- Container: non-root UID 10001, read-only root filesystem, `--cap-drop ALL`, `no-new-privileges`, memory and PID limits, no shell tools needed at runtime.
- Images: ECR tags are immutable, scan-on-push is on and deploys pin a digest. Dependencies are locked (`uv.lock`, `package-lock.json`).

## Tradeoffs to state openly

| Tradeoff | Why accepted for this demo | What production would do |
|---|---|---|
| **HTTP 80 at the ALB** (no TLS) unless a certificate is supplied | No owned domain or ACM certificate; synthetic data only; CIDR-restricted. HTTPS works as soon as `certificate_arn` is set (443 with TLS 1.3 policy, 80 redirects). | A domain, an ACM certificate, HTTPS only, HSTS. |
| **Egress 443 to 0.0.0.0/0** from the app SG (via NAT) | Needed for bootstrap, dnf and AWS APIs without VPC endpoints. NAT hides the instances but does not filter destinations. | VPC endpoints for AWS APIs plus an egress firewall or proxy with a domain allow-list. |
| **DKIM key lookups over DNS** during a scan (`SENDER_AUTH=dns`) | Needed to prove a sender for "Verified safe". One TXT query per signature (max 3, 2 s budget) to the VPC resolver; it reveals only the selector and signing domain, never message content. Stored and logged as a status code only. | The same, or a caching resolver you control; `SENDER_AUTH=off` keeps scans fully offline. |
| **No user authentication**; shared history | A single trusted reviewer group behind a CIDR allow-list. | SSO, per-user authorization, retention policy, audit. |
| `recovery_window_in_days = 0` on the app secret; `skip_final_snapshot = true`; no deletion protection | Disposable synthetic data, and clean name reuse between rehearsals. | A recovery window, final snapshots and deletion protection. |
| Secrets Manager value not rotated | Short-lived demo. | Rotation with a two-user scheme. |

## Before sharing the repository

Run `make check-ignored`. It confirms that `AGENTS.md`, the PDF, `.env`, state, tfvars and `deploy.local.env` are ignored, and lists any tracked file that looks sensitive. Also review `git status` and the staged diff before every commit. The assignment PDF asks for a **private** repository while the recruiter's later email asks for a **public** one. The code is kept safe for public review either way; the owner decides visibility.
