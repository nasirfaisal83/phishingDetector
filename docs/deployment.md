# Deployment, release and rollback (AWS)

> **Nothing in this file has been run against AWS yet.** Every step changes cloud resources or spends money, so each one waits for the owner's explicit authorization. Times below are estimates until measured.

## Prerequisites (operator laptop)

| Tool | Check | Notes |
|---|---|---|
| AWS CLI v2 | `aws --version` | Use a short-lived profile (`aws configure sso` or similar). Never static keys in files. |
| Session Manager plugin | `session-manager-plugin --version` | Needed only for `scripts/tunnel.sh` (DB migration). Must support `AWS-StartPortForwardingSessionToRemoteHost`. |
| Terraform ≥ 1.9 | `terraform version` | Developed with 1.17.3. Provider locked in `infra/.terraform.lock.hcl`. |
| Docker with buildx | `docker buildx version` | The image is built for `linux/amd64` to match `t3.micro` x86_64 instances. |
| Python env | `make setup` | Installs the `ops` group (boto3) used by `scripts/db_init.py`. |

Local configuration (both files are git-ignored and hold **no secrets**):

```bash
cp deploy.local.env.example deploy.local.env           # AWS_PROFILE, AWS_REGION, EXPECTED_ACCOUNT_ID
cp infra/terraform.tfvars.example infra/terraform.tfvars  # expected_account_id, demo_suffix, owner_alias, allowed_cidrs
```

Two guards against deploying into the wrong account:

- `allowed_account_ids` in the provider makes Terraform refuse any other account.
- Every script calls `check_account`, which compares `aws sts get-caller-identity` with `EXPECTED_ACCOUNT_ID`.

## Why two stages: the empty-repository problem

If the instances started before an image existed in ECR, bootstrap would fail and the ASG would churn. So `enable_app` gates the app tier, and `image_digest` is **required** when `enable_app = true`. A validation rejects anything except `sha256:<64 hex>`, so `latest` is impossible.

| Stage | `enable_app` | Creates | Est. time |
|---|---|---|---|
| 1. Foundation (may be done before the interview; the PDF allows RDS in advance) | `false` | VPC; 2 public, 2 private app and 2 DB subnets; IGW; route tables (app tables have no default route yet); 3 security groups; IAM role + instance profile; **Multi-AZ** RDS (private, encrypted, managed master secret, standby in the other AZ); DB parameter group; ECR repo; empty app secret | 15–25 min (Multi-AZ RDS dominates) |
| 2. App tier (live in the interview) | `true` + digest | **2 NAT gateways + Elastic IPs (one per AZ) and the app default routes**, launch template, ASG (2, private subnets), ALB, target group, listener(s), log groups, metric filters, alarms, dashboard, saved queries, optional SNS | 6–10 min (NAT about 2 min before instances start; Terraform then waits for 2 healthy targets) |

## Step by step

### 0. Identity and cost check

```bash
set -a; source deploy.local.env; set +a
aws sts get-caller-identity              # confirm the dedicated account; do not proceed otherwise
aws configure get region --profile "$AWS_PROFILE"
```

Review [cost.md](cost.md), set the rehearsal teardown time, and confirm the budget alert exists.

### 1. Foundation (`enable_app = false`)

```bash
terraform -chdir=infra init
terraform -chdir=infra plan -out=foundation.tfplan      # review: about 20 resources, no ALB/ASG
terraform -chdir=infra apply foundation.tfplan
cd backend && .venv/bin/python ../scripts/db_init.py secret && cd ..   # generate + store app DB password (never printed)
cd backend && .venv/bin/python ../scripts/db_init.py status && cd ..
```

`db_init.py secret` reuses an existing value on a re-run, so it is safe to repeat.

### 2. Release the image

```bash
scripts/release.sh            # builds linux/amd64, verifies platform, asks to confirm, pushes a unique tag
cat .release-digest           # "<tag> sha256:..." (git-ignored)
```

The script prints the three lines to put into `infra/terraform.tfvars`:

```hcl
enable_app   = true
image_digest = "sha256:..."
release_tag  = "<tag>"
```

ECR tags are **IMMUTABLE**, so a tag can never be silently repointed. Instances pull `repo@sha256:...`, never a tag.

### 3. App tier (`enable_app = true`), the live step

```bash
terraform -chdir=infra plan -out=app.tfplan
```

Review the plan before applying:
- It should show **adds only**: the app tier, monitoring and the launch template.
- RDS must show **no replace** (`-/+`). If it does, stop.
- Check the security-group rules and that `allowed_cidrs` is your /32.

```bash
terraform -chdir=infra apply app.tfplan        # returns after 2 targets pass /health
terraform -chdir=infra output
```

### 4. Schema and runtime role (first time only)

The database is private, so the laptop reaches it through one app node with SSM port forwarding. TLS hostname verification stays on: `host=<RDS DNS> hostaddr=127.0.0.1 sslmode=verify-full`.

```bash
scripts/tunnel.sh                                   # terminal 1: 127.0.0.1:15432 -> node -> RDS:5432
cd backend && .venv/bin/python ../scripts/db_init.py migrate   # terminal 2
# ==> migrations applied: ['001']; runtime role reconciled
# ==> runtime role verified: schema 001 (expected 001), DELETE denied as intended
```

Close the tunnel with Ctrl-C. The nodes do **not** need a restart: their pool retries and history becomes available within seconds. Before the migration, `/health` is 200, `/ready` is 503 and scans return `history_saved: false`. That is expected.

On a re-run against a retained database, `migrate` reports `none (already current)` and only reconciles the role.

### 5. Verify

```bash
ALB="$(terraform -chdir=infra output -raw alb_url)"
curl -i "$ALB/health"; curl -i "$ALB/ready"
scripts/smoke.sh "$ALB"                 # 3 sample scans with expected scores, list, detail, 415, 422
scripts/probe_shared.sh                 # save on one node, read the same scan_id from the other
scripts/node_check.sh                   # per node: service, container, local health, running digest
aws elbv2 describe-target-health --target-group-arn "$(terraform -chdir=infra output -raw target_group_arn)"
terraform -chdir=infra plan             # should be "No changes". Investigate any drift
```

Confirm that the instances are **not internet-addressable** (no public IP, private app subnets), while the ALB path works. Also check that each AZ's NAT gateway is available:

```bash
aws ec2 describe-instances --filters "Name=tag:aws:autoscaling:groupName,Values=$(terraform -chdir=infra output -raw asg_name)" \
  "Name=instance-state-name,Values=running" \
  --query 'Reservations[].Instances[].[InstanceId,Placement.AvailabilityZone,SubnetId,PublicIpAddress]' --output table
#   expected: PublicIpAddress = None on both, two different AZs
aws ec2 describe-nat-gateways --filter "Name=vpc-id,Values=$(terraform -chdir=infra output -raw vpc_id)" \
  --query 'NatGateways[].[NatGatewayId,SubnetId,State]' --output table      # expected: 2 x available
aws rds describe-db-instances --db-instance-identifier "$(terraform -chdir=infra output -raw db_identifier)" \
  --query 'DBInstances[0].[MultiAZ,AvailabilityZone,SecondaryAvailabilityZone]' --output text  # True, two AZs
curl -i "$ALB/health"                   # 200 through the ALB
```

### 6. Optional: database failover rehearsal (authorized only)

This proves the Multi-AZ standby works. It forces RDS to fail over to the other AZ while a probe sends one scan per second through the ALB:

```bash
scripts/drill_db_failover.sh --yes-i-am-authorized   # refuses unless Multi-AZ, available and /ready is 200; typed confirmation
```

Expect 1–2 minutes of scans with `history_saved: false` (still HTTP 200), `/ready` returning 503, then automatic recovery with no app restart. The summary reports the primary AZ before and after, the unsaved-scan window and the RDS event log. Output goes to `evidence/raw/db-failover-<time>/`. The drill never touches the instances.

## Bootstrap sequence (what each instance does)

The instances have no public IP. All of their outbound traffic (dnf, ECR, SSM, CloudWatch, Secrets Manager, the RDS CA download) leaves through the NAT gateway in their own AZ, which is why the ASG depends on those routes.

[infra/templates/user_data.sh.tftpl](../infra/templates/user_data.sh.tftpl) contains no secrets. It logs one JSON line per step to `/var/log/phishing-bootstrap.log`, which is shipped to the bootstrap log group.

1. Read the instance identity via IMDSv2. Derive `NODE_ID = node-<6 hex of sha256(instance-id)>`, an opaque alias shown in `X-Demo-Node`.
2. `dnf install docker amazon-cloudwatch-agent` with bounded retries. Start the agent early.
3. Download the regional RDS CA bundle.
4. Install `phishing-app.service`, which systemd owns (`Restart=always`; the container has no restart policy of its own). Its `ExecStartPre` runs `/usr/local/sbin/phishing-prestart`, which:
   - reads the app secret with the instance role into `/run/phishing/db_password` (tmpfs, mode 0400, owner UID 10001). If the read fails it writes an empty file, so the node still serves scans in degraded mode;
   - logs in to ECR and pulls `repo@sha256:…` with retries.
5. `docker run --read-only --cap-drop ALL --security-opt no-new-privileges --memory 640m --pids-limit 256` with the `awslogs` driver (non-blocking, one stream per instance ID).
6. Wait for local `/health` before reporting ready.

## Rolling release

1. `scripts/release.sh <new-tag>` → new digest.
2. Update `image_digest` and `release_tag` in tfvars, then run `plan`. The plan should show a new launch template version and an in-place ASG update.
3. `apply`. The ASG `instance_refresh` replaces nodes **one at a time** (min healthy 50%, max 100% at a cap of 2), so one target always serves. `auto_rollback = true` reverts if a new node never becomes healthy.
4. A new launch template version alone is **not** proof. Check that `scripts/node_check.sh` shows the new digest on both nodes, and that `/health` reports the new `release`.

```bash
aws autoscaling describe-instance-refreshes --auto-scaling-group-name "$(terraform -chdir=infra output -raw asg_name)" --max-records 1
```

## Rollback

Put the previous digest back in tfvars and apply. The refresh rolls back the same way. To find earlier digests:

```bash
REPO=$(terraform -chdir=infra output -raw ecr_repository_url | cut -d/ -f2)
aws ecr describe-images --repository-name "$REPO" \
  --query 'reverse(sort_by(imageDetails,&imagePushedAt))[:5].[imageTags[0],imageDigest,imagePushedAt]' --output table
```

To stop a refresh in progress: `aws autoscaling cancel-instance-refresh --auto-scaling-group-name <asg>`.

## Configuration reference

All Terraform variables, with defaults and where each value comes from, are documented in [infra/terraform.tfvars.example](../infra/terraform.tfvars.example). App settings are in [.env.example](../.env.example). Validations in [infra/variables.tf](../infra/variables.tf) reject:

- an empty `allowed_cidrs`, `0.0.0.0/0`, `::/0` or anything wider than /16;
- a malformed account ID or suffix;
- `enable_app = true` without a valid digest.

`terraform -chdir=infra test` runs 9 mocked plans that prove these rejections, the per-AZ NAT routing, the absence of public IPs and the Multi-AZ default. It needs no AWS access.
