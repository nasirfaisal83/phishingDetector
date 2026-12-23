# Teardown and verification

> Destroying resources is owner-controlled. Run these steps only when you have decided to remove the stack. Never delete the state file to "clean up" a failed destroy.

## Before destroying

1. **Record privately** (not in Git): region, `demo_suffix`, `terraform -chdir=infra output`, and `terraform -chdir=infra state list > evidence/raw/state-before-destroy.txt`. The `evidence/raw/` folder is git-ignored.
2. **Capture evidence** first (see [evidence.md](evidence.md)), redacting account IDs, IPs, ALB hostnames and the endpoint.
3. **Confirm the data is disposable.** The database contains only synthetic scan summaries. The current settings and what they mean:

   | Setting | Default | Effect on destroy |
   |---|---|---|
   | `db_skip_final_snapshot` | `true` | No final snapshot is created, so nothing is left to bill. |
   | `db_deletion_protection` | `false` | Destroy can delete RDS. If you enabled it, set it to `false` and apply first. |
   | `db_backup_retention_days` | `1` | Automated backups are deleted with the instance (`delete_automated_backups` defaults to true). |
   | `secret_recovery_window_days` | `0` | The app secret is deleted immediately, so the same name can be reused next rehearsal. The RDS-managed master secret is removed by RDS. |
   | `ecr_force_delete` | `true` | The **project repository only** is deleted with its images. No other repository is touched. |

## Destroy

```bash
set -a; source deploy.local.env; set +a
aws sts get-caller-identity                              # the dedicated account, nothing else
terraform -chdir=infra plan -destroy -out=destroy.tfplan # use the SAME terraform.tfvars as for creation
#   review: every resource listed is phish-<env>-<suffix>; nothing unrelated
terraform -chdir=infra apply destroy.tfplan              # no -auto-approve on the interactive run
```

RDS deletion usually takes 5–15 minutes (Multi-AZ removes both copies). NAT gateways take a few minutes to reach `deleted`, and their Elastic IPs are released afterwards. To remove only the app tier and keep the foundation (for example between a rehearsal and the interview), set `enable_app = false` and run a normal plan and apply. That removes the NAT gateways and their Elastic IPs, the ALB, ASG, instances and monitoring (the expensive hourly items) and leaves RDS, ECR and the secret.

## Verify

```bash
terraform -chdir=infra state list            # expected: empty
scripts/post_destroy_check.sh <demo_suffix>  # read-only; exits 1 and lists anything retained
```

The script checks Terraform state, the tagging API, EC2 instances, EBS volumes, launch templates, ASG, ALB, target group, RDS instances, manual snapshots, retained automated backups, ECR, secrets including those pending deletion, log groups, alarms, dashboards, SNS, IAM roles and instance profiles, VPCs, ENIs, NAT gateways, Elastic IPs and saved queries.

Some deletions are asynchronous: RDS, NAT gateways, the ENIs that RDS, NAT and the ALB leave behind, and RDS-managed secrets. The tagging API can also lag. If the script reports retained items, wait 5–10 minutes and run it again. Report anything still retained, with the reason and when to check next.

**24 hours later:** open Billing → Bills, confirm nothing is still accruing, and add the actual cost to [cost.md](cost.md).

## If destroy fails

| Error | Likely cause | Fix |
|---|---|---|
| `DependencyViolation` on a subnet, SG, IGW or VPC | ENIs from the ALB, NAT gateways or RDS still detaching, or NAT Elastic IPs not yet released | Wait a few minutes and run `terraform destroy` again |
| `InvalidDBInstanceState` | RDS still modifying or backing up | Wait for `available`, then retry |
| ECR `RepositoryNotEmptyException` | `ecr_force_delete` was set to false | Delete only this repository's images (`aws ecr batch-delete-image` on the project repo), then retry |
| Secret name collision on the next apply | A recovery window was left on an earlier rehearsal | Use a new `demo_suffix`, or `aws secretsmanager delete-secret --force-delete-without-recovery` on **that** secret only |
| Account guard error | Wrong profile | Fix `AWS_PROFILE`. Never bypass the guard |

Do not leave the full stack running between sessions.
