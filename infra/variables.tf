# Every variable is documented in terraform.tfvars.example. Real values go in an uncommitted terraform.tfvars.

# ---------------------------------------------------------------- account and naming

variable "region" {
  description = "AWS region for every resource."
  type        = string
  default     = "us-east-1"
}

variable "aws_profile" {
  description = "Named AWS CLI profile with short-lived credentials (for example from IAM Identity Center). null = default chain."
  type        = string
  default     = null
}

variable "expected_account_id" {
  description = "The dedicated demo account ID. The provider refuses to touch any other account."
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.expected_account_id))
    error_message = "expected_account_id must be a 12-digit AWS account ID."
  }
}

variable "environment" {
  description = "Environment label used in names and tags."
  type        = string
  default     = "demo"
  validation {
    condition     = can(regex("^[a-z][a-z0-9]{1,9}$", var.environment))
    error_message = "environment must be 2-10 lowercase letters/digits."
  }
}

variable "demo_suffix" {
  description = "Short unique suffix so repeated rehearsals never collide on names (e.g. 'r1')."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9]{2,8}$", var.demo_suffix))
    error_message = "demo_suffix must be 2-8 lowercase letters/digits."
  }
}

variable "owner_alias" {
  description = "Non-personal owner alias for tags (not an email address)."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9-]{2,24}$", var.owner_alias))
    error_message = "owner_alias must be 2-24 lowercase letters, digits or hyphens."
  }
}

# ---------------------------------------------------------------- network access

variable "allowed_cidrs" {
  description = "Reviewer IPv4 CIDRs allowed to reach the ALB (for example [\"203.0.113.7/32\"]). Global ranges are rejected."
  type        = list(string)
  validation {
    condition     = length(var.allowed_cidrs) > 0 && alltrue([for c in var.allowed_cidrs : can(cidrhost(c, 0))])
    error_message = "allowed_cidrs must contain at least one valid CIDR."
  }
  validation {
    condition     = alltrue([for c in var.allowed_cidrs : !contains(["0.0.0.0/0", "::/0"], c) && tonumber(split("/", c)[1]) >= 16])
    error_message = "allowed_cidrs must not include 0.0.0.0/0 or ::/0, and each prefix must be /16 or narrower."
  }
}

variable "vpc_cidr" {
  description = "VPC address range."
  type        = string
  default     = "10.20.0.0/16"
}

variable "public_subnet_cidrs" {
  description = "Two public subnets (ALB and NAT gateways), one per AZ."
  type        = list(string)
  default     = ["10.20.1.0/24", "10.20.2.0/24"]
  validation {
    condition     = length(var.public_subnet_cidrs) == 2
    error_message = "Exactly two public subnets are expected."
  }
}

variable "app_subnet_cidrs" {
  description = "Two private app subnets (EC2 instances, no public IP, outbound via the same-AZ NAT), one per AZ."
  type        = list(string)
  default     = ["10.20.21.0/24", "10.20.22.0/24"]
  validation {
    condition     = length(var.app_subnet_cidrs) == 2 && alltrue([for c in var.app_subnet_cidrs : can(cidrhost(c, 0))])
    error_message = "Exactly two valid app subnet CIDRs are expected."
  }
}

variable "db_subnet_cidrs" {
  description = "Two private database subnets (local routes only), one per AZ."
  type        = list(string)
  default     = ["10.20.11.0/24", "10.20.12.0/24"]
  validation {
    condition     = length(var.db_subnet_cidrs) == 2
    error_message = "Exactly two database subnets are expected."
  }
}

variable "availability_zones" {
  description = "Optional explicit pair of AZ names. Empty = the first two available zones in the region."
  type        = list(string)
  default     = []
  validation {
    condition     = length(var.availability_zones) == 0 || length(var.availability_zones) == 2
    error_message = "Give exactly two AZs or leave the list empty."
  }
}

variable "certificate_arn" {
  description = "Optional existing, validated ACM certificate ARN. Set = HTTPS on 443 plus an HTTP->HTTPS redirect. Empty = restricted HTTP only."
  type        = string
  default     = ""
}

# ---------------------------------------------------------------- application tier

variable "enable_app" {
  description = "false = foundation only (network, RDS, ECR, secret). true = also ALB, ASG, monitoring. Needs image_digest."
  type        = bool
  default     = false
}

variable "image_digest" {
  description = "Immutable image digest pushed to the project ECR repository (sha256:...). Required when enable_app = true."
  type        = string
  default     = ""
  validation {
    condition     = !var.enable_app || can(regex("^sha256:[a-f0-9]{64}$", var.image_digest))
    error_message = "When enable_app = true, image_digest must be a sha256:<64 hex> digest. Never deploy a mutable tag."
  }
}

variable "release_tag" {
  description = "Human-readable release label for the digest (logged and returned by /health)."
  type        = string
  default     = "unset"
  validation {
    condition     = can(regex("^[A-Za-z0-9._-]{1,64}$", var.release_tag))
    error_message = "release_tag must be 1-64 characters of letters, digits, '.', '_' or '-'."
  }
}

variable "instance_type" {
  description = "x86_64 instance type matching the linux/amd64 image."
  type        = string
  default     = "t3.micro"
}

variable "app_instance_count" {
  description = "Min = max = desired capacity of the Auto Scaling group."
  type        = number
  default     = 2
  validation {
    condition     = var.app_instance_count >= 2 && var.app_instance_count <= 4
    error_message = "Use 2-4 instances (2 for the assignment)."
  }
}

variable "asg_health_check_grace_period" {
  description = "Seconds after launch before failed ELB health checks can replace an instance. Tune from measured boot time."
  type        = number
  default     = 300
}

variable "root_volume_gb" {
  description = "Encrypted gp3 root volume size per instance."
  type        = number
  default     = 10
}

variable "ami_id" {
  description = "Optional pinned AMI. Empty = latest Amazon Linux 2023 x86_64 from the public SSM parameter."
  type        = string
  default     = ""
}

variable "detailed_monitoring" {
  description = "1-minute EC2 metrics (paid). The CloudWatch agent already publishes 60 s CPU, memory and disk."
  type        = bool
  default     = false
}

# ---------------------------------------------------------------- database

variable "db_instance_class" {
  description = "RDS instance class (Graviton classes are fine: the database architecture is independent of the app image)."
  type        = string
  default     = "db.t4g.micro"
}

variable "db_engine_version" {
  description = "PostgreSQL major version (matches the local postgres:17 container)."
  type        = string
  default     = "17"
}

variable "db_allocated_storage" {
  description = "RDS storage in GiB (gp3)."
  type        = number
  default     = 20
}

variable "db_multi_az" {
  description = "Synchronous standby in the second AZ with automatic failover (usually 1-2 min; the endpoint DNS name stays the same). Roughly doubles RDS cost."
  type        = bool
  default     = true
}

variable "db_backup_retention_days" {
  description = "Automated backup retention (0 disables backups and point-in-time recovery)."
  type        = number
  default     = 1
}

variable "db_deletion_protection" {
  description = "Block RDS deletion. Off so the disposable demo can be destroyed in one step."
  type        = bool
  default     = false
}

variable "db_skip_final_snapshot" {
  description = "Skip the final snapshot on destroy (synthetic data only). Set false to keep one."
  type        = bool
  default     = true
}

# ---------------------------------------------------------------- operations

variable "log_retention_days" {
  description = "CloudWatch Logs retention."
  type        = number
  default     = 3
}

variable "alarm_email" {
  description = "Optional address for alarm notifications (the recipient must confirm). Keep it in the uncommitted tfvars."
  type        = string
  default     = ""
  sensitive   = true
}

variable "ecr_force_delete" {
  description = "Allow destroy to delete the demo repository with its images. Only images built from this repo live there."
  type        = bool
  default     = true
}

variable "secret_recovery_window_days" {
  description = "Secrets Manager recovery window on destroy. 0 = immediate delete so names can be reused in the next rehearsal."
  type        = number
  default     = 0
}
