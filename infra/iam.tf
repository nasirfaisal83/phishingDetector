# Runtime identity for the app instances. It can pull one image, read one secret, write its own logs and
# agent metrics, and be managed by Systems Manager. It cannot push images, change infrastructure, touch IAM
# or read the RDS master secret. The operator's deployment identity is separate (the AWS CLI profile).

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "app" {
  name               = "${local.name}-app-instance"
  description        = "Runtime role for phishing-detector app instances"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

# Session Manager and port forwarding (replaces SSH). An AWS-managed policy scoped to SSM, SSM messages and EC2 messages.
resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.app.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "app_runtime" {
  statement {
    sid       = "EcrAuthToken"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"] # this API has no resource-level permissions
  }

  statement {
    sid       = "EcrPullProjectRepoOnly"
    actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
    resources = [aws_ecr_repository.app.arn]
  }

  statement {
    sid     = "WriteOwnLogStreams"
    actions = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
    resources = [
      "arn:aws:logs:${var.region}:${var.expected_account_id}:log-group:${local.app_log_group}:*",
      "arn:aws:logs:${var.region}:${var.expected_account_id}:log-group:${local.bootstrap_log_group}:*",
    ]
  }

  statement {
    sid       = "AgentMetricsOnly"
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"] # PutMetricData has no resource ARNs; the namespace condition scopes it
    condition {
      test     = "StringEquals"
      variable = "cloudwatch:namespace"
      values   = ["CWAgent"]
    }
  }

  statement {
    sid       = "AgentDimensionLookup"
    actions   = ["ec2:DescribeTags"]
    resources = ["*"] # read-only, no resource-level support; lets the agent add AutoScalingGroupName
  }

  statement {
    sid       = "ReadAppDbSecretOnly"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.app_db.arn]
  }
}

resource "aws_iam_role_policy" "app_runtime" {
  name   = "runtime-least-privilege"
  role   = aws_iam_role.app.id
  policy = data.aws_iam_policy_document.app_runtime.json
}

resource "aws_iam_instance_profile" "app" {
  name = "${local.name}-app-instance"
  role = aws_iam_role.app.name
}
