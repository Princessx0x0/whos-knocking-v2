# The n8n box: ZERO inbound rules. The editor is reached only through an
# SSM Session Manager port-forward. n8n listens on 127.0.0.1 only.
#
# Identity is split in two (no access keys anywhere):
#   wk2-n8n-host  : the instance profile. Can only talk to SSM and assume ->
#   wk2-n8n-agent : what n8n's "AWS (Assume Role)" credential uses. Read-only
#                   on the logs, Athena in one workgroup, Bedrock invoke.

resource "aws_security_group" "n8n" {
  name        = "wk2-n8n"
  description = "n8n: no inbound at all; HTTPS out only"
  vpc_id      = aws_vpc.main.id
  tags        = { Name = "wk2-n8n", Role = "n8n" }
}

# Deliberately NO aws_vpc_security_group_ingress_rule for n8n.
# policy/guardrails.rego fails the plan if one named n8n* ever appears.

resource "aws_vpc_security_group_egress_rule" "n8n_https_out" {
  security_group_id = aws_security_group.n8n.id
  description       = "HTTPS out (SSM, Bedrock, Athena, S3, Docker Hub)"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# ---------- Host role: the instance itself ----------
resource "aws_iam_role" "n8n_host" {
  name               = "wk2-n8n-host"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json
}

resource "aws_iam_role_policy_attachment" "n8n_host_ssm" {
  role       = aws_iam_role.n8n_host.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "n8n_host_assume" {
  statement {
    actions   = ["sts:AssumeRole"]
    resources = [aws_iam_role.n8n_agent.arn]
  }
}

resource "aws_iam_role_policy" "n8n_host_assume" {
  name   = "wk2-n8n-host-assume-agent"
  role   = aws_iam_role.n8n_host.id
  policy = data.aws_iam_policy_document.n8n_host_assume.json
}

resource "aws_iam_instance_profile" "n8n" {
  name = "wk2-n8n-host"
  role = aws_iam_role.n8n_host.name
}

# ---------- Agent role: what workflows can actually do ----------
data "aws_iam_policy_document" "n8n_agent_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.n8n_host.arn]
    }
  }
}

resource "aws_iam_role" "n8n_agent" {
  name                 = "wk2-n8n-agent"
  assume_role_policy   = data.aws_iam_policy_document.n8n_agent_trust.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "n8n_agent" {
  statement {
    sid       = "ReadLogsOnly"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.logs.arn}/caddy/*", "${aws_s3_bucket.logs.arn}/flow-logs/*", "${aws_s3_bucket.logs.arn}/history/*"]
  }
  statement {
    sid       = "ListLogs"
    actions   = ["s3:ListBucket", "s3:GetBucketLocation"]
    resources = [aws_s3_bucket.logs.arn]
  }
  statement {
    sid       = "AthenaResultsOnly"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"]
    resources = ["${aws_s3_bucket.logs.arn}/athena-results/*"]
  }
  statement {
    sid = "AthenaOneWorkgroup"
    actions = [
      "athena:StartQueryExecution", "athena:GetQueryExecution",
      "athena:GetQueryResults", "athena:StopQueryExecution", "athena:GetWorkGroup"
    ]
    resources = ["arn:aws:athena:${var.region}:${data.aws_caller_identity.me.account_id}:workgroup/wk2"]
  }
  statement {
    sid     = "GlueCatalogReadOnly"
    actions = ["glue:GetDatabase", "glue:GetTable", "glue:GetTables", "glue:GetPartition", "glue:GetPartitions"]
    resources = [
      "arn:aws:glue:${var.region}:${data.aws_caller_identity.me.account_id}:catalog",
      "arn:aws:glue:${var.region}:${data.aws_caller_identity.me.account_id}:database/wk2",
      "arn:aws:glue:${var.region}:${data.aws_caller_identity.me.account_id}:table/wk2/*"
    ]
  }
  statement {
    sid     = "BedrockInvokeNovaOnly"
    actions = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream", "bedrock:Converse", "bedrock:ConverseStream"]
    resources = [
      "arn:aws:bedrock:${var.region}:${data.aws_caller_identity.me.account_id}:inference-profile/eu.amazon.nova-*",
      "arn:aws:bedrock:*::foundation-model/amazon.nova-*"
    ]
  }
}

resource "aws_iam_role_policy" "n8n_agent" {
  name   = "wk2-n8n-agent-readonly"
  role   = aws_iam_role.n8n_agent.id
  policy = data.aws_iam_policy_document.n8n_agent.json
}

# ---------- The instance ----------
resource "aws_instance" "n8n" {
  #checkov:skip=CKV_AWS_88:Public IP is for OUTBOUND only (avoids a ~$35/month NAT gateway); the SG has zero inbound rules and policy/guardrails.rego enforces that
  #checkov:skip=CKV_AWS_126:Detailed monitoring costs extra; 5-minute metrics are enough
  ami                         = data.aws_ssm_parameter.al2023_arm64.insecure_value
  instance_type               = "t4g.small" # 2 GB; free-plan eligible
  subnet_id                   = aws_subnet.public_a.id
  vpc_security_group_ids      = [aws_security_group.n8n.id]
  iam_instance_profile        = aws_iam_instance_profile.n8n.name
  associate_public_ip_address = true # outbound only (no NAT gateway = no $35/month); SG allows zero inbound
  monitoring                  = false
  ebs_optimized               = true

  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1 # n8n uses host networking, so 1 hop is enough
    http_endpoint               = "enabled"
  }

  root_block_device {
    encrypted   = true
    volume_size = 20
    volume_type = "gp3"
  }

  user_data = templatefile("${path.module}/n8n-init.sh.tftpl", {
    n8n_image = var.n8n_image
  })
  user_data_replace_on_change = true

  lifecycle {
    ignore_changes = [ami]
  }

  tags = { Name = "wk2-n8n", Role = "n8n" }
}
