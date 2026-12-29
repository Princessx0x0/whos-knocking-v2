# The decoy: a tiny server whose only job is to be found, poked and logged.
# Public on 80/443. No SSH (admin access is SSM Session Manager only).

data "aws_ssm_parameter" "al2023_arm64" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

resource "aws_security_group" "decoy" {
  name        = "wk2-decoy"
  description = "Decoy: world-facing on 80/443 only"
  vpc_id      = aws_vpc.main.id
  tags        = { Name = "wk2-decoy", Role = "decoy" }
}

resource "aws_vpc_security_group_ingress_rule" "decoy_http" {
  #checkov:skip=CKV_AWS_260:The decoy is meant to be scanned on port 80; policy/guardrails.rego limits world access to decoy_* rules on 80/443
  security_group_id = aws_security_group.decoy.id
  description       = "HTTP from anywhere (decoy, intentional)"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_security_group_ingress_rule" "decoy_https" {
  security_group_id = aws_security_group.decoy.id
  description       = "HTTPS from anywhere (decoy, intentional)"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# Outbound: HTTPS only (Let's Encrypt, SSM, S3, package download).
resource "aws_vpc_security_group_egress_rule" "decoy_https_out" {
  security_group_id = aws_security_group.decoy.id
  description       = "HTTPS out (ACME, SSM, S3)"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# ---------- IAM: what the decoy itself may do ----------
data "aws_iam_policy_document" "ec2_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "decoy" {
  name               = "wk2-decoy"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json
}

resource "aws_iam_role_policy_attachment" "decoy_ssm" {
  role       = aws_iam_role.decoy.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# Write-only, one prefix. If the decoy is owned, the attacker can add files
# but can't read, list or delete anything (and versioning keeps the originals).
data "aws_iam_policy_document" "decoy_logs" {
  statement {
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.logs.arn}/caddy/*"]
  }
}

resource "aws_iam_role_policy" "decoy_logs" {
  name   = "wk2-decoy-put-logs"
  role   = aws_iam_role.decoy.id
  policy = data.aws_iam_policy_document.decoy_logs.json
}

resource "aws_iam_instance_profile" "decoy" {
  name = "wk2-decoy"
  role = aws_iam_role.decoy.name
}

# ---------- The instance ----------
resource "aws_instance" "decoy" {
  #checkov:skip=CKV_AWS_126:Detailed (1-minute) monitoring costs extra; 5-minute metrics are fine for a decoy
  ami                         = data.aws_ssm_parameter.al2023_arm64.insecure_value
  instance_type               = "t4g.micro"
  subnet_id                   = aws_subnet.public_a.id
  vpc_security_group_ids      = [aws_security_group.decoy.id]
  iam_instance_profile        = aws_iam_instance_profile.decoy.name
  associate_public_ip_address = false # the Elastic IP below is the public address
  monitoring                  = false
  ebs_optimized               = true

  metadata_options {
    http_tokens                 = "required" # IMDSv2 only (SSRF can't grab the role creds)
    http_put_response_hop_limit = 1
    http_endpoint               = "enabled"
  }

  root_block_device {
    encrypted   = true
    volume_size = 8
    volume_type = "gp3"
  }

  user_data = templatefile("${path.module}/decoy-init.sh.tftpl", {
    domain        = var.decoy_domain
    bucket        = aws_s3_bucket.logs.bucket
    region        = var.region
    caddy_version = var.caddy_version
    caddy_sha512  = var.caddy_sha512
  })
  user_data_replace_on_change = true

  # Who's Knocking lesson: a new AMI must NOT silently replace the box.
  # v2 lesson: once the Elastic IP attaches, AWS reports a public IP, so
  # "associate_public_ip_address = false" drifts and would force a replacement
  # on EVERY apply. Ignore it; the EIP is the source of truth.
  lifecycle {
    ignore_changes = [ami, associate_public_ip_address]
  }

  tags = { Name = "wk2-decoy", Role = "decoy" }
}

# Who's Knocking lesson #2: a stable IP, so DNS never points at a stranger.
resource "aws_eip" "decoy" {
  domain   = "vpc"
  instance = aws_instance.decoy.id
  tags     = { Name = "wk2-decoy-eip" }
}
