# bootstrap/ — run ONCE from your laptop, with local state.
# Creates the things the pipeline needs before it can exist:
#   1. an S3 bucket for Terraform remote state (versioned, encrypted, private)
#   2. GitHub's OIDC identity provider in this account
#   3. two IAM roles GitHub Actions can assume WITHOUT any access key:
#        - wk2-gha-plan  : read-only, usable from pull requests
#        - wk2-gha-apply : can change things, usable ONLY from the approved
#                          "production" environment (main branch)

terraform {
  required_version = ">= 1.10" # needed for S3 native state locking (use_lockfile)
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region  = var.region
  profile = var.aws_profile
  default_tags {
    tags = { Project = "whos-knocking-v2", ManagedBy = "terraform-bootstrap" }
  }
}

variable "region" {
  type    = string
  default = "eu-north-1"
}

variable "aws_profile" {
  type    = string
  default = "knock2-tf"
}

variable "github_repo" {
  description = "owner/name of the GitHub repo allowed to deploy"
  type        = string
  default     = "Princessx0x0/whos-knocking-v2"
}

# GitHub's OIDC "sub" claim for repos created after 15 Jul 2026 embeds the
# immutable numeric IDs: repo:OWNER@OWNER_ID/REPO@REPO_ID:...
# (a renamed or re-created repo with the same name can't inherit this trust)
# https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens
variable "github_owner_id" {
  type    = number
  default = 213461720
}

variable "github_repo_id" {
  type    = number
  default = 1516412786
}

locals {
  owner          = split("/", var.github_repo)[0]
  repo           = split("/", var.github_repo)[1]
  subject_prefix = "repo:${local.owner}@${var.github_owner_id}/${local.repo}@${var.github_repo_id}"
}

data "aws_caller_identity" "me" {}

# ---------- 1. Remote state bucket ----------
resource "aws_s3_bucket" "tfstate" {
  #checkov:skip=CKV_AWS_18:Access logging needs a second bucket; CloudTrail management events already record who changed it
  #checkov:skip=CKV_AWS_144:Cross-region replication doubles cost for state; the new-style account is single-region anyway
  #checkov:skip=CKV_AWS_145:SSE-S3 (AES256) is enough here; a customer-managed KMS key costs $1/month and adds no isolation in a one-person account
  #checkov:skip=CKV2_AWS_62:Nothing consumes S3 events; only Terraform reads this bucket
  bucket = "wk2-tfstate-${data.aws_caller_identity.me.account_id}"
}

resource "aws_s3_bucket_versioning" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id
  versioning_configuration { status = "Enabled" } # lets you roll back a broken state file
}

resource "aws_s3_bucket_server_side_encryption_configuration" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id
  rule {
    id     = "old-state-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

resource "aws_s3_bucket_public_access_block" "tfstate" {
  bucket                  = aws_s3_bucket.tfstate.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ---------- 2. GitHub OIDC provider ----------
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

# ---------- 3a. Plan role (pull requests, read-only) ----------
data "aws_iam_policy_document" "trust_plan" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      # only workflows triggered by a pull request in THIS repo
      # (fork PRs never get an OIDC token, so outsiders can't use it)
      values = ["${local.subject_prefix}:pull_request"]
    }
  }
}

resource "aws_iam_role" "gha_plan" {
  name                 = "wk2-gha-plan"
  assume_role_policy   = data.aws_iam_policy_document.trust_plan.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "plan_readonly" {
  role       = aws_iam_role.gha_plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

# plan also needs to read + lock the state file
data "aws_iam_policy_document" "state_access" {
  statement {
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.tfstate.arn]
  }
  statement {
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = ["${aws_s3_bucket.tfstate.arn}/*"]
  }
}

resource "aws_iam_role_policy" "plan_state" {
  name   = "tfstate-access"
  role   = aws_iam_role.gha_plan.id
  policy = data.aws_iam_policy_document.state_access.json
}

# ---------- 3b. Apply role (production environment ONLY) ----------
data "aws_iam_policy_document" "trust_apply" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      # only jobs running in the "production" GitHub environment,
      # which is locked to the main branch and needs your manual approval
      values = ["${local.subject_prefix}:environment:production"]
    }
  }
}

resource "aws_iam_role" "gha_apply" {
  name                 = "wk2-gha-apply"
  assume_role_policy   = data.aws_iam_policy_document.trust_apply.json
  max_session_duration = 3600
}

# Broad on services, but cannot touch IAM users or access keys,
# and can only manage IAM roles/policies whose names start with "wk2-".
resource "aws_iam_role_policy_attachment" "apply_poweruser" {
  role       = aws_iam_role.gha_apply.name
  policy_arn = "arn:aws:iam::aws:policy/PowerUserAccess"
}

data "aws_iam_policy_document" "apply_iam_scoped" {
  statement {
    sid = "ManageOnlyKnockRolesAndPolicies"
    actions = [
      "iam:CreateRole", "iam:DeleteRole", "iam:GetRole", "iam:TagRole", "iam:UntagRole",
      "iam:UpdateRole", "iam:UpdateAssumeRolePolicy", "iam:PassRole",
      "iam:PutRolePolicy", "iam:GetRolePolicy", "iam:DeleteRolePolicy", "iam:ListRolePolicies",
      "iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:ListAttachedRolePolicies",
      "iam:ListInstanceProfilesForRole",
      "iam:CreateInstanceProfile", "iam:DeleteInstanceProfile", "iam:GetInstanceProfile",
      "iam:AddRoleToInstanceProfile", "iam:RemoveRoleFromInstanceProfile", "iam:TagInstanceProfile",
      "iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy", "iam:GetPolicyVersion",
      "iam:ListPolicyVersions", "iam:CreatePolicyVersion", "iam:DeletePolicyVersion", "iam:TagPolicy"
    ]
    resources = [
      "arn:aws:iam::${data.aws_caller_identity.me.account_id}:role/wk2-*",
      "arn:aws:iam::${data.aws_caller_identity.me.account_id}:instance-profile/wk2-*",
      "arn:aws:iam::${data.aws_caller_identity.me.account_id}:policy/wk2-*"
    ]
  }
  statement {
    sid       = "NeverTouchThePipelineRolesThemselves"
    effect    = "Deny"
    actions   = ["iam:*"]
    resources = [aws_iam_role.gha_plan.arn, aws_iam_role.gha_apply.arn]
  }
}

resource "aws_iam_role_policy" "apply_iam" {
  name   = "wk2-scoped-iam"
  role   = aws_iam_role.gha_apply.id
  policy = data.aws_iam_policy_document.apply_iam_scoped.json
}

resource "aws_iam_role_policy" "apply_state" {
  name   = "tfstate-access"
  role   = aws_iam_role.gha_apply.id
  policy = data.aws_iam_policy_document.state_access.json
}

# ---------- Outputs you paste into GitHub ----------
output "state_bucket" { value = aws_s3_bucket.tfstate.bucket }
output "plan_role_arn" { value = aws_iam_role.gha_plan.arn }
output "apply_role_arn" { value = aws_iam_role.gha_apply.arn }
