# Security-as-code: our OWN architecture rules, checked against every
# `terraform plan` before it can be applied. Run with:
#   terraform show -json tfplan > plan.json && conftest test plan.json -p policy
package main

import rego.v1

# Resources that are being created or updated in this plan
changes contains rc if {
	some rc in input.resource_changes
	some action in rc.change.actions
	action in {"create", "update"}
}

world_cidrs := {"0.0.0.0/0", "::/0"}

# Rule 1: only the decoy may face the internet, and only on 80/443.
deny contains msg if {
	some rc in changes
	rc.type == "aws_vpc_security_group_ingress_rule"
	rule := rc.change.after
	world_open(rule)
	not startswith(rc.name, "decoy_")
	msg := sprintf("%s: only decoy_* ingress rules may be open to the internet", [rc.address])
}

deny contains msg if {
	some rc in changes
	rc.type == "aws_vpc_security_group_ingress_rule"
	rule := rc.change.after
	world_open(rule)
	not rule.from_port in {80, 443}
	msg := sprintf("%s: internet-facing port %v is not 80 or 443", [rc.address, rule.from_port])
}

deny contains msg if {
	some rc in changes
	rc.type == "aws_vpc_security_group_ingress_rule"
	rule := rc.change.after
	world_open(rule)
	rule.from_port != rule.to_port
	msg := sprintf("%s: internet-facing rules must open a single port, not a range", [rc.address])
}

# Rule 2: no inline ingress blocks (they hide from Rule 1).
deny contains msg if {
	some rc in changes
	rc.type == "aws_security_group"
	count(object.get(rc.change.after, "ingress", [])) > 0
	msg := sprintf("%s: use aws_vpc_security_group_ingress_rule resources, not inline ingress", [rc.address])
}

# Rule 3: the n8n box gets ZERO inbound rules, from anywhere.
deny contains msg if {
	some rc in changes
	rc.type == "aws_vpc_security_group_ingress_rule"
	startswith(rc.name, "n8n")
	msg := sprintf("%s: the n8n security group must have no inbound rules", [rc.address])
}

# Rule 4: every instance uses IMDSv2 and an encrypted disk.
deny contains msg if {
	some rc in changes
	rc.type == "aws_instance"
	not imdsv2_required(rc.change.after)
	msg := sprintf("%s: IMDSv2 must be required (metadata_options.http_tokens = required)", [rc.address])
}

deny contains msg if {
	some rc in changes
	rc.type == "aws_instance"
	some disk in rc.change.after.root_block_device
	disk.encrypted != true
	msg := sprintf("%s: root volume must be encrypted", [rc.address])
}

# Rule 5: no IAM users or long-lived access keys created by the pipeline.
deny contains msg if {
	some rc in changes
	rc.type in {"aws_iam_user", "aws_iam_access_key"}
	msg := sprintf("%s: no IAM users/access keys in this project (use roles)", [rc.address])
}

world_open(rule) if rule.cidr_ipv4 in world_cidrs

world_open(rule) if rule.cidr_ipv6 in world_cidrs

imdsv2_required(after) if {
	some m in after.metadata_options
	m.http_tokens == "required"
}

# Rule 6: no server gets destroyed or replaced by accident.
# To replace one on purpose, add its address to policy/data/allow_replace.json
# in the same PR, so the intent is reviewed like any other change.
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_instance"
	"delete" in rc.change.actions
	not rc.address in allowed_replacements
	msg := sprintf("%s: would be destroyed/replaced. If intended, add it to policy/data/allow_replace.json", [rc.address])
}

allowed_replacements contains a if {
	some a in data.allow_replace.addresses
}
