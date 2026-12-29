package main

import rego.v1

ingress(name, cidr, from, to) := {
	"address": sprintf("aws_vpc_security_group_ingress_rule.%s", [name]),
	"type": "aws_vpc_security_group_ingress_rule",
	"name": name,
	"change": {"actions": ["create"], "after": {"cidr_ipv4": cidr, "from_port": from, "to_port": to}},
}

instance(tokens, encrypted) := {
	"address": "aws_instance.x",
	"type": "aws_instance",
	"name": "x",
	"change": {"actions": ["create"], "after": {
		"metadata_options": [{"http_tokens": tokens}],
		"root_block_device": [{"encrypted": encrypted}],
	}},
}

test_decoy_https_allowed if {
	count(deny) == 0 with input as {"resource_changes": [ingress("decoy_https", "0.0.0.0/0", 443, 443)]}
}

test_ssh_to_world_denied if {
	count(deny) > 0 with input as {"resource_changes": [ingress("decoy_ssh", "0.0.0.0/0", 22, 22)]}
}

test_non_decoy_world_rule_denied if {
	count(deny) > 0 with input as {"resource_changes": [ingress("app_https", "0.0.0.0/0", 443, 443)]}
}

test_port_range_denied if {
	count(deny) > 0 with input as {"resource_changes": [ingress("decoy_wide", "0.0.0.0/0", 80, 443)]}
}

test_n8n_any_inbound_denied if {
	count(deny) > 0 with input as {"resource_changes": [ingress("n8n_from_vpc", "10.42.0.0/16", 5678, 5678)]}
}

test_private_rule_allowed if {
	count(deny) == 0 with input as {"resource_changes": [ingress("internal_db", "10.42.0.0/16", 5432, 5432)]}
}

test_imdsv1_denied if {
	count(deny) > 0 with input as {"resource_changes": [instance("optional", true)]}
}

test_unencrypted_disk_denied if {
	count(deny) > 0 with input as {"resource_changes": [instance("required", false)]}
}

test_good_instance_allowed if {
	count(deny) == 0 with input as {"resource_changes": [instance("required", true)]}
}

test_access_key_denied if {
	count(deny) > 0 with input as {"resource_changes": [{
		"address": "aws_iam_access_key.k", "type": "aws_iam_access_key", "name": "k",
		"change": {"actions": ["create"], "after": {}},
	}]}
}

test_deletes_ignored if {
	r := ingress("old_ssh", "0.0.0.0/0", 22, 22)
	d := object.union(r, {"change": {"actions": ["delete"], "after": null}})
	count(deny) == 0 with input as {"resource_changes": [d]}
}

replace_decoy := {
	"address": "aws_instance.decoy", "type": "aws_instance", "name": "decoy",
	"change": {"actions": ["delete", "create"], "after": {
		"metadata_options": [{"http_tokens": "required"}],
		"root_block_device": [{"encrypted": true}],
	}},
}

test_instance_replacement_denied if {
	count(deny) > 0 with input as {"resource_changes": [replace_decoy]}
		with data.allow_replace as {"addresses": []}
}

test_instance_replacement_allowed_when_listed if {
	count(deny) == 0 with input as {"resource_changes": [replace_decoy]}
		with data.allow_replace as {"addresses": ["aws_instance.decoy"]}
}
