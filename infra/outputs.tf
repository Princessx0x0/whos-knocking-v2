output "decoy_ip" {
  description = "Point the Cloudflare A record (DNS only) for decoy_domain here"
  value       = aws_eip.decoy.public_ip
}

output "decoy_instance_id" {
  description = "For: aws ssm start-session --target <id>"
  value       = aws_instance.decoy.id
}

output "logs_bucket" {
  value = aws_s3_bucket.logs.bucket
}

output "n8n_instance_id" {
  description = "aws ssm start-session --target <id> --document-name AWS-StartPortForwardingSession --parameters portNumber=5678,localPortNumber=5678"
  value       = aws_instance.n8n.id
}

output "n8n_agent_role_arn" {
  description = "Paste into n8n's AWS (Assume Role) credential"
  value       = aws_iam_role.n8n_agent.arn
}
