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
