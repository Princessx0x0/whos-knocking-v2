variable "region" {
  type    = string
  default = "eu-north-1"
}

variable "decoy_domain" {
  description = "Subdomain the decoy serves HTTPS on (Cloudflare A record -> decoy_ip, DNS only / grey cloud)"
  type        = string
}

variable "caddy_version" {
  description = "Pinned Caddy release installed on the decoy"
  type        = string
  default     = "2.11.9"
}

variable "caddy_sha512" {
  description = "SHA-512 of caddy_<version>_linux_arm64.tar.gz from Caddy's official checksums file"
  type        = string
  default     = "9e5e76d7888542924de2c25353ae87c5f77e2a22c5b1198633cae13688922282e05383d142599205c88d8d80eee5e967d291214d7abce4835329a191b20dd6e0"
}
