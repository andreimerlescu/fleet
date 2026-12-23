# Hardened Terraform example for provisioning an AWS EC2 Docker cluster
# managed by `fleet` via Terraform output (`--tf-dir deploy/terraform/docker-cluster`).
#
# Supply GitLab HTTP backend credentials at runtime via TF_HTTP_USERNAME and
# TF_HTTP_PASSWORD (or via `fleet --gitlab-token-file /path/to/0600/token`).
# Never commit tokens, private keys, or .tfstate files.

terraform {
  required_version = ">= 1.6.0"

  backend "http" {
    address                = "https://gitlab.com/api/v4/projects/PROJECT_ID/terraform/state/docker-cluster-tfstate"
    lock_address           = "https://gitlab.com/api/v4/projects/PROJECT_ID/terraform/state/docker-cluster-tfstate/lock"
    lock_method            = "POST"
    unlock_address         = "https://gitlab.com/api/v4/projects/PROJECT_ID/terraform/state/docker-cluster-tfstate/lock"
    unlock_method          = "DELETE"
    skip_cert_verification = false
    retry_max              = 3
    retry_wait_min         = 12
    retry_wait_max         = 30
  }

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "AWS region for the Docker fleet."
}

variable "availability_zone" {
  type        = string
  default     = "us-east-1d"
  description = "AWS availability zone."
}

variable "docker_instance_count" {
  type        = number
  default     = 3
  description = "Number of EC2 hosts in the fleet."
}

variable "ami_id" {
  type        = string
  default     = "ami-04a81a99f5ec58529"
  description = "Ubuntu 24.04 LTS AMI ID."
}

variable "instance_type" {
  type        = string
  default     = "t3.nano"
  description = "EC2 instance size."
}

variable "subnet_id" {
  type        = string
  description = "Target AWS VPC subnet ID."
}

variable "security_group_ids" {
  type        = list(string)
  description = "AWS VPC security group IDs restricting SSH access."
}

variable "ssh_public_key" {
  type        = string
  description = "Ed25519 SSH public key injected into EC2 instances (never a private key)."
}

provider "aws" {
  region = var.aws_region
}

resource "aws_key_pair" "docker_cluster_sshkey" {
  key_name   = "fleet-docker-cluster-sshkey"
  public_key = var.ssh_public_key
}

resource "aws_instance" "docker_member" {
  count                       = var.docker_instance_count
  ami                         = var.ami_id
  instance_type               = var.instance_type
  subnet_id                   = var.subnet_id
  availability_zone           = var.availability_zone
  key_name                    = aws_key_pair.docker_cluster_sshkey.key_name
  monitoring                  = true
  associate_public_ip_address = true
  vpc_security_group_ids      = var.security_group_ids

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # Enforce IMDSv2
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size = 36
    volume_type = "gp3"
    encrypted   = true
  }

  tags = {
    Name      = "fleet-docker-member-${count.index}"
    ManagedBy = "Terraform"
  }

  user_data = <<-EOT
    #!/bin/bash
    set -euo pipefail
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends ca-certificates curl gnupg jq htop
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    echo \
      "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu \
      $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
      > /etc/apt/sources.list.d/docker.list
    apt-get update
    apt-get install -y --no-install-recommends docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    systemctl enable --now docker
    usermod -aG docker ubuntu
  EOT

  user_data_replace_on_change = false
}

output "instance_ids" {
  value = aws_instance.docker_member[*].id
}

output "private_ips" {
  value = aws_instance.docker_member[*].private_ip
}

output "public_ips" {
  value = aws_instance.docker_member[*].public_ip
}
