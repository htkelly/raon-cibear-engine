# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# The single Packer template used to build every lab image. It is deliberately
# generic: what makes one image differ from another lives entirely in its
# image manifest (images/<name>.yaml), not here. See docs/adr/0009.
#
# cli.py supplies every variable below as -var arguments, drawn from the image
# manifest and the base-OS catalog, and generates a throwaway playbook whose
# roles list comes straight from the manifest. Build an image with:
#
#   python cli.py build --image <name>
#
# Adding a new image requires no edit to this file.

packer {
  required_plugins {
    amazon = {
      version = ">= 1.3.0"
      source  = "github.com/hashicorp/amazon"
    }
    ansible = {
      version = ">= 1.1.0"
      source  = "github.com/hashicorp/ansible"
    }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "image_name" {
  type        = string
  description = "Name of the image being built, e.g. lab-web. Becomes the AMI name prefix."
}

variable "image_description" {
  type    = string
  default = ""
}

# The following four come from the base-OS catalog entry named by the
# manifest's base_os field, so the Canonical owner ID and AMI name filter
# are written down once rather than repeated per image.
variable "base_ami_owner" {
  type        = string
  description = "AWS account ID owning the source AMI, e.g. Canonical's 099720109477."
}

variable "base_ami_filter" {
  type        = string
  description = "AMI name filter used to resolve the most recent source image."
}

variable "communicator" {
  type        = string
  default     = "ssh"
  description = "How Packer connects to the build instance: ssh for Linux, winrm for Windows."
}

variable "username" {
  type        = string
  description = "Login user on the source AMI, e.g. ubuntu."
}

variable "instance_type" {
  type    = string
  default = "t3.micro"
}

variable "playbook_file" {
  type        = string
  description = "Path to the playbook cli.py generated from the manifest's roles list."
}

variable "roles_path" {
  type        = string
  description = "Directory holding the shared Ansible role library."
}

variable "root_device_name" {
  type        = string
  description = "Root block device name registered on the source AMI, e.g. /dev/sda1 for Ubuntu, /dev/xvda for Debian. A per-vendor fact from the base-OS catalog, not per-image."
}

variable "root_volume_size_gb" {
  type        = number
  default     = 8
  description = "Root volume size in GB. 8 matches the untouched default for both current base OSes; only an image whose roles need meaningfully more disk should override it."
}

# Resolve the source AMI at build time rather than hardcoding an ID that would
# go stale as the vendor publishes updates. Both the owner and the filter are
# parameterised so the same block serves every base OS in the catalog.
data "amazon-ami" "base" {
  region = var.region
  filters = {
    name                = var.base_ami_filter
    root-device-type    = "ebs"
    virtualization-type = "hvm"
  }
  most_recent = true
  owners      = [var.base_ami_owner]
}

source "amazon-ebs" "image" {
  region     = var.region
  source_ami = data.amazon-ami.base.id
  # t3.micro keeps build cost near zero; the image is built once by the
  # educator and reused across every student deployment.
  instance_type = var.instance_type
  communicator  = var.communicator
  ssh_username  = var.username
  # Timestamp suffix ensures each build produces a unique AMI name.
  ami_name        = "${var.image_name}-{{timestamp}}"
  ami_description = var.image_description

  # Explicit even when root_volume_size_gb is left at its 8GB default: getting
  # device_name wrong silently attaches an extra, unused volume instead of
  # resizing the real one, so this is worth stating rather than omitting.
  launch_block_device_mappings {
    device_name           = var.root_device_name
    volume_size           = var.root_volume_size_gb
    volume_type           = "gp3"
    delete_on_termination = true
  }

  tags = {
    Name    = var.image_name
    Builder = "packer"
  }
}

build {
  sources = ["source.amazon-ebs.image"]

  provisioner "ansible" {
    playbook_file = var.playbook_file
    # ANSIBLE_REMOTE_TMP avoids permission issues when Ansible writes temporary
    # files on the remote instance running as the login user. ANSIBLE_ROLES_PATH
    # points at the shared role library so the generated playbook — which lives
    # elsewhere and contains nothing but a roles list — can resolve them.
    ansible_env_vars = [
      "ANSIBLE_REMOTE_TMP=/tmp/.ansible",
      "ANSIBLE_ROLES_PATH=${var.roles_path}",
    ]
    # use_proxy=false has Ansible connect directly to the instance over SSH
    # rather than proxying through the Packer process, avoiding SCP issues.
    use_proxy = false
  }

  # cli.py reads this to learn the resulting AMI ID and record it in the
  # image registry. The file itself is throwaway — the registry is the
  # durable record (see docs/adr/0009).
  post-processor "manifest" {
    output     = "${path.root}/manifest.json"
    strip_path = true
  }
}
