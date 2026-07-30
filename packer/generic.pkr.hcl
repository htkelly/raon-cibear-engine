# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# Builds every lab image. What makes one image differ from another lives in its
# manifest (images/<name>.yaml), not here, so adding an image needs no edit to
# this file:
#
#   python cli.py build --image <name>
#
# cli.py fills in every variable below from the manifest and the base-OS
# catalog, and generates the playbook from the manifest's roles list.
#
# The two sources exist because Windows and Linux builds need different
# communicators and credentials, a user_data bootstrap to open WinRM, and a
# sysprep step. cli.py picks one with -only, based on the base OS.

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

# The following come from the base-OS catalog entry named by the manifest.
variable "base_ami_owner" {
  type        = string
  description = "AWS account ID owning the source AMI, e.g. Canonical's 099720109477."
}

variable "base_ami_filter" {
  type        = string
  description = "AMI name filter used to resolve the most recent source image."
}

variable "username" {
  type        = string
  description = "Login user on the source AMI, e.g. ubuntu for Linux or Administrator for Windows."
}

variable "instance_type" {
  type    = string
  default = "c6a.large"
  # Sized for build speed, not for running the lab: the instance lives only as
  # long as the build. cli.py always sets this, so the default here only
  # applies to a packer build run by hand.
  description = "Instance type to build on. Unrelated to the instance_type a lab definition gives its machines."
}

variable "playbook_file" {
  type        = string
  description = "Path to the playbook cli.py generated from the manifest's roles list."
}

variable "manifest_output" {
  type    = string
  default = "manifest.json"
  # cli.py always sets this to a PID-suffixed path so concurrent builds don't
  # race on the same file; the default only applies to a packer build run by
  # hand, resolved relative to this template's directory like the old
  # hardcoded path was.
  description = "Path Packer writes the post-build manifest (containing the AMI ID) to."
}

variable "roles_path" {
  type        = string
  description = "Directory holding the shared Ansible role library."
}

variable "root_device_name" {
  type        = string
  description = "Root block device name on the source AMI, e.g. /dev/sda1 for Ubuntu or /dev/xvda for Debian. Comes from the base-OS catalog."
}

variable "root_volume_size_gb" {
  type        = number
  default     = 8
  description = "Root volume size in GB. Override only for an image whose roles need more disk. Windows needs at least 30 — see the windows-2022 catalog entry."
}

variable "winrm_password" {
  type      = string
  default   = ""
  sensitive = true
  # Passed through the environment as PKR_VAR_winrm_password rather than as a
  # -var, so it stays out of the process list. Unused by the Linux source.
  description = "Password Packer authenticates to a Windows build instance with. Set by cli.py; never authored."
}

variable "build_source_cidrs" {
  type    = list(string)
  default = ["0.0.0.0/0"]
  # Packer would otherwise open the communicator's port to the whole internet
  # for the life of the build.
  description = "CIDRs allowed to reach the temporary build instance. Set by cli.py to the builder's public IP."
}

# Resolved at build time rather than hardcoded, since a pinned AMI ID goes
# stale as the vendor publishes updates.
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

locals {
  # Shared, so the two sources differ only where they must.
  ami_name    = "${var.image_name}-{{timestamp}}"
  common_tags = { Name = var.image_name, Builder = "packer" }
  block_device = {
    device_name           = var.root_device_name
    volume_size           = var.root_volume_size_gb
    volume_type           = "gp3"
    delete_on_termination = true
  }
}

source "amazon-ebs" "linux" {
  region        = var.region
  source_ami    = data.amazon-ami.base.id
  instance_type = var.instance_type
  communicator  = "ssh"
  ssh_username  = var.username

  ami_name        = local.ami_name
  ami_description = var.image_description

  temporary_security_group_source_cidrs = var.build_source_cidrs

  # Always set: a wrong device_name silently attaches an extra unused volume
  # rather than resizing the real one.
  launch_block_device_mappings {
    device_name           = local.block_device.device_name
    volume_size           = local.block_device.volume_size
    volume_type           = local.block_device.volume_type
    delete_on_termination = local.block_device.delete_on_termination
  }

  tags = local.common_tags
}

source "amazon-ebs" "windows" {
  region        = var.region
  source_ami    = data.amazon-ami.base.id
  instance_type = var.instance_type

  # Stock Windows AMIs do not accept WinRM until something enables it, so the
  # bootstrap below runs as user_data first and sets this password.
  communicator   = "winrm"
  winrm_username = var.username
  winrm_password = var.winrm_password
  # Plain HTTP. Acceptable only because the listener is reachable solely from
  # build_source_cidrs and the instance lives for one build.
  winrm_use_ssl  = false
  winrm_insecure = true
  # Windows can take well past the 30m default to answer on a small instance.
  winrm_timeout = "45m"

  user_data = templatefile("${path.root}/bootstrap-windows.ps1.pkrtpl", {
    winrm_password = var.winrm_password
  })

  ami_name        = local.ami_name
  ami_description = var.image_description

  temporary_security_group_source_cidrs = var.build_source_cidrs

  launch_block_device_mappings {
    device_name           = local.block_device.device_name
    volume_size           = local.block_device.volume_size
    volume_type           = local.block_device.volume_type
    delete_on_termination = local.block_device.delete_on_termination
  }

  tags = local.common_tags
}

build {
  sources = [
    "source.amazon-ebs.linux",
    "source.amazon-ebs.windows",
  ]

  provisioner "ansible" {
    only          = ["amazon-ebs.linux"]
    playbook_file = var.playbook_file
    # REMOTE_TMP avoids permission issues writing temporary files as the login
    # user; ROLES_PATH lets the generated playbook resolve the shared roles.
    ansible_env_vars = [
      "ANSIBLE_REMOTE_TMP=/tmp/.ansible",
      "ANSIBLE_ROLES_PATH=${var.roles_path}",
    ]
    # Connect directly rather than proxying through Packer, avoiding SCP
    # issues.
    use_proxy = false
  }

  provisioner "ansible" {
    only          = ["amazon-ebs.windows"]
    playbook_file = var.playbook_file
    # No REMOTE_TMP: Ansible's PowerShell plugin ignores it.
    ansible_env_vars = [
      "ANSIBLE_ROLES_PATH=${var.roles_path}",
    ]
    # The provisioner sets ansible_connection itself, but not the scheme or
    # transport — these must match what bootstrap-windows.ps1.pkrtpl configured.
    extra_arguments = [
      "-e", "ansible_winrm_scheme=http",
      "-e", "ansible_winrm_transport=basic",
      "-e", "ansible_port=5985",
      "-e", "ansible_winrm_server_cert_validation=ignore",
    ]
    use_proxy = false
  }

  # Mandatory. An AMI captured without generalising keeps the build-time
  # Administrator password, and EC2Launch will not reliably run user_data on
  # instances derived from it — which is how a deployed Windows machine gets
  # its Lab Password. Skipping this yields images that build fine and then
  # cannot be logged into. --shutdown lets Packer capture once it stops.
  provisioner "powershell" {
    only = ["amazon-ebs.windows"]
    inline = [
      "& 'C:\\Program Files\\Amazon\\EC2Launch\\EC2Launch.exe' sysprep --shutdown",
    ]
  }

  # Throwaway: cli.py reads the AMI ID out of it and records that in the image
  # registry, which is the durable record.
  post-processor "manifest" {
    output     = var.manifest_output
    strip_path = true
  }
}
