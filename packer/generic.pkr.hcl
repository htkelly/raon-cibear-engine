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
#
# There are two sources rather than one because Windows and Linux builds differ
# in ways a single source cannot express: the communicator and its credentials,
# the need for a user_data bootstrap to open WinRM at all, and — the one that
# actually matters for correctness — a mandatory sysprep step before capture.
# cli.py selects between them with -only, based on the base OS's communicator.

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

# The following come from the base-OS catalog entry named by the manifest's
# base_os field, so the vendor owner ID and AMI name filter are written down
# once rather than repeated per image.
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
  description = "Root volume size in GB. 8 matches the untouched default for both current Linux base OSes; only an image whose roles need meaningfully more disk should override it. Windows needs considerably more — see the windows-2022 catalog entry."
}

variable "winrm_password" {
  type      = string
  default   = ""
  sensitive = true
  # Generated fresh per build by cli.py and passed through the environment as
  # PKR_VAR_winrm_password rather than as a -var argument, so it does not
  # appear in the process list. Unused by the Linux source.
  description = "Password Packer authenticates to a Windows build instance with. Set by cli.py; never authored."
}

variable "build_source_cidrs" {
  type    = list(string)
  default = ["0.0.0.0/0"]
  # Packer's default is to open the communicator's port to the whole internet
  # for the life of the build. cli.py narrows this to the builder's own public
  # IP. It matters most for Windows, where the listener is unencrypted WinRM
  # with Basic auth enabled (see bootstrap-windows.ps1.pkrtpl), but an SSH
  # listener open to everyone is not something to leave on either.
  description = "CIDRs allowed to reach the temporary build instance. Set by cli.py to the builder's public IP."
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

locals {
  # Shared between both sources so the two blocks differ only where they must.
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
  region     = var.region
  source_ami = data.amazon-ami.base.id
  # t3.micro keeps build cost near zero; the image is built once by the
  # educator and reused across every student deployment.
  instance_type = var.instance_type
  communicator  = "ssh"
  ssh_username  = var.username

  ami_name        = local.ami_name
  ami_description = var.image_description

  temporary_security_group_source_cidrs = var.build_source_cidrs

  # Explicit even when root_volume_size_gb is left at its 8GB default: getting
  # device_name wrong silently attaches an extra, unused volume instead of
  # resizing the real one, so this is worth stating rather than omitting.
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

  # Amazon's stock Windows AMIs do not accept WinRM until something enables it,
  # so the bootstrap below runs as user_data before Packer tries to connect.
  # It also sets the password Packer authenticates with.
  communicator   = "winrm"
  winrm_username = var.username
  winrm_password = var.winrm_password
  # Plain HTTP: the listener is reachable only from build_source_cidrs and the
  # instance lives for one build. See bootstrap-windows.ps1.pkrtpl for the full
  # reasoning on why this is an acceptable trade here and nowhere else.
  winrm_use_ssl  = false
  winrm_insecure = true
  # Windows takes far longer than Linux to reach a state where WinRM answers —
  # well past the 30m default on a small instance.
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

  provisioner "ansible" {
    only          = ["amazon-ebs.windows"]
    playbook_file = var.playbook_file
    # No ANSIBLE_REMOTE_TMP here: Ansible's PowerShell shell plugin ignores it
    # and uses $env:TEMP regardless (ansible/ansible#25794), so setting it would
    # be a Unix path that quietly does nothing.
    ansible_env_vars = [
      "ANSIBLE_ROLES_PATH=${var.roles_path}",
    ]
    # The provisioner detects the WinRM communicator and sets ansible_connection
    # itself, but not the scheme or transport — these must match what
    # bootstrap-windows.ps1.pkrtpl actually configured on the instance.
    extra_arguments = [
      "-e", "ansible_winrm_scheme=http",
      "-e", "ansible_winrm_transport=basic",
      "-e", "ansible_port=5985",
      "-e", "ansible_winrm_server_cert_validation=ignore",
    ]
    use_proxy = false
  }

  # Mandatory, not optional. An AMI captured from a Windows instance that has
  # not been generalised keeps that instance's identity and, more to the point
  # here, the build-time Administrator password — and EC2Launch will not
  # reliably run user_data on instances derived from it. Since a deployed
  # Windows machine gets its Lab Password from user_data
  # (terraform/machine-userdata.ps1.tpl), skipping this would produce images
  # that appear to build correctly and then fail to be logged into.
  #
  # --shutdown lets Packer capture the AMI once the instance stops, which is
  # what AWS's own guidance prescribes for EC2Launch v2 (Server 2022).
  provisioner "powershell" {
    only = ["amazon-ebs.windows"]
    inline = [
      "& 'C:\\Program Files\\Amazon\\EC2Launch\\EC2Launch.exe' sysprep --shutdown",
    ]
  }

  # cli.py reads this to learn the resulting AMI ID and record it in the
  # image registry. The file itself is throwaway — the registry is the
  # durable record (see docs/adr/0009).
  post-processor "manifest" {
    output     = "${path.root}/manifest.json"
    strip_path = true
  }
}
