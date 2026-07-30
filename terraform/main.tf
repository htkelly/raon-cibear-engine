# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# Provisions the lab infrastructure: a VPC with public and private subnets, a
# gateway instance running WireGuard and Guacamole, and one instance per lab
# machine. Lab machines have no internet route and are reachable only through
# the gateway.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  # Configured by cli.py at init time, so state persists across sessions
  # without being committed.
  #
  # use_lockfile: S3-native locking (Terraform >= 1.11, no DynamoDB table
  # needed) so two concurrent `cli.py deploy` runs against the same lab fail
  # loudly instead of corrupting state.
  backend "s3" {
    use_lockfile = true
  }
}

# Region and credentials come from the environment or ~/.aws config.
provider "aws" {}

# Resolved at deploy time so subnets never land in an AZ that lacks the
# required instance types. Both subnets share the first AZ returned.
data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  # Machines left in the lab YAML but disabled are skipped, not billed.
  enabled_machines     = { for m in var.lab.machines : m.name => m if m.enabled }
  enabled_machine_list = [for m in var.lab.machines : m if m.enabled]

  # Deterministic private IPs from .10 upward, in lab YAML order, so the
  # gateway's Guacamole config stays stable across re-deploys. (AWS reserves
  # the first four addresses in every subnet.)
  machine_ips = {
    for idx, m in local.enabled_machine_list :
    m.name => cidrhost(var.lab.network.private_subnet_cidr, 10 + idx)
  }

  # By default a machine accepts traffic from anywhere in the VPC: the gateway
  # and the other lab machines. Naming machines in `ingress_from` narrows it to
  # just those, which is how a lab requires a pivot through a jump host. That
  # excludes the gateway too, so such a machine must set guac_protocol "none".
  machine_ingress_cidrs = {
    for name, m in local.enabled_machines :
    name => length(m.ingress_from) > 0 ? [
      for source in m.ingress_from : "${local.machine_ips[source]}/32"
    ] : [var.lab.network.vpc_cidr]
  }
}

# ---------------------------------------------------------------------------
# VPC and internet gateway
# ---------------------------------------------------------------------------

resource "aws_vpc" "lab" {
  cidr_block = var.lab.network.vpc_cidr
  tags       = { Name = var.lab.name }
}

resource "aws_internet_gateway" "lab" {
  # Reachable from the public subnet only; the private route table has no
  # route to it.
  vpc_id = aws_vpc.lab.id
  tags   = { Name = var.lab.name }
}

# ---------------------------------------------------------------------------
# Subnets
# ---------------------------------------------------------------------------

resource "aws_subnet" "public" {
  # The gateway lives here and needs an internet-reachable IP for WireGuard
  # and Guacamole.
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = var.lab.network.public_subnet_cidr
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = true
  tags                    = { Name = "${var.lab.name}-public" }
}

resource "aws_subnet" "private" {
  # Lab machines live here: no public IPs, no internet route.
  vpc_id            = aws_vpc.lab.id
  cidr_block        = var.lab.network.private_subnet_cidr
  availability_zone = data.aws_availability_zones.available.names[0]
  tags              = { Name = "${var.lab.name}-private" }
}

# ---------------------------------------------------------------------------
# Route tables
# ---------------------------------------------------------------------------

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }
  tags = { Name = "${var.lab.name}-public" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "private" {
  # No default route, so lab machines cannot reach the internet. They run from
  # pre-baked AMIs and need nothing after boot.
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "${var.lab.name}-private" }
}

resource "aws_route_table_association" "private" {
  subnet_id      = aws_subnet.private.id
  route_table_id = aws_route_table.private.id
}

# ---------------------------------------------------------------------------
# Gateway security group
# ---------------------------------------------------------------------------

resource "aws_security_group" "gateway" {
  name        = "${var.lab.name}-gateway"
  description = "Gateway: WireGuard VPN and Guacamole web UI"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "WireGuard VPN"
    from_port   = 51820
    to_port     = 51820
    protocol    = "udp"
    cidr_blocks = var.lab.gateway_allowed_cidrs
  }

  ingress {
    description = "Guacamole web UI"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = var.lab.gateway_allowed_cidrs
  }

  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.lab.gateway_allowed_cidrs
  }

  egress {
    # The gateway pulls Guacamole images from Docker Hub and forwards
    # WireGuard traffic into the VPC.
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.lab.name}-gateway" }
}

# ---------------------------------------------------------------------------
# Gateway instance
# ---------------------------------------------------------------------------

resource "aws_instance" "gateway" {
  ami                    = var.lab.gateway.ami_id
  instance_type          = var.lab.gateway.instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.gateway.id]
  key_name               = var.lab.ssh_key_name

  # Required to forward packets between the WireGuard tunnel and the private
  # subnet; AWS drops forwarded traffic otherwise.
  source_dest_check = false

  user_data = templatefile("${path.module}/gateway-userdata.sh.tpl", {
    server_private_key = var.lab.wireguard_server_private_key
    client_public_key  = var.lab.wireguard_client_public_key
    lab_password       = var.lab.lab_password
    machines = [
      for m in local.enabled_machine_list : {
        name          = m.name
        username      = m.username
        os_family     = m.os_family
        guac_protocol = m.guac_protocol
        private_ip    = local.machine_ips[m.name]
      }
    ]
  })

  # user_data only runs on first boot, so changing keys or machines needs a
  # replacement instance.
  user_data_replace_on_change = true

  tags = { Name = "${var.lab.name}-gateway" }
}

# ---------------------------------------------------------------------------
# Per-machine security groups and instances
# ---------------------------------------------------------------------------

resource "aws_security_group" "machine" {
  for_each = local.enabled_machines

  name        = "${var.lab.name}-${each.key}"
  description = "Security group for ${each.key}"
  vpc_id      = aws_vpc.lab.id

  dynamic "ingress" {
    # Only the ports declared for this machine in the lab YAML.
    for_each = each.value.open_ports
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = local.machine_ingress_cidrs[each.key]
    }
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.lab.name}-${each.key}" }
}

resource "aws_instance" "machine" {
  for_each = local.enabled_machines

  ami           = each.value.ami_id
  instance_type = each.value.instance_type
  subnet_id     = aws_subnet.private.id

  # Referenced directly by the gateway's Guacamole config, so it must be fixed.
  private_ip             = local.machine_ips[each.key]
  vpc_security_group_ids = [aws_security_group.machine[each.key].id]
  key_name               = var.lab.ssh_key_name

  # Both templates do the same job — deliver the Lab Password to the login
  # user — but Windows needs a PowerShell block and Linux a cloud-init script.
  user_data = each.value.os_family == "windows" ? templatefile(
    "${path.module}/machine-userdata.ps1.tpl", {
      lab_password = var.lab.lab_password
      username     = each.value.username
    }) : templatefile(
    "${path.module}/machine-userdata.sh.tpl", {
      lab_password  = var.lab.lab_password
      username      = each.value.username
      guac_protocol = each.value.guac_protocol
  })

  # Re-runs password and VNC setup when either changes.
  user_data_replace_on_change = true

  tags = { Name = "${var.lab.name}-${each.key}" }
}
