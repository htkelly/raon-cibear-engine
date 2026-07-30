# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# Provisions the complete lab infrastructure:
#   - A VPC with public and private subnets and an internet gateway
#   - A gateway EC2 instance in the public subnet (WireGuard VPN + Guacamole)
#   - Per-machine security groups and EC2 instances in the private subnet
#
# Lab machines sit in the private subnet with no direct internet route.
# Students reach them through the gateway via WireGuard VPN or Guacamole.
# Private IPs are assigned deterministically so the gateway's Guacamole config
# (which references those IPs) stays stable across re-deploys.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  # Remote state stored in S3, configured by cli.py at init time.
  # This allows state to persist across terminal sessions and machines without
  # committing it to the repository.
  backend "s3" {}
}

# Region and credentials are picked up from the environment or ~/.aws config.
# cli.py does not pass them explicitly so students can use standard AWS tooling.
provider "aws" {}

# Discover available AZs at deploy time so subnets are never placed in an AZ
# that doesn't support the required instance types (e.g. us-east-1e drops t3.micro).
# Both subnets are placed in the same AZ — the first one returned alphabetically.
data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  # Filter to only enabled machines. Disabled machines are tracked in the YAML
  # for documentation purposes but are skipped by Terraform to avoid charges.
  enabled_machines     = { for m in var.lab.machines : m.name => m if m.enabled }
  enabled_machine_list = [for m in var.lab.machines : m if m.enabled]

  # Separate machines by subnet so IPs are allocated from the correct CIDR.
  # Both lists preserve the order machines appear in the lab YAML.
  public_machine_list  = [for m in local.enabled_machine_list : m if m.subnet == "public"]
  private_machine_list = [for m in local.enabled_machine_list : m if m.subnet == "private"]

  # Assign deterministic private IPs starting at .10 within each subnet.
  # (The first four addresses in every AWS subnet are reserved, and .1 is the VPC router.)
  machine_ips = merge(
    { for idx, m in local.public_machine_list :
    m.name => cidrhost(var.lab.network.public_subnet_cidr, 10 + idx) },
    { for idx, m in local.private_machine_list :
    m.name => cidrhost(var.lab.network.private_subnet_cidr, 10 + idx) }
  )

  # Map each machine to its target subnet resource.
  machine_subnet_ids = {
    for name, m in local.enabled_machines :
    name => m.subnet == "public" ? aws_subnet.public.id : aws_subnet.private.id
  }

  # Public subnet machines are reachable from the student's allowed CIDRs;
  # private subnet machines are reachable only from within the VPC.
  #
  # A machine naming other machines in `ingress_from` overrides both: it accepts
  # traffic only from those machines' addresses. That is what lets a lab express
  # segmentation *within* the private subnet — without it every private machine
  # can reach every other one, so a "pivot" through a jump host is something a
  # student can simply skip. Note this also excludes the gateway, so a machine
  # restricted this way has no working Guacamole connection and should declare
  # guac_protocol "none"; reaching it is the exercise.
  machine_ingress_cidrs = {
    for name, m in local.enabled_machines :
    name => length(m.ingress_from) > 0 ? [
      for source in m.ingress_from : "${local.machine_ips[source]}/32"
      ] : (
      # Public machines add the VPC CIDR to the student's own CIDRs. Without it
      # the gateway — which lives inside the VPC — cannot reach them, so a
      # public machine's Guacamole connection times out and no other lab
      # machine can talk to it either. The student's CIDR alone was the
      # original behaviour and made a public machine's guac_protocol a lie.
      m.subnet == "public" ? concat(var.lab.gateway_allowed_cidrs, [var.lab.network.vpc_cidr]) : [var.lab.network.vpc_cidr]
    )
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
  # Attached to the VPC so the public subnet can reach the internet.
  # Private subnet machines have no route to this gateway.
  vpc_id = aws_vpc.lab.id
  tags   = { Name = var.lab.name }
}

# ---------------------------------------------------------------------------
# Subnets
# ---------------------------------------------------------------------------

resource "aws_subnet" "public" {
  # The gateway lives here. map_public_ip_on_launch gives it an internet-
  # reachable IP so students can reach WireGuard and Guacamole directly.
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = var.lab.network.public_subnet_cidr
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = true
  tags                    = { Name = "${var.lab.name}-public" }
}

resource "aws_subnet" "private" {
  # Lab machines live here. No public IPs, no internet route.
  # Machines are reachable only through the gateway (VPN or Guacamole proxy).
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
  # No default route. Private subnet machines cannot initiate outbound internet
  # connections. This is intentional — machines use pre-baked AMIs so they do
  # not need internet access after boot. A NAT gateway would be needed if they did.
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
    # Unrestricted outbound — the gateway must reach Docker Hub to pull
    # Guacamole images and must forward WireGuard traffic into the VPC.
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

  # source_dest_check must be disabled so the gateway can forward packets
  # between the WireGuard tunnel (wg0) and the private subnet. AWS drops
  # forwarded traffic by default when source/dest don't match the instance IP.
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

  # Forces re-provisioning if WireGuard keys or machine config change, since
  # user_data only runs automatically on first boot otherwise.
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
    # Only open the ports declared for this machine in the lab YAML.
    # Ingress is restricted to the VPC CIDR — machines are reachable only
    # from the gateway or from other machines inside the VPC, not from the internet.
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
  subnet_id     = local.machine_subnet_ids[each.key]

  # Static private IPs make the Guacamole connection config stable — the
  # gateway user_data references these IPs directly, so they must not change.
  private_ip             = local.machine_ips[each.key]
  vpc_security_group_ids = [aws_security_group.machine[each.key].id]
  key_name               = var.lab.ssh_key_name

  # Windows and Linux need entirely different boot scripts for the same job
  # (deliver the Lab Password to the login user), so the os_family declared in
  # the lab YAML selects between them. The Windows template is a <powershell>
  # block; the Linux one is a shebang script cloud-init runs. See docs/adr/0019.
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

  # Ensures password and VNC setup re-runs if the password or protocol changes.
  user_data_replace_on_change = true

  tags = { Name = "${var.lab.name}-${each.key}" }
}
