# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# The single input variable driving the whole deployment. cli.py serialises the
# lab YAML into terraform.tfvars.json, so there is nothing here for a student to
# fill in by hand.

variable "lab" {
  type = object({
    name = string
    # Only affects direct SSH to the gateway. Machines authenticate with the
    # Lab Password, so students need no EC2 key pair to deploy.
    ssh_key_name = optional(string)
    # Shared secret for SSH, VNC, RDP and the Guacamole web login on every
    # machine. Generated fresh per deploy.
    lab_password = string
    # Identifies this deploy. Carried through only so it becomes an output,
    # letting `cli.py status` recover the WireGuard config filename later.
    deployment_id = string

    # Who may reach the gateway on 51820/udp, 8080/tcp and 22/tcp. Defaults to
    # the student's current public IP.
    gateway_allowed_cidrs = list(string)

    # Fresh per deploy. The server keypair is embedded in the gateway's
    # user_data; the client keypair goes into the student's lab-<id>.conf.
    wireguard_server_private_key = string
    wireguard_server_public_key  = string
    wireguard_client_private_key = string
    wireguard_client_public_key  = string

    gateway = object({
      ami_id        = string
      instance_type = string
    })

    network = object({
      vpc_cidr            = string
      public_subnet_cidr  = string
      private_subnet_cidr = string
    })

    machines = list(object({
      name          = string
      enabled       = bool
      ami_id        = string
      username      = string # AMI login user, e.g. "ubuntu" or Debian's "admin"
      instance_type = string
      # Every lab machine runs in the private subnet; there is no per-machine
      # subnet choice.
      open_ports    = list(number)
      os_family     = string # "linux" or "windows"
      guac_protocol = string # "ssh", "vnc", "rdp", or "none"
      # Other machines this one accepts traffic from. Empty means the whole
      # VPC; naming machines narrows ingress to just their IPs.
      ingress_from = list(string)
    }))
  })
}
