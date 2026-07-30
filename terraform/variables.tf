# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# Declares the single complex input variable that drives the entire deployment.
# cli.py serialises the lab YAML into JSON and passes it via -var lab=<json>,
# keeping the Terraform module self-contained with no separate variable files
# that the student has to manage.

variable "lab" {
  type = object({
    name = string
    # Optional: machine instances already use password auth (the Lab Password)
    # for SSH/VNC/RDP, so a key pair adds nothing there. Only affects direct
    # SSH access to the gateway itself, a troubleshooting convenience — not
    # required so students don't need to create an EC2 key pair before deploying.
    ssh_key_name = optional(string)
    # Generated fresh per deploy by cli.py — shared secret for OS login (SSH),
    # VNC, RDP, and the Guacamole web login across every machine in the lab.
    lab_password = string
    # Short random code identifying this specific deploy, generated per deploy
    # alongside lab_password. Terraform doesn't act on it — it is carried through
    # purely so it becomes an output, letting "cli.py status" recover the
    # WireGuard config filename for a deploy from an earlier session.
    # See docs/adr/0016.
    deployment_id = string

    # CIDRs allowed to reach the gateway (WireGuard port 51820/udp,
    # Guacamole port 8080/tcp, SSH port 22/tcp). cli.py defaults this to
    # the student's current public IP so the gateway is not open to the world.
    gateway_allowed_cidrs = list(string)

    # WireGuard keypairs generated fresh on each deploy by cli.py.
    # The server keypair is embedded in the gateway user_data script.
    # The client keypair is written into the lab-<id>.conf file for the student's
    # WireGuard app. Fresh keys per deploy prevent key reuse across sessions.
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
      username      = string # AMI login user (from images/base-os.yaml) — varies by base OS, e.g. "ubuntu" vs Debian's "admin"
      instance_type = string
      # No per-machine subnet. Every lab machine goes in the private subnet;
      # the gateway is the only instance this project puts in the public one.
      # Isolating deliberately vulnerable machines from the internet is a
      # requirement, so it is not something a lab definition can opt out of.
      open_ports    = list(number)
      os_family     = string # "linux" or "windows" — used by cli.py for status output
      guac_protocol = string # "ssh", "vnc", "rdp", or "none" — controls Guacamole connection type
      # Names of other machines this one accepts traffic from. Empty means the
      # default, the whole VPC — reachable from the gateway and from every other
      # lab machine, never from the internet. Naming machines here narrows
      # ingress to just their IPs, which is what makes a pivot exercise require
      # pivoting rather than being solvable by connecting to the target directly.
      ingress_from = list(string)
    }))
  })
}
