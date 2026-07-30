# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# Outputs consumed by cli.py after terraform apply to print connection details
# and write the WireGuard client config file.

output "gateway_public_ip" {
  value = aws_instance.gateway.public_ip
}

output "guacamole_url" {
  # Port 8080 is where the Guacamole Docker container is bound on the gateway.
  value = "http://${aws_instance.gateway.public_ip}:8080/guacamole"
}

output "lab_password" {
  sensitive = true
  # Lets "cli.py status" re-display the password after the initial deploy,
  # the same way wireguard_client_config lets it re-display the VPN config.
  value = var.lab.lab_password
}

output "deployment_id" {
  # Not sensitive — it identifies a deploy, it doesn't authenticate anything.
  # cli.py uses it to name the WireGuard config file and Captured Images.
  value = var.lab.deployment_id
}

output "wireguard_client_config" {
  sensitive = true
  # Full WireGuard client config, written to lab-<deployment-id>.conf by cli.py.
  # AllowedIPs routes only the VPC CIDR over the tunnel so the student's
  # normal internet traffic is not affected.
  # PersistentKeepalive keeps the UDP session alive through NAT.
  value = join("\n", [
    "[Interface]",
    "PrivateKey = ${var.lab.wireguard_client_private_key}",
    "Address = 10.10.0.2/24",
    "",
    "[Peer]",
    "PublicKey = ${var.lab.wireguard_server_public_key}",
    "Endpoint = ${aws_instance.gateway.public_ip}:51820",
    "AllowedIPs = ${var.lab.network.vpc_cidr}",
    "PersistentKeepalive = 25",
    "",
  ])
}

output "machines" {
  # Per-machine details keyed by machine name, printed by cli.py as a status table.
  value = {
    for name, instance in aws_instance.machine : name => {
      instance_id = instance.id
      private_ip  = instance.private_ip
      public_ip   = instance.public_ip
      # Constant: every lab machine is in the private subnet. Kept in the
      # output so consumers (cli.py's status table, deploy-summary.json, the
      # deployer app) keep a stable shape, and so the isolation is visible in
      # what a student is shown rather than merely implied.
      subnet    = "private"
      os_family = local.enabled_machines[name].os_family
    }
  }
}

output "skipped_machines" {
  # Machines marked enabled: false — shown as [SKIPPED] by cli.py status output.
  value = [for m in var.lab.machines : m.name if !m.enabled]
}

output "ssh_key_name" {
  # Passed through so cli.py can print the correct ssh -i hint.
  value = var.lab.ssh_key_name
}
