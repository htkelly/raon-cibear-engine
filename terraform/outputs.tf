# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# Read by cli.py after apply, to print connection details and write the
# WireGuard client config.

output "gateway_public_ip" {
  value = aws_instance.gateway.public_ip
}

output "guacamole_url" {
  # Port 8080 is where the Guacamole Docker container is bound on the gateway.
  value = "http://${aws_instance.gateway.public_ip}:8080/guacamole"
}

output "lab_password" {
  sensitive = true
  # So `cli.py status` can re-display it after the initial deploy.
  value = var.lab.lab_password
}

output "deployment_id" {
  # Names the WireGuard config file and any captured images. Not sensitive:
  # it identifies a deploy, it does not authenticate anything.
  value = var.lab.deployment_id
}

output "wireguard_client_config" {
  sensitive = true
  # Written to lab-<deployment-id>.conf by cli.py. AllowedIPs routes only the
  # VPC over the tunnel, leaving normal internet traffic alone;
  # PersistentKeepalive holds the UDP session open through NAT.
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
  # Keyed by machine name; printed by cli.py as a status table.
  value = {
    for name, instance in aws_instance.machine : name => {
      instance_id = instance.id
      private_ip  = instance.private_ip
      public_ip   = instance.public_ip
      # Always private. Reported so the isolation is visible to the student
      # rather than merely implied.
      subnet    = "private"
      os_family = local.enabled_machines[name].os_family
    }
  }
}

output "skipped_machines" {
  # Shown as [SKIPPED] in status output.
  value = [for m in var.lab.machines : m.name if !m.enabled]
}

output "ssh_key_name" {
  # So cli.py can print the correct `ssh -i` hint.
  value = var.lab.ssh_key_name
}
