# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# Read by cli.py after apply, to print connection details and write the
# WireGuard client config.

output "gateway_public_ip" {
  value = aws_instance.gateway.public_ip
}

output "gateway_instance_id" {
  # So cli.py can poll ec2:get_console_output for the gateway's first-boot
  # readiness marker — neither the runner nor the deployer can reach the
  # gateway directly to check any other way.
  value = aws_instance.gateway.id
}

output "guacamole_url" {
  # Port 8080 is where Caddy terminates TLS in front of the Guacamole
  # container (see gateway-userdata.sh.tpl) — self-signed, so browsers warn
  # once before letting the student through. See docs/adr/0022.
  value = "https://${aws_instance.gateway.public_ip}:8080/guacamole"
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

output "vpc_cidr" {
  # So a caller holding only the WireGuard client private key (the deployer,
  # which generates it in the browser and never sends it here) can still
  # assemble a full client config: this plus wireguard_server_public_key and
  # gateway_public_ip is everything besides the private key itself.
  value = var.lab.network.vpc_cidr
}

output "wireguard_server_public_key" {
  value = var.lab.wireguard_server_public_key
}
