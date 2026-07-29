#!/bin/bash
# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# Runs on first boot of the gateway EC2 instance via cloud-init (user_data).
# Configures two services:
#   1. WireGuard — gives students a VPN tunnel into the private subnet
#   2. Apache Guacamole — gives students browser-based terminal/desktop access
#      to each lab machine without needing a local VPN client
#
# This is a Terraform templatefile() template. Dollar-brace expressions are
# substituted by Terraform before the script reaches the instance.
# The percent-brace for/if blocks generate per-machine Guacamole XML config.
# All output is logged to /var/log/lab-gateway-init.log for debugging.
set -e
exec > /var/log/lab-gateway-init.log 2>&1

export DEBIAN_FRONTEND=noninteractive
apt-get update -y

# ---- WireGuard ------------------------------------------------

apt-get install -y wireguard iptables

# Enable kernel IP forwarding so the gateway can route packets between the
# WireGuard tunnel interface (wg0) and the private subnet machines.
echo "net.ipv4.ip_forward=1" >> /etc/sysctl.conf
sysctl -p

# Detect the primary network interface (typically "ens5" on EC2 Nitro instances)
# so the iptables MASQUERADE rule targets the correct outbound interface.
IFACE=$(ip route show | awk '/default/ {print $5; exit}')

# WGEOF is unquoted so bash expands $IFACE inside the heredoc.
# The ${server_private_key} and ${client_public_key} expressions are Terraform
# substitutions that have already been resolved before bash runs this script.
cat > /etc/wireguard/wg0.conf << WGEOF
[Interface]
PrivateKey = ${server_private_key}
Address = 10.10.0.1/24
ListenPort = 51820
# MASQUERADE translates VPN client source IPs to the gateway's private IP
# before forwarding into the VPC, ensuring return traffic routes correctly.
PostUp = iptables -A FORWARD -i wg0 -j ACCEPT; iptables -t nat -A POSTROUTING -o $IFACE -j MASQUERADE
PostDown = iptables -D FORWARD -i wg0 -j ACCEPT; iptables -t nat -D POSTROUTING -o $IFACE -j MASQUERADE

[Peer]
PublicKey = ${client_public_key}
AllowedIPs = 10.10.0.2/32
WGEOF

chmod 600 /etc/wireguard/wg0.conf
systemctl enable --now wg-quick@wg0

# ---- Guacamole via Docker -------------------------------------
#
# Guacamole has two components:
#   guacd       — native protocol daemon that speaks SSH/VNC/RDP to machines
#   guacamole   — Java web app that serves the browser UI and talks to guacd
#
# Docker avoids a complex Java/Tomcat installation. A dedicated Docker network
# (guac-net) lets guacamole reach guacd by hostname without exposing port 4822.
apt-get install -y docker.io
systemctl enable --now docker

mkdir -p /etc/guacamole/extensions /etc/guacamole/lib

# Point the web app at guacd (by container hostname) and the user mapping file.
cat > /etc/guacamole/guacamole.properties << 'PROPEOF'
guacd-hostname: guacd
guacd-port: 4822
user-mapping: /etc/guacamole/user-mapping.xml
PROPEOF

# user-mapping.xml defines the single "student" account and one Guacamole
# connection per enabled lab machine. The Terraform template loop below
# generates a <connection> block per machine based on its guac_protocol.
# XMLEOF is quoted so bash does not try to expand dollar-variables inside;
# the Terraform expressions were already resolved before bash runs this script.
cat > /etc/guacamole/user-mapping.xml << 'XMLEOF'
<user-mapping>
  <authorize username="student" password="${lab_password}" encoding="plain">
%{ for machine in machines ~}
%{ if machine.guac_protocol == "ssh" ~}
    <connection name="${machine.name}">
      <protocol>ssh</protocol>
      <param name="hostname">${machine.private_ip}</param>
      <param name="port">22</param>
      <param name="username">${machine.username}</param>
      <param name="password">${lab_password}</param>
    </connection>
%{ endif ~}
%{ if machine.guac_protocol == "vnc" ~}
    <connection name="${machine.name}">
      <protocol>vnc</protocol>
      <param name="hostname">${machine.private_ip}</param>
      <param name="port">5901</param>
      <param name="password">${lab_password}</param>
    </connection>
%{ endif ~}
%{ if machine.guac_protocol == "rdp" ~}
    <connection name="${machine.name}">
      <protocol>rdp</protocol>
      <param name="hostname">${machine.private_ip}</param>
      <param name="port">3389</param>
      <param name="security">any</param>
      <param name="ignore-cert">true</param>
      <!-- Credentials, so the RDP session logs straight in rather than
           presenting a Windows login prompt the student would have to fill in
           again. machine-userdata.ps1.tpl is what puts this password on the
           machine, and disables Network Level Authentication so that this
           plain-RDP handshake is accepted. See docs/adr/0019. -->
      <param name="username">${machine.username}</param>
      <param name="password">${lab_password}</param>
    </connection>
%{ endif ~}
%{ endfor ~}
  </authorize>
</user-mapping>
XMLEOF

docker network create guac-net

docker run -d --name guacd \
  --restart always \
  --network guac-net \
  guacamole/guacd:1.5.4

# Brief pause to allow guacd to finish starting before guacamole attempts
# its initial connection to port 4822.
sleep 5

docker run -d --name guacamole \
  --restart always \
  --network guac-net \
  -e GUACD_HOSTNAME=guacd \
  -v /etc/guacamole:/etc/guacamole \
  -e GUACAMOLE_HOME=/etc/guacamole \
  -p 8080:8080 \
  guacamole/guacamole:1.5.4
