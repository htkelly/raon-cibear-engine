#!/bin/bash
# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# Runs on first boot of the gateway via cloud-init, setting up the two ways
# into the lab: WireGuard, for a VPN tunnel to the private subnet, and Apache
# Guacamole, for browser-based access needing no local client.
#
# Editing note: this is a Terraform templatefile() template. Dollar-brace
# expressions are substituted before the script reaches the instance, and the
# percent-brace blocks are Terraform loops that generate the Guacamole config.
#
# Output is logged to /var/log/lab-gateway-init.log.
set -e
exec > /var/log/lab-gateway-init.log 2>&1

export DEBIAN_FRONTEND=noninteractive
apt-get update -y

# ---- WireGuard ------------------------------------------------

apt-get install -y wireguard iptables

# Lets the gateway route packets between the WireGuard tunnel and the lab
# machines.
echo "net.ipv4.ip_forward=1" >> /etc/sysctl.conf
sysctl -p

# The MASQUERADE rule below needs the real outbound interface name, which
# varies by instance type.
IFACE=$(ip route show | awk '/default/ {print $5; exit}')

# Unquoted heredoc, so bash expands $IFACE. The Terraform expressions were
# already resolved before this script ran.
cat > /etc/wireguard/wg0.conf << WGEOF
[Interface]
PrivateKey = ${server_private_key}
Address = 10.10.0.1/24
ListenPort = 51820
# Rewrites VPN client source IPs to the gateway's own, so return traffic
# routes back correctly.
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
# Two containers: guacd, which speaks SSH/VNC/RDP to the lab machines, and
# guacamole, the web UI. A dedicated Docker network lets the web app reach
# guacd by hostname without exposing port 4822.
apt-get install -y docker.io
systemctl enable --now docker

mkdir -p /etc/guacamole/extensions /etc/guacamole/lib

# Point the web app at guacd (by container hostname) and the user mapping file.
cat > /etc/guacamole/guacamole.properties << 'PROPEOF'
guacd-hostname: guacd
guacd-port: 4822
user-mapping: /etc/guacamole/user-mapping.xml
PROPEOF

# Defines the single "student" account and one connection per lab machine,
# generated below from each machine's guac_protocol. The heredoc is quoted so
# bash leaves the already-substituted content alone.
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
      <!-- Logs straight in rather than presenting a Windows login prompt.
           machine-userdata.ps1.tpl sets this password on the machine. -->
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

# Give guacd time to start before the web app connects to it.
sleep 5

docker run -d --name guacamole \
  --restart always \
  --network guac-net \
  -e GUACD_HOSTNAME=guacd \
  -v /etc/guacamole:/etc/guacamole \
  -e GUACAMOLE_HOME=/etc/guacamole \
  -p 8080:8080 \
  guacamole/guacamole:1.5.4
