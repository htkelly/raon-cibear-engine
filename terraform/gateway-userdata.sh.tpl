#!/bin/bash
# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# Runs on first boot of the gateway via cloud-init, setting up the two ways
# into the lab: WireGuard, for a VPN tunnel to the private subnet, and Apache
# Guacamole behind a self-signed-TLS Caddy proxy, for browser-based access
# needing no local client.
#
# Editing note: this is a Terraform templatefile() template. Dollar-brace
# expressions are substituted before the script reaches the instance, and the
# percent-brace blocks are Terraform loops that generate the Guacamole config.
#
# Output is logged to /var/log/lab-gateway-init.log.
set -e
exec > /var/log/lab-gateway-init.log 2>&1

export DEBIAN_FRONTEND=noninteractive

# Ubuntu's unattended-upgrades unit can be mid-run and holding the dpkg lock
# when this script starts. Rather than fail on that race, wait for it
# (DPkg::Lock::Timeout, apt >= 2.1.11 — Ubuntu 22.04 ships 2.4.x), and retry
# the whole command a few times on top in case apt's own mirror/network calls
# are what's flaky.
apt_get_retry() {
  local attempt
  for attempt in 1 2 3 4 5; do
    if apt-get -o DPkg::Lock::Timeout=600 "$@"; then
      return 0
    fi
    echo "apt-get $* failed (attempt $attempt/5), retrying in 10s..."
    sleep 10
  done
  return 1
}

apt_get_retry update -y

# ---- WireGuard ------------------------------------------------

apt_get_retry install -y wireguard iptables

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
# Three containers: guacd, which speaks SSH/VNC/RDP to the lab machines,
# guacamole, the web UI, and caddy, which TLS-terminates in front of it (see
# below). A dedicated Docker network lets them reach each other by hostname
# without exposing guacd's port 4822 or guacamole's plain-HTTP port.
apt_get_retry install -y docker.io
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

# Not published to the host — Caddy is the only thing that talks to it
# directly, over guac-net by container hostname.
docker run -d --name guacamole \
  --restart always \
  --network guac-net \
  -e GUACD_HOSTNAME=guacd \
  -v /etc/guacamole:/etc/guacamole \
  -e GUACAMOLE_HOME=/etc/guacamole \
  guacamole/guacamole:1.5.4

# ---- TLS termination via Caddy ---------------------------------
#
# Real ACME (Let's Encrypt) needs an inbound connection from an unpublished
# Let's Encrypt IP for HTTP-01/TLS-ALPN-01 validation, which the gateway
# security group can never allow — it admits only gateway_allowed_cidrs (the
# student's own IP). `tls internal` uses Caddy's own offline CA instead: no
# validation handshake, so it works behind the allowlist, at the cost of a
# browser certificate warning students must click through. See docs/adr/0022.
#
# The certificate is minted here with openssl rather than left to Caddy's own
# `tls internal`. Students reach the gateway by IP address, and a browser
# connecting to a bare IP sends no SNI — while a Caddyfile site address of
# ":8080" declares no hostname for Caddy to issue a certificate *for*. The two
# together leave Caddy with nothing to present and the TLS handshake fails
# outright with an internal-error alert, so Guacamole is unreachable rather
# than merely untrusted. An explicitly loaded certificate is served whatever
# the client asks for, which is what this needs.
IMDS_TOKEN=$(curl -s -m 5 -X PUT "http://169.254.169.254/latest/api/token" \
  -H "X-aws-ec2-metadata-token-ttl-seconds: 300" || true)
if [ -n "$IMDS_TOKEN" ]; then
  PUBLIC_IP=$(curl -s -m 5 -H "X-aws-ec2-metadata-token: $IMDS_TOKEN" \
    http://169.254.169.254/latest/meta-data/public-ipv4 || true)
else
  PUBLIC_IP=$(curl -s -m 5 http://169.254.169.254/latest/meta-data/public-ipv4 || true)
fi
PRIVATE_IP=$(hostname -I | awk '{print $1}')

# Only affects what the browser warning says, never whether the handshake
# succeeds — so a metadata lookup that fails must not stop the boot.
SANS="IP:127.0.0.1"
if [ -n "$PRIVATE_IP" ]; then SANS="$SANS,IP:$PRIVATE_IP"; fi
if [ -n "$PUBLIC_IP" ]; then SANS="$SANS,IP:$PUBLIC_IP"; fi

mkdir -p /etc/caddy/tls
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout /etc/caddy/tls/gateway.key \
  -out /etc/caddy/tls/gateway.crt \
  -subj "/CN=lab-gateway" \
  -addext "subjectAltName=$SANS"
chmod 600 /etc/caddy/tls/gateway.key
chmod 644 /etc/caddy/tls/gateway.crt

# auto_https off: with the certificate supplied explicitly there is nothing to
# manage, and it also stops Caddy opening a redirect listener on port 80 that
# nothing publishes or reaches.
cat > /etc/caddy/Caddyfile << 'CADDYEOF'
{
	auto_https off
}

:8080 {
	tls /etc/caddy/tls/gateway.crt /etc/caddy/tls/gateway.key
	reverse_proxy guacamole:8080
}
CADDYEOF

docker run -d --name caddy \
  --restart always \
  --network guac-net \
  -p 8080:8080 \
  -v /etc/caddy:/etc/caddy:ro \
  -v caddy_data:/data \
  caddy:2

# Nitro console output refreshes roughly every 5 minutes, so cli.py's poll for
# this marker confirms boot completed rather than watching it live.
#
# Written to /dev/console explicitly, not just echoed: the exec at the top of
# this script sends stdout to /var/log/lab-gateway-init.log, so a plain echo
# never reaches the serial console that ec2:get_console_output reads, and
# cli.py would wait out its full timeout on every single deploy. The copy to
# stdout keeps the marker in the log file too.
echo "LAB_GATEWAY_READY"
echo "LAB_GATEWAY_READY" > /dev/console || true
