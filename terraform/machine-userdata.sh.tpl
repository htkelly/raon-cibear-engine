#!/bin/bash
# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# Runs on first boot of each Linux lab machine via cloud-init. Sets the Lab
# Password on the AMI's login user so Guacamole can authenticate over SSH or
# VNC, and on VNC machines starts the TigerVNC service.
#
# Editing note: this is a Terraform templatefile() template. Dollar-brace
# expressions are substituted before the script reaches the instance, and the
# percent-brace block is a Terraform conditional, not a bash one.
#
# Output is logged to /var/log/lab-machine-init.log.
#
# No `set -x`: this script handles the Lab Password in plaintext (see the
# chpasswd line below), and `-x` would echo every substituted line, including
# that one, straight into the log. Do not re-add it. Also deliberately no
# `set -e` — unlike gateway-userdata.sh.tpl, a transient failure partway
# through (e.g. `systemctl restart ssh`) must not abort before the VNC block
# runs, or the machine ends up with no Guacamole route in at all. The two
# templates diverge on this on purpose.
exec > /var/log/lab-machine-init.log 2>&1

# Guacamole authenticates to SSH and VNC machines with this password.
echo "${username}:${lab_password}" | chpasswd

# Ubuntu and Debian cloud images are key-only by default, but Guacamole
# authenticates with a password.
mkdir -p /etc/ssh/sshd_config.d
echo "PasswordAuthentication yes" > /etc/ssh/sshd_config.d/00-allow-password.conf
systemctl restart ssh

%{ if guac_protocol == "vnc" ~}
# -f writes the encrypted binary format TigerVNC expects. The service unit and
# xstartup script are already baked into the AMI.
#
# The binary is tigervncpasswd on Debian and Ubuntu, which prefix every
# TigerVNC tool and ship no plain "vncpasswd"; the fallback covers a base OS
# that uses the unprefixed name. Resolved rather than hardcoded because there
# is no set -e here — a wrong name would fail silently and the only symptom
# would be Guacamole refusing to connect to the desktop.
VNCPASSWD=$(command -v tigervncpasswd || command -v vncpasswd)
mkdir -p /home/${username}/.vnc
printf '%s\n' "${lab_password}" | "$VNCPASSWD" -f > /home/${username}/.vnc/passwd
chmod 600 /home/${username}/.vnc/passwd
chown -R ${username}:${username} /home/${username}/.vnc
systemctl enable --now vncserver@1.service || true
%{ endif ~}
