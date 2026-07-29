#!/bin/bash
# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# Runs on first boot of each lab machine EC2 instance via cloud-init (user_data).
# Sets the AMI's login user's password so Guacamole can authenticate via SSH
# or VNC using the shared lab password. For VNC machines, also sets the VNC
# session password and starts the TigerVNC service. The login user varies by
# base OS (e.g. "ubuntu" vs Debian's "admin" — see images/base-os.yaml), so
# it's passed in as ${username} rather than assumed.
#
# This is a Terraform templatefile() template — dollar-brace expressions are
# substituted by Terraform before the script reaches the instance. The percent-
# brace if block is a Terraform conditional, not a bash construct.
# All output is logged to /var/log/lab-machine-init.log for debugging.
set -x
exec > /var/log/lab-machine-init.log 2>&1

# Set the login user's password to the shared lab password.
# Guacamole authenticates to SSH and VNC machines using this password.
echo "${username}:${lab_password}" | chpasswd

# Both Ubuntu and Debian cloud images disable SSH password authentication by
# default (key-only). Guacamole uses password auth, so it must be explicitly
# enabled here.
mkdir -p /etc/ssh/sshd_config.d
echo "PasswordAuthentication yes" > /etc/ssh/sshd_config.d/00-allow-password.conf
systemctl restart ssh

%{ if guac_protocol == "vnc" ~}
# VNC-specific setup — only runs on machines where guac_protocol == "vnc".
# vncpasswd -f reads the password from stdin and writes the encrypted binary
# format that TigerVNC expects. The vncserver@.service unit and xstartup
# script are baked into the AMI by the Packer playbook and just need to
# be enabled and started here.
mkdir -p /home/${username}/.vnc
printf '%s\n' "${lab_password}" | vncpasswd -f > /home/${username}/.vnc/passwd
chmod 600 /home/${username}/.vnc/passwd
chown -R ${username}:${username} /home/${username}/.vnc
systemctl enable --now vncserver@1.service || true
%{ endif ~}
