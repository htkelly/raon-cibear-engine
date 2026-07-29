<powershell>
# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# Windows counterpart to machine-userdata.sh.tpl, run on first boot of a
# Windows lab machine. EC2 executes user_data wrapped in a <powershell> tag on
# Windows the way cloud-init runs a shebang script on Linux. See docs/adr/0019.
#
# Its one job is the same as the bash version's: put the Lab Password on the
# machine's login user so Guacamole can authenticate. Guacamole reaches Windows
# machines over RDP rather than SSH/VNC, and the RDP connection block in
# gateway-userdata.sh.tpl now passes username and password — without this
# script that connection would arrive at a login prompt it could not answer.
#
# This is a Terraform templatefile() template: dollar-brace expressions like
# $${username} are substituted before the script reaches the instance. Note that
# PowerShell's own $variables need no escaping — Terraform only treats $${ and
# %%{ as special, so a lone $ passes through untouched (the same reason
# gateway-userdata.sh.tpl can write bash's $IFACE directly).
#
# A Terraform template has no comment syntax — these lines are literal text like
# any other, so a $${ written here would open an interpolation just as it would
# in the script body. That is why the sequences above are doubled.
#
# All output is logged to C:\lab-machine-init.log, the analogue of
# /var/log/lab-machine-init.log on the Linux machines.
Start-Transcript -Path "C:\lab-machine-init.log" -Append
$ErrorActionPreference = "Stop"

# Set the login user's password to the shared Lab Password.
#
# docs/adr/0019 sketched this as a `net user` call. Set-LocalUser is used
# instead because the password is passed as a SecureString object rather than
# as a command-line argument, so hyphens and any future punctuation in the
# generated passphrase cannot be re-parsed by the shell. Same effect, no
# quoting hazard.
#
# Windows' default local password policy requires characters from three of
# four categories. The Lab Password's word-word-word-NN shape satisfies that
# via lowercase letters, digits, and the hyphens as non-alphanumerics — see
# generate_lab_password() in cli.py, which documents the dependency from the
# other direction.
try {
    $Password = ConvertTo-SecureString "${lab_password}" -AsPlainText -Force
    Set-LocalUser -Name "${username}" -Password $Password
    Write-Output "Set password for local user ${username}."
} catch {
    Write-Output "FAILED to set password for ${username}: $_"
}

# Amazon's Windows Server AMIs ship with Remote Desktop enabled, so these are
# assertions rather than changes — cheap to make explicit, and they mean a
# future base AMI that tightens the default cannot silently produce a machine
# Guacamole can reach on the network but not log into.
try {
    Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -Value 0
    Enable-NetFirewallRule -DisplayGroup "Remote Desktop"
    Write-Output "Remote Desktop enabled."
} catch {
    Write-Output "FAILED to assert Remote Desktop settings: $_"
}

# Guacamole connects over plain RDP with security=any (see the rdp block in
# gateway-userdata.sh.tpl). Network Level Authentication is disabled so that
# handshake succeeds: NLA requires the client to authenticate before a session
# is created, which guacd's RDP client does not do in this configuration.
#
# This weakens authentication on the RDP listener, and is acceptable only
# because of where these machines sit: the private subnet, with no route to the
# internet, reachable solely through the gateway (see main.tf's private route
# table and the VPC-only ingress on each machine's security group). It would
# not be acceptable on an internet-facing machine.
try {
    Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name "UserAuthentication" -Value 0
    Write-Output "Network Level Authentication disabled for guacd compatibility."
} catch {
    Write-Output "FAILED to disable Network Level Authentication: $_"
}

Stop-Transcript
</powershell>
