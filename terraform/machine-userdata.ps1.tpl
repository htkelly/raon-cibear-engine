<powershell>
# PROTOTYPE — built with the assistance of a coding assistant (Claude).
# This file should not be considered as independent work by the student.
#
# Runs on first boot of a Windows lab machine, the counterpart to
# machine-userdata.sh.tpl. Sets the Lab Password on the login user and enables
# RDP, so Guacamole can log in.
#
# Editing note: this is a Terraform templatefile() template, so a dollar
# followed by a brace opens an interpolation — including inside these comments,
# since a template has no comment syntax. Double it to write one literally.
# PowerShell's own variables need no escaping.
#
# Output is logged to C:\lab-machine-init.log.
Start-Transcript -Path "C:\lab-machine-init.log" -Append
$ErrorActionPreference = "Stop"

# Set the login user's password to the shared Lab Password. Set-LocalUser
# takes a SecureString rather than a command-line argument, so punctuation in
# the passphrase cannot be re-parsed by the shell.
try {
    $Password = ConvertTo-SecureString "${lab_password}" -AsPlainText -Force
    Set-LocalUser -Name "${username}" -Password $Password
    Write-Output "Set password for local user ${username}."
} catch {
    Write-Output "FAILED to set password for ${username}: $_"
}

# Amazon's Windows AMIs already enable Remote Desktop; asserting it here means
# a future base image that tightens the default cannot silently break access.
try {
    Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -Value 0
    Enable-NetFirewallRule -DisplayGroup "Remote Desktop"
    Write-Output "Remote Desktop enabled."
} catch {
    Write-Output "FAILED to assert Remote Desktop settings: $_"
}

# guacd's RDP client does not authenticate before a session is created, so NLA
# has to be off for the handshake to succeed. This weakens the RDP listener and
# is only acceptable because these machines have no route to the internet.
try {
    Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name "UserAuthentication" -Value 0
    Write-Output "Network Level Authentication disabled for guacd compatibility."
} catch {
    Write-Output "FAILED to disable Network Level Authentication: $_"
}

Stop-Transcript
</powershell>
