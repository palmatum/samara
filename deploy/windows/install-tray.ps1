# SPDX-License-Identifier: AGPL-3.0-or-later
# Start the Samara notification-area indicator at every user's logon.
# Run elevated, after installing samara-tray.exe under Program Files (which
# only administrators can write): the Run entry starts it in every user's
# session, so a user-writable location would let one user run code as all
# the others. The path is quoted so a space in it can't be used to run
# C:\Program.exe.
param([string]$Exe = "$env:ProgramFiles\Samara\samara-tray.exe")
$ErrorActionPreference = 'Stop'
$full = [System.IO.Path]::GetFullPath($Exe)
$root = [System.IO.Path]::GetFullPath($env:ProgramFiles).TrimEnd('\') + '\'
if (-not $full.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "samara-tray.exe must be installed under $root (got $full)"
}
if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw "not found: $full" }
$key = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
Set-ItemProperty -LiteralPath $key -Name 'SamaraTray' -Value ('"{0}"' -f $full)
