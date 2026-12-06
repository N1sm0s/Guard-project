# Launcher: opens an elevated PowerShell (UAC prompt, confirmed by the operator) that runs the held-out UDP capture (v2).
# Double-click run_udp_heldout_v2_elevated.cmd. Nothing is started without the UAC confirmation.
$script = Join-Path $PSScriptRoot 'lab_udp_heldout_v2_elevated.ps1'
Start-Process powershell -Verb RunAs -ArgumentList @('-NoExit', '-ExecutionPolicy', 'Bypass', '-File', $script)
