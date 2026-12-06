# Launcher: opens an elevated PowerShell (UAC prompt, confirmed by the operator) that runs the DNS simulation capture.
# Double-click run_dns_sim_elevated.cmd. Nothing is started without the UAC confirmation.
$script = Join-Path $PSScriptRoot 'lab_dns_sim_elevated.ps1'
Start-Process powershell -Verb RunAs -ArgumentList @('-NoExit', '-ExecutionPolicy', 'Bypass', '-File', $script)
