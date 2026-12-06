# Launcher (v2, stops its responder after the run): opens an elevated PowerShell (UAC prompt, confirmed by the operator) that runs the port-vs-reply-size separation capture.
# Double-click run_udp_sep_elevated.cmd. Nothing is started without the UAC confirmation.
$script = Join-Path $PSScriptRoot 'lab_udp_sep_v2_elevated.ps1'
Start-Process powershell -Verb RunAs -ArgumentList @('-NoExit', '-ExecutionPolicy', 'Bypass', '-File', $script)
