# Launcher: opens an elevated PowerShell (UAC prompt, confirmed by the operator) that runs the benign-16 mixed capture.
$script = Join-Path $PSScriptRoot 'lab_benign16_mixed_elevated.ps1'
Start-Process powershell -Verb RunAs -ArgumentList @('-NoExit', '-ExecutionPolicy', 'Bypass', '-File', $script)
