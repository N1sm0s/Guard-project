@echo off
rem Double-click: starts the DNS simulation launcher, which asks for UAC and then runs the capture.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_dns_sim_elevated.ps1"
