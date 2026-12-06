@echo off
rem Double-click: starts the held-out UDP v2 launcher, which asks for UAC and then runs the capture.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_udp_heldout_v2_elevated.ps1"
