@echo off
rem Double-click: starts the held-out UDP launcher, which asks for UAC and then runs the capture.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_udp_heldout_elevated.ps1"
