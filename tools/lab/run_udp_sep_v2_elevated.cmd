@echo off
rem Double-click: starts the port-vs-reply-size separation launcher (v2), which asks for UAC and then runs the capture.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_udp_sep_v2_elevated.ps1"
