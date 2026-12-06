@echo off
rem Double-click: starts the port-vs-reply-size separation launcher, which asks for UAC and then runs the capture.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_udp_sep_elevated.ps1"
