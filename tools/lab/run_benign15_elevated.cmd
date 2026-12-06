@echo off
rem Double-click: starts the benign-15 launcher, which asks for UAC and then runs the HTTP capture.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_benign15_elevated.ps1"
