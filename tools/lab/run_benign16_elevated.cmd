@echo off
rem Double-click: starts the benign-16 launcher, which asks for UAC and then runs the mixed capture.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_benign16_elevated.ps1"
