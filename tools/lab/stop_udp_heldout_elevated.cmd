@echo off
rem Double-click: stops the failed held-out UDP run; asks for UAC.
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell -Verb RunAs -ArgumentList @('-NoExit','-ExecutionPolicy','Bypass','-File','%~dp0stop_udp_heldout_elevated.ps1')"
