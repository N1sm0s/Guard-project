#!/bin/bash
# Lab victim helper for the UDP family captures (172.20.0.10 only). Usage: bash udp_families_start_responder.sh <nxdomain|large>
# Stops any earlier responder, starts the responder in the background, and prints listening_5354 or NOT_listening_5354.
set -u
mode="${1:-}"
case "$mode" in
  nxdomain|large) ;;
  *) echo "bad_mode"; exit 2 ;;
esac
pkill -f '[u]dp_families_responder.py' || true
sleep 1
nohup python3 /tmp/udp_families_responder.py "$mode" > /tmp/udp_families_responder.log 2>&1 < /dev/null &
sleep 2
if ss -lun | grep -q ':5354 '; then
  echo "listening_5354"
else
  echo "NOT_listening_5354"
  tail -n 20 /tmp/udp_families_responder.log 2>/dev/null
  exit 1
fi
