"""Lab-only UDP responder for the held-out UDP background (port 5400). Pre-registered design: lab-udp-heldout-background-20261206.

Request format: b"R" + 4-digit response length + b"|" + padding. The reply is exactly that many bytes.
Lab only: binds to the victim address 172.20.0.10.
"""
import socket

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("172.20.0.10", 5400))
while True:
    data, addr = s.recvfrom(2048)
    try:
        n = int(data[1:5])
    except ValueError:
        continue
    n = max(64, min(n, 1200))
    s.sendto(b"x" * n, addr)
