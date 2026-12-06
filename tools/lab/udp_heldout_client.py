"""Lab-only UDP client for the held-out UDP background (pre-registered design lab-udp-heldout-background-20261206).

400 request/response exchanges to 172.20.0.10:5400, one every 3 s. Request size uniform 64-512 bytes and
response size uniform 64-1200 bytes, drawn from random.Random(1907). Lab subnet only.
"""
import random
import socket
import time

SERVER = ("172.20.0.10", 5400)
EXCHANGES = 400
SPACING = 3.0
rng = random.Random(1907)
ok = 0
for i in range(EXCHANGES):
    req_size = rng.randint(64, 512)
    resp_size = rng.randint(64, 1200)
    head = b"R" + ("%04d" % resp_size).encode() + b"|"
    payload = head + b"p" * max(0, req_size - len(head))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.0)
    try:
        s.sendto(payload, SERVER)
        data, _ = s.recvfrom(2048)
        if len(data) == resp_size:
            ok += 1
    except OSError:
        pass
    finally:
        s.close()
    time.sleep(SPACING)
print("exchanges", EXCHANGES, "replies_ok", ok, flush=True)
