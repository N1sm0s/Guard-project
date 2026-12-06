"""Lab-only UDP responder for the port-vs-reply-size separation (pre-registered: lab-udp-port-size-separation-20261206).

Answers on two ports of the victim address 172.20.0.10:
  5300 (arm A)  and  5400 (arm B).
Request format: b"R" + 4-digit reply length + b"|" + padding. The reply is exactly that many bytes, clamped to 32..1200.
Each port has its own thread so both answer at once.
"""
import socket
import threading


def serve(port: int) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("172.20.0.10", port))
    while True:
        data, addr = s.recvfrom(2048)
        try:
            n = int(data[1:5])
        except ValueError:
            continue
        n = max(32, min(n, 1200))
        s.sendto(b"x" * n, addr)


threads = [threading.Thread(target=serve, args=(p,), daemon=True) for p in (5300, 5400)]
for t in threads:
    t.start()
for t in threads:
    t.join()
