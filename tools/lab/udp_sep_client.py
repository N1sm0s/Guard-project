"""Lab-only UDP client for the port-vs-reply-size separation (pre-registered: lab-udp-port-size-separation-20261206).

Arm A: 300 exchanges to 172.20.0.10:5300, reply size uniform 64-1200 bytes (seed 1907).
Arm B: 300 exchanges to 172.20.0.10:5400, reply size fixed 32 bytes.
Request size uniform 64-512 bytes in both arms (seed 1907). One exchange every 3 s. Arms run one after the other.
Lab subnet only.
"""
import random
import socket
import time

HOST = "172.20.0.10"
EXCHANGES_PER_ARM = 300
SPACING = 3.0


def run_arm(name: str, port: int, reply_fixed: int | None) -> int:
    rng = random.Random(1907)
    ok = 0
    for _ in range(EXCHANGES_PER_ARM):
        req_size = rng.randint(64, 512)
        resp_size = reply_fixed if reply_fixed is not None else rng.randint(64, 1200)
        head = b"R" + ("%04d" % resp_size).encode() + b"|"
        payload = head + b"p" * max(0, req_size - len(head))
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        try:
            s.sendto(payload, (HOST, port))
            data, _ = s.recvfrom(2048)
            if len(data) == resp_size:
                ok += 1
        except OSError:
            pass
        finally:
            s.close()
        time.sleep(SPACING)
    print(f"arm {name} port {port} exchanges {EXCHANGES_PER_ARM} replies_ok {ok}", flush=True)
    return ok


run_arm("A", 5300, None)
run_arm("B", 5400, 32)
