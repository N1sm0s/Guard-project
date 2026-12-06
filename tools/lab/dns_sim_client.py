"""Lab-only DNS-format client for the DNS simulation (pre-registered: lab-dns-sim-20261206).

Arm B: 300 ordinary-looking names (two words and a hyphen). Arm G: 300 random-letter names.
Seed 1907. One query every 2 s. Lab subnet only.
"""
import random
import socket
import struct
import time

HOST = "172.20.0.10"
PORT = 5354
PER_ARM = 300
SPACING = 2.0
WORDS = ["north", "river", "cloud", "market", "garden", "studio", "solar", "harbor",
         "pixel", "forest", "copper", "meadow", "signal", "bridge", "canvas", "orbit"]
TLDS = ["com", "net"]


def query(name: str, qid: int) -> bytes:
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    body = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\x00"
    return header + body + struct.pack(">HH", 1, 1)


def ordinary_names(rng):
    for _ in range(PER_ARM):
        a, b = rng.sample(WORDS, 2)
        yield f"{a}-{b}.{rng.choice(TLDS)}"


def generated_names(rng):
    for _ in range(PER_ARM):
        length = rng.randint(8, 16)
        label = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(length))
        yield f"{label}.{rng.choice(TLDS)}"


def run_arm(name: str, names) -> int:
    ok = 0
    rng_id = random.Random(1907)
    for qname in names:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        try:
            s.sendto(query(qname, rng_id.randint(1, 65535)), (HOST, PORT))
            data, _ = s.recvfrom(1024)
            if len(data) >= 12 and (data[3] & 0x0F) == 3:  # NXDOMAIN
                ok += 1
        except OSError:
            pass
        finally:
            s.close()
        time.sleep(SPACING)
    print(f"arm {name} queries {PER_ARM} responses_ok {ok}", flush=True)
    return ok


run_arm("B", ordinary_names(random.Random(1907)))
run_arm("G", generated_names(random.Random(1907)))
