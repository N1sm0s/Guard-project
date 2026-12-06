"""Lab-only DNS-format client for the UDP family captures (registered: lab-udp-families-scripts-20261206).

Families: F1 random labels, one query every 2 s, 300 queries; F2 same names as F1, answers large (see responder);
F3 random labels, one query every 10 s, 120 queries; BENIGN ordinary names, one query every 2 s, 300 queries.
Seed 1907. Targets 172.20.0.10:5354 only. Usage: python udp_families_client.py F1|F2|F3|BENIGN
"""
import random
import socket
import struct
import sys
import time

HOST = "172.20.0.10"
PORT = 5354
SEED = 1907
WORDS = ["north", "river", "cloud", "market", "garden", "studio", "solar", "harbor",
         "pixel", "forest", "copper", "meadow", "signal", "bridge", "canvas", "orbit"]
TLDS = ["com", "net"]
PLAN = {"F1": (300, 2.0), "F2": (300, 2.0), "F3": (120, 10.0), "BENIGN": (300, 2.0)}


def query(name: str, qid: int) -> bytes:
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    body = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\x00"
    return header + body + struct.pack(">HH", 1, 1)


def names(family: str, rng: random.Random, count: int):
    for _ in range(count):
        if family == "BENIGN":
            a, b = rng.sample(WORDS, 2)
            yield f"{a}-{b}.{rng.choice(TLDS)}"
        else:
            length = rng.randint(8, 16)
            label = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(length))
            yield f"{label}.{rng.choice(TLDS)}"


def main() -> None:
    family = sys.argv[1]
    count, spacing = PLAN[family]
    rng = random.Random(SEED)
    ok = 0
    for name in names(family, rng, count):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2.0)
        try:
            s.sendto(query(name, rng.randint(1, 65535)), (HOST, PORT))
            s.recvfrom(2048)
            ok += 1
        except OSError:
            pass
        finally:
            s.close()
        time.sleep(spacing)
    print(f"family {family} queries {count} responses_ok {ok}", flush=True)


if __name__ == "__main__":
    main()
