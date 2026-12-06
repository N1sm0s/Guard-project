"""Lab-only DNS-format responder for the UDP family captures (registered: lab-udp-families-scripts-20261206).

Mode nxdomain: NXDOMAIN, as in the DNS simulation. Mode large: NOERROR with one TXT answer of about 800 bytes.
Binds 172.20.0.10:5354 only. Lab subnet only. Synthetic answers; no external names.
Usage: python udp_families_responder.py nxdomain|large
"""
import socket
import struct
import sys

HOST = "172.20.0.10"
PORT = 5354
TXT_LEN = 780


def reply_nxdomain(data: bytes) -> bytes:
    qdcount = struct.unpack(">H", data[4:6])[0]
    return data[:2] + struct.pack(">HHHHH", 0x8183, qdcount, 0, 0, 0) + data[12:]


def reply_large(data: bytes) -> bytes:
    # Question echoed; one answer: pointer to the question name, TXT, class IN, TTL 60, one long string.
    question = data[12:]
    # TXT data is a series of strings of at most 255 bytes each; TXT_LEN bytes in total.
    rdata = b""
    remaining = TXT_LEN
    while remaining > 0:
        chunk = min(255, remaining)
        rdata += bytes([chunk]) + b"x" * chunk
        remaining -= chunk
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(rdata)) + rdata
    return data[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + question + answer


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else "nxdomain"
    build = {"nxdomain": reply_nxdomain, "large": reply_large}[mode]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((HOST, PORT))
    while True:
        data, addr = s.recvfrom(1024)
        if len(data) >= 12:
            s.sendto(build(data), addr)


if __name__ == "__main__":
    main()
