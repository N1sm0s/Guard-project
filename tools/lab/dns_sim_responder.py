"""Lab-only DNS-format responder on 172.20.0.10:5354 (pre-registered: lab-dns-sim-20261206).

Answers every query with NXDOMAIN, echoing the query ID and question. Lab subnet only.
"""
import socket
import struct

HOST = "172.20.0.10"
PORT = 5354
NXDOMAIN_FLAGS = 0x8183  # QR=1, RD=1, RA=1, RCODE=3


def main() -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((HOST, PORT))
    while True:
        data, addr = s.recvfrom(1024)
        if len(data) < 12:
            continue
        qdcount = struct.unpack(">H", data[4:6])[0]
        reply = data[:2] + struct.pack(">HHHHH", NXDOMAIN_FLAGS, qdcount, 0, 0, 0) + data[12:]
        s.sendto(reply, addr)


if __name__ == "__main__":
    main()
