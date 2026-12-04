#!/usr/bin/env python3
"""A tiny DNS server for the appliance smoke test (smoke-test-vm.sh).

Answers A queries for the names given on the command line and NXDOMAIN for
everything else, over UDP. Inside the VM, QEMU's user-mode network reaches it
as 10.0.2.2:53, so the appliance can be pointed at it like at a site's own DNS
server - an Active Directory one serving a .local domain, for example.

    test-dns-server.py 127.0.0.1 53 ddc01.lab.local=192.0.2.44 [name=ip ...]
"""
import socket
import struct
import sys


def answer(query, names):
    if len(query) < 12:
        return None
    qid, flags, qd = struct.unpack(">HHH", query[:6])
    if qd != 1 or flags & 0x8000:
        return None
    labels, i = [], 12
    while i < len(query) and query[i]:
        n = query[i]
        labels.append(query[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    i += 1
    if i + 4 > len(query):
        return None
    qtype, _qclass = struct.unpack(">HH", query[i:i + 4])
    question = query[12:i + 4]
    name = ".".join(labels).lower().rstrip(".")
    ip = names.get(name)
    rcode = 0 if ip else 3                                  # NXDOMAIN
    ans = b""
    if ip and qtype == 1:
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    head = struct.pack(">HHHHHH", qid, 0x8180 | rcode, 1, 1 if ans else 0, 0, 0)
    return head + question + ans


def main():
    host, port = sys.argv[1], int(sys.argv[2])
    names = dict(a.lower().split("=", 1) for a in sys.argv[3:])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((host, port))
    while True:
        data, peer = s.recvfrom(4096)
        out = answer(data, names)
        if out:
            s.sendto(out, peer)


if __name__ == "__main__":
    main()
