#!/usr/bin/env python3
"""Ask the QEMU guest agent inside the test VM one question, the way Proxmox does.

    qga.py <socket> <command> [<arguments as JSON>]

Prints the agent's JSON answer ({"return": ...} or {"error": ...}) on one line.
Used by smoke-test-vm.sh; the socket is QEMU's end of the agent's virtio channel.
"""
import json
import random
import socket
import sys


def main():
    path, command = sys.argv[1], sys.argv[2]
    args = json.loads(sys.argv[3]) if len(sys.argv) > 3 else None
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(20)
    s.connect(path)
    f = s.makefile("rwb", buffering=0)

    def send(obj):
        f.write(json.dumps(obj).encode() + b"\n")

    def read():
        while True:
            line = f.readline()
            if not line:
                raise SystemExit("the guest agent closed the channel")
            # guest-sync-delimited answers after a 0xFF byte; anything left over
            # from an earlier conversation is skipped the same way.
            line = line.rsplit(b"\xff", 1)[-1].strip()
            if line:
                try:
                    return json.loads(line)
                except ValueError:
                    continue

    token = random.randint(1, 2**31)
    send({"execute": "guest-sync-delimited", "arguments": {"id": token}})
    while read().get("return") != token:
        pass
    send({"execute": command, **({"arguments": args} if args is not None else {})})
    print(json.dumps(read()))


if __name__ == "__main__":
    main()
