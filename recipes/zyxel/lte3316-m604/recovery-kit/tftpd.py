#!/usr/bin/env python3
"""Minimal read-only TFTP server (RFC 1350) for the LTE3316 U-Boot recovery.

Serves every file in --root. The Zyxel U-Boot menu (options 1/2) prompts for
server IP + kernel filename; its baked-in default serverip is 192.168.1.3.
Run this on the host that owns the bench link (192.168.1.2/24 + the .3 alias)
and point the bootloader at 192.168.1.3 (or .2 — both answered).
"""
import socket, sys, os, time

ROOT = sys.argv[1] if len(sys.argv) > 1 else "/tmp/opencode/lte3316/tftpboot"
PORT = 69

os.makedirs(ROOT, exist_ok=True)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", PORT))
print(f"tftpd serving {ROOT} on udp/{PORT}", flush=True)

blksize = 512

def send_file(addr, filename):
    path = os.path.join(ROOT, filename)
    path = os.path.realpath(path)
    if not path.startswith(os.path.realpath(ROOT)) or not os.path.isfile(path):
        # error packet: code 1 (file not found)
        s.sendto(bytes([0, 1]) + filename.encode()[:200] + b"\x00", addr)
        print(f"RRQ {filename} -> NOT FOUND", flush=True)
        return
    data = open(path, "rb").read()
    print(f"RRQ {filename} ({len(data)} bytes) -> {addr}", flush=True)
    block = 1
    off = 0
    last = time.time()
    while True:
        chunk = data[off:off + blksize]
        pkt = bytes([0, 3]) + block.to_bytes(2, "big") + chunk
        # retransmit loop with ack wait
        for attempt in range(20):
            s.sendto(pkt, addr)
            s.settimeout(2.0)
            try:
                rsp, a = s.recvfrom(2048)
                if a != addr or len(rsp) < 4:
                    continue
                if rsp[:2] == b"\x00\x04":  # ACK
                    nb = int.from_bytes(rsp[2:4], "big")
                    if nb == block:
                        break
                if rsp[:2] == b"\x00\x05":  # ERROR
                    print(f"client error: {rsp!r}", flush=True)
                    return
            except socket.timeout:
                if time.time() - last > 120:
                    print("timeout, aborting", flush=True)
                    return
                continue
        else:
            return
        off += blksize
        block = (block % 65535) + 1
        last = time.time()
        if not chunk:
            print("transfer complete", flush=True)
            return

while True:
    pkt, addr = s.recvfrom(2048)
    if len(pkt) < 4 or pkt[:2] != b"\x00\x01":  # RRQ only
        continue
    parts = pkt[2:].split(b"\x00")
    filename = parts[0].decode(errors="replace")
    # octet/netascii mode = parts[1]
    send_file(addr, filename)
