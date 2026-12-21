#!/usr/bin/env python3
"""ARP boot-window probe: the LTE3316's bootbase answers ARP who-has during
its network-active boot window (~the first 10 s after power-on). This makes
the window VISIBLE: a reply = the frames on THIS port reach the CPU.

Sends who-has 192.168.1.1 every 250 ms from 192.168.1.2 and logs replies
with timestamps. Run it, power-cycle the box, and watch."""
import socket, struct, time, sys

HOST_MAC = bytes.fromhex("1c697af064d4")
HOST_IP = socket.inet_aton("192.168.1.2")
TARGET_IP = socket.inet_aton(sys.argv[1] if len(sys.argv) > 1 else "192.168.1.1")

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
s.bind(("enp5s0", 0))

log = open("/tmp/opencode/lte3316/arp-probe.log", "ab", buffering=0)
print(f"ARP probe: who-has {sys.argv[1] if len(sys.argv) > 1 else '192.168.1.1'} "
      f"tell 192.168.1.2, every 250 ms — power-cycle the box to see the boot window", flush=True)
log.write(f"[{time.strftime('%H:%M:%S')}] probe started\n".encode())

seq = 0
replied = set()
while True:
    seq += 1
    arp_req = (b"\xff" * 6) + HOST_MAC + b"\x08\x06" + struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1) \
        + HOST_MAC + HOST_IP + b"\x00" * 6 + TARGET_IP
    s.send(arp_req)
    # drain any replies (non-blocking-ish)
    s.settimeout(0.2)
    deadline = time.time() + 0.22
    while time.time() < deadline:
        try:
            pkt, _ = s.recvfrom(2048)
        except socket.timeout:
            break
        if len(pkt) < 42:
            continue
        if pkt[6:12] == HOST_MAC:
            continue  # our own
        ethertype = struct.unpack(">H", pkt[12:14])[0]
        if ethertype != 0x0806:
            continue
        oper = struct.unpack(">H", pkt[20:22])[0]
        if oper != 2:
            continue
        sha = pkt[22:28]
        spa = pkt[28:32]
        tha = pkt[32:38]
        tpa = pkt[38:42]
        msg = (f"[{time.strftime('%H:%M:%S')}] ARP REPLY from "
               f"{socket.inet_ntoa(spa)} mac {sha.hex()} (probe #{seq})")
        if sha.hex() not in replied:
            print(msg, flush=True)
            log.write((msg + "\n").encode())
            replied.add(sha.hex())
        break
    time.sleep(0.05)
