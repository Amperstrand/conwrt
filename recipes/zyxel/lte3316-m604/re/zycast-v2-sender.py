#!/usr/bin/env python3
"""zycast sender — the LTE3316-M604 receiver's dialect.

Reverse-engineered from the banked bootloader (2026-12-21, Ghidra session,
FUN at file 0x24490 = the Multiboot packet processor):

  THE DIALECT DIFFERENCE (the root cause of the 2026-12-20 failed attempt):
  the receiver decodes the image TYPE from PACKET BYTE 19, not byte 20 as
  in the conwrt/zycast.c reference wire. The conwrt sender puts unused=0 at
  18-19 and the type at 20 -> this receiver reads type 0 -> "get unknow
  file flag" on every packet (silently, serial-only output).

  Receiver packet layout (from the disassembly):
    0-4    magic "zyx\0"
    4-6    checksum (BE16, one's-complement sum of the payload — verified
           against the receiver's computed-sum compare)
    6-10   packet_id (BE32)
    10-14  packet_len (BE32)
    14-18  file_len (BE32)
    18     unused
    19     IMAGE TYPE: 1=bootbase, 2=rom, 4=RAS, 8=romd, 0x20/0x80=RAS2?
    20-21  must be nonzero (validity gate); the completion compare wants
           (byte20<<8 | byte21) == the receiver's accumulated type bits,
           so 04 04 works for a single RAS file (matches conwrt's
           image_type/images fields — keep them)
    22-23  country (2 ASCII)
    24     flags (bit 0 = SetDebug — captured by the receiver on completion)
    25-29  reserved
    30+    payload chunk (<=1024)

  Arming: ANY first packet with (byte20|byte21)!=0 arms the receiver
  ("Receive first multiboot packet") — no boot flag, no serial needed.
  The boot countdown (6 x 1 s) extends while the receiver is active.

  Pacing per the write-window doctrine: ~10 ms/packet, bounded loops >= 15,
  ONE power cycle mid-stream, hands off until finished + 10 min.
"""
import socket, struct, sys, time

MAGIC = b"zyx\0"
CHUNK = 1024
GROUP = "225.0.0.0"
PORT = 5631

TYPE_RAS = 0x04


def ones_complement_sum(data: bytes) -> int:
    # The receiver's checksum (bootloader file 0x24464, decoded):
    #   sum all bytes into u32, fold the top half into the bottom ONCE,
    #   truncate to u16 — NO final complement. Identical to the zycast.c
    #   reference and conwrt-protocols' checksum().
    s = sum(data)
    return ((s >> 16) + s) & 0xFFFF


def build_packet(chunk: bytes, packet_id: int, file_len: int, image_type: int,
                 images: int, country: bytes = b"FF", flags: int = 0x01) -> bytes:
    hdr = bytearray(30)
    hdr[0:4] = MAGIC
    struct.pack_into(">H", hdr, 4, ones_complement_sum(chunk))
    struct.pack_into(">I", hdr, 6, packet_id)
    struct.pack_into(">I", hdr, 10, len(chunk))
    struct.pack_into(">I", hdr, 14, file_len)
    hdr[18] = 0
    hdr[19] = image_type       # THE DIALECT FIX: type at byte 19
    hdr[20] = image_type       # validity + completion bytes (nonzero)
    hdr[21] = images
    hdr[22:24] = country
    hdr[24] = flags
    return bytes(hdr) + chunk


def send(image_path: str, iface: str, loops: int = 15, delay_ms: float = 10,
         image_type: int = TYPE_RAS, gap_ms: int = 200):
    img = open(image_path, "rb").read()
    file_len = len(img)
    n_chunks = (file_len + CHUNK - 1) // CHUNK
    print(f"image: {image_path} ({file_len} bytes, {n_chunks} chunks, type {image_type:#x})")
    print(f"iface: {iface}, dst: {GROUP}:{PORT}, loops: {loops}")

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, 25, iface.encode() + b"\0")  # SO_BINDTODEVICE
    except OSError as e:
        print(f"WARN: SO_BINDTODEVICE failed ({e}) — check isolation!")
        raise SystemExit(1)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)

    t0 = time.time()
    sent = 0
    for loop in range(loops):
        for i in range(n_chunks):
            chunk = img[i * CHUNK:(i + 1) * CHUNK]
            pkt = build_packet(chunk, i, file_len, image_type, image_type)
            s.sendto(pkt, (GROUP, PORT))
            sent += 1
            if delay_ms:
                time.sleep(delay_ms / 1000.0)
        print(f"[zycast-v2] loop {loop + 1}/{loops} complete ({n_chunks} chunks, "
              f"{time.time() - t0:.1f}s elapsed)", flush=True)
        if gap_ms:
            time.sleep(gap_ms / 1000.0)
    print(f"[zycast-v2] done: {loops} loops, {sent} packets in {time.time() - t0:.1f}s")


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("image")
    p.add_argument("-i", "--interface", required=True)
    p.add_argument("--loops", type=int, default=15)
    p.add_argument("--delay-ms", type=float, default=10)
    p.add_argument("--type", type=lambda x: int(x, 0), default=TYPE_RAS)
    a = p.parse_args()
    send(a.image, a.interface, a.loops, a.delay_ms, a.type)
