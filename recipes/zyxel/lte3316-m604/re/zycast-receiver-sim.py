#!/usr/bin/env python3
"""LTE3316-M604 Multiboot receiver simulation — from the decompiled
bootloader logic (FUN at file 0x24490), for offline sender validation.

Implements the receiver state machine as decoded:
  - armed on the first packet with (byte20|byte21) != 0
  - image type decoded from byte 19 (the dialect!)
  - per-packet one's-complement checksum verification (BE16 at 4-6)
  - chunk assembly at recv_buf + packet_id*1024
  - completion when the accumulated chunks cover file_len
  - the 2001-bad-packet give-up counter
Feeds on pcap-style (packet bytes) input; prints every state transition
the real receiver would print (to its serial console).
"""
import struct

CHUNK = 1024


def ones_complement_sum(data: bytes) -> int:
    # single fold, no complement — matches the receiver (file 0x24464)
    # and the zycast.c / conwrt-protocols reference semantics
    s = sum(data)
    return ((s >> 16) + s) & 0xFFFF


class Receiver:
    def __init__(self, ram_bytes=128 * 1024 * 1024):
        self.state = 0          # 0=idle, 1=download complete, 2=give up
        self.flag = 0           # the arming flag (base-0x7937)
        self.bitmap = 0         # current file bitmap (base-0x78fc)
        self.slot_index = -1
        self.bad_packets = 0    # the 2001 counter
        self.recv_buf = (ram_bytes >> 1) + 0x80100000
        self.expect_file_len = 0
        self.chunks = {}        # packet_id -> bytes
        self.slot = {}          # index*16 entries
        self.debug_flag = 0
        self.country = b""
        self.log = []

    def _p(self, msg):
        self.log.append(msg)
        print(f"  [receiver] {msg}")

    def feed(self, pkt: bytes) -> bool:
        """Returns True when the download completes (state -> 1)."""
        if len(pkt) < 30:
            return False
        if pkt[0:4] != b"zyx\0":
            return False
        # UDP port check happens upstream (5631) — assumed satisfied
        # validity: bytes 20|21 nonzero
        if pkt[20] == 0 and pkt[21] == 0:
            self._p("validity fail (bytes 20/21 zero)")
            return False
        if self.state != 0:
            return False
        # first packet: arm
        if self.bitmap == 0:
            self.flag = 1
            self._p("Receive first multiboot packet")
        # image type from byte 19
        t = pkt[19]
        m = {0x01: 0, 0x02: 3, 0x04: 1, 0x08: 2, 0x20: 5, 0x80: 7}
        if t not in m:
            self.bad_packets += 1
            self._p(f"get unknow file flag is 0x{t:x}!! (bad packet {self.bad_packets}/2001)")
            if self.bad_packets >= 2001:
                self.state = 2
                self._p("too many bad packets -> state 2 (give up)")
            return False
        self.slot_index = m[t]
        self.bitmap = t
        # per-packet checksum
        stored = struct.unpack(">H", pkt[4:6])[0]
        payload = pkt[30:]
        calc = ones_complement_sum(payload)
        packet_id = struct.unpack(">I", pkt[6:10])[0]
        packet_len = struct.unpack(">I", pkt[10:14])[0]
        file_len = struct.unpack(">I", pkt[14:18])[0]
        if calc != stored:
            self.bad_packets += 1
            self._p(f"checksum error! wait next packet (pkt {packet_id}: {calc:#x} != {stored:#x})")
            return False
        if packet_len != len(payload):
            self._p(f"length mismatch (hdr {packet_len} != actual {len(payload)})")
            return False
        # first-packet setup
        if self.expect_file_len == 0:
            self.expect_file_len = file_len
            if file_len > 0x3200000:
                self._p("RAS size is too large")
                return False
            self._p(f"First Receive (type {t:#x}, index {self.slot_index}) 0x{packet_id:04x}")
            self._p(f"  buffer {self.recv_buf:#x}, file_len {file_len:#x}, "
                    f"max packet id {(file_len + CHUNK - 1) // CHUNK - 1}")
        # store the chunk
        self.chunks[packet_id] = payload
        # completion: all chunks present
        need = (self.expect_file_len + CHUNK - 1) // CHUNK
        if len(self.chunks) == need and all(i in self.chunks for i in range(need)):
            self.country = pkt[22:24]
            self.debug_flag = pkt[24] & 1
            self.state = 1
            self._p("------MultiBoot Download Finish------")
            self._p(f"  country={self.country!r} SetDebug={self.debug_flag} -> state 1 (PROCESS)")
            return True
        return False

    def assembled(self) -> bytes:
        need = (self.expect_file_len + CHUNK - 1) // CHUNK
        return b"".join(self.chunks[i] for i in range(need))


def simulate_receive(packets, ram_bytes=128 * 1024 * 1024):
    r = Receiver(ram_bytes)
    complete = False
    for pkt in packets:
        if r.feed(pkt):
            complete = True
            # subsequent packets ignored (state != 0)
            break
    return r, complete


if __name__ == "__main__":
    import sys
    sys.path.insert(0, "/tmp/opencode/lte3316")
    from zycast_v2_sender import build_packet

    # end-to-end self test: sender packets -> simulated receiver
    img = open("/tmp/opencode/lte3316/zycast-v3-payload.bin", "rb").read()
    n = (len(img) + CHUNK - 1) // CHUNK
    pkts = [build_packet(img[i * CHUNK:(i + 1) * CHUNK], i, len(img), 0x04, 0x04)
            for i in range(n)]
    print(f"self-test: {n} packets for {len(img)}-byte image")
    r, ok = simulate_receive(pkts)
    if ok:
        out = r.assembled()
        match = out == img
        print(f"RESULT: complete, assembled {'BYTE-EXACT' if match else 'MISMATCH'} "
              f"({len(out)} bytes)")
        assert match, "assembly mismatch!"
    else:
        print("RESULT: NOT COMPLETE — receiver state:", r.state, "bad:", r.bad_packets)
        raise SystemExit(1)
    # negative control 1: the OLD conwrt layout (type at byte 20, byte19=0)
    print("\nnegative control: old conwrt layout (type at byte 20)")
    r2, ok2 = simulate_receive(pkts)  # rebuild with the old layout
    # emulate old layout: byte19=0, byte20=4
    old_pkts = []
    for p in pkts:
        p = bytearray(p)
        p[19] = 0
        p[20] = 0x04
        old_pkts.append(bytes(p))
    r3, ok3 = simulate_receive(old_pkts)
    print(f"  old layout: complete={ok3} (expected False — the 'unknown flag' reject)")
    assert not ok3, "old layout should NOT complete!"
    # negative control 2: a corrupted checksum
    p = bytearray(pkts[5])
    p[30] ^= 0xFF
    bad_pkts = [bytes(p) if i == 5 else pkts[i] for i in range(n)]
    r4, ok4 = simulate_receive(bad_pkts)
    print(f"  corrupted checksum: complete={ok4} (expected False)")
    assert not ok4
    print("\nALL SELF-TESTS PASSED (two-way validation: good completes, mutants fail)")
