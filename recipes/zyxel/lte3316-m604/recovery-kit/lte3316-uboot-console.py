#!/usr/bin/env python3
"""Serial console driver for the LTE3316-M604 U-Boot recovery.

Drives the Zyxel/Ralink U-Boot 1.1.3 boot menu over the serial adapter:
captures the countdown + menu, then automates a chosen action.

Usage:
  lte3316-uboot-console.py <serial-dev> [115200|57600] [--menu]

  --menu   just watch and print everything (drive manually via this output)

The device must be power-cycled while this runs — the U-Boot banner +
"Please choose the operation" menu appear within the first ~5 s (bootdelay=5).
"""
import serial, sys, time, threading

DEV = sys.argv[1]
BAUD = int(sys.argv[2]) if len(sys.argv) > 2 else 115200
MODE = sys.argv[3] if len(sys.argv) > 3 else "--menu"

s = serial.Serial(DEV, BAUD, timeout=0.3)
log = open("/tmp/opencode/lte3316/serial-console.log", "ab")
buf = b""


def read_loop():
    while True:
        try:
            d = s.read(4096)
        except Exception:
            break
        if d:
            sys.stdout.write(d.decode(errors="replace"))
            sys.stdout.flush()
            log.write(d)
            log.flush()
            on_data(d)


def on_data(d):
    global buf
    buf += d
    # keep the analysis window bounded
    if len(buf) > 8192:
        buf = buf[-4096:]


def wait_for(pattern, timeout=60):
    """Wait until pattern appears in the recent stream."""
    global buf
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pattern.encode() in buf:
            return True
        time.sleep(0.2)
    return False


def send(line, wait=0.5):
    s.write(line.encode() + b"\n")
    time.sleep(wait)
    global buf
    buf = b""


t = threading.Thread(target=read_loop, daemon=True)
t.start()
print(f"[console] {DEV} @ {BAUD} — power-cycle the device NOW; waiting for the U-Boot banner", flush=True)
if wait_for("choose the operation", timeout=90):
    print("\n[console] MENU DETECTED — enter a number 1-5", flush=True)
else:
    print("\n[console] no menu in 90 s — check wiring/baud", flush=True)

# interactive forwarding from stdin (if driven manually)
while True:
    try:
        line = input()
    except EOFError:
        break
    s.write(line.encode() + b"\n")
