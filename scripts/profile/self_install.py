"""self_install: the #910 stretch — a stage-1 uci-defaults script that
makes zycast a one-touch provisioner (pull + verify + install the stage-2
sysupgrade from a declared server).

HARD GUARDS (docs/zycast.md §1c — auto-flashing on a recovery vehicle
must be idiot-proof):
  1. BOARD-MATCH: flash only the declared board; anything else is a
     silent skip (a wrong-board flash is the brick class).
  2. NO RETRY LOOP: one attempt per boot, marker-gated (tmpfs = per-boot
     lifetime). A failed install never re-fires on its own.
  3. NETWORK-WAIT: bounded wait for the staging server; unreachable =
     skip, not spin.
  4. SHA-VERIFY: the pinned digest gates the flash — a corrupted or
     wrong-server image refuses to install.

Everything is injected at render time; `tmp` exists as a parameter so
offline tests can point the runtime paths at a sandbox.
"""

from __future__ import annotations


def self_install_script(board: str, server: str, sha256: str, tmp: str = "/tmp") -> str:
    """Render the uci-defaults body (the subshell is added by the
    plan compositor; this is the inner block)."""
    return f"""# self-install (#910): pull + verify + install stage-2 from {server}.
# Guards per docs/zycast.md §1c — board-match, no-retry, bounded wait,
# sha-verify. A guard failure NEVER leaves the unit flashing blind.
BOARD=$(cat {tmp}/sysinfo/board_name 2>/dev/null || echo unknown)
[ "$BOARD" = "{board}" ] || {{ logger -t self-install "board mismatch ($BOARD != {board}): skip"; exit 0; }}
MARKER={tmp}/.self-install-attempted
[ -e "$MARKER" ] && exit 0
: > "$MARKER"
i=0
while [ $i -lt 30 ]; do
  wget -q -O /dev/null -T 2 {server}/ping && break
  i=$((i+1)); sleep 1
done
[ $i -lt 30 ] || {{ logger -t self-install "server unreachable: skip"; exit 0; }}
wget -q -O {tmp}/stage2.bin -T 120 {server}/sysupgrade.bin || {{ logger -t self-install "download failed: abort"; exit 1; }}
echo "{sha256}  {tmp}/stage2.bin" | sha256sum -c - || {{ logger -t self-install "SHA MISMATCH: refusing to flash"; exit 1; }}
logger -t self-install "guards passed (board={board}): installing stage-2"
sysupgrade -n {tmp}/stage2.bin
"""
