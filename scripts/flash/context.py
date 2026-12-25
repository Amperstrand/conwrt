# pyright: reportCallIssue=false
"""Flash state machine types and logging."""
from __future__ import annotations
import hashlib
import queue
import subprocess
import sys
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from collections.abc import Sequence
from typing import Callable, Optional, TypedDict

from platform_utils import get_link_state as platform_get_link_state
from ssh_utils import _read_boot_id

DEFAULT_IP = "192.168.1.1"
DEFAULT_CLIENT_IP = "192.168.1.2"
PROBE_IPS = [DEFAULT_IP, "192.168.0.1"]
REBOOT_TIMEOUT = 360
SILENCE_TIMEOUT_DEFAULT = 30


class OemState(TypedDict, total=False):
    cookie: str
    cookie_file: str
    password: str


class Event(Enum):
    LINK_DOWN = auto()
    LINK_UP = auto()
    UBOOT_HTTP = auto()
    UBOOT_ARP_192_168_1_2 = auto()
    ICMPV6_FROM_ROUTER = auto()
    SSH_UP = auto()
    FAILSAFE_BROADCAST = auto()
    NO_PACKETS_FOR_N_SECONDS = auto()
    UPLOAD_COMPLETE = auto()
    FLASH_TRIGGERED = auto()
    SERIAL_UBOOT_READY = auto()
    SERIAL_COMMAND_DONE = auto()
    SERIAL_ALL_DONE = auto()
    ZYCAST_MULTICAST_DETECTED = auto()
    ZYCAST_SENDING_DONE = auto()
    EDGEOS_PORT_SWAP_DONE = auto()
    EXTREME_UBOOT_ENV_SAVED = auto()
    EXTREME_TFTP_INITRAMFS_READY = auto()
    EXTREME_BACKUP_COMPLETE = auto()
    EXTREME_BOOTCMD_RESTORED = auto()
    SERIAL_UBOOT_BANNER = auto()
    SERIAL_KERNEL_START = auto()
    SERIAL_PROCD_PREINIT = auto()
    SERIAL_PROCD_INIT = auto()
    SERIAL_LOGIN_PROMPT = auto()


SERIAL_MILESTONES: frozenset[Event] = frozenset({
    Event.SERIAL_UBOOT_BANNER,
    Event.SERIAL_KERNEL_START,
    Event.SERIAL_PROCD_PREINIT,
    Event.SERIAL_PROCD_INIT,
    Event.SERIAL_LOGIN_PROMPT,
})


class State(Enum):
    DETECTING = auto()
    SYSUPGRADE_UPLOADING = auto()
    SYSUPGRADE_REBOOTING = auto()
    SYSUPGRADE_BOOTING = auto()
    WAITING_FOR_POWER_OFF = auto()
    WAITING_FOR_UBOOT = auto()
    UBOOT_UPLOADING = auto()
    UBOOT_FLASHING = auto()
    SERIAL_WAITING_FOR_BOOTMENU = auto()
    SERIAL_UBOOT_INTERACTING = auto()
    ZYCAST_WAITING_FOR_DEVICE = auto()
    ZYCAST_SENDING = auto()
    EDGEOS_STAGE1 = auto()
    EDGEOS_STAGE1_REBOOTING = auto()
    EDGEOS_PORT_SWAP = auto()
    EDGEOS_STAGE2_UPLOADING = auto()
    EDGEOS_STAGE2_FLASHING = auto()
    EXTREME_STOCK_PREFLIGHT = auto()
    EXTREME_STOCK_WRITING_UBOOT = auto()
    EXTREME_STOCK_REBOOTING = auto()
    EXTREME_OPENWRT_INITRAMFS_WAITING = auto()
    EXTREME_OPENWRT_BACKUP = auto()
    EXTREME_BOOTCMD_RESTORE = auto()
    EXTREME_SYSUPGRADE_UPLOADING = auto()
    EXTREME_SYSUPGRADE_FLASHING = auto()
    PORT_ISOLATION = auto()
    OEM_LOGIN = auto()
    OEM_PREPARE = auto()
    OEM_UPLOADING = auto()
    OEM_REBOOTING = auto()
    REBOOTING = auto()
    OPENWRT_BOOTING = auto()
    COMPLETE = auto()
    FAILED = auto()


@dataclass
class Timeline:
    power_off: Optional[float] = None
    link_up: Optional[float] = None
    uboot_http_first: Optional[float] = None
    upload_start: Optional[float] = None
    upload_complete: Optional[float] = None
    flash_triggered: Optional[float] = None
    flash_complete: Optional[float] = None
    first_openwrt_packet: Optional[float] = None
    ssh_available: Optional[float] = None
    recovery_start: Optional[float] = None
    serial_uboot_banner: Optional[float] = None
    serial_kernel_start: Optional[float] = None
    serial_procd_preinit: Optional[float] = None
    serial_procd_init: Optional[float] = None
    serial_login_prompt: Optional[float] = None


@dataclass
class PcapMonitorConfig:
    interface: str
    pcap_path: str
    recovery_ip: str = DEFAULT_IP
    router_mac_openwrt: str = ""
    router_mac_uboot: str = ""
    uboot_ip: str = DEFAULT_IP
    silence_timeout: int = SILENCE_TIMEOUT_DEFAULT
    zycast_multicast_group: str = ""
    zycast_multicast_port: int = 0


@dataclass
class RecoveryContext:
    profile: object
    image_path: str
    interface: str
    pcap_path: str
    initramfs_path: str = ""
    no_upload: bool = False
    no_voice: bool = False
    upload_client: str = "curl"
    router_mac_openwrt: str = ""
    router_mac_uboot: str = ""
    timeline: Timeline = field(default_factory=Timeline)
    state: State = State.WAITING_FOR_POWER_OFF
    sha256_before: str = ""
    sha256_after: str = ""
    generated_password: str = ""
    password_set: bool = False
    # A literal --password on the command line: what the operator asked the unit
    # to end up with — baked into an ASU image, or set by the post-flash rung
    # on a unit that came up blank. The command line wins where it speaks.
    explicit_password: str = ""
    # The specimen the post-flash password rung may touch: --expect-mac, else
    # the router MAC the flash works with. The rung sets no password on a unit
    # that does not carry it (#1148).
    expect_mac: str = ""
    keep_config: bool = False
    auth_type: str = ""
    wireguard_pubkey: str = ""
    wan_ssh_enabled: bool = False
    force_uboot: bool = False
    no_pcap: bool = False
    boot_state: str = "unknown"
    pre_flash_boot_id: str = ""
    flash_from_running_boot: bool = False
    install_processes: tuple[str, ...] = ()
    ssh_key_path: str = ""
    serial_port: str = ""
    serial_method: str = ""
    serial_baud: int = 115200
    tftp_root: str = ""
    uboot_commands: list = field(default_factory=list)
    request_hash: str = ""
    cache_key: str = ""
    packages: list = field(default_factory=list)
    # sha256 of the image build's first-boot script (the cache entry's
    # `defaults_sha256`), "" when none was baked. The script itself is not
    # carried here: it holds every secret baked into the image.
    defaults_sha256: str = ""
    assume_yes: bool = False
    _say_fn: object = field(default=None, repr=False)
    oem_state: dict | OemState = field(default_factory=dict)
    isolate_port: str = ""
    port_isolator: object | None = field(default=None, repr=False)

    def __post_init__(self):
        if self._say_fn is None:
            self._say_fn = say

    @property
    def defaults_baked(self) -> bool:
        """A first-boot script was baked into this image."""
        return bool(self.defaults_sha256)

    def defaults_digest16(self) -> str:
        """The first 16 hex chars of the script's sha256 — what the inventory
        records (`defaults_script_hash`), the same value it computed from the
        script itself until 2026-12-25."""
        return self.defaults_sha256[:16]

    def manual(self, msg: str) -> bool:
        """Announce an operator physical-action step (labgrid
        ManualPowerDriver/ManualSwitchDriver semantics); the caller confirms
        via the physical event (link state, recovery HTTP) that follows.
        Visible even with voice disabled — action steps are never silent."""
        return manual_step(msg, voice=self._say_fn is say, confirm="event")

    def mark_success(self, message: str, verify_fn: object = None) -> None:
        """Mark recovery as complete with a success message."""
        self.timeline.ssh_available = ts()
        self._say_fn("Recovery complete! Router is back online.")
        log(f"SUCCESS — {message}")
        if verify_fn is not None:
            verify_fn(
                getattr(self.profile, "post_flash_ip", "") or self.profile.openwrt_ip or self.profile.recovery_ip,
                wan_ssh_expected=self.wan_ssh_enabled,
                mgmt_wifi_expected=self.defaults_baked,
            )
        self.state = State.COMPLETE


def ts() -> float:
    return time.time()


def ts_str(t: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(t))


def say(msg: str) -> None:
    import platform
    if platform.system() == "Darwin":
        try:
            subprocess.run(["say", "-v", "Samantha", msg], check=False, timeout=30)
        except subprocess.TimeoutExpired:
            pass
    else:
        print(f"\033[1m>>> {msg}\033[0m")
        sys.stdout.flush()


def manual_step(msg: str, *, voice: bool = True, confirm: str = "enter",
                assume_confirmed: bool = False) -> bool:
    """Announce a physical step for the operator to perform — the desk-rig
    equivalent of labgrid's ManualPowerDriver/ManualSwitchDriver
    (docs/DEVICE-TRANSITIONS.md): a transition whose resources include
    'power' or 'button' satisfied by a human.

    confirm="enter" — block until the operator presses Enter (interactive
                      sessions only; refuses rather than blocking invisibly).
    confirm="event" — announce only; the caller polls the physical
                      confirmation (link state, boot packet) right after.
    assume_confirmed=True — explicit non-interactive opt-in (e.g. --yes),
                      for scripted runs where the operator pre-confirmed.

    Returns True when the step may proceed. A False return means the step
    was refused (no operator available) — callers must abort, not continue.
    """
    if voice:
        say(msg)
    else:
        print(f"    [manual] {msg}")
        sys.stdout.flush()
    if confirm == "event" or assume_confirmed:
        return True
    if confirm == "enter":
        if not sys.stdin.isatty():
            log("REFUSED: manual step requires an operator, but stdin is not "
                "interactive. Re-run interactively, or pass the explicit "
                "assume-confirmed flag for scripted flows.")
            return False
        try:
            input("    [manual] press Enter when done: ")
        except EOFError:
            return False
        return True
    raise ValueError(f"unknown confirm mode: {confirm!r}")


def log(msg: str) -> None:
    t = time.strftime("%H:%M:%S")
    print(f"  [{t}] {msg}")
    sys.stdout.flush()


def _note_boot_id_before_flash(ctx: RecoveryContext, device_ip: str,
                               install_processes: Sequence[str] = ()) -> None:
    """Record the system a flash is about to be started from, and the
    processes the flash command leaves running on it.

    The wait that follows the flash accepts only a boot other than this one.
    When the boot id cannot be read the flash is still known to start from a
    running system, so that wait needs a failed poll first instead of taking
    the first answer for the rebooted unit (#1080). While one of
    *install_processes* (``sysupgrade``, ``mtd``, ``dd``...) still runs the
    unit is still flashing; once none does, a unit still on this boot never
    rebooted (#1083).
    """
    ctx.pre_flash_boot_id = _read_boot_id(device_ip)
    ctx.flash_from_running_boot = True
    ctx.install_processes = tuple(install_processes)
    if ctx.pre_flash_boot_id:
        log(f"Boot id before the flash: {ctx.pre_flash_boot_id}")
    else:
        log("Boot id before the flash not readable: the reboot will only count "
            "after the unit drops off SSH at least once.")


def get_link_state(interface: str) -> bool:
    return platform_get_link_state(interface)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(str(path), "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def md5_file(path: str) -> str:
    """MD5 of a local file, to compare against a bootloader-reported MD5.

    U-Boot's web failsafe returns an MD5 for the uploaded image (not SHA-256,
    which BusyBox/OpenWrt uses on-device). This mirrors the bootloader's hash so
    a truncated or corrupted upload can be rejected before triggering the flash.
    """
    h = hashlib.md5()
    with open(str(path), "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def poll_until(predicate: Callable[[], bool], timeout: float, interval: float = 1.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


# Empty-queue poll cadence inside wait_for_event. Module constant so tests
# can shrink it (real 1s polls dominate unit-test wall time otherwise).
EVENT_POLL_INTERVAL = 1.0
def apply_serial_milestone(ctx: RecoveryContext, event: Event, event_ts: float) -> None:
    """Record a --serial boot milestone on the timeline.

    Serial is ground truth: where a milestone covers the same ground as a
    pcap signal (kernel start ≈ first OpenWrt evidence), the serial
    observation OVERWRITES the pcap-derived timestamp; the pcap path only
    ever writes first_openwrt_packet when it is still None, so a serial
    value always survives the conflict.
    """
    timeline = ctx.timeline
    if event == Event.SERIAL_UBOOT_BANNER:
        timeline.serial_uboot_banner = event_ts
    elif event == Event.SERIAL_KERNEL_START:
        timeline.serial_kernel_start = event_ts
        if timeline.first_openwrt_packet is None:
            ctx._say_fn("OpenWrt is booting.")
        timeline.first_openwrt_packet = event_ts
    elif event == Event.SERIAL_PROCD_PREINIT:
        timeline.serial_procd_preinit = event_ts
    elif event == Event.SERIAL_PROCD_INIT:
        timeline.serial_procd_init = event_ts
    elif event == Event.SERIAL_LOGIN_PROMPT:
        timeline.serial_login_prompt = event_ts


def drain_serial_milestones(eq: queue.Queue, ctx: RecoveryContext) -> None:
    """Apply queued serial milestones to the timeline (non-blocking).

    For paths that wait on polling instead of the event queue (sysupgrade
    SSH wait): drains the queue — nothing else reads it after those points,
    so dropped non-serial events are already-consumed evidence.
    """
    while True:
        try:
            event, event_ts, _detail = eq.get_nowait()
        except queue.Empty:
            return
        if event in SERIAL_MILESTONES:
            apply_serial_milestone(ctx, event, event_ts)


def wait_for_event(
    eq: queue.Queue,
    timeout: int,
    target_events: set[Event],
    success_state: Optional[State],
    fail_message: str,
    fail_say: str,
    ctx: RecoveryContext,
) -> Optional[Event]:
    start = ts()
    while ts() - start < timeout:
        try:
            event, event_ts, detail = eq.get(timeout=EVENT_POLL_INTERVAL)

            if event in target_events:
                if success_state is not None:
                    ctx.state = success_state
                return event

            if event == Event.LINK_UP and ctx.timeline.link_up is None:
                ctx.timeline.link_up = event_ts
                if ctx.state in (State.REBOOTING, State.OPENWRT_BOOTING):
                    ctx._say_fn("Link up. Waiting for OpenWrt to boot.")
            elif event == Event.LINK_DOWN and ctx.timeline.power_off is None:
                ctx.timeline.power_off = event_ts
            elif event == Event.ICMPV6_FROM_ROUTER and ctx.timeline.first_openwrt_packet is None:
                ctx.timeline.first_openwrt_packet = event_ts
                ctx._say_fn("OpenWrt is booting.")
            elif event == Event.SSH_UP:
                ctx.timeline.ssh_available = event_ts
                if success_state is not None:
                    ctx.state = success_state
                return event
            elif event == Event.UBOOT_HTTP and ctx.timeline.uboot_http_first is None:
                ctx.timeline.uboot_http_first = event_ts
            elif event in SERIAL_MILESTONES:
                apply_serial_milestone(ctx, event, event_ts)

        except queue.Empty:
            pass

    log(fail_message)
    ctx._say_fn(fail_say)
    if success_state is not None:
        ctx.state = State.FAILED
    return None
