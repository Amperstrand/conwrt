from __future__ import annotations

import argparse

from model_loader import list_models
from conwrt import sim_modes
from conwrt._version import __version__
from flash.context import DEFAULT_IP, SILENCE_TIMEOUT_DEFAULT
from conwrt.image_source import DEFAULT_RELEASE, DEPRECATION_DOC
from bench_doctor import add_doctor_arguments


class _StoreTrueIfGiven(argparse.Action):
    """``store_true`` that also records the flag was given (``<dest>_explicit``):
    ``--source-image`` is on by default, so its value alone cannot say the
    operator asked for it — and ``--version`` is refused only when they did."""

    def __init__(self, option_strings: list[str], dest: str, default: bool = True,
                 required: bool = False, help: str | None = None) -> None:
        super().__init__(option_strings, dest, nargs=0, default=default,
                         required=required, help=help)

    def __call__(self, parser, namespace, values, option_string=None) -> None:
        setattr(namespace, self.dest, True)
        setattr(namespace, self.dest + "_explicit", True)


def _build_parser() -> argparse.ArgumentParser:
    try:
        available_ids = [m["id"] for m in list_models()]
    except (OSError, ValueError):
        available_ids = []

    parser = argparse.ArgumentParser(
        description="conwrt — flash OpenWrt firmware to routers",
    )
    parser.add_argument("--version", action="version", version=f"conwrt {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    flash_parser = subparsers.add_parser("flash",
        help="Flash firmware to device (default if no subcommand given)")
    flash_parser.add_argument("--model-id", required=False,
                        help=f"Model ID from models/ directory (e.g. glinet-mt3000, dlink-covr-x1860-a1). "
                             f"Auto-detected if device is running OpenWrt. "
                             f"Use 'conwrt models' to see all available. "
                             f"Known: {', '.join(sorted(available_ids)) or 'none loaded'}")

    firmware_group = flash_parser.add_mutually_exclusive_group()
    firmware_group.add_argument("--image", default=None,
                                help="Path to firmware image (vanilla or custom)")
    firmware_group.add_argument("--request-image", action="store_true",
                                help="Request custom image from ASU with baked-in settings")
    flash_parser.add_argument("--keep-config", action="store_true",
                              help="sysupgrade without -n: keep settings (config, SSH keys) "
                                   "across the flash instead of resetting")

    flash_parser.add_argument("--ssh-key", default=None,
                        help="Path to SSH public key (default: [ssh].key from config.toml)")
    flash_parser.add_argument("--password", default=None,
                        help="Set root password (default: random, printed once)")
    flash_parser.add_argument("--no-password", action="store_true",
                        help="Skip password (key-only auth)")
    flash_parser.add_argument("--wan-ssh", action="store_true",
                        help="Open SSH on WAN port (requires --ssh-key, disables password auth)")
    flash_parser.add_argument("--interface", default=None,
                        help="Ethernet interface (auto-detected if omitted)")
    flash_parser.add_argument("--no-voice", action="store_true", help="Disable voice guidance")
    flash_parser.add_argument("--no-upload", action="store_true",
                        help="Stop after detecting U-Boot (dry run)")
    flash_parser.add_argument("--yes", action="store_true",
                        help="Skip destructive-operation confirmations")
    flash_parser.add_argument("--ip", default=None,
                        help="Router IP override (default: model's default IP) — use for "
                             "devices at non-default addresses, e.g. after a LAN move")
    flash_parser.add_argument("--no-pcap", action="store_true",
                        help="Disable pcap monitoring (polling-only mode, no scapy needed)")
    flash_parser.add_argument("--upload-client", default="curl", choices=["curl", "webkit"],
                        help="Multipart framing for recovery HTTP uploads: curl default, or "
                             "webkit (Chromium-shaped) for recovery servers that mangle "
                             "curl-framed uploads (bench-observed on D-Link COVR recovery)")
    flash_parser.add_argument("--force-uboot", action="store_true",
                        help="Force U-Boot recovery mode even if OpenWrt is detected")
    flash_parser.add_argument("--capture", default=None,
                        help="Save pcap capture to file (auto-degrades if no root)")
    flash_parser.add_argument("--router-mac", default="",
                        help="Router's OpenWrt MAC address (for ICMPv6 detection)")
    flash_parser.add_argument("--uboot-mac", default="",
                        help="Router's U-Boot MAC address (for ARP detection)")
    flash_parser.add_argument("--expect-mac", default="",
                        help="Specimen gate: the exact unit's MAC — required "
                             "when a plain invocation reaches the sysupgrade "
                             "route via a model's first-method fallback "
                             "(operator-driven-only models, e.g. the Pi; "
                             "AGENTS.md specimen rule)")
    flash_parser.add_argument("--silence-timeout", type=int, default=SILENCE_TIMEOUT_DEFAULT,
                        help="Seconds of no packets before silence event")
    flash_parser.add_argument("--serial-port", default=None,
                        help="Serial port for serial-tftp method (e.g. /dev/cu.usbserial-A50285BI). "
                             "Auto-detected if omitted.")
    flash_parser.add_argument("--flash-method", default=None,
                        help="Flash method to use (e.g. recovery-http, dlink-hnap, sysupgrade, mtd-write, zycast, extreme-rdwr-tftp-initramfs). "
                             "Auto-detected if omitted: sysupgrade if OpenWrt is running, "
                             "otherwise the first recovery method in the model JSON.")
    flash_parser.add_argument("--initramfs", default=None,
                        help="Path to OpenWrt initramfs image (for two-stage flash methods like extreme-rdwr-tftp-initramfs)")
    flash_parser.add_argument("--serial-method", default=None,
                        help="Serial flash method variant (e.g. openwrt-flash, stock-restore). "
                             "Selects the serial-tftp-{method} flash_method from model JSON.")
    flash_parser.add_argument("--serial-baud", type=int, default=115200,
                         help="Serial baud rate (default: 115200)")
    flash_parser.add_argument("--serial", default=None,
                         help="Optional serial boot-milestone monitor: tcp://HOST:PORT[,baud] "
                              "(serial bridge, baud ignored) or /dev/path[,baud]. Boot "
                              "milestones (U-Boot banner, kernel start, procd init, login "
                              "prompt) are detected from the serial stream alongside the pcap "
                              "monitor; serial wins conflicts (ground truth). If the stream "
                              "dies mid-flash, a warning is logged and the flow continues "
                              "pcap-only. Inert for the serial-tftp flash method (it owns the "
                              "console). The flash itself is unchanged.")
    flash_parser.add_argument("--tftp-root", default=None,
                        help="TFTP server root directory. Defaults to image directory.")
    flash_parser.add_argument("--isolate-port", default="",
                        help="Switch port to isolate into VLAN before flashing (e.g. lan5). "
                             "Requires running on OpenWrt with port_isolation in model JSON.")
    source_group = flash_parser.add_mutually_exclusive_group()
    source_group.add_argument("--source-image", dest="source_image", action=_StoreTrueIfGiven, default=True,
                        help="Download the vanilla OpenWrt sysupgrade image for the model when "
                             "neither --image nor --request-image is given (default)")
    source_group.add_argument("--no-source-image", dest="source_image", action="store_false",
                        help="Do not download a vanilla OpenWrt image automatically")
    # Set by --source-image itself (see _StoreTrueIfGiven); False otherwise.
    flash_parser.set_defaults(source_image_explicit=False)
    flash_parser.add_argument("--release", default=None,
                        help="OpenWrt release for --source-image (e.g. 25.12.7). Defaults to "
                             "openwrt.release in the model, then the repo default "
                             f"({DEFAULT_RELEASE}). Anything below the minimum supported release "
                             "(25.12.7) is refused; CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1 proceeds "
                             f"with a warning ({DEPRECATION_DOC}).")
    flash_parser.add_argument("--version", default=None, metavar="X.Y.Z",
                        help="With --request-image: ask ASU for this full OpenWrt release "
                             "(e.g. 25.12.7) instead of the model's openwrt.version. Only "
                             "the request's version field changes; announced before any "
                             "request. Refused for a branch track or SNAPSHOT, without "
                             "--request-image, or with --source-image (that path takes --release)")
    flash_parser.add_argument("--image-suffix", default=None,
                        help="Vanilla image flavour for --source-image (e.g. squashfs-sysupgrade.bin, "
                             "squashfs-factory.bin, initramfs-kernel.bin). Defaults to the model's "
                             "openwrt.image_suffix on a recovery flash, and to squashfs-sysupgrade.bin "
                             "on a unit that runs OpenWrt (it is flashed over sysupgrade).")
    flash_parser.add_argument("--suspend-wifi", action="store_true",
                        help="Temporarily disable host WiFi radios during U-Boot recovery to avoid "
                             "subnet collisions with the recovery address (restored afterwards)")

    subparsers.add_parser("list", help="List available device models")


    uc_parser = subparsers.add_parser("list-use-cases",
        help="List available use case presets")
    uc_parser.add_argument("--model-id", default=None,
        help="Show compatibility for a specific model")

    esim_parser = subparsers.add_parser("esim",
        help="DEPRECATED: legacy MBIM eSIM provisioning; use `sim` (docs/NR7101-SIM-MODES.md)")
    esim_sub = esim_parser.add_subparsers(dest="esim_command")
    esim_sub.add_parser("status", help="Current serving cell, signal, band, operator")
    esim_sub.add_parser("profiles", help="List eUICC profiles (requires MBIM mode)")
    esim_prov = esim_sub.add_parser("provision", help="Full provisioning pipeline (interactive)")
    esim_prov.add_argument("--smdp", required=True, help="SM-DP+ host")
    esim_prov.add_argument("--matching-id", required=True, help="eSIM matching ID")
    esim_prov.add_argument("--apn", default="internet", help="APN for the new profile")
    esim_prov.add_argument("--wifi-ssid", default="", help="WiFi SSID for internet during provisioning")
    esim_prov.add_argument("--wifi-password", default="", help="WiFi password")
    esim_switch = esim_sub.add_parser("switch", help="Switch active profile")
    esim_switch.add_argument("iccid", help="ICCID to switch to")


    mgmt_parser = subparsers.add_parser("setup-mgmt-wifi",
        help="Configure management WiFi on a running router")
    mgmt_parser.add_argument("--ip", default=DEFAULT_IP,
        help="Router IP address")
    mgmt_parser.add_argument("--model-id", default=None,
        help="Model ID (for SSH key detection)")

    backup_parser = subparsers.add_parser("backup",
        help="Backup MTD flash partitions from a stock ZyXEL router via SSH")
    backup_parser.add_argument("--model-id", default="zyxel-nr7101",
        help="Model ID (default: zyxel-nr7101)")
    backup_parser.add_argument("--ip", default=DEFAULT_IP,
        help="Router IP address (default: 192.168.1.1)")
    backup_parser.add_argument("--serial", default=None,
        help="Device serial number (printed on unit label). Used to generate stock SSH password.")
    backup_parser.add_argument("--password", default=None,
        help="Stock SSH password (overrides --serial). Use if zyxel_pwgen is unavailable.")
    backup_parser.add_argument("--output-dir", default=None,
        help="Output directory for partition dumps (default: data/backups/<serial>)")
    backup_parser.add_argument("--partitions", default=None,
        help="Comma-separated list of MTD partitions to dump (e.g. '0,1,2'). Default: all partitions.")
    backup_parser.add_argument("--user", default="root",
        help="SSH username (default: root)")

    fp_parser = subparsers.add_parser("fingerprint",
        help="Fingerprint a device to identify its model")
    fp_parser.add_argument("ip", help="IP address of the device to fingerprint")
    fp_parser.add_argument("--timeout", type=float, default=10.0,
        help="Timeout for probes in seconds (default: 10)")
    fp_parser.add_argument("--json", action="store_true", dest="json_output",
        help="Output results as JSON")

    auto_parser = subparsers.add_parser("auto",
        help="Auto-detect connected router and offer to flash it")
    auto_parser.add_argument("--interface", default=None,
        help="Ethernet interface (auto-detected if omitted)")
    auto_parser.add_argument("--passive-timeout", type=int, default=10,
        help="Seconds to listen for passive detection (default: 10)")
    auto_parser.add_argument("--no-menu", action="store_true",
        help="Print detection results and exit (non-interactive)")

    nor_parser = subparsers.add_parser("setup-nor-recovery",
        help="Set up NOR flash as recovery partition on dual-flash devices (e.g. GL.iNet AR300M)")
    nor_parser.add_argument("--model-id", required=True,
        help="Model ID (e.g. glinet_gl-ar300m-nand)")
    nor_parser.add_argument("--i-want-a-brick", action="store_true",
        help="Safety acknowledgment: required to actually flash (not needed with --dry-run)")
    nor_parser.add_argument("--dry-run", action="store_true",
        help="Download and verify only, do not flash anything")
    nor_parser.add_argument("--skip-uboot", action="store_true",
        help="Skip U-Boot upgrade (only flash NOR firmware and set boot_env)")
    nor_parser.add_argument("--ip", default=None,
        help="Router IP address (default: from model JSON openwrt.default_ip)")
    nor_parser.add_argument("--no-voice", action="store_true",
        help="Disable voice guidance")

    cfg_parser = subparsers.add_parser("configure",
        help="Apply config.toml settings to a running OpenWrt router via SSH")
    cfg_parser.add_argument("--port", default=None, type=int,
                            help="SSH port of the target (venue-fed; default: 22 or ssh-config)")
    cfg_parser.add_argument("--ip", default=DEFAULT_IP,
        help="Router IP address (default: 192.168.1.1)")
    cfg_parser.add_argument("--model-id", default=None,
        help="Model ID for capability filtering (auto-detected if omitted)")
    cfg_parser.add_argument("--interface", default=None,
        help="Ethernet interface (needed for LAN IP change; auto-detected if omitted)")
    cfg_parser.add_argument("--ssh-key", default=None,
        help="Path to SSH public key (default: [ssh].key from config.toml)")
    cfg_parser.add_argument("--password", default=None,
        help="Set root password (default: from config.toml)")
    cfg_parser.add_argument("--no-password", action="store_true",
        help="Skip password, key-only auth")
    cfg_parser.add_argument("--wan-ssh", action="store_true",
        help="Open SSH on WAN port")
    cfg_parser.add_argument("--hostname", default=None,
        help="Set router hostname (overrides config.toml [device].hostname)")
    cfg_parser.add_argument("--wifi-disable", action="store_true",
        help="Disable all WiFi radios")
    cfg_parser.add_argument("--sta-ssid", default=None,
        help="Connect the router to this upstream WiFi SSID as a client (STA) and "
             "create the wwan interface. Overrides [network.sta] in config.toml.")
    cfg_parser.add_argument("--sta-key", default=None,
        help="Upstream WiFi passphrase for --sta-ssid")
    cfg_parser.add_argument("--sta-band", default=None,
        choices=["2.4ghz", "5ghz", "5ghz-low", "5ghz-high"],
        help="Band for the STA connection (default: [network.sta].band or 2.4ghz)")
    cfg_parser.add_argument("--sta-encryption", default=None,
        choices=["psk2", "psk3", "sae", "none"],
        help="STA encryption (default: [network.sta].encryption or psk2)")
    cfg_parser.add_argument("--verify", action="store_true",
        help="After applying config, reboot and verify persistence")
    cfg_parser.add_argument("--lan-ip-mode", default=None,
        choices=["static", "mac-hash", "keep"],
        help="LAN IP mode: 'static' (use [network] lan_ip), 'mac-hash' (derive from MAC), "
             "or 'keep' (leave the LAN IP untouched)")
    cfg_parser.add_argument("--hostname-pattern", default=None,
        choices=["static", "model_mac", "model_seq"],
        help="Hostname pattern: 'static', 'model_mac' (e.g. lyra_aabbcc), 'model_seq'")
    cfg_parser.add_argument("--serial", default=None,
        help="Device serial number (e.g. from sticker) for hostname and inventory")
    cfg_parser.add_argument("--dry-run", action="store_true",
        help="Print commands without executing")
    cfg_parser.add_argument("--transport", default="ssh",
        choices=["ssh", "ubus"],
        help="Transport: 'ssh' (default) or 'ubus' (HTTP JSON-RPC)")
    cfg_parser.add_argument("--ubus-user", default="root",
        help="ubus username (default: root)")
    cfg_parser.add_argument("--ubus-password", default="",
        help="ubus password")

    profile_parser = subparsers.add_parser("profile",
        help="Inspect operator profile (config.toml) plans")
    profile_sub = profile_parser.add_subparsers(dest="profile_command")
    plan_parser = profile_sub.add_parser("plan",
        help="Show what would be applied (ASU + post-install)")
    plan_parser.add_argument("--model-id", default=None,
        help="Model ID for capability filtering")
    profile_parser.set_defaults(profile_command="plan")

    reset_parser = subparsers.add_parser("reset",
        help="Factory reset an OpenWrt router (SSH firstboot or failsafe mode)")
    reset_parser.add_argument("--ip", default=DEFAULT_IP,
        help="Router IP address (default: 192.168.1.1)")
    reset_parser.add_argument("--interface", default=None,
        help="Ethernet interface for failsafe monitoring (auto-detected if omitted)")
    reset_parser.add_argument("--ssh-key", default=None,
        help="Path to SSH private key")
    reset_parser.add_argument("--no-voice", action="store_true",
        help="Disable voice guidance")
    reset_parser.add_argument("--dry-run", action="store_true",
        help="Show what would be done without executing")
    reset_parser.add_argument("--model-id", default=None,
        help="Model ID (for reference/documentation)")

    probe_parser = subparsers.add_parser("probe",
        help="Probe an interface for connected routers")
    probe_parser.add_argument("--interface", default=None,
        help="Ethernet interface (auto-detected if omitted)")
    probe_parser.add_argument("--timeout", type=float, default=3.0,
        help="Per-target timeout in seconds (default: 3)")
    probe_parser.add_argument("--json", action="store_true", dest="json_output",
        help="Output results as JSON")
    probe_parser.add_argument("--quiet", action="store_true",
        help="Only print responding IPs")

    watch_parser = subparsers.add_parser("watch",
        help="Scan for routers in recovery/flashable state and prompt to flash")
    watch_parser.add_argument("--interface", default=None,
        help="Ethernet interface (auto-detected if omitted)")
    watch_parser.add_argument("--interval", type=float, default=5.0,
        help="Seconds between scan rounds (default: 5)")
    watch_parser.add_argument("--timeout", type=float, default=2.0,
        help="Per-target probe timeout in seconds (default: 2)")
    watch_parser.add_argument("--model-id", default=None,
        help="Flash this model ID instead of the auto-detected match")
    watch_parser.add_argument("--image", default=None,
        help="Flash this image instead of requesting an ASU build")
    watch_parser.add_argument("--no-upload", action="store_true",
        help="Dry run: detect and prompt but never upload")
    watch_parser.add_argument("--loop", action="store_true",
        help="Keep watching after a flash instead of exiting")
    watch_parser.add_argument("--yes", action="store_true",
        help="Flash without confirmation prompt")

    # Host-only module, stripped from the router ipk (scripts/build_ipk.sh):
    # flows are generated and run from the host against a unit, and scripts/flows/
    # is not shipped. Register the subcommand only where conwrt.cmd_flow is present.
    import importlib.util
    if importlib.util.find_spec("conwrt.cmd_flow") is not None:
        flow_parser = subparsers.add_parser("flow",
            help="Deploy or generate a composite flow (e.g. net4sats)")
        flow_sub = flow_parser.add_subparsers(dest="flow_command")
        flow_sub.add_parser("list", help="List available flows")
        for _verb, _help in (("script", "Print a runnable shell script"),
                             ("instructions", "Print Markdown instructions"),
                             ("run", "Execute the flow against an already-flashed router at --ip")):
            _p = flow_sub.add_parser(_verb, help=_help)
            _p.add_argument("--flow", required=True, help="Flow name (e.g. net4sats)")
            _p.add_argument("--model-id", required=True, help="Model ID (e.g. dlink-covr-x1860-a1)")
            _p.add_argument("--version", default=None, help="OpenWrt version override (default: model's)")
            _p.add_argument("--ip", default=DEFAULT_IP, help="Router IP (for 'run')")
            _p.add_argument("--set", dest="overrides", action="append", default=[],
                            metavar="KEY=VALUE",
                            help="Flow param, repeatable (e.g. --set upstream_ssid=home)")
            _p.add_argument("--set-password", dest="set_password", action="store_true",
                            help="Kept for compatibility: the root password step is the default "
                                 "since 2026-12-06 (a flow never leaves a blank root password behind). "
                                 "To force a NEW random password use --addon random-password")
            _p.add_argument("--no-password", dest="no_password", action="store_true",
                            help="Leave out the default root password step: the router keeps "
                                 "whatever root password it has (possibly blank)")
            _p.add_argument("--addon", dest="addon", action="append", default=[],
                            metavar="NAME",
                            help="Stack an add-on, repeatable: random-password, set-password, hostname, wan-ssh")
        flow_parser.set_defaults(flow_command="list")

    mig_parser = subparsers.add_parser("lan-migrate",
        help="Re-IP a running router's LAN to the model's lan_subnet (idempotent, self-verifying, auto-rollback)")
    mig_parser.add_argument("--model-id", required=True,
                        help="Model ID whose lan_subnet is the target (e.g. dlink-covr-x1860-a1)")
    mig_parser.add_argument("--ip", default=DEFAULT_IP,
                        help="Router's current LAN IP (default 192.168.1.1)")
    mig_parser.add_argument("--interface", default=None,
                        help="Host ethernet interface (auto-detected if omitted)")
    mig_parser.add_argument("--rollback-secs", type=int, default=60,
                         help="Seconds before the router auto-reverts if the new IP doesn't verify (default 60)")
    mig_parser.add_argument("--version", default=None, metavar="X.Y.Z",
                        help="OpenWrt release the unit runs, in place of the model's openwrt.version. A species "
                             "still qualified below the minimum supported release (25.12.7) is refused without "
                             "this; name the release the unit runs (e.g. 25.12.7) to migrate it")

    doctor_parser = subparsers.add_parser("bench-doctor",
        help="Validate the optional labgrid bench stack (read-only; ABSENT=healthy standalone)")
    add_doctor_arguments(doctor_parser)

    rp_parser = subparsers.add_parser("recovery-probe",
        help="Classify what answers at a recovery IP (arms client alias, learns MAC)")
    rp_parser.add_argument("--recovery-ip", default="192.168.0.1")
    rp_parser.add_argument("--interface", default=None)
    rp_parser.add_argument("--client-ip", default="192.168.0.10")
    rp_parser.add_argument("--json", dest="json_out", action="store_true")

    bw_parser = subparsers.add_parser("boot-watch",
        help="Watch an interface for device boot signatures (packets + carrier + ping)")
    bw_parser.add_argument("--interface", required=True)
    bw_parser.add_argument("--exclude-mac", action="append", default=[])
    bw_parser.add_argument("--watch-ip", action="append", default=[])
    bw_parser.add_argument("--duration", type=int, default=300)
    bw_parser.add_argument("--poll-interval", type=float, default=2.0)
    bw_parser.add_argument("--max-packets", type=int, default=2000)

    sim_modes.add_parser(subparsers)

    from conwrt import adopt as adopt_mod
    from conwrt import bootlisten as listen_mod
    from conwrt import v6door as v6door_mod
    adopt_mod.add_parser(subparsers)
    v6door_mod.add_parser(subparsers)
    listen_parser = subparsers.add_parser(
        "listen", help="classify a boot capture into a recovery verdict (#323)")
    listen_parser.add_argument("--pcap-text", help="saved tcpdump -ne transcript")
    listen_parser.add_argument("--iface", help="capture live on this interface")
    listen_parser.add_argument("--seconds", type=int, default=60)
    listen_parser.add_argument("--beacon-port", type=int, action="append", default=[],
                               help="vendor fallback beacon port (repeatable)")
    listen_parser.add_argument("--exclude-mac", action="append", default=[],
                               help="ignore frames from this MAC (own fixture/probes)")
    listen_parser.add_argument("--json", action="store_true")
    listen_parser.set_defaults(func=listen_mod.cmd_listen)

    from conwrt import discover as discover_mod
    discover_parser = subparsers.add_parser(
        "discover", help="dark-unit discovery ladder (#323): control -> v6 -> v4 -> banners")
    discover_parser.add_argument("mode", choices=("plan", "run"), nargs="?", default="plan",
                                 help="plan prints the ladder (hardware-safe); run executes via the probe host")
    discover_parser.add_argument("--mac", required=True, help="source MAC observed in any frame")
    discover_parser.add_argument("--iface", required=True, help="on-link iface on the probe host")
    discover_parser.add_argument("--probe-host", help="SSH alias of an on-link probe host (required for run)")
    discover_parser.add_argument("--control-ip", required=True, help="known-good host for the positive control")
    discover_parser.add_argument("--probe-subnets", default="", help="comma list of probe-host subnets")
    discover_parser.add_argument("--inventory", default="", help="inventory.jsonl for v4 archaeology")
    discover_parser.add_argument("--json", default="", help="write ladder+results as JSON")
    discover_parser.set_defaults(func=discover_mod.cmd_discover)

    from conwrt import seat as seat_mod
    seat_mod.add_parser(subparsers)

    from conwrt import initramfs_bake as bake_mod
    bake_parser = subparsers.add_parser(
        "initramfs-bake", help="emit the profile-baked overlay for a zycast stage-1 boot (#784)")
    bake_parser.add_argument("--model-id", required=True, help="registry model id")
    bake_parser.add_argument("--out", default="initramfs-overlay")
    bake_parser.add_argument("--ssh-key", default=None)
    bake_parser.add_argument("--hostname", default="")
    bake_parser.add_argument("--lan-ip", default="")
    bake_parser.add_argument("--self-install", default="", metavar="URL",
                             help="bake the #910 self-installer: stage-1 fetches URL "
                                  "and runs sysupgrade -n on it autonomously")
    bake_parser.add_argument("--self-install-sha256", default="", metavar="SHA",
                             help="the pinned sha256 of the self-install image (the "
                                  "safety contract — required with --self-install)")
    bake_parser.set_defaults(func=bake_mod.cmd_initramfs_bake)

    from conwrt import initramfs_splice as splice_mod
    splice_parser = subparsers.add_parser(
        "initramfs-splice",
        help="bake an overlay INTO a stock initramfs image without a toolchain (#910 2a)")
    splice_parser.add_argument("--stock", required=True,
                               help="the known-good stock initramfs-recovery image")
    splice_parser.add_argument("--overlay", required=True,
                               help="initramfs-bake output directory (its files/ tree), or a files/ tree itself")
    splice_parser.add_argument("--out", required=True, help="output image path (written only on success)")
    splice_parser.add_argument("--sdk-host-tools", default=None,
                               help="the OpenWrt SDK's staging_dir/host/bin (needs the LZMA SDK `lzma`); "
                                    "default: $CONWRT_SDK_HOST_TOOLS")
    splice_parser.add_argument("--expect-stock-sha256", default="",
                               help="refuse unless --stock has this sha256 (the proven-artifact pin)")
    splice_parser.set_defaults(func=splice_mod.cmd_initramfs_splice)

    from conwrt import esim_preflight as esim_pf_mod
    esim_pf_parser = subparsers.add_parser(
        "esim-preflight",
        help="the stage-gated checklist driver: flash -> configure -> eSIM (#835)")
    esim_pf_parser.add_argument("--stage", required=True,
                              choices=["flash", "configure", "esim"])
    esim_pf_parser.add_argument("--image", default=None)
    esim_pf_parser.add_argument("--expect-model", default="7101")
    esim_pf_parser.add_argument("--specimen-mac", default=None)
    esim_pf_parser.add_argument("--staging-iface", default="enp2s0.999")
    esim_pf_parser.add_argument("--poe-verified", action="store_true")
    esim_pf_parser.add_argument("--unit", default=None)
    esim_pf_parser.add_argument("--preset", default=None)
    esim_pf_parser.add_argument("--card-diff-path", default=None)
    esim_pf_parser.add_argument("--modem-stable", action="store_true")
    esim_pf_parser.add_argument("--activation-code", default=None)
    esim_pf_parser.add_argument("--json", action="store_true")
    esim_pf_parser.set_defaults(func=esim_pf_mod.cmd_esim_preflight)

    from conwrt import cmd_esim_bundle as esim_bundle_mod
    esim_bundle_parser = subparsers.add_parser(
        "esim-bundle",
        help="verify + side-load the eSIM toolchain onto a no-internet router (#856)")
    esim_bundle_parser.add_argument("--artifact", required=True,
                                    help="path to the lpac-openwrt bundle tarball")
    esim_bundle_parser.add_argument("--verify-only", action="store_true",
                                    help="verify the artifact, print the manifest, exit")
    esim_bundle_parser.add_argument("--push", default=None, metavar="IP",
                                    help="side-load onto the router at IP (scp -O + tar)")
    esim_bundle_parser.set_defaults(func=esim_bundle_mod.cmd_esim_bundle)

    # Host-side only: the ipk ships the CLI without the esim package, and its
    # extracted CLI must still build a parser (tests/test_build_ipk.py).
    try:
        from esim import card_writer as card_writer_mod
    except ImportError:
        card_writer_mod = None
    if card_writer_mod is not None:
        card_writer_mod.add_cli(subparsers)

    from conwrt import cmd_overlay as overlay_mod
    overlay_parser = subparsers.add_parser(
        "overlay",
        help="build the post-flash identity overlay tarball for sysupgrade -f (#828)")
    overlay_parser.add_argument("--out", default=None, metavar="PATH",
                                help="write the tarball to PATH (default: mkstemp, printed)")
    overlay_parser.add_argument("--lan-ip", default=None, metavar="IP",
                                help="pin the first-boot LAN IPv4 (flag > config)")
    overlay_parser.add_argument("--authorized-keys", default=None, metavar="KEY_OR_PATH",
                                help="public key text or path to a .pub file")
    overlay_parser.add_argument("--keep-dhcp", action="store_true",
                                help="do NOT suppress LAN DHCP/RA (isolated-bay tests only)")
    overlay_parser.add_argument("--print-command", action="store_true",
                                help="also print the scp+sysupgrade lines to paste")
    overlay_parser.set_defaults(func=overlay_mod.cmd_overlay)

    # Backend-neutral multi-WAN integration (host-side and router-side).
    from multiwan.cli import add_parser as add_multiwan_parser
    add_multiwan_parser(subparsers)

    # Host-only module, stripped from the router ipk (scripts/build_ipk.sh):
    # the parser must still build where it is absent.
    try:
        from conwrt import asu_preview as asu_preview_mod
    except ImportError:
        asu_preview_mod = None
    if asu_preview_mod is not None:
        asu_preview_mod.add_parser(subparsers)

    # Host-only module, stripped from the router ipk (scripts/build_ipk.sh)
    # with conwrt/kms.py, its library: the fleet key service is asked from
    # where its client key is, never from a unit. The parser must still
    # build where they are absent.
    try:
        from conwrt import cmd_fleet_derive as fleet_derive_mod
    except ImportError:
        fleet_derive_mod = None
    if fleet_derive_mod is not None:
        fleet_derive_mod.add_parser(subparsers)

    return parser
