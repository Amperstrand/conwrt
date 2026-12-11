#!/usr/bin/env python3
"""initramfs-bake — emit the profile-baked image overlay for a zycast
stage-1 boot (#784, cut 1: the offline slice).

Today's zycast'd stage-1 boot is a stock 192.168.1.1 + armed DHCP —
the rogue window the model JSONs warn about. This driver produces the
image-side overlay that closes it: the SAME profile pipeline the ASU
flow uses (`build_plan` → `asu_defaults_script`, subshell-isolated
blocks with `|| exit 1` retry semantics) laid out in the OpenWrt
`FILES=` convention:

    <out>/files/etc/uci-defaults/99-conwrt-identity   # the fragment
    <out>/README-build.md                             # the SDK recipe

The SDK/full build itself stays a bench lane (disk + acceptance
gated); everything this driver emits is verified offline. uci-defaults
re-run on every ramdisk boot, so each stage-1 boot carries the
identity — persistence is irrelevant at this stage (#784 §1e).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(0, str(REPO_ROOT / "scripts"))

from config import load_config  # noqa: E402
from model_loader import resolve_model_any  # noqa: E402
from profile.builder import build_plan  # noqa: E402
from profile.overlay import _validate_lan_ip  # noqa: E402


def bake(model_id: str, out_dir: Path, *, ssh_key_path: str | None = None,
         hostname: str = "", lan_ip: str = "",
         self_install_url: str = "", self_install_sha256: str = "") -> Path:
    """Write the overlay tree; returns the files/ root."""
    model = resolve_model_any(model_id)
    if model is None:
        raise ValueError(
            f"unknown model '{model_id}': no models/*.json matches it as "
            "model id, underscored id, or openwrt.profile")

    cfg = load_config()
    if lan_ip:
        # The builder only emits the static-LAN block when cfg.lan_ip is set
        # BEFORE build_plan runs — mutating cfg after the call was a no-op
        # (found 2026-11-25: --lan-ip was silently dropped from the fragment).
        _validate_lan_ip(lan_ip)
        cfg.lan_ip = lan_ip
        cfg.lan_ip_mode = "static"
    plan = build_plan(
        cfg,
        mode="asu_build",
        model_capabilities=model.get("capabilities", []),
        ssh_key_path=ssh_key_path,
        wan_ssh=False,
        tofb=False,
        disable_dhcp=True,   # the rogue-DHCP discipline — always off in stage 1
        hostname=hostname,
        lan_ip_mode="static" if lan_ip else "",
    )

    fragment = plan.asu_defaults_script()
    if not fragment:
        raise ValueError(
            "profile pipeline produced an empty identity fragment — "
            "refusing to bake a no-op overlay (the stage would boot "
            "indistinguishable from stock)")

    files_root = out_dir / "files" / "etc" / "uci-defaults"
    files_root.mkdir(parents=True, exist_ok=True)
    (files_root / "99-conwrt-identity").write_text(fragment + "\n")

    if self_install_url:
        if not self_install_sha256:
            raise ValueError(
                "--self-install needs --self-install-sha256: the pin is the "
                "entire safety contract (an unpinned installer would flash "
                "whatever the server serves)")
        _emit_self_install(out_dir, self_install_url, self_install_sha256)

    (out_dir / "README-build.md").write_text(_build_recipe(model, lan_ip))
    return out_dir / "files"


def _emit_self_install(out_dir: Path, url: str, sha256: str) -> None:
    """Emit the #910 self-installer init script (post-network, one-shot).

    Not a uci-default: the installer must wait for the network and act
    AFTER it — uci-defaults run in preinit and would block boot. The
    init.d shape (START=99) plus the enable symlink makes it fire once
    per ramdisk boot, after the network, with the marker guarding
    re-entry within a boot."""
    import re
    tpl = Path(__file__).parent / "templates" / "self-install.initd"
    body = tpl.read_text()
    for placeholder, value in (("__SELF_URL__", url), ("__SELF_SHA256__", sha256)):
        # the values are operator-supplied constants, not shell metarisk:
        # validate shape so a crafted value cannot escape the double quotes
        if not re.fullmatch(r"[A-Za-z0-9:/._?=&-]+", value):
            raise ValueError(
                f"self-install value not a safe literal: {value!r}")
        body = body.replace(placeholder, value)
    initd = out_dir / "files" / "etc" / "init.d" / "conwrt-self-install"
    initd.parent.mkdir(parents=True, exist_ok=True)
    initd.write_text(body)
    initd.chmod(0o755)
    rc = out_dir / "files" / "etc" / "rc.d" / "S99conwrt-self-install"
    rc.parent.mkdir(parents=True, exist_ok=True)
    rc.symlink_to("../init.d/conwrt-self-install")


def _build_recipe(model: dict, lan_ip: str) -> str:
    target = model.get("openwrt", {}).get("target", "<target/subtarget>")
    profile = model.get("openwrt", {}).get("profile", "<profile>")
    vendor = model.get("vendor", model.get("id", "?"))
    return f"""# Profile-baked initramfs build recipe ({vendor}, {profile})

Generated by `conwrt initramfs-bake` (#784 cut 1). The overlay in
`files/` carries the stage-1 identity (LAN IP, DHCP triple off, SSH
key, hostname) as an uci-defaults script — re-run on EVERY ramdisk
boot, so persistence is irrelevant at this stage.

## Build (SDK lane — bench-gated)

1. Set up the OpenWrt SDK for `{target}` (bench precedent: the NR7101
   WWAN-D SDK build notes).
2. Copy the overlay into the build tree:
       cp -r files/* <sdk>/files/
3. Build the initramfs image for the profile:
       make image PROFILE={profile} FILES=<sdk>/files/
4. The emitted initramfs is the zycast payload (same image class;
   Z-Loader acceptance needs the same discipline as #782 — bench).

## Why not imagebuilder

The imagebuilder cannot emit initramfs for this target (verified on
25.12.6 {target}: no initramfs in profiles.json) — the SDK/full-build
lane is the only path (docs/zycast.md §1e).

## Verification (offline)

- The fragment is the profile pipeline's own output
  (`asu_defaults_script`): subshell-isolated blocks, `|| exit 1`
  retry semantics — a failed block keeps the file for the next boot
  instead of consuming a half-applied one (#229).
- `conwrt initramfs-bake` refuses an EMPTY fragment rather than
  baking a no-op overlay.
{f"- Stage-1 LAN address: {lan_ip}" if lan_ip else ""}
"""


def cmd_initramfs_bake(args: argparse.Namespace) -> int:
    try:
        files_root = bake(
            args.model_id, Path(args.out),
            ssh_key_path=args.ssh_key, hostname=args.hostname,
            lan_ip=args.lan_ip,
            self_install_url=args.self_install,
            self_install_sha256=args.self_install_sha256)
    except ValueError as exc:
        print(f"initramfs-bake: {exc}", file=sys.stderr)
        return 1
    print(str(files_root))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="conwrt initramfs-bake",
        description="emit the profile-baked image overlay for a zycast "
                    "stage-1 boot (#784 cut 1 — offline slice)")
    p.add_argument("--model-id", required=True, help="registry model id")
    p.add_argument("--out", default="initramfs-overlay",
                   help="output directory (default: ./initramfs-overlay)")
    p.add_argument("--ssh-key", default=None,
                   help="public key path to bake (default: config)")
    p.add_argument("--hostname", default="", help="stage-1 hostname")
    p.add_argument("--lan-ip", default="",
                   help="static stage-1 LAN IP (default: profile config)")
    p.add_argument("--self-install", default="", metavar="URL",
                   help="bake the #910 self-installer: stage-1 fetches URL "
                        "and runs sysupgrade -n on it autonomously")
    p.add_argument("--self-install-sha256", default="", metavar="SHA",
                   help="the pinned sha256 of the self-install image (the "
                        "safety contract — required with --self-install)")
    return p


def main(argv: list[str] | None = None) -> int:
    return cmd_initramfs_bake(build_parser().parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
