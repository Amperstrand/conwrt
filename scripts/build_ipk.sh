#!/bin/sh
# build_ipk.sh — Build architecture-independent conwrt ipk for OpenWrt
#
# Produces: conwrt_VERSION_all.ipk (e.g. conwrt_0.1.0-alpha.127+8ec5342_all.ipk)
#
# Usage:
#   ./scripts/build_ipk.sh [--output DIR]
#
# Requires: tar, ar (GNU ar or macOS ar), git, python3
# No OpenWrt SDK needed — pure Python, arch-independent.
#
# What ships: the RUNTIME_TOP_SCRIPTS allowlist, the conwrt/ package (minus
# its host-only modules), flash/ profile/ use_cases/ lib/ multiwan/, and a
# PROJECTION of each models/*.json — exactly the keys a shipped reader names
# (keep-list: scripts/ipk_projection.py). What does not: every other
# scripts/*.py, schemas/, recipes/, and the models' operator-side tables
# (transitions, tested_hardware, bench_observations, warnings, prose).
# The 600 KB ceiling in tests/test_build_ipk.py is a shipping guard: it
# fails when host-only code rides into the package, and it is met by
# shipping less, never by raising it.
#
set -e
umask 022

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUTPUT_DIR="${1:-}"

# ── Version from git ─────────────────────────────────────────────────
if [ -e "$ROOT/.git" ]; then
    COMMIT_HEIGHT="$(git -C "$ROOT" rev-list --count HEAD)"
    SHORT_HASH="$(git -C "$ROOT" rev-parse --short HEAD)"
    VERSION="0.0.0-alpha.${COMMIT_HEIGHT}+${SHORT_HASH}"
else
    VERSION="0.0.0-alpha.0+unknown"
fi

# Parse --output flag
while [ $# -gt 0 ]; do
    case "$1" in
        --output) OUTPUT_DIR="$2"; shift 2 ;;
        *) shift ;;
    esac
done

: "${OUTPUT_DIR:=$ROOT/dist}"

PKG_NAME="conwrt"
PKG_VERSION="$VERSION"
IPK_FILENAME="${PKG_NAME}_${PKG_VERSION}_all.ipk"

echo "==> Building ${IPK_FILENAME}"

# ── Staging directory ────────────────────────────────────────────────
STAGING="$(mktemp -d)"
trap 'rm -rf "$STAGING"' EXIT

DATA_DIR="$STAGING/data"
CTRL_DIR="$STAGING/control"

mkdir -p "$DATA_DIR/usr/share/conwrt"
mkdir -p "$DATA_DIR/usr/bin"
mkdir -p "$DATA_DIR/etc/conwrt/models"
mkdir -p "$CTRL_DIR"

# ── Install Python files ─────────────────────────────────────────────
# Explicit allowlist of top-level scripts/*.py shipped to routers (#1038, #1023).
# Default is NOT shipped: new host-only tools stay off routers unless added here.
# Keep sorted; tests/test_build_ipk.py parses this list and enforces the import
# closure (static imports + importlib.import_module) of shipped packages.
#
# Why each module ships:
#   auto_detect.py         — conwrt/cmd_detect.py (pulls lldp, model_match,
#                            platform_utils, probe_utils, router_classify, router_display)
#   bench_consistency.py   — bench_doctor.py (imported unconditionally by conwrt/cli.py)
#   bench_discover.py      — conwrt/discover.py (imported unconditionally by conwrt/cli.py)
#   bench_doctor.py        — conwrt/cli.py top-level import and conwrt/__init__.py
#   config.py              — conwrt/*, profile/*, firmware-manager.py, bench_doctor.py
#   conwrt.py              — 155B shim referenced by conwrt/cmd_watch.py and router_display.py
#   firmware-manager.py    — importlib.import_module("firmware-manager") in conwrt/firmware.py
#   fleet_secrets.py       — use_cases/fleet_identity.py
#   inventory.py           — conwrt/device_inventory.py, conwrt/postflash.py
#   lldp.py                — auto_detect.py, model_match.py
#   mac_hash.py            — conwrt/postflash.py, fleet_secrets.py
#   model_loader.py        — conwrt/*, flash/*, profile/*, firmware-manager.py, ...
#   model_match.py         — conwrt/cmd_watch.py, auto_detect.py, router_classify/display
#   nostr_fetch.py         — use_cases/tollgate.py
#   oui.py                 — router-probe.py
#   platform_utils.py      — conwrt/*, flash/*, auto_detect.py, probe_utils.py
#   probe_utils.py         — auto_detect.py, router-probe.py
#   router-fingerprint.py  — importlib.import_module("router-fingerprint") in conwrt/*
#   router-probe.py        — importlib.import_module("router-probe") in conwrt/cmd_probe.py
#   router_classify.py     — auto_detect.py
#   router_display.py      — auto_detect.py
#   rust_migration.py      — conwrt/cmd_info.py, router-probe.py
#   serial_transport.py    — flash/serial_monitor.py (and tolerant in conwrt/*)
#   shell_safe.py          — profile/*, use_cases/*
#   ssh_utils.py           — conwrt/*, flash/*, profile/*, use_cases/*, auto_detect.py, ...
#   sticker_creds.py       — conwrt/postflash.py
#   tftp-server.py         — subprocess in conwrt/infrastructure.py (TFTPServerManager)
#   transitions_table.py   — flash/device_profile.py (backup_required, read from the model's
#                            transition table: the row's envelope carrying partition-backup)
#   ubus_utils.py          — profile/apply.py
#   zycast.py              — conwrt/handlers_zycast.py
RUNTIME_TOP_SCRIPTS="
auto_detect.py
bench_consistency.py
bench_discover.py
bench_doctor.py
config.py
conwrt.py
firmware-manager.py
fleet_secrets.py
inventory.py
lldp.py
mac_hash.py
model_loader.py
model_match.py
nostr_fetch.py
oui.py
platform_utils.py
probe_utils.py
router-fingerprint.py
router-probe.py
router_classify.py
router_display.py
rust_migration.py
serial_transport.py
shell_safe.py
ssh_utils.py
sticker_creds.py
tftp-server.py
transitions_table.py
ubus_utils.py
zycast.py
"

for f in $RUNTIME_TOP_SCRIPTS; do
    if [ ! -f "$SCRIPT_DIR/$f" ]; then
        echo "ERROR: allowlisted runtime script missing: $SCRIPT_DIR/$f" >&2
        exit 1
    fi
    cp "$SCRIPT_DIR/$f" "$DATA_DIR/usr/share/conwrt/$f"
done

# conwrt package (scripts/conwrt/ → /usr/share/conwrt/conwrt/)
if [ -d "$SCRIPT_DIR/conwrt" ]; then
    mkdir -p "$DATA_DIR/usr/share/conwrt/conwrt"
    for f in "$SCRIPT_DIR/conwrt"/*.py; do
        [ -f "$f" ] && cp "$f" "$DATA_DIR/usr/share/conwrt/conwrt/"
    done
fi

# Sub-packages
for pkg in flash profile use_cases lib multiwan; do
    if [ -d "$SCRIPT_DIR/$pkg" ]; then
        mkdir -p "$DATA_DIR/usr/share/conwrt/$pkg"
        for f in "$SCRIPT_DIR/$pkg"/*.py; do
            [ -f "$f" ] && cp "$f" "$DATA_DIR/usr/share/conwrt/$pkg/"
        done
    fi
done

# Model definitions — a PROJECTION, not the file. Each models/<id>.json ships
# with exactly the keys a shipped reader names; the keep-list (a reader named
# per key) is KEEP in scripts/ipk_projection.py, a build-time tool that does
# not ship. The source files also carry the operator-side tables every model
# has since #1463 (transitions, tested_hardware, bench_observations, warnings,
# prose notes) that nothing in the package reads. Kept keys keep their order
# (device code takes the first flash method), and the same file always
# projects to the same bytes.
if [ -d "$ROOT/models" ]; then
    python3 "$SCRIPT_DIR/ipk_projection.py" --models-dir "$ROOT/models" --out "$DATA_DIR/etc/conwrt/models"
fi

# openwrt-requirements.txt (for reference)
if [ -f "$SCRIPT_DIR/openwrt-requirements.txt" ]; then
    cp "$SCRIPT_DIR/openwrt-requirements.txt" "$DATA_DIR/usr/share/conwrt/"
fi

# ── Wrapper script ───────────────────────────────────────────────────
cat > "$DATA_DIR/usr/bin/conwrt" << 'WRAPPER'
#!/bin/sh
exec python3 -m conwrt "$@"
WRAPPER
chmod 755 "$DATA_DIR/usr/bin/conwrt"

# ── Strip host-only package modules ──────────────────────────────────
# Top-level scripts/*.py are opt-in via RUNTIME_TOP_SCRIPTS above.
# conwrt/ package modules that are host-only:
# - asu_preview.py previews an ASU request for the operator's workstation;
# - cmd_flow.py generates and runs host-side deployment flows against a unit
#   (scripts/flows/ is not shipped);
# - kms.py is the client of the fleet key service and cmd_fleet_derive.py its
#   command: the service is asked over ssh from where its client key is — the
#   operator's host — never from a unit (a plan that carries a
#   secret://kms/<id>/<purpose> reference is refused there, by name).
# cli.py registers asu-preview, flow and fleet-derive tolerantly, so the
# router CLI builds without them; postflash.py looks kms up by name for the
# same reason.
rm -f "$DATA_DIR/usr/share/conwrt/conwrt/asu_preview.py" \
      "$DATA_DIR/usr/share/conwrt/conwrt/cmd_flow.py" \
      "$DATA_DIR/usr/share/conwrt/conwrt/kms.py" \
      "$DATA_DIR/usr/share/conwrt/conwrt/cmd_fleet_derive.py"

# ── Control file ─────────────────────────────────────────────────────
# opkg dependencies — matches openwrt-requirements.txt
DEPENDS="python3-base, python3-light, python3-codecs, python3-ctypes, python3-email, python3-fcntl, python3-json, python3-logging, python3-openssl, python3-struct, python3-urllib, curl"

# Deterministic Installed-Size in KiB from exact file byte totals (unlike
# du -sk, independent of filesystem block size or directory allocation).
INSTALLED_BYTES="$(find "$DATA_DIR" -type f -exec cat {} + | wc -c | tr -d ' ')"
INSTALLED_SIZE=$(( (INSTALLED_BYTES + 1023) / 1024 ))

cat > "$CTRL_DIR/control" << EOF
Package: ${PKG_NAME}
Version: ${PKG_VERSION}
Depends: ${DEPENDS}
Source: https://github.com/Amperstrand/conwrt
Section: net
Priority: optional
Architecture: all
Installed-Size: ${INSTALLED_SIZE}
Maintainer: Amperstrand <conwrt@amperstrand.no>
Description: OpenWrt router flashing, profiling, and device discovery.
 Runs on macOS and OpenWrt. Pure Python, no native compilation.
 Models in /etc/conwrt/models/ define supported devices.
EOF

# ── Post-install script ──────────────────────────────────────────────
cat > "$CTRL_DIR/postinst" << 'POSTINST'
#!/bin/sh
# Ensure wrapper is executable
[ -x /usr/bin/conwrt ] && chmod 755 /usr/bin/conwrt
# Ensure model files are readable
chmod -R a+rX /etc/conwrt/models/ 2>/dev/null
POSTINST
chmod 755 "$CTRL_DIR/postinst"

# ── Build ipk ────────────────────────────────────────────────────────
# Normalize permissions so umask differences do not perturb tar headers.
chmod 755 "$DATA_DIR" "$CTRL_DIR"
chmod -R a+rX,go-w "$DATA_DIR" "$CTRL_DIR"

USE_GNU_TAR=0
if tar --version 2>/dev/null | grep -q 'GNU tar'; then
    USE_GNU_TAR=1
fi

tar_dir() {
    if [ "$USE_GNU_TAR" -eq 1 ]; then
        LC_ALL=C tar --format=gnu --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - -C "$1" .
    else
        LC_ALL=C tar -cf - -C "$1" .
    fi
}

AR_FLAGS="rcs"
if ar --version 2>/dev/null | grep -q 'GNU ar'; then
    AR_FLAGS="rcD"
fi

echo "2.0" > "$STAGING/debian-binary"

# control.tar.gz
(cd "$STAGING" && tar_dir "$CTRL_DIR" | gzip -9n > control.tar.gz)

# data.tar.gz
(cd "$STAGING" && tar_dir "$DATA_DIR" | gzip -9n > data.tar.gz)

# Assemble ipk (ar archive)
IPK_PATH="$OUTPUT_DIR/$IPK_FILENAME"
mkdir -p "$OUTPUT_DIR"
IPK_ABS="$(cd "$OUTPUT_DIR" && pwd)/$IPK_FILENAME"
rm -f "$IPK_ABS"
(cd "$STAGING" && ar "$AR_FLAGS" "$IPK_ABS" debian-binary control.tar.gz data.tar.gz)

# ── Summary ──────────────────────────────────────────────────────────
SIZE_BYTES="$(wc -c < "$IPK_PATH" | tr -d ' ')"
SIZE=$(( (SIZE_BYTES + 1023) / 1024 ))
FILE_COUNT=$(find "$DATA_DIR" -type f | wc -l | tr -d ' ')
echo ""
echo "==> Built: $IPK_PATH"
echo "    Version: $PKG_VERSION"
echo "    Size:    ${SIZE}KB"
echo "    Files:   $FILE_COUNT"
echo ""
echo "Install on OpenWrt:"
echo "  scp -O $IPK_PATH root@<router>:/tmp/"
echo "  ssh root@<router> 'opkg install /tmp/${IPK_FILENAME}'"
echo ""
echo "Or from GitHub Release:"
echo "  curl -L <release-url> -o /tmp/conwrt.ipk"
echo "  opkg install /tmp/conwrt.ipk"
