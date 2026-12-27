#!/bin/sh
# cross-check-mips.sh — `cargo check` for the two OpenWrt MIPS targets the
# provision agent is cross-built for: mipsel-unknown-linux-musl (mipsel_24kc:
# COVR-X1860, NR7101, ...) and mips-unknown-linux-musl (mips_24kc: ath79,
# COVR-C1200).
#
# Usage:
#   scripts/cross-check-mips.sh [extra `cargo check` arguments]
#
# Why a gate of its own: no host target and none of the thumbv7em no_std
# crates exercises a std target WITHOUT 64-bit atomics, so a
# `std::sync::atomic::AtomicU64` in crates/conwrt-provision/src/server.rs
# (the serving store's temporary-file counter) compiled everywhere until the
# device agent was cross-built for a 32-bit MIPS unit:
#
#   error[E0432]: unresolved import `std::sync::atomic::AtomicU64`
#
# 32-bit MIPS has none, and the agent links the crate although it never
# calls the server (2026-12-27, merged master c803a1cc).
#
# What it needs, and no more: the cross lane's pinned nightly and its
# rust-src (rustup ships no std for mips/mipsel — tier 3 — so std is checked
# from source, as scripts/cross-mipsel.sh builds it), and the host C
# compiler for build scripts. `check` links nothing for the target, so the
# OpenWrt toolchain is not downloaded here; the full static link stays in
# scripts/cross-mipsel.sh.
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# The same dated nightly as scripts/cross-mipsel.sh: one pin for check and
# build alike (the floating alias could change the source-built std).
NIGHTLY="${CONWRT_CROSS_NIGHTLY:-nightly-2026-11-01}"

# Only the pinned nightly is this gate's business. A bare `rustup toolchain
# list` also resolves the repository's rust-toolchain.toml and, in rustup
# versions that still do, auto-installs that toolchain when it is missing
# (deprecated, rust-lang/rustup#4836): measured 2026-12-27 on the HP, the
# whole 1.99.0 was pulled in before the first `Checking` line. The opt-out
# makes the query a query; older rustup ignores the variable.
export RUSTUP_AUTO_INSTALL=0

if ! rustup toolchain list | grep -q "^$NIGHTLY"; then
    echo "==> installing $NIGHTLY (minimal profile) for the MIPS check"
    rustup toolchain install "$NIGHTLY" --profile minimal
fi
if ! rustup component list --toolchain "$NIGHTLY" 2>/dev/null | grep -q '^rust-src.*(installed)'; then
    echo "==> installing rust-src for $NIGHTLY"
    rustup component add rust-src --toolchain "$NIGHTLY"
fi

cd "$ROOT"
for TARGET in mipsel-unknown-linux-musl mips-unknown-linux-musl; do
    # The device agent and the crate it links: `server` is compiled with
    # the agent although the agent never calls it.
    echo "==> cargo check: conwrt-provision + conwrt-provision-agent for $TARGET ($NIGHTLY, -Z build-std)"
    cargo +"$NIGHTLY" check -p conwrt-provision -p conwrt-provision-agent \
        --target "$TARGET" -Z build-std=std,panic_abort "$@"
done
