#!/usr/bin/env bash
# shellcheck shell=bash
# scripts/lib/openwrt-minimum.sh — the minimum supported OpenWrt release, for
# shell. Source this file; do not execute it directly.
#
# Owner ruling, 2026-12-25: "we should focus on 25.12.7 or later since it has
# important security updates in effect making any previous version no longer
# interesting". The rule's home is docs/version-pins-ssot.md ("Minimum
# supported release"); Python has it in scripts/profile/target.py
# (require_supported_release), Rust in crates/conwrt-core. This is the copy
# for the shell recipes (the three flash-openwrt.sh). The rule exists four
# times on purpose — no shell can import Python, no recipe the crate — and
# tests/test_openwrt_minimum_sh.py holds this one to the Python one case for
# case, and its wording to the same goldens. Change the rule in all of them,
# in one commit.
#
#   conwrt_require_supported_openwrt VERSION
#
# Refuses (return 1) a VERSION below the minimum, or one that names no stable
# release, with the sentence the Python and Rust paths say; prints a WARNING
# on stderr and returns 0 when CONWRT_ALLOW_UNSUPPORTED_OPENWRT=1 is set
# (exactly 1). Call it as `conwrt_require_supported_openwrt "$V" || exit 1`.
#
#   conwrt_openwrt_standing VERSION      # prints: supported | older | no-release
#
# A track with fewer numbers than the minimum ("25", "25.12") is its newest
# stable release; anything with a suffix ("-rc1", "-SNAPSHOT") or no leading
# number ("snapshot", a git-describe string) names no stable release.

CONWRT_MIN_SUPPORTED_OPENWRT="25.12.7"
CONWRT_ALLOW_UNSUPPORTED_OPENWRT_ENV="CONWRT_ALLOW_UNSUPPORTED_OPENWRT"

conwrt_openwrt_standing() {
  local version="$1" rest digits h w i
  local -a numbers=() want=(25 12 7)
  # trimmed on both sides, as the Python rule trims
  version="${version#"${version%%[![:space:]]*}"}"
  version="${version%"${version##*[![:space:]]}"}"
  rest="$version"
  while :; do
    digits="${rest%%[!0-9]*}"
    [ -n "$digits" ] || break
    # a component is a u32, as in the two Rust copies and the Python one:
    # anything larger names no release (checked by length first: bash
    # arithmetic is 64-bit and would wrap)
    if [ "${#digits}" -gt 10 ] || [ "$((10#$digits))" -gt 4294967295 ]; then
      printf 'no-release\n'
      return 0
    fi
    numbers+=("$((10#$digits))")
    rest="${rest#"$digits"}"
    case "$rest" in
      .[0-9]*) rest="${rest#.}" ;;
      *) break ;;
    esac
  done
  if [ "${#numbers[@]}" -eq 0 ]; then
    printf 'no-release\n'
    return 0
  fi
  for i in 0 1 2; do
    [ "$i" -lt "${#numbers[@]}" ] || break
    h="${numbers[$i]}"
    w="${want[$i]}"
    if [ "$h" -lt "$w" ]; then
      printf 'older\n'
      return 0
    fi
    [ "$h" -gt "$w" ] && break
  done
  if [ -n "$rest" ]; then
    printf 'no-release\n'
  else
    printf 'supported\n'
  fi
}

conwrt_require_supported_openwrt() {
  local version="${1:-}" standing reason
  standing="$(conwrt_openwrt_standing "$version")"
  [ "$standing" = "supported" ] && return 0
  if [ "$standing" = "older" ]; then
    reason="OpenWrt ${version} is below the minimum supported release ${CONWRT_MIN_SUPPORTED_OPENWRT} (owner ruling 2026-12-25: earlier releases lack its security updates and are not supported here)."
  else
    reason="OpenWrt version '${version}' names no stable release, so it cannot be shown to be at least the minimum supported release ${CONWRT_MIN_SUPPORTED_OPENWRT}."
  fi
  if [ "${!CONWRT_ALLOW_UNSUPPORTED_OPENWRT_ENV:-}" = "1" ]; then
    printf 'WARNING: %s=1 is set: proceeding anyway. %s\n' \
      "$CONWRT_ALLOW_UNSUPPORTED_OPENWRT_ENV" "$reason" >&2
    return 0
  fi
  printf '%s Refusing. To proceed anyway, set %s=1: it warns and continues.\n' \
    "$reason" "$CONWRT_ALLOW_UNSUPPORTED_OPENWRT_ENV" >&2
  return 1
}
