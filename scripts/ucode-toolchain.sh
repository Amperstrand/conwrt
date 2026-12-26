#!/usr/bin/env bash
#
# scripts/ucode-toolchain.sh — the pinned host ucode toolchain, and the compile gate
# for every tracked *.uc file.
#
# Why a pinned build (docs/adr/ADR-0017-ucode-on-device-layer.md, decisions 4 and 5):
# conwrt's on-device floor is the ucode interpreter shipped by the MINIMUM SUPPORTED
# OpenWrt release — 25.12.7, which ships `ucode-2026.07.09~b885dd0f-r5` (owner ruling
# 2026-12-25). A .uc file that compiles with whatever `ucode` is on PATH, with a branch
# snapshot, or with the interpreter of an older release says nothing about a unit on a
# supported release. So the gate runs ONLY the interpreter built here, from the commit
# in scripts/ucode-toolchain.json, and nothing else.
#
# CONWRT_UCODE_MIRROR_URL overrides where OpenWrt's source archives (see `build`) are
# fetched from, for an offline mirror of sources.openwrt.org; a file:// URL works.
#
# Everything lives under one directory; nothing else is written outside it except
# through TMPDIR (see below):
#   $ROOT = ${CONWRT_UCODE_TOOLCHAIN_DIR:-$HOME/.cache/conwrt-ucode-toolchain}
#   src/<name>      the pinned commits, detached; reset to pristine before every build
#   build/<name>    CMake build trees
#   dl/             OpenWrt's source archives of the pinned commits, hash-checked
#   stamps/<name>   what was built: commit, url, configure arguments, dependencies' commits
#   prefix/         the install prefix: bin/ucode, lib/libucode.so.*, lib/ucode/*.so
#
# Subcommands:
#   build   build and install libubox, uci (libuci), ubus (libubus) and ucode at the
#           pins. Idempotent: a component whose stamp matches is skipped; a changed
#           pin rebuilds that component and everything after it in build order.
#           Before a component is compiled, OpenWrt's own source archive of its commit
#           is downloaded and checked against the pin's pkg_mirror_hash.
#           Needs git, cmake, a C compiler, pkg-config, curl, python3 and json-c
#           (libjson-c-dev on Debian/Ubuntu, jsonc on Arch).
#   env     the environment the pinned interpreter needs.
#   gate    compile every tracked *.uc file (`git ls-files '*.uc'`) to bytecode in
#           strict mode with the pinned interpreter, building first what is missing.
#           Each failing file is reported with the interpreter's own message; the
#           exit status is 1 if any failed.
#
# STDOUT OF `build` AND `env` IS EXACTLY TWO LINES, the toolchain's environment, so
# this is the whole setup — for children too, since each line is exported (progress
# and build logs go to stderr):
#
#   eval "$(scripts/ucode-toolchain.sh build)"      # a fresh host: builds, then prints
#   eval "$(scripts/ucode-toolchain.sh env)"        # a host that is built already
#   export UCODE=<prefix>/bin/ucode
#   export LD_LIBRARY_PATH=<prefix>/lib
#
# The binaries carry runpaths that resolve the same files, but an LD_LIBRARY_PATH
# already in the environment (a host build's ~/.local/lib, say) is searched BEFORE a
# runpath, so without the second line a stale library can be picked up by accident.
#
# There is NO environment variable for the module search path: UCODE_MODULE_PATH, which
# an earlier revision of this script exported, is not read by any ucode. An import
# resolves through, in order: the -L patterns on the command line; the path compiled
# into the interpreter when it was built (<its prefix>/lib/ucode/*.so and
# <its prefix>/share/ucode/*.uc); and the importing file's own directory (*.so, *.uc)
# — never the current directory. The gate passes -L <prefix>/lib/ucode and nothing
# else, so what it resolves is that directory by construction, whichever prefix the
# binary was built in.
#
# TMPDIR: the gate compiles into a scratch directory under $TMPDIR (/tmp by default),
# and git, cmake and the compiler keep their intermediates there too. On a host where
# /tmp is quota-limited, set TMPDIR to a directory under $HOME before running this:
#
#   export TMPDIR=$HOME/.cache/tmp        # any directory you can write
#
# Modules the gate's interpreter is built with are exactly the floor — fs, ubus, uci
# and uloop, which netifd depends on, so every image has them — plus the pin file's
# gate_extra_modules (none today). A .uc file that imports anything else fails the
# gate: switch the module on in the pin file, list it in gate_extra_modules AND declare
# it as a package dependency, in one change. (The release Makefile's CMAKE_HOST_OPTIONS,
# DEBUG_SUPPORT=ON among them, describe the host `utpl` build, not an image.)
#
# What the gate is, and is not: a COMPILE. It catches syntax the floor interpreter
# does not know (a newer construct, a typo) and imports that do not resolve on the
# floor. It does not run the file, so it does not catch what strict mode checks at
# run time — an assignment to an undeclared variable, for one. To execute a .uc file
# on the host, drive it from a pytest with the environment printed by `env`.
#
# How the gate knows it runs the pinned build, and not another one:
#   - the stamp: stamps/<name> records the commit, url and configure arguments a
#     component was built with. `build` rebuilds on any difference; the gate then
#     verifies every stamp against the pin again and prints the interpreter's commit.
#   - the controls, in this order: each must behave as expected or the gate refuses
#     to run. Strict mode is in force; imports are resolved at compile time; two
#     fingerprint programs bound the interpreter by what it compiles
#     (gate_fingerprints in the pin file) — one an earlier release cannot compile, one
#     only a newer upstream build can; and the modules are held to the pin: every one
#     it builds resolves, and no other does. The fingerprints come first because they
#     say which build stands in the prefix: a newer host build copied in resolves
#     modules through the path compiled into it, and asked about modules first it is
#     reported as a wrong pin (seen by hand, 2026-12-26). A stale binary, a cache
#     restored from another key or a hand-copied interpreter in the prefix fails one
#     of them, and nothing is compiled.
#
# Exit: 0 ok · 1 a gate failure or a control · 2 usage, or a pin file that does not
#       parse or hold together · 3 a build step failed, or the toolchain does not
#       hold to the pin.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PINS="$REPO_ROOT/scripts/ucode-toolchain.json"
ROOT="${CONWRT_UCODE_TOOLCHAIN_DIR:-$HOME/.cache/conwrt-ucode-toolchain}"
PREFIX="$ROOT/prefix"
JOBS="${CONWRT_UCODE_BUILD_JOBS:-$(nproc)}"
# Where OpenWrt's source archives are fetched from to check pkg_mirror_hash. An
# override serves an offline mirror of sources.openwrt.org (a file:// URL works).
MIRROR="${CONWRT_UCODE_MIRROR_URL:-https://sources.openwrt.org}"

# The environment lines are meant to be eval'd and pasted into an env file, so the one
# path they carry must be a plain one: a space or a shell metacharacter in it would
# break both, silently.
case "$ROOT" in
*[![:alnum:]/._+-]*)
	printf 'ucode-toolchain: the toolchain directory has a character other than A-Z a-z 0-9 / . _ + - in it, and the environment lines must survive eval: %s\nSet CONWRT_UCODE_TOOLCHAIN_DIR to a plain path.\n' "$ROOT" >&2
	exit 2
	;;
esac

log() { printf '%s\n' "$*" >&2; }
die() { local rc=$1; shift; printf 'ucode-toolchain: %s\n' "$*" >&2; exit "$rc"; }

print_env() {
	# `export` on each line: `eval "$(… env)"` must reach CHILD processes, and a plain
	# NAME=value assignment leaves a variable unexported unless it already was.
	printf 'export UCODE=%s\n' "$PREFIX/bin/ucode"
	printf 'export LD_LIBRARY_PATH=%s\n' "$PREFIX/lib"
}

# The interpreter, with the environment and the module directory it needs, as an
# argument vector. -L is prepended to the interpreter's own search path (see above).
UCODE_CMD=(env "LD_LIBRARY_PATH=$PREFIX/lib" "$PREFIX/bin/ucode" -L "$PREFIX/lib/ucode")

# --- the pin file, as arrays ---------------------------------------------------------
# One tab-separated record per line, so no value is ever evaluated as shell.

declare -A PIN_URL PIN_COMMIT PIN_DATE PIN_HASH PIN_CMAKE PIN_DEPS FLOOR REPORTED
ORDER=()

# Validates the whole file first, with python3 only, and exits 2 when it does not hold
# together — before the build tools are looked for and before the network is touched:
# every commit is a full SHA, every mirror hash a sha256, the dependencies are built in
# order, the pinned interpreter IS the interpreter of the minimum supported release,
# and the modules switched on are exactly floor.modules plus gate_extra_modules.
read_pins() {
	local plan
	plan="$(python3 - "$PINS" <<'PY'
import json
import re
import sys
from datetime import date

commit_re = re.compile(r"^[0-9a-f]{40}$")
sha256_re = re.compile(r"^[0-9a-f]{64}$")
name_re = re.compile(r"^[A-Za-z0-9_-]+$")


def package_version(entry):
    # what `apk list` prints on a unit: <date with dots>~<first 8 of the commit>-r<release>
    return "{}~{}-r{}".format(entry["date"].replace("-", "."), entry["commit"][:8], entry["release"])


try:
    doc = json.load(open(sys.argv[1], encoding="utf-8"))
    order = doc["build_order"]
    comps = doc["components"]
    if not isinstance(order, list) or not order:
        raise ValueError("lists no components")
    if set(order) != set(comps):
        raise ValueError("build_order and components name different sets")
    for name in order:
        if not name_re.match(name):
            raise ValueError(f"component name {name!r} is not A-Z a-z 0-9 _ -")
        for d in comps[name].get("depends", []):
            if d not in order:
                raise ValueError(f"{name} depends on {d!r}, which is outside build_order")
            if order.index(d) > order.index(name):
                raise ValueError(f"{name} is built before its dependency {d!r}")
    for name in order:
        c = comps[name]
        if not commit_re.match(c["pkg_source_version"]):
            raise ValueError(f"{name}: pkg_source_version is not a full commit id")
        date.fromisoformat(c["pkg_source_date"])
        if not sha256_re.match(c["pkg_mirror_hash"]):
            raise ValueError(f"{name}: pkg_mirror_hash is not a sha256")
        if not isinstance(c["url"], str) or not c["url"]:
            raise ValueError(f"{name}: url is missing")
    ucode = comps["ucode"]
    min_release = doc["min_supported_release"]
    by_release = doc["interpreter_by_release"]
    if min_release not in by_release:
        raise ValueError(f"min_supported_release {min_release!r} is not in interpreter_by_release")
    for release, entry in by_release.items():
        if not commit_re.match(entry["commit"]):
            raise ValueError(f"interpreter_by_release[{release}]: commit is not a full commit id")
        date.fromisoformat(entry["date"])
        if not str(entry["release"]).isdigit():
            raise ValueError(f"interpreter_by_release[{release}]: release is not a number")
        if entry.get("package_version") != package_version(entry):
            raise ValueError(
                f"interpreter_by_release[{release}]: package_version is {entry.get('package_version')!r}, "
                f"which does not compose from its date, commit and release ({package_version(entry)})"
            )
    entry = by_release[min_release]
    pinned = (ucode["pkg_source_date"], ucode["pkg_source_version"], str(ucode["pkg_release"]))
    shipped = (entry["date"], entry["commit"], entry["release"])
    if pinned != shipped:
        raise ValueError(
            "components.ucode is {}~{}-r{}, but min_supported_release {} ships {}~{}-r{}: "
            "the floor is the interpreter of the minimum supported release".format(*pinned, min_release, *shipped)
        )
    floor_modules = doc["floor"]["modules"]
    extra_modules = doc.get("gate_extra_modules", [])
    on = sorted(
        k[: -len("_SUPPORT")].lower() for k, v in ucode.get("cmake", {}).items() if k.endswith("_SUPPORT") and v == "ON"
    )
    wanted = sorted(set(floor_modules) | set(extra_modules))
    if on != wanted:
        raise ValueError(
            f"ucode is built with modules {on}, but floor.modules plus gate_extra_modules is {wanted}: "
            "a module is switched on without being listed, or listed without being switched on"
        )
    for key in ("compiles_at_the_floor", "newer_than_the_floor"):
        if not isinstance(doc["gate_fingerprints"].get(key), str) or not doc["gate_fingerprints"][key].strip():
            raise ValueError(f"gate_fingerprints.{key} is missing or empty")

    rows = [("order", str(i), name) for i, name in enumerate(order)]
    rows += [("floor", "release", min_release), ("floor", "package_version", entry["package_version"])]
    for name in order:
        c = comps[name]
        rows += [
            ("url", name, c["url"]),
            ("commit", name, c["pkg_source_version"]),
            ("date", name, c["pkg_source_date"]),
            ("hash", name, c["pkg_mirror_hash"]),
        ]
        rows += [("cmake", name, f"-D{k}={v}") for k, v in sorted(c.get("cmake", {}).items())]
        rows += [("dep", name, d) for d in c.get("depends", [])]
    for row in rows:
        if any("\t" in field or "\n" in field for field in row):
            raise ValueError(f"a value carries a tab or a newline: {row[0]} {row[1]}")
except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
    sys.stderr.write(f"ucode-toolchain: cannot read pin file {sys.argv[1]}: {exc}\n")
    sys.exit(2)
for row in rows:
    print("\t".join(row))
PY
	)" || die 2 "pin file $PINS does not hold together (see above)"
	while IFS=$'\t' read -r kind name value; do
		case "$kind" in
		order) ORDER+=("$value") ;;
		url) PIN_URL[$name]=$value ;;
		commit) PIN_COMMIT[$name]=$value ;;
		date) PIN_DATE[$name]=$value ;;
		hash) PIN_HASH[$name]=$value ;;
		cmake) PIN_CMAKE[$name]+="${PIN_CMAKE[$name]:+$'\n'}$value" ;;
		dep) PIN_DEPS[$name]+="${PIN_DEPS[$name]:+ }$value" ;;
		floor) FLOOR[$name]=$value ;;
		esac
	done <<< "$plan"
	[ "${#ORDER[@]}" -gt 0 ] || die 2 "pin file $PINS lists no components"
}

cmake_args_of() { # cmake_args_of <name> — the component's -D arguments, one per line
	local name=$1
	if [ -n "${PIN_CMAKE[$name]:-}" ]; then printf '%s\n' "${PIN_CMAKE[$name]}"; fi
}

# The modules the pin switches on for the interpreter, by name: one per *_SUPPORT=ON.
modules_on() {
	cmake_args_of ucode | sed -n 's/^-D\(.*\)_SUPPORT=ON$/\1/p' | tr '[:upper:]' '[:lower:]' | LC_ALL=C sort
}

# What "built" means per component, relative to the prefix. ucode's modules are
# derived from its *_SUPPORT arguments.
artifacts_of() { # artifacts_of <name>
	local name=$1 mod
	case "$name" in
	libubox) printf '%s\n' lib/libubox.so lib/libblobmsg_json.so ;;
	uci) printf '%s\n' lib/libuci.so ;;
	ubus) printf '%s\n' lib/libubus.so ;;
	ucode) printf '%s\n' bin/ucode ;;
	*) die 2 "no artifact list for component '$name' (new in the pin file? add it here)" ;;
	esac
	if [ "$name" = ucode ]; then
		while IFS= read -r mod; do
			printf 'lib/ucode/%s.so\n' "$mod"
		done < <(modules_on)
	fi
}

# Arguments every component is configured with. libubox, uci and ubus install into
# hard-coded lib/ and include/; ucode follows GNUInstallDirs, so libdir is pinned.
common_args() {
	printf '%s\n' \
		"-DCMAKE_BUILD_TYPE=Release" \
		"-DCMAKE_INSTALL_PREFIX=$PREFIX" \
		"-DCMAKE_INSTALL_LIBDIR=lib" \
		"-DCMAKE_PREFIX_PATH=$PREFIX"
}

# Where a project finds the components built before it. The variable names are each
# project's own (its find_library()/find_path() cache entries), pre-seeded with the
# pinned files so that a system libubox/libuci can never be picked up by accident.
# An include directory is the one that CONTAINS libubox/ — what find_path(libubox/
# usock.h) returns — because the sources include <libubox/blobmsg.h>.
link_args_of() { # link_args_of <name>
	case "$1" in
	# The three libraries go into lib/ and depend on each other (libubus and
	# libblobmsg_json on libubox). A $ORIGIN runpath makes each find its
	# dependencies next to itself; without it, a ucode module that dlopen()s one of
	# them cannot resolve that one's own dependencies without LD_LIBRARY_PATH.
	libubox) printf '%s\n' "-DCMAKE_INSTALL_RPATH=\$ORIGIN" ;;
	uci)
		printf '%s\n' \
			"-Dubox=$PREFIX/lib/libubox.so" \
			"-Dubox_include_dir=$PREFIX/include" \
			"-DCMAKE_INSTALL_RPATH=\$ORIGIN"
		;;
	ubus)
		printf '%s\n' \
			"-Dubox_library=$PREFIX/lib/libubox.so" \
			"-Dblob_library=$PREFIX/lib/libblobmsg_json.so" \
			"-Dubox_include_dir=$PREFIX/include" \
			"-DCMAKE_INSTALL_RPATH=\$ORIGIN"
		;;
	# ucode locates its libraries with find_library() under CMAKE_PREFIX_PATH. The
	# runpath lets bin/ucode find the pinned libucode.so next to it ($ORIGIN/../lib),
	# and a module in lib/ucode/ its direct dependencies ($ORIGIN/..).
	ucode)
		printf '%s\n' \
			"-Dlibubox=$PREFIX/lib/libubox.so" \
			"-Dlibuci=$PREFIX/lib/libuci.so" \
			"-Dlibubus=$PREFIX/lib/libubus.so" \
			"-Dlibblobmsg_json=$PREFIX/lib/libblobmsg_json.so" \
			"-DCMAKE_INSTALL_RPATH=\$ORIGIN/../lib;\$ORIGIN/.."
		;;
	esac
}

# The stamp: everything a built component must still agree with — the commit, where
# it was fetched from (a changed url must not leave a stale clone behind), and every
# argument the configure step uses, its dependencies' commits included.
stamp_key() { # stamp_key <name>
	local name=$1 dep
	{
		printf 'commit=%s\n' "${PIN_COMMIT[$name]}"
		printf 'url=%s\n' "${PIN_URL[$name]}"
		common_args
		cmake_args_of "$name"
		link_args_of "$name"
		for dep in ${PIN_DEPS[$name]:-}; do
			printf 'dep %s=%s\n' "$dep" "${PIN_COMMIT[$dep]}"
		done
	}
}

# Whether the pinned interpreter starts and every module built for it loads — which
# loads libuci, libubus and libblobmsg_json in turn. Present is not the same as usable:
# a toolchain directory restored onto another machine or runner image can hold a binary
# whose system libraries (json-c, libc) moved.
usable() { # usable
	local mod snippet=""
	while IFS= read -r mod; do
		snippet+="import * as m_$mod from '$mod'; "
	done < <(modules_on)
	# A here-string, not a pipe: the status read is the interpreter's own.
	"${UCODE_CMD[@]}" -S - <<< "${snippet}print('ok\n');" > /dev/null 2>&1
}

# The modules installed under prefix/lib/ucode, by name.
modules_present() { # modules_present
	local f
	[ -d "$PREFIX/lib/ucode" ] || return 0
	for f in "$PREFIX"/lib/ucode/*.so; do
		[ -e "$f" ] || continue
		printf '%s\n' "${f##*/}"
	done | sed 's/\.so$//' | LC_ALL=C sort
}

built() { # built <name> — the stamp matches, every artifact is there, and it loads
	local name=$1 a
	[ -f "$ROOT/stamps/$name" ] || return 1
	[ "$(cat "$ROOT/stamps/$name")" = "$(stamp_key "$name")" ] || return 1
	while IFS= read -r a; do
		[ -e "$PREFIX/$a" ] || return 1
	done < <(artifacts_of "$name")
	if [ "$name" = ucode ]; then
		usable || return 1
		# exactly the modules the pin builds: one left over from an earlier pin would
		# let the gate resolve an import no unit can
		diff <(modules_on) <(modules_present) > /dev/null || return 1
	fi
	return 0
}

# --- git, and OpenWrt's own record of the source -------------------------------------

sha256_of() { python3 -c 'import hashlib, sys; sys.stdout.write(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"; }

# PKG_MIRROR_HASH in an OpenWrt Makefile is the sha256 of the tarball OpenWrt keeps on
# sources.openwrt.org, named <package>-<date>~<first 8 of the commit>.tar.zst. Checking
# it turns the three transcribed fields into a set that is verified together: a
# mistyped date, commit or hash in the pin file stops here, before anything is compiled.
verify_archive() { # verify_archive <name>
	local name=$1 file="${name}-${PIN_DATE[$name]//-/.}~${PIN_COMMIT[$name]:0:8}.tar.zst"
	local path="$ROOT/dl/$file" have
	mkdir -p "$ROOT/dl"
	if [ ! -f "$path" ]; then
		log "fetch $MIRROR/$file"
		curl -fsSL --max-time 120 -o "$path.part" "$MIRROR/$file" \
			|| die 3 "cannot download $MIRROR/$file to check the pkg_mirror_hash of $name"
		mv "$path.part" "$path"
	fi
	have=$(sha256_of "$path")
	[ "$have" = "${PIN_HASH[$name]}" ] \
		|| die 3 "the pkg_mirror_hash of $name in $PINS is ${PIN_HASH[$name]}, but OpenWrt's archive $file hashes to $have — its date, commit or hash is mistyped"
}

# Check out exactly <commit> of <url> in <dir>. A clone is never assumed to hold the
# commit: it is fetched by its exact SHA (shallow where the server allows a want by
# SHA), and HEAD is compared to the pin afterwards. A clone made from another url is
# discarded first, so a changed url never leaves a stale origin in the cache.
fetch_at() { # fetch_at <dir> <url> <commit>
	local dir=$1 url=$2 commit=$3 have
	case "$dir" in
	"$ROOT"/src/*) ;;
	*) die 2 "refusing to touch '$dir': sources live under $ROOT/src/" ;;
	esac
	if [ -d "$dir/.git" ]; then
		have=$(git -C "$dir" remote get-url origin 2>/dev/null || printf '')
		if [ "$have" != "$url" ]; then
			log "reclone: $dir was fetched from '$have', the pin says '$url'"
			rm -rf "$dir"
		fi
	fi
	if [ ! -d "$dir/.git" ]; then
		mkdir -p "$dir"
		git init -q "$dir"
		git -C "$dir" remote add origin "$url"
	fi
	if ! git -C "$dir" cat-file -e "${commit}^{commit}" 2>/dev/null; then
		log "fetch $commit from $url"
		# A server that refuses an unadvertised object (uploadpack.allow*SHA1InWant
		# off) is asked for the history instead.
		if ! git -C "$dir" fetch -q --depth 1 origin "$commit"; then
			git -C "$dir" fetch -q origin
		fi
	fi
	git -C "$dir" cat-file -e "${commit}^{commit}" 2>/dev/null \
		|| die 3 "$url does not have commit $commit"
	git -C "$dir" checkout -q --detach "$commit"
	# Pristine sources: the cache is ours, and a hand edit here would be built.
	git -C "$dir" reset -q --hard
	git -C "$dir" clean -fdqx -q
	[ "$(git -C "$dir" rev-parse HEAD)" = "$commit" ] \
		|| die 3 "$dir is at $(git -C "$dir" rev-parse HEAD), expected $commit"
}

# --- build --------------------------------------------------------------------------

build_one() { # build_one <name>
	local name=$1
	local commit=${PIN_COMMIT[$name]} src="$ROOT/src/$name" bdir="$ROOT/build/$name"
	local dep arg a extra
	if [ "${REPORTED[$name]:-}" = 1 ]; then
		return 0
	fi
	for dep in ${PIN_DEPS[$name]:-}; do
		build_one "$dep"
	done
	if built "$name"; then
		log "ok   $name ${commit:0:9} (already built)"
		REPORTED[$name]=1
		return 0
	fi
	log "build $name ${commit:0:9}"
	mkdir -p "$ROOT/src" "$ROOT/build" "$ROOT/stamps" "$PREFIX"
	verify_archive "$name"
	fetch_at "$src" "${PIN_URL[$name]}" "$commit"
	rm -rf "$bdir"
	if [ "$name" = ucode ]; then
		# no module of an earlier pin survives the install
		rm -rf "$PREFIX/lib/ucode"
	fi
	local args=()
	while IFS= read -r arg; do args+=("$arg"); done < <(common_args; cmake_args_of "$name"; link_args_of "$name")
	log "    cmake ${args[*]}"
	cmake -S "$src" -B "$bdir" "${args[@]}" >&2 || die 3 "cmake configure failed for $name"
	cmake --build "$bdir" -j "$JOBS" >&2 || die 3 "cmake build failed for $name"
	cmake --install "$bdir" >&2 || die 3 "cmake install failed for $name"
	while IFS= read -r a; do
		[ -e "$PREFIX/$a" ] || die 3 "$name built, but $PREFIX/$a is missing"
	done < <(artifacts_of "$name")
	if [ "$name" = ucode ]; then
		# every *_SUPPORT=ON yielded a module (the loop above); now the converse
		extra=$(comm -13 <(modules_on) <(modules_present))
		[ -z "$extra" ] \
			|| die 3 "ucode installed module(s) the pin file does not switch on: $(printf '%s ' $extra)— add -D<NAME>_SUPPORT=OFF to components.ucode.cmake in $PINS, or list the module in gate_extra_modules"
	fi
	stamp_key "$name" > "$ROOT/stamps/$name"
	REPORTED[$name]=1
}

need_tools() {
	local t
	for t in git cmake python3 pkg-config curl; do
		command -v "$t" >/dev/null 2>&1 \
			|| die 2 "'$t' is not installed; the toolchain needs git, cmake, a C compiler, pkg-config, curl, python3 and json-c"
	done
}

# --- gate ---------------------------------------------------------------------------

tracked_uc() { git -C "$REPO_ROOT" ls-files -z -- '*.uc'; }

compile() { # compile <file> → the interpreter's exit status; its output is in REPLY
	local file=$1 rc=0
	REPLY=$("${UCODE_CMD[@]}" -S -c -o "$SCRATCH" "$file" 2>&1) || rc=$?
	return "$rc"
}

# The pin file's two fingerprint programs, as files: they carry newlines, which the
# tab-separated records of read_pins cannot.
write_fingerprints() { # write_fingerprints <dir>
	python3 - "$PINS" "$1" <<'PY' || die 2 "cannot write the gate's fingerprint programs from $PINS"
import json
import sys

try:
    doc = json.load(open(sys.argv[1], encoding="utf-8"))
    fp = doc["gate_fingerprints"]
    for fname, key in (("at-floor.uc", "compiles_at_the_floor"), ("newer-than-floor.uc", "newer_than_the_floor")):
        with open(f"{sys.argv[2]}/{fname}", "w", encoding="utf-8") as out:
            out.write(fp[key])
except (OSError, ValueError, KeyError, TypeError) as exc:
    sys.stderr.write(f"ucode-toolchain: {exc}\n")
    sys.exit(2)
PY
}

# Controls that give the gate's "compiles" a meaning. Each must behave as expected or
# the gate refuses to run: an interpreter that did not enforce strict mode, or did not
# resolve imports at compile time, would pass every file for the wrong reason — and so
# would one that is not the pinned build. 1 and 2 say the gate can see what it claims to
# see; 3 and 4 bound the interpreter by what it compiles, which no stamp can vouch for;
# 5 and 6 hold the modules to the pin.
controls() { # controls <dir>
	local dir=$1 mod arg
	local pin=${PIN_COMMIT[ucode]} version=${FLOOR[package_version]:-unknown}
	# 1. strict mode is in force. A second declaration of one variable compiles in a
	#    non-strict program and is a compile error in a strict one ("Variable 'x'
	#    redeclared") — the one strict rule the compiler checks; the others, such as
	#    assigning to an undeclared variable, are raised when the program RUNS.
	printf '%s\n' 'let x = 1;' 'let x = 2;' > "$dir/strict-control.uc"
	if compile "$dir/strict-control.uc"; then
		die 1 "control failed: the pinned interpreter compiled a strict-mode violation with -S, so a green gate would mean nothing"
	fi
	# 2. imports are resolved at compile time: a module that is not there must fail.
	printf '%s\n' "import * as nope from 'no-such-module';" > "$dir/import-control.uc"
	if compile "$dir/import-control.uc"; then
		die 1 "control failed: the pinned interpreter compiled an import of a module that does not exist, so the gate cannot see imports"
	fi
	# 3 and 4 come before the module controls on purpose: they say WHICH BUILD stands in the
	# prefix, which no stamp can vouch for. A newer host build copied in resolves modules
	# through the path compiled into it, so asked about modules first it would be reported
	# as importing one the pin does not build — true, and the wrong diagnosis (seen by
	# hand, 2026-12-26).
	# 3. not older than the pin. The interpreter of 25.12.0 to 25.12.6 (85922056) rejects
	#    this program — a function forward declaration; the pinned one compiles it.
	# 4. not newer. `throw` is not a statement at the floor — neither 25.12.7's
	#    interpreter nor any earlier one has it (upstream added it 2026-10-19) — so this
	#    is the control the gate has had from the start: a program using `throw` must be
	#    rejected. A later build compiles it.
	write_fingerprints "$dir"
	if ! compile "$dir/at-floor.uc"; then
		die 1 "control failed: the interpreter in $PREFIX did not compile gate_fingerprints.compiles_at_the_floor, so it is OLDER than the pinned commit $pin (a build of an earlier release left in the cache?): $REPLY"
	fi
	if compile "$dir/newer-than-floor.uc"; then
		die 1 "control failed: the interpreter in $PREFIX compiled gate_fingerprints.newer_than_the_floor, so it is NEWER than the pinned commit $pin (a host build copied into the prefix?)"
	fi
	# 5. every module the pin builds resolves: the floor (fs, ubus, uci, uloop), and
	#    any gate_extra_module.
	while IFS= read -r mod; do
		printf "import * as m from '%s';\n" "$mod" > "$dir/module-$mod.uc"
		compile "$dir/module-$mod.uc" \
			|| die 1 "control failed: the pinned interpreter cannot import the '$mod' module (ucode $version): $REPLY"
	done < <(modules_on)
	# 6. and no other module does: each *_SUPPORT=OFF in the pin file. A gate that
	#    resolved more than a unit can would pass a file no image can load.
	while IFS= read -r arg; do
		case "$arg" in
		-D*_SUPPORT=OFF)
			mod=${arg#-D}
			mod=$(printf '%s' "${mod%_SUPPORT=OFF}" | tr '[:upper:]' '[:lower:]')
			printf "import * as m from '%s';\n" "$mod" > "$dir/module-$mod.uc"
			if compile "$dir/module-$mod.uc"; then
				die 1 "control failed: the pinned interpreter imported '$mod', which the pin file does not build"
			# a here-string, not a pipe: the status read is grep's own
			elif ! grep -q 'Unable to resolve path for module' <<< "$REPLY"; then
				die 1 "control failed: importing '$mod' failed for another reason than an unresolved module: $REPLY"
			fi
			;;
		esac
	done < <(cmake_args_of ucode)
	log "gate: controls hold — strict, imports resolved at compile time, fingerprints: the pinned commit compiles what an earlier release cannot and cannot compile what a later build can, modules $(modules_on | tr '\n' ' ')resolve and no other does"
	return 0
}

cmd_gate() {
	local file name rc=0 failed=0 total=0 stamp libs="" line
	# In this order, so that each is reported as itself: the pin file (python3 only),
	# then what there is to compile, then the build tools.
	read_pins
	# Counted before anything is built: nothing to compile is not a pass, and a build
	# may need the network. NUL-delimited: a path with a space or a newline is one file.
	while IFS= read -r -d '' file; do total=$((total + 1)); done < <(tracked_uc)
	[ "$total" -gt 0 ] || die 2 "no tracked *.uc file found under $REPO_ROOT — is this a git checkout?"
	need_tools
	# Not a local: the EXIT trap runs after this function has returned.
	SCRATCH_DIR=$(mktemp -d "${TMPDIR:-/tmp}/ucode-gate.XXXXXX") \
		|| die 2 "cannot create a scratch directory under '${TMPDIR:-/tmp}' — on a host with a quota on /tmp, set TMPDIR to a directory under \$HOME"
	trap 'rm -rf "$SCRATCH_DIR"' EXIT
	SCRATCH="$SCRATCH_DIR/out.uco"
	for name in "${ORDER[@]}" ; do
		build_one "$name"
	done
	# The gate runs the pinned build or not at all. The stamps are what `build` says it
	# built; each is verified against the pin once more here, and the interpreter's
	# commit is printed with the result, so a log says which build gave the verdict.
	for name in "${ORDER[@]}"; do
		built "$name" \
			|| die 3 "$name was just built and still does not hold to the pin in $PINS — remove $ROOT and run 'scripts/ucode-toolchain.sh build'"
	done
	stamp=$(sed -n 's/^commit=//p' "$ROOT/stamps/ucode")
	[ "$stamp" = "${PIN_COMMIT[ucode]}" ] \
		|| die 3 "the ucode stamp names commit ${stamp:-none}, the pin says ${PIN_COMMIT[ucode]} — remove $ROOT and run 'scripts/ucode-toolchain.sh build'"
	for name in "${ORDER[@]}"; do
		[ "$name" = ucode ] && continue
		line=$(sed -n 's/^commit=//p' "$ROOT/stamps/$name")
		libs+="${libs:+, }$name ${line:0:9}"
	done
	local version=${PIN_COMMIT[ucode]} floor=${FLOOR[package_version]:-unknown} release=${FLOOR[release]:-unknown}
	log "gate: $PREFIX/bin/ucode — ucode $floor, the interpreter OpenWrt $release ships (the minimum supported release)"
	log "gate: stamp — built from $version, which is the pin's commit; $libs"
	mkdir "$SCRATCH_DIR/controls"
	controls "$SCRATCH_DIR/controls"
	failed=0
	while IFS= read -r -d '' file; do
		rc=0
		compile "$REPO_ROOT/$file" || rc=$?
		if [ "$rc" -ne 0 ]; then
			failed=$((failed + 1))
			printf 'FAIL %s (exit %s)\n%s\n' "$file" "$rc" "$REPLY"
		else
			log "ok   $file"
		fi
	done < <(tracked_uc)
	log "gate: $((total - failed))/$total tracked .uc files compile on ucode $floor"
	[ "$failed" -eq 0 ] || die 1 "$failed of $total tracked .uc files do not compile on the pinned interpreter"
}

# --- entry --------------------------------------------------------------------------

usage() {
	sed -n '/^# Subcommands:/,/^# Exit:/p' "${BASH_SOURCE[0]}" | sed -e 's/^# \{0,1\}//' >&2
}

case "${1:-}" in
build)
	read_pins
	need_tools
	for name in "${ORDER[@]}"; do
		build_one "$name"
	done
	log "toolchain ready under $ROOT"
	print_env
	;;
env) print_env ;;
gate) cmd_gate ;;
-h | --help | help) usage ;;
"")
	usage
	die 2 "expected build, env or gate"
	;;
*)
	usage
	die 2 "unknown subcommand '$1'"
	;;
esac
