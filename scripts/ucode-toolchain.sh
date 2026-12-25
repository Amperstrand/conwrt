#!/usr/bin/env bash
#
# scripts/ucode-toolchain.sh — the pinned host ucode toolchain, and the compile gate
# for every tracked *.uc file.
#
# Why a pinned build (docs/adr/ADR-0017-ucode-on-device-layer.md, decisions 4 and 5):
# conwrt's on-device floor is the ucode interpreter OpenWrt 25.12 release images ship —
# `ucode-2026.01.16~85922056-r2` on 25.12.6 — and a release can be OLDER than the
# openwrt-25.12 branch: the branch head has a `throw` statement the release interpreter
# lacks. A .uc file that compiles with whatever `ucode` is on PATH, or with a branch
# snapshot, says nothing about the unit. So the gate runs ONLY the interpreter built
# here, from the commit in scripts/ucode-toolchain.json (a transcription of the release
# tag's Makefile), and nothing else.
#
# Everything lives under one directory; nothing is written outside it:
#   $ROOT = ${CONWRT_UCODE_TOOLCHAIN_DIR:-$HOME/.cache/conwrt-ucode-toolchain}
#   src/<name>      the pinned commits, detached; reset to pristine before every build
#   build/<name>    CMake build trees
#   stamps/<name>   what was built: commit, configure arguments, dependencies' commits
#   prefix/         the install prefix: bin/ucode, lib/libucode.so.*, lib/ucode/*.so
#
# Subcommands:
#   build   build and install libubox, uci (libuci), ubus (libubus) and ucode at the
#           pins. Idempotent: a component whose stamp matches is skipped; a changed
#           pin rebuilds that component and everything after it in build order.
#           Needs git, cmake, a C compiler, pkg-config and json-c
#           (libjson-c-dev on Debian/Ubuntu, jsonc on Arch).
#   env     the environment the pinned interpreter needs.
#   gate    compile every tracked *.uc file (`git ls-files '*.uc'`) to bytecode in
#           strict mode with the pinned interpreter, building first what is missing.
#           Each failing file is reported with the interpreter's own message; the
#           exit status is 1 if any failed.
#
# STDOUT OF `build` AND `env` IS EXACTLY THREE LINES, the toolchain's environment, so
# this is the whole setup — for children too, since each line is exported (progress
# and build logs go to stderr):
#
#   eval "$(scripts/ucode-toolchain.sh env)"        # or: ... build
#   export UCODE=<prefix>/bin/ucode
#   export LD_LIBRARY_PATH=<prefix>/lib
#   export UCODE_MODULE_PATH=<prefix>/lib/ucode
#
# Set all three. The binaries carry runpaths that resolve the same files, but an
# LD_LIBRARY_PATH already in the environment (a host build's ~/.local/lib, say) is
# searched BEFORE a runpath, so without the second line a stale library can be picked
# up by accident; the third line replaces the module search path outright.
#
# Modules the interpreter is built with are the 25.12 floor (fs, ubus, uci, uloop —
# netifd depends on them, so every image has them) plus struct and math; the list is
# the *_SUPPORT set in the pin file. A .uc file that imports anything else fails the
# gate: add the module there AND declare it as a package dependency, in one change.
#
# What the gate is, and is not: a COMPILE. It catches syntax the 25.12 interpreter
# does not know (a newer construct, a typo) and imports that do not resolve on the
# floor. It does not run the file, so it does not catch what strict mode checks at
# run time — an assignment to an undeclared variable, for one. To execute a .uc file
# on the host, drive it from a pytest with the environment printed by `env`.
#
# Exit: 0 ok · 1 a gate failure · 2 usage, or a pin file that does not parse ·
#       3 a build step failed.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PINS="$REPO_ROOT/scripts/ucode-toolchain.json"
ROOT="${CONWRT_UCODE_TOOLCHAIN_DIR:-$HOME/.cache/conwrt-ucode-toolchain}"
PREFIX="$ROOT/prefix"
JOBS="${CONWRT_UCODE_BUILD_JOBS:-$(nproc)}"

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
	printf 'export UCODE_MODULE_PATH=%s\n' "$PREFIX/lib/ucode"
}

# The interpreter, with the environment it needs, as an argument vector.
UCODE_CMD=(env "LD_LIBRARY_PATH=$PREFIX/lib" "UCODE_MODULE_PATH=$PREFIX/lib/ucode" "$PREFIX/bin/ucode")

# --- the pin file, as arrays ---------------------------------------------------------
# One tab-separated record per line, so no value is ever evaluated as shell.

declare -A PIN_URL PIN_COMMIT PIN_CMAKE PIN_DEPS FLOOR
ORDER=()

read_pins() {
	local plan kind name value
	plan="$(python3 - "$PINS" <<'PY'
import json
import sys

try:
    doc = json.load(open(sys.argv[1], encoding="utf-8"))
    order = doc["build_order"]
    comps = doc["components"]
    rows = [("order", str(i), name) for i, name in enumerate(order)]
    floor = doc.get("floor", {})
    rows += [("floor", k, floor[k]) for k in ("release", "package_version") if k in floor]
    for name in order:
        c = comps[name]
        rows.append(("url", name, c["url"]))
        rows.append(("commit", name, c["pkg_source_version"]))
        rows += [("cmake", name, f"-D{k}={v}") for k, v in sorted(c.get("cmake", {}).items())]
        rows += [("dep", name, d) for d in c.get("depends", [])]
    for name in order:
        for d in comps[name].get("depends", []):
            if d not in order:
                raise ValueError(f"{name} depends on {d!r}, which is outside build_order")
            if order.index(d) > order.index(name):
                raise ValueError(f"{name} is built before its dependency {d!r}")
except (OSError, ValueError, KeyError, TypeError) as exc:
    sys.stderr.write(f"ucode-toolchain: cannot read pin file {sys.argv[1]}: {exc}\n")
    sys.exit(2)
for row in rows:
    print("\t".join(row))
PY
	)" || die 2 "pin file $PINS does not parse (see above)"
	while IFS=$'\t' read -r kind name value; do
		case "$kind" in
		order) ORDER+=("$value") ;;
		url) PIN_URL[$name]=$value ;;
		commit) PIN_COMMIT[$name]=$value ;;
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

# What "built" means per component, relative to the prefix. ucode's modules are
# derived from its *_SUPPORT arguments.
artifacts_of() { # artifacts_of <name>
	local name=$1 arg mod
	case "$name" in
	libubox) printf '%s\n' lib/libubox.so lib/libblobmsg_json.so ;;
	uci) printf '%s\n' lib/libuci.so ;;
	ubus) printf '%s\n' lib/libubus.so ;;
	ucode) printf '%s\n' bin/ucode ;;
	*) die 2 "no artifact list for component '$name' (new in the pin file? add it here)" ;;
	esac
	if [ "$name" = ucode ]; then
		while IFS= read -r arg; do
			case "$arg" in
			-D*_SUPPORT=ON)
				mod=${arg#-D}
				mod=$(printf '%s' "${mod%_SUPPORT=ON}" | tr '[:upper:]' '[:lower:]')
				printf 'lib/ucode/%s.so\n' "$mod"
				;;
			esac
		done < <(cmake_args_of ucode)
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

stamp_key() { # stamp_key <name> — the pin and every argument the configure step uses
	local name=$1 dep
	{
		printf 'commit=%s\n' "${PIN_COMMIT[$name]}"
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
	for mod in $(artifacts_of ucode | sed -n 's#^lib/ucode/\(.*\)\.so$#\1#p'); do
		snippet+="import * as m_$mod from '$mod'; "
	done
	# A here-string, not a pipe: the status read is the interpreter's own.
	"${UCODE_CMD[@]}" -S - <<< "${snippet}print('ok\n');" > /dev/null 2>&1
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
	fi
	return 0
}

# --- git ----------------------------------------------------------------------------

# Check out exactly <commit> of <url> in <dir>. A clone is never assumed to hold the
# commit: it is fetched by its exact SHA (shallow where the server allows a want by
# SHA), and HEAD is compared to the pin afterwards.
fetch_at() { # fetch_at <dir> <url> <commit>
	local dir=$1 url=$2 commit=$3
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
	local dep arg a
	for dep in ${PIN_DEPS[$name]:-}; do
		build_one "$dep"
	done
	if built "$name"; then
		log "ok   $name ${commit:0:9} (already built)"
		return 0
	fi
	log "build $name ${commit:0:9}"
	mkdir -p "$ROOT/src" "$ROOT/build" "$ROOT/stamps" "$PREFIX"
	fetch_at "$src" "${PIN_URL[$name]}" "$commit"
	rm -rf "$bdir"
	local args=()
	while IFS= read -r arg; do args+=("$arg"); done < <(common_args; cmake_args_of "$name"; link_args_of "$name")
	log "    cmake ${args[*]}"
	cmake -S "$src" -B "$bdir" "${args[@]}" >&2 || die 3 "cmake configure failed for $name"
	cmake --build "$bdir" -j "$JOBS" >&2 || die 3 "cmake build failed for $name"
	cmake --install "$bdir" >&2 || die 3 "cmake install failed for $name"
	while IFS= read -r a; do
		[ -e "$PREFIX/$a" ] || die 3 "$name built, but $PREFIX/$a is missing"
	done < <(artifacts_of "$name")
	stamp_key "$name" > "$ROOT/stamps/$name"
}

need_tools() {
	local t
	for t in git cmake python3 pkg-config; do
		command -v "$t" >/dev/null 2>&1 \
			|| die 2 "'$t' is not installed; the toolchain needs git, cmake, a C compiler, pkg-config and json-c"
	done
}

# --- gate ---------------------------------------------------------------------------

tracked_uc() { git -C "$REPO_ROOT" ls-files -z -- '*.uc'; }

compile() { # compile <file> → the interpreter's exit status; its output is in REPLY
	local file=$1 rc=0
	REPLY=$("${UCODE_CMD[@]}" -S -c -o "$SCRATCH" "$file" 2>&1) || rc=$?
	return "$rc"
}

# Controls that give the gate's "compiles" a meaning. Each must behave as expected or
# the gate refuses to run: an interpreter that did not enforce strict mode, or did not
# resolve imports at compile time, would pass every file for the wrong reason.
controls() { # controls <dir>
	local dir=$1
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
	# 3. the floor resolves: fs, ubus, uci and uloop.
	printf '%s\n' "import * as fs from 'fs'; import * as ubus from 'ubus'; import * as uci from 'uci'; import * as uloop from 'uloop';" \
		> "$dir/floor-control.uc"
	compile "$dir/floor-control.uc" || die 1 "control failed: the pinned interpreter cannot import the 25.12 floor modules: $REPLY"
	return 0
}

cmd_gate() {
	local file name rc=0 failed=0 total=0
	# In this order, so that each is reported as itself: the pin file (python3 only),
	# then what there is to compile, then the build tools.
	read_pins
	# Counted before anything is built: nothing to compile is not a pass, and a build
	# may need the network. NUL-delimited: a path with a space or a newline is one file.
	while IFS= read -r -d '' file; do total=$((total + 1)); done < <(tracked_uc)
	[ "$total" -gt 0 ] || die 2 "no tracked *.uc file found under $REPO_ROOT — is this a git checkout?"
	need_tools
	for name in "${ORDER[@]}"; do
		build_one "$name"
	done
	local version=${PIN_COMMIT[ucode]} floor=${FLOOR[package_version]:-unknown}
	# Not a local: the EXIT trap runs after this function has returned.
	SCRATCH_DIR=$(mktemp -d "${TMPDIR:-/tmp}/ucode-gate.XXXXXX")
	trap 'rm -rf "$SCRATCH_DIR"' EXIT
	SCRATCH="$SCRATCH_DIR/out.uco"
	log "gate: $PREFIX/bin/ucode (ucode $floor, commit $version: the interpreter OpenWrt ${FLOOR[release]:-25.12} release images ship)"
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
