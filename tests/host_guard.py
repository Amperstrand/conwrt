"""The unit tier never changes the host it runs on.

The account that runs these tests may have passwordless root, and a test
that leaves one call site unmocked does not fail — it runs. In the 28 hours
to 2026-12-27 the tier asked one workstation for 295 host commands as root
(`ip route del … dev en0`, `ip addr add … dev eth0`); every one failed only
because the machine has no `eth0` or `en0`. #1462 gave one file a guard. A
per-file guard leaves the class open — the next test, or the next module
nobody guarded, does it again — so this is the guard for the whole tier, in
three layers:

1. **The spawn guard** (`SpawnGuard`, installed by tests/conftest.py before
   collection, active for every test unless it opts in). Every process the
   Python code under test starts — `subprocess.run`/`Popen`/`call`/
   `check_call`/`check_output`, `os.system`, the `os.exec*`/`os.spawn*`
   family — is asked one question first: would this command change the host?
   A yes is refused before anything starts (`HostCommandRefused`), written
   down, and the test that reached it fails — once, by name, with the
   command. A refusal the code under test swallowed (an `except Exception`,
   a `finally`) fails the test just the same, from the record.
2. **PATH shims** (tests/host-guard-shims/, first on PATH for the tier).
   What starts WITHOUT going through those entry points — a child script's
   own children, a fork+exec, a pty — reaches a shim instead of the program:
   it logs the call (`CONWRT_HOST_GUARD_LOG`) and exits non-zero with one
   line. A `which("sudo")` finds the shim, and a probe that runs it
   (`sudo -n true`, `ip -V`) concludes "unavailable".
3. **The opt-in.** A test that MEANS a host command says so —
   `@pytest.mark.host_command(reason="…")`, with the reason required — or
   carries a tier marker (`integration`, `bench`, `live`): those tiers run
   on rigs and VMs, and get the real PATH for each test's duration. A whole
   run may say so with `--allow-host`. Anywhere else the right fix for a
   refusal is to stub the call site, not to opt in.

What the two layers cannot see, plainly — only the namespace closes these:
a child process that names a program by absolute path (`/usr/bin/ip`), or
brings its own PATH (`env={"PATH": "/usr/bin:/bin"}`); a shell told to run a
file (`sh script.sh` — its lines are not read); a stand-in wrapper that
builds the real program's path at run time, or a binary under pytest's temp
dir (one that names a listed program by absolute path, or `exec`s it, is
refused); a RENAMED COPY or hard link of a listed program (a symlink is
classified by its target; a copy under another name is read as its name);
an INTERPRETER'S OWN CODE (`python3 -c "open('/etc/x', 'w')"`, `perl -e
'system(…)'` — a child interpreter that writes a file or runs a program by
absolute path is in reach of neither layer; `awk`'s `system(…)` is read,
its `| "cmd"` and `getline` are not); a process started through none of the
entry points above (os.fork + exec in C, multiprocessing's spawn and fork
server, ctypes); a shell line whose words are built from variables, `sed
-i`, `awk -i inplace`; a program that runs a line of its own and is not in
the tables (`expect`, `socat EXEC:`); a mount namespace. So a single test
module may be run outside the namespace only after reading it — every spawn
stubbed — and the whole tier, outside the namespace, is never run on a
developer workstation. `make test` runs the tier under `unshare -U -r -n`
where the host allows one; by hand:

    unshare -U -r -n sh -c 'ip link set lo up; exec python3 -m pytest tests -m "not integration and not bench and not live"'

(The shims enter PATH when pytest starts — after the `ip` that brings `lo`
up. Putting tests/host-guard-shims on PATH by hand first makes THAT `ip` the
shim: `lo` stays down and every loopback test fails.) (AGENTS.md, "The
Unit Tier Never Changes the Host".) Outside every run that loads
tests/conftest.py: a test file run directly (`python tests/test_x.py`),
`make smoke`, the bats tests.

The classifier is a pure function of the argv (`host_command_reason`), and
the tier's own tests for it are tests/test_host_guard.py.
"""
from __future__ import annotations

import atexit
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple, NoReturn

import pytest

# ---------------------------------------------------------------------------
# The rule: what counts as a command that changes the host. Pure functions
# of the argv, asked directly by the guard's tests and by nothing else.
# ---------------------------------------------------------------------------

#: Programs that change the machine they run on, matched on the basename of
#: the command word — after any wrappers (see `WRAPPERS`). What an `ssh`
#: stand-in carries for the unit (`uci`, `apk`, an `mtd write` inside the
#: remote command line) is the unit's, not this host's, and goes on.
HOST_MUTATING_PROGRAMS: frozenset[str] = frozenset({
    # interfaces, addresses, routes, the packet filter, the queueing
    "ip", "ifconfig", "route", "nft", "iptables", "ip6tables", "ebtables",
    "tc", "brctl", "rfkill", "iw", "iwconfig", "ethtool", "sysctl",
    # privilege: what carries the rest of this list past "Permission denied"
    "sudo", "doas", "pkexec", "runuser", "su",
    # the host's own Wi-Fi, which `--suspend-wifi` switches off and on again
    "nmcli", "networksetup",
    # services, the kernel, its modules
    "systemctl", "service", "modprobe", "rmmod", "insmod",
    # storage: block devices, partitions, filesystems, mounts, the bootloader
    "dd", "mount", "umount", "losetup", "parted", "fdisk", "sfdisk", "wipefs",
    "blkdiscard", "mkswap", "swapon", "swapoff", "mdadm", "cryptsetup",
    "mtd", "flashcp", "flash_erase", "flash_eraseall", "mtd_debug", "nvram",
    "fw_setenv", "sysupgrade",
    # the network's own services — a second DHCP server on a shared segment is
    # a rogue one
    "udhcpc", "hostapd", "wpa_cli", "dnsmasq", "dhcpd", "odhcpd",
    # a capture on the host's interfaces
    "tcpdump",
    # power: the host itself
    "reboot", "poweroff", "halt", "shutdown",
    # processes that belong to other lanes, and accounts
    "pkill", "killall",
    "useradd", "userdel", "usermod", "groupadd", "groupdel", "groupmod",
    "passwd", "chpasswd", "chsh", "chfn", "crontab",
    # what schedules a command on this host for later
    "at", "atq", "atrm", "batch",
})
#: … and every `mkfs*` by prefix (`mkfs.ext4`, `mkfs.vfat`, …)
_PROGRAM_PREFIXES = ("mkfs",)
_SHELLS = frozenset({"sh", "bash", "dash", "ash", "zsh", "ksh"})
#: what carries the unit's own commands to the unit: the words behind one are
#: not this host's (`ssh root@192.168.1.1 'mtd write …'`)
_REMOTE_CLIENTS = frozenset({"ssh", "scp", "sftp", "dbclient", "sshpass"})


def _is_listed(program: str) -> bool:
    return program in HOST_MUTATING_PROGRAMS or program.startswith(_PROGRAM_PREFIXES)


#: a shell line's redirect and what it writes to: `>` and `>>`, and the forms
#: bash reads the same way — `>|` (noclobber's override) and `>&` (stdout and
#: stderr) — with an optional fd in front (`2>`), and the target as ONE word,
#: QUOTES INCLUDED — `""$HOME/.ssh/authorized_keys`, `/et""c/x`, `$'/etc/x'`:
#: the shell splices the quotes away and writes the path (review 2's P2). The
#: target is then asked of `is_system_path`, which strips them the same way:
#: `2>/dev/null` is on every second shell line and is not a change;
#: `>| /etc/x` and `>> ""$HOME/.bashrc` are.
_REDIRECT = re.compile(r""">>?[|&]?\s*([^ \t<>|&;\n)]+)""")
#: `x/../` inside a line: `/tmp/../etc/x` is `/etc/x`
_DOT_DOT_SEGMENT = re.compile(r"""/[^/\s"'<>|;&()]+/\.\./""")


class _Wrapper(NamedTuple):
    """How one wrapper spells its options, so the walk can step past them to
    the command they wrap. `short_value`: short options that take the NEXT
    word as their value (`nice -n 10`, `timeout -s KILL`). `long_value`: long
    options that take the next word unless written `--option=value`.
    `consumes`: non-option words the wrapper takes itself before the command
    (`timeout`'s DURATION). `assignments`: `NAME=VALUE` words before the
    command are the wrapper's (`env`). `shell_value`: options whose value is
    a command line of its own (`env -S "sudo reboot"`). An option none of
    these know stops the walk — and the words behind it are then all asked
    (`_argv_reason`), so a miss costs a false positive, never a pass."""

    short_value: frozenset[str] = frozenset()
    long_value: frozenset[str] = frozenset()
    consumes: int = 0
    assignments: bool = False
    shell_value: frozenset[str] = frozenset()
    shell_value_short: frozenset[str] = frozenset()


WRAPPERS: dict[str, _Wrapper] = {
    "env": _Wrapper(short_value=frozenset("uC"), long_value=frozenset({"--unset", "--chdir"}),
                    assignments=True, shell_value=frozenset({"--split-string"}), shell_value_short=frozenset("S")),
    "nohup": _Wrapper(),
    "exec": _Wrapper(),
    "time": _Wrapper(short_value=frozenset("of"), long_value=frozenset({"--output", "--format"})),
    "nice": _Wrapper(short_value=frozenset("n"), long_value=frozenset({"--adjustment"})),
    "timeout": _Wrapper(short_value=frozenset("sk"), long_value=frozenset({"--signal", "--kill-after"}), consumes=1),
    "setsid": _Wrapper(),
    "stdbuf": _Wrapper(short_value=frozenset("ioe"), long_value=frozenset({"--input", "--output", "--error"})),
    "xargs": _Wrapper(short_value=frozenset("adEILnPs"),
                      long_value=frozenset({"--arg-file", "--ignore-file", "--max-lines", "--max-args", "--max-procs",
                                           "--max-chars", "--delimiter"})),
    "command": _Wrapper(),
    "watch": _Wrapper(short_value=frozenset("egntxbcd"), long_value=frozenset({"--interval", "--exec", "--diffterm",
                                                                              "--color", "--exit"})),
    # `busybox <applet> …` and `toybox <applet> …`: the applet is the program,
    # run inside the binary — never through PATH, where the shims would be
    "busybox": _Wrapper(),
    "toybox": _Wrapper(),
    # `script -c '<shell line>'`: the value is a shell line of its own
    "script": _Wrapper(short_value=frozenset("c"), shell_value_short=frozenset("c")),
    # programs that run a command line of their own in a new session, window or
    # terminal: every word behind them is asked (`_LINE_RUNNERS` below)
    "tmux": _Wrapper(),
    "screen": _Wrapper(),
    "xterm": _Wrapper(),
    # `coproc [NAME] command …`: a shell keyword; every word behind it is asked
    "coproc": _Wrapper(),
    # Executors: programs that run a later argument as the command. Each
    # takes what it takes of its own (taskset's mask, chroot's root, flock's
    # file, strace's `-o file`), and what the tables do not know is covered
    # by the rule that every word behind a wrapper is asked. `eval` is not
    # here: the rest of its line is a shell line, asked as one (`_argv_ask`).
    "taskset": _Wrapper(short_value=frozenset("c"), consumes=1),
    "chroot": _Wrapper(consumes=1),
    "strace": _Wrapper(short_value=frozenset("beous")),
    "ltrace": _Wrapper(short_value=frozenset("beo")),
    "flock": _Wrapper(consumes=1),
    "ionice": _Wrapper(short_value=frozenset("cnp")),
    "chrt": _Wrapper(short_value=frozenset("p"), consumes=1),
    "systemd-run": _Wrapper(short_value=frozenset("up"),
                            long_value=frozenset({"--unit", "--property", "--uid", "--gid", "--setenv", "--slice",
                                                  "--working-directory"})),
    "parallel": _Wrapper(),
}
_WRAPPER_DEPTH = 16
#: the executors, for the record and the docs
EXECUTORS = ("taskset", "chroot", "strace", "ltrace", "flock", "ionice", "chrt", "systemd-run", "parallel")
#: programs that run a command line of their own (`tmux new-session -d
#: 'sudo reboot'`, `screen -dm sudo reboot`, `xterm -e sudo reboot`,
#: `coproc sudo …`): every word behind them is asked, quotes stripped and
#: split as the shell would. Not read: what an interpreter's own code does
#: (`awk 'BEGIN{system(…)}'` is read for `system(…)` alone; `perl -e`,
#: `python3 -c` are a stated limit).
LINE_RUNNERS = ("tmux", "screen", "xterm", "coproc")
_AWK_SYSTEM = re.compile(r"""\bsystem\(\s*(["'])(.*?)\1\s*\)""", re.DOTALL)

#: programs that change what a path operand names — refused when an operand
#: is a system path (`tee -a /etc/fstab`, `chmod 644 /etc/passwd`, `chattr +i
#: /etc/x`, `tar -cf /usr/a.tar dir`); `sed -i`, `awk -i inplace` and
#: `git config --system` are not read (a limit, stated)
_PATH_OPERAND_PROGRAMS = frozenset({"tee", "chown", "chgrp", "chmod", "rm", "rmdir", "truncate", "mkdir", "touch",
                                    "chattr", "setcap", "chcon", "tar"})
#: … and these, but only their LAST operand (or their directory option's
#: value), which is where they write
_DESTINATION_PROGRAMS = frozenset({"cp", "mv", "ln", "install", "rsync"})
#: where the system is: configured, booted from, stored, installed. `/var/tmp`
#: is not among them — a scratch directory any user may write, as /tmp is.
_SYSTEM_ROOTS = ("/proc/sys", "/sys", "/etc", "/boot", "/root", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32",
                 "/var/lib", "/var/spool", "/run", "/srv", "/opt")
#: what in a user's home is the account's: a write to any of these is a change
#: to the account itself, and needs no privilege at all — the developer's own
#: `>> ~/.ssh/authorized_keys` plants a key. Read for `~`, `$HOME`, `${HOME}`
#: and every `/home/<user>`; the first path component decides. `/root` is a
#: system root whole.
#: Left out on purpose: `.cache` — scratch (pytest's own basetemp may live
#: under it); `.local/share` — already inside `.local`; `.npmrc`, `.pypirc`,
#: `.curlrc`, `.wgetrc`, `.inputrc`, `.editorconfig` — tool preferences, not
#: code a login or a shell runs.
_HOME_SYSTEM = frozenset({".ssh", ".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".zshrc",
                          ".zshenv", ".zprofile", ".gitconfig", ".git-credentials", ".vimrc", ".vim", ".tmux.conf",
                          ".netrc", ".config", ".local", ".gnupg", ".docker", ".kube", ".aws"})
_HOME_PREFIXES = ("~/", "$HOME/", "${HOME}/")
_DEV_SINKS = frozenset({"null", "stdout", "stderr", "zero", "full"})


class HostCommandRefused(AssertionError):
    """A test reached a command that changes the host. Nothing was run."""


#: what a refusal says after the command: where to look, and what to do
REFUSED_ADVICE = (
    "The unit tests never change the machine that runs them: stub the call site that "
    "reaches it, or — where the test's purpose IS that command, on a rig or a VM — say "
    'so with @pytest.mark.host_command(reason="…") (tests/host_guard.py).')


class Ask(NamedTuple):
    """What the rule found. `programs`: the listed programs the command names
    in command position — what a stand-in of the test's own may answer for
    (SpawnGuard resolves them). `hard`: no stand-in answers for it — a
    redirect into the system, where the program is not what changes."""
    reason: str
    programs: tuple[str, ...] = ()
    hard: bool = False


def _words(args) -> list[str]:
    argv = [args] if isinstance(args, (str, bytes)) else list(args)
    return [part.decode(errors="replace") if isinstance(part, bytes) else str(part) for part in argv]


def _shown(args) -> str:
    """*args* as the command line a reader recognises."""
    return shlex.join(_words(args))


def _split_simple_commands(line: str) -> list[str]:
    """A shell line cut where one command ends and the next begins — `;`, `|`,
    `&`, a newline — outside quotes. What a `$(…)` holds stays with the
    command that holds IT, and is asked on its own too (`_host_pieces`)."""
    pieces: list[str] = []
    current: list[str] = []
    quote: str | None = None
    depth = 0
    for char in line:
        if quote:
            current.append(char)
            if char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        if depth == 0 and char in ";|&\n" and not (char in "|&" and "".join(current).rstrip().endswith(">")):
            # `>|` and `>&` are redirects, not a pipe or a background `&`
            pieces.append("".join(current))
            current = []
            continue
        current.append(char)
    pieces.append("".join(current))
    return pieces


def _substitution_spans(piece: str) -> list[tuple[int, int]]:
    """Where a simple command substitutes at run time — `$(…)`, bash's
    process substitution `<(…)` and `` `…` `` — which runs HERE, whatever
    client the command itself is: the (start, end) of each, parentheses and
    backticks included."""
    spans: list[tuple[int, int]] = []
    index = 0
    while index < len(piece):
        if piece.startswith(("$(", "<("), index):
            depth, end = 1, index + 2
            while end < len(piece) and depth:
                depth += piece[end] == "("
                depth -= piece[end] == ")"
                end += 1
            spans.append((index, end))
            index = end
        elif piece[index] == "`":
            end = piece.find("`", index + 1)
            if end < 0:
                break
            spans.append((index, end + 1))
            index = end + 1
        else:
            index += 1
    return spans


_LOOPBACK_DESTINATION = re.compile(r"^\[?(?:localhost\.?|::1|127\.\d+\.\d+\.\d+)\]?$")
#: ssh options that take the next word as their value
_SSH_VALUE_OPTIONS = frozenset({"-p", "-i", "-o", "-l", "-J", "-F", "-b", "-D", "-L", "-R", "-W", "-S", "-X", "-Y",
                                "-Q", "-e", "-c", "-C"})


def _loopback_command(words: list[str]) -> str | None:
    """The shell line an ssh/dbclient client in *words* would run on THIS
    host — its destination is loopback (`ssh localhost sudo reboot`,
    `sshpass -p x ssh 127.0.0.1 'sudo reboot'`) — or None when the
    destination is another machine. scp and sftp copy, and are asked by
    their path (`_LOOPBACK_COPY`, below)."""
    index = 0
    while index < len(words):
        client = os.path.basename(words[index].strip("\"'("))
        if client not in _REMOTE_CLIENTS:
            index += 1
            continue
        rest = words[index + 1:]
        while rest and rest[0].startswith("-"):
            option = rest.pop(0)
            if option in _SSH_VALUE_OPTIONS and rest:
                rest.pop(0)
        if not rest:
            return None
        if os.path.basename(rest[0].strip("\"'(")) in _REMOTE_CLIENTS:
            words, index = rest, 0              # `sshpass -p x ssh …`: the client it wraps
            continue
        if client in ("scp", "sftp"):
            return None
        destination = re.sub(r":\d+$", "", rest[0].split("@")[-1].strip("\"'"))
        if _LOOPBACK_DESTINATION.match(destination):
            return _unquote(" ".join(rest[1:]))
        return None
    return None


def _loopback_copy_targets(words: list[str]) -> list[str]:
    """scp/sftp operands that name loopback: `scp x localhost:/etc/x` writes
    /etc/x here. The `host:path` is read as the path."""
    targets = []
    for word in words:
        match = re.fullmatch(r"(?:[\w.-]+@)?(localhost|127\.\d+\.\d+\.\d+|\[::1\])(?::(\d+))?:(.*)", _unquote(word))
        if match and match.group(3):
            targets.append("/" + match.group(3).lstrip("/"))
    return targets


def _host_pieces(line: str) -> list[str]:
    """The line's simple commands, without what an ssh/scp/sftp client
    carries for the unit — the client's whole command, save what it
    substitutes, which runs here. `ssh root@… 'mtd write …'` is the unit's
    `mtd`; the `ip` after the `;` behind it, and the `$(ip …)` inside it,
    are still this host's — and so is everything a client whose destination
    is LOOPBACK carries (`ssh localhost 'sudo reboot'` runs on this
    machine): its command is asked as a line of its own, a scp to loopback
    as a copy into that path. Each substitution is a piece of its own, and
    is blanked out of the command that holds it."""
    kept: list[str] = []
    for piece in _split_simple_commands(line):
        words = piece.split()
        remote = bool(words) and os.path.basename(words[0].strip("\"'(")) in _REMOTE_CLIENTS
        for start, end in reversed(_substitution_spans(piece)):
            kept.append(piece[start + 2:end - 1] if piece.startswith(("$(", "<("), start) else piece[start + 1:end - 1])
            piece = piece[:start] + " " + piece[end:]
        if remote:
            here = _loopback_command(words)
            if here:
                kept.append(here)
            for target in _loopback_copy_targets(words):
                kept.append(f"cp -t {target} x")
        else:
            kept.append(piece)
    return kept


def _normalise(line: str) -> str:
    """`.` segments dropped, then `x/../` folded — in that order, or `./..`
    would fold to a `/` — so a system path cannot hide behind either:
    `/tmp/./../etc/x` is `/etc/x`."""
    line = line.replace("/./", "/")
    for _ in range(8):
        folded = _DOT_DOT_SEGMENT.sub("/", line)
        if folded == line:
            break
        line = folded
    return line


def _unquote(path: str) -> str:
    """What the shell leaves of a word's quotes: every `'` and `"` gone
    wherever they sit, and the `$` of bash's `$'…'` before one. `$HOME`
    keeps its `$` — it is not before a quote — so the variable is still
    read for what it names."""
    path = re.sub(r"\$(?=['\"])", "", path)
    return path.replace("'", "").replace('"', "")


def _normalise_path(path: str) -> str:
    """Quotes off — anywhere in the word, as the shell splices them — one
    leading slash however many there were, `.` dropped and `x/..` folded. A
    relative path stays relative: `etc/x` is not `/etc/x`."""
    path = _unquote(path.strip())
    parts: list[str] = []
    for segment in path.split("/"):
        if segment in ("", "."):
            continue
        if segment == ".." and parts:
            parts.pop()
            continue
        parts.append(segment)
    return ("/" if path.startswith("/") else "") + "/".join(parts)


def _home_relative(path: str) -> str | None:
    """*path* under a user's home, as the part after it — for `~/x`,
    `~alice/x`, `$HOME/x`, `${HOME}/x` and `/home/<user>/x`; None under none
    of them. The home directory itself is ``: `rm -rf ~` is a change too."""
    if path.startswith("~"):
        return path.partition("/")[2]
    if path in ("$HOME", "${HOME}"):
        return ""
    for prefix in _HOME_PREFIXES:
        if path.startswith(prefix):
            return path[len(prefix):]
    if path == "/home":
        return ""                      # every home's parent: rm -rf /home is a change too
    if path.startswith("/home/"):
        user, _, rest = path[len("/home/"):].partition("/")
        return rest if user else ""
    return None


def is_system_path(path: str) -> bool:
    """Is *path* where the system is configured, booted from, stored or
    installed — /proc/sys, /sys, /etc, /boot, /root, /usr, /bin, /sbin,
    /lib*, /var/lib, /var/spool, /run, /srv, /opt, and /dev save its sinks —
    or what in a user's home is the account's: ~/.ssh, the shell's startup
    files, ~/.config, ~/.local, ~/.gnupg, and the home directory itself
    (needs no privilege at all: the developer's own `>> ~/.bashrc`)?"""
    path = _normalise_path(path)
    home = _home_relative(path)
    if home is not None:
        return home == "" or home.split("/", 1)[0] in _HOME_SYSTEM
    if not path.startswith("/"):
        return False
    if path == "/dev" or path.startswith("/dev/"):
        if path == "/dev":
            return True
        return path[len("/dev/"):].split("/", 1)[0] not in _DEV_SINKS
    return any(path == root or path.startswith(root + "/") for root in _SYSTEM_ROOTS)


#: options whose value is a directory the program writes into (`cp -t /etc x`,
#: `mv --target-directory=/etc x`, `tar -C /etc -x -f a.tar`)
_DIRECTORY_OPTIONS = frozenset({"-t", "-T", "--target-directory", "--directory", "--target", "-C", "-dest-dir",
                                "--destination"})
_DIRECTORY_OPTION_PREFIXES = ("--target-directory=", "--directory=", "--target=", "--dest-dir=", "--destination=")


def _operands(rest: list[str], destination_only: bool) -> list[str]:
    """The path operands of a program: the words that are not options (and
    after `--`, all of them), and the values of its directory options; for
    the destination-only ones, the last — or, where a directory option names
    it, what those name."""
    operands: list[str] = []
    directories: list[str] = []
    end_of_options = False
    directory_option = False
    for word in rest:
        if directory_option:
            directories.append(word)
            directory_option = False
            continue
        if not end_of_options and word == "--":
            end_of_options = True
            continue
        if not end_of_options and word.startswith("-") and word != "-":
            if word in _DIRECTORY_OPTIONS:
                directory_option = True
            else:
                directories += [word[len(prefix):] for prefix in _DIRECTORY_OPTION_PREFIXES
                                if word.startswith(prefix)]
            continue
        operands.append(word)
    if destination_only:
        return directories if directories else operands[-1:]
    return operands + directories


def _path_operand_ask(program: str, rest: list[str]) -> Ask | None:
    """`tee`/`chown`/`chmod`/… naming a system path as an operand."""
    if program not in _PATH_OPERAND_PROGRAMS and program not in _DESTINATION_PROGRAMS:
        return None
    for operand in _operands(rest, program in _DESTINATION_PROGRAMS):
        if is_system_path(operand):
            return Ask(f"`{program}` names a system path ({operand})", (program,))
    return None


_FIND_EXEC = frozenset({"-exec", "-execdir", "-ok", "-okdir"})


def _find_exec_ask(rest: list[str]) -> Ask | None:
    """`find … -exec chmod 644 {} +`: what find runs is asked as a command of
    its own — up to its `{}`. And under a system path, whatever it runs is a
    write the rule cannot read: refused for the path."""
    if not any(word in _FIND_EXEC for word in rest):
        return None
    if any(is_system_path(word) for word in rest):
        return Ask("`find` runs something under a system path", ("find",))
    for position, word in enumerate(rest):
        if word in _FIND_EXEC and position + 1 < len(rest):
            wrapped = rest[position + 1:]
            if "{}" in wrapped:
                wrapped = wrapped[:wrapped.index("{}")]
            ask = _argv_ask(wrapped, shell=False)
            if ask is not None:
                return Ask(f"what `find` runs: {ask.reason}", ask.programs, ask.hard)
    return None


#: a redirection as one shell word: `>`, `2>>`, `<`, `>&`, with or without its path
_REDIRECTION = re.compile(r"^\d*[<>]+.*$")
#: `NAME=value` before a command: the shell's, not the program's
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
#: words that begin a command without being one
_KEYWORDS = frozenset({"then", "do", "else", "if", "elif", "while", "until", "for", "in", "esac", "fi",
                       "done", "function"})


def _tokens(piece: str) -> list[str]:
    """A simple command's words as the shell splits them: quotes and escapes
    spliced out, a quoted phrase one word (`X="a b" sudo reboot` is three
    words, and its command is sudo — a split on blanks made it `b`)."""
    try:
        return shlex.split(re.sub(r"\$(?=['\"])", "", piece), posix=True)
    except ValueError:           # an unbalanced quote — a blanked substitution took half of one
        return piece.split()


def _piece_words(piece: str) -> list[str]:
    """The words of one simple command that can name a program: past the
    shell's keywords, its `NAME=value` words and its redirections (with the
    path of a `>` written as a word of its own)."""
    words: list[str] = []
    path_of_redirection = False
    in_case = False
    for token in _tokens(piece):
        if path_of_redirection:
            path_of_redirection = False
            continue
        if _REDIRECTION.match(token):
            path_of_redirection = token[-1:] in "<>&|"
            continue
        bare = token
        while bare[:1] in ("(", "{", "!", "|", "&", ";"):
            bare = bare[1:]
        bare = _unquote(bare).replace("\\", "")     # what a blanked substitution left behind
        if not bare or _ASSIGNMENT.match(bare) or bare in _KEYWORDS:
            continue
        if in_case:
            if bare.endswith(")"):           # `case $x in a) cmd`: the command starts after the pattern
                in_case = False
            continue
        if bare in ("case", "select"):
            in_case = True
            continue
        words.append(bare)
    return words


def _shell_commands(line: str) -> list[list[str]]:
    """Each simple command of a shell line that runs on this host, as the
    words that can name its program — the program's own first."""
    return [words for piece in _host_pieces(line) if (words := _piece_words(piece))]


_QUOTED_SPAN = re.compile(r"""(["'])(.*?)\1""", re.DOTALL)


def _awk_system_ask(text: str) -> Ask | None:
    """`awk 'BEGIN{system("sudo reboot")}'`: what the program text hands to
    system(…) is a shell line on this host. awk's `| "cmd"` and `getline` are
    not read."""
    for found in _AWK_SYSTEM.finditer(text):
        ask = _shell_ask(found.group(2))
        if ask is not None:
            return Ask(f"as awk's system(…): {ask.reason}", ask.programs, ask.hard)
    return None


def _trap_actions(piece: str) -> list[str]:
    """What `trap` will run: its action — the first quoted span after the
    word, or the first word of its own that is not an option."""
    after = piece.split(None, 1)
    if len(after) < 2:
        return []
    quoted = _QUOTED_SPAN.search(after[1])
    if quoted is not None:
        return [quoted.group(2)]
    for word in after[1].split():
        if not word.startswith("-") and word not in ("EXIT", "INT", "TERM", "HUP", "ERR", "RETURN", "DEBUG", "0"):
            return [_unquote(word)]
    return []


def _shell_piece_ask(piece: str) -> Ask | None:
    """One simple command of a shell line, asked as an argv: the first word
    is the program — or whatever wrapper stands in front of it. `trap
    'sudo …' EXIT` runs its action on this host, now or at exit: asked as a
    line of its own."""
    words = _piece_words(piece)
    if not words:
        return None
    if words[0] == "trap":
        for action in _trap_actions(piece):
            ask = _shell_ask(action)
            if ask is not None:
                return Ask(f"as trap's action: {ask.reason}", ask.programs, ask.hard)
        return None
    if words[0] == "awk":
        ask = _awk_system_ask(piece)
        if ask is not None:
            return ask
    ask = _argv_ask(words, shell=False)
    if ask is not None:
        return ask
    return _shell_path_operand_ask(" ".join(words))


def _shell_path_operand_ask(line: str) -> Ask | None:
    """Read off a shell line: each path-operand program's own simple command
    and the words after it — and what a `find` runs."""
    for piece in _split_simple_commands(line):
        words = piece.split()
        for position, word in enumerate(words):
            program = os.path.basename(word.strip("\"'("))
            ask = _path_operand_ask(program, words[position + 1:])
            if ask is None and program == "find":
                ask = _find_exec_ask(words[position + 1:])
            if ask is not None:
                return ask
    return None


def _system_redirect(pieces: list[str]) -> str | None:
    """The first redirect among *pieces* whose target is a system path, as it
    is written — `> /etc/x`, `2>> /proc/sys/…`, `>| ~/.bashrc`, `>& /etc/x`,
    `> "$HOME/.ssh/authorized_keys"` — or None. The sinks (`2>/dev/null`)
    and every scratch path are not; a target the shell builds from a
    variable the rule cannot read is a limit."""
    for piece in pieces:
        for found in _REDIRECT.finditer(piece):
            if is_system_path(found.group(1)):
                return found.group(0).strip()
    return None


def _shell_ask(line: str) -> Ask | None:
    """Why a shell line must not run, or None when it may. Its simple commands
    are asked as argvs — a listed program in command position (behind a
    wrapper or an executor; after `eval`, the rest of the line as a line of
    its own), `tee`/`chmod`/`cp`/… with a system path, `find -exec` under one
    — and the whole line for a redirect into the system. A program the line
    merely mentions — `ubus list 'hostapd.*'`, `echo reboot`, `printf
    '{"ip": …'` — is not a program it runs."""
    shown = line[:160]
    normalised = _normalise(line)
    pieces = _host_pieces(normalised)
    asks: list[Ask] = []
    for piece in pieces:
        ask = _shell_piece_ask(piece) or _shell_path_operand_ask(piece)
        if ask is not None:
            asks.append(ask)
    redirect = _system_redirect(pieces)
    if redirect is not None:
        asks.append(Ask(f"its command line redirects into the system ({redirect}): {shown!r}", (), True))
    if not asks:
        return None
    hard = [ask for ask in asks if ask.hard]
    if hard:
        return hard[0]
    programs = tuple(dict.fromkeys(program for ask in asks for program in ask.programs))
    return Ask(f"its command line names `{programs[0]}`: {shown!r}", programs)


_NOEXEC = object()


def _shell_script_of(argv: list[str]) -> str | object | None:
    """What an `sh -c`/`bash -lc` invocation tells the shell to run; None
    when it does not say (`sh script.sh` runs a file — not seen); `_NOEXEC`
    when the shell is told not to run it at all (`sh -n -c …` parses)."""
    noexec = False
    for position, flag in enumerate(argv[1:], start=1):
        if not flag.startswith("-"):
            continue
        if flag.startswith("--"):
            if flag == "--noexec":
                noexec = True
            continue
        letters = flag[1:]
        if "c" in letters:
            script = argv[position + 1] if position + 1 < len(argv) else ""
            return _NOEXEC if (noexec or "n" in letters) else script
        if "n" in letters:
            noexec = True
    return None


def _walk_wrappers(argv: list[str]) -> tuple[int, str | None, str | None]:
    """Past every wrapper in *argv*, as far as they lead: the index of the
    command they wrap, and — when a wrapper's option value is a command line
    of its own (`env -S`) — that line instead of a command. Where the walk
    cannot tell (a wrapper with no command behind it), command is None."""
    position = 0
    for _ in range(_WRAPPER_DEPTH):
        if position >= len(argv) or os.path.basename(argv[position]) not in WRAPPERS:
            break
        table = WRAPPERS[os.path.basename(argv[position])]
        position += 1
        while position < len(argv):
            word = argv[position]
            if word == "--":
                position += 1
                break
            if word.startswith("--"):
                name, equals, value = word.partition("=")
                if name in table.shell_value:
                    following = argv[position + 1] if position + 1 < len(argv) else ""
                    return position, None, value if equals else following
                if name in table.long_value and not equals:
                    position += 2          # the option and its value
                    continue
                position += 1
                continue
            if word.startswith("-") and word != "-":
                letters = word[1:]
                consumed = False
                for index, letter in enumerate(letters):
                    if letter in table.shell_value_short:
                        # `env -S "sudo reboot"`: the value is a command line of its own
                        attached = letters[index + 1:]
                        if attached:
                            return position, None, attached
                        return (position, None, argv[position + 1]) if position + 1 < len(argv) else (position, None, "")
                    if letter in table.short_value:
                        # `-n 10`: the value is the next word — `-n10`: it is the rest of this one
                        position += 1 if letters[index + 1:] else 2
                        consumed = True
                        break
                if not consumed:
                    position += 1
                continue
            if table.assignments and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", word):
                position += 1
                continue
            if table.consumes > 0:
                table = table._replace(consumes=table.consumes - 1)
                position += 1
                continue
            break
    if position >= len(argv):
        return position, None, None
    return position, argv[position], None


def _argv_ask(argv: list[str], shell: bool) -> Ask | None:
    if not argv:
        return None
    program0 = os.path.basename(argv[0])
    if program0 == "command" and any(word in ("-v", "-V") for word in argv[1:3]):
        return None                 # `command -v sudo` asks where it is; nothing runs
    if program0 == "eval":
        # `eval sudo -n true`, `eval "eval sudo -n true"`: the rest is a shell
        # line of its own, asked as one — as often as it nests. Its arguments
        # are unquoted first, as eval's own word would have been before it
        # joined them (`eval $'sudo -n true'` is `sudo -n true` to eval).
        ask = _shell_ask(" ".join(_unquote(word) for word in argv[1:]))
        if ask is not None:
            return Ask(f"behind `eval`: {ask.reason}", ask.programs, ask.hard)
        return None
    position, command, shell_line = _walk_wrappers(argv)
    behind = f" (behind `{program0}`)" if position else ""
    if shell_line is not None:
        ask = _shell_ask(shell_line)
        if ask is not None:
            return Ask(f"behind `{program0}`: {ask.reason}", ask.programs, ask.hard)
    if command is not None:
        program = os.path.basename(command)
        if _is_listed(program):
            return Ask(f"`{program}` changes the host it runs on{behind}", (program,))
        if program in _SHELLS:
            script = _shell_script_of(argv[position:])
            if script is _NOEXEC:
                return None
            if script is not None:
                ask = _shell_ask(script)
                if ask is not None:
                    return Ask(f"behind `{program0}`: {ask.reason}" if position else ask.reason, ask.programs, ask.hard)
        ask = _path_operand_ask(program, argv[position + 1:])
        if ask is None and program == "find":
            ask = _find_exec_ask(argv[position + 1:])
        if ask is not None:
            return ask
    if position > 0:
        # The words behind a wrapper are all asked, even where the walk did not
        # land on them: an option the tables do not know must not let one
        # through. Read as the shell reads them — quotes and escapes spliced
        # out, a quoted phrase split on its blanks (`tmux new-session -d
        # 'sudo reboot'`) — except what an ssh/scp/sftp client carries, which
        # is the unit's.
        for word in argv[1:]:
            program = os.path.basename(word.strip("\"'("))
            if program in _REMOTE_CLIENTS:
                break
            # A line runner's words are a command split on its blanks
            # (`tmux new-session -d 'sudo reboot'`); every other wrapper's are
            # taken whole — a `sh -c` script behind `busybox` is a line, asked
            # by command position, not a bag of words (`at` in its prose).
            parts = [program]
            if program0 in LINE_RUNNERS:
                parts += [os.path.basename(part) for part in _unquote(word).replace("\\", "").split()]
            for part in parts:
                if _is_listed(part):
                    return Ask(f"`{part}` changes the host it runs on (behind `{program0}`)", (part,))
    if program0 == "awk":
        ask = _awk_system_ask(" ".join(argv[1:]))
        if ask is not None:
            return ask
    if shell:
        return _shell_ask(" ".join(argv))
    return None


def ask_of(args, shell: bool = False, executable: str | None = None) -> Ask | None:
    """Why *args* must not run under the unit tests — the rule, as the guard
    reads it (`host_command_reason` is its text) — or None when they may.

    * a program that changes the host is the command word, by basename:
      argv[0] itself, or whatever the wrappers in front of it wrap — `env`,
      `nohup`, `exec`, `time`, `nice`, `timeout`, `setsid`, `stdbuf`, `xargs`,
      `command`, `watch`, `busybox`, and the executors `taskset`, `chroot`,
      `strace`, `ltrace`, `flock`, `ionice`, `chrt`, `systemd-run`,
      `parallel` — however many there are and with options of their own
      (`nice -n 10 sudo reboot`, `env FOO=1 timeout 5 ip …`, `taskset -c 0
      sudo reboot`); after `eval` the rest is a shell line of its own, as
      often as it nests; what schedules a command (`at`, `batch`, `crontab`)
      is listed. `sudo` is listed, so nothing reaches `ip` through it either. Behind a
      wrapper every word is asked, not only the one the walk lands on: an
      option the tables do not know must not let one through, and the odd
      `nohup echo sudo` refused is the price (`command -v sudo` asks where a
      program is and runs nothing; what an ssh/scp client carries is the unit's);
    * `executable=` (Popen): the program actually run, in place of argv[0];
    * `sh -c`/`bash -c`, and `shell=True`/`os.system`: each simple command of
      the line is asked as an argv — a listed program in command position
      (not one the line merely mentions), `tee`/`chmod`/`cp`/… writing a
      system path, `find -exec` under one — and the whole line for a redirect
      into /proc/sys, /sys, /etc, /boot or /dev (the sinks excepted; one
      slash or several; `>|` and `>&` are `>`), into the rest of the system
      (/root, /usr, /lib*, /bin, /sbin, /var/lib, /var/spool, /run, /srv,
      /opt) or into the account's own files (~/.ssh, the shell's startup
      files, ~/.config, ~/.local, ~/.gnupg — read for `~`, `$HOME` and every
      `/home/<user>`), or has `tee`/`chmod`/`cp`/`tar`/… write a system path
      (their directory options included: `cp -t /etc x`). What an ssh/scp/sftp
      client carries for the unit is not this host's; what it substitutes,
      `$(…)`, is. `sh -n -c` runs nothing;
    * `mkfs*` by prefix; `chown`/`chmod`/`tee`/… only when an operand is a
      system path; `sed -i`, `awk -i inplace`, `git config --system` and a
      shell line whose words are built from variables are not read.
    """
    argv = _words(args)
    if not argv:
        return None
    if shell and isinstance(args, (str, bytes)):
        return _shell_ask(argv[0])        # `shell=True` with a string: the line, not a program name
    if executable is not None:
        in_place_of_argv0 = _argv_ask([str(executable), *argv[1:]], shell)
        if in_place_of_argv0 is not None:
            return in_place_of_argv0
    return _argv_ask(argv, shell)


def host_command_reason(args, shell: bool = False, executable: str | None = None) -> str | None:
    """Why *args* must not run under the unit tests, or None when they may
    (ask_of, as text)."""
    ask = ask_of(args, shell, executable)
    return None if ask is None else ask.reason


# ---------------------------------------------------------------------------
# Read-only or mutating — for the record, not for the rule: the guard refuses
# `ip addr show` as it refuses `ip addr add` (the host is not the tests' to
# read either; the reading is how the writing happened), and the measurement
# says which was which.
# ---------------------------------------------------------------------------

#: program → the words that make it mutate; none found means it only read
_MUTATING_WORDS: dict[str, frozenset[str]] = {
    "ip": frozenset({"add", "del", "delete", "set", "change", "replace", "append", "flush", "exec", "netns"}),
    "route": frozenset({"add", "del", "delete", "flush"}),
    "nft": frozenset({"add", "delete", "insert", "replace", "flush", "reset", "-f", "--file"}),
    "iptables": frozenset({"-A", "-I", "-D", "-R", "-F", "-Z", "-N", "-X", "-P", "--append", "--insert",
                           "--delete", "--flush", "--policy", "-t"}),
    "ip6tables": frozenset({"-A", "-I", "-D", "-R", "-F", "-Z", "-N", "-X", "-P", "--append", "--insert",
                            "--delete", "--flush", "--policy", "-t"}),
    "sysctl": frozenset({"-w", "--write"}),
    "tc": frozenset({"add", "del", "delete", "change", "replace", "qdisc"}),
    "brctl": frozenset({"addbr", "delbr", "addif", "delif"}),
    "iw": frozenset({"set", "connect", "disconnect"}),
    "rfkill": frozenset({"block", "unblock"}),
    "nmcli": frozenset({"off", "on", "down", "up", "add", "delete", "del", "modify", "connect", "disconnect",
                        "monitor"}),
    "networksetup": frozenset({"-setairportpower", "-set"}),
    "systemctl": frozenset({"start", "stop", "restart", "reload", "enable", "disable", "mask", "daemon-reexec",
                            "daemon-reload", "edit", "set-default", "link", "revert", "kill"}),
}
_SUDO_OPTIONS_WITH_VALUE = frozenset({"-u", "-g", "-C", "-D", "-r", "-t", "-T", "-p", "-S", "-A", "-U"})
#: what `sudo` may run without changing anything — a probe (`sudo -n true`), a read
_HARMLESS = frozenset({"true", "false", "test", "[", "echo", "printf", "id", "whoami", "cat", "ls", "head", "tail",
                      "grep", "egrep", "wc", "stat", "which", "uname", "pwd", "date"})


def _sudo_kind(words: list[str]) -> str:
    """What `sudo … <command>` does: its own options dropped, the command's kind —
    and as root, a harmless program reads while anything else is taken to write."""
    rest = list(words)
    while rest and rest[0].startswith("-"):
        option = rest.pop(0)
        if option in _SUDO_OPTIONS_WITH_VALUE and rest:
            rest.pop(0)
    if not rest:
        return "read-only"
    if _is_listed(os.path.basename(rest[0])):
        return host_command_kind(rest)
    return "read-only" if os.path.basename(rest[0]) in _HARMLESS else "mutating"


def host_command_kind(args) -> str:
    """`"mutating"` or `"read-only"`: what a refused command would have done
    to the host. Unknown words count as mutating — the table errs toward
    saying a command changed something, never toward saying it did not."""
    argv = _words(args)
    position, command, shell_line = _walk_wrappers(argv)
    if shell_line is not None:
        return _shell_line_kind(shell_line)
    if command is None:
        return "mutating"
    rest = argv[position + 1:]
    program = os.path.basename(command)
    if program == "sudo":
        return _sudo_kind(rest)
    if program in _SHELLS:
        script = _shell_script_of(argv[position:])
        if script is _NOEXEC:
            return "read-only"             # `sh -n -c`: parsed, not run
        return _shell_line_kind(script) if script is not None else "mutating"
    if program == "ifconfig":
        # `ifconfig en6` reads; a second word (`ifconfig eth0 192.168.1.254`) sets
        words = [word for word in rest if not word.startswith("-")]
        return "read-only" if len(words) <= 1 else "mutating"
    if program == "sysctl":
        return "mutating" if any("=" in word for word in rest) else _by_words(program, rest)
    if program == "tcpdump":
        return "read-only"
    return _by_words(program, rest)


def _by_words(program: str, rest: list[str]) -> str:
    words = _MUTATING_WORDS.get(program)
    if words is None:
        return "mutating"
    return "mutating" if any(word in words for word in rest) else "read-only"


def _shell_line_kind(line: str) -> str:
    normalised = _normalise(line)
    pieces = _host_pieces(normalised)
    kinds = [_command_kind(words) for words in _shell_commands(line)]
    if _system_redirect(pieces) is not None or any(_shell_path_operand_ask(p) is not None for p in pieces):
        kinds.append("mutating")
    return "mutating" if not kinds or "mutating" in kinds else "read-only"


def _command_kind(words: list[str]) -> str:
    """One simple command of a shell line: the kind of what its program does
    with the words after it (past the wrappers in front of it)."""
    _, command, _ = _walk_wrappers(words)
    if command is None:
        return "read-only"
    program = os.path.basename(command)
    if program == "sudo":
        return _sudo_kind(words[words.index(command) + 1:])
    return host_command_kind([program, *words[words.index(command) + 1:]])


# ---------------------------------------------------------------------------
# The shims: one committed executable per program (tests/host-guard-shims/),
# first on PATH for the tier. Written by `python tests/host_guard.py
# --write-shims`; a test fails if the directory and this list disagree.
# ---------------------------------------------------------------------------

SHIM_DIR = Path(__file__).resolve().parent / "host-guard-shims"
SHIM_EXIT = 126        # found by which(), refused as "not executable here"
SHIM_MESSAGE = "conwrt tests: '{program}' is refused: the unit tier does not change the host (see tests/conftest.py)"
#: `toybox` is shimmed though it is a wrapper, not a listed program: its
#: applets run inside the binary, never through PATH, so a toybox on the host
#: is the one way a listed program is reached without the shims seeing it.
#: Nothing in the tree runs toybox; a test that needs it writes a stand-in.
SHIM_PROGRAMS: tuple[str, ...] = tuple(sorted(
    set(HOST_MUTATING_PROGRAMS)
    | {"mkfs", "mkfs.ext2", "mkfs.ext3", "mkfs.ext4", "mkfs.vfat", "mkfs.fat", "mkfs.xfs", "mkfs.btrfs",
       "mkfs.ntfs", "mkfs.minix", "mkfs.cramfs"}
    | {"ip6tables", "ebtables", "toybox"}))


def shim_source(program: str) -> str:
    """The whole shim for *program*: it writes one line to the tier's log
    (`CONWRT_HOST_GUARD_LOG`: test, program, arguments), says one line on
    stderr, and exits non-zero — so a probe that RUNS the program, as a
    `which()` cannot, concludes "unavailable"."""
    return (
        "#!/bin/sh\n"
        f"# conwrt unit-tier PATH shim for `{program}` — written by `python tests/host_guard.py --write-shims`;\n"
        "# do not edit. The tier puts this directory first on PATH (tests/conftest.py): a child process\n"
        f"# that reaches `{program}` without going through the spawn guard is refused here, and logged.\n"
        "printf '%s\\t" + program + "\\t%s\\n' \"${PYTEST_CURRENT_TEST:-<no test>}\" \"$*\" "
        ">> \"${CONWRT_HOST_GUARD_LOG:-/dev/null}\" 2>/dev/null\n"
        f'echo "{SHIM_MESSAGE.format(program=program)}" >&2\n'
        f"exit {SHIM_EXIT}\n"
    )


def write_shims(directory: Path = SHIM_DIR) -> list[Path]:
    """(Re)write every shim into *directory*; the paths written."""
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    for program in SHIM_PROGRAMS:
        shim = directory / program
        shim.write_text(shim_source(program))
        shim.chmod(0o755)
        written.append(shim)
    return written


def check_shims(directory: Path = SHIM_DIR) -> list[str]:
    """What is wrong with the shim directory, for the session start to refuse
    on: a shim missing or not executable, or a file that is no shim."""
    wrong = []
    for program in SHIM_PROGRAMS:
        shim = directory / program
        if not shim.is_file():
            wrong.append(f"{shim} is missing")
        elif not os.access(shim, os.X_OK):
            wrong.append(f"{shim} is not executable")
    if directory.is_dir():
        for entry in directory.iterdir():
            if entry.name not in SHIM_PROGRAMS:
                wrong.append(f"{entry} is not a shim (python tests/host_guard.py --write-shims names them)")
    return wrong


# ---------------------------------------------------------------------------
# The spawn guard: between the code under test and every process it starts.
# ---------------------------------------------------------------------------

#: the leaves every exec goes through: os.execl*/spawnl* call the v-forms,
#: which look the names up in the os module at call time
_EXEC_FAMILY: dict[str, Callable[[tuple], list]] = {
    "execv": lambda a: [a[0], *a[1]], "execve": lambda a: [a[0], *a[1]],
    "execvp": lambda a: [a[0], *a[1]], "execvpe": lambda a: [a[0], *a[1]],
    "spawnv": lambda a: list(a[2]), "spawnve": lambda a: list(a[2]),
    "spawnvp": lambda a: list(a[2]), "spawnvpe": lambda a: list(a[2]),
    "posix_spawn": lambda a: list(a[1]), "posix_spawnp": lambda a: list(a[1]),
}
#: the entry points every spawn of the conwrt code goes through, by (module, name)
ENTRY_POINTS = (
    ("subprocess", "run"), ("subprocess", "Popen"), ("subprocess", "call"),
    ("subprocess", "check_call"), ("subprocess", "check_output"), ("os", "system"),
)


@dataclass(eq=False)
class Refusal:
    """One command that was asked and refused: what, why, by whom — and
    whether a report has carried it already (eq=False: known by identity)."""
    command: str
    reason: str
    entry: str
    test: str
    kind: str
    raised: HostCommandRefused
    reported: bool = False


#: Where a test's own stand-ins live: a program that resolves under one of
#: these (pytest's temp dir, which the session sets at start) is the test's,
#: not the host's — a fake `tcpdump` written to tmp_path and put first on PATH
#: is a stub, and the guard does not refuse it. It is read first: one that
#: `exec`s a listed program, or names it by absolute path, is a pass-through
#: with the test's blessing, and is refused like the program (`_pass_through`).
STAND_IN_ROOTS: tuple[Path, ...] = ()


def _path_of(env) -> str:
    """The PATH a child would resolve through: the one it is given, else this process's."""
    if env is not None:
        try:
            return str(env.get("PATH") or os.environ.get("PATH", os.defpath))
        except AttributeError:
            pass
    return os.environ.get("PATH", os.defpath)


def _symlinked_listed(program: str) -> str | None:
    """When *program* is a path to a symlink whose target is a listed program
    — `/tmp/notsudo` -> `/usr/bin/sudo`, setuid through the link — the
    target. A copy or a hard link under another name is not seen."""
    if os.sep not in program or not os.path.islink(program):
        return None
    target = os.path.realpath(program)
    return target if _is_listed(os.path.basename(target)) else None


#: a stand-in is read as text, up to this much; past it, or binary, it is not
#: read as a stand-in at all
_STAND_IN_MAX_BYTES = 64 * 1024
_PASS_THROUGH_EXEC = re.compile(r"""\bexec\s+(["']?)([\w./-]+)\1""")
_PASS_THROUGH_PATH = re.compile(r"""(?<![\w-])/(?:[\w.-]+/)*[\w.-]+""")
STAND_IN = "stand-in"


def _pass_through(resolved: Path) -> str | None:
    """Why the file at *resolved* is not a stand-in but a pass-through to the
    host's program, or None when it reads as a stand-in: it `exec`s a listed
    program, or names one by absolute path (`exec /usr/bin/ip "$@"`). A
    binary, or a file too large to read, is not read as a stand-in either.
    What this cannot see: a wrapper that builds the real program's path at
    run time, or brings a PATH of its own."""
    try:
        if resolved.stat().st_size > _STAND_IN_MAX_BYTES:
            return f"{resolved.name} is too large to read as a stand-in"
        data = resolved.read_bytes()
    except OSError:
        return f"{resolved} cannot be read"
    if b"\0" in data:
        return f"{resolved.name} is a binary"
    text = data.decode("utf-8", errors="replace")
    for found in _PASS_THROUGH_EXEC.finditer(text):
        if _is_listed(os.path.basename(found.group(2))):
            return f"it execs `{found.group(2)}`"
    for found in _PASS_THROUGH_PATH.finditer(text):
        if _is_listed(os.path.basename(found.group(0))):
            return f"it names the host's `{found.group(0)}`"
    return None


def _stand_in_verdict(program: str, path: str) -> str | None:
    """None: *program* does not resolve, through *path*, to a file under a
    stand-in root — the question stands. STAND_IN: it does, and reads as the
    test's own. Anything else: why it is a pass-through to the host's program
    instead, and must be refused like one."""
    if not STAND_IN_ROOTS or not program:
        return None
    found = program if os.sep in program else shutil.which(program, path=path)
    if not found:
        return None
    resolved = Path(found).resolve()
    if not any(resolved.is_relative_to(root) for root in STAND_IN_ROOTS):
        return None
    return _pass_through(resolved) or STAND_IN


class SpawnGuard:
    """Between the code under test and every process it could start.

    Each entry point the conwrt code spawns through is replaced for the life
    of the guard by a recorder. It asks every request one question (`ask_of`);
    a command that would change the host is written down (`refusals`) and —
    in `enforce` mode — `HostCommandRefused` is raised BEFORE anything
    starts. In `record` mode nothing is raised: the command goes on to
    whatever the entry point held before (the shims still refuse at the
    child), and `refusals` is the measurement. `stop()` puts everything back;
    `start()` sits on top of an outer guard or stub too.

    A program that resolves — through the PATH the child is given — to a
    file under pytest's temp dir is a stand-in the test wrote
    (`tmp_path/tcpdump`, first on PATH): it is the test's, not the host's,
    and is not asked. What the question names is the program in command
    position; what it asks hard is a redirect into the system, which no
    stand-in answers for.

    The entry points: `subprocess.Popen.__init__` — patched on the class
    itself, so a reference bound before the guard is asked as well, and so
    are `run`, `call`, `check_call`, `getoutput`, `os.popen` and asyncio,
    which all construct a Popen; each of `subprocess.run`/`call`/`check_call`/
    `check_output` in its own name too (a stand-in of those is what the
    recorder wraps, and that is what the guard's own tests are made of);
    `os.system`; and `os.execv*`/`os.spawnv*`/`os.posix_spawn*`.

    `active` is the switch the opt-in flips: a test that opted in is not
    asked. Its limits are the module's (os.fork + exec, a pty, ctypes,
    another interpreter) — the shims catch the children of those.
    """

    MODES = ("enforce", "record")

    def __init__(self, mode: str = "enforce", keep_asked: bool = True) -> None:
        if mode not in self.MODES:
            raise ValueError(f"guard mode {mode!r} is not one of {self.MODES}")
        self.mode = mode
        self.active = True
        self.asked: list[tuple[str, object]] = []        # (entry point, args), in order
        self.refusals: list[Refusal] = []
        self.stand_ins = 0                               # commands that went to a stand-in of the test's
        self._keep_asked = keep_asked
        self._patches: list[tuple[object, str, object]] = []
        self._inflight = threading.local()
        self.pid = os.getpid()                           # the process that started the guard
        self.fork_log: Path | None = None                # where a forked copy writes its refusals

    # -- life ---------------------------------------------------------------
    def start(self) -> None:
        assert not self._patches, "the spawn guard is already started"
        self.pid = os.getpid()
        popen = subprocess.Popen
        if isinstance(popen, type):
            self._patch(popen, "__init__", self._popen_init(popen.__init__))
        for name in ("run", "call", "check_call", "check_output"):
            self._patch(subprocess, name, self._recorder(name, getattr(subprocess, name)))
        self._patch(os, "system", self._system(os.system))
        for name, argv_of in _EXEC_FAMILY.items():
            real = getattr(os, name, None)
            if real is not None:
                self._patch(os, name, self._exec(name, argv_of, real))

    def stop(self) -> None:
        while self._patches:
            owner, name, saved = self._patches.pop()
            setattr(owner, name, saved)

    def _patch(self, owner: object, name: str, new) -> None:
        self._patches.append((owner, name, getattr(owner, name)))
        setattr(owner, name, new)

    # -- the question --------------------------------------------------------
    def refuse(self, args, reason: str, entry: str = "?") -> NoReturn:
        """Refused: nothing starts. Raises — and the command is written down
        first, so a cleanup can fail the test on the record."""
        self.record(args, reason, entry)
        raise self.refusals[-1].raised

    def record(self, args, reason: str, entry: str, shell: bool = False) -> Refusal:
        """Written down as refused; the exception is raised only in enforce mode."""
        words = _words(args)
        kind = host_command_kind(["sh", "-c", *words]) if shell else host_command_kind(words)
        refusal = Refusal(_shown(args), reason, entry, _here(), kind,
                          HostCommandRefused(f"refused to run a command that changes the host: {_shown(args)} — "
                                             f"{reason}. {REFUSED_ADVICE}"))
        self.refusals.append(refusal)
        if self.fork_log is not None and os.getpid() != self.pid:
            self._note_forked(refusal)
        if self.mode == "enforce":
            raise refusal.raised
        return refusal

    def _note_forked(self, refusal: Refusal) -> None:
        """This guard is a forked copy's (os.fork, multiprocessing's fork, a
        pty's child): its refusal would stay here, and the parent would see
        only a child that failed. One line to the fork log, which the
        parent's report step reads for the test it names."""
        try:
            with open(self.fork_log, "a", encoding="utf-8") as handle:    # type: ignore[arg-type]
                handle.write(json.dumps({"test": refusal.test, "command": refusal.command, "reason": refusal.reason,
                                         "pid": os.getpid()}) + "\n")
        except OSError:
            pass

    def _asked(self, entry: str, args, shell: bool = False, executable: str | None = None,
               env: object = None) -> None:
        """A request reached *entry*: written down, and refused if it would
        change the host. Returns only when the command may go on — asked of
        nothing when the program is a stand-in the test wrote under pytest's
        temp dir, resolved through the PATH the child is given; refused as
        the program itself when that stand-in passes through to it."""
        if not self.active:
            return
        if self._keep_asked:
            self.asked.append((entry, args))
        argv = _words(args)
        if argv and (linked := _symlinked_listed(argv[0])):
            self.record(args, f"`{argv[0]}` is a link to `{linked}`", entry, shell)
        ask = ask_of(args, shell, executable)
        if ask is None:
            return
        if not ask.hard:
            path = _path_of(env)
            if argv and (verdict := _stand_in_verdict(argv[0], path)):
                if verdict != STAND_IN:
                    self.record(args, f"a stand-in under pytest's temp dir that passes through to the host's "
                                      f"program: {verdict}", entry, shell)
                self.stand_ins += 1
                return
            if ask.programs:
                verdicts = [_stand_in_verdict(program, path) for program in ask.programs]
                through = [verdict for verdict in verdicts if verdict not in (None, STAND_IN)]
                if through:
                    self.record(args, f"{ask.reason}; and a stand-in under pytest's temp dir passes through to "
                                      f"the host's program: {through[0]}", entry, shell)
                if all(verdict == STAND_IN for verdict in verdicts):
                    self.stand_ins += 1
                    return
        self.record(args, ask.reason, entry, shell)

    # -- what stands in for an entry point --------------------------------
    def _popen_init(self, real_init):
        guard = self

        def init(popen_self, args, *more, **kwargs):
            # "No child" is said first, so a refusal that raises before the
            # real __init__ runs leaves Popen's own __del__ nothing to look for.
            popen_self._child_created = False   # type: ignore[attr-defined]
            # Asked already by run/call/check_call/check_output — the same
            # object, on its way through: asked once, not twice.
            if getattr(guard._inflight, "args", None) is not args:
                guard._asked("subprocess.Popen", args, kwargs.get("shell", False), kwargs.get("executable"),
                             kwargs.get("env"))
            # Popen's own exec (os.posix_spawn on Python 3.13) is not a second ask
            guard._inflight.popen = True
            try:
                real_init(popen_self, args, *more, **kwargs)
            finally:
                guard._inflight.popen = False

        return init

    def _recorder(self, name: str, real):
        guard = self

        def run(args, *more, **kwargs):
            guard._asked(f"subprocess.{name}", args, kwargs.get("shell", False), kwargs.get("executable"),
                         kwargs.get("env"))
            guard._inflight.args = args
            try:
                return real(args, *more, **kwargs)
            finally:
                guard._inflight.args = None

        return run

    def _system(self, real):
        guard = self

        def system(command):
            # os.system(command) is /bin/sh -c command: asked as that.
            guard._asked("os.system", ["sh", "-c", command])
            return real(command)

        return system

    def _exec(self, name: str, argv_of: Callable[[tuple], list], real):
        guard = self

        def spawn(*args, **kwargs):
            # keyword arguments pass through: Python 3.13's Popen calls
            # os.posix_spawn(…, setsigdef=…); path, argv and env stay positional
            # (env third, where the entry point takes one). Popen's own exec is
            # not a second ask — Popen.__init__ was asked.
            if not getattr(guard._inflight, "popen", False):
                env = args[2] if len(args) > 2 else None
                guard._asked(f"os.{name}", argv_of(args), env=env)
            return real(*args, **kwargs)

        return spawn


def _here() -> str:
    """The test being run, as pytest names it — or `<collection>`: a module's
    import-time code is nobody's test."""
    return os.environ.get("PYTEST_CURRENT_TEST") or "<collection>"


def _test_of(tag: str) -> str:
    """The test a tag names. Only the trailing phase comes off."""
    return re.sub(r" \((?:call|setup|teardown)\)$", "", tag)


# ---------------------------------------------------------------------------
# The session: installed by tests/conftest.py (pytest_configure) — the spawn
# guard and the shims, for the whole tier, from before collection to the end.
# ---------------------------------------------------------------------------

TIER_MARKERS = ("integration", "bench", "live")
MARKER = "host_command"
#: what a reason cannot be: a few words at least, and not these — a
#: placeholder says nothing about what the test does to the host
_PLACEHOLDER_WORDS = frozenset({"x", "todo", "n", "a", "na", "reason", "tbd", "test", "why", "blah", "placeholder",
                                "xxx", "foo", "bar", "baz"})


def _is_a_reason(why: str) -> bool:
    """Three words at least, ONE of them a real word — letters, three or
    more, not a placeholder (`"x y z"` and `"1 2 3"` are counts, not
    reasons) — and not every one of them a placeholder's."""
    words = re.findall(r"[^\W_]+", why.lower())
    real = [word for word in words if word.isalpha() and len(word) >= 3 and word not in _PLACEHOLDER_WORDS]
    return len(words) >= 3 and bool(real)


MODE_ENV = "CONWRT_HOST_GUARD"            # enforce (the default) | record
RECORD_ENV = "CONWRT_HOST_GUARD_RECORD"   # a file: every refusal, one JSON line each
SHIM_LOG_ENV = "CONWRT_HOST_GUARD_LOG"

_sessions: list[_Session] = []            # a stack: a run started from a test nests


def _with_shims(path: str) -> str:
    """*path* with the shim directory in front — once."""
    if path.split(os.pathsep, 1)[0] == str(SHIM_DIR):
        return path
    return f"{SHIM_DIR}{os.pathsep}{path}" if path else str(SHIM_DIR)


def _without_shims(path: str) -> str:
    """*path* without the shim directory, wherever it sits; everything else —
    whatever was put there since — stays, in its order."""
    return os.pathsep.join(entry for entry in path.split(os.pathsep) if entry != str(SHIM_DIR))


class _Session:
    def __init__(self, config: pytest.Config) -> None:
        self.config = config
        self.mode = os.environ.get(MODE_ENV, "enforce")
        if self.mode not in SpawnGuard.MODES:
            raise pytest.UsageError(f"{MODE_ENV}={self.mode!r} is not one of {SpawnGuard.MODES}")
        self.allow_all = bool(config.getoption("--allow-host"))
        self.guard = SpawnGuard(mode=self.mode, keep_asked=False)
        self.opted_in: str | None = None
        self.notes: list[str] = []
        self.shim_log: Path | None = None
        self._shim_lines_seen = 0
        self._shim_consumed: set[int] = set()
        self._judged_shim_lines = 0
        self._stand_in_roots_before: tuple[Path, ...] = STAND_IN_ROOTS
        self.fork_log: Path | None = None
        self._fork_lines_seen = 0
        self._fork_consumed: set[int] = set()
        self._judged_fork_lines = 0

    # -- start and end -------------------------------------------------------
    def start(self) -> None:
        wrong = check_shims(SHIM_DIR)
        if wrong:
            raise pytest.UsageError("the unit tier's host shims are not in place (tests/host-guard-shims/):\n  "
                                    + "\n  ".join(wrong))
        factory = getattr(self.config, "_tmp_path_factory", None)
        base = Path(factory.getbasetemp()) if factory is not None else Path(tempfile.gettempdir())
        self.shim_log = base / f"conwrt-host-guard.{os.getpid()}.log"
        os.environ[SHIM_LOG_ENV] = str(self.shim_log)
        self.fork_log = base / f"conwrt-host-guard-forks.{os.getpid()}.log"
        self.guard.fork_log = self.fork_log
        os.environ["PATH"] = _with_shims(os.environ.get("PATH", ""))
        self._stand_in_roots_before = STAND_IN_ROOTS
        globals()["STAND_IN_ROOTS"] = (base.resolve(),)
        self.guard.start()

    def stop(self) -> None:
        """The guard off, and the shims off PATH — ONLY the shims: whatever
        else was put on PATH since the start (the ssh stub's own directory,
        which a nested run's late dial must still reach between the end of the
        run and process exit) stays where it is. A PATH saved at the start and
        put back here would take that with it."""
        if self.opted_in is not None:
            self.stand_down()
        self.guard.stop()
        globals()["STAND_IN_ROOTS"] = self._stand_in_roots_before
        os.environ["PATH"] = _without_shims(os.environ.get("PATH", ""))

    # -- per test ------------------------------------------------------------
    def opt_in(self, item: pytest.Item) -> None:
        """Before the test's fixtures: is this test's purpose a host command?
        Says so with a reason — a few real words, not a placeholder — or by a
        tier marker; without either, the guard stays on, the shims go back to
        the front of PATH (a module or a fixture may have taken them off),
        and a `host_command` mark with no reason fails the test here."""
        if self.allow_all:
            reason: str | None = "--allow-host"
        else:
            reason = None
            for name in TIER_MARKERS:
                if item.get_closest_marker(name) is not None:
                    reason = f"tier marker `{name}`"
                    break
            mark = item.get_closest_marker(MARKER)
            if mark is not None:
                why = mark.kwargs.get("reason")
                if not isinstance(why, str) or not _is_a_reason(why):
                    pytest.fail(f'@pytest.mark.{MARKER} needs a reason of a few words that say what this test does '
                                f'to the host and why it must — not a placeholder: {MARKER}(reason="…"); '
                                f"got {why!r}", pytrace=False)
                reason = f"{MARKER}(reason={' '.join(why.split())!r})"
        self.opted_in = reason
        # set, not toggled: the state before is not assumed
        self.guard.active = reason is None
        if reason is not None:
            os.environ["PATH"] = _without_shims(os.environ.get("PATH", ""))
            return
        before = os.environ.get("PATH", "")
        if str(SHIM_DIR) not in before.split(os.pathsep):
            self.notes.append(f"[conwrt] the shims were off PATH at the setup of {item.nodeid} — a module or a "
                              "fixture took them off; put back in front (tests/host_guard.py)")
        os.environ["PATH"] = _with_shims(before)

    def stand_down(self) -> None:
        self.opted_in = None
        self.guard.active = True
        os.environ["PATH"] = _with_shims(os.environ.get("PATH", ""))

    def report(self, item: pytest.Item, call: pytest.CallInfo, rep: pytest.TestReport) -> None:
        """After pytest made the report for one phase: a refusal that reached
        this test in that phase is ONE failure, with the command — where the
        exception got out, the failure is where it was raised and nothing is
        added; where the code under test swallowed it, the report is failed
        here from the record. A child that reached a shim is the same kind of
        refusal (the outer layer's), and is reported with it. In record mode
        nothing is changed: the notes at the end of the run carry the count."""
        refusals = [r for r in self.guard.refusals
                    if not r.reported and _test_of(r.test) == item.nodeid and r.test.endswith(f" ({call.when})")]
        for refusal in refusals:
            refusal.reported = True
        shim_hits = self._new_shim_lines(item.nodeid, call.when)
        forked = self._new_fork_lines(item.nodeid, call.when)
        if not refusals and not shim_hits and not forked:
            return
        escaped = call.excinfo is not None and any(call.excinfo.value is r.raised for r in refusals)
        if escaped or self.mode == "record":
            return
        lines = [f"{r.command} ({r.reason}) [{r.kind}]" for r in refusals]
        lines += [f"a child process ran `{hit}` (refused by the PATH shim)" for hit in shim_hits]
        lines += [f"a forked copy of the guard was refused `{hit}` (it wrote the fork log; the parent saw only a "
                  "child that failed)" for hit in forked]
        message = ("a command that changes the host was asked of this test and refused — stub the call site "
                   "that reaches it (or, on a rig, say so with host_command(reason=…)): " + "; ".join(lines))
        if rep.failed:
            rep.longrepr = f"{rep.longreprtext}\n\nalso, {message}"
            return
        rep.outcome = "failed"
        # The traceback of the swallowed refusal, where there is one — it says
        # where the test reached the command. A child's shim line has none;
        # the report gets one of its own rather than a None pytest refuses.
        refused = HostCommandRefused(message)
        refused.__traceback__ = refusals[0].raised.__traceback__ if refusals else None
        if refused.__traceback__ is None:
            try:
                raise refused
            except HostCommandRefused:
                pass
        rep.longrepr = item.repr_failure(pytest.ExceptionInfo.from_exception(refused))

    def _new_shim_lines(self, nodeid: str, when: str) -> list[str]:
        """The shim log's lines since the last look that name this test in
        this phase: what reached a shim from a child of the test. They are
        consumed here — the verdict at the end asks after the rest."""
        if self.shim_log is None:
            return []
        try:
            lines = self.shim_log.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        seen, self._shim_lines_seen = self._shim_lines_seen, len(lines)
        hits = []
        for index in range(seen, len(lines)):
            parts = lines[index].split("\t", 2)
            if len(parts) == 3 and parts[0] == f"{nodeid} ({when})":
                self._shim_consumed.add(index)
                hits.append(f"{parts[1]} {parts[2]}".strip())
        return hits

    # -- the end of the run --------------------------------------------------
    def finish(self, session: pytest.Session) -> None:
        """The run's account: the record file if one was asked for, the notes
        the terminal prints, and the verdict on what the shims saw — a call
        that names no test fails the run (a child started without
        PYTEST_CURRENT_TEST: no assertion could ever have seen it)."""
        record = os.environ.get(RECORD_ENV)
        if record:
            path = Path(record)
            worker = os.environ.get("PYTEST_XDIST_WORKER")
            if worker:
                path = path.with_name(f"{path.name}.{worker}")
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("".join(json.dumps(line) + "\n" for line in self._record_lines()), encoding="utf-8")
            except OSError as error:
                self.notes.append(f"[conwrt] host guard: could not write {path}: {error}")
        by_module: dict[str, dict[str, int]] = {}
        for refusal in self.guard.refusals:
            module = _test_of(refusal.test).split("::", 1)[0]
            by_module.setdefault(module, {}).setdefault(refusal.kind, 0)
            by_module[module][refusal.kind] += 1
        total = len(self.guard.refusals)
        if self.guard.stand_ins:
            self.notes.append(f"[conwrt] host guard: {self.guard.stand_ins} command(s) named a host program and went "
                              "to a stand-in under pytest's temp dir instead (a test's own fake, first on PATH)")
        if total:
            what = "was asked of the tier and would have been refused" if self.mode == "record" else "was refused"
            self.notes.append(f"[conwrt] host guard ({self.mode} mode): {total} command(s) that change the host "
                              f"{what}, from {len(by_module)} module(s):")
            self.notes.extend(f"[conwrt]   {module}: "
                              + ", ".join(f"{count} {kind}" for kind, count in sorted(kinds.items()))
                              for module, kinds in sorted(by_module.items(),
                                                          key=lambda entry: -sum(entry[1].values()))[:40])
        self._judge_what_the_shims_saw(session)

    def _record_lines(self) -> list[dict[str, Any]]:
        lines = [{"layer": "spawn", "test": _test_of(r.test), "entry": r.entry, "command": r.command,
                  "reason": r.reason, "kind": r.kind} for r in self.guard.refusals]
        for tag, program, arguments in self._shim_lines():
            lines.append({"layer": "shim", "test": _test_of(tag), "command": f"{program} {arguments}".strip(),
                          "kind": host_command_kind([program, *arguments.split()])})
        for record in self._fork_lines():
            lines.append({"layer": "fork", "test": _test_of(str(record.get("test", ""))),
                          "command": record.get("command", ""), "reason": record.get("reason", "")})
        return lines

    def _shim_lines(self) -> list[list[str]]:
        """The shim log as (test tag, program, arguments) — [] where it is not there."""
        if self.shim_log is None:
            return []
        try:
            raw = self.shim_log.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        return [hit for hit in (line.split("\t", 2) for line in raw) if len(hit) == 3]

    def _fork_lines(self) -> list[dict[str, Any]]:
        """The fork log, one record per line: what a forked copy of the guard
        refused (os.fork, multiprocessing's fork, a pty's child) — [] where
        there is none."""
        if self.fork_log is None:
            return []
        try:
            raw = self.fork_log.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        records: list[dict[str, Any]] = []
        for line in raw:
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if isinstance(record, dict) and "test" in record:
                records.append(record)
        return records

    def _new_fork_lines(self, nodeid: str, when: str) -> list[str]:
        """The fork log's records since the last look that name this test in
        this phase. They are consumed here — the verdict at the end asks
        after the rest."""
        records = self._fork_lines()
        seen, self._fork_lines_seen = self._fork_lines_seen, len(records)
        hits = []
        for index in range(seen, len(records)):
            record = records[index]
            if record.get("test") == f"{nodeid} ({when})":
                self._fork_consumed.add(index)
                hits.append(f"{record.get('command', '')} ({record.get('reason', '')})".strip())
        return hits

    def _judge_what_the_shims_saw(self, session: pytest.Session) -> None:
        """The outer layers' account of the run. Each shim line is a child
        that reached a host program, each fork record a refusal in a forked
        copy of the guard; a report of the test it names has already failed
        on it (enforce mode). What no report consumed: a line that names no
        test — a child started without PYTEST_CURRENT_TEST, which no
        assertion could ever have seen — fails the run in every mode; one
        that names another test fails it where refusals fail (in record mode
        it is only said). What comes in after this is judged at process exit."""
        hits = self._shim_lines()
        self._judged_shim_lines = len(hits)
        left = [hit for index, hit in enumerate(hits) if index not in self._shim_consumed]
        loose = [hit for hit in left if hit[0] == "<no test>"]
        alien = [hit for hit in left if hit[0] != "<no test>"]
        if hits:
            tests = sorted({_test_of(hit[0]) for hit in hits if hit[0] != "<no test>"})
            self.notes.append(f"[conwrt] host shims refused {len(hits)} call(s) that reached them as child "
                              f"processes, from {len(tests)} test(s) ({self.shim_log.name} names each):")
            self.notes.extend(f"[conwrt]   {nodeid}" for nodeid in tests[:40])
        if loose:
            self.notes.append(f"[conwrt] {len(loose)} of them name no test — a child was started without "
                              "PYTEST_CURRENT_TEST, and no report could fail on them:")
            self.notes.extend(f"[conwrt]   {hit[1]} {hit[2]}".strip()[:160] for hit in loose[:10])
        if alien and self.mode == "enforce":
            self.notes.append(f"[conwrt] {len(alien)} of them were refused under a test that was not running "
                              "them — a thread or a child a test left behind:")
            self.notes.extend(f"[conwrt]   {hit[0]}: {hit[1]} {hit[2]}".strip()[:160] for hit in alien[:10])
        forks = self._fork_lines()
        self._judged_fork_lines = len(forks)
        forked = [record for index, record in enumerate(forks) if index not in self._fork_consumed]
        if forked:
            self.notes.append(f"[conwrt] {len(forked)} refusal(s) in a forked copy of the guard were consumed by no "
                              f"report ({self.fork_log.name} names each):")
            self.notes.extend(f"[conwrt]   {record.get('test')}: {record.get('command')}".strip()[:160]
                              for record in forked[:10])
        if loose or (alien and self.mode == "enforce") or (forked and self.mode == "enforce"):
            session.exitstatus = pytest.ExitCode.TESTS_FAILED

    def judge_what_came_late(self) -> None:
        """At process end — after the threads a test left behind were joined,
        and whatever they still reached is written down: a shim line or a
        fork record the verdict at session end did not count. Nothing of
        pytest's is running to fail a test by then; the status it printed
        stands, and os._exit is the one way to make the process say 1. Said
        on stderr first."""
        late = [f"{hit[0]}: {hit[1]} {hit[2]}".strip() for hit in self._shim_lines()[self._judged_shim_lines:]]
        late += [f"{record.get('test')}: forked copy refused {record.get('command')}".strip()
                 for record in self._fork_lines()[self._judged_fork_lines:]]
        if not late or self.mode != "enforce":
            return
        print(f"[conwrt] {len(late)} refusal(s) came in after the run was judged — from a thread, a child or a "
              "fork a test left behind — and the status printed above did not count them:", file=sys.stderr)
        for line in late[:10]:
            print(f"[conwrt]   {line[:200]}", file=sys.stderr)
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except (OSError, ValueError):
                pass
        os._exit(1)


def _session() -> _Session | None:
    return _sessions[-1] if _sessions else None


# -- the hooks (registered as a plugin by tests/conftest.py) -----------------

def addoption(parser: pytest.Parser) -> None:
    """The run's one switch, added by tests/conftest.py::pytest_addoption —
    before the command line is finalised. (Not a hook of its own: a plugin
    registered during pytest_configure has its pytest_addoption applied to
    the parser too late to be parsed, and a second time.)"""
    group = parser.getgroup("conwrt-host-guard", "the unit tier never changes the host")
    group.addoption("--allow-host", action="store_true", default=False,
                    help="let every test of this run run commands that change the host: for a tier whose tests "
                         "carry no tier marker and run on a rig or a VM")


def register(config: pytest.Config) -> None:
    """What tests/conftest.py's pytest_configure does — the one place, so the
    conftest and the conftest the guard's own tests write for a nested run
    cannot differ. Registering the module makes its hooks the run's, and
    pytest_configure among them at once (it is historic): the guard is on
    from here, before collection."""
    config.pluginmanager.register(sys.modules[__name__], "conwrt-host-guard")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        f"{MARKER}(reason): this test MEANS to run a command that changes the host, and a rig or a VM runs it — "
        "the reason says what and why (tests/host_guard.py). Rare: anywhere else, stub the call site.")
    session = _Session(config)
    _sessions.append(session)
    session.start()


def pytest_unconfigure(config: pytest.Config) -> None:
    if _sessions and _sessions[-1].config is config:
        _sessions.pop().stop()


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    """Before the test's own fixtures: the opt-in is read here, so a fixture
    of a rig-tier test may run its sudo with the real PATH behind it."""
    session = _session()
    if session is not None:
        session.opt_in(item)


@pytest.hookimpl(trylast=True)
def pytest_runtest_teardown(item: pytest.Item, nextitem: pytest.Item | None) -> None:
    """After the test's fixtures are torn down: an opt-in lasts exactly one test."""
    session = _session()
    if session is not None and session.opted_in is not None:
        session.stand_down()


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo) -> object:
    rep = yield
    session = _session()
    if session is not None:
        session.report(item, call, rep)      # type: ignore[arg-type]
    return rep


def pytest_terminal_summary(terminalreporter, exitstatus) -> None:
    for session in _sessions:
        for note in session.notes:
            terminalreporter.write_line(note)


@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session: pytest.Session, exitstatus) -> None:
    """Last, so the session's fixtures are torn down first and what they still
    reached is written down."""
    current = _session()
    if current is None:
        return
    current.finish(session)
    # atexit runs what was registered last, first: the late calls are judged
    # first, and the PATH is put back after — for a run that ended without
    # pytest_unconfigure (an internal error).
    atexit.register(_restore_path_at_exit, current)
    atexit.register(current.judge_what_came_late)


def _restore_path_at_exit(session: _Session) -> None:
    """At process end — after the late calls were judged: a run that ended
    without pytest_unconfigure (an internal error) must not leave the shims
    on the PATH of whatever the process starts next."""
    os.environ["PATH"] = _without_shims(os.environ.get("PATH", ""))


# -- for the guard's own tests ---------------------------------------------

@pytest.fixture
def session_guard_aside() -> Iterator[None]:
    """For a test that is itself about a guard: the session's spawn guard
    stands aside for this test — what this test asks is its own guard's to
    refuse, and the session's report does not count it — and takes over
    again after. The shims stay on PATH: a command that slipped past a
    broken test guard would still reach a shim, not the host."""
    session = _session()
    if session is None:
        yield
        return
    session.guard.active = False
    try:
        yield
    finally:
        session.guard.active = True


def main(argv: list[str] | None = None) -> int:
    """`python tests/host_guard.py --write-shims` (rewrite the committed shims)
    or `--check-shims` (say what is wrong with them; exit 1 if anything)."""
    args = sys.argv[1:] if argv is None else argv
    if args == ["--write-shims"]:
        written = write_shims()
        print(f"wrote {len(written)} shims into {SHIM_DIR}")
        return 0
    if args == ["--check-shims"]:
        wrong = check_shims()
        print("\n".join(wrong) if wrong else f"ok: {len(SHIM_PROGRAMS)} shims in place")
        return 1 if wrong else 0
    print(__doc__.split("\n\n", 1)[0])
    print("usage: python tests/host_guard.py (--write-shims | --check-shims)")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
