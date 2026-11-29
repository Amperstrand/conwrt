# tmo — a real timeout(1) for images that lack one

OpenWrt 25.12.4 on the NR7101 has **no `timeout` applet** and **no `sleep`**:

```
$ command -v timeout        -> timeout: applet not found
$ busybox --list | grep timeout -> (nothing)
```

Every earlier attempt worked around that with `kill -9`, which kills lpac before
it can close its logical APDU channel (`AT+CCHC`). An orphaned logical channel
poisons the modem's SIM session: the next STORE DATA returns **`6985`
"conditions of use not satisfied"** on the *first* APDU, which looks exactly
like the card rejecting the package and is not one. That misdiagnosis cost a
full session.

`tmo` gives the child a chance to exit cleanly: **SIGTERM first**, a grace
period, and only then SIGKILL — the behaviour of `timeout(1)` that was missing.

## Build

```sh
SDK=openwrt-sdk-25.12.4-ramips-mt7621_gcc-14.3.0_musl.Linux-x86_64
GCC=$SDK/staging_dir/toolchain-mipsel_24kc_gcc-14.3.0_musl/bin/mipsel-openwrt-linux-gcc
$GCC -static -O2 -o tmo tmo.c
```

Static, ~283 KB, MIPS32 rel2 musl.

## Deploy

```sh
cat tmo | ssh root@<router> 'cat > /tmp/tmo && chmod +x /tmp/tmo'
```

## Use

```
tmo [-k SECS] [-s SIG] DURATION_MS -- cmd [args...]
```

- `-k SECS` — grace period after SIGTERM before SIGKILL (default 10)
- `-s SIG` — first signal: `TERM` (default), `INT`, `KILL`, or a number
- `DURATION_MS` — milliseconds before the first signal
- exit status is the child's, or **124** on timeout (timeout(1) convention)

Options may appear before **or** after the duration.

```sh
/tmp/tmo -k 10 600000 -- /opt/lpac-r484/bin/lpac profile download -a "$AC"
```

## Verified on the unit

```
# exit status passthrough
/tmp/tmo 5000 -- /bin/sh -c 'exit 7'                    -> rc=7

# SIGTERM reaches the child and it cleans up (the whole point)
/tmp/tmo -k 3 1000 -- /bin/sh -c \
  'trap "echo CLEANUP-RAN >/tmp/cleanup.flag; exit 0" TERM; sleep 30'
  -> tmo: child exited 100 ms after SIG15 ; rc=124
  -> /tmp/cleanup.flag contains CLEANUP-RAN

# arg-order matrix (all three forms OK)
/tmp/tmo -k 2 800 -- ...    -> cleanup OK
/tmp/tmo 800 -k 2 -- ...    -> cleanup OK
/tmp/tmo 800 -- ...         -> cleanup OK

# real lpac through the wrapper, no timeout noise
/tmp/tmo -k 10 120000 -- ./bin/lpac profile list          -> rc=0, data []
```

`kill -9` on the same child produces no `CLEANUP-RAN` file. That difference is
the entire bug.

## Why it is in this directory

`tools/nr7101-apdu/` already holds the two AT probes; `tmo` is the third piece
of the same harness — the wrapper that makes any lpac run safe to bound. The
relay (`run_lpac_relay.py`) invokes it by default and never issues `kill -9`.
