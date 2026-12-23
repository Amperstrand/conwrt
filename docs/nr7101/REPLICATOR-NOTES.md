# Replicator's notes — what I'd want told to me before repeating this

Field notes from deploying an eSIM to an NR7101 with a 9eSIM card, written for
the next person (or agent) doing it on a different unit. Not a runbook — the
runbook is `docs/NR7101-ESIM-PLAYBOOK.md`, and where the two disagree, the
playbook wins and this file has a bug worth filing.

Everything here is either measured on a real unit or explicitly labelled as
unverified. Where I got something wrong and later corrected it, the correction
is in the text rather than quietly removed — the wrong version is the one a
replicator is most likely to arrive at independently.

**Status of this document: the install leg is proven on one unit. The data
path is not solved anywhere.** Read §6 before budgeting time.

---

## 1. The one thing that actually unblocked the install: which side the relay is on

Three paid attempts failed at the load stage. The fourth worked. The difference
was not the card, not lpac, not the APDU driver — it was **where the HTTP
request is made**.

`tools/nadanada/esim-http-relay/relay.py` is **host-side**. It ssh's to the
router, runs `lpac` there with `LPAC_APDU=at_csim` against the local AT tty, and
serves the SM-DP+ HTTPS requests **from your machine**, which has the WAN.

This is the chicken-and-egg that costs people codes: a unit with **no installed
profile has no WAN**, so on-router HTTPS to an SM-DP+ cannot work. The failure
surfaces as:

```
es9p_initiate_authentication: HTTP transport failed
```

which reads like a server problem and is a *prerequisite* problem.
`initiate_authentication` is before the BPP exists, so a code is not consumed —
but the attempt is wasted and the cause is misread.

**I got this wrong and want to save you the detour**: I concluded my relay
implementation was the blocker, rewrote it against his protocol, and it still
failed. The protocol was never wrong. The side was. If your relay "parses but
never replies", check *where you are running it* before you rewrite it.

Verified invocation, unchanged from the repo, no arguments beyond lpac's own:

```sh
NADANADA_ROUTER=root@192.168.1.1 \
NADANADA_CA_BUNDLE=tools/nadanada/gsma-ci-bundle.pem \
  python3 tools/nadanada/esim-http-relay/relay.py -- chip info
```

`relay.py` prints `[relay] lpac …` then `[lpac] <line>` for everything lpac
says, so you can see the JSON frames and the rc together. A working card read
looks like `[relay] lpac exited rc=0` at the end.

Note it ships `StrictHostKeyChecking=no` for the router hop. If that bothers
you — and on a shared bench it should — override rather than fork: keep a
session-scoped `known_hosts` and pass `NADANADA_ROUTER` plus your own
`~/.ssh/config` entry for the unit. I did not change the file, because it is
his and it works.

## 2. The proof sequence before you spend anything

Both of these are free and both catch the two failures that cost money. Run them
in this order.

**(a) Can the SM-DP+ be reached from the host at all?** Any HTTP status counts.
A production DP answering a bare `GET /` with 403 or 405 means TLS, the CA
chain and routing all work. A TLS error, a timeout or rc=6 means do not proceed.

```sh
curl -s -o /dev/null -w '%{http_code}\n' --max-time 20 \
  --cacert tools/nadanada/gsma-ci-bundle.pem https://rsp-3104.idemia.io/
```

Measured on the working setup: `403`. Measured against a bogus name: `000`,
`curl` rc=6.

**(b) Does the whole pre-BPP protocol actually complete through the relay?**
Use a deliberately **bogus** matching ID. This is the important one, because it
exercises initiate → authenticate → *refused* without touching the real code:

```sh
NADANADA_ROUTER=root@192.168.1.1 \
  python3 tools/nadanada/esim-http-relay/relay.py -- \
  profile download -a 'LPA:1$rsp-3104.idemia.io$BOGUS-BOGUS-BOGUS-BOGUS'
```

What a healthy run looks like:

```
initiateAuthentication    -> 200 (1303B)
es10b_authenticate_server -> OK
authenticateClient        -> 200 (253B)
es9p_authenticate_client  -> "Refused"
```

`Refused` at the end is the **success** condition for this test. If you see
`HTTP transport failed` here, stop — your relay side or TLS chain is wrong and a
real code would be wasted.

## 3. The gates, and how to tell a real pass from a meaningless one

The gate set runs behind the kept gates script's `preflight` subcommand (the
one pre-flight surface, conwrt#1355 — the stand-alone `scripts/esim-preflight.py`
this page used to name never merged; the fold landed its successor here). The
traps below each produced a *false* verdict for me on this image, in both
directions.

```sh
sh tools/nadanada/nr7101-esim-gates.sh preflight --host <unit> \
  --lpac-root /usr/lib/lpac --dp <smdp-host> \
  --relay-path "$PWD/tools/nadanada/esim-http-relay/relay.py" \
  --collect-cold-reset
```

**Every gate must be able to fail.** A green that cannot go red is not evidence.
The way I check that is to re-run with one input deliberately wrong — e.g.
`--dp nonexistent-dp.invalid` — and confirm the verdict flips to BLOCKED. Do
this at least once per session; it is cheap and it caught a gate of mine that
could never pass on a correct setup.

**`LD_PRELOAD` cannot discriminate on this image.** `/bin/true` is busybox and
re-execs; musl's loader here silently skips a preload it cannot open, **with
status 0**. So `LD_PRELOAD=/nonexistent.so /bin/true` also returns 0 and any
check built on it silently always passes. This is filed as #981 (and the
adjacent #966). Measure the closure with `ldd` instead:

```sh
LD_LIBRARY_PATH=/usr/lib/lpac/lib ldd /usr/lib/lpac/driver/driver_http_curl.so
```

Zero lines matching `not found` is the pass. And when you script it, note the
next trap.

**`ldd … | grep -c "not found"` returns 1 when the count is zero.** `grep -c`
exits 1 on no matches, so a *clean* closure reports failure. Same class of bug
as `cmd | tail` swallowing an exit code. Compare the number, don't trust the
status.

**`uqmi` pretty-prints its JSON — do not strip spaces only.** The slot gate
matched `"sw1":144,"sw2":0` against output with spaces removed, but real `uqmi`
puts a **newline and tab** between the fields. It therefore printed
`"sw1": 144, "sw2": 0` (which *is* 9000) and reported "did not answer the
ISD-R AID with 9000" in the same breath — the message contradicted itself and
looked like a wedged card. Strip all whitespace (`tr -d ' \t\r\n'`), and if you
write a fixture, make it pretty-printed; a compact single-line fixture hides
this class of bug completely.

**A refused authentication can leave the logical channel open.** After several
runs that ended in `Refused` or a killed client, the card answered `SW=6999` on
channel open while `card_application_state` still read `ready` — a state that
looks like a hardware fault and is a stale session. Recovery, proven:

```sh
uqmi -d /dev/cdc-wdm0 --uim-power-off --uim-slot=1
sleep 3
uqmi -d /dev/cdc-wdm0 --uim-power-on  --uim-slot=1
```

The profile survives this (verified: `profile list` still showed the profile
`enabled` afterwards). Do not conclude the card is damaged, and do not reinstall
anything before trying this.

**`installedApplication` in `chip info` is not the profile count.** It reported
`0` on a card with one `enabled` profile. Use `profile list` for that question.

**`uqmi --help` exits 1 on stock BusyBox while printing full usage.** Discarding
output on a non-zero rc made the preflight report `--uim-power-off` as absent on
a unit whose cold reset demonstrably works. Judge the text, not the rc.

**Layout discovery must require both the binary *and* the driver.** My first
attempt keyed on the driver alone and selected a layout whose `bin/lpac` does
not exist (rc=127), then reported "binary fails to run" for a healthy install.
The real layout on a deployed unit is `/usr/bin/lpac` with `/usr/lib/lpac/driver/`
and `/usr/lib/lpac/lib`, and **`LPAC_DRIVER_HOME` must name the directory that
*contains* `driver/`**, not the tree root.

## 4. What the image does not have

Not deficiencies — just things that are absent and will bite a script written
from memory:

- no `timeout`, no `sleep`, no `od`, no `python3`
- `ash`, not bash

For a bounded AT session, shell-native is enough:

```sh
exec 3<>/dev/ttyUSB2
printf 'AT+QCFG="usbnet"\r\n' >&3
while read -t 2 -r line <&3; do echo "$line"; done
exec 3<&-
```

`read -t` is the only timer available. Do not reach for `timeout` — it is not
there, and the failure mode (`ash: timeout: not found`) looks like a modem
problem if your script swallows stderr.

Also: **never SIGKILL a modem client.** SIGKILL skips lpac's `AT+CCHC` channel
close and orphans the logical APDU channel; the card then answers `6985` on the
first STORE DATA while reads still succeed, which misleads you badly.
SIGTERM-then-KILL with a real timeout is the only safe bound.

## 5. Slot identity — the thing that looks like a contradiction and isn't

QMI says the eSIM is on **logical slot 1**. AT says **physical slot 2**. Both
are true; they are different namespaces and nobody has to be wrong.

Proof, free, and the cheapest way to confirm you are looking at the right card:

```sh
uqmi -d /dev/cdc-wdm0 --uim-channel-open --uim-slot=1 \
  --uim-application-id=a0000005591010ffffffff8900001200
```

`{"channel_id":N,"sw1":144,"sw2":0}` = `9000` means you found the ISD-R.
Then close it: `--uim-channel-close --uim-slot=1 --uim-channel-id=<N>`.
Closing twice returns `Invalid argument` — that means "already closed", not
"broken".

Stock 25.12.4 `uqmi` has **no `--uim-switch-slot`**. The working door is
`--uim-power-off` / `--uim-power-on --uim-slot=1`.

And: **one QMI reader per control device** (#970). Running `uqmi` while `wwand`
owns the modem takes the daemon's replies and leaves the eUICC answering
`6A81`. If `wwand` is present, ask it for state instead of racing it.

## 6. The part nobody has solved here: the data path

**A successful install gives you a profile on a registered modem and no
internet.** That is the state of this unit and it is not a misconfiguration —
it is the missing layer.

What is true on the box after a good install:

- profile installed and `enabled`
- modem **registered** on the profile's PLMN
- `--get-data-status` → `disconnected`
- no `wwan0`, no `wwand`, no default route
- `AT+QCFG="usbnet"` → `0` (QMI-only USB composition, so no ECM interface)

Three routes, per `docs/NR7101-CELLULAR-GUIDE.md`, with my honest ranking:

1. **ECM — probably the cheapest unblock, unproven by me.** The guide records it
   as PROVEN (57.1 Mbit/s, 24h+) via `proto dhcp` on `usb0`. It needs
   `AT+QCFG="usbnet",1` and a modem re-enumeration. **I did not do this**, on
   purpose: changing USB composition re-enumerates the modem, and on a
   PoE-only unit with one port I would rather that be a decision than a side
   effect of a status check. It is config, not a build, which is why I rank it
   first.
2. **wwand — the documented default, an SDK build.** Pinned in
   `docs/nr7101/PINNED-STACK.md` (`1.10.0_pre35-r1` @ `748ee4a3`). Needs the
   `datapath_rmnet_nss.uc` add-on into `/usr/share/ucode/wwand/`; the guide is
   explicit that without it wwand picks `raw_ip` on the vendor parent and
   traffic **silently dies**. Silent, as in: it looks connected.
3. **Stock QMI** — documented dead on this firmware (`uqmi` cannot handshake
   the CTL). Matches measurement.

Whatever route: nadanada needs APN `data.esim`, `pdp_type ipv4` (the roaming
profile disallows v6), PLMN pin `262-3`. `AT+CGDCONT` context 1 is empty on a
fresh unit and must be set.

Also expect a **pending `enable` notification** after the install (to the DP).
It cannot be delivered without a WAN and delivers itself later. That is not an
error and not something to "fix" — but do not read `notification list` on a
unit with no data path and conclude the install half-failed.

## 7. `6985` on the first STORE DATA — unexplained, do not let anyone tell you otherwise

Three attempts failed with `6985` on the very first STORE DATA APDU
(`E2 91 00`, `Lc=0xB8`). One run accepted `9000` and proceeded through 29
APDUs. md5 of the input identical every run — **non-deterministic**.

This is upstream of any PIR, so it is not the lpac #12 retain-on-error issue
(#17 shipped for a real but different reason; I initially claimed it explained
our failures and retracted that publicly). The `6985` did not recur on the
successful attempt and **I cannot attribute the change to anything I did**. The
relay side and a clean gate run should not affect card-side APDU acceptance.

Treat the mechanism as **unknown, not solved**. If it recurs on your unit, that
is a genuine signal worth investigating properly; if it does not, do not
conclude it was fixed.

## 8. Process notes that made the difference

- **Cold reset, observed, attempt-scoped.** Prove the card goes `ready` → gone →
  `ready` within one invocation, and record the `boot_id` so the evidence cannot
  be silently reused from an earlier boot. A failed instrument is not a
  measurement: "error while off" must read as *unknown*, not *absence*.
- **Do not retry profile operations.** A modem failure can delete profiles
  (conwrt `862f31e`), and single-use codes make blind retries expensive.
- **`scp -O` for anything binary.** Dropbear has no sftp-server;
  `ansible.builtin.copy` and default `scp` both fail. Streaming a tarball
  through `raw` stdin hangs indefinitely — I lost six minutes to it.
- **The overlay is small.** A few MB free is normal. A build of lpac plus
  drivers is a meaningful fraction of it, and `/tmp` is not durable across a
  reboot. I had a working tree disappear mid-session; keep artifacts on the
  host and treat the unit as disposable.
- **Never remove a SIM card while powered.**

## 9. If you only read one paragraph

Check which side the relay is on before you rewrite anything. Prove the DP
reachable with a bare GET. Prove the protocol through to `Refused` with a bogus
matching ID. Make every gate fail once on purpose so you know the green means
something. Then, and only then, spend a code — and expect to still not have
internet afterwards, because the data path is a separate problem from the
install.
