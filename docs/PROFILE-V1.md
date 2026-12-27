# Declared-state profiles (`profile.v1`)

A `profile.v1` file says what a router should *be* — packages, UCI
sections and options, services — and `conwrt profile` reconciles one
device with it: read the device, print the difference, apply only that,
prove it by reading again (ADR-0006).

Beyond the single-radio `examples/profile.v1/dumb-ap.toml`, two composed
examples build a **WDS repeater pair** (a backhaul link on a dedicated
radio, the house SSIDs rebroadcast, an isolated lan1 mgmt door):
`examples/profile.v1/wds-repeater.toml` +
`examples/profile.v1/wds-backhaul-ap.toml`, with the pairing discipline
and the hardware findings in `docs/REPEATER-BACKHAUL.md`.

```
conwrt profile render --profile ap.toml --model-id <id>            # offline: the plan
conwrt profile check  --profile ap.toml --model-id <id> --ip <ip>  # the difference
conwrt profile apply  --profile ap.toml --model-id <id> --ip <ip>  # dry run
conwrt profile apply  --profile ap.toml --model-id <id> --ip <ip> --execute
```

`--dir` names the model registry (default `models`). Auth is `--key` or
`--password` (or `CONWRT_SSH_KEY` / `CONWRT_SSH_PASSWORD`). Host keys
are **strict**: pass the device's key with `--trust-host-key
SHA256:…` (the line `conwrt fingerprint` prints) or have it stored
(`~/.config/conwrt/known_hosts`, `$CONWRT_KNOWN_HOSTS` overrides).
`--learn-host-key` accepts a key on first use and stores it — an opt-in
for a first contact, not for unattended runs. `--relearn-host-key`
forgets the stored key first (after a reflash).

Exit codes: **0** in the declared state (or converged after `--execute`),
**1** drift, a refusal, or an apply that did not converge, **2** could
not run (bad file, unknown model, connect failure, collector failure).

## `--json`: the same verdict for a caller (#1357)

`conwrt profile check … --json` (and `apply` as a dry run) prints one
object on stdout instead of the prose. The exit codes do not change and
the object repeats the code in `exit`; stderr still carries the
warnings. Without the flag the text is as it was.

```json
{
  "schema": "conwrt.profile-check.v1",
  "verdict": "declared | differs | refused | error",
  "layers": {
    "config": {"verdict": "declared | differs | refused | unknown", "observed": null, "reason": "… | null"},
    "boot": {"verdict": "declared | differs | refused | unknown", "observed": "fresh | initramfs | null", "reason": "… | null"}
  },
  "refusal": {"kind": "…", "message": "…"} | null,
  "drift": [{"target": "…", "kind": "…", "detail": "…",
             "declared": {"state": "value", "value": "…"} | null,
             "live": {"state": "…"} | null}] | null,
  "host_key": {"fingerprint": "SHA256:…", "trust": "pinned|learned|stored"} | null,
  "staged": [{"config": "…", "lines": 2, "would_commit": true}] | null,
  "would_arm_deadman": true | false | null,
  "bssid": {"status": "ok|finding|not_checked", "findings": [], "not_checked": []} | null,
  "exit": 0
}
```

- `verdict` follows the exit code: `declared` is 0, `differs` is 1 with
  no refusal, `refused` is 1 with one, `error` is 2.
- `layers` is the state verdict of [ADR-0018](adr/ADR-0018-router-states-and-safe-base.md)
  on both of a router's layers, each in the ADR's four names — `declared`
  (read, and every declared value matches), `differs` (read, and one does
  not), `refused` (not compared, for the reason named), `unknown` (not
  read, with the missing read named). `layers.config` is the comparison
  `verdict` reports, reworded (`error` is v1's word for `unknown`). The
  boot layer asks one question — is this unit `fresh`, OpenWrt from the
  model's pinned image — and answers `differs` naming `initramfs` when the
  root runs from RAM, or another release when the model pins one
  (`openwrt.release`). A fact the run did not read is `unknown`, never a
  guess: with no read of where the root is mounted, the boot layer says so.
  The spec is [STATE-VERDICT.md](STATE-VERDICT.md).
- `refusal.kind` names the gate — `staged`, `board_mismatch`,
  `not_openwrt`, `model_mismatch`, `release_disagreement`,
  `unresolved`, `placeholders`, `compile`; for a run that could not
  complete, `transport`, `collector`, or what stopped it before a
  connection (`usage`, `profile_file`, `model`, `model_mismatch`,
  `auth`, `host_key_store`, `runtime`).
- A value is `null` when the run could not know it, never absent and
  never empty: a refusal before the device was read leaves `drift`
  null, because "not compared" and "compared, nothing differs" are
  different answers. `staged` is empty when the device was read and
  `uci changes` holds nothing.
- Nothing in the object can hold a secret value. A drift entry carries
  the compiler's redacted `detail` line and — for an option — `declared`
  and `live`, under the rule that line is written by (#1405). A value is
  carried only as `{"state": "value", "value": "…"}` (a scalar) or
  `{"state": "list", "value": ["…"]}` (a list). Every other state carries
  nothing to read: `absent` (not there), `hidden` (there, and the option's
  name is secret-like), `secret` (declared as a secret reference),
  `unknown` (not compared). Those never hold a value, and never a digest
  either. An entry that is not an option (a package, a service, a section)
  is `null` for both.
- The one place a device value does appear is `live` — and `detail` — of a
  declared option that is not secret-like. That includes a value that is
  only *staged*: `uci export` carries it, so the comparison sees it. Treat
  `live` as device data. A staged change as such is named by config with a
  line count.
- `staged` is reported where the text does not show it: `check` never
  refused on staged changes, so the object knows more than the prose
  there. `would_commit` says an apply would write them (`uci commit
  <config>` writes the whole staging delta of that config).
- `bssid` is `null` when the profile declares no AP interface;
  `not_checked` is never read as `ok` (the rule of the section below).

## The file

```toml
schema_version = "profile.v1"
id = "lab-ap"
description = "one line, for humans"
model = "dlink-covr-x1860-a1"      # optional: the board this file is written for
min_openwrt = "25.12"              # optional: floor of the profile's own, judged on the device's release (the repo-wide minimum, 25.12.7, applies on top of it)
requires = ["wifi"]                # optional: capability tags the model must carry

packages = ["ip-bridge"]           # installed when missing (never removed)

[uci."wireless.radio0"]            # config.section — a named section, or @type[n]
section_type = "wifi-device"       # present = created when it does not exist
channel = "11"                     # scalars
band = "2g"
htmode = "HE20"

[uci."wireless.house"]
section_type = "wifi-iface"
ssid = "example"
key = "secret://file/etc/conwrt/ap-psk"   # a reference — never the value
network = "lan"

[uci_absent]                       # what must NOT exist
sections = ["wireless.default_radio0"]
options  = ["wireless.radio0.disabled"]

[[services]]
name = "dnsmasq"
enabled = false                    # enabled at boot?
running = false                    # running now?

[hooks]                            # run after the uci commits, only when uci changed
wifi = true                        # `wifi reload` — never the bare `wifi`
services = ["network"]             # `/etc/init.d/<name> reload`

[[modules]]                        # a named block, composed into the profile
id = "mgmt-vlan"
conflicts = ["router-mode"]
[modules.state]                    # … with the same keys as the body
# packages / uci / uci_absent / services / hooks
```

Rules the validator enforces: every problem in one pass; the same
option declared twice with two values is a conflict; a section declared
both present and absent is a conflict; unknown keys are refused (with a
"did you mean").

What a profile does **not** do: remove an option it does not declare
(a section's other options are left alone — list them under
`uci_absent.options` to remove them), remove a package, run a shell
command, or touch a config it names nowhere. A positional section
(`@wifi-iface[0]`) is matched by position and never created.

## Secrets

A value that starts with `secret://` is a reference, resolved on the
**host** at apply time:

- `secret://env/NAME` — a process environment variable;
- `secret://file/abs/path` — a host file readable by its owner only;
- `secret://kms/<id>/<purpose>` — a key of one device, derived by the fleet
  key service (Amperstrand/BIP85KMS): `<id>` is `mac:<12 lowercase hex>`
  with the optional collision suffix `#n`, `<purpose>` one of `root_pw`,
  `ssh_hostkey`, `wg`, `wg_psk`, `nostr`, `provision_key`, `age`,
  `wifi:<net>`. The planner accepts this shape so `conwrt plan` and the
  apply paths carry it like any reference, and **no Rust path resolves
  it**: `apply --execute` refuses it by name before anything is sent. The
  Python applier behind `conwrt configure` is the path that fetches it
  (README, "Per-device keys from the key service").

The other way round does not hold: `env` and `file` references resolve
on the Rust apply paths only. The Python plan layer (`conwrt configure`,
which reads `config.toml`, not these files) has no resolver for them, and
refuses such a value where the plan is built, by the parameter's name.

The value never enters a plan, a log or an error: the plan carries the
reference, the apply script carries the value (and is not printed), and
a device-side check compares a SHA-256 digest. A reference that cannot
be resolved stops the run before anything is sent.

## What is sent, and when nothing is

`check` and `apply` (without `--execute`) send one read-only collector
script. `--execute` sends the plan only after all of these hold:

1. the device proves it is OpenWrt (`/etc/openwrt_release`, read over the
   authenticated session);
2. its board matches the model, and the profile's `model` (if any)
   matches the model id;
3. the release the collector read agrees with the fingerprint's;
4. the device's release meets `min_openwrt`;
5. there are **no staged uci changes** on the device — committing them
   would make someone else's half-finished edit permanent;
6. every secret resolved.

After the script runs, the device is read **again** through a fresh
session: exit 0 only when nothing is left to do and every verification
check passed. The apply is convergent — a second run finds nothing to
do — so a lost connection mid-apply is answered by `check`, never by a
blind retry.

## BSSID uniqueness

Every AP interface must beacon an address no other AP on the segment
beacons. Each unit derives its interface addresses from its own base
address, and two units' derivations can meet: found 2026-12-20 as a
repeater whose 2.4 GHz AP beaconed the address the other AP's 5 GHz
interface uses — one BSSID under two SSIDs, on two bands, in one
broadcast domain (#1278). A client keys its scan cache by BSSID, so it
cannot tell the two apart (roaming, band steering and any BSSID-based
inventory all misread it).

`check` (and `apply` without `--execute`) ends with a `bssid:` line for
a profile that declares an AP interface, and so does `render`. It
compares what the profile declares (two AP interfaces with one
`macaddr` is a finding), the device's own AP addresses — read live with
`iw dev <if> info`, never derived; the collector scans nothing — and,
with `--neighbors`, the other APs on the segment: one scan taken from
any unit of it, one interface per radio, concatenated. (A multi-link
interface — Wi-Fi 7 MLO, one BSSID per link — is reported as not
read.) Without the scan the line reads `not checked`, never `ok`. A
finding is printed and repeated on stderr as a `WARNING`; it changes
no exit code, because the radios are not drift.

```
iw dev phy0-ap0 scan  >  scan.txt     # one interface per radio; a scan
iw dev phy2-ap0 scan  >> scan.txt     # takes the radio off its channel briefly
conwrt profile check --profile ap.toml --model-id <id> --ip <ip> --neighbors scan.txt
```

The fix is in the profile: a locally administered `macaddr` on every AP
interface, different on every unit (`examples/profile.v1/wds-repeater.toml`
and `wds-backhaul-ap.toml` carry one each — make the last byte yours).

## Recovery

Nothing a profile does is hidden: the dry run prints the exact script.
To undo, change the profile (or point at the previous one) and apply
again; `uci_absent` removes what an earlier revision created. A plan
that restarts networking **or wireless** arms a deadman on the device
(`CONWRT_DEADMAN_WINDOW`, default 300 s). The wireless class is
load-bearing for a node managed over one of its own radios — a
repeater over its backhaul loses its management path to a `wifi`
reload exactly like a wired unit loses its path to a network restart
(#1356): a `wireless`-only epoch that does not come up is reverted from
the device after the window, instead of stranding the unit in the
configuration that cut it off.
