# Design: remote control of device internet schedules (LuCI · ubus HTTP API · Home Assistant · voice)

Status: **spike / design** — researched and prototype-validated, not shipped.
Follows the mechanism of [`scripts/erx_device_schedule.py`](../../../scripts/erx_device_schedule.py)
(documented in [docs/DEVICE-SCHEDULE.md](../../DEVICE-SCHEDULE.md)).

Goal: a **button that turns a machine's internet on and off** — from the
router's own web UI (LuCI), from an HTTP API (for integrations), from Home
Assistant, and by voice ("Siri / Hey Google, pause kid-pc's internet").

```
              ┌────────────────────────── the router ──────────────────────────┐
              │  fw4 ruleset                                                    │
              │   90-device-schedule.nft        91-device-schedule-override.nft │
              │   (scheduled windows,           (runtime pause overrides,       │
              │    managed by the Python tool)    managed by the ubus object)   │
              │        ▲                                    ▲                   │
              │        │ render+reload                      │ render+reload    │
              │   erx_device_schedule.py (SSH)      rpcd ─ ucode backend       │
              │                                          │    device-schedule  │
              └──────────────────────────────────────────┼─────────────────────┘
                                                         │ ubus (unix socket)
        LuCI view (JS) ──────────── rpc.declare ─────────┤
        HTTP /ubus (JSON-RPC, session token) ────────────┤
        Home Assistant (shell_command / custom) ─────────┘
              │
        Assist · HomeKit bridge · Google Assistant → Siri / "Hey Google" / Alexa
```

## 1. Prior work (what exists, and what doesn't)

Researched 2026-12-30 via zread (openwrt/luci, home-assistant/core) and web
search. The building blocks are all mature; the *specific feature* is a gap.

**LuCI application architecture** (`openwrt/luci`, `applications/luci-app-example`,
`structure.md`): a modern LuCI app is four pieces —

| Piece | Path on the router | Role |
|---|---|---|
| ubus backend | `/usr/share/rpcd/ucode/<name>.uc` | ucode script; `return { '<object>': methods }`; rpcd exposes each entry as a ubus method |
| ACL | `/usr/share/rpcd/acl.d/luci-app-<name>.json` | which sessions may call which ubus methods (`read.ubus` / `write.ubus`) |
| menu | `/usr/share/luci/menu.d/luci-app-<name>.json` | menu entry → view |
| view | `/htdocs/luci-static/resources/view/<name>/*.js` | client JS; calls the backend with `rpc.declare({ object, method })` |

The ucode runtime (validated on the target router, an ERX on OpenWrt 25.12.4,
nftables 1.1.6) provides `fs` (`readfile`, `writefile`, `unlink`, `access`,
`popen` — and `fd.close()` returns the child's exit code), a `uci` cursor,
and the rpcd request object carries the call arguments. This is exactly
enough to render an nftables include, `nft -c` it, `fw4 check`, `fw4 reload`,
and verify — the same guard chain the Python tool uses, miniaturized.
(One trap worth recording: ucode's `index()` silently ignores a third
offset argument, so scanning loops never advance — the spike's first parser
draft spun at 100% CPU until killed; segmentation uses `split()` instead.)

**ubus over HTTP**: `uhttpd-mod-ubus` exposes `/ubus` as JSON-RPC 2.0:
`session.login` (username/password → session token), then `call` with the
token. rpcd ACL files gate every method per session. This is the same
transport Home Assistant's OpenWrt integration uses.

**Home Assistant**: the core `luci` integration (`home-assistant/core`,
`homeassistant/components/luci`) connects with the `openwrt-luci-rpc` library
— ubus JSON-RPC over HTTP — and today provides device trackers and binary
sensors (router online, WAN up). It does not call arbitrary/custom ubus
objects, so our object needs either `shell_command`/`rest_command` glue or a
small custom integration (both sketched in §5). Voice: any `switch`/`button`
entity is automatically controllable through **Assist** (built-in), exposed
to **Siri** via the HomeKit bridge integration, and to **Google Assistant /
Alexa** via the respective HASS cloud/voice integrations (or the Matter
bridge). No extra work on the router side.

**AI**: `openwrt-ubus-mcp` (KK4HFJ) is an MCP server that drives an OpenWrt
router through the native ubus JSON-RPC API — precedent that an AI assistant
can be given exactly this surface. A ubus object is therefore also an
AI-facing API for free (our own agents can keep using SSH).

**The feature itself — the gap.** OpenWrt's documented parental control is a
LuCI *traffic rule with time restrictions* (fw3); measured on this router
family it does not cut established flows (fw4's `ct state established →
accept` shortcut runs before every UCI rule) and its hour parsing freezes at
render-time-local time — both documented with experiments in the tool's
docstring. `luci-app-wifischedule` schedules the whole SSID/radio, not one
device's internet. A per-device, established-flow-cutting, declaratively
rendered schedule with a remote pause/resume surface does not exist upstream.

## 2. Key design decision: a second include, not a rewrite of the tool

Phase 1 does **not** port the Python renderer onto the router. It adds one
small, self-contained capability — the **runtime override**:

- The Python tool keeps owning the *schedule*: the windows, the timezone
  math, the DST re-render. It already works, it is tested, and schedule
  changes are rare (owner-initiated).
- The ubus object owns the **override file**
  `/etc/nftables.d/91-device-schedule-override.nft`: a second fw4 include,
  its own chain at **priority −2** (ahead of the schedule's −1), holding
  **unconditional** cut rules for the currently-paused devices:

  ```nft
  chain device_schedule_override {
      type filter hook forward priority -2; policy accept;
      oifname "eth0" ether saddr aa:bb:cc:dd:ee:ff counter reject comment "!sched-override: kid-pc to-wan"
      iifname "eth0" ether daddr aa:bb:cc:dd:ee:ff counter drop comment "!sched-override: kid-pc from-wan"
  }
  ```

  Unconditional at −2 means: **pause cuts the device regardless of the
  schedule, and regardless of connection age**; resume removes the file.
  `nft -c` accepts this ruleset on the target kernel (validated read-only on
  the ERX, 2026-12-30).

- fw4 already loads every include in `/etc/nftables.d/`, so the two files
  coexist with zero coupling. The override file is the *runtime* truth for
  "is this device paused right now"; the schedule file stays the truth for
  "when is it scheduled".

Why not port everything on-box now: the renderer (zone math, per-weekday
resolution, DST splitting) is the hard, tested part; re-implementing it in
ucode for Phase 1 doubles the risk surface for no user-visible gain. Phase 3
(§7) revisits a full on-box implementation — the honest trigger is "the
schedule editor in LuCI needs it".

The one semantic wrinkle this creates: the Python tool's own
`pause`/`resume` re-renders *its* include, so today there are two mechanisms
that can express "paused". They compose (a device cut by either is cut), but
`status` from the tool does not know about the override file. **Convergence
is an explicit Phase 2 item** — the tool adopts the override file as its
pause mechanism and its `status` reports both files — and until then the
LuCI/HASS surface reports the override state itself (the prototype's
`status` method reads both files).

## 3. The ubus surface (Phase 1)

Object `device-schedule`, via rpcd ucode:

| Method | Args | Returns | What it does |
|---|---|---|---|
| `status` | — | `{ wan, devices: [{name, mac, scheduled, windows, paused, rule}] }` | reads both includes + live chain counters |
| `pause` | `{device}` | `{ok, paused:[…], rc, message}` | resolves the device's MAC (schedule spec → static lease → active lease), renders the override file, `nft -c` → `fw4 check` → `fw4 reload` → verify |
| `resume` | `{device}` | `{ok, paused:[…], rc, message}` | removes the device's rules; empty set removes the file |
| `extend` | `{device, minutes}` | — | **Phase 2** (needs the schedule file's re-render — absolute-time accept in the override file is possible but interacts with the schedule's reject) |

Guard chain inside `pause`/`resume` (mirrors the Python tool, minus the
deadman — see §4): render → `nft -c` the include standalone in a throwaway
table → write file → `fw4 check` → `fw4 reload` → verify the override chain
is live and holds exactly the rendered rules → on any failure: restore the
previous file (or remove it), reload back, and return the error with the
state the router was left in.

## 4. Safety reasoning (and why no deadman on-box)

The Python tool arms a 300 s deadman because it reloads from *off* the box —
if the reload wedges the router, SSH may die, and something must still put
the old include back. The ucode backend runs *on* the box, in-process, and
reverts synchronously: on a failed step it restores the previous file and
reloads within the same call. A reload that fails `fw4 check` never happens
(check precedes reload); a reload that fails mid-flight leaves the running
ruleset as it was (fw4 reload is check-then-atomic-swap) — the file is then
restored so a later unrelated reload cannot pick up a half-state. The
remaining worst case — uhttpd/rpcd themselves dying — leaves the *existing*
ruleset running; nothing about the override file can take the management
plane away, because the override chain only matches `forward` traffic of
paused devices' MACs, and the rpcd/SSH paths are the router's own, not
forwarded. The backend also refuses to pause the MAC of… nothing — it cannot
know the caller's MAC — but the ACL (§6) restricts callers to authenticated
sessions, and the LuCI view is the only default caller.

Residual risk accepted in the spike: repeated rapid pause/resume clicking
causes repeated `fw4 reload`s. rpcd serializes calls per script instance;
the UI disables the button while a call is in flight. Rate limiting beyond
that is a Phase 2 hardening item.

## 5. Home Assistant

Two integration shapes; the prototype ships the first (zero HASS-side code),
the design prefers the second long-term.

**Shape A — `shell_command` + template switch (works today, prototype
`homeassistant/example.yaml`):** one shell command per action, each doing the
two-step ubus JSON-RPC (login → call) with `curl`:

```yaml
shell_command:
  deviceschedule_pause: !secret-aware shell snippet (see prototype)
switch:
  - platform: template
    switches:
      kid_pc_internet:
        value_template: "{{ ... status ... }}"
        turn_on:  { service: shell_command.deviceschedule_resume, ... }
        turn_off: { service: shell_command.deviceschedule_pause, ... }
```

A template `switch` (not a `button`) so both on and off are first-class.
From there: **Assist** ("pause kid-pc's internet") works out of the box; add
the **HomeKit bridge** integration to expose the switch to **Siri**; the
**Google Assistant** integration (or the Matter bridge) to "Hey Google".
Automations give the real parenting wins — school hours, dinner time, a
bonus-15-minutes button next to the pause button.

**Shape B — a custom HASS integration** (like `components/luci`, using
`openwrt-luci-rpc`'s ubus transport): config flow with host/user/password, a
coordinator polling `device-schedule status`, one `switch` entity per
device, actions as commands. Cleaner auth (no secrets in YAML), proper
state, auto-discovery of devices. ~300 lines of Python; the prototype's
ubus surface was designed so this integration needs no router-side changes.

Voice/AI note: the switch's `friendly_name` becomes the voice handle
("kid-pc's internet"); renaming in HASS renames the voice phrase.

## 6. Authentication and least privilege

- `/ubus` requires a rpcd session: `session.login` with a username/password
  that exists in `/etc/config/rpcd` (a `config login` section), and each
  login section carries an `list acl` naming which ACL groups it gets.
- Ship an ACL (`luci-app-deviceschedule.json`) granting exactly:
  `read.ubus: device-schedule: [status]`, `write.ubus: device-schedule:
  [pause, resume]` — **no uci, no file, no other objects**.
- For Home Assistant, create a dedicated router login (e.g. `hass`) bound to
  only that ACL: even if the HASS box is compromised, the credentials cannot
  reboot the router, read configs, or touch anything but these three
  methods.
- Serve `/ubus` over HTTPS (uhttpd already listens with a self-signed cert
  by default on 25.12) and keep it LAN-only; the prototype README shows the
  rpcd login section and the uhttpd check.
- LuCI itself authenticates the browser session the normal way; the ACL
  above is what the view's calls are checked against.

## 7. Phasing

| Phase | What | Status |
|---|---|---|
| 0 | Python tool, SSH, scheduled windows | **shipped** (this repo, PR #1035 + retimes) |
| 1 | ubus object (status/pause/resume) + LuCI view + HA shell_command switch | **spiked** — prototype in [`spikes/deviceschedule/`](../../spikes/deviceschedule/), driven by real tests (tests/test_deviceschedule_spike.py: status parsing, resolution order, fail-closed without router tooling); ucode API surface + `nft -c` validated read-only on a live ERX (25.12.4); **not deployed** |
| 2 | convergence: Python tool adopts the override file for pause/resume, reports both files in `status`; `extend` via ubus; rate-limit hardening; deadman decision revisit | designed (§2, §3) |
| 3 | schedule *editing* in LuCI (windows, days) — either the tool installed on-router (`python3-light` + the tool) or a ucode re-implementation of the renderer; OpenWrt feed package (`Makefile` sketch included) | open — needs a rendering owner decision |
| 4 | custom HASS integration (Shape B); expose to Assist/HomeKit/Google | follows Phase 2 for free |

## 8. Open questions

1. **Pause-state ownership** (§2's convergence): one mechanism or two? The
   spike keeps both; the recommendation is to converge in Phase 2 so
   `status` from either surface tells one story.
2. **`extend` semantics in the override file**: an absolute-time `accept`
   at −2 *before* a scheduled `reject` at −1 is expressible in nftables, but
   interacts with the schedule's own `paused` handling in the Python tool.
   Needs the tool's opinion — defer to Phase 2.
3. **On-box renderer** (Phase 3): `python3-light` on a 128 MB NAND router
   is feasible but heavy; a ucode port of the renderer is the lighter end
   and the bigger rewrite. Not started.
4. **Upstreaming**: once Phase 2 lands, `luci-app-deviceschedule` is a
   reasonable OpenWrt PR (the mechanism is generic; the conwrt tool is the
   schedule *manager*, not required by the runtime surface).

## 9. References

- `openwrt/luci` `applications/luci-app-example` — app structure, `rpc.declare`, ACL, ucode backend (`structure.md`, `root/usr/share/rpcd/ucode/example.uc`, `htdocs/.../rpc.js`)
- OpenWrt ubus techref — `uhttpd-mod-ubus`, `/ubus` JSON-RPC: https://openwrt.org/docs/techref/ubus
- rpcd ACL model — `unauthenticated.json` in `openwrt/rpcd` (only `session.login`/`session.access` unauthenticated)
- OpenWrt parental controls (fw3 traffic-rule form, and why it differs): https://openwrt.org/docs/guide-user/firewall/fw3_configurations/fw3_parent_controls
- `home-assistant/core` `homeassistant/components/luci` — `openwrt-luci-rpc` over ubus JSON-RPC
- Home Assistant voice: https://www.home-assistant.io/voice_control (Assist; HomeKit/Matter/Google/Alexa bridges)
- `openwrt-ubus-mcp` — MCP server over the ubus API (AI-controllability precedent)
- The tool's own docstring (`scripts/erx_device_schedule.py`) — the measured reasons a UCI time rule does not cut established flows
