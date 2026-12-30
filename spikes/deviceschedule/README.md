# device-schedule remote control — spike prototype

**Status: spike.** Researched + read-only-validated on a live router
(OpenWrt 25.12.4, nftables 1.1.6, ucode + rpcd + luci-base present); **not
packaged, not deployed**. Design and prior-work research:
[../../docs/design/device-schedule-remote-control.md](../../docs/design/device-schedule-remote-control.md).

What this would give you, end to end:

- **LuCI page** (Network → Device internet): the schedule per device and a
  Pause/Resume button per device.
- **HTTP API** on the router (`/ubus`, JSON-RPC, session-authenticated):
  the same three calls, for any integration.
- **Home Assistant**: a `switch` per device ("Kid PC internet") —
  automations, and through them **Siri / "Hey Google" / Alexa** via the
  standard HASS voice bridges.
- **AI/agents**: any MCP-style or scripted client can drive the same ubus
  surface; SSH stays available as today.

## Layout (mirrors an openwrt/luci application, `luci-app-example`)

```
Makefile                                            # OpenWrt package sketch (luci feed style)
root/usr/share/rpcd/ucode/deviceschedule.uc         # the backend: ubus object `device-schedule`
root/usr/share/rpcd/acl.d/luci-app-deviceschedule.json
root/usr/share/luci/menu.d/luci-app-deviceschedule.json
root/htdocs/luci-static/resources/view/deviceschedule/index.js
homeassistant/example.yaml                          # HASS Shape A: shell_command + template switch
```

## Manual bring-up on a router (test path, no build system)

```bash
scp -O root/usr/share/rpcd/ucode/deviceschedule.uc  root@<router>:/usr/share/rpcd/ucode/
scp -O root/usr/share/rpcd/acl.d/luci-app-deviceschedule.json root@<router>:/usr/share/rpcd/acl.d/
scp -O root/usr/share/luci/menu.d/luci-app-deviceschedule.json root@<router>:/usr/share/luci/menu.d/
ssh root@<router> mkdir -p /www/luci-static/resources/view/deviceschedule
scp -O root/htdocs/luci-static/resources/view/deviceschedule/index.js \
      root@<router>:/www/luci-static/resources/view/deviceschedule/index.js
ssh root@<router> /etc/init.d/rpcd restart
```

Then, before touching LuCI at all, exercise the backend over plain ubus:

```bash
ssh root@<router> ubus call device-schedule list          # the object is registered
ssh root@<router> ubus call device-schedule status '{}'   # read-only
ssh root@<router> ubus call device-schedule pause '{"device":"kid-pc"}'
ssh root@<router> ubus call device-schedule resume '{"device":"kid-pc"}'
ssh root@<router> nft list chain inet fw4 device_schedule_override
```

`pause` writes `/etc/nftables.d/91-device-schedule-override.nft`, runs the
guard chain (`nft -c` → `fw4 check` → `fw4 reload` → verify the live chain)
and reverts synchronously on any failure. Undo everything manually with
`rm /etc/nftables.d/91-device-schedule-override.nft && fw4 reload`.

The external API is the same calls over HTTP (needs `uhttpd-mod-ubus`,
installed with LuCI):

```bash
# login -> token
curl -sk https://<router>/ubus -H 'Content-Type: application/json' -d '
  {"jsonrpc":"2.0","id":1,"method":"call","params":[
   "00000000000000000000000000000000","session","login",
   {"username":"<user>","password":"<password>"}]}'
# call (with the returned ubus_rpc_session as params[0])
curl -sk https://<router>/ubus -H 'Content-Type: application/json' -d '
  {"jsonrpc":"2.0","id":2,"method":"call","params":[
   "<token>","device-schedule","pause",{"device":"kid-pc"}]}'
```

For a non-root API user (recommended for Home Assistant), add a least
privilege login in `/etc/config/rpcd`:

```
config login
	option username 'hass'
	option password '<password>'
	list acl 'luci-app-deviceschedule'
```

That session can call exactly `status`, `pause`, `resume` — nothing else.

## What was validated (read-only, on real hardware)

- ucode API surface used by the backend: `fs` (`readfile`, `writefile`,
  `unlink`, `access`, `popen` with `.close()` → exit code), `uci` cursor,
  object/array semantics (`delete`, `in`, dynamic key assignment,
  `filter`, `trim` with cutset, regex literals, `split`).
- **ucode pitfall found and worked around**: `index()` takes no offset
  argument (ucode 25.12 silently ignores a third arg), so a
  scanning `while` loop re-finds the same occurrence forever — the first
  parser draft spun at 100% CPU until killed by PID. The parser now
  segments with `split()` on the entry boundary; no loops over `index()`.
- The override ruleset renders and passes `nft -c` on the target kernel:
  a base chain at `forward` priority **−2**, `oifname "<wan>" ether saddr
  <mac> counter reject` / `iifname … daddr <mac> counter drop`.
- The backend script parses and runs on the router; its `status` method
  reads the router's real files and reports them — the correct empty state
  when no schedule is installed, and against a real include: one device,
  its window (start/stop) and weekday set parsed correctly; the error
  paths for unknown devices reply with actionable messages.
- The LuCI app structure, ACL and menu shapes, `rpc.declare` usage and the
  ucode method/args conventions (`args: {…}`, `request.args.<name>`) are
  taken from `openwrt/luci` `luci-app-example` and cross-checked against
  the live `luci` ucode backend on the target router.

## What was NOT validated

- No `fw4 reload` was triggered by the backend on any router (the apply
  path is code-reviewed only). First bring-up should be on a lab unit, not
  the house router: pause a test device, watch the chain, resume, remove.
- The LuCI view has not been loaded in a browser.
- The Home Assistant example is a wiring sketch; the two-step
  login-then-call shell command works mechanically but has not been run
  against a HASS instance.
- No package build (`make package/luci-app-deviceschedule/compile`) — the
  Makefile is the luci-feed sketch, not built.
