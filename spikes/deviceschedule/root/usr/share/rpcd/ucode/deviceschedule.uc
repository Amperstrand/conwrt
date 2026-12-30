#!/usr/bin/env ucode
// device-schedule — runtime internet pause/resume overrides, exposed as ubus
// methods so LuCI, the /ubus HTTP API and Home Assistant can drive them.
//
// SPIKE PROTOTYPE — designed and read-only-validated, not yet shipped as a
// package. Design: docs/design/device-schedule-remote-control.md
//
// What this owns: /etc/nftables.d/91-device-schedule-override.nft — a second
// firewall4 include whose chain hooks `forward` at priority -2, AHEAD of the
// schedule chain (priority -1) and of fw4's ct-established shortcut. While a
// device is listed in it, every packet it sends to or receives from the WAN
// is cut, regardless of the schedule. Removing the device (or emptying the
// file) restores pure schedule behavior.
//
// What this does NOT own: the schedule itself (windows, timezone math) —
// that stays with conwrt's scripts/erx_device_schedule.py, which renders
// /etc/nftables.d/90-device-schedule.nft over SSH. The two files coexist;
// fw4 loads every *.nft in /etc/nftables.d.
//
// Guard chain per write (the Python tool's, miniaturized — no deadman
// needed on-box: this runs in-process on the router and reverts
// synchronously, and the override chain can never match the router's own
// management traffic):
//   render -> nft -c (standalone, throwaway table) -> write file
//          -> fw4 check -> fw4 reload -> verify the live chain -> on any
//          failure: restore the previous file, reload back, return error.

'use strict';

import { readfile, writefile, unlink, access, popen } from 'fs';
import { cursor } from 'uci';

// The install-time paths. The DS_* environment variables exist so tests
// (tests/test_deviceschedule_spike.py) can point the same file at a scratch
// tree; rpcd runs with none of them set, and a set-but-wrong value only
// fails closed (reads find nothing, writes never reach nftables/fw4).
const SCHEDULE_FILE = getenv('DS_SCHEDULE_FILE') ?? '/etc/nftables.d/90-device-schedule.nft';
const OVERRIDE_FILE = getenv('DS_OVERRIDE_FILE') ?? '/etc/nftables.d/91-device-schedule-override.nft';
const CHECK_FILE = getenv('DS_CHECK_FILE') ?? '/tmp/device-schedule-override-check.nft';
const OVERRIDE_CHAIN = 'device_schedule_override';
const MARK = '!sched-override:';
const SPEC_PREFIX = '# spec-v1: ';
const WAN_RE = /^[A-Za-z0-9_.-]{1,15}$/;
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/;
const MAC_RE = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;

function sh(cmd) {
	let fd = popen(cmd + ' 2>&1');
	let out = (fd ? fd.read('all') : null) ?? '';
	let rc = fd ? fd.close() : 127;
	return { rc: rc, out: out };
}

// Test seam: DS_UCI_DIR points the cursor at a scratch tree (tests only —
// rpcd never sets it; production reads the router's /etc/config, and a
// bogus DS_UCI_DIR only makes reads find nothing, which fails closed).
function uci_cursor() {
	let dir = getenv('DS_UCI_DIR');
	return dir ? cursor(dir) : cursor();
}

function wan_device() {
	let wan = uci_cursor().get('network', 'wan', 'device') ?? '';
	if (!match(wan, WAN_RE))
		return null;
	return wan;
}

// ---- device -> MAC, in the Python tool's resolution order:
// the schedule's own spec, then a static lease, then an active lease.
// NB: a uci static-lease section cannot carry a dashed name (libuci mangles
// it silently), so a dashed hostname skips that rung and resolves through
// the spec or the lease file — exactly the Python tool's behavior.
function mac_for(name) {
	if (!match(name, NAME_RE))
		return null;

	let sched = readfile(SCHEDULE_FILE) ?? '';
	if (index(sched, SPEC_PREFIX) >= 0) {
		let m = match(sched, regexp(`"name":"${name}","mac":"([0-9a-f:]{17})"`));
		if (m)
			return m[1];
	}

	let uci = uci_cursor();
	let mac = uci.get('dhcp', name, 'mac') ?? '';
	mac = lc(trim(mac));
	if (match(mac, MAC_RE))
		return mac;

	let leases = readfile('/tmp/dhcp.leases') ?? '';
	let lm = match(leases, regexp(`[0-9]+ ([0-9a-f:]{17}) (\\d+\\.)?${name} `));
	if (lm)
		return lm[1];

	return null;
}

// ---- the schedule's spec, parsed minimally for display.
// The authoritative form is the spec-v1 JSON line the Python tool writes;
// this parser is display-only (name/mac/start/stop/days of the first window).
// NB: ucode's index() takes no offset argument, so segmentation is done
// with split() on the '"name":"' boundary instead of a scanning loop.
function scheduled_devices() {
	let devs = [];
	let text = readfile(SCHEDULE_FILE) ?? '';
	let p = index(text, SPEC_PREFIX);
	if (p < 0)
		return devs;
	text = substr(text, p + length(SPEC_PREFIX));

	for (let part in split(text, '"name":"')) {
		let entry = '"name":"' + part;
		let m = match(entry, /"name":"([^"]+)","mac":"([0-9a-f:]{17})","start":"([0-9:]+)","stop":"([0-9:]+)","days":\[([^\]]*)\]/);
		if (m) {
			let days = [];
			for (let d in split(m[5] ?? '', ','))
				push(days, trim(d, ' \t"'));
			push(devs, {
				name: m[1],
				mac: m[2],
				windows: [ { start: m[3], stop: m[4], days: days } ]
			});
		}
	}
	return devs;
}

// ---- the override file: `# paused: name=mac` header lines are the intent;
// the rules below them are what the kernel enforces.
function render_override(devs, wan) {
	let head = [
		'# device-schedule override: managed by the device-schedule ubus object - DO NOT EDIT BY HAND.',
		'# Devices paused at runtime (LuCI / HTTP API / Home Assistant). Unconditional',
		'# cut at priority -2, ahead of the schedule chain (-1) and of fw4\'s',
		'# ct-established shortcut, so an already-open flow dies on its next packet.',
		'# Remove a device (resume) with ubus call device-schedule resume or the LuCI view.'
	];
	let rules = [];
	for (let name in devs) {
		push(head, `# paused: ${name}=${devs[name]}`);
		push(rules, `\toifname "${wan}" ether saddr ${devs[name]} counter reject comment "${MARK} ${name} to-wan"`);
		push(rules, `\tiifname "${wan}" ether daddr ${devs[name]} counter drop comment "${MARK} ${name} from-wan"`);
	}
	let body = `chain ${OVERRIDE_CHAIN} {\n\ttype filter hook forward priority -2; policy accept;\n\n` +
	           join('\n', rules) + '\n}\n';
	return join('\n', head) + '\n#\n' + body;
}

function override_devices() {
	let devs = {};
	let text = readfile(OVERRIDE_FILE) ?? '';
	for (let line in split(text, '\n')) {
		let m = match(line, /^# paused: ([A-Za-z0-9_.-]+)=([0-9a-f:]{17})/);
		if (m)
			devs[m[1]] = m[2];
	}
	return devs;
}

// ---- the guarded apply. `devs` is the FULL desired set ({} = no override).
function apply_override(devs) {
	let prev = access(OVERRIDE_FILE) ? readfile(OVERRIDE_FILE) : null;
	let wan = wan_device();
	if (!wan)
		return { rc: 1, message: 'cannot resolve network.wan.device on this router', out: '' };

	let text = (length(devs) > 0) ? render_override(devs, wan) : null;
	if ((text ?? '') === (prev ?? ''))
		return { rc: 0, message: 'no change', out: '' };

	function restore() {
		if (prev == null)
			access(OVERRIDE_FILE) && unlink(OVERRIDE_FILE);
		else
			writefile(OVERRIDE_FILE, prev);
		sh('fw4 reload');
	}

	if (text) {
		writefile(CHECK_FILE, `table inet device_schedule_check {\n${text}}\n`);
		let c = sh('nft -c -f ' + CHECK_FILE);
		unlink(CHECK_FILE);
		if (c.rc)
			return { rc: 2, message: 'nft -c rejected the override ruleset (nothing was changed)', out: c.out };
	}

	if (text)
		writefile(OVERRIDE_FILE, text);
	else
		access(OVERRIDE_FILE) && unlink(OVERRIDE_FILE);

	let chk = sh('fw4 check');
	if (chk.rc) {
		restore();
		return { rc: 3, message: 'fw4 check rejected the ruleset; previous override restored', out: chk.out };
	}

	let rel = sh('fw4 reload');
	if (rel.rc) {
		restore();
		return { rc: 4, message: 'fw4 reload failed; previous override restored', out: rel.out };
	}

	// verify: chain present iff wanted, and it holds exactly our rules
	let live = sh(`nft list chain inet fw4 ${OVERRIDE_CHAIN}`);
	let expect = 2 * length(devs);
	let got = 0;
	for (let line in split(live.out, '\n'))
		if (index(line, MARK) >= 0)
			got++;
	if ((expect == 0) != (live.rc != 0) || got != expect) {
		restore();
		return { rc: 5, message: `verification failed (chain rc=${live.rc}, ${got}/${expect} rules); previous override restored`, out: live.out };
	}

	return { rc: 0, message: `${length(devs)} device(s) in the override; chain ${OVERRIDE_CHAIN} live`, out: '' };
}

// ---- the ubus methods ------------------------------------------------------

const methods = {
	status: {
		call: function() {
			let wan = wan_device();
			let paused = override_devices();
			let devices = [];

			for (let dev in scheduled_devices()) {
				dev.paused = (dev.name in paused);
				push(devices, dev);
			}
			for (let name in paused) {
				if (length(filter(devices, d => d.name == name)) == 0)
					push(devices, { name: name, mac: paused[name], scheduled: false, paused: true, windows: [] });
			}

			return {
				wan: wan,
				schedule_file: SCHEDULE_FILE,
				override_file: OVERRIDE_FILE,
				override_installed: access(OVERRIDE_FILE) ? true : false,
				devices: devices
			};
		}
	},

	pause: {
		args: { device: 'device' },
		call: function(request) {
			let name = request.args.device ?? '';
			let mac = mac_for(name);
			if (!mac)
				return { error: `no MAC for device '${name}' (not scheduled, no static lease, no active lease)` };

			let devs = override_devices();
			devs[name] = mac;
			let r = apply_override(devs);
			if (r.rc)
				return { error: r.message, rc: r.rc, detail: r.out };
			return { ok: true, paused: keys(devs), message: r.message };
		}
	},

	resume: {
		args: { device: 'device' },
		call: function(request) {
			let name = request.args.device ?? '';
			let devs = override_devices();
			if (!(name in devs))
				return { ok: true, paused: keys(devs), message: `${name} was not paused` };
			delete devs[name];
			let r = apply_override(devs);
			if (r.rc)
				return { error: r.message, rc: r.rc, detail: r.out };
			return { ok: true, paused: keys(devs), message: r.message };
		}
	}
};

return { 'device-schedule': methods };
