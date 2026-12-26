#!/usr/bin/env ucode
// conwrt spike (2026-12-25): status as DATA.
//
// conwrt's generated shell reads system state out of JSON with text tools:
//   ubus call network.interface."$1" status | grep -q '"up":[ ]*true'
//   ubus call ... | grep -o '"l3_device": *"[^"]*"' | cut -d'"' -f4
//   tr -d '\n' | sed "s/.*\"$1\"[[:space:]]*:[[:space:]]*//" | sed 's/[,"].*//' | tr -d '"'   (json_get(), until U1)
//   (plus awk match()/gsub() scrapes of `ndsctl json`, and `echo k=$(...)` probing)
// ucode has a JSON parser and a ubus client, so the same reads are property accesses.
//
// The pure half (iface()) runs on the host against fixtures. The live half (probe())
// needs a ubus socket, i.e. a real device or an OpenWrt VM; it was NOT exercised by
// this spike.

'use strict';

import * as ubus from "ubus";
import * as fs from "fs";

// Pure: one interface summary from an `ubus call network.interface.X status` reply.
// State vocabulary is the one OpenWrt's own `cli` package uses (cli/modules/network.uc).
function iface(st)
{
	let up = (st?.up == true);

	return {
		up: up,
		// Same ladder as OpenWrt's cli: an interface that lost its link but is autostarted
		// and available reads "pending" there too.
		state: up ? "up"
			: (st?.autostart == false) ? "down"
			: (st?.available == false) ? "unavailable"
			: "pending",
		l3dev: st?.l3_device ?? null,
		uptime_s: st?.uptime ?? 0,
		ipv4: map(st?.["ipv4-address"] ?? [], (a) => `${a.address}/${a.mask}`),
	};
}

// Live: every spec is { ubus: [object, method], args?: {...} } or { file: "x.json" }.
// Replies are returned untouched, as data; the host decides what they mean.
function probe(specs)
{
	let conn = ubus.connect();

	if (!conn)
		return { error: `cannot connect to ubus: ${ubus.error()}` };

	let out = [];

	for (let i, spec in specs) {
		let reply;

		if (type(spec.ubus) == "array")
			reply = conn.call(spec.ubus[0], spec.ubus[1], spec.args ?? {});
		else if (type(spec.file) == "string")
			reply = json(fs.readfile(spec.file));
		else
			reply = null;

		push(out, reply);
	}

	return out;
}
