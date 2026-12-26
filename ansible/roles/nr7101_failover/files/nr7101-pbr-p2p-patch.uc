// nr7101-pbr-p2p-patch — let pbr 1.2.2 route a gateway-less point-to-point leg.
//
// WHY THIS PATCH EXISTS (conwrt#1225)
//
// wwand0 is a point-to-point cellular bearer: it installs
// `default dev wwand0 scope link` and netifd reports its nexthop as 0.0.0.0.
// pbr 1.2.2 refuses such an uplink at THREE places:
//
//   is_wan_up()          returns 1 unless `uplinkGW` is non-empty, so
//                        start_service() prints "going back to boot mode" and
//                        never builds a ruleset (the live chain keeps the OLD
//                        leg's goto).
//   interface_routing()  only installs `default dev <dev>` when the device
//                        carries IFF_POINTOPOINT; wwand0 is an Ethernet-like
//                        netdev without that flag, so it falls to the `else`
//                        branch and installs `unreachable default` — the
//                        policy marks packets for a table that drops them.
//   pbr_get_gateway4()   warns "Unknown IPv4 Gateway" for the same reason.
//
// This script rewrites those tests in /etc/init.d/pbr to also accept a device
// that has an ON-LINK default route with no `via` — the kernel-level fact
// that makes the leg usable without a gateway. Two helpers are inserted:
//
//   pbr_p2p_dev_has_onlink_default <dev>  - a table has a default with no via
//   pbr_p2p_uplink_up <interface>         - that dev, resolved through netifd
//
// It is literal string replacement on the installed script — no regex, no line
// numbers — and FAILS unless every needle matches the expected number of
// times, so a pbr upgrade cannot make it patch the wrong text silently. The
// role verifies the unpatched script's sha256 before calling it; the marker
// makes a second call a no-op.
//
// NOTE on BusyBox ip: `ip -4 route show dev <d> table all` DROPS the dev token
// from its output (measured on this unit), so the dev test reads the
// unfiltered table and picks the device out in awk.
//
// USAGE  ucode nr7101-pbr-p2p-patch.uc /etc/init.d/pbr

'use strict';

import { readfile, writefile } from 'fs';

const MARKER = 'nr7101-p2p';

function count(hay, needle) {
	if (needle == '') return 0;
	return length(split(hay, needle)) - 1;
}

if (length(ARGV) < 1) {
	printf("usage: ucode nr7101-pbr-p2p-patch.uc <file>\n");
	exit(2);
}

let path = ARGV[0];
let s = readfile(path);
if (s == null) {
	printf("FAIL:cannot-read:%s\n", path);
	exit(1);
}
if (index(s, MARKER) >= 0) {
	printf("already-applied\n");
	exit(0);
}

const ELIF = 'elif ip -o link show dev "$dev4" 2>/dev/null | grep -q "POINTOPOINT"; then';
const ELIF_NEW = 'elif ip -o link show dev "$dev4" 2>/dev/null | grep -q "POINTOPOINT" || pbr_p2p_dev_has_onlink_default "$dev4"; then';

const IS_WAN_UP_OLD = "\tif [ -n \"$uplinkGW\" ]; then\n\t\treturn 0\n\telse\n\t\tjson add error 'errorNoUplinkGateway'";
const IS_WAN_UP_NEW = "\tif [ -n \"$uplinkGW\" ] || pbr_p2p_uplink_up \"$uplink_interface4\"; then\n\t\treturn 0\n\telse\n\t\tjson add error 'errorNoUplinkGateway'";

const WARN_OLD = '{ [ -z "$gw" ] && ! ip address show dev "$dev" 2>/dev/null | grep -q "POINTOPOINT"; } && output_warning "Unknown IPv4 Gateway for interface:\'$iface\' device:\'$dev\'"';
const WARN_NEW = '{ [ -z "$gw" ] && ! ip address show dev "$dev" 2>/dev/null | grep -q "POINTOPOINT" && ! pbr_p2p_dev_has_onlink_default "$dev"; } && output_warning "Unknown IPv4 Gateway for interface:\'$iface\' device:\'$dev\'"';

const HELPERS = 'pbr_p2p_dev_has_onlink_default() {\n' +
	'\tlocal _p2p_d="$1"\n' +
	'\t[ -n "$_p2p_d" ] || return 1\n' +
	'\tip -4 route show table all 2>/dev/null | awk -v d="$_p2p_d" \'\n' +
	'\t\t$1 == "default" {\n' +
	'\t\t\tvia = 0; devmatch = 0\n' +
	'\t\t\tfor (i = 1; i <= NF; i++) {\n' +
	'\t\t\t\tif ($i == "via") via = 1\n' +
	'\t\t\t\tif ($i == "dev" && $(i + 1) == d) devmatch = 1\n' +
	'\t\t\t}\n' +
	'\t\t\tif (!via && devmatch) found = 1\n' +
	'\t\t}\n' +
	'\t\tEND { exit(found ? 0 : 1) }\'\n' +
	'}\n' +
	'pbr_p2p_uplink_up() {\n' +
	'\tlocal _p2p_dev\n' +
	'\t[ -n "$1" ] || return 1\n' +
	'\tnetwork_get_device _p2p_dev "$1" 2>/dev/null || true\n' +
	'\t[ -n "$_p2p_dev" ] || return 1\n' +
	'\tpbr_p2p_dev_has_onlink_default "$_p2p_dev"\n' +
	'}\n\n' +
	'is_wan_up() {\n';

let n;
n = count(s, ELIF);
if (n != 4) { printf("FAIL:elif-match=%d (expected 4)\n", n); exit(1); }
s = replace(s, ELIF, ELIF_NEW);

n = count(s, IS_WAN_UP_OLD);
if (n != 1) { printf("FAIL:is_wan_up-match=%d (expected 1)\n", n); exit(1); }
s = replace(s, IS_WAN_UP_OLD, IS_WAN_UP_NEW);

n = count(s, 'is_wan_up() {\n');
if (n != 1) { printf("FAIL:is_wan_up-anchor=%d (expected 1)\n", n); exit(1); }
s = replace(s, 'is_wan_up() {\n', HELPERS);

n = count(s, WARN_OLD);
if (n != 1) { printf("FAIL:warning-match=%d (expected 1)\n", n); exit(1); }
s = replace(s, WARN_OLD, WARN_NEW);

n = count(s, '#!/bin/sh /etc/rc.common\n');
if (n != 1) { printf("FAIL:shebang-match=%d (expected 1)\n", n); exit(1); }
s = replace(s, '#!/bin/sh /etc/rc.common\n', "#!/bin/sh /etc/rc.common\n# nr7101-p2p: accept a gateway-less point-to-point uplink (conwrt#1225)\n");

if (writefile(path, s) == false) {
	printf("FAIL:cannot-write:%s\n", path);
	exit(1);
}
printf("patched\n");
exit(0);
