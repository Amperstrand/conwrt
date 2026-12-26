#!/usr/bin/env ucode
// conwrt spike (2026-12-25): a plan as DATA, applied by one on-device interpreter.
//
// Today every conwrt transport ends in BusyBox sh text that the host rendered
// (`ssh ... sh -s` over stdin, uci-defaults baked into the image, ubus JSON-RPC that
// silently drops every ShellCommand op). This file is the alternative under
// evaluation: the host sends a JSON plan, one ucode program stages it through libuci,
// and house rules that are hand-written per site today become engine behaviour:
//
//   1. clean baseline  - refuse a config that carries staged changes (abort by
//                        default; --on-dirty=revert-foreign discards them first, and
//                        that means every staged change of that config, whoever staged
//                        it - see the libuci note on staging below)
//   2. value readback  - every staged value is read back and compared BEFORE commit,
//                        and again from a fresh cursor AFTER commit
//   3. no shell        - values are data (libuci calls); services run as argv arrays.
//                        only `shell` ops and command checks reach a shell; both are counted
//   4. one JSON report - the host parses a document, not `echo k=$(...)` text
//   5. names           - config, section, option and type are held to uci's identifier
//                        rules before anything is touched, and no string field may carry
//                        a control character. libuci does NOT check: through its API an
//                        option called "bad option" is accepted and written
//   6. converge        - a rerun is refused, never duplicated. libuci is glad to add a
//                        second section under a name that exists, and to append a list
//                        value that is already there (both seen on hardware)
//   7. commit = a changed file
//                      - a config is listed under `committed` only if its FILE changed.
//                        libuci reports success for a commit that has no delta, and
//                        rewrites the file unchanged for one with no net effect
//
// Delivered like today's script: the host streams this file plus one trailing
// `exit(main_plan(<plan text as a string literal>, <flags as an array literal>));` line
// through stdin (`ucode -`), so nothing is installed on the device. run.py is the host
// harness.
//
// ucode note: the flags go IN that line, not on the command line. That is the one form
// that works on every 25.12 interpreter. The interpreter 25.12.7 ships (2026-07-09) does
// pass `ucode - --dry-run` through to ARGV; 25.12.0 to 25.12.6 (2026-01-16) parse each
// character as an interpreter option instead - the flag never arrives, `--on-dirty=…`
// becomes `-o n-dirty=…` (a bytecode file in the cwd) - and the program runs WITHOUT
// the flag, exit 0. A requested dry run applies for real there.
//
// ucode note: no 25.12 interpreter through 25.12.7 has a `throw` statement - upstream
// added it on 2026-10-19, after the 25.12.7 commit - so every `throw X;` is a syntax
// error there (exit 255, nothing runs). `die(X)` is the raise: the same catchable
// { message, stacktrace } exception, on each of them and on a 2026-11 host build.
//
// ucode note: a string cannot be indexed. `s[i]` is a run-time "Reference error:
// left-hand side expression is not an array or object" (exit 254), which a compile
// gate cannot see; take a byte with `substr(s, i, 1)`.
//
// ucode note: in `for (let k, v in x)` the KEY comes first (index or property name).
//
// libuci note (staging): uci_set_savedir() APPENDS the given directory to a delta
// search list that already holds /tmp/.uci, and every load applies <dir>/<config> for
// each directory in that list. The save-dir argument therefore isolates where changes
// are WRITTEN, not which staged changes a load SEES: `changes(cfg)` reports every
// staged change of that config NAME, whoever staged it, and `revert(cfg)` discards all
// of them. For a plan against /etc/config that is what the baseline gate wants (staged
// changes exist -> refuse). It is why the flag is `--on-dirty=revert-foreign` and not
// `--on-dirty=revert`: on a live unit it discards another process's staged changes - a
// service's working set, LuCI's unsaved edits. And it is why a scratch test on a live
// unit must use config names no real delta uses (found on hardware, 2026-12-25:
// docs/ucode/BENCH-BASELINE-2026-12-25.md).
//
// Op set (mirrors scripts/profile/ops.py and PlanOp in crates/conwrt-core):
//   uci_set     {config, section, option, value}
//   uci_add     {config, type, name?, options?}          named sections by preference
//   uci_add_list {config, section, option, values: []}
//   uci_delete  {config, section, option?}               no option = whole section
//   service     {service, action}                        action in a fixed allow-list
//   shell       {command}                                escape hatch, always reported
//   check       {uci: {config, section, option, equals|in_list|absent}} | {command}
//
// `section` names a section, or refers to an anonymous one as @type[index]. `option`
// is ".type" only in a check: section metadata, visible through get_all(), not get().
//
// One plan = one transaction: all uci ops stage, verify, commit; service/shell/check
// ops run in plan order afterwards. Multi-phase plans are split on the host.
//
// Exit: 0 ok | 1 invalid plan or usage | 2 aborted, nothing committed (all reverted) -
//       also a rerun that would duplicate | 3 dirty baseline (refused) |
//       4 committed -- possibly only part of a multi-config plan, or a commit that did
//       not change the file; `committed` in the report says which -- but a later step
//       failed

'use strict';

import * as uci from "uci";
import * as fs from "fs";

const EXIT = { ok: 0, invalid: 1, aborted: 2, dirty: 3, post: 4 };
const UCI_OPS = [ "uci_set", "uci_add", "uci_add_list", "uci_delete" ];
const ON_DIRTY = [ "abort", "revert-foreign" ];
const SVC_NAME = /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/;
const SVC_ACTIONS = [ "start", "stop", "restart", "reload", "enable", "disable", "boot" ];

// libuci's own rules for names (util.c, uci_validate_str): a NAME - a section or an
// option - is letters, digits and underscore; a PACKAGE, the config file, may also
// contain a hyphen. The library checks them when it PARSES a file, not when a program
// calls set()/add()/rename(), so they are checked here first. A section TYPE is held
// to the package rule: stricter than libuci, which allows more and writes the type
// unquoted.
const UCI_NAME = /^[A-Za-z0-9_]+$/;
const UCI_PACKAGE = /^[A-Za-z0-9_-]+$/;
// libuci's extended reference to an anonymous section. libuci also takes an empty type
// and a negative index; a plan does not - both depend on position.
const UCI_ANON = /^@[A-Za-z0-9_-]+\[\d+\]$/;

function env(name, dflt)
{
	let v = getenv(name);
	return (v == null || v == "") ? dflt : v;
}

function estr(e)
{
	if (type(e) == "object" && e.message != null)
		return "" + e.message;
	return sprintf("%s", e);
}

function has_control_chars(v)
{
	// Byte by byte. A NUL or DEL can arrive through JSON ("\u0000"), and a regex class
	// cannot name them in ucode. Every non-ASCII byte is 0x80 or above.
	for (let i = 0; i < length(v); i++) {
		let b = ord(substr(v, i, 1));
		if (b < 0x20 || b == 0x7f)
			return true;
	}
	return false;
}

function need(v, what)
{
	if (type(v) != "string" || length(v) == 0)
		die(`plan invalid: ${what} must be a non-empty string`);
	// the line sh_quote() draws (scripts/shell_safe.py), drawn wider: every C0 control
	// character and DEL. None has a place in a uci value, a name or an argv element.
	if (has_control_chars(v))
		die(`plan invalid: ${what} must not contain control characters`);
	return v;
}

function shaped(v, what, pattern, rule)
{
	need(v, what);
	if (!match(v, pattern))
		die(`plan invalid: ${what} must be ${rule}, not ${sprintf("%J", v)}`);
	return v;
}

function need_name(v, what)
{
	return shaped(v, what, UCI_NAME, "a uci name (letters, digits, underscore)");
}

function need_package(v, what)
{
	return shaped(v, what, UCI_PACKAGE, "a uci package name (letters, digits, underscore, hyphen)");
}

function need_target(v, what)
{
	need(v, what);
	if (!match(v, UCI_NAME) && !match(v, UCI_ANON))
		die(`plan invalid: ${what} must be a uci section name or an anonymous reference @type[index], not ${sprintf("%J", v)}`);
	return v;
}

// One thing that must be true of a uci option: `equals: "x"` (get() returns exactly
// that), `in_list: "x"` (get() returns an array containing it) or `absent: true`.
function expect(cursor, ex)
{
	let got;

	// ".type" is section metadata: visible in get_all(), not through get()
	if (ex.option == ".type") {
		let all = cursor.get_all(ex.config, ex.section);
		got = (type(all) == "object" && all[".type"] != null) ? all[".type"] : null;
	}
	else
		got = cursor.get(ex.config, ex.section, ex.option);

	let ok;

	if (ex.absent == true)
		ok = (got == null);
	else if (ex.in_list != null)
		ok = (type(got) == "array" && index(got, ex.in_list) >= 0);
	else
		ok = (got == ex.equals);

	return { ok: ok, observed: got };
}

function want(ex)
{
	if (ex.absent == true)
		return "absent";
	if (ex.in_list != null)
		return `a list containing ${sprintf("%J", ex.in_list)}`;
	return sprintf("%J", ex.equals);
}

function where(ex)
{
	return `${ex.config}.${ex.section}.${ex.option}`;
}

// Whole plan is validated before anything is touched.
function validate(op, i)
{
	let at = `ops[${i}]`;

	need(op.op, `${at}.op`);

	switch (op.op) {
	case "uci_set":
		need_package(op.config, `${at}.config`);
		need_target(op.section, `${at}.section`);
		need_name(op.option, `${at}.option`);
		need(op.value, `${at}.value`);
		break;

	case "uci_add":
		need_package(op.config, `${at}.config`);
		shaped(op.type, `${at}.type`, UCI_PACKAGE, "a uci section type (letters, digits, underscore, hyphen)");
		// the name of a section being created: it has to be addressable afterwards
		if (op.name != null)
			need_name(op.name, `${at}.name`);
		if (op.options != null) {
			if (type(op.options) != "object")
				die(`plan invalid: ${at}.options must be an object`);
			for (let k, v in op.options) {
				need_name(k, `${at}.options.${k}`);
				need(v, `${at}.options.${k}`);
			}
		}
		break;

	case "uci_add_list":
		need_package(op.config, `${at}.config`);
		need_target(op.section, `${at}.section`);
		need_name(op.option, `${at}.option`);
		if (type(op.values) != "array" || length(op.values) == 0)
			die(`plan invalid: ${at}.values must be a non-empty array`);
		for (let n, v in op.values)
			need(v, `${at}.values[${n}]`);
		break;

	case "uci_delete":
		need_package(op.config, `${at}.config`);
		need_target(op.section, `${at}.section`);
		if (op.option != null)
			need_name(op.option, `${at}.option`);
		break;

	case "service":
		need(op.service, `${at}.service`);
		need(op.action, `${at}.action`);
		if (!match(op.service, SVC_NAME) || index(op.service, "..") >= 0)
			die(`plan invalid: ${at}.service must be a plain init.d script name`);
		if (index(SVC_ACTIONS, op.action) < 0)
			die(`plan invalid: ${at}.action must be one of ${join(", ", SVC_ACTIONS)}`);
		break;

	case "shell":
		need(op.command, `${at}.command`);
		break;

	case "check":
		if (type(op.uci) == "object") {
			need_package(op.uci.config, `${at}.uci.config`);
			need_target(op.uci.section, `${at}.uci.section`);
			if (op.uci.option != ".type")
				need_name(op.uci.option, `${at}.uci.option`);
			if (op.uci.equals != null)
				need(op.uci.equals, `${at}.uci.equals`);
			if (op.uci.in_list != null)
				need(op.uci.in_list, `${at}.uci.in_list`);
			let n = 0;
			if (op.uci.equals != null) n++;
			if (op.uci.in_list != null) n++;
			if (op.uci.absent != null) n++;
			if (n != 1)
				die(`plan invalid: ${at}.uci needs exactly one of equals, in_list, absent`);
			if (op.uci.absent != null && op.uci.absent != true)
				die(`plan invalid: ${at}.uci.absent must be true when given`);
		}
		else if (type(op.command) == "string" && length(op.command) > 0) {
			// a read-only check command, run with sh -c exactly like conwrt-provision's
			need(op.command, `${at}.command`);
		}
		else {
			die(`plan invalid: ${at} needs "uci": {...} or "command": "..."`);
		}
		break;

	default:
		die(`plan invalid: ${at}.op '${op.op}' is not a known op`);
	}
}

function finish(report)
{
	printf("%J\n", report);
	return report.exit;
}

// Entry point. `plan` is the parsed JSON document, `argv` the flags.
function run(plan, argv)
{
	let report = {
		spike: "conwrt-ucode-apply/0",
		plan: null,
		dry_run: false,
		on_dirty: "abort",
		ok: false,
		exit: EXIT.invalid,
		touched: [],
		reverted: [],
		created: {},
		staged: {},
		verified: 0,
		committed: [],
		post: [],
		shell_ops: 0,
		errors: [],
	};
	let opts = { dry_run: false, on_dirty: "abort", on_dirty_cli: false };
	let cursor = null;
	let touched = {};
	let expects = [];
	let stage = "validate";

	function fail(code, e, revert)
	{
		push(report.errors, `[${stage}] ${estr(e)}`);
		if (revert && cursor != null)
			for (let cfg in keys(touched))
				cursor.revert(cfg);
		report.ok = false;
		report.exit = code;
		return finish(report);
	}

	function ok(res, at, what)
	{
		if (!res)
			die(`${at}: ${what}: ${cursor.error()}`);
	}

	function section_exists(config, name)
	{
		// get_all() answers null and records "Entry not found" for a section that is
		// not there; it does not raise.
		return type(cursor.get_all(config, name)) == "object";
	}

	// What a list op appends to: the option's items. A string option counts as a list
	// of one, because that is what libuci turns it into.
	function items_of(config, section, option)
	{
		let got = cursor.get(config, section, option);
		if (type(got) == "array")
			return got;
		return (got == null) ? [] : [ got ];
	}

	try {
		for (let a in argv ?? []) {
			if (a == "--dry-run")
				opts.dry_run = true;
			else if (a == "--on-dirty=revert-foreign") {
				opts.on_dirty = "revert-foreign";
				opts.on_dirty_cli = true;
			}
			else if (a == "--on-dirty=abort") {
				opts.on_dirty = "abort";
				opts.on_dirty_cli = true;
			}
			else if (a == "--on-dirty=revert")
				die(`usage: '${a}' was renamed '--on-dirty=revert-foreign', because that is what it does: it discards EVERY staged change of a config, whoever staged it - another process's included`);
			else
				die(`usage: unknown argument '${a}' (expected --dry-run, --on-dirty=abort|revert-foreign)`);
		}

		if (type(plan) != "object" || type(plan.ops) != "array")
			die('plan invalid: expected an object with an "ops" array');
		if (plan.id != null)
			need(plan.id, "plan.id");
		if (plan.on_dirty != null && !(plan.on_dirty in ON_DIRTY))
			die(`plan invalid: plan.on_dirty ${sprintf("%J", plan.on_dirty)} is not one of ${join(", ", ON_DIRTY)} (--on-dirty=revert is now --on-dirty=revert-foreign: it discards every staged change of a config, whoever staged it)`);
		report.plan = (type(plan.id) == "string") ? plan.id : null;
		report.dry_run = opts.dry_run || plan.dry_run == true;
		// an explicit command-line flag outranks the plan
		report.on_dirty = (opts.on_dirty_cli || plan.on_dirty == null) ? opts.on_dirty : plan.on_dirty;

		for (let i, op in plan.ops) {
			if (type(op) != "object")
				die(`plan invalid: ops[${i}] is not an object`);
			validate(op, i);
		}

		let confdir = env("CONWRT_UCI_CONFDIR", "/etc/config");
		let savedir = env("CONWRT_UCI_SAVEDIR", "/tmp/.uci");
		let initd = env("CONWRT_INITD", "/etc/init.d");
		if (!fs.access(confdir + "/.", "x"))
			die(`plan invalid: uci config directory '${confdir}' does not exist`);

		// 1. clean baseline
		stage = "baseline";

		cursor = uci.cursor(confdir, savedir);
		if (cursor == null)
			die(`uci: cannot open cursor on '${confdir}'`);

		for (let op in plan.ops)
			if (index(UCI_OPS, op.op) >= 0)
				touched[op.config] = true;
		report.touched = keys(touched);

		for (let cfg in report.touched) {
			if (fs.access(`${confdir}/${cfg}`, "r") && !cursor.load(cfg))
				die(`uci: cannot load '${cfg}': ${cursor.error()}`);
			if ((length(cursor.changes(cfg)) ?? 0) > 0) {
				if (report.on_dirty == "abort" || report.dry_run) {
					report.staged[cfg] = cursor.changes(cfg);
					return fail(EXIT.dirty, `uci '${cfg}' carries uncommitted changes from an earlier run or another process (staging debris in ${savedir}); revert them, or pass --on-dirty=revert-foreign (it discards EVERY staged change of '${cfg}', whoever staged it; a dry run never discards them)`, false);
				}
				cursor.revert(cfg);
				push(report.reverted, cfg);
			}
		}

		// 2. stage, remembering what every op must leave behind
		stage = "stage";
		for (let i, op in plan.ops) {
			let at = `ops[${i}] ${op.op}`;

			switch (op.op) {
			case "uci_set":
				ok(cursor.set(op.config, op.section, op.option, op.value), at, "set");
				push(expects, { i: i, config: op.config, section: op.section, option: op.option, equals: op.value });
				break;

			case "uci_add": {
				// libuci adds a second section under a name that exists without a word
				// (seen on hardware: a rerun wrote a second, empty section). Duplicate
				// named sections are the dnsmasq crash class. A rerun converges or stops.
				if (op.name != null && section_exists(op.config, op.name))
					die(`ops[${i}] uci_add: a section named '${op.name}' already exists in '${op.config}' - already exists, plans must converge`);
				let gen = cursor.add(op.config, op.type);
				ok(gen, at, "add");
				if (op.name != null)
					ok(cursor.rename(op.config, gen, op.name), at, "rename");
				let sec = op.name ?? gen;
				report.created[i] = sec;
				push(expects, { i: i, config: op.config, section: sec, option: ".type", equals: op.type });
				for (let k, v in op.options ?? {}) {
					ok(cursor.set(op.config, sec, k, v), at, `set ${k}`);
					push(expects, { i: i, config: op.config, section: sec, option: k, equals: v });
				}
				break;
			}

			case "uci_add_list": {
				// the same for lists: libuci appends a value that is already there (a
				// rerun wrote the entry twice)
				let have = items_of(op.config, op.section, op.option);
				let appended = []; // what this op itself staged so far
				for (let n, v in op.values) {
					if (index(have, v) >= 0 || index(appended, v) >= 0)
						die(`ops[${i}] uci_add_list: ${sprintf("%J", v)} is already in ${where(op)} - already there, plans must converge`);
					ok(cursor.list_append(op.config, op.section, op.option, v), at, `append [${n}]`);
					push(appended, v);
					push(expects, { i: i, config: op.config, section: op.section, option: op.option, in_list: v });
				}
				break;
			}

			case "uci_delete":
				if (op.option != null) {
					ok(cursor.delete(op.config, op.section, op.option), at, "delete option");
					push(expects, { i: i, config: op.config, section: op.section, option: op.option, absent: true });
				}
				else {
					ok(cursor.delete(op.config, op.section), at, "delete section");
					push(expects, { i: i, config: op.config, section: op.section, option: ".type", absent: true });
				}
				break;
			}
		}

		// 2b. value readback BEFORE any commit: a wrong value is never persisted
		stage = "readback";
		for (let ex in expects) {
			let r = expect(cursor, ex);
			if (!r.ok)
				return fail(EXIT.aborted, `ops[${ex.i}] readback mismatch on ${where(ex)}: want ${want(ex)}, got ${sprintf("%J", r.observed)}`, true);
			report.verified++;
		}

		for (let cfg in report.touched)
			report.staged[cfg] = cursor.changes(cfg);

		if (report.dry_run) {
			for (let cfg in report.touched)
				cursor.revert(cfg);
			report.ok = true;
			report.exit = EXIT.ok;
			return finish(report);
		}

		// 3. commit. A config is `committed` only if its FILE changed: libuci answers
		//    success for a commit that has no delta, and rewrites the file unchanged
		//    for one with no net effect. Neither is a commit.
		stage = "commit";
		let unchanged = [];
		for (let cfg in report.touched) {
			if ((length(cursor.changes(cfg)) ?? 0) == 0)
				continue; // nothing staged for this config: nothing to commit
			let path = `${confdir}/${cfg}`;
			let before = fs.readfile(path);
			ok(cursor.commit(cfg), "commit", cfg);
			if (before == fs.readfile(path))
				push(unchanged, cfg); // never listed under `committed`
			else
				push(report.committed, cfg);
		}
		if (length(unchanged) > 0)
			return fail(EXIT.post, `commit of ${join(", ", unchanged)} reported success but left the file byte-identical although changes were staged: nothing changed, and it is not listed under committed`, false);

		stage = "persisted-readback";
		let after = uci.cursor(confdir, savedir);
		for (let ex in expects) {
			let r = expect(after, ex);
			if (!r.ok)
				return fail(EXIT.post, `ops[${ex.i}] committed value differs on ${where(ex)}: want ${want(ex)}, got ${sprintf("%J", r.observed)}`, false);
		}

		// 4. post-commit ops in plan order
		stage = "post";
		for (let i, op in plan.ops) {
			let entry = { i: i, op: op.op, ok: true };

			switch (op.op) {
			case "service":
				entry.detail = `${op.service} ${op.action}`;
				entry.exit = system([ `${initd}/${op.service}`, op.action ]);
				entry.ok = (entry.exit == 0);
				break;

			case "shell":
				report.shell_ops++;
				entry.detail = op.command;
				entry.exit = system([ "sh", "-c", op.command ]);
				entry.ok = (entry.exit == 0);
				break;

			case "check":
				if (type(op.uci) == "object") {
					let r = expect(cursor, op.uci);
					entry.detail = where(op.uci);
					entry.ok = r.ok;
					entry.observed = r.observed;
				}
				else {
					report.shell_ops++; // a command check reaches a shell too
					entry.detail = op.command;
					entry.exit = system([ "sh", "-c", op.command ]);
					entry.ok = (entry.exit == 0);
				}
				break;

			default:
				continue;
			}

			push(report.post, entry);
		}

		report.ok = true;
		report.exit = EXIT.ok;
		for (let entry in report.post)
			if (!entry.ok) {
				report.ok = false;
				report.exit = EXIT.post;
			}
		return finish(report);
	}
	catch (e) {
		// a multi-config commit can stop halfway: then something IS committed
		let code = (stage == "validate") ? EXIT.invalid
			: (length(report.committed) > 0) ? EXIT.post : EXIT.aborted;
		return fail(code, e, stage in [ "stage", "readback" ]);
	}
}

// Entry point for streamed delivery: `exit(main_plan("<plan text>", ["--dry-run"]));`.
// A plan that is not valid JSON still produces a report and exit code 1.
function main_plan(text, argv)
{
	let plan;

	try {
		plan = json(text);
	}
	catch (e) {
		return finish({
			spike: "conwrt-ucode-apply/0",
			plan: null,
			ok: false,
			exit: EXIT.invalid,
			errors: [ `[parse] plan is not valid JSON: ${estr(e)}` ],
		});
	}

	return run(plan, argv);
}
