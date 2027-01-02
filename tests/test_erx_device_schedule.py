"""erx_device_schedule: hours rendered for the ROUTER's clock, and an apply path
that cannot leave the house ERX on a broken ruleset.

No test touches the wire. The router is a stateful stand-in for the exact command
strings the tool sends (tests/conftest.py additionally stubs real ssh with exit 255).
MACs and names below are invented examples, never bench units.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

import erx_device_schedule as sched

MAC = "02:00:00:aa:bb:01"
MAC2 = "02:00:00:aa:bb:02"
TZ = "Europe/Oslo"
UTC = timezone.utc
WINTER = datetime(2026, 12, 7, 20, 0, tzinfo=UTC)  # Monday 21:00 CET, the minute a 21:00 window opens
SUMMER = datetime(2026, 7, 1, 19, 0, tzinfo=UTC)  # Wednesday 21:00 CEST

F, FLAG, PREV, CHAIN = sched.FILE, sched.DEADMAN_FLAG, sched.DEADMAN_PREV, sched.CHAIN
READ = f"test -e {F} && cat {F} || echo {sched.ABSENT}"
WRITE = f"cat > {F}.new && mv {F}.new {F}"
REMOVE = f"rm -f {F}"
ARM = f"if touch {FLAG}; then setsid sh -c '"
DISARM = f"rm -f {FLAG}"
UNSET = object()
# bridge mode: a whole ruleset in its own file, loaded by the tool, a throwaway table to prove the kernel takes it
B, BCHAIN, BTABLE, PROBE = sched.BRIDGE_FILE, sched.BRIDGE_CHAIN, sched.BRIDGE_TABLE, sched.BRIDGE_PROBE_TABLE
BREAD = f"test -e {B} && cat {B} || echo {sched.ABSENT}"
BWRITE = f"cat > {B}.new && mv {B}.new {B}"
BREMOVE = f"rm -f {B}"
BLOAD = f"nft -f {B}"
BUNLOAD = f"nft delete table bridge {BTABLE}"
BLIST = f"nft list chain bridge {BTABLE} {BCHAIN}"
PROBE_LOAD = f"table bridge {PROBE} {{\n\tchain probe {{\n\t\ttype filter hook forward priority -1; policy accept;\n\t}}\n}}\n"
PROBE_DEL = f"nft delete table bridge {PROBE}"
INIT, INIT_TEST = sched.INIT_SCRIPT, f"test -e {sched.INIT_SCRIPT}"
INIT_WRITE = f"cat > {sched.INIT_SCRIPT} && chmod +x {sched.INIT_SCRIPT}"
INIT_ENABLE, INIT_REMOVE = f"{sched.INIT_SCRIPT} enable", f"{sched.INIT_SCRIPT} disable; rm -f {sched.INIT_SCRIPT}"


def block(name="kid-pc", mac=MAC, start="21:00", stop="00:00", days=(), **fields):  # fields: paused, allow_until, more
    return sched.make_block(name, mac, start, stop, days, **fields)


def include(blocks, at=WINTER, offset="+0000", tz=TZ):
    text = sched.render(list(blocks), tz_name=tz, router_offset=offset, wan="eth0", now=at, rendered_at=at)
    assert text is not None
    return text


def on_disk(fake):
    assert fake.file is not None, "no include on disk"
    return fake.file


def out_rules(text):
    return [line.strip() for line in text.splitlines() if "oifname" in line]


def rules(text):
    """(to-wan lines, from-wan lines), stripped."""
    lines = [line.strip() for line in text.splitlines()]
    return [line for line in lines if "oifname" in line], [line for line in lines if "iifname" in line]


def args(*argv):
    return sched.build_parser().parse_args(list(argv))


class FakeRouter:
    """A stateful stand-in for the ERX. `file` is the include on disk, `live` the
    one in the running ruleset; the two only converge through a successful reload."""

    def __init__(self, *, file=None, live=UNSET, offset="+0000", wan="eth0", static=None, leases=None):
        self.file = file
        self.live = file if live is UNSET else live
        self.offset = offset
        self.wan = wan
        self.static = static or {}
        self.leases = leases or {}
        self.dns = True
        self.local = True
        self.rate = 5  # other devices' new-flow packets per sample; None = counter unreadable
        self.accept = 1000
        self.tmp_free = 6144
        self.clock_skew = 0  # seconds the router's clock runs ahead of "now"
        self.flag = False  # the deadman flag file
        self.loop = False  # the deadman loop process
        self.exit_after = 0  # alive polls before the loop notices its flag has gone
        self.stubborn = False  # a loop that will not exit when its flag goes
        self.fw4_check_fails = False
        self.reload_fails = False
        self.reject_nft = False
        self.arm_fails = False
        self.drop_rules = False  # reload "succeeds" but the rules never appear
        self.prev = None
        self.reloads = 0
        # bridge mode
        self.bfile = None  # the bridge ruleset on disk
        self.blive = None  # ... and in the running ruleset
        self.bridge_ok = True  # the kernel loads bridge-family rules at all
        self.bload_fail = 0  # number of loads left to fail
        self.bdrop = False  # the load "succeeds" but the rules never appear
        self.init = False  # the boot-time loader script exists
        self.init_text = None
        self.calls: list[str] = []
        self.standalone = None
        self.loop_text = ""
        self.on_reload = None  # callable(self), right after a successful reload
        self.hook = None  # callable(cmd, stdin) -> (rc, out) | None; may raise

    def run(self, cmd, stdin=None):
        self.calls.append(cmd)
        if self.hook:
            hit = self.hook(cmd, stdin)
            if hit is not None:
                return hit
        if cmd == "date +%z":
            return 0, self.offset + "\n"
        if cmd == "date +%s":
            return 0, f"{int(sched.utcnow().timestamp()) + self.clock_skew}\n"
        if cmd == "df -k /tmp | tail -1 | awk '{print $4}'":
            return 0, f"{self.tmp_free}\n"
        if cmd == "uci -q get network.wan.device":
            return 0, self.wan + "\n"
        if cmd.startswith("uci -q get dhcp.") and cmd.endswith(".mac"):
            name = cmd[len("uci -q get dhcp.") : -len(".mac")]
            return (0, self.static[name] + "\n") if name in self.static else (1, "")
        if cmd.startswith("grep -i -m1 ' "):
            name = cmd.split("'")[1].strip()
            return (0, self.leases[name] + "\n") if name in self.leases else (1, "")
        if cmd == BREAD:
            return 0, (sched.ABSENT + "\n" if self.bfile is None else self.bfile)
        if cmd == BWRITE:
            self.bfile = stdin
            return 0, ""
        if cmd == BREMOVE:
            self.bfile = None
            return 0, ""
        if cmd == "nft -f -" and stdin == PROBE_LOAD:
            return (0, "") if self.bridge_ok else (1, "/tmp/x.nft:1:1-14: Error: Could not process rule: Operation not supported\n")
        if cmd == PROBE_DEL:
            return 0, ""
        if cmd == BLOAD:
            self.reloads += 1
            if self.bload_fail:
                self.bload_fail -= 1
                return 1, "/etc/device-schedule-bridge.nft:9:3-40: Error: Could not process rule: No such file or directory\n"
            self.blive = self.bfile
            return 0, ""
        if cmd == BUNLOAD:
            self.blive = None
            return 0, ""
        if cmd == BLIST:
            if self.blive is None:
                return 1, "Error: No such file or directory\n"
            lines = self.blive.splitlines(keepends=True)
            if self.bdrop:
                lines = [line for line in lines if sched.MARK not in line]
            return 0, "".join(lines)
        if cmd == INIT_TEST:
            return (0, "") if self.init else (1, "")
        if cmd == INIT_WRITE:
            self.init, self.init_text = True, stdin
            return 0, ""
        if cmd == INIT_ENABLE:
            return 0, ""
        if cmd == INIT_REMOVE:
            self.init, self.init_text = False, None
            return 0, ""
        if cmd == READ:
            return 0, (sched.ABSENT + "\n" if self.file is None else self.file)
        if cmd == "nft -c -f -":
            self.standalone = stdin
            return (1, "Error: syntax error, unexpected\n") if self.reject_nft else (0, "")
        if cmd == WRITE:
            self.file = stdin
            return 0, ""
        if cmd == REMOVE:
            self.file = None
            return 0, ""
        if cmd == f"test -e {F} && cp {F} {PREV} || rm -f {PREV}":
            self.prev = self.file
            return 0, ""
        if cmd == f"test -e {PREV}":
            return (0, "") if self.prev is not None else (1, "")
        if cmd == "fw4 check":
            return (1, "Error: ruleset invalid\n") if self.fw4_check_fails else (0, "Ruleset passes nftables check.\n")
        if cmd.startswith(ARM):
            self.loop_text = cmd
            if self.arm_fails:  # the flag could not be created: no loop either
                return 1, f"touch: {FLAG}: No space left on device\n"
            self.flag = self.loop = True
            return 0, ""
        if cmd == "fw4 reload":
            self.reloads += 1
            if self.reload_fails:
                return 1, "fw4: some error\n"
            self.live = self.file
            if self.on_reload:
                self.on_reload(self)
            return 0, ""
        if cmd == f"nft list chain inet fw4 {CHAIN}":
            if self.live is None:
                return 1, "Error: No such file or directory\n"
            lines = self.live.splitlines(keepends=True)
            if self.drop_rules:
                lines = [line for line in lines if sched.MARK not in line]
            return 0, "".join(lines)
        if cmd == f"nft list chain inet fw4 {sched.ACCEPT_CHAIN}":
            if self.rate is None:
                return 1, "Error: No such file or directory\n"
            self.accept += self.rate
            return 0, (
                '\t\tct state invalid counter packets 3 bytes 120 drop comment "!fw4: Prevent NAT leakage"\n'
                f'\t\toifname "{self.wan}" counter packets {self.accept} bytes {self.accept * 40} '
                f'accept comment "!fw4: {sched.ACCEPT_RULE}"\n'
            )
        if cmd == "nslookup openwrt.org 127.0.0.1 >/dev/null 2>&1":
            return (0, "") if self.dns else (1, "")
        if cmd == f"test -e {FLAG} || {sched.DEADMAN_ALIVE}":
            return (0, "") if self.flag or self.loop else (1, "")
        if cmd in (sched.DEADMAN_ALIVE, f"sleep 1; {sched.DEADMAN_ALIVE}"):
            alive = self.loop and (self.flag or self.stubborn)
            if self.loop and not self.flag and not self.stubborn:  # the loop sees its flag has gone
                if self.exit_after > 0:
                    self.exit_after -= 1
                    alive = True  # ... but not instantly
                else:
                    self.loop = False
            return (0, "") if alive else (1, "")
        if cmd == DISARM:
            self.flag = False
            return 0, ""
        if cmd == f"rm -f {PREV}":
            self.prev = None
            return 0, ""
        raise AssertionError(f"the tool sent a command the fake router does not model: {cmd!r}")


@pytest.fixture
def fake(monkeypatch):
    f = FakeRouter()
    f.rt = sched.Router(run=f.run, sleep=lambda s: None)
    monkeypatch.setattr(sched, "local_internet", lambda: f.local)
    monkeypatch.setattr(sched, "local_zone_name", lambda: TZ)  # a CI runner is not in Oslo
    monkeypatch.setattr(sched, "utcnow", lambda: WINTER)
    return f


def quiet(*_):
    pass


# --------------------------------------------------------------------------- rendering


class TestRender:
    def test_a_daily_window_is_rendered_in_router_clock_time(self):
        [out_], [in_] = rules(include([block()]))
        assert 'ether saddr ' + MAC + ' meta hour "20:00:00"-"22:59:59"' in out_
        assert out_.endswith('counter reject comment "!sched: kid-pc to-wan"')
        assert 'iifname "eth0" ether daddr ' + MAC + ' meta hour "20:00:00"-"22:59:59"' in in_
        assert in_.endswith('counter drop comment "!sched: kid-pc from-wan"')
        text = include([block()])
        assert "meta day" not in text  # every day: no weekday match at all
        assert f"{sched.RENDERED_FOR}+0000" in text

    def test_the_same_window_moves_an_hour_with_dst(self):
        summer = out_rules(include([block()], at=SUMMER))[0]
        assert 'meta hour "19:00:00"-"21:59:59"' in summer

    def test_a_router_that_keeps_the_schedule_zone_needs_no_shift(self):
        assert 'meta hour "21:00:00"-"23:59:59"' in out_rules(include([block()], offset="+0100"))[0]

    def test_another_router_offset_shifts_the_hours(self):
        assert 'meta hour "15:00:00"-"17:59:59"' in out_rules(include([block()], offset="-0500"))[0]

    def test_weekdays_use_full_day_names(self):
        [out_], [in_] = rules(include([block(days="mon-fri")]))
        for line in (out_, in_):
            assert "meta day { Monday, Tuesday, Wednesday, Thursday, Friday } meta hour" in line

    def test_an_overnight_window_splits_at_router_midnight_and_shifts_the_weekdays(self):
        rules = out_rules(include([block(start="22:30", stop="06:30", days="mon-fri")]))
        assert len(rules) == 2
        assert "meta day { Tuesday, Wednesday, Thursday, Friday, Saturday } meta hour \"00:00:00\"-\"05:29:59\"" in rules[0]
        assert "meta day { Monday, Tuesday, Wednesday, Thursday, Friday } meta hour \"21:30:00\"-\"23:59:59\"" in rules[1]

    def test_an_overnight_window_on_every_day_needs_no_weekday_match(self):
        rules = out_rules(include([block(start="23:00", stop="02:00")]))
        assert [r.split('meta hour ')[1].split(" counter")[0] for r in rules] == ['"00:00:00"-"00:59:59"', '"22:00:00"-"23:59:59"']
        assert all("meta day" not in r for r in rules)

    def test_a_window_landing_on_another_router_clock_weekday_shifts_the_day_set(self):
        # Monday 07:00 in Tokyo is Sunday 22:00 on a UTC clock
        rules = out_rules(include([block(start="07:00", stop="08:00", days="mon-fri")], tz="Asia/Tokyo"))
        assert "meta day { Monday, Tuesday, Wednesday, Thursday, Sunday } meta hour \"22:00:00\"-\"22:59:59\"" in rules[0]

    def test_hours_follow_the_zone_offset_of_each_weekdays_next_occurrence(self):
        monday = [block(days="mon")]
        sat_before = datetime(2027, 3, 20, 12, tzinfo=UTC)  # next Monday is the 22nd: still CET
        sat_after = datetime(2027, 3, 27, 12, tzinfo=UTC)  # next Monday is the 29th: already CEST
        assert '"20:00:00"-"22:59:59"' in out_rules(include(monday, at=sat_before))[0]
        assert '"19:00:00"-"21:59:59"' in out_rules(include(monday, at=sat_after))[0]

    def test_no_devices_means_no_include(self):
        assert sched.render([], tz_name=TZ, router_offset="+0000", wan="eth0", now=WINTER) is None

    def test_devices_are_sorted_by_name_and_the_spec_round_trips(self):
        text = include([block("tablet", MAC2), block()])
        assert text.index('"!sched: kid-pc to-wan"') < text.index('"!sched: tablet to-wan"')
        assert sched.blocks_from_file(text) == [block(), block("tablet", MAC2)]
        assert sched.parse_spec(text)["tz"] == TZ and sched.parse_spec(text)["wan"] == "eth0"

    def test_rule_lines_are_the_rules_and_nothing_else(self):
        text = include([block()])
        assert sched.rule_lines(text) == out_rules(text) + [l.strip() for l in text.splitlines() if "iifname" in l]
        assert sched.rule_count(text) == 2 and sched.rule_lines(None) == []

    def test_a_file_without_the_spec_header_is_not_ours_to_touch(self):
        with pytest.raises(sched.ScheduleError, match="not managed by this tool"):
            sched.parse_spec("chain device_schedule_pre_forward {\n}\n")

    def test_is_blocked_covers_the_whole_window_and_nothing_more(self):
        b = block()
        inside = [datetime(2026, 12, 7, 20, 0, tzinfo=UTC), datetime(2026, 12, 7, 21, 59, 59, tzinfo=UTC)]
        outside = [datetime(2026, 12, 7, 19, 59, 59, tzinfo=UTC), datetime(2026, 12, 7, 23, 0, tzinfo=UTC)]  # 20:59:59 and 00:00 CET
        assert all(sched.is_blocked(b, TZ, t) for t in inside)
        assert not any(sched.is_blocked(b, TZ, t) for t in outside)

    def test_is_blocked_follows_the_window_not_the_calendar_day(self):
        b = block(start="22:30", stop="06:30", days="mon-fri")
        tuesday_05_cet = datetime(2026, 12, 8, 4, 0, tzinfo=UTC)  # inside Monday's window
        saturday_05_cet = datetime(2026, 12, 12, 4, 0, tzinfo=UTC)  # still inside Friday night's window
        sunday_05_cet = datetime(2026, 12, 13, 4, 0, tzinfo=UTC)  # would be Saturday night's: not scheduled
        assert sched.is_blocked(b, TZ, tuesday_05_cet)
        assert sched.is_blocked(b, TZ, saturday_05_cet)
        assert not sched.is_blocked(b, TZ, sunday_05_cet)

    def test_next_offset_change_is_the_dst_switch(self):
        assert sched.next_offset_change(TZ, WINTER).strftime("%Y-%m-%d %H:%M") in ("2027-03-28 01:00", "2027-03-28 01:01")
        assert sched.next_offset_change(TZ, SUMMER).strftime("%Y-%m-%d %H:%M") in ("2026-10-25 01:00", "2026-10-25 01:01")
        assert sched.next_offset_change("UTC", WINTER) is None

    @pytest.mark.parametrize(
        "fields",
        [
            dict(mac="02:00:00:aa"),  # not a MAC
            dict(name="kid pc; reboot"),  # shell / nft metacharacters
            dict(start="9pm"),
            dict(stop="25:00"),
            dict(name='"quoted"'),
        ],
    )
    def test_bad_blocks_are_rejected(self, fields):
        base = dict(name="kid-pc", mac=MAC, start="21:00", stop="00:00")
        with pytest.raises(sched.ScheduleError):
            sched.make_block(fields.get("name", "kid-pc"), fields.get("mac", MAC), fields.get("start", "21:00"), fields.get("stop", "00:00"), "all")

    def test_bad_zone_offset_or_wan_is_rejected_before_rendering(self):
        with pytest.raises(sched.ScheduleError):
            include([block()], tz="Mars/Olympus")
        with pytest.raises(sched.ScheduleError):
            include([block()], offset="UTC")
        with pytest.raises(sched.ScheduleError):
            sched.render([block()], tz_name=TZ, router_offset="+0000", wan='eth0"; reboot', now=WINTER)
        with pytest.raises(sched.ScheduleError):
            sched.parse_days("mon-funday")
        with pytest.raises(sched.ScheduleError):
            sched.split_block("21:00")

    def test_day_and_mac_spellings(self):
        assert sched.parse_days("all") == sched.parse_days("") == sched.parse_days("*") == ()
        assert sched.parse_days("mon-fri") == ("mon", "tue", "wed", "thu", "fri")
        assert sched.parse_days("fri,mon,wed") == ("mon", "wed", "fri")
        assert sched.normalize_mac("02-00-00-AA-BB-01\n") == MAC
        assert sched.normalize_mac("0200.00aa.bb01 kid-pc") == MAC
        assert sched.normalize_mac("02:00:00:aa") is None and sched.normalize_mac("") is None

    def test_midnight_to_midnight_is_the_whole_day(self):
        whole = out_rules(include([block(start="00:00", stop="00:00")], offset="+0100"))
        assert whole == ['oifname "eth0" ether saddr ' + MAC + ' meta hour "00:00:00"-"23:59:59" counter reject comment "!sched: kid-pc to-wan"']
        # on a UTC clock the same Oslo day runs 23:00 to 23:00
        utc_day = [r.split('meta hour ')[1].split(" counter")[0] for r in out_rules(include([block(start="00:00", stop="00:00")]))]
        assert utc_day == ['"00:00:00"-"22:59:59"', '"23:00:00"-"23:59:59"']


# --------------------------------------------------------------------------- apply


class TestApply:
    def test_the_write_goes_check_write_check_deadman_reload_verify_disarm(self, fake):
        text = include([block()])
        sched.apply(fake.rt, text, log=quiet)
        c = fake.calls
        order = [
            c.index("nslookup openwrt.org 127.0.0.1 >/dev/null 2>&1"),  # the baseline
            c.index("nft -c -f -"),
            c.index(WRITE),
            c.index("fw4 check"),
            next(i for i, cmd in enumerate(c) if cmd.startswith(ARM)),
            c.index(f"sleep 1; {sched.DEADMAN_ALIVE}"),  # armed only once the loop is seen running
            c.index("fw4 reload"),
            c.index(DISARM),
        ]
        assert order == sorted(order)
        assert c.count("nslookup openwrt.org 127.0.0.1 >/dev/null 2>&1") == 2  # baseline + after
        assert fake.standalone.startswith("table inet device_schedule_check {\n") and f"chain {CHAIN}" in fake.standalone
        assert fake.file == text == fake.live and fake.reloads == 1 and not fake.flag and not fake.loop

    def test_an_identical_include_is_not_reloaded(self, fake):
        text = include([block()])
        fake.file = fake.live = text
        sched.apply(fake.rt, text, log=quiet)
        assert fake.reloads == 0 and WRITE not in fake.calls and "fw4 check" not in fake.calls

    def test_removing_the_last_device_removes_the_include_and_the_chain(self, fake):
        fake.file = fake.live = include([block()])
        sched.apply(fake.rt, None, log=quiet)
        assert fake.file is None and fake.live is None and fake.reloads == 1
        assert f"cp {PREV} {F};" in fake.loop_text  # its undo is putting the old include back

    def test_a_fresh_installs_deadman_undoes_by_removing_the_file(self, fake):
        sched.apply(fake.rt, include([block()]), log=quiet)
        assert f"rm -f {F};" in fake.loop_text and f"cp {PREV}" not in fake.loop_text
        assert f"test -e {PREV}" in fake.calls  # and the backup step confirmed there is nothing to restore

    def test_the_deadman_puts_the_previous_include_back_and_reboots_only_if_that_fails(self, fake):
        old = include([block("tablet", MAC2)])
        fake.file = fake.live = old
        sched.apply(fake.rt, include([block()]), log=quiet)
        loop = fake.loop_text.split("setsid sh -c '", 1)[1].rsplit("' >/dev/null", 1)[0]
        assert f"cp {PREV} {F}; logger -t device-schedule" in loop
        assert loop.endswith("fw4 reload || reboot; " + f"rm -f {FLAG} {PREV}")
        assert "'" not in loop  # it is single-quoted on the router: a quote inside would break out of it

    def test_the_deadman_command_is_one_single_quoted_loop_that_cleans_up_after_itself(self):
        cmd = sched.deadman_command("true")
        loop = cmd.split("setsid sh -c '", 1)[1].rsplit("' >/dev/null", 1)[0]
        assert "'" not in loop  # a quote inside would break out of the single-quoted script
        assert loop.startswith(sched.DEADMAN_MARK + "; ")  # recognised by its command line, no pidfile
        assert f"[ -e {FLAG} ] || exit 0" in loop and loop.endswith("fw4 reload || reboot; " + f"rm -f {FLAG} {PREV}")
        assert cmd == f"if touch {FLAG}; then setsid sh -c '{loop}' >/dev/null 2>&1 & fi"  # no flag, no loop
        assert not PREV.startswith("/tmp")  # the undo copy must not depend on a tmpfs having room

    def test_the_liveness_probe_matches_the_loop_and_never_the_probing_shell(self):
        pattern = sched.DEADMAN_ALIVE.split("'")[1]
        loop_cmdline = "sh -c " + sched.deadman_command("true").split("sh -c '", 1)[1].rsplit("' >/dev/null", 1)[0]
        assert re.search(pattern, loop_cmdline)
        assert not re.search(pattern, sched.DEADMAN_ALIVE)  # the [1] stops it matching its own command line

    def test_an_armed_deadman_blocks_a_second_run(self, fake):
        fake.flag = True
        with pytest.raises(sched.ScheduleError, match="deadman is armed"):
            sched.apply(fake.rt, include([block()]), log=quiet)
        assert WRITE not in fake.calls and fake.reloads == 0

    def test_an_include_nftables_rejects_is_never_written(self, fake):
        fake.reject_nft = True
        with pytest.raises(sched.ScheduleError, match="nftables rejects the rendered include"):
            sched.apply(fake.rt, include([block()]), log=quiet)
        assert WRITE not in fake.calls and fake.reloads == 0

    def test_fw4_check_rejection_restores_the_disk_and_never_reloads(self, fake):
        old = include([block("tablet", MAC2)])
        fake.file = fake.live = old
        fake.fw4_check_fails = True
        with pytest.raises(sched.ScheduleError, match="rejected the new ruleset"):
            sched.apply(fake.rt, include([block()]), log=quiet)
        assert fake.file == old and fake.reloads == 0 and not fake.flag
        assert fake.calls.count(WRITE) == 2  # written, then put back

    def test_a_deadman_that_cannot_arm_leaves_the_disk_as_it_was(self, fake):
        old = include([block("tablet", MAC2)])
        fake.file = fake.live = old
        fake.arm_fails = True
        with pytest.raises(sched.ScheduleError, match="did not arm.*No space left on device.*previous include restored"):
            sched.apply(fake.rt, include([block()]), log=quiet)
        assert fake.file == old and fake.reloads == 0 and not fake.flag

    def test_a_full_tmp_is_refused_before_anything_is_touched(self, fake):
        fake.tmp_free = 4  # measured on a long-lived ERX on 2026-12-07, 121 MB tmpfs
        with pytest.raises(sched.ScheduleError, match="has 4 KB free"):
            sched.apply(fake.rt, include([block()]), log=quiet)
        assert WRITE not in fake.calls and fake.reloads == 0 and not fake.flag
        probe = "df -k /tmp | tail -1 | awk '{print $4}'"
        assert probe in fake.calls and not any("nft -c" in cmd or "nslookup" in cmd for cmd in fake.calls)

    def test_the_backup_lives_on_the_overlay_and_is_dropped_after_success(self, fake):
        sched.apply(fake.rt, include([block()]), log=quiet)
        assert fake.prev is None and f"rm -f {PREV}" in fake.calls

    def test_a_loop_that_takes_a_moment_to_notice_its_flag_is_waited_for(self, fake):
        fake.exit_after = 2
        sched.apply(fake.rt, include([block()]), log=quiet)
        assert not fake.loop and not fake.flag and fake.reloads == 1

    def test_a_running_loop_blocks_a_second_run_even_without_its_flag(self, fake):
        fake.loop = True
        with pytest.raises(sched.ScheduleError, match="deadman is armed"):
            sched.apply(fake.rt, include([block()]), log=quiet)
        assert WRITE not in fake.calls and fake.reloads == 0

    def test_a_failed_reload_restores_the_disk_and_disarms(self, fake):
        old = include([block("tablet", MAC2)])
        fake.file = fake.live = old
        fake.reload_fails = True
        with pytest.raises(sched.ScheduleError, match="fw4 reload failed.*previous include restored"):
            sched.apply(fake.rt, include([block()]), log=quiet)
        assert fake.file == old and fake.reloads == 1 and not fake.flag and not fake.loop

    def test_rules_that_did_not_land_trigger_a_revert(self, fake):
        old = include([block("tablet", MAC2)])
        fake.file = fake.live = old
        fake.drop_rules = True
        with pytest.raises(sched.ScheduleError, match="holds 0 schedule rules, expected 2.*previous include restored"):
            sched.apply(fake.rt, include([block()]), log=quiet)
        assert fake.reloads == 2 and fake.file == old and not fake.flag

    @pytest.mark.parametrize(
        "breakage, complaint",
        [
            (lambda f: setattr(f, "dns", False), "router DNS stopped answering"),
            (lambda f: setattr(f, "rate", 0), "no new WAN flows"),
            (lambda f: setattr(f, "local", False), "this host lost its internet"),
        ],
    )
    def test_a_regression_after_the_reload_reverts_to_the_previous_ruleset(self, fake, breakage, complaint):
        old = include([block("tablet", MAC2)])
        fake.file = fake.live = old
        fake.on_reload = breakage
        with pytest.raises(sched.ScheduleError, match=complaint):
            sched.apply(fake.rt, include([block()]), log=quiet)
        assert fake.reloads == 2 and fake.file == old and fake.live == old and not fake.flag

    def test_a_service_already_down_before_the_change_is_not_blamed_on_it(self, fake):
        fake.dns = fake.local = False
        fake.rate = 0
        text = include([block()])
        out = []
        sched.apply(fake.rt, text, log=out.append)
        assert fake.reloads == 1 and fake.file == text == fake.live
        assert sum(line.startswith("note:") for line in out) == 3

    def test_the_router_vanishing_mid_revert_leaves_the_deadman_as_the_backstop(self, fake):
        old = include([block("tablet", MAC2)])
        fake.file = fake.live = old
        fake.on_reload = lambda f: setattr(f, "dns", False)  # the new ruleset breaks DNS

        def hook(cmd, stdin):
            if cmd == "fw4 reload" and fake.reloads == 1:  # the revert reload never gets through
                raise sched.RouterUnreachable("ssh died")

        fake.hook = hook
        with pytest.raises(sched.ScheduleError, match=r"DNS stopped answering.*REVERT FAILED.*deadman restores"):
            sched.apply(fake.rt, include([block()]), log=quiet)
        assert fake.reloads == 1 and fake.flag and fake.loop  # left armed on purpose

    def test_a_deadman_that_refuses_to_disarm_is_reported_not_hidden(self, fake):
        fake.stubborn = True
        text = include([block()])
        with pytest.raises(sched.ScheduleError, match="deadman still running"):
            sched.apply(fake.rt, text, log=quiet)
        assert fake.reloads == 1 and fake.file == text  # applied, but the revert is coming


# --------------------------------------------------------------------------- sync


class TestSync:
    def test_in_sync_touches_nothing_and_says_so(self, fake):
        text = include([block()])
        fake.file = fake.live = text
        out = []
        assert sched.cmd_sync(args("sync"), fake.rt, log=out.append) == 0
        assert fake.reloads == 0 and WRITE not in fake.calls
        assert "in sync" in "\n".join(out) and "+0000" in "\n".join(out)

    def test_a_dst_change_rerenders_the_hours(self, fake, monkeypatch):
        text = include([block()])
        fake.file = fake.live = text
        monkeypatch.setattr(sched, "utcnow", lambda: SUMMER)
        assert sched.cmd_sync(args("sync"), fake.rt, log=quiet) == 0
        assert fake.reloads == 1 and '"19:00:00"-"21:59:59"' in fake.file and fake.live == fake.file
        assert not fake.flag

    def test_a_router_clock_change_rerenders_the_hours(self, fake):
        text = include([block()])
        fake.file = fake.live = text
        fake.offset = "+0100"
        sched.cmd_sync(args("sync"), fake.rt, log=quiet)
        assert fake.reloads == 1 and '"21:00:00"-"23:59:59"' in on_disk(fake)

    def test_a_hand_applied_layout_with_the_same_rules_is_in_sync(self, fake):
        body = "chain " + include([block()]).split("chain ", 1)[1]
        spec = '# spec-v1: {"tz":"Europe/Oslo","rendered_for_offset":"+0000","wan":"eth0",' '"devices":[{"name":"kid-pc","mac":"' + MAC + '","start":"21:00","stop":"00:00","days":[]}]}'
        fake.file = fake.live = "# written by hand\n" + spec + "\n\n" + body
        assert sched.cmd_sync(args("sync"), fake.rt, log=quiet) == 0
        assert fake.reloads == 0 and WRITE not in fake.calls

    def test_no_include_is_a_noop_not_an_error(self, fake):
        assert sched.cmd_sync(args("sync"), fake.rt, log=quiet) == 0
        assert fake.reloads == 0

    def test_a_file_that_is_not_ours_is_refused(self, fake):
        fake.file = fake.live = "chain device_schedule_pre_forward {\n}\n"
        with pytest.raises(sched.ScheduleError, match="not managed by this tool"):
            sched.cmd_sync(args("sync"), fake.rt, log=quiet)
        assert fake.reloads == 0

    def test_dry_run_shows_the_stale_render_without_writing(self, fake, monkeypatch):
        fake.file = fake.live = include([block()])
        monkeypatch.setattr(sched, "utcnow", lambda: SUMMER)
        out = []
        sched.cmd_sync(args("sync", "--dry-run"), fake.rt, log=out.append)
        assert fake.reloads == 0 and WRITE not in fake.calls
        assert '"19:00:00"-"21:59:59"' in "\n".join(out)


# --------------------------------------------------------------------------- set / clear


class TestSetClear:
    def test_set_resolves_the_mac_from_the_static_lease_and_writes_the_include(self, fake):
        fake.static["kid-pc"] = "02-00-00-AA-BB-01"  # any punctuation; normalized
        assert sched.cmd_set(args("set", "--device", "kid-pc"), fake.rt, log=quiet) == 0
        assert on_disk(fake).count(f"ether saddr {MAC} ") == 1 and '"!sched: kid-pc to-wan"' in on_disk(fake)
        assert sched.blocks_from_file(fake.file) == [block()]
        assert "grep -i -m1" not in "\n".join(fake.calls)  # the lease file is only a fallback
        assert fake.reloads == 1 and not fake.flag

    def test_set_falls_back_to_an_active_lease(self, fake):
        fake.leases["kid-pc"] = MAC
        sched.cmd_set(args("set", "--device", "kid-pc"), fake.rt, log=quiet)
        assert any(cmd.startswith("grep -i -m1 ' kid-pc '") for cmd in fake.calls)
        assert on_disk(fake).count(f"ether saddr {MAC} ") == 1

    def test_set_fails_closed_for_an_unknown_device(self, fake):
        with pytest.raises(sched.ScheduleError, match="no MAC for 'kid-pc'"):
            sched.cmd_set(args("set", "--device", "kid-pc"), fake.rt, log=quiet)
        assert WRITE not in fake.calls and fake.reloads == 0 and fake.file is None

    def test_set_refuses_this_hosts_own_mac(self, fake, monkeypatch):
        monkeypatch.setattr(sched, "local_macs", lambda: {MAC})
        with pytest.raises(sched.ScheduleError, match="refusing to cut its own uplink"):
            sched.cmd_set(args("set", "--device", "kid-pc", "--mac", MAC), fake.rt, log=quiet)
        assert fake.reloads == 0 and fake.file is None

    def test_set_dry_run_changes_nothing(self, fake):
        out = []
        sched.cmd_set(args("set", "--device", "kid-pc", "--mac", MAC, "--dry-run"), fake.rt, log=out.append)
        assert fake.reloads == 0 and fake.file is None and not fake.calls.count("fw4 check")
        text = "\n".join(out)
        assert "nothing written, nothing reloaded" in text and "20:00:00-22:59:59 on every day" in text
        assert "BLOCKED NOW" in text  # pinned "now" is the Monday the window opens

    def test_set_keeps_the_devices_already_scheduled(self, fake):
        tablet = block("tablet", MAC2)
        fake.file = fake.live = include([tablet])
        sched.cmd_set(args("set", "--device", "kid-pc", "--mac", MAC), fake.rt, log=quiet)
        assert sched.blocks_from_file(fake.file) == [block(), tablet]

    def test_set_again_keeps_the_stored_window_and_days(self, fake):
        fake.file = fake.live = include([block(start="22:00", stop="23:00", days="mon-fri")])
        sched.cmd_set(args("set", "--device", "kid-pc", "--mac", MAC), fake.rt, log=quiet)
        assert sched.blocks_from_file(fake.file) == [block(start="22:00", stop="23:00", days="mon-fri")]

    def test_set_replaces_the_entry_that_already_owns_the_mac(self, fake):
        fake.file = fake.live = include([block("old-name", MAC)])
        sched.cmd_set(args("set", "--device", "kid-pc", "--mac", MAC, "--days", "mon-fri"), fake.rt, log=quiet)
        assert sched.blocks_from_file(fake.file) == [block(days="mon-fri")]

    def test_set_uses_the_router_offset_for_the_hours(self, fake):
        fake.offset = "+0100"
        sched.cmd_set(args("set", "--device", "kid-pc", "--mac", MAC), fake.rt, log=quiet)
        assert '"21:00:00"-"23:59:59"' in on_disk(fake)

    def test_clear_all_removes_the_include(self, fake):
        fake.file = fake.live = include([block()])
        sched.cmd_clear(args("clear", "--all"), fake.rt, log=quiet)
        assert fake.file is None and fake.live is None and fake.reloads == 1

    def test_clear_one_device_keeps_the_rest(self, fake):
        fake.file = fake.live = include([block(), block("tablet", MAC2)])
        sched.cmd_clear(args("clear", "--device", "kid-pc"), fake.rt, log=quiet)
        assert sched.blocks_from_file(fake.file) == [block("tablet", MAC2)]
        assert f"ether saddr {MAC} " not in on_disk(fake)

    def test_clear_an_unknown_device_is_an_error_and_nothing_is_reloaded(self, fake):
        fake.file = fake.live = include([block()])
        with pytest.raises(sched.ScheduleError, match="no device 'nobody'"):
            sched.cmd_clear(args("clear", "--device", "nobody"), fake.rt, log=quiet)
        assert fake.reloads == 0
        with pytest.raises(sched.ScheduleError, match="--device NAME or --all"):
            sched.cmd_clear(args("clear"), fake.rt, log=quiet)

    def test_wan_override_skips_the_routers_own_setting(self, fake):
        f = FakeRouter(wan="")
        f.rt = sched.Router(run=f.run, sleep=lambda s: None, wan="wwan0")
        assert f.rt.wan_device() == "wwan0"
        assert not any("network.wan.device" in c for c in f.calls)

    def test_a_router_without_a_wan_interface_is_told_what_to_do(self):
        f = FakeRouter(wan="")
        rt = sched.Router(run=f.run, sleep=lambda s: None)
        with pytest.raises(sched.ScheduleError, match=r"network\.wan\.device.*--wan IFNAME"):
            rt.wan_device()

    def test_the_clock_is_read_in_seconds_since_the_epoch(self, fake):
        fake.hook = lambda cmd, stdin: (0, "1796517000\n") if cmd == "date +%s" else None
        assert fake.rt.clock() == 1796517000

    def test_an_unreadable_clock_is_an_error(self, fake):
        fake.hook = lambda cmd, stdin: (0, "Mon Dec  8 05:10:00 UTC 2026\n") if cmd == "date +%s" else None
        with pytest.raises(sched.ScheduleError, match="router clock"):
            fake.rt.clock()

    @pytest.mark.parametrize(
        "argv, env, addr",
        (
            (["--router", "root@192.0.2.1", "--wan", "wwan0", "status"], {}, "root@192.0.2.1"),
            (["status"], {"ERX_SSH": "root@192.0.2.2", "ERX_WAN": "wwan0"}, "root@192.0.2.2"),
        ),
    )
    def test_the_cli_takes_router_and_wan_from_options_or_the_environment(self, monkeypatch, argv, env, addr):
        seen = {}
        real = sched.Router

        def make(addr, run=None, sleep=None, wan=None):  # a router where every command fails
            seen.update(addr=addr, wan=wan)
            return real(addr, run=lambda cmd, stdin=None: (1, ""), sleep=lambda s: None, wan=wan)

        monkeypatch.setattr(sched, "Router", make)
        monkeypatch.delenv("ERX_SSH", raising=False)
        monkeypatch.delenv("ERX_WAN", raising=False)
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        assert sched.main(argv) == 1  # nothing reachable: an error, never "nothing to do"
        assert seen == {"addr": addr, "wan": "wwan0"}

    def test_no_router_is_contacted_without_an_address_and_none_is_baked_in(self, monkeypatch, capsys):
        monkeypatch.delenv("ERX_SSH", raising=False)
        monkeypatch.setattr(sched, "Router", lambda *a, **k: pytest.fail("no router must be contacted"))
        assert sched.main(["status"]) == 1
        assert "--router root@<address>, or ERX_SSH" in capsys.readouterr().err
        assert sched.main(["render", "--mac", MAC]) == 0  # the one offline subcommand
        source = Path(sched.__file__).read_text()
        assert "ERX_SSH" in source and not re.search(r"root@\d+\.\d+\.\d+\.\d+", source), "an address in the repo"

    def test_a_malformed_router_address_is_refused(self):
        with pytest.raises(sched.ScheduleError, match="bad router address"):
            sched.resolve_router("root@a b;reboot")

    def test_the_timer_needs_the_router_address_it_bakes_in(self, tmp_path):
        with pytest.raises(sched.ScheduleError, match="give --router"):
            sched.install_timer(lambda *a, **k: None, str(tmp_path), euid=0)

    def test_clear_with_nothing_scheduled_is_a_noop(self, fake):
        assert sched.cmd_clear(args("clear", "--all"), fake.rt, log=quiet) == 0
        assert fake.reloads == 0


# --------------------------------------------------------------------------- status / timer / cli


class TestPauseResume:
    NOON = datetime(2026, 12, 7, 11, 0, tzinfo=UTC)  # Monday noon Oslo: outside a 21:00 window

    @staticmethod
    def scheduled(fake, paused=False):
        fake.file = fake.live = include([block()], at=TestPauseResume.NOON)
        fake.static = {"kid-pc": MAC}
        return fake

    def test_pause_blocks_outside_the_window_until_resumed(self, fake, monkeypatch):
        monkeypatch.setattr(sched, "utcnow", lambda: self.NOON)
        self.scheduled(fake)
        assert not sched.is_blocked(sched.blocks_from_file(on_disk(fake))[0], TZ, self.NOON)
        assert sched.cmd_pause(args("pause", "--device", "kid-pc"), fake.rt, quiet) == 0
        out_, in_ = rules(on_disk(fake))
        assert out_[0] == f'oifname "eth0" ether saddr {MAC} counter reject comment "!sched: kid-pc paused to-wan"'
        assert in_[0] == f'iifname "eth0" ether daddr {MAC} counter drop comment "!sched: kid-pc paused from-wan"'
        assert "meta hour" not in out_[0]  # not a time rule: it matches now
        assert "paused from-wan" in on_disk(fake) and "kid-pc to-wan" in on_disk(fake)  # the window rules stay
        assert sched.is_blocked(sched.blocks_from_file(on_disk(fake))[0], TZ, self.NOON)
        assert fake.reloads == 1 and not fake.flag
        assert sched.cmd_resume(args("resume", "--device", "kid-pc"), fake.rt, quiet) == 0
        assert "paused" not in on_disk(fake)
        assert not sched.is_blocked(sched.blocks_from_file(on_disk(fake))[0], TZ, self.NOON)
        assert fake.reloads == 2

    def test_pause_rules_come_first_in_the_chain(self, fake, monkeypatch):
        monkeypatch.setattr(sched, "utcnow", lambda: self.NOON)
        self.scheduled(fake)
        sched.cmd_pause(args("pause", "--device", "kid-pc"), fake.rt, quiet)
        lines = [ln.strip() for ln in on_disk(fake).splitlines() if sched.MARK in ln and not ln.lstrip().startswith("#")]
        assert [ln.split("comment")[1].strip() for ln in lines[:2]] == ['"!sched: kid-pc paused to-wan"', '"!sched: kid-pc paused from-wan"']
        assert all("counter reject" in ln or "counter drop" in ln for ln in lines)

    def test_pause_is_not_reapplied_and_never_reloads(self, fake, monkeypatch):
        monkeypatch.setattr(sched, "utcnow", lambda: self.NOON)
        self.scheduled(fake)
        sched.cmd_pause(args("pause", "--device", "kid-pc"), fake.rt, quiet)
        assert fake.reloads == 1
        seen = []
        assert sched.cmd_pause(args("pause", "--device", "kid-pc"), fake.rt, seen.append) == 0
        assert fake.reloads == 1 and any("already paused" in str(x) for x in seen)
        assert sched.cmd_resume(args("resume", "--device", "kid-pc"), fake.rt, quiet) == 0
        assert sched.cmd_resume(args("resume", "--device", "kid-pc"), fake.rt, seen.append) == 0
        assert fake.reloads == 2 and any("already on its schedule" in str(x) for x in seen)

    def test_pause_refuses_this_hosts_own_mac(self, fake, monkeypatch):
        monkeypatch.setattr(sched, "utcnow", lambda: self.NOON)
        self.scheduled(fake)
        monkeypatch.setattr(sched, "local_macs", lambda: {MAC})
        with pytest.raises(sched.ScheduleError, match="cut its own uplink"):
            sched.cmd_pause(args("pause", "--device", "kid-pc"), fake.rt, quiet)
        assert fake.reloads == 0

    def test_pause_with_nothing_scheduled_holds_the_pause_and_nothing_else(self, fake, monkeypatch, tmp_path):
        """No hours, no entry: `pause` makes one that carries the pause and no window."""
        monkeypatch.setattr(sched, "utcnow", lambda: self.NOON)
        fake.static = {"kid-pc": MAC}
        seen = []
        assert sched.cmd_pause(args("pause", "--device", "kid-pc"), fake.rt, seen.append, unit_dir=str(tmp_path)) == 0
        text = on_disk(fake)
        marked = sched.rule_lines(text)
        assert marked == [
            f'oifname "eth0" ether saddr {MAC} counter reject comment "!sched: kid-pc paused to-wan"',
            f'iifname "eth0" ether daddr {MAC} counter drop comment "!sched: kid-pc paused from-wan"',
        ]
        assert not any("meta hour" in r for r in marked)  # no hours were asked for, so none were written
        [entry] = sched.blocks_from_file(text)
        assert entry.paused and entry.windows == () and entry.to_dict() == {"name": "kid-pc", "mac": MAC, "paused": True}
        # An older copy of the tool reads `dev["start"]` and refuses the entry for lacking one — it changes
        # nothing — instead of re-rendering the schedule its own way. That holds only while no window key is written.
        assert "start" not in entry.to_dict() and "stop" not in entry.to_dict()
        assert f"# kid-pc ({MAC}): paused by hand — no internet until `resume`; no schedule, so `resume` removes the entry" in text
        assert fake.live == text and fake.reloads == 1 and not fake.flag
        assert seen[0] == "kid-pc: PAUSED — no internet until `resume` (no schedule: `resume` removes the entry)"
        assert not any("timer runs" in x for x in seen)  # an empty unit dir: no timer here to drift from

    def test_pause_of_a_device_with_no_entry_is_added_beside_the_others(self, fake, monkeypatch, tmp_path):
        monkeypatch.setattr(sched, "utcnow", lambda: self.NOON)
        self.scheduled(fake)  # kid-pc on 21:00-00:00, not paused
        fake.leases = {"teen-phone": MAC2}  # an active lease, no static one
        assert sched.cmd_pause(args("pause", "--device", "teen-phone"), fake.rt, quiet, unit_dir=str(tmp_path)) == 0
        by_name = {b.name: b for b in sched.blocks_from_file(on_disk(fake))}
        assert by_name["kid-pc"].windows and not by_name["kid-pc"].paused  # untouched
        assert by_name["teen-phone"].paused and by_name["teen-phone"].mac == MAC2 and by_name["teen-phone"].windows == ()
        assert fake.reloads == 1

    def test_pause_fails_closed_when_the_device_has_no_lease_and_no_mac_was_given(self, fake, monkeypatch):
        monkeypatch.setattr(sched, "utcnow", lambda: self.NOON)
        fake.static = {"kid-pc": MAC}
        with pytest.raises(sched.ScheduleError, match="no MAC for 'teen-phone'.*use --mac"):
            sched.cmd_pause(args("pause", "--device", "teen-phone"), fake.rt, quiet)
        assert fake.file is None and fake.reloads == 0  # nothing was scheduled, and nothing is now
        fake.file = fake.live = include([block()])
        with pytest.raises(sched.ScheduleError, match="no MAC for 'teen-phone'.*use --mac"):
            sched.cmd_pause(args("pause", "--device", "teen-phone"), fake.rt, quiet)
        with pytest.raises(sched.ScheduleError, match="name the device: --device NAME or --mac"):
            sched.cmd_pause(args("pause"), fake.rt, quiet)
        with pytest.raises(sched.ScheduleError, match="bad MAC 'zz'"):
            sched.cmd_pause(args("pause", "--mac", "zz"), fake.rt, quiet)
        with pytest.raises(sched.ScheduleError, match="cannot go in the schedule as it is"):
            sched.cmd_pause(args("pause", "--device", "x" * 40), fake.rt, quiet)
        assert fake.reloads == 0

    def test_resume_of_a_device_that_is_not_scheduled_fails_closed(self, fake):
        with pytest.raises(sched.ScheduleError, match=r"no device 'kid-pc' in the schedule \(have: none\)"):
            sched.cmd_resume(args("resume", "--device", "kid-pc"), fake.rt, quiet)
        self.scheduled(fake)
        with pytest.raises(sched.ScheduleError, match=r"no device 'teen-phone' in the schedule \(have: kid-pc\)"):
            sched.cmd_resume(args("resume", "--device", "teen-phone"), fake.rt, quiet)
        assert fake.reloads == 0

    def test_a_device_can_be_named_by_its_mac(self, fake, monkeypatch, tmp_path):
        monkeypatch.setattr(sched, "utcnow", lambda: self.NOON)
        self.scheduled(fake)
        spelled = MAC.upper().replace(":", "-")
        assert sched.cmd_pause(args("pause", "--mac", spelled), fake.rt, quiet, unit_dir=str(tmp_path)) == 0  # any spelling, no name
        assert sched.blocks_from_file(on_disk(fake))[0].paused
        fake.static = {"teen-phone": MAC2}
        assert sched.cmd_pause(args("pause", "--mac", MAC2), fake.rt, quiet, unit_dir=str(tmp_path)) == 0  # no entry, no --device: a name is made up
        by_name = {b.name: b for b in sched.blocks_from_file(on_disk(fake))}
        assert by_name["device-bb02"].paused and by_name["device-bb02"].mac == MAC2
        assert sched.cmd_resume(args("resume", "--mac", MAC2), fake.rt, quiet, unit_dir=str(tmp_path)) == 0
        assert [b.name for b in sched.blocks_from_file(on_disk(fake))] == ["kid-pc"]

    def test_a_name_and_a_mac_that_are_two_devices_are_refused(self, fake):
        fake.file = fake.live = include([block(), block("teen-phone", MAC2)])
        with pytest.raises(sched.ScheduleError, match=f"{MAC2} is scheduled as 'teen-phone', not as 'kid-pc' — name one device"):
            sched.cmd_pause(args("pause", "--device", "kid-pc", "--mac", MAC2), fake.rt, quiet)
        assert fake.reloads == 0

    def test_resume_of_a_pause_with_no_hours_removes_the_entry(self, fake, monkeypatch, tmp_path):
        monkeypatch.setattr(sched, "utcnow", lambda: self.NOON)
        fake.static = {"teen-phone": MAC2}
        sched.cmd_pause(args("pause", "--device", "teen-phone"), fake.rt, quiet, unit_dir=str(tmp_path))
        seen = []
        assert sched.cmd_resume(args("resume", "--device", "teen-phone"), fake.rt, seen.append) == 0
        assert "teen-phone: pause lifted — it has no schedule, so its entry is removed" in seen
        assert not any("back on its schedule" in x for x in seen)
        assert fake.file is None and fake.live is None and fake.reloads == 2  # the last device gone: the include goes with it
        fake.file = fake.live = include([block()])
        sched.cmd_pause(args("pause", "--device", "teen-phone"), fake.rt, quiet, unit_dir=str(tmp_path))
        sched.cmd_resume(args("resume", "--device", "teen-phone"), fake.rt, quiet)
        assert sched.rule_lines(on_disk(fake)) == sched.rule_lines(include([block()]))  # beside a scheduled device, only the pause goes

    def test_set_gives_a_pause_with_no_hours_its_hours_and_keeps_the_pause(self, fake, monkeypatch, tmp_path):
        monkeypatch.setattr(sched, "utcnow", lambda: self.NOON)
        fake.static = {"kid-pc": MAC}
        sched.cmd_pause(args("pause", "--device", "kid-pc"), fake.rt, quiet, unit_dir=str(tmp_path))
        assert sched.cmd_set(args("set", "--device", "kid-pc", "--block", "22:00-23:30", "--days", "fri,sat"), fake.rt, quiet) == 0
        [entry] = sched.blocks_from_file(on_disk(fake))
        assert entry.paused and entry.to_dict() == {"name": "kid-pc", "mac": MAC, "start": "22:00", "stop": "23:30", "days": ["fri", "sat"], "paused": True}
        assert "# kid-pc (02:00:00:aa:bb:01): no internet 22:00-23:30 Europe/Oslo, fri,sat" in on_disk(fake)
        sched.cmd_clear(args("clear", "--device", "kid-pc"), fake.rt, quiet)
        sched.cmd_pause(args("pause", "--device", "kid-pc"), fake.rt, quiet, unit_dir=str(tmp_path))
        assert sched.cmd_set(args("set", "--device", "kid-pc"), fake.rt, quiet) == 0  # no window options: the default window
        [entry] = sched.blocks_from_file(on_disk(fake))
        assert entry.paused and entry.start == "21:00" and entry.stop == "00:00"

    def test_an_entry_with_no_window_is_a_pause_and_nothing_else(self):
        with pytest.raises(sched.ScheduleError, match="no window is a pause, and must be paused"):
            sched.make_block("kid-pc", MAC, None, None, ())
        with pytest.raises(sched.ScheduleError, match="no window, so no days either"):
            sched.make_block("kid-pc", MAC, None, None, "mon-fri", paused=True)
        with pytest.raises(sched.ScheduleError, match="further windows need a first one"):
            sched.make_block("kid-pc", MAC, None, None, (), paused=True, more=(("22:00", "23:00", "all"),))
        with pytest.raises(sched.ScheduleError, match="a bonus lifts a window"):
            sched.make_block("kid-pc", MAC, None, None, (), paused=True, allow_until="2026-12-07T20:15:00+00:00")
        with pytest.raises(sched.ScheduleError, match="both a start and a stop"):
            sched.make_block("kid-pc", MAC, None, "00:00", ())
        with pytest.raises(sched.ScheduleError, match="device entry lacks 'name'"):
            sched.blocks_from_file(include([block()]).replace('"name":"kid-pc",', ""))
        # What an older copy of the tool says of a pause-only entry: it reads `start` as required, refuses, and so
        # changes nothing. That holds only while no window key is written for the entry.
        pause_only = include([sched.make_block("kid-pc", MAC, None, None, (), paused=True)])
        [entry] = json.loads(next(line for line in pause_only.splitlines() if line.startswith("# spec-v1: "))[len("# spec-v1: ") :])["devices"]
        assert entry == {"name": "kid-pc", "mac": MAC, "paused": True}
        with pytest.raises(KeyError):  # the older copy's `dev["start"]`
            entry["start"]

    def test_resume_says_whether_the_hours_block_the_device_now(self, fake, monkeypatch):
        fake.file = fake.live = include([block(paused=True)])
        seen = []
        monkeypatch.setattr(sched, "utcnow", lambda: self.NOON)  # Monday noon Oslo: outside the window
        assert sched.cmd_resume(args("resume", "--device", "kid-pc"), fake.rt, seen.append) == 0
        assert seen[:2] == ["kid-pc: back on its schedule", "  allowed now"] and len(seen) == 3 and seen[2].startswith("applied: ")
        fake.file = fake.live = include([block(paused=True)])
        seen = []
        monkeypatch.setattr(sched, "utcnow", lambda: WINTER)  # Monday 21:00 Oslo: the window has just opened
        assert sched.cmd_resume(args("resume", "--device", "kid-pc"), fake.rt, seen.append) == 0
        assert seen[:3] == [
            "kid-pc: back on its schedule",
            "  BLOCKED NOW by its window 21:00-00:00 until 00:00 Europe/Oslo",
            "  to allow it until a time of day: `extend --device kid-pc --until HH:MM`",
        ]

    def test_blocked_until_names_the_window_that_holds_now_and_when_it_ends(self):
        sundays = block(days=("mon", "fri"), stop="23:00")
        [window] = sundays.windows
        assert sched.blocked_until(sundays, TZ, WINTER) == (window, WINTER + timedelta(hours=2))  # Monday's window
        assert sched.blocked_until(sundays, TZ, self.NOON) is None  # noon is nobody's window
        sunday_evening = datetime(2026, 12, 6, 22, 30, tzinfo=UTC)  # Sunday 23:30 Oslo
        assert sched.blocked_until(sundays, TZ, sunday_evening) is None  # Sunday starts no Monday window
        overnight = block()
        assert sched.blocked_until(overnight, TZ, sunday_evening) == (overnight.windows[0], datetime(2026, 12, 6, 23, 0, tzinfo=UTC))
        two = block(stop="23:00", more=(("22:00", "23:30", "all"),))  # both hold at 22:30: the first to end is named
        assert sched.blocked_until(two, TZ, WINTER + timedelta(hours=1, minutes=30)) == (two.windows[0], WINTER + timedelta(hours=2))
        [pause_only] = sched.blocks_from_file(include([sched.make_block("kid-pc", MAC, None, None, (), paused=True)]))
        assert sched.blocked_until(pause_only, TZ, WINTER) is None and sched.is_blocked(pause_only, TZ, WINTER)

    def test_pause_dry_run_writes_nothing(self, fake, monkeypatch):
        monkeypatch.setattr(sched, "utcnow", lambda: self.NOON)
        self.scheduled(fake)
        before = on_disk(fake)
        assert sched.cmd_pause(args("pause", "--device", "kid-pc", "--dry-run"), fake.rt, quiet) == 0
        assert on_disk(fake) == before and fake.reloads == 0

    def test_pause_survives_a_reboot_of_the_tool_in_the_spec(self, fake, monkeypatch):
        monkeypatch.setattr(sched, "utcnow", lambda: self.NOON)
        self.scheduled(fake)
        sched.cmd_pause(args("pause", "--device", "kid-pc"), fake.rt, quiet)
        again = sched.blocks_from_file(on_disk(fake))[0]
        assert again.paused and again.to_dict()["paused"] is True

    def test_an_ordinary_entry_still_serialises_without_a_pause_key(self):
        assert "paused" not in block().to_dict()

    def test_status_says_paused(self, fake, monkeypatch):
        monkeypatch.setattr(sched, "utcnow", lambda: self.NOON)
        self.scheduled(fake)
        sched.cmd_pause(args("pause", "--device", "kid-pc"), fake.rt, quiet)
        seen = []
        assert sched.cmd_status(args("status"), fake.rt, seen.append) == 0
        assert any("PAUSED" in line for line in seen)


class TestExtend:
    """WINTER is Monday 21:00 Oslo: the minute a 21:00 window opens."""

    @staticmethod
    def scheduled(fake, **fields):
        fake.file = fake.live = include([block(**fields)])
        fake.static = {"kid-pc": MAC}
        return fake

    def test_a_bonus_renders_an_absolute_accept_ahead_of_the_window_drops(self, fake):
        self.scheduled(fake)
        seen = []
        assert sched.cmd_extend(args("extend", "--device", "kid-pc", "--minutes", "15"), fake.rt, seen.append) == 0
        out_, in_ = rules(on_disk(fake))
        assert out_[0].endswith(f'ether saddr {MAC} meta time "2000-01-01 00:00:00"-"2026-12-07 20:15:00" counter accept comment "!sched: kid-pc bonus to-wan"')
        assert in_[0].endswith('counter accept comment "!sched: kid-pc bonus from-wan"')
        assert 'meta hour "20:00:00"-"22:59:59"' in out_[1]  # the window rules stay, below the bonus
        assert fake.reloads == 1 and not fake.flag
        assert any("bonus until 21:15 Europe/Oslo" in x for x in seen)
        # inside its window, but the bonus's accept sits ahead of the drops: the device IS allowed until then
        assert "  allowed now (bonus until 21:15), inside its window 21:00-00:00" in seen

    def test_the_bonus_end_is_written_in_router_clock_time(self, fake):
        self.scheduled(fake)
        fake.offset = "+0100"
        sched.cmd_extend(args("extend", "--device", "kid-pc", "--minutes", "15"), fake.rt, quiet)
        assert '"2026-12-07 21:15:00"' in rules(on_disk(fake))[0][0]

    def test_a_pause_outranks_the_bonus(self, fake):
        self.scheduled(fake, paused=True, allow_until="2026-12-07T20:15:00+00:00")
        lines = sched.rule_lines(on_disk(fake))
        assert "paused to-wan" in lines[0] and "bonus to-wan" in lines[2]

    def test_a_bonus_is_a_promise_until_an_instant_only(self, fake, monkeypatch):
        self.scheduled(fake, allow_until="2026-12-07T20:15:00+00:00")
        late = WINTER + timedelta(minutes=16)
        monkeypatch.setattr(sched, "utcnow", lambda: late)
        assert not any("bonus" in ln for ln in sched.rule_lines(include([block(allow_until="2026-12-07T20:15:00+00:00")], at=late)))
        seen = []
        assert sched.cmd_status(args("status"), fake.rt, seen.append) == 1  # the file still carries the spent rule
        assert any("bonus ran out" in x for x in seen)
        assert sched.cmd_sync(args("sync"), fake.rt, quiet) == 0
        assert "bonus" not in on_disk(fake) and "allow_until" not in on_disk(fake)
        assert sched.cmd_status(args("status"), fake.rt, quiet) == 0

    def test_until_is_read_in_the_schedule_zone_and_must_be_in_the_future(self, fake):
        self.scheduled(fake)
        sched.cmd_extend(args("extend", "--device", "kid-pc", "--until", "21:30"), fake.rt, quiet)
        assert '"2026-12-07 20:30:00"' in rules(on_disk(fake))[0][0]  # 21:30 Oslo is 20:30 on a UTC router
        assert fake.reloads == 1
        with pytest.raises(sched.ScheduleError, match="already past"):
            sched.cmd_extend(args("extend", "--device", "kid-pc", "--until", "20:30"), fake.rt, quiet)
        assert fake.reloads == 1

    @pytest.mark.parametrize("minutes", (0, -5, 721, 100000))
    def test_minutes_are_bounded(self, fake, minutes):
        self.scheduled(fake)
        with pytest.raises(sched.ScheduleError, match="1..720"):
            sched.cmd_extend(args("extend", "--device", "kid-pc", "--minutes", str(minutes)), fake.rt, quiet)
        assert fake.reloads == 0

    def test_a_router_clock_that_disagrees_refuses_the_bonus(self, fake):
        self.scheduled(fake)
        before = on_disk(fake)
        fake.clock_skew = 3600
        with pytest.raises(sched.ScheduleError, match=r"clock is \+3600 s"):
            sched.cmd_extend(args("extend", "--device", "kid-pc", "--minutes", "15"), fake.rt, quiet)
        fake.clock_skew = 60
        assert sched.cmd_extend(args("extend", "--device", "kid-pc", "--minutes", "15"), fake.rt, quiet) == 0
        assert on_disk(fake) != before and fake.reloads == 1

    def test_extend_refuses_a_paused_device_an_unknown_one_and_this_hosts_mac(self, fake, monkeypatch):
        self.scheduled(fake, paused=True)
        with pytest.raises(sched.ScheduleError, match="is paused"):
            sched.cmd_extend(args("extend", "--device", "kid-pc", "--minutes", "15"), fake.rt, quiet)
        with pytest.raises(sched.ScheduleError, match="no device 'x'"):
            sched.cmd_extend(args("extend", "--device", "x", "--minutes", "15"), fake.rt, quiet)
        fake.file = fake.live = include([block()])
        monkeypatch.setattr(sched, "local_macs", lambda: {MAC})
        with pytest.raises(sched.ScheduleError, match="own uplink"):
            sched.cmd_extend(args("extend", "--device", "kid-pc", "--minutes", "15"), fake.rt, quiet)
        assert fake.reloads == 0

    def test_extend_needs_a_schedule_and_dry_run_writes_nothing(self, fake):
        with pytest.raises(sched.ScheduleError, match="nothing is scheduled"):
            sched.cmd_extend(args("extend", "--device", "kid-pc", "--minutes", "15"), fake.rt, quiet)
        self.scheduled(fake)
        before = on_disk(fake)
        assert sched.cmd_extend(args("extend", "--device", "kid-pc", "--minutes", "15", "--dry-run"), fake.rt, quiet) == 0
        assert on_disk(fake) == before and fake.reloads == 0

    def test_a_new_window_neither_lifts_a_pause_nor_a_bonus(self, fake):
        self.scheduled(fake, paused=True, allow_until="2026-12-07T20:15:00+00:00")
        sched.cmd_set(args("set", "--device", "kid-pc", "--block", "22:00-23:00"), fake.rt, quiet)
        [after] = sched.blocks_from_file(on_disk(fake))
        assert (after.start, after.stop, after.paused, after.allow_until) == ("22:00", "23:00", True, "2026-12-07T20:15:00+00:00")

    def test_a_corrupt_bonus_in_the_spec_is_refused_with_the_device_named(self):
        text = include([block()])
        broken = text.replace('"days":[]', '"days":[],"allow_until":"yesterday"')
        with pytest.raises(sched.ScheduleError, match="allow_until"):
            sched.blocks_from_file(broken)

    def test_a_bonus_without_an_offset_is_refused(self):
        with pytest.raises(sched.ScheduleError, match="does not say its offset"):
            block(allow_until="2026-12-07T20:15:00")

    def test_an_ordinary_entry_serialises_without_a_bonus_key(self):
        assert "allow_until" not in block().to_dict() and sched.bonus_until(block(), WINTER) is None


class TestWindows:
    """School nights against weekend nights: several windows, each with its own days."""
    SCHOOL = (("21:00", "00:00", "mon-thu"), ("23:00", "01:00", "fri,sat,sun"))

    @classmethod
    def school(cls, **fields):
        return block(days=cls.SCHOOL[0][2], more=cls.SCHOOL[1:], **fields)

    @classmethod
    def two(cls, fake):
        fake.file = fake.live = include([cls.school()])
        fake.static = {"kid-pc": MAC}
        return sched.blocks_from_file(on_disk(fake))[0]

    def test_two_windows_render_two_sets_of_rules(self, fake):
        self.two(fake)
        out_, _ = rules(on_disk(fake))
        assert len(out_) == 2
        assert "meta day { Monday, Tuesday, Wednesday, Thursday } meta hour" in out_[0]
        assert 'meta hour "20:00:00"-"22:59:59"' in out_[0]
        assert "meta day { Friday, Saturday, Sunday } meta hour" in out_[1]

    def test_the_second_window_is_three_evenings_and_needs_no_split_on_a_utc_router(self):
        weekend = self.school().windows[1]  # 23:00-01:00 Oslo on fri, sat, sun
        found = sched.ranges(weekend, tz_name=TZ, router_offset="+0000", now=WINTER)
        assert found == {("22:00:00", "23:59:59"): {4, 5, 6}}  # 23:00-01:00 CET is 22:00-00:00 UTC: ends at router midnight

    def test_on_a_router_that_keeps_the_zone_clock_the_weekend_window_splits(self):
        weekend = self.school().windows[1]
        found = sched.ranges(weekend, tz_name=TZ, router_offset="+0100", now=WINTER)
        assert found == {("23:00:00", "23:59:59"): {4, 5, 6}, ("00:00:00", "00:59:59"): {5, 6, 0}}  # ends sat, sun, mon mornings

    @pytest.mark.parametrize(
        "instant, blocked, why",
        (
            (datetime(2026, 12, 7, 23, 30, tzinfo=UTC), False, "Tue 00:30 Oslo: the school night ended at 00:00"),
            (datetime(2026, 12, 6, 23, 30, tzinfo=UTC), True, "Mon 00:30 Oslo: the weekend window runs to 01:00"),
            (datetime(2026, 12, 8, 22, 30, tzinfo=UTC), True, "Tue 23:30 Oslo: the school-night window"),
            (datetime(2026, 12, 10, 19, 30, tzinfo=UTC), False, "Thu 20:30 Oslo: before the school-night window"),
            (datetime(2026, 12, 11, 23, 30, tzinfo=UTC), True, "Sat 00:30 Oslo: the weekend window"),
        ),
    )
    def test_is_blocked_looks_at_every_window(self, instant, blocked, why):
        assert sched.is_blocked(self.school(), TZ, instant) is blocked, why

    def test_set_pairs_each_block_with_its_days_by_position(self, fake):
        self.two(fake)  # replaced wholesale by what the command line says
        seen = []
        sched.cmd_set(
            args("set", "--device", "kid-pc", "--block", "20:30-21:30", "--days", "mon,tue", "--block", "22:00-23:00"), fake.rt, seen.append
        )
        [after] = sched.blocks_from_file(on_disk(fake))
        assert [(w.start, w.stop, w.days) for w in after.windows] == [("20:30", "21:30", ("mon", "tue")), ("22:00", "23:00", ())]
        assert any("2 windows" in x for x in seen) and any("20:30-21:30 mon,tue, router clock +0000: 19:30:00-20:29:59 on Mon,Tue" in x for x in seen)
        assert fake.reloads == 1

    def test_a_set_without_window_options_keeps_every_window(self, fake):
        self.two(fake)
        sched.cmd_set(args("set", "--device", "kid-pc"), fake.rt, quiet)
        [after] = sched.blocks_from_file(on_disk(fake))
        assert len(after.windows) == 2 and fake.reloads == 0  # identical include: not even reloaded

    def test_days_alone_redates_the_first_window_and_drops_the_rest(self, fake):
        self.two(fake)
        sched.cmd_set(args("set", "--device", "kid-pc", "--days", "mon-fri"), fake.rt, quiet)
        [after] = sched.blocks_from_file(on_disk(fake))
        assert [(w.start, w.stop, w.days) for w in after.windows] == [("21:00", "00:00", ("mon", "tue", "wed", "thu", "fri"))]

    def test_one_window_serialises_exactly_as_before(self):
        assert "more" not in block().to_dict()
        assert block().describe(TZ) == f"kid-pc ({MAC}): no internet 21:00-00:00 Europe/Oslo, every day"

    def test_the_spec_round_trips_and_a_bad_extra_window_is_named(self):
        kid = block(more=(("22:30", "06:30", "sat,sun"),))
        again = sched.blocks_from_file(include([kid]))[0]
        assert again.windows == kid.windows and again.windows[1].days == ("sat", "sun")
        with pytest.raises(sched.ScheduleError, match="kid-pc: window 2 stop"):
            block(more=(("22:30", "nope", "sat"),))

    def test_pause_and_bonus_apply_to_the_whole_device(self):
        kid = self.school(paused=True, allow_until="2026-12-07T20:15:00+00:00")
        lines = [ln.split("comment")[1].strip() for ln in sched.rule_lines(include([kid]))]
        assert [ln.split('"!sched: kid-pc ')[1].rstrip('"') for ln in lines] == [
            "paused to-wan", "paused from-wan", "bonus to-wan", "bonus from-wan", "to-wan", "from-wan", "to-wan", "from-wan"
        ]

    def test_status_lists_the_extra_window(self, fake):
        self.two(fake)
        seen = []
        assert sched.cmd_status(args("status"), fake.rt, seen.append) == 0
        assert any("also 23:00-01:00 fri,sat,sun" in x for x in seen)

    def test_the_set_help_says_how_repeated_options_pair(self, capsys):
        with pytest.raises(SystemExit):
            sched.build_parser().parse_args(["set", "--help"])
        assert "Nth --days belongs to the Nth --block" in " ".join(capsys.readouterr().out.split())  # help text is reflowed


class TestStatusTimerCli:
    def test_status_reports_live_counters_and_exits_0_when_in_sync(self, fake):
        listed = include([block()]).replace("counter reject", "counter packets 12 bytes 840 reject")
        listed = listed.replace("counter drop", "counter packets 3 bytes 180 drop")
        fake.file, fake.live = include([block()]), listed  # on disk: bare `counter`; listed: values
        out = []
        assert sched.cmd_status(args("status"), fake.rt, log=out.append) == 0
        text = "\n".join(out)
        assert "IN SYNC" in text and "kid-pc to-wan 12 packet(s)" in text and "kid-pc from-wan 3 packet(s)" in text
        assert "BLOCKED NOW" in text and "2027-03-28T01:0" in text and "timer" in text

    def test_status_exits_1_when_the_render_is_stale(self, fake, monkeypatch):
        fake.file = fake.live = include([block()])
        monkeypatch.setattr(sched, "utcnow", lambda: SUMMER)
        out = []
        assert sched.cmd_status(args("status"), fake.rt, log=out.append) == 1
        assert "STALE" in "\n".join(out)

    def test_status_with_no_include(self, fake):
        out = []
        assert sched.cmd_status(args("status"), fake.rt, log=out.append) == 0
        assert "no schedule installed" in "\n".join(out)
        assert "both absent" in "\n".join(out)

    def test_render_subcommand_needs_no_router(self, capsys):
        assert sched.main(["render", "--mac", MAC, "--device", "kid-pc", "--at", "2026-07-01T12:00:00+02:00", "--tz", TZ]) == 0
        assert '"19:00:00"-"21:59:59"' in capsys.readouterr().out

    def test_timer_runs_a_daily_catch_up_sync(self):
        service, timer = sched.timer_units("/repo/scripts/erx_device_schedule.py", "/usr/bin/python3", "root@192.0.2.1")
        assert f'ExecStart="/usr/bin/python3" "/repo/scripts/erx_device_schedule.py" sync --router root@192.0.2.1' in service
        assert "Type=oneshot" in service
        assert "OnCalendar=*-*-* 04:17:00" in timer and "Persistent=true" in timer

    def test_install_timer_writes_the_units_and_enables_them(self, tmp_path):
        ran = []

        def run(cmd, **_):
            ran.append(cmd)
            return SimpleNamespace(returncode=0, stderr="")

        sched.install_timer(run, str(tmp_path), script="/repo/scripts/erx_device_schedule.py", router="root@192.0.2.1", euid=0)
        assert (tmp_path / f"{sched.TIMER}.service").exists() and (tmp_path / f"{sched.TIMER}.timer").exists()
        assert ran == [["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", f"{sched.TIMER}.timer"]]

    def test_install_timer_requires_root(self, tmp_path):
        with pytest.raises(sched.ScheduleError, match="needs root"):
            sched.install_timer(euid=1000, unit_dir=str(tmp_path))

    def test_the_timer_unit_names_its_script_and_its_router(self, tmp_path):
        units = tmp_path / "units"
        assert sched.timer_script(str(units)) is None and sched.timer_router(str(units)) is None  # no unit: no timer
        units.mkdir()
        service, _ = sched.timer_units("/repo/scripts/erx_device_schedule.py", "/usr/bin/python3", "root@192.0.2.1")
        (units / f"{sched.TIMER}.service").write_text(service)
        assert sched.timer_script(str(units)) == "/repo/scripts/erx_device_schedule.py"
        assert sched.timer_router(str(units)) == "root@192.0.2.1"
        (units / f"{sched.TIMER}.service").write_text("[Service]\nExecStart=/usr/bin/python3 /elsewhere/erx_device_schedule.py sync\n")  # unquoted
        assert sched.timer_script(str(units)) == "/elsewhere/erx_device_schedule.py" and sched.timer_router(str(units)) is None
        (units / f"{sched.TIMER}.service").write_text("[Service]\nType=oneshot\n")
        assert sched.timer_script(str(units)) is None  # a unit that runs nothing of ours names nothing

    def test_status_names_a_timer_that_runs_another_copy_of_the_tool(self, fake, tmp_path):
        fake.file = fake.live = include([block()])
        units = tmp_path / "units"
        units.mkdir()
        (units / f"{sched.TIMER}.timer").write_text("[Timer]\n")
        unit = units / f"{sched.TIMER}.service"
        elsewhere = tmp_path / "elsewhere" / "erx_device_schedule.py"
        unit.write_text(f'[Service]\nExecStart="/usr/bin/python3" "{elsewhere}" sync --router root@192.0.2.1\n')
        note = f"  note: the daily timer runs {elsewhere}, not this copy of the tool — every night its `sync` renders the schedule its own way; if this copy is the newer one, `install` (as root) puts it there"

        def notes() -> list[str]:
            out: list[str] = []
            assert sched.cmd_status(args("status"), fake.rt, log=out.append, unit_dir=str(units)) == 0
            return [line for line in out if "note:" in line]

        assert notes() == [note]  # the path the timer names is no file at all yet
        elsewhere.parent.mkdir()
        elsewhere.write_text("# an older copy\n")  # what is installed today: the same tool, an older text
        assert notes() == [note]
        elsewhere.write_bytes(Path(sched.__file__).read_bytes())  # the same bytes under another name: one tool, nothing to say
        assert notes() == []
        elsewhere.write_text(Path(sched.__file__).read_text() + "\n")  # one byte apart is two tools
        assert notes() == [note]
        (units / f"{sched.TIMER}.timer").unlink()
        assert notes() == []  # no timer: nothing drifts

    def test_a_pause_that_creates_an_entry_names_a_drifting_timer_once(self, fake, monkeypatch, tmp_path):
        monkeypatch.setattr(sched, "utcnow", lambda: TestPauseResume.NOON)
        units = tmp_path / "units"
        units.mkdir()
        (units / f"{sched.TIMER}.timer").write_text("[Timer]\n")
        (units / f"{sched.TIMER}.service").write_text('[Service]\nExecStart="/usr/bin/python3" "/elsewhere/erx_device_schedule.py" sync\n')
        fake.static = {"teen-phone": MAC2}
        seen = []
        assert sched.cmd_pause(args("pause", "--device", "teen-phone"), fake.rt, seen.append, unit_dir=str(units)) == 0
        assert [line for line in seen if "note:" in line] == [
            "  note: the daily timer runs /elsewhere/erx_device_schedule.py, not this copy of the tool — every night its `sync` renders the schedule its own way; if this copy is the newer one, `install` (as root) puts it there"
        ]
        seen = []
        assert sched.cmd_pause(args("pause", "--device", "teen-phone"), fake.rt, seen.append, unit_dir=str(units)) == 0
        assert seen == ["teen-phone is already paused: nothing to do"]  # an entry that exists is nothing the timer can undo

    def test_install_puts_the_tool_the_launcher_and_the_config_in_place(self, tmp_path):
        lib, bin_, conf, units = tmp_path / "lib", tmp_path / "bin", tmp_path / "default" / "erx-device-schedule", tmp_path / "units"
        place = dict(lib_dir=str(lib), bin_dir=str(bin_), config=str(conf), unit_dir=str(units), euid=0)
        environ: dict[str, str] = {}
        notes = sched.install_tool(router="root@192.0.2.1", environ=environ, **place)
        copy, launcher = lib / "erx_device_schedule.py", bin_ / "erx-device-schedule"
        assert copy.read_bytes() == Path(sched.__file__).read_bytes() and copy.stat().st_mode & 0o777 == 0o755
        assert launcher.read_text() == sched.launcher_text(copy, str(conf)) and launcher.stat().st_mode & 0o777 == 0o755
        assert conf.read_text() == sched.config_text("root@192.0.2.1") and conf.stat().st_mode & 0o777 == 0o644
        assert notes == [f"written {conf} (ERX_SSH=root@192.0.2.1, from --router)", f"written {copy}", f"written {launcher}"]
        assert not list(tmp_path.rglob("*.new"))  # nothing left staged
        # again, with nothing to say where the router is: the config written a moment ago is the answer
        assert sched.install_tool(environ=environ, **place) == [f"unchanged {copy}", f"unchanged {launcher}"]
        copy.write_text("# an older text\n")
        assert sched.install_tool(environ=environ, **place) == [f"replaced {copy}", f"unchanged {launcher}"]
        assert copy.read_bytes() == Path(sched.__file__).read_bytes()
        assert conf.read_text() == sched.config_text("root@192.0.2.1")  # never rewritten

    def test_install_takes_the_router_from_the_flag_the_environment_or_the_timer_in_that_order(self, tmp_path):
        lib, bin_, conf, units = tmp_path / "lib", tmp_path / "bin", tmp_path / "conf", tmp_path / "units"
        place = dict(lib_dir=str(lib), bin_dir=str(bin_), config=str(conf), unit_dir=str(units), euid=0)
        with pytest.raises(sched.ScheduleError, match="no router address for .*: give --router"):
            sched.install_tool(environ={}, **place)
        assert not conf.exists() and not lib.exists()  # nothing half-installed
        [note] = sched.install_tool(environ={"ERX_SSH": "root@192.0.2.2"}, **place)[:1]
        assert conf.read_text() == sched.config_text("root@192.0.2.2") and note.endswith("(ERX_SSH=root@192.0.2.2, from $ERX_SSH)")
        conf.unlink()
        [note] = sched.install_tool(router="root@192.0.2.1", environ={"ERX_SSH": "root@192.0.2.2"}, **place)[:1]
        assert conf.read_text() == sched.config_text("root@192.0.2.1") and note.endswith("from --router)")
        conf.unlink()
        units.mkdir()
        service, _ = sched.timer_units("/elsewhere/erx_device_schedule.py", "/usr/bin/python3", "root@192.0.2.3")
        (units / f"{sched.TIMER}.service").write_text(service)
        (units / f"{sched.TIMER}.timer").write_text("[Timer]\n")
        notes = sched.install_tool(environ={}, **place)
        assert conf.read_text() == sched.config_text("root@192.0.2.3") and notes[0].endswith("from the daily timer)")
        # the timer still runs another copy: said, with the way out — and that is the one thing left to do by hand
        assert notes[-1] == f"the daily timer runs /elsewhere/erx_device_schedule.py, not the installed copy — `erx-device-schedule install-timer` points it at {lib / 'erx_device_schedule.py'}"
        service, _ = sched.timer_units(str(lib / "erx_device_schedule.py"), "/usr/bin/python3", "root@192.0.2.3")
        (units / f"{sched.TIMER}.service").write_text(service)
        assert sched.install_tool(environ={}, **place) == [f"unchanged {lib / 'erx_device_schedule.py'}", f"unchanged {bin_ / 'erx-device-schedule'}"]

    def test_install_never_rewrites_a_config_and_says_when_it_disagrees(self, tmp_path):
        lib, bin_, conf = tmp_path / "lib", tmp_path / "bin", tmp_path / "conf"
        place = dict(lib_dir=str(lib), bin_dir=str(bin_), config=str(conf), unit_dir=str(tmp_path / "units"), euid=0)
        conf.write_text("# the operator's own file\nERX_SSH='root@192.0.2.9'\nERX_WAN=eth0\n")
        before = conf.read_bytes()
        notes = sched.install_tool(router="root@192.0.2.1", environ={}, **place)
        assert conf.read_bytes() == before
        assert notes == [
            f"config {conf} keeps root@192.0.2.9; this run named root@192.0.2.1 — edit the file to change it",
            f"written {lib / 'erx_device_schedule.py'}",
            f"written {bin_ / 'erx-device-schedule'}",
        ]
        assert sched.install_tool(environ={"ERX_SSH": "root@192.0.2.9"}, **place) == [  # agreed with: not worth a line
            f"unchanged {lib / 'erx_device_schedule.py'}",
            f"unchanged {bin_ / 'erx-device-schedule'}",
        ]
        conf.write_text("# a file that names no router\n")
        with pytest.raises(sched.ScheduleError, match="exists but sets no ERX_SSH"):
            sched.install_tool(router="root@192.0.2.1", environ={}, **place)
        assert conf.read_text() == "# a file that names no router\n"

    def test_install_requires_root_and_a_well_formed_address(self, tmp_path):
        place = dict(lib_dir=str(tmp_path / "lib"), bin_dir=str(tmp_path / "bin"), config=str(tmp_path / "conf"), unit_dir=str(tmp_path / "units"))
        with pytest.raises(sched.ScheduleError, match="install needs root"):
            sched.install_tool(euid=1000, **place)
        assert not (tmp_path / "lib").exists() and not (tmp_path / "conf").exists()
        with pytest.raises(sched.ScheduleError, match="bad router address"):
            sched.install_tool(router="root@192.0.2.1; reboot", euid=0, **place)
        assert not (tmp_path / "conf").exists()

    def test_the_launcher_is_valid_shell_reads_the_config_and_runs_the_installed_copy(self, tmp_path):
        lib, bin_, conf = tmp_path / "lib", tmp_path / "bin", tmp_path / "conf"
        sched.install_tool(router="root@192.0.2.1", environ={}, lib_dir=str(lib), bin_dir=str(bin_), config=str(conf), unit_dir=str(tmp_path / "units"), euid=0)
        launcher, copy = bin_ / "erx-device-schedule", lib / "erx_device_schedule.py"
        assert subprocess.run(["sh", "-n", str(launcher)], capture_output=True, text=True).returncode == 0
        copy.write_text("import os, sys\nprint(os.environ.get('ERX_SSH'), os.environ.get('ERX_WAN'), sys.argv[1:])\n")  # a stand-in that reports
        env = {"PATH": f"{Path(sys.executable).parent}:{os.environ.get('PATH', '')}", "ERX_SSH": "root@192.0.2.7"}  # set in the shell: the config wins
        ran = subprocess.run([str(launcher), "status", "--device", "kid-pc"], env=env, capture_output=True, text=True)
        assert (ran.returncode, ran.stderr) == (0, "")
        assert ran.stdout == "root@192.0.2.1 None ['status', '--device', 'kid-pc']\n"
        conf.write_text("ERX_SSH=root@192.0.2.1\nERX_WAN=eth0\n")  # every variable the file sets is exported, not only ERX_SSH
        ran = subprocess.run([str(launcher), "pause"], env=env, capture_output=True, text=True)
        assert ran.stdout == "root@192.0.2.1 eth0 ['pause']\n"

    def test_main_hands_install_to_install_tool_without_building_a_router(self, monkeypatch, capsys):
        seen: dict = {}

        def install_tool(**kw):
            seen.update(kw)
            return ["done line"]

        def no_router(*_, **__):
            pytest.fail("install works on this host: it must not build a router")

        monkeypatch.setattr(sched, "install_tool", install_tool)
        monkeypatch.setattr(sched, "Router", no_router)
        assert sched.main(["install", "--router", "root@192.0.2.1"]) == 0
        assert seen == {"router": "root@192.0.2.1"} and capsys.readouterr().out == "done line\n"

        def refused(**_):
            raise sched.ScheduleError("install needs root (writes under /usr/local/lib)")

        monkeypatch.setattr(sched, "install_tool", refused)
        assert sched.main(["install"]) == 1
        assert capsys.readouterr().err.strip() == "FAIL: install needs root (writes under /usr/local/lib)"

    def test_main_fails_closed_when_the_router_cannot_be_reached(self, monkeypatch, capsys):
        unreachable = subprocess.CompletedProcess([], 255, "", "ssh: connect to host example.invalid port 22: No route to host")
        monkeypatch.setattr(sched.subprocess, "run", lambda *a, **k: unreachable)
        assert sched.main(["status", "--router", "root@example.invalid"]) == 1
        assert "FAIL: ssh root@example.invalid failed: ssh: connect to host" in capsys.readouterr().err

    def test_real_ssh_is_batchmode_with_stdin_closed(self, monkeypatch):
        seen = {}

        def run(argv, **kw):
            seen.update(argv=argv, kw=kw)
            return subprocess.CompletedProcess(argv, 0, "+0000\n", "")

        monkeypatch.setattr(sched.subprocess, "run", run)
        assert sched.Router("root@192.0.2.1").offset() == "+0000"
        assert seen["argv"] == ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "root@192.0.2.1", "date +%z"]
        assert seen["kw"]["input"] == ""  # no remote command can hang on this terminal's stdin

    def test_an_ssh_timeout_is_router_unreachable(self, monkeypatch):
        def boom(*_, **__):
            raise subprocess.TimeoutExpired(cmd="ssh", timeout=60)

        monkeypatch.setattr(sched.subprocess, "run", boom)
        with pytest.raises(sched.RouterUnreachable):
            sched.Router().sh("date +%z")



# --------------------------------------------------------------------------- bridge mode


def bridge(blocks, at=WINTER, offset="+0000", tz=TZ):
    text = sched.render(list(blocks), tz_name=tz, router_offset=offset, wan=None, now=at, rendered_at=at, mode="bridge")
    assert text is not None
    return text


def brules(text):
    return [line.strip() for line in text.splitlines() if sched.MARK in line and not line.lstrip().startswith("#")]


@pytest.fixture
def ap(fake):
    """A mesh node: no WAN interface of its own, only a bridge."""
    fake.wan = ""
    return fake


class TestBridgeRender:
    def test_the_ruleset_is_a_whole_table_in_the_bridge_family(self):
        text = bridge([block()])
        assert text.index(f"destroy table bridge {BTABLE}") < text.index(f"table bridge {BTABLE} {{")
        assert f"\tchain {BCHAIN} {{\n\t\ttype filter hook forward priority -1; policy accept;\n\n" in text
        assert text.endswith("\t}\n}\n")
        to, back = brules(text)
        assert to == f'ether saddr {MAC} meta hour "20:00:00"-"22:59:59" counter drop comment "!sched: kid-pc to-any"'
        assert back == f'ether daddr {MAC} meta hour "20:00:00"-"22:59:59" counter drop comment "!sched: kid-pc from-any"'
        assert "oifname" not in text and "iifname" not in text and "reject" not in text
        spec = next(line for line in text.splitlines() if line.startswith(sched.SPEC_PREFIX))
        spec = json.loads(spec[len(sched.SPEC_PREFIX) :])
        assert spec["mode"] == "bridge" and "wan" not in spec and spec["tz"] == TZ
        assert [b.name for b in sched.blocks_from_file(text)] == ["kid-pc"]  # the spec round-trips
        assert f"{sched.RENDERED_FOR}+0000" in text

    def test_hours_are_router_clock_time_exactly_as_in_router_mode(self):
        [to], [router_to] = brules(bridge([block()], offset="-0500"))[:1], rules(include([block()], offset="-0500"))[0]
        assert to.split(" meta ")[1] == router_to.split(" meta ")[1].replace("counter reject", "counter drop").replace("to-wan", "to-any")
        assert 'meta hour "15:00:00"-"17:59:59"' in to

    def test_weekdays_pause_and_bonus_render_like_router_mode_on_the_mac(self):
        text = bridge([block(days=("mon", "fri"), allow_until="2026-12-07T21:30:00+00:00", paused=True)])
        to = [line for line in brules(text) if " saddr " in line]
        assert to == [
            f'ether saddr {MAC} counter drop comment "!sched: kid-pc paused to-any"',
            f'ether saddr {MAC} meta time "2000-01-01 00:00:00"-"2026-12-07 21:30:00" counter accept comment "!sched: kid-pc bonus to-any"',
            f'ether saddr {MAC} meta day {{ Monday, Friday }} meta hour "20:00:00"-"22:59:59" counter drop comment "!sched: kid-pc to-any"',
        ]

    def test_the_comments_say_to_any_in_bridge_mode_and_to_wan_in_router_mode(self):
        """A bridge has no WAN to match on and cuts LAN traffic too; the rule
        comments say so instead of reading to-wan / from-wan (#1051)."""
        paused = block(allow_until="2026-12-07T21:30:00+00:00", paused=True)
        bridge_labels = sorted(line.rsplit("comment ", 1)[1] for line in brules(bridge([paused])))
        router_labels = sorted(line.rsplit("comment ", 1)[1] for line in sum(rules(include([paused])), []))
        assert bridge_labels == [
            '"!sched: kid-pc bonus from-any"',
            '"!sched: kid-pc bonus to-any"',
            '"!sched: kid-pc from-any"',
            '"!sched: kid-pc paused from-any"',
            '"!sched: kid-pc paused to-any"',
            '"!sched: kid-pc to-any"',
        ]
        assert router_labels == [label.replace("to-any", "to-wan").replace("from-any", "from-wan") for label in bridge_labels]
        assert "to-wan" not in bridge([block()]) and "from-wan" not in bridge([block()])

    def test_the_file_itself_says_the_lan_is_cut_too(self):
        """The file on the box is what whoever opens it has: its device line
        and the table's comment say what a bridge cuts (#1051)."""
        text = bridge([block()])
        assert f"# kid-pc ({MAC}): nothing through this box 21:00-00:00 {TZ}, every day" in text
        assert "# In a window every frame the box bridges for a device is dropped, whatever its destination:" in text
        assert "# the internet and the LAN alike — a bridge has no WAN interface to tell them apart." in text
        router = include([block()])
        assert f"# kid-pc ({MAC}): no internet 21:00-00:00 {TZ}, every day" in router
        assert "the LAN alike" not in router and "nothing through this box" not in router

    def test_router_mode_still_needs_a_wan_interface_and_an_unknown_mode_is_refused(self):
        with pytest.raises(sched.ScheduleError, match="bad WAN interface name"):
            sched.render([block()], tz_name=TZ, router_offset="+0000", wan=None, now=WINTER, mode="router")
        with pytest.raises(sched.ScheduleError, match="unknown mode"):
            sched.render([block()], tz_name=TZ, router_offset="+0000", wan=None, now=WINTER, mode="mesh")

    def test_the_boot_loader_is_valid_shell_and_loads_exactly_our_file(self):
        assert subprocess.run(["sh", "-n"], input=sched.INIT_TEXT, text=True, capture_output=True).returncode == 0
        assert "START=21" in sched.INIT_TEXT and f"nft -f {B}" in sched.INIT_TEXT
        assert f"[ -e {B} ] || return 0" in sched.INIT_TEXT  # no file: nothing to load, no error at boot


class TestBridgeApply:
    def test_a_new_schedule_is_proved_written_loaded_and_made_to_survive_a_reboot(self, ap):
        out = []
        cmd = sched.cmd_set(args("set", "--device", "kid-pc", "--mac", MAC, "--block", "21:00-00:00"), ap.rt, log=out.append)
        assert cmd == 0
        assert ap.bfile is not None and ap.blive == ap.bfile and ap.file is None
        assert ap.init and ap.init_text == sched.INIT_TEXT
        steps = [c for c in ap.calls if c in ("nft -f -", PROBE_DEL, BWRITE, INIT_WRITE, INIT_ENABLE, BLOAD)]
        assert steps == ["nft -f -", PROBE_DEL, BWRITE, INIT_WRITE, INIT_ENABLE, BLOAD]
        assert ap.standalone is not None and ap.standalone == ap.bfile  # the whole file was syntax-checked as loaded
        assert not any(c.startswith(ARM) for c in ap.calls) and "fw4 reload" not in ap.calls  # no deadman on this path
        text = "\n".join(out)
        assert f"mode bridge: {B}" in text and "2 schedule rule(s) live in device_schedule_bridge_forward" in text

    def test_nothing_is_written_when_the_kernel_refuses_bridge_rules(self, ap):
        ap.bridge_ok = False
        with pytest.raises(sched.ScheduleError, match="kernel does not load nftables bridge-family rules.*Operation not supported.*kmod-nft-bridge"):
            sched.cmd_set(args("set", "--device", "kid-pc", "--mac", MAC), ap.rt, log=quiet)
        assert ap.bfile is None and ap.blive is None and not ap.init
        assert BWRITE not in ap.calls and BLOAD not in ap.calls
        assert PROBE_DEL not in ap.calls  # the probe never loaded, so there is nothing to delete

    def test_a_syntax_error_is_caught_before_the_kernel_is_tried(self, ap):
        ap.reject_nft = True
        with pytest.raises(sched.ScheduleError, match="rejects the rendered bridge ruleset"):
            sched.cmd_set(args("set", "--device", "kid-pc", "--mac", MAC), ap.rt, log=quiet)
        assert "nft -f -" not in ap.calls and ap.bfile is None

    def test_a_failed_load_puts_the_previous_ruleset_back(self, ap):
        before = bridge([block()])
        ap.bfile = ap.blive = before
        ap.bload_fail = 1
        with pytest.raises(sched.ScheduleError, match="did not load.*No such file or directory — previous ruleset restored"):
            sched.cmd_pause(args("pause", "--device", "kid-pc"), ap.rt, log=quiet)
        assert ap.bfile == before and ap.blive == before
        assert ap.calls.count(BLOAD) == 2  # the one that failed, and the one that put the old ruleset back

    def test_rules_that_do_not_appear_after_a_good_load_fail_the_verification(self, ap):
        before = bridge([block()])
        ap.bfile = ap.blive = before
        ap.bdrop = True
        with pytest.raises(sched.ScheduleError, match="verification failed: chain device_schedule_bridge_forward holds 0 schedule rules"):
            sched.cmd_pause(args("pause", "--device", "kid-pc"), ap.rt, log=quiet)
        assert ap.bfile == before

    def test_a_revert_that_cannot_write_names_the_way_out(self, ap):
        ap.bfile = ap.blive = bridge([block()])
        writes = []

        def one_write_only(cmd, stdin):  # the new ruleset lands on disk, putting the old one back does not
            if cmd == BWRITE:
                writes.append(cmd)
                return (1, "cat: write error: No space left on device\n") if len(writes) > 1 else None
            return None

        ap.hook = one_write_only
        ap.bdrop = True
        with pytest.raises(sched.ScheduleError, match=f"REVERT FAILED.*{sched.DROP_NOW}") as caught:
            sched.cmd_pause(args("pause", "--device", "kid-pc"), ap.rt, log=quiet)
        assert "device_schedule_bridge_forward holds 0" in str(caught.value)

    def test_clear_all_removes_the_table_the_file_and_the_boot_loader(self, ap):
        ap.bfile = ap.blive = bridge([block()])
        ap.init = True
        out = []
        assert sched.cmd_clear(args("clear", "--all"), ap.rt, log=out.append) == 0
        assert ap.bfile is None and ap.blive is None and not ap.init
        assert "nft -f -" not in ap.calls  # nothing is loaded, so there is nothing to prove
        assert "bridge ruleset removed" in "\n".join(out)

    def test_clearing_one_device_keeps_the_rest(self, ap):
        ap.bfile = ap.blive = bridge([block(), block("other-pc", MAC2, "22:00", "23:00")])
        assert sched.cmd_clear(args("clear", "--device", "other-pc"), ap.rt, log=quiet) == 0
        assert ap.blive == bridge([block()]) and ap.init

    def test_dry_run_touches_nothing(self, ap):
        out = []
        assert sched.cmd_set(args("set", "--device", "kid-pc", "--mac", MAC, "--dry-run"), ap.rt, log=out.append) == 0
        assert ap.bfile is None and "nft -f -" not in ap.calls and not ap.init
        assert f"destroy table bridge {BTABLE}" in "\n".join(out)


class TestBridgeModes:
    def test_a_device_with_a_wan_interface_is_a_router(self, fake):
        out = []
        sched.cmd_set(args("set", "--device", "kid-pc", "--mac", MAC, "--dry-run"), fake.rt, log=out.append)
        assert f"mode router: {F}, WAN interface eth0" in "\n".join(out)
        assert not any("cuts the device off" in line for line in out)

    def test_a_device_without_one_goes_to_the_bridge(self, ap):
        out = []
        sched.cmd_set(args("set", "--device", "kid-pc", "--mac", MAC, "--dry-run"), ap.rt, log=out.append)
        assert f"mode bridge: {B}" in "\n".join(out)

    def test_set_in_bridge_mode_says_the_lan_is_cut_too(self, ap):
        """A bridge has no WAN to match on: in a window the device reaches
        nothing through the box, the LAN included. `set` says so (#1051)."""
        out = []
        assert sched.cmd_set(args("set", "--device", "kid-pc", "--mac", MAC, "--dry-run"), ap.rt, log=out.append) == 0
        assert "  note: bridge mode cuts the device off from the LAN too, not only from the internet" in out
        assert f"kid-pc ({MAC}): nothing through this box 21:00-00:00 {TZ}, every day" in out

    def test_status_in_bridge_mode_says_nothing_through_this_box(self, ap):
        ap.bfile = ap.blive = bridge([block()])
        out = []
        assert sched.cmd_status(args("status"), ap.rt, log=out.append) == 0
        assert f"  kid-pc ({MAC}): nothing through this box 21:00-00:00 {TZ}, every day" in out

    def test_mode_says_which_and_router_mode_still_needs_a_wan_interface(self, fake, ap):
        out = []
        sched.cmd_set(args("set", "--device", "kid-pc", "--mac", MAC, "--mode", "bridge", "--dry-run"), fake.rt, log=out.append)
        assert f"mode bridge: {B}" in "\n".join(out)
        with pytest.raises(sched.ScheduleError, match="network.wan.device.*give --wan IFNAME"):
            sched.cmd_set(args("set", "--device", "kid-pc", "--mac", MAC, "--mode", "router", "--dry-run"), ap.rt, log=quiet)
        assert ap.bfile is None and ap.file is None

    def test_every_later_command_finds_the_bridge_schedule(self, ap):
        ap.bfile = ap.blive = bridge([block()])
        out = []
        assert sched.cmd_extend(args("extend", "--device", "kid-pc", "--minutes", "15"), ap.rt, log=out.append) == 0
        assert any("bonus to-any" in line for line in ap.blive.splitlines())
        assert sched.cmd_sync(args("sync"), ap.rt, log=out.append) == 0
        assert "in sync" in "\n".join(out)
        assert sched.cmd_pause(args("pause", "--device", "kid-pc"), ap.rt, log=out.append) == 0
        assert "PAUSED" in "\n".join(out) and "paused to-any" in ap.blive
        assert sched.cmd_status(args("status"), ap.rt, log=out.append) == 0
        text = "\n".join(out)
        assert f"mode bridge: {B}" in text and "IN SYNC" in text
        assert not any(c.startswith(ARM) for c in ap.calls) and "fw4 reload" not in ap.calls
        assert f"nft list chain bridge {BTABLE} {BCHAIN}" in ap.calls

    def test_status_reads_the_counters_of_the_bridge_chain(self, ap):
        ap.bfile = ap.blive = bridge([block()])
        ap.hook = lambda cmd, stdin: (0, '\t\tether saddr 02:00:00:aa:bb:01 meta hour "20:00:00"-"22:59:59" counter packets 7 bytes 294 drop comment "!sched: kid-pc to-any"\n') if cmd == BLIST else None
        out = []
        assert sched.cmd_status(args("status"), ap.rt, log=out.append) == 0
        assert "     kid-pc to-any 7 packet(s) hit since the last reload" in out

    def test_a_sync_after_the_clock_moved_reloads_through_the_bridge_path(self, ap):
        ap.bfile = ap.blive = bridge([block()])
        ap.offset = "+0100"  # the node now keeps the schedule zone: every window moved an hour
        out = []
        assert sched.cmd_sync(args("sync"), ap.rt, log=out.append) == 0
        assert 'meta hour "21:00:00"-"23:59:59"' in ap.blive and ap.bfile == ap.blive
        assert BLOAD in ap.calls and "fw4 reload" not in ap.calls

    def test_a_zone_that_keeps_its_offset_needs_no_rerender_timer(self, ap, tmp_path):
        ap.bfile = ap.blive = bridge([block()], tz="UTC")
        out = []
        assert sched.cmd_status(args("status"), ap.rt, log=out.append, unit_dir=str(tmp_path)) == 0  # an empty unit dir: not this host's
        assert f"DST re-render timer ({sched.TIMER}.timer): NOT installed, and not needed yet: UTC keeps this offset for a year" in out

    def test_status_reports_an_installed_timer(self, ap, tmp_path):
        (tmp_path / f"{sched.TIMER}.timer").write_text("[Timer]\nOnCalendar=daily\n")  # the other branch of the same lookup
        ap.bfile = ap.blive = bridge([block()], tz="UTC")
        out = []
        assert sched.cmd_status(args("status"), ap.rt, log=out.append, unit_dir=str(tmp_path)) == 0
        assert f"DST re-render timer ({sched.TIMER}.timer): installed" in out
        assert not any("NOT installed" in line for line in out)

    def test_two_schedules_on_one_device_are_refused(self, fake):
        fake.file = fake.live = include([block()])
        fake.bfile = fake.blive = bridge([block()])
        for argv in (("status",), ("sync",), ("pause", "--device", "kid-pc"), ("clear", "--all"), ("set", "--device", "kid-pc", "--mac", MAC)):
            with pytest.raises(sched.ScheduleError, match="two schedules"):
                run(argv, fake)

    def test_set_does_not_add_a_device_to_the_other_modes_schedule(self, ap):
        ap.bfile = ap.blive = bridge([block()])
        with pytest.raises(sched.ScheduleError, match="bridge-mode schedule already exists.*clear --all --mode bridge"):
            sched.cmd_set(args("--wan", "eth0", "set", "--device", "x", "--mac", MAC2, "--mode", "router"), ap.rt, log=quiet)
        assert ap.file is None
        with pytest.raises(sched.ScheduleError, match="bridge-mode schedule already exists.*clear --all --mode bridge"):
            sched.cmd_pause(args("--wan", "eth0", "pause", "--device", "x", "--mac", MAC2, "--mode", "router"), ap.rt, log=quiet, unit_dir="/nonexistent")
        assert ap.file is None and ap.bfile == bridge([block()])  # the pause it was not allowed to add was not added

    def test_pause_of_a_device_with_no_entry_on_an_ap_writes_the_bridge_ruleset_and_the_boot_loader(self, ap, tmp_path):
        ap.static = {"teen-phone": MAC2}
        out = []
        assert sched.cmd_pause(args("pause", "--device", "teen-phone"), ap.rt, log=out.append, unit_dir=str(tmp_path)) == 0
        assert ap.bfile is not None and ap.blive == ap.bfile and ap.init and ap.file is None
        assert sorted(sched.rule_lines(ap.bfile)) == sorted(
            [
                f'ether saddr {MAC2} counter drop comment "!sched: teen-phone paused to-any"',
                f'ether daddr {MAC2} counter drop comment "!sched: teen-phone paused from-any"',
            ]
        )
        assert out[0] == "teen-phone: PAUSED — no internet until `resume` (no schedule: `resume` removes the entry)"
        assert "  note: bridge mode cuts the device off from the LAN too, not only from the internet" in out
        assert not any("note: the daily timer" in line for line in out)  # an empty unit dir: no timer here to drift from
        assert sched.cmd_resume(args("resume", "--device", "teen-phone"), ap.rt, log=quiet, unit_dir=str(tmp_path)) == 0
        assert ap.bfile is None and ap.blive is None and not ap.init  # the last device gone: the table and its loader go

    def test_an_explicit_mode_works_on_one_of_two_schedules(self, fake):
        fake.file = fake.live = include([block()])
        fake.bfile = fake.blive = bridge([block()])
        out = []
        assert sched.cmd_status(args("status", "--mode", "bridge"), fake.rt, log=out.append) == 0
        assert f"mode bridge: {B}" in "\n".join(out)
        assert sched.cmd_clear(args("clear", "--all", "--mode", "bridge"), fake.rt, log=out.append) == 0
        assert fake.bfile is None and fake.blive is None and fake.file is not None and fake.live is not None
        assert "router-mode schedule also exists" in "\n".join(out)

    def test_render_cli(self):
        out = []
        assert sched.cmd_render(args("render", "--mac", MAC, "--mode", "bridge"), log=out.append) == 0
        assert f"table bridge {BTABLE}" in "\n".join(out) and "oifname" not in "\n".join(out)
        out = []
        sched.cmd_render(args("render", "--mac", MAC), log=out.append)
        assert "chain device_schedule_pre_forward {" in "\n".join(out)


def run(argv, fake):
    """One dispatch, as main() does it."""
    a = args(*argv)
    return {
        "set": sched.cmd_set,
        "clear": sched.cmd_clear,
        "sync": sched.cmd_sync,
        "pause": sched.cmd_pause,
        "resume": sched.cmd_resume,
        "extend": sched.cmd_extend,
        "status": sched.cmd_status,
    }[a.cmd](a, fake.rt, log=quiet)
