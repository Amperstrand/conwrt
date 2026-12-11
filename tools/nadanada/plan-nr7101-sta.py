#!/usr/bin/env python3
"""plan-nr7101-sta.py — classify why a Wi-Fi STA leg will not associate.

Read-only. Two failure classes look identical in `logread` and are weeks apart
in remedy, so this separates them before anyone touches the radio:

  ASSOC_TIMEOUT  the kernel's auth frames go unanswered
  The AP never replies, so nothing downstream ever runs. Measured causes:
  the AP is on a band this radio cannot hear (the NR7101's MT7603 is 2.4 GHz
  only), the AP is saturated, or the AP's own client limit is reached.
  Changing the PSK cannot help: the failure happens before any key is used.

  AUTH_FAIL      the AP replies and rejects the credential
  Wrong PSK, wrong encryption mode, or a MAC filter.

  ASSOCIATED     the link came up.

The distinction matters because the natural first move — retype the password —
is a guaranteed no-op for the first class and the only fix for the second.

Input is the text of a scan report plus the association state, both gathered
by the caller. Nothing here talks to a device.
"""

from __future__ import annotations

import re
import sys

# The MT7603 in the NR7101 is a 2.4 GHz part. `iw phy phy0 info` reports a
# single band, and a hotspot left on 5 GHz is simply invisible to it.
BANDS = {
    "2.4GHz": range(2400, 2501),
    "5GHz": range(4900, 5901),
    "6GHz": range(5925, 7126),
}

# 802.11 auth-frame timeout as the kernel prints it. wpa_supplicant reports the
# same event as CONN_FAILED after retries, which is why the log alone is
# ambiguous.
RE_AUTH_TIMEOUT = re.compile(r"authentication with ([0-9a-f:]{17}) timed out", re.I)
RE_AUTH_REJECT = re.compile(r"(?:authentication|association) (?:with [0-9a-f:]{17} )?(?:rejected|failed)", re.I)
RE_CONNECTED = re.compile(r"CTRL-EVENT-CONNECTED[^\n]*?to ([0-9a-f:]{17})", re.I)
# wpa_supplicant announces the SSID it is aiming at, which is how a CONNECTED
# line can be attributed to a network at all: the event itself carries only a
# BSSID. Without this mapping a successful association to network A makes
# network B look connected.
RE_ATTEMPT_SSID = re.compile(
    r"with ([0-9a-f:]{17}).*?SSID='([^']*)'", re.I
)

RE_BSS = re.compile(r"^BSS ([0-9a-f:]{17})", re.I)
RE_SSID = re.compile(r"^\s*SSID:\s*(.+?)\s*$")
RE_SIGNAL = re.compile(r"^\s*signal:\s*(-?[\d.]+)", re.I)
RE_FREQ = re.compile(r"^\s*freq:\s*([\d.]+)", re.I)
RE_UTIL = re.compile(r"channel utilisation:\s*(\d+)\s*/\s*(\d+)", re.I)
RE_STATIONS = re.compile(r"station count:\s*(\d+)", re.I)

# `iwinfo <if> scan` shape. Needed because `iw dev <if> scan` FAILS on this
# hardware once the interface is a station: measured 2026-12-11 on the bench
# unit, `iw scan` returned `Resource busy (-16)` on an up STA vif, while
# `iwinfo <if> scan` returned a full report. iwinfo goes through netifd, which
# knows how to ask the radio without claiming the interface.
#
# The cost: iwinfo does not print the BSS Load IE, so per-AP channel
# utilisation is unavailable in this shape. The verdict says so rather than
# implying saturation was ruled out.
RE_CELL = re.compile(r"^Cell \d+ - Address: ([0-9a-f:]{17})", re.I)
RE_IW_ESSID = re.compile(r'ESSID:\s*"([^"]*)"')
RE_IW_SIGNAL = re.compile(r"Signal:\s*(-?\d+)\s*dBm", re.I)
RE_IW_FREQ = re.compile(r"Frequency:\s*([\d.]+)\s*GHz", re.I)
RE_IW_BAND = re.compile(r"Band:\s*([\d.]+)\s*GHz", re.I)

# An AP this busy cannot complete a 4-way handshake in practice — measured at
# 254/255 on the unit, where every auth attempt timed out. 90% is a conservative
# "do not bother retrying" line, not a hardware limit.
SATURATED_PCT = 90


class Fail(Exception):
    """A reportable precondition failure, not a traceback."""


def mhz_list(bsss: list[dict]) -> str:
    """Format the frequencies of a BSS list for a message."""
    return ", ".join(f"{b['freq']:.0f} MHz" for b in bsss if b.get("freq"))


def band_for(mhz: float) -> str:
    for name, rng in BANDS.items():
        if int(mhz) in rng:
            return name
    return "unknown"


def parse_scan(text: str) -> tuple[list[dict], str]:
    """Parse a scan report. Returns (bsss, shape) where shape is iw|iwinfo|none.

    Both shapes are accepted because they are not interchangeable on this
    hardware: `iw scan` fails with `Resource busy (-16)` on an interface that is
    already a station, while `iwinfo` goes through netifd and works.

    Deliberately tolerant: real output carries vendor IEs and malformed SSIDs,
    and dropping a BSS because one field is odd would hide the very AP the
    caller is asking about.
    """
    cur: dict | None = None

    # `iwinfo` is detected first: it quotes the ESSID and reports GHz, so the
    # `iw` path would never match it.
    if RE_CELL.search(text):
        bsss: list[dict] = []
        for line in text.splitlines():
            if m := RE_CELL.search(line):
                if cur:
                    bsss.append(cur)
                cur = {"bssid": m.group(1).lower(), "ssid": None, "signal": None,
                       "freq": None, "util_pct": None, "stations": None}
                continue
            if cur is None:
                continue
            if m := RE_IW_ESSID.search(line):
                cur["ssid"] = m.group(1)
            elif m := RE_IW_SIGNAL.search(line):
                cur["signal"] = float(m.group(1))
            elif m := RE_IW_FREQ.search(line):
                cur["freq"] = float(m.group(1)) * 1000.0
            elif m := RE_IW_BAND.search(line):
                # Frequency is authoritative when present; Band is the fallback.
                if cur["freq"] is None:
                    cur["freq"] = float(m.group(1)) * 1000.0
        if cur:
            bsss.append(cur)
        return bsss, "iwinfo"

    bsss = []
    for line in text.splitlines():
        m = RE_BSS.match(line.strip())
        if m:
            if cur:
                bsss.append(cur)
            cur = {"bssid": m.group(1).lower(), "ssid": None, "signal": None,
                   "freq": None, "util_pct": None, "stations": None}
            continue
        if cur is None:
            continue
        if (m := RE_SSID.match(line)) and cur["ssid"] is None:
            cur["ssid"] = m.group(1)
        elif m := RE_SIGNAL.match(line):
            cur["signal"] = float(m.group(1))
        elif m := RE_FREQ.match(line):
            cur["freq"] = float(m.group(1))
        elif m := RE_UTIL.search(line):
            used, total = int(m.group(1)), int(m.group(2))
            cur["util_pct"] = round(100 * used / total) if total else None
        elif m := RE_STATIONS.search(line):
            cur["stations"] = int(m.group(1))
    if cur:
        bsss.append(cur)
    return bsss, ("iw" if bsss else "none")


def classify_log(text: str, ssid: str | None = None) -> dict:
    """Decide which failure class the association log shows.

    A CONNECTED line is only evidence for `ssid` when the log ties the BSSID it
    connected to back to that SSID. Passing the ssid is what stops one
    association from vouching for a different network — measured: an unrelated
    CONNECTED made this report ASSOCIATED/CLEAN for an SSID the radio was not
    even on.
    """
    # bssid -> most recently announced SSID, in log order.
    bssid_ssid: dict[str, str] = {}
    for bssid, name in RE_ATTEMPT_SSID.findall(text):
        bssid_ssid[bssid.lower()] = name
    connected = [m.lower() for m in RE_CONNECTED.findall(text) if m]
    for bssid in connected:
        if ssid is None or bssid_ssid.get(bssid) == ssid:
            return {"class": "ASSOCIATED", "bssids": [bssid]}
    timeouts = sorted({m.lower() for m in RE_AUTH_TIMEOUT.findall(text)})
    if timeouts:
        return {"class": "ASSOC_TIMEOUT", "bssids": timeouts}
    if RE_AUTH_REJECT.search(text):
        return {"class": "AUTH_FAIL", "bssids": []}
    return {"class": "NO_ATTEMPT", "bssids": []}


def analyse(scan_text: str, log_text: str, ssid: str,
            sta_freq: float | None = None,
            link_text: str | None = None) -> dict:
    """Combine scan + log into a verdict with the actionable cause first.

    `link_text`, when given, is `iw dev <if> link` output and OUTRANKS the log.
    This ordering is not a detail: logread is history, and a CONNECTED line from
    two hours ago reads exactly like one from two seconds ago. Measured on the
    bench unit 2026-12-11 — the log's last CTRL-EVENT-CONNECTED was at 20:25
    while `iw link` said "Not connected" and the interface held no address, so a
    log-only verdict reported a healthy link that did not exist. Live state must
    win, or the tool confidently reports the opposite of the truth.
    """
    if not ssid:
        raise Fail("an SSID is required")
    bsss, shape = parse_scan(scan_text)
    hits = [b for b in bsss if b.get("ssid") == ssid]
    verdict = classify_log(log_text, ssid)
    cls = verdict["class"]

    # Live link state overrides the log. "Not connected" is definitive; a
    # present SSID is definitive the other way; an empty read means the caller
    # could not measure, so the log stands.
    if link_text is not None:
        live = link_text.strip()
        if live:
            if "Not connected" in live:
                if cls == "ASSOCIATED":
                    cls = "NO_ATTEMPT"
                    verdict = {
                        "class": "NO_ATTEMPT",
                        "bssids": [],
                        "stale_association_in_log": True,
                    }
            elif "SSID:" in live:
                cls = "ASSOCIATED"

    stale = bool(verdict.get("stale_association_in_log"))
    problems: list[str] = []
    notes: list[str] = []
    seen_bands = sorted({band_for(b["freq"]) for b in hits if b.get("freq")})

    if stale:
        notes.append(
            "the log records a completed association, but the interface is NOT "
            "connected now. The log line is history, not state — it predates the "
            "disconnect and would otherwise be read as a healthy link."
        )

    # 1. The band the AP is on, judged against the radio we are on.
    #
    # An associated link is not blocked by an absent scan entry. Measured
    # 2026-12-11: the phone hotspot was associated and passing traffic while
    # refusing to appear in `iwinfo scan` — Android stops advertising once a
    # client is attached on some builds, and iwinfo also misses BSSes the driver
    # caches oddly. Reporting BLOCKED for a link that is demonstrably up is the
    # false-negative that erodes trust in the whole tool.
    if not hits:
        if cls == "ASSOCIATED":
            notes.append(
                f"'{ssid}' is associated and carrying traffic but is absent from "
                f"the scan. That is reported, not penalised: a link that is up "
                f"is not blocked by an invisible advertisement."
            )
        else:
            problems.append(
                f"'{ssid}' is not in the scan at all — it is out of range, off, "
                f"or not advertising. Nothing else can be concluded until it appears."
            )
    else:
        unusable = [b for b in hits if b.get("freq") and band_for(b["freq"]) != "2.4GHz"]
        if len(unusable) == len(hits):
            problems.append(
                f"'{ssid}' is only present on {', '.join(seen_bands)} "
                f"({mhz_list(hits)}) and this radio has one 2.4 GHz band. "
                f"It will never appear as a usable uplink. Force the AP/hotspot to 2.4 GHz."
            )
        elif unusable:
            notes.append(
                f"'{ssid}' advertises on both {', '.join(seen_bands)}; only the "
                f"2.4 GHz BSSID can be used by this radio."
            )

    # 2. Saturation — the shape that survives a band fix and still refuses auth.
    if cls == "ASSOC_TIMEOUT":
        busy = [b for b in hits if (b.get("util_pct") or 0) >= SATURATED_PCT]
        if busy:
            top = max(busy, key=lambda b: b["util_pct"] or 0)
            problems.append(
                f"'{ssid}' reports channel utilisation {top['util_pct']}% "
                f"({top['stations']} station(s)) and every authentication frame "
                f"times out. The AP has no airtime to answer, so this is not a "
                f"credential problem and retyping the password cannot help. "
                f"Reduce load on the AP or use a different uplink."
            )
        else:
            problems.append(
                f"authentication to '{ssid}' times out with no saturation reported. "
                f"The AP is not answering this station: it may be enforcing a "
                f"client limit, a MAC filter, or be unreachable from its side."
            )
            if shape == "iwinfo":
                notes.append(
                    "this scan came from iwinfo, which does not print the BSS Load "
                    "IE, so a saturated AP would NOT have been detected here. "
                    "`iw scan` reports it but refuses to run on an interface that "
                    "is already a station, so saturation can only be ruled out "
                    "from a scan taken while disconnected."
                )
    elif cls == "AUTH_FAIL":
        problems.append(
            f"'{ssid}' answered and rejected the credential — this is the one class "
            f"where the PSK or encryption mode is the cause."
        )
    elif cls == "NO_ATTEMPT":
        problems.append(
            "no association attempt appears in the log for this SSID — check that "
            "the interface is enabled and bound to the right network."
        )

    # 3. Anything that would make a working association look broken.
    if cls == "ASSOCIATED" and sta_freq:
        notes.append(f"associated on {sta_freq:.0f} MHz ({band_for(sta_freq)}).")
        wrong = [b for b in hits if b.get("freq") and b["freq"] != sta_freq]
        if wrong:
            notes.append(
                f"the SSID also advertises on {mhz_list(wrong)}; "
                f"which BSSID you get is the AP's choice."
            )

    return {
        "ssid": ssid,
        "class": cls,
        "scan_shape": shape,
        "timeouts_from": verdict["bssids"],
        "candidates": hits,
        "bands_seen": seen_bands,
        "problems": problems,
        "notes": notes,
        "clean": not problems,
        "band_mismatch_only": bool(hits) and all(
            band_for(b["freq"]) != "2.4GHz" for b in hits if b.get("freq")
        ),
        "saturated": any((b.get("util_pct") or 0) >= SATURATED_PCT for b in hits),
    }


def main(argv: list[str]) -> int:
    """CLI: plan-nr7101-sta.py --ssid NAME [--scan FILE] [--log FILE] [--sta-freq MHz]"""
    import argparse
    import json

    ap = argparse.ArgumentParser(
        description="Classify why an NR7101 Wi-Fi STA leg will not associate.",
    )
    ap.add_argument("--ssid", required=True)
    ap.add_argument("--scan", default=None, help="scan output ('-' = stdin)")
    ap.add_argument("--log", default=None, help="logread excerpt")
    ap.add_argument("--link", default=None, help="`iw dev <if> link` output (live state; outranks the log)")
    ap.add_argument("--sta-freq", type=float, default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    def read(path: str | None) -> str:
        # `-` is stdin. A path that is not a TTY and not stdin gets read from
        # the file; but never block on an interactive stdin when a caller
        # forgot to pass one, because that hangs a CI job forever.
        if path is None:
            if sys.stdin.isatty():
                raise Fail("no --scan/--log given and stdin is a terminal")
            return sys.stdin.read()
        if path == "-":
            return sys.stdin.read()
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()

    try:
        result = analyse(read(args.scan), read(args.log), args.ssid, args.sta_freq,
                         link_text=(read(args.link) if args.link else None))
    except Fail as exc:
        print(f"ERR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"ssid:  {result['ssid']}")
        print(f"class: {result['class']}")
        for p in result["problems"]:
            print(f"  PROBLEM: {p}")
        for n in result["notes"]:
            print(f"  note:    {n}")
        print("VERDICT:", "CLEAN" if result["clean"] else "BLOCKED")
    return 0 if result["clean"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))