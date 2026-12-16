#!/usr/bin/env python3
"""plan-nr7101-sta.py — classify why a Wi-Fi STA leg will not associate.

Read-only. Three failure classes look identical in `logread` and are weeks apart
in remedy, so this separates them before anyone touches the radio:

  ASSOC_TIMEOUT  the kernel's auth frames go unanswered
  The AP never replies, so nothing downstream ever runs. Measured causes:
  the AP is on a band this radio cannot hear (the NR7101's MT7603 is 2.4 GHz
  only), the AP is saturated, or the AP's own client limit is reached.
  Changing the PSK cannot help: the failure happens before any key is used.

  HANDSHAKE_TIMEOUT  association completed, the 4-way handshake did not
  The AP accepted the station — the kernel prints `associated`, or an
  `RX AssocResp ... status=0` with an aid — and then deauthenticates with
  `Reason: 15=4WAY_HANDSHAKE_TIMEOUT` (or `Reason: 2=PREV_AUTH_NOT_VALID` with
  no AP-side reject). This is the ONE timeout class where the credential, or
  the AP's WPA2/WPA3-PMF mode, is the likely cause. Only `dmesg` shows it:
  measured 2026-12-16 on 192.168.1.1, logread carried no wpa_supplicant
  handshake line and `iw link` said Not connected, so the whole state machine
  was invisible to every other gathered source.

  AUTH_FAIL      the AP replies and rejects the credential
  Wrong PSK, wrong encryption mode, or a MAC filter.

  ASSOCIATED     the link came up.

The distinction matters because the natural first move — retype the password —
is a guaranteed no-op for the first class and the only fix for the third. A tool
that says "it is not the password" while the kernel log shows EAPOL dying is
worse than no tool.

Input is the text of a scan report, the association state, and the kernel ring
buffer, all gathered by the caller. Nothing here talks to a device.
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

# --- kernel ring buffer (`dmesg`) ------------------------------------------
#
# The MT7603/mac80211 state machine prints the association and handshake
# progress here and NOWHERE else on this image. Measured 2026-12-16 on
# 192.168.1.1 (OpenWrt 25.12): 121 repetitions of authenticate -> authenticated
# -> associated (aid=3) -> deauthenticated Reason 15, while `logread` carried no
# wpa_supplicant handshake line at all and `iw link` said "Not connected".
# Without dmesg the tool cannot tell "the AP ignored our auth frame" from "the
# AP let us in and then EAPOL died", which is precisely the password/no-password
# fork.
RE_DMESG_ASSOCDONE = re.compile(r"\bassociated\b", re.I)
RE_DMESG_ASSOCRESP = re.compile(
    r"RX AssocResp from ([0-9a-f:]{17})[^\n]*?status=0", re.I
)
RE_DMESG_DEAUTH = re.compile(
    r"deauthenticated from ([0-9a-f:]{17})[^\n]*?Reason:\s*(\d+)=([A-Z0-9_]+)", re.I
)
# The AP refusing the station outright — the one thing that keeps `Reason: 2`
# from meaning "the AP forgot us mid-handshake". Reason 2 is PREV_AUTH_NOT_VALID:
# after an association it usually means the AP dropped the station's auth entry
# between AssocResp and the first EAPOL frame, which is a credential/PMF-shaped
# failure; but if the AP said "rejected" or gave Reason 9, it is a policy
# refusal and the handshake never mattered.
RE_DMESG_AP_REJECT = re.compile(
    r"(?:authentication|association) (?:with [0-9a-f:]{17} )?(?:rejected|denied)"
    r"|Reason:\s*9=",
    re.I,
)
HANDSHAKE_REASONS = {15, 2}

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


def classify_dmesg(text: str) -> dict:
    """Decide which failure class the kernel ring buffer shows, if any.

    Returns {} when the buffer carries no state-machine evidence — an empty
    file, or a ring that wrapped before the failure. That is the normal case on
    a unit whose dmesg has been quiet, and it must not manufacture a verdict.

    The ORDER of lines is the whole test, not the presence of a keyword. An
    `associated` line followed by a handshake-reason deauth means the AP let the
    station in and EAPOL died; a deauth with no association before it means the
    station never got in. Collapsing both to "timeout" is what made the tool
    tell an operator the password was irrelevant while the kernel was timing out
    the 4-way handshake 121 times.

    Reason 2 (PREV_AUTH_NOT_VALID) counts as a handshake failure only after a
    completed association and only with no AP-side refusal in the buffer: after
    an association it means the AP dropped the station's auth entry before the
    first EAPOL frame, but it is also what a MAC filter or a Reason 9 policy
    refusal looks like, and those are not credential problems.
    """
    lines = text.splitlines()
    assoc_at: int | None = None
    deauth_at: int | None = None
    deauth_bssid = ""
    deauth_reason: int | None = None
    for idx, line in enumerate(lines):
        if assoc_at is None and (
            RE_DMESG_ASSOCDONE.search(line) or RE_DMESG_ASSOCRESP.search(line)
        ):
            assoc_at = idx
            continue
        if (m := RE_DMESG_DEAUTH.search(line)) and deauth_at is None:
            deauth_bssid = m.group(1).lower()
            deauth_reason = int(m.group(2))
            deauth_at = idx
    if deauth_at is None:
        return {}
    if assoc_at is None:
        # Deauthenticated without ever associating: the ASSOC_TIMEOUT shape.
        return {"class": "ASSOC_TIMEOUT", "bssids": [deauth_bssid],
                "reason": deauth_reason}
    if deauth_at < assoc_at or deauth_reason not in HANDSHAKE_REASONS:
        return {}
    if deauth_reason == 2 and RE_DMESG_AP_REJECT.search(text):
        return {}
    return {"class": "HANDSHAKE_TIMEOUT", "bssids": [deauth_bssid],
            "reason": deauth_reason}


def analyse(scan_text: str, log_text: str, ssid: str,
            sta_freq: float | None = None,
            link_text: str | None = None,
            dmesg_text: str | None = None) -> dict:
    """Combine scan + log + kernel ring into a verdict, cause first.

    `link_text`, when given, is `iw dev <if> link` output and OUTRANKS the log.
    This ordering is not a detail: logread is history, and a CONNECTED line from
    two hours ago reads exactly like one from two seconds ago. Measured on the
    bench unit 2026-12-11 — the log's last CTRL-EVENT-CONNECTED was at 20:25
    while `iw link` said "Not connected" and the interface held no address, so a
    log-only verdict reported a healthy link that did not exist. Live state must
    win, or the tool confidently reports the opposite of the truth.

    `dmesg_text` is the kernel ring buffer. It carries the association and
    handshake state machine, which on this image is printed nowhere else:
    measured 2026-12-16 on 192.168.1.1, logread had no wpa_supplicant handshake
    line and `iw link` said "Not connected" while dmesg showed
    `associated (aid=3)` followed by `Reason: 15=4WAY_HANDSHAKE_TIMEOUT`, 121
    times. Without it, a handshake failure is indistinguishable from an
    unanswered auth frame, and the two have OPPOSITE password advice.
    """
    if not ssid:
        raise Fail("an SSID is required")
    bsss, shape = parse_scan(scan_text)
    hits = [b for b in bsss if b.get("ssid") == ssid]
    verdict = classify_log(log_text, ssid)
    cls = verdict["class"]

    # Kernel state machine. It is history like the log, so it cannot override a
    # LIVE association — that check comes next and wins. It does outrank a
    # log-derived ASSOC_TIMEOUT, which is the whole point: a log that shows no
    # auth timeout is not evidence that the auth succeeded.
    kernel = classify_dmesg(dmesg_text or "")
    if kernel.get("class") == "HANDSHAKE_TIMEOUT":
        verdict, cls = kernel, "HANDSHAKE_TIMEOUT"
    elif kernel.get("class") == "ASSOC_TIMEOUT" and cls == "NO_ATTEMPT":
        verdict, cls = kernel, "ASSOC_TIMEOUT"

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
    #
    # HANDSHAKE_TIMEOUT is checked FIRST and is deliberately absent from the
    # saturation branch: when the kernel shows association completed, "the AP
    # has no airtime to answer an auth frame" is factually the opposite of what
    # happened, and borrowing that branch's "cannot help" advice is the bug this
    # class exists to prevent.
    if cls == "HANDSHAKE_TIMEOUT":
        reason = verdict.get("reason")
        why = (
            "Reason: 15=4WAY_HANDSHAKE_TIMEOUT"
            if reason == 15
            else f"Reason: {reason}=PREV_AUTH_NOT_VALID"
        )
        problems.append(
            f"'{ssid}' accepted the station and then dropped it before the 4-way "
            f"handshake completed ({why}). Association itself worked, so the AP "
            f"is reachable, on the right band, and willing to serve this station. "
            f"The likely cause IS the credential — a wrong PSK/passphrase, or a "
            f"passphrase that differs between this unit and the AP — or a WPA2/"
            f"WPA3 mode mismatch: an AP in WPA3 or WPA2/WPA3 mixed mode requires "
            f"PMF, and an unauthenticated EAPOL exchange fails exactly this way. "
            f"Retype the PSK, then force the AP to plain WPA2-PSK (CCMP) with "
            f"PMF optional. Retyping the password for this class is NOT pointless."
        )
        notes.append(
            "this class is visible only in dmesg: on this image the kernel's "
            "association/handshake state machine prints to the ring buffer and "
            "logread carries no wpa_supplicant handshake line, so a log-only "
            "diagnosis cannot distinguish this from an unanswered auth frame and "
            "would advise against the one fix that works."
        )
        if hits and shape == "iwinfo":
            notes.append(
                "the AP is in range at "
                f"{hits[0].get('signal')} dBm from an iwinfo scan, which is "
                "consistent with the kernel having associated: reachability and "
                "airtime are not the problem here."
            )
    elif cls == "ASSOC_TIMEOUT":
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
        "handshake_reason": verdict.get("reason"),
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
    """CLI: plan-nr7101-sta.py --ssid NAME [--scan F] [--log F] [--dmesg F] [--link F]"""
    import argparse
    import json

    ap = argparse.ArgumentParser(
        description="Classify why an NR7101 Wi-Fi STA leg will not associate.",
    )
    ap.add_argument("--ssid", required=True)
    ap.add_argument("--scan", default=None, help="scan output ('-' = stdin)")
    ap.add_argument("--log", default=None, help="logread excerpt")
    ap.add_argument(
        "--dmesg",
        default=None,
        help="kernel ring buffer excerpt (`dmesg | grep -E 'phy[0-9]+-sta[0-9]+'`); "
             "the only source of the association/4-way-handshake state machine",
    )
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

    def read_optional(path: str | None) -> str | None:
        """Read a file whose absence is a normal finding, not an error.

        The role always writes dmesg.txt, but a wrapped ring plus a failed ssh
        can leave it missing, and a caller may not pass --dmesg at all. Neither
        is a diagnosis failure: it means "no kernel evidence", and the verdict
        must fall back to the log rather than crash.
        """
        if not path or path == "-":
            return None
        try:
            return read(path)
        except OSError:
            return None

    try:
        result = analyse(read(args.scan), read(args.log), args.ssid, args.sta_freq,
                         link_text=(read(args.link) if args.link else None),
                         dmesg_text=read_optional(args.dmesg))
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