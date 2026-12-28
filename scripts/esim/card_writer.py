#!/usr/bin/env python3
"""esim card writer — write a QR-code eSIM profile onto a removable eUICC through a PC/SC reader.

The card-in-a-reader path: a 9eSIM / 5ber-class removable eUICC seated in a
desktop reader (Omnikey, Gemalto, Alcor, ...) on a host with ``pcscd``, driven
by stock ``lpac`` v2.3.0 over PC/SC. The router-side transports (AT, at_csim,
the relay) are a different path with their own gates: ``docs/ESIM-GATE-ORDER.md``.

    conwrt esim-card readers
    conwrt esim-card info
    conwrt esim-card scan                               # webcam -> lpa.txt (0600)
    conwrt esim-card install --scan --label U-ICE --expect-eid <EID>
    conwrt esim-card install --lpa-file lpa.txt --label U-ICE
    conwrt esim-card label <ICCID> <LABEL>
    conwrt esim-card enable <ICCID>
    conwrt esim-card notify

Standalone: ``python3 scripts/esim/card_writer.py <command>``. The refusals
below are each a mistake paid for once on real hardware:

* **EID gate.** A downloaded profile is bound to the card's EID and cannot be
  moved; an activation code is one-shot. The EID is therefore read first and
  must match ``--expect-eid`` (or be confirmed by a human at a terminal)
  before anything is spent. Two eUICC cards that look identical differ only
  in their EID.
* **Reader selection.** Stock lpac v2.3.0 connects to the first reader that is
  not skipped and gives up when that one holds no card. ``IFID`` alone
  segfaults and ``NAME`` alone is ignored, so both are always set together.
* **T=0 only.** Stock lpac speaks T=0 only. A T=1 card (or a non-eUICC
  JavaCard) gives ``SCardConnect() failed: 8010000F``. The ATR is checked
  first so the diagnosis is in words.
* **Segment size.** The PC/SC driver truncates the command length to one
  byte, so ``LPAC_CUSTOM_ES10X_MSS`` of 251 or more kills an install
  mid-flight (upstream #473). The default (120) is kept; a larger custom
  value is refused unless ``CONWRT_ESIM_CARD_FIXED_LPAC=1`` says the lpac in
  use carries the fix.
* **Enable on ECP cards.** The refresh-flag-1 enable often fails with
  ``es10c_enable_profile`` / ``unknown``; the flag-0 form works. The variants
  are tried in a fixed order and the one that worked is reported.
* **Notifications.** Every install/enable/disable queues one. They are
  processed one at a time behind a timeout (a dead notification host has hung
  a session before). An entry that survives a successful ``process`` is
  cleared with ``remove -a`` only when every pending entry was delivered.

Safety envelope: never ``sudo``, installs nothing, and never writes the
activation code, the matching ID or the confirmation code to the evidence log
or the terminal. The code reaches lpac as a process argument (lpac v2.3.0 has
no file or stdin form), so run on a single-user host. ``--dry-run`` does every
read and every gate and stops before the download.

Exit codes: 0 OK · 1 usage or missing dependency · 2 no usable reader or
card · 3 lpac could not read the card · 4 EID gate refused · 5 download
failed (do not retry blindly; the last step is named) · 6 profile installed
but a post-install step is incomplete (label, enable or a notification).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import NoReturn

EXIT_OK = 0
EXIT_USAGE = 1
EXIT_READER = 2
EXIT_CARD = 3
EXIT_EID = 4
EXIT_DOWNLOAD = 5
EXIT_POST = 6

READ_TIMEOUT = 60  # seconds per read command
NOTIFY_TIMEOUT = 45  # per notification: a dead host must not hang the run
DOWNLOAD_TIMEOUT = 600
# 5-byte header + 251 data = 256, which stock lpac's PC/SC driver narrows to
# one byte before SCardTransmit (upstream #473).
MSS_UNSAFE_FROM = 251

ENV_IFID = "LPAC_APDU_PCSC_DRV_IFID"
ENV_NAME = "LPAC_APDU_PCSC_DRV_NAME"
ENV_MSS = "LPAC_CUSTOM_ES10X_MSS"
ENV_FIXED_LPAC = "CONWRT_ESIM_CARD_FIXED_LPAC"

REDACTED = "<redacted>"


class Usage(Exception):
    """A refusal that is the operator's to fix; prints as one line."""


def _run(cmd, env=None, timeout=READ_TIMEOUT):
    """The one subprocess call in this module. Tests replace it."""
    return subprocess.run(cmd, env=env, timeout=timeout, capture_output=True, text=True)


def _isatty() -> bool:
    """Whether a human can be asked to confirm; tests replace it."""
    return sys.stdin.isatty()


# ---------------------------------------------------------------- pure helpers


def parse_lpa(text: str) -> tuple[str, str, str | None]:
    """Split ``LPA:1$<sm-dp+>$<matching id>[$<confirmation code>]``.

    Returns (smdp, matching_id, confirmation). Raises ValueError on anything
    else, so a QR that is not an activation code never reaches lpac.
    """
    parts = (text or "").strip().split("$")
    if len(parts) not in (3, 4) or parts[0] != "LPA:1" or not all(p.strip() for p in parts[:3]):
        raise ValueError("not an activation code: expected LPA:1$<sm-dp+>$<matching id>[$<confirmation code>]")
    confirmation = parts[3].strip() if len(parts) == 4 and parts[3].strip() else None
    return parts[1].strip(), parts[2].strip(), confirmation


def mask_lpa(smdp: str, matching_id: str, confirmation: str | None) -> str:
    """What may be printed about a code: host, length, last four. Never the code."""
    tail = matching_id[-4:] if len(matching_id) > 8 else "…"
    return (f"LPA:1 for {smdp}, matching id {len(matching_id)} chars ending …{tail}, "
            f"confirmation code {'yes' if confirmation else 'no'}")


def atr_protocol(atr_hex: str) -> int | None:
    """Protocol a card comes up in without PPS: the T of TD1 when TD1 is present, else T=0."""
    try:
        b = bytes.fromhex((atr_hex or "").replace(" ", ""))
    except ValueError:
        return None
    if len(b) < 2 or b[0] not in (0x3B, 0x3F):
        return None
    y = b[1] >> 4
    i = 2
    protocol = 0
    for depth in range(1, 5):
        if depth > 1 and not y:
            break
        i += sum(1 for mask in (0x1, 0x2, 0x4) if y & mask)  # TA, TB, TC
        if not y & 0x8:  # no TD
            break
        if i >= len(b):
            return None
        td = b[i]
        i += 1
        if depth == 1:
            protocol = td & 0x0F
        y = td >> 4
    return protocol


_PCSC_READER = re.compile(r"^\s*Reader\s+(\d+):\s*(.+?)\s*$")
_PCSC_STATE = re.compile(r"^\s*Card state:\s*Card\s+(inserted|removed)")
_PCSC_ATR = re.compile(r"^\s*ATR:\s*([0-9A-Fa-f ]+)")


def parse_pcsc_scan(text: str) -> dict:
    """Reader name -> {present, atr} as pcsc_scan prints it; the last state per reader wins."""
    found: dict[str, dict] = {}
    cur = None
    for line in text.splitlines():
        m = _PCSC_READER.match(line)
        if m:
            cur = m.group(2)
            found.setdefault(cur, {})
            continue
        if cur is None:
            continue
        m = _PCSC_STATE.match(line)
        if m:
            found[cur]["present"] = m.group(1) == "inserted"
            continue
        m = _PCSC_ATR.match(line)
        if m:
            found[cur]["atr"] = m.group(1).strip()
    return found


def mss_guard(env: Mapping[str, str] | None = None) -> str | None:
    """Why the current LPAC_CUSTOM_ES10X_MSS makes a download unsafe, or None."""
    env = os.environ if env is None else env
    raw = env.get(ENV_MSS)
    if raw is None:
        return None
    try:
        mss = int(raw)
    except ValueError:
        return f"{ENV_MSS}={raw!r} is not an integer; unset it."
    if mss < MSS_UNSAFE_FROM or env.get(ENV_FIXED_LPAC) == "1":
        return None
    return (f"{ENV_MSS}={mss}: stock lpac's PC/SC driver truncates the command length to one byte and an "
            f"install dies mid-flight (upstream #473). Unset it (the default, 120, is safe), or set "
            f"{ENV_FIXED_LPAC}=1 only for an lpac build that carries the fix.")


def norm_eid(value: str | None) -> str:
    return re.sub(r"[^0-9A-Za-z]", "", value or "").upper()


def eid_gate(eid: str, expect: str | None) -> str | None:
    """None when `expect` is the EID of the card in the reader; else the refusal."""
    if expect:
        if norm_eid(expect) == norm_eid(eid):
            return None
        return (f"REFUSED: the card in the reader is EID {eid}, not the expected …{norm_eid(expect)[-6:]}. "
                f"Nothing was spent. A profile is bound to the EID it is downloaded to.")
    return ("REFUSED: no expected EID was given. Read the EID with `esim-card info` and pass --expect-eid. "
            f"Nothing was spent. The card in the reader is EID {eid}.")


def confirm_matches(eid: str, answer: str) -> bool:
    """Whether a human typed the tail of the EID they are looking at."""
    typed = norm_eid(answer)
    return len(typed) >= 4 and norm_eid(eid).endswith(typed)


def enable_variants(profile: dict) -> list[tuple[str, str]]:
    """(target, refresh flag) pairs in the order that works on ECP cards."""
    variants = [(profile["iccid"], "1"), (profile["iccid"], "0")]
    aid = profile.get("isdpAid")
    if aid:
        variants += [(aid, "1"), (aid, "0")]
    return variants


def notification_order(pending: list[dict], prefer_iccid: str | None = None) -> list[dict]:
    """The preferred profile's notifications first, oldest first within each group."""
    return sorted(
        pending,
        key=lambda n: (0 if prefer_iccid and n.get("iccid") == prefer_iccid else 1, n.get("seqNumber", 0)),
    )


def new_profile_iccid(before: list[dict], after: list[dict]) -> dict | None:
    """The one profile that is in `after` and not in `before`, else None."""
    old = {p.get("iccid") for p in before}
    fresh = [p for p in after if p.get("iccid") not in old]
    return fresh[0] if len(fresh) == 1 else None


def redact_args(args: list, secrets: list[str]) -> list:
    """argv with every secret and every -a/-m/-c value replaced."""
    out: list[str] = []
    hide_next = False
    for a in args:
        if hide_next or (secrets and a in secrets):
            out.append(REDACTED)
            hide_next = False
            continue
        out.append(a)
        hide_next = a in ("-a", "-m", "-c")
    return out


def scrub(text: str, secrets: list[str]) -> str:
    """Every secret replaced wherever it appears. stderr carries whatever the
    environment's debug switches make lpac print, so it is scrubbed too."""
    for secret in secrets:
        if secret:
            text = text.replace(secret, REDACTED)
    return text


def diagnose(res: "LpacResult") -> str:
    """Turn lpac's stderr into a sentence an operator can act on."""
    err = res.stderr or ""
    if "8010000C" in err:
        return "lpac found no card in the selected reader; seat the card fully and run `esim-card readers`."
    if "8010000F" in err:
        return "protocol mismatch: the card is T=1 (or not a eUICC); stock lpac speaks T=0 only."
    if "8010000B" in err:
        return "another process holds the card (a running pcsc_scan?); close it and retry."
    if "Segmentation fault" in err or res.rc in (-11, 139):
        return "lpac crashed: stock v2.3.0 needs IFID and NAME together (this tool sets both); check the lpac build."
    if res.rc == 124:
        return f"lpac {res.step} timed out: {err}."
    if res.rc == 127:
        return f"lpac not found: {err}. Set LPAC=/path/to/lpac."
    detail = res.message or (err.splitlines()[-1] if err else f"exit {res.rc}")
    return f"lpac {res.step} failed: {detail}."


# ---------------------------------------------------------------- lpac plumbing


@dataclass
class Reader:
    index: int
    name: str
    card_present: bool | None = None  # None: presence unknown (no pcsc_scan)
    atr: str | None = None

    @property
    def protocol(self) -> int | None:
        return atr_protocol(self.atr) if self.atr else None

    def env(self) -> dict[str, str]:
        # Stock v2.3.0: IFID alone dereferences an unset NAME (segfault) and
        # NAME alone is never read. Both, always.
        return {ENV_IFID: str(self.index), ENV_NAME: self.name}


@dataclass
class LpacResult:
    step: str
    args: list  # redacted
    rc: int
    payload: dict | None
    progress: list = field(default_factory=list)
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.rc == 0 and isinstance(self.payload, dict) and self.payload.get("code") == 0

    @property
    def message(self) -> str:
        return (self.payload or {}).get("message", "")

    @property
    def data(self):
        return (self.payload or {}).get("data")


def parse_lpac_output(text: str) -> tuple[dict | None, list[str]]:
    """lpac prints JSON lines: progress steps, then one final answer.

    The answer's type is ``lpa`` for card commands and ``driver`` for the
    reader listing; both are "the result", so anything not a progress line is.
    """
    final = None
    progress: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        payload = obj.get("payload") if isinstance(obj, dict) else None
        if not isinstance(payload, dict):
            continue
        if obj.get("type") == "progress":
            progress.append(str(payload.get("message")))
        else:
            final = payload
    return final, progress


def lpac_bin() -> str:
    return os.environ.get("LPAC", "lpac")


def lpac(args: list, reader: Reader | None = None, timeout: int = READ_TIMEOUT,
         evidence: "Evidence | None" = None, secrets: list[str] | None = None) -> LpacResult:
    """Run one lpac command against one reader and parse its answer."""
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    # What this tool is built on. An `at` exported for router work, or an
    # ignore list left in a profile, must not quietly redirect lpac.
    env["LPAC_APDU"] = "pcsc"
    env["LPAC_HTTP"] = "curl"
    env.pop("LPAC_APDU_PCSC_DRV_IGNORE_NAME", None)
    if reader is not None:
        env.update(reader.env())
    step = " ".join(args[:2])
    redacted = redact_args(args, secrets or [])
    try:
        proc = _run([lpac_bin()] + args, env=env, timeout=timeout)
        payload, progress = parse_lpac_output(proc.stdout)
        stderr = (proc.stderr or "").strip()
        if secrets:
            progress = [scrub(p, secrets) for p in progress]
            stderr = scrub(stderr, secrets)
            if payload is not None:
                payload = json.loads(scrub(json.dumps(payload, ensure_ascii=False), secrets))
        res = LpacResult(step, redacted, proc.returncode, payload, progress, stderr)
    except subprocess.TimeoutExpired:
        res = LpacResult(step, redacted, 124, None, [], f"timeout after {timeout}s")
    except OSError as exc:  # lpac not installed
        res = LpacResult(step, redacted, 127, None, [], str(exc))
    if evidence is not None:
        evidence.record(res)
    return res


def lpac_readers() -> list[Reader]:
    """Readers as lpac numbers them: the index IFID wants."""
    res = lpac(["driver", "apdu", "list"], timeout=20)
    data = res.data if isinstance(res.data, list) else []
    return [Reader(int(r["env"]), r["name"]) for r in data if str(r.get("env", "")).isdigit()]


def scan_readers(readers: list[Reader], seconds: int = 3) -> list[Reader]:
    """Add card presence and ATR from pcsc_scan. What cannot be read stays None."""
    if not readers or shutil.which("pcsc_scan") is None:
        return readers
    try:
        proc = _run(["pcsc_scan", "-c", "-t", str(seconds)], timeout=seconds + 10)
    except (subprocess.TimeoutExpired, OSError):
        return readers
    states = parse_pcsc_scan(proc.stdout)
    for r in readers:
        state = states.get(r.name)
        if state:
            r.card_present = state.get("present")
            r.atr = state.get("atr")
    return readers


def select_reader(readers: list[Reader], want: str | None = None) -> tuple[Reader | None, str]:
    """Pure choice among the readers found: (reader, why this one or why none)."""
    listing = "; ".join(f"[{r.index}] {r.name}" for r in readers)
    if not readers:
        return None, "no PC/SC readers: is the reader plugged in and is pcscd running?"
    if want is not None:
        hits = [r for r in readers if str(r.index) == str(want)]
        if not hits:
            hits = [r for r in readers if str(want).lower() in r.name.lower()]
        if len(hits) != 1:
            return None, f"--reader {want!r} matches {len(hits)} of {len(readers)} readers: {listing}"
        return hits[0], f"selected by --reader: [{hits[0].index}] {hits[0].name}"
    with_card = [r for r in readers if r.card_present is True]
    if not with_card:
        if all(r.card_present is None for r in readers):
            return None, f"card presence unknown (no pcsc_scan); pass --reader. Readers: {listing}"
        return None, f"no reader holds a card. Readers: {listing}"
    t0 = [r for r in with_card if r.protocol == 0]
    if not t0:
        if any(r.protocol is None for r in with_card):
            return None, f"a card is present but its ATR was not read; pass --reader. Readers: {listing}"
        names = ", ".join(f"[{r.index}] {r.name}" for r in with_card)
        return None, (f"the card(s) present do not come up as T=0, so stock lpac cannot talk to them "
                      f"(a T=1 card, or not a eUICC): {names}")
    if len(t0) > 1:
        return None, f"several readers hold a T=0 card; pass --reader. Readers: {listing}"
    return t0[0], f"the one reader holding a T=0 card: [{t0[0].index}] {t0[0].name}"


def pick_reader(want: str | None = None) -> tuple[Reader | None, str]:
    if shutil.which(lpac_bin()) is None:
        raise Usage(f"lpac not found; set LPAC=/path/to/lpac (stock v2.3.0 is what this tool is built on)")
    return select_reader(scan_readers(lpac_readers()), want)


# ---------------------------------------------------------------- evidence


class Evidence:
    """A JSONL of every lpac call (argv redacted) plus before/after snapshots.

    ``secrets`` is set by ``install`` once the code is known; from then on the
    whole row is scrubbed, so a debug switch in the environment cannot land
    the code in the log through any later call.
    """

    def __init__(self, workdir: str | None = None):
        self.workdir = Path(workdir or tempfile.mkdtemp(prefix="esim-card-"))
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.log = self.workdir / f"esim-card-{time.strftime('%Y%m%dT%H%M%S')}.jsonl"
        self.secrets: list[str] = []

    def record(self, res: LpacResult) -> None:
        row = asdict(res)
        row["at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        with self.log.open("a") as fh:
            fh.write(scrub(json.dumps(row), self.secrets) + "\n")

    def write_json(self, name: str, obj) -> Path:
        path = self.workdir / name
        path.write_text(json.dumps(obj, indent=2) + "\n")
        return path


# ---------------------------------------------------------------- card reads


@dataclass
class Snapshot:
    eid: str | None
    chip: dict | None
    profiles: list
    notifications: list | None  # None: the list could not be read


def read_chip(reader: Reader, ev: Evidence) -> LpacResult:
    return lpac(["chip", "info"], reader, evidence=ev)


def read_profiles(reader: Reader, ev: Evidence) -> list[dict]:
    res = lpac(["profile", "list"], reader, evidence=ev)
    return res.data if res.ok and isinstance(res.data, list) else []


def read_notifications(reader: Reader, ev: Evidence) -> list | None:
    res = lpac(["notification", "list"], reader, evidence=ev)
    return res.data if res.ok and isinstance(res.data, list) else None


def snapshot(reader: Reader, ev: Evidence) -> Snapshot:
    chip = read_chip(reader, ev)
    data = chip.data if chip.ok and isinstance(chip.data, dict) else {}
    return Snapshot(eid=data.get("eidValue"), chip=data or None,
                    profiles=read_profiles(reader, ev), notifications=read_notifications(reader, ev))


def describe(snap: Snapshot) -> str:
    info = (snap.chip or {}).get("EUICCInfo2", {})
    lines = [f"EID {snap.eid}  (SVN {info.get('svn')}, eUICC {info.get('euiccFirmwareVer')}, "
             f"free NVM {(info.get('extCardResource') or {}).get('freeNonVolatileMemory')})"]
    for p in snap.profiles:
        lines.append(f"  {p.get('iccid')}  {str(p.get('profileState', '?')):8}  {p.get('profileNickname') or '-'}"
                     f"  | {p.get('serviceProviderName') or '-'} | {p.get('profileName') or '-'}")
    pending = snap.notifications
    if pending is None:
        lines.append("  notifications: could not be read")
    else:
        lines.append(f"  notifications pending: {len(pending)}")
        lines += [f"    seq {n.get('seqNumber')} {n.get('profileManagementOperation')} -> {n.get('notificationAddress')}"
                  for n in pending]
    return "\n".join(lines)


def emit(args, text: str, obj=None) -> None:
    if getattr(args, "json", False):
        print(json.dumps(obj, indent=2))
    else:
        print(text)


def fail(msg: str, code: int) -> NoReturn:
    """Print the refusal and exit; the type checker relies on this not returning."""
    print(f"esim-card: {msg}", file=sys.stderr)
    raise SystemExit(code)


# ---------------------------------------------------------------- card writes


def enable_profile(reader: Reader, profile: dict, ev: Evidence) -> tuple[bool, str]:
    for target, flag in enable_variants(profile):
        if lpac(["profile", "enable", target, flag], reader, evidence=ev).ok:
            return True, f"enable {target} {flag}"
    return False, "no enable variant worked"


def deliver_notifications(reader: Reader, prefer_iccid: str | None = None,
                          ev: Evidence | None = None) -> list | None:
    """Deliver every pending notification; return what is still pending (None: unknown)."""
    before = lpac(["notification", "list"], reader, evidence=ev)
    if not before.ok:
        return None
    failed: set = set()
    for n in notification_order(before.data or [], prefer_iccid):
        seq = n.get("seqNumber")
        if not lpac(["notification", "process", str(seq), "-r"], reader, timeout=NOTIFY_TIMEOUT, evidence=ev).ok:
            failed.add(seq)
    after = lpac(["notification", "list"], reader, evidence=ev)
    if not after.ok:
        return None
    left = after.data or []
    if left and not failed:
        # Survived a process that reported success (seen on ECP for seq 0).
        # Safe only because nothing failed: every entry was delivered.
        lpac(["notification", "remove", "-a"], reader, evidence=ev)
        after = lpac(["notification", "list"], reader, evidence=ev)
        return (after.data or []) if after.ok else None
    return left


def scan_qr(device: str, frames: int, workdir: Path) -> str:
    """Decode the activation code through the webcam into a 0600 file; frames are deleted."""
    for tool in ("ffmpeg", "zbarimg"):
        if shutil.which(tool) is None:
            raise Usage(f"{tool} is not installed")
    frame = workdir / "frame.jpg"
    try:
        for _ in range(max(1, frames)):
            code = ""
            try:
                _run(["ffmpeg", "-loglevel", "error", "-y", "-f", "v4l2", "-i", device, "-frames:v", "1",
                      "-vf", "scale=1280:-2", str(frame)], timeout=20)
                if frame.exists():
                    proc = _run(["zbarimg", "--raw", "-q", str(frame)], timeout=20)
                    code = proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else ""
            except (subprocess.TimeoutExpired, OSError):
                pass
            frame.unlink(missing_ok=True)
            if code:
                smdp, mid, confirmation = parse_lpa(code)
                out = workdir / "lpa.txt"
                fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as fh:
                    fh.write(code + "\n")
                print(f"QR decoded: {mask_lpa(smdp, mid, confirmation)} -> {out}")
                return str(out)
            time.sleep(1)
    finally:
        frame.unlink(missing_ok=True)
    raise Usage(f"no QR code decoded from {device} in {frames} frames")


def resolve_code(args, ev: Evidence) -> tuple[list[str], list[str]]:
    """(download arguments, secrets to redact). Exactly one source."""
    if sum([bool(args.lpa_file), bool(args.scan), bool(args.smdp or args.matching_id)]) != 1:
        raise Usage("pass exactly one source: --lpa-file, --scan, or --smdp with --matching-id")
    if args.scan:
        args.lpa_file = scan_qr(args.device, args.frames, ev.workdir)
    if args.lpa_file:
        text = Path(args.lpa_file).read_text().strip()
        smdp, mid, confirmation = parse_lpa(text)
        print(f"activation code: {mask_lpa(smdp, mid, confirmation)} (from {args.lpa_file})")
        return ["-a", text], [text, mid] + ([confirmation] if confirmation else [])
    if not args.matching_id:
        raise Usage("--smdp needs --matching-id")
    extra = ["-c", args.confirmation] if args.confirmation else []
    return ["-s", args.smdp, "-m", args.matching_id] + extra, [args.matching_id] + ([args.confirmation] if args.confirmation else [])


# ---------------------------------------------------------------- commands


def cmd_readers(args) -> int:
    if shutil.which(lpac_bin()) is None:
        raise Usage(f"lpac not found; set LPAC=/path/to/lpac")
    readers = scan_readers(lpac_readers())
    if getattr(args, "json", False):
        print(json.dumps([asdict(r) | {"protocol": r.protocol} for r in readers], indent=2))
        return EXIT_OK
    if not readers:
        print("no PC/SC readers: is the reader plugged in and is pcscd running?")
    for r in readers:
        state = {True: "card inserted", False: "no card", None: "presence unknown"}[r.card_present]
        proto = f"T={r.protocol}" if r.atr and r.protocol is not None else ""
        print(f"[{r.index}] {r.name}: {state} {proto} {r.atr or ''}".rstrip())
    return EXIT_OK


def cmd_info(args) -> int:
    ev = Evidence(args.workdir)
    reader, why = pick_reader(args.reader)
    if reader is None:
        fail(why, EXIT_READER)
    chip = read_chip(reader, ev)
    eid = (chip.data or {}).get("eidValue") if chip.ok and isinstance(chip.data, dict) else None
    if not eid:
        fail(diagnose(chip), EXIT_CARD)
    snap = Snapshot(eid, chip.data, read_profiles(reader, ev), read_notifications(reader, ev))
    ev.write_json("info.json", asdict(snap))
    emit(args, f"{describe(snap)}\nevidence: {ev.workdir}", asdict(snap) | {"evidence": str(ev.workdir)})
    return EXIT_OK


def cmd_install(args) -> int:
    why = mss_guard()
    if why:
        fail(why, EXIT_USAGE)
    ev = Evidence(args.workdir)
    reader, why = pick_reader(args.reader)
    if reader is None:
        fail(why, EXIT_READER)
    print(f"reader: {why}")

    before = snapshot(reader, ev)
    if before.eid is None:
        fail(diagnose(read_chip(reader, ev)), EXIT_CARD)
    print("before:")
    print(describe(before))
    ev.write_json("before.json", asdict(before))

    # The gate: nothing is spent until the card's EID is the one meant.
    if args.expect_eid is not None:
        refusal = eid_gate(before.eid, args.expect_eid)
    elif _isatty():
        answer = input(f"Download to THIS card? Type the last 4 digits of its EID ({before.eid[-4:]}): ")
        refusal = None if confirm_matches(before.eid, answer) else (
            "REFUSED: the confirmation did not match the card's EID. Nothing was spent.")
    else:
        refusal = ("REFUSED: no --expect-eid and no terminal to confirm on. "
                   "Read the EID with `esim-card info`, then pass --expect-eid.")
    if refusal:
        fail(refusal, EXIT_EID)

    try:
        dl_args, secrets = resolve_code(args, ev)
    except (Usage, ValueError, OSError) as exc:
        fail(str(exc), EXIT_USAGE)
    ev.secrets = secrets
    print(f"plan: download -> label {args.label or '(none)'} -> "
          f"{'no enable' if args.no_enable else 'enable'} -> notifications")
    if args.dry_run:
        print("dry run: every read and gate passed; stopping before the download.")
        print(f"evidence: {ev.workdir}")
        return EXIT_OK

    dl = lpac(["profile", "download"] + dl_args, reader, timeout=args.download_timeout, evidence=ev, secrets=secrets)
    if not dl.ok:
        last = dl.progress[-1] if dl.progress else "start"
        tail = f": {dl.stderr.splitlines()[-1]}" if dl.stderr else ""
        fail(f"download failed at '{last}': {dl.message}{tail}. The code may be spent; do not retry blindly.",
             EXIT_DOWNLOAD)
    print(f"download: ok ({', '.join(dl.progress)})")

    problems = []
    profile = new_profile_iccid(before.profiles, read_profiles(reader, ev))
    if profile is None:
        fail("the download reported success but no single new profile can be read from the card "
             "(not installed, or the list could not be read). Run `esim-card info` before anything else; "
             "do not retry the download.", EXIT_POST)
    iccid = profile["iccid"]
    if args.label and lpac(["profile", "nickname", iccid, args.label], reader, evidence=ev).ok:
        print(f"label: {iccid} -> {args.label}")
    elif args.label:
        problems.append("label")
    if args.no_enable:
        print("enable: skipped (--no-enable)")
    else:
        ok, how = enable_profile(reader, profile, ev)
        print(f"enable: {how}")
        if not ok:
            problems.append("enable")
    pending = deliver_notifications(reader, prefer_iccid=iccid, ev=ev)
    if pending is None:
        problems.append("notifications unknown")
    elif pending:
        problems.append(f"{len(pending)} notification(s) undelivered")

    after = snapshot(reader, ev)
    ev.write_json("after.json", asdict(after))
    print("after:")
    print(describe(after))
    print(f"evidence: {ev.workdir}")
    if getattr(args, "json", False):
        print(json.dumps({"iccid": iccid, "problems": problems, "evidence": str(ev.workdir)}))
    if problems:
        print(f"esim-card: profile {iccid} is installed but incomplete: {', '.join(problems)} "
              f"(finish with `esim-card label`, `enable` or `notify`)", file=sys.stderr)
        return EXIT_POST
    if args.scan:
        Path(args.lpa_file).unlink(missing_ok=True)  # the tool created it; the code is spent
    return EXIT_OK


def cmd_label(args) -> int:
    ev = Evidence(args.workdir)
    reader, why = pick_reader(args.reader)
    if reader is None:
        fail(why, EXIT_READER)
    res = lpac(["profile", "nickname", args.iccid, args.label], reader, evidence=ev)
    if not res.ok:
        fail(f"label failed: {res.message or res.stderr}", EXIT_POST)
    print(f"label: {args.iccid} -> {args.label}")
    return EXIT_OK


def cmd_enable(args) -> int:
    ev = Evidence(args.workdir)
    reader, why = pick_reader(args.reader)
    if reader is None:
        fail(why, EXIT_READER)
    profile = next((p for p in read_profiles(reader, ev) if p.get("iccid") == args.iccid), None)
    if profile is None:
        fail(f"ICCID {args.iccid} is not on the card", EXIT_POST)
    ok, how = enable_profile(reader, profile, ev)
    if not ok:
        fail("enable failed: no variant worked", EXIT_POST)
    pending = deliver_notifications(reader, prefer_iccid=args.iccid, ev=ev)
    if pending is None:
        print(f"enable: {how}", file=sys.stderr)
        fail(f"profile {args.iccid} is enabled but the notification list could not be read; "
             f"run `esim-card notify`", EXIT_POST)
    print(f"enable: {how}" + (f"; {len(pending)} notification(s) still pending" if pending else ""))
    return EXIT_POST if pending else EXIT_OK


def cmd_notify(args) -> int:
    ev = Evidence(args.workdir)
    reader, why = pick_reader(args.reader)
    if reader is None:
        fail(why, EXIT_READER)
    pending = deliver_notifications(reader, ev=ev)
    if pending is None:
        fail("could not read the notification list", EXIT_CARD)
    print("notifications: none pending" if not pending else f"notifications: {len(pending)} still pending")
    return EXIT_POST if pending else EXIT_OK


def cmd_scan(args) -> int:
    try:
        scan_qr(args.device, args.frames, Evidence(args.workdir).workdir)
    except (Usage, ValueError) as exc:
        fail(str(exc), EXIT_USAGE)
    return EXIT_OK


def cmd_esim_card(args) -> int:
    try:
        return args.card_func(args)
    except Usage as exc:
        fail(str(exc), EXIT_USAGE)


# ---------------------------------------------------------------- CLI


def add_subcommands(sub) -> None:
    """The leaf commands. cli.py nests them under `esim-card`; main() uses them at the top."""
    sub.required = False

    def wire(sp: argparse.ArgumentParser, func) -> argparse.ArgumentParser:
        sp.add_argument("--workdir", default=None, help="evidence directory (default: a fresh temp dir)")
        sp.add_argument("--json", action="store_true", help="machine-readable output")
        sp.set_defaults(card_func=func)
        return sp

    def with_reader(sp: argparse.ArgumentParser) -> argparse.ArgumentParser:
        sp.add_argument("--reader", default=None,
                        help="reader index or name substring (default: the one reader holding a T=0 card)")
        return sp

    wire(sub.add_parser("readers", help="List PC/SC readers, card presence and protocol"), cmd_readers)
    wire(with_reader(sub.add_parser("info", help="EID, profiles and pending notifications (reads only)")), cmd_info)
    s = wire(sub.add_parser("scan", help="Decode the QR code through the webcam into a 0600 lpa.txt"), cmd_scan)
    s.add_argument("--device", default="/dev/video0", help="video capture device")
    s.add_argument("--frames", type=int, default=20, help="frames to try, about one per second")
    i = wire(with_reader(sub.add_parser("install", help="Gated download, label, enable, notifications")), cmd_install)
    src = i.add_mutually_exclusive_group(required=True)
    src.add_argument("--lpa-file", help="file holding the LPA:1$... activation code")
    src.add_argument("--scan", action="store_true", help="decode the QR code through the webcam first")
    src.add_argument("--smdp", help="SM-DP+ host (with --matching-id)")
    i.add_argument("--matching-id", help="activation / matching ID")
    i.add_argument("--confirmation", help="confirmation code, if the issuer gave one")
    i.add_argument("--label", help="nickname for the new profile")
    i.add_argument("--no-enable", action="store_true", help="download and label only")
    i.add_argument("--expect-eid", help="refuse unless the card in the reader has this EID (required without a terminal)")
    i.add_argument("--dry-run", action="store_true", help="every read and gate, then stop before the download")
    i.add_argument("--download-timeout", type=int, default=DOWNLOAD_TIMEOUT)
    l = wire(with_reader(sub.add_parser("label", help="Set a profile's nickname")), cmd_label)
    l.add_argument("iccid")
    l.add_argument("label")
    e = wire(with_reader(sub.add_parser("enable", help="Enable a profile (tries the ECP flag-0 form)")), cmd_enable)
    e.add_argument("iccid")
    wire(with_reader(sub.add_parser("notify", help="Deliver pending notifications")), cmd_notify)


def add_cli(subparsers) -> argparse.ArgumentParser:
    """Attach `conwrt esim-card …` to the conwrt CLI's subparsers."""
    p = subparsers.add_parser(
        "esim-card",
        help="Write a QR-code eSIM onto a removable eUICC through a PC/SC reader (docs/ESIM-CARD-WRITER.md)")
    add_subcommands(p.add_subparsers(dest="card_command"))
    p.set_defaults(func=cmd_esim_card)
    return p


def main(argv: list[str] | None = None) -> int:
    """Standalone form: ``python3 scripts/esim/card_writer.py <command> …``."""
    parser = argparse.ArgumentParser(prog="esim-card", description=__doc__.splitlines()[0])
    add_subcommands(parser.add_subparsers(dest="card_command"))
    args = parser.parse_args(argv)
    if not getattr(args, "card_command", None):
        parser.print_help(sys.stderr)
        return EXIT_USAGE
    return cmd_esim_card(args)


if __name__ == "__main__":
    sys.exit(main())
