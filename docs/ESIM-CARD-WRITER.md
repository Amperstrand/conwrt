# Writing an eSIM profile onto a removable eUICC card through a card reader

`conwrt esim-card` puts a QR-code eSIM profile onto a removable eUICC
(9eSIM, 5ber, eSIM.me and the like) seated in a desktop smart-card reader
(Omnikey, Gemalto, the laptop's built-in one), labels it, enables it and
delivers the notifications. It wraps stock `lpac` v2.3.0 over PC/SC.

This is the card-in-a-reader path. The router-side path (the card seated in a
modem, driven over AT or at_csim) has its own gate order:
[ESIM-GATE-ORDER.md](ESIM-GATE-ORDER.md). The two share one rule and little
else.

```
conwrt esim-card readers                                   # who is plugged in, who holds a card
conwrt esim-card info                                      # EID, profiles, pending notifications (reads only)
conwrt esim-card scan                                      # QR through the webcam -> lpa.txt (0600)
conwrt esim-card install --scan --label <LABEL>            # interactive: confirms the EID, then installs
conwrt esim-card install --lpa-file lpa.txt --label <LABEL> --expect-eid <EID>   # unattended
conwrt esim-card label <ICCID> <LABEL>  |  enable <ICCID>  |  notify              # the steps, on their own
```

Standalone, without the conwrt CLI: `python3 scripts/esim/card_writer.py <command>`.

It is host-side: the ipk ships the CLI without the `esim` package, so on a
router `conwrt esim-card` is simply not listed.

## Why a tool and not a one-liner

Each step is one `lpac` command, and a one-liner for each of them exists. The
tool exists for the order they must run in and for the refusals between them,
because every one of those refusals is a mistake that was paid for once:

| Gate | What it prevents | Paid for |
|---|---|---|
| **EID check before anything is spent** | a one-shot profile written to the wrong card: a profile is bound to the EID it downloads to and cannot be moved | two eUICC cards that differ only in their EID sat on one desk; the one in the reader was not the one the registry listed |
| **Reader selection, both variables** | stock lpac v2.3.0 connecting to an empty reader and giving up; a segfault when only the index is set | a session lost to `8010000C`, then to a crash |
| **T=0 check from the ATR** | a T=1 card (or a non-eUICC JavaCard) answered with `8010000F` and no explanation | a reader that held the wrong card entirely |
| **Segment-size guard** | `LPAC_CUSTOM_ES10X_MSS` of 251 or more truncating the command length and killing an install mid-flight (upstream lpac #473) | a one-shot code spent on a half install |
| **Enable variants in a fixed order** | the refresh-flag-1 enable failing on ECP cards (`es10c_enable_profile`, `unknown`) and the operator concluding the card is broken | an enable that only worked as `<ICCID> 0` |
| **Notifications one at a time, behind a timeout** | a dead notification host hanging the run; a surviving entry removed before it was delivered | a hung `smdp.io` delivery |

`install` runs them in this order and stops at the first failure: readers →
EID → before-state → (human or `--expect-eid`) → download → label → enable →
notifications → after-state. `--dry-run` does every read and every gate and
stops before the download.

## Reader selection

`esim-card readers` lists what lpac sees, with card presence and protocol:

```
[0] Alcor Micro AU9540 00 00: no card
[1] Gemalto PC Twin Reader (…) 01 00: card inserted T=0 3B 9F 96 80 1F C7 …
```

With no `--reader`, the tool takes the one reader holding a T=0 card. It
refuses when there is none, when several do, or when the only card is T=1.
Pass `--reader <index>` or `--reader <part of the name>` to choose.

The index is the reader's position in that list, which is why it differs per
host: a reader behind two virtual ones (a vpcd `Virtual PCD` pair) is index 2,
the same reader behind a laptop's built-in one is index 1. Never hardcode it;
the tool reads the list every time.

Stock lpac v2.3.0 needs both `LPAC_APDU_PCSC_DRV_IFID=<index>` and
`LPAC_APDU_PCSC_DRV_NAME=<name>` set together: the index alone crashes it and
the name alone is ignored. The tool sets both on every call. It also pins
`LPAC_APDU=pcsc` and `LPAC_HTTP=curl` and drops any inherited
`LPAC_APDU_PCSC_DRV_IGNORE_NAME`, so an `at` exported for router work cannot
quietly redirect it. An Omnikey or a Gemalto makes no difference to it beyond
its index; an Omnikey that holds a T=1 JavaCard is refused with the ATR
spelled out, which is the right answer when a bench reader is shared with a
JavaCard lane.

## What the tool will not do

- No `sudo`, no package installs, no `lpac` downloads. It uses the `lpac` on
  `PATH` (or `LPAC=/path/to/lpac`), `pcsc_scan`, and for `scan` `ffmpeg` and
  `zbarimg`.
- No preview-then-abort on a one-shot code (`lpac`'s `-p`): a fetched profile
  package may already close the order.
- No IMEI is sent (`-i`); none of the issuers used so far required one.
- No second reader against the card while it runs.

## Exit codes and recovery

| Code | Meaning | What to do |
|---|---|---|
| 0 | done | record the after-state |
| 1 | usage, missing tool, or the segment-size guard | the message names it |
| 2 | no usable reader or card | `esim-card readers`; seat the card; or the card is T=1 |
| 3 | lpac could not read the card | the message translates lpac's stderr |
| 4 | EID gate refused | **nothing was spent**; check which card is in the reader |
| 5 | download failed | **the code may be spent**; read the last step named, do not retry blindly |
| 6 | profile installed, a later step incomplete | finish with `label`, `enable` or `notify`; they are safe to repeat |

A 4 is the cheap outcome: reads only. A 5 is the expensive one, which is why
every other gate stands in front of the download.

## Privacy

Never into a repository, a log or a chat: the activation code, the matching
ID, the confirmation code, the MSISDN. The tool prints only the SM-DP+ host,
the length and the last four characters of the matching ID, and writes its
evidence with every secret replaced by `<redacted>`. It creates `lpa.txt`
with mode `0600` and deletes it when it created it and the install succeeded.

The code reaches `lpac` as a process argument — v2.3.0 takes no file or stdin
form — so a `ps` on that host can show it during the download. Run it on a
single-user host.

EIDs and ICCIDs are card facts, not secrets, but they are specimen data: they
belong in the private bench registry with the card's dossier, never in this
repository.

## Recording the result

`--workdir` (default: a fresh temp directory) receives:

- `esim-card-<timestamp>.jsonl`: every `lpac` call — step, redacted argv,
  exit code, result and progress;
- `before.json` and `after.json` for `install`: EID, profiles, pending
  notifications; `info.json` for `info`.

The after-state is what the private card dossier must be updated from:
profiles with their labels and states, the SM-DP+ host of the new one, free
memory before and after.

## Provenance

The sequence the tool encodes was run by hand, end to end, on 2026-12-27
against a 9eSIM in a Gemalto reader: download in 92 s at the default segment
size, enable only with the flag-0 form, five notifications delivered, one of
which survived `process` and `remove <seq>` both reporting success and was
cleared by `remove -a`. The tool's own live checks that day: `readers` and
`info` on a host with an empty reader and on one whose Omnikey held a T=1
JavaCard (refused from the ATR, no APDU sent). The install path is covered by
`tests/test_esim_card_writer.py` against a model of `lpac`; it has not yet
been run live through the tool, because the one-shot code was the one spent by
the manual run. The first live `install` through the tool should be a free
profile.
