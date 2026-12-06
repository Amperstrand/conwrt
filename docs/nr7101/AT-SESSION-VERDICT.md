# Did this card session lose a reply? (`tools/nadanada/at-session-verdict.py`, 2026-12-05)

A reader for after the fact. On a unit that runs wwand, lpac and the daemon
share the AT port, and a reply to lpac's command can end up in the daemon's
reader instead (conwrt#977, "ONE reader per AT port" in the playbook). This
tool answers one question about one lpac card session: did a command go
unanswered, which one, and did the daemon's reader take the answer?

It sends nothing to the unit and writes nothing anywhere. It reads two files
on the host and prints a report.

It is a reader, not the fix. The fix is one reader per port: the gates
(conwrt#987) and the daemon-stop window (`tools/nadanada/wwand-window.sh`,
playbook §"The daemon-stop window as a command").

## What it reads

1. **lpac's output for the session**, with the AT driver's debug lines in it.
   They are printed when lpac runs with `LPAC_APDU_AT_DEBUG=1` in its
   environment, on stderr: keep stdout and stderr together, or the replies
   are missing and the tool says so.
2. **Optional: `logread` from the unit**, taken after the session and before
   the log wraps (it is a ring buffer; how long it holds is not measured).
   The daemon logs, at debug level, every `+CSIM` reply its reader took
   without asking for it:

   ```
   Sat Dec  5 11:12:16 2026 daemon.debug wwand[1708]: modem wwmodem_auto: urc[at]: +CSIM: 14,"BF2802A0009000"
   ```

## How to run it

```
python3 tools/nadanada/at-session-verdict.py --trace session.txt
python3 tools/nadanada/at-session-verdict.py --trace session.txt \
        --daemon-log logread.txt --start 2026-12-05T11:05:02.5Z
python3 tools/nadanada/at-session-verdict.py --trace - --json < session.txt
```

- `--trace FILE` is lpac's output; `-` (the default) reads stdin. Several
  sessions in one input are read as several sessions.
- `--daemon-log FILE` is the `logread` capture.
- `--start TIME` is when lpac started, ISO 8601 **with a zone**
  (`Z` or `+01:00`). A time without one is refused. The trace has no
  wall-clock time, so this is the only bridge to the daemon's log, whose
  stamps are in UTC on these units. Take it from the host's clock when the
  session starts. It belongs to the first session in the input.
- `--json` prints the structure. `--full-hex` prints whole replies: see
  "What the output contains" first.

## What it prints

A session that lost two replies. The SELECT got nothing, then lpac's own
close of the channel got nothing either:

```
== session 1: profile list
   lpac result: code -1 (euicc_init); exited rc=255
   commands 5: answered 3, timed out 2
     #1       +0.62ms  AT -> OK
     #2       +4.77ms  AT+CSIM=? -> OK
     #3       +8.02ms  MANAGE CHANNEL open -> OK   SW 9000   channel 3
     #4      +13.91ms  SELECT ISD-R (channel 3) -> NO REPLY within 3000 ms (no line reached lpac)
          lpac said: at_csim logic_channel_open: SELECT by AID: no +CSIM response (AT-level failure; on modems that reject lowercase hex check LPAC_APDU_AT_HEX)
     #5       +3.014s  MANAGE CHANNEL close (channel 3) -> NO REPLY within 3000 ms (no line reached lpac)
   channels: opened [3], closed none -> left open: [3]
   VERDICT lost 2 replies: no daemon log was read; channel state: left open: [3]
```

The same start of a session with the daemon's log, where the answer to the
SELECT is seen being taken in the next full second after the SELECT went out
(the log's resolution is one second):

```
== session 1: profile download
   lpac result: code -1 (euicc_init); exited rc=255
   commands 5: answered 4, timed out 1
     #1       +1.19ms  AT -> OK
     #2       +4.94ms  AT+CSIM=? -> OK
     #3       +8.22ms  MANAGE CHANNEL open -> OK   SW 9000   channel 2
     #4      +14.12ms  SELECT ISD-R (channel 2) -> NO REPLY within 30000 ms (no line reached lpac)
          lpac said: at_csim logic_channel_open: SELECT by AID: no +CSIM response (AT-level failure; on modems that reject lowercase hex check LPAC_APDU_AT_HEX)
          daemon log: reply taken 2026-12-05T11:05:03Z +CSIM: 4,"6121"   <- the answer lpac was waiting for
     #5      +30.015s  MANAGE CHANNEL close (channel 2) -> OK   SW 9000
   channels: opened [2], closed [2] -> none left open
   VERDICT lost 1 reply: 1 seen taken by the daemon's reader, 0 not in the daemon log; channel state: none left open
== daemon log: 1 taken +CSIM reply (2026-12-05T11:05:03Z .. 2026-12-05T11:05:03Z); 1 placed at a command
```

Both are real sessions of 2026-12-04 and 2026-12-05. The report leaves channel
3 open in the first: nothing closed it, so the next session finds one logical
channel fewer. That is rung 1 of the recovery ladder in the playbook ("a
higher channel id than the session before means a leak").

## What the exit status means

| Exit | Meaning |
|---|---|
| 0 | Every command of every session was answered, or lpac sent no AT command at all. A command the modem answered with an error is answered: the report names it |
| 1 | At least one command got no reply. With debug lines: the report names each one. Without: it says how many |
| 2 | Cannot say. No AT_DEBUG line and no timeout (lpac ran without the debug switch), the input ends inside a command, or there is no lpac session in the input |
| 3 | Usage or input error: an unknown option, a `--start` without a zone, a file that cannot be read |

A session where lpac sends no AT command (the driver's banner is there and
nothing follows) is 0: lpac did not reach the card, so nothing could be lost.

## The stamps: the part after the dot is nanoseconds

```
AT_DEBUG_TX(0.14124524): AT+CSIM=42,"02A4040010A0000005591010FFFFFFFF8900000100"
AT command timeout (30000 ms)
```

`0.14124524` is 0 s and 14124524 ns: **14.1 ms**. `30.14810768` is 30.015 s.
The driver prints `tv_nsec` without its leading zeros (Amperstrand/lpac#18),
so the length of the fraction means nothing. The clock starts when lpac's AT
driver starts, which is why the tool prints `+14.12ms`: that far into the
session.

Read as a decimal fraction, the same stamp says 141 ms, and every session's
times run backwards. That wrong reading is easy to make. The second look on
conwrt#977 states the rule and then gives "0.14–0.30 s into its session" for
its four starved commands; by the rule they are 1.2 ms, 14.1 ms, 30.0 ms and
138.8 ms. "What it found" below has them.

## What a starved command looks like

On this modem family the echo of a command and its answer travel together: a
few milliseconds after the command goes out, lpac reads its own echo, the
answer, `OK`. So a starved command has **no RX line at all**: the report says
`no line reached lpac`.

When lines do reach lpac without ending the command, the loss is of another
kind, and the report shows what it read:

- `lpac saw: +CME ERROR: 0` — the modem said no. Since 2026-12-06 that is
  read as an answer, not as a loss: the next section.
- `[shifted]` — the reply this command "got" was the late answer to an
  earlier one: it arrived before this command's own echo, or with no echo at
  all, or two `+CSIM` lines came for one command. lpac takes the first
  `+CSIM` line it sees, so the result it reports for this command may be
  another command's answer. The flag is raised only on a modem that echoes.

## The modem's final result (2026-12-06)

`+CME ERROR: <n>` and `+CMS ERROR: <n>` are how the modem says no. They are
final results, as `ERROR` is (ETSI TS 127 007). lpac's AT driver did not
treat them as an end (Amperstrand/lpac#24): it took the line for data, and
the command ran to its deadline.

Until 2026-12-06 this tool read that trace as a lost reply: `NO REPLY
within 10000 ms (1 line reached it, none ended the command)`, exit 1. That
reading sent people to look for a starved port. Nothing was lost. The
modem answered, and it said no. The command is now reported as answered
with a modem error, exit 0.

The same fake-modem run (no card seated, the driver's deadline 10 s)
through a driver built before the fix, as the tool prints it:

```
   commands 3: answered 3, timed out 0, with a modem error 1
     #1       +0.50ms  AT -> OK
     #2       +0.73ms  AT+CSIM=? -> OK
     #3      +0.89ms  MANAGE CHANNEL open -> MODEM ERROR +CME ERROR: 0   (the driver read it and waited 10000 ms to its deadline)
          lpac saw: +CME ERROR: 0
   channels: opened none, closed none -> unknown: the modem refused an open (+CME ERROR: 0), so lpac never learned its number
   VERDICT clean: every command was answered, 1 with a modem error (+CME ERROR: 0); channel state: unknown: the modem refused an open (+CME ERROR: 0), so lpac never learned its number
```

That is what r3 and r4 do. Both were built from a78a498, which is what
the production unit runs today (the binary says
`2.3.0.r489.a78a498712fa`). The line's tip before the fix, b790592, carries
the same AT driver source. From 568ca9e on the driver ends the command on
the line and prints `AT final result: +CME ERROR: 0`. The report is the
same without the brackets, and nothing is waited for. Measured on the
bundles themselves, mipsel under qemu-user against the fake modem: r4 exits
after 10.02 s, a bundle built from 568ca9e after 0.02 s.

- `MODEM ERROR +CME ERROR: 0` is the line the modem gave, where the answer
  was to be. What a code means is the modem's to say. `+CME ERROR: 0` on
  every command that opens or uses a channel is what this modem family does
  with no card seated.
- `the driver read it and waited N ms to its deadline` means an older
  driver. It is the delay the fix takes out, not a fault of the port.
- Channel state `unknown: the modem refused an open`: no channel number
  came back, so whether a channel is open is not known. The state was
  reported as `unknown: an open got no reply`, which is not what happened.
- `clean` and exit 0 answer this tool's one question: no reply was lost.
  The session still failed. lpac's own result line (`code -1 (euicc_init)`)
  and the modem error are the next things to read.

A lost reply and a refused command can share one session. Each is reported
as what it is, `NO REPLY` for the first and `MODEM ERROR` for the second,
and the exit is 1 if anything was lost.

## The daemon's log, and `--start`

The daemon's reader takes a reply whenever one arrives that the daemon did
not ask for. It logs what it took. A logged reply is placed at a starved
command when it falls between the command's start and its deadline, 2 s of
slop on each side (`logread` stamps have one-second resolution).

The tool places by time alone. The status word is the second check, and it is
yours to make: `6121` is how the answer to a SELECT ISD-R starts on this
card, and a taken reply with that word, in the SELECT's wait, is that answer.

Without `--start` the log is read and counted, and nothing is placed: the
report says the two have no clock in common.

## What it will not say

- **Without debug lines** it cannot say which command starved. It still
  counts the timeouts it can see: `2 commands got no reply, and which is not
  visible`, exit 1. Run lpac with `LPAC_APDU_AT_DEBUG=1` next time.
- **A trace that ends inside a command** (the capture was cut, or lpac was
  killed) is `cannot say`, exit 2. An unanswered last line is not evidence of
  a loss.
- **Several runs in one file** are read as several sessions. The tool finds
  their starts at the relay's `lpac …` header lines, at the driver's banner,
  or, where neither is in the file, where the stamps start over.

## What the output contains

Command kinds (`SELECT ISD-R`, `MANAGE CHANNEL open`), status words, times,
the channel numbers, lpac's own result line, and the first 8 hex characters
of each reply. The arguments of the lpac subcommand are never printed: a
relay header carries a matching ID and an IMEI. What the tool prints can go
into a public issue.

`--full-hex` is different: a whole reply to a profile list carries the ICCIDs
of the profiles. Its output stays private.

## What it found on 2026-12-05

Of the sessions kept as evidence from 2026-12-04 and 2026-12-05, nine lost
a reply with no line reaching lpac, and all nine carry debug stamps. By the
first command each lost:

| What went unanswered | Sessions | Where it went out |
|---|---|---|
| The plain `AT`, the first thing lpac sends | 3 | 1.1 ms to 1.2 ms |
| MANAGE CHANNEL open, the third command | 2 | 7.0 ms and 9.8 ms |
| SELECT ISD-R, the fourth command | 2 | 13.9 ms and 14.1 ms |
| GET RESPONSE, the sixth command | 2 | 30.0 ms and 138.8 ms |

One session lost a second reply as well: its channel close, 3.0 s in, after
a 3 s wait, in a session whose SELECT had starved right before it.

Not counted: five runs of 2026-12-04 on a unit with no card seated. There
the modem answered the open with `+CME ERROR: 0` and lpac's driver ran on to
its deadline (conwrt#967). Lines reached lpac; nothing was lost. (Read as
an answer since 2026-12-06: "The modem's final result", above.)

So seven of the nine losses came in the first 15 ms, among the first four
commands of the session, and two came later: each the first GET RESPONSE of
its session. A loss favours the start of a session, where the port has just
got a new writer, and is not confined to it. Why it favours the start, and
why those two did not wait for it, is not known. The second look on
conwrt#977 proved the mechanism for three of the nine (their replies are in
the daemon's log), not the timing. Any explanation has to start with these
numbers.

## How it was verified

A hardware-free suite, `tests/test_at_session_verdict.py`, writes traces in
the exact line shapes lpac prints and pins the readings above: the stamp, the
shapes of a healthy, a starved, a shifted, a truncated and a header-less
input, the exit statuses, the placement through `--start`, and that the
output never carries the subcommand's arguments. Eleven deliberate defects
(one reading changed at a time: the stamp as a decimal fraction, a reply
looked for two bytes early, an unfinished command read as clean, and so on)
each turn at least one test red. The reading of 2026-12-06 was made the
same way: its eleven tests are red on the tool as it was (nine fail; two
pin what must not change), and one existing test changed its reading with
it, which its PR says.

On the unit's own sessions, read by hand before the tool existed, the tool's
reading equals the hand's: the healthy `profile list` (10 commands answered,
channel 3 opened and closed), the session above that lost two replies, and
the session above whose taken reply is in the daemon's log.

## Limits

- `--start` is for the first session of an input only.
- It reads lpac's side. A command can go unanswered because the modem never
  received it; the trace looks the same.
- It does not say whether a reply was lost for good. The card may have done
  what the command asked (a STORE DATA that reached the card is done even if
  its answer went elsewhere): check before sending it again.
- It knows the AT+CSIM shape lpac's driver sends. Another driver's lines are
  not read.

## Reproducing a fault without a unit: the fake modem (2026-12-06)

The shapes above are now options of a fake on a host pty,
`tools/nadanada/fake_modem.py`, so a fault does not have to be waited for on
a unit:

- `--no-card`: every command that opens or uses a channel gets
  `+CME ERROR: 0` — what the bench unit with no SIM seated did (conwrt#967).
- `--drop MATCH`: no line at all reaches lpac, the echo included — a starved
  command, as above, and what a reply taken by another reader looks like
  (conwrt#977).
- `--delay SEC:MATCH`: the echo at once, the answer after SEC seconds — a
  late reply (conwrt#994).
- `--cme-error MATCH[:CODE]`, `--table FILE`: any other answer.

`MATCH` is a substring of the command line (either case), or `#N` for the Nth
command, numbered as this tool numbers a session: the `#N` of a report can be
given to the fake as it is. The fake's `--log` is written in the shape this
tool reads.

With an lpac built from the Amperstrand/lpac fork — it carries the `at_csim`
driver the unit runs; build it with `-DLPAC_WITH_APDU_AT=ON` — the whole
chain runs on the host, with no unit and no network:

    fake_modem.py --port /tmp/fake-port --idle 300 --no-card &
    LPAC_APDU=at_csim LPAC_APDU_AT_DEVICE="$(cat /tmp/fake-port)" \
      LPAC_APDU_AT_DEBUG=1 lpac chip info > /tmp/trace.txt 2>&1
    python3 tools/nadanada/at-session-verdict.py --trace /tmp/trace.txt

Read on 2026-12-06 on the host (fork a78a498, the driver's deadline 10 s):

- `--no-card`: the fake answers the MANAGE CHANNEL open with `+CME ERROR: 0`
  at once. On a driver built before Amperstrand/lpac#24 (a78a498: r3 and
  r4; b790592: the line's tip before the fix, same driver source) the
  command still runs to its deadline: ten seconds, and the
  report is `MANAGE CHANNEL open -> MODEM ERROR +CME ERROR: 0 (the driver
  read it and waited 10000 ms to its deadline)`, exit 0. Until 2026-12-06
  that was `NO REPLY within 10000 ms`, exit 1: #967 read as a loss, which
  it is not. On a driver built from 568ca9e on it ends at once. The fork's
  stock `at` driver (`AT+CCHO`) behaves the same way; its commands are
  read, but as `AT command`.
- `--drop '#4'`: `SELECT ISD-R -> NO REPLY within ... (no line reached
  lpac)`, exit 1.
- the card as the fake has it (STORE DATA answered `6D00`): six commands
  answered, the channel opened and closed, `VERDICT clean`, exit 0 — while
  lpac itself ends with `es10c_get_eid`. A clean port and a working card are
  different questions.

Keep `--idle` above the driver's deadline. A starved command is waited for in
silence, and a fake that has left ends the run at once with `read error or
connection closed`: another fault than the one under test.

An lpac that is not the fork's is no partner for this. The stock binary on
this host (v0.0.0-unknown) has an `at` driver with no deadline — after the
`+CME ERROR` it blocks in `fgets` while the port is open and spins on empty
debug lines once the port is gone — and its `chip info` frees an uninitialised
struct after a failed `es10c_get_eid` (SIGSEGV, rc 139). Neither is in the
fork's current code.

`tests/test_fake_modem.py` pins the fake with a stand-in peer. The runs with
the real driver need an lpac built from the fork:
`LPAC_BIN=<build>/src/lpac python3 -m pytest tests/test_fake_modem.py -k lpac`.
The `+CME ERROR` one holds each generation of driver to its own facts, so
run it with both builds: before the fix it takes the waited branch, from
568ca9e on the at-once branch.
