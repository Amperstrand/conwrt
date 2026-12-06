#!/usr/bin/env python3
"""fake_modem.py — a modem's AT port on the host, for the tests a unit cannot sit still for.

Why. The faults this tooling is written around are faults of an AT port: a
final result the driver does not treat as an end (#967), a reply the modem
gives to someone else (#977), a reply that comes late or not at all (#994).
Each was read on a unit, and a unit is a poor harness: it is one specimen,
it is in production, and a fault has to be waited for. This is the port
itself on a pty: lpac opens it as its AT device, and the fault is an option.

What it is. The modem's side of the wire, with a card behind it that knows
the few commands a session starts with. It is not an eUICC: the responses
of a real card to STORE DATA are not modelled, and the tool says so by
answering 6D00 (instruction not supported).

Rules (each has a pin in tests/test_fake_modem.py):

1. THE FRAMING IS THE UNIT'S. A command is echoed, then answered, then
   ended with OK — or answered with `+CME ERROR: <n>` and nothing else.
   The answer shapes were read on the unit (2026-12-05): `+CSIM: <n>,"<hex>"`
   with the data first and the status word last; `+CCHO: <channel>`;
   `+CGLA: <n>,"<hex>"`. The driver sends `AT+CSIM=<n>,"<hex>"` (the fork's
   at_csim driver) or `AT+CCHO=` / `AT+CGLA=` (the stock at driver); both are
   answered, so the harness serves either.
2. THE CARD IS A TABLE. MANAGE CHANNEL open (0070000001) answers with the
   channel and 9000; MANAGE CHANNEL close (007080010X) with 9000; SELECT ISD-R
   with 9000; anything else with 6D00 — or with what --table says.
3. A FAULT IS AN OPTION. --no-card: every card command gets `+CME ERROR: 0`,
   as the bench unit with no SIM seated did (#967). --cme-error MATCH:
   the matching command gets the error instead of the card's answer.
   --drop MATCH: no answer at all. --delay SEC:SEC:MATCH — a late answer.
   A MATCH is a substring of the command line, or #N for the Nth card command.
4. ONE LOG, ONE CLOCK. Every line both ways goes to --log with a monotonic
   stamp in seconds.nanoseconds, TX for what the modem sent: the shape
   at-session-verdict.py reads.
5. IT IS A PTY. The slave's path is the first line on stdout (or is written
   to --port). When the peer goes away and nothing returns for --idle
   seconds, the tool exits 0.

Usage:
  fake_modem.py [--log FILE] [--port FILE] [--idle SEC] [--no-card]
                [--cme-error MATCH[:CODE]] [--drop MATCH] [--delay SEC:MATCH] [--table FILE]
"""
