# Lesson learned: `uci commit a b` silently no-ops on busybox uci (2026-12-20)

During the gangap-ext repeater bring-up, a network reshape was staged and
"committed" in one SSH command:

```sh
uci set network.mgmt=interface; … ; uci commit network firewall
```

**Nothing was committed.** busybox uci's `commit` takes exactly ONE
config name; extra arguments are a usage error — the command printed its
help text to stderr, returned non-zero, and the `;`-chain ran on. The
reshape looked applied anyway, because `uci show` / `uci get` display the
*merged* view of staged (`/tmp/.uci`) + committed state — the exact
merged-view trap the staging-debris rule warns about, here self-inflicted.

## What it cost

The follow-up `ubus call network reload` re-read the **committed** (old)
config, so the runtime did not change; the next probe then "confirmed" a
state that did not exist in `/etc/config`. One debugging cycle, plus a
window where a second agent would have seen phantom config.

## The rule

1. **One config per `uci commit`**: `uci commit network; uci commit
   firewall`. Never `uci commit <a> <b>` — busybox uci rejects it as a
   usage error, not a syntax error you'd notice.
2. **Gate on staging emptiness, not on `uci show`**: after the commit,
   `uci changes` must print nothing — only then is the staged state truly
   in `/etc/config` and a `uci get` readback means committed state. No
   "fresh session" trick exists: `/tmp/.uci` is shared across SSH
   sessions and survives reloads, so reconnecting never yields
   committed-only reads (the staging-debris rule's other edge).
3. **stderr is part of the contract**: a uci chain that prints usage
   text has failed, even when the surrounding `;` chain continues. When
   driving devices over SSH, check exit codes or route each commit
   through `&&`.

Same family as the 2026-12-20 blank-password lesson: the tool "worked"
in the shape an agent tends to test (something answered), while the
thing that mattered (the commit, the key) had not happened. Field case:
the gangap-ext reshape (conwrt-bench
`sessions/2026-12-20-gangap-ext-repeater.md`, phase A3).
