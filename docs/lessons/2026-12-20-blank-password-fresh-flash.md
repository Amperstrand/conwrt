# Lesson learned: "SSH works" is not "the key works" — fresh-flash blank-password root (2026-12-20)

A repeater bring-up (EX5700 pair, gangap + gangap-ext) sailed through
hours of configuration over SSH before anyone noticed the unit had **no
authorized_keys file at all**: its root account carried the fresh-flash
**blank password**, and dropbear accepts the SSH `none` auth method in
that state — so every openssh session "succeeded" without ever presenting
a key. The door wasn't keyed; it was unlocked.

## How it hid

- **openssh masks it.** The client always sends an initial `none` auth
  probe; on a blank-password dropbear that probe *succeeds*, so even
  `ssh -i key -o IdentitiesOnly=yes -o PreferredAuthentications=publickey
  -o BatchMode=yes` connects — "KEY-OK" style spot checks prove nothing.
- **The log names it, if you read it:** dropbear logs
  `Auth succeeded with blank password for 'root'` (vs
  `Pubkey auth succeeded for 'root'`). One `logread | grep dropbear`
  after connecting is the difference between *assumed* and *verified*.
- **The CLI could not be fooled.** `conwrt fingerprint` / `conwrt profile`
  (the russh stack) only authenticates with the method you supply — no
  `none` probe — so it *correctly* failed against this unit while openssh
  kept "working". A divergence between the two clients is itself a signal:
  if openssh succeeds where russh is refused, suspect blank-password auth,
  not an interop bug.
- **Why it matters here:** the unit sat on the house LAN (VLAN 13) with
  an unauthenticated root shell — inside the perimeter, but one
  misconfigured client away from being a foothold.

## The rule

1. **After first contact with any freshly flashed unit, read the auth
  line**: `logread | grep dropbear | tail -1` must say
  `Pubkey auth succeeded` — for the key you intend to manage it with —
  before anything else is trusted. "Blank password" = stop and fix first.
2. **Install keys, then close the door**: append the fleet keys to
  `/etc/dropbear/authorized_keys` (mode 600, root-owned), then
   `uci set dropbear.@dropbear[0].PasswordAuth='off'` +
   `RootPasswordAuth='off'`, commit, restart, and re-verify the log line.
   Only a *closed* password door makes the pubkey check honest.
3. **Verify with the strict client**, not the lenient one: prefer
   `conwrt fingerprint`/`conwrt profile` (russh) as the acceptance test
   for "key auth works" — it cannot be satisfied by a blank password.
4. **A fresh flash has no keys unless you put them there.** ASU-baked
   images carry the fleet keys; a plain image does not. "The owner
   flashed it" is not evidence the key landed — the log line is.

(Field case: gangap-ext, 2026-12-20 — detected only when the profile
check's russh auth was refused; the fix + verification took minutes once
named. Companion doc: `docs/REPEATER-BACKHAUL.md` — the same session's
repeater recipe, where step 6's reboot check now also re-reads the
dropbear log line.)
