# esim_lpac

Installs and drives a **pinned lpac stack** on an OpenWrt eSIM router, with the
gates that were paid for in activation codes encoded as assertions rather than
prose.

Ported from the GL-E750 role (`c03rad0r/e750-repair`), generalised so the same
role covers more than one board. Everything board-specific is a default.

## Why a role and not a script

The same sequence, run by hand, produced four distinct failures:

| Failure | Cost | Gate that now prevents it |
|---|---|---|
| `LPAC_APDU=at` (AT+CGLA) instead of `at_csim` | an activation code | `esim_lpac_apdu` default; reads pass on `at`, the load does not |
| no `LPAC_APDU_DEBUG` / `LPAC_DEBUG_ES10B` | an undiagnosable code | `esim_lpac_debug: true` by default |
| bundle that printed a version but could not load its HTTP driver | two wasted attempts | closure gate: `LD_PRELOAD` the driver, `ldd` for unresolved sonames |
| "cold reset" that never made the card go away | a code, believed reset | `card-reset` asserts the card is **gone** between off and on |

Plus two that were caught by running the role itself:

- `hosts: routers` puts the module **on the target**, and OpenWrt has no Python
  → `rc=127`, empty stdout, `ok=2`: a green recap for a task that never ran.
- An inventory group without `ansible_user` connects as the controlling user and
  the router refuses it — `unreachable=1`, which reads like a normal outcome.

## Requirements

- Ansible on the controller; a root shell (key or password) on the router
- On the router: `sha256sum`, `tar`, `uqmi` (all in a stock OpenWrt image)
- `curl` **or** `wget` to fetch the bundle

## Usage

```sh
cp ansible/inventory/esim-ssh.example.yml ansible/inventory/esim-ssh.yml
# edit ansible_host / ansible_user / key

# install + verify (no card writes, no download)
LC_ALL=C.UTF-8 ansible-playbook -i ansible/inventory/esim-ssh.yml \
  ansible/playbooks/esim-lpac.yml

# read-only card gate
... ansible/playbooks/esim-lpac.yml -e esim_lpac_run_readonly_gate=true

# spend a paid code (place it in the 0600 code file FIRST)
... ansible/playbooks/esim-lpac.yml -e esim_lpac_download=true
```

## Making it work on **your** unit

The defaults target a Zyxel NR7101 (Quectel RG502Q-EA, `ramips/mt7621`). For a
different board, override only what actually differs:

| Variable | Why you'd change it |
|---|---|
| `esim_lpac_require_board` | the `board_name` your unit reports; the role refuses any other board |
| `esim_lpac_artifact_url` / `_sha256` | a bundle built for your target's architecture |
| `esim_lpac_at_device` | leave `auto` unless AT autodetection picks the wrong port |
| `esim_lpac_apn` | per profile — nadanada `data.esim`, others vary |
| `esim_lpac_wwan_interface` | `wwan0` on this unit; the E750 uses `wwan1` |

The role never hardcodes a tty: it probes `/dev/ttyUSB*` with `AT+CPIN?` (never a
bare `AT`, which can succeed on a port that cannot carry APDUs) and caches the
winner with a liveness re-check on every use.

## Safety

- **The download is off by default.** It consumes a one-time activation code, so
  it can never be a side effect of a converge.
- `card-reset` is required before a download unless explicitly overridden, and
  it fails loudly if the card never goes away.
- The APN is never rewritten unless `esim_lpac_configure_apn=true`.
- The artifact must carry a 64-char sha256; an unpinned URL is rejected.

## After a successful install

```sh
esim-lpac notification process -a -r   # -r is required to drain the queue
esim-lpac enable <ICCID>
reboot                                  # enable leaves the modem's USIM session stale
```

Never `AT+CFUN=1,1` — it does not re-read the SIM, and a router reboot is what
the enable actually needs.
