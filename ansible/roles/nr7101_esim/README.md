# `nr7101_esim` — NR7101 eSIM stack and pre-flight gates

Installs the pinned lpac bundle on a Zyxel NR7101 and proves, **on the unit**,
that the eSIM install path is sound — before any activation code is spent.

It does not purchase, does not hold activation codes, and does not run the paid
download. Everything it checks is a mistake that was paid for at least once on
live hardware.

## Why this exists

Following the documented procedure by hand failed three times, and in each case
the cause was a gate that could not pass, or a step that was missing:

| Failure | Why it happened | Caught now by |
|---|---|---|
| Transport gate aborted on a fresh card | it required the word `iccid` in `profile list`, i.e. demanded a profile already be installed | `gate_card_readable` asserts `code:0`; an empty card is valid |
| `/i` IMEI fix never exercised | the IMEI read used `ubus call wwand`, which needs a daemon a stock image does not ship | `gate_imei` reads via `uqmi --get-imei` where the QMI device is free, else via wwand — and never runs `uqmi` beside another reader |
| `6985` on the first STORE DATA | no cold re-power phase existed at all; reads do not prove a clean load session | `gate_cold_repower`, opt-in and proven at both ends |
| curl driver would not load | bundles before converge r3 shipped a dangling `libcurl.so.4` symlink, then omitted `libatomic.so.1` | `gate_closure` — dangling symlinks and unresolved `NEEDED` libs, and the loader itself |
| `No APDU driver found` with a perfect bundle | `LPAC_DRIVER_HOME` pointed at the install root instead of the dir containing `driver/` | derived by the gates script, never configured |
| Re-power toggled the wrong card | AT numbers the **physical** slot, QMI the **logical** one | `gate_slot_identity` proves it with a read-only ISD-R SELECT |
| Artifact gate failed on a clean unit | the release layout is root-relative, and the bundle was extracted into the install root as `usr/...` | the install maps `/usr` onto the install root; pinned by a test that runs the real `gate_artifact` |
| A "read-only" `uqmi` probe next to wwand wedged the eUICC (`6A81` until the SIM slot toggle) | two readers on one `/dev/cdc-wdm0` take each other's replies | every `uqmi` in the gates goes through one check that lists the holders first (`qmi_owners`) and refuses |

The gate sequences live in [`tools/nadanada/nr7101-esim-gates.sh`](../../../tools/nadanada/nr7101-esim-gates.sh)
and are tested without hardware in [`tests/test_nr7101_esim_gates.py`](../../../tests/test_nr7101_esim_gates.py).
This role asserts on their verdict rather than reimplementing them — two copies
of a gate is how they drift.

**On a unit that runs wwand, the two QMI gates refuse — by design (#970).**
`gate_slot_identity` and `gate_cold_repower` are `uqmi`, and `uqmi` cannot
share `/dev/cdc-wdm0` with a daemon. On such a unit the play stops at the slot
gate and names the holder. That is a refusal, not a verdict on the card. The
role has no non-QMI proof of the slot yet (#972); until it has, the
wwand-native re-power is the SIM slot toggle in
[`docs/NR7101-ESIM-PLAYBOOK.md`](../../../docs/NR7101-ESIM-PLAYBOOK.md)
(recovery rung 4).

## Requirements

- OpenWrt on an NR7101 (`board_name` = `zyxel,nr7101`); the role refuses anything else.
- The pinned lpac release staged **by hand** on the control host (see below).
- A seated SIM. The eUICC must be the card the configured logical slot resolves to.

No Python is required on the target: every remote action is `ansible.builtin.raw`.

Run the playbook from the repo root with the documented `-i` and path. The
role is resolved relative to the playbook file (`ansible/playbooks/` →
`ansible/roles/`), so no `ansible.cfg` or `ANSIBLE_ROLES_PATH` is needed.

## Stage the artifact

Deliberately manual, so a play run can never install a binary nobody chose.

```bash
gh release download v2.3.0-amperstrand-converge-a78a498-r3 \
  --repo Amperstrand/lpac \
  --pattern 'lpac-25.12.4-ramips-mt7621-mipsel-r3.tar.gz' --dir /tmp
```

Expected tarball sha256: `4b88e2d922e0d5551c5902a0a85cc627310bbbaf08ab4f6722bae95a3b4abdba`
(the role refuses any other bundle unless `nr7101_esim_allow_unpinned_bundle=true`).

Expected binary sha256 after extraction: `61d5162e7f6702ff945e6f2fc386299a2a97bd8193be34f1e9cd8376aa068df3`
(the role asserts this too — a stale extract once kept a fixed defect alive).

Two other bundles of the same source line are published, and this role
installs neither: `…-a78a498-r4` (these same files, rebuilt reproducibly)
and the pre-release `…-b3b9789-r1` (one file different). Which is which,
with every hash: `docs/nr7101/PINNED-STACK.md`, section "lpac bundles".

### Why r3

Every bundle published before converge r3 could not load its own curl driver on
a clean unit: its `libssl`/`libcrypto` need `libatomic.so.1`, which neither the
bundle nor the base image provides. r3 carries the same `lpac` binary and ships
`libatomic.so.1` inside the bundle, so there is nothing left to stage by hand.
`conwrt esim-bundle` refuses every pre-r3 asset for the same reason.

## Run it

The same three runs are available as Make targets, so nobody has to recall the
`-i`/`-e` incantation:

```bash
make esim-check                            # parse playbook + role, contact nothing
make esim-gates-dry-run HOST=<your-unit>   # read gates, writes nothing
make esim-gates        HOST=<your-unit>    # install if absent, then every read gate
make esim-cold-reset   HOST=<your-unit>    # ...plus the cold re-power (paid-download precondition)
make esim-preflight    HOST=<your-unit> DP=<smdp-host>   # the full download verdict (re-powers the card)
make esim-dp-reach     DP=<smdp-host>      # free: any HTTP status proves TLS + routing
make esim-bogus-proof  HOST=<your-unit>    # free: full pre-BPP exchange, expected to end "Refused"
make esim-relay        HOST=<your-unit> ARGS='profile list'
make esim-tests                            # the hardware-free suites
```

`HOST=` has no default on purpose: a default address is a default unit, which
is the wrong one on a bench with several identical boxes. No target can reach
the paid download, and `esim-bogus-proof` hard-codes a fabricated matching ID so
it cannot be pointed at a real code.

Raw invocations, identical in effect:

```bash
# install the bundle + the gates script, verify both where they landed, run
# every read gate. No card mutation.
ansible-playbook -i ansible/inventory/nr7101.yml ansible/playbooks/nr7101-esim.yml \
  -e ansible_host=<your-unit>

# dry run: writes nothing (no transfer, no install, no re-power). The read
# gates run against whatever is already installed — on a unit with nothing
# installed the play says so and stops.
ansible-playbook -i ansible/inventory/nr7101.yml ansible/playbooks/nr7101-esim.yml \
  -e ansible_host=<your-unit> --check

# with the cold re-power — REQUIRED before any paid download
ansible-playbook -i ansible/inventory/nr7101.yml ansible/playbooks/nr7101-esim.yml \
  -e ansible_host=<your-unit> -e nr7101_esim_run_repower=true
```

If the slot gate reports `SW=6999` on channel open while
`card_application_state` reads `ready`, the card has a **stale logical channel
from an earlier killed or refused run** — not damage. Power-cycle the slot
(`--uim-power-off --uim-slot=N`, wait, `--uim-power-on --uim-slot=N`); an
installed profile survives it.

A non-22 port or a dedicated key goes where every other Ansible ssh variable
goes (`ansible_port`, `ansible_ssh_private_key_file`, `ansible_ssh_common_args`
in the inventory or `-e`): the role forwards all three to its `scp`.

A unit reached by a bare IPv6 address (`-e 'ansible_host=fe80::<identifier>%<zone>'`)
is fine: the role brackets the address for `scp`, which would otherwise read
the first colon as the start of the path.

The summary's `ready_for_paid_download` is true only when all six read gates
passed **and** the cold re-power ran and passed. With the re-power off it is
always false, whatever the read gates said.

## Undo

The role leaves exactly three things behind (the staging directory it
extracts into is removed on exit). To remove them from the unit:

```sh
rm -rf /opt/converge-r3            # nr7101_esim_install_dir
rm -f /usr/libexec/nr7101-esim-gates.sh   # nr7101_esim_gates_path
rm -f /tmp/lpac-25.12.4-ramips-mt7621-mipsel-r3.tar.gz   # the staged bundle (tmpfs: gone after a reboot anyway)
```

An install replaces the tree instead of copying over it. The new tree is
built beside the live one, the binary is hashed on the unit against the pin,
and only then is the old tree removed — so a failed or corrupt extract leaves
the previous install untouched, and no file of an older bundle survives a
successful one.

## Variables worth knowing

| Variable | Default | Notes |
|---|---|---|
| `nr7101_esim_lpac_release` / `_lpac_asset` / `_asset_sha256` | converge r3, pinned by the tarball's sha256 | the bundle the role installs; another one is refused unless `nr7101_esim_allow_unpinned_bundle=true` |
| `nr7101_esim_lpac_sha256` | `61d5162e…` | the binary the role insists on |
| `nr7101_esim_apdu` | `at_csim` | `at` is upstream's demo backend, slated for removal |
| `nr7101_esim_at_device` | `/dev/ttyUSB2` | passed to the gates as `APDU_DEV` |
| `nr7101_esim_logical_slot` | `1` | **QMI/logical**, not the AT/physical number |
| `nr7101_esim_run_repower` | `false` | the only mutating step |
| `nr7101_esim_http_transport` | `auto` | `curl` needs an uplink *and* a complete closure; otherwise `relay` |
| `nr7101_esim_min_profiles` | `0` | a fresh eUICC legitimately has none |

## What this role does NOT do

- **Purchase activation codes.** That is `tools/nadanada/nadanada-buy.py`, and
  it is owner-gated.
- **Run the paid download.** That is
  `tools/nadanada/nadanada-provision-lpac.sh`, which now calls these same gates
  as Phase 4b and refuses to spend a code without a proven clean session.
- **Configure the data path.** Stage 2 (wwand, APN, PDU session) is separate
  work; a working eUICC is not a working uplink.
