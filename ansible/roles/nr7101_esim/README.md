# `nr7101_esim` — NR7101 eSIM stack and pre-flight gates

Installs the pinned lpac bundle on a Zyxel NR7101 and proves, **on the unit**,
that the eSIM install path is sound — before any activation code is spent.

It does not purchase, does not hold activation codes, and does not run the paid
download unless explicitly asked. Everything it checks is a mistake that was
paid for at least once on live hardware.

## Why this exists

Following the documented procedure by hand failed three times, and in each case
the cause was a gate that could not pass, or a step that was missing:

| Failure | Why it happened | Caught now by |
|---|---|---|
| Transport gate aborted on a fresh card | it required the word `iccid` in `profile list`, i.e. demanded a profile already be installed | `gate_card_readable` asserts `code:0`; an empty card is valid |
| `/i` IMEI fix never exercised | the IMEI read used `ubus call wwand`, which needs a daemon a stock image does not ship | `gate_imei` reads via `uqmi --get-imei`, with wwand as fallback |
| `6985` on the first STORE DATA | no cold re-power phase existed at all; reads do not prove a clean load session | `gate_cold_repower`, opt-in and proven at both ends |
| curl driver would not load | the bundle shipped a dangling `libcurl.so.4` symlink, then omitted `libatomic.so.1` | `gate_closure` — dangling symlinks and unresolved `NEEDED` libs |
| `No APDU driver found` with a perfect bundle | `LPAC_DRIVER_HOME` pointed at the install root instead of the dir containing `driver/` | derived, not configured |
| Re-power toggled the wrong card | AT numbers the **physical** slot, QMI the **logical** one | `gate_slot_identity` proves it with a read-only ISD-R SELECT |

The gate sequences live in [`tools/nadanada/nr7101-esim-gates.sh`](../../../tools/nadanada/nr7101-esim-gates.sh)
and are tested without hardware in [`tests/test_nr7101_esim_gates.py`](../../../tests/test_nr7101_esim_gates.py).
This role asserts on their verdict rather than reimplementing them — two copies
of a gate is how they drift.

## Requirements

- OpenWrt on an NR7101 (`board_name` = `zyxel,nr7101`); the role refuses anything else.
- The pinned lpac release staged **by hand** on the control host (see below).
- A seated SIM. The eUICC must be the card the configured logical slot resolves to.

No Python is required on the target: every remote action is `ansible.builtin.raw`.

## Stage the artifact

Deliberately manual, so a play run can never install a binary nobody chose.

```bash
gh release download v2.3.0-amperstrand-converge-a78a498 \
  --repo Amperstrand/lpac \
  --pattern 'lpac-25.12.5-ramips-mt7621-mipsel.tar.gz' --dir /tmp
```

Expected binary sha256 after extraction: `61d5162e7f6702ff945e6f2fc386299a2a97bd8193be34f1e9cd8376aa068df3`
(the role asserts this — a stale extract once kept a fixed defect alive).

## Run it

```bash
# read-only: install, verify, run every read gate. No card mutation.
ansible-playbook -i ansible/inventory/nr7101.yml ansible/playbooks/nr7101-esim.yml \
  -e ansible_host=<your-unit>

# with the cold re-power — REQUIRED before any paid download
ansible-playbook -i ansible/inventory/nr7101.yml ansible/playbooks/nr7101-esim.yml \
  -e ansible_host=<your-unit> -e nr7101_esim_run_repower=true

# dry run: every read task is check_mode:false + changed_when:false, so this is
# meaningful; the repower and the install are skipped
ansible-playbook ... --check
```

## Variables worth knowing

| Variable | Default | Notes |
|---|---|---|
| `nr7101_esim_lpac_sha256` | `61d5162e…` | the binary the role insists on |
| `nr7101_esim_apdu` | `at_csim` | `at` is upstream's demo backend, slated for removal |
| `nr7101_esim_logical_slot` | `1` | **QMI/logical**, not the AT/physical number |
| `nr7101_esim_run_repower` | `false` | the only mutating step |
| `nr7101_esim_http_transport` | `auto` | `curl` needs an uplink *and* a complete closure; otherwise `relay` |
| `nr7101_esim_min_profiles` | `0` | a fresh eUICC legitimately has none |
| `nr7101_esim_libatomic_path` | `""` | the release bundle omits it; see below |

## The libatomic caveat

The pinned bundle does **not** include `libatomic.so.1`, and neither does a stock
OpenWrt 25.12.4 image — but its vendored `libssl.so.3`/`libcrypto.so.3` need it,
so `driver_http_curl.so` cannot load without it. `gate_closure` will tell you
this plainly. To supply it, point `nr7101_esim_libatomic_path` at a copy from
the same SDK the release was built with:

```
staging_dir/toolchain-mipsel_24kc_gcc-14.3.0_musl/lib/libatomic.so.1.2.0
sha256 802ea71c8ceb41929039b73f03345cc2b6530176dac697ed566237745f0b9adc
```

This does not affect the `relay` transport, which never loads libcurl.

## What this role does NOT do

- **Purchase activation codes.** That is `tools/nadanada/nadanada-buy.py`, and
  it is owner-gated.
- **Run the paid download.** That is
  `tools/nadanada/nadanada-provision-lpac.sh`, which now calls these same gates
  as Phase 4b and refuses to spend a code without a proven clean session.
- **Configure the data path.** Stage 2 (wwand, APN, PDU session) is separate
  work; a working eUICC is not a working uplink.
