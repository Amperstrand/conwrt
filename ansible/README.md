# Ansible workflows

Ansible roles/workflows for post-flash configuration of OpenWrt routers.

These are **optional convenience wrappers** around conwrt's use-case presets —
the preset (e.g. `scripts/use_cases/openvpn_pia.py`) remains the source of truth.

## Design constraints

- **No Python on target.** Stock OpenWrt images rarely ship a Python interpreter,
  so roles here use `ansible.builtin.raw` for every remote action instead of the
  `command`/`shell`/`copy` modules. Use `gather_facts: false`.
- **No SFTP.** OpenWrt's dropbear has no `sftp-server`, so `copy`/`template`
  fail with "Shared connection closed". Stream small text files with `raw`
  heredocs. For anything binary (a bundle, a tarball) run `scp -O` on the
  controller (`ansible.builtin.command`, `delegate_to: localhost`) and pass it
  the port, the identity file and `ansible_ssh_common_args` explicitly — it
  inherits none of them, and `raw` with binary stdin has no framing (measured:
  6+ minutes with no progress on a 2 MB tarball).
- **Reversible.** Configuration steps keep a known-good backup and are safe to
  re-run (idempotent `uci` operations and `while`-loop section cleanup).

## Roles

| Role | Purpose |
|------|---------|
| [`pia_openvpn`](roles/pia_openvpn/) | Private Internet Access (OpenVPN) full tunnel, phased fail-open → fail-closed, IPv6 off |
| [`nr7101_esim`](roles/nr7101_esim/) | Zyxel NR7101 eSIM: install the pinned lpac bundle, then the pre-flight gates (no purchase, no download; the cold re-power is opt-in) |

## Quick start

```bash
ansible-playbook -i inventory.ini ansible/playbooks/pia-openvpn.yml \
  -e pia_username=p1234567 -e @vault.yml
```

See [`docs/vpn-setup-library.md`](../docs/vpn-setup-library.md) for the
provider-agnostic credential/login-method model and roadmap.
