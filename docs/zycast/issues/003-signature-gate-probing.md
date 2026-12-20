# [research] Signature-gated Multiboot 1.6: enumerate affected models

**Labels:** research, safety, signature-gate

The DX5401-B1 rejects unsigned zycast images at "Verifying Digital
Signature" (serial-captured). The EX5601-T0 carries a zloader partition
in the same generation but is untested. Action: capture serial consoles
of EX5601-T0 (and other MT7986 zloader units) during a zycast attempt
to map which models share the signed Multiboot 1.6 client; extend
`crates/conwrt-zycast/profiles/fingerprints.json`.

**Update 2026-12-20:** two findings bear on this issue.

- Do not infer a multicast signature gate from a signed or encrypted vendor
  package. The NR7103's package is both, and its multicast receiver
  (`sbin/zyMultiboot`) has no signature check at all
  (`006-image-format-generations.md`, section 2). A gate is established by a
  capture on the model (DX5401-B1) or by reading the receiver binary, never
  by the package.
- Decoding the check is work item W4 of issue 006: the bootloader dump of a
  Multiboot 1.6 unit, `strings` around "Verifying Digital Signature", before
  any transfer is attempted on the EX5601-T0.
