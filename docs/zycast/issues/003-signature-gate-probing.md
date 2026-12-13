# [research] Signature-gated Multiboot 1.6: enumerate affected models

**Labels:** research, safety, signature-gate

The DX5401-B1 rejects unsigned zycast images at "Verifying Digital
Signature" (serial-captured). The EX5601-T0 carries a zloader partition
in the same generation but is untested. Action: capture serial consoles
of EX5601-T0 (and other MT7986 zloader units) during a zycast attempt
to map which models share the signed Multiboot 1.6 client; extend
`models/fingerprints.json`.
