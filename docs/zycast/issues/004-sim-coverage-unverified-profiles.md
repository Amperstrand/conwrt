# [enhancement] Simulator coverage for geometry-less profiles

**Labels:** enhancement, simulator

NR7302, LTE7480-M804, LTE5388-M804 and NR5101/02/03 lack flash
geometry, so `conwrt zycast simulate` refuses them. Once partition data
lands (see issues 001/002), extend the matrix test to cover them.
Alternative: model the receiver-side only (reassembly + image checking)
without the virtual NAND.

**Update 2026-12-20:** LTE5388-M804 is no longer among the geometry-less
profiles (its flash was accepted; it is `proven` with the sibling layout),
so the list is NR7302, LTE7480-M804, NR7102, NR5101 and NR7103. A second gap
is now explicit: the NR7102 and NR7103 receivers are **stock-userspace
daemons** (they arm late in boot, write one slot, park after the write), and
modelling them needs more than geometry — it is work item W3 of
`006-image-format-generations.md`. The per-model state is in
`docs/zycast/device-status.md`.
