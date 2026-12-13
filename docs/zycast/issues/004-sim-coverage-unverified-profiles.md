# [enhancement] Simulator coverage for geometry-less profiles

**Labels:** enhancement, simulator

NR7302, LTE7480-M804, LTE5388-M804 and NR5101/02/03 lack flash
geometry, so `conwrt zycast simulate` refuses them. Once partition data
lands (see issues 001/002), extend the matrix test to cover them.
Alternative: model the receiver-side only (reassembly + image checking)
without the virtual NAND.
