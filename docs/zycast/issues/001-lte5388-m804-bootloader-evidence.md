# [research] LTE5388-M804: capture bootloader evidence

**Labels:** research, hardware, lte5388-m804, help-wanted

The LTE5388-M804 (indoor Telenor unit) profile is `unverified`: no
serial-console capture exists. Steps: open the unit, capture the UART
console at power-on, look for `Z-LOADER` / `Multiboot Listening`
banners, then run `conwrt analyze bootloader <dump>` against the
fingerprint DB. Fill in `models/zyxel-lte5388-m804.json` (SoC, flash,
write map) once known. See docs/lte5388-m804-report.md §4.
