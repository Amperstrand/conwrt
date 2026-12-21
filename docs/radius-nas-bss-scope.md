# RADIUS NAS BSS scope

This change supports only WPA2-Enterprise with CCMP (`wpa2+ccmp`), the
Python public parameter default and sole allowed choice, and the Rust effective
default and sole supported explicit mode. WPA3 modes are rejected until hostapd
PMF requirements and transition behavior have been researched and tested.

Configure and verification loops select only `mode=ap` interfaces. STA, mesh,
and other non-AP sections retain their settings and disabled state. AP sections
are explicitly enabled and assigned WPA2-Enterprise; this can change an existing
AP configuration. The global wireless reload can interrupt uplinks even though
STA settings are preserved.

Hardware verification for this updated patch: **NOT RUN**. Unit tests and shell
golden parity do not prove radio startup, EAP authentication, or PMF behavior.
