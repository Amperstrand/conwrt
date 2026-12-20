# Bench & RE footguns — context file

Read this before any bench session on embedded targets. Every entry below
cost us real time; most cost hours. Entries are generic (no vendor
detail); session references live in the private research repos.

## Network / bench infrastructure

1. **Host firewall default-deny masks itself.** A service tested from the
   bench host itself takes the loopback path and works; the device's
   inbound packets are silently dropped by ufw/nftables INPUT policy.
   Always test the serve path from an external source (or the device)
   before a flash window.
2. **Never alias the bench's own IP inside the client subnet.** A local
   address (e.g. a secondary `192.0.0.2/8`) captures replies-to-client and
   delivers them to loopback — the client starves while everything looks
   "up" locally.
3. **One IP per subnet.** The same IP on a bridge *and* its port gives
   ambiguous routes and dueling ARP answers.
4. **Short frames (runts).** Some bridge stacks emit ARP replies below
   Ethernet minimum; embedded MACs may drop them silently. Symptom:
   client's requests arrive, client never completes resolution. Fix:
   inject padded (60-byte) replies yourself on the physical port.
5. **Anti-bot WAFs fingerprint TLS stacks.** python-requests gets 405'd
   where curl passes; some vendor endpoints additionally require a
   mobile-network source IP. Routing through the router's own LTE uplink
   (SSH SOCKS proxy) satisfies both and is the authentic path.
6. **Vendor DNS leftovers.** Old capture setups leave `/etc/hosts`
   entries redirecting vendor domains to localhost — "connection
   refused" to a service that should be reachable. Check before
   debugging the service.
7. **scp to dropbear needs `-O`** (legacy SCP protocol; no sftp-server
   on the target).

## Timing & boot behavior

8. **Cold-boot recovery windows can open minutes after power-on.**
   Bootloader update-path timeout ladders run first. A watcher that gives
   up after 1–2 minutes misreads a live device as dead. Watch ≥10 minutes
   before concluding anything.
9. **Recovery clients may derive a fresh identity per boot** (IP and MAC
   from sprintf builders). Never hardcode `192.0.0.2`-style addresses in
   allowlists or static ARP; match the subnet or MAC pattern.
10. **Warm reset ≠ cold boot.** Different components re-init, and
    recovery paths can differ between them. Record which one you did.

## Live-device safety

11. **Embedded web servers are often single-threaded.** A payload that
    blocks (unbounded ping, bare `sh` on stdin, any command that never
    exits) freezes the whole UI while the device still answers ICMP.
    Every payload ends in `&` or is internally bounded.
12. **Form responses are not exit-code oracles.** Many handlers reply
    `success` unconditionally once past validation. Establish observable
    channels (ICMP, HTTP callback, config-readback) before capability
    claims.
13. **Checksum-first downloads.** Official images truncate silently over
    flaky links (one sysupgrade image arrived at exactly 6 MiB, short).
    Verify sha256 against the manifest on the bench AND on the device
    before writing.
14. **The PoE/link-state trap.** Link "up" on the bench NIC proves the
    bench↔injector path only; device power state needs its own evidence
    (carrier-change counters, LED reports, ARP).

## Session hygiene

15. **tmpfs purges mid-session are real.** Consolidate irreplaceable
    artifacts to non-tmpfs in the first 15 minutes; keep the location in
    the worklog.
16. **Known-plaintext pairs are gold — track them explicitly** (which
    source/target/delta triples you own). Also: state *where* you
    searched when reporting "bytes not found" (which decode layer, which
    offsets) — layer confusion produces false negatives.
17. **Vendor code beats black-box guessing.** The product ships the
    decoder for every format it consumes (bootloader update engines,
    update daemons). Anchor-string disasm converges faster than codec
    guessing.
18. **Community dumps answer species questions, never unit questions.**
    Record provenance and generation for every dump; component matrices
    can differ between units of the same model (field updates touch only
    some partitions).
19. **Version strings lie.** A single firmware label can hide a hybrid
    component matrix (rootfs tag ≠ web partition ≠ modem version).
    Trust partition contents.
20. **Two-repo discipline from the first commit**: private gets payloads,
    addresses, unit identifiers, per-version attack surfaces; public
    gets species procedures and methodology. Redaction later is much
    more expensive than separation now.

21. **Embedded web servers may run on BOTH SoCs.** Dual-processor routers
    (host SoC + cellular modem) often run two separate web servers with
    different codebases and different vulnerability surfaces. The modem's
    web UI (USB tethering/RNDIS) is a distinct attack surface from the
    LAN-side router web UI. Audit both.
22. **OTA update packages are intelligence goldmines.** The preprocessing/
    postprocessing shell scripts inside OTA packages reveal daemon
    inventories, partition layouts, config reset logic, and factory
    defaults (including TR-069 credentials). Always extract and read them.
23. **"Minor" version bumps may be audio-calibration-only.** Two firmware
    versions that claim feature changes (VoLTE, carrier aggregation) may
    only ship tuned audio profiles — 436/438 changed files in the MF286D
    B10→B11 delta were `.acdb` audio calibration. Check file-level
    changelogs before assuming binary security changes.

24. **"Tested like the NR7101" is three questions, not one.** A model can
    have a proven receiver, an unknown write map and no tool support at the
    same time (NR7102: accepted on hardware, unknown offsets, conwrt cannot
    build its container). Grade each axis separately. The NR7102 profile
    carried the NR7101's SoC and bootloader family for months on the strength
    of "same product family"; its vendor package said EcoNet EN7565 and a
    different container. Read the package before the family tree.
25. **A signed, encrypted vendor package says nothing about the multicast
    receiver.** The web-upgrade path and the multicast path are different
    programs with different gates. NR7103: RSA+AES on the web path, and no
    signature check at all in the multicast daemon — which instead refuses
    encrypted images, including the vendor's own package. Decode the
    receiver binary's strings before theorising about gates, and never
    promote "the package is signed" to "the receiver verifies signatures".
26. **A model id is four bytes and builders disagree on their order.** The
    rule (four digits of the model number, one decimal digit per byte) fits
    eight anchors — and the NR5101's builder wrote it little-endian anyway.
    Read every field in all plausible orders before deciding which one the
    receiver compares; a rule's prediction never becomes a profile field.
27. **Silence after the stream is not a verdict — and "unconfirmed" has a
    due date.** The LTE5388-M804 sat in its bootloader after a correct write
    and booted the initramfs only after one power cycle by hand; the record
    said "acceptance unconfirmed" and stayed that way after the outcome was
    known. Verdict only after the stream plus ten minutes and one final
    cycle; close the record the moment the outcome exists.
28. **A hand-written table derived from data is wrong eventually.** The
    compatibility matrix said the LTE5388-M804 was "derived" after its flash
    had been accepted, and the profile said so too. Pin such tables to the
    data with a test that fails when they disagree
    (`crates/conwrt-zycast/tests/matrix_sync.rs`), or they will be wrong on
    the day someone reads them.
29. **A short string identifies nothing.** "BL2" and "FIP" are three bytes
    each and occur by chance in any compressed image — the fingerprint
    database reported the NR7102 vendor firmware as an ARM Trusted Firmware
    chain. A banner must be banner-length; a layout pattern must require all
    of its strings. When an identifier prints a family, look at which string
    matched before believing it.
