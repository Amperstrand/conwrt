//! BSSID uniqueness of the AP interfaces a profile declares (#1278).
//!
//! One BSSID under two SSIDs is what a client sees when two AP interfaces
//! answer on one address — on one device, or on two units of one
//! segment. Each unit derives its interface addresses from its own base
//! address, and two units' derivations can meet: a repeater's 2.4 GHz AP
//! beaconing the address the other AP's 5 GHz interface uses (#1278),
//! with nobody configuring anything.
//!
//! Nothing here derives an address. The device's own addresses are the
//! live ones ([`LiveState::interfaces`], read by the collector), the
//! neighbours are whatever a scan the operator passes in lists
//! ([`Scan`]), and whatever could not be read is reported as **not
//! checked** — never as fine. A finding changes no exit code: it is a
//! property of the radios, not drift from the profile.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use conwrt_types::MacAddress;

use crate::desired::{DesiredProfile, ProfileValue};
use crate::live::{InterfaceRead, LiveInterface, LiveSection, LiveState, LiveValue};

/// The section type of an AP interface, as uci spells it.
const WIFI_IFACE: &str = "wifi-iface";
/// What OpenWrt runs an interface as when it declares no `mode`.
const DEFAULT_MODE: &str = "ap";
/// The label every report starts with (12 columns, like `drift:`).
const LABEL: &str = "bssid:      ";

const NO_SCAN: &str = "no --neighbors: the neighbours were not compared";
const OWN_NOT_REPORTED: &str =
    "the device's own interfaces were not read (the collector reported none)";
const OWN_NOT_READ: &str =
    "the device's own interfaces were not read (nothing was read from the device)";
const OWN_NO_IW: &str =
    "the device's own interfaces were not read: `iw` is not installed on the device (`apk add iw`)";

/// An AP interface the profile declares: a `wifi-iface` whose effective
/// mode is `ap` — declared, else as the device runs it, else the default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredAp {
    /// `config.section`.
    pub target: String,
    /// The `macaddr` the profile declares, when it is a readable address.
    pub macaddr: Option<MacAddress>,
    /// The `macaddr` the profile declares, when it is not an address.
    pub unreadable_macaddr: Option<String>,
    /// The SSID the profile declares, when it declares a scalar one.
    pub ssid: Option<String>,
}

/// The AP interfaces the profile declares, in file order.
#[must_use]
pub fn declared_aps(profile: &DesiredProfile, live: Option<&LiveState>) -> Vec<DeclaredAp> {
    profile
        .state
        .uci
        .iter()
        .filter_map(|section| {
            let current = live.and_then(|live| live.section(&section.config, &section.section));
            // by declared type, by a positional name, or by the type the
            // device gives a section the profile matches without one
            let is_iface = section.section_type.as_deref() == Some(WIFI_IFACE)
                || section.section.starts_with("@wifi-iface[")
                || current.is_some_and(|current| current.section_type == WIFI_IFACE);
            if !is_iface {
                return None;
            }
            let mode = declared_scalar(&section.options, "mode")
                .or_else(|| current.and_then(|current| live_scalar(current, "mode")))
                .unwrap_or(DEFAULT_MODE);
            if mode != "ap" {
                return None;
            }
            let macaddr = declared_scalar(&section.options, "macaddr");
            Some(DeclaredAp {
                target: format!("{}.{}", section.config, section.section),
                macaddr: macaddr.and_then(|text| MacAddress::parse(text).ok()),
                unreadable_macaddr: macaddr
                    .filter(|text| MacAddress::parse(text).is_err())
                    .map(str::to_string),
                ssid: declared_scalar(&section.options, "ssid").map(str::to_string),
            })
        })
        .collect()
}

fn declared_scalar<'a>(options: &'a [(String, ProfileValue)], name: &str) -> Option<&'a str> {
    options
        .iter()
        .find(|(key, _)| key == name)
        .and_then(|(_, value)| match value {
            ProfileValue::Scalar(text) => Some(text.as_str()),
            _ => None,
        })
}

fn live_scalar<'a>(section: &'a LiveSection, name: &str) -> Option<&'a str> {
    section
        .options
        .iter()
        .find(|(key, _)| key == name)
        .and_then(|(_, value)| match value {
            LiveValue::Scalar(text) => Some(text.as_str()),
            _ => None,
        })
}

/// One BSS of a scan file: a `BSS` line and the details under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanBss {
    /// The BSSID.
    pub bssid: MacAddress,
    /// The SSID; `None` for a hidden one.
    pub ssid: Option<String>,
    /// The frequency in MHz, when the scan says.
    pub freq: Option<u32>,
    /// The interface the scan ran on (`on wlan0`), when the line says.
    pub on: Option<String>,
}

/// Every BSS of one or more `iw dev <if> scan` runs, concatenated.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scan {
    /// The BSSes, in file order.
    pub bsses: Vec<ScanBss>,
}

/// Why a scan file cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    /// Not one `BSS` line: not the output of a scan, or a scan that saw
    /// nothing — and "no neighbours" is not a conclusion to draw from it.
    NoBss,
    /// A `BSS` line whose address cannot be read. Nothing is guessed.
    UnreadableBss(String),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoBss => write!(
                f,
                "no BSS line in it (expected the output of `iw dev <if> scan`)"
            ),
            Self::UnreadableBss(line) => {
                write!(f, "a BSS line whose address cannot be read: {line:?}")
            }
        }
    }
}

impl Scan {
    /// Parse `iw dev <if> scan` output: one `BSS <address>(on <if>)` line
    /// per network, its `freq:` and `SSID:` lines indented under it.
    ///
    /// The element dump under a network has lines that begin with `BSS `
    /// as well (`BSS Average Access Delay`); only a line whose next
    /// bytes are an address is a network.
    ///
    /// # Errors
    ///
    /// [`ScanError::NoBss`] when the text holds no `BSS` line that is a
    /// network, [`ScanError::UnreadableBss`] for a header whose address
    /// is not one.
    pub fn parse(text: &str) -> Result<Self, ScanError> {
        let mut bsses: Vec<ScanBss> = Vec::new();
        for line in text.lines() {
            let detail = line.trim_start();
            if let Some(address) = detail.strip_prefix("BSS ").and_then(header_address) {
                // `BSS 02:00:00:00:00:02(on phy0-ap0) -- associated`
                let bssid = MacAddress::parse(address)
                    .map_err(|_| ScanError::UnreadableBss(detail.to_string()))?;
                let on = detail[4 + address.len()..]
                    .trim_start()
                    .strip_prefix("(on ")
                    .and_then(|on| on.split(')').next())
                    .map(str::to_string);
                bsses.push(ScanBss {
                    bssid,
                    ssid: None,
                    freq: None,
                    on,
                });
            } else if let Some(bss) = bsses.last_mut() {
                if let Some(freq) = detail.strip_prefix("freq:") {
                    bss.freq = freq.trim().parse().ok();
                } else if let Some(ssid) = detail.strip_prefix("SSID: ") {
                    bss.ssid = (!ssid.is_empty()).then(|| ssid.to_string());
                }
            }
        }
        if bsses.is_empty() {
            return Err(ScanError::NoBss);
        }
        Ok(Self { bsses })
    }
}

/// The address of a network header — the text after `BSS ` up to `(on …)`
/// or a space — when the line is one. `iw` prints an address as pairs of
/// hex digits, so that is what the first bytes of one look like; a line
/// of the element dump (`BSS Average Access Delay`) does not.
fn header_address(rest: &str) -> Option<&str> {
    let address = rest.split(['(', ' ']).next().unwrap_or_default();
    let bytes = address.as_bytes();
    (bytes.len() >= 3
        && bytes[0].is_ascii_hexdigit()
        && bytes[1].is_ascii_hexdigit()
        && matches!(bytes[2], b':' | b'-'))
    .then_some(address)
}

/// What the scan file holds, for the verb at hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Neighbours<'a> {
    /// None was given.
    NotGiven,
    /// The verb does not read it (`render` contacts nothing): why.
    NotRead(&'a str),
    /// A scan that parsed.
    Scan(&'a Scan),
    /// One was given and cannot be used: why.
    Unusable(&'a str),
}

/// One thing the check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BssidFinding {
    /// Two declared AP interfaces carry the same `macaddr`.
    DeclaredTwice {
        /// The `config.section` of each, in profile order.
        targets: Vec<String>,
        /// The address.
        address: MacAddress,
    },
    /// A declared `macaddr` that is not an address.
    UnreadableDeclared {
        /// `config.section`.
        target: String,
        /// What the profile says.
        text: String,
    },
    /// Two interfaces of this device beacon on one address.
    OneAddressTwoInterfaces {
        /// The interfaces, in the order the device listed them.
        ifnames: Vec<String>,
        /// The address.
        address: MacAddress,
    },
    /// An address of one of this device's AP interfaces is beaconed under
    /// another SSID: a neighbour answers on it.
    NeighbourSharesAddress {
        /// This device's interfaces on that address.
        ifnames: Vec<String>,
        /// The address.
        address: MacAddress,
        /// What this device beacons on it.
        own_ssid: Vec<String>,
        /// What the neighbour beacons on it (`None`: a hidden SSID).
        other_ssid: Option<String>,
        /// Where the neighbour was seen, in MHz, when the scan says.
        freq: Option<u32>,
    },
    /// One address of the scan beacons two SSIDs this device serves: the
    /// collision, seen from a third unit.
    OneAddressTwoSsids {
        /// The address.
        address: MacAddress,
        /// The SSIDs with their frequencies, in scan order.
        beacons: Vec<(String, Option<u32>)>,
    },
}

fn quote(ssid: Option<&str>) -> String {
    ssid.map_or_else(
        || "a hidden SSID".to_string(),
        |ssid| format!("SSID {ssid:?}"),
    )
}

fn at(freq: Option<u32>) -> String {
    freq.map_or_else(String::new, |freq| format!(" at {freq} MHz"))
}

impl fmt::Display for BssidFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeclaredTwice { targets, address } => write!(
                f,
                "{} declare the same macaddr {address} — two AP interfaces on one address",
                targets.join(" and ")
            ),
            Self::UnreadableDeclared { target, text } => write!(
                f,
                "{target} declares a macaddr that is not an address: {text:?}"
            ),
            Self::OneAddressTwoInterfaces { ifnames, address } => write!(
                f,
                "{} beacon the same address {address}",
                ifnames.join(" and ")
            ),
            Self::NeighbourSharesAddress {
                ifnames,
                address,
                own_ssid,
                other_ssid,
                freq,
            } => write!(
                f,
                "{address} is the address of {} (SSID {}) and a neighbour beacons it too — \
                 {}{}",
                ifnames.join(" and "),
                own_ssid
                    .iter()
                    .map(|ssid| format!("{ssid:?}"))
                    .collect::<Vec<_>>()
                    .join(", "),
                quote(other_ssid.as_deref()),
                at(*freq)
            ),
            Self::OneAddressTwoSsids { address, beacons } => write!(
                f,
                "one neighbour address {address} beacons {} SSIDs of this ESS — {}",
                beacons.len(),
                beacons
                    .iter()
                    .map(|(ssid, freq)| format!("{ssid:?}{}", at(*freq)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

/// What the device runs, as far as it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Own {
    /// AP interfaces (not counting WDS station sides).
    pub interfaces: usize,
    /// The distinct addresses they are on.
    pub addresses: usize,
}

/// What the scan held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scanned {
    /// Every BSS in the file.
    pub bsses: usize,
    /// Those beaconing an SSID this device serves.
    pub in_ess: usize,
}

/// The outcome of [`check`]: what was found, and what could not be
/// compared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BssidCheck {
    /// AP interfaces the profile declares.
    pub declared: usize,
    /// What was found, declared half first.
    pub findings: Vec<BssidFinding>,
    /// Why the check is incomplete. Empty means every comparison was made.
    pub not_checked: Vec<String>,
    /// The device's own AP interfaces; `None` when none were read.
    pub own: Option<Own>,
    /// The scan; `None` when none was compared.
    pub scanned: Option<Scanned>,
}

/// Compare the declared AP interfaces, the device's own addresses and the
/// scan. Nothing is guessed: whatever was not available is a reason in
/// [`BssidCheck::not_checked`].
#[must_use]
pub fn check(
    profile: &DesiredProfile,
    live: Option<&LiveState>,
    neighbours: Neighbours<'_>,
) -> BssidCheck {
    let declared = declared_aps(profile, live);
    let mut report = BssidCheck {
        declared: declared.len(),
        findings: Vec::new(),
        not_checked: Vec::new(),
        own: None,
        scanned: None,
    };

    // 1. what the profile declares — the only half that works offline
    let mut declared_by_address: BTreeMap<MacAddress, Vec<String>> = BTreeMap::new();
    for ap in &declared {
        if let Some(address) = ap.macaddr {
            declared_by_address
                .entry(address)
                .or_default()
                .push(ap.target.clone());
        } else if let Some(text) = &ap.unreadable_macaddr {
            report.findings.push(BssidFinding::UnreadableDeclared {
                target: ap.target.clone(),
                text: text.clone(),
            });
        }
    }
    for (address, targets) in declared_by_address {
        if targets.len() > 1 {
            report
                .findings
                .push(BssidFinding::DeclaredTwice { targets, address });
        }
    }

    // 2. the device's own addresses — live only. The WDS station side of
    //    an AP (`4addr: on`) carries the remote station's address and
    //    beacons nothing.
    let own: Vec<&LiveInterface> = live
        .map(|live| {
            live.interfaces
                .iter()
                .filter(|iface| iface.kind == "AP" && !iface.four_addr)
                .collect()
        })
        .unwrap_or_default();
    let mut own_by_address: BTreeMap<MacAddress, Vec<&LiveInterface>> = BTreeMap::new();
    match live {
        Some(live) => {
            match &live.interfaces_read {
                InterfaceRead::Read => {}
                InterfaceRead::NotReported => report.not_checked.push(OWN_NOT_REPORTED.into()),
                InterfaceRead::NoIw => report.not_checked.push(OWN_NO_IW.into()),
                InterfaceRead::Unreadable(why) => report.not_checked.push(format!(
                    "the device's own interfaces were not read completely ({why})"
                )),
            }
            for iface in &own {
                match MacAddress::parse(&iface.addr) {
                    Ok(address) => {
                        own_by_address.entry(address).or_default().push(iface);
                    }
                    Err(_) => report.not_checked.push(format!(
                        "`iw` reported no readable address for {}",
                        iface.ifname
                    )),
                }
            }
            for (address, ifaces) in &own_by_address {
                if ifaces.len() > 1 {
                    report.findings.push(BssidFinding::OneAddressTwoInterfaces {
                        ifnames: ifaces.iter().map(|iface| iface.ifname.clone()).collect(),
                        address: *address,
                    });
                }
            }
            if !matches!(
                live.interfaces_read,
                InterfaceRead::NotReported | InterfaceRead::NoIw
            ) {
                report.own = Some(Own {
                    interfaces: own.len(),
                    addresses: own_by_address.len(),
                });
                if own.is_empty() && live.interfaces_read == InterfaceRead::Read {
                    report
                        .not_checked
                        .push("the device is running no AP interface".into());
                }
            }
        }
        // no live state, but the scan is still compared: the half that is
        // missing is said, so a scan alone never adds up to "ok"
        None if matches!(neighbours, Neighbours::NotRead(_)) => {}
        None => report.not_checked.push(OWN_NOT_READ.into()),
    }

    // 3. the neighbours — only with a scan that parsed. The ESS is what
    //    this device serves: its live SSIDs and the declared ones.
    let mut ess: BTreeSet<String> = declared.iter().filter_map(|ap| ap.ssid.clone()).collect();
    for ifaces in own_by_address.values() {
        for iface in ifaces {
            if !iface.ssid.is_empty() {
                ess.insert(iface.ssid.clone());
            }
        }
    }
    match neighbours {
        Neighbours::NotGiven => report.not_checked.push(NO_SCAN.into()),
        Neighbours::NotRead(why) | Neighbours::Unusable(why) => {
            report.not_checked.push(why.to_string());
        }
        Neighbours::Scan(scan) => {
            let mut in_ess = 0;
            let mut reported: BTreeSet<(MacAddress, Option<String>)> = BTreeSet::new();
            let mut unclear: BTreeSet<String> = BTreeSet::new();
            let mut neighbour_by_address: BTreeMap<MacAddress, Vec<(String, Option<u32>)>> =
                BTreeMap::new();
            for bss in &scan.bsses {
                if let Some(ifaces) = own_by_address.get(&bss.bssid) {
                    let known: Vec<&str> = ifaces
                        .iter()
                        .filter_map(|iface| (!iface.ssid.is_empty()).then_some(iface.ssid.as_str()))
                        .collect();
                    if known.is_empty() {
                        // nothing to tell this device from a neighbour on
                        // that address: not a finding, and not "fine"
                        unclear.extend(ifaces.iter().map(|iface| iface.ifname.clone()));
                    } else if !known.iter().any(|ssid| Some(*ssid) == bss.ssid.as_deref())
                        && reported.insert((bss.bssid, bss.ssid.clone()))
                    {
                        report.findings.push(BssidFinding::NeighbourSharesAddress {
                            ifnames: ifaces.iter().map(|iface| iface.ifname.clone()).collect(),
                            address: bss.bssid,
                            own_ssid: known.iter().map(|ssid| (*ssid).to_string()).collect(),
                            other_ssid: bss.ssid.clone(),
                            freq: bss.freq,
                        });
                    }
                } else if let Some(ssid) = bss.ssid.as_deref().filter(|ssid| ess.contains(*ssid)) {
                    in_ess += 1;
                    let beacons = neighbour_by_address.entry(bss.bssid).or_default();
                    if !beacons.iter().any(|(seen, _)| seen == ssid) {
                        beacons.push((ssid.to_string(), bss.freq));
                    }
                }
            }
            for ifname in unclear {
                report.not_checked.push(format!(
                    "the SSID of {ifname} was not read: a BSS on its address cannot be told \
                     from this device"
                ));
            }
            for (address, beacons) in neighbour_by_address {
                if beacons.len() > 1 {
                    report
                        .findings
                        .push(BssidFinding::OneAddressTwoSsids { address, beacons });
                }
            }
            report.scanned = Some(Scanned {
                bsses: scan.bsses.len(),
                in_ess,
            });
        }
    }
    report
}

impl BssidCheck {
    /// True when the profile declares an AP interface at all — the only
    /// case where there is anything to report.
    #[must_use]
    pub fn shown(&self) -> bool {
        self.declared > 0
    }

    /// Every comparison could be made and nothing was found. The only
    /// "fine" there is: a missing scan, an unreadable interface or an
    /// unusable file each keep it false.
    #[must_use]
    pub fn is_clear(&self) -> bool {
        self.findings.is_empty() && self.not_checked.is_empty()
    }

    /// The report for stdout: one `bssid:` line, then one indented line
    /// per finding and per reason the check is incomplete.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.shown() {
            return lines;
        }
        let own = self.own.map(|own| {
            format!(
                "the device runs {} AP interface(s) on {} address(es)",
                own.interfaces, own.addresses
            )
        });
        let scan = self.scanned.map(|scan| {
            format!(
                "; {} BSS(es) scanned, {} in this ESS, no address seen twice",
                scan.bsses, scan.in_ess
            )
        });
        if !self.findings.is_empty() {
            lines.push(format!("{LABEL}{} finding(s)", self.findings.len()));
            lines.extend(self.findings.iter().map(|finding| format!("  {finding}")));
            lines.extend(
                self.not_checked
                    .iter()
                    .map(|reason| format!("  not checked: {reason}")),
            );
        } else if !self.not_checked.is_empty() {
            let (first, rest) = self.not_checked.split_first().expect("non-empty");
            lines.push(format!("{LABEL}not checked — {first}"));
            if let Some(own) = own {
                lines.push(format!("  {own}"));
            }
            lines.extend(rest.iter().map(|reason| format!("  {reason}")));
        } else {
            lines.push(format!(
                "{LABEL}ok — {}{}",
                own.unwrap_or_default(),
                scan.unwrap_or_default()
            ));
        }
        lines
    }

    /// The findings as `WARNING:` lines for stderr: a finding is worth
    /// seeing even where only stderr is watched.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        self.findings
            .iter()
            .map(|finding| format!("WARNING: bssid: {finding}"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desired::{ProfileHeader, SCHEMA_VERSION, StateBlock, UciSection};

    // locally administered, and never a unit's address
    const A2: &str = "02:00:00:00:00:02";
    const A5: &str = "02:00:00:00:00:05";
    const OTHER: &str = "02:00:00:00:00:30";

    /// A declared wireless section: `(section, type or none, options)`.
    fn typed(section: &str, section_type: Option<&str>, options: &[(&str, &str)]) -> UciSection {
        UciSection {
            config: "wireless".into(),
            section: section.into(),
            section_type: section_type.map(str::to_string),
            options: options
                .iter()
                .map(|(key, value)| {
                    (
                        (*key).to_string(),
                        ProfileValue::Scalar((*value).to_string()),
                    )
                })
                .collect(),
        }
    }

    fn iface(section: &str, options: &[(&str, &str)]) -> UciSection {
        typed(section, Some(WIFI_IFACE), options)
    }

    fn a_profile(uci: Vec<UciSection>) -> DesiredProfile {
        DesiredProfile::resolve(
            ProfileHeader {
                schema_version: SCHEMA_VERSION.into(),
                id: "test".into(),
                ..ProfileHeader::default()
            },
            StateBlock {
                uci,
                ..StateBlock::default()
            },
            Vec::new(),
        )
        .expect("the profile resolves")
    }

    /// A collector interface block: `(ifname, kind, addr, ssid, 4addr)`.
    fn block(ifaces: &[(&str, &str, &str, &str, bool)]) -> String {
        let mut text = String::from("@if\n");
        for (ifname, kind, addr, ssid, four) in ifaces {
            text.push_str(&format!(
                "@if-name {ifname}\n@if-type {kind}\n@if-addr {addr}\n@if-ssid {ssid}\n@if-4addr \
                 {}\n",
                if *four { "on" } else { "off" }
            ));
        }
        text.push_str("@if-end read\n");
        text
    }

    fn live(text: &str) -> LiveState {
        let live = LiveState::parse(&format!("@conwrt begin\n{text}@conwrt end\n"));
        assert!(live.parse_errors.is_empty(), "{:?}", live.parse_errors);
        live
    }

    fn parsed(text: &str) -> Scan {
        Scan::parse(text).expect("the scan parses")
    }

    const AP2: (&str, &str, &str, &str, bool) = ("phy0-ap0", "AP", A2, "home-2", false);
    const AP5: (&str, &str, &str, &str, bool) = ("phy2-ap0", "AP", A5, "home-5", false);

    /// The incident: ONE address (A2) beaconing the 2.4 GHz SSID and the
    /// 5 GHz SSID on two bands — a main AP's 5 GHz address that is the
    /// repeater's 2.4 GHz one — plus a stranger and a hidden BSS.
    const INCIDENT: &str = "BSS 02:00:00:00:00:02(on phy2-ap0)\n\
                            \tfreq: 5180\n\
                            \trx bytes: 1234\n\
                            \tSSID: home-5\n\
                            \n\
                            BSS 02:00:00:00:00:02\n\
                            \tfreq: 2437\n\
                            \tSSID: home-2\n\
                            BSS 02:00:00:00:00:30(on phy0-ap0)\n\
                            \tfreq: 2462\n\
                            \tSSID: someone-else\n\
                            BSS 02:00:00:00:00:31(on phy2-ap0)\n\
                            \tfreq: 5200\n";

    /// A scan with nothing on any address of this device.
    const QUIET: &str = "BSS 02:00:00:00:00:30\n\
                         \tfreq: 2462\n\
                         \tSSID: someone-else\n";

    #[test]
    fn a_scan_parses_into_bss_records() {
        let scan = parsed(INCIDENT);
        // `(address, ssid, freq, on)` per BSS, in file order
        let expected = [
            (A2, Some("home-5"), Some(5180), Some("phy2-ap0")),
            (A2, Some("home-2"), Some(2437), None),
            (OTHER, Some("someone-else"), Some(2462), Some("phy0-ap0")),
            ("02:00:00:00:00:31", None, Some(5200), Some("phy2-ap0")),
        ];
        assert_eq!(scan.bsses.len(), expected.len());
        for (bss, (address, ssid, freq, on)) in scan.bsses.iter().zip(expected) {
            assert_eq!(bss.bssid.to_string(), address);
            assert_eq!(bss.ssid.as_deref(), ssid);
            assert_eq!(bss.freq, freq);
            assert_eq!(bss.on.as_deref(), on);
        }
        // the forms `iw` has printed: with and without the space, upper
        // case, dashes from a hand-edited file
        let forms = parsed(
            "BSS 02:00:00:00:00:05 (on phy0-ap0)\n\tSSID: x\nBSS \
                         02-00-00-00-00-02(on phy0-ap0)\nBSS 02:00:00:00:00:3A\n",
        );
        assert_eq!(forms.bsses.len(), 3);
        assert_eq!(forms.bsses[0].bssid, MacAddress::parse(A5).unwrap());
        assert_eq!(forms.bsses[1].bssid, MacAddress::parse(A2).unwrap());
        assert_eq!(forms.bsses[1].on.as_deref(), Some("phy0-ap0"));
        assert_eq!(forms.bsses[2].bssid.to_string(), "02:00:00:00:00:3a");
        assert_eq!(forms.bsses[2].on, None);
        // a header whose address is cut short is refused, not skipped
        let cut = Scan::parse("BSS 02:00:00:00:00\n\tSSID: x\n");
        assert_eq!(
            cut,
            Err(ScanError::UnreadableBss("BSS 02:00:00:00:00".into()))
        );
        // a `BSS` line that is no network leaves no network: refused too
        let none = Scan::parse("BSS not-an-address(on phy0-ap0)\n\tSSID: x\n");
        assert_eq!(none, Err(ScanError::NoBss));
    }

    #[test]
    fn element_dump_lines_that_begin_with_bss_are_not_networks() {
        // `iw`'s own binary carries these strings, three tabs in: under a
        // network of the scan, its element dump prints `BSS Load` and
        // `BSS Average Access Delay`. Taken for headers they would make
        // every scan of such a segment unusable — or worse.
        let scan = parsed(
            "BSS 02:00:00:00:00:30\n\
             \tfreq: 2437\n\
             \tcapability: ESS (0x0411)\n\
             \tInformation elements from Probe Response response [0411]:\n\
             \tBSS Load:\n\
             \t\t station count: 3\n\
             \t\t channel utilisation: 20/255\n\
             \t\t\tBSS Average Access Delay: 254 usec\n\
             \t\t\tBSS Available Admission Capacity: 0 usec\n\
             \tWMM:\t\t * param version 1\n\
             \t\t\t * BE: CW 15-1023, AIFSN 3\n\
             \tSSID: someone-else\n",
        );
        assert_eq!(scan.bsses.len(), 1, "{:?}", scan.bsses);
        assert_eq!(scan.bsses[0].bssid, MacAddress::parse(OTHER).unwrap());
        assert_eq!(scan.bsses[0].ssid.as_deref(), Some("someone-else"));
        assert_eq!(scan.bsses[0].freq, Some(2437));
    }

    #[test]
    fn a_file_that_is_not_a_scan_is_refused_never_read_as_no_neighbours() {
        // an empty result, iwinfo's format, a shell error: each has no
        // BSS line, and none of them means "there is nobody else here"
        for text in [
            "",
            "\n",
            "Scan completed:\nCell 01 - Address: 02:00:00:00:00:05\n",
            "command failed: Device or resource busy (-16)\n",
        ] {
            assert_eq!(Scan::parse(text), Err(ScanError::NoBss), "{text:?}");
        }
    }

    #[test]
    fn the_declared_half_works_offline() {
        let clean = a_profile(vec![
            iface("w2", &[("mode", "ap"), ("ssid", "home-2"), ("macaddr", A2)]),
            iface("w5", &[("mode", "ap"), ("ssid", "home-5"), ("macaddr", A5)]),
            iface("backhaul", &[("mode", "sta"), ("macaddr", A2)]),
        ]);
        // the sta carries A2 too and does not count: a station address
        // is not a BSSID
        let declared: Vec<(String, Option<MacAddress>)> = declared_aps(&clean, None)
            .iter()
            .map(|ap| (ap.target.clone(), ap.macaddr))
            .collect();
        assert_eq!(
            declared,
            vec![
                ("wireless.w2".into(), Some(MacAddress::parse(A2).unwrap())),
                ("wireless.w5".into(), Some(MacAddress::parse(A5).unwrap())),
            ]
        );

        let report = check(
            &clean,
            None,
            Neighbours::NotRead("offline render: nothing was read"),
        );
        assert!(report.shown());
        assert_eq!(
            report.lines(),
            vec!["bssid:      not checked — offline render: nothing was read".to_string()]
        );
        assert!(report.warnings().is_empty());

        // the same address on two AP interfaces is the collision, written
        // down; and a macaddr that is not one is not waved through
        let twice = a_profile(vec![
            iface("w2", &[("mode", "ap"), ("macaddr", "02:5g:00:00:00:02")]),
            iface("w5", &[("mode", "ap"), ("macaddr", A2)]),
            iface("w6", &[("mode", "ap"), ("macaddr", A2), ("ssid", "home-6")]),
            iface("mesh", &[("mode", "mesh"), ("macaddr", A2)]),
        ]);
        let report = check(&twice, None, Neighbours::NotGiven);
        assert_eq!(report.findings.len(), 2, "{:?}", report.findings);
        assert_eq!(
            report.findings[0],
            BssidFinding::UnreadableDeclared {
                target: "wireless.w2".into(),
                text: "02:5g:00:00:00:02".into()
            }
        );
        assert_eq!(
            report.findings[1].to_string(),
            "wireless.w5 and wireless.w6 declare the same macaddr 02:00:00:00:00:02 — two AP \
             interfaces on one address"
        );
        assert_eq!(
            report.lines(),
            vec![
                "bssid:      2 finding(s)".to_string(),
                format!("  {}", report.findings[0]),
                format!("  {}", report.findings[1]),
                // offline, the device's own addresses were not compared
                // either — said, not assumed
                format!("  not checked: {OWN_NOT_READ}"),
                format!("  not checked: {NO_SCAN}"),
            ]
        );
        assert_eq!(
            report.warnings(),
            vec![
                format!("WARNING: bssid: {}", report.findings[0]),
                format!("WARNING: bssid: {}", report.findings[1]),
            ]
        );
    }

    #[test]
    fn the_device_decides_what_is_an_ap_interface() {
        // OpenWrt runs a `wifi-iface` without `mode` as an AP, until the
        // device says otherwise; a section the profile matches by name
        // alone is one when the device types it so
        let sections = a_profile(vec![
            iface("w2", &[("ssid", "home-2")]),
            iface("w5", &[("ssid", "home-5")]),
            iface("backhaul", &[("mode", "sta")]),
            typed("radio0", Some("wifi-device"), &[("channel", "11")]),
        ]);
        let mut live = live("");
        for (name, section_type, mode) in [
            ("w2", "wifi-iface", "ap"),
            ("w5", "wifi-iface", "sta"),
            ("backhaul", "wifi-iface", "sta"),
            ("radio0", "wifi-device", ""),
        ] {
            let mut options = Vec::new();
            if !mode.is_empty() {
                options.push(("mode".to_string(), LiveValue::Scalar(mode.to_string())));
            }
            live.uci
                .entry("wireless".into())
                .or_default()
                .sections
                .push(LiveSection {
                    name: name.into(),
                    section_type: section_type.into(),
                    options,
                });
        }
        let declared = declared_aps(&sections, Some(&live));
        let targets: Vec<&str> = declared.iter().map(|ap| ap.target.as_str()).collect();
        assert_eq!(targets, vec!["wireless.w2"]);
        // offline the two undeclared modes count as APs (the default)
        assert_eq!(declared_aps(&sections, None).len(), 2);
        // a positional reference is an interface by its name
        let positional = a_profile(vec![typed("@wifi-iface[0]", None, &[("ssid", "home-2")])]);
        assert_eq!(declared_aps(&positional, None).len(), 1);
        assert_eq!(
            declared_aps(&positional, None)[0].target,
            "wireless.@wifi-iface[0]"
        );
        // a profile with no AP interface has nothing to report
        let plain = a_profile(vec![iface("backhaul", &[("mode", "sta")])]);
        assert!(!check(&plain, None, Neighbours::NotGiven).shown());
        assert!(check(&plain, None, Neighbours::NotGiven).lines().is_empty());
    }

    #[test]
    fn without_a_scan_the_line_never_says_ok() {
        let profile = a_profile(vec![
            iface("w2", &[("ssid", "home-2")]),
            iface("w5", &[("ssid", "home-5")]),
        ]);
        let live = live(&block(&[AP2, AP5]));
        let report = check(&profile, Some(&live), Neighbours::NotGiven);
        assert!(!report.is_clear());
        assert_eq!(
            report.lines(),
            vec![
                format!("bssid:      not checked — {NO_SCAN}"),
                "  the device runs 2 AP interface(s) on 2 address(es)".to_string()
            ]
        );
    }

    #[test]
    fn a_scan_alone_never_adds_up_to_ok() {
        // no live state (nothing was read from the device): the scan is
        // still compared, and the missing half is said — "ok" needs both
        let profile = a_profile(vec![
            iface("w2", &[("ssid", "home-2")]),
            iface("w5", &[("ssid", "home-5")]),
        ]);
        let quiet = parsed(QUIET);
        let report = check(&profile, None, Neighbours::Scan(&quiet));
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert!(!report.is_clear());
        assert_eq!(report.not_checked, vec![OWN_NOT_READ.to_string()]);
        assert!(
            report.lines()[0].starts_with("bssid:      not checked — "),
            "{:?}",
            report.lines()
        );
        // the incident is still visible from a unit that was not read
        let incident = parsed(INCIDENT);
        let report = check(&profile, None, Neighbours::Scan(&incident));
        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(matches!(
            report.findings[0],
            BssidFinding::OneAddressTwoSsids { .. }
        ));
        assert_eq!(report.not_checked, vec![OWN_NOT_READ.to_string()]);
        // with no scan either, both halves are named
        let report = check(&profile, None, Neighbours::NotGiven);
        assert_eq!(
            report.not_checked,
            vec![OWN_NOT_READ.to_string(), NO_SCAN.to_string()]
        );
        // and a verb that reads nothing says so once
        let report = check(
            &profile,
            None,
            Neighbours::NotRead("offline: nothing was read"),
        );
        assert_eq!(
            report.not_checked,
            vec!["offline: nothing was read".to_string()]
        );
    }

    #[test]
    fn the_incident_from_either_side() {
        let profile = a_profile(vec![
            iface("w2", &[("ssid", "home-2")]),
            iface("w5", &[("ssid", "home-5")]),
        ]);
        let scan = parsed(INCIDENT);
        // from the repeater: its own 2.4 GHz interface's address is
        // beaconed under the 5 GHz SSID, on the 5 GHz band
        let repeater = live(&block(&[("phy0-ap0", "AP", A2, "home-2", false)]));
        let report = check(&profile, Some(&repeater), Neighbours::Scan(&scan));
        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert_eq!(
            report.findings[0].to_string(),
            "02:00:00:00:00:02 is the address of phy0-ap0 (SSID \"home-2\") and a neighbour \
             beacons it too — SSID \"home-5\" at 5180 MHz"
        );
        assert!(report.not_checked.is_empty(), "{:?}", report.not_checked);
        // from the main AP: the address is its 5 GHz one, seen under the
        // 2.4 GHz SSID
        let main = live(&block(&[("phy2-ap0", "AP", A2, "home-5", false)]));
        let report = check(&profile, Some(&main), Neighbours::Scan(&scan));
        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(
            report.findings[0]
                .to_string()
                .ends_with("a neighbour beacons it too — SSID \"home-2\" at 2437 MHz")
        );
        // from a third unit of the ESS: one neighbour address, two SSIDs
        let third = live(&block(&[(
            "phy9-ap0",
            "AP",
            "02:00:00:00:00:09",
            "home-2",
            false,
        )]));
        let report = check(&profile, Some(&third), Neighbours::Scan(&scan));
        assert_eq!(
            report.findings,
            vec![BssidFinding::OneAddressTwoSsids {
                address: MacAddress::parse(A2).unwrap(),
                beacons: vec![("home-5".into(), Some(5180)), ("home-2".into(), Some(2437))]
            }]
        );
        assert_eq!(
            report.findings[0].to_string(),
            "one neighbour address 02:00:00:00:00:02 beacons 2 SSIDs of this ESS — \"home-5\" at \
             5180 MHz, \"home-2\" at 2437 MHz"
        );
    }

    #[test]
    fn a_clear_scan_is_the_only_ok() {
        let profile = a_profile(vec![
            iface("w2", &[("ssid", "home-2")]),
            iface("w5", &[("ssid", "home-5")]),
        ]);
        let live = live(&block(&[AP2, AP5]));
        // this device's own two BSSes, under their own SSIDs, plus the
        // main AP's two and a stranger
        let scan = parsed(
            "BSS 02:00:00:00:00:02(on phy2-ap0)\n\
             \tfreq: 2437\n\
             \tSSID: home-2\n\
             BSS 02:00:00:00:00:05(on phy0-ap0)\n\
             \tfreq: 5180\n\
             \tSSID: home-5\n\
             BSS 02:00:00:00:00:20(on phy0-ap0)\n\
             \tfreq: 2412\n\
             \tSSID: home-2\n\
             BSS 02:00:00:00:00:21(on phy2-ap0)\n\
             \tfreq: 5220\n\
             \tSSID: home-5\n\
             BSS 02:00:00:00:00:30(on phy0-ap0)\n\
             \tfreq: 2462\n\
             \tSSID: someone-else\n",
        );
        let report = check(&profile, Some(&live), Neighbours::Scan(&scan));
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert!(report.not_checked.is_empty(), "{:?}", report.not_checked);
        assert!(report.is_clear());
        assert_eq!(
            report.lines(),
            vec![
                "bssid:      ok — the device runs 2 AP interface(s) on 2 address(es); 5 BSS(es) \
                 scanned, 2 in this ESS, no address seen twice"
                    .to_string()
            ]
        );
        assert!(report.warnings().is_empty());
    }

    #[test]
    fn two_interfaces_of_one_device_on_one_address() {
        let profile = a_profile(vec![
            iface("w2", &[("ssid", "home-2")]),
            iface("w5", &[("ssid", "home-5")]),
        ]);
        let live = live(&block(&[AP2, ("phy2-ap0", "AP", A2, "home-5", false)]));
        let report = check(&profile, Some(&live), Neighbours::NotGiven);
        assert_eq!(
            report.findings,
            vec![BssidFinding::OneAddressTwoInterfaces {
                ifnames: vec!["phy0-ap0".into(), "phy2-ap0".into()],
                address: MacAddress::parse(A2).unwrap(),
            }]
        );
        assert_eq!(
            report.lines(),
            vec![
                "bssid:      1 finding(s)".to_string(),
                "  phy0-ap0 and phy2-ap0 beacon the same address 02:00:00:00:00:02".to_string(),
                format!("  not checked: {NO_SCAN}"),
            ]
        );
    }

    #[test]
    fn what_was_not_read_is_said_not_assumed() {
        let profile = a_profile(vec![iface("w2", &[("ssid", "home-2")])]);
        let scan = parsed(QUIET);

        // no interface block at all (a collector before it, a fixture)
        let none = live("");
        let report = check(&profile, Some(&none), Neighbours::Scan(&scan));
        assert_eq!(report.own, None);
        assert_eq!(report.not_checked, vec![OWN_NOT_REPORTED.to_string()]);

        // iw is not installed
        let no_iw = live("@if\n@if-end no-iw\n");
        let report = check(&profile, Some(&no_iw), Neighbours::Scan(&scan));
        assert_eq!(report.not_checked, vec![OWN_NO_IW.to_string()]);
        assert_eq!(report.own, None);

        // one interface's info failed: what was read is compared, and the
        // miss is named
        let partial = live(&format!(
            "{}@if-failed phy1-ap0\n@if-end read\n",
            block_without_end(&[AP2])
        ));
        let report = check(&profile, Some(&partial), Neighbours::Scan(&scan));
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert_eq!(
            report.not_checked,
            vec![
                "the device's own interfaces were not read completely (iw dev phy1-ap0 info \
                  failed)"
                    .to_string()
            ]
        );
        assert_eq!(
            report.own,
            Some(Own {
                interfaces: 1,
                addresses: 1
            })
        );

        // the device runs no AP interface at all: nothing was compared
        let idle = live(&block(&[("phy0-sta0", "managed", A2, "home-2", false)]));
        let report = check(&profile, Some(&idle), Neighbours::Scan(&scan));
        assert_eq!(
            report.not_checked,
            vec!["the device is running no AP interface".to_string()]
        );

        // an own interface whose SSID was not read, and a BSS on its
        // address: this device cannot be told from a neighbour — neither
        // fine nor a finding
        let mute = live(&block(&[("phy0-ap0", "AP", A2, "", false)]));
        let on_our_address = parsed("BSS 02:00:00:00:00:02\n\tfreq: 2437\n\tSSID: home-2\n");
        let report = check(&profile, Some(&mute), Neighbours::Scan(&on_our_address));
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert_eq!(
            report.not_checked,
            vec![
                "the SSID of phy0-ap0 was not read: a BSS on its address cannot be told from \
                  this device"
                    .to_string()
            ]
        );
        // the same interface against a scan with nothing on its address:
        // nothing to tell, so nothing to say
        assert!(check(&profile, Some(&mute), Neighbours::Scan(&scan)).is_clear());
    }

    fn block_without_end(ifaces: &[(&str, &str, &str, &str, bool)]) -> String {
        block(ifaces)
            .strip_suffix("@if-end read\n")
            .expect("ends with the end marker")
            .to_string()
    }

    #[test]
    fn a_wds_station_side_and_a_station_are_not_beacons() {
        // `4addr: on` is the station side of a WDS AP: it carries the
        // remote station's address, which is no BSSID — even where that
        // is another unit's AP address, it is no collision
        let profile = a_profile(vec![iface("backhaul", &[("ssid", "home-backhaul")])]);
        let live = live(&block(&[
            ("phy1-ap0", "AP", OTHER, "home-backhaul", false),
            ("phy1-ap0.sta0", "AP", A2, "home-backhaul", true),
            ("phy1-sta0", "managed", A5, "", false),
        ]));
        let scan = parsed("BSS 02:00:00:00:00:02(on phy0-ap0)\n\tSSID: home-2\n");
        let report = check(&profile, Some(&live), Neighbours::Scan(&scan));
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert!(report.not_checked.is_empty(), "{:?}", report.not_checked);
        assert_eq!(
            report.own,
            Some(Own {
                interfaces: 1,
                addresses: 1
            })
        );
    }

    #[test]
    fn a_neighbour_is_only_in_play_for_this_ess() {
        // one address beaconing two SSIDs nobody here serves is somebody
        // else's network, and a hidden BSS next to ours is not a finding
        let profile = a_profile(vec![iface("w2", &[("ssid", "home-2")])]);
        let live = live(&block(&[AP2]));
        let scan = parsed(
            "BSS 02:00:00:00:00:31\n\
             \tfreq: 2412\n\
             \tSSID: cafe\n\
             BSS 02:00:00:00:00:31\n\
             \tfreq: 2437\n\
             \tSSID: cafe-guest\n\
             BSS 02:00:00:00:00:30\n\
             \tfreq: 2462\n",
        );
        let report = check(&profile, Some(&live), Neighbours::Scan(&scan));
        assert!(report.is_clear(), "{:?}", report);
        assert_eq!(
            report.scanned,
            Some(Scanned {
                bsses: 3,
                in_ess: 0
            })
        );
        // one address, the same SSID twice (seen on two radios): one BSS
        let twice = parsed(
            "BSS 02:00:00:00:00:20\n\tSSID: home-2\nBSS 02:00:00:00:00:20\n\tSSID: home-2\n",
        );
        assert!(check(&profile, Some(&live), Neighbours::Scan(&twice)).is_clear());
        // our own address under a hidden SSID IS a neighbour on it
        let hidden = parsed("BSS 02:00:00:00:00:02\n\tfreq: 2437\n");
        let report = check(&profile, Some(&live), Neighbours::Scan(&hidden));
        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(
            report.findings[0]
                .to_string()
                .ends_with("a neighbour beacons it too — a hidden SSID at 2437 MHz")
        );
    }

    #[test]
    fn an_unusable_scan_file_is_not_no_neighbours() {
        let profile = a_profile(vec![iface("w2", &[("ssid", "home-2")])]);
        let live = live(&block(&[AP2]));
        let report = check(
            &profile,
            Some(&live),
            Neighbours::Unusable("--neighbors scan.txt cannot be used: no BSS line in it"),
        );
        assert!(report.findings.is_empty());
        assert!(!report.is_clear());
        assert_eq!(
            report.lines(),
            vec![
                "bssid:      not checked — --neighbors scan.txt cannot be used: no BSS line in \
                 it"
                .to_string(),
                "  the device runs 1 AP interface(s) on 1 address(es)".to_string()
            ]
        );
        // a finding and a gap are both shown: the finding first
        let twice = a_profile(vec![
            iface("w2", &[("ssid", "home-2"), ("macaddr", A2)]),
            iface("w5", &[("ssid", "home-5"), ("macaddr", A2)]),
        ]);
        let report = check(
            &twice,
            Some(&live),
            Neighbours::Unusable("the scan cannot be read"),
        );
        assert_eq!(
            report.lines(),
            vec![
                "bssid:      1 finding(s)".to_string(),
                "  wireless.w2 and wireless.w5 declare the same macaddr 02:00:00:00:00:02 — two \
                 AP interfaces on one address"
                    .to_string(),
                "  not checked: the scan cannot be read".to_string(),
            ]
        );
    }

    #[test]
    fn every_finding_line_names_what_it_is_about() {
        let mac = MacAddress::parse;
        let cases = [
            (
                BssidFinding::NeighbourSharesAddress {
                    ifnames: vec!["phy0-ap0".into(), "phy2-ap0".into()],
                    address: mac(A2).unwrap(),
                    own_ssid: vec!["home-2".into()],
                    other_ssid: None,
                    freq: None,
                },
                "02:00:00:00:00:02 is the address of phy0-ap0 and phy2-ap0 (SSID \"home-2\") and \
                 a neighbour beacons it too — a hidden SSID",
            ),
            (
                BssidFinding::UnreadableDeclared {
                    target: "wireless.w2".into(),
                    text: "02:5g:00:00:00:02".into(),
                },
                "wireless.w2 declares a macaddr that is not an address: \"02:5g:00:00:00:02\"",
            ),
            (
                BssidFinding::OneAddressTwoSsids {
                    address: mac(OTHER).unwrap(),
                    beacons: vec![("a".into(), None), ("b".into(), None)],
                },
                "one neighbour address 02:00:00:00:00:30 beacons 2 SSIDs of this ESS — \"a\", \
                 \"b\"",
            ),
        ];
        for (finding, text) in cases {
            assert_eq!(finding.to_string(), text);
        }
    }
}
