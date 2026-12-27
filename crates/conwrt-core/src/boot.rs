//! The firmware and boot layer's state: six names, classified from read-only
//! evidence (ADR-0018, "The model").
//!
//! A router's state has two layers: what it is configured to do, and what it
//! boots. This module is the second. Its names are `stock`, `fresh` (OpenWrt
//! from a pinned image), `initramfs`, `bootloader`, `wedged` and `dark`. The
//! config layer exists only on a unit that runs OpenWrt, so a caller asks
//! this one first.
//!
//! Evidence in, state out: a pure function over what a read-only pass
//! gathered ([`BootEvidence`]), provider-independent, like `state.rs`. Every
//! field of the evidence is `None` when it was not read, and a fact that was
//! not read is never guessed: a state is named only when the evidence names
//! it, two facts that name two states are a contradiction, and anything else
//! is "not read", with the missing read named.
//!
//! The verdict ([`boot_verdict`]) answers "is this unit in state X" in the
//! four names of ADR-0018: `declared` (read, and it is X), `differs` (read,
//! and it is another of the six, or not the pinned release), `refused` (not
//! compared, for a reason the report names) and `unknown` (not read).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::fingerprint::OpenwrtRelease;

/// The firmware and boot layer's six names (ADR-0018).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BootState {
    /// Vendor firmware.
    Stock,
    /// OpenWrt, installed from a pinned image.
    Fresh,
    /// OpenWrt running from RAM; nothing is installed.
    Initramfs,
    /// No operating system: the unit sits in its bootloader or a recovery
    /// server answered.
    Bootloader,
    /// Alive at L2/L3, but no management door answers — the doors read,
    /// and silent. A door that was not read never names it.
    Wedged,
    /// Powered, and zero frames ever.
    Dark,
}

impl BootState {
    /// Every name, in the order of ADR-0018.
    pub const ALL: [BootState; 6] = [
        BootState::Stock,
        BootState::Fresh,
        BootState::Initramfs,
        BootState::Bootloader,
        BootState::Wedged,
        BootState::Dark,
    ];

    /// The name as the model tables and the report spell it.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            BootState::Stock => "stock",
            BootState::Fresh => "fresh",
            BootState::Initramfs => "initramfs",
            BootState::Bootloader => "bootloader",
            BootState::Wedged => "wedged",
            BootState::Dark => "dark",
        }
    }

    /// The name back from its spelling; `None` for anything else, `any`
    /// included (that is a transition's wildcard, not a state).
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.as_str() == name)
    }
}

impl fmt::Display for BootState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a read-only pass gathered about what a unit boots. Providers fill
/// this in; the classifier never performs I/O. Every field is `None` when
/// the fact was not read — and a `None` is honoured: it is never filled in
/// from another field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootEvidence {
    /// Power is known to be on (a PoE draw, a link the switch reports up) —
    /// the fact that separates `dark` from a unit that is off, which has no
    /// name here. `Some(false)`: the unit is off.
    pub power_on: Option<bool>,
    /// Whether any frame was observed from the unit over the observation
    /// window.
    pub frames_seen: Option<bool>,
    /// ICMP echo was answered.
    pub ping: Option<bool>,
    /// An SSH server answered with a banner.
    pub ssh_banner: Option<bool>,
    /// An HTTP server answered on the management address (anything).
    pub http_answered: Option<bool>,
    /// HTTP answered with a vendor user interface.
    pub vendor_ui: Option<bool>,
    /// Vendor firmware was positively identified another way (a vendor
    /// banner, a stock credential accepted). A shell that is merely not
    /// OpenWrt is not this: a rescue shell is not vendor firmware either.
    pub vendor_firmware: Option<bool>,
    /// A session authenticated: a shell answered our credentials.
    pub authenticated: Option<bool>,
    /// A session was refused by a unit that answers (auth-dead).
    pub auth_refused: Option<bool>,
    /// A bootloader recovery server answered (HTTP with recovery
    /// fingerprints).
    pub recovery_http: Option<bool>,
    /// The serial console sits at a bootloader prompt.
    pub console_at_bootloader: Option<bool>,
    /// `/etc/openwrt_release`, when it was read and parsed.
    pub release: Option<OpenwrtRelease>,
    /// Whether the release file was read at all (`Some(true)` with
    /// [`Self::release`] `None`: it is there and says something else, or is
    /// not parseable).
    pub release_file_read: Option<bool>,
    /// Whether the root filesystem runs from RAM (`true`: an initramfs, no
    /// overlay mounted) or from flash (`false`). The fact that tells `fresh`
    /// from `initramfs`.
    pub root_on_ram: Option<bool>,
}

/// What the evidence says the unit is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Classification {
    /// The evidence names one of the six.
    Named(BootState),
    /// Two facts name two states. Never resolved by preference: the report
    /// refuses.
    Contradictory(BootState, BootState),
    /// Not read, or not read enough to name a state: what is missing.
    NotRead(&'static str),
}

/// Classify the unit from the evidence. Pure; a fact that was not read is
/// never guessed.
#[must_use]
pub fn classify(evidence: &BootEvidence) -> Classification {
    if evidence.power_on == Some(false) {
        return Classification::NotRead(
            "the unit is off: the firmware and boot layer is read from a running unit; power it and read again",
        );
    }

    // the facts that name a state, each state at most once
    let mut named: Vec<BootState> = Vec::new();
    if evidence.console_at_bootloader == Some(true) || evidence.recovery_http == Some(true) {
        named.push(BootState::Bootloader);
    }
    let openwrt = evidence
        .release
        .as_ref()
        .is_some_and(OpenwrtRelease::is_openwrt);
    // the vendor's firmware, positively: its user interface, or another
    // identification. A shell that is merely not OpenWrt names nothing — a
    // rescue shell is not vendor firmware either (that case is a NotRead)
    let stock = evidence.vendor_ui == Some(true) || evidence.vendor_firmware == Some(true);
    if stock {
        named.push(BootState::Stock);
    }
    // a unit that answers and whose management doors do not. Auth refused,
    // or a banner and no session, is read as it is. ICMP alone says wedged
    // only when both management doors were READ and were silent: a door
    // that was not read is not a silent one, so with a door unread the ICMP
    // fact names nothing (what_is_missing says which read is owed)
    let wedged = evidence.auth_refused == Some(true)
        || (evidence.ssh_banner == Some(true) && evidence.authenticated == Some(false));
    if wedged
        || (evidence.ping == Some(true)
            && evidence.ssh_banner == Some(false)
            && evidence.http_answered == Some(false))
    {
        named.push(BootState::Wedged);
    }
    // powered, and not one frame in the window
    if evidence.power_on == Some(true) && evidence.frames_seen == Some(false) {
        named.push(BootState::Dark);
    }
    if openwrt {
        named.push(BootState::Fresh);
    }

    let Some(first) = named.first().copied() else {
        return Classification::NotRead(what_is_missing(evidence));
    };
    if named.len() > 1 {
        return Classification::Contradictory(first, named[1]);
    }
    // OpenWrt is running: from RAM or from flash decides between two names
    if first == BootState::Fresh {
        return match evidence.root_on_ram {
            Some(true) => Classification::Named(BootState::Initramfs),
            Some(false) => Classification::Named(BootState::Fresh),
            None => Classification::NotRead(
                "whether OpenWrt runs from RAM (an initramfs) or from flash: the root filesystem \
                 was not read",
            ),
        };
    }
    Classification::Named(first)
}

/// Why no state is named: nothing was read at all, a shell answered that
/// is not OpenWrt and nothing says whose it is, or what was read says
/// nothing any of the six names is made of.
fn what_is_missing(evidence: &BootEvidence) -> &'static str {
    // a shell that is not OpenWrt is not thereby the vendor's firmware: a
    // rescue shell answers the same way
    let openwrt = evidence
        .release
        .as_ref()
        .is_some_and(OpenwrtRelease::is_openwrt);
    if evidence.authenticated == Some(true) && evidence.release_file_read == Some(true) && !openwrt
    {
        return "a shell answered and its release file is not OpenWrt's; whether it is the \
                vendor's firmware was not read";
    }
    // ICMP answered and a management door was not read: the unit is alive,
    // and whether it is wedged is exactly what the unread door would say
    if evidence.ping == Some(true)
        && (evidence.ssh_banner.is_none() || evidence.http_answered.is_none())
    {
        return "a unit answers ICMP and a management door was not read: whether it is wedged \
                is not known";
    }
    let read = [
        evidence.power_on,
        evidence.frames_seen,
        evidence.ping,
        evidence.ssh_banner,
        evidence.http_answered,
        evidence.vendor_ui,
        evidence.vendor_firmware,
        evidence.authenticated,
        evidence.auth_refused,
        evidence.recovery_http,
        evidence.console_at_bootloader,
        evidence.release_file_read,
        evidence.root_on_ram,
    ]
    .iter()
    .any(Option::is_some)
        || evidence.release.is_some();
    if read {
        "the reads name no state: no bootloader, no OpenWrt release, no vendor firmware, no \
         refused auth and no silent powered unit was observed"
    } else {
        "nothing was read from the unit"
    }
}

/// What a caller declares the firmware and boot layer to be: one of the six,
/// and optionally the release a pinned image carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredBoot {
    /// The declared state.
    pub state: BootState,
    /// The release the declared image is pinned to, when it is: then a unit
    /// in the declared state but on another release `differs`.
    pub release: Option<String>,
}

/// The verdict `declared` (ADR-0018).
pub const DECLARED: &str = "declared";
/// The verdict `differs` (ADR-0018).
pub const DIFFERS: &str = "differs";
/// The verdict `refused` (ADR-0018).
pub const REFUSED: &str = "refused";
/// The verdict `unknown` (ADR-0018).
pub const UNKNOWN: &str = "unknown";

/// One layer's answer to "is this unit in state X", in the four names of
/// ADR-0018.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerVerdict {
    /// `declared`, `differs`, `refused` or `unknown`.
    pub verdict: &'static str,
    /// The state that was read, when the evidence named one — also when the
    /// verdict is `unknown` for a release that was not read.
    pub observed: Option<BootState>,
    /// What differs, or why the layer was not compared (`refused`) or not
    /// read (`unknown`); `None` for `declared`.
    pub reason: Option<String>,
}

/// "Is this unit in the declared firmware and boot state?" — the four
/// answers of ADR-0018, from read-only evidence.
///
/// - `declared`: read, it is the declared state, and — when a release is
///   pinned — it runs that release.
/// - `differs`: read, and it is another of the six, or not the pinned
///   release; the observed state is named.
/// - `refused`: not compared, for a reason the report names: two facts name
///   two states.
/// - `unknown`: not read, or not read enough; the missing read is named.
#[must_use]
pub fn boot_verdict(declared: &DeclaredBoot, evidence: &BootEvidence) -> LayerVerdict {
    let observed = match classify(evidence) {
        Classification::NotRead(what) => {
            return LayerVerdict {
                verdict: UNKNOWN,
                observed: None,
                reason: Some(format!("not read: {what}")),
            };
        }
        Classification::Contradictory(first, second) => {
            return LayerVerdict {
                verdict: REFUSED,
                observed: None,
                reason: Some(format!(
                    "the evidence names both {first} and {second}: not compared"
                )),
            };
        }
        Classification::Named(observed) => observed,
    };
    if observed != declared.state {
        return LayerVerdict {
            verdict: DIFFERS,
            observed: Some(observed),
            reason: Some(format!(
                "declared {}; the unit reads {observed}",
                declared.state
            )),
        };
    }
    // the state is the declared one; a pinned release is a declared value too
    if let Some(pin) = declared.release.as_deref().filter(|pin| !pin.is_empty()) {
        let live = evidence
            .release
            .as_ref()
            .and_then(|release| release.release.as_deref())
            .filter(|live| !live.is_empty());
        if live != Some(pin) {
            return match live {
                Some(live) => LayerVerdict {
                    verdict: DIFFERS,
                    observed: Some(observed),
                    reason: Some(format!(
                        "declared {} from release {pin}; the unit runs {live}",
                        declared.state
                    )),
                },
                None => LayerVerdict {
                    verdict: UNKNOWN,
                    observed: Some(observed),
                    reason: Some(format!(
                        "declared {} from release {pin}; the running release was not read",
                        declared.state
                    )),
                },
            };
        }
    }
    LayerVerdict {
        verdict: DECLARED,
        observed: Some(observed),
        reason: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Evidence with every field read as "not so", so a test sets the one
    /// fact it is about.
    fn quiet() -> BootEvidence {
        BootEvidence {
            power_on: Some(true),
            frames_seen: Some(true),
            ping: Some(false),
            ssh_banner: Some(false),
            http_answered: Some(false),
            vendor_ui: Some(false),
            vendor_firmware: Some(false),
            authenticated: Some(false),
            auth_refused: Some(false),
            recovery_http: Some(false),
            console_at_bootloader: Some(false),
            release: None,
            release_file_read: Some(false),
            root_on_ram: None,
        }
    }

    fn openwrt(release: &str) -> Option<OpenwrtRelease> {
        Some(OpenwrtRelease {
            id: Some("OpenWrt".into()),
            release: Some(release.into()),
            ..OpenwrtRelease::default()
        })
    }

    fn declared(state: BootState) -> DeclaredBoot {
        DeclaredBoot {
            state,
            release: None,
        }
    }

    // ---- the names -------------------------------------------------------

    #[test]
    fn the_six_names_round_trip_and_any_is_not_one_of_them() {
        let spelled: Vec<&str> = BootState::ALL.iter().map(BootState::as_str).collect();
        assert_eq!(
            spelled,
            [
                "stock",
                "fresh",
                "initramfs",
                "bootloader",
                "wedged",
                "dark"
            ]
        );
        for name in spelled {
            assert_eq!(
                BootState::parse(name).map(|state| state.as_str()),
                Some(name)
            );
            assert_eq!(format!("{}", BootState::parse(name).expect("a name")), name);
        }
        for not_a_state in ["any", "off", "safe-base", "", "Fresh"] {
            assert_eq!(BootState::parse(not_a_state), None, "{not_a_state}");
        }
    }

    // ---- each state, from the evidence that names it ----------------------

    /// One case: the state it names, and the facts that name it.
    type Case = (BootState, fn(&mut BootEvidence));

    #[test]
    fn each_of_the_six_is_named_by_its_own_evidence() {
        // the state a case names, and the facts that name it
        let cases: &[Case] = &[
            (BootState::Stock, |e| e.vendor_firmware = Some(true)),
            (BootState::Stock, |e| e.vendor_ui = Some(true)),
            (BootState::Fresh, |e| {
                e.release = openwrt("25.12.7");
                e.authenticated = Some(true);
                e.root_on_ram = Some(false);
            }),
            (BootState::Initramfs, |e| {
                e.release = openwrt("25.12.7");
                e.authenticated = Some(true);
                e.root_on_ram = Some(true);
            }),
            (BootState::Bootloader, |e| {
                e.console_at_bootloader = Some(true)
            }),
            (BootState::Bootloader, |e| {
                e.http_answered = Some(true);
                e.recovery_http = Some(true);
            }),
            (BootState::Wedged, |e| {
                e.ssh_banner = Some(true);
                e.authenticated = Some(false);
                e.auth_refused = Some(true);
            }),
            (BootState::Wedged, |e| e.ping = Some(true)),
            (BootState::Dark, |e| e.frames_seen = Some(false)),
        ];
        for (state, set) in cases {
            let mut evidence = quiet();
            set(&mut evidence);
            assert_eq!(
                classify(&evidence),
                Classification::Named(*state),
                "{evidence:?}"
            );
        }
    }

    #[test]
    fn a_shell_that_is_not_openwrt_is_not_thereby_the_vendor_s_firmware() {
        // the file was read and names a vendor distribution, a shell read
        // it — and a rescue shell answers the same way: nothing is named,
        // and the missing read is named instead
        let mut vendor = quiet();
        vendor.release = Some(OpenwrtRelease {
            id: Some("EdgeOS".into()),
            ..OpenwrtRelease::default()
        });
        vendor.authenticated = Some(true);
        vendor.release_file_read = Some(true);
        assert_eq!(
            classify(&vendor),
            Classification::NotRead(
                "a shell answered and its release file is not OpenWrt's; whether it is the \
                 vendor's firmware was not read"
            )
        );
        // the vendor identified, another way: stock
        vendor.vendor_firmware = Some(true);
        assert_eq!(classify(&vendor), Classification::Named(BootState::Stock));
        // LEDE counts as OpenWrt
        let mut lede = quiet();
        lede.release = Some(OpenwrtRelease {
            id: Some("LEDE".into()),
            ..OpenwrtRelease::default()
        });
        lede.root_on_ram = Some(false);
        assert_eq!(classify(&lede), Classification::Named(BootState::Fresh));
    }

    // ---- what is not read is not guessed ----------------------------------

    #[test]
    fn openwrt_running_is_not_split_into_fresh_or_initramfs_without_the_root_read() {
        let mut evidence = quiet();
        evidence.release = openwrt("25.12.7");
        evidence.authenticated = Some(true);
        assert_eq!(
            classify(&evidence),
            Classification::NotRead(
                "whether OpenWrt runs from RAM (an initramfs) or from flash: the root \
                 filesystem was not read"
            )
        );
        evidence.root_on_ram = Some(false);
        assert_eq!(classify(&evidence), Classification::Named(BootState::Fresh));
    }

    #[test]
    fn nothing_read_is_not_read_and_says_so() {
        assert_eq!(
            classify(&BootEvidence::default()),
            Classification::NotRead("nothing was read from the unit")
        );
        // something was read, and none of it is what a name is made of
        let mut partial = quiet();
        partial.frames_seen = Some(true);
        partial.ping = Some(false);
        assert_eq!(
            classify(&partial),
            Classification::NotRead(
                "the reads name no state: no bootloader, no OpenWrt release, no vendor \
                 firmware, no refused auth and no silent powered unit was observed"
            )
        );
    }

    #[test]
    fn a_unit_that_is_off_is_not_read_not_dark() {
        // `dark` is powered and silent; off has no name among the six
        let mut off = quiet();
        off.power_on = Some(false);
        off.frames_seen = Some(false);
        assert_eq!(
            classify(&off),
            Classification::NotRead(
                "the unit is off: the firmware and boot layer is read from a running unit; \
                 power it and read again"
            )
        );
    }

    #[test]
    fn a_none_is_never_filled_in_from_another_field() {
        // frames not observed is not "no frames": power alone names nothing
        let mut unknown_frames = quiet();
        unknown_frames.frames_seen = None;
        assert!(matches!(
            classify(&unknown_frames),
            Classification::NotRead(_)
        ));
    }

    #[test]
    fn wedged_is_named_only_from_doors_that_were_read_and_silent() {
        // ICMP answered and both management doors read silent: wedged
        let mut read = quiet();
        read.ping = Some(true);
        assert_eq!(classify(&read), Classification::Named(BootState::Wedged));
        // a door not read is not a silent one: unknown, naming the read
        for unread in ["ssh_banner", "http_answered", "both"] {
            let mut evidence = quiet();
            evidence.ping = Some(true);
            match unread {
                "ssh_banner" => evidence.ssh_banner = None,
                "http_answered" => evidence.http_answered = None,
                _ => {
                    evidence.ssh_banner = None;
                    evidence.http_answered = None;
                }
            }
            assert_eq!(
                classify(&evidence),
                Classification::NotRead(
                    "a unit answers ICMP and a management door was not read: whether it is \
                     wedged is not known"
                ),
                "{unread}: {evidence:?}"
            );
        }
        // a door that answered is not wedged either: the reads name no state
        let mut answering = quiet();
        answering.ping = Some(true);
        answering.http_answered = Some(true);
        assert_eq!(
            classify(&answering),
            Classification::NotRead(
                "the reads name no state: no bootloader, no OpenWrt release, no vendor \
                 firmware, no refused auth and no silent powered unit was observed"
            )
        );
        // auth refused by a unit that answers is wedged, whatever ICMP says
        let mut refused = quiet();
        refused.ping = Some(true);
        refused.ssh_banner = None;
        refused.auth_refused = Some(true);
        assert_eq!(classify(&refused), Classification::Named(BootState::Wedged));
    }

    // ---- contradictions are refused, never resolved by preference ----------

    #[test]
    fn two_facts_naming_two_states_are_a_contradiction() {
        let mut both = quiet();
        both.release = openwrt("25.12.7");
        both.root_on_ram = Some(false);
        both.console_at_bootloader = Some(true);
        assert_eq!(
            classify(&both),
            Classification::Contradictory(BootState::Bootloader, BootState::Fresh)
        );
        let mut dark_and_answering = quiet();
        dark_and_answering.frames_seen = Some(false);
        dark_and_answering.ping = Some(true);
        assert_eq!(
            classify(&dark_and_answering),
            Classification::Contradictory(BootState::Wedged, BootState::Dark)
        );
    }

    // ---- the verdict ------------------------------------------------------

    #[test]
    fn the_verdict_is_declared_when_the_state_and_the_pin_match() {
        let mut evidence = quiet();
        evidence.release = openwrt("25.12.7");
        evidence.root_on_ram = Some(false);
        let pinned = DeclaredBoot {
            state: BootState::Fresh,
            release: Some("25.12.7".into()),
        };
        assert_eq!(
            boot_verdict(&pinned, &evidence),
            LayerVerdict {
                verdict: DECLARED,
                observed: Some(BootState::Fresh),
                reason: None,
            }
        );
        // no pin declared: the state alone is the question
        assert_eq!(
            boot_verdict(&declared(BootState::Fresh), &evidence).verdict,
            DECLARED
        );
    }

    #[test]
    fn the_verdict_differs_naming_what_was_read() {
        let mut evidence = quiet();
        evidence.release = openwrt("25.12.7");
        evidence.root_on_ram = Some(true);
        let verdict = boot_verdict(&declared(BootState::Fresh), &evidence);
        assert_eq!(verdict.verdict, DIFFERS);
        assert_eq!(verdict.observed, Some(BootState::Initramfs));
        assert_eq!(
            verdict.reason.as_deref(),
            Some("declared fresh; the unit reads initramfs")
        );
        // the same state on another release, when a release is pinned
        let pinned = DeclaredBoot {
            state: BootState::Initramfs,
            release: Some("25.12.7".into()),
        };
        evidence.release = openwrt("24.10.2");
        let verdict = boot_verdict(&pinned, &evidence);
        assert_eq!(verdict.verdict, DIFFERS);
        assert_eq!(
            verdict.reason.as_deref(),
            Some("declared initramfs from release 25.12.7; the unit runs 24.10.2")
        );
    }

    #[test]
    fn the_verdict_is_unknown_when_a_declared_release_was_not_read() {
        // OpenWrt without DISTRIB_RELEASE (a snapshot with no version)
        let mut evidence = quiet();
        evidence.release = Some(OpenwrtRelease {
            id: Some("OpenWrt".into()),
            ..OpenwrtRelease::default()
        });
        evidence.root_on_ram = Some(false);
        let pinned = DeclaredBoot {
            state: BootState::Fresh,
            release: Some("25.12.7".into()),
        };
        let verdict = boot_verdict(&pinned, &evidence);
        assert_eq!(verdict.verdict, UNKNOWN);
        assert_eq!(verdict.observed, Some(BootState::Fresh));
        assert_eq!(
            verdict.reason.as_deref(),
            Some("declared fresh from release 25.12.7; the running release was not read")
        );
        // an empty pin is no pin
        let unpinned = DeclaredBoot {
            state: BootState::Fresh,
            release: Some(String::new()),
        };
        assert_eq!(boot_verdict(&unpinned, &evidence).verdict, DECLARED);
    }

    #[test]
    fn the_verdict_is_refused_or_unknown_with_the_reason_named() {
        let mut contradiction = quiet();
        contradiction.release = openwrt("25.12.7");
        contradiction.root_on_ram = Some(false);
        contradiction.recovery_http = Some(true);
        let verdict = boot_verdict(&declared(BootState::Fresh), &contradiction);
        assert_eq!(verdict.verdict, REFUSED);
        assert_eq!(verdict.observed, None);
        assert_eq!(
            verdict.reason.as_deref(),
            Some("the evidence names both bootloader and fresh: not compared")
        );

        let verdict = boot_verdict(&declared(BootState::Fresh), &BootEvidence::default());
        assert_eq!(verdict.verdict, UNKNOWN);
        assert_eq!(
            verdict.reason.as_deref(),
            Some("not read: nothing was read from the unit")
        );
    }

    #[test]
    fn the_four_answers_are_the_adr_s_four_words() {
        let mut names = [DECLARED, DIFFERS, REFUSED, UNKNOWN];
        names.sort_unstable();
        assert_eq!(names, ["declared", "differs", "refused", "unknown"]);
    }
}
