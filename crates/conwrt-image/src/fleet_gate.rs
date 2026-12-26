//! The fleet-secret gate: fleet-wide secret material never travels to a
//! public image builder.
//!
//! Parity with `check_fleet_secrets` in `scripts/firmware-manager.py`
//! (#1453), for the one ASU path that does not pass through it: `conwrt
//! image --defaults <file>`. The `fleet_identity` preset derives every
//! unit's root password and management key from one fleet salt, so one leak
//! of a `defaults` script that carries it is every unit's credentials.
//!
//! The plan layer — the single source of truth for "this script carries
//! such material" (`profile.plan.carries_fleet_secret`) — writes
//! [`FLEET_SECRET_MARKER`] as the first line of every generated defaults
//! script that does. That line is what this module reads, plus the shape of
//! a v1 fleet derivation line, as a net for a script no plan declared. A
//! salt written in neither form is not recognised: the gate refuses what it
//! can name.
//!
//! "Your own ASU" is the operator's statement: the base's origin — scheme,
//! host, port — is listed in `CONWRT_SELF_HOSTED_ASU`. A host is compared
//! only when it is one a socket dials as written (plain ASCII, the
//! characters of a name or of an IPv6 literal); a look-alike spelling of a
//! public instance is no valid origin at all. The public instances are
//! never self-hosted, listed or not.
//!
//! Everything here is decided from values the caller hands in — the
//! defaults text, the base, two environment variables — so it runs before
//! any network I/O. `tests/fixtures/fleet_gate.json` holds the cases this
//! gate and the Python gate are both held to.

use std::fmt;

use crate::client::DEFAULT_ASU_BASE;

/// `CONWRT_SELF_HOSTED_ASU`: the origins of the ASU instances the operator
/// declared their own — one or several, comma- or whitespace-separated.
pub const ENV_SELF_HOSTED_ASU: &str = "CONWRT_SELF_HOSTED_ASU";
/// `CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU`: exactly `1` sends a request
/// that carries fleet-wide secret material to a public builder, with a
/// warning.
pub const ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU: &str = "CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU";
/// The public ASU instances. Never self-hosted — listed or not, on any
/// scheme or port.
pub const PUBLIC_ASU_ORIGINS: [&str; 2] = [DEFAULT_ASU_BASE, "https://asu.openwrt.org"];
/// The first line `ProfilePlan.asu_defaults_script` (scripts/profile/plan.py,
/// `FLEET_SECRET_MARKER` there) writes into a generated defaults script that
/// carries fleet-wide secret material. A Python test reads this literal and
/// holds the two spellings equal without compiling. A defaults file that
/// carries this line on its own — first, or anywhere: a file may be
/// concatenated — is refused for a builder the operator did not declare
/// their own.
pub const FLEET_SECRET_MARKER: &str = "# conwrt-fleet-secret: yes";

/// `== fleet_secrets.DOMAIN_VERSION`; the plan layer does not import that
/// deprecated module either.
const FLEET_DOMAIN_VERSION: &str = "conwrt-fleet-v1";
/// What the refusal names as carrying the secret: the CLI has no plan, only
/// the file.
const CARRIES_LABEL: &str = "the defaults file carries fleet-wide secret material";
/// Said once, after the reason a host is no valid origin.
const HOST_RULE: &str = "A host is a name in plain ASCII — letters, digits, dots, underscores and \
    hyphens, an internationalised name in punycode (xn--…) — or an IPv6 literal in brackets; a \
    look-alike of a public instance is never self-hosted.";

/// The origin of a URL: scheme, host and port — what `CONWRT_SELF_HOSTED_ASU`
/// lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// `http` or `https`, lower-case.
    pub scheme: String,
    /// Lower-case, with the DNS root's trailing dot dropped.
    pub host: String,
    /// The written port, or the scheme's default.
    pub port: u16,
}

impl fmt::Display for Origin {
    /// The origin the way `CONWRT_SELF_HOSTED_ASU` writes it: a default port
    /// is not written out; an IPv6 literal is bracketed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = self.scheme.as_str();
        let host = &self.host;
        let default_port = if scheme == "http" { 80 } else { 443 };
        if self.host.contains(':') {
            if self.port == default_port {
                write!(f, "{scheme}://[{host}]")
            } else {
                write!(f, "{scheme}://[{host}]:{}", self.port)
            }
        } else if self.port == default_port {
            write!(f, "{scheme}://{host}")
        } else {
            write!(f, "{scheme}://{host}:{}", self.port)
        }
    }
}

/// A plain http(s) URL taken apart, before its host is examined.
struct Split {
    scheme: String,
    /// Lower-cased, the DNS root's trailing dot dropped; may still be no
    /// valid host.
    host: String,
    /// The host was written in brackets (an IPv6 literal).
    bracketed: bool,
    /// The written port; `None` when none was.
    port: Option<u16>,
    /// What follows the authority: path, query and fragment.
    rest: String,
}

/// A host as the socket layer dials it — the same rule as `_origin_of_url`
/// in firmware-manager.py, without which a look-alike of a public instance
/// counted as self-hosted when it was listed (#1453 review): a socket
/// IDNA-encodes `sysupgrade.openwrt\u{ad}.org` into the public host, and a
/// URL parser reads a backslash as a slash. So a host is compared only when
/// it is plain ASCII, nothing percent-encoded, and made of the characters
/// of a name — or, in brackets, of an IPv6 literal.
fn split_url(url: &str) -> Option<Split> {
    // urlsplit drops ASCII tab, CR and LF before it reads a URL; the HTTP
    // client sees the same. Same here, so nothing hides behind them.
    let cleaned: String = url
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    // What stands at the ends is no part of a URL: urlsplit drops leading C0
    // controls itself, the URL parser reqwest uses does the same, and a
    // shell hands a trailing newline along. Both gates trim whitespace and
    // C0 controls at both ends alike (this one used to trim Unicode
    // whitespace only, so `https://HOST\u{1c}` was self-hosted in Python
    // and no origin here — #1454 review). What remains of the host is then
    // held to `host_fault`.
    let trimmed = cleaned.trim_matches(|c: char| c.is_whitespace() || c <= '\u{1f}');
    let (scheme, after) = trimmed.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority_end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let authority = &after[..authority_end];
    let rest = &after[authority_end..];
    if authority.contains('@') {
        // userinfo: never a plain URL, never trusted, never shown
        return None;
    }
    let (host, bracketed, port) = if let Some(inside) = authority.strip_prefix('[') {
        let close = inside.find(']')?;
        let tail = &inside[close + 1..];
        let port = if tail.is_empty() {
            ""
        } else {
            tail.strip_prefix(':')?
        };
        (&inside[..close], true, port)
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, false, port),
            None => (authority, false, ""),
        }
    };
    let mut host = host.to_ascii_lowercase();
    if host.ends_with('.') {
        host.pop();
    }
    // Digits only, 0-65535: what `SplitResult.port` admits. (`u16::from_str`
    // would take a leading `+`; urlsplit refuses it, and so does this.)
    let port = if port.is_empty() {
        None
    } else if port.bytes().all(|byte| byte.is_ascii_digit()) {
        Some(port.parse::<u16>().ok()?)
    } else {
        return None;
    };
    Some(Split {
        scheme,
        host,
        bracketed,
        port,
        rest: rest.to_string(),
    })
}

/// Why a host is no host of a valid origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostFault {
    /// A character outside ASCII: a soft hyphen, an ideographic dot, a
    /// full-width letter.
    NotAscii,
    /// Percent-encoded: `%2e` is a dot to a decoder and to nothing else.
    PercentEncoded,
    /// A character no host name or IPv6 literal has — a space, a
    /// backslash, a control character.
    NotAHostCharacter,
}

impl HostFault {
    fn text(self) -> &'static str {
        match self {
            Self::NotAscii => "not plain ASCII",
            Self::PercentEncoded => "percent-encoded",
            Self::NotAHostCharacter => "built of characters no host name has",
        }
    }
}

/// Why *host* is no host of a valid origin; `None` when it is one — or when
/// there is no host at all, which is "no plain URL", not a look-alike.
fn host_fault(host: &str, bracketed: bool) -> Option<HostFault> {
    if host.is_empty() {
        return None;
    }
    if !host.is_ascii() {
        return Some(HostFault::NotAscii);
    }
    if host.contains('%') {
        return Some(HostFault::PercentEncoded);
    }
    let is_host_character = |c: char| {
        if bracketed {
            c.is_ascii_hexdigit() || matches!(c, ':' | '.')
        } else {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
        }
    };
    host.chars()
        .any(|c| !is_host_character(c))
        .then_some(HostFault::NotAHostCharacter)
}

fn origin_from(split: Split) -> Option<Origin> {
    if split.host.is_empty() || host_fault(&split.host, split.bracketed).is_some() {
        return None;
    }
    let port = split
        .port
        .unwrap_or(if split.scheme == "http" { 80 } else { 443 });
    Some(Origin {
        scheme: split.scheme,
        host: split.host,
        port,
    })
}

/// The origin of *url*, or `None` when it is not a plain http(s) URL with a
/// valid host: no scheme, a bare host name, userinfo, a port that does not
/// parse — or a host that is not plain ASCII, is percent-encoded, or holds a
/// character no host name has. `https://HOST` and `https://host:443` are one
/// origin, `http://HOST` another, and `HOST.` is `HOST`.
pub fn origin_of_url(url: &str) -> Option<Origin> {
    origin_from(split_url(url)?)
}

/// The origin a `CONWRT_SELF_HOSTED_ASU` entry names — only when the entry
/// IS an origin: scheme, host, an optional port, nothing else but a
/// trailing slash.
fn listed_origin(entry: &str) -> Option<Origin> {
    let split = split_url(entry)?;
    if !matches!(split.rest.as_str(), "" | "/") {
        return None;
    }
    origin_from(split)
}

/// The entries of a `CONWRT_SELF_HOSTED_ASU` value: one or several,
/// separated by commas, whitespace or C0 controls — the three Python's
/// `re.split(r"[,\s\x00-\x1f]+")` separates on.
fn listed(self_hosted_asu: Option<&str>) -> Vec<&str> {
    self_hosted_asu
        .unwrap_or("")
        .split(|c: char| c == ',' || c.is_whitespace() || c <= '\u{1f}')
        .filter(|entry| !entry.is_empty())
        .collect()
}

/// Whether *origin* is one no listing can make the operator's own: a public
/// instance — on any scheme and port, it is still that instance.
fn is_public(origin: &Origin) -> bool {
    PUBLIC_ASU_ORIGINS
        .iter()
        .filter_map(|base| origin_of_url(base))
        .any(|public| public.host == origin.host)
}

/// Whether *base* (`CONWRT_ASU_BASE`) names an ASU the operator declared
/// their own: its origin is listed in `CONWRT_SELF_HOSTED_ASU`
/// (*self_hosted_asu*). The match is on the exact origin — scheme, host,
/// port; the base itself may carry a path. The public instances are never
/// self-hosted, and a base or an entry that is not a valid origin counts
/// for nothing: nothing is guessed from a host name alone.
pub fn asu_is_self_hosted(base: &str, self_hosted_asu: Option<&str>) -> bool {
    let Some(origin) = origin_of_url(base) else {
        return false;
    };
    if is_public(&origin) {
        return false;
    }
    listed(self_hosted_asu)
        .into_iter()
        .any(|entry| listed_origin(entry).is_some_and(|listed| listed == origin))
}

/// Whether a defaults script carries a v1 fleet derivation line with the salt
/// in place — `conwrt-fleet-v1:(root|wifi:<net>):<salt>:$_m`, the salt 8 to
/// 128 of `[A-Za-z0-9_-]`, as `FLEET_SALT_IN_SCRIPT` in scripts/profile/plan.py
/// reads it. A net for a salt no plan declared.
fn has_fleet_derivation_line(script: &str) -> bool {
    let head = format!("{FLEET_DOMAIN_VERSION}:");
    let mut rest = script;
    while let Some(at) = rest.find(&head) {
        if derivation_follows(&rest[at + head.len()..]) {
            return true;
        }
        rest = &rest[at + 1..];
    }
    false
}

/// Length in bytes of the run at the start of *text* whose characters are
/// all in *class*.
fn class_run(text: &str, class: impl Fn(char) -> bool) -> usize {
    text.chars()
        .take_while(|c| class(*c))
        .map(char::len_utf8)
        .sum()
}

/// Whether a salt-in-place derivation follows the version prefix.
fn derivation_follows(after: &str) -> bool {
    let salt_at = if let Some(salt_at) = after.strip_prefix("root:") {
        salt_at
    } else if let Some(wifi) = after.strip_prefix("wifi:") {
        // `wifi:<network>:`, the network 1 to 16 of [a-z0-9-]
        let network = class_run(wifi, |c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'
        });
        if !(1..=16).contains(&network) || !wifi[network..].starts_with(':') {
            return false;
        }
        &wifi[network + 1..]
    } else {
        return false;
    };
    let salt = class_run(salt_at, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
    });
    (8..=128).contains(&salt) && salt_at[salt..].starts_with(":$_m")
}

/// Whether a defaults script carries fleet-wide secret material: the marker
/// line ([`FLEET_SECRET_MARKER`]) on any line of its own, or a v1 fleet
/// derivation line with the salt in place.
pub fn defaults_carry_fleet_secret(defaults: &str) -> bool {
    defaults
        .lines()
        // A byte-order mark in front of the marker (an editor's, on the
        // first line) is no other line.
        .any(|line| line.trim().trim_start_matches('\u{feff}').trim() == FLEET_SECRET_MARKER)
        || has_fleet_derivation_line(defaults)
}

/// What the gate decided for one image request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FleetGate {
    /// The request carries no fleet-wide secret material; nothing is asked
    /// of the builder.
    Clear,
    /// It does, and the builder is the operator's own.
    SelfHosted,
    /// It does, the builder is not the operator's own, and
    /// `CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU=1` says to send it anyway:
    /// the text is the warning.
    Warn(String),
    /// It does, and the builder is not the operator's own: the text is the
    /// refusal. Nothing may be sent.
    Refused(String),
}

impl FleetGate {
    /// What the CLI prints on stderr before anything else: `("ERROR", …)`
    /// for a refusal, `("WARNING", …)` under the override, nothing otherwise
    /// — the shape of firmware-manager.py's `loud`.
    pub fn announcement(&self) -> Option<(&'static str, &str)> {
        match self {
            Self::Refused(text) => Some(("ERROR", text.as_str())),
            Self::Warn(text) => Some(("WARNING", text.as_str())),
            Self::Clear | Self::SelfHosted => None,
        }
    }
}

/// The gate on the request about to be made: the decision
/// `check_fleet_secrets` returns in firmware-manager.py, for a defaults
/// text rather than a plan.
///
/// A *defaults* that carries fleet-wide secret material
/// ([`defaults_carry_fleet_secret`]) goes only to a builder the operator
/// declared their own ([`asu_is_self_hosted`]) — or under
/// `CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU` (*allow_in_public_asu*), which
/// must be exactly `1` and sends it with a warning. Anything else is
/// refused. The two variables are handed in by the caller, so the decision
/// needs no environment access of its own and precedes any network I/O.
pub fn check_fleet_secrets(
    defaults: Option<&str>,
    base: &str,
    self_hosted_asu: Option<&str>,
    allow_in_public_asu: Option<&str>,
) -> FleetGate {
    if !defaults.is_some_and(defaults_carry_fleet_secret) {
        return FleetGate::Clear;
    }
    if asu_is_self_hosted(base, self_hosted_asu) {
        return FleetGate::SelfHosted;
    }
    let notes = host_notes(base, self_hosted_asu);
    if allow_in_public_asu.is_some_and(|value| value.trim() == "1") {
        return FleetGate::Warn(warning_text(CARRIES_LABEL, base, &notes));
    }
    FleetGate::Refused(refusal_text(CARRIES_LABEL, base, &notes))
}

/// *base* for a message: origin and path, never userinfo.
fn shown_base(base: &str) -> String {
    let Some(split) = split_url(base) else {
        return String::from("<not a plain http(s) URL>");
    };
    let path_end = split.rest.find(['?', '#']).unwrap_or(split.rest.len());
    let path = split.rest[..path_end].to_string();
    match origin_from(split) {
        Some(origin) => format!("{origin}{path}"),
        None => String::from("<not a plain http(s) URL>"),
    }
}

/// A host for a message: every character that is not plain printable ASCII
/// written as `\u{…}`, so a look-alike shows what it is made of.
fn escaped(host: &str) -> String {
    host.chars()
        .map(|c| {
            if c.is_ascii_graphic() && c != '\\' {
                c.to_string()
            } else {
                format!("\\u{{{:x}}}", u32::from(c))
            }
        })
        .collect()
}

/// The host of *url* with the reason it is no host of a valid origin.
fn host_fault_of(url: &str) -> Option<(String, HostFault)> {
    let split = split_url(url)?;
    let fault = host_fault(&split.host, split.bracketed)?;
    Some((split.host, fault))
}

/// Lines for the gate's messages when the host of the base or of a listed
/// entry is no host of a valid origin: what was written, and that it counts
/// for nothing. Userinfo is never repeated (such a URL is no plain URL, and
/// is not looked at).
fn host_notes(base: &str, self_hosted_asu: Option<&str>) -> Vec<String> {
    let mut notes = Vec::new();
    let said_of_base = host_fault_of(base);
    if let Some((host, fault)) = &said_of_base {
        notes.push(format!(
            "CONWRT_ASU_BASE's host is not a valid origin: it is {} ({}). {HOST_RULE}",
            fault.text(),
            escaped(host)
        ));
    }
    for entry in listed(self_hosted_asu) {
        // the base's own host, listed as itself, is already said
        let said = host_fault_of(entry);
        if let Some((host, fault)) = said {
            if said_of_base.as_ref() == Some(&(host.clone(), fault)) {
                continue;
            }
            notes.push(format!(
                "{ENV_SELF_HOSTED_ASU} lists a host that is not a valid origin: it is {} ({}). \
                 The entry lists nothing.",
                fault.text(),
                escaped(&host)
            ));
        }
    }
    notes
}

/// The refusal as the operator reads it: what carries the secret, why it
/// stops here, and the ways out — firmware-manager.py's
/// `fleet_secret_refusal`, line for line. No value of any secret is in it.
fn refusal_text(labels: &str, base: &str, notes: &[String]) -> String {
    let mut lines: Vec<String> = vec![
        format!(
            "REFUSED: this image request carries fleet-wide secret material to a public image \
             builder ({}).",
            shown_base(base)
        ),
        format!("  step(s) carrying it: {labels}"),
        String::from(
            "  It derives every unit's root password and management key: one leak of the request \
             yields every unit's credentials.",
        ),
        String::from("  Ways out:"),
    ];
    match origin_of_url(base).filter(|origin| !is_public(origin)) {
        Some(origin) => lines.push(format!(
            "    (a) CONWRT_ASU_BASE names {origin}, which is not listed as yours — set \
             {ENV_SELF_HOSTED_ASU}={origin} (that exact origin)."
        )),
        None => lines.push(format!(
            "    (a) your own ASU — CONWRT_ASU_BASE=https://<your-asu-host> (the existing \
             override) and {ENV_SELF_HOSTED_ASU}=https://<your-asu-host>, that same origin.\n\
             \x20       The public instances are never self-hosted, listed or not."
        )),
    }
    lines.push(String::from(
        "    (b) deliver the secret at adoption: request the image without that defaults file — \
         leave the use case out when the file is rendered (not in [use_cases].enabled) — and \
         apply it to the unit afterwards: `conwrt configure` sends it over SSH to that one unit.",
    ));
    lines.push(format!(
        "  To accept the exposure knowingly: {ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU}=1 (the \
         request is sent, with a warning)."
    ));
    for note in notes {
        lines.push(format!("  {note}"));
    }
    lines.join("\n")
}

/// The warning under `CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU=1`.
fn warning_text(labels: &str, base: &str, notes: &[String]) -> String {
    let mut lines: Vec<String> = vec![
        format!(
            "fleet-wide secret material is going to a PUBLIC image builder ({}).",
            shown_base(base)
        ),
        format!("  step(s) carrying it: {labels}"),
        format!(
            "  {ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU} is set, so it is sent on your word: one \
             leak yields every unit's credentials."
        ),
    ];
    for note in notes {
        lines.push(format!("  {note}"));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: &str = "https://asu.example.org";
    const PLAIN: &str = "uci set system.@system[0].hostname='probe'\n";
    const MARKED: &str = "# conwrt-fleet-secret: yes\nuci set system.@system[0].hostname='probe'\n";
    // The two lines the fleet_identity preset renders, salt in place
    const SHAPED: &str =
        "_pw=$(printf '%s' \"conwrt-fleet-v1:root:salthatismorethan8:$_m\" | sha256sum)\n";

    fn gate(defaults: &str, base: &str, listed: Option<&str>, allow: Option<&str>) -> FleetGate {
        check_fleet_secrets(Some(defaults), base, listed, allow)
    }

    fn refused(gate: FleetGate) -> String {
        let FleetGate::Refused(text) = gate else {
            panic!("not refused: {gate:?}");
        };
        text
    }

    fn shown(text: &str) -> String {
        origin_of_url(text)
            .map(|origin| origin.to_string())
            .expect("an origin")
    }

    #[test]
    fn the_public_instances_are_the_two_named() {
        let hosts: Vec<String> = PUBLIC_ASU_ORIGINS
            .iter()
            .filter_map(|base| origin_of_url(base).map(|origin| origin.host))
            .collect();
        assert_eq!(hosts, ["sysupgrade.openwrt.org", "asu.openwrt.org"]);
    }

    #[test]
    fn an_origin_is_scheme_host_and_port() {
        assert_eq!(
            shown("HTTPS://ASU.Example.org:443/asu?token=x#f"),
            "https://asu.example.org"
        );
        assert_eq!(shown("http://[::1]:8000"), "http://[::1]:8000");
        assert_eq!(shown("https://[::1]/"), "https://[::1]");
        assert_eq!(shown("https://asu.example.org."), "https://asu.example.org");
        assert_eq!(
            shown("https://asu.example.org:/"),
            "https://asu.example.org"
        );
        assert_eq!(
            shown("\thttps://asu.example.org\n"),
            "https://asu.example.org"
        );
        assert_eq!(shown("http://asu.example.org:80"), "http://asu.example.org");
    }

    #[test]
    fn no_origin_without_a_scheme_or_a_host_or_with_a_bad_port() {
        for text in [
            "asu.example.org",
            "https:/asu.example.org",
            "ftp://asu.example.org",
            "https://./",
            "https://:443/",
            "https://asu.example.org:99999",
            "https://asu.example.org:+80/",
            "https://a:1:2",
            "https://[::1]x:80",
        ] {
            assert_eq!(origin_of_url(text), None, "{text:?}");
        }
    }

    #[test]
    fn what_stands_at_the_ends_is_no_part_of_the_url() {
        for base in [
            "https://asu.example.org\u{1c}",
            "\u{1}https://asu.example.org",
            "https://asu.example.org\u{1}",
            "https://asu.example.org\u{a0}",
            " \u{1}\thttps://asu.example.org\n\u{1f} ",
        ] {
            assert!(asu_is_self_hosted(base, Some(OWN)), "{base:?}");
        }
        // inside the host it stays, and is no character a host name has
        assert!(!asu_is_self_hosted(
            "https://asu.example.org\u{1}.evil.example",
            Some(OWN)
        ));
        assert!(!asu_is_self_hosted(
            "https://sysupgrade.openwrt.org\u{1c}",
            Some("https://sysupgrade.openwrt.org\u{1c}")
        ));
    }

    #[test]
    fn a_bom_on_the_marker_s_line_is_no_other_line() {
        assert!(defaults_carry_fleet_secret(
            "\u{feff}# conwrt-fleet-secret: yes\nuci set x=y\n"
        ));
        assert!(defaults_carry_fleet_secret(
            " \u{feff}# conwrt-fleet-secret: yes \r\nuci set z=w\r\n"
        ));
        assert!(!defaults_carry_fleet_secret(
            "\u{feff}# conwrt-fleet-secret: no\n"
        ));
    }

    #[test]
    fn a_control_between_listed_entries_separates_them() {
        assert!(asu_is_self_hosted(
            OWN,
            Some("https://other.example.org\u{1c}https://asu.example.org")
        ));
    }

    #[test]
    fn nothing_fleet_wide_is_not_asked() {
        assert_eq!(gate(PLAIN, DEFAULT_ASU_BASE, None, None), FleetGate::Clear);
        assert_eq!(
            check_fleet_secrets(None, DEFAULT_ASU_BASE, None, None),
            FleetGate::Clear
        );
        assert_eq!(FleetGate::Clear.announcement(), None);
        assert_eq!(FleetGate::SelfHosted.announcement(), None);
    }

    #[test]
    fn the_marker_is_read_on_a_line_of_its_own() {
        assert!(defaults_carry_fleet_secret(MARKED));
        assert!(defaults_carry_fleet_secret(FLEET_SECRET_MARKER));
        assert!(defaults_carry_fleet_secret(
            "uci set x=y\n  # conwrt-fleet-secret: yes  \r\nuci set z=w\r\n"
        ));
        for text in [
            "",
            PLAIN,
            "# conwrt-fleet-secret: no\n",
            "# conwrt-fleet-secret: yes, really\n",
            "\"# conwrt-fleet-secret: yes\"\n",
            "# see # conwrt-fleet-secret: yes above\n",
        ] {
            assert!(!defaults_carry_fleet_secret(text), "{text:?}");
        }
    }

    #[test]
    fn a_v1_derivation_line_is_read_by_shape() {
        assert!(
            defaults_carry_fleet_secret(SHAPED),
            "no marker: the shape alone is enough"
        );
        assert!(defaults_carry_fleet_secret(
            "x=\"conwrt-fleet-v1:wifi:fleet:0123456789abcdef:$_m\"\n"
        ));
        assert!(defaults_carry_fleet_secret(
            "x=\"conwrt-fleet-v1:wifi:abcdefghijklmnop:0123456789abcdef:$_m\"\n"
        ));
        assert!(defaults_carry_fleet_secret(&format!(
            "{FLEET_SECRET_MARKER}\n{PLAIN}"
        )));
        for text in [
            "_pw=$(printf '%s' \"conwrt-fleet-v1:root:$_salt:$_m\" | sha256sum)\n",
            "conwrt-fleet-v1:root:short:$_m\n",
            "conwrt-fleet-v1:root:salthatismorethan8:$other\n",
            "conwrt-fleet-v1:wifi:abcdefghijklmnopq:0123456789abcdef:$_m\n",
            "conwrt-fleet-v1:wifi::0123456789abcdef:$_m\n",
            "conwrt-fleet-v1:other:0123456789abcdef:$_m\n",
            "printf 'derivation=%s\\n' 'conwrt-fleet-v1' > /etc/fleet/identity\n",
        ] {
            assert!(!defaults_carry_fleet_secret(text), "{text:?}");
        }
    }

    #[test]
    fn marked_defaults_are_refused_for_the_public_builder() {
        let text = refused(gate(MARKED, DEFAULT_ASU_BASE, None, None));
        assert!(text.starts_with(
            "REFUSED: this image request carries fleet-wide secret material to a public image \
             builder (https://sysupgrade.openwrt.org).\n\
             \x20 step(s) carrying it: the defaults file carries fleet-wide secret material\n"
        ));
        assert!(text.contains("one leak of the request yields every unit's credentials"));
        assert!(text.contains("CONWRT_SELF_HOSTED_ASU=https://<your-asu-host>, that same origin."));
        assert!(text.contains("The public instances are never self-hosted, listed or not."));
        assert!(text.contains("(b) deliver the secret at adoption"));
        assert!(text.ends_with(
            "  To accept the exposure knowingly: CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU=1 (the \
             request is sent, with a warning)."
        ));
        assert!(!text.contains("which is not listed as yours"));
        assert_eq!(
            FleetGate::Refused(text.clone()).announcement(),
            Some(("ERROR", text.as_str()))
        );
    }

    #[test]
    fn an_unlisted_own_builder_is_told_its_exact_origin() {
        let text = refused(gate(MARKED, "https://asu.example.org:8443/asu", None, None));
        assert!(text.contains("public image builder (https://asu.example.org:8443/asu)."));
        assert!(text.contains(
            "CONWRT_ASU_BASE names https://asu.example.org:8443, which is not listed as yours — \
             set CONWRT_SELF_HOSTED_ASU=https://asu.example.org:8443 (that exact origin)."
        ));
        assert!(!text.contains("<your-asu-host>"));
    }

    #[test]
    fn a_listed_builder_is_asked_nothing() {
        assert_eq!(gate(MARKED, OWN, Some(OWN), None), FleetGate::SelfHosted);
        assert_eq!(
            gate(
                MARKED,
                "https://ASU.example.org:443/asu",
                Some("https://other.example.org, https://asu.example.org/"),
                None
            ),
            FleetGate::SelfHosted
        );
        assert_eq!(
            gate(MARKED, OWN, Some(OWN), Some("1")),
            FleetGate::SelfHosted,
            "own builder: the override is no warning"
        );
        // a listing that is not an origin lists nothing
        for listed in [
            "asu.example.org",
            "https://asu.example.org/asu",
            "::",
            "https://./",
        ] {
            assert!(!asu_is_self_hosted(OWN, Some(listed)), "{listed:?}");
        }
    }

    #[test]
    fn the_override_warns_and_nothing_else_does() {
        let FleetGate::Warn(text) = gate(MARKED, DEFAULT_ASU_BASE, None, Some(" 1\n")) else {
            panic!("not warned");
        };
        assert_eq!(
            text,
            "fleet-wide secret material is going to a PUBLIC image builder \
             (https://sysupgrade.openwrt.org).\n\
             \x20 step(s) carrying it: the defaults file carries fleet-wide secret material\n\
             \x20 CONWRT_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU is set, so it is sent on your word: one \
             leak yields every unit's credentials."
        );
        assert_eq!(
            FleetGate::Warn(text).announcement().map(|(level, _)| level),
            Some("WARNING")
        );
        for value in ["true", "yes", "on", "0", "", "11", "1 1"] {
            assert!(
                matches!(
                    gate(MARKED, DEFAULT_ASU_BASE, None, Some(value)),
                    FleetGate::Refused(_)
                ),
                "{value:?}"
            );
        }
    }

    #[test]
    fn the_public_instances_stay_public_listed_or_not() {
        for base in [
            DEFAULT_ASU_BASE,
            "https://asu.openwrt.org",
            "http://sysupgrade.openwrt.org",
            "https://sysupgrade.openwrt.org:8443",
            "https://asu.openwrt.org.",
            "https://ASU.openwrt.org:443",
            "https://sysupgrade.openwrt\t.org",
        ] {
            assert!(!asu_is_self_hosted(base, Some(base)), "{base:?}");
            assert!(
                matches!(gate(MARKED, base, Some(base), None), FleetGate::Refused(_)),
                "{base:?}"
            );
        }
        assert!(
            !asu_is_self_hosted("http://127.0.0.1:8000", None),
            "a local builder is gated until listed"
        );
        assert!(asu_is_self_hosted(
            "http://127.0.0.1:8000",
            Some("http://127.0.0.1:8000")
        ));
    }

    #[test]
    fn a_lookalike_host_is_no_valid_origin_and_the_message_says_so() {
        // The spellings of the public instance the #1453 review ran past the
        // gate, listed as themselves.
        for (base, reason) in [
            ("https://sysupgrade.openwrt\u{ad}.org", "not plain ASCII"),
            ("https://sysupgrade\u{3002}openwrt.org", "not plain ASCII"),
            ("https://\u{ff53}ysupgrade.openwrt.org", "not plain ASCII"),
            ("https://sysupgrade%2eopenwrt.org", "percent-encoded"),
            ("https://sysupgrade.openwrt.org%2e", "percent-encoded"),
            (
                "https://sysupgrade.openwrt.org\\.evil.example",
                "built of characters no host name has",
            ),
            (
                "https://sysupgrade.openwrt.org .evil.example",
                "built of characters no host name has",
            ),
        ] {
            assert_eq!(origin_of_url(base), None, "{base:?}");
            assert!(!asu_is_self_hosted(base, Some(base)), "{base:?}");
            let text = refused(gate(MARKED, base, Some(base), None));
            assert!(
                text.contains(&format!(
                    "  CONWRT_ASU_BASE's host is not a valid origin: it is {reason} ("
                )),
                "{text}"
            );
            assert!(text.ends_with("a look-alike of a public instance is never self-hosted."));
        }
        // The soft hyphen shows as what it is, not as the public host.
        let text = refused(gate(
            MARKED,
            "https://sysupgrade.openwrt\u{ad}.org",
            Some("https://sysupgrade.openwrt\u{ad}.org"),
            None,
        ));
        assert!(text.contains("(sysupgrade.openwrt\\u{ad}.org)"), "{text}");
    }

    #[test]
    fn an_own_builder_spelled_as_a_lookalike_is_no_origin_either() {
        for base in [
            "https://asu\u{ad}.example.org",
            "https://m\u{fc}nchen.example.org",
            "https://%61su.example.org",
            "https://asu.example.org\\.evil.example",
            "http://[fe80::1%25eth0]:8000",
        ] {
            assert!(!asu_is_self_hosted(base, Some(base)), "{base:?}");
        }
        assert!(asu_is_self_hosted(
            "https://xn--mnchen-3ya.example.org",
            Some("https://xn--mnchen-3ya.example.org")
        ));
    }

    #[test]
    fn a_listing_with_a_lookalike_host_lists_nothing_and_says_so() {
        let text = refused(gate(MARKED, OWN, Some("https://asu%2eexample.org"), None));
        assert!(
            text.contains(
                "set CONWRT_SELF_HOSTED_ASU=https://asu.example.org (that exact origin)."
            )
        );
        assert!(text.ends_with(
            "\n  CONWRT_SELF_HOSTED_ASU lists a host that is not a valid origin: it is \
             percent-encoded (asu%2eexample.org). The entry lists nothing."
        ));
    }

    #[test]
    fn userinfo_is_neither_shown_nor_trusted() {
        let base = "https://operator:placeholder-password@asu.example.org";
        assert_eq!(origin_of_url(base), None);
        assert!(!asu_is_self_hosted(base, Some(OWN)));
        for decision in [
            gate(MARKED, base, Some(OWN), None),
            gate(MARKED, OWN, Some(base), None),
        ] {
            let text = refused(decision);
            assert!(!text.contains("placeholder-password") && !text.contains("operator"));
        }
    }

    #[test]
    fn a_query_of_the_base_is_not_shown() {
        let text = refused(gate(
            MARKED,
            "https://asu.example.org/asu?token=placeholder-token",
            None,
            None,
        ));
        assert!(text.contains("public image builder (https://asu.example.org/asu)."));
        assert!(!text.contains("placeholder-token"));
    }
}
