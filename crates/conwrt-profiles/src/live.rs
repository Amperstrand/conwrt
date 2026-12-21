//! The live state of a device, as one read-only collector script reports
//! it.
//!
//! [`render_collect_script`] builds the script; it only reads: the
//! installed package list, which init scripts exist and their
//! enabled/running state, `uci export` of every config the profile touches,
//! SHA-256 digests of the secret-valued options, and the staged-change
//! list. [`LiveState::parse`] turns the output into the model the compiler
//! diffs against. Values that look like secrets are collected as digests
//! only, and every `Debug` impl here prints sizes, never values.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::desired::DesiredProfile;

/// Collector markers all start with this at column 0; `uci export` lines
/// never do.
const MARKER: char = '@';
const BEGIN: &str = "@conwrt begin";
const END: &str = "@conwrt end";

/// One config as exported: its sections in file order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LiveConfig {
    /// Sections in export order.
    pub sections: Vec<LiveSection>,
}

/// One exported section.
#[derive(Clone, PartialEq, Eq)]
pub struct LiveSection {
    /// Section name, or `@type[index]` for an anonymous one. The index
    /// counts every section of that type in export order — named ones
    /// included, which is how uci resolves the reference.
    pub name: String,
    /// Section type.
    pub section_type: String,
    /// Options in export order.
    pub options: Vec<(String, LiveValue)>,
}

impl fmt::Debug for LiveSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveSection")
            .field("name", &self.name)
            .field("section_type", &self.section_type)
            .field("options", &self.options)
            .finish()
    }
}

/// One exported option value.
#[derive(Clone, PartialEq, Eq)]
pub enum LiveValue {
    /// A scalar option.
    Scalar(String),
    /// A list option, items in order.
    List(Vec<String>),
}

impl fmt::Debug for LiveValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Scalar(value) => write!(f, "Scalar(<{} bytes>)", value.len()),
            Self::List(items) => write!(f, "List(<{} items>)", items.len()),
        }
    }
}

/// The enable/running state of one service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveService {
    /// Enabled at boot.
    pub enabled: bool,
    /// Running now.
    pub running: bool,
}

/// Everything one collector run learned about the device.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct LiveState {
    /// Exported configs. A config the device does not have is present
    /// with no sections.
    pub uci: BTreeMap<String, LiveConfig>,
    /// Init scripts that exist under `/etc/init.d`.
    pub init_scripts: BTreeSet<String>,
    /// Declared services whose init script exists.
    pub services: BTreeMap<String, LiveService>,
    /// Installed package names.
    pub packages: BTreeSet<String>,
    /// For each secret-valued option: the SHA-256 of the live value, or
    /// `None` when the option is absent.
    pub digests: BTreeMap<String, Option<String>>,
    /// `uci changes` output: changes staged but not committed.
    pub staged_changes: Vec<String>,
    /// The release the device reports (`DISTRIB_RELEASE`), or `None`
    /// when `/etc/openwrt_release` is absent or unreadable.
    pub release: Option<String>,
    /// Anything in the collector output that could not be understood. A
    /// non-empty list means the state is incomplete and must not be
    /// planned against.
    pub parse_errors: Vec<String>,
}

impl fmt::Debug for LiveState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sections: Vec<String> = self
            .uci
            .iter()
            .map(|(config, exported)| {
                let names: Vec<String> = exported
                    .sections
                    .iter()
                    .map(|section| format!("{}={}", section.name, section.section_type))
                    .collect();
                format!("{config}: [{}]", names.join(", "))
            })
            .collect();
        f.debug_struct("LiveState")
            .field("uci", &sections)
            .field("init_scripts", &self.init_scripts)
            .field("services", &self.services)
            .field("packages", &self.packages.len())
            .field("digests", &self.digests.len())
            .field("staged_changes", &self.staged_changes.len())
            .field("release", &self.release)
            .field("parse_errors", &self.parse_errors)
            .finish()
    }
}

/// Build the read-only collector script for one profile.
#[must_use]
pub fn render_collect_script(profile: &DesiredProfile) -> String {
    let mut script = String::new();
    script.push_str(
        "# conwrt profile collector: READ-ONLY. Package and service state, `uci export`\n\
         \x20# of the configs the profile touches, SHA-256 digests of its secret-valued options,\n\
         \x20# and the staged-change list. Nothing here writes.\n",
    );
    script.push_str(&format!("echo '{BEGIN}'\n"));

    // the release the DEVICE runs. The file is sourced inside a command
    // substitution: nothing of it leaks into the collector's variables,
    // and the value is captured where it is set (a plain subshell would
    // leave the parent's variable empty — seen on a live unit)
    script.push_str(
        "r=$( . /etc/openwrt_release 2>/dev/null && echo \"${DISTRIB_RELEASE:-}\" )\n\
         \x20echo \"@release $r\"\n",
    );

    script.push_str(
        "if command -v apk >/dev/null 2>&1; then\n\
         \x20 echo '@packages'; apk info 2>/dev/null\n\
         else\n\
         \x20 echo '@packages'; opkg list-installed 2>/dev/null | awk '{print $1}'\n\
         fi\n",
    );

    script.push_str("echo '@init'\n");
    for name in profile.service_names() {
        script.push_str(&format!(
            "[ -e \"/etc/init.d/{name}\" ] && echo \"{name} 1\" || echo \"{name} 0\"\n"
        ));
    }

    script.push_str("echo '@services'\n");
    for service in &profile.state.services {
        let name = &service.name;
        script.push_str(&format!(
            "if [ -e \"/etc/init.d/{name}\" ]; then\n\
             \x20 if \"/etc/init.d/{name}\" enabled >/dev/null 2>&1; then e=1; else e=0; fi\n\
             \x20 if \"/etc/init.d/{name}\" running >/dev/null 2>&1; then r=1; else r=0; fi\n\
             \x20 echo \"{name} $e $r\"\n\
             fi\n"
        ));
    }

    script.push_str("echo '@uci'\n");
    for config in profile.touched_configs() {
        // a failed export is only "missing" when the file is absent: a
        // config that exists but cannot be exported (malformed UCI) is
        // an unreadable state, and planning against it must refuse
        script.push_str(&format!(
            "echo '@config {config}'\n\
             \x20uci -q export '{config}' 2>/dev/null || {{ [ -e '/etc/config/{config}' ] \
             && echo '@config-error {config}' || echo '@config-missing {config}'; }}\n"
        ));
    }

    script.push_str("echo '@digests'\n");
    for (key, _) in profile.secret_keys() {
        // `$(...)` strips trailing newlines; a secret may not contain them
        // at all, so the digest is of the exact value.
        script.push_str(&format!(
            "v=$(uci -q get '{key}') && printf '%s %s\\n' '{key}' \
             \"$(printf '%s' \"$v\" | sha256sum | cut -d' ' -f1)\" || printf '%s -\\n' '{key}'\n"
        ));
    }

    script.push_str("echo '@changes'\nuci -q changes 2>/dev/null\n");
    script.push_str(&format!("echo '{END}'\n"));
    script
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    None,
    Packages,
    Init,
    Services,
    Uci,
    Digests,
    Changes,
}

impl LiveState {
    /// Parse one collector run. Never fails: anything unreadable lands in
    /// [`LiveState::parse_errors`], and an incomplete state must not be
    /// planned against.
    #[must_use]
    pub fn parse(output: &str) -> Self {
        let mut state = Self::default();
        let mut part = Part::None;
        let mut config: Option<String> = None;
        let mut export: Vec<&str> = Vec::new();
        let mut began = false;
        let mut ended = false;

        let flush = |state: &mut Self, config: &mut Option<String>, export: &mut Vec<&str>| {
            if let Some(name) = config.take() {
                if !export.is_empty() {
                    let sections = parse_export(&name, export.drain(..), &mut state.parse_errors);
                    state.uci.entry(name).or_default().sections = sections;
                }
            }
        };

        for line in output.lines() {
            if line == BEGIN {
                began = true;
                flush(&mut state, &mut config, &mut export);
                part = Part::None;
                continue;
            }
            if line == END {
                ended = true;
                flush(&mut state, &mut config, &mut export);
                part = Part::None;
                continue;
            }
            if let Some(marker) = line.strip_prefix(MARKER) {
                flush(&mut state, &mut config, &mut export);
                let (kind, argument) = marker.split_once(' ').unwrap_or((marker, ""));
                part = match kind {
                    "packages" => Part::Packages,
                    "init" => Part::Init,
                    "services" => Part::Services,
                    "uci" => Part::Uci,
                    "digests" => Part::Digests,
                    "changes" => Part::Changes,
                    "release" => {
                        state.release = (!argument.is_empty()).then(|| argument.to_string());
                        Part::None
                    }
                    "config" if !argument.is_empty() => {
                        config = Some(argument.to_string());
                        state.uci.entry(argument.to_string()).or_default();
                        Part::Uci
                    }
                    "config-missing" if !argument.is_empty() => {
                        // recorded as present-with-no-sections: "the
                        // device has no such config" is a known state
                        state.uci.entry(argument.to_string()).or_default();
                        Part::Uci
                    }
                    "config-error" if !argument.is_empty() => {
                        // the config exists but its export failed: the
                        // state is unreadable, not empty — refusal, not
                        // a green "converged" report
                        state.parse_errors.push(format!(
                            "config {argument} exists on the device but could not be exported \
                             (unreadable or malformed)"
                        ));
                        state.uci.entry(argument.to_string()).or_default();
                        Part::Uci
                    }
                    _ => {
                        state
                            .parse_errors
                            .push(format!("unknown collector marker {line:?}"));
                        Part::None
                    }
                };
                continue;
            }
            let text = line.trim();
            match part {
                Part::None => {
                    if !text.is_empty() {
                        state
                            .parse_errors
                            .push(format!("unexpected output {line:?}"));
                    }
                }
                Part::Packages => {
                    if !text.is_empty() {
                        state.packages.insert(text.to_string());
                    }
                }
                Part::Init => match text.split_once(' ') {
                    Some((name, "1")) => {
                        state.init_scripts.insert(name.to_string());
                    }
                    Some((_, "0")) => {}
                    _ => state
                        .parse_errors
                        .push(format!("unreadable init-script line {line:?}")),
                },
                Part::Services => {
                    let mut fields = text.split(' ');
                    match (fields.next(), fields.next(), fields.next(), fields.next()) {
                        (Some(name), Some(enabled), Some(running), None)
                            if matches!(enabled, "0" | "1") && matches!(running, "0" | "1") =>
                        {
                            state.services.insert(
                                name.to_string(),
                                LiveService {
                                    enabled: enabled == "1",
                                    running: running == "1",
                                },
                            );
                        }
                        _ => state
                            .parse_errors
                            .push(format!("unreadable service line {line:?}")),
                    }
                }
                Part::Uci => match &config {
                    Some(_) => export.push(line),
                    None => state
                        .parse_errors
                        .push(format!("export line outside a config: {line:?}")),
                },
                Part::Digests => match line.split_once(' ') {
                    Some((key, "-")) => {
                        state.digests.insert(key.to_string(), None);
                    }
                    Some((key, digest))
                        if digest.len() == 64
                            && digest
                                .bytes()
                                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) =>
                    {
                        state
                            .digests
                            .insert(key.to_string(), Some(digest.to_string()));
                    }
                    Some((_, "")) => state
                        .parse_errors
                        .push("the device printed no digest — is sha256sum installed?".to_string()),
                    _ => state
                        .parse_errors
                        .push(format!("unreadable digest line {line:?}")),
                },
                Part::Changes => {
                    if !text.is_empty() {
                        state.staged_changes.push(text.to_string());
                    }
                }
            }
        }
        flush(&mut state, &mut config, &mut export);
        if !began {
            state
                .parse_errors
                .push("no collector output (begin marker missing)".into());
        } else if !ended {
            state
                .parse_errors
                .push("collector output truncated (end marker missing)".into());
        }
        state
    }

    /// One exported section, by config and section reference. A
    /// positional `@type[index]` resolves against the export order —
    /// the index counts every section of that type, named ones
    /// included (the same numbering `parse_export` assigns), so a
    /// positional reference can select a named section.
    #[must_use]
    pub fn section(&self, config: &str, section: &str) -> Option<&LiveSection> {
        let sections = &self.uci.get(config)?.sections;
        if let Some(positional) = section.strip_prefix('@') {
            let (section_type, index) = positional.rsplit_once('[')?;
            let index: usize = index.strip_suffix(']')?.parse().ok()?;
            return sections
                .iter()
                .filter(|live| live.section_type == section_type)
                .nth(index);
        }
        sections.iter().find(|live| live.name == section)
    }
}

/// Parse `uci export <config>` output into sections.
fn parse_export<'a>(
    config: &str,
    lines: impl Iterator<Item = &'a str>,
    problems: &mut Vec<String>,
) -> Vec<LiveSection> {
    let mut sections: Vec<LiveSection> = Vec::new();
    // how many sections of each type were seen so far — the index of an
    // anonymous reference counts named sections of the same type too
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();

    for line in lines {
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let Some((word, rest)) = take_token(trimmed) else {
            problems.push(format!("{config}: unreadable export line {line:?}"));
            continue;
        };
        match word.as_str() {
            "package" => {}
            "config" => {
                let Some((section_type, after_type)) = take_token(rest) else {
                    problems.push(format!("{config}: unreadable section line {line:?}"));
                    continue;
                };
                let named = take_token(after_type).map(|(name, _)| name);
                let index = seen.entry(section_type.clone()).or_insert(0);
                let name = named.unwrap_or_else(|| format!("@{section_type}[{index}]"));
                *index += 1;
                sections.push(LiveSection {
                    name,
                    section_type,
                    options: Vec::new(),
                });
            }
            "option" | "list" => {
                let list = word == "list";
                let parsed = take_token(rest)
                    .and_then(|(key, after_key)| take_token(after_key).map(|(v, r)| (key, v, r)));
                let Some((key, value, after_value)) = parsed else {
                    problems.push(format!("{config}: unreadable option line {line:?}"));
                    continue;
                };
                if !after_value.trim().is_empty() {
                    problems.push(format!("{config}: trailing content on line {line:?}"));
                    continue;
                }
                let Some(section) = sections.last_mut() else {
                    problems.push(format!("{config}: option before any section: {line:?}"));
                    continue;
                };
                let new = if list {
                    LiveValue::List(vec![value.clone()])
                } else {
                    LiveValue::Scalar(value.clone())
                };
                match section.options.iter_mut().find(|(name, _)| *name == key) {
                    Some((_, LiveValue::List(items))) if list => items.push(value),
                    Some((_, LiveValue::Scalar(_))) if !list => {
                        problems.push(format!(
                            "{config}: option `{key}` appears twice in section {}",
                            section.name
                        ));
                    }
                    Some((_, _)) => problems.push(format!(
                        "{config}: `{key}` is both an option and a list in section {}",
                        section.name
                    )),
                    None => section.options.push((key, new)),
                }
            }
            _ => problems.push(format!("{config}: unreadable export line {line:?}")),
        }
    }
    sections
}

/// Take one token off the front of `s`: a single-quoted string with `'\''`
/// escapes, or a bare word. Returns the token and what follows it.
fn take_token(s: &str) -> Option<(String, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    if let Some(after_quote) = s.strip_prefix('\'') {
        let mut token = String::new();
        let mut rest = after_quote;
        loop {
            let end = rest.find('\'')?;
            token.push_str(&rest[..end]);
            let after = &rest[end + 1..];
            match after.strip_prefix("\\''") {
                Some(next) => {
                    token.push('\'');
                    rest = next;
                }
                None => return Some((token, after)),
            }
        }
    }
    let end = s.find(char::is_whitespace).unwrap_or(s.len());
    Some((s[..end].to_string(), &s[end..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPORT: &str = "package network\n\
         \n\
         config interface 'loopback'\n\
         \x20option device 'lo'\n\
         \x20option proto 'static'\n\
         \x20list ipaddr '127.0.0.1/8'\n\
         \n\
         config device\n\
         \x20option name 'ethernet'\n\
         \x20option macaddr '02:00:00:00:00:01'\n\
         \n\
         config device 'brmgmt'\n\
         \x20option name 'br-mgmt'\n\
         \x20list ports 'ethernet'\n\
         \x20option note 'it'\\''s'\n";

    #[test]
    fn export_parses_named_anonymous_and_lists() {
        let mut problems = Vec::new();
        let sections = parse_export("network", EXPORT.lines(), &mut problems);
        assert!(problems.is_empty(), "{problems:?}");
        let names: Vec<(&str, &str)> = sections
            .iter()
            .map(|s| (s.name.as_str(), s.section_type.as_str()))
            .collect();
        // @device[0] is the first anonymous device; the named `brmgmt`
        // would be @device[1], because the index counts named sections too
        assert_eq!(
            names,
            vec![
                ("loopback", "interface"),
                ("@device[0]", "device"),
                ("brmgmt", "device"),
            ]
        );
        assert_eq!(
            sections[0].options[0],
            ("device".into(), LiveValue::Scalar("lo".into()))
        );
        assert_eq!(
            sections[0].options[2],
            ("ipaddr".into(), LiveValue::List(vec!["127.0.0.1/8".into()]))
        );
        assert_eq!(
            sections[2].options[1],
            ("ports".into(), LiveValue::List(vec!["ethernet".into()]))
        );
        // a value holding a quote exports as `'it'\''s'` and unescapes
        assert_eq!(
            sections[2].options[2],
            ("note".into(), LiveValue::Scalar("it's".into()))
        );
    }

    #[test]
    fn export_records_what_it_cannot_read_instead_of_guessing() {
        let text = "config a 'x'\n\
                    \x20option a 'v' trailing\n\
                    \x20option k 'again'\n\
                    \x20option k 'third'\n\
                    \x20list k 'now-a-list'\n\
                    garbage line\n";
        let mut problems = Vec::new();
        let sections = parse_export("cfg", text.lines(), &mut problems);
        assert_eq!(sections.len(), 1);
        let joined = problems.join("\n");
        assert!(joined.contains("cfg: trailing content on line"), "{joined}");
        assert!(
            joined.contains("cfg: option `k` appears twice in section x"),
            "{joined}"
        );
        assert!(
            joined.contains("cfg: `k` is both an option and a list in section x"),
            "{joined}"
        );
        assert!(
            joined.contains("cfg: unreadable export line \"garbage line\""),
            "{joined}"
        );
    }

    #[test]
    fn tokens_handle_quotes_escapes_and_bare_words() {
        assert_eq!(
            take_token("'it'\\''s' rest"),
            Some(("it's".to_string(), " rest"))
        );
        assert_eq!(take_token("bare word"), Some(("bare".to_string(), " word")));
        assert_eq!(take_token("'' x"), Some((String::new(), " x")));
        assert_eq!(take_token("'unterminated"), None);
        assert_eq!(take_token("   "), None);
    }

    fn collect_output() -> String {
        "@conwrt begin\n\
         @release 25.12.6\n\
         @packages\n\
         apk-mbedtls\n\
         base-files\n\
         @init\n\
         dnsmasq 1\n\
         odhcpd 1\n\
         nosuchsvc-xyz 0\n\
         @services\n\
         dnsmasq 1 1\n\
         odhcpd 0 0\n\
         @uci\n\
         @config network\n\
         config interface 'lan'\n\
         \x20option device 'br-lan'\n\
         \x20option proto 'dhcp'\n\
         @config-missing mesh11sd\n\
         @digests\n\
         wireless.ap.key 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8\n\
         wireless.other.key -\n\
         @changes\n\
         @conwrt end\n"
            .to_string()
    }

    #[test]
    fn collect_output_parses_into_the_live_model() {
        let live = LiveState::parse(&collect_output());
        assert!(live.parse_errors.is_empty(), "{:?}", live.parse_errors);
        assert_eq!(live.packages.len(), 2);
        assert!(live.packages.contains("base-files"));
        assert_eq!(
            live.init_scripts,
            BTreeSet::from(["dnsmasq".to_string(), "odhcpd".to_string()])
        );
        assert_eq!(
            live.services["dnsmasq"],
            LiveService {
                enabled: true,
                running: true
            }
        );
        assert!(!live.services["odhcpd"].enabled);
        let lan = live.section("network", "lan").expect("lan section");
        assert_eq!(lan.section_type, "interface");
        assert_eq!(
            lan.options,
            vec![
                ("device".to_string(), LiveValue::Scalar("br-lan".into())),
                ("proto".to_string(), LiveValue::Scalar("dhcp".into())),
            ]
        );
        // a config the device does not have is known-empty, not unknown
        assert!(live.uci.contains_key("mesh11sd"));
        assert!(live.section("mesh11sd", "x").is_none());
        assert_eq!(
            live.digests["wireless.ap.key"].as_deref(),
            Some("5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8")
        );
        assert_eq!(live.digests["wireless.other.key"], None);
        assert!(live.staged_changes.is_empty());
        // the release the device reports, not the one a model claims
        assert_eq!(live.release.as_deref(), Some("25.12.6"));
    }

    #[test]
    fn a_positional_reference_resolves_across_named_sections() {
        // parse_export numbers anonymous positions counting named
        // sections of the same type; the lookup must resolve the same
        // way, or a `@type[index]` that lands on a named section is
        // reported missing and present-declarations fail to compile
        let output = "@conwrt begin\n\
                      @uci\n\
                      @config wireless\n\
                      config wifi-iface 'default_radio0'\n\
                      \x20option ssid 'first'\n\
                      config wifi-iface\n\
                      \x20option ssid 'second'\n\
                      @conwrt end\n";
        let live = LiveState::parse(output);
        assert!(live.parse_errors.is_empty(), "{:?}", live.parse_errors);

        let ssid = |section: &str| {
            live.section("wireless", section)
                .and_then(|s| s.options.iter().find(|(name, _)| name == "ssid"))
                .map(|(_, value)| value.clone())
        };
        // named sections are found by name...
        assert_eq!(
            ssid("default_radio0"),
            Some(LiveValue::Scalar("first".into()))
        );
        // ...and by the position the export order gives them: index 0
        // counts the named section, index 1 the anonymous one
        assert_eq!(
            ssid("@wifi-iface[0]"),
            Some(LiveValue::Scalar("first".into()))
        );
        assert_eq!(
            ssid("@wifi-iface[1]"),
            Some(LiveValue::Scalar("second".into()))
        );
        assert!(ssid("@wifi-iface[2]").is_none());
        // a non-existent name still resolves to nothing
        assert!(live.section("wireless", "nosuch").is_none());
    }

    #[test]
    fn a_config_that_exists_but_cannot_be_exported_is_an_error() {
        // `@config-missing` is a known-empty state; `@config-error` is an
        // unreadable one — planning against it must refuse, not report
        // convergence over sections that were never inspected
        let output = collect_output().replace("@config-missing mesh11sd", "@config-error mesh11sd");
        let live = LiveState::parse(&output);
        assert_eq!(
            live.parse_errors,
            vec![
                "config mesh11sd exists on the device but could not be exported (unreadable or \
                 malformed)"
                    .to_string()
            ],
            "{:?}",
            live.uci.keys().collect::<Vec<_>>()
        );
        // the config is still recorded, so the error names a real target
        assert!(live.uci.contains_key("mesh11sd"));
    }

    #[test]
    fn a_device_that_reports_no_release_has_none() {
        // stock firmware: the file is there but says something else, or
        // is absent — the marker line is still printed, with nothing after
        let stock = LiveState::parse("@conwrt begin\n@release \n@conwrt end\n");
        assert!(stock.parse_errors.is_empty(), "{:?}", stock.parse_errors);
        assert_eq!(stock.release, None);
        let snapshot = LiveState::parse("@conwrt begin\n@release SNAPSHOT\n@conwrt end\n");
        assert_eq!(snapshot.release.as_deref(), Some("SNAPSHOT"));
    }

    #[test]
    fn incomplete_or_garbled_output_is_an_error_not_a_state() {
        let truncated = LiveState::parse("junk before\n@conwrt begin\n@packages\nbusybox\n");
        assert_eq!(
            truncated.parse_errors,
            vec![
                "unexpected output \"junk before\"".to_string(),
                "collector output truncated (end marker missing)".to_string(),
            ]
        );

        let empty = LiveState::parse("");
        assert_eq!(
            empty.parse_errors,
            vec!["no collector output (begin marker missing)".to_string()]
        );

        let no_digest =
            LiveState::parse("@conwrt begin\n@digests\nwireless.ap.key \n@conwrt end\n");
        assert_eq!(
            no_digest.parse_errors,
            vec!["the device printed no digest — is sha256sum installed?".to_string()]
        );

        let bad_service =
            LiveState::parse("@conwrt begin\n@services\ndnsmasq yes no\n@conwrt end\n");
        assert_eq!(
            bad_service.parse_errors,
            vec!["unreadable service line \"dnsmasq yes no\"".to_string()]
        );
        assert!(bad_service.services.is_empty());
    }

    #[test]
    fn debug_prints_shapes_and_sizes_never_values() {
        let live = LiveState::parse(&collect_output());
        let shown = format!("{live:?}");
        assert!(shown.contains("network: [lan=interface]"), "{shown}");
        assert!(!shown.contains("br-lan"), "{shown}");
        assert!(!shown.contains("password"), "{shown}");
        let value = LiveValue::Scalar("hunter2".into());
        assert_eq!(format!("{value:?}"), "Scalar(<7 bytes>)");
    }
}
