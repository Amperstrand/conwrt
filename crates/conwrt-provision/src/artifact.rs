//! An artifact an envelope places on the device — the ONE implementation
//! of its steps (docs/PROVISION-V1.md, "Artifacts").
//!
//! The envelope builder seals [`Artifact::steps`] and the lifecycle test
//! runs that same text. A test that ran its own copy proved the copy
//! (#1382): it passed on a host whose coreutils has `install`, while a
//! stock OpenWrt has no such applet, so on a device the steps died with
//! `install: not found` and no artifact ever landed.
//!
//! Every command the steps run is in OpenWrt's DEFAULT BusyBox
//! (`package/utils/busybox/Config-defaults.in`, read on 24.10, 25.12
//! and main): `mkdir`, `sha256sum`, `cp`, `chmod`, `mv`, `rm`. `INSTALL`
//! is `n` on all three. `uclient-fetch` is not an applet — it is the
//! fetcher every OpenWrt image ships, with `wget` linked to it; `curl`
//! is the host's.
//!
//! MUST be refused by [`Artifact::parse`] — each is a row in the tests:
//!
//! - a digest that is not 64 hex characters
//! - a name that is empty, or outside `[A-Za-z0-9._-]`, or `.` or `..`
//! - a dest that is relative, or holds a quote or a space
//! - a mode that is not octal, or above `0777`
//! - a spec without exactly four parts
//!
//! MUST stay accepted:
//!
//! - a hidden name (`.hook`), a dotted one (`tollgate-wrt`), `0755`, `0644`

use crate::envelope::PayloadCheck;

/// One artifact placement: the bytes `sha256` names, installed as
/// `dest/name` with `mode`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    sha256: String,
    name: String,
    dest: String,
    mode: u32,
}

impl Artifact {
    /// Parse `sha256:name:dest:mode`.
    ///
    /// The name must be a plain token (`[A-Za-z0-9._-]`, neither `.` nor
    /// `..`) and the dest an absolute path without quotes — anything else
    /// is refused rather than quoted into a device-side script (fail
    /// closed: there is no shell-injection surface to quote your way out
    /// of).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let parts: Vec<&str> = spec.split(':').collect();
        if parts.len() != 4 {
            return Err(format!(
                "expected sha256:name:dest:mode ({} parts)",
                parts.len()
            ));
        }
        let [sha256, name, dest, mode] = [parts[0], parts[1], parts[2], parts[3]];
        if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("the digest must be 64 hex characters".into());
        }
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return Err("the name must be [A-Za-z0-9._-]".into());
        }
        // the charset above admits both, and each names a directory:
        // `dest/..` is not a file this could ever place
        if matches!(name, "." | "..") {
            return Err("the name must not be `.` or `..` (it names the file)".into());
        }
        if !dest.starts_with('/') || dest.contains('\'') || dest.contains(' ') {
            return Err("the dest must be an absolute path without quotes or spaces".into());
        }
        let mode: u32 = u32::from_str_radix(mode, 8)
            .map_err(|_| format!("the mode must be octal digits, got {mode:?}"))?;
        if mode > 0o777 {
            return Err("the mode must be <= 0o777".into());
        }
        Ok(Self {
            sha256: sha256.to_ascii_lowercase(),
            name: name.to_string(),
            dest: dest.to_string(),
            mode,
        })
    }

    /// The digest the bytes must hash to (lower case: the name of the
    /// store's `artifacts/<sha256>` file).
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// The file name the artifact is installed as.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Where the artifact lands: `dest/name`.
    #[must_use]
    pub fn target(&self) -> String {
        format!("{}/{}", self.dest, self.name)
    }

    /// Where the bytes are fetched to before they are placed: one file
    /// per artifact name under `/tmp`. A run that stops at the digest
    /// check leaves it there; the next run overwrites it.
    #[must_use]
    pub fn temp(&self) -> String {
        format!("/tmp/conwrt-provision.{}", self.name)
    }

    /// The steps: fetch from the provisioning server, verify the
    /// fleet-signed digest, place the file, prove it by digest.
    ///
    /// Nothing is written outside `/tmp` until the digest has checked
    /// out: a fetch that fails, or bytes that do not match, leave only
    /// the fetched copy in `/tmp` — not even the dest directory. A
    /// target that is a directory is refused before anything is fetched.
    ///
    /// Placement is a rename. The verified bytes are copied and mode-set
    /// as `<target>.new`, then moved over `<target>`: a process running
    /// the old file keeps its inode, and a run stopped mid-copy leaves at
    /// most a `.new` the next run overwrites — never half a target.
    ///
    /// The caller puts these FIRST in the apply script
    /// (`conwrt_core::plan::render_apply_script_windowed_with`): the
    /// script's `CONWRT_PROVISION_SERVER` is the agent transport's base
    /// URL, and a fetch that fails there has touched nothing.
    #[must_use]
    pub fn steps(&self) -> String {
        let name = &self.name;
        let sha = &self.sha256;
        let temp = self.temp();
        let target = self.target();
        let url = format!("$CONWRT_PROVISION_SERVER/artifact/{sha}");
        format!(
            "\n# --- artifact {name}: fleet-signed digest {sha} ---\n\
             test ! -d '{target}' || {{ echo \"conwrt-provision: '{target}' is a directory\" >&2; exit 1; }}\n\
             uclient-fetch -q -O '{temp}' \"{url}\" 2>/dev/null \\\n\
             || wget -q -O '{temp}' \"{url}\" \\\n\
             || curl -fsS -o '{temp}' \"{url}\"\n\
             echo '{sha}  {temp}' | sha256sum -c -\n\
             mkdir -p '{dest}'\n\
             cp '{temp}' '{target}.new'\n\
             chmod {mode:o} '{target}.new'\n\
             mv -f '{target}.new' '{target}'\n\
             rm -f '{temp}'\n",
            dest = self.dest,
            mode = self.mode,
        )
    }

    /// The check: the placed file hashes to the digest.
    #[must_use]
    pub fn check(&self) -> PayloadCheck {
        PayloadCheck {
            description: format!("{} is the fleet-signed artifact", self.target()),
            command: format!(
                "test \"$(sha256sum '{}' | cut -d' ' -f1)\" = '{}'",
                self.target(),
                self.sha256
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Artifact;

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// The first word of every command the steps run — a line yields one
    /// per `||`, `|` and `;` segment, so nothing can hide behind a
    /// fallback. `install` is in this list's place to be missing.
    fn command_words(steps: &str) -> Vec<String> {
        steps
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .flat_map(|line| line.split(['|', ';', '{', '}']))
            .filter_map(|segment| segment.split_whitespace().next().map(str::to_string))
            .collect()
    }

    #[test]
    fn the_steps_use_only_what_a_stock_openwrt_has() {
        // OpenWrt's default BusyBox: INSTALL=n, MV=y CP=y CHMOD=y
        // SHA256SUM=y (package/utils/busybox/Config-defaults.in, 24.10,
        // 25.12 and main). The steps passed an end-to-end test on a host
        // with coreutils while they could not have run on a device.
        let steps = Artifact::parse(&format!("{SHA}:backend:/usr/bin:755"))
            .unwrap()
            .steps();
        let words = command_words(&steps);
        assert_eq!(
            words,
            [
                "test", // test ! -d target (reads, writes nothing)
                "echo", // … || { echo …; exit 1; }
                "exit",
                "uclient-fetch",
                "wget",
                "curl",
                "echo", // echo sha | sha256sum -c -
                "sha256sum",
                // nothing before this line writes outside /tmp
                "mkdir", // mkdir -p dest
                "cp",
                "chmod",
                "mv",
                "rm",
            ]
            .map(String::from),
            "{steps}"
        );
        assert!(!steps.contains("install"), "{steps}");
    }

    #[test]
    fn the_steps_fetch_verify_and_place_by_rename() {
        let artifact = Artifact::parse(&format!("{SHA}:tollgate-wrt:/usr/bin:755")).unwrap();
        let steps = artifact.steps();
        let route = format!("\"$CONWRT_PROVISION_SERVER/artifact/{SHA}\"");
        assert!(steps.contains(&route), "{steps}");
        // the digest is checked BEFORE the first write outside /tmp
        let checked = steps.find("sha256sum -c -").expect("the digest check");
        let first_write = steps.find("mkdir -p").expect("mkdir");
        assert!(checked < first_write, "{steps}");
        let verified =
            format!("echo '{SHA}  /tmp/conwrt-provision.tollgate-wrt' | sha256sum -c -\n");
        assert!(steps.contains(&verified), "{steps}");
        assert!(
            steps.contains("cp '/tmp/conwrt-provision.tollgate-wrt' '/usr/bin/tollgate-wrt.new'\n"),
            "{steps}"
        );
        assert!(
            steps.contains("chmod 755 '/usr/bin/tollgate-wrt.new'\n"),
            "{steps}"
        );
        assert!(
            steps.contains("mv -f '/usr/bin/tollgate-wrt.new' '/usr/bin/tollgate-wrt'\n"),
            "{steps}"
        );
        assert_eq!(artifact.target(), "/usr/bin/tollgate-wrt");
    }

    /// MUST be refused: what the builder may not seal, by the message.
    const REFUSED: [(&str, &str); 10] = [
        (
            "not-a-sha:backend:/usr/bin:755",
            "the digest must be 64 hex characters",
        ),
        (
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg:backend:/usr/bin:755",
            "the digest must be 64 hex characters",
        ),
        ("…sha…::/usr/bin:755", "the name must be [A-Za-z0-9._-]"),
        (
            "…sha…:back end:/usr/bin:755",
            "the name must be [A-Za-z0-9._-]",
        ),
        (
            "…sha…:../usr/bin:755",
            "expected sha256:name:dest:mode (3 parts)",
        ),
        (
            "…sha…:.:/usr/bin:755",
            "the name must not be `.` or `..` (it names the file)",
        ),
        (
            "…sha…:..:/usr/bin:755",
            "the name must not be `.` or `..` (it names the file)",
        ),
        (
            "…sha…:backend:usr/bin:755",
            "the dest must be an absolute path without quotes or spaces",
        ),
        (
            "…sha…:backend:/usr/bin:9999",
            "the mode must be octal digits, got \"9999\"",
        ),
        ("…sha…:backend:/usr/bin:1000", "the mode must be <= 0o777"),
    ];

    /// MUST be accepted: the builder seals each of these.
    const ACCEPTED: [&str; 5] = [
        "…sha…:.hook:/etc/hotplug.d/iface:0644",
        "…sha…:tollgate-wrt:/usr/bin:0755",
        "…sha…:a-b_C.d:/usr/libexec:644",
        "…sha…:backend:/usr/bin:0",
        "…UPPER-SHA…:backend:/usr/bin:755",
    ];

    #[test]
    fn every_refused_spec_is_refused_by_name() {
        for (spec, message) in REFUSED {
            let spec = spec.replace("…sha…", SHA);
            let error = Artifact::parse(&spec).expect_err(&spec);
            assert!(error.contains(message), "{spec:?} → {error:?}");
        }
    }

    #[test]
    fn every_accepted_spec_seals() {
        for spec in ACCEPTED {
            let spec = spec
                .replace("…sha…", SHA)
                .replace("…UPPER-SHA…", &SHA.to_uppercase());
            let artifact = Artifact::parse(&spec).unwrap_or_else(|e| panic!("{spec:?} → {e}"));
            // a digest in capitals still names the store's file
            assert_eq!(artifact.sha256(), SHA);
        }
    }
}
