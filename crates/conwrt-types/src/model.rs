//! Species-level device model types, parsed from `models/*.json`
//! (shared asset with conwrt 1.x — ADR-0001/0009).
//!
//! Unknown fields are ignored on purpose: the JSON Schema keeps
//! `additionalProperties: true` during migration and the de-facto field set
//! is being tightened incrementally (issue #118). Parsing must never reject
//! a model file that the 1.x Python validator accepts.
//!
//! Lossless representation (#118): every field not yet typed lands in
//! `extras` (an order-preserving map), so parsing never drops vendor or
//! bootloader metadata and reserialization is checked against the real
//! corpus by `tests/real_corpus.rs`. Typed fields are the dual-language
//! contract (schema + Python validator + Rust validation must agree —
//! `tests/fixtures/schema-negative/` pins the agreement); evidence-shaped
//! sections stay untyped-but-preserved by decision (see #118).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::ordered_map::OrderedMap;

/// A serial console definition (the typed `serial` section of #118).
///
/// Baud is the field hardware lessons keep proving wrong in prose
/// (AGENTS: NR7101 shipped 115200 in JSON, real hardware speaks 57600) —
/// so it carries a range check both languages enforce identically.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SerialConsole {
    /// Baud rate (1200–921600: everything real hardware speaks).
    pub baud: u32,
    /// Linux console device (e.g. `ttyMSM0`, `ttyS0`).
    pub console_device: String,
    /// Frame/parity notation (e.g. `n81`), when documented.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parity: Option<String>,
    /// Bootloader identification string, when documented.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootloader: Option<String>,
    /// Where the values were verified from (required non-empty evidence trail, #339).
    pub verified_from: String,
    /// Free-form operator note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Vendor/extra keys the schema admits (`additionalProperties: true`)
    /// — preserved in document order like every other section, so
    /// reserialization never corrupts the document (#338 gap 1).
    #[serde(flatten)]
    pub extras: OrderedMap<serde_json::Value>,
}

/// Deserialize an optional field, REJECTING an explicit JSON `null` the
/// way the schema does (type object/array vs null). serde's default
/// `Option` handling conflates null with absent; the schema does not —
/// the two validators disagreed (#338 gap 3).
fn reject_explicit_null<'de, T, D>(
    deserializer: D,
    field: &'static str,
) -> Result<Option<T>, D::Error>
where
    T: serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    struct NullAware<T> {
        field: &'static str,
        _marker: core::marker::PhantomData<T>,
    }

    impl<'de, T> serde::de::Visitor<'de> for NullAware<T>
    where
        T: serde::Deserialize<'de>,
    {
        type Value = Option<T>;

        fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            formatter.write_str("a value or an absent key (explicit null is rejected)")
        }

        fn visit_none<E>(self) -> Result<Option<T>, E>
        where
            E: serde::de::Error,
        {
            // JSON null maps here for serde_json's deserialize_option. The
            // message NAMES the field so schema-negative attribution
            // (manifest `expect` = leaf field name) matches like every
            // other rejection reason.
            let field = self.field;
            Err(E::custom(format_args!(
                "{field}: explicit null is not an absent key — remove the key instead (schema parity, #338)",
            )))
        }

        fn visit_unit<E>(self) -> Result<Option<T>, E>
        where
            E: serde::de::Error,
        {
            let field = self.field;
            Err(E::custom(format_args!(
                "{field}: explicit null is not an absent key — remove the key instead (schema parity, #338)",
            )))
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Option<T>, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            T::deserialize(deserializer).map(Some)
        }
    }

    deserializer.deserialize_option(NullAware {
        field,
        _marker: core::marker::PhantomData,
    })
}

/// Field-specific shims so `deserialize_with` (a bare fn path) can name
/// the field in the rejection message.
fn reject_null_serial_console<'de, D>(deserializer: D) -> Result<Option<SerialConsole>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    reject_explicit_null(deserializer, "serial_console")
}

fn reject_null_warnings<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    reject_explicit_null(deserializer, "warnings")
}

/// A device model definition (`models/{id}.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceModel {
    /// conwrt slug; must match the `models/{id}.json` filename.
    pub id: String,
    /// Vendor / manufacturer display name.
    pub vendor: String,
    /// Human-readable model description.
    pub description: String,
    /// OpenWrt build/flash coordinates.
    pub openwrt: OpenwrtInfo,
    /// Hardware capability tags (validated against the schema enum).
    #[serde(default)]
    pub capabilities: Option<Vec<String>>,
    /// Available flash methods, keyed by method name (e.g. `sysupgrade`,
    /// `recovery-http`). At least one is required by the schema.
    pub flash_methods: Option<BTreeMap<String, FlashMethod>>,
    /// Known OUI prefixes for this model (species-level; never unit MACs).
    #[serde(default)]
    pub mac_oui: Vec<String>,
    /// Typed serial console section (optional; #118). An explicit `null`
    /// is REJECTED, matching the schema (type: object) — absent is fine,
    /// null is not (#338 gap 3).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "reject_null_serial_console"
    )]
    pub serial_console: Option<SerialConsole>,
    /// Operator-facing hard warnings (array of strings; dual-typed #118).
    /// An explicit `null` is REJECTED, matching the schema (type: array).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "reject_null_warnings"
    )]
    pub warnings: Option<Vec<String>>,
    /// Every field not yet typed, in document order — parsing is lossless
    /// and reserialization drops nothing (corpus roundtrip test).
    #[serde(flatten)]
    pub extras: OrderedMap<serde_json::Value>,
}

impl FlashMethod {
    /// Whether this method requires a post-upload TRIGGER request
    /// (GL.iNet-style `trigger_flash_endpoint`/`trigger_endpoint`,
    /// usually GET `/result`) before the device actually starts
    /// flashing. The Python uploader (`dut_recover.py`) performs it;
    /// the Rust firmware recovery twin does NOT (#232 P1 4298093559
    /// — until implemented, executors MUST refuse such profiles
    /// instead of silently uploading a verdict that never flashes).
    #[must_use]
    pub fn requires_trigger(&self) -> bool {
        [
            self.extras.get("trigger_flash_endpoint"),
            self.extras.get("trigger_endpoint"),
        ]
        .iter()
        .any(|v| v.is_some_and(|s| !s.as_str().unwrap_or("").is_empty()))
    }
}

/// OpenWrt target coordinates for a model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenwrtInfo {
    /// OpenWrt target, `target/subtarget` (e.g. `ath79/generic`).
    pub target: String,
    /// OpenWrt DEVICE/DTS name (e.g. `glinet,gl-ar150`).
    pub device: String,
    /// ImageBuilder / ASU profile (e.g. `glinet_gl-ar150`).
    pub profile: String,
    /// OpenWrt version or branch track (e.g. `24`, `25.12.5`).
    pub version: String,
    /// Optional `/tmp/sysinfo/board_name` for auto-detection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_name: Option<String>,
    /// Additional accepted `/tmp/sysinfo/board_name` values — fixtures,
    /// rebrands, and QEMU variants of the same board (checked by the
    /// `conwrt apply` identity gate alongside `board_name`/`device`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_names: Option<Vec<String>>,
    /// Default LAN IP after flashing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_ip: Option<String>,
    /// Untyped openwrt fields, preserved in document order (#118).
    #[serde(flatten)]
    pub extras: OrderedMap<serde_json::Value>,
}

/// One flash method entry.
///
/// Common parameters from the model schema are typed; method-specific extras
/// are intentionally ignored here until the schema tightening (#118) gives
/// them a home.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlashMethod {
    /// What this method does (required by the schema).
    pub description: String,
    /// Recovery-mode IP of the device (e.g. U-Boot recovery server).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_ip: Option<String>,
    /// Client IP to configure on the host side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    /// HTTP upload endpoint for web-upload recovery methods.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_endpoint: Option<String>,
    /// Expected flash duration in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash_time_seconds: Option<u32>,
    /// Silence timeout before declaring the flash stalled, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silence_timeout: Option<u32>,
    /// One-request recovery server class (#241): the recovery HTTP stack
    /// serves exactly ONE request — detection goes ARP-only and the
    /// firmware POST must be that request. Schema parity: boolean.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub one_request_recovery: Option<bool>,

    /// Method-specific parameters (`flash_methods.*.params` and friends),
    /// preserved in document order — the #118 audit's scattered-readers
    /// problem: these now round-trip instead of vanishing.
    #[serde(flatten)]
    pub extras: OrderedMap<serde_json::Value>,
}

impl DeviceModel {
    /// Capability tags (empty when the model declares none).
    #[must_use]
    pub fn capability_tags(&self) -> &[String] {
        self.capabilities.as_deref().unwrap_or(&[])
    }

    /// Parsed OUI prefixes plus any malformed entries (reported, not fatal).
    pub fn parsed_mac_ouis(&self) -> (Vec<crate::mac::OuiPrefix>, Vec<String>) {
        crate::mac::OuiPrefix::parse_all(self.mac_oui.iter().map(String::as_str))
    }

    /// Flash method names, sorted (BTreeMap iteration order).
    pub fn flash_method_names(&self) -> impl Iterator<Item = &String> {
        self.flash_methods
            .as_ref()
            .map(BTreeMap::keys)
            .into_iter()
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal valid model, structurally modeled on `glinet-gl-ar150.json`.
    const MINIMAL: &str = r#"{
        "id": "glinet-gl-ar150",
        "vendor": "GL.iNet",
        "description": "AR150 Mini Router (all variants)",
        "openwrt": {
            "target": "ath79/generic",
            "device": "glinet,gl-ar150",
            "profile": "glinet_gl-ar150",
            "version": "24",
            "default_ip": "192.168.8.1"
        },
        "mac_oui": ["94:83:C4"],
        "flash_methods": {
            "sysupgrade": {
                "description": "SSH sysupgrade from existing OpenWrt",
                "command": "sysupgrade -n /tmp/firmware.bin",
                "exit_code": 246
            }
        },
        "capabilities": ["ethernet", "wifi", "usb"]
    }"#;

    fn parse(s: &str) -> DeviceModel {
        serde_json::from_str(s).expect("fixture should parse")
    }

    #[test]
    fn parses_minimal_model() {
        let m = parse(MINIMAL);
        assert_eq!(m.id, "glinet-gl-ar150");
        assert_eq!(m.openwrt.target, "ath79/generic");
        assert_eq!(m.capability_tags(), ["ethernet", "wifi", "usb"]);
        let methods: Vec<_> = m.flash_method_names().cloned().collect();
        assert_eq!(methods, ["sysupgrade"]);
        // `command`/`exit_code` extras are ignored, not rejected.
        let sys = &m.flash_methods.as_ref().unwrap()["sysupgrade"];
        assert_eq!(sys.description, "SSH sysupgrade from existing OpenWrt");
        assert!(sys.recovery_ip.is_none());
    }

    #[test]
    fn missing_optional_collections_default() {
        let m = parse(
            r#"{"id":"x","vendor":"v","description":"d",
                "openwrt":{"target":"t/t","device":"d","profile":"p","version":"1"},
                "flash_methods":{"m":{"description":"x"}}}"#,
        );
        assert!(m.capabilities.is_none());
        assert!(m.mac_oui.is_empty());
    }

    #[test]
    fn serial_console_vendor_extras_roundtrip() {
        // #338 gap 1: the schema admits additionalProperties in
        // serial_console; the typed projection must not drop them.
        let json = r#"{"id":"x","vendor":"v","description":"d",
            "openwrt":{"target":"t/t","device":"d","profile":"p","version":"1"},
            "flash_methods":{"m":{"description":"x"}},
            "serial_console":{"baud":57600,"console_device":"ttyS0",
                              "verified_from":"live unit /proc/consoles",
                              "voltage":"3.3","connector":"RJ45"}}"#;
        let value: serde_json::Value = serde_json::from_str(json).unwrap();
        let model: DeviceModel = serde_json::from_value(value.clone()).unwrap();
        let roundtripped = serde_json::to_value(&model).unwrap();
        assert_eq!(
            roundtripped.get("serial_console"),
            value.get("serial_console"),
            "serial_console vendor keys must survive the typed projection"
        );
    }

    #[test]
    fn explicit_null_serial_console_rejected() {
        // #338 gap 3: schema rejects "serial_console": null (type object);
        // the Rust parse must reject it too, not read it as absent.
        let bad = r#"{"id":"x","vendor":"v","description":"d",
            "openwrt":{"target":"t/t","device":"d","profile":"p","version":"1"},
            "flash_methods":{"m":{"description":"x"}},
            "serial_console":null}"#;
        let err = serde_json::from_str::<DeviceModel>(bad).unwrap_err();
        assert!(err.to_string().contains("explicit null"));
    }

    #[test]
    fn explicit_null_warnings_rejected() {
        let bad = r#"{"id":"x","vendor":"v","description":"d",
            "openwrt":{"target":"t/t","device":"d","profile":"p","version":"1"},
            "flash_methods":{"m":{"description":"x"}},
            "warnings":null}"#;
        let err = serde_json::from_str::<DeviceModel>(bad).unwrap_err();
        assert!(err.to_string().contains("explicit null"));
    }

    #[test]
    fn missing_required_field_fails_to_parse() {
        let bad = r#"{"id":"x","vendor":"v","description":"d",
            "flash_methods":{"m":{"description":"x"}}}"#;
        assert!(serde_json::from_str::<DeviceModel>(bad).is_err());
    }
}

#[cfg(test)]
mod trigger_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn method_with(extra_key: &str, extra_val: &str) -> FlashMethod {
        let mut extras = OrderedMap::new();
        extras.insert(
            extra_key.into(),
            serde_json::Value::String(extra_val.into()),
        );
        FlashMethod {
            description: "x".into(),
            recovery_ip: None,
            client_ip: None,
            upload_endpoint: Some("/upload".into()),
            flash_time_seconds: None,
            silence_timeout: None,
            one_request_recovery: None,
            extras,
        }
    }

    #[test]
    fn gl_style_trigger_flagged() {
        assert!(method_with("trigger_flash_endpoint", "/result").requires_trigger());
        assert!(method_with("trigger_endpoint", "/result").requires_trigger());
    }

    #[test]
    fn one_request_recovery_flag_parses_and_roundtrips() {
        // #241: the one-request class flag must survive the typed
        // projection (schema parity: boolean on flash_methods.*).
        let json = r#"{"id":"x","vendor":"v","description":"d",
            "openwrt":{"target":"t/t","device":"d","profile":"p","version":"1"},
            "flash_methods":{"recovery-http":{
                "description":"x","one_request_recovery":true}}}"#;
        let value: serde_json::Value = serde_json::from_str(json).unwrap();
        let model: DeviceModel = serde_json::from_value(value.clone()).unwrap();
        let fm = &model.flash_methods.as_ref().unwrap()["recovery-http"];
        assert_eq!(fm.one_request_recovery, Some(true));
        assert_eq!(
            serde_json::to_value(&model).unwrap().get("flash_methods"),
            value.get("flash_methods"),
            "the flag must roundtrip without loss"
        );
    }

    #[test]
    fn no_trigger_stays_false() {
        // the plain U-Boot shape (verdict in the upload response itself)
        assert!(!method_with("upload_field", "firmware").requires_trigger());
    }

    #[test]
    fn empty_trigger_is_absent() {
        // an explicitly-empty value means "no trigger" — same as absent
        assert!(!method_with("trigger_flash_endpoint", "").requires_trigger());
    }

    #[test]
    fn every_model_json_parses_predicate() {
        // the trigger-requiring models in the repo must be detectable
        let gl = std::fs::read_to_string("../../models/glinet-mt3000.json").unwrap();
        let model: DeviceModel = serde_json::from_str(&gl).unwrap();
        let any = model
            .flash_methods
            .as_ref()
            .map(|m| m.values().any(|f| f.requires_trigger()))
            .unwrap_or(false);
        assert!(any, "MT3000 must parse as trigger-requiring");
        let _ = BTreeMap::<String, String>::new(); // keep import used if unused above
    }
}
