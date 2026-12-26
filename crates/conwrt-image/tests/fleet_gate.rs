//! The fleet-secret gate against the table the Python gate is held to too
//! (`tests/fixtures/fleet_gate.json`, read by
//! `tests/test_fleet_secret_gate.py` on that side): one table, two
//! implementations, the same answer required of both. Rust decides from
//! values alone, so nothing here opens a socket.

use conwrt_image::fleet_gate::{asu_is_self_hosted, defaults_carry_fleet_secret};
use serde::Deserialize;

#[derive(Deserialize)]
struct OriginCase {
    id: String,
    base: String,
    listed: String,
    self_hosted: bool,
}

#[derive(Deserialize)]
struct ScriptCase {
    id: String,
    text: String,
    carries: bool,
}

#[derive(Deserialize)]
struct Table {
    origins: Vec<OriginCase>,
    scripts: Vec<ScriptCase>,
}

fn table() -> Table {
    serde_json::from_str(include_str!("fixtures/fleet_gate.json")).expect("the gate table parses")
}

#[test]
fn every_origin_case_agrees_with_the_table() {
    let cases = table().origins;
    assert!(cases.len() >= 50, "the table shrank: {}", cases.len());
    for case in cases {
        let OriginCase {
            id,
            base,
            listed,
            self_hosted,
        } = case;
        let listed = (!listed.is_empty()).then_some(listed.as_str());
        assert_eq!(
            asu_is_self_hosted(&base, listed),
            self_hosted,
            "{id}: base {base:?}, listed {listed:?}"
        );
    }
}

#[test]
fn every_script_case_agrees_with_the_table() {
    let cases = table().scripts;
    assert!(cases.len() >= 20, "the table shrank: {}", cases.len());
    for case in cases {
        let ScriptCase { id, text, carries } = case;
        assert_eq!(
            defaults_carry_fleet_secret(&text),
            carries,
            "{id}: {text:?}"
        );
    }
}
