//! The `secret://kms/<id>/<purpose>` reference against the table the Python
//! client is held to too (`tests/fixtures/kms_reference.json`, read by
//! `tests/test_kms_client.py` on that side).
//!
//! * `references` — one table, two parsers: `SecretRef::parse` here,
//!   `conwrt.kms.parse_reference` there, and the same answer required of
//!   both. A row names the identifier and the purpose a reference parses
//!   to, or `null` twice for one that is refused. Only a `secret://kms/`
//!   reference, or a string neither parser knows as any reference, can be
//!   a row here.
//! * `other_schemes` — where the two answer differently BY DESIGN: a
//!   reference of a scheme this parser knows and the Python plan layer
//!   does not (it has no `env` or `file` scheme). A file reference names a
//!   path, and a path is a path whatever its components look like — so
//!   `secret://file/mac:020000000001/wg` is a file reference here, and no
//!   key service reference there. `rust` is the URI the reference parses
//!   to here, or `null` when the other scheme's own rule refuses it; the
//!   Python parser refuses every row, as no key service reference.
//!
//! Read with `serde_json` alone: this crate's tests take no `serde` of
//! their own (the way `tests/compile.rs` reads no table).

use conwrt_profiles::SecretRef;

/// The shared table.
fn read_table() -> serde_json::Value {
    serde_json::from_str(include_str!("fixtures/kms_reference.json"))
        .expect("the reference table parses")
}

/// Every row of `references` as `(reference, id, purpose)`.
fn cases() -> Vec<(String, Option<String>, Option<String>)> {
    let table = read_table();
    table["references"]
        .as_array()
        .expect("the table holds a `references` array")
        .iter()
        .map(|case| {
            let field = |name: &str| case[name].as_str().map(str::to_string);
            (
                field("reference").expect("a row names its reference"),
                field("id"),
                field("purpose"),
            )
        })
        .collect()
}

#[test]
fn every_reference_case_agrees_with_the_table() {
    let cases = cases();
    assert!(cases.len() >= 40, "the table shrank: {}", cases.len());
    for (reference, id, purpose) in cases {
        match (SecretRef::parse(&reference), id, purpose) {
            (Ok(parsed @ SecretRef::Kms { .. }), Some(id), Some(purpose)) => {
                assert_eq!(parsed, SecretRef::Kms { id, purpose }, "{reference}");
                // The URI form is the reference itself, character for character.
                assert_eq!(parsed.as_uri(), reference);
                assert_eq!(parsed.target(), None, "{reference}");
            }
            (Err(why), None, None) => {
                assert!(!why.is_empty(), "{reference}: an empty refusal");
                assert!(
                    why.contains(&format!("{reference:?}")),
                    "{reference}: {why}"
                );
            }
            (parsed, id, purpose) => {
                panic!("{reference}: parsed as {parsed:?} for id {id:?}, purpose {purpose:?}")
            }
        }
    }
}

#[test]
fn the_other_schemes_parse_as_the_table_says() {
    let table = read_table();
    let rows = table["other_schemes"]
        .as_array()
        .expect("the table holds an `other_schemes` array");
    assert!(!rows.is_empty(), "the table names no other scheme");
    let (mut accepted, mut refused) = (0, 0);
    for row in rows {
        let reference = row["reference"]
            .as_str()
            .expect("a row names its reference");
        let expected = row["rust"].as_str();
        match (SecretRef::parse(reference), expected) {
            (Ok(parsed), Some(uri)) => {
                // Another scheme of this parser, kept whole: never a key
                // service reference, whatever its components look like.
                assert!(
                    matches!(parsed, SecretRef::Env(_) | SecretRef::File(_)),
                    "{reference}: {parsed:?}"
                );
                assert_eq!(parsed.as_uri(), uri, "{reference}");
                accepted += 1;
            }
            (Err(why), None) => {
                // The other scheme's own rule refuses it — and names it.
                assert!(
                    why.contains(&format!("{reference:?}")),
                    "{reference}: {why}"
                );
                refused += 1;
            }
            (parsed, expected) => {
                panic!("{reference}: parsed as {parsed:?} for {expected:?}")
            }
        }
    }
    // Both kinds are in the table, so neither arm above went unexercised.
    assert!(
        accepted > 0 && refused > 0,
        "accepted {accepted}, refused {refused}"
    );
}
