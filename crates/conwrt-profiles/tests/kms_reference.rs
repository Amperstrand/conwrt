//! The `secret://kms/<id>/<purpose>` reference against the table the Python
//! client is held to too (`tests/fixtures/kms_reference.json`, read by
//! `tests/test_kms_client.py` on that side): one table, two parsers —
//! `SecretRef::parse` here, `conwrt.kms.parse_reference` there — and the
//! same answer required of both. A row names the identifier and the purpose
//! a reference parses to, or null twice for one that is refused.

use conwrt_profiles::SecretRef;
use serde::Deserialize;

#[derive(Deserialize)]
struct ReferenceCase {
    reference: String,
    id: Option<String>,
    purpose: Option<String>,
}

#[derive(Deserialize)]
struct Table {
    references: Vec<ReferenceCase>,
}

fn table() -> Table {
    serde_json::from_str(include_str!("fixtures/kms_reference.json"))
        .expect("the reference table parses")
}

#[test]
fn every_reference_case_agrees_with_the_table() {
    let cases = table().references;
    assert!(cases.len() >= 40, "the table shrank: {}", cases.len());
    for ReferenceCase {
        reference,
        id,
        purpose,
    } in cases
    {
        match (SecretRef::parse(&reference), id, purpose) {
            (Ok(parsed @ SecretRef::Kms { .. }), Some(id), Some(purpose)) => {
                assert_eq!(
                    parsed,
                    SecretRef::Kms {
                        id: id.clone(),
                        purpose: purpose.clone()
                    },
                    "{reference}"
                );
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
