//! Keeps the hand-written tables in step with the embedded profiles.
//!
//! `docs/zycast/compatibility-matrix.md` and the status table in
//! `docs/zycast/device-status.md` are written by hand, and a hand-written table
//! drifts: after the LTE5388-M804 transfer was accepted, the matrix still said
//! "acceptance unconfirmed". These tests pin the mechanical cells to the registry,
//! so a profile edit without the matching table edit fails here and names the cell.

use conwrt_zycast::registry;
use conwrt_zycast::sim;

const MATRIX: &str = include_str!("../../../docs/zycast/compatibility-matrix.md");
const STATUS: &str = include_str!("../../../docs/zycast/device-status.md");
const STATUS_START: &str = "<!-- status-table-start -->";
const STATUS_END: &str = "<!-- status-table-end -->";
const FAMILIES_HEADING: &str = "## Bootloader families";

/// Split `| a | b | c |` into its cells. A cell must not contain " | ".
fn cells(line: &str) -> Vec<&str> {
    let inner = line.strip_prefix("| ").expect("row starts with '| '");
    let inner = inner.strip_suffix(" |").expect("row ends with ' |'");
    inner.split(" | ").collect()
}

/// Every table row of `doc`, header and separator excluded.
fn rows(doc: &str) -> impl Iterator<Item = Vec<&str>> {
    doc.lines()
        .filter(|l| l.starts_with("| ") && !l.starts_with("| ---"))
        .map(cells)
}

fn find_row<'a>(doc: &'a str, first: &str, what: &str) -> Vec<&'a str> {
    let hits: Vec<Vec<&str>> = rows(doc).filter(|c| c[0] == first).collect();
    assert_eq!(
        hits.len(),
        1,
        "{what}: expected exactly one row starting with `| {first} |`, found {}",
        hits.len()
    );
    hits.into_iter().next().unwrap()
}

fn first_token(cell: &str) -> &str {
    cell.split_whitespace().next().unwrap_or("")
}

fn data_rows(doc: &str) -> impl Iterator<Item = Vec<&str>> {
    rows(doc).filter(|c| c[0] != "model" && c[0] != "family")
}

fn sorted_models(doc: &str) -> Vec<String> {
    let mut models: Vec<String> = data_rows(doc).map(|c| c[0].to_string()).collect();
    models.sort();
    models
}

fn sorted_profile_models() -> Vec<String> {
    let mut models: Vec<String> = registry::all()
        .iter()
        .map(|p| p.model.to_string())
        .collect();
    models.sort();
    models
}

fn assert_pinned_cells(row: &[&str], p: &conwrt_zycast::profile::Profile, what: &str) {
    assert_eq!(
        row[1],
        p.evidence.grade.to_string(),
        "{what}: {} grade",
        p.model
    );
    assert_eq!(
        row[2], p.zycast.bootloader_family,
        "{what}: {} bootloader family",
        p.model
    );
    let cap = p
        .zycast
        .max_image_bytes
        .map(|n| format!("{n:#x}"))
        .unwrap_or_else(|| "unknown".to_string());
    assert_eq!(row[5], cap, "{what}: {} size cap", p.model);
    assert_eq!(
        row[6],
        if p.zycast.signature_gate { "yes" } else { "no" },
        "{what}: {} signature gate",
        p.model
    );
    // #1321: the simulator cell means "simulate runs to completion", not
    // merely "the profile carries geometry": a profile with no write
    // target for a supported image type refuses every file (EX5601-T0,
    // WSM20), which an ✔ must not hide.
    let simulator = if sim::effective_flash_geometry(p).is_some()
        && p.zycast
            .supported_types
            .iter()
            .any(|ty| p.zycast.write_map.get(ty).is_some_and(|t| !t.is_empty()))
    {
        "✔"
    } else {
        "✖"
    };
    assert_eq!(row[8], simulator, "{what}: {} simulator", p.model);
}

#[test]
fn matrix_cells_match_the_profiles() {
    let table = MATRIX.split(FAMILIES_HEADING).next().unwrap();
    for p in registry::all() {
        let row = find_row(table, &p.model, "compatibility matrix");
        assert_eq!(
            row.len(),
            10,
            "compatibility matrix: {} column count",
            p.model
        );
        assert_pinned_cells(&row, p, "compatibility matrix");
    }
}

#[test]
fn matrix_lists_every_profile_once_and_nothing_else() {
    let table = MATRIX.split(FAMILIES_HEADING).next().unwrap();
    assert_eq!(sorted_models(table), sorted_profile_models());
}

#[test]
fn every_family_record_has_a_matrix_row() {
    let table = MATRIX.split(FAMILIES_HEADING).nth(1).unwrap();
    for family in &registry::fingerprints().families {
        let row = find_row(table, &family.id, "family table");
        assert_eq!(row.len(), 5, "family table: {} column count", family.id);
        assert_eq!(
            first_token(row[1]),
            if family.multicast_receiver {
                "✔"
            } else {
                "✖"
            },
            "family table: {} receiver",
            family.id
        );
        assert_eq!(
            first_token(row[2]),
            if family.signature_gate { "yes" } else { "no" },
            "family table: {} signature gate",
            family.id
        );
    }
}

#[test]
fn status_table_grades_match_the_profiles() {
    let scope = STATUS
        .split(STATUS_START)
        .nth(1)
        .expect("device-status.md has the status-table-start marker");
    let scope = scope
        .split(STATUS_END)
        .next()
        .expect("device-status.md has the status-table-end marker");
    for p in registry::all() {
        let row = find_row(scope, &p.model, "status table");
        assert_eq!(
            row[1],
            p.evidence.grade.to_string(),
            "status table: {} grade",
            p.model
        );
    }
    assert_eq!(sorted_models(scope), sorted_profile_models());
}
