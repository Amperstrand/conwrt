//! Byte-exact compatibility tests against the upstream C reference
//! implementations (`zycast.c`, `zytrx.c` from OpenWrt firmware-utils,
//! GPL-2.0-only, fetched verbatim into `tests/oracle/`).
//!
//! What these tests pin down:
//!
//! 1. **Sender wire format** — our Rust sender produces *byte-identical*
//!    datagram streams to the reference C sender for the same input
//!    image, country code and flags. The C tool is compiled and run with
//!    an `LD_PRELOAD` shim (`tests/oracle/record_shim.c`) that records
//!    every MSG_MORE-corked datagram to a file instead of sending it, so
//!    the comparison needs no network privileges and no multicast route.
//! 2. **Receiver compatibility** — the stream produced by the *reference
//!    C sender* is accepted by our profile-driven receiver simulator,
//!    which flashes it to both firmware partitions of the virtual NAND
//!    (including relocation around the factory bad block observed on real
//!    NR7101 hardware at 0x440000).
//! 3. **zytrx image builder** — our `HDR0` header builder is
//!    byte-identical to the output of the compiled reference `zytrx`
//!    tool for the same board and version.
//!
//! The tests are skipped (with an explanatory message) when no C compiler
//! is available.

use conwrt_protocols::zycast_wire::ImageType;
use conwrt_protocols::zytrx::ZytrxHeader;
use conwrt_zycast::registry;
use conwrt_zycast::sim::{ReceiverSim, make_test_image};
use conwrt_zycast::transport::{RecordIter, RecordSink, read_records};
use conwrt_zycast::zycast::{FileInput, LoopPolicy, NoPacer, SendOptions, build_plan, execute};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::AtomicBool;

const ORACLE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/oracle");

fn cc() -> Option<&'static str> {
    ["cc", "gcc", "clang"]
        .into_iter()
        .find(|&c| Command::new(c).arg("--version").output().is_ok())
        .map(|v| v as _)
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("conwrt-oracle-{}-{}", name, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Fixture payload for the zytrx builder: a deterministic, non-trivial
/// pattern that exercises the CRCs.
fn fixture_payload(len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(len);
    let mut x: u32 = 0x1234_5678;
    for _ in 0..len {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        v.push((x >> 24) as u8);
    }
    v
}

#[test]
fn zycast_sender_matches_c_reference_byte_for_byte() {
    let Some(cc) = cc() else {
        eprintln!("skipping: no C compiler available");
        return;
    };
    let dir = tmpdir("send");
    let nr7101 = registry::get("nr7101").expect("nr7101 profile").clone();
    let version = "1.00(ABUV.10)C0";
    let image = make_test_image(&nr7101, 40_000, version);
    let image_path = dir.join("image.bin");
    std::fs::write(&image_path, &image).unwrap();

    // datagrams per pass: ceil(image_len / 1024)
    let per_pass = image.len().div_ceil(1024) as i64;

    // --- reference C sender, recorded via LD_PRELOAD -------------------
    let zycast_bin = dir.join("zycast_ref");
    let shim = dir.join("librecord_shim.so");
    let status = Command::new(cc)
        .args(["-O2", "-o"])
        .arg(&zycast_bin)
        .arg(format!("{}/zycast.c", ORACLE_DIR))
        .status()
        .unwrap();
    assert!(status.success(), "compiling reference zycast.c failed");
    let status = Command::new(cc)
        .args(["-shared", "-fPIC", "-O2", "-o"])
        .arg(&shim)
        .arg(format!("{}/record_shim.c", ORACLE_DIR))
        .status()
        .unwrap();
    assert!(status.success(), "compiling record shim failed");

    let c_stream = dir.join("c.stream");
    let out = Command::new(&zycast_bin)
        .env("LD_PRELOAD", &shim)
        .env("ZYCAST_RECORD", &c_stream)
        .env("ZYCAST_MAX_RECORDS", per_pass.to_string())
        .args(["-t", "1", "-f"])
        .arg(&image_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "reference zycast failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let c_records = read_records(&c_stream).unwrap();
    assert_eq!(c_records.len() as i64, per_pass);

    // --- our sender, one pass, recorded -------------------------------
    let mut rust_stream: Vec<u8> = Vec::new();
    {
        let plan = build_plan(
            &nr7101,
            vec![FileInput {
                image_type: ImageType::Ras,
                image: conwrt_zycast::image::LoadedImage {
                    path: image_path.display().to_string(),
                    kind: conwrt_zycast::image::classify(&image).unwrap(),
                    data: image.clone(),
                },
            }],
            SendOptions {
                source_port: 0,
                loops: LoopPolicy::Fixed(1),
                ..SendOptions::default()
            },
            &Default::default(),
        )
        .expect("plan");
        let mut sink = RecordSink::new(&mut rust_stream).unwrap();
        let cancel = AtomicBool::new(false);
        let mut pacer = NoPacer;
        execute(&plan, &mut sink, &cancel, &mut pacer).unwrap();
        sink.finish().unwrap();
    }
    let mut rust_records = Vec::new();
    {
        let mut it = RecordIter::new(&rust_stream[..]).unwrap();
        while let Some(d) = it.next_datagram().unwrap() {
            rust_records.push(d);
        }
    }
    assert_eq!(rust_records.len(), c_records.len());

    // byte-for-byte comparison, with context on the first divergence
    for (i, (c, r)) in c_records.iter().zip(rust_records.iter()).enumerate() {
        if c != r {
            let h = conwrt_protocols::zycast_wire::Header::parse(c).unwrap();
            panic!(
                "datagram {} differs\n C: {} bytes: {:02x?}\n R: {} bytes: {:02x?}\nfirst C header field dump: {:?}",
                i,
                c.len(),
                &c[..c.len().min(40)],
                r.len(),
                &r[..r.len().min(40)],
                h
            );
        }
    }
    println!(
        "oracle: {} datagrams byte-identical between C zycast and conwrt sender",
        c_records.len()
    );
}

#[test]
fn reference_c_stream_flashes_the_simulator() {
    let Some(cc) = cc() else {
        eprintln!("skipping: no C compiler available");
        return;
    };
    let dir = tmpdir("rx");
    let nr7101 = registry::get("nr7101").expect("nr7101 profile").clone();
    // Large enough that the write crosses the factory bad block at
    // 0x440000 observed on real hardware (the original NR7101 flash was
    // 16.5 MB; 3.5 MB already spans past it).
    let image = make_test_image(&nr7101, 3_500_000, "1.00(ABUV.10)C0");
    let image_path = dir.join("image.bin");
    std::fs::write(&image_path, &image).unwrap();
    let per_pass = image.len().div_ceil(1024) as i64;

    let zycast_bin = dir.join("zycast_ref");
    let shim = dir.join("librecord_shim.so");
    let status = Command::new(cc)
        .args(["-O2", "-o"])
        .arg(&zycast_bin)
        .arg(format!("{}/zycast.c", ORACLE_DIR))
        .status()
        .unwrap();
    assert!(status.success(), "compiling reference zycast.c failed");
    let status = Command::new(cc)
        .args(["-shared", "-fPIC", "-O2", "-o"])
        .arg(&shim)
        .arg(format!("{}/record_shim.c", ORACLE_DIR))
        .status()
        .unwrap();
    assert!(status.success(), "compiling record shim failed");

    // Two full passes from the reference sender (simulating the field
    // procedure: receiver powers on while the sender is already looping;
    // the second pass delivers the complete sequence).
    let c_stream = dir.join("c2.stream");
    let out = Command::new(&zycast_bin)
        .env("LD_PRELOAD", &shim)
        .env("ZYCAST_RECORD", &c_stream)
        .env("ZYCAST_MAX_RECORDS", (per_pass * 2).to_string())
        .args(["-t", "1", "-f"])
        .arg(&image_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "reference zycast failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let records = read_records(&c_stream).unwrap();

    // Receiver joins mid-stream (skips the first 3 datagrams), with the
    // factory bad block observed on real hardware.
    let mut sim = ReceiverSim::new(&nr7101, vec![0x440_000]);
    for (i, d) in records.iter().enumerate() {
        if (i as i64) < 3 {
            continue; // late join
        }
        sim.feed_datagram(d);
    }
    assert!(sim.all_completed_flashed(), "receiver did not flash");
    assert_eq!(sim.completed.len(), 1);
    assert!(sim.nand().skipped_bad_blocks.contains(&0x440_000));
    let k = nr7101.partition("Kernel").unwrap();
    let k2 = nr7101.partition("Kernel2").unwrap();
    // With the bad block at 0x440000 the write relocated around it, so
    // the plain offsets hold a prefix; verify the head matches.
    let head = &image[..1024];
    assert_eq!(sim.nand().read_range(k.offset, 1024), head);
    assert_eq!(sim.nand().read_range(k2.offset, 1024), head);
    println!(
        "oracle: reference C stream flashed the sim (erase_ops={}, bad_blocks_skipped={})",
        sim.stats().erase_ops,
        sim.stats().bad_blocks_skipped
    );
}

#[test]
fn zytrx_builder_matches_c_reference() {
    let Some(cc) = cc() else {
        eprintln!("skipping: no C compiler available");
        return;
    };
    let dir = tmpdir("zytrx");
    let payload = fixture_payload(37_000);
    let payload_path = dir.join("payload.bin");
    std::fs::write(&payload_path, &payload).unwrap();

    let zytrx_bin = dir.join("zytrx_ref");
    let status = Command::new(cc)
        .args(["-O2", "-o"])
        .arg(&zytrx_bin)
        .arg(format!("{}/zytrx.c", ORACLE_DIR))
        .status()
        .unwrap();
    assert!(status.success(), "compiling reference zytrx.c failed");

    let version = "1.00(ABUV.0)D0";
    let c_out = dir.join("c_image.bin");
    let out = Command::new(&zytrx_bin)
        .args(["-B", "NR7101", "-v", version, "-i"])
        .arg(&payload_path)
        .arg("-o")
        .arg(&c_out)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "reference zytrx failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let c_image = std::fs::read(&c_out).unwrap();

    let mut hdr = [0u8; conwrt_protocols::zytrx::HEADER_LEN];
    ZytrxHeader::build(
        &payload,
        "NR7101",
        "MT7621A",
        0x0701_0001,
        version,
        &mut hdr,
    );
    let mut rust_image = Vec::new();
    rust_image.extend_from_slice(&hdr);
    rust_image.extend_from_slice(&payload);

    assert_eq!(
        c_image.len(),
        rust_image.len(),
        "image length differs: C {} vs Rust {}",
        c_image.len(),
        rust_image.len()
    );
    for (i, (c, r)) in c_image.iter().zip(rust_image.iter()).enumerate() {
        assert_eq!(c, r, "byte {} differs: C {:#04x} vs Rust {:#04x}", i, c, r);
    }
    println!(
        "oracle: zytrx builder byte-identical ({} bytes)",
        c_image.len()
    );
}
