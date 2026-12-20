//! Against real `HDR2` images. Set `CONWRT_ZY_IMAGES` to a directory holding
//! vendor-style `HDR2` files: the inner `.bin` of a vendor package, or the
//! first `len_t` bytes of a stock partition. Every file in the directory that
//! starts with the `HDR2` magic is used. Nothing is committed and no hash of
//! a file is printed.

use conwrt_protocols::zyhdr2::{HEADER_LEN, Hdr2Header, check};

/// The names of the gates an image fails.
fn failed_gates(image: &[u8]) -> Vec<&'static str> {
    check(image, None, None)
        .gates()
        .iter()
        .filter(|(_, gate)| gate.is_err())
        .map(|(name, _)| *name)
        .collect()
}

#[test]
fn stock_hdr2_images_parse_and_pass_the_receiver_gates() {
    let Ok(dir) = std::env::var("CONWRT_ZY_IMAGES") else {
        eprintln!("skipping: set CONWRT_ZY_IMAGES to a directory of vendor images");
        return;
    };
    let entries = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("CONWRT_ZY_IMAGES={dir}: cannot read the directory: {e}"));
    let mut used = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(data) = std::fs::read(&path) else {
            continue;
        };
        if !conwrt_protocols::zyhdr2::is_hdr2(&data) {
            continue;
        }
        used += 1;
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let h = Hdr2Header::parse(&data).unwrap_or_else(|e| panic!("{}: {e}", name));
        println!(
            "{}: {} bytes, model {:#010x}, board {:?}",
            name,
            data.len(),
            h.modelid,
            h.boardid.unwrap_or("")
        );
        assert!(check(&data, None, None).all_pass(), "{}", name);

        // What a receiver sees: a flipped payload byte fails the image CRC
        // and nothing else.
        let mut damaged = data.clone();
        damaged[HEADER_LEN + 5] ^= 0x80;
        assert_eq!(failed_gates(&damaged), ["image CRC"], "{}", name);

        // A partition dump: the image followed by what the partition holds
        // after it. The range the bootloader checks still verifies; the
        // daemon, which checks to the end of the file, would refuse the file
        // as it stands.
        let mut padded = data.clone();
        padded.extend_from_slice(&[0xFFu8; 4096]);
        assert_eq!(failed_gates(&padded), ["file length"], "{}", name);
    }
    assert!(used > 0, "no HDR2 image found in {dir}");
}
