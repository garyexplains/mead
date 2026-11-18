//! Loader corpus tests: the static mapping pass over real testapps images.
//! Skips gracefully when the corpus is absent, like the pe corpus tests.

use std::path::PathBuf;

use mead_loader::MappedImage;
use mead_pe::{Image, RelocationType};

fn corpus_path(name: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testapps");
    root.join(name)
}

fn count_relocatable(img: &Image<'_>) -> (usize, usize) {
    let mut highlow = 0;
    let mut dir64 = 0;
    for block in img.relocations() {
        for entry in &block.entries {
            match entry.typ {
                RelocationType::HighLow => highlow += 1,
                RelocationType::Dir64 => dir64 += 1,
                _ => {}
            }
        }
    }
    (highlow, dir64)
}

#[test]
fn calc_maps_and_relocates() {
    let path = corpus_path("calc.exe");
    if !path.exists() {
        eprintln!("skipping: corpus absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    // At the preferred base the bytes are already correct: nothing to patch.
    let preferred = MappedImage::at_preferred(&img).unwrap();
    assert_eq!(preferred.base(), 0x1_4000_0000);
    assert_eq!(preferred.patches_applied(), 0);
    let (highlow, dir64) = count_relocatable(&img);
    assert_eq!(highlow, 20);
    assert_eq!(dir64, 0);
    assert_eq!(preferred.would_apply(), highlow + dir64);
    assert_eq!(preferred.padding_entries(), 2);
    // Headers come through verbatim.
    assert_eq!(&preferred.bytes()[..2], b"MZ");

    // Rebase: every eligible entry is patched with wrap-aware arithmetic.
    const NEW_BASE: u64 = 0x0000_7FF0_0000_0000;
    let rebased = MappedImage::rebased(&img, NEW_BASE).unwrap();
    assert_eq!(rebased.patches_applied(), highlow + dir64);
    let delta = NEW_BASE.wrapping_sub(img.optional.image_base);
    for patch in rebased.samples() {
        match patch.typ {
            RelocationType::HighLow => {
                let expected = (patch.before as u32).wrapping_add(delta as u32) as u64;
                assert_eq!(
                    patch.after, expected,
                    "HIGHLOW patch arithmetic for RVA 0x{:X}",
                    patch.rva
                );
            }
            RelocationType::Dir64 => {
                let expected = patch.before.wrapping_add(delta);
                assert_eq!(
                    patch.after, expected,
                    "DIR64 patch arithmetic for RVA 0x{:X}",
                    patch.rva
                );
            }
            _ => unreachable!("samples only contain applied types"),
        }
    }
    // BAD_BASE rejection.
    assert!(MappedImage::rebased(&img, 0x1234).is_err());
}

#[test]
fn softoxide_the_11mb_image_maps() {
    let path = corpus_path("softoxide-calculator.exe");
    if !path.exists() {
        eprintln!("skipping: corpus absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let preferred = MappedImage::at_preferred(&img).unwrap();
    assert_eq!(preferred.base(), 0x1_4000_0000);
    assert_eq!(preferred.size(), img.optional.size_of_image as usize);
    assert_eq!(preferred.patches_applied(), 0);
    // Byte-perfect accounting: section bytes + zero-fill consume the whole image.
    let raw_total: usize = img
        .sections
        .iter()
        .map(|s| s.size_of_raw_data as usize)
        .sum();
    assert!(raw_total < preferred.size()); // zero-fill exists
    assert_eq!(&preferred.bytes()[..2], b"MZ");

    const NEW_BASE: u64 = 0x0000_7FF0_0000_0000;
    let rebased = MappedImage::rebased(&img, NEW_BASE).unwrap();
    let (highlow, dir64) = count_relocatable(&img);
    assert_eq!(highlow, 12625);
    assert_eq!(dir64, 0);
    assert_eq!(rebased.patches_applied(), highlow + dir64);
    // Sample patches satisfy the delta arithmetic.
    let delta = NEW_BASE.wrapping_sub(img.optional.image_base);
    for patch in rebased.samples() {
        let expected = (patch.before as u32).wrapping_add(delta as u32) as u64;
        assert_eq!(patch.after, expected);
    }
}
