//! Synthetic-image tests: hand-assembled minimal PE32 / PE32+ images.
//!
//! These lock the parser's core semantics without depending on the testapps
//! corpus (see `tests/corpus.rs` for that).

use crate::{Error, Image, Machine, Subsystem, Symbol};

/// Build a minimal executable image with one `.text` and one `.idata` section,
/// importing two symbols from `FOO.dll` (one by name, one by ordinal).
fn build_test_image(plus: bool) -> Vec<u8> {
    let mut buf = vec![0u8; 0x1000];

    // DOS header.
    buf[0] = b'M';
    buf[1] = b'Z';
    buf[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());

    // PE signature.
    buf[0x40..0x44].copy_from_slice(&0x0000_4550u32.to_le_bytes());

    // COFF header (starts immediately after the PE signature at 0x44).
    let coff = 0x44;
    buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes()); // sections
    let size_opt: u16 = if plus { 240 } else { 224 };
    buf[coff + 16..coff + 18].copy_from_slice(&size_opt.to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x22u16.to_le_bytes());

    // Optional header.
    let opt = 0x58;
    let magic: u16 = if plus { 0x020B } else { 0x010B };
    buf[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
    let image_base: u64 = if plus { 0x1_4000_0000 } else { 0x0040_0000 };
    if plus {
        buf[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes());
    } else {
        buf[opt + 28..opt + 32].copy_from_slice(&(image_base as u32).to_le_bytes());
    }
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // section align
    buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // file align
    buf[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes()); // size of image
    buf[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes()); // size of headers
    buf[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes()); // subsystem GUI
    if plus {
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    } else {
        buf[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
    }

    // Data directories: import (slot 1) plus resources (slot 2).
    let dirs = opt + if plus { 112 } else { 96 };
    buf[dirs + 8..dirs + 12].copy_from_slice(&0x2000u32.to_le_bytes()); // RVA
    buf[dirs + 12..dirs + 16].copy_from_slice(&40u32.to_le_bytes()); // size
    buf[dirs + 16..dirs + 20].copy_from_slice(&0x2080u32.to_le_bytes()); // resource RVA
    buf[dirs + 20..dirs + 24].copy_from_slice(&0x70u32.to_le_bytes()); // resource tree size

    // Section table.
    let sec = 0x44 + 20 + size_opt as usize;
    let write_section = |buf: &mut Vec<u8>,
                         off: usize,
                         name: &[u8; 8],
                         vsize: u32,
                         va: u32,
                         rawsz: u32,
                         rawptr: u32,
                         chars: u32| {
        buf[off..off + 8].copy_from_slice(name);
        buf[off + 8..off + 12].copy_from_slice(&vsize.to_le_bytes());
        buf[off + 12..off + 16].copy_from_slice(&va.to_le_bytes());
        buf[off + 16..off + 20].copy_from_slice(&rawsz.to_le_bytes());
        buf[off + 20..off + 24].copy_from_slice(&rawptr.to_le_bytes());
        buf[off + 36..off + 40].copy_from_slice(&chars.to_le_bytes());
    };
    write_section(
        &mut buf,
        sec,
        b".text\0\0\0",
        0x1000,
        0x1000,
        0x100,
        0x400,
        0x6000_0020,
    );
    write_section(
        &mut buf,
        sec + 40,
        b".idata\0\0",
        0x1000,
        0x2000,
        0x200,
        0x600,
        0xC030_0040,
    );

    // Import directory at RVA 0x2000 -> file 0x600.
    //
    // Layout (all RVAs, file offset = RVA - 0x1A00 here):
    //   0x2000 descriptor (20 bytes)   0x2014 terminator (20 bytes)
    //   0x2028 ILT (2 thunks + nil)    0x2040 IAT (2 thunks + nil)
    //   0x2060 "FOO.dll"               0x2070 hint/name
    let idata = 0x600;
    buf[idata..idata + 4].copy_from_slice(&0x2028u32.to_le_bytes()); // OriginalFirstThunk
    buf[idata + 12..idata + 16].copy_from_slice(&0x2060u32.to_le_bytes()); // Name RVA
    buf[idata + 16..idata + 20].copy_from_slice(&0x2040u32.to_le_bytes()); // FirstThunk
                                                                           // (terminator: the next 20 bytes are already zero)

    // Thunk arrays (ILT at RVA 0x2028 -> file 0x628; IAT at RVA 0x2040 -> file 0x640).
    let ordinal_value: u64 = 7 | if plus { 1u64 << 63 } else { 1u64 << 31 };
    let write_thunk_array = |buf: &mut [u8], off: usize, entries: [u64; 2]| {
        for (i, entry) in entries.iter().enumerate() {
            if plus {
                buf[off + i * 8..off + i * 8 + 8].copy_from_slice(&entry.to_le_bytes());
            } else {
                buf[off + i * 4..off + i * 4 + 4].copy_from_slice(&(*entry as u32).to_le_bytes());
            }
        }
    };
    write_thunk_array(&mut buf, 0x628, [0x2070, ordinal_value]); // hint/name RVA, ordinal 7
    write_thunk_array(&mut buf, 0x640, [0x2070, ordinal_value]);

    // DLL name at RVA 0x2060 -> file 0x660.
    buf[0x660..0x668].copy_from_slice(b"FOO.dll\0");
    // Hint/name at RVA 0x2070 -> file 0x670.
    buf[0x670..0x672].copy_from_slice(&0x0042u16.to_le_bytes());
    buf[0x672..0x67A].copy_from_slice(b"BarFunc\0");

    // Three-level RT_VERSION tree at RVA 0x2080 (file offset 0x680):
    // type ID 16 -> name ID 1 -> language ID 1033 -> data entry.
    let root = 0x680;
    let put_u16 = |buf: &mut [u8], at: usize, value: u16| {
        buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
    };
    let put_u32 = |buf: &mut [u8], at: usize, value: u32| {
        buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    put_u16(&mut buf, root + 14, 1); // root ID count
    put_u32(&mut buf, root + 16, 16); // RT_VERSION
    put_u32(&mut buf, root + 20, 0x8000_0018); // type directory @ +24

    put_u16(&mut buf, root + 24 + 14, 1);
    put_u32(&mut buf, root + 40, 1); // version resource name ID
    put_u32(&mut buf, root + 44, 0x8000_0030); // name directory @ +48

    put_u16(&mut buf, root + 48 + 14, 1);
    put_u32(&mut buf, root + 64, 1033); // language ID
    put_u32(&mut buf, root + 68, 0x8000_0048); // language directory @ +72

    put_u16(&mut buf, root + 72 + 14, 1);
    put_u32(&mut buf, root + 88, 1033);
    put_u32(&mut buf, root + 92, 0x60); // data entry @ root +96
    put_u32(&mut buf, root + 96, 0x2100); // payload RVA
    put_u32(&mut buf, root + 100, 4); // payload size
    put_u32(&mut buf, root + 104, 1200); // code page
    put_u32(&mut buf, root + 108, 0); // reserved
    buf[0x700..0x704].copy_from_slice(b"vers"); // RVA 0x2100

    buf
}

fn assert_parsed(img: &Image<'_>, image_base: u64) {
    assert_eq!(img.coff.machine, Machine::X64);
    assert_eq!(img.optional.subsystem, Subsystem::WindowsGui);
    assert_eq!(img.optional.entry_rva, 0x1000);
    assert_eq!(img.optional.image_base, image_base);
    assert_eq!(img.sections.len(), 2);
    assert_eq!(img.sections[0].name, ".text");
    assert_eq!(img.sections[1].name, ".idata");
    assert!(!img.is_clr());

    assert_eq!(img.imports().len(), 1);
    let lib = &img.imports()[0];
    assert_eq!(lib.dll_name, "FOO.dll");
    assert_eq!(lib.imports.len(), 2);
    assert_eq!(
        lib.imports[0],
        Symbol::Name {
            hint: 0x42,
            name: "BarFunc".into()
        }
    );
    assert_eq!(lib.imports[1], Symbol::Ordinal(7));
    assert_eq!(lib.iat_rva, 0x2040);

    let resources = img.resources().expect("synthetic resource tree");
    assert_eq!(resources.data_count(), 1);
    let version = resources
        .find_data_by_id_path(&[16, 1, 1033])
        .expect("RT_VERSION / name 1 / en-US");
    assert_eq!(version.rva, 0x2100);
    assert_eq!(version.code_page, 1200);
    assert_eq!(version.bytes, b"vers");

    // RVA translation: headers identity, section-backed, and unmapped.
    assert_eq!(img.rva_to_offset(0x100).unwrap(), 0x100);
    assert_eq!(img.rva_to_offset(0x2072).unwrap(), 0x672);
    assert!(matches!(
        img.rva_to_offset(0x9000),
        Err(Error::UnmappedRva(0x9000))
    ));

    // VA translation.
    assert_eq!(img.va_to_rva(image_base + 0x1000).unwrap(), 0x1000);
    assert!(img.va_to_rva(image_base - 1).is_err());

    assert!(img.delay_imports().is_empty());
    assert!(img.tls().is_none());
    assert!(img.relocations().is_empty());
}

#[test]
fn parse_synthetic_pe32plus() {
    let buf = build_test_image(true);
    let img = Image::parse(&buf).unwrap();
    assert_parsed(&img, 0x1_4000_0000);
}

#[test]
fn parse_synthetic_pe32() {
    let buf = build_test_image(false);
    let img = Image::parse(&buf).unwrap();
    assert_parsed(&img, 0x0040_0000);
}

#[test]
fn reject_non_pe() {
    let buf = b"this is not a PE image, not even close";
    // Too short to even hold a DOS header, so it fails bounds first —
    // the exact error is irrelevant as long as it is one.
    assert!(Image::parse(buf).is_err());
}

#[test]
fn reject_bad_pe_signature() {
    let mut buf = vec![0u8; 0x100];
    buf[0] = b'M';
    buf[1] = b'Z';
    buf[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    buf[0x40..0x44].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    assert!(matches!(
        Image::parse(&buf),
        Err(Error::BadPeSignature(0xDEAD_BEEF))
    ));
}

#[test]
fn resource_named_entries_are_decoded() {
    let mut buf = build_test_image(true);
    let optional = 0x58;
    let dirs = optional + 112;
    buf[dirs + 20..dirs + 24].copy_from_slice(&0x80u32.to_le_bytes());

    // Convert the root's RT_VERSION integer ID to a named entry. Resource
    // names are relative to the root and length-prefixed UTF-16 (no NUL).
    let root = 0x680;
    buf[root + 12..root + 14].copy_from_slice(&1u16.to_le_bytes()); // named count
    buf[root + 14..root + 16].copy_from_slice(&0u16.to_le_bytes()); // ID count
    buf[root + 16..root + 20].copy_from_slice(&0x8000_0070u32.to_le_bytes());
    buf[root + 0x70..root + 0x72].copy_from_slice(&6u16.to_le_bytes());
    for (index, unit) in "CUSTOM".encode_utf16().enumerate() {
        let offset = root + 0x72 + index * 2;
        buf[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
    }

    let img = Image::parse(&buf).unwrap();
    let resources = img.resources().unwrap();
    assert_eq!(
        resources.entries[0].name,
        crate::ResourceName::Name("CUSTOM".into())
    );
}

#[test]
fn resource_cycles_hit_depth_guard() {
    let mut buf = build_test_image(true);
    let root = 0x680;
    // Root entry points back to the root directory forever.
    buf[root + 20..root + 24].copy_from_slice(&0x8000_0000u32.to_le_bytes());
    assert!(matches!(
        Image::parse(&buf),
        Err(Error::LoopGuard("resource directory depth"))
    ));
}

#[test]
fn rva_range_must_stay_within_one_raw_section() {
    let buf = build_test_image(true);
    let img = Image::parse(&buf).unwrap();
    assert_eq!(img.rva_range_to_slice(0x21FC, 4).unwrap().len(), 4);
    assert!(matches!(
        img.rva_range_to_slice(0x21FF, 2),
        Err(Error::UnmappedRva(0x21FF))
    ));
}

#[test]
fn export_directory_parses_named_ordinal_and_forwarder_exports() {
    let mut buf = build_test_image(true);
    let optional = 0x58;
    let dirs = optional + 112;
    // Place Export Directory at RVA 0x2120 (file offset 0x720), size 0x80
    buf[dirs..dirs + 4].copy_from_slice(&0x2120u32.to_le_bytes());
    buf[dirs + 4..dirs + 8].copy_from_slice(&0x80u32.to_le_bytes());

    let exp = 0x720;
    buf[exp + 12..exp + 16].copy_from_slice(&0x2160u32.to_le_bytes()); // Name RVA
    buf[exp + 16..exp + 20].copy_from_slice(&1u32.to_le_bytes()); // Base = 1
    buf[exp + 20..exp + 24].copy_from_slice(&2u32.to_le_bytes()); // NumberOfFunctions = 2
    buf[exp + 24..exp + 28].copy_from_slice(&1u32.to_le_bytes()); // NumberOfNames = 1
    buf[exp + 28..exp + 32].copy_from_slice(&0x2148u32.to_le_bytes()); // AddressOfFunctions
    buf[exp + 32..exp + 36].copy_from_slice(&0x2150u32.to_le_bytes()); // AddressOfNames
    buf[exp + 36..exp + 40].copy_from_slice(&0x2154u32.to_le_bytes()); // AddressOfNameOrdinals

    // EAT[0] = code RVA 0x1010; EAT[1] = forwarder RVA 0x2180 (inside 0x2120..0x21A0)
    buf[0x748..0x74C].copy_from_slice(&0x1010u32.to_le_bytes());
    buf[0x74C..0x750].copy_from_slice(&0x2180u32.to_le_bytes());
    // Name table[0] -> RVA 0x2170 ("PluginAdd"), ordinal index 0
    buf[0x750..0x754].copy_from_slice(&0x2170u32.to_le_bytes());
    buf[0x754..0x756].copy_from_slice(&0u16.to_le_bytes());

    buf[0x760..0x76B].copy_from_slice(b"plugin.dll\0");
    buf[0x770..0x77A].copy_from_slice(b"PluginAdd\0");
    buf[0x780..0x795].copy_from_slice(b"KERNEL32.GetVersion\0");

    let img = Image::parse(&buf).unwrap();
    let exports = img.exports().expect("export directory parsed");
    assert_eq!(exports.dll_name, "plugin.dll");
    assert_eq!(exports.ordinal_base, 1);
    assert_eq!(exports.exports.len(), 2);

    let by_name = exports.find_by_name("PluginAdd").expect("named export");
    assert_eq!(by_name.ordinal, 1);
    assert_eq!(by_name.target, crate::ExportTarget::Rva(0x1010));

    let by_ord2 = exports.find_by_ordinal(2).expect("ordinal 2 export");
    assert_eq!(by_ord2.name, None);
    assert_eq!(
        by_ord2.target,
        crate::ExportTarget::Forwarder("KERNEL32.GetVersion".into())
    );
}
