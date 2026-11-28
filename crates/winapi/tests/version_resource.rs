//! Version API integration test against DiskPart's embedded RT_VERSION data.

use std::path::PathBuf;

use mead_pe::{Image, RT_VERSION};

fn diskpart_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testapps/diskpart.exe")
}

#[test]
fn version_apis_return_diskpart_fixed_file_info() {
    let path = diskpart_path();
    if !path.exists() {
        eprintln!("skipping: corpus absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let image = Image::parse(&bytes).unwrap();
    let resource = image
        .resources()
        .and_then(|resources| resources.find_data_by_id_path(&[RT_VERSION]))
        .expect("DiskPart RT_VERSION resource");
    mead_winapi::version::set_version_resource(Some(resource.bytes));

    let filename: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain([0])
        .collect();
    let size = unsafe {
        mead_winapi::version::GetFileVersionInfoSizeExW(0, filename.as_ptr(), std::ptr::null_mut())
    };
    assert_eq!(size as usize, resource.bytes.len() * 3 + 4);

    let mut block = vec![0u8; size as usize];
    assert_eq!(
        unsafe {
            mead_winapi::version::GetFileVersionInfoExW(
                0,
                filename.as_ptr(),
                0,
                size,
                block.as_mut_ptr(),
            )
        },
        1
    );

    let root_query: Vec<u16> = "\\".encode_utf16().chain([0]).collect();
    let mut fixed_info = std::ptr::null_mut();
    let mut fixed_info_size = 0;
    assert_eq!(
        unsafe {
            mead_winapi::version::VerQueryValueW(
                block.as_ptr(),
                root_query.as_ptr(),
                &mut fixed_info,
                &mut fixed_info_size,
            )
        },
        1
    );
    assert_eq!(fixed_info_size, 52);

    let words = unsafe { std::slice::from_raw_parts(fixed_info.cast::<u32>(), 13) };
    assert_eq!(words[0], 0xFEEF_04BD); // VS_FFI_SIGNATURE
    assert_eq!(words[2], (10 << 16)); // file version 10.0
    assert_eq!(words[3], (26100 << 16) | 1150); // build 26100.1150

    mead_winapi::version::set_version_resource(None);
}

#[test]
fn ansi_version_queries_keep_unicode_resource_and_prior_results() {
    use mead_winapi::version;
    use std::ptr::null_mut;

    fn node(key: &str, text: Option<&str>, children: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 6];
        for unit in key.encode_utf16().chain([0]) {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes.resize((bytes.len() + 3) & !3, 0);
        if let Some(text) = text {
            let start = bytes.len();
            for unit in text.encode_utf16().chain([0]) {
                bytes.extend_from_slice(&unit.to_le_bytes());
            }
            let units = ((bytes.len() - start) / 2) as u16;
            bytes[2..4].copy_from_slice(&units.to_le_bytes());
            bytes[4] = 1;
        }
        bytes.resize((bytes.len() + 3) & !3, 0);
        bytes.extend_from_slice(children);
        let length = bytes.len() as u16;
        bytes[..2].copy_from_slice(&length.to_le_bytes());
        bytes
    }

    let first = node("CompanyName", Some("雪é"), &[]);
    let second = node("ProductName", Some("Mead"), &[]);
    let table = node("040904B0", None, &[first, second].concat());
    let strings = node("StringFileInfo", None, &table);
    let resource = node("VS_VERSION_INFO", None, &strings);
    let length = resource.len();
    let mut block = resource;
    block.resize(length * 3 + 4, 0);
    let company = c"\\StringFileInfo\\040904B0\\CompanyName";
    let product = c"\\StringFileInfo\\040904B0\\ProductName";
    let mut first_value = null_mut();
    let mut second_value = null_mut();
    let mut size = 0;
    unsafe {
        assert_eq!(
            version::VerQueryValueA(
                block.as_mut_ptr(),
                company.as_ptr().cast(),
                &mut first_value,
                &mut size
            ),
            1
        );
        assert_eq!(size, 6);
        assert_eq!(
            version::VerQueryValueA(
                block.as_mut_ptr(),
                product.as_ptr().cast(),
                &mut second_value,
                null_mut()
            ),
            1
        );
        assert_eq!(
            std::ffi::CStr::from_ptr(first_value.cast()).to_bytes(),
            "雪é".as_bytes()
        );
        assert_eq!(
            std::ffi::CStr::from_ptr(second_value.cast()).to_bytes(),
            b"Mead"
        );
        let query: Vec<_> = company
            .to_str()
            .unwrap()
            .encode_utf16()
            .chain([0])
            .collect();
        assert_eq!(
            version::VerQueryValueW(block.as_mut_ptr(), query.as_ptr(), &mut first_value, &mut size),
            1
        );
        assert_eq!(size, 3);
        assert_eq!(first_value.cast::<u16>().read_unaligned(), '雪' as u16);
    }
}
