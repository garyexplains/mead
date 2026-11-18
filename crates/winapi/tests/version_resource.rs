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
    assert_eq!(size as usize, resource.bytes.len());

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
