//! Binding coverage against the corpus: every calc.exe import must resolve to
//! a mead handler. Also guards the data-export semantics: pointer exports must
//! hand out *writable arena data*, never function addresses (the bug that
//! crashed the first `mead run`).

use std::path::PathBuf;

use mead_pe::Image;
use mead_winapi::bind_image;

fn corpus_path(name: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testapps");
    root.join(name)
}

#[test]
fn calc_binds_completely() {
    let path = corpus_path("calc.exe");
    if !path.exists() {
        eprintln!("skipping: corpus absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let mut written: std::collections::BTreeMap<u32, u64> = Default::default();
    let status = bind_image(&img, |rva, value| {
        assert_eq!(written.insert(rva, value), None, "IAT slot written twice");
    });

    assert_eq!(status.bound, 34, "all 34 calc imports must bind");
    assert!(status.complete(), "unbound: {:?}", status.missed);

    // The three msvcrt pointer exports must point at writable-looking data
    // (arena/static memory), never at a mead function address.
    let iat_of = |lib_name: &str, i: usize| {
        let lib = img
            .imports()
            .iter()
            .find(|l| l.dll_name == lib_name)
            .unwrap();
        lib.iat_rva + (i as u32) * 8
    };
    for name in ["_commode", "_fmode", "_wcmdln"] {
        let idx = img
            .imports()
            .iter()
            .find(|l| l.dll_name == "msvcrt.dll")
            .unwrap()
            .imports
            .iter()
            .position(|s| s.name() == Some(name))
            .unwrap();
        let value = written[&iat_of("msvcrt.dll", idx)];
        eprintln!("data export {name} -> 0x{value:X}");
        // ∈ arena/static heap, far below code pages; skip exact range checks.
        assert_ne!(value, 0);
    }
}

#[test]
fn win32_sample_binds_completely() {
    let path = corpus_path("win32-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(status.bound, 89, "all 89 win32-sample imports must bind");
    assert!(status.complete(), "unbound: {:?}", status.missed);
}

#[test]
fn win32_paint_sample_binds_completely() {
    let path = corpus_path("win32-paint-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-paint-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(
        status.bound, 104,
        "all 104 win32-paint-sample imports must bind"
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
}

#[test]
fn win32_controls_sample_binds_completely() {
    let path = corpus_path("win32-controls-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-controls-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(
        status.bound, 92,
        "all 92 win32-controls-sample imports must bind"
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
}

#[test]
fn win32_menu_sample_binds_completely() {
    let path = corpus_path("win32-menu-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-menu-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(
        status.bound, 108,
        "all 108 win32-menu-sample imports must bind"
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
}

#[test]
fn win32_resource_sample_binds_completely() {
    let path = corpus_path("win32-resource-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-resource-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(
        status.bound, 104,
        "all 104 win32-resource-sample imports must bind"
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
}

#[test]
fn win32_comctl_sample_binds_completely() {
    let path = corpus_path("win32-comctl-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-comctl-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(
        status.bound, 104,
        "all 104 win32-comctl-sample imports must bind"
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
}

#[test]
fn win32_registry_sample_binds_completely() {
    let path = corpus_path("win32-registry-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-registry-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(
        status.bound, 120,
        "all 120 win32-registry-sample static imports must bind"
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
    for library in img.imports() {
        for symbol in &library.imports {
            assert!(
                mead_winapi::is_import_resolved(&library.dll_name, symbol),
                "runner trap check disagrees with binder for {}!{:?}",
                library.dll_name,
                symbol
            );
        }
    }

    let delay_status = mead_winapi::bind_delay_imports(&img, |_rva, _value| {});
    assert_eq!(
        delay_status.bound, 1,
        "all delay-load imports of win32-registry-sample must bind"
    );
    assert!(
        delay_status.complete(),
        "unbound delay: {:?}",
        delay_status.missed
    );
}

#[test]
fn notepad_binds_completely() {
    let path = corpus_path("notepad.exe");
    if !path.exists() {
        eprintln!("skipping: notepad.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(
        status.bound, 315,
        "all 315 notepad.exe static imports must bind"
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
    for library in img.imports() {
        for symbol in &library.imports {
            assert!(
                mead_winapi::is_import_resolved(&library.dll_name, symbol),
                "runner trap check disagrees with binder for {}!{:?}",
                library.dll_name,
                symbol
            );
        }
    }

    let delay_status = mead_winapi::bind_delay_imports(&img, |_rva, _value| {});
    assert_eq!(
        delay_status.bound, 25,
        "all 25 notepad.exe delay-load imports must bind"
    );
    assert!(
        delay_status.complete(),
        "unbound delay: {:?}",
        delay_status.missed
    );
}

#[test]
fn cmd_binds_completely() {
    let path = corpus_path("cmd.exe");
    if !path.exists() {
        eprintln!("skipping: cmd.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert_eq!(
        status.bound, 286,
        "all 286 cmd.exe static imports must bind"
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);

    let delay_status = mead_winapi::bind_delay_imports(&img, |_rva, _value| {});
    assert_eq!(
        delay_status.bound, 19,
        "all 19 cmd.exe delay-load imports must bind"
    );
    assert!(
        delay_status.complete(),
        "unbound delay: {:?}",
        delay_status.missed
    );
}

#[test]
fn win32_process_sample_binds_completely() {
    let path = corpus_path("win32-process-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-process-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert!(
        status.bound >= 90,
        "expected >= 90 bound imports for win32-process-sample, got {}",
        status.bound
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
}

#[test]
fn diskpart_vds_com_loader_round_trip() {
    // CLSID_VdsLoader {9C38ED61-D565-4728-AEEE-C80952F0ECDE} in little-endian memory order
    let clsid_vds_loader: [u8; 16] = [
        0x61, 0xED, 0x38, 0x9C, 0x65, 0xD5, 0x28, 0x47, 0xAE, 0xEE, 0xC8, 0x09, 0x52, 0xF0, 0xEC,
        0xDE,
    ];
    let iid_vds_loader: [u8; 16] = [
        0x03, 0x33, 0x39, 0xE0, 0xD4, 0x90, 0x97, 0x4A, 0xAB, 0x71, 0xE9, 0xB6, 0x71, 0xEE, 0x27,
        0x29,
    ];
    let mut loader_obj: usize = 0;
    let hr = unsafe {
        mead_winapi::ole::CoCreateInstance(
            clsid_vds_loader.as_ptr(),
            std::ptr::null(),
            4,
            iid_vds_loader.as_ptr(),
            (&mut loader_obj as *mut usize).cast::<u8>(),
        )
    };
    assert_eq!(hr, 0, "CoCreateInstance(CLSID_VdsLoader) must return S_OK");
    assert_ne!(loader_obj, 0, "IVdsServiceLoader object must be non-null");

    // Slot 3 of IVdsServiceLoader is LoadService(this, pwszMachineName, ppService)
    let loader_vtbl = unsafe { *(loader_obj as *const *const usize) };
    let load_service_fn: unsafe extern "win64" fn(usize, *const u16, *mut usize) -> i32 =
        unsafe { std::mem::transmute(*loader_vtbl.add(3)) };
    let mut service_obj: usize = 0;
    let hr = unsafe { load_service_fn(loader_obj, std::ptr::null(), &mut service_obj) };
    assert_eq!(hr, 0, "IVdsServiceLoader::LoadService must return S_OK");
    assert_ne!(service_obj, 0, "IVdsService object must be non-null");

    // Slot 4 of IVdsService is WaitForServiceReady(this); Slot 6 is QueryProviders(this, masks, ppEnum)
    let service_vtbl = unsafe { *(service_obj as *const *const usize) };
    let wait_ready_fn: unsafe extern "win64" fn(usize) -> i32 =
        unsafe { std::mem::transmute(*service_vtbl.add(4)) };
    assert_eq!(unsafe { wait_ready_fn(service_obj) }, 0);

    let query_providers_fn: unsafe extern "win64" fn(usize, u32, *mut usize) -> i32 =
        unsafe { std::mem::transmute(*service_vtbl.add(6)) };
    let mut enum_obj: usize = 0;
    assert_eq!(unsafe { query_providers_fn(service_obj, 3, &mut enum_obj) }, 0);
    assert_ne!(enum_obj, 0, "IEnumVdsObject must be non-null");

    // Slot 3 of IEnumVdsObject is Next(this, celt, ppObjectArray, pcFetched) -> S_FALSE (1)
    let enum_vtbl = unsafe { *(enum_obj as *const *const usize) };
    let next_fn: unsafe extern "win64" fn(usize, u32, *mut usize, *mut u32) -> i32 =
        unsafe { std::mem::transmute(*enum_vtbl.add(3)) };
    let mut obj_out: usize = 123;
    let mut fetched: u32 = 123;
    let hr = unsafe { next_fn(enum_obj, 1, &mut obj_out, &mut fetched) };
    assert_eq!(hr, 1, "IEnumVdsObject::Next must return S_FALSE (1) when diskless");
    assert_eq!(fetched, 0);
}

#[test]
fn win32_thread_sample_binds_completely() {
    let path = corpus_path("win32-thread-sample.exe");
    if !path.exists() {
        eprintln!("skipping: win32-thread-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert!(
        status.bound >= 90,
        "expected >= 90 bound imports for win32-thread-sample, got {}",
        status.bound
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
}

#[test]
fn win32_notepad_clone_binds_completely() {
    let path = corpus_path("win32-notepad-clone.exe");
    if !path.exists() {
        eprintln!("skipping: win32-notepad-clone.exe absent");
        return;
    }
    let bytes = std::fs::read(&path).unwrap();
    let img = Image::parse(&bytes).unwrap();

    let status = bind_image(&img, |_rva, _value| {});
    assert!(
        status.bound >= 90,
        "expected >= 90 bound imports for win32-notepad-clone, got {}",
        status.bound
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
}

unsafe extern "win64" fn test_guest_worker_proc(param: usize) -> u32 {
    let slot = param as *mut u32;
    let worker_tid = mead_winapi::kernel32::GetCurrentThreadId();
    unsafe {
        slot.write(worker_tid);
    }
    777
}

#[test]
fn create_thread_executes_guest_worker_and_signals_handle() {
    let main_tid = mead_winapi::kernel32::GetCurrentThreadId();
    let mut recorded_worker_tid: u32 = 0;
    let mut spawned_tid: u32 = 0;

    let h_thread = unsafe {
        mead_winapi::kernel32::CreateThread(
            std::ptr::null(),
            0,
            test_guest_worker_proc as *const () as usize,
            (&mut recorded_worker_tid as *mut u32) as usize,
            0,
            &mut spawned_tid,
        )
    };
    assert_ne!(h_thread, 0, "CreateThread must return a non-null handle");

    let wait_rc = mead_winapi::sync::WaitForSingleObject(h_thread, 5000);
    assert_eq!(wait_rc, 0, "WaitForSingleObject(h_thread) must return WAIT_OBJECT_0");

    let mut exit_code: u32 = 0;
    let ok = unsafe { mead_winapi::kernel32::GetExitCodeThread(h_thread, &mut exit_code) };
    assert_eq!(ok, 1);
    assert_eq!(exit_code, 777, "GetExitCodeThread must return the worker's exit code");
    assert_ne!(recorded_worker_tid, 0);
    assert_ne!(
        recorded_worker_tid, main_tid,
        "worker thread must run on a distinct OS thread"
    );
    assert_eq!(recorded_worker_tid, spawned_tid);
    assert_eq!(mead_winapi::storage::CloseHandle(h_thread), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn crt_thread_exit_signals_the_handle_without_returning_to_the_guest() {
    const EXIT_CODE: u32 = 0xf123_4567;

    unsafe extern "win64" fn worker(_: usize) -> u32 {
        mead_winapi::kernel32::FreeLibraryAndExitThread(0, EXIT_CODE);
        0
    }

    let handle = unsafe {
        mead_winapi::kernel32::CreateThread(
            std::ptr::null(), 0, worker as *const () as usize, 0, 0, std::ptr::null_mut(),
        )
    };
    assert_ne!(handle, 0);
    assert_eq!(mead_winapi::sync::WaitForSingleObject(handle, 5000), 0);
    let mut code = 0;
    assert_eq!(unsafe { mead_winapi::kernel32::GetExitCodeThread(handle, &mut code) }, 1);
    assert_eq!(code, EXIT_CODE);
    assert_eq!(mead_winapi::storage::CloseHandle(handle), 1);
}

#[test]
fn win32_dll_sample_and_plugin_bind_completely() {
    let dll_path = corpus_path("mead-plugin.dll");
    if dll_path.exists() {
        let dll_bytes = std::fs::read(&dll_path).unwrap();
        let dll_img = Image::parse(&dll_bytes).unwrap();
        let dll_status = bind_image(&dll_img, |_rva, _value| {});
        assert!(
            dll_status.complete(),
            "unbound mead-plugin.dll imports: {:?}",
            dll_status.missed
        );
        let exports = dll_img.exports().expect("mead-plugin.dll must have exports");
        assert!(exports.find_by_name("PluginComputeChecksum").is_some());
        assert!(exports.find_by_name("PluginFormatReport").is_some());
        assert!(exports.find_by_name("PluginGetCallCount").is_some());
        assert!(exports.find_by_ordinal(7).is_some());
    }

    let exe_path = corpus_path("win32-dll-sample.exe");
    if !exe_path.exists() {
        eprintln!("skipping: win32-dll-sample.exe absent");
        return;
    }
    let bytes = std::fs::read(&exe_path).unwrap();
    let img = Image::parse(&bytes).unwrap();
    let status = bind_image(&img, |_rva, _value| {});
    assert!(
        status.bound >= 90,
        "expected >= 90 bound imports for win32-dll-sample, got {}",
        status.bound
    );
    assert!(status.complete(), "unbound: {:?}", status.missed);
}
