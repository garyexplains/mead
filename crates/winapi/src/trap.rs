//! Generated trap stubs for imports that do not have an implementation yet.
//!
//! Each x86-64 stub adapts the guest's Win64 call into a call to one common
//! Win64 handler, passing a compact import ID in `ecx`. The handler logs the
//! missing symbol and returns zero. That is intentionally a diagnostic
//! fallback, not a claim that the API was successfully emulated.

use std::sync::{Mutex, OnceLock};

use mead_rt as rt;

struct ImportTrap {
    dll: String,
    symbol: String,
    calls: u64,
}

static IMPORTS: OnceLock<Mutex<Vec<ImportTrap>>> = OnceLock::new();

fn imports() -> &'static Mutex<Vec<ImportTrap>> {
    IMPORTS.get_or_init(|| Mutex::new(Vec::new()))
}

/// Add a missing import to the trap registry and return its handler ID.
pub fn register(dll: &str, symbol: &str) -> u32 {
    let mut imports = imports().lock().unwrap();
    let id = imports.len() as u32;
    imports.push(ImportTrap {
        dll: dll.to_string(),
        symbol: symbol.to_string(),
        calls: 0,
    });
    id
}

/// Address of the common guest-ABI trap handler.
pub fn handler_address() -> usize {
    unimplemented_import as *const () as usize
}

/// Address of the guest return address of the most recent trap call.
///
/// The stub records the guest's return address before jumping to the
/// handler, so diagnostics can name the guest call site that reached an
/// unimplemented API.
static LAST_TRAP_RETURN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The guest return address recorded by the most recent trap stub.
pub fn last_trap_return() -> u64 {
    LAST_TRAP_RETURN.load(std::sync::atomic::Ordering::SeqCst)
}

/// Write a 31-byte x86-64 tail-jump stub at `destination`.
///
/// `mov ecx, import_id; mov rax, [rsp]; mov [abs64], rax; mov rax, handler;
/// jmp rax` adapts the guest's Win64 entry state to the handler's single
/// `u32` argument, preserves the original return address on the guest stack,
/// and records the guest call site for diagnostics. The slot store uses the
/// absolute-address form (`48 A3`) because the trap pool can sit more than
/// 4 GiB away from mead's data section — beyond any RIP-relative or 32-bit
/// displacement.
///
/// # Safety
/// `destination` must point to at least 32 writable bytes in memory that will
/// be executable before guest control reaches this stub.
pub unsafe fn write_stub(destination: *mut u8, import_id: u32, handler: usize) {
    // Layout (offsets from the stub start):
    //   0x00 B9 imm32      mov ecx, import_id
    //   0x05 48 8B 04 24   mov rax, [rsp]
    //   0x09 48 A3 imm64   mov [abs64], rax
    //   0x13 48 B8 imm64   mov rax, handler
    //   0x1D FF E0         jmp rax
    const STUB_LEN: usize = 0x1F;
    let slot = (&LAST_TRAP_RETURN as *const std::sync::atomic::AtomicU64) as usize;

    let mut code = [0u8; STUB_LEN];
    code[0] = 0xB9;
    code[1..5].copy_from_slice(&import_id.to_le_bytes());
    code[5] = 0x48;
    code[6] = 0x8B;
    code[7] = 0x04;
    code[8] = 0x24; // mov rax, [rsp]
    code[9] = 0x48;
    code[10] = 0xA3; // mov [abs64], rax
    code[11..19].copy_from_slice(&(slot as u64).to_le_bytes());
    code[19] = 0x48;
    code[20] = 0xB8; // mov rax, imm64
    code[21..29].copy_from_slice(&handler.to_le_bytes());
    code[29] = 0xFF;
    code[30] = 0xE0; // jmp rax
    std::ptr::copy_nonoverlapping(code.as_ptr(), destination, code.len());
}

/// Generic Win64 ABI import trap. Unimplemented APIs return zero after logging.
pub extern "win64" fn unimplemented_import(import_id: u32) -> u64 {
    let (report, trace_nt_write) = {
        let mut imports = imports().lock().unwrap();
        let report = imports.get_mut(import_id as usize).map(|trap| {
            trap.calls += 1;
            if trap.calls == 1 || trap.calls.is_power_of_two() && trap.calls >= 1024 {
                Some((trap.dll.clone(), trap.symbol.clone(), trap.calls))
            } else {
                None
            }
        });
        let trace = imports.get(import_id as usize).is_some_and(|trap| {
            trap.calls == 1
                && trap.dll.eq_ignore_ascii_case("ntdll.dll")
                && trap.symbol == "NtWriteFile"
        });
        (report, trace)
    };
    if trace_nt_write {
        crate::msvcrt::trap_backtrace("unimplemented ntdll!NtWriteFile");
    }
    match report.flatten() {
        Some((dll, name, calls)) if calls > 1 => {
            if calls.is_power_of_two() && calls >= 1024 {
                rt::log(format_args!(
                    "UNIMPLEMENTED {dll}!{name} called {calls} times"
                ));
            }
        }
        Some((dll, name, _)) => {
            rt::log(format_args!("UNIMPLEMENTED {dll}!{name} -> 0"));
            log_trap_call_site();
        }
        None => {}
    }
    0
}

/// Log the guest call site that reached a trap, mapped to a guest RVA.
pub fn log_trap_call_site() {
    let base = rt::guest_image_base();
    let size = rt::guest_image_size();
    let return_address = last_trap_return();
    if base != 0 && return_address >= base && return_address < base + size {
        rt::log(format_args!(
            "  ...called from guest rva 0x{:X}",
            return_address - base
        ));
    }
}
