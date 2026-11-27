use super::{ExecutableMapping, Runtime};
use mead_winapi::ole::site::{
    OBJECT_WITH_SITE, PERSIST_INTERFACES, SECURITY_MANAGER, SERVICE_PROVIDER, WINDOW_INTERFACES,
};
use std::{io, sync::Arc};

const FAIL: u32 = 0x8000_4005;
const INVALID: u32 = 0x8007_0057;

unsafe fn invoke(runtime: &Arc<Runtime>, slot: usize, args: &[u32]) -> io::Result<u32> {
    let table = unsafe { (args[0] as *const u32).read_unaligned() };
    let method = unsafe { (table as *const u32).add(slot).read_unaligned() };
    runtime.call_guest(method, args)
}

static PROCESS_REFERENCE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
thread_local! {
    static THREAD_REFERENCE: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

pub(super) unsafe fn reference(
    runtime: &Arc<Runtime>,
    name: &str,
    arg: u32,
) -> io::Result<(u32, u32)> {
    use std::sync::atomic::Ordering;
    let (object, missing) = match name {
        "SetProcessReference" | "SHSetInstanceExplorer" => {
            PROCESS_REFERENCE.store(arg, Ordering::Release);
            return Ok((1, 0));
        }
        "SHSetThreadRef" => {
            THREAD_REFERENCE.set(arg);
            return Ok((1, 0));
        }
        "GetProcessReference" | "SHGetInstanceExplorer" | "_SHGetInstanceExplorer" => {
            (PROCESS_REFERENCE.load(Ordering::Acquire), FAIL)
        }
        "SHGetThreadRef" => (THREAD_REFERENCE.get(), 0x8000_4002),
        _ => unreachable!(),
    };
    if arg == 0 {
        return Ok((1, 0x8000_4003));
    }
    unsafe { (arg as *mut u32).write_unaligned(object) };
    if object == 0 {
        return Ok((1, missing));
    }
    unsafe { invoke(runtime, 1, &[object]) }?;
    Ok((1, 0))
}

pub(super) unsafe fn qi_search(runtime: &Arc<Runtime>, args: &[u32]) -> io::Result<u32> {
    let output = args[3] as *mut u32;
    if output.is_null() {
        return Ok(0x8000_4003);
    }
    unsafe { output.write_unaligned(0) };
    if args[..3].contains(&0) {
        return Ok(0x8000_4003);
    }
    let iid = unsafe { (args[2] as *const u128).read_unaligned() };
    let Some(offset) = (unsafe {
        mead_winapi::ole::site::search_interface_table(args[1] as *const u8, iid, true)
    }) else {
        return Ok(0x8000_4002);
    };
    let interface = args[0].wrapping_add_signed(offset);
    unsafe { invoke(runtime, 1, &[interface]) }?;
    unsafe { output.write_unaligned(interface) };
    Ok(0)
}

pub(super) unsafe fn dispatch(
    runtime: &Arc<Runtime>,
    name: &str,
    args: &[u32],
) -> io::Result<(u32, u32)> {
    if matches!(name, "IUnknown_AtomicRelease" | "IUnknown_Set") {
        use std::sync::atomic::{AtomicU32, Ordering};

        let set = name == "IUnknown_Set";
        let count = if set { 2 } else { 1 };
        if args[0] != 0 {
            let source = if set { args[1] } else { 0 };
            if source != 0 {
                unsafe { invoke(runtime, 1, &[source]) }?;
            }
            let previous =
                unsafe { AtomicU32::from_ptr(args[0] as *mut u32) }.swap(source, Ordering::AcqRel);
            if previous != 0 {
                unsafe { invoke(runtime, 2, &[previous]) }?;
            }
        }
        return Ok((count, 0));
    }
    let object = args[0];
    let (count, iid, slot) = match name {
        "IUnknown_GetSite" => {
            if args[..3].contains(&0) {
                return Ok((3, INVALID));
            }
            (3, OBJECT_WITH_SITE, 4)
        }
        "IUnknown_SetSite" => (2, OBJECT_WITH_SITE, 3),
        "IUnknown_GetClassID" => {
            if args[1] == 0 {
                return Ok((2, 0x8000_4003));
            }
            if object == 0 {
                unsafe { (args[1] as *mut u128).write_unaligned(0) };
            }
            (2, PERSIST_INTERFACES[0], 3)
        }
        "IUnknown_GetWindow" => (2, WINDOW_INTERFACES[0], 3),
        "IUnknown_QueryService" => {
            if args[3] == 0 {
                return Ok((4, FAIL));
            }
            unsafe { (args[3] as *mut u32).write_unaligned(0) };
            (4, SERVICE_PROVIDER, 3)
        }
        _ => unreachable!(),
    };
    if object == 0 {
        return Ok((count, FAIL));
    }
    let Ok(scratch) = ExecutableMapping::allocate_x86(20, 0) else {
        return Ok((count, 0x8007_000e));
    };
    let address = scratch.base() as u32;
    let output = (address + 16) as *mut u32;
    let query = |iid| unsafe {
        (address as *mut u128).write_unaligned(iid);
        output.write_unaligned(0);
        invoke(runtime, 0, &[object, address, address + 16])
    };
    let mut status = query(iid)?;
    let fallbacks: &[u128] = match name {
        "IUnknown_SetSite" => &[SECURITY_MANAGER],
        "IUnknown_GetWindow" => &WINDOW_INTERFACES[1..],
        "IUnknown_GetClassID" => &PERSIST_INTERFACES[1..],
        _ => &[],
    };
    for &iid in fallbacks {
        if (status as i32) >= 0 {
            break;
        }
        status = query(iid)?;
    }
    if (status as i32) < 0 {
        return Ok((count, status));
    }
    let target = unsafe { output.read_unaligned() };
    if target == 0 {
        return Ok((count, FAIL));
    }
    let mut argv = [target, 0, 0, 0];
    argv[1..count as usize].copy_from_slice(&args[1..count as usize]);
    let result = unsafe { invoke(runtime, slot, &argv[..count as usize]) };
    let release = unsafe { invoke(runtime, 2, &[target]) };
    Ok((count, result.and_then(|status| release.map(|_| status))?))
}

pub(super) const THREAD_REF_ARGS: [u32; 4] = [3, 1, 1, 0];

pub(super) fn thread_ref_offset(runtime: &Runtime) -> usize {
    super::threading_info::gate_offset(runtime) + super::threading_info::ARGS.len()
}

pub(super) unsafe fn create_thread_ref(runtime: &Runtime, counter: u32, output: u32) -> u32 {
    if counter == 0 || output == 0 {
        return INVALID;
    }
    let object = super::low_allocate(&runtime.allocations, 20);
    unsafe { (output as *mut u32).write_unaligned(object) };
    if object == 0 {
        return 0x8007_000e;
    }
    let offset = thread_ref_offset(runtime);
    unsafe {
        (object as *mut [u32; 5]).write([
            object + 8,
            counter,
            runtime.gates.import(offset),
            runtime.gates.import(offset + 1),
            runtime.gates.import(offset + 2),
        ]);
        std::sync::atomic::AtomicU32::from_ptr(counter as *mut u32)
            .store(1, std::sync::atomic::Ordering::Release);
    }
    0
}

pub(super) unsafe fn thread_ref_call(runtime: &Runtime, slot: usize, args: &[u32]) -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    let object = args[0];
    let counter = unsafe { ((object + 4) as *const u32).read() };
    let counter = unsafe { AtomicU32::from_ptr(counter as *mut u32) };
    match slot {
        0 => {
            if args[2] == 0 {
                return 0x8000_4003;
            }
            let output = args[2] as *mut u32;
            unsafe { output.write_unaligned(0) };
            if args[1] == 0 {
                return 0x8000_4003;
            }
            if unsafe { (args[1] as *const u128).read_unaligned() }
                != 0x46000000000000c00000000000000000
            {
                return 0x8000_4002;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            unsafe { output.write_unaligned(object) };
            0
        }
        1 => counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1),
        2 => {
            let remaining = counter.fetch_sub(1, Ordering::AcqRel).wrapping_sub(1);
            if remaining == 0 {
                runtime.allocations.lock().unwrap().remove(&object);
                mead_winapi::ole::site::notify_thread_ref_zero();
            }
            remaining
        }
        _ => unreachable!(),
    }
}

pub(super) const SHELL_START_SLOT: usize = 3;

struct ShellStart {
    runtime: Arc<Runtime>,
    procedure: u32,
    parameter: u32,
    flags: u32,
    callback: u32,
    references: [u32; 2],
    module: Option<u32>,
    ready: std::sync::mpsc::Sender<bool>,
}

thread_local! {
    static SHELL_START: std::cell::RefCell<Option<Box<ShellStart>>> = const { std::cell::RefCell::new(None) };
    static INHERITED_REFERENCE: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

pub(super) fn release_thread_reference(runtime: &Arc<Runtime>) -> io::Result<()> {
    let object = INHERITED_REFERENCE.replace(0);
    if object != 0 {
        unsafe { invoke(runtime, 2, &[object]) }?;
    }
    Ok(())
}

unsafe fn release_references(runtime: &Arc<Runtime>, references: [u32; 2]) -> io::Result<()> {
    let mut result = Ok(());
    for reference in references.into_iter().filter(|object| *object != 0) {
        let release = unsafe { invoke(runtime, 2, &[reference]) };
        result = result.and(release.map(|_| ()));
    }
    result
}

unsafe extern "win64" fn shell_worker(context: usize) -> u32 {
    let context = unsafe { Box::from_raw(context as *mut ShellStart) };
    let runtime = context.runtime.clone();
    SHELL_START.replace(Some(context));
    let address = runtime
        .gates
        .import(thread_ref_offset(&runtime) + SHELL_START_SLOT);
    let result = runtime.run_worker(address, &[], super::STACK_SIZE);
    let pending = SHELL_START.replace(None);
    drop(pending);
    match result {
        Ok(code) => code,
        Err(error) => {
            runtime.report_error(error);
            3
        }
    }
}

pub(super) fn run_shell_start() -> io::Result<u32> {
    use mead_winapi::ole;
    let context = SHELL_START
        .replace(None)
        .ok_or_else(|| io::Error::other("missing Shell thread startup context"))?;
    let runtime = &context.runtime;
    INHERITED_REFERENCE.set(context.references[0]);
    let ole = context.flags & 0x800 != 0;
    let initialized = if ole {
        ole::OleInitialize(std::ptr::null_mut()) >= 0
    } else if context.flags & 0x1008 != 0 {
        let mode = if context.flags & 8 != 0 { 2 } else { 0 };
        ole::CoInitializeEx(std::ptr::null_mut(), mode) >= 0
    } else {
        false
    };
    let mut counter = 0;
    let mut own_reference = 0;
    if context.flags & 0x20 != 0 {
        counter = super::low_allocate(&runtime.allocations, 8);
        if counter != 0 && unsafe { create_thread_ref(runtime, counter, counter + 4) } == 0 {
            own_reference = unsafe { ((counter + 4) as *const u32).read() };
            THREAD_REFERENCE.set(own_reference);
        }
    }
    let callback = if context.flags & 0x20 != 0 && own_reference == 0 {
        Err(io::Error::other(
            "failed to allocate Shell worker thread reference",
        ))
    } else if context.callback == 0 {
        Ok(0)
    } else {
        runtime.call_guest(context.callback, &[context.parameter])
    };
    let _ = context.ready.send(callback.is_ok());
    let result = callback.and_then(|_| runtime.call_guest(context.procedure, &[context.parameter]));
    let own_release = if own_reference != 0 {
        THREAD_REFERENCE.set(0);
        let result = unsafe { invoke(runtime, 2, &[own_reference]) };
        if result.is_ok() {
            let count = unsafe { &*(counter as *const std::sync::atomic::AtomicU32) };
            mead_winapi::ole::site::wait_for_thread_refs(count);
        }
        result.map(|_| ())
    } else {
        Ok(())
    };
    if counter != 0 && own_release.is_ok() {
        runtime.allocations.lock().unwrap().remove(&counter);
    }
    let thread_release = release_thread_reference(runtime);
    let process_release = unsafe { release_references(runtime, [0, context.references[1]]) };
    if initialized {
        if ole {
            ole::OleUninitialize();
        } else {
            ole::CoUninitialize();
        }
    }
    if let Some(module) = context.module {
        super::dll::free(runtime, module);
    }
    result.and_then(|code| {
        own_release
            .and(thread_release)
            .and(process_release)
            .map(|_| code)
    })
}

pub(super) unsafe fn create_shell_thread(
    runtime: &Arc<Runtime>,
    args: &[u32],
    with_handle: bool,
) -> io::Result<u32> {
    use std::sync::atomic::Ordering;

    let [procedure, parameter, flags, callback] = [args[0], args[1], args[2], args[3]];
    let output = if with_handle {
        args[4] as *mut u32
    } else {
        std::ptr::null_mut()
    };
    if !output.is_null() {
        unsafe { output.write_unaligned(0) };
    }
    if procedure == 0 || flags & 1 != 0 && callback != 0 {
        mead_rt::set_guest_last_error(87);
        return Ok(0);
    }
    if flags & !0x3a3f != 0 {
        mead_rt::set_guest_last_error(50);
        return Ok(0);
    }
    let mut references = [0, 0];
    for (index, object) in [
        THREAD_REFERENCE.get(),
        PROCESS_REFERENCE.load(Ordering::Acquire),
    ]
    .into_iter()
    .enumerate()
    {
        if object != 0 && flags & (2 << index) != 0 {
            if let Err(error) = unsafe { invoke(runtime, 1, &[object]) } {
                let _ = unsafe { release_references(runtime, references) };
                return Err(error);
            }
            references[index] = object;
        }
    }

    let module = if flags & 0x2000 == 0 {
        super::dll::retain_by_address(runtime, procedure)
    } else {
        None
    };
    if flags & 0x2010 == 0x10 && module.is_none() {
        unsafe { release_references(runtime, references) }?;
        mead_rt::set_guest_last_error(126);
        return Ok(0);
    }

    let (ready, wait) = std::sync::mpsc::channel();
    let context = Box::into_raw(Box::new(ShellStart {
        runtime: runtime.clone(),
        procedure,
        parameter,
        flags,
        callback,
        references,
        module,
        ready,
    }));
    let handle = unsafe {
        super::k::CreateThread(
            std::ptr::null(),
            0,
            shell_worker as *const () as usize,
            context as usize,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == 0 {
        drop(unsafe { Box::from_raw(context) });
        let result = if flags & 1 != 0 {
            runtime.call_guest(procedure, &[parameter]).map(|_| 1)
        } else {
            Ok(0)
        };
        let release = unsafe { release_references(runtime, references) };
        if let Some(module) = module {
            super::dll::free(runtime, module);
        }
        return result.and_then(|code| release.map(|()| code));
    }
    match wait.recv() {
        Ok(true) => {}
        Ok(false) => {
            super::f::CloseHandle(handle);
            mead_rt::set_guest_last_error(31);
            return Ok(0);
        }
        Err(_) => {
            super::f::CloseHandle(handle);
            let release = unsafe { release_references(runtime, references) };
            if let Some(module) = module {
                super::dll::free(runtime, module);
            }
            release?;
            mead_rt::set_guest_last_error(31);
            return Ok(0);
        }
    }
    if output.is_null() {
        super::f::CloseHandle(handle);
    } else {
        unsafe { output.write_unaligned(handle as u32) };
    }
    Ok(1)
}

pub(super) unsafe fn strret_ansi(runtime: &Runtime, args: &[u32], buffer: bool) -> u32 {
    use mead_winapi::ole::strret;
    let output = args[2] as *mut u8;
    unsafe {
        if buffer {
            output.write(0)
        } else {
            output.cast::<u32>().write_unaligned(0)
        }
    }
    let Some((bytes, owned)) =
        (unsafe { strret::decode_ansi(args[0] as *const u8, args[1] as *const u8, true) })
    else {
        return FAIL;
    };
    if owned != 0 {
        runtime.allocations.lock().unwrap().remove(&(owned as u32));
    }
    if bytes.is_empty() {
        return FAIL;
    }
    if buffer {
        return unsafe { strret::write_ansi_buffer(&bytes, output, args[3], owned != 0) as u32 };
    }
    let address = super::low_allocate(&runtime.allocations, bytes.len());
    if address == 0 {
        return 0x8007_000e;
    }
    unsafe {
        (address as *mut u8).copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
        output.cast::<u32>().write_unaligned(address);
    }
    0
}
