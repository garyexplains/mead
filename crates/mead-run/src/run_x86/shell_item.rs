//! Filesystem shell items with PE32 COM vtables.
use super::{ExecutableMapping, Runtime, low_allocate, shell_name32};
use std::{collections::HashMap, ptr, sync::Arc};

const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const ITEM: u128 = 0xfe7bc361e2a155bc42eee71843826d1e;
const ITEM2: u128 = 0x930c3160189b2eab4307919f7e9fb0d3;
const INVALID: u32 = 0x8007_0057;
const NO_INTERFACE: u32 = 0x8000_4002;
const NOT_IMPLEMENTED: u32 = 0x8000_4001;
const OUT_OF_MEMORY: u32 = 0x8007_000e;

pub(super) const ARGS: [u32; 21] = [
    3, 1, 1, 5, 2, 3, 3, 4, 4, 5, 6, 4, 2, 3, 3, 3, 3, 3, 3, 3, 3,
];
pub(super) type Objects = HashMap<u32, Object>;

pub(super) struct Object {
    _mapping: ExecutableMapping,
    refs: u32,
    path: Arc<str>,
}

pub(super) fn gate_offset(runtime: &Runtime) -> usize {
    runtime.shell_folder_offset
        + super::shell_folder::ARGS.len()
        + super::shell_folder::ENUM_ARGS.len()
        + super::shell_data::ARGS.len()
        + super::shell_folder::INFO_ARGS.len()
}

const PROPERTY_STORE: u128 = 0x99cfbd1dbacd028d44468cf2886d8eeb;
const CAPABILITIES: u128 = 0xcc6ad5ea096941bf4d49186ec8e2d566;
pub(super) const CAPABILITY_ARGS: [u32; 4] = [3, 1, 1, 2];
const CAPABILITY_OFFSET: u32 = (STORE_ARGS.len() as u32 + 1) * 4;
const NAMED_PROPERTY_STORE: u128 = 0x22148ae9132f7785476497b071604b0f;
pub(super) const NAMED_ARGS: [u32; 7] = [3, 1, 1, 3, 3, 2, 3];
const NAMED_OFFSET: u32 = CAPABILITY_OFFSET + (CAPABILITY_ARGS.len() as u32 + 1) * 4;
const PROPERTY_BAG: u128 = 0x51b84b00aa00358111ce42cb55272a00;
pub(super) const BAG_ARGS: [u32; 5] = [3, 1, 1, 4, 3];
const BAG_OFFSET: u32 = NAMED_OFFSET + (NAMED_ARGS.len() as u32 + 1) * 4;

const PROPERTY_STORE_CACHE: u128 = 0x4fbfab726c747d934e909a913017056d;
pub(super) const STORE_ARGS: [u32; 12] = [3, 1, 1, 2, 3, 3, 3, 1, 3, 4, 3, 4];
const DESCRIPTION_LIST: u128 = 0x0e44d36719017f814b26c39b1f9fc1d0;
const DESCRIPTION: u128 = 0x148828d2757dd1a145493e966f79d558;
const ENUM_TYPE_LIST: u128 = 0xa6c92cfb4212ba9445573d84a99400f4;
pub(super) const ENUM_TYPE_ARGS: [u32; 7] = [3, 1, 1, 2, 4, 4, 3];
const PROPERTY_SYSTEM: u128 = 0xa33580dbb06fa488442bc3e6ca724e8a;
const MEMORY_STORE_CLASS: u128 = 0xc59225800f63a1b94e1e63039a02e012;
const PROPERTY_SYSTEM_CLASS: u128 = 0x4b8f7904795db29f4f4658aeb8967f85;
const CLASS_FACTORY: u128 = 0x46000000000000c00000000000000001;
pub(super) const FACTORY_ARGS: [u32; 5] = [3, 1, 1, 4, 2];
pub(super) const SYSTEM_ARGS: [u32; 12] = [3, 1, 1, 4, 4, 4, 4, 6, 5, 2, 2, 1];
pub(super) const LIST_ARGS: [u32; 5] = [3, 1, 1, 2, 4];
pub(super) const DESCRIPTION_ARGS: [u32; 24] = [
    3, 1, 1, 2, 2, 2, 2, 2, 3, 2, 2, 2, 2, 2, 2, 5, 2, 3, 2, 3, 3, 2, 4, 2,
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PropertyInterface {
    Store,
    MemoryStore,
    List,
    Description,
    EnumTypeList,
    System,
    Factory,
    MemoryFactory,
}

impl PropertyInterface {
    fn iid(self) -> u128 {
        match self {
            Self::Store | Self::MemoryStore => PROPERTY_STORE,
            Self::List => DESCRIPTION_LIST,
            Self::Description => DESCRIPTION,
            Self::EnumTypeList => ENUM_TYPE_LIST,
            Self::System => PROPERTY_SYSTEM,
            Self::Factory | Self::MemoryFactory => CLASS_FACTORY,
        }
    }

    fn gates(self, runtime: &Runtime) -> (usize, &'static [u32]) {
        match self {
            Self::Store | Self::MemoryStore => (store_offset(runtime), &STORE_ARGS),
            Self::List => (list_offset(runtime), &LIST_ARGS),
            Self::Description => (description_offset(runtime), &DESCRIPTION_ARGS),
            Self::EnumTypeList => (enum_type_offset(runtime), &ENUM_TYPE_ARGS),
            Self::System => (system_offset(runtime), &SYSTEM_ARGS),
            Self::Factory | Self::MemoryFactory => (factory_offset(runtime), &FACTORY_ARGS),
        }
    }
}

pub(super) fn list_offset(runtime: &Runtime) -> usize {
    store_offset(runtime) + STORE_ARGS.len()
}

pub(super) fn description_offset(runtime: &Runtime) -> usize {
    list_offset(runtime) + LIST_ARGS.len()
}

pub(super) fn enum_type_offset(runtime: &Runtime) -> usize {
    description_offset(runtime) + DESCRIPTION_ARGS.len()
}

pub(super) fn system_offset(runtime: &Runtime) -> usize {
    enum_type_offset(runtime) + ENUM_TYPE_ARGS.len()
}

pub(super) fn factory_offset(runtime: &Runtime) -> usize {
    system_offset(runtime) + SYSTEM_ARGS.len()
}

pub(super) fn capability_offset(runtime: &Runtime) -> usize {
    factory_offset(runtime) + FACTORY_ARGS.len()
}

pub(super) fn named_offset(runtime: &Runtime) -> usize {
    capability_offset(runtime) + CAPABILITY_ARGS.len()
}

pub(super) fn bag_offset(runtime: &Runtime) -> usize {
    named_offset(runtime) + NAMED_ARGS.len()
}

fn store_interface_address(base: u32, iid: u128) -> u32 {
    base + match iid {
        CAPABILITIES => CAPABILITY_OFFSET,
        NAMED_PROPERTY_STORE => NAMED_OFFSET,
        PROPERTY_BAG => BAG_OFFSET,
        _ => 0,
    }
}

fn is_store(interface: PropertyInterface) -> bool {
    matches!(
        interface,
        PropertyInterface::Store | PropertyInterface::MemoryStore
    )
}

pub(super) unsafe fn propsys_class_object(
    runtime: &Runtime,
    class: u32,
    iid: u32,
    output: u32,
) -> u32 {
    if output == 0 {
        return 0x8000_4003;
    }
    unsafe { write(output, 0) };
    let mut host = 0;
    let status = unsafe {
        mead_winapi::ole::propsys_class_object(class as *const u8, iid as *const u8, &mut host)
    };
    if status < 0 {
        return status as u32;
    }
    let interface = if unsafe { (class as *const u128).read_unaligned() } == MEMORY_STORE_CLASS {
        PropertyInterface::MemoryFactory
    } else {
        PropertyInterface::Factory
    };
    unsafe { publish_property(runtime, HostItem(host), interface, output) }
}

pub(super) unsafe fn activate_property_class(
    runtime: &Runtime,
    args: &[u32],
    factory: bool,
) -> Option<u32> {
    let class = args[0] as *const u8;
    if class.is_null() {
        return None;
    }
    let memory = match unsafe { class.cast::<u128>().read_unaligned() } {
        PROPERTY_SYSTEM_CLASS => false,
        MEMORY_STORE_CLASS => true,
        _ => return None,
    };
    let output = args[4];
    if output == 0 {
        return Some(0x8000_4003);
    }
    unsafe { write(output, 0) };
    let iid = args[3] as *const u8;
    let interface = match (memory, factory) {
        (true, true) => PropertyInterface::MemoryFactory,
        (true, false) => PropertyInterface::MemoryStore,
        (false, true) => PropertyInterface::Factory,
        (false, false) => PropertyInterface::System,
    };
    if memory && !factory && !unsafe { supports_property_interface(iid, interface) } {
        return Some(NO_INTERFACE);
    }

    let store_iid = PROPERTY_STORE.to_le_bytes();
    let native_iid = if memory && !factory {
        store_iid.as_ptr()
    } else {
        iid
    };
    let mut host = 0;
    let status = unsafe {
        if factory {
            mead_winapi::ole::CoGetClassObject(class, args[1], args[2] as *const u8, iid, &mut host)
        } else {
            mead_winapi::ole::CoCreateInstance(
                class,
                args[1] as *const u8,
                args[2],
                native_iid,
                std::ptr::from_mut(&mut host).cast(),
            )
        }
    };
    Some(if status < 0 {
        status as u32
    } else if memory && !factory {
        unsafe { publish_requested_store(runtime, host, interface, iid, output) }
    } else {
        unsafe { publish_property(runtime, HostItem(host), interface, output) }
    })
}

unsafe fn supports_property_interface(iid: *const u8, interface: PropertyInterface) -> bool {
    if iid.is_null() {
        return false;
    }
    let iid = unsafe { iid.cast::<u128>().read_unaligned() };
    iid == UNKNOWN
        || iid == interface.iid()
        || (interface == PropertyInterface::MemoryStore
            && matches!(
                iid,
                PROPERTY_STORE_CACHE | NAMED_PROPERTY_STORE | PROPERTY_BAG
            ))
        || (is_store(interface) && iid == CAPABILITIES)
}

pub(super) unsafe fn memory_property_store(runtime: &Runtime, iid: u32, output: u32) -> u32 {
    if output == 0 {
        return 0x8000_4003;
    }
    unsafe { write(output, 0) };
    let iid = iid as *const u8;
    let interface = PropertyInterface::MemoryStore;
    if iid.is_null() {
        return INVALID;
    }
    if !unsafe { supports_property_interface(iid, interface) } {
        return NO_INTERFACE;
    }
    let mut host = 0;
    let status = unsafe {
        mead_winapi::ole::PSCreateMemoryPropertyStore(
            PROPERTY_STORE.to_le_bytes().as_ptr(),
            &mut host,
        )
    };
    if status < 0 {
        return status as u32;
    }
    unsafe { publish_requested_store(runtime, host, interface, iid, output) }
}

pub(super) unsafe fn property_system(runtime: &Runtime, iid: u32, output: u32) -> u32 {
    if output == 0 {
        return INVALID;
    }
    unsafe { write(output, 0) };
    let mut host = 0;
    let status = unsafe { mead_winapi::ole::PSGetPropertySystem(iid as *const u8, &mut host) };
    if status < 0 {
        return status as u32;
    }
    unsafe { publish_property(runtime, HostItem(host), PropertyInterface::System, output) }
}

pub(super) type Stores = HashMap<u32, Store>;

pub(super) struct Store {
    _mapping: ExecutableMapping,
    refs: u32,
    host: Arc<HostItem>,
    interface: PropertyInterface,
}

pub(super) fn store_offset(runtime: &Runtime) -> usize {
    gate_offset(runtime) + ARGS.len()
}

unsafe fn publish_requested_store(
    runtime: &Runtime,
    host: usize,
    interface: PropertyInterface,
    iid: *const u8,
    output: u32,
) -> u32 {
    let status = unsafe { publish_property(runtime, HostItem(host), interface, output) };
    if status == 0 {
        let primary = unsafe { (output as *const u32).read_unaligned() };
        let iid = unsafe { iid.cast::<u128>().read_unaligned() };
        unsafe { write(output, store_interface_address(primary, iid)) };
    }
    status
}

unsafe fn open_store(runtime: &Runtime, path: &str, slot: usize, args: &[u32]) -> u32 {
    let output = args[(ARGS[slot] - 1) as usize];
    if output == 0 {
        return INVALID;
    }
    unsafe { write(output, 0) };
    let iid = args[(ARGS[slot] - 2) as usize];
    if iid == 0 {
        return INVALID;
    }
    if !matches!(
        unsafe { (iid as *const u128).read_unaligned() },
        UNKNOWN | PROPERTY_STORE | CAPABILITIES
    ) {
        return NO_INTERFACE;
    }
    let item = match HostItem::open(path) {
        Ok(item) => item,
        Err(status) => return status,
    };
    let mut host = 0;
    let status = unsafe {
        let iid = PROPERTY_STORE.to_le_bytes();
        if slot == 10 {
            let open: unsafe extern "win64" fn(
                usize,
                *const u8,
                u32,
                u32,
                *const u8,
                *mut usize,
            ) -> i32 = std::mem::transmute(item.method(10));
            open(
                item.0,
                args[1] as *const u8,
                args[2],
                args[3],
                iid.as_ptr(),
                &mut host,
            )
        } else {
            let open: unsafe extern "win64" fn(usize, u32, *const u8, *mut usize) -> i32 =
                std::mem::transmute(item.method(8));
            open(item.0, args[1], iid.as_ptr(), &mut host)
        }
    };
    if status < 0 {
        return status as u32;
    }
    unsafe {
        publish_requested_store(
            runtime,
            host,
            PropertyInterface::Store,
            iid as *const u8,
            output,
        )
    }
}

unsafe fn publish_property(
    runtime: &Runtime,
    host: HostItem,
    interface: PropertyInterface,
    output: u32,
) -> u32 {
    let (offset, args) = interface.gates(runtime);
    let host = Arc::new(host);
    let capability_words = if is_store(interface) {
        CAPABILITY_ARGS.len() + 1
    } else {
        0
    };
    let Ok(mut mapping) = ExecutableMapping::allocate_x86(
        (args.len()
            + 1
            + capability_words
            + if interface == PropertyInterface::MemoryStore {
                NAMED_ARGS.len() + BAG_ARGS.len() + 2
            } else {
                0
            })
            * 4,
        0,
    ) else {
        return OUT_OF_MEMORY;
    };
    let address = mapping.base() as u32;
    let table = mapping.as_mut_ptr().cast::<u32>();
    unsafe {
        table.write(address + 4);
        for slot in 0..args.len() {
            table
                .add(slot + 1)
                .write(runtime.gates.import(offset + slot));
        }
        if is_store(interface) {
            let capability = table.add(args.len() + 1);
            capability.write(address + CAPABILITY_OFFSET + 4);
            for slot in 0..CAPABILITY_ARGS.len() {
                capability
                    .add(slot + 1)
                    .write(runtime.gates.import(capability_offset(runtime) + slot));
            }
        }
        if interface == PropertyInterface::MemoryStore {
            let named = table.add((NAMED_OFFSET / 4) as usize);
            named.write(address + NAMED_OFFSET + 4);
            for slot in 0..NAMED_ARGS.len() {
                named
                    .add(slot + 1)
                    .write(runtime.gates.import(named_offset(runtime) + slot));
            }
        }
        if interface == PropertyInterface::MemoryStore {
            let bag = table.add((BAG_OFFSET / 4) as usize);
            bag.write(address + BAG_OFFSET + 4);
            for slot in 0..BAG_ARGS.len() {
                bag.add(slot + 1)
                    .write(runtime.gates.import(bag_offset(runtime) + slot));
            }
        }
        write(output, address);
    }
    runtime.shell_stores.lock().unwrap().insert(
        address,
        Store {
            _mapping: mapping,
            refs: 1,
            host,
            interface,
        },
    );
    0
}

pub(super) unsafe fn store_from_path(runtime: &Runtime, args: &[u32]) -> u32 {
    if args[4] == 0 {
        return INVALID;
    }
    unsafe { write(args[4], 0) };
    let Some(path) = (unsafe { mead_rt::wide_to_string(args[0] as *const u16) }) else {
        return INVALID;
    };
    unsafe { open_store(runtime, &path, 8, &[0, args[2], args[3], args[4]]) }
}

pub(super) unsafe fn describe_property(runtime: &Runtime, name: &str, args: &[u32]) -> u32 {
    use mead_winapi::ole;
    let (input, iid, output) = (args[0], args[1], args[2]);
    if output == 0 {
        return 0x8000_4003; // E_POINTER
    }
    unsafe { write(output, 0) };
    let mut host = 0;
    let (status, interface) = unsafe {
        match name {
            "PSGetPropertyDescription" => (
                ole::PSGetPropertyDescription(input as *const u8, iid as *const u8, &mut host),
                PropertyInterface::Description,
            ),
            "PSGetPropertyDescriptionByName" => (
                ole::PSGetPropertyDescriptionByName(
                    input as *const u16,
                    iid as *const u8,
                    &mut host,
                ),
                PropertyInterface::Description,
            ),
            "PSGetPropertyDescriptionListFromString" => (
                ole::PSGetPropertyDescriptionListFromString(
                    input as *const u16,
                    iid as *const u8,
                    &mut host,
                ),
                PropertyInterface::List,
            ),
            "PSEnumeratePropertyDescriptions" => (
                ole::PSEnumeratePropertyDescriptions(input, iid as *const u8, &mut host),
                PropertyInterface::List,
            ),
            _ => unreachable!(),
        }
    };
    if status < 0 {
        return status as u32;
    }
    unsafe { publish_property(runtime, HostItem(host), interface, output) }
}

unsafe fn open_description_list(runtime: &Runtime, path: &str, args: &[u32]) -> u32 {
    let [_, key, iid, output, ..] = args else {
        return INVALID;
    };
    if *output == 0 {
        return INVALID;
    }
    unsafe { write(*output, 0) };
    if *iid == 0 || *key == 0 {
        return INVALID;
    }
    if !matches!(
        unsafe { (*iid as *const u128).read_unaligned() },
        UNKNOWN | DESCRIPTION_LIST
    ) {
        return NO_INTERFACE;
    }
    let item = match HostItem::open(path) {
        Ok(item) => item,
        Err(status) => return status,
    };
    let mut host = 0;
    let status = unsafe {
        let get: unsafe extern "win64" fn(usize, *const u8, *const u8, *mut usize) -> i32 =
            std::mem::transmute(item.method(11));
        get(
            item.0,
            *key as *const u8,
            DESCRIPTION_LIST.to_le_bytes().as_ptr(),
            &mut host,
        )
    };
    if status < 0 {
        return status as u32;
    }
    unsafe { publish_property(runtime, HostItem(host), PropertyInterface::List, *output) }
}

pub(super) unsafe fn call_property(
    runtime: &Runtime,
    interface: PropertyInterface,
    slot: usize,
    args: &[u32],
) -> u32 {
    let this = args[0];
    let (host, interface) = {
        let mut stores = runtime.shell_stores.lock().unwrap();
        let Some(store) = stores.get_mut(&this) else {
            return INVALID;
        };
        if store.interface.iid() != interface.iid() {
            return INVALID;
        }
        match slot {
            0 => {
                if args[2] == 0 {
                    return INVALID;
                }
                unsafe { write(args[2], 0) };
                if args[1] == 0 {
                    return INVALID;
                }
                if !unsafe { supports_property_interface(args[1] as *const u8, store.interface) } {
                    return NO_INTERFACE;
                }
                store.refs += 1;
                let iid = unsafe { (args[1] as *const u128).read_unaligned() };
                unsafe { write(args[2], store_interface_address(this, iid)) };
                return 0;
            }
            1 => {
                store.refs += 1;
                return store.refs;
            }
            2 => {
                store.refs -= 1;
                let refs = store.refs;
                if refs == 0 {
                    stores.remove(&this);
                }
                return refs;
            }
            _ => (Arc::clone(&store.host), store.interface),
        }
    };
    match interface {
        PropertyInterface::List => return unsafe { call_list(runtime, &host, slot, args) },
        PropertyInterface::Description => {
            return unsafe { call_description(runtime, &host, slot, args) };
        }
        PropertyInterface::EnumTypeList => {
            return unsafe { call_enum_type_list(&host, slot, args) };
        }
        PropertyInterface::System => return unsafe { call_system(runtime, &host, slot, args) },
        PropertyInterface::Factory | PropertyInterface::MemoryFactory => {
            let target = if interface == PropertyInterface::MemoryFactory {
                PropertyInterface::MemoryStore
            } else {
                PropertyInterface::System
            };
            return unsafe { call_factory(runtime, &host, slot, args, target) };
        }
        PropertyInterface::Store | PropertyInterface::MemoryStore => {}
    }
    if slot >= 8 && interface != PropertyInterface::MemoryStore {
        return NO_INTERFACE;
    }
    unsafe {
        match slot {
            3 => {
                let count: unsafe extern "win64" fn(usize, *mut u32) -> i32 =
                    std::mem::transmute(host.method(3));
                count(host.0, args[1] as *mut u32) as u32
            }
            4 => {
                let at: unsafe extern "win64" fn(usize, u32, *mut u8) -> i32 =
                    std::mem::transmute(host.method(4));
                at(host.0, args[1], args[2] as *mut u8) as u32
            }
            5 => get_variant(runtime, &host, 5, args[1], args[2]),
            6 | 11 if interface == PropertyInterface::MemoryStore => {
                let mut pointers = Vec::new();
                let value = match widen_store_value(args[2], &mut pointers) {
                    Ok(value) => value,
                    Err(status) => return status,
                };
                if slot == 11 {
                    let set: unsafe extern "win64" fn(usize, *const u8, *const u8, u32) -> i32 =
                        std::mem::transmute(host.method(slot));
                    return set(host.0, args[1] as *const u8, value.as_ptr(), args[3]) as u32;
                }
                let set: unsafe extern "win64" fn(usize, *const u8, *const u8) -> i32 =
                    std::mem::transmute(host.method(6));
                set(host.0, args[1] as *const u8, value.as_ptr()) as u32
            }
            6 => 0x8003_0005, // STG_E_ACCESSDENIED for the read-only filesystem store.
            7 => {
                let commit: unsafe extern "win64" fn(usize) -> i32 =
                    std::mem::transmute(host.method(7));
                commit(host.0) as u32
            }
            8 => {
                let get: unsafe extern "win64" fn(usize, *const u8, *mut u32) -> i32 =
                    std::mem::transmute(host.method(slot));
                get(host.0, args[1] as *const u8, args[2] as *mut u32) as u32
            }
            9 => {
                if args[2] == 0 || args[3] == 0 {
                    return 0x8000_4003;
                }
                let out = args[2] as *mut u8;
                out.write_bytes(0, 16);
                let mut value = [0u8; 24];
                let get: unsafe extern "win64" fn(usize, *const u8, *mut u8, *mut u32) -> i32 =
                    std::mem::transmute(host.method(slot));
                let status = get(
                    host.0,
                    args[1] as *const u8,
                    value.as_mut_ptr(),
                    args[3] as *mut u32,
                );
                if status < 0 {
                    return status as u32;
                }
                narrow_property_value(runtime, &mut value, out)
            }
            10 => {
                let set: unsafe extern "win64" fn(usize, *const u8, u32) -> i32 =
                    std::mem::transmute(host.method(slot));
                set(host.0, args[1] as *const u8, args[2]) as u32
            }
            _ => unreachable!(),
        }
    }
}

pub(super) unsafe fn call_capability(runtime: &Runtime, slot: usize, args: &[u32]) -> u32 {
    let Some(owner) = args[0].checked_sub(CAPABILITY_OFFSET) else {
        return INVALID;
    };
    if slot < 3 {
        let mut forwarded = [0; 3];
        let count = CAPABILITY_ARGS[slot] as usize;
        forwarded[..count].copy_from_slice(&args[..count]);
        forwarded[0] = owner;
        return unsafe { call_property(runtime, PropertyInterface::Store, slot, &forwarded) };
    }
    let stores = runtime.shell_stores.lock().unwrap();
    let Some(store) = stores.get(&owner).filter(|store| is_store(store.interface)) else {
        return INVALID;
    };
    if args[1] == 0 {
        return 0x8000_4003;
    }
    u32::from(store.interface != PropertyInterface::MemoryStore)
}

pub(super) unsafe fn call_named(runtime: &Runtime, slot: usize, args: &[u32]) -> u32 {
    let Some(owner) = args[0].checked_sub(NAMED_OFFSET) else {
        return INVALID;
    };
    let store = {
        let stores = runtime.shell_stores.lock().unwrap();
        let Some(store) = stores
            .get(&owner)
            .filter(|store| store.interface == PropertyInterface::MemoryStore)
        else {
            return INVALID;
        };
        Arc::clone(&store.host)
    };
    if slot < 3 {
        let mut forwarded = [0; 3];
        let count = NAMED_ARGS[slot] as usize;
        forwarded[..count].copy_from_slice(&args[..count]);
        forwarded[0] = owner;
        return unsafe { call_property(runtime, PropertyInterface::Store, slot, &forwarded) };
    }

    let mut named = 0;
    unsafe {
        let query: unsafe extern "win64" fn(usize, *const u8, *mut usize) -> i32 =
            std::mem::transmute(store.method(0));
        let status = query(
            store.0,
            NAMED_PROPERTY_STORE.to_le_bytes().as_ptr(),
            &mut named,
        );
        if status < 0 {
            return status as u32;
        }
        let named = HostItem(named);
        match slot {
            3 => get_variant(runtime, &named, slot, args[1], args[2]),
            4 => {
                let mut pointers = Vec::new();
                let value = match widen_store_value(args[2], &mut pointers) {
                    Ok(value) => value,
                    Err(status) => return status,
                };
                let set: unsafe extern "win64" fn(usize, *const u16, *const u8) -> i32 =
                    std::mem::transmute(named.method(slot));
                set(named.0, args[1] as *const u16, value.as_ptr()) as u32
            }
            5 => {
                let count: unsafe extern "win64" fn(usize, *mut u32) -> i32 =
                    std::mem::transmute(named.method(slot));
                count(named.0, args[1] as *mut u32) as u32
            }
            6 => {
                let output = args[2];
                if output == 0 {
                    return 0x8000_4003;
                }
                write(output, 0);
                let at: unsafe extern "win64" fn(usize, u32, *mut *mut u16) -> i32 =
                    std::mem::transmute(named.method(slot));
                let mut name = ptr::null_mut();
                let status = at(named.0, args[1], &mut name);
                if status < 0 {
                    return status as u32;
                }
                let mut variant = [0u8; 24];
                variant[0] = 8; // VT_BSTR. Transfer and clear the native allocation.
                variant
                    .as_mut_ptr()
                    .add(8)
                    .cast::<*mut u16>()
                    .write_unaligned(name);
                let mut guest = [0u8; 16];
                let status = narrow_property_value(runtime, &mut variant, guest.as_mut_ptr());
                if status == 0 {
                    write(output, guest.as_ptr().add(8).cast::<u32>().read_unaligned());
                }
                status
            }
            _ => unreachable!(),
        }
    }
}

pub(super) unsafe fn call_bag(runtime: &Runtime, slot: usize, args: &[u32]) -> u32 {
    let Some(owner) = args[0].checked_sub(BAG_OFFSET) else {
        return INVALID;
    };
    let store = {
        let stores = runtime.shell_stores.lock().unwrap();
        let Some(store) = stores
            .get(&owner)
            .filter(|store| store.interface == PropertyInterface::MemoryStore)
        else {
            return INVALID;
        };
        Arc::clone(&store.host)
    };
    if slot < 3 {
        let mut forwarded = [0; 3];
        let count = BAG_ARGS[slot] as usize;
        forwarded[..count].copy_from_slice(&args[..count]);
        forwarded[0] = owner;
        return unsafe { call_property(runtime, PropertyInterface::Store, slot, &forwarded) };
    }
    let mut bag = 0;
    unsafe {
        let query: unsafe extern "win64" fn(usize, *const u8, *mut usize) -> i32 =
            std::mem::transmute(store.method(0));
        let status = query(store.0, PROPERTY_BAG.to_le_bytes().as_ptr(), &mut bag);
        if status < 0 {
            return status as u32;
        }
        let bag = HostItem(bag);
        const TYPE_MISMATCH: u32 = 0x8002_0005;
        if args[1] == 0 || args[2] == 0 {
            return 0x8000_4003;
        }
        let guest = args[2] as *mut u8;
        let requested = guest.cast::<u16>().read_unaligned();
        if !matches!(requested, 0..=5 | 8 | 11 | 16..=23) {
            return TYPE_MISMATCH;
        }
        if slot == 4 {
            let value = match widen_property_value(args[2]) {
                Ok(value) => value,
                Err(status) => return status,
            };
            let write: unsafe extern "win64" fn(usize, *const u16, *const u8) -> i32 =
                std::mem::transmute(bag.method(slot));
            return write(bag.0, args[1] as *const u16, value.as_ptr()) as u32;
        }
        // The native reader clears its in/out variant. Pass only the requested
        // type so it never frees a pointer owned by the guest.
        let mut value = [0u8; 24];
        value.as_mut_ptr().cast::<u16>().write_unaligned(requested);
        let read: unsafe extern "win64" fn(usize, *const u16, *mut u8, usize) -> i32 =
            std::mem::transmute(bag.method(slot));
        let status = read(bag.0, args[1] as *const u16, value.as_mut_ptr(), 0);
        if status < 0 {
            return status as u32;
        }
        let mut replacement = [0u8; 16];
        let status = narrow_property_value(runtime, &mut value, replacement.as_mut_ptr());
        if status != 0 {
            return status;
        }
        let status = super::clear_guest_automation_variant(&runtime.allocations, args[2]);
        if status == 0 {
            ptr::copy_nonoverlapping(replacement.as_ptr(), guest, 16);
        } else if replacement[0] == 8 {
            let data = replacement.as_ptr().add(8).cast::<u32>().read_unaligned();
            super::free_bstr(&runtime.allocations, data);
        }
        status
    }
}

unsafe fn call_list(runtime: &Runtime, host: &HostItem, slot: usize, args: &[u32]) -> u32 {
    if slot == 3 {
        let count: unsafe extern "win64" fn(usize, *mut u32) -> i32 =
            unsafe { std::mem::transmute(host.method(3)) };
        return unsafe { count(host.0, args[1] as *mut u32) as u32 };
    }
    if args[3] == 0 {
        return INVALID;
    }
    unsafe { write(args[3], 0) };
    if args[2] == 0 {
        return INVALID;
    }
    if !matches!(
        unsafe { (args[2] as *const u128).read_unaligned() },
        UNKNOWN | DESCRIPTION
    ) {
        return NO_INTERFACE;
    }
    let mut child = 0;
    let status = unsafe {
        let get: unsafe extern "win64" fn(usize, u32, *const u8, *mut usize) -> i32 =
            std::mem::transmute(host.method(4));
        get(
            host.0,
            args[1],
            DESCRIPTION.to_le_bytes().as_ptr(),
            &mut child,
        )
    };
    if status < 0 {
        return status as u32;
    }
    unsafe {
        publish_property(
            runtime,
            HostItem(child),
            PropertyInterface::Description,
            args[3],
        )
    }
}

unsafe fn call_factory(
    runtime: &Runtime,
    host: &HostItem,
    slot: usize,
    args: &[u32],
    target: PropertyInterface,
) -> u32 {
    unsafe {
        if slot == 4 {
            let lock: unsafe extern "win64" fn(usize, i32) -> i32 =
                std::mem::transmute(host.method(slot));
            return lock(host.0, args[1] as i32) as u32;
        }
        let output = args[3];
        if output == 0 {
            return 0x8000_4003;
        }
        write(output, 0);
        if target == PropertyInterface::MemoryStore
            && !supports_property_interface(args[2] as *const u8, target)
        {
            return NO_INTERFACE;
        }

        let create: unsafe extern "win64" fn(usize, *const u8, *const u8, *mut usize) -> i32 =
            std::mem::transmute(host.method(slot));
        let mut instance = 0;
        let iid = args[2] as *const u8;
        let store_iid = PROPERTY_STORE.to_le_bytes();
        let native_iid = if target == PropertyInterface::MemoryStore {
            store_iid.as_ptr()
        } else {
            iid
        };
        let status = create(host.0, args[1] as *const u8, native_iid, &mut instance);
        if status < 0 {
            return status as u32;
        }
        if target == PropertyInterface::MemoryStore {
            return publish_requested_store(runtime, instance, target, iid, output);
        }
        publish_property(runtime, HostItem(instance), target, output)
    }
}

unsafe fn call_system(runtime: &Runtime, host: &HostItem, slot: usize, args: &[u32]) -> u32 {
    unsafe {
        match slot {
            3..=6 => {
                let names = [
                    "PSGetPropertyDescription",
                    "PSGetPropertyDescriptionByName",
                    "PSGetPropertyDescriptionListFromString",
                    "PSEnumeratePropertyDescriptions",
                ];
                describe_property(runtime, names[slot - 3], &args[1..])
            }
            7 => mead_winapi::ole::property_display_into(
                args[1] as *const u8,
                args[2] as *const u8,
                args[3],
                args[4] as *mut u16,
                args[5],
                true,
            ) as u32,
            8 => {
                if args[4] == 0 {
                    return 0x8000_4003;
                }
                write(args[4], 0);
                match mead_winapi::ole::property_display_text(
                    args[1] as *const u8,
                    args[2] as *const u8,
                    args[3],
                    true,
                ) {
                    Ok(units) => write_wide(runtime, &units, args[4] as *mut u8),
                    Err(status) => status as u32,
                }
            }
            9 | 10 => {
                let method: unsafe extern "win64" fn(usize, *const u16) -> i32 =
                    std::mem::transmute(host.method(slot));
                method(host.0, args[1] as *const u16) as u32
            }
            11 => {
                let refresh: unsafe extern "win64" fn(usize) -> i32 =
                    std::mem::transmute(host.method(slot));
                refresh(host.0) as u32
            }
            _ => unreachable!(),
        }
    }
}

unsafe fn call_enum_type_list(host: &HostItem, slot: usize, args: &[u32]) -> u32 {
    unsafe {
        match slot {
            3 => {
                let count: unsafe extern "win64" fn(usize, *mut u32) -> i32 =
                    std::mem::transmute(host.method(slot));
                count(host.0, args[1] as *mut u32) as u32
            }
            4 | 5 => {
                if args[3] == 0 {
                    return 0x8000_4003;
                }
                write(args[3], 0);
                let at: unsafe extern "win64" fn(usize, u32, *const u8, *mut usize) -> i32 =
                    std::mem::transmute(host.method(slot));
                let mut child = 0;
                let status = at(host.0, args[1], args[2] as *const u8, &mut child);
                // Filesystem metadata has no enum values. Keep native pointers
                // private if a future property definition supplies one.
                if child != 0 {
                    drop(HostItem(child));
                    return NO_INTERFACE;
                }
                status as u32
            }
            6 => {
                let find: unsafe extern "win64" fn(usize, *const u8, *mut u32) -> i32 =
                    std::mem::transmute(host.method(slot));
                let mut pointers = Vec::new();
                let value = match widen_store_value(args[1], &mut pointers) {
                    Ok(value) => value,
                    Err(status) => return status,
                };
                find(host.0, value.as_ptr(), args[2] as *mut u32) as u32
            }
            _ => unreachable!(),
        }
    }
}

unsafe fn call_description(runtime: &Runtime, host: &HostItem, slot: usize, args: &[u32]) -> u32 {
    macro_rules! scalar {
        ($ty:ty) => {{
            let method: unsafe extern "win64" fn(usize, *mut $ty) -> i32 =
                std::mem::transmute(host.method(slot));
            method(host.0, args[1] as *mut $ty) as u32
        }};
    }
    unsafe {
        match slot {
            3 => scalar!([u8; 20]),
            5 => scalar!(u16),
            9..=14 | 16 | 18 => scalar!(u32),
            4 | 6 | 7 | 17 => {
                let output = args[(DESCRIPTION_ARGS[slot] - 1) as usize];
                if output == 0 {
                    return INVALID;
                }
                write(output, 0);
                let mut text = 0;
                let status = if slot == 17 {
                    let method: unsafe extern "win64" fn(usize, i32, *mut usize) -> i32 =
                        std::mem::transmute(host.method(slot));
                    method(host.0, args[1] as i32, &mut text)
                } else {
                    let method: unsafe extern "win64" fn(usize, *mut usize) -> i32 =
                        std::mem::transmute(host.method(slot));
                    method(host.0, &mut text)
                };
                if status < 0 || text == 0 {
                    status as u32
                } else {
                    copy_string(runtime, text, output)
                }
            }
            8 => {
                let method: unsafe extern "win64" fn(usize, u32, *mut u32) -> i32 =
                    std::mem::transmute(host.method(slot));
                method(host.0, args[1], args[2] as *mut u32) as u32
            }
            19 => {
                let method: unsafe extern "win64" fn(usize, *mut u32, *mut u32) -> i32 =
                    std::mem::transmute(host.method(slot));
                method(host.0, args[1] as *mut u32, args[2] as *mut u32) as u32
            }
            15 => {
                let (left_out, right_out) = (args[3], args[4]);
                if left_out == 0 || right_out == 0 || left_out == right_out {
                    return 0x8000_4003;
                }
                write(left_out, 0);
                write(right_out, 0);
                let mut left_pointers = Vec::new();
                let left = match widen_store_value(args[1], &mut left_pointers) {
                    Ok(value) => value,
                    Err(status) => return status,
                };
                let mut right_pointers = Vec::new();
                let right = match widen_store_value(args[2], &mut right_pointers) {
                    Ok(value) => value,
                    Err(status) => return status,
                };
                let mut first = 0;
                let mut second = 0;
                let format: unsafe extern "win64" fn(
                    usize,
                    *const u8,
                    *const u8,
                    *mut usize,
                    *mut usize,
                ) -> i32 = std::mem::transmute(host.method(slot));
                let status = format(
                    host.0,
                    left.as_ptr(),
                    right.as_ptr(),
                    &mut first,
                    &mut second,
                );
                if status < 0 {
                    return status as u32;
                }
                let status = copy_string(runtime, first, left_out);
                if status != 0 {
                    mead_winapi::ole::CoTaskMemFree(second as *mut u8);
                    return status;
                }
                let status = copy_string(runtime, second, right_out);
                if status != 0 {
                    let allocated = (left_out as *const u32).read_unaligned();
                    runtime.allocations.lock().unwrap().remove(&allocated);
                    write(left_out, 0);
                }
                status
            }
            21 | 23 => {
                let guest = args[1];
                let mut pointers = Vec::new();
                let mut value = match widen_store_value(guest, &mut pointers) {
                    Ok(value) => value,
                    Err(status) => return status,
                };
                let canonical: unsafe extern "win64" fn(usize, *const u16) -> i32 =
                    std::mem::transmute(host.method(23));
                let status = canonical(host.0, value.as_ptr().cast());
                if slot == 23 || status != 1 {
                    return status as u32;
                }
                // Coercion consumes its input. Give it a native-owned copy.
                let mut owned = [0u8; 24];
                let status = mead_winapi::ole::PropVariantCopy(owned.as_mut_ptr(), value.as_ptr());
                if status < 0 {
                    return status as u32;
                }
                let coerce: unsafe extern "win64" fn(usize, *mut u8) -> i32 =
                    std::mem::transmute(host.method(21));
                let status = coerce(host.0, owned.as_mut_ptr());
                if status < 0 {
                    mead_winapi::ole::PropVariantClear(owned.as_mut_ptr());
                    super::clear_guest_variant(&runtime.allocations, guest);
                    return status as u32;
                }
                let output = value.as_mut_ptr();
                let result = narrow_property_value(runtime, &mut owned, output);
                if result != 0 {
                    return result;
                }
                let result = super::clear_guest_variant(&runtime.allocations, guest);
                if result != 0 {
                    return result;
                }
                ptr::copy_nonoverlapping(output, guest as *mut u8, 16);
                0
            }
            22 => {
                let output = args[3];
                if output == 0 {
                    return INVALID;
                }
                write(output, 0);
                let mut key = [0u8; 20];
                let get_key: unsafe extern "win64" fn(usize, *mut u8) -> i32 =
                    std::mem::transmute(host.method(3));
                let status = get_key(host.0, key.as_mut_ptr());
                if status < 0 {
                    return status as u32;
                }
                match mead_winapi::ole::property_display_text(
                    key.as_ptr(),
                    args[1] as *const u8,
                    args[2],
                    true,
                ) {
                    Ok(units) => write_wide(runtime, &units, output as *mut u8),
                    Err(status) => status as u32,
                }
            }
            20 => {
                if args[2] == 0 {
                    return 0x8000_4003;
                }
                write(args[2], 0);
                let get: unsafe extern "win64" fn(usize, *const u8, *mut usize) -> i32 =
                    std::mem::transmute(host.method(slot));
                let mut list = 0;
                let status = get(host.0, args[1] as *const u8, &mut list);
                if status < 0 {
                    return status as u32;
                }
                publish_property(
                    runtime,
                    HostItem(list),
                    PropertyInterface::EnumTypeList,
                    args[2],
                )
            }
            _ => NOT_IMPLEMENTED,
        }
    }
}

unsafe fn write(output: u32, value: u32) {
    unsafe { (output as *mut u32).write_unaligned(value) };
}

unsafe fn supports(iid: u32) -> bool {
    iid != 0
        && matches!(
            unsafe { (iid as *const u128).read_unaligned() },
            UNKNOWN | ITEM | ITEM2
        )
}

unsafe fn publish(runtime: &Runtime, path: Arc<str>, output: u32) -> u32 {
    let Ok(mut mapping) = ExecutableMapping::allocate_x86((ARGS.len() + 1) * 4, 0) else {
        return OUT_OF_MEMORY;
    };
    let address = mapping.base() as u32;
    let table = mapping.as_mut_ptr().cast::<u32>();
    unsafe {
        table.write(address + 4);
        for slot in 0..ARGS.len() {
            table
                .add(slot + 1)
                .write(runtime.gates.import(gate_offset(runtime) + slot));
        }
    }
    runtime.shell_items.lock().unwrap().insert(
        address,
        Object {
            _mapping: mapping,
            refs: 1,
            path,
        },
    );
    unsafe { write(output, address) };
    0
}

pub(super) unsafe fn create(
    runtime: &Runtime,
    name: u32,
    iid: u32,
    output: u32,
    pidl: bool,
) -> u32 {
    if output == 0 {
        return INVALID;
    }
    unsafe { write(output, 0) };
    let path = if pidl {
        runtime
            .folders
            .lock()
            .unwrap()
            .get(&name)
            .map(|(_, path)| String::from_utf16_lossy(path.strip_suffix(&[0]).unwrap_or(path)))
            .or_else(|| unsafe { mead_winapi::shell32::item_path(name as *const u16) })
    } else {
        unsafe { mead_rt::wide_to_string(name as *const u16) }
    };
    let Some(path) = path else { return INVALID };
    if !unsafe { supports(iid) } {
        return NO_INTERFACE;
    }
    unsafe { publish(runtime, path.into(), output) }
}

pub(super) unsafe fn create_in_known_folder(
    runtime: &Arc<Runtime>,
    args: &[u32],
) -> std::io::Result<u32> {
    let (id, flags, name, iid, output) = (args[0], args[1], args[2], args[3], args[4]);
    if output == 0 {
        return Ok(INVALID);
    }
    unsafe { write(output, 0) };
    if id == 0 || iid == 0 {
        return Ok(INVALID);
    }
    let path = match mead_winapi::shell32::known_folder_path(
        unsafe { (id as *const [u8; 16]).read_unaligned() },
        flags,
        0,
    ) {
        Ok(path) => path,
        Err(status) => return Ok(status),
    };
    if name == 0 {
        return Ok(if unsafe { supports(iid) } {
            unsafe { publish(runtime, path.into(), output) }
        } else {
            NO_INTERFACE
        });
    }
    let scratch = ExecutableMapping::allocate_x86(24, 0)?;
    let base = scratch.base() as u32;
    unsafe { (base as *mut u128).write_unaligned(FOLDER_IID) };
    let status = unsafe { super::shell_folder::bind_folder_path(runtime, path, base, base + 16) };
    if status != 0 {
        return Ok(status);
    }
    let folder = unsafe { ((base + 16) as *const u32).read_unaligned() };
    unsafe { parse_folder_item(runtime, folder, name, 0, iid, output, base + 20) }
}

pub(super) unsafe fn create_with_parent(
    runtime: &Arc<Runtime>,
    parent: u32,
    folder: u32,
    child: u32,
    iid: Option<u32>,
    output: u32,
) -> std::io::Result<u32> {
    if output == 0 {
        return Ok(INVALID);
    }
    unsafe { write(output, 0) };
    if child == 0 || iid == Some(0) {
        return Ok(INVALID);
    }
    if iid.is_some_and(|iid| !unsafe { supports(iid) }) {
        return Ok(NO_INTERFACE);
    }
    let child = child as *const u16;
    let path = if parent != 0 || folder == 0 {
        unsafe { mead_winapi::shell32::child_item_path(parent as *const u16, child) }
    } else if let Some(parent) = super::shell_folder::path_for_folder(runtime, folder) {
        unsafe { mead_winapi::shell32::item_path(child) }.map(|child| match parent {
            Some(parent) => mead_winapi::shell32::join_item_path(&parent, &child),
            None => child,
        })
    } else {
        let scratch = ExecutableMapping::allocate_x86(4, 0)?;
        let base = scratch.base() as u32;
        let status = unsafe { super::shell_folder::id_list_from_object(runtime, folder, base) }?;
        if (status as i32) < 0 {
            return Ok(status);
        }
        let pidl = unsafe { (base as *const u32).read_unaligned() };
        let path = unsafe { mead_winapi::shell32::child_item_path(pidl as *const u16, child) };
        runtime.allocations.lock().unwrap().remove(&pidl);
        path
    };
    Ok(match path {
        Some(path) => unsafe { publish(runtime, path.into(), output) },
        None => INVALID,
    })
}

pub(super) unsafe fn item_from_object(
    runtime: &Arc<Runtime>,
    object: u32,
    iid: u32,
    output: u32,
) -> std::io::Result<u32> {
    use super::shell_folder::object_method;
    if output == 0 {
        return Ok(INVALID);
    }
    unsafe { write(output, 0) };
    if object == 0 {
        return Ok(NO_INTERFACE);
    }
    if iid == 0 {
        return Ok(INVALID);
    }
    let scratch = ExecutableMapping::allocate_x86(20, 0)?;
    let base = scratch.base() as u32;
    unsafe { (base as *mut u128).write_unaligned(ITEM) };
    let status = unsafe { object_method(runtime, 0, &[object, base, base + 16]) }?;
    let item = unsafe { ((base + 16) as *const u32).read_unaligned() };
    if (status as i32) >= 0 && item != 0 {
        let result = unsafe { object_method(runtime, 0, &[item, iid, output]) };
        let released = unsafe { object_method(runtime, 2, &[item]) };
        let status = result?;
        released?;
        return Ok(status);
    }
    let status = unsafe { super::shell_folder::id_list_from_object(runtime, object, base + 16) }?;
    if (status as i32) < 0 {
        return Ok(status);
    }
    let pidl = unsafe { ((base + 16) as *const u32).read_unaligned() };
    let result = unsafe { create(runtime, pidl, iid, output, true) };
    runtime.allocations.lock().unwrap().remove(&pidl);
    Ok(result)
}

const FOLDER_IID: u128 = 0x46000000000000c000000000000214e6;
const FOLDER_HANDLER: u128 = 0xd537684fc0003a8e11d3f5593981e224;

pub(super) unsafe fn create_from_relative_name(
    runtime: &Arc<Runtime>,
    args: &[u32],
) -> std::io::Result<u32> {
    let (parent, name, context, iid, output) = (args[0], args[1], args[2], args[3], args[4]);
    if output == 0 {
        return Ok(INVALID);
    }
    unsafe { write(output, 0) };
    if parent == 0 || name == 0 || iid == 0 {
        return Ok(INVALID);
    }
    let scratch = ExecutableMapping::allocate_x86(40, 0)?;
    let base = scratch.base() as u32;
    unsafe {
        (base as *mut u128).write_unaligned(FOLDER_HANDLER);
        ((base + 16) as *mut u128).write_unaligned(FOLDER_IID);
    }
    let status = unsafe {
        super::shell_folder::object_method(
            runtime,
            3,
            &[parent, context, base, base + 16, base + 32],
        )
    }?;
    if (status as i32) < 0 {
        return Ok(status);
    }
    let folder = unsafe { ((base + 32) as *const u32).read_unaligned() };
    if folder == 0 {
        return Ok(NO_INTERFACE);
    }
    unsafe { parse_folder_item(runtime, folder, name, context, iid, output, base + 36) }
}

unsafe fn parse_folder_item(
    runtime: &Arc<Runtime>,
    folder: u32,
    name: u32,
    context: u32,
    iid: u32,
    output: u32,
    pidl_out: u32,
) -> std::io::Result<u32> {
    use super::shell_folder::object_method;
    let parsed = unsafe { object_method(runtime, 3, &[folder, 0, context, name, 0, pidl_out, 0]) };
    let released = unsafe { object_method(runtime, 2, &[folder]) };
    let status = parsed?;
    released?;
    if (status as i32) < 0 {
        return Ok(status);
    }
    let pidl = unsafe { (pidl_out as *const u32).read_unaligned() };
    let result = unsafe { create(runtime, pidl, iid, output, true) };
    runtime.allocations.lock().unwrap().remove(&pidl);
    Ok(result)
}

struct HostItem(usize);

impl HostItem {
    fn open(path: &str) -> Result<Self, u32> {
        let wide: Vec<_> = path.encode_utf16().chain([0]).collect();
        let mut item = 0;
        let status = unsafe {
            mead_winapi::shell32::SHCreateItemFromParsingName(
                wide.as_ptr(),
                0,
                ITEM2.to_le_bytes().as_ptr(),
                &mut item,
            )
        };
        if status < 0 {
            Err(status as u32)
        } else {
            Ok(Self(item))
        }
    }

    unsafe fn method(&self, slot: usize) -> usize {
        let table = unsafe { (self.0 as *const *const usize).read() };
        unsafe { table.add(slot).read() }
    }
}

impl Drop for HostItem {
    fn drop(&mut self) {
        unsafe {
            let release: unsafe extern "win64" fn(usize) -> u32 =
                std::mem::transmute(self.method(2));
            release(self.0);
        }
    }
}

unsafe fn copy_string(runtime: &Runtime, wide: usize, output: u32) -> u32 {
    let text = unsafe { mead_rt::wide_to_string(wide as *const u16) };
    mead_winapi::ole::CoTaskMemFree(wide as *mut u8);
    let Some(text) = text else { return INVALID };
    let units: Vec<_> = text.encode_utf16().collect();
    unsafe { write_wide(runtime, &units, output as *mut u8) }
}

unsafe fn write_wide(runtime: &Runtime, units: &[u16], output: *mut u8) -> u32 {
    let address = low_allocate(&runtime.allocations, (units.len() + 1) * 2);
    if address == 0 {
        return OUT_OF_MEMORY;
    }
    unsafe {
        ptr::copy_nonoverlapping(units.as_ptr(), address as *mut u16, units.len());
        (address as *mut u16).add(units.len()).write(0);
        output.cast::<u32>().write_unaligned(address);
    }
    0
}

unsafe fn widen_property_value(guest: u32) -> Result<[u8; 24], u32> {
    if guest == 0 {
        return Err(0x8000_4003);
    }
    let mut value = [0u8; 24];
    let guest = guest as *const u8;
    let kind = unsafe { guest.cast::<u16>().read_unaligned() };
    unsafe { ptr::copy_nonoverlapping(guest, value.as_mut_ptr(), 16) };
    match kind {
        8 | 30 | 31 | 72 => {
            let pointer = unsafe { guest.add(8).cast::<u32>().read_unaligned() };
            unsafe {
                value
                    .as_mut_ptr()
                    .add(8)
                    .cast::<u64>()
                    .write_unaligned(pointer.into())
            };
        }
        kind if mead_winapi::ole::propvariant_inline_sequence_width(kind).is_some() => {
            let count = unsafe { guest.add(8).cast::<u32>().read_unaligned() };
            let pointer = unsafe { guest.add(12).cast::<u32>().read_unaligned() };
            if count != 0 && pointer == 0 {
                return Err(INVALID);
            }
            let width = mead_winapi::ole::propvariant_inline_sequence_width(kind).unwrap();
            count.checked_mul(width as u32).ok_or(OUT_OF_MEMORY)?;
            value[12..16].fill(0);
            unsafe { value.as_mut_ptr().add(16).cast::<u64>().write_unaligned(pointer.into()) };
        }
        0..=7 | 10 | 11 | 14 | 16..=23 | 64 => {}
        _ => return Err(NOT_IMPLEMENTED),
    }
    Ok(value)
}

unsafe fn widen_store_value(guest: u32, pointers: &mut Vec<usize>) -> Result<[u8; 24], u32> {
    if guest == 0 {
        return Err(0x8000_4003);
    }
    let source = guest as *const u8;
    let kind = unsafe { source.cast::<u16>().read_unaligned() };
    if mead_winapi::ole::is_clipboard_variant(kind) {
        let vector = kind == 0x1047;
        let address = unsafe { source.add(if vector { 12 } else { 8 }).cast::<u32>().read_unaligned() };
        let count = if vector {
            unsafe { source.add(8).cast::<u32>().read_unaligned() }
        } else {
            u32::from(address != 0)
        };
        if count != 0 && (address == 0 || u64::from(address) + u64::from(count) * 12 > (1u64 << 32)) {
            return Err(INVALID);
        }
        pointers.try_reserve_exact(count as usize * 2).map_err(|_| OUT_OF_MEMORY)?;
        for index in 0..count as usize {
            let record = unsafe { (address as *const u8).add(index * 12) };
            pointers.push(unsafe { record.cast::<u64>().read_unaligned() } as usize);
            pointers.push(unsafe { record.add(8).cast::<u32>().read_unaligned() } as usize);
        }
        let records = if count == 0 { 0 } else { pointers.as_ptr() as usize };
        let mut native = [0u8; 24];
        unsafe {
            native.as_mut_ptr().cast::<u16>().write_unaligned(kind);
            if vector {
                native.as_mut_ptr().add(8).cast::<u32>().write_unaligned(count);
            }
            native.as_mut_ptr().add(if vector { 16 } else { 8 }).cast::<usize>().write_unaligned(records);
        }
        return Ok(native);
    }
    if !mead_winapi::ole::propvariant_string_vector(kind) {
        return unsafe { widen_property_value(guest) };
    }
    let count = unsafe { source.add(8).cast::<u32>().read_unaligned() };
    let address = unsafe { source.add(12).cast::<u32>().read_unaligned() };
    if count != 0 && address == 0 {
        return Err(INVALID);
    }
    let bytes = count.checked_mul(4).ok_or(OUT_OF_MEMORY)?;
    if u64::from(address) + u64::from(bytes) > (1u64 << 32) {
        return Err(INVALID);
    }
    let mut native = [0u8; 24];
    let data = if count != 0 {
        pointers
            .try_reserve_exact(count as usize)
            .map_err(|_| OUT_OF_MEMORY)?;
        for index in 0..count as usize {
            pointers.push(unsafe { (address as *const u32).add(index).read_unaligned() } as usize);
        }
        pointers.as_ptr() as usize
    } else {
        address as usize
    };
    unsafe {
        native.as_mut_ptr().cast::<u16>().write_unaligned(kind);
        native
            .as_mut_ptr()
            .add(8)
            .cast::<u32>()
            .write_unaligned(count);
        native
            .as_mut_ptr()
            .add(16)
            .cast::<usize>()
            .write_unaligned(data);
    }
    Ok(native)
}

unsafe fn narrow_store_vector(runtime: &Runtime, value: &[u8; 24], out: *mut u8, kind: u16) -> u32 {
    let count = unsafe { value.as_ptr().add(8).cast::<u32>().read_unaligned() } as usize;
    let data = unsafe { value.as_ptr().add(16).cast::<*const u8>().read_unaligned() };
    let address = if count == 0 {
        0
    } else if data.is_null() {
        return INVALID;
    } else if mead_winapi::ole::propvariant_string_vector(kind) {
        let sources = (0..count).map(|index| unsafe {
            data.cast::<*const u8>().add(index).read_unaligned()
        });
        match unsafe {
            super::copy_low_property_string_vector(&runtime.allocations, count as u32, kind & 0xfff, sources)
        } {
            Ok(address) => address,
            Err(status) => return status,
        }
    } else {
        let width = mead_winapi::ole::propvariant_inline_sequence_width(kind).unwrap();
        let Some(bytes) = count.checked_mul(width).filter(|&bytes| bytes <= u32::MAX as usize) else {
            return OUT_OF_MEMORY;
        };
        let address = low_allocate(&runtime.allocations, bytes);
        if address == 0 {
            return OUT_OF_MEMORY;
        }
        unsafe { ptr::copy_nonoverlapping(data, address as *mut u8, bytes) };
        address
    };
    unsafe {
        out.cast::<u16>().write_unaligned(kind);
        out.add(8).cast::<u32>().write_unaligned(count as u32);
        out.add(12).cast::<u32>().write_unaligned(address);
    }
    0
}

unsafe fn narrow_property_value(runtime: &Runtime, value: &mut [u8; 24], out: *mut u8) -> u32 {
    let kind = unsafe { value.as_ptr().cast::<u16>().read_unaligned() };
    let status = unsafe {
        out.write_bytes(0, 16);
        match kind {
            kind if mead_winapi::ole::is_clipboard_variant(kind) => {
                match mead_winapi::ole::ClipboardValue::read(value.as_ptr(), false) {
                    Ok(value) => value.write(
                        out, true, |size| low_allocate(&runtime.allocations, size) as usize,
                        |address| { runtime.allocations.lock().unwrap().remove(&(address as u32)); },
                    ) as u32,
                    Err(error) => error as u32,
                }
            }
            kind if mead_winapi::ole::propvariant_string_vector(kind) || mead_winapi::ole::propvariant_inline_sequence_width(kind).is_some() => {
                narrow_store_vector(runtime, value, out, kind)
            }
            8 | 72 => {
                let data = value.as_ptr().add(8).cast::<*const u8>().read_unaligned();
                if data.is_null() {
                    out.cast::<u16>().write_unaligned(kind);
                    0
                } else {
                    let (start, bytes, padding, offset) = if kind == 8 {
                        let start = data.sub(4);
                        (
                            start,
                            start.cast::<u32>().read_unaligned() as usize + 4,
                            2,
                            4,
                        )
                    } else {
                        (data, 16, 0, 0)
                    };
                    let base = low_allocate(&runtime.allocations, bytes + padding);
                    if base == 0 {
                        OUT_OF_MEMORY
                    } else {
                        ptr::copy_nonoverlapping(start, base as *mut u8, bytes);
                        out.cast::<u16>().write_unaligned(kind);
                        out.add(8).cast::<u32>().write_unaligned(base + offset);
                        0
                    }
                }
            }
            30 => {
                let text = value.as_ptr().add(8).cast::<*const std::ffi::c_char>().read_unaligned();
                let copy = if text.is_null() {
                    0
                } else {
                    let bytes = std::ffi::CStr::from_ptr(text).to_bytes_with_nul();
                    let copy = low_allocate(&runtime.allocations, bytes.len());
                    if copy != 0 {
                        ptr::copy_nonoverlapping(bytes.as_ptr(), copy as *mut u8, bytes.len());
                    }
                    copy
                };
                if copy == 0 && !text.is_null() {
                    OUT_OF_MEMORY
                } else {
                    out.cast::<u16>().write_unaligned(kind);
                    out.add(8).cast::<u32>().write_unaligned(copy);
                    0
                }
            }
            31 => {
                let text = value.as_ptr().add(8).cast::<*const u16>().read_unaligned();
                let units: Vec<_> = mead_rt::wide_to_string(text)
                    .unwrap_or_default()
                    .encode_utf16()
                    .collect();
                let status = write_wide(runtime, &units, out.add(8));
                if status == 0 {
                    out.cast::<u16>().write_unaligned(kind);
                }
                status
            }
            0..=7 | 10 | 11 | 14 | 16..=23 | 64 => {
                ptr::copy_nonoverlapping(value.as_ptr(), out, 16);
                0
            }
            _ => NOT_IMPLEMENTED,
        }
    };
    mead_winapi::ole::PropVariantClear(value.as_mut_ptr());
    status
}

unsafe fn get_variant(
    runtime: &Runtime,
    host: &HostItem,
    slot: usize,
    key: u32,
    output: u32,
) -> u32 {
    if output == 0 {
        return INVALID;
    }
    let out = output as *mut u8;
    let mut value = [0u8; 24];
    unsafe {
        out.write_bytes(0, 16);
        let get: unsafe extern "win64" fn(usize, *const u8, *mut u8) -> i32 =
            std::mem::transmute(host.method(slot));
        let status = get(host.0, key as *const u8, value.as_mut_ptr());
        if status < 0 {
            return status as u32;
        }
        narrow_property_value(runtime, &mut value, out)
    }
}

const SHELL_ITEM_ARRAY: u128 = 0x8b85fa9e15489ca1456f1f85b63ea76d;
pub(super) const ARRAY_ARGS: [u32; 10] = [3, 1, 1, 5, 4, 4, 4, 2, 3, 2];
pub(super) type Arrays = HashMap<u32, ShellArray>;

#[derive(Clone)]
enum ArrayItems {
    Paths(Arc<[Arc<str>]>),
    Single(Arc<RetainedItem>),
}

impl ArrayItems {
    fn len(&self) -> usize {
        match self {
            Self::Paths(paths) => paths.len(),
            Self::Single(_) => 1,
        }
    }
}

struct RetainedItem {
    runtime: std::sync::Weak<Runtime>,
    address: u32,
}

impl Drop for RetainedItem {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.upgrade() {
            let _ = unsafe { super::shell_folder::object_method(&runtime, 2, &[self.address]) };
        }
    }
}

pub(super) struct ShellArray {
    _mapping: ExecutableMapping,
    refs: u32,
    items: ArrayItems,
}

pub(super) fn array_offset(runtime: &Runtime) -> usize {
    enum_offset(runtime) + ENUM_ARGS.len()
}

pub(super) unsafe fn array_from_id_lists(
    runtime: &Runtime,
    count: u32,
    items: u32,
    output: u32,
) -> u32 {
    unsafe {
        array_from_children(runtime, count, items, output, |item| {
            mead_winapi::shell32::item_path(item)
        })
    }
}

pub(super) unsafe fn array_with_parent(
    runtime: &Arc<Runtime>,
    args: &[u32],
) -> std::io::Result<u32> {
    let (parent, folder, count, children, output) = (args[0], args[1], args[2], args[3], args[4]);
    if output == 0 {
        return Ok(0x8000_4003);
    }
    unsafe { write(output, 0) };
    if parent == 0 && folder == 0 {
        return Ok(0x8000_4003);
    }
    if count == 0 || children == 0 {
        return Ok(INVALID);
    }
    if parent != 0 {
        return Ok(unsafe {
            array_from_children(runtime, count, children, output, |item| {
                mead_winapi::shell32::child_item_path(parent as *const u16, item)
            })
        });
    }
    if let Some(parent) = super::shell_folder::path_for_folder(runtime, folder) {
        return Ok(unsafe {
            array_from_children(runtime, count, children, output, |item| {
                let child = mead_winapi::shell32::item_path(item)?;
                Some(match &parent {
                    Some(parent) => mead_winapi::shell32::join_item_path(parent, &child),
                    None => child,
                })
            })
        });
    }
    let scratch = ExecutableMapping::allocate_x86(4, 0)?;
    let base = scratch.base() as u32;
    let status = unsafe { super::shell_folder::id_list_from_object(runtime, folder, base) }?;
    if (status as i32) < 0 {
        return Ok(status);
    }
    let pidl = unsafe { (base as *const u32).read_unaligned() };
    let result = unsafe {
        array_from_children(runtime, count, children, output, |item| {
            mead_winapi::shell32::child_item_path(pidl as *const u16, item)
        })
    };
    runtime.allocations.lock().unwrap().remove(&pidl);
    Ok(result)
}

unsafe fn array_from_children(
    runtime: &Runtime,
    count: u32,
    items: u32,
    output: u32,
    resolve: impl Fn(*const u16) -> Option<String>,
) -> u32 {
    if output == 0 {
        return INVALID;
    }
    unsafe { write(output, 0) };
    if count == 0 || items == 0 {
        return INVALID;
    }
    let mut paths = Vec::new();
    if paths.try_reserve_exact(count as usize).is_err() {
        return OUT_OF_MEMORY;
    }
    for index in 0..count as usize {
        let id = unsafe { (items as *const u32).add(index).read_unaligned() };
        let Some(path) = resolve(id as *const u16) else {
            return INVALID;
        };
        paths.push(Arc::<str>::from(path));
    }
    unsafe { publish_array(runtime, ArrayItems::Paths(paths.into()), output) }
}

pub(super) unsafe fn array_from_item(
    runtime: &Arc<Runtime>,
    item: u32,
    iid: u32,
    output: u32,
) -> std::io::Result<u32> {
    if output == 0 {
        return Ok(INVALID);
    }
    unsafe { write(output, 0) };
    if item == 0 || iid == 0 {
        return Ok(INVALID);
    }
    if !matches!(
        unsafe { (iid as *const u128).read_unaligned() },
        UNKNOWN | SHELL_ITEM_ARRAY
    ) {
        return Ok(NO_INTERFACE);
    }
    unsafe { super::shell_folder::object_method(runtime, 1, &[item]) }?;
    let item = RetainedItem {
        runtime: Arc::downgrade(runtime),
        address: item,
    };
    Ok(unsafe { publish_array(runtime, ArrayItems::Single(Arc::new(item)), output) })
}

pub(super) unsafe fn array_from_data_object(
    runtime: &Arc<Runtime>,
    object: u32,
    iid: u32,
    output: u32,
) -> std::io::Result<u32> {
    if output == 0 {
        return Ok(INVALID);
    }
    unsafe { write(output, 0) };
    if object == 0 || iid == 0 {
        return Ok(INVALID);
    }
    if !matches!(
        unsafe { (iid as *const u128).read_unaligned() },
        UNKNOWN | SHELL_ITEM_ARRAY
    ) {
        return Ok(NO_INTERFACE);
    }
    let paths = unsafe { data_object_paths(runtime, object, false, true, usize::MAX) }?;
    let Some(paths) = paths else {
        return Ok(0x8000_4005);
    };
    let paths = paths.into_iter().map(Arc::<str>::from).collect();
    Ok(unsafe { publish_array(runtime, ArrayItems::Paths(paths), output) })
}

pub(super) unsafe fn item_from_data_object(
    runtime: &Arc<Runtime>,
    args: &[u32],
) -> std::io::Result<u32> {
    let (object, flags, iid, output) = (args[0], args[1], args[2], args[3]);
    if output == 0 {
        return Ok(INVALID);
    }
    unsafe { write(output, 0) };
    if object == 0 || iid == 0 || flags & !0xf != 0 {
        return Ok(INVALID);
    }
    if !unsafe { supports(iid) } {
        return Ok(NO_INTERFACE);
    }
    const NO_HDROP: u32 = 2;
    const ONLY_IF_ONE: u32 = 8;
    let paths = unsafe {
        data_object_paths(
            runtime,
            object,
            flags & ONLY_IF_ONE != 0,
            flags & NO_HDROP == 0,
            1,
        )
    }?;
    let Some(path) = paths.and_then(|mut paths| paths.pop()) else {
        return Ok(0x8000_4005);
    };
    let path = if flags & 1 != 0 {
        mead_winapi::shell32::link_file::shortcut_target(&path).unwrap_or(path)
    } else {
        path
    };
    Ok(unsafe { publish(runtime, path.into(), output) })
}

unsafe fn data_object_paths(
    runtime: &Arc<Runtime>,
    object: u32,
    only_one: bool,
    allow_hdrop: bool,
    limit: usize,
) -> std::io::Result<Option<Vec<String>>> {
    let scratch = ExecutableMapping::allocate_x86(32, 0)?;
    let base = scratch.base() as u32;
    unsafe {
        super::shell_folder::read_data_object_selection(
            runtime,
            object,
            base,
            base + 20,
            allow_hdrop,
            |cida, bytes| {
                if cida {
                    mead_winapi::ole::shell_id_list_paths(bytes, only_one, limit)
                } else {
                    mead_winapi::shell32::drop_file_paths(bytes, only_one, limit)
                }
            },
        )
    }
}

unsafe fn publish_array(runtime: &Runtime, items: ArrayItems, output: u32) -> u32 {
    let Ok(mut mapping) = ExecutableMapping::allocate_x86((ARRAY_ARGS.len() + 1) * 4, 0) else {
        return OUT_OF_MEMORY;
    };
    let address = mapping.base() as u32;
    unsafe {
        let table = mapping.as_mut_ptr().cast::<u32>();
        table.write(address + 4);
        for slot in 0..ARRAY_ARGS.len() {
            table
                .add(slot + 1)
                .write(runtime.gates.import(array_offset(runtime) + slot));
        }
    }
    runtime.shell_item_arrays.lock().unwrap().insert(
        address,
        ShellArray {
            _mapping: mapping,
            refs: 1,
            items,
        },
    );
    unsafe { write(output, address) };
    0
}

pub(super) unsafe fn call_array(
    runtime: &Arc<Runtime>,
    slot: usize,
    args: &[u32],
) -> std::io::Result<u32> {
    let items = match unsafe { array_operation(runtime, slot, args) } {
        Ok(items) => items,
        Err(result) => return Ok(result),
    };
    let output = args[(ARRAY_ARGS[slot] - 1) as usize];
    if output == 0 {
        return Ok(INVALID);
    }
    unsafe { write(output, 0) };
    let paths = match items {
        ArrayItems::Paths(paths) => paths,
        ArrayItems::Single(item) => {
            return unsafe { call_single_array(runtime, item, slot, args, output) };
        }
    };
    Ok(unsafe { call_path_array(runtime, paths, slot, args, output) })
}

unsafe fn array_operation(runtime: &Runtime, slot: usize, args: &[u32]) -> Result<ArrayItems, u32> {
    let this = args[0];
    let mut arrays = runtime.shell_item_arrays.lock().unwrap();
    let Some(array) = arrays.get_mut(&this) else {
        return Err(INVALID);
    };
    match slot {
        0 => {
            if args[2] == 0 {
                return Err(INVALID);
            }
            unsafe { write(args[2], 0) };
            if args[1] == 0 {
                return Err(INVALID);
            }
            if !matches!(
                unsafe { (args[1] as *const u128).read_unaligned() },
                UNKNOWN | SHELL_ITEM_ARRAY
            ) {
                return Err(NO_INTERFACE);
            }
            array.refs += 1;
            unsafe { write(args[2], this) };
            Err(0)
        }
        1 => {
            array.refs += 1;
            Err(array.refs)
        }
        2 => {
            array.refs -= 1;
            let refs = array.refs;
            let removed = if refs == 0 {
                arrays.remove(&this)
            } else {
                None
            };
            drop(arrays);
            drop(removed);
            Err(refs)
        }
        _ => Ok(array.items.clone()),
    }
}

unsafe fn call_single_array(
    runtime: &Arc<Runtime>,
    item: Arc<RetainedItem>,
    slot: usize,
    args: &[u32],
    output: u32,
) -> std::io::Result<u32> {
    use super::shell_folder::object_method;
    let object = item.address;
    unsafe {
        match slot {
            3 => object_method(runtime, 3, &[object, args[1], args[2], args[3], output]),
            4 | 5 => {
                let scratch = ExecutableMapping::allocate_x86(20, 0)?;
                let base = scratch.base() as u32;
                (base as *mut u128).write_unaligned(ITEM2);
                let status = object_method(runtime, 0, &[object, base, base + 16])?;
                if (status as i32) < 0 {
                    return Ok(status);
                }
                let item2 = ((base + 16) as *const u32).read_unaligned();
                if item2 == 0 {
                    return Ok(NO_INTERFACE);
                }
                let method = if slot == 4 { 8 } else { 11 };
                let result = object_method(runtime, method, &[item2, args[1], args[2], output]);
                let released = object_method(runtime, 2, &[item2]);
                let status = result?;
                released?;
                Ok(status)
            }
            6 => object_method(runtime, 6, &[object, args[2], output]),
            7 => {
                write(output, 1);
                Ok(0)
            }
            8 if args[1] == 0 => {
                object_method(runtime, 1, &[object])?;
                write(output, object);
                Ok(0)
            }
            8 => Ok(INVALID),
            9 => Ok(publish_enumerator(
                runtime,
                ArrayItems::Single(item),
                0,
                output,
            )),
            _ => unreachable!(),
        }
    }
}

unsafe fn call_path_array(
    runtime: &Runtime,
    paths: Arc<[Arc<str>]>,
    slot: usize,
    args: &[u32],
    output: u32,
) -> u32 {
    unsafe {
        write(output, 0);
        match slot {
            3 if args[2] != 0
                && args[3] != 0
                && (args[2] as *const u128).read_unaligned()
                    == 0xc4e84f0c39d5e683455ced24b8c0bd9f =>
            {
                let paths: Vec<_> = paths.iter().map(|path| path.to_string()).collect();
                super::shell_data::selection_paths(runtime, &paths, args[3], output)
            }
            3 => NO_INTERFACE,
            4 | 5 => {
                let iid = args[2] as *const u8;
                let interface = if slot == 4 {
                    PropertyInterface::Store
                } else {
                    PropertyInterface::List
                };
                if iid.is_null() {
                    return INVALID;
                }
                if !supports_property_interface(iid, interface) {
                    return NO_INTERFACE;
                }
                let paths: Vec<_> = paths.iter().map(|path| path.to_string()).collect();
                let mut host = 0;
                let status = if slot == 4 {
                    mead_winapi::ole::filesystem_array_property_store(
                        &paths,
                        args[1],
                        PROPERTY_STORE.to_le_bytes().as_ptr(),
                        &mut host,
                    )
                } else {
                    mead_winapi::ole::filesystem_property_descriptions(
                        &paths,
                        args[1] as *const u8,
                        DESCRIPTION_LIST.to_le_bytes().as_ptr(),
                        &mut host,
                    )
                };
                if status < 0 {
                    return status as u32;
                }
                if slot == 4 {
                    publish_requested_store(runtime, host, interface, iid, output)
                } else {
                    publish_property(runtime, HostItem(host), interface, output)
                }
            }
            6 => {
                let paths: Vec<_> = paths.iter().map(|path| path.to_string()).collect();
                let mask = args[2];
                match mead_winapi::ole::filesystem_array_attributes(&paths, args[1], mask) {
                    Ok(attributes) => {
                        write(output, attributes);
                        u32::from(attributes != mask)
                    }
                    Err(status) => status as u32,
                }
            }
            7 => {
                write(output, paths.len() as u32);
                0
            }
            8 => match paths.get(args[1] as usize) {
                Some(path) => publish(runtime, Arc::clone(path), output),
                None => INVALID,
            },
            9 => publish_enumerator(runtime, ArrayItems::Paths(paths), 0, output),
            _ => unreachable!(),
        }
    }
}

const ENUM_SHELL_ITEMS: u128 = 0xd7e60680b70d67a54a28e36370629033;
pub(super) const ENUM_ARGS: [u32; 7] = [3, 1, 1, 4, 2, 1, 2];
pub(super) type Enumerators = HashMap<u32, Enumerator>;

pub(super) struct Enumerator {
    _mapping: ExecutableMapping,
    refs: u32,
    items: ArrayItems,
    cursor: usize,
}

pub(super) fn enum_offset(runtime: &Runtime) -> usize {
    bag_offset(runtime) + BAG_ARGS.len()
}

unsafe fn publish_enumerator(runtime: &Runtime, items: ArrayItems, cursor: usize, out: u32) -> u32 {
    let Ok(mut mapping) = ExecutableMapping::allocate_x86((ENUM_ARGS.len() + 1) * 4, 0) else {
        return OUT_OF_MEMORY;
    };
    let address = mapping.base() as u32;
    let table = mapping.as_mut_ptr().cast::<u32>();
    unsafe {
        table.write(address + 4);
        for slot in 0..ENUM_ARGS.len() {
            table
                .add(slot + 1)
                .write(runtime.gates.import(enum_offset(runtime) + slot));
        }
    }
    runtime.shell_item_enums.lock().unwrap().insert(
        address,
        Enumerator {
            _mapping: mapping,
            refs: 1,
            items,
            cursor,
        },
    );
    unsafe { write(out, address) };
    0
}

unsafe fn bind_enum_items(runtime: &Runtime, path: &str, iid: u32, out: u32) -> u32 {
    if !matches!(
        unsafe { (iid as *const u128).read_unaligned() },
        UNKNOWN | ENUM_SHELL_ITEMS
    ) {
        return NO_INTERFACE;
    }
    let result = (|| {
        let entries = std::fs::read_dir(mead_winapi::storage::host_path(path)?)?;
        let separator = if path.starts_with('/') { '/' } else { '\\' };
        let parent = path.trim_end_matches(['/', '\\']);
        let mut children: Vec<Arc<str>> = Vec::new();
        for entry in entries {
            let filename = entry?.file_name();
            if let Some(name) = filename.to_str().filter(|name| !name.contains('\\')) {
                children.push(format!("{parent}{separator}{name}").into());
            }
        }
        children.sort_unstable();
        Ok::<_, std::io::Error>(children)
    })();
    match result {
        Ok(paths) => unsafe {
            publish_enumerator(runtime, ArrayItems::Paths(paths.into()), 0, out)
        },
        Err(error) => 0x8007_0000 | mead_winapi::storage::file_error(&error),
    }
}

pub(super) unsafe fn call_enum(runtime: &Arc<Runtime>, slot: usize, args: &[u32]) -> u32 {
    let this = args[0];
    let mut enums = runtime.shell_item_enums.lock().unwrap();
    let Some(enumerator) = enums.get_mut(&this) else {
        return INVALID;
    };
    unsafe {
        match slot {
            0 => {
                if args[2] == 0 {
                    return INVALID;
                }
                write(args[2], 0);
                if args[1] == 0 {
                    return INVALID;
                }
                if !matches!(
                    (args[1] as *const u128).read_unaligned(),
                    UNKNOWN | ENUM_SHELL_ITEMS
                ) {
                    return NO_INTERFACE;
                }
                enumerator.refs += 1;
                write(args[2], this);
                0
            }
            1 => {
                enumerator.refs += 1;
                enumerator.refs
            }
            2 => {
                enumerator.refs -= 1;
                let refs = enumerator.refs;
                let removed = if refs == 0 { enums.remove(&this) } else { None };
                drop(enums);
                drop(removed);
                refs
            }
            3 => {
                let requested = args[1] as usize;
                let (out, fetched) = (args[2], args[3]);
                if fetched != 0 {
                    write(fetched, 0);
                }
                if out == 0 || (fetched == 0 && requested != 1) {
                    return INVALID;
                }
                let count = requested.min(enumerator.items.len() - enumerator.cursor);
                let paths = match &enumerator.items {
                    ArrayItems::Paths(paths) => paths,
                    ArrayItems::Single(item) => {
                        let item = Arc::clone(item);
                        enumerator.cursor += count;
                        drop(enums);
                        if count != 0 {
                            if super::shell_folder::object_method(runtime, 1, &[item.address])
                                .is_err()
                            {
                                return 0x8000_4005;
                            }
                            write(out, item.address);
                            if fetched != 0 {
                                write(fetched, 1);
                            }
                        }
                        return u32::from(count != requested);
                    }
                };
                for index in 0..count {
                    let slot = (out as *mut u32).add(index);
                    let status = publish(
                        runtime,
                        paths[enumerator.cursor + index].clone(),
                        slot as u32,
                    );
                    if status != 0 {
                        let mut items = runtime.shell_items.lock().unwrap();
                        for published in 0..index {
                            let slot = (out as *mut u32).add(published);
                            items.remove(&slot.read_unaligned());
                            slot.write_unaligned(0);
                        }
                        return status;
                    }
                }
                enumerator.cursor += count;
                if fetched != 0 {
                    write(fetched, count as u32);
                }
                u32::from(count != requested)
            }
            4 => {
                let requested = args[1] as usize;
                let count = requested.min(enumerator.items.len() - enumerator.cursor);
                enumerator.cursor += count;
                u32::from(count != requested)
            }
            5 => {
                enumerator.cursor = 0;
                0
            }
            6 => {
                if args[1] == 0 {
                    return INVALID;
                }
                write(args[1], 0);
                let (items, cursor) = (enumerator.items.clone(), enumerator.cursor);
                drop(enums);
                publish_enumerator(runtime, items, cursor, args[1])
            }
            _ => unreachable!(),
        }
    }
}

unsafe fn bind_item(runtime: &Arc<Runtime>, path: &str, args: &[u32]) -> u32 {
    let (context, handler, iid, output) = (args[1], args[2], args[3], args[4]);
    if output == 0 {
        return INVALID;
    }
    unsafe { write(output, 0) };
    if handler == 0 || iid == 0 {
        return INVALID;
    }
    const PROPERTY_STORE_HANDLER: u128 = 0x86f5521091abc8a4439c15230384e1a4;
    const SHELL_UI_OBJECT_HANDLER: u128 = 0xd537684fc0003a8e11d3f5593981e225;
    const DATA_OBJECT_HANDLER: u128 = 0xc4e84f0c39d5e683455ced24b8c0bd9f;
    const STREAM_HANDLER: u128 = 0x83cbc416ca9217a4499a7c101cebb3ab;
    const ENUM_ITEMS_HANDLER: u128 = 0x398086845ed15aaa4924285094f60519;
    match unsafe { (handler as *const u128).read_unaligned() } {
        PROPERTY_STORE_HANDLER => unsafe {
            open_store(runtime, path, 8, &[args[0], 0, iid, output])
        },
        FOLDER_HANDLER => unsafe {
            super::shell_folder::bind_folder_path(runtime, path, iid, output)
        },
        SHELL_UI_OBJECT_HANDLER | DATA_OBJECT_HANDLER => unsafe {
            super::shell_data::selection_paths(runtime, &[path.to_owned()], iid, output)
        },
        ENUM_ITEMS_HANDLER => unsafe { bind_enum_items(runtime, path, iid, output) },
        STREAM_HANDLER => unsafe {
            super::shell_folder::bind_stream_path(runtime, path.to_owned(), context, iid, output)
        },
        _ => NO_INTERFACE,
    }
}

pub(super) unsafe fn call(
    runtime: &Arc<Runtime>,
    slot: usize,
    args: &[u32],
) -> std::io::Result<u32> {
    let this = args[0];
    let path = {
        let mut objects = runtime.shell_items.lock().unwrap();
        let Some(item) = objects.get_mut(&this) else {
            return Ok(INVALID);
        };
        match slot {
            0 => {
                if args[2] == 0 {
                    return Ok(INVALID);
                }
                unsafe { write(args[2], 0) };
                if !unsafe { supports(args[1]) } {
                    return Ok(NO_INTERFACE);
                }
                item.refs += 1;
                unsafe { write(args[2], this) };
                return Ok(0);
            }
            1 => {
                item.refs += 1;
                return Ok(item.refs);
            }
            2 => {
                item.refs -= 1;
                let refs = item.refs;
                if refs == 0 {
                    objects.remove(&this);
                }
                return Ok(refs);
            }
            _ => item.path.clone(),
        }
    };
    let result = match slot {
        8..=10 => unsafe { open_store(runtime, &path, slot, args) },
        3 => unsafe { bind_item(runtime, &path, args) },
        11 => unsafe { open_description_list(runtime, &path, args) },
        4 => {
            if args[1] == 0 {
                return Ok(INVALID);
            }
            unsafe { write(args[1], 0) };
            let Some(index) = path.trim_end_matches(['\\', '/']).rfind(['\\', '/']) else {
                return Ok(INVALID);
            };
            let parent = &path[..index];
            let parent = if parent.is_empty() || parent.ends_with(':') {
                &path[..=index]
            } else {
                parent
            };
            unsafe { publish(runtime, parent.into(), args[1]) }
        }
        5 => unsafe { shell_name32(&runtime.allocations, Some(&path), args[1], args[2]) },
        7 => {
            if args[1] == 0 || args[3] == 0 {
                return Ok(INVALID);
            }
            unsafe { write(args[3], 0) };
            let other = runtime
                .shell_items
                .lock()
                .unwrap()
                .get(&args[1])
                .map(|item| item.path.clone());
            let Some(other) = other else {
                return Ok(NO_INTERFACE);
            };
            let order = path.to_lowercase().cmp(&other.to_lowercase()) as i32;
            unsafe { write(args[3], order as u32) };
            u32::from(order != 0)
        }
        _ => {
            let item = match HostItem::open(&path) {
                Ok(item) => item,
                Err(status) => return Ok(status),
            };
            unsafe {
                match slot {
                    6 => {
                        let get: unsafe extern "win64" fn(usize, u32, *mut u32) -> i32 =
                            std::mem::transmute(item.method(slot));
                        get(item.0, args[1], args[2] as *mut u32) as u32
                    }
                    12 => {
                        let update: unsafe extern "win64" fn(usize, usize) -> i32 =
                            std::mem::transmute(item.method(slot));
                        update(item.0, 0) as u32
                    }
                    13 => get_variant(runtime, &item, 13, args[1], args[2]),
                    17 => {
                        if args[2] == 0 {
                            return Ok(INVALID);
                        }
                        write(args[2], 0);
                        let get: unsafe extern "win64" fn(usize, *const u8, *mut usize) -> i32 =
                            std::mem::transmute(item.method(slot));
                        let mut wide = 0;
                        let status = get(item.0, args[1] as *const u8, &mut wide);
                        if status < 0 {
                            status as u32
                        } else {
                            copy_string(runtime, wide, args[2])
                        }
                    }
                    _ => {
                        macro_rules! get {
                            ($ty:ty) => {{
                                let getter: unsafe extern "win64" fn(
                                    usize,
                                    *const u8,
                                    *mut $ty,
                                ) -> i32 = std::mem::transmute(item.method(slot));
                                getter(item.0, args[1] as *const u8, args[2] as *mut $ty) as u32
                            }};
                        }
                        match slot {
                            14 => get!(u128),
                            15 | 19 => get!(u64),
                            16 | 20 => get!(i32),
                            18 => get!(u32),
                            _ => unreachable!(),
                        }
                    }
                }
            }
        }
    };
    Ok(result)
}

#[cfg(test)]
fn verify_counted_and_ansi_properties(runtime: &Arc<Runtime>) {
    let scratch = low_allocate(&runtime.allocations, 88);
    assert_ne!(scratch, 0);
    let source = scratch + 40;
    let output = scratch + 56;
    unsafe {
        (scratch as *mut u128).write_unaligned(PROPERTY_STORE);
        assert_eq!(memory_property_store(runtime, scratch, scratch + 16), 0);
        let store = ((scratch + 16) as *const u32).read_unaligned();
        let table = (store as *const u32).read_unaligned() as *const u32;
        let key = scratch + 20;
        ((key + 16) as *mut u32).write_unaligned(2);
        for (kind, offset, count, bytes) in [
            (30u16, 8, 0, b"\xffX\0".as_slice()),
            (65, 12, 3, b"A\0B".as_slice()),
            (0x1013, 12, 2, &[0x5a; 8]),
            (0x1048, 12, 1, &[0xa5; 16]),
        ] {
            let payload = scratch + 72;
            ptr::copy_nonoverlapping(bytes.as_ptr(), payload as *mut u8, bytes.len());
            (source as *mut u16).write_unaligned(kind);
            if offset == 12 {
                ((source + 8) as *mut u32).write_unaligned(count);
            }
            ((source + offset) as *mut u32).write_unaligned(payload);
            assert_eq!(runtime.call_guest(table.add(6).read(), &[store, key, source]).unwrap(), 0);
            (payload as *mut u8).write_bytes(0, bytes.len());
            assert_eq!(runtime.call_guest(table.add(5).read(), &[store, key, output]).unwrap(), 0);
            assert_eq!((output as *const u16).read_unaligned(), kind);
            let copy = ((output + offset) as *const u32).read_unaligned();
            if offset == 12 {
                assert_eq!(((output + 8) as *const u32).read_unaligned(), count);
            }
            assert_eq!(std::slice::from_raw_parts(copy as *const u8, bytes.len()), bytes);
            assert_eq!(super::clear_guest_variant(&runtime.allocations, output), 0);
        }
        for (kind, prefix, data) in [
            (0x101e, 0, b"data\0".as_slice()),
            (0x1008, 4, b"A\0B".as_slice()),
        ] {
            let bytes = low_allocate(&runtime.allocations, data.len() + prefix + 2);
            let pointers = low_allocate(&runtime.allocations, 8);
            assert_ne!(bytes, 0);
            assert_ne!(pointers, 0);
            if prefix != 0 {
                (bytes as *mut u32).write_unaligned(data.len() as u32);
            }
            ptr::copy_nonoverlapping(data.as_ptr(), (bytes + prefix as u32) as *mut u8, data.len());
            (pointers as *mut [u32; 2]).write_unaligned([bytes + prefix as u32, 0]);
            (source as *mut [u32; 4]).write_unaligned([kind, 0, 2, pointers]);
            assert_eq!(runtime.call_guest(table.add(6).read(), &[store, key, source]).unwrap(), 0);
            assert_eq!(super::copy_guest_variant(&runtime.allocations, output, source), 0);
            assert_eq!(super::clear_guest_variant(&runtime.allocations, source), 0);
            assert_eq!(super::clear_guest_variant(&runtime.allocations, output), 0);
            assert!(!runtime.allocations.lock().unwrap().contains_key(&bytes));
            assert_eq!(runtime.call_guest(table.add(5).read(), &[store, key, output]).unwrap(), 0);
            let fields = (output as *const [u32; 4]).read_unaligned();
            assert_eq!(fields[..3], [kind, 0, 2]);
            let [value, missing] = (fields[3] as *const [u32; 2]).read_unaligned();
            assert_eq!(missing, 0);
            if prefix != 0 {
                assert_eq!(((value - 4) as *const u32).read_unaligned(), 3);
            }
            assert_eq!(std::slice::from_raw_parts(value as *const u8, data.len()), data);
            assert_eq!(super::clear_guest_variant(&runtime.allocations, output), 0);
            assert!(!runtime.allocations.lock().unwrap().contains_key(&(value - prefix as u32)));
        }
        for value in [[6u64, (-123456i64) as u64], [10, 0x8000_4005],
            [0x0123_4567_8003_000e, 0x89ab_cdef_0123_4567]]
        {
            (source as *mut [u64; 2]).write_unaligned(value);
            assert_eq!(runtime.call_guest(table.add(6).read(), &[store, key, source]).unwrap(), 0);
            assert_eq!(runtime.call_guest(table.add(5).read(), &[store, key, output]).unwrap(), 0);
            assert_eq!((output as *const [u64; 2]).read_unaligned(), value);
            assert_eq!(super::clear_guest_variant(&runtime.allocations, output), 0);
        }
        for kind in [71, 0x1047] {
            let bytes = low_allocate(&runtime.allocations, 3);
            let records = low_allocate(&runtime.allocations, 24);
            assert!(bytes != 0 && records != 0);
            (bytes as *mut [u8; 3]).write_unaligned(*b"A\0B");
            (records as *mut [u32; 6]).write_unaligned([7, 13, bytes, 4, 0, 0]);
            let fields = if kind == 71 { [kind, 0, records, 0] } else { [kind, 0, 2, records] };
            (source as *mut [u32; 4]).write_unaligned(fields);
            assert_eq!(runtime.call_guest(table.add(6).read(), &[store, key, source]).unwrap(), 0);
            assert_eq!(super::copy_guest_variant(&runtime.allocations, output, source), 0);
            assert_eq!(super::clear_guest_variant(&runtime.allocations, source), 0);
            assert_eq!(super::clear_guest_variant(&runtime.allocations, output), 0);
            assert!(!runtime.allocations.lock().unwrap().contains_key(&bytes));
            assert_eq!(runtime.call_guest(table.add(5).read(), &[store, key, output]).unwrap(), 0);
            let fields = (output as *const [u32; 4]).read_unaligned();
            assert_eq!(fields[0], kind);
            let copy = if kind == 71 { fields[2] } else {
                assert_eq!(fields[2], 2);
                fields[3]
            };
            let [size, format, payload] = (copy as *const [u32; 3]).read_unaligned();
            assert_eq!((size, format), (7, 13));
            assert_eq!((payload as *const [u8; 3]).read_unaligned(), *b"A\0B");
            if kind == 0x1047 {
                assert_eq!(((copy + 12) as *const [u32; 3]).read_unaligned(), [4, 0, 0]);
            }
            assert_eq!(super::clear_guest_variant(&runtime.allocations, output), 0);
            let blocks = runtime.allocations.lock().unwrap();
            assert!(!blocks.contains_key(&copy) && !blocks.contains_key(&payload));
        }
        assert_eq!(runtime.call_guest(table.add(2).read(), &[store]).unwrap(), 0);
    }
    runtime.allocations.lock().unwrap().remove(&scratch);
}

#[cfg(test)]
pub(super) fn verify_vtable(runtime: &Arc<Runtime>) {
    verify_propsys_exports(runtime);
    verify_counted_and_ansi_properties(runtime);
    verify_item_enumerator(runtime);
    verify_relative_items(runtime);
    verify_item_array(runtime);
    verify_single_item_array(runtime);
    verify_data_object_array(runtime);
    let path = std::env::current_exe().unwrap();
    let size = std::fs::metadata(&path).unwrap().len();
    let wide: Vec<_> = path.to_str().unwrap().encode_utf16().chain([0]).collect();
    let name = low_allocate(&runtime.allocations, wide.len() * 2);
    let scratch = low_allocate(&runtime.allocations, 104);
    assert_ne!(name, 0);
    assert_ne!(scratch, 0);
    let property: Vec<_> = "System.Size".encode_utf16().chain([0]).collect();
    unsafe {
        ptr::copy_nonoverlapping(wide.as_ptr(), name as *mut u16, wide.len());
        (scratch as *mut u128).write_unaligned(ITEM2);
        assert_eq!(create(runtime, name, scratch, scratch + 16, false), 0);
        let item = ((scratch + 16) as *const u32).read_unaligned();
        let table = (item as *const u32).read_unaligned() as *const u32;
        assert_eq!(
            runtime
                .call_guest(table.add(4).read(), &[item, scratch + 32])
                .unwrap(),
            0
        );
        let parent = ((scratch + 32) as *const u32).read_unaligned();
        for (object, handler, iid) in [
            (
                item,
                0x83cbc416ca9217a4499a7c101cebb3abu128,
                0x46000000000000c0000000000000000cu128,
            ),
            (
                item,
                0xc4e84f0c39d5e683455ced24b8c0bd9f,
                0x46000000000000c0000000000000010e,
            ),
            (
                parent,
                0xd537684fc0003a8e11d3f5593981e224,
                0x46000000000000c000000000000214e6,
            ),
        ] {
            (scratch as *mut u128).write_unaligned(handler);
            ((scratch + 16) as *mut u128).write_unaligned(iid);
            let object_table = (object as *const u32).read_unaligned() as *const u32;
            assert_eq!(
                runtime
                    .call_guest(
                        object_table.add(3).read(),
                        &[object, 0, scratch, scratch + 16, scratch + 36]
                    )
                    .unwrap(),
                0
            );
            let bound = ((scratch + 36) as *const u32).read_unaligned();
            let bound_table = (bound as *const u32).read_unaligned() as *const u32;
            if handler == 0x83cbc416ca9217a4499a7c101cebb3ab {
                assert_eq!(
                    runtime
                        .call_guest(
                            bound_table.add(3).read(),
                            &[bound, scratch + 40, 4, scratch + 44]
                        )
                        .unwrap(),
                    0
                );
                assert_eq!(
                    ((scratch + 40) as *const [u8; 4]).read_unaligned(),
                    *b"\x7fELF"
                );
            }
            assert_eq!(
                runtime
                    .call_guest(bound_table.add(2).read(), &[bound])
                    .unwrap(),
                0
            );
        }
        let parent_table = (parent as *const u32).read_unaligned() as *const u32;
        assert_eq!(
            runtime
                .call_guest(parent_table.add(2).read(), &[parent])
                .unwrap(),
            0
        );

        assert_eq!(
            mead_winapi::ole::PSGetPropertyKeyFromName(
                property.as_ptr(),
                (scratch + 24) as *mut u8,
            ),
            0
        );
        assert_eq!(
            runtime
                .call_guest(table.add(19).read(), &[item, scratch + 24, scratch + 48])
                .unwrap(),
            0
        );
        assert_eq!(((scratch + 48) as *const u64).read_unaligned(), size);
        (scratch as *mut u128).write_unaligned(PROPERTY_STORE);
        assert_eq!(
            runtime
                .call_guest(
                    table.add(10).read(),
                    &[item, scratch + 24, 1, 0, scratch, scratch + 16]
                )
                .unwrap(),
            0,
        );
        let store = ((scratch + 16) as *const u32).read_unaligned();
        let store_table = (store as *const u32).read_unaligned() as *const u32;
        verify_capability(runtime, store, scratch, 1);
        (scratch as *mut u128).write_unaligned(DESCRIPTION_LIST);
        ((scratch + 64) as *mut u128).write_unaligned(0x1b214ce2c7ae258248fea406c9944a21);
        ((scratch + 80) as *mut u32).write_unaligned(2);
        assert_eq!(
            runtime
                .call_guest(
                    table.add(11).read(),
                    &[item, scratch + 64, scratch, scratch + 20]
                )
                .unwrap(),
            0,
        );
        let list = ((scratch + 20) as *const u32).read_unaligned();
        let list_table = (list as *const u32).read_unaligned() as *const u32;
        assert_eq!(
            runtime
                .call_guest(list_table.add(3).read(), &[list, scratch + 84])
                .unwrap(),
            0
        );
        assert_ne!(((scratch + 84) as *const u32).read_unaligned(), 0);
        (scratch as *mut u128).write_unaligned(DESCRIPTION);
        assert_eq!(
            runtime
                .call_guest(list_table.add(4).read(), &[list, 0, scratch, scratch + 84])
                .unwrap(),
            0
        );
        let description = ((scratch + 84) as *const u32).read_unaligned();
        let description_table = (description as *const u32).read_unaligned() as *const u32;
        assert_eq!(
            runtime
                .call_guest(list_table.add(2).read(), &[list])
                .unwrap(),
            0
        );
        assert_eq!(
            runtime
                .call_guest(
                    description_table.add(4).read(),
                    &[description, scratch + 88]
                )
                .unwrap(),
            0
        );
        let text = ((scratch + 88) as *const u32).read_unaligned();
        assert_eq!(
            mead_rt::wide_to_string(text as *const u16).as_deref(),
            Some("System.FileName")
        );
        runtime.allocations.lock().unwrap().remove(&text);
        let value = scratch + 64;
        assert_eq!(
            write_wide(
                runtime,
                &"  example.txt  ".encode_utf16().collect::<Vec<_>>(),
                (value + 8) as *mut u8
            ),
            0
        );
        (value as *mut u64).write_unaligned(31);
        let original = ((value + 8) as *const u32).read_unaligned();
        assert_eq!(
            runtime
                .call_guest(description_table.add(23).read(), &[description, value])
                .unwrap(),
            1
        );
        assert_eq!(
            runtime
                .call_guest(description_table.add(21).read(), &[description, value])
                .unwrap(),
            0
        );
        assert!(!runtime.allocations.lock().unwrap().contains_key(&original));
        assert_eq!(
            runtime
                .call_guest(description_table.add(23).read(), &[description, value])
                .unwrap(),
            0
        );
        assert_eq!(
            runtime
                .call_guest(
                    description_table.add(22).read(),
                    &[description, value, 0, scratch + 88]
                )
                .unwrap(),
            0
        );
        let formatted = ((scratch + 88) as *const u32).read_unaligned();
        assert_eq!(
            mead_rt::wide_to_string(formatted as *const u16).as_deref(),
            Some("example.txt")
        );
        runtime.allocations.lock().unwrap().remove(&formatted);
        assert_eq!(super::clear_guest_variant(&runtime.allocations, value), 0);
        let mut entries = 0;
        let left = scratch + 88;
        let right = scratch + 92;
        assert_eq!(write_wide(runtime, &[97], (&mut entries as *mut u32).cast()), 0);
        ((scratch + 96) as *mut u32).write_unaligned(entries);
        (value as *mut [u32; 4]).write_unaligned([0x101f, 0, 1, scratch + 96]);
        assert_eq!(
            runtime.call_guest(description_table.add(15).read(), &[description, value, value, left, right])
                .unwrap(),
            0
        );
        for output in [left, right] {
            let text = (output as *const u32).read_unaligned();
            assert_eq!(mead_rt::wide_to_string(text as *const u16).as_deref(), Some("a"));
            runtime.allocations.lock().unwrap().remove(&text);
        }
        runtime.allocations.lock().unwrap().remove(&entries);
        (value as *mut [u32; 4]).write_unaligned([0; 4]);
        (scratch as *mut u128).write_unaligned(ENUM_TYPE_LIST);
        assert_eq!(
            runtime
                .call_guest(
                    description_table.add(20).read(),
                    &[description, scratch, scratch + 88]
                )
                .unwrap(),
            0,
        );
        let types = ((scratch + 88) as *const u32).read_unaligned();
        let table_types = (types as *const u32).read_unaligned() as *const u32;
        assert_eq!(
            runtime
                .call_guest(table_types.add(3).read(), &[types, scratch + 84])
                .unwrap(),
            0
        );
        assert_eq!(((scratch + 84) as *const u32).read_unaligned(), 0);
        assert_eq!(
            runtime
                .call_guest(table_types.add(6).read(), &[types, value, scratch + 84])
                .unwrap(),
            0x8002_802b,
        );
        assert_eq!(((scratch + 84) as *const u32).read_unaligned(), u32::MAX);
        assert_eq!(
            runtime
                .call_guest(table_types.add(2).read(), &[types])
                .unwrap(),
            0
        );

        assert_eq!(
            runtime
                .call_guest(description_table.add(2).read(), &[description])
                .unwrap(),
            0
        );

        assert_eq!(runtime.call_guest(table.add(2).read(), &[item]).unwrap(), 0);
        assert!(!runtime.shell_items.lock().unwrap().contains_key(&item));
        assert_eq!(
            runtime
                .call_guest(store_table.add(3).read(), &[store, scratch + 48])
                .unwrap(),
            0
        );
        assert_eq!(((scratch + 48) as *const u32).read_unaligned(), 1);
        assert_eq!(
            runtime
                .call_guest(
                    store_table.add(5).read(),
                    &[store, scratch + 24, scratch + 48]
                )
                .unwrap(),
            0
        );
        assert_eq!(((scratch + 48) as *const u16).read_unaligned(), 21);
        assert_eq!(((scratch + 56) as *const u64).read_unaligned(), size);
        assert_eq!(
            runtime
                .call_guest(store_table.add(2).read(), &[store])
                .unwrap(),
            0
        );
        assert!(!runtime.shell_stores.lock().unwrap().contains_key(&store));
    }
}

#[cfg(test)]
fn verify_propsys_exports(runtime: &Arc<Runtime>) {
    let scratch = low_allocate(&runtime.allocations, 64);
    assert_ne!(scratch, 0);
    unsafe {
        let name: Vec<_> = "System.Size".encode_utf16().collect();
        let list: Vec<_> = "prop:System.Size".encode_utf16().collect();
        assert_eq!(write_wide(runtime, &name, (scratch + 48) as *mut u8), 0);
        assert_eq!(write_wide(runtime, &list, (scratch + 52) as *mut u8), 0);
        let name = ((scratch + 48) as *const u32).read_unaligned();
        let list = ((scratch + 52) as *const u32).read_unaligned();
        assert_eq!(
            mead_winapi::ole::PSGetPropertyKeyFromName(
                name as *const u16,
                (scratch + 20) as *mut u8,
            ),
            0
        );
        for (api, input, iid) in [
            ("PSGetPropertyDescription", scratch + 20, DESCRIPTION),
            ("PSGetPropertyDescriptionByName", name, DESCRIPTION),
            (
                "PSGetPropertyDescriptionListFromString",
                list,
                DESCRIPTION_LIST,
            ),
            ("PSEnumeratePropertyDescriptions", 0, DESCRIPTION_LIST),
        ] {
            let gate = runtime
                .table
                .iter()
                .position(|import| import.dll == "propsys.dll" && import.name == api)
                .unwrap();
            (scratch as *mut u128).write_unaligned(iid);
            assert_eq!(
                runtime
                    .call_guest(runtime.gates.import(gate), &[input, scratch, scratch + 16],)
                    .unwrap(),
                0
            );
            let object = ((scratch + 16) as *const u32).read_unaligned();
            let table = (object as *const u32).read_unaligned() as *const u32;
            assert_eq!(
                runtime.call_guest(table.add(2).read(), &[object]).unwrap(),
                0
            );
        }
        let gate = runtime
            .table
            .iter()
            .position(|import| import.name == "PSGetPropertySystem")
            .unwrap();
        let gate = runtime.gates.import(gate);
        (scratch as *mut u128).write_unaligned(PROPERTY_SYSTEM);
        assert_eq!(
            runtime.call_guest(gate, &[scratch, scratch + 16]).unwrap(),
            0x8004_01f0
        );
        assert!(mead_winapi::ole::CoInitializeEx(ptr::null_mut(), 2) >= 0);
        assert_eq!(
            runtime.call_guest(gate, &[scratch, scratch + 16]).unwrap(),
            0
        );
        let system = ((scratch + 16) as *const u32).read_unaligned();
        let table = (system as *const u32).read_unaligned() as *const u32;
        (scratch as *mut u128).write_unaligned(DESCRIPTION_LIST);
        assert_eq!(
            runtime
                .call_guest(table.add(6).read(), &[system, 0, scratch, scratch + 16])
                .unwrap(),
            0
        );
        let schema = ((scratch + 16) as *const u32).read_unaligned();
        let schema_table = (schema as *const u32).read_unaligned() as *const u32;
        assert_eq!(
            runtime
                .call_guest(schema_table.add(3).read(), &[schema, scratch + 44])
                .unwrap(),
            0
        );
        assert_ne!(((scratch + 44) as *const u32).read_unaligned(), 0);
        assert_eq!(
            runtime
                .call_guest(schema_table.add(2).read(), &[schema])
                .unwrap(),
            0
        );
        assert_eq!(
            runtime.call_guest(table.add(2).read(), &[system]).unwrap(),
            0
        );
        (scratch as *mut u128).write_unaligned(PROPERTY_SYSTEM_CLASS);
        ((scratch + 20) as *mut u128).write_unaligned(PROPERTY_SYSTEM);
        let import = |name| {
            let slot = runtime
                .table
                .iter()
                .position(|import| import.name == name)
                .unwrap();
            runtime.gates.import(slot)
        };
        assert_eq!(
            runtime
                .call_guest(
                    import("CoCreateInstance"),
                    &[scratch, 0, 1, scratch + 20, scratch + 16]
                )
                .unwrap(),
            0
        );
        let system = ((scratch + 16) as *const u32).read_unaligned();
        let table = (system as *const u32).read_unaligned() as *const u32;
        assert_eq!(
            runtime.call_guest(table.add(2).read(), &[system]).unwrap(),
            0
        );

        ((scratch + 20) as *mut u128).write_unaligned(CLASS_FACTORY);
        assert_eq!(
            runtime
                .call_guest(
                    import("CoGetClassObject"),
                    &[scratch, 1, 0, scratch + 20, scratch + 16]
                )
                .unwrap(),
            0
        );
        let factory = ((scratch + 16) as *const u32).read_unaligned();
        let table = (factory as *const u32).read_unaligned() as *const u32;
        ((scratch + 20) as *mut u128).write_unaligned(PROPERTY_SYSTEM);
        assert_eq!(
            runtime
                .call_guest(
                    table.add(3).read(),
                    &[factory, 0, scratch + 20, scratch + 16]
                )
                .unwrap(),
            0
        );
        let system = ((scratch + 16) as *const u32).read_unaligned();
        let system_table = (system as *const u32).read_unaligned() as *const u32;
        assert_eq!(
            runtime
                .call_guest(system_table.add(2).read(), &[system])
                .unwrap(),
            0
        );
        assert_eq!(
            runtime.call_guest(table.add(2).read(), &[factory]).unwrap(),
            0
        );
        (scratch as *mut u128).write_unaligned(PROPERTY_STORE);
        assert_eq!(
            runtime
                .call_guest(
                    import("PSCreateMemoryPropertyStore"),
                    &[scratch, scratch + 16]
                )
                .unwrap(),
            0
        );
        let memory = ((scratch + 16) as *const u32).read_unaligned();
        let memory_table = (memory as *const u32).read_unaligned() as *const u32;
        verify_capability(runtime, memory, scratch, 0);
        verify_named_store(runtime, memory, scratch, name);
        verify_property_bag(runtime, memory, scratch, name);
        assert_eq!(
            mead_winapi::ole::PSGetPropertyKeyFromName(
                name as *const u16,
                (scratch + 20) as *mut u8,
            ),
            0
        );
        ((scratch + 40) as *mut [u64; 2]).write_unaligned([21, 0x123456789]);
        assert_eq!(
            runtime
                .call_guest(
                    memory_table.add(6).read(),
                    &[memory, scratch + 20, scratch + 40]
                )
                .unwrap(),
            0
        );
        assert_eq!(
            runtime
                .call_guest(memory_table.add(7).read(), &[memory])
                .unwrap(),
            0
        );
        assert_eq!(
            runtime
                .call_guest(
                    memory_table.add(5).read(),
                    &[memory, scratch + 20, scratch + 40]
                )
                .unwrap(),
            0
        );
        assert_eq!(
            ((scratch + 40) as *const [u64; 2]).read_unaligned(),
            [21, 0x123456789]
        );
        (scratch as *mut u128).write_unaligned(PROPERTY_STORE_CACHE);
        assert_eq!(
            runtime
                .call_guest(memory_table.read(), &[memory, scratch, scratch + 16])
                .unwrap(),
            0
        );
        assert_eq!(((scratch + 16) as *const u32).read_unaligned(), memory);
        assert_eq!(
            runtime
                .call_guest(
                    memory_table.add(11).read(),
                    &[memory, scratch + 20, scratch + 40, 2]
                )
                .unwrap(),
            0
        );
        assert_eq!(
            runtime
                .call_guest(
                    memory_table.add(9).read(),
                    &[memory, scratch + 20, scratch + 40, scratch + 56]
                )
                .unwrap(),
            0
        );
        assert_eq!(
            ((scratch + 40) as *const [u64; 2]).read_unaligned(),
            [21, 0x123456789]
        );
        assert_eq!(((scratch + 56) as *const u32).read_unaligned(), 2);
        assert_eq!(
            runtime
                .call_guest(memory_table.add(10).read(), &[memory, scratch + 20, 1])
                .unwrap(),
            0
        );
        assert_eq!(
            runtime
                .call_guest(
                    memory_table.add(8).read(),
                    &[memory, scratch + 20, scratch + 56]
                )
                .unwrap(),
            0
        );
        assert_eq!(((scratch + 56) as *const u32).read_unaligned(), 1);
        assert_eq!(
            runtime
                .call_guest(memory_table.add(2).read(), &[memory])
                .unwrap(),
            1
        );
        let vector = low_allocate(&runtime.allocations, 16);
        assert_ne!(vector, 0);
        let value = scratch + 40;
        let set = memory_table.add(6).read();
        let get = memory_table.add(5).read();
        for (kind, element_size) in [(0x1011, 1), (0x1040, 8), (0x101f, 4)] {
            if kind == 0x101f {
                (vector as *mut [u32; 2]).write_unaligned([name, list]);
            } else {
                for index in 0..16 {
                    (vector as *mut u8).add(index).write((index + 1) as u8);
                }
            }
            (value as *mut [u32; 4]).write_unaligned([kind, 0, 2, vector]);
            assert_eq!(
                runtime
                    .call_guest(set, &[memory, scratch + 20, value])
                    .unwrap(),
                0
            );
            assert_eq!(
                runtime
                    .call_guest(get, &[memory, scratch + 20, value])
                    .unwrap(),
                0
            );
            let [tag, _, count, data] = (value as *const [u32; 4]).read_unaligned();
            assert_eq!((tag, count), (kind, 2));
            assert_ne!(data, vector);
            if kind == 0x101f {
                let [first, second] = (data as *const [u32; 2]).read_unaligned();
                assert_eq!(
                    mead_rt::wide_to_string(first as *const u16).as_deref(),
                    Some("System.Size")
                );
                assert_eq!(
                    mead_rt::wide_to_string(second as *const u16).as_deref(),
                    Some("prop:System.Size")
                );
                assert_eq!(super::clear_guest_variant(&runtime.allocations, value), 0);
                assert!(!runtime.allocations.lock().unwrap().contains_key(&first));
                assert!(!runtime.allocations.lock().unwrap().contains_key(&second));
            } else {
                let expected = std::slice::from_raw_parts(vector as *const u8, 2 * element_size);
                let actual = std::slice::from_raw_parts(data as *const u8, 2 * element_size);
                assert_eq!(actual, expected);
                assert_eq!(super::clear_guest_variant(&runtime.allocations, value), 0);
            }
            assert!(!runtime.allocations.lock().unwrap().contains_key(&data));
        }
        runtime.allocations.lock().unwrap().remove(&vector);
        assert_eq!(
            runtime
                .call_guest(memory_table.add(2).read(), &[memory])
                .unwrap(),
            0
        );
        mead_winapi::ole::CoUninitialize();
        assert_eq!(
            runtime.call_guest(import("DllCanUnloadNow"), &[]).unwrap(),
            1
        );
        ((scratch + 20) as *mut u128).write_unaligned(CLASS_FACTORY);
        for class in [PROPERTY_SYSTEM_CLASS, MEMORY_STORE_CLASS] {
            (scratch as *mut u128).write_unaligned(class);
            assert_eq!(
                runtime
                    .call_guest(
                        import("DllGetClassObject"),
                        &[scratch, scratch + 20, scratch + 16]
                    )
                    .unwrap(),
                0
            );
            let factory = ((scratch + 16) as *const u32).read_unaligned();
            let table = (factory as *const u32).read_unaligned() as *const u32;
            assert_eq!(
                runtime.call_guest(table.add(2).read(), &[factory]).unwrap(),
                0
            );
        }
        (scratch as *mut u128).write_unaligned(0);
        assert_eq!(
            runtime
                .call_guest(
                    import("DllGetClassObject"),
                    &[scratch, scratch + 20, scratch + 16]
                )
                .unwrap(),
            0x8004_0111
        );
        assert_eq!(((scratch + 16) as *const u32).read_unaligned(), 0);

        let mut allocations = runtime.allocations.lock().unwrap();
        for pointer in [name, list, scratch] {
            allocations.remove(&pointer);
        }
    }
}

#[cfg(test)]
unsafe fn verify_capability(runtime: &Arc<Runtime>, store: u32, scratch: u32, writable: u32) {
    unsafe {
        let table = (store as *const u32).read_unaligned() as *const u32;
        let iid = scratch as *mut u128;
        let output = scratch + 16;
        iid.write_unaligned(CAPABILITIES);
        assert_eq!(
            runtime
                .call_guest(table.read(), &[store, scratch, output])
                .unwrap(),
            0
        );
        let capability = (output as *const u32).read_unaligned();
        assert_ne!(capability, store);
        let table = (capability as *const u32).read_unaligned() as *const u32;
        assert_eq!(
            runtime
                .call_guest(table.add(3).read(), &[capability, scratch + 24])
                .unwrap(),
            writable
        );
        assert_eq!(
            runtime
                .call_guest(table.add(3).read(), &[capability, 0])
                .unwrap(),
            0x8000_4003
        );
        iid.write_unaligned(UNKNOWN);
        assert_eq!(
            runtime
                .call_guest(table.read(), &[capability, scratch, output])
                .unwrap(),
            0
        );
        assert_eq!((output as *const u32).read_unaligned(), store);
        assert_eq!(
            runtime
                .call_guest(table.add(2).read(), &[capability])
                .unwrap(),
            2
        );
        assert_eq!(
            runtime
                .call_guest(table.add(2).read(), &[capability])
                .unwrap(),
            1
        );
    }
}

#[cfg(test)]
unsafe fn verify_named_store(runtime: &Arc<Runtime>, memory: u32, scratch: u32, name: u32) {
    unsafe {
        let table = (memory as *const u32).read_unaligned() as *const u32;
        let output = scratch + 16;
        let value = scratch + 40;
        (scratch as *mut u128).write_unaligned(NAMED_PROPERTY_STORE);
        assert_eq!(
            runtime
                .call_guest(table.read(), &[memory, scratch, output])
                .unwrap(),
            0
        );
        let named = (output as *const u32).read_unaligned();
        assert_ne!(named, memory);
        let table = (named as *const u32).read_unaligned() as *const u32;
        (value as *mut [u64; 2]).write_unaligned([21, 42]);
        assert_eq!(
            runtime
                .call_guest(table.add(4).read(), &[named, name, value])
                .unwrap(),
            0
        );
        assert_eq!(
            runtime
                .call_guest(table.add(3).read(), &[named, name, value])
                .unwrap(),
            0
        );
        assert_eq!((value as *const [u64; 2]).read_unaligned(), [21, 42]);
        assert_eq!(
            runtime
                .call_guest(table.add(5).read(), &[named, output])
                .unwrap(),
            0
        );
        assert_eq!((output as *const u32).read_unaligned(), 1);
        assert_eq!(
            runtime
                .call_guest(table.add(6).read(), &[named, 0, output])
                .unwrap(),
            0
        );
        let bstr = (output as *const u32).read_unaligned();
        assert_eq!(
            mead_rt::wide_to_string(bstr as *const u16).as_deref(),
            Some("System.Size")
        );
        assert_eq!(((bstr - 4) as *const u32).read_unaligned(), 22);
        super::free_bstr(&runtime.allocations, bstr);
        assert_eq!(
            runtime.call_guest(table.add(2).read(), &[named]).unwrap(),
            1
        );
    }
}

#[cfg(test)]
unsafe fn verify_property_bag(runtime: &Arc<Runtime>, memory: u32, scratch: u32, name: u32) {
    unsafe {
        let table = (memory as *const u32).read_unaligned() as *const u32;
        let output = scratch + 16;
        let value = scratch + 40;
        (scratch as *mut u128).write_unaligned(PROPERTY_BAG);
        assert_eq!(
            runtime
                .call_guest(table.read(), &[memory, scratch, output])
                .unwrap(),
            0
        );
        let bag = (output as *const u32).read_unaligned();
        assert_ne!(bag, memory);
        let table = (bag as *const u32).read_unaligned() as *const u32;
        let original = super::allocate_bstr(&runtime.allocations, name, 11);
        assert_ne!(original, 0);
        (value as *mut [u32; 4]).write_unaligned([8, 0, original, 0]);
        assert_eq!(
            runtime
                .call_guest(table.add(4).read(), &[bag, name, value])
                .unwrap(),
            0
        );
        assert_eq!(
            runtime
                .call_guest(table.add(3).read(), &[bag, name, value, 0])
                .unwrap(),
            0
        );
        let [kind, _, replacement, _] = (value as *const [u32; 4]).read_unaligned();
        assert_eq!(kind, 8);
        assert_ne!(replacement, original);
        assert!(
            !runtime
                .allocations
                .lock()
                .unwrap()
                .contains_key(&(original - 4))
        );
        assert_eq!(
            mead_rt::wide_to_string(replacement as *const u16).as_deref(),
            Some("System.Size")
        );
        assert_eq!(
            super::clear_guest_automation_variant(&runtime.allocations, value),
            0
        );
        assert_eq!(runtime.call_guest(table.add(2).read(), &[bag]).unwrap(), 1);
    }
}

#[cfg(test)]
fn verify_item_enumerator(runtime: &Arc<Runtime>) {
    let directory = std::env::temp_dir().join(format!("mead-enum-items-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(directory.join("first"), []).unwrap();
    std::fs::write(directory.join("second"), []).unwrap();

    let scratch = low_allocate(&runtime.allocations, 64);
    assert_ne!(scratch, 0);
    unsafe {
        assert_eq!(
            publish(runtime, directory.to_str().unwrap().into(), scratch + 16),
            0
        );
        let item = ((scratch + 16) as *const u32).read_unaligned();
        let table = (item as *const u32).read_unaligned() as *const u32;
        (scratch as *mut u128).write_unaligned(0x398086845ed15aaa4924285094f60519);
        ((scratch + 24) as *mut u128).write_unaligned(ENUM_SHELL_ITEMS);
        assert_eq!(
            runtime
                .call_guest(
                    table.add(3).read(),
                    &[item, 0, scratch, scratch + 24, scratch + 16]
                )
                .unwrap(),
            0
        );
        let enumeration = ((scratch + 16) as *const u32).read_unaligned();
        assert_eq!(runtime.call_guest(table.add(2).read(), &[item]).unwrap(), 0);
        let table = (enumeration as *const u32).read_unaligned() as *const u32;
        assert_eq!(
            runtime
                .call_guest(table.add(4).read(), &[enumeration, 1])
                .unwrap(),
            0
        );
        assert_eq!(
            runtime
                .call_guest(table.add(6).read(), &[enumeration, scratch + 20])
                .unwrap(),
            0
        );
        let clone = ((scratch + 20) as *const u32).read_unaligned();
        for cursor in [enumeration, clone] {
            let table = (cursor as *const u32).read_unaligned() as *const u32;
            assert_eq!(
                runtime
                    .call_guest(
                        table.add(3).read(),
                        &[cursor, 2, scratch + 44, scratch + 52]
                    )
                    .unwrap(),
                1
            );
            assert_eq!(((scratch + 52) as *const u32).read_unaligned(), 1);
            let child = ((scratch + 44) as *const u32).read_unaligned();
            assert!(
                runtime.shell_items.lock().unwrap()[&child]
                    .path
                    .ends_with("/second")
            );
            let child_table = (child as *const u32).read_unaligned() as *const u32;
            assert_eq!(
                runtime
                    .call_guest(child_table.add(2).read(), &[child])
                    .unwrap(),
                0
            );
            assert_eq!(
                runtime.call_guest(table.add(2).read(), &[cursor]).unwrap(),
                0
            );
        }
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[cfg(test)]
fn verify_relative_items(runtime: &Arc<Runtime>) {
    let import = |name| {
        let index = runtime
            .table
            .iter()
            .position(|import| import.name == name)
            .unwrap();
        runtime.gates.import(index)
    };
    let scratch = low_allocate(&runtime.allocations, 96);
    assert_ne!(scratch, 0);
    unsafe {
        (scratch as *mut u128).write_unaligned(0x9170157f8e7b559d4fcf6fbaf1b32785);
        ((scratch + 16) as *mut u128).write_unaligned(ITEM2);
        let output = scratch + 32;
        assert_eq!(
            runtime
                .call_guest(
                    import("SHCreateItemInKnownFolder"),
                    &[scratch, 0x4000, 0, scratch + 16, output]
                )
                .unwrap(),
            0
        );
        let item = (output as *const u32).read_unaligned();
        assert_eq!(
            &*runtime.shell_items.lock().unwrap()[&item].path,
            r"C:\Users\Default\AppData\Local"
        );
        assert_eq!(
            super::shell_folder::object_method(runtime, 2, &[item]).unwrap(),
            0
        );

        let exe = std::env::current_exe().unwrap();
        let parent_path = exe.parent().unwrap().to_str().unwrap();
        assert_eq!(publish(runtime, parent_path.into(), output), 0);
        let parent = (output as *const u32).read_unaligned();
        let name: Vec<_> = exe
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .encode_utf16()
            .collect();
        assert_eq!(write_wide(runtime, &name, (scratch + 36) as *mut u8), 0);
        let name = ((scratch + 36) as *const u32).read_unaligned();
        assert_eq!(
            runtime
                .call_guest(
                    import("SHCreateItemFromRelativeName"),
                    &[parent, name, 0, scratch + 16, output]
                )
                .unwrap(),
            0
        );
        let item = (output as *const u32).read_unaligned();
        assert_eq!(
            &*runtime.shell_items.lock().unwrap()[&item].path,
            exe.to_str().unwrap()
        );
        assert_eq!(
            super::shell_folder::object_method(runtime, 2, &[item]).unwrap(),
            0
        );
        assert_eq!(
            super::shell_folder::object_method(runtime, 2, &[parent]).unwrap(),
            0
        );
        let make_pidl = |path: &str| {
            let units = mead_winapi::shell32::filesystem_item_units(
                &path.encode_utf16().collect::<Vec<_>>(),
            )
            .unwrap();
            let pidl = low_allocate(&runtime.allocations, units.len() * 2);
            assert_ne!(pidl, 0);
            ptr::copy_nonoverlapping(units.as_ptr(), pidl as *mut u16, units.len());
            pidl
        };
        let parent_id = make_pidl(parent_path);
        let child_id = make_pidl(exe.file_name().unwrap().to_str().unwrap());
        assert_eq!(
            runtime
                .call_guest(
                    import("SHCreateItemWithParent"),
                    &[parent_id, 0, child_id, scratch + 16, output]
                )
                .unwrap(),
            0
        );
        let item = (output as *const u32).read_unaligned();
        assert_eq!(
            &*runtime.shell_items.lock().unwrap()[&item].path,
            exe.to_str().unwrap()
        );
        assert_eq!(
            super::shell_folder::object_method(runtime, 2, &[item]).unwrap(),
            0
        );

        (scratch as *mut u128).write_unaligned(FOLDER_IID);
        assert_eq!(
            super::shell_folder::bind_folder_path(runtime, parent_path, scratch, output),
            0
        );
        let folder = (output as *const u32).read_unaligned();
        assert_eq!(
            runtime
                .call_guest(import("SHCreateShellItem"), &[0, folder, child_id, output])
                .unwrap(),
            0
        );
        let item = (output as *const u32).read_unaligned();
        assert_eq!(
            &*runtime.shell_items.lock().unwrap()[&item].path,
            exe.to_str().unwrap()
        );
        ((scratch + 40) as *mut u32).write_unaligned(child_id);
        for (parent, folder) in [(parent_id, 0), (0, folder)] {
            assert_eq!(
                runtime
                    .call_guest(
                        import("SHCreateShellItemArray"),
                        &[parent, folder, 1, scratch + 40, output]
                    )
                    .unwrap(),
                0
            );
            let array = (output as *const u32).read_unaligned();
            assert_eq!(
                super::shell_folder::object_method(runtime, 8, &[array, 0, output]).unwrap(),
                0
            );
            let child = (output as *const u32).read_unaligned();
            assert_eq!(
                &*runtime.shell_items.lock().unwrap()[&child].path,
                exe.to_str().unwrap()
            );
            for object in [child, array] {
                assert_eq!(
                    super::shell_folder::object_method(runtime, 2, &[object]).unwrap(),
                    0
                );
            }
        }
        for object in [item, folder] {
            assert_eq!(
                super::shell_folder::object_method(runtime, 2, &[object]).unwrap(),
                0
            );
        }
        for pidl in [parent_id, child_id] {
            runtime.allocations.lock().unwrap().remove(&pidl);
        }
        let mut allocations = runtime.allocations.lock().unwrap();
        allocations.remove(&name);
        allocations.remove(&scratch);
    }
}

#[cfg(test)]
fn verify_item_array(runtime: &Arc<Runtime>) {
    let executable = std::env::current_exe().unwrap();
    let path = executable.to_str().unwrap();
    let wide: Vec<_> = path.encode_utf16().collect();
    let units = mead_winapi::shell32::filesystem_item_units(&wide).unwrap();
    let pidl = low_allocate(&runtime.allocations, units.len() * 2);
    let scratch = low_allocate(&runtime.allocations, 64);
    assert_ne!(pidl, 0);
    assert_ne!(scratch, 0);
    unsafe {
        ptr::copy_nonoverlapping(units.as_ptr(), pidl as *mut u16, units.len());
        (scratch as *mut u32).write_unaligned(pidl);
        let gate = runtime
            .table
            .iter()
            .position(|import| import.name == "SHCreateShellItemArrayFromIDLists")
            .unwrap();
        assert_eq!(
            runtime
                .call_guest(runtime.gates.import(gate), &[1, scratch, scratch + 4])
                .unwrap(),
            0
        );
        runtime.allocations.lock().unwrap().remove(&pidl);
        let array = ((scratch + 4) as *const u32).read_unaligned();
        let table = (array as *const u32).read_unaligned() as *const u32;
        assert_eq!(
            runtime
                .call_guest(table.add(7).read(), &[array, scratch])
                .unwrap(),
            0
        );
        assert_eq!((scratch as *const u32).read_unaligned(), 1);
        assert_eq!(
            runtime
                .call_guest(table.add(8).read(), &[array, 0, scratch])
                .unwrap(),
            0
        );
        let item = (scratch as *const u32).read_unaligned();
        let output = scratch + 56;
        assert_eq!(
            runtime
                .call_guest(table.add(6).read(), &[array, 1, 0x4000_0000, output])
                .unwrap(),
            0
        );
        assert_eq!((output as *const u32).read_unaligned(), 0x4000_0000);

        ((scratch + 8) as *mut u128).write_unaligned(PROPERTY_STORE);
        assert_eq!(
            runtime
                .call_guest(table.add(4).read(), &[array, 0, scratch + 8, output])
                .unwrap(),
            0
        );
        let store = (output as *const u32).read_unaligned();
        assert_eq!(
            super::shell_folder::object_method(runtime, 3, &[store, output]).unwrap(),
            0
        );
        assert_ne!((output as *const u32).read_unaligned(), 0);
        assert_eq!(
            super::shell_folder::object_method(runtime, 2, &[store]).unwrap(),
            0
        );

        ((scratch + 8) as *mut u128).write_unaligned(DESCRIPTION_LIST);
        ((scratch + 24) as *mut u128).write_unaligned(0x1b214ce2c7ae258248fea406c9944a21);
        ((scratch + 40) as *mut u32).write_unaligned(2);
        assert_eq!(
            runtime
                .call_guest(
                    table.add(5).read(),
                    &[array, scratch + 24, scratch + 8, output]
                )
                .unwrap(),
            0
        );
        let list = (output as *const u32).read_unaligned();
        assert_eq!(
            super::shell_folder::object_method(runtime, 3, &[list, output]).unwrap(),
            0
        );
        assert_ne!((output as *const u32).read_unaligned(), 0);
        assert_eq!(
            super::shell_folder::object_method(runtime, 2, &[list]).unwrap(),
            0
        );

        assert_eq!(
            runtime
                .call_guest(table.add(9).read(), &[array, scratch])
                .unwrap(),
            0
        );
        let enumeration = (scratch as *const u32).read_unaligned();
        assert_eq!(
            runtime.call_guest(table.add(2).read(), &[array]).unwrap(),
            0
        );
        assert_eq!(&*runtime.shell_items.lock().unwrap()[&item].path, path);
        let enumerator_table = (enumeration as *const u32).read_unaligned() as *const u32;
        assert_eq!(
            runtime
                .call_guest(
                    enumerator_table.add(3).read(),
                    &[enumeration, 1, scratch, 0]
                )
                .unwrap(),
            0
        );
        let child = (scratch as *const u32).read_unaligned();
        assert_eq!(&*runtime.shell_items.lock().unwrap()[&child].path, path);
        for object in [item, child, enumeration] {
            assert_eq!(
                super::shell_folder::object_method(runtime, 2, &[object]).unwrap(),
                0
            );
        }
        runtime.allocations.lock().unwrap().remove(&scratch);
    }
}

#[cfg(test)]
fn verify_single_item_array(runtime: &Arc<Runtime>) {
    use super::shell_folder::object_method;
    let scratch = low_allocate(&runtime.allocations, 32);
    assert_ne!(scratch, 0);
    unsafe {
        let output = scratch + 16;
        assert_eq!(publish(runtime, r"C:\Users\Default".into(), output), 0);
        let item = (output as *const u32).read_unaligned();
        (scratch as *mut u128).write_unaligned(ITEM2);
        let get_item = runtime
            .table
            .iter()
            .position(|import| import.name == "SHGetItemFromObject")
            .unwrap();
        assert_eq!(
            runtime
                .call_guest(runtime.gates.import(get_item), &[item, scratch, output])
                .unwrap(),
            0
        );
        assert_eq!((output as *const u32).read_unaligned(), item);
        assert_eq!(object_method(runtime, 2, &[item]).unwrap(), 1);
        (scratch as *mut u128).write_unaligned(SHELL_ITEM_ARRAY);
        let import = runtime
            .table
            .iter()
            .position(|import| import.name == "SHCreateShellItemArrayFromShellItem")
            .unwrap();
        assert_eq!(
            runtime
                .call_guest(runtime.gates.import(import), &[item, scratch, output])
                .unwrap(),
            0
        );
        let array = (output as *const u32).read_unaligned();
        assert_eq!(object_method(runtime, 2, &[item]).unwrap(), 1);
        assert_eq!(object_method(runtime, 8, &[array, 0, output]).unwrap(), 0);
        assert_eq!((output as *const u32).read_unaligned(), item);
        assert_eq!(object_method(runtime, 2, &[item]).unwrap(), 1);
        assert_eq!(object_method(runtime, 9, &[array, output]).unwrap(), 0);
        let enumeration = (output as *const u32).read_unaligned();
        assert_eq!(object_method(runtime, 2, &[array]).unwrap(), 0);
        assert_eq!(
            object_method(runtime, 3, &[enumeration, 1, output, 0]).unwrap(),
            0
        );
        assert_eq!((output as *const u32).read_unaligned(), item);
        assert_eq!(object_method(runtime, 2, &[enumeration]).unwrap(), 0);
        assert_eq!(object_method(runtime, 2, &[item]).unwrap(), 0);
        runtime.allocations.lock().unwrap().remove(&scratch);
    }
}

#[cfg(test)]
fn verify_data_object_array(runtime: &Arc<Runtime>) {
    use super::shell_folder::object_method;
    let paths = [
        String::from(r"C:\Files\first.txt"),
        String::from(r"C:\Files\second.txt"),
    ];
    let scratch = low_allocate(&runtime.allocations, 32);
    assert_ne!(scratch, 0);
    let import = runtime
        .table
        .iter()
        .position(|import| import.name == "SHCreateShellItemArrayFromDataObject")
        .unwrap();
    unsafe {
        let output = scratch + 16;
        for removed in [15, mead_winapi::ole::shell_id_list_format()] {
            assert_ne!(removed, 0);
            (scratch as *mut u128).write_unaligned(0x46000000000000c0000000000000010e);
            assert_eq!(
                super::shell_data::selection_paths(runtime, &paths, scratch, output),
                0
            );
            let data = (output as *const u32).read_unaligned();
            super::shell_data::remove_selection_format(runtime, data, removed);
            (scratch as *mut u128).write_unaligned(0x46000000000000c0000000000000010e);
            assert_eq!(
                super::shell_data::selection_paths(runtime, &paths[..1], scratch, output),
                0
            );
            let single = (output as *const u32).read_unaligned();
            super::shell_data::remove_selection_format(runtime, single, removed);
            (scratch as *mut u128).write_unaligned(ITEM2);
            let get_item = runtime
                .table
                .iter()
                .position(|import| import.name == "SHGetItemFromObject")
                .unwrap();
            assert_eq!(
                runtime
                    .call_guest(runtime.gates.import(get_item), &[single, scratch, output])
                    .unwrap(),
                0
            );
            let item = (output as *const u32).read_unaligned();
            assert_eq!(&*runtime.shell_items.lock().unwrap()[&item].path, &paths[0]);
            assert_eq!(object_method(runtime, 2, &[item]).unwrap(), 0);
            assert_eq!(object_method(runtime, 2, &[single]).unwrap(), 0);
            let get_data_item = runtime
                .table
                .iter()
                .position(|import| import.name == "SHGetItemFromDataObject")
                .unwrap();
            let gate = runtime.gates.import(get_data_item);
            assert_eq!(
                runtime
                    .call_guest(gate, &[data, 8, scratch, output])
                    .unwrap(),
                0x8000_4005
            );
            let status = runtime
                .call_guest(gate, &[data, 2, scratch, output])
                .unwrap();
            if removed == 15 {
                assert_eq!(status, 0);
                assert_eq!(
                    object_method(runtime, 2, &[(output as *const u32).read_unaligned()]).unwrap(),
                    0
                );
            } else {
                assert_eq!(status, 0x8000_4005);
                assert_eq!((output as *const u32).read_unaligned(), 0);
            }
            assert_eq!(
                runtime
                    .call_guest(gate, &[data, 0, scratch, output])
                    .unwrap(),
                0
            );
            let first = (output as *const u32).read_unaligned();
            assert_eq!(
                &*runtime.shell_items.lock().unwrap()[&first].path,
                &paths[0]
            );
            assert_eq!(object_method(runtime, 2, &[first]).unwrap(), 0);
            let allocations_before = runtime.allocations.lock().unwrap().blocks.len();
            (scratch as *mut u128).write_unaligned(SHELL_ITEM_ARRAY);
            assert_eq!(
                runtime
                    .call_guest(runtime.gates.import(import), &[data, scratch, output])
                    .unwrap(),
                0
            );
            assert_eq!(
                runtime.allocations.lock().unwrap().blocks.len(),
                allocations_before
            );
            let array = (output as *const u32).read_unaligned();
            assert_eq!(object_method(runtime, 2, &[data]).unwrap(), 0);
            assert_eq!(object_method(runtime, 7, &[array, output]).unwrap(), 0);
            assert_eq!((output as *const u32).read_unaligned(), 2);
            for (index, path) in paths.iter().enumerate() {
                assert_eq!(
                    object_method(runtime, 8, &[array, index as u32, output]).unwrap(),
                    0
                );
                let item = (output as *const u32).read_unaligned();
                assert_eq!(&*runtime.shell_items.lock().unwrap()[&item].path, path);
                assert_eq!(object_method(runtime, 2, &[item]).unwrap(), 0);
            }
            assert_eq!(object_method(runtime, 2, &[array]).unwrap(), 0);
        }
        runtime.allocations.lock().unwrap().remove(&scratch);
    }
}
