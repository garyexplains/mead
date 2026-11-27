//! Connecting and Configuring Displays queries for Mead's virtual desktop display.

#[cfg(windows)]
#[link(name = "user32")]
unsafe extern "system" {
    #[link_name = "GetDisplayConfigBufferSizes"]
    fn host_sizes(flags: u32, paths: *mut u32, modes: *mut u32) -> i32;
    #[link_name = "QueryDisplayConfig"]
    fn host_query(
        flags: u32,
        paths: *mut u32,
        path_buffer: *mut u8,
        modes: *mut u32,
        mode_buffer: *mut u8,
        topology: *mut u32,
    ) -> i32;
    #[link_name = "DisplayConfigGetDeviceInfo"]
    fn host_device_info(packet: *mut u8) -> i32;
}

#[cfg(windows)]
pub unsafe extern "win64" fn GetDisplayConfigBufferSizes(
    flags: u32,
    paths: *mut u32,
    modes: *mut u32,
) -> i32 {
    let result = unsafe { host_sizes(flags, paths, modes) };
    super::refresh_guest_tls_after_host_call();
    result
}

#[cfg(windows)]
pub unsafe extern "win64" fn QueryDisplayConfig(
    flags: u32,
    paths: *mut u32,
    path_buffer: *mut u8,
    modes: *mut u32,
    mode_buffer: *mut u8,
    topology: *mut u32,
) -> i32 {
    let result = unsafe { host_query(flags, paths, path_buffer, modes, mode_buffer, topology) };
    super::refresh_guest_tls_after_host_call();
    result
}

#[cfg(windows)]
pub unsafe extern "win64" fn DisplayConfigGetDeviceInfo(packet: *mut u8) -> i32 {
    let result = unsafe { host_device_info(packet) };
    super::refresh_guest_tls_after_host_call();
    result
}

#[cfg(target_os = "linux")]
pub use linux::{DisplayConfigGetDeviceInfo, GetDisplayConfigBufferSizes, QueryDisplayConfig};

#[cfg(target_os = "linux")]
mod linux {
    use super::super::{DESKTOP_REFRESH_HZ, PRIMARY_DISPLAY_NAME, guest_screen_size};

    const ALL_PATHS: u32 = 1;
    const ACTIVE_PATHS: u32 = 2;
    const DATABASE_CURRENT: u32 = 4;
    const RETRIEVE_FLAGS: u32 = 7;
    const VIRTUAL_MODE_AWARE: u32 = 0x10;
    const INCLUDE_HMD: u32 = 0x20;
    const VIRTUAL_REFRESH_AWARE: u32 = 0x40;

    const INVALID_PARAMETER: i32 = 87;
    const INSUFFICIENT_BUFFER: i32 = 122;
    const NOT_SUPPORTED: i32 = 50;

    const ADAPTER: [u32; 2] = [1, 0];
    const SOURCE_ID: u32 = 0;
    const TARGET_ID: u32 = 1;
    const OUTPUT_OTHER: u32 = u32::MAX;
    const PATH_ACTIVE: u32 = 1;
    const PATH_SUPPORT_VIRTUAL_MODE: u32 = 8;
    const TARGET_NAME: &str = "Mead monitor";
    const TARGET_DEVICE_PATH: &str = r"\\?\DISPLAY#MEAD0001#1";
    const ADAPTER_DEVICE_PATH: &str = r"\\?\DISPLAY#MEAD#0";

    struct Query {
        database: bool,
        virtual_mode: bool,
    }

    impl Query {
        fn new(flags: u32) -> Option<Self> {
            let retrieve = flags & RETRIEVE_FLAGS;
            let allowed = RETRIEVE_FLAGS | VIRTUAL_MODE_AWARE | INCLUDE_HMD | VIRTUAL_REFRESH_AWARE;
            if !matches!(retrieve, ALL_PATHS | ACTIVE_PATHS | DATABASE_CURRENT)
                || flags & !allowed != 0
                || (flags & INCLUDE_HMD != 0 && retrieve != ACTIVE_PATHS)
            {
                return None;
            }
            Some(Self {
                database: retrieve == DATABASE_CURRENT,
                virtual_mode: flags & VIRTUAL_MODE_AWARE != 0,
            })
        }

        fn mode_count(&self) -> u32 {
            if self.virtual_mode { 3 } else { 2 }
        }

        fn path(&self) -> [u32; 18] {
            let [lo, hi] = ADAPTER;
            let (source_mode, target_mode, flags) = if self.virtual_mode {
                (
                    0xffff,
                    (1 << 16) | 2,
                    PATH_ACTIVE | PATH_SUPPORT_VIRTUAL_MODE,
                )
            } else {
                (0, 1, PATH_ACTIVE)
            };
            // DISPLAYCONFIG_PATH_SOURCE_INFO, DISPLAYCONFIG_PATH_TARGET_INFO, flags.
            [
                lo,
                hi,
                SOURCE_ID,
                source_mode,
                1,
                lo,
                hi,
                TARGET_ID,
                target_mode,
                OUTPUT_OTHER,
                1,
                1,
                DESKTOP_REFRESH_HZ,
                1,
                1,
                1,
                1,
                flags,
            ]
        }

        fn modes(&self, width: u32, height: u32) -> [[u32; 16]; 3] {
            let [lo, hi] = ADAPTER;
            let mut source = [0; 16];
            source[..7].copy_from_slice(&[1, SOURCE_ID, lo, hi, width, height, 4]);
            let mut target = [0; 16];
            target[..4].copy_from_slice(&[2, TARGET_ID, lo, hi]);
            target[4..].copy_from_slice(&signal(width, height, self.database));
            let desktop = [
                3, TARGET_ID, lo, hi, width, height, 0, 0, width, height, 0, 0, width, height, 0, 0,
            ];
            [source, target, desktop]
        }
    }

    fn extent() -> (u32, u32) {
        let (width, height) = guest_screen_size();
        (width as u32, height as u32)
    }

    fn signal(width: u32, height: u32, database: bool) -> [u32; 12] {
        let rate = u64::from(DESKTOP_REFRESH_HZ) * u64::from(width) * u64::from(height);
        let (total_width, total_height) = if database { (0, 0) } else { (width, height) };
        [
            rate as u32,
            (rate >> 32) as u32,
            height.saturating_mul(DESKTOP_REFRESH_HZ),
            1,
            DESKTOP_REFRESH_HZ,
            1,
            width,
            height,
            total_width,
            total_height,
            255,
            1,
        ]
    }

    pub unsafe extern "win64" fn GetDisplayConfigBufferSizes(
        flags: u32,
        paths: *mut u32,
        modes: *mut u32,
    ) -> i32 {
        let Some(query) = Query::new(flags) else {
            return INVALID_PARAMETER;
        };
        if paths.is_null() || modes.is_null() {
            return INVALID_PARAMETER;
        }
        unsafe {
            paths.write_unaligned(1);
            modes.write_unaligned(query.mode_count());
        }
        0
    }

    pub unsafe extern "win64" fn QueryDisplayConfig(
        flags: u32,
        paths: *mut u32,
        path_buffer: *mut u8,
        modes: *mut u32,
        mode_buffer: *mut u8,
        topology: *mut u32,
    ) -> i32 {
        let Some(query) = Query::new(flags) else {
            return INVALID_PARAMETER;
        };
        if paths.is_null()
            || modes.is_null()
            || path_buffer.is_null()
            || mode_buffer.is_null()
            || query.database == topology.is_null()
        {
            return INVALID_PARAMETER;
        }
        let (path_capacity, mode_capacity) =
            unsafe { (paths.read_unaligned(), modes.read_unaligned()) };
        if path_capacity == 0 || mode_capacity == 0 {
            return INVALID_PARAMETER;
        }
        let mode_count = query.mode_count();
        if mode_capacity < mode_count {
            return INSUFFICIENT_BUFFER;
        }
        let (width, height) = extent();
        unsafe {
            path_buffer
                .cast::<[u32; 18]>()
                .write_unaligned(query.path());
            let mode_buffer = mode_buffer.cast::<[u32; 16]>();
            for (index, mode) in query
                .modes(width, height)
                .into_iter()
                .take(mode_count as usize)
                .enumerate()
            {
                mode_buffer.add(index).write_unaligned(mode);
            }
            paths.write_unaligned(1);
            modes.write_unaligned(mode_count);
            if query.database {
                topology.write_unaligned(1); // DISPLAYCONFIG_TOPOLOGY_INTERNAL
            }
        }
        0
    }

    pub unsafe extern "win64" fn DisplayConfigGetDeviceInfo(packet: *mut u8) -> i32 {
        if packet.is_null() {
            return INVALID_PARAMETER;
        }
        let words = packet.cast::<u32>();
        let size = unsafe { words.add(1).read_unaligned() };
        if size < 20 {
            return INSUFFICIENT_BUFFER;
        }
        let [kind, _, luid_lo, luid_hi, id] = unsafe { packet.cast::<[u32; 5]>().read_unaligned() };
        let (needed, expected_id) = match kind {
            1 => (84, SOURCE_ID),
            2 => (420, TARGET_ID),
            3 => (80, TARGET_ID),
            4 => (276, id), // Adapter name uses only the LUID.
            6 | 7 | 11 => (24, TARGET_ID),
            9 => (32, TARGET_ID),
            _ => return NOT_SUPPORTED,
        };
        if size < needed {
            return INSUFFICIENT_BUFFER;
        }
        if [luid_lo, luid_hi] != ADAPTER || id != expected_id {
            return INVALID_PARAMETER;
        }
        let write = |offset: usize, value| unsafe { words.add(offset).write_unaligned(value) };
        let wide = |offset: usize, value: &str| {
            for (index, unit) in value.encode_utf16().enumerate() {
                unsafe {
                    packet
                        .add(offset)
                        .cast::<u16>()
                        .add(index)
                        .write_unaligned(unit)
                };
            }
        };
        unsafe { packet.add(20).write_bytes(0, (needed - 20) as usize) };
        match kind {
            1 => wide(20, PRIMARY_DISPLAY_NAME),
            2 => {
                write(6, OUTPUT_OTHER);
                wide(36, TARGET_NAME);
                wide(164, TARGET_DEVICE_PATH);
            }
            3 => {
                let (width, height) = extent();
                write(5, width);
                write(6, height);
                unsafe {
                    packet
                        .add(32)
                        .cast::<[u32; 12]>()
                        .write_unaligned(signal(width, height, false))
                };
            }
            4 => wide(20, ADAPTER_DEVICE_PATH),
            6 => write(5, OUTPUT_OTHER),
            9 => write(7, 8),     // SDR RGB, 8 bits per channel.
            11 => write(5, 1000), // 80 nits.
            _ => {}
        }
        0
    }

    #[cfg(test)]
    #[test]
    fn display_config_round_trips_mode_indices_and_device_names() {
        use std::ptr::null_mut;
        unsafe {
            let mut paths = 0;
            let mut modes = 0;
            let flags = ACTIVE_PATHS | VIRTUAL_MODE_AWARE | VIRTUAL_REFRESH_AWARE;
            assert_eq!(
                GetDisplayConfigBufferSizes(flags, &mut paths, &mut modes),
                0
            );
            assert_eq!((paths, modes), (1, 3));
            let mut path = [0u32; 18];
            let mut mode = [[0u32; 16]; 3];
            let mut topology = 0;
            assert_eq!(
                QueryDisplayConfig(
                    flags,
                    &mut paths,
                    path.as_mut_ptr().cast(),
                    &mut modes,
                    mode.as_mut_ptr().cast(),
                    &mut topology
                ),
                INVALID_PARAMETER
            );
            let mut short = 2;
            assert_eq!(
                QueryDisplayConfig(
                    flags,
                    &mut paths,
                    path.as_mut_ptr().cast(),
                    &mut short,
                    mode.as_mut_ptr().cast(),
                    null_mut()
                ),
                INSUFFICIENT_BUFFER
            );
            assert_eq!(path, [0; 18]);
            assert_eq!(
                QueryDisplayConfig(
                    flags,
                    &mut paths,
                    path.as_mut_ptr().cast(),
                    &mut modes,
                    mode.as_mut_ptr().cast(),
                    null_mut()
                ),
                0
            );
            assert_eq!(path[17], PATH_ACTIVE | PATH_SUPPORT_VIRTUAL_MODE);
            let source = &mode[(path[3] >> 16) as usize];
            let target = &mode[(path[8] >> 16) as usize];
            let desktop = &mode[(path[8] & 0xffff) as usize];
            let (width, height) = extent();
            assert_eq!(
                source[..7],
                [1, path[2], path[0], path[1], width, height, 4]
            );
            assert_eq!(target[..4], [2, path[7], path[5], path[6]]);
            assert_eq!(target[10..14], [width, height, width, height]);
            assert_eq!(desktop[..6], [3, path[7], path[5], path[6], width, height]);

            let mut name = [0u32; 21];
            name[..5].copy_from_slice(&[1, 84, path[0], path[1], path[2]]);
            assert_eq!(DisplayConfigGetDeviceInfo(name.as_mut_ptr().cast()), 0);
            let ptr = name.as_ptr().add(5).cast::<u16>();
            assert_eq!(
                mead_rt::wide_to_string(ptr).as_deref(),
                Some(PRIMARY_DISPLAY_NAME)
            );

            let mut preferred = [0u32; 20];
            preferred[..5].copy_from_slice(&[3, 79, path[5], path[6], path[7]]);
            assert_eq!(
                DisplayConfigGetDeviceInfo(preferred.as_mut_ptr().cast()),
                INSUFFICIENT_BUFFER
            );
            preferred[1] = 80;
            assert_eq!(DisplayConfigGetDeviceInfo(preferred.as_mut_ptr().cast()), 0);
            assert_eq!(preferred[5..7], [width, height]);
            assert_eq!(preferred[8..], target[4..]);

            assert_eq!(
                QueryDisplayConfig(
                    DATABASE_CURRENT,
                    &mut paths,
                    path.as_mut_ptr().cast(),
                    &mut modes,
                    mode.as_mut_ptr().cast(),
                    &mut topology
                ),
                0
            );
            assert_eq!(topology, 1);
            assert_eq!(modes, 2);
            assert_eq!(mode[1][12..14], [0, 0]);
        }
    }
}
