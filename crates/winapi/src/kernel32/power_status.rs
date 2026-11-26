#[cfg(target_os = "linux")]
use std::{fs, path::Path};

#[repr(C)]
pub struct PowerStatus {
    ac: u8,
    battery: u8,
    percent: u8,
    saver: u8,
    remaining: u32,
    full: u32,
}

pub unsafe extern "win64" fn GetSystemPowerStatus(out: *mut PowerStatus) -> i32 {
    if out.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "GetSystemPowerStatus"]
            fn host_status(out: *mut PowerStatus) -> i32;
        }
        let result = unsafe { host_status(out) };
        if result == 0 {
            mead_rt::set_guest_last_error(
                std::io::Error::last_os_error().raw_os_error().unwrap_or(1) as u32,
            );
        }
        result
    }
    #[cfg(target_os = "linux")]
    {
        unsafe { out.write_unaligned(read_status(Path::new("/sys/class/power_supply")).0) };
        1
    }
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct BatteryState {
    ac: u8,
    present: u8,
    charging: u8,
    discharging: u8,
    reserved: [u8; 4],
    maximum: u32,
    remaining: u32,
    rate: i32,
    estimated: u32,
    alerts: [u32; 2],
}

#[cfg(target_os = "linux")]
mod execution {
    use std::{cell::Cell, sync::Mutex};

    const CONTINUOUS: u32 = 0x8000_0000;
    const AWAY_MODE: u32 = 0x40;
    const REQUIREMENTS: [u32; 3] = [1, 2, AWAY_MODE];
    static REQUESTS: Mutex<[usize; 3]> = Mutex::new([0; 3]);

    struct ThreadState(Cell<u32>);

    impl ThreadState {
        fn replace(&self, next: u32) -> u32 {
            let previous = self.0.replace(next);
            if (previous ^ next) & !CONTINUOUS != 0 {
                let mut counts = REQUESTS.lock().unwrap();
                for (&flag, count) in REQUIREMENTS.iter().zip(counts.iter_mut()) {
                    *count += usize::from(next & flag != 0);
                    *count -= usize::from(previous & flag != 0);
                }
            }
            previous
        }
    }

    impl Drop for ThreadState {
        fn drop(&mut self) {
            self.replace(CONTINUOUS);
        }
    }

    thread_local! {
        static THREAD_STATE: ThreadState = const { ThreadState(Cell::new(CONTINUOUS)) };
    }

    pub(super) fn system_state() -> u32 {
        let counts = REQUESTS.lock().unwrap();
        REQUIREMENTS
            .iter()
            .zip(counts.iter())
            .fold(
                0,
                |state, (&flag, &count)| {
                    if count == 0 { state } else { state | flag }
                },
            )
    }

    pub extern "win64" fn SetThreadExecutionState(flags: u32) -> u32 {
        const VALID: u32 = CONTINUOUS | 1 | 2 | AWAY_MODE;
        if flags == 0 || flags & !VALID != 0 || (flags & AWAY_MODE != 0 && flags & CONTINUOUS == 0)
        {
            mead_rt::set_guest_last_error(87);
            return 0;
        }
        THREAD_STATE.with(|state| {
            if flags & CONTINUOUS != 0 {
                state.replace(flags)
            } else {
                state.0.get()
            }
        })
    }
}

#[cfg(target_os = "linux")]
pub use execution::SetThreadExecutionState;

#[cfg(target_os = "linux")]
pub fn x86_processor_count() -> u32 {
    static COUNT: std::sync::LazyLock<u32> = std::sync::LazyLock::new(|| {
        let limit =
            std::thread::available_parallelism().map_or(1, |count| count.get().min(32)) as u32;
        super::affinity::processor_count(limit)
    });
    *COUNT
}

#[cfg(target_os = "linux")]
pub(super) const WIN64_PROCESSOR_COUNT: u32 = 4;

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CallNtPowerInformation32(
    level: u32,
    input: *const u8,
    input_size: u32,
    output: *mut u8,
    output_size: u32,
) -> i32 {
    unsafe {
        power_information(
            level,
            input,
            input_size,
            output,
            output_size,
            x86_processor_count(),
        )
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CallNtPowerInformation(
    level: u32,
    input: *const u8,
    input_size: u32,
    output: *mut u8,
    output_size: u32,
) -> i32 {
    unsafe {
        power_information(
            level,
            input,
            input_size,
            output,
            output_size,
            super::affinity::processor_count(WIN64_PROCESSOR_COUNT),
        )
    }
}

#[cfg(target_os = "linux")]
unsafe fn power_information(
    level: u32,
    input: *const u8,
    input_size: u32,
    output: *mut u8,
    output_size: u32,
    processor_count: u32,
) -> i32 {
    const SYSTEM_BATTERY_STATE: u32 = 5;
    const PROCESSOR_INFORMATION: u32 = 11;
    const SYSTEM_EXECUTION_STATE: u32 = 16;
    let required_size = match level {
        SYSTEM_BATTERY_STATE => std::mem::size_of::<BatteryState>(),
        SYSTEM_EXECUTION_STATE => std::mem::size_of::<u32>(),
        PROCESSOR_INFORMATION => std::mem::size_of::<[u32; 6]>() * processor_count as usize,
        _ => return 0xc000_0002u32 as i32, // STATUS_NOT_IMPLEMENTED
    };
    if !input.is_null() || input_size != 0 || output.is_null() {
        return 0xc000_000du32 as i32; // STATUS_INVALID_PARAMETER
    }
    if (output_size as usize) < required_size {
        return 0xc000_0023u32 as i32; // STATUS_BUFFER_TOO_SMALL
    }
    if level == SYSTEM_BATTERY_STATE {
        let (_, battery) = read_status(Path::new("/sys/class/power_supply"));
        unsafe { output.cast::<BatteryState>().write_unaligned(battery) };
    } else if level == SYSTEM_EXECUTION_STATE {
        unsafe {
            output
                .cast::<u32>()
                .write_unaligned(execution::system_state())
        };
    } else {
        let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let frequencies = cpu_frequencies(
            Path::new("/sys/devices/system/cpu"),
            &cpuinfo,
            processor_count,
        );
        for (index, info) in frequencies.enumerate() {
            unsafe { output.cast::<[u32; 6]>().add(index).write_unaligned(info) };
        }
    }
    0
}

#[cfg(target_os = "linux")]
fn cpu_frequencies<'a>(
    root: &'a Path,
    cpuinfo: &'a str,
    count: u32,
) -> impl Iterator<Item = [u32; 6]> + 'a {
    let mut host_cpus = cpuinfo.split("\n\n").filter_map(|record| {
        let mut cpu = None;
        let mut mhz = None;
        for (key, value) in record.lines().filter_map(|line| line.split_once(':')) {
            match key.trim() {
                "processor" => cpu = value.trim().parse::<u32>().ok(),
                "cpu MHz" => {
                    mhz = value
                        .trim()
                        .parse::<f64>()
                        .ok()
                        .filter(|value| value.is_finite() && *value > 0.)
                        .map(|value| value as u32)
                }
                _ => {}
            }
        }
        Some((cpu?, mhz))
    });
    (0..count).map(move |guest| {
        let (host, fallback) = host_cpus.next().unwrap_or((guest, None));
        let policy = root.join(format!("cpu{host}/cpufreq"));
        let mhz = |name| {
            fs::read_to_string(policy.join(name))
                .ok()?
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|&value| value >= 1000)
                .map(|khz| khz / 1000)
        };
        let current = mhz("scaling_cur_freq")
            .or_else(|| mhz("cpuinfo_cur_freq"))
            .or(fallback);
        let maximum = mhz("cpuinfo_max_freq")
            .or_else(|| mhz("scaling_max_freq"))
            .or(current);
        let limit = mhz("scaling_max_freq").or(maximum);
        [
            guest,
            maximum.unwrap_or(0),
            current.unwrap_or(0),
            limit.unwrap_or(0),
            0,
            0,
        ]
    })
}

#[cfg(target_os = "linux")]
fn read_status(root: &Path) -> (PowerStatus, BatteryState) {
    let mut status = PowerStatus {
        ac: 255,
        battery: 255,
        percent: 255,
        saver: 0,
        remaining: u32::MAX,
        full: u32::MAX,
    };
    let mut battery = BatteryState {
        ac: 1,
        present: 0,
        charging: 0,
        discharging: 0,
        reserved: [0; 4],
        maximum: 0,
        remaining: 0,
        rate: 0,
        estimated: u32::MAX,
        alerts: [0; 2],
    };
    let Ok(entries) = fs::read_dir(root) else {
        return (status, battery);
    };
    let mut batteries = 0;
    let mut sum = 0u64;
    let mut known = 0u64;
    let mut times = None;
    let mut total_energy = Some(0u64);
    let mut total_full = Some(0u64);
    let mut total_power = Some(0i64);
    for entry in entries.flatten() {
        let path = entry.path();
        let read = |name: &str| fs::read_to_string(path.join(name)).ok();
        let number = |name| read(name).and_then(|value| value.trim().parse::<u64>().ok());
        if read("scope").is_some_and(|scope| scope.trim() == "Device") {
            continue;
        }
        match read("type").as_deref().map(str::trim) {
            Some("Battery") if number("present") != Some(0) => {
                batteries += 1;
                if let Some(capacity) = number("capacity").filter(|&capacity| capacity <= 100) {
                    sum += capacity;
                    known += 1;
                }
                let condition = read("status");
                let condition = condition.as_deref().map(str::trim);
                let charging = condition == Some("Charging");
                let discharging = condition == Some("Discharging");
                battery.charging |= u8::from(charging);
                battery.discharging |= u8::from(discharging);

                // Convert charge/current (µAh/µA) and voltage (µV) to µWh/µW.
                let from_charge = |name| {
                    number(name)?
                        .checked_mul(number("voltage_now")?)
                        .map(|value| value / 1_000_000)
                };
                let energy = number("energy_now").or_else(|| from_charge("charge_now"));
                let full = number("energy_full").or_else(|| from_charge("charge_full"));
                let power = number("power_now").or_else(|| from_charge("current_now"));
                let signed_power = if charging || discharging {
                    power
                        .and_then(|value| i64::try_from(value).ok())
                        .map(|value| if discharging { -value } else { value })
                } else {
                    Some(0)
                };
                total_energy = total_energy.zip(energy).and_then(|(a, b)| a.checked_add(b));
                total_full = total_full.zip(full).and_then(|(a, b)| a.checked_add(b));
                total_power = total_power
                    .zip(signed_power)
                    .and_then(|(a, b)| a.checked_add(b));
                if discharging {
                    let power = power.filter(|&power| power != 0);
                    let seconds = |energy: Option<u64>| {
                        u32::try_from(energy?.checked_mul(3600)? / power?).ok()
                    };
                    let remaining = number("time_to_empty_now")
                        .and_then(|time| u32::try_from(time).ok())
                        .or_else(|| seconds(energy));
                    times = Some((remaining, seconds(full)));
                }
            }
            Some("Mains" | "USB" | "USB_C" | "USB_PD" | "Wireless") => {
                if let Some(online @ 0..=1) = number("online") {
                    status.ac = if status.ac == 1 || online == 1 { 1 } else { 0 };
                }
            }
            _ => {}
        }
    }
    if batteries == 0 {
        status.battery = 128;
    } else if known != 0 {
        status.percent = (sum / known) as u8;
        let charge = match status.percent {
            0..=4 => 4,
            5..=32 => 2,
            67..=100 => 1,
            _ => 0,
        };
        status.battery = charge | if battery.charging != 0 { 8 } else { 0 };
    } else if battery.charging != 0 {
        status.battery = 8;
    }
    if batteries == 1 && status.ac != 1 {
        if let Some((remaining, full)) = times {
            status.remaining = remaining.unwrap_or(u32::MAX);
            status.full = full.unwrap_or(u32::MAX);
        }
    }
    battery.ac = u8::from(status.ac == 1 || (status.ac == 255 && battery.discharging == 0));
    battery.present = u8::from(batteries != 0);
    let milliwatt_hours = |value: Option<u64>| {
        value
            .and_then(|value| u32::try_from(value / 1000).ok())
            .unwrap_or(0)
    };
    battery.maximum = milliwatt_hours(total_full);
    battery.remaining = milliwatt_hours(total_energy);
    battery.rate = total_power
        .and_then(|value| i32::try_from(value / 1000).ok())
        .unwrap_or(0);
    if battery.ac == 0 && battery.discharging != 0 {
        battery.estimated = if batteries == 1 {
            status.remaining
        } else {
            total_energy
                .zip(total_power.filter(|&power| power < 0))
                .and_then(|(energy, power)| Some(energy.checked_mul(3600)? / power.unsigned_abs()))
                .and_then(|time| u32::try_from(time).ok())
                .unwrap_or(u32::MAX)
        };
    }
    (status, battery)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn execution_state_aggregates_threads_and_cleans_up_on_exit() {
        const CONTINUOUS: u32 = 0x8000_0000;
        let query = || {
            let mut value = u32::MAX;
            let status = unsafe {
                CallNtPowerInformation(
                    16,
                    std::ptr::null(),
                    0,
                    std::ptr::from_mut(&mut value).cast(),
                    4,
                )
            };
            assert_eq!(status, 0);
            value
        };
        assert_eq!(SetThreadExecutionState(CONTINUOUS | 1), CONTINUOUS);
        assert_eq!(SetThreadExecutionState(2), CONTINUOUS | 1);
        assert_eq!(SetThreadExecutionState(0x40), 0);
        assert_eq!(query(), 1);
        std::thread::spawn(move || {
            assert_eq!(SetThreadExecutionState(CONTINUOUS | 2), CONTINUOUS);
            assert_eq!(query(), 3);
        })
        .join()
        .unwrap();
        assert_eq!(query(), 1);
        assert_eq!(SetThreadExecutionState(CONTINUOUS), CONTINUOUS | 1);
        assert_eq!(query(), 0);
    }

    #[test]
    fn processor_power_information_uses_sysfs_and_proc_frequencies() {
        let root = std::env::temp_dir().join(format!("mead-cpu-power-{}", std::process::id()));
        let policy = root.join("cpu4/cpufreq");
        fs::create_dir_all(&policy).unwrap();
        for (name, value) in [
            ("cpuinfo_max_freq", "4800000"),
            ("scaling_max_freq", "4200000"),
            ("scaling_cur_freq", "3200500"),
        ] {
            fs::write(policy.join(name), value).unwrap();
        }
        let cpuinfo = "processor : 4\ncpu MHz : 3000\n\nprocessor : 7\ncpu MHz : 2001.25\n";
        let actual: Vec<_> = cpu_frequencies(&root, cpuinfo, 2).collect();
        assert_eq!(
            actual,
            [[0, 4800, 3200, 4200, 0, 0], [1, 2001, 2001, 2001, 0, 0]]
        );
        let mut short = [u32::MAX; 6];
        let result =
            unsafe { power_information(11, std::ptr::null(), 0, short.as_mut_ptr().cast(), 24, 2) };
        assert_eq!(result, 0xc000_0023u32 as i32);
        assert_eq!(short, [u32::MAX; 6]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn system_power_status_reads_ac_and_battery_data() {
        let root = std::env::temp_dir().join(format!("mead-power-status-{}", std::process::id()));
        let ac = root.join("AC");
        let bat = root.join("BAT0");
        fs::create_dir_all(&ac).unwrap();
        fs::write(ac.join("type"), "Mains\n").unwrap();
        fs::write(ac.join("online"), "1\n").unwrap();
        let (status, battery) = read_status(&root);
        assert_eq!((status.ac, status.battery, status.percent), (1, 128, 255));
        assert_eq!((battery.ac, battery.present), (1, 0));
        fs::create_dir(&bat).unwrap();
        for (name, value) in [
            ("type", "Battery"),
            ("capacity", "25"),
            ("status", "Discharging"),
            ("energy_now", "250000"),
            ("energy_full", "1000000"),
            ("power_now", "500000"),
        ] {
            fs::write(bat.join(name), value).unwrap();
        }
        fs::write(ac.join("online"), "0\n").unwrap();
        let (status, battery) = read_status(&root);
        assert_eq!((status.ac, status.battery, status.percent), (0, 2, 25));
        assert_eq!((status.remaining, status.full), (1800, 7200));
        assert_eq!(
            (battery.present, battery.charging, battery.discharging),
            (1, 0, 1)
        );
        assert_eq!(
            (
                battery.maximum,
                battery.remaining,
                battery.rate,
                battery.estimated
            ),
            (1000, 250, -500, 1800)
        );
        fs::remove_dir_all(root).unwrap();
    }
}
