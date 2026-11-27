//! WinHTTP current-user proxy configuration for Linux guests.
use mead_rt as rt;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

const SETTINGS: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const CONNECTIONS: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";
const MACHINE_CONNECTIONS: &str =
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";

#[repr(C)]
#[derive(Default)]
pub(crate) struct ProxyConfig {
    auto_detect: i32,
    auto_config: usize,
    proxy: usize,
    bypass: usize,
}

#[derive(Default, Debug, PartialEq, Eq)]
struct Settings {
    auto_detect: bool,
    auto_config: Option<String>,
    proxy: Option<String>,
    bypass: Option<String>,
}

fn take_word(data: &mut &[u8]) -> Option<u32> {
    let (word, rest) = data.split_first_chunk()?;
    *data = rest;
    Some(u32::from_le_bytes(*word))
}

fn take_text(data: &mut &[u8]) -> Option<Option<String>> {
    let length = take_word(data)? as usize;
    let (text, rest) = data.split_at_checked(length)?;
    *data = rest;
    let text = text.split(|&byte| byte == 0).next()?;
    // The connection blob stores Windows ANSI strings.
    let text = text.iter().copied().map(char::from).collect::<String>();
    Some((!text.is_empty()).then_some(text))
}

fn connection_settings(mut bytes: &[u8]) -> Option<Settings> {
    if take_word(&mut bytes)? != 0x46 {
        return None;
    }
    take_word(&mut bytes)?; // Settings revision.
    let flags = take_word(&mut bytes)?;
    let proxy = take_text(&mut bytes)?;
    let bypass = take_text(&mut bytes)?;
    let auto_config = take_text(&mut bytes)?;
    Some(Settings {
        auto_detect: flags & 8 != 0,
        auto_config: auto_config.filter(|_| flags & 4 != 0),
        proxy: proxy.filter(|_| flags & 2 != 0),
        bypass: bypass.filter(|_| flags & 2 != 0),
    })
}

fn machine_connection_settings(mut bytes: &[u8]) -> Option<Settings> {
    if take_word(&mut bytes)? != 0x18 || take_word(&mut bytes)? != 0 {
        return None;
    }
    let flags = take_word(&mut bytes)?;
    let proxy = take_text(&mut bytes)?.filter(|_| flags & 2 != 0);
    let bypass = take_text(&mut bytes)?.filter(|_| proxy.is_some());
    Some(Settings {
        proxy,
        bypass,
        ..Settings::default()
    })
}

#[repr(C)]
pub(crate) struct ProxyInfo {
    access_type: u32,
    proxy: usize,
    bypass: usize,
}

struct Session {
    _agent: Option<String>,
    _access_type: u32,
    _proxy: Option<String>,
    _bypass: Option<String>,
    _flags: u32,
}

static SESSIONS: LazyLock<Mutex<HashMap<usize, Session>>> = LazyLock::new(Default::default);
static NEXT_SESSION: AtomicUsize = AtomicUsize::new(0x6d00_0000);

unsafe fn session_string(text: *const u16) -> Option<String> {
    if text.is_null() {
        return None;
    }
    let mut length = 0;
    while unsafe { text.add(length).read_unaligned() } != 0 {
        length += 1;
    }
    let units: Vec<_> = (0..length)
        .map(|index| unsafe { text.add(index).read_unaligned() })
        .collect();
    Some(String::from_utf16_lossy(&units))
}

pub unsafe extern "win64" fn WinHttpOpen(
    agent: *const u16,
    access_type: u32,
    proxy: *const u16,
    bypass: *const u16,
    flags: u32,
) -> usize {
    const NAMED_PROXY: u32 = 3;
    if !matches!(access_type, 0 | 1 | 3 | 4) || (access_type == NAMED_PROXY && proxy.is_null()) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let handle = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
    if handle >= 0x6e00_0000 {
        rt::set_guest_last_error(8);
        return 0;
    }
    let session = unsafe {
        Session {
            _agent: session_string(agent),
            _access_type: access_type,
            _proxy: (access_type == NAMED_PROXY)
                .then(|| session_string(proxy))
                .flatten(),
            _bypass: (access_type == NAMED_PROXY)
                .then(|| session_string(bypass))
                .flatten(),
            _flags: flags,
        }
    };
    SESSIONS.lock().unwrap().insert(handle, session);
    handle
}

pub extern "win64" fn WinHttpCloseHandle(handle: usize) -> i32 {
    if SESSIONS.lock().unwrap().remove(&handle).is_some() {
        return 1;
    }
    rt::set_guest_last_error(6);
    0
}

#[repr(C)]
pub(crate) struct AutoProxyOptions {
    flags: u32,
    detect_flags: u32,
    config_url: *const u16,
    reserved_pointer: *const u8,
    reserved: u32,
    auto_logon: i32,
}

pub unsafe extern "win64" fn WinHttpGetProxyForUrl(
    session: usize,
    url: *const u16,
    options: *const AutoProxyOptions,
    output: *mut ProxyInfo,
) -> i32 {
    const AUTO_DETECT: u32 = 1;
    const CONFIG_URL: u32 = 2;
    const ALLOW_STATIC: u32 = 0x200;
    if !SESSIONS.lock().unwrap().contains_key(&session) {
        rt::set_guest_last_error(6);
        return 0;
    }
    if options.is_null() || url.is_null() || output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let options = unsafe { options.read_unaligned() };
    let detect = options.flags & AUTO_DETECT != 0;
    let use_script = options.flags & CONFIG_URL != 0;
    if !(detect || use_script)
        || (detect && options.detect_flags & 3 == 0)
        || (use_script && options.config_url.is_null())
        || !options.reserved_pointer.is_null()
        || options.reserved != 0
    {
        rt::set_guest_last_error(87);
        return 0;
    }
    if options.flags & ALLOW_STATIC != 0 {
        return unsafe { WinHttpGetDefaultProxyConfiguration(output) };
    }
    // PAC execution and WPAD discovery are unavailable in the Linux backend.
    rt::set_guest_last_error(if use_script { 12167 } else { 12180 });
    0
}

pub unsafe extern "win64" fn WinHttpGetDefaultProxyConfiguration(out: *mut ProxyInfo) -> i32 {
    if out.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let settings = crate::advapi32::registry_values(MACHINE_CONNECTIONS, &["WinHttpSettings"])
        .ok()
        .and_then(|mut values| values.pop().flatten())
        .and_then(|(kind, bytes)| {
            if kind == 3 {
                machine_connection_settings(&bytes)
            } else {
                None
            }
        })
        .unwrap_or_else(|| environment_settings(crate::storage::lookup_guest_env));
    let (Ok(proxy), bypass) = (allocate(settings.proxy), settings.bypass) else {
        rt::set_guest_last_error(8);
        return 0;
    };
    let Ok(bypass) = allocate(bypass) else {
        if proxy != 0 {
            crate::kernel32::GlobalFree(proxy);
        }
        rt::set_guest_last_error(8);
        return 0;
    };
    unsafe {
        out.write_unaligned(ProxyInfo {
            access_type: if proxy == 0 { 1 } else { 3 },
            proxy,
            bypass,
        })
    };
    1
}

fn registry_settings() -> Result<Option<Settings>, u32> {
    use crate::advapi32::registry_values;
    let mut connections = registry_values(CONNECTIONS, &["DefaultConnectionSettings"])
        .map_err(|error| error as u32)?;
    if let Some((3, bytes)) = connections.pop().flatten() {
        if let Some(settings) = connection_settings(&bytes) {
            return Ok(Some(settings));
        }
    }
    let values = registry_values(
        SETTINGS,
        &[
            "ProxyEnable",
            "ProxyServer",
            "ProxyOverride",
            "AutoConfigURL",
            "AutoDetect",
        ],
    )
    .map_err(|error| error as u32)?;
    let dword = |index: usize| {
        let (kind, bytes) = values[index].as_ref()?;
        (*kind == 4).then(|| u32::from_le_bytes(bytes.as_slice().try_into().unwrap_or([0; 4])))
    };
    let string = |index: usize| {
        let (kind, bytes) = values[index].as_ref()?;
        if !matches!(kind, 1 | 2) {
            return None;
        }
        let units: Vec<_> = bytes
            .chunks_exact(2)
            .map(|word| u16::from_le_bytes([word[0], word[1]]))
            .take_while(|&unit| unit != 0)
            .collect();
        (!units.is_empty()).then(|| String::from_utf16_lossy(&units))
    };
    let enabled = dword(0);
    let detect = dword(4);
    let auto_config = string(3);
    if enabled.is_none() && detect.is_none() && auto_config.is_none() {
        return Ok(None);
    }
    let manual = enabled.is_some_and(|value| value != 0);
    Ok(Some(Settings {
        auto_detect: detect.is_some_and(|value| value != 0),
        auto_config,
        proxy: manual.then(|| string(1)).flatten(),
        bypass: manual.then(|| string(2)).flatten(),
    }))
}

fn proxy_endpoint(value: &str) -> Option<String> {
    let (scheme, endpoint) = value
        .trim()
        .split_once("://")
        .unwrap_or(("http", value.trim()));
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "socks4" | "socks5") {
        return None;
    }
    let endpoint = endpoint.trim_end_matches('/');
    if endpoint.is_empty()
        || endpoint.contains(['/', ';', '@', '=', '\\', '?', '#'])
        || endpoint
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }
    Some(if scheme == "http" {
        endpoint.into()
    } else {
        format!("{scheme}://{endpoint}")
    })
}

fn environment_settings(get: impl Fn(&str) -> Option<String>) -> Settings {
    let endpoint = |name| get(name).as_deref().and_then(proxy_endpoint);
    let fallback = endpoint("ALL_PROXY");
    let http = endpoint("HTTP_PROXY").or_else(|| fallback.clone());
    let https = endpoint("HTTPS_PROXY").or(fallback);
    let mut rules = Vec::new();
    if let Some(http) = http {
        rules.push(format!("http={http}"));
    }
    if let Some(https) = https {
        rules.push(format!("https={https}"));
    }
    let bypass = (!rules.is_empty())
        .then(|| get("NO_PROXY"))
        .flatten()
        .and_then(|value| {
            let hosts = value
                .split(',')
                .map(str::trim)
                .filter(|host| !host.is_empty() && !host.contains([';', '\r', '\n', '\0']))
                .collect::<Vec<_>>()
                .join(";");
            (!hosts.is_empty()).then_some(hosts)
        });
    Settings {
        proxy: (!rules.is_empty()).then(|| rules.join(";")),
        bypass,
        ..Settings::default()
    }
}

fn allocate(value: Option<String>) -> Result<usize, ()> {
    let Some(value) = value else { return Ok(0) };
    let units: Vec<_> = value.encode_utf16().chain([0]).collect();
    let address = crate::kernel32::GlobalAlloc(0, units.len() * 2);
    if address == 0 {
        return Err(());
    }
    unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), address as *mut u16, units.len()) };
    Ok(address)
}

pub unsafe extern "win64" fn WinHttpGetIEProxyConfigForCurrentUser(out: *mut ProxyConfig) -> i32 {
    if out.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    unsafe { out.write_unaligned(ProxyConfig::default()) };
    let settings = match registry_settings() {
        Ok(Some(settings)) => settings,
        Ok(None) => environment_settings(crate::storage::lookup_guest_env),
        Err(error) => {
            rt::set_guest_last_error(error);
            return 0;
        }
    };
    let mut allocated = [0; 3];
    for (address, value) in
        allocated
            .iter_mut()
            .zip([settings.auto_config, settings.proxy, settings.bypass])
    {
        match allocate(value) {
            Ok(value) => *address = value,
            Err(()) => {
                for pointer in allocated.into_iter().filter(|&value| value != 0) {
                    crate::kernel32::GlobalFree(pointer);
                }
                rt::set_guest_last_error(8);
                return 0;
            }
        }
    }
    let [auto_config, proxy, bypass] = allocated;
    unsafe {
        out.write_unaligned(ProxyConfig {
            auto_detect: i32::from(settings.auto_detect),
            auto_config,
            proxy,
            bypass,
        })
    };
    rt::set_guest_last_error(0);
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_session_reports_missing_discovery_and_invalidates_closed_handles() {
        use std::ptr::{null, null_mut};
        let session = unsafe { WinHttpOpen(null(), 1, null(), null(), 0) };
        assert_ne!(session, 0);
        let url: Vec<_> = "https://example.org".encode_utf16().chain([0]).collect();
        let options = AutoProxyOptions {
            flags: 1,
            detect_flags: 2,
            config_url: null(),
            reserved_pointer: null(),
            reserved: 0,
            auto_logon: 0,
        };
        let mut output = std::mem::MaybeUninit::uninit();
        let result = unsafe {
            WinHttpGetProxyForUrl(session, url.as_ptr(), &options, output.as_mut_ptr())
        };
        assert_eq!(result, 0);
        assert_eq!(rt::guest_last_error(), 12180);
        assert_eq!(WinHttpCloseHandle(session), 1);
        assert_eq!(unsafe { WinHttpGetProxyForUrl(session, null(), null(), null_mut()) }, 0);
        assert_eq!(rt::guest_last_error(), 6);
    }

    #[test]
    fn connection_flags_gate_manual_proxy_and_pac() {
        let mut data = [0x46u32, 1, 0x0e]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        for value in ["proxy:8080", "<local>", "https://example.org/proxy.pac"] {
            data.extend_from_slice(&(value.len() as u32).to_le_bytes());
            data.extend_from_slice(value.as_bytes());
        }
        let settings = connection_settings(&data).unwrap();
        assert!(settings.auto_detect);
        assert_eq!(settings.proxy.as_deref(), Some("proxy:8080"));
        assert_eq!(settings.bypass.as_deref(), Some("<local>"));
        assert_eq!(
            settings.auto_config.as_deref(),
            Some("https://example.org/proxy.pac")
        );
        assert!(connection_settings(&data[..data.len() - 1]).is_none());
    }

    #[test]
    fn environment_proxy_preserves_transport_and_bypass() {
        let settings = environment_settings(|name| match name {
            "HTTP_PROXY" => Some("http://127.0.0.1:8080/".into()),
            "HTTPS_PROXY" => Some("https://proxy.example:443".into()),
            "NO_PROXY" => Some("localhost, .example.org".into()),
            _ => None,
        });
        assert_eq!(
            settings.proxy.as_deref(),
            Some("http=127.0.0.1:8080;https=https://proxy.example:443")
        );
        assert_eq!(settings.bypass.as_deref(), Some("localhost;.example.org"));
        assert!(!settings.auto_detect);
    }
}
