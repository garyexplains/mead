//! Host operating-system backends.
//!
//! Guest Win32 calls are implemented by `mead-winapi`; this crate contains
//! only host services used to run and render the guest.

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "linux")]
pub mod linux_x11;

#[cfg(target_os = "linux")]
pub mod linux_canvas;

#[cfg(target_os = "linux")]
pub mod linux_dialogs;
