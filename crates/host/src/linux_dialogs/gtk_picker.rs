//! GTK 3 file picker for guests that customize the filename label.

use std::ffi::{CStr, CString, c_char, c_void};
use std::os::{
    fd::AsRawFd,
    unix::{ffi::OsStringExt, net::UnixStream},
};
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::{Arc, OnceLock, mpsc};

use super::DialogCancellation;
use crate::linux_x11::HostLibrary;

type Widget = *mut c_void;

#[repr(C)]
struct List {
    data: Widget,
    next: *mut List,
}

macro_rules! gtk_api {
    ($($name:ident: $signature:ty),+ $(,)?) => {
        #[allow(non_snake_case)]
        struct Gtk { $($name: $signature),+ }
        impl Gtk {
            fn load() -> Option<Self> {
                let library = HostLibrary::load("libgtk-3.so.0")?;
                // The library stays loaded for the lifetime of the process.
                Some(Self {
                    $($name: unsafe {
                        std::mem::transmute::<usize, $signature>(library.symbol(stringify!($name))?)
                    }),+
                })
            }
        }
    }
}

gtk_api! {
    gtk_init_check: unsafe extern "C" fn(Widget, Widget) -> i32,
    gtk_file_chooser_dialog_new: unsafe extern "C" fn(*const c_char, Widget, i32, *const c_char, ...) -> Widget,
    gtk_file_chooser_widget_get_type: unsafe extern "C" fn() -> usize,
    gtk_container_get_type: unsafe extern "C" fn() -> usize,
    gtk_label_get_type: unsafe extern "C" fn() -> usize,
    gtk_box_get_type: unsafe extern "C" fn() -> usize,
    g_type_from_name: unsafe extern "C" fn(*const c_char) -> usize,
    g_type_check_instance_is_a: unsafe extern "C" fn(Widget, usize) -> i32,
    gtk_container_get_children: unsafe extern "C" fn(Widget) -> *mut List,
    g_list_free: unsafe extern "C" fn(*mut List),
    g_slist_free: unsafe extern "C" fn(*mut List),
    g_free: unsafe extern "C" fn(Widget),
    gtk_label_get_mnemonic_widget: unsafe extern "C" fn(Widget) -> Widget,
    gtk_label_set_mnemonic_widget: unsafe extern "C" fn(Widget, Widget),
    gtk_label_set_text: unsafe extern "C" fn(Widget, *const c_char),
    gtk_label_new: unsafe extern "C" fn(*const c_char) -> Widget,
    gtk_widget_get_parent: unsafe extern "C" fn(Widget) -> Widget,
    gtk_box_pack_start: unsafe extern "C" fn(Widget, Widget, i32, i32, u32),
    gtk_box_reorder_child: unsafe extern "C" fn(Widget, Widget, i32),
    g_signal_emit_by_name: unsafe extern "C" fn(Widget, *const c_char, ...),
    gtk_widget_show: unsafe extern "C" fn(Widget),
    gtk_widget_destroy: unsafe extern "C" fn(Widget),
    gtk_window_set_modal: unsafe extern "C" fn(Widget, i32),
    gtk_dialog_run: unsafe extern "C" fn(Widget) -> i32,
    gtk_dialog_response: unsafe extern "C" fn(Widget, i32),
    gtk_dialog_set_default_response: unsafe extern "C" fn(Widget, i32),
    gtk_file_chooser_set_select_multiple: unsafe extern "C" fn(Widget, i32),
    gtk_file_chooser_set_current_folder: unsafe extern "C" fn(Widget, *const c_char) -> i32,
    gtk_file_chooser_set_current_name: unsafe extern "C" fn(Widget, *const c_char),
    gtk_file_chooser_set_filename: unsafe extern "C" fn(Widget, *const c_char) -> i32,
    gtk_file_chooser_get_filenames: unsafe extern "C" fn(Widget) -> *mut List,
    gtk_file_chooser_add_shortcut_folder: unsafe extern "C" fn(Widget, *const c_char, Widget) -> i32,
    gtk_file_filter_new: unsafe extern "C" fn() -> Widget,
    gtk_file_filter_set_name: unsafe extern "C" fn(Widget, *const c_char),
    gtk_file_filter_add_pattern: unsafe extern "C" fn(Widget, *const c_char),
    gtk_file_chooser_add_filter: unsafe extern "C" fn(Widget, Widget),
    g_unix_fd_add: unsafe extern "C" fn(i32, u32, unsafe extern "C" fn(i32, u32, Widget) -> i32, Widget) -> u32,
    g_source_remove: unsafe extern "C" fn(u32) -> i32,
}

pub(super) struct Picker {
    pub save: bool,
    pub directories: bool,
    pub multiple: bool,
    pub title: String,
    pub initial_path: PathBuf,
    pub filters: Vec<(String, String)>,
    pub accept_label: String,
    pub cancel_label: String,
    pub file_name_label: String,
    pub places: Vec<PathBuf>,
}

// The outer option indicates whether the host can show this picker.
type Result = Option<Option<Vec<PathBuf>>>;
struct Request {
    picker: Picker,
    cancelled: Option<Arc<DialogCancellation>>,
    // Closing this end wakes the caller after the reply has been sent.
    _completion: Option<UnixStream>,
    result: mpsc::Sender<Result>,
}

static WORKER: OnceLock<Option<mpsc::Sender<Request>>> = OnceLock::new();

pub(super) fn choose(picker: Picker, closed: Option<Arc<DialogCancellation>>) -> Result {
    if closed.as_deref().is_some_and(DialogCancellation::is_cancelled) {
        return Some(None);
    }
    let worker = WORKER
        .get_or_init(|| {
            let (sender, requests) = mpsc::channel::<Request>();
            std::thread::Builder::new()
                .name("mead-gtk-picker".into())
                .spawn(move || {
                    let gtk = Gtk::load()
                        .filter(|gtk| unsafe { (gtk.gtk_init_check)(null_mut(), null_mut()) != 0 });
                    for request in requests {
                        let result = gtk.as_ref().and_then(|gtk| unsafe { gtk.choose(&request) });
                        let _ = request.result.send(result);
                    }
                })
                .ok()?;
            Some(sender)
        })
        .as_ref()?;
    let (completion, worker_completion) = if closed.is_some() {
        let (reader, writer) = UnixStream::pair().ok()?;
        (Some(reader), Some(writer))
    } else {
        (None, None)
    };
    let (result, reply) = mpsc::channel();
    worker
        .send(Request {
            picker,
            cancelled: closed.clone(),
            _completion: worker_completion,
            result,
        })
        .ok()?;
    if let (Some(closed), Some(completion)) = (&closed, completion) {
        if !closed.wait_for(completion.as_raw_fd()) {
            return Some(None);
        }
    }
    reply.recv().ok()?
}

const ACCEPT: i32 = -3;
const CANCEL: i32 = -6;

struct Close<'a> {
    gtk: &'a Gtk,
    dialog: Widget,
}

unsafe extern "C" fn check_close(_fd: i32, _condition: u32, data: Widget) -> i32 {
    let close = unsafe { &*data.cast::<Close<'_>>() };
    unsafe { (close.gtk.gtk_dialog_response)(close.dialog, CANCEL) };
    1
}

fn cstring(value: &str) -> CString {
    // The guest string decoder already stops at NUL.
    CString::new(value).unwrap_or_default()
}

impl Gtk {
    unsafe fn choose(&self, request: &Request) -> Result {
        if request.cancelled.as_deref().is_some_and(DialogCancellation::is_cancelled) {
            return Some(None);
        }
        let dialog = unsafe { self.open(&request.picker) }?;

        let mut close = Close {
            gtk: self,
            dialog,
        };
        let source = request.cancelled.as_ref().map(|cancelled| unsafe {
            (self.g_unix_fd_add)(
                cancelled.fd.as_raw_fd(),
                libc::POLLIN as u32,
                check_close,
                (&mut close as *mut Close<'_>).cast(),
            )
        });
        let response = unsafe { (self.gtk_dialog_run)(dialog) };
        let paths = (response == ACCEPT).then(|| unsafe { self.paths(dialog) });
        unsafe {
            if let Some(source) = source {
                (self.g_source_remove)(source);
            }
            (self.gtk_widget_destroy)(dialog);
        }
        Some(paths)
    }

    unsafe fn open(&self, picker: &Picker) -> Option<Widget> {
        let title = cstring(&picker.title);
        let accept = if picker.accept_label.is_empty() {
            if picker.save { c"_Save" } else { c"_Open" }
        } else {
            &cstring(&picker.accept_label)
        };
        let cancel = if picker.cancel_label.is_empty() {
            c"_Cancel"
        } else {
            &cstring(&picker.cancel_label)
        };
        let action = if picker.directories {
            2
        } else {
            i32::from(picker.save)
        };
        let dialog = unsafe {
            (self.gtk_file_chooser_dialog_new)(
                title.as_ptr(),
                null_mut(),
                action,
                cancel.as_ptr(),
                CANCEL,
                accept.as_ptr(),
                ACCEPT,
                std::ptr::null::<c_char>(),
            )
        };
        if dialog.is_null() {
            return None;
        }
        unsafe {
            (self.gtk_window_set_modal)(dialog, 1);
            (self.gtk_dialog_set_default_response)(dialog, ACCEPT);
            (self.gtk_file_chooser_set_select_multiple)(
                dialog,
                i32::from(picker.multiple && !picker.save),
            );
            self.configure(dialog, picker);
            (self.gtk_widget_show)(dialog);
            if !self.label_entry(dialog, picker) {
                (self.gtk_widget_destroy)(dialog);
                return None;
            }
        }
        Some(dialog)
    }

    unsafe fn configure(&self, dialog: Widget, picker: &Picker) {
        let initial = &picker.initial_path;
        let set_folder = |path: &std::path::Path| {
            if let Ok(path) = CString::new(path.as_os_str().as_encoded_bytes()) {
                unsafe { (self.gtk_file_chooser_set_current_folder)(dialog, path.as_ptr()) };
            }
        };
        if initial.is_dir() {
            set_folder(initial);
        } else if !initial.as_os_str().is_empty() {
            if let Some(parent) = initial.parent().filter(|path| !path.as_os_str().is_empty()) {
                set_folder(parent);
            }
            if picker.save {
                if let Some(name) = initial.file_name().and_then(|name| name.to_str()) {
                    unsafe {
                        (self.gtk_file_chooser_set_current_name)(dialog, cstring(name).as_ptr())
                    };
                }
            } else if let Ok(file) = CString::new(initial.as_os_str().as_encoded_bytes()) {
                unsafe { (self.gtk_file_chooser_set_filename)(dialog, file.as_ptr()) };
            }
        }
        for (name, patterns) in &picker.filters {
            let filter = unsafe { (self.gtk_file_filter_new)() };
            unsafe { (self.gtk_file_filter_set_name)(filter, cstring(name).as_ptr()) };
            for pattern in patterns.split_whitespace() {
                unsafe { (self.gtk_file_filter_add_pattern)(filter, cstring(pattern).as_ptr()) };
            }
            unsafe { (self.gtk_file_chooser_add_filter)(dialog, filter) };
        }
        for place in &picker.places {
            if let Ok(path) = CString::new(place.as_os_str().as_encoded_bytes()) {
                unsafe {
                    (self.gtk_file_chooser_add_shortcut_folder)(dialog, path.as_ptr(), null_mut())
                };
            }
        }
    }

    unsafe fn label_entry(&self, dialog: Widget, picker: &Picker) -> bool {
        let label = cstring(&picker.file_name_label);
        unsafe {
            let chooser_type = (self.gtk_file_chooser_widget_get_type)();
            let Some(chooser) = self.find(dialog, &|widget| self.is(widget, chooser_type)) else {
                return false;
            };
            if !picker.save {
                let initial_name = picker
                    .initial_path
                    .file_name()
                    .filter(|_| !picker.initial_path.is_dir())
                    .and_then(|name| name.to_str())
                    .unwrap_or("");
                (self.g_signal_emit_by_name)(
                    chooser,
                    c"location-popup".as_ptr(),
                    cstring(initial_name).as_ptr(),
                );
            }
            let entry_type = (self.g_type_from_name)(c"GtkFileChooserEntry".as_ptr());
            let Some(entry) = self.find(dialog, &|widget| self.is(widget, entry_type)) else {
                return false;
            };
            let label_type = (self.gtk_label_get_type)();
            if let Some(existing) = self.find(dialog, &|widget| {
                self.is(widget, label_type) && (self.gtk_label_get_mnemonic_widget)(widget) == entry
            }) {
                (self.gtk_label_set_text)(existing, label.as_ptr());
                (self.gtk_label_set_mnemonic_widget)(existing, entry);
            } else {
                let parent = (self.gtk_widget_get_parent)(entry);
                if !self.is(parent, (self.gtk_box_get_type)()) {
                    return false;
                }
                let widget = (self.gtk_label_new)(label.as_ptr());
                (self.gtk_label_set_mnemonic_widget)(widget, entry);
                (self.gtk_box_pack_start)(parent, widget, 0, 0, 6);
                (self.gtk_box_reorder_child)(parent, widget, 0);
                (self.gtk_widget_show)(widget);
            }
        }
        true
    }

    unsafe fn is(&self, widget: Widget, ty: usize) -> bool {
        !widget.is_null()
            && ty != 0
            && unsafe { (self.g_type_check_instance_is_a)(widget, ty) != 0 }
    }

    unsafe fn find(&self, widget: Widget, predicate: &impl Fn(Widget) -> bool) -> Option<Widget> {
        if predicate(widget) {
            return Some(widget);
        }
        if !unsafe { self.is(widget, (self.gtk_container_get_type)()) } {
            return None;
        }
        let list = unsafe { (self.gtk_container_get_children)(widget) };
        let mut node = list;
        let mut found = None;
        while !node.is_null() && found.is_none() {
            unsafe {
                found = self.find((*node).data, predicate);
                node = (*node).next;
            }
        }
        unsafe { (self.g_list_free)(list) };
        found
    }

    unsafe fn paths(&self, dialog: Widget) -> Vec<PathBuf> {
        let list = unsafe { (self.gtk_file_chooser_get_filenames)(dialog) };
        let mut node = list;
        let mut paths = Vec::new();
        while !node.is_null() {
            unsafe {
                let file = (*node).data;
                let bytes = CStr::from_ptr(file.cast()).to_bytes().to_vec();
                paths.push(std::ffi::OsString::from_vec(bytes).into());
                (self.g_free)(file);
                node = (*node).next;
            }
        }
        unsafe { (self.g_slist_free)(list) };
        paths
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labelled_gtk_picker_binds_custom_label_to_filename_entry() {
        if std::env::var_os("MEAD_TEST_GTK_PICKER").is_none() {
            return;
        }
        let gtk = Gtk::load().expect("GTK 3");
        let library = HostLibrary::load("libgtk-3.so.0").unwrap();
        let label_text: unsafe extern "C" fn(Widget) -> *const c_char =
            unsafe { std::mem::transmute(library.symbol("gtk_label_get_text").unwrap()) };
        unsafe {
            assert_ne!((gtk.gtk_init_check)(null_mut(), null_mut()), 0);
            for (save, directories) in [(false, false), (true, false), (false, true)] {
                let picker = Picker {
                    save,
                    directories,
                    multiple: false,
                    title: "Mead picker test".into(),
                    initial_path: std::env::temp_dir(),
                    filters: Vec::new(),
                    accept_label: String::new(),
                    cancel_label: String::new(),
                    file_name_label: "Archive name".into(),
                    places: Vec::new(),
                };
                let dialog = gtk
                    .open(&picker)
                    .unwrap_or_else(|| panic!("picker save={save}, directories={directories}"));
                let label_type = (gtk.gtk_label_get_type)();
                let entry_type = (gtk.g_type_from_name)(c"GtkFileChooserEntry".as_ptr());
                assert!(
                    gtk.find(dialog, &|widget| {
                        gtk.is(widget, label_type)
                            && CStr::from_ptr(label_text(widget)) == c"Archive name"
                            && gtk.is((gtk.gtk_label_get_mnemonic_widget)(widget), entry_type)
                    })
                    .is_some()
                );
                (gtk.gtk_widget_destroy)(dialog);

                let (result, _reply) = mpsc::channel();
                let cancelled = Arc::new(DialogCancellation::new().unwrap());
                let request = Request {
                    picker,
                    cancelled: Some(cancelled.clone()),
                    _completion: None,
                    result,
                };
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        cancelled.cancel();
                    });
                    assert_eq!(gtk.choose(&request), Some(None));
                });
            }
        }
    }
}
