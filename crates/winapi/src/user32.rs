//! USER32 window surface for winit-style guests.
//!
//! Phase "make the guest survive": windows are mead-owned tokens with
//! synthesized screen geometry. A host-backed rendering backend replaces the
//! token model later; the guest-visible contracts (class atom, HWND, window
//! proc messages) already match Win64 expectations.
#![allow(clippy::needless_return)] // cfg-specific host paths return before synthetic fallbacks

pub mod oem;

use std::sync::Mutex;

use mead_rt as rt;

#[cfg(windows)]
#[link(name = "user32")]
unsafe extern "system" {
    #[link_name = "EnumDisplaySettingsW"]
    fn host_enum_display_settings_w(device: *const u16, mode: u32, dev_mode: *mut u8) -> i32;
    #[link_name = "GetClassInfoExW"]
    fn host_get_class_info_ex_w(instance: usize, name: *const u16, info: *mut u8) -> i32;
    #[link_name = "RegisterClassExW"]
    fn host_register_class_ex_w(window_class: *const u8) -> u16;
    #[link_name = "UnregisterClassW"]
    fn host_unregister_class_w(class: *const u16, instance: usize) -> i32;
    #[link_name = "CreateWindowExW"]
    fn host_create_window_ex_w(
        ex_style: u32,
        class_name: *const u16,
        window_name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: usize,
        menu: usize,
        instance: usize,
        param: usize,
    ) -> usize;
    #[link_name = "DestroyWindow"]
    fn host_destroy_window(window: usize) -> i32;
    #[link_name = "IsWindow"]
    fn host_is_window(window: usize) -> i32;
    #[link_name = "IsWindowVisible"]
    fn host_is_window_visible(window: usize) -> i32;
    #[link_name = "ShowWindow"]
    fn host_show_window(window: usize, command: i32) -> i32;
    #[link_name = "MoveWindow"]
    fn host_move_window(
        window: usize,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        repaint: i32,
    ) -> i32;
    #[link_name = "SetWindowPos"]
    fn host_set_window_pos(
        window: usize,
        after: usize,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        flags: u32,
    ) -> i32;
    #[link_name = "GetWindowRect"]
    fn host_get_window_rect(window: usize, rect: *mut u8) -> i32;
    #[link_name = "SetWinEventHook"]
    fn host_set_win_event_hook(
        first: u32, last: u32, module: usize, callback: usize, process: u32, thread: u32, flags: u32,
    ) -> usize;
    #[link_name = "UnhookWinEvent"]
    fn host_unhook_win_event(hook: usize) -> i32;
    #[link_name = "NotifyWinEvent"]
    fn host_notify_win_event(event: u32, hwnd: usize, object: i32, child: i32);
    #[link_name = "GetClientRect"]
    fn host_get_client_rect(window: usize, rect: *mut u8) -> i32;
    #[link_name = "ClientToScreen"]
    fn host_client_to_screen(window: usize, point: *mut u8) -> i32;
    #[link_name = "ScreenToClient"]
    fn host_screen_to_client(window: usize, point: *mut u8) -> i32;
    #[link_name = "GetWindowTextW"]
    fn host_get_window_text_w(window: usize, text: *mut u16, max_count: i32) -> i32;
    #[link_name = "GetWindowTextLengthW"]
    fn host_get_window_text_length_w(window: usize) -> i32;
    #[link_name = "SetWindowTextW"]
    fn host_set_window_text_w(window: usize, text: *const u16) -> i32;
    #[link_name = "ValidateRect"]
    fn host_validate_rect(window: usize, rect: *const u8) -> i32;
    #[link_name = "GetUpdateRect"]
    fn host_get_update_rect(window: usize, rect: *mut u8, erase: i32) -> i32;
    #[link_name = "InvalidateRect"]
    fn host_invalidate_rect(window: usize, rect: *const u8, erase: i32) -> i32;
    #[link_name = "RedrawWindow"]
    fn host_redraw_window(window: usize, rect: *const u8, region: usize, flags: u32) -> i32;
    #[link_name = "GetPropW"]
    fn host_get_prop_w(window: usize, key: *const u16) -> usize;
    #[link_name = "SetPropW"]
    fn host_set_prop_w(window: usize, key: *const u16, value: usize) -> i32;
    #[link_name = "RemovePropW"]
    fn host_remove_prop_w(window: usize, key: *const u16) -> usize;
    #[link_name = "AdjustWindowRectEx"]
    fn host_adjust_window_rect_ex(rect: *mut u8, style: u32, menu: i32, ex_style: u32) -> i32;
    #[link_name = "GetWindowLongPtrW"]
    fn host_get_window_long_ptr_w(window: usize, index: i32) -> isize;
    #[link_name = "SetWindowLongPtrW"]
    fn host_set_window_long_ptr_w(window: usize, index: i32, value: isize) -> isize;
    #[link_name = "GetSystemMetrics"]
    fn host_get_system_metrics(index: i32) -> i32;
    #[link_name = "MonitorFromRect"]
    fn host_monitor_from_rect(rect: *const u8, flags: u32) -> usize;
    #[link_name = "MonitorFromPoint"]
    fn host_monitor_from_point(point: u64, flags: u32) -> usize;
    #[link_name = "MonitorFromWindow"]
    fn host_monitor_from_window(window: usize, flags: u32) -> usize;
    #[link_name = "GetMonitorInfoW"]
    fn host_get_monitor_info_w(monitor: usize, info: *mut u8) -> i32;
    #[link_name = "EnumDisplayMonitors"]
    fn host_enum_display_monitors(
        hdc: usize,
        clip: *const u8,
        callback: usize,
        param: isize,
    ) -> i32;
    #[link_name = "GetDpiForWindow"]
    fn host_get_dpi_for_window(window: usize) -> u32;
    #[link_name = "IsProcessDPIAware"]
    fn host_is_process_dpi_aware() -> i32;
    #[link_name = "SetProcessDPIAware"]
    fn host_set_process_dpi_aware() -> i32;
    #[link_name = "GetDC"]
    fn host_get_dc(window: usize) -> usize;
    #[link_name = "ReleaseDC"]
    fn host_release_dc(window: usize, hdc: usize) -> i32;
    #[link_name = "DefWindowProcW"]
    fn host_def_window_proc_w(window: usize, message: u32, wp: usize, lp: isize) -> isize;
    #[link_name = "PeekMessageW"]
    fn host_peek_message_w(msg: *mut u8, window: usize, min: u32, max: u32, remove: u32) -> i32;
    #[link_name = "GetMessageW"]
    fn host_get_message_w(msg: *mut u8, window: usize, min: u32, max: u32) -> i32;
    #[link_name = "PostQuitMessage"]
    fn host_post_quit_message(exit_code: i32);
    #[link_name = "UpdateWindow"]
    fn host_update_window(window: usize) -> i32;
    #[link_name = "TranslateMessage"]
    fn host_translate_message(msg: *const u8) -> i32;
    #[link_name = "DispatchMessageW"]
    fn host_dispatch_message_w(msg: *const u8) -> isize;
    #[link_name = "GetForegroundWindow"]
    fn host_get_foreground_window() -> usize;
    #[link_name = "GetShellWindow"]
    fn host_get_shell_window() -> usize;
    #[link_name = "AllowSetForegroundWindow"]
    fn host_allow_set_foreground_window(pid: u32) -> i32;
    #[link_name = "SetForegroundWindow"]
    fn host_set_foreground_window(window: usize) -> i32;
    #[link_name = "GetActiveWindow"]
    fn host_get_active_window() -> usize;
    #[link_name = "PostMessageW"]
    fn host_post_message_w(window: usize, message: u32, wp: usize, lp: isize) -> i32;
    #[link_name = "SendMessageW"]
    fn host_send_message_w(window: usize, message: u32, wp: usize, lp: isize) -> isize;
    #[link_name = "CallWindowProcW"]
    fn host_call_window_proc_w(
        prev: usize,
        window: usize,
        message: u32,
        wp: usize,
        lp: isize,
    ) -> isize;
    #[link_name = "MessageBoxW"]
    fn host_message_box_w(parent: usize, text: *const u16, caption: *const u16, kind: u32) -> i32;
    #[link_name = "GetMessageExtraInfo"]
    fn host_get_message_extra_info() -> isize;
    #[link_name = "SetMessageExtraInfo"]
    fn host_set_message_extra_info(value: isize) -> isize;
    #[link_name = "GetCapture"]
    fn host_get_capture() -> usize;
    #[link_name = "GetAncestor"]
    fn host_get_ancestor(window: usize, flags: u32) -> usize;
    #[link_name = "WindowFromPoint"]
    fn host_window_from_point(point: u64) -> usize;
    #[link_name = "SetCapture"]
    fn host_set_capture(window: usize) -> usize;
    #[link_name = "ReleaseCapture"]
    fn host_release_capture() -> i32;
    #[link_name = "TrackMouseEvent"]
    fn host_track_mouse_event(event: *mut u8) -> i32;
    #[link_name = "GetCursorPos"]
    fn host_get_cursor_pos(point: *mut u8) -> i32;
    #[link_name = "SendInput"]
    fn host_send_input(count: u32, input: *const u8, size: i32) -> u32;
    #[link_name = "SetCursorPos"]
    fn host_set_cursor_pos(x: i32, y: i32) -> i32;
    #[link_name = "GetClipCursor"]
    fn host_get_clip_cursor(rect: *mut u8) -> i32;
    #[link_name = "ClipCursor"]
    fn host_clip_cursor(rect: *const u8) -> i32;
    #[link_name = "ShowCursor"]
    fn host_show_cursor(show: i32) -> i32;
    #[link_name = "SetCursor"]
    fn host_set_cursor(cursor: usize) -> usize;
    #[link_name = "GetCursor"]
    fn host_get_cursor() -> usize;
    #[link_name = "GetCursorInfo"]
    fn host_get_cursor_info(info: *mut u8) -> i32;
    #[link_name = "GetMessagePos"]
    fn host_get_message_pos() -> u32;
    #[link_name = "GetKeyState"]
    fn host_get_key_state(key: i32) -> i16;
    #[link_name = "GetAsyncKeyState"]
    fn host_get_async_key_state(key: i32) -> i16;
    #[link_name = "GetKeyboardState"]
    fn host_get_keyboard_state(state: *mut u8) -> i32;
    #[link_name = "GetKeyboardLayout"]
    fn host_get_keyboard_layout(thread_id: u32) -> usize;
    #[link_name = "MapVirtualKeyW"]
    fn host_map_virtual_key_w(code: u32, map_type: u32) -> u32;
    #[link_name = "MapVirtualKeyExW"]
    fn host_map_virtual_key_ex_w(code: u32, map_type: u32, layout: usize) -> u32;
    #[link_name = "ToUnicodeEx"]
    fn host_to_unicode_ex(
        virtual_key: u32,
        scan_code: u32,
        key_state: *const u8,
        buffer: *mut u16,
        buffer_size: i32,
        flags: u32,
        layout: usize,
    ) -> i32;
    #[link_name = "LoadCursorW"]
    fn host_load_cursor_w(instance: usize, name: *const u16) -> usize;
    #[link_name = "LoadIconW"]
    fn host_load_icon_w(instance: usize, name: *const u16) -> usize;
    #[link_name = "DestroyIcon"]
    fn host_destroy_icon(icon: usize) -> i32;
    #[link_name = "BeginPaint"]
    fn host_begin_paint(window: usize, paint: *mut u8) -> usize;
    #[link_name = "EndPaint"]
    fn host_end_paint(window: usize, paint: *const u8) -> i32;
    #[link_name = "FillRect"]
    fn host_fill_rect(hdc: usize, rect: *const u8, brush: usize) -> i32;
    #[link_name = "FrameRect"]
    fn host_frame_rect(hdc: usize, rect: *const u8, brush: usize) -> i32;
    #[link_name = "DrawTextW"]
    fn host_draw_text_w(
        hdc: usize,
        text: *const u16,
        count: i32,
        rect: *mut u8,
        format: u32,
    ) -> i32;
    #[link_name = "GetSysColorBrush"]
    fn host_get_sys_color_brush(index: i32) -> usize;
    #[link_name = "GetDlgItem"]
    fn host_get_dlg_item(dialog: usize, item_id: i32) -> usize;
    #[link_name = "SetDlgItemTextW"]
    fn host_set_dlg_item_text_w(dialog: usize, item_id: i32, text: *const u16) -> i32;
    #[link_name = "GetDlgItemTextW"]
    fn host_get_dlg_item_text_w(dialog: usize, item_id: i32, text: *mut u16, max_count: i32)
        -> u32;
    #[link_name = "SendDlgItemMessageW"]
    fn host_send_dlg_item_message_w(
        dialog: usize,
        item_id: i32,
        message: u32,
        wp: usize,
        lp: isize,
    ) -> isize;
    #[link_name = "GetDlgCtrlID"]
    fn host_get_dlg_ctrl_id(window: usize) -> i32;
    #[link_name = "EnableWindow"]
    fn host_enable_window(window: usize, enable: i32) -> i32;
    #[link_name = "IsWindowEnabled"]
    fn host_is_window_enabled(window: usize) -> i32;
    #[link_name = "SetFocus"]
    fn host_set_focus(window: usize) -> usize;
    #[link_name = "GetFocus"]
    fn host_get_focus() -> usize;
    #[link_name = "CreateMenu"]
    fn host_create_menu() -> usize;
    #[link_name = "CreatePopupMenu"]
    fn host_create_popup_menu() -> usize;
    #[link_name = "DestroyMenu"]
    fn host_destroy_menu(menu: usize) -> i32;
    #[link_name = "AppendMenuW"]
    fn host_append_menu_w(menu: usize, flags: u32, new_item_id: usize, new_item: *const u16)
        -> i32;
    #[link_name = "InsertMenuW"]
    fn host_insert_menu_w(
        menu: usize,
        position: u32,
        flags: u32,
        new_item_id: usize,
        new_item: *const u16,
    ) -> i32;
    #[link_name = "SetMenu"]
    fn host_set_menu(window: usize, menu: usize) -> i32;
    #[link_name = "GetMenu"]
    fn host_get_menu(window: usize) -> usize;
    #[link_name = "GetSubMenu"]
    fn host_get_sub_menu(menu: usize, pos: i32) -> usize;
    #[link_name = "GetSystemMenu"]
    fn host_get_system_menu(window: usize, revert: i32) -> usize;
    #[link_name = "DrawMenuBar"]
    fn host_draw_menu_bar(window: usize) -> i32;
    #[link_name = "CheckMenuItem"]
    fn host_check_menu_item(menu: usize, item_id: u32, check: u32) -> u32;
    #[link_name = "EnableMenuItem"]
    fn host_enable_menu_item(menu: usize, item_id: u32, enable: u32) -> i32;
    #[link_name = "TrackPopupMenuEx"]
    fn host_track_popup_menu_ex(menu: usize, flags: u32, x: i32, y: i32, window: usize, params: *const u32) -> i32;
    #[link_name = "TrackPopupMenu"]
    fn host_track_popup_menu(
        menu: usize,
        flags: u32,
        x: i32,
        y: i32,
        reserved: i32,
        window: usize,
        rect: *const u8,
    ) -> i32;
    #[link_name = "SetTimer"]
    fn host_set_timer(window: usize, event_id: usize, elapse: u32, timer_func: usize) -> usize;
    #[link_name = "KillTimer"]
    fn host_kill_timer(window: usize, event_id: usize) -> i32;
    #[link_name = "OpenClipboard"]
    fn host_open_clipboard(new_owner: usize) -> i32;
    #[link_name = "CloseClipboard"]
    fn host_close_clipboard() -> i32;
    #[link_name = "EmptyClipboard"]
    fn host_empty_clipboard() -> i32;
    #[link_name = "IsClipboardFormatAvailable"]
    fn host_is_clipboard_format_available(format: u32) -> i32;
    #[link_name = "SetClipboardData"]
    fn host_set_clipboard_data(format: u32, mem: usize) -> usize;
    #[link_name = "GetClipboardData"]
    fn host_get_clipboard_data(format: u32) -> usize;
    #[link_name = "EnumClipboardFormats"]
    fn host_enum_clipboard_formats(format: u32) -> u32;
    #[link_name = "RegisterClipboardFormatW"]
    fn host_register_clipboard_format_w(format: *const u16) -> u32;
    #[link_name = "LoadMenuIndirectW"]
    fn host_load_menu_indirect_w(template: *const u8) -> usize;
    #[link_name = "DialogBoxIndirectParamW"]
    fn host_dialog_box_indirect_param_w(
        instance: usize,
        template: *const u8,
        parent: usize,
        dialog_proc: usize,
        init_param: isize,
    ) -> isize;
    #[link_name = "CreateDialogIndirectParamW"]
    fn host_create_dialog_indirect_param_w(
        instance: usize,
        template: *const u8,
        parent: usize,
        dialog_proc: usize,
        init_param: isize,
    ) -> usize;
    #[link_name = "EndDialog"]
    fn host_end_dialog(dialog: usize, result: isize) -> i32;
    #[link_name = "IsDialogMessageW"]
    fn host_is_dialog_message_w(dialog: usize, msg: *mut u8) -> i32;
    #[link_name = "SetThreadDpiAwarenessContext"]
    fn host_set_thread_dpi_awareness_context(context: isize) -> isize;
    #[link_name = "SystemParametersInfoForDpi"]
    fn host_system_parameters_info_for_dpi(
        action: u32,
        param: u32,
        vparam: *mut u8,
        win_ini: u32,
        dpi: u32,
    ) -> i32;
    #[link_name = "LoadImageW"]
    fn host_load_image_w(
        instance: usize,
        name: *const u16,
        kind: u32,
        cx: i32,
        cy: i32,
        load: u32,
    ) -> usize;
    #[link_name = "GetWindowPlacement"]
    fn host_get_window_placement(window: usize, placement: *mut u8) -> i32;
    #[link_name = "SetWindowPlacement"]
    fn host_set_window_placement(window: usize, placement: *const u8) -> i32;
    #[link_name = "SetScrollPos"]
    fn host_set_scroll_pos(window: usize, bar: i32, pos: i32, redraw: i32) -> i32;
    #[link_name = "DrawTextExW"]
    fn host_draw_text_ex_w(
        hdc: usize,
        text: *mut u16,
        count: i32,
        rect: *mut u8,
        format: u32,
        params: *mut u8,
    ) -> i32;
    #[link_name = "DrawFocusRect"]
    fn host_draw_focus_rect(hdc: usize, rect: *const u8) -> i32;
    #[link_name = "SetActiveWindow"]
    fn host_set_active_window(window: usize) -> usize;
    #[link_name = "IsIconic"]
    fn host_is_iconic(window: usize) -> i32;
    #[link_name = "MessageBeep"]
    fn host_message_beep(kind: u32) -> i32;
    #[link_name = "CheckDlgButton"]
    fn host_check_dlg_button(dlg: usize, id: i32, check: u32) -> i32;
    #[link_name = "CheckRadioButton"]
    fn host_check_radio_button(dlg: usize, first: i32, last: i32, check: i32) -> i32;
    #[link_name = "IsDlgButtonChecked"]
    fn host_is_dlg_button_checked(dlg: usize, id: i32) -> u32;
}

#[cfg(windows)]
#[link(name = "comctl32")]
unsafe extern "system" {
    #[link_name = "InitCommonControls"]
    fn host_init_common_controls();
    #[link_name = "InitCommonControlsEx"]
    fn host_init_common_controls_ex(icc: *const u8) -> i32;
}

#[cfg(windows)]
#[link(name = "comdlg32")]
unsafe extern "system" {
    #[link_name = "GetOpenFileNameW"]
    fn host_get_open_file_name_w(ofn: *mut u8) -> i32;
    #[link_name = "GetSaveFileNameW"]
    fn host_get_save_file_name_w(ofn: *mut u8) -> i32;
    #[link_name = "FindTextA"]
    fn host_find_text_a(request: *mut u8) -> usize;
    #[link_name = "FindTextW"]
    fn host_find_text_w(request: *mut u8) -> usize;
    #[link_name = "ReplaceTextA"]
    fn host_replace_text_a(request: *mut u8) -> usize;
    #[link_name = "ReplaceTextW"]
    fn host_replace_text_w(request: *mut u8) -> usize;
    #[link_name = "CommDlgExtendedError"]
    fn host_comm_dlg_extended_error() -> u32;
    #[link_name = "ChooseColorW"]
    fn host_choose_color_w(cc: *mut u8) -> i32;
    #[link_name = "ChooseFontW"]
    fn host_choose_font_w(cf: *mut u8) -> i32;
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "GetLastError"]
    fn host_last_error() -> u32;
    #[link_name = "GlobalAlloc"]
    fn host_global_alloc(flags: u32, bytes: usize) -> usize;
    #[link_name = "GlobalLock"]
    fn host_global_lock(mem: usize) -> *mut u8;
    #[link_name = "GlobalUnlock"]
    fn host_global_unlock(mem: usize) -> i32;
    #[link_name = "GlobalSize"]
    fn host_global_size(mem: usize) -> usize;
}

#[cfg(windows)]
#[link(name = "gdi32")]
unsafe extern "system" {
    #[link_name = "GetDeviceCaps"]
    fn host_get_device_caps(hdc: usize, index: i32) -> i32;
    #[link_name = "GetSystemPaletteEntries"]
    fn host_get_system_palette_entries(dc: usize, start: u32, count: u32, output: *mut u32) -> u32;
    #[link_name = "DeleteObject"]
    fn host_delete_object(object: usize) -> i32;
    #[link_name = "CreateRectRgn"]
    fn host_create_rect_rgn(left: i32, top: i32, right: i32, bottom: i32) -> usize;
    #[link_name = "InvalidateRgn"]
    fn host_invalidate_rgn(window: usize, region: usize, erase: i32) -> i32;
    #[link_name = "CreateSolidBrush"]
    fn host_create_solid_brush(color: u32) -> usize;
    #[link_name = "GetStockObject"]
    fn host_get_stock_object(index: i32) -> usize;
    #[link_name = "SelectObject"]
    fn host_select_object(hdc: usize, object: usize) -> usize;
    #[link_name = "SetBkMode"]
    fn host_set_bk_mode(hdc: usize, mode: i32) -> i32;
    #[link_name = "SetTextColor"]
    fn host_set_text_color(hdc: usize, color: u32) -> u32;
    #[link_name = "SetBkColor"]
    fn host_set_bk_color(hdc: usize, color: u32) -> u32;
    #[link_name = "TextOutW"]
    fn host_text_out_w(hdc: usize, x: i32, y: i32, text: *const u16, count: i32) -> i32;
    #[link_name = "ExtTextOutW"]
    fn host_ext_text_out_w(
        hdc: usize,
        x: i32,
        y: i32,
        options: u32,
        rect: *const u8,
        text: *const u16,
        count: u32,
        dx: *const i32,
    ) -> i32;
    #[link_name = "Rectangle"]
    fn host_rectangle(hdc: usize, left: i32, top: i32, right: i32, bottom: i32) -> i32;
    #[link_name = "CreateFontW"]
    fn host_create_font_w(
        height: i32,
        width: i32,
        escapement: i32,
        orientation: i32,
        weight: i32,
        italic: u32,
        underline: u32,
        strikeout: u32,
        charset: u32,
        out_precision: u32,
        clip_precision: u32,
        quality: u32,
        pitch_and_family: u32,
        face_name: *const u16,
    ) -> usize;
    #[link_name = "CreateFontIndirectW"]
    fn host_create_font_indirect_w(logfont: *const u8) -> usize;
    #[link_name = "CreateCompatibleDC"]
    fn host_create_compatible_dc(hdc: usize) -> usize;
    #[link_name = "CreateDCW"]
    fn host_create_dc_w(
        driver: *const u16, device: *const u16, output: *const u16, devmode: *const u8,
    ) -> usize;
    #[link_name = "ResetDCW"]
    fn host_reset_dc_w(hdc: usize, devmode: *const u8) -> usize;
    #[link_name = "DeleteDC"]
    fn host_delete_dc(hdc: usize) -> i32;
    #[link_name = "CreateDIBSection"]
    fn host_create_dib_section(
        hdc: usize,
        info: *const u8,
        usage: u32,
        bits: *mut *mut u8,
        section: usize,
        offset: u32,
    ) -> usize;
    #[link_name = "GetDIBits"]
    fn host_get_dibits(
        hdc: usize, bitmap: usize, start: u32, lines: u32, bits: *mut u8, info: *mut u8, usage: u32,
    ) -> i32;
    #[link_name = "CreateCompatibleBitmap"]
    fn host_create_compatible_bitmap(hdc: usize, width: i32, height: i32) -> usize;
    #[link_name = "BitBlt"]
    fn host_bit_blt(
        hdc_dest: usize,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        hdc_src: usize,
        x_src: i32,
        y_src: i32,
        rop: u32,
    ) -> i32;
    #[link_name = "GetTextMetricsW"]
    fn host_get_text_metrics_w(hdc: usize, tm: *mut u8) -> i32;
    #[link_name = "GetTextExtentPoint32W"]
    fn host_get_text_extent_point32_w(
        hdc: usize,
        text: *const u16,
        count: i32,
        size: *mut i32,
    ) -> i32;
    #[link_name = "CreatePen"]
    fn host_create_pen(style: i32, width: i32, color: u32) -> usize;
    #[link_name = "MoveToEx"]
    fn host_move_to_ex(hdc: usize, x: i32, y: i32, point: *mut i32) -> i32;
    #[link_name = "LineTo"]
    fn host_line_to(hdc: usize, x: i32, y: i32) -> i32;
    #[link_name = "SetMapMode"]
    fn host_set_map_mode(hdc: usize, mode: i32) -> i32;
    #[link_name = "SetViewportExtEx"]
    fn host_set_viewport_ext_ex(hdc: usize, x: i32, y: i32, size: *mut i32) -> i32;
    #[link_name = "SetWindowExtEx"]
    fn host_set_window_ext_ex(hdc: usize, x: i32, y: i32, size: *mut i32) -> i32;
    #[link_name = "LPtoDP"]
    fn host_lp_to_dp(hdc: usize, points: *mut i32, count: i32) -> i32;
    #[link_name = "GetTextFaceW"]
    fn host_get_text_face_w(hdc: usize, count: i32, name: *mut u16) -> i32;
    #[link_name = "EnumFontsW"]
    fn host_enum_fonts_w(hdc: usize, face_name: *const u16, proc: usize, lparam: isize) -> i32;
}

#[cfg(windows)]
#[inline]
fn refresh_guest_tls_after_host_call() {
    crate::kernel32::refresh_guest_static_tls_after_host_call();
}

/// Guest class atom for the most recently registered class.
static NEXT_CLASS_ATOM: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0xC000);

/// Guest window handle for the most recently created window (Linux token).
#[cfg(not(windows))]
static NEXT_HWND: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0x1002_0000);

/// Guest device-context handle for `GetDC` (Linux token).
#[cfg(not(windows))]
static NEXT_HDC: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0x1003_0000);

/// Host-independent synthesized monitor geometry.
pub const SCREEN_WIDTH: i32 = 1920;
pub const SCREEN_HEIGHT: i32 = 1080;

/// `WM_NCCREATE`
#[cfg(not(windows))]
const WM_NCCREATE: u32 = 0x0081;
/// `WM_NCCALCSIZE`
#[cfg(not(windows))]
const WM_NCCALCSIZE: u32 = 0x0083;
/// `WM_CREATE`
#[cfg(not(windows))]
const WM_CREATE: u32 = 0x0001;

/// A registered window class: enough state to dispatch creation messages.
#[derive(Clone)]
struct WindowClass {
    atom: u32,
    name: String,
    #[allow(dead_code)]
    style: u32,
    #[cfg_attr(windows, allow(dead_code))]
    window_proc: usize,
    menu_name: usize,
    registration: Option<ClassRegistration>,
}

#[derive(Clone)]
struct ClassRegistration {
    bytes: [u8; 0x50],
    name: std::sync::Arc<[u16]>,
    menu: Option<std::sync::Arc<[u16]>>,
}

/// Registered classes, keyed by atom.
static CLASSES: Mutex<Vec<WindowClass>> = Mutex::new(Vec::new());

/// Guest WndProcs registered with native Windows classes. On Windows a host
/// thunk lets mead refresh PE static TLS before Windows calls back into
/// mapped guest code; on Linux `DispatchMessageW`/`DestroyWindow` use the
/// table to call the guest wndproc directly.
static GUEST_WINDOW_PROCS: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());

#[cfg(windows)]
thread_local! {
    static PENDING_GUEST_WINDOW_PROC: std::cell::Cell<usize> = const {
        std::cell::Cell::new(0)
    };
}

#[cfg(windows)]
unsafe extern "win64" fn guest_window_proc_proxy(
    window: usize,
    message: u32,
    wp: usize,
    lp: isize,
) -> isize {
    refresh_guest_tls_after_host_call();
    let guest_proc = GUEST_WINDOW_PROCS
        .lock()
        .unwrap()
        .iter()
        .find_map(|(hwnd, proc)| (*hwnd == window).then_some(*proc))
        .or_else(|| {
            PENDING_GUEST_WINDOW_PROC.with(|pending| {
                let proc = pending.get();
                (proc != 0).then_some(proc)
            })
        })
        .unwrap_or(0);
    if guest_proc == 0 {
        let result = unsafe { host_def_window_proc_w(window, message, wp, lp) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    {
        let mut procedures = GUEST_WINDOW_PROCS.lock().unwrap();
        if !procedures.iter().any(|(hwnd, _)| *hwnd == window) {
            procedures.push((window, guest_proc));
        }
    }
    if mead_rt::trace_enabled("MEAD_TRACE_INPUT")
        && ((0x0200..=0x020E).contains(&message) || (0x0100..=0x0109).contains(&message))
    {
        rt::log!(format_args!(
            "GuestWndProc(hwnd=0x{window:X}, msg=0x{message:X}, wp=0x{wp:X}, lp=0x{lp:X})"
        ));
    }
    let wnd_proc: unsafe extern "win64" fn(usize, u32, usize, isize) -> isize =
        unsafe { std::mem::transmute(guest_proc) };
    let result = unsafe { wnd_proc(window, message, wp, lp) };
    if message == 0x0082
    /* WM_NCDESTROY */
    {
        GUEST_WINDOW_PROCS
            .lock()
            .unwrap()
            .retain(|(hwnd, _)| *hwnd != window);
    }
    refresh_guest_tls_after_host_call();
    result
}

/// `UnregisterClassW` — always succeeds for a phase-1 runtime.
pub extern "win64" fn UnregisterClassW(_class: usize, _instance: usize) -> i32 {
    #[cfg(windows)]
    return unsafe { host_unregister_class_w(_class as *const u16, _instance) };
    #[allow(unreachable_code)]
    1
}

#[cfg(target_os = "linux")]
mod linux_edit;
#[cfg(target_os = "linux")]
pub(crate) mod linux_dialog_template;
#[cfg(target_os = "linux")]
mod linux_find_dialog;
#[cfg(target_os = "linux")]
mod linux_buffered_paint;
#[cfg(target_os = "linux")]
pub use linux_buffered_paint::{BeginBufferedAnimation, EndBufferedAnimation, BufferedPaintRenderAnimation, BufferedPaintStopAllAnimations, begin_buffered_animation32, BufferedPaintInit, BufferedPaintUnInit, BeginBufferedPaint, EndBufferedPaint, GetBufferedPaintDC, GetBufferedPaintTargetDC, GetBufferedPaintTargetRect, GetBufferedPaintBits, BufferedPaintClear, BufferedPaintSetAlpha, begin_buffered_paint32, get_buffered_paint_bits32};
#[cfg(target_os = "linux")]
pub(crate) mod linux_gdi;
#[cfg(target_os = "linux")]
pub(crate) mod linux_metafile;
#[cfg(target_os = "linux")]
pub(crate) mod linux_color_profile;
#[cfg(target_os = "linux")]
pub(crate) mod linux_power_notifications;
#[cfg(target_os = "linux")]
pub(crate) mod linux_fonts;
#[cfg(target_os = "linux")]
pub use linux_fonts::enumerate_fonts;
#[cfg(target_os = "linux")]
pub use linux_ui::{DeleteMenu, GetMenuItemID, GetMenuState, RemoveMenu};
#[cfg(target_os = "linux")]
pub use linux_gdi::{CreateBitmap, ExcludeClipRect, GdiAlphaBlend, GetClipBox, GetStretchBltMode, IntersectClipRect, PatBlt, RectVisible, RestoreDC, SaveDC, SetStretchBltMode, StretchBlt, StretchDIBits, SetDIBitsToDevice};

#[cfg(target_os = "linux")]
pub(crate) fn dc_window(dc: usize) -> Option<usize> {
    linux_gdi::dc_window(dc)
}

#[cfg(target_os = "linux")]
mod linux_listbox;
#[cfg(target_os = "linux")]
mod linux_listview;
#[cfg(target_os = "linux")]
mod linux_treeview;
#[cfg(target_os = "linux")]
mod linux_timers;
#[cfg(target_os = "linux")]
pub(crate) mod linux_message_wait;
#[cfg(target_os = "linux")]
pub(crate) mod linux_keyboard;
#[cfg(target_os = "linux")]
pub(crate) mod linux_bars;
#[cfg(target_os = "linux")]
pub(crate) mod linux_hooks;
#[cfg(target_os = "linux")]
mod linux_win_events;
#[cfg(target_os = "linux")]
mod linux_tabs;
#[cfg(target_os = "linux")]
pub mod linux_imagelist;
#[cfg(target_os = "linux")]
pub(crate) mod linux_subclass;
#[cfg(target_os = "linux")]
pub(crate) mod linux_caret;
#[cfg(target_os = "linux")]
pub use linux_caret::{
    CreateCaret, DestroyCaret, GetCaretBlinkTime, GetCaretPos, HideCaret, SetCaretBlinkTime,
    SetCaretPos, ShowCaret,
};
#[cfg(target_os = "linux")]
pub(crate) mod linux_scroll;
#[cfg(target_os = "linux")]
pub use linux_scroll::{
    FlatSB_GetScrollProp, FlatSB_SetScrollProp, GetScrollInfo, GetScrollPos, GetScrollRange,
    InitializeFlatSB, SetScrollInfo, SetScrollRange, UninitializeFlatSB,
};
#[cfg(target_os = "linux")]
mod linux_toolbar_bitmap;

#[cfg(target_os = "linux")]
pub(crate) mod linux_ansi;
#[cfg(target_os = "linux")]
pub use linux_ansi::LoadCursorA;
#[cfg(target_os = "linux")]
mod linux_progress;
#[cfg(target_os = "linux")]
pub(crate) mod linux_ui;

const DIALOG_CLASS: u32 = 0x8002;
const BUTTON_CLASS: u32 = 0x8080;
const STATIC_CLASS: u32 = 0x8082;
const LISTBOX_CLASS: u32 = 0x8083;
const COMBOBOX_CLASS: u32 = 0x8085;
const PROGRESS_CLASS: u32 = 0x8091;
#[cfg(target_os = "linux")]
const SYSLINK_CLASS: u32 = 0x809a;
const WS_CHILD: u32 = 0x4000_0000;
#[cfg(target_os = "linux")]
const HWND_MESSAGE: usize = (-3isize) as usize;

/// A live guest window and its creation state.
#[cfg(not(windows))]
struct Window {
    hwnd: usize,
    #[cfg(target_os = "linux")]
    owner_thread: u32,
    #[cfg(target_os = "linux")]
    shutdown_block_reason: Option<String>,
    #[cfg(target_os = "linux")]
    dpi_context: isize,
    #[cfg(target_os = "linux")]
    message_activity: std::sync::Arc<std::sync::atomic::AtomicU64>,
    #[cfg(target_os = "linux")]
    owner_window: usize,
    #[cfg(target_os = "linux")]
    control_class: u32,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    class: u32,
    parent: Option<usize>,
    control_id: i32,
    style: u32,
    bounds: [i32; 4],
    #[cfg(target_os = "linux")]
    normal_bounds: [i32; 4],
    text: Vec<u16>,
    destroying: bool,
    #[cfg(target_os = "linux")]
    ui: linux_ui::WindowUi,
    #[cfg(target_os = "linux")]
    paint: linux_gdi::PaintState,
    #[cfg(target_os = "linux")]
    edit: Option<linux_edit::Edit>,
    #[cfg(target_os = "linux")]
    progress: Option<linux_progress::Progress>,
    #[cfg(target_os = "linux")]
    listbox: Option<linux_listbox::ListBox>,
    #[cfg(target_os = "linux")]
    listview: Option<linux_listview::ListView>,
    #[cfg(target_os = "linux")]
    bar: Option<linux_bars::Bar>,
    #[cfg(target_os = "linux")]
    window_longs: std::collections::HashMap<i32, isize>,
    #[cfg(target_os = "linux")]
    properties: std::collections::HashMap<PropertyKey, usize>,
}

/// Live windows, keyed by handle.
#[cfg(not(windows))]
static WINDOWS: Mutex<Vec<Window>> = Mutex::new(Vec::new());

/// Win32 message constants used by the Linux message pump.
#[cfg(not(windows))]
const WM_PAINT: u32 = 0x000f;
#[cfg(not(windows))]
const WM_DESTROY: u32 = 0x0002;
#[cfg(not(windows))]
const WM_QUIT: u32 = 0x0012;
#[cfg(not(windows))]
const WM_CLOSE: u32 = 0x0010;
#[cfg(not(windows))]
const WM_NCDESTROY: u32 = 0x0082;
#[cfg(not(windows))]
const WM_MOUSEMOVE: u32 = 0x0200;
#[cfg(not(windows))]
const WM_KEYDOWN: u32 = 0x0100;
#[cfg(not(windows))]
const WM_KEYUP: u32 = 0x0101;
#[cfg(not(windows))]
const WM_LBUTTONDOWN: u32 = 0x0201;
#[cfg(not(windows))]
const WM_LBUTTONUP: u32 = 0x0202;
#[cfg(not(windows))]
const WM_MBUTTONDOWN: u32 = 0x0207;
#[cfg(not(windows))]
const WM_MBUTTONUP: u32 = 0x0208;
#[cfg(not(windows))]
const WM_RBUTTONDOWN: u32 = 0x0204;
#[cfg(not(windows))]
const WM_RBUTTONUP: u32 = 0x0205;

/// One queued message, in `MSG` field order.
#[cfg(not(windows))]
#[derive(Debug, Clone, Copy)]
struct QueuedMessage {
    #[cfg(target_os = "linux")]
    seen: u32,
    #[cfg(target_os = "linux")]
    thread: u32,
    hwnd: usize,
    message: u32,
    wp: usize,
    lp: isize,
    time: u32,
    #[cfg(target_os = "linux")]
    extra: isize,
    #[cfg(target_os = "linux")]
    point: [i32; 2],
    #[cfg(target_os = "linux")]
    pointer: Option<linux_pointer::Sample>,
}

/// The current guest thread's message queue (`GetMessageW` /
/// `PostMessageW` / `PostQuitMessage` on Linux hosts).
#[cfg(not(windows))]
static MESSAGE_QUEUE: Mutex<std::collections::VecDeque<QueuedMessage>> =
    Mutex::new(std::collections::VecDeque::new());

#[cfg(target_os = "linux")]
static POINTER_POSITION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(target_os = "linux")]
fn pointer_position() -> [i32; 2] {
    let packed = POINTER_POSITION.load(std::sync::atomic::Ordering::Relaxed);
    [packed as i32, (packed >> 32) as i32]
}

#[cfg(not(windows))]
fn message_ticks() -> u32 {
    unsafe { crate::host::GetTickCount() }
}

#[cfg(target_os = "linux")]
thread_local! {
    static LAST_MESSAGE_POS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static LAST_MESSAGE_TIME: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[cfg(not(windows))]
thread_local! {
    static MESSAGE_EXTRA_INFO: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
}

pub extern "win64" fn GetMessageExtraInfo() -> isize {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_message_extra_info() };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(not(windows))]
    MESSAGE_EXTRA_INFO.get()
}

pub extern "win64" fn SetMessageExtraInfo(value: isize) -> isize {
    #[cfg(windows)]
    {
        let result = unsafe { host_set_message_extra_info(value) };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(not(windows))]
    MESSAGE_EXTRA_INFO.replace(value)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetMessageTime() -> i32 {
    LAST_MESSAGE_TIME.get() as i32
}

#[cfg(any(windows, target_os = "linux"))]
pub extern "win64" fn GetMessagePos() -> u32 {
    #[cfg(windows)]
    {
        let point = unsafe { host_get_message_pos() };
        refresh_guest_tls_after_host_call();
        point
    }
    #[cfg(target_os = "linux")]
    LAST_MESSAGE_POS.get()
}

#[cfg(target_os = "linux")]
static DOUBLE_CLICK_TIME: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(500);

#[cfg(target_os = "linux")]
pub extern "win64" fn GetDoubleClickTime() -> u32 {
    DOUBLE_CLICK_TIME.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SetDoubleClickTime(milliseconds: u32) -> i32 {
    let interval = if milliseconds == 0 { 500 } else { milliseconds.min(5000) };
    DOUBLE_CLICK_TIME.store(interval, std::sync::atomic::Ordering::Relaxed);
    1
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct PointerClick {
    target: usize,
    message: u32,
    x: i32,
    y: i32,
    timestamp: u32,
}

#[cfg(target_os = "linux")]
thread_local! {
    static LAST_POINTER_CLICK: std::cell::Cell<Option<PointerClick>> = const { std::cell::Cell::new(None) };
}

#[cfg(target_os = "linux")]
impl PointerClick {
    fn follows(self, previous: Self, interval: u32) -> bool {
        self.target == previous.target
            && self.message == previous.message
            && self.timestamp.wrapping_sub(previous.timestamp) <= interval
            && self.x.abs_diff(previous.x) <= 2
            && self.y.abs_diff(previous.y) <= 2
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn double_click_uses_target_button_distance_and_wrapping_event_time() {
    let previous = PointerClick { target: 1, message: WM_LBUTTONDOWN, x: 10, y: 10, timestamp: u32::MAX - 5 };
    let next = PointerClick { timestamp: 4, x: 12, ..previous };
    assert!(next.follows(previous, 10));
    assert!(!next.follows(previous, 9));
    assert!(!PointerClick { x: 13, ..next }.follows(previous, 10));
    assert!(!PointerClick { target: 2, ..next }.follows(previous, 10));
    assert!(!PointerClick { message: WM_RBUTTONDOWN, ..next }.follows(previous, 10));
}

/// Enqueue a message for `GetMessageW` to deliver.
#[cfg(not(windows))]
fn post_queued(hwnd: usize, message: u32, wp: usize, lp: isize) {
    enqueue_message(hwnd, message, wp, lp);
    #[cfg(target_os = "linux")]
    if hwnd == 0 {
        linux_message_wait::notify_thread(crate::kernel32::GetCurrentThreadId());
    } else {
        linux_message_wait::notify();
    }
}

#[cfg(not(windows))]
fn enqueue_message(hwnd: usize, message: u32, wp: usize, lp: isize) {
    #[cfg(target_os = "linux")]
    let (time, extra) = linux_send_input::queued_metadata();
    MESSAGE_QUEUE
        .lock()
        .unwrap()
        .push_back(QueuedMessage {
            #[cfg(target_os = "linux")]
            seen: 0,
            #[cfg(target_os = "linux")]
            thread: crate::kernel32::GetCurrentThreadId(),
            hwnd,
            message,
            wp,
            lp,
            #[cfg(target_os = "linux")]
            time,
            #[cfg(target_os = "linux")]
            extra,
            #[cfg(not(target_os = "linux"))]
            time: message_ticks(),
            #[cfg(target_os = "linux")]
            point: pointer_position(),
            #[cfg(target_os = "linux")]
            pointer: None,
        });
}

#[cfg(not(windows))]
fn pack_mouse_lparam(x: i32, y: i32) -> isize {
    (((y as u16 as u32) << 16) | x as u16 as u32) as isize
}

/// Set 1 scan code with an E0 prefix for extended keys.
#[cfg(target_os = "linux")]
fn virtual_key_scan_code(key: u32) -> u32 {
    match key {
        0x41..=0x5a => [
            0x1e, 0x30, 0x2e, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32,
            0x31, 0x18, 0x19, 0x10, 0x13, 0x1f, 0x14, 0x16, 0x2f, 0x11, 0x2d, 0x15, 0x2c,
        ][(key - 0x41) as usize],
        0x31..=0x39 => key - 0x2f,
        0x30 => 0x0b,
        0x70..=0x79 => key - 0x35,
        0x7a..=0x7b => key - 0x23,
        0x1b => 0x01,
        0x08 => 0x0e,
        0x09 => 0x0f,
        0x0d => 0x1c,
        0x10 => 0x2a,
        0x11 => 0x1d,
        0x12 => 0x38,
        0x20 => 0x39,
        0x21..=0x28 => [0xe049, 0xe051, 0xe04f, 0xe047, 0xe04b, 0xe048, 0xe04d, 0xe050]
            [(key - 0x21) as usize],
        0x2d => 0xe052,
        0x2e => 0xe053,
        0x60..=0x69 => [0x52, 0x4f, 0x50, 0x51, 0x4b, 0x4c, 0x4d, 0x47, 0x48, 0x49]
            [(key - 0x60) as usize],
        0x6a..=0x6f => [0x37, 0x4e, 0, 0x4a, 0x53, 0xe035][(key - 0x6a) as usize],
        0xba..=0xc0 => [0x27, 0x0d, 0x33, 0x0c, 0x34, 0x35, 0x29][(key - 0xba) as usize],
        0xdb..=0xde => [0x1a, 0x2b, 0x1b, 0x28][(key - 0xdb) as usize],
        _ => 0,
    }
}

#[cfg(target_os = "linux")]
fn key_message_bits(key: u32) -> usize {
    let code = virtual_key_scan_code(key);
    1 | ((code & 0xff) << 16) as usize | (usize::from(code >> 8 == 0xe0) << 24)
}

const WM_SYSKEYDOWN: u32 = 0x0104;
#[cfg(target_os = "linux")]
const WM_SYSKEYUP: u32 = 0x0105;
#[cfg(target_os = "linux")]
const KEY_ALT_CONTEXT: usize = 1 << 29;

#[cfg(target_os = "linux")]
fn host_key_message(key: u32, alt: bool, released: bool) -> (u32, usize) {
    let message = match (alt || matches!(key, 0x12 | 0x79), released) {
        (true, false) => WM_SYSKEYDOWN,
        (true, true) => WM_SYSKEYUP,
        (false, false) => WM_KEYDOWN,
        (false, true) => WM_KEYUP,
    };
    let context = if alt { KEY_ALT_CONTEXT } else { 0 };
    let transition = if released { 0xc000_0000 } else { 0 };
    (message, key_message_bits(key) | context | transition)
}

#[cfg(all(target_os = "linux", test))]
#[test]
fn host_alt_and_f10_messages_have_distinct_accelerator_contexts() {
    for (key, alt, released, expected, context) in [
        (b'A' as u32, false, false, WM_KEYDOWN, 0),
        (b'A' as u32, true, false, WM_SYSKEYDOWN, KEY_ALT_CONTEXT),
        (b'A' as u32, true, true, WM_SYSKEYUP, KEY_ALT_CONTEXT),
        (0x79, false, false, WM_SYSKEYDOWN, 0),
        (0x12, false, false, WM_SYSKEYDOWN, 0),
    ] {
        let (message, data) = host_key_message(key, alt, released);
        assert_eq!(message, expected);
        assert_eq!(data & KEY_ALT_CONTEXT, context);
        assert_eq!(data & 0xc000_0000 != 0, released);
    }
}

/// Translate raw host X11 events into queued guest messages.
#[cfg(target_os = "linux")]
fn drain_host_events() {
    linux_timers::pump();
    linux_power_notifications::pump();
    linux_device_notifications::pump();
    linux_buffered_paint::pump_animations();
    use linux_edit::PointerAction;
    use mead_host::linux_x11::{HostEvent, HostEventKind};
    linux_listview::refresh_visible_text();
    linux_bars::refresh_labels();
    linux_ui::present_dirty();
    let mut occlusion_changed = false;
    for event in mead_host::linux_x11::poll_events() {
        if linux_ui::popup::route(event) || crate::shell32::tray::route(event)
            || crate::ole::drag_drop::route(event)
        {
            continue;
        }
        let Some(hwnd) = mead_host::linux_x11::hwnd_for_xid(event.xid) else {
            continue;
        };
        let HostEvent {
            kind,
            param: button_or_vk,
            mut x,
            mut y,
            modifiers,
            ..
        } = event;
        if linux_dialog_template::active().is_some_and(|active| active != hwnd)
            && !matches!(kind, HostEventKind::Expose | HostEventKind::Resize { .. } | HostEventKind::VisibilityChanged | HostEventKind::Minimized(_) | HostEventKind::Maximized(_)) {
            continue;
        }
        let mut mouse_screen = None;
        if let HostEventKind::MouseMove { screen, .. } | HostEventKind::MouseDown { screen, .. }
            | HostEventKind::MouseUp { screen, .. } = kind
        {
            let position = clip_host_pointer_event(hwnd, screen);
            x = x.saturating_add(position[0].saturating_sub(screen[0]));
            y = y.saturating_add(position[1].saturating_sub(screen[1]));
            mouse_screen = Some(position);
            linux_send_input::remember_pointer(position, false);
        }
        let modifiers = modifiers | HOST_EXTRA_BUTTONS.load(std::sync::atomic::Ordering::Relaxed);
        match kind {
            HostEventKind::Destroyed => {},
            HostEventKind::VisibilityChanged => occlusion_changed = true,
            HostEventKind::Maximized(maximized) => {
                if let Some(window) = WINDOWS.lock().unwrap().iter_mut()
                    .find(|window| window.hwnd == hwnd && !window.destroying)
                {
                    window.ui.size_state_pending |= maximized != (window.style & 0x0100_0000 != 0);
                    if maximized {
                        window.style |= 0x0100_0000;
                    } else {
                        window.style &= !0x0100_0000;
                    }
                }
            }
            HostEventKind::Minimized(minimized) => {
                let mut windows = WINDOWS.lock().unwrap();
                if let Some(window) = windows.iter_mut().find(|window| {
                    window.hwnd == hwnd && !window.destroying && window.style & 0x1000_0000 != 0
                }) {
                    const MINIMIZED: u32 = 0x2000_0000;
                    if minimized != (window.style & MINIMIZED != 0) {
                        window.ui.size_state_pending = true;
                        if minimized {
                            window.ui.restore_to_maximized = window.style & 0x0100_0000 != 0;
                            window.style |= MINIMIZED;
                        } else {
                            window.style &= !MINIMIZED;
                            window.ui.dirty = true;
                        }
                    }
                    occlusion_changed = true;
                }
            }
            HostEventKind::Expose => {
                mead_host::linux_x11::restore_guest_frame(hwnd);
                if let Some(window) = WINDOWS.lock().unwrap().iter_mut().find(|window| window.hwnd == hwnd) {
                    window.ui.dirty = true;
                    linux_gdi::invalidate(window, None, false);
                }
            }
            HostEventKind::Resize { width, height } => linux_ui::resize(hwnd, (width, height)),
            HostEventKind::CloseRequested => post_queued(hwnd, WM_CLOSE, 0, 0),
            HostEventKind::Focus(active) => {
                linux_hotkeys::reset_keys();
                post_queued(hwnd, 0x0086, usize::from(active), 0); // WM_NCACTIVATE
                post_queued(hwnd, 0x0006, usize::from(active), 0); // WM_ACTIVATE
                let target = linux_edit::key_target(hwnd);
                if active {
                    if linux_edit::focus() != target {
                        let previous = linux_edit::set_focus(target);
                        post_queued(target, 0x0007, previous, 0); // WM_SETFOCUS
                    }
                } else if linux_edit::focus() == target {
                    linux_edit::set_focus(0);
                    post_queued(target, 0x0008, 0, 0); // WM_KILLFOCUS
                }
            }

            HostEventKind::KeyDown { text, shift, control, alt } => {
                if linux_hotkeys::press(button_or_vk, modifiers) {
                    continue;
                }
                if button_or_vk != 0x1b || !linux_ui::dismiss_menu(hwnd) {
                    let (message, bits) = host_key_message(button_or_vk, alt, false);
                    let data = (text.map_or(0, |ch| ch as usize) << 32)
                        | if shift { linux_edit::KEY_SHIFT } else { 0 }
                        | if control { linux_edit::KEY_CONTROL } else { 0 };
                    post_queued(linux_edit::key_target(hwnd), message, button_or_vk as usize, (data | bits) as isize);
                }
            }
            HostEventKind::KeyUp { alt } => {
                linux_hotkeys::release(button_or_vk);
                let (message, bits) = host_key_message(button_or_vk, alt, true);
                post_queued(linux_edit::key_target(hwnd), message, button_or_vk as usize, bits as u32 as i32 as isize);
            }
            HostEventKind::MouseMove { timestamp, .. } => {
                if POINTER_CAPTURE.get() != 0 || LEFT_DRAG_TARGET.get() != 0 || !linux_ui::menu_motion(hwnd, x, y) && !linux_edit::mouse(hwnd, x, y, PointerAction::Move) {
                    post_host_pointer(hwnd, WM_MOUSEMOVE, x, y, modifiers, timestamp, false);
                }
            }
            HostEventKind::MouseDown { timestamp, screen } => {
                let screen = mouse_screen.unwrap_or(screen);
                if post_host_extra_button(hwnd, [x, y], modifiers, button_or_vk, Some(timestamp)) {
                    continue;
                }
                if button_or_vk == 1 && (linux_ui::mouse_button(hwnd, x, y, true)
                    || (POINTER_CAPTURE.get() == 0 && linux_bars::pointer(hwnd, x, y, true))
                    || linux_tabs::pointer(hwnd, x, y, true)
                    || linux_edit::mouse(hwnd, x, y, PointerAction::Press { extend_selection: modifiers & 1 != 0 })
                    || linux_listbox::pointer(hwnd, x, y, None)
                    || linux_listview::pointer(hwnd, x, y, None)
                    || linux_treeview::pointer(hwnd, x, y, None)) {
                    LAST_POINTER_CLICK.set(None);
                    continue;
                }
                if matches!(button_or_vk, 4 | 5) && (linux_edit::mouse(hwnd, x, y, PointerAction::Scroll { up: button_or_vk == 4 })
                    || linux_listbox::pointer(hwnd, x, y, Some(button_or_vk == 4))
                    || linux_listview::pointer(hwnd, x, y, Some(button_or_vk == 4))
                    || linux_treeview::pointer(hwnd, x, y, Some(button_or_vk == 4))) {
                    LAST_POINTER_CLICK.set(None);
                    continue;
                }
                if post_host_wheel(hwnd, screen, modifiers, button_or_vk) {
                    LAST_POINTER_CLICK.set(None);
                    continue;
                }
                let message = match button_or_vk {
                    1 => WM_LBUTTONDOWN,
                    2 => WM_MBUTTONDOWN,
                    3 => WM_RBUTTONDOWN,
                    _ => continue,
                };
                post_host_pointer(hwnd, message, x, y, modifiers, timestamp, true);
            }
            HostEventKind::MouseUp { timestamp, .. } => {
                if post_host_extra_button(hwnd, [x, y], modifiers, button_or_vk, None) {
                    continue;
                }
                if button_or_vk == 1 && POINTER_CAPTURE.get() == 0 && LEFT_DRAG_TARGET.get() == 0 && (linux_ui::mouse_button(hwnd, x, y, false)
                    || linux_bars::pointer(hwnd, x, y, false)
                    || linux_tabs::pointer(hwnd, x, y, false)
                    || linux_edit::mouse(hwnd, x, y, PointerAction::Release)) {
                    continue;
                }
                if matches!(button_or_vk, 4 | 5) {
                    continue;
                }
                let message = match button_or_vk {
                    1 => WM_LBUTTONUP,
                    2 => WM_MBUTTONUP,
                    3 => WM_RBUTTONUP,
                    _ => continue,
                };
                post_host_pointer(hwnd, message, x, y, modifiers, timestamp, false);
            }
        }
    }
    if occlusion_changed {
        crate::d3d12::notify_occlusion_change();
    }
    linux_ui::dispatch_host_resizes();
    linux_listview::refresh_visible_text();
    linux_bars::refresh_labels();
    linux_ui::present_dirty();
}

/// Fill a guest `MSG` buffer (x64 layout: hwnd@0x00, message@0x08,
/// wParam@0x10, lParam@0x18, time@0x20, pt@0x24).
#[cfg(target_os = "linux")]
unsafe fn fill_message_buffer(
    message: *mut u8,
    queued: QueuedMessage,
) {
    unsafe {
        if message.is_null() {
            return;
        }
        linux_pointer::receive(queued);
        LAST_MESSAGE_TIME.set(queued.time);
        MESSAGE_EXTRA_INFO.set(queued.extra);
        LAST_MESSAGE_POS.set(pack_mouse_lparam(queued.point[0], queued.point[1]) as u32);
        message.cast::<usize>().write_unaligned(queued.hwnd);
        message.add(8).cast::<u32>().write_unaligned(queued.message);
        message.add(0x10).cast::<usize>().write_unaligned(queued.wp);
        message.add(0x18).cast::<isize>().write_unaligned(queued.lp);
        message
            .add(0x20)
            .cast::<u32>()
            .write_unaligned(queued.time);
        message.add(0x24).cast::<[i32; 2]>().write_unaligned(queued.point);
        message.add(0x2c).cast::<u32>().write_unaligned(0);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod message_time_tests {
    use super::*;

    #[test]
    fn get_message_waits_for_a_thread_message_without_a_window() {
        let (started, thread) = std::sync::mpsc::channel();
        let (finished, result) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut buffer = [0u8; 48];
            started.send(crate::kernel32::GetCurrentThreadId()).unwrap();
            let status = unsafe { GetMessageW(buffer.as_mut_ptr(), usize::MAX, 0, 0) };
            finished.send((status, u32::from_le_bytes(buffer[8..12].try_into().unwrap()))).unwrap();
        });
        let thread = thread.recv().unwrap();
        let early = result.recv_timeout(std::time::Duration::from_millis(40));
        assert_eq!(early, Err(std::sync::mpsc::RecvTimeoutError::Timeout));
        assert_eq!(PostThreadMessageA(thread, WM_QUIT, 0, 0), 1);
        assert_eq!(result.recv_timeout(std::time::Duration::from_secs(2)).unwrap(), (0, WM_QUIT));
        worker.join().unwrap();
    }

    #[test]
    fn retrieval_reports_the_message_timestamp_on_its_thread() {
        let queued = QueuedMessage { seen: 0, thread: 0, hwnd: 0, message: 1, wp: 0, lp: 0, time: 0xfedc_ba98, extra: 0, point: [-20, 30], pointer: None };
        let mut buffer = [0u8; 48];
        unsafe { fill_message_buffer(buffer.as_mut_ptr(), queued) };
        assert_eq!(u32::from_le_bytes(buffer[32..36].try_into().unwrap()), queued.time);
        assert_eq!(GetMessageTime() as u32, queued.time);
        assert_eq!(GetMessagePos(), 0x001e_ffec);
        assert_eq!(&buffer[36..44], &[236, 255, 255, 255, 30, 0, 0, 0]);
        assert_eq!(std::thread::spawn(|| GetMessagePos()).join().unwrap(), 0);
        assert_eq!(std::thread::spawn(|| GetMessageTime()).join().unwrap(), 0);
        assert_eq!(SetMessageExtraInfo(-17), 0);
        assert_eq!(GetMessageExtraInfo(), -17);
        assert_eq!(std::thread::spawn(|| GetMessageExtraInfo()).join().unwrap(), 0);
        assert_eq!(SetMessageExtraInfo(0), -17);
    }

    #[test]
    fn thread_message_cannot_be_retrieved_from_another_threads_queue() {
        const MESSAGE: u32 = 0x8001;
        let thread = crate::kernel32::GetCurrentThreadId();
        post_queued(0, MESSAGE, 11, 0);
        std::thread::spawn(move || {
            assert!(queued_message(usize::MAX, MESSAGE, MESSAGE, true).is_none());
            assert_eq!(PostThreadMessageW(thread, MESSAGE, 22, 0), 1);
        }).join().unwrap();
        assert_eq!(queued_message(usize::MAX, MESSAGE, MESSAGE, true).unwrap().wp, 11);
        assert_eq!(queued_message(usize::MAX, MESSAGE, MESSAGE, true).unwrap().wp, 22);
    }
}

/// The guest wndproc registered for `hwnd`, if any.
#[cfg(not(windows))]
fn wndproc_for(hwnd: usize) -> Option<usize> {
    GUEST_WINDOW_PROCS
        .lock()
        .unwrap()
        .iter()
        .find_map(|(registered, wnd_proc)| (*registered == hwnd).then_some(*wnd_proc))
}

/// Call a guest wndproc and drop the registration on `WM_NCDESTROY`.
#[cfg(not(windows))]
fn dispatch_to_wndproc(hwnd: usize, message: u32, wp: usize, lp: isize) -> isize {
    #[cfg(target_os = "linux")]
    return linux_subclass::dispatch(hwnd, message, wp, lp);
    #[cfg(not(target_os = "linux"))]
    dispatch_window_message(hwnd, message, wp, lp)
}

#[cfg(not(windows))]
fn dispatch_window_message(hwnd: usize, message: u32, wp: usize, lp: isize) -> isize {
    #[cfg(target_os = "linux")]
    if let Some(result) = linux_tabs::message(hwnd, message, wp, lp) {
        return result;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = linux_treeview::message(hwnd, message, wp, lp) {
        return result;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = linux_ui::combo_message(hwnd, message, wp, lp) {
        return result;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = linux_ui::button_message(hwnd, message, wp) {
        return result;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = linux_edit::message(hwnd, message, wp, lp) {
        return result;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = linux_progress::message(hwnd, message, wp, lp) {
        return result;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = linux_listbox::message(hwnd, message, wp, lp) {
        return result;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = linux_listview::message(hwnd, message, wp, lp) {
        return result;
    }
    #[cfg(target_os = "linux")]
    if let Some(result) = linux_bars::message(hwnd, message, wp, lp) {
        return result;
    }
    #[cfg(target_os = "linux")]
    let lp = if matches!(message, WM_KEYDOWN | WM_SYSKEYDOWN) { lp as u32 as i32 as isize } else { lp };
    let Some(wnd_proc) = wndproc_for(hwnd) else {
        #[cfg(target_os = "linux")]
        if matches!(message, 0x000c..=0x000e) {
            return DefWindowProcW(hwnd, message, wp, lp);
        }
        #[cfg(target_os = "linux")]
        if message == WM_PAINT {
            return DefWindowProcW(hwnd, message, wp, lp);
        }
        rt::log!(format_args!(
            "DispatchMessageW(hwnd=0x{hwnd:X}, msg=0x{message:X}) -> 0 (no wndproc)"
        ));
        return 0;
    };
    let result = unsafe { call_guest_win64(wnd_proc, hwnd, message as usize, wp, lp as usize) };
    #[cfg(target_os = "linux")]
    if result == 0
        && matches!(message, WM_PAINT | WM_CLOSE | 0x0014)
        && WINDOWS.lock().unwrap().iter().any(|window| {
            window.hwnd == hwnd && window.class == DIALOG_CLASS
        })
    {
        return DefWindowProcW(hwnd, message, wp, lp);
    }
    if message == WM_NCDESTROY {
        GUEST_WINDOW_PROCS
            .lock()
            .unwrap()
            .retain(|(registered, _)| *registered != hwnd);
    }
    result as isize
}

#[cfg(not(windows))]
#[cfg(target_os = "linux")]
type X86Callbacks = (
    usize,
    unsafe fn(usize, u32, [usize; 4]) -> usize,
    unsafe fn(usize, u32, &[u32]),
);

#[cfg(target_os = "linux")]
thread_local! {
    static X86_WINDOW_CALLBACK: std::cell::Cell<Option<X86Callbacks>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(target_os = "linux")]
pub unsafe fn with_x86_window_callback<T>(
    context: usize,
    callback: unsafe fn(usize, u32, [usize; 4]) -> usize,
    general_callback: unsafe fn(usize, u32, &[u32]),
    run: impl FnOnce() -> T,
) -> T {
    struct Restore(Option<X86Callbacks>);
    impl Drop for Restore {
        fn drop(&mut self) { X86_WINDOW_CALLBACK.set(self.0); }
    }
    let _restore = Restore(X86_WINDOW_CALLBACK.replace(Some((context, callback, general_callback))));
    run()
}

/// Dispatch an architecture-appropriate guest window callback.
pub(crate) unsafe fn call_guest_win64(callback: usize, a0: usize, a1: usize, a2: usize, a3: usize) -> usize {
    #[cfg(target_os = "linux")]
    if let Some((context, dispatch, _)) = X86_WINDOW_CALLBACK.get() {
        if let Ok(address) = u32::try_from(callback) {
            return unsafe { dispatch(context, address, [a0, a1, a2, a3]) };
        }
    }
    let callback: unsafe extern "win64" fn(usize, usize, usize, usize) -> usize =
        unsafe { std::mem::transmute(callback) };
    unsafe { callback(a0, a1, a2, a3) }
}

/// `RegisterClassExW` — record the class and assign a stable atom.
///
/// Return zero means failure and the guest would abort, so every
/// registration yields a fresh atom in the registered region (0xC000+).
///
/// `WNDCLASSEXW` on x64 (MSVC alignment): `0x00` cbSize, `0x04` style,
/// `0x08` wndproc, `0x10` class extra, `0x14` window extra, `0x18` instance,
/// `0x20` icon, `0x28` cursor, `0x30` background, `0x38` menu name,
/// `0x40` class name, `0x48` small icon.
pub unsafe extern "win64" fn RegisterClassExW(wnd_class: *const u8) -> u16 {
    #[cfg(not(windows))]
    let synthetic_atom = NEXT_CLASS_ATOM.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    #[cfg(windows)]
    let synthetic_atom = NEXT_CLASS_ATOM.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let (name, style, window_proc, menu_name) = if wnd_class.is_null() {
        (String::new(), 0u32, 0usize, 0usize)
    } else {
        let class_bytes = wnd_class;
        let style = unsafe { class_bytes.add(0x04).cast::<u32>().read() };
        let window_proc = unsafe { class_bytes.add(0x08).cast::<usize>().read() };
        let menu_name = unsafe { class_bytes.add(0x38).cast::<usize>().read() };
        let name_ptr = unsafe { class_bytes.add(0x40).cast::<usize>().read() };
        let name = if name_ptr >= 0x1_0000 {
            unsafe { rt::wide_to_string(name_ptr as *const u16) }.unwrap_or_default()
        } else {
            // MAKEINTATOM: the low word is the atom itself.
            format!("#{}", name_ptr & 0xFFFF)
        };
        (name, style, window_proc, menu_name)
    };
    #[cfg(windows)]
    let atom = if wnd_class.is_null() {
        synthetic_atom
    } else {
        let mut host_class = [0u8; 0x58];
        unsafe {
            std::ptr::copy_nonoverlapping(wnd_class, host_class.as_mut_ptr(), 0x50);
            // Clear `lpszMenuName` on the host class: the guest's `hInstance` is manually mapped
            // (`0x140000000`), so host `CreateWindowExW` would fail if it tried to load the class
            // menu through the Windows kernel loader. `CreateWindowExW` loads `menu_name` from
            // `mead`'s parsed `.rsrc`/`.mui` tree instead.
            host_class.as_mut_ptr().add(0x38).cast::<usize>().write(0);
            if window_proc != 0 {
                host_class
                    .as_mut_ptr()
                    .add(0x08)
                    .cast::<usize>()
                    .write(guest_window_proc_proxy as *const () as usize);
            }
        }
        let host_atom = unsafe { host_register_class_ex_w(host_class.as_ptr()) };
        refresh_guest_tls_after_host_call();
        if host_atom != 0 {
            host_atom as u32
        } else {
            // The class may already be registered by a previous event loop;
            // CreateWindowExW resolves it by the stored class name as usual.
            rt::log!(format_args!(
                "host RegisterClassExW({name:?}) failed; retain mead atom"
            ));
            synthetic_atom
        }
    };
    #[cfg(not(windows))]
    let atom = synthetic_atom;
    let registration = (!wnd_class.is_null()).then(|| {
        let bytes = unsafe { wnd_class.cast::<[u8; 0x50]>().read_unaligned() };
        let menu = if menu_name >= 0x1_0000 {
            let menu = unsafe { rt::wide_to_string(menu_name as *const u16) }.unwrap_or_default();
            Some(menu.encode_utf16().chain([0]).collect())
        } else {
            None
        };
        ClassRegistration { bytes, name: name.encode_utf16().chain([0]).collect(), menu }
    });
    if let Ok(mut classes) = CLASSES.lock() {
        classes.push(WindowClass {
            atom,
            name: name.clone(),
            style,
            window_proc,
            menu_name: registration.as_ref().and_then(|data| data.menu.as_ref())
                .map_or(menu_name, |menu| menu.as_ptr() as usize),
            registration,
        });
    }
    rt::log!(format_args!(
        "RegisterClassExW(name={name:?}, style=0x{style:X}, wndproc=0x{window_proc:X}) -> atom 0x{atom:X}"
    ));
    atom as u16
}

/// Adapt WNDCLASSW to the extended registration used by the class registry.
pub unsafe extern "win64" fn RegisterClassW(wnd_class: *const u8) -> u16 {
    if wnd_class.is_null() {
        return 0;
    }
    let mut extended = [0usize; 10];
    let class = extended.as_mut_ptr().cast::<u8>();
    unsafe {
        std::ptr::copy_nonoverlapping(wnd_class, class, 0x48);
        let style = wnd_class.cast::<u32>().read_unaligned();
        class.cast::<u32>().write(0x50);
        class.add(4).cast::<u32>().write(style);
        RegisterClassExW(class)
    }
}

/// Look up the original guest class attributes by name or atom.
pub unsafe extern "win64" fn GetClassInfoExW(
    instance: usize, name: *const u16, info: *mut u8,
) -> i32 {
    if name.is_null() || info.is_null() {
        return 0;
    }
    let raw = name as usize;
    let name_text = if raw >= 0x1_0000 { unsafe { rt::wide_to_string(name) } } else { None };
    let classes = CLASSES.lock().unwrap();
    if let Some(registration) = classes.iter().rev().find_map(|class| {
        let matches = if let Some(name) = &name_text {
            class.name.eq_ignore_ascii_case(name)
        } else {
            class.atom as usize == raw
        };
        let registration = class.registration.as_ref().filter(|_| matches)?;
        let owner = usize::from_le_bytes(registration.bytes[0x18..0x20].try_into().unwrap());
        (owner == instance).then_some(registration)
    }) {
        unsafe {
            info.cast::<[u8; 0x50]>().write_unaligned(registration.bytes);
            info.add(0x40).cast::<usize>().write_unaligned(registration.name.as_ptr() as usize);
            if let Some(menu) = &registration.menu {
                info.add(0x38).cast::<usize>().write_unaligned(menu.as_ptr() as usize);
            }
        }
        return 1;
    }
    drop(classes);
    #[cfg(windows)]
    {
        let result = unsafe { host_get_class_info_ex_w(instance, name, info) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(not(windows))]
    {
        rt::set_guest_last_error(1411); // ERROR_CLASS_DOES_NOT_EXIST
        0
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetClassInfoW(instance: usize, name: *const u16, info: *mut u8) -> i32 {
    if info.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let mut extended = [0u8; 80];
    extended[..4].copy_from_slice(&80u32.to_le_bytes());
    if unsafe { GetClassInfoExW(instance, name, extended.as_mut_ptr()) } == 0 {
        return 0;
    }
    // WNDCLASS and WNDCLASSEX share the pointer-aligned fields after style.
    let style = u32::from_le_bytes(extended[4..8].try_into().unwrap());
    unsafe {
        info.cast::<u64>().write_unaligned(u64::from(style));
        std::ptr::copy_nonoverlapping(extended.as_ptr().add(8), info.add(8), 64);
    }
    1
}

/// Resolve a class by atom id or by (wide) name pointer.
unsafe fn find_class(id_or_name: *const u16) -> Option<WindowClass> {
    let raw = id_or_name as usize;
    let classes = CLASSES.lock().ok()?;
    if raw < 0x1_0000 {
        let atom = (raw & 0xFFFF) as u32;
        return classes.iter().find(|class| class.atom == atom).cloned();
    }
    let name = unsafe { rt::wide_to_string(id_or_name) }.unwrap_or_default();
    if let Some(found) = classes
        .iter()
        .find(|class| class.name.eq_ignore_ascii_case(&name))
        .cloned()
    {
        return Some(found);
    }
    drop(classes);

    // Built-in Win32 system control classes (`BUTTON`, `STATIC`, `EDIT`, etc.)
    // and `COMCTL32` common control classes (`msctls_statusbar32`, `msctls_progress32`, etc.)
    // are pre-registered by USER32/COMCTL32 and use native control WndProcs (`window_proc = 0`).
    let builtin_atom = match name.to_ascii_uppercase().as_str() {
        "#32770" => Some(DIALOG_CLASS),
        "BUTTON" => Some(BUTTON_CLASS),
        "EDIT" => Some(0x8081),
        "STATIC" => Some(STATIC_CLASS),
        "LISTBOX" => Some(LISTBOX_CLASS),
        "SCROLLBAR" => Some(0x8084),
        "COMBOBOX" => Some(COMBOBOX_CLASS),
        "MDICLIENT" => Some(0x8086),
        "MSCTLS_STATUSBAR32" => Some(0x8090),
        "MSCTLS_PROGRESS32" => Some(PROGRESS_CLASS),
        "MSCTLS_TRACKBAR32" => Some(0x8092),
        "MSCTLS_UPDOWN32" => Some(0x8093),
        "SYSLISTVIEW32" => Some(0x8094),
        "SYSTREEVIEW32" => Some(0x8095),
        "SYSTABCONTROL32" => Some(0x8096),
        "TOOLBARWINDOW32" => Some(0x8097),
        "COMBOBOXEX32" => Some(0x8098),
        "REBARWINDOW32" => Some(0x8099),
        "TOOLTIPS_CLASS32" => Some(0x8098),
        #[cfg(target_os = "linux")]
        "SYSLINK" => Some(SYSLINK_CLASS),
        _ => None,
    };
    builtin_atom.map(|atom| WindowClass {
        atom,
        name,
        style: 0,
        window_proc: 0,
        menu_name: 0,
        registration: None,
    })
}

/// `CreateWindowExW` — create a token window and run the creation sequence.
///
/// Real window creation dispatches `WM_NCCREATE`, `WM_NCCALCSIZE` and
/// `WM_CREATE` to the class's window proc with a `CREATESTRUCTW` whose
/// `lpCreateParams` is the caller's parameter. winit's `Window` state is
/// filled in exactly there; skipping the dispatch leaves `initdata.window`
/// `None` and the guest unwraps into a panic.
///
/// `CREATESTRUCTW` on x64: `0x00` lpCreateParams, `0x08` instance,
/// `0x10` menu, `0x18` parent, `0x20` cy, `0x24` cx, `0x28` y, `0x2C` x,
/// `0x30` style, `0x38` name, `0x40` class, `0x48` ex style.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn CreateWindowExW(
    ex_style: u32,
    class_name: *const u16,
    window_name: *const u16,
    style: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    parent: usize,
    menu: usize,
    instance: usize,
    param: usize,
) -> usize {
    #[cfg(target_os = "linux")]
    let interactive = {
        imm::register_thread();
        linux_input_groups::register_queue();
        linux_desktop::interactive()
    };
    #[cfg(target_os = "linux")]
    if !interactive && style & 0x1000_0000 != 0 {
        // A child can carry WS_VISIBLE under a hidden window on its own
        // desktop. The ancestor keeps it hidden and no host window is made.
        let hidden_local_parent = style & WS_CHILD != 0
            && parent != 0
            && parent != GetDesktopWindow()
            && IsWindow(parent) != 0
            && IsWindowVisible(parent) == 0;
        if !hidden_local_parent {
            rt::set_guest_last_error(5);
            return 0;
        }
    }
    let class = unsafe { find_class(class_name) };
    let Some(class) = class else {
        rt::log!(format_args!(
            "CreateWindowExW(class 0x{:X}) -> 0 (unregistered class)",
            class_name as usize
        ));
        rt::set_guest_last_error(1407); // ERROR_CANNOT_FIND_WND_CLASS
        return 0;
    };
    let title = unsafe { rt::wide_to_string(window_name) }.unwrap_or_default();
    #[cfg_attr(not(windows), allow(unused_variables))]
    let effective_menu =
        if menu == 0 && (style & WS_CHILD) == 0 && class.menu_name != 0 {
            unsafe { LoadMenuW(instance, class.menu_name as *const u16) }
        } else {
            menu
        };
    #[cfg(windows)]
    let window = PENDING_GUEST_WINDOW_PROC.with(|pending| {
        let previous = pending.replace(class.window_proc);
        let window = unsafe {
            host_create_window_ex_w(
                ex_style,
                class_name,
                window_name,
                style,
                x,
                y,
                width,
                height,
                parent,
                effective_menu,
                instance,
                param,
            )
        };
        pending.set(previous);
        window
    });
    #[cfg(windows)]
    if class.window_proc != 0 {
        let mut procedures = GUEST_WINDOW_PROCS.lock().unwrap();
        if let Some(entry) = procedures.iter_mut().find(|(hwnd, _)| *hwnd == window) {
            entry.1 = class.window_proc;
        } else {
            procedures.push((window, class.window_proc));
        }
    }
    #[cfg(windows)]
    refresh_guest_tls_after_host_call();
    #[cfg(not(windows))]
    let window = NEXT_HWND.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    if window == 0 {
        rt::log!(format_args!(
            "host CreateWindowExW({:?}) failed",
            class.name
        ));
        return 0;
    }

    #[cfg(not(windows))]
    if class.window_proc != 0 {
        GUEST_WINDOW_PROCS
            .lock()
            .unwrap()
            .push((window, class.window_proc));
    }

    #[cfg(windows)]
    if mead_rt::trace_enabled("MEAD_TRACE_WINDOW") && !title.is_empty() {
        let mut rect = [0i32; 4];
        let result = unsafe { host_get_client_rect(window, rect.as_mut_ptr().cast()) };
        rt::log!(format_args!(
            "host client rect after CreateWindowExW({title:?}): result={result}, {}x{}",
            rect[2] - rect[0],
            rect[3] - rect[1]
        ));
    }

    #[cfg(target_os = "linux")]
    let height_pixels = if class.atom == COMBOBOX_CLASS && style & 3 >= 2 {
        26
    } else if height <= 0 || class.atom == linux_bars::COMBO {
        linux_bars::height(class.atom).unwrap_or(height)
    } else { height };
    #[cfg(not(target_os = "linux"))]
    let height_pixels = height;

    // WM_CREATE can create controls and look up their parent synchronously.
    #[cfg(not(windows))]
    WINDOWS.lock().unwrap().push(Window {
        hwnd: window,
        #[cfg(target_os = "linux")]
        owner_thread: crate::kernel32::GetCurrentThreadId(),
        #[cfg(target_os = "linux")]
        shutdown_block_reason: None,
        #[cfg(target_os = "linux")]
        dpi_context: GetThreadDpiAwarenessContext(),
        #[cfg(target_os = "linux")]
        message_activity: MESSAGE_ACTIVITY.with(std::sync::Arc::clone),
        #[cfg(target_os = "linux")]
        owner_window: if style & WS_CHILD == 0 && parent != HWND_MESSAGE { parent } else { 0 },
        #[cfg(target_os = "linux")]
        control_class: match class.name.to_ascii_lowercase().as_str() {
            "tbutton" | "tnewbutton" | "tcheckbox" | "tnewcheckbox" | "tradiobutton" | "tnewradiobutton" => BUTTON_CLASS,
            "tstatictext" | "tnewstatictext" | "syslink" => STATIC_CLASS,
            "tcombobox" | "tnewcombobox" => COMBOBOX_CLASS,
            _ => class.atom,
        },
        class: class.atom,
        parent: (style & WS_CHILD != 0).then_some(parent),
        control_id: if style & WS_CHILD != 0 { menu as i32 } else { 0 },
        style,
        bounds: [x, y, x.saturating_add(width), y.saturating_add(height_pixels)],
        #[cfg(target_os = "linux")]
        normal_bounds: {
            let left = if x == i32::MIN { 0 } else { x };
            let top = if y == i32::MIN { 0 } else { y };
            [left, top, left.saturating_add(width), top.saturating_add(height_pixels)]
        },
        text: title.encode_utf16().collect(),
        destroying: false,
        #[cfg(target_os = "linux")]
        ui: {
            let mut ui = linux_ui::WindowUi::for_class(class.atom);
            if style & WS_CHILD == 0 && GetThreadDpiAwarenessContext() == -4 {
                ui.nonclient_dpi = Some(GetDpiForWindow(window));
            }
            ui
        },
        #[cfg(target_os = "linux")]
        paint: {
            let mut paint = linux_gdi::PaintState::default();
            let name = class.name.as_str();
            if name.starts_with('T') && (name.ends_with("Form") || matches!(name, "TPanel" | "TNewNotebookPage" | "TNewNotebook")) {
                paint.background = Some(0xf0f0f0);
            }
            paint
        },
        #[cfg(target_os = "linux")]
        edit: (class.atom == linux_edit::EDIT_CLASS || matches!(class.name.to_ascii_lowercase().as_str(), "richedit20w" | "tricheditviewer" | "tedit" | "tnewedit") || class.atom == COMBOBOX_CLASS && style & 3 == 2).then(linux_edit::Edit::default),
        #[cfg(target_os = "linux")]
        progress: (class.atom == PROGRESS_CLASS).then(linux_progress::Progress::default),
        #[cfg(target_os = "linux")]
        listbox: if class.atom == LISTBOX_CLASS || class.name.to_ascii_lowercase().ends_with("listbox") {
            linux_listbox::ListBox::new(style)
        } else {
            None
        },
        #[cfg(target_os = "linux")]
        listview: (class.atom == linux_listview::CLASS).then(linux_listview::ListView::default),
        #[cfg(target_os = "linux")]
        bar: linux_bars::height(class.atom).map(|_| linux_bars::Bar::default()),
        #[cfg(target_os = "linux")]
        window_longs: [(-20, ex_style as i32 as isize), (-6, instance as isize)].into(),
        #[cfg(target_os = "linux")]
        properties: Default::default(),
    });

    #[cfg(target_os = "linux")]
    if style & WS_CHILD != 0 {
        linux_ui::invalidate(&mut WINDOWS.lock().unwrap(), parent);
    } else if effective_menu != 0 {
        linux_ui::set_menu(window, effective_menu);
    }

    // CREATESTRUCTW in host memory (the guest only reads it).
    #[cfg(not(windows))]
    #[repr(C)]
    struct CreateStruct {
        create_params: usize,
        instance: usize,
        menu: usize,
        parent: usize,
        height: i32,
        width: i32,
        y: i32,
        x: i32,
        style: u32,
        _padding: u32,
        name_ptr: usize,
        class_ptr: usize,
        ex_style: u32,
        _padding2: u32,
    }
    #[cfg(not(windows))]
    let mut create_struct = CreateStruct {
        create_params: param,
        instance,
        menu: effective_menu,
        parent,
        height,
        width,
        y,
        x,
        style,
        _padding: 0,
        name_ptr: window_name as usize,
        class_ptr: class_name as usize,
        ex_style,
        _padding2: 0,
    };
    #[cfg(not(windows))]
    let create_struct = &mut create_struct as *mut CreateStruct as usize;

    #[cfg(not(windows))]
    if class.window_proc != 0 {
        #[cfg(target_os = "linux")]
        let previous_nccreate = NONCLIENT_CREATION.replace(window);
        let _ = unsafe {
            call_guest_win64(
                class.window_proc,
                window,
                WM_NCCREATE as usize,
                0,
                create_struct,
            )
        };
        #[cfg(target_os = "linux")]
        NONCLIENT_CREATION.set(previous_nccreate);
        let mut client = [x, y, x.saturating_add(width), y.saturating_add(height)];
        if let Some(procedure) = wndproc_for(window) {
            let _ = unsafe {
                call_guest_win64(procedure, window, WM_NCCALCSIZE as usize, 0, client.as_mut_ptr() as usize)
            };
        }
        if let Some(procedure) = wndproc_for(window) {
            let _ = unsafe {
                call_guest_win64(procedure, window, WM_CREATE as usize, 0, create_struct)
            };
        }
    }

    // Top-level windows get a real host window so GPU backends can present.
    // The winit event-target class creates a message-only window (0x0 size);
    // those have no host representation.
    #[cfg(target_os = "linux")]
    if interactive && style & WS_CHILD == 0 && parent != HWND_MESSAGE && class.name != "Winit Thread Event Target" {
        let mut windows = WINDOWS.lock().unwrap();
        let Some(entry) = windows.iter_mut().find(|entry| entry.hwnd == window && !entry.destroying)
        else {
            return 0;
        };
        let caption = String::from_utf16_lossy(&entry.text);
        let title_for_host = if entry.ui.suppress_caption { "" } else if caption.is_empty() { "mead guest" } else { &caption };
        let host_w = if width == i32::MIN {
            1024
        } else {
            width.max(1)
        };
        let host_h = if height == i32::MIN {
            768
        } else {
            height.max(1)
        };
        if let Some(host_window) =
            mead_host::linux_x11::create_window(title_for_host, host_w as u32, host_h as u32, entry.style & 0x1000_0000 != 0)
        {
            entry.ui.size = (host_w as u32, host_h as u32);
            entry.ui.dirty = true;
            linux_gdi::invalidate(entry, None, true);
            mead_host::linux_x11::register_guest_window(window, host_window);
            if entry.ui.dwm_margins != [0; 4] {
                apply_dwm_blur(entry);
            }
            if CURSOR_COUNT.get() < 0 || CURRENT_CURSOR.get().is_some() {
                apply_current_cursor(&[window]);
            }
            linux_ui::post_size(entry);
            rt::log!(format_args!(
                "  host window xid 0x{:X} ({}x{})",
                host_window.xid, host_w, host_h
            ));
        }
    }

    rt::log!(format_args!(
        "CreateWindowExW(class={:?}, title={title:?}, style=0x{style:X}, ex=0x{ex_style:X}, {width}x{height} @ ({x},{y})) -> hwnd 0x{window:X}",
        class.name
    ));
    #[cfg(target_os = "linux")]
    if IsWindow(window) != 0 {
        linux_win_events::notify(0x8000, window, 0, 0); // EVENT_OBJECT_CREATE
    }
    window
}

/// `DestroyWindow` — deliver `WM_DESTROY`/`WM_NCDESTROY` on Linux, then drop
/// the token; the host window handles the sequence on Windows.
pub extern "win64" fn DestroyWindow(window: usize) -> i32 {
    #[cfg(target_os = "linux")]
    crate::wtsapi32::forget(window);
    #[cfg(target_os = "linux")]
    linux_caret::forget(window);
    #[cfg(target_os = "linux")]
    unsafe { crate::ole::RevokeDragDrop(window) };
    #[cfg(target_os = "linux")]
    let _ = WINDOW_UPDATE_LOCK.compare_exchange(window, 0, std::sync::atomic::Ordering::Relaxed, std::sync::atomic::Ordering::Relaxed);
    #[cfg(target_os = "linux")]
    for pointer in [&POINTER_CAPTURE, &LEFT_DRAG_TARGET] {
        pointer.with(|target| {
            if target.get() == window {
                target.set(0);
            }
        });
    }

    #[cfg(not(windows))]
    {
        {
            let mut windows = WINDOWS.lock().unwrap();
            let Some(entry) = windows.iter_mut().find(|entry| entry.hwnd == window) else {
                return 0;
            };
            if entry.destroying {
                return 1;
            }
            entry.destroying = true;
        }

        #[cfg(target_os = "linux")]
        linux_hotkeys::forget(window);
        #[cfg(target_os = "linux")]
        crate::shell32::tray::forget(window);
        #[cfg(target_os = "linux")]
        crate::ole::menu::forget(window);
        #[cfg(target_os = "linux")]
        linux_device_notifications::forget(window);
        #[cfg(target_os = "linux")]
        linux_win_events::notify(0x8001, window, 0, 0); // EVENT_OBJECT_DESTROY

        #[cfg(target_os = "linux")]
        remove_clipboard_viewer(window, None);

        #[cfg(target_os = "linux")]
        linux_find_dialog::destroy_owned(window);

        // WM_DESTROY sees live children. WM_NCDESTROY runs after their teardown.
        let wnd_proc = wndproc_for(window);
        if let Some(wnd_proc) = wnd_proc {
            let _ = unsafe { call_guest_win64(wnd_proc, window, WM_DESTROY as usize, 0, 0) };
        }
        let children: Vec<_> = WINDOWS.lock().unwrap().iter()
            .filter(|entry| entry.parent == Some(window))
            .map(|entry| entry.hwnd)
            .collect();
        for child in children {
            DestroyWindow(child);
        }
        if let Some(wnd_proc) = wnd_proc {
            let _ = unsafe { call_guest_win64(wnd_proc, window, WM_NCDESTROY as usize, 0, 0) };
            GUEST_WINDOW_PROCS
                .lock()
                .unwrap()
                .retain(|(registered, _)| *registered != window);
        }
        {
            let mut windows = WINDOWS.lock().unwrap();
            if let Some(index) = windows.iter().position(|entry| entry.hwnd == window) {
                let entry = windows.remove(index);
                #[cfg(target_os = "linux")]
                if let Some(parent) = entry.parent {
                    linux_ui::invalidate(&mut windows, parent);
                }
                #[cfg(target_os = "linux")]
                if entry.ui.menu != 0 {
                    drop(windows);
                    linux_ui::destroy_menu(entry.ui.menu);
                }
            }
        }
        // Windows drops pending messages for destroyed windows.
        MESSAGE_QUEUE
            .lock()
            .unwrap()
            .retain(|queued| queued.hwnd != window);
    }
    #[cfg(target_os = "linux")]
    {
        crate::shell32::change_notify::forget(window);
        imm::forget(window);
        linux_find_dialog::forget(window);
        linux_dialog_template::forget(window);
        linux_timers::forget(window);
        linux_power_notifications::forget(window);
        linux_buffered_paint::forget_animations(window);
        linux_edit::forget(window);
        linux_gdi::destroy_window(window);
        crate::opengl::forget_window(window);
        mead_host::linux_x11::unregister_guest_window(window);
        linux_message_wait::notify();
    }
    #[cfg(windows)]
    {
        let result = unsafe { host_destroy_window(window) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(not(windows))]
    {
        1
    }
}

/// `IsWindow` — check whether the window is live.
pub extern "win64" fn IsWindow(window: usize) -> i32 {
    #[cfg(target_os = "linux")]
    if window == GetDesktopWindow() {
        return 1;
    }
    #[cfg(windows)]
    {
        let result = unsafe { host_is_window(window) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(not(windows))]
    i32::from(WINDOWS.lock().unwrap().iter().any(|entry| entry.hwnd == window))
}

/// `IsWindowVisible` — query the real window state on Windows hosts.
pub extern "win64" fn IsWindowVisible(window: usize) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_is_window_visible(window) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if window == GetDesktopWindow() {
            return 1;
        }
        let windows = WINDOWS.lock().unwrap();
        let mut hwnd = window;
        for _ in 0..windows.len() {
            let Some(entry) = windows.iter().find(|entry| entry.hwnd == hwnd && !entry.destroying) else {
                return 0;
            };
            if entry.style & 0x1000_0000 == 0 {
                return 0;
            }
            let Some(parent) = entry.parent else { return 1 };
            hwnd = parent;
        }
        0
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    IsWindow(window)
}

/// `ShowWindow` — the guest observes success.
pub extern "win64" fn ShowWindow(_window: usize, _command: i32) -> i32 {
    #[cfg(windows)]
    {
        let cmd = if _command == 10 { 1 } else { _command };
        let result = unsafe { host_show_window(_window, cmd) };
        refresh_guest_tls_after_host_call();
        if mead_rt::trace_enabled("MEAD_TRACE_WINDOW") {
            rt::log!(format_args!(
                "ShowWindow(hwnd=0x{_window:X}, command={_command}) -> {result}"
            ));
        }
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if !linux_desktop::interactive() && _command != 0 {
            return 0;
        }
        const VISIBLE: u32 = 0x1000_0000;
        const MINIMIZED: u32 = 0x2000_0000;
        const MAXIMIZED: u32 = 0x0100_0000;
        let mut windows = WINDOWS.lock().unwrap();
        let Some(window) = windows.iter_mut().find(|window| window.hwnd == _window) else { return 0; };
        if mead_rt::trace_enabled("MEAD_TRACE_WINDOW") {
            rt::log!(format_args!("ShowWindow(hwnd=0x{_window:X}, command={_command}, bounds={:?})", window.bounds));
        }
        let previous = window.style & VISIBLE != 0;
        let visible = _command != 0;
        let was_minimized = window.style & MINIMIZED != 0;
        let was_maximized = window.style & MAXIMIZED != 0;
        match _command {
            2 | 6 | 7 | 11 => {
                if !was_minimized {
                    window.ui.restore_to_maximized = was_maximized;
                }
                window.style |= MINIMIZED;
            }
            1 | 3 | 4 | 9 | 10 => window.style &= !MINIMIZED,
            _ => {}
        }
        match _command {
            3 => window.style |= MAXIMIZED,
            1 | 4 | 10 => window.style &= !MAXIMIZED,
            9 if was_minimized && window.ui.restore_to_maximized => window.style |= MAXIMIZED,
            9 => window.style &= !MAXIMIZED,
            _ => {}
        }
        let minimized = window.style & MINIMIZED != 0;
        let maximized = window.style & MAXIMIZED != 0;
        window.ui.size_state_pending |= was_minimized != minimized || was_maximized != maximized;
        if visible { window.style |= VISIBLE; } else { window.style &= !VISIBLE; }
        let xid = mead_host::linux_x11::window_xid(_window);
        if let Some(xid) = xid {
            let host = mead_host::linux_x11::HostWindow { xid };
            if visible && minimized {
                if !previous {
                    mead_host::linux_x11::show_window(host, true);
                }
                if !was_minimized || !previous {
                    mead_host::linux_x11::minimize_window(host);
                }
            } else {
                mead_host::linux_x11::show_window(host, visible);
                if visible && (was_maximized != maximized || (!previous && maximized)) {
                    mead_host::linux_x11::set_guest_maximized(host, maximized);
                }
            }
        }
        linux_ui::invalidate(&mut windows, _window);
        drop(windows);
        if xid.is_none() && visible != previous {
            crate::d3d12::notify_occlusion_change();
        }
        if visible != previous {
            let event = if visible { 0x8002 } else { 0x8003 }; // EVENT_OBJECT_SHOW/HIDE
            linux_win_events::notify(event, _window, 0, 0);
        }
        return i32::from(previous);
    }
    #[allow(unreachable_code)]
    1
}

/// `MoveWindow` — change the position and dimensions of the specified window.
pub extern "win64" fn MoveWindow(
    _window: usize,
    _x: i32,
    _y: i32,
    _width: i32,
    _height: i32,
    _repaint: i32,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_move_window(_window, _x, _y, _width, _height, _repaint) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        let resized = {
            let mut windows = WINDOWS.lock().unwrap();
            if let Some(window) = windows.iter_mut().find(|window| window.hwnd == _window && window.parent.is_some()) {
                let height = if window.class == COMBOBOX_CLASS && window.style & 3 >= 2 {
                    26
                } else if _height == 0 {
                    linux_bars::height(window.class).unwrap_or(0)
                } else { _height.max(0) };
                let width = _width.max(0);
                let [l, t, r, b] = window.bounds;
                window.bounds = [_x, _y, _x.saturating_add(width), _y.saturating_add(height)];
                if let Some(list) = window.listview.as_mut() { list.resized(); }
                linux_bars::layout_bands(&mut windows, _window);
                linux_ui::invalidate(&mut windows, _window);
                (r.saturating_sub(l) != width || b.saturating_sub(t) != height)
                    .then_some((width, height))
            } else if let Some(window) = windows.iter_mut().find(|window| window.hwnd == _window) {
                let width = _width.max(0);
                let height = _height.max(0);
                window.bounds = [_x, _y, _x.saturating_add(width), _y.saturating_add(height)];
                if window.style & 0x2100_0000 == 0 {
                    window.normal_bounds = window.bounds;
                }
                if let Some(xid) = mead_host::linux_x11::window_xid(_window) {
                    mead_host::linux_x11::move_resize_window(
                        mead_host::linux_x11::HostWindow { xid }, _x, _y, width as u32, height as u32,
                    );
                }
                None
            } else { None }
        };
        if let Some((width, height)) = resized {
            if wndproc_for(_window).is_some() {
                unsafe { InvalidateRect(_window, std::ptr::null(), 1) };
                dispatch_to_wndproc(_window, 0x0005, 0, pack_mouse_lparam(width, height));
            }
        }
    }
    #[allow(unreachable_code)]
    1
}

/// `SetWindowPos` — rearranging a token succeeds.
pub extern "win64" fn SetWindowPos(
    _window: usize,
    _after: usize,
    _x: i32,
    _y: i32,
    _width: i32,
    _height: i32,
    _flags: u32,
) -> i32 {
    #[cfg(windows)]
    {
        let result =
            unsafe { host_set_window_pos(_window, _after, _x, _y, _width, _height, _flags) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if mead_rt::trace_enabled("MEAD_TRACE_WINDOW") {
            rt::log!(format_args!("SetWindowPos(hwnd=0x{_window:X}, x={_x}, y={_y}, w={_width}, h={_height}, flags=0x{_flags:X})"));
        }
        let bounds = WINDOWS.lock().unwrap().iter()
            .find(|entry| entry.hwnd == _window).map(|entry| entry.bounds);
        let Some([left, top, right, bottom]) = bounds else { return 0 };
        if _flags & 3 != 3 {
            let (x, y) = if _flags & 2 == 0 { (_x, _y) } else { (left, top) };
            let (w, h) = if _flags & 1 == 0 { (_width, _height) }
                else { (right.saturating_sub(left), bottom.saturating_sub(top)) };
            MoveWindow(_window, x, y, w, h, i32::from(_flags & 8 == 0));
        }
        if _flags & 0xc0 != 0 {
            ShowWindow(_window, i32::from(_flags & 0x40 != 0));
        }
    }
    #[allow(unreachable_code)]
    1
}

#[cfg(target_os = "linux")]
fn root_screen_origin<'a>(windows: &'a [Window], mut window: &'a Window) -> [i32; 2] {
    for _ in 0..windows.len() {
        let Some(parent) = window.parent.and_then(|parent| windows.iter().find(|entry| entry.hwnd == parent)) else {
            break;
        };
        window = parent;
    }
    [window.bounds[0], window.bounds[1]].map(|value| if value == i32::MIN { 0 } else { value })
}

#[cfg(target_os = "linux")]
fn client_screen_origin(windows: &[Window], hwnd: usize) -> Option<[i32; 2]> {
    if hwnd == 0 { return Some([0, 0]); }
    let window = windows.iter().find(|window| window.hwnd == hwnd)?;
    let [root_x, root_y] = root_screen_origin(windows, window);
    let [x, y, _, _] = linux_ui::window_rect(windows, window);
    let y = y.saturating_add(if window.parent.is_none() { window.ui.menu_height() } else { 0 });
    Some([root_x.saturating_add(x), root_y.saturating_add(y)])
}

/// `GetWindowRect` — keep the guest's requested geometry.
pub unsafe extern "win64" fn GetWindowRect(_window: usize, rect: *mut u8) -> i32 {
    #[cfg(target_os = "linux")]
    if _window == GetDesktopWindow() {
        let (width, height) = guest_screen_size();
        fill_rect(rect, 0, 0, width, height);
        return i32::from(!rect.is_null());
    }
    #[cfg(windows)]
    {
        let result = unsafe { host_get_window_rect(_window, rect) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        let windows = WINDOWS.lock().unwrap();
        if let Some(window) = windows.iter().find(|window| window.hwnd == _window) {
            let [l, t, r, b] = linux_ui::window_rect(&windows, window);
            let [x, y] = root_screen_origin(&windows, window);
            fill_rect(rect, l.saturating_add(x), t.saturating_add(y), r.saturating_add(x), b.saturating_add(y));
            return 1;
        }
        fill_rect(rect, 0, 0, 0, 0);
        return 0;
    }
    #[allow(unreachable_code)]
    fill_rect(rect, 0, 0, SCREEN_WIDTH, SCREEN_HEIGHT);
    1
}

/// `GetClientRect` — the client area equals the synthetic window.
pub unsafe extern "win64" fn GetClientRect(_window: usize, rect: *mut u8) -> i32 {
    #[cfg(target_os = "linux")]
    if _window == GetDesktopWindow() {
        return unsafe { GetWindowRect(_window, rect) };
    }
    #[cfg(windows)]
    {
        let result = unsafe { host_get_client_rect(_window, rect) };
        refresh_guest_tls_after_host_call();
        if result != 0 && !rect.is_null() && mead_rt::trace_enabled("MEAD_TRACE_WINDOW") {
            let fields = rect.cast::<i32>();
            let left = unsafe { fields.read() };
            let top = unsafe { fields.add(1).read() };
            let right = unsafe { fields.add(2).read() };
            let bottom = unsafe { fields.add(3).read() };
            rt::log!(format_args!(
                "GetClientRect(hwnd=0x{_window:X}) -> {}x{}",
                right - left,
                bottom - top
            ));
        }
        return result;
    }
    #[cfg(target_os = "linux")]
    if let Some(window) = WINDOWS.lock().unwrap().iter().find(|window| window.hwnd == _window) {
        if window.ui.size != (0, 0) || window.parent.is_some() || window.bounds[0] != i32::MIN {
            let [l, t, r, b] = linux_gdi::client_rect(window);
            fill_rect(rect, l, t, r, b);
            return i32::from(!rect.is_null());
        }
    }
    #[cfg(target_os = "linux")]
    if let Some((width, height)) = linux_desktop::presentation_extent(_window) {
        fill_rect(rect, 0, 0, width as i32, height as i32);
        return i32::from(!rect.is_null());
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    if let Some(entry) = WINDOWS.lock().unwrap().iter()
        .find(|entry| entry.hwnd == _window && entry.style & WS_CHILD != 0)
    {
        let [left, top, right, bottom] = entry.bounds;
        fill_rect(rect, 0, 0, right.saturating_sub(left), bottom.saturating_sub(top));
        return 1;
    }
    #[allow(unreachable_code)]
    fill_rect(rect, 0, 0, SCREEN_WIDTH, SCREEN_HEIGHT);
    1
}

/// `GetWindowTextW` — return the actual native window title on Windows.
pub unsafe extern "win64" fn GetWindowTextW(window: usize, text: *mut u16, max_count: i32) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_window_text_w(window, text, max_count) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(not(windows))]
    {
        if text.is_null() || max_count <= 0 {
            return 0;
        }
        let windows = WINDOWS.lock().unwrap();
        let caption = windows.iter().find(|entry| entry.hwnd == window)
            .map_or(&[][..], |entry| entry.text.as_slice());
        let count = caption.len().min(max_count as usize - 1);
        unsafe {
            std::ptr::copy_nonoverlapping(caption.as_ptr(), text, count);
            text.add(count).write(0);
        }
        count as i32
    }
}

/// `GetWindowTextLengthW` — return the native title length on Windows.
pub extern "win64" fn GetWindowTextLengthW(window: usize) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_window_text_length_w(window) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(not(windows))]
    {
        WINDOWS.lock().unwrap().iter().find(|entry| entry.hwnd == window)
            .map_or(0, |entry| entry.text.len() as i32)
    }
}

/// `SetWindowTextW` — set the native window title on Windows.
pub unsafe extern "win64" fn SetWindowTextW(window: usize, text: *const u16) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_set_window_text_w(window, text) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(not(windows))]
    {
        let mut windows = WINDOWS.lock().unwrap();
        let Some(entry) = windows.iter_mut().find(|entry| entry.hwnd == window) else {
            return 0;
        };
        #[cfg(target_os = "linux")]
        if entry.edit.is_some() {
            let mut length = 0;
            if !text.is_null() {
                while unsafe { text.add(length).read_unaligned() } != 0 {
                    length += 1;
                }
            }
            entry.text = (0..length).map(|index| unsafe { text.add(index).read_unaligned() }).collect();
            linux_ui::clear_combo_selection(entry);
            linux_edit::reset(entry);
            linux_ui::invalidate(&mut windows, window);
            return 1;
        }
        let caption = unsafe { rt::wide_to_string(text) }.unwrap_or_default();
        entry.text = caption.encode_utf16().collect();
        #[cfg(target_os = "linux")]
        if entry.parent.is_some() {
            linux_ui::invalidate(&mut windows, window);
        } else if let Some(xid) = mead_host::linux_x11::window_xid(window) {
            mead_host::linux_x11::set_title(mead_host::linux_x11::HostWindow { xid }, if entry.ui.suppress_caption { "" } else { &caption });
        }
        1
    }
}

/// Fill a Win32 `RECT`: left, top, right, bottom.
///
/// # Safety
/// `rect` must point to 16 writable bytes.
unsafe fn fill_rect(rect: *mut u8, left: i32, top: i32, right: i32, bottom: i32) {
    if rect.is_null() {
        return;
    }
    let fields = rect.cast::<i32>();
    fields.write(left);
    fields.add(1).write(top);
    fields.add(2).write(right);
    fields.add(3).write(bottom);
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn AdjustWindowRect(rect: *mut u8, style: u32, menu: i32) -> i32 {
    unsafe { AdjustWindowRectEx(rect, style, menu, 0) }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn CloseWindow(window: usize) -> i32 {
    if IsWindow(window) == 0 || window == GetDesktopWindow() {
        rt::set_guest_last_error(1400);
        return 0;
    }
    ShowWindow(window, 6); // SW_MINIMIZE
    1
}

/// `AdjustWindowRectEx` — apply nominal frame sizes so the guest gets a sane
/// client rectangle.
pub unsafe extern "win64" fn AdjustWindowRectEx(
    rect: *mut u8,
    _style: u32,
    _menu: i32,
    _ex_style: u32,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_adjust_window_rect_ex(rect, _style, _menu, _ex_style) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[allow(unreachable_code)]
    if rect.is_null() {
        return 0;
    }
    let fields = rect.cast::<i32>();
    let left = fields.read();
    let right = fields.add(2).read();
    let top = fields.add(1).read();
    let bottom = fields.add(3).read();
    fields.write(left - 8);
    fields.add(1).write(top - 32);
    fields.add(2).write(right + 8);
    fields.add(3).write(bottom + 8);
    1
}

/// Read per-window data or a built-in window attribute.
pub extern "win64" fn GetWindowLongPtrW(_window: usize, _index: i32) -> isize {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_window_long_ptr_w(_window, _index) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if _index == -4 {
            return wndproc_for(_window).unwrap_or(DefWindowProcW as *const () as usize) as isize;
        }
        let windows = WINDOWS.lock().unwrap();
        return windows.iter().find(|window| window.hwnd == _window).map_or(0, |window| {
            match _index {
                -16 => window.style as i32 as isize,
                -12 => window.control_id as isize,
                -8 => window.parent.unwrap_or(0) as isize,
                index => window.window_longs.get(&index).copied().unwrap_or(0),
            }
        });
    }
    #[allow(unreachable_code)]
    0
}

#[cfg(target_os = "linux")]
static CLASS_LONGS: std::sync::LazyLock<Mutex<std::collections::HashMap<(u32, i32), u32>>> =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

#[cfg(target_os = "linux")]
fn window_class_atom(window: usize) -> Option<u32> {
    WINDOWS.lock().unwrap().iter().find(|entry| entry.hwnd == window).map(|entry| entry.class)
}

#[cfg(target_os = "linux")]
fn initial_class_long(atom: u32, index: i32) -> u32 {
    let classes = CLASSES.lock().unwrap();
    let Some(class) = classes.iter().find(|entry| entry.atom == atom) else { return 0 };
    if index == -26 { return class.style; }
    if index == -24 { return class.window_proc as u32; }
    if index == -32 { return atom; }
    let Some(registration) = &class.registration else { return 0 };
    let offset = match index {
        -20 => 20, -18 => 16, -16 => 24, -14 => 32, -12 => 40,
        -10 => 48, -8 => 56, -34 => 72,
        _ => return 0,
    };
    u32::from_le_bytes(registration.bytes[offset..offset + 4].try_into().unwrap())
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetClassLongW(window: usize, index: i32) -> u32 {
    let Some(atom) = window_class_atom(window) else {
        rt::set_guest_last_error(1400);
        return 0;
    };
    CLASS_LONGS.lock().unwrap().get(&(atom, index)).copied()
        .unwrap_or_else(|| initial_class_long(atom, index))
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SetClassLongW(window: usize, index: i32, value: u32) -> u32 {
    let Some(atom) = window_class_atom(window) else {
        rt::set_guest_last_error(1400);
        return 0;
    };
    CLASS_LONGS.lock().unwrap().insert((atom, index), value)
        .unwrap_or_else(|| initial_class_long(atom, index))
}

pub extern "win64" fn SetWindowLongPtrW(_window: usize, _index: i32, _value: isize) -> isize {
    #[cfg(windows)]
    {
        let result = unsafe { host_set_window_long_ptr_w(_window, _index, _value) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        let mut windows = WINDOWS.lock().unwrap();
        if let Some(window) = windows.iter_mut().find(|window| window.hwnd == _window) {
            return match _index {
                -4 => {
                    let mut procedures = GUEST_WINDOW_PROCS.lock().unwrap();
                    if let Some((_, procedure)) = procedures.iter_mut().find(|(hwnd, _)| *hwnd == _window) {
                        std::mem::replace(procedure, _value as usize) as isize
                    } else {
                        procedures.push((_window, _value as usize));
                        DefWindowProcW as *const () as isize
                    }
                }
                -16 => {
                    let previous = std::mem::replace(&mut window.style, _value as u32);
                    linux_ui::invalidate(&mut windows, _window);
                    previous as i32 as isize
                }
                -20 => {
                    let previous = window.window_longs.insert(-20, _value).unwrap_or(0);
                    if _value & WS_EX_LAYERED == 0 {
                        let attributes = window.ui.layered_attributes.take();
                        if window.ui.layered_image.take().is_some() || attributes.is_some() {
                            mead_host::linux_x11::set_guest_window_shape(_window, window.ui.shape);
                            window.ui.dirty = true;
                        }
                        if previous & WS_EX_LAYERED != 0 || attributes.is_some() {
                            mead_host::linux_x11::set_guest_window_opacity(_window, 255);
                        }
                    }
                    previous
                }
                -12 => std::mem::replace(&mut window.control_id, _value as i32) as isize,
                index => window.window_longs.insert(index, _value).unwrap_or(0),
            };
        }
    }
    #[allow(unreachable_code)]
    0
}

/// `GetSystemMetrics` — the synthesized screen geometry.
pub extern "win64" fn GetSystemMetrics(index: i32) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_system_metrics(index) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(not(windows))]
    let (width, height) = guest_screen_size();
    #[cfg(windows)]
    let (width, height) = (SCREEN_WIDTH, SCREEN_HEIGHT);
    #[allow(unreachable_code)]
    match index {
        0 | 61 | 78 => width, // SM_CXSCREEN, SM_CXMAXIMIZED, SM_CXVIRTUALSCREEN
        1 | 62 | 79 => height,
        2 | 3 | 9 | 10 | 20 | 21 => 16, // Scrollbar and thumb dimensions.
        4 | 51 => 23,         // SM_CYCAPTION, SM_CYSMCAPTION
        5 | 6 => 1,           // SM_CXBORDER, SM_CYBORDER
        7 | 8 => 3,           // SM_CXDLGFRAME, SM_CYDLGFRAME
        11 | 12 => 32,        // SM_CXICON, SM_CYICON
        32 | 33 => 8,         // SM_CXSIZEFRAME, SM_CYSIZEFRAME
        36 | 37 => 4,         // SM_CXDOUBLECLK, SM_CYDOUBLECLK
        49 | 50 => 16,        // SM_CXSMICON, SM_CYSMICON
        80 => 1,              // SM_CMONITORS
        _ => 0,
    }
}

/// `MonitorFromRect`/`MonitorFromPoint`/`MonitorFromWindow` — the one
/// synthesized monitor.
pub unsafe extern "win64" fn MonitorFromRect(_rect: *const u8, _flags: u32) -> usize {
    #[cfg(windows)]
    {
        let monitor = unsafe { host_monitor_from_rect(_rect, _flags) };
        refresh_guest_tls_after_host_call();
        return monitor;
    }
    #[allow(unreachable_code)]
    0x1004_0000
}

pub extern "win64" fn MonitorFromPoint(_point: u64, _flags: u32) -> usize {
    #[cfg(windows)]
    {
        let monitor = unsafe { host_monitor_from_point(_point, _flags) };
        refresh_guest_tls_after_host_call();
        return monitor;
    }
    #[allow(unreachable_code)]
    0x1004_0000
}

pub extern "win64" fn MonitorFromWindow(_window: usize, _flags: u32) -> usize {
    #[cfg(windows)]
    {
        let monitor = unsafe { host_monitor_from_window(_window, _flags) };
        refresh_guest_tls_after_host_call();
        return monitor;
    }
    #[allow(unreachable_code)]
    0x1004_0000
}

/// `GetMonitorInfoW` — describe the synthesized monitor.
///
/// `MONITORINFO` is 0x28 bytes (cbSize, rcMonitor, rcWork, dwFlags);
/// `MONITORINFOEXW` extends it with `szDevice` (32 UTF-16 units at 0x28) and
/// `dwFlags` — winit reads the device name right after the status check.
pub unsafe extern "win64" fn GetMonitorInfoW(monitor: usize, info: *mut u8) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_monitor_info_w(monitor, info) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[allow(unreachable_code)]
    if monitor != 0x1004_0000 || info.is_null() {
        return 0;
    }
    let size = info.cast::<u32>().read();
    if size < 40 {
        return 0;
    }
    #[cfg(not(windows))]
    let (width, height) = guest_screen_size();
    #[cfg(windows)]
    let (width, height) = (SCREEN_WIDTH, SCREEN_HEIGHT);
    fill_rect(info.add(4), 0, 0, width, height);
    fill_rect(info.add(20), 0, 0, width, height);
    info.add(36).cast::<u32>().write_unaligned(1); // MONITORINFOF_PRIMARY
    if size >= 0x68 {
        let units: Vec<u16> = PRIMARY_DISPLAY_NAME.encode_utf16().collect();
        let device = info.add(0x28) as *mut u16;
        for (index, unit) in units.iter().enumerate() {
            device.add(index).write(*unit);
        }
        device.add(units.len()).write(0);
    }
    1
}

#[cfg(not(windows))]
fn guest_screen_size() -> (i32, i32) {
    #[cfg(target_os = "linux")]
    if let Some(size) = mead_host::linux_x11::display_size() {
        return size;
    }
    (SCREEN_WIDTH, SCREEN_HEIGHT)
}

const PRIMARY_DISPLAY_NAME: &str = "\\\\.\\DISPLAY1";

#[cfg(any(target_os = "linux", windows))]
mod display_config;
#[cfg(any(target_os = "linux", windows))]
pub use display_config::{DisplayConfigGetDeviceInfo, GetDisplayConfigBufferSizes, QueryDisplayConfig};

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn EnumDisplayDevicesW(
    device: *const u16,
    index: u32,
    output: *mut u8,
    flags: u32,
) -> i32 {
    const DISPLAY_DEVICE_SIZE: u32 = 840;
    if output.is_null() || index != 0
        || unsafe { output.cast::<u32>().read_unaligned() } < DISPLAY_DEVICE_SIZE
    {
        return 0;
    }
    let (name, label, state) = if device.is_null() {
        (PRIMARY_DISPLAY_NAME, "Mead display adapter", 0x5u32)
    } else if unsafe { rt::wide_to_string(device) }
        .is_some_and(|name| name.eq_ignore_ascii_case(PRIMARY_DISPLAY_NAME))
    {
        (r"\\.\DISPLAY1\Monitor0", "Mead monitor", 0x3)
    } else {
        return 0;
    };
    unsafe {
        std::ptr::write_bytes(output.add(4), 0, DISPLAY_DEVICE_SIZE as usize - 4);
        for (offset, text) in [(4, name), (68, label)] {
            for (i, unit) in text.encode_utf16().enumerate() {
                output.add(offset).cast::<u16>().add(i).write_unaligned(unit);
            }
        }
        output.add(324).cast::<u32>().write_unaligned(state);
        if !device.is_null() && flags & 1 != 0 {
            for (i, unit) in crate::setupapi::MONITOR_PATH.encode_utf16().enumerate() {
                output.add(328).cast::<u16>().add(i).write_unaligned(unit);
            }
        }
    }
    1
}

/// Report the current mode for the single display exposed to Linux guests.
pub unsafe extern "win64" fn EnumDisplaySettingsW(
    device: *const u16, mode: u32, dev_mode: *mut u8,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_enum_display_settings_w(device, mode, dev_mode) };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(not(windows))]
    {
        const DEV_MODE_SIZE: u16 = 220;
        const ENUM_CURRENT_SETTINGS: u32 = u32::MAX;
        const ENUM_REGISTRY_SETTINGS: u32 = u32::MAX - 1;
        if dev_mode.is_null() || !matches!(mode, 0 | ENUM_CURRENT_SETTINGS | ENUM_REGISTRY_SETTINGS)
            || unsafe { dev_mode.add(68).cast::<u16>().read_unaligned() } < DEV_MODE_SIZE
        {
            return 0;
        }
        if !device.is_null() {
            let name = unsafe { rt::wide_to_string(device) }.unwrap_or_default();
            if !name.eq_ignore_ascii_case(PRIMARY_DISPLAY_NAME) {
                return 0;
            }
        }
        let (width, height) = guest_screen_size();
        unsafe {
            std::ptr::write_bytes(dev_mode, 0, DEV_MODE_SIZE as usize);
            for (i, unit) in PRIMARY_DISPLAY_NAME.encode_utf16().enumerate() {
                dev_mode.cast::<u16>().add(i).write_unaligned(unit);
            }
            dev_mode.add(64).cast::<u16>().write_unaligned(0x0401); // dmSpecVersion
            dev_mode.add(68).cast::<u16>().write_unaligned(DEV_MODE_SIZE);
            // Include the refresh rate reported by the virtual display.
            dev_mode.add(72).cast::<u32>().write_unaligned(0x005c_0020);
            dev_mode.add(168).cast::<u32>().write_unaligned(32);
            dev_mode.add(172).cast::<u32>().write_unaligned(width as u32);
            dev_mode.add(176).cast::<u32>().write_unaligned(height as u32);
            dev_mode.add(184).cast::<u32>().write_unaligned(DESKTOP_REFRESH_HZ);
        }
        1
    }
}

#[cfg(not(windows))]
pub(crate) const DESKTOP_REFRESH_HZ: u32 = 60;

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn DwmGetCompositionTimingInfo(window: usize, info: *mut u8) -> i32 {
    const SIZE: u32 = 292;
    const REFRESH_HZ: u64 = DESKTOP_REFRESH_HZ as u64;
    if window != 0 || info.is_null() || unsafe { info.cast::<u32>().read_unaligned() } != SIZE {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    let frequency = crate::host::performance_frequency() as u64;
    let mut now = 0i64;
    unsafe { crate::host::QueryPerformanceCounter(&mut now) };
    let period = frequency / REFRESH_HZ;
    let refresh = now.max(0) as u64 / period;
    unsafe {
        info.write_bytes(0, SIZE as usize);
        info.cast::<u32>().write_unaligned(SIZE);
        info.add(4).cast::<[u32; 2]>().write_unaligned([REFRESH_HZ as u32, 1]);
        info.add(12).cast::<u64>().write_unaligned(period);
        info.add(20).cast::<[u32; 2]>().write_unaligned([REFRESH_HZ as u32, 1]);
        info.add(28).cast::<u64>().write_unaligned(refresh * period);
        info.add(36).cast::<u64>().write_unaligned(refresh);
    }
    0
}

/// `EnumDisplayMonitors` — invoke the callback once for the one monitor.
///
/// The API's own return value is `TRUE` when enumeration ran; a `FALSE`
/// from the callback only means "stop early" and is not an error. Returning
/// the callback's value instead made winit unwrap an
/// `Err(Os { code: 0 })` in `monitor.rs`.
pub unsafe extern "win64" fn EnumDisplayMonitors(
    _hdc: usize,
    _clip: *const u8,
    callback: usize,
    param: usize,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_enum_display_monitors(_hdc, _clip, callback, param as isize) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(not(windows))]
    {
        if callback == 0 {
            return 0;
        }
        let (width, height) = guest_screen_size();
        let rect = [0, 0, width, height];
        let _ = unsafe { call_guest_win64(callback, 0x1004_0000, _hdc, rect.as_ptr() as usize, param) };
        1
    }
}

/// `GetDpiForWindow` — the synthesized DPI.
pub extern "win64" fn GetDpiForWindow(_window: usize) -> u32 {
    #[cfg(windows)]
    {
        let dpi = unsafe { host_get_dpi_for_window(_window) };
        refresh_guest_tls_after_host_call();
        return dpi;
    }
    #[allow(unreachable_code)]
    96
}

/// `IsProcessDPIAware` — yes, always.
pub extern "win64" fn IsProcessDPIAware() -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_is_process_dpi_aware() };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[allow(unreachable_code)]
    1
}

/// `SetProcessDPIAware` — accepted.
pub extern "win64" fn SetProcessDPIAware() -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_set_process_dpi_aware() };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[allow(unreachable_code)]
    1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn WindowFromDC(dc: usize) -> usize {
    dc_window(dc).unwrap_or(0)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetDesktopWindow() -> usize {
    0x1001_ffff
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn ShutdownBlockReasonCreate(window: usize, reason: *const u16) -> i32 {
    let Some(reason) = (unsafe { rt::wide_to_string(reason) }) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    let reason = reason.encode_utf16().take(255).collect::<Vec<_>>();
    set_shutdown_block_reason(window, Some(String::from_utf16_lossy(&reason)))
}

#[cfg(target_os = "linux")]
pub extern "win64" fn ShutdownBlockReasonDestroy(window: usize) -> i32 {
    set_shutdown_block_reason(window, None)
}

#[cfg(target_os = "linux")]
fn set_shutdown_block_reason(window: usize, reason: Option<String>) -> i32 {
    let mut windows = WINDOWS.lock().unwrap();
    let Some(entry) = windows.iter_mut().find(|entry| entry.hwnd == window && !entry.destroying) else {
        rt::set_guest_last_error(1400);
        return 0;
    };
    if entry.owner_thread != crate::kernel32::GetCurrentThreadId() {
        rt::set_guest_last_error(5);
        return 0;
    }
    entry.shutdown_block_reason = reason;
    1
}

#[cfg(target_os = "linux")]
static SHELL_WINDOWS: std::sync::LazyLock<Mutex<std::collections::HashMap<usize, usize>>> =
    std::sync::LazyLock::new(Default::default);

#[cfg(any(windows, target_os = "linux"))]
pub extern "win64" fn GetShellWindow() -> usize {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_shell_window() };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(target_os = "linux")]
    {
        let desktop = linux_desktop::current();
        let mut shells = SHELL_WINDOWS.lock().unwrap();
        let window = shells.get(&desktop).copied().unwrap_or(0);
        if window != 0 && IsWindow(window) != 0 {
            return window;
        }
        shells.remove(&desktop);
        0
    }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SetShellWindow(window: usize) -> i32 {
    let desktop = linux_desktop::current();
    let thread = crate::kernel32::GetCurrentThreadId();
    let mut shells = SHELL_WINDOWS.lock().unwrap();
    let mut windows = WINDOWS.lock().unwrap();
    if shells.get(&desktop).is_some_and(|&current| {
        windows.iter().any(|entry| entry.hwnd == current && !entry.destroying)
    }) {
        return 0;
    }
    let Some(index) = windows.iter().position(|entry| {
        entry.hwnd == window && entry.owner_thread == thread && entry.parent.is_none()
            && !entry.destroying && entry.window_longs.get(&-20).is_none_or(|&style| style & 8 == 0)
    }) else {
        return 0;
    };
    let entry = windows.remove(index);
    windows.insert(0, entry);
    shells.insert(desktop, window);
    1
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn shell_window_query_follows_registration_and_destruction() {
    let class: Vec<_> = "STATIC".encode_utf16().chain([0]).collect();
    assert_eq!(GetShellWindow(), 0);
    let window = unsafe {
        CreateWindowExW(0, class.as_ptr(), std::ptr::null(), 0, 0, 0, 16, 16, 0, 0, 0, 0)
    };
    assert_ne!(window, 0);
    assert_eq!(SetShellWindow(window), 1);
    assert_eq!(GetShellWindow(), window);
    assert_eq!(SetShellWindow(window), 0);
    assert_eq!(DestroyWindow(window), 1);
    assert_eq!(GetShellWindow(), 0);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn screen_dc_has_a_desktop_window_and_releases_normally() {
    let screen = GetDC(0);
    assert_ne!(screen, 0);
    assert_eq!(WindowFromDC(screen), GetDesktopWindow());
    assert_eq!(IsWindow(GetDesktopWindow()), 1);
    assert_eq!(ReleaseDC(0, screen), 1);
    assert_eq!(WindowFromDC(screen), 0);

    let memory = linux_gdi::create_compatible_dc(0);
    assert_eq!(WindowFromDC(memory), 0);
    assert!(linux_gdi::delete_dc(memory));
}

/// `GetDC` — a synthetic device context.
pub extern "win64" fn GetDC(_window: usize) -> usize {
    #[cfg(windows)]
    {
        let dc = unsafe { host_get_dc(_window) };
        refresh_guest_tls_after_host_call();
        return dc;
    }
    #[cfg(target_os = "linux")]
    {
        if _window == 0 || _window == GetDesktopWindow() {
            let (width, height) = guest_screen_size();
            return linux_gdi::get_desktop_dc([0, 0, width, height]);
        }
        linux_gdi::get_dc(_window).unwrap_or(0)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    NEXT_HDC.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

/// Release a DC acquired through GetDC.
pub extern "win64" fn ReleaseDC(_window: usize, _hdc: usize) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_release_dc(_window, _hdc) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        let window = if _window == 0 { GetDesktopWindow() } else { _window };
        return i32::from(linux_gdi::release_dc(window, _hdc, false));
    }
    #[allow(unreachable_code)]
    1
}

/// `GetDeviceCaps` — the caps the guest actually queries.
pub extern "win64" fn GetDeviceCaps(_hdc: usize, index: i32) -> i32 {
    #[cfg(windows)]
    return unsafe { host_get_device_caps(_hdc, index) };
    #[cfg(target_os = "linux")]
    if let Some(value) = linux_gdi::printer_dc_caps(_hdc, index) {
        return value;
    }
    #[cfg(target_os = "linux")]
    if matches!(index, 8 | 10 | 117 | 118) {
        let (width, height) = guest_screen_size();
        return if matches!(index, 8 | 118) { width } else { height };
    }
    #[allow(unreachable_code)]
    match index {
        2 => 1,              // TECHNOLOGY: DT_RASDISPLAY
        8 => SCREEN_WIDTH,   // HORZRES
        10 => SCREEN_HEIGHT, // VERTRES
        12 => 32,            // BITSPIXEL
        14 => 1,             // PLANES
        88 => 96,            // LOGPIXELSX
        90 => 96,            // LOGPIXELSY
        104 => 0,            // SIZEPALETTE: true-color display
        108 => 24,           // COLORRES
        _ => 0,
    }
}

#[cfg(any(windows, target_os = "linux"))]
pub unsafe extern "win64" fn GetSystemPaletteEntries(
    dc: usize, _start: u32, _count: u32, _output: *mut u32,
) -> u32 {
    #[cfg(windows)]
    {
        let copied = unsafe { host_get_system_palette_entries(dc, _start, _count, _output) };
        refresh_guest_tls_after_host_call();
        copied
    }
    #[cfg(target_os = "linux")]
    {
        // Logical GDI palettes do not change the true-color device palette.
        GetDeviceCaps(dc, 104) as u32
    }
}

/// `DeleteObject` — GDI objects are tokens; deleting succeeds.
pub extern "win64" fn DeleteObject(_object: usize) -> i32 {
    #[cfg(windows)]
    return unsafe { host_delete_object(_object) };
    #[cfg(target_os = "linux")]
    if let Some(deleted) = linux_gdi::delete_object(_object) {
        return i32::from(deleted);
    }
    #[allow(unreachable_code)]
    1
}

/// `CreateRectRgn` — a token region.
pub extern "win64" fn CreateRectRgn(_left: i32, _top: i32, _right: i32, _bottom: i32) -> usize {
    #[cfg(windows)]
    return unsafe { host_create_rect_rgn(_left, _top, _right, _bottom) };
    #[allow(unreachable_code)]
    0x1005_0000
}

/// `BeginPaint` — prepare a window for painting and fill `PAINTSTRUCT`.
pub unsafe extern "win64" fn BeginPaint(_window: usize, paint: *mut u8) -> usize {
    #[cfg(windows)]
    {
        let hdc = unsafe { host_begin_paint(_window, paint) };
        refresh_guest_tls_after_host_call();
        return hdc;
    }
    #[cfg(target_os = "linux")]
    {
        unsafe { linux_gdi::begin_paint(_window, paint) }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        if !paint.is_null() {
            std::ptr::write_bytes(paint, 0, 72);
            paint.cast::<usize>().write(0x1004_0000);
        }
        0x1004_0000
    }
}

/// `EndPaint` — mark the end of painting in the specified window.
pub unsafe extern "win64" fn EndPaint(_window: usize, _paint: *const u8) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_end_paint(_window, _paint) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if _paint.is_null() {
            return 0;
        }
        let hdc = unsafe { _paint.cast::<usize>().read_unaligned() };
        let released = linux_gdi::release_dc(_window, hdc, true);
        if released {
            linux_ui::present_dirty();
        }
        i32::from(released)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

/// `FillRect` — fill a rectangle using the specified brush.
pub unsafe extern "win64" fn FillRect(_hdc: usize, _rect: *const u8, _brush: usize) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_fill_rect(_hdc, _rect, _brush) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        unsafe { linux_gdi::read_rect(_rect) }.map_or(0, |rect| i32::from(linux_gdi::fill_rect(_hdc, rect, _brush, false)))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

/// `FrameRect` — draw a border around the specified rectangle.
pub unsafe extern "win64" fn FrameRect(_hdc: usize, _rect: *const u8, _brush: usize) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_frame_rect(_hdc, _rect, _brush) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        unsafe { linux_gdi::read_rect(_rect) }.map_or(0, |rect| i32::from(linux_gdi::fill_rect(_hdc, rect, _brush, true)))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

/// `DrawTextW` — render formatted text in the specified rectangle.
pub unsafe extern "win64" fn DrawTextW(
    _hdc: usize,
    _text: *const u16,
    _count: i32,
    _rect: *mut u8,
    _format: u32,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_draw_text_w(_hdc, _text, _count, _rect, _format) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        unsafe { linux_gdi::draw_text(_hdc, _text, _count, _rect, _format) }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    16
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetSysColor(index: i32) -> u32 {
    // Win32 COLORREF uses 0x00bbggrr.
    match index {
        0 | 4 | 15 | 22 | 30 => 0xf0f0f0,
        1 | 13 | 26 | 29 => 0xd77800,
        2 | 10 | 11 | 16 => 0xb4b4b4,
        3 | 20 | 5 | 9 | 14 => 0xffffff,
        12 | 17 | 19 | 21 => 0x808080,
        23 => 0,
        24 => 0xe1ffff,
        _ => 0,
    }
}

/// `GetSysColorBrush` — retrieve a brush handle for a system color index.
pub extern "win64" fn GetSysColorBrush(_index: i32) -> usize {
    #[cfg(windows)]
    {
        let brush = unsafe { host_get_sys_color_brush(_index) };
        refresh_guest_tls_after_host_call();
        return brush;
    }
    #[cfg(not(windows))]
    0x1006_0000
}

/// `SetRect` — populate a `RECT` structure.
pub unsafe extern "win64" fn SetRect(
    rect: *mut i32,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
) -> i32 {
    if rect.is_null() {
        return 0;
    }
    rect.write(left);
    rect.add(1).write(top);
    rect.add(2).write(right);
    rect.add(3).write(bottom);
    1
}

/// `CreateSolidBrush` — create a logical brush that has the specified solid color.
pub extern "win64" fn CreateSolidBrush(_color: u32) -> usize {
    #[cfg(windows)]
    {
        let brush = unsafe { host_create_solid_brush(_color) };
        refresh_guest_tls_after_host_call();
        return brush;
    }
    #[cfg(target_os = "linux")]
    {
        linux_gdi::create_brush(_color)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0x1006_0001
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetDIBColorTable(hdc: usize, start: u32, count: u32, entries: *mut u32) -> u32 {
    unsafe { linux_gdi::dib_color_table(hdc, start, count, entries, false) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SetDIBColorTable(hdc: usize, start: u32, count: u32, entries: *mut u32) -> u32 {
    unsafe { linux_gdi::dib_color_table(hdc, start, count, entries, true) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CreatePalette(palette: *const u16) -> usize {
    if palette.is_null() || unsafe { palette.read_unaligned() } != 0x300 {
        return 0;
    }
    let count = unsafe { palette.add(1).read_unaligned() } as usize;
    let data = unsafe { palette.add(2) }.cast::<u32>();
    let entries = (0..count).map(|index| unsafe { data.add(index).read_unaligned() }).collect();
    linux_gdi::create_palette(entries)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SelectPalette(dc: usize, palette: usize, _background: i32) -> usize {
    linux_gdi::select_palette(dc, palette)
}

pub extern "win64" fn GdiFlush() -> i32 {
    // Mead executes GDI operations synchronously, so there is no thread batch.
    1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn RealizePalette(_dc: usize) -> u32 {
    // The host device uses true color, so no system entries are remapped.
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetPaletteEntries(palette: usize, start: u32, count: u32, out: *mut u32) -> u32 {
    linux_gdi::palette_entries(palette, start as usize, count as usize, out)
}

/// `GetStockObject` — retrieve a handle to one of the stock pens, brushes, or fonts.
pub extern "win64" fn GetStockObject(_index: i32) -> usize {
    #[cfg(windows)]
    {
        let obj = unsafe { host_get_stock_object(_index) };
        refresh_guest_tls_after_host_call();
        return obj;
    }
    #[cfg(target_os = "linux")]
    {
        linux_gdi::stock_object(_index)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0x1006_0002
}

/// `SelectObject` — select an object into the specified device context.
pub extern "win64" fn SelectObject(_hdc: usize, _object: usize) -> usize {
    #[cfg(windows)]
    {
        let prev = unsafe { host_select_object(_hdc, _object) };
        refresh_guest_tls_after_host_call();
        return prev;
    }
    #[cfg(target_os = "linux")]
    {
        linux_gdi::select_object(_hdc, _object).unwrap_or(_object)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    _object
}

/// `SetBkMode` — set the background mix mode (`TRANSPARENT` or `OPAQUE`).
pub extern "win64" fn SetBkMode(_hdc: usize, _mode: i32) -> i32 {
    #[cfg(windows)]
    {
        let prev = unsafe { host_set_bk_mode(_hdc, _mode) };
        refresh_guest_tls_after_host_call();
        return prev;
    }
    #[cfg(target_os = "linux")]
    {
        linux_gdi::set_bk_mode(_hdc, _mode)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

/// `SetTextColor` — set the text color for the specified device context.
pub extern "win64" fn SetTextColor(_hdc: usize, _color: u32) -> u32 {
    #[cfg(windows)]
    {
        let prev = unsafe { host_set_text_color(_hdc, _color) };
        refresh_guest_tls_after_host_call();
        return prev;
    }
    #[cfg(target_os = "linux")]
    {
        linux_gdi::set_color(_hdc, _color, false)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

/// `SetBkColor` — set the current background color to the specified color value.
pub extern "win64" fn SetBkColor(_hdc: usize, _color: u32) -> u32 {
    #[cfg(windows)]
    {
        let prev = unsafe { host_set_bk_color(_hdc, _color) };
        refresh_guest_tls_after_host_call();
        return prev;
    }
    #[cfg(target_os = "linux")]
    {
        linux_gdi::set_color(_hdc, _color, true)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0x00FF_FFFF
}

/// `TextOutW` — write a character string at the specified location.
pub unsafe extern "win64" fn TextOutW(
    _hdc: usize,
    _x: i32,
    _y: i32,
    _text: *const u16,
    _count: i32,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_text_out_w(_hdc, _x, _y, _text, _count) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        i32::from(unsafe { linux_gdi::text_out(_hdc, _x, _y, _text, _count) })
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

/// `ExtTextOutW` — draw text using the currently selected font, background color, and text color.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn ExtTextOutW(
    _hdc: usize,
    _x: i32,
    _y: i32,
    _options: u32,
    _rect: *const u8,
    _text: *const u16,
    _count: u32,
    _dx: *const i32,
) -> i32 {
    #[cfg(windows)]
    {
        let result =
            unsafe { host_ext_text_out_w(_hdc, _x, _y, _options, _rect, _text, _count, _dx) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        i32::from(unsafe { linux_gdi::ext_text_out(_hdc, _x, _y, _options, _rect, _text, _count, _dx) })
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

/// `Rectangle` — draw a rectangle using the current pen and filled by the current brush.
pub extern "win64" fn Rectangle(
    _hdc: usize,
    _left: i32,
    _top: i32,
    _right: i32,
    _bottom: i32,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_rectangle(_hdc, _left, _top, _right, _bottom) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(not(windows))]
    1
}

/// `CreateFontW` — create a logical font with the specified characteristics.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn CreateFontW(
    _height: i32,
    _width: i32,
    _escapement: i32,
    _orientation: i32,
    _weight: i32,
    _italic: u32,
    _underline: u32,
    _strikeout: u32,
    _charset: u32,
    _out_precision: u32,
    _clip_precision: u32,
    _quality: u32,
    _pitch_and_family: u32,
    _face_name: *const u16,
) -> usize {
    #[cfg(windows)]
    {
        let font = unsafe {
            host_create_font_w(
                _height,
                _width,
                _escapement,
                _orientation,
                _weight,
                _italic,
                _underline,
                _strikeout,
                _charset,
                _out_precision,
                _clip_precision,
                _quality,
                _pitch_and_family,
                _face_name,
            )
        };
        refresh_guest_tls_after_host_call();
        return font;
    }
    #[cfg(target_os = "linux")]
    {
        let family = unsafe { rt::wide_to_string(_face_name) }.unwrap_or_default();
        let fields = linux_gdi::font_fields(
            [_height, _width, _escapement, _orientation, _weight],
            [_italic, _underline, _strikeout, _charset, _out_precision, _clip_precision, _quality, _pitch_and_family].map(|value| value as u8),
        );
        linux_gdi::create_font(fields, family)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0x1006_0003
}

pub extern "win64" fn GetAncestor(window: usize, flags: u32) -> usize {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_ancestor(window, flags) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        let desktop = GetDesktopWindow();
        if window == desktop {
            return 0;
        }
        let windows = WINDOWS.lock().unwrap();
        let lookup = |hwnd| windows.iter().find(|entry| entry.hwnd == hwnd && !entry.destroying);
        let Some(mut current) = lookup(window) else {
            if flags == 1 {
                rt::set_guest_last_error(1400);
            }
            return 0;
        };
        if flags == 1 {
            return current.parent.unwrap_or(desktop);
        }
        if !matches!(flags, 2 | 3) {
            return 0;
        }
        for _ in 0..windows.len() {
            let next = current.parent.or_else(|| {
                (flags == 3 && current.owner_window != 0).then_some(current.owner_window)
            });
            let Some(next) = next.and_then(lookup) else {
                return current.hwnd;
            };
            current = next;
        }
        0
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

pub unsafe extern "win64" fn IsRectEmpty(rect: *const [i32; 4]) -> i32 {
    if rect.is_null() {
        return 1;
    }
    let [left, top, right, bottom] = unsafe { rect.read_unaligned() };
    i32::from(left >= right || top >= bottom)
}

/// `GetDlgItem` — retrieve a handle to a child control in the specified parent window.
#[cfg(target_os = "linux")]
pub extern "win64" fn GetParent(window: usize) -> usize {
    WINDOWS.lock().unwrap().iter().find(|entry| entry.hwnd == window)
        .and_then(|entry| entry.parent).unwrap_or(0)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetWindow(hwnd: usize, command: u32) -> usize {
    let windows = WINDOWS.lock().unwrap();
    let Some(entry) = windows.iter().find(|window| window.hwnd == hwnd && !window.destroying) else {
        return 0;
    };
    let siblings = || windows.iter().rev().filter(|window| window.parent == entry.parent && !window.destroying);
    match command {
        0 => siblings().next().map_or(0, |window| window.hwnd),
        1 => siblings().last().map_or(0, |window| window.hwnd),
        2 => siblings().skip_while(|window| window.hwnd != hwnd).nth(1).map_or(0, |window| window.hwnd),
        3 => siblings().take_while(|window| window.hwnd != hwnd).last().map_or(0, |window| window.hwnd),
        4 => entry.owner_window,
        5 => windows.iter().rev().find(|window| window.parent == Some(hwnd) && !window.destroying).map_or(0, |window| window.hwnd),
        _ => 0,
    }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetLastActivePopup(hwnd: usize) -> usize {
    WINDOWS.lock().unwrap().iter().rev()
        .find(|window| window.owner_window == hwnd && hwnd != 0 && !window.destroying && window.style & 0x1000_0000 != 0)
        .map_or(hwnd, |window| window.hwnd)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetTopWindow(hwnd: usize) -> usize {
    if hwnd != 0 {
        return GetWindow(hwnd, 5);
    }
    WINDOWS.lock().unwrap().iter().rev()
        .find(|window| window.parent.is_none() && !window.destroying)
        .map_or(0, |window| window.hwnd)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn EnumChildWindows(parent: usize, callback: usize, data: isize) -> i32 {
    if callback == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let snapshot = {
        let windows = WINDOWS.lock().unwrap();
        let children = |parent| {
            windows.iter().filter(move |window| {
                !window.destroying && window.parent.unwrap_or(0) == parent
            }).map(|window| window.hwnd)
        };
        let mut pending: Vec<_> = children(parent).rev().collect();
        let mut snapshot = Vec::new();
        while let Some(window) = pending.pop() {
            snapshot.push(window);
            if parent != 0 {
                pending.extend(children(window).rev());
            }
        }
        snapshot
    };
    unsafe { enumerate_windows(snapshot, callback, data) }
}

#[cfg(target_os = "linux")]
unsafe fn enumerate_windows(snapshot: Vec<usize>, callback: usize, data: isize) -> i32 {
    for window in snapshot {
        if IsWindow(window) != 0 && unsafe { call_guest_win64(callback, window, data as usize, 0, 0) } == 0 {
            return 0;
        }
    }
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn EnumWindows(callback: usize, data: isize) -> i32 {
    if callback == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let snapshot = WINDOWS.lock().unwrap().iter().rev()
        .filter(|window| window.parent.is_none() && !window.destroying && window.style & WS_CHILD == 0)
        .map(|window| window.hwnd)
        .collect();
    unsafe { enumerate_windows(snapshot, callback, data) }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn ChildWindowFromPointEx(parent: usize, point: u64, flags: u32) -> usize {
    let [x, y] = [point as i32, (point >> 32) as i32];
    let mut client = [0i32; 4];
    if unsafe { GetClientRect(parent, client.as_mut_ptr().cast()) } == 0
        || !(client[0]..client[2]).contains(&x)
        || !(client[1]..client[3]).contains(&y)
    {
        return 0;
    }
    WINDOWS.lock().unwrap().iter().rev()
        .filter(|child| child.parent == Some(parent) && !child.destroying)
        .find(|child| {
            let [left, top, right, bottom] = child.bounds;
            (left..right).contains(&x) && (top..bottom).contains(&y)
                && (flags & 1 == 0 || child.style & linux_ui::WS_VISIBLE != 0)
                && (flags & 2 == 0 || child.style & linux_ui::WS_DISABLED == 0)
                && (flags & 4 == 0 || child.window_longs.get(&-20).is_none_or(|style| style & 0x20 == 0))
        })
        .map_or(parent, |child| child.hwnd)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn EnumThreadWindows(thread: u32, callback: usize, data: isize) -> i32 {
    if callback == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let windows = WINDOWS.lock().unwrap().iter()
        .filter(|window| window.parent.is_none() && !window.destroying && window.owner_thread == thread)
        .map(|window| window.hwnd)
        .collect::<Vec<_>>();
    if windows.is_empty() {
        return 0;
    }
    unsafe { enumerate_windows(windows, callback, data) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetWindowThreadProcessId(window: usize, process: *mut u32) -> u32 {
    let windows = WINDOWS.lock().unwrap();
    let Some(window) = windows.iter().find(|entry| entry.hwnd == window) else {
        rt::set_guest_last_error(1400);
        return 0;
    };
    if !process.is_null() {
        unsafe { process.write_unaligned(std::process::id()) };
    }
    window.owner_thread
}

#[cfg(target_os = "linux")]
fn is_descendant(windows: &[Window], parent: usize, child: usize) -> bool {
    let mut current = child;
    for _ in 0..windows.len() {
        let Some(next) = windows.iter().find(|entry| entry.hwnd == current).and_then(|entry| entry.parent) else {
            return false;
        };
        if next == parent {
            return true;
        }
        current = next;
    }
    false
}

#[cfg(target_os = "linux")]
pub extern "win64" fn IsChild(parent: usize, child: usize) -> i32 {
    i32::from(parent != 0 && is_descendant(&WINDOWS.lock().unwrap(), parent, child))
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SetParent(window: usize, parent: usize) -> usize {
    use mead_host::linux_x11;

    let mut windows = WINDOWS.lock().unwrap();
    if parent == window || (parent != 0 && (
        !windows.iter().any(|entry| entry.hwnd == parent && !entry.destroying)
        || is_descendant(&windows, window, parent)
    )) {
        rt::set_guest_last_error(1400);
        return 0;
    }
    let Some(entry) = windows.iter_mut().find(|entry| entry.hwnd == window && !entry.destroying) else {
        rt::set_guest_last_error(1400);
        return 0;
    };
    let previous = entry.parent.unwrap_or(0);
    if previous == parent {
        return previous;
    }

    if parent != 0 && previous == 0 {
        linux_x11::unregister_guest_window(window);
        entry.ui.size = (0, 0);
    } else if parent == 0 {
        let [left, top, right, bottom] = entry.bounds;
        let width = right.saturating_sub(left).max(1) as u32;
        let height = bottom.saturating_sub(top).max(1) as u32;
        let title = if entry.ui.suppress_caption { String::new() } else { String::from_utf16_lossy(&entry.text) };
        if let Some(host) = linux_x11::create_window(&title, width, height, entry.style & 0x1000_0000 != 0) {
            linux_x11::register_guest_window(window, host);
            if entry.ui.dwm_dark_frame {
                linux_x11::set_guest_window_dark_frame(window, true);
            }
            if let Some(attributes) = entry.ui.layered_attributes {
                linux_x11::set_guest_window_opacity(window, attributes.opacity());
            }
            if entry.ui.shape.is_some() {
                linux_x11::set_guest_window_shape(window, entry.ui.shape);
            }
            entry.ui.size = (width, height);
            if entry.ui.dwm_margins != [0; 4] || entry.ui.dwm_blur.is_some() {
                apply_dwm_blur(entry);
            }
        }
    }

    entry.parent = (parent != 0).then_some(parent);
    linux_ui::invalidate(&mut windows, previous);
    linux_ui::invalidate(&mut windows, window);
    rt::set_guest_last_error(0);
    previous
}

pub extern "win64" fn GetDlgItem(_dialog: usize, _item_id: i32) -> usize {
    #[cfg(windows)]
    {
        let child = unsafe { host_get_dlg_item(_dialog, _item_id) };
        refresh_guest_tls_after_host_call();
        return child;
    }
    #[cfg(not(windows))]
    WINDOWS.lock().unwrap().iter()
        .find(|entry| entry.parent == Some(_dialog) && entry.control_id == _item_id)
        .map_or(0, |entry| entry.hwnd)
}

/// `SetDlgItemTextW` — set the title or text of a child control.
pub unsafe extern "win64" fn SetDlgItemTextW(
    _dialog: usize,
    _item_id: i32,
    _text: *const u16,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_set_dlg_item_text_w(_dialog, _item_id, _text) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(not(windows))]
    unsafe { SetWindowTextW(GetDlgItem(_dialog, _item_id), _text) }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetNextDlgTabItem(dialog: usize, current: usize, previous: i32) -> usize {
    use linux_ui::{WS_DISABLED, WS_VISIBLE};
    const WS_TABSTOP: u32 = 0x0001_0000;
    let windows = WINDOWS.lock().unwrap();
    let mut children: Vec<_> = windows
        .iter()
        .filter(|window| window.parent == Some(dialog) && !window.destroying)
        .collect();
    if previous != 0 {
        children.reverse();
    }
    let start = if current == 0 {
        0
    } else {
        let Some(position) = children.iter().position(|window| window.hwnd == current) else {
            return 0;
        };
        position + 1
    };
    children
        .iter()
        .cycle()
        .skip(start)
        .take(children.len())
        .find(|window| (window.style & (WS_VISIBLE | WS_DISABLED | WS_TABSTOP))
            == (WS_VISIBLE | WS_TABSTOP))
        .map_or(current, |window| window.hwnd)
}

/// `GetDlgItemTextW` — retrieve the title or text associated with a child control.
pub unsafe extern "win64" fn GetDlgItemTextW(
    _dialog: usize,
    _item_id: i32,
    _text: *mut u16,
    _max_count: i32,
) -> u32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_dlg_item_text_w(_dialog, _item_id, _text, _max_count) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(not(windows))]
    unsafe { GetWindowTextW(GetDlgItem(_dialog, _item_id), _text, _max_count) as u32 }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SetDlgItemInt(dialog: usize, item: i32, value: u32, signed: i32) -> i32 {
    let text = if signed != 0 { (value as i32).to_string() } else { value.to_string() };
    let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
    unsafe { SetDlgItemTextW(dialog, item, wide.as_ptr()) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetDlgItemInt(
    dialog: usize, item: i32, translated: *mut i32, signed: i32,
) -> u32 {
    let mut buffer = [0u16; 64];
    let count = unsafe { GetDlgItemTextW(dialog, item, buffer.as_mut_ptr(), buffer.len() as i32) };
    let text = String::from_utf16_lossy(&buffer[..count as usize]);
    let text = text.trim_start();
    let negative = signed != 0 && text.starts_with('-');
    let digits = if negative { &text[1..] } else { text };
    let end = digits.bytes().take_while(u8::is_ascii_digit).count();
    let number = digits[..end].parse::<u32>().ok().and_then(|number| {
        if signed == 0 {
            Some(number)
        } else if negative && number <= 0x8000_0000 {
            Some(number.wrapping_neg())
        } else if !negative && number <= i32::MAX as u32 {
            Some(number)
        } else {
            None
        }
    });
    if !translated.is_null() {
        unsafe { translated.write_unaligned(i32::from(number.is_some())) };
    }
    number.unwrap_or(0)
}

/// `SendDlgItemMessageW` — send a message to the specified child control.
pub extern "win64" fn SendDlgItemMessageW(
    _dialog: usize,
    _item_id: i32,
    _message: u32,
    _wp: usize,
    _lp: isize,
) -> isize {
    #[cfg(windows)]
    {
        let result = unsafe { host_send_dlg_item_message_w(_dialog, _item_id, _message, _wp, _lp) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        let child = GetDlgItem(_dialog, _item_id);
        if child == 0 {
            rt::set_guest_last_error(1421); // ERROR_CONTROL_ID_NOT_FOUND
            return 0;
        }
        SendMessageW(child, _message, _wp, _lp)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

/// `GetDlgCtrlID` — retrieve the identifier of the specified child control.
pub extern "win64" fn GetDlgCtrlID(_window: usize) -> i32 {
    #[cfg(windows)]
    {
        let id = unsafe { host_get_dlg_ctrl_id(_window) };
        refresh_guest_tls_after_host_call();
        return id;
    }
    #[cfg(not(windows))]
    WINDOWS.lock().unwrap().iter().find(|entry| entry.hwnd == _window)
        .map_or(0, |entry| entry.control_id)
}

/// `EnableWindow` — enable or disable mouse and keyboard input to the specified window/control.
pub extern "win64" fn EnableWindow(_window: usize, _enable: i32) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_enable_window(_window, _enable) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        let mut windows = WINDOWS.lock().unwrap();
        let Some(window) = windows.iter_mut().find(|entry| entry.hwnd == _window) else { return 0; };
        let previous = window.style & 0x0800_0000 != 0;
        let disabled = _enable == 0;
        if previous != disabled {
            window.style = (window.style & !0x0800_0000) | (u32::from(disabled) << 27);
            linux_ui::invalidate(&mut windows, _window);
            drop(windows);
            SendMessageW(_window, 0x000a, usize::from(!disabled), 0); // WM_ENABLE
        }
        i32::from(previous)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

/// `IsWindowEnabled` — determine whether the specified window is enabled for input.
pub extern "win64" fn IsWindowEnabled(_window: usize) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_is_window_enabled(_window) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    return i32::from(WINDOWS.lock().unwrap().iter().any(|entry| entry.hwnd == _window && entry.style & 0x0800_0000 == 0));
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

/// `SetFocus` — set the keyboard focus to the specified window.
pub extern "win64" fn SetFocus(_window: usize) -> usize {
    #[cfg(windows)]
    {
        let prev = unsafe { host_set_focus(_window) };
        refresh_guest_tls_after_host_call();
        return prev;
    }
    #[cfg(target_os = "linux")]
    {
        if _window != 0 && !window_shares_input(_window) {
            rt::set_guest_last_error(87);
            return 0;
        }
        let previous = linux_edit::set_focus(_window);
        if previous != _window && linux_edit::focus() == _window {
            if wndproc_for(previous).is_some() {
                SendMessageW(previous, 0x0008, _window, 0); // WM_KILLFOCUS
            }
            if linux_edit::focus() == _window && wndproc_for(_window).is_some() {
                SendMessageW(_window, 0x0007, previous, 0); // WM_SETFOCUS
            }
            if _window != 0 && linux_edit::focus() == _window && IsWindow(_window) != 0 {
                linux_win_events::notify(0x8005, _window, -4, 0); // EVENT_OBJECT_FOCUS, OBJID_CLIENT
            }
        }
        previous
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    _window
}

#[cfg(target_os = "linux")]
fn window_shares_input(window: usize) -> bool {
    let owner = WINDOWS.lock().unwrap().iter()
        .find(|entry| entry.hwnd == window && !entry.destroying).map(|entry| entry.owner_thread);
    owner.is_some_and(|owner| linux_input_groups::connected(crate::kernel32::GetCurrentThreadId(), owner))
}

/// `GetFocus` — retrieve the handle to the window that has the keyboard focus.
pub extern "win64" fn GetFocus() -> usize {
    #[cfg(windows)]
    {
        let hwnd = unsafe { host_get_focus() };
        refresh_guest_tls_after_host_call();
        return hwnd;
    }
    #[cfg(target_os = "linux")]
    {
        let window = linux_edit::focus();
        if window_shares_input(window) { window } else { 0 }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

/// `DefWindowProcW` — no message routing yet; a benign failure.
pub extern "win64" fn DefWindowProcW(_window: usize, message: u32, wp: usize, _lp: isize) -> isize {
    #[cfg(windows)]
    {
        let result = unsafe { host_def_window_proc_w(_window, message, wp, _lp) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(not(windows))]
    {
        match message {
            #[cfg(target_os = "linux")]
            0x0180..=0x01a9 => linux_listbox::message(_window, message, wp, _lp).unwrap_or(0),
            0x000c => (unsafe { SetWindowTextW(_window, _lp as *const u16) }) as isize,
            0x000d => (unsafe { GetWindowTextW(_window, _lp as *mut u16, wp.min(i32::MAX as usize) as i32) }) as isize,
            0x000e => GetWindowTextLengthW(_window) as isize,
            #[cfg(target_os = "linux")]
            0x020a | 0x020e => {
                let parent = WINDOWS.lock().unwrap().iter()
                    .find(|window| window.hwnd == _window && !window.destroying)
                    .and_then(|window| window.parent);
                parent.map_or(0, |parent| SendMessageW(parent, message, wp, _lp))
            }
            WM_NCCREATE => 1, // TRUE: allow CreateWindowExW to finish
            #[cfg(target_os = "linux")]
            WM_PAINT => {
                if let Some(window) = WINDOWS.lock().unwrap().iter_mut().find(|window| window.hwnd == _window) {
                    linux_gdi::validate(window, None);
                }
                0
            }
            WM_CLOSE => {
                #[cfg(target_os = "linux")]
                if linux_dialog_template::end(_window, 2) { return 0; }
                let _ = DestroyWindow(_window);
                0
            }
            0x0014 => 1, // WM_ERASEBKGND: claim to have erased the background
            _ => {
                rt::log!(format_args!(
                    "DefWindowProcW(msg=0x{message:X}, wp=0x{wp:X})"
                ));
                0
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn message_owner(windows: &[Window], queued: &QueuedMessage) -> Option<u32> {
    if queued.hwnd == 0 {
        Some(queued.thread)
    } else {
        windows.iter().find(|window| window.hwnd == queued.hwnd).map(|window| window.owner_thread)
    }
}

#[cfg(target_os = "linux")]
fn queue_category(message: u32) -> u32 {
    match message {
        0x0100..=0x0109 => 0x0001, // QS_KEY
        0x0200 => 0x0002,          // QS_MOUSEMOVE
        0x0201..=0x020e => 0x0004, // QS_MOUSEBUTTON
        0x0113 => 0x0010,          // QS_TIMER
        WM_PAINT => 0x0020,
        0x0312 => 0x0080,          // QS_HOTKEY
        _ => 0x0108,               // QS_ALLPOSTMESSAGE | QS_POSTMESSAGE
    }
}

#[cfg(target_os = "linux")]
fn message_queue_status(mask: u32, observe: bool) -> (u32, u32) {
    let thread = crate::kernel32::GetCurrentThreadId();
    let (mut present, mut changed) = (0, 0);
    {
        let windows = WINDOWS.lock().unwrap();
        let mut queue = MESSAGE_QUEUE.lock().unwrap();
        for message in queue.iter_mut().filter(|message| message_owner(&windows, message) == Some(thread)) {
            let category = queue_category(message.message) & mask;
            present |= category;
            changed |= category & !message.seen;
            if observe {
                message.seen |= category;
            }
        }
    }
    const QS_PAINT: u32 = 0x0020;
    if mask & QS_PAINT != 0 {
        let (pending, fresh) = linux_gdi::paint_queue_status(thread, observe);
        present |= if pending { QS_PAINT } else { 0 };
        changed |= if fresh { QS_PAINT } else { 0 };
    }
    let (event_present, event_changed) = linux_win_events::queue_status(thread, mask, observe);
    (present | event_present, changed | event_changed)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetQueueStatus(mask: u32) -> u32 {
    if mask & !0x1dff != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    drain_host_events();
    let (present, changed) = message_queue_status(mask, true);
    (present << 16) | changed
}

#[cfg(target_os = "linux")]
fn queued_message(hwnd: usize, min: u32, max: u32, remove: bool) -> Option<QueuedMessage> {
    let thread = crate::kernel32::GetCurrentThreadId();
    let matches_id = |id| min == 0 && max == 0 || (min..=max).contains(&id);
    {
        let windows = WINDOWS.lock().unwrap();
        let mut queue = MESSAGE_QUEUE.lock().unwrap();
        if let Some(index) = queue.iter().position(|queued| {
            let owner = message_owner(&windows, queued);
            let matches_window = match hwnd {
                0 => true,
                usize::MAX => queued.hwnd == 0,
                other => other == queued.hwnd,
            };
            owner == Some(thread) && (queued.message == WM_QUIT
                || (matches_window && matches_id(queued.message)))
        }) {
            return if remove { queue.remove(index) } else { Some(queue[index]) };
        }
    }
    if !matches_id(WM_PAINT) || hwnd == usize::MAX {
        return None;
    }
    linux_gdi::pending_paint_for_thread(hwnd, remove, Some(thread)).map(|hwnd| QueuedMessage {
        seen: 0,
        thread,
        hwnd,
        message: WM_PAINT,
        wp: 0,
        lp: 0,
        time: message_ticks(),
        extra: 0,
        point: pointer_position(),
        pointer: None,
    })
}

#[cfg(target_os = "linux")]
pub extern "win64" fn PostThreadMessageA(thread: u32, message: u32, wp: usize, lp: isize) -> i32 {
    PostThreadMessageW(thread, message, wp, lp)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn PostThreadMessageW(thread: u32, message: u32, wp: usize, lp: isize) -> i32 {
    if thread == 0 || !std::path::Path::new(&format!("/proc/self/task/{thread}")).exists() {
        rt::set_guest_last_error(1444); // ERROR_INVALID_THREAD_ID
        return 0;
    }
    MESSAGE_QUEUE.lock().unwrap().push_back(QueuedMessage {
        seen: 0,
        thread,
        hwnd: 0,
        message,
        wp,
        lp,
        time: message_ticks(),
        extra: 0,
        point: pointer_position(),
        pointer: None,
    });
    linux_message_wait::notify_thread(thread);
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn MsgWaitForMultipleObjects(
    count: u32, handles: *const usize, all: i32, timeout: u32, _mask: u32,
) -> u32 {
    unsafe { wait_for_objects_or_messages(count, handles, timeout, _mask, u32::from(all != 0)) }
}

#[cfg(target_os = "linux")]
pub(crate) unsafe fn wait_for_objects_or_messages(
    count: u32, handles: *const usize, timeout: u32, mask: u32, flags: u32,
) -> u32 {
    if count > 63 || (count != 0 && handles.is_null()) || flags & !7 != 0 {
        rt::set_guest_last_error(87);
        return crate::sync::WAIT_FAILED;
    }
    const WAIT_ALL: u32 = 1;
    const INPUT_AVAILABLE: u32 = 4;
    let all = flags & WAIT_ALL != 0;
    if mask == 0 && count != 0 {
        return unsafe { crate::sync::WaitForMultipleObjects(count, handles, i32::from(all), timeout) };
    }
    let handles_slice = if count == 0 { &[] } else {
        unsafe { std::slice::from_raw_parts(handles, count as usize) }
    };
    let start = std::time::Instant::now();
    let mut waiter: Option<linux_message_wait::Waiter> = None;
    let mut _object_wake = None;
    let mut file_changes: Option<crate::sync::ObjectWaitFiles> = None;
    loop {
        if let Some(waiter) = &waiter { waiter.clear(); }
        if let Some(changes) = &mut file_changes {
            if let Err(error) = changes.refresh(handles_slice) {
                rt::set_guest_last_error(crate::storage::file_error(&error));
                return crate::sync::WAIT_FAILED;
            }
        }
        drain_host_events();
        if flags & 2 != 0 && crate::kernel32::linux_apc::dispatch_apcs(0) {
            return 0xc0; // WAIT_IO_COMPLETION
        }
        let objects_delay = (timeout != 0 && count != 0)
            .then(|| crate::sync::message_object_delay(handles_slice))
            .flatten();
        let (present, changed) = message_queue_status(mask, false);
        let input = if flags & INPUT_AVAILABLE != 0 { present } else { changed } != 0;
        if count != 0 && (!all || input) {
            let result = unsafe { crate::sync::WaitForMultipleObjects(count, handles, i32::from(all), 0) };
            if result != crate::sync::WAIT_TIMEOUT { return result; }
            if !all && input { return count; }
        } else if input {
            return count;
        }
        let delay = if timeout == u32::MAX {
            u64::MAX
        } else {
            let remaining = u64::from(timeout).saturating_sub(start.elapsed().as_millis() as u64);
            if remaining == 0 { return crate::sync::WAIT_TIMEOUT; }
            remaining
        };
        let Some(active) = &waiter else {
            let Ok(wake) = linux_message_wait::Waiter::for_messages(flags & 2 != 0) else {
                rt::set_guest_last_error(8);
                return crate::sync::WAIT_FAILED;
            };
            if count != 0 {
                _object_wake = Some(crate::sync::subscribe_object_wait(handles_slice, &wake));
            }
            match crate::sync::ObjectWaitFiles::open(handles_slice) {
                Ok(changes) => file_changes = Some(changes),
                Err(error) => {
                    rt::set_guest_last_error(crate::storage::file_error(&error));
                    return crate::sync::WAIT_FAILED;
                }
            }
            waiter = Some(wake);
            continue; // Recheck the queue and objects with their wakeups armed.
        };
        if file_changes.as_ref().is_some_and(crate::sync::ObjectWaitFiles::changed) {
            continue;
        }
        let delay = objects_delay.map_or(delay, |deadline| deadline.min(delay));
        active.wait_with_file(
            delay,
            file_changes.as_ref().map_or(-1, crate::sync::ObjectWaitFiles::fd),
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn queue_status_distinguishes_new_and_existing_messages() {
    use std::ptr::null;
    const POSTED: u32 = 0x0008;
    const MESSAGE: u32 = 0x8001;
    std::thread::spawn(|| {
        post_queued(0, MESSAGE, 0, 0);
        assert_eq!(GetQueueStatus(POSTED), (POSTED << 16) | POSTED);
        assert_eq!(GetQueueStatus(POSTED), POSTED << 16);
        unsafe {
            assert_eq!(wait_for_objects_or_messages(0, null(), 0, POSTED, 0), crate::sync::WAIT_TIMEOUT);
            assert_eq!(wait_for_objects_or_messages(0, null(), 0, POSTED, 4), 0);
        }
        assert!(queued_message(0, MESSAGE, MESSAGE, true).is_some());
        assert_eq!(GetQueueStatus(POSTED), 0);
    }).join().unwrap();
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn message_wait_wakes_at_a_waitable_timer_deadline() {
    use crate::sync::{CreateWaitableTimerW, SetWaitableTimer, WAIT_OBJECT_0};
    use std::ptr::{null, null_mut};

    let timer = unsafe { CreateWaitableTimerW(null(), 0, null()) };
    assert_ne!(timer, 0);
    let due = -300_000i64; // 30 ms in 100 ns ticks.
    assert_eq!(unsafe { SetWaitableTimer(timer, &due, 0, 0, null_mut(), 0) }, 1);
    assert_eq!(unsafe { wait_for_objects_or_messages(1, &timer, 1_000, 0x0008, 0) }, WAIT_OBJECT_0);
    assert_eq!(crate::storage::CloseHandle(timer), 1);
}

/// `PeekMessageW` — drain host events and pop one queued message without blocking.
pub unsafe extern "win64" fn PeekMessageW(
    message: *mut u8,
    _window: usize,
    _min: u32,
    _max: u32,
    _remove: u32,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_peek_message_w(message, _window, _min, _max, _remove) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        linux_input_groups::register_queue();
        note_message_activity();
        drain_host_events();
        let mask = _remove >> 16;
        if mask == 0 || mask & 0x0108 != 0 {
            linux_win_events::pump();
        }
        message_queue_status(if mask == 0 { 0xffff } else { mask }, true);
        let popped = queued_message(_window, _min, _max, _remove & 1 != 0);
        if let Some(queued) = popped {
            if _remove & 1 != 0 {
                linux_keyboard::dequeue(queued.message, queued.wp, queued.lp as usize);
            }
            unsafe {
                fill_message_buffer(message, queued);
            }
            return 1;
        }
        0
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        #[allow(unreachable_code)]
        0
    }
}

/// `GetMessageW` — dequeue the next message; `0` on `WM_QUIT`, `1` otherwise.
///
/// On Linux, pump host events and wait for the calling thread's next message.
pub unsafe extern "win64" fn GetMessageW(
    message: *mut u8,
    _window: usize,
    _min: u32,
    _max: u32,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_message_w(message, _window, _min, _max) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        linux_input_groups::register_queue();
        if message.is_null() {
            rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
            return -1;
        }
        let mut waiter: Option<linux_message_wait::Waiter> = None;
        loop {
            if let Some(waiter) = &waiter {
                waiter.clear();
            }
            note_message_activity();
            drain_host_events();
            linux_win_events::pump();
            message_queue_status(0xffff, true);
            let popped = queued_message(_window, _min, _max, true);
            if let Some(queued) = popped {
                unsafe {
                    linux_keyboard::dequeue(queued.message, queued.wp, queued.lp as usize);
                    fill_message_buffer(message, queued);
                }
                return if queued.message == WM_QUIT { 0 } else { 1 };
            }
            if let Some(active) = &waiter {
                active.wait(u64::MAX);
            } else {
                match linux_message_wait::Waiter::new() {
                    Ok(active) => waiter = Some(active),
                    Err(_) => {
                        rt::set_guest_last_error(8);
                        return -1;
                    }
                }
            }
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        #[allow(unreachable_code)]
        0
    }
}

/// `PostQuitMessage` — post `WM_QUIT` to the current thread's message queue.
pub extern "win64" fn PostQuitMessage(_exit_code: i32) {
    #[cfg(windows)]
    {
        unsafe { host_post_quit_message(_exit_code) };
        refresh_guest_tls_after_host_call();
    }
    #[cfg(not(windows))]
    post_queued(0, WM_QUIT, _exit_code as usize, 0);
}

/// `UpdateWindow` — send `WM_PAINT` if the window's update region is not empty.
pub extern "win64" fn UpdateWindow(_window: usize) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_update_window(_window) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if _window != 0 && linux_gdi::pending_paint(_window, true).is_some() {
            dispatch_to_wndproc(_window, WM_PAINT, 0, 0);
        }
        linux_ui::present_dirty();
    }
    #[allow(unreachable_code)]
    1
}

/// `TranslateMessage` — nothing to do.
pub unsafe extern "win64" fn TranslateMessage(_message: *const u8) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_translate_message(_message) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if _message.is_null() || unsafe { _message.add(8).cast::<u32>().read_unaligned() } != WM_KEYDOWN {
            return 0;
        }
        let lp = unsafe { _message.add(0x18).cast::<usize>().read_unaligned() };
        let value = ((lp >> 32) & 0x1f_ffff) as u32;
        let key = unsafe { _message.add(0x10).cast::<usize>().read_unaligned() };
        let mut units = [0; 2];
        let text = if key == linux_send_input::PACKET_KEY as usize {
            units[0] = value as u16;
            Some(&units[..1])
        } else {
            char::from_u32(value).filter(|&ch| ch != '\0')
                .map(|ch| &*ch.encode_utf16(&mut units))
        };
        if let Some(text) = text {
            let hwnd = unsafe { _message.cast::<usize>().read_unaligned() };
            // Deliver the translated units before later input already in the queue.
            let mut queue = MESSAGE_QUEUE.lock().unwrap();
            for &unit in text.iter().rev() {
                queue.push_front(QueuedMessage { seen: 0, thread: crate::kernel32::GetCurrentThreadId(), hwnd, message: linux_edit::WM_CHAR,
                    wp: unit as usize, lp: lp as u32 as i32 as isize,
                    time: unsafe { _message.add(0x20).cast::<u32>().read_unaligned() },
                    extra: MESSAGE_EXTRA_INFO.get(),
                    point: unsafe { _message.add(0x24).cast::<[i32; 2]>().read_unaligned() }, pointer: None });
            }
        }
        return 1;
    }
    #[allow(unreachable_code)]
    1
}

/// `DispatchMessageW` — call the window's guest wndproc on Linux.
pub unsafe extern "win64" fn DispatchMessageW(message: *const u8) -> isize {
    #[cfg(windows)]
    {
        if !message.is_null() && mead_rt::trace_enabled("MEAD_TRACE_INPUT") {
            let message_id = unsafe { message.add(8).cast::<u32>().read_unaligned() };
            if (0x0200..=0x020E).contains(&message_id) || (0x0100..=0x0109).contains(&message_id) {
                let window = unsafe { message.cast::<usize>().read_unaligned() };
                let wp = unsafe { message.add(0x10).cast::<usize>().read_unaligned() };
                let lp = unsafe { message.add(0x18).cast::<isize>().read_unaligned() };
                rt::log!(format_args!(
                    "DispatchMessageW(hwnd=0x{window:X}, msg=0x{message_id:X}, wp=0x{wp:X}, lp=0x{lp:X})"
                ));
            }
        }
        let result = unsafe { host_dispatch_message_w(message) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if message.is_null() {
            return 0;
        }
        let hwnd = unsafe { message.cast::<usize>().read_unaligned() };
        let message_id = unsafe { message.add(8).cast::<u32>().read_unaligned() };
        if message_id == WM_QUIT {
            return 0;
        }
        let wp = unsafe { message.add(0x10).cast::<usize>().read_unaligned() };
        let lp = unsafe { message.add(0x18).cast::<isize>().read_unaligned() };
        if mead_rt::trace_enabled("MEAD_TRACE_INPUT") {
            let time = unsafe { message.add(0x20).cast::<u32>().read_unaligned() };
            let last_time = LAST_MESSAGE_TIME.get();
            rt::log!(format_args!(
                "DispatchMessageW(hwnd=0x{hwnd:X}, msg=0x{message_id:X}, wp=0x{wp:X}, lp=0x{lp:X}, time={time}, last_time={last_time})"
            ));
        }
        #[cfg(debug_assertions)]
        let _span = crate::hang_trace::Span::begin(
            "DispatchMessageW",
            format_args!("hwnd={hwnd:#x} msg={message_id:#x} wp={wp:#x} lp={lp:#x}"),
        );
        if message_id == 0x0113 && lp != 0 {
            let time = unsafe { message.add(0x20).cast::<u32>().read_unaligned() };
            unsafe { call_guest_win64(lp as usize, hwnd, message_id as usize, wp, time as usize) };
            return 0;
        }
        linux_keyboard::dispatch(message_id, wp, lp, || dispatch_to_wndproc(hwnd, message_id, wp, lp))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        #[allow(unreachable_code)]
        0
    }
}

/// Registered window messages: same id for the same name, like Windows.
///
/// Winit registers "Winit::WakeupMsg" and friends lazily and asserts the id is
/// nonzero, so a trap stub returning 0 aborts the guest mid-event-loop setup.
/// Real registered messages live in 0xC000-0xFFFF.
static REGISTERED_MESSAGES: Mutex<Vec<(String, u32)>> = Mutex::new(Vec::new());
static NEXT_MESSAGE_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0xC000);

fn registered_message(name: &str) -> u32 {
    let mut table = REGISTERED_MESSAGES.lock().unwrap();
    if let Some((_, id)) = table.iter().find(|(known, _)| known == name) {
        return *id;
    }
    let id = NEXT_MESSAGE_ID.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    table.push((name.to_string(), id));
    id
}

/// `RegisterWindowMessageA` — stable nonzero id per name.
pub unsafe extern "win64" fn RegisterWindowMessageA(name: *const u8) -> u32 {
    let text = unsafe { crate::kernel32::ms_string(name) };
    let id = registered_message(&text);
    rt::log!(format_args!("RegisterWindowMessageA({text:?}) -> 0x{id:X}"));
    id
}

/// `RegisterWindowMessageW` — stable nonzero id per name.
pub unsafe extern "win64" fn RegisterWindowMessageW(name: *const u16) -> u32 {
    let text = unsafe { rt::wide_to_string(name) }.unwrap_or_default();
    let id = registered_message(&text);
    rt::log!(format_args!("RegisterWindowMessageW({text:?}) -> 0x{id:X}"));
    id
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[unsafe(naked)]
pub unsafe extern "win64" fn wsprintfW(_output: *mut u16, _format: *const u16) -> i32 {
    // Home the register arguments to produce a contiguous Win64 va_list.
    std::arch::naked_asm!(
        "mov [rsp + 24], r8",
        "mov [rsp + 32], r9",
        "lea r8, [rsp + 24]",
        "jmp {format}",
        format = sym wvsprintfW,
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub unsafe extern "win64" fn wvsprintfW(output: *mut u16, format: *const u16, args: usize) -> i32 {
    unsafe { crate::msvcrt::_vsnwprintf(output, 1024, format, args) }
}

/// `MessageBoxW` — a console-backed modal dialog.
///
/// Phase 1 renders the dialog in the host terminal and blocks until the user
/// presses Enter. That matters for the visible-window milestone: the guest's
/// error path opens this dialog, and while it waits the guest's real host
/// windows (X11) stay on screen — exactly the behavior of a modal Win32
/// message box.
pub unsafe extern "win64" fn MessageBoxW(
    _parent: usize,
    text: *const u16,
    caption: *const u16,
    _kind: u32,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_message_box_w(_parent, text, caption, _kind) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[allow(unreachable_code)]
    let body = unsafe { rt::wide_to_string(text) }.unwrap_or_default();
    let caption = unsafe { rt::wide_to_string(caption) }.unwrap_or_default();
    #[cfg(target_os = "linux")]
    if let Some(result) = mead_host::linux_dialogs::message(&caption, &body, _kind) {
        return result;
    }
    rt::log!(format_args!(
        "MessageBoxW({caption:?}) — blocking until dismissed"
    ));
    mead_console::write_text_stdout(&format!(
        "\n[{caption}]\n{body}\n(Press Enter to dismiss)\n"
    ));
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    1 // IDOK
}

pub extern "win64" fn GetForegroundWindow() -> usize {
    #[cfg(windows)]
    return unsafe { host_get_foreground_window() };
    #[cfg(target_os = "linux")]
    return mead_host::linux_x11::focused_guest_window().unwrap_or(0);
    #[cfg(not(any(target_os = "linux", windows)))]
    0
}

#[cfg(target_os = "linux")]
thread_local! {
    static MESSAGE_ACTIVITY: std::sync::Arc<std::sync::atomic::AtomicU64> =
        std::sync::Arc::new(std::sync::atomic::AtomicU64::new(crate::kernel32::GetTickCount64()));
}

#[cfg(target_os = "linux")]
fn note_message_activity() {
    MESSAGE_ACTIVITY.with(|activity| {
        activity.store(crate::kernel32::GetTickCount64(), std::sync::atomic::Ordering::Relaxed);
    });
}

#[cfg(target_os = "linux")]
pub extern "win64" fn IsHungAppWindow(window: usize) -> i32 {
    let windows = WINDOWS.lock().unwrap();
    let Some(window) = windows.iter().find(|entry| entry.hwnd == window && !entry.destroying) else {
        return 0;
    };
    let last = window.message_activity.load(std::sync::atomic::Ordering::Relaxed);
    i32::from(crate::kernel32::GetTickCount64().saturating_sub(last) >= 5_000)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SendMessageTimeoutW(
    window: usize,
    message: u32,
    wparam: usize,
    lparam: isize,
    flags: u32,
    _timeout: u32,
    output: *mut usize,
) -> isize {
    if flags & !0x2b != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    if window == 0xffff {
        rt::set_guest_last_error(50);
        return 0;
    }
    let owner = unsafe { GetWindowThreadProcessId(window, std::ptr::null_mut()) };
    if owner == 0 {
        rt::set_guest_last_error(1400);
        return 0;
    }
    if owner != crate::kernel32::GetCurrentThreadId() {
        let error = if flags & 2 != 0 && IsHungAppWindow(window) != 0 { 1460 } else { 50 };
        rt::set_guest_last_error(error);
        return 0;
    }
    // Same-thread sends invoke the window procedure directly and ignore the timeout.
    let result = SendMessageW(window, message, wparam, lparam);
    if flags & 0x20 != 0 && IsWindow(window) == 0 {
        rt::set_guest_last_error(1400);
        return 0;
    }
    if !output.is_null() {
        unsafe { output.write_unaligned(result as usize) };
    }
    1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn DwmDefWindowProc(
    _window: usize, _message: u32, _wparam: usize, _lparam: isize, _result: *mut isize,
) -> i32 {
    // X11 window-manager decorations handle their own hit testing.
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn DwmGetWindowAttribute(
    hwnd: usize, attribute: u32, output: *mut u8, size: u32,
) -> i32 {
    const INVALID_ARGUMENT: i32 = 0x8007_0057u32 as i32;
    let windows = WINDOWS.lock().unwrap();
    let Some(window) = windows.iter().find(|window| window.hwnd == hwnd && !window.destroying) else {
        return 0x8007_0578u32 as i32;
    };
    let expected = match attribute {
        9 => 16, // DWMWA_EXTENDED_FRAME_BOUNDS
        14 | 19 | 20 => 4,
        _ => return INVALID_ARGUMENT,
    };
    if output.is_null() || size != expected {
        return INVALID_ARGUMENT;
    }
    if attribute == 9 {
        let [left, top, right, bottom] = linux_ui::window_rect(&windows, window);
        let [x, y] = root_screen_origin(&windows, window);
        let fallback = [left.saturating_add(x), top.saturating_add(y),
            right.saturating_add(x), bottom.saturating_add(y)];
        let frame = mead_host::linux_x11::guest_frame_bounds(hwnd).unwrap_or(fallback);
        unsafe { output.cast::<[i32; 4]>().write_unaligned(frame) };
    } else {
        // Mead does not cloak its windows. Visibility and minimization have separate state.
        let value = i32::from(attribute != 14 && window.ui.dwm_dark_frame);
        unsafe { output.cast::<i32>().write_unaligned(value) };
    }
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn DwmSetWindowAttribute(
    hwnd: usize, attribute: u32, value: *const u8, size: u32,
) -> i32 {
    let mut windows = WINDOWS.lock().unwrap();
    let Some(window) = windows.iter_mut().find(|window| window.hwnd == hwnd && !window.destroying) else {
        return 0x8007_0578u32 as i32; // HRESULT_FROM_WIN32(ERROR_INVALID_WINDOW_HANDLE)
    };
    // Windows used both IDs for the dark-frame policy across releases.
    if !matches!(attribute, 19 | 20) || value.is_null() || size != 4 {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    let dark = unsafe { value.cast::<i32>().read_unaligned() } != 0;
    window.ui.dwm_dark_frame = dark;
    mead_host::linux_x11::set_guest_window_dark_frame(hwnd, dark);
    0
}

#[cfg(target_os = "linux")]
fn frame_blur(margins: [i32; 4], size: (u32, u32)) -> Option<Vec<[i32; 4]>> {
    if margins == [0; 4] {
        return None;
    }
    if margins.iter().any(|&margin| margin < 0) {
        return Some(Vec::new()); // Whole-window compositor hint.
    }
    let [width, height] = [size.0, size.1].map(|value| value.min(i32::MAX as u32) as i32);
    let [left, right, top, bottom] = margins;
    let left = left.min(width);
    let right = width.saturating_sub(right).max(left);
    let top = top.min(height);
    let bottom = height.saturating_sub(bottom).max(top);
    let regions = [[0, 0, width, top], [0, bottom, width, height],
                   [0, top, left, bottom], [right, top, width, bottom]];
    let regions: Vec<_> = regions.into_iter().filter(|r| r[0] < r[2] && r[1] < r[3]).collect();
    (!regions.is_empty()).then_some(regions)
}

#[cfg(target_os = "linux")]
fn apply_dwm_blur(window: &Window) -> bool {
    let regions = match (&window.ui.dwm_blur, frame_blur(window.ui.dwm_margins, window.ui.size)) {
        (Some(explicit), _) if explicit.is_empty() => Some(Vec::new()),
        (_, Some(frame)) if frame.is_empty() => Some(frame),
        (Some(explicit), Some(mut frame)) => {
            frame.extend_from_slice(explicit);
            Some(frame)
        }
        (Some(explicit), None) => Some(explicit.clone()),
        (None, frame) => frame,
    };
    mead_host::linux_x11::set_guest_window_blur(window.hwnd, regions.as_deref())
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn DwmExtendFrameIntoClientArea(hwnd: usize, margins: *const [i32; 4]) -> i32 {
    if margins.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let mut windows = WINDOWS.lock().unwrap();
    let Some(window) = windows.iter_mut().find(|window| window.hwnd == hwnd && !window.destroying) else {
        return 0x8007_0578u32 as i32;
    };
    if window.parent.is_some() {
        return 0x8007_0032u32 as i32;
    }
    let original = std::mem::replace(&mut window.ui.dwm_margins, unsafe { margins.read_unaligned() });
    if mead_host::linux_x11::window_xid(hwnd).is_none() || apply_dwm_blur(window) {
        return 0;
    }
    window.ui.dwm_margins = original;
    0x8007_0032u32 as i32
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn dwm_attributes_report_headless_frame_and_dark_mode() {
    let class: Vec<u16> = "STATIC".encode_utf16().chain([0]).collect();
    let hwnd = unsafe {
        CreateWindowExW(0, class.as_ptr(), std::ptr::null(), 0, 15, 21, 48, 32, 0, 0, 0, 0)
    };
    assert_ne!(hwnd, 0);
    let mut actual = [0i32; 4];
    let mut expected = [0i32; 4];
    let mut dark = 1i32;
    unsafe {
        assert_eq!(DwmGetWindowAttribute(hwnd, 9, actual.as_mut_ptr().cast(), 4), 0x8007_0057u32 as i32);
        assert_eq!(DwmGetWindowAttribute(hwnd, 9, actual.as_mut_ptr().cast(), 16), 0);
        if mead_host::linux_x11::window_xid(hwnd).is_none() {
            assert_eq!(GetWindowRect(hwnd, expected.as_mut_ptr().cast()), 1);
            assert_eq!(actual, expected);
        }
        assert_eq!(DwmSetWindowAttribute(hwnd, 20, (&dark as *const i32).cast(), 4), 0);
        dark = 0;
        assert_eq!(DwmGetWindowAttribute(hwnd, 19, (&mut dark as *mut i32).cast(), 4), 0);
        assert_eq!(dark, 1);
        assert_eq!(DwmGetWindowAttribute(hwnd, 14, (&mut dark as *mut i32).cast(), 4), 0);
        assert_eq!(dark, 0);
    }
    assert_eq!(DestroyWindow(hwnd), 1);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn frame_blur_margins_follow_size_and_support_whole_window() {
    assert_eq!(frame_blur([0; 4], (80, 40)), None);
    assert_eq!(frame_blur([-1; 4], (80, 40)), Some(Vec::new()));
    assert_eq!(frame_blur([2, 3, 4, 5], (80, 40)), Some(vec![
        [0, 0, 80, 4], [0, 35, 80, 40], [0, 4, 2, 35], [77, 4, 80, 35],
    ]));
    assert_eq!(frame_blur([0, 0, 0, 50], (20, 10)), Some(vec![[0, 0, 20, 10]]));
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn DwmEnableBlurBehindWindow(hwnd: usize, blur: *const u8) -> i32 {
    if IsWindow(hwnd) == 0 {
        return 0x8007_0578u32 as i32;
    }
    if blur.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let flags = unsafe { blur.cast::<u32>().read_unaligned() };
    if flags & !7 != 0 {
        return 0x8007_0057u32 as i32;
    }
    if flags & 1 == 0 {
        return 0x8007_0032u32 as i32; // Partial updates require stored DWM state.
    }
    let enabled = unsafe { blur.add(4).cast::<i32>().read_unaligned() } != 0;
    let region = if enabled && flags & 2 != 0 {
        let handle = unsafe { blur.add(8).cast::<usize>().read_unaligned() };
        if handle == 0 {
            Some(Vec::new())
        } else {
            let Some(rectangles) = linux_gdi::region_rectangles(handle) else {
                return 0x8007_0006u32 as i32;
            };
            (!rectangles.is_empty()).then_some(rectangles)
        }
    } else {
        enabled.then(Vec::new)
    };
    let mut windows = WINDOWS.lock().unwrap();
    let Some(window) = windows.iter_mut().find(|window| window.hwnd == hwnd && !window.destroying) else {
        return 0x8007_0578u32 as i32;
    };
    let previous = std::mem::replace(&mut window.ui.dwm_blur, region);
    if apply_dwm_blur(window) {
        0
    } else {
        window.ui.dwm_blur = previous;
        0x8007_0032u32 as i32
    }
}

#[cfg(target_os = "linux")]
static ROTATION_PREFERENCES: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0);

#[cfg(target_os = "linux")]
pub extern "win64" fn SetDisplayAutoRotationPreferences(preferences: u32) -> i32 {
    if preferences & !0xf != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    ROTATION_PREFERENCES.store(preferences, std::sync::atomic::Ordering::Relaxed);
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetDisplayAutoRotationPreferences(output: *mut u32) -> i32 {
    if output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let preferences = ROTATION_PREFERENCES.load(std::sync::atomic::Ordering::Relaxed);
    unsafe { output.write_unaligned(preferences) };
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn FlashWindowEx(info: *const u8) -> i32 {
    if info.is_null() || unsafe { info.cast::<u32>().read_unaligned() } != 32 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let hwnd = unsafe { info.add(8).cast::<usize>().read_unaligned() };
    let flags = unsafe { info.add(16).cast::<u32>().read_unaligned() };
    if flags & !0xf != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    if IsWindow(hwnd) == 0 {
        rt::set_guest_last_error(1400); // ERROR_INVALID_WINDOW_HANDLE
        return 0;
    }
    let active = GetForegroundWindow() == hwnd;
    // The X11 window manager chooses how to draw and clear its attention indicator.
    let attention = flags & 3 != 0 && !(active && flags & 0xc == 0xc);
    mead_host::linux_x11::set_guest_window_attention(hwnd, attention);
    i32::from(active)
}

pub extern "win64" fn BringWindowToTop(window: usize) -> i32 {
    #[cfg(target_os = "linux")]
    {
        let top_level = {
            let mut windows = WINDOWS.lock().unwrap();
            let Some(index) = windows.iter().position(|entry| entry.hwnd == window && !entry.destroying) else {
                rt::set_guest_last_error(1400); // ERROR_INVALID_WINDOW_HANDLE
                return 0;
            };
            let entry = windows.remove(index);
            let top_level = entry.parent.is_none();
            windows.push(entry);
            linux_ui::invalidate(&mut windows, window);
            top_level
        };
        if top_level && IsWindowVisible(window) != 0 {
            mead_host::linux_x11::raise_guest_window(window);
            mead_host::linux_x11::request_guest_activation(window);
        }
        linux_ui::present_dirty();
        1
    }
    #[cfg(not(target_os = "linux"))]
    SetWindowPos(window, 0, 0, 0, 0, 0, 3) // HWND_TOP | SWP_NOMOVE | SWP_NOSIZE
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn bring_window_to_top_reorders_siblings_without_changing_bounds() {
    let class: Vec<_> = "STATIC".encode_utf16().chain([0]).collect();
    let create = |parent, style| unsafe {
        CreateWindowExW(0, class.as_ptr(), std::ptr::null(), style,
            7, 9, 120, 60, parent, 0, 0, 0)
    };
    let parent = create(0, 0);
    let first = create(parent, 0x4000_0000);
    let second = create(parent, 0x4000_0000);
    assert!(parent != 0 && first != 0 && second != 0);
    assert_eq!(GetWindow(first, 0), second);
    let mut before = [0i32; 4];
    let mut after = [0i32; 4];
    assert_eq!(unsafe { GetWindowRect(first, before.as_mut_ptr().cast()) }, 1);
    assert_eq!(BringWindowToTop(first), 1);
    assert_eq!(GetWindow(second, 0), first);
    assert_eq!(unsafe { GetWindowRect(first, after.as_mut_ptr().cast()) }, 1);
    assert_eq!(after, before);
    assert_eq!(DestroyWindow(parent), 1);
}

pub extern "win64" fn AllowSetForegroundWindow(_pid: u32) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_allow_set_foreground_window(_pid) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if _pid == 0 || (_pid != u32::MAX && !std::path::Path::new("/proc").join(_pid.to_string()).is_dir()) {
            rt::set_guest_last_error(87); // ERROR_INVALID_PARAMETER
            return 0;
        }
        if !linux_desktop::interactive() || !mead_host::linux_x11::allow_guest_foreground(_pid) {
            rt::set_guest_last_error(5); // ERROR_ACCESS_DENIED
            return 0;
        }
        return 1;
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    0
}

pub extern "win64" fn SetForegroundWindow(_window: usize) -> i32 {
    #[cfg(windows)]
    return unsafe { host_set_foreground_window(_window) };
    #[cfg(target_os = "linux")]
    return i32::from(IsWindowVisible(_window) != 0
        && mead_host::linux_x11::request_guest_activation(_window));
    #[cfg(not(any(target_os = "linux", windows)))]
    1
}

pub extern "win64" fn GetActiveWindow() -> usize {
    #[cfg(windows)]
    return unsafe { host_get_active_window() };
    #[cfg(target_os = "linux")]
    {
        let foreground = GetForegroundWindow();
        let owner = crate::kernel32::GetCurrentThreadId();
        return WINDOWS.lock().unwrap().iter()
            .find(|window| window.hwnd == foreground && linux_input_groups::connected(owner, window.owner_thread) && !window.destroying)
            .map_or(0, |window| window.hwnd);
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    0
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct GuiThreadInfo<H> {
    size: u32,
    flags: u32,
    handles: [H; 6],
    caret_rect: [i32; 4],
}

#[cfg(target_os = "linux")]
unsafe fn gui_thread_info<H>(
    thread: u32, output: *mut u8, encode: impl FnMut(usize) -> H,
) -> i32 {
    let size = std::mem::size_of::<GuiThreadInfo<H>>() as u32;
    if output.is_null() || unsafe { output.cast::<u32>().read_unaligned() } != size {
        rt::set_guest_last_error(87);
        return 0;
    }
    let foreground = GetForegroundWindow();
    let windows = WINDOWS.lock().unwrap();
    let live = |window: &&Window| !window.destroying;
    let owner = |hwnd| windows.iter().filter(live)
        .find(|window| window.hwnd == hwnd).map(|window| window.owner_thread);
    let thread = if thread == 0 { owner(foreground).unwrap_or(0) } else { thread };
    if thread == 0 || !windows.iter().filter(live).any(|window| window.owner_thread == thread) {
        rt::set_guest_last_error(1444); // ERROR_INVALID_THREAD_ID
        return 0;
    }
    let on_thread = |hwnd| if owner(hwnd) == Some(thread) { hwnd } else { 0 };
    let menu = windows.iter().filter(live)
        .find(|window| window.owner_thread == thread && window.ui.menu_open())
        .map_or(0, |window| window.hwnd);
    let (capture, caret, rect, caret_visible) = if thread == crate::kernel32::GetCurrentThreadId() {
        let (caret, rect, visible) = linux_caret::thread_info();
        (on_thread(GetCapture()), on_thread(caret), rect, visible)
    } else {
        (0, 0, [0; 4], false)
    };
    let info = GuiThreadInfo {
        size,
        flags: u32::from(caret != 0 && caret_visible) | if menu != 0 { 0x14 } else { 0 },
        handles: [on_thread(foreground), on_thread(linux_edit::focus()), capture, menu, 0, caret].map(encode),
        caret_rect: if caret != 0 { rect } else { [0; 4] },
    };
    unsafe { output.cast::<GuiThreadInfo<H>>().write_unaligned(info) };
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetGUIThreadInfo(thread: u32, output: *mut u8) -> i32 {
    unsafe { gui_thread_info(thread, output, |handle| handle) }
}

#[cfg(target_os = "linux")]
pub unsafe fn get_gui_thread_info32(thread: u32, output: *mut u8) -> i32 {
    unsafe { gui_thread_info(thread, output, |handle| handle as u32) }
}

/// `PostMessageW` — enqueue into the Linux message queue.
pub extern "win64" fn PostMessageW(_window: usize, message: u32, wp: usize, _lp: isize) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_post_message_w(_window, message, wp, _lp) };
        refresh_guest_tls_after_host_call();
        if mead_rt::trace_enabled("MEAD_TRACE_INPUT") {
            rt::log!(format_args!(
                "PostMessageW(hwnd=0x{_window:X}, msg=0x{message:X}, wp=0x{wp:X}, lp=0x{_lp:X}) -> {result}"
            ));
        }
        return result;
    }
    #[cfg(not(windows))]
    {
        post_queued(_window, message, wp, _lp);
        if mead_rt::trace_enabled("MEAD_TRACE_INPUT") {
            rt::log!(format_args!(
                "PostMessageW(hwnd=0x{_window:X}, msg=0x{message:X}, wp=0x{wp:X}, lp=0x{_lp:X}) -> 1"
            ));
        }
        1
    }
}

pub extern "win64" fn SendMessageW(_window: usize, message: u32, wp: usize, _lp: isize) -> isize {
    #[cfg(windows)]
    {
        let mut effective_wp = wp;
        // EM_SETHANDLE (0x00BC): Windows 11 Notepad keeps Unix `LF` line endings in its
        // `HLOCAL` buffer assuming a ComCtl32 v6 Edit control (`ES_EX_ALLOWEOL_LF`), whereas
        // an unmanifested host process creates a v5 Edit control that requires `CRLF`. Expand
        // bare `\n` to `\r\n` in the `HLOCAL` buffer so Unix-EOL files render multi-line.
        if message == 0x00BC && wp != 0 {
            let locked = crate::kernel32::LocalLock(wp) as *const u16;
            if !locked.is_null() {
                let mut units = Vec::new();
                let mut i = 0usize;
                let mut has_bare_lf = false;
                loop {
                    let u = unsafe { locked.add(i).read_unaligned() };
                    if u == 0 {
                        break;
                    }
                    if u == b'\n' as u16
                        && (i == 0 || unsafe { locked.add(i - 1).read_unaligned() } != b'\r' as u16)
                    {
                        has_bare_lf = true;
                        units.push(b'\r' as u16);
                    }
                    units.push(u);
                    i += 1;
                }
                let _ = crate::kernel32::LocalUnlock(wp);
                if has_bare_lf {
                    units.push(0);
                    let reallocated = crate::kernel32::LocalReAlloc(
                        wp,
                        units.len() * 2,
                        0x0042, /* LMEM_MOVEABLE | LMEM_ZEROINIT */
                    );
                    if reallocated != 0 {
                        let dst = crate::kernel32::LocalLock(reallocated) as *mut u16;
                        if !dst.is_null() {
                            unsafe {
                                std::ptr::copy_nonoverlapping(units.as_ptr(), dst, units.len());
                            }
                            let _ = crate::kernel32::LocalUnlock(reallocated);
                            effective_wp = reallocated;
                        }
                    }
                }
            }
        }
        let result = unsafe { host_send_message_w(_window, message, effective_wp, _lp) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(not(windows))]
    {
        #[cfg(all(target_os = "linux", debug_assertions))]
        let _span = crate::hang_trace::Span::begin(
            "SendMessageW",
            format_args!("hwnd={_window:#x} msg={message:#x} wp={wp:#x} lp={_lp:#x}"),
        );
        #[cfg(target_os = "linux")]
        linux_hooks::call_window_proc(_window, message, wp, _lp);
        let result = dispatch_to_wndproc(_window, message, wp, _lp);
        if mead_rt::trace_enabled("MEAD_TRACE_INPUT") {
            rt::log!(format_args!(
                "SendMessageW(hwnd=0x{_window:X}, msg=0x{message:X}, wp=0x{wp:X}) -> 0x{result:X}"
            ));
        }
        result
    }
}

#[cfg(target_os = "linux")]
pub fn broadcast_message(message: u32, wp: usize, lp: isize) -> isize {
    let windows: Vec<_> = WINDOWS.lock().unwrap().iter()
        .filter(|window| window.parent.is_none() && !window.destroying)
        .map(|window| window.hwnd)
        .collect();
    windows.into_iter().map(|window| SendMessageW(window, message, wp, lp)).last().unwrap_or(0)
}

/// Invoke the previous window procedure after subclassing.
pub extern "win64" fn CallWindowProcW(
    _prev: usize,
    _window: usize,
    _message: u32,
    _wp: usize,
    _lp: isize,
) -> isize {
    #[cfg(windows)]
    {
        let result = unsafe { host_call_window_proc_w(_prev, _window, _message, _wp, _lp) };
        refresh_guest_tls_after_host_call();
        if mead_rt::trace_enabled("MEAD_TRACE_INPUT")
            && ((0x0200..=0x020E).contains(&_message) || (0x0100..=0x0109).contains(&_message))
        {
            rt::log!(format_args!(
                "CallWindowProcW(hwnd=0x{_window:X}, msg=0x{_message:X}, prev=0x{_prev:X}) -> 0x{result:X}"
            ));
        }
        return result;
    }
    #[cfg(target_os = "linux")]
    if _prev != 0 {
        return unsafe { call_guest_win64(_prev, _window, _message as usize, _wp, _lp as usize) } as isize;
    }
    #[allow(unreachable_code)]
    0
}

/// `ClientToScreen`/`ScreenToClient` — no offset between them.
pub unsafe extern "win64" fn ClientToScreen(_window: usize, point: *mut u8) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_client_to_screen(_window, point) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if point.is_null() || IsWindow(_window) == 0 {
            return 0;
        }
        unsafe { MapWindowPoints(_window, 0, point.cast(), 1) };
        1
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    i32::from(!point.is_null())
}

pub unsafe extern "win64" fn ScreenToClient(_window: usize, point: *mut u8) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_screen_to_client(_window, point) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if point.is_null() || IsWindow(_window) == 0 {
            return 0;
        }
        unsafe { MapWindowPoints(0, _window, point.cast(), 1) };
        1
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    i32::from(!point.is_null())
}

/// `GetUpdateRect` — query pending client damage without validating it.
pub unsafe extern "win64" fn GetUpdateRect(window: usize, rect: *mut u8, erase: i32) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_update_rect(window, rect, erase) };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(target_os = "linux")]
    unsafe {
        i32::from(linux_gdi::get_update_rect(window, rect, erase != 0))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (window, rect, erase);
        0
    }
}

/// `ValidateRect` — remove pending client damage.
pub unsafe extern "win64" fn ValidateRect(_window: usize, _rect: *const u8) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_validate_rect(_window, _rect) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(entry) = WINDOWS.lock().unwrap().iter_mut().find(|entry| entry.hwnd == _window) {
            linux_gdi::validate(entry, unsafe { linux_gdi::read_rect(_rect) });
            return 1;
        }
        0
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub extern "win64" fn InvalidateRgn(_window: usize, _region: usize, _erase: i32) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_invalidate_rgn(_window, _region, _erase) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        i32::from(linux_gdi::redraw(_window, None, _region, 1 | (u32::from(_erase != 0) << 2)))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub unsafe extern "win64" fn RedrawWindow(
    _window: usize,
    _rect: *const u8,
    _region: usize,
    _flags: u32,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_redraw_window(_window, _rect, _region, _flags) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if !linux_gdi::redraw(_window, unsafe { linux_gdi::read_rect(_rect) }, _region, _flags) {
            return 0;
        }
        if _flags & 0x100 != 0 {
            UpdateWindow(_window);
        } else if _flags & 0x200 != 0 {
            unsafe { linux_gdi::get_update_rect(_window, std::ptr::null_mut(), true) };
        }
        1
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "win64" fn ScrollWindowEx(
    hwnd: usize, dx: i32, dy: i32, scroll: *const [i32; 4], clip: *const [i32; 4],
    _region: usize, update: *mut [i32; 4], flags: u32,
) -> i32 {
    let mut bounds = [0; 4];
    if unsafe { GetClientRect(hwnd, bounds.as_mut_ptr().cast()) } == 0 { return 0; }
    for rect in [scroll, clip].into_iter().filter(|rect| !rect.is_null()) {
        let [left, top, right, bottom] = unsafe { rect.read_unaligned() };
        bounds = [bounds[0].max(left), bounds[1].max(top), bounds[2].min(right), bounds[3].min(bottom)];
    }
    if dx == 0 && dy == 0 || bounds[0] >= bounds[2] || bounds[1] >= bounds[3] {
        if !update.is_null() { unsafe { update.write_unaligned([0; 4]) }; }
        return 1;
    }
    if flags & 1 != 0 {
        let mut windows = WINDOWS.lock().unwrap();
        for window in windows.iter_mut().filter(|entry| entry.parent == Some(hwnd)) {
            let [l, t, r, b] = window.bounds;
            if l < bounds[2] && r > bounds[0] && t < bounds[3] && b > bounds[1] {
                window.bounds = [l.saturating_add(dx), t.saturating_add(dy), r.saturating_add(dx), b.saturating_add(dy)];
            }
        }
    }
    // Repaint the scroll area from the control's current state.
    unsafe { InvalidateRect(hwnd, bounds.as_ptr().cast(), i32::from(flags & 4 != 0)) };
    if !update.is_null() { unsafe { update.write_unaligned(bounds) }; }
    2
}

pub unsafe extern "win64" fn InvalidateRect(window: usize, rect: *const u8, erase: i32) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_invalidate_rect(window, rect, erase) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(entry) = WINDOWS.lock().unwrap().iter_mut().find(|entry| entry.hwnd == window) {
            linux_gdi::invalidate(entry, unsafe { linux_gdi::read_rect(rect) }, erase != 0);
            return 1;
        }
        0
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (window, rect, erase);
        1
    }
}

#[cfg(target_os = "linux")]
#[derive(PartialEq, Eq, Hash)]
enum PropertyKey {
    Atom(u16),
    Name(String),
}

#[cfg(target_os = "linux")]
unsafe fn window_property_key(key: *const u16) -> Option<PropertyKey> {
    match key as usize {
        0 => None,
        atom @ 1..=0xffff => Some(PropertyKey::Atom(atom as u16)),
        _ => unsafe { rt::wide_to_string(key) }.map(|name| PropertyKey::Name(name.to_lowercase())),
    }
}

/// `GetPropW` — use native per-window property storage for host HWNDs.
pub unsafe extern "win64" fn GetPropW(window: usize, key: *const u16) -> usize {
    #[cfg(windows)]
    {
        let value = unsafe { host_get_prop_w(window, key) };
        refresh_guest_tls_after_host_call();
        if mead_rt::trace_enabled("MEAD_TRACE_WINDOW") {
            let name = if (key as usize) <= 0xFFFF {
                format!("#{}", key as usize)
            } else {
                format!("{:?}", unsafe { rt::wide_to_string(key) })
            };
            rt::log!(format_args!(
                "GetPropW(hwnd=0x{window:X}, key={name}) -> 0x{value:X}"
            ));
        }
        return value;
    }
    #[cfg(target_os = "linux")]
    {
        let Some(key) = (unsafe { window_property_key(key) }) else {
            return 0;
        };
        WINDOWS
            .lock()
            .unwrap()
            .iter()
            .find(|entry| entry.hwnd == window)
            .and_then(|entry| entry.properties.get(&key).copied())
            .unwrap_or(0)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (window, key);
        0
    }
}

/// `SetPropW` — store guest callback state on the native host window.
pub unsafe extern "win64" fn SetPropW(window: usize, key: *const u16, value: usize) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_set_prop_w(window, key, value) };
        refresh_guest_tls_after_host_call();
        if mead_rt::trace_enabled("MEAD_TRACE_WINDOW") {
            let name = if (key as usize) <= 0xFFFF {
                format!("#{}", key as usize)
            } else {
                format!("{:?}", unsafe { rt::wide_to_string(key) })
            };
            rt::log!(format_args!(
                "SetPropW(hwnd=0x{window:X}, key={name}, value=0x{value:X}) -> {result}"
            ));
        }
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        let Some(key) = (unsafe { window_property_key(key) }) else {
            return 0;
        };
        let mut windows = WINDOWS.lock().unwrap();
        let Some(entry) = windows.iter_mut().find(|entry| entry.hwnd == window) else {
            return 0;
        };
        entry.properties.insert(key, value);
        1
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (window, key, value);
        1
    }
}

/// `RemovePropW` — remove the native host-window property.
pub unsafe extern "win64" fn RemovePropW(window: usize, key: *const u16) -> usize {
    #[cfg(windows)]
    {
        let value = unsafe { host_remove_prop_w(window, key) };
        refresh_guest_tls_after_host_call();
        if mead_rt::trace_enabled("MEAD_TRACE_WINDOW") {
            rt::log!(format_args!(
                "RemovePropW(hwnd=0x{window:X}, key=0x{:X}) -> 0x{value:X}",
                key as usize
            ));
        }
        return value;
    }
    #[cfg(target_os = "linux")]
    {
        let Some(key) = (unsafe { window_property_key(key) }) else {
            return 0;
        };
        WINDOWS
            .lock()
            .unwrap()
            .iter_mut()
            .find(|entry| entry.hwnd == window)
            .and_then(|entry| entry.properties.remove(&key))
            .unwrap_or(0)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (window, key);
        0
    }
}

/// `LoadCursorW` — preserve MAKEINTRESOURCEW IDs (e.g. IDC_ARROW) when
/// forwarding to the native Windows display backend.
pub unsafe extern "win64" fn LoadCursorW(_instance: usize, name: *const u16) -> usize {
    #[cfg(windows)]
    {
        let cursor = unsafe { host_load_cursor_w(_instance, name) };
        refresh_guest_tls_after_host_call();
        if (name as usize) <= 0xFFFF {
            rt::log!(format_args!(
                "LoadCursorW(instance=0x{_instance:X}, resource_id={}) -> 0x{cursor:X}",
                name as usize
            ));
        }
        return cursor;
    }
    #[cfg(not(windows))]
    {
        if (name as usize) > 0xFFFF {
            let _ = unsafe { rt::wide_to_string(name) };
        }
        0x1006_0000 // a synthetic cursor token
    }
}

/// `LoadIconW` — forward host resource IDs for native windows on Windows.
pub unsafe extern "win64" fn LoadIconW(instance: usize, name: *const u16) -> usize {
    #[cfg(windows)]
    {
        let icon = unsafe { host_load_icon_w(instance, name) };
        refresh_guest_tls_after_host_call();
        if icon != 0 {
            return icon;
        }
        let fallback = unsafe { host_load_icon_w(0, 32512 as *const u16) };
        refresh_guest_tls_after_host_call();
        return fallback;
    }
    #[cfg(target_os = "linux")]
    if instance != 0 {
        return linux_imagelist::load_icon(instance, name, 32, 32).unwrap_or(0);
    }
    #[cfg(not(windows))]
    {
        let _ = (instance, name);
        0x1006_0001
    }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn CopyIcon(icon: usize) -> usize {
    let Some(image) = icon_image(icon) else {
        rt::set_guest_last_error(1414); // ERROR_INVALID_ICON_HANDLE
        return 0;
    };
    linux_imagelist::store_icon(image.width, image.height, image.pixels)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn DrawIcon(dc: usize, x: i32, y: i32, icon: usize) -> i32 {
    const DI_NORMAL: u32 = 3;
    const DI_DEFAULTSIZE: u32 = 8;
    DrawIconEx(dc, x, y, icon, 0, 0, 0, 0, DI_NORMAL | DI_DEFAULTSIZE)
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub extern "win64" fn DrawIconEx(
    dc: usize, x: i32, y: i32, icon: usize, width: i32, height: i32,
    _step: u32, brush: usize, flags: u32,
) -> i32 {
    let Some(image) = linux_imagelist::icon_image(icon) else {
        return i32::from(icon == 0x1006_0001 && dc != 0);
    };
    let default_size = |value, actual, metric| {
        if value != 0 {
            value
        } else if flags & 8 != 0 {
            GetSystemMetrics(metric)
        } else {
            actual
        }
    };
    let width = default_size(width, image.width as i32, 11);
    let height = default_size(height, image.height as i32, 12);
    if width <= 0 || height <= 0 || flags & 3 == 0 {
        return 0;
    }
    if brush != 0 && !linux_gdi::fill_rect(
        dc, [x, y, x.saturating_add(width), y.saturating_add(height)], brush, false,
    ) {
        return 0;
    }
    i32::from(linux_gdi::draw_image_list_entry(
        dc, &image, [x, y], (width, height), (width, height), (0, 0), 255,
        None, None, 0, flags & 3 == 1, flags & 3 == 2,
    ))
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CreateIconIndirect(info: *const u8) -> usize {
    if info.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let is_icon = unsafe { info.cast::<i32>().read_unaligned() } != 0;
    let [mask, color] = unsafe { info.add(16).cast::<[usize; 2]>().read_unaligned() };
    if !is_icon || color == 0 {
        rt::set_guest_last_error(50); // Cursor and monochrome XOR icons require separate rendering.
        return 0;
    }
    let Some(mut image) = linux_gdi::bitmap_image(color) else {
        rt::set_guest_last_error(6);
        return 0;
    };
    if mask != 0 {
        let Some(mask) = linux_gdi::bitmap_image(mask)
            .filter(|mask| (mask.width, mask.height) == (image.width, image.height))
        else {
            rt::set_guest_last_error(87);
            return 0;
        };
        for (pixel, bit) in image.pixels.iter_mut().zip(mask.pixels) {
            if bit & 0x00ff_ffff != 0 {
                *pixel &= 0x00ff_ffff;
            }
        }
    }
    linux_imagelist::store_icon(image.width, image.height, image.pixels)
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn indirect_icon_owns_copied_color_and_mask_pixels() {
    let color = linux_gdi::image_list_bitmap(2, 1, &[0xffff_0000, 0xff00_ff00]).unwrap();
    let mask = linux_gdi::image_list_bitmap(2, 1, &[0xff00_0000, 0xffff_ffff]).unwrap();
    let info = [1usize, 0, mask, color];
    let icon = unsafe { CreateIconIndirect(info.as_ptr().cast()) };
    linux_gdi::release_image_list_bitmap(color);
    linux_gdi::release_image_list_bitmap(mask);
    let image = linux_imagelist::icon_image(icon).unwrap();
    assert_eq!((image.width, image.height), (2, 1));
    assert_eq!(image.pixels, [0xffff_0000, 0x0000_ff00]);
    assert_eq!(DestroyIcon(icon), 1);
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetIconInfo32(icon: usize, output: *mut [u32; 5]) -> i32 {
    if output.is_null() {
        return 0;
    }
    let Some(([x, y], mask, color)) = icon_info_bitmaps(icon) else { return 0 };
    unsafe { output.write_unaligned([1, x, y, mask as u32, color as u32]) };
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetIconInfo(icon: usize, output: *mut u8) -> i32 {
    if output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    let Some(([x, y], mask, color)) = icon_info_bitmaps(icon) else { return 0 };
    unsafe {
        output.cast::<[u32; 4]>().write_unaligned([1, x, y, 0]);
        output.add(16).cast::<[usize; 2]>().write_unaligned([mask, color]);
    }
    1
}

#[cfg(target_os = "linux")]
fn icon_image(icon: usize) -> Option<linux_toolbar_bitmap::Image> {
    linux_imagelist::icon_image(icon).or_else(|| {
        (icon == 0x1006_0001).then(|| linux_toolbar_bitmap::Image {
            width: 32, height: 32, pixels: vec![0; 32 * 32],
        })
    })
}

#[cfg(target_os = "linux")]
fn icon_info_bitmaps(icon: usize) -> Option<([u32; 2], usize, usize)> {
    let Some(image) = icon_image(icon) else {
        rt::set_guest_last_error(1402);
        return None;
    };
    let stride = image.width.div_ceil(16) * 2;
    let mut mask_bits = vec![0u8; stride * image.height];
    for (y, pixels) in image.pixels.chunks_exact(image.width).enumerate() {
        for (x, pixel) in pixels.iter().enumerate() {
            if pixel >> 24 == 0 {
                mask_bits[y * stride + x / 8] |= 0x80 >> (x % 8);
            }
        }
    }
    let mask = unsafe {
        linux_gdi::CreateBitmap(image.width as i32, image.height as i32, 1, 1, mask_bits.as_ptr())
    };
    let hotspot = [(image.width / 2) as u32, (image.height / 2) as u32];
    let color = linux_gdi::load_bitmap(image);
    if color == 0 || mask == 0 {
        DeleteObject(color);
        DeleteObject(mask);
        return None;
    }
    Some((hotspot, mask, color))
}

#[cfg(target_os = "linux")]
pub use linux_gdi::{AnimatePalette, CreateDIBitmap, CreateDIBitmap32, CreateHalftonePalette, GetBitmapBits, GetCurrentObject, GetNearestColor, GetNearestPaletteIndex, GetObjectType, GetPixel, ResizePalette, SetBitmapBits, SetDIBits, SetPaletteEntries, SetPixel, SetPixelV};

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetObjectW32(handle: usize, count: i32, output: *mut u8) -> i32 {
    unsafe { linux_gdi::object32(handle, count, output).unwrap_or_else(|| linux_gdi::GetObjectW(handle, count, output)) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetObjectA32(handle: usize, count: i32, output: *mut u8) -> i32 {
    unsafe { linux_gdi::object32(handle, count, output).unwrap_or_else(|| linux_gdi::GetObjectA(handle, count, output)) }
}

pub extern "win64" fn DestroyIcon(_icon: usize) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_destroy_icon(_icon) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    linux_imagelist::destroy_icon(_icon);
    #[cfg(not(windows))]
    1
}

#[cfg(target_os = "linux")]
thread_local! {
    static POINTER_CAPTURE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LEFT_DRAG_TARGET: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(target_os = "linux")]
static HOST_EXTRA_BUTTONS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(target_os = "linux")]
fn post_host_wheel(hwnd: usize, point: [i32; 2], modifiers: u32, button: u32) -> bool {
    let (message, delta) = match button {
        4 => (0x020a, 120),
        5 => (0x020a, -120),
        6 => (0x020e, -120),
        7 => (0x020e, 120),
        _ => return false,
    };
    let target = if message == 0x020a { linux_edit::key_target(hwnd) } else { hwnd };
    post_wheel(target, message, point, mouse_key_flags(modifiers), delta);
    true
}

#[cfg(target_os = "linux")]
fn post_wheel(target: usize, message: u32, [x, y]: [i32; 2], keys: usize, delta: i16) {
    post_queued(target, message, keys | (usize::from(delta as u16) << 16), pack_mouse_lparam(x, y));
}

#[cfg(target_os = "linux")]
fn post_host_extra_button(
    root: usize, [x, y]: [i32; 2], modifiers: u32, button: u32, pressed_at: Option<u32>,
) -> bool {
    use std::sync::atomic::Ordering;

    let (id, mask) = match button {
        8 => (1, linux_send_input::X1_PRESSED),
        9 => (2, linux_send_input::X2_PRESSED),
        _ => return false,
    };
    let (message, state) = if pressed_at.is_some() {
        (0x020b, HOST_EXTRA_BUTTONS.fetch_or(mask, Ordering::Relaxed) | mask)
    } else {
        (0x020c, HOST_EXTRA_BUTTONS.fetch_and(!mask, Ordering::Relaxed) & !mask)
    };
    let modifiers = modifiers & !(linux_send_input::X1_PRESSED | linux_send_input::X2_PRESSED);
    post_pointer_with_button(root, message, x, y, modifiers | state, pressed_at, id);
    true
}

#[cfg(target_os = "linux")]
fn mouse_key_flags(state: u32) -> usize {
    usize::from(state & 0x100 != 0)
        | (usize::from(state & 0x400 != 0) << 1)
        | (usize::from(state & 1 != 0) << 2)
        | (usize::from(state & 4 != 0) << 3)
        | (usize::from(state & 0x200 != 0) << 4)
        | (usize::from(state & linux_send_input::X1_PRESSED != 0) << 5)
        | (usize::from(state & linux_send_input::X2_PRESSED != 0) << 6)
}

#[cfg(target_os = "linux")]
fn post_host_pointer(
    hwnd: usize, message: u32, x: i32, y: i32, state: u32, timestamp: u32, pressed: bool,
) {
    // X11 timestamps use the monotonic clock. Preserve the physical interval
    // between clicks even if the guest drains both events in one batch.
    let mut monotonic: libc::timespec = unsafe { std::mem::zeroed() };
    let mut time = message_ticks();
    if timestamp != 0 && unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut monotonic) } == 0 {
        let monotonic_ms = (monotonic.tv_sec as u64 * 1000 + monotonic.tv_nsec as u64 / 1_000_000) as u32;
        let age = monotonic_ms.wrapping_sub(timestamp);
        // Ignore timestamps outside the local clock domain, such as remote X servers.
        if age < 60_000 {
            time = time.wrapping_sub(age);
        }
    }
    linux_send_input::with_metadata(time, 0, || {
        post_pointer(hwnd, message, x, y, state, pressed.then_some(timestamp));
    });
}

#[cfg(target_os = "linux")]
fn post_pointer(root: usize, message: u32, x: i32, y: i32, state: u32, timestamp: Option<u32>) {
    post_pointer_with_button(root, message, x, y, state, timestamp, 0);
}

#[cfg(target_os = "linux")]
fn post_pointer_with_button(
    root: usize, message: u32, x: i32, y: i32, state: u32, timestamp: Option<u32>, extra: usize,
) {
    let windows = WINDOWS.lock().unwrap();
    let capture = POINTER_CAPTURE.get();
    let requested = if capture != 0 { capture } else { LEFT_DRAG_TARGET.get() };
    let target = windows.iter().rev().find_map(|window| {
        if window.hwnd != requested {
            return None;
        }
        if window.hwnd == root {
            return Some((root, 0, 0));
        }
        let [left, top, _, _] = linux_ui::descendant_bounds(&windows, root, window)?;
        Some((window.hwnd, left, top))
    }).or_else(|| {
        windows.iter().rev().find_map(|window| {
            if window.style & 0x0800_0020 != 0 || wndproc_for(window.hwnd).is_none() {
                return None;
            }
            let [left, top, right, bottom] = linux_ui::descendant_bounds(&windows, root, window)?;
            (x >= left && x < right && y >= top && y < bottom).then_some((window.hwnd, left, top))
        })
    });
    let (target, left, top) = target.unwrap_or((root, 0, 0));
    let class_atom = timestamp.and_then(|_| windows.iter().find(|window| window.hwnd == target)
        .map(|window| window.class));
    drop(windows);
    if message == WM_LBUTTONDOWN {
        LEFT_DRAG_TARGET.set(target);
    } else if message == WM_LBUTTONUP {
        LEFT_DRAG_TARGET.set(0);
    }

    let mut buttons = mouse_key_flags(state);
    match message {
        WM_LBUTTONDOWN => buttons |= 1,
        WM_LBUTTONUP => buttons &= !1,
        WM_RBUTTONDOWN => buttons |= 2,
        WM_RBUTTONUP => buttons &= !2,
        WM_MBUTTONDOWN => buttons |= 16,
        WM_MBUTTONUP => buttons &= !16,
        _ => {}
    }
    if extra == 0 && linux_pointer::post(target, message, buttons) {
        return;
    }
    let mut message = message;
    if let Some(timestamp) = timestamp {
        let click = PointerClick { target, message: message | ((extra as u32) << 16), x, y, timestamp };
        let previous = LAST_POINTER_CLICK.take();
        let wants_double_click = class_atom.is_some_and(|atom| {
            CLASSES.lock().unwrap().iter().any(|class| class.atom == atom && class.style & 8 != 0)
        });
        if wants_double_click && previous.is_some_and(|previous| click.follows(previous, GetDoubleClickTime())) {
            message += 2; // Each WM_*BUTTONDBLCLK is two above WM_*BUTTONDOWN.
        } else if wants_double_click {
            LAST_POINTER_CLICK.set(Some(click));
        }
    }
    post_queued(target, message, buttons | (extra << 16), pack_mouse_lparam(x - left, y - top));
}

/// `SetCapture` / `ReleaseCapture` — use native capture for the host HWND.
pub extern "win64" fn SetCapture(window: usize) -> usize {
    #[cfg(windows)]
    {
        let previous = unsafe { host_set_capture(window) };
        refresh_guest_tls_after_host_call();
        if mead_rt::trace_enabled("MEAD_TRACE_INPUT") {
            rt::log!(format_args!(
                "SetCapture(hwnd=0x{window:X}) -> 0x{previous:X}"
            ));
        }
        return previous;
    }
    #[cfg(target_os = "linux")]
    {
        if IsWindow(window) == 0 { return 0; }
        let previous = POINTER_CAPTURE.replace(window);
        if previous != 0 && previous != window {
            SendMessageW(previous, 0x0215, 0, window as isize); // WM_CAPTURECHANGED
        }
        previous
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = window;
        0
    }
}

pub extern "win64" fn GetCapture() -> usize {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_capture() };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(target_os = "linux")]
    {
        POINTER_CAPTURE.get()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

pub extern "win64" fn ReleaseCapture() -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_release_capture() };
        refresh_guest_tls_after_host_call();
        if mead_rt::trace_enabled("MEAD_TRACE_INPUT") {
            rt::log!(format_args!("ReleaseCapture() -> {result}"));
        }
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        let previous = POINTER_CAPTURE.replace(0);
        if previous == 0 { return 0; }
        SendMessageW(previous, 0x0215, 0, 0); // WM_CAPTURECHANGED
        1
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

/// `TrackMouseEvent` — request native mouse enter/leave tracking.
pub unsafe extern "win64" fn TrackMouseEvent(event: *mut u8) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_track_mouse_event(event) };
        refresh_guest_tls_after_host_call();
        if mead_rt::trace_enabled("MEAD_TRACE_INPUT") && !event.is_null() {
            let flags = unsafe { event.add(4).cast::<u32>().read_unaligned() };
            let window = unsafe { event.add(8).cast::<usize>().read_unaligned() };
            rt::log!(format_args!(
                "TrackMouseEvent(hwnd=0x{window:X}, flags=0x{flags:X}) -> {result}"
            ));
        }
        return result;
    }
    #[cfg(not(windows))]
    {
        let _ = event;
        1
    }
}

/// Cursor position and clipping APIs used by winit's mouse event path.
pub extern "win64" fn WindowFromPoint(point: u64) -> usize {
    #[cfg(windows)]
    {
        let result = unsafe { host_window_from_point(point) };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(target_os = "linux")]
    {
        window_from_point(point as i32, (point >> 32) as i32)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

#[cfg(target_os = "linux")]
fn window_from_point(x: i32, y: i32) -> usize {
    let windows = WINDOWS.lock().unwrap();
    let inside = |[left, top, right, bottom]: [i32; 4], x, y| {
        x >= left && x < right && y >= top && y < bottom
    };
    let Some(root) = windows.iter().rev().find(|window| window.parent.is_none()
        && window.style & 0x1000_0000 != 0 && !window.destroying
        && inside(window.bounds, x, y)) else { return 0 };
    let x = x.saturating_sub(root.bounds[0]);
    let y = y.saturating_sub(root.bounds[1]);
    windows.iter().rev().find(|window| {
        window.style & 0x0800_0000 == 0 && linux_ui::descendant_bounds(&windows, root.hwnd, window)
            .is_some_and(|bounds| inside(bounds, x, y))
    }).map_or(root.hwnd, |window| window.hwnd)
}

pub unsafe extern "win64" fn GetCursorPos(point: *mut u8) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_cursor_pos(point) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if point.is_null() {
            rt::set_guest_last_error(87);
            return 0;
        }
        let position = linux_send_input::cursor_position();
        unsafe { point.cast::<[i32; 2]>().write_unaligned(position) };
        1
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        if !point.is_null() {
            unsafe { point.cast::<i32>().write(0) };
            unsafe { point.cast::<i32>().add(1).write(0) };
        }
        1
    }
}

pub unsafe extern "win64" fn SendInput(count: u32, input: *const u8, size: i32) -> u32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_send_input(count, input, size) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    return unsafe { linux_send_input::send(count, input, size) };
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

#[cfg(target_os = "linux")]
mod linux_send_input;

pub extern "win64" fn SetCursorPos(x: i32, y: i32) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_set_cursor_pos(x, y) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if !linux_desktop::interactive() {
            rt::set_guest_last_error(5);
            return 0;
        }
        let point = clamp_cursor_position([x, y]);
        let moved = mead_host::linux_x11::set_pointer_position(point);
        linux_send_input::remember_pointer(point, !moved);
        1
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (x, y);
        1
    }
}

#[cfg(target_os = "linux")]
static CURSOR_CLIP: std::sync::Mutex<Option<[i32; 4]>> = std::sync::Mutex::new(None);

#[cfg(target_os = "linux")]
fn cursor_clip_rect() -> [i32; 4] {
    let (width, height) = guest_screen_size();
    CURSOR_CLIP.lock().unwrap().unwrap_or([0, 0, width, height])
}

#[cfg(target_os = "linux")]
fn clamp_cursor_position([x, y]: [i32; 2]) -> [i32; 2] {
    let [left, top, right, bottom] = cursor_clip_rect();
    [x.clamp(left, right - 1), y.clamp(top, bottom - 1)]
}

#[cfg(target_os = "linux")]
fn clip_host_pointer_event(hwnd: usize, screen: [i32; 2]) -> [i32; 2] {
    let Some([left, top, right, bottom]) = *CURSOR_CLIP.lock().unwrap() else {
        return screen;
    };
    let clamp = |[x, y]: [i32; 2]| [x.clamp(left, right - 1), y.clamp(top, bottom - 1)];
    let position = clamp(screen);
    if position == screen || mead_host::linux_x11::focused_guest_window() != Some(hwnd) {
        return screen;
    }
    // The actual pointer may have moved since this event was queued.
    if let Some(current) = mead_host::linux_x11::pointer_position() {
        let bounded = clamp(current);
        if current != bounded {
            mead_host::linux_x11::set_pointer_position(bounded);
        }
    }
    position
}

pub unsafe extern "win64" fn GetClipCursor(rect: *mut u8) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_clip_cursor(rect) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if rect.is_null() {
            rt::set_guest_last_error(87);
            return 0;
        }
        unsafe { rect.cast::<[i32; 4]>().write_unaligned(cursor_clip_rect()) };
        1
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        unsafe { fill_rect(rect, 0, 0, SCREEN_WIDTH, SCREEN_HEIGHT) };
        1
    }
}

pub unsafe extern "win64" fn ClipCursor(rect: *const u8) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_clip_cursor(rect) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        if !linux_desktop::interactive() {
            rt::set_guest_last_error(5);
            return 0;
        }
        let clip = if rect.is_null() {
            None
        } else {
            let [left, top, right, bottom] = unsafe { rect.cast::<[i32; 4]>().read_unaligned() };
            let (width, height) = guest_screen_size();
            let bounds = [left.max(0), top.max(0), right.min(width), bottom.min(height)];
            if bounds[0] >= bounds[2] || bounds[1] >= bounds[3] {
                rt::set_guest_last_error(87);
                return 0;
            }
            Some(bounds)
        };
        *CURSOR_CLIP.lock().unwrap() = clip;
        if clip.is_some() {
            let [x, y] = linux_send_input::cursor_position();
            return SetCursorPos(x, y);
        }
        1
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = rect;
        1
    }
}

pub extern "win64" fn ShowCursor(show: i32) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_show_cursor(show) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        let previous = CURSOR_COUNT.get();
        let count = previous.saturating_add(if show != 0 { 1 } else { -1 });
        CURSOR_COUNT.set(count);
        if (previous < 0) != (count < 0) {
            DISPLAY_CURSOR_HIDDEN.store(count < 0, std::sync::atomic::Ordering::Relaxed);
            refresh_thread_cursor();
        }
        count
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = show;
        0
    }
}

#[cfg(target_os = "linux")]
thread_local! {
    static CURRENT_CURSOR: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static CURSOR_COUNT: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
}

#[cfg(target_os = "linux")]
static DISPLAY_CURSOR: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0x1006_0000);

#[cfg(target_os = "linux")]
static DISPLAY_CURSOR_HIDDEN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(target_os = "linux")]
fn apply_current_cursor(windows: &[usize]) {
    let handle = if CURSOR_COUNT.get() < 0 {
        0
    } else {
        CURRENT_CURSOR.get().unwrap_or(linux_cursor::INHERITED_CURSOR)
    };
    linux_cursor::apply(windows, handle);
}

#[cfg(target_os = "linux")]
fn refresh_thread_cursor() {
    let thread = crate::kernel32::GetCurrentThreadId();
    let windows: Vec<_> = WINDOWS.lock().unwrap().iter()
        .filter(|window| window.parent.is_none() && window.owner_thread == thread && !window.destroying)
        .map(|window| window.hwnd)
        .collect();
    apply_current_cursor(&windows);
}

#[cfg(any(windows, target_os = "linux"))]
pub unsafe extern "win64" fn GetCursorInfo(info: *mut u8) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_cursor_info(info) };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(target_os = "linux")]
    {
        if info.is_null() || unsafe { info.cast::<u32>().read_unaligned() } != 24 {
            rt::set_guest_last_error(87);
            return 0;
        }
        let cursor = DISPLAY_CURSOR.load(std::sync::atomic::Ordering::Relaxed);
        unsafe {
            let visible = cursor != 0 && !DISPLAY_CURSOR_HIDDEN.load(std::sync::atomic::Ordering::Relaxed);
            info.add(4).cast::<u32>().write_unaligned(u32::from(visible));
            info.add(8).cast::<usize>().write_unaligned(cursor);
            GetCursorPos(info.add(16))
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn cursor_info_reports_selected_handle_and_validates_size() {
    let mut info = [0u8; 24];
    assert_eq!(unsafe { GetCursorInfo(info.as_mut_ptr()) }, 0);
    assert_eq!(rt::guest_last_error(), 87);
    info[..4].copy_from_slice(&24u32.to_le_bytes());
    let previous_display = DISPLAY_CURSOR.load(std::sync::atomic::Ordering::Relaxed);
    let previous_thread = SetCursor(0x12345);
    let status = unsafe { GetCursorInfo(info.as_mut_ptr()) };
    SetCursor(previous_thread);
    DISPLAY_CURSOR.store(previous_display, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(status, 1);
    assert_eq!(u32::from_le_bytes(info[4..8].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(info[8..16].try_into().unwrap()), 0x12345);
}

#[cfg(any(windows, target_os = "linux"))]
pub extern "win64" fn GetCursor() -> usize {
    #[cfg(windows)]
    {
        let cursor = unsafe { host_get_cursor() };
        refresh_guest_tls_after_host_call();
        cursor
    }
    #[cfg(target_os = "linux")]
    CURRENT_CURSOR.get().unwrap_or(0)
}

pub extern "win64" fn SetCursor(cursor: usize) -> usize {
    #[cfg(windows)]
    {
        let previous = unsafe { host_set_cursor(cursor) };
        refresh_guest_tls_after_host_call();
        return previous;
    }
    #[cfg(target_os = "linux")]
    {
        use std::sync::atomic::Ordering;

        DISPLAY_CURSOR.store(cursor, Ordering::Relaxed);
        DISPLAY_CURSOR_HIDDEN.store(CURSOR_COUNT.get() < 0, Ordering::Relaxed);
        let previous = CURRENT_CURSOR.replace(Some(cursor));
        if previous != Some(cursor) {
            refresh_thread_cursor();
        }
        previous.unwrap_or(0)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = cursor;
        0
    }
}

/// Keyboard state helpers used to attach modifier state to mouse events.
pub extern "win64" fn GetKeyState(key: i32) -> i16 {
    #[cfg(windows)]
    {
        let state = unsafe { host_get_key_state(key) };
        refresh_guest_tls_after_host_call();
        if mead_rt::trace_enabled("MEAD_TRACE_INPUT") {
            rt::log!(format_args!(
                "GetKeyState(vk=0x{key:X}) -> 0x{:04X}",
                state as u16
            ));
        }
        return state;
    }
    #[cfg(target_os = "linux")]
    {
        linux_keyboard::key_state(key)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = key;
        0
    }
}

pub extern "win64" fn GetAsyncKeyState(key: i32) -> i16 {
    #[cfg(windows)]
    {
        let state = unsafe { host_get_async_key_state(key) };
        refresh_guest_tls_after_host_call();
        if mead_rt::trace_enabled("MEAD_TRACE_INPUT") {
            rt::log!(format_args!(
                "GetAsyncKeyState(vk=0x{key:X}) -> 0x{:04X}",
                state as u16
            ));
        }
        return state;
    }
    #[cfg(not(windows))]
    {
        let _ = key;
        0
    }
}

pub unsafe extern "win64" fn GetKeyboardState(state: *mut u8) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_get_keyboard_state(state) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    return unsafe { linux_keyboard::get_state(state) };
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        if !state.is_null() {
            unsafe { std::ptr::write_bytes(state, 0, 256) };
        }
        1
    }
}

pub extern "win64" fn GetKeyboardLayout(thread_id: u32) -> usize {
    #[cfg(windows)]
    {
        let layout = unsafe { host_get_keyboard_layout(thread_id) };
        refresh_guest_tls_after_host_call();
        return layout;
    }
    #[cfg(target_os = "linux")]
    {
        let _ = thread_id;
        return guest_keyboard_layout();
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = thread_id;
        0
    }
}

#[cfg(target_os = "linux")]
fn guest_keyboard_layout() -> usize {
    let language = usize::from(crate::kernel32::GetUserDefaultLangID());
    (language << 16) | language
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetKeyboardLayoutList(count: i32, layouts: *mut usize) -> i32 {
    if count < 0 || (count > 0 && layouts.is_null()) {
        rt::set_guest_last_error(87);
        return 0;
    }
    if count > 0 {
        unsafe { layouts.write_unaligned(guest_keyboard_layout()) };
    }
    1
}

pub extern "win64" fn MapVirtualKeyW(code: u32, map_type: u32) -> u32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_map_virtual_key_w(code, map_type) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    return match map_type {
        0 => virtual_key_scan_code(code) & 0xff,
        4 => virtual_key_scan_code(code),
        1 | 3 if code != 0 => (1..=0xfe).find(|&key| virtual_key_scan_code(key) == code).unwrap_or(0),
        2 if matches!(code, 0x30..=0x39 | 0x41..=0x5a | 0x20) => code,
        _ => 0,
    };
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (code, map_type);
        0
    }
}

pub extern "win64" fn MapVirtualKeyExW(code: u32, map_type: u32, layout: usize) -> u32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_map_virtual_key_ex_w(code, map_type, layout) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(not(windows))]
    {
        let _ = layout;
        MapVirtualKeyW(code, map_type)
    }
}

pub unsafe extern "win64" fn ToUnicode(
    virtual_key: u32, scan_code: u32, key_state: *const u8,
    buffer: *mut u16, buffer_size: i32, flags: u32,
) -> i32 {
    unsafe {
        ToUnicodeEx(
            virtual_key, scan_code, key_state, buffer, buffer_size, flags, GetKeyboardLayout(0),
        )
    }
}

pub unsafe extern "win64" fn ToUnicodeEx(
    virtual_key: u32,
    scan_code: u32,
    key_state: *const u8,
    buffer: *mut u16,
    buffer_size: i32,
    flags: u32,
    layout: usize,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe {
            host_to_unicode_ex(
                virtual_key,
                scan_code,
                key_state,
                buffer,
                buffer_size,
                flags,
                layout,
            )
        };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        let _ = (scan_code, flags, layout);
        return unsafe { linux_keyboard::translate(virtual_key, key_state, buffer, buffer_size) };
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (virtual_key, scan_code, key_state, flags, layout);
        if !buffer.is_null() && buffer_size > 0 {
            unsafe { buffer.write(0) };
        }
        0
    }
}

/// `RegisterRawInputDevices` — accept the registration.
///
/// winit queries raw input (keyboard/mouse deltas); the guest treats a FALSE
/// return as a fatal event-loop setup problem, so mead acknowledges it.
pub unsafe extern "win64" fn RegisterRawInputDevices(
    devices: *const u8,
    count: u32,
    size: u32,
) -> i32 {
    rt::log!(format_args!(
        "RegisterRawInputDevices(n={count}, size={size}) -> accepted"
    ));
    let _ = devices;
    1
}

/// `GetRawInputData` — no raw input is synthesized yet.
pub unsafe extern "win64" fn GetRawInputData(
    _raw_input: usize,
    _command: u32,
    _data: *mut u8,
    size: *mut u32,
    _header_size: u32,
) -> u32 {
    if !size.is_null() {
        size.write(0);
    }
    // -1 as u32: OnRawInputData failure.
    0xFFFF_FFFF
}

// --- Rung 4: Menus, Timers, and Clipboard -----------------------------------

pub extern "win64" fn CreateMenu() -> usize {
    #[cfg(windows)]
    {
        let menu = unsafe { host_create_menu() };
        refresh_guest_tls_after_host_call();
        return menu;
    }
    #[cfg(target_os = "linux")]
    {
        linux_ui::create_menu()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0x1007_0001
}

pub extern "win64" fn CreatePopupMenu() -> usize {
    #[cfg(windows)]
    {
        let menu = unsafe { host_create_popup_menu() };
        refresh_guest_tls_after_host_call();
        return menu;
    }
    #[cfg(target_os = "linux")]
    {
        linux_ui::create_menu()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0x1007_0002
}

pub extern "win64" fn DestroyMenu(_menu: usize) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_destroy_menu(_menu) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        linux_ui::destroy_menu(_menu)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub unsafe extern "win64" fn AppendMenuW(
    _menu: usize,
    _flags: u32,
    _new_item_id: usize,
    _new_item: *const u16,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_append_menu_w(_menu, _flags, _new_item_id, _new_item) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        unsafe { linux_ui::add_menu_item(_menu, None, _flags, _new_item_id, _new_item) }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub unsafe extern "win64" fn InsertMenuW(
    _menu: usize,
    _position: u32,
    _flags: u32,
    _new_item_id: usize,
    _new_item: *const u16,
) -> i32 {
    #[cfg(windows)]
    {
        let result =
            unsafe { host_insert_menu_w(_menu, _position, _flags, _new_item_id, _new_item) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        unsafe { linux_ui::add_menu_item(_menu, Some(_position), _flags, _new_item_id, _new_item) }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub extern "win64" fn SetMenu(_window: usize, _menu: usize) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_set_menu(_window, _menu) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        linux_ui::set_menu(_window, _menu)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub extern "win64" fn GetMenu(_window: usize) -> usize {
    #[cfg(windows)]
    {
        let menu = unsafe { host_get_menu(_window) };
        refresh_guest_tls_after_host_call();
        return menu;
    }
    #[cfg(target_os = "linux")]
    {
        WINDOWS.lock().unwrap().iter().find(|window| window.hwnd == _window)
            .map_or(0, |window| window.ui.menu)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

pub extern "win64" fn GetSubMenu(_menu: usize, _pos: i32) -> usize {
    #[cfg(windows)]
    {
        let submenu = unsafe { host_get_sub_menu(_menu, _pos) };
        refresh_guest_tls_after_host_call();
        return submenu;
    }
    #[cfg(target_os = "linux")]
    {
        linux_ui::submenu(_menu, _pos)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0x1007_0003
}

pub extern "win64" fn GetSystemMenu(_window: usize, _revert: i32) -> usize {
    #[cfg(windows)]
    {
        let menu = unsafe { host_get_system_menu(_window, _revert) };
        refresh_guest_tls_after_host_call();
        return menu;
    }
    #[cfg(not(windows))]
    0x1007_0004
}

pub extern "win64" fn DrawMenuBar(_window: usize) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_draw_menu_bar(_window) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        i32::from(linux_ui::invalidate(&mut WINDOWS.lock().unwrap(), _window))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub extern "win64" fn CheckMenuItem(_menu: usize, _item_id: u32, _check: u32) -> u32 {
    #[cfg(windows)]
    {
        let prev = unsafe { host_check_menu_item(_menu, _item_id, _check) };
        refresh_guest_tls_after_host_call();
        return prev;
    }
    #[cfg(target_os = "linux")]
    {
        linux_ui::set_menu_item_state(_menu, _item_id, _check, 0x0008).unwrap_or(u32::MAX)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

pub extern "win64" fn EnableMenuItem(_menu: usize, _item_id: u32, _enable: u32) -> i32 {
    #[cfg(windows)]
    {
        let prev = unsafe { host_enable_menu_item(_menu, _item_id, _enable) };
        refresh_guest_tls_after_host_call();
        return prev;
    }
    #[cfg(target_os = "linux")]
    {
        linux_ui::set_menu_item_state(_menu, _item_id, _enable, 0x0003).map_or(-1, |flags| flags as i32)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

pub unsafe extern "win64" fn TrackPopupMenuEx(
    menu: usize, flags: u32, x: i32, y: i32, window: usize, params: *const u32,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_track_popup_menu_ex(menu, flags, x, y, window, params) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    {
        let excluded = if params.is_null() {
            None
        } else {
            if unsafe { params.read_unaligned() } != 20 {
                rt::set_guest_last_error(87);
                return 0;
            }
            Some(unsafe { params.add(1).cast::<[i32; 4]>().read_unaligned() })
        };
        linux_ui::popup::run(menu, flags, x, y, window, excluded)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

pub unsafe extern "win64" fn TrackPopupMenu(
    _menu: usize,
    _flags: u32,
    _x: i32,
    _y: i32,
    _reserved: i32,
    _window: usize,
    _rect: *const u8,
) -> i32 {
    #[cfg(windows)]
    {
        let result =
            unsafe { host_track_popup_menu(_menu, _flags, _x, _y, _reserved, _window, _rect) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    return unsafe { TrackPopupMenuEx(_menu, _flags, _x, _y, _window, std::ptr::null()) };
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub extern "win64" fn SetTimer(
    _window: usize,
    _event_id: usize,
    _elapse: u32,
    _timer_func: usize,
) -> usize {
    #[cfg(windows)]
    {
        // Route timer delivery through WM_TIMER on the window proc (`timer_func = 0` when
        // window != 0) unless a custom callback was requested.
        let result = unsafe { host_set_timer(_window, _event_id, _elapse, _timer_func) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    return linux_timers::set(_window, _event_id, _elapse, _timer_func);
    #[cfg(not(any(windows, target_os = "linux")))]
    _event_id.max(1)
}

pub extern "win64" fn KillTimer(_window: usize, _event_id: usize) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_kill_timer(_window, _event_id) };
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(target_os = "linux")]
    return linux_timers::kill(_window, _event_id);
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

/// Internal mead clipboard buffer keyed by clipboard format ID (`CF_UNICODETEXT = 13`, etc.).
///
/// Guests allocate clipboard memory via `mead`'s `kernel32::GlobalAlloc` (which hands out
/// `mead_rt::arena()` pointers rather than kernel `HGLOBAL` handles). Storing the payload in
/// `CLIPBOARD_STORE` lets `SetClipboardData` and `GetClipboardData` work with `mead`'s
/// `GlobalAlloc`/`GlobalLock`/`GlobalSize` on every OS while also mirroring to the host
/// Windows clipboard when available.
static CLIPBOARD_STORE: Mutex<ClipboardStore> = Mutex::new(ClipboardStore {
    entries: Vec::new(),
    #[cfg(target_os = "linux")]
    generation: 0,
});

#[cfg(target_os = "linux")]
static CLIPBOARD_VIEWERS: Mutex<Vec<usize>> = Mutex::new(Vec::new());
#[cfg(target_os = "linux")]
const WM_DRAWCLIPBOARD: u32 = 0x0308;
#[cfg(target_os = "linux")]
const WM_CHANGECBCHAIN: u32 = 0x030d;

#[cfg(target_os = "linux")]
pub extern "win64" fn GetClipboardViewer() -> usize {
    CLIPBOARD_VIEWERS.lock().unwrap().first().copied().unwrap_or(0)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SetClipboardViewer(window: usize) -> usize {
    if crate::kernel32::linux_jobs::restricts_ui(crate::kernel32::linux_jobs::UI_READ_CLIPBOARD) {
        rt::set_guest_last_error(5);
        return 0;
    }
    let previous = {
        let windows = WINDOWS.lock().unwrap();
        if !windows.iter().any(|entry| entry.hwnd == window && !entry.destroying) {
            rt::set_guest_last_error(1400);
            return 0;
        }
        let mut viewers = CLIPBOARD_VIEWERS.lock().unwrap();
        if viewers.contains(&window) {
            rt::set_guest_last_error(87);
            return 0;
        }
        let previous = viewers.first().copied().unwrap_or(0);
        viewers.insert(0, window);
        previous
    };
    rt::set_guest_last_error(0);
    PostMessageW(window, WM_DRAWCLIPBOARD, 0, 0);
    previous
}

#[cfg(target_os = "linux")]
fn remove_clipboard_viewer(window: usize, requested_next: Option<usize>) -> bool {
    let (head, next) = {
        let mut viewers = CLIPBOARD_VIEWERS.lock().unwrap();
        let Some(index) = viewers.iter().position(|&viewer| viewer == window) else { return false };
        let next = viewers.get(index + 1).copied().unwrap_or(0);
        if requested_next.is_some_and(|requested| requested != next) {
            return false;
        }
        let head = if index == 0 { 0 } else { viewers[0] };
        viewers.remove(index);
        (head, next)
    };
    if head != 0 {
        PostMessageW(head, WM_CHANGECBCHAIN, window, next as isize);
    }
    true
}

#[cfg(target_os = "linux")]
pub extern "win64" fn ChangeClipboardChain(window: usize, next: usize) -> i32 {
    if remove_clipboard_viewer(window, Some(next)) {
        return 1;
    }
    rt::set_guest_last_error(87);
    0
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn clipboard_viewers_receive_updates_and_chain_changes() {
    let class: Vec<u16> = "STATIC".encode_utf16().chain([0]).collect();
    let create = || unsafe {
        CreateWindowExW(0, class.as_ptr(), std::ptr::null(), 0, 0, 0, 8, 8, 0, 0, 0, 0)
    };
    let first = create();
    let second = create();
    assert_eq!(SetClipboardViewer(first), 0);
    assert_eq!(SetClipboardViewer(second), first);
    assert_eq!(GetClipboardViewer(), second);
    assert!(queued_message(first, WM_DRAWCLIPBOARD, WM_DRAWCLIPBOARD, true).is_some());
    assert!(queued_message(second, WM_DRAWCLIPBOARD, WM_DRAWCLIPBOARD, true).is_some());
    CLIPBOARD_CHANGED.set(true);
    CloseClipboard();
    assert!(queued_message(second, WM_DRAWCLIPBOARD, WM_DRAWCLIPBOARD, true).is_some());
    assert_eq!(ChangeClipboardChain(first, 0), 1);
    let change = queued_message(second, WM_CHANGECBCHAIN, WM_CHANGECBCHAIN, true).unwrap();
    assert_eq!((change.wp, change.lp), (first, 0));
    assert_eq!(DestroyWindow(first), 1);
    assert_eq!(DestroyWindow(second), 1);
    assert_eq!(GetClipboardViewer(), 0);
}

struct ClipboardStore {
    entries: Vec<(u32, Vec<u8>)>,
    #[cfg(target_os = "linux")]
    generation: u64,
}

impl ClipboardStore {
    fn get(&self, format: u32) -> Option<&Vec<u8>> {
        self.entries.iter().find(|(id, _)| *id == format).map(|(_, bytes)| bytes)
    }

    fn insert(&mut self, format: u32, bytes: Vec<u8>) {
        #[cfg(target_os = "linux")]
        { self.generation = self.generation.wrapping_add(1); }
        if let Some((_, existing)) = self.entries.iter_mut().find(|(id, _)| *id == format) {
            *existing = bytes;
        } else {
            self.entries.push((format, bytes));
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn clipboard_snapshot() -> Option<std::collections::BTreeMap<u16, Vec<u8>>> {
    if crate::kernel32::linux_jobs::restricts_ui(crate::kernel32::linux_jobs::UI_READ_CLIPBOARD) {
        return None;
    }
    Some(
        CLIPBOARD_STORE.lock().unwrap().entries.iter().filter_map(|(format, bytes)| {
            Some((u16::try_from(*format).ok()?, bytes.clone()))
        }).collect()
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn replace_clipboard(formats: std::collections::BTreeMap<u16, Vec<u8>>) -> u64 {
    let generation = {
        let mut store = CLIPBOARD_STORE.lock().unwrap();
        store.entries = formats.into_iter()
            .map(|(format, bytes)| (u32::from(format), bytes)).collect();
        store.generation = store.generation.wrapping_add(1);
        store.generation
    };
    CLIPBOARD_CHANGED.set(true);
    CloseClipboard();
    generation
}

#[cfg(target_os = "linux")]
pub(crate) fn clipboard_generation() -> u64 {
    CLIPBOARD_STORE.lock().unwrap().generation
}

pub extern "win64" fn OpenClipboard(_new_owner: usize) -> i32 {
    #[cfg(windows)]
    {
        let _ = unsafe { host_open_clipboard(_new_owner) };
        refresh_guest_tls_after_host_call();
    }
    #[cfg(target_os = "linux")]
    CLIPBOARD_OPEN.set(true);
    1
}

pub extern "win64" fn CloseClipboard() -> i32 {
    #[cfg(windows)]
    {
        let _ = unsafe { host_close_clipboard() };
        refresh_guest_tls_after_host_call();
    }
    #[cfg(target_os = "linux")]
    CLIPBOARD_OPEN.set(false);
    #[cfg(target_os = "linux")]
    if CLIPBOARD_CHANGED.replace(false) {
        let viewer = GetClipboardViewer();
        if viewer != 0 {
            PostMessageW(viewer, WM_DRAWCLIPBOARD, 0, 0);
        }
        for window in WINDOWS.lock().unwrap().iter().filter(|entry| entry.ui.clipboard_listener && !entry.destroying) {
            post_queued(window.hwnd, 0x031d, 0, 0); // WM_CLIPBOARDUPDATE
        }
    }
    1
}

pub extern "win64" fn EmptyClipboard() -> i32 {
    #[cfg(target_os = "linux")]
    if crate::kernel32::linux_jobs::restricts_ui(crate::kernel32::linux_jobs::UI_WRITE_CLIPBOARD) {
        return 0;
    }
    {
        let mut store = CLIPBOARD_STORE.lock().unwrap();
        store.entries.clear();
        #[cfg(target_os = "linux")]
        { store.generation = store.generation.wrapping_add(1); }
    }
    #[cfg(target_os = "linux")]
    CLIPBOARD_CHANGED.set(true);
    #[cfg(windows)]
    {
        let _ = unsafe { host_empty_clipboard() };
        refresh_guest_tls_after_host_call();
    }
    1
}

pub extern "win64" fn IsClipboardFormatAvailable(format: u32) -> i32 {
    #[cfg(target_os = "linux")]
    if crate::kernel32::linux_jobs::restricts_ui(crate::kernel32::linux_jobs::UI_READ_CLIPBOARD) {
        return 0;
    }
    if CLIPBOARD_STORE.lock().unwrap().get(format).is_some() {
        return 1;
    }
    #[cfg(windows)]
    {
        let available = unsafe { host_is_clipboard_format_available(format) };
        refresh_guest_tls_after_host_call();
        return available;
    }
    #[cfg(not(windows))]
    0
}

#[cfg(any(windows, target_os = "linux"))]
pub extern "win64" fn EnumClipboardFormats(previous: u32) -> u32 {
    #[cfg(windows)]
    {
        let format = unsafe { host_enum_clipboard_formats(previous) };
        refresh_guest_tls_after_host_call();
        format
    }
    #[cfg(target_os = "linux")]
    {
        if crate::kernel32::linux_jobs::restricts_ui(crate::kernel32::linux_jobs::UI_READ_CLIPBOARD) {
            rt::set_guest_last_error(5);
            return 0;
        }
        if !CLIPBOARD_OPEN.get() {
            rt::set_guest_last_error(1418); // ERROR_CLIPBOARD_NOT_OPEN
            return 0;
        }
        let store = CLIPBOARD_STORE.lock().unwrap();
        let index = if previous == 0 {
            Some(0)
        } else {
            store.entries.iter().position(|(format, _)| *format == previous).map(|index| index + 1)
        };
        rt::set_guest_last_error(0);
        index.and_then(|index| store.entries.get(index)).map_or(0, |(format, _)| *format)
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn clipboard_formats_follow_insertion_order_and_require_open() {
    assert_eq!(EnumClipboardFormats(0), 0);
    assert_eq!(rt::guest_last_error(), 1418);
    assert_eq!(OpenClipboard(0), 1);
    assert_eq!(EmptyClipboard(), 1);
    let item = c"data".as_ptr() as usize;
    unsafe {
        assert_eq!(SetClipboardData(0xc010, item), item);
        assert_eq!(SetClipboardData(1, item), item);
        assert_eq!(SetClipboardData(0xc010, item), item);
    }
    assert_eq!(EnumClipboardFormats(0), 0xc010);
    assert_eq!(EnumClipboardFormats(0xc010), 1);
    assert_eq!(EnumClipboardFormats(1), 0);
    assert_eq!(rt::guest_last_error(), 0);
    assert_eq!(EmptyClipboard(), 1);
    assert_eq!(CloseClipboard(), 1);
}

pub unsafe extern "win64" fn SetClipboardData(format: u32, mem: usize) -> usize {
    #[cfg(target_os = "linux")]
    if crate::kernel32::linux_jobs::restricts_ui(crate::kernel32::linux_jobs::UI_WRITE_CLIPBOARD) {
        return 0;
    }
    if mem == 0 {
        return 0;
    }
    let tracked = mead_rt::arena().tracked_size(mem);
    let bytes = if let Some(size) = tracked {
        unsafe { std::slice::from_raw_parts(mem as *const u8, size).to_vec() }
    } else if format == 13 {
        // CF_UNICODETEXT: NUL-terminated UTF-16
        let ptr = mem as *const u16;
        let mut units = 0usize;
        while unsafe { ptr.add(units).read_unaligned() } != 0 {
            units += 1;
        }
        let byte_len = (units + 1) * 2;
        unsafe { std::slice::from_raw_parts(mem as *const u8, byte_len).to_vec() }
    } else {
        let ptr = mem as *const u8;
        let mut len = 0usize;
        while unsafe { ptr.add(len).read() } != 0 {
            len += 1;
        }
        unsafe { std::slice::from_raw_parts(ptr, len + 1).to_vec() }
    };

    CLIPBOARD_STORE.lock().unwrap().insert(format, bytes.clone());
    #[cfg(target_os = "linux")]
    CLIPBOARD_CHANGED.set(true);

    #[cfg(windows)]
    unsafe {
        const GMEM_MOVEABLE: u32 = 0x0002;
        let hglobal = host_global_alloc(GMEM_MOVEABLE, bytes.len());
        if hglobal != 0 {
            let dst = host_global_lock(hglobal);
            if !dst.is_null() {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
                let _ = host_global_unlock(hglobal);
                let _ = host_set_clipboard_data(format, hglobal);
            }
        }
        refresh_guest_tls_after_host_call();
    }

    mem
}

pub unsafe extern "win64" fn GetClipboardData(format: u32) -> usize {
    #[cfg(target_os = "linux")]
    if crate::kernel32::linux_jobs::restricts_ui(crate::kernel32::linux_jobs::UI_READ_CLIPBOARD) {
        return 0;
    }
    let bytes = CLIPBOARD_STORE.lock().unwrap().get(format).cloned();
    if let Some(bytes) = bytes {
        let block = mead_rt::arena().alloc_tracked(bytes.len().max(2), 16);
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), block, bytes.len());
        }
        return block as usize;
    }

    #[cfg(windows)]
    unsafe {
        let hglobal = host_get_clipboard_data(format);
        refresh_guest_tls_after_host_call();
        if hglobal != 0 {
            let size = host_global_size(hglobal);
            let src = host_global_lock(hglobal);
            if !src.is_null() && size > 0 {
                let block = mead_rt::arena().alloc_tracked(size, 16);
                std::ptr::copy_nonoverlapping(src, block, size);
                let _ = host_global_unlock(hglobal);
                return block as usize;
            }
        }
    }

    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetClipboardFormatNameW(format: u32, output: *mut u16, capacity: i32) -> i32 {
    if output.is_null() || capacity <= 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let formats = REGISTERED_MESSAGES.lock().unwrap();
    let Some(name) = formats.iter().find_map(|(name, id)| {
        if *id == format { name.strip_prefix("clipboard:") } else { None }
    }) else {
        rt::set_guest_last_error(87);
        return 0;
    };
    let mut length = 0;
    for unit in name.encode_utf16().take(capacity as usize - 1) {
        unsafe { output.add(length).write_unaligned(unit) };
        length += 1;
    }
    unsafe { output.add(length).write_unaligned(0) };
    length as i32
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn registered_clipboard_format_names_are_terminated_when_truncated() {
    let name: Vec<_> = "Mead test clipboard format".encode_utf16().chain([0]).collect();
    let format = unsafe { RegisterClipboardFormatW(name.as_ptr()) };
    let mut output = [0xffff; 5];
    assert_eq!(unsafe { GetClipboardFormatNameW(format, output.as_mut_ptr(), 4) }, 3);
    assert_eq!(&output[..4], &name[..3].iter().copied().chain([0]).collect::<Vec<_>>());
    assert_eq!(output[4], 0xffff);
    assert_eq!(unsafe { GetClipboardFormatNameW(13, output.as_mut_ptr(), 5) }, 0);
}

pub unsafe extern "win64" fn RegisterClipboardFormatW(format: *const u16) -> u32 {
    #[cfg(windows)]
    {
        let id = unsafe { host_register_clipboard_format_w(format) };
        refresh_guest_tls_after_host_call();
        if id != 0 {
            return id;
        }
    }
    let name = unsafe { rt::wide_to_string(format) }.unwrap_or_default();
    registered_message(&format!("clipboard:{name}"))
}

// --- Rung 5: .rc Resources (RT_MENU, RT_DIALOG, RT_ACCELERATOR), Dialogs & Accelerators ---

pub unsafe extern "win64" fn LoadMenuIndirectW(template: *const u8) -> usize {
    if template.is_null() {
        return 0;
    }
    #[cfg(windows)]
    {
        let menu = unsafe { host_load_menu_indirect_w(template) };
        refresh_guest_tls_after_host_call();
        return menu;
    }
    #[cfg(not(windows))]
    0x1007_0010
}

pub unsafe extern "win64" fn LoadMenuA(instance: usize, menu_name: *const u8) -> usize {
    unsafe { crate::resources::with_ansi_resource_name(menu_name, |name| LoadMenuW(instance, name)) }
}

pub unsafe extern "win64" fn LoadMenuW(instance: usize, menu_name: *const u16) -> usize {
    if let Some((ptr, _size)) =
        unsafe { crate::resources::find_resource_by_name_or_id(instance, mead_pe::RT_MENU, menu_name) }
    {
        #[cfg(target_os = "linux")]
        let menu = linux_ui::load_menu(unsafe { std::slice::from_raw_parts(ptr, _size as usize) }).unwrap_or(0);
        #[cfg(not(target_os = "linux"))]
        let menu = unsafe { LoadMenuIndirectW(ptr) };
        rt::log!(format_args!(
            "LoadMenuW(0x{:X}) -> 0x{menu:X} (from guest RT_MENU)",
            menu_name as usize
        ));
        return menu;
    }
    rt::set_guest_last_error(1814); // ERROR_RESOURCE_NAME_NOT_FOUND
    0
}

#[derive(Clone, Copy, Debug)]
struct AccelEntry {
    fvirt: u8,
    key: u16,
    cmd: u16,
}

static ACCEL_TABLES: std::sync::LazyLock<Mutex<std::collections::HashMap<usize, Vec<AccelEntry>>>> =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

static NEXT_HACCEL: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0x1008_0001);

pub unsafe extern "win64" fn CreateAcceleratorTableW(entries: *const u8, count: i32) -> usize {
    unsafe { create_accelerator_table(entries, count, false) }
}

pub unsafe extern "win64" fn CreateAcceleratorTableA(entries: *const u8, count: i32) -> usize {
    unsafe { create_accelerator_table(entries, count, true) }
}

unsafe fn create_accelerator_table(entries: *const u8, count: i32, ansi: bool) -> usize {
    if entries.is_null() || count <= 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    // C `ACCEL` struct is 6 bytes (`BYTE fVirt; BYTE pad; WORD key; WORD cmd;`).
    let mut list = Vec::with_capacity(count as usize);
    for i in 0..(count as usize) {
        let base = unsafe { entries.add(i * 6) };
        let fvirt = unsafe { base.read() };
        let mut key = unsafe { base.add(2).cast::<u16>().read_unaligned() };
        if ansi && fvirt & 1 == 0 {
            // Match Mead's CP_ACP single-byte conversion.
            key = u16::from(key as u8);
        }
        let cmd = unsafe { base.add(4).cast::<u16>().read_unaligned() };
        list.push(AccelEntry { fvirt, key, cmd });
    }
    let handle = NEXT_HACCEL.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    ACCEL_TABLES.lock().unwrap().insert(handle, list);
    handle
}

pub unsafe extern "win64" fn CopyAcceleratorTableW(
    handle: usize, output: *mut u8, capacity: i32,
) -> i32 {
    unsafe { copy_accelerator_table(handle, output, capacity, false) }
}

pub unsafe extern "win64" fn CopyAcceleratorTableA(
    handle: usize, output: *mut u8, capacity: i32,
) -> i32 {
    unsafe { copy_accelerator_table(handle, output, capacity, true) }
}

unsafe fn copy_accelerator_table(handle: usize, output: *mut u8, capacity: i32, ansi: bool) -> i32 {
    let tables = ACCEL_TABLES.lock().unwrap();
    let Some(entries) = tables.get(&handle) else { return 0 };
    if output.is_null() {
        return entries.len() as i32;
    }
    let copied = entries.len().min(capacity.max(0) as usize);
    for (index, entry) in entries[..copied].iter().enumerate() {
        let base = unsafe { output.add(index * 6) };
        let key = if ansi && entry.fvirt & 1 == 0 {
            u16::from(u8::try_from(entry.key).unwrap_or(b'?'))
        } else {
            entry.key
        };
        unsafe {
            base.write(entry.fvirt & 0x7f);
            base.add(2).cast::<u16>().write_unaligned(key);
            base.add(4).cast::<u16>().write_unaligned(entry.cmd);
        }
    }
    copied as i32
}

#[cfg(test)]
#[test]
fn copy_accelerator_table_reports_size_and_respects_capacity() {
    let entries = [0x89, 0, b'A', 0, 42, 0, 0, 0, 0xa9, 0x03, 43, 0];
    let handle = unsafe { CreateAcceleratorTableW(entries.as_ptr(), 2) };
    assert_ne!(handle, 0);
    assert_eq!(unsafe { CopyAcceleratorTableW(handle, std::ptr::null_mut(), 0) }, 2);

    let mut output = [0xaa; 12];
    assert_eq!(unsafe { CopyAcceleratorTableW(handle, output.as_mut_ptr(), 1) }, 1);
    assert_eq!(output, [9, 0xaa, b'A', 0, 42, 0, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa]);
    assert_eq!(unsafe { CopyAcceleratorTableW(handle, output.as_mut_ptr(), 2) }, 2);
    assert_eq!(&output[6..], &[0, 0xaa, 0xa9, 0x03, 43, 0]);
    assert_eq!(unsafe { CopyAcceleratorTableA(handle, output.as_mut_ptr(), 2) }, 2);
    assert_eq!(&output[6..], &[0, 0xaa, b'?', 0, 43, 0]);
    assert_eq!(DestroyAcceleratorTable(handle), 1);
    assert_eq!(unsafe { CopyAcceleratorTableW(handle, std::ptr::null_mut(), 0) }, 0);

    let entries = [0, 0, 0xe9, 0xff, 1, 0, 1, 0, 0x34, 0x12, 2, 0];
    let handle = unsafe { CreateAcceleratorTableA(entries.as_ptr(), 2) };
    assert_eq!(unsafe { CopyAcceleratorTableW(handle, output.as_mut_ptr(), 2) }, 2);
    assert_eq!(&output[2..4], &[0xe9, 0]);
    assert_eq!(&output[8..10], &[0x34, 0x12]);
    assert_eq!(DestroyAcceleratorTable(handle), 1);
}

pub extern "win64" fn DestroyAcceleratorTable(haccel: usize) -> i32 {
    ACCEL_TABLES.lock().unwrap().remove(&haccel).is_some() as i32
}

pub unsafe extern "win64" fn LoadAcceleratorsW(instance: usize, table_name: *const u16) -> usize {
    if let Some((ptr, size)) = unsafe {
        crate::resources::find_resource_by_name_or_id(instance, mead_pe::RT_ACCELERATOR, table_name)
    } {
        // PE `RT_ACCELERATOR` entries are 8 bytes: `u16 fFlags, u16 wAnsi, u16 wId, u16 pad`.
        // Bit 0x80 on `fFlags` marks the final entry in the table.
        let mut list = Vec::new();
        let mut offset = 0usize;
        while offset + 8 <= size {
            let flags = unsafe { ptr.add(offset).cast::<u16>().read_unaligned() };
            let key = unsafe { ptr.add(offset + 2).cast::<u16>().read_unaligned() };
            let cmd = unsafe { ptr.add(offset + 4).cast::<u16>().read_unaligned() };
            list.push(AccelEntry {
                fvirt: (flags & 0x7F) as u8,
                key,
                cmd,
            });
            offset += 8;
            if flags & 0x80 != 0 {
                break;
            }
        }
        let handle = NEXT_HACCEL.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let count = list.len();
        ACCEL_TABLES.lock().unwrap().insert(handle, list);
        rt::log!(format_args!(
            "LoadAcceleratorsW(0x{:X}) -> 0x{handle:X} ({count} entries)",
            table_name as usize
        ));
        return handle;
    }
    rt::set_guest_last_error(1814); // ERROR_RESOURCE_NAME_NOT_FOUND
    0
}

pub unsafe extern "win64" fn LoadAcceleratorsA(instance: usize, name: *const u8) -> usize {
    unsafe { crate::resources::with_ansi_resource_name(name, |wide| LoadAcceleratorsW(instance, wide)) }
}

#[cfg(target_os = "linux")]
pub fn record_x86_dequeued_key(message: u32, key: usize, data: usize) {
    linux_keyboard::dequeue(message, key, data);
}

#[cfg(target_os = "linux")]
pub unsafe fn translate_accelerator_x86(window: usize, table: usize, msg: *const u32, ansi: bool) -> i32 {
    if msg.is_null() {
        return 0;
    }
    let [_, message, key, data] = unsafe { msg.cast::<[u32; 4]>().read_unaligned() };
    let mut data = data as usize;
    if GetKeyState(0x10) < 0 {
        data |= linux_edit::KEY_SHIFT;
    }
    if GetKeyState(0x11) < 0 {
        data |= linux_edit::KEY_CONTROL;
    }
    let wide = [0usize, message as usize, key as usize, data];
    unsafe { translate_accelerator(window, table, wide.as_ptr().cast(), ansi) }
}

pub unsafe extern "win64" fn TranslateAcceleratorW(
    window: usize,
    haccel: usize,
    msg: *const u8,
) -> i32 {
    unsafe { translate_accelerator(window, haccel, msg, false) }
}

pub unsafe extern "win64" fn TranslateAcceleratorA(window: usize, haccel: usize, msg: *const u8) -> i32 {
    unsafe { translate_accelerator(window, haccel, msg, true) }
}

unsafe fn translate_accelerator(window: usize, haccel: usize, msg: *const u8, ansi: bool) -> i32 {
    if window == 0 || haccel == 0 || msg.is_null() {
        return 0;
    }
    // MSG layout on x64: `0x00` hwnd (usize), `0x08` message (u32), `0x10` wParam (usize).
    let message = unsafe { msg.add(8).cast::<u32>().read_unaligned() };
    let mut wp = unsafe { msg.add(16).cast::<usize>().read_unaligned() } as u16;

    const WM_KEYDOWN: u32 = 0x0100;
    const WM_CHAR: u32 = 0x0102;
    const WM_SYSCHAR: u32 = 0x0106;
    const WM_COMMAND: u32 = 0x0111;

    const FVIRTKEY: u8 = 0x01;
    const FSHIFT: u8 = 0x04;
    const FCONTROL: u8 = 0x08;
    const FALT: u8 = 0x10;

    let character = matches!(message, WM_CHAR | WM_SYSCHAR);
    if !character && !matches!(message, WM_KEYDOWN | WM_SYSKEYDOWN) {
        return 0;
    }
    if ansi && character {
        wp = u16::from(wp as u8);
    }

    let entries = ACCEL_TABLES.lock().unwrap().get(&haccel).cloned();
    let Some(entries) = entries else {
        return 0;
    };

    #[cfg(target_os = "linux")]
    let (ctrl_down, shift_down, alt_down) = {
        let data = unsafe { msg.add(24).cast::<usize>().read_unaligned() };
        (
            data & linux_edit::KEY_CONTROL != 0,
            data & linux_edit::KEY_SHIFT != 0,
            data & KEY_ALT_CONTEXT != 0,
        )
    };
    #[cfg(not(target_os = "linux"))]
    let (ctrl_down, shift_down, alt_down) = (
        GetKeyState(0x11) < 0,
        GetKeyState(0x10) < 0,
        GetKeyState(0x12) < 0,
    );

    for entry in entries {
        let is_virt = (entry.fvirt & FVIRTKEY) != 0;
        if is_virt {
            if message != WM_KEYDOWN && message != WM_SYSKEYDOWN {
                continue;
            }
            if wp != entry.key {
                continue;
            }
            let wants_ctrl = (entry.fvirt & FCONTROL) != 0;
            let wants_shift = (entry.fvirt & FSHIFT) != 0;
            let wants_alt = (entry.fvirt & FALT) != 0;
            if wants_ctrl != ctrl_down || wants_shift != shift_down || wants_alt != alt_down {
                continue;
            }
            let command_wp = (1usize << 16) | (entry.cmd as usize);
            let _ = SendMessageW(window, WM_COMMAND, command_wp, 0);
            return 1;
        } else if character && wp == entry.key && (entry.fvirt & FALT != 0) == alt_down {
            let command_wp = (1usize << 16) | (entry.cmd as usize);
            let _ = SendMessageW(window, WM_COMMAND, command_wp, 0);
            return 1;
        }
    }
    0
}

/// Guest DLGPROCs registered with native Windows dialog boxes.
#[cfg(windows)]
static GUEST_DIALOG_PROCS: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());

#[cfg(windows)]
thread_local! {
    static PENDING_GUEST_DIALOG_PROC: std::cell::Cell<usize> = const {
        std::cell::Cell::new(0)
    };
}

#[cfg(windows)]
unsafe extern "win64" fn guest_dialog_proc_proxy(
    dialog: usize,
    message: u32,
    wp: usize,
    lp: isize,
) -> isize {
    refresh_guest_tls_after_host_call();
    let guest_proc = GUEST_DIALOG_PROCS
        .lock()
        .unwrap()
        .iter()
        .find_map(|(hdlg, proc)| (*hdlg == dialog).then_some(*proc))
        .or_else(|| {
            PENDING_GUEST_DIALOG_PROC.with(|pending| {
                let proc = pending.get();
                (proc != 0).then_some(proc)
            })
        })
        .unwrap_or(0);
    if guest_proc == 0 {
        return 0;
    }
    {
        let mut procedures = GUEST_DIALOG_PROCS.lock().unwrap();
        if !procedures.iter().any(|(hdlg, _)| *hdlg == dialog) {
            procedures.push((dialog, guest_proc));
        }
    }
    let dlg_proc: unsafe extern "win64" fn(usize, u32, usize, isize) -> isize =
        unsafe { std::mem::transmute(guest_proc) };
    let result = unsafe { dlg_proc(dialog, message, wp, lp) };
    if message == 0x0082
    /* WM_NCDESTROY */
    {
        GUEST_DIALOG_PROCS
            .lock()
            .unwrap()
            .retain(|(hdlg, _)| *hdlg != dialog);
    }
    refresh_guest_tls_after_host_call();
    result
}

pub unsafe extern "win64" fn DialogBoxIndirectParamW(
    _instance: usize,
    template: *const u8,
    parent: usize,
    dialog_proc: usize,
    init_param: isize,
) -> isize {
    if template.is_null() {
        return -1;
    }
    #[cfg(windows)]
    {
        let result = PENDING_GUEST_DIALOG_PROC.with(|pending| {
            let previous = pending.replace(dialog_proc);
            let proxy = if dialog_proc != 0 {
                guest_dialog_proc_proxy as *const () as usize
            } else {
                0
            };
            let res =
                unsafe { host_dialog_box_indirect_param_w(0, template, parent, proxy, init_param) };
            pending.set(previous);
            res
        });
        refresh_guest_tls_after_host_call();
        return result;
    }
    #[cfg(not(windows))]
    {
        let _ = (parent, dialog_proc, init_param);
        1
    }
}

pub unsafe extern "win64" fn DialogBoxParamW(
    instance: usize,
    template_name: *const u16,
    parent: usize,
    dialog_proc: usize,
    init_param: isize,
) -> isize {
    if let Some((ptr, _size)) =
        unsafe { crate::resources::find_resource_by_name_or_id(instance, mead_pe::RT_DIALOG, template_name) }
    {
        rt::log!(format_args!(
            "DialogBoxParamW(0x{:X}) -> launching from guest RT_DIALOG",
            template_name as usize
        ));
        #[cfg(target_os = "linux")]
        return unsafe {
            linux_dialog_template::show_modal(std::slice::from_raw_parts(ptr, _size as usize),
                instance, parent, dialog_proc, init_param)
        };
        #[cfg(not(target_os = "linux"))]
        return unsafe { DialogBoxIndirectParamW(instance, ptr, parent, dialog_proc, init_param) };
    }
    rt::set_guest_last_error(1814); // ERROR_RESOURCE_NAME_NOT_FOUND
    -1
}

pub unsafe extern "win64" fn CreateDialogIndirectParamW(
    _instance: usize,
    template: *const u8,
    parent: usize,
    dialog_proc: usize,
    init_param: isize,
) -> usize {
    if template.is_null() {
        return 0;
    }
    #[cfg(windows)]
    {
        let dialog = PENDING_GUEST_DIALOG_PROC.with(|pending| {
            let previous = pending.replace(dialog_proc);
            let proxy = if dialog_proc != 0 {
                guest_dialog_proc_proxy as *const () as usize
            } else {
                0
            };
            let hdlg = unsafe {
                host_create_dialog_indirect_param_w(0, template, parent, proxy, init_param)
            };
            pending.set(previous);
            hdlg
        });
        if dialog != 0 && dialog_proc != 0 {
            let mut procedures = GUEST_DIALOG_PROCS.lock().unwrap();
            if let Some(entry) = procedures.iter_mut().find(|(hdlg, _)| *hdlg == dialog) {
                entry.1 = dialog_proc;
            } else {
                procedures.push((dialog, dialog_proc));
            }
        }
        refresh_guest_tls_after_host_call();
        return dialog;
    }
    #[cfg(target_os = "linux")]
    {
        let size = rt::arena().tracked_size(template as usize);
        rt::log!(format_args!("CreateDialogIndirectParamW(template={template:p}, size={size:?})"));
        if let Some(size) = size {
            let data = unsafe { std::slice::from_raw_parts(template, size) };
            return unsafe { linux_dialog_template::create(data, _instance, parent, dialog_proc, init_param, false) };
        }
        rt::set_guest_last_error(87);
        0
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (parent, dialog_proc, init_param);
        NEXT_HWND.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    }
}

pub unsafe extern "win64" fn CreateDialogParamW(
    instance: usize,
    template_name: *const u16,
    parent: usize,
    dialog_proc: usize,
    init_param: isize,
) -> usize {
    if let Some((ptr, _size)) =
        unsafe { crate::resources::find_resource_by_name_or_id(instance, mead_pe::RT_DIALOG, template_name) }
    {
        rt::log!(format_args!(
            "CreateDialogParamW(0x{:X}) -> creating from guest RT_DIALOG",
            template_name as usize
        ));
        #[cfg(target_os = "linux")]
        return unsafe {
            let data = std::slice::from_raw_parts(ptr, _size);
            linux_dialog_template::create(data, instance, parent, dialog_proc, init_param, false)
        };
        #[cfg(not(target_os = "linux"))]
        return unsafe {
            CreateDialogIndirectParamW(instance, ptr, parent, dialog_proc, init_param)
        };
    }
    rt::set_guest_last_error(1814); // ERROR_RESOURCE_NAME_NOT_FOUND
    0
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetDialogBaseUnits() -> u32 {
    8 | (16 << 16)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn MapDialogRect(dialog: usize, rect: *mut i32) -> i32 {
    if IsWindow(dialog) == 0 || rect.is_null() { return 0; }
    for offset in 0..4 {
        let field = unsafe { rect.add(offset) };
        unsafe { field.write_unaligned(field.read_unaligned().saturating_mul(2)) };
    }
    1
}

#[cfg(target_os = "linux")]
pub fn abort_current_modal() {
    if let Some(hwnd) = linux_dialog_template::active() {
        linux_dialog_template::end(hwnd, -1);
    }
}

pub extern "win64" fn EndDialog(_dialog: usize, _result: isize) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_end_dialog(_dialog, _result) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    return i32::from(linux_dialog_template::end(_dialog, _result));
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub unsafe extern "win64" fn IsDialogMessageW(_dialog: usize, _msg: *mut u8) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_is_dialog_message_w(_dialog, _msg) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    {
        if _msg.is_null() || _dialog == 0 { return 0; }
        let message = unsafe { _msg.add(8).cast::<u32>().read_unaligned() };
        if !matches!(message, WM_KEYDOWN | WM_KEYUP | 0x0102) { return 0; }
        let hwnd = unsafe { _msg.cast::<usize>().read_unaligned() };
        let child = WINDOWS.lock().unwrap().iter().any(|window| {
            window.hwnd == hwnd && window.parent == Some(_dialog)
        });
        let key = unsafe { _msg.add(16).cast::<usize>().read_unaligned() };
        if (child || hwnd == _dialog) && message == WM_KEYDOWN
            && linux_find_dialog::key(_dialog, key)
        {
            return 1;
        }
        if !child { return 0; }
        unsafe {
            TranslateMessage(_msg);
            DispatchMessageW(_msg);
        }
        return 1;
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

// --- Rung 6: Common Controls (COMCTL32) & Common Dialogs (COMDLG32) ---------

pub extern "win64" fn InitCommonControls() {
    #[cfg(windows)]
    {
        unsafe { host_init_common_controls() };
        refresh_guest_tls_after_host_call();
    }
}

pub unsafe extern "win64" fn InitCommonControlsEx(_icc: *const u8) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_init_common_controls_ex(_icc) };
        refresh_guest_tls_after_host_call();
        if res != 0 {
            return res;
        }
    }
    1
}

/// Populate `OPENFILENAMEW` (`lpstrFile` at `0x30`, `nMaxFile` at `0x38`,
/// `nFileOffset` at `0x64`, `nFileExtension` at `0x66`) from a synthetic path
/// when `MEAD_FILE_DIALOG_PATH` is set.
unsafe fn populate_openfilename_path(ofn: *mut u8, path: &str) -> i32 {
    if ofn.is_null() {
        return 0;
    }
    let file_buf = unsafe { ofn.add(0x30).cast::<*mut u16>().read_unaligned() };
    let max_file = unsafe { ofn.add(0x38).cast::<u32>().read_unaligned() } as usize;
    if file_buf.is_null() || max_file == 0 {
        return 0;
    }
    let units: Vec<u16> = path.encode_utf16().collect();
    let count = units.len().min(max_file.saturating_sub(1));
    unsafe {
        std::ptr::copy_nonoverlapping(units.as_ptr(), file_buf, count);
        file_buf.add(count).write(0);
    }
    let file_offset = path
        .rfind(['\\', '/'])
        .map(|idx| path[..=idx].encode_utf16().count() as u16)
        .unwrap_or(0);
    let ext_offset = path
        .rfind('.')
        .map(|idx| path[..=idx].encode_utf16().count() as u16)
        .unwrap_or(0);
    unsafe {
        ofn.add(0x64).cast::<u16>().write_unaligned(file_offset);
        ofn.add(0x66).cast::<u16>().write_unaligned(ext_offset);
    }
    1
}

#[cfg(target_os = "linux")]
unsafe fn pick_file(ofn: *mut u8, save: bool) -> i32 {
    linux_find_dialog::clear_error();
    use mead_host::linux_dialogs;
    if ofn.is_null() || unsafe { ofn.cast::<u32>().read_unaligned() } < 112 {
        return 0;
    }
    let pointer = |offset| unsafe { ofn.add(offset).cast::<*const u16>().read_unaligned() };
    let string = |offset| unsafe { rt::wide_to_string(pointer(offset)) }.unwrap_or_default();
    let mut title = string(0x58);
    if title.is_empty() {
        title = if save { "Save As" } else { "Open" }.into();
    }
    let name = string(0x30);
    let directory = string(0x50);
    let rooted = name.starts_with(['/', '\\']) || name.as_bytes().get(1) == Some(&b':');
    let initial = if directory.is_empty() || rooted {
        name
    } else {
        format!("{}\\{name}", directory.trim_end_matches(['/', '\\']))
    };
    let initial = crate::storage::host_path(if initial.is_empty() { "." } else { &initial })
        .unwrap_or_default();
    let mut filters = Vec::new();
    let filter = pointer(0x18);
    if !filter.is_null() {
        let mut offset = 0;
        while offset < 4096 && unsafe { filter.add(offset).read_unaligned() } != 0 {
            let read = |start| -> Option<(String, usize)> {
                let end = (start..4096).find(|&i| unsafe { filter.add(i).read_unaligned() } == 0)?;
                let units: Vec<_> = (start..end).map(|i| unsafe { filter.add(i).read_unaligned() }).collect();
                Some((String::from_utf16_lossy(&units), end + 1))
            };
            let Some((name, next)) = read(offset) else { break };
            let Some((patterns, next)) = read(next) else { break };
            let patterns = patterns.split(';').map(|p| if p == "*.*" { "*" } else { p }).collect::<Vec<_>>().join(" ");
            filters.push((name, patterns));
            offset = next;
        }
    }
    let Some(mut path) = linux_dialogs::choose_file(save, &title, &initial.to_string_lossy(), &filters) else {
        return 0;
    };
    let flags = unsafe { ofn.add(0x60).cast::<u32>().read_unaligned() };
    let extension = string(0x68);
    if save && !extension.is_empty() && path.extension().is_none() {
        path.set_extension(extension.trim_start_matches('.'));
        if flags & 2 != 0 && path.exists()
            && linux_dialogs::message(&title, &format!("Replace {}?", path.display()), 0x34) != Some(6)
        {
            return 0;
        }
    }
    let Some(path) = dialog_guest_path(&path, save) else { return 0 };
    let capacity = unsafe { ofn.add(0x38).cast::<u32>().read_unaligned() } as usize;
    if path.is_empty() || path.encode_utf16().count() >= capacity {
        return 0;
    }
    let result = unsafe { populate_openfilename_path(ofn, &path) };
    const OFN_DONTADDTORECENT: u32 = 0x0200_0000;
    if result != 0 && flags & OFN_DONTADDTORECENT == 0 {
        crate::shell32::recent::record_selected(&path, save);
    }
    result
}

#[cfg(target_os = "linux")]
pub(crate) fn dialog_guest_path(path: &std::path::Path, save: bool) -> Option<String> {
    let full = std::path::absolute(path).ok()?;
    let full = full.canonicalize().ok().or_else(|| {
        Some(full.parent()?.canonicalize().ok()?.join(full.file_name()?))
    })?;
    let Some(guest) = crate::storage::drives::guest_path(&full) else {
        return Some(full.to_string_lossy().into_owned());
    };
    let guest = guest?;
    if save {
        crate::storage::writable_host_path(&guest).ok()?;
    }
    Some(guest)
}

pub unsafe extern "win64" fn GetOpenFileNameW(ofn: *mut u8) -> i32 {
    if let Ok(path) = std::env::var("MEAD_FILE_DIALOG_PATH") {
        rt::log!(format_args!(
            "GetOpenFileNameW -> synthetic path {path:?} (from MEAD_FILE_DIALOG_PATH)"
        ));
        #[cfg(target_os = "linux")]
        let path = if path.starts_with('/') {
            let Some(guest) = dialog_guest_path(std::path::Path::new(&path), false) else {
                return 0;
            };
            guest
        } else {
            path
        };
        return unsafe { populate_openfilename_path(ofn, &path) };
    }
    #[cfg(windows)]
    {
        let res = unsafe { host_get_open_file_name_w(ofn) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    {
        unsafe { pick_file(ofn, false) }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

pub unsafe extern "win64" fn GetSaveFileNameW(ofn: *mut u8) -> i32 {
    if let Ok(path) = std::env::var("MEAD_FILE_DIALOG_PATH") {
        rt::log!(format_args!(
            "GetSaveFileNameW -> synthetic path {path:?} (from MEAD_FILE_DIALOG_PATH)"
        ));
        #[cfg(target_os = "linux")]
        let path = if path.starts_with('/') {
            let Some(guest) = dialog_guest_path(std::path::Path::new(&path), true) else {
                return 0;
            };
            guest
        } else {
            path
        };
        return unsafe { populate_openfilename_path(ofn, &path) };
    }
    #[cfg(windows)]
    {
        let res = unsafe { host_get_save_file_name_w(ofn) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    {
        unsafe { pick_file(ofn, true) }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

pub extern "win64" fn CommDlgExtendedError() -> u32 {
    #[cfg(windows)]
    {
        let err = unsafe { host_comm_dlg_extended_error() };
        refresh_guest_tls_after_host_call();
        return err;
    }
    #[cfg(target_os = "linux")]
    return linux_find_dialog::last_error();
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

pub unsafe extern "win64" fn ChooseColorW(_cc: *mut u8) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_choose_color_w(_cc) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(not(windows))]
    0
}

pub unsafe extern "win64" fn ChooseFontW(_cf: *mut u8) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_choose_font_w(_cf) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(not(windows))]
    0
}

pub extern "win64" fn PageSetupDlgW(_psd: *mut u8) -> i32 {
    0
}

pub extern "win64" fn PrintDlgExW(_pd: *mut u8) -> i32 {
    0x8000_4005u32 as i32
}

pub unsafe extern "win64" fn FindTextA(request: *mut u8) -> usize {
    #[cfg(windows)]
    {
        let result = unsafe { host_find_text_a(request) };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(target_os = "linux")]
    return unsafe { linux_find_dialog::open(request, false, false, true, linux_find_dialog::native_template) };
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

pub unsafe extern "win64" fn FindTextW(request: *mut u8) -> usize {
    #[cfg(windows)]
    {
        let result = unsafe { host_find_text_w(request) };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(target_os = "linux")]
    return unsafe { linux_find_dialog::open(request, false, false, false, linux_find_dialog::native_template) };
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

pub unsafe extern "win64" fn ReplaceTextA(request: *mut u8) -> usize {
    #[cfg(windows)]
    {
        let result = unsafe { host_replace_text_a(request) };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(target_os = "linux")]
    return unsafe { linux_find_dialog::open(request, true, false, true, linux_find_dialog::native_template) };
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

pub unsafe extern "win64" fn ReplaceTextW(request: *mut u8) -> usize {
    #[cfg(windows)]
    {
        let result = unsafe { host_replace_text_w(request) };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(target_os = "linux")]
    return unsafe { linux_find_dialog::open(request, true, false, false, linux_find_dialog::native_template) };
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

#[cfg(target_os = "linux")]
pub use linux_dialog_template::DefDlgProcA;

#[cfg(target_os = "linux")]
pub unsafe fn find_dialog_x86(
    request: *mut u8, replace: bool, ansi: bool,
    template: impl FnOnce(usize) -> Option<Vec<u8>>,
) -> usize {
    unsafe { linux_find_dialog::open(request, replace, true, ansi, template) }
}

pub unsafe extern "win64" fn GetFileTitleW(
    file: *const u16,
    title: *mut u16,
    cch_size: u16,
) -> i16 {
    let full = unsafe { rt::wide_to_string(file) }.unwrap_or_default();
    let name = full.rsplit(['\\', '/']).next().unwrap_or(&full);
    let mut units: Vec<u16> = name.encode_utf16().collect();
    units.push(0);
    if title.is_null() || (cch_size as usize) < units.len() {
        return units.len() as i16;
    }
    unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), title, units.len()) };
    0
}

// --- Rung 7: Offscreen GDI Double-Buffering, LOGFONTW & Font Metrics --------

pub unsafe extern "win64" fn CreateFontIndirectW(_logfont: *const u8) -> usize {
    #[cfg(windows)]
    {
        let font = unsafe { host_create_font_indirect_w(_logfont) };
        refresh_guest_tls_after_host_call();
        return font;
    }
    #[cfg(target_os = "linux")]
    {
        if _logfont.is_null() { return 0; }
        let fields = unsafe { _logfont.cast::<[u8; 28]>().read_unaligned() };
        let units = unsafe { _logfont.add(28).cast::<[u16; 32]>().read_unaligned() };
        let length = units.iter().position(|&unit| unit == 0).unwrap_or(units.len());
        return linux_gdi::create_font(fields, String::from_utf16_lossy(&units[..length]));
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0x1006_0004
}

pub extern "win64" fn CreateCompatibleDC(_hdc: usize) -> usize {
    #[cfg(windows)]
    {
        let mem_dc = unsafe { host_create_compatible_dc(_hdc) };
        refresh_guest_tls_after_host_call();
        return mem_dc;
    }
    #[cfg(target_os = "linux")]
    return linux_gdi::create_compatible_dc(_hdc);
    #[cfg(not(any(windows, target_os = "linux")))]
    NEXT_HDC.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

pub extern "win64" fn DeleteDC(_hdc: usize) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_delete_dc(_hdc) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    return i32::from(linux_gdi::delete_dc(_hdc));
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub unsafe extern "win64" fn CreateDIBSection(
    _hdc: usize,
    _info: *const u8,
    _usage: u32,
    _bits: *mut *mut u8,
    _section: usize,
    _offset: u32,
) -> usize {
    #[cfg(windows)]
    {
        let bitmap = unsafe { host_create_dib_section(_hdc, _info, _usage, _bits, _section, _offset) };
        refresh_guest_tls_after_host_call();
        bitmap
    }
    #[cfg(target_os = "linux")]
    unsafe {
        linux_gdi::create_dib_section(_info, _usage, _bits, _section, _offset, false)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn CreateDIBSection32(
    _hdc: usize, info: *const u8, usage: u32, bits: *mut u32, section: usize, offset: u32,
) -> usize {
    if bits.is_null() {
        return 0;
    }
    let mut address = std::ptr::null_mut();
    let handle = unsafe { linux_gdi::create_dib_section(info, usage, &mut address, section, offset, true) };
    unsafe { bits.write_unaligned(address as usize as u32) };
    handle
}

pub extern "win64" fn CreateCompatibleBitmap(_hdc: usize, _width: i32, _height: i32) -> usize {
    #[cfg(windows)]
    {
        let bmp = unsafe { host_create_compatible_bitmap(_hdc, _width, _height) };
        refresh_guest_tls_after_host_call();
        return bmp;
    }
    #[cfg(target_os = "linux")]
    return linux_gdi::create_compatible_bitmap(_hdc, _width, _height, false);
    #[cfg(not(any(windows, target_os = "linux")))]
    0x1006_0005
}

#[cfg(target_os = "linux")]
pub extern "win64" fn CreateCompatibleBitmap32(hdc: usize, width: i32, height: i32) -> usize {
    linux_gdi::create_compatible_bitmap(hdc, width, height, true)
}

pub unsafe extern "win64" fn GetDIBits(
    _hdc: usize,
    _bitmap: usize,
    _start: u32,
    _lines: u32,
    _bits: *mut u8,
    _info: *mut u8,
    _usage: u32,
) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe {
            host_get_dibits(_hdc, _bitmap, _start, _lines, _bits, _info, _usage)
        };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(target_os = "linux")]
    unsafe {
        linux_gdi::get_dibits(_hdc, _bitmap, _start, _lines, _bits, _info, _usage)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

#[allow(clippy::too_many_arguments)]
pub extern "win64" fn BitBlt(
    _hdc_dest: usize,
    _x: i32,
    _y: i32,
    _width: i32,
    _height: i32,
    _hdc_src: usize,
    _x_src: i32,
    _y_src: i32,
    _rop: u32,
) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe {
            host_bit_blt(
                _hdc_dest, _x, _y, _width, _height, _hdc_src, _x_src, _y_src, _rop,
            )
        };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    return i32::from(
        linux_gdi::bit_blt(_hdc_dest, _x, _y, _width, _height, _hdc_src, _x_src, _y_src, _rop)
            .is_some(),
    );
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub unsafe extern "win64" fn GetTextMetricsW(_hdc: usize, _tm: *mut u8) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_get_text_metrics_w(_hdc, _tm) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(not(windows))]
    {
        if !_tm.is_null() {
            unsafe {
                std::ptr::write_bytes(_tm, 0, 60);
                _tm.cast::<i32>().write(16); // tmHeight
                _tm.cast::<i32>().add(1).write(12); // tmAscent
                _tm.cast::<i32>().add(5).write(8); // tmAveCharWidth
            }
        }
        1
    }
}

pub unsafe extern "win64" fn GetTextExtentPoint32W(
    _hdc: usize,
    _text: *const u16,
    _count: i32,
    _size: *mut i32,
) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_get_text_extent_point32_w(_hdc, _text, _count, _size) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(not(windows))]
    {
        if !_size.is_null() {
            unsafe {
                _size.write((_count.max(0)) * 8);
                _size.add(1).write(16);
            }
        }
        1
    }
}

pub extern "win64" fn CreatePen(_style: i32, _width: i32, _color: u32) -> usize {
    #[cfg(windows)]
    {
        let pen = unsafe { host_create_pen(_style, _width, _color) };
        refresh_guest_tls_after_host_call();
        return pen;
    }
    #[cfg(target_os = "linux")]
    return linux_gdi::create_pen(_style, _width, _color);
    #[cfg(not(any(windows, target_os = "linux")))]
    0x1006_0006
}

pub unsafe extern "win64" fn MoveToEx(_hdc: usize, _x: i32, _y: i32, _point: *mut i32) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_move_to_ex(_hdc, _x, _y, _point) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    {
        let Some(previous) = linux_gdi::position(_hdc, Some([_x, _y])) else { return 0 };
        if !_point.is_null() {
            unsafe { _point.cast::<[i32; 2]>().write_unaligned(previous) };
        }
        return 1;
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub extern "win64" fn LineTo(_hdc: usize, _x: i32, _y: i32) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_line_to(_hdc, _x, _y) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    return i32::from(linux_gdi::line_to(_hdc, [_x, _y]));
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

#[cfg(target_os = "linux")]
pub unsafe fn dc_origin(hdc: usize, kind: u32, next: Option<[i32; 2]>, output: *mut [i32; 2]) -> i32 {
    let Some(previous) = linux_gdi::origin(hdc, kind, next) else { return 0 };
    if !output.is_null() {
        unsafe { output.write_unaligned(previous) };
    }
    1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn UnrealizeObject(handle: usize) -> i32 {
    i32::from(linux_gdi::unrealize_object(handle))
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SetROP2(hdc: usize, mode: i32) -> i32 {
    linux_gdi::set_rop2(hdc, mode)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetCurrentPositionEx(hdc: usize, output: *mut [i32; 2]) -> i32 {
    let Some(point) = linux_gdi::position(hdc, None) else { return 0 };
    if output.is_null() { return 0; }
    unsafe { output.write_unaligned(point) };
    1
}

// --- Notepad USER32 / GDI32 / COMCTL32 surface ------------------------------

pub unsafe extern "win64" fn CharPrevExA(
    code_page: u16,
    start: *const u8,
    current: *const u8,
    _flags: u32,
) -> *const u8 {
    if start.is_null() || current <= start {
        return start;
    }
    let code_page = match code_page {
        0 => crate::kernel32::GetACP(),
        1 => crate::kernel32::GetOEMCP(),
        page => u32::from(page),
    };
    let mut previous = unsafe { current.sub(1) };
    if code_page == 65001 {
        while previous > start && unsafe { previous.read() } & 0xc0 == 0x80 {
            previous = unsafe { previous.sub(1) };
        }
    } else if matches!(code_page, 932 | 936 | 949 | 950 | 1361) {
        let mut cursor = start;
        while cursor < current {
            previous = cursor;
            let byte = unsafe { cursor.read() };
            let lead = match code_page {
                932 => matches!(byte, 0x81..=0x9f | 0xe0..=0xfc),
                1361 => matches!(byte, 0x84..=0xd3 | 0xd8..=0xde | 0xe0..=0xf9),
                _ => matches!(byte, 0x81..=0xfe),
            };
            cursor = unsafe { cursor.add(1) };
            if lead && cursor < current && unsafe { cursor.read() } != 0 {
                cursor = unsafe { cursor.add(1) };
            }
        }
    }
    previous
}

pub unsafe extern "win64" fn CharNextW(lpsz: *const u16) -> *mut u16 {
    if lpsz.is_null() {
        return std::ptr::null_mut();
    }
    if lpsz.read_unaligned() == 0 {
        lpsz as *mut u16
    } else {
        lpsz.add(1) as *mut u16
    }
}

pub unsafe extern "win64" fn CharUpperA(text: *mut u8) -> *mut u8 {
    let raw = text as usize;
    if raw <= u16::MAX as usize {
        let bytes = (raw as u16).to_le_bytes();
        let length = if bytes[1] == 0 { 1 } else { 2 };
        let mut mapped = bytes;
        uppercase_ansi(&mut mapped[..length]);
        return u16::from_le_bytes(mapped) as usize as *mut u8;
    }
    let length = unsafe { std::ffi::CStr::from_ptr(text.cast()) }.to_bytes().len();
    uppercase_ansi(unsafe { std::slice::from_raw_parts_mut(text, length) });
    text
}

fn uppercase_ansi(mut bytes: &mut [u8]) {
    while !bytes.is_empty() {
        // Mead's guest ANSI code page is UTF-8. Leave incomplete sequences
        // and mappings that change the encoded width in place.
        let width = match bytes[0] {
            0..=0x7f => 1,
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => 1,
        };
        let width = std::str::from_utf8(&bytes[..width.min(bytes.len())]).ok()
            .and_then(|text| text.chars().next()).map_or(1, |character| {
                let mut uppercase = character.to_uppercase();
                let first = uppercase.next().unwrap_or(character);
                if uppercase.next().is_none() && first.len_utf8() == width {
                    first.encode_utf8(&mut bytes[..width]);
                }
                width
            });
        bytes = &mut bytes[width..];
    }
}

pub unsafe extern "win64" fn CharUpperW(lpsz: *mut u16) -> *mut u16 {
    let raw = lpsz as usize;
    if raw <= 0xFFFF {
        let ch = char::from_u32(raw as u32)
            .map(|c| c.to_uppercase().next().unwrap_or(c) as usize)
            .unwrap_or(raw);
        return ch as *mut u16;
    }
    let mut cursor = lpsz;
    loop {
        let u = cursor.read_unaligned();
        if u == 0 {
            break;
        }
        if let Some(ch) = char::from_u32(u as u32) {
            cursor.write_unaligned(ch.to_uppercase().next().unwrap_or(ch) as u16);
        }
        cursor = cursor.add(1);
    }
    lpsz
}

pub extern "win64" fn SetThreadDpiAwarenessContext(_context: isize) -> isize {
    #[cfg(windows)]
    {
        let prev = unsafe { host_set_thread_dpi_awareness_context(_context) };
        refresh_guest_tls_after_host_call();
        return prev;
    }
    #[cfg(target_os = "linux")]
    {
        if IsValidDpiAwarenessContext(_context) == 0 {
            rt::set_guest_last_error(87);
            return 0;
        }
        let previous = GetThreadDpiAwarenessContext();
        THREAD_DPI_CONTEXT.set(_context);
        return previous;
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    _context
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SystemParametersInfoW(
    action: u32, parameter: u32, output: *mut u8, _flags: u32,
) -> i32 {
    #[cfg(target_os = "linux")]
    return unsafe { system_parameters(action, parameter, output, 96) };

    #[cfg(not(target_os = "linux"))]
    {
        let _ = parameter;
        if action != 0x0030 || output.is_null() {
            rt::set_guest_last_error(87);
            return 0;
        }
        unsafe { fill_rect(output, 0, 0, GetSystemMetrics(78), GetSystemMetrics(79)) };
        1
    }
}

#[cfg(target_os = "linux")]
unsafe fn system_parameters(action: u32, parameter: u32, output: *mut u8, dpi: u32) -> i32 {
    if output.is_null() || dpi == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let scale = |value: i32| ((i64::from(value) * i64::from(dpi) + 48) / 96) as i32;
    let font = |height: i32| {
        let mut data = [0u8; 92];
        data[..28].copy_from_slice(&linux_gdi::font_fields(
            [-scale(height), 0, 0, 0, 400],
            [0, 0, 0, 1, 0, 0, 5, 0],
        ));
        for (index, unit) in linux_fonts::default_family().encode_utf16().take(31).enumerate() {
            data[28 + index * 2..30 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        data
    };
    match action {
        0x001f => unsafe { output.cast::<[u8; 92]>().write_unaligned(font(12)) }, // SPI_GETICONTITLELOGFONT
        0x0029 => { // SPI_GETNONCLIENTMETRICS
            let size = unsafe { output.cast::<u32>().read_unaligned() };
            if !matches!(size, 500 | 504) || parameter != size {
                rt::set_guest_last_error(87);
                return 0;
            }
            unsafe {
                output.add(4).write_bytes(0, size as usize - 4);
                for (offset, value) in [(4, 1), (8, 17), (12, 17), (16, 18), (20, 23),
                    (116, 16), (120, 19), (216, 18), (220, 19)]
                {
                    output.add(offset).cast::<i32>().write_unaligned(scale(value));
                }
                for offset in [24, 124, 224, 316, 408] {
                    output.add(offset).cast::<[u8; 92]>().write_unaligned(font(12));
                }
                if size == 504 {
                    output.add(500).cast::<i32>().write_unaligned(scale(4));
                }
            }
        }
        0x0030 => {
            let (width, height) = guest_screen_size();
            unsafe { fill_rect(output, 0, 0, width, height) };
        }
        0x0042 => { // SPI_GETHIGHCONTRAST
            if parameter != 16 || unsafe { output.cast::<u32>().read_unaligned() } != 16 {
                rt::set_guest_last_error(87);
                return 0;
            }
            unsafe { output.add(4).write_bytes(0, 12) };
        }
        0x100a => unsafe { output.cast::<u32>().write_unaligned(0) }, // SPI_GETKEYBOARDCUES
        _ => {
            rt::set_guest_last_error(87);
            return 0;
        }
    }
    1
}

pub unsafe extern "win64" fn SystemParametersInfoForDpi(
    _action: u32,
    _param: u32,
    _vparam: *mut u8,
    _win_ini: u32,
    _dpi: u32,
) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe {
            host_system_parameters_info_for_dpi(_action, _param, _vparam, _win_ini, _dpi)
        };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    return unsafe { system_parameters(_action, _param, _vparam, _dpi) };
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn LoadBitmapW(instance: usize, name: *const u16) -> usize {
    if instance == 0 {
        return 0;
    }
    unsafe { linux_toolbar_bitmap::resource(instance, name) }.map_or(0, linux_gdi::load_bitmap)
}

pub unsafe extern "win64" fn LoadImageW(
    _instance: usize,
    name: *const u16,
    kind: u32,
    cx: i32,
    cy: i32,
    load: u32,
) -> usize {
    #[cfg(windows)]
    {
        let img = unsafe { host_load_image_w(_instance, name, kind, cx, cy, load) };
        refresh_guest_tls_after_host_call();
        if img != 0 {
            return img;
        }
        // Fallback when `instance` is the manually-mapped guest image base:
        // return a valid system icon/cursor handle so callers don't fail startup.
        if kind == 2 {
            return LoadCursorW(0, 32512 as *const u16);
        }
        return LoadIconW(0, 32512 as *const u16);
    }
    #[cfg(target_os = "linux")]
    if kind == 0 {
        if load & 0x0010 != 0 {
            return 0; // LR_LOADFROMFILE requires a BMP file decoder.
        }
        return unsafe { LoadBitmapW(_instance, name) };
    }
    #[cfg(target_os = "linux")]
    if kind == 1 && _instance != 0 && load & 0x10 == 0 {
        return linux_imagelist::load_icon(_instance, name, cx, cy).unwrap_or(0);
    }
    #[cfg(not(windows))]
    {
        let _ = (name, kind, cx, cy, load);
        0x1006_0010
    }
}

#[cfg(target_os = "linux")]
fn window_placement_bounds(window: &Window) -> [i32; 4] {
    let [left, top, ..] = window.bounds;
    let left = if left == i32::MIN { 0 } else { left };
    let top = if top == i32::MIN { 0 } else { top };
    let (width, height) = window.ui.size;
    [left, top, left.saturating_add(width as i32), top.saturating_add(height as i32)]
}

pub unsafe extern "win64" fn GetWindowPlacement(_window: usize, _placement: *mut u8) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_get_window_placement(_window, _placement) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    {
        if _placement.is_null() || unsafe { _placement.cast::<u32>().read_unaligned() } != 44 {
            return 0;
        }
        let windows = WINDOWS.lock().unwrap();
        let Some(window) = windows.iter().find(|entry| entry.hwnd == _window) else { return 0 };
        let [x, y] = root_screen_origin(&windows, window);
        let [left, top, right, bottom] = linux_ui::window_rect(&windows, window);
        let mut bounds = [x.saturating_add(left), y.saturating_add(top),
            x.saturating_add(right), y.saturating_add(bottom)];
        if window.parent.is_none() && window.style & 0x2100_0000 != 0 {
            bounds = window.normal_bounds;
        }
        unsafe {
            _placement.add(4).write_bytes(0, 40);
            let show = if window.style & 0x2000_0000 != 0 { 2 }
                else if window.style & 0x0100_0000 != 0 { 3 }
                else { 1 };
            if show == 2 && window.ui.restore_to_maximized {
                _placement.add(4).cast::<u32>().write_unaligned(2); // WPF_RESTORETOMAXIMIZED
            }
            _placement.add(8).cast::<u32>().write_unaligned(show);
            _placement.add(28).cast::<[i32; 4]>().write_unaligned(bounds);
        }
        return 1;
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub unsafe extern "win64" fn SetWindowPlacement(_window: usize, _placement: *const u8) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_set_window_placement(_window, _placement) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    {
        if _placement.is_null() || unsafe { _placement.cast::<u32>().read_unaligned() } != 44
            || IsWindow(_window) == 0
        {
            return 0;
        }
        let [left, top, right, bottom] = unsafe { _placement.add(28).cast::<[i32; 4]>().read_unaligned() };
        let command = unsafe { _placement.add(8).cast::<i32>().read_unaligned() };
        let flags = unsafe { _placement.add(4).cast::<u32>().read_unaligned() };
        if right > left && bottom > top {
            let keep_current_bounds = {
                let mut windows = WINDOWS.lock().unwrap();
                let Some(window) = windows.iter_mut().find(|window| window.hwnd == _window && !window.destroying) else {
                    return 0;
                };
                window.normal_bounds = [left, top, right, bottom];
                window.parent.is_none() && window.style & 0x2100_0000 != 0
                    && matches!(command, 0 | 2 | 3 | 5 | 6 | 7 | 8 | 11)
            };
            if !keep_current_bounds {
                MoveWindow(_window, left, top, right.saturating_sub(left), bottom.saturating_sub(top), 1);
            }
        }
        ShowWindow(_window, command);
        if flags & 2 != 0 {
            if let Some(window) = WINDOWS.lock().unwrap().iter_mut()
                .find(|window| window.hwnd == _window && !window.destroying && window.style & 0x2000_0000 != 0)
            {
                window.ui.restore_to_maximized = true;
            }
        }
        1
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub extern "win64" fn SetScrollPos(_window: usize, _bar: i32, _pos: i32, _redraw: i32) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_set_scroll_pos(_window, _bar, _pos, _redraw) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    return linux_scroll::set_scroll_position(_window, _bar, _pos, _redraw);
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

pub unsafe extern "win64" fn DrawTextExW(
    _hdc: usize,
    _text: *mut u16,
    _count: i32,
    _rect: *mut u8,
    _format: u32,
    _params: *mut u8,
) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_draw_text_ex_w(_hdc, _text, _count, _rect, _format, _params) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(not(windows))]
    16
}

pub unsafe extern "win64" fn DrawFocusRect(_hdc: usize, _rect: *const u8) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_draw_focus_rect(_hdc, _rect) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(not(windows))]
    1
}

pub extern "win64" fn SetActiveWindow(_window: usize) -> usize {
    #[cfg(windows)]
    {
        let prev = unsafe { host_set_active_window(_window) };
        refresh_guest_tls_after_host_call();
        return prev;
    }
    #[cfg(not(windows))]
    _window
}

pub extern "win64" fn IsIconic(_window: usize) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_is_iconic(_window) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    return i32::from(WINDOWS.lock().unwrap().iter().any(|window| {
        window.hwnd == _window && !window.destroying && window.style & 0x2000_0000 != 0
    }));
    #[cfg(not(any(target_os = "linux", windows)))]
    0
}

pub extern "win64" fn IsZoomed(window: usize) -> i32 {
    #[cfg(windows)]
    {
        #[link(name = "user32")]
        unsafe extern "system" {
            #[link_name = "IsZoomed"]
            fn host_is_zoomed(window: usize) -> i32;
        }
        let result = unsafe { host_is_zoomed(window) };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(target_os = "linux")]
    return i32::from(WINDOWS.lock().unwrap().iter().any(|entry| {
        entry.hwnd == window && !entry.destroying && entry.style & 0x0100_0000 != 0
            && entry.style & 0x2000_0000 == 0
    }));
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = window;
        0
    }
}

pub extern "win64" fn MessageBeep(_kind: u32) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_message_beep(_kind) };
        let error = if result == 0 { Some(unsafe { host_last_error() }) } else { None };
        refresh_guest_tls_after_host_call();
        if let Some(error) = error {
            rt::set_guest_last_error(error);
        }
        result
    }
    #[cfg(not(windows))]
    {
        #[cfg(target_os = "linux")]
        if mead_host::linux_x11::bell() {
            return 1;
        }
        rt::set_guest_last_error(50); // ERROR_NOT_SUPPORTED
        0
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn message_beep_reports_when_the_desktop_bell_is_unavailable() {
    let available = mead_host::linux_x11::display_pointer().is_some();
    rt::set_guest_last_error(1234);
    assert_eq!(MessageBeep(u32::MAX), i32::from(available));
    assert_eq!(rt::guest_last_error(), if available { 1234 } else { 50 });
    assert_eq!(crate::shell32::MessageBeepStub(0), i32::from(available));
}

pub extern "win64" fn CheckDlgButton(_dlg: usize, _id: i32, _check: u32) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_check_dlg_button(_dlg, _id, _check) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    {
        let button = GetDlgItem(_dlg, _id);
        if button == 0 { return 0; }
        linux_ui::set_button_check(button, _check)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub extern "win64" fn CheckRadioButton(_dlg: usize, _first: i32, _last: i32, _check: i32) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_check_radio_button(_dlg, _first, _last, _check) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    {
        let mut windows = WINDOWS.lock().unwrap();
        for radio in windows.iter_mut().filter(|window| window.parent == Some(_dlg)
            && (_first..=_last).contains(&window.control_id) && window.class == BUTTON_CLASS)
        {
            radio.ui.check = u32::from(radio.control_id == _check);
        }
        linux_ui::invalidate(&mut windows, _dlg);
        return 1;
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    1
}

pub extern "win64" fn IsDlgButtonChecked(_dlg: usize, _id: i32) -> u32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_is_dlg_button_checked(_dlg, _id) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(target_os = "linux")]
    {
        let button = GetDlgItem(_dlg, _id);
        WINDOWS.lock().unwrap().iter().find(|entry| entry.hwnd == button)
            .map_or(0, |entry| entry.ui.check)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

#[allow(clippy::too_many_arguments)]
pub extern "win64" fn SetWinEventHook(
    first: u32, last: u32, module: usize, callback: usize, process: u32, thread: u32, flags: u32,
) -> usize {
    #[cfg(windows)]
    {
        let result = unsafe { host_set_win_event_hook(first, last, module, callback, process, thread, flags) };
        let error = (result == 0).then(|| unsafe { host_last_error() });
        refresh_guest_tls_after_host_call();
        if let Some(error) = error {
            rt::set_guest_last_error(error);
        }
        result
    }
    #[cfg(target_os = "linux")]
    return linux_win_events::register(first, last, module, callback, process, thread, flags);
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

pub extern "win64" fn UnhookWinEvent(hook: usize) -> i32 {
    #[cfg(windows)]
    {
        let result = unsafe { host_unhook_win_event(hook) };
        let error = (result == 0).then(|| unsafe { host_last_error() });
        refresh_guest_tls_after_host_call();
        if let Some(error) = error {
            rt::set_guest_last_error(error);
        }
        result
    }
    #[cfg(target_os = "linux")]
    return linux_win_events::unregister(hook);
    #[cfg(not(any(windows, target_os = "linux")))]
    0
}

pub extern "win64" fn NotifyWinEvent(event: u32, hwnd: usize, object: i32, child: i32) {
    #[cfg(windows)]
    {
        unsafe { host_notify_win_event(event, hwnd, object, child) };
        refresh_guest_tls_after_host_call();
    }
    #[cfg(target_os = "linux")]
    linux_win_events::notify_explicit(event, hwnd, object, child);
}

pub extern "win64" fn SetMapMode(_hdc: usize, _mode: i32) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_set_map_mode(_hdc, _mode) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(not(windows))]
    1
}

pub unsafe extern "win64" fn SetViewportExtEx(
    _hdc: usize,
    _x: i32,
    _y: i32,
    _size: *mut i32,
) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_set_viewport_ext_ex(_hdc, _x, _y, _size) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(not(windows))]
    1
}

pub unsafe extern "win64" fn SetWindowExtEx(_hdc: usize, _x: i32, _y: i32, _size: *mut i32) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_set_window_ext_ex(_hdc, _x, _y, _size) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(not(windows))]
    1
}

pub unsafe extern "win64" fn LPtoDP(_hdc: usize, _points: *mut i32, _count: i32) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_lp_to_dp(_hdc, _points, _count) };
        refresh_guest_tls_after_host_call();
        return res;
    }
    #[cfg(not(windows))]
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetTextFaceA(hdc: usize, count: i32, output: *mut u8) -> i32 {
    let Some(face) = linux_gdi::selected_font_name(hdc) else { return 0 };
    let name: Vec<_> = face.chars().map(|character| u8::try_from(character).unwrap_or(b'?')).collect();
    if output.is_null() {
        return name.len() as i32 + 1;
    }
    if count <= 0 {
        return 0;
    }
    let copied = name.len().min(count as usize - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(name.as_ptr(), output, copied);
        output.add(copied).write(0);
    }
    copied as i32
}

pub unsafe extern "win64" fn GetTextFaceW(_hdc: usize, count: i32, name: *mut u16) -> i32 {
    #[cfg(windows)]
    {
        let res = unsafe { host_get_text_face_w(_hdc, count, name) };
        refresh_guest_tls_after_host_call();
        if res > 0 {
            return res;
        }
    }
    let face: Vec<u16> = "Consolas".encode_utf16().chain([0]).collect();
    if !name.is_null() && count > 0 {
        let take = face.len().min(count as usize);
        unsafe { std::ptr::copy_nonoverlapping(face.as_ptr(), name, take) };
        unsafe { name.add(take.saturating_sub(1)).write(0) };
    }
    face.len() as i32
}

pub unsafe extern "win64" fn EnumFontsW(
    hdc: usize,
    face_name: *const u16,
    proc: usize,
    lparam: isize,
) -> i32 {
    if proc == 0 {
        return 0;
    }
    #[cfg(target_os = "linux")]
    {
        let _ = hdc;
        unsafe {
            enumerate_fonts(face_name.cast(), false, |entry, metric| {
                call_guest_win64(proc, entry.as_ptr() as usize, metric.as_ptr() as usize, 4, lparam as usize) as i32
            })
        }
    }
    #[cfg(windows)]
    {
        let result = unsafe { host_enum_fonts_w(hdc, face_name, proc, lparam) };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (hdc, face_name, lparam);
        0
    }
}

pub unsafe extern "win64" fn CreateDCW(
    driver: *const u16,
    device: *const u16,
    output: *const u16,
    devmode: *const u8,
) -> usize {
    #[cfg(windows)]
    {
        let dc = unsafe { host_create_dc_w(driver, device, output, devmode) };
        refresh_guest_tls_after_host_call();
        dc
    }
    #[cfg(target_os = "linux")]
    {
        let _ = output;
        let driver = unsafe { rt::wide_to_string(driver) };
        let device = unsafe { rt::wide_to_string(device) };
        let display_driver = driver.as_deref().is_some_and(|name| {
            name.eq_ignore_ascii_case("DISPLAY") || name.eq_ignore_ascii_case(PRIMARY_DISPLAY_NAME)
        });
        let display_device = device.as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case(PRIMARY_DISPLAY_NAME));
        if !display_driver && !display_device {
            let Some(defaults) = device.as_deref().or(driver.as_deref()).and_then(crate::winspool::dc_defaults) else {
                rt::set_guest_last_error(1801); // ERROR_INVALID_PRINTER_NAME
                return 0;
            };
            return match unsafe { linux_gdi::create_printer_dc(defaults, devmode) } {
                Ok(dc) => dc,
                Err(error) => { rt::set_guest_last_error(error); 0 }
            };
        }
        let (width, height) = guest_screen_size();
        linux_gdi::desktop_dc([0, 0, width, height], true)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (driver, device, output, devmode);
        0
    }
}

#[cfg(any(windows, target_os = "linux"))]
pub unsafe extern "win64" fn ResetDCW(hdc: usize, devmode: *const u8) -> usize {
    #[cfg(windows)]
    {
        let result = unsafe { host_reset_dc_w(hdc, devmode) };
        refresh_guest_tls_after_host_call();
        result
    }
    #[cfg(target_os = "linux")]
    match unsafe { linux_gdi::reset_printer_dc(hdc, devmode) } {
        Ok(()) => hdc,
        Err(error) => {
            rt::set_guest_last_error(error);
            0
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn reset_printer_dc_updates_page_metrics_without_changing_handle() {
    let mut mode = [0u8; 220];
    mode[68..70].copy_from_slice(&220u16.to_le_bytes());
    mode[72..76].copy_from_slice(&3u32.to_le_bytes());
    mode[76..78].copy_from_slice(&2u16.to_le_bytes());
    mode[78..80].copy_from_slice(&1u16.to_le_bytes()); // Letter landscape.
    let dc = unsafe { linux_gdi::create_printer_dc(Default::default(), std::ptr::null()) }.unwrap();
    assert_eq!(GetDeviceCaps(dc, 2), 2);
    assert_eq!(GetDeviceCaps(dc, 4), 210);
    assert_eq!(unsafe { ResetDCW(dc, mode.as_ptr()) }, dc);
    assert_eq!(GetDeviceCaps(dc, 8), 3300);
    assert_eq!(GetDeviceCaps(dc, 10), 2550);
    let mut bounds = [0; 4];
    assert_eq!(unsafe { GetClipBox(dc, &mut bounds) }, 2);
    assert_eq!(bounds, [0, 0, 3300, 2550]);
    mode[76] = 3;
    assert_eq!(unsafe { ResetDCW(dc, mode.as_ptr()) }, 0);
    assert_eq!(GetDeviceCaps(dc, 8), 3300);
    assert_eq!(DeleteDC(dc), 1);
    assert_eq!(unsafe { ResetDCW(dc, std::ptr::null()) }, 0);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn create_display_dc_uses_desktop_bounds_and_delete_dc_ownership() {
    let display: Vec<u16> = "dIsPlAy".encode_utf16().chain([0]).collect();
    let adapter: Vec<u16> = PRIMARY_DISPLAY_NAME.encode_utf16().chain([0]).collect();
    let null = std::ptr::null();
    let (width, height) = guest_screen_size();
    for (driver, device) in [(display.as_ptr(), null), (null, adapter.as_ptr())] {
        let dc = unsafe { CreateDCW(driver, device, null, std::ptr::null()) };
        assert_ne!(dc, 0);
        let mut bounds = [0; 4];
        assert_eq!(unsafe { GetClipBox(dc, &mut bounds) }, 2);
        assert_eq!(bounds, [0, 0, width, height]);
        assert_eq!(GetDeviceCaps(dc, 8), width);
        assert_eq!(GetDeviceCaps(dc, 10), height);
        assert_eq!(WindowFromDC(dc), 0);
        assert_eq!(ReleaseDC(0, dc), 0);
        assert_eq!(DeleteDC(dc), 1);
        assert_eq!(DeleteDC(dc), 0);
    }
    assert_eq!(unsafe { CreateDCW(null, null, null, std::ptr::null()) }, 0);
}

pub extern "win64" fn StartDocW(_hdc: usize, _docinfo: *const u8) -> i32 {
    #[cfg(target_os = "linux")]
    if linux_gdi::printer_dc_caps(_hdc, 2).is_some() {
        rt::set_guest_last_error(50); // Printer DCs currently expose page metrics.
        return -1;
    }
    1
}
pub extern "win64" fn EndDoc(_hdc: usize) -> i32 {
    1
}
pub extern "win64" fn StartPage(_hdc: usize) -> i32 {
    1
}
pub extern "win64" fn EndPage(_hdc: usize) -> i32 {
    1
}
pub extern "win64" fn AbortDoc(_hdc: usize) -> i32 {
    1
}
pub extern "win64" fn SetAbortProc(_hdc: usize, _proc: usize) -> i32 {
    1
}

pub unsafe extern "win64" fn CreateStatusWindowW(
    style: i32,
    text: *const u16,
    parent: usize,
    id: u32,
) -> usize {
    let class_wide: [u16; 19] = [
        b'm' as u16,
        b's' as u16,
        b'c' as u16,
        b't' as u16,
        b'l' as u16,
        b's' as u16,
        b'_' as u16,
        b's' as u16,
        b't' as u16,
        b'a' as u16,
        b't' as u16,
        b'u' as u16,
        b's' as u16,
        b'b' as u16,
        b'a' as u16,
        b'r' as u16,
        b'3' as u16,
        b'2' as u16,
        0,
    ];
    CreateWindowExW(
        0,
        class_wide.as_ptr(),
        text,
        style as u32,
        0,
        0,
        0,
        0,
        parent,
        id as usize,
        0,
        0,
    )
}

pub extern "win64" fn ImageList_Create(
    _cx: i32,
    _cy: i32,
    _flags: u32,
    _initial: i32,
    _grow: i32,
) -> usize {
    0x100A_0001
}

pub extern "win64" fn ImageList_Destroy(_himl: usize) -> i32 {
    1
}

pub extern "win64" fn ImageList_SetBkColor(_himl: usize, _clr: u32) -> u32 {
    0
}

pub extern "win64" fn ImageList_ReplaceIcon(_himl: usize, _i: i32, _hicon: usize) -> i32 {
    0
}

pub extern "win64" fn ImageList_Draw(
    _himl: usize,
    _i: i32,
    _hdc: usize,
    _x: i32,
    _y: i32,
    _style: u32,
) -> i32 {
    1
}

pub unsafe extern "win64" fn ImageList_GetIconSize(
    _himl: usize,
    cx: *mut i32,
    cy: *mut i32,
) -> i32 {
    if !cx.is_null() {
        cx.write(16);
    }
    if !cy.is_null() {
        cy.write(16);
    }
    1
}

/// `COMCTL32` ordinal 380 (`LoadIconMetric`).
pub unsafe extern "win64" fn ComctlLoadIconMetric(
    _hinst: usize,
    _name: *const u16,
    _lims: i32,
    phico: *mut usize,
) -> i32 {
    if !phico.is_null() {
        let icon = LoadIconW(0, 32512 as *const u16);
        phico.write(icon);
    }
    0 // S_OK
}

/// `COMCTL32` ordinal 381 (`LoadIconWithScaleDown`).
pub unsafe extern "win64" fn ComctlLoadIconWithScaleDown(
    instance: usize,
    name: *const u16,
    width: i32,
    height: i32,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let icon = unsafe { LoadImageW(instance, name, 1, width, height, 0) };
    unsafe { output.write_unaligned(icon) };
    if icon == 0 { 0x8000_4005u32 as i32 } else { 0 }
}

#[cfg(target_os = "linux")]
mod linux_task_dialog;

/// `COMCTL32` ordinal 345 (`TaskDialogIndirect`).
pub unsafe extern "win64" fn ComctlTaskDialogIndirect(
    _config: *const u8,
    button: *mut i32,
    radio: *mut i32,
    verified: *mut i32,
) -> i32 {
    #[cfg(target_os = "linux")]
    return unsafe { linux_task_dialog::show(_config, button, radio, verified) };
    #[cfg(not(target_os = "linux"))]
    {
        if !button.is_null() {
            button.write(1);
        }
        if !radio.is_null() {
            radio.write(0);
        }
        if !verified.is_null() {
            verified.write(0);
        }
        0
    }
}

/// `COMCTL32` ordinal 410 (`SetWindowSubclass`).
pub extern "win64" fn ComctlSetWindowSubclass(
    _hwnd: usize,
    _subclass_proc: usize,
    _id: usize,
    _ref_data: usize,
) -> i32 {
    #[cfg(target_os = "linux")]
    return linux_subclass::set(_hwnd, _subclass_proc, _id, _ref_data);
    #[cfg(not(target_os = "linux"))]
    1
}

/// `COMCTL32` ordinal 413 (`DefSubclassProc`).
pub extern "win64" fn ComctlDefSubclassProc(hwnd: usize, msg: u32, wp: usize, lp: isize) -> isize {
    #[cfg(target_os = "linux")]
    return linux_subclass::next_proc(hwnd, msg, wp, lp);
    #[cfg(not(target_os = "linux"))]
    DefWindowProcW(hwnd, msg, wp, lp)
}

pub unsafe extern "win64" fn GetDpiForMonitor(
    _hmonitor: usize,
    _dpi_type: u32,
    dpi_x: *mut u32,
    dpi_y: *mut u32,
) -> i32 {
    if !dpi_x.is_null() {
        dpi_x.write(96);
    }
    if !dpi_y.is_null() {
        dpi_y.write(96);
    }
    0 // S_OK
}

#[cfg(all(test, target_os = "linux"))]
mod sdl_video_tests {
    use super::*;

    #[test]
    fn primary_monitor_name_and_display_mode_agree() {
        let mut monitor = [0u32; 26];
        let monitor = monitor.as_mut_ptr().cast::<u8>();
        let mut mode = [0u32; 55];
        let mode = mode.as_mut_ptr().cast::<u8>();
        unsafe {
            monitor.cast::<u32>().write_unaligned(104);
            assert_eq!(GetMonitorInfoW(0x1004_0000, monitor), 1);
            let name = monitor.add(40).cast::<u16>();
            let units: Vec<_> = (0..PRIMARY_DISPLAY_NAME.len())
                .map(|i| name.add(i).read_unaligned())
                .collect();
            assert_eq!(String::from_utf16(&units).unwrap(), PRIMARY_DISPLAY_NAME);

            mode.add(68).cast::<u16>().write_unaligned(220);
            let name: Vec<_> = PRIMARY_DISPLAY_NAME.encode_utf16().chain([0]).collect();
            assert_eq!(EnumDisplaySettingsW(name.as_ptr(), u32::MAX, mode), 1);
            for (rect, field) in [(12, 172), (16, 176)] {
                let extent = monitor.add(rect).cast::<u32>().read_unaligned();
                assert!(extent > 0);
                assert_eq!(mode.add(field).cast::<u32>().read_unaligned(), extent);
            }
            assert_eq!(EnumDisplaySettingsW(name.as_ptr(), 1, mode), 0);
        }
    }

    #[test]
    fn guest_keyboard_and_dpi_queries_share_thread_defaults() {
        let mut layout = 0;
        assert_eq!(unsafe { GetKeyboardLayoutList(0, std::ptr::null_mut()) }, 1);
        assert_eq!(unsafe { GetKeyboardLayoutList(1, &mut layout) }, 1);
        assert_eq!(layout, GetKeyboardLayout(0));
        assert_ne!(layout, 0);
        let initial = GetThreadDpiAwarenessContext();
        assert_eq!(SetThreadDpiAwarenessContext(-4), initial);
        assert_eq!(GetThreadDpiAwarenessContext(), -4);
        assert_eq!(SetThreadDpiAwarenessContext(0), 0);
        assert_eq!(GetThreadDpiAwarenessContext(), -4);
        assert_eq!(SetThreadDpiAwarenessContext(initial), -4);
    }

    #[test]
    fn registered_class_keeps_guest_attributes_and_owns_its_strings() {
        let mut registration = [0usize; 10];
        let name: Vec<_> = "mead-video-class-test".encode_utf16().chain([0]).collect();
        let menu: Vec<_> = "test-menu".encode_utf16().chain([0]).collect();
        registration[0] = 0x50 | (0x20 << 32);
        registration[1] = 0x1400_1000;
        registration[3] = 0x1400_0000;
        registration[7] = menu.as_ptr() as usize;
        registration[8] = name.as_ptr() as usize;
        let atom = unsafe { RegisterClassExW(registration.as_ptr().cast()) };
        drop(menu);
        drop(name);
        let mut result = [0usize; 10];
        unsafe {
            assert_eq!(GetClassInfoExW(registration[3], atom as *const u16, result.as_mut_ptr().cast()), 1);
            let mut legacy = [usize::MAX; 10];
            assert_eq!(GetClassInfoW(registration[3], atom as *const u16, legacy.as_mut_ptr().cast()), 1);
            assert_eq!(legacy[0], 0x20);
            assert_eq!(legacy[1..9], result[1..9]);
            assert_eq!(legacy[9], usize::MAX);
            assert_eq!(result[0], registration[0]);
            assert_eq!(result[1], registration[1]);
            assert_eq!(rt::wide_to_string(result[7] as *const u16).as_deref(), Some("test-menu"));
            assert_eq!(rt::wide_to_string(result[8] as *const u16).as_deref(), Some("mead-video-class-test"));
        }
        CLASSES.lock().unwrap().retain(|class| class.atom != atom as u32);
    }
}


#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetClassNameW(hwnd: usize, output: *mut u16, count: i32) -> i32 {
    if output.is_null() || count <= 0 { return 0; }
    let Some(name) = window_class_name(hwnd) else {
        rt::set_guest_last_error(1400);
        return 0;
    };
    let mut length = 0;
    for unit in name.encode_utf16().take(count as usize - 1) {
        unsafe { output.add(length).write_unaligned(unit) };
        length += 1;
    }
    unsafe { output.add(length).write_unaligned(0) };
    length as i32
}

#[cfg(target_os = "linux")]
fn window_class_name(hwnd: usize) -> Option<String> {
    let atom = WINDOWS.lock().unwrap().iter()
        .find(|entry| entry.hwnd == hwnd && !entry.destroying)?.class;
    if let Some(class) = unsafe { find_class(atom as usize as *const u16) } {
        return Some(class.name);
    }
    Some(match atom {
        DIALOG_CLASS => "#32770",
        BUTTON_CLASS => "Button",
        STATIC_CLASS => "Static",
        LISTBOX_CLASS => "ListBox",
        COMBOBOX_CLASS => "ComboBox",
        PROGRESS_CLASS => "msctls_progress32",
        0x8081 => "Edit",
        0x8084 => "ScrollBar",
        0x8086 => "MDIClient",
        0x8090 => "msctls_statusbar32",
        0x8092 => "msctls_trackbar32",
        0x8093 => "msctls_updown32",
        0x8094 => "SysListView32",
        0x8095 => "SysTreeView32",
        0x8096 => "SysTabControl32",
        0x8097 => "ToolbarWindow32",
        0x8098 => "ComboBoxEx32",
        0x8099 => "ReBarWindow32",
        SYSLINK_CLASS => "SysLink",
        _ => return None,
    }.into())
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn FindWindowExW(parent: usize, after: usize, class: *const u16, title: *const u16) -> usize {
    let wanted = if class.is_null() { None } else { unsafe { find_class(class) }.map(|entry| entry.atom) };
    if !class.is_null() && wanted.is_none() {
        return 0;
    }
    let title = unsafe { rt::wide_to_string(title) };
    let windows = WINDOWS.lock().unwrap();
    let start = if after == 0 { 0 } else if let Some(position) = windows.iter().position(|window| window.hwnd == after) {
        position + 1
    } else { return 0 };
    windows[start..].iter().find(|window| {
        !window.destroying && window.parent.unwrap_or(0) == parent
            && wanted.is_none_or(|atom| window.class == atom)
            && title.as_ref().is_none_or(|title| String::from_utf16_lossy(&window.text).eq_ignore_ascii_case(title))
    }).map_or(0, |window| window.hwnd)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn FindWindowA(class: *const u8, title: *const u8) -> usize {
    let title = if title.is_null() {
        Vec::new()
    } else {
        unsafe { crate::kernel32::ms_string(title) }.encode_utf16().chain([0]).collect()
    };
    let title = if title.is_empty() { std::ptr::null() } else { title.as_ptr() };
    unsafe { crate::resources::with_ansi_resource_name(class, |wide| FindWindowW(wide, title)) }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn FindWindowW(class: *const u16, title: *const u16) -> usize {
    let class = if class.is_null() {
        None
    } else {
        let Some(class) = (unsafe { find_class(class) }) else { return 0 };
        Some(class.atom)
    };
    let title = unsafe { rt::wide_to_string(title) }.map(|title| title.to_lowercase());
    WINDOWS.lock().unwrap().iter().rev()
        .find(|entry| !entry.destroying && entry.parent.is_none() &&
            class.is_none_or(|atom| atom == entry.class) &&
            title.as_ref().is_none_or(|title| String::from_utf16_lossy(&entry.text).to_lowercase() == *title))
        .map_or(0, |entry| entry.hwnd)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SetCoalescableTimer(hwnd: usize, id: usize, interval: u32, callback: usize, _tolerance: u32) -> usize {
    SetTimer(hwnd, id, interval, callback)
}

#[cfg(target_os = "linux")]
static PROCESS_DPI_CONTEXT: std::sync::atomic::AtomicIsize =
    std::sync::atomic::AtomicIsize::new(0);

#[cfg(target_os = "linux")]
thread_local! {
    static THREAD_DPI_CONTEXT: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
    static NONCLIENT_CREATION: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(target_os = "linux")]
pub extern "win64" fn IsValidDpiAwarenessContext(context: isize) -> i32 {
    i32::from((-5..=-1).contains(&context))
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetThreadDpiAwarenessContext() -> isize {
    match THREAD_DPI_CONTEXT.get() {
        0 => match PROCESS_DPI_CONTEXT.load(std::sync::atomic::Ordering::Relaxed) {
            0 => -1,
            context => context,
        },
        context => context,
    }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SetProcessDpiAwareness(awareness: u32) -> i32 {
    use std::sync::atomic::Ordering;
    if awareness > 2 {
        return 0x8007_0057_u32 as i32; // E_INVALIDARG
    }
    match PROCESS_DPI_CONTEXT.compare_exchange(0, -1 - awareness as isize, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => 0,
        Err(_) => 0x8007_0005_u32 as i32, // E_ACCESSDENIED
    }
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SetProcessDpiAwarenessContext(context: isize) -> i32 {
    use std::sync::atomic::Ordering;
    if IsValidDpiAwarenessContext(context) == 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    if PROCESS_DPI_CONTEXT.compare_exchange(0, context, Ordering::Relaxed, Ordering::Relaxed).is_err() {
        rt::set_guest_last_error(5);
        return 0;
    }
    1
}

pub extern "win64" fn GetDpiForSystem() -> u32 { 96 }

#[cfg(target_os = "linux")]
pub extern "win64" fn GetSystemMetricsForDpi(index: i32, dpi: u32) -> i32 {
    let value = GetSystemMetrics(index);
    if matches!(index, 2..=9 | 15..=17 | 20..=21 | 28..=38 | 45..=55 | 57 | 60..=61 | 68..=71 | 83..=84 | 92) {
        ((i64::from(value) * i64::from(dpi) + 48) / 96).min(i64::from(i32::MAX)) as i32
    } else {
        value
    }
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn AdjustWindowRectExForDpi(rect: *mut u8, style: u32, menu: i32, ex_style: u32, dpi: u32) -> i32 {
    if rect.is_null() || dpi == 0 { return 0; }
    let rect = rect.cast::<[i32; 4]>();
    let original = unsafe { rect.read_unaligned() };
    let mut adjusted = [0i32; 4];
    let status = unsafe { AdjustWindowRectEx(adjusted.as_mut_ptr().cast(), style, menu, ex_style) };
    for (offset, position) in adjusted.iter_mut().zip(original) {
        let scaled = (i64::from(*offset) * i64::from(dpi) / 96) as i32;
        *offset = position.saturating_add(scaled);
    }
    unsafe { rect.write_unaligned(adjusted) };
    status
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetWindowDpiAwarenessContext(hwnd: usize) -> isize {
    WINDOWS.lock().unwrap().iter()
        .find(|entry| entry.hwnd == hwnd && !entry.destroying)
        .map_or(0, |entry| entry.dpi_context)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn EnableNonClientDpiScaling(hwnd: usize) -> i32 {
    let mut windows = WINDOWS.lock().unwrap();
    let Some(entry) = windows.iter_mut().find(|entry| entry.hwnd == hwnd && !entry.destroying) else {
        rt::set_guest_last_error(1400);
        return 0;
    };
    if NONCLIENT_CREATION.get() != hwnd || entry.parent.is_some() || !matches!(entry.dpi_context, -3 | -4) {
        rt::set_guest_last_error(87);
        return 0;
    }
    entry.ui.nonclient_dpi = Some(GetDpiForWindow(hwnd));
    1
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn nonclient_dpi_scaling_requires_monitor_aware_creation() {
    let class: Vec<u16> = "STATIC".encode_utf16().chain([0]).collect();
    let original = SetThreadDpiAwarenessContext(-3);
    let window = unsafe {
        CreateWindowExW(0, class.as_ptr(), std::ptr::null(), 0, 0, 0, 16, 16, 0, 0, 0, 0)
    };
    SetThreadDpiAwarenessContext(original);
    assert_ne!(window, 0);
    assert_eq!(GetWindowDpiAwarenessContext(window), -3);
    assert_eq!(EnableNonClientDpiScaling(window), 0);
    let previous = NONCLIENT_CREATION.replace(window);
    assert_eq!(EnableNonClientDpiScaling(window), 1);
    NONCLIENT_CREATION.set(previous);
    assert_eq!(DestroyWindow(window), 1);
}

#[cfg(target_os = "linux")]
pub extern "win64" fn AreDpiAwarenessContextsEqual(first: isize, second: isize) -> i32 {
    i32::from(first == second)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetScaleFactorForMonitor(monitor: usize, output: *mut u32) -> i32 {
    if monitor != 0x1004_0000 || output.is_null() { return 0x8007_0057u32 as i32; }
    unsafe { output.write_unaligned(100) };
    0
}


#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn MapWindowPoints(from: usize, to: usize, points: *mut [i32; 2], count: u32) -> i32 {
    let windows = WINDOWS.lock().unwrap();
    let (Some([fx, fy]), Some([tx, ty])) =
        (client_screen_origin(&windows, from), client_screen_origin(&windows, to))
    else {
        rt::set_guest_last_error(1400);
        return 0;
    };
    if points.is_null() && count != 0 {
        rt::set_guest_last_error(87);
        return 0;
    }
    let dx = fx.saturating_sub(tx);
    let dy = fy.saturating_sub(ty);
    for index in 0..count as usize {
        let point = unsafe { points.add(index) };
        let [x,y] = unsafe { point.read_unaligned() };
        unsafe { point.write_unaligned([x.saturating_add(dx), y.saturating_add(dy)]) };
    }
    pack_mouse_lparam(dx,dy) as i32
}

#[cfg(target_os = "linux")]
pub extern "win64" fn SetWindowRgn(hwnd: usize, region: usize, redraw: i32) -> i32 {
    let mut windows = WINDOWS.lock().unwrap();
    let Some(window) = windows.iter_mut().find(|window| window.hwnd == hwnd) else {
        rt::set_guest_last_error(1400);
        return 0;
    };
    if window.parent.is_some() && region != 0 {
        rt::set_guest_last_error(50);
        return 0;
    }
    let result = linux_gdi::with_window_region(region, |shape| {
        if !mead_host::linux_x11::set_guest_window_shape(hwnd, shape) {
            return false;
        }
        window.ui.shape = shape;
        true
    });
    if let Err(error) = result {
        rt::set_guest_last_error(error);
        return 0;
    }
    if redraw != 0 {
        linux_ui::invalidate(&mut windows, hwnd);
    }
    1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetWindowRgn(hwnd: usize, region: usize) -> i32 {
    let windows = WINDOWS.lock().unwrap();
    let Some(shape) = windows.iter().find(|window| window.hwnd == hwnd)
        .and_then(|window| window.ui.shape)
    else {
        return 0;
    };
    linux_gdi::copy_window_region(region, shape)
}

#[cfg(target_os = "linux")]
pub(crate) mod linux_layered;
#[cfg(target_os = "linux")]
pub(crate) mod linux_hotkeys;
#[cfg(target_os = "linux")]
pub(crate) mod linux_pointer;
#[cfg(target_os = "linux")]
pub(crate) mod linux_input_groups;
#[cfg(target_os = "linux")]
pub(crate) mod linux_theme;
#[cfg(target_os = "linux")]
pub(crate) mod linux_device_notifications;

#[cfg(target_os = "linux")]
const WS_EX_LAYERED: isize = 0x0008_0000;

#[cfg(target_os = "linux")]
pub extern "win64" fn SetLayeredWindowAttributes(
    hwnd: usize, color_key: u32, alpha: u8, flags: u32,
) -> i32 {
    let mut windows = WINDOWS.lock().unwrap();
    let Some(window) = windows.iter_mut().find(|window| window.hwnd == hwnd) else {
        rt::set_guest_last_error(1400);
        return 0;
    };
    if window.window_longs.get(&-20).copied().unwrap_or(0) & WS_EX_LAYERED == 0
        || flags == 0 || flags & !3 != 0
    {
        rt::set_guest_last_error(87);
        return 0;
    }
    if window.style & WS_CHILD != 0 {
        rt::set_guest_last_error(50);
        return 0;
    }
    let attributes = linux_layered::Attributes { color_key, alpha, flags };
    window.ui.layered_attributes = Some(attributes);
    window.ui.layered_image = None;
    window.ui.dirty = true;
    mead_host::linux_x11::set_guest_window_shape(hwnd, window.ui.shape);
    mead_host::linux_x11::set_guest_window_opacity(hwnd, attributes.opacity());
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetLayeredWindowAttributes(
    hwnd: usize, color_key: *mut u32, alpha: *mut u8, flags: *mut u32,
) -> i32 {
    let windows = WINDOWS.lock().unwrap();
    let Some(window) = windows.iter().find(|window| window.hwnd == hwnd) else {
        rt::set_guest_last_error(1400);
        return 0;
    };
    let Some(attributes) = window.ui.layered_attributes else {
        rt::set_guest_last_error(87);
        return 0;
    };
    unsafe {
        if !color_key.is_null() { color_key.write_unaligned(attributes.color_key); }
        if !alpha.is_null() { alpha.write(attributes.alpha); }
        if !flags.is_null() { flags.write_unaligned(attributes.flags); }
    }
    1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn IsThemeActive() -> i32 {
    // Guest controls use Mead's built-in drawing without a loaded visual style.
    0
}

#[cfg(target_os = "linux")]
const NO_THEME_PROPERTY: u32 = 0x8007_0490; // E_PROP_ID_UNSUPPORTED

#[cfg(target_os = "linux")]
pub extern "win64" fn OpenThemeData(_window: usize, class_list: *const u16) -> usize {
    let Some(class_list) = (unsafe { rt::wide_to_string(class_list) }) else {
        rt::set_guest_last_error(0x8000_4003);
        return 0;
    };
    if let Some(theme) = linux_theme::open(&class_list) {
        return theme;
    }
    rt::set_guest_last_error(NO_THEME_PROPERTY);
    0
}

#[cfg(target_os = "linux")]
pub extern "win64" fn CloseThemeData(theme: usize) -> i32 {
    linux_theme::close(theme)
}

#[cfg(target_os = "linux")]
pub extern "win64" fn GetCurrentThemeName(
    _file: *mut u16, _file_capacity: i32, _color: *mut u16, _color_capacity: i32,
    _size: *mut u16, _size_capacity: i32,
) -> i32 {
    NO_THEME_PROPERTY as i32
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn GetThemeSysFont(_theme: usize, id: i32, output: *mut u8) -> i32 {
    if output.is_null() {
        return 0x8000_4003u32 as i32; // E_POINTER
    }
    let result = if id == 806 {
        unsafe { SystemParametersInfoW(0x001f, 92, output, 0) }
    } else {
        let offset = match id {
            801 => 24,  // Caption
            802 => 124, // Small caption
            803 => 224, // Menu
            804 => 316, // Status
            805 => 408, // Message
            _ => return 0x8003_0057u32 as i32, // STG_E_INVALIDPARAMETER
        };
        let mut metrics = [0u8; 504];
        metrics[..4].copy_from_slice(&504u32.to_le_bytes());
        let result = unsafe { SystemParametersInfoW(0x0029, 504, metrics.as_mut_ptr(), 0) };
        if result != 0 {
            unsafe { output.copy_from_nonoverlapping(metrics.as_ptr().add(offset), 92) };
        }
        result
    };
    if result != 0 { 0 } else { (0x8007_0000 | (rt::guest_last_error() & 0xffff)) as i32 }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn theme_system_font_uses_nonclient_metrics_without_a_theme() {
    let mut icon_font = [0u8; 92];
    let mut themed_icon = [0u8; 92];
    unsafe {
        assert_eq!(SystemParametersInfoW(0x001f, 92, icon_font.as_mut_ptr(), 0), 1);
        assert_eq!(GetThemeSysFont(0, 806, themed_icon.as_mut_ptr()), 0);
        assert_eq!(themed_icon, icon_font);
        assert_eq!(GetThemeSysFont(0, 803, themed_icon.as_mut_ptr()), 0);
    }
    assert_eq!(OpenThemeData(0, [65, 0].as_ptr()), 0);
    assert_eq!(rt::guest_last_error(), NO_THEME_PROPERTY);
}

#[cfg(target_os = "linux")]
fn set_touch_registration(hwnd: usize, flags: Option<u32>) -> i32 {
    if flags.is_some_and(|value| value & !3 != 0) {
        rt::set_guest_last_error(87);
        return 0;
    }
    let thread = crate::kernel32::GetCurrentThreadId();
    let mut windows = WINDOWS.lock().unwrap();
    let Some(window) = windows.iter_mut().find(|window| window.hwnd == hwnd && !window.destroying) else {
        rt::set_guest_last_error(1400);
        return 0;
    };
    if window.owner_thread != thread {
        rt::set_guest_last_error(5);
        return 0;
    }
    window.ui.touch_registration = flags;
    1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn RegisterTouchWindow(window: usize, flags: u32) -> i32 {
    set_touch_registration(window, Some(flags))
}

#[cfg(target_os = "linux")]
pub extern "win64" fn UnregisterTouchWindow(window: usize) -> i32 {
    set_touch_registration(window, None)
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn IsTouchWindow(hwnd: usize, flags: *mut u32) -> i32 {
    let window = WINDOWS.lock().unwrap().iter()
        .find(|window| window.hwnd == hwnd && !window.destroying)
        .map(|window| (window.owner_thread, window.ui.touch_registration));
    let Some((owner, registration)) = window else {
        rt::set_guest_last_error(1400);
        return 0;
    };
    if !linux_desktop::window_owner_is_on_current_desktop(owner) {
        rt::set_guest_last_error(5);
        return 0;
    }
    let Some(value) = registration else { return 0 };
    if !flags.is_null() {
        unsafe { flags.write_unaligned(value) };
    }
    1
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn touch_registration_updates_flags_and_checks_window_ownership() {
    let class: Vec<u16> = "STATIC".encode_utf16().chain([0]).collect();
    let window = unsafe {
        CreateWindowExW(0, class.as_ptr(), std::ptr::null(), 0, 0, 0, 16, 16, 0, 0, 0, 0)
    };
    assert_ne!(window, 0);
    let mut flags = 0;
    assert_eq!(unsafe { IsTouchWindow(window, &mut flags) }, 0);
    assert_eq!(RegisterTouchWindow(window, 0), 1);
    assert_eq!(RegisterTouchWindow(window, 3), 1);
    assert_eq!(unsafe { IsTouchWindow(window, &mut flags) }, 1);
    assert_eq!(flags, 3);
    assert_eq!(RegisterTouchWindow(window, 4), 0);
    assert_eq!(rt::guest_last_error(), 87);
    std::thread::spawn(move || {
        assert_eq!(unsafe { IsTouchWindow(window, std::ptr::null_mut()) }, 1);
        assert_eq!(UnregisterTouchWindow(window), 0);
        assert_eq!(rt::guest_last_error(), 5);
    }).join().unwrap();
    assert_eq!(UnregisterTouchWindow(window), 1);
    assert_eq!(unsafe { IsTouchWindow(window, &mut flags) }, 0);
    assert_eq!(DestroyWindow(window), 1);
    assert_eq!(RegisterTouchWindow(window, 0), 0);
    assert_eq!(rt::guest_last_error(), 1400);
}

#[cfg(target_os = "linux")]
pub extern "win64" fn ChangeWindowMessageFilter(_message: u32, action: u32) -> i32 {
    if !matches!(action, 1 | 2) {
        rt::set_guest_last_error(87);
        return 0;
    }
    // As with the per-window API, there is no integrity boundary between guest windows.
    1
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn ChangeWindowMessageFilterEx(window: usize, _message: u32, action: u32, change: *mut u32) -> i32 {
    if IsWindow(window) == 0 {
        rt::set_guest_last_error(1400);
        return 0;
    }
    if action > 2 || (!change.is_null() && unsafe { change.read_unaligned() } != 8) {
        rt::set_guest_last_error(87);
        return 0;
    }
    // Mead's guest windows share one integrity level.
    if !change.is_null() { unsafe { change.add(1).write_unaligned(0) }; }
    1
}

#[cfg(target_os = "linux")]
static WINDOW_UPDATE_LOCK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(target_os = "linux")]
pub extern "win64" fn LockWindowUpdate(window: usize) -> i32 {
    use std::sync::atomic::Ordering;
    if window == 0 {
        let previous = WINDOW_UPDATE_LOCK.swap(0, Ordering::Relaxed);
        if previous != 0 {
            linux_ui::invalidate(&mut WINDOWS.lock().unwrap(), previous);
        }
        return 1;
    }
    if IsWindow(window) == 0 { return 0; }
    i32::from(WINDOW_UPDATE_LOCK.compare_exchange(0, window, Ordering::Relaxed, Ordering::Relaxed).is_ok())
}

#[cfg(target_os = "linux")]
pub extern "win64" fn AddClipboardFormatListener(window: usize) -> i32 {
    #[cfg(target_os = "linux")]
    if crate::kernel32::linux_jobs::restricts_ui(crate::kernel32::linux_jobs::UI_READ_CLIPBOARD) {
        return 0;
    }
    let mut windows = WINDOWS.lock().unwrap();
    let Some(entry) = windows.iter_mut().find(|entry| entry.hwnd == window && !entry.destroying) else {
        rt::set_guest_last_error(1400);
        return 0;
    };
    entry.ui.clipboard_listener = true;
    1
}

#[cfg(target_os = "linux")]
pub extern "win64" fn RemoveClipboardFormatListener(window: usize) -> i32 {
    let mut windows = WINDOWS.lock().unwrap();
    windows.iter_mut().find(|entry| entry.hwnd == window)
        .map_or(0, |entry| i32::from(std::mem::take(&mut entry.ui.clipboard_listener)))
}

#[cfg(target_os = "linux")]
thread_local! {
    static CLIPBOARD_OPEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CLIPBOARD_CHANGED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn DwmGetColorizationColor(color: *mut u32, opaque: *mut i32) -> i32 {
    if color.is_null() || opaque.is_null() { return 0x8007_0057u32 as i32; }
    let [red, green, blue, _] = GetSysColor(13).to_le_bytes();
    unsafe {
        color.write_unaligned(u32::from_be_bytes([255, red, green, blue]));
        opaque.write_unaligned(1);
    }
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SetWindowTheme(window: usize, app: *const u16, ids: *const u16) -> i32 {
    let mut windows = WINDOWS.lock().unwrap();
    let Some(entry) = windows.iter_mut().find(|entry| entry.hwnd == window && !entry.destroying) else {
        return 0x8007_0578u32 as i32;
    };
    entry.ui.theme = (unsafe { rt::wide_to_string(app) }, unsafe { rt::wide_to_string(ids) });
    linux_ui::invalidate(&mut windows, window);
    0
}

#[cfg(target_os = "linux")]
pub unsafe extern "win64" fn SetWindowThemeAttribute(
    window: usize, attribute: u32, options: *const [u32; 2], size: u32,
) -> i32 {
    if attribute != 1 || options.is_null() || size != 8 {
        return 0x8007_0057u32 as i32;
    }
    let [flags, mask] = unsafe { options.read_unaligned() };
    if mask & !0x0f != 0 {
        return 0x8007_0057u32 as i32;
    }
    if mask & 0x0e != 0 {
        return 0x8007_0032u32 as i32; // Window-manager icon and menu policies are independent.
    }
    let mut windows = WINDOWS.lock().unwrap();
    let Some(entry) = windows.iter_mut().find(|entry| entry.hwnd == window && !entry.destroying) else {
        return 0x8007_0578u32 as i32;
    };
    if mask & 1 != 0 {
        entry.ui.suppress_caption = flags & 1 != 0;
        if let Some(xid) = mead_host::linux_x11::window_xid(window) {
            let title = if entry.ui.suppress_caption { String::new() } else { String::from_utf16_lossy(&entry.text) };
            mead_host::linux_x11::set_title(mead_host::linux_x11::HostWindow { xid }, &title);
        }
    }
    0
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn nonclient_theme_caption_mask_preserves_guest_title() {
    let class: Vec<u16> = "STATIC".encode_utf16().chain([0]).collect();
    let title: Vec<u16> = "Original".encode_utf16().chain([0]).collect();
    let window = unsafe {
        CreateWindowExW(0, class.as_ptr(), title.as_ptr(), 0, 0, 0, 16, 16, 0, 0, 0, 0)
    };
    assert_ne!(window, 0);
    let suppressed = || {
        WINDOWS.lock().unwrap().iter().find(|entry| entry.hwnd == window).unwrap().ui.suppress_caption
    };
    assert_eq!(unsafe { SetWindowThemeAttribute(window, 1, &[1, 1], 8) }, 0);
    assert!(suppressed());
    let mut stored = [0u16; 16];
    assert_eq!(unsafe { GetWindowTextW(window, stored.as_mut_ptr(), 16) }, 8);
    assert_eq!(&stored[..title.len()], title.as_slice());
    assert_eq!(unsafe { SetWindowThemeAttribute(window, 1, &[0, 0], 8) }, 0);
    assert!(suppressed());
    assert_eq!(unsafe { SetWindowThemeAttribute(window, 1, &[0, 1], 8) }, 0);
    assert!(!suppressed());
    assert_eq!(DestroyWindow(window), 1);
}

#[cfg(target_os = "linux")]
pub extern "win64" fn EnableThemeDialogTexture(window: usize, flags: u32) -> i32 {
    if flags & !15 != 0 { return 0x8007_0057u32 as i32; }
    let mut windows = WINDOWS.lock().unwrap();
    let Some(entry) = windows.iter_mut().find(|entry| entry.hwnd == window && !entry.destroying) else {
        return 0x8007_0578u32 as i32;
    };
    entry.ui.theme_texture = flags;
    linux_ui::invalidate(&mut windows, window);
    0
}

#[cfg(target_os = "linux")]
pub(crate) mod linux_cursor;
#[cfg(target_os = "linux")]
pub use linux_cursor::{CreateCursor, DestroyCursor};

#[cfg(any(target_os = "linux", windows))]
pub mod imm;

#[cfg(target_os = "linux")]
pub fn decode_png_pixels(bytes: &[u8]) -> Option<(usize, usize, Vec<u32>)> {
    let image = linux_imagelist::decode_png(bytes)?;
    Some((image.width, image.height, image.pixels))
}

#[cfg(target_os = "linux")]
pub(crate) mod linux_desktop;
#[cfg(target_os = "linux")]
pub use linux_desktop::chromium_has_software_graphics;
#[cfg(target_os = "linux")]
pub use linux_desktop::{
    CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW,
    GetProcessWindowStation, GetThreadDesktop, GetUserObjectInformationW,
    SetProcessWindowStation, SetThreadDesktop,
};


#[cfg(all(test, target_os = "linux"))]
#[test]
fn x11_side_buttons_deliver_distinct_win32_identifiers() {
    let class: Vec<_> = "STATIC".encode_utf16().chain([0]).collect();
    let hwnd = unsafe {
        CreateWindowExW(0, class.as_ptr(), std::ptr::null(), 0, 0, 0, 60, 40, 0, 0, 0, 0)
    };
    assert_ne!(hwnd, 0);
    assert!(post_host_extra_button(hwnd, [4, 8], 0, 8, Some(10)));
    assert!(post_host_extra_button(hwnd, [4, 8], 0, 9, Some(11)));
    assert!(post_host_extra_button(hwnd, [4, 8], 0, 8, None));
    assert!(post_host_extra_button(hwnd, [4, 8], 0, 9, None));
    for (id, wp) in [(0x20b, 0x10020), (0x20b, 0x20060), (0x20c, 0x10040), (0x20c, 0x20000)] {
        let message = queued_message(hwnd, id, id, true).unwrap();
        assert_eq!(message.wp, wp);
        assert_eq!(message.lp, pack_mouse_lparam(4, 8));
    }
    assert_eq!(DestroyWindow(hwnd), 1);
}


#[cfg(all(test, target_os = "linux"))]
#[test]
fn x11_wheel_messages_preserve_delta_and_screen_coordinates() {
    let class: Vec<_> = "STATIC".encode_utf16().chain([0]).collect();
    let hwnd = unsafe {
        CreateWindowExW(0, class.as_ptr(), std::ptr::null(), 0, 0, 0, 60, 40, 0, 0, 0, 0)
    };
    assert_ne!(hwnd, 0);
    for (button, id, delta) in [(4, 0x20a, 120i16), (5, 0x20a, -120), (6, 0x20e, -120), (7, 0x20e, 120)] {
        assert!(post_host_wheel(hwnd, [-4, 8], 1 | 4, button));
        let message = queued_message(hwnd, id, id, true).unwrap();
        assert_eq!(message.wp, (usize::from(delta as u16) << 16) | 0x0c);
        assert_eq!(message.lp, pack_mouse_lparam(-4, 8));
    }
    assert_eq!(DestroyWindow(hwnd), 1);
}


#[cfg(all(test, target_os = "linux"))]
#[test]
fn set_cursor_pos_is_visible_to_headless_guest() {
    if mead_host::linux_x11::display_size().is_some() {
        return;
    }
    let before = pointer_position();
    assert_eq!(SetCursorPos(73, 41), 1);
    let mut point = [0i32; 2];
    assert_eq!(unsafe { GetCursorPos(point.as_mut_ptr().cast()) }, 1);
    assert_eq!(point, [73, 41]);
    assert_eq!(SetCursorPos(-5, i32::MAX), 1);
    assert_eq!(unsafe { GetCursorPos(point.as_mut_ptr().cast()) }, 1);
    assert_eq!(point, [0, guest_screen_size().1 - 1]);
    linux_send_input::remember_pointer(before, false);
}


#[cfg(all(test, target_os = "linux"))]
#[test]
fn clip_cursor_bounds_guest_position() {
    if mead_host::linux_x11::display_size().is_some() {
        return;
    }
    let before = pointer_position();
    let bounds = [10i32, 20, 30, 40];
    let mut reported = [0i32; 4];
    assert_eq!(unsafe { ClipCursor(bounds.as_ptr().cast()) }, 1);
    assert_eq!(unsafe { GetClipCursor(reported.as_mut_ptr().cast()) }, 1);
    assert_eq!(reported, bounds);
    assert_eq!(SetCursorPos(100, -20), 1);
    assert_eq!(linux_send_input::cursor_position(), [29, 20]);
    assert_eq!(unsafe { ClipCursor(std::ptr::null()) }, 1);
    assert_eq!(SetCursorPos(100, 100), 1);
    assert_eq!(linux_send_input::cursor_position(), [100, 100]);
    linux_send_input::remember_pointer(before, false);
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn show_cursor_balances_visibility_without_replacing_selection() {
    let mut info = [0u8; 24];
    info[..4].copy_from_slice(&24u32.to_le_bytes());
    let previous = SetCursor(0x12345);
    assert_eq!(ShowCursor(0), -1);
    assert_eq!(ShowCursor(0), -2);
    assert_eq!(ShowCursor(1), -1);
    assert_eq!(unsafe { GetCursorInfo(info.as_mut_ptr()) }, 1);
    assert_eq!(u32::from_le_bytes(info[4..8].try_into().unwrap()), 0);
    assert_eq!(GetCursor(), 0x12345);
    assert_eq!(ShowCursor(1), 0);
    assert_eq!(unsafe { GetCursorInfo(info.as_mut_ptr()) }, 1);
    assert_eq!(u32::from_le_bytes(info[4..8].try_into().unwrap()), 1);
    SetCursor(previous);
}
