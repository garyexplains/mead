#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commdlg.h>
#include <stdlib.h>
#include <wchar.h>

enum ControlId {
    IDC_PROFILE_EDIT = 1001,
    IDC_BTN_REG_SAVE = 1002,
    IDC_BTN_DELAY_EXPORT = 1003,
    IDC_BTN_REG_DELETE = 1004
};

static const wchar_t* kRegSubKey = L"Software\\Mead\\Rung7Sample";

static HANDLE g_stdout = NULL;
static HINSTANCE g_hinst = NULL;
static HFONT g_ui_font = NULL;
static HWND g_edit = NULL;

static DWORD g_reg_save_count = 0;
static DWORD g_last_disposition = 0;
static wchar_t g_reg_profile[128] = L"(uninitialized)";
static wchar_t g_reg_export_path[MAX_PATH] = L"(none)";
static LONG g_font_tm_height = 0;
static LONG g_banner_pixel_width = 0;

static void write_log(const wchar_t* msg) {
    if (!g_stdout || !msg) {
        return;
    }
    DWORD written = 0;
    int len = lstrlenW(msg);
    if (len > 0) {
        WriteConsoleW(g_stdout, msg, (DWORD)len, &written, NULL);
    }
}

static void SaveRegistryState(const wchar_t* profile_text, const wchar_t* export_path) {
    HKEY hkey = NULL;
    DWORD disp = 0;
    LONG rc = RegCreateKeyExW(
        HKEY_CURRENT_USER,
        kRegSubKey,
        0,
        NULL,
        0,
        KEY_ALL_ACCESS,
        NULL,
        &hkey,
        &disp
    );
    if (rc != ERROR_SUCCESS || !hkey) {
        write_log(L"[registry-sample] ERROR: RegCreateKeyExW failed\n");
        return;
    }
    g_last_disposition = disp;
    g_reg_save_count++;

    RegSetValueExW(
        hkey,
        L"SaveCount",
        0,
        REG_DWORD,
        (const BYTE*)&g_reg_save_count,
        sizeof(DWORD)
    );

    if (profile_text) {
        DWORD bytes = (DWORD)((lstrlenW(profile_text) + 1) * sizeof(wchar_t));
        RegSetValueExW(
            hkey,
            L"ProfileName",
            0,
            REG_SZ,
            (const BYTE*)profile_text,
            bytes
        );
    }

    if (export_path) {
        DWORD bytes = (DWORD)((lstrlenW(export_path) + 1) * sizeof(wchar_t));
        RegSetValueExW(
            hkey,
            L"LastExportPath",
            0,
            REG_SZ,
            (const BYTE*)export_path,
            bytes
        );
    }

    RegCloseKey(hkey);
}

static void ReloadRegistryState(HWND hwnd) {
    HKEY hkey = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRegSubKey, 0, KEY_READ, &hkey) != ERROR_SUCCESS) {
        return;
    }

    DWORD type = 0;
    DWORD count_val = 0;
    DWORD count_sz = sizeof(count_val);
    if (RegQueryValueExW(hkey, L"SaveCount", NULL, &type, (LPBYTE)&count_val, &count_sz) == ERROR_SUCCESS) {
        g_reg_save_count = count_val;
    }

    DWORD prof_sz = sizeof(g_reg_profile);
    if (RegQueryValueExW(hkey, L"ProfileName", NULL, &type, (LPBYTE)g_reg_profile, &prof_sz) != ERROR_SUCCESS) {
        _snwprintf_s(g_reg_profile, _countof(g_reg_profile), _TRUNCATE, L"(missing)");
    }

    RegCloseKey(hkey);

    DWORD exp_sz = sizeof(g_reg_export_path);
    if (RegGetValueW(
            HKEY_CURRENT_USER,
            kRegSubKey,
            L"LastExportPath",
            RRF_RT_REG_SZ,
            &type,
            g_reg_export_path,
            &exp_sz
        ) != ERROR_SUCCESS) {
        _snwprintf_s(g_reg_export_path, _countof(g_reg_export_path), _TRUNCATE, L"(deleted / none)");
    }

    wchar_t title[240];
    _snwprintf_s(
        title,
        _countof(title),
        _TRUNCATE,
        L"mead Rung 7 Registry + DelayLoad + BitBlt - Saves: %lu | Profile: %s | Export: %s",
        (unsigned long)g_reg_save_count,
        g_reg_profile,
        g_reg_export_path
    );
    SetWindowTextW(hwnd, title);

    wchar_t log_buf[300];
    _snwprintf_s(
        log_buf,
        _countof(log_buf),
        _TRUNCATE,
        L"[registry-sample] HKCU readback -> SaveCount=%lu, Profile='%s', Export='%s'\n",
        (unsigned long)g_reg_save_count,
        g_reg_profile,
        g_reg_export_path
    );
    write_log(log_buf);
}

static void PaintDoubleBuffered(HWND hwnd, HDC screen_dc) {
    RECT rc = {};
    GetClientRect(hwnd, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) {
        return;
    }

    HDC mem_dc = CreateCompatibleDC(screen_dc);
    HBITMAP mem_bmp = CreateCompatibleBitmap(screen_dc, w, h);
    HGDIOBJ old_bmp = SelectObject(mem_dc, mem_bmp);

    HBRUSH bg = CreateSolidBrush(RGB(22, 27, 34));
    FillRect(mem_dc, &rc, bg);
    DeleteObject(bg);

    // Draw dashboard panel starting below the top controls (y = 72)
    RECT panel = {16, 72, w - 16, h - 16};
    HBRUSH panel_brush = CreateSolidBrush(RGB(33, 38, 45));
    FillRect(mem_dc, &panel, panel_brush);
    DeleteObject(panel_brush);

    HPEN grid_pen = CreatePen(PS_SOLID, 2, RGB(47, 129, 247));
    HGDIOBJ old_pen = SelectObject(mem_dc, grid_pen);
    MoveToEx(mem_dc, panel.left, panel.top, NULL);
    LineTo(mem_dc, panel.right, panel.top);
    MoveToEx(mem_dc, panel.left, panel.top + 48, NULL);
    LineTo(mem_dc, panel.right, panel.top + 48);
    SelectObject(mem_dc, old_pen);
    DeleteObject(grid_pen);

    LOGFONTW lf = {};
    lf.lfHeight = -20;
    lf.lfWeight = FW_BOLD;
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfQuality = CLEARTYPE_QUALITY;
    _snwprintf_s(lf.lfFaceName, _countof(lf.lfFaceName), _TRUNCATE, L"Segoe UI");
    HFONT header_font = CreateFontIndirectW(&lf);

    lf.lfHeight = -17;
    lf.lfWeight = FW_NORMAL;
    HFONT row_font = CreateFontIndirectW(&lf);

    HGDIOBJ old_font = SelectObject(mem_dc, header_font);

    TEXTMETRICW tm = {};
    GetTextMetricsW(mem_dc, &tm);
    g_font_tm_height = tm.tmHeight;

    const wchar_t* banner = L"Offscreen BitBlt + CreateFontIndirectW + HKCU Registry + DelayLoad (.didat)";
    SIZE ext = {};
    GetTextExtentPoint32W(mem_dc, banner, lstrlenW(banner), &ext);
    g_banner_pixel_width = ext.cx;

    SetBkMode(mem_dc, TRANSPARENT);
    SetTextColor(mem_dc, RGB(121, 192, 255));
    TextOutW(mem_dc, 30, 84, banner, lstrlenW(banner));

    SelectObject(mem_dc, row_font);
    SetTextColor(mem_dc, RGB(230, 237, 243));

    wchar_t row1[200];
    _snwprintf_s(
        row1,
        _countof(row1),
        _TRUNCATE,
        L"Registry Key: HKCU\\%s  (Disposition=%lu, SaveCount=%lu)",
        kRegSubKey,
        (unsigned long)g_last_disposition,
        (unsigned long)g_reg_save_count
    );
    TextOutW(mem_dc, 30, 136, row1, lstrlenW(row1));

    wchar_t row2[200];
    _snwprintf_s(
        row2,
        _countof(row2),
        _TRUNCATE,
        L"Registry ProfileName (REG_SZ): %s",
        g_reg_profile
    );
    TextOutW(mem_dc, 30, 168, row2, lstrlenW(row2));

    wchar_t row3[260];
    _snwprintf_s(
        row3,
        _countof(row3),
        _TRUNCATE,
        L"Delay-Loaded COMDLG32 LastExportPath: %s",
        g_reg_export_path
    );
    TextOutW(mem_dc, 30, 200, row3, lstrlenW(row3));

    wchar_t row4[200];
    _snwprintf_s(
        row4,
        _countof(row4),
        _TRUNCATE,
        L"GDI Font Metrics: tmHeight=%ld px  |  Banner TextExtent width=%ld px",
        (long)g_font_tm_height,
        (long)g_banner_pixel_width
    );
    SetTextColor(mem_dc, RGB(126, 231, 135));
    TextOutW(mem_dc, 30, 232, row4, lstrlenW(row4));

    BitBlt(screen_dc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);

    SelectObject(mem_dc, old_font);
    DeleteObject(header_font);
    DeleteObject(row_font);
    SelectObject(mem_dc, old_bmp);
    DeleteObject(mem_bmp);
    DeleteDC(mem_dc);
}

static LRESULT CALLBACK RegistrySampleWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE: {
            LOGFONTW lf = {};
            lf.lfHeight = -16;
            lf.lfWeight = FW_SEMIBOLD;
            lf.lfQuality = CLEARTYPE_QUALITY;
            _snwprintf_s(lf.lfFaceName, _countof(lf.lfFaceName), _TRUNCATE, L"Segoe UI");
            g_ui_font = CreateFontIndirectW(&lf);

            g_edit = CreateWindowExW(
                0, L"EDIT", L"Mead Rung 7 Persistent Profile",
                WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                16, 18, 250, 34,
                hwnd, (HMENU)(INT_PTR)IDC_PROFILE_EDIT, g_hinst, NULL
            );
            if (g_edit && g_ui_font) SendMessageW(g_edit, WM_SETFONT, (WPARAM)g_ui_font, TRUE);

            struct Btn {
                const wchar_t* text;
                int id;
                int x;
                int w;
            };
            const Btn btns[] = {
                {L"Save to HKCU",        IDC_BTN_REG_SAVE,     278, 140},
                {L"DelayLoad Export...", IDC_BTN_DELAY_EXPORT, 428, 165},
                {L"Delete Export Val",   IDC_BTN_REG_DELETE,   603, 150},
            };
            for (size_t i = 0; i < _countof(btns); ++i) {
                HWND b = CreateWindowExW(
                    0, L"BUTTON", btns[i].text,
                    WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                    btns[i].x, 18, btns[i].w, 34,
                    hwnd, (HMENU)(INT_PTR)btns[i].id, g_hinst, NULL
                );
                if (b && g_ui_font) SendMessageW(b, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
            }

            SaveRegistryState(L"Mead Rung 7 Persistent Profile", L"(none)");
            ReloadRegistryState(hwnd);
            return 0;
        }

        case WM_COMMAND: {
            int id = LOWORD(wp);
            if (HIWORD(wp) != BN_CLICKED) {
                return 0;
            }
            switch (id) {
                case IDC_BTN_REG_SAVE: {
                    wchar_t buf[128] = {};
                    GetWindowTextW(g_edit, buf, _countof(buf));
                    SaveRegistryState(buf, NULL);
                    ReloadRegistryState(hwnd);
                    InvalidateRect(hwnd, NULL, FALSE);
                    break;
                }

                case IDC_BTN_DELAY_EXPORT: {
                    wchar_t path[MAX_PATH] = L"rung7-export.reg";
                    OPENFILENAMEW ofn = {};
                    ofn.lStructSize = sizeof(OPENFILENAMEW);
                    ofn.hwndOwner = hwnd;
                    ofn.lpstrFilter = L"Registry Files (*.reg)\0*.reg\0All Files (*.*)\0*.*\0";
                    ofn.lpstrFile = path;
                    ofn.nMaxFile = _countof(path);
                    ofn.lpstrTitle = L"Delay-Loaded COMDLG32 GetSaveFileNameW";
                    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
                    if (GetSaveFileNameW(&ofn)) {
                        SaveRegistryState(NULL, path);
                        ReloadRegistryState(hwnd);
                        InvalidateRect(hwnd, NULL, FALSE);
                    }
                    break;
                }

                case IDC_BTN_REG_DELETE: {
                    HKEY hkey = NULL;
                    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRegSubKey, 0, KEY_SET_VALUE, &hkey) == ERROR_SUCCESS) {
                        RegDeleteValueW(hkey, L"LastExportPath");
                        RegCloseKey(hkey);
                    }
                    write_log(L"[registry-sample] DELETE -> removed LastExportPath from HKCU\n");
                    ReloadRegistryState(hwnd);
                    InvalidateRect(hwnd, NULL, FALSE);
                    break;
                }
            }
            return 0;
        }

        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hwnd, &ps);
            PaintDoubleBuffered(hwnd, hdc);
            EndPaint(hwnd, &ps);
            return 0;
        }

        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            if (g_ui_font) DeleteObject(g_ui_font);
            write_log(L"[registry-sample] WM_DESTROY: posting WM_QUIT\n");
            PostQuitMessage(0);
            return 0;

        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE, PWSTR, int cmd_show) {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    g_hinst = hinst;
    write_log(L"[registry-sample] starting Rung 7 Registry + DelayLoad + Offscreen BitBlt sample\n");

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = RegistrySampleWndProc;
    wc.hInstance = hinst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = NULL;
    wc.lpszClassName = L"MeadWin32RegistrySampleClass";

    if (!RegisterClassExW(&wc)) {
        return 1;
    }

    HWND hwnd = CreateWindowExW(
        0,
        L"MeadWin32RegistrySampleClass",
        L"mead Rung 7 Registry + DelayLoad + BitBlt",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        140,
        120,
        790,
        340,
        NULL,
        NULL,
        hinst,
        NULL
    );
    if (!hwnd) {
        return 2;
    }

    ShowWindow(hwnd, cmd_show ? cmd_show : SW_SHOW);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    UnregisterClassW(L"MeadWin32RegistrySampleClass", hinst);
    write_log(L"[registry-sample] exited cleanly\n");
    return (int)msg.wParam;
}
