#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <wchar.h>

enum ControlId {
    IDC_CMD_EDIT = 1001,
    IDC_BTN_REFRESH = 1002,
    IDC_BTN_SPAWN = 1003,
    IDC_FILE_LIST = 1004
};

static HANDLE g_stdout = NULL;
static HINSTANCE g_hinst = NULL;
static HFONT g_ui_font = NULL;
static HWND g_cmd_edit = NULL;
static HWND g_file_list = NULL;

static wchar_t g_cwd[MAX_PATH] = L"(unknown)";
static wchar_t g_vol_label[64] = L"(unknown)";
static wchar_t g_fs_name[64] = L"(unknown)";
static DWORD g_vol_serial = 0;
static DWORD g_file_count = 0;
static DWORD g_dir_count = 0;
static DWORD g_spawn_count = 0;
static DWORD g_last_pid = 0;
static DWORD g_last_exit_code = 0;
static wchar_t g_last_spawn_status[256] = L"Ready (click Launch Child Process)";
static wchar_t g_env_readback[128] = L"(unset)";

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

static void RefreshWindowTitle(HWND hwnd) {
    wchar_t title[256];
    _snwprintf_s(
        title,
        _countof(title),
        _TRUNCATE,
        L"mead Rung 8 Directory Explorer & CreateProcessW - %lu Files, %lu Dirs | Spawns: %lu (Last Exit: %lu)",
        (unsigned long)g_file_count,
        (unsigned long)g_dir_count,
        (unsigned long)g_spawn_count,
        (unsigned long)g_last_exit_code
    );
    SetWindowTextW(hwnd, title);
}

static void RefreshDirectoryListing(HWND hwnd) {
    DWORD cwd_len = GetCurrentDirectoryW(_countof(g_cwd), g_cwd);
    if (cwd_len == 0) {
        _snwprintf_s(g_cwd, _countof(g_cwd), _TRUNCATE, L".");
    }

    DWORD max_comp = 0;
    DWORD fs_flags = 0;
    GetVolumeInformationW(
        L"C:\\",
        g_vol_label,
        _countof(g_vol_label),
        &g_vol_serial,
        &max_comp,
        &fs_flags,
        g_fs_name,
        _countof(g_fs_name)
    );

    if (g_file_list) {
        SendMessageW(g_file_list, LB_RESETCONTENT, 0, 0);
    }

    g_file_count = 0;
    g_dir_count = 0;

    wchar_t pattern[MAX_PATH];
    _snwprintf_s(pattern, _countof(pattern), _TRUNCATE, L"%s\\*", g_cwd);

    WIN32_FIND_DATAW fd = {};
    HANDLE hfind = FindFirstFileW(pattern, &fd);
    if (hfind != INVALID_HANDLE_VALUE) {
        do {
            bool is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            if (is_dir) {
                g_dir_count++;
            } else {
                g_file_count++;
            }
            if (g_file_list) {
                wchar_t item[320];
                if (is_dir) {
                    _snwprintf_s(item, _countof(item), _TRUNCATE, L"[DIR]  %s", fd.cFileName);
                } else {
                    unsigned long long sz =
                        ((unsigned long long)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
                    _snwprintf_s(
                        item,
                        _countof(item),
                        _TRUNCATE,
                        L"[FILE] %s (%llu bytes)",
                        fd.cFileName,
                        sz
                    );
                }
                SendMessageW(g_file_list, LB_ADDSTRING, 0, (LPARAM)item);
            }
        } while (FindNextFileW(hfind, &fd));
        FindClose(hfind);
    }

    wchar_t env_val[128];
    _snwprintf_s(
        env_val,
        _countof(env_val),
        _TRUNCATE,
        L"Files=%lu;Dirs=%lu;Spawns=%lu",
        (unsigned long)g_file_count,
        (unsigned long)g_dir_count,
        (unsigned long)g_spawn_count
    );
    SetEnvironmentVariableW(L"MEAD_RUNG8_STATUS", env_val);
    GetEnvironmentVariableW(L"MEAD_RUNG8_STATUS", g_env_readback, _countof(g_env_readback));

    RefreshWindowTitle(hwnd);
    InvalidateRect(hwnd, NULL, FALSE);

    wchar_t log_buf[320];
    _snwprintf_s(
        log_buf,
        _countof(log_buf),
        _TRUNCATE,
        L"[process-sample] Enumerated '%s': %lu files, %lu dirs (Vol=%s [%04X-%04X])\n",
        g_cwd,
        (unsigned long)g_file_count,
        (unsigned long)g_dir_count,
        g_vol_label,
        (unsigned int)(g_vol_serial >> 16),
        (unsigned int)(g_vol_serial & 0xFFFF)
    );
    write_log(log_buf);
}

static void LaunchChildProcess(HWND hwnd) {
    wchar_t cmd_buf[MAX_PATH] = L"testapps\\calc.exe";
    if (g_cmd_edit) {
        GetWindowTextW(g_cmd_edit, cmd_buf, _countof(cmd_buf));
    }

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};

    BOOL ok = CreateProcessW(
        NULL,
        cmd_buf,
        NULL,
        NULL,
        FALSE,
        0,
        NULL,
        NULL,
        &si,
        &pi
    );

    if (!ok) {
        DWORD err = GetLastError();
        _snwprintf_s(
            g_last_spawn_status,
            _countof(g_last_spawn_status),
            _TRUNCATE,
            L"CreateProcessW('%s') failed (GetLastError=%lu)",
            cmd_buf,
            (unsigned long)err
        );
    } else {
        WaitForSingleObject(pi.hProcess, 5000);
        DWORD exit_code = 0;
        GetExitCodeProcess(pi.hProcess, &exit_code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        g_spawn_count++;
        g_last_pid = pi.dwProcessId;
        g_last_exit_code = exit_code;

        _snwprintf_s(
            g_last_spawn_status,
            _countof(g_last_spawn_status),
            _TRUNCATE,
            L"Spawned '%s' -> PID=%lu, ExitCode=%lu (Total Spawns=%lu)",
            cmd_buf,
            (unsigned long)g_last_pid,
            (unsigned long)g_last_exit_code,
            (unsigned long)g_spawn_count
        );
    }

    RefreshDirectoryListing(hwnd);
    write_log(g_last_spawn_status);
    write_log(L"\n");
}

static void PaintDashboard(HWND hwnd, HDC screen_dc) {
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

    HBRUSH bg = CreateSolidBrush(RGB(18, 23, 31));
    FillRect(mem_dc, &rc, bg);
    DeleteObject(bg);

    RECT card = {16, 66, w - 16, 210};
    HBRUSH card_brush = CreateSolidBrush(RGB(30, 37, 48));
    FillRect(mem_dc, &card, card_brush);
    DeleteObject(card_brush);

    HPEN border_pen = CreatePen(PS_SOLID, 2, RGB(56, 139, 253));
    HGDIOBJ old_pen = SelectObject(mem_dc, border_pen);
    MoveToEx(mem_dc, card.left, card.top, NULL);
    LineTo(mem_dc, card.right, card.top);
    SelectObject(mem_dc, old_pen);
    DeleteObject(border_pen);

    LOGFONTW lf = {};
    lf.lfHeight = -19;
    lf.lfWeight = FW_BOLD;
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfQuality = CLEARTYPE_QUALITY;
    _snwprintf_s(lf.lfFaceName, _countof(lf.lfFaceName), _TRUNCATE, L"Segoe UI");
    HFONT header_font = CreateFontIndirectW(&lf);

    lf.lfHeight = -16;
    lf.lfWeight = FW_NORMAL;
    HFONT body_font = CreateFontIndirectW(&lf);

    HGDIOBJ old_font = SelectObject(mem_dc, header_font);
    SetBkMode(mem_dc, TRANSPARENT);
    SetTextColor(mem_dc, RGB(121, 192, 255));

    const wchar_t* header = L"Rung 8: FindFirstFileW / FindNextFileW + CreateProcessW + Environment";
    TextOutW(mem_dc, 28, 76, header, lstrlenW(header));

    SelectObject(mem_dc, body_font);
    SetTextColor(mem_dc, RGB(230, 237, 243));

    wchar_t line1[320];
    _snwprintf_s(
        line1,
        _countof(line1),
        _TRUNCATE,
        L"Working Dir: %s  |  Volume: %s (%s, Serial %04X-%04X)",
        g_cwd,
        g_vol_label,
        g_fs_name,
        (unsigned int)(g_vol_serial >> 16),
        (unsigned int)(g_vol_serial & 0xFFFF)
    );
    TextOutW(mem_dc, 28, 108, line1, lstrlenW(line1));

    wchar_t line2[320];
    _snwprintf_s(
        line2,
        _countof(line2),
        _TRUNCATE,
        L"Directory Entries: %lu File(s), %lu Dir(s)  |  Env MEAD_RUNG8_STATUS='%s'",
        (unsigned long)g_file_count,
        (unsigned long)g_dir_count,
        g_env_readback
    );
    TextOutW(mem_dc, 28, 136, line2, lstrlenW(line2));

    SetTextColor(mem_dc, RGB(126, 231, 135));
    TextOutW(mem_dc, 28, 168, g_last_spawn_status, lstrlenW(g_last_spawn_status));

    BitBlt(screen_dc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);

    SelectObject(mem_dc, old_font);
    DeleteObject(header_font);
    DeleteObject(body_font);
    SelectObject(mem_dc, old_bmp);
    DeleteObject(mem_bmp);
    DeleteDC(mem_dc);
}

static LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    switch (msg) {
    case WM_CREATE: {
        LOGFONTW lf = {};
        lf.lfHeight = -16;
        lf.lfWeight = FW_NORMAL;
        lf.lfCharSet = DEFAULT_CHARSET;
        _snwprintf_s(lf.lfFaceName, _countof(lf.lfFaceName), _TRUNCATE, L"Segoe UI");
        g_ui_font = CreateFontIndirectW(&lf);

        g_cmd_edit = CreateWindowExW(
            WS_EX_CLIENTEDGE,
            L"EDIT",
            L"testapps\\calc.exe",
            WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
            16, 18, 280, 32,
            hwnd,
            (HMENU)(INT_PTR)IDC_CMD_EDIT,
            g_hinst,
            NULL
        );

        HWND btn_spawn = CreateWindowExW(
            0,
            L"BUTTON",
            L"Launch Child Process (CreateProcessW)",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            308, 18, 260, 32,
            hwnd,
            (HMENU)(INT_PTR)IDC_BTN_SPAWN,
            g_hinst,
            NULL
        );

        HWND btn_refresh = CreateWindowExW(
            0,
            L"BUTTON",
            L"Refresh Directory",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            580, 18, 164, 32,
            hwnd,
            (HMENU)(INT_PTR)IDC_BTN_REFRESH,
            g_hinst,
            NULL
        );

        g_file_list = CreateWindowExW(
            WS_EX_CLIENTEDGE,
            L"LISTBOX",
            L"",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | LBS_NOTIFY,
            16, 224, 728, 230,
            hwnd,
            (HMENU)(INT_PTR)IDC_FILE_LIST,
            g_hinst,
            NULL
        );

        if (g_ui_font) {
            SendMessageW(g_cmd_edit, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
            SendMessageW(btn_spawn, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
            SendMessageW(btn_refresh, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
            SendMessageW(g_file_list, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
        }

        RefreshDirectoryListing(hwnd);
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(wparam);
        if (id == IDC_BTN_REFRESH) {
            RefreshDirectoryListing(hwnd);
            return 0;
        }
        if (id == IDC_BTN_SPAWN) {
            LaunchChildProcess(hwnd);
            return 0;
        }
        break;
    }

    case WM_ERASEBKGND:
        return 1;

    case WM_PAINT: {
        PAINTSTRUCT ps = {};
        HDC hdc = BeginPaint(hwnd, &ps);
        PaintDashboard(hwnd, hdc);
        EndPaint(hwnd, &ps);
        return 0;
    }

    case WM_DESTROY:
        if (g_ui_font) {
            DeleteObject(g_ui_font);
            g_ui_font = NULL;
        }
        write_log(L"[process-sample] WM_DESTROY -> PostQuitMessage(0)\n");
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    g_hinst = hInstance;
    write_log(L"[process-sample] starting Rung 8 Directory Explorer & CreateProcessW sample\n");

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.lpszClassName = L"MeadRung8ProcessWindowClass";

    if (!RegisterClassExW(&wc)) {
        return 1;
    }

    HWND hwnd = CreateWindowExW(
        0,
        wc.lpszClassName,
        L"mead Rung 8 Directory Explorer & CreateProcessW",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        780,
        510,
        NULL,
        NULL,
        hInstance,
        NULL
    );

    if (!hwnd) {
        return 2;
    }

    ShowWindow(hwnd, nCmdShow ? nCmdShow : SW_SHOWDEFAULT);
    UpdateWindow(hwnd);

    MSG msg = {};
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return (int)msg.wParam;
}
