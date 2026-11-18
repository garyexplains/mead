#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <stdlib.h>
#include <wchar.h>

enum ControlId {
    IDM_FILE_OPEN = 1001,
    IDM_FILE_SAVE = 1002,
    IDM_FILE_PROGRESS = 1003,
    IDM_FILE_EXIT = 1004,

    IDC_BTN_SAVE = 2001,
    IDC_BTN_OPEN = 2002,
    IDC_BTN_PROGRESS = 2003,
    IDC_EDITOR_EDIT = 2004,
    IDC_PROGRESS_BAR = 2005,
    IDC_STATUS_BAR = 2006
};

static HANDLE g_stdout = NULL;
static HINSTANCE g_hinst = NULL;
static HFONT g_ui_font = NULL;
static HFONT g_editor_font = NULL;

static HWND g_editor = NULL;
static HWND g_progress = NULL;
static HWND g_status = NULL;

static int g_progress_val = 25;
static wchar_t g_file_status[128] = L"Ready (no file opened yet)";
static wchar_t g_current_file[MAX_PATH] = L"";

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

static void UpdateStatusBarAndTitle(HWND hwnd) {
    int char_len = g_editor ? GetWindowTextLengthW(g_editor) : 0;

    if (g_status) {
        wchar_t part1[64];
        _snwprintf_s(part1, _countof(part1), _TRUNCATE, L"Chars: %d", char_len);

        wchar_t part2[64];
        _snwprintf_s(part2, _countof(part2), _TRUNCATE, L"Progress: %d%%", g_progress_val);

        SendMessageW(g_status, SB_SETTEXTW, 0, (LPARAM)g_file_status);
        SendMessageW(g_status, SB_SETTEXTW, 1, (LPARAM)part1);
        SendMessageW(g_status, SB_SETTEXTW, 2, (LPARAM)part2);
    }

    if (g_progress) {
        SendMessageW(g_progress, PBM_SETPOS, (WPARAM)g_progress_val, 0);
    }

    wchar_t title[220];
    _snwprintf_s(
        title,
        _countof(title),
        _TRUNCATE,
        L"mead Rung 6 Common Controls & Dialogs - %s | Chars: %d | Progress: %d%%",
        g_file_status,
        char_len,
        g_progress_val
    );
    SetWindowTextW(hwnd, title);
}

static void DoSaveFile(HWND hwnd) {
    wchar_t path[MAX_PATH] = L"mead-rung6-note.txt";
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(OPENFILENAMEW);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"Text Files (*.txt)\0*.txt\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = path;
    ofn.nMaxFile = _countof(path);
    ofn.lpstrTitle = L"Save Note via GetSaveFileNameW";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    ofn.lpstrDefExt = L"txt";

    if (!GetSaveFileNameW(&ofn)) {
        DWORD dlg_err = CommDlgExtendedError();
        wchar_t err_buf[128];
        _snwprintf_s(err_buf, _countof(err_buf), _TRUNCATE, L"Save canceled (err=%lu)", (unsigned long)dlg_err);
        _snwprintf_s(g_file_status, _countof(g_file_status), _TRUNCATE, L"%s", err_buf);
        UpdateStatusBarAndTitle(hwnd);
        return;
    }

    wchar_t wide_buf[2048] = {};
    GetWindowTextW(g_editor, wide_buf, _countof(wide_buf));

    char utf8_buf[4096] = {};
    int utf8_len = WideCharToMultiByte(
        CP_UTF8, 0, wide_buf, lstrlenW(wide_buf),
        utf8_buf, (int)sizeof(utf8_buf), NULL, NULL
    );

    HANDLE hfile = CreateFileW(
        path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL
    );
    if (hfile != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(hfile, utf8_buf, (DWORD)(utf8_len > 0 ? utf8_len : 0), &written, NULL);
        CloseHandle(hfile);

        _snwprintf_s(g_current_file, _countof(g_current_file), _TRUNCATE, L"%s", path);
        _snwprintf_s(
            g_file_status,
            _countof(g_file_status),
            _TRUNCATE,
            L"Saved %lu bytes",
            (unsigned long)written
        );
        g_progress_val = 75;

        wchar_t log_buf[320];
        _snwprintf_s(
            log_buf,
            _countof(log_buf),
            _TRUNCATE,
            L"[comctl-sample] SAVE -> %s (%lu bytes)\n",
            path,
            (unsigned long)written
        );
        write_log(log_buf);
    } else {
        _snwprintf_s(g_file_status, _countof(g_file_status), _TRUNCATE, L"CreateFileW(save) failed");
    }
    UpdateStatusBarAndTitle(hwnd);
}

static void DoOpenFile(HWND hwnd) {
    wchar_t path[MAX_PATH] = L"";
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(OPENFILENAMEW);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"Text Files (*.txt)\0*.txt\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = path;
    ofn.nMaxFile = _countof(path);
    ofn.lpstrTitle = L"Open Note via GetOpenFileNameW";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;

    if (!GetOpenFileNameW(&ofn)) {
        _snwprintf_s(g_file_status, _countof(g_file_status), _TRUNCATE, L"Open canceled");
        UpdateStatusBarAndTitle(hwnd);
        return;
    }

    HANDLE hfile = CreateFileW(
        path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL
    );
    if (hfile != INVALID_HANDLE_VALUE) {
        char utf8_buf[4096] = {};
        DWORD read_bytes = 0;
        ReadFile(hfile, utf8_buf, (DWORD)(sizeof(utf8_buf) - 1), &read_bytes, NULL);
        CloseHandle(hfile);
        utf8_buf[read_bytes] = 0;

        wchar_t wide_buf[2048] = {};
        MultiByteToWideChar(CP_UTF8, 0, utf8_buf, -1, wide_buf, _countof(wide_buf));
        SetWindowTextW(g_editor, wide_buf);

        _snwprintf_s(g_current_file, _countof(g_current_file), _TRUNCATE, L"%s", path);
        _snwprintf_s(
            g_file_status,
            _countof(g_file_status),
            _TRUNCATE,
            L"Loaded %lu bytes",
            (unsigned long)read_bytes
        );
        g_progress_val = 100;

        wchar_t log_buf[320];
        _snwprintf_s(
            log_buf,
            _countof(log_buf),
            _TRUNCATE,
            L"[comctl-sample] OPEN -> %s (%lu bytes)\n",
            path,
            (unsigned long)read_bytes
        );
        write_log(log_buf);
    } else {
        _snwprintf_s(g_file_status, _countof(g_file_status), _TRUNCATE, L"CreateFileW(open) failed");
    }
    UpdateStatusBarAndTitle(hwnd);
}

static void LayoutChildren(HWND hwnd) {
    RECT rc = {};
    GetClientRect(hwnd, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;

    if (g_status) {
        SendMessageW(g_status, WM_SIZE, 0, 0);
        int parts[3] = {w - 280, w - 140, -1};
        if (parts[0] < 160) parts[0] = 160;
        if (parts[1] < 280) parts[1] = 280;
        SendMessageW(g_status, SB_SETPARTS, 3, (LPARAM)parts);
    }

    int status_h = 24;
    int progress_h = 22;
    int top_bar_h = 56;
    int editor_h = h - top_bar_h - progress_h - status_h - 24;
    if (editor_h < 60) editor_h = 60;

    if (g_editor) {
        MoveWindow(g_editor, 16, top_bar_h, w - 32, editor_h, TRUE);
    }
    if (g_progress) {
        MoveWindow(g_progress, 16, top_bar_h + editor_h + 8, w - 32, progress_h, TRUE);
    }
}

static void CreateUi(HWND hwnd) {
    HMENU menubar = CreateMenu();
    HMENU file_menu = CreatePopupMenu();
    AppendMenuW(file_menu, MF_STRING, IDM_FILE_OPEN, L"&Open...\tCtrl+O");
    AppendMenuW(file_menu, MF_STRING, IDM_FILE_SAVE, L"&Save...\tCtrl+S");
    AppendMenuW(file_menu, MF_STRING, IDM_FILE_PROGRESS, L"&Step Progress +25%");
    AppendMenuW(file_menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(file_menu, MF_STRING, IDM_FILE_EXIT, L"E&xit");
    AppendMenuW(menubar, MF_POPUP, (UINT_PTR)file_menu, L"&File");
    SetMenu(hwnd, menubar);
    DrawMenuBar(hwnd);

    g_ui_font = CreateFontW(
        -16, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI"
    );
    g_editor_font = CreateFontW(
        -18, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_MODERN, L"Consolas"
    );

    struct Btn {
        const wchar_t* label;
        int id;
        int x;
        int w;
    };
    const Btn btns[] = {
        {L"Save File (COMDLG32)", IDC_BTN_SAVE,     16,  195},
        {L"Open File (COMDLG32)", IDC_BTN_OPEN,     222, 195},
        {L"Progress +25%",        IDC_BTN_PROGRESS, 428, 160},
    };
    for (size_t i = 0; i < _countof(btns); ++i) {
        HWND b = CreateWindowExW(
            0, L"BUTTON", btns[i].label,
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            btns[i].x, 12, btns[i].w, 34,
            hwnd, (HMENU)(INT_PTR)btns[i].id, g_hinst, NULL
        );
        if (b && g_ui_font) {
            SendMessageW(b, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
        }
    }

    g_editor = CreateWindowExW(
        0,
        L"EDIT",
        L"mead Rung 6 Notepad & Common Controls test.\r\nClick 'Save File' or 'Open File' to test COMDLG32 + COMCTL32!",
        WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL,
        16, 56, 620, 180,
        hwnd,
        (HMENU)(INT_PTR)IDC_EDITOR_EDIT,
        g_hinst,
        NULL
    );
    if (g_editor && g_editor_font) {
        SendMessageW(g_editor, WM_SETFONT, (WPARAM)g_editor_font, TRUE);
    }

    g_progress = CreateWindowExW(
        0,
        PROGRESS_CLASSW,
        NULL,
        WS_CHILD | WS_VISIBLE | PBS_SMOOTH,
        16, 244, 620, 22,
        hwnd,
        (HMENU)(INT_PTR)IDC_PROGRESS_BAR,
        g_hinst,
        NULL
    );
    if (g_progress) {
        SendMessageW(g_progress, PBM_SETRANGE32, 0, 100);
        SendMessageW(g_progress, PBM_SETPOS, (WPARAM)g_progress_val, 0);
    }

    g_status = CreateWindowExW(
        0,
        STATUSCLASSNAMEW,
        NULL,
        WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
        0, 0, 0, 0,
        hwnd,
        (HMENU)(INT_PTR)IDC_STATUS_BAR,
        g_hinst,
        NULL
    );

    LayoutChildren(hwnd);
    UpdateStatusBarAndTitle(hwnd);
}

static LRESULT CALLBACK ComCtlWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE:
            CreateUi(hwnd);
            write_log(L"[comctl-sample] WM_CREATE: initialized EDIT, msctls_progress32, and msctls_statusbar32\n");
            return 0;

        case WM_SIZE:
            LayoutChildren(hwnd);
            return 0;

        case WM_COMMAND: {
            int id = LOWORD(wp);
            int code = HIWORD(wp);
            if (id == IDC_EDITOR_EDIT && code == EN_CHANGE) {
                UpdateStatusBarAndTitle(hwnd);
                return 0;
            }
            switch (id) {
                case IDM_FILE_SAVE:
                case IDC_BTN_SAVE:
                    DoSaveFile(hwnd);
                    break;

                case IDM_FILE_OPEN:
                case IDC_BTN_OPEN:
                    DoOpenFile(hwnd);
                    break;

                case IDM_FILE_PROGRESS:
                case IDC_BTN_PROGRESS:
                    g_progress_val = (g_progress_val + 25) % 125;
                    write_log(L"[comctl-sample] PROGRESS stepped\n");
                    UpdateStatusBarAndTitle(hwnd);
                    break;

                case IDM_FILE_EXIT:
                    DestroyWindow(hwnd);
                    break;
            }
            return 0;
        }

        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            if (g_ui_font) DeleteObject(g_ui_font);
            if (g_editor_font) DeleteObject(g_editor_font);
            write_log(L"[comctl-sample] WM_DESTROY: posting WM_QUIT\n");
            PostQuitMessage(0);
            return 0;

        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE, PWSTR, int cmd_show) {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    g_hinst = hinst;
    write_log(L"[comctl-sample] starting Rung 6 COMCTL32 + COMDLG32 sample\n");

    INITCOMMONCONTROLSEX icc = {};
    icc.dwSize = sizeof(INITCOMMONCONTROLSEX);
    icc.dwICC = ICC_BAR_CLASSES | ICC_PROGRESS_CLASS;
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = ComCtlWndProc;
    wc.hInstance = hinst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"MeadWin32ComCtlSampleClass";

    if (!RegisterClassExW(&wc)) {
        write_log(L"[comctl-sample] ERROR: RegisterClassExW failed\n");
        return 1;
    }

    HWND hwnd = CreateWindowExW(
        0,
        L"MeadWin32ComCtlSampleClass",
        L"mead Rung 6 Common Controls & Dialogs",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        150,
        120,
        680,
        380,
        NULL,
        NULL,
        hinst,
        NULL
    );
    if (!hwnd) {
        write_log(L"[comctl-sample] ERROR: CreateWindowExW failed\n");
        return 2;
    }

    ShowWindow(hwnd, cmd_show ? cmd_show : SW_SHOW);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    UnregisterClassW(L"MeadWin32ComCtlSampleClass", hinst);
    write_log(L"[comctl-sample] exited cleanly\n");
    return (int)msg.wParam;
}
