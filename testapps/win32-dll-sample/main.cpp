#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <wchar.h>

enum ControlId {
    IDC_INPUT_EDIT = 1001,
    IDC_BTN_CALL_DLL = 1002,
    IDC_BTN_CALL_ORDINAL = 1003,
    IDC_BTN_FREE_DLL = 1004,
    IDC_LOG_LIST = 1005
};

typedef int (WINAPI *PFN_PluginComputeChecksum)(const wchar_t* text, int multiplier);
typedef int (WINAPI *PFN_PluginFormatReport)(const wchar_t* input, int checksum, wchar_t* out_buf, int out_cap);
typedef int (WINAPI *PFN_PluginGetCallCount)(void);
typedef int (WINAPI *PFN_PluginTransformByOrdinal)(int x);

static HANDLE g_stdout = NULL;
static HINSTANCE g_hinst = NULL;
static HFONT g_ui_font = NULL;
static HWND g_input_edit = NULL;
static HWND g_log_list = NULL;

static HMODULE g_plugin_dll = NULL;
static PFN_PluginComputeChecksum g_fn_checksum = NULL;
static PFN_PluginFormatReport g_fn_report = NULL;
static PFN_PluginGetCallCount g_fn_call_count = NULL;
static PFN_PluginTransformByOrdinal g_fn_ordinal7 = NULL;

static int g_last_checksum = 0;
static int g_last_ordinal_val = 0;
static int g_plugin_calls = 0;
static int g_multiplier = 1;
static wchar_t g_plugin_report[320] = L"(not called yet)";
static wchar_t g_dll_status[256] = L"Unloaded";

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

static void AddLogLine(const wchar_t* line) {
    write_log(line);
    write_log(L"\n");
    if (g_log_list) {
        int idx = (int)SendMessageW(g_log_list, LB_ADDSTRING, 0, (LPARAM)line);
        SendMessageW(g_log_list, LB_SETCURSEL, (WPARAM)idx, 0);
    }
}

static void RefreshTitle(HWND hwnd) {
    wchar_t title[256];
    _snwprintf_s(
        title,
        _countof(title),
        _TRUNCATE,
        L"mead Rung 10 Guest DLL Loader - HMODULE: 0x%p | Checksum: %d | Ord#7: %d | Calls: %d",
        (void*)g_plugin_dll,
        g_last_checksum,
        g_last_ordinal_val,
        g_plugin_calls
    );
    SetWindowTextW(hwnd, title);
    InvalidateRect(hwnd, NULL, FALSE);
}

static bool EnsurePluginLoaded(HWND hwnd) {
    if (g_plugin_dll) {
        return true;
    }
    g_plugin_dll = LoadLibraryW(L"mead-plugin.dll");
    if (!g_plugin_dll) {
        DWORD err = GetLastError();
        _snwprintf_s(
            g_dll_status,
            _countof(g_dll_status),
            _TRUNCATE,
            L"LoadLibraryW('mead-plugin.dll') FAILED (err=%lu)",
            (unsigned long)err
        );
        AddLogLine(g_dll_status);
        RefreshTitle(hwnd);
        return false;
    }

    g_fn_checksum = (PFN_PluginComputeChecksum)GetProcAddress(g_plugin_dll, "PluginComputeChecksum");
    g_fn_report = (PFN_PluginFormatReport)GetProcAddress(g_plugin_dll, "PluginFormatReport");
    g_fn_call_count = (PFN_PluginGetCallCount)GetProcAddress(g_plugin_dll, "PluginGetCallCount");
    g_fn_ordinal7 = (PFN_PluginTransformByOrdinal)GetProcAddress(g_plugin_dll, MAKEINTRESOURCEA(7));

    HMODULE lookup_mod = GetModuleHandleW(L"mead-plugin.dll");
    _snwprintf_s(
        g_dll_status,
        _countof(g_dll_status),
        _TRUNCATE,
        L"Loaded mead-plugin.dll @ 0x%p (GetModuleHandleW=0x%p, Exports: %s)",
        (void*)g_plugin_dll,
        (void*)lookup_mod,
        (g_fn_checksum && g_fn_report && g_fn_call_count && g_fn_ordinal7) ? L"4/4 RESOLVED" : L"PARTIAL"
    );
    AddLogLine(g_dll_status);
    return g_fn_checksum != NULL && g_fn_report != NULL;
}

static void InvokePluginNamedExports(HWND hwnd) {
    if (!EnsurePluginLoaded(hwnd)) {
        return;
    }
    wchar_t input[160] = L"Hello from Mead Guest DLL!";
    if (g_input_edit) {
        GetWindowTextW(g_input_edit, input, _countof(input));
    }

    g_last_checksum = g_fn_checksum(input, g_multiplier);
    g_multiplier++;
    g_fn_report(input, g_last_checksum, g_plugin_report, _countof(g_plugin_report));
    if (g_fn_call_count) {
        g_plugin_calls = g_fn_call_count();
    }

    AddLogLine(g_plugin_report);
    RefreshTitle(hwnd);
}

static void InvokePluginOrdinalExport(HWND hwnd) {
    if (!EnsurePluginLoaded(hwnd)) {
        return;
    }
    if (!g_fn_ordinal7) {
        AddLogLine(L"[dll-sample] ERROR: Ordinal #7 export not resolved");
        return;
    }
    g_last_ordinal_val = g_fn_ordinal7(g_multiplier * 10);
    if (g_fn_call_count) {
        g_plugin_calls = g_fn_call_count();
    }

    wchar_t line[240];
    _snwprintf_s(
        line,
        _countof(line),
        _TRUNCATE,
        L"[dll-sample] Ordinal #7 PluginTransformByOrdinal(%d) -> %d (Total DLL Calls=%d)",
        g_multiplier * 10,
        g_last_ordinal_val,
        g_plugin_calls
    );
    AddLogLine(line);
    RefreshTitle(hwnd);
}

static void UnloadPluginDll(HWND hwnd) {
    if (!g_plugin_dll) {
        AddLogLine(L"[dll-sample] mead-plugin.dll is already unloaded");
        return;
    }
    HMODULE old = g_plugin_dll;
    FreeLibrary(g_plugin_dll);
    g_plugin_dll = NULL;
    g_fn_checksum = NULL;
    g_fn_report = NULL;
    g_fn_call_count = NULL;
    g_fn_ordinal7 = NULL;

    _snwprintf_s(
        g_dll_status,
        _countof(g_dll_status),
        _TRUNCATE,
        L"Unloaded mead-plugin.dll (was 0x%p) via FreeLibrary",
        (void*)old
    );
    AddLogLine(g_dll_status);
    RefreshTitle(hwnd);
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

    HBRUSH bg = CreateSolidBrush(RGB(17, 22, 30));
    FillRect(mem_dc, &rc, bg);
    DeleteObject(bg);

    RECT card = {16, 102, w - 16, 258};
    HBRUSH card_brush = CreateSolidBrush(RGB(28, 36, 48));
    FillRect(mem_dc, &card, card_brush);
    DeleteObject(card_brush);

    HPEN accent_pen = CreatePen(PS_SOLID, 2, RGB(163, 113, 247));
    HGDIOBJ old_pen = SelectObject(mem_dc, accent_pen);
    MoveToEx(mem_dc, card.left, card.top, NULL);
    LineTo(mem_dc, card.right, card.top);
    SelectObject(mem_dc, old_pen);
    DeleteObject(accent_pen);

    LOGFONTW lf = {};
    lf.lfHeight = -19;
    lf.lfWeight = FW_BOLD;
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfQuality = CLEARTYPE_QUALITY;
    _snwprintf_s(lf.lfFaceName, _countof(lf.lfFaceName), _TRUNCATE, L"Segoe UI");
    HFONT header_font = CreateFontIndirectW(&lf);

    lf.lfHeight = -15;
    lf.lfWeight = FW_NORMAL;
    HFONT body_font = CreateFontIndirectW(&lf);

    HGDIOBJ old_font = SelectObject(mem_dc, header_font);
    SetBkMode(mem_dc, TRANSPARENT);
    SetTextColor(mem_dc, RGB(210, 168, 255));

    const wchar_t* header =
        L"Rung 10: Guest User DLL Loader (IMAGE_DIRECTORY_ENTRY_EXPORT + LoadLibraryW + GetProcAddress)";
    TextOutW(mem_dc, 28, 112, header, lstrlenW(header));

    SelectObject(mem_dc, body_font);
    SetTextColor(mem_dc, RGB(230, 237, 243));
    TextOutW(mem_dc, 28, 144, g_dll_status, lstrlenW(g_dll_status));

    wchar_t line2[260];
    _snwprintf_s(
        line2,
        _countof(line2),
        _TRUNCATE,
        L"Export Addresses: Checksum=0x%p | Report=0x%p | Ordinal#7=0x%p | Calls=%d | Ord#7 Result=%d",
        (void*)g_fn_checksum,
        (void*)g_fn_report,
        (void*)g_fn_ordinal7,
        g_plugin_calls,
        g_last_ordinal_val
    );
    TextOutW(mem_dc, 28, 172, line2, lstrlenW(line2));

    SetTextColor(mem_dc, RGB(126, 231, 135));
    TextOutW(mem_dc, 28, 204, g_plugin_report, lstrlenW(g_plugin_report));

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
        lf.lfHeight = -15;
        lf.lfWeight = FW_NORMAL;
        lf.lfCharSet = DEFAULT_CHARSET;
        _snwprintf_s(lf.lfFaceName, _countof(lf.lfFaceName), _TRUNCATE, L"Segoe UI");
        g_ui_font = CreateFontIndirectW(&lf);

        g_input_edit = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", L"Hello from Mead Guest DLL!",
            WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
            16, 16, 725, 28, hwnd, (HMENU)(INT_PTR)IDC_INPUT_EDIT, g_hinst, NULL
        );

        HWND btn1 = CreateWindowExW(
            0, L"BUTTON", L"Load & Call Guest DLL (By Name)",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            16, 54, 245, 34, hwnd, (HMENU)(INT_PTR)IDC_BTN_CALL_DLL, g_hinst, NULL
        );
        HWND btn2 = CreateWindowExW(
            0, L"BUTTON", L"Call Ordinal #7 Export",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            271, 54, 230, 34, hwnd, (HMENU)(INT_PTR)IDC_BTN_CALL_ORDINAL, g_hinst, NULL
        );
        HWND btn3 = CreateWindowExW(
            0, L"BUTTON", L"Unload Guest DLL (FreeLibrary)",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            511, 54, 230, 34, hwnd, (HMENU)(INT_PTR)IDC_BTN_FREE_DLL, g_hinst, NULL
        );

        g_log_list = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"LISTBOX", L"",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | LBS_NOTIFY,
            16, 272, 725, 190, hwnd, (HMENU)(INT_PTR)IDC_LOG_LIST, g_hinst, NULL
        );

        if (g_ui_font) {
            SendMessageW(g_input_edit, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
            SendMessageW(btn1, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
            SendMessageW(btn2, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
            SendMessageW(btn3, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
            SendMessageW(g_log_list, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
        }

        // Automatically load mead-plugin.dll and test both named and ordinal exports on startup
        InvokePluginNamedExports(hwnd);
        InvokePluginOrdinalExport(hwnd);
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(wparam);
        if (id == IDC_BTN_CALL_DLL) {
            InvokePluginNamedExports(hwnd);
            return 0;
        }
        if (id == IDC_BTN_CALL_ORDINAL) {
            InvokePluginOrdinalExport(hwnd);
            return 0;
        }
        if (id == IDC_BTN_FREE_DLL) {
            UnloadPluginDll(hwnd);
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
        if (g_plugin_dll) {
            FreeLibrary(g_plugin_dll);
            g_plugin_dll = NULL;
        }
        if (g_ui_font) {
            DeleteObject(g_ui_font);
            g_ui_font = NULL;
        }
        write_log(L"[dll-sample] WM_DESTROY -> PostQuitMessage(0)\n");
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    g_hinst = hInstance;
    write_log(L"[dll-sample] starting Rung 10 Guest DLL Loader sample\n");

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.lpszClassName = L"MeadRung10DllWindowClass";

    if (!RegisterClassExW(&wc)) {
        return 1;
    }

    HWND hwnd = CreateWindowExW(
        0,
        wc.lpszClassName,
        L"mead Rung 10 Guest DLL Loader (LoadLibraryW + GetProcAddress)",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        775,
        525,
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
