#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <wchar.h>

enum CommandId {
    ID_MENU_FILE_RESET = 1001,
    ID_MENU_FILE_EXIT = 1002,
    ID_MENU_EDIT_COPY = 1003,
    ID_MENU_EDIT_PASTE = 1004,
    ID_MENU_TIMER_TOGGLE = 1005,
    ID_MENU_TIMER_STEP10 = 1006,

    ID_STATIC_STATUS = 2001,
    ID_STATIC_CLIPBOARD = 2002,
    ID_BTN_COPY = 2003,
    ID_BTN_PASTE = 2004,
    ID_BTN_STEP10 = 2005,
    ID_BTN_TOGGLE_TIMER = 2006,

    TIMER_ID_MAIN = 1
};

static HANDLE g_stdout = NULL;
static HFONT g_header_font = NULL;
static HFONT g_body_font = NULL;
static HMENU g_timer_menu = NULL;

static int g_ticks = 0;
static BOOL g_timer_running = TRUE;
static wchar_t g_last_action[128] = L"Initialized menu bar, 250ms timer, and clipboard";
static wchar_t g_pasted_text[128] = L"(none yet)";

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

static void RefreshUi(HWND hwnd) {
    wchar_t status[192];
    _snwprintf_s(
        status,
        _countof(status),
        _TRUNCATE,
        L"Timer Ticks: %d (%s)  |  Last Action: %s",
        g_ticks,
        g_timer_running ? L"Running" : L"Paused",
        g_last_action
    );
    SetDlgItemTextW(hwnd, ID_STATIC_STATUS, status);

    wchar_t clip_line[192];
    _snwprintf_s(
        clip_line,
        _countof(clip_line),
        _TRUNCATE,
        L"Pasted from Clipboard: %s",
        g_pasted_text
    );
    SetDlgItemTextW(hwnd, ID_STATIC_CLIPBOARD, clip_line);

    wchar_t title[160];
    _snwprintf_s(
        title,
        _countof(title),
        _TRUNCATE,
        L"mead Rung 4 Sample - Ticks: %d | Pasted: %s",
        g_ticks,
        g_pasted_text
    );
    SetWindowTextW(hwnd, title);
}

static void CopyStatusToClipboard(HWND hwnd) {
    wchar_t payload[128];
    _snwprintf_s(
        payload,
        _countof(payload),
        _TRUNCATE,
        L"mead-clipboard-tick-%d",
        g_ticks
    );
    size_t bytes = (size_t)(lstrlenW(payload) + 1) * sizeof(wchar_t);

    if (!OpenClipboard(hwnd)) {
        write_log(L"[menu-sample] ERROR: OpenClipboard failed\n");
        return;
    }
    EmptyClipboard();
    HGLOBAL hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (hmem) {
        void* locked = GlobalLock(hmem);
        if (locked) {
            memcpy(locked, payload, bytes);
            GlobalUnlock(hmem);
            SetClipboardData(CF_UNICODETEXT, hmem);
        }
    }
    CloseClipboard();

    _snwprintf_s(
        g_last_action,
        _countof(g_last_action),
        _TRUNCATE,
        L"Copied '%s' to clipboard",
        payload
    );

    wchar_t log_buf[192];
    _snwprintf_s(
        log_buf,
        _countof(log_buf),
        _TRUNCATE,
        L"[menu-sample] COPY -> %s\n",
        payload
    );
    write_log(log_buf);
    RefreshUi(hwnd);
}

static void PasteFromClipboard(HWND hwnd) {
    if (!IsClipboardFormatAvailable(CF_UNICODETEXT)) {
        _snwprintf_s(
            g_last_action,
            _countof(g_last_action),
            _TRUNCATE,
            L"CF_UNICODETEXT not available"
        );
        RefreshUi(hwnd);
        return;
    }
    if (!OpenClipboard(hwnd)) {
        return;
    }
    HANDLE hdata = GetClipboardData(CF_UNICODETEXT);
    if (hdata) {
        const wchar_t* text = (const wchar_t*)GlobalLock(hdata);
        if (text) {
            _snwprintf_s(g_pasted_text, _countof(g_pasted_text), _TRUNCATE, L"%s", text);
            GlobalUnlock(hdata);
        }
    }
    CloseClipboard();

    _snwprintf_s(
        g_last_action,
        _countof(g_last_action),
        _TRUNCATE,
        L"Pasted '%s' from clipboard",
        g_pasted_text
    );

    wchar_t log_buf[192];
    _snwprintf_s(
        log_buf,
        _countof(log_buf),
        _TRUNCATE,
        L"[menu-sample] PASTE -> %s\n",
        g_pasted_text
    );
    write_log(log_buf);
    RefreshUi(hwnd);
}

static void BuildMenusAndControls(HWND hwnd, HINSTANCE hinst) {
    HMENU menubar = CreateMenu();
    HMENU file_menu = CreatePopupMenu();
    HMENU edit_menu = CreatePopupMenu();
    g_timer_menu = CreatePopupMenu();

    AppendMenuW(file_menu, MF_STRING, ID_MENU_FILE_RESET, L"&Reset Counter");
    AppendMenuW(file_menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(file_menu, MF_STRING, ID_MENU_FILE_EXIT, L"E&xit");

    AppendMenuW(edit_menu, MF_STRING, ID_MENU_EDIT_COPY, L"&Copy Status");
    AppendMenuW(edit_menu, MF_STRING, ID_MENU_EDIT_PASTE, L"&Paste Status");

    AppendMenuW(g_timer_menu, MF_STRING | MF_CHECKED, ID_MENU_TIMER_TOGGLE, L"&Timer Running");
    AppendMenuW(g_timer_menu, MF_STRING, ID_MENU_TIMER_STEP10, L"Step +&10 Ticks");

    AppendMenuW(menubar, MF_POPUP, (UINT_PTR)file_menu, L"&File");
    AppendMenuW(menubar, MF_POPUP, (UINT_PTR)edit_menu, L"&Edit");
    AppendMenuW(menubar, MF_POPUP, (UINT_PTR)g_timer_menu, L"&Timer");

    SetMenu(hwnd, menubar);
    DrawMenuBar(hwnd);

    g_header_font = CreateFontW(
        -20, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI"
    );
    g_body_font = CreateFontW(
        -17, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI"
    );

    HWND s1 = CreateWindowExW(
        0, L"STATIC", L"",
        WS_CHILD | WS_VISIBLE | WS_BORDER | SS_LEFT,
        20, 20, 560, 36, hwnd, (HMENU)(INT_PTR)ID_STATIC_STATUS, hinst, NULL
    );
    HWND s2 = CreateWindowExW(
        0, L"STATIC", L"",
        WS_CHILD | WS_VISIBLE | WS_BORDER | SS_LEFT,
        20, 68, 560, 36, hwnd, (HMENU)(INT_PTR)ID_STATIC_CLIPBOARD, hinst, NULL
    );
    if (s1 && g_body_font) SendMessageW(s1, WM_SETFONT, (WPARAM)g_body_font, TRUE);
    if (s2 && g_header_font) SendMessageW(s2, WM_SETFONT, (WPARAM)g_header_font, TRUE);

    struct Btn {
        const wchar_t* text;
        int id;
        int x;
    };
    const Btn buttons[] = {
        {L"Copy Status",  ID_BTN_COPY,         20},
        {L"Paste Status", ID_BTN_PASTE,        160},
        {L"Step +10",     ID_BTN_STEP10,       300},
        {L"Pause/Resume", ID_BTN_TOGGLE_TIMER, 440},
    };
    for (size_t i = 0; i < _countof(buttons); ++i) {
        HWND b = CreateWindowExW(
            0, L"BUTTON", buttons[i].text,
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            buttons[i].x, 124, 130, 44,
            hwnd, (HMENU)(INT_PTR)buttons[i].id, hinst, NULL
        );
        if (b && g_body_font) {
            SendMessageW(b, WM_SETFONT, (WPARAM)g_body_font, TRUE);
        }
    }
}

static void HandleCommand(HWND hwnd, int id) {
    switch (id) {
        case ID_MENU_FILE_RESET:
            g_ticks = 0;
            _snwprintf_s(g_last_action, _countof(g_last_action), _TRUNCATE, L"Reset counter via File menu");
            write_log(L"[menu-sample] RESET -> ticks=0\n");
            RefreshUi(hwnd);
            break;

        case ID_MENU_FILE_EXIT:
            DestroyWindow(hwnd);
            break;

        case ID_MENU_EDIT_COPY:
        case ID_BTN_COPY:
            CopyStatusToClipboard(hwnd);
            break;

        case ID_MENU_EDIT_PASTE:
        case ID_BTN_PASTE:
            PasteFromClipboard(hwnd);
            break;

        case ID_MENU_TIMER_STEP10:
        case ID_BTN_STEP10:
            g_ticks += 10;
            _snwprintf_s(g_last_action, _countof(g_last_action), _TRUNCATE, L"Stepped +10 ticks");
            write_log(L"[menu-sample] STEP10 -> added 10 ticks\n");
            RefreshUi(hwnd);
            break;

        case ID_MENU_TIMER_TOGGLE:
        case ID_BTN_TOGGLE_TIMER:
            g_timer_running = !g_timer_running;
            if (g_timer_running) {
                SetTimer(hwnd, TIMER_ID_MAIN, 250, NULL);
                CheckMenuItem(g_timer_menu, ID_MENU_TIMER_TOGGLE, MF_BYCOMMAND | MF_CHECKED);
                _snwprintf_s(g_last_action, _countof(g_last_action), _TRUNCATE, L"Resumed 250ms timer");
            } else {
                KillTimer(hwnd, TIMER_ID_MAIN);
                CheckMenuItem(g_timer_menu, ID_MENU_TIMER_TOGGLE, MF_BYCOMMAND | MF_UNCHECKED);
                _snwprintf_s(g_last_action, _countof(g_last_action), _TRUNCATE, L"Paused 250ms timer");
            }
            RefreshUi(hwnd);
            break;
    }
}

static LRESULT CALLBACK MenuSampleWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE: {
            const CREATESTRUCTW* cs = (const CREATESTRUCTW*)lp;
            BuildMenusAndControls(hwnd, cs ? cs->hInstance : GetModuleHandleW(NULL));
            SetTimer(hwnd, TIMER_ID_MAIN, 250, NULL);
            write_log(L"[menu-sample] WM_CREATE: menus, controls, and 250ms timer installed\n");
            RefreshUi(hwnd);
            return 0;
        }

        case WM_TIMER:
            if (wp == TIMER_ID_MAIN && g_timer_running) {
                g_ticks++;
                if (g_ticks == 1) {
                    write_log(L"[menu-sample] WM_TIMER: first timer tick received\n");
                }
                RefreshUi(hwnd);
            }
            return 0;

        case WM_COMMAND:
            HandleCommand(hwnd, LOWORD(wp));
            return 0;

        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            KillTimer(hwnd, TIMER_ID_MAIN);
            if (g_header_font) DeleteObject(g_header_font);
            if (g_body_font) DeleteObject(g_body_font);
            write_log(L"[menu-sample] WM_DESTROY: killed timer and posting WM_QUIT\n");
            PostQuitMessage(0);
            return 0;

        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE, PWSTR, int cmd_show) {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    write_log(L"[menu-sample] starting Rung 4 Menus + Timer + Clipboard sample\n");

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MenuSampleWndProc;
    wc.hInstance = hinst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"MeadWin32MenuSampleClass";

    if (!RegisterClassExW(&wc)) {
        write_log(L"[menu-sample] ERROR: RegisterClassExW failed\n");
        return 1;
    }

    HWND hwnd = CreateWindowExW(
        0,
        L"MeadWin32MenuSampleClass",
        L"mead Rung 4 Sample - Menus, Timer & Clipboard",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        160,
        140,
        620,
        260,
        NULL,
        NULL,
        hinst,
        NULL
    );
    if (!hwnd) {
        write_log(L"[menu-sample] ERROR: CreateWindowExW failed\n");
        return 2;
    }

    ShowWindow(hwnd, cmd_show ? cmd_show : SW_SHOW);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    UnregisterClassW(L"MeadWin32MenuSampleClass", hinst);
    write_log(L"[menu-sample] exited cleanly\n");
    return (int)msg.wParam;
}
