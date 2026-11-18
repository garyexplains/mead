#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <wchar.h>

enum ControlId {
    ID_DISPLAY_STATIC = 100,
    ID_EXPRESSION_EDIT = 101,
    ID_BTN_APPLY_EDIT = 102,
    ID_BTN_CLEAR = 103,
    ID_BTN_SIGN = 104,
    ID_BTN_ADD = 105,
    ID_BTN_SUB = 106,
    ID_BTN_MUL = 107,
    ID_BTN_DIV = 108,
    ID_BTN_EQ = 109,
    ID_BTN_DIGIT_BASE = 200 // 200..209 -> digits 0..9
};

static HANDLE g_stdout = NULL;
static HFONT g_display_font = NULL;
static HFONT g_ui_font = NULL;

static long long g_accumulator = 0;
static long long g_current = 0;
static wchar_t g_pending_op = 0;
static BOOL g_entering_digits = FALSE;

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

static void UpdateDisplay(HWND hwnd) {
    wchar_t display_buf[64];
    _snwprintf_s(display_buf, _countof(display_buf), _TRUNCATE, L"%lld", g_current);
    SetDlgItemTextW(hwnd, ID_DISPLAY_STATIC, display_buf);

    wchar_t title_buf[128];
    if (g_pending_op) {
        _snwprintf_s(
            title_buf,
            _countof(title_buf),
            _TRUNCATE,
            L"mead Rung 3 Controls Calculator - %lld %c (%s)",
            g_accumulator,
            g_pending_op,
            display_buf
        );
    } else {
        _snwprintf_s(
            title_buf,
            _countof(title_buf),
            _TRUNCATE,
            L"mead Rung 3 Controls Calculator - Display: %s",
            display_buf
        );
    }
    SetWindowTextW(hwnd, title_buf);

    wchar_t log_buf[160];
    _snwprintf_s(
        log_buf,
        _countof(log_buf),
        _TRUNCATE,
        L"[controls-sample] display=%s (accum=%lld, op=%c)\n",
        display_buf,
        g_accumulator,
        g_pending_op ? g_pending_op : L'-'
    );
    write_log(log_buf);
}

static void ApplyPendingOp(long long rhs) {
    switch (g_pending_op) {
        case L'+':
            g_accumulator += rhs;
            break;
        case L'-':
            g_accumulator -= rhs;
            break;
        case L'*':
            g_accumulator *= rhs;
            break;
        case L'/':
            g_accumulator = (rhs != 0) ? (g_accumulator / rhs) : 0;
            break;
        default:
            g_accumulator = rhs;
            break;
    }
}

static HWND MakeControl(
    HWND parent,
    HINSTANCE hinst,
    const wchar_t* cls,
    const wchar_t* text,
    DWORD style,
    int x,
    int y,
    int w,
    int h,
    int id,
    HFONT font
) {
    HWND ctrl = CreateWindowExW(
        0,
        cls,
        text,
        WS_CHILD | WS_VISIBLE | style,
        x,
        y,
        w,
        h,
        parent,
        (HMENU)(INT_PTR)id,
        hinst,
        NULL
    );
    if (ctrl && font) {
        SendMessageW(ctrl, WM_SETFONT, (WPARAM)font, TRUE);
    }
    return ctrl;
}

static void CreateCalculatorControls(HWND hwnd, HINSTANCE hinst) {
    g_display_font = CreateFontW(
        -28, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI"
    );
    g_ui_font = CreateFontW(
        -18, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI"
    );

    // Top STATIC readout banner
    MakeControl(
        hwnd, hinst, L"STATIC", L"0",
        SS_RIGHT | WS_BORDER,
        20, 16, 340, 44, ID_DISPLAY_STATIC, g_display_font
    );

    // Direct value entry row: EDIT control + Apply BUTTON
    MakeControl(
        hwnd, hinst, L"EDIT", L"42",
        WS_BORDER | ES_AUTOHSCROLL,
        20, 70, 220, 32, ID_EXPRESSION_EDIT, g_ui_font
    );
    MakeControl(
        hwnd, hinst, L"BUTTON", L"Set Display",
        BS_PUSHBUTTON,
        250, 70, 110, 32, ID_BTN_APPLY_EDIT, g_ui_font
    );

    // Calculator button grid (4 columns x 4 rows + Clear/Sign)
    const int x0 = 20;
    const int y0 = 116;
    const int bw = 80;
    const int bh = 52;
    const int gap = 6;

    struct BtnSpec {
        const wchar_t* label;
        int id;
        int col;
        int row;
    };

    const BtnSpec specs[] = {
        {L"7", ID_BTN_DIGIT_BASE + 7, 0, 0},
        {L"8", ID_BTN_DIGIT_BASE + 8, 1, 0},
        {L"9", ID_BTN_DIGIT_BASE + 9, 2, 0},
        {L"/", ID_BTN_DIV,            3, 0},

        {L"4", ID_BTN_DIGIT_BASE + 4, 0, 1},
        {L"5", ID_BTN_DIGIT_BASE + 5, 1, 1},
        {L"6", ID_BTN_DIGIT_BASE + 6, 2, 1},
        {L"*", ID_BTN_MUL,            3, 1},

        {L"1", ID_BTN_DIGIT_BASE + 1, 0, 2},
        {L"2", ID_BTN_DIGIT_BASE + 2, 1, 2},
        {L"3", ID_BTN_DIGIT_BASE + 3, 2, 2},
        {L"-", ID_BTN_SUB,            3, 2},

        {L"C", ID_BTN_CLEAR,          0, 3},
        {L"0", ID_BTN_DIGIT_BASE + 0, 1, 3},
        {L"=", ID_BTN_EQ,             2, 3},
        {L"+", ID_BTN_ADD,            3, 3},
    };

    for (size_t i = 0; i < _countof(specs); ++i) {
        int x = x0 + specs[i].col * (bw + gap);
        int y = y0 + specs[i].row * (bh + gap);
        MakeControl(
            hwnd, hinst, L"BUTTON", specs[i].label,
            BS_PUSHBUTTON,
            x, y, bw, bh, specs[i].id, g_ui_font
        );
    }
}

static LRESULT CALLBACK ControlsWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE: {
            const CREATESTRUCTW* cs = (const CREATESTRUCTW*)lp;
            CreateCalculatorControls(hwnd, cs ? cs->hInstance : GetModuleHandleW(NULL));
            write_log(L"[controls-sample] WM_CREATE: created STATIC, EDIT, and 17 BUTTON child controls\n");
            UpdateDisplay(hwnd);
            return 0;
        }

        case WM_COMMAND: {
            int id = LOWORD(wp);
            int code = HIWORD(wp);
            if (code != BN_CLICKED) {
                return 0;
            }

            if (id >= ID_BTN_DIGIT_BASE && id <= ID_BTN_DIGIT_BASE + 9) {
                int digit = id - ID_BTN_DIGIT_BASE;
                if (!g_entering_digits) {
                    g_current = digit;
                    g_entering_digits = TRUE;
                } else {
                    g_current = g_current * 10 + digit;
                }
                UpdateDisplay(hwnd);
                return 0;
            }

            switch (id) {
                case ID_BTN_CLEAR:
                    g_accumulator = 0;
                    g_current = 0;
                    g_pending_op = 0;
                    g_entering_digits = FALSE;
                    UpdateDisplay(hwnd);
                    break;

                case ID_BTN_APPLY_EDIT: {
                    wchar_t edit_buf[64] = {};
                    GetDlgItemTextW(hwnd, ID_EXPRESSION_EDIT, edit_buf, _countof(edit_buf));
                    g_current = _wtoi64(edit_buf);
                    g_entering_digits = TRUE;
                    UpdateDisplay(hwnd);
                    break;
                }

                case ID_BTN_ADD:
                case ID_BTN_SUB:
                case ID_BTN_MUL:
                case ID_BTN_DIV: {
                    if (g_entering_digits || g_pending_op == 0) {
                        ApplyPendingOp(g_current);
                        g_current = g_accumulator;
                    }
                    g_pending_op = (id == ID_BTN_ADD) ? L'+'
                                 : (id == ID_BTN_SUB) ? L'-'
                                 : (id == ID_BTN_MUL) ? L'*'
                                                      : L'/';
                    g_entering_digits = FALSE;
                    UpdateDisplay(hwnd);
                    break;
                }

                case ID_BTN_EQ:
                    ApplyPendingOp(g_current);
                    g_current = g_accumulator;
                    g_pending_op = 0;
                    g_entering_digits = FALSE;
                    UpdateDisplay(hwnd);
                    break;
            }
            return 0;
        }

        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            if (g_display_font) {
                DeleteObject(g_display_font);
                g_display_font = NULL;
            }
            if (g_ui_font) {
                DeleteObject(g_ui_font);
                g_ui_font = NULL;
            }
            write_log(L"[controls-sample] WM_DESTROY: posting WM_QUIT\n");
            PostQuitMessage(0);
            return 0;

        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE, PWSTR, int cmd_show) {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    write_log(L"[controls-sample] starting Rung 3 built-in controls calculator\n");

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = ControlsWndProc;
    wc.hInstance = hinst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"MeadWin32ControlsSampleClass";

    if (!RegisterClassExW(&wc)) {
        write_log(L"[controls-sample] ERROR: RegisterClassExW failed\n");
        return 1;
    }

    HWND hwnd = CreateWindowExW(
        0,
        L"MeadWin32ControlsSampleClass",
        L"mead Rung 3 Controls Calculator",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        180,
        140,
        400,
        400,
        NULL,
        NULL,
        hinst,
        NULL
    );
    if (!hwnd) {
        write_log(L"[controls-sample] ERROR: CreateWindowExW failed\n");
        return 2;
    }

    ShowWindow(hwnd, cmd_show ? cmd_show : SW_SHOW);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    UnregisterClassW(L"MeadWin32ControlsSampleClass", hinst);
    write_log(L"[controls-sample] exited cleanly\n");
    return (int)msg.wParam;
}
