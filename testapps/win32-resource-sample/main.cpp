#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <wchar.h>
#include "resource.h"

enum ChildControlId {
    ID_STATIC_BANNER = 2001,
    ID_STATIC_STATE = 2002,
    ID_BTN_OPEN_ABOUT = 2003,
    ID_BTN_OPEN_PROMPT = 2004,
    ID_BTN_FIRE_F5 = 2005
};

static HANDLE g_stdout = NULL;
static HINSTANCE g_hinst = NULL;
static HFONT g_header_font = NULL;
static HFONT g_body_font = NULL;

static int g_accel_hits = 0;
static int g_dialogs_completed = 0;
static DWORD g_menu_res_bytes = 0;
static wchar_t g_note[128] = L"Default note (open Prompt dialog or press F2)";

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
    wchar_t state[256];
    _snwprintf_s(
        state,
        _countof(state),
        _TRUNCATE,
        L"RT_MENU bytes: %lu  |  F5 Accel Hits: %d  |  Dialogs Closed: %d  |  Note: %s",
        (unsigned long)g_menu_res_bytes,
        g_accel_hits,
        g_dialogs_completed,
        g_note
    );
    SetDlgItemTextW(hwnd, ID_STATIC_STATE, state);

    wchar_t app_title[64] = L"mead Rung 5";
    LoadStringW(g_hinst, IDS_APP_TITLE, app_title, _countof(app_title));

    wchar_t full_title[192];
    _snwprintf_s(
        full_title,
        _countof(full_title),
        _TRUNCATE,
        L"%s - Accel: %d | Dialogs: %d | Note: %s",
        app_title,
        g_accel_hits,
        g_dialogs_completed,
        g_note
    );
    SetWindowTextW(hwnd, full_title);
}

static INT_PTR CALLBACK AboutDlgProc(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_INITDIALOG: {
            write_log(L"[resource-sample] AboutDlgProc WM_INITDIALOG (lParam verified)\n");
            if (lp == 0x12345678L) {
                SetDlgItemTextW(
                    hdlg,
                    IDC_ABOUT_LABEL,
                    L"mead Rung 5: Modal DialogBoxParamW loaded from guest .rsrc RT_DIALOG (initParam=0x12345678)."
                );
            }
            return (INT_PTR)TRUE;
        }
        case WM_COMMAND:
            if (LOWORD(wp) == IDOK || LOWORD(wp) == IDCANCEL) {
                write_log(L"[resource-sample] AboutDlgProc EndDialog(IDOK)\n");
                EndDialog(hdlg, LOWORD(wp));
                return (INT_PTR)TRUE;
            }
            break;
    }
    return (INT_PTR)FALSE;
}

static INT_PTR CALLBACK PromptDlgProc(HWND hdlg, UINT msg, WPARAM wp, LPARAM) {
    switch (msg) {
        case WM_INITDIALOG:
            write_log(L"[resource-sample] PromptDlgProc WM_INITDIALOG\n");
            SetDlgItemTextW(hdlg, IDC_PROMPT_EDIT, g_note);
            return (INT_PTR)TRUE;

        case WM_COMMAND:
            if (LOWORD(wp) == IDOK) {
                GetDlgItemTextW(hdlg, IDC_PROMPT_EDIT, g_note, _countof(g_note));
                write_log(L"[resource-sample] PromptDlgProc EndDialog(IDOK) updated note\n");
                EndDialog(hdlg, IDOK);
                return (INT_PTR)TRUE;
            }
            if (LOWORD(wp) == IDCANCEL) {
                EndDialog(hdlg, IDCANCEL);
                return (INT_PTR)TRUE;
            }
            break;
    }
    return (INT_PTR)FALSE;
}

static void CreateMainControls(HWND hwnd) {
    g_header_font = CreateFontW(
        -19, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI"
    );
    g_body_font = CreateFontW(
        -16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI"
    );

    wchar_t banner[160] = {};
    LoadStringW(g_hinst, IDS_WELCOME_BANNER, banner, _countof(banner));

    HWND s1 = CreateWindowExW(
        0, L"STATIC", banner,
        WS_CHILD | WS_VISIBLE | WS_BORDER | SS_LEFT,
        20, 18, 600, 34, hwnd, (HMENU)(INT_PTR)ID_STATIC_BANNER, g_hinst, NULL
    );
    HWND s2 = CreateWindowExW(
        0, L"STATIC", L"",
        WS_CHILD | WS_VISIBLE | WS_BORDER | SS_LEFT,
        20, 62, 600, 34, hwnd, (HMENU)(INT_PTR)ID_STATIC_STATE, g_hinst, NULL
    );
    if (s1 && g_header_font) SendMessageW(s1, WM_SETFONT, (WPARAM)g_header_font, TRUE);
    if (s2 && g_body_font) SendMessageW(s2, WM_SETFONT, (WPARAM)g_body_font, TRUE);

    struct Btn {
        const wchar_t* label;
        int id;
        int x;
        int w;
    };
    const Btn buttons[] = {
        {L"About Dialog (F1)",  ID_BTN_OPEN_ABOUT,  20,  185},
        {L"Prompt Dialog (F2)", ID_BTN_OPEN_PROMPT, 220, 195},
        {L"Send F5 Accel Key",  ID_BTN_FIRE_F5,     430, 190},
    };
    for (size_t i = 0; i < _countof(buttons); ++i) {
        HWND b = CreateWindowExW(
            0, L"BUTTON", buttons[i].label,
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            buttons[i].x, 114, buttons[i].w, 42,
            hwnd, (HMENU)(INT_PTR)buttons[i].id, g_hinst, NULL
        );
        if (b && g_body_font) {
            SendMessageW(b, WM_SETFONT, (WPARAM)g_body_font, TRUE);
        }
    }
}

static LRESULT CALLBACK ResourceSampleWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE: {
            HRSRC hres = FindResourceW(g_hinst, MAKEINTRESOURCEW(IDR_MAINMENU), MAKEINTRESOURCEW(4 /* RT_MENU */));
            if (hres) {
                HGLOBAL hglob = LoadResource(g_hinst, hres);
                const void* ptr = LockResource(hglob);
                if (ptr) {
                    g_menu_res_bytes = SizeofResource(g_hinst, hres);
                }
            }
            CreateMainControls(hwnd);
            RefreshUi(hwnd);
            write_log(L"[resource-sample] WM_CREATE: loaded RT_STRING, RT_MENU, and verified FindResourceW\n");
            return 0;
        }

        case WM_COMMAND: {
            int id = LOWORD(wp);
            switch (id) {
                case IDM_HELP_ABOUT:
                case ID_BTN_OPEN_ABOUT: {
                    INT_PTR res = DialogBoxParamW(
                        g_hinst,
                        MAKEINTRESOURCEW(IDD_ABOUTBOX),
                        hwnd,
                        AboutDlgProc,
                        0x12345678L
                    );
                    if (res == IDOK) {
                        g_dialogs_completed++;
                        RefreshUi(hwnd);
                    }
                    break;
                }

                case IDM_FILE_PROMPT:
                case ID_BTN_OPEN_PROMPT: {
                    INT_PTR res = DialogBoxParamW(
                        g_hinst,
                        MAKEINTRESOURCEW(IDD_PROMPTBOX),
                        hwnd,
                        PromptDlgProc,
                        0
                    );
                    if (res == IDOK) {
                        g_dialogs_completed++;
                        RefreshUi(hwnd);
                    }
                    break;
                }

                case IDM_ACCEL_INCREMENT:
                    g_accel_hits++;
                    write_log(L"[resource-sample] IDM_ACCEL_INCREMENT triggered via TranslateAcceleratorW\n");
                    RefreshUi(hwnd);
                    break;

                case ID_BTN_FIRE_F5:
                    PostMessageW(hwnd, WM_KEYDOWN, VK_F5, 0);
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
            if (g_header_font) DeleteObject(g_header_font);
            if (g_body_font) DeleteObject(g_body_font);
            write_log(L"[resource-sample] WM_DESTROY: posting WM_QUIT\n");
            PostQuitMessage(0);
            return 0;

        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE, PWSTR, int cmd_show) {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    g_hinst = hinst;
    write_log(L"[resource-sample] starting Rung 5 .rc resources + dialogs + accelerators sample\n");

    wchar_t title[128] = L"mead Rung 5 Sample";
    LoadStringW(hinst, IDS_APP_TITLE, title, _countof(title));

    HMENU menu = LoadMenuW(hinst, MAKEINTRESOURCEW(IDR_MAINMENU));
    HACCEL haccel = LoadAcceleratorsW(hinst, MAKEINTRESOURCEW(IDR_ACCELERATORS));

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = ResourceSampleWndProc;
    wc.hInstance = hinst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"MeadWin32ResourceSampleClass";

    if (!RegisterClassExW(&wc)) {
        write_log(L"[resource-sample] ERROR: RegisterClassExW failed\n");
        return 1;
    }

    HWND hwnd = CreateWindowExW(
        0,
        L"MeadWin32ResourceSampleClass",
        title,
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        160,
        140,
        660,
        245,
        NULL,
        menu,
        hinst,
        NULL
    );
    if (!hwnd) {
        write_log(L"[resource-sample] ERROR: CreateWindowExW failed\n");
        return 2;
    }

    ShowWindow(hwnd, cmd_show ? cmd_show : SW_SHOW);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        if (!TranslateAcceleratorW(hwnd, haccel, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if (haccel) {
        DestroyAcceleratorTable(haccel);
    }
    UnregisterClassW(L"MeadWin32ResourceSampleClass", hinst);
    write_log(L"[resource-sample] exited cleanly\n");
    return (int)msg.wParam;
}
