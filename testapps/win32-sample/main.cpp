#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <wchar.h>

static HANDLE g_stdout = NULL;
static BOOL g_created_ok = FALSE;
static int g_clicks = 0;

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

static LRESULT CALLBACK SampleWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_NCCREATE: {
            const CREATESTRUCTW* cs = (const CREATESTRUCTW*)lp;
            if (cs && cs->lpCreateParams == (LPVOID)0xCAFEBABEULL) {
                write_log(L"[sample] WM_NCCREATE: lpCreateParams verified (0xCAFEBABE)\n");
            }
            return DefWindowProcW(hwnd, msg, wp, lp);
        }
        case WM_CREATE: {
            const CREATESTRUCTW* cs = (const CREATESTRUCTW*)lp;
            if (cs && cs->lpCreateParams == (LPVOID)0xCAFEBABEULL) {
                g_created_ok = TRUE;
                write_log(L"[sample] WM_CREATE: window created (click inside window; close or press Esc to exit)\n");
            }
            return 0;
        }
        case WM_LBUTTONDOWN: {
            g_clicks++;
            SetCapture(hwnd);
            int x = (int)(short)(lp & 0xFFFF);
            int y = (int)(short)((lp >> 16) & 0xFFFF);

            wchar_t title[128];
            _snwprintf_s(
                title,
                _countof(title),
                _TRUNCATE,
                L"mead Win32 Sample - Click #%d at (%d, %d)",
                g_clicks,
                x,
                y
            );
            SetWindowTextW(hwnd, title);

            wchar_t log_buf[160];
            _snwprintf_s(
                log_buf,
                _countof(log_buf),
                _TRUNCATE,
                L"[sample] WM_LBUTTONDOWN -> %s\n",
                title
            );
            write_log(log_buf);
            return 0;
        }
        case WM_LBUTTONUP: {
            ReleaseCapture();
            write_log(L"[sample] WM_LBUTTONUP: released capture\n");
            return 0;
        }
        case WM_KEYDOWN: {
            if (wp == VK_ESCAPE) {
                write_log(L"[sample] VK_ESCAPE pressed: closing window\n");
                DestroyWindow(hwnd);
                return 0;
            }
            wchar_t title[128];
            _snwprintf_s(
                title,
                _countof(title),
                _TRUNCATE,
                L"mead Win32 Sample - Key VK 0x%X",
                (unsigned int)wp
            );
            SetWindowTextW(hwnd, title);
            return 0;
        }
        case WM_CLOSE: {
            write_log(L"[sample] WM_CLOSE: destroying window\n");
            DestroyWindow(hwnd);
            return 0;
        }
        case WM_DESTROY: {
            write_log(L"[sample] WM_DESTROY: posting WM_QUIT via PostQuitMessage(0)\n");
            PostQuitMessage(0);
            return 0;
        }
        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE, PWSTR, int cmd_show) {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    write_log(L"[sample] starting standard wWinMain C++ Win32 app (compiled with plain cl.exe)\n");

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = SampleWndProc;
    wc.hInstance = hinst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"MeadWin32SampleClass";

    ATOM atom = RegisterClassExW(&wc);
    if (!atom) {
        write_log(L"[sample] ERROR: RegisterClassExW failed\n");
        return 1;
    }

    HWND hwnd = CreateWindowExW(
        0,
        L"MeadWin32SampleClass",
        L"mead Win32 Sample (Click inside me!)",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        150,
        150,
        520,
        360,
        NULL,
        NULL,
        hinst,
        (LPVOID)0xCAFEBABEULL
    );
    if (!hwnd || !g_created_ok) {
        write_log(L"[sample] ERROR: CreateWindowExW failed\n");
        return 2;
    }

    ShowWindow(hwnd, cmd_show ? cmd_show : SW_SHOW);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    UnregisterClassW(L"MeadWin32SampleClass", hinst);
    write_log(L"[sample] exited cleanly from wWinMain\n");
    return (int)msg.wParam;
}
