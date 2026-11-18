#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <wchar.h>

static HANDLE g_stdout = NULL;
static int g_clicks = 0;
static int g_last_x = 260;
static int g_last_y = 210;
static unsigned int g_last_vk = 0;
static int g_paints = 0;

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

static void PaintClient(HWND hwnd, HDC hdc) {
    g_paints++;

    RECT client = {};
    GetClientRect(hwnd, &client);

    HBRUSH bg_brush = CreateSolidBrush(RGB(24, 28, 36));
    FillRect(hdc, &client, bg_brush);
    DeleteObject(bg_brush);

    RECT header = {0, 0, client.right, 64};
    HBRUSH header_brush = CreateSolidBrush(RGB(19, 104, 150));
    FillRect(hdc, &header, header_brush);
    DeleteObject(header_brush);

    HFONT title_font = CreateFontW(
        -22, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI"
    );
    HFONT body_font = CreateFontW(
        -18, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI"
    );

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, RGB(255, 255, 255));

    HGDIOBJ old_font = SelectObject(hdc, title_font ? (HGDIOBJ)title_font : GetStockObject(DEFAULT_GUI_FONT));
    DrawTextW(
        hdc,
        L"mead Rung 2: WM_PAINT + GDI Text & Shapes",
        -1,
        &header,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX
    );

    if (body_font) {
        SelectObject(hdc, body_font);
    }

    RECT card = {24, 84, client.right - 24, 200};
    HBRUSH card_brush = CreateSolidBrush(RGB(36, 42, 54));
    HBRUSH border_brush = CreateSolidBrush(RGB(82, 156, 204));
    FillRect(hdc, &card, card_brush);
    FrameRect(hdc, &card, border_brush);
    DeleteObject(card_brush);
    DeleteObject(border_brush);

    wchar_t line1[128];
    _snwprintf_s(
        line1,
        _countof(line1),
        _TRUNCATE,
        L"Clicks: %d   |   Last Click: (%d, %d)   |   WM_PAINT count: %d",
        g_clicks,
        g_last_x,
        g_last_y,
        g_paints
    );
    TextOutW(hdc, 40, 102, line1, lstrlenW(line1));

    wchar_t line2[128];
    _snwprintf_s(
        line2,
        _countof(line2),
        _TRUNCATE,
        L"Last Key VK: 0x%02X   |   Click anywhere to move the orange marker (Esc to exit)",
        g_last_vk
    );
    SetTextColor(hdc, RGB(190, 210, 230));
    TextOutW(hdc, 40, 142, line2, lstrlenW(line2));

    RECT marker = {g_last_x - 18, g_last_y - 18, g_last_x + 18, g_last_y + 18};
    HBRUSH marker_brush = CreateSolidBrush(RGB(242, 145, 27));
    HBRUSH marker_border = CreateSolidBrush(RGB(255, 255, 255));
    FillRect(hdc, &marker, marker_brush);
    FrameRect(hdc, &marker, marker_border);
    DeleteObject(marker_brush);
    DeleteObject(marker_border);

    SelectObject(hdc, old_font);
    if (title_font) {
        DeleteObject(title_font);
    }
    if (body_font) {
        DeleteObject(body_font);
    }
}

static LRESULT CALLBACK PaintSampleWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE:
            write_log(L"[paint-sample] WM_CREATE: ready for WM_PAINT and mouse clicks\n");
            return 0;

        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hwnd, &ps);
            PaintClient(hwnd, hdc);
            EndPaint(hwnd, &ps);

            wchar_t log_buf[128];
            _snwprintf_s(
                log_buf,
                _countof(log_buf),
                _TRUNCATE,
                L"[paint-sample] WM_PAINT #%d completed (clicks=%d, pos=%d,%d)\n",
                g_paints,
                g_clicks,
                g_last_x,
                g_last_y
            );
            write_log(log_buf);
            return 0;
        }

        case WM_LBUTTONDOWN: {
            g_clicks++;
            g_last_x = (int)(short)(lp & 0xFFFF);
            g_last_y = (int)(short)((lp >> 16) & 0xFFFF);
            SetCapture(hwnd);

            wchar_t title[128];
            _snwprintf_s(
                title,
                _countof(title),
                _TRUNCATE,
                L"mead Win32 Paint Sample - Click #%d at (%d, %d)",
                g_clicks,
                g_last_x,
                g_last_y
            );
            SetWindowTextW(hwnd, title);
            InvalidateRect(hwnd, NULL, TRUE);
            return 0;
        }

        case WM_LBUTTONUP:
            ReleaseCapture();
            return 0;

        case WM_KEYDOWN:
            if (wp == VK_ESCAPE) {
                DestroyWindow(hwnd);
                return 0;
            }
            g_last_vk = (unsigned int)wp;
            InvalidateRect(hwnd, NULL, TRUE);
            return 0;

        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            write_log(L"[paint-sample] WM_DESTROY: posting WM_QUIT\n");
            PostQuitMessage(0);
            return 0;

        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE, PWSTR, int cmd_show) {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    write_log(L"[paint-sample] starting Rung 2 GDI paint sample\n");

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = PaintSampleWndProc;
    wc.hInstance = hinst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = NULL;
    wc.lpszClassName = L"MeadWin32PaintSampleClass";

    if (!RegisterClassExW(&wc)) {
        write_log(L"[paint-sample] ERROR: RegisterClassExW failed\n");
        return 1;
    }

    HWND hwnd = CreateWindowExW(
        0,
        L"MeadWin32PaintSampleClass",
        L"mead Win32 Paint Sample (Rung 2)",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        160,
        140,
        700,
        420,
        NULL,
        NULL,
        hinst,
        NULL
    );
    if (!hwnd) {
        write_log(L"[paint-sample] ERROR: CreateWindowExW failed\n");
        return 2;
    }

    ShowWindow(hwnd, cmd_show ? cmd_show : SW_SHOW);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    UnregisterClassW(L"MeadWin32PaintSampleClass", hinst);
    write_log(L"[paint-sample] exited cleanly\n");
    return (int)msg.wParam;
}
