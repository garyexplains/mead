#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <process.h>
#include <stdlib.h>
#include <wchar.h>

enum ControlId {
    IDC_BTN_WIN32_THREAD = 1001,
    IDC_BTN_CRT_THREAD = 1002,
    IDC_BTN_PARALLEL_BATCH = 1003,
    IDC_PROGRESS_BAR = 1004,
    IDC_LOG_LIST = 1005
};

enum AppMessages {
    WM_WORKER_PROGRESS = WM_APP + 1,
    WM_WORKER_DONE = WM_APP + 2
};

struct WorkerJob {
    HWND hwnd;
    HANDLE done_event;
    DWORD job_id;
    DWORD input_n;
    DWORD worker_tid;
    DWORD computed_sum;
};

static HANDLE g_stdout = NULL;
static HINSTANCE g_hinst = NULL;
static HFONT g_ui_font = NULL;
static HWND g_progress = NULL;
static HWND g_log_list = NULL;

static CRITICAL_SECTION g_lock;
static DWORD g_main_tid = 0;
static DWORD g_last_worker_tid = 0;
static DWORD g_last_exit_code = 0;
static DWORD g_completed_jobs = 0;
static DWORD g_last_computed_sum = 0;
static DWORD g_progress_pct = 0;
static wchar_t g_status_banner[256] = L"Initializing Rung 9 Multi-Threading...";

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

static void UpdateWindowTitleAndRefresh(HWND hwnd) {
    wchar_t title[256];
    _snwprintf_s(
        title,
        _countof(title),
        _TRUNCATE,
        L"mead Rung 9 Multi-Threading - MainTID: %lu | LastWorkerTID: %lu | Jobs: %lu | LastExit: %lu",
        (unsigned long)g_main_tid,
        (unsigned long)g_last_worker_tid,
        (unsigned long)g_completed_jobs,
        (unsigned long)g_last_exit_code
    );
    SetWindowTextW(hwnd, title);
    if (g_progress) {
        SendMessageW(g_progress, PBM_SETPOS, (WPARAM)g_progress_pct, 0);
    }
    InvalidateRect(hwnd, NULL, FALSE);
}

static DWORD WINAPI Win32ComputeWorkerProc(LPVOID param) {
    WorkerJob* job = (WorkerJob*)param;
    DWORD tid = GetCurrentThreadId();
    job->worker_tid = tid;

    DWORD sum = 0;
    DWORD n = job->input_n ? job->input_n : 100;
    for (DWORD i = 1; i <= n; ++i) {
        sum += i * i;
        if (job->hwnd && (i == n / 4 || i == n / 2 || i == (3 * n) / 4 || i == n)) {
            DWORD pct = (i * 100) / n;
            PostMessageW(job->hwnd, WM_WORKER_PROGRESS, (WPARAM)pct, (LPARAM)sum);
        }
    }
    job->computed_sum = sum;

    EnterCriticalSection(&g_lock);
    g_last_worker_tid = tid;
    g_last_computed_sum = sum;
    g_completed_jobs++;
    LeaveCriticalSection(&g_lock);

    if (job->done_event) {
        SetEvent(job->done_event);
    }
    if (job->hwnd) {
        PostMessageW(job->hwnd, WM_WORKER_DONE, (WPARAM)tid, (LPARAM)sum);
    }
    return 42 + job->job_id;
}

static unsigned __stdcall CrtFibonacciWorkerProc(void* param) {
    WorkerJob* job = (WorkerJob*)param;
    DWORD tid = GetCurrentThreadId();
    job->worker_tid = tid;

    DWORD n = job->input_n ? job->input_n : 20;
    DWORD a = 0;
    DWORD b = 1;
    for (DWORD i = 0; i < n; ++i) {
        DWORD next = a + b;
        a = b;
        b = next;
    }
    job->computed_sum = a;

    EnterCriticalSection(&g_lock);
    g_last_worker_tid = tid;
    g_last_computed_sum = a;
    g_completed_jobs++;
    LeaveCriticalSection(&g_lock);

    if (job->done_event) {
        SetEvent(job->done_event);
    }
    if (job->hwnd) {
        PostMessageW(job->hwnd, WM_WORKER_PROGRESS, 100, (LPARAM)a);
        PostMessageW(job->hwnd, WM_WORKER_DONE, (WPARAM)tid, (LPARAM)a);
    }
    return (unsigned)a;
}

static void RunWin32WorkerJob(HWND hwnd, DWORD job_id, DWORD n) {
    WorkerJob job = {};
    job.hwnd = hwnd;
    job.done_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    job.job_id = job_id;
    job.input_n = n;

    DWORD spawned_tid = 0;
    HANDLE h_thread = CreateThread(
        NULL,
        0,
        Win32ComputeWorkerProc,
        &job,
        0,
        &spawned_tid
    );

    if (!h_thread) {
        AddLogLine(L"[thread-sample] ERROR: CreateThread returned NULL");
        if (job.done_event) {
            CloseHandle(job.done_event);
        }
        return;
    }

    WaitForSingleObject(job.done_event, 5000);
    WaitForSingleObject(h_thread, 5000);

    DWORD exit_code = 0;
    GetExitCodeThread(h_thread, &exit_code);
    g_last_exit_code = exit_code;
    g_progress_pct = 100;

    CloseHandle(h_thread);
    CloseHandle(job.done_event);

    _snwprintf_s(
        g_status_banner,
        _countof(g_status_banner),
        _TRUNCATE,
        L"CreateThread Job #%lu OK: WorkerTID=%lu (MainTID=%lu), Sum(1..%lu^2)=%lu, ExitCode=%lu",
        (unsigned long)job_id,
        (unsigned long)job.worker_tid,
        (unsigned long)g_main_tid,
        (unsigned long)n,
        (unsigned long)job.computed_sum,
        (unsigned long)exit_code
    );
    AddLogLine(g_status_banner);
    UpdateWindowTitleAndRefresh(hwnd);
}

static void RunCrtBeginThreadExJob(HWND hwnd, DWORD fib_index) {
    WorkerJob job = {};
    job.hwnd = hwnd;
    job.done_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    job.job_id = 200;
    job.input_n = fib_index;

    unsigned thrd_addr = 0;
    uintptr_t h_raw = _beginthreadex(
        NULL,
        0,
        CrtFibonacciWorkerProc,
        &job,
        0,
        &thrd_addr
    );

    if (!h_raw) {
        AddLogLine(L"[thread-sample] ERROR: _beginthreadex returned 0");
        if (job.done_event) {
            CloseHandle(job.done_event);
        }
        return;
    }

    HANDLE h_thread = (HANDLE)h_raw;
    WaitForSingleObject(job.done_event, 5000);
    WaitForSingleObject(h_thread, 5000);

    DWORD exit_code = 0;
    GetExitCodeThread(h_thread, &exit_code);
    g_last_exit_code = exit_code;
    g_progress_pct = 100;

    CloseHandle(h_thread);
    CloseHandle(job.done_event);

    _snwprintf_s(
        g_status_banner,
        _countof(g_status_banner),
        _TRUNCATE,
        L"_beginthreadex OK: WorkerTID=%lu, Fib(%lu)=%lu, ExitCode=%lu",
        (unsigned long)job.worker_tid,
        (unsigned long)fib_index,
        (unsigned long)job.computed_sum,
        (unsigned long)exit_code
    );
    AddLogLine(g_status_banner);
    UpdateWindowTitleAndRefresh(hwnd);
}

static void RunParallelBatch(HWND hwnd) {
    WorkerJob jobs[4] = {};
    HANDLE handles[4] = {};

    for (DWORD i = 0; i < 4; ++i) {
        jobs[i].hwnd = NULL;
        jobs[i].done_event = NULL;
        jobs[i].job_id = 10 + i;
        jobs[i].input_n = (i + 1) * 25;
        DWORD tid = 0;
        handles[i] = CreateThread(NULL, 0, Win32ComputeWorkerProc, &jobs[i], 0, &tid);
    }

    WaitForMultipleObjects(4, handles, TRUE, 5000);

    DWORD total_sum = 0;
    for (DWORD i = 0; i < 4; ++i) {
        DWORD code = 0;
        GetExitCodeThread(handles[i], &code);
        g_last_exit_code = code;
        total_sum += jobs[i].computed_sum;
        CloseHandle(handles[i]);
    }

    g_progress_pct = 100;
    _snwprintf_s(
        g_status_banner,
        _countof(g_status_banner),
        _TRUNCATE,
        L"4 Parallel Workers Finished (WaitForMultipleObjects): CombinedSum=%lu, TotalJobs=%lu",
        (unsigned long)total_sum,
        (unsigned long)g_completed_jobs
    );
    AddLogLine(g_status_banner);
    UpdateWindowTitleAndRefresh(hwnd);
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

    RECT card = {16, 102, w - 16, 250};
    HBRUSH card_brush = CreateSolidBrush(RGB(28, 36, 48));
    FillRect(mem_dc, &card, card_brush);
    DeleteObject(card_brush);

    HPEN accent_pen = CreatePen(PS_SOLID, 2, RGB(88, 166, 255));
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

    lf.lfHeight = -16;
    lf.lfWeight = FW_NORMAL;
    HFONT body_font = CreateFontIndirectW(&lf);

    HGDIOBJ old_font = SelectObject(mem_dc, header_font);
    SetBkMode(mem_dc, TRANSPARENT);
    SetTextColor(mem_dc, RGB(121, 192, 255));

    const wchar_t* header = L"Rung 9: Real Guest Multi-Threading (CreateThread + _beginthreadex + Sync)";
    TextOutW(mem_dc, 28, 114, header, lstrlenW(header));

    SelectObject(mem_dc, body_font);
    SetTextColor(mem_dc, RGB(230, 237, 243));

    wchar_t line1[256];
    _snwprintf_s(
        line1,
        _countof(line1),
        _TRUNCATE,
        L"Main GUI Thread ID: %lu  |  Last Worker Thread ID: %lu  |  Distinct OS Threads: %s",
        (unsigned long)g_main_tid,
        (unsigned long)g_last_worker_tid,
        (g_last_worker_tid != 0 && g_last_worker_tid != g_main_tid) ? L"YES (VERIFIED)" : L"PENDING"
    );
    TextOutW(mem_dc, 28, 146, line1, lstrlenW(line1));

    wchar_t line2[256];
    _snwprintf_s(
        line2,
        _countof(line2),
        _TRUNCATE,
        L"Completed Worker Jobs: %lu  |  Last Result: %lu  |  Last GetExitCodeThread: %lu",
        (unsigned long)g_completed_jobs,
        (unsigned long)g_last_computed_sum,
        (unsigned long)g_last_exit_code
    );
    TextOutW(mem_dc, 28, 174, line2, lstrlenW(line2));

    SetTextColor(mem_dc, RGB(126, 231, 135));
    TextOutW(mem_dc, 28, 206, g_status_banner, lstrlenW(g_status_banner));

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
        INITCOMMONCONTROLSEX icc = {sizeof(INITCOMMONCONTROLSEX), ICC_PROGRESS_CLASS};
        InitCommonControlsEx(&icc);

        LOGFONTW lf = {};
        lf.lfHeight = -15;
        lf.lfWeight = FW_NORMAL;
        lf.lfCharSet = DEFAULT_CHARSET;
        _snwprintf_s(lf.lfFaceName, _countof(lf.lfFaceName), _TRUNCATE, L"Segoe UI");
        g_ui_font = CreateFontIndirectW(&lf);

        HWND btn1 = CreateWindowExW(
            0, L"BUTTON", L"Spawn Win32 Worker (CreateThread)",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            16, 16, 240, 32, hwnd, (HMENU)(INT_PTR)IDC_BTN_WIN32_THREAD, g_hinst, NULL
        );
        HWND btn2 = CreateWindowExW(
            0, L"BUTTON", L"Spawn CRT Worker (_beginthreadex)",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            266, 16, 245, 32, hwnd, (HMENU)(INT_PTR)IDC_BTN_CRT_THREAD, g_hinst, NULL
        );
        HWND btn3 = CreateWindowExW(
            0, L"BUTTON", L"Run 4 Parallel Workers",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            521, 16, 220, 32, hwnd, (HMENU)(INT_PTR)IDC_BTN_PARALLEL_BATCH, g_hinst, NULL
        );

        g_progress = CreateWindowExW(
            0, PROGRESS_CLASSW, L"",
            WS_CHILD | WS_VISIBLE,
            16, 58, 725, 28, hwnd, (HMENU)(INT_PTR)IDC_PROGRESS_BAR, g_hinst, NULL
        );
        SendMessageW(g_progress, PBM_SETRANGE, 0, MAKELPARAM(0, 100));

        g_log_list = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"LISTBOX", L"",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | LBS_NOTIFY,
            16, 264, 725, 195, hwnd, (HMENU)(INT_PTR)IDC_LOG_LIST, g_hinst, NULL
        );

        if (g_ui_font) {
            SendMessageW(btn1, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
            SendMessageW(btn2, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
            SendMessageW(btn3, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
            SendMessageW(g_log_list, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
        }

        // Automatically run an initial worker thread on startup to verify CreateThread + WaitForSingleObject
        RunWin32WorkerJob(hwnd, 1, 100);
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(wparam);
        if (id == IDC_BTN_WIN32_THREAD) {
            RunWin32WorkerJob(hwnd, g_completed_jobs + 1, 100 + g_completed_jobs * 10);
            return 0;
        }
        if (id == IDC_BTN_CRT_THREAD) {
            RunCrtBeginThreadExJob(hwnd, 20 + (g_completed_jobs % 10));
            return 0;
        }
        if (id == IDC_BTN_PARALLEL_BATCH) {
            RunParallelBatch(hwnd);
            return 0;
        }
        break;
    }

    case WM_WORKER_PROGRESS:
        g_progress_pct = (DWORD)wparam;
        if (g_progress) {
            SendMessageW(g_progress, PBM_SETPOS, wparam, 0);
        }
        return 0;

    case WM_WORKER_DONE:
        InvalidateRect(hwnd, NULL, FALSE);
        return 0;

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
        write_log(L"[thread-sample] WM_DESTROY -> PostQuitMessage(0)\n");
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    g_hinst = hInstance;
    g_main_tid = GetCurrentThreadId();
    InitializeCriticalSection(&g_lock);

    write_log(L"[thread-sample] starting Rung 9 Multi-Threading sample\n");

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.lpszClassName = L"MeadRung9ThreadWindowClass";

    if (!RegisterClassExW(&wc)) {
        DeleteCriticalSection(&g_lock);
        return 1;
    }

    HWND hwnd = CreateWindowExW(
        0,
        wc.lpszClassName,
        L"mead Rung 9 Multi-Threading (CreateThread + _beginthreadex)",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        775,
        520,
        NULL,
        NULL,
        hInstance,
        NULL
    );

    if (!hwnd) {
        DeleteCriticalSection(&g_lock);
        return 2;
    }

    ShowWindow(hwnd, nCmdShow ? nCmdShow : SW_SHOWDEFAULT);
    UpdateWindow(hwnd);

    MSG msg = {};
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    DeleteCriticalSection(&g_lock);
    return (int)msg.wParam;
}
