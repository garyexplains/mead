#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commdlg.h>
#include <stdlib.h>
#include <wchar.h>

enum ControlId {
    IDC_MAIN_EDIT = 1001,
    IDC_STATUS_STATIC = 1002,

    IDM_FILE_NEW = 2001,
    IDM_FILE_OPEN = 2002,
    IDM_FILE_SAVE = 2003,
    IDM_FILE_SAVE_AS = 2004,
    IDM_FILE_EXIT = 2005,
    IDM_EDIT_UNDO = 2101,
    IDM_EDIT_CUT = 2102,
    IDM_EDIT_COPY = 2103,
    IDM_EDIT_PASTE = 2104,
    IDM_EDIT_DELETE = 2105,
    IDM_EDIT_SELECT_ALL = 2106,
    IDM_FORMAT_WRAP = 2201,
    IDM_HELP_ABOUT = 2301
};

static HANDLE g_stdout = NULL;
static HFONT g_editor_font = NULL;
static HMENU g_wrap_menu = NULL;
static HWND g_edit = NULL;
static HWND g_status = NULL;

static BOOL g_word_wrap = TRUE;
static wchar_t g_file_name[MAX_PATH] = L"Untitled";
static wchar_t g_status_text[160] = L"Ln 1, Col 1";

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

static void UpdateTitleAndStatus(HWND hwnd) {
    wchar_t title[MAX_PATH + 64];
    _snwprintf_s(
        title,
        _countof(title),
        _TRUNCATE,
        L"%s%s - Notepad (mead clone)",
        g_file_name,
        g_word_wrap ? L"" : L" [No Wrap]"
    );
    SetWindowTextW(hwnd, title);

    DWORD sel_start = 0;
    DWORD sel_end = 0;
    SendMessageW(g_edit, EM_GETSEL, (WPARAM)&sel_start, (LPARAM)&sel_end);

    int line_index = (int)SendMessageW(g_edit, EM_LINEFROMCHAR, (WPARAM)sel_start, 0);
    int col = (int)sel_start - (int)SendMessageW(g_edit, EM_LINEINDEX, (WPARAM)line_index, 0);
    _snwprintf_s(
        g_status_text,
        _countof(g_status_text),
        _TRUNCATE,
        L"Ln %d, Col %d | Sel %d chars | %s",
        line_index + 1,
        col + 1,
        (int)(sel_end - sel_start),
        g_word_wrap ? L"Wrap" : L"No Wrap"
    );
    SetDlgItemTextW(hwnd, IDC_STATUS_STATIC, g_status_text);
}

static void NewDocument(HWND hwnd) {
    SetWindowTextW(g_edit, L"");
    lstrcpynW(g_file_name, L"Untitled", _countof(g_file_name));
    UpdateTitleAndStatus(hwnd);
    write_log(L"[notepad-clone] FILE -> New document\n");
}

static void OpenDocument(HWND hwnd) {
    OPENFILENAMEW ofn = {};
    wchar_t path[MAX_PATH] = L"";
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"Text Documents (*.txt)\0*.txt\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = path;
    ofn.nMaxFile = _countof(path);
    ofn.lpstrTitle = L"Open (mead clone)";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (!GetOpenFileNameW(&ofn)) {
        return;
    }

    HANDLE file = CreateFileW(
        path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL
    );
    if (file == INVALID_HANDLE_VALUE) {
        MessageBoxW(hwnd, L"Cannot open file.", L"Notepad (mead clone)", MB_ICONERROR);
        return;
    }
    char buffer[64 * 1024];
    DWORD read = 0;
    ReadFile(file, buffer, sizeof(buffer) - 1, &read, NULL);
    CloseHandle(file);
    buffer[read] = '\0';

    int wchars = MultiByteToWideChar(CP_UTF8, 0, buffer, (int)read, NULL, 0);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, ((size_t)wchars + 1) * sizeof(wchar_t));
    if (!mem) {
        return;
    }
    wchar_t* wide = (wchar_t*)GlobalLock(mem);
    MultiByteToWideChar(CP_UTF8, 0, buffer, (int)read, wide, wchars);
    wide[wchars] = 0;
    GlobalUnlock(mem);
    SetWindowTextW(g_edit, wide);
    GlobalFree(mem);

    lstrcpynW(g_file_name, path, _countof(g_file_name));
    UpdateTitleAndStatus(hwnd);

    wchar_t log[300];
    _snwprintf_s(
        log, _countof(log), _TRUNCATE,
        L"[notepad-clone] OPEN -> %s (%lu bytes)\n", path, (unsigned long)read
    );
    write_log(log);
}

static void SaveDocument(HWND hwnd, BOOL save_as) {
    wchar_t path[MAX_PATH];
    lstrcpynW(path, g_file_name, _countof(path));
    if (save_as || lstrcmpW(path, L"Untitled") == 0) {
        OPENFILENAMEW ofn = {};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = hwnd;
        ofn.lpstrFilter = L"Text Documents (*.txt)\0*.txt\0All Files (*.*)\0*.*\0";
        ofn.lpstrFile = path;
        ofn.nMaxFile = _countof(path);
        ofn.lpstrTitle = L"Save As (mead clone)";
        ofn.lpstrDefExt = L"txt";
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
        if (!GetSaveFileNameW(&ofn)) {
            return;
        }
    }

    int length = GetWindowTextLengthW(g_edit);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, ((size_t)length + 1) * sizeof(wchar_t));
    if (!mem) {
        return;
    }
    wchar_t* wide = (wchar_t*)GlobalLock(mem);
    GetWindowTextW(g_edit, wide, length + 1);
    GlobalUnlock(mem);

    int bytes = WideCharToMultiByte(CP_UTF8, 0, wide, length, NULL, 0, NULL, NULL);
    HGLOBAL utf8 = GlobalAlloc(GMEM_MOVEABLE, (size_t)bytes + 1);
    if (utf8) {
        char* narrow = (char*)GlobalLock(utf8);
        WideCharToMultiByte(CP_UTF8, 0, wide, length, narrow, bytes, NULL, NULL);
        narrow[bytes] = '\0';
        GlobalUnlock(utf8);

        HANDLE file = CreateFileW(
            path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL
        );
        if (file != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(file, narrow, (DWORD)bytes, &written, NULL);
            CloseHandle(file);
            lstrcpynW(g_file_name, path, _countof(g_file_name));
            UpdateTitleAndStatus(hwnd);

            wchar_t log[300];
            _snwprintf_s(
                log, _countof(log), _TRUNCATE,
                L"[notepad-clone] SAVE -> %s (%d bytes)\n", path, bytes
            );
            write_log(log);
        } else {
            MessageBoxW(hwnd, L"Cannot save file.", L"Notepad (mead clone)", MB_ICONERROR);
        }
    }
    GlobalFree(utf8);
    GlobalFree(mem);
}

static void ApplyEditorCommand(HWND hwnd, int id) {
    switch (id) {
        case IDM_EDIT_UNDO:
            SendMessageW(g_edit, EM_UNDO, 0, 0);
            write_log(L"[notepad-clone] EDIT -> Undo\n");
            break;
        case IDM_EDIT_CUT:
            SendMessageW(g_edit, WM_CUT, 0, 0);
            write_log(L"[notepad-clone] EDIT -> Cut\n");
            break;
        case IDM_EDIT_COPY:
            SendMessageW(g_edit, WM_COPY, 0, 0);
            write_log(L"[notepad-clone] EDIT -> Copy\n");
            break;
        case IDM_EDIT_PASTE:
            SendMessageW(g_edit, WM_PASTE, 0, 0);
            write_log(L"[notepad-clone] EDIT -> Paste\n");
            break;
        case IDM_EDIT_DELETE:
            SendMessageW(g_edit, WM_CLEAR, 0, 0);
            write_log(L"[notepad-clone] EDIT -> Delete\n");
            break;
        case IDM_EDIT_SELECT_ALL:
            SendMessageW(g_edit, EM_SETSEL, 0, -1);
            write_log(L"[notepad-clone] EDIT -> Select All\n");
            break;
        case IDM_FORMAT_WRAP:
            g_word_wrap = !g_word_wrap;
            CheckMenuItem(
                g_wrap_menu,
                IDM_FORMAT_WRAP,
                MF_BYCOMMAND | (g_word_wrap ? MF_CHECKED : MF_UNCHECKED)
            );
            SetWindowLongPtrW(
                g_edit,
                GWL_STYLE,
                WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_LEFT | ES_MULTILINE | ES_AUTOVSCROLL |
                (g_word_wrap ? 0 : (ES_AUTOHSCROLL | WS_HSCROLL))
            );
            write_log(L"[notepad-clone] FORMAT -> Word wrap toggled\n");
            break;
        case IDM_HELP_ABOUT:
            MessageBoxW(
                hwnd,
                L"Win32 Notepad clone for mead.\nStandard USER32/GDI32 surface, no external DLLs.",
                L"About Notepad (mead clone)",
                MB_OK | MB_ICONINFORMATION
            );
            break;
    }
    UpdateTitleAndStatus(hwnd);
}

static void BuildMenu(HWND hwnd) {
    HMENU menubar = CreateMenu();
    HMENU file_menu = CreatePopupMenu();
    HMENU edit_menu = CreatePopupMenu();
    HMENU format_menu = CreatePopupMenu();
    HMENU help_menu = CreatePopupMenu();
    g_wrap_menu = format_menu;

    AppendMenuW(file_menu, MF_STRING, IDM_FILE_NEW, L"&New");
    AppendMenuW(file_menu, MF_STRING, IDM_FILE_OPEN, L"&Open...");
    AppendMenuW(file_menu, MF_STRING, IDM_FILE_SAVE, L"&Save");
    AppendMenuW(file_menu, MF_STRING, IDM_FILE_SAVE_AS, L"Save &As...");
    AppendMenuW(file_menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(file_menu, MF_STRING, IDM_FILE_EXIT, L"E&xit");

    AppendMenuW(edit_menu, MF_STRING, IDM_EDIT_UNDO, L"&Undo");
    AppendMenuW(edit_menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(edit_menu, MF_STRING, IDM_EDIT_CUT, L"Cu&t");
    AppendMenuW(edit_menu, MF_STRING, IDM_EDIT_COPY, L"&Copy");
    AppendMenuW(edit_menu, MF_STRING, IDM_EDIT_PASTE, L"&Paste");
    AppendMenuW(edit_menu, MF_STRING, IDM_EDIT_DELETE, L"De&lete");
    AppendMenuW(edit_menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(edit_menu, MF_STRING, IDM_EDIT_SELECT_ALL, L"Select &All");

    AppendMenuW(format_menu, MF_STRING | MF_CHECKED, IDM_FORMAT_WRAP, L"&Word Wrap");
    AppendMenuW(help_menu, MF_STRING, IDM_HELP_ABOUT, L"&About");

    AppendMenuW(menubar, MF_POPUP, (UINT_PTR)file_menu, L"&File");
    AppendMenuW(menubar, MF_POPUP, (UINT_PTR)edit_menu, L"&Edit");
    AppendMenuW(menubar, MF_POPUP, (UINT_PTR)format_menu, L"F&ormat");
    AppendMenuW(menubar, MF_POPUP, (UINT_PTR)help_menu, L"&Help");

    SetMenu(hwnd, menubar);
    DrawMenuBar(hwnd);
}

static LRESULT CALLBACK NotepadCloneWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE: {
            HINSTANCE hinst = ((LPCREATESTRUCTW)lp)->hInstance;
            BuildMenu(hwnd);

            g_editor_font = CreateFontW(
                -17, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas"
            );
            g_edit = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL |
                ES_LEFT | ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL,
                0, 0, 800, 480, hwnd,
                (HMENU)(INT_PTR)IDC_MAIN_EDIT, hinst, NULL
            );
            if (g_edit && g_editor_font) {
                SendMessageW(g_edit, WM_SETFONT, (WPARAM)g_editor_font, TRUE);
            }

            g_status = CreateWindowExW(
                0, L"STATIC", g_status_text,
                WS_CHILD | WS_VISIBLE | SS_LEFT | WS_BORDER,
                0, 480, 800, 24, hwnd,
                (HMENU)(INT_PTR)IDC_STATUS_STATIC, hinst, NULL
            );
            if (g_status && g_editor_font) {
                SendMessageW(g_status, WM_SETFONT, (WPARAM)g_editor_font, TRUE);
            }
            SetFocus(g_edit);
            write_log(L"[notepad-clone] WM_CREATE: menu bar, EDIT, and status STATIC installed\n");
            return 0;
        }

        case WM_SIZE: {
            int width = LOWORD(lp);
            int height = HIWORD(lp);
            if (g_edit) {
                MoveWindow(g_edit, 0, 0, width, height - 24, TRUE);
            }
            if (g_status) {
                MoveWindow(g_status, 0, height - 24, width, 24, TRUE);
            }
            return 0;
        }

        case WM_SETFOCUS:
            SetFocus(g_edit);
            return 0;

        case WM_COMMAND: {
            int id = LOWORD(wp);
            int notification = HIWORD(wp);
            switch (id) {
                case IDM_FILE_NEW: NewDocument(hwnd); break;
                case IDM_FILE_OPEN: OpenDocument(hwnd); break;
                case IDM_FILE_SAVE: SaveDocument(hwnd, FALSE); break;
                case IDM_FILE_SAVE_AS: SaveDocument(hwnd, TRUE); break;
                case IDM_FILE_EXIT: DestroyWindow(hwnd); break;
                case IDM_EDIT_UNDO:
                case IDM_EDIT_CUT:
                case IDM_EDIT_COPY:
                case IDM_EDIT_PASTE:
                case IDM_EDIT_DELETE:
                case IDM_EDIT_SELECT_ALL:
                case IDM_FORMAT_WRAP:
                case IDM_HELP_ABOUT:
                    ApplyEditorCommand(hwnd, id);
                    break;
                default:
                    if (id == IDC_MAIN_EDIT &&
                        (notification == EN_CHANGE || notification == EN_UPDATE)) {
                        UpdateTitleAndStatus(hwnd);
                    }
                    break;
            }
            return 0;
        }

        case WM_CLOSE:
            write_log(L"[notepad-clone] WM_CLOSE: destroying window\n");
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            if (g_editor_font) {
                DeleteObject(g_editor_font);
                g_editor_font = NULL;
            }
            write_log(L"[notepad-clone] WM_DESTROY: posting WM_QUIT\n");
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE, PWSTR, int cmd_show) {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    write_log(L"[notepad-clone] starting Win32 Notepad clone\n");

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = NotepadCloneWndProc;
    wc.hInstance = hinst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"MeadNotepadCloneClass";

    if (!RegisterClassExW(&wc)) {
        write_log(L"[notepad-clone] ERROR: RegisterClassExW failed\n");
        return 1;
    }

    HWND hwnd = CreateWindowExW(
        0,
        wc.lpszClassName,
        L"Untitled - Notepad (mead clone)",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        840,
        560,
        NULL,
        NULL,
        hinst,
        NULL
    );
    if (!hwnd) {
        write_log(L"[notepad-clone] ERROR: CreateWindowExW failed\n");
        return 2;
    }

    ShowWindow(hwnd, cmd_show ? cmd_show : SW_SHOW);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    write_log(L"[notepad-clone] exited cleanly\n");
    return (int)msg.wParam;
}
