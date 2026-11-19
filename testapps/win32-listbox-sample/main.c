#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdbool.h>

enum {
    ID_LIST = 100,
    ID_STATUS,
    ID_ADD,
    ID_DELETE,
    ID_TOP,
    ID_CLEAR,
};

static HWND list_box;
static HWND status;
static HFONT list_font;
static bool list_checks_passed;
static unsigned next_item = 25;

static void Log(const wchar_t* text) {
    DWORD written;
    WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), text, lstrlenW(text), &written, NULL);
}

static wchar_t* Append(wchar_t* out, const wchar_t* text) {
    while (*text) {
        *out++ = *text++;
    }
    *out = L'\0';
    return out;
}

static wchar_t* AppendNumber(wchar_t* out, unsigned number) {
    wchar_t digits[10];
    unsigned count = 0;
    do {
        digits[count++] = (wchar_t)(L'0' + number % 10);
        number /= 10;
    } while (number);
    while (count) {
        *out++ = digits[--count];
    }
    *out = L'\0';
    return out;
}

static LRESULT AddNumberedItem(unsigned number) {
    wchar_t item[40];
    wchar_t* out = item;
    out = Append(out, L"Item ");
    if (number < 10) {
        out = Append(out, L"0");
    }
    AppendNumber(out, number);
    return SendMessageW(list_box, LB_ADDSTRING, 0, (LPARAM)item);
}

static void UpdateStatus(void) {
    wchar_t text[100];
    wchar_t* out = text;
    out = Append(out, L"Items: ");
    out = AppendNumber(out, (unsigned)SendMessageW(list_box, LB_GETCOUNT, 0, 0));
    out = Append(out, L" | Selected: ");
    LRESULT index = SendMessageW(list_box, LB_GETCURSEL, 0, 0);
    if (index == LB_ERR) {
        Append(out, L"None");
    } else {
        wchar_t item[40];
        SendMessageW(list_box, LB_GETTEXT, (WPARAM)index, (LPARAM)item);
        Append(out, item);
    }
    SetWindowTextW(status, text);
}

static bool SeedAndCheckList(void) {
    for (unsigned i = 1; i <= 24; ++i) {
        if (AddNumberedItem(i) != (LRESULT)(i - 1)) {
            return false;
        }
    }
    const wchar_t* temporary = L"Temporary";
    if (SendMessageW(list_box, LB_INSERTSTRING, 1, (LPARAM)temporary) != 1 ||
        SendMessageW(list_box, LB_GETCOUNT, 0, 0) != 25 ||
        SendMessageW(list_box, LB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)L"temporary") != 1 ||
        SendMessageW(list_box, LB_GETTEXTLEN, 1, 0) != lstrlenW(temporary)) {
        return false;
    }
    wchar_t actual[40];
    if (SendMessageW(list_box, LB_GETTEXT, 1, (LPARAM)actual) != lstrlenW(temporary) ||
        lstrcmpW(actual, temporary) != 0 ||
        SendMessageW(list_box, LB_DELETESTRING, 1, 0) != 24 ||
        SendMessageW(list_box, LB_SETTOPINDEX, 4, 0) != 0 ||
        SendMessageW(list_box, LB_GETTOPINDEX, 0, 0) != 4 ||
        SendMessageW(list_box, LB_SETCURSEL, 0, 0) != 0 ||
        SendMessageW(list_box, LB_GETCURSEL, 0, 0) != 0) {
        return false;
    }
    return true;
}

static LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wp, LPARAM lp) {
    switch (message) {
    case WM_CREATE: {
        HINSTANCE instance = ((const CREATESTRUCTW*)lp)->hInstance;
        list_box = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"LISTBOX", L"",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT,
            12, 52, 496, 280, window, (HMENU)(UINT_PTR)ID_LIST, instance, NULL);
        status = CreateWindowExW(
            0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | WS_BORDER,
            12, 344, 496, 30, window, (HMENU)(UINT_PTR)ID_STATUS, instance, NULL);
        list_font = CreateFontW(
            -17, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY,
            DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
        if (list_font) {
            SendMessageW(list_box, WM_SETFONT, (WPARAM)list_font, TRUE);
        }
        const wchar_t* labels[] = {L"Add Item", L"Delete Selected", L"Scroll to Top", L"Clear"};
        const UINT ids[] = {ID_ADD, ID_DELETE, ID_TOP, ID_CLEAR};
        for (unsigned i = 0; i < 4; ++i) {
            CreateWindowExW(0, L"BUTTON", labels[i], WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                12 + 125 * i, 12, 117, 29, window, (HMENU)(UINT_PTR)ids[i], instance, NULL);
        }
        list_checks_passed = list_box && status && SeedAndCheckList();
        if (!list_checks_passed) {
            Log(L"[listbox-sample] list message self-test failed\n");
            return -1;
        }
        Log(L"[listbox-sample] list message self-test passed\n");
        SetFocus(list_box);
        UpdateStatus();
        return 0;
    }
    case WM_SIZE: {
        const int width = LOWORD(lp);
        const int height = HIWORD(lp);
        MoveWindow(list_box, 12, 52, width - 24, height - 96, TRUE);
        MoveWindow(status, 12, height - 36, width - 24, 24, TRUE);
        return 0;
    }
    case WM_SETFOCUS:
        SetFocus(list_box);
        return 0;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case ID_ADD: {
            LRESULT index = AddNumberedItem(next_item++);
            if (index >= 0) {
                SendMessageW(list_box, LB_SETCURSEL, (WPARAM)index, 0);
            }
            Log(L"[listbox-sample] added row\n");
            break;
        }
        case ID_DELETE: {
            LRESULT index = SendMessageW(list_box, LB_GETCURSEL, 0, 0);
            if (index >= 0) {
                SendMessageW(list_box, LB_DELETESTRING, (WPARAM)index, 0);
                Log(L"[listbox-sample] deleted selected row\n");
            }
            break;
        }
        case ID_TOP:
            SendMessageW(list_box, LB_SETTOPINDEX, 0, 0);
            Log(L"[listbox-sample] scrolled to top\n");
            break;
        case ID_CLEAR:
            SendMessageW(list_box, LB_RESETCONTENT, 0, 0);
            Log(L"[listbox-sample] cleared list\n");
            break;
        case ID_LIST:
            if (HIWORD(wp) == LBN_SELCHANGE) {
                Log(L"[listbox-sample] selection changed\n");
            }
            break;
        default:
            return 0;
        }
        SetFocus(list_box);
        UpdateStatus();
        return 0;
    case WM_DESTROY:
        if (list_font) {
            DeleteObject(list_font);
        }
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wp, lp);
}

void SampleEntry(void) {
    const wchar_t* class_name = L"MeadListBoxSampleClass";
    HINSTANCE instance = GetModuleHandleW(NULL);
    WNDCLASSEXW wc;
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WindowProc;
    wc.cbClsExtra = 0;
    wc.cbWndExtra = 0;
    wc.hInstance = instance;
    wc.hIcon = NULL;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(UINT_PTR)(COLOR_BTNFACE + 1);
    wc.lpszMenuName = NULL;
    wc.lpszClassName = class_name;
    wc.hIconSm = NULL;
    if (!RegisterClassExW(&wc)) {
        ExitProcess(1);
    }
    HWND window = CreateWindowExW(
        0, class_name, L"Mead Win32 List Box Sample", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        CW_USEDEFAULT, CW_USEDEFAULT, 520, 392, NULL, NULL, instance, NULL);
    if (!window || !list_checks_passed) {
        ExitProcess(2);
    }
    ShowWindow(window, SW_SHOW);
    UpdateWindow(window);
    MSG message;
    message.wParam = 0;
    BOOL result;
    while ((result = GetMessageW(&message, NULL, 0, 0)) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    ExitProcess(result < 0 ? 3 : (UINT)message.wParam);
}
