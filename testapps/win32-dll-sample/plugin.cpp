#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <wchar.h>

static HMODULE g_plugin_hmodule = NULL;
static DWORD g_attach_count = 0;
static int g_call_count = 0;

extern "C" __declspec(dllexport) int WINAPI PluginComputeChecksum(const wchar_t* text, int multiplier) {
    g_call_count++;
    if (!text) {
        return 0;
    }
    unsigned int acc = 2166136261u;
    int len = lstrlenW(text);
    for (int i = 0; i < len; ++i) {
        acc ^= (unsigned int)text[i];
        acc *= 16777619u;
    }
    int folded = (int)((acc & 0x7FFF) + 100);
    return folded * (multiplier > 0 ? multiplier : 1);
}

extern "C" __declspec(dllexport) int WINAPI PluginFormatReport(
    const wchar_t* input,
    int checksum,
    wchar_t* out_buf,
    int out_cap
) {
    g_call_count++;
    if (!out_buf || out_cap <= 0) {
        return 0;
    }
    wchar_t dll_path[MAX_PATH] = L"";
    GetModuleFileNameW(g_plugin_hmodule, dll_path, _countof(dll_path));

    const wchar_t* file_part = dll_path;
    for (const wchar_t* p = dll_path; *p; ++p) {
        if (*p == L'\\' || *p == L'/') {
            file_part = p + 1;
        }
    }

    DWORD pid = GetCurrentProcessId();
    DWORD tid = GetCurrentThreadId();
    _snwprintf_s(
        out_buf,
        (size_t)out_cap,
        _TRUNCATE,
        L"[%s @ 0x%p] PID=%lu TID=%lu Calls=%d Input='%s' -> Checksum=%d",
        file_part[0] ? file_part : L"mead-plugin.dll",
        (void*)g_plugin_hmodule,
        (unsigned long)pid,
        (unsigned long)tid,
        g_call_count,
        input ? input : L"",
        checksum
    );
    return lstrlenW(out_buf);
}

extern "C" __declspec(dllexport) int WINAPI PluginGetCallCount(void) {
    return g_call_count;
}

extern "C" __declspec(dllexport) int WINAPI PluginTransformByOrdinal(int x) {
    g_call_count++;
    return (x * 7) + 1337 + (int)g_attach_count;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        g_plugin_hmodule = (HMODULE)hinstDLL;
        g_attach_count++;
        DisableThreadLibraryCalls(hinstDLL);
    }
    return TRUE;
}
