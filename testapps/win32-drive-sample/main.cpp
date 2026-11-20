#ifdef _WIN32
#include <windows.h>
#define GUEST_CALL
#define WIN_TEXT(s) L##s
#else
// The Linux build uses the same Windows x64 ABI without Windows headers.
#define GUEST_CALL __attribute__((ms_abi))
#define WIN_TEXT(s) u##s
using BOOL = int;
using DWORD = unsigned int;
using HANDLE = void*;
extern "C" {
BOOL GUEST_CALL CreateDirectoryW(const char16_t*, void*);
DWORD GUEST_CALL GetLastError();
HANDLE GUEST_CALL CreateFileW(const char16_t*, DWORD, DWORD, void*, DWORD, DWORD, HANDLE);
BOOL GUEST_CALL WriteFile(HANDLE, const void*, DWORD, DWORD*, void*);
BOOL GUEST_CALL CloseHandle(HANDLE);
[[noreturn]] void GUEST_CALL ExitProcess(DWORD);
}
constexpr DWORD ERROR_ALREADY_EXISTS = 183;
constexpr DWORD GENERIC_WRITE = 0x40000000;
constexpr DWORD CREATE_ALWAYS = 2;
constexpr DWORD FILE_ATTRIBUTE_NORMAL = 0x80;
#define INVALID_HANDLE_VALUE ((HANDLE)(-1LL))
#endif

extern "C" void GUEST_CALL entry() {
    if (!CreateDirectoryW(WIN_TEXT("C:\\MeadDriveSample"), nullptr) &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
        ExitProcess(1);
    }

    const HANDLE file = CreateFileW(
        WIN_TEXT("C:\\MeadDriveSample\\hello.txt"),
        GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        ExitProcess(2);
    }

    static constexpr char message[] = "Hello from the Mead C: drive!\r\n";
    DWORD written = 0;
    const BOOL ok = WriteFile(file, message, sizeof(message) - 1, &written, nullptr);
    const BOOL closed = CloseHandle(file);
    ExitProcess(ok && closed && written == sizeof(message) - 1 ? 0 : 3);
}
