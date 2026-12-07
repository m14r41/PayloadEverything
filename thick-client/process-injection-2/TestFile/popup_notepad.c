/*
 * popup_notepad.c
 * Test-payload DLL for thick-client process-injection PoCs.
 * On load, spawns notepad.exe in a background thread (loader-lock safe).
 * Nothing malicious: notepad.exe is a built-in Windows utility.
 */
#include <windows.h>

static DWORD WINAPI SpawnNotepad(LPVOID unused) {
    (void)unused;
    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    char cmd[] = "notepad.exe";
    if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        if (pi.hProcess) CloseHandle(pi.hProcess);
        if (pi.hThread)  CloseHandle(pi.hThread);
    }
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hModule, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        HANDLE t = CreateThread(NULL, 0, SpawnNotepad, NULL, 0, NULL);
        if (t) CloseHandle(t);
    }
    return TRUE;
}
