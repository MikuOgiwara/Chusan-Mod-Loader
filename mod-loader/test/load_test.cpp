// Smoke test: loads mod_loader.dll the same way the injector would and
// reports the Win32 error on failure. Build 32-bit, run from a directory
// containing mod_loader.dll. DllMain runs the full loader init against
// whatever process hosts it, so this only proves the DLL *loads* (imports
// resolve, DllMain returns TRUE) - not that hooks are correct.
#include <windows.h>
#include <cstdio>

int main() {
    HMODULE dll = LoadLibraryW(L"mod_loader.dll");
    if (!dll) {
        printf("Failed to load mod_loader.dll, error %#08lx\n", GetLastError());
        return 1;
    }

    printf("mod_loader.dll loaded OK (DllMain returned TRUE).\n");
    printf("Waiting 10 s so the resolver thread can finish...\n");
    Sleep(10000);
    FreeLibrary(dll);
    return 0;
}
