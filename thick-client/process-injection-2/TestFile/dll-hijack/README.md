# DLL Hijack Proxy Payloads

Pre-built proxy DLLs for the four most commonly hijacked thick-client system libraries, in both x64 and x86. Each proxy spawns `calc.exe` the moment it is loaded (from a background thread, so it is loader-lock safe) and forwards every export to `<basename>_orig.<export>`, so the host application keeps running normally after the popup.

## Files

| File | Arch | Exports forwarded |
| --- | --- | --- |
| `version_x64.dll` / `version_x86.dll` | x64 / x86 | 17 (`GetFileVersionInfoA/W`, `VerQueryValueA/W`, etc.) |
| `winmm_x64.dll` / `winmm_x86.dll` | x64 / x86 | 181 / 193 (`PlaySound`, `timeGetTime`, `waveOutOpen`, ...) |
| `msimg32_x64.dll` / `msimg32_x86.dll` | x64 / x86 | 5 (`AlphaBlend`, `TransparentBlt`, ...) |
| `dwmapi_x64.dll` / `dwmapi_x86.dll` | x64 / x86 | 101 (`DwmExtendFrameIntoClientArea`, `DwmGetWindowAttribute`, ...) |
| `prepare_orig_dlls.cmd` | --- | Helper that copies the real system DLL as `*_orig.dll` next to the proxy |
| `gen_proxy.py` | --- | Generator for proxying any other system DLL (needs Python + `pefile`) |

## How to use

1. **Identify the hijackable DLL and load path.** Use ThickProbe's `dll-hijack` or `dll-hijack-pro` module (or any DLL hijack scanner). It will tell you which DLL the target app tries to load and from which writable folder.

2. **Rename the matching proxy to the base name** and drop it in that folder:

   ```cmd
   copy version_x64.dll "C:\Path\To\Vulnerable\App\version.dll"
   ```

3. **Stage the real system DLL as `*_orig.dll`** next to the proxy:

   ```cmd
   cd "C:\Path\To\Vulnerable\App"
   prepare_orig_dlls.cmd        rem defaults to x64; pass x86 for 32-bit target
   ```

4. **Launch the target application.** `calc.exe` pops = **hijack confirmed**. The target keeps working because every export forwards through the renamed real DLL.

## Proxy a different system DLL

`gen_proxy.py` reads the exports of a system DLL and emits a C source with `#pragma comment(linker, "/EXPORT:Func=<basename>_orig.Func,@N")` for every entry, plus a DllMain that spawns the popup. Needs Python 3 and the `pefile` package.

```cmd
pip install pefile

python gen_proxy.py --target C:\Windows\System32\cryptbase.dll ^
                    --spawn  calc.exe ^
                    --out    proxy_cryptbase.c

cl /nologo /LD /O2 /MT proxy_cryptbase.c /link /OUT:cryptbase.dll kernel32.lib
```

To spawn something other than calc, pass `--spawn "notepad.exe"` or any other command line.

## Why "proxy + `_orig.dll`" instead of just a popup DLL

A pure-popup DLL (no exports) lets you confirm the hijack, but the target app crashes the moment it tries to call any function that lives in the hijacked DLL. These proxies forward every export to the renamed real DLL, so the app stays alive and you can continue testing other things (auth flows, local storage, IPC, update checks) in the same session.

## Safety notes

- `calc.exe` is a built-in Windows utility. These payloads do nothing beyond spawning it, but they are still DLL-hijack primitives: drop them only in applications you are authorised to test.
- The proxies are built with `/MT` (static CRT, no runtime dependency) and `/O2`.
- Strictly for authorised pentest / CTF / defensive evaluation work.
