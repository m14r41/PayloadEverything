@echo off
rem  prepare_orig_dlls.cmd
rem
rem  For a DLL-hijack test, the proxy DLL (e.g. version_x64.dll) forwards
rem  every export to <basename>_orig.<export>. Drop the proxy into the
rem  target app's folder and run this script from that same folder to
rem  stage the corresponding "<basename>_orig.dll" files next to it.
rem
rem  Usage from the target app's folder:
rem      prepare_orig_dlls.cmd           (defaults to x64)
rem      prepare_orig_dlls.cmd x86
rem
setlocal
set ARCH=%1
if "%ARCH%"=="" set ARCH=x64
if /i "%ARCH%"=="x64" set SYS=%WINDIR%\System32
if /i "%ARCH%"=="x86" set SYS=%WINDIR%\SysWOW64
if "%SYS%"=="" (
    echo Usage: prepare_orig_dlls.cmd [x64^|x86]
    exit /b 1
)

for %%T in (version winmm msimg32 dwmapi) do (
    if exist "%SYS%\%%T.dll" (
        copy /Y "%SYS%\%%T.dll" "%%T_orig.dll" >nul
        echo staged %%T_orig.dll
    )
)
echo.
echo Done. Rename the proxy you want to test to its base name, e.g.
echo     ren version_x64.dll version.dll
echo and drop it in this same folder.
endlocal
