@echo off
setlocal EnableDelayedExpansion

rem  ThickProbe Setup
rem  Installs ThickProbe.exe (must sit next to this setup file) into
rem  "%ProgramFiles%\ThickProbe" and creates Start-Menu + Desktop shortcuts.
rem  Re-run with /uninstall to remove.

title ThickProbe Setup

set "SRC=%~dp0ThickProbe.exe"
set "INSTALL_DIR=%ProgramFiles%\ThickProbe"
set "EXE=%INSTALL_DIR%\ThickProbe.exe"
set "SM_DIR=%ProgramData%\Microsoft\Windows\Start Menu\Programs\ThickProbe"
set "DESKTOP=%PUBLIC%\Desktop"

rem ---- UAC elevation ----
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting administrator rights...
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0' -ArgumentList '%*'"
    exit /b
)

if /i "%~1"=="/uninstall" goto :uninstall

rem ---- Install ----
if not exist "%SRC%" (
    echo [ERROR] ThickProbe.exe not found next to this installer.
    echo Expected: %SRC%
    pause
    exit /b 1
)

echo.
echo === ThickProbe Setup ===
echo Installing to: %INSTALL_DIR%
echo.

if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
copy /Y "%SRC%" "%EXE%" >nul
if errorlevel 1 (
    echo [ERROR] Copy failed.
    pause
    exit /b 1
)

if not exist "%SM_DIR%" mkdir "%SM_DIR%"
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('%SM_DIR%\ThickProbe.lnk'); $s.TargetPath='%EXE%'; $s.WorkingDirectory='%INSTALL_DIR%'; $s.IconLocation='%EXE%'; $s.Save()"
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('%DESKTOP%\ThickProbe.lnk'); $s.TargetPath='%EXE%'; $s.WorkingDirectory='%INSTALL_DIR%'; $s.IconLocation='%EXE%'; $s.Save()"

copy /Y "%~f0" "%INSTALL_DIR%\ThickProbe-Setup.cmd" >nul

rem ---- Register uninstall entry ----
set "REG_KEY=HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\ThickProbe"
reg add "%REG_KEY%" /v DisplayName    /t REG_SZ /d "ThickProbe"                                  /f >nul
reg add "%REG_KEY%" /v DisplayIcon    /t REG_SZ /d "%EXE%"                                       /f >nul
reg add "%REG_KEY%" /v Publisher      /t REG_SZ /d "m14r41"                                      /f >nul
reg add "%REG_KEY%" /v InstallLocation/t REG_SZ /d "%INSTALL_DIR%"                               /f >nul
reg add "%REG_KEY%" /v UninstallString/t REG_SZ /d "\"%INSTALL_DIR%\ThickProbe-Setup.cmd\" /uninstall" /f >nul
reg add "%REG_KEY%" /v NoModify       /t REG_DWORD /d 1 /f >nul
reg add "%REG_KEY%" /v NoRepair       /t REG_DWORD /d 1 /f >nul

echo.
echo Installed.
echo   %EXE%
echo Start Menu : %SM_DIR%\ThickProbe.lnk
echo Desktop    : %DESKTOP%\ThickProbe.lnk
echo.
choice /C YN /M "Launch ThickProbe now"
if errorlevel 2 goto :done
start "" "%EXE%"
goto :done

rem ---- Uninstall ----
:uninstall
echo.
echo === ThickProbe Uninstall ===
echo.
if exist "%DESKTOP%\ThickProbe.lnk" del /F /Q "%DESKTOP%\ThickProbe.lnk"
if exist "%SM_DIR%" rmdir /S /Q "%SM_DIR%"
if exist "%INSTALL_DIR%" rmdir /S /Q "%INSTALL_DIR%"
reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\ThickProbe" /f >nul 2>&1
echo Removed.
pause
exit /b 0

:done
endlocal
exit /b 0
