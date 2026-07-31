@echo off
set "BASE_DIR=d:\Download\files"
if not exist "d:\Download\files" set "BASE_DIR=c:\Download\files"

set "DDK_DIR=C:\WinDDK\7600.16385.1"
if not exist "C:\WinDDK\7600.16385.1" set "DDK_DIR=C:\WinDDK\3790.1830"

if "%DDK_DIR%"=="C:\WinDDK\3790.1830" (
    set "PATH=C:\WinDDK\3790.1830\bin\x86;%PATH%"
    set "INCLUDE=%BASE_DIR%\include;C:\WinDDK\3790.1830\inc\wnet;C:\WinDDK\3790.1830\inc\crt;C:\WinDDK\3790.1830\inc\ddk"
    set "LIB=C:\WinDDK\3790.1830\lib\wnet\i386;C:\WinDDK\3790.1830\lib\crt\i386"
) else (
    set "PATH=C:\WinDDK\7600.16385.1\bin\x86\x86;%PATH%"
    set "INCLUDE=%BASE_DIR%\include;C:\WinDDK\7600.16385.1\inc\api;C:\WinDDK\7600.16385.1\inc\crt;C:\WinDDK\7600.16385.1\inc\ddk"
    set "LIB=C:\WinDDK\7600.16385.1\lib\wxp\i386;C:\WinDDK\7600.16385.1\lib\Crt\i386"
)

echo Compiling all source files...
cl.exe /nologo /D_WIN32_WINNT=0x0500 /DWINVER=0x0500 /O2 /MT /W3 /c /I"%BASE_DIR%\include" /Fo"%BASE_DIR%\src\\" %BASE_DIR%\src\*.c
if errorlevel 1 goto error

echo Linking GUI...
link.exe /nologo /SUBSYSTEM:WINDOWS,5.0 /OUT:"%BASE_DIR%\windiag_gui.exe" "%BASE_DIR%\src\wd_gui_main.obj" "%BASE_DIR%\src\wd_events.obj" "%BASE_DIR%\src\wd_debug.obj" "%BASE_DIR%\src\wd_backend.obj" "%BASE_DIR%\src\wd_compat.obj" "%BASE_DIR%\src\wd_disasm.obj" "%BASE_DIR%\src\wd_apichk.obj" "%BASE_DIR%\src\wd_history.obj" "%BASE_DIR%\src\wd_deepsnap.obj" "%BASE_DIR%\src\wd_analyze.obj" "%BASE_DIR%\src\wd_network.obj" kernel32.lib user32.lib gdi32.lib advapi32.lib shell32.lib comdlg32.lib psapi.lib ws2_32.lib bufferoverflowU.lib
if errorlevel 1 goto error

echo Linking CLI...
link.exe /nologo /SUBSYSTEM:CONSOLE,5.0 /OUT:"%BASE_DIR%\windiag.exe" "%BASE_DIR%\src\wd_cli_main.obj" "%BASE_DIR%\src\wd_events.obj" "%BASE_DIR%\src\wd_debug.obj" "%BASE_DIR%\src\wd_backend.obj" "%BASE_DIR%\src\wd_compat.obj" "%BASE_DIR%\src\wd_disasm.obj" "%BASE_DIR%\src\wd_apichk.obj" "%BASE_DIR%\src\wd_history.obj" "%BASE_DIR%\src\wd_deepsnap.obj" "%BASE_DIR%\src\wd_analyze.obj" "%BASE_DIR%\src\wd_network.obj" kernel32.lib user32.lib gdi32.lib advapi32.lib shell32.lib comdlg32.lib psapi.lib ws2_32.lib bufferoverflowU.lib
if errorlevel 1 goto error

echo Build Succeeded!
exit /b 0

:error
echo Build Failed!
exit /b 1
