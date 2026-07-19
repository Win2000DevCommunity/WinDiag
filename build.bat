@echo off
set "PATH=C:\WinDDK\7600.16385.1\bin\x86\x86;%PATH%"
set "INCLUDE=d:\Download\files\include;C:\WinDDK\7600.16385.1\inc\api;C:\WinDDK\7600.16385.1\inc\crt;C:\WinDDK\7600.16385.1\inc\ddk"
set "LIB=C:\WinDDK\7600.16385.1\lib\wxp\i386;C:\WinDDK\7600.16385.1\lib\Crt\i386"

echo Compiling all source files...
cl.exe /nologo /D_WIN32_WINNT=0x0500 /DWINVER=0x0500 /O2 /MT /W3 /c /I"d:\Download\files\include" /Fo"d:\Download\files\src\\" "d:\Download\files\src\*.c"
if errorlevel 1 goto error

echo Linking GUI...
link.exe /nologo /SUBSYSTEM:WINDOWS,5.0 /OUT:"d:\Download\files\windiag_gui.exe" "d:\Download\files\src\wd_gui_main.obj" "d:\Download\files\src\wd_events.obj" "d:\Download\files\src\wd_debug.obj" "d:\Download\files\src\wd_backend.obj" "d:\Download\files\src\wd_compat.obj" "d:\Download\files\src\wd_disasm.obj" "d:\Download\files\src\wd_apichk.obj" "d:\Download\files\src\wd_history.obj" "d:\Download\files\src\wd_deepsnap.obj" "d:\Download\files\src\wd_analyze.obj" kernel32.lib user32.lib gdi32.lib advapi32.lib shell32.lib comdlg32.lib psapi.lib
if errorlevel 1 goto error

echo Linking CLI...
link.exe /nologo /SUBSYSTEM:CONSOLE,5.0 /OUT:"d:\Download\files\windiag.exe" "d:\Download\files\src\wd_cli_main.obj" "d:\Download\files\src\wd_events.obj" "d:\Download\files\src\wd_debug.obj" "d:\Download\files\src\wd_backend.obj" "d:\Download\files\src\wd_compat.obj" "d:\Download\files\src\wd_disasm.obj" "d:\Download\files\src\wd_apichk.obj" "d:\Download\files\src\wd_history.obj" "d:\Download\files\src\wd_deepsnap.obj" "d:\Download\files\src\wd_analyze.obj" kernel32.lib user32.lib gdi32.lib advapi32.lib shell32.lib comdlg32.lib psapi.lib
if errorlevel 1 goto error

echo Build Succeeded!
exit /b 0

:error
echo Build Failed!
exit /b 1
