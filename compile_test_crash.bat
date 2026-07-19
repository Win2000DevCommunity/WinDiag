@echo off
set "PATH=C:\WinDDK\7600.16385.1\bin\x86\x86;%PATH%"
set "INCLUDE=d:\Download\files\include;C:\WinDDK\7600.16385.1\inc\api;C:\WinDDK\7600.16385.1\inc\crt;C:\WinDDK\7600.16385.1\inc\ddk"
set "LIB=C:\WinDDK\7600.16385.1\lib\wxp\i386;C:\WinDDK\7600.16385.1\lib\Crt\i386"
rem /Od = no optimisations, /Oy- = keep frame pointer, /Zi = PDB debug info
cl.exe /nologo /D_WIN32_WINNT=0x0500 /DWINVER=0x0500 /Od /Oy- /Zi /MT /W3 ^
    /I"d:\Download\files\include" ^
    /Fe"d:\Download\files\wd_test_crash.exe" ^
    /Fd"d:\Download\files\wd_test_crash.pdb" ^
    "d:\Download\files\src\wd_test_crash.c"

cl.exe /nologo /D_WIN32_WINNT=0x0500 /DWINVER=0x0500 /Od /Oy- /Zi /MT /W3 ^
    /I"d:\Download\files\include" ^
    /Fe"d:\Download\files\wd_test_locale.exe" ^
    /Fd"d:\Download\files\wd_test_locale.pdb" ^
    "d:\Download\files\src\wd_test_locale.c"

cl.exe /nologo /D_WIN32_WINNT=0x0500 /DWINVER=0x0500 /Od /Oy- /Zi /MT /W3 ^
    /I"d:\Download\files\include" ^
    /Fe"d:\Download\files\wd_test_multithread.exe" ^
    /Fd"d:\Download\files\wd_test_multithread.pdb" ^
    "d:\Download\files\src\wd_test_multithread.c"

