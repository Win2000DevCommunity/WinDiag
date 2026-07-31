# WINDIAG — Makefile
# Builds both the console (windiag.exe) and GUI (windiag_gui.exe) front
# ends from the shared backend modules. Targets Windows 2000 and later.
#
# Usage (cross-compiling from Linux/macOS with mingw-w64 installed):
#   make                # builds both windiag.exe and windiag_gui.exe
#   make windiag.exe     # console tool only
#   make windiag_gui.exe # GUI tool only
#   make clean
#
# Native build on Windows with MinGW-w64 (mingw32-make) or MSYS2 works
# the same way; just run `mingw32-make` instead of `make`.
#
# To build with MSVC instead, see the comment block at the bottom of this
# file for the equivalent cl.exe command lines.

CROSS   ?= i686-w64-mingw32-
CC       = $(CROSS)gcc
WINDRES  = $(CROSS)windres

INCLUDE  = -Iinclude
CFLAGS   = -std=c89 -pedantic -Wall -Wextra -Wno-long-long \
           -D_WIN32_WINNT=0x0500 -DWINVER=0x0500 \
           -O2 $(INCLUDE)

# Common backend shared by both front ends
COMMON_SRCS = src/wd_backend.c src/wd_events.c src/wd_debug.c src/wd_compat.c src/wd_disasm.c \
              src/wd_apichk.c src/wd_history.c src/wd_deepsnap.c src/wd_analyze.c src/wd_network.c
COMMON_OBJS = $(COMMON_SRCS:.c=.o)

CLI_SRCS = src/wd_cli_main.c
CLI_OBJS = $(CLI_SRCS:.c=.o)

GUI_SRCS = src/wd_gui_main.c
GUI_OBJS = $(GUI_SRCS:.c=.o)

# psapi.dll ships in-box on Windows 2000 and later, so GetModuleFileNameExA
# is linked normally at compile time via -lpsapi. DbgHelp is the one piece
# that's genuinely loaded at runtime via LoadLibrary+GetProcAddress in
# wd_backend.c, because the exact entry points available in dbghelp.dll
# vary by Windows version and installed Debugging Tools package; symbol
# resolution degrades gracefully to module+offset when it's unavailable.
LIBS_COMMON = -lkernel32 -ladvapi32 -lpsapi -lws2_32
LIBS_GUI    = -luser32 -lgdi32 -lcomdlg32 -lshell32 -lcomctl32

.PHONY: all clean

all: windiag.exe windiag_gui.exe

windiag.exe: $(COMMON_OBJS) $(CLI_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LIBS_COMMON) -static-libgcc

windiag_gui.exe: $(COMMON_OBJS) $(GUI_OBJS)
	$(CC) $(CFLAGS) -mwindows -o $@ $^ $(LIBS_COMMON) $(LIBS_GUI) \
	    -static-libgcc

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(COMMON_OBJS) $(CLI_OBJS) $(GUI_OBJS) windiag.exe windiag_gui.exe

# ─────────────────────────────────────────────────────────────────────────
# MSVC equivalent (run from a "VS Command Prompt", targeting an old enough
# platform toolset — v90/v100/v110 "Windows XP" toolset — if Windows 2000
# is a hard requirement, since modern toolsets default-link the Universal
# CRT which Windows 2000 does not have):
#
#   cl /std:c11 /D_WIN32_WINNT=0x0500 /DWINVER=0x0500 /O2 /MT /Iinclude ^
#      src\wd_backend.c src\wd_events.c src\wd_debug.c src\wd_compat.c ^
#      src\wd_cli_main.c /Fe:windiag.exe ^
#      kernel32.lib advapi32.lib psapi.lib
#
#   cl /std:c11 /D_WIN32_WINNT=0x0500 /DWINVER=0x0500 /O2 /MT /Iinclude ^
#      src\wd_backend.c src\wd_events.c src\wd_debug.c src\wd_compat.c ^
#      src\wd_gui_main.c /Fe:windiag_gui.exe /link /SUBSYSTEM:WINDOWS ^
#      kernel32.lib advapi32.lib psapi.lib user32.lib gdi32.lib ^
#      comdlg32.lib shell32.lib comctl32.lib
#
# (MSVC has no strict C89 mode; /std:c11 is used but the source itself
# only relies on C89 features, so it also compiles cleanly under older
# /std:c89-only compilers such as Watcom or old MSVC.)
