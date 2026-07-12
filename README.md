# WINDIAG — Windows System & Application Diagnostic Tool

[![Platform](https://img.shields.io/badge/platform-Windows%202000%2B-0078d7.svg)](https://microsoft.com)
[![Language](https://img.shields.io/badge/language-C89-green.svg)](https://en.wikipedia.org/wiki/ANSI_C)
[![Build](https://img.shields.io/badge/build-MSVC%20%2F%20MinGW-orange.svg)](#building)

**WINDIAG** is a lightweight Windows system and application diagnostic utility designed to help developers and systems administrators diagnose process crashes, monitor debug events, analyze API hooking integrity, and statically scan executables for legacy OS compatibility. 

Built in pure C89 targeting Windows 2000 and newer, it operates with zero runtime dependencies (no MFC, no ATL, no modern C++ runtime dependencies).

---

## 🖥️ Graphical User Interface (GUI)

The GUI front end (`windiag_gui.exe`) features a custom, high-fidelity dark-mode user interface designed to mimic a vintage green phosphor CRT monitor.

![WINDIAG GUI Screenshot](screenshot.png)

---

## 🚀 Key Features

*   **Retro Phosphor GUI Front End (`windiag_gui.exe`):** Features custom rendering, interactive process lists, a scrollable event log terminal, and visual scanlines.
*   **Command Line Front End (`windiag.exe`):** A robust CLI for headless environments or scripting.
*   **Static Compatibility Scanner (`wd_compat.c`):** 
    *   Inspects any PE binary (`.exe`/`.dll`) *without executing it* to determine compatibility.
    *   Reads PE headers directly from disk (memory-mapped, read-only).
    *   Checks linked subsystem versions against Windows 2000 (NT 5.0).
    *   Walks the import table to flag functions that do not exist on Windows 2000/XP (e.g., `GetTickCount64`, `InitializeSRWLock`, `SHGetKnownFolderPath`).
    *   Identifies modern manifest blocks (Vista+ requestedExecutionLevel/supportedOS) and Universal CRT dependencies.
*   **API Hook & Integrity Scanner (`wd_apichk.c`):**
    *   Inspects function entry points of loaded modules in target processes.
    *   Detects API hijacking/hooking (e.g., standard `JMP` or `PUSH+RET` trampolines).
    *   Detects code patching (e.g., debug-inserted `INT3` breakpoints or suspicious NOP sleds).
*   **Thread-Safe Event Logger (`wd_events.c`):** Uses a high-performance, lock-free ring buffer to forward real-time debug events from background monitor threads straight to the GUI thread.
*   **Win32 Debug Loop (`wd_debug.c`):** Attaches to running PIDs, attaches by process name, or launches new executables to capture standard debug events and exception crashes.
*   **Crash History Persistence (`wd_history.c`):**
    *   Remembers crash addresses, exception codes, and call stacks across sessions.
    *   On subsequent debugs of the same executable, it logs previous crashes and suggests breakpoint locations.
*   **Active Software Breakpoint Manager (`wd_debug.c`):**
    *   Allows setting up to 32 active software breakpoints (`INT3` / `0xCC` instruction patching) at target memory addresses.
    *   Handles instruction byte restoration, single-stepping over breakpoints, and cleanup on exit.

---

## 📂 Project Architecture

```
include/
  wd_common.h    - Shared data types, constants, palette details, and limits
  wd_backend.h   - Exception table mapping, module tracking, and PE probing
  wd_events.h    - Thread-safe event ring buffer interface
  wd_debug.h     - Debug loop definitions (Attach, Launch, Monitor)
  wd_compat.h    - Static compatibility scanner definitions
  wd_apichk.h    - API integrity checker definitions
  wd_history.h   - Process event history definitions

src/
  wd_backend.c   - Exception decoding and module/symbol resolution
  wd_events.c    - Event queue ring-buffer implementation
  wd_debug.c     - Active Win32 debugging and event monitor loop
  wd_compat.c    - Static PE header parsing & import verification
  wd_apichk.c    - Target process API memory scanning for hooks
  wd_disasm.c    - X86/x64 instruction disassembler helper
  wd_history.c   - Historical database of process event details
  wd_cli_main.c  - Console application entry point (windiag.exe)
  wd_gui_main.c  - Vintage-styled GUI entry point (windiag_gui.exe)
```

---

## 🛠️ Building the Project

### Using MSVC (Windows / WinDDK)
Use the included `build.bat` script, which configures compiler flags to target legacy Windows subsystems (`5.0` for Windows 2000).

```batch
build.bat
```

> [!NOTE]
> The build script points to the Windows Driver Kit (WinDDK) 7.600 build environment by default. If building on modern machines, adjust the pathing variables in `build.bat` to your local MSVC installation or WinSDK location. 

### Using MinGW-w64 (GCC / Make)
A `Makefile` is provided for GCC/MinGW-w64 cross-compilers:

```bash
make
```

---

## 📖 Usage Guide

### Command Line Interface (CLI)

```bash
windiag.exe [options]
```

| Command Option | Description |
| :--- | :--- |
| `-p <pid>` | Attach debugger to a running process by PID. |
| `-n <name>` | Find a running process by executable name and attach. |
| `-e <path>` | Launch a new program and monitor its execution. |
| `-check <path>` | Perform a static compatibility scan (does not execute the file). |
| `-evtlog` | Dump the recent Application/System event log error messages. |
| `-l` | List all currently running active processes. |
| `-v` | Enable verbose debug logging output. |

### Graphical User Interface (GUI)

Run `windiag_gui.exe` to launch the vintage monitor layout:
*   **Left Panel:** Lists active processes running in the system. Use search to filter.
*   **Right Panel:** Interactive event terminal displaying real-time attaches, DLL loadings, exceptions, and API integrity scan logs.
*   **Top Actions Bar:**
    *   **Attach:** Attach to the selected process.
    *   **Launch EXE:** Select a file to launch under the debugger.
    *   **Check File (F3):** Perform a static compatibility check on a file.
    *   **API Hook Scan:** Scan the active process for any API hooks/patches.

---

### 🕹️ Interactive Debugger Commands (CLI & GUI)

When actively debugging or monitoring a process (after attaching or launching), you can control the debugger using the following commands in the CLI input or GUI event terminal:

| Command | Action | Example |
| :--- | :--- | :--- |
| `b <address>` | Add software breakpoint at the hexadecimal address | `b 00401234` |
| `d <address>` | Delete/remove breakpoint at the hexadecimal address | `d 00401234` |
| `u <address> [count]` | Unassemble (disassemble) instructions at address | `u 00401234 5` |
| `g` | Resume execution ("Go") | `g` |
| `s` | Step a single instruction | `s` |
| `q` | Quit monitoring and detach | `q` |

