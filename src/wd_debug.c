/*
 * wd_debug.c — Win32 debug-API event loop, shared by CLI and GUI front ends
 */
#include "../include/wd_debug.h"
#include "../include/wd_backend.h"
#include "../include/wd_events.h"
#include "../include/wd_apichk.h"
#include "../include/wd_history.h"
#include "../include/wd_deepsnap.h"
#include "../include/wd_analyze.h"
#include "../include/wd_network.h"

int    wd_appState     = APP_IDLE;
DWORD  wd_targetPid    = 0;
HANDLE wd_hTargetProc  = NULL;
int    wd_verbose      = 0;
int    wd_doEventLog   = 1;
int    wd_logFirstChance = 0;
int    wd_breakOnAttach = 1;
int    wd_launched     = 0;
DWORD  wd_exCount      = 0;
DWORD  wd_dllCount     = 0;
DWORD  wd_dbgStrCount  = 0;

int     wd_isPaused = 0;
CONTEXT g_dbgCtx;
BOOL    g_dbgHasContext = FALSE;
DWORD   g_dbgThreadId = 0;
HANDLE  g_dbgThreadHandle = NULL;
HANDLE  g_hDebugContinueEvent = NULL;
int     g_debugAction = ACTION_NONE;

BREAKPOINT g_breakpoints[MAX_BREAKPOINTS];
int        g_bpCount = 0;

static HANDLE g_hDebugThread = NULL;
static HWND   g_hWndNotify = NULL;
static DWORD  g_active_bp_to_restore = 0;
static DWORD  g_attachPid = 0;
static char   g_launchCmdline[4096] = "";

/* ── Crash history state ──────────────────────────────────────────────── */
static WD_CRASH_RECORD g_crashRecords[MAX_CRASH_RECORDS];
static int             g_crashRecordCount = 0;
static char            g_historyFile[MAX_PATH] = "windiag_history.dat";

static void get_exe_name_by_pid(DWORD pid, char *outName, DWORD size)
{
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32 pe;
        pe.dwSize = sizeof(pe);
        if (Process32First(hSnap, &pe)) {
            do {
                if (pe.th32ProcessID == pid) {
                    strncpy(outName, pe.szExeFile, size - 1);
                    outName[size - 1] = '\0';
                    CloseHandle(hSnap);
                    return;
                }
            } while (Process32Next(hSnap, &pe));
        }
        CloseHandle(hSnap);
    }
    outName[0] = '\0';
}
static char            g_targetExeName[MAX_PATH] = "";

/* ── API health results ───────────────────────────────────────────────── */
static APICHK_RESULT   g_apichkResults[MAX_APICHK_RESULTS];
static int             g_apichkCount = 0;
static int    g_restore_bp_on_go = 0;

/* ── Last exception record (for !analyze outside pause_and_wait) ─────── */
EXCEPTION_RECORD g_lastExceptionRecord;
BOOL             g_lastExceptionValid = FALSE;

void wd_debug_set_notify_window(HWND hwnd)
{
    g_hWndNotify = hwnd;
}

static int write_target_byte(DWORD addr, BYTE b, BYTE *origOut)
{
    BYTE oldByte;
    SIZE_T nr, nw = 0;
    DWORD oldProtect;

    if (origOut) {
        if (!ReadProcessMemory(wd_hTargetProc, (LPCVOID)(DWORD_PTR)addr, &oldByte, 1, &nr) || nr != 1) {
            return 0;
        }
        *origOut = oldByte;
    }

    if (!WriteProcessMemory(wd_hTargetProc, (LPVOID)(DWORD_PTR)addr, &b, 1, &nw) || nw != 1) {
        if (VirtualProtectEx(wd_hTargetProc, (LPVOID)(DWORD_PTR)addr, 1, PAGE_EXECUTE_READWRITE, &oldProtect)) {
            WriteProcessMemory(wd_hTargetProc, (LPVOID)(DWORD_PTR)addr, &b, 1, &nw);
            VirtualProtectEx(wd_hTargetProc, (LPVOID)(DWORD_PTR)addr, 1, oldProtect, &oldProtect);
        }
    }
    
    FlushInstructionCache(wd_hTargetProc, (LPCVOID)(DWORD_PTR)addr, 1);
    return (nw == 1);
}

static int remove_breakpoint_physical(DWORD addr, BYTE origByte)
{
    SIZE_T nw = 0;
    DWORD oldProtect;
    if (!WriteProcessMemory(wd_hTargetProc, (LPVOID)(DWORD_PTR)addr, &origByte, 1, &nw) || nw != 1) {
        if (VirtualProtectEx(wd_hTargetProc, (LPVOID)(DWORD_PTR)addr, 1, PAGE_EXECUTE_READWRITE, &oldProtect)) {
            WriteProcessMemory(wd_hTargetProc, (LPVOID)(DWORD_PTR)addr, &origByte, 1, &nw);
            VirtualProtectEx(wd_hTargetProc, (LPVOID)(DWORD_PTR)addr, 1, oldProtect, &oldProtect);
        }
    }
    FlushInstructionCache(wd_hTargetProc, (LPCVOID)(DWORD_PTR)addr, 1);
    return (nw == 1);
}

int wd_bp_add(DWORD addr)
{
    int i;
    for (i = 0; i < g_bpCount; i++) {
        if (g_breakpoints[i].addr == addr) {
            g_breakpoints[i].active = 1;
            if (wd_hTargetProc) {
                BYTE orig;
                if (write_target_byte(addr, 0xCC, &orig)) {
                    g_breakpoints[i].origByte = orig;
                }
            }
            return 1;
        }
    }
    if (g_bpCount < MAX_BREAKPOINTS) {
        g_breakpoints[g_bpCount].addr = addr;
        g_breakpoints[g_bpCount].active = 1;
        g_breakpoints[g_bpCount].origByte = 0;
        if (wd_hTargetProc) {
            BYTE orig;
            if (write_target_byte(addr, 0xCC, &orig)) {
                g_breakpoints[g_bpCount].origByte = orig;
            }
        }
        g_bpCount++;
        return 1;
    }
    return 0;
}

int wd_bp_remove(DWORD addr)
{
    int i;
    for (i = 0; i < g_bpCount; i++) {
        if (g_breakpoints[i].addr == addr) {
            if (g_breakpoints[i].active && wd_hTargetProc) {
                remove_breakpoint_physical(addr, g_breakpoints[i].origByte);
            }
            g_breakpoints[i].active = 0;
            return 1;
        }
    }
    return 0;
}

void wd_bp_clear_all(void)
{
    int i;
    for (i = 0; i < g_bpCount; i++) {
        if (g_breakpoints[i].active && wd_hTargetProc) {
            remove_breakpoint_physical(g_breakpoints[i].addr, g_breakpoints[i].origByte);
        }
    }
    g_bpCount = 0;
}

int wd_bp_is_active(DWORD addr)
{
    int i;
    for (i = 0; i < g_bpCount; i++) {
        if (g_breakpoints[i].addr == addr && g_breakpoints[i].active) {
            return 1;
        }
    }
    return 0;
}

static void apply_all_breakpoints(void)
{
    int i;
    for (i = 0; i < g_bpCount; i++) {
        if (g_breakpoints[i].active) {
            BYTE orig;
            if (write_target_byte(g_breakpoints[i].addr, 0xCC, &orig)) {
                g_breakpoints[i].origByte = orig;
            }
        }
    }
}

/* ── Debug string capture ─────────────────────────────────────────────── */
static void handle_debug_string(OUTPUT_DEBUG_STRING_INFO *ods)
{
    char   buf[512];
    WCHAR  wbuf[512];
    SIZE_T nRead;
    int    len = ods->nDebugStringLength;

    if (len < 1) return;
    if (len > 511) len = 511;

    if (ods->fUnicode) {
        if (ReadProcessMemory(wd_hTargetProc, ods->lpDebugStringData,
                               wbuf, len * sizeof(WCHAR), &nRead)) {
            wbuf[len] = L'\0';
            WideCharToMultiByte(CP_ACP, 0, wbuf, -1, buf, sizeof(buf), NULL, NULL);
            buf[sizeof(buf) - 1] = '\0';
            len = (int)strlen(buf);
            while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
                buf[--len] = '\0';
            wd_push_event(EVT_DBGSTR, buf);
        }
    } else {
        if (ReadProcessMemory(wd_hTargetProc, ods->lpDebugStringData,
                               buf, len, &nRead)) {
            buf[len] = '\0';
            len = (int)strlen(buf);
            while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
                buf[--len] = '\0';
            wd_push_event(EVT_DBGSTR, buf);
        }
    }
    wd_dbgStrCount++;
}

static int get_dll_name_from_pe(LPVOID base, char *out, int outLen)
{
    IMAGE_DOS_HEADER dh;
    IMAGE_NT_HEADERS nh;
    SIZE_T           nr;
    BYTE            *ntPtr;
    DWORD            exportRva;
    IMAGE_EXPORT_DIRECTORY expDir;
    char             tempName[MAX_PATH];

    if (!base) return 0;
    if (!ReadProcessMemory(wd_hTargetProc, base, &dh, sizeof(dh), &nr) || nr != sizeof(dh))
        return 0;
    if (dh.e_magic != IMAGE_DOS_SIGNATURE)
        return 0;

    ntPtr = (BYTE *)base + dh.e_lfanew;
    if (!ReadProcessMemory(wd_hTargetProc, ntPtr, &nh, sizeof(nh), &nr) || nr != sizeof(nh))
        return 0;
    if (nh.Signature != IMAGE_NT_SIGNATURE)
        return 0;

    exportRva = nh.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (exportRva == 0)
        return 0;

    if (!ReadProcessMemory(wd_hTargetProc, (BYTE *)base + exportRva, &expDir, sizeof(expDir), &nr) || nr != sizeof(expDir))
        return 0;

    if (expDir.Name == 0)
        return 0;

    if (!ReadProcessMemory(wd_hTargetProc, (BYTE *)base + expDir.Name, tempName, sizeof(tempName) - 1, &nr))
        return 0;
    
    tempName[sizeof(tempName) - 1] = '\0';
    if (tempName[0] != '\0') {
        strncpy(out, tempName, outLen - 1);
        out[outLen - 1] = '\0';
        return 1;
    }

    return 0;
}

/* ── DLL name resolution from LOAD_DLL_DEBUG_INFO ─────────────────────── */
static void get_dll_name(LOAD_DLL_DEBUG_INFO *ld, char *out, int outLen)
{
    char   *ptr = NULL;
    SIZE_T  nr;
    char    raw[MAX_PATH];
    WCHAR   wraw[MAX_PATH];

    out[0] = '\0';
    if (ld->lpImageName) {
        if (ReadProcessMemory(wd_hTargetProc, ld->lpImageName, &ptr, sizeof(ptr), &nr) && ptr) {
            if (ld->fUnicode) {
                if (ReadProcessMemory(wd_hTargetProc, ptr, wraw, sizeof(wraw) - 2, &nr)) {
                    wraw[MAX_PATH - 1] = L'\0';
                    WideCharToMultiByte(CP_ACP, 0, wraw, -1, out, outLen, NULL, NULL);
                }
            } else {
                if (ReadProcessMemory(wd_hTargetProc, ptr, raw, sizeof(raw) - 1, &nr)) {
                    raw[MAX_PATH - 1] = '\0';
                    strncpy(out, raw, outLen - 1);
                    out[outLen - 1] = '\0';
                }
            }
        }
    }

    /* Fallback: extract the module name directly from the PE headers in memory */
    if (out[0] == '\0') {
        get_dll_name_from_pe(ld->lpBaseOfDll, out, outLen);
    }
}

/* ── Access-violation deep dive ───────────────────────────────────────── */
static void analyze_access_violation(EXCEPTION_RECORD *er)
{
    DWORD_PTR   op   = er->ExceptionInformation[0];
    DWORD_PTR   addr = er->ExceptionInformation[1];
    const char *opname = (op == 0) ? "READ" : (op == 1) ? "WRITE" : "EXECUTE(DEP)";
    const char *diag;
    char        buf[256];

    if (addr == 0)
        diag = "NULL pointer dereference";
    else if (addr < 0x10000)
        diag = "near-NULL address (likely struct offset from a NULL base pointer)";
    else if (op == 8)
        diag = "DEP blocked execution of code in a data page (possible shellcode)";
    else if (addr > 0x7FFF0000)
        diag = "kernel-range address in user mode (wild pointer / stack corruption)";
    else if (op == 0)
        diag = "read from bad address (use-after-free or dangling pointer)";
    else
        diag = "write to bad address (buffer overflow or write to read-only memory)";

    _snprintf(buf, sizeof(buf), "  AV detail: %s at 0x%08IX - %s", opname, addr, diag);
    wd_push_event(EVT_WARN, buf);
}

/* ── One EXCEPTION_DEBUG_EVENT ────────────────────────────────────────── */
static void handle_exception(EXCEPTION_DEBUG_INFO *ei, int *firstBreak)
{
    DWORD             code = ei->ExceptionRecord.ExceptionCode;
    const EX_INFO    *desc = wd_find_exception(code);
    char              sym[256];
    char              buf[400];
    EVT_TYPE          etype;

    if (code == EXCEPTION_BREAKPOINT && *firstBreak) {
        *firstBreak = 0;
        if (wd_breakOnAttach) {
            wd_push_event(EVT_OK, "ATTACHED & PAUSED: Initial breakpoint hit. Process is frozen. Inspect state or set breakpoints, then click 'Go'.");
        } else {
            wd_push_event(EVT_INFO, "Initial breakpoint hit - continuing past entry (wd_breakOnAttach is OFF).");
        }
        return;
    }

    if (code == EXCEPTION_SINGLE_STEP) {
        return; /* handled silently by dispatch_debug_event */
    }

    if (ei->dwFirstChance && code != EXCEPTION_BREAKPOINT && !wd_logFirstChance) {
        wd_exCount++;
        return;
     }

    if (code == EXCEPTION_BREAKPOINT) {
        etype = EVT_INFO;
    } else {
        etype = ei->dwFirstChance ? EVT_WARN : EVT_FATAL;
    }

    wd_sym_resolve((DWORD)(DWORD_PTR)ei->ExceptionRecord.ExceptionAddress,
                    sym, sizeof(sym));

    if (desc) {
        _snprintf(buf, sizeof(buf), "EXCEPTION  0x%08lX  %s  @%s  [%s]",
                  code, desc->name, sym,
                  ei->dwFirstChance ? "first-chance" : "FATAL");
    } else {
        _snprintf(buf, sizeof(buf), "EXCEPTION  0x%08lX  @%s  [%s]",
                  code, sym, ei->dwFirstChance ? "first-chance" : "FATAL");
    }
    wd_push_event(etype, buf);

    /* Show source file:line if symbols have line info */
    {
        char srcFile[MAX_PATH];
        DWORD srcLine = 0;
        if (wd_sym_resolve_line((DWORD)(DWORD_PTR)ei->ExceptionRecord.ExceptionAddress,
                                srcFile, sizeof(srcFile), &srcLine)) {
            _snprintf(buf, sizeof(buf), "  Source: %s  Line: %lu", srcFile, srcLine);
            wd_push_event(etype, buf);
        }
    }

    if (desc && !ei->dwFirstChance) {
        _snprintf(buf, sizeof(buf), "  Root cause: %s", desc->cause);
        wd_push_event(EVT_WARN, buf);
    }

    if (code == 0xC0000005 && ei->ExceptionRecord.NumberParameters >= 2)
        analyze_access_violation(&ei->ExceptionRecord);

    wd_exCount++;
}

/* Record this exception in the deepsnap ring and the last-record cache */
static void record_exception_snapshot(EXCEPTION_DEBUG_INFO *ei)
{
    DWORD code = ei->ExceptionRecord.ExceptionCode;
    int evtType;

    if (code == EXCEPTION_BREAKPOINT)
        evtType = SNAP_EVT_BREAKPOINT;
    else if (code == EXCEPTION_SINGLE_STEP)
        evtType = SNAP_EVT_SINGLESTEP;
    else
        evtType = SNAP_EVT_EXCEPTION;

    wd_snap_push(wd_hTargetProc,
                 (DWORD)(DWORD_PTR)ei->ExceptionRecord.ExceptionAddress,
                 evtType,
                 ei->dwFirstChance);

    /* Cache the exception record so !analyze can access it later */
    if (!ei->dwFirstChance || code == EXCEPTION_BREAKPOINT) {
        g_lastExceptionRecord = ei->ExceptionRecord;
        g_lastExceptionValid  = TRUE;
    }
}

/* ── Walk the EBP frame chain and log the call stack ─────────────────── */
static void walk_call_stack(HANDLE hThread, CONTEXT *ctx)
{
    DWORD ebp, retAddr;
    SIZE_T nr;
    int depth = 0;
    char sym[256];
    char buf[400];

    wd_push_event(EVT_INFO, "--- Call Stack ---");

    /* Frame 0: current EIP */
    wd_sym_resolve((DWORD)ctx->Eip, sym, sizeof(sym));
    {
        char srcFile[MAX_PATH]; DWORD srcLine = 0;
        if (wd_sym_resolve_line((DWORD)ctx->Eip, srcFile, sizeof(srcFile), &srcLine)) {
            _snprintf(buf, sizeof(buf), "  #0  0x%08lX  %s  [%s:%lu]",
                      (DWORD)ctx->Eip, sym, srcFile, srcLine);
        } else {
            _snprintf(buf, sizeof(buf), "  #0  0x%08lX  %s", (DWORD)ctx->Eip, sym);
        }
    }
    wd_push_event(EVT_INFO, buf);

    ebp = ctx->Ebp;
    for (depth = 1; depth < 32; depth++) {
        if (ebp == 0 || ebp == 0xFFFFFFFF) break;
        if (ebp & 3) break; /* misaligned EBP = corrupt stack */

        if (!ReadProcessMemory(wd_hTargetProc, (LPCVOID)(DWORD_PTR)(ebp + 4),
                                &retAddr, 4, &nr) || nr != 4) break;
        if (retAddr == 0) break;

        wd_sym_resolve(retAddr, sym, sizeof(sym));
        {
            char srcFile[MAX_PATH]; DWORD srcLine = 0;
            if (wd_sym_resolve_line(retAddr, srcFile, sizeof(srcFile), &srcLine)) {
                _snprintf(buf, sizeof(buf), "  #%d  0x%08lX  %s  [%s:%lu]",
                          depth, retAddr, sym, srcFile, srcLine);
            } else {
                _snprintf(buf, sizeof(buf), "  #%d  0x%08lX  %s", depth, retAddr, sym);
            }
        }
        wd_push_event(EVT_INFO, buf);

        if (!ReadProcessMemory(wd_hTargetProc, (LPCVOID)(DWORD_PTR)ebp,
                                &ebp, 4, &nr) || nr != 4) break;
    }
}

/* ── Pause helper: opens thread, captures context, waits for user ────── */
static void pause_and_wait(DEBUG_EVENT *de, DWORD code, DWORD *cont)
{
    typedef HANDLE (WINAPI *PFN_OT)(DWORD, BOOL, DWORD);
    PFN_OT pfnOT;
    HANDLE hThread;
    int bp_idx, i;
    DWORD_PTR bp_addr;
    char sym[256];
    char buf[400];

    pfnOT = (PFN_OT)GetProcAddress(GetModuleHandleA("kernel32.dll"), "OpenThread");
    if (!pfnOT) return;

    hThread = pfnOT(THREAD_ALL_ACCESS, FALSE, de->dwThreadId);
    if (!hThread) return;

    g_dbgThreadId = de->dwThreadId;
    g_dbgThreadHandle = hThread;
    g_dbgCtx.ContextFlags = CONTEXT_FULL;
    GetThreadContext(hThread, &g_dbgCtx);
    g_dbgHasContext = TRUE;

    if (de->dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
        g_lastExceptionRecord = de->u.Exception.ExceptionRecord;
        g_lastExceptionValid  = TRUE;
    }

    /* --- Software breakpoint adjustment --- */
    if (code == EXCEPTION_BREAKPOINT) {
        bp_addr = (DWORD_PTR)de->u.Exception.ExceptionRecord.ExceptionAddress;
        bp_idx = -1;
        for (i = 0; i < g_bpCount; i++) {
            if (g_breakpoints[i].addr == (DWORD)bp_addr && g_breakpoints[i].active) {
                bp_idx = i;
                break;
            }
        }
        if (bp_idx != -1) {
            remove_breakpoint_physical(g_breakpoints[bp_idx].addr,
                                       g_breakpoints[bp_idx].origByte);
            g_dbgCtx.Eip--;
            SetThreadContext(hThread, &g_dbgCtx);
            g_active_bp_to_restore = g_breakpoints[bp_idx].addr;
        }
    }
    else if (code == EXCEPTION_SINGLE_STEP) {
        if (g_active_bp_to_restore) {
            BYTE dummy;
            write_target_byte(g_active_bp_to_restore, 0xCC, &dummy);
            g_active_bp_to_restore = 0;
        }
        /* If we are just stepping over a BP to resume, skip pause */
        if (g_restore_bp_on_go) {
            g_restore_bp_on_go = 0;
            g_dbgHasContext = FALSE;
            CloseHandle(hThread);
            g_dbgThreadHandle = NULL;
            return;
        }
    }

    /* --- Log pause location --- */
    wd_sym_resolve((DWORD)g_dbgCtx.Eip, sym, sizeof(sym));
    _snprintf(buf, sizeof(buf), ">> Paused at 0x%08lX  %s", (DWORD)g_dbgCtx.Eip, sym);
    wd_push_event(EVT_INFO, buf);

    /* --- Log registers --- */
    _snprintf(buf, sizeof(buf),
        "  EAX=%08lX EBX=%08lX ECX=%08lX EDX=%08lX",
        g_dbgCtx.Eax, g_dbgCtx.Ebx, g_dbgCtx.Ecx, g_dbgCtx.Edx);
    wd_push_event(EVT_INFO, buf);
    _snprintf(buf, sizeof(buf),
        "  ESI=%08lX EDI=%08lX ESP=%08lX EBP=%08lX",
        g_dbgCtx.Esi, g_dbgCtx.Edi, g_dbgCtx.Esp, g_dbgCtx.Ebp);
    wd_push_event(EVT_INFO, buf);

    /* --- Walk call stack on crashes --- */
    if (code != EXCEPTION_BREAKPOINT && code != EXCEPTION_SINGLE_STEP) {
        /* Walk call stack and record crash — keep for history module */
        {
            DWORD stackAddrs[8];
            int   stackDepth = 0;
            DWORD ebpW;
            SIZE_T nrW;

            ebpW = g_dbgCtx.Ebp;
            for (stackDepth = 0; stackDepth < 8; stackDepth++) {
                DWORD retAddrW;
                if (ebpW == 0 || ebpW == 0xFFFFFFFF || (ebpW & 3)) break;
                if (!ReadProcessMemory(wd_hTargetProc, (LPCVOID)(DWORD_PTR)(ebpW + 4),
                                       &retAddrW, 4, &nrW) || nrW != 4) break;
                if (retAddrW == 0) break;
                stackAddrs[stackDepth] = retAddrW;
                if (!ReadProcessMemory(wd_hTargetProc, (LPCVOID)(DWORD_PTR)ebpW,
                                       &ebpW, 4, &nrW) || nrW != 4) break;
            }

            /* Record crash in history */
            {
                DWORD modOffset = 0;
                const char *modName = wd_mod_resolve((DWORD)g_dbgCtx.Eip, &modOffset);
                wd_history_add(g_crashRecords, &g_crashRecordCount, MAX_CRASH_RECORDS,
                               (DWORD)g_dbgCtx.Eip, code,
                               modName ? modName : "(unknown)", modOffset,
                               g_targetExeName, stackAddrs, stackDepth);
                wd_history_save(g_historyFile, g_crashRecords, g_crashRecordCount);
            }

            /* Deep crash analysis (replaces the old inline walk) */
            {
                EXCEPTION_RECORD *erPtr = g_lastExceptionValid
                                          ? &g_lastExceptionRecord : NULL;
                wd_analyze_crash(wd_hTargetProc, &g_dbgCtx, erPtr,
                                 0,  /* basic: verbose=0 */
                                 0); /* deepmode=0 (user can run !analyze --deep manually) */
            }
        }
    }

    /* --- Notify GUI and block --- */
    wd_isPaused = 1;
    *cont = DBG_CONTINUE;
    if (g_hWndNotify)
        PostMessageA(g_hWndNotify, WM_USER + 1, 0, 0);

    /* If Agent is connected, send debug state now! */
    if (g_netRole == NET_ROLE_AGENT && g_netConnected) {
        wd_net_send_debug_state();
    }

    g_debugAction = ACTION_NONE;
    ResetEvent(g_hDebugContinueEvent);
    {
        DWORD waitRes;
        wd_push_event(EVT_INFO, "Debug thread waiting for continue event...");
        waitRes = WaitForSingleObject(g_hDebugContinueEvent, INFINITE);
        if (waitRes == WAIT_FAILED) {
            char errmsg[256];
            _snprintf(errmsg, sizeof(errmsg), "WaitForSingleObject failed: error %lu", GetLastError());
            wd_push_event(EVT_FATAL, errmsg);
        } else {
            char okmsg[256];
            _snprintf(okmsg, sizeof(okmsg), "WaitForSingleObject returned %lu", waitRes);
            wd_push_event(EVT_INFO, okmsg);
        }
    }

    /* --- Resume --- */
    wd_isPaused = 0;

    if (g_debugAction == ACTION_STEP) {
        g_dbgCtx.ContextFlags = CONTEXT_FULL;
        GetThreadContext(hThread, &g_dbgCtx);
        g_dbgCtx.EFlags |= 0x100; /* TF */
        SetThreadContext(hThread, &g_dbgCtx);
    }
    else if (g_debugAction == ACTION_GO) {
        g_dbgCtx.ContextFlags = CONTEXT_FULL;
        GetThreadContext(hThread, &g_dbgCtx);
        if (g_active_bp_to_restore) {
            g_restore_bp_on_go = 1;
            g_dbgCtx.EFlags |= 0x100; /* TF to step past restored BP */
        } else {
            g_dbgCtx.EFlags &= ~((DWORD)0x100); /* clear TF */
        }
        SetThreadContext(hThread, &g_dbgCtx);
    }

    g_debugAction = ACTION_NONE;
    g_dbgHasContext = FALSE;
    CloseHandle(hThread);
    g_dbgThreadHandle = NULL;
}

/* Forward declaration */
static void wd_hide_debugger(HANDLE hProc);

/* ── Shared per-event dispatch, used by both blocking and threaded loops ── */
static void dispatch_debug_event(DEBUG_EVENT *de, DWORD *cont, int *firstBreak, int *running)
{
    char buf[512];

    *cont = DBG_CONTINUE;

    switch (de->dwDebugEventCode) {

    case CREATE_PROCESS_DEBUG_EVENT: {
        CREATE_PROCESS_DEBUG_INFO *ci = &de->u.CreateProcessInfo;
        char  mname[MAX_PATH] = "";
        DWORD msize = 0;
        WORD  machine = 0;

        GetModuleFileNameExA(wd_hTargetProc, NULL, mname, MAX_PATH);
        if (wd_pe_probe(wd_hTargetProc, ci->lpBaseOfImage, &msize, &machine)) {
            wd_mod_add((DWORD)(DWORD_PTR)ci->lpBaseOfImage, msize, mname);
        }
        _snprintf(buf, sizeof(buf), "Process started  PID=%lu  Base=0x%08lX  %s",
                  de->dwProcessId, (DWORD)(DWORD_PTR)ci->lpBaseOfImage, mname);
        wd_push_event(EVT_OK, buf);
        apply_all_breakpoints();

        /* Resolve exe name if not set */
        if (g_targetExeName[0] == '\0' && mname[0] != '\0') {
            strncpy(g_targetExeName, mname, MAX_PATH - 1);
            g_targetExeName[MAX_PATH - 1] = '\0';
        }

        /* Run API health check now that the process image is loaded */
        if (g_apichkCount == 0) {
            int hookedN = wd_apichk_scan(wd_hTargetProc, g_apichkResults,
                                         &g_apichkCount, MAX_APICHK_RESULTS);
            wd_apichk_log_results(g_apichkResults, g_apichkCount);
            (void)hookedN;
        }

        if (ci->hFile) CloseHandle(ci->hFile);
        break;
    }

    case LOAD_DLL_DEBUG_EVENT: {
        LOAD_DLL_DEBUG_INFO *ld = &de->u.LoadDll;
        char  dname[MAX_PATH] = "";
        DWORD dsize = 0;
        WORD  machine = 0;

        get_dll_name(ld, dname, MAX_PATH);
        if (dname[0] == '\0') strncpy(dname, "(unknown)", MAX_PATH - 1);

        if (wd_pe_probe(wd_hTargetProc, ld->lpBaseOfDll, &dsize, &machine)) {
            wd_mod_add((DWORD)(DWORD_PTR)ld->lpBaseOfDll, dsize, dname);
            if (machine == IMAGE_FILE_MACHINE_AMD64 || machine == IMAGE_FILE_MACHINE_IA64) {
                _snprintf(buf, sizeof(buf),
                          "WARNING  64-bit DLL loaded into 32-bit process: %s"
                          " - this WILL crash", dname);
                wd_push_event(EVT_FATAL, buf);
            }
        }

        if (wd_verbose) {
            _snprintf(buf, sizeof(buf), "DLL loaded  0x%08lX  %s",
                      (DWORD)(DWORD_PTR)ld->lpBaseOfDll, dname);
            wd_push_event(EVT_DLL, buf);
        }
        /* Record DLL load in snapshot ring regardless of verbose flag */
        wd_snap_push(wd_hTargetProc,
                     (DWORD)(DWORD_PTR)ld->lpBaseOfDll,
                     SNAP_EVT_DLL_LOAD, 0);
        wd_dllCount++;
        if (ld->hFile) CloseHandle(ld->hFile);
        break;
    }

    case UNLOAD_DLL_DEBUG_EVENT:
        if (wd_verbose) {
            _snprintf(buf, sizeof(buf), "DLL unloaded  0x%08lX",
                      (DWORD)(DWORD_PTR)de->u.UnloadDll.lpBaseOfDll);
            wd_push_event(EVT_DLL, buf);
        }
        break;

    case OUTPUT_DEBUG_STRING_EVENT:
        handle_debug_string(&de->u.DebugString);
        break;

    case EXCEPTION_DEBUG_EVENT: {
        EXCEPTION_DEBUG_INFO *ei = &de->u.Exception;
        DWORD code = ei->ExceptionRecord.ExceptionCode;
        int shouldPause = 0;

        int wasInitial = (code == EXCEPTION_BREAKPOINT && *firstBreak);

        /* Diagnostic: trace initial breakpoint decision */
        if (code == EXCEPTION_BREAKPOINT) {
            char dbgmsg[256];
            _snprintf(dbgmsg, sizeof(dbgmsg),
                "[DBG] BREAKPOINT: firstBreak=%d wasInitial=%d breakOnAttach=%d",
                *firstBreak, wasInitial, wd_breakOnAttach);
            wd_push_event(EVT_INFO, dbgmsg);
        }

        /* Always record in the snapshot ring before handling */
        record_exception_snapshot(ei);

        handle_exception(ei, firstBreak);

        /* ── Detect UD2 (CHECK/DCHECK) assertion traps in chrome.dll ─────── */
        if (code == EXCEPTION_ILLEGAL_INSTRUCTION) {
            DWORD faultAddr = (DWORD)(DWORD_PTR)ei->ExceptionRecord.ExceptionAddress;
            DWORD modOffset = 0;
            const char *modName = wd_mod_resolve(faultAddr, &modOffset);
            BYTE opcodes[2] = {0};
            SIZE_T nRead = 0;

            ReadProcessMemory(wd_hTargetProc, (LPCVOID)(DWORD_PTR)faultAddr,
                              opcodes, 2, &nRead);

            if (nRead == 2 && opcodes[0] == 0x0F && opcodes[1] == 0x0B) {
                _snprintf(buf, sizeof(buf),
                    "[ASSERTION FAIL] UD2 (0F 0B) trap hit at 0x%08lX (%s+0x%lX)",
                    faultAddr, modName ? modName : "unknown", modOffset);
                wd_push_event(EVT_FATAL, buf);
                shouldPause = 1;
            }
        }

        /* Decide if we should pause */
        if (code == EXCEPTION_BREAKPOINT || code == EXCEPTION_SINGLE_STEP) {
            if (wasInitial && !wd_breakOnAttach) {
                shouldPause = 0;
            } else {
                shouldPause = 1;
            }
        }
        else if (code == EXCEPTION_ACCESS_VIOLATION ||
                 code == EXCEPTION_ILLEGAL_INSTRUCTION ||
                 code == EXCEPTION_PRIV_INSTRUCTION ||
                 code == EXCEPTION_INT_DIVIDE_BY_ZERO ||
                 code == EXCEPTION_STACK_OVERFLOW ||
                 code == EXCEPTION_ARRAY_BOUNDS_EXCEEDED) {
            if (!ei->dwFirstChance || wd_logFirstChance) {
                shouldPause = 1;
            }
        }

        /* Diagnostic: trace shouldPause decision */
        if (code == EXCEPTION_BREAKPOINT) {
            char dbgmsg[256];
            _snprintf(dbgmsg, sizeof(dbgmsg),
                "[DBG] shouldPause=%d g_hDebugContinueEvent=%p",
                shouldPause, (void*)g_hDebugContinueEvent);
            wd_push_event(EVT_INFO, dbgmsg);
        }

        if (shouldPause && g_hDebugContinueEvent) {
            pause_and_wait(de, code, cont);
        } else {
            *cont = DBG_EXCEPTION_NOT_HANDLED;
        }
        break;
    }

    case EXIT_PROCESS_DEBUG_EVENT: {
        DWORD           xcode = de->u.ExitProcess.dwExitCode;
        const EX_INFO  *desc  = wd_find_exception(xcode);

        /* Log the exit reason */
        if (xcode == 0) {
            wd_push_event(EVT_OK, "Process exited normally (code 0)");
        } else if (desc) {
            _snprintf(buf, sizeof(buf), "Process CRASHED  exit=0x%08lX  %s - %s",
                      xcode, desc->name, desc->cause);
            wd_push_event(EVT_FATAL, buf);
        } else if (xcode == 0xC0000005) {
            wd_push_event(EVT_FATAL, "Process CRASHED - Access Violation");
        } else {
            _snprintf(buf, sizeof(buf),
                      "Process exited  code=0x%08lX (check for unhandled "
                      "exception or abort())", xcode);
            wd_push_event(EVT_WARN, buf);
        }

        /* ── Post-mortem mode for abnormal exits ──────────────────────
         * IMPORTANT: We have NOT called ContinueDebugEvent yet, so the
         * process address space is still mapped and ReadProcessMemory
         * still works.  We freeze here to let the user run !analyze -v
         * and !analyze --deep before everything is torn down.
         * ──────────────────────────────────────────────────────────── */
        if (xcode != 0 && g_hDebugContinueEvent) {
            HANDLE hExitThread;
            EXCEPTION_RECORD *erPtr = g_lastExceptionValid
                                       ? &g_lastExceptionRecord : NULL;

            /* Try to capture context from the thread that triggered exit */
            hExitThread = OpenThread(THREAD_ALL_ACCESS, FALSE, de->dwThreadId);
            if (!hExitThread) {
                hExitThread = OpenThread(
                    THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                    FALSE, de->dwThreadId);
            }
            if (hExitThread) {
                g_dbgCtx.ContextFlags = CONTEXT_FULL;
                if (GetThreadContext(hExitThread, &g_dbgCtx)) {
                    g_dbgHasContext = TRUE;

                    _snprintf(buf, sizeof(buf),
                        ">> Thread 0x%lX context captured  EIP=0x%08lX",
                        de->dwThreadId, (DWORD)g_dbgCtx.Eip);
                    wd_push_event(EVT_INFO, buf);
                }
                CloseHandle(hExitThread);
            }

            /* Auto-run verbose crash analysis */
            wd_push_sep();
            wd_push_event(EVT_INFO, "--- Auto Post-Mortem Analysis ---");
            wd_analyze_crash(wd_hTargetProc,
                            g_dbgHasContext ? &g_dbgCtx : NULL,
                            erPtr, 1, 0);

            /* Dump deep snapshot timeline if enabled */
            if (wd_snap_is_enabled()) {
                wd_push_sep();
                wd_push_event(EVT_INFO, "--- Pre-Exit Execution Timeline ---");
                wd_snap_dump_before_crash(30);
            }

            /* Record crash in history for future sessions */
            if (g_dbgHasContext) {
                DWORD stackAddrs[16];
                int   stackDepth = 0;
                DWORD ebpW = (DWORD)g_dbgCtx.Ebp;
                DWORD retAddrW;
                SIZE_T nrW;
                DWORD modOffset = 0;
                const char *modName;

                while (stackDepth < 16) {
                    if (ebpW == 0 || ebpW == 0xFFFFFFFF || (ebpW & 3)) break;
                    if (!ReadProcessMemory(wd_hTargetProc,
                            (LPCVOID)(DWORD_PTR)(ebpW + 4),
                            &retAddrW, 4, &nrW) || nrW != 4) break;
                    if (retAddrW == 0) break;
                    stackAddrs[stackDepth++] = retAddrW;
                    if (!ReadProcessMemory(wd_hTargetProc,
                            (LPCVOID)(DWORD_PTR)ebpW,
                            &ebpW, 4, &nrW) || nrW != 4) break;
                }

                modName = wd_mod_resolve((DWORD)g_dbgCtx.Eip, &modOffset);
                wd_history_add(g_crashRecords, &g_crashRecordCount,
                               MAX_CRASH_RECORDS,
                               (DWORD)g_dbgCtx.Eip, xcode,
                               modName ? modName : "(unknown)", modOffset,
                               g_targetExeName, stackAddrs, stackDepth);
                wd_history_save(g_historyFile, g_crashRecords,
                                g_crashRecordCount);
            }

            /* ── Freeze session for user investigation ─────────────── */
            wd_push_sep();
            wd_push_event(EVT_OK,
                "POST-MORTEM: Session frozen. Process memory is still readable.");
            wd_push_event(EVT_INFO,
                "Run '!analyze -v' or '!analyze --deep' for detailed analysis.");
            wd_push_event(EVT_INFO,
                "Click 'Go' or type 'g' to end the debug session.");

            wd_isPaused = 1;
            *cont = DBG_CONTINUE;
            if (g_hWndNotify)
                PostMessageA(g_hWndNotify, WM_USER + 1, 0, 0);
            if (g_netRole == NET_ROLE_AGENT && g_netConnected)
                wd_net_send_debug_state();

            g_debugAction = ACTION_NONE;
            ResetEvent(g_hDebugContinueEvent);
            WaitForSingleObject(g_hDebugContinueEvent, INFINITE);
            wd_isPaused = 0;
            g_dbgHasContext = FALSE;
        }

        *running = 0;
        break;
    }

    case CREATE_THREAD_DEBUG_EVENT:
        if (wd_verbose) {
            _snprintf(buf, sizeof(buf), "Thread created  TID=0x%lX", de->dwThreadId);
            wd_push_event(EVT_INFO, buf);
        }
        break;

    case EXIT_THREAD_DEBUG_EVENT:
        if (wd_verbose) {
            _snprintf(buf, sizeof(buf), "Thread exited  TID=0x%lX  code=%lu",
                      de->dwThreadId, de->u.ExitThread.dwExitCode);
            wd_push_event(EVT_INFO, buf);
        }
        break;

    default:
        break;
    }
}

/* ── Event log reader (shared) ────────────────────────────────────────── */
void wd_read_event_logs(void)
{
    const char *logs[2] = { "Application", "System" };
    int         li;
    char        buf[300];

    wd_push_sep();
    wd_push_event(EVT_INFO, "--- Windows Event Log (recent errors/warnings) ---");

    for (li = 0; li < 2; li++) {
        HANDLE hLog;
        BYTE  *ebuf;
        DWORD  eread, eneeded;

        hLog = OpenEventLogA(NULL, logs[li]);
        if (!hLog) {
            _snprintf(buf, sizeof(buf), "  [%s] cannot open: error %lu",
                      logs[li], GetLastError());
            wd_push_event(EVT_WARN, buf);
            continue;
        }

        ebuf = (BYTE *)malloc(65536);
        if (!ebuf) { CloseEventLog(hLog); continue; }

        _snprintf(buf, sizeof(buf), "  [%s]", logs[li]);
        wd_push_event(EVT_INFO, buf);

        while (ReadEventLogA(hLog, EVENTLOG_BACKWARDS_READ | EVENTLOG_SEQUENTIAL_READ,
                              0, ebuf, 65536, &eread, &eneeded)) {
            BYTE *p = ebuf;
            while (p < ebuf + eread) {
                EVENTLOGRECORD *rec = (EVENTLOGRECORD *)p;
                if (rec->EventType == EVENTLOG_ERROR_TYPE ||
                    rec->EventType == EVENTLOG_WARNING_TYPE) {
                    char       ts[32];
                    time_t     t  = (time_t)rec->TimeGenerated;
                    struct tm *tm2 = localtime(&t);
                    const char *src = (const char *)(rec + 1);
                    const char *lv = (rec->EventType == EVENTLOG_ERROR_TYPE)
                                      ? "ERR " : "WARN";
                    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", tm2);
                    _snprintf(buf, sizeof(buf), "    [%s][%s] %s  ID=%lu",
                              lv, ts, src, rec->EventID & 0xFFFF);
                    wd_push_event((rec->EventType == EVENTLOG_ERROR_TYPE)
                                   ? EVT_FATAL : EVT_WARN, buf);
                }
                if (rec->Length == 0) break;
                p += rec->Length;
            }
        }
        free(ebuf);
        CloseEventLog(hLog);
    }
}

static void wd_hide_debugger(HANDLE hProc)
{
    typedef LONG (WINAPI *PFN_NtQueryInformationProcess)(HANDLE, DWORD, PVOID, ULONG, PULONG);
    PFN_NtQueryInformationProcess pfnNtQuery;
    HMODULE hNtDll = GetModuleHandleA("ntdll.dll");

    if (!hProc || !hNtDll) return;
    pfnNtQuery = (PFN_NtQueryInformationProcess)GetProcAddress(hNtDll, "NtQueryInformationProcess");

    if (pfnNtQuery) {
        struct {
            PVOID ExitStatus;
            PVOID PebBaseAddress;
            PVOID AffinityMask;
            PVOID BasePriority;
            ULONG_PTR UniqueProcessId;
            ULONG_PTR InheritedFromUniqueProcessId;
        } pbi;
        ULONG returnLength = 0;

        memset(&pbi, 0, sizeof(pbi));
        if (pfnNtQuery(hProc, 0 /* ProcessBasicInformation */, &pbi, sizeof(pbi), &returnLength) == 0 && pbi.PebBaseAddress) {
            BYTE beingDebugged = 0;
            DWORD ntGlobalFlag = 0;
            SIZE_T bytesWritten = 0;

            /* Clear PEB->BeingDebugged (offset +0x02) */
            WriteProcessMemory(hProc, (LPVOID)((BYTE*)pbi.PebBaseAddress + 2), &beingDebugged, 1, &bytesWritten);

            /* Clear PEB->NtGlobalFlag (offset +0x68) */
            WriteProcessMemory(hProc, (LPVOID)((BYTE*)pbi.PebBaseAddress + 0x68), &ntGlobalFlag, 4, &bytesWritten);

            wd_push_event(EVT_INFO, "[ANTI-DEBUG] Cleared PEB BeingDebugged & NtGlobalFlag (Anti-Debug Bypass Active)");
        }
    }
}

static DWORD WINAPI debug_thread_proc(LPVOID param)
{
    DEBUG_EVENT de;
    DWORD       cont;
    int         running    = 1;
    int         firstBreak = 1;

    (void)param;
    wd_push_event(EVT_INFO, "Debug thread started.");

    if (g_attachPid != 0) {
        DWORD pid = g_attachPid;
        typedef BOOL (WINAPI *PFN_DSPKOE)(BOOL);
        PFN_DSPKOE fkoe;

        wd_push_event(EVT_INFO, "Attaching to process...");
        wd_targetPid   = pid;
        wd_hTargetProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
        if (!wd_hTargetProc) {
            wd_hTargetProc = OpenProcess(STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0xFFF, FALSE, pid);
        }
        if (!wd_hTargetProc) {
            wd_hTargetProc = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
        }
        if (!wd_hTargetProc) {
            char errmsg[256];
            _snprintf(errmsg, sizeof(errmsg), "Cannot open process: error %lu - try running as Administrator", GetLastError());
            wd_push_event(EVT_FATAL, errmsg);
            wd_appState = APP_STOPPED;
            return 0;
        }
        if (!DebugActiveProcess(pid)) {
            char errmsg[256];
            _snprintf(errmsg, sizeof(errmsg), "DebugActiveProcess failed: error %lu - already being debugged?", GetLastError());
            wd_push_event(EVT_FATAL, errmsg);
            CloseHandle(wd_hTargetProc);
            wd_hTargetProc = NULL;
            wd_appState = APP_STOPPED;
            return 0;
        }

        fkoe = (PFN_DSPKOE)GetProcAddress(GetModuleHandleA("kernel32.dll"),
                                           "DebugSetProcessKillOnExit");
        if (fkoe) fkoe(FALSE);

        /* Hide debugger in target process PEB to prevent chrome_elf / anti-debug aborts */
        wd_hide_debugger(wd_hTargetProc);

        wd_mod_reset();
        wd_mod_snapshot(pid);

        /* Resolve exe name safely via Toolhelp32 (avoids PEB loader deadlock) */
        get_exe_name_by_pid(pid, g_targetExeName, MAX_PATH);

        /* Load crash history and show suggestions */
        g_crashRecordCount = wd_history_load(g_historyFile, g_crashRecords, MAX_CRASH_RECORDS);
        if (g_crashRecordCount > 0 && g_targetExeName[0] != '\0') {
            wd_history_log_suggestions(g_crashRecords, g_crashRecordCount, g_targetExeName);
        }

        g_apichkCount = 0;
        wd_launched = 0;
    }
    else if (g_launchCmdline[0] != '\0') {
        STARTUPINFOA        si;
        PROCESS_INFORMATION pi;
        char                buf[4096];

        wd_push_event(EVT_INFO, "Launching process...");
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));

        strncpy(buf, g_launchCmdline, sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = '\0';

        if (!CreateProcessA(NULL, buf, NULL, NULL, FALSE,
                             DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS,
                             NULL, NULL, &si, &pi)) {
            char msg[256];
            _snprintf(msg, sizeof(msg), "CreateProcess failed: error %lu", GetLastError());
            wd_push_event(EVT_FATAL, msg);
            wd_appState = APP_STOPPED;
            return 0;
        }

        wd_targetPid   = pi.dwProcessId;
        wd_hTargetProc = pi.hProcess;
        CloseHandle(pi.hThread);
        wd_launched = 1;

        wd_mod_reset();

        /* Store exe name for history */
        strncpy(g_targetExeName, g_launchCmdline, MAX_PATH - 1);
        g_targetExeName[MAX_PATH - 1] = '\0';

        /* Load crash history and show suggestions */
        g_crashRecordCount = wd_history_load(g_historyFile, g_crashRecords, MAX_CRASH_RECORDS);
        if (g_crashRecordCount > 0) {
            wd_history_log_suggestions(g_crashRecords, g_crashRecordCount, g_targetExeName);
        }
        
        g_apichkCount = 0;
    }

    wd_push_event(EVT_INFO, "Entering debug loop...");
    while (running) {
        if (!WaitForDebugEvent(&de, INFINITE)) {
            char errmsg[256];
            _snprintf(errmsg, sizeof(errmsg), "WaitForDebugEvent failed: error %lu", GetLastError());
            wd_push_event(EVT_FATAL, errmsg);
            break;
        }
        dispatch_debug_event(&de, &cont, &firstBreak, &running);
        ContinueDebugEvent(de.dwProcessId, de.dwThreadId, cont);
    }

    if (wd_doEventLog)
        wd_read_event_logs();

    wd_push_sep();
    wd_push_event(EVT_OK, "Session complete.");

    wd_appState = APP_IDLE;
    return 0;
}

/* ── Blocking loop (CLI) ──────────────────────────────────────────────── */
void wd_debug_loop_blocking(void)
{
    DEBUG_EVENT de;
    DWORD       cont;
    int         running    = 1;
    int         firstBreak = 1;

    while (running && WaitForDebugEvent(&de, INFINITE)) {
        dispatch_debug_event(&de, &cont, &firstBreak, &running);
        ContinueDebugEvent(de.dwProcessId, de.dwThreadId, cont);
    }
    wd_appState = APP_IDLE;
}

/* ── Attach ────────────────────────────────────────────────────────────── */
int wd_start_monitoring_pid(DWORD pid)
{
    wd_stop_monitoring();

    if (!g_hDebugContinueEvent) {
        g_hDebugContinueEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
    }

    g_attachPid = pid;
    g_launchCmdline[0] = '\0';
    wd_appState = APP_RUNNING;
    g_lastExceptionValid = FALSE;
    wd_snap_reset();
    g_hDebugThread = CreateThread(NULL, 0, debug_thread_proc, NULL, 0, NULL);
    return g_hDebugThread != NULL;
}

/* ── Launch ────────────────────────────────────────────────────────────── */
int wd_start_monitoring_launch(const char *cmdline)
{
    wd_stop_monitoring();

    if (!g_hDebugContinueEvent) {
        g_hDebugContinueEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
    }

    g_attachPid = 0;
    strncpy(g_launchCmdline, cmdline, sizeof(g_launchCmdline) - 1);
    g_launchCmdline[sizeof(g_launchCmdline) - 1] = '\0';
    wd_appState = APP_RUNNING;
    g_lastExceptionValid = FALSE;
    wd_snap_reset();
    g_hDebugThread = CreateThread(NULL, 0, debug_thread_proc, NULL, 0, NULL);
    return g_hDebugThread != NULL;
}

/* ── Stop / Detach ─────────────────────────────────────────────────────── */
void wd_stop_monitoring(void)
{
    if (wd_appState == APP_RUNNING) {
        /* Restore software breakpoints before detaching */
        wd_bp_clear_all();

        /* Ensure debug thread resumes execution if paused */
        g_debugAction = ACTION_GO;
        wd_isPaused = 0;
        if (g_hDebugContinueEvent) {
            SetEvent(g_hDebugContinueEvent);
        }

        if (!wd_launched) {
            typedef BOOL (WINAPI *PFN_DAP)(DWORD);
            PFN_DAP fn = (PFN_DAP)GetProcAddress(GetModuleHandleA("kernel32.dll"),
                                                  "DebugActiveProcessStop");
            if (fn && wd_targetPid != 0) {
                fn(wd_targetPid);
            } else if (wd_hTargetProc) {
                /* Fallback for Windows 2000 / XP RTM where DebugActiveProcessStop is missing:
                   Clear ProcessDebugPort (Class 7) using ntdll!NtSetInformationProcess */
                typedef LONG (NTAPI *PFN_NtSetInformationProcess)(HANDLE, ULONG, PVOID, ULONG);
                HMODULE hNtDll = GetModuleHandleA("ntdll.dll");
                if (hNtDll) {
                    PFN_NtSetInformationProcess pfnSetInfo = (PFN_NtSetInformationProcess)GetProcAddress(hNtDll, "NtSetInformationProcess");
                    if (pfnSetInfo) {
                        HANDLE hDebugPort = NULL;
                        pfnSetInfo(wd_hTargetProc, 7 /* ProcessDebugPort */, &hDebugPort, sizeof(HANDLE));
                    }
                }
            }
        } else {
            if (wd_hTargetProc) TerminateProcess(wd_hTargetProc, 0);
        }
    }

    if (g_hDebugThread) {
        /* Release blocking debug thread if it is waiting */
        if (g_hDebugContinueEvent) {
            SetEvent(g_hDebugContinueEvent);
        }
        WaitForSingleObject(g_hDebugThread, 1000);
        CloseHandle(g_hDebugThread);
        g_hDebugThread = NULL;
    }

    wd_dbghelp_unload();

    if (wd_hTargetProc) {
        CloseHandle(wd_hTargetProc);
        wd_hTargetProc = NULL;
    }

    if (g_hDebugContinueEvent) {
        CloseHandle(g_hDebugContinueEvent);
        g_hDebugContinueEvent = NULL;
    }

    wd_targetPid = 0;
    g_attachPid = 0;
    wd_appState = APP_IDLE;
    wd_mod_reset();
}

/* ── Break Target ──────────────────────────────────────────────────────── */
int wd_debug_break_target(void)
{
    if (wd_appState != APP_RUNNING || !wd_hTargetProc) {
        return 0;
    }

    /* 1. Try DebugBreakProcess dynamically (available in Windows XP and above) */
    {
        typedef BOOL (WINAPI *PFN_DBP)(HANDLE);
        PFN_DBP fnDBP = (PFN_DBP)GetProcAddress(GetModuleHandleA("kernel32.dll"), "DebugBreakProcess");
        if (fnDBP) {
            if (fnDBP(wd_hTargetProc)) {
                wd_push_event(EVT_INFO, "Break request sent via DebugBreakProcess.");
                return 1;
            }
        }
    }

    /* 2. Fallback for Windows 2000: Inject DbgBreakPoint in target process using CreateRemoteThread */
    {
        FARPROC pfnDbgBreak = GetProcAddress(GetModuleHandleA("ntdll.dll"), "DbgBreakPoint");
        if (pfnDbgBreak) {
            HANDLE hRemoteThread = CreateRemoteThread(wd_hTargetProc, NULL, 0,
                                                      (LPTHREAD_START_ROUTINE)pfnDbgBreak,
                                                      NULL, 0, NULL);
            if (hRemoteThread) {
                wd_push_event(EVT_INFO, "Break request sent via CreateRemoteThread + ntdll!DbgBreakPoint.");
                CloseHandle(hRemoteThread);
                return 1;
            }
        }
    }

    wd_push_event(EVT_FATAL, "Failed to break target process: break APIs not available or failed.");
    return 0;
}
