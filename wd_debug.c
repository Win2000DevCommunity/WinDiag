/*
 * wd_debug.c — Win32 debug-API event loop, shared by CLI and GUI front ends
 */
#include "../include/wd_debug.h"
#include "../include/wd_backend.h"
#include "../include/wd_events.h"

int    wd_appState     = APP_IDLE;
DWORD  wd_targetPid    = 0;
HANDLE wd_hTargetProc  = NULL;
int    wd_verbose      = 0;
int    wd_doEventLog   = 1;
int    wd_launched     = 0;
DWORD  wd_exCount      = 0;
DWORD  wd_dllCount     = 0;
DWORD  wd_dbgStrCount  = 0;

static HANDLE g_hDebugThread = NULL;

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

/* ── DLL name resolution from LOAD_DLL_DEBUG_INFO ─────────────────────── */
static void get_dll_name(LOAD_DLL_DEBUG_INFO *ld, char *out, int outLen)
{
    char   *ptr = NULL;
    SIZE_T  nr;
    char    raw[MAX_PATH];
    WCHAR   wraw[MAX_PATH];

    out[0] = '\0';
    if (!ld->lpImageName) return;

    if (!ReadProcessMemory(wd_hTargetProc, ld->lpImageName, &ptr, sizeof(ptr), &nr))
        return;
    if (!ptr) return;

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

    if (code == EXCEPTION_BREAKPOINT && *firstBreak) { *firstBreak = 0; return; }
    if (code == EXCEPTION_BREAKPOINT && ei->dwFirstChance) return;

    etype = ei->dwFirstChance ? EVT_WARN : EVT_FATAL;
    if (code == EXCEPTION_BREAKPOINT) etype = EVT_INFO;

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

    if (desc && !ei->dwFirstChance) {
        _snprintf(buf, sizeof(buf), "  Root cause: %s", desc->cause);
        wd_push_event(EVT_WARN, buf);
    }

    if (code == 0xC0000005 && ei->ExceptionRecord.NumberParameters >= 2)
        analyze_access_violation(&ei->ExceptionRecord);

    wd_exCount++;

    if (!ei->dwFirstChance)
        PostMessage(NULL, 0, 0, 0); /* no-op placeholder kept for parity;
                                        real flash notification happens via
                                        the GUI's own WM_USER+2 hook, wired
                                        in wd_gui_main.c */
}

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
        handle_exception(ei, firstBreak);
        if (!ei->dwFirstChance) {
            *cont = DBG_EXCEPTION_NOT_HANDLED;
            /* GUI front end polls wd_exCount / posts its own flash message
               from its 80ms timer, so no direct window coupling is needed
               here — keeps this file front-end-agnostic. */
        }
        break;
    }

    case EXIT_PROCESS_DEBUG_EVENT: {
        DWORD           xcode = de->u.ExitProcess.dwExitCode;
        const EX_INFO  *desc  = wd_find_exception(xcode);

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

/* ── Threaded worker (GUI) ────────────────────────────────────────────── */
static DWORD WINAPI debug_thread_proc(LPVOID param)
{
    DEBUG_EVENT de;
    DWORD       cont;
    int         running    = 1;
    int         firstBreak = 1;

    (void)param;

    while (running && WaitForDebugEvent(&de, INFINITE)) {
        dispatch_debug_event(&de, &cont, &firstBreak, &running);
        ContinueDebugEvent(de.dwProcessId, de.dwThreadId, cont);
    }

    if (wd_doEventLog)
        wd_read_event_logs();

    wd_push_sep();
    wd_push_event(EVT_OK, "Session complete.");

    wd_appState = APP_STOPPED;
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
    wd_appState = APP_STOPPED;
}

/* ── Attach ────────────────────────────────────────────────────────────── */
int wd_start_monitoring_pid(DWORD pid)
{
    typedef BOOL (WINAPI *PFN_DSPKOE)(BOOL);
    PFN_DSPKOE fkoe;

    wd_targetPid   = pid;
    wd_hTargetProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!wd_hTargetProc) {
        wd_push_event(EVT_FATAL, "Cannot open process - try running as Administrator");
        return 0;
    }
    if (!DebugActiveProcess(pid)) {
        wd_push_event(EVT_FATAL, "DebugActiveProcess failed - already being debugged?");
        CloseHandle(wd_hTargetProc);
        wd_hTargetProc = NULL;
        return 0;
    }

    /* DebugSetProcessKillOnExit does not exist on Windows 2000; look it up
       dynamically so the binary still runs there, it just falls back to
       Win2000's "attached process dies when we detach" behaviour. */
    fkoe = (PFN_DSPKOE)GetProcAddress(GetModuleHandleA("kernel32.dll"),
                                       "DebugSetProcessKillOnExit");
    if (fkoe) fkoe(FALSE);

    wd_mod_reset();
    wd_mod_snapshot(pid);
    wd_dbghelp_load(wd_hTargetProc);

    wd_launched = 0;
    wd_appState = APP_RUNNING;
    g_hDebugThread = CreateThread(NULL, 0, debug_thread_proc, NULL, 0, NULL);
    return g_hDebugThread != NULL;
}

/* ── Launch ────────────────────────────────────────────────────────────── */
int wd_start_monitoring_launch(const char *cmdline)
{
    STARTUPINFOA        si;
    PROCESS_INFORMATION pi;
    char                buf[4096];

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));

    strncpy(buf, cmdline, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';

    if (!CreateProcessA(NULL, buf, NULL, NULL, FALSE,
                         DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_CONSOLE,
                         NULL, NULL, &si, &pi)) {
        char msg[256];
        _snprintf(msg, sizeof(msg), "CreateProcess failed: error %lu", GetLastError());
        wd_push_event(EVT_FATAL, msg);
        return 0;
    }

    wd_targetPid   = pi.dwProcessId;
    wd_hTargetProc = pi.hProcess;
    CloseHandle(pi.hThread);
    wd_launched = 1;

    wd_mod_reset();
    wd_dbghelp_load(wd_hTargetProc);

    wd_appState = APP_RUNNING;
    g_hDebugThread = CreateThread(NULL, 0, debug_thread_proc, NULL, 0, NULL);
    return g_hDebugThread != NULL;
}

/* ── Stop ──────────────────────────────────────────────────────────────── */
void wd_stop_monitoring(void)
{
    if (wd_appState != APP_RUNNING) return;

    if (!wd_launched) {
        typedef BOOL (WINAPI *PFN_DAP)(DWORD);
        PFN_DAP fn = (PFN_DAP)GetProcAddress(GetModuleHandleA("kernel32.dll"),
                                              "DebugActiveProcessStop");
        if (fn) fn(wd_targetPid);
    } else {
        if (wd_hTargetProc) TerminateProcess(wd_hTargetProc, 0);
    }

    if (g_hDebugThread) {
        WaitForSingleObject(g_hDebugThread, 3000);
        CloseHandle(g_hDebugThread);
        g_hDebugThread = NULL;
    }

    wd_dbghelp_unload();

    if (wd_hTargetProc) {
        CloseHandle(wd_hTargetProc);
        wd_hTargetProc = NULL;
    }

    wd_appState = APP_STOPPED;
    wd_mod_reset();
}
