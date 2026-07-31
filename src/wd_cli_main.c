/*
 * wd_cli_main.c — WINDIAG console front end
 * Compatible with Windows 2000 and higher. C89.
 */
#include "../include/wd_common.h"
#include <conio.h>
#include "../include/wd_backend.h"
#include "../include/wd_events.h"
#include "../include/wd_debug.h"
#include "../include/wd_compat.h"
#include "../include/wd_deepsnap.h"
#include "../include/wd_analyze.h"
#include "../include/wd_network.h"
#include "wd_disasm.h"

/* Stub UI handles for wd_network.c link resolution */
HWND g_hWnd = NULL;
HWND g_hProcList = NULL;
HWND g_hDebugPanel = NULL;
HWND g_hLogArea = NULL;

PROC_ENTRY g_allProcs[MAX_PROCS];
int        g_allProcCount = 0;
NET_DEBUG_STATE g_netDebugState;
BOOL            g_netHasContext = FALSE;

void apply_proc_filter(void);
void execute_gui_command(const char *cmd);


#define LOG_FILE "windiag_report.txt"

static FILE *g_log = NULL;

/* ── Console logging (separate from the ring buffer: CLI prints directly,
   ring buffer is a GUI-only concept, but we still drain it here so the
   CLI and GUI share the exact same debug/compat backends) ────────────── */
static void cli_log(const char *fmt, ...)
{
    va_list    ap;
    char       buf[1024];
    time_t     t;
    struct tm *tm_info;
    char       ts[32];

    time(&t);
    tm_info = localtime(&t);
    strftime(ts, sizeof(ts), "%H:%M:%S", tm_info);

    va_start(ap, fmt);
    _vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
    va_end(ap);
    buf[sizeof(buf) - 1] = '\0';

    printf("[%s] %s\n", ts, buf);
    fflush(stdout);
    if (g_log) {
        fprintf(g_log, "[%s] %s\n", ts, buf);
        fflush(g_log);
    }
}

static void cli_sep(void)
{
    cli_log("------------------------------------------------------------");
}

/* Drains the shared event ring buffer to the console. wd_debug.c and
   wd_compat.c both push into the ring; the CLI just prints anything
   sitting there whenever it gets a chance (after each blocking call). */
static void cli_flush_events(void)
{
    static EVT visible[MAX_VISIBLE];
    static int visCount = 0;
    int        i, start;

    wd_drain_ring(visible, &visCount, MAX_VISIBLE);

    /* Print only what's new since last flush by tracking a cursor;
       simplest correct approach for a linear CLI session is to just
       print everything currently buffered and then reset, since the
       CLI has no scrollback UI to preserve. */
    start = 0;
    for (i = start; i < visCount; i++) {
        if (visible[i].type == EVT_SEP) { cli_sep(); continue; }
        cli_log("%s", visible[i].msg);
    }
    visCount = 0;
}

/* ── Find PID by process name ─────────────────────────────────────────── */
static DWORD find_pid_by_name(const char *name)
{
    HANDLE         snap;
    PROCESSENTRY32 pe;
    DWORD          found = 0;
    char           lname[MAX_PATH], ltarget[MAX_PATH];
    int            i;

    strncpy(ltarget, name, MAX_PATH - 1);
    ltarget[MAX_PATH - 1] = '\0';
    for (i = 0; ltarget[i]; i++) ltarget[i] = (char)tolower((unsigned char)ltarget[i]);

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            strncpy(lname, pe.szExeFile, MAX_PATH - 1);
            lname[MAX_PATH - 1] = '\0';
            for (i = 0; lname[i]; i++) lname[i] = (char)tolower((unsigned char)lname[i]);
            if (strcmp(lname, ltarget) == 0) { found = pe.th32ProcessID; break; }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

static void list_processes(void)
{
    HANDLE         snap;
    PROCESSENTRY32 pe;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;

    printf("\n  PID     EXE\n");
    printf("  ------  ---------------------------------------\n");

    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            printf("  %-6lu  %s\n", pe.th32ProcessID, pe.szExeFile);
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    printf("\n");
}

static void usage(const char *prog)
{
    printf(
        "\n"
        "  WINDIAG - Windows System & Application Diagnostic Tool\n"
        "  Compatible with Windows 2000 and higher\n"
        "\n"
        "  Usage:\n"
        "    %s -p <PID>          Attach to running process by PID\n"
        "    %s -n <name.exe>     Attach to running process by name\n"
        "    %s -e <cmd> [args]   Launch and monitor a process\n"
        "    %s -l                List running processes\n"
        "    %s -evtlog           Read Application & System event logs only\n"
        "    %s -check <file.exe> Static Windows 2000+ compatibility scan\n"
        "                         (does NOT launch the file)\n"
        "    %s -controller <IP>  Connect to remote VM agent (default port 5000)\n"
        "    %s -agent            Listen for remote host controller (default port 5000)\n"
        "\n"
        "  Options:\n"
        "    -port <num>          Port to use for remote connection (default 5000)\n"
        "    -v                   Verbose (show DLL loads, thread events)\n"
        "    -firstchance         Log first-chance exceptions (can produce a lot of log)\n"
        "    -nolog               Don't read event logs after debug session\n"
        "    -deepsnap            Enable rolling pre-crash execution snapshot\n"
        "                         (required for !analyze --deep)\n"
        "    -o <file>            Save report to file (default: %s)\n"
        "    -sev <n>             With -check: minimum severity to print\n"
        "                         0=info 1=note 2=warn 3=fatal (default 0)\n"
        "\n"
        "  Debug commands (while paused):\n"
        "    !analyze             Basic crash analysis (exception + registers + stack)\n"
        "    !analyze -v          Full analysis (+ all-threads + module list)\n"
        "    !analyze --deep      Full + pre-crash snapshot (needs -deepsnap)\n"
        "\n"
        "  Examples:\n"
        "    %s -e myapp.exe\n"
        "    %s -e \"myapp.exe arg1 arg2\"\n"
        "    %s -p 1234\n"
        "    %s -n explorer.exe -v\n"
        "    %s -controller 192.168.1.10\n"
        "    %s -agent -port 6000\n"
        "\n"
        "  Notes:\n"
        "    - Run as Administrator for best results\n"
        "    - Place PDB files next to EXEs for symbol resolution\n"
        "    - On Windows 2000, attached processes are killed on exit\n"
        "    - -check works on any machine; it never runs the target, so\n"
        "      it is safe to use on files you don't trust yet\n"
        "    - -deepsnap records a rolling ring of runtime events; it uses\n"
        "      ~350 KB of RAM and must be enabled BEFORE attaching\n"
        "\n",
        prog, prog, prog, prog, prog, prog, prog, prog, LOG_FILE,
        prog, prog, prog, prog, prog, prog
    );
}

/* ── Memory dump (WinDbg-style hex+ASCII) ─────────────────────────────── */
static void dump_memory(DWORD addr, DWORD len)
{
    BYTE *buf;
    SIZE_T nr;
    DWORD i, j;

    if (len == 0) len = 64;
    buf = (BYTE *)malloc(len);
    if (!buf) {
        printf("Out of memory.\n");
        return;
    }

    if (!ReadProcessMemory(wd_hTargetProc, (LPCVOID)addr, buf, len, &nr)) {
        printf("Failed to read memory at 0x%08lX.\n", addr);
        free(buf);
        return;
    }

    for (i = 0; i < nr; i += 16) {
        printf("%08lX  ", addr + i);
        for (j = 0; j < 16; j++) {
            if (i + j < nr) {
                printf("%02X ", buf[i + j]);
            } else {
                printf("   ");
            }
            if (j == 7) printf(" ");
        }
        printf(" ");
        for (j = 0; j < 16; j++) {
            if (i + j < nr) {
                BYTE c = buf[i + j];
                if (c >= 32 && c < 127) {
                    printf("%c", c);
                } else {
                    printf(".");
                }
            }
        }
        printf("\n");
    }

    free(buf);
}

static void dump_memory_dd(DWORD addr, DWORD count)
{
    DWORD *buf;
    SIZE_T nr;
    DWORD i, j;
    DWORD bytes_to_read = count * 4;
    DWORD dwords_read;

    buf = (DWORD *)malloc(bytes_to_read);
    if (!buf) {
        printf("Out of memory.\n");
        return;
    }

    if (!ReadProcessMemory(wd_hTargetProc, (LPCVOID)addr, buf, bytes_to_read, &nr)) {
        printf("Failed to read memory at 0x%08lX.\n", addr);
        free(buf);
        return;
    }

    dwords_read = (DWORD)(nr / 4);
    for (i = 0; i < dwords_read; i += 4) {
        printf("%08lX  ", addr + i * 4);
        for (j = 0; j < 4; j++) {
            if (i + j < dwords_read) {
                printf("%08lX ", buf[i + j]);
            }
        }
        printf("\n");
    }
    free(buf);
}

static DWORD resolve_symbol_or_address(const char *name)
{
    char *end;
    DWORD addr = strtoul(name, &end, 16);
    if (*end == '\0') {
        return addr;
    }
    addr = (DWORD)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);
    if (addr) return addr;
    addr = (DWORD)GetProcAddress(GetModuleHandleA("kernel32.dll"), name);
    if (addr) return addr;
    addr = (DWORD)GetProcAddress(GetModuleHandleA("user32.dll"), name);
    if (addr) return addr;
    return 0;
}

static void unassemble_range(DWORD addr, int count, int is_gui)
{
    BYTE codeTemp[16];
    char disMsg[256];
    char line[512];
    SIZE_T nr;
    DWORD currAddr = addr;
    int i;
    int len;
    char hex[64];
    int h;

    if (is_gui) {
        wd_push_event(EVT_INFO, "--- Unassemble Function ---");
    } else {
        printf("--- Unassemble Function ---\n");
    }

    for (i = 0; i < count; i++) {
        if (!ReadProcessMemory(wd_hTargetProc, (LPCVOID)currAddr, codeTemp, 16, &nr) || nr == 0) {
            if (is_gui) wd_push_event(EVT_WARN, "Cannot read memory.");
            else printf("Cannot read memory.\n");
            break;
        }
        len = wd_disassemble(codeTemp, currAddr, disMsg, sizeof(disMsg));
        
        hex[0] = '\0';
        for (h = 0; h < len && h < 6; h++) {
            char htemp[8];
            sprintf(htemp, "%02X ", codeTemp[h]);
            strcat(hex, htemp);
        }

        _snprintf(line, sizeof(line), "  %08lX  %-18s  %s", currAddr, hex, disMsg);
        if (is_gui) {
            wd_push_event(EVT_INFO, line);
        } else {
            printf("%s\n", line);
        }
        currAddr += len;
    }
}



void wd_net_send_visible_history(void)
{
    /* No GUI visible log buffer in CLI build */
}

void apply_proc_filter(void)
{
    int i;
    printf("\n--- Remote Process List ---\n");
    printf("  PID     EXE\n");
    printf("  ------  ---------------------------------------\n");
    for (i = 0; i < g_allProcCount; i++) {
        printf("  %-6lu  %s\n", g_allProcs[i].pid, g_allProcs[i].name);
    }
    printf("\n");
}

void execute_gui_command(const char *line)
{
    if (strcmp(line, "g") == 0) {
        if (wd_appState == APP_RUNNING && wd_isPaused) {
            g_debugAction = ACTION_GO;
            SetEvent(g_hDebugContinueEvent);
            cli_log("Command: Go");
            /* Wait for debug thread to mark as running */
            while (wd_isPaused && wd_appState == APP_RUNNING) {
                Sleep(10);
            }
        } else {
            cli_log("Target is not paused.");
        }
    } else if (strcmp(line, "s") == 0) {
        if (wd_appState == APP_RUNNING && wd_isPaused) {
            g_debugAction = ACTION_STEP;
            SetEvent(g_hDebugContinueEvent);
            cli_log("Command: Step");
            while (wd_isPaused && wd_appState == APP_RUNNING) {
                Sleep(10);
            }
        } else {
            cli_log("Target is not paused.");
        }
    } else if (strcmp(line, "r") == 0) {
        if (g_dbgHasContext) {
            printf("EAX=%08lX EBX=%08lX ECX=%08lX EDX=%08lX\n",
                   g_dbgCtx.Eax, g_dbgCtx.Ebx, g_dbgCtx.Ecx, g_dbgCtx.Edx);
            printf("ESI=%08lX EDI=%08lX ESP=%08lX EBP=%08lX\n",
                   g_dbgCtx.Esi, g_dbgCtx.Edi, g_dbgCtx.Esp, g_dbgCtx.Ebp);
            printf("EIP=%08lX EFL=%08lX\n",
                   g_dbgCtx.Eip, g_dbgCtx.EFlags);
        } else {
            printf("No register context available.\n");
        }
    } else if (strncmp(line, "m ", 2) == 0) {
        DWORD addr = 0;
        DWORD length = 64;
        const char *p = line + 2;
        while (*p && isspace((unsigned char)*p)) p++;
        addr = strtoul(p, (char **)&p, 16);
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p) {
            length = strtoul(p, NULL, 10);
        }
        if (addr != 0) {
            dump_memory(addr, length);
        } else {
            printf("Invalid address.\n");
        }
    } else if (strcmp(line, "dd") == 0 || strncmp(line, "dd ", 3) == 0) {
        DWORD addr = 0;
        DWORD count = 16;
        if (strcmp(line, "dd") == 0) {
            if (g_dbgHasContext) {
                addr = g_dbgCtx.Eip;
            } else {
                printf("No register context available.\n");
            }
        } else {
            const char *p = line + 3;
            while (*p && isspace((unsigned char)*p)) p++;
            addr = strtoul(p, (char **)&p, 16);
            while (*p && isspace((unsigned char)*p)) p++;
            if (*p) {
                count = strtoul(p, NULL, 10);
            }
        }
        if (addr != 0) {
            dump_memory_dd(addr, count);
        } else if (strcmp(line, "dd") != 0) {
            printf("Invalid address.\n");
        }
    } else if (strcmp(line, "uf") == 0 || strncmp(line, "uf ", 3) == 0) {
        char sym[128];
        DWORD addr = 0;
        DWORD count = 10;
        if (strcmp(line, "uf") == 0) {
            if (g_dbgHasContext) {
                addr = g_dbgCtx.Eip;
            } else {
                printf("No register context available.\n");
            }
        } else {
            const char *p = line + 3;
            int sidx = 0;
            while (*p && isspace((unsigned char)*p)) p++;
            while (*p && !isspace((unsigned char)*p) && sidx < 127) {
                sym[sidx++] = *p++;
            }
            sym[sidx] = '\0';
            while (*p && isspace((unsigned char)*p)) p++;
            if (*p) {
                count = strtoul(p, NULL, 10);
            }
            if (sidx > 0) {
                addr = resolve_symbol_or_address(sym);
            }
        }
        if (addr != 0) {
            unassemble_range(addr, count, 0);
        } else if (strcmp(line, "uf") != 0) {
            printf("Invalid symbol or address.\n");
        }
    } else if (strncmp(line, "b ", 2) == 0) {
        DWORD addr = strtoul(line + 2, NULL, 16);
        if (addr != 0) {
            wd_bp_add(addr);
            cli_log("Breakpoint added at 0x%08lX", addr);
        } else {
            printf("Invalid address.\n");
        }
    } else if (strncmp(line, "d ", 2) == 0) {
        DWORD addr = strtoul(line + 2, NULL, 16);
        if (addr != 0) {
            wd_bp_remove(addr);
            cli_log("Breakpoint removed from 0x%08lX", addr);
        } else {
            printf("Invalid address.\n");
        }
    } else if (strcmp(line, "q") == 0) {
        wd_stop_monitoring();
    } else if (strncmp(line, "!analyze", 8) == 0 && (line[8] == '\0' || isspace((unsigned char)line[8]) || line[8] == '-')) {
        int vb   = (strstr(line, "-v") || strstr(line, "--deep")) ? 1 : 0;
        int deep = strstr(line, "--deep") ? 1 : 0;
        if (!g_dbgHasContext) {
            printf("No register context available — target must be paused.\n");
        } else {
            EXCEPTION_RECORD *erPtr = g_lastExceptionValid
                                      ? &g_lastExceptionRecord : NULL;
            wd_analyze_crash(wd_hTargetProc, &g_dbgCtx, erPtr,
                             vb, deep);
            cli_flush_events();
        }
    } else if (strncmp(line, "!srcpath", 8) == 0 || strncmp(line, "!sympath", 8) == 0 || strncmp(line, ".sympath", 8) == 0) {
        const char *path = line + 8;
        while (*path == ' ' || *path == '\t') path++;
        /* Strip trailing whitespace/newline */
        {
            char *p = (char *)path + strlen(path) - 1;
            while (p >= path && isspace((unsigned char)*p)) {
                *p = '\0';
                p--;
            }
        }
        if (*path == '\0') {
            printf("Symbol/Source search path: %s\n", wd_get_src_path());
        } else {
            wd_set_src_path(path);
            printf("Symbol/Source search path set to: %s\n", wd_get_src_path());
        }
    } else {
        printf("Unknown command.\n");
    }
}



int main(int argc, char **argv)
{
    int         i;
    DWORD       pid       = 0;
    const char *procname  = NULL;
    const char *exepath   = NULL;
    const char *checkpath = NULL;
    const char *outfile   = LOG_FILE;
    int         only_evtl = 0;
    int         sevFilter = SEV_INFO;
    int         autoGo    = 0;  /* -go: auto-continue past initial breakpoint */
    int         autoAnalyze = 0; /* -autoanalyze: auto !analyze -v on crash, then quit */
    int         stdinIsConsole = 0;
    char        cmdline[4096];
    const char *controllerIp = NULL;
    int         isAgent = 0;
    int         controllerPort = 5000;

    printf("\n  WINDIAG v2.0 - Windows Diagnostic Tool (C89, Win2000+)\n\n");

    if (argc < 2) { usage(argv[0]); return 1; }

    cmdline[0] = '\0';

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0) {
            wd_verbose = 1;
        } else if (strcmp(argv[i], "-firstchance") == 0) {
            wd_logFirstChance = 1;
        } else if (strcmp(argv[i], "-nolog") == 0) {
            wd_doEventLog = 0;
        } else if (strcmp(argv[i], "-deepsnap") == 0) {
            wd_snap_enable(1);
            cli_log("Deep execution snapshot: ENABLED (ring=%d entries)",
                    WD_SNAP_RING_SIZE);
        } else if (strcmp(argv[i], "-l") == 0) {
            list_processes();
            return 0;
        } else if (strcmp(argv[i], "-evtlog") == 0) {
            only_evtl = 1;
        } else if (strcmp(argv[i], "-check") == 0 && i + 1 < argc) {
            checkpath = argv[++i];
        } else if (strcmp(argv[i], "-sev") == 0 && i + 1 < argc) {
            sevFilter = atoi(argv[++i]);
            if (sevFilter < SEV_INFO)  sevFilter = SEV_INFO;
            if (sevFilter > SEV_FATAL) sevFilter = SEV_FATAL;
        } else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            pid = (DWORD)atol(argv[++i]);
        } else if (strcmp(argv[i], "-n") == 0 && i + 1 < argc) {
            procname = argv[++i];
        } else if (strcmp(argv[i], "-controller") == 0 && i + 1 < argc) {
            controllerIp = argv[++i];
        } else if (strcmp(argv[i], "-agent") == 0) {
            isAgent = 1;
        } else if (strcmp(argv[i], "-port") == 0 && i + 1 < argc) {
            controllerPort = atoi(argv[++i]);
        } else if (strcmp(argv[i], "-e") == 0 && i + 1 < argc) {
            int j;
            exepath = argv[++i];
            strncpy(cmdline, exepath, sizeof(cmdline) - 1);
            for (j = i + 1; j < argc; j++) {
                strncat(cmdline, " ", sizeof(cmdline) - strlen(cmdline) - 1);
                strncat(cmdline, argv[j], sizeof(cmdline) - strlen(cmdline) - 1);
            }
            i = argc;
        } else if (strcmp(argv[i], "-srcpath") == 0 && i + 1 < argc) {
            wd_set_src_path(argv[++i]);
            cli_log("Source search path: %s", wd_get_src_path());
        } else if (strcmp(argv[i], "-go") == 0) {
            autoGo = 1;
        } else if (strcmp(argv[i], "-autoanalyze") == 0) {
            autoAnalyze = 1;
            autoGo = 1; /* -autoanalyze implies -go */
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            outfile = argv[++i];
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            usage(argv[0]);
            return 1;
        }
    }

    g_log = fopen(outfile, "w");
    if (!g_log)
        fprintf(stderr, "Warning: cannot create log file '%s'\n", outfile);
    else
        cli_log("Log file: %s", outfile);

    wd_events_init();
    wd_events_set_notify_window(NULL); /* CLI polls manually, no window */

    /* ── Agent Mode ────────────────────────────────────────────────────── */
    if (isAgent) {
        wd_net_init();
        if (!wd_net_start_agent(controllerPort)) {
            cli_log("Failed to start Agent listener.");
            goto done;
        }
        cli_log("Agent listening on port %d... Press Ctrl+C to exit.", controllerPort);
        
        while (g_netRole == NET_ROLE_AGENT) {
            Sleep(100);
            cli_flush_events();
        }
        goto done;
    }

    /* ── Controller Mode ────────────────────────────────────────────────── */
    if (controllerIp) {
        wd_net_init();
        if (!wd_net_start_controller(controllerIp, controllerPort)) {
            cli_log("Failed to connect to Agent at %s:%d.", controllerIp, controllerPort);
            goto done;
        }
        
        cli_log("Connected to Agent. Remote session active.");
        
        /* Detect if stdin is a real console (not a pipe/redirect) */
        {
            DWORD mode;
            HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
            stdinIsConsole = (hStdin != INVALID_HANDLE_VALUE &&
                              GetConsoleMode(hStdin, &mode));
        }
        
        while (g_netConnected) {
            Sleep(100);
            cli_flush_events();
            
            if (g_netHasContext) {
                /* Display Remote register state */
                printf("\n============================================================\n");
                printf("REMOTE REGISTERS:\n");
                printf("EAX=%08lX EBX=%08lX ECX=%08lX EDX=%08lX\n",
                       g_netDebugState.eax, g_netDebugState.ebx, g_netDebugState.ecx, g_netDebugState.edx);
                printf("ESI=%08lX EDI=%08lX ESP=%08lX EBP=%08lX\n",
                       g_netDebugState.esi, g_netDebugState.edi, g_netDebugState.esp, g_netDebugState.ebp);
                printf("EIP=%08lX EFL=%08lX\n",
                       g_netDebugState.eip, g_netDebugState.eflags);
                
                /* Disassembly view */
                if (g_netDebugState.disasmCount > 0) {
                    DWORD d;
                    printf("\nREMOTE DISASSEMBLY:\n");
                    for (d = 0; d < g_netDebugState.disasmCount; d++) {
                        printf("%s\n", g_netDebugState.disasmLines[d]);
                    }
                }
                
                /* Stack view */
                if (g_netDebugState.hasStack) {
                    int s;
                    printf("\nREMOTE STACK DUMP:\n");
                    for (s = 0; s < 10; s++) {
                        printf("ESP+%02X: %08lX\n", s * 4, g_netDebugState.stackVal[s]);
                    }
                }
                
                printf("\nRemote commands: [g] Go, [s] Step, [b <hex_addr>] Add BP, [d <hex_addr>] Del BP,\n");
                printf("                 [!analyze] Crash analysis, [q] Disconnect\n");
                printf("(windiag-remote) ");
                fflush(stdout);
                
                {
                    char line[128];
                    if (fgets(line, sizeof(line), stdin)) {
                        int len = (int)strlen(line);
                        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
                            line[--len] = '\0';
                        }
                        
                        if (strcmp(line, "g") == 0) {
                            wd_net_send_cmd(PKT_CMD_GO, NULL, 0);
                            cli_log("Sent Go cmd...");
                            g_netHasContext = FALSE;
                        } else if (strcmp(line, "s") == 0) {
                            wd_net_send_cmd(PKT_CMD_STEP, NULL, 0);
                            cli_log("Sent Step cmd...");
                            g_netHasContext = FALSE;
                        } else if (strcmp(line, "q") == 0) {
                            wd_net_stop();
                        } else {
                            /* Send raw command to execute on remote agent */
                            wd_net_send_cmd(PKT_CMD_EXEC_DBG, line, strlen(line));
                        }
                    }
                }
            } else {
                /* Target is running or not attached yet. Non-blocking keys. */
                if (stdinIsConsole && _kbhit()) {
                    int ch = _getch();
                    if (ch == 'p' || ch == 'P') {
                        cli_log("Requesting remote pause...");
                        wd_net_send_cmd(PKT_CMD_PAUSE, NULL, 0);
                    } else if (ch == 'l' || ch == 'L') {
                        cli_log("Requesting remote process list...");
                        wd_net_send_cmd(PKT_CMD_REQ_PROCS, NULL, 0);
                    } else if (ch == 'e' || ch == 'E') {
                        char cmd[260];
                        printf("Enter remote command to run: ");
                        fflush(stdout);
                        if (fgets(cmd, sizeof(cmd), stdin)) {
                            int len = (int)strlen(cmd);
                            while (len > 0 && (cmd[len - 1] == '\n' || cmd[len - 1] == '\r')) {
                                cmd[--len] = '\0';
                            }
                            if (cmd[0] != '\0') {
                                wd_net_send_cmd(PKT_CMD_EXEC_DBG, cmd, strlen(cmd));
                            }
                        }
                    } else if (ch == 'a' || ch == 'A') {
                        char pidStr[32];
                        DWORD rpid;
                        printf("Enter remote PID to attach: ");
                        fflush(stdout);
                        if (fgets(pidStr, sizeof(pidStr), stdin)) {
                            rpid = (DWORD)atol(pidStr);
                            if (rpid > 0) {
                                wd_net_send_cmd(PKT_CMD_ATTACH, &rpid, sizeof(rpid));
                            }
                        }
                    } else if (ch == 'r' || ch == 'R') {
                        char rpath[260];
                        printf("Enter remote program to launch: ");
                        fflush(stdout);
                        if (fgets(rpath, sizeof(rpath), stdin)) {
                            int len = (int)strlen(rpath);
                            while (len > 0 && (rpath[len - 1] == '\n' || rpath[len - 1] == '\r')) {
                                rpath[--len] = '\0';
                            }
                            if (rpath[0] != '\0') {
                                wd_net_send_cmd(PKT_CMD_LAUNCH, rpath, strlen(rpath));
                            }
                        }
                    } else if (ch == 'd' || ch == 'D') {
                        wd_net_send_cmd(PKT_CMD_DETACH, NULL, 0);
                    } else if (ch == 'q' || ch == 'Q') {
                        wd_net_stop();
                    }
                }
            }
        }
        goto done;
    }

    /* ── Static compatibility scan mode: never launches anything ────── */
    if (checkpath) {
        COMPAT_REPORT report;
        cli_sep();
        cli_log("STATIC COMPATIBILITY SCAN (file is NOT executed)");
        cli_sep();
        wd_compat_scan_file(checkpath, &report);
        wd_compat_report_to_events(&report, sevFilter);
        cli_flush_events();
        cli_sep();
        cli_log("Scan complete. Worst finding: %s",
                wd_compat_severity_name(report.worstSeverity));
        goto done;
    }

    /* ── Event log only mode ──────────────────────────────────────────── */
    if (only_evtl) {
        cli_sep();
        cli_log("EVENT LOG SCAN");
        cli_sep();
        wd_read_event_logs();
        cli_flush_events();
        goto done;
    }

    /* ── Resolve process name to PID ──────────────────────────────────── */
    if (procname && !pid) {
        pid = find_pid_by_name(procname);
        if (!pid) {
            fprintf(stderr, "ERROR: Process '%s' not found.\n", procname);
            goto done;
        }
        cli_log("Found '%s' as PID %lu", procname, pid);
    }

    cli_sep();

    if (pid) {
        cli_log("Attaching to PID %lu ...", pid);
        if (!wd_start_monitoring_pid(pid)) { cli_flush_events(); goto done; }
        cli_log("Attached. Monitoring...");
    } else if (exepath) {
        cli_log("Launching: %s", cmdline);
        if (!wd_start_monitoring_launch(cmdline)) { cli_flush_events(); goto done; }
        cli_log("Process launched. Monitoring...");
    } else {
        fprintf(stderr, "No target specified.\n");
        usage(argv[0]);
        goto done;
    }

    cli_sep();
    if (wd_dbghelp_available())
        cli_log("DbgHelp symbol resolution: ACTIVE");
    else
        cli_log("DbgHelp: not available - using module+offset resolution");
    cli_sep();

    /* The CLI's monitoring calls above already spun up the background
       debug thread (shared with the GUI). For a single-threaded console
       session we just poll the ring buffer until the thread reports
       APP_STOPPED, printing whatever lands. If paused, we offer interactive
       controls. Press 'p' while running to break into the debugger. */
    /* Detect if stdin is a real console (not a pipe/redirect) */
    {
        DWORD mode;
        HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
        stdinIsConsole = (hStdin != INVALID_HANDLE_VALUE &&
                          GetConsoleMode(hStdin, &mode));
    }

    while (wd_appState == APP_RUNNING) {
        Sleep(100);
        cli_flush_events();

        /* Non-blocking key check: press 'p' to pause the target.
         * Only check _kbhit() when stdin is a real console, otherwise
         * it may interfere with piped/redirected stdin. */
        if (!wd_isPaused && stdinIsConsole) {
            if (_kbhit()) {
                int ch = _getch();
                if (ch == 'p' || ch == 'P') {
                    cli_log("Pausing target...");
                    wd_debug_break_target();
                    Sleep(200);
                }
            }
        }

        if (wd_isPaused) {
            char line[128];

            /* Auto-go: skip the initial breakpoint automatically */
            if (autoGo) {
                autoGo = 0; /* only auto-go once */
                cli_log("Auto-continuing past initial breakpoint...");
                g_debugAction = ACTION_GO;
                SetEvent(g_hDebugContinueEvent);
                /* Wait for debug thread to mark as running */
                while (wd_isPaused && wd_appState == APP_RUNNING) {
                    Sleep(10);
                }
                continue;
            }

            /* Auto-analyze: if we hit a crash, run !analyze -v and quit */
            if (autoAnalyze && g_dbgHasContext && g_lastExceptionValid) {
                cli_log("Auto-analyzing crash...");
                wd_analyze_crash(wd_hTargetProc, &g_dbgCtx,
                                 &g_lastExceptionRecord, 1, wd_snap_is_enabled());
                cli_flush_events();
                wd_stop_monitoring();
                break;
            }

            printf("\n============================================================\n");
            printf("Commands: [g] Go, [s] Step, [b <hex_addr>] Add BP, [d <hex_addr>] Del BP,\n");
            printf("          [r] Regs, [m <hex_addr> [len]] Mem, [dd <hex_addr> [count]] Dword Dump,\n");
            printf("          [uf <symbol/addr> [count]] Unassemble,\n");
            printf("          [!analyze] [!analyze -v] [!analyze --deep] Crash analysis,\n");
            printf("          [q] Quit\n");
            printf("(windiag-dbg) ");
            fflush(stdout);
            if (fgets(line, sizeof(line), stdin)) {
                int len = (int)strlen(line);
                while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
                    line[--len] = '\0';
                }

                execute_gui_command(line);
            } else {
                /* EOF on stdin — detach cleanly */
                wd_stop_monitoring();
            }
        }
    }
    cli_flush_events(); /* final drain after thread posts "Session complete." */

    if (!wd_launched) {
        /* wd_stop_monitoring() also detaches; here the process already
           exited on its own, so just make sure resources are released. */
    }
    wd_stop_monitoring();

done:
    cli_sep();
    cli_log("WINDIAG session complete. Report saved to: %s", outfile);
    if (g_log) fclose(g_log);
    wd_events_shutdown();
    return 0;
}
