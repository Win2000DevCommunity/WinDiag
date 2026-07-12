/*
 * wd_cli_main.c — WINDIAG console front end
 * Compatible with Windows 2000 and higher. C89.
 */
#include "../include/wd_common.h"
#include "../include/wd_backend.h"
#include "../include/wd_events.h"
#include "../include/wd_debug.h"
#include "../include/wd_compat.h"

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
    if (g_log) fprintf(g_log, "[%s] %s\n", ts, buf);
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
        "\n"
        "  Options:\n"
        "    -v                   Verbose (show DLL loads, thread events)\n"
        "    -nolog               Don't read event logs after debug session\n"
        "    -o <file>            Save report to file (default: %s)\n"
        "    -sev <n>             With -check: minimum severity to print\n"
        "                         0=info 1=note 2=warn 3=fatal (default 0)\n"
        "\n"
        "  Examples:\n"
        "    %s -e myapp.exe\n"
        "    %s -e \"myapp.exe arg1 arg2\"\n"
        "    %s -p 1234\n"
        "    %s -n explorer.exe -v\n"
        "    %s -evtlog\n"
        "    %s -check myapp.exe\n"
        "    %s -check mydll.dll -sev 2\n"
        "\n"
        "  Notes:\n"
        "    - Run as Administrator for best results\n"
        "    - Place PDB files next to EXEs for symbol resolution\n"
        "    - On Windows 2000, attached processes are killed on exit\n"
        "    - -check works on any machine; it never runs the target, so\n"
        "      it is safe to use on files you don't trust yet\n"
        "\n",
        prog, prog, prog, prog, prog, prog, LOG_FILE,
        prog, prog, prog, prog, prog, prog, prog
    );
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
    char        cmdline[4096];

    printf("\n  WINDIAG v2.0 - Windows Diagnostic Tool (C89, Win2000+)\n\n");

    if (argc < 2) { usage(argv[0]); return 1; }

    cmdline[0] = '\0';

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0) {
            wd_verbose = 1;
        } else if (strcmp(argv[i], "-nolog") == 0) {
            wd_doEventLog = 0;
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
        } else if (strcmp(argv[i], "-e") == 0 && i + 1 < argc) {
            int j;
            exepath = argv[++i];
            strncpy(cmdline, exepath, sizeof(cmdline) - 1);
            for (j = i + 1; j < argc; j++) {
                strncat(cmdline, " ", sizeof(cmdline) - strlen(cmdline) - 1);
                strncat(cmdline, argv[j], sizeof(cmdline) - strlen(cmdline) - 1);
            }
            i = argc;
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
       APP_STOPPED, printing whatever lands. */
    while (wd_appState == APP_RUNNING) {
        Sleep(100);
        cli_flush_events();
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
