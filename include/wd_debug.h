/*
 * wd_debug.h — Win32 debug-API event loop: attach / launch / monitor
 */
#ifndef WD_DEBUG_H
#define WD_DEBUG_H

#include "wd_common.h"
#include "wd_deepsnap.h"

/* Global monitoring state (read-only to callers; owned by wd_debug.c) */
extern int    wd_appState;      /* APP_IDLE / APP_RUNNING / APP_STOPPED  */
extern DWORD  wd_targetPid;
extern HANDLE wd_hTargetProc;
extern int    wd_verbose;       /* log DLL load/unload, thread events    */
extern int    wd_doEventLog;    /* read Application/System log at end    */
extern int    wd_logFirstChance; /* 1 = log first-chance exceptions       */
extern int    wd_breakOnAttach;  /* 1 = pause at initial breakpoint on attach */
extern int    wd_launched;      /* 1 = we created the process ourselves  */
extern DWORD  wd_exCount;
extern DWORD  wd_dllCount;
extern DWORD  wd_dbgStrCount;

extern int    wd_isPaused;      /* 1 = target is halted at breakpoint/crash */
extern CONTEXT g_dbgCtx;        /* Registers context of the halted target thread */
extern BOOL    g_dbgHasContext;  /* 1 = g_dbgCtx is valid */
extern DWORD   g_dbgThreadId;
extern HANDLE  g_dbgThreadHandle;
extern HANDLE  g_hDebugContinueEvent; /* Event to signal debug thread continuation */
extern int     g_debugAction;    /* ACTION_NONE / ACTION_STEP / ACTION_GO */

/* Last captured exception info — written by debug loop, read by !analyze */
extern EXCEPTION_RECORD g_lastExceptionRecord;
extern BOOL             g_lastExceptionValid;  /* 1 = g_lastExceptionRecord is fresh */

#define ACTION_NONE 0
#define ACTION_STEP 1
#define ACTION_GO   2

#define MAX_BREAKPOINTS 32
typedef struct {
    DWORD addr;
    BYTE  origByte;
    int   active;
} BREAKPOINT;

extern BREAKPOINT g_breakpoints[MAX_BREAKPOINTS];
extern int        g_bpCount;

/* Breakpoint management */
int  wd_bp_add(DWORD addr);
int  wd_bp_remove(DWORD addr);
void wd_bp_clear_all(void);
int  wd_bp_is_active(DWORD addr);

/* Set notify window for debugging status changes */
void wd_debug_set_notify_window(HWND hwnd);

/* Attach to an existing PID and start monitoring on a worker thread.
 * Non-blocking: returns immediately, events arrive via wd_push_event(). */
int wd_start_monitoring_pid(DWORD pid);

/* Launch a new process under the debugger and start monitoring. */
int wd_start_monitoring_launch(const char *cmdline);

/* CLI-only: blocking variant that runs the debug loop on the calling
 * thread until the target exits. Used by the console front end. */
void wd_debug_loop_blocking(void);

/* Stop monitoring: detach if attached, terminate if launched, join thread. */
void wd_stop_monitoring(void);

/* Request debugger pause/break in the target process. */
int wd_debug_break_target(void);

/* Read Application + System event logs (errors/warnings only) and push
 * them as events. Safe to call standalone (evtlog-only mode) or after
 * a debug session. */
void wd_read_event_logs(void);

#endif /* WD_DEBUG_H */
