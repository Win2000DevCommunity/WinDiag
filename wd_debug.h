/*
 * wd_debug.h — Win32 debug-API event loop: attach / launch / monitor
 */
#ifndef WD_DEBUG_H
#define WD_DEBUG_H

#include "wd_common.h"

/* Global monitoring state (read-only to callers; owned by wd_debug.c) */
extern int    wd_appState;      /* APP_IDLE / APP_RUNNING / APP_STOPPED  */
extern DWORD  wd_targetPid;
extern HANDLE wd_hTargetProc;
extern int    wd_verbose;       /* log DLL load/unload, thread events    */
extern int    wd_doEventLog;    /* read Application/System log at end    */
extern int    wd_launched;      /* 1 = we created the process ourselves  */
extern DWORD  wd_exCount;
extern DWORD  wd_dllCount;
extern DWORD  wd_dbgStrCount;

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

/* Read Application + System event logs (errors/warnings only) and push
 * them as events. Safe to call standalone (evtlog-only mode) or after
 * a debug session. */
void wd_read_event_logs(void);

#endif /* WD_DEBUG_H */
