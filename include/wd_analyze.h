/*
 * wd_analyze.h -- WinDbg-style !analyze -v deep crash post-mortem
 *
 * Provides wd_analyze_crash() which is invoked when the debug loop halts
 * on a fatal exception.  It emits a structured, multi-section crash report
 * into the shared event ring so both CLI and GUI display it uniformly.
 *
 * Three verbosity levels:
 *
 *   !analyze           verbose=0, deepmode=0
 *     - Exception banner, faulting instruction disassembly, register dump,
 *       AV deep-dive, call stack (64 frames, EXT/RUNTIME tagged), root-cause
 *       heuristic.
 *
 *   !analyze -v        verbose=1, deepmode=0
 *     - Everything above PLUS all-threads stack dump and loaded module list.
 *
 *   !analyze --deep    verbose=1, deepmode=1
 *     - Everything above PLUS pre-crash execution snapshot replay
 *       (requires deepsnap to have been enabled before attaching).
 *       If deepsnap was not enabled, prints a clear advisory instead.
 *
 * C89, Windows 2000+ (_WIN32_WINNT 0x0500)
 */
#ifndef WD_ANALYZE_H
#define WD_ANALYZE_H

#include "wd_common.h"

/*
 * Run the full crash analysis.
 *
 *   hProc      — handle to the target process (wd_hTargetProc)
 *   ctx        — CONTEXT captured from the faulting thread (may be NULL
 *                if called outside a debug pause — analysis degrades
 *                gracefully)
 *   er         — EXCEPTION_RECORD from the debug event (may be NULL)
 *   verbose    — 0 = basic, 1 = full (all-threads + module list)
 *   deepmode   — 1 = also replay the pre-crash execution snapshot
 */
void wd_analyze_crash(HANDLE hProc,
                      CONTEXT *ctx,
                      EXCEPTION_RECORD *er,
                      int verbose,
                      int deepmode);

/*
 * Enumerate all threads of hProc, open each, capture context, and walk
 * its EBP stack.  Results are pushed as EVT_INFO events.
 * skipTid: skip this TID (the one already analysed as the faulting thread).
 */
void wd_analyze_thread_list(HANDLE hProc, DWORD skipTid);

#endif /* WD_ANALYZE_H */
