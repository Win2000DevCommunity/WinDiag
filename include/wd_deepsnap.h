/*
 * wd_deepsnap.h -- Rolling pre-crash execution snapshot ring buffer
 *
 * When enabled (wd_snap_enable(1)), the debug event loop pushes a lightweight
 * entry into a fixed-size ring buffer every time a significant runtime event
 * occurs (exception, DLL load, any call site sampled at a debug event).
 * On crash, wd_snap_dump_before_crash() replays the last N entries into the
 * event log so the user can see what the program was doing for ~1 minute
 * before it died.
 *
 * The feature is COMPLETELY OPTIONAL and zero-cost when disabled.
 * Cost when enabled: WD_SNAP_RING_SIZE * sizeof(WD_SNAP_ENTRY) bytes of RAM
 * (default ~320 KB), plus one InterlockedExchangeAdd per debug event.
 *
 * C89, Windows 2000+ (_WIN32_WINNT 0x0500)
 */
#ifndef WD_DEEPSNAP_H
#define WD_DEEPSNAP_H

#include "wd_common.h"

/* ── Event type tags ──────────────────────────────────────────────────── */
#define SNAP_EVT_EXCEPTION  0   /* exception fired at this EIP            */
#define SNAP_EVT_DLL_LOAD   1   /* DLL loaded at this base address        */
#define SNAP_EVT_BREAKPOINT 2   /* software breakpoint hit                */
#define SNAP_EVT_SINGLESTEP 3   /* single-step trap                       */
#define SNAP_EVT_THREAD     4   /* thread created / exited (addr = TID)   */

/* ── One snapshot entry ───────────────────────────────────────────────── */
#define WD_SNAP_SYM_LEN  48
#define WD_SNAP_MOD_LEN  32

typedef struct {
    DWORD tickCount;                /* GetTickCount() at the moment of push */
    DWORD eip;                      /* EIP / address of the event           */
    int   evtType;                  /* SNAP_EVT_* constant                  */
    int   firstChance;              /* 1 if first-chance exception          */
    char  sym[WD_SNAP_SYM_LEN];    /* resolved symbol (may be truncated)   */
    char  mod[WD_SNAP_MOD_LEN];    /* module basename                      */
} WD_SNAP_ENTRY;

/*
 * Ring buffer size.  4096 entries × 88 bytes ≈ 352 KB.
 * At one debug-event per millisecond (typical workload) that covers
 * roughly 4 seconds; for quiescent processes it can cover many minutes.
 * Increase if your target is very event-heavy.
 */
#define WD_SNAP_RING_SIZE 4096

/* ── Public API ───────────────────────────────────────────────────────── */

/* Enable or disable snapshot recording (0 = off, 1 = on).
 * Calling with on=0 also resets the ring. */
void wd_snap_enable(int on);

/* Query whether snapshot recording is currently enabled. */
int  wd_snap_is_enabled(void);

/* Push one entry into the ring.  Thread-safe via InterlockedExchangeAdd.
 * No-op when disabled. */
void wd_snap_push(HANDLE hProc, DWORD eip, int evtType, int firstChance);

/* Replay up to max_entries entries (most recent first) into the event log.
 * Entries are emitted as EVT_INFO events into the shared ring buffer so
 * both the CLI and GUI will display them. */
void wd_snap_dump_before_crash(int max_entries);

/* Clear the ring buffer (called at the start of each new debug session). */
void wd_snap_reset(void);

#endif /* WD_DEEPSNAP_H */
