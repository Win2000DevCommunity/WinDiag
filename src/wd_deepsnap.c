/*
 * wd_deepsnap.c -- Rolling pre-crash execution snapshot ring buffer
 *
 * C89, Windows 2000+ (_WIN32_WINNT 0x0500)
 */
#include "../include/wd_deepsnap.h"
#include "../include/wd_backend.h"
#include "../include/wd_events.h"

/* ── Ring buffer state ────────────────────────────────────────────────── */
static WD_SNAP_ENTRY g_snapRing[WD_SNAP_RING_SIZE];

/*
 * g_snapHead is the index of the NEXT slot to write (modulo ring size).
 * We use InterlockedExchangeAdd for thread-safe increment without needing
 * a critical section on every push — only the write index needs atomicity,
 * individual entry writes don't race because each thread grabs a unique slot.
 */
static LONG g_snapHead    = 0;
static LONG g_snapCount   = 0;     /* total entries ever pushed (for replay) */
static int  g_snapEnabled = 0;

/* ── Enable / disable ─────────────────────────────────────────────────── */
void wd_snap_enable(int on)
{
    g_snapEnabled = on;
    if (!on) {
        wd_snap_reset();
    }
}

int wd_snap_is_enabled(void)
{
    return g_snapEnabled;
}

/* ── Reset ────────────────────────────────────────────────────────────── */
void wd_snap_reset(void)
{
    memset(g_snapRing, 0, sizeof(g_snapRing));
    /* Use InterlockedExchange to atomically reset the counters */
    InterlockedExchange(&g_snapHead,  0);
    InterlockedExchange(&g_snapCount, 0);
}

/* ── Push one entry ───────────────────────────────────────────────────── */
void wd_snap_push(HANDLE hProc, DWORD eip, int evtType, int firstChance)
{
    LONG     slot;
    DWORD    offset;
    WD_SNAP_ENTRY *e;
    const char    *modName;

    if (!g_snapEnabled) return;

    /* Atomically claim a slot */
    slot = InterlockedExchangeAdd(&g_snapHead, 1) % WD_SNAP_RING_SIZE;
    InterlockedIncrement(&g_snapCount);

    e = &g_snapRing[slot];
    e->tickCount   = GetTickCount();
    e->eip         = eip;
    e->evtType     = evtType;
    e->firstChance = firstChance;

    /* Resolve symbol — best effort, no crash if it fails */
    wd_sym_resolve(eip, e->sym, WD_SNAP_SYM_LEN);

    /* Resolve module */
    e->mod[0] = '\0';
    modName = wd_mod_resolve(eip, &offset);
    if (modName) {
        /* Extract basename only */
        const char *p    = modName;
        const char *last = modName;
        while (*p) {
            if (*p == '\\' || *p == '/') last = p + 1;
            p++;
        }
        strncpy(e->mod, last, WD_SNAP_MOD_LEN - 1);
        e->mod[WD_SNAP_MOD_LEN - 1] = '\0';
    }

    (void)hProc; /* reserved for future use (e.g. sampling stack frames) */
}

/* ── Replay (most recent first) ───────────────────────────────────────── */
void wd_snap_dump_before_crash(int max_entries)
{
    LONG total, start, i;
    char buf[256];
    const char *evtNames[5];

    evtNames[0] = "EXCEPTION";
    evtNames[1] = "DLL-LOAD ";
    evtNames[2] = "BREAKPNT ";
    evtNames[3] = "SINGLEST ";
    evtNames[4] = "THREAD   ";

    if (!g_snapEnabled) {
        wd_push_event(EVT_WARN,
            "Deep snapshot not enabled. Use -deepsnap flag (CLI) or enable"
            " 'Deep Snapshot' in Settings before attaching to record"
            " pre-crash execution history.");
        return;
    }

    total = g_snapCount;
    if (total == 0) {
        wd_push_event(EVT_INFO, "  (snapshot ring is empty — no events recorded yet)");
        return;
    }

    if (max_entries <= 0 || max_entries > WD_SNAP_RING_SIZE)
        max_entries = WD_SNAP_RING_SIZE;

    if (total < (LONG)max_entries)
        max_entries = (int)total;

    _snprintf(buf, sizeof(buf),
        "--- Execution Snapshot: last %d events before crash ---",
        max_entries);
    wd_push_event(EVT_INFO, buf);

    /*
     * Walk backwards from (g_snapHead - 1) to recover chronological order.
     * We emit them in reverse-traversal order so the log reads newest-last
     * (chronological = oldest at top), consistent with call-stack display.
     */
    start = (g_snapHead - 1 + WD_SNAP_RING_SIZE) % WD_SNAP_RING_SIZE;

    for (i = 0; i < max_entries; i++) {
        LONG idx = (start - i + WD_SNAP_RING_SIZE * 2) % WD_SNAP_RING_SIZE;
        const WD_SNAP_ENTRY *e = &g_snapRing[idx];
        const char *typeName;

        if (e->tickCount == 0) continue; /* empty slot */

        if (e->evtType >= 0 && e->evtType <= 4)
            typeName = evtNames[e->evtType];
        else
            typeName = "UNKNOWN  ";

        if (e->mod[0] != '\0' && e->sym[0] != '\0') {
            _snprintf(buf, sizeof(buf),
                "  T+%08lu [%s] 0x%08lX  %s!%s%s",
                e->tickCount, typeName, e->eip,
                e->mod, e->sym,
                (e->evtType == SNAP_EVT_EXCEPTION && e->firstChance)
                    ? " (first-chance)" : "");
        } else if (e->mod[0] != '\0') {
            _snprintf(buf, sizeof(buf),
                "  T+%08lu [%s] 0x%08lX  %s+0x??? [RUNTIME]%s",
                e->tickCount, typeName, e->eip, e->mod,
                (e->evtType == SNAP_EVT_EXCEPTION && e->firstChance)
                    ? " (first-chance)" : "");
        } else {
            _snprintf(buf, sizeof(buf),
                "  T+%08lu [%s] 0x%08lX  (unresolved)%s",
                e->tickCount, typeName, e->eip,
                (e->evtType == SNAP_EVT_EXCEPTION && e->firstChance)
                    ? " (first-chance)" : "");
        }
        wd_push_event(EVT_INFO, buf);
    }

    _snprintf(buf, sizeof(buf),
        "  --- end of snapshot (total events in ring: %ld) ---", total);
    wd_push_event(EVT_INFO, buf);
}
