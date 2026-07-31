/*
 * wd_events.c — thread-safe event ring buffer
 */
#include "../include/wd_events.h"
#include "../include/wd_network.h"

static EVT              g_ring[EVT_RING];
static volatile int     g_ringHead = 0;   /* written by producer */
static volatile int     g_ringTail = 0;   /* read by consumer    */
static CRITICAL_SECTION g_ringCS;
static int              g_csReady  = 0;
static HWND             g_notifyWnd = NULL;

void wd_events_init(void)
{
    InitializeCriticalSection(&g_ringCS);
    g_csReady  = 1;
    g_ringHead = 0;
    g_ringTail = 0;
}

void wd_events_shutdown(void)
{
    if (g_csReady) {
        DeleteCriticalSection(&g_ringCS);
        g_csReady = 0;
    }
}

void wd_events_set_notify_window(HWND hwnd)
{
    g_notifyWnd = hwnd;
}

void wd_push_event(EVT_TYPE type, const char *msg)
{
    EVT       *e;
    time_t     t;
    struct tm *tm_info;
    int        next;

    if (!g_csReady) return;

    EnterCriticalSection(&g_ringCS);
    next = (g_ringHead + 1) % EVT_RING;
    if (next == g_ringTail)
        g_ringTail = (g_ringTail + 1) % EVT_RING; /* ring full: drop oldest */

    e = &g_ring[g_ringHead];
    e->type = type;
    time(&t);
    tm_info = localtime(&t);
    strftime(e->ts, sizeof(e->ts), "%H:%M:%S", tm_info);
    strncpy(e->msg, msg, EVT_MAX_MSG - 1);
    e->msg[EVT_MAX_MSG - 1] = '\0';
    g_ringHead = next;
    LeaveCriticalSection(&g_ringCS);

    if (g_netRole == NET_ROLE_AGENT && g_netConnected) {
        wd_net_send_event(type, e->ts, msg);
    }

    if (g_notifyWnd)
        PostMessage(g_notifyWnd, WM_USER + 1, 0, 0);
}

void wd_push_remote_event(EVT_TYPE type, const char *ts, const char *msg)
{
    EVT       *e;
    int        next;

    if (!g_csReady) return;

    EnterCriticalSection(&g_ringCS);
    next = (g_ringHead + 1) % EVT_RING;
    if (next == g_ringTail)
        g_ringTail = (g_ringTail + 1) % EVT_RING; /* ring full: drop oldest */

    e = &g_ring[g_ringHead];
    e->type = type;
    strncpy(e->ts, ts, sizeof(e->ts) - 1);
    e->ts[sizeof(e->ts) - 1] = '\0';
    strncpy(e->msg, msg, EVT_MAX_MSG - 1);
    e->msg[EVT_MAX_MSG - 1] = '\0';
    g_ringHead = next;
    LeaveCriticalSection(&g_ringCS);

    if (g_notifyWnd)
        PostMessage(g_notifyWnd, WM_USER + 1, 0, 0);
}

void wd_push_sep(void)
{
    wd_push_event(EVT_SEP, "");
}

int wd_ring_has_pending(void)
{
    return g_ringHead != g_ringTail;
}

void wd_drain_ring(EVT *visible, int *visCount, int maxVisible)
{
    if (!g_csReady) return;

    EnterCriticalSection(&g_ringCS);
    while (g_ringTail != g_ringHead) {
        if (*visCount < maxVisible) {
            visible[(*visCount)++] = g_ring[g_ringTail];
        } else {
            memmove(visible, visible + 1, (maxVisible - 1) * sizeof(EVT));
            visible[maxVisible - 1] = g_ring[g_ringTail];
        }
        g_ringTail = (g_ringTail + 1) % EVT_RING;
    }
    LeaveCriticalSection(&g_ringCS);
}
