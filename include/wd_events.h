/*
 * wd_events.h — thread-safe event ring buffer (debug thread → UI thread)
 */
#ifndef WD_EVENTS_H
#define WD_EVENTS_H

#include "wd_common.h"

/* Must be called once before any push/drain, and the reverse at shutdown */
void wd_events_init(void);
void wd_events_shutdown(void);

/* Producer side (debug thread or scanner thread) */
void wd_push_event(EVT_TYPE type, const char *msg);
void wd_push_remote_event(EVT_TYPE type, const char *ts, const char *msg);
void wd_push_sep(void);

/* Consumer side (UI thread only) */
void wd_drain_ring(EVT *visible, int *visCount, int maxVisible);
int  wd_ring_has_pending(void);

/* The window handle to notify (WM_USER+1) when a new event lands.
 * Set once from WM_CREATE before the debug thread starts. */
void wd_events_set_notify_window(HWND hwnd);

#endif /* WD_EVENTS_H */
