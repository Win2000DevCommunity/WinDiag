/*
 * wd_common.h — WINDIAG shared types, constants, palette
 * C89, Windows 2000+ (_WIN32_WINNT 0x0500)
 */
#ifndef WD_COMMON_H
#define WD_COMMON_H

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0500

#include <winsock2.h>
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <commdlg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <ctype.h>
#include <time.h>

/* ── Colour palette — phosphor monitor, 1999 rack unit ────────────────── */
#define COL_BG          RGB(10,  14,  10)
#define COL_PANEL       RGB(18,  24,  18)
#define COL_BORDER      RGB(40,  80,  40)
#define COL_PHOSPHOR    RGB(80, 210,  80)
#define COL_BRIGHT      RGB(140, 255, 140)
#define COL_DIM         RGB(40,  100,  40)
#define COL_AMBER       RGB(255, 180,   0)
#define COL_RED         RGB(255,  60,  60)
#define COL_CYAN        RGB( 60, 200, 220)
#define COL_HEADER_BG   RGB( 20,  40,  20)
#define COL_SCANLINE    RGB( 0,    8,   0)
#define COL_BTN_FACE    RGB( 28,  52,  28)
#define COL_BTN_HOVER   RGB( 40,  80,  40)
#define COL_BTN_DOWN    RGB( 15,  35,  15)
#define COL_BTN_BORDER  RGB( 60, 140,  60)

/* ── Layout ─────────────────────────────────────────────────────────────── */
#define TOOLBAR_H    42
#define STATUSBAR_H  22
#define PANEL_PAD     6
#define PROC_LIST_W 320
#define MIN_WIN_W  1160
#define MIN_WIN_H   560

/* ── Limits ─────────────────────────────────────────────────────────────── */
#define MAX_MODS     256
#define MAX_PROCS    512
#define EVT_MAX_MSG  256
#define EVT_RING     8192
#define MAX_VISIBLE  4096

/* ── Event types ────────────────────────────────────────────────────────── */
typedef enum {
    EVT_INFO    = 0,
    EVT_DLL     = 1,
    EVT_DBGSTR  = 2,
    EVT_WARN    = 3,
    EVT_EXCEPT  = 4,
    EVT_FATAL   = 5,
    EVT_OK      = 6,
    EVT_SEP     = 7
} EVT_TYPE;

typedef struct {
    EVT_TYPE type;
    char     ts[12];
    char     msg[EVT_MAX_MSG];
} EVT;

/* ── Module table entry (address → name resolution) ───────────────────── */
typedef struct {
    DWORD base;
    DWORD size;
    char  name[MAX_PATH];
} MOD_ENT;

/* ── Process list entry ────────────────────────────────────────────────── */
typedef struct {
    DWORD pid;
    char  name[MAX_PATH];
} PROC_ENTRY;

/* ── Exception code → description table entry ─────────────────────────── */
typedef struct {
    DWORD       code;
    const char *name;
    const char *cause;
} EX_INFO;

/* ── Application state ─────────────────────────────────────────────────── */
#define APP_IDLE     0
#define APP_RUNNING  1
#define APP_STOPPED  2

/* ── Compatibility severity levels (compat scanner) ────────────────────── */
#define SEV_INFO   0   /* neutral fact, not a problem by itself           */
#define SEV_NOTE   1   /* worth knowing, unlikely to break on its own     */
#define SEV_WARN   2   /* commonly causes odd behaviour, not fatal        */
#define SEV_FATAL  3   /* will not run / will crash on target OS         */

/* ── Small helper macro ────────────────────────────────────────────────── */
#define WD_ARRAY_LEN(a) (sizeof(a)/sizeof((a)[0]))

#endif /* WD_COMMON_H */
