/*
 * wd_gui_main.c — WINDIAG GUI front end
 * Pure Win32 API, C89, Windows 2000+. No MFC, no ATL.
 * Aesthetic: phosphor-green terminal on near-black.
 *
 * Now also exposes the static compatibility scanner (wd_compat.c) via a
 * "Check File..." button, alongside the original Launch/Attach debugger
 * workflow, so a user can ask "why won't this run on Win2000" without
 * ever executing the suspect binary.
 */
#include "../include/wd_common.h"
#include "../include/wd_backend.h"
#include "../include/wd_events.h"
#include "../include/wd_debug.h"
#include "../include/wd_compat.h"

/* ═══ Process list (GUI-local, distinct from the debug target) ═════════ */
static PROC_ENTRY g_procs[MAX_PROCS];
static int        g_procCount  = 0;
static int        g_procSel    = -1;
static int        g_procScroll = 0;

/* ═══ Visible log lines (drained copy of the shared ring buffer) ═══════ */
static EVT g_visible[MAX_VISIBLE];
static int g_visCount = 0;
static int g_scrollOff = 0;

static int  g_alertFlash = 0;
static UINT g_alertTimer = 0;

/* ═══ Window handles ════════════════════════════════════════════════════ */
static HWND g_hWnd        = NULL;
static HWND g_hProcList   = NULL;
static HWND g_hLogArea    = NULL;
static HWND g_hScrollbar  = NULL;
static HWND g_hStatus     = NULL;
static HWND g_hBtnLaunch  = NULL;
static HWND g_hBtnAttach  = NULL;
static HWND g_hBtnDetach  = NULL;
static HWND g_hBtnClear   = NULL;
static HWND g_hBtnSave    = NULL;
static HWND g_hBtnRefresh = NULL;
static HWND g_hBtnCheck   = NULL;   /* NEW: static compatibility scan */
static HWND g_hChkVerbose = NULL;
static HWND g_hChkEvtLog  = NULL;

static HFONT g_hFontMono  = NULL;
static HFONT g_hFontUI    = NULL;
static HFONT g_hFontTitle = NULL;
static int   g_charW = 8, g_charH = 14;

#define BTN_COUNT 7   /* was 6; +1 for Check File */
static HWND g_btns[BTN_COUNT];
static int  g_btnHover[BTN_COUNT];

/* ═══ Forward declarations ══════════════════════════════════════════════ */
static void     refresh_proc_list(void);
static void     do_layout(void);
static void     open_launch_dialog(void);
static void     open_check_dialog(void);
static void     save_log(void);
static void     update_scrollbar(void);
static COLORREF evt_color(EVT_TYPE t);
static LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);

/* ═══════════════════════════════════════════════════════════════════════
   PAINTING — COLOUR HELPER
   ═══════════════════════════════════════════════════════════════════════ */
static COLORREF evt_color(EVT_TYPE t)
{
    switch (t) {
    case EVT_FATAL:  return COL_RED;
    case EVT_EXCEPT: return COL_AMBER;
    case EVT_WARN:   return COL_AMBER;
    case EVT_OK:     return COL_BRIGHT;
    case EVT_DLL:    return COL_CYAN;
    case EVT_DBGSTR: return COL_DIM;
    case EVT_INFO:   return COL_PHOSPHOR;
    case EVT_SEP:    return COL_BORDER;
    default:         return COL_PHOSPHOR;
    }
}

/* ═══════════════════════════════════════════════════════════════════════
   PAINTING — SCANLINES
   ═══════════════════════════════════════════════════════════════════════ */
static void paint_scanlines(HDC hdc, RECT *rc)
{
    HPEN pen = CreatePen(PS_SOLID, 1, COL_SCANLINE);
    HPEN old = (HPEN)SelectObject(hdc, pen);
    int  y;
    for (y = rc->top; y < rc->bottom; y += 2) {
        MoveToEx(hdc, rc->left, y, NULL);
        LineTo(hdc, rc->right, y);
    }
    SelectObject(hdc, old);
    DeleteObject(pen);
}

/* ═══════════════════════════════════════════════════════════════════════
   PAINTING — TOOLBAR
   ═══════════════════════════════════════════════════════════════════════ */
static void paint_toolbar(HDC hdc, RECT *rc)
{
    HBRUSH bg  = CreateSolidBrush(COL_HEADER_BG);
    HPEN   bdr = CreatePen(PS_SOLID, 1, COL_BTN_BORDER);
    HPEN   old;
    RECT   tr;

    FillRect(hdc, rc, bg);

    old = (HPEN)SelectObject(hdc, bdr);
    MoveToEx(hdc, rc->left, rc->bottom - 1, NULL);
    LineTo(hdc, rc->right, rc->bottom - 1);
    SelectObject(hdc, old);

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, COL_BRIGHT);
    SelectObject(hdc, g_hFontTitle);
    tr = *rc; tr.left = 10; tr.right = 240;
    DrawTextA(hdc, "WINDIAG", -1, &tr, DT_VCENTER | DT_LEFT | DT_SINGLELINE);

    SetTextColor(hdc, COL_DIM);
    SelectObject(hdc, g_hFontUI);
    tr = *rc; tr.left = 100; tr.right = 340;
    DrawTextA(hdc, "System & Application Diagnostic", -1, &tr,
              DT_VCENTER | DT_LEFT | DT_SINGLELINE);

    DeleteObject(bg);
    DeleteObject(bdr);
}

/* ═══════════════════════════════════════════════════════════════════════
   PAINTING — STATUS BAR
   ═══════════════════════════════════════════════════════════════════════ */
static void paint_status(HDC hdc, RECT *rc)
{
    HBRUSH bg  = CreateSolidBrush(COL_HEADER_BG);
    HPEN   bdr = CreatePen(PS_SOLID, 1, COL_BORDER);
    HPEN   old;
    char   buf[256];
    RECT   tr;

    FillRect(hdc, rc, bg);
    old = (HPEN)SelectObject(hdc, bdr);
    MoveToEx(hdc, rc->left, rc->top, NULL);
    LineTo(hdc, rc->right, rc->top);
    SelectObject(hdc, old);

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, COL_PHOSPHOR);
    SelectObject(hdc, g_hFontUI);

    if (wd_appState == APP_RUNNING)
        _snprintf(buf, sizeof(buf),
                  "  \xE2\x97\x8F MONITORING  PID=%lu   EX:%lu  DLL:%lu  DBG:%lu",
                  wd_targetPid, wd_exCount, wd_dllCount, wd_dbgStrCount);
    else if (wd_appState == APP_STOPPED)
        _snprintf(buf, sizeof(buf),
                  "  \xE2\x96\xA0 STOPPED     EX:%lu  DLL:%lu  DBG:%lu",
                  wd_exCount, wd_dllCount, wd_dbgStrCount);
    else
        strcpy(buf, "  \xE2\x97\x8B IDLE - select a process, Launch, or Check File");

    tr = *rc; tr.left = 4;
    DrawTextA(hdc, buf, -1, &tr, DT_VCENTER | DT_LEFT | DT_SINGLELINE);

    if (wd_dbghelp_available()) {
        SetTextColor(hdc, COL_CYAN);
        tr = *rc; tr.right -= 8;
        DrawTextA(hdc, "[SYM]", -1, &tr, DT_VCENTER | DT_RIGHT | DT_SINGLELINE);
    }

    DeleteObject(bg);
    DeleteObject(bdr);
}

/* ═══════════════════════════════════════════════════════════════════════
   PAINTING — PROCESS LIST PANEL
   ═══════════════════════════════════════════════════════════════════════ */
static void paint_proc_list(HDC hdc, RECT *rc)
{
    HBRUSH bg    = CreateSolidBrush(COL_PANEL);
    HBRUSH selbr = CreateSolidBrush(RGB(20, 60, 20));
    HPEN   bdr   = CreatePen(PS_SOLID, 1, COL_BORDER);
    HPEN   old;
    RECT   hr, row;
    int    rh = g_charH + 2;
    int    vis, i, y;
    char   buf[80];

    FillRect(hdc, rc, bg);

    hr = *rc; hr.bottom = hr.top + rh + 4;
    {
        HBRUSH hbg = CreateSolidBrush(COL_HEADER_BG);
        FillRect(hdc, &hr, hbg);
        DeleteObject(hbg);
    }
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, COL_BRIGHT);
    SelectObject(hdc, g_hFontMono);
    {
        RECT tr = hr; tr.left = 4;
        DrawTextA(hdc, "PID     PROCESS", -1, &tr, DT_VCENTER | DT_LEFT | DT_SINGLELINE);
    }

    old = (HPEN)SelectObject(hdc, bdr);
    MoveToEx(hdc, rc->right - 1, rc->top, NULL);
    LineTo(hdc, rc->right - 1, rc->bottom);
    MoveToEx(hdc, rc->left, hr.bottom, NULL);
    LineTo(hdc, rc->right, hr.bottom);
    SelectObject(hdc, old);

    vis = (rc->bottom - hr.bottom) / rh;
    y   = hr.bottom + 1;

    for (i = 0; i < vis && (i + g_procScroll) < g_procCount; i++) {
        int idx = i + g_procScroll;
        row.left = rc->left; row.right = rc->right - 1;
        row.top = y; row.bottom = y + rh;

        if (idx == g_procSel) {
            FillRect(hdc, &row, selbr);
            SetTextColor(hdc, COL_BRIGHT);
        } else {
            SetTextColor(hdc, (i % 2) ? COL_PHOSPHOR : RGB(60, 160, 60));
        }

        _snprintf(buf, sizeof(buf), "%-6lu  %.40s", g_procs[idx].pid, g_procs[idx].name);
        {
            RECT tr = row; tr.left = 4;
            SetBkMode(hdc, TRANSPARENT);
            DrawTextA(hdc, buf, -1, &tr, DT_VCENTER | DT_LEFT | DT_SINGLELINE);
        }
        y += rh;
    }

    paint_scanlines(hdc, rc);
    DeleteObject(bg);
    DeleteObject(selbr);
    DeleteObject(bdr);
}

/* ═══════════════════════════════════════════════════════════════════════
   PAINTING — EVENT LOG
   ═══════════════════════════════════════════════════════════════════════ */
static void paint_log(HDC hdc, RECT *rc)
{
    HBRUSH   bg  = CreateSolidBrush(COL_BG);
    HPEN     bdr = CreatePen(PS_SOLID, 1, COL_BORDER);
    HPEN     old;
    int      rh  = g_charH + 1;
    int      vis, i, y, startIdx;
    char     line[EVT_MAX_MSG + 32];
    RECT     row, tr;
    COLORREF clr;

    if (g_alertFlash) {
        HBRUSH ab = CreateSolidBrush(RGB(40, 5, 5));
        FillRect(hdc, rc, ab);
        DeleteObject(ab);
    } else {
        FillRect(hdc, rc, bg);
    }

    old = (HPEN)SelectObject(hdc, bdr);
    MoveToEx(hdc, rc->left + 70, rc->top, NULL);
    LineTo(hdc, rc->left + 70, rc->bottom);
    SelectObject(hdc, old);

    SelectObject(hdc, g_hFontMono);
    SetBkMode(hdc, TRANSPARENT);

    vis      = (rc->bottom - rc->top) / rh;
    startIdx = g_visCount - vis - g_scrollOff;
    if (startIdx < 0) startIdx = 0;

    y = rc->top + 2;
    for (i = startIdx; i < g_visCount && y < rc->bottom; i++) {
        EVT *e = &g_visible[i];
        row.left = rc->left; row.right = rc->right;
        row.top = y; row.bottom = y + rh;

        if (e->type == EVT_SEP) {
            HPEN sp  = CreatePen(PS_DOT, 1, COL_BORDER);
            HPEN op2 = (HPEN)SelectObject(hdc, sp);
            MoveToEx(hdc, rc->left + 2, y + rh / 2, NULL);
            LineTo(hdc, rc->right - 2, y + rh / 2);
            SelectObject(hdc, op2);
            DeleteObject(sp);
            y += rh;
            continue;
        }

        SetTextColor(hdc, COL_DIM);
        tr = row; tr.left = rc->left + 2; tr.right = rc->left + 70;
        DrawTextA(hdc, e->ts, -1, &tr, DT_VCENTER | DT_LEFT | DT_SINGLELINE);

        clr = evt_color(e->type);
        SetTextColor(hdc, clr);
        _snprintf(line, sizeof(line), "%s", e->msg);
        tr = row; tr.left = rc->left + 74; tr.right = rc->right - 2;
        DrawTextA(hdc, line, -1, &tr, DT_VCENTER | DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

        y += rh;
    }

    if (g_visCount == 0) {
        SetTextColor(hdc, COL_DIM);
        DrawTextA(hdc,
            "Select a process and click Attach, click Launch to run a\r\n"
            "program under the debugger, or click Check File to scan an\r\n"
            "EXE/DLL for Windows 2000+ compatibility without running it.",
            -1, rc, DT_CENTER | DT_VCENTER | DT_WORDBREAK);
    }

    paint_scanlines(hdc, rc);
    DeleteObject(bg);
    DeleteObject(bdr);
}

/* ═══════════════════════════════════════════════════════════════════════
   OWNER-DRAWN BUTTON PAINTING
   ═══════════════════════════════════════════════════════════════════════ */
static void paint_button(HDC hdc, RECT *rc, const char *label,
                          int hover, int pressed, int enabled)
{
    COLORREF face = pressed ? COL_BTN_DOWN : hover ? COL_BTN_HOVER : COL_BTN_FACE;
    HBRUSH   br   = CreateSolidBrush(face);
    HPEN     bdr  = CreatePen(PS_SOLID, 1, enabled ? COL_BTN_BORDER : COL_BORDER);
    HPEN     old;

    FillRect(hdc, rc, br);
    old = (HPEN)SelectObject(hdc, bdr);
    MoveToEx(hdc, rc->left + 1, rc->top, NULL);
    LineTo(hdc, rc->right - 1, rc->top);
    MoveToEx(hdc, rc->right - 1, rc->top + 1, NULL);
    LineTo(hdc, rc->right - 1, rc->bottom - 1);
    MoveToEx(hdc, rc->right - 2, rc->bottom - 1, NULL);
    LineTo(hdc, rc->left + 1, rc->bottom - 1);
    MoveToEx(hdc, rc->left, rc->bottom - 2, NULL);
    LineTo(hdc, rc->left, rc->top + 1);
    SelectObject(hdc, old);

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, enabled ? COL_BRIGHT : COL_DIM);
    SelectObject(hdc, g_hFontUI);
    DrawTextA(hdc, label, -1, rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    DeleteObject(br);
    DeleteObject(bdr);
}

/* ═══════════════════════════════════════════════════════════════════════
   DIALOGS
   ═══════════════════════════════════════════════════════════════════════ */
static void open_launch_dialog(void)
{
    char          buf[4096];
    OPENFILENAMEA ofn;

    memset(&ofn, 0, sizeof(ofn));
    buf[0] = '\0';
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = g_hWnd;
    ofn.lpstrFilter = "Executables\0*.exe\0All Files\0*.*\0";
    ofn.lpstrFile   = buf;
    ofn.nMaxFile    = sizeof(buf);
    ofn.lpstrTitle  = "Select program to launch under WINDIAG";
    ofn.Flags       = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;

    if (GetOpenFileNameA(&ofn)) {
        char msg[512];
        wd_exCount = 0; wd_dllCount = 0; wd_dbgStrCount = 0;
        g_visCount = 0; g_scrollOff = 0;
        wd_mod_reset();
        wd_push_sep();
        _snprintf(msg, sizeof(msg), "Launching: %s", buf);
        wd_push_event(EVT_INFO, msg);
        wd_push_sep();
        wd_start_monitoring_launch(buf);
        InvalidateRect(g_hWnd, NULL, FALSE);
    }
}

/* NEW: Check File dialog — routes straight to wd_compat_scan_file, never
   touches wd_start_monitoring_*, so the selected binary is never run. */
static void open_check_dialog(void)
{
    char          buf[4096];
    OPENFILENAMEA ofn;

    memset(&ofn, 0, sizeof(ofn));
    buf[0] = '\0';
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = g_hWnd;
    ofn.lpstrFilter = "Executables & DLLs\0*.exe;*.dll;*.ocx;*.sys\0All Files\0*.*\0";
    ofn.lpstrFile   = buf;
    ofn.nMaxFile    = sizeof(buf);
    ofn.lpstrTitle  = "Select file to check for Windows 2000+ compatibility";
    ofn.Flags       = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;

    if (GetOpenFileNameA(&ofn)) {
        COMPAT_REPORT report;

        g_visCount = 0; g_scrollOff = 0;
        wd_push_sep();
        wd_push_event(EVT_INFO, "Static compatibility scan (file will NOT be run)");
        wd_push_sep();

        wd_compat_scan_file(buf, &report);
        wd_compat_report_to_events(&report, SEV_INFO);

        wd_appState = APP_STOPPED; /* reuses the status-bar "stopped" state
                                       so counts/verdict stay visible; no
                                       process was ever created */
        InvalidateRect(g_hWnd, NULL, FALSE);
    }
}

static void save_log(void)
{
    char          buf[MAX_PATH];
    OPENFILENAMEA ofn;
    FILE         *f;
    int           i;

    memset(&ofn, 0, sizeof(ofn));
    strcpy(buf, "windiag_report.txt");
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = g_hWnd;
    ofn.lpstrFilter = "Text Files\0*.txt\0All Files\0*.*\0";
    ofn.lpstrFile   = buf;
    ofn.nMaxFile    = sizeof(buf);
    ofn.lpstrTitle  = "Save WINDIAG report";
    ofn.Flags       = OFN_OVERWRITEPROMPT;
    ofn.lpstrDefExt = "txt";
    if (!GetSaveFileNameA(&ofn)) return;

    f = fopen(buf, "w");
    if (!f) { MessageBoxA(g_hWnd, "Cannot create file", "Error", MB_ICONERROR); return; }
    fprintf(f, "WINDIAG Report\n==============\n\n");
    for (i = 0; i < g_visCount; i++) {
        if (g_visible[i].type == EVT_SEP)
            fprintf(f, "------------------------------------------------------------\n");
        else
            fprintf(f, "[%s] %s\n", g_visible[i].ts, g_visible[i].msg);
    }
    fclose(f);
    MessageBoxA(g_hWnd, "Report saved.", "WINDIAG", MB_ICONINFORMATION);
}

/* ═══════════════════════════════════════════════════════════════════════
   PROCESS LIST REFRESH
   ═══════════════════════════════════════════════════════════════════════ */
static void refresh_proc_list(void)
{
    HANDLE         snap;
    PROCESSENTRY32 pe;

    g_procCount = 0; g_procSel = -1;
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;

    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            if (g_procCount < MAX_PROCS) {
                g_procs[g_procCount].pid = pe.th32ProcessID;
                strncpy(g_procs[g_procCount].name, pe.szExeFile, MAX_PATH - 1);
                g_procs[g_procCount].name[MAX_PATH - 1] = '\0';
                g_procCount++;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    if (g_hProcList) InvalidateRect(g_hProcList, NULL, FALSE);
}

/* ═══════════════════════════════════════════════════════════════════════
   LAYOUT
   ═══════════════════════════════════════════════════════════════════════ */
static void do_layout(void)
{
    RECT cr;
    int  W, H, lx, lw, ly, lh, logx, logw, logy, logh, sbh;

    if (!g_hWnd) return;
    GetClientRect(g_hWnd, &cr);
    W = cr.right; H = cr.bottom;

    {
        int bx = 350, by = 6, bw = 82, bh = 28, gap = 5;
        int rowEnd;
        int chkX, chkRightAligned;

        if (g_hBtnLaunch)  MoveWindow(g_hBtnLaunch,  bx, by, bw, bh, TRUE); bx += bw + gap;
        if (g_hBtnAttach)  MoveWindow(g_hBtnAttach,  bx, by, bw, bh, TRUE); bx += bw + gap;
        if (g_hBtnDetach)  MoveWindow(g_hBtnDetach,  bx, by, bw, bh, TRUE); bx += bw + gap;
        if (g_hBtnCheck)   MoveWindow(g_hBtnCheck,   bx, by, 94, bh, TRUE); bx += 94 + gap;
        if (g_hBtnClear)   MoveWindow(g_hBtnClear,   bx, by, 62, bh, TRUE); bx += 62 + gap;
        if (g_hBtnSave)    MoveWindow(g_hBtnSave,    bx, by, 62, bh, TRUE); bx += 62 + gap;
        if (g_hBtnRefresh) MoveWindow(g_hBtnRefresh, bx, by, 82, bh, TRUE);
        rowEnd = bx + 82; /* right edge of the Refresh button just placed */

        /* Prefer right-aligned checkboxes (matches the original look on a
           normally-sized window), but never let them start to the left of
           the button row's actual right edge - at narrow widths, follow
           the buttons instead of overlapping them. */
        chkRightAligned = W - 260;
        chkX = (chkRightAligned > rowEnd + 12) ? chkRightAligned : rowEnd + 12;

        if (g_hChkVerbose) MoveWindow(g_hChkVerbose, chkX, by + 2, 90, 22, TRUE);
        chkX += 96;
        if (g_hChkEvtLog)  MoveWindow(g_hChkEvtLog,  chkX, by + 2, 100, 22, TRUE);
    }

    lx = PANEL_PAD; ly = TOOLBAR_H + PANEL_PAD;
    lw = PROC_LIST_W; lh = H - ly - STATUSBAR_H - PANEL_PAD;
    if (g_hProcList) MoveWindow(g_hProcList, lx, ly, lw, lh, TRUE);

    sbh = H - TOOLBAR_H - STATUSBAR_H;
    if (g_hScrollbar) MoveWindow(g_hScrollbar, W - 16, TOOLBAR_H, 16, sbh, TRUE);

    logx = lx + lw + PANEL_PAD; logy = TOOLBAR_H + PANEL_PAD;
    logw = W - logx - 16 - PANEL_PAD; logh = H - logy - STATUSBAR_H - PANEL_PAD;
    if (g_hLogArea) MoveWindow(g_hLogArea, logx, logy, logw, logh, TRUE);

    if (g_hStatus) MoveWindow(g_hStatus, 0, H - STATUSBAR_H, W, STATUSBAR_H, TRUE);
}

/* ═══════════════════════════════════════════════════════════════════════
   SCROLLBAR RANGE
   ═══════════════════════════════════════════════════════════════════════ */
static void update_scrollbar(void)
{
    SCROLLINFO si;
    RECT       cr;
    int        vis;

    if (!g_hLogArea || !g_hScrollbar) return;
    GetClientRect(g_hLogArea, &cr);
    vis = (cr.bottom - cr.top) / (g_charH + 1);

    si.cbSize = sizeof(si);
    si.fMask  = SIF_ALL;
    si.nMin   = 0;
    si.nMax   = g_visCount > vis ? g_visCount - 1 : 0;
    si.nPage  = (UINT)vis;
    si.nPos   = g_visCount - g_scrollOff > 0 ? g_visCount - g_scrollOff - vis : 0;
    SetScrollInfo(g_hScrollbar, SB_CTL, &si, TRUE);
}

/* ═══════════════════════════════════════════════════════════════════════
   CHILD WINDOW PROCEDURES
   ═══════════════════════════════════════════════════════════════════════ */
static LRESULT CALLBACK ProcListProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC hdc; RECT rc;
        hdc = BeginPaint(hwnd, &ps);
        GetClientRect(hwnd, &rc);
        paint_proc_list(hdc, &rc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_LBUTTONDOWN: {
        RECT rc; int rh = g_charH + 2, hdh = rh + 4;
        int  y = (int)(short)HIWORD(lp);
        int  idx = (y - hdh) / rh + g_procScroll;
        GetClientRect(hwnd, &rc);
        if (idx >= 0 && idx < g_procCount) { g_procSel = idx; InvalidateRect(hwnd, NULL, FALSE); }
        return 0;
    }
    case WM_LBUTTONDBLCLK:
        if (g_procSel >= 0 && g_procSel < g_procCount && wd_appState == APP_IDLE) {
            DWORD pid = g_procs[g_procSel].pid;
            char  msg[128];
            wd_exCount = 0; wd_dllCount = 0; wd_dbgStrCount = 0;
            g_visCount = 0; g_scrollOff = 0;
            wd_mod_reset();
            wd_push_sep();
            _snprintf(msg, sizeof(msg), "Attaching to PID %lu  (%s)",
                      pid, g_procs[g_procSel].name);
            wd_push_event(EVT_INFO, msg);
            wd_push_sep();
            wd_start_monitoring_pid(pid);
            InvalidateRect(g_hWnd, NULL, FALSE);
        }
        return 0;
    case WM_MOUSEWHEEL: {
        int delta = (short)HIWORD(wp);
        g_procScroll -= delta / 120;
        if (g_procScroll < 0) g_procScroll = 0;
        if (g_procScroll > g_procCount - 1) g_procScroll = g_procCount - 1;
        InvalidateRect(hwnd, NULL, FALSE);
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static LRESULT CALLBACK LogProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC hdc; RECT rc;
        hdc = BeginPaint(hwnd, &ps);
        GetClientRect(hwnd, &rc);
        paint_log(hdc, &rc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_MOUSEWHEEL: {
        int delta = (short)HIWORD(wp);
        g_scrollOff += delta / 120;
        if (g_scrollOff < 0) g_scrollOff = 0;
        if (g_scrollOff > g_visCount) g_scrollOff = g_visCount;
        update_scrollbar();
        InvalidateRect(hwnd, NULL, FALSE);
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static LRESULT CALLBACK StatusProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps; HDC hdc; RECT rc;
        hdc = BeginPaint(hwnd, &ps);
        GetClientRect(hwnd, &rc);
        paint_status(hdc, &rc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    if (msg == WM_ERASEBKGND) return 1;
    return DefWindowProcA(hwnd, msg, wp, lp);
}

/* ═══════════════════════════════════════════════════════════════════════
   MAIN WINDOW PROC
   ═══════════════════════════════════════════════════════════════════════ */
#define ID_BTN_LAUNCH   100
#define ID_BTN_ATTACH   101
#define ID_BTN_DETACH   102
#define ID_BTN_CLEAR    103
#define ID_BTN_SAVE     104
#define ID_BTN_REFRESH  105
#define ID_BTN_CHECK    109   /* NEW */
#define ID_CHK_VERBOSE  106
#define ID_CHK_EVTLOG   107
#define ID_SCROLLBAR    108
#define ID_TIMER_FLASH  200
#define ID_TIMER_UPDATE 201

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {

    case WM_CREATE: {
        WNDCLASSA    wc;
        HDC          hdc;
        TEXTMETRICA  tm;

        g_hFontMono = CreateFontA(-13, 0, 0, 0, FW_NORMAL, 0, 0, 0,
                        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                        DEFAULT_QUALITY, FIXED_PITCH | FF_MODERN, "Courier New");
        g_hFontUI = CreateFontA(-12, 0, 0, 0, FW_NORMAL, 0, 0, 0,
                        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                        DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, "Tahoma");
        g_hFontTitle = CreateFontA(-16, 0, 0, 0, FW_BOLD, 0, 0, 0,
                        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                        DEFAULT_QUALITY, FIXED_PITCH | FF_MODERN, "Courier New");

        hdc = GetDC(hwnd);
        SelectObject(hdc, g_hFontMono);
        GetTextMetricsA(hdc, &tm);
        g_charW = tm.tmAveCharWidth; g_charH = tm.tmHeight;
        ReleaseDC(hwnd, hdc);

        memset(&wc, 0, sizeof(wc));
        wc.hInstance   = GetModuleHandleA(NULL);
        wc.hCursor     = LoadCursorA(NULL, IDC_ARROW);
        wc.lpfnWndProc = ProcListProc;
        wc.lpszClassName = "WD_ProcList";
        wc.style       = CS_DBLCLKS;
        RegisterClassA(&wc);
        wc.lpfnWndProc = LogProc; wc.lpszClassName = "WD_Log";
        RegisterClassA(&wc);
        wc.lpfnWndProc = StatusProc; wc.lpszClassName = "WD_Status";
        RegisterClassA(&wc);

        g_hProcList = CreateWindowExA(WS_EX_STATICEDGE, "WD_ProcList", "",
            WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd, (HMENU)1, wc.hInstance, NULL);
        g_hLogArea = CreateWindowExA(WS_EX_STATICEDGE, "WD_Log", "",
            WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd, (HMENU)2, wc.hInstance, NULL);
        g_hStatus = CreateWindowExA(0, "WD_Status", "",
            WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd, (HMENU)3, wc.hInstance, NULL);
        g_hScrollbar = CreateWindowExA(0, "SCROLLBAR", "",
            WS_CHILD | WS_VISIBLE | SBS_VERT, 0, 0, 0, 0, hwnd,
            (HMENU)ID_SCROLLBAR, wc.hInstance, NULL);

        g_hBtnLaunch = CreateWindowA("BUTTON", "\xE2\x96\xB6 Launch",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_LAUNCH, wc.hInstance, NULL);
        g_hBtnAttach = CreateWindowA("BUTTON", "\xE2\xAC\xA1 Attach",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_ATTACH, wc.hInstance, NULL);
        g_hBtnDetach = CreateWindowA("BUTTON", "\xE2\x96\xA0 Detach",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_DETACH, wc.hInstance, NULL);
        g_hBtnCheck = CreateWindowA("BUTTON", "\xE2\x9C\x93 Check File",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_CHECK, wc.hInstance, NULL);
        g_hBtnClear = CreateWindowA("BUTTON", "Clear",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_CLEAR, wc.hInstance, NULL);
        g_hBtnSave = CreateWindowA("BUTTON", "Save",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_SAVE, wc.hInstance, NULL);
        g_hBtnRefresh = CreateWindowA("BUTTON", "\xE2\x86\xBA Refresh",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_REFRESH, wc.hInstance, NULL);

        g_hChkVerbose = CreateWindowA("BUTTON", "Verbose",
            WS_CHILD | WS_VISIBLE | BS_CHECKBOX, 0, 0, 0, 0, hwnd,
            (HMENU)ID_CHK_VERBOSE, wc.hInstance, NULL);
        g_hChkEvtLog = CreateWindowA("BUTTON", "Event Log",
            WS_CHILD | WS_VISIBLE | BS_CHECKBOX, 0, 0, 0, 0, hwnd,
            (HMENU)ID_CHK_EVTLOG, wc.hInstance, NULL);
        SendMessageA(g_hChkEvtLog, BM_SETCHECK, BST_CHECKED, 0);
        SendMessageA(g_hChkVerbose, BM_SETCHECK, BST_UNCHECKED, 0);
        wd_doEventLog = 1;
        wd_verbose    = 0;

        SendMessageA(g_hChkVerbose, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        SendMessageA(g_hChkEvtLog,  WM_SETFONT, (WPARAM)g_hFontUI, 0);

        g_btns[0] = g_hBtnLaunch;  g_btns[1] = g_hBtnAttach;
        g_btns[2] = g_hBtnDetach;  g_btns[3] = g_hBtnClear;
        g_btns[4] = g_hBtnSave;    g_btns[5] = g_hBtnRefresh;
        g_btns[6] = g_hBtnCheck;

        { int bi; for (bi = 0; bi < BTN_COUNT; bi++)
            SendMessageA(g_btns[bi], WM_SETFONT, (WPARAM)g_hFontUI, 0); }

        wd_events_init();
        wd_events_set_notify_window(hwnd);

        SetTimer(hwnd, ID_TIMER_UPDATE, 80, NULL);
        refresh_proc_list();
        return 0;
    }

    case WM_SIZE:
        do_layout();
        update_scrollbar();
        return 0;

    case WM_GETMINMAXINFO: {
        MINMAXINFO *mm = (MINMAXINFO *)lp;
        mm->ptMinTrackSize.x = MIN_WIN_W;
        mm->ptMinTrackSize.y = MIN_WIN_H;
        return 0;
    }

    case WM_PAINT: {
        PAINTSTRUCT ps; HDC hdc; RECT rc, tb;
        hdc = BeginPaint(hwnd, &ps);
        GetClientRect(hwnd, &rc);

        tb = rc; tb.bottom = TOOLBAR_H;
        paint_toolbar(hdc, &tb);

        {
            RECT   gap = rc; gap.top = TOOLBAR_H; gap.bottom = TOOLBAR_H + PANEL_PAD;
            HBRUSH gbr = CreateSolidBrush(COL_BG);
            FillRect(hdc, &gap, gbr);
            DeleteObject(gbr);
        }

        EndPaint(hwnd, &ps);
        return 0;
    }

    case WM_ERASEBKGND: {
        HDC    hdc = (HDC)wp;
        RECT   rc;
        HBRUSH br = CreateSolidBrush(COL_BG);
        GetClientRect(hwnd, &rc);
        FillRect(hdc, &rc, br);
        DeleteObject(br);
        return 1;
    }

    case WM_CTLCOLORBTN: {
        HDC hdc = (HDC)wp;
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, COL_BRIGHT);
        return (LRESULT)CreateSolidBrush(COL_HEADER_BG);
    }

    case WM_DRAWITEM: {
        DRAWITEMSTRUCT *di = (DRAWITEMSTRUCT *)lp;
        int             idx, pressed, hover, enabled;
        const char     *labels[BTN_COUNT] = {
            "\xE2\x96\xB6 Launch", "\xE2\xAC\xA1 Attach", "\xE2\x96\xA0 Detach",
            "Clear", "Save", "\xE2\x86\xBA Refresh", "\xE2\x9C\x93 Check File"
        };
        RECT rc2 = di->rcItem;

        for (idx = 0; idx < BTN_COUNT; idx++)
            if (g_btns[idx] == (HWND)di->hwndItem) break;
        if (idx >= BTN_COUNT) break;

        pressed = (di->itemState & ODS_SELECTED) ? 1 : 0;
        hover   = g_btnHover[idx];
        enabled = (di->itemState & ODS_DISABLED) ? 0 : 1;
        paint_button(di->hDC, &rc2, labels[idx], hover, pressed, enabled);
        return TRUE;
    }

    case WM_MOUSEMOVE: {
        int   i;
        POINT pt; pt.x = LOWORD(lp); pt.y = HIWORD(lp);
        for (i = 0; i < BTN_COUNT; i++) {
            RECT br;
            GetWindowRect(g_btns[i], &br);
            ScreenToClient(hwnd, (POINT *)&br.left);
            ScreenToClient(hwnd, (POINT *)&br.right);
            if (PtInRect(&br, pt)) {
                if (!g_btnHover[i]) { g_btnHover[i] = 1; InvalidateRect(g_btns[i], NULL, FALSE); }
            } else {
                if (g_btnHover[i]) { g_btnHover[i] = 0; InvalidateRect(g_btns[i], NULL, FALSE); }
            }
        }
        return 0;
    }

    case WM_COMMAND: {
        int id = (int)LOWORD(wp);
        switch (id) {
        case ID_BTN_LAUNCH:
            if (wd_appState == APP_IDLE || wd_appState == APP_STOPPED) {
                wd_exCount = 0; wd_dllCount = 0; wd_dbgStrCount = 0;
                g_visCount = 0; g_scrollOff = 0;
                wd_mod_reset();
                wd_appState = APP_IDLE;
                open_launch_dialog();
            }
            break;
        case ID_BTN_ATTACH:
            if (wd_appState == APP_IDLE && g_procSel >= 0 && g_procSel < g_procCount) {
                DWORD pid = g_procs[g_procSel].pid;
                char  msg[128];
                wd_exCount = 0; wd_dllCount = 0; wd_dbgStrCount = 0;
                g_visCount = 0; g_scrollOff = 0;
                wd_mod_reset();
                wd_push_sep();
                _snprintf(msg, sizeof(msg), "Attaching to PID %lu  (%s)",
                          pid, g_procs[g_procSel].name);
                wd_push_event(EVT_INFO, msg);
                wd_push_sep();
                wd_start_monitoring_pid(pid);
                InvalidateRect(hwnd, NULL, FALSE);
            }
            break;
        case ID_BTN_DETACH:
            wd_stop_monitoring();
            wd_push_sep();
            wd_push_event(EVT_INFO, "Detached by user.");
            wd_appState = APP_STOPPED;
            InvalidateRect(hwnd, NULL, FALSE);
            break;
        case ID_BTN_CHECK:
            if (wd_appState == APP_IDLE || wd_appState == APP_STOPPED)
                open_check_dialog();
            break;
        case ID_BTN_CLEAR:
            g_visCount = 0; g_scrollOff = 0;
            wd_exCount = 0; wd_dllCount = 0; wd_dbgStrCount = 0;
            InvalidateRect(g_hLogArea, NULL, FALSE);
            InvalidateRect(g_hStatus, NULL, FALSE);
            break;
        case ID_BTN_SAVE:
            save_log();
            break;
        case ID_BTN_REFRESH:
            refresh_proc_list();
            break;
        case ID_CHK_VERBOSE:
            wd_verbose = !wd_verbose;
            SendMessageA(g_hChkVerbose, BM_SETCHECK, wd_verbose ? BST_CHECKED : BST_UNCHECKED, 0);
            break;
        case ID_CHK_EVTLOG:
            wd_doEventLog = !wd_doEventLog;
            SendMessageA(g_hChkEvtLog, BM_SETCHECK, wd_doEventLog ? BST_CHECKED : BST_UNCHECKED, 0);
            break;
        }
        return 0;
    }

    case WM_VSCROLL:
        if ((HWND)lp == g_hScrollbar) {
            SCROLLINFO si;
            RECT       cr2;
            int        vis2, maxOff;
            si.cbSize = sizeof(si); si.fMask = SIF_ALL;
            GetScrollInfo(g_hScrollbar, SB_CTL, &si);
            GetClientRect(g_hLogArea, &cr2);
            vis2 = (cr2.bottom - cr2.top) / (g_charH + 1);
            maxOff = g_visCount - vis2; if (maxOff < 0) maxOff = 0;

            switch (LOWORD(wp)) {
            case SB_LINEUP:    g_scrollOff++; break;
            case SB_LINEDOWN:  g_scrollOff--; break;
            case SB_PAGEUP:    g_scrollOff += vis2; break;
            case SB_PAGEDOWN:  g_scrollOff -= vis2; break;
            case SB_THUMBTRACK: g_scrollOff = g_visCount - si.nTrackPos - vis2; break;
            case SB_BOTTOM:    g_scrollOff = 0; break;
            case SB_TOP:       g_scrollOff = maxOff; break;
            }
            if (g_scrollOff < 0) g_scrollOff = 0;
            if (g_scrollOff > maxOff) g_scrollOff = maxOff;
            update_scrollbar();
            InvalidateRect(g_hLogArea, NULL, FALSE);
        }
        return 0;

    case WM_USER + 1:
        wd_drain_ring(g_visible, &g_visCount, MAX_VISIBLE);
        if (g_scrollOff == 0) InvalidateRect(g_hLogArea, NULL, FALSE);
        update_scrollbar();
        InvalidateRect(g_hStatus, NULL, FALSE);
        /* If the last thing that arrived was a fatal-severity event, flash */
        if (g_visCount > 0 && g_visible[g_visCount - 1].type == EVT_FATAL) {
            g_alertFlash = 3;
            if (g_alertTimer) KillTimer(hwnd, ID_TIMER_FLASH);
            g_alertTimer = SetTimer(hwnd, ID_TIMER_FLASH, 200, NULL);
        }
        return 0;

    case WM_TIMER:
        if (wp == ID_TIMER_FLASH) {
            g_alertFlash--;
            if (g_alertFlash <= 0) { g_alertFlash = 0; KillTimer(hwnd, ID_TIMER_FLASH); g_alertTimer = 0; }
            InvalidateRect(g_hLogArea, NULL, FALSE);
        } else if (wp == ID_TIMER_UPDATE) {
            if (wd_ring_has_pending()) {
                wd_drain_ring(g_visible, &g_visCount, MAX_VISIBLE);
                InvalidateRect(g_hLogArea, NULL, FALSE);
                InvalidateRect(g_hStatus, NULL, FALSE);
                update_scrollbar();
            }
            /* Debug thread may have flipped wd_appState to STOPPED on its
               own (process exited) — refresh the toolbar/status either way */
            InvalidateRect(g_hStatus, NULL, FALSE);
        }
        return 0;

    case WM_KEYDOWN:
        if (wp == VK_F5) { refresh_proc_list(); return 0; }
        if (wp == VK_F2 && wd_appState == APP_IDLE) { open_launch_dialog(); return 0; }
        if (wp == VK_F3 && wd_appState != APP_RUNNING) { open_check_dialog(); return 0; }
        break;

    case WM_DESTROY:
        wd_stop_monitoring();
        KillTimer(hwnd, ID_TIMER_UPDATE);
        DeleteObject(g_hFontMono);
        DeleteObject(g_hFontUI);
        DeleteObject(g_hFontTitle);
        wd_events_shutdown();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

/* ═══════════════════════════════════════════════════════════════════════
   WINMAIN
   ═══════════════════════════════════════════════════════════════════════ */
int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmd, int nShow)
{
    WNDCLASSEXA wc;
    MSG         msg;
    HICON       hIcon;
    (void)hPrev; (void)lpCmd;

    /* NOTE: wd_events_init() is called from WM_CREATE (needs to happen
       before any child control can post WM_USER+1, but after we know
       g_hWnd — see WM_CREATE above). Do not call it twice. */

    memset(&wc, 0, sizeof(wc));
    wc.cbSize        = sizeof(wc);
    wc.style         = CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS;
    wc.lpfnWndProc   = WndProc;
    wc.hInstance     = hInst;
    wc.hCursor       = LoadCursorA(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)GetStockObject(BLACK_BRUSH);
    wc.lpszClassName = "WINDIAG_MAIN";
    hIcon = LoadIconA(NULL, IDI_APPLICATION);
    wc.hIcon = wc.hIconSm = hIcon;

    if (!RegisterClassExA(&wc)) {
        MessageBoxA(NULL, "RegisterClassEx failed", "WINDIAG", MB_ICONERROR);
        return 1;
    }

    g_hWnd = CreateWindowExA(
        WS_EX_APPWINDOW, "WINDIAG_MAIN",
        "WINDIAG - System & Application Diagnostic",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1200, 680,
        NULL, NULL, hInst, NULL);

    if (!g_hWnd) {
        MessageBoxA(NULL, "CreateWindow failed", "WINDIAG", MB_ICONERROR);
        return 1;
    }

    /* Push welcome banner now that wd_events_init() has run (in WM_CREATE,
       which CreateWindowExA already triggered synchronously above) */
    wd_push_event(EVT_OK,   "WINDIAG  v2.0  -  System & Application Diagnostic");
    wd_push_event(EVT_INFO, "Select a process, double-click to attach, or Launch a program");
    wd_push_event(EVT_INFO, "Check File scans an EXE/DLL for Win2000+ compatibility WITHOUT running it");
    wd_push_event(EVT_INFO, "F5=refresh list | F2=launch dialog | F3=check file dialog");
    wd_push_sep();

    ShowWindow(g_hWnd, nShow);
    UpdateWindow(g_hWnd);

    while (GetMessageA(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    return (int)msg.wParam;
}
