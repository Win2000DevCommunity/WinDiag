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
#include "../include/wd_deepsnap.h"
#include "../include/wd_analyze.h"
#include "../include/wd_network.h"
#include "wd_disasm.h"

/* ═══ Process list (GUI-local, distinct from the debug target) ═════════ */
static PROC_ENTRY g_procs[MAX_PROCS];
static int        g_procCount  = 0;
static int        g_procSel    = -1;
static int        g_procScroll = 0;
PROC_ENTRY g_allProcs[MAX_PROCS];
int        g_allProcCount = 0;

/* ═══ Visible log lines (drained copy of the shared ring buffer) ═══════ */
static EVT g_visible[MAX_VISIBLE];
static int g_visCount = 0;
static int g_scrollOff = 0;

/* ═══ Log selection state for copy ══════════════════════════════════════ */
static int g_selStartLine = -1;
static int g_selEndLine   = -1;
static int g_selDragging  = 0;

/* ═══ Remote debug state (received from Agent via network) ═════════════ */
NET_DEBUG_STATE g_netDebugState;
BOOL            g_netHasContext = FALSE;

static int  g_alertFlash = 0;
static UINT g_alertTimer = 0;

/* ═══ Global Color Palette (Mutable for themes) ═════════════════════════ */
static COLORREF g_col_bg         = COL_BG;
static COLORREF g_col_panel      = COL_PANEL;
static COLORREF g_col_border     = COL_BORDER;
static COLORREF g_col_phosphor   = COL_PHOSPHOR;
static COLORREF g_col_bright     = COL_BRIGHT;
static COLORREF g_col_dim        = COL_DIM;
static COLORREF g_col_amber      = COL_AMBER;
static COLORREF g_col_red        = COL_RED;
static COLORREF g_col_cyan       = COL_CYAN;
static COLORREF g_col_header_bg  = COL_HEADER_BG;
static COLORREF g_col_scanline   = COL_SCANLINE;
static COLORREF g_col_btn_face   = COL_BTN_FACE;
static COLORREF g_col_btn_hover  = COL_BTN_HOVER;
static COLORREF g_col_btn_down   = COL_BTN_DOWN;
static COLORREF g_col_btn_border = COL_BTN_BORDER;
static COLORREF g_col_sel_bg     = RGB(20,  60,  20);
static int      g_drawScanlines  = 1;

/* ═══ Window handles ════════════════════════════════════════════════════ */
HWND g_hWnd        = NULL;
HWND g_hProcList   = NULL;
HWND g_hLogArea    = NULL;
static HWND g_hScrollbar  = NULL;
static HWND g_hStatus     = NULL;
static HWND g_hBtnLaunch  = NULL;
static HWND g_hBtnAttach  = NULL;
static HWND g_hBtnDetach  = NULL;
static HWND g_hBtnClear   = NULL;
static HWND g_hBtnSave    = NULL;
static HWND g_hBtnRefresh = NULL;
static HWND g_hBtnCheck   = NULL;   /* NEW: static compatibility scan */
static HWND g_hBtnSettings = NULL;  /* NEW: settings button */
static HWND g_hBtnRemote   = NULL;  /* NEW: remote connection button */
static HWND g_hBtnGo       = NULL;
static HWND g_hBtnStep     = NULL;
static HWND g_hBtnPause    = NULL;
static HWND g_hBtnAddBP    = NULL;
HWND g_hDebugPanel  = NULL;
static HWND g_hChkVerbose = NULL;
static HWND g_hChkEvtLog  = NULL;
static HWND g_hChkFirstChance = NULL;
static HWND g_hChkDeepSnap = NULL;
static HWND g_hSearchLabel = NULL;
static HWND g_hSearchEdit  = NULL;
static HWND g_hCmdLabel   = NULL;
static HWND g_hCmdEdit    = NULL;
static WNDPROC g_fnOldCmdEditProc = NULL;
#define ID_CMD_EDIT 117

static HFONT g_hFontMono  = NULL;
static HFONT g_hFontUI    = NULL;
static HFONT g_hFontTitle = NULL;
static int   g_charW = 8, g_charH = 14;

#define BTN_COUNT 13
static HWND g_btns[BTN_COUNT];
static int  g_btnHover[BTN_COUNT];

/* ═══ Forward declarations ══════════════════════════════════════════════ */
static void     refresh_proc_list(void);
static void     do_layout(void);
static void     open_launch_dialog(void);
static void     open_bp_manager_dialog(void);
void            execute_gui_command(const char *cmd);
static void     open_check_dialog(void);
static void     save_log(void);
static void     update_scrollbar(void);
static COLORREF evt_color(EVT_TYPE t);
static LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);
static void     apply_theme_preset(int index);
static void     apply_custom_colors(void);
void            apply_proc_filter(void);
static void     copy_selected_log(void);
static void     load_settings(void);
static void     save_settings(void);
static void     save_cmd_history(void);
static void     load_cmd_history(void);
static void     open_remote_dialog(void);
static void     open_remote_launch_dialog(void);

/* ═══════════════════════════════════════════════════════════════════════
   PAINTING — COLOUR HELPER
   ═══════════════════════════════════════════════════════════════════════ */
static COLORREF evt_color(EVT_TYPE t)
{
    switch (t) {
    case EVT_FATAL:  return g_col_red;
    case EVT_EXCEPT: return g_col_amber;
    case EVT_WARN:   return g_col_amber;
    case EVT_OK:     return g_col_bright;
    case EVT_DLL:    return g_col_cyan;
    case EVT_DBGSTR: return g_col_dim;
    case EVT_INFO:   return g_col_phosphor;
    case EVT_SEP:    return g_col_border;
    default:         return g_col_phosphor;
    }
}

/* ═══════════════════════════════════════════════════════════════════════
   PAINTING — SCANLINES
   ═══════════════════════════════════════════════════════════════════════ */
static void paint_scanlines(HDC hdc, RECT *rc)
{
    HPEN pen;
    HPEN old;
    int  y;
    if (!g_drawScanlines) return;
    pen = CreatePen(PS_SOLID, 1, g_col_scanline);
    old = (HPEN)SelectObject(hdc, pen);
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
    HBRUSH bg  = CreateSolidBrush(g_col_header_bg);
    HPEN   bdr = CreatePen(PS_SOLID, 1, g_col_btn_border);
    HPEN   old;
    RECT   tr;

    FillRect(hdc, rc, bg);

    old = (HPEN)SelectObject(hdc, bdr);
    MoveToEx(hdc, rc->left, rc->bottom - 1, NULL);
    LineTo(hdc, rc->right, rc->bottom - 1);
    SelectObject(hdc, old);

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, g_col_bright);
    SelectObject(hdc, g_hFontTitle);
    tr = *rc; tr.left = 10; tr.right = 240;
    DrawTextA(hdc, "WINDIAG", -1, &tr, DT_VCENTER | DT_LEFT | DT_SINGLELINE);

    SetTextColor(hdc, g_col_dim);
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
    HBRUSH bg  = CreateSolidBrush(g_col_header_bg);
    HPEN   bdr = CreatePen(PS_SOLID, 1, g_col_border);
    HPEN   old;
    char   buf[256];
    RECT   tr;

    FillRect(hdc, rc, bg);
    old = (HPEN)SelectObject(hdc, bdr);
    MoveToEx(hdc, rc->left, rc->top, NULL);
    LineTo(hdc, rc->right, rc->top);
    SelectObject(hdc, old);

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, g_col_phosphor);
    SelectObject(hdc, g_hFontUI);

    if (wd_appState == APP_RUNNING)
        _snprintf(buf, sizeof(buf),
                  "  [*] MONITORING  PID=%lu   EX:%lu  DLL:%lu  DBG:%lu",
                  wd_targetPid, wd_exCount, wd_dllCount, wd_dbgStrCount);
    else if (wd_appState == APP_STOPPED)
        _snprintf(buf, sizeof(buf),
                  "  [x] STOPPED     EX:%lu  DLL:%lu  DBG:%lu",
                  wd_exCount, wd_dllCount, wd_dbgStrCount);
    else
        strcpy(buf, "  [-] IDLE - select a process, Launch, or Check File");

    tr = *rc; tr.left = 4;
    DrawTextA(hdc, buf, -1, &tr, DT_VCENTER | DT_LEFT | DT_SINGLELINE);

    if (wd_dbghelp_available()) {
        SetTextColor(hdc, g_col_cyan);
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
    HBRUSH bg    = CreateSolidBrush(g_col_panel);
    HBRUSH selbr = CreateSolidBrush(g_col_sel_bg);
    HPEN   bdr   = CreatePen(PS_SOLID, 1, g_col_border);
    HPEN   old;
    RECT   hr, row;
    int    rh = g_charH + 2;
    int    vis, i, y;
    char   buf[80];

    FillRect(hdc, rc, bg);
    paint_scanlines(hdc, rc);

    hr = *rc; hr.bottom = hr.top + rh + 4;
    {
        HBRUSH hbg = CreateSolidBrush(g_col_header_bg);
        FillRect(hdc, &hr, hbg);
        DeleteObject(hbg);
    }
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, g_col_bright);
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
            SetTextColor(hdc, g_col_bright);
        } else {
            COLORREF dimColor = RGB(GetRValue(g_col_phosphor)*3/4, GetGValue(g_col_phosphor)*3/4, GetBValue(g_col_phosphor)*3/4);
            SetTextColor(hdc, (i % 2) ? g_col_phosphor : dimColor);
        }

        _snprintf(buf, sizeof(buf), "%-6lu  %.40s", g_procs[idx].pid, g_procs[idx].name);
        {
            RECT tr = row; tr.left = 4;
            SetBkMode(hdc, TRANSPARENT);
            DrawTextA(hdc, buf, -1, &tr, DT_VCENTER | DT_LEFT | DT_SINGLELINE);
        }
        y += rh;
    }

    DeleteObject(bg);
    DeleteObject(selbr);
    DeleteObject(bdr);
}

/* ═══════════════════════════════════════════════════════════════════════
   PAINTING — EVENT LOG
   ═══════════════════════════════════════════════════════════════════════ */
static void paint_log(HDC hdc, RECT *rc)
{
    HBRUSH   bg  = CreateSolidBrush(g_col_bg);
    HPEN     bdr = CreatePen(PS_SOLID, 1, g_col_border);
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

    paint_scanlines(hdc, rc);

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

        /* Selection highlight */
        if (g_selStartLine >= 0 && g_selEndLine >= 0) {
            int smin = g_selStartLine < g_selEndLine ? g_selStartLine : g_selEndLine;
            int smax = g_selStartLine > g_selEndLine ? g_selStartLine : g_selEndLine;
            if (i >= smin && i <= smax) {
                HBRUSH sel = CreateSolidBrush(g_col_sel_bg);
                FillRect(hdc, &row, sel);
                DeleteObject(sel);
            }
        }

        if (e->type == EVT_SEP) {
            HPEN sp  = CreatePen(PS_DOT, 1, g_col_border);
            HPEN op2 = (HPEN)SelectObject(hdc, sp);
            MoveToEx(hdc, rc->left + 2, y + rh / 2, NULL);
            LineTo(hdc, rc->right - 2, y + rh / 2);
            SelectObject(hdc, op2);
            DeleteObject(sp);
            y += rh;
            continue;
        }

        SetTextColor(hdc, g_col_dim);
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
        SetTextColor(hdc, g_col_dim);
        DrawTextA(hdc,
            "Select a process and click Attach, click Launch to run a\r\n"
            "program under the debugger, or click Check File to scan an\r\n"
            "EXE/DLL for Windows 2000+ compatibility without running it.",
            -1, rc, DT_CENTER | DT_VCENTER | DT_WORDBREAK);
    }

    DeleteObject(bg);
    DeleteObject(bdr);
}

/* ═══════════════════════════════════════════════════════════════════════
   OWNER-DRAWN BUTTON PAINTING
   ═══════════════════════════════════════════════════════════════════════ */
static void paint_button(HDC hdc, RECT *rc, const char *label,
                          int hover, int pressed, int enabled)
{
    COLORREF face = pressed ? g_col_btn_down : hover ? g_col_btn_hover : g_col_btn_face;
    HBRUSH   br   = CreateSolidBrush(face);
    HPEN     bdr  = CreatePen(PS_SOLID, 1, enabled ? g_col_btn_border : g_col_border);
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
    SetTextColor(hdc, enabled ? g_col_bright : g_col_dim);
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

static const char *str_istr(const char *haystack, const char *needle)
{
    if (!*needle) return haystack;
    for (; *haystack; haystack++) {
        if (tolower((unsigned char)*haystack) == tolower((unsigned char)*needle)) {
            const char *h, *n;
            for (h = haystack, n = needle; *h && *n; h++, n++) {
                if (tolower((unsigned char)*h) != tolower((unsigned char)*n)) break;
            }
            if (!*n) return haystack;
        }
    }
    return NULL;
}

void apply_proc_filter(void)
{
    char filter[128];
    int i;
    
    if (g_hSearchEdit) {
        GetWindowTextA(g_hSearchEdit, filter, sizeof(filter));
    } else {
        filter[0] = '\0';
    }
    
    g_procCount = 0;
    g_procSel = -1;
    
    for (i = 0; i < g_allProcCount; i++) {
        if (filter[0] == '\0' || str_istr(g_allProcs[i].name, filter) != NULL) {
            if (g_procCount < MAX_PROCS) {
                g_procs[g_procCount] = g_allProcs[i];
                g_procCount++;
            }
        }
    }
    
    if (g_hProcList) InvalidateRect(g_hProcList, NULL, FALSE);
}

/* ═══════════════════════════════════════════════════════════════════════
   PROCESS LIST REFRESH
   ═══════════════════════════════════════════════════════════════════════ */
static void refresh_proc_list(void)
{
    HANDLE         snap;
    PROCESSENTRY32 pe;
    DWORD          prevSelectedPid = 0;
    int            i;

    if (g_procSel >= 0 && g_procSel < g_procCount) {
        prevSelectedPid = g_procs[g_procSel].pid;
    }

    g_allProcCount = 0;
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;

    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            if (g_allProcCount < MAX_PROCS) {
                g_allProcs[g_allProcCount].pid = pe.th32ProcessID;
                strncpy(g_allProcs[g_allProcCount].name, pe.szExeFile, MAX_PATH - 1);
                g_allProcs[g_allProcCount].name[MAX_PATH - 1] = '\0';
                g_allProcCount++;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    apply_proc_filter();

    /* Restore selection by PID */
    if (prevSelectedPid != 0) {
        g_procSel = -1;
        for (i = 0; i < g_procCount; i++) {
            if (g_procs[i].pid == prevSelectedPid) {
                g_procSel = i;
                break;
            }
        }
    }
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

        if (g_hBtnLaunch)  MoveWindow(g_hBtnLaunch,  bx, by, bw, bh, TRUE); bx += bw + gap;
        if (g_hBtnAttach)  MoveWindow(g_hBtnAttach,  bx, by, bw, bh, TRUE); bx += bw + gap;
        if (g_hBtnDetach)  MoveWindow(g_hBtnDetach,  bx, by, bw, bh, TRUE); bx += bw + gap;
        if (g_hBtnCheck)   MoveWindow(g_hBtnCheck,   bx, by, 94, bh, TRUE); bx += 94 + gap;
        if (g_hBtnClear)   MoveWindow(g_hBtnClear,   bx, by, 62, bh, TRUE); bx += 62 + gap;
        if (g_hBtnSave)    MoveWindow(g_hBtnSave,    bx, by, 62, bh, TRUE); bx += 62 + gap;
        if (g_hBtnRefresh) MoveWindow(g_hBtnRefresh, bx, by, 82, bh, TRUE); bx += 82 + gap;
        if (g_hBtnSettings) MoveWindow(g_hBtnSettings, bx, by, 82, bh, TRUE); bx += 82 + gap;
        if (g_hBtnRemote)  MoveWindow(g_hBtnRemote,  bx, by, 82, bh, TRUE); bx += 82 + gap;
        if (g_hBtnGo)      MoveWindow(g_hBtnGo,      bx, by, 50, bh, TRUE); bx += 50 + gap;
        if (g_hBtnStep)    MoveWindow(g_hBtnStep,    bx, by, 60, bh, TRUE); bx += 60 + gap;
        if (g_hBtnPause)   MoveWindow(g_hBtnPause,   bx, by, 60, bh, TRUE); bx += 60 + gap;
        if (g_hBtnAddBP)   MoveWindow(g_hBtnAddBP,   bx, by, 90, bh, TRUE); bx += 90;
    }

    lx = PANEL_PAD; ly = TOOLBAR_H + PANEL_PAD;
    lw = PROC_LIST_W;
    
    if (g_hSearchLabel) MoveWindow(g_hSearchLabel, lx + 2, ly, lw, 16, TRUE);
    ly += 16 + 2;
    
    if (g_hSearchEdit) MoveWindow(g_hSearchEdit, lx, ly, lw, 22, TRUE);
    ly += 22 + PANEL_PAD;
    
    lh = H - ly - STATUSBAR_H - PANEL_PAD;
    if (g_hProcList) MoveWindow(g_hProcList, lx, ly, lw, lh, TRUE);

    sbh = H - TOOLBAR_H - STATUSBAR_H;
    if (g_hScrollbar) MoveWindow(g_hScrollbar, W - 16, TOOLBAR_H, 16, sbh, TRUE);

    logx = lx + lw + PANEL_PAD; logy = TOOLBAR_H + PANEL_PAD;
    logw = W - logx - 16 - PANEL_PAD; logh = H - logy - STATUSBAR_H - PANEL_PAD;

    {
        int dbg_h = 220;
        if (g_hDebugPanel) MoveWindow(g_hDebugPanel, logx, logy, logw, dbg_h, TRUE);
        if (g_hLogArea) MoveWindow(g_hLogArea, logx, logy + dbg_h + PANEL_PAD, logw, logh - dbg_h - PANEL_PAD, TRUE);
    }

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
    case WM_RBUTTONDOWN: {
        RECT rc; int rh = g_charH + 2, hdh = rh + 4;
        int  y = (int)(short)HIWORD(lp);
        int  idx = (y - hdh) / rh + g_procScroll;
        GetClientRect(hwnd, &rc);
        if (idx >= 0 && idx < g_procCount) {
            POINT pt;
            HMENU hMenu;
            int   cmd;
            DWORD pid = g_procs[idx].pid;
            char  procName[MAX_PATH];
            char  menuStr[256];

            g_procSel = idx;
            InvalidateRect(hwnd, NULL, FALSE);

            strncpy(procName, g_procs[idx].name, MAX_PATH - 1);
            procName[MAX_PATH - 1] = '\0';

            pt.x = (int)(short)LOWORD(lp);
            pt.y = (int)(short)HIWORD(lp);
            ClientToScreen(hwnd, &pt);

            hMenu = CreatePopupMenu();
            _snprintf(menuStr, sizeof(menuStr), "Attach Debugger to %s (PID %lu)", procName, pid);
            AppendMenuA(hMenu, MF_STRING | (wd_appState != APP_RUNNING || g_netConnected ? MF_ENABLED : MF_GRAYED), 101, menuStr);
            AppendMenuA(hMenu, MF_SEPARATOR, 0, NULL);
            _snprintf(menuStr, sizeof(menuStr), "End Process (Kill %s - PID %lu)", procName, pid);
            AppendMenuA(hMenu, MF_STRING, 102, menuStr);
            AppendMenuA(hMenu, MF_STRING, 103, "Copy PID to Clipboard");

            cmd = TrackPopupMenu(hMenu, TPM_RIGHTBUTTON | TPM_RETURNCMD, pt.x, pt.y, 0, hwnd, NULL);
            DestroyMenu(hMenu);

            if (cmd == 101) { /* Attach */
                if (g_netRole == NET_ROLE_CONTROLLER && g_netConnected) {
                    char msg[128];
                    g_visCount = 0; g_scrollOff = 0;
                    wd_push_sep();
                    _snprintf(msg, sizeof(msg), "Attaching Remotely to PID %lu  (%s)...", pid, procName);
                    wd_push_event(EVT_INFO, msg);
                    wd_push_sep();
                    wd_net_send_cmd(PKT_CMD_ATTACH, &pid, sizeof(pid));
                } else if (wd_appState != APP_RUNNING) {
                    char msg[128];
                    wd_exCount = 0; wd_dllCount = 0; wd_dbgStrCount = 0;
                    g_visCount = 0; g_scrollOff = 0;
                    wd_mod_reset();
                    wd_push_sep();
                    _snprintf(msg, sizeof(msg), "Attaching to PID %lu  (%s)", pid, procName);
                    wd_push_event(EVT_INFO, msg);
                    wd_push_sep();
                    wd_start_monitoring_pid(pid);
                    InvalidateRect(g_hWnd, NULL, FALSE);
                }
            } else if (cmd == 102) { /* Kill */
                char logmsg[256];
                HANDLE hProcToKill = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
                if (hProcToKill) {
                    if (TerminateProcess(hProcToKill, 1)) {
                        _snprintf(logmsg, sizeof(logmsg), "Terminated process %s (PID %lu)", procName, pid);
                        wd_push_event(EVT_OK, logmsg);
                    } else {
                        _snprintf(logmsg, sizeof(logmsg), "Failed to terminate process %s (PID %lu): error %lu", procName, pid, GetLastError());
                        wd_push_event(EVT_FATAL, logmsg);
                    }
                    CloseHandle(hProcToKill);
                } else {
                    _snprintf(logmsg, sizeof(logmsg), "Cannot open process %s (PID %lu) for termination: error %lu", procName, pid, GetLastError());
                    wd_push_event(EVT_FATAL, logmsg);
                }
                refresh_proc_list();
                InvalidateRect(hwnd, NULL, FALSE);
            } else if (cmd == 103) { /* Copy PID */
                if (OpenClipboard(hwnd)) {
                    char pidStr[32];
                    HGLOBAL hMem;
                    EmptyClipboard();
                    _snprintf(pidStr, sizeof(pidStr), "%lu", pid);
                    hMem = GlobalAlloc(GMEM_MOVEABLE, strlen(pidStr) + 1);
                    if (hMem) {
                        char *pMem = (char *)GlobalLock(hMem);
                        if (pMem) {
                            strcpy(pMem, pidStr);
                            GlobalUnlock(hMem);
                            SetClipboardData(CF_TEXT, hMem);
                        }
                    }
                    CloseClipboard();
                    wd_push_event(EVT_INFO, "PID copied to clipboard.");
                }
            }
        }
        return 0;
    }
    case WM_LBUTTONDBLCLK:
        if (g_procSel >= 0 && g_procSel < g_procCount) {
            DWORD pid = g_procs[g_procSel].pid;
            if (g_netRole == NET_ROLE_CONTROLLER && g_netConnected) {
                char  msg[128];
                g_visCount = 0; g_scrollOff = 0;
                wd_push_sep();
                _snprintf(msg, sizeof(msg), "Attaching Remotely to PID %lu  (%s)...",
                          pid, g_procs[g_procSel].name);
                wd_push_event(EVT_INFO, msg);
                wd_push_sep();
                wd_net_send_cmd(PKT_CMD_ATTACH, &pid, sizeof(pid));
            } else if (wd_appState != APP_RUNNING) {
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

static void update_button_states(void)
{
    if (wd_appState == APP_RUNNING) {
        EnableWindow(g_hBtnDetach, TRUE);
        EnableWindow(g_hBtnAddBP, TRUE);
        if (wd_isPaused) {
            EnableWindow(g_hBtnGo, TRUE);
            EnableWindow(g_hBtnStep, TRUE);
            EnableWindow(g_hBtnPause, FALSE);
        } else {
            EnableWindow(g_hBtnGo, FALSE);
            EnableWindow(g_hBtnStep, FALSE);
            EnableWindow(g_hBtnPause, TRUE);
        }
        EnableWindow(g_hBtnLaunch, FALSE);
        EnableWindow(g_hBtnAttach, FALSE);
        EnableWindow(g_hBtnCheck, FALSE);
    } else {
        EnableWindow(g_hBtnDetach, FALSE);
        EnableWindow(g_hBtnAddBP, FALSE);
        EnableWindow(g_hBtnGo, FALSE);
        EnableWindow(g_hBtnStep, FALSE);
        EnableWindow(g_hBtnPause, FALSE);
        EnableWindow(g_hBtnLaunch, TRUE);
        EnableWindow(g_hBtnAttach, TRUE);
        EnableWindow(g_hBtnCheck, TRUE);
    }
}

static HWND g_hBPManagerWnd = NULL;
static HWND g_hBPList = NULL;
static HWND g_hBPEdit = NULL;

#define ID_BP_LIST    301
#define ID_BP_EDIT    302
#define ID_BP_ADD     303
#define ID_BP_DEL     304
#define ID_BP_CLEAR   305
#define ID_BP_CLOSE   306

static void populate_bp_list(HWND hList)
{
    int i;
    SendMessageA(hList, LB_RESETCONTENT, 0, 0);
    for (i = 0; i < g_bpCount; i++) {
        if (g_breakpoints[i].active) {
            char buf[64];
            sprintf(buf, "0x%08lX", g_breakpoints[i].addr);
            SendMessageA(hList, LB_ADDSTRING, 0, (LPARAM)buf);
        }
    }
}

static LRESULT CALLBACK BPManagerProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE: {
        HWND lblList, lblEdit, btnAdd, btnDel, btnClear, btnClose;

        lblList = CreateWindowA("STATIC", "Active Breakpoints:",
            WS_CHILD | WS_VISIBLE, 15, 15, 170, 20, hwnd, NULL, GetModuleHandleA(NULL), NULL);
        SendMessageA(lblList, WM_SETFONT, (WPARAM)g_hFontUI, 0);

        g_hBPList = CreateWindowExA(WS_EX_CLIENTEDGE, "LISTBOX", "",
            WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | LBS_NOTIFY,
            15, 40, 170, 170, hwnd, (HMENU)ID_BP_LIST, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hBPList, WM_SETFONT, (WPARAM)g_hFontMono, 0);

        lblEdit = CreateWindowA("STATIC", "New Address (hex):",
            WS_CHILD | WS_VISIBLE, 200, 15, 120, 20, hwnd, NULL, GetModuleHandleA(NULL), NULL);
        SendMessageA(lblEdit, WM_SETFONT, (WPARAM)g_hFontUI, 0);

        g_hBPEdit = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
            WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
            200, 40, 110, 24, hwnd, (HMENU)ID_BP_EDIT, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hBPEdit, WM_SETFONT, (WPARAM)g_hFontMono, 0);

        btnAdd = CreateWindowA("BUTTON", "Add",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            200, 75, 110, 25, hwnd, (HMENU)ID_BP_ADD, GetModuleHandleA(NULL), NULL);
        SendMessageA(btnAdd, WM_SETFONT, (WPARAM)g_hFontUI, 0);

        btnDel = CreateWindowA("BUTTON", "Remove Selected",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            200, 110, 110, 25, hwnd, (HMENU)ID_BP_DEL, GetModuleHandleA(NULL), NULL);
        SendMessageA(btnDel, WM_SETFONT, (WPARAM)g_hFontUI, 0);

        btnClear = CreateWindowA("BUTTON", "Clear All",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            200, 145, 110, 25, hwnd, (HMENU)ID_BP_CLEAR, GetModuleHandleA(NULL), NULL);
        SendMessageA(btnClear, WM_SETFONT, (WPARAM)g_hFontUI, 0);

        btnClose = CreateWindowA("BUTTON", "Close",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            200, 185, 110, 25, hwnd, (HMENU)ID_BP_CLOSE, GetModuleHandleA(NULL), NULL);
        SendMessageA(btnClose, WM_SETFONT, (WPARAM)g_hFontUI, 0);

        populate_bp_list(g_hBPList);

        {
            HWND lblNote;
            lblNote = CreateWindowA("STATIC", "Tip: Use 'b <hex_addr>' in Command box to add BPs.",
                WS_CHILD | WS_VISIBLE, 15, 220, 300, 16, hwnd, NULL, GetModuleHandleA(NULL), NULL);
            SendMessageA(lblNote, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        }
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp);
        if (id == ID_BP_ADD) {
            char buf[64];
            GetWindowTextA(g_hBPEdit, buf, sizeof(buf));
            if (buf[0] != '\0') {
                DWORD addr = strtoul(buf, NULL, 16);
                if (addr != 0) {
                    char logMsg[128];
                    wd_bp_add(addr);
                    _snprintf(logMsg, sizeof(logMsg), "Breakpoint set at address: 0x%08lX", addr);
                    wd_push_event(EVT_INFO, logMsg);
                    populate_bp_list(g_hBPList);
                    SetWindowTextA(g_hBPEdit, "");
                    InvalidateRect(g_hWnd, NULL, FALSE);
                } else {
                    MessageBoxA(hwnd, "Invalid hexadecimal address.", "Error", MB_ICONERROR);
                }
            }
        } else if (id == ID_BP_DEL) {
            int sel = (int)SendMessageA(g_hBPList, LB_GETCURSEL, 0, 0);
            if (sel != LB_ERR) {
                char buf[64];
                SendMessageA(g_hBPList, LB_GETTEXT, sel, (LPARAM)buf);
                if (buf[0] != '\0') {
                    DWORD addr = strtoul(buf, NULL, 16);
                    if (addr != 0) {
                        char logMsg[128];
                        wd_bp_remove(addr);
                        _snprintf(logMsg, sizeof(logMsg), "Breakpoint removed at address: 0x%08lX", addr);
                        wd_push_event(EVT_INFO, logMsg);
                        populate_bp_list(g_hBPList);
                        InvalidateRect(g_hWnd, NULL, FALSE);
                    }
                }
            } else {
                MessageBoxA(hwnd, "Please select a breakpoint from the list first.", "Information", MB_ICONINFORMATION);
            }
        } else if (id == ID_BP_CLEAR) {
            wd_bp_clear_all();
            wd_push_event(EVT_INFO, "All breakpoints cleared.");
            populate_bp_list(g_hBPList);
            InvalidateRect(g_hWnd, NULL, FALSE);
        } else if (id == ID_BP_CLOSE) {
            DestroyWindow(hwnd);
        }
        return 0;
    }
    case WM_DESTROY:
        g_hBPManagerWnd = NULL;
        return 0;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void open_bp_manager_dialog(void)
{
    if (!g_hBPManagerWnd) {
        WNDCLASSA wc;
        RECT mainRect;
        int x, y, w = 340, h = 260;

        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc   = BPManagerProc;
        wc.hInstance     = GetModuleHandleA(NULL);
        wc.hCursor       = LoadCursorA(NULL, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        wc.lpszClassName = "WD_BPManager";
        RegisterClassA(&wc);

        GetWindowRect(g_hWnd, &mainRect);
        x = mainRect.left + (mainRect.right - mainRect.left - w) / 2;
        y = mainRect.top + (mainRect.bottom - mainRect.top - h) / 2;

        g_hBPManagerWnd = CreateWindowExA(WS_EX_TOOLWINDOW | WS_EX_DLGMODALFRAME, "WD_BPManager", "Breakpoint Manager",
            WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
            x, y, w, h, g_hWnd, NULL, GetModuleHandleA(NULL), NULL);
    } else {
        SetActiveWindow(g_hBPManagerWnd);
    }
}

#define MAX_CMD_HISTORY 50
static char g_cmdHistory[MAX_CMD_HISTORY][256];
static int  g_cmdHistoryCount = 0;
static int  g_cmdHistoryIndex = -1;

static LRESULT CALLBACK CmdEditSubclassProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_KEYDOWN) {
        if (wp == VK_RETURN) {
            char buf[256];
            GetWindowTextA(hwnd, buf, sizeof(buf));
            if (buf[0] != '\0') {
                /* Add to history if not same as last */
                int shouldAdd = 1;
                if (g_cmdHistoryCount > 0) {
                    int lastIdx = (g_cmdHistoryCount - 1) % MAX_CMD_HISTORY;
                    if (strcmp(g_cmdHistory[lastIdx], buf) == 0) {
                        shouldAdd = 0;
                    }
                }
                if (shouldAdd) {
                    int idx = g_cmdHistoryCount % MAX_CMD_HISTORY;
                    strncpy(g_cmdHistory[idx], buf, 255);
                    g_cmdHistory[idx][255] = '\0';
                    g_cmdHistoryCount++;
                }
                g_cmdHistoryIndex = -1; /* Reset index */

                /* Persist history to disk */
                save_cmd_history();

                execute_gui_command(buf);
                SetWindowTextA(hwnd, "");
            }
            return 0;
        }
        else if (wp == VK_UP || wp == VK_DOWN) {
            if (g_cmdHistoryCount > 0) {
                int oldest = g_cmdHistoryCount > MAX_CMD_HISTORY ? g_cmdHistoryCount - MAX_CMD_HISTORY : 0;
                if (wp == VK_UP) {
                    if (g_cmdHistoryIndex == -1) {
                        g_cmdHistoryIndex = g_cmdHistoryCount - 1;
                    } else if (g_cmdHistoryIndex > oldest) {
                        g_cmdHistoryIndex--;
                    }
                } else { /* VK_DOWN */
                    if (g_cmdHistoryIndex != -1) {
                        g_cmdHistoryIndex++;
                        if (g_cmdHistoryIndex >= g_cmdHistoryCount) {
                            g_cmdHistoryIndex = -1;
                        }
                    }
                }

                if (g_cmdHistoryIndex != -1) {
                    int idx = g_cmdHistoryIndex % MAX_CMD_HISTORY;
                    int len = (int)strlen(g_cmdHistory[idx]);
                    SetWindowTextA(hwnd, g_cmdHistory[idx]);
                    /* Move caret to end */
                    SendMessageA(hwnd, EM_SETSEL, len, len);
                } else {
                    SetWindowTextA(hwnd, "");
                }
            }
            return 0;
        }
    }
    return CallWindowProcA(g_fnOldCmdEditProc, hwnd, msg, wp, lp);
}

static DWORD resolve_symbol_or_address(const char *name)
{
    char *end;
    DWORD addr = strtoul(name, &end, 16);
    if (*end == '\0') {
        return addr;
    }
    addr = (DWORD)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);
    if (addr) return addr;
    addr = (DWORD)GetProcAddress(GetModuleHandleA("kernel32.dll"), name);
    if (addr) return addr;
    addr = (DWORD)GetProcAddress(GetModuleHandleA("user32.dll"), name);
    if (addr) return addr;
    return 0;
}

static void unassemble_range(DWORD addr, int count, int is_gui)
{
    BYTE codeTemp[16];
    char disMsg[256];
    char line[512];
    SIZE_T nr;
    DWORD currAddr = addr;
    int i;
    int len;
    char hex[64];
    int h;

    if (is_gui) {
        wd_push_event(EVT_INFO, "--- Unassemble Function ---");
    } else {
        printf("--- Unassemble Function ---\n");
    }

    for (i = 0; i < count; i++) {
        if (!ReadProcessMemory(wd_hTargetProc, (LPCVOID)currAddr, codeTemp, 16, &nr) || nr == 0) {
            if (is_gui) wd_push_event(EVT_WARN, "Cannot read memory.");
            else printf("Cannot read memory.\n");
            break;
        }
        len = wd_disassemble(codeTemp, currAddr, disMsg, sizeof(disMsg));
        
        hex[0] = '\0';
        for (h = 0; h < len && h < 6; h++) {
            char htemp[8];
            sprintf(htemp, "%02X ", codeTemp[h]);
            strcat(hex, htemp);
        }

        _snprintf(line, sizeof(line), "  %08lX  %-18s  %s", currAddr, hex, disMsg);
        if (is_gui) {
            wd_push_event(EVT_INFO, line);
        } else {
            printf("%s\n", line);
        }
        currAddr += len;
    }
}

static void dump_memory_dd_gui(DWORD addr, DWORD count)
{
    DWORD *buf;
    SIZE_T nr;
    DWORD i, j;
    DWORD bytes_to_read = count * 4;
    char logLine[256];
    DWORD dwords_read;

    buf = (DWORD *)malloc(bytes_to_read);
    if (!buf) {
        wd_push_event(EVT_WARN, "Out of memory.");
        return;
    }

    if (!ReadProcessMemory(wd_hTargetProc, (LPCVOID)addr, buf, bytes_to_read, &nr)) {
        wd_push_event(EVT_WARN, "Failed to read memory.");
        free(buf);
        return;
    }

    dwords_read = (DWORD)(nr / 4);
    wd_push_event(EVT_INFO, "--- Memory Dump (DWORD) ---");
    for (i = 0; i < dwords_read; i += 4) {
        int pos = sprintf(logLine, "%08lX  ", addr + i * 4);
        for (j = 0; j < 4; j++) {
            if (i + j < dwords_read) {
                pos += sprintf(logLine + pos, "%08lX ", buf[i + j]);
            }
        }
        wd_push_event(EVT_INFO, logLine);
    }
    free(buf);
}

static void dump_string_gui(DWORD addr, int isUnicode)
{
    if (!wd_hTargetProc || addr == 0) {
        wd_push_event(EVT_WARN, "Invalid address or target process not active.");
        return;
    }

    if (isUnicode) {
        WCHAR wbuf[256];
        char  strBuf[512];
        SIZE_T bytesRead = 0;
        memset(wbuf, 0, sizeof(wbuf));
        if (ReadProcessMemory(wd_hTargetProc, (LPCVOID)addr, wbuf, sizeof(wbuf) - 2, &bytesRead) && bytesRead > 0) {
            wbuf[255] = 0;
            if (WideCharToMultiByte(CP_ACP, 0, wbuf, -1, strBuf, sizeof(strBuf) - 1, NULL, NULL) > 0) {
                char msg[600];
                _snprintf(msg, sizeof(msg), "[STRING WIDE] 0x%08lX: \"%s\"", addr, strBuf);
                wd_push_event(EVT_INFO, msg);
            } else {
                wd_push_event(EVT_WARN, "Failed to convert Unicode string.");
            }
        } else {
            wd_push_event(EVT_WARN, "Failed to read memory at address.");
        }
    } else {
        char abuf[256];
        SIZE_T bytesRead = 0;
        memset(abuf, 0, sizeof(abuf));
        if (ReadProcessMemory(wd_hTargetProc, (LPCVOID)addr, abuf, sizeof(abuf) - 1, &bytesRead) && bytesRead > 0) {
            char msg[350];
            abuf[255] = 0;
            _snprintf(msg, sizeof(msg), "[STRING ASCII] 0x%08lX: \"%s\"", addr, abuf);
            wd_push_event(EVT_INFO, msg);
        } else {
            wd_push_event(EVT_WARN, "Failed to read memory at address.");
        }
    }
}

void wd_net_send_visible_history(void)
{
    int i;
    for (i = 0; i < g_visCount; i++) {
        if (g_visible[i].type != EVT_SEP) {
            wd_net_send_event(g_visible[i].type, g_visible[i].ts, g_visible[i].msg);
        }
    }
}

void execute_gui_command(const char *cmd)
{
    char line[256];
    const char *start = cmd;
    while (*start && isspace((unsigned char)*start)) {
        start++;
    }
    strncpy(line, start, sizeof(line) - 1);
    line[sizeof(line) - 1] = '\0';
    
    {
        int len = (int)strlen(line);
        while (len > 0 && isspace((unsigned char)line[len - 1])) {
            line[--len] = '\0';
        }
    }

    if (g_netRole == NET_ROLE_CONTROLLER && g_netConnected) {
        wd_net_send_cmd(PKT_CMD_EXEC_DBG, line, strlen(line));
        return;
    }
    
    if (strcmp(line, "g") == 0) {
        if ((wd_appState == APP_RUNNING || wd_hTargetProc != NULL) && wd_isPaused) {
            g_debugAction = ACTION_GO;
            SetEvent(g_hDebugContinueEvent);
            wd_push_event(EVT_INFO, "Command: Go");
            InvalidateRect(g_hDebugPanel, NULL, FALSE);
            update_button_states();
        } else {
            wd_push_event(EVT_WARN, "Target is not paused.");
        }
    } else if (strcmp(line, "s") == 0) {
        if ((wd_appState == APP_RUNNING || wd_hTargetProc != NULL) && wd_isPaused) {
            g_debugAction = ACTION_STEP;
            SetEvent(g_hDebugContinueEvent);
            wd_push_event(EVT_INFO, "Command: Step");
            InvalidateRect(g_hDebugPanel, NULL, FALSE);
            update_button_states();
        } else {
            wd_push_event(EVT_WARN, "Target is not paused.");
        }
    } else if (strcmp(line, "r") == 0) {
        if ((wd_appState == APP_RUNNING || wd_hTargetProc != NULL) && g_dbgHasContext) {
            char buf[128];
            wd_push_event(EVT_INFO, "--- CPU Registers ---");
            sprintf(buf, "EAX: %08lX  EBX: %08lX  ECX: %08lX  EDX: %08lX", g_dbgCtx.Eax, g_dbgCtx.Ebx, g_dbgCtx.Ecx, g_dbgCtx.Edx);
            wd_push_event(EVT_INFO, buf);
            sprintf(buf, "ESI: %08lX  EDI: %08lX  ESP: %08lX  EBP: %08lX", g_dbgCtx.Esi, g_dbgCtx.Edi, g_dbgCtx.Esp, g_dbgCtx.Ebp);
            wd_push_event(EVT_INFO, buf);
            sprintf(buf, "EIP: %08lX  EFL: %08lX", g_dbgCtx.Eip, g_dbgCtx.EFlags);
            wd_push_event(EVT_INFO, buf);
        } else {
            wd_push_event(EVT_WARN, "No target context available.");
        }
    } else if (strncmp(line, "m ", 2) == 0) {
        if (wd_appState == APP_RUNNING || wd_hTargetProc != NULL) {
            DWORD addr = 0;
            DWORD length = 64;
            char *p = line + 2;
            while (*p && isspace((unsigned char)*p)) p++;
            addr = strtoul(p, &p, 16);
            while (*p && isspace((unsigned char)*p)) p++;
            if (*p) {
                length = strtoul(p, NULL, 10);
            }
            if (addr != 0) {
                BYTE *memBuf = (BYTE *)malloc(length);
                SIZE_T nr;
                if (memBuf) {
                    if (ReadProcessMemory(wd_hTargetProc, (LPCVOID)addr, memBuf, length, &nr)) {
                        DWORD i, j;
                        char logLine[256];
                        wd_push_event(EVT_INFO, "--- Memory Dump ---");
                        for (i = 0; i < nr; i += 16) {
                            int pos = sprintf(logLine, "%08lX  ", addr + i);
                            for (j = 0; j < 16; j++) {
                                if (i + j < nr) {
                                    pos += sprintf(logLine + pos, "%02X ", memBuf[i + j]);
                                } else {
                                    pos += sprintf(logLine + pos, "   ");
                                }
                                if (j == 7) pos += sprintf(logLine + pos, " ");
                            }
                            pos += sprintf(logLine + pos, " ");
                            for (j = 0; j < 16; j++) {
                                if (i + j < nr) {
                                    BYTE c = memBuf[i + j];
                                    pos += sprintf(logLine + pos, "%c", (c >= 32 && c < 127) ? c : '.');
                                }
                            }
                            wd_push_event(EVT_INFO, logLine);
                        }
                    } else {
                        wd_push_event(EVT_WARN, "Failed to read memory.");
                    }
                    free(memBuf);
                }
            } else {
                wd_push_event(EVT_WARN, "Invalid memory address.");
            }
        } else {
            wd_push_event(EVT_WARN, "No debug target running.");
        }
    } else if (strcmp(line, "du") == 0 || strncmp(line, "du ", 3) == 0) {
        if (wd_appState == APP_RUNNING || wd_hTargetProc != NULL) {
            DWORD addr = 0;
            if (strcmp(line, "du") == 0) {
                if (g_dbgHasContext) {
                    DWORD p1 = 0;
                    if (ReadProcessMemory(wd_hTargetProc, (LPCVOID)(g_dbgCtx.Esp + 4), &p1, 4, NULL) && p1 >= 0x00010000 && p1 < 0x7FFF0000) {
                        addr = p1;
                    } else if (g_dbgCtx.Edi >= 0x00010000 && g_dbgCtx.Edi < 0x7FFF0000) {
                        addr = g_dbgCtx.Edi;
                    } else {
                        addr = g_dbgCtx.Eax;
                    }
                }
            } else {
                char *p = line + 3;
                while (*p && isspace((unsigned char)*p)) p++;
                addr = strtoul(p, NULL, 16);
            }
            if (addr != 0) dump_string_gui(addr, 1);
            else wd_push_event(EVT_WARN, "Invalid address or empty pointer.");
        } else {
            wd_push_event(EVT_WARN, "No debug target running.");
        }
    } else if (strcmp(line, "da") == 0 || strncmp(line, "da ", 3) == 0) {
        if (wd_appState == APP_RUNNING || wd_hTargetProc != NULL) {
            DWORD addr = 0;
            if (strcmp(line, "da") == 0) {
                if (g_dbgHasContext) {
                    DWORD p1 = 0;
                    if (ReadProcessMemory(wd_hTargetProc, (LPCVOID)(g_dbgCtx.Esp + 4), &p1, 4, NULL) && p1 >= 0x00010000 && p1 < 0x7FFF0000) {
                        addr = p1;
                    } else if (g_dbgCtx.Edi >= 0x00010000 && g_dbgCtx.Edi < 0x7FFF0000) {
                        addr = g_dbgCtx.Edi;
                    } else {
                        addr = g_dbgCtx.Eax;
                    }
                }
            } else {
                char *p = line + 3;
                while (*p && isspace((unsigned char)*p)) p++;
                addr = strtoul(p, NULL, 16);
            }
            if (addr != 0) dump_string_gui(addr, 0);
            else wd_push_event(EVT_WARN, "Invalid address or empty pointer.");
        } else {
            wd_push_event(EVT_WARN, "No debug target running.");
        }
    } else if (strcmp(line, "dd") == 0 || strncmp(line, "dd ", 3) == 0) {
        if (wd_appState == APP_RUNNING || wd_hTargetProc != NULL) {
            DWORD addr = 0;
            DWORD count = 16;
            if (strcmp(line, "dd") == 0) {
                if (g_dbgHasContext) {
                    addr = g_dbgCtx.Eip;
                } else {
                    wd_push_event(EVT_WARN, "No debug context available to get current address.");
                }
            } else {
                char *p = line + 3;
                while (*p && isspace((unsigned char)*p)) p++;
                addr = strtoul(p, &p, 16);
                while (*p && isspace((unsigned char)*p)) p++;
                if (*p) {
                    count = strtoul(p, NULL, 10);
                }
            }
            if (addr != 0) {
                dump_memory_dd_gui(addr, count);
            } else if (strcmp(line, "dd") != 0) {
                wd_push_event(EVT_WARN, "Invalid address.");
            }
        } else {
            wd_push_event(EVT_WARN, "No debug target running.");
        }
    } else if (strcmp(line, "uf") == 0 || strncmp(line, "uf ", 3) == 0) {
        if (wd_appState == APP_RUNNING || wd_hTargetProc != NULL) {
            char sym[128];
            DWORD addr = 0;
            DWORD count = 10;
            if (strcmp(line, "uf") == 0) {
                if (g_dbgHasContext) {
                    addr = g_dbgCtx.Eip;
                } else {
                    wd_push_event(EVT_WARN, "No debug context available to get current address.");
                }
            } else {
                char *p = line + 3;
                int sidx = 0;
                while (*p && isspace((unsigned char)*p)) p++;
                while (*p && !isspace((unsigned char)*p) && sidx < 127) {
                    sym[sidx++] = *p++;
                }
                sym[sidx] = '\0';
                while (*p && isspace((unsigned char)*p)) p++;
                if (*p) {
                    count = strtoul(p, NULL, 10);
                }
                if (sidx > 0) {
                    addr = resolve_symbol_or_address(sym);
                }
            }
            if (addr != 0) {
                unassemble_range(addr, count, 1);
            } else if (strcmp(line, "uf") != 0) {
                wd_push_event(EVT_WARN, "Invalid symbol or address.");
            }
        } else {
            wd_push_event(EVT_WARN, "No debug target running.");
        }
    } else if (strncmp(line, "b ", 2) == 0) {
        DWORD addr = strtoul(line + 2, NULL, 16);
        if (addr != 0) {
            char bmsg[128];
            wd_bp_add(addr);
            sprintf(bmsg, "Breakpoint added at 0x%08lX", addr);
            wd_push_event(EVT_INFO, bmsg);
            if (g_hBPManagerWnd && g_hBPList) {
                populate_bp_list(g_hBPList);
            }
        } else {
            wd_push_event(EVT_WARN, "Invalid address.");
        }
    } else if (strncmp(line, "d ", 2) == 0) {
        DWORD addr = strtoul(line + 2, NULL, 16);
        if (addr != 0) {
            char dmsg[128];
            wd_bp_remove(addr);
            sprintf(dmsg, "Breakpoint removed from 0x%08lX", addr);
            wd_push_event(EVT_INFO, dmsg);
            if (g_hBPManagerWnd && g_hBPList) {
                populate_bp_list(g_hBPList);
            }
        } else {
            wd_push_event(EVT_WARN, "Invalid address.");
        }
    } else if (strncmp(line, "!analyze", 8) == 0 && (line[8] == '\0' || isspace((unsigned char)line[8]) || line[8] == '-')) {
        if (wd_appState == APP_RUNNING || wd_hTargetProc != NULL) {
            int vb   = (strstr(line, "-v") || strstr(line, "--deep")) ? 1 : 0;
            int deep = strstr(line, "--deep") ? 1 : 0;
            EXCEPTION_RECORD *erPtr = g_lastExceptionValid ? &g_lastExceptionRecord : NULL;
            wd_analyze_crash(wd_hTargetProc, &g_dbgCtx, erPtr, vb, deep);
        } else {
            wd_push_event(EVT_WARN, "No debug target running.");
        }
    } else if (strncmp(line, "!srcpath", 8) == 0 || strncmp(line, "!sympath", 8) == 0 || strncmp(line, ".sympath", 8) == 0) {
        const char *path = line + 8;
        while (*path == ' ' || *path == '\t') path++;
        /* Strip trailing whitespace/newline */
        {
            char *p = (char *)path + strlen(path) - 1;
            while (p >= path && isspace((unsigned char)*p)) {
                *p = '\0';
                p--;
            }
        }
        if (*path == '\0') {
            char buf[512];
            _snprintf(buf, sizeof(buf), "Symbol/Source search path: %s", wd_get_src_path());
            wd_push_event(EVT_INFO, buf);
        } else {
            char buf[512];
            wd_set_src_path(path);
            _snprintf(buf, sizeof(buf), "Symbol/Source search path set to: %s", wd_get_src_path());
            wd_push_event(EVT_INFO, buf);
        }
    } else {
        wd_push_event(EVT_WARN, "Unknown GUI command. Supported: g, s, r, m, dd, du, da, uf, b, d, !analyze, !analyze -v, !analyze --deep, !srcpath, !sympath");
    }
}


static LRESULT CALLBACK DebugPanelProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE: {
        g_hCmdLabel = CreateWindowA("STATIC", "Command:",
            WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd, NULL, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hCmdLabel, WM_SETFONT, (WPARAM)g_hFontUI, 0);

        g_hCmdEdit = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
            WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
            0, 0, 0, 0, hwnd, (HMENU)ID_CMD_EDIT, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hCmdEdit, WM_SETFONT, (WPARAM)g_hFontMono, 0);

        g_fnOldCmdEditProc = (WNDPROC)SetWindowLongA(g_hCmdEdit, GWL_WNDPROC, (LONG)CmdEditSubclassProc);
        return 0;
    }
    case WM_SIZE: {
        int w = LOWORD(lp);
        if (g_hCmdEdit) {
            MoveWindow(g_hCmdLabel, 15, 191, 75, 20, TRUE);
            MoveWindow(g_hCmdEdit, 95, 188, w - 110, 22, TRUE);
        }
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC hdcCtl = (HDC)wp;
        static HBRUSH s_brPanel = NULL;
        SetTextColor(hdcCtl, g_col_phosphor);
        SetBkColor(hdcCtl, g_col_panel);
        if (s_brPanel) DeleteObject(s_brPanel);
        s_brPanel = CreateSolidBrush(g_col_panel);
        return (LRESULT)s_brPanel;
    }
    case WM_CTLCOLOREDIT: {
        HDC hdcCtl = (HDC)wp;
        static HBRUSH s_brEdit = NULL;
        SetTextColor(hdcCtl, g_col_bright);
        SetBkColor(hdcCtl, RGB(5, 15, 5));
        if (s_brEdit) DeleteObject(s_brEdit);
        s_brEdit = CreateSolidBrush(RGB(5, 15, 5));
        return (LRESULT)s_brEdit;
    }
    case WM_ERASEBKGND:
        return 1;  /* We paint the entire client area in WM_PAINT */
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdcScreen, hdc;
        RECT rc;
        HBRUSH bg;
        HPEN pen;
        HBITMAP hbmMem, hbmOld;
        int div1, div2;

        hdcScreen = BeginPaint(hwnd, &ps);
        GetClientRect(hwnd, &rc);

        /* ── Double buffer: create off-screen DC ── */
        hdc = CreateCompatibleDC(hdcScreen);
        hbmMem = CreateCompatibleBitmap(hdcScreen, rc.right, rc.bottom);
        hbmOld = (HBITMAP)SelectObject(hdc, hbmMem);

        bg = CreateSolidBrush(g_col_panel);
        FillRect(hdc, &rc, bg);
        DeleteObject(bg);

        /* Calculate dynamic column positions (percentages) */
        div1 = (int)(rc.right * 0.15);
        div2 = (int)(rc.right * 0.72);

        pen = CreatePen(PS_SOLID, 1, g_col_border);
        SelectObject(hdc, pen);
        MoveToEx(hdc, div1, rc.top, NULL);
        LineTo(hdc, div1, 180);
        MoveToEx(hdc, div2, rc.top, NULL);
        LineTo(hdc, div2, 180);
        MoveToEx(hdc, rc.left, 180, NULL);
        LineTo(hdc, rc.right, 180);
        DeleteObject(pen);

        SetBkMode(hdc, TRANSPARENT);
        SelectObject(hdc, g_hFontMono);

        /* --- Column 1: Registers --- */
        if (g_netRole == NET_ROLE_CONTROLLER && g_netConnected) {
            if (g_netHasContext) {
                char buf[128];
                int y = 10;
                SetTextColor(hdc, g_col_bright);
                sprintf(buf, "EAX: %08lX", g_netDebugState.eax); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
                sprintf(buf, "EBX: %08lX", g_netDebugState.ebx); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
                sprintf(buf, "ECX: %08lX", g_netDebugState.ecx); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
                sprintf(buf, "EDX: %08lX", g_netDebugState.edx); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
                sprintf(buf, "ESI: %08lX", g_netDebugState.esi); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
                sprintf(buf, "EDI: %08lX", g_netDebugState.edi); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
                sprintf(buf, "ESP: %08lX", g_netDebugState.esp); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
                sprintf(buf, "EBP: %08lX", g_netDebugState.ebp); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
                sprintf(buf, "EIP: %08lX", g_netDebugState.eip); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
                sprintf(buf, "EFL: %08lX", g_netDebugState.eflags); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
            } else {
                SetTextColor(hdc, g_col_dim);
                TextOutA(hdc, 15, 10, "No remote target.", 17);
            }
        } else if (wd_appState == APP_RUNNING && g_dbgHasContext) {
            char buf[128];
            int y = 10;

            SetTextColor(hdc, g_col_bright);
            sprintf(buf, "EAX: %08lX", g_dbgCtx.Eax); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
            sprintf(buf, "EBX: %08lX", g_dbgCtx.Ebx); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
            sprintf(buf, "ECX: %08lX", g_dbgCtx.Ecx); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
            sprintf(buf, "EDX: %08lX", g_dbgCtx.Edx); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
            sprintf(buf, "ESI: %08lX", g_dbgCtx.Esi); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
            sprintf(buf, "EDI: %08lX", g_dbgCtx.Edi); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
            sprintf(buf, "ESP: %08lX", g_dbgCtx.Esp); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
            sprintf(buf, "EBP: %08lX", g_dbgCtx.Ebp); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
            sprintf(buf, "EIP: %08lX", g_dbgCtx.Eip); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
            sprintf(buf, "EFL: %08lX", g_dbgCtx.EFlags); TextOutA(hdc, 15, y, buf, strlen(buf)); y += 16;
        } else {
            SetTextColor(hdc, g_col_dim);
            if (wd_appState == APP_RUNNING) {
                TextOutA(hdc, 15, 10, "Target running...", 17);
            } else {
                TextOutA(hdc, 15, 10, "No active debug target.", 24);
            }
        }

        /* --- Column 2: Disassembly --- */
        if (g_netRole == NET_ROLE_CONTROLLER && g_netConnected) {
            if (g_netHasContext && g_netDebugState.disasmCount > 0) {
                DWORD d;
                int y = 10;
                for (d = 0; d < g_netDebugState.disasmCount; d++) {
                    if (g_netDebugState.disasmAddr[d] == g_netDebugState.eip) {
                        SetTextColor(hdc, g_col_bright);
                    } else {
                        SetTextColor(hdc, g_col_phosphor);
                    }
                    TextOutA(hdc, div1 + 15, y, g_netDebugState.disasmLines[d], strlen(g_netDebugState.disasmLines[d]));
                    y += 18;
                }
            } else {
                SetTextColor(hdc, g_col_dim);
                TextOutA(hdc, div1 + 15, 10, "Disassembly view unavailable.", 29);
            }
        } else if (wd_appState == APP_RUNNING && g_dbgHasContext) {
            BYTE codeBuf[128];
            SIZE_T nr;
            DWORD_PTR startAddr;
            startAddr = g_dbgCtx.Eip;
            if (ReadProcessMemory(wd_hTargetProc, (LPCVOID)startAddr, codeBuf, sizeof(codeBuf), &nr)) {
                DWORD_PTR currAddr;
                BYTE codeTemp[64];
                char disMsg[256];
                int i, y = 10;

                currAddr = g_dbgCtx.Eip;
                for (i = 0; i < 12; i++) {
                    int len;
                    if (!ReadProcessMemory(wd_hTargetProc, (LPCVOID)currAddr, codeTemp, 16, &nr) || nr == 0) {
                        break;
                    }

                    len = wd_disassemble(codeTemp, currAddr, disMsg, sizeof(disMsg));

                    {
                        char line[512];
                        char hex[64];
                        int h;
                        hex[0] = '\0';
                        for (h = 0; h < len && h < 6; h++) {
                            char htemp[8];
                            sprintf(htemp, "%02X ", codeTemp[h]);
                            strcat(hex, htemp);
                        }

                        {
                            int is_bp = 0;
                            int idx_bp;
                            for (idx_bp = 0; idx_bp < g_bpCount; idx_bp++) {
                                if (g_breakpoints[idx_bp].addr == currAddr && g_breakpoints[idx_bp].active) {
                                    is_bp = 1;
                                    break;
                                }
                            }

                            if (currAddr == g_dbgCtx.Eip) {
                                if (is_bp) {
                                    SetTextColor(hdc, RGB(255, 100, 100));
                                    _snprintf(line, sizeof(line), "*>  %08lX  %-18s  %s", (DWORD)currAddr, hex, disMsg);
                                } else {
                                    SetTextColor(hdc, g_col_bright);
                                    _snprintf(line, sizeof(line), "=>  %08lX  %-18s  %s", (DWORD)currAddr, hex, disMsg);
                                }
                            } else {
                                if (is_bp) {
                                    SetTextColor(hdc, RGB(220, 50, 50));
                                    _snprintf(line, sizeof(line), " *  %08lX  %-18s  %s", (DWORD)currAddr, hex, disMsg);
                                } else {
                                    SetTextColor(hdc, g_col_phosphor);
                                    _snprintf(line, sizeof(line), "    %08lX  %-18s  %s", (DWORD)currAddr, hex, disMsg);
                                }
                            }
                        }

                        TextOutA(hdc, div1 + 15, y, line, strlen(line));
                        y += 18;
                    }

                    currAddr += len;
                }
            } else {
                SetTextColor(hdc, g_col_red);
                TextOutA(hdc, div1 + 15, 10, "Cannot read process memory at EIP.", 34);
            }
        } else {
            SetTextColor(hdc, g_col_dim);
            TextOutA(hdc, div1 + 15, 10, "Disassembly view unavailable.", 29);
        }

        /* --- Column 3: Stack --- */
        if (g_netRole == NET_ROLE_CONTROLLER && g_netConnected) {
            if (g_netHasContext && g_netDebugState.hasStack) {
                int i, sy = 10;
                SetTextColor(hdc, g_col_bright);
                TextOutA(hdc, div2 + 15, sy, "STACK DUMP (ESP):", 17);
                sy += 20;
                SetTextColor(hdc, g_col_phosphor);
                for (i = 0; i < 10; i++) {
                    char sbuf[128];
                    sprintf(sbuf, "ESP+%02X: %08lX", i * 4, g_netDebugState.stackVal[i]);
                    TextOutA(hdc, div2 + 15, sy, sbuf, strlen(sbuf));
                    sy += 18;
                }
            } else {
                SetTextColor(hdc, g_col_dim);
                TextOutA(hdc, div2 + 15, 10, "Stack view unavailable.", 23);
            }
        } else if (wd_appState == APP_RUNNING && g_dbgHasContext) {
            DWORD stackVal[10];
            SIZE_T nr;
            DWORD espVal = g_dbgCtx.Esp;
            if (ReadProcessMemory(wd_hTargetProc, (LPCVOID)espVal, stackVal, sizeof(stackVal), &nr)) {
                int i, sy = 10;
                SetTextColor(hdc, g_col_bright);
                TextOutA(hdc, div2 + 15, sy, "STACK DUMP (ESP):", 17);
                sy += 20;
                SetTextColor(hdc, g_col_phosphor);
                for (i = 0; i < 10; i++) {
                    char sbuf[128];
                    sprintf(sbuf, "ESP+%02X [%08lX]: %08lX", i * 4, espVal + i * 4, stackVal[i]);
                    TextOutA(hdc, div2 + 15, sy, sbuf, strlen(sbuf));
                    sy += 18;
                }
            } else {
                SetTextColor(hdc, g_col_red);
                TextOutA(hdc, div2 + 15, 10, "Cannot read stack.", 18);
            }
        } else {
            SetTextColor(hdc, g_col_dim);
            TextOutA(hdc, div2 + 15, 10, "Stack view unavailable.", 23);
        }

        /* ── Blit off-screen buffer to screen in one shot ── */
        BitBlt(hdcScreen, 0, 0, rc.right, rc.bottom, hdc, 0, 0, SRCCOPY);

        SelectObject(hdc, hbmOld);
        DeleteObject(hbmMem);
        DeleteDC(hdc);

        EndPaint(hwnd, &ps);
        return 0;
    }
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
    case WM_LBUTTONDOWN: {
        RECT rc;
        int rh = g_charH + 1;
        int y = (int)(short)HIWORD(lp);
        int vis, startIdx, idx;
        GetClientRect(hwnd, &rc);
        vis = (rc.bottom - rc.top) / rh;
        startIdx = g_visCount - vis - g_scrollOff;
        if (startIdx < 0) startIdx = 0;
        idx = startIdx + y / rh;
        if (idx >= g_visCount) idx = g_visCount - 1;
        g_selStartLine = idx;
        g_selEndLine = idx;
        g_selDragging = 1;
        SetCapture(hwnd);
        InvalidateRect(hwnd, NULL, FALSE);
        return 0;
    }
    case WM_MOUSEMOVE: {
        if (g_selDragging) {
            RECT rc;
            int rh = g_charH + 1;
            int y = (int)(short)HIWORD(lp);
            int vis, startIdx, idx;
            GetClientRect(hwnd, &rc);
            vis = (rc.bottom - rc.top) / rh;
            startIdx = g_visCount - vis - g_scrollOff;
            if (startIdx < 0) startIdx = 0;
            idx = startIdx + y / rh;
            if (idx < 0) idx = 0;
            if (idx >= g_visCount) idx = g_visCount - 1;
            g_selEndLine = idx;
            InvalidateRect(hwnd, NULL, FALSE);
        }
        return 0;
    }
    case WM_LBUTTONUP: {
        if (g_selDragging) {
            g_selDragging = 0;
            ReleaseCapture();
        }
        return 0;
    }
    case WM_RBUTTONUP: {
        HMENU hMenu = CreatePopupMenu();
        POINT pt;
        pt.x = LOWORD(lp); pt.y = HIWORD(lp);
        ClientToScreen(hwnd, &pt);
        AppendMenuA(hMenu, MF_STRING, 1, "Copy Selection  (Ctrl+C)");
        AppendMenuA(hMenu, MF_STRING, 2, "Select All");
        if (g_selStartLine < 0) EnableMenuItem(hMenu, 1, MF_GRAYED);
        {
            int cmd = TrackPopupMenu(hMenu, TPM_RETURNCMD | TPM_NONOTIFY, pt.x, pt.y, 0, hwnd, NULL);
            if (cmd == 1) {
                copy_selected_log();
            } else if (cmd == 2) {
                g_selStartLine = 0;
                g_selEndLine = g_visCount - 1;
                InvalidateRect(hwnd, NULL, FALSE);
            }
        }
        DestroyMenu(hMenu);
        return 0;
    }
    case WM_KEYDOWN:
        if (wp == 'C' && (GetKeyState(VK_CONTROL) & 0x8000)) {
            copy_selected_log();
            return 0;
        }
        if (wp == 'A' && (GetKeyState(VK_CONTROL) & 0x8000)) {
            g_selStartLine = 0;
            g_selEndLine = g_visCount - 1;
            InvalidateRect(hwnd, NULL, FALSE);
            return 0;
        }
        break;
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
   SETTINGS AND THEMES
   ═══════════════════════════════════════════════════════════════════════ */
#define IDC_COMBO_THEME    1001
#define IDC_BTN_CHOOSE_BG  1002
#define IDC_BTN_CHOOSE_TXT 1003
#define IDC_BTN_CHOOSE_BDR 1004
#define IDC_CHK_SCANLINES  1005
#define IDC_BTN_OK         1006
#define IDC_BTN_CANCEL     1007
#define IDC_CHK_VERBOSE    1008
#define IDC_CHK_EVTLOG     1009
#define IDC_CHK_FIRSTCHANCE 1010
#define IDC_CHK_DEEPSNAP   1011
#define IDC_RAD_PAUSE_ON_ATTACH  1012
#define IDC_RAD_AUTOGO_ON_ATTACH 1013

static HWND g_hSettingsWnd = NULL;
static HWND g_hComboTheme = NULL;
static HWND g_hBtnChooseBg = NULL;
static HWND g_hBtnChooseTxt = NULL;
static HWND g_hBtnChooseBdr = NULL;
static HWND g_hChkScanlines = NULL;
static HWND g_hRadPauseOnAttach = NULL;
static HWND g_hRadAutoGoOnAttach = NULL;

static COLORREF b_col_bg;
static COLORREF b_col_panel;
static COLORREF b_col_border;
static COLORREF b_col_phosphor;
static COLORREF b_col_bright;
static COLORREF b_col_dim;
static COLORREF b_col_amber;
static COLORREF b_col_red;
static COLORREF b_col_cyan;
static COLORREF b_col_header_bg;
static COLORREF b_col_scanline;
static COLORREF b_col_btn_face;
static COLORREF b_col_btn_hover;
static COLORREF b_col_btn_down;
static COLORREF b_col_btn_border;
static COLORREF b_col_sel_bg;
static int      b_drawScanlines;

static void apply_theme_preset(int index)
{
    if (index == 0) { /* Classic Green */
        g_col_bg         = RGB(10,  14,  10);
        g_col_panel      = RGB(18,  24,  18);
        g_col_border     = RGB(40,  80,  40);
        g_col_phosphor   = RGB(80, 210,  80);
        g_col_bright     = RGB(140, 255, 140);
        g_col_dim        = RGB(40,  100,  40);
        g_col_amber      = RGB(255, 180,   0);
        g_col_red        = RGB(255,  60,  60);
        g_col_cyan       = RGB( 60, 200, 220);
        g_col_header_bg  = RGB(20,  40,  20);
        g_col_scanline   = RGB( 0,    8,   0);
        g_col_btn_face   = RGB(28,  52,  28);
        g_col_btn_hover  = RGB(40,  80,  40);
        g_col_btn_down   = RGB(15,  35,  15);
        g_col_btn_border = RGB(60, 140,  60);
        g_col_sel_bg     = RGB(20,  60,  20);
    } else if (index == 1) { /* Amber CRT */
        g_col_bg         = RGB(16,  12,   5);
        g_col_panel      = RGB(24,  18,   8);
        g_col_border     = RGB(100, 60,  10);
        g_col_phosphor   = RGB(240, 140,  0);
        g_col_bright     = RGB(255, 200, 80);
        g_col_dim        = RGB(120, 70,   0);
        g_col_amber      = RGB(255, 120,  0);
        g_col_red        = RGB(255,  60,  60);
        g_col_cyan       = RGB( 60, 200, 220);
        g_col_header_bg  = RGB(40,  25,   5);
        g_col_scanline   = RGB( 8,   4,   0);
        g_col_btn_face   = RGB(50,  30,   8);
        g_col_btn_hover  = RGB(80,  50,  15);
        g_col_btn_down   = RGB(30,  15,   5);
        g_col_btn_border = RGB(150, 90,  20);
        g_col_sel_bg     = RGB(70,  40,  10);
    } else if (index == 2) { /* Cyber Blue */
        g_col_bg         = RGB( 5,  10,  16);
        g_col_panel      = RGB( 8,  16,  24);
        g_col_border     = RGB(20,  60, 100);
        g_col_phosphor   = RGB( 0, 170, 255);
        g_col_bright     = RGB(100, 220, 255);
        g_col_dim        = RGB( 0,  90, 150);
        g_col_amber      = RGB(255, 180,   0);
        g_col_red        = RGB(255,  60,  60);
        g_col_cyan       = RGB( 60, 200, 220);
        g_col_header_bg  = RGB( 5,  25,  45);
        g_col_scanline   = RGB( 0,   4,   8);
        g_col_btn_face   = RGB(10,  35,  60);
        g_col_btn_hover  = RGB(20,  60, 100);
        g_col_btn_down   = RGB( 5,  20,  40);
        g_col_btn_border = RGB(30, 110, 200);
        g_col_sel_bg     = RGB(10,  50,  90);
    } else if (index == 3) { /* Dark Gray */
        g_col_bg         = RGB(15,  15,  15);
        g_col_panel      = RGB(22,  22,  22);
        g_col_border     = RGB(60,  60,  60);
        g_col_phosphor   = RGB(200, 200, 200);
        g_col_bright     = RGB(255, 255, 255);
        g_col_dim        = RGB(110, 110, 110);
        g_col_amber      = RGB(220, 180,  80);
        g_col_red        = RGB(230,  80,  80);
        g_col_cyan       = RGB(120, 200, 220);
        g_col_header_bg  = RGB(35,  35,  35);
        g_col_scanline   = RGB( 8,   8,   8);
        g_col_btn_face   = RGB(40,  40,  40);
        g_col_btn_hover  = RGB(60,  60,  60);
        g_col_btn_down   = RGB(25,  25,  25);
        g_col_btn_border = RGB(100, 100, 100);
        g_col_sel_bg     = RGB(55,  55,  55);
    }
}

static void apply_custom_colors(void)
{
    int br = GetRValue(g_col_bg);
    int bg_val = GetGValue(g_col_bg);
    int bb = GetBValue(g_col_bg);
    int r, g, b;

    r = GetRValue(g_col_phosphor) + 40;
    g = GetGValue(g_col_phosphor) + 40;
    b = GetBValue(g_col_phosphor) + 40;
    g_col_bright = RGB(r > 255 ? 255 : r, g > 255 ? 255 : g, b > 255 ? 255 : b);

    g_col_dim = RGB(GetRValue(g_col_phosphor)/2, GetGValue(g_col_phosphor)/2, GetBValue(g_col_phosphor)/2);
    
    g_col_panel = RGB(br + 8 > 255 ? 255 : br + 8, bg_val + 10 > 255 ? 255 : bg_val + 10, bb + 8 > 255 ? 255 : bb + 8);
    g_col_header_bg = RGB(br + 10 > 255 ? 255 : br + 10, bg_val + 16 > 255 ? 255 : bg_val + 16, bb + 10 > 255 ? 255 : bb + 10);
    g_col_scanline = RGB(br/2, bg_val/2, bb/2);

    g_col_btn_face = RGB(br + 18 > 255 ? 255 : br + 18, bg_val + 28 > 255 ? 255 : bg_val + 28, bb + 18 > 255 ? 255 : bb + 18);
    g_col_btn_hover = RGB(br + 30 > 255 ? 255 : br + 30, bg_val + 45 > 255 ? 255 : bg_val + 45, bb + 30 > 255 ? 255 : bb + 30);
    g_col_btn_down = RGB(br + 5 > 255 ? 255 : br + 5, bg_val + 10 > 255 ? 255 : bg_val + 10, bb + 5 > 255 ? 255 : bb + 5);
    g_col_btn_border = g_col_border;

    g_col_sel_bg = RGB(GetRValue(g_col_phosphor)/4, GetGValue(g_col_phosphor)/4, GetBValue(g_col_phosphor)/4);
}

static LRESULT CALLBACK SettingsWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE: {
        HWND lblTheme;
        HWND grpOptions;
        
        lblTheme = CreateWindowA("STATIC", "Theme Preset:", WS_CHILD | WS_VISIBLE,
            15, 15, 100, 20, hwnd, NULL, GetModuleHandleA(NULL), NULL);
        SendMessageA(lblTheme, WM_SETFONT, (WPARAM)g_hFontUI, 0);

        g_hComboTheme = CreateWindowA("COMBOBOX", "", 
            WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST,
            120, 12, 180, 150, hwnd, (HMENU)IDC_COMBO_THEME, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hComboTheme, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        SendMessageA(g_hComboTheme, CB_ADDSTRING, 0, (LPARAM)"Classic Green (CRT)");
        SendMessageA(g_hComboTheme, CB_ADDSTRING, 0, (LPARAM)"Amber CRT");
        SendMessageA(g_hComboTheme, CB_ADDSTRING, 0, (LPARAM)"Cyber Blue");
        SendMessageA(g_hComboTheme, CB_ADDSTRING, 0, (LPARAM)"Dark Gray (Mono)");
        SendMessageA(g_hComboTheme, CB_ADDSTRING, 0, (LPARAM)"Custom...");
        
        {
            int presetSel = 4;
            if (g_col_bg == RGB(10, 14, 10) && g_col_phosphor == RGB(80, 210, 80)) presetSel = 0;
            else if (g_col_bg == RGB(16, 12, 5) && g_col_phosphor == RGB(240, 140, 0)) presetSel = 1;
            else if (g_col_bg == RGB(5, 10, 16) && g_col_phosphor == RGB(0, 170, 255)) presetSel = 2;
            else if (g_col_bg == RGB(15, 15, 15) && g_col_phosphor == RGB(200, 200, 200)) presetSel = 3;
            
            SendMessageA(g_hComboTheme, CB_SETCURSEL, presetSel, 0);
        }

        g_hBtnChooseBg = CreateWindowA("BUTTON", "Choose Background Color...", 
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            15, 45, 285, 25, hwnd, (HMENU)IDC_BTN_CHOOSE_BG, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hBtnChooseBg, WM_SETFONT, (WPARAM)g_hFontUI, 0);

        g_hBtnChooseTxt = CreateWindowA("BUTTON", "Choose Text Color...", 
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            15, 75, 285, 25, hwnd, (HMENU)IDC_BTN_CHOOSE_TXT, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hBtnChooseTxt, WM_SETFONT, (WPARAM)g_hFontUI, 0);

        g_hBtnChooseBdr = CreateWindowA("BUTTON", "Choose Border Color...", 
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            15, 105, 285, 25, hwnd, (HMENU)IDC_BTN_CHOOSE_BDR, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hBtnChooseBdr, WM_SETFONT, (WPARAM)g_hFontUI, 0);

        {
            int sel = (int)SendMessageA(g_hComboTheme, CB_GETCURSEL, 0, 0);
            BOOL isCustom = (sel == 4);
            EnableWindow(g_hBtnChooseBg, isCustom);
            EnableWindow(g_hBtnChooseTxt, isCustom);
            EnableWindow(g_hBtnChooseBdr, isCustom);
        }

        grpOptions = CreateWindowA("BUTTON", "General Options", 
            WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
            15, 140, 290, 135, hwnd, NULL, GetModuleHandleA(NULL), NULL);
        SendMessageA(grpOptions, WM_SETFONT, (WPARAM)g_hFontUI, 0);

        g_hChkScanlines = CreateWindowA("BUTTON", "Draw CRT Scanlines", 
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
            30, 160, 200, 18, hwnd, (HMENU)IDC_CHK_SCANLINES, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hChkScanlines, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        SendMessageA(g_hChkScanlines, BM_SETCHECK, g_drawScanlines ? BST_CHECKED : BST_UNCHECKED, 0);

        g_hChkVerbose = CreateWindowA("BUTTON", "Verbose Output", 
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
            30, 182, 200, 18, hwnd, (HMENU)IDC_CHK_VERBOSE, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hChkVerbose, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        SendMessageA(g_hChkVerbose, BM_SETCHECK, wd_verbose ? BST_CHECKED : BST_UNCHECKED, 0);

        g_hChkEvtLog = CreateWindowA("BUTTON", "Enable Event Log Monitoring", 
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
            30, 204, 200, 18, hwnd, (HMENU)IDC_CHK_EVTLOG, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hChkEvtLog, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        SendMessageA(g_hChkEvtLog, BM_SETCHECK, wd_doEventLog ? BST_CHECKED : BST_UNCHECKED, 0);

        g_hChkFirstChance = CreateWindowA("BUTTON", "Log 1st Chance Exceptions", 
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
            30, 226, 200, 18, hwnd, (HMENU)IDC_CHK_FIRSTCHANCE, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hChkFirstChance, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        SendMessageA(g_hChkFirstChance, BM_SETCHECK, wd_logFirstChance ? BST_CHECKED : BST_UNCHECKED, 0);

        g_hChkDeepSnap = CreateWindowA("BUTTON", "Enable Deep Execution Snapshot", 
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
            30, 248, 250, 18, hwnd, (HMENU)IDC_CHK_DEEPSNAP, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hChkDeepSnap, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        SendMessageA(g_hChkDeepSnap, BM_SETCHECK, wd_snap_is_enabled() ? BST_CHECKED : BST_UNCHECKED, 0);

        {
            HWND grpAttach = CreateWindowA("BUTTON", "Attach Behavior", 
                WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                15, 285, 290, 68, hwnd, NULL, GetModuleHandleA(NULL), NULL);
            SendMessageA(grpAttach, WM_SETFONT, (WPARAM)g_hFontUI, 0);

            g_hRadPauseOnAttach = CreateWindowA("BUTTON", "Pause on Attach (Break at Entry)", 
                WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON | WS_GROUP,
                30, 305, 260, 18, hwnd, (HMENU)IDC_RAD_PAUSE_ON_ATTACH, GetModuleHandleA(NULL), NULL);
            SendMessageA(g_hRadPauseOnAttach, WM_SETFONT, (WPARAM)g_hFontUI, 0);
            SendMessageA(g_hRadPauseOnAttach, BM_SETCHECK, wd_breakOnAttach ? BST_CHECKED : BST_UNCHECKED, 0);

            g_hRadAutoGoOnAttach = CreateWindowA("BUTTON", "Auto-Continue on Attach (Auto-Go)", 
                WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON,
                30, 327, 260, 18, hwnd, (HMENU)IDC_RAD_AUTOGO_ON_ATTACH, GetModuleHandleA(NULL), NULL);
            SendMessageA(g_hRadAutoGoOnAttach, WM_SETFONT, (WPARAM)g_hFontUI, 0);
            SendMessageA(g_hRadAutoGoOnAttach, BM_SETCHECK, wd_breakOnAttach ? BST_UNCHECKED : BST_CHECKED, 0);
        }

        {
            HWND btnOk = CreateWindowA("BUTTON", "OK", 
                WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                100, 365, 95, 28, hwnd, (HMENU)IDC_BTN_OK, GetModuleHandleA(NULL), NULL);
            HWND btnCancel = CreateWindowA("BUTTON", "Cancel", 
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                210, 365, 95, 28, hwnd, (HMENU)IDC_BTN_CANCEL, GetModuleHandleA(NULL), NULL);
            SendMessageA(btnOk, WM_SETFONT, (WPARAM)g_hFontUI, 0);
            SendMessageA(btnCancel, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        }
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(wp);
        int code = HIWORD(wp);
        if (id == IDC_COMBO_THEME && code == CBN_SELCHANGE) {
            int sel = (int)SendMessageA(g_hComboTheme, CB_GETCURSEL, 0, 0);
            BOOL isCustom = (sel == 4);
            EnableWindow(g_hBtnChooseBg, isCustom);
            EnableWindow(g_hBtnChooseTxt, isCustom);
            EnableWindow(g_hBtnChooseBdr, isCustom);
            if (!isCustom) {
                apply_theme_preset(sel);
            }
        }
        else if (id == IDC_BTN_CHOOSE_BG) {
            CHOOSECOLORA cc;
            static COLORREF cust[16];
            memset(&cc, 0, sizeof(cc));
            cc.lStructSize = sizeof(cc);
            cc.hwndOwner = hwnd;
            cc.lpCustColors = cust;
            cc.rgbResult = g_col_bg;
            cc.Flags = CC_FULLOPEN | CC_RGBINIT;
            if (ChooseColorA(&cc)) {
                g_col_bg = cc.rgbResult;
                apply_custom_colors();
            }
        }
        else if (id == IDC_BTN_CHOOSE_TXT) {
            CHOOSECOLORA cc;
            static COLORREF cust[16];
            memset(&cc, 0, sizeof(cc));
            cc.lStructSize = sizeof(cc);
            cc.hwndOwner = hwnd;
            cc.lpCustColors = cust;
            cc.rgbResult = g_col_phosphor;
            cc.Flags = CC_FULLOPEN | CC_RGBINIT;
            if (ChooseColorA(&cc)) {
                g_col_phosphor = cc.rgbResult;
                apply_custom_colors();
            }
        }
        else if (id == IDC_BTN_CHOOSE_BDR) {
            CHOOSECOLORA cc;
            static COLORREF cust[16];
            memset(&cc, 0, sizeof(cc));
            cc.lStructSize = sizeof(cc);
            cc.hwndOwner = hwnd;
            cc.lpCustColors = cust;
            cc.rgbResult = g_col_border;
            cc.Flags = CC_FULLOPEN | CC_RGBINIT;
            if (ChooseColorA(&cc)) {
                g_col_border = cc.rgbResult;
                apply_custom_colors();
            }
        }
        else if (id == IDC_BTN_OK) {
            wd_verbose = (SendMessageA(g_hChkVerbose, BM_GETCHECK, 0, 0) == BST_CHECKED);
            wd_doEventLog = (SendMessageA(g_hChkEvtLog, BM_GETCHECK, 0, 0) == BST_CHECKED);
            wd_logFirstChance = (SendMessageA(g_hChkFirstChance, BM_GETCHECK, 0, 0) == BST_CHECKED);
            wd_breakOnAttach = (SendMessageA(g_hRadPauseOnAttach, BM_GETCHECK, 0, 0) == BST_CHECKED);
            wd_snap_enable(SendMessageA(g_hChkDeepSnap, BM_GETCHECK, 0, 0) == BST_CHECKED);
            g_drawScanlines = (SendMessageA(g_hChkScanlines, BM_GETCHECK, 0, 0) == BST_CHECKED);

            EnableWindow(g_hWnd, TRUE);
            SetFocus(g_hWnd);
            DestroyWindow(hwnd);
            g_hSettingsWnd = NULL;
            InvalidateRect(g_hWnd, NULL, TRUE);
        }
        else if (id == IDC_BTN_CANCEL) {
            g_col_bg = b_col_bg;
            g_col_panel = b_col_panel;
            g_col_border = b_col_border;
            g_col_phosphor = b_col_phosphor;
            g_col_bright = b_col_bright;
            g_col_dim = b_col_dim;
            g_col_amber = b_col_amber;
            g_col_red = b_col_red;
            g_col_cyan = b_col_cyan;
            g_col_header_bg = b_col_header_bg;
            g_col_scanline = b_col_scanline;
            g_col_btn_face = b_col_btn_face;
            g_col_btn_hover = b_col_btn_hover;
            g_col_btn_down = b_col_btn_down;
            g_col_btn_border = b_col_btn_border;
            g_col_sel_bg = b_col_sel_bg;
            g_drawScanlines = b_drawScanlines;

            EnableWindow(g_hWnd, TRUE);
            SetFocus(g_hWnd);
            DestroyWindow(hwnd);
            g_hSettingsWnd = NULL;
            InvalidateRect(g_hWnd, NULL, TRUE);
        }
        return 0;
    }

    case WM_CLOSE: {
        g_col_bg = b_col_bg;
        g_col_panel = b_col_panel;
        g_col_border = b_col_border;
        g_col_phosphor = b_col_phosphor;
        g_col_bright = b_col_bright;
        g_col_dim = b_col_dim;
        g_col_amber = b_col_amber;
        g_col_red = b_col_red;
        g_col_cyan = b_col_cyan;
        g_col_header_bg = b_col_header_bg;
        g_col_scanline = b_col_scanline;
        g_col_btn_face = b_col_btn_face;
        g_col_btn_hover = b_col_btn_hover;
        g_col_btn_down = b_col_btn_down;
        g_col_btn_border = b_col_btn_border;
        g_col_sel_bg = b_col_sel_bg;
        g_drawScanlines = b_drawScanlines;

        EnableWindow(g_hWnd, TRUE);
        SetFocus(g_hWnd);
        DestroyWindow(hwnd);
        g_hSettingsWnd = NULL;
        InvalidateRect(g_hWnd, NULL, TRUE);
        return 0;
    }

    }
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
#define ID_BTN_SETTINGS 110   /* NEW Settings button ID */
#define ID_BTN_REMOTE   120   /* NEW Remote sync button ID */
#define ID_CHK_VERBOSE  106
#define ID_CHK_EVTLOG   107
#define ID_SCROLLBAR    108
#define ID_TIMER_FLASH  200
#define ID_TIMER_UPDATE 201
#define ID_SEARCH_EDIT  111
#define ID_BTN_GO       112
#define ID_BTN_STEP     113
#define ID_BTN_ADDBP    114
#define ID_CHK_FIRSTCHANCE 115
#define ID_BTN_PAUSE    116
#define ID_CHK_DEEPSNAP 118

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {

    case WM_CREATE: {
        WNDCLASSA    wc;
        HDC          hdc;
        TEXTMETRICA  tm;

        g_hFontMono = CreateFontA(-13, 0, 0, 0, FW_NORMAL, 0, 0, 0,
                        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                        DEFAULT_QUALITY, FIXED_PITCH | FF_MODERN, "Lucida Console");
        g_hFontUI = CreateFontA(-12, 0, 0, 0, FW_NORMAL, 0, 0, 0,
                        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                        DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, "Tahoma");
        g_hFontTitle = CreateFontA(-16, 0, 0, 0, FW_BOLD, 0, 0, 0,
                        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                        DEFAULT_QUALITY, FIXED_PITCH | FF_MODERN, "Lucida Console");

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
        wc.lpfnWndProc = DebugPanelProc; wc.lpszClassName = "WD_DebugPanel";
        RegisterClassA(&wc);

        g_hSearchLabel = CreateWindowA("STATIC", "Filter processes:",
            WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd, NULL, wc.hInstance, NULL);
        SendMessageA(g_hSearchLabel, WM_SETFONT, (WPARAM)g_hFontUI, 0);

        g_hSearchEdit = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
            WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 0, 0, 0, 0, hwnd, (HMENU)ID_SEARCH_EDIT, wc.hInstance, NULL);
        SendMessageA(g_hSearchEdit, WM_SETFONT, (WPARAM)g_hFontUI, 0);

        g_hProcList = CreateWindowExA(WS_EX_STATICEDGE, "WD_ProcList", "",
            WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd, (HMENU)1, wc.hInstance, NULL);
        g_hLogArea = CreateWindowExA(WS_EX_STATICEDGE, "WD_Log", "",
            WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd, (HMENU)2, wc.hInstance, NULL);
        g_hStatus = CreateWindowExA(0, "WD_Status", "",
            WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd, (HMENU)3, wc.hInstance, NULL);
        g_hDebugPanel = CreateWindowExA(WS_EX_STATICEDGE, "WD_DebugPanel", "",
            WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, hwnd, (HMENU)4, wc.hInstance, NULL);
        g_hScrollbar = CreateWindowExA(0, "SCROLLBAR", "",
            WS_CHILD | WS_VISIBLE | SBS_VERT, 0, 0, 0, 0, hwnd,
            (HMENU)ID_SCROLLBAR, wc.hInstance, NULL);

        g_hBtnLaunch = CreateWindowA("BUTTON", "Launch",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_LAUNCH, wc.hInstance, NULL);
        g_hBtnAttach = CreateWindowA("BUTTON", "Attach",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_ATTACH, wc.hInstance, NULL);
        g_hBtnDetach = CreateWindowA("BUTTON", "Detach",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_DETACH, wc.hInstance, NULL);
        g_hBtnCheck = CreateWindowA("BUTTON", "Check File",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_CHECK, wc.hInstance, NULL);
        g_hBtnClear = CreateWindowA("BUTTON", "Clear",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_CLEAR, wc.hInstance, NULL);
        g_hBtnSave = CreateWindowA("BUTTON", "Save",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_SAVE, wc.hInstance, NULL);
        g_hBtnRefresh = CreateWindowA("BUTTON", "Refresh",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_REFRESH, wc.hInstance, NULL);
        g_hBtnSettings = CreateWindowA("BUTTON", "Settings",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_SETTINGS, wc.hInstance, NULL);
        g_hBtnRemote = CreateWindowA("BUTTON", "Remote",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_REMOTE, wc.hInstance, NULL);
        g_hBtnGo = CreateWindowA("BUTTON", "Go",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_GO, wc.hInstance, NULL);
        g_hBtnStep = CreateWindowA("BUTTON", "Step",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_STEP, wc.hInstance, NULL);
        g_hBtnPause = CreateWindowA("BUTTON", "Pause",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_PAUSE, wc.hInstance, NULL);
        g_hBtnAddBP = CreateWindowA("BUTTON", "Breakpoints",
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 0, 0, hwnd,
            (HMENU)ID_BTN_ADDBP, wc.hInstance, NULL);

        /* Initialize Winsock */
        wd_net_init();

        /* Load saved settings */
        load_settings();

        g_btns[0] = g_hBtnLaunch;  g_btns[1] = g_hBtnAttach;
        g_btns[2] = g_hBtnDetach;  g_btns[3] = g_hBtnClear;
        g_btns[4] = g_hBtnSave;    g_btns[5] = g_hBtnRefresh;
        g_btns[6] = g_hBtnCheck;   g_btns[7] = g_hBtnSettings;
        g_btns[8] = g_hBtnRemote;  g_btns[9] = g_hBtnGo;
        g_btns[10] = g_hBtnStep;   g_btns[11] = g_hBtnPause;
        g_btns[12] = g_hBtnAddBP;

        { int bi; for (bi = 0; bi < BTN_COUNT; bi++)
            SendMessageA(g_btns[bi], WM_SETFONT, (WPARAM)g_hFontUI, 0); }

        wd_events_init();
        wd_events_set_notify_window(hwnd);
        wd_debug_set_notify_window(hwnd);

        SetTimer(hwnd, ID_TIMER_UPDATE, 80, NULL);
        refresh_proc_list();
        update_button_states();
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
            RECT   gap;
            HBRUSH gbr;
            gap = rc;
            gap.top = TOOLBAR_H;
            gap.bottom = TOOLBAR_H + PANEL_PAD;
            gbr = CreateSolidBrush(g_col_bg);
            FillRect(hdc, &gap, gbr);
            DeleteObject(gbr);
        }

        EndPaint(hwnd, &ps);
        return 0;
    }

    case WM_ERASEBKGND: {
        HDC    hdc = (HDC)wp;
        RECT   rc;
        HBRUSH br = CreateSolidBrush(g_col_bg);
        GetClientRect(hwnd, &rc);
        FillRect(hdc, &rc, br);
        DeleteObject(br);
        return 1;
    }

    case WM_CTLCOLORBTN: {
        HDC hdc = (HDC)wp;
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, g_col_bright);
        return (LRESULT)CreateSolidBrush(g_col_header_bg);
    }

    case WM_CTLCOLORSTATIC: {
        HDC hdc = (HDC)wp;
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, g_col_phosphor);
        return (LRESULT)CreateSolidBrush(g_col_bg);
    }

    case WM_CTLCOLOREDIT: {
        HDC hdc = (HDC)wp;
        SetTextColor(hdc, g_col_bright);
        SetBkColor(hdc, g_col_panel);
        return (LRESULT)CreateSolidBrush(g_col_panel);
    }

    case WM_DRAWITEM: {
        DRAWITEMSTRUCT *di = (DRAWITEMSTRUCT *)lp;
        int             idx, pressed, hover, enabled;
        const char     *labels[BTN_COUNT] = {
            "Launch", "Attach", "Detach",
            "Clear", "Save", "Refresh", "Check File", "Settings",
            "Remote", "Go", "Step", "Pause", "BPs"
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
        case ID_SEARCH_EDIT:
            if (HIWORD(wp) == EN_CHANGE) {
                apply_proc_filter();
            }
            break;
        case ID_BTN_LAUNCH:
            if (g_netRole == NET_ROLE_CONTROLLER && g_netConnected) {
                open_remote_launch_dialog();
            } else if (wd_appState == APP_IDLE || wd_appState == APP_STOPPED) {
                wd_exCount = 0; wd_dllCount = 0; wd_dbgStrCount = 0;
                g_visCount = 0; g_scrollOff = 0;
                wd_mod_reset();
                wd_appState = APP_IDLE;
                open_launch_dialog();
            }
            break;
        case ID_BTN_ATTACH:
            if (g_netRole == NET_ROLE_CONTROLLER && g_netConnected) {
                if (g_procSel >= 0 && g_procSel < g_procCount) {
                    DWORD pid = g_procs[g_procSel].pid;
                    char  msg[128];
                    g_visCount = 0; g_scrollOff = 0;
                    wd_push_sep();
                    _snprintf(msg, sizeof(msg), "Attaching Remotely to PID %lu  (%s)...",
                              pid, g_procs[g_procSel].name);
                    wd_push_event(EVT_INFO, msg);
                    wd_push_sep();
                    wd_net_send_cmd(PKT_CMD_ATTACH, &pid, sizeof(pid));
                } else {
                    wd_push_event(EVT_WARN, "Select a process from the list first.");
                }
            } else if (wd_appState != APP_RUNNING) {
                if (g_procSel >= 0 && g_procSel < g_procCount) {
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
                    update_button_states();
                } else {
                    wd_push_event(EVT_WARN, "Select a process from the list first.");
                }
            }
            break;
        case ID_BTN_DETACH:
            if (g_netRole == NET_ROLE_CONTROLLER && g_netConnected) {
                wd_net_send_cmd(PKT_CMD_DETACH, NULL, 0);
                wd_push_event(EVT_INFO, "Requested remote Detach.");
            } else {
                wd_stop_monitoring();
                wd_push_sep();
                wd_push_event(EVT_INFO, "Detached by user.");
                wd_appState = APP_STOPPED;
                InvalidateRect(hwnd, NULL, FALSE);
                update_button_states();
            }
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
            InvalidateRect(g_hDebugPanel, NULL, FALSE);
            break;
        case ID_BTN_SAVE:
            save_log();
            break;
        case ID_BTN_REFRESH:
            if (g_netRole == NET_ROLE_CONTROLLER && g_netConnected) {
                wd_net_send_cmd(PKT_CMD_REQ_PROCS, NULL, 0);
            } else {
                refresh_proc_list();
            }
            break;
        case ID_BTN_REMOTE:
            open_remote_dialog();
            break;
        case ID_BTN_SETTINGS: {
            if (!g_hSettingsWnd) {
                WNDCLASSA wc;
                RECT mainRect;
                int x, y, w = 330, h = 445;

                b_col_bg = g_col_bg;
                b_col_panel = g_col_panel;
                b_col_border = g_col_border;
                b_col_phosphor = g_col_phosphor;
                b_col_bright = g_col_bright;
                b_col_dim = g_col_dim;
                b_col_amber = g_col_amber;
                b_col_red = g_col_red;
                b_col_cyan = g_col_cyan;
                b_col_header_bg = g_col_header_bg;
                b_col_scanline = g_col_scanline;
                b_col_btn_face = g_col_btn_face;
                b_col_btn_hover = g_col_btn_hover;
                b_col_btn_down = g_col_btn_down;
                b_col_btn_border = g_col_btn_border;
                b_col_sel_bg = g_col_sel_bg;
                b_drawScanlines = g_drawScanlines;

                memset(&wc, 0, sizeof(wc));
                wc.lpfnWndProc = SettingsWndProc;
                wc.hInstance = GetModuleHandleA(NULL);
                wc.hCursor = LoadCursorA(NULL, IDC_ARROW);
                wc.hbrBackground = (HBRUSH)(COLOR_3DFACE + 1);
                wc.lpszClassName = "WD_Settings";
                RegisterClassA(&wc);

                GetWindowRect(hwnd, &mainRect);
                x = mainRect.left + (mainRect.right - mainRect.left - w) / 2;
                y = mainRect.top + (mainRect.bottom - mainRect.top - h) / 2;

                g_hSettingsWnd = CreateWindowExA(WS_EX_DLGMODALFRAME, "WD_Settings", "Theme & Settings",
                    WS_POPUPWINDOW | WS_CAPTION | WS_VISIBLE,
                    x, y, w, h, hwnd, NULL, GetModuleHandleA(NULL), NULL);

                EnableWindow(hwnd, FALSE);
            }
            break;
        }
        case ID_BTN_GO:
            if (g_netRole == NET_ROLE_CONTROLLER && g_netConnected) {
                wd_net_send_cmd(PKT_CMD_GO, NULL, 0);
                wd_push_event(EVT_INFO, "Requested remote Go.");
            } else if (wd_appState == APP_RUNNING && wd_isPaused) {
                g_debugAction = ACTION_GO;
                SetEvent(g_hDebugContinueEvent);
                InvalidateRect(g_hDebugPanel, NULL, FALSE);
                update_button_states();
            }
            break;
        case ID_BTN_STEP:
            if (g_netRole == NET_ROLE_CONTROLLER && g_netConnected) {
                wd_net_send_cmd(PKT_CMD_STEP, NULL, 0);
                wd_push_event(EVT_INFO, "Requested remote Step.");
            } else if (wd_appState == APP_RUNNING && wd_isPaused) {
                g_debugAction = ACTION_STEP;
                SetEvent(g_hDebugContinueEvent);
                InvalidateRect(g_hDebugPanel, NULL, FALSE);
                update_button_states();
            }
            break;
        case ID_BTN_PAUSE:
            if (g_netRole == NET_ROLE_CONTROLLER && g_netConnected) {
                wd_net_send_cmd(PKT_CMD_PAUSE, NULL, 0);
                wd_push_event(EVT_INFO, "Requested remote Pause.");
            } else if (wd_appState == APP_RUNNING && !wd_isPaused) {
                wd_debug_break_target();
                update_button_states();
            }
            break;
        case ID_BTN_ADDBP:
            if (g_netRole == NET_ROLE_CONTROLLER && g_netConnected) {
                wd_push_event(EVT_WARN, "Use command bar: 'b <address>' or 'd <address>' for remote breakpoints.");
            } else {
                open_bp_manager_dialog();
            }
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
            static int s_procRefreshTicks = 0;
            s_procRefreshTicks++;
            if (s_procRefreshTicks >= 10) { /* Refresh process list every ~1 second */
                s_procRefreshTicks = 0;
                refresh_proc_list();
                if (g_hProcList) InvalidateRect(g_hProcList, NULL, FALSE);
            }

            if (wd_ring_has_pending()) {
                wd_drain_ring(g_visible, &g_visCount, MAX_VISIBLE);
                InvalidateRect(g_hLogArea, NULL, FALSE);
                InvalidateRect(g_hStatus, NULL, FALSE);
                update_scrollbar();
            }
            if (wd_appState == APP_RUNNING) {
                if (wd_isPaused) {
                    InvalidateRect(g_hDebugPanel, NULL, FALSE);
                }
            }
            update_button_states();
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
        save_settings();
        wd_net_stop();
        wd_net_cleanup();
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



static void copy_selected_log(void)
{
    int start = g_selStartLine;
    int end = g_selEndLine;
    int i;
    int len = 0;
    char *buf;
    HGLOBAL hMem;

    if (start == -1 || end == -1) return;
    if (start > end) {
        int tmp = start;
        start = end;
        end = tmp;
    }

    /* Calculate length */
    for (i = start; i <= end; i++) {
        if (g_visible[i].type != EVT_SEP) {
            len += (int)strlen(g_visible[i].ts) + 3 + (int)strlen(g_visible[i].msg) + 2; /* "[ts] msg\r\n" */
        } else {
            len += 62; /* separator line */
        }
    }

    if (len == 0) return;

    hMem = GlobalAlloc(GMEM_MOVEABLE, len + 1);
    if (!hMem) return;

    buf = (char *)GlobalLock(hMem);
    if (buf) {
        char *p = buf;
        for (i = start; i <= end; i++) {
            if (g_visible[i].type != EVT_SEP) {
                p += sprintf(p, "[%s] %s\r\n", g_visible[i].ts, g_visible[i].msg);
            } else {
                p += sprintf(p, "------------------------------------------------------------\r\n");
            }
        }
        GlobalUnlock(hMem);

        if (OpenClipboard(g_hWnd)) {
            EmptyClipboard();
            SetClipboardData(CF_TEXT, hMem);
            CloseClipboard();
        } else {
            GlobalFree(hMem);
        }
    } else {
        GlobalFree(hMem);
    }
}

static void load_settings(void)
{
    char iniPath[MAX_PATH];
    char tempPath[MAX_PATH];
    int themeSel = 0;
    
    GetModuleFileNameA(NULL, iniPath, MAX_PATH);
    {
        char *dot = strrchr(iniPath, '.');
        if (dot) strcpy(dot, ".ini");
        else strcat(iniPath, ".ini");
    }
    
    themeSel = GetPrivateProfileIntA("Settings", "Theme", 0, iniPath);
    apply_theme_preset(themeSel);
    
    g_drawScanlines = GetPrivateProfileIntA("Settings", "DrawScanlines", 1, iniPath);
    wd_verbose = GetPrivateProfileIntA("Settings", "Verbose", 0, iniPath);
    wd_doEventLog = GetPrivateProfileIntA("Settings", "EventLog", 1, iniPath);
    wd_logFirstChance = GetPrivateProfileIntA("Settings", "FirstChance", 0, iniPath);
    wd_breakOnAttach = GetPrivateProfileIntA("Settings", "BreakOnAttach", 1, iniPath);
    
    {
        int deep = GetPrivateProfileIntA("Settings", "DeepSnapshot", 0, iniPath);
        wd_snap_enable(deep);
    }
    
    GetPrivateProfileStringA("Settings", "SourcePath", "", tempPath, MAX_PATH, iniPath);
    if (tempPath[0] != '\0') {
        wd_set_src_path(tempPath);
    }

    /* Load persistent command history from previous sessions */
    load_cmd_history();
}

static void save_settings(void)
{
    char iniPath[MAX_PATH];
    char buf[64];
    
    GetModuleFileNameA(NULL, iniPath, MAX_PATH);
    {
        char *dot = strrchr(iniPath, '.');
        if (dot) strcpy(dot, ".ini");
        else strcat(iniPath, ".ini");
    }
    
    {
        int themeSel = 4; /* custom default */
        if (g_col_bg == RGB(10, 14, 10) && g_col_phosphor == RGB(80, 210, 80)) themeSel = 0;
        else if (g_col_bg == RGB(16, 12, 5) && g_col_phosphor == RGB(240, 140, 0)) themeSel = 1;
        else if (g_col_bg == RGB(5, 10, 16) && g_col_phosphor == RGB(0, 170, 255)) themeSel = 2;
        else if (g_col_bg == RGB(15, 15, 15) && g_col_phosphor == RGB(200, 200, 200)) themeSel = 3;
        
        sprintf(buf, "%d", themeSel);
        WritePrivateProfileStringA("Settings", "Theme", buf, iniPath);
    }
    
    sprintf(buf, "%d", g_drawScanlines);
    WritePrivateProfileStringA("Settings", "DrawScanlines", buf, iniPath);
    
    sprintf(buf, "%d", wd_verbose);
    WritePrivateProfileStringA("Settings", "Verbose", buf, iniPath);
    
    sprintf(buf, "%d", wd_doEventLog);
    WritePrivateProfileStringA("Settings", "EventLog", buf, iniPath);
    
    sprintf(buf, "%d", wd_logFirstChance);
    WritePrivateProfileStringA("Settings", "FirstChance", buf, iniPath);
    
    sprintf(buf, "%d", wd_breakOnAttach);
    WritePrivateProfileStringA("Settings", "BreakOnAttach", buf, iniPath);
    
    sprintf(buf, "%d", wd_snap_is_enabled());
    WritePrivateProfileStringA("Settings", "DeepSnapshot", buf, iniPath);
    
    WritePrivateProfileStringA("Settings", "SourcePath", wd_get_src_path(), iniPath);
}

/* ── Persistent command history ──────────────────────────────────────── */
static void get_history_path(char *out, int maxLen)
{
    GetModuleFileNameA(NULL, out, maxLen);
    {
        char *dot = strrchr(out, '\\');
        if (dot) {
            strcpy(dot + 1, "windiag_history.txt");
        } else {
            strncpy(out, "windiag_history.txt", maxLen - 1);
            out[maxLen - 1] = '\0';
        }
    }
}

static void save_cmd_history(void)
{
    char path[MAX_PATH];
    FILE *fp;
    int i, start, count;

    get_history_path(path, MAX_PATH);
    fp = fopen(path, "w");
    if (!fp) return;

    count = g_cmdHistoryCount < MAX_CMD_HISTORY ? g_cmdHistoryCount : MAX_CMD_HISTORY;
    start = g_cmdHistoryCount > MAX_CMD_HISTORY ? g_cmdHistoryCount - MAX_CMD_HISTORY : 0;

    for (i = start; i < start + count; i++) {
        int idx = i % MAX_CMD_HISTORY;
        if (g_cmdHistory[idx][0] != '\0') {
            fprintf(fp, "%s\n", g_cmdHistory[idx]);
        }
    }
    fclose(fp);
}

static void load_cmd_history(void)
{
    char path[MAX_PATH];
    FILE *fp;
    char line[256];

    get_history_path(path, MAX_PATH);
    fp = fopen(path, "r");
    if (!fp) return;

    g_cmdHistoryCount = 0;
    g_cmdHistoryIndex = -1;

    while (fgets(line, sizeof(line), fp)) {
        /* Strip trailing newline */
        int len = (int)strlen(line);
        while (len > 0 && (line[len-1] == '\n' || line[len-1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0) continue;

        {
            int idx = g_cmdHistoryCount % MAX_CMD_HISTORY;
            strncpy(g_cmdHistory[idx], line, 255);
            g_cmdHistory[idx][255] = '\0';
            g_cmdHistoryCount++;
        }
    }
    fclose(fp);
}

#define IDC_RAD_CONTROLLER 2001
#define IDC_RAD_AGENT      2002
#define IDC_EDIT_IP        2003
#define IDC_EDIT_PORT      2004
#define IDC_BTN_CONNECT    2005
#define IDC_BTN_DISCONN    2006

static HWND g_hRemoteWnd = NULL;
static HWND g_hRadController = NULL;
static HWND g_hRadAgent = NULL;
static HWND g_hEditIp = NULL;
static HWND g_hEditPort = NULL;
static HWND g_hBtnConnect = NULL;
static HWND g_hBtnDisconn = NULL;

static LRESULT CALLBACK RemoteWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE: {
        HWND lblMode, lblIp, lblPort;
        
        lblMode = CreateWindowA("STATIC", "Connection Mode:", WS_CHILD | WS_VISIBLE, 15, 15, 200, 18, hwnd, NULL, GetModuleHandleA(NULL), NULL);
        SendMessageA(lblMode, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        
        g_hRadController = CreateWindowA("BUTTON", "Controller Mode (Connect to VM Agent)", WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON | WS_GROUP, 15, 35, 280, 20, hwnd, (HMENU)IDC_RAD_CONTROLLER, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hRadController, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        SendMessageA(g_hRadController, BM_SETCHECK, BST_CHECKED, 0);
        
        g_hRadAgent = CreateWindowA("BUTTON", "Agent Mode (Listen for Host Controller)", WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON, 15, 58, 280, 20, hwnd, (HMENU)IDC_RAD_AGENT, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hRadAgent, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        
        lblIp = CreateWindowA("STATIC", "Agent IP Address:", WS_CHILD | WS_VISIBLE, 15, 88, 120, 18, hwnd, NULL, GetModuleHandleA(NULL), NULL);
        SendMessageA(lblIp, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        
        g_hEditIp = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "127.0.0.1", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 140, 85, 150, 22, hwnd, (HMENU)IDC_EDIT_IP, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hEditIp, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        
        lblPort = CreateWindowA("STATIC", "Port:", WS_CHILD | WS_VISIBLE, 15, 118, 120, 18, hwnd, NULL, GetModuleHandleA(NULL), NULL);
        SendMessageA(lblPort, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        
        g_hEditPort = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "5000", WS_CHILD | WS_VISIBLE | ES_NUMBER, 140, 115, 150, 22, hwnd, (HMENU)IDC_EDIT_PORT, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hEditPort, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        
        g_hBtnConnect = CreateWindowA("BUTTON", "Connect / Listen", WS_CHILD | WS_VISIBLE, 45, 155, 110, 28, hwnd, (HMENU)IDC_BTN_CONNECT, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hBtnConnect, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        
        g_hBtnDisconn = CreateWindowA("BUTTON", "Disconnect", WS_CHILD | WS_VISIBLE, 175, 155, 110, 28, hwnd, (HMENU)IDC_BTN_DISCONN, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hBtnDisconn, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        EnableWindow(g_hBtnDisconn, g_netConnected);
        
        if (g_netConnected) {
            EnableWindow(g_hBtnConnect, FALSE);
            EnableWindow(g_hRadController, FALSE);
            EnableWindow(g_hRadAgent, FALSE);
            EnableWindow(g_hEditIp, FALSE);
            EnableWindow(g_hEditPort, FALSE);
        }
        return 0;
    }
    case WM_COMMAND: {
        int id = (int)LOWORD(wp);
        if (id == IDC_RAD_CONTROLLER) {
            EnableWindow(g_hEditIp, TRUE);
        }
        else if (id == IDC_RAD_AGENT) {
            EnableWindow(g_hEditIp, FALSE);
        }
        else if (id == IDC_BTN_CONNECT) {
            char ip[256];
            char portStr[16];
            int port;
            int isController = (SendMessageA(g_hRadController, BM_GETCHECK, 0, 0) == BST_CHECKED);
            
            GetWindowTextA(g_hEditIp, ip, sizeof(ip));
            GetWindowTextA(g_hEditPort, portStr, sizeof(portStr));
            port = atoi(portStr);
            if (port <= 0) port = 5000;
            
            if (isController) {
                if (wd_net_start_controller(ip, port)) {
                    MessageBoxA(hwnd, "Connected to Agent successfully!", "WINDIAG", MB_OK);
                } else {
                    MessageBoxA(hwnd, "Connection failed. Make sure Agent is listening.", "WINDIAG", MB_ICONERROR);
                }
            } else {
                if (wd_net_start_agent(port)) {
                    MessageBoxA(hwnd, "Agent listening... Click OK and await controller connection.", "WINDIAG", MB_OK);
                } else {
                    MessageBoxA(hwnd, "Failed to start listening.", "WINDIAG", MB_ICONERROR);
                }
            }
            
            EnableWindow(g_hWnd, TRUE);
            SetFocus(g_hWnd);
            DestroyWindow(hwnd);
            g_hRemoteWnd = NULL;
        }
        else if (id == IDC_BTN_DISCONN) {
            wd_net_stop();
            MessageBoxA(hwnd, "Disconnected.", "WINDIAG", MB_OK);
            EnableWindow(g_hWnd, TRUE);
            SetFocus(g_hWnd);
            DestroyWindow(hwnd);
            g_hRemoteWnd = NULL;
        }
        return 0;
    }
    case WM_CLOSE:
        EnableWindow(g_hWnd, TRUE);
        SetFocus(g_hWnd);
        DestroyWindow(hwnd);
        g_hRemoteWnd = NULL;
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

#define IDC_EDIT_LAUNCH_CMD 3001
#define IDC_BTN_LAUNCH_OK   3002

static HWND g_hLaunchWnd = NULL;
static HWND g_hEditLaunchCmd = NULL;

static LRESULT CALLBACK RemoteLaunchWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE: {
        HWND lblInfo, btnOk;
        lblInfo = CreateWindowA("STATIC", "Enter remote program path and arguments:", WS_CHILD | WS_VISIBLE, 15, 15, 350, 18, hwnd, NULL, GetModuleHandleA(NULL), NULL);
        SendMessageA(lblInfo, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        
        g_hEditLaunchCmd = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 15, 40, 350, 22, hwnd, (HMENU)IDC_EDIT_LAUNCH_CMD, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hEditLaunchCmd, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        SetFocus(g_hEditLaunchCmd);
        
        btnOk = CreateWindowA("BUTTON", "Launch Remotely", WS_CHILD | WS_VISIBLE, 130, 75, 120, 28, hwnd, (HMENU)IDC_BTN_LAUNCH_OK, GetModuleHandleA(NULL), NULL);
        SendMessageA(btnOk, WM_SETFONT, (WPARAM)g_hFontUI, 0);
        return 0;
    }
    case WM_COMMAND: {
        int id = (int)LOWORD(wp);
        if (id == IDC_BTN_LAUNCH_OK) {
            char cmdline[4096];
            GetWindowTextA(g_hEditLaunchCmd, cmdline, sizeof(cmdline));
            if (cmdline[0] != '\0') {
                wd_net_send_cmd(PKT_CMD_LAUNCH, cmdline, strlen(cmdline));
                wd_push_event(EVT_INFO, "Requested remote launch of target.");
            }
            EnableWindow(g_hWnd, TRUE);
            SetFocus(g_hWnd);
            DestroyWindow(hwnd);
            g_hLaunchWnd = NULL;
        }
        return 0;
    }
    case WM_CLOSE:
        EnableWindow(g_hWnd, TRUE);
        SetFocus(g_hWnd);
        DestroyWindow(hwnd);
        g_hLaunchWnd = NULL;
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void open_remote_launch_dialog(void)
{
    if (!g_hLaunchWnd) {
        WNDCLASSA wc;
        RECT mainRect;
        int x, y, w = 390, h = 150;
        
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = RemoteLaunchWndProc;
        wc.hInstance = GetModuleHandleA(NULL);
        wc.hCursor = LoadCursorA(NULL, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_3DFACE + 1);
        wc.lpszClassName = "WD_RemoteLaunch";
        RegisterClassA(&wc);
        
        GetWindowRect(g_hWnd, &mainRect);
        x = mainRect.left + (mainRect.right - mainRect.left - w) / 2;
        y = mainRect.top + (mainRect.bottom - mainRect.top - h) / 2;
        
        g_hLaunchWnd = CreateWindowExA(WS_EX_DLGMODALFRAME, "WD_RemoteLaunch", "Remote Launch Program",
            WS_POPUPWINDOW | WS_CAPTION | WS_VISIBLE,
            x, y, w, h, g_hWnd, NULL, GetModuleHandleA(NULL), NULL);
            
        EnableWindow(g_hWnd, FALSE);
    }
}

static void open_remote_dialog(void)
{
    if (!g_hRemoteWnd) {
        WNDCLASSA wc;
        RECT mainRect;
        int x, y, w = 340, h = 230;
        
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = RemoteWndProc;
        wc.hInstance = GetModuleHandleA(NULL);
        wc.hCursor = LoadCursorA(NULL, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_3DFACE + 1);
        wc.lpszClassName = "WD_Remote";
        RegisterClassA(&wc);
        
        GetWindowRect(g_hWnd, &mainRect);
        x = mainRect.left + (mainRect.right - mainRect.left - w) / 2;
        y = mainRect.top + (mainRect.bottom - mainRect.top - h) / 2;
        
        g_hRemoteWnd = CreateWindowExA(WS_EX_DLGMODALFRAME, "WD_Remote", "Remote Sync Connection",
            WS_POPUPWINDOW | WS_CAPTION | WS_VISIBLE,
            x, y, w, h, g_hWnd, NULL, GetModuleHandleA(NULL), NULL);
            
        EnableWindow(g_hWnd, FALSE);
    }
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
