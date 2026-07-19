/*
 * wd_test_locale.c -- Chromium / Supermium-style locale pack loading failure.
 *
 * Timeline (total ~20 s before crash):
 *
 *   0 s  - Process starts, DLLs load, background threads spin up
 *   2 s  - Phase 1 (early init) complete
 *   3 s  - Phase 2: LocaleManager::Init() searches <exe>\locales\en-US.pak
 *           File is not found -> load_locale_pak() returns NULL.
 *           The caller stores NULL in g_localeMgr.locale without checking.
 *  ~8 s  - Phase 3: network stack
 * ~14 s  - Phase 4: extension loader
 * ~20 s  - Phase 5: UI renders first window -> get_ui_string() reads
 *           g_localeMgr.locale->size   when locale == NULL
 *           -> ACCESS_VIOLATION READ at 0x00000004  (offset of 'size' in struct)
 *
 * With -deepsnap enabled the pre-crash execution snapshot will capture:
 *   - All DLL load events at startup
 *   - The initial ntdll breakpoint
 *   - The AV exception itself (first-chance) + the second-chance halt
 *
 * C89, Win2000+
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

/* ── Fake Chromium-style locale data pack ─────────────────────────────── */
typedef struct {
    char  *data;         /* offset 0  -- raw pak bytes                    */
    DWORD  size;         /* offset 4  -- reading this when ptr==NULL → AV  */
    char   locale[16];   /* offset 8  -- "en-US" etc.                     */
} LocaleData;

typedef struct {
    LocaleData *locale;           /* NULL if pak not found                */
    char        localeDir[MAX_PATH];
    int         initialized;
} LocaleManager;

/* Global state — mirrors Chromium's g_locale_data_pack / ResourceBundle */
static LocaleManager g_localeMgr;
static char          g_localeName[32] = "en-US";

/* ── load_locale_pak: returns NULL on file-not-found ─────────────────── */
static LocaleData *load_locale_pak(const char *dir, const char *locale)
{
    char   path[MAX_PATH];
    HANDLE hFile;
    DWORD  fileSize, bytesRead;
    LocaleData *ld;

    _snprintf(path, sizeof(path), "%s\\%s.pak", dir, locale);
    printf("[LocaleMgr] Searching: %s\n", path);

    hFile = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ,
                        NULL, OPEN_EXISTING, 0, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        printf("[LocaleMgr] ERROR %lu: Locale pack not found: %s\n",
               GetLastError(), path);
        /*
         * BUG: returns NULL.  The caller (locale_manager_init) does not
         * check the return value — mirrors the real Chromium bug where
         * ResourceBundle::LoadLocaleResources() fails silently on some
         * distribution configurations.
         */
        return NULL;
    }

    /* File exists — load it */
    fileSize = GetFileSize(hFile, NULL);
    ld = (LocaleData *)HeapAlloc(GetProcessHeap(), 0, sizeof(LocaleData));
    if (!ld) { CloseHandle(hFile); return NULL; }
    ld->data = (char *)HeapAlloc(GetProcessHeap(), 0, fileSize + 1);
    if (!ld->data) {
        HeapFree(GetProcessHeap(), 0, ld);
        CloseHandle(hFile);
        return NULL;
    }
    ReadFile(hFile, ld->data, fileSize, &bytesRead, NULL);
    ld->data[bytesRead] = '\0';
    ld->size = bytesRead;
    strncpy(ld->locale, locale, sizeof(ld->locale) - 1);
    ld->locale[sizeof(ld->locale) - 1] = '\0';
    CloseHandle(hFile);
    printf("[LocaleMgr] Loaded %lu bytes from %s\n", bytesRead, path);
    return ld;
}

/* ── LocaleManager::Init ─────────────────────────────────────────────── */
static void locale_manager_init(void)
{
    char exeDir[MAX_PATH];
    DWORD len;

    len = GetModuleFileNameA(NULL, exeDir, sizeof(exeDir));
    while (len > 0 && exeDir[len] != '\\') len--;
    exeDir[len] = '\0';

    /* Chrome looks in <exe_dir>\locales\  */
    _snprintf(g_localeMgr.localeDir, sizeof(g_localeMgr.localeDir),
              "%s\\locales", exeDir);

    printf("[LocaleMgr] Init: locale dir = %s\n", g_localeMgr.localeDir);
    printf("[LocaleMgr] Requested locale: %s\n", g_localeName);

    /* ← BUG: return value not checked, NULL stored in g_localeMgr.locale */
    g_localeMgr.locale      = load_locale_pak(g_localeMgr.localeDir, g_localeName);
    g_localeMgr.initialized = 1;

    if (!g_localeMgr.locale) {
        printf("[LocaleMgr] WARNING: locale pack unavailable."
               " UI will crash on first string lookup.\n");
    }
}

/* ── ResourceBundle::GetLocalizedString — reads locale->size ─────────── */
static const char *get_localized_string(int resource_id)
{
    /*
     * Real Chromium code (simplified):
     *   const ResourceBundle::LocaleDataPack* pack = locale_pack_;
     *   return pack->GetStringPiece(resource_id);   // ← NULL deref
     *
     * g_localeMgr.locale == NULL  →  reading offset +4 (size field)
     *                              →  ACCESS_VIOLATION READ at 0x00000004
     */
    if (g_localeMgr.locale->size > 0) {         /* CRASH HERE */
        return g_localeMgr.locale->data + resource_id;
    }
    return "(empty)";
}

/* ── BrowserWindow::CreateAndShow (simplified) ───────────────────────── */
static void create_browser_window(void)
{
    const char *tabTitle;
    const char *menuFile;

    printf("[BrowserWindow] Creating main window...\n");

    tabTitle = get_localized_string(57700);   /* IDS_NEW_TAB_TITLE     */
    printf("[BrowserWindow] Tab title  : %s\n", tabTitle);

    menuFile = get_localized_string(57800);   /* IDS_MENU_FILE         */
    printf("[BrowserWindow] Menu/File  : %s\n", menuFile);
}

/* ── Background threads simulating Chrome's multi-threaded startup ────── */
static DWORD WINAPI io_thread_proc(LPVOID param)
{
    int i;
    (void)param;
    printf("[IOThread ] Started (tid=%lu).\n", GetCurrentThreadId());
    for (i = 0; i < 20; i++) {
        Sleep(1000);
        printf("[IOThread ] tick %2d/20 — processing pending IO tasks...\n", i + 1);
    }
    printf("[IOThread ] Exiting.\n");
    return 0;
}

static DWORD WINAPI cache_thread_proc(LPVOID param)
{
    (void)param;
    printf("[CacheThread] Started, warming disk cache...\n");
    Sleep(4000);
    printf("[CacheThread] Cache warm done.\n");
    Sleep(16000);
    printf("[CacheThread] Exiting.\n");
    return 0;
}

static DWORD WINAPI renderer_host_proc(LPVOID param)
{
    (void)param;
    printf("[RenderHost ] Started.\n");
    Sleep(8000);
    printf("[RenderHost ] Renderer process ready.\n");
    Sleep(12000);
    return 0;
}

/* ── main ──────────────────────────────────────────────────────────────── */
int main(void)
{
    HANDLE hIO, hCache, hRender;

    printf("================================================\n");
    printf(" Locale Pack Crash Test  (Chromium/Supermium-style)\n");
    printf(" Crash expected at ~20 s: READ AV at 0x00000004\n");
    printf("================================================\n\n");

    /* Spin background threads (Chrome has dozens; we simulate three) */
    hIO     = CreateThread(NULL, 0, io_thread_proc,       NULL, 0, NULL);
    hCache  = CreateThread(NULL, 0, cache_thread_proc,    NULL, 0, NULL);
    hRender = CreateThread(NULL, 0, renderer_host_proc,   NULL, 0, NULL);

    /* ── Phase 1: early process init (prefs, crash reporter, etc.) ──── */
    printf("[Main] Phase 1 — early init...\n");
    Sleep(2000);
    printf("[Main] Phase 1 done.\n\n");

    /* ── Phase 2: locale manager (pak file search & load) ─────────── */
    printf("[Main] Phase 2 — LocaleManager::Init()...\n");
    locale_manager_init();
    Sleep(1000);
    printf("[Main] Phase 2 done.\n\n");

    /* ── Phase 3: network stack ─────────────────────────────────────── */
    printf("[Main] Phase 3 — Network stack init (5 s)...\n");
    Sleep(5000);
    printf("[Main] Phase 3 done.\n\n");

    /* ── Phase 4: extension system ──────────────────────────────────── */
    printf("[Main] Phase 4 — Extension loader (6 s)...\n");
    Sleep(6000);
    printf("[Main] Phase 4 done.\n\n");

    /* ── Phase 5: profile & UI render ── crash happens here ─────────── */
    printf("[Main] Phase 5 — Profile load + UI create (6 s)...\n");
    Sleep(6000);

    /* The UI thread wants to render the first browser window.
     * It calls into the resource bundle for localised strings.
     * g_localeMgr.locale is NULL → AV.                                 */
    create_browser_window();

    /* Never reached */
    WaitForSingleObject(hIO,     INFINITE);
    WaitForSingleObject(hCache,  INFINITE);
    WaitForSingleObject(hRender, INFINITE);
    CloseHandle(hIO);
    CloseHandle(hCache);
    CloseHandle(hRender);
    return 0;
}
