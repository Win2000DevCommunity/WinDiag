/*
 * tlhelp32.h — minimal stub for Tool Help API (Win2000+)
 * Only declares what windiag uses: CreateToolhelp32Snapshot,
 * Process32First/Next, Module32First/Next, PROCESSENTRY32, MODULEENTRY32.
 */
#ifndef _INC_TOOLHELP32
#define _INC_TOOLHELP32

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Snapshot flags */
#define TH32CS_SNAPHEAPLIST  0x00000001
#define TH32CS_SNAPPROCESS   0x00000002
#define TH32CS_SNAPTHREAD    0x00000004
#define TH32CS_SNAPMODULE    0x00000008
#define TH32CS_SNAPALL       (TH32CS_SNAPHEAPLIST|TH32CS_SNAPPROCESS|TH32CS_SNAPTHREAD|TH32CS_SNAPMODULE)
#define TH32CS_INHERIT       0x80000000

HANDLE WINAPI CreateToolhelp32Snapshot(DWORD dwFlags, DWORD th32ProcessID);

/* ── Process enumeration ──────────────────────────────────────────────── */
typedef struct tagPROCESSENTRY32 {
    DWORD   dwSize;
    DWORD   cntUsage;
    DWORD   th32ProcessID;
    ULONG_PTR th32DefaultHeapID;
    DWORD   th32ModuleID;
    DWORD   cntThreads;
    DWORD   th32ParentProcessID;
    LONG    pcPriClassBase;
    DWORD   dwFlags;
    CHAR    szExeFile[MAX_PATH];
} PROCESSENTRY32, *PPROCESSENTRY32, *LPPROCESSENTRY32;

BOOL WINAPI Process32First(HANDLE hSnapshot, LPPROCESSENTRY32 lppe);
BOOL WINAPI Process32Next (HANDLE hSnapshot, LPPROCESSENTRY32 lppe);

/* ── Module enumeration ───────────────────────────────────────────────── */
typedef struct tagMODULEENTRY32 {
    DWORD   dwSize;
    DWORD   th32ModuleID;
    DWORD   th32ProcessID;
    DWORD   GlblcntUsage;
    DWORD   ProccntUsage;
    BYTE   *modBaseAddr;
    DWORD   modBaseSize;
    HMODULE hModule;
    CHAR    szModule[256];       /* MAX_MODULE_NAME32 + 1 */
    CHAR    szExePath[MAX_PATH];
} MODULEENTRY32, *PMODULEENTRY32, *LPMODULEENTRY32;

BOOL WINAPI Module32First(HANDLE hSnapshot, LPMODULEENTRY32 lpme);
BOOL WINAPI Module32Next (HANDLE hSnapshot, LPMODULEENTRY32 lpme);

/* ── Thread enumeration ───────────────────────────────────────────────── */
typedef struct tagTHREADENTRY32 {
    DWORD   dwSize;
    DWORD   cntUsage;
    DWORD   th32ThreadID;
    DWORD   th32OwnerProcessID;
    LONG    tpBasePri;
    LONG    tpDeltaPri;
    DWORD   dwFlags;
} THREADENTRY32, *PTHREADENTRY32, *LPTHREADENTRY32;

BOOL WINAPI Thread32First(HANDLE hSnapshot, LPTHREADENTRY32 lpte);
BOOL WINAPI Thread32Next (HANDLE hSnapshot, LPTHREADENTRY32 lpte);

#ifdef __cplusplus
}
#endif

#endif /* _INC_TOOLHELP32 */
