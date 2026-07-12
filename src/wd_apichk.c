/*
 * wd_apichk.c -- API function integrity / hook detector
 * Scans the first bytes of critical Win32 API exports in a target
 * process to detect inline hooks, detours, and patches.
 *
 * C89, Windows 2000+ (_WIN32_WINNT 0x0500)
 */
#include "../include/wd_apichk.h"
#include "../include/wd_events.h"
#include "../include/wd_debug.h"

/* ------------------------------------------------------------------ */
/*  Table of critical APIs to check                                   */
/* ------------------------------------------------------------------ */
typedef struct {
    const char *dll;
    const char *func;
} API_ENTRY;

static const API_ENTRY g_criticalApis[] = {
    /* kernel32.dll */
    { "kernel32.dll", "CreateProcessA"          },
    { "kernel32.dll", "CreateProcessW"          },
    { "kernel32.dll", "LoadLibraryA"            },
    { "kernel32.dll", "LoadLibraryW"            },
    { "kernel32.dll", "LoadLibraryExA"          },
    { "kernel32.dll", "LoadLibraryExW"          },
    { "kernel32.dll", "GetProcAddress"          },
    { "kernel32.dll", "VirtualAlloc"            },
    { "kernel32.dll", "VirtualAllocEx"          },
    { "kernel32.dll", "VirtualProtect"          },
    { "kernel32.dll", "VirtualProtectEx"        },
    { "kernel32.dll", "WriteProcessMemory"      },
    { "kernel32.dll", "ReadProcessMemory"       },
    { "kernel32.dll", "CreateFileA"             },
    { "kernel32.dll", "CreateFileW"             },
    { "kernel32.dll", "CreateRemoteThread"      },
    { "kernel32.dll", "ExitProcess"             },
    { "kernel32.dll", "TerminateProcess"        },
    { "kernel32.dll", "OpenProcess"             },
    { "kernel32.dll", "WinExec"                 },
    { "kernel32.dll", "GetModuleHandleA"        },
    { "kernel32.dll", "GetModuleHandleW"        },
    { "kernel32.dll", "GetSystemDirectoryA"     },
    { "kernel32.dll", "HeapAlloc"               },
    { "kernel32.dll", "HeapFree"                },

    /* ntdll.dll */
    { "ntdll.dll",    "NtCreateFile"            },
    { "ntdll.dll",    "NtOpenProcess"           },
    { "ntdll.dll",    "NtAllocateVirtualMemory" },
    { "ntdll.dll",    "NtProtectVirtualMemory"  },
    { "ntdll.dll",    "NtWriteVirtualMemory"    },
    { "ntdll.dll",    "NtCreateThread"          },
    { "ntdll.dll",    "NtQuerySystemInformation"},
    { "ntdll.dll",    "LdrLoadDll"              },

    /* user32.dll */
    { "user32.dll",   "MessageBoxA"             },
    { "user32.dll",   "MessageBoxW"             },
    { "user32.dll",   "SetWindowsHookExA"       },
    { "user32.dll",   "SetWindowsHookExW"       },
    { "user32.dll",   "FindWindowA"             },
    { "user32.dll",   "FindWindowW"             },

    /* advapi32.dll */
    { "advapi32.dll", "RegOpenKeyExA"           },
    { "advapi32.dll", "RegOpenKeyExW"           },
    { "advapi32.dll", "RegSetValueExA"          },
    { "advapi32.dll", "RegSetValueExW"          },
    { "advapi32.dll", "OpenProcessToken"        },
    { "advapi32.dll", "AdjustTokenPrivileges"   },

    /* ws2_32.dll (network) */
    { "ws2_32.dll",   "connect"                 },
    { "ws2_32.dll",   "send"                    },
    { "ws2_32.dll",   "recv"                    },
    { "ws2_32.dll",   "WSAStartup"              }
};

#define NUM_CRITICAL_APIS (sizeof(g_criticalApis) / sizeof(g_criticalApis[0]))

/* ------------------------------------------------------------------ */
/*  Hook detection heuristics                                         */
/* ------------------------------------------------------------------ */

/*
 * Analyse the first bytes of a function to determine if it has been
 * hooked.  We recognise these common patterns:
 *
 *   JMP rel32        (E9 xx xx xx xx)    -- inline hook / detour
 *   JMP [mem]        (FF 25 xx xx xx xx) -- IAT-style redirect
 *   PUSH addr; RET   (68 xx xx xx xx C3) -- push/ret trampoline
 *   MOV EAX,addr; JMP EAX  (B8 xx xx xx xx FF E0) -- register redirect
 *   INT3 sled        (CC CC ...)         -- breakpoint padding / patch
 *   NOP sled (> 5)   (90 90 90 ...)      -- suspicious NOP padding
 *
 * For ntdll Nt* functions on Win2000, the normal prologue is:
 *   MOV EAX, <syscall_num>  (B8 xx xx xx xx)
 *   followed by LEA EDX,[ESP+4] / INT 2E  or  MOV EDX, 0x7FFE0300
 * so we must NOT flag a bare B8 as a hook.
 */
static int analyse_bytes(const BYTE *b, int nRead, char *detail, int detailLen)
{
    /* E9 xx xx xx xx — JMP rel32 (most common inline hook) */
    if (nRead >= 5 && b[0] == 0xE9) {
        _snprintf(detail, detailLen,
                  "JMP rel32 -> offset 0x%02X%02X%02X%02X (inline hook)",
                  b[4], b[3], b[2], b[1]);
        return APICHK_HOOKED;
    }

    /* FF 25 xx xx xx xx — JMP [absolute dword] */
    if (nRead >= 6 && b[0] == 0xFF && b[1] == 0x25) {
        _snprintf(detail, detailLen,
                  "JMP [0x%02X%02X%02X%02X] (IAT redirect)",
                  b[5], b[4], b[3], b[2]);
        return APICHK_HOOKED;
    }

    /* 68 xx xx xx xx C3 — PUSH addr; RET */
    if (nRead >= 6 && b[0] == 0x68 && b[5] == 0xC3) {
        _snprintf(detail, detailLen,
                  "PUSH 0x%02X%02X%02X%02X; RET (trampoline)",
                  b[4], b[3], b[2], b[1]);
        return APICHK_HOOKED;
    }

    /* B8 xx xx xx xx FF E0 — MOV EAX, addr; JMP EAX */
    if (nRead >= 7 && b[0] == 0xB8 && b[5] == 0xFF && b[6] == 0xE0) {
        _snprintf(detail, detailLen,
                  "MOV EAX,0x%02X%02X%02X%02X; JMP EAX (register hook)",
                  b[4], b[3], b[2], b[1]);
        return APICHK_HOOKED;
    }

    /* EB xx — short JMP (2 byte) as first instruction */
    if (nRead >= 2 && b[0] == 0xEB) {
        _snprintf(detail, detailLen,
                  "JMP SHORT +0x%02X (short hook)", b[1]);
        return APICHK_HOOKED;
    }

    /* INT3 sled (3 or more CC bytes) */
    if (nRead >= 3 && b[0] == 0xCC && b[1] == 0xCC && b[2] == 0xCC) {
        _snprintf(detail, detailLen, "INT3 sled (breakpoint patch)");
        return APICHK_PATCHED;
    }

    /* Leading INT3 (single) */
    if (nRead >= 1 && b[0] == 0xCC) {
        _snprintf(detail, detailLen, "INT3 at entry (software breakpoint)");
        return APICHK_PATCHED;
    }

    /* NOP sled (6+ NOPs is suspicious) */
    if (nRead >= 6) {
        int nopCount = 0;
        int k;
        for (k = 0; k < nRead && k < 16; k++) {
            if (b[k] == 0x90) nopCount++;
            else break;
        }
        if (nopCount >= 6) {
            _snprintf(detail, detailLen,
                      "%d-byte NOP sled at entry (suspicious)", nopCount);
            return APICHK_PATCHED;
        }
    }

    /* Looks clean */
    _snprintf(detail, detailLen, "OK");
    return APICHK_OK;
}

/* ------------------------------------------------------------------ */
/*  Single function check                                             */
/* ------------------------------------------------------------------ */
int wd_apichk_single(HANDLE hProcess, const char *dllName,
                     const char *funcName, APICHK_RESULT *out)
{
    HMODULE hMod;
    FARPROC pFunc;
    BYTE    localBytes[16];
    SIZE_T  nRead = 0;

    memset(out, 0, sizeof(*out));
    strncpy(out->dllName,  dllName,  sizeof(out->dllName)  - 1);
    strncpy(out->funcName, funcName, sizeof(out->funcName) - 1);

    /* Resolve the address through our own module table first.
     * On Windows 2000, DLLs are mapped at the same base in every
     * process (no ASLR), so our local GetProcAddress result is
     * valid for the target too. */
    hMod = GetModuleHandleA(dllName);
    if (!hMod) {
        hMod = LoadLibraryA(dllName);
        if (!hMod) {
            out->status = APICHK_MISSING;
            _snprintf(out->detail, sizeof(out->detail),
                      "DLL not loaded: %s", dllName);
            return APICHK_MISSING;
        }
    }

    pFunc = GetProcAddress(hMod, funcName);
    if (!pFunc) {
        out->status = APICHK_MISSING;
        _snprintf(out->detail, sizeof(out->detail),
                  "Export not found: %s!%s", dllName, funcName);
        return APICHK_MISSING;
    }

    out->addr = (DWORD)(DWORD_PTR)pFunc;

    /* Read the first 16 bytes from the target process's copy */
    if (!ReadProcessMemory(hProcess, (LPCVOID)(DWORD_PTR)out->addr,
                           localBytes, 16, &nRead) || nRead < 5) {
        out->status = APICHK_UNREAD;
        _snprintf(out->detail, sizeof(out->detail),
                  "Cannot read target memory at 0x%08lX", out->addr);
        return APICHK_UNREAD;
    }

    memcpy(out->bytes, localBytes, 16);
    out->status = analyse_bytes(localBytes, (int)nRead,
                                out->detail, sizeof(out->detail));
    return out->status;
}

/* Helper to scan all other exports of kernel32.dll dynamically */
static void scan_custom_kernel32_exports(HANDLE hProcess, APICHK_RESULT *outResults,
                                         int *outCount, int maxResults)
{
    HMODULE hMod;
    PIMAGE_DOS_HEADER dos;
    PIMAGE_NT_HEADERS32 nt;
    DWORD exportRva;
    PIMAGE_EXPORT_DIRECTORY exports;
    DWORD *names;
    WORD *ordinals;
    DWORD i;

    hMod = GetModuleHandleA("kernel32.dll");
    if (!hMod) return;

    dos = (PIMAGE_DOS_HEADER)hMod;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;

    nt = (PIMAGE_NT_HEADERS32)((BYTE *)hMod + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;

    exportRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (exportRva == 0) return;

    exports = (PIMAGE_EXPORT_DIRECTORY)((BYTE *)hMod + exportRva);
    names = (DWORD *)((BYTE *)hMod + exports->AddressOfNames);
    ordinals = (WORD *)((BYTE *)hMod + exports->AddressOfNameOrdinals);

    for (i = 0; i < exports->NumberOfNames && *outCount < maxResults; i++) {
        const char *funcName = (const char *)((BYTE *)hMod + names[i]);
        int existsInCritical = 0;
        size_t k;

        /* Check if it is in our critical list */
        for (k = 0; k < NUM_CRITICAL_APIS; k++) {
            if (_stricmp(g_criticalApis[k].dll, "kernel32.dll") == 0 &&
                strcmp(g_criticalApis[k].func, funcName) == 0) {
                existsInCritical = 1;
                break;
            }
        }

        if (!existsInCritical) {
            APICHK_RESULT temp;
            int status = wd_apichk_single(hProcess, "kernel32.dll", funcName, &temp);
            
            /* If it's hooked/patched, or if we are in verbose mode, we save it */
            if (status == APICHK_HOOKED || status == APICHK_PATCHED || wd_verbose) {
                outResults[*outCount] = temp;
                (*outCount)++;
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/*  Full scan of all critical APIs                                    */
/* ------------------------------------------------------------------ */
int wd_apichk_scan(HANDLE hProcess, APICHK_RESULT *outResults,
                   int *outCount, int maxResults)
{
    int i, hookedCount = 0;
    int count = 0;

    for (i = 0; i < (int)NUM_CRITICAL_APIS && count < maxResults; i++) {
        wd_apichk_single(hProcess, g_criticalApis[i].dll,
                         g_criticalApis[i].func, &outResults[count]);
        if (outResults[count].status == APICHK_HOOKED ||
            outResults[count].status == APICHK_PATCHED) {
            hookedCount++;
        }
        count++;
    }
    
    /* Dynamically scan other kernel32 exports for patches/hooks */
    scan_custom_kernel32_exports(hProcess, outResults, &count, maxResults);
    
    *outCount = count;
    return hookedCount;
}

/* ------------------------------------------------------------------ */
/*  Log results to event ring buffer                                  */
/* ------------------------------------------------------------------ */
void wd_apichk_log_results(const APICHK_RESULT *results, int count)
{
    int i;
    int hookCount = 0, patchCount = 0, missCount = 0, okCount = 0;
    char buf[300];

    wd_push_sep();
    wd_push_event(EVT_INFO, "--- API Health Check ---");

    for (i = 0; i < count; i++) {
        switch (results[i].status) {
        case APICHK_OK:
            okCount++;
            if (wd_verbose) {
                _snprintf(buf, sizeof(buf),
                          "  [OK] %s!%s @ 0x%08lX",
                          results[i].dllName, results[i].funcName,
                          results[i].addr);
                wd_push_event(EVT_INFO, buf);
            }
            break;
        case APICHK_HOOKED:
            hookCount++;
            _snprintf(buf, sizeof(buf),
                      "  [HOOKED] %s!%s @ 0x%08lX: %s",
                      results[i].dllName, results[i].funcName,
                      results[i].addr, results[i].detail);
            wd_push_event(EVT_FATAL, buf);
            /* Log raw bytes */
            _snprintf(buf, sizeof(buf),
                      "    bytes: %02X %02X %02X %02X %02X %02X %02X %02X"
                      " %02X %02X %02X %02X %02X %02X %02X %02X",
                      results[i].bytes[0],  results[i].bytes[1],
                      results[i].bytes[2],  results[i].bytes[3],
                      results[i].bytes[4],  results[i].bytes[5],
                      results[i].bytes[6],  results[i].bytes[7],
                      results[i].bytes[8],  results[i].bytes[9],
                      results[i].bytes[10], results[i].bytes[11],
                      results[i].bytes[12], results[i].bytes[13],
                      results[i].bytes[14], results[i].bytes[15]);
            wd_push_event(EVT_WARN, buf);
            break;
        case APICHK_PATCHED:
            patchCount++;
            _snprintf(buf, sizeof(buf),
                      "  [PATCHED] %s!%s @ 0x%08lX: %s",
                      results[i].dllName, results[i].funcName,
                      results[i].addr, results[i].detail);
            wd_push_event(EVT_WARN, buf);
            break;
        case APICHK_MISSING:
            missCount++;
            if (wd_verbose) {
                _snprintf(buf, sizeof(buf),
                          "  [MISSING] %s!%s: %s",
                          results[i].dllName, results[i].funcName,
                          results[i].detail);
                wd_push_event(EVT_INFO, buf);
            }
            break;
        default:
            break;
        }
    }

    wd_push_sep();
    _snprintf(buf, sizeof(buf),
              "API Health Summary: %d OK, %d HOOKED, %d PATCHED, %d MISSING (of %d checked)",
              okCount, hookCount, patchCount, missCount, count);
    if (hookCount > 0) {
        wd_push_event(EVT_FATAL, buf);
    } else if (patchCount > 0) {
        wd_push_event(EVT_WARN, buf);
    } else {
        wd_push_event(EVT_OK, buf);
    }
}
