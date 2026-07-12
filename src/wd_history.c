/*
 * wd_history.c -- Crash history persistence and breakpoint suggestions
 *
 * Stores crash records to a binary file (windiag_history.dat) so the
 * debugger can remember where previous crashes occurred and suggest
 * setting breakpoints at those addresses on subsequent runs.
 *
 * File format: simple header + array of fixed-size records.
 *
 * C89, Windows 2000+ (_WIN32_WINNT 0x0500)
 */
#include "../include/wd_history.h"
#include "../include/wd_events.h"
#include "../include/wd_backend.h"

/* ------------------------------------------------------------------ */
/*  File format                                                       */
/* ------------------------------------------------------------------ */

#define HISTORY_MAGIC   0x57444847  /* "WDHG" */
#define HISTORY_VERSION 1

#pragma pack(push, 1)
typedef struct {
    DWORD magic;
    DWORD version;
    DWORD recordCount;
    DWORD reserved;
} HISTORY_HEADER;
#pragma pack(pop)

/* Size of a serialised record (fixed at compile time) */
#define RECORD_DISK_SIZE sizeof(WD_CRASH_RECORD)

/* ------------------------------------------------------------------ */
/*  Load                                                              */
/* ------------------------------------------------------------------ */
int wd_history_load(const char *historyFile,
                    WD_CRASH_RECORD *outRecords, int maxRecords)
{
    HANDLE hFile;
    HISTORY_HEADER hdr;
    DWORD  bytesRead;
    int    toRead, i;

    hFile = CreateFileA(historyFile, GENERIC_READ, FILE_SHARE_READ,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        return 0;  /* no history file yet -- that's fine */
    }

    if (!ReadFile(hFile, &hdr, sizeof(hdr), &bytesRead, NULL) ||
        bytesRead != sizeof(hdr)) {
        CloseHandle(hFile);
        return 0;
    }

    if (hdr.magic != HISTORY_MAGIC || hdr.version != HISTORY_VERSION) {
        CloseHandle(hFile);
        return 0;  /* incompatible file -- ignore */
    }

    toRead = (int)hdr.recordCount;
    if (toRead > maxRecords) toRead = maxRecords;

    for (i = 0; i < toRead; i++) {
        if (!ReadFile(hFile, &outRecords[i], RECORD_DISK_SIZE,
                      &bytesRead, NULL) ||
            bytesRead != RECORD_DISK_SIZE) {
            CloseHandle(hFile);
            return i;  /* partial read */
        }
    }

    CloseHandle(hFile);
    return toRead;
}

/* ------------------------------------------------------------------ */
/*  Save                                                              */
/* ------------------------------------------------------------------ */
int wd_history_save(const char *historyFile,
                    const WD_CRASH_RECORD *records, int count)
{
    HANDLE hFile;
    HISTORY_HEADER hdr;
    DWORD  bytesWritten;
    int    i;

    hFile = CreateFileA(historyFile, GENERIC_WRITE, 0,
                        NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        return 0;
    }

    hdr.magic       = HISTORY_MAGIC;
    hdr.version     = HISTORY_VERSION;
    hdr.recordCount = (DWORD)count;
    hdr.reserved    = 0;

    if (!WriteFile(hFile, &hdr, sizeof(hdr), &bytesWritten, NULL)) {
        CloseHandle(hFile);
        return 0;
    }

    for (i = 0; i < count; i++) {
        if (!WriteFile(hFile, &records[i], RECORD_DISK_SIZE,
                       &bytesWritten, NULL)) {
            CloseHandle(hFile);
            return 0;
        }
    }

    CloseHandle(hFile);
    return 1;
}

/* ------------------------------------------------------------------ */
/*  Add / update a record                                             */
/* ------------------------------------------------------------------ */

/* Helper: extract basename from a full path */
static const char *basename_of(const char *path)
{
    const char *p = path;
    const char *last = path;
    while (*p) {
        if (*p == '\\' || *p == '/') last = p + 1;
        p++;
    }
    return last;
}

int wd_history_add(WD_CRASH_RECORD *records, int *count, int maxRecords,
                   DWORD crashAddr, DWORD exceptionCode,
                   const char *module, DWORD moduleOffset,
                   const char *exeName,
                   const DWORD *callStack, int callStackDepth)
{
    int i;
    const char *exeBase = basename_of(exeName);

    /* Look for an existing record with the same crash address */
    for (i = 0; i < *count; i++) {
        if (records[i].crashAddr == crashAddr &&
            records[i].exceptionCode == exceptionCode &&
            _stricmp(basename_of(records[i].exeName), exeBase) == 0) {
            /* Update existing */
            records[i].hitCount++;
            records[i].timestamp = (DWORD)time(NULL);
            return *count;
        }
    }

    /* Add new record */
    if (*count < maxRecords) {
        WD_CRASH_RECORD *r = &records[*count];
        memset(r, 0, sizeof(*r));
        r->crashAddr     = crashAddr;
        r->exceptionCode = exceptionCode;
        r->moduleOffset  = moduleOffset;
        r->timestamp     = (DWORD)time(NULL);
        r->hitCount      = 1;

        if (module) {
            strncpy(r->module, module, MAX_PATH - 1);
        }
        if (exeName) {
            strncpy(r->exeName, exeName, MAX_PATH - 1);
        }

        if (callStack && callStackDepth > 0) {
            int depth = callStackDepth;
            if (depth > 8) depth = 8;
            r->callStackDepth = depth;
            for (i = 0; i < depth; i++) {
                r->callStack[i] = callStack[i];
            }
        }

        (*count)++;
    }
    return *count;
}

/* ------------------------------------------------------------------ */
/*  Suggest breakpoints                                               */
/* ------------------------------------------------------------------ */
int wd_history_suggest_bp(const WD_CRASH_RECORD *records, int count,
                          const char *exeName,
                          DWORD *outAddrs, int maxAddrs)
{
    int i, n = 0;
    const char *exeBase = basename_of(exeName);

    for (i = 0; i < count && n < maxAddrs; i++) {
        if (_stricmp(basename_of(records[i].exeName), exeBase) == 0) {
            int j, dup = 0;
            /* Avoid duplicate suggestions */
            for (j = 0; j < n; j++) {
                if (outAddrs[j] == records[i].crashAddr) {
                    dup = 1;
                    break;
                }
            }
            if (!dup) {
                outAddrs[n++] = records[i].crashAddr;
            }
        }
    }
    return n;
}

/* ------------------------------------------------------------------ */
/*  Log suggestions to event ring                                     */
/* ------------------------------------------------------------------ */
void wd_history_log_suggestions(const WD_CRASH_RECORD *records, int count,
                                const char *exeName)
{
    int i;
    const char *exeBase = basename_of(exeName);
    int found = 0;
    char buf[400];

    wd_push_sep();
    wd_push_event(EVT_INFO, "--- Crash History ---");

    for (i = 0; i < count; i++) {
        if (_stricmp(basename_of(records[i].exeName), exeBase) == 0) {
            const EX_INFO *desc;

            if (!found) {
                _snprintf(buf, sizeof(buf),
                          "Previous crashes recorded for '%s':", exeBase);
                wd_push_event(EVT_WARN, buf);
                found = 1;
            }

            /* Look up exception name */
            desc = wd_find_exception(records[i].exceptionCode);
            _snprintf(buf, sizeof(buf),
                      "  [%d hits] 0x%08lX (%s+0x%lX) %s - last seen %lu",
                      records[i].hitCount,
                      records[i].crashAddr,
                      basename_of(records[i].module),
                      records[i].moduleOffset,
                      desc ? desc->name : "unknown exception",
                      records[i].timestamp);
            wd_push_event(EVT_WARN, buf);

            /* Log call stack if available */
            if (records[i].callStackDepth > 0) {
                int k;
                char stackBuf[300];
                int pos = 0;
                pos += _snprintf(stackBuf + pos,
                                 sizeof(stackBuf) - pos,
                                 "    stack:");
                for (k = 0; k < records[i].callStackDepth; k++) {
                    pos += _snprintf(stackBuf + pos,
                                     sizeof(stackBuf) - pos,
                                     " 0x%08lX", records[i].callStack[k]);
                }
                wd_push_event(EVT_INFO, stackBuf);
            }
        }
    }

    if (found) {
        wd_push_event(EVT_WARN,
                      "TIP: Set breakpoints at the above addresses "
                      "to catch the crash before it happens.");
    } else {
        wd_push_event(EVT_OK, "No previous crash history for this executable.");
    }
}
