/*
 * wd_history.h -- Crash history persistence and breakpoint suggestions
 * C89, Windows 2000+
 */
#ifndef WD_HISTORY_H
#define WD_HISTORY_H

#include "wd_common.h"

/* A single crash record stored in the history file */
typedef struct {
    DWORD  crashAddr;            /* EIP at time of crash                  */
    DWORD  exceptionCode;        /* e.g. 0xC0000005                      */
    char   module[MAX_PATH];     /* module name where crash occurred      */
    DWORD  moduleOffset;         /* offset from module base               */
    char   exeName[MAX_PATH];    /* target executable name                */
    DWORD  timestamp;            /* time_t as DWORD                       */
    int    hitCount;             /* number of times this addr crashed     */
    DWORD  callStack[8];         /* first 8 return addresses from stack   */
    int    callStackDepth;       /* actual number of valid entries        */
} WD_CRASH_RECORD;

#define MAX_CRASH_RECORDS 256

/* Load crash history from disk.
 * Returns number of records loaded into outRecords[]. */
int wd_history_load(const char *historyFile,
                    WD_CRASH_RECORD *outRecords, int maxRecords);

/* Save crash history to disk.
 * Returns 1 on success, 0 on failure. */
int wd_history_save(const char *historyFile,
                    const WD_CRASH_RECORD *records, int count);

/* Add or update a crash record in the array.
 * If an existing record with the same crashAddr and exceptionCode
 * exists, its hitCount is incremented.
 * Returns the new total count. */
int wd_history_add(WD_CRASH_RECORD *records, int *count, int maxRecords,
                   DWORD crashAddr, DWORD exceptionCode,
                   const char *module, DWORD moduleOffset,
                   const char *exeName,
                   const DWORD *callStack, int callStackDepth);

/* Suggest breakpoints based on crash history for a given executable.
 * Fills outAddrs[] with addresses that have crashed before.
 * Returns number of suggestions. */
int wd_history_suggest_bp(const WD_CRASH_RECORD *records, int count,
                          const char *exeName,
                          DWORD *outAddrs, int maxAddrs);

/* Push crash history and suggestions into the event ring buffer. */
void wd_history_log_suggestions(const WD_CRASH_RECORD *records, int count,
                                const char *exeName);

#endif /* WD_HISTORY_H */
