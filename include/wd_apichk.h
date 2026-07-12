/*
 * wd_apichk.h -- API function integrity / hook detector
 * C89, Windows 2000+
 */
#ifndef WD_APICHK_H
#define WD_APICHK_H

#include "wd_common.h"

/* Result of checking a single API function */
#define APICHK_OK       0  /* first bytes look normal              */
#define APICHK_HOOKED   1  /* JMP / PUSH+RET trampoline detected   */
#define APICHK_PATCHED  2  /* INT3 or suspicious NOP sled          */
#define APICHK_MISSING  3  /* GetProcAddress returned NULL          */
#define APICHK_UNREAD   4  /* ReadProcessMemory failed             */

typedef struct {
    char   dllName[64];
    char   funcName[64];
    int    status;        /* one of APICHK_* */
    DWORD  addr;          /* resolved address in target process     */
    BYTE   bytes[16];     /* first 16 bytes read from function      */
    char   detail[128];   /* human-readable diagnosis               */
} APICHK_RESULT;

#define MAX_APICHK_RESULTS 128

/* Run an API health scan on the target process.
 * Fills outResults[] and sets *outCount.
 * hProcess must be a valid handle with read access.
 * Returns number of hooked/patched functions found (0 = all clean). */
int wd_apichk_scan(HANDLE hProcess, APICHK_RESULT *outResults,
                   int *outCount, int maxResults);

/* Push a summary of the scan results into the event ring buffer. */
void wd_apichk_log_results(const APICHK_RESULT *results, int count);

/* Quick check: is a specific function hooked in the target?
 * Returns APICHK_* status code. */
int wd_apichk_single(HANDLE hProcess, const char *dllName,
                     const char *funcName, APICHK_RESULT *out);

#endif /* WD_APICHK_H */
