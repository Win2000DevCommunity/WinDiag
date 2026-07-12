/*
 * wd_compat.h — static Windows 2000+ compatibility scanner
 *
 * This does NOT run the target. It parses the PE file on disk (headers,
 * import table, resource/manifest, subsystem fields) and reports issues
 * that explain "why won't this run on Windows 2000/XP/2003/Vista/..."
 * BEFORE you even try to launch it under the debugger.
 *
 * Complements wd_debug.c, which explains crashes AFTER the fact by
 * catching the exception. This module catches the same root causes
 * (wrong architecture, missing OS features, API-set mismatches) up
 * front, so a user isn't stuck launching-and-crashing in a loop.
 */
#ifndef WD_COMPAT_H
#define WD_COMPAT_H

#include "wd_common.h"

#define COMPAT_MAX_ISSUES   64
#define COMPAT_MAX_IMPORTS 512

typedef struct {
    int         severity;      /* SEV_INFO..SEV_FATAL                    */
    char        title[96];     /* one-line summary                       */
    char        detail[256];   /* explanation / remediation              */
} COMPAT_ISSUE;

typedef struct {
    char   filePath[MAX_PATH];
    int    isValidPE;
    int    optionalHeaderValid;  /* subsystem/version/dllChar fields below
                                    are only meaningful when this is set;
                                    a truncated optional header can leave
                                    isValidPE=1 (machine type known) while
                                    everything past it is unpopulated */

    /* Header facts */
    WORD   machine;            /* IMAGE_FILE_HEADER.Machine               */
    WORD   subsystem;          /* IMAGE_OPTIONAL_HEADER.Subsystem         */
    DWORD  subsystemMajor;     /* MajorSubsystemVersion                   */
    DWORD  subsystemMinor;
    DWORD  osMajor;            /* MajorOperatingSystemVersion             */
    DWORD  osMinor;
    DWORD  linkerMajor;
    DWORD  linkerMinor;
    DWORD  characteristics;    /* IMAGE_FILE_HEADER.Characteristics       */
    DWORD  dllCharacteristics; /* ASLR/DEP/CFG flags etc.                 */
    int    isDLL;
    int    is64Bit;

    /* Imports of interest */
    int    importCount;
    char   imports[COMPAT_MAX_IMPORTS][64];   /* DLL names, deduped     */

    /* Named APIs found that don't exist pre-Vista/pre-XP/etc (best effort,
     * detected via import-by-name where the PE has no delay-load thunk) */
    int    suspectApiCount;
    char   suspectApis[64][80];   /* "KERNEL32.dll!GetTickCount64" style  */

    /* Manifest (embedded, resource type 24 / RT_MANIFEST) presence */
    int    hasManifest;
    int    manifestRequestsUac;   /* requestedExecutionLevel present     */
    int    manifestRequestsWin6;  /* supportedOS GUID for Vista+ present */

    /* Findings */
    int           issueCount;
    COMPAT_ISSUE  issues[COMPAT_MAX_ISSUES];
    int           worstSeverity;
} COMPAT_REPORT;

/* Runs the full static scan on a file path. Returns 1 if the file could
 * be opened and parsed as a PE (even if issues were found), 0 on I/O
 * failure or "not a PE at all" (report->issues will explain which). */
int wd_compat_scan_file(const char *path, COMPAT_REPORT *report);

/* Pretty-print a report through wd_push_event() (GUI/CLI shared sink),
 * OR through log_line-style callback for the plain CLI. severityFilter
 * is the minimum severity to print (use SEV_INFO for everything). */
void wd_compat_report_to_events(const COMPAT_REPORT *report, int severityFilter);

/* Human string for a severity level, e.g. for column display */
const char *wd_compat_severity_name(int sev);

#endif /* WD_COMPAT_H */
