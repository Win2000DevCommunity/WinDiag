/*
 * wd_compat.c — static Windows 2000+ compatibility scanner
 *
 * Parses a PE file directly from disk (no process launch required) and
 * reports why it might refuse to run, or run incorrectly, on a given
 * version of Windows. This catches problems BEFORE the crash: wrong
 * architecture, subsystem version requirements above the target OS,
 * imports that don't exist on older systems, and manifest requirements
 * that imply a Vista-or-later baseline.
 *
 * Deliberately independent of wd_debug.c / wd_events.c so it can run
 * standalone (e.g. "windiag -check foo.exe" without ever launching foo.exe).
 * The GUI front end still routes its output through wd_push_event() via
 * wd_compat_report_to_events(), but the scanner itself has zero threading
 * or ring-buffer dependency.
 */
#include "../include/wd_compat.h"
#include "../include/wd_events.h"

/* ── Known "new API" imports and the OS that introduced them ───────────── */
typedef struct {
    const char *dll;
    const char *func;
    const char *introducedIn;   /* human string for the message */
    DWORD       minOsMajor;     /* NT major version that has it */
    DWORD       minOsMinor;
} NEW_API_ENTRY;

/* Best-effort list of commonly-hit "this API doesn't exist on old NT"
   symbols. Not exhaustive — it targets the ones that actually show up
   in the wild causing ORDINAL_NOT_FOUND / entry-point-not-found errors
   on Windows 2000/XP. */
static NEW_API_ENTRY g_newApis[] = {
    { "kernel32.dll", "GetTickCount64",            "Windows Vista", 6, 0 },
    { "kernel32.dll", "GetLargePageMinimum",       "Windows Vista", 6, 0 },
    { "kernel32.dll", "CreateRemoteThreadEx",      "Windows Vista", 6, 0 },
    { "kernel32.dll", "QueryFullProcessImageNameA","Windows XP",    5, 1 },
    { "kernel32.dll", "QueryFullProcessImageNameW","Windows XP",    5, 1 },
    { "kernel32.dll", "GetFinalPathNameByHandleA", "Windows Vista", 6, 0 },
    { "kernel32.dll", "GetFinalPathNameByHandleW", "Windows Vista", 6, 0 },
    { "kernel32.dll", "InitializeConditionVariable","Windows Vista",6, 0 },
    { "kernel32.dll", "WakeConditionVariable",     "Windows Vista", 6, 0 },
    { "kernel32.dll", "SleepConditionVariableCS",  "Windows Vista", 6, 0 },
    { "kernel32.dll", "InitializeSRWLock",         "Windows Vista", 6, 0 },
    { "kernel32.dll", "AcquireSRWLockExclusive",   "Windows Vista", 6, 0 },
    { "kernel32.dll", "K32GetModuleFileNameExA",   "Windows Vista", 6, 0 },
    { "kernel32.dll", "GetSystemTimePreciseAsFileTime","Windows 8", 6, 2 },
    { "kernel32.dll", "CreateThreadpool",          "Windows Vista", 6, 0 },
    { "kernel32.dll", "SetThreadpoolTimer",        "Windows Vista", 6, 0 },
    { "advapi32.dll", "EventRegister",              "Windows Vista", 6, 0 },
    { "advapi32.dll", "EventWrite",                 "Windows Vista", 6, 0 },
    { "advapi32.dll", "CredReadA",                  "Windows XP",    5, 1 },
    { "advapi32.dll", "CredWriteA",                 "Windows XP",    5, 1 },
    { "user32.dll",   "ChangeWindowMessageFilter",  "Windows Vista", 6, 0 },
    { "user32.dll",   "ChangeWindowMessageFilterEx","Windows 7",     6, 1 },
    { "user32.dll",   "GetDpiForWindow",             "Windows 10",    10,0 },
    { "user32.dll",   "GetDpiForSystem",             "Windows 10",    10,0 },
    { "user32.dll",   "AdjustWindowRectExForDpi",    "Windows 10",    10,0 },
    { "user32.dll",   "SetProcessDpiAwarenessContext","Windows 10",  10,0 },
    { "shell32.dll",  "SHGetKnownFolderPath",         "Windows Vista", 6, 0 },
    { "shell32.dll",  "SHCreateItemFromParsingName",  "Windows Vista", 6, 0 },
    { "ole32.dll",    "RoInitialize",                 "Windows 8",     6, 2 },
    { "combase.dll",  "RoInitialize",                 "Windows 8",     6, 2 },
    { "ws2_32.dll",   "WSAPoll",                       "Windows Vista", 6, 0 },
    { "iphlpapi.dll", "GetAdaptersAddresses",          "Windows XP",    5, 1 },
    { "kernel32.dll", "EncodePointer",                 "Windows XP SP2",5, 1 },
    { "kernel32.dll", "DecodePointer",                 "Windows XP SP2",5, 1 },
    { "kernel32.dll", "IsProcessorFeaturePresent",     "Windows XP",    5, 1 },
    { "ntdll.dll",    "RtlComputeCrc32",                "Windows Vista", 6, 0 },
    { "bcrypt.dll",   "BCryptOpenAlgorithmProvider",    "Windows Vista", 6, 0 },
};
#define N_NEW_APIS WD_ARRAY_LEN(g_newApis)

/* ── Small helper: add an issue to the report ───────────────────────────── */
static void add_issue(COMPAT_REPORT *r, int sev, const char *title, const char *detail)
{
    COMPAT_ISSUE *ci;
    if (r->issueCount >= COMPAT_MAX_ISSUES) return;
    ci = &r->issues[r->issueCount++];
    ci->severity = sev;
    strncpy(ci->title, title, sizeof(ci->title) - 1);
    ci->title[sizeof(ci->title) - 1] = '\0';
    strncpy(ci->detail, detail, sizeof(ci->detail) - 1);
    ci->detail[sizeof(ci->detail) - 1] = '\0';
    if (sev > r->worstSeverity) r->worstSeverity = sev;
}

static void add_issue_fmt(COMPAT_REPORT *r, int sev, const char *title, const char *fmt, ...)
{
    char    buf[256];
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
    va_end(ap);
    buf[sizeof(buf) - 1] = '\0';
    add_issue(r, sev, title, buf);
}

/* Confirms a NUL terminator exists at or after base+ofs within the mapped
 * file before code is allowed to treat base+ofs as a C string. Malformed
 * or adversarial PE files can point a name field at the very tail of the
 * mapping with no terminator; without this check strcmp/strncpy/etc would
 * read past the end of the view. maxScan bounds the search so a huge
 * unterminated region can't turn a quick scan into a slow linear one. */
static int has_bounded_terminator(const BYTE *base, DWORD ofs, DWORD fileSize, DWORD maxScan)
{
    DWORD limit, i;
    if (ofs >= fileSize) return 0;
    limit = fileSize - ofs;
    if (limit > maxScan) limit = maxScan;
    for (i = 0; i < limit; i++)
        if (base[ofs + i] == '\0') return 1;
    return 0;
}

/* Checks if a given function is exported by the Windows 2000 Rollup version of the DLL.
 * Returns:
 *   1  = export found (compatible)
 *   0  = DLL exists but export NOT found (incompatible!)
 *  -1  = DLL does not exist in Rollup folder (inconclusive, fall back)
 */
static int check_symbol_in_rollup_dll(const char *dllName, const char *funcName)
{
    char path[MAX_PATH];
    HANDLE hFile;
    HANDLE hMap;
    BYTE *base;
    DWORD fileSize;
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS32 *nt;
    DWORD exportRva, exportSize;
    IMAGE_EXPORT_DIRECTORY *exports;
    DWORD *names;
    WORD *ordinals;
    DWORD i;
    int found = 0;
    WORD numSections;
    WORD sizeOptHdr;
    IMAGE_SECTION_HEADER *sec;
    DWORD secTableOfs;
    DWORD expOffset = 0;

    /* Build path: C:\Users\win2000\Downloads\(ROLL-UP1)Windows2000-KB891861-v2-x86-ENU\<dllName> */
    _snprintf(path, sizeof(path), "C:\\Users\\win2000\\Downloads\\(ROLL-UP1)Windows2000-KB891861-v2-x86-ENU\\%s", dllName);
    path[sizeof(path) - 1] = '\0';

    hFile = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        return -1; /* DLL not found in Rollup folder */
    }

    fileSize = GetFileSize(hFile, NULL);
    if (fileSize == INVALID_FILE_SIZE || fileSize < sizeof(IMAGE_DOS_HEADER)) {
        CloseHandle(hFile);
        return -1;
    }

    hMap = CreateFileMapping(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!hMap) {
        CloseHandle(hFile);
        return -1;
    }

    base = (BYTE *)MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
    if (!base) {
        CloseHandle(hMap);
        CloseHandle(hFile);
        return -1;
    }

    dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) goto cleanup;

    nt = (IMAGE_NT_HEADERS32 *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) goto cleanup;

    /* Handle 32-bit PE files only since Rollup is 32-bit (x86) */
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_I386) goto cleanup;

    exportRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    exportSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (exportRva == 0) goto cleanup;

    /* Find section containing Export Directory */
    numSections = nt->FileHeader.NumberOfSections;
    sizeOptHdr  = nt->FileHeader.SizeOfOptionalHeader;
    sec = (IMAGE_SECTION_HEADER *)((BYTE *)&nt->OptionalHeader + sizeOptHdr);
    secTableOfs = (DWORD)((BYTE *)sec - base);

    if (secTableOfs > fileSize || (DWORD)numSections * sizeof(IMAGE_SECTION_HEADER) > fileSize - secTableOfs) {
        goto cleanup;
    }

    for (i = 0; i < numSections; i++) {
        DWORD vStart = sec[i].VirtualAddress;
        DWORD vEnd   = vStart + sec[i].Misc.VirtualSize;
        if (exportRva >= vStart && exportRva < vEnd) {
            expOffset = sec[i].PointerToRawData + (exportRva - vStart);
            break;
        }
    }

    if (!expOffset || expOffset >= fileSize) goto cleanup;

    exports = (IMAGE_EXPORT_DIRECTORY *)(base + expOffset);
    
    /* Convert AddressOfNames and AddressOfNameOrdinals RVAs to file offsets */
    {
        DWORD namesOfs = 0, ordinalsOfs = 0;
        for (i = 0; i < numSections; i++) {
            DWORD vStart = sec[i].VirtualAddress;
            DWORD vEnd   = vStart + sec[i].Misc.VirtualSize;
            if (exports->AddressOfNames >= vStart && exports->AddressOfNames < vEnd) {
                namesOfs = sec[i].PointerToRawData + (exports->AddressOfNames - vStart);
            }
            if (exports->AddressOfNameOrdinals >= vStart && exports->AddressOfNameOrdinals < vEnd) {
                ordinalsOfs = sec[i].PointerToRawData + (exports->AddressOfNameOrdinals - vStart);
            }
        }

        if (!namesOfs || namesOfs >= fileSize || !ordinalsOfs || ordinalsOfs >= fileSize) goto cleanup;

        names = (DWORD *)(base + namesOfs);
        ordinals = (WORD *)(base + ordinalsOfs);

        for (i = 0; i < exports->NumberOfNames; i++) {
            DWORD nameRva = names[i];
            DWORD nameOfs = 0;
            DWORD si;
            for (si = 0; si < numSections; si++) {
                DWORD vStart = sec[si].VirtualAddress;
                DWORD vEnd   = vStart + sec[si].Misc.VirtualSize;
                if (nameRva >= vStart && nameRva < vEnd) {
                    nameOfs = sec[si].PointerToRawData + (nameRva - vStart);
                    break;
                }
            }

            if (nameOfs && nameOfs < fileSize) {
                const char *expName = (const char *)(base + nameOfs);
                if (strcmp(expName, funcName) == 0) {
                    found = 1;
                    break;
                }
            }
        }
    }

cleanup:
    UnmapViewOfFile(base);
    CloseHandle(hMap);
    CloseHandle(hFile);
    return found;
}

/* ── Raw PE parsing straight from a file mapping (no process needed) ────── */

static int parse_pe(HANDLE hFile, COMPAT_REPORT *r)
{
    HANDLE            hMap;
    BYTE             *base;
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS32 *nt32; /* used only to reach the shared FileHeader */
    DWORD             fileSize;
    int               ok = 0;

    fileSize = GetFileSize(hFile, NULL);
    if (fileSize == INVALID_FILE_SIZE || fileSize < sizeof(IMAGE_DOS_HEADER)) {
        add_issue(r, SEV_FATAL, "File too small or unreadable",
                   "The file is smaller than a DOS header, or its size "
                   "could not be determined. It is not a valid Windows "
                   "executable.");
        return 0;
    }

    hMap = CreateFileMapping(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!hMap) {
        add_issue_fmt(r, SEV_FATAL, "Could not map file",
                       "CreateFileMapping failed with error %lu.", GetLastError());
        return 0;
    }

    base = (BYTE *)MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
    if (!base) {
        add_issue_fmt(r, SEV_FATAL, "Could not view file",
                       "MapViewOfFile failed with error %lu.", GetLastError());
        CloseHandle(hMap);
        return 0;
    }

    dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        add_issue(r, SEV_FATAL, "Not a Windows executable (no MZ header)",
                   "This file does not start with the 'MZ' signature every "
                   "Windows EXE/DLL has. It may be a script, a Unix binary, "
                   "a Java class file, or a corrupted download.");
        goto cleanup;
    }

    if ((DWORD)dos->e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > fileSize) {
        add_issue(r, SEV_FATAL, "Truncated PE header",
                   "The DOS header points past the end of the file. The "
                   "download is likely incomplete or the file was truncated "
                   "when copied.");
        goto cleanup;
    }

    nt32 = (IMAGE_NT_HEADERS32 *)(base + dos->e_lfanew);
    if (nt32->Signature != IMAGE_NT_SIGNATURE) {
        add_issue(r, SEV_FATAL, "Not a PE image (no 'PE\\0\\0' signature)",
                   "This has a valid DOS stub but is not a modern Portable "
                   "Executable. It may be a 16-bit NE/LE executable (Windows "
                   "3.x / early Win9x installer stub) which will not run at "
                   "all on Windows 2000 or later NT-based systems.");
        goto cleanup;
    }

    r->isValidPE = 1;
    r->machine   = nt32->FileHeader.Machine;
    r->characteristics = nt32->FileHeader.Characteristics;
    r->isDLL = (r->characteristics & IMAGE_FILE_DLL) ? 1 : 0;

    /* Bounds check BEFORE touching a single OptionalHeader field: a
       truncated or hand-crafted file can claim NumberOfSections/
       SizeOfOptionalHeader values that point past the mapped view.
       (BYTE*)&nt32->OptionalHeader is the file offset where the optional
       header starts; it must not exceed fileSize, and neither must
       SizeOfOptionalHeader bytes past it. */
    {
        BYTE *optHdrStart = (BYTE *)&nt32->OptionalHeader;
        DWORD optHdrFileOfs = (DWORD)(optHdrStart - base);
        if (optHdrFileOfs > fileSize ||
            (DWORD)nt32->FileHeader.SizeOfOptionalHeader > fileSize - optHdrFileOfs ||
            nt32->FileHeader.SizeOfOptionalHeader < sizeof(WORD)) {
            add_issue(r, SEV_FATAL, "Truncated optional header",
                       "SizeOfOptionalHeader claims more bytes than the file "
                       "actually contains. The file is corrupt, truncated, "
                       "or deliberately malformed.");
            goto cleanup;
        }
    }

    /* Optional header: 32-bit and 64-bit layouts differ after a point, but
       Magic, subsystem, version fields, and DllCharacteristics all sit at
       the same *relative* offsets across both layouts up to DllCharacteristics
       being reached via the correct struct, so branch on Magic. */
    {
        WORD  magic = *(WORD *)((BYTE *)&nt32->OptionalHeader);
        DWORD declaredOptHdrSize = nt32->FileHeader.SizeOfOptionalHeader;

        if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC &&
            declaredOptHdrSize < sizeof(IMAGE_OPTIONAL_HEADER32)) {
            add_issue(r, SEV_FATAL, "Optional header shorter than PE32 struct",
                       "SizeOfOptionalHeader is smaller than a standard "
                       "32-bit optional header. The file is corrupt or "
                       "hand-crafted; refusing to read fields that may be "
                       "outside the mapped file.");
            goto cleanup;
        }
        if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
            declaredOptHdrSize < sizeof(IMAGE_OPTIONAL_HEADER64)) {
            add_issue(r, SEV_FATAL, "Optional header shorter than PE32+ struct",
                       "SizeOfOptionalHeader is smaller than a standard "
                       "64-bit optional header. The file is corrupt or "
                       "hand-crafted; refusing to read fields that may be "
                       "outside the mapped file.");
            goto cleanup;
        }

        if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
            r->is64Bit            = 0;
            r->subsystem           = nt32->OptionalHeader.Subsystem;
            r->subsystemMajor       = nt32->OptionalHeader.MajorSubsystemVersion;
            r->subsystemMinor       = nt32->OptionalHeader.MinorSubsystemVersion;
            r->osMajor              = nt32->OptionalHeader.MajorOperatingSystemVersion;
            r->osMinor              = nt32->OptionalHeader.MinorOperatingSystemVersion;
            r->linkerMajor          = nt32->OptionalHeader.MajorLinkerVersion;
            r->linkerMinor          = nt32->OptionalHeader.MinorLinkerVersion;
            r->dllCharacteristics    = nt32->OptionalHeader.DllCharacteristics;
        } else if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            IMAGE_NT_HEADERS64 *nt64 = (IMAGE_NT_HEADERS64 *)nt32;
            r->is64Bit            = 1;
            r->subsystem           = nt64->OptionalHeader.Subsystem;
            r->subsystemMajor       = nt64->OptionalHeader.MajorSubsystemVersion;
            r->subsystemMinor       = nt64->OptionalHeader.MinorSubsystemVersion;
            r->osMajor              = nt64->OptionalHeader.MajorOperatingSystemVersion;
            r->osMinor              = nt64->OptionalHeader.MinorOperatingSystemVersion;
            r->linkerMajor          = nt64->OptionalHeader.MajorLinkerVersion;
            r->linkerMinor          = nt64->OptionalHeader.MinorLinkerVersion;
            r->dllCharacteristics    = nt64->OptionalHeader.DllCharacteristics;
        } else {
            add_issue_fmt(r, SEV_FATAL, "Unrecognized optional header magic",
                           "OptionalHeader.Magic = 0x%04X is neither PE32 "
                           "(0x10B) nor PE32+ (0x20B). The file is corrupt "
                           "or uses a format this scanner doesn't know.",
                           magic);
            goto cleanup;
        }
        r->optionalHeaderValid = 1;
    }

    /* ── Import table walk: collect DLL names + look for "new API" symbols ── */
    {
        IMAGE_DATA_DIRECTORY  importDirEntry;
        DWORD                 importRva = 0, importSize = 0;
        int                   is64 = r->is64Bit;

        if (!is64) {
            importDirEntry = nt32->OptionalHeader
                               .DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        } else {
            IMAGE_NT_HEADERS64 *nt64 = (IMAGE_NT_HEADERS64 *)nt32;
            importDirEntry = nt64->OptionalHeader
                               .DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        }
        importRva  = importDirEntry.VirtualAddress;
        importSize = importDirEntry.Size;

        if (importRva && importSize) {
            /* Need RVA -> file-offset mapping via section headers */
            WORD numSections = nt32->FileHeader.NumberOfSections;
            WORD sizeOptHdr  = nt32->FileHeader.SizeOfOptionalHeader;
            IMAGE_SECTION_HEADER *sec =
                (IMAGE_SECTION_HEADER *)((BYTE *)&nt32->OptionalHeader + sizeOptHdr);
            DWORD secTableOfs = (DWORD)((BYTE *)sec - base);
            int   si;

            /* Bounds-check the section header table before reading a
               single entry from it: numSections * sizeof(entry) bytes
               starting at secTableOfs must fit inside the mapped file. */
            if (secTableOfs > fileSize ||
                (DWORD)numSections * sizeof(IMAGE_SECTION_HEADER) > fileSize - secTableOfs) {
                add_issue(r, SEV_WARN, "Section table extends past end of file",
                           "NumberOfSections implies a section header table "
                           "larger than the file. Import-table analysis was "
                           "skipped for safety; other findings above are "
                           "still valid.");
                goto skip_imports;
            }

            {
                DWORD impOffset = 0;
                for (si = 0; si < numSections; si++) {
                    DWORD vStart = sec[si].VirtualAddress;
                    DWORD vEnd   = vStart + sec[si].Misc.VirtualSize;
                    if (importRva >= vStart && importRva < vEnd) {
                        impOffset = sec[si].PointerToRawData + (importRva - vStart);
                        break;
                    }
                }
                if (impOffset && impOffset < fileSize) {
                    IMAGE_IMPORT_DESCRIPTOR *imp =
                        (IMAGE_IMPORT_DESCRIPTOR *)(base + impOffset);

                    while (imp->Name != 0 &&
                           (BYTE *)imp + sizeof(*imp) <= base + fileSize) {
                        DWORD nameOfs = 0;
                        const char *dllName;

                        for (si = 0; si < numSections; si++) {
                            DWORD vStart = sec[si].VirtualAddress;
                            DWORD vEnd   = vStart + sec[si].Misc.VirtualSize;
                            if (imp->Name >= vStart && imp->Name < vEnd) {
                                nameOfs = sec[si].PointerToRawData + (imp->Name - vStart);
                                break;
                            }
                        }
                        if (!nameOfs || nameOfs >= fileSize) break;
                        if (!has_bounded_terminator(base, nameOfs, fileSize, 260)) break;

                        dllName = (const char *)(base + nameOfs);

                        if (r->importCount < COMPAT_MAX_IMPORTS) {
                            int dup = 0, ii;
                            for (ii = 0; ii < r->importCount; ii++)
                                if (_stricmp(r->imports[ii], dllName) == 0) { dup = 1; break; }
                            if (!dup) {
                                strncpy(r->imports[r->importCount], dllName, 63);
                                r->imports[r->importCount][63] = '\0';
                                r->importCount++;
                            }
                        }

                        /* Walk this DLL's named imports (INT/IAT by name) and
                           flag any that match our "new API" table. Only
                           import-by-name entries carry a readable string;
                           import-by-ordinal is skipped (can't identify it
                           without a matching .lib, which we don't have). */
                        {
                            DWORD thunkRva = imp->OriginalFirstThunk
                                              ? imp->OriginalFirstThunk
                                              : imp->FirstThunk;
                            DWORD thunkOfs = 0;
                            for (si = 0; si < numSections; si++) {
                                DWORD vStart = sec[si].VirtualAddress;
                                DWORD vEnd   = vStart + sec[si].Misc.VirtualSize;
                                if (thunkRva >= vStart && thunkRva < vEnd) {
                                    thunkOfs = sec[si].PointerToRawData + (thunkRva - vStart);
                                    break;
                                }
                            }
                            if (thunkOfs && thunkOfs < fileSize) {
                                if (!is64) {
                                    IMAGE_THUNK_DATA32 *th =
                                        (IMAGE_THUNK_DATA32 *)(base + thunkOfs);
                                    while ((BYTE *)th + sizeof(*th) <= base + fileSize &&
                                           th->u1.AddressOfData != 0) {
                                        if (!(th->u1.Ordinal & IMAGE_ORDINAL_FLAG32)) {
                                            DWORD nOfs = 0;
                                            for (si = 0; si < numSections; si++) {
                                                DWORD vStart = sec[si].VirtualAddress;
                                                DWORD vEnd = vStart + sec[si].Misc.VirtualSize;
                                                if (th->u1.AddressOfData >= vStart &&
                                                    th->u1.AddressOfData < vEnd) {
                                                    nOfs = sec[si].PointerToRawData +
                                                           (th->u1.AddressOfData - vStart);
                                                    break;
                                                }
                                            }
                                            if (nOfs && nOfs + 2 < fileSize &&
                                                has_bounded_terminator(base, nOfs + 2, fileSize, 128)) {
                                                const char *fn =
                                                    (const char *)(base + nOfs + 2);
                                                int status = check_symbol_in_rollup_dll(dllName, fn);
                                                if (status == 0) {
                                                    /* Symbol does NOT exist in Windows 2000 Rollup DLL! */
                                                    if (r->suspectApiCount < 64) {
                                                        char *dst = r->suspectApis[r->suspectApiCount];
                                                        _snprintf(dst, 79, "%s!%s (NOT in Win2000 Rollup 1)", dllName, fn);
                                                        dst[79] = '\0';
                                                        r->suspectApiCount++;
                                                    }
                                                } else if (status == -1) {
                                                    /* DLL not in Rollup folder, check static list */
                                                    unsigned ni;
                                                    for (ni = 0; ni < N_NEW_APIS; ni++) {
                                                        if (_stricmp(g_newApis[ni].dll, dllName) == 0 &&
                                                            strcmp(g_newApis[ni].func, fn) == 0) {
                                                            if (r->suspectApiCount < 64) {
                                                                char *dst = r->suspectApis[r->suspectApiCount];
                                                                _snprintf(dst, 79, "%s!%s (needs %s)",
                                                                          dllName, fn,
                                                                          g_newApis[ni].introducedIn);
                                                                dst[79] = '\0';
                                                                r->suspectApiCount++;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        th++;
                                    }
                                }
                                /* 64-bit thunk walk intentionally omitted:
                                   the "new API" table above is dominated by
                                   entries that matter for legacy 32-bit
                                   targets; skipping keeps this function's
                                   complexity bounded rather than doubling
                                   the walk for a case that rarely needs it. */
                            }
                        }

                        imp++;
                    }
                }
            }
        }
    skip_imports:
        ;
    }

    /* ── Embedded manifest (RT_MANIFEST, resource type 24) ─────────────── */
    {
        /* Cheap heuristic instead of a full resource-directory walk:
           scan for the well-known manifest XML markers. This is static
           analysis on a mapped read-only file, so a plain byte scan is
           safe and fast enough for files up to a few tens of MB. */
        DWORD  i;
        DWORD  scanLimit = fileSize > 8*1024*1024 ? 8*1024*1024 : fileSize;
        const char *needleAsm = "<assembly";
        const char *needleUac = "requestedExecutionLevel";
        const char *needleWin6 = "supportedOS";
        size_t lenAsm = strlen(needleAsm);
        size_t lenUac = strlen(needleUac);
        size_t lenW6  = strlen(needleWin6);

        for (i = 0; i + lenAsm < scanLimit; i++) {
            if (base[i] == '<' && memcmp(base + i, needleAsm, lenAsm) == 0) {
                r->hasManifest = 1;
                break;
            }
        }
        if (r->hasManifest) {
            for (i = 0; i + lenUac < scanLimit; i++)
                if (base[i] == 'r' && memcmp(base + i, needleUac, lenUac) == 0) {
                    r->manifestRequestsUac = 1;
                    break;
                }
            for (i = 0; i + lenW6 < scanLimit; i++)
                if (base[i] == 's' && memcmp(base + i, needleWin6, lenW6) == 0) {
                    r->manifestRequestsWin6 = 1;
                    break;
                }
        }
    }

    ok = 1;

cleanup:
    UnmapViewOfFile(base);
    CloseHandle(hMap);
    return ok;
}

/* ── Turn parsed facts into human-readable issues ────────────────────────── */
static void evaluate_findings(COMPAT_REPORT *r)
{
    if (!r->isValidPE) return; /* parse_pe already recorded the fatal issue */

    /* Architecture */
    if (r->machine == IMAGE_FILE_MACHINE_AMD64 || r->machine == IMAGE_FILE_MACHINE_IA64) {
        add_issue(r, SEV_FATAL, "64-bit binary",
                   "This is a 64-bit image. It cannot run on 32-bit Windows "
                   "2000/XP at all, and if loaded as a DLL into a 32-bit "
                   "host process on any Windows version it will fail with "
                   "STATUS_INVALID_IMAGE_FORMAT (0xC000007B).");
    } else if (r->machine != IMAGE_FILE_MACHINE_I386) {
        add_issue_fmt(r, SEV_FATAL, "Unusual target architecture",
                       "Machine field is 0x%04X, which is neither classic "
                       "x86 (0x014C) nor x64 (0x8664). This will not run on "
                       "a standard Windows 2000-era or modern x86/x64 "
                       "install.", r->machine);
    }

    /* Everything below reads fields that only came from a fully validated
       optional header (subsystem version, OS version, linker version,
       DllCharacteristics). If parse_pe bailed out early because the
       optional header was truncated or unrecognized, those fields are
       still at their zeroed defaults from the initial memset — reporting
       on them would be misleading (e.g. "subsystem 0.0 predates Windows
       2000" on a file that's actually just corrupt). The FATAL issue
       parse_pe already added covers that case; skip everything else. */
    if (!r->optionalHeaderValid) return;

    /* Subsystem version vs Windows 2000 (NT 5.0) */
    if (r->subsystemMajor > 5 || (r->subsystemMajor == 5 && r->subsystemMinor > 0)) {
        const char *neededOs = "a newer version of Windows";
        if (r->subsystemMajor == 5 && r->subsystemMinor == 1) neededOs = "Windows XP";
        else if (r->subsystemMajor == 5 && r->subsystemMinor == 2) neededOs = "Windows XP x64 / Server 2003";
        else if (r->subsystemMajor == 6 && r->subsystemMinor == 0) neededOs = "Windows Vista";
        else if (r->subsystemMajor == 6 && r->subsystemMinor == 1) neededOs = "Windows 7";
        else if (r->subsystemMajor == 6 && r->subsystemMinor == 2) neededOs = "Windows 8";
        else if (r->subsystemMajor == 6 && r->subsystemMinor == 3) neededOs = "Windows 8.1";
        else if (r->subsystemMajor == 10) neededOs = "Windows 10 or later";

        add_issue_fmt(r, SEV_FATAL, "Subsystem version too new for Windows 2000",
                       "Linked with a minimum subsystem version of %lu.%lu "
                       "(%s). The Windows loader refuses to start an image "
                       "whose subsystem version exceeds the running OS - "
                       "you get 'This application has failed to start "
                       "because...' or a silent exit, never a debuggable "
                       "exception. Re-link with /SUBSYSTEM:WINDOWS,5.00 (or "
                       "the equivalent linker setting) to target Windows "
                       "2000.", r->subsystemMajor, r->subsystemMinor, neededOs);
    } else if (r->subsystemMajor == 5 && r->subsystemMinor == 0) {
        add_issue(r, SEV_INFO, "Subsystem version targets Windows 2000",
                   "MajorSubsystemVersion/MinorSubsystemVersion = 5.0, "
                   "matching Windows 2000 exactly. Good.");
    } else if (r->subsystemMajor < 5 || r->subsystemMajor == 0) {
        add_issue_fmt(r, SEV_NOTE, "Very old subsystem version field",
                       "Subsystem version %lu.%lu predates Windows 2000. "
                       "This is unusual for anything linked in the last 20 "
                       "years and may indicate hand-edited headers or an "
                       "extremely old toolchain; it is not itself a "
                       "problem, just worth noting.",
                       r->subsystemMajor, r->subsystemMinor);
    }

    /* Subsystem type */
    if (r->subsystem == IMAGE_SUBSYSTEM_WINDOWS_CE_GUI) {
        add_issue(r, SEV_FATAL, "Windows CE subsystem",
                   "This binary targets the Windows CE subsystem, not "
                   "desktop Windows. It will not run on Windows 2000 or any "
                   "desktop NT release.");
    } else if (r->subsystem != IMAGE_SUBSYSTEM_WINDOWS_GUI &&
               r->subsystem != IMAGE_SUBSYSTEM_WINDOWS_CUI &&
               r->subsystem != IMAGE_SUBSYSTEM_NATIVE &&
               !r->isDLL) {
        add_issue_fmt(r, SEV_WARN, "Uncommon subsystem for a desktop EXE",
                       "Subsystem = %u. Most desktop Windows 2000+ programs "
                       "are WINDOWS_GUI (2) or WINDOWS_CUI (3). This value "
                       "may still be valid (e.g. EFI or driver subsystems) "
                       "but is worth double-checking if this was meant to "
                       "be an ordinary desktop app.", r->subsystem);
    }

    /* Suspect / too-new APIs pulled from the import table */
    if (r->suspectApiCount > 0) {
        int i;
        DWORD worstMajor = 0, worstMinor = 0;
        for (i = 0; i < r->suspectApiCount; i++) {
            add_issue_fmt(r, SEV_FATAL, "Imports an API newer than Windows 2000",
                           "%s. Loading this binary on Windows 2000 will "
                           "fail at load time (STATUS_ENTRYPOINT_NOT_FOUND / "
                           "\"The procedure entry point ... could not be "
                           "located\") because this symbol was not exported "
                           "by that DLL until later. Either avoid the call, "
                           "resolve it dynamically via LoadLibrary + "
                           "GetProcAddress and fall back when it is absent, "
                           "or delay-load it.", r->suspectApis[i]);
        }
        (void)worstMajor; (void)worstMinor;
    }

    /* OS-version field sanity (rarely load-bearing but useful context) */
    if (r->osMajor > 5 || (r->osMajor == 5 && r->osMinor > 0)) {
        add_issue_fmt(r, SEV_NOTE, "OperatingSystemVersion field above 5.0",
                       "MajorOperatingSystemVersion/Minor = %lu.%lu. This "
                       "field is largely informational on modern loaders "
                       "but historically documented the minimum OS; if "
                       "Windows 2000 is a hard requirement, matching "
                       "subsystem version and OS version both to 5.0 is "
                       "the conventional approach.", r->osMajor, r->osMinor);
    }

    /* DllCharacteristics: modern mitigation flags that imply a Vista+ baseline */
    #ifndef IMAGE_DLLCHARACTERISTICS_NX_COMPAT
    #define IMAGE_DLLCHARACTERISTICS_NX_COMPAT 0x0100
    #endif
    #ifndef IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
    #define IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE 0x0040
    #endif
    #ifndef IMAGE_DLLCHARACTERISTICS_GUARD_CF
    #define IMAGE_DLLCHARACTERISTICS_GUARD_CF 0x4000
    #endif
    if (r->dllCharacteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF) {
        add_issue(r, SEV_NOTE, "Control Flow Guard enabled",
                   "CFG is a Windows 8.1+ mitigation. Windows 2000 simply "
                   "ignores this flag rather than refusing to load, so it "
                   "is informational only, not a compatibility blocker.");
    }
    if (r->dllCharacteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) {
        add_issue(r, SEV_INFO, "ASLR requested (DYNAMIC_BASE)",
                   "Windows 2000/XP predate ASLR and will load the image "
                   "at its PreferredBaseAddress instead of relocating it "
                   "randomly. Harmless, just not the security benefit the "
                   "flag implies on those systems.");
    }
    if (r->dllCharacteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) {
        add_issue(r, SEV_INFO, "NX/DEP-compatible flag set",
                   "The /NXCOMPAT flag was introduced with Windows XP "
                   "SP2 and has no meaning on plain Windows 2000, which "
                   "predates hardware Data Execution Prevention entirely. "
                   "The OS loader ignores the flag rather than rejecting "
                   "the image, so this is informational only.");
    }

    /* Manifest analysis */
    if (r->hasManifest && r->manifestRequestsWin6) {
        add_issue(r, SEV_WARN, "Manifest declares Vista+ supportedOS",
                   "The embedded manifest lists a <supportedOS> GUID that "
                   "corresponds to Windows Vista or later. On Windows "
                   "2000/XP this entry is silently ignored (those OSes "
                   "don't understand supportedOS), so it won't block "
                   "launch by itself, but it is a strong signal the binary "
                   "was built and tested only against Vista+ and may rely "
                   "on other Vista+ behaviour that DOES break silently.");
    }
    if (r->hasManifest && r->manifestRequestsUac) {
        add_issue(r, SEV_WARN, "Manifest requests a UAC execution level",
                   "requestedExecutionLevel is a Windows Vista+ concept. "
                   "Windows 2000/XP have no UAC and ignore this element, so "
                   "it is not fatal, but if the app was written assuming "
                   "UAC elevation prompts exist, features that depend on "
                   "that (e.g. assuming it's already running elevated "
                   "because 'the manifest asked for it') can misbehave "
                   "silently on pre-Vista systems.");
    }

    /* Linker version sanity */
    if (r->linkerMajor >= 14) {
        add_issue_fmt(r, SEV_NOTE, "Built with a modern toolchain",
                       "Linker version %lu.%lu corresponds to Visual Studio "
                       "2015 or later. Those toolchains default to linking "
                       "against Universal CRT (ucrtbase.dll / api-ms-win-* "
                       "forwarders), which does not exist on Windows "
                       "2000/XP/Vista/7 without the separately-installed "
                       "Universal CRT redistributable, and is not available "
                       "at all pre-Windows-XP-SP-something for the api-ms-* "
                       "forwarder DLLs. If this needs to run on Windows "
                       "2000, statically link the CRT (/MT) or use an older "
                       "toolset (v90/v100/v110 'XP-compatible' platform "
                       "toolset).", r->linkerMajor, r->linkerMinor);
    }

    /* No issues at all beyond informational -> say so explicitly */
    if (r->worstSeverity <= SEV_INFO) {
        add_issue(r, SEV_INFO, "No blocking compatibility issues found",
                   "Static analysis found nothing that would prevent this "
                   "binary from loading on Windows 2000. This does not "
                   "guarantee correct runtime behaviour - use the debugger "
                   "(-p/-n/-e) to catch logic bugs, only load-time/format "
                   "problems are caught by this scan.");
    }
}

/* ── Public entry point ──────────────────────────────────────────────────── */
int wd_compat_scan_file(const char *path, COMPAT_REPORT *report)
{
    HANDLE hFile;

    memset(report, 0, sizeof(*report));
    strncpy(report->filePath, path, MAX_PATH - 1);
    report->filePath[MAX_PATH - 1] = '\0';
    report->worstSeverity = SEV_INFO;

    hFile = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                         OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        add_issue_fmt(report, SEV_FATAL, "Cannot open file",
                       "CreateFile('%s') failed with error %lu.",
                       path, GetLastError());
        return 0;
    }

    parse_pe(hFile, report);
    CloseHandle(hFile);

    evaluate_findings(report);
    return 1;
}

/* ── Reporting helpers ────────────────────────────────────────────────────── */
const char *wd_compat_severity_name(int sev)
{
    switch (sev) {
    case SEV_FATAL: return "FATAL";
    case SEV_WARN:  return "WARN ";
    case SEV_NOTE:  return "NOTE ";
    default:        return "INFO ";
    }
}

void wd_compat_report_to_events(const COMPAT_REPORT *report, int severityFilter)
{
    char     buf[400];
    int      i;
    EVT_TYPE et;

    wd_push_sep();
    _snprintf(buf, sizeof(buf), "COMPATIBILITY SCAN: %s", report->filePath);
    wd_push_event(EVT_INFO, buf);

    if (report->isValidPE && report->optionalHeaderValid) {
        _snprintf(buf, sizeof(buf),
                  "  Machine=0x%04X  %s  Subsystem=%u (v%lu.%lu)  "
                  "OSVer=%lu.%lu  Linker=%lu.%lu  Imports=%d",
                  report->machine, report->is64Bit ? "PE32+" : "PE32",
                  report->subsystem, report->subsystemMajor, report->subsystemMinor,
                  report->osMajor, report->osMinor,
                  report->linkerMajor, report->linkerMinor,
                  report->importCount);
        wd_push_event(EVT_INFO, buf);
    } else if (report->isValidPE) {
        _snprintf(buf, sizeof(buf),
                  "  Machine=0x%04X  (header truncated past this point - "
                  "see issues below)", report->machine);
        wd_push_event(EVT_INFO, buf);
    }
    wd_push_sep();

    for (i = 0; i < report->issueCount; i++) {
        const COMPAT_ISSUE *iss = &report->issues[i];
        if (iss->severity < severityFilter) continue;

        switch (iss->severity) {
        case SEV_FATAL: et = EVT_FATAL; break;
        case SEV_WARN:  et = EVT_WARN;  break;
        case SEV_NOTE:  et = EVT_DLL;   break; /* cyan-ish, distinct from warn */
        default:        et = EVT_INFO; break;
        }

        _snprintf(buf, sizeof(buf), "[%s] %s",
                  wd_compat_severity_name(iss->severity), iss->title);
        wd_push_event(et, buf);
        wd_push_event(EVT_DBGSTR, iss->detail); /* dim, wraps as detail line */
    }

    wd_push_sep();
    _snprintf(buf, sizeof(buf), "Verdict: %s",
              report->worstSeverity == SEV_FATAL
                  ? "WILL NOT RUN on Windows 2000 as built"
              : report->worstSeverity == SEV_WARN
                  ? "May run but with degraded/undefined behaviour on Windows 2000"
              : "Compatible with Windows 2000 (no blocking issues found)");
    wd_push_event(report->worstSeverity == SEV_FATAL ? EVT_FATAL :
                  report->worstSeverity == SEV_WARN  ? EVT_WARN : EVT_OK, buf);
}
