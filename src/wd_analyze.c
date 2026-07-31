/*
 * wd_analyze.c -- WinDbg-style !analyze -v deep crash post-mortem
 *
 * wd_analyze_crash() produces a structured, multi-section crash report
 * pushed into the shared event ring so both the CLI and GUI display it.
 *
 * Three verbosity levels driven by the verbose / deepmode flags:
 *
 *   verbose=0, deepmode=0  ->  !analyze
 *   verbose=1, deepmode=0  ->  !analyze -v
 *   verbose=1, deepmode=1  ->  !analyze --deep
 *
 * C89, Windows 2000+ (_WIN32_WINNT 0x0500)
 */
#include "../include/wd_analyze.h"
#include "../include/wd_backend.h"
#include "../include/wd_events.h"
#include "../include/wd_deepsnap.h"
#include "../include/wd_debug.h"
#include "wd_disasm.h"

typedef HANDLE (WINAPI *PFN_OT)(DWORD, BOOL, DWORD);

/* ── Internal helpers ─────────────────────────────────────────────────── */

/* Resolve a single address into the most informative string available.
 * Writes to out.  Tags frame with [EXT] if from an external DLL,
 * or [RUNTIME] if the module was only resolved via the runtime module
 * table (not a static import). */
static void resolve_frame(DWORD addr, char *out, int outLen, int *isExternal)
{
    char    sym[192];
    DWORD   offset = 0;
    const char *modName;

    *isExternal = 0;

    /* Try DbgHelp PDB first */
    wd_sym_resolve(addr, sym, sizeof(sym));

    modName = wd_mod_resolve(addr, &offset);
    if (modName) {
        /* Classify: if the module name does not end with the main exe
         * we mark it [EXT].  We do a simple suffix check: if any path
         * separator is followed by a DLL extension it's external. */
        const char *p = modName;
        const char *dot = NULL;
        while (*p) { if (*p == '.') dot = p; p++; }
        if (dot && (_stricmp(dot, ".dll") == 0 || _stricmp(dot, ".ocx") == 0)) {
            *isExternal = 1;
        }

        /* If sym already contains the module prefix (DbgHelp added it), just use sym */
        if (sym[0] != '\0' && sym[0] != '0') {
            _snprintf(out, outLen, "%s%s",
                sym, *isExternal ? " [EXT]" : "");
        } else {
            /* Basename only for display */
            const char *last = modName;
            const char *q = modName;
            while (*q) { if (*q == '\\' || *q == '/') last = q + 1; q++; }
            _snprintf(out, outLen, "%s+0x%lX [RUNTIME]%s",
                last, offset, *isExternal ? " [EXT]" : "");
        }
    } else {
        /* Completely unresolved */
        if (sym[0] != '\0' && sym[0] != '0') {
            _snprintf(out, outLen, "%s [RUNTIME]", sym);
        } else {
            _snprintf(out, outLen, "(unresolved)");
        }
    }
}

/* VirtualQueryEx wrapper — describe a memory region in human-readable form */
static void describe_memory_region(HANDLE hProc, DWORD addr, char *out, int outLen)
{
    MEMORY_BASIC_INFORMATION mbi;
    const char *state, *type, *protect;

    out[0] = '\0';
    if (!VirtualQueryEx(hProc, (LPCVOID)(DWORD_PTR)addr, &mbi, sizeof(mbi))) {
        _snprintf(out, outLen, "(VirtualQueryEx failed: error %lu)", GetLastError());
        return;
    }

    switch (mbi.State) {
    case MEM_COMMIT:  state = "COMMIT";  break;
    case MEM_RESERVE: state = "RESERVE"; break;
    case MEM_FREE:    state = "FREE";    break;
    default:          state = "?";       break;
    }

    switch (mbi.Type) {
    case MEM_IMAGE:   type = "IMAGE";   break;
    case MEM_MAPPED:  type = "MAPPED";  break;
    case MEM_PRIVATE: type = "PRIVATE"; break;
    default:          type = "?";       break;
    }

    switch (mbi.Protect & ~(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE)) {
    case PAGE_NOACCESS:          protect = "NOACCESS";          break;
    case PAGE_READONLY:          protect = "READONLY";          break;
    case PAGE_READWRITE:         protect = "READWRITE";         break;
    case PAGE_WRITECOPY:         protect = "WRITECOPY";         break;
    case PAGE_EXECUTE:           protect = "EXECUTE";           break;
    case PAGE_EXECUTE_READ:      protect = "EXECUTE_READ";      break;
    case PAGE_EXECUTE_READWRITE: protect = "EXECUTE_READWRITE"; break;
    case PAGE_EXECUTE_WRITECOPY: protect = "EXECUTE_WRITECOPY"; break;
    default:                     protect = "?";                 break;
    }

    _snprintf(out, outLen,
        "state=%s type=%s protect=%s%s base=0x%08lX size=0x%lX",
        state, type, protect,
        (mbi.Protect & PAGE_GUARD)   ? "+GUARD"   : "",
        (DWORD)(DWORD_PTR)mbi.BaseAddress,
        (DWORD)mbi.RegionSize);
}

static int recursive_find_file(const char *searchDir, const char *targetFileName, char *outPath, int maxOut, int depth)
{
    WIN32_FIND_DATAA fd;
    HANDLE hFind;
    char pattern[MAX_PATH];

    if (depth > 12) return 0; /* max recursion depth limit */

    _snprintf(pattern, sizeof(pattern), "%s\\*", searchDir);
    hFind = FindFirstFileA(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return 0;

    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            char subDir[MAX_PATH];
            _snprintf(subDir, sizeof(subDir), "%s\\%s", searchDir, fd.cFileName);
            if (recursive_find_file(subDir, targetFileName, outPath, maxOut, depth + 1)) {
                FindClose(hFind);
                return 1;
            }
        } else {
            if (_stricmp(fd.cFileName, targetFileName) == 0) {
                _snprintf(outPath, maxOut, "%s\\%s", searchDir, fd.cFileName);
                FindClose(hFind);
                return 1;
            }
        }
    } while (FindNextFileA(hFind, &fd));

    FindClose(hFind);
    return 0;
}

static int find_source_file(const char *origPath, const char *srcSearchPath, char *outPath, int maxOut)
{
    FILE *f;
    const char *filename;
    const char *p;

    /* 1. Direct path check */
    f = fopen(origPath, "r");
    if (f) {
        fclose(f);
        strncpy(outPath, origPath, maxOut - 1);
        outPath[maxOut - 1] = '\0';
        return 1;
    }

    if (!srcSearchPath || srcSearchPath[0] == '\0') return 0;

    /* Extract filename from origPath */
    filename = origPath;
    p = origPath;
    while (*p) {
        if (*p == '\\' || *p == '/') filename = p + 1;
        p++;
    }

    /* 2. Direct join check */
    _snprintf(outPath, maxOut, "%s\\%s", srcSearchPath, filename);
    f = fopen(outPath, "r");
    if (f) { fclose(f); return 1; }

    /* 3. Join with \src\ */
    _snprintf(outPath, maxOut, "%s\\src\\%s", srcSearchPath, filename);
    f = fopen(outPath, "r");
    if (f) { fclose(f); return 1; }

    /* 4. Recursive deep search inside srcSearchPath directory tree */
    return recursive_find_file(srcSearchPath, filename, outPath, maxOut, 0);
}

static void wd_display_source_code(const char *filePath, DWORD lineNum)
{
    FILE *f;
    char  lineBuf[256];
    DWORD currentLine = 1;
    DWORD startLine;
    DWORD endLine;

    f = fopen(filePath, "r");
    if (!f) return;

    startLine = (lineNum > 3) ? lineNum - 3 : 1;
    endLine   = lineNum + 3;

    wd_push_event(EVT_INFO, "--- Source Code ---");
    {
        char header[512];
        _snprintf(header, sizeof(header), "  Source: %s : line %lu", filePath, lineNum);
        wd_push_event(EVT_INFO, header);
    }

    while (fgets(lineBuf, sizeof(lineBuf), f)) {
        if (currentLine >= startLine && currentLine <= endLine) {
            char *p = lineBuf;
            while (*p) {
                if (*p == '\n' || *p == '\r') { *p = '\0'; break; }
                p++;
            }
            {
                char formatted[320];
                _snprintf(formatted, sizeof(formatted), "  %s%4lu: %s",
                          (currentLine == lineNum) ? "> " : "  ",
                          currentLine, lineBuf);
                wd_push_event(EVT_INFO, formatted);
            }
        }
        if (currentLine > endLine) break;
        currentLine++;
    }
    fclose(f);
}

/* Walk EBP chain for a given process / thread context.
 * Pushes results as EVT_INFO events.
 * Returns number of frames emitted. */
static int walk_ebp_chain(HANDLE hProc, CONTEXT *ctx, int maxFrames,
                           const char *header)
{
    DWORD   ebp, retAddr;
    SIZE_T  nr;
    int     depth, isExt;
    char    resolved[256];
    char    buf[400];

    wd_push_event(EVT_INFO, header);

    /* Frame 0: EIP */
    resolve_frame((DWORD)ctx->Eip, resolved, sizeof(resolved), &isExt);
    _snprintf(buf, sizeof(buf), "  #00  0x%08lX  %s", (DWORD)ctx->Eip, resolved);
    wd_push_event(EVT_INFO, buf);

    ebp = ctx->Ebp;
    for (depth = 1; depth < maxFrames; depth++) {
        if (ebp == 0 || ebp == 0xFFFFFFFF) break;
        if (ebp & 3) {
            wd_push_event(EVT_WARN,
                "  ... EBP misaligned — stack may be corrupt, stopping walk");
            break;
        }

        /* Read return address (EBP+4) */
        if (!ReadProcessMemory(hProc,
                (LPCVOID)(DWORD_PTR)(ebp + 4),
                &retAddr, 4, &nr) || nr != 4) break;
        if (retAddr == 0) break;

        resolve_frame(retAddr, resolved, sizeof(resolved), &isExt);
        _snprintf(buf, sizeof(buf), "  #%02d  0x%08lX  %s", depth, retAddr, resolved);
        wd_push_event(EVT_INFO, buf);

        /* Read saved EBP (EBP+0) */
        if (!ReadProcessMemory(hProc,
                (LPCVOID)(DWORD_PTR)ebp,
                &ebp, 4, &nr) || nr != 4) break;
    }

    return depth;
}

/* ── Exception name lookup (mirrors wd_backend.c) ─────────────────────── */
static const char *exception_name(DWORD code)
{
    const EX_INFO *ei = wd_find_exception(code);
    return ei ? ei->name : "(unknown exception)";
}

static const char *exception_cause(DWORD code)
{
    const EX_INFO *ei = wd_find_exception(code);
    return ei ? ei->cause : "unknown cause";
}

/* ── AV deep-dive ─────────────────────────────────────────────────────── */
static void analyze_av_deep(HANDLE hProc, EXCEPTION_RECORD *er)
{
    DWORD_PTR op   = er->ExceptionInformation[0];
    DWORD_PTR addr = er->ExceptionInformation[1];
    char region[256];
    char buf[512];
    const char *opname = (op == 0) ? "READ" : (op == 1) ? "WRITE" : "EXECUTE(DEP)";
    const char *diag;

    if (addr == 0)
        diag = "NULL pointer dereference";
    else if (addr < 0x10000)
        diag = "near-NULL (likely offset from NULL base pointer)";
    else if (op == 8)
        diag = "DEP: execution of non-executable page (shellcode / JIT region)";
    else if (addr > 0x7FFF0000)
        diag = "kernel-space address from user mode (wild pointer / stack smash)";
    else if (op == 0)
        diag = "read from invalid address (use-after-free / dangling pointer)";
    else
        diag = "write to invalid address (buffer overflow / write to read-only)";

    _snprintf(buf, sizeof(buf),
        "  Operation : %s at 0x%08IX", opname, addr);
    wd_push_event(EVT_WARN, buf);

    _snprintf(buf, sizeof(buf),
        "  Diagnosis : %s", diag);
    wd_push_event(EVT_WARN, buf);

    describe_memory_region(hProc, (DWORD)addr, region, sizeof(region));
    _snprintf(buf, sizeof(buf), "  Region    : %s", region);
    wd_push_event(EVT_INFO, buf);

    /* Also describe the page where EIP lives (to catch DEP violations) */
    if (op == 8) {
        describe_memory_region(hProc, (DWORD)addr, region, sizeof(region));
        _snprintf(buf, sizeof(buf), "  Exec page : %s", region);
        wd_push_event(EVT_INFO, buf);
    }
}

/* ── Root-cause heuristic ─────────────────────────────────────────────── */
static void emit_root_cause(DWORD code, EXCEPTION_RECORD *er,
                             CONTEXT *ctx)
{
    char buf[384];
    const char *cause = NULL;

    switch (code) {
    case 0xC0000005: /* ACCESS_VIOLATION */
        if (er && er->NumberParameters >= 2) {
            DWORD_PTR op   = er->ExceptionInformation[0];
            DWORD_PTR addr = er->ExceptionInformation[1];
            if (addr == 0)
                cause = "NULL pointer dereference — a pointer was not initialised before use.";
            else if (addr < 0x10000)
                cause = "Near-NULL dereference — struct field access through a NULL base pointer.";
            else if (op == 8)
                cause = "DEP violation — code was executed in a data page. Possible buffer overrun into the stack or heap corrupting a return address.";
            else if (addr > 0x7FFF0000)
                cause = "Kernel-range address accessed in user mode — severe stack corruption or wild pointer.";
            else if (op == 1)
                cause = "Write AV — buffer overflow, write past end of allocation, or write to read-only section.";
            else
                cause = "Read AV — use-after-free, dangling pointer, or uninitialized pointer read.";
        } else {
            cause = "Access violation with incomplete exception information.";
        }
        break;

    case 0xC0000094: /* INTEGER_DIVIDE_BY_ZERO */
        cause = "Integer division by zero — check divisor before divide operations.";
        break;

    case 0xC00000FD: /* STACK_OVERFLOW */
        cause = "Stack overflow — infinite or very deep recursion, or extremely large stack allocation.";
        break;

    case 0xC000001D: /* ILLEGAL_INSTRUCTION */
        cause = "Illegal instruction — corrupted code section, CPU mismatch, or execution jumped into data.";
        break;

    case 0xC0000096: /* PRIVILEGED_INSTRUCTION */
        cause = "Privileged instruction in user mode — likely jumped into a kernel stub or corrupt code.";
        break;

    case 0xC000008C: /* ARRAY_BOUNDS_EXCEEDED */
        cause = "Array bounds exceeded — hardware bounds check fired (rare on x86 without /GS or bounds checking).";
        break;

    case 0x80000003: /* BREAKPOINT */
        cause = "Explicit software breakpoint (INT3) — either a developer assertion or an injected debug break.";
        break;

    case 0xC0000135: /* DLL_NOT_FOUND */
        cause = "A required DLL was not found. Check that all dependencies are present alongside the executable.";
        break;

    case 0xC0000142: /* DLL_INIT_FAILED */
        cause = "DLL initialisation failed (DllMain returned FALSE). A dependency may have missing resources or version conflicts.";
        break;

    default:
        break;
    }

    wd_push_event(EVT_INFO, "--- Root Cause Heuristic ---");
    if (cause) {
        _snprintf(buf, sizeof(buf), "  %s", cause);
        wd_push_event(EVT_WARN, buf);
    } else {
        _snprintf(buf, sizeof(buf),
            "  Exception 0x%08lX: %s", code, exception_cause(code));
        wd_push_event(EVT_WARN, buf);
    }

    /* Stack-region check: if EIP is near ESP, suggest stack corruption */
    if (ctx) {
        DWORD eip = (DWORD)ctx->Eip;
        DWORD esp = ctx->Esp;
        if (eip >= esp && eip < esp + 0x10000) {
            wd_push_event(EVT_FATAL,
                "  WARNING: EIP is within the stack region — strong indicator of"
                " stack buffer overflow corrupting the return address!");
        }
    }
}

/* ─────────────────────────────────────────────────────────────────────── */
/* PUBLIC API                                                              */
/* ─────────────────────────────────────────────────────────────────────── */

void wd_analyze_crash(HANDLE hProc,
                      CONTEXT *ctx,
                      EXCEPTION_RECORD *er,
                      int verbose,
                      int deepmode)
{
    char buf[512];
    DWORD code = er ? er->ExceptionCode : 0;

    /* Initialize DbgHelp on-demand at crash/analysis time */
    wd_dbghelp_load(hProc);

    /* ═══════════════════════════════════════════════════════════════════ */
    wd_push_sep();
    wd_push_event(EVT_FATAL,
        "══════════════════ CRASH ANALYSIS ══════════════════");
    _snprintf(buf, sizeof(buf),
        "  Mode: %s",
        deepmode ? "!analyze --deep  (verbose + execution snapshot)" :
        (verbose ? "!analyze -v  (verbose)"                         :
                   "!analyze  (basic)"));
    wd_push_event(EVT_INFO, buf);
    wd_push_sep();

    /* ── 1. Exception banner ──────────────────────────────────────────── */
    wd_push_event(EVT_INFO, "--- Exception ---");
    if (er) {
        char sym[256];
        wd_sym_resolve((DWORD)(DWORD_PTR)er->ExceptionAddress, sym, sizeof(sym));
        _snprintf(buf, sizeof(buf),
            "  Code    : 0x%08lX  %s", code, exception_name(code));
        wd_push_event(EVT_FATAL, buf);
        _snprintf(buf, sizeof(buf),
            "  Address : 0x%08IX  %s",
            (DWORD_PTR)er->ExceptionAddress, sym);
        wd_push_event(EVT_FATAL, buf);
        _snprintf(buf, sizeof(buf),
            "  Flags   : 0x%08lX  (%s)",
            er->ExceptionFlags,
            (er->ExceptionFlags & EXCEPTION_NONCONTINUABLE)
                ? "NONCONTINUABLE" : "continuable");
        wd_push_event(EVT_INFO, buf);

        if (er->ExceptionRecord) {
            wd_push_event(EVT_INFO, "  (has nested exception record)");
        }
    } else {
        wd_push_event(EVT_WARN, "  No EXCEPTION_RECORD available.");
    }

    /* ── 2. Faulting instruction disassembly ──────────────────────────── */
    if (ctx && hProc) {
        BYTE   codeBuf[16];
        SIZE_T nr;
        char   disMsg[256];
        char   hexStr[64];
        int    insLen, h;

        wd_push_event(EVT_INFO, "--- Faulting Instruction ---");
        if (ReadProcessMemory(hProc,
                (LPCVOID)(DWORD_PTR)ctx->Eip,
                codeBuf, sizeof(codeBuf), &nr) && nr > 0) {
            insLen = wd_disassemble(codeBuf, (DWORD_PTR)ctx->Eip,
                                    disMsg, sizeof(disMsg));
            hexStr[0] = '\0';
            for (h = 0; h < insLen && h < 8; h++) {
                char tmp[8];
                sprintf(tmp, "%02X ", codeBuf[h]);
                strcat(hexStr, tmp);
            }
            _snprintf(buf, sizeof(buf),
                "  0x%08lX  %-24s  %s",
                (DWORD)ctx->Eip, hexStr, disMsg);
            wd_push_event(EVT_FATAL, buf);
        } else {
            _snprintf(buf, sizeof(buf),
                "  Cannot read bytes at EIP 0x%08lX (inaccessible memory)",
                (DWORD)ctx->Eip);
            wd_push_event(EVT_WARN, buf);
        }

        /* Also show the page attributes of EIP */
        {
            char region[256];
            describe_memory_region(hProc, (DWORD)ctx->Eip, region, sizeof(region));
            _snprintf(buf, sizeof(buf), "  EIP page  : %s", region);
            wd_push_event(EVT_INFO, buf);
        }

        /* Try to resolve source file and line info, and show source context if found.
         * If the faulting instruction (EIP) has no source info (e.g., inside a system DLL),
         * walk the EBP frame chain backwards to find the first caller frame that does. */
        {
            char  sourceFile[MAX_PATH];
            DWORD lineNum = 0;
            DWORD targetAddr = (DWORD)ctx->Eip;
            int resolvedSrc = 0;

            if (wd_sym_resolve_line(targetAddr, sourceFile, sizeof(sourceFile), &lineNum)) {
                resolvedSrc = 1;
            } else {
                /* Walk the stack frames using EBP chain */
                DWORD ebpVal = ctx->Ebp;
                DWORD retAddrVal;
                SIZE_T nrRead;
                int depthWalk;

                for (depthWalk = 1; depthWalk < 32; depthWalk++) {
                    if (ebpVal == 0 || ebpVal == 0xFFFFFFFF || (ebpVal & 3)) break;
                    if (!ReadProcessMemory(hProc, (LPCVOID)(DWORD_PTR)(ebpVal + 4), &retAddrVal, 4, &nrRead) || nrRead != 4) break;
                    if (retAddrVal == 0) break;

                    if (wd_sym_resolve_line(retAddrVal, sourceFile, sizeof(sourceFile), &lineNum)) {
                        targetAddr = retAddrVal;
                        resolvedSrc = 1;
                        break;
                    }

                    if (!ReadProcessMemory(hProc, (LPCVOID)(DWORD_PTR)ebpVal, &ebpVal, 4, &nrRead) || nrRead != 4) break;
                }
            }

            if (resolvedSrc) {
                char resolvedPath[MAX_PATH];
                if (find_source_file(sourceFile, wd_get_src_path(), resolvedPath, sizeof(resolvedPath))) {
                    wd_display_source_code(resolvedPath, lineNum);
                }
            }
        }
    }

    /* ── 3. Register dump ────────────────────────────────────────────── */
    if (ctx) {
        wd_push_event(EVT_INFO, "--- Registers ---");
        _snprintf(buf, sizeof(buf),
            "  EAX=%08lX  EBX=%08lX  ECX=%08lX  EDX=%08lX",
            ctx->Eax, ctx->Ebx, ctx->Ecx, ctx->Edx);
        wd_push_event(EVT_INFO, buf);
        _snprintf(buf, sizeof(buf),
            "  ESI=%08lX  EDI=%08lX  ESP=%08lX  EBP=%08lX",
            ctx->Esi, ctx->Edi, ctx->Esp, ctx->Ebp);
        wd_push_event(EVT_INFO, buf);
        _snprintf(buf, sizeof(buf),
            "  EIP=%08lX  EFL=%08lX",
            ctx->Eip, ctx->EFlags);
        wd_push_event(EVT_INFO, buf);
        _snprintf(buf, sizeof(buf),
            "  CS=%04X  DS=%04X  ES=%04X  FS=%04X  GS=%04X  SS=%04X",
            ctx->SegCs, ctx->SegDs, ctx->SegEs,
            ctx->SegFs, ctx->SegGs, ctx->SegSs);
        wd_push_event(EVT_INFO, buf);
    }

    /* ── 4. AV deep-dive ────────────────────────────────────────────── */
    if (er && code == 0xC0000005 && er->NumberParameters >= 2) {
        wd_push_event(EVT_INFO, "--- Access Violation Details ---");
        analyze_av_deep(hProc, er);
    }

    /* ── 5. Call stack — faulting thread (64 frames) ─────────────────── */
    if (ctx && hProc) {
        walk_ebp_chain(hProc, ctx, 64, "--- Call Stack (faulting thread) ---");
    }

    /* ── 6. Root-cause heuristic ─────────────────────────────────────── */
    emit_root_cause(code, er, ctx);

    /* ── 7. All-threads stack dump (verbose only) ─────────────────────── */
    if (verbose) {
        DWORD faultTid = GetCurrentThreadId(); /* best we can do without tid param */
        wd_analyze_thread_list(hProc, faultTid);
    }

    /* ── 8. Loaded module list (verbose only) ─────────────────────────── */
    if (verbose) {
        int   modCount = wd_mod_count();
        DWORD dummy;

        wd_push_event(EVT_INFO, "--- Loaded Modules ---");
        if (modCount == 0) {
            wd_push_event(EVT_INFO, "  (module table is empty)");
        } else {
            /* Walk addresses 0..modCount-1 — we use wd_mod_resolve on known
             * bases.  Since we don't have a public iterator we scan a wide
             * range of plausible bases and collect unique results. */
            const char *lastName = NULL;
            DWORD base;
            int   listed = 0;

            /* User-space DLL bases typically start at 0x70000000 or 0x10000000.
             * We probe in 64 KB increments across the full user-space range. */
            for (base = 0x00400000; base < 0x7FFF0000 && listed < modCount; base += 0x10000) {
                const char *mn = wd_mod_resolve(base, &dummy);
                if (mn && mn != lastName) {
                    /* Check that this base is actually the module base */
                    DWORD modOffset2;
                    const char *mn2 = wd_mod_resolve(base, &modOffset2);
                    if (mn2 && modOffset2 < 0x10000) { /* close enough to base */
                        _snprintf(buf, sizeof(buf),
                            "  0x%08lX  %s", base, mn);
                        wd_push_event(EVT_DLL, buf);
                        lastName = mn;
                        listed++;
                    }
                }
            }
            if (listed == 0) {
                wd_push_event(EVT_INFO, "  (no modules resolved in probe range)");
            }
        }
    }

    /* ── 9. Execution snapshot replay (deepmode only) ────────────────── */
    if (deepmode) {
        wd_push_event(EVT_INFO, "--- Pre-Crash Execution Snapshot ---");
        wd_snap_dump_before_crash(256);
    }

    /* ── Footer ──────────────────────────────────────────────────────── */
    wd_push_sep();
    _snprintf(buf, sizeof(buf),
        "══════════ END CRASH ANALYSIS  |  exception=0x%08lX ══════════",
        code);
    wd_push_event(EVT_FATAL, buf);
    wd_push_sep();

    /* Unload DbgHelp after analysis is complete */
    wd_dbghelp_unload();
}

/* ── wd_analyze_thread_list ───────────────────────────────────────────── */
void wd_analyze_thread_list(HANDLE hProc, DWORD skipTid)
{
    HANDLE        snap;
    THREADENTRY32 te;
    DWORD         pid;
    int           count = 0;
    char          buf[256];
    PFN_OT        pfnOT;

    pfnOT = (PFN_OT)GetProcAddress(GetModuleHandleA("kernel32.dll"), "OpenThread");
    if (!pfnOT) {
        wd_push_event(EVT_WARN,
            "  OpenThread not available on this OS — cannot enumerate thread stacks.");
        return;
    }

    wd_push_event(EVT_INFO, "--- All Threads Stack Dump ---");

    /* Use the global target PID from the active debugging session */
    pid = wd_targetPid;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        wd_push_event(EVT_WARN, "  CreateToolhelp32Snapshot(SNAPTHREAD) failed.");
        return;
    }

    te.dwSize = sizeof(te);
    if (!Thread32First(snap, &te)) {
        CloseHandle(snap);
        return;
    }

    do {
        HANDLE  hThread;
        CONTEXT tctx;

        /* If we know the PID, filter; otherwise accept all */
        if (pid != 0 && te.th32OwnerProcessID != pid) continue;
        if (te.th32ThreadID == skipTid) continue;

        hThread = pfnOT(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME,
                        FALSE, te.th32ThreadID);
        if (!hThread) continue;

        /* Suspend to safely capture context */
        SuspendThread(hThread);

        tctx.ContextFlags = CONTEXT_FULL;
        if (GetThreadContext(hThread, &tctx)) {
            _snprintf(buf, sizeof(buf),
                "  Thread TID=0x%08lX  EIP=0x%08lX  ESP=0x%08lX",
                te.th32ThreadID, tctx.Eip, tctx.Esp);
            wd_push_event(EVT_INFO, buf);

            walk_ebp_chain(hProc, &tctx, 32,
                "    --- Thread Call Stack ---");
            count++;
        }

        ResumeThread(hThread);
        CloseHandle(hThread);

    } while (Thread32Next(snap, &te));

    CloseHandle(snap);

    if (count == 0) {
        wd_push_event(EVT_INFO,
            "  (no other threads found or all threads inaccessible)");
    } else {
        _snprintf(buf, sizeof(buf),
            "  --- %d additional thread(s) analyzed ---", count);
        wd_push_event(EVT_INFO, buf);
    }
}
