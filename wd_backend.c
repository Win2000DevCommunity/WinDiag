/*
 * wd_backend.c — exception decoding, module tracking, symbol resolution
 */
#include "../include/wd_backend.h"

/* ═══ Exception table ═══════════════════════════════════════════════════ */
static EX_INFO g_exTable[] = {
    { 0xC0000005, "ACCESS_VIOLATION",
      "The process tried to read/write memory it does not own. Root causes: "
      "NULL pointer dereference, buffer overflow, use-after-free, bad "
      "pointer cast, stack corruption, or uninitialized pointer." },
    { 0xC0000034, "OBJECT_NAME_NOT_FOUND",
      "A requested object (file, registry key, device) was not found. "
      "Root causes: missing DLL dependency, wrong install path, wrong "
      "registry entry." },
    { 0xC000007B, "STATUS_INVALID_IMAGE_FORMAT",
      "An EXE or DLL has an invalid or incompatible PE format. Root causes: "
      "64-bit DLL loaded into 32-bit process (or vice versa), corrupted "
      "binary, wrong architecture, or truncated download." },
    { 0xC0000096, "PRIVILEGED_INSTRUCTION",
      "The CPU executed a privileged instruction in user mode. Root causes: "
      "bug in a custom DLL using ring-0 instructions, corrupted code." },
    { 0xC00000FD, "STACK_OVERFLOW",
      "The thread's stack was exhausted. Root causes: infinite recursion, "
      "very large stack allocations, or stack-consuming callbacks (e.g. "
      "WndProc -> message -> WndProc loop)." },
    { 0xC0000409, "STACK_BUFFER_OVERRUN",
      "Security cookie check failed - stack smashing detected. Root cause: "
      "buffer overflow in a local variable (/GS cookie mismatch)." },
    { 0xC000001D, "ILLEGAL_INSTRUCTION",
      "An undefined CPU opcode was executed. Root causes: SSE/AVX "
      "instruction on a CPU that lacks it, corrupted code, or a function "
      "pointer pointing to data instead of code." },
    { 0xC0000025, "NONCONTINUABLE_EXCEPTION",
      "An exception occurred inside an exception handler (double fault). "
      "Root causes: corrupt stack in SEH chain, buggy filter/handler "
      "function." },
    { 0xC0000135, "DLL_NOT_FOUND",
      "A required DLL could not be located. Root causes: missing "
      "redistributable package, wrong PATH, side-by-side manifest "
      "mismatch, or DLL placed in the wrong directory." },
    { 0xC0000138, "ORDINAL_NOT_FOUND",
      "A DLL export was requested by ordinal and not found. Root causes: "
      "wrong DLL version installed, custom DLL missing an export, or the "
      "linker used the wrong import library." },
    { 0xC000013A, "CONTROL_C_EXIT",
      "The process was terminated by Ctrl+C or Ctrl+Break." },
    { 0xC0000142, "DLL_INIT_FAILED",
      "DllMain returned FALSE during process attach. Root causes: DLL "
      "constructor crashed, missing dependency of the DLL, or the DLL "
      "called forbidden functions during DLL_PROCESS_ATTACH (e.g. "
      "LoadLibrary inside DllMain causing a loader-lock deadlock)." },
    { 0x80000001, "GUARD_PAGE",
      "A guard page was accessed (stack growth probe or page guard trip)." },
    { 0x80000002, "DATATYPE_MISALIGNMENT",
      "Unaligned memory access on a CPU that requires alignment. Root "
      "causes: casting pointers between misaligned structs, RISC-style "
      "code ported without adjustment." },
    { 0x80000003, "BREAKPOINT",
      "A hard-coded breakpoint (INT 3) was hit. Root causes: assert() or "
      "DebugBreak() left in a release build, debug CRT abort." },
    { 0x80000004, "SINGLE_STEP",
      "Single-step trap (hardware debug register or TF flag)." },
    { 0xE06D7363, "CPP_EXCEPTION",
      "An unhandled C++ exception (throw without matching catch). Root "
      "causes: exception thrown in a destructor, missing catch(...), or "
      "an exception thrown across a DLL boundary with an incompatible "
      "runtime." },
    { 0xC0000374, "HEAP_CORRUPTION",
      "The heap manager detected corruption. Root causes: double-free, "
      "write past the end of a heap block, freeing a stack pointer, or "
      "use-after-free." },
};
#define N_EX_TABLE WD_ARRAY_LEN(g_exTable)

const EX_INFO *wd_find_exception(DWORD code)
{
    unsigned i;
    for (i = 0; i < N_EX_TABLE; i++)
        if (g_exTable[i].code == code)
            return &g_exTable[i];
    return NULL;
}

/* ═══ Module table ═══════════════════════════════════════════════════════ */
static MOD_ENT g_mods[MAX_MODS];
static int     g_modN = 0;

void wd_mod_reset(void) { g_modN = 0; }

void wd_mod_add(DWORD base, DWORD size, const char *name)
{
    int i;
    if (g_modN >= MAX_MODS) return;
    for (i = 0; i < g_modN; i++)
        if (g_mods[i].base == base) return;
    g_mods[g_modN].base = base;
    g_mods[g_modN].size = size;
    strncpy(g_mods[g_modN].name, name, MAX_PATH - 1);
    g_mods[g_modN].name[MAX_PATH - 1] = '\0';
    g_modN++;
}

const char *wd_mod_resolve(DWORD addr, DWORD *offset)
{
    int i;
    for (i = 0; i < g_modN; i++) {
        if (addr >= g_mods[i].base && addr < g_mods[i].base + g_mods[i].size) {
            if (offset) *offset = addr - g_mods[i].base;
            return g_mods[i].name;
        }
    }
    if (offset) *offset = addr;
    return "unknown";
}

int wd_mod_count(void) { return g_modN; }

void wd_mod_snapshot(DWORD pid)
{
    HANDLE snap;
    MODULEENTRY32 me;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);
    if (snap == INVALID_HANDLE_VALUE) return;

    me.dwSize = sizeof(me);
    if (Module32First(snap, &me)) {
        do {
            wd_mod_add((DWORD)(DWORD_PTR)me.modBaseAddr,
                       me.modBaseSize, me.szExePath);
        } while (Module32Next(snap, &me));
    }
    CloseHandle(snap);
}

/* ═══ DbgHelp (optional symbol engine) ═══════════════════════════════════ */
typedef BOOL  (WINAPI *PFN_SymInitialize)(HANDLE, LPCSTR, BOOL);
typedef BOOL  (WINAPI *PFN_SymCleanup)(HANDLE);
typedef BOOL  (WINAPI *PFN_SymGetSymFromAddr)(HANDLE, DWORD, PDWORD, void *);
typedef DWORD (WINAPI *PFN_SymGetOptions)(void);
typedef DWORD (WINAPI *PFN_SymSetOptions)(DWORD);

typedef struct {
    DWORD SizeOfStruct;
    DWORD Address;
    DWORD Size;
    DWORD Flags;
    DWORD MaxNameLength;
    CHAR  Name[256];
} MY_SYMBOL;

static HMODULE               g_hDbgHelp   = NULL;
static PFN_SymInitialize     g_SymInit    = NULL;
static PFN_SymCleanup        g_SymCleanup = NULL;
static PFN_SymGetSymFromAddr g_SymAddr    = NULL;
static PFN_SymGetOptions     g_SymGetOpts = NULL;
static PFN_SymSetOptions     g_SymSetOpts = NULL;
static HANDLE                g_symProc    = NULL;
static int                   g_symAvail   = 0;

void wd_dbghelp_load(HANDLE hProcess)
{
    g_symProc = hProcess;
    g_hDbgHelp = LoadLibraryA("dbghelp.dll");
    if (!g_hDbgHelp) return;

    g_SymInit    = (PFN_SymInitialize)    GetProcAddress(g_hDbgHelp, "SymInitialize");
    g_SymCleanup = (PFN_SymCleanup)       GetProcAddress(g_hDbgHelp, "SymCleanup");
    g_SymAddr    = (PFN_SymGetSymFromAddr)GetProcAddress(g_hDbgHelp, "SymGetSymFromAddr");
    g_SymGetOpts = (PFN_SymGetOptions)    GetProcAddress(g_hDbgHelp, "SymGetOptions");
    g_SymSetOpts = (PFN_SymSetOptions)    GetProcAddress(g_hDbgHelp, "SymSetOptions");

    if (g_SymInit && g_SymAddr && g_symProc) {
        if (g_SymGetOpts && g_SymSetOpts) {
            DWORD opts = g_SymGetOpts();
            opts |= 0x4; /* SYMOPT_DEFERRED_LOADS */
            g_SymSetOpts(opts);
        }
        if (g_SymInit(g_symProc, NULL, TRUE))
            g_symAvail = 1;
    }
}

void wd_dbghelp_unload(void)
{
    if (g_symAvail && g_SymCleanup && g_symProc)
        g_SymCleanup(g_symProc);
    if (g_hDbgHelp)
        FreeLibrary(g_hDbgHelp);
    g_hDbgHelp = NULL;
    g_SymInit = NULL; g_SymCleanup = NULL; g_SymAddr = NULL;
    g_SymGetOpts = NULL; g_SymSetOpts = NULL;
    g_symProc = NULL;
    g_symAvail = 0;
}

int wd_dbghelp_available(void) { return g_symAvail; }

void wd_sym_resolve(DWORD addr, char *out, int outLen)
{
    DWORD       offset = 0;
    const char *mod    = wd_mod_resolve(addr, &offset);

    if (outLen <= 0) return;

    if (g_symAvail && g_SymAddr) {
        MY_SYMBOL sym;
        DWORD     disp = 0;
        memset(&sym, 0, sizeof(sym));
        sym.SizeOfStruct  = sizeof(sym);
        sym.MaxNameLength = 255;
        if (g_SymAddr(g_symProc, addr, &disp, &sym)) {
            _snprintf(out, outLen - 1, "%s!%s+0x%lx", mod, sym.Name, disp);
            out[outLen - 1] = '\0';
            return;
        }
    }
    _snprintf(out, outLen - 1, "%s+0x%lx", mod, offset);
    out[outLen - 1] = '\0';
}

/* ═══ PE header probe (shared by debug loop + compat scanner) ═══════════ */
int wd_pe_probe(HANDLE hProcess, LPVOID base, DWORD *outSize, WORD *outMachine)
{
    IMAGE_DOS_HEADER dh;
    IMAGE_NT_HEADERS nh;
    SIZE_T           nr;
    BYTE            *ntPtr;

    if (!ReadProcessMemory(hProcess, base, &dh, sizeof(dh), &nr))
        return 0;
    if (dh.e_magic != IMAGE_DOS_SIGNATURE)
        return 0;

    ntPtr = (BYTE *)base + dh.e_lfanew;
    if (!ReadProcessMemory(hProcess, ntPtr, &nh, sizeof(nh), &nr))
        return 0;
    if (nh.Signature != IMAGE_NT_SIGNATURE)
        return 0;

    if (outSize)    *outSize    = nh.OptionalHeader.SizeOfImage;
    if (outMachine) *outMachine = nh.FileHeader.Machine;
    return 1;
}
