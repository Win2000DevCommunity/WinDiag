/*
 * wd_test_multithread.c -- Multi-threaded test program with various issues.
 *
 * Usage:
 *   wd_test_multithread.exe <bug_type>
 *
 * Bug types:
 *   div   - Division by zero in Thread A (background worker)
 *   av    - Access violation (write to near-NULL) in Thread B (background worker)
 *   stack - Stack overflow (infinite recursion) in Thread C (background worker)
 *   priv  - Privileged/Illegal instruction in Thread D (background worker)
 *
 * C89, Win2000+ compatibility.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* Global variables to control execution */
static char g_bugType[32] = "";
static HANDLE g_hStartEvent = NULL;

/* ── Thread A: Division by Zero Worker ───────────────────────────────── */
static void recursive_div_depth(int depth, int divisor)
{
    if (depth > 3) {
        volatile int a = 100;
        volatile int b = divisor;
        volatile int c = a / b; /* CRASH HERE if divisor == 0 */
        printf("[Thread A] Result: %d\n", c);
        return;
    }
    recursive_div_depth(depth + 1, divisor);
}

static DWORD WINAPI thread_div_proc(LPVOID param)
{
    (void)param;
    printf("[Thread A] Division worker started (TID=%lu). Waiting to run...\n", GetCurrentThreadId());
    WaitForSingleObject(g_hStartEvent, INFINITE);

    printf("[Thread A] Executing calculation...\n");
    Sleep(2000); /* wait 2 seconds */

    if (strcmp(g_bugType, "div") == 0) {
        printf("[Thread A] Triggering division by zero...\n");
        recursive_div_depth(1, 0);
    } else {
        /* Keep running or sleeping */
        recursive_div_depth(1, 10);
        Sleep(INFINITE);
    }
    return 0;
}

/* ── Thread B: Access Violation Worker ───────────────────────────────── */
typedef struct {
    int val;
    int *ptr;
} BadStruct;

static void recursive_av_depth(int depth, BadStruct *bs)
{
    if (depth > 2) {
        printf("[Thread B] Writing value...\n");
        *(bs->ptr) = 0xBADDC0DE; /* CRASH HERE if bs->ptr == NULL */
        return;
    }
    recursive_av_depth(depth + 1, bs);
}

static DWORD WINAPI thread_av_proc(LPVOID param)
{
    BadStruct bs;
    (void)param;
    printf("[Thread B] AV worker started (TID=%lu). Waiting to run...\n", GetCurrentThreadId());
    WaitForSingleObject(g_hStartEvent, INFINITE);

    printf("[Thread B] Initiating memory write...\n");
    Sleep(2000); /* wait 2 seconds */

    if (strcmp(g_bugType, "av") == 0) {
        printf("[Thread B] Triggering near-NULL write...\n");
        bs.val = 42;
        bs.ptr = (int *)0x00000008; /* near-NULL offset */
        recursive_av_depth(1, &bs);
    } else {
        bs.val = 42;
        bs.ptr = &bs.val;
        recursive_av_depth(1, &bs);
        Sleep(INFINITE);
    }
    return 0;
}

/* ── Thread C: Stack Overflow Worker ─────────────────────────────────── */
static void infinite_recursive_call(int depth, char *dummy)
{
    char stackBuffer[1024]; /* consume stack page-by-page */
    memset(stackBuffer, 0xCC, sizeof(stackBuffer));
    _snprintf(dummy, 16, "depth %d", depth);
    
    /* Avoid compiler tail-call optimization by referencing local buffers */
    infinite_recursive_call(depth + 1, stackBuffer);
}

static DWORD WINAPI thread_stack_proc(LPVOID param)
{
    char dummy[64];
    (void)param;
    printf("[Thread C] Stack overflow worker started (TID=%lu). Waiting...\n", GetCurrentThreadId());
    WaitForSingleObject(g_hStartEvent, INFINITE);

    printf("[Thread C] Worker active...\n");
    Sleep(2000); /* wait 2 seconds */

    if (strcmp(g_bugType, "stack") == 0) {
        printf("[Thread C] Triggering infinite recursion (Stack Overflow)...\n");
        infinite_recursive_call(1, dummy);
    } else {
        Sleep(INFINITE);
    }
    return 0;
}

/* ── Thread D: Privileged / Illegal Instruction Worker ────────────────── */
#pragma warning(disable:4715) /* disable return control warning for inline assembler tests */
static void trigger_privileged_instruction(void)
{
    /* Under x86, we try to run a privileged CPU opcode like HLT or IN/OUT from user-mode */
#if defined(_MSC_VER)
    __asm {
        hlt /* Privileged instruction (will trigger EXCEPTION_PRIV_INSTRUCTION) */
    }
#elif defined(__GNUC__)
    __asm__ __volatile__ ("hlt");
#endif
}

static DWORD WINAPI thread_priv_proc(LPVOID param)
{
    (void)param;
    printf("[Thread D] Privileged instruction worker started (TID=%lu). Waiting...\n", GetCurrentThreadId());
    WaitForSingleObject(g_hStartEvent, INFINITE);

    printf("[Thread D] Worker active...\n");
    Sleep(2000);

    if (strcmp(g_bugType, "priv") == 0) {
        printf("[Thread D] Executing privileged instruction HLT...\n");
        trigger_privileged_instruction();
    } else {
        Sleep(INFINITE);
    }
    return 0;
}

typedef char* (__cdecl *PFN_strcpy)(char*, const char*);

static void __cdecl trigger_bad_dll_call(void)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    if (hNt) {
        PFN_strcpy pstrcpy = (PFN_strcpy)GetProcAddress(hNt, "strcpy");
        if (pstrcpy) {
            printf("[Thread E] Calling ntdll!strcpy with invalid destination...\n");
            fflush(stdout);
            /* This will crash inside ntdll.dll without destroying EBP */
            pstrcpy((char*)(DWORD_PTR)0xDEAD0000, "crash");
        }
    }
}

static DWORD WINAPI thread_badcall_proc(LPVOID param)
{
    (void)param;
    printf("[Thread E] Bad call worker started (TID=%lu). Waiting...\n", GetCurrentThreadId());
    WaitForSingleObject(g_hStartEvent, INFINITE);

    printf("[Thread E] Worker active...\n");
    Sleep(2000);

    if (strcmp(g_bugType, "badcall") == 0) {
        printf("[Thread E] Triggering bad call inside shell32.dll...\n");
        trigger_bad_dll_call();
    } else {
        Sleep(INFINITE);
    }
    return 0;
}

/* ── Main Coordinator Thread ─────────────────────────────────────────── */
int main(int argc, char **argv)
{
    HANDLE threads[5];
    int i;

    printf("================================================\n");
    printf(" Multi-threaded Diagnostic Bug Lab              \n");
    printf("================================================\n");

    if (argc < 2) {
        printf("Usage: wd_test_multithread.exe <div|av|stack|priv|badcall>\n");
        return 1;
    }

    strncpy(g_bugType, argv[1], sizeof(g_bugType) - 1);

    g_hStartEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!g_hStartEvent) {
        printf("Failed to create start event.\n");
        return 1;
    }

    /* Spawn workers */
    threads[0] = CreateThread(NULL, 0, thread_div_proc,   NULL, 0, NULL);
    threads[1] = CreateThread(NULL, 0, thread_av_proc,    NULL, 0, NULL);
    threads[2] = CreateThread(NULL, 0, thread_stack_proc, NULL, 0, NULL);
    threads[3] = CreateThread(NULL, 0, thread_priv_proc,  NULL, 0, NULL);
    threads[4] = CreateThread(NULL, 0, thread_badcall_proc, NULL, 0, NULL);

    /* Let them initialize */
    Sleep(1000);

    printf("[Coordinator] Releasing event! Workers starting actions...\n");
    SetEvent(g_hStartEvent);

    /* Main thread sleeps, letting background threads execute and crash */
    for (i = 0; i < 5; i++) {
        if (threads[i]) {
            WaitForSingleObject(threads[i], INFINITE);
            CloseHandle(threads[i]);
        }
    }

    CloseHandle(g_hStartEvent);
    return 0;
}
