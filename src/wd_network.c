#include "../include/wd_network.h"
#include "../include/wd_backend.h"
#include "../include/wd_events.h"
#include "../include/wd_debug.h"
#include "wd_disasm.h"

/* MSG_WAITALL is unreliable on Windows - use our own full-recv helper */
#ifndef MSG_WAITALL
#define MSG_WAITALL 0x8
#endif

int g_netRole = NET_ROLE_LOCAL;
BOOL g_netConnected = FALSE;
SOCKET g_netSocket = INVALID_SOCKET;

static HANDLE g_hListenThread = NULL;
static HANDLE g_hRecvThread = NULL;
static SOCKET g_listenSocket = INVALID_SOCKET;
static CRITICAL_SECTION g_netSendCS;
static BOOL g_netSendCSInit = FALSE;

/* Signalled once recv thread is ready (agent side) */
static HANDLE g_hRecvReady = NULL;

/* Forward declarations */
static DWORD WINAPI listen_thread_proc(LPVOID param);
static DWORD WINAPI recv_thread_proc(LPVOID param);
static void handle_packet(DWORD type, const char *payload, DWORD length);

/* External variables and functions from wd_gui_main.c */
extern PROC_ENTRY g_allProcs[MAX_PROCS];
extern int        g_allProcCount;
void              apply_proc_filter(void);
void              execute_gui_command(const char *cmd);
void              wd_net_send_visible_history(void);
extern NET_DEBUG_STATE g_netDebugState;
extern BOOL            g_netHasContext;
extern HWND            g_hWnd;
extern HWND            g_hProcList;
extern HWND            g_hDebugPanel;
extern HWND            g_hLogArea;

/* ─────────────────────────────────────────────────────────────────────────
   Reliable recv: keeps reading until all 'len' bytes are received or error.
   Returns 1 on success, 0 on disconnect/error.
   ─────────────────────────────────────────────────────────────────────── */
static int recv_all(SOCKET s, char *buf, int len)
{
    int total = 0;
    while (total < len) {
        int n = recv(s, buf + total, len - total, 0);
        if (n <= 0) return 0;   /* disconnected or error */
        total += n;
    }
    return 1;
}

int wd_net_init(void)
{
    WSADATA wsaData;
    int err = WSAStartup(MAKEWORD(2, 2), &wsaData);
    if (err != 0) {
        return 0;
    }
    InitializeCriticalSection(&g_netSendCS);
    g_netSendCSInit = TRUE;
    return 1;
}

void wd_net_cleanup(void)
{
    wd_net_stop();
    if (g_netSendCSInit) {
        DeleteCriticalSection(&g_netSendCS);
        g_netSendCSInit = FALSE;
    }
    WSACleanup();
}

int wd_net_start_agent(int port)
{
    wd_net_stop();
    g_netRole = NET_ROLE_AGENT;

    /* Create ready event before spawning listen thread */
    if (g_hRecvReady) { CloseHandle(g_hRecvReady); g_hRecvReady = NULL; }
    g_hRecvReady = CreateEvent(NULL, TRUE, FALSE, NULL);

    g_hListenThread = CreateThread(NULL, 0, listen_thread_proc, (LPVOID)(DWORD_PTR)port, 0, NULL);
    return g_hListenThread != NULL;
}

int wd_net_start_controller(const char *ip, int port)
{
    struct hostent *he;
    struct sockaddr_in addr;
    SOCKET s;
    int opt = 1;

    wd_net_stop();
    g_netRole = NET_ROLE_CONTROLLER;

    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        wd_push_event(EVT_FATAL, "Network: socket() failed.");
        g_netRole = NET_ROLE_LOCAL;
        return 0;
    }

    /* Enable TCP keep-alive so we detect a lost VM.
       Do NOT set SO_RCVTIMEO here - the connection can be idle for a long
       time while waiting for the user to attach a process on the VM side.
       The keep-alive will detect a truly dead connection at the OS level. */
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (char*)&opt, sizeof(opt));

    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    
    if (isalpha((unsigned char)ip[0])) {
        he = gethostbyname(ip);
        if (!he) {
            wd_push_event(EVT_FATAL, "Network: gethostbyname() failed.");
            closesocket(s);
            g_netRole = NET_ROLE_LOCAL;
            return 0;
        }
        addr.sin_addr = *(struct in_addr *)he->h_addr;
    } else {
        addr.sin_addr.s_addr = inet_addr(ip);
    }

    if (connect(s, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        char msg[256];
        _snprintf(msg, sizeof(msg), "Network: connect() failed with error %d.", WSAGetLastError());
        wd_push_event(EVT_FATAL, msg);
        closesocket(s);
        g_netRole = NET_ROLE_LOCAL;
        return 0;
    }

    g_netSocket = s;
    g_netConnected = TRUE;
    wd_push_event(EVT_OK, "Network: Connected to Agent.");

    /* Start receiving thread */
    g_hRecvThread = CreateThread(NULL, 0, recv_thread_proc, (LPVOID)s, 0, NULL);
    if (!g_hRecvThread) {
        closesocket(s);
        g_netConnected = FALSE;
        g_netSocket = INVALID_SOCKET;
        g_netRole = NET_ROLE_LOCAL;
        return 0;
    }

    /* Give recv thread 100 ms to start, then request process list.
       This avoids the race where the agent hasn't called recv() yet. */
    Sleep(100);
    wd_net_send_cmd(PKT_CMD_REQ_PROCS, NULL, 0);

    return 1;
}

void wd_net_stop(void)
{
    g_netConnected = FALSE;

    /* Unblock any blocking recv by closing the socket first */
    if (g_netSocket != INVALID_SOCKET) {
        shutdown(g_netSocket, SD_BOTH);
        closesocket(g_netSocket);
        g_netSocket = INVALID_SOCKET;
    }
    if (g_listenSocket != INVALID_SOCKET) {
        closesocket(g_listenSocket);
        g_listenSocket = INVALID_SOCKET;
    }

    /* Wake up the ready event if still pending so listen thread can exit */
    if (g_hRecvReady) {
        SetEvent(g_hRecvReady);
    }

    if (g_hListenThread) {
        WaitForSingleObject(g_hListenThread, 2000);
        CloseHandle(g_hListenThread);
        g_hListenThread = NULL;
    }
    if (g_hRecvThread) {
        WaitForSingleObject(g_hRecvThread, 2000);
        CloseHandle(g_hRecvThread);
        g_hRecvThread = NULL;
    }

    if (g_hRecvReady) {
        CloseHandle(g_hRecvReady);
        g_hRecvReady = NULL;
    }

    g_netRole = NET_ROLE_LOCAL;
    g_netHasContext = FALSE;
}

void wd_net_send_cmd(DWORD type, const void *payload, DWORD len)
{
    NET_HDR hdr;
    int n;

    if (!g_netConnected || g_netSocket == INVALID_SOCKET) return;

    hdr.magic = 0x57444E45; /* 'WDNE' */
    hdr.type = type;
    hdr.length = len;

    if (g_netSendCSInit) EnterCriticalSection(&g_netSendCS);
    
    n = send(g_netSocket, (const char*)&hdr, sizeof(hdr), 0);
    if (n > 0 && len > 0 && payload != NULL) {
        send(g_netSocket, (const char*)payload, len, 0);
    }
    
    if (g_netSendCSInit) LeaveCriticalSection(&g_netSendCS);
}

void wd_net_send_event(EVT_TYPE type, const char *ts, const char *msg)
{
    NET_EVENT ne;
    memset(&ne, 0, sizeof(ne));
    ne.type = type;
    strcpy(ne.ts, ts);
    strncpy(ne.msg, msg, sizeof(ne.msg) - 1);
    ne.msg[sizeof(ne.msg) - 1] = '\0';

    wd_net_send_cmd(PKT_EVENT, &ne, sizeof(ne));
}

void wd_net_send_procs(void)
{
    HANDLE snap;
    PROCESSENTRY32 pe;
    DWORD count = 0;
    NET_PROC_ENTRY *entries;
    DWORD payloadSize;
    char *payload;

    entries = (NET_PROC_ENTRY*)malloc(sizeof(NET_PROC_ENTRY) * MAX_PROCS);
    if (!entries) return;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        pe.dwSize = sizeof(pe);
        if (Process32First(snap, &pe)) {
            do {
                if (count < MAX_PROCS) {
                    entries[count].pid = pe.th32ProcessID;
                    strncpy(entries[count].name, pe.szExeFile, 259);
                    entries[count].name[259] = '\0';
                    count++;
                }
            } while (Process32Next(snap, &pe));
        }
        CloseHandle(snap);
    }

    payloadSize = sizeof(DWORD) + sizeof(NET_PROC_ENTRY) * count;
    payload = (char*)malloc(payloadSize);
    if (payload) {
        *(DWORD*)payload = count;
        memcpy(payload + sizeof(DWORD), entries, sizeof(NET_PROC_ENTRY) * count);
        wd_net_send_cmd(PKT_RESP_PROCS, payload, payloadSize);
        free(payload);
    }

    free(entries);
}

void wd_net_send_debug_state(void)
{
    NET_DEBUG_STATE nds;
    memset(&nds, 0, sizeof(nds));

    if (g_dbgHasContext) {
        nds.eax = g_dbgCtx.Eax;
        nds.ebx = g_dbgCtx.Ebx;
        nds.ecx = g_dbgCtx.Ecx;
        nds.edx = g_dbgCtx.Edx;
        nds.esi = g_dbgCtx.Esi;
        nds.edi = g_dbgCtx.Edi;
        nds.esp = g_dbgCtx.Esp;
        nds.ebp = g_dbgCtx.Ebp;
        nds.eip = g_dbgCtx.Eip;
        nds.eflags = g_dbgCtx.EFlags;
        nds.hasContext = TRUE;
        nds.isPaused = wd_isPaused;

        /* Read Stack */
        {
            DWORD espVal = g_dbgCtx.Esp;
            SIZE_T nr;
            if (ReadProcessMemory(wd_hTargetProc, (LPCVOID)(DWORD_PTR)espVal, nds.stackVal, sizeof(nds.stackVal), &nr)) {
                nds.hasStack = TRUE;
            }
        }

        /* Disassemble */
        {
            SIZE_T nr;
            DWORD_PTR currAddr = g_dbgCtx.Eip;
            int i;

            nds.disasmCount = 0;
            for (i = 0; i < 12; i++) {
                BYTE codeTemp[16];
                char disMsg[256];
                int len;

                if (!ReadProcessMemory(wd_hTargetProc, (LPCVOID)currAddr, codeTemp, 16, &nr) || nr == 0) {
                    break;
                }

                len = wd_disassemble(codeTemp, currAddr, disMsg, sizeof(disMsg));

                {
                    char line[256];
                    char hex[64];
                    int h;
                    hex[0] = '\0';
                    for (h = 0; h < len && h < 6; h++) {
                        char htemp[8];
                        sprintf(htemp, "%02X ", codeTemp[h]);
                        strcat(hex, htemp);
                    }

                    {
                        int is_bp = wd_bp_is_active((DWORD)currAddr);
                        if (currAddr == g_dbgCtx.Eip) {
                            _snprintf(line, sizeof(line), "%s>  %08lX  %-18s  %s",
                                      is_bp ? "*" : "=", (DWORD)currAddr, hex, disMsg);
                        } else {
                            _snprintf(line, sizeof(line), " %s  %08lX  %-18s  %s",
                                      is_bp ? "*" : " ", (DWORD)currAddr, hex, disMsg);
                        }
                    }

                    strncpy(nds.disasmLines[i], line, 255);
                    nds.disasmLines[i][255] = '\0';
                    nds.disasmAddr[i] = (DWORD)currAddr;
                    nds.disasmCount++;
                }
                currAddr += len;
            }
        }
    }

    wd_net_send_cmd(PKT_DEBUG_STATE, &nds, sizeof(nds));
}

/* ─────────────────────────────────────────────────────────────────────────
   Agent: Listen thread — accepts ONE connection then signals recv ready.
   ─────────────────────────────────────────────────────────────────────── */
static DWORD WINAPI listen_thread_proc(LPVOID param)
{
    int port = (int)(DWORD_PTR)param;
    struct sockaddr_in addr;
    int opt = 1;
    SOCKET client;

    g_listenSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_listenSocket == INVALID_SOCKET) {
        wd_push_event(EVT_FATAL, "Network: socket() failed.");
        g_netRole = NET_ROLE_LOCAL;
        return 0;
    }

    /* Allow reuse so we can restart quickly without "address in use" */
    setsockopt(g_listenSocket, SOL_SOCKET, SO_REUSEADDR, (char*)&opt, sizeof(opt));

    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);

    if (bind(g_listenSocket, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        wd_push_event(EVT_FATAL, "Network: bind() failed. Port may already be in use.");
        closesocket(g_listenSocket);
        g_listenSocket = INVALID_SOCKET;
        g_netRole = NET_ROLE_LOCAL;
        return 0;
    }

    if (listen(g_listenSocket, 1) == SOCKET_ERROR) {
        wd_push_event(EVT_FATAL, "Network: listen() failed.");
        closesocket(g_listenSocket);
        g_listenSocket = INVALID_SOCKET;
        g_netRole = NET_ROLE_LOCAL;
        return 0;
    }

    wd_push_event(EVT_WARN, "Network: Agent listening for connection...");

    /* Loop: accept one controller, serve it, then go back to listening.
       This allows the controller to reconnect without restarting the agent. */
    while (g_netRole == NET_ROLE_AGENT) {
        client = accept(g_listenSocket, NULL, NULL);

        if (client == INVALID_SOCKET) {
            /* accept() was unblocked by wd_net_stop() closing g_listenSocket */
            break;
        }

        if (g_netRole != NET_ROLE_AGENT) {
            closesocket(client);
            break;
        }

        /* Enable keep-alive on the accepted connection */
        setsockopt(client, SOL_SOCKET, SO_KEEPALIVE, (char*)&opt, sizeof(opt));

        g_netSocket = client;
        g_netConnected = TRUE;
        wd_push_event(EVT_OK, "Network: Controller connected.");
        wd_net_send_visible_history();

        /* Reset the ready event for this new session */
        if (g_hRecvReady) ResetEvent(g_hRecvReady);

        /* Spawn recv thread and wait for it to enter its loop before we
           return so the controller's very first packet is not lost. */
        g_hRecvThread = CreateThread(NULL, 0, recv_thread_proc, (LPVOID)client, 0, NULL);
        if (g_hRecvThread) {
            if (g_hRecvReady) WaitForSingleObject(g_hRecvReady, 3000);

            /* Block here until the recv thread finishes (connection closed) */
            WaitForSingleObject(g_hRecvThread, INFINITE);
            CloseHandle(g_hRecvThread);
            g_hRecvThread = NULL;
        }

        /* Connection is gone - go back to listening for a new controller */
        g_netConnected = FALSE;
        g_netSocket = INVALID_SOCKET;
        wd_push_event(EVT_WARN, "Network: Ready - waiting for next controller connection...");
    }

    return 0;
}

/* ─────────────────────────────────────────────────────────────────────────
   Recv thread — reliable packet framing using recv_all().
   ─────────────────────────────────────────────────────────────────────── */
static DWORD WINAPI recv_thread_proc(LPVOID param)
{
    SOCKET s = (SOCKET)param;
    NET_HDR hdr;

    /* Signal that we are now ready to receive packets */
    if (g_hRecvReady) {
        SetEvent(g_hRecvReady);
    }

    while (g_netConnected) {
        /* Read exactly sizeof(NET_HDR) bytes */
        if (!recv_all(s, (char*)&hdr, sizeof(hdr))) {
            break;
        }

        if (hdr.magic != 0x57444E45) { /* 'WDNE' */
            wd_push_event(EVT_FATAL, "Network: invalid protocol magic - possible corruption.");
            break;
        }

        if (hdr.length > 0) {
            char *payload;

            /* Sanity check: reject absurdly large payloads (> 8 MB) */
            if (hdr.length > 8 * 1024 * 1024) {
                wd_push_event(EVT_FATAL, "Network: oversized packet rejected.");
                break;
            }

            payload = (char*)malloc(hdr.length);
            if (!payload) {
                wd_push_event(EVT_FATAL, "Network: out of memory for packet payload.");
                break;
            }

            if (!recv_all(s, payload, hdr.length)) {
                free(payload);
                break;
            }

            handle_packet(hdr.type, payload, hdr.length);
            free(payload);
        } else {
            handle_packet(hdr.type, NULL, 0);
        }
    }

    wd_push_event(EVT_WARN, "Network: Connection lost.");
    g_netConnected = FALSE;
    g_netSocket = INVALID_SOCKET;
    
    if (g_hWnd) {
        PostMessage(g_hWnd, WM_USER + 1, 0, 0);
    }
    return 0;
}

static void handle_packet(DWORD type, const char *payload, DWORD length)
{
    if (g_netRole == NET_ROLE_AGENT) {
        switch (type) {
        case PKT_CMD_LAUNCH: {
            char cmdline[4096];
            if (length >= 4096) length = 4095;
            memcpy(cmdline, payload, length);
            cmdline[length] = '\0';
            wd_start_monitoring_launch(cmdline);
            break;
        }
        case PKT_CMD_ATTACH: {
            DWORD pid;
            if (length < sizeof(DWORD)) break;
            pid = *(DWORD*)payload;
            wd_start_monitoring_pid(pid);
            break;
        }
        case PKT_CMD_DETACH:
            wd_stop_monitoring();
            break;
        case PKT_CMD_GO:
            g_debugAction = ACTION_GO;
            SetEvent(g_hDebugContinueEvent);
            break;
        case PKT_CMD_STEP:
            g_debugAction = ACTION_STEP;
            SetEvent(g_hDebugContinueEvent);
            break;
        case PKT_CMD_PAUSE:
            wd_debug_break_target();
            break;
        case PKT_CMD_ADD_BP: {
            DWORD addr;
            if (length < sizeof(DWORD)) break;
            addr = *(DWORD*)payload;
            wd_bp_add(addr);
            break;
        }
        case PKT_CMD_REMOVE_BP: {
            DWORD addr;
            if (length < sizeof(DWORD)) break;
            addr = *(DWORD*)payload;
            wd_bp_remove(addr);
            break;
        }
        case PKT_CMD_EXEC_DBG: {
            char cmd[256];
            if (length >= 256) length = 255;
            memcpy(cmd, payload, length);
            cmd[length] = '\0';
            execute_gui_command(cmd);
            break;
        }
        case PKT_CMD_REQ_PROCS:
            wd_net_send_procs();
            break;
        }
    }
    else if (g_netRole == NET_ROLE_CONTROLLER) {
        switch (type) {
        case PKT_RESP_PROCS: {
            DWORD count;
            NET_PROC_ENTRY *entries;
            DWORD i;

            if (length < sizeof(DWORD)) break;
            count = *(DWORD*)payload;

            /* Sanity check */
            if (count > MAX_PROCS) count = MAX_PROCS;
            if (length < sizeof(DWORD) + sizeof(NET_PROC_ENTRY) * count) break;

            entries = (NET_PROC_ENTRY*)(payload + sizeof(DWORD));
            g_allProcCount = 0;
            for (i = 0; i < count; i++) {
                g_allProcs[i].pid = entries[i].pid;
                strncpy(g_allProcs[i].name, entries[i].name, 259);
                g_allProcs[i].name[259] = '\0';
            }
            g_allProcCount = (int)count;
            apply_proc_filter();
            break;
        }
        case PKT_EVENT: {
            NET_EVENT *ne;
            if (length < sizeof(NET_EVENT)) break;
            ne = (NET_EVENT*)payload;
            wd_push_remote_event(ne->type, ne->ts, ne->msg);
            break;
        }
        case PKT_DEBUG_STATE: {
            NET_DEBUG_STATE *nds;
            if (length < sizeof(NET_DEBUG_STATE)) break;
            nds = (NET_DEBUG_STATE*)payload;
            g_netDebugState = *nds;
            g_netHasContext = nds->hasContext;
            
            if (nds->isPaused) {
                wd_appState = APP_RUNNING;
            }
            
            if (g_hDebugPanel) {
                InvalidateRect(g_hDebugPanel, NULL, FALSE);
            }
            break;
        }
        }
    }
}
