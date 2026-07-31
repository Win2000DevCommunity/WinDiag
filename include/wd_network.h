#ifndef WD_NETWORK_H
#define WD_NETWORK_H

#include "wd_common.h"

/* Network Roles */
#define NET_ROLE_LOCAL      0
#define NET_ROLE_CONTROLLER 1
#define NET_ROLE_AGENT      2

extern int g_netRole;
extern BOOL g_netConnected;
extern SOCKET g_netSocket;

/* Packet Types */
#define PKT_CMD_LAUNCH    1
#define PKT_CMD_ATTACH    2
#define PKT_CMD_DETACH    3
#define PKT_CMD_GO        4
#define PKT_CMD_STEP      5
#define PKT_CMD_PAUSE     6
#define PKT_CMD_ADD_BP    7
#define PKT_CMD_REMOVE_BP 8
#define PKT_CMD_EXEC_DBG  9
#define PKT_CMD_REQ_PROCS 10
#define PKT_RESP_PROCS    11
#define PKT_EVENT         12
#define PKT_DEBUG_STATE   13

#pragma pack(push, 1)

typedef struct {
    DWORD magic;      /* 'WDNE' / 0x57444E45 */
    DWORD type;       /* PKT_* */
    DWORD length;     /* Payload length */
} NET_HDR;

typedef struct {
    DWORD pid;
    char  name[260];
} NET_PROC_ENTRY;

typedef struct {
    DWORD type;
    char  ts[12];
    char  msg[256];
} NET_EVENT;

typedef struct {
    DWORD eax;
    DWORD ebx;
    DWORD ecx;
    DWORD edx;
    DWORD esi;
    DWORD edi;
    DWORD esp;
    DWORD ebp;
    DWORD eip;
    DWORD eflags;
    DWORD hasContext;
    DWORD isPaused;
    DWORD stackVal[10];
    DWORD hasStack;
    char  disasmLines[12][256];
    DWORD disasmCount;
    DWORD disasmAddr[12];
} NET_DEBUG_STATE;

#pragma pack(pop)

int  wd_net_init(void);
void wd_net_cleanup(void);

int  wd_net_start_agent(int port);
int  wd_net_start_controller(const char *ip, int port);
void wd_net_stop(void);

void wd_net_send_event(EVT_TYPE type, const char *ts, const char *msg);
void wd_net_send_cmd(DWORD type, const void *payload, DWORD len);
void wd_net_send_procs(void);
void wd_net_send_debug_state(void);

#endif
