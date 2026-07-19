/*
 * wd_backend.h — exception decoding, module tracking, symbol resolution
 */
#ifndef WD_BACKEND_H
#define WD_BACKEND_H

#include "wd_common.h"

/* ── Exception lookup ───────────────────────────────────────────────────── */
const EX_INFO *wd_find_exception(DWORD code);

/* ── Module table ───────────────────────────────────────────────────────── */
void        wd_mod_reset(void);
void        wd_mod_add(DWORD base, DWORD size, const char *name);
const char *wd_mod_resolve(DWORD addr, DWORD *offset);
void        wd_mod_snapshot(DWORD pid);
int         wd_mod_count(void);

/* ── DbgHelp (optional symbol engine) ──────────────────────────────────── */
void wd_dbghelp_load(HANDLE hProcess);
void wd_dbghelp_unload(void);
int  wd_dbghelp_available(void);
void wd_sym_resolve(DWORD addr, char *out, int outLen);
int  wd_sym_resolve_line(DWORD addr, char *outSourceFile, int maxFile, DWORD *outLineNum);
void wd_dbghelp_load_module(DWORD base, DWORD size, const char *imagePath);
void wd_set_src_path(const char *path);
const char *wd_get_src_path(void);

/* ── PE header inspection (used by both debug loop and compat scanner) ── */
/* Returns 1 on success and fills *outSize/*outMachine, 0 if not a valid PE */
int wd_pe_probe(HANDLE hProcess, LPVOID base, DWORD *outSize, WORD *outMachine);

#endif /* WD_BACKEND_H */
