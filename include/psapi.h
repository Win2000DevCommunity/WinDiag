/*
 * psapi.h — minimal stub for Process Status API (Win2000+)
 * Only declares GetModuleFileNameExA which windiag uses.
 */
#ifndef _PSAPI_H_
#define _PSAPI_H_

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

DWORD WINAPI GetModuleFileNameExA(HANDLE hProcess, HMODULE hModule,
                                  LPSTR lpFilename, DWORD nSize);
DWORD WINAPI GetModuleFileNameExW(HANDLE hProcess, HMODULE hModule,
                                  LPWSTR lpFilename, DWORD nSize);

BOOL WINAPI EnumProcessModules(HANDLE hProcess, HMODULE *lphModule,
                               DWORD cb, LPDWORD lpcbNeeded);

BOOL WINAPI EnumProcesses(DWORD *lpidProcess, DWORD cb, LPDWORD lpcbNeeded);

#ifdef UNICODE
#define GetModuleFileNameEx GetModuleFileNameExW
#else
#define GetModuleFileNameEx GetModuleFileNameExA
#endif

#ifdef __cplusplus
}
#endif

#endif /* _PSAPI_H_ */
