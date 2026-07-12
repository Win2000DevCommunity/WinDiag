#ifndef WD_DISASM_H
#define WD_DISASM_H

#include <windows.h>

/*
 * Disassembles a single x86 instruction at 'code'.
 * Returns the size of the instruction in bytes.
 * 'outStr' receives the disassembled assembly text.
 */
int wd_disassemble(const BYTE *code, DWORD_PTR eip, char *outStr, int outLen);

#endif
