#include "wd_disasm.h"
#include <stdio.h>
#include <string.h>

static const char *g_regs32[] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
static const char *g_regs8[]  = { "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh" };
static const char *g_regs16[] = { "ax", "cx", "dx", "bx", "sp", "bp", "si", "di" };

static const char *g_jcc_names[] = {
    "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
    "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg"
};

static void get_mem_operand(BYTE mod, BYTE rm, const BYTE *code, int *offset, char *out, int size_prefix)
{
    const char *sz = (size_prefix == 8) ? "byte ptr " : (size_prefix == 16) ? "word ptr " : "dword ptr ";
    if (mod == 3) {
        if (size_prefix == 8)
            sprintf(out, "%s", g_regs8[rm]);
        else if (size_prefix == 16)
            sprintf(out, "%s", g_regs16[rm]);
        else
            sprintf(out, "%s", g_regs32[rm]);
        return;
    }
    
    if (rm == 4) {
        BYTE sib = code[*offset];
        BYTE scale, index, base;
        char base_str[32];
        char index_str[32];
        (*offset)++;
        scale = (sib >> 6) & 3;
        index = (sib >> 3) & 7;
        base = sib & 7;
        index_str[0] = '\0';
        
        if (base == 5 && mod == 0) {
            DWORD disp = *(const DWORD *)(&code[*offset]);
            *offset += 4;
            sprintf(base_str, "0x%lX", disp);
        } else {
            sprintf(base_str, "%s", g_regs32[base]);
        }
        
        if (index != 4) {
            if (scale > 0)
                sprintf(index_str, " + %s*%d", g_regs32[index], 1 << scale);
            else
                sprintf(index_str, " + %s", g_regs32[index]);
        }
        
        if (mod == 1) {
            char disp = (char)code[*offset];
            (*offset)++;
            if (disp < 0)
                sprintf(out, "%s[%s%s - 0x%X]", sz, base_str, index_str, -disp);
            else
                sprintf(out, "%s[%s%s + 0x%X]", sz, base_str, index_str, disp);
        } else if (mod == 2) {
            DWORD disp = *(const DWORD *)(&code[*offset]);
            *offset += 4;
            sprintf(out, "%s[%s%s + 0x%lX]", sz, base_str, index_str, disp);
        } else {
            sprintf(out, "%s[%s%s]", sz, base_str, index_str);
        }
        return;
    }
    
    if (mod == 0 && rm == 5) {
        DWORD disp = *(const DWORD *)(&code[*offset]);
        *offset += 4;
        sprintf(out, "%s[0x%lX]", sz, disp);
        return;
    }
    
    if (mod == 1) {
        char disp = (char)code[*offset];
        (*offset)++;
        if (disp < 0)
            sprintf(out, "%s[%s - 0x%X]", sz, g_regs32[rm], -disp);
        else
            sprintf(out, "%s[%s + 0x%X]", sz, g_regs32[rm], disp);
    } else if (mod == 2) {
        DWORD disp = *(const DWORD *)(&code[*offset]);
        *offset += 4;
        sprintf(out, "%s[%s + 0x%lX]", sz, g_regs32[rm], disp);
    } else {
        sprintf(out, "%s[%s]", sz, g_regs32[rm]);
    }
}

int wd_disassemble(const BYTE *code, DWORD_PTR eip, char *outStr, int outLen)
{
    int offset = 0;
    int operand_size = 32;
    const char *prefix_seg = NULL;
    BYTE b;

    /* 1. Parse Prefixes */
    while (offset < 15) {
        b = code[offset];
        if (b == 0x26) prefix_seg = "es:";
        else if (b == 0x2E) prefix_seg = "cs:";
        else if (b == 0x36) prefix_seg = "ss:";
        else if (b == 0x3E) prefix_seg = "ds:";
        else if (b == 0x64) prefix_seg = "fs:";
        else if (b == 0x65) prefix_seg = "gs:";
        else if (b == 0x66) operand_size = 16;
        else if (b == 0x67) { /* Address size override (ignored for formatting simplicity) */ }
        else break;
        offset++;
    }

    b = code[offset];
    offset++;

    /* 2. Format Opcode */
    if (b == 0x90) {
        strncpy(outStr, "nop", outLen);
    }
    else if (b == 0xCC) {
        strncpy(outStr, "int 3", outLen);
    }
    else if (b == 0xCD) {
        BYTE intNum = code[offset];
        offset++;
        _snprintf(outStr, outLen, "int 0x%X", intNum);
    }
    else if (b >= 0x50 && b <= 0x57) {
        _snprintf(outStr, outLen, "push %s", g_regs32[b - 0x50]);
    }
    else if (b >= 0x58 && b <= 0x5F) {
        _snprintf(outStr, outLen, "pop %s", g_regs32[b - 0x58]);
    }
    else if (b == 0x6A) {
        char val = (char)code[offset];
        offset++;
        _snprintf(outStr, outLen, "push 0x%X", val & 0xFF);
    }
    else if (b == 0x68) {
        DWORD val = *(const DWORD *)(&code[offset]);
        offset += 4;
        _snprintf(outStr, outLen, "push 0x%lX", val);
    }
    else if (b == 0xE8) {
        DWORD offset32 = *(const DWORD *)(&code[offset]);
        offset += 4;
        _snprintf(outStr, outLen, "call 0x%08IX", eip + offset + offset32);
    }
    else if (b == 0xE9) {
        DWORD offset32 = *(const DWORD *)(&code[offset]);
        offset += 4;
        _snprintf(outStr, outLen, "jmp 0x%08IX", eip + offset + offset32);
    }
    else if (b == 0xEB) {
        char offset8 = (char)code[offset];
        offset++;
        _snprintf(outStr, outLen, "jmp 0x%08IX", eip + offset + offset8);
    }
    else if (b == 0xC3) {
        strncpy(outStr, "ret", outLen);
    }
    else if (b == 0xC2) {
        WORD bytes = *(const WORD *)(&code[offset]);
        offset += 2;
        _snprintf(outStr, outLen, "ret 0x%X", bytes);
    }
    else if (b >= 0x70 && b <= 0x7F) {
        char offset8 = (char)code[offset];
        offset++;
        _snprintf(outStr, outLen, "%s 0x%08IX", g_jcc_names[b - 0x70], eip + offset + offset8);
    }
    else if (b >= 0xB0 && b <= 0xB7) {
        BYTE val = code[offset];
        offset++;
        _snprintf(outStr, outLen, "mov %s, 0x%X", g_regs8[b - 0xB0], val);
    }
    else if (b >= 0xB8 && b <= 0xBF) {
        DWORD val = *(const DWORD *)(&code[offset]);
        offset += 4;
        _snprintf(outStr, outLen, "mov %s, 0x%lX", g_regs32[b - 0xB8], val);
    }
    else if (b == 0x0F) {
        BYTE b2 = code[offset];
        offset++;
        if (b2 >= 0x80 && b2 <= 0x8F) {
            DWORD offset32 = *(const DWORD *)(&code[offset]);
            offset += 4;
            _snprintf(outStr, outLen, "%s 0x%08IX", g_jcc_names[b2 - 0x80], eip + offset + offset32);
        }
        else if (b2 == 0xB6 || b2 == 0xB7) { /* movzx */
            BYTE modrm = code[offset];
            BYTE mod = (modrm >> 6) & 3;
            BYTE reg = (modrm >> 3) & 7;
            BYTE rm = modrm & 7;
            char mem[64];
            offset++;
            get_mem_operand(mod, rm, code, &offset, mem, (b2 == 0xB6) ? 8 : 16);
            _snprintf(outStr, outLen, "movzx %s, %s", g_regs32[reg], mem);
        }
        else if (b2 == 0xBE || b2 == 0xBF) { /* movsx */
            BYTE modrm = code[offset];
            BYTE mod = (modrm >> 6) & 3;
            BYTE reg = (modrm >> 3) & 7;
            BYTE rm = modrm & 7;
            char mem[64];
            offset++;
            get_mem_operand(mod, rm, code, &offset, mem, (b2 == 0xBE) ? 8 : 16);
            _snprintf(outStr, outLen, "movsx %s, %s", g_regs32[reg], mem);
        }
        else if (b2 == 0xAF) { /* imul */
            BYTE modrm = code[offset];
            BYTE mod = (modrm >> 6) & 3;
            BYTE reg = (modrm >> 3) & 7;
            BYTE rm = modrm & 7;
            char mem[64];
            offset++;
            get_mem_operand(mod, rm, code, &offset, mem, 32);
            _snprintf(outStr, outLen, "imul %s, %s", g_regs32[reg], mem);
        }
        else {
            _snprintf(outStr, outLen, "db 0x0F, 0x%02X", b2);
        }
    }
    else if (b == 0x8B || b == 0x89 || b == 0x8D || b == 0x33 || b == 0x01 || b == 0x03 || b == 0x29 || b == 0x2B || b == 0x39 || b == 0x3B || b == 0x85) {
        BYTE modrm = code[offset];
        BYTE mod = (modrm >> 6) & 3;
        BYTE reg = (modrm >> 3) & 7;
        BYTE rm = modrm & 7;
        char mem[64];
        const char *op = "mov";
        offset++;
        get_mem_operand(mod, rm, code, &offset, mem, 32);
        
        if (b == 0x8D) op = "lea";
        else if (b == 0x33) op = "xor";
        else if (b == 0x01 || b == 0x03) op = "add";
        else if (b == 0x29 || b == 0x2B) op = "sub";
        else if (b == 0x39 || b == 0x3B) op = "cmp";
        else if (b == 0x85) op = "test";

        if (b == 0x89 || b == 0x01 || b == 0x29 || b == 0x39 || b == 0x85) {
            _snprintf(outStr, outLen, "%s %s, %s", op, mem, g_regs32[reg]);
        } else {
            _snprintf(outStr, outLen, "%s %s, %s", op, g_regs32[reg], mem);
        }
    }
    else if (b == 0x83 || b == 0x81) { /* Group 1 with immediate */
        BYTE modrm = code[offset];
        BYTE mod = (modrm >> 6) & 3;
        BYTE op_type = (modrm >> 3) & 7;
        BYTE rm = modrm & 7;
        char mem[64];
        const char *op = "unk";
        offset++;
        get_mem_operand(mod, rm, code, &offset, mem, 32);

        switch (op_type) {
            case 0: op = "add"; break;
            case 1: op = "or";  break;
            case 2: op = "adc"; break;
            case 3: op = "sbb"; break;
            case 4: op = "and"; break;
            case 5: op = "sub"; break;
            case 6: op = "xor"; break;
            case 7: op = "cmp"; break;
        }

        if (b == 0x83) {
            char val = (char)code[offset];
            offset++;
            _snprintf(outStr, outLen, "%s %s, 0x%X", op, mem, val & 0xFF);
        } else {
            DWORD val = *(const DWORD *)(&code[offset]);
            offset += 4;
            _snprintf(outStr, outLen, "%s %s, 0x%lX", op, mem, val);
        }
    }
    else if (b == 0xC7 || b == 0xC6) { /* mov immediate to memory */
        BYTE modrm = code[offset];
        BYTE mod = (modrm >> 6) & 3;
        BYTE rm = modrm & 7;
        char mem[64];
        offset++;
        get_mem_operand(mod, rm, code, &offset, mem, (b == 0xC6) ? 8 : 32);

        if (b == 0xC6) {
            BYTE val = code[offset];
            offset++;
            _snprintf(outStr, outLen, "mov %s, 0x%X", mem, val);
        } else {
            DWORD val = *(const DWORD *)(&code[offset]);
            offset += 4;
            _snprintf(outStr, outLen, "mov %s, 0x%lX", mem, val);
        }
    }
    else if (b == 0xFF) { /* Group 5 call/jmp/push/inc/dec */
        BYTE modrm = code[offset];
        BYTE mod = (modrm >> 6) & 3;
        BYTE op_type = (modrm >> 3) & 7;
        BYTE rm = modrm & 7;
        char mem[64];
        const char *op = "unk";
        offset++;
        get_mem_operand(mod, rm, code, &offset, mem, 32);

        switch (op_type) {
            case 0: op = "inc"; break;
            case 1: op = "dec"; break;
            case 2: op = "call"; break;
            case 4: op = "jmp"; break;
            case 6: op = "push"; break;
        }
        _snprintf(outStr, outLen, "%s %s", op, mem);
    }
    else {
        _snprintf(outStr, outLen, "db 0x%02X", b);
    }

    /* Prefix Override Prepending */
    if (prefix_seg) {
        char temp[256];
        _snprintf(temp, sizeof(temp), "%s%s", prefix_seg, outStr);
        strncpy(outStr, temp, outLen);
    }

    return offset;
}
