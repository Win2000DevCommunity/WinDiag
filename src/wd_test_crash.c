/*
 * wd_test_crash.c -- A simple x86 test application that crashes.
 * Used to verify the !analyze and rolling deep snapshot features.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

void crash_near_null(void)
{
    volatile int *ptr = (volatile int *)0x00000004;
    printf("[TestApp] Writing to near-NULL address 0x00000004...\n");
    *ptr = 0xDEADC0DE;
}

void level_three(void)
{
    printf("[TestApp] In level_three...\n");
    crash_near_null();
}

void level_two(void)
{
    printf("[TestApp] In level_two...\n");
    level_three();
}

void level_one(void)
{
    printf("[TestApp] In level_one...\n");
    level_two();
}

int main(int argc, char **argv)
{
    printf("[TestApp] Crashing test application started.\n");
    
    if (argc > 1 && strcmp(argv[1], "div") == 0) {
        volatile int zero = 0;
        volatile int val;
        printf("[TestApp] Triggering division by zero...\n");
        val = 100 / zero;
        (void)val;
    } else {
        level_one();
    }
    
    return 0;
}
