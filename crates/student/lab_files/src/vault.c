/* The code is a number the program compares with. */
static void leave(int code) { __asm__ volatile("syscall" : : "a"(60), "D"(code) : "rcx", "r11"); for (;;) {} }
int check_code(int n) { return n == 31337; }
void _start(void) { volatile int typed = 0; leave(check_code(typed)); }
