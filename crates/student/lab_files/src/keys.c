/* The secret is not text in the program: it is the name of one of its functions. */
static void leave(int code) { __asm__ volatile("syscall" : : "a"(60), "D"(code) : "rcx", "r11"); for (;;) {} }
int open_the_gate(void) { return 1; }
int unlock_with_sesame(void) { return 2; }
int close_the_gate(void) { return 3; }
void _start(void) { leave(open_the_gate() + unlock_with_sesame() + close_the_gate()); }
