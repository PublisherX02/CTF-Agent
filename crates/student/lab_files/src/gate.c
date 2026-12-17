/* The password is checked one letter at a time, so it is never one string. */
static void leave(int code) { __asm__ volatile("syscall" : : "a"(60), "D"(code) : "rcx", "r11"); for (;;) {} }
int check_password(const char *in) {
    if (in[6] != 'd') return 0;
    if (in[7] != 'e') return 0;
    if (in[8] != 'c') return 0;
    if (in[9] != 'o') return 0;
    if (in[10] != 'd') return 0;
    if (in[11] != 'e') return 0;
    if (in[12] != 'd') return 0;
    return in[0] == 'l' && in[1] == 'e' && in[2] == 'a' && in[3] == 'r' && in[4] == 'n' && in[5] == '{' && in[13] == '}';
}
void _start(void) { static char typed[64]; volatile char *p = typed; leave(check_password((const char *)p)); }
