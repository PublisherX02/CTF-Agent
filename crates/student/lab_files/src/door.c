/* A small password check written for the practice lessons. */
static const char *volatile banner = "Password:";
static const char *volatile secret = "learn{rizin_reads_it}";
static int same(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static void leave(int code) { __asm__ volatile("syscall" : : "a"(60), "D"(code) : "rcx", "r11"); for (;;) {} }
static void say(const char *s) { long n = 0, r; while (s[n]) n++; __asm__ volatile("syscall" : "=a"(r) : "a"(1), "D"(1), "S"(s), "d"(n) : "rcx", "r11"); }
void _start(void) { char typed[64] = {0}; say(banner); leave(same(typed, secret) ? 0 : 1); }
