// Prototype compare tracer. Run a program under ptrace with breakpoints on its string and memory
// compare functions, and print both buffers at every compare.
//   usage: ncmp <program> <stdin|argv> <data-file> <addr-file>
//   addr-file lines: "<kind> <hex offset>"   kind: s = strcmp (read to NUL), n = strncmp, m = memcmp
//   (offset is added to the load address for position-independent programs)
//   output lines:    "CMP <kind> <hex of first buffer> <hex of second buffer>"
//   then one line:   "END exit <code>"
#define _GNU_SOURCE
#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAXBP 64
#define MAXLEN 256
#define MAXHITS 200

static uint64_t bp_addr[MAXBP];
static char bp_kind[MAXBP];
static long bp_orig[MAXBP];
static int nbp = 0;
static int memfd = -1;

static void hexout(const unsigned char *b, int n) {
    if (n == 0) { printf("-"); return; }
    for (int i = 0; i < n; i++) printf("%02x", b[i]);
}

static int readmem(uint64_t addr, unsigned char *buf, int n) {
    int got = (int)pread(memfd, buf, n, (off_t)addr);
    return got < 0 ? 0 : got;
}

static int cstrlen(const unsigned char *b, int n) {
    for (int i = 0; i < n; i++) if (b[i] == 0) return i;
    return n;
}

static volatile sig_atomic_t timed_out = 0;
static void on_alarm(int sig) { (void)sig; timed_out = 1; }

int main(int argc, char **argv) {
    if (argc != 5) return 2;
    int use_argv = strcmp(argv[2], "argv") == 0;
    char *argdata = NULL;
    if (use_argv) {
        FILE *d = fopen(argv[3], "rb");
        if (!d) return 2;
        argdata = calloc(1, 4096);
        size_t k = fread(argdata, 1, 4095, d);
        argdata[k] = 0;
        fclose(d);
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    Elf64_Ehdr eh;
    if (fread(&eh, sizeof eh, 1, f) != 1) return 2;
    fclose(f);
    char *real = realpath(argv[1], 0);

    FILE *af = fopen(argv[4], "r");
    char kind;
    unsigned long long off;
    while (af && nbp < MAXBP && fscanf(af, " %c %llx", &kind, &off) == 2) { bp_kind[nbp] = kind; bp_addr[nbp++] = off; }
    if (af) fclose(af);

    pid_t pid = fork();
    if (pid == 0) {
        int fd = use_argv ? open("/dev/null", O_RDONLY) : open(argv[3], O_RDONLY);
        if (fd < 0) _exit(126);
        dup2(fd, 0);
        int nul = open("/dev/null", O_WRONLY);
        dup2(nul, 1);
        dup2(nul, 2);
        struct rlimit as = {1ull << 30, 1ull << 30}, cpu = {20, 20};
        setrlimit(RLIMIT_AS, &as);
        setrlimit(RLIMIT_CPU, &cpu);
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        if (use_argv) execl(argv[1], argv[1], argdata, (char *)0);
        else execl(argv[1], argv[1], (char *)0);
        _exit(127);
    }
    int st;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;  // no SA_RESTART: the alarm interrupts waitpid
    sigaction(SIGALRM, &sa, 0);
    alarm(60);
    waitpid(pid, &st, 0);
    ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_EXITKILL);
    uint64_t base = 0;
    if (eh.e_type == ET_DYN) {
        char mp[64], line[1024];
        snprintf(mp, sizeof mp, "/proc/%d/maps", pid);
        FILE *m = fopen(mp, "r");
        while (m && fgets(line, sizeof line, m)) if (real && strstr(line, real)) { base = strtoull(line, 0, 16); break; }
        if (m) fclose(m);
    }
    char mm[64];
    snprintf(mm, sizeof mm, "/proc/%d/mem", pid);
    memfd = open(mm, O_RDONLY);
    for (int i = 0; i < nbp; i++) {
        bp_addr[i] += base;
        bp_orig[i] = ptrace(PTRACE_PEEKTEXT, pid, (void *)bp_addr[i], 0);
        ptrace(PTRACE_POKETEXT, pid, (void *)bp_addr[i], (void *)((bp_orig[i] & ~0xffL) | 0xcc));
    }
    int hits = 0, code = -1;
    int sig = 0;
    for (;;) {
        ptrace(PTRACE_CONT, pid, 0, (void *)(long)sig);
        sig = 0;
        if (waitpid(pid, &st, 0) < 0 && timed_out) {
            // nothing more to see: after a compare, the program may sleep or run on for a long time
            kill(pid, SIGKILL);
            if (hits == 0) return 0;
            code = -2;
            break;
        }
        if (WIFEXITED(st)) { code = WEXITSTATUS(st); break; }
        if (WIFSIGNALED(st)) { code = 128 + WTERMSIG(st); break; }
        if (!WIFSTOPPED(st)) break;
        if (WSTOPSIG(st) != SIGTRAP) { sig = WSTOPSIG(st); continue; }
        struct user_regs_struct r;
        ptrace(PTRACE_GETREGS, pid, 0, &r);
        int idx = -1;
        for (int i = 0; i < nbp; i++) if (bp_addr[i] == r.rip - 1) idx = i;
        if (idx < 0) continue;
        if (hits < MAXHITS) {
            unsigned char a[MAXLEN], b[MAXLEN];
            int la, lb;
            memset(a, 0, sizeof a);
            memset(b, 0, sizeof b);
            if (bp_kind[idx] == 's') {
                int ga = readmem(r.rdi, a, MAXLEN), gb = readmem(r.rsi, b, MAXLEN);
                la = cstrlen(a, ga);
                lb = cstrlen(b, gb);
            } else {
                int n = (int)(r.rdx > MAXLEN ? MAXLEN : r.rdx);
                la = readmem(r.rdi, a, n);
                lb = readmem(r.rsi, b, n);
            }
            printf("CMP %c ", bp_kind[idx]);
            hexout(a, la);
            printf(" ");
            hexout(b, lb);
            printf("\n");
        }
        hits++;
        alarm(3);  // if no further compare comes within 3 s, stop
        // step over the original instruction, then put the breakpoint back
        ptrace(PTRACE_POKETEXT, pid, (void *)bp_addr[idx], (void *)bp_orig[idx]);
        r.rip = bp_addr[idx];
        ptrace(PTRACE_SETREGS, pid, 0, &r);
        ptrace(PTRACE_SINGLESTEP, pid, 0, 0);
        waitpid(pid, &st, 0);
        if (WIFEXITED(st)) { code = WEXITSTATUS(st); break; }
        if (WIFSIGNALED(st)) { code = 128 + WTERMSIG(st); break; }
        ptrace(PTRACE_POKETEXT, pid, (void *)bp_addr[idx], (void *)((bp_orig[idx] & ~0xffL) | 0xcc));
    }
    printf("END exit %d\n", code);
    return 0;
}
