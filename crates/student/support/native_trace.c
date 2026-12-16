// Prototype native tracer: run a program under ptrace, single-step it from its entry point, and
// report how much work it did. Usage: nt <program> <stdin-file> <max-steps>
// Output: "steps N maxcall M capped C exit E"
//   steps   = instructions stepped after the entry point
//   maxcall = the largest number of times one call target was called (a per-character function
//             called once per character processed shows up here)
#define _GNU_SOURCE
#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/personality.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#define TABLE 8192
static uint64_t keys[TABLE];
static uint32_t vals[TABLE];
static uint64_t total_calls = 0;

static void bump(uint64_t k) {
    uint32_t h = (uint32_t)((k * 11400714819323198485ull) >> 51) % TABLE;
    for (int i = 0; i < TABLE; i++) {
        uint32_t j = (h + i) % TABLE;
        if (vals[j] == 0) { keys[j] = k; vals[j] = 1; return; }
        if (keys[j] == k) { vals[j]++; return; }
    }
}

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    uint64_t max_steps = strtoull(argv[3], 0, 10);

    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    Elf64_Ehdr eh;
    if (fread(&eh, sizeof eh, 1, f) != 1) return 2;
    fclose(f);
    uint64_t entry = eh.e_entry;
    char *real = realpath(argv[1], 0);

    pid_t pid = fork();
    if (pid == 0) {
        personality(ADDR_NO_RANDOMIZE);
        int fd = open(argv[2], O_RDONLY);
        if (fd < 0) _exit(126);
        dup2(fd, 0);
        int nul = open("/dev/null", O_WRONLY);
        dup2(nul, 1);
        dup2(nul, 2);
        struct rlimit as = {1ull << 30, 1ull << 30}, cpu = {20, 20};
        setrlimit(RLIMIT_AS, &as);
        setrlimit(RLIMIT_CPU, &cpu);
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        execl(argv[1], argv[1], (char *)0);
        _exit(127);
    }
    int st;
    waitpid(pid, &st, 0);
    ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_EXITKILL);
    if (eh.e_type == ET_DYN) {
        // Address randomisation may be on (a container can forbid turning it off): read the real load address.
        char mp[64], line[1024];
        snprintf(mp, sizeof mp, "/proc/%d/maps", pid);
        FILE *m = fopen(mp, "r");
        uint64_t base = 0;
        while (m && fgets(line, sizeof line, m)) {
            if (real && strstr(line, real)) { base = strtoull(line, 0, 16); break; }
        }
        if (m) fclose(m);
        entry += base;
    }

    // Run at full speed to the entry point (skips the dynamic loader), then single-step.
    long orig = ptrace(PTRACE_PEEKTEXT, pid, (void *)entry, 0);
    ptrace(PTRACE_POKETEXT, pid, (void *)entry, (void *)((orig & ~0xffL) | 0xcc));
    ptrace(PTRACE_CONT, pid, 0, 0);
    waitpid(pid, &st, 0);
    if (WIFEXITED(st)) { printf("steps 0 maxcall 0 capped 0 exit %d\n", WEXITSTATUS(st)); return 0; }
    struct user_regs_struct r;
    ptrace(PTRACE_GETREGS, pid, 0, &r);
    r.rip = entry;
    ptrace(PTRACE_SETREGS, pid, 0, &r);
    ptrace(PTRACE_POKETEXT, pid, (void *)entry, (void *)orig);

    uint64_t steps = 0;
    int capped = 0, code = -1;
    for (;;) {
        ptrace(PTRACE_GETREGS, pid, 0, &r);
        long w = ptrace(PTRACE_PEEKTEXT, pid, (void *)r.rip, 0);
        if ((w & 0xff) == 0xe8) { bump(r.rip + 5 + (int32_t)(w >> 8)); total_calls++; }
        ptrace(PTRACE_SINGLESTEP, pid, 0, 0);
        waitpid(pid, &st, 0);
        if (WIFEXITED(st)) { code = WEXITSTATUS(st); break; }
        if (WIFSIGNALED(st)) { code = 128 + WTERMSIG(st); break; }
        if (++steps >= max_steps) { capped = 1; kill(pid, SIGKILL); waitpid(pid, &st, 0); break; }
    }
    uint32_t best = 0;
    for (int i = 0; i < TABLE; i++) if (vals[i] > best) best = vals[i];
    printf("steps %llu maxcall %u capped %d exit %d calls %llu\n", (unsigned long long)steps, best, capped, code, (unsigned long long)total_calls);
    return 0;
}
