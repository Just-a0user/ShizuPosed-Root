#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/mman.h>
#include <elf.h>

typedef struct {
    uint64_t x[31];
    uint64_t sp, pc, pstate;
} aarch64_regs;

static int      get_regs(pid_t pid, aarch64_regs *r);
static int      set_regs(pid_t pid, const aarch64_regs *r);
static int      write_mem(pid_t pid, uint64_t addr, const void *buf, size_t n);
static int      read_mem(pid_t pid, uint64_t addr, void *buf, size_t n);
static uint64_t find_map_base(pid_t pid, const char *name);
static uint64_t elf_sym_offset(const char *path, const char *sym);
static uint64_t scan_svc0_gadget(pid_t pid, uint64_t text_base, size_t scan_len);
static uint64_t remote_call_via_shellcode(pid_t pid, uint64_t func,
                             uint64_t a0, uint64_t a1, uint64_t a2,
                             uint64_t a3, uint64_t a4, uint64_t a5,
                             uint64_t svc_gadget, uint64_t scratch_rw);
static uint64_t remote_mmap(pid_t pid,
                             uint64_t svc_gadget,
                             size_t len, int prot, int flags);

static int get_regs(pid_t pid, aarch64_regs *r) {
    struct iovec iov = { r, sizeof(*r) };
    return ptrace(PTRACE_GETREGSET, pid, (void*)NT_PRSTATUS, &iov);
}

static int set_regs(pid_t pid, const aarch64_regs *r) {
    struct iovec iov = { (void*)r, sizeof(*r) };
    return ptrace(PTRACE_SETREGSET, pid, (void*)NT_PRSTATUS, &iov);
}

static int write_mem(pid_t pid, uint64_t addr, const void *buf, size_t n) {
    const uint8_t *p = buf;
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        uint64_t word;
        memcpy(&word, p + i, 8);
        if (ptrace(PTRACE_POKEDATA, pid, (void*)(addr + i), (void*)word) < 0)
            return -1;
    }
    if (i < n) {
        uint64_t word = 0;
        read_mem(pid, addr + i, &word, 8);
        memcpy(&word, p + i, n - i);
        if (ptrace(PTRACE_POKEDATA, pid, (void*)(addr + i), (void*)word) < 0)
            return -1;
    }
    return 0;
}

static int read_mem(pid_t pid, uint64_t addr, void *buf, size_t n) {
    uint8_t *p = buf;
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        errno = 0;
        long w = ptrace(PTRACE_PEEKDATA, pid, (void*)(addr + i), NULL);
        if (w == -1 && errno) return -1;
        memcpy(p + i, &w, 8);
    }
    if (i < n) {
        errno = 0;
        long w = ptrace(PTRACE_PEEKDATA, pid, (void*)(addr + i), NULL);
        if (w == -1 && errno) return -1;
        memcpy(p + i, &w, n - i);
    }
    return 0;
}

static uint64_t find_map_base(pid_t pid, const char *name) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[512];
    uint64_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, name)) {
            base = (uint64_t)strtoull(line, NULL, 16);
            break;
        }
    }
    fclose(f);
    return base;
}

static uint64_t elf_sym_offset(const char *path, const char *sym) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    Elf64_Ehdr eh;
    if (read(fd, &eh, sizeof(eh)) != sizeof(eh)) { close(fd); return 0; }
    lseek(fd, (off_t)eh.e_shoff, SEEK_SET);
    Elf64_Shdr *shdrs = malloc(eh.e_shnum * sizeof(Elf64_Shdr));
    if (!shdrs) { close(fd); return 0; }
    if (read(fd, shdrs, eh.e_shnum * sizeof(Elf64_Shdr)) !=
            (ssize_t)(eh.e_shnum * sizeof(Elf64_Shdr))) {
        free(shdrs); close(fd); return 0;
    }
    uint64_t off = 0;
    for (int i = 0; i < eh.e_shnum && !off; i++) {
        if (shdrs[i].sh_type != SHT_DYNSYM) continue;
        Elf64_Shdr *strtab_sh = &shdrs[shdrs[i].sh_link];
        char *strtab = malloc(strtab_sh->sh_size);
        if (!strtab) break;
        lseek(fd, (off_t)strtab_sh->sh_offset, SEEK_SET);
        read(fd, strtab, strtab_sh->sh_size);
        size_t nsym = shdrs[i].sh_size / sizeof(Elf64_Sym);
        Elf64_Sym *syms = malloc(shdrs[i].sh_size);
        if (!syms) { free(strtab); break; }
        lseek(fd, (off_t)shdrs[i].sh_offset, SEEK_SET);
        read(fd, syms, shdrs[i].sh_size);
        for (size_t j = 0; j < nsym; j++) {
            if (!strcmp(strtab + syms[j].st_name, sym)) {
                off = syms[j].st_value;
                break;
            }
        }
        free(syms);
        free(strtab);
    }
    free(shdrs);
    close(fd);
    return off;
}

static uint64_t scan_svc0_gadget(pid_t pid, uint64_t text_base, size_t scan_len) {
    if (scan_len > 0x200000) scan_len = 0x200000;
    uint8_t *buf = malloc(scan_len);
    if (!buf) return 0;
    size_t got = 0;
    while (got < scan_len) {
        size_t chunk = scan_len - got;
        if (chunk > 4096) chunk = 4096;
        if (read_mem(pid, text_base + got, buf + got, chunk) < 0) break;
        got += chunk;
    }
    uint64_t result = 0;
    for (size_t i = 0; i + 4 <= got; i += 4) {
        uint32_t insn;
        memcpy(&insn, buf + i, 4);
        if (insn == 0xd4000001u) {
            result = text_base + i;
            break;
        }
    }
    free(buf);
    return result;
}

static uint64_t remote_mmap(pid_t pid,
                             uint64_t svc_gadget,
                             size_t len, int prot, int flags) {
    aarch64_regs saved, r;
    if (get_regs(pid, &saved) < 0) return (uint64_t)-1;
    r = saved;
    r.x[0] = 0;
    r.x[1] = (uint64_t)len;
    r.x[2] = (uint64_t)prot;
    r.x[3] = (uint64_t)flags;
    r.x[4] = (uint64_t)-1;
    r.x[5] = 0;
    r.x[8] = 222;      /* __NR_mmap */
    r.pc   = svc_gadget;
    set_regs(pid, &r);
    int status;
    ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
    waitpid(pid, &status, 0);
    if (!WIFSTOPPED(status)) { set_regs(pid, &saved); return (uint64_t)-1; }
    ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
    waitpid(pid, &status, 0);
    if (!WIFSTOPPED(status)) { set_regs(pid, &saved); return (uint64_t)-1; }
    aarch64_regs after;
    get_regs(pid, &after);
    uint64_t result = after.x[0];
    set_regs(pid, &saved);
    return result;
}

static uint64_t bootstrap_scratch(pid_t pid, uint64_t svc_gadget) {
    return remote_mmap(pid, svc_gadget,
                       4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS);
}

static void remote_munmap(pid_t pid, uint64_t svc_gadget, uint64_t addr) {
    aarch64_regs saved, r;
    int status;
    get_regs(pid, &saved);
    r = saved;
    r.x[0] = addr; r.x[1] = 4096; r.x[8] = 215; /* __NR_munmap */
    r.pc = svc_gadget;
    set_regs(pid, &r);
    ptrace(PTRACE_SYSCALL, pid, NULL, NULL); waitpid(pid, &status, 0);
    ptrace(PTRACE_SYSCALL, pid, NULL, NULL); waitpid(pid, &status, 0);
    set_regs(pid, &saved);
}

/*
 * remote_call_via_shellcode — calls func(a0..a5) in the target process.
 *
 * Strategy: mmap anonymous RWX page, write shellcode starting with svc #0
 * so the first instruction at our PC redirect is a syscall — identical to
 * remote_mmap which RKP already allows. The kernel stops at syscall entry.
 * At that stop we patch x8/x0-x5 to do the REAL work (dlopen args), then
 * single-step the svc to entry and exit. We capture x0 at syscall-EXIT
 * of the OUTER svc, but the actual return value of func is captured at
 * the INNER marker svc's syscall-ENTRY before x0 is overwritten by the
 * kernel's syscall return.
 *
 * Shellcode layout (AArch64, 4-byte insns):
 *   +0x00: svc  #0        (0xd4000001) ← first insn, RKP sees svc target ✓
 *   +0x04: ldr  x9, #12  (0x5800006x) ← load func addr from literal pool
 *   +0x08: blr  x9        (0xd63f0120) ← call func(a0..a5)
 *   +0x0c: svc  #0        (0xd4000001) ← marker: we capture x0 here
 *   +0x10: <func addr, 8 bytes>
 *
 * Execution flow:
 *   1. Set PC = code_page (points at svc #0 at +0x00)
 *   2. PTRACE_SYSCALL → syscall-entry stop at +0x00's svc
 *   3. At entry stop: redirect PC to +0x04 (skip the entry svc),
 *      set x0..x5 = a0..a5 (dlopen args), resume with PTRACE_CONT
 *   4. blr x9 executes func; func returns, x0 = return value
 *   5. svc #0 at +0x0c fires → syscall-entry stop
 *   6. At entry stop: read x0 (func return value), redirect PC past
 *      the marker svc, resume with PTRACE_SYSCALL to get exit stop
 *   7. Restore saved regs, munmap code_page
 */
static uint64_t remote_call_via_shellcode(pid_t pid, uint64_t func,
                             uint64_t a0, uint64_t a1, uint64_t a2,
                             uint64_t a3, uint64_t a4, uint64_t a5,
                             uint64_t svc_gadget, uint64_t scratch_rw) {
    (void)scratch_rw;

    /* Allocate anonymous RWX page via proven svc gadget path */
    uint64_t code_page = remote_mmap(pid, svc_gadget,
                                     4096,
                                     PROT_READ | PROT_WRITE | PROT_EXEC,
                                     MAP_PRIVATE | MAP_ANONYMOUS);
    if (code_page == (uint64_t)-1ULL || code_page > (uint64_t)(-4096LL)) {
        fprintf(stderr, "[err] shellcode: mmap RWX failed (0x%lx)\n", code_page);
        return (uint64_t)-1ULL;
    }
    fprintf(stderr, "[inf] shellcode page @ 0x%lx\n", code_page);

    /*
     * Shellcode (5 x 4-byte words + 8-byte literal = 28 bytes total):
     *
     *   +0x00  svc  #0          0xd4000001  — entry gate (RKP-safe first insn)
     *   +0x04  ldr  x9, #12     0x58000069  — load func from +0x10
     *   +0x08  blr  x9          0xd63f0120  — call func
     *   +0x0c  svc  #0          0xd4000001  — marker to capture x0
     *   +0x10  func[31:0]                   — 8-byte literal
     *   +0x14  func[63:32]
     *
     * ldr x9, #12: offset from +0x04 = 12 bytes = 3 insns
     *   imm19 = 3  → encoding: 0x58000000 | (3 << 5) | 9 = 0x58000069
     */
    uint32_t sc[7];
    sc[0] = 0xd4000001u;  /* svc  #0        — entry gate            */
    sc[1] = 0x58000069u;  /* ldr  x9, #12   — load func literal      */
    sc[2] = 0xd63f0120u;  /* blr  x9        — call func(a0..a5)      */
    sc[3] = 0xd4000001u;  /* svc  #0        — marker: x0=func retval */
    sc[4] = (uint32_t)(func & 0xffffffffu);  /* func addr lo32        */
    sc[5] = (uint32_t)(func >> 32);           /* func addr hi32        */
    sc[6] = 0;                                /* padding               */

    if (write_mem(pid, code_page, sc, 6 * sizeof(uint32_t) + 4) < 0) {
        fprintf(stderr, "[err] shellcode: write_mem failed\n");
        remote_munmap(pid, svc_gadget, code_page);
        return (uint64_t)-1ULL;
    }

    /* Save registers — we restore these on every exit path */
    aarch64_regs saved, r;
    get_regs(pid, &saved);

    /* Step 1: redirect PC to code_page (+0x00 = svc #0) */
    r = saved;
    r.pc = code_page;
    /* args not set yet — the entry svc is just an RKP-safe gate */
    set_regs(pid, &r);

    /* Step 2: run to syscall-entry of the gate svc */
    int status;
    ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
    waitpid(pid, &status, 0);

    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
        int sig = WIFSTOPPED(status) ? WSTOPSIG(status) : -1;
        fprintf(stderr, "[err] shellcode: gate svc entry failed sig=%d\n", sig);
        /* restore regs — main() will PTRACE_DETACH */
        set_regs(pid, &saved);
        remote_munmap(pid, svc_gadget, code_page);
        return (uint64_t)-1ULL;
    }

    /* Step 3: at entry stop of gate svc — skip past it to +0x04,
     * set up real function arguments, resume with PTRACE_CONT
     * (not PTRACE_SYSCALL — we want func to run freely until
     * it hits the marker svc at +0x0c). */
    r = saved;
    r.x[0] = a0; r.x[1] = a1; r.x[2] = a2;
    r.x[3] = a3; r.x[4] = a4; r.x[5] = a5;
    r.pc = code_page + 4;  /* skip gate svc, land at ldr x9 */
    set_regs(pid, &r);

    ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
    waitpid(pid, &status, 0);

    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
        int sig = WIFSTOPPED(status) ? WSTOPSIG(status) : -1;
        fprintf(stderr, "[err] shellcode: marker svc entry failed sig=%d"
                " (func may have crashed or RKP killed the anon page)\n", sig);
        set_regs(pid, &saved);
        remote_munmap(pid, svc_gadget, code_page);
        return (uint64_t)-1ULL;
    }

    /* Step 4: at syscall-entry of marker svc — read x0 NOW.
     * This is BEFORE the kernel overwrites x0 with the syscall return.
     * x0 = func's return value (dlopen handle / dlsym address). */
    aarch64_regs after;
    get_regs(pid, &after);
    uint64_t ret = after.x[0];
    fprintf(stderr, "[inf] shellcode: func retval x0=0x%lx (at marker svc entry)\n", ret);

    /* Step 5: skip the marker svc entirely — redirect past it, resume */
    r = after;
    r.pc = code_page + 16;  /* jump past marker svc to literal pool — harmless */
    r.x[8] = 172;           /* getpid — if we somehow re-enter a svc, it's safe */
    set_regs(pid, &r);
    /* Use PTRACE_CONT — we just need the process to stop at next natural
     * point so we can restore. Plant brk #0 at literal pool? No —
     * just restore and detach. The process will fault on the literal bytes
     * — so instead redirect to svc_gadget directly. */
    r.pc = svc_gadget;
    r.x[8] = 172;  /* getpid — harmless */
    set_regs(pid, &r);
    ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
    waitpid(pid, &status, 0);  /* syscall entry for getpid */
    if (WIFSTOPPED(status))
        ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
    waitpid(pid, &status, 0);  /* syscall exit */

    /* Restore saved registers and clean up */
    set_regs(pid, &saved);
    remote_munmap(pid, svc_gadget, code_page);

    return ret;
}

int main(int argc, char *argv[]) {
    if (argc < 4) {
        fprintf(stderr, "usage: root_inject <pid> <so_path> <entry_sym>\n");
        return 1;
    }
    pid_t  target  = (pid_t)atoi(argv[1]);
    char  *so_path = argv[2];
    char  *entry   = argv[3];

    if (ptrace(PTRACE_ATTACH, target, NULL, NULL) < 0) {
        fprintf(stderr, "[err] ptrace attach: %s\n", strerror(errno));
        return 1;
    }
    int status;
    waitpid(target, &status, 0);

    uint64_t libc_base = find_map_base(target, "/apex/com.android.runtime/lib64/bionic/libc.so");
    if (!libc_base) libc_base = find_map_base(target, "libc.so");
    if (!libc_base) {
        fprintf(stderr, "[err] libc not found\n");
        ptrace(PTRACE_DETACH, target, NULL, NULL);
        return 1;
    }

    uint64_t svc_gadget = scan_svc0_gadget(target, libc_base, 0x80000);
    if (!svc_gadget) {
        fprintf(stderr, "[err] no svc #0 gadget found\n");
        ptrace(PTRACE_DETACH, target, NULL, NULL);
        return 1;
    }
    fprintf(stderr, "[inf] svc #0 gadget @ 0x%lx\n", svc_gadget);

    uint64_t scratch = bootstrap_scratch(target, svc_gadget);
    if (scratch == (uint64_t)-1ULL || scratch > (uint64_t)(-4096LL)) {
        fprintf(stderr, "[err] scratch mmap failed (ret=0x%lx)\n", scratch);
        ptrace(PTRACE_DETACH, target, NULL, NULL);
        return 1;
    }
    fprintf(stderr, "[inf] scratch RW page @ 0x%lx\n", scratch);

    char libc_path[256];
    {
        char mpath[64];
        snprintf(mpath, sizeof(mpath), "/proc/%d/maps", target);
        FILE *f = fopen(mpath, "r");
        char line[512];
        libc_path[0] = 0;
        while (f && fgets(line, sizeof(line), f)) {
            if (strstr(line, "libc.so") && strstr(line, "r-xp")) {
                char *p = strchr(line, '/');
                if (p) {
                    strncpy(libc_path, p, sizeof(libc_path)-1);
                    libc_path[strcspn(libc_path, "\n")] = 0;
                    break;
                }
            }
        }
        if (f) fclose(f);
    }
    if (!libc_path[0])
        strcpy(libc_path, "/apex/com.android.runtime/lib64/bionic/libc.so");

    uint64_t dlopen_off = elf_sym_offset(libc_path, "dlopen");
    uint64_t dlsym_off  = elf_sym_offset(libc_path, "dlsym");
    if (!dlopen_off || !dlsym_off) {
        dlopen_off = elf_sym_offset(libc_path, "__loader_dlopen");
        dlsym_off  = elf_sym_offset(libc_path, "__loader_dlsym");
    }
    if (!dlopen_off || !dlsym_off) {
        fprintf(stderr, "[err] dlopen/dlsym not found in %s\n", libc_path);
        remote_munmap(target, svc_gadget, scratch);
        ptrace(PTRACE_DETACH, target, NULL, NULL);
        return 1;
    }
    uint64_t dlopen_fn = libc_base + dlopen_off;
    uint64_t dlsym_fn  = libc_base + dlsym_off;
    fprintf(stderr, "[inf] dlopen=0x%lx dlsym=0x%lx\n", dlopen_fn, dlsym_fn);

    /* Write so_path string to scratch page */
    size_t path_len = strlen(so_path) + 1;
    if (path_len > 512) path_len = 512;
    write_mem(target, scratch, so_path, path_len);

    /* Call dlopen(so_path, RTLD_NOW=2) */
    uint64_t handle = remote_call_via_shellcode(target, dlopen_fn,
                                  scratch, 2, 0, 0, 0, 0,
                                  svc_gadget, scratch);
    if (!handle || handle == (uint64_t)-1ULL) {
        fprintf(stderr, "[err] dlopen returned NULL — SELinux may block"
                " cross-domain load from this path\n");
        remote_munmap(target, svc_gadget, scratch);
        ptrace(PTRACE_DETACH, target, NULL, NULL);
        return 2;
    }
    fprintf(stderr, "[inf] dlopen handle=0x%lx\n", handle);

    /* Write entry symbol name to scratch+512 */
    size_t entry_len = strlen(entry) + 1;
    if (entry_len > 512) entry_len = 512;
    uint64_t entry_addr = scratch + 512;
    write_mem(target, entry_addr, entry, entry_len);

    /* Call dlsym(handle, entry) */
    uint64_t fn = remote_call_via_shellcode(target, dlsym_fn,
                              handle, entry_addr, 0, 0, 0, 0,
                              svc_gadget, scratch);
    if (!fn || fn == (uint64_t)-1ULL) {
        fprintf(stderr, "[err] dlsym(%s) returned NULL\n", entry);
        remote_munmap(target, svc_gadget, scratch);
        ptrace(PTRACE_DETACH, target, NULL, NULL);
        return 2;
    }
    fprintf(stderr, "[inf] entry fn=0x%lx\n", fn);

    /* Sanity: handle and fn must differ — if equal, dlopen returned scratch */
    if (fn == handle) {
        fprintf(stderr, "[err] dlopen/dlsym returned same address (0x%lx)"
                " — dlopen likely failed silently, so path unreachable?\n", fn);
        remote_munmap(target, svc_gadget, scratch);
        ptrace(PTRACE_DETACH, target, NULL, NULL);
        return 2;
    }

    /* Call xposed_init() */
    remote_call_via_shellcode(target, fn, 0, 0, 0, 0, 0, 0,
                svc_gadget, scratch);

    /* Clean up scratch page */
    remote_munmap(target, svc_gadget, scratch);

    ptrace(PTRACE_DETACH, target, NULL, NULL);
    fprintf(stderr, "[inf] done\n");
    return 0;
}
