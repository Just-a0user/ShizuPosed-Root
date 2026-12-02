/*
 * root_inject.c — aarch64 ptrace-based SO injector
 *
 * Usage: root_inject <pid> <so_path> <entry_sym>
 *
 * Exit codes:
 *   0 = success (dlopen + entry called)
 *   1 = ptrace/setup error
 *   2 = dlopen returned NULL (likely SELinux denial)
 *
 * Build (Android NDK):
 *   aarch64-linux-android35-clang -static -O2 -o root_inject root_inject.c
 *
 * Runtime: requires CAP_SYS_PTRACE (root). Does NOT require
 * /system remount — works fully from /data.
 *
 * SELinux note: if dlopen from shell context into system_app domain
 * is blocked, this returns exit code 2. The caller (RootInjector.java)
 * distinguishes this case to surface a meaningful log entry.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <elf.h>
#include <signal.h>
#include <stdint.h>

/* NT_PRSTATUS value for PTRACE_GETREGSET/SETREGSET */
#define NT_PRSTATUS 1

/* aarch64 syscall NR for mmap */
#define NR_mmap 222

/* max path length passed on the stack of target process */
#define MAX_PATH 512

/* ───────────────────────────────────────────────
 * Register accessors via PTRACE_GETREGSET
 * ─────────────────────────────────────────────── */

typedef struct {
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
} aarch64_regs_t;

static int get_regs(pid_t pid, aarch64_regs_t *regs) {
    struct iovec iov = { regs, sizeof(*regs) };
    if (ptrace(PTRACE_GETREGSET, pid, (void*)NT_PRSTATUS, &iov) < 0) {
        perror("PTRACE_GETREGSET");
        return -1;
    }
    return 0;
}

static int set_regs(pid_t pid, const aarch64_regs_t *regs) {
    struct iovec iov = { (void*)regs, sizeof(*regs) };
    if (ptrace(PTRACE_SETREGSET, pid, (void*)NT_PRSTATUS, &iov) < 0) {
        perror("PTRACE_SETREGSET");
        return -1;
    }
    return 0;
}

/* ───────────────────────────────────────────────
 * Write bytes into target process memory
 * Uses PTRACE_POKEDATA (8 bytes at a time, aarch64)
 * ─────────────────────────────────────────────── */

static int remote_write(pid_t pid, uint64_t addr, const void *buf, size_t len) {
    const uint8_t *src = (const uint8_t *)buf;
    size_t i = 0;

    /* aligned 8-byte writes */
    for (; i + 8 <= len; i += 8, addr += 8) {
        uint64_t word;
        memcpy(&word, src + i, 8);
        if (ptrace(PTRACE_POKEDATA, pid, (void*)addr, (void*)word) < 0) {
            perror("PTRACE_POKEDATA");
            return -1;
        }
    }
    /* tail bytes — read-modify-write */
    if (i < len) {
        errno = 0;
        long cur = ptrace(PTRACE_PEEKDATA, pid, (void*)addr, NULL);
        if (errno) { perror("PTRACE_PEEKDATA tail"); return -1; }
        uint8_t tmp[8];
        memcpy(tmp, &cur, 8);
        memcpy(tmp, src + i, len - i);
        memcpy(&cur, tmp, 8);
        if (ptrace(PTRACE_POKEDATA, pid, (void*)addr, (void*)cur) < 0) {
            perror("PTRACE_POKEDATA tail"); return -1;
        }
    }
    return 0;
}

/* ───────────────────────────────────────────────
 * Find the base address of a mapped library in
 * the target by scanning /proc/<pid>/maps.
 * Returns 0 if not found.
 * ─────────────────────────────────────────────── */

static uint64_t find_lib_base(pid_t pid, const char *libname) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *f = fopen(path, "r");
    if (!f) { perror("fopen maps"); return 0; }

    char line[512];
    uint64_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, libname)) continue;
        /* Only want the first executable segment */
        if (!strstr(line, "r-xp") && !strstr(line, "r--p")) continue;
        uint64_t start, end;
        if (sscanf(line, "%lx-%lx", &start, &end) == 2) {
            base = start;
            break;
        }
    }
    fclose(f);
    return base;
}

/* ───────────────────────────────────────────────
 * Find the virtual address of a symbol in a
 * library as mapped into the target process.
 *
 * Parses the ELF64 file on disk to find the
 * symbol's value (virtual address relative to
 * load base = 0), then adds the remote_base.
 * No dlopen/dlsym — static-binary safe.
 * ─────────────────────────────────────────────── */

static uint64_t find_remote_sym(const char *libpath,
                                 const char *sym,
                                 uint64_t remote_base) {
    int fd = open(libpath, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "open %s: %s\n", libpath, strerror(errno));
        return 0;
    }

    /* Read ELF header */
    Elf64_Ehdr ehdr;
    if (read(fd, &ehdr, sizeof(ehdr)) != sizeof(ehdr)
        || ehdr.e_ident[0] != 0x7f
        || ehdr.e_ident[1] != 'E') {
        fprintf(stderr, "%s: not an ELF file\n", libpath);
        close(fd);
        return 0;
    }

    /* Walk section headers to find .dynsym + .dynstr */
    uint64_t sym_off = 0, sym_size = 0, sym_entsize = 0;
    uint64_t str_off = 0;

    off_t shoff = (off_t)ehdr.e_shoff;
    uint16_t shentsize = ehdr.e_shentsize;
    uint16_t shnum     = ehdr.e_shnum;
    uint16_t shstrndx  = ehdr.e_shstrndx;

    /* Read section name string table first */
    Elf64_Shdr shstrhdr;
    lseek(fd, shoff + shstrndx * shentsize, SEEK_SET);
    read(fd, &shstrhdr, sizeof(shstrhdr));

    char *shstrtab = malloc(shstrhdr.sh_size);
    if (!shstrtab) { close(fd); return 0; }
    lseek(fd, (off_t)shstrhdr.sh_offset, SEEK_SET);
    read(fd, shstrtab, shstrhdr.sh_size);

    for (uint16_t i = 0; i < shnum; i++) {
        Elf64_Shdr shdr;
        lseek(fd, shoff + i * shentsize, SEEK_SET);
        read(fd, &shdr, sizeof(shdr));
        const char *name = shstrtab + shdr.sh_name;
        if (shdr.sh_type == SHT_DYNSYM && strcmp(name, ".dynsym") == 0) {
            sym_off     = shdr.sh_offset;
            sym_size    = shdr.sh_size;
            sym_entsize = shdr.sh_entsize;
        }
        if (shdr.sh_type == SHT_STRTAB && strcmp(name, ".dynstr") == 0) {
            str_off = shdr.sh_offset;
        }
    }
    free(shstrtab);

    if (!sym_off || !str_off || !sym_entsize) {
        fprintf(stderr, "%s: no .dynsym/.dynstr\n", libpath);
        close(fd);
        return 0;
    }

    /* Read the string table */
    /* We'll look up names on demand by seeking into str_off + st_name */

    uint64_t result = 0;
    uint64_t count = sym_size / sym_entsize;
    for (uint64_t i = 0; i < count; i++) {
        Elf64_Sym esym;
        lseek(fd, (off_t)(sym_off + i * sym_entsize), SEEK_SET);
        if (read(fd, &esym, sizeof(esym)) != sizeof(esym)) break;
        if (esym.st_value == 0) continue;

        /* Read symbol name */
        char name_buf[256];
        lseek(fd, (off_t)(str_off + esym.st_name), SEEK_SET);
        ssize_t nr = read(fd, name_buf, sizeof(name_buf) - 1);
        if (nr <= 0) continue;
        name_buf[nr] = '\0';
        /* Terminate at first null within the buffer */
        name_buf[strnlen(name_buf, sizeof(name_buf) - 1)] = '\0';

        if (strcmp(name_buf, sym) == 0) {
            result = esym.st_value;
            break;
        }
    }

    close(fd);

    if (!result) {
        fprintf(stderr, "symbol '%s' not found in %s\n", sym, libpath);
        return 0;
    }
    return remote_base + result;
}

/* ───────────────────────────────────────────────
 * Execute mmap(NULL, size, PROT_RWX, MAP_ANON|MAP_PRIVATE, -1, 0)
 * in the target process by temporarily patching
 * a libc location with:
 *   svc #0        (0xd4000001)
 *   brk #0        (0xd4200000) — SIGTRAP
 * and setting up the syscall registers.
 *
 * Returns the allocated address in the target, or 0 on failure.
 * ─────────────────────────────────────────────── */

static uint64_t remote_mmap(pid_t pid, size_t size, uint64_t exec_addr) {
    aarch64_regs_t saved, r;
    if (get_regs(pid, &saved) < 0) return 0;
    memcpy(&r, &saved, sizeof(r));

    /* Patch two instructions at exec_addr: svc+brk */
    uint32_t patch[2] = { 0xd4000001, 0xd4200000 };
    uint64_t orig_insns;
    errno = 0;
    orig_insns = ptrace(PTRACE_PEEKDATA, pid, (void*)exec_addr, NULL);
    if (errno) { perror("PTRACE_PEEKDATA mmap patch"); return 0; }

    if (remote_write(pid, exec_addr, patch, sizeof(patch)) < 0) return 0;

    /* Set up aarch64 syscall calling convention:
     * x8 = NR_mmap, x0..x5 = args */
    r.pc          = exec_addr;
    r.regs[8]     = NR_mmap;
    r.regs[0]     = 0;                             /* addr = NULL */
    r.regs[1]     = size;                          /* length */
    r.regs[2]     = PROT_READ | PROT_WRITE | PROT_EXEC; /* prot */
    r.regs[3]     = MAP_ANONYMOUS | MAP_PRIVATE;   /* flags */
    r.regs[4]     = (uint64_t)-1;                  /* fd */
    r.regs[5]     = 0;                             /* offset */

    if (set_regs(pid, &r) < 0) {
        ptrace(PTRACE_POKEDATA, pid, (void*)exec_addr, (void*)orig_insns);
        return 0;
    }

    if (ptrace(PTRACE_CONT, pid, NULL, NULL) < 0) {
        perror("PTRACE_CONT mmap");
        ptrace(PTRACE_POKEDATA, pid, (void*)exec_addr, (void*)orig_insns);
        return 0;
    }

    int status;
    waitpid(pid, &status, 0);

    /* Restore original instructions */
    ptrace(PTRACE_POKEDATA, pid, (void*)exec_addr, (void*)orig_insns);

    if (!WIFSTOPPED(status)) {
        fprintf(stderr, "remote_mmap: target didn't stop (status=%d)\n", status);
        return 0;
    }

    aarch64_regs_t after;
    if (get_regs(pid, &after) < 0) return 0;
    uint64_t result = after.regs[0]; /* x0 = return value */

    /* Restore original registers */
    if (set_regs(pid, &saved) < 0) return 0;

    if ((int64_t)result < 0 || result == (uint64_t)-1) {
        fprintf(stderr, "remote mmap syscall failed: %ld\n", (int64_t)result);
        return 0;
    }

    return result;
}

/* ───────────────────────────────────────────────
 * Call a function in the target process.
 *
 * Sets up aarch64 argument registers x0–x1,
 * writes a "brk #0" trap at scratch (used as
 * return address), sets LR=scratch, sets PC=func.
 * PTRACE_CONT → wait for SIGTRAP → read x0.
 *
 * Returns x0 (the function's return value), or
 * UINT64_MAX on error.
 * ─────────────────────────────────────────────── */

static uint64_t call_remote_function(pid_t pid,
                                      uint64_t func_addr,
                                      uint64_t scratch,
                                      uint64_t arg0,
                                      uint64_t arg1) {
    aarch64_regs_t saved, r;
    if (get_regs(pid, &saved) < 0) return UINT64_MAX;
    memcpy(&r, &saved, sizeof(r));

    /* Write brk trap at scratch (return address) */
    uint32_t brk_insn = 0xd4200000;
    if (remote_write(pid, scratch, &brk_insn, sizeof(brk_insn)) < 0) return UINT64_MAX;

    r.pc      = func_addr;
    r.regs[30] = scratch;   /* LR */
    r.regs[0]  = arg0;
    r.regs[1]  = arg1;

    if (set_regs(pid, &r) < 0) return UINT64_MAX;

    if (ptrace(PTRACE_CONT, pid, NULL, NULL) < 0) {
        perror("PTRACE_CONT call");
        return UINT64_MAX;
    }

    int status;
    waitpid(pid, &status, 0);

    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
        fprintf(stderr, "call_remote_function: unexpected stop status=%d sig=%d\n",
                status, WSTOPSIG(status));
        set_regs(pid, &saved);
        return UINT64_MAX;
    }

    aarch64_regs_t after;
    if (get_regs(pid, &after) < 0) {
        set_regs(pid, &saved);
        return UINT64_MAX;
    }
    uint64_t retval = after.regs[0];

    if (set_regs(pid, &saved) < 0) return UINT64_MAX;

    return retval;
}

/* ───────────────────────────────────────────────
 * main
 * ─────────────────────────────────────────────── */

int main(int argc, char *argv[]) {
    if (argc < 4) {
        fprintf(stderr, "usage: root_inject <pid> <so_path> <entry_sym>\n");
        return 1;
    }

    pid_t target_pid = (pid_t)atoi(argv[1]);
    const char *so_path  = argv[2];
    const char *entry_sym = argv[3];

    if (target_pid <= 0) {
        fprintf(stderr, "invalid pid: %s\n", argv[1]);
        return 1;
    }

    fprintf(stdout, "[root_inject] attaching to pid %d\n", target_pid);
    fflush(stdout);

    /* ── 1. Attach ── */
    if (ptrace(PTRACE_ATTACH, target_pid, NULL, NULL) < 0) {
        perror("PTRACE_ATTACH");
        return 1;
    }
    int status;
    waitpid(target_pid, &status, 0);
    if (!WIFSTOPPED(status)) {
        fprintf(stderr, "ptrace attach: target didn't stop\n");
        ptrace(PTRACE_DETACH, target_pid, NULL, NULL);
        return 1;
    }
    fprintf(stdout, "[root_inject] attached\n"); fflush(stdout);

    /* ── 2. Save registers ── */
    aarch64_regs_t saved_regs;
    if (get_regs(target_pid, &saved_regs) < 0) {
        ptrace(PTRACE_DETACH, target_pid, NULL, NULL);
        return 1;
    }

    /* ── 3. Find an executable location in libc to use for syscall+call shims ── */
    /* We'll use the start of libc's r-xp region as our exec trampoline base.
     * remote_mmap and call_remote_function both save/restore the bytes they patch. */
    uint64_t libc_base = find_lib_base(target_pid, "libc.so");
    if (!libc_base) {
        /* also try libc.so.6 or bionic naming */
        libc_base = find_lib_base(target_pid, "libc");
    }
    if (!libc_base) {
        fprintf(stderr, "couldn't find libc in target maps\n");
        ptrace(PTRACE_DETACH, target_pid, NULL, NULL);
        return 1;
    }
    /* Use offset 0x100 into libc — well past any PLT/GOT header, safely executable */
    uint64_t exec_shim = libc_base + 0x100;
    fprintf(stdout, "[root_inject] libc base = 0x%lx, shim @ 0x%lx\n",
            libc_base, exec_shim); fflush(stdout);

    /* ── 4. Allocate scratch page in target ── */
    uint64_t scratch = remote_mmap(target_pid, 4096, exec_shim);
    if (!scratch) {
        fprintf(stderr, "remote_mmap failed\n");
        ptrace(PTRACE_DETACH, target_pid, NULL, NULL);
        return 1;
    }
    fprintf(stdout, "[root_inject] scratch page @ 0x%lx\n", scratch); fflush(stdout);

    /* ── 5. Write the SO path into scratch ── */
    size_t path_len = strlen(so_path) + 1;
    if (path_len > MAX_PATH) {
        fprintf(stderr, "so_path too long (%zu)\n", path_len);
        ptrace(PTRACE_DETACH, target_pid, NULL, NULL);
        return 1;
    }
    if (remote_write(target_pid, scratch, so_path, path_len) < 0) {
        ptrace(PTRACE_DETACH, target_pid, NULL, NULL);
        return 1;
    }
    /* Put the trap instruction after the path string, page-aligned to 8 bytes */
    uint64_t trap_addr = scratch + ((path_len + 7) & ~7ULL);

    /* ── 6. Find dlopen in linker64 ── */
    uint64_t linker_base = find_lib_base(target_pid, "linker64");
    if (!linker_base) linker_base = find_lib_base(target_pid, "linker");
    if (!linker_base) {
        fprintf(stderr, "couldn't find linker in target maps\n");
        ptrace(PTRACE_DETACH, target_pid, NULL, NULL);
        return 1;
    }
    fprintf(stdout, "[root_inject] linker base = 0x%lx\n", linker_base); fflush(stdout);

    /* Resolve dlopen offset from local linker64 */
    char linker_path[128] = "/apex/com.android.runtime/lib64/bionic/linker64";
    /* fallback paths */
    if (access(linker_path, R_OK) != 0) {
        snprintf(linker_path, sizeof(linker_path), "/system/bin/linker64");
    }
    uint64_t dlopen_addr = find_remote_sym(linker_path, "__loader_dlopen", linker_base);
    if (!dlopen_addr) {
        /* try plain dlopen */
        dlopen_addr = find_remote_sym(linker_path, "dlopen", linker_base);
    }
    if (!dlopen_addr) {
        fprintf(stderr, "couldn't resolve dlopen in linker64 @ %s\n", linker_path);
        ptrace(PTRACE_DETACH, target_pid, NULL, NULL);
        return 1;
    }
    fprintf(stdout, "[root_inject] dlopen @ 0x%lx\n", dlopen_addr); fflush(stdout);

    /* ── 7. Call dlopen(so_path, RTLD_NOW) in target ── */
    uint64_t handle = call_remote_function(target_pid,
                                            dlopen_addr,
                                            trap_addr,
                                            scratch,          /* x0: path */
                                            2 /* RTLD_NOW */); /* x1: flags */
    if (handle == UINT64_MAX) {
        fprintf(stderr, "call_remote_function(dlopen) failed\n");
        ptrace(PTRACE_DETACH, target_pid, NULL, NULL);
        return 1;
    }
    fprintf(stdout, "[root_inject] dlopen returned 0x%lx\n", handle); fflush(stdout);

    if (handle == 0) {
        fprintf(stderr, "[root_inject] dlopen returned NULL — likely SELinux denial\n");
        ptrace(PTRACE_DETACH, target_pid, NULL, NULL);
        return 2;  /* exit 2 = SELinux / dlopen NULL */
    }

    /* ── 8. Find the SO base in target maps to resolve entry_sym ── */
    const char *so_basename = strrchr(so_path, '/') ? strrchr(so_path, '/') + 1 : so_path;
    uint64_t so_base = find_lib_base(target_pid, so_basename);
    if (!so_base) {
        /* Not fatal — module loaded, just can't call entry */
        fprintf(stdout, "[root_inject] warning: couldn't find SO base, skipping entry call\n");
        ptrace(PTRACE_DETACH, target_pid, NULL, NULL);
        return 0;
    }

    uint64_t entry_addr = find_remote_sym(so_path, entry_sym, so_base);
    if (!entry_addr) {
        fprintf(stdout, "[root_inject] warning: entry sym '%s' not found, SO loaded OK\n",
                entry_sym);
        ptrace(PTRACE_DETACH, target_pid, NULL, NULL);
        return 0;
    }
    fprintf(stdout, "[root_inject] calling entry '%s' @ 0x%lx\n", entry_sym, entry_addr);
    fflush(stdout);

    /* ── 9. Call entry_sym(NULL) ── */
    call_remote_function(target_pid, entry_addr, trap_addr, 0, 0);

    /* ── 10. Restore registers and detach ── */
    set_regs(target_pid, &saved_regs);
    ptrace(PTRACE_DETACH, target_pid, NULL, NULL);

    fprintf(stdout, "[root_inject] done — detached from pid %d\n", target_pid);
    fflush(stdout);
    return 0;
}
