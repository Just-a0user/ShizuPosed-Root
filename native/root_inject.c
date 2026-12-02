// root_inject.c — aarch64, Android 17, no libdl dependency
// Injects a .so into an already-running process via ptrace + remote dlopen.
// dlopen address resolved by parsing the target's ELF from disk directly.
// Build: aarch64-linux-android29-clang -static -O2 -Wall -Wextra -o root_inject root_inject.c
// Usage: su -c "root_inject <pid> <path_to_so> [entry_symbol]"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <elf.h>

typedef struct user_pt_regs regs_t;

// ── ELF sym resolution (no dlopen/dlsym) ─────────────────────────────────────

static uintptr_t maps_find_base(pid_t pid, const char *name) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;

    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, "r-xp") && !strstr(line, "r--p")) continue;
        if (!strstr(line, name)) continue;
        base = (uintptr_t)strtoull(line, NULL, 16);
        break;
    }
    fclose(f);
    return base;
}

static int maps_find_path(pid_t pid, const char *name, char *out, size_t out_sz) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, name)) continue;
        char *p = strrchr(line, ' ');
        if (!p) continue;
        p++;
        size_t len = strlen(p);
        if (len && p[len-1] == '\n') p[--len] = '\0';
        if (len == 0) continue;
        strncpy(out, p, out_sz - 1);
        out[out_sz - 1] = '\0';
        found = 1;
        break;
    }
    fclose(f);
    return found ? 0 : -1;
}

static uintptr_t elf_sym_offset(const char *so_path, const char *sym_name) {
    int fd = open(so_path, O_RDONLY);
    if (fd < 0) { perror("open so"); return 0; }

    Elf64_Ehdr ehdr;
    if (read(fd, &ehdr, sizeof(ehdr)) != sizeof(ehdr)) goto fail;
    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0) goto fail;
    if (ehdr.e_ident[EI_CLASS] != ELFCLASS64) goto fail;
    if (ehdr.e_shoff == 0 || ehdr.e_shnum == 0) goto fail;

    size_t shdr_sz = ehdr.e_shnum * sizeof(Elf64_Shdr);
    Elf64_Shdr *shdrs = malloc(shdr_sz);
    if (!shdrs) goto fail;

    if (lseek(fd, (off_t)ehdr.e_shoff, SEEK_SET) < 0) { free(shdrs); goto fail; }
    if (read(fd, shdrs, shdr_sz) != (ssize_t)shdr_sz) { free(shdrs); goto fail; }

    Elf64_Shdr *dynsym_sh = NULL;
    for (int i = 0; i < ehdr.e_shnum; i++) {
        if (shdrs[i].sh_type == SHT_DYNSYM) {
            dynsym_sh = &shdrs[i];
            break;
        }
    }
    if (!dynsym_sh || dynsym_sh->sh_link >= (unsigned)ehdr.e_shnum) {
        free(shdrs); goto fail;
    }

    Elf64_Shdr *dynstr_sh = &shdrs[dynsym_sh->sh_link];

    char *strtab = malloc(dynstr_sh->sh_size);
    if (!strtab) { free(shdrs); goto fail; }
    if (lseek(fd, (off_t)dynstr_sh->sh_offset, SEEK_SET) < 0) {
        free(strtab); free(shdrs); goto fail;
    }
    if (read(fd, strtab, dynstr_sh->sh_size) != (ssize_t)dynstr_sh->sh_size) {
        free(strtab); free(shdrs); goto fail;
    }

    size_t nsyms = dynsym_sh->sh_size / sizeof(Elf64_Sym);
    Elf64_Sym *syms = malloc(dynsym_sh->sh_size);
    if (!syms) { free(strtab); free(shdrs); goto fail; }
    if (lseek(fd, (off_t)dynsym_sh->sh_offset, SEEK_SET) < 0) {
        free(syms); free(strtab); free(shdrs); goto fail;
    }
    if (read(fd, syms, dynsym_sh->sh_size) != (ssize_t)dynsym_sh->sh_size) {
        free(syms); free(strtab); free(shdrs); goto fail;
    }

    uintptr_t offset = 0;
    for (size_t i = 0; i < nsyms; i++) {
        if (syms[i].st_name >= dynstr_sh->sh_size) continue;
        if (strcmp(&strtab[syms[i].st_name], sym_name) == 0) {
            offset = (uintptr_t)syms[i].st_value;
            break;
        }
    }

    free(syms); free(strtab); free(shdrs);
    close(fd);
    return offset;

fail:
    close(fd);
    return 0;
}

static uintptr_t resolve_remote_sym(pid_t pid, const char *lib_name,
                                     const char *sym_name) {
    char so_path[512];
    if (maps_find_path(pid, lib_name, so_path, sizeof(so_path)) != 0) {
        fprintf(stderr, "resolve: %s not mapped in pid %d\n", lib_name, pid);
        return 0;
    }
    uintptr_t base = maps_find_base(pid, lib_name);
    if (!base) {
        fprintf(stderr, "resolve: no executable base for %s\n", lib_name);
        return 0;
    }
    uintptr_t off = elf_sym_offset(so_path, sym_name);
    if (!off) {
        fprintf(stderr, "resolve: %s not found in %s\n", sym_name, so_path);
        return 0;
    }
    uintptr_t va = base + off;
    fprintf(stderr, "resolve: %s!%s = 0x%lx\n", lib_name, sym_name, va);
    return va;
}

// ── ptrace helpers ────────────────────────────────────────────────────────────

static int read_regs(pid_t pid, regs_t *r) {
    struct iovec iov = { r, sizeof(*r) };
    return ptrace(PTRACE_GETREGSET, pid, (void*)(uintptr_t)1, &iov);
}
static int write_regs(pid_t pid, regs_t *r) {
    struct iovec iov = { r, sizeof(*r) };
    return ptrace(PTRACE_SETREGSET, pid, (void*)(uintptr_t)1, &iov);
}
static int write_mem(pid_t pid, uintptr_t addr, const void *data, size_t len) {
    struct iovec l = { (void*)data, len };
    struct iovec rem = { (void*)addr, len };
    return process_vm_writev(pid, &l, 1, &rem, 1, 0) == (ssize_t)len ? 0 : -1;
}

static int remote_call(pid_t pid, uintptr_t func, uintptr_t arg0, uintptr_t arg1,
                        uintptr_t *retval) {
    regs_t orig, r;
    if (read_regs(pid, &orig) != 0) { perror("GETREGSET"); return -1; }
    r = orig;
    r.regs[0]  = arg0;
    r.regs[1]  = arg1;
    r.pc       = func;
    r.regs[30] = 0x4; // LR → unmapped → signal → waitpid catches it

    if (write_regs(pid, &r) != 0) { perror("SETREGSET"); return -1; }
    if (ptrace(PTRACE_CONT, pid, NULL, NULL) != 0) { perror("CONT"); return -1; }

    int status;
    waitpid(pid, &status, 0);

    regs_t after;
    if (read_regs(pid, &after) != 0) { perror("post GETREGSET"); return -1; }
    if (retval) *retval = after.regs[0];

    write_regs(pid, &orig);
    return 0;
}

// ── main ─────────────────────────────────────────────────────────────────────

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: root_inject <pid> <path_to.so> [entry_symbol]\n");
        return 1;
    }

    pid_t pid       = (pid_t)atoi(argv[1]);
    const char *so  = argv[2];
    const char *sym = argc > 3 ? argv[3] : NULL;

    uintptr_t dlopen_va = resolve_remote_sym(pid, "libdl.so", "dlopen");
    if (!dlopen_va)
        dlopen_va = resolve_remote_sym(pid, "libc.so", "dlopen");
    if (!dlopen_va) {
        fprintf(stderr, "cannot resolve dlopen in target\n");
        return 1;
    }

    uintptr_t dlsym_va = 0;
    if (sym) {
        dlsym_va = resolve_remote_sym(pid, "libdl.so", "dlsym");
        if (!dlsym_va)
            dlsym_va = resolve_remote_sym(pid, "libc.so", "dlsym");
    }

    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) != 0) {
        perror("PTRACE_ATTACH — run via su");
        return 1;
    }
    int status;
    waitpid(pid, &status, 0);

    regs_t r;
    read_regs(pid, &r);
    uintptr_t scratch = r.sp - 512;

    size_t so_len = strlen(so) + 1;
    if (write_mem(pid, scratch, so, so_len) != 0) {
        fprintf(stderr, "write_mem failed\n");
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return 1;
    }

    uintptr_t handle = 0;
    if (remote_call(pid, dlopen_va, scratch, 2, &handle) != 0) {
        fprintf(stderr, "remote dlopen call failed\n");
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return 1;
    }
    if (!handle) {
        fprintf(stderr, "remote dlopen returned NULL — SELinux likely blocking\n");
        ptrace(PTRACE_DETACH, pid, NULL, NULL);
        return 1;
    }
    fprintf(stderr, "dlopen succeeded, handle=0x%lx\n", handle);

    if (sym && dlsym_va) {
        uintptr_t sym_scratch = scratch + so_len + 8;
        size_t sym_len = strlen(sym) + 1;
        write_mem(pid, sym_scratch, sym, sym_len);

        uintptr_t entry = 0;
        remote_call(pid, dlsym_va, handle, sym_scratch, &entry);
        if (entry) {
            fprintf(stderr, "calling %s at 0x%lx\n", sym, entry);
            remote_call(pid, entry, 0, 0, NULL);
        } else {
            fprintf(stderr, "dlsym(%s) returned NULL\n", sym);
        }
    }

    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return 0;
}
