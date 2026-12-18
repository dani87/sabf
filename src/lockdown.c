// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// A second layer under the sandbox, for the sabf command only (main.c): when the permissions leave no way to start a
// program, the kernel is told so, with a seccomp filter. guard.c has refused everything here already. This is for a
// memory bug that gets around guard.c: it still can't run a shell. Files and the network aren't covered. A filter
// can't be taken back and holds for the whole process, so libsabf.a doesn't have this file.

#define _GNU_SOURCE  // syscall

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

bool lockdown(void);

// linux/seccomp.h, linux/filter.h and linux/audit.h, spelled out: builds without kernel headers (Alpine's build-base)
// must work too
#if defined(__x86_64__) && !defined(__ILP32__)
#define ARCH 0xC000003Eu  // AUDIT_ARCH_X86_64
#elif defined(__aarch64__) && !defined(__AARCH64EB__)
#define ARCH 0xC00000B7u  // AUDIT_ARCH_AARCH64
#endif

#if defined(ARCH) && defined(SYS_seccomp)

struct insn {  // struct sock_filter
    uint16_t code;
    uint8_t  yes, no;  // how many instructions a jump skips
    uint32_t k;
};
struct program {  // struct sock_fprog
    unsigned short len;
    struct insn   *insns;
};
enum { LOAD = 0x20, IF_EQUAL = 0x15, IF_AT_LEAST = 0x35, IF_ANY_BIT = 0x45, RETURN = 0x06 };
enum { AT_NR = 0, AT_ARCH = 4, AT_ARG0 = 16, AT_ARG1 = 24 };  // struct seccomp_data; an argument's low half
#define ALLOW        0x7FFF0000u
#define FAIL(err)    (0x00050000u | (uint32_t)(err))
#define SET_FILTER   1u       // SECCOMP_SET_MODE_FILTER
#define SPEC_ALLOW   (1u << 2)  // without it, kernels before 5.16 slow the process down (Spectre v4 mitigation)
#define NAMESPACES   0x7E020000u  // clone()'s CLONE_NEW* flags
#define X32          0x40000000u  // x86-64's second set of numbers for the same calls

// What sabf never calls once it can't start programs. A call the kernel doesn't know needs no entry.
static const uint16_t blocked[] = {
    SYS_execve, SYS_execveat,
#ifndef __SANITIZE_ADDRESS__  // LeakSanitizer looks at the process through ptrace when it ends
    SYS_ptrace,
#endif
    SYS_process_vm_readv, SYS_process_vm_writev,                      // other processes
    SYS_unshare, SYS_setns, SYS_mount, SYS_umount2, SYS_pivot_root, SYS_chroot,
    SYS_bpf, SYS_perf_event_open, SYS_userfaultfd, SYS_personality,   // often used to attack the kernel
    SYS_add_key, SYS_request_key, SYS_keyctl, SYS_open_by_handle_at,
    SYS_init_module, SYS_finit_module, SYS_delete_module, SYS_kexec_load, SYS_reboot, SYS_swapon, SYS_swapoff,
    SYS_acct,
#ifdef SYS_kexec_file_load
    SYS_kexec_file_load,
#endif
#ifdef SYS_iopl
    SYS_iopl, SYS_ioperm,
#endif
#ifdef SYS_io_uring_setup  // runs calls without passing this filter
    SYS_io_uring_setup, SYS_io_uring_enter, SYS_io_uring_register,
#endif
#ifdef SYS_fsopen  // mount() in parts
    SYS_open_tree, SYS_move_mount, SYS_fsopen, SYS_fsconfig, SYS_fsmount, SYS_fspick,
#endif
#ifdef SYS_mount_setattr
    SYS_mount_setattr,
#endif
#ifdef SYS_pidfd_getfd
    SYS_pidfd_getfd,
#endif
};

// Puts the filter on this process and all it forks. False when the kernel (or a container) refuses: the sandbox then
// is what guard.c makes it, as it is on other processors.
bool lockdown(void) {
    struct insn f[2 * sizeof(blocked) / sizeof(blocked[0]) + 24];
    unsigned short n = 0;
#define ADD(...) (f[n++] = (struct insn){__VA_ARGS__})
    ADD(LOAD, 0, 0, AT_ARCH);
    ADD(IF_EQUAL, 1, 0, ARCH);
    ADD(RETURN, 0, 0, FAIL(EPERM));  // 32-bit calls (int 0x80), which have numbers of their own
    ADD(LOAD, 0, 0, AT_NR);
#ifdef __x86_64__
    ADD(IF_AT_LEAST, 0, 1, X32);
    ADD(RETURN, 0, 0, FAIL(EPERM));
#endif
    for (size_t i = 0; i < sizeof(blocked) / sizeof(blocked[0]); ++i) {
        ADD(IF_EQUAL, 0, 1, blocked[i]);
        ADD(RETURN, 0, 0, FAIL(EPERM));
    }
#ifdef SYS_clone3  // its flags are out of a filter's reach; libc then uses clone()
    ADD(IF_EQUAL, 0, 1, SYS_clone3);
    ADD(RETURN, 0, 0, FAIL(ENOSYS));
#endif
    ADD(IF_EQUAL, 0, 4, SYS_clone);  // fork(), but not into new namespaces
    ADD(LOAD, 0, 0, AT_ARG0);
    ADD(IF_ANY_BIT, 0, 1, NAMESPACES);
    ADD(RETURN, 0, 0, FAIL(EPERM));
    ADD(RETURN, 0, 0, ALLOW);
    ADD(IF_EQUAL, 0, 4, SYS_ioctl);  // not typing into the terminal, for the shell that started us to run
    ADD(LOAD, 0, 0, AT_ARG1);
    ADD(IF_EQUAL, 1, 0, TIOCSTI);
    ADD(IF_EQUAL, 0, 1, TIOCLINUX);
    ADD(RETURN, 0, 0, FAIL(EPERM));
    ADD(RETURN, 0, 0, ALLOW);
#undef ADD
    struct program program = {n, f};
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && syscall(SYS_seccomp, SET_FILTER, SPEC_ALLOW, &program) == 0;
}

#else

bool lockdown(void) {
    return false;
}

#endif
