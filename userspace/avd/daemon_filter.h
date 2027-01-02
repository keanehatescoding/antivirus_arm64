/* userspace/avd/daemon_filter.h - avd's own system call filter (#102).
 *
 * With AVD_SCAN_PROCS_HARDEN=1 the scan workers run under a seccomp filter
 * (scanproc_harden.h) and every daemon thread holds only DC_KEEP
 * (daemon_caps.h). This is the filter for the daemon itself.
 *
 * Installed by the main thread once avd has finished starting up: rules and
 * corpora loaded, the supervisor and workers forked, the netlink socket
 * bound, the fanotify gate marked, the control socket listening. From then
 * on avd opens and reads files, answers the kernel and its clients, moves
 * files into and out of quarantine, and talks to its workers, so the filter
 * allows that and nothing only start-up needed: no socket(), bind(),
 * listen(), fanotify_init(), fanotify_mark(), execve(), fork, ptrace(),
 * mount(), bpf(), module loading, setuid() and friends, io_uring, and so on.
 *
 * SECCOMP_FILTER_FLAG_TSYNC puts it on every thread at once, including the
 * ones that already run; threads started later inherit it. The supervisor
 * and the first workers were forked before, and replacement workers are
 * forked by the supervisor, so none of them has this filter.
 *
 * What it does not do: avd must open, rename and unlink files by path as
 * root, and a filter cannot see a path. Code running in avd can therefore
 * still replace root's files, and write another process's memory through
 * /proc/<pid>/mem (CAP_SYS_PTRACE is kept). The filter takes away the rest
 * of the kernel's interface; it does not contain such an attacker.
 *
 * A system call that is not listed kills avd (SECCOMP_RET_KILL_PROCESS).
 * So the list holds, next to each call avd was seen to make, the variants
 * another libc version may use for the same function (rename/renameat/
 * renameat2, newfstatat/statx, ...). With `log_only` (AVD_DAEMON_SECCOMP=
 * log) such a call goes through and the kernel logs it (audit type 1326),
 * to find what a new libc calls before enforcing.
 *
 * Calls with an argument check (an int argument is compared on its low 32
 * bits, which is all the kernel looks at; pointers and longs on all 64):
 *   clone              exactly pthread_create()'s flags: no fork, no
 *                      namespaces
 *   clone3             ENOSYS: its flags are in memory, out of reach of a
 *                      filter; glibc then falls back to clone()
 *   mmap, mprotect     EPERM with PROT_EXEC: nothing after start-up maps
 *                      code
 *   connect            only on the wake-up socket made before the filter,
 *                      which unblocks the control thread's accept() at
 *                      shutdown
 *   sendto             only without an address, i.e. send()
 *   kill               SIGTERM to avd itself (how a thread asks main() to
 *                      shut down), SIGKILL to the supervisor
 *   tgkill             avd's own threads only (abort())
 *   pidfd_send_signal  SIGKILL only (stopping a worker)
 *   prctl              the options dc_apply() needs, which can only give
 *                      privilege up, and thread and mapping names
 *
 * Header-only; the numbers are the build architecture's own __NR_*, as in
 * scanproc_harden.h, whose BPF macros this uses.
 */
#ifndef AV_DAEMON_FILTER_H
#define AV_DAEMON_FILTER_H

#include "daemon_caps.h"
#include "scanproc_harden.h"

#ifndef SECCOMP_RET_LOG
#define SECCOMP_RET_LOG 0x7ffc0000U
#endif
#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#endif
/* Newer than some supported build hosts' headers, while the libc avd runs
 * on may already use it. Same number on every architecture. */
#ifndef __NR_fchmodat2
#define __NR_fchmodat2 452
#endif

/* glibc's pthread_create(): CLONE_VM | CLONE_FS | CLONE_FILES |
 * CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS |
 * CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID, no exit signal. */
#define DF_CLONE_THREAD_FLAGS 0x003d0f00U

/* Allowed whatever the arguments. */
static const long df_allow_nr[] = {
    /* descriptors and files */
    __NR_read, __NR_write, __NR_readv, __NR_writev, __NR_pread64, __NR_lseek,
    __NR_close, __NR_dup, __NR_fcntl, __NR_openat, __NR_getdents64,
    __NR_readlinkat, __NR_lgetxattr, __NR_fstatfs, __NR_mkdirat, __NR_fchmod,
    __NR_fchmodat, __NR_fchmodat2, __NR_fchown, __NR_linkat, __NR_renameat2,
    __NR_unlinkat, __NR_fsync, __NR_fdatasync, __NR_memfd_create,
    /* a restored copy must not keep an ACL inherited from its directory */
    __NR_fremovexattr,
#ifdef __NR_fstat
    __NR_fstat,
#endif
#ifdef __NR_newfstatat
    __NR_newfstatat,
#endif
#ifdef __NR_statx
    __NR_statx,
#endif
#ifdef __NR_renameat
    __NR_renameat,
#endif
    /* x86-64 only: the path-based calls aarch64 never had */
#ifdef __NR_open
    __NR_open,
#endif
#ifdef __NR_stat
    __NR_stat, __NR_lstat,
#endif
#ifdef __NR_readlink
    __NR_readlink,
#endif
#ifdef __NR_mkdir
    __NR_mkdir,
#endif
#ifdef __NR_rename
    __NR_rename,
#endif
#ifdef __NR_unlink
    __NR_unlink,
#endif
#ifdef __NR_poll
    __NR_poll,
#endif
#ifdef __NR_time
    __NR_time,
#endif
    /* sockets that already exist, and connections accepted on them */
    __NR_ppoll, __NR_accept, __NR_accept4, __NR_recvmsg, __NR_sendmsg,
    __NR_recvfrom, __NR_getsockopt, __NR_setsockopt, __NR_shutdown,
    /* memory, threads, time, signals */
    __NR_munmap, __NR_mremap, __NR_brk, __NR_madvise, __NR_futex,
    __NR_sched_yield, __NR_set_robust_list,
#ifdef __NR_rseq
    __NR_rseq,
#endif
    __NR_clock_gettime, __NR_clock_getres, __NR_gettimeofday, __NR_nanosleep,
    __NR_clock_nanosleep, __NR_rt_sigaction, __NR_rt_sigprocmask,
    __NR_rt_sigreturn, __NR_restart_syscall, __NR_getpid, __NR_gettid,
    __NR_getuid, __NR_geteuid, __NR_getgid, __NR_getegid, __NR_getrandom,
    __NR_wait4, __NR_exit, __NR_exit_group,
    /* glibc internals, read-only: qsort() in glibc before 2.37 asks sysinfo()
     * for the memory size once the array passes 1 KiB (scandir() of a
     * quarantine with more than 128 files); malloc() may ask for the number
     * of CPUs when it adds an arena */
    __NR_sysinfo, __NR_sched_getaffinity,
    /* dc_apply(), the first thing every new thread does. Without
     * CAP_SETPCAP neither can add a capability. */
    __NR_capget, __NR_capset,
};
#define DF_ALLOW_N (sizeof(df_allow_nr) / sizeof(df_allow_nr[0]))

static const uint32_t df_prctl_ok[] = {
    PR_CAPBSET_READ,     PR_CAPBSET_DROP, PR_CAP_AMBIENT, PR_SET_NO_NEW_PRIVS,
    PR_GET_NO_NEW_PRIVS, PR_SET_NAME,     PR_SET_VMA,
};

struct df_config {
  pid_t self_pid; /* this process */
  pid_t sup_pid;  /* the supervisor; <= 0: no kill() of it */
  int wake_fd;    /* the connect() descriptor; < 0: no connect() */
  bool log_only;  /* log a refused call instead of killing avd */
};

#define DF_FILTER_MAX 320

struct df_prog {
  struct sock_filter f[DF_FILTER_MAX];
  size_t n;
  bool overflow;
  uint32_t deny; /* what a refused call gets */
};

static inline void df_emit(struct df_prog *p, struct sock_filter insn) {
  if (p->n >= DF_FILTER_MAX)
    p->overflow = true;
  else
    p->f[p->n++] = insn;
}

static inline void df_ret(struct df_prog *p, uint32_t action) {
  df_emit(p, SP_BPF(BPF_RET | BPF_K, action));
}

/* If the accumulator equals `k`, return `action`. */
static inline void df_ret_if_eq(struct df_prog *p, uint32_t k,
                                uint32_t action) {
  df_emit(p, SP_JMP(BPF_JMP | BPF_JEQ | BPF_K, k, 0, 1));
  df_ret(p, action);
}

/* Unless the accumulator equals `k`, refuse the call. */
static inline void df_require_eq(struct df_prog *p, uint32_t k) {
  df_emit(p, SP_JMP(BPF_JMP | BPF_JEQ | BPF_K, k, 1, 0));
  df_ret(p, p->deny);
}

/* A block that only system call `nr` enters. Every block ends in a RET, so
 * the accumulator still holds the number for whatever follows it. */
static inline size_t df_begin(struct df_prog *p, long nr) {
  df_emit(p, SP_JMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 0));
  return p->n;
}

static inline void df_end(struct df_prog *p, size_t start) {
  size_t len = p->n - start;

  if (p->overflow || len > 255)
    p->overflow = true;
  else
    p->f[start - 1].jf = (uint8_t)len;
}

/* Build the filter into `p`: 0, or -1 (errno set) for a bad config or a
 * program that does not fit. */
static inline int df_build(struct df_prog *p, const struct df_config *c) {
  static const long prot_nr[] = {__NR_mmap, __NR_mprotect};
  size_t i, b;

  if (c->self_pid <= 0) {
    errno = EINVAL;
    return -1;
  }
  memset(p, 0, sizeof(*p));
  p->deny = c->log_only ? SECCOMP_RET_LOG : SECCOMP_RET_KILL_PROCESS;

  /* Another architecture's numbers mean other calls: always fatal, also
   * when only logging. */
  df_emit(p, SP_BPF(BPF_LD | BPF_W | BPF_ABS,
                    offsetof(struct seccomp_data, arch)));
  df_emit(p, SP_JMP(BPF_JMP | BPF_JEQ | BPF_K, SP_AUDIT_ARCH, 1, 0));
  df_ret(p, SECCOMP_RET_KILL_PROCESS);
  df_emit(p, SP_LD_NR);
#if defined(__x86_64__)
  df_emit(p, SP_JMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000U, 0, 1)); /* x32 */
  df_ret(p, SECCOMP_RET_KILL_PROCESS);
#endif

  for (i = 0; i < DF_ALLOW_N; i++)
    df_ret_if_eq(p, (uint32_t)df_allow_nr[i], SECCOMP_RET_ALLOW);

  for (i = 0; i < 2; i++) { /* prot is argument 2 of both */
    b = df_begin(p, prot_nr[i]);
    df_emit(p, SP_ARG_LO(2));
    df_emit(p, SP_JMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 1));
    df_ret(p, SECCOMP_RET_ERRNO | EPERM);
    df_ret(p, SECCOMP_RET_ALLOW);
    df_end(p, b);
  }

  b = df_begin(p, __NR_clone);
  df_emit(p, SP_ARG_HI(0));
  df_require_eq(p, 0);
  df_emit(p, SP_ARG_LO(0));
  df_ret_if_eq(p, DF_CLONE_THREAD_FLAGS, SECCOMP_RET_ALLOW);
  df_ret(p, p->deny);
  df_end(p, b);

#ifdef __NR_clone3
  df_ret_if_eq(p, __NR_clone3, SECCOMP_RET_ERRNO | ENOSYS);
#endif

  if (c->wake_fd >= 0) {
    b = df_begin(p, __NR_connect);
    df_emit(p, SP_ARG_LO(0));
    df_ret_if_eq(p, (uint32_t)c->wake_fd, SECCOMP_RET_ALLOW);
    df_ret(p, p->deny);
    df_end(p, b);
  }

  b = df_begin(p, __NR_sendto); /* address pointer: argument 4 */
  df_emit(p, SP_ARG_HI(4));
  df_require_eq(p, 0);
  df_emit(p, SP_ARG_LO(4));
  df_ret_if_eq(p, 0, SECCOMP_RET_ALLOW);
  df_ret(p, p->deny);
  df_end(p, b);

  /* kill(self, SIGTERM) or kill(supervisor, SIGKILL) */
  b = df_begin(p, __NR_kill);
  df_emit(p, SP_ARG_LO(0));
  df_emit(p, SP_JMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)c->self_pid, 0, 4));
  df_emit(p, SP_ARG_LO(1));
  df_ret_if_eq(p, SIGTERM, SECCOMP_RET_ALLOW);
  df_ret(p, p->deny);
  if (c->sup_pid > 0) {
    df_require_eq(p, (uint32_t)c->sup_pid);
    df_emit(p, SP_ARG_LO(1));
    df_ret_if_eq(p, SIGKILL, SECCOMP_RET_ALLOW);
  }
  df_ret(p, p->deny);
  df_end(p, b);

  b = df_begin(p, __NR_tgkill);
  df_emit(p, SP_ARG_LO(0));
  df_ret_if_eq(p, (uint32_t)c->self_pid, SECCOMP_RET_ALLOW);
  df_ret(p, p->deny);
  df_end(p, b);

#ifdef __NR_pidfd_send_signal
  b = df_begin(p, __NR_pidfd_send_signal);
  df_emit(p, SP_ARG_LO(1));
  df_ret_if_eq(p, SIGKILL, SECCOMP_RET_ALLOW);
  df_ret(p, p->deny);
  df_end(p, b);
#endif

  b = df_begin(p, __NR_prctl);
  df_emit(p, SP_ARG_LO(0));
  for (i = 0; i < sizeof(df_prctl_ok) / sizeof(df_prctl_ok[0]); i++)
    df_ret_if_eq(p, df_prctl_ok[i], SECCOMP_RET_ALLOW);
  df_ret(p, p->deny);
  df_end(p, b);

  df_ret(p, p->deny);
  if (p->overflow) {
    errno = E2BIG;
    return -1;
  }
  return 0;
}

/* Put the filter on every thread of the process. Needs NO_NEW_PRIVS on the
 * calling thread (dc_apply() sets it). 0, or -1 with errno set; the kernel
 * then installed nothing. ESRCH: a thread could not be synchronised. */
static inline int df_install(const struct df_config *c) {
  struct df_prog p;
  struct sock_fprog fp;
  long r;

  if (df_build(&p, c) != 0)
    return -1;
  fp.len = (unsigned short)p.n;
  fp.filter = p.f;
  r = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC,
              &fp);
  if (r > 0)
    errno = ESRCH;
  return r == 0 ? 0 : -1;
}

#endif /* AV_DAEMON_FILTER_H */
