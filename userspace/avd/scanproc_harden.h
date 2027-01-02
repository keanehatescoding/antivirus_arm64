/*
 * scanproc_harden.h - drop privileges inside an avd scan worker (#102).
 *
 * The scan workers (AVD_SCAN_PROCS=N, see avd.c) parse attacker-influenced
 * file content with libyara, libfuzzy and the TLSH code. Without this they
 * are root with all of avd's capabilities, so a parser bug is root.
 * sp_harden() is called once in each worker, right after fork and before
 * the first request, and narrows the process to "can read the descriptor it
 * is handed, talk to the daemon, log, and nothing else". The process that
 * compiles the rules and reads the corpora at start-up uses the same sequence
 * with a filter of its own (sp_config.loader).
 *
 * Opt-in (AVD_SCAN_PROCS_HARDEN=1, see avd.c) until it has run in the field.
 * Everything fails closed: if any step fails the worker exits, and avd
 * refuses to start rather than run unhardened workers it was told to harden.
 *
 * Dependency-free apart from libc and kernel headers so tests/
 * test_scanproc_harden.sh can build it standalone. The seccomp filter is a
 * hand-assembled classic-BPF program built from the host's own __NR_*
 * constants, so the same source is correct on x86-64 and aarch64 (aarch64 has
 * no open/stat/poll/fork syscalls, and its numbers differ). A syscall that
 * does not exist on the build architecture is simply not listed.
 *
 * Order (each step is read back where the kernel lets us):
 *   1 rlimits (core, fsize, nofile, data)
 *   2 empty the bounding set          (needs CAP_SETPCAP: before the uid change)
 *   3 setgroups(0), setresgid, setresuid, then require setuid(0) to fail
 *   4 clear permitted/effective/inheritable sets and read them back
 *   5 PR_SET_NO_NEW_PRIVS
 *   6 PR_SET_PDEATHSIG (the credential change cleared it) + getppid() check
 *   7 seccomp filter, last
 * sp_harden() returns 0, or the number of the step that failed (errno kept).
 *
 * Known residual exposure, on purpose:
 *  - the worker may write() to fds 1 and 2 because scan_core() logs from the
 *    worker, so a compromised worker can forge log lines. Moving logging into
 *    the reply removes it. If stdout/stderr is a regular file, RLIMIT_FSIZE=0
 *    makes those writes fail (EFBIG), so worker logs are dropped there.
 *  - newfstatat()/statx() are allowed because libc's fstat() is
 *    newfstatat(fd, "", AT_EMPTY_PATH); a seccomp filter cannot see the path
 *    string, so a compromised worker can also stat paths that its dropped
 *    identity (nobody) may search. It cannot open or read them.
 */

#ifndef AV_SCANPROC_HARDEN_H
#define AV_SCANPROC_HARDEN_H

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__)
#define SP_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define SP_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#error "scanproc_harden.h: unsupported architecture (add its AUDIT_ARCH_*)"
#endif

#ifndef PR_CAPBSET_READ
#define PR_CAPBSET_READ 23
#define PR_CAPBSET_DROP 24
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

/* Hardening step numbers (the return value of sp_harden()). */
enum {
  SP_STEP_RLIMIT = 1,
  SP_STEP_BOUNDING,
  SP_STEP_CREDS,
  SP_STEP_CAPS,
  SP_STEP_NNP,
  SP_STEP_PDEATHSIG,
  SP_STEP_SECCOMP,
};

struct sp_config {
  uid_t uid;           /* unprivileged identity to become; never 0 */
  gid_t gid;           /* never 0 */
  rlim_t data_limit;   /* RLIMIT_DATA in bytes; 0 = leave alone */
  rlim_t fsize_limit;  /* RLIMIT_FSIZE in bytes; 0 = no file may grow */
  int ipc_fd;          /* the worker's socket: the only fd send/recv may use.
                        * For the rule loader, the file it writes to */
  pid_t parent;        /* pid the worker must still be a child of */
  bool loader;         /* the rule loader (avd.c, rules_load_isolated()): no
                        * socket I/O, may write ipc_fd and open files for
                        * reading (YARA's `include`), keeps RLIMIT_NOFILE */
};

/* ---- seccomp filter ---------------------------------------------------- */

/* mmap(2) flags the worker may use: private mappings only. libc's malloc
 * for large blocks is MAP_PRIVATE|MAP_ANONYMOUS; MAP_SHARED|MAP_ANONYMOUS
 * and MAP_GROWSDOWN escape RLIMIT_DATA, so neither is allowed. */
#define SP_MMAP_FLAGS_OK (MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS | MAP_NORESERVE)

#define SP_FILTER_MAX 160

/* What the filter does to a refused syscall. Production kills the process;
 * a test build may define SP_KILL_ACTION as SECCOMP_RET_ERRNO|EPERM so that
 * strace names the refused call instead of the worker just dying. */
#ifndef SP_KILL_ACTION
#define SP_KILL_ACTION SECCOMP_RET_KILL_PROCESS
#endif

/* Syscalls the worker needs, with no argument check. Built from a trace of
 * a real worker scanning ELF, random, text and empty files (strace -f),
 * plus what libc's allocator, stdio and signal handling can reach. Absent
 * on purpose: open*, socket, connect, bind, execve*, clone*, fork, ptrace,
 * kill, mount, unshare, setrlimit/prlimit64, anything that writes a file. */
static const long sp_allow_nr[] = {
    __NR_read,
    __NR_pread64,
    __NR_lseek,
    __NR_close,
    __NR_dup,
    __NR_fcntl,
#ifdef __NR_fstat
    __NR_fstat,
#endif
#ifdef __NR_newfstatat
    __NR_newfstatat, /* fstat() is this with AT_EMPTY_PATH on newer libcs;
                        the path is not filterable, see the header comment */
#endif
#ifdef __NR_fstatfs
    __NR_fstatfs,
#endif
#ifdef __NR_statx
    __NR_statx,
#endif
    __NR_munmap,
    __NR_mprotect,
    __NR_mremap,
    __NR_brk,
    __NR_madvise,
    __NR_futex,
    __NR_clock_gettime,
    __NR_clock_nanosleep,
    __NR_nanosleep,
    __NR_rt_sigaction,
    __NR_rt_sigprocmask,
    __NR_rt_sigreturn,
    __NR_getrandom,
    __NR_getpid,
    __NR_getppid,
    __NR_gettid,
    __NR_set_robust_list,
    __NR_exit,
    __NR_exit_group,
};

#define SP_BPF(code, k) ((struct sock_filter)BPF_STMT((code), (k)))
#define SP_JMP(code, k, jt, jf) ((struct sock_filter)BPF_JUMP((code), (k), (jt), (jf)))

#define SP_LD_NR SP_BPF(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr))
#define SP_ARG_LO(n) \
  SP_BPF(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[n]))
#define SP_ARG_HI(n) \
  SP_BPF(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[n]) + 4)

/* Emit "syscall `nr`, with 64-bit argument `argn` equal to one of fds[]".
 * Returns the number of instructions written. `kill_off` is filled by the
 * caller: every block ends in RET KILL and jumps to ALLOW with a forward
 * offset patched afterwards, so the block records its jump slots. */
struct sp_prog {
  struct sock_filter f[SP_FILTER_MAX];
  size_t n;
  size_t allow_jumps[SP_FILTER_MAX]; /* indices of insns whose jt must reach ALLOW */
  size_t njumps;
};

static inline int sp_emit(struct sp_prog *p, struct sock_filter insn) {
  if (p->n >= SP_FILTER_MAX)
    return -1;
  p->f[p->n++] = insn;
  return 0;
}

static inline int sp_emit_allow_jump(struct sp_prog *p, uint32_t k) {
  if (p->njumps >= SP_FILTER_MAX ||
      sp_emit(p, SP_JMP(BPF_JMP | BPF_JEQ | BPF_K, k, 0, 0)) != 0)
    return -1;
  p->allow_jumps[p->njumps++] = p->n - 1;
  return 0;
}

/* syscall `nr` allowed only when its 64-bit arg0 is exactly one of fds[]. */
static inline int sp_emit_fd_rule(struct sp_prog *p, long nr, const int *fds,
                                  size_t nfds) {
  size_t start, i;
  size_t skip_at;

  if (sp_emit(p, SP_LD_NR) != 0)
    return -1;
  skip_at = p->n;
  if (sp_emit(p, SP_JMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 0)) != 0)
    return -1;
  start = p->n;
  /* high word must be zero, or a 64-bit value that truncates to fd matches */
  if (sp_emit(p, SP_ARG_HI(0)) != 0 ||
      sp_emit(p, SP_JMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0)) != 0 ||
      sp_emit(p, SP_BPF(BPF_RET | BPF_K, SP_KILL_ACTION)) != 0 ||
      sp_emit(p, SP_ARG_LO(0)) != 0)
    return -1;
  for (i = 0; i < nfds; i++)
    if (sp_emit_allow_jump(p, (uint32_t)fds[i]) != 0)
      return -1;
  if (sp_emit(p, SP_BPF(BPF_RET | BPF_K, SP_KILL_ACTION)) != 0)
    return -1;
  /* not this syscall: skip the whole block */
  p->f[skip_at].jf = (uint8_t)(p->n - start);
  return 0;
}

/* mmap: private mappings only (see SP_MMAP_FLAGS_OK). args[3] is flags. */
static inline int sp_emit_mmap_rule(struct sp_prog *p) {
  size_t start, skip_at;

  if (sp_emit(p, SP_LD_NR) != 0)
    return -1;
  skip_at = p->n;
  if (sp_emit(p, SP_JMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_mmap, 0, 0)) != 0)
    return -1;
  start = p->n;
  if (sp_emit(p, SP_ARG_HI(3)) != 0 ||
      sp_emit(p, SP_JMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0)) != 0 ||
      sp_emit(p, SP_BPF(BPF_RET | BPF_K, SP_KILL_ACTION)) != 0 ||
      sp_emit(p, SP_ARG_LO(3)) != 0 ||
      /* any bit outside the allowed set: kill */
      sp_emit(p, SP_JMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)~SP_MMAP_FLAGS_OK, 0, 1)) != 0 ||
      sp_emit(p, SP_BPF(BPF_RET | BPF_K, SP_KILL_ACTION)) != 0 ||
      0)
    return -1;
  /* MAP_PRIVATE set: jump to ALLOW (patched later); clear: fall into KILL.
   * MAP_SHARED|MAP_ANONYMOUS escapes RLIMIT_DATA, so it is refused. */
  if (sp_emit(p, SP_JMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)MAP_PRIVATE, 0, 0)) != 0)
    return -1;
  p->allow_jumps[p->njumps++] = p->n - 1;
  if (sp_emit(p, SP_BPF(BPF_RET | BPF_K, SP_KILL_ACTION)) != 0)
    return -1;
  p->f[skip_at].jf = (uint8_t)(p->n - start);
  return 0;
}

/* openat: for reading only. args[2] is flags (an int, so the kernel ignores
 * the high word). Whether the file may be read is then up to its mode: the
 * loader has no capabilities and no groups left. */
#define SP_OPEN_FLAGS_OK (O_CLOEXEC | O_NOCTTY | O_NONBLOCK | O_NOFOLLOW)

static inline int sp_emit_open_read_rule(struct sp_prog *p) {
  if (sp_emit(p, SP_LD_NR) != 0 ||
      sp_emit(p, SP_JMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_openat, 0, 4)) != 0 ||
      sp_emit(p, SP_ARG_LO(2)) != 0 ||
      sp_emit(p, SP_JMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)~SP_OPEN_FLAGS_OK, 0, 1)) != 0 ||
      sp_emit(p, SP_BPF(BPF_RET | BPF_K, SP_KILL_ACTION)) != 0 ||
      sp_emit(p, SP_BPF(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)) != 0)
    return -1;
  return 0;
}

/* Start a filter: the architecture check, then sp_allow_nr[]. */
static inline int sp_seccomp_begin(struct sp_prog *p) {
  size_t i;

  memset(p, 0, sizeof(*p));
  /* the architecture must be the one the numbers below were built for */
  if (sp_emit(p, SP_BPF(BPF_LD | BPF_W | BPF_ABS,
                        offsetof(struct seccomp_data, arch))) != 0 ||
      sp_emit(p, SP_JMP(BPF_JMP | BPF_JEQ | BPF_K, SP_AUDIT_ARCH, 1, 0)) != 0 ||
      sp_emit(p, SP_BPF(BPF_RET | BPF_K, SP_KILL_ACTION)) != 0)
    return -1;
#if defined(__x86_64__)
  /* x32 shares AUDIT_ARCH_X86_64 and sets bit 30 of the number */
  if (sp_emit(p, SP_LD_NR) != 0 ||
      sp_emit(p, SP_JMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000U, 0, 1)) != 0 ||
      sp_emit(p, SP_BPF(BPF_RET | BPF_K, SP_KILL_ACTION)) != 0)
    return -1;
#endif
  if (sp_emit(p, SP_LD_NR) != 0)
    return -1;
  for (i = 0; i < sizeof(sp_allow_nr) / sizeof(sp_allow_nr[0]); i++)
    if (sp_emit_allow_jump(p, (uint32_t)sp_allow_nr[i]) != 0)
      return -1;
  return 0;
}

/* End a filter: refuse the rest, and land every "allow" jump. */
static inline int sp_seccomp_end(struct sp_prog *p) {
  size_t a;

  if (sp_emit(p, SP_BPF(BPF_RET | BPF_K, SP_KILL_ACTION)) != 0 ||
      sp_emit(p, SP_BPF(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)) != 0)
    return -1;
  for (a = 0; a < p->njumps; a++) {
    size_t at = p->allow_jumps[a];
    size_t off = (p->n - 1) - at - 1;

    if (off > 255)
      return -1;
    p->f[at].jt = (uint8_t)off;
  }
  return 0;
}

/* Build the worker filter into `p`. Returns 0, or -1 if it does not fit. */
static inline int sp_seccomp_build(struct sp_prog *p, int ipc_fd) {
  const int ipc[] = {ipc_fd};
  const int logfds[] = {1, 2};

  /* socket I/O only on the IPC descriptor; logging only on stdout/stderr */
  if (sp_seccomp_begin(p) != 0 ||
      sp_emit_fd_rule(p, __NR_recvmsg, ipc, 1) != 0 ||
      sp_emit_fd_rule(p, __NR_sendmsg, ipc, 1) != 0 ||
      sp_emit_fd_rule(p, __NR_sendto, ipc, 1) != 0 ||
      sp_emit_fd_rule(p, __NR_recvfrom, ipc, 1) != 0 ||
      sp_emit_fd_rule(p, __NR_write, logfds, 2) != 0 ||
      sp_emit_mmap_rule(p) != 0)
    return -1;
  return sp_seccomp_end(p);
}

/* The rule loader's filter: no sockets at all, writes to the log and to
 * `out_fd`, opens for reading. */
static inline int sp_seccomp_build_loader(struct sp_prog *p, int out_fd) {
  const int outfds[] = {1, 2, out_fd};

  if (sp_seccomp_begin(p) != 0 ||
      sp_emit_fd_rule(p, __NR_write, outfds, 3) != 0 ||
      /* libc's assert() reports with writev(); libyara uses it */
      sp_emit_fd_rule(p, __NR_writev, outfds, 2) != 0 ||
      sp_emit_open_read_rule(p) != 0 || sp_emit_mmap_rule(p) != 0)
    return -1;
  return sp_seccomp_end(p);
}

/* ---- the hardening sequence ------------------------------------------- */

static inline int sp_capset_empty(void) {
  struct __user_cap_header_struct h = {.version = _LINUX_CAPABILITY_VERSION_3,
                                       .pid = 0};
  struct __user_cap_data_struct d[2];

  memset(d, 0, sizeof(d));
  return (int)syscall(SYS_capset, &h, d);
}

static inline int sp_caps_all_clear(void) {
  struct __user_cap_header_struct h = {.version = _LINUX_CAPABILITY_VERSION_3,
                                       .pid = 0};
  struct __user_cap_data_struct d[2];

  if (syscall(SYS_capget, &h, d) != 0)
    return 0;
  return !d[0].effective && !d[1].effective && !d[0].permitted &&
         !d[1].permitted && !d[0].inheritable && !d[1].inheritable;
}

static inline int sp_drop_bounding_set(void) {
  int cap;

  for (cap = 0; cap < 64; cap++) {
    if (prctl(PR_CAPBSET_READ, cap, 0, 0, 0) < 0)
      break; /* EINVAL: past the kernel's last capability */
    if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0)
      return -1;
  }
  for (int c = 0; c < cap; c++)
    if (prctl(PR_CAPBSET_READ, c, 0, 0, 0) != 0)
      return -1;
  return 0;
}

static inline int sp_install_filter(const struct sp_prog *p) {
  struct sock_fprog fp = {.len = (unsigned short)p->n,
                          .filter = (struct sock_filter *)p->f};

  return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &fp);
}

static inline int sp_harden(const struct sp_config *c) {
  struct rlimit zero = {0, 0};
  struct rlimit nofile = {32, 32};
  struct rlimit fsize = {c->fsize_limit, c->fsize_limit};
  struct sp_prog prog;

  if (c->uid == 0 || c->gid == 0) {
    errno = EINVAL;
    return SP_STEP_CREDS;
  }

  /* 1: limits. No core dumps, no file growth, few descriptors.
   * RLIMIT_FSIZE=0 makes a write() to a regular-file stdout/stderr fail
   * with EFBIG - but by default it raises SIGXFSZ, which would kill the
   * worker on its first log line. Ignore the signal so the write simply
   * fails: logs are lost in that setup, the worker survives. (Pipes,
   * sockets and the journal are unaffected.) */
  if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR)
    return SP_STEP_RLIMIT;
  if (setrlimit(RLIMIT_CORE, &zero) != 0 || setrlimit(RLIMIT_FSIZE, &fsize) != 0 ||
      (!c->loader && setrlimit(RLIMIT_NOFILE, &nofile) != 0))
    return SP_STEP_RLIMIT;
  if (c->data_limit) {
    struct rlimit d = {c->data_limit, c->data_limit};

    if (setrlimit(RLIMIT_DATA, &d) != 0)
      return SP_STEP_RLIMIT;
  }

  /* 2: bounding set, while CAP_SETPCAP is still effective */
  if (sp_drop_bounding_set() != 0)
    return SP_STEP_BOUNDING;

  /* 3: credentials; setuid(0) must now be impossible */
  if (setgroups(0, NULL) != 0 || setresgid(c->gid, c->gid, c->gid) != 0 ||
      setresuid(c->uid, c->uid, c->uid) != 0)
    return SP_STEP_CREDS;
  if (setuid(0) == 0 || geteuid() != c->uid || getegid() != c->gid) {
    errno = EPERM;
    return SP_STEP_CREDS;
  }

  /* 4: capabilities (already gone with the uid change; make it explicit) */
  if (sp_capset_empty() != 0 || !sp_caps_all_clear())
    return SP_STEP_CAPS;

  /* 5 */
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
      prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
    return SP_STEP_NNP;

  /* 6: the credential change cleared the parent-death signal */
  if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0)
    return SP_STEP_PDEATHSIG;
  {
    int sig = 0;

    if (prctl(PR_GET_PDEATHSIG, &sig) != 0 || sig != SIGKILL ||
        getppid() != c->parent) {
      errno = ESRCH;
      return SP_STEP_PDEATHSIG;
    }
  }

  /* 7 */
  if ((c->loader ? sp_seccomp_build_loader(&prog, c->ipc_fd)
                 : sp_seccomp_build(&prog, c->ipc_fd)) != 0) {
    errno = E2BIG;
    return SP_STEP_SECCOMP;
  }
  if (sp_install_filter(&prog) != 0)
    return SP_STEP_SECCOMP;
  return 0;
}

#endif /* AV_SCANPROC_HARDEN_H */
