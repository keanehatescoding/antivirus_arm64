#!/usr/bin/env bash
#
# tests/test_daemon_filter.sh - the hardened daemon's own system call filter
# (#102, userspace/avd/daemon_filter.h and its use in avd.c).
#
# Three parts:
#   1. the BPF program, run through a small interpreter: every system call
#      number against a list written out here (not taken from the header),
#      every argument check, log mode, a foreign architecture
#   2. the filter installed for real in forked children: what avd does after
#      start-up works, threads can still be started, threads that already
#      run get the filter too, and what is refused kills the process
#   3. avd.c: main() installs it as the last start-up step
#
# The filter is built from the host's own __NR_* numbers, so an aarch64
# runner checks the aarch64 filter, which is the one that ships.
#
# Parts 1 and 2 need no root, except one check (a new thread's dc_apply()
# under the filter) that SKIPs without it; AV_HARDEN_REQUIRED=1 turns a skip
# into a failure. Run by tests/test_scanproc_harden.sh, in CI as root on
# aarch64; it also works on its own.
#
set -u

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AVD_DIR="$REPO_ROOT/userspace/avd"

if ! command -v cc >/dev/null 2>&1; then
    if [ "${AV_HARDEN_REQUIRED:-0}" = "1" ]; then
        echo "FAIL: cc not found (AV_HARDEN_REQUIRED=1, so this is not a skip)"
        exit 1
    fi
    echo "SKIP: cc not found"
    exit 0
fi

BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/av_test_daemon_filter.XXXXXX")" || exit 1
# shellcheck disable=SC2317,SC2329
# False positive: cleanup() IS invoked, via `trap` on the next line.
cleanup() { rm -rf "$BUILD_DIR"; }
trap cleanup EXIT

FAIL=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAIL=1; }

cat > "$BUILD_DIR/check.h" <<'EOF'
#include <stdio.h>
static int bad;
#define CHECK(cond, ...) do { \
    int ok_ = !!(cond); \
    printf("  %s: ", ok_ ? "PASS" : "FAIL"); \
    printf(__VA_ARGS__); \
    putchar('\n'); \
    if (!ok_) bad = 1; \
  } while (0)
EOF

# ----------------------------------------------------------------- part 1
cat > "$BUILD_DIR/bpf.c" <<'EOF'
#define _GNU_SOURCE
#include "daemon_filter.h"
#include "check.h"

#define BROKEN 0xdeadbeefu
#define ALLOW SECCOMP_RET_ALLOW
#define KILL SECCOMP_RET_KILL_PROCESS
#define LOG SECCOMP_RET_LOG
#define ERR(e) (SECCOMP_RET_ERRNO | (e))
#define HIGH (1ULL << 32)

enum { SELF = 4242, SUP = 4343, WAKE = 17, NR_MAX = 1024 };

static struct df_prog P;

static uint32_t run_arch(uint32_t arch, long nr, uint64_t a0, uint64_t a1,
                         uint64_t a2, uint64_t a4) {
  struct seccomp_data d = {.nr = (int)nr, .arch = arch,
                           .args = {a0, a1, a2, 0, a4, 0}};
  uint32_t a = 0;

  for (size_t pc = 0; pc < P.n;) {
    const struct sock_filter *i = &P.f[pc++];

    switch (i->code) {
    case BPF_LD | BPF_W | BPF_ABS:
      if (i->k > sizeof(d) - 4 || i->k % 4)
        return BROKEN;
      memcpy(&a, (const char *)&d + i->k, 4);
      break;
    case BPF_JMP | BPF_JEQ | BPF_K:
      pc += a == i->k ? i->jt : i->jf;
      break;
    case BPF_JMP | BPF_JSET | BPF_K:
      pc += (a & i->k) ? i->jt : i->jf;
      break;
    case BPF_RET | BPF_K:
      return i->k;
    default:
      return BROKEN;
    }
  }
  return BROKEN; /* ran off the end */
}

static uint32_t run(long nr, uint64_t a0, uint64_t a1, uint64_t a2) {
  return run_arch(SP_AUDIT_ARCH, nr, a0, a1, a2, 0);
}

static uint32_t send_to(uint64_t addr) {
  return run_arch(SP_AUDIT_ARCH, __NR_sendto, 5, 0, 1, addr);
}

/* What the daemon may call with any arguments. Written out a second time on
 * purpose: a call added to the header has to be added here as well. */
static const long plain[] = {
    /* files */
    __NR_openat, __NR_close, __NR_read, __NR_readv, __NR_pread64, __NR_write,
    __NR_writev, __NR_lseek, __NR_dup, __NR_fcntl, __NR_getdents64,
    __NR_readlinkat, __NR_lgetxattr, __NR_fstat, __NR_newfstatat, __NR_statx,
    __NR_fstatfs, __NR_memfd_create,
    /* quarantine, restore, history */
    __NR_mkdirat, __NR_linkat, __NR_unlinkat, __NR_renameat, __NR_renameat2,
    __NR_fchmod, __NR_fchmodat, 452 /* fchmodat2 */, __NR_fchown, __NR_fsync,
    __NR_fdatasync, __NR_fremovexattr,
    /* netlink, control socket, workers */
    __NR_accept, __NR_accept4, __NR_recvfrom, __NR_recvmsg, __NR_sendmsg,
    __NR_getsockopt, __NR_setsockopt, __NR_shutdown, __NR_ppoll,
    /* memory and threads */
    __NR_brk, __NR_munmap, __NR_mremap, __NR_madvise, __NR_futex,
    __NR_set_robust_list, __NR_rseq, __NR_sched_yield, __NR_sched_getaffinity,
    __NR_sysinfo, __NR_exit, __NR_exit_group,
    /* time, ids, signals, children */
    __NR_clock_gettime, __NR_clock_getres, __NR_gettimeofday,
    __NR_nanosleep, __NR_clock_nanosleep, __NR_getrandom, __NR_getpid,
    __NR_gettid, __NR_getuid, __NR_geteuid, __NR_getgid, __NR_getegid,
    __NR_rt_sigaction, __NR_rt_sigprocmask, __NR_rt_sigreturn,
    __NR_restart_syscall, __NR_wait4,
    /* capability reduction of a new thread */
    __NR_capget, __NR_capset,
#ifdef __x86_64__
    __NR_open, __NR_stat, __NR_lstat, __NR_readlink, __NR_mkdir, __NR_rename,
    __NR_unlink, __NR_poll, __NR_time,
#endif
};
#define N_PLAIN (sizeof(plain) / sizeof(plain[0]))

/* Checked by argument, each on its own below. */
static const long by_arg[] = {
    __NR_mmap, __NR_mprotect, __NR_clone, __NR_clone3, __NR_connect,
    __NR_sendto, __NR_kill, __NR_tgkill, __NR_pidfd_send_signal, __NR_prctl,
};

/* A few that matter most, named so that a mistake in both lists shows. */
static const long never[] = {
    __NR_execve, __NR_execveat, __NR_ptrace, __NR_process_vm_writev,
    __NR_socket, __NR_socketpair, __NR_bind, __NR_listen, __NR_fanotify_init,
    __NR_fanotify_mark, __NR_bpf, __NR_seccomp, __NR_init_module,
    __NR_finit_module, __NR_delete_module, __NR_mount, __NR_umount2,
    __NR_pivot_root, __NR_chroot, __NR_unshare, __NR_setns, __NR_setuid,
    __NR_setresuid, __NR_setgid, __NR_setresgid, __NR_setgroups,
    __NR_mknodat, __NR_symlinkat, __NR_ioctl, __NR_io_uring_setup,
    __NR_userfaultfd, __NR_perf_event_open, __NR_open_by_handle_at,
    __NR_pidfd_open, __NR_pidfd_getfd, __NR_tkill, __NR_rt_sigqueueinfo,
    __NR_rt_tgsigqueueinfo, __NR_keyctl, __NR_reboot, __NR_kexec_load,
    __NR_setrlimit, __NR_prlimit64, __NR_memfd_secret, __NR_pkey_mprotect,
    __NR_remap_file_pages, __NR_personality,
#ifdef __x86_64__
    __NR_fork, __NR_vfork, __NR_iopl, __NR_ioperm, __NR_arch_prctl,
    __NR_modify_ldt,
#endif
};

static bool in(const long *l, size_t n, long nr) {
  for (size_t i = 0; i < n; i++)
    if (l[i] == nr)
      return true;
  return false;
}
#define IN(l, nr) in(l, sizeof(l) / sizeof((l)[0]), nr)

static int sweep(uint32_t deny) {
  int wrong = 0;

  for (long nr = 0; nr < NR_MAX; nr++) {
    uint32_t want = IN(plain, nr) ? ALLOW : deny, got = run(nr, 0, 0, 0);

    if (!IN(by_arg, nr) && got != want) {
      printf("    system call %ld: 0x%x, want 0x%x\n", nr, got, want);
      wrong++;
    }
  }
  return wrong;
}

static int others_killed(void) {
  uint32_t other = SP_AUDIT_ARCH == AUDIT_ARCH_AARCH64 ? AUDIT_ARCH_ARM
                                                       : AUDIT_ARCH_I386;

  for (long nr = 0; nr < NR_MAX; nr++) {
    if (run_arch(other, nr, 0, 0, 0, 0) != KILL)
      return 0;
#ifdef __x86_64__
    if (run(nr | 0x40000000, 0, 0, 0) != KILL)
      return 0;
#endif
  }
  return 1;
}

int main(void) {
  struct df_config c = {.self_pid = SELF, .sup_pid = SUP, .wake_fd = WAKE};
  int wrong;

  CHECK(df_build(&P, &c) == 0, "the filter builds (%zu of at most %d "
        "instructions)", P.n, DF_FILTER_MAX);
  CHECK(DF_ALLOW_N == N_PLAIN, "the header allows %zu calls outright, as many "
        "as listed here (%zu)", DF_ALLOW_N, N_PLAIN);
  CHECK(sweep(KILL) == 0, "every system call 0..%d: listed ones allowed, the "
        "rest kill", NR_MAX - 1);
  wrong = 0;
  for (size_t i = 0; i < sizeof(never) / sizeof(never[0]); i++)
    wrong += run(never[i], 0, 0, 0) != KILL;
  CHECK(wrong == 0, "execve, ptrace, socket, fanotify, mount, setuid, bpf, "
        "modules, ... kill");

  wrong = 0;
  for (uint64_t prot = 0; prot < 16; prot++) {
    uint32_t want = (prot & PROT_EXEC) ? ERR(EPERM) : ALLOW;

    wrong += run(__NR_mmap, 0, 4096, prot) != want;
    wrong += run(__NR_mprotect, 0, 4096, prot) != want;
    wrong += run(__NR_mmap, 0, 4096, prot | HIGH) != want;
  }
  CHECK(wrong == 0, "mmap and mprotect: EPERM with PROT_EXEC, allowed without");

  CHECK(run(__NR_clone, DF_CLONE_THREAD_FLAGS, 0, 0) == ALLOW,
        "clone: pthread_create()'s flags are allowed");
  wrong = run(__NR_clone, SIGCHLD, 0, 0) != KILL;
  for (int b = 0; b < 64; b++)
    wrong += run(__NR_clone, DF_CLONE_THREAD_FLAGS ^ (1ULL << b), 0, 0) != KILL;
  CHECK(wrong == 0, "clone: any flag more or less kills, and so does fork()");
  CHECK(run(__NR_clone3, 1, 88, 0) == ERR(ENOSYS), "clone3: ENOSYS");

  CHECK(run(__NR_connect, WAKE, 0, 0) == ALLOW &&
            run(__NR_connect, WAKE + 1, 0, 0) == KILL &&
            run(__NR_connect, 0, 0, 0) == KILL,
        "connect: the wake-up socket only");
  CHECK(send_to(0) == ALLOW && send_to(0x1000) == KILL &&
            send_to(HIGH) == KILL,
        "sendto: only without an address (both halves of the pointer)");

  wrong = 0;
  for (int sig = 0; sig < 65; sig++) {
    wrong += run(__NR_kill, SELF, sig, 0) != (sig == SIGTERM ? ALLOW : KILL);
    wrong += run(__NR_kill, SUP, sig, 0) != (sig == SIGKILL ? ALLOW : KILL);
    wrong += run(__NR_kill, 1, sig, 0) != KILL;
    wrong += run(__NR_kill, 0, sig, 0) != KILL;
    wrong += run(__NR_kill, (uint32_t)-1, sig, 0) != KILL;
    wrong += run(__NR_kill, (uint32_t)-SUP, sig, 0) != KILL;
    wrong += run(__NR_pidfd_send_signal, 9, sig, 0) !=
             (sig == SIGKILL ? ALLOW : KILL);
  }
  CHECK(wrong == 0, "kill: SIGTERM to avd, SIGKILL to the supervisor, nothing "
        "else; pidfd_send_signal: SIGKILL only");
  CHECK(run(__NR_tgkill, SELF, 7, SIGABRT) == ALLOW &&
            run(__NR_tgkill, SUP, SUP, SIGKILL) == KILL &&
            run(__NR_tgkill, 1, 1, SIGKILL) == KILL,
        "tgkill: avd's own threads only");

  wrong = 0;
  for (uint64_t o = 0; o < 128; o++) {
    bool want = o == PR_CAPBSET_READ || o == PR_CAPBSET_DROP ||
                o == PR_CAP_AMBIENT || o == PR_SET_NO_NEW_PRIVS ||
                o == PR_GET_NO_NEW_PRIVS || o == PR_SET_NAME;

    wrong += run(__NR_prctl, o, 0, 0) != (want ? ALLOW : KILL);
  }
  wrong += run(__NR_prctl, 0x53564d41 /* PR_SET_VMA */, 0, 0) != ALLOW;
  wrong += run(__NR_prctl, 0x59616d61 /* PR_SET_PTRACER */, 0, 0) != KILL;
  CHECK(wrong == 0, "prctl: reducing capabilities and naming only");
  CHECK(others_killed(), "another architecture's calls always kill");

  c.log_only = true;
  CHECK(df_build(&P, &c) == 0 && sweep(LOG) == 0,
        "log mode: same list, the rest is logged and goes through");
  CHECK(run(__NR_kill, 1, SIGKILL, 0) == LOG &&
            run(__NR_connect, 0, 0, 0) == LOG &&
            run(__NR_clone, SIGCHLD, 0, 0) == LOG && send_to(8) == LOG &&
            run(__NR_prctl, PR_SET_DUMPABLE, 0, 0) == LOG,
        "log mode: refused arguments are logged too");
  CHECK(run(__NR_mmap, 0, 1, PROT_EXEC) == ERR(EPERM) &&
            run(__NR_clone3, 0, 0, 0) == ERR(ENOSYS) && others_killed(),
        "log mode: EPERM, ENOSYS and the architecture check stay");

  c = (struct df_config){.self_pid = SELF, .sup_pid = -1, .wake_fd = -1};
  CHECK(df_build(&P, &c) == 0 && sweep(KILL) == 0 &&
            run(__NR_connect, (uint32_t)-1, 0, 0) == KILL &&
            run(__NR_kill, (uint32_t)-1, SIGKILL, 0) == KILL &&
            run(__NR_kill, SELF, SIGTERM, 0) == ALLOW,
        "without control socket or supervisor: no connect, kill() of avd only");
  c.self_pid = 0;
  errno = 0;
  CHECK(df_build(&P, &c) == -1 && errno == EINVAL, "no own pid: refused");
  return bad;
}
EOF

# ----------------------------------------------------------------- part 2
cat > "$BUILD_DIR/kern.c" <<'EOF'
#define _GNU_SOURCE
#include "daemon_filter.h"
#include "check.h"
#include <dirent.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>

static const char *dir; /* scratch directory */
static struct sockaddr_un addr;
static int lfd = -1, wake = -1, pidfd = -1;
static pid_t sup = -1;

#define SIGSYS_KILL (128 + SIGSYS)
#define NEED(cond) do { if (!(cond)) return __LINE__ % 100 + 1; } while (0)

static int run_child(int (*fn)(void)) {
  int st;
  pid_t p;

  fflush(NULL);
  p = fork();
  if (p == 0) {
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0); /* no core files */
    _exit(fn());
  }
  if (p < 0 || waitpid(p, &st, 0) != p)
    return -1;
  return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

/* A stand-in supervisor; dies with the test child that made it. */
static pid_t sleeper(void) {
  pid_t parent = getpid(), p = fork();

  if (p == 0) {
    prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
    if (getppid() == parent)
      for (;;)
        pause();
    _exit(0);
  }
  return p;
}

/* As daemon_filter_start() does it. */
static int install(bool log_only) {
  struct df_config c = {.self_pid = getpid(), .log_only = log_only};

  sup = sleeper();
  pidfd = (int)syscall(SYS_pidfd_open, sup, 0);
  wake = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (sup < 0 || pidfd < 0 || wake < 0 ||
      prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
    return -1;
  c.sup_pid = sup;
  c.wake_fd = wake;
  return df_install(&c);
}

static int status_has(const char *tid, const char *want) {
  char p[300], buf[4096];
  ssize_t n;
  int fd;

  snprintf(p, sizeof(p), "/proc/self/task/%s/status", tid);
  fd = open(p, O_RDONLY | O_CLOEXEC);
  n = fd < 0 ? -1 : read(fd, buf, sizeof(buf) - 1);
  if (fd >= 0)
    close(fd);
  if (n <= 0)
    return 0;
  buf[n] = '\0';
  return strstr(buf, want) != NULL;
}

static pthread_barrier_t gate;
static void *waits(void *arg) {
  pthread_barrier_wait(&gate);
  return arg;
}

/* Threads from before the filter have it, and new ones can be started. */
static int threads(void) {
  pthread_t t[3];
  struct dirent *e;
  void *r;
  int n = 0;
  DIR *d;

  NEED(pthread_barrier_init(&gate, NULL, 4) == 0);
  NEED(pthread_create(&t[0], NULL, waits, &gate) == 0);
  NEED(pthread_create(&t[1], NULL, waits, &gate) == 0);
  NEED(install(false) == 0);
  NEED(pthread_create(&t[2], NULL, waits, &gate) == 0);
  NEED((d = opendir("/proc/self/task")) != NULL);
  while ((e = readdir(d)))
    if (e->d_name[0] != '.') {
      NEED(status_has(e->d_name, "\nSeccomp:\t2\n"));
      n++;
    }
  closedir(d);
  NEED(n == 4);
  pthread_barrier_wait(&gate);
  for (int i = 0; i < 3; i++)
    NEED(pthread_join(t[i], &r) == 0 && r == &gate);
  return 0;
}

static void *reduces(void *arg) {
  (void)arg;
  return (void *)(intptr_t)(dc_apply(DC_KEEP) == 0 && dc_is_reduced(DC_KEEP));
}

/* Every thread avd starts runs dc_apply() first; so may one that was
 * created before the filter and is still doing it. */
static pthread_mutex_t lk = PTHREAD_MUTEX_INITIALIZER;
static void *reduces_late(void *arg) {
  pthread_mutex_lock(&lk);
  pthread_mutex_unlock(&lk);
  return reduces(arg);
}
static int reduce(void) {
  pthread_t a, b;
  void *ra, *rb;

  pthread_mutex_lock(&lk);
  NEED(pthread_create(&a, NULL, reduces_late, NULL) == 0); /* still full root */
  NEED(dc_apply(DC_KEEP) == 0);
  NEED(install(false) == 0);
  pthread_mutex_unlock(&lk);
  NEED(pthread_create(&b, NULL, reduces, NULL) == 0);
  NEED(pthread_join(a, &ra) == 0 && ra == (void *)1);
  NEED(pthread_join(b, &rb) == 0 && rb == (void *)1);
  return 0;
}

static int skip_dots(const struct dirent *e) { return e->d_name[0] != '.'; }

/* A long quarantine listing: sorting it makes some glibc versions ask
 * sysinfo() for the memory size. */
static int long_listing(void) {
  struct dirent **l = NULL;
  char p[4096];
  int n;

  for (int i = 0; i < 1000; i++) {
    snprintf(p, sizeof(p), "%s/list/%d", dir, i);
    n = open(p, O_CREAT | O_WRONLY, 0600);
    NEED(n >= 0);
    close(n);
  }
  snprintf(p, sizeof(p), "%s/list", dir);
  NEED(install(false) == 0);
  n = scandir(p, &l, skip_dots, alphasort);
  NEED(n == 1000);
  return 0;
}

static int files(void) {
  char p[4096], q[4096], r[4096], buf[8] = "";
  struct stat st;
  void *m;
  int fd;

  snprintf(p, sizeof(p), "%s/f", dir);
  snprintf(q, sizeof(q), "%s/sub", dir);
  snprintf(r, sizeof(r), "%s/sub/f", dir);
  NEED(install(false) == 0);
  fd = open(p, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
  NEED(fd >= 0 && write(fd, "abc", 3) == 3 && fsync(fd) == 0);
  NEED(pread(fd, buf, 3, 0) == 3 && !strcmp(buf, "abc"));
  NEED(fremovexattr(fd, "system.posix_acl_access") == 0 || errno == ENODATA ||
       errno == EOPNOTSUPP);
  NEED(fchmod(fd, 0640) == 0 && fchown(fd, -1, -1) == 0);
  NEED(mkdir(q, 0700) == 0 && rename(p, r) == 0);
  NEED(fchmodat(AT_FDCWD, r, 0600, 0) == 0 && stat(r, &st) == 0 && lstat(r, &st) == 0);
  NEED(st.st_size == 3 && unlink(r) == 0 && unlinkat(AT_FDCWD, q, AT_REMOVEDIR) == 0);
  m = malloc(64 << 20);
  NEED(m != NULL);
  memset(m, 1, 64 << 20);
  free(m);
  return 0;
}

/* Stopping: a thread asks main() with SIGTERM, main wakes the control
 * thread, then the worker and the supervisor are killed and reaped. */
static volatile sig_atomic_t got;
static void on_term(int s) { got = s; }
static int stop(void) {
  int st;

  signal(SIGTERM, on_term);
  NEED(install(false) == 0);
  NEED(kill(getpid(), SIGTERM) == 0 && got == SIGTERM);
  NEED(connect(wake, (struct sockaddr *)&addr, sizeof(addr)) == 0);
  NEED(send(wake, "x", 1, MSG_NOSIGNAL) == 1);
  NEED(syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0) == 0);
  NEED(waitpid(sup, &st, 0) == sup && WIFSIGNALED(st));
  return 0;
}
static int stop_supervisor(void) {
  int st;

  NEED(install(false) == 0);
  NEED(kill(sup, SIGKILL) == 0 && waitpid(sup, &st, 0) == sup);
  return 0;
}

static int no_exec_memory(void) {
  void *m;

  NEED(install(false) == 0);
  m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1,
           0);
  NEED(m != MAP_FAILED);
  NEED(mprotect(m, 4096, PROT_READ | PROT_EXEC) != 0 && errno == EPERM);
  NEED(mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1,
            0) == MAP_FAILED && errno == EPERM);
  return 0;
}

static int log_mode(void) {
  NEED(install(true) == 0);
  NEED(socket(AF_UNIX, SOCK_STREAM, 0) >= 0);
  NEED(kill(sup, 0) == 0);
  return 0;
}

static int no_nnp(void) {
  struct df_config c = {.self_pid = getpid(), .wake_fd = -1};

  NEED(df_install(&c) == -1 && (errno == EACCES || errno == EPERM));
  return 0;
}

/* One refused call each; returning at all is the failure. */
#define REFUSED(name, call) \
  static int name(void) { \
    if (install(false) != 0) \
      return 2; \
    (void)!(call); \
    return 1; \
  }
static char *const no_args[] = {(char *)"/bin/true", NULL};
REFUSED(r_exec, syscall(SYS_execve, "/bin/true", no_args, NULL))
REFUSED(r_fork, syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0))
REFUSED(r_socket, syscall(SYS_socket, AF_UNIX, SOCK_STREAM, 0))
REFUSED(r_ptrace, syscall(SYS_ptrace, 0x4206 /* SEIZE */, sup, 0, 0))
REFUSED(r_kill, syscall(SYS_kill, sup, SIGTERM))
REFUSED(r_pidfd, syscall(SYS_pidfd_send_signal, pidfd, SIGSTOP, NULL, 0))
REFUSED(r_connect, connect(lfd, (struct sockaddr *)&addr, sizeof(addr)))
REFUSED(r_sendto, sendto(wake, "x", 1, MSG_NOSIGNAL, (struct sockaddr *)&addr,
                         sizeof(addr)))
REFUSED(r_dumpable, prctl(PR_SET_DUMPABLE, 1, 0, 0, 0))

static void *calls_socket(void *arg) {
  syscall(SYS_socket, AF_UNIX, SOCK_STREAM, 0);
  return arg;
}
static int r_thread(void) {
  pthread_t t;

  if (install(false) != 0 || pthread_create(&t, NULL, calls_socket, NULL) != 0)
    return 2;
  pthread_join(t, NULL);
  return 1;
}
static int r_abort(void) {
  if (install(false) != 0)
    return 2;
  abort();
}

int main(int argc, char **argv) {
  static const struct {
    int (*fn)(void);
    int want;
    const char *what;
  } t[] = {
      {threads, 0, "every thread has the filter: older ones, and new ones, "
                   "which still start"},
      {files, 0, "file, directory and memory work goes on"},
      {long_listing, 0, "listing and sorting 1000 files"},
      {stop, 0, "stopping: SIGTERM to itself, wake-up connect, SIGKILL through "
                "a pidfd"},
      {stop_supervisor, 0, "the supervisor can be killed"},
      {no_exec_memory, 0, "executable memory is refused with EPERM"},
      {log_mode, 0, "log mode lets refused calls through"},
      {r_exec, SIGSYS_KILL, "execve kills"},
      {r_fork, SIGSYS_KILL, "fork kills"},
      {r_socket, SIGSYS_KILL, "a new socket kills"},
      {r_ptrace, SIGSYS_KILL, "ptrace kills"},
      {r_kill, SIGSYS_KILL, "another signal to the supervisor kills"},
      {r_pidfd, SIGSYS_KILL, "another signal through a pidfd kills"},
      {r_connect, SIGSYS_KILL, "connect on another socket kills"},
      {r_sendto, SIGSYS_KILL, "sendto with an address kills"},
      {r_dumpable, SIGSYS_KILL, "another prctl option kills"},
      {r_thread, SIGSYS_KILL, "a refused call in any thread ends the process"},
      {r_abort, 128 + SIGABRT, "abort() is still SIGABRT"},
  };
  int r;

  if (argc != 2)
    return 2;
  setvbuf(stdout, NULL, _IOLBF, 0);
  dir = argv[1];
  addr.sun_family = AF_UNIX;
  if (snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/s", dir) >=
      (int)sizeof(addr.sun_path))
    return 2;
  lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (lfd < 0 || bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
      listen(lfd, 8) != 0)
    return 2;

  for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
    r = run_child(t[i].fn);
    CHECK(r == t[i].want, "%s", t[i].what);
    if (r != t[i].want)
      printf("    (child returned %d, want %d)\n", r, t[i].want);
  }
  /* Root may install without NO_NEW_PRIVS, and a sandbox may have set it. */
  if (geteuid() != 0 && prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 0)
    CHECK(run_child(no_nnp) == 0, "without NO_NEW_PRIVS: reported, not ignored");
  if (geteuid() == 0) {
    r = run_child(reduce);
    CHECK(r == 0, "dc_apply() works under the filter, in new threads and in "
                  "one still starting (%d)", r);
  } else {
    printf("  SKIP: dc_apply() under the filter needs root\n");
  }
  return bad;
}
EOF

build_and_run() { # <name> <title> <cc args...> -- <program args...>
    local name="$1" title="$2" rc
    shift 2
    echo "== $title =="
    if ! cc -std=gnu11 -Wall -Wextra -Werror -I"$AVD_DIR" -I"$BUILD_DIR" \
            "$BUILD_DIR/$name.c" -o "$BUILD_DIR/$name" -lpthread \
            2>"$BUILD_DIR/$name.log"; then
        grep -E 'error' "$BUILD_DIR/$name.log" | head -5
        fail "could not build $name.c"
        return
    fi
    "$BUILD_DIR/$name" "$@" >"$BUILD_DIR/$name.out" 2>&1
    rc=$?
    cat "$BUILD_DIR/$name.out"
    if [ "$rc" -ne 0 ]; then
        grep -q '^  FAIL' "$BUILD_DIR/$name.out" || fail "$name exited with status $rc"
        FAIL=1
    fi
    if [ "${AV_HARDEN_REQUIRED:-0}" = "1" ] && grep -q '^  SKIP' "$BUILD_DIR/$name.out"; then
        fail "a check was skipped (AV_HARDEN_REQUIRED=1)"
    fi
}

build_and_run bpf "the daemon's filter program"
mkdir -p "$BUILD_DIR/work/list"
build_and_run kern "the daemon's filter on the real kernel" "$BUILD_DIR/work"

# ----------------------------------------------------------------- part 3
# Installed too early it would kill avd's own start-up; a start-up step added
# after it would be refused. So: after the control socket, the gate and the
# capability reduction, and before the receive loop.
echo "== avd.c =="
ORDER="$(awk '/^int main\(/{m=1} m' "$AVD_DIR/avd.c" | grep -oE \
    'fanexec_init\(\) != 0|dc_apply\(DC_KEEP\)|control_accept_main|daemon_filter_start\(control_started\) != 0|nl_recvmsgs_default\(sock\)' \
    | awk '!seen[$0]++' | tr '\n' '|')"
WANT='control_accept_main|fanexec_init() != 0|dc_apply(DC_KEEP)|daemon_filter_start(control_started) != 0|nl_recvmsgs_default(sock)|'
if [ "$ORDER" = "$WANT" ]; then
    pass "main() installs the filter after its last start-up step"
else
    fail "main() does not install the filter where expected: $ORDER"
fi

echo
if [ "$FAIL" -eq 0 ]; then
    echo "daemon filter: all checks passed"
    exit 0
fi
echo "daemon filter: FAILED"
exit 1
