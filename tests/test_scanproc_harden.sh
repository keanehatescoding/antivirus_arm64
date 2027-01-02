#!/usr/bin/env bash
#
# tests/test_scanproc_harden.sh - the scan-worker hardening (#102,
# userspace/avd/scanproc_harden.h and its use in avd.c).
#
# Six layers, all against the real kernel, nothing mocked:
#   1. the hardening sequence + seccomp filter in a forked child: what a
#      hardened process can still do works, and each thing it must not be
#      able to do (open a file, open a socket, exec, kill, a SHARED anonymous
#      mmap, write to the IPC descriptor, raise a limit, regain root) kills it
#   2. real hardened scan workers from avd.c (AVD_SCAN_PROCS_HARDEN=1): their
#      /proc/<pid>/status must show the dedicated uid, empty capability sets,
#      NoNewPrivs and seccomp mode 2
#   3. end to end through scan_dispatch(): clean files (text, random, empty,
#      an ELF, a 40 MB file) come back CLEAN, and an ELF without section
#      headers is convicted by the shipped rules, i.e. the worker's logging
#      and the whole YARA path work under the filter. Hardening with
#      AVD_SCAN_PROCS=0 is refused at startup, and with no worker alive a
#      hardened daemon reports no verdict instead of scanning in-process.
#      Files on a FUSE mount that only root may use are scanned in full
#   4. the daemon's own capabilities (daemon_caps.h), on real threads
#   5. the daemon's own system call filter: tests/test_daemon_filter.sh
#   6. the unprivileged process that parses rules and corpora:
#      tests/test_rule_loader.sh. Layers 2 and 3 load theirs through it too
#   7. the shipped unit's limits against what avd needs: tests/test_avd_unit.sh
# The filter is built from the host's own __NR_* numbers, so on an aarch64
# runner this checks the aarch64 filter, which is the one that ships.
#
# Needs root (it changes uid and drops capabilities) and the avd build
# dependencies. Without root it SKIPs; AV_HARDEN_REQUIRED=1 turns a skip into
# a failure so CI cannot go green by skipping.
#   pkexec tests/test_scanproc_harden.sh
#
set -u

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AVD_DIR="$REPO_ROOT/userspace/avd"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/av_test_scanproc_harden.XXXXXX")" || exit 1

# shellcheck disable=SC2317,SC2329
# False positive: cleanup() IS invoked, via `trap` on the next line.
cleanup() { rm -rf "$BUILD_DIR"; }
trap cleanup EXIT

skip() {
    if [ "${AV_HARDEN_REQUIRED:-0}" = "1" ]; then
        echo "FAIL: $1 (AV_HARDEN_REQUIRED=1, so this is not a skip)"
        exit 1
    fi
    echo "SKIP: $1"
    exit 0
}

[ "$(id -u)" -eq 0 ] || skip "needs root (changes uid, drops capabilities)"
command -v cc >/dev/null 2>&1 || skip "cc not found"
PKG_CONFIG="${PKG_CONFIG:-pkg-config}"
"$PKG_CONFIG" --exists libnl-genl-3.0 yara 2>/dev/null \
    || skip "libnl-genl-3.0 and yara dev packages not found"
getent passwd nobody >/dev/null || skip "no 'nobody' user to drop to"
# Every dependency the later layers need is probed HERE, before any test has
# run, so that a missing one is a clean skip and a later compile error cannot
# turn a recorded failure into a skip.
printf '#include <fuzzy.h>\nint main(void) { char h[FUZZY_MAX_RESULT]; return fuzzy_hash_buf((const unsigned char *)"x", 1, h); }\n' \
    > "$BUILD_DIR/fuzzy_probe.c"
# shellcheck disable=SC2046 # pkg-config output is meant to word-split
cc $("$PKG_CONFIG" --cflags fuzzy 2>/dev/null) "$BUILD_DIR/fuzzy_probe.c" \
    -o "$BUILD_DIR/fuzzy_probe" \
    $("$PKG_CONFIG" --libs fuzzy 2>/dev/null || echo -lfuzzy) >/dev/null 2>&1 \
    || skip "libfuzzy (ssdeep) dev package not found (libfuzzy-dev / ssdeep)"

FAIL=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAIL=1; }

# ---------------------------------------------------------------- layer 1
cat > "$BUILD_DIR/filter.c" <<'EOF'
#define _GNU_SOURCE
#include "scanproc_harden.h"
#include <sys/wait.h>

/* Run case `which` in a hardened child. Returns 0 if it finished normally,
 * -SIG if the filter killed it, 100+step if hardening itself failed. */
static int run(int which) {
  int sv[2], st;
  pid_t pid;

  int logfd = -1;

  if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) != 0)
    return -1000;
  if (which == 12) {
    /* stdout is a regular file, as with `avd > file` */
    char tmpl[] = "/tmp/av_harden_log.XXXXXX";

    logfd = mkstemp(tmpl);
    if (logfd < 0) {
      close(sv[0]);
      close(sv[1]);
      return -1002;
    }
    unlink(tmpl);
  }
  pid = fork();
  if (pid < 0) {
    close(sv[0]);
    close(sv[1]);
    if (logfd >= 0)
      close(logfd);
    return -1001;
  }
  if (pid == 0) {
    if (logfd >= 0 && dup2(logfd, 1) < 0)
      _exit(70);
    struct sp_config c = {.uid = 65534, .gid = 65534, .data_limit = 512UL << 20,
                          .ipc_fd = sv[1], .parent = getppid()};
    char b[8];
    int r = sp_harden(&c);

    if (r)
      _exit(100 + r);
    switch (which) {
    case 0: {
      void *m = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (m == MAP_FAILED || send(sv[1], "x", 1, MSG_NOSIGNAL) != 1 ||
          write(1, "", 0) != 0 || write(2, "", 0) != 0 || getpid() <= 0)
        _exit(60);
      _exit(0);
    }
    case 1: syscall(__NR_openat, AT_FDCWD, "/etc/passwd", O_RDONLY, 0); break;
    case 2: mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                 MAP_SHARED | MAP_ANONYMOUS, -1, 0); break;
    case 3: write(sv[1], "x", 1); break;
    case 4: send(0, b, 1, 0); break;
    case 5: syscall(__NR_kill, getppid(), 0); break;
    case 6: socket(AF_INET, SOCK_STREAM, 0); break;
    case 7: syscall(__NR_execve, "/bin/true", NULL, NULL); break;
    case 8: syscall(__NR_write, 1 | (1LL << 32), "", 0); break;
    case 9: setrlimit(RLIMIT_NOFILE, &(struct rlimit){1000, 1000}); break;
    case 10: syscall(__NR_setuid, 0); break;
    case 11: mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN,
                  -1, 0); break;
    case 12: /* RLIMIT_FSIZE=0 on a regular-file stdout: EFBIG, not SIGXFSZ */
      if (write(1, "log line\n", 9) == -1 && errno == EFBIG)
        _exit(0);
      _exit(56);
    }
    _exit(55); /* reaching here means the syscall was NOT refused */
  }
  while (waitpid(pid, &st, 0) < 0) {
    if (errno != EINTR) {
      close(sv[0]);
      close(sv[1]);
      if (logfd >= 0)
        close(logfd);
      return -1003;
    }
  }
  close(sv[0]);
  close(sv[1]);
  if (logfd >= 0)
    close(logfd);
  return WIFSIGNALED(st) ? -WTERMSIG(st) : WEXITSTATUS(st);
}

int main(void) {
  static const char *name[] = {
      "allowed set works",   "openat",           "MAP_SHARED|MAP_ANONYMOUS",
      "write to IPC fd",     "send on other fd", "kill",
      "socket",              "execve",           "write, fd with high bits set",
      "setrlimit",           "setuid(0)",        "MAP_GROWSDOWN",
      "log write to a regular-file stdout survives (EFBIG, no SIGXFSZ)"};
  int bad = 0;

  for (int i = 0; i < (int)(sizeof(name) / sizeof(name[0])); i++) {
    int r = run(i);
    int ok = (i == 0 || i == 12) ? r == 0 : r == -SIGSYS;

    printf("%s %s (result %d)\n", ok ? "PASS:" : "FAIL:", name[i], r);
    bad += !ok;
  }
  return bad != 0;
}
EOF

echo "== hardening sequence and seccomp filter =="
if ! cc -Wall -Wextra -O1 -I"$AVD_DIR" "$BUILD_DIR/filter.c" -o "$BUILD_DIR/filter" 2>"$BUILD_DIR/cc1.log"; then
    cat "$BUILD_DIR/cc1.log"
    fail "filter test did not compile"
else
    "$BUILD_DIR/filter" >"$BUILD_DIR/filter.out" 2>&1
    FILTER_RC=$?
    while IFS= read -r line; do
        case "$line" in
            PASS:*) pass "${line#PASS: }" ;;
            *) fail "${line#FAIL: }" ;;
        esac
    done <"$BUILD_DIR/filter.out"
    # a harness that died before printing anything must not pass silently
    if [ "$FILTER_RC" -ne 0 ]; then
        fail "filter harness exited with status $FILTER_RC"
        tail -5 "$BUILD_DIR/filter.out"
    fi
    [ -s "$BUILD_DIR/filter.out" ] || fail "filter harness printed no results"
fi

# ----------------------------------------------------------- layers 2 and 3
cat > "$BUILD_DIR/workers.c" <<'EOF'
#define _GNU_SOURCE
#define main avd_real_main
#include "avd.c"
#include <linux/sockios.h>
#include <sys/ioctl.h>
#undef main

static int field(pid_t pid, const char *key, char *out, size_t n) {
  char path[64], line[256];
  FILE *f;
  size_t kl = strlen(key);

  snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
  f = fopen(path, "r");
  if (!f)
    return -1;
  while (fgets(line, sizeof(line), f)) {
    if (!strncmp(line, key, kl)) {
      char *v = line + kl;

      while (*v == ' ' || *v == '\t')
        v++;
      v[strcspn(v, "\n")] = '\0';
      snprintf(out, n, "%s", v);
      fclose(f);
      return 0;
    }
  }
  fclose(f);
  return -1;
}

static volatile sig_atomic_t got_term;
static void on_term(int sig) {
  (void)sig;
  got_term = 1;
}

static int check(const char *what, int ok) {
  printf("%s %s\n", ok ? "PASS:" : "FAIL:", what);
  return !ok;
}

static void scan(const char *path, struct scan_result *r) {
  uid_t ou;
  int fd = open(path, O_RDONLY);

  if (fd < 0) {
    perror(path);
    exit(2);
  }
  scan_dispatch(fd, path, NULL, 1, true, NULL, r, &ou);
  close(fd);
}

static int alive_now(void) {
  int n;

  pthread_mutex_lock(&scanproc_lock);
  n = scanproc_alive;
  pthread_mutex_unlock(&scanproc_lock);
  return n;
}

static int wait_alive(int want, int secs) {
  for (int t = 0; t < secs * 20; t++) {
    if (alive_now() == want)
      return 1;
    usleep(50000);
  }
  return alive_now() == want;
}

/* Kill an idle worker and wait for it to exit, leaving its slot as it is.
 * A slot whose worker never started has pid 0: kill(0, ...) would hit our own
 * process group. */
static int kill_idle(int i) {
  struct pollfd pf = {.fd = scanprocs[i].pidfd, .events = POLLIN};

  return scanprocs[i].pid > 0 && kill(scanprocs[i].pid, SIGKILL) == 0 &&
         poll(&pf, 1, 5000) == 1;
}

/* Wait until every slot holds a live worker that is none of `old`. */
static int wait_replaced(const pid_t *old, int nold, int secs) {
  for (int t = 0; t < secs * 20; t++) {
    int ok = 1;

    pthread_mutex_lock(&scanproc_lock);
    for (int i = 0; i < scanproc_n; i++) {
      if (!scanprocs[i].alive)
        ok = 0;
      for (int k = 0; k < nold; k++)
        if (scanprocs[i].pid == old[k])
          ok = 0;
    }
    pthread_mutex_unlock(&scanproc_lock);
    if (ok)
      return 1;
    usleep(50000);
  }
  return 0;
}

static double now_s(void) {
  struct timespec ts;

  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* uid != 0, no capabilities at all, NoNewPrivs and a seccomp filter. */
static int worker_hardened(pid_t pid) {
  char v[128], a[64] = "x", b[64] = "x", c[64] = "x", nnp[16] = "x",
                  sec[16] = "x";
  unsigned u[4] = {0};

  if (field(pid, "Uid:", v, sizeof(v)) != 0)
    return 0;
  sscanf(v, "%u %u %u %u", &u[0], &u[1], &u[2], &u[3]);
  field(pid, "CapEff:", a, sizeof(a));
  field(pid, "CapPrm:", b, sizeof(b));
  field(pid, "CapBnd:", c, sizeof(c));
  field(pid, "NoNewPrivs:", nnp, sizeof(nnp));
  field(pid, "Seccomp:", sec, sizeof(sec));
  return u[0] && u[1] && u[2] && !strcmp(a, "0000000000000000") &&
         !strcmp(b, "0000000000000000") && !strcmp(c, "0000000000000000") &&
         !strcmp(nnp, "1") && !strcmp(sec, "2");
}

/* A scan on another thread, timed, so the main thread can act while it
 * queues. */
struct bg_scan {
  const char *path;
  bool gate; /* scan as a fail-closed exec gate responder would */
  struct scan_result r;
  double t0, t1;
};

static void *bg_scan_main(void *arg) {
  struct bg_scan *b = arg;

  scanproc_tls_no_respawn_wait = b->gate;
  scan(b->path, &b->r);
  b->t1 = now_s();
  return NULL;
}

/* Wait until `gate` exec-gate scans and `plain` ordinary ones are queued in
 * scanproc_checkout(). A fixed sleep could end before they get there, and a
 * scan that arrives after the pool has emptied (or the supervisor has died)
 * never queues, so the checks on releasing a queued one would pass without
 * testing it. */
static int wait_queued(int gate, int plain, int secs) {
  for (int t = 0; t < secs * 100; t++) {
    int g = 0, p = 0;

    pthread_mutex_lock(&scanproc_lock);
    for (struct scanproc_waiter *w = scanproc_wait_head; w; w = w->next) {
      if (w->no_respawn)
        g++;
      else
        p++;
    }
    pthread_mutex_unlock(&scanproc_lock);
    if (g == gate && p == plain)
      return 1;
    usleep(10000);
  }
  return 0;
}

static int is_plain(int argc, char **argv) {
  return argc > 10 && !strcmp(argv[10], "plain");
}

static int is_gate(int argc, char **argv) {
  return argc > 10 && !strcmp(argv[10], "gate");
}

static int is_stall(int argc, char **argv) {
  return argc > 10 && !strcmp(argv[10], "stall");
}

static int is_gatestall(int argc, char **argv) {
  return argc > 10 && !strcmp(argv[10], "gatestall");
}

/* argv[11] is the mount point of the private FUSE file system: this process
 * may use it, a worker's user may not even fstat() a file on it. */
static int fuse_main(char **argv) {
  struct scan_result r;
  char path[PATH_MAX];
  int bad = 0;

  avd_scan_procs_harden = 1;
  if (rules_load_isolated(argv[1], argv[2], argv[3]) != 0)
    return 2;
  bad += check("fuse: scanproc_init() succeeds with hardening on",
               scanproc_init(1) == 0);
  if (bad || !scanprocs)
    return 1;
  snprintf(path, sizeof(path), "%s/bad", argv[11]);
  scan(path, &r);
  bad += check("fuse: a bad file on a root-only mount is convicted",
               r.verdict == AV_VERDICT_MALICIOUS && !r.unavailable);
  snprintf(path, sizeof(path), "%s/ok", argv[11]);
  scan(path, &r);
  bad += check("fuse: a clean file on a root-only mount gets a full scan",
               r.verdict == AV_VERDICT_CLEAN && !r.incomplete &&
                   !r.unavailable);
  snprintf(path, sizeof(path), "%s/moving", argv[11]);
  scan(path, &r);
  bad += check("fuse: a file there that changes during the scan is incomplete",
               r.verdict == AV_VERDICT_CLEAN && r.incomplete &&
                   !r.unavailable);
  scanproc_shutdown();
  return bad != 0;
}

/* A supervisor that is alive but never answers (stopped here) must not
 * leave a hardened daemon without workers for good: with none left it is
 * killed and handled as lost. `gate`: under a fail-closed exec gate that
 * flags the loss without stopping avd. Otherwise one worker is kept at
 * first, and the supervisor must be left alone while it lives. */
static int stall_main(char **argv, bool gate) {
  struct scan_result r;
  double t0;
  int bad = 0;

  avd_scan_procs_harden = 1;
  if (rules_load_isolated(argv[1], argv[2], argv[3]) != 0)
    return 2;
  signal(SIGTERM, on_term);
  scanproc_exit_on_sup_lost = true;
  scanproc_sup_loss_hold = gate;
  bad += check("stall: scanproc_init() succeeds with hardening on",
               scanproc_init(2) == 0);
  if (bad || !scanprocs)
    return 1;
  bad += check("stall: self-test and respawn thread start",
               scanproc_selftest() == 0 && scanproc_respawn_start() == 0);
  kill(scanproc_sup_pid, SIGSTOP);
  t0 = now_s();
  kill(scanprocs[0].pid, SIGKILL);
  if (gate) {
    kill(scanprocs[1].pid, SIGKILL);
    bad += check("gate stall: pool drains", wait_alive(0, 10));
    while (now_s() - t0 < 15.0)
      usleep(100000);
    bad += check("gate stall: one unanswered wait does not lose the supervisor",
                 scanproc_sup_lost == 0);
  } else {
    /* Four waits of 10 s with 1 s between them. */
    while (now_s() - t0 < 45.0)
      usleep(100000);
    scan(argv[9], &r);
    bad += check("stall: supervisor left alone while a worker still scans",
                 scanproc_sup_lost == 0 && got_term == 0 && alive_now() == 1 &&
                     r.verdict == AV_VERDICT_MALICIOUS && !r.unavailable);
    kill(scanprocs[1].pid, SIGKILL);
    bad += check("stall: pool drains", wait_alive(0, 20));
  }
  for (int waited = 0; !scanproc_sup_lost && waited < 300; waited++)
    usleep(100000);
  if (gate) {
    usleep(1500000); /* give a wrong stop time to arrive */
    bad += check("gate stall: loss is flagged but avd is not stopped",
                 scanproc_sup_lost == 1 && got_term == 0);
  } else {
    for (int waited = 0; !got_term && waited < 20; waited++)
      usleep(100000);
    bad += check("stall: unresponsive supervisor stops avd for a restart",
                 scanproc_sup_lost == 1 && got_term == 1);
  }
  t0 = now_s();
  scan(argv[9], &r);
  bad += check("stall: a new scan reports no verdict without queueing",
               r.unavailable && r.verdict != AV_VERDICT_MALICIOUS &&
                   now_s() - t0 < 0.5);
  scanproc_shutdown();
  return bad != 0;
}

/* Hardened pool while a fail-closed fanotify exec gate runs (main() sets
 * scanproc_sup_loss_hold for it). Stopping avd would release the gate's
 * pending exec events as allowed and leave the mounts ungated until the
 * restart, so losing the supervisor must be flagged but must NOT stop avd.
 * If the gate then turns out not to run, main() releases the hold and the
 * skipped stop happens at that point. */
static int gate_main(char **argv) {
  int bad = 0;

  avd_scan_procs_harden = 1;
  if (rules_load_isolated(argv[1], argv[2], argv[3]) != 0)
    return 2;
  signal(SIGTERM, on_term);
  scanproc_exit_on_sup_lost = true;
  scanproc_sup_loss_hold = true;
  bad += check("gate: scanproc_init() succeeds with hardening on",
               scanproc_init(2) == 0);
  if (bad || !scanprocs)
    return 1;
  bad += check("gate: self-test and respawn thread start",
               scanproc_selftest() == 0 && scanproc_respawn_start() == 0);
  kill(scanproc_sup_pid, SIGKILL);
  bad += check("gate: pool drains when the supervisor dies", wait_alive(0, 10));
  for (int waited = 0; !scanproc_sup_lost && waited < 50; waited++)
    usleep(100000);
  usleep(1500000); /* give a wrong stop time to arrive */
  bad += check("fail-closed gate: loss is flagged but avd is not stopped",
               scanproc_sup_lost == 1 && got_term == 0);
  scanproc_sup_loss_release();
  for (int waited = 0; !got_term && waited < 20; waited++)
    usleep(100000);
  bad += check("gate did not start after all: the skipped stop happens",
               got_term == 1);
  scanproc_shutdown();
  return bad != 0;
}

/* Unhardened pool: respawn works, and with no worker left the daemon still
 * scans in-process (the AV must not go blind). */
static int plain_main(char **argv) {
  struct scan_result r;
  int bad = 0;

  avd_scan_procs_harden = 0;
  if (load_rules(argv[1]) != 0)
    return 2;
  load_fuzzy_corpus(argv[2]);
  load_tlsh_corpus(argv[3]);
  /* Unhardened, it also succeeds with only some of the workers started. */
  bad += check("plain: scanproc_init() starts both workers",
               scanproc_init(2) == 0 && alive_now() == 2);
  if (bad || !scanprocs)
    return 1;
  bad += check("plain: idle workers killed before the scan",
               kill_idle(0) && kill_idle(1));
  scan(argv[9], &r);
  bad += check("plain: every worker exited while idle: scanned in-process",
               r.verdict == AV_VERDICT_MALICIOUS && !r.unavailable &&
                   alive_now() == 0);
  bad += check("plain: respawn thread starts", scanproc_respawn_start() == 0);
  bad += check("plain: the lost workers are replaced", wait_alive(2, 15));
  {
    pid_t old = scanprocs[0].pid;

    kill(old, SIGKILL);
    bad += check("plain: a killed idle worker is replaced",
                 wait_replaced(&old, 1, 15) && alive_now() == 2);
  }
  scan(argv[4], &r);
  bad += check("plain: scan works through the new pool",
               r.verdict == AV_VERDICT_CLEAN && !r.incomplete && !r.unavailable);
  kill(scanproc_sup_pid, SIGKILL);
  bad += check("plain: pool drains when the supervisor dies", wait_alive(0, 10));
  usleep(2500000); /* two respawn-thread passes */
  bad += check("plain: supervisor loss is not fatal (in-process fallback)",
               scanproc_sup_lost == 0);
  scan(argv[9], &r);
  bad += check("plain: with no worker the daemon still scans in-process",
               r.verdict == AV_VERDICT_MALICIOUS && !r.unavailable);
  scanproc_shutdown();
  return bad != 0;
}

int main(int argc, char **argv) {
  struct scan_result r;
  int bad = 0;

  if (argc < 9)
    return 2;
  if (is_plain(argc, argv))
    return plain_main(argv);
  if (is_gate(argc, argv))
    return gate_main(argv);
  if (is_stall(argc, argv) || is_gatestall(argc, argv))
    return stall_main(argv, is_gatestall(argc, argv));
  if (argc > 11 && !strcmp(argv[10], "fuse"))
    return fuse_main(argv);
  avd_scan_procs_harden = 1;
  if (rules_load_isolated(argv[1], argv[2], argv[3]) != 0)
    return 2;
  /* Hardening applies to the pool: with no workers every scan would run
   * in-process as root, so avd must refuse to start. */
  bad += check("scanproc_init(0) refuses hardening with no workers",
               scanproc_init(0) != 0 && !scanprocs);
  /* And if something did get past that with no pool, dispatch must still
   * not scan in the daemon: the text file would come back CLEAN and
   * complete from an in-process scan. */
  scan(argv[4], &r);
  bad += check("hardened with no pool: no verdict, not an in-process scan",
               r.unavailable && r.incomplete);
  bad += check("scanproc_init() succeeds with hardening on",
               scanproc_init(2) == 0);
  /* A half-built pool has unstarted slots (pid 0); the kill blocks below
   * must never signal one - kill(0, ...) hits our own process group. */
  if (bad)
    return 1;
  bad += check("self-test scan passes in every worker", scanproc_selftest() == 0);
  /* The respawn thread is not running yet, so nothing sweeps this up: the
   * scan itself must find the dead worker and move on to the live one. */
  bad += check("idle worker killed before the scan", kill_idle(0));
  scan(argv[9], &r);
  bad += check("scan skips a worker that exited while idle",
               r.verdict == AV_VERDICT_MALICIOUS && !r.incomplete &&
                   !r.unavailable && alive_now() == 1);
  bad += check("respawn thread starts", scanproc_respawn_start() == 0);
  if (!scanprocs)
    return 1;
  bad += check("the worker lost before that is replaced", wait_alive(2, 15));

  for (int i = 0; i < scanproc_n; i++) {
    char v[128], what[96];

    if (field(scanprocs[i].pid, "Uid:", v, sizeof(v)) == 0) {
      unsigned u[4] = {0};

      sscanf(v, "%u %u %u %u", &u[0], &u[1], &u[2], &u[3]);
      snprintf(what, sizeof(what), "worker %d: real/effective/saved uid not 0", i);
      bad += check(what, u[0] != 0 && u[1] != 0 && u[2] != 0);
    } else {
      bad += check("worker uid readable", 0);
    }
    snprintf(what, sizeof(what), "worker %d: CapEff/CapPrm/CapBnd all zero", i);
    {
      char a[64] = "x", b[64] = "x", c[64] = "x";

      field(scanprocs[i].pid, "CapEff:", a, sizeof(a));
      field(scanprocs[i].pid, "CapPrm:", b, sizeof(b));
      field(scanprocs[i].pid, "CapBnd:", c, sizeof(c));
      bad += check(what, !strcmp(a, "0000000000000000") &&
                             !strcmp(b, "0000000000000000") &&
                             !strcmp(c, "0000000000000000"));
    }
    {
      char nnp[16] = "x", sec[16] = "x";

      field(scanprocs[i].pid, "NoNewPrivs:", nnp, sizeof(nnp));
      field(scanprocs[i].pid, "Seccomp:", sec, sizeof(sec));
      snprintf(what, sizeof(what), "worker %d: NoNewPrivs 1, Seccomp mode 2", i);
      bad += check(what, !strcmp(nnp, "1") && !strcmp(sec, "2"));
    }
  }

  for (int i = 4; i < 8; i++) {
    char what[160];

    scan(argv[i], &r);
    snprintf(what, sizeof(what), "clean file is CLEAN, with a verdict: %s", argv[i]);
    bad += check(what, r.verdict == AV_VERDICT_CLEAN && !r.incomplete &&
                           !r.unavailable);
  }
  scan(argv[8], &r);
  bad += check("40 MB random file scans CLEAN in a hardened worker",
               r.verdict == AV_VERDICT_CLEAN && !r.incomplete && !r.unavailable);
  scan(argv[9], &r);
  bad += check("ELF without section headers is convicted by the shipped rules",
               r.verdict == AV_VERDICT_MALICIOUS && !r.unavailable &&
                   strstr(r.rule_name, "No_Section_Headers") != NULL);
  bad += check("every worker survived all of the above", scanproc_alive == 2);

  /* Respawn: kill both idle workers; the pool must rebuild itself with
   * workers that are as hardened as the originals. */
  {
    pid_t old[2] = {scanprocs[0].pid, scanprocs[1].pid};
    int fresh = 1;

    kill(old[0], SIGKILL);
    kill(old[1], SIGKILL);
    bad += check("killed idle workers are replaced",
                 wait_replaced(old, 2, 20) && alive_now() == 2);
    for (int i = 0; i < 2; i++) {
      char what[96];

      if (scanprocs[i].pid == old[0] || scanprocs[i].pid == old[1])
        fresh = 0;
      snprintf(what, sizeof(what), "replacement worker %d is fully hardened", i);
      bad += check(what, worker_hardened(scanprocs[i].pid));
    }
    bad += check("replacements are new processes", fresh);
    scan(argv[4], &r);
    bad += check("scan works through the replacement pool",
                 r.verdict == AV_VERDICT_CLEAN && !r.incomplete &&
                     !r.unavailable);
    scan(argv[9], &r);
    bad += check("replacement workers still convict",
                 r.verdict == AV_VERDICT_MALICIOUS && !r.unavailable);
  }

  /* Fail closed when the pool is empty. While the supervisor lives (here
   * stopped, so it cannot answer yet) a replacement may still come, and a
   * hardened scan queues for it until its deadline. Once the supervisor
   * is gone none can: a scan already queued is released at once, a new
   * one does not queue, both report no verdict (never an in-process
   * scan), and avd stops itself so systemd can restart it. */
  {
    double t0, waited;
    pthread_t th;
    struct bg_scan bg = {.path = argv[9]};

    double t_spawn;
    int q1 = -1, q2 = -1;
    pthread_t th_gate, th_plain;
    struct bg_scan bg_gate = {.path = argv[9], .gate = true};
    struct bg_scan bg_plain = {.path = argv[9]};

    /* A fail-closed exec gate responder must never park waiting for a
     * replacement: it would stop reading permission events. Hold every
     * worker (as busy scans would), queue a gate scan and an ordinary
     * one, then retire the workers: the pool is empty with the
     * supervisor still there (stopped), so the ordinary scan waits on
     * to its deadline while the gate scan is released at once. */
    avd_scan_timeout_secs = 3;
    kill(scanproc_sup_pid, SIGSTOP);
    pthread_mutex_lock(&scanproc_lock);
    for (int i = 0; i < scanproc_n; i++)
      if (scanprocs[i].alive)
        scanprocs[i].busy = true;
    pthread_mutex_unlock(&scanproc_lock);
    bg_gate.t0 = bg_plain.t0 = now_s();
    if (pthread_create(&th_gate, NULL, bg_scan_main, &bg_gate) != 0 ||
        pthread_create(&th_plain, NULL, bg_scan_main, &bg_plain) != 0)
      return 1;
    bad += check("a gate scan and an ordinary one queue for a busy pool",
                 wait_queued(1, 1, 2));
    t0 = now_s();
    for (int i = 0; i < scanproc_n; i++)
      if (scanprocs[i].alive)
        scanproc_retire(&scanprocs[i], "test", 0);
    pthread_join(th_gate, NULL);
    pthread_join(th_plain, NULL);
    bad += check("pool drains while the supervisor is stopped",
                 wait_alive(0, 10));
    bad += check("gate responder queued when the pool empties: no verdict",
                 bg_gate.r.unavailable &&
                     bg_gate.r.verdict != AV_VERDICT_MALICIOUS);
    bad += check("...released at once, not left waiting for a replacement",
                 bg_gate.t1 - t0 < 1.0);
    bad += check("ordinary scan queued with it still waits to its deadline",
                 bg_plain.r.unavailable && bg_plain.t1 - bg_plain.t0 >= 2.5);
    /* One SPAWN request is now waiting at the stopped supervisor. Time the
     * retry check below from here, once the request is known to be sent. */
    for (int t = 0; t < 100; t++) {
      if (ioctl(scanproc_sup_fd, SIOCOUTQ, &q1) != 0)
        q1 = -1;
      if (q1 != 0)
        break;
      usleep(50000);
    }
    t_spawn = now_s();

    avd_scan_timeout_secs = 2;
    t0 = now_s();
    scan(argv[9], &r);
    waited = now_s() - t0;
    bad += check("hardened with an empty pool: no verdict, not an in-process scan",
                 r.unavailable && r.verdict != AV_VERDICT_MALICIOUS);
    /* Lower bound: it must queue for a replacement until its 2 s
     * deadline, not give up the moment the pool is empty. Upper bound:
     * it must not hang. */
    bad += check("...and it waits for a replacement until the deadline",
                 waited >= 1.5);
    bad += check("...and it gives up by the request deadline", waited < 6.0);

    /* A gate responder arriving at the empty pool does not queue. */
    scanproc_tls_no_respawn_wait = true;
    t0 = now_s();
    scan(argv[9], &r);
    waited = now_s() - t0;
    scanproc_tls_no_respawn_wait = false;
    bad += check("gate responder on an empty pool: no verdict without waiting",
                 r.unavailable && r.verdict != AV_VERDICT_MALICIOUS &&
                     waited < 0.5);

    /* The respawn thread's spawn request times out after 10 s and is
     * retried 1 s later. That retry must wait for the reply still owed
     * rather than queue a second SPAWN, which the supervisor would fork
     * on waking regardless of the rate limit. */
    while (now_s() - t_spawn < 13.0)
      usleep(100000);
    if (ioctl(scanproc_sup_fd, SIOCOUTQ, &q2) != 0)
      q2 = -1;
    if (check("stalled supervisor: one SPAWN request outstanding, not more",
              q1 > 0 && q2 == q1)) {
      bad++;
      fprintf(stderr, "  (supervisor socket send queue: %d, then %d)\n", q1,
              q2);
    }
    /* The supervisor stays stopped: woken, it would answer that request
     * and refill the pool before the loss case below. */

    /* With nothing able to build a worker again, a hardened daemon must
     * not sit there answering "no verdict" forever: it stops itself with
     * SIGTERM (main()'s handler turns that into exit 1, and systemd
     * restarts it). Catch the signal here instead of dying of it. */
    signal(SIGTERM, on_term);
    scanproc_exit_on_sup_lost = true;
    avd_scan_timeout_secs = 8;
    bg.t0 = now_s();
    if (pthread_create(&th, NULL, bg_scan_main, &bg) != 0)
      return 1;
    bad += check("a scan queues on the empty pool while the supervisor lives",
                 wait_queued(0, 1, 4));
    kill(scanproc_sup_pid, SIGKILL);
    pthread_join(th, NULL);
    bad += check("supervisor lost: a queued scan reports no verdict",
                 bg.r.unavailable && bg.r.verdict != AV_VERDICT_MALICIOUS);
    bad += check("...and is released at once, not at its 8 s deadline",
                 bg.t1 - bg.t0 < 4.0);
    {
      int n = 0;

      while (!got_term && n++ < 50)
        usleep(100000);
      bad += check("hardened: supervisor loss stops avd for a restart",
                   scanproc_sup_lost == 1 && got_term == 1);
    }
    t0 = now_s();
    scan(argv[9], &r);
    waited = now_s() - t0;
    bad += check("supervisor lost: a new scan reports no verdict without queueing",
                 r.unavailable && r.verdict != AV_VERDICT_MALICIOUS &&
                     waited < 0.5);
  }
  scanproc_shutdown();
  return bad != 0;
}
EOF

# A FUSE file system private to the user that mounted it (no allow_other), as
# an AppImage started by root has. Serves /bad, /ok and /moving, whose mtime
# changes with every read. Runs the given command, then unmounts.
cat > "$BUILD_DIR/fusefs.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fuse.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *const names[] = {"bad", "ok", "moving"};
static int src[3];
static uint64_t moved;

static void attr_of(uint64_t ino, struct fuse_attr *a) {
  struct stat st;

  memset(a, 0, sizeof(*a));
  a->ino = ino;
  a->nlink = 1;
  a->blksize = 4096;
  if (ino == FUSE_ROOT_ID) {
    a->mode = S_IFDIR | 0755;
    return;
  }
  if (fstat(src[ino - 2], &st) != 0)
    exit(3);
  a->mode = S_IFREG | 0755;
  a->size = (uint64_t)st.st_size;
  a->mtime = a->ctime = 1000 + (ino == 4 ? moved : 0);
}

static void reply(int fd, uint64_t unique, int err, const void *d, size_t n) {
  struct fuse_out_header h = {.len = (uint32_t)(sizeof(h) + n),
                              .error = -err,
                              .unique = unique};
  struct iovec v[2] = {{&h, sizeof(h)}, {(void *)d, n}};

  if (writev(fd, v, n ? 2 : 1) < 0 && errno != ENOENT)
    perror("fusefs: reply");
}

static void serve(int fd) {
  static char buf[1 << 20], data[1 << 20];
  ssize_t n;

  for (;;) {
    struct fuse_in_header *h = (void *)buf;
    void *arg = buf + sizeof(*h);

    n = read(fd, buf, sizeof(buf));
    if (n < 0 && (errno == EINTR || errno == ENOENT || errno == EAGAIN))
      continue;
    if (n < (ssize_t)sizeof(*h))
      _exit(0); /* unmounted */
    switch (h->opcode) {
    case FUSE_INIT: {
      struct fuse_init_out o = {.major = FUSE_KERNEL_VERSION,
                                .minor = 31,
                                .max_readahead = 65536,
                                .max_background = 8,
                                .congestion_threshold = 6,
                                .max_write = 65536,
                                .time_gran = 1};
      reply(fd, h->unique, 0, &o, sizeof(o));
      break;
    }
    case FUSE_LOOKUP: {
      struct fuse_entry_out o = {0};

      for (int i = 0; i < 3; i++)
        if (!strcmp(arg, names[i]))
          o.nodeid = (uint64_t)i + 2;
      if (o.nodeid)
        attr_of(o.nodeid, &o.attr);
      reply(fd, h->unique, o.nodeid ? 0 : ENOENT, &o,
            o.nodeid ? sizeof(o) : 0);
      break;
    }
    case FUSE_GETATTR: {
      struct fuse_attr_out o = {0};

      attr_of(h->nodeid, &o.attr);
      reply(fd, h->unique, 0, &o, sizeof(o));
      break;
    }
    case FUSE_OPEN: {
      struct fuse_open_out o = {0};

      reply(fd, h->unique, 0, &o, sizeof(o));
      break;
    }
    case FUSE_READ: {
      struct fuse_read_in *r = arg;
      ssize_t got = pread(src[h->nodeid - 2], data,
                          r->size < sizeof(data) ? r->size : sizeof(data),
                          (off_t)r->offset);

      moved++;
      reply(fd, h->unique, got < 0 ? EIO : 0, data, got < 0 ? 0 : (size_t)got);
      break;
    }
    case FUSE_RELEASE:
    case FUSE_FLUSH:
      reply(fd, h->unique, 0, NULL, 0);
      break;
    case FUSE_FORGET:
    case FUSE_BATCH_FORGET:
    case FUSE_INTERRUPT:
      break; /* no reply */
    default:
      reply(fd, h->unique, ENOSYS, NULL, 0);
    }
  }
}

/* fusefs <mount point> <bad> <ok> <command...> */
int main(int argc, char **argv) {
  char opts[96];
  int fd = open("/dev/fuse", O_RDWR | O_CLOEXEC), status = 0;
  pid_t server, cmd;

  if (argc < 5 || fd < 0)
    return 77;
  src[0] = open(argv[2], O_RDONLY | O_CLOEXEC);
  src[1] = open(argv[3], O_RDONLY | O_CLOEXEC);
  src[2] = open(argv[3], O_RDONLY | O_CLOEXEC);
  if (src[0] < 0 || src[1] < 0 || src[2] < 0)
    return 2;
  snprintf(opts, sizeof(opts), "fd=%d,rootmode=40000,user_id=%u,group_id=%u",
           fd, (unsigned)getuid(), (unsigned)getgid());
  if (mount("fusefs", argv[1], "fuse", MS_NOSUID | MS_NODEV, opts) != 0) {
    perror("fusefs: mount");
    return 77;
  }
  server = fork();
  if (server == 0)
    serve(fd);
  cmd = fork();
  if (cmd == 0) {
    execv(argv[4], argv + 4);
    _exit(127);
  }
  if (server < 0 || cmd < 0)
    status = 2 << 8;
  else
    waitpid(cmd, &status, 0);
  umount2(argv[1], MNT_DETACH);
  if (server > 0) {
    kill(server, SIGKILL);
    waitpid(server, NULL, 0);
  }
  return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
EOF

echo "== hardened workers inside avd =="
: > "$BUILD_DIR/corpus_empty"
printf 'hello world\n' > "$BUILD_DIR/text.txt"
head -c 3000000 /dev/urandom > "$BUILD_DIR/rand.bin"
: > "$BUILD_DIR/empty.bin"
head -c 40000000 /dev/urandom > "$BUILD_DIR/big.bin"
ELF_SRC="$(command -v ls)"
cp "$ELF_SRC" "$BUILD_DIR/clean_elf.bin"
cp "$ELF_SRC" "$BUILD_DIR/nosec_elf.bin"
# Zero e_shoff, e_shnum and e_shstrndx: the section-header table "disappears".
python3 - "$BUILD_DIR/nosec_elf.bin" <<'EOF'
import sys
p = sys.argv[1]
d = bytearray(open(p, "rb").read())
d[0x28:0x30] = b"\0" * 8
d[0x3c:0x40] = b"\0" * 4
open(p, "wb").write(d)
EOF

WORKERS_BUILT=1
# shellcheck disable=SC2046 # pkg-config output is meant to word-split
if ! cc -Wall -Wextra -O1 -I"$AVD_DIR" $("$PKG_CONFIG" --cflags libnl-genl-3.0 yara) \
        "$BUILD_DIR/workers.c" "$AVD_DIR/sha256.c" "$AVD_DIR/tlsh_core.c" \
        "$AVD_DIR/tlsh_shim.c" -o "$BUILD_DIR/workers" \
        $("$PKG_CONFIG" --libs libnl-genl-3.0 yara) -lfuzzy -lpthread -lm \
        2>"$BUILD_DIR/cc2.log"; then
    # dependencies were probed up front, so this is a real build failure
    grep -E "error" "$BUILD_DIR/cc2.log" | head -5
    fail "could not build the worker harness"
    WORKERS_BUILT=0
fi
if ! cc -Wall -Wextra -O1 "$BUILD_DIR/fusefs.c" -o "$BUILD_DIR/fusefs" \
        2>"$BUILD_DIR/cc3.log"; then
    grep -E "error" "$BUILD_DIR/cc3.log" | head -5
    fail "could not build the FUSE test file system"
    WORKERS_BUILT=0
fi

if [ "$WORKERS_BUILT" -eq 1 ]; then
    # These two mostly wait (about a minute), so run them beside the rest.
    STALL_PIDS=()
    for mode in stall gatestall; do
        "$BUILD_DIR/workers" "$REPO_ROOT/rules" "$BUILD_DIR/corpus_empty" \
            "$BUILD_DIR/corpus_empty" "$BUILD_DIR/text.txt" "$BUILD_DIR/rand.bin" \
            "$BUILD_DIR/empty.bin" "$BUILD_DIR/clean_elf.bin" "$BUILD_DIR/big.bin" \
            "$BUILD_DIR/nosec_elf.bin" "$mode" \
            >"$BUILD_DIR/$mode.out" 2>"$BUILD_DIR/$mode.err" &
        STALL_PIDS+=("$!")
    done
    "$BUILD_DIR/workers" "$REPO_ROOT/rules" "$BUILD_DIR/corpus_empty" \
        "$BUILD_DIR/corpus_empty" "$BUILD_DIR/text.txt" "$BUILD_DIR/rand.bin" \
        "$BUILD_DIR/empty.bin" "$BUILD_DIR/clean_elf.bin" "$BUILD_DIR/big.bin" \
        "$BUILD_DIR/nosec_elf.bin" >"$BUILD_DIR/workers.out" 2>"$BUILD_DIR/workers.err"
    WORKERS_RC=$?
    "$BUILD_DIR/workers" "$REPO_ROOT/rules" "$BUILD_DIR/corpus_empty" \
        "$BUILD_DIR/corpus_empty" "$BUILD_DIR/text.txt" "$BUILD_DIR/rand.bin" \
        "$BUILD_DIR/empty.bin" "$BUILD_DIR/clean_elf.bin" "$BUILD_DIR/big.bin" \
        "$BUILD_DIR/nosec_elf.bin" plain >"$BUILD_DIR/plain.out" 2>"$BUILD_DIR/plain.err"
    PLAIN_RC=$?
    "$BUILD_DIR/workers" "$REPO_ROOT/rules" "$BUILD_DIR/corpus_empty" \
        "$BUILD_DIR/corpus_empty" "$BUILD_DIR/text.txt" "$BUILD_DIR/rand.bin" \
        "$BUILD_DIR/empty.bin" "$BUILD_DIR/clean_elf.bin" "$BUILD_DIR/big.bin" \
        "$BUILD_DIR/nosec_elf.bin" gate >"$BUILD_DIR/gate.out" 2>"$BUILD_DIR/gate.err"
    GATE_RC=$?
    # In a mount namespace of its own, so the mount shows up nowhere else.
    mkdir "$BUILD_DIR/fusemnt"
    unshare -m "$BUILD_DIR/fusefs" "$BUILD_DIR/fusemnt" \
        "$BUILD_DIR/nosec_elf.bin" "$BUILD_DIR/clean_elf.bin" \
        "$BUILD_DIR/workers" "$REPO_ROOT/rules" "$BUILD_DIR/corpus_empty" \
        "$BUILD_DIR/corpus_empty" - - - - - - fuse "$BUILD_DIR/fusemnt" \
        >"$BUILD_DIR/fuse.out" 2>"$BUILD_DIR/fuse.err"
    FUSE_RC=$?
    while IFS= read -r line; do
        case "$line" in
            PASS:*) pass "${line#PASS: }" ;;
            FAIL:*) fail "${line#FAIL: }" ;;
        esac
    done <"$BUILD_DIR/workers.out"
    while IFS= read -r line; do
        case "$line" in
            PASS:*) pass "${line#PASS: }" ;;
            FAIL:*) fail "${line#FAIL: }" ;;
        esac
    done <"$BUILD_DIR/plain.out"
    while IFS= read -r line; do
        case "$line" in
            PASS:*) pass "${line#PASS: }" ;;
            FAIL:*) fail "${line#FAIL: }" ;;
        esac
    done <"$BUILD_DIR/gate.out"
    while IFS= read -r line; do
        case "$line" in
            PASS:*) pass "${line#PASS: }" ;;
            FAIL:*) fail "${line#FAIL: }" ;;
        esac
    done <"$BUILD_DIR/fuse.out"
    if [ "$FUSE_RC" -eq 77 ] && [ "${AV_HARDEN_REQUIRED:-0}" != "1" ]; then
        echo "  SKIP: no FUSE here, files on private mounts not checked"
    elif [ "$FUSE_RC" -ne 0 ]; then
        fail "FUSE worker harness exited with status $FUSE_RC"
        tail -8 "$BUILD_DIR/fuse.err"
    fi
    for mode in stall gatestall; do
        STALL_RC=0
        wait "${STALL_PIDS[0]}" || STALL_RC=$?
        STALL_PIDS=("${STALL_PIDS[@]:1}")
        while IFS= read -r line; do
            case "$line" in
                PASS:*) pass "${line#PASS: }" ;;
                FAIL:*) fail "${line#FAIL: }" ;;
            esac
        done <"$BUILD_DIR/$mode.out"
        if [ "$STALL_RC" -ne 0 ]; then
            fail "unresponsive-supervisor harness ($mode) exited with status $STALL_RC"
            tail -8 "$BUILD_DIR/$mode.err"
        fi
    done
    if [ "$GATE_RC" -ne 0 ]; then
        fail "fail-closed gate harness exited with status $GATE_RC"
        tail -8 "$BUILD_DIR/gate.err"
    fi
    if [ "$PLAIN_RC" -ne 0 ]; then
        fail "unhardened worker harness exited with status $PLAIN_RC"
        tail -8 "$BUILD_DIR/plain.err"
    fi
    # a harness that died early prints few or no lines; that must not pass
    if [ "$WORKERS_RC" -ne 0 ]; then
        fail "worker harness exited with status $WORKERS_RC"
        tail -8 "$BUILD_DIR/workers.err"
    fi

fi

# ---------------------------------------------------------------- layer 4
# The daemon's own capabilities (daemon_caps.h): with hardening on, every
# avd thread reduces itself to DC_KEEP. Checked on real threads against the
# real kernel: what avd still does after start-up works, what it must no
# longer be able to do fails, and the reduction is per thread, idempotent
# and cannot be undone.
cat > "$BUILD_DIR/caps.c" <<'EOF'
#define _GNU_SOURCE
#define main avd_real_main
#include "avd.c"
#undef main
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/fanotify.h>
#include <sys/sysmacros.h>

static int bad;
static void check(const char *what, int ok) {
  printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
  if (!ok)
    bad = 1;
}

/* A /proc/thread-self/status field as a hex mask, or -1. */
static long long task_hex(const char *key) {
  char line[256];
  size_t kl = strlen(key);
  long long v = -1;
  FILE *f = fopen("/proc/thread-self/status", "r");

  if (!f)
    return -1;
  while (fgets(line, sizeof(line), f))
    if (!strncmp(line, key, kl) && line[kl] == ':')
      v = strtoll(line + kl + 1, NULL, 16);
  fclose(f);
  return v;
}

static char dir[] = "/tmp/avd_caps.XXXXXX";
static char userdir[128], sticky[128];
static pid_t child;
static int child_pidfd = -1;
static const uid_t NOBODY = 65534;

static void setup(void) {
  char p[PATH_MAX];
  int fd;

  if (!mkdtemp(dir) || chmod(dir, 0755) != 0)
    exit(2);
  /* A directory and a mode-0000 file that belong to someone else. */
  snprintf(userdir, sizeof(userdir), "%s/user", dir);
  if (mkdir(userdir, 0700) != 0)
    exit(2);
  snprintf(p, sizeof(p), "%s/secret", userdir);
  fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0 || write(fd, "x", 1) != 1)
    exit(2);
  close(fd);
  if (chmod(p, 0) != 0 || chown(p, NOBODY, NOBODY) != 0 ||
      chown(userdir, NOBODY, NOBODY) != 0)
    exit(2);
  /* A sticky world-writable directory with another user's file in it. */
  snprintf(sticky, sizeof(sticky), "%s/sticky", dir);
  if (mkdir(sticky, 0) != 0 || chmod(sticky, 01777) != 0)
    exit(2);
  snprintf(p, sizeof(p), "%s/theirs", sticky);
  fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0644);
  if (fd < 0)
    exit(2);
  close(fd);
  if (chown(p, NOBODY, NOBODY) != 0)
    exit(2);
  /* A process of another uid: signalled and /proc/<pid>/exe opened. */
  child = fork();
  if (child == 0) {
    if (setresgid(NOBODY, NOBODY, NOBODY) != 0 ||
        setresuid(NOBODY, NOBODY, NOBODY) != 0)
      _exit(1);
    for (;;)
      pause();
  }
  child_pidfd = (int)syscall(SYS_pidfd_open, child, 0);
  usleep(100000);
}

static void teardown(void) {
  char cmd[PATH_MAX + 16];

  if (child > 0) {
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
  }
  snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
  if (system(cmd) != 0)
    fprintf(stderr, "could not remove %s\n", dir);
}

static int lo_mtu_rewrite(void) {
  struct ifreq ifr;
  int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), rc;

  if (s < 0)
    return -1;
  memset(&ifr, 0, sizeof(ifr));
  snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "lo");
  /* Read, then write the same value back: needs CAP_NET_ADMIN, changes
   * nothing. */
  rc = ioctl(s, SIOCGIFMTU, &ifr);
  if (rc == 0)
    rc = ioctl(s, SIOCSIFMTU, &ifr);
  close(s);
  return rc;
}

static void *reduced_child(void *arg) {
  /* Created by an already-reduced thread: inherits DC_KEEP, and
   * reducing again (no CAP_SETPCAP left) must still succeed. */
  (void)arg;
  avd_thread_reduce_caps("test grandchild");
  return (void *)(intptr_t)(dc_is_reduced(DC_KEEP) ? 1 : 0);
}

static void *reduced_thread(void *arg) {
  char p[PATH_MAX], q[PATH_MAX];
  struct stat st;
  struct dc_sets raise;
  pthread_t t;
  void *ok = NULL;
  int fd;

  (void)arg;
  avd_thread_reduce_caps("test"); /* exactly what every avd thread does */

  check("thread: CapEff, CapPrm and CapBnd are DC_KEEP",
        task_hex("CapEff") == (long long)DC_KEEP &&
            task_hex("CapPrm") == (long long)DC_KEEP &&
            task_hex("CapBnd") == (long long)DC_KEEP);
  check("thread: no inheritable or ambient capabilities",
        task_hex("CapInh") == 0 && task_hex("CapAmb") == 0);
  check("thread: NoNewPrivs is set",
        prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);

  /* --- what avd still does after start-up ---------------------------- */
  snprintf(p, sizeof(p), "%s/secret", userdir);
  fd = open(p, O_RDONLY);
  check("kept CAP_DAC_READ_SEARCH: read another user's mode-0000 file",
        fd >= 0);
  if (fd >= 0) {
    /* quarantine_file(): hard-link the open file into avd's directory */
    snprintf(q, sizeof(q), "%s/quarantined", dir);
    check("kept: linkat(AT_EMPTY_PATH) of that file (quarantine)",
          linkat(fd, "", AT_FDCWD, q, AT_EMPTY_PATH) == 0);
    check("kept CAP_FOWNER: fchmod a file avd does not own",
          fchmod(fd, 0600) == 0);
    /* fchown() strips set-uid on a regular file whatever the caller
     * holds (chown_common() always sets ATTR_KILL_SUID), and set-gid too
     * when group-execute is set. So a restore must fchown() first and
     * fchmod() the original mode back after. Pinned here because it is
     * the reason for that order, not a capability. */
    check("fchown() strips set-uid even with every kept capability",
          fchmod(fd, 06755) == 0 &&
              fchown(fd, NOBODY + 1, NOBODY + 1) == 0 &&
              fstat(fd, &st) == 0 && !(st.st_mode & S_ISUID));
    check("kept CAP_CHOWN: fchown to another owner",
          fstat(fd, &st) == 0 && st.st_uid == NOBODY + 1 &&
              st.st_gid == NOBODY + 1);
    /* ...then the mode: set-gid for a group avd is not in survives
     * fchmod() only with CAP_FSETID (in_group_or_capable()). */
    check("kept CAP_FSETID: fchmod keeps set-uid and a foreign set-gid",
          fchmod(fd, 06755) == 0 && fstat(fd, &st) == 0 &&
              (st.st_mode & 07777) == 06755);
    close(fd);
  }
  snprintf(q, sizeof(q), "%s/restored", userdir);
  check("kept CAP_DAC_OVERRIDE: rename into another user's 0700 directory",
        rename(p, q) == 0);
  check("kept CAP_DAC_OVERRIDE: unlink from it", unlink(q) == 0);
  snprintf(p, sizeof(p), "%s/theirs", sticky);
  check("kept CAP_FOWNER: unlink another user's file from a sticky dir",
        unlink(p) == 0);
  check("kept CAP_KILL: signal another uid's process through its pidfd",
        child_pidfd >= 0 &&
            syscall(SYS_pidfd_send_signal, child_pidfd, 0, NULL, 0U) == 0);
  snprintf(p, sizeof(p), "/proc/%d/exe", (int)child);
  fd = open(p, O_RDONLY);
  check("kept CAP_SYS_PTRACE: open another uid's /proc/<pid>/exe", fd >= 0);
  if (fd >= 0)
    close(fd);
  check("kept CAP_NET_ADMIN: an admin-only netdev ioctl",
        lo_mtu_rewrite() == 0);

  /* --- what it must no longer be able to do --------------------------- */
  fd = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC, O_RDONLY);
  check("dropped CAP_SYS_ADMIN: fanotify_init() is refused",
        fd < 0 && errno == EPERM);
  if (fd >= 0)
    close(fd);
  /* Raw syscalls: glibc's setresuid() would apply to every thread. */
  check("dropped CAP_SETUID: cannot change uid",
        syscall(SYS_setresuid, -1, NOBODY, -1) != 0 && errno == EPERM);
  check("dropped CAP_SETGID: cannot change gid",
        syscall(SYS_setresgid, -1, NOBODY, -1) != 0 && errno == EPERM);
  check("dropped CAP_SYS_MODULE: cannot load a module",
        syscall(SYS_finit_module, -1, "", 0) != 0 && errno == EPERM);
  snprintf(p, sizeof(p), "%s/node", dir);
  check("dropped CAP_MKNOD: cannot create a device node",
        mknod(p, S_IFCHR | 0600, makedev(1, 3)) != 0 && errno == EPERM);
  check("dropped CAP_SETPCAP: the bounding set cannot shrink further",
        prctl(PR_CAPBSET_DROP, CAP_CHOWN, 0, 0, 0) != 0);
  if (dc_get(&raise) == 0) {
    raise.eff |= DC_BIT(CAP_SYS_ADMIN);
    raise.perm |= DC_BIT(CAP_SYS_ADMIN);
    check("cannot capset CAP_SYS_ADMIN back", dc_set(&raise) != 0);
  } else {
    check("capget works", 0);
  }

  check("a thread started from a reduced thread reduces again (idempotent)",
        pthread_create(&t, NULL, reduced_child, NULL) == 0 &&
            pthread_join(t, &ok) == 0 && ok == (void *)1);
  check("dc_preflight() passes once nothing is left to drop",
        dc_preflight(DC_KEEP) == 0);
  return NULL;
}

/* Full bounding set but no effective CAP_SETPCAP: the configuration
 * main() must refuse before it starts any thread. */
static void *no_setpcap_thread(void *arg) {
  struct dc_sets s;

  (void)arg;
  if (dc_get(&s) != 0)
    return NULL;
  s.eff &= ~DC_BIT(CAP_SETPCAP);
  if (dc_set(&s) != 0)
    return NULL;
  return (void *)(intptr_t)(dc_preflight(DC_KEEP) != 0 && errno == EPERM);
}

int main(void) {
  pthread_t t;
  void *ok = NULL;

  setup();
  avd_caps_reduce = true;
  check("dc_preflight() passes for full root",
        dc_preflight(DC_KEEP) == 0);
  check("dc_preflight() refuses a full bounding set without CAP_SETPCAP",
        pthread_create(&t, NULL, no_setpcap_thread, NULL) == 0 &&
            pthread_join(t, &ok) == 0 && ok == (void *)1);
  if (pthread_create(&t, NULL, reduced_thread, NULL) != 0 ||
      pthread_join(t, NULL) != 0)
    check("reduced thread ran", 0);
  /* Per thread: the thread that reduced itself took nothing from this
   * one - which is why avd reduces in every thread. */
  check("per thread: the creating thread still has CAP_SYS_ADMIN",
        task_hex("CapEff") >= 0 &&
            (task_hex("CapEff") & DC_BIT(CAP_SYS_ADMIN)));
  teardown();
  return bad;
}
EOF

echo "== the daemon's own capabilities (hardened mode) =="
CAPS_BUILT=1
# shellcheck disable=SC2046 # pkg-config output is meant to word-split
if ! cc -Wall -Wextra -O1 -I"$AVD_DIR" $("$PKG_CONFIG" --cflags libnl-genl-3.0 yara) \
        "$BUILD_DIR/caps.c" "$AVD_DIR/sha256.c" "$AVD_DIR/tlsh_core.c" \
        "$AVD_DIR/tlsh_shim.c" -o "$BUILD_DIR/caps" \
        $("$PKG_CONFIG" --libs libnl-genl-3.0 yara) -lfuzzy -lpthread -lm \
        2>"$BUILD_DIR/cc3.log"; then
    grep -E "error" "$BUILD_DIR/cc3.log" | head -5
    fail "could not build the daemon capability harness"
    CAPS_BUILT=0
fi
if [ "$CAPS_BUILT" -eq 1 ]; then
    "$BUILD_DIR/caps" >"$BUILD_DIR/caps.out" 2>"$BUILD_DIR/caps.err"
    CAPS_RC=$?
    while IFS= read -r line; do
        case "$line" in
            PASS:*) pass "${line#PASS: }" ;;
            FAIL:*) fail "${line#FAIL: }" ;;
        esac
    done <"$BUILD_DIR/caps.out"
    if [ "$CAPS_RC" -ne 0 ] && ! grep -q '^FAIL' "$BUILD_DIR/caps.out"; then
        fail "daemon capability harness exited with status $CAPS_RC"
        tail -8 "$BUILD_DIR/caps.err"
    fi
    [ -s "$BUILD_DIR/caps.out" ] || fail "daemon capability harness printed no results"
fi

# Every thread avd starts must reduce itself first: a thread function that
# skipped it would keep its creator's capabilities - full root, for the
# ones started before the main thread reduces. Checked over every
# pthread_create() target in avd.c, so a new kind of thread cannot be
# added without it.
mapfile -t THREAD_FNS < <(grep -oE 'pthread_create\([^,]+, *[^,]+, *[a-z_]+' "$AVD_DIR/avd.c" \
    | sed -E 's/.*, *//' | sort -u)
if [ "${#THREAD_FNS[@]}" -lt 5 ]; then
    fail "found only ${#THREAD_FNS[@]} pthread_create() targets in avd.c - expected at least 5"
fi
for fn in "${THREAD_FNS[@]}"; do
    # the function's first 25 lines: its declarations, then the call
    if awk -v fn="$fn" 'index($0, "static void *" fn "(") == 1 {n = 25} n-- > 0' "$AVD_DIR/avd.c" \
        | grep -q 'avd_thread_reduce_caps('; then
        pass "thread function $fn() reduces its capabilities first"
    else
        fail "thread function $fn() does not call avd_thread_reduce_caps() at its start"
    fi
done
# ...and the main thread does, after fanexec_init() (its last privileged
# step: fanotify_init() and the marks need CAP_SYS_ADMIN).
MAIN_ORDER="$(awk '/^int main\(/{m=1} m' "$AVD_DIR/avd.c" \
    | grep -nE 'if \(fanexec_init\(\) != 0\)|dc_apply\(DC_KEEP\)' | cut -d: -f1 | tr '\n' ' ')"
read -r FAN_LINE DROP_LINE _ <<<"$MAIN_ORDER"
if [ -n "${FAN_LINE:-}" ] && [ -n "${DROP_LINE:-}" ] && [ "$FAN_LINE" -lt "$DROP_LINE" ]; then
    pass "main() reduces its own capabilities after fanexec_init()"
else
    fail "main() does not call dc_apply(DC_KEEP) after fanexec_init()"
fi

# ---------------------------------------------------------------- layer 5
# The daemon's own system call filter (daemon_filter.h), in a script of its
# own because most of it needs neither root nor avd's libraries.
"$REPO_ROOT/tests/test_daemon_filter.sh" || fail "test_daemon_filter.sh failed"

# Not about hardening, but this is the script CI runs with avd's libraries
# installed: a broken rule file must cost avd only that file.
"$REPO_ROOT/tests/test_rule_errors.sh" || fail "test_rule_errors.sh failed"

# ---------------------------------------------------------------- layer 6
# The process that parses the rules and corpora (rules_load_isolated()).
"$REPO_ROOT/tests/test_rule_loader.sh" || fail "test_rule_loader.sh failed"

# ---------------------------------------------------------------- layer 7
# packaging/avd.service: its capabilities and system calls fit the above.
"$REPO_ROOT/tests/test_avd_unit.sh" || fail "test_avd_unit.sh failed"

echo
if [ "$FAIL" -eq 0 ]; then
    echo "scanproc hardening: all checks passed"
    exit 0
fi
echo "scanproc hardening: FAILED"
exit 1
