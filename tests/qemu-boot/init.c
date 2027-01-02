/* Minimal PID 1 for the QEMU-boot runtime CI job (see
 * .github/workflows/qemu-boot-test.yml) - actually boots a kernel,
 * insmod's av.ko, and confirms EICAR detection fires for real, unlike
 * build-matrix.yml's compile-only testing. No busybox, no shell -
 * just enough libc + a couple of direct syscalls to mount what's
 * needed, load the module, exec a clean file and an EICAR file, check
 * the results against dmesg, print one final PASS/FAIL line to the
 * serial console, and power off. Statically linked.
 *
 * See also cold_launcher.c (same directory) - a dedicated companion
 * binary this one execs partway through, which drives an exec from a
 * pathname page it guarantees is cold. That used to be a reproducer
 * for a real gap in av.ko's kprobe hook (atomic-context
 * strncpy_from_user() cannot fault in a non-resident page); since the
 * exec hook moved onto the kernel's own exec path (issues #2/#94) the
 * pathname is never read from userspace at all, so it is now a
 * regression guard that requires a detection - see its own header
 * comment, and av/main.c's handler_pre_bprm_check().
 *
 * All output goes through outmsg() (vsnprintf into a buffer + a raw
 * write(2) to fd 1) rather than stdio - printf()+fflush() was tried
 * first and its output never reached the serial console (kernel
 * printk output appeared fine; only userspace stdio output was
 * lost), for reasons not fully root-caused. write() sidesteps
 * whatever that was rather than chasing it further.
 *
 * Runs in one of these modes:
 *   - argv[1] == "--clean-marker": immediately exit(42). This is what
 *     gets exec'd as the "definitely not malicious" test case - no
 *     separate coreutils/busybox binary needed, we just re-exec
 *     ourselves.
 *   - argv[1] == "--self-unlink" / "--self-unlink-early" /
 *     "--self-unlink-thread" / "--self-rename" / "--self-move-unlink" /
 *     "--self-badexec-unlink": the child half of the self-delete cases, run from a copy of this
 *     binary - delete or replace a name, then linger (exit 43 if still
 *     alive). See the comments on each in main().
 *   - argv[1] == "--linger": write one byte to fd 3, then sleep and
 *     exit(43). The #128 daemon-identity case execs a copy of this
 *     binary in this mode so a live, already-exec'd process exists
 *     while its pathname is swapped out from under avd.
 *   - no args (PID 1): the actual init/test-runner logic below.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/reboot.h>
#include <mqueue.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
/* After <sys/mount.h>: it defines the MS_* flags as macros, which breaks
 * the enum in older glibc versions of that header. */
#include <linux/io_uring.h>
#include <linux/openat2.h>

#define EICAR                                                                \
  "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

/* The cold-pathname case near the end of main() and the exec-time
 * TOCTOU batch after it target what were issue #2's two halves. Both
 * are now closed, so both assert unconditionally.
 *
 * What changed (issue #94): av.ko's exec hook no longer probes
 * __arm64_sys_execve[at] and copies the pathname argument out of
 * userspace. It probes a function on the kernel's own exec path
 * instead - bprm_execve(), or security_bprm_check() on a kernel where
 * that one is probeable; av.ko logs which at insmod - reached once the
 * target is already open, and pins bprm->file, the exact struct file
 * the kernel is about to execute. That removes both halves at once:
 *
 *   - Cold pages: nothing on the exec path reads userspace memory any
 *     more, so a non-resident pathname page cannot make the hook
 *     fail-open. cold_launcher.c still guarantees a cold page
 *     (file-backed mmap, MADV_DONTNEED'd right before execve - see
 *     its header comment); the exec it drives must be detected and
 *     killed anyway. If it is not, exec-time detection regressed.
 *
 *   - Exec-time TOCTOU (issue #45): the hash comes from the pinned
 *     bprm->file, not from a separate later open of the pathname, so
 *     renaming a decoy over the path after exec cannot change what
 *     gets hashed. Every swap attempt must be detected+killed on the
 *     EICAR that actually executed, and no attempt may produce a
 *     verdict line carrying the decoy's digest.
 *
 * Neither case asserts anything about exec-time BLOCKING: av.ko is
 * still kill-after-exec, because a kprobe pre-handler cannot change
 * the probed function's return value. Prevention is avd's fanotify
 * FAN_OPEN_EXEC_PERM gate, which the #48 case at the end of main()
 * covers separately.
 *
 * Both assertions were deliberately toggles
 * (AV_EXPECT_COLD_EXEC_DETECTED / AV_EXPECT_TOCTOU_CLOSED) while the
 * bypasses were open, so this harness asserted what it could actually
 * observe rather than a fix that had not landed. They are removed
 * rather than set to 1: there is no configuration in which a bypass
 * is the expected outcome again, and a toggle with only one valid
 * value is just a place for a real failure to get silenced.
 *
 * Two pieces of the old rationale are kept because they still carry
 * the swap case:
 *
 *   - Why the swap arm is ordered. An earlier version fired the
 *     rename from the parent "concurrent with" the child's execve()
 *     and counted any decoy-hash line as a win. That was unsound (see
 *     #45): with no ordering, on the single-vCPU TCG leg the parent's
 *     rename usually completed BEFORE the child was scheduled to
 *     exec, so the exec itself resolved the decoy - not a TOCTOU at
 *     all, yet byte-identical in the log, which also made a
 *     "closed" assertion unsatisfiable. The sync pipe below pins the
 *     rename strictly after exec entry, and the reported errno
 *     (ENOEXEC - EICAR is not an ELF) is ground truth that the exec
 *     resolved EICAR. That ordering is what makes "every swap is
 *     killed on the EICAR" a clean per-attempt assertion rather than
 *     a probability.
 *
 *   - The no-swap control, which is the vacuity guard (#34/#45):
 *     without it a broken fixture that never stages EICAR would read
 *     identically to a working scanner.
 *
 * One post-fix consequence worth knowing when reading the matches
 * below: the swap's rename() unlinks the dentry of the inode the
 * kprobe pinned, so d_path() of that still-open file renders as
 * "<target> (deleted)". The kill line for a swap therefore carries
 * either spelling depending on whether the rename beat av_work_fn()'s
 * d_path() call, and both are accepted. (With the delay knob now
 * parking the work item before d_path(), the suffixed form is the one
 * expected; the plain one stays accepted rather than asserting timing
 * this case is not about.) */
#define TOCTOU_SWAP_ATTEMPTS 64

/* sha256 of the exact decoy bytes written below ("toctou decoy - nothing
 * to see here\n"). A fail-open line carrying THIS digest on the exec
 * target's path is unambiguous proof the scanner hashed the decoy and not
 * the EICAR that executed: EICAR would have produced an
 * action=kill/type=signature line instead, and the decoy matches no
 * signature so it can only reach the clean/fail-open branch. Post-#94 no
 * attempt may produce it, which is exactly what the batch asserts; the
 * digest is kept (rather than the assertion reduced to "a kill happened")
 * so a regression is reported as "the scanner hashed the decoy" instead of
 * a bare missing kill. Recompute with
 * `printf 'toctou decoy - nothing to see here\n' | sha256sum` if the
 * decoy bytes ever change. */
#define TOCTOU_DECOY_SHA256                                                   \
  "fd0e0467cee410d82469da45e023e1f6ca372ff1968a5fccc621bd2b6482e4fb"
#define TOCTOU_DECOY_BYTES "toctou decoy - nothing to see here\n"

/* av.ko's test-only knob (av_toctou_test_delay_ms) that parks the
 * deferred work item for this many ms before it d_path()s and hashes, so
 * the swap below is guaranteed to land while the scan is still in flight
 * rather than winning or losing by luck. Pre-#94 this widened the
 * kprobe->open window the bypass lived in; now that the hash reads the
 * pinned bprm->file there is no such window, and the knob's job is the
 * mirror image - make the mid-flight rename certain, so "the digest still
 * came from the executed image" is actually being tested on every
 * attempt. Any value comfortably larger than the parent's
 * post-handshake rename latency (sub-ms even under TCG) works; 150ms
 * leaves a wide margin. The child must outlive the delayed hash so its
 * verdict LINE is emitted against a still-live pid (no reuse), so its
 * linger is the delay plus a generous hash/scheduling margin. */
#define TOCTOU_WQ_DELAY_MS 150
#define TOCTOU_LINGER_US ((TOCTOU_WQ_DELAY_MS + 400) * 1000)
#define TOCTOU_DELAY_PARAM "/sys/module/av/parameters/av_toctou_test_delay_ms"

static void outmsg(const char *fmt, ...) {
  static char buf[65536];
  va_list ap;
  int n;

  va_start(ap, fmt);
  n = vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  if (n < 0)
    return;
  if ((size_t)n >= sizeof(buf))
    n = sizeof(buf) - 1;

  /* A short write here used to be silently discarded, which on a tty
   * under load loses the tail of a message (and the dmesg dumps below
   * are the largest writes this program makes). Loop until the whole
   * buffer is handed to the kernel; drain_console() is what then gets
   * it out of the UART. */
  {
    size_t remaining = (size_t)n;
    const char *p = buf;

    while (remaining > 0) {
      ssize_t w = write(1, p, remaining);
      if (w < 0) {
        if (errno == EINTR)
          continue;
        return; /* nothing useful left to do - this IS the error path */
      }
      if (w == 0)
        return;
      p += w;
      remaining -= (size_t)w;
    }
  }
}

/* write(2) returning means the bytes reached the tty's output queue,
 * NOT that the UART has shifted them out. reboot(RB_POWER_OFF)
 * discards whatever is still sitting in the pl011 TX FIFO, so a
 * message written immediately before poweroff can be lost outright -
 * which is exactly how a fully-passing run lost its "QEMU_TEST: PASS"
 * line on the 6.12.107 leg of PR #44 while the identical commit passed
 * on the push run of the same workflow two minutes earlier - every
 * assertion had already printed, the verdict was the only thing
 * missing. Kernel printks survive this because the console write path
 * polls the UART directly instead of queueing, which is why
 * "reboot: Power down" still made it into that log and PASS did not.
 *
 * sync() does not help: it flushes filesystems, not ttys. tcdrain()
 * is the call that blocks until the output has actually been
 * transmitted. The nanosleep() after it is a cheap backstop for the
 * case where fd 1 is not a tty at all (tcdrain -> ENOTTY), so a
 * future harness that redirects output somewhere else does not
 * silently regress to losing its verdict. */
static void drain_console(void) {
  while (tcdrain(1) != 0) {
    if (errno == EINTR)
      continue;
    break;
  }
  {
    struct timespec ts = {.tv_sec = 0, .tv_nsec = 100 * 1000 * 1000L};
    nanosleep(&ts, NULL);
  }
}

/* Single exit path for every verdict in this file - drain first, then
 * sync, then power off. Nothing here should call reboot() directly. */
static void poweroff_now(void) {
  drain_console();
  sync();
  reboot(RB_POWER_OFF);
}

static void die(const char *msg) __attribute__((noreturn));
static void die(const char *msg) {
  outmsg("QEMU_TEST: FAIL: %s: %s\n", msg, strerror(errno));
  poweroff_now();
  _exit(1);
}

static void pass_and_poweroff(void) {
  outmsg("QEMU_TEST: PASS\n");
  poweroff_now();
  _exit(0);
}

static void write_file(const char *path, const char *content) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0700);
  if (fd < 0)
    die("open for write");
  if (write(fd, content, strlen(content)) < 0)
    die("write");
  close(fd);
}

/* Byte-for-byte copy, mode 0755 - the #128 and self-delete cases exec
 * a copy of /init from /tmp so the original on the rootfs is never
 * scanned, quarantined, or unlinked. */
static void copy_file(const char *src, const char *dst) {
  char buf[65536];
  int in = open(src, O_RDONLY);
  int out;
  ssize_t n;

  if (in < 0)
    die("open copy source");
  out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0755);
  if (out < 0)
    die("open copy destination");
  while ((n = read(in, buf, sizeof(buf))) > 0) {
    if (write(out, buf, (size_t)n) != n)
      die("write copy");
  }
  if (n < 0)
    die("read copy source");
  close(in);
  close(out);
}

/* True when `path` exists and holds exactly `text`. */
static int file_holds(const char *path, const char *text) {
  char buf[256];
  ssize_t n;
  int fd = open(path, O_RDONLY);

  if (fd < 0)
    return 0;
  n = read(fd, buf, sizeof(buf) - 1);
  close(fd);
  if (n < 0)
    return 0;
  buf[n] = '\0';
  return strcmp(buf, text) == 0;
}

/* Set an integer sysfs/module-param attribute. Unlike write_file() this
 * does NOT pass O_CREAT/O_TRUNC: the target is an existing kernel
 * attribute, and a failure to open it is a real error worth reporting
 * distinctly - most likely av.ko was built without the test-only knob
 * (rebuild the module), or sysfs was not mounted. */
static void write_param_int(const char *path, int val) {
  char buf[16];
  int fd = open(path, O_WRONLY);
  int n;
  if (fd < 0)
    die("open module param (rebuild av.ko with the toctou test knob?)");
  n = snprintf(buf, sizeof(buf), "%d", val);
  if (n < 0 || (size_t)n >= sizeof(buf)) {
    close(fd);
    die("format module param value");
  }
  if (write(fd, buf, (size_t)n) != n) {
    close(fd);
    die("write module param");
  }
  close(fd);
}

/* Writes `text` to an existing /proc or /sys file (no O_CREAT/O_TRUNC,
 * which such files do not take). */
static void write_proc_str(const char *path, const char *text) {
  int fd = open(path, O_WRONLY);
  size_t n = strlen(text);

  if (fd < 0)
    die("open proc file");
  if (write(fd, text, n) != (ssize_t)n) {
    close(fd);
    die("write proc file");
  }
  close(fd);
}

/* Writes `n` copies of byte `c` to `path` (0700, like write_file()).
 * Used for the #51 slow-scan fixture below: an 8KB file of identical
 * bytes is content only a calibration rule cares about, and a fixed
 * byte keeps the staging time independent of guest entropy. */
static void write_repeated(const char *path, char c, size_t n) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0700);
  char chunk[4096];
  size_t done = 0;

  if (fd < 0)
    die("open for repeated write");
  memset(chunk, c, sizeof(chunk));
  while (done < n) {
    size_t want = n - done > sizeof(chunk) ? sizeof(chunk) : n - done;
    ssize_t w = write(fd, chunk, want);

    if (w < 0)
      die("repeated write");
    done += (size_t)w;
  }
  close(fd);
}

/* Runs `path` and reports how it terminated via *killed_by_sigkill /
 * *exited_cleanly. Blocks until it exits. `arg1`, if non-NULL, is
 * passed as argv[1] (used to re-exec /init itself with
 * --clean-marker). */
static void run_and_wait(const char *path, const char *arg1,
                         int *killed_by_sigkill, int *exited_cleanly,
                         int *exit_code) {
  pid_t pid = fork();
  int status;

  if (pid < 0)
    die("fork");

  if (pid == 0) {
    char *const argv[] = {(char *)path, (char *)arg1, NULL};

    /* Touch `path`'s first byte before exec, forcing its page
     * resident via a normal (sleepable) userspace fault. This is now
     * only belt-and-braces: av.ko's exec hook probes the kernel's own
     * exec path and never reads this pointer, so page residency
     * cannot affect detection either way (issue #94).
     *
     * It is kept because of what it used to be load-bearing for, and
     * what that cost to find. While the hook probed
     * __arm64_sys_execve[at] it copied this very pathname out of
     * userspace with strncpy_from_user(), in atomic/kprobe context,
     * where it cannot sleep to fault in a not-yet-resident page: it
     * failed fast with -EFAULT and the hook silently skipped the exec
     * (returned 0 without hashing/killing). The kernel's OWN later,
     * in-process getname_flags() call on the exact same pointer runs
     * sleepable and faults the page in fine, which is why execve()
     * proceeded normally afterward and the skip left no trace. A real
     * shell essentially never hit it - by the time a shell calls
     * execve() its memory has had far too much prior activity for
     * anything to still be cold; it took a minimal, just-booted
     * static init exec'ing its own literal string within milliseconds
     * of process start to observe at all, and kprobe-side debug
     * tracing to confirm that removing this touch reproduced the
     * EFAULT and re-adding it fixed it, consistently, across kernel
     * config (tinyconfig/defconfig), KVM vs TCG, and SMAP/SMEP.
     *
     * Removing it would make this check and cold_launcher.c's exec
     * test the same thing, and would quietly discard the only
     * difference between them if the exec hook ever moves back to a
     * syscall probe. cold_launcher.c deliberately does NOT touch its
     * pathname (see main()'s cold-pathname regression block and that
     * file's header comment), so the two still bracket the question
     * from both sides. */
    {
      volatile char touch = path[0];
      (void)touch;
    }

    execv(path, argv);
    /* Only reached if execv itself failed (e.g. ENOEXEC for a
     * non-ELF/non-script file like eicar.com). The kill for a
     * malicious file is workqueue-deferred (async), so it can in
     * principle race against this process's own synchronous
     * failure-and-exit path. 1 second, not a token 100ms: matches
     * tests/test_detection.sh's own `sleep 1` for the identical
     * async-kill-vs-local-exit race on real hardware - no reason this
     * environment's workqueue would be reliably faster. */
    usleep(1000000);
    _exit(127);
  }

  if (waitpid(pid, &status, 0) < 0)
    die("waitpid");

  *killed_by_sigkill = WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
  *exited_cleanly = WIFEXITED(status);
  *exit_code = *exited_cleanly ? WEXITSTATUS(status) : -1;
}

/* Reads the full kernel log ring buffer via the same syslog(2)
 * mechanism `dmesg` uses - no /dev/kmsg or dmesg binary needed. */
static char *read_kernel_log(void) {
  static char buf[65536];
  int n;

  /* av.ko logs a kill right after sending the signal, so the target can be
   * reaped a moment before its line is there. */
  usleep(50 * 1000);
  n = syscall(SYS_syslog, /* SYSLOG_ACTION_READ_ALL */ 3, buf,
              sizeof(buf) - 1);
  if (n < 0)
    die("syslog(SYSLOG_ACTION_READ_ALL)");
  buf[n] = '\0';
  return buf;
}

/* ---- #48: helpers for the fanotify exec gate integration case ---- */

/* Both gate cases below are deliberately NON-ELF files, and that is
 * the whole trick that makes this attributable to avd.
 *
 * execve() on a non-ELF file can never succeed, so the question is
 * never "did it run" - it is only WHICH error it failed with:
 *
 *   ENOEXEC - the exec was allowed through and the kernel's binfmt
 *             layer then rejected the file as not an executable
 *             format. This is the ungated outcome.
 *   EPERM   - FAN_OPEN_EXEC_PERM was answered FAN_DENY. open_exec()
 *             refuses before binfmt is ever consulted.
 *
 * The clean file and the malicious file are the same shape, on the
 * same mount, exec'd by the same call. The only variable between them
 * is the bytes avd scanned, so a difference in errno can only have
 * come from avd's verdict. That is a tighter control than asserting a
 * kill, which av.ko's own netlink path could also produce.
 *
 * `*killed` is reported separately rather than folded into the errno,
 * because av.ko's kprobe path sees these execs too and its kill is
 * workqueue-deferred: a SIGKILL landing here means the netlink path
 * got there first, which is a different (and still interesting)
 * outcome from the gate's synchronous refusal - not something to
 * quietly average together. */
static void exec_expect_failure(const char *path, int *exec_errno,
                                int *killed) {
  pid_t pid = fork();
  int status;

  if (pid < 0)
    die("fork");

  if (pid == 0) {
    char *const argv[] = {(char *)path, NULL};

    /* Same cold-pathname touch run_and_wait() explains at length -
     * this case is about avd's gate, not about reproducing av.ko's
     * kprobe EFAULT gap, so the pathname page is faulted in first to
     * keep that variable out of the result. */
    {
      volatile char touch = path[0];
      (void)touch;
    }

    execv(path, argv);

    /* Deliberately NO usleep() before _exit(), unlike run_and_wait():
     * there the sleep gives the deferred kill time to land, because a
     * kill is what that check wants to observe. Here the errno IS the
     * observation, so this exits immediately to carry it back before
     * av.ko's workqueue can turn the result into a SIGKILL and
     * destroy it. */
    _exit(errno);
  }

  if (waitpid(pid, &status, 0) < 0)
    die("waitpid");

  *killed = WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
  *exec_errno = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* waitpid() with a deadline, so a daemon that does not shut down is a
 * reported failure rather than a hung job that reads as infrastructure
 * flake. Returns 1 if it exited on its own, 0 if it had to be
 * SIGKILLed.
 *
 * *term_sig reports how it died, and is separate from *exit_code on
 * purpose: a daemon that segfaults on the way out is reaped exactly
 * like one that returned 0, so a caller reading only the return value
 * would call a crash a clean shutdown. Collapsing both into a single
 * -1 would still not distinguish "crashed" from "exited 1", and this
 * is a test whose diagnostic is the whole product. */
static int wait_for_exit(pid_t pid, int timeout_ms, int *exit_code,
                         int *term_sig) {
  int waited = 0;
  int status;

  for (;;) {
    pid_t r = waitpid(pid, &status, WNOHANG);

    if (r == pid) {
      *exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
      *term_sig = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
      return 1;
    }
    if (r < 0)
      die("waitpid(daemon)");
    if (waited >= timeout_ms)
      break;
    {
      struct timespec ts = {.tv_sec = 0, .tv_nsec = 50 * 1000 * 1000L};
      nanosleep(&ts, NULL);
    }
    waited += 50;
  }

  kill(pid, SIGKILL);
  waitpid(pid, &status, 0);
  *exit_code = -1;
  *term_sig = SIGKILL;
  return 0;
}

/* Drains whatever avd left on the pipe. Every caller must have reaped
 * avd first, and that ordering is load-bearing: avd never calls
 * setvbuf() or fflush(), so its stdout is fully buffered the moment it
 * is a pipe rather than a tty, and the lines this asserts on do not
 * leave its buffer until exit flushes them. Reading earlier would see
 * nothing and prove nothing.
 *
 * This is also why readiness below is polled by behaviour instead of
 * by watching for the "gate active" line: that line is sitting in
 * avd's buffer for as long as it would be useful.
 *
 * The poll() timeout is not how that ordering is enforced - stop_avd()
 * is - but it bounds the damage if some future branch forgets. This
 * pipe has no O_NONBLOCK and init closes its own write end at fork, so
 * EOF requires avd to be gone; draining while it still lives used to
 * block here forever, and since the branches that print avd's stdout
 * are the ones diagnosing a broken gate, a real regression surfaced as
 * a hung job killed by the workflow's outer timeout rather than as the
 * FAIL it should be. A truncated diagnostic is a bad result; an
 * inconclusive run is a worse one. */
#define DRAIN_TIMEOUT_MS 5000

static char *drain_pipe(int fd) {
  static char buf[32768];
  size_t used = 0;

  for (;;) {
    struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
    int pret = poll(&pfd, 1, DRAIN_TIMEOUT_MS);
    ssize_t n;

    if (pret < 0) {
      if (errno == EINTR)
        continue;
      break;
    }
    if (pret == 0) {
      outmsg("QEMU_TEST: WARN: drain_pipe() timed out with avd's write "
             "end still open - it was not reaped before draining; the "
             "output below may be short\n");
      break;
    }

    n = read(fd, buf + used, sizeof(buf) - 1 - used);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      break;
    }
    if (n == 0)
      break;
    used += (size_t)n;
    if (used >= sizeof(buf) - 1)
      break;
  }
  buf[used] = '\0';
  return buf;
}

/* SIGTERM, then reap - SIGKILLing after 15s if it comes to that.
 * Needed before draining on any branch that bails out with avd still
 * running: EOF on the pipe requires avd's write end to close, and
 * SIGTERM rather than SIGKILL because exit() is what flushes the
 * buffered stdout these branches are trying to print. */
/* ---- helper for the hardened-daemon case (#102) ---- */

/* What a hardened avd thread must hold: daemon_caps.h's DC_KEEP
 * (CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, FSETID, KILL, NET_ADMIN,
 * SYS_PTRACE). Spelled out here rather than included, so a change to the
 * daemon's list has to be made in this test as well. */
#define HARDENED_AVD_CAPS 0x8103fULL

/* 1 if every thread of `pid` has CapEff, CapPrm and CapBnd equal to
 * `want`, no inheritable/ambient capabilities, NoNewPrivs set and a seccomp
 * filter (daemon_filter.h's, which goes on right after). On 0,
 * `why` names the first thread and field that did not match. */
static int avd_threads_reduced(pid_t pid, unsigned long long want, char *why,
                               size_t n) {
  char path[64];
  DIR *d;
  struct dirent *e;
  int ntask = 0, ok = 1;

  snprintf(path, sizeof(path), "/proc/%d/task", (int)pid);
  d = opendir(path);
  if (!d) {
    snprintf(why, n, "cannot open %s", path);
    return 0;
  }
  while (ok && (e = readdir(d))) {
    static const char *const keys[] = {"CapEff", "CapPrm", "CapBnd",
                                       "CapInh", "CapAmb", "NoNewPrivs",
                                       "Seccomp"};
    char sp[96], line[256];
    unsigned long long v[7];
    int have = 0;
    FILE *f;

    if (e->d_name[0] == '.')
      continue;
    ntask++;
    snprintf(sp, sizeof(sp), "/proc/%d/task/%.16s/status", (int)pid, e->d_name);
    f = fopen(sp, "r");
    if (!f)
      continue; /* the thread just exited */
    while (fgets(line, sizeof(line), f))
      for (int k = 0; k < 7; k++) {
        size_t kl = strlen(keys[k]);

        if (!strncmp(line, keys[k], kl) && line[kl] == ':') {
          v[k] = strtoull(line + kl + 1, NULL, k >= 5 ? 10 : 16);
          have |= 1 << k;
        }
      }
    fclose(f);
    if (have != 0x7f) {
      snprintf(why, n, "task %.16s: status lacks a field", e->d_name);
      ok = 0;
    } else if (v[0] != want || v[1] != want || v[2] != want) {
      snprintf(why, n, "task %.16s: CapEff=%llx CapPrm=%llx CapBnd=%llx, want %llx",
               e->d_name, v[0], v[1], v[2], want);
      ok = 0;
    } else if (v[3] || v[4]) {
      snprintf(why, n, "task %.16s: CapInh=%llx CapAmb=%llx, want 0", e->d_name,
               v[3], v[4]);
      ok = 0;
    } else if (v[5] != 1) {
      snprintf(why, n, "task %.16s: NoNewPrivs=%llu, want 1", e->d_name, v[5]);
      ok = 0;
    } else if (v[6] != 2) {
      snprintf(why, n, "task %.16s: Seccomp=%llu, want 2", e->d_name, v[6]);
      ok = 0;
    }
  }
  closedir(d);
  if (ok && ntask < 2) {
    snprintf(why, n, "only %d thread(s) - avd's threads are not up", ntask);
    ok = 0;
  }
  return ok;
}

static void stop_avd(pid_t pid) {
  int code, sig;

  if (kill(pid, SIGTERM) != 0)
    die("kill(avd, SIGTERM)");
  (void)wait_for_exit(pid, 15000, &code, &sig);
}

/* ---- helpers for the self-delete correlation case ---- */

static void *unlink_and_exit_thread(void *path) {
  struct sched_param sp = {.sched_priority = 1};

  /* Real-time, so that on a one-CPU guest av.ko's worker runs only once
   * this thread is gone. */
  if (sched_setscheduler(0, SCHED_FIFO, &sp) != 0)
    _exit(44);
  if (unlink(path) != 0)
    _exit(45);
  syscall(SYS_exit, 0); /* this thread only; _exit() ends the process */
  return NULL;
}

/* Execs `exec_path` (a copy of /init) as `exec_path mode arg2 [arg3]`
 * (the --self-* child modes, see main()), lets it act once av.ko has
 * recorded the exec (calling `on_record` first, if non-NULL and the
 * record was seen), and reports how it ended and the child's pid, for
 * matching its kill line. `recorded_path` is the d_path() av.ko logs
 * for the exec (symlinks followed, through the mount it was exec'd
 * via); its event=clean line for this pid is the signal that
 * av_behavior_record_exec() has run, since av_work_fn() records before
 * it logs. The kill decision does not depend on that record - the
 * identity it matches on is committed synchronously during execve() -
 * but waiting for it puts the deletion after the exec worker, the
 * ordering most cases are about. The line is ratelimited, so if it
 * never shows the case proceeds after SELF_DELETE_RECORD_WAIT_MS
 * anyway. Returns 1 if the child was SIGKILLed. */
#define SELF_DELETE_RECORD_WAIT_MS 5000
/* av_toctou_test_delay_ms for the unlinked-before-d_path() self-delete
 * cases: long enough that the child's own unlink (its first syscall
 * after exec) always beats the parked work item's d_path(), i.e. lands
 * before av.ko has recorded anything about the exec. */
#define SELF_DELETE_EARLY_DELAY_MS 500
/* Attempts per unlinked-before-d_path() case: the fixed delay makes
 * the "(deleted)" record overwhelmingly likely, but only that log line
 * proves the ordering, so a run without it is retried, never counted. */
#define SELF_DELETE_EARLY_ATTEMPTS 3
/* Set around a run_self_delete_case() call to chroot() the child (and
 * chdir() it to the new "/") before it execs: exec_path and the unlink
 * path are then spelled from inside that root. Cases R and S. */
static const char *sd_chroot_dir;

static int run_self_delete_case(const char *exec_path, const char *mode,
                                const char *arg2, const char *arg3,
                                const char *recorded_path,
                                void (*on_record)(void), int *exit_code,
                                int *term_sig, int *saw_record,
                                pid_t *child_pid) {
  int sync_fd[2];
  pid_t pid;
  char needle[256];
  int waited = 0;

  if (pipe(sync_fd) != 0)
    die("pipe(self-delete sync)");
  pid = fork();
  if (pid < 0)
    die("fork(self-delete)");
  if (pid == 0) {
    char *const cargv[] = {(char *)exec_path, (char *)mode, (char *)arg2,
                           (char *)arg3, NULL};

    close(sync_fd[1]);
    if (sync_fd[0] != 3) {
      if (dup2(sync_fd[0], 3) < 0)
        _exit(126);
      close(sync_fd[0]);
    }
    if (sd_chroot_dir && (chroot(sd_chroot_dir) != 0 || chdir("/") != 0))
      _exit(125);
    execv(exec_path, cargv);
    _exit(127);
  }
  close(sync_fd[0]);
  *child_pid = pid;

  snprintf(needle, sizeof(needle), "path=\"%s\" pid=%d ", recorded_path,
           (int)pid);
  *saw_record = 0;
  while (waited < SELF_DELETE_RECORD_WAIT_MS) {
    struct timespec ts = {.tv_sec = 0, .tv_nsec = 50 * 1000 * 1000L};

    if (strstr(read_kernel_log(), needle)) {
      *saw_record = 1;
      break;
    }
    nanosleep(&ts, NULL);
    waited += 50;
  }
  /* Between the record and the child's unlink: case G's retarget. */
  if (on_record && *saw_record)
    on_record();

  /* EPIPE means the child is already gone: in D/E the helper unlinks
   * its image before waiting on fd 3, so it is normally killed before
   * this write - a correct detection, judged by the wait and the
   * caller's assertions below like any other. (pid 1 never takes
   * SIGPIPE's default action, so the write returns the error rather
   * than killing init.) */
  if (write(sync_fd[1], "x", 1) != 1 && errno != EPIPE)
    die("write(self-delete sync)");
  close(sync_fd[1]);
  /* A child still running after 15s is SIGKILLed by wait_for_exit(),
   * which then reports SIGKILL: reset that so a hung child can never
   * pass for av.ko's kill. */
  if (!wait_for_exit(pid, 15000, exit_code, term_sig))
    *term_sig = 0;
  return *term_sig == SIGKILL;
}

/* Runs up to three file operations in a child and returns whether av.ko
 * killed it. The kill is asynchronous, so the child lingers after the last
 * operation. It has to be a child: av.ko never kills pid 1. */
struct sensitive_op {
  char what; /* 'o' create for writing, 'r' rename, 'u' unlink, 0 end */
  const char *path, *newpath;
};

/* Writes one command to the sensitive list. Returns 0 or the errno. */
static int sensitive_cmd(const char *cmd) {
  int fd = open("/proc/kernel_av_sensitive", O_WRONLY);
  int err = 0;

  if (fd < 0)
    die("open /proc/kernel_av_sensitive");
  if (write(fd, cmd, strlen(cmd)) < 0)
    err = errno;
  close(fd);
  return err;
}

static int run_sensitive_ops(const struct sensitive_op ops[3], pid_t *child) {
  int exit_code, term_sig, i, fd;
  pid_t pid = fork();

  if (pid < 0)
    die("fork(sensitive ops)");
  if (pid == 0) {
    for (i = 0; i < 3 && ops[i].what; i++) {
      if (ops[i].what == 'o') {
        fd = open(ops[i].path, O_WRONLY | O_CREAT, 0600);
        if (fd < 0)
          _exit(10 + i);
        close(fd);
      } else if (ops[i].what == 'r') {
        if (rename(ops[i].path, ops[i].newpath) != 0)
          _exit(10 + i);
      } else if (unlink(ops[i].path) != 0) {
        _exit(10 + i);
      }
    }
    usleep(2000000);
    _exit(43);
  }
  *child = pid;
  if (!wait_for_exit(pid, 15000, &exit_code, &term_sig))
    die("sensitive ops child hung");
  if (term_sig == SIGKILL)
    return 1;
  if (exit_code != 43) {
    outmsg("QEMU_TEST: FAIL: sensitive ops child exited %d (10 + the index of "
           "the operation that failed)\n",
           exit_code);
    poweroff_now();
  }
  return 0;
}

/* Whether dmesg has av.ko's behavioral kill line for `pid` with
 * `reason` ("self-deleting binary" or "self-overwriting binary"). By
 * pid, not path: the logged name is the exec-time d_path() when the
 * exec worker had recorded it, else the path within the filesystem
 * (dentry_path_raw()), and which one depends on timing. The trailing
 * newline keeps pid=2 from matching pid=28. */
static int saw_kill_reason(pid_t pid, const char *reason) {
  char needle[160];

  snprintf(needle, sizeof(needle),
           "reason=\"%s (possible dropper/backdoor)\" pid=%d\n", reason,
           (int)pid);
  return strstr(read_kernel_log(), needle) != NULL;
}

/* execs `path` --fc-linger; also a thread's start routine. */
static void *fc_exec_linger(void *path) {
  char *const nargv[] = {path, (char *)"--fc-linger", NULL};

  execv(path, nargv);
  _exit(47);
}

/* Waits up to `timeout_ms` for a type=fail-closed kernel log line that
 * starts with `event`, names `path` and, if `also` is set, contains it. */
static int wait_fc_line(const char *event, const char *path, const char *also,
                        int timeout_ms) {
  char needle[256];
  int waited = 0;

  snprintf(needle, sizeof(needle), "%s type=fail-closed path=\"%s\"", event,
           path);
  for (;;) {
    const char *p = read_kernel_log();

    while ((p = strstr(p, needle)) != NULL) {
      const char *end = strchr(p, '\n');
      const char *hit = also ? strstr(p, also) : p;

      if (hit && (!end || hit < end))
        return 1;
      p += strlen(needle);
    }
    if (waited >= timeout_ms)
      return 0;
    usleep(50 * 1000);
    waited += 50;
  }
}

/* One fail-closed successor case: `first` runs with `mode`, execs `second`
 * (after a failed exec of `bad`, if set) while its own work item is parked.
 * The no-verdict of `first` and of `bad` must be logged as superseded and
 * kill nothing; that of `second` must kill the process. Returns 1 if so. */
static int run_fc_successor(const char *mode, const char *first,
                            const char *second, const char *bad) {
  static const char kill_ev[] = "event=detected action=kill";
  static const char supp_ev[] = "event=suppressed action=none";
  int ok = 1, dead = 0, waited, status = 0;
  pid_t pid;

  copy_file("/init", first);
  copy_file("/init", second);
  if (bad)
    write_file(bad, "not an executable format\n");

  pid = fork();
  if (pid < 0)
    die("fork fail-closed successor case");
  if (pid == 0) {
    char *const cargv[] = {(char *)first, (char *)mode, (char *)second,
                           (char *)bad, NULL};

    execv(first, cargv);
    _exit(48);
  }

  /* Not reaped until the log has been read: the work items finish in any
   * order, and one that finds the process gone logs nothing. */
  for (waited = 0; waited < 15000; waited += 50) {
    siginfo_t si;

    memset(&si, 0, sizeof(si));
    if (waitid(P_PID, (id_t)pid, &si, WEXITED | WNOHANG | WNOWAIT) != 0)
      die("waitid(fail-closed successor)");
    if (si.si_pid == pid) {
      dead = 1;
      break;
    }
    usleep(50 * 1000);
  }

  if (!wait_fc_line(supp_ev, first, "superseded=exec", 5000)) {
    outmsg("QEMU_TEST: FAIL: %s: no superseded=exec suppression logged for "
           "%s\n", mode, first);
    ok = 0;
  }
  if (bad && !wait_fc_line(supp_ev, bad, "superseded=exec", 5000)) {
    outmsg("QEMU_TEST: FAIL: %s: no superseded=exec suppression logged for "
           "%s, whose exec failed\n", mode, bad);
    ok = 0;
  }
  if (!wait_fc_line(kill_ev, second, NULL, 5000)) {
    outmsg("QEMU_TEST: FAIL: %s: %s was not killed for its own missing "
           "verdict\n", mode, second);
    ok = 0;
  }
  if (wait_fc_line(kill_ev, first, NULL, 0) ||
      (bad && wait_fc_line(kill_ev, bad, NULL, 0))) {
    outmsg("QEMU_TEST: FAIL: %s: the process was killed for the missing "
           "verdict of a file it no longer ran\n", mode);
    ok = 0;
  }

  if (!dead)
    kill(pid, SIGKILL);
  if (waitpid(pid, &status, 0) != pid)
    die("waitpid(fail-closed successor)");
  if (!dead || !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
    outmsg("QEMU_TEST: FAIL: %s: the process was not killed by av.ko "
           "(exited by itself=%d status=0x%x)\n", mode, dead, status);
    ok = 0;
  }
  if (!ok)
    outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());

  unlink(first);
  unlink(second);
  if (bad)
    unlink(bad);
  return ok;
}

/* Case G's on_record hook: re-point /tmp/sd_ralias from /tmp/sd_real
 * to /tmp/sd_other after av.ko has recorded the exec through it. */
static void retarget_sd_ralias(void) {
  if (unlink("/tmp/sd_ralias") != 0)
    die("unlink /tmp/sd_ralias");
  if (symlink("/tmp/sd_other", "/tmp/sd_ralias") != 0)
    die("symlink /tmp/sd_ralias -> /tmp/sd_other");
}

/* Case X's on_record hook: move the image to /tmp/sd_xb/renamed, point
 * /tmp/sd_x/alias at /tmp/sd_xb, and put an unrelated "x" there. */
static void move_sd_x_image(void) {
  if (rename("/tmp/sd_xa/x", "/tmp/sd_xb/renamed") != 0)
    die("rename /tmp/sd_xa/x");
  if (unlink("/tmp/sd_x/alias") != 0)
    die("unlink /tmp/sd_x/alias");
  if (symlink("/tmp/sd_xb", "/tmp/sd_x/alias") != 0)
    die("symlink /tmp/sd_x/alias -> /tmp/sd_xb");
  write_file("/tmp/sd_xb/x", "not the executable\n");
}

/* Case Y's on_record hook, run after av.ko has recorded the exec of
 * /tmp/sd_y/alias/y (alias -> /tmp/sd_ya): move the image into
 * /tmp/sd_yb and point the alias there, so the child's unlink through
 * the alias removes the image from a directory the exec never saw. */
static void move_sd_y_image(void) {
  if (rename("/tmp/sd_ya/y", "/tmp/sd_yb/y") != 0)
    die("rename /tmp/sd_ya/y");
  if (unlink("/tmp/sd_y/alias") != 0)
    die("unlink /tmp/sd_y/alias");
  if (symlink("/tmp/sd_yb", "/tmp/sd_y/alias") != 0)
    die("symlink /tmp/sd_y/alias -> /tmp/sd_yb");
}

/* Case Z's on_record hook: move the image into /tmp/sd_zb as in case Y,
 * but point the alias at /tmp/sd_zc, which holds an unrelated "z". */
static void move_sd_z_image(void) {
  if (rename("/tmp/sd_za/z", "/tmp/sd_zb/z") != 0)
    die("rename /tmp/sd_za/z");
  if (unlink("/tmp/sd_z/alias") != 0)
    die("unlink /tmp/sd_z/alias");
  if (symlink("/tmp/sd_zc", "/tmp/sd_z/alias") != 0)
    die("symlink /tmp/sd_z/alias -> /tmp/sd_zc");
}

/* The kernel log line holding `needle`, up to 5 s after the fact, copied to
 * `line`; returns 0 if there is none. */
static int find_log_line(const char *needle, char *line, size_t size) {
  int i;

  for (i = 0; i < 50; i++) {
    const char *log = read_kernel_log();
    const char *p = strstr(log, needle);

    if (p) {
      const char *start = p;

      while (start > log && start[-1] != '\n')
        start--;
      snprintf(line, size, "%.*s", (int)strcspn(start, "\n"), start);
      return 1;
    }
    usleep(100 * 1000);
  }
  return 0;
}

/* av.ko's verdict comes from a worker. A process that is gone by then cannot
 * be killed any more, but what it did must still be in the log, and not as a
 * kill. */
static int check_exited_cases(void) {
  char needle[160], line[1024];
  int i, status, gone = 0, failed = 0;
  pid_t pid;
  static const char eicar[] = "/tmp/eicar_gone.com";
  static const char key[] = "/tmp/gone/.ssh/key";

  if (mkdir("/tmp/gone", 0755) != 0 || mkdir("/tmp/gone/.ssh", 0700) != 0)
    die("mkdir(exited case)");
  write_file(eicar, EICAR);
  /* The delay holds the verdict back while the process exits and is reaped,
   * but does not guarantee that order: on a slow machine the verdict can still
   * come first, and is then rightly logged as a kill. Only that is tried
   * again, with a longer delay. */
  for (i = 0; i < 3; i++) {
    write_param_int(TOCTOU_DELAY_PARAM, 500 << i);
    pid = fork();
    if (pid < 0)
      die("fork(exited case)");
    if (pid == 0) {
      execl(eicar, eicar, (char *)NULL);
      _exit(0); /* ENOEXEC: not a program, but av.ko has seen the exec */
    }
    if (waitpid(pid, &status, 0) != pid)
      die("waitpid(exited case)");
    snprintf(needle, sizeof(needle), " pid=%d dev=", (int)pid);
    if (!find_log_line(needle, line, sizeof(line)))
      line[0] = '\0';
    if (!strstr(line, "event=detected action=kill type=signature "))
      break;
    outmsg("QEMU_TEST: exited case (exec): the verdict came before the "
           "process was reaped (delay %d ms)\n",
           500 << i);
  }
  write_param_int(TOCTOU_DELAY_PARAM, 0);
  outmsg("QEMU_TEST: exited case (exec): status 0x%x, log: %s\n", status,
         line);
  if (status != 0 ||
      !strstr(line, "event=detected action=none target=exited type=signature "
                    "path=\"/tmp/eicar_gone.com\"")) {
    outmsg("QEMU_TEST: FAIL: exited case (exec): expected a normal exit and "
           "an action=none target=exited line\n");
    failed = 1;
  }

  /* No way to hold this verdict back, so either side can win. */
  for (i = 0; i < 20; i++) {
    int killed, none;

    write_file(key, "x");
    pid = fork();
    if (pid < 0)
      die("fork(exited case)");
    if (pid == 0)
      _exit(unlink(key) != 0);
    if (waitpid(pid, &status, 0) != pid)
      die("waitpid(exited case)");
    snprintf(needle, sizeof(needle),
             "reason=\"deletion of sensitive path\" pid=%d", (int)pid);
    if (!find_log_line(needle, line, sizeof(line)))
      line[0] = '\0';
    killed = strstr(line, "action=kill") != NULL;
    none = strstr(line, "action=none") && strstr(line, " target=exited");
    gone += none;
    if (killed == none || (WIFEXITED(status) && WEXITSTATUS(status) != 0)) {
      outmsg("QEMU_TEST: FAIL: exited case (unlink %d): status 0x%x, log: %s\n",
             i, status, line);
      failed = 1;
    }
  }
  outmsg("QEMU_TEST: exited case (unlink): %d of 20 were gone before the "
         "verdict\n",
         gone);
  return failed;
}

/* ---- helpers for the open/unlink/rmdir/rename route cases ----
 *
 * av.ko must see a sensitive path written, removed or renamed whichever way
 * the call enters the kernel. Its former probes on the __arm64_sys_*
 * wrappers missed io_uring and 32-bit calls. (Only io_uring is exercised here: a
 * 32-bit call needs a 32-bit binary and a CPU that still runs one.) Each
 * case forks a child that makes one call; the exec machinery is not
 * involved. */

static void *write_and_exit_thread(void *path) {
  struct sched_param sp = {.sched_priority = 1};

  /* See unlink_and_exit_thread(). */
  if (sched_setscheduler(0, SCHED_FIFO, &sp) != 0)
    _exit(44);
  if (open(path, O_WRONLY) < 0)
    _exit(45);
  syscall(SYS_exit, 0);
  return NULL;
}

/* A second thread opens a sensitive file for writing and exits at once, while
 * its process lives on. The process must be killed. */
static int check_thread_open_case(void) {
  static char key[] = "/tmp/thr/.ssh/key";
  int i, code, sig;

  if (mkdir("/tmp/thr", 0755) != 0 || mkdir("/tmp/thr/.ssh", 0700) != 0)
    die("mkdir /tmp/thr/.ssh");
  write_file(key, "x");
  /* With more CPUs it is a race against the worker, so more than once. */
  for (i = 0; i < 5; i++) {
    pid_t pid = fork();

    if (pid < 0)
      die("fork(thread open case)");
    if (pid == 0) {
      pthread_t t;

      if (pthread_create(&t, NULL, write_and_exit_thread, key) != 0)
        _exit(44);
      sleep(5);
      _exit(43);
    }
    /* On a timeout wait_for_exit() kills the child itself and reports that
     * SIGKILL: a hung child must not pass for av.ko's kill. */
    if (!wait_for_exit(pid, 15000, &code, &sig))
      sig = 0;
    if (sig != SIGKILL) {
      outmsg("QEMU_TEST: FAIL: sensitive open by a thread that then exits: "
             "exit=%d sig=%d, expected a kill (43 = survived, 44 = setup "
             "broke, 45 = the open failed, -1 = hung)\n",
             code, sig);
      return 1;
    }
  }
  return 0;
}

/* R_DEAD_LEADER: a plain call, made by a second thread once the thread group
 * leader has exited and is a zombie. */
enum route { R_SYSCALL, R_IO_URING, R_DEAD_LEADER };
enum path_op {
  OP_UNLINK,
  OP_RMDIR,
  OP_RENAME,
  OP_WRITE,  /* openat() for writing */
  OP_WRITE2, /* openat2() for writing */
  OP_COLD,   /* OP_WRITE with the path in a page that is not resident */
  OP_LEASED, /* OP_WRITE refused late, inside the kernel's vfs_open() */
  OP_READ,   /* openat() for reading */
};

static long neg_errno(long ret) { return ret < 0 ? -errno : ret; }

/* One io_uring request, with raw syscalls (no liburing here). Returns the
 * request's result, or -EPROTO if the ring itself did not work. */
static long uring_path_op(enum path_op op, int dfd, const char *a,
                          const char *b) {
  struct io_uring_params pr;
  struct io_uring_sqe *sqe;
  char *sq, *cq;
  unsigned int *tail;
  int fd;

  memset(&pr, 0, sizeof(pr));
  fd = (int)syscall(SYS_io_uring_setup, 1, &pr);
  if (fd < 0)
    return -EPROTO;
  sq = mmap(NULL, pr.sq_off.array + pr.sq_entries * sizeof(unsigned int),
            PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd,
            IORING_OFF_SQ_RING);
  cq = mmap(NULL, pr.cq_off.cqes + pr.cq_entries * sizeof(struct io_uring_cqe),
            PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd,
            IORING_OFF_CQ_RING);
  sqe = mmap(NULL, pr.sq_entries * sizeof(*sqe), PROT_READ | PROT_WRITE,
             MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES);
  if (sq == MAP_FAILED || cq == MAP_FAILED || (void *)sqe == MAP_FAILED)
    return -EPROTO;

  memset(sqe, 0, sizeof(*sqe));
  sqe->fd = dfd;
  sqe->addr = (unsigned long)a;
  if (op == OP_RENAME) {
    sqe->opcode = IORING_OP_RENAMEAT;
    sqe->len = (unsigned int)AT_FDCWD;
    sqe->addr2 = (unsigned long)b;
  } else if (op == OP_WRITE) {
    sqe->opcode = IORING_OP_OPENAT;
    sqe->open_flags = O_WRONLY;
  } else {
    sqe->opcode = IORING_OP_UNLINKAT;
    sqe->unlink_flags = op == OP_RMDIR ? AT_REMOVEDIR : 0;
  }
  *(unsigned int *)(sq + pr.sq_off.array) = 0;
  tail = (unsigned int *)(sq + pr.sq_off.tail);
  __atomic_store_n(tail, *tail + 1, __ATOMIC_RELEASE);
  if (syscall(SYS_io_uring_enter, fd, 1, 1, IORING_ENTER_GETEVENTS, NULL,
              0) != 1)
    return -EPROTO;
  if (__atomic_load_n((unsigned int *)(cq + pr.cq_off.tail),
                      __ATOMIC_ACQUIRE) == 0)
    return -EPROTO;
  return ((struct io_uring_cqe *)(cq + pr.cq_off.cqes))->res;
}

/* The open cases. Returns 0 or -errno. */
static long open_path_op(enum path_op op, int dfd, const char *path) {
  struct open_how how = {.flags = O_WRONLY};
  int flags = O_WRONLY;
  long ret;

  if (op == OP_WRITE2) {
    ret = syscall(SYS_openat2, dfd, path, &how, sizeof(how));
    return ret < 0 ? -errno : 0;
  }
  if (op == OP_COLD) {
    /* Never touched, so not mapped yet: only the system call itself can
     * fault it in. */
    int fd = open(path, O_RDONLY);

    path = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    if (fd < 0 || path == MAP_FAILED)
      return -EPROTO;
  } else if (op == OP_LEASED) {
    int fd = open(path, O_RDONLY);

    signal(SIGIO, SIG_IGN); /* sent to the holder when the lease breaks */
    if (fd < 0 || fcntl(fd, F_SETLEASE, F_RDLCK) != 0)
      return -EPROTO;
    flags |= O_NONBLOCK;
  } else if (op == OP_READ) {
    flags = O_RDONLY;
  }
  ret = syscall(SYS_openat, dfd, path, flags, 0);
  return ret < 0 ? -errno : 0;
}

struct route_case {
  const char *what;
  enum route route;
  enum path_op op;
  const char *a;
  const char *b;
  const char *dir;        /* open this and pass `a` relative to it */
  const char *chroot_dir; /* chroot here first */
  long want;              /* the call's result: 0 or -errno */
  int kill;               /* whether av.ko must kill the caller */
  int hide;               /* then rename the .ssh it is chrooted into, before
                           * av.ko's worker can look at it from outside */
};

static long do_route(const struct route_case *c) {
  int dfd = AT_FDCWD;

  if (c->hide) {
    struct route_case inner = *c;
    struct sched_param sp = {.sched_priority = 1};
    int rt = open("/tmp/rt", O_RDONLY | O_DIRECTORY);
    long ret;

    /* Real-time, so that on a one-CPU guest the worker has to wait. */
    if (rt < 0 || sched_setscheduler(0, SCHED_FIFO, &sp) != 0)
      _exit(44);
    inner.hide = 0;
    ret = do_route(&inner);
    if (syscall(SYS_renameat2, rt, ".ssh", rt, "other", RENAME_EXCHANGE) != 0)
      _exit(44);
    return ret;
  }
  /* A forked child has none of the binary's pages mapped yet. Read the
   * names, so that only OP_COLD tests a path that is not resident. */
  if (strlen(c->a) + (c->b ? strlen(c->b) : 0) == 0)
    _exit(44);
  if (c->chroot_dir && (chroot(c->chroot_dir) != 0 || chdir("/") != 0))
    _exit(44);
  if (c->dir) {
    dfd = open(c->dir, O_RDONLY | O_DIRECTORY);
    if (dfd < 0)
      _exit(44);
  }
  if (c->route == R_IO_URING) {
    long ret = uring_path_op(c->op, dfd, c->a, c->b);

    return c->op == OP_WRITE && ret > 0 ? 0 : ret; /* a new descriptor */
  }
  if (c->op >= OP_WRITE)
    return open_path_op(c->op, dfd, c->a);
  /* syscall(), not the libc wrappers: which entry point is used is the
   * whole point. arm64 has only the *at() forms. */
  if (c->op == OP_RENAME)
    return neg_errno(
        syscall(SYS_renameat2, dfd, c->a, AT_FDCWD, c->b, 0));
  return neg_errno(syscall(SYS_unlinkat, dfd, c->a,
                           c->op == OP_RMDIR ? AT_REMOVEDIR : 0));
}

/* Blocks until av.ko's asynchronous kill arrives. No timeout here: the
 * parent's wait_for_exit() has the only deadline, however slow the guest. */
static void __attribute__((noreturn)) await_kill(void) {
  for (;;)
    pause();
}

/* The child's side of a case. Does not return. */
static void __attribute__((noreturn)) run_route_case(
    const struct route_case *c) {
  if (do_route(c) != c->want)
    _exit(45);
  if (c->kill)
    await_kill();
  usleep(1500 * 1000); /* long enough for a wrong kill to land */
  _exit(43);
}

static void *dead_leader_thread(void *arg) {
  char path[64], buf[256];
  int i;

  snprintf(path, sizeof(path), "/proc/self/task/%d/stat", (int)getpid());
  for (i = 0; i < 1000; i++) {
    int fd = open(path, O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof(buf) - 1);
    const char *p;

    if (fd >= 0)
      close(fd);
    buf[n > 0 ? n : 0] = '\0';
    p = strrchr(buf, ')'); /* "pid (comm) state ..." */
    if (p && p[1] == ' ' && p[2] == 'Z')
      run_route_case(arg);
    usleep(10 * 1000);
  }
  _exit(44);
}

/* A filesystem of its own below the harmless chroot /tmp/rt, like a mounted
 * disk image. Seen from its root, its files are in /etc/sudoers.d; from
 * anywhere else they are not. */
#define IMG "/tmp/rt/mnt"

/* Starts one case and returns the child's pid. The fixtures are remade each
 * time, by PID 1, which av.ko never kills. */
static pid_t start_route_case(const struct route_case *c) {
  static const char *const files[] = {"/tmp/rt/.ssh/key", "/tmp/rt/.ssh/boot/x",
                                      "/tmp/rt/plain", "/tmp/rt/plain2",
                                      "/tmp/rt/plain3", "/tmp/rt/plain4",
                                      "/tmp/rt/plain5", "/tmp/rt/plain6",
                                      "/tmp/rt/.ssh/leased",
                                      IMG "/etc/sudoers.d/a",
                                      IMG "/etc/sudoers.d/b",
                                      IMG "/etc/sudoers.d/c"};
  size_t i;
  pid_t pid;

  if ((mkdir("/tmp/rt", 0755) != 0 && errno != EEXIST) ||
      (mkdir("/tmp/rt/.ssh", 0755) != 0 && errno != EEXIST) ||
      (mkdir("/tmp/rt/.ssh/boot", 0755) != 0 && errno != EEXIST) ||
      (mkdir("/tmp/rt/.ssh/dir", 0755) != 0 && errno != EEXIST) ||
      (mkdir("/tmp/rt/dir", 0755) != 0 && errno != EEXIST) ||
      (mkdir("/tmp/rt/other", 0755) != 0 && errno != EEXIST) ||
      (symlink(".ssh", "/tmp/rt/alias") != 0 && errno != EEXIST) ||
      (symlink(".ssh/key", "/tmp/rt/keyalias") != 0 && errno != EEXIST))
    die("route case fixtures");
  write_file("/tmp/rt/coldname", "/tmp/rt/.ssh/key");
  if (mkdir(IMG, 0755) == 0) {
    if (mount("tmpfs", IMG, "tmpfs", 0, NULL) != 0 ||
        mkdir(IMG "/etc", 0755) != 0 ||
        mkdir(IMG "/etc/sudoers.d", 0755) != 0)
      die("route case image");
  } else if (errno != EEXIST) {
    die("route case image");
  }
  for (i = 0; i < sizeof(files) / sizeof(files[0]); i++)
    write_file(files[i], "x");

  pid = fork();
  if (pid < 0)
    die("fork(route case)");
  if (pid == 0) {
    pthread_t t;

    if (c->route != R_DEAD_LEADER)
      run_route_case(c);
    if (pthread_create(&t, NULL, dead_leader_thread, (void *)c) != 0)
      _exit(44);
    syscall(SYS_exit, 0); /* this thread only; _exit() is exit_group() */
  }
  return pid;
}

/* Waits for a case's child; returns nonzero (having said why) if the case
 * failed. */
static int finish_route_case(const struct route_case *c, pid_t pid) {
  char needle[160], where[64] = "";
  int code, sig, logged, killed;

  /* On a timeout wait_for_exit() kills the child itself and reports that
   * SIGKILL: a hung child must not pass for av.ko's kill. */
  if (!wait_for_exit(pid, 15000, &code, &sig))
    sig = 0;
  killed = sig == SIGKILL;
  /* The renaming in a `hide` case is sensitive too, so there the path (as
   * seen from the root of the tmpfs on /tmp) tells the two kills apart. */
  if (c->hide)
    snprintf(where, sizeof(where), "path=\"/rt/.ssh%s\" ",
             c->b ? c->b : c->a);
  snprintf(needle, sizeof(needle), "%sreason=\"%s\" pid=%d\n", where,
           c->op >= OP_WRITE    ? "write-intent open of sensitive path"
           : c->op == OP_RENAME ? "rename involving sensitive path"
                                : "deletion of sensitive path",
           (int)pid);
  logged = strstr(read_kernel_log(), needle) != NULL;
  outmsg("QEMU_TEST: route case (%s) -> %s (exit=%d sig=%d)\n", c->what,
         killed ? "killed" : "not killed", code, sig);
  if (killed != c->kill || logged != c->kill || (!killed && code != 43)) {
    outmsg("QEMU_TEST: FAIL: route case (%s): expected %s; kill line %s, "
           "exit %d (43 = survived, 44 = setup broke, 45 = the call did not "
           "return %ld)\n",
           c->what, c->kill ? "a kill" : "no kill",
           logged ? "logged" : "not logged", code, c->want);
    return 1;
  }
  return 0;
}

/* A protected program must stay exempt when its leader has exited: the leader
 * has no mm any more, so the lookup has to use another thread's. The child
 * runs /init, so that is what gets protected here. */
static int check_protected_dead_leader(void) {
  static const struct route_case c = {
      "control: protected program, leader exited", R_DEAD_LEADER, OP_UNLINK,
      "/tmp/rt/.ssh/key", 0, 0, 0, 0, 0, 0};
  char needle[96];
  int failed;
  pid_t pid;

  write_file("/proc/kernel_av_protected", "add /init\n");
  pid = start_route_case(&c);
  failed = finish_route_case(&c, pid);
  write_file("/proc/kernel_av_protected", "del /init\n");
  snprintf(needle, sizeof(needle), "pid=%d protected_exe=\"/init\"", (int)pid);
  if (!strstr(read_kernel_log(), needle)) {
    outmsg("QEMU_TEST: FAIL: no suppressed kill logged for the protected "
           "program whose leader exited\n");
    failed = 1;
  }
  return failed;
}

/* printk cuts a record off at 1024 bytes. A longer path must not push the
 * reason and the pid out of a detection's line: its middle is left out. */
static int check_long_path_case(void) {
  static char path[1400], want[600];
  const char *log = "";
  size_t n;
  int i, status;
  pid_t pid;

  strcpy(path, "/tmp/long");
  if (mkdir(path, 0755) != 0)
    die("mkdir /tmp/long");
  for (i = 0; i < 5; i++) {
    n = strlen(path);
    path[n] = '/';
    memset(path + n + 1, 'a' + i, 230);
    path[n + 231] = '\0';
    if (mkdir(path, 0755) != 0)
      die("mkdir long path");
  }
  strcat(path, "/x");
  write_file(path, EICAR);

  pid = fork();
  if (pid < 0)
    die("fork(long path case)");
  if (pid == 0) {
    execl(path, path, (char *)NULL);
    sleep(30); /* ENOEXEC: not a program, but av.ko has seen the exec */
    _exit(0);
  }
  if (waitpid(pid, &status, 0) != pid)
    die("waitpid(long path case)");

  n = strlen(path);
  snprintf(want, sizeof(want),
           "event=detected action=kill type=signature path=\"%.100s\\...%s\" "
           "reason=\"signature:EICAR-Test-File\" pid=%d dev=",
           path, path + n - 196, (int)pid);
  for (i = 0; i < 50; i++) {
    log = read_kernel_log();
    if (strstr(log, want))
      break;
    usleep(100 * 1000);
  }
  if (i < 50 && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL)
    return 0;
  outmsg("QEMU_TEST: FAIL: long path case: status 0x%x, expected a kill and "
         "this in the log: %s\n",
         status, want);
  return 1;
}

/* mq_unlink() reaches security_inode_unlink() without security_path_unlink().
 * Before the first real unlink, that must not make av.ko report the path hook
 * as dead. Run right after the module is loaded; returns nonzero on failure. */
static int check_no_false_dead_hook(void) {
  /* As small as possible: av.ko's open hook can keep a queue alive for a
   * moment, and a few default-sized ones reach RLIMIT_MSGQUEUE. */
  struct mq_attr attr = {.mq_maxmsg = 1, .mq_msgsize = 1};
  int i;

  for (i = 0; i < 40; i++) {
    long fd = syscall(SYS_mq_open, "avq", O_CREAT | O_RDWR, 0600, &attr);

    if (fd < 0)
      die("mq_open (CONFIG_POSIX_MQUEUE)");
    close((int)fd);
    if (syscall(SYS_mq_unlink, "avq") != 0)
      die("mq_unlink");
  }
  if (strstr(read_kernel_log(), "never fires")) {
    outmsg("QEMU_TEST: FAIL: mq_unlink() alone made av.ko report a path hook "
           "as dead\n");
    return 1;
  }
  return 0;
}

/* Bursts of file operations by one process, each long enough to trip the
 * bulk-modification heuristics if av.ko counts it. Two run in a chroot whose
 * root lies under a "/.cache/" directory: cache paths are exempt from the
 * counters, but the caller's own names have no such part. */
#define BURST_ROOT "/tmp/.cache/rootfs"
#define BURST 150

static int burst_rename(int i) {
  char from[32], to[32];

  snprintf(from, sizeof(from), "/f%d", i);
  snprintf(to, sizeof(to), "/f%d.crypt", i);
  return rename(from, to);
}

static int burst_write(int i) {
  char name[32];
  int fd;

  snprintf(name, sizeof(name), "/f%d", i);
  fd = open(name, O_WRONLY);
  return fd < 0 ? -1 : close(fd);
}

static int burst_symlinks(int i) {
  char name[32];
  int fd;

  /* All of them lead to one file. */
  snprintf(name, sizeof(name), "/l%d", i);
  fd = open(name, O_WRONLY);
  return fd < 0 ? -1 : close(fd);
}

static int burst_tmpfile(int i) {
  int fd = open("/", O_TMPFILE | O_RDWR, 0600);

  (void)i;
  return fd < 0 ? -1 : close(fd);
}

/* The kernel opens a file of its own for each queue, but the program has not
 * written to any file. */
static int burst_mqueues(int i) {
  struct mq_attr attr = {.mq_maxmsg = 1, .mq_msgsize = 1};
  char name[32];
  mqd_t q;

  snprintf(name, sizeof(name), "/q%d", i);
  q = mq_open(name, O_CREAT | O_RDWR, 0600, &attr);
  return q == (mqd_t)-1 || mq_close(q) != 0 ? -1 : mq_unlink(name);
}

static int check_bursts(void) {
  static const struct {
    const char *what;
    int (*op)(int i);
    const char *root;
    const char *reason; /* expected in the kill line; NULL: must survive */
  } bursts[] = {
      {"write burst", burst_write, "/tmp/burst", "ransomware pattern)"},
      {"chroot write burst", burst_write, BURST_ROOT, "ransomware pattern)"},
      {"chroot rename burst", burst_rename, BURST_ROOT, "encryption pass)"},
      {"control: burst of O_TMPFILE opens", burst_tmpfile, "/tmp/burst", NULL},
      {"control: burst of writes to one file", burst_symlinks, "/tmp/burst",
       NULL},
      {"control: burst of message queues", burst_mqueues, "/tmp/burst", NULL},
  };
  char path[64], needle[128];
  int code, sig, failed = 0;
  size_t b;
  pid_t pid;
  int i;

  if ((mkdir("/tmp/.cache", 0755) != 0 && errno != EEXIST) ||
      (mkdir(BURST_ROOT, 0755) != 0 && errno != EEXIST) ||
      (mkdir("/tmp/burst", 0755) != 0 && errno != EEXIST))
    die("mkdir for the bursts");
  for (i = 0; i < BURST; i++) {
    snprintf(path, sizeof(path), BURST_ROOT "/f%d", i);
    write_file(path, "x");
    snprintf(path, sizeof(path), "/tmp/burst/f%d", i);
    write_file(path, "x");
    snprintf(path, sizeof(path), "/tmp/burst/l%d", i);
    if (symlink("f0", path) != 0)
      die("symlink for the bursts");
  }
  for (b = 0; b < sizeof(bursts) / sizeof(bursts[0]); b++) {
    int want = bursts[b].reason != NULL, killed, logged = 0;

    pid = fork();
    if (pid < 0)
      die("fork(burst)");
    if (pid == 0) {
      if (chroot(bursts[b].root) != 0 || chdir("/") != 0)
        _exit(44);
      for (i = 0; i < BURST; i++) {
        if (bursts[b].op(i) != 0)
          _exit(45);
      }
      if (want)
        await_kill();
      usleep(1500 * 1000); /* long enough for a wrong kill to land */
      _exit(43);
    }
    if (!wait_for_exit(pid, 15000, &code, &sig))
      sig = 0; /* timed out: not av.ko's kill */
    killed = sig == SIGKILL;
    if (want) {
      snprintf(needle, sizeof(needle), "%s\" pid=%d\n", bursts[b].reason,
               (int)pid);
      logged = strstr(read_kernel_log(), needle) != NULL;
    }
    outmsg("QEMU_TEST: route case (%s) -> %s (exit=%d sig=%d)\n",
           bursts[b].what, killed ? "killed" : "not killed", code, sig);
    if (killed != want || logged != want || (!killed && code != 43)) {
      outmsg("QEMU_TEST: FAIL: route case (%s): expected %s; kill line %s, "
             "exit %d (43 = survived, 44 = setup broke, 45 = a call failed)\n",
             bursts[b].what, want ? "a kill" : "no kill",
             logged ? "logged" : "not logged", code);
      failed = 1;
    }
  }
  return failed;
}

int main(int argc, char *const argv[]) {
  if (argc > 1 && !strcmp(argv[1], "--clean-marker")) {
    _exit(42);
  }
  /* Child halves of the self-delete cases below, run as a COPY of this
   * binary. Each blocks until the parent writes one byte to fd 3 (it
   * does so once av.ko has recorded this exec), does its one deletion,
   * then lingers so the kernel's asynchronous self-delete kill has time
   * to land. Exit 43 means it was NOT killed; 44 (sync read), 45 (the
   * deletion failed) and 46 (an exec that should fail did not) mean the
   * helper itself broke.
   *
   * --self-unlink <path>: unlink(path). */
  if (argc > 2 && !strcmp(argv[1], "--self-unlink")) {
    char c;

    if (read(3, &c, 1) != 1)
      _exit(44);
    if (unlink(argv[2]) != 0)
      _exit(45);
    sleep(5);
    _exit(43);
  }
  /* --self-unlink-early <path>: unlink(path) (this image) straight
   * away, before waiting on fd 3, while av.ko's exec work item is parked
   * by av_toctou_test_delay_ms - so the deletion lands before av.ko has
   * recorded anything for this exec, and d_path() later renders it with
   * the " (deleted)" suffix. */
  if (argc > 2 && !strcmp(argv[1], "--self-unlink-early")) {
    char c;

    if (unlink(argv[2]) != 0)
      _exit(45);
    if (read(3, &c, 1) != 1)
      _exit(44);
    sleep(5);
    _exit(43);
  }
  /* --self-unlink-thread <path>: a second thread does unlink(path) and
   * exits at once; the rest of the process lives on. */
  if (argc > 2 && !strcmp(argv[1], "--self-unlink-thread")) {
    pthread_t t;
    char c;

    if (read(3, &c, 1) != 1)
      _exit(44);
    if (pthread_create(&t, NULL, unlink_and_exit_thread, argv[2]) != 0)
      _exit(44);
    sleep(5);
    _exit(43);
  }
  /* --self-rename <from> <to>: rename(from, to), replacing <to>. */
  if (argc > 3 && !strcmp(argv[1], "--self-rename")) {
    char c;

    if (read(3, &c, 1) != 1)
      _exit(44);
    if (rename(argv[2], argv[3]) != 0)
      _exit(45);
    sleep(5);
    _exit(43);
  }
  /* --self-move-unlink <from> <to>: rename(from, to) onto a free name,
   * then unlink(to). */
  if (argc > 3 && !strcmp(argv[1], "--self-move-unlink")) {
    char c;

    if (read(3, &c, 1) != 1)
      _exit(44);
    if (rename(argv[2], argv[3]) != 0 || unlink(argv[3]) != 0)
      _exit(45);
    sleep(5);
    _exit(43);
  }
  /* --self-badexec-unlink <bad> <path>: execv(bad), which must fail
   * with ENOEXEC after the kernel has already opened and checked <bad>,
   * then unlink(path). */
  if (argc > 3 && !strcmp(argv[1], "--self-badexec-unlink")) {
    char *const bargv[] = {argv[2], NULL};
    char c;

    if (read(3, &c, 1) != 1)
      _exit(44);
    execv(argv[2], bargv);
    if (errno != ENOEXEC)
      _exit(46);
    if (unlink(argv[3]) != 0)
      _exit(45);
    sleep(5);
    _exit(43);
  }
  /* Child halves of the fail-closed successor cases (#102 review), see
   * run_fc_successor(). Each execs <path> --fc-linger straight away, while
   * av.ko's work item for THIS exec is still parked by
   * av_toctou_test_delay_ms; --fc-linger then waits to be killed by its
   * own exec's no-verdict.
   *   --fc-exec-next <path>         from the main thread
   *   --fc-exec-bad <path> <bad>    the same, after a failed exec of <bad>
   *   --fc-exec-thread <path>       from a second thread
   * 47: the exec of <path> failed. 46: that of <bad> did not fail as it
   * should. 45: no thread. 43: not killed. */
  if (argc > 2 && !strcmp(argv[1], "--fc-exec-next"))
    fc_exec_linger(argv[2]);
  if (argc > 3 && !strcmp(argv[1], "--fc-exec-bad")) {
    char *const bargv[] = {argv[3], NULL};

    execv(argv[3], bargv);
    if (errno != ENOEXEC)
      _exit(46);
    fc_exec_linger(argv[2]);
  }
  if (argc > 2 && !strcmp(argv[1], "--fc-exec-thread")) {
    pthread_t th;

    if (pthread_create(&th, NULL, fc_exec_linger, argv[2]) != 0)
      _exit(45);
    for (;;)
      pause(); /* the thread's exec ends this one */
  }
  if (argc > 1 && !strcmp(argv[1], "--fc-linger")) {
    sleep(10);
    _exit(43);
  }
  if (argc > 1 && !strcmp(argv[1], "--linger")) {
    struct timespec ts = {.tv_sec = 20, .tv_nsec = 0};

    /* The byte says "exec committed and main() is running" - the
     * parent swaps the path only after reading it. */
    if (write(3, "x", 1) != 1)
      _exit(44);
    close(3);
    nanosleep(&ts, NULL);
    _exit(43);
  }

  /* ---- pid 1 setup ---- */
  if (mount("proc", "/proc", "proc", 0, NULL) != 0)
    die("mount /proc");
  /* CONFIG_DEVTMPFS_MOUNT already auto-mounts /dev before init runs -
   * EBUSY here just means that already happened, not a real failure. */
  if (mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) != 0 && errno != EBUSY)
    die("mount /dev");
  if (mount("tmpfs", "/tmp", "tmpfs", 0, NULL) != 0)
    die("mount /tmp");
  /* sysfs: the exec-time TOCTOU case below toggles av.ko's test-only
   * window knob through /sys/module/av/parameters. The initramfs may not
   * ship a /sys dir, and the rootfs is writable, so create the mountpoint
   * if needed. EEXIST just means it was already there. */
  if (mkdir("/sys", 0755) != 0 && errno != EEXIST)
    die("mkdir /sys");
  if (mount("sysfs", "/sys", "sysfs", 0, NULL) != 0 && errno != EBUSY)
    die("mount /sys");

  outmsg("QEMU_TEST: init started\n");

  /* ---- load av.ko (init_module(2) directly - no insmod binary) ---- */
  {
    int fd = open("/av.ko", O_RDONLY);
    struct stat st;
    void *image;

    if (fd < 0)
      die("open /av.ko");
    if (fstat(fd, &st) != 0)
      die("fstat /av.ko");
    /* st_size is attacker-influenced only in the sense that /av.ko comes
     * from the test initramfs we built ourselves, but validating it here
     * costs nothing and keeps a truncated/corrupt image from turning into
     * a huge malloc or a short read passed to init_module as if whole. */
    if (!S_ISREG(st.st_mode))
      die("/av.ko not a regular file");
    if (st.st_size <= 0 || st.st_size > (off_t)(32 * 1024 * 1024))
      die("/av.ko size out of bounds");
    image = malloc((size_t)st.st_size);
    if (!image)
      die("malloc for module image");
    {
      size_t remaining = (size_t)st.st_size;
      char *p = image;
      while (remaining > 0) {
        ssize_t n = read(fd, p, remaining);
        if (n < 0)
          die("read /av.ko");
        if (n == 0)
          die("read /av.ko: short read");
        p += n;
        remaining -= (size_t)n;
      }
    }
    close(fd);

    if (syscall(SYS_init_module, image, (unsigned long)st.st_size, "") != 0)
      die("init_module(av.ko)");
    free(image);
  }
  outmsg("QEMU_TEST: av.ko loaded\n");

  if (check_no_false_dead_hook()) {
    poweroff_now();
    return 1;
  }

  /* ---- clean-file check: exec ourselves with --clean-marker, must
   * exit(42) normally, not be killed ---- */
  {
    int killed, exited, code;
    run_and_wait("/init", "--clean-marker", &killed, &exited, &code);
    if (killed) {
      outmsg("QEMU_TEST: FAIL: clean-marker exec was killed (false "
             "positive)\n");
      poweroff_now();
      return 1;
    }
    if (!exited || code != 42) {
      outmsg("QEMU_TEST: FAIL: clean-marker exec exited unexpectedly "
             "(exited=%d code=%d)\n",
             exited, code);
      poweroff_now();
      return 1;
    }
  }
  outmsg("QEMU_TEST: clean-file check passed\n");

  /* ---- EICAR check: must be killed with SIGKILL, and dmesg must
   * show the structured detection line ---- */
  {
    int killed, exited, code;

    write_file("/tmp/eicar.com", EICAR);
    run_and_wait("/tmp/eicar.com", NULL, &killed, &exited, &code);

    if (!killed) {
      outmsg("QEMU_TEST: FAIL: EICAR exec was NOT killed by SIGKILL "
             "(exited=%d code=%d)\n",
             exited, code);
      outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
      poweroff_now();
      return 1;
    }

    {
      char *log = read_kernel_log();
      if (!strstr(log, "event=detected") || !strstr(log, "action=kill") ||
          !strstr(log, "type=signature") ||
          !strstr(log, "path=\"/tmp/eicar.com\"")) {
        outmsg("QEMU_TEST: FAIL: EICAR was killed but dmesg is missing the "
               "expected structured detection line\n");
        outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", log);
        poweroff_now();
        return 1;
      }
    }
  }
  outmsg("QEMU_TEST: EICAR detection check passed\n");

  if (check_long_path_case()) {
    outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
    poweroff_now();
    return 1;
  }
  outmsg("QEMU_TEST: long path check passed\n");

  /* ---- Regression case: cold-pathname exec ----
   * cold_launcher.c is a dedicated, separate binary specifically so
   * the pathname it hands execve() is on a genuinely cold page: its
   * own header comment explains why init.c cannot offer that
   * guarantee itself, and the block comment at the top of this file
   * explains why a cold page no longer bypasses anything.
   *
   * Unlike the EICAR check above, nothing here touches the pathname
   * before exec - that is the whole point. Post-#94 the hook probes
   * the kernel's own exec path and hashes the pinned bprm->file, so
   * the exec must be detected and killed just like the warm one. A
   * surviving cold exec now means exec-time detection regressed. */
  {
    int killed, exited, code;
    char *log;

    write_file("/tmp/eicar_cold.com", EICAR);
    run_and_wait("/cold_launcher", NULL, &killed, &exited, &code);

    /* Rule out a broken harness before interpreting the outcome either
     * way. Exactly two shapes are meaningful: SIGKILL (the kill beat
     * the process), or cold_launcher.c's own `return 1` after its inner
     * execve() fails ENOEXEC (it exited first). Anything else - notably
     * code 127, run_and_wait's OWN outer execv() failing because
     * /cold_launcher is missing or non-executable in the initramfs -
     * says nothing about av/main.c, so it is reported as a harness
     * defect rather than folded into the detection verdict below. */
    if (!killed && !(exited && code == 1)) {
      outmsg("QEMU_TEST: FAIL: cold-pathname case is broken - "
             "/cold_launcher exited unexpectedly (exited=%d code=%d, not "
             "killed). Expected either a SIGKILL or its own exit code 1; "
             "code 127 means /cold_launcher is missing or non-executable "
             "in the initramfs. This is a defect in this harness, not in "
             "the exec hook it is aimed at.\n",
             exited, code);
      outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
      poweroff_now();
      return 1;
    }

    /* The dmesg verdict line, not the SIGKILL, is what this asserts.
     * The kill is workqueue-deferred, so whether it beats
     * cold_launcher.c's own exit is a separate race (that is what its
     * trailing usleep() is for) and says nothing about whether the
     * cold exec was scanned; a SIGKILL from anything other than av.ko
     * would also read as a successful detection. The substring is
     * contiguous in av_kill()'s format string and names the inner exec
     * specifically, so the EICAR check's own kill line above cannot
     * satisfy it. The path cannot pick up d_path()'s " (deleted)"
     * suffix here: nothing unlinks or renames /tmp/eicar_cold.com. */
    log = read_kernel_log();
    {
      const int detected =
          strstr(log, "action=kill type=signature "
                      "path=\"/tmp/eicar_cold.com\"") != NULL;

      if (!detected) {
        outmsg("QEMU_TEST: FAIL: the cold-pathname exec was NOT detected "
               "(killed=%d dmesg-kill-line=%d exited=%d code=%d). Since "
               "the exec hook moved onto the kernel's own exec path (#94) "
               "it hashes the pinned bprm->file and never reads the "
               "pathname from userspace, so a cold page cannot excuse "
               "this: either exec-time detection regressed, or the hook "
               "is not registered at all - av.ko logs 'exec hook "
               "registered on <symbol>' at insmod, and logs every "
               "candidate it could not probe. Do not relax this check "
               "to make it pass.\n",
               killed, detected, exited, code);
        outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", log);
        poweroff_now();
        return 1;
      }
      outmsg("QEMU_TEST: cold-pathname exec detected on a guaranteed-cold "
             "pathname page (killed=%d exited=%d code=%d) - issue #2's "
             "cold-page bypass stays closed\n",
             killed, exited, code);
    }
  }
  /* Fixed marker, separate from the line above (which carries run
   * detail): qemu-boot-test.yml greps for exactly this so the case
   * cannot be deleted or #if'd out of here and still produce a green
   * PASS. Same pattern as the TOCTOU and #48 cases below. */
  outmsg("QEMU_TEST: cold-pathname regression check passed\n");

  /* ---- regression cases: self-delete detection (#230) ----
   * av.ko kills a process that unlinks the directory entry it was
   * exec'd from, or renames another file over it. The decision is made
   * in kprobes on security_inode_unlink()/security_inode_rename(), by
   * comparing the dentry the kernel resolved for the deletion against
   * the one this process was exec'd from (see struct av_exec_ident in
   * av/behavior.c). It used to compare path strings, which every
   * spelling of the name the kernel resolves differently - directory
   * symlinks, "..", bind mounts, /proc/<pid>/cwd - could defeat in one
   * direction or the other; cases A-M and P below are each one of
   * those spellings.
   *
   * All of these wait until av.ko's exec worker has recorded the exec
   * before deleting. Kills must carry the expected reason; non-kills
   * must exit 43 (the helper ran and survived), so a broken helper
   * cannot pass for a correct non-kill. */
  {
    static const struct {
      const char *name;     /* /tmp/sd_real/<name> is the image */
      const char *exec;     /* the name it is exec'd by */
      const char *recorded; /* d_path() av.ko logs for it */
      const char *link;     /* hard link to make to the image, or NULL */
      const char *mode;
      const char *arg2, *arg3;
      const char *reason; /* expected kill reason, NULL = not killed */
      const char *survivor; /* must still exist afterwards, or NULL */
      const char *what;
    } cases[] = {
        {"a", "/tmp/sd_alias/a", "/tmp/sd_real/a", NULL, "--self-unlink",
         "/tmp/sd_alias/a", NULL, "self-deleting binary", NULL,
         "exec via dir symlink, unlink via it"},
        {"b", "/tmp/sd_alias/b", "/tmp/sd_real/b", NULL, "--self-unlink",
         "/tmp/sd_real/b", NULL, "self-deleting binary", NULL,
         "exec via dir symlink, unlink via real dir"},
        {"c", "/tmp/sd_alias/c", "/tmp/sd_real/c", NULL, "--self-unlink",
         "/tmp/sd_real/c_other", NULL, NULL, "/tmp/sd_real/c",
         "control: unlink an unrelated file"},
        {"i", "/tmp/sd_real/i", "/tmp/sd_real/i", NULL, "--self-unlink",
         "/tmp/sd_alias/i", NULL, "self-deleting binary", NULL,
         "exec via real dir, unlink via dir symlink"},
        {"j", "/tmp/sd_real/j", "/tmp/sd_real/j", NULL, "--self-unlink",
         "/proc/self/cwd/tmp/sd_real/j", NULL, "self-deleting binary", NULL,
         "unlink via /proc/self/cwd"},
        {"k", "/tmp/sd_real/k", "/tmp/sd_real/k", "/tmp/sd_real/k_link",
         "--self-unlink", "/tmp/sd_real/k_link", NULL, NULL,
         "/tmp/sd_real/k", "hard link: unlink the OTHER name"},
        {"l", "/tmp/sd_real/l", "/tmp/sd_real/l", "/tmp/sd_real/l_keep",
         "--self-unlink", "/tmp/sd_real/l", NULL, "self-deleting binary",
         "/tmp/sd_real/l_keep", "hard link: unlink the exec'd name"},
        {"m", "/tmp/sd_bind/m", "/tmp/sd_bind/m", NULL, "--self-unlink",
         "/tmp/sd_real/m", NULL, "self-deleting binary", NULL,
         "exec via bind mount, unlink via original"},
        {"n", "/tmp/sd_real/n", "/tmp/sd_real/n", NULL, "--self-rename",
         "/tmp/sd_real/n_decoy", "/tmp/sd_real/n", "self-overwriting binary",
         NULL, "rename a decoy over own image"},
        {"o", "/tmp/sd_real/o", "/tmp/sd_real/o", NULL, "--self-rename",
         "/tmp/sd_real/o_decoy", "/tmp/sd_real/o_other", NULL,
         "/tmp/sd_real/o", "control: rename a decoy over an unrelated file"},
        {"p", "/tmp/sd_real/p", "/tmp/sd_real/p", NULL, "--self-move-unlink",
         "/tmp/sd_real/p", "/tmp/sd_alias/p_moved", "self-deleting binary",
         NULL, "rename own image away, unlink the new name"},
        {"q", "/tmp/sd_real/q", "/tmp/sd_real/q", NULL,
         "--self-badexec-unlink", "/tmp/sd_real/q_bad", "/tmp/sd_real/q",
         "self-deleting binary", NULL,
         "failed execve() of another file, then unlink own image"},
        {"thr", "/tmp/sd_real/thr", "/tmp/sd_real/thr", NULL,
         "--self-unlink-thread", "/tmp/sd_real/thr", NULL,
         "self-deleting binary", NULL, "unlink by a thread that then exits"},
    };
    /* Filesystem effects the kill reason alone does not prove: a reason
     * shows a hook reported a match, not that the operation went
     * through. Looked up by case name; cases not listed have none. */
    static const struct {
      const char *name;
      const char *gone;     /* must NOT exist afterwards, or NULL */
      const char *holds;    /* must exist afterwards ... */
      const char *holds_txt; /* ... holding exactly this, or NULL */
    } effects[] = {
        {"n", "/tmp/sd_real/n_decoy", "/tmp/sd_real/n", "decoy\n"},
        {"p", "/tmp/sd_alias/p_moved", NULL, NULL},
    };
    int failed = 0;

    if (mkdir("/tmp/sd_real", 0755) != 0)
      die("mkdir /tmp/sd_real");
    if (symlink("/tmp/sd_real", "/tmp/sd_alias") != 0)
      die("symlink /tmp/sd_alias");
    if (mkdir("/tmp/sd_bind", 0755) != 0)
      die("mkdir /tmp/sd_bind");
    if (mount("/tmp/sd_real", "/tmp/sd_bind", NULL, MS_BIND, NULL) != 0)
      die("bind mount /tmp/sd_real on /tmp/sd_bind");
    write_file("/tmp/sd_real/c_other", "not the executable\n");
    write_file("/tmp/sd_real/n_decoy", "decoy\n");
    write_file("/tmp/sd_real/o_decoy", "decoy\n");
    write_file("/tmp/sd_real/o_other", "not the executable\n");
    /* No ELF magic, no "#!": every binfmt declines it with ENOEXEC,
     * after security_bprm_check() has already seen it. */
    write_file("/tmp/sd_real/q_bad", "not an executable format\n");

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
      char real[64];
      int code, sig, saw_record, killed;
      pid_t child;
      struct stat st;

      snprintf(real, sizeof(real), "/tmp/sd_real/%s", cases[i].name);
      copy_file("/init", real);
      if (cases[i].link && link(real, cases[i].link) != 0)
        die("link self-delete case image");
      killed = run_self_delete_case(cases[i].exec, cases[i].mode,
                                    cases[i].arg2, cases[i].arg3,
                                    cases[i].recorded, NULL, &code, &sig,
                                    &saw_record, &child);
      outmsg("QEMU_TEST: self-delete case %s (%s): exec %s, %s %s%s%s -> "
             "%s (exit=%d sig=%d, exec record %s)\n",
             cases[i].name, cases[i].what, cases[i].exec, cases[i].mode,
             cases[i].arg2, cases[i].arg3 ? " " : "",
             cases[i].arg3 ? cases[i].arg3 : "",
             killed ? "killed" : "not killed", code, sig,
             saw_record ? "seen" : "not seen in log");
      if (!saw_record) {
        /* Without the record the deletion may have run before the
         * exec worker - not the ordering these cases are about. */
        outmsg("QEMU_TEST: FAIL: self-delete case %s never logged its "
               "exec record\n",
               cases[i].name);
        failed = 1;
      } else if (killed != (cases[i].reason != NULL)) {
        outmsg("QEMU_TEST: FAIL: self-delete case %s expected %s\n",
               cases[i].name, cases[i].reason ? "a kill" : "no kill");
        failed = 1;
      } else if (!killed && code != 43) {
        outmsg("QEMU_TEST: FAIL: self-delete case %s exited %d, not 43 - "
               "the helper itself broke (44 = sync read, 45 = the "
               "deletion, 46 = exec did not fail with ENOEXEC)\n",
               cases[i].name, code);
        failed = 1;
      } else if (killed && !saw_kill_reason(child, cases[i].reason)) {
        outmsg("QEMU_TEST: FAIL: self-delete case %s was killed but dmesg "
               "has no reason=\"%s ...\" pid=%d line\n",
               cases[i].name, cases[i].reason, (int)child);
        failed = 1;
      } else if (cases[i].survivor && stat(cases[i].survivor, &st) != 0) {
        outmsg("QEMU_TEST: FAIL: self-delete case %s removed %s, which "
               "the case needs to survive\n",
               cases[i].name, cases[i].survivor);
        failed = 1;
      } else {
        for (size_t e = 0; e < sizeof(effects) / sizeof(effects[0]); e++) {
          if (strcmp(effects[e].name, cases[i].name) != 0)
            continue;
          if (effects[e].gone && lstat(effects[e].gone, &st) == 0) {
            outmsg("QEMU_TEST: FAIL: self-delete case %s left %s in place - "
                   "the deletion did not happen\n",
                   cases[i].name, effects[e].gone);
            failed = 1;
          } else if (effects[e].holds &&
                     !file_holds(effects[e].holds, effects[e].holds_txt)) {
            outmsg("QEMU_TEST: FAIL: self-delete case %s: %s does not hold "
                   "the expected content - the rename did not replace it\n",
                   cases[i].name, effects[e].holds);
            failed = 1;
          }
        }
      }
    }
    /* av.ko keeps the exec'd dentry only as a compared cookie, never a
     * reference. This checks the mount half of that: a leaked vfsmount
     * (or struct path) reference on /tmp/sd_bind makes this umount
     * -EBUSY. It cannot see a leaked dentry reference - that does not
     * pin the bind mount, and /tmp still owns the superblock - which
     * would only surface as a "busy inodes" report when the last mount
     * of that superblock shuts down. The exec worker's own file
     * reference is dropped just after it logs the record, so allow it a
     * moment. */
    if (!failed) {
      int tries = 0;

      while (umount2("/tmp/sd_bind", 0) != 0) {
        if (errno != EBUSY || ++tries >= 40) {
          outmsg("QEMU_TEST: FAIL: umount /tmp/sd_bind after the "
                 "self-delete cases (a mount reference may have leaked): "
                 "%s\n",
                 strerror(errno));
          failed = 1;
          break;
        }
        {
          struct timespec ts = {.tv_sec = 0, .tv_nsec = 50 * 1000 * 1000L};
          nanosleep(&ts, NULL);
        }
      }
    }
    /* D/E: the image unlinked as the child's first syscall, before
     * av.ko's exec worker has run at all - the knob parks it, and the
     * " (deleted)" suffix on its eventual record proves the unlink came
     * first (a run without it is retried, never counted). The identity
     * the unlink is matched against is committed during execve() itself
     * (setup_new_exec()), so this is still a kill. When
     * self-delete matching compared path strings recorded by that
     * worker, this ordering had to be handled separately (CodeRabbit on
     * #110).
     *
     *   D: exec via the dir symlink, unlink via it    -> killed
     *   E: exec via the dir symlink, unlink via real dir -> killed */
    if (!failed) {
      static const struct {
        const char *name;
        const char *unlink;
      } early[] = {
          {"d", "/tmp/sd_alias/d"},
          {"e", "/tmp/sd_real/e"},
      };

      write_param_int(TOCTOU_DELAY_PARAM, SELF_DELETE_EARLY_DELAY_MS);
      for (size_t i = 0; i < sizeof(early) / sizeof(early[0]); i++) {
        char real[64], alias[64], recorded[80];
        int code, sig, saw_record, killed;
        pid_t child;

        snprintf(real, sizeof(real), "/tmp/sd_real/%s", early[i].name);
        snprintf(alias, sizeof(alias), "/tmp/sd_alias/%s", early[i].name);
        snprintf(recorded, sizeof(recorded), "%s (deleted)", real);
        for (int attempt = 0; attempt < SELF_DELETE_EARLY_ATTEMPTS;
             attempt++) {
          copy_file("/init", real);
          killed = run_self_delete_case(alias, "--self-unlink-early",
                                        early[i].unlink, NULL, recorded, NULL,
                                        &code, &sig, &saw_record, &child);
          if (saw_record)
            break;
          outmsg("QEMU_TEST: self-delete case %s attempt %d: no \"%s\" "
                 "record, retrying\n",
                 early[i].name, attempt + 1, recorded);
        }
        outmsg("QEMU_TEST: self-delete case %s (unlinked before the exec "
               "worker ran): exec %s, unlink %s -> %s (exit=%d sig=%d, "
               "\"(deleted)\" record %s)\n",
               early[i].name, alias, early[i].unlink,
               killed ? "killed" : "not killed", code, sig,
               saw_record ? "seen" : "not seen in log");
        if (!saw_record) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s never logged the "
                 "\"%s\" record in %d attempts - the unlink-before-record "
                 "ordering it tests was not reached\n",
                 early[i].name, recorded, SELF_DELETE_EARLY_ATTEMPTS);
          failed = 1;
        } else if (!killed) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s expected a kill%s\n",
                 early[i].name,
                 code == 45 ? " (helper's unlink failed)" : "");
          failed = 1;
        } else if (!saw_kill_reason(child, "self-deleting binary")) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s was killed but dmesg "
                 "has no reason=\"self-deleting binary ...\" pid=%d line\n",
                 early[i].name, (int)child);
          failed = 1;
        }
      }
      write_param_int(TOCTOU_DELAY_PARAM, 0);
    }
    /* F: exec through a symlink to the FILE (/tmp/sd_flink/f ->
     * /tmp/sd_real/f, /tmp/sd_flink a real directory), then unlink that
     * symlink -> NOT killed: it removes the symlink, not the image. A
     * path-string match on "same final name" killed here (CodeRabbit on
     * x86 #229); the symlink's own dentry never matches the image's. */
    if (!failed) {
      int code, sig, saw_record, killed;
      pid_t child;

      if (mkdir("/tmp/sd_flink", 0755) != 0)
        die("mkdir /tmp/sd_flink");
      copy_file("/init", "/tmp/sd_real/f");
      if (symlink("/tmp/sd_real/f", "/tmp/sd_flink/f") != 0)
        die("symlink /tmp/sd_flink/f");
      killed = run_self_delete_case("/tmp/sd_flink/f", "--self-unlink",
                                    "/tmp/sd_flink/f", NULL, "/tmp/sd_real/f",
                                    NULL, &code, &sig, &saw_record, &child);
      outmsg("QEMU_TEST: self-delete case f (file symlink, same name): "
             "exec /tmp/sd_flink/f, unlink /tmp/sd_flink/f -> %s "
             "(exit=%d sig=%d, exec record %s)\n",
             killed ? "killed" : "not killed", code, sig,
             saw_record ? "seen" : "not seen in log");
      if (!saw_record || killed || code != 43) {
        outmsg("QEMU_TEST: FAIL: self-delete case f expected a seen exec "
               "record, no kill and exit 43 (44 = sync read, 45 = "
               "unlink)\n");
        failed = 1;
      }
    }
    /* G: exec through a directory alias, then point the alias somewhere
     * else before unlinking through it -> NOT killed. /tmp/sd_ralias ->
     * /tmp/sd_real at exec; once the record exists the parent re-points
     * the alias at /tmp/sd_other, which holds its own "g", and the
     * child's unlink removes that one. The unlink spelling is the same
     * as the exec's, which a path-string match killed on (CodeRabbit on
     * #229); the dentry it resolves to now is a different one. */
    if (!failed) {
      int code, sig, saw_record, killed;
      pid_t child;
      struct stat st;

      if (mkdir("/tmp/sd_other", 0755) != 0)
        die("mkdir /tmp/sd_other");
      if (symlink("/tmp/sd_real", "/tmp/sd_ralias") != 0)
        die("symlink /tmp/sd_ralias");
      copy_file("/init", "/tmp/sd_real/g");
      copy_file("/init", "/tmp/sd_other/g");
      killed = run_self_delete_case("/tmp/sd_ralias/g", "--self-unlink",
                                    "/tmp/sd_ralias/g", NULL,
                                    "/tmp/sd_real/g", retarget_sd_ralias,
                                    &code, &sig, &saw_record, &child);
      outmsg("QEMU_TEST: self-delete case g (alias retargeted after exec): "
             "exec /tmp/sd_ralias/g, alias -> /tmp/sd_other, unlink "
             "/tmp/sd_ralias/g -> %s (exit=%d sig=%d, exec record %s)\n",
             killed ? "killed" : "not killed", code, sig,
             saw_record ? "seen" : "not seen in log");
      if (!saw_record || killed || code != 43) {
        outmsg("QEMU_TEST: FAIL: self-delete case g expected a seen exec "
               "record, no kill and exit 43 (44 = sync read, 45 = "
               "unlink)\n");
        failed = 1;
      } else if (stat("/tmp/sd_real/g", &st) != 0 ||
                 stat("/tmp/sd_other/g", &st) == 0) {
        outmsg("QEMU_TEST: FAIL: self-delete case g's unlink did not "
               "remove /tmp/sd_other/g and leave /tmp/sd_real/g - the "
               "retarget did not take effect\n");
        failed = 1;
      }
    }
    /* H: exec through a directory symlink, then unlink through that
     * symlink followed by ".." -> NOT killed. /tmp/sd_hx/link ->
     * /tmp/sd_hy/sub; the child execs /tmp/sd_hx/link/h and unlinks
     * /tmp/sd_hx/link/../link/h. That collapses lexically to the exec's
     * own spelling, but the kernel follows the link before the "..", so
     * the unlink removes /tmp/sd_hy/link/h and the image is untouched
     * (CodeRabbit on x86 #229). */
    if (!failed) {
      int code, sig, saw_record, killed;
      pid_t child;
      struct stat st;

      if (mkdir("/tmp/sd_hx", 0755) != 0 || mkdir("/tmp/sd_hy", 0755) != 0 ||
          mkdir("/tmp/sd_hy/sub", 0755) != 0 ||
          mkdir("/tmp/sd_hy/link", 0755) != 0)
        die("mkdir case h dirs");
      if (symlink("/tmp/sd_hy/sub", "/tmp/sd_hx/link") != 0)
        die("symlink /tmp/sd_hx/link");
      copy_file("/init", "/tmp/sd_hy/sub/h");
      copy_file("/init", "/tmp/sd_hy/link/h");
      killed = run_self_delete_case(
          "/tmp/sd_hx/link/h", "--self-unlink", "/tmp/sd_hx/link/../link/h",
          NULL, "/tmp/sd_hy/sub/h", NULL, &code, &sig, &saw_record, &child);
      outmsg("QEMU_TEST: self-delete case h (\"..\" after a dir symlink): "
             "exec /tmp/sd_hx/link/h, unlink /tmp/sd_hx/link/../link/h -> "
             "%s (exit=%d sig=%d, exec record %s)\n",
             killed ? "killed" : "not killed", code, sig,
             saw_record ? "seen" : "not seen in log");
      if (!saw_record || killed || code != 43) {
        outmsg("QEMU_TEST: FAIL: self-delete case h expected a seen exec "
               "record, no kill and exit 43 (44 = sync read, 45 = "
               "unlink)\n");
        failed = 1;
      } else if (stat("/tmp/sd_hy/sub/h", &st) != 0 ||
                 stat("/tmp/sd_hy/link/h", &st) == 0) {
        outmsg("QEMU_TEST: FAIL: self-delete case h's unlink did not "
               "remove /tmp/sd_hy/link/h and leave /tmp/sd_hy/sub/h - the "
               "\"..\" did not resolve physically\n");
        failed = 1;
      }
    }
    /* R/S: a chroot()ed task (CodeRabbit on x86 #229). Root
     * /tmp/sd_j, inside which /tmp/sd_j/alias -> real, so the task's
     * own "/tmp/sd_j/alias/<x>" is the host's
     * /tmp/sd_j/tmp/sd_j/real/<x> - the image. The host's
     * /tmp/sd_j/alias/<x>, the task's "/alias/<x>", is a different
     * file. Each child execs "/tmp/sd_j/alias/<x>" from inside the
     * chroot and unlinks relative to its "/".
     *
     *   R: unlink "alias/r" -> the unrelated host /tmp/sd_j/alias/r ->
     *      NOT killed.
     *   S: unlink "tmp/sd_j/alias/s" -> the image -> killed.
     *
     * #229's path-string keys needed the task's root to tell these
     * apart. Matching the dentry the kernel resolved for the unlink
     * doesn't depend on any spelling, so the root no longer matters. */
    if (!failed) {
      static const struct {
        const char *name, *unlink, *survivor, *gone;
        int expect_kill;
      } jc[] = {
          {"r", "alias/r", "/tmp/sd_j/tmp/sd_j/real/r", "/tmp/sd_j/alias/r",
           0},
          {"s", "tmp/sd_j/alias/s", NULL, "/tmp/sd_j/tmp/sd_j/real/s", 1},
      };

      if (mkdir("/tmp/sd_j", 0755) != 0 || mkdir("/tmp/sd_j/alias", 0755) != 0 ||
          mkdir("/tmp/sd_j/tmp", 0755) != 0 ||
          mkdir("/tmp/sd_j/tmp/sd_j", 0755) != 0 ||
          mkdir("/tmp/sd_j/tmp/sd_j/real", 0755) != 0)
        die("mkdir case r/s dirs");
      if (symlink("real", "/tmp/sd_j/tmp/sd_j/alias") != 0)
        die("symlink /tmp/sd_j/tmp/sd_j/alias");
      for (size_t i = 0; i < sizeof(jc) / sizeof(jc[0]) && !failed; i++) {
        char image[64], exec_in[64], unrelated[64];
        int code, sig, saw_record, killed;
        pid_t child;
        struct stat st;

        snprintf(image, sizeof(image), "/tmp/sd_j/tmp/sd_j/real/%s",
                 jc[i].name);
        snprintf(exec_in, sizeof(exec_in), "/tmp/sd_j/alias/%s", jc[i].name);
        snprintf(unrelated, sizeof(unrelated), "/tmp/sd_j/alias/%s",
                 jc[i].name);
        copy_file("/init", image);
        write_file(unrelated, "not the executable\n");
        sd_chroot_dir = "/tmp/sd_j";
        killed = run_self_delete_case(exec_in, "--self-unlink", jc[i].unlink,
                                      NULL, image, NULL, &code, &sig,
                                      &saw_record, &child);
        sd_chroot_dir = NULL;
        outmsg("QEMU_TEST: self-delete case %s (chroot /tmp/sd_j): exec "
               "%s, unlink %s -> %s (exit=%d sig=%d, exec record %s)\n",
               jc[i].name, exec_in, jc[i].unlink,
               killed ? "killed" : "not killed", code, sig,
               saw_record ? "seen" : "not seen in log");
        if (!saw_record || killed != jc[i].expect_kill) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s expected a seen exec "
                 "record and %s\n",
                 jc[i].name, jc[i].expect_kill ? "a kill" : "no kill");
          failed = 1;
        } else if (!killed && code != 43) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s exited %d, not 43 "
                 "(44 = sync read, 45 = unlink, 125 = chroot)\n",
                 jc[i].name, code);
          failed = 1;
        } else if (killed && !saw_kill_reason(child, "self-deleting binary")) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s was killed but dmesg "
                 "has no reason=\"self-deleting binary ...\" pid=%d line\n",
                 jc[i].name, (int)child);
          failed = 1;
        } else if ((jc[i].survivor && stat(jc[i].survivor, &st) != 0) ||
                   stat(jc[i].gone, &st) == 0) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s's unlink did not "
                 "remove %s%s%s\n",
                 jc[i].name, jc[i].gone,
                 jc[i].survivor ? " and leave " : "",
                 jc[i].survivor ? jc[i].survivor : "");
          failed = 1;
        }
      }
    }
    /* T/U: exec spellings whose lexical key used to be dropped
     * (CodeRabbit on x86 #229). Both must be killed.
     *
     *   T: ".." in the EXEC spelling (case H has it in the unlink).
     *      /tmp/sd_tx/link -> /tmp/sd_ty/sub, so an exec of
     *      /tmp/sd_tx/link/../t runs /tmp/sd_ty/t. The key was checked
     *      collapsed, as /tmp/sd_tx/t, whose directory is not the
     *      image's, and dropped; unlinking the same spelling then
     *      matched neither key.
     *   U: chroot /tmp/sd_u, inside which /tmp/sd_u -> "..", i.e. the
     *      task's own "/". Exec "tmp/sd_u/u" from "/" runs the host's
     *      /tmp/sd_u/u. Its canonical name equals the task-rooted key,
     *      so the key was dropped as redundant, but the unlink of
     *      "tmp/sd_u/u" is /tmp/sd_u/tmp/sd_u/u as this side spells
     *      it, and only the key matches it.
     *
     * Those were #229's path-string keys. Matching the dentry the
     * kernel resolved for the unlink is spelling- and root-independent,
     * so here they just pin that down. */
    if (!failed) {
      static const struct {
        const char *name, *chroot_dir, *exec, *image, *unlink;
      } kc[] = {
          {"t", NULL, "/tmp/sd_tx/link/../t", "/tmp/sd_ty/t",
           "/tmp/sd_tx/link/../t"},
          {"u", "/tmp/sd_u", "tmp/sd_u/u", "/tmp/sd_u/u", "tmp/sd_u/u"},
      };

      if (mkdir("/tmp/sd_tx", 0755) != 0 || mkdir("/tmp/sd_ty", 0755) != 0 ||
          mkdir("/tmp/sd_ty/sub", 0755) != 0 ||
          mkdir("/tmp/sd_u", 0755) != 0 || mkdir("/tmp/sd_u/tmp", 0755) != 0)
        die("mkdir case t/u dirs");
      if (symlink("/tmp/sd_ty/sub", "/tmp/sd_tx/link") != 0)
        die("symlink /tmp/sd_tx/link");
      if (symlink("..", "/tmp/sd_u/tmp/sd_u") != 0)
        die("symlink /tmp/sd_u/tmp/sd_u");
      for (size_t i = 0; i < sizeof(kc) / sizeof(kc[0]) && !failed; i++) {
        int code, sig, saw_record, killed;
        struct stat st;
        pid_t child;

        copy_file("/init", kc[i].image);
        sd_chroot_dir = kc[i].chroot_dir;
        killed = run_self_delete_case(kc[i].exec, "--self-unlink",
                                      kc[i].unlink, NULL, kc[i].image, NULL,
                                      &code, &sig, &saw_record, &child);
        sd_chroot_dir = NULL;
        outmsg("QEMU_TEST: self-delete case %s%s%s%s: exec %s, unlink %s "
               "-> %s (exit=%d sig=%d, exec record %s)\n",
               kc[i].name, kc[i].chroot_dir ? " (chroot " : "",
               kc[i].chroot_dir ? kc[i].chroot_dir : "",
               kc[i].chroot_dir ? ")" : "", kc[i].exec, kc[i].unlink,
               killed ? "killed" : "not killed", code, sig,
               saw_record ? "seen" : "not seen in log");
        if (!saw_record || !killed) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s expected a seen exec "
                 "record and a kill%s\n",
                 kc[i].name,
                 code == 45 ? " (helper's unlink failed)"
                 : code == 125 ? " (chroot failed)"
                               : "");
          failed = 1;
        } else if (!saw_kill_reason(child, "self-deleting binary")) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s was killed but dmesg "
                 "has no reason=\"self-deleting binary ...\" pid=%d line\n",
                 kc[i].name, (int)child);
          failed = 1;
        } else if (stat(kc[i].image, &st) == 0) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s's unlink did not "
                 "remove %s\n",
                 kc[i].name, kc[i].image);
          failed = 1;
        }
      }
    }
    /* V/W: absolute unlinks from inside a chroot (CodeRabbit on #134).
     * Root /tmp/sd_v; each child execs its own "/<x>", the
     * host's /tmp/sd_v/<x>, whose d_path() key is "/tmp/sd_v/<x>".
     *
     *   V: unlink "/tmp/sd_v/v", the host's /tmp/sd_v/tmp/sd_v/v - an
     *      unrelated file whose spelling equals the exec's d_path()
     *      -> NOT killed. #134's string comparison had to be taught
     *      this; matching the exec'd dentry gets it by construction.
     *   W: unlink "/w", its own image -> killed. */
    if (!failed) {
      static const struct {
        const char *name, *exec, *unlink, *survivor, *gone;
        int expect_kill;
      } vc[] = {
          {"v", "/v", "/tmp/sd_v/v", "/tmp/sd_v/v", "/tmp/sd_v/tmp/sd_v/v",
           0},
          {"w", "/w", "/w", NULL, "/tmp/sd_v/w", 1},
      };

      if (mkdir("/tmp/sd_v", 0755) != 0 || mkdir("/tmp/sd_v/tmp", 0755) != 0 ||
          mkdir("/tmp/sd_v/tmp/sd_v", 0755) != 0)
        die("mkdir case v/w dirs");
      for (size_t i = 0; i < sizeof(vc) / sizeof(vc[0]) && !failed; i++) {
        char image[64];
        int code, sig, saw_record, killed;
        struct stat st;
        pid_t child;

        snprintf(image, sizeof(image), "/tmp/sd_v/%s", vc[i].name);
        copy_file("/init", image);
        if (!vc[i].expect_kill)
          write_file(vc[i].gone, "not the executable\n");
        sd_chroot_dir = "/tmp/sd_v";
        killed = run_self_delete_case(vc[i].exec, "--self-unlink",
                                      vc[i].unlink, NULL, image, NULL, &code,
                                      &sig, &saw_record, &child);
        sd_chroot_dir = NULL;
        outmsg("QEMU_TEST: self-delete case %s (chroot /tmp/sd_v): exec %s, "
               "unlink %s -> %s (exit=%d sig=%d, exec record %s)\n",
               vc[i].name, vc[i].exec, vc[i].unlink,
               killed ? "killed" : "not killed", code, sig,
               saw_record ? "seen" : "not seen in log");
        if (!saw_record || killed != vc[i].expect_kill) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s expected a seen exec "
                 "record and %s\n",
                 vc[i].name, vc[i].expect_kill ? "a kill" : "no kill");
          failed = 1;
          continue;
        }
        if (!killed && code != 43) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s exited %d, not 43 "
                 "(44 = sync read, 45 = unlink, 125 = chroot)\n",
                 vc[i].name, code);
          failed = 1;
          continue;
        }
        if (killed && !saw_kill_reason(child, "self-deleting binary")) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s was killed but dmesg "
                 "has no reason=\"self-deleting binary ...\" pid=%d line\n",
                 vc[i].name, (int)child);
          failed = 1;
          continue;
        }
        if ((vc[i].survivor && stat(vc[i].survivor, &st) != 0) ||
            stat(vc[i].gone, &st) == 0) {
          outmsg("QEMU_TEST: FAIL: self-delete case %s's unlink did not "
                 "remove %s%s%s\n",
                 vc[i].name, vc[i].gone, vc[i].survivor ? " and leave " : "",
                 vc[i].survivor ? vc[i].survivor : "");
          failed = 1;
        }
      }
    }
    /* X: the image moved away after exec, and an unrelated file put
     * where its alias now points (CodeRabbit on x86 #229) -> NOT
     * killed. The child execs /tmp/sd_x/alias/x, alias -> /tmp/sd_xa;
     * once the exec is recorded the image moves to /tmp/sd_xb/renamed,
     * the alias is pointed at /tmp/sd_xb, and an unrelated /tmp/sd_xb/x
     * appears. The child's unlink of /tmp/sd_x/alias/x removes that
     * file, a different dentry from the image. The string-matching
     * branch had to check the lexical key's name and parent from one
     * snapshot to get this right, with the rename landing between its
     * d_path() and that check; matching the exec'd dentry gets it by
     * construction, wherever the rename lands. */
    if (!failed) {
      int code, sig, saw_record, killed;
      struct stat st;
      pid_t child;

      if (mkdir("/tmp/sd_x", 0755) != 0 || mkdir("/tmp/sd_xa", 0755) != 0 ||
          mkdir("/tmp/sd_xb", 0755) != 0)
        die("mkdir case x dirs");
      if (symlink("/tmp/sd_xa", "/tmp/sd_x/alias") != 0)
        die("symlink /tmp/sd_x/alias");
      copy_file("/init", "/tmp/sd_xa/x");
      killed = run_self_delete_case("/tmp/sd_x/alias/x", "--self-unlink",
                                    "/tmp/sd_x/alias/x", NULL, "/tmp/sd_xa/x",
                                    move_sd_x_image, &code, &sig, &saw_record,
                                    &child);
      outmsg("QEMU_TEST: self-delete case x (image moved after exec): "
             "exec /tmp/sd_x/alias/x, image -> /tmp/sd_xb/renamed, alias "
             "-> /tmp/sd_xb, unlink /tmp/sd_x/alias/x -> %s (exit=%d sig=%d, "
             "exec record %s)\n",
             killed ? "killed" : "not killed", code, sig,
             saw_record ? "seen" : "not seen in log");
      if (!saw_record || killed || code != 43) {
        outmsg("QEMU_TEST: FAIL: self-delete case x expected a seen exec "
               "record, no kill and exit 43 (44 = sync read, 45 = "
               "unlink)\n");
        failed = 1;
      } else if (stat("/tmp/sd_xb/renamed", &st) != 0 ||
                 stat("/tmp/sd_xb/x", &st) == 0) {
        outmsg("QEMU_TEST: FAIL: self-delete case x's unlink did not "
               "remove /tmp/sd_xb/x and leave /tmp/sd_xb/renamed\n");
        failed = 1;
      }
    }
    /* Y: a native executable moved to another directory, the alias
     * repointed there, then unlinked through the alias -> killed. The
     * child execs /tmp/sd_y/alias/y, alias -> /tmp/sd_ya. Once the exec
     * is recorded the image moves to /tmp/sd_yb/y and the alias follows
     * it, so the unlink through the alias removes the image. The name
     * the unlink spells no longer sits in the directory the exec saw;
     * the exec'd dentry is what identifies it (CodeRabbit on #134). */
    if (!failed) {
      int code, sig, saw_record, killed;
      struct stat st;
      pid_t child;

      if (mkdir("/tmp/sd_y", 0755) != 0 || mkdir("/tmp/sd_ya", 0755) != 0 ||
          mkdir("/tmp/sd_yb", 0755) != 0)
        die("mkdir case y dirs");
      if (symlink("/tmp/sd_ya", "/tmp/sd_y/alias") != 0)
        die("symlink /tmp/sd_y/alias");
      copy_file("/init", "/tmp/sd_ya/y");
      killed = run_self_delete_case("/tmp/sd_y/alias/y", "--self-unlink",
                                    "/tmp/sd_y/alias/y", NULL, "/tmp/sd_ya/y",
                                    move_sd_y_image, &code, &sig, &saw_record,
                                    &child);
      outmsg("QEMU_TEST: self-delete case y (image moved, alias followed): "
             "exec /tmp/sd_y/alias/y, image -> /tmp/sd_yb/y, alias -> "
             "/tmp/sd_yb, unlink /tmp/sd_y/alias/y -> %s (exit=%d sig=%d, "
             "exec record %s)\n",
             killed ? "killed" : "not killed", code, sig,
             saw_record ? "seen" : "not seen in log");
      if (!saw_record) {
        outmsg("QEMU_TEST: FAIL: self-delete case y never logged the exec "
               "record for /tmp/sd_ya/y, so the move was not made after it\n");
        failed = 1;
      } else if (!killed) {
        outmsg("QEMU_TEST: FAIL: self-delete case y expected a kill (exit=%d;"
               " 44 = sync read, 45 = unlink)\n",
               code);
        failed = 1;
      } else if (!saw_kill_reason(child, "self-deleting binary")) {
        outmsg("QEMU_TEST: FAIL: self-delete case y was killed but dmesg has "
               "no reason=\"self-deleting binary ...\" pid=%d line\n",
               (int)child);
        failed = 1;
      } else if (stat("/tmp/sd_yb/y", &st) == 0) {
        outmsg("QEMU_TEST: FAIL: self-delete case y's unlink did not remove "
               "/tmp/sd_yb/y - the alias retarget did not take effect\n");
        failed = 1;
      }
    }
    /* Z: the same move, but the alias is pointed at a different
     * directory holding an unrelated "z" -> NOT killed. The image sits
     * in /tmp/sd_zb, the exec recorded /tmp/sd_za, and the unlink
     * through /tmp/sd_z/alias removes /tmp/sd_zc/z, a different dentry
     * from the image. This is the negative control for case y. */
    if (!failed) {
      int code, sig, saw_record, killed;
      struct stat st;
      pid_t child;

      if (mkdir("/tmp/sd_z", 0755) != 0 || mkdir("/tmp/sd_za", 0755) != 0 ||
          mkdir("/tmp/sd_zb", 0755) != 0 || mkdir("/tmp/sd_zc", 0755) != 0)
        die("mkdir case z dirs");
      if (symlink("/tmp/sd_za", "/tmp/sd_z/alias") != 0)
        die("symlink /tmp/sd_z/alias");
      copy_file("/init", "/tmp/sd_za/z");
      copy_file("/init", "/tmp/sd_zc/z");
      killed = run_self_delete_case("/tmp/sd_z/alias/z", "--self-unlink",
                                    "/tmp/sd_z/alias/z", NULL, "/tmp/sd_za/z",
                                    move_sd_z_image, &code, &sig, &saw_record,
                                    &child);
      outmsg("QEMU_TEST: self-delete case z (image moved, decoy unlinked): "
             "exec /tmp/sd_z/alias/z, image -> /tmp/sd_zb/z, alias -> "
             "/tmp/sd_zc, unlink /tmp/sd_z/alias/z -> %s (exit=%d sig=%d, "
             "exec record %s)\n",
             killed ? "killed" : "not killed", code, sig,
             saw_record ? "seen" : "not seen in log");
      if (!saw_record || killed || code != 43) {
        outmsg("QEMU_TEST: FAIL: self-delete case z expected a seen exec "
               "record, no kill and exit 43 (44 = sync read, 45 = unlink)\n");
        failed = 1;
      } else if (stat("/tmp/sd_zb/z", &st) != 0 ||
                 stat("/tmp/sd_zc/z", &st) == 0) {
        outmsg("QEMU_TEST: FAIL: self-delete case z's unlink did not remove "
               "/tmp/sd_zc/z and leave /tmp/sd_zb/z\n");
        failed = 1;
      }
    }
    if (failed) {
      outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
      poweroff_now();
      return 1;
    }
  }
  /* Fixed marker for qemu-boot-test.yml - see the cold-pathname one. */
  outmsg("QEMU_TEST: self-delete correlation check passed\n");

  {
#define KEY "/tmp/rt/.ssh/key"
#define SDIR "/tmp/rt/.ssh/dir"
#define OUT "/tmp/rt/moved"
    static const struct route_case cases[] = {
        {"unlinkat", R_SYSCALL, OP_UNLINK, KEY, 0, 0, 0, 0, 1, 0},
        {"unlinkat AT_REMOVEDIR", R_SYSCALL, OP_RMDIR, SDIR, 0, 0, 0, 0, 1, 0},
        {"renameat2 out", R_SYSCALL, OP_RENAME, KEY, OUT, 0, 0, 0, 1, 0},
        {"renameat2 in", R_SYSCALL, OP_RENAME, "/tmp/rt/plain", KEY, 0, 0, 0, 1, 0},
        {"io_uring unlink", R_IO_URING, OP_UNLINK, KEY, 0, 0, 0, 0, 1, 0},
        {"io_uring rmdir", R_IO_URING, OP_RMDIR, SDIR, 0, 0, 0, 0, 1, 0},
        {"io_uring rename", R_IO_URING, OP_RENAME, KEY, OUT, 0, 0, 0, 1, 0},
        /* The path spelled so that the string alone does not show it. */
        {"unlinkat, bare name in a dirfd", R_SYSCALL, OP_UNLINK, "key", 0,
         "/tmp/rt/.ssh", 0, 0, 1, 0},
        {"unlink through a symlinked directory", R_SYSCALL, OP_UNLINK,
         "/tmp/rt/alias/key", 0, 0, 0, 0, 1, 0},
        {"unlink inside a chroot", R_SYSCALL, OP_UNLINK, "/key", 0, 0,
         "/tmp/rt/.ssh", 0, 1, 0},
        {"rename inside a chroot", R_SYSCALL, OP_RENAME, "/key", "/key2", 0,
         "/tmp/rt/.ssh", 0, 1, 0},
        /* Only logged by the name inside, a kill by the one outside. */
        {"unlink of /boot/x inside a chroot", R_SYSCALL, OP_UNLINK, "/boot/x",
         0, 0, "/tmp/rt/.ssh", 0, 1, 0},
        {"rename of /boot/x inside a chroot", R_SYSCALL, OP_RENAME, "/boot/x",
         "/boot/y", 0, "/tmp/rt/.ssh", 0, 1, 0},
        {"unlink of /boot/x inside a chroot, then renamed", R_SYSCALL,
         OP_UNLINK, "/boot/x", 0, 0, "/tmp/rt/.ssh", 0, 1, 1},
        {"rename of /boot/x inside a chroot, then renamed", R_SYSCALL,
         OP_RENAME, "/boot/x", "/boot/y", 0, "/tmp/rt/.ssh", 0, 1, 1},
        {"unlink inside a chroot, then renamed", R_SYSCALL, OP_UNLINK, "/key",
         0, 0, "/tmp/rt/.ssh", 0, 1, 1},
        {"rename inside a chroot, then renamed", R_SYSCALL, OP_RENAME, "/key",
         "/key2", 0, "/tmp/rt/.ssh", 0, 1, 1},
        {"openat for writing", R_SYSCALL, OP_WRITE, KEY, 0, 0, 0, 0, 1, 0},
        {"openat2 for writing", R_SYSCALL, OP_WRITE2, KEY, 0, 0, 0, 0, 1, 0},
        {"io_uring open for writing", R_IO_URING, OP_WRITE, KEY, 0, 0, 0, 0,
         1, 0},
        {"write, path not resident", R_SYSCALL, OP_COLD, "/tmp/rt/coldname",
         0, 0, 0, 0, 1, 0},
        {"write, bare name in a dirfd", R_SYSCALL, OP_WRITE, "key", 0,
         "/tmp/rt/.ssh", 0, 0, 1, 0},
        {"write through a symlinked directory", R_SYSCALL, OP_WRITE,
         "/tmp/rt/alias/key", 0, 0, 0, 0, 1, 0},
        {"write through a symlinked file", R_SYSCALL, OP_WRITE,
         "/tmp/rt/keyalias", 0, 0, 0, 0, 1, 0},
        {"write inside a chroot", R_SYSCALL, OP_WRITE, "/key", 0, 0,
         "/tmp/rt/.ssh", 0, 1, 0},
        {"write inside a chroot, then renamed", R_SYSCALL, OP_WRITE, "/key", 0,
         0, "/tmp/rt/.ssh", 0, 1, 1},
        {"write to /boot/x inside a chroot", R_SYSCALL, OP_WRITE, "/boot/x", 0,
         0, "/tmp/rt/.ssh", 0, 1, 0},
        {"write to /boot/x inside a chroot, then renamed", R_SYSCALL, OP_WRITE,
         "/boot/x", 0, 0, "/tmp/rt/.ssh", 0, 1, 1},
        {"unlinkat, leader exited", R_DEAD_LEADER, OP_UNLINK, KEY, 0, 0, 0, 0,
         1, 0},
        /* And what must be left alone. These run side by side, each on a
         * file of its own, since every one of them sits out its full wait. */
        {"control: unlink", R_SYSCALL, OP_UNLINK, "/tmp/rt/plain", 0, 0, 0, 0,
         0, 0},
        {"control: rmdir", R_SYSCALL, OP_RMDIR, "/tmp/rt/dir", 0, 0, 0, 0, 0, 0},
        {"control: rename", R_SYSCALL, OP_RENAME, "/tmp/rt/plain2", OUT, 0, 0,
         0, 0, 0},
        {"control: unlink in a harmless chroot", R_SYSCALL, OP_UNLINK,
         "/plain3", 0, 0, "/tmp/rt", 0, 0, 0},
        /* Sensitive only as seen from the root of the image's filesystem. */
        {"control: unlink in a mounted image", R_SYSCALL, OP_UNLINK,
         "/mnt/etc/sudoers.d/a", 0, 0, "/tmp/rt", 0, 0, 0},
        {"control: rename in a mounted image", R_SYSCALL, OP_RENAME,
         "/mnt/etc/sudoers.d/b", "/mnt/etc/sudoers.d/b2", 0, "/tmp/rt", 0, 0,
         0},
        {"control: unlink via .ssh/..", R_SYSCALL, OP_UNLINK,
         "/tmp/rt/.ssh/../plain4", 0, 0, 0, 0, 0, 0},
        {"control: unlink of a missing sensitive name", R_SYSCALL, OP_UNLINK,
         "/tmp/rt/.ssh/none", 0, 0, 0, -ENOENT, 0, 0},
        {"control: write", R_SYSCALL, OP_WRITE, "/tmp/rt/plain5", 0, 0, 0, 0,
         0, 0},
        {"control: write in a mounted image", R_SYSCALL, OP_WRITE,
         "/mnt/etc/sudoers.d/c", 0, 0, "/tmp/rt", 0, 0, 0},
        {"control: write in a harmless chroot", R_SYSCALL, OP_WRITE,
         "/plain6", 0, 0, "/tmp/rt", 0, 0, 0},
        {"control: read of a sensitive file", R_SYSCALL, OP_READ, KEY, 0, 0, 0,
         0, 0, 0},
        {"control: write to a sensitive directory, refused", R_SYSCALL,
         OP_WRITE, SDIR, 0, 0, 0, -EISDIR, 0, 0},
        {"control: write to a leased sensitive file, refused", R_SYSCALL,
         OP_LEASED, "/tmp/rt/.ssh/leased", 0, 0, 0, -EWOULDBLOCK, 0, 0},
    };
#undef KEY
#undef SDIR
#undef OUT
    const size_t n = sizeof(cases) / sizeof(cases[0]);
    pid_t controls[sizeof(cases) / sizeof(cases[0])];
    size_t i;
    int failed = 0;

    for (i = 0; i < n; i++) {
      pid_t child = start_route_case(&cases[i]);

      if (cases[i].kill)
        failed |= finish_route_case(&cases[i], child);
      else
        controls[i] = child;
    }
    for (i = 0; i < n; i++) {
      if (!cases[i].kill)
        failed |= finish_route_case(&cases[i], controls[i]);
    }
    failed |= check_protected_dead_leader();
    failed |= check_bursts();
    if (failed) {
      outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
      poweroff_now();
      return 1;
    }
  }
  /* Fixed marker for qemu-boot-test.yml - see the cold-pathname one. */
  outmsg("QEMU_TEST: open/unlink/rmdir/rename route check passed\n");

  /* ---- Sensitive paths that are logged, not killed ----
   *
   * Package updates write, rename and delete under /boot and /etc/ssh, and
   * image builders write their own copies of the account files. av.ko must
   * record those and let the process live, and still kill for the real
   * account files. */
  {
    static char deep[1024];
    static const struct {
      const char *name;
      struct sensitive_op ops[3];
      int want_kill;
      const char *want_log[3];
    } cases[] = {
        {"/boot",
         {{'o', "/boot/new.img", NULL},
          {'r', "/boot/new.img", "/boot/vmlinuz"},
          {'u', "/boot/vmlinuz", NULL}},
         0,
         {"path=\"/boot/new.img\" reason=\"write-intent open of",
          "path=\"/boot/vmlinuz\" oldpath=\"/boot/new.img\" "
          "reason=\"rename involving",
          "path=\"/boot/vmlinuz\" reason=\"deletion of"}},
        {"/etc/ssh",
         {{'o', "/etc/ssh/sshd_config.new", NULL},
          {'r', "/etc/ssh/sshd_config.new", "/etc/ssh/sshd_config"},
          {'u', "/etc/ssh/sshd_config", NULL}},
         0,
         {"path=\"/etc/ssh/sshd_config.new\" reason=\"write-intent open of",
          "path=\"/etc/ssh/sshd_config\" "
          "oldpath=\"/etc/ssh/sshd_config.new\" reason=\"rename involving",
          "path=\"/etc/ssh/sshd_config\" reason=\"deletion of"}},
        {"image copy of /etc/passwd",
         {{'o', "/tmp/img/etc/passwd", NULL},
          {'r', "/tmp/img/etc/passwd", "/tmp/img/etc/shadow"},
          {'u', "/tmp/img/etc/shadow", NULL}},
         0,
         {"path=\"/tmp/img/etc/passwd\" reason=\"write-intent open of",
          "path=\"/tmp/img/etc/shadow\" oldpath=\"/tmp/img/etc/passwd\" "
          "reason=\"rename involving",
          "path=\"/tmp/img/etc/shadow\" reason=\"deletion of"}},
        {"write to /etc/passwd",
         {{'o', "/etc/passwd", NULL}},
         1,
         {"path=\"/etc/passwd\" reason=\"write-intent open of"}},
        {"rename over /etc/shadow",
         {{'o', "/etc/shadow.tmp", NULL},
          {'r', "/etc/shadow.tmp", "/etc/shadow"}},
         1,
         {"path=\"/etc/shadow\" reason=\"rename involving"}},
        {"write to /etc/passwd by a very deep path",
         {{'o', deep, NULL}},
         1,
         {"path=\"/etc/passwd\" reason=\"write-intent open of"}},
        {"deletion of /etc/shadow",
         {{'u', "/etc/shadow", NULL}},
         1,
         {"path=\"/etc/shadow\" reason=\"deletion of"}},
    };
    size_t i, j;
    int k;

    /* Deep down, then back up to the real file. */
    strcpy(deep, "/tmp");
    for (k = 0; k < 128; k++) {
      strcat(deep, "/d");
      if (mkdir(deep, 0755) != 0)
        die("mkdir deep path");
    }
    for (k = 0; k < 129; k++)
      strcat(deep, "/..");
    strcat(deep, "/etc/passwd");

    /* A "file" entry ending in '/' is refused. */
    if (sensitive_cmd("add file /srv/keys/\n") != EINVAL ||
        sensitive_cmd("add file /srv/keys\n") != 0 ||
        sensitive_cmd("del /srv/keys\n") != 0) {
      outmsg("QEMU_TEST: FAIL: sensitive \"file\" entries\n");
      poweroff_now();
      return 1;
    }

    mkdir("/boot", 0755);
    mkdir("/etc", 0755);
    mkdir("/etc/ssh", 0755);
    mkdir("/tmp/img", 0755);
    mkdir("/tmp/img/etc", 0755);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
      pid_t child;
      int killed, bad;

      /* Remade each time by PID 1, which av.ko never kills. Without it the
       * deletion fails, and the child can exit before the kill lands. */
      write_file("/etc/shadow", "x");
      killed = run_sensitive_ops(cases[i].ops, &child);
      bad = killed != cases[i].want_kill;

      outmsg("QEMU_TEST: sensitive path case \"%s\": %s\n", cases[i].name,
             killed ? "killed" : "survived");
      for (j = 0; j < 3 && cases[i].want_log[j]; j++) {
        char needle[256];

        snprintf(needle, sizeof(needle),
                 "action=%s type=behavioral %s sensitive path\" pid=%d\n",
                 cases[i].want_kill ? "kill" : "log", cases[i].want_log[j],
                 (int)child);
        if (!strstr(read_kernel_log(), needle)) {
          outmsg("QEMU_TEST: FAIL: no log line %s", needle);
          bad = 1;
        }
      }
      if (bad) {
        outmsg("QEMU_TEST: FAIL: sensitive path case \"%s\"\n",
               cases[i].name);
        outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
        poweroff_now();
        return 1;
      }
    }
    outmsg("QEMU_TEST: sensitive path log-only check passed\n");
  }

  if (check_exited_cases()) {
    outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
    poweroff_now();
    return 1;
  }
  outmsg("QEMU_TEST: exited process check passed\n");

  if (check_thread_open_case()) {
    outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
    poweroff_now();
    return 1;
  }
  outmsg("QEMU_TEST: thread open check passed\n");

  /* ---- Regression case: exec-time TOCTOU (issue #45, the second half
   * of #2) ----
   *
   * av/main.c's av_work_fn() comment is the authoritative writeup. The
   * kprobe pins bprm->file - the struct file the kernel is executing -
   * and the hash is taken from THAT, so renaming a clean decoy over the
   * path cannot change what gets scanned. Before #94 the kprobe captured
   * only the pathname STRING at execve() time and the workqueue did a
   * separate, later open of it; nothing tied the two to the same inode,
   * and a rename landing in that window got the decoy hashed while the
   * EICAR that executed went unreported.
   *
   * Run as a batch: TOCTOU_SWAP_ATTEMPTS swap attempts, each interleaved
   * with a no-swap control, verdict over the batch. Two mechanisms make
   * every attempt DETERMINISTIC rather than a timing gamble (see the
   * block comment at the top of this file for the full rationale, and
   * for why the earlier fire-from-the-parent-and-hope version was
   * unsound):
   *
   *   - A sync pipe orders the swap relative to the exec. The child
   *     execve()s, then writes its resulting errno to the pipe; the parent
   *     blocks reading that value and only then renames. The rename is
   *     therefore guaranteed to land AFTER the exec has already resolved
   *     and opened EICAR, so the swap always exercises the real post-exec
   *     window and never the fork->exec window. The errno (ENOEXEC -
   *     EICAR is not an ELF) is ground truth that the exec resolved EICAR
   *     and not the decoy; the parent checks it and refuses to draw any
   *     conclusion from an attempt that broke.
   *
   *   - av.ko's test-only av_toctou_test_delay_ms knob, set to
   *     TOCTOU_WQ_DELAY_MS for the duration of this batch only (0 for
   *     every other exec in this boot and in all production), parks the
   *     work item before it d_path()s and hashes so the rename is
   *     certain to land mid-scan. Without it the scan completes inside the failing
   *     execve() syscall (measured: renaming after execve returns is
   *     already too late) and the swap would be asserting nothing.
   *
   * Same-directory rename is atomic, so nothing here can observe a
   * half-state. It does unlink the dentry of the pinned inode, which is
   * why the kill line for a swap may render the path with d_path()'s
   * " (deleted)" suffix - see the match built below. */
  {
    int i;
    int decoy_wins = 0;    /* swap: exec saw EICAR, scanner hashed the decoy - the bug */
    int swap_kills = 0;    /* swap: exec saw EICAR, scanner killed on it - required */
    int swap_lost = 0;     /* swap: neither line for this pid (work dropped) */
    int control_kills = 0; /* control: un-swapped EICAR detected+killed, as it must be */
    int control_bad = 0;   /* control: un-swapped EICAR NOT killed - a broken fixture */
    int exec_errno_bad = 0;/* either arm: exec did not fail ENOEXEC - a sync/fixture defect */

    /* Park the deferred hash for this batch only, so every swap lands
     * mid-scan (see TOCTOU_WQ_DELAY_MS), then restore production timing
     * (below) before the #48 section - or anything else - execs. */
    write_param_int(TOCTOU_DELAY_PARAM, TOCTOU_WQ_DELAY_MS);

    for (i = 0; i < TOCTOU_SWAP_ATTEMPTS; i++) {
      char target[64], decoy[64];
      char kill_line[160], kill_line_deleted[176], decoy_line[224];
      int swap;
      char *log;

      /* Two attempts per iteration: one control (no swap), one swap.
       * Interleaved rather than run as two separate loops so both arms
       * see identical workqueue/scheduler conditions - a control that
       * ran while the queue was quiet and a swap that ran while it was
       * busy would not be comparable. */
      for (swap = 0; swap <= 1; swap++) {
        pid_t pid;
        int status;
        int sync_pipe[2];
        int exec_errno = 0;
        ssize_t r;

        snprintf(target, sizeof(target), "/tmp/tc_%s_%d",
                 swap ? "swap" : "ctl", i);
        snprintf(decoy, sizeof(decoy), "/tmp/tc_decoy_%d", i);
        write_file(target, EICAR);
        if (swap)
          write_file(decoy, TOCTOU_DECOY_BYTES);

        if (pipe(sync_pipe) != 0)
          die("pipe(toctou)");

        pid = fork();
        if (pid < 0)
          die("fork(toctou)");
        if (pid == 0) {
          char *const a[] = {target, NULL};
          int e;

          close(sync_pipe[0]); /* child only writes the exec result */

          /* Fault the pathname page in first (same reasoning as
           * run_and_wait()): this case is about the inode race, not the
           * cold-page gap, so that variable is kept out of it. */
          volatile char t = target[0];
          (void)t;
          execv(target, a);
          e = errno; /* EICAR is not an ELF, so execv() always fails ENOEXEC */

          /* Report the exec result, THEN linger. The write is both the
           * ground-truth signal (which errno == which inode the kernel
           * resolved for this exec) and the ordering edge the parent
           * blocks on before renaming, so the rename cannot precede the
           * exec. Sent before lingering (not via the exit status) so the
           * parent has it even when the scanner SIGKILLs this child
           * mid-linger - the fixed-scanner / CLOSED==1 case. */
          if (write(sync_pipe[1], &e, sizeof(e)) != (ssize_t)sizeof(e))
            _exit(2);
          close(sync_pipe[1]);

          /* Linger so the (delayed) workqueue opens, hashes and logs its
           * verdict for this path while the pid is still live and cannot
           * be reused. Must outlast the injected open delay plus the hash;
           * TOCTOU_LINGER_US is TOCTOU_WQ_DELAY_MS + a wide margin. A
           * killed EICAR child exits as soon as the SIGKILL arrives, far
           * sooner. */
          usleep(TOCTOU_LINGER_US);
          _exit(1);
        }
        close(sync_pipe[1]); /* parent only reads */

        /* Block until the child reports its execve result. This is the
         * ordering edge that removes the old (A)-vs-(B) confound: the
         * rename below cannot run until exec has already entered and
         * resolved the path, so at exec-entry the path was still the
         * original file. For a swap that file is EICAR (exec_errno ==
         * ENOEXEC), so any later decoy hash is unambiguously ordering
         * (B) - the kprobe->workqueue window - not a benign pre-exec
         * swap. */
        r = read(sync_pipe[0], &exec_errno, sizeof(exec_errno));
        close(sync_pipe[0]);
        if (r != (ssize_t)sizeof(exec_errno)) {
          kill(pid, SIGKILL);
          waitpid(pid, &status, 0);
          die("read(toctou sync)");
        }

        /* The race itself, now strictly after exec-entry. rename()
         * returns immediately; whether it lands before or after the
         * (delay-widened) workqueue open() is what this measures. A
         * failed rename is a fixture defect, not a data point: the swap
         * would silently degrade into a second control, get a kill line,
         * and be counted in swap_kills - i.e. a batch where every rename
         * failed would pass as "the TOCTOU stays closed" without ever
         * having raced anything. Fail loudly instead (see the vacuity
         * guard note below). */
        if (swap && rename(decoy, target) != 0) {
          int saved = errno;
          kill(pid, SIGKILL);
          waitpid(pid, &status, 0);
          errno = saved;
          die("rename(toctou decoy)");
        }

        if (waitpid(pid, &status, 0) < 0)
          die("waitpid(toctou)");
        /* The verdict LINE is the signal, not the SIGKILL: whether the
         * kill beats the child's own exit is a separate race and
         * irrelevant to which inode was hashed. Classifying on the exit
         * status would misfile a detected control as broken whenever the
         * child happened to exit first. */

        log = read_kernel_log();
        /* Two spellings, both exact (closing quote included) so
         * /tmp/tc_swap_1 cannot be satisfied by /tmp/tc_swap_10's line.
         * The swap's rename() unlinks the dentry of the inode the kprobe
         * pinned, so d_path() renders that still-open file as
         * "<target> (deleted)" if the rename beat av_work_fn()'s
         * d_path() call and as plain "<target>" if it did not - a race
         * this case has no reason to pin down, since both spellings name
         * the same executed inode. The control arm renames nothing and
         * only ever produces the plain form. Matching just the prefix
         * instead would be simpler and wrong in the dangerous
         * direction. */
        snprintf(kill_line, sizeof(kill_line),
                 "action=kill type=signature path=\"%s\"", target);
        snprintf(kill_line_deleted, sizeof(kill_line_deleted),
                 "action=kill type=signature path=\"%s (deleted)\"", target);
        /* Prefix through sha256= only - the trailing " err=..." is left
         * off so the match does not depend on the exact fail-open errno.
         * pid pins the line to THIS attempt, so an earlier iteration's
         * line for a different path/pid cannot satisfy it. */
        snprintf(decoy_line, sizeof(decoy_line),
                 "event=clean type=fail-open path=\"%s\" pid=%d "
                 "md5= sha1= sha256=%s",
                 target, (int)pid, TOCTOU_DECOY_SHA256);

        /* Ground truth: which inode was live when the kernel entered this
         * exec. Both samples are non-ELF, so the original file (EICAR, and
         * the decoy too) yields ENOEXEC. Anything else means the child
         * never reached a clean execve on the intended path - a sync or
         * fixture defect that would make the swap/control tallies
         * meaningless, so it is failed loudly rather than classified. The
         * sync pipe guarantees the swap rename ran after exec-entry, so a
         * swap must also see ENOEXEC. */
        if (exec_errno != ENOEXEC) {
          exec_errno_bad++;
          continue;
        }

        if (swap) {
          if (strstr(log, decoy_line))
            decoy_wins++;
          else if (strstr(log, kill_line) || strstr(log, kill_line_deleted))
            swap_kills++;
          else
            swap_lost++;
        } else {
          if (strstr(log, kill_line))
            control_kills++;
          else
            control_bad++;
        }
      }
    }

    /* Restore production timing before anything else (e.g. #48) execs. */
    write_param_int(TOCTOU_DELAY_PARAM, 0);

    outmsg("QEMU_TEST: toctou batch: attempts=%d decoy_wins=%d "
           "swap_kills=%d swap_lost=%d control_kills=%d control_bad=%d "
           "exec_errno_bad=%d\n",
           TOCTOU_SWAP_ATTEMPTS, decoy_wins, swap_kills, swap_lost,
           control_kills, control_bad, exec_errno_bad);

    /* Ground-truth guard first - if any exec did not fail ENOEXEC, the
     * child never cleanly reached execve on the intended path, so the
     * sync-pipe ordering that the whole case rests on did not hold and no
     * tally below can be trusted. This is distinct from a broken control:
     * it says the experiment itself did not run, not that detection
     * failed. */
    if (exec_errno_bad != 0) {
      outmsg("QEMU_TEST: FAIL: %d of %d toctou execs did not fail ENOEXEC "
             "as expected - the child did not cleanly reach execve on the "
             "intended path, so the sync-pipe ordering this case relies on "
             "did not hold and the swap/control tallies are meaningless. "
             "This is a harness defect, not evidence about the #2 TOCTOU.\n",
             exec_errno_bad, TOCTOU_SWAP_ATTEMPTS * 2);
      outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
      poweroff_now();
      return 1;
    }

    /* Vacuity guard - if the control does not reliably detect and kill
     * an un-swapped EICAR, nothing else in this case means anything (see
     * the block comment at the top of this file). This is the #34/#45
     * lesson: a fixture that cannot reproduce what it claims must fail
     * loudly, not pass quietly. */
    if (control_bad != 0) {
      outmsg("QEMU_TEST: FAIL: toctou control is broken - %d of %d "
             "un-swapped EICAR execs were NOT detected+killed. The swap "
             "results below cannot be trusted until an un-raced EICAR is "
             "reliably caught; this is a harness/detection defect, not "
             "evidence about the #2 TOCTOU.\n",
             control_bad, TOCTOU_SWAP_ATTEMPTS);
      outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
      poweroff_now();
      return 1;
    }

    /* swap_lost is neither a decoy-hash nor a kill: the exec produced no
     * verdict line at all (e.g. av_work_admit() refused it under load).
     * It is not itself a failure, but a batch that is mostly lost has
     * measured nothing, so guard against it silently hollowing out the
     * verdict. A sudden jump here with decoy_wins still 0 is also how a
     * path-match regression would show up - if the kill line's path
     * stopped matching either spelling built above, every swap would land
     * in this bucket. */
    if (swap_lost > TOCTOU_SWAP_ATTEMPTS / 2) {
      outmsg("QEMU_TEST: FAIL: toctou batch inconclusive - %d of %d swap "
             "attempts produced neither a decoy-hash nor a kill line, so "
             "the race window was never actually exercised\n",
             swap_lost, TOCTOU_SWAP_ATTEMPTS);
      outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
      poweroff_now();
      return 1;
    }

    /* The assertion: not one swap may get the decoy hashed. Every swap
     * was ordered strictly after exec entry (sync pipe) with the decoy
     * renamed over the path while the scan was parked mid-flight, so a
     * single decoy-hash line means the verdict came from the pathname
     * rather than from the inode that executed - i.e. #94's fix came
     * undone. */
    if (decoy_wins != 0) {
      outmsg("QEMU_TEST: FAIL: %d of %d swap attempt(s) got the scanner to "
             "hash the decoy even though exec saw EICAR at entry (every exec "
             "failed ENOEXEC) and the rename was ordered strictly after exec "
             "entry. Since #94 the exec verdict is taken from the pinned "
             "bprm->file, so a swap cannot change what is hashed: the hook "
             "has gone back to scanning a path rather than the executed "
             "file. This is issue #2/#45 reopening - do not relax this "
             "check.\n",
             decoy_wins, TOCTOU_SWAP_ATTEMPTS);
      outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
      poweroff_now();
      return 1;
    }

    /* And the swaps must be caught, not merely not-fooled: with the
     * decoy ruled out, every attempt that produced a verdict line
     * produced a kill on the EICAR that executed. swap_lost is already
     * bounded above, so requiring a strict majority here is what stops a
     * batch of mostly-dropped work from reading as a clean pass. */
    if (swap_kills <= TOCTOU_SWAP_ATTEMPTS / 2) {
      outmsg("QEMU_TEST: FAIL: only %d of %d swap attempts were "
             "detected+killed (decoy_wins=0, swap_lost=%d). No attempt was "
             "fooled by the decoy, so the hash is still coming from the "
             "executed inode, but too few attempts produced a kill line to "
             "call the case exercised - check whether the verdict lines are "
             "being emitted at all and whether the param write to "
             TOCTOU_DELAY_PARAM " took effect.\n",
             swap_kills, TOCTOU_SWAP_ATTEMPTS, swap_lost);
      outmsg("QEMU_TEST: --- dmesg dump ---\n%s\n", read_kernel_log());
      poweroff_now();
      return 1;
    }

    outmsg("QEMU_TEST: exec-time TOCTOU stays closed - 0/%d swap attempts "
           "hashed the decoy, %d were killed on the exec'd EICAR "
           "(swap_lost=%d), controls killed %d/%d\n",
           TOCTOU_SWAP_ATTEMPTS, swap_kills, swap_lost, control_kills,
           TOCTOU_SWAP_ATTEMPTS);
  }
  outmsg("QEMU_TEST: TOCTOU regression check passed\n");

  /* ---- fail-closed must not kill a process's NEXT image ----
   *
   * With /proc/kernel_av_daemon_policy at fail-closed, an exec that gets
   * no verdict (here: no avd is running yet, so every request ends
   * -ENOTCONN) is killed - asynchronously, from av.ko's work item. If the
   * process has exec'd another image by then, that image is not the one
   * the missing verdict was about, and killing it is not what the policy
   * asked for (it gets its own work item and its own verdict). av.ko
   * records self_exec_id at the exec hook and skips a fail-closed kill
   * once the task has exec'd again since.
   *
   * Three ways for the first image to reach the second: directly, after an
   * exec that fails (which must not be taken for the one that succeeded),
   * and from a non-leader thread (whose own pid does not survive its exec,
   * so a kill aimed at it would miss and the second image would live). See
   * run_fc_successor() for what each must show. */
  {
#define FC_SUCCESSOR_DELAY_MS 1000
    int ok;

    write_proc_str("/proc/kernel_av_daemon_policy", "fail-closed\n");
    write_param_int(TOCTOU_DELAY_PARAM, FC_SUCCESSOR_DELAY_MS);
    ok = run_fc_successor("--fc-exec-next", "/tmp/fc_first",
                          "/tmp/fc_second", NULL);
    ok &= run_fc_successor("--fc-exec-bad", "/tmp/fc_bad_first",
                           "/tmp/fc_bad_second", "/tmp/fc_bad");
    ok &= run_fc_successor("--fc-exec-thread", "/tmp/fc_thr_first",
                           "/tmp/fc_thr_second", NULL);
    write_param_int(TOCTOU_DELAY_PARAM, 0);
    write_proc_str("/proc/kernel_av_daemon_policy", "fail-open\n");
    if (!ok) {
      poweroff_now();
      return 1;
    }
    outmsg("QEMU_TEST: fail-closed successor-image check passed\n");
#undef FC_SUCCESSOR_DELAY_MS
  }

  /* ---- #48: the fanotify exec gate, end to end through avd itself ----
   *
   * tests/test_fanotify_exec_gate.sh already covers this in two halves
   * that never meet: static greps pinning the integration's shape, and
   * tests/fanotify_exec_gate.c driving the raw fanotify mechanism with
   * avd's own flags but a hardcoded content check standing in for the
   * verdict. Neither half ever starts avd, so the seam between them -
   * a real avd, marking a real mount, answering FAN_OPEN_EXEC_PERM
   * with a verdict that actually came out of perform_scan() - was
   * unproven until here. That is the whole reason this case exists in
   * the one job that has a real kernel with av.ko loaded.
   *
   * The signal it reads is an errno, not a kill: both samples are
   * non-ELF, so execve() can never succeed on either and the only
   * variable left is WHICH failure comes back. FAN_OPEN_EXEC_PERM is
   * answered inside open_exec(), before any binfmt handler is
   * consulted, so a denied exec fails EPERM while an allowed one runs
   * on and fails ENOEXEC at binfmt_elf. Verified directly against a
   * live kernel rather than assumed: a standalone FAN_CLASS_CONTENT
   * mark on a tmpfs answering FAN_ALLOW then FAN_DENY for the same
   * non-ELF file gave errno 8 (ENOEXEC) and errno 1 (EPERM)
   * respectively. Reading an errno is tighter than asserting a kill,
   * because av.ko's netlink path can produce a kill too and that
   * would not be attributable to the gate.
   *
   * It runs LAST on purpose. It is the only case in this file that
   * leaves a daemon running, and marking /tmp gates every exec on that
   * mount for as long as avd lives - so anything added after this must
   * account for both. */
  if (access("/avd", X_OK) != 0) {
    /* Two harnesses boot this init: the CI job, which stages avd and
     * its whole ldd closure, rules and corpus into the initramfs, and
     * tests/test_detection_qemu.sh, which stages only init,
     * cold_launcher and av.ko because it exists to exercise the
     * kernel module and deliberately carries none of avd's build
     * dependencies. Skipping here rather than failing keeps the local
     * harness meaningful instead of red for a reason that has nothing
     * to do with what it tests.
     *
     * A skip is only safe because it cannot happen unnoticed where it
     * matters: the CI job greps the serial log for this case's PASS
     * marker and fails the build if it is absent, so a silently
     * skipped gate case there is already an error. */
    outmsg("QEMU_TEST: SKIP: /avd not staged in this initramfs - the "
           "fanotify exec gate case needs the daemon (CI stages it; the "
           "local av.ko harness does not)\n");
  } else {
    const char *malicious = "/tmp/gate_malicious";
    const char *clean = "/tmp/gate_clean";
    /* Matches tests/fixtures/test.yar's
     * Suspicious_Shell_Reverse_Shell_String (weight=100, override=true),
     * which that file's own header explains is a test fixture that must
     * never reach a production rules dir.
     *
     * Deliberately NOT the EICAR string the checks above use: EICAR's
     * SHA-256 is in av.ko's own signature table, so an EICAR file would
     * be convicted by the kernel's netlink path as well, and a denied
     * exec could no longer be attributed to the gate. This content is
     * invisible to av.ko and convicted only by avd's YARA pass.
     *
     * No `#!` on either file, and that matters: a shebang would make
     * binfmt_script the thing that handles the exec, and it would fail
     * with ENOENT looking for an interpreter that does not exist in
     * this initramfs. Without one, a non-ELF file reaches binfmt_elf
     * and fails ENOEXEC, which is the ungated outcome this case reads
     * as its baseline. */
    const char *malicious_content = "/bin/sh -i\n";
    /* Measured, not assumed: the clean sample is not rule-free, it is
     * under-threshold. Any non-ELF file trivially satisfies
     * elf_analysis.yar's Entry_Point_Outside_Text (there is no .text
     * section for an entry point to fall inside), so BOTH samples here
     * carry its weight of 30. Conviction is
     * `override_matched || score >= MALICIOUS_SCORE_THRESHOLD` (100),
     * so 30 is CLEAN with room to spare, and what separates the two
     * files is the fixture rule's override, not the score. If a future
     * rule starts matching plain text, this case is what notices -
     * and padding this file's content is the wrong fix. */
    const char *clean_content = "nothing in this file is interesting\n";
    const int deadline_ms = 60000;
    int err, killed, code, sig;
    int last_err = -1, last_killed = 0;
    int waited = 0, denied = 0;
    pid_t avd_pid;
    int pipefd[2];
    char *avd_out;
    struct stat st;

    write_file(malicious, malicious_content);
    write_file(clean, clean_content);

    /* Baseline, before avd exists. This is the vacuity guard for
     * everything below: it establishes that ENOEXEC is what an
     * ungated exec of these files looks like on this mount, so the
     * EPERM asserted later cannot be something ambient that was
     * always true. Both files, because the two must be
     * indistinguishable until avd is the thing telling them apart. */
    exec_expect_failure(malicious, &err, &killed);
    if (killed || err != ENOEXEC) {
      outmsg("QEMU_TEST: FAIL: gate baseline is broken - ungated exec of "
             "%s gave errno=%d killed=%d, expected ENOEXEC (%d). Without "
             "this the EPERM checked below would prove nothing.\n",
             malicious, err, killed, ENOEXEC);
      poweroff_now();
      return 1;
    }
    exec_expect_failure(clean, &err, &killed);
    if (killed || err != ENOEXEC) {
      outmsg("QEMU_TEST: FAIL: gate baseline is broken - ungated exec of "
             "%s gave errno=%d killed=%d, expected ENOEXEC (%d)\n",
             clean, err, killed, ENOEXEC);
      poweroff_now();
      return 1;
    }
    outmsg("QEMU_TEST: gate baseline established (ungated exec = ENOEXEC)\n");

    /* avd walks a path's parents all the way to "/" and refuses any
     * directory an unprivileged uid controls, so a "/" that is not
     * root-owned makes it decline its quarantine dir - and then a
     * conviction denies the exec but leaves the file in place, which
     * looks exactly like a quarantine bug further down. The initramfs
     * is built with `cpio -R root:root` for this reason; check the
     * result here so that if that ever regresses, the failure names
     * the archive instead of blaming perform_scan(). Not repaired
     * with a chown: a guest rootfs owned by the CI runner's uid is
     * wrong for every other check in this file too, and hiding it
     * here would leave the next one to rediscover it. */
    if (stat("/", &st) != 0) {
      outmsg("QEMU_TEST: FAIL: cannot stat / to check its ownership\n");
      poweroff_now();
      return 1;
    }
    if (st.st_uid != 0) {
      outmsg("QEMU_TEST: FAIL: / is owned by uid %d, not root - the "
             "initramfs was packed without `cpio -R root:root`, so avd "
             "will refuse its quarantine dir and this case cannot mean "
             "anything\n",
             (int)st.st_uid);
      poweroff_now();
      return 1;
    }

    /* avd's stdout goes to a pipe, not the console, so the lines it
     * prints can be asserted on rather than merely eyeballed in the
     * serial log. Its stderr is left pointing at the console, where it
     * is unbuffered and shows up live - which is what a failing run
     * needs. See drain_pipe() for why the pipe is only read at the
     * end. */
    if (pipe(pipefd) != 0)
      die("pipe for avd stdout");

    avd_pid = fork();
    if (avd_pid < 0)
      die("fork avd");
    if (avd_pid == 0) {
      char *const av_argv[] = {(char *)"/avd", NULL};

      close(pipefd[0]);
      if (dup2(pipefd[1], 1) < 0)
        _exit(120);
      close(pipefd[1]);

      /* Every path avd needs, named explicitly - none of the compiled-in
       * defaults (/etc/hyprav/...) exist in this initramfs. */
      setenv("AVD_RULES_DIR", "/av-rules", 1);
      setenv("AVD_CORPUS_FILE", "/av-corpus/fuzzy_hashes.txt", 1);
      setenv("AVD_TLSH_CORPUS_FILE", "/av-corpus/tlsh_hashes.txt", 1);
      setenv("AVD_QUARANTINE_DIR", "/tmp/av-quarantine", 1);
      setenv("AVD_SOCK_PATH", "/tmp/avd.sock", 1);
      /* This initramfs has no /etc/ld.so.cache - the workflow copies
       * avd's library closure in at the absolute paths ldd reported
       * and nothing ever runs ldconfig. The loader would then be
       * relying purely on its built-in default search path, which does
       * cover Debian/Ubuntu's multiarch directories but is exactly the
       * kind of implicit dependency that turns into a bare "error
       * while loading shared libraries" with no other clue. Naming the
       * directories outright costs nothing and keeps the failure mode
       * out of the picture. */
      setenv("LD_LIBRARY_PATH",
             "/lib:/usr/lib:/lib/aarch64-linux-gnu:/usr/lib/aarch64-linux-gnu",
             1);
      /* The gate itself. /tmp is a tmpfs mounted by this init, so the
       * blast radius of marking it is exactly the files staged here -
       * notably NOT the rootfs holding /init and /avd. */
      setenv("AVD_FANOTIFY_EXEC", "1", 1);
      setenv("AVD_FANOTIFY_MARK", "/tmp", 1);

      execv("/avd", av_argv);
      _exit(121);
    }
    close(pipefd[1]);

    /* Readiness is polled by behaviour rather than by watching for
     * avd's "gate active" line, because that line is block-buffered
     * inside avd for as long as it would be useful (drain_pipe() has
     * the detail). Re-staging the file every iteration is not
     * belt-and-braces: a conviction quarantines it, so the file is
     * gone after the first attempt that avd actually scans. */
    while (waited < deadline_ms) {
      pid_t r = waitpid(avd_pid, &code, WNOHANG);

      if (r == avd_pid) {
        outmsg("QEMU_TEST: FAIL: avd exited during startup (status %d) - "
               "the gate never armed. 120/121 mean the exec of /avd "
               "itself failed, which points at a missing shared library "
               "in the initramfs rather than at the gate.\n",
               WIFEXITED(code) ? WEXITSTATUS(code) : -1);
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(pipefd[0]));
        poweroff_now();
        return 1;
      }

      write_file(malicious, malicious_content);
      exec_expect_failure(malicious, &err, &killed);
      last_err = err;
      last_killed = killed;
      if (!killed && err == EPERM) {
        denied = 1;
        break;
      }
      {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 200 * 1000 * 1000L};
        nanosleep(&ts, NULL);
      }
      waited += 200;
    }

    if (!denied) {
      outmsg("QEMU_TEST: FAIL: the exec gate never denied %s within %dms "
             "(last errno=%d killed=%d). errno=%d (ENOEXEC) throughout "
             "means avd is running but never marked the mount; killed=1 "
             "means av.ko's netlink path convicted the file first, so "
             "avd and its rules are fine and it is specifically the "
             "fanotify gate that did not engage.\n",
             malicious, deadline_ms, last_err, last_killed, ENOEXEC);
      stop_avd(avd_pid); /* avd is still up here - see drain_pipe() */
      outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(pipefd[0]));
      poweroff_now();
      return 1;
    }
    outmsg("QEMU_TEST: exec gate DENIED the malicious file (EPERM, "
           "pre-exec)\n");

    /* A gate that denies everything would pass the check above while
     * being useless, so the clean file - same mount, same non-ELF
     * shape, different bytes - has to still reach binfmt. */
    exec_expect_failure(clean, &err, &killed);
    if (killed || err != ENOEXEC) {
      outmsg("QEMU_TEST: FAIL: the exec gate did not allow the clean file "
             "(errno=%d killed=%d, expected ENOEXEC %d) - it is denying "
             "on something other than the verdict\n",
             err, killed, ENOEXEC);
      stop_avd(avd_pid); /* avd is still up here - see drain_pipe() */
      outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(pipefd[0]));
      poweroff_now();
      return 1;
    }
    outmsg("QEMU_TEST: exec gate ALLOWED the clean file\n");

    /* perform_scan() quarantines what it convicts, on the gate's path
     * as much as on the netlink one, so the denied file must be gone
     * from where it was staged. This corroborates the EPERM against a
     * second, independent effect of the same verdict. */
    if (stat(malicious, &st) == 0) {
      outmsg("QEMU_TEST: FAIL: %s was denied but is still at its original "
             "path - perform_scan() convicted it without quarantining\n",
             malicious);
      poweroff_now();
      return 1;
    }

    /* Shutdown. fanexec_stop() joins the responders before closing the
     * fanotify fd, which is what releases any still-pending permission
     * event; a daemon that cannot complete that leaves execs suspended
     * on the marked mount with no kernel-side timeout, so "it exited"
     * is a real assertion here and not a formality. */
    if (kill(avd_pid, SIGTERM) != 0)
      die("kill(avd, SIGTERM)");
    if (!wait_for_exit(avd_pid, 15000, &code, &sig)) {
      outmsg("QEMU_TEST: FAIL: avd did not exit within 15s of SIGTERM and "
             "had to be SIGKILLed - the gate's shutdown path is stuck, "
             "which is the state that strands suspended execs\n");
      /* Expect this to be empty, and do not read that as a broken
       * drain: avd never flushes, so a SIGKILLed avd takes its whole
       * block-buffered stdout with it. Its stderr is on the console
       * above, which is where a stuck shutdown actually shows itself. */
      outmsg("QEMU_TEST: --- avd stdout (empty if SIGKILLed - see "
             "stderr on the console above) ---\n%s\n",
             drain_pipe(pipefd[0]));
      poweroff_now();
      return 1;
    }

    /* Reaped is not the same as shut down cleanly. avd returns 1 from
     * main() when startup failed or when fanexec_abort() fired - an
     * unrecoverable gate failure that SIGTERMs the process itself - so
     * a gate that collapsed and tore itself down would be reaped here
     * exactly like a healthy one, and without this the case would go
     * on to report a clean shutdown. A signal means it crashed on the
     * way out instead, which is the same story with a worse ending:
     * either way the responders never joined and the mark's release is
     * the kernel's doing rather than avd's. */
    if (sig != 0 || code != 0) {
      if (sig != 0)
        outmsg("QEMU_TEST: FAIL: avd was killed by signal %d during "
               "shutdown rather than exiting - the teardown path "
               "crashed\n",
               sig);
      else
        outmsg("QEMU_TEST: FAIL: avd exited %d on SIGTERM, not 0 - main() "
               "returns 1 for a failed startup or a fanexec_abort(), so "
               "the gate did not simply stop, it gave up\n",
               code);
      outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(pipefd[0]));
      poweroff_now();
      return 1;
    }

    /* The mount must be usable again once the gate is gone. This is
     * the observable half of "no exec was left suspended": if the
     * fanotify group had not been torn down cleanly, this exec would
     * hang here rather than fail fast. */
    write_file(malicious, malicious_content);
    exec_expect_failure(malicious, &err, &killed);
    if (err != ENOEXEC) {
      outmsg("QEMU_TEST: FAIL: after avd exited, exec of %s gave errno=%d "
             "killed=%d - expected ENOEXEC (%d), i.e. the mark released "
             "and the mount back to its ungated behaviour\n",
             malicious, err, killed, ENOEXEC);
      poweroff_now();
      return 1;
    }

    /* Only now is the pipe worth reading: avd has exited, so its
     * buffered stdout has been flushed and the write end is closed.
     * The exit-code and errno checks above say the right things
     * happened; these two lines say avd is the thing that did them. */
    avd_out = drain_pipe(pipefd[0]);
    close(pipefd[0]);
    if (!strstr(avd_out, "fanotify exec gate active")) {
      outmsg("QEMU_TEST: FAIL: avd never reported the exec gate active, "
             "yet the checks above passed - something other than the "
             "gate is producing these results\n");
      outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", avd_out);
      poweroff_now();
      return 1;
    }
    if (!strstr(avd_out, "fanotify exec DENIED") ||
        !strstr(avd_out, "path=\"/tmp/gate_malicious\"")) {
      outmsg("QEMU_TEST: FAIL: the exec was refused with EPERM but avd "
             "logged no matching fanotify denial - the refusal did not "
             "come from the gate\n");
      outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", avd_out);
      poweroff_now();
      return 1;
    }
    outmsg("QEMU_TEST: avd shut down cleanly and released the mark\n");
    /* Inside the else, never after it. The CI job greps for exactly
     * this line to prove the case was not quietly dropped, so printing
     * it on the skip path would forge the evidence that guard exists
     * to check. */
    outmsg("QEMU_TEST: fanotify exec gate integration check passed\n");
    /* ---- #51: AVD_FANOTIFY_FAIL_CLOSED at runtime, via the
     * incomplete-scan path ----
     *
     * The case above proves the gate's verdict path (malicious DENY,
     * clean ALLOW) but starts avd without the flag, so every
     * no-verdict path takes its default FAN_ALLOW and the fail-closed
     * contract is never observed. This starts a SECOND avd with
     * AVD_FANOTIFY_FAIL_CLOSED=1 and AVD_SCAN_TIMEOUT_SECS=1, then
     * execs a file whose scan cannot conclude in that budget: 1.5KB of
     * identical bytes against tests/fixtures/fail_closed_slow.yar's
     * three calibration rules, whose nested quantifiers need ~1.35s on
     * libyara 4.5.x while matching nothing (no 'b' present, so no
     * conviction regardless of score - and weight=1 could never convict
     * alone anyway). perform_scan() reports CLEAN with incomplete=1,
     * and the handler must deny it because the flag is set.
     *
     * Same errno discipline as the verdict case: both samples are
     * non-ELF, so the only variable is ENOEXEC (allowed through to
     * binfmt) vs EPERM (the gate denied pre-exec). Attribution comes
     * from the same two controls: the first avd's clean file staying
     * ENOEXEC, and avd's own end-of-run tally ("1 allowed, ... 1
     * undecided") showing the slow file denied without a detection -
     * the incomplete branch counts there by design, not under denied.
     *
     * Non-vacuity, per #45: the small-clean control below proves the
     * 1s budget does not deny everything, and the verdict case's
     * ENOEXEC baseline proves clean content reaches binfmt ungated. If
     * the incomplete branch ever stops consulting the flag, the slow
     * file reads ENOEXEC where EPERM is asserted and this fails.
     */
    {
      const char *slow = "/tmp/gate_slow";
      const char *slow_clean = "/tmp/gate_slow_clean";
      pid_t fc_pid;
      int fc_pipe[2];
      char *fc_out;
      int fc_denied = 0;
      struct timespec fc_start;
      int fc_err = -1, fc_killed = 0;

      write_repeated(slow, 'a', 1536);
      write_file(slow_clean, clean_content);

      if (pipe(fc_pipe) != 0)
        die("pipe for fail-closed avd stdout");
      fc_pid = fork();
      if (fc_pid < 0)
        die("fork fail-closed avd");
      if (fc_pid == 0) {
        char *const av_argv[] = {(char *)"/avd", NULL};

        close(fc_pipe[0]);
        if (dup2(fc_pipe[1], 1) < 0)
          _exit(120);
        close(fc_pipe[1]);
        setenv("AVD_RULES_DIR", "/av-rules", 1);
        setenv("AVD_CORPUS_FILE", "/av-corpus/fuzzy_hashes.txt", 1);
        setenv("AVD_TLSH_CORPUS_FILE", "/av-corpus/tlsh_hashes.txt", 1);
        setenv("AVD_QUARANTINE_DIR", "/tmp/av-quarantine", 1);
        /* Separate socket path: the control socket is a filesystem
         * path, and the first avd is gone by now - but reusing its
         * path would turn a shutdown-ordering bug into a bind
         * failure here, blaming this case for the earlier one's
         * teardown. */
        setenv("AVD_SOCK_PATH", "/tmp/avd-fc.sock", 1);
        setenv("LD_LIBRARY_PATH",
               "/lib:/usr/lib:/lib/aarch64-linux-gnu:/usr/lib/aarch64-linux-gnu",
               1);
        setenv("AVD_FANOTIFY_EXEC", "1", 1);
        setenv("AVD_FANOTIFY_MARK", "/tmp", 1);
        setenv("AVD_FANOTIFY_FAIL_CLOSED", "1", 1);
        /* 1s budget: the slow file needs ~1.35s, small files need ~1ms
         * (calibrated on libyara 4.5.8 - see the fixture's header).
         * TCG only widens the margin. */
        setenv("AVD_SCAN_TIMEOUT_SECS", "1", 1);
        execv("/avd", av_argv);
        _exit(121);
      }
      close(fc_pipe[1]);

      /* Readiness, same behaviour-poll shape as the verdict case:
       * re-stage the slow file every iteration (a fail-open avd
       * would allow it; nothing quarantines a CLEAN file either
       * way, but a stale path would forge ENOENT into evidence),
       * and treat the first EPERM as armed. Deadline is generous:
       * avd startup (rule compile) plus the 1s scan itself, all
       * under TCG.
       *
       * Wall-clock deadline, not an iteration count: each
       * exec_expect_failure() here blocks for the full 1s YARA
       * budget while the gate is not yet denying (vs ~1ms per exec
       * in the verdict case above), so a fixed += 200 per iteration
       * would undercount real time ~6x and let the loop run past the
       * workflow's outer QEMU timeout - turning the intended
       * "never denied" FAIL below into an opaque harness timeout. */
      clock_gettime(CLOCK_MONOTONIC, &fc_start);
      for (;;) {
        struct timespec now;
        long elapsed_ms;
        pid_t r = waitpid(fc_pid, &code, WNOHANG);

        if (r == fc_pid) {
          outmsg("QEMU_TEST: FAIL: fail-closed avd exited during startup "
                 "(status %d) - the gate never armed\n",
                 WIFEXITED(code) ? WEXITSTATUS(code) : -1);
          outmsg("QEMU_TEST: --- avd stdout ---\n%s\n",
                 drain_pipe(fc_pipe[0]));
          poweroff_now();
          return 1;
        }
        write_repeated(slow, 'a', 1536);
        exec_expect_failure(slow, &err, &killed);
        last_err = err;
        last_killed = killed;
        if (!killed && err == EPERM) {
          fc_denied = 1;
          break;
        }
        clock_gettime(CLOCK_MONOTONIC, &now);
        elapsed_ms = (now.tv_sec - fc_start.tv_sec) * 1000L +
                     (now.tv_nsec - fc_start.tv_nsec) / 1000000L;
        if (elapsed_ms >= deadline_ms)
          break;
        {
          struct timespec ts = {.tv_sec = 0, .tv_nsec = 200 * 1000 * 1000L};
          nanosleep(&ts, NULL);
        }
      }
      if (!fc_denied) {
        outmsg("QEMU_TEST: FAIL: fail-closed gate never denied %s within "
               "%dms (last errno=%d killed=%d) - the incomplete-scan "
               "branch is not denying\n",
               slow, deadline_ms, last_err, last_killed);
        stop_avd(fc_pid);
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n",
               drain_pipe(fc_pipe[0]));
        poweroff_now();
        return 1;
      }
      outmsg("QEMU_TEST: fail-closed gate DENIED the incomplete scan "
             "(EPERM, pre-exec)\n");

      /* Companion control: a small clean file under the SAME 1s budget
       * must still reach binfmt. This proves the EPERM above came
       * from the scan not concluding, not from the 1s budget denying
       * everything or the flag denying unconditionally. */
      exec_expect_failure(slow_clean, &fc_err, &fc_killed);
      if (fc_killed || fc_err != ENOEXEC) {
        outmsg("QEMU_TEST: FAIL: fail-closed gate did not allow the small "
               "clean file under the same 1s budget (errno=%d killed=%d, "
               "expected ENOEXEC %d) - it is denying on something other "
               "than incompleteness\n",
               fc_err, fc_killed, ENOEXEC);
        stop_avd(fc_pid);
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n",
               drain_pipe(fc_pipe[0]));
        poweroff_now();
        return 1;
      }
      outmsg("QEMU_TEST: fail-closed gate ALLOWED the small clean file "
             "under the same budget\n");

      if (kill(fc_pid, SIGTERM) != 0)
        die("kill(fail-closed avd, SIGTERM)");
      /* 60s, not 15s: under TCG the fail-closed avd's orderly teardown
       * takes ~14.5s (joining scan workers after a timed-out YARA
       * scan, YARA teardown, gate stop - all wall-clock slow under
       * emulation), so a 15s grace has under a second of margin and
       * flakes red on ordinary run-to-run jitter. Observed: the same
       * commit shut down in ~14.5s (pass) and ~15.2s (FAIL) on the
       * 7.2.6 leg across two runs. A genuinely stuck shutdown still
       * never exits, so the wider grace keeps the stuck-detection
       * property while absorbing emulator slowness. */
      if (!wait_for_exit(fc_pid, 60000, &code, &sig)) {
        outmsg("QEMU_TEST: FAIL: fail-closed avd did not exit within 60s "
               "of SIGTERM and had to be SIGKILLed\n");
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n",
               drain_pipe(fc_pipe[0]));
        poweroff_now();
        return 1;
      }
      if (sig != 0 || code != 0) {
        if (sig != 0)
          outmsg("QEMU_TEST: FAIL: fail-closed avd was killed by signal "
                 "%d during shutdown rather than exiting\n",
                 sig);
        else
          outmsg("QEMU_TEST: FAIL: fail-closed avd exited %d on SIGTERM, "
                 "not 0 - the gate gave up\n",
                 code);
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n",
               drain_pipe(fc_pipe[0]));
        poweroff_now();
        return 1;
      }

      /* Attribution, same as the verdict case: exit codes and errnos
       * say the right things happened; avd's own log says it did
       * them, and specifically through the incomplete branch. */
      fc_out = drain_pipe(fc_pipe[0]);
      close(fc_pipe[0]);
      if (!strstr(fc_out, "fanotify exec gate active") ||
          !strstr(fc_out, "fail-closed")) {
        outmsg("QEMU_TEST: FAIL: fail-closed avd never reported the gate "
               "active in fail-closed mode, yet the checks above passed "
               "- something other than the gate is producing these "
               "results\n");
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", fc_out);
        poweroff_now();
        return 1;
      }
      /* The per-event "did not complete" line goes to stderr, which
       * stays on the console (see the set-up comment where avd is
       * forked) - it is visible in the serial log above, not in this
       * pipe. What stdout carries is the gate's end-of-run tally,
       * where the incomplete-scan deny lands in the undecided column
       * by design (nothing was detected - see fanexec_handle_event()'s
       * comment). The exact tally is the assertion: "1 allowed" is
       * the small-clean control, "1 undecided" is the slow file
       * denied without a detection, "0 denied" rules out any
       * conviction path producing the EPERM. A fail-open regression
       * reads "2 allowed, 0 undecided" and fails here, same as at the
       * errno assertions above. */
      if (!strstr(fc_out, "1 allowed, 0 denied, 1 undecided")) {
        outmsg("QEMU_TEST: FAIL: fail-closed avd's tally is not \"1 "
               "allowed, 0 denied, 1 undecided\" - the slow exec's EPERM "
               "did not come from the incomplete-scan branch\n");
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", fc_out);
        poweroff_now();
        return 1;
      }
      outmsg("QEMU_TEST: fail-closed avd shut down cleanly and released "
             "the mark\n");
      outmsg("QEMU_TEST: fanotify fail-closed incomplete-scan check passed\n");
    }

    /* ---- #128: avd scans the file the kernel hashed, not whatever the
     * pathname names by the time it gets to it ----
     *
     * The netlink leg, not the gate: this avd runs WITHOUT
     * AVD_FANOTIFY_EXEC, so every verdict below comes from av.ko's
     * scan request and avd's answer to it. The kernel hashes the file
     * it pinned at the probe; avd used to re-open the request's path by
     * name, so a rename in between had YARA scan a decoy, and an unlink
     * made the open fail and avd answer CLEAN. The request now carries
     * the file's dev/ino, and avd scans only an fd that matches it -
     * the path, else /proc/<pid>/exe - and answers UNAVAILABLE when
     * neither does.
     *
     * The window is widened with the same test-only knob as the
     * TOCTOU batch: the work item parks for TOCTOU_WQ_DELAY_MS before
     * hashing, and avd only sees the request after that, so a swap
     * made right after exec lands before avd's open in all but the
     * slowest runs. Each half counts how often it actually won that
     * race and requires at least one, so a run where every swap lost
     * fails as vacuous instead of passing.
     *
     * (a) Unlink. Non-ELF malicious sample, exec fails ENOEXEC, then
     *     the file is unlinked. The exec'ing child is gone by the time
     *     avd looks, so /proc/<pid>/exe can't help either: the answer
     *     must be UNAVAILABLE, which under the default fail-open policy
     *     the kernel logs as event=unverified - and never as
     *     event=clean type=daemon, which is what the old CLEAN produced.
     *
     * (b) Rename. A copy of this binary (its .rodata carries
     *     malicious_content, the fixture rule's literal) exec'd in
     *     --linger mode, with a clean decoy renamed over its path once
     *     it is running. The path now names the decoy, so only the
     *     /proc/<pid>/exe fallback reaches the real file. Every attempt
     *     must end in SIGKILL; the old code scanned the decoy and let
     *     the child exit 43.
     *
     * Neither race reaches the rejection of an fd that opened fine but
     * is the wrong file: when the rename wins, the request already says
     * " (deleted)" and the open fails. So (c) and (d) hand avd such an
     * fd deterministically. avd runs in its own mount namespace, where
     * a clean decoy is bind-mounted over each target. The kernel execs
     * and hashes the target and d_path()s it to the same string, which
     * avd then opens and gets the decoy. The targets are non-ELF and
     * the exec fails ENOEXEC, so /proc/<pid>/exe is /init and can't
     * match either. The answer must be UNAVAILABLE (event=unverified),
     * where skipping the check scans the decoy and answers CLEAN. avd's
     * own "replaced since exec" line, with the decoy's and the target's
     * numbers, proves the open succeeded and the identity check did the
     * rejecting, rather than some other failure.
     *
     * (c) Inode mismatch: target and decoy both on /tmp, so only st_ino
     *     differs.
     * (d) Device mismatch: target and decoy each first in a fresh tmpfs,
     *     which numbers inodes per superblock, so st_ino is equal and
     *     only st_dev differs. Both are asserted with stat() first. */
    {
      /* 8: under the kernel's default printk ratelimit burst (10/5s),
       * which event=unverified is subject to. */
      const int unl_attempts = 8;
      pid_t ren_pids[4];
      const int ren_attempts = (int)(sizeof(ren_pids) / sizeof(ren_pids[0]));
      int unl_unverified = 0, unl_clean = 0, ren_killed = 0;
      int ren_via_exe = 0;
      pid_t r_pid;
      int r_pipe[2];
      char *r_out;
      char *log;
      char line_a[160], line_b[160];
      int ready = 0, i;
      struct timespec r_start;
      /* (c) and (d): [0] inode mismatch, [1] device mismatch. */
      static const char *const mm_name[2] = {"inode", "device"};
      static const char *const mm_target[2] = {"/tmp/id_ino_target",
                                               "/tmp/id_dev_a/sample"};
      static const char *const mm_decoy[2] = {"/tmp/id_ino_decoy",
                                              "/tmp/id_dev_b/sample"};
      struct stat mm_tst[2], mm_dst[2];

      if (mkdir("/tmp/id_dev_a", 0755) != 0 ||
          mkdir("/tmp/id_dev_b", 0755) != 0)
        die("mkdir #128 device-mismatch mounts");
      if (mount("tmpfs", "/tmp/id_dev_a", "tmpfs", 0, NULL) != 0 ||
          mount("tmpfs", "/tmp/id_dev_b", "tmpfs", 0, NULL) != 0)
        die("mount #128 device-mismatch tmpfs");
      for (i = 0; i < 2; i++) {
        write_file(mm_target[i], malicious_content);
        write_file(mm_decoy[i], clean_content);
        if (stat(mm_target[i], &mm_tst[i]) != 0 ||
            stat(mm_decoy[i], &mm_dst[i]) != 0)
          die("stat #128 mismatch target/decoy");
      }
      if (mm_tst[0].st_dev != mm_dst[0].st_dev ||
          mm_tst[0].st_ino == mm_dst[0].st_ino ||
          mm_tst[1].st_dev == mm_dst[1].st_dev ||
          mm_tst[1].st_ino != mm_dst[1].st_ino) {
        outmsg("QEMU_TEST: FAIL: #128 mismatch preconditions: inode case "
               "%u:%u/%llu vs %u:%u/%llu (want same dev, other ino), "
               "device case %u:%u/%llu vs %u:%u/%llu (want other dev, same "
               "ino)\n",
               major(mm_tst[0].st_dev), minor(mm_tst[0].st_dev),
               (unsigned long long)mm_tst[0].st_ino, major(mm_dst[0].st_dev),
               minor(mm_dst[0].st_dev), (unsigned long long)mm_dst[0].st_ino,
               major(mm_tst[1].st_dev), minor(mm_tst[1].st_dev),
               (unsigned long long)mm_tst[1].st_ino, major(mm_dst[1].st_dev),
               minor(mm_dst[1].st_dev), (unsigned long long)mm_dst[1].st_ino);
        poweroff_now();
        return 1;
      }

      if (pipe(r_pipe) != 0)
        die("pipe for #128 avd stdout");
      r_pid = fork();
      if (r_pid < 0)
        die("fork #128 avd");
      if (r_pid == 0) {
        char *const av_argv[] = {(char *)"/avd", NULL};

        close(r_pipe[0]);
        /* stderr too: (c)/(d) assert on avd's "replaced since exec"
         * line, which it writes there. */
        if (dup2(r_pipe[1], 1) < 0 || dup2(r_pipe[1], 2) < 0)
          _exit(120);
        close(r_pipe[1]);
        /* (c)/(d): the decoys sit over the targets only in avd's view.
         * Private first, so the binds can't propagate back to init's
         * namespace, where the targets are exec'd. */
        if (unshare(CLONE_NEWNS) != 0)
          _exit(122);
        if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0)
          _exit(123);
        for (i = 0; i < 2; i++)
          if (mount(mm_decoy[i], mm_target[i], NULL, MS_BIND, NULL) != 0)
            _exit(124 + i);
        setenv("AVD_RULES_DIR", "/av-rules", 1);
        setenv("AVD_CORPUS_FILE", "/av-corpus/fuzzy_hashes.txt", 1);
        setenv("AVD_TLSH_CORPUS_FILE", "/av-corpus/tlsh_hashes.txt", 1);
        setenv("AVD_QUARANTINE_DIR", "/tmp/av-quarantine", 1);
        setenv("AVD_SOCK_PATH", "/tmp/avd-128.sock", 1);
        setenv("LD_LIBRARY_PATH",
               "/lib:/usr/lib:/lib/aarch64-linux-gnu:/usr/lib/aarch64-linux-gnu",
               1);
        execv("/avd", av_argv);
        _exit(121);
      }
      close(r_pipe[1]);

      /* Readiness: a clean sample only yields event=clean type=daemon
       * once avd has registered and answered for it. Fresh name per
       * iteration so an earlier line can't satisfy a later check. */
      clock_gettime(CLOCK_MONOTONIC, &r_start);
      for (i = 0; !ready; i++) {
        struct timespec now, ts = {.tv_sec = 0, .tv_nsec = 200 * 1000 * 1000L};
        char probe[64];

        if (waitpid(r_pid, &code, WNOHANG) == r_pid) {
          outmsg("QEMU_TEST: FAIL: #128 avd exited during startup "
                 "(status %d)\n",
                 WIFEXITED(code) ? WEXITSTATUS(code) : -1);
          outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(r_pipe[0]));
          poweroff_now();
          return 1;
        }
        snprintf(probe, sizeof(probe), "/tmp/id_ready_%d", i);
        write_file(probe, clean_content);
        exec_expect_failure(probe, &err, &killed);
        nanosleep(&ts, NULL);
        snprintf(line_a, sizeof(line_a), "event=clean type=daemon path=\"%s\"",
                 probe);
        if (strstr(read_kernel_log(), line_a))
          ready = 1;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (!ready && (now.tv_sec - r_start.tv_sec) * 1000L >= deadline_ms) {
          outmsg("QEMU_TEST: FAIL: #128 avd never answered a scan request "
                 "within %dms\n",
                 deadline_ms);
          stop_avd(r_pid);
          outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(r_pipe[0]));
          poweroff_now();
          return 1;
        }
      }

      write_param_int(TOCTOU_DELAY_PARAM, TOCTOU_WQ_DELAY_MS);

      /* (a) unlink */
      for (i = 0; i < unl_attempts; i++) {
        char target[64];

        snprintf(target, sizeof(target), "/tmp/id_unlink_%d", i);
        write_file(target, malicious_content);
        exec_expect_failure(target, &err, &killed);
        /* ENOENT is fine: avd won this attempt's race, convicted the
         * file and quarantined it before the unlink got there. */
        if (unlink(target) != 0 && errno != ENOENT)
          die("unlink(#128 target)");
      }
      /* Each request waits TOCTOU_WQ_DELAY_MS before it reaches avd;
       * give the last of them time to be answered and logged. */
      {
        struct timespec ts = {.tv_sec = 3, .tv_nsec = 0};
        nanosleep(&ts, NULL);
      }
      log = read_kernel_log();
      for (i = 0; i < unl_attempts; i++) {
        char target[64];

        snprintf(target, sizeof(target), "/tmp/id_unlink_%d", i);
        /* Both d_path() spellings, closing quote included - see the
         * TOCTOU batch for why. */
        snprintf(line_a, sizeof(line_a), "event=clean type=daemon path=\"%s\"",
                 target);
        snprintf(line_b, sizeof(line_b),
                 "event=clean type=daemon path=\"%s (deleted)\"", target);
        if (strstr(log, line_a) || strstr(log, line_b))
          unl_clean++;
        snprintf(line_a, sizeof(line_a),
                 "event=unverified type=daemon path=\"%s\"", target);
        snprintf(line_b, sizeof(line_b),
                 "event=unverified type=daemon path=\"%s (deleted)\"", target);
        if (strstr(log, line_a) || strstr(log, line_b))
          unl_unverified++;
      }

      /* (b) rename */
      for (i = 0; i < ren_attempts; i++) {
        char target[64], decoy[64];
        int sync_pipe[2];
        char byte;
        pid_t pid;

        snprintf(target, sizeof(target), "/tmp/id_rename_%d", i);
        snprintf(decoy, sizeof(decoy), "/tmp/id_rename_decoy_%d", i);
        copy_file("/init", target);
        write_file(decoy, clean_content);
        if (pipe(sync_pipe) != 0)
          die("pipe for #128 linger sync");
        pid = fork();
        if (pid < 0)
          die("fork #128 linger");
        if (pid == 0) {
          char *const l_argv[] = {target, (char *)"--linger", NULL};

          close(sync_pipe[0]);
          if (dup2(sync_pipe[1], 3) < 0)
            _exit(120);
          if (sync_pipe[1] != 3)
            close(sync_pipe[1]);
          execv(target, l_argv);
          _exit(121);
        }
        ren_pids[i] = pid;
        close(sync_pipe[1]);
        if (read(sync_pipe[0], &byte, 1) != 1) {
          /* Killed before it got to main() - avd won the race outright
           * via the path. Still a kill; counted below. */
        }
        close(sync_pipe[0]);
        if (rename(decoy, target) != 0)
          die("rename(#128 decoy)");
        if (!wait_for_exit(pid, 30000, &code, &sig)) {
          outmsg("QEMU_TEST: FAIL: #128 rename attempt %d: pid %d still "
                 "running 30s after its path was swapped - avd scanned the "
                 "decoy and nothing killed the real exec\n",
                 i, (int)pid);
          write_param_int(TOCTOU_DELAY_PARAM, 0);
          stop_avd(r_pid);
          outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(r_pipe[0]));
          poweroff_now();
          return 1;
        }
        if (sig == SIGKILL) {
          ren_killed++;
        } else {
          outmsg("QEMU_TEST: FAIL: #128 rename attempt %d: pid %d exited "
                 "(code=%d sig=%d) instead of being killed - the swapped-in "
                 "decoy was scanned in place of the exec'd file\n",
                 i, (int)pid, code, sig);
          write_param_int(TOCTOU_DELAY_PARAM, 0);
          stop_avd(r_pid);
          outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(r_pipe[0]));
          poweroff_now();
          return 1;
        }
        /* The decoy must still be at the path: quarantine after a
         * /proc/<pid>/exe scan must never remove what now sits there. */
        if (access(target, F_OK) != 0) {
          outmsg("QEMU_TEST: FAIL: #128 rename attempt %d: the decoy at %s "
                 "was removed - quarantine unlinked a file it never "
                 "scanned\n",
                 i, target);
          write_param_int(TOCTOU_DELAY_PARAM, 0);
          stop_avd(r_pid);
          outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(r_pipe[0]));
          poweroff_now();
          return 1;
        }
      }

      write_param_int(TOCTOU_DELAY_PARAM, 0);

      /* (c)/(d). event=unverified is pr_warn_ratelimited (10 per 5s),
       * and the unlink arm spent 8 of them; wait out the window so a
       * missing line here can't be the ratelimit. */
      {
        struct timespec ts = {.tv_sec = 5, .tv_nsec = 0};
        nanosleep(&ts, NULL);
      }
      for (i = 0; i < 2; i++)
        exec_expect_failure(mm_target[i], &err, &killed);
      {
        struct timespec ts = {.tv_sec = 3, .tv_nsec = 0};
        nanosleep(&ts, NULL);
      }
      log = read_kernel_log();

      if (kill(r_pid, SIGTERM) != 0)
        die("kill(#128 avd, SIGTERM)");
      if (!wait_for_exit(r_pid, 60000, &code, &sig)) {
        outmsg("QEMU_TEST: FAIL: #128 avd did not exit within 60s of "
               "SIGTERM\n");
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(r_pipe[0]));
        poweroff_now();
        return 1;
      }
      r_out = drain_pipe(r_pipe[0]);
      close(r_pipe[0]);
      for (i = 0; i < ren_attempts; i++) {
        snprintf(line_a, sizeof(line_a), "via /proc/%d/exe", (int)ren_pids[i]);
        if (strstr(r_out, line_a))
          ren_via_exe++;
      }

      outmsg("QEMU_TEST: #128 unlink: %d/%d unverified, %d clean; rename: "
             "%d/%d killed, %d via /proc/<pid>/exe\n",
             unl_unverified, unl_attempts, unl_clean, ren_killed, ren_attempts,
             ren_via_exe);
      if (unl_clean != 0) {
        outmsg("QEMU_TEST: FAIL: #128: %d unlinked exec(s) were logged "
               "event=clean type=daemon - avd answered CLEAN for a file it "
               "never read\n",
               unl_clean);
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", r_out);
        poweroff_now();
        return 1;
      }
      if (unl_unverified == 0 || ren_via_exe == 0) {
        outmsg("QEMU_TEST: FAIL: #128: vacuous run - %s never won its race "
               "against avd's open (unverified=%d, via-exe=%d), so the "
               "identity check was not exercised. Is %s set by this "
               "build?\n",
               unl_unverified == 0 ? "the unlink" : "the rename",
               unl_unverified, ren_via_exe, TOCTOU_DELAY_PARAM);
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", r_out);
        poweroff_now();
        return 1;
      }
      for (i = 0; i < 2; i++) {
        char want[256];
        const char *hit;
        size_t len;

        snprintf(line_a, sizeof(line_a), "event=clean type=daemon path=\"%s\"",
                 mm_target[i]);
        if (strstr(log, line_a)) {
          outmsg("QEMU_TEST: FAIL: #128 %s mismatch: %s was logged "
                 "event=clean type=daemon - avd scanned the decoy bound over "
                 "it instead of rejecting a file with the wrong identity\n",
                 mm_name[i], mm_target[i]);
          outmsg("QEMU_TEST: --- avd output ---\n%s\n", r_out);
          poweroff_now();
          return 1;
        }
        /* avd opened the decoy, and rejected it on identity alone. */
        snprintf(want, sizeof(want),
                 "avd: \"%s\" is now %u:%u ino %llu, not the %u:%u ino %llu "
                 "the kernel hashed",
                 mm_target[i], major(mm_dst[i].st_dev), minor(mm_dst[i].st_dev),
                 (unsigned long long)mm_dst[i].st_ino, major(mm_tst[i].st_dev),
                 minor(mm_tst[i].st_dev), (unsigned long long)mm_tst[i].st_ino);
        if (!strstr(r_out, want)) {
          outmsg("QEMU_TEST: FAIL: #128 %s mismatch: avd never reported "
                 "rejecting the decoy at %s (expected '%s')\n",
                 mm_name[i], mm_target[i], want);
          outmsg("QEMU_TEST: --- avd output ---\n%s\n", r_out);
          poweroff_now();
          return 1;
        }
        /* ...and answered UNAVAILABLE for the target's identity. */
        snprintf(line_a, sizeof(line_a),
                 "event=unverified type=daemon path=\"%s\" ", mm_target[i]);
        snprintf(want, sizeof(want), " dev=%u:%u ino=%llu ",
                 major(mm_tst[i].st_dev), minor(mm_tst[i].st_dev),
                 (unsigned long long)mm_tst[i].st_ino);
        hit = strstr(log, line_a);
        len = hit ? strcspn(hit, "\n") : 0;
        if (!hit || !memmem(hit, len, want, strlen(want))) {
          outmsg("QEMU_TEST: FAIL: #128 %s mismatch: no event=unverified "
                 "for %s with%s - avd did not answer UNAVAILABLE\n",
                 mm_name[i], mm_target[i], want);
          outmsg("QEMU_TEST: --- avd output ---\n%s\n", r_out);
          poweroff_now();
          return 1;
        }
        outmsg("QEMU_TEST: #128 %s mismatch: decoy opened at the request "
               "path and rejected, answered UNAVAILABLE\n",
               mm_name[i]);
      }
      umount2("/tmp/id_dev_a", MNT_DETACH);
      umount2("/tmp/id_dev_b", MNT_DETACH);
      outmsg("QEMU_TEST: daemon scan identity check passed\n");
    }

    /* ---- #102: a hardened avd, end to end, with its own capabilities
     * reduced ----
     *
     * AVD_SCAN_PROCS_HARDEN=1 runs scans in unprivileged workers and
     * reduces every avd thread to HARDENED_AVD_CAPS (daemon_caps.h). The
     * unit test (tests/test_scanproc_harden.sh) shows each kept
     * capability works on its own; only here does the whole chain run on
     * reduced threads against a real av.ko: the gate's responder denying
     * an exec (fanotify response, quarantine of the file), and av.ko's
     * netlink request answered by a reduced scan thread through a
     * hardened worker - that verdict is a GENL_ADMIN_PERM send, which
     * needs the kept CAP_NET_ADMIN on the sending thread. A capability
     * avd needs but no longer has shows up here as a missing denial or
     * kill, and a system call its filter (daemon_filter.h) lacks as an avd
     * killed by SIGSYS. */
    {
      const char *h_gate = "/tmp/hard_gate_malicious";
      /* On the rootfs, not the marked /tmp: only av.ko's netlink path
       * sees this exec, so its kill can only come from avd's verdict. */
      const char *h_nl = "/hard_nl_malicious";
      char h_why[256], h_line[160];
      int h_pipe[2], h_waited = 0, h_denied = 0, h_reduced = 0;
      int h_code, h_sig, h_killed = 0;
      pid_t h_pid, h_child;
      char *h_out;

      /* Hardened workers run as `nobody`, which avd resolves with
       * getpwnam(); this initramfs has no /etc of its own. */
      if (mkdir("/etc", 0755) != 0 && errno != EEXIST)
        die("mkdir /etc");
      write_file("/etc/passwd", "root:x:0:0:root:/:/sbin/nologin\n"
                                "nobody:x:65534:65534:nobody:/:/sbin/nologin\n");
      write_file("/etc/group", "root:x:0:\nnogroup:x:65534:\n");

      if (pipe(h_pipe) != 0)
        die("pipe for hardened avd stdout");
      h_pid = fork();
      if (h_pid < 0)
        die("fork hardened avd");
      if (h_pid == 0) {
        char *const av_argv[] = {(char *)"/avd", NULL};

        close(h_pipe[0]);
        if (dup2(h_pipe[1], 1) < 0)
          _exit(120);
        close(h_pipe[1]);
        setenv("AVD_RULES_DIR", "/av-rules", 1);
        setenv("AVD_CORPUS_FILE", "/av-corpus/fuzzy_hashes.txt", 1);
        setenv("AVD_TLSH_CORPUS_FILE", "/av-corpus/tlsh_hashes.txt", 1);
        setenv("AVD_QUARANTINE_DIR", "/tmp/av-quarantine", 1);
        setenv("AVD_SOCK_PATH", "/tmp/avd-hard.sock", 1);
        setenv("LD_LIBRARY_PATH",
               "/lib:/usr/lib:/lib/aarch64-linux-gnu:/usr/lib/aarch64-linux-gnu",
               1);
        setenv("AVD_SCAN_PROCS", "2", 1);
        setenv("AVD_SCAN_PROCS_HARDEN", "1", 1);
        setenv("AVD_FANOTIFY_EXEC", "1", 1);
        setenv("AVD_FANOTIFY_MARK", "/tmp", 1);
        execv("/avd", av_argv);
        _exit(121);
      }
      close(h_pipe[1]);

      /* The gate denying an exec means avd is fully up: fanexec_init()
       * is the main thread's last step before it reduces itself. */
      while (h_waited < deadline_ms && !h_denied) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 200 * 1000 * 1000L};

        if (waitpid(h_pid, &h_code, WNOHANG) == h_pid) {
          outmsg("QEMU_TEST: FAIL: hardened avd exited during startup "
                 "(status %d) - see its stderr above for the refusal\n",
                 WIFEXITED(h_code) ? WEXITSTATUS(h_code) : -1);
          outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(h_pipe[0]));
          poweroff_now();
          return 1;
        }
        write_file(h_gate, malicious_content);
        exec_expect_failure(h_gate, &err, &killed);
        if (!killed && err == EPERM)
          h_denied = 1;
        else {
          nanosleep(&ts, NULL);
          h_waited += 200;
        }
      }
      if (!h_denied) {
        outmsg("QEMU_TEST: FAIL: hardened avd's exec gate never denied %s "
               "within %dms - a responder or scan thread may lack a "
               "capability it needs\n",
               h_gate, deadline_ms);
        stop_avd(h_pid);
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(h_pipe[0]));
        poweroff_now();
        return 1;
      }
      if (stat(h_gate, &st) == 0) {
        outmsg("QEMU_TEST: FAIL: hardened avd denied %s but did not "
               "quarantine it - the quarantine path lacks a capability\n",
               h_gate);
        stop_avd(h_pid);
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(h_pipe[0]));
        poweroff_now();
        return 1;
      }
      outmsg("QEMU_TEST: hardened avd: gate denied and quarantined\n");

      /* Every thread reduced. The main thread reduces right after the
       * gate comes up, so give it a moment rather than racing it. */
      for (int i = 0; i < 50 && !h_reduced; i++) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 100 * 1000 * 1000L};

        h_reduced = avd_threads_reduced(h_pid, HARDENED_AVD_CAPS, h_why,
                                        sizeof(h_why));
        if (!h_reduced)
          nanosleep(&ts, NULL);
      }
      if (!h_reduced) {
        outmsg("QEMU_TEST: FAIL: hardened avd has a thread that is not "
               "fully reduced: %s\n",
               h_why);
        stop_avd(h_pid);
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(h_pipe[0]));
        poweroff_now();
        return 1;
      }
      outmsg("QEMU_TEST: hardened avd: every thread holds only %llx, with "
             "NoNewPrivs and a seccomp filter\n",
             HARDENED_AVD_CAPS);

      /* av.ko's netlink path: the kill comes from avd's verdict. The
       * child stays alive after its failed exec until it is killed (or
       * 30 s pass), because av.ko only kills - and logs - a task that
       * still exists, and a hardened round trip under emulation can take
       * longer than run_and_wait()'s one second. */
      write_file(h_nl, malicious_content);
      if (chmod(h_nl, 0755) != 0)
        die("chmod hardened netlink sample");
      h_child = fork();
      if (h_child < 0)
        die("fork hardened netlink exec");
      if (h_child == 0) {
        char *const argv[] = {(char *)h_nl, NULL};
        volatile char touch = h_nl[0];

        (void)touch;
        execv(h_nl, argv);
        sleep(30);
        _exit(127);
      }
      if (wait_for_exit(h_child, 40000, &h_code, &h_sig)) {
        h_killed = (h_sig == SIGKILL);
      } else {
        kill(h_child, SIGKILL);
        waitpid(h_child, NULL, 0);
      }
      snprintf(h_line, sizeof(h_line),
               "event=detected action=kill type=daemon path=\"%s\"", h_nl);
      if (!h_killed || !strstr(read_kernel_log(), h_line)) {
        outmsg("QEMU_TEST: FAIL: av.ko did not kill %s on hardened avd's "
               "verdict (killed=%d, '%s' %s in the kernel log) - a scan "
               "thread could not send its verdict (CAP_NET_ADMIN?)\n",
               h_nl, h_killed, h_line,
               strstr(read_kernel_log(), h_line) ? "present" : "absent");
        stop_avd(h_pid);
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(h_pipe[0]));
        poweroff_now();
        return 1;
      }
      outmsg("QEMU_TEST: hardened avd: netlink verdict killed the exec\n");

      if (kill(h_pid, SIGTERM) != 0)
        die("kill(hardened avd, SIGTERM)");
      if (!wait_for_exit(h_pid, 15000, &h_code, &h_sig) || h_sig ||
          h_code != 0) {
        outmsg("QEMU_TEST: FAIL: hardened avd did not shut down cleanly "
               "(code=%d sig=%d) - its shutdown path lacks a capability or a "
               "system call (sig=31)\n",
               h_code, h_sig);
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", drain_pipe(h_pipe[0]));
        poweroff_now();
        return 1;
      }
      h_out = drain_pipe(h_pipe[0]);
      close(h_pipe[0]);
      if (!strstr(h_out, "capabilities reduced to 0x8103f")) {
        outmsg("QEMU_TEST: FAIL: hardened avd never logged its capability "
               "reduction\n");
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", h_out);
        poweroff_now();
        return 1;
      }
      if (!strstr(h_out, "system call filter on in the daemon (enforcing)")) {
        outmsg("QEMU_TEST: FAIL: hardened avd never logged its system call "
               "filter\n");
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", h_out);
        poweroff_now();
        return 1;
      }
      if (!strstr(h_out,
                  "rules and corpora loaded by an unprivileged process")) {
        outmsg("QEMU_TEST: FAIL: hardened avd did not load its rules in "
               "the unprivileged loader\n");
        outmsg("QEMU_TEST: --- avd stdout ---\n%s\n", h_out);
        poweroff_now();
        return 1;
      }
      outmsg("QEMU_TEST: hardened daemon capability check passed\n");
    }
  }

  pass_and_poweroff();
  return 0; /* unreached */
}
