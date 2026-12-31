/*
 * main.c - av module entry point: kprobe on the kernel's exec path
 * (exec), workqueue-deferred multi-algorithm hashing (MD5/SHA-1/
 * SHA-256), lookup against the runtime-managed signature table
 * (sigtable.c), kill on match.
 *
 * ARCHITECTURE NOTE: kprobe pre-handlers run in an ATOMIC context - no
 * sleeping, no file I/O, no GFP_KERNEL. handler_pre_bprm_check() only
 * pins the exec's struct file (a refcount bump) and schedules a work
 * item; all file I/O, hashing, and signature lookups happen in
 * av_work_fn(), which runs in a normal sleepable process context via a
 * dedicated workqueue. See the v0.1.0 changelog for the incident that
 * made this non-negotiable: an earlier version did the hashing
 * directly in the kprobe handler and corrupted kernel state on every
 * execve.
 *
 * v0.2.0 changes from v0.1.0:
 *   - signatures are no longer hardcoded - they live in a kernel
 *     hashtable (sigtable.c), managed at runtime via
 *     /proc/kernel_av_signatures
 *   - hashes are computed for MD5, SHA-1, and SHA-256 in a single file
 *     read pass; a match on any one algorithm triggers a kill
 *
 * v0.3.0-prep changes:
 *   - added a Generic Netlink channel (netlink_chan.c) to a userspace
 *     daemon (avd). On a signature miss, the daemon gets a second look
 *     (stubbed as always-clean until the real YARA/heuristic logic
 *     lands in avd - see docs/netlink-protocol.md and
 *     userspace/avd/avd.c). Fail-open if no daemon is connected or it
 *     doesn't respond within daemon_timeout_ms.
 *
 * v0.8.0 changes: behavioral heuristics (behavior.c), back on the
 * kernel side after several userspace-only milestones. Three new
 * kprobe hooks - openat, unlink, unlinkat - follow the SAME atomic-
 * context discipline as the execve hook: pre-handlers only copy a
 * path string (GFP_ATOMIC) and schedule work; all logic (sensitive-
 * path matching, sliding-window counting, self-delete comparison,
 * the actual kill) happens in behavior.c, called from workqueue
 * context. Deliberately hooks openat (path directly available as a
 * user pointer) rather than write() (only gives an fd - resolving
 * that to a path from a DIFFERENT process's file table inside a
 * workqueue is a genuinely risky, version-fragile kernel API area
 * that this design avoids entirely).
 *
 * Later addition: rename/renameat/renameat2 hooks, closing a
 * previously-documented gap - ransomware's actual encryption-pass
 * signature is renaming files to add an extension (document.docx ->
 * document.docx.crypt), which none of the hooks above observed. Same
 * atomic-context discipline again: the pre-handler renders TWO path
 * strings and schedules work; av_behavior_check_rename() in behavior.c does
 * the actual extension-append-shape detection, sliding-window
 * counting, and sensitive-path check. See behavior.h/behavior.c and
 * README.md for the detection design.
 *
 * Later still (issues #2/#94): the exec hook moved off the syscall
 * boundary. It used to be two kprobes, on __arm64_sys_execve and
 * __arm64_sys_execveat, that copied the pathname ARGUMENT out of
 * userspace with strncpy_from_user() and re-opened it later in
 * av_work_fn(). That shape had two holes it could not close: a
 * pathname whose page was not resident yet could not be copied from
 * atomic context at all (a silent, deterministic fail-open - see
 * tests/qemu-boot/cold_launcher.c), and the later re-open was a
 * different lookup from the one the kernel actually exec'd, so a
 * mid-flight swap made the scan read a decoy while the real image ran
 * (exec-time TOCTOU). Both are gone: a single kprobe on the kernel's
 * own exec path receives struct linux_binprm, whose ->file is the
 * kernel's own open file for the image it is about to run. The
 * pre-handler pins that file with get_file() and av_work_fn() hashes
 * it directly - no copy from user memory, no path re-resolution, no
 * second open. See handler_pre_bprm_check() and av_work_fn().
 *
 * The unlink and rename hooks have moved off the syscall entry points
 * too, to the kernel's security_path_*() hooks (see "path hooks" below),
 * which also see io_uring and 32-bit calls. Only the open hook still
 * probes a syscall by name.
 *
 * Build:   make
 * Load:    sudo insmod av.ko
 * Seed:    a default EICAR SHA-256 signature is added at module load
 *          (see av_init) so testing works out of the box; add more via
 *          /proc/kernel_av_signatures or the avctl CLI
 *          (userspace/avctl/).
 * Check:   dmesg | tail -20
 * Unload:  sudo rmmod av
 */

#include <crypto/hash.h>
#include <linux/compat.h> /* is_compat_task() */
#include <linux/binfmts.h>
#include <linux/capability.h>
#include <linux/crypto.h>
#include <linux/dcache.h>
#include <linux/delay.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/hashtable.h>
#include <linux/init.h>
#include <linux/kdev_t.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/pid.h>
#include <linux/proc_fs.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h> /* task_pt_regs() needs task_stack_page() */
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/workqueue.h>

#include "av_log.h"
#include "behavior.h"
#include "netlink_chan.h"
#include "netlink_proto.h"
#include "sigtable.h"

/* The unlink/rmdir/rename hooks need the path-based LSM hooks. AppArmor,
 * TOMOYO and Landlock all select this. */
#ifndef CONFIG_SECURITY_PATH
#error "av.ko needs CONFIG_SECURITY_PATH=y: the unlink/rename hooks probe security_path_unlink(), security_path_rmdir() and security_path_rename(), which are inline stubs without it"
#endif

/* Hash read chunk size - a load-time module param rather than a
 * compile-time constant, so operators can tune hashing throughput
 * without rebuilding (issue #14). Validated in av_init(): out of range
 * falls back to the default with a warning. Bounded above because this
 * is a single kmalloc() - large high-order allocations fail under
 * memory pressure - and below because sub-1KB chunks just multiply
 * kernel_read() loop iterations for no benefit. */
#define READ_CHUNK_SIZE_DEFAULT 4096
#define READ_CHUNK_SIZE_MIN 1024
#define READ_CHUNK_SIZE_MAX 65536
static int read_chunk_size = READ_CHUNK_SIZE_DEFAULT;
module_param(read_chunk_size, int, 0444);
MODULE_PARM_DESC(read_chunk_size,
                 "hash_file_multi() read chunk size in bytes (default 4096, within [1024, 65536], otherwise reset to the default at load)");
#define MAX_HASH_FILE_SIZE_DEFAULT                                             \
  (256 * 1024 * 1024) /* 256 MB cap on what                                    \
                       * hash_file_multi() will read - without                 \
                       * it, execve of a multi-GB binary hashes                \
                       * the whole thing inline in the worker,                 \
                       * tying up a workqueue thread for as                    \
                       * long as that takes; see the S_ISREG/                  \
                       * i_size checks below (a FIFO/device can                \
                       * no longer reach them since the exec                   \
                       * hook moved onto the exec path itself -                \
                       * that path's own open refuses a                        \
                       * non-regular file before that runs).                   \
                       *                                                       \
                       * Same load-time-tunable contract as                     \
                       * read_chunk_size above (issue #14): set                 \
                       * at insmod/modprobe.d time, validated                   \
                       * in av_init(). */
#define MAX_HASH_FILE_SIZE_MIN (1 * 1024 * 1024)
#define MAX_HASH_FILE_SIZE_MAX (1024 * 1024 * 1024)
static int max_hash_file_size = MAX_HASH_FILE_SIZE_DEFAULT;
module_param(max_hash_file_size, int, 0444);
MODULE_PARM_DESC(max_hash_file_size,
                 "max bytes hash_file_multi() will read, in bytes (default 268435456 = 256MB, within [1MB, 1GB], otherwise reset to the default at load)");
#define DAEMON_TIMEOUT_MS_DEFAULT                                              \
  12000 /* fail-open if the daemon doesn't answer                              \
         * in time - see docs/netlink-protocol.md                              \
         * for the fail-open vs fail-closed                                    \
         * discussion.                                                         \
         *                                                                     \
         * Was 2000: avd's own SCAN_TIMEOUT_SECS                               \
         * (avd.c) is 10s, so any scan taking                                  \
         * longer than 2s had its verdict                                      \
         * dropped as an "unknown/expired reqid"                               \
         * here regardless of what avd decided -                               \
         * the exec got killed by THIS timeout's                               \
         * fail-open path, and avd's 10s budget                                \
         * was effectively dead code. 12000ms                                  \
         * gives a couple seconds of headroom                                  \
         * over avd's real worst case rather                                   \
         * than matching it exactly, so a scan                                 \
         * that legitimately takes close to 10s                                \
         * still gets to deliver its verdict                                   \
         * instead of racing this timeout.                                     \
         *                                                                     \
         * Same load-time-tunable contract as                                   \
         * read_chunk_size above (issue #14): set                               \
         * at insmod/modprobe.d time, validated                                 \
         * in av_init(). Lowering this below                                   \
         * avd's own scan budget reintroduces                                   \
         * the verdict-race above by                                            \
         * construction - only do so                                            \
         * deliberately. */
#define DAEMON_TIMEOUT_MS_MIN 1000
#define DAEMON_TIMEOUT_MS_MAX 120000
static int daemon_timeout_ms = DAEMON_TIMEOUT_MS_DEFAULT;
module_param(daemon_timeout_ms, int, 0444);
MODULE_PARM_DESC(daemon_timeout_ms,
                 "ms to wait for avd's verdict before failing open (default 12000, within [1000, 120000], otherwise reset to the default at load)");

/* The exec hook probes the kernel's own exec path with the target
 * already open, not the execve/execveat syscall entry points (issues
 * #2/#94). By the time the probed function runs, the pathname has
 * already been copied in by getname() and the target is open as
 * bprm->file, so the pre-handler never has to read user memory from
 * atomic context. The old syscall-entry hooks did, via
 * strncpy_from_user(), and a pathname on a not-yet-resident page made
 * that copy fail with -EFAULT and the exec go unscanned every time.
 * Hashing bprm->file itself also means the file hashed is the file
 * being executed, not whatever a later re-open of the path finds.
 *
 * WHICH function it probes is decided at load time, by trying these
 * candidates in order, because neither is universally probeable and
 * the two fail on opposite kernels:
 *
 *   bprm_execve() is the single caller of the binfmt search (both
 *   exec_binprm() and search_binary_handler() inline into it on the
 *   kernels this was checked against, which is why neither of those
 *   names is in the candidate list). Since 6.8 (978ffcbf00d8, "execve:
 *   open the executable file before doing anything else") it is
 *   entered with bprm->file already set by alloc_bprm() and before any
 *   binfmt handler has looked at the image, which is exactly the point
 *   this module wants. On 5.9-6.7 it exists but opens the file ITSELF
 *   (bprm_execve(bprm, fd, filename, flags) -> do_open_execat()), so
 *   at function entry bprm->file is still NULL: the probe would
 *   register fine and then skip every exec at the !bprm->file guard,
 *   and the loop in av_init() would never get to try the fallback.
 *   Hence av_exec_hook_usable() skips it before 6.8, and older
 *   kernels go straight to security_bprm_check(), which predates the
 *   LSM static-call conversion there and so is probeable. (Before 5.9
 *   there is no bprm_execve at all.) It is file-local to fs/exec.c,
 *   so it is a local text symbol rather than
 *   an exported one - register_kprobe() resolves those through
 *   kallsyms perfectly well, but a compiler that chose to inline it
 *   into its two callers, or to clone it (bprm_execve.constprop.0),
 *   would take the name away.
 *
 *   security_bprm_check() is the LSM mediation point that search
 *   reaches, called with the same bprm. Being a global symbol it can
 *   never be inlined or renamed - but since the LSM layer moved hook
 *   dispatch to static calls, the first static-key branch of the
 *   unrolled dispatch loop sits at OFFSET 0 of the function, and
 *   register_kprobe() refuses any address claimed by
 *   jump_label_text_reserved() with a bare -EINVAL. So it is
 *   unprobeable on kernels new enough to have that conversion and a
 *   sound fallback on everything older. (On a CONFIG_SECURITY=n
 *   kernel it is a static inline with no symbol at all, which the
 *   same lookup reports as -ENOENT. Nothing here references the
 *   symbol at compile time, so no build-time config gate is needed -
 *   just don't expect the fallback to be there.)
 *
 * Both take struct linux_binprm * as their first argument, so one
 * pre-handler serves either, and av_init() logs which one it bound
 * to. If a kernel ever has neither, av_init() fails rather than
 * loading a module that silently scans no execs at all.
 *
 * Unlike the openat hook below (which is registered by hardcoded
 * __arm64_sys_* symbol name),
 * neither candidate is arch-specific: the sister antivirus_x86-64
 * tree registers the identical probe. */
static const char *const av_exec_hook_candidates[] = {
    "bprm_execve",
    "security_bprm_check",
};

/* The 6.8 gate on bprm_execve described above. A plain C condition
 * rather than an #if around the array entry: cppcheck lints av/
 * without kernel headers (lint.yml, .githooks/pre-commit) and errors
 * out on an #if it cannot evaluate, while the compiler folds this to a
 * constant either way. */
static bool av_exec_hook_usable(const char *sym) {
  if (LINUX_VERSION_CODE < KERNEL_VERSION(6, 8, 0) &&
      strcmp(sym, "bprm_execve") == 0)
    return false;
  return true;
}

/* .symbol_name is filled in at load time from the candidate list
 * above, so it is deliberately not initialized here. */
static struct kprobe kp_bprm_check;
/* Self-delete detection on exec identity (#130): the commit point of an
 * exec, and the two places a name is removed. Probed rather than
 * registered as LSM hooks because modules cannot register LSM hooks.
 *
 * The commit point is setup_new_exec(), not
 * security_bprm_committing_creds() as in the sister antivirus_x86-64
 * tree: on arm64 that LSM entry point has the same static-call branch
 * at offset 0 that makes security_bprm_check() unprobeable (see
 * av_exec_hook_candidates above), and register_kprobe() refuses it with
 * -EINVAL. setup_new_exec() is exported (never inlined or renamed) and
 * every binfmt loader calls it straight after begin_new_exec() returns
 * 0, so it is also past the point of no return and after de_thread(). */
static struct kprobe kp_bprm_committing = {
    .symbol_name = "setup_new_exec",
};
static struct kprobe kp_inode_unlink = {
    .symbol_name = "security_inode_unlink",
};
static struct kprobe kp_inode_rename = {
    .symbol_name = "security_inode_rename",
};
/* If either cannot be probed on some kernel, that costs only self-delete
 * detection (and av_path_hook_check()), not the module, so a failed
 * registration is a warning and these record which probes actually need
 * unregistering. */
static bool kp_inode_unlink_on;
static bool kp_inode_rename_on;
static struct kprobe kp_openat = {
    .symbol_name = "__arm64_sys_openat",
};
/* openat2() is a separate syscall, not a variant of openat() - without
 * its own kprobe every write-intent open through it bypasses both
 * write-open heuristics (sensitive-path writes and the rapid-write
 * counter) completely. */
static struct kprobe kp_openat2 = {
    .symbol_name = "do_sys_openat2",
};
/* Sensitive-path removal and rename tracking - see "path hooks" below. */
static struct kprobe kp_path_unlink = {
    .symbol_name = "security_path_unlink",
};
static struct kprobe kp_path_rmdir = {
    .symbol_name = "security_path_rmdir",
};
static struct kprobe kp_path_rename = {
    .symbol_name = "security_path_rename",
};

static struct workqueue_struct *av_wq;

/* Bound on struct av_work / av_openat_work / av_unlink_work /
 * av_rename_work allocations currently in flight - kmalloc'd by a
 * kprobe *_pre handler in atomic context, not yet kfree'd by the
 * matching *_work_fn() once it runs on av_wq. Each of these structs
 * carries one or two PATH_MAX buffers, so with no cap here a fast
 * unlink/rename/openat storm (rm -rf on a big tree, a git checkout,
 * a container build, or an attacker's own loop) queues an unbounded
 * number of GFP_ATOMIC allocations - gigabytes off the atomic
 * reserves - before a single item is drained by the workqueue.
 * Past this bound, handlers fail open (skip the event, exec/open/
 * unlink/rename proceeds unobserved) rather than allocate further -
 * a handful of dropped behavioral events under extreme, sustained
 * load is a far smaller risk than exhausting atomic memory
 * system-wide, which affects every other kernel subsystem too. */
#define AV_MAX_INFLIGHT_WORK_DEFAULT 4096
#define AV_MAX_INFLIGHT_WORK_MIN 1024
#define AV_MAX_INFLIGHT_WORK_MAX 65536
/* Same load-time-tunable contract as read_chunk_size above (issue #14):
 * set at insmod/modprobe.d time, validated in av_init(). The lower
 * bound keeps this strictly above AV_EXEC_RESERVED_WORK below - at or
 * below it the non-exec cap (full budget minus the exec reservation)
 * would be zero or negative and every openat/unlink/rename event would
 * be dropped unconditionally. */
static int av_max_inflight_work = AV_MAX_INFLIGHT_WORK_DEFAULT;
module_param(av_max_inflight_work, int, 0444);
MODULE_PARM_DESC(av_max_inflight_work,
                 "max in-flight kprobe work allocations before handlers fail open (default 4096, within [1024, 65536] and above AV_EXEC_RESERVED_WORK (512), otherwise reset to the default at load)");
/* Slots reserved exclusively for the exec hook: openat and the
 * unlink/rmdir/rename path hooks are capped at
 * (av_max_inflight_work - AV_EXEC_RESERVED_WORK) via
 * av_work_admit_nonexec() below, so a burst of those (e.g. `rm -rf`
 * on a big tree) can never fully starve exec detection - exec always
 * has this much headroom to itself, on top of whatever the non-exec
 * hooks aren't currently using. One shared counter, not a separate
 * one per class: exec is still free to use the full budget when
 * non-exec traffic is quiet, it just can't be shut out entirely. */
#define AV_EXEC_RESERVED_WORK 512
static atomic_t av_inflight_work = ATOMIC_INIT(0);

/* Workqueue concurrency cap - see the comment beside its use in
 * av_init() below. A module param (not just a compile-time constant)
 * since the right value depends on the host's core count and how
 * bursty its exec/write workload is, which an operator shouldn't have
 * to rebuild the module to tune. Read-only: av_wq is created once at
 * module load from this value, so changing it after load wouldn't do
 * anything without also plumbing workqueue_set_max_active() through a
 * write callback - not worth the complexity for a knob this rarely
 * touched. Set it at `insmod`/modprobe.d time instead. */
#define AV_WQ_MAX_ACTIVE_DEFAULT 32
#define AV_WQ_MAX_ACTIVE_MIN 1
/* WQ_UNBOUND_MAX_ACTIVE (include/linux/workqueue.h) is the kernel's
 * own hard cap on an unbound workqueue's max_active - alloc_workqueue()
 * silently clamps anything above it down rather than erroring, so
 * accepting a wider range here would let an operator set a value this
 * module keeps reporting back via the module param while the
 * actually-effective cap was silently lower. This constant has moved
 * across kernel versions (512 for a long time, later bumped higher) -
 * referencing it directly, rather than hardcoding whatever number
 * today's kernel happens to define, means this bound always matches
 * whatever the kernel THIS MODULE WAS ACTUALLY BUILT AGAINST enforces,
 * regardless of version. */
#define AV_WQ_MAX_ACTIVE_MAX WQ_UNBOUND_MAX_ACTIVE
static int av_wq_max_active = AV_WQ_MAX_ACTIVE_DEFAULT;
module_param(av_wq_max_active, int, 0444);
MODULE_PARM_DESC(av_wq_max_active,
                 "Max concurrently-running kernel_av_wq workers (default 32; must be within [1, the kernel's own WQ_UNBOUND_MAX_ACTIVE ceiling], otherwise reset to the default)");

/* TEST-ONLY: milliseconds to sleep at the start of av_work_fn(), before
 * it d_path()s or hashes the exec's pinned file. This does NOT create or widen a race: since the
 * exec hook moved onto the kernel's exec path (issues #2/#94),
 * av_work_fn() hashes the very struct file the kernel is executing,
 * so there is no
 * second open for a swapped-in decoy to land in. What the delay still
 * buys is a window wide enough for tests/qemu-boot/init.c's exec-time
 * TOCTOU case to rename/replace the pathname mid-flight and then assert
 * that the digest - and therefore the kill - came from the executed
 * image anyway. Before the hook migration this knob existed to make a
 * then-real race reproducible; it now guards against its return.
 *
 * Default 0 = disabled, so every production configuration is byte-for-byte
 * unaffected (the sleep is not even entered). Writable (0644) so the test
 * can enable it around its batch and clear it again via
 * /sys/module/av/parameters/av_toctou_test_delay_ms; read once per work
 * item and clamped, so a concurrent out-of-range write can never turn it
 * into an unbounded sleep. The _test_ infix marks it as never an
 * operational knob. */
#define AV_TOCTOU_TEST_DELAY_MAX_MS 2000
static int av_toctou_test_delay_ms; /* = 0: disabled unless a test sets it */
module_param(av_toctou_test_delay_ms, int, 0644);
MODULE_PARM_DESC(av_toctou_test_delay_ms,
                 "TEST ONLY: ms to sleep before the deferred exec work looks at the file, so a regression test can swap or unlink the pathname mid-flight and prove the digest still comes from the executed image (default 0 = disabled; clamped to [0, 2000]); never set in production");

static inline bool av_work_admit_capped(unsigned int cap) {
  if (atomic_inc_return(&av_inflight_work) > cap) {
    atomic_dec(&av_inflight_work);
    return false;
  }
  return true;
}

/* Call before allocating a struct av_work in the exec (bprm_check)
 * pre-handler. Returns true if under the cap (caller may proceed to
 * kmalloc); false if at or over it (caller must skip the event
 * without allocating). Must be paired with exactly one
 * av_work_release() call on every path that follows a true return,
 * whether the *_pre handler bails out early afterward (validation
 * failure) or the work item runs to completion on the workqueue. */
static inline bool av_work_admit(void) {
  return av_work_admit_capped((unsigned int)av_max_inflight_work);
}

/* Same contract as av_work_admit(), for the non-exec hooks (openat
 * and unlink/rmdir/rename) - capped short of the
 * full budget so those always leave AV_EXEC_RESERVED_WORK slots for
 * exec detection. */
static inline bool av_work_admit_nonexec(void) {
  return av_work_admit_capped((unsigned int)(av_max_inflight_work -
                                             AV_EXEC_RESERVED_WORK));
}

static inline void av_work_release(void) {
  atomic_dec(&av_inflight_work);
}

/* Resolves a syscall's `dfd` argument into a struct path suitable as
 * the base for a later relative-path lookup. Callable from ATOMIC
 * (kprobe) context: AT_FDCWD is by far the common case (plain
 * openat/unlink/rename with no real base fd) and just reuses the same
 * cwd capture; a real fd only needs fget_raw() to look up the
 * descriptor table entry and bump its refcount - no I/O, no sleeping,
 * same atomic-safety class as get_fs_pwd(). Uses fget_raw()/fput()
 * rather than the newer fdget_raw()/fdput() struct-fd pair: the latter
 * isn't EXPORT_SYMBOL'd for out-of-tree modules on every kernel (it
 * modpost-failed as an undefined symbol on 7.1.6-cachyos), while
 * fget_raw() is the long-standing exported entry point for exactly
 * this "look up a file by fd, take a real reference" use case - same
 * underlying RCU/refcount lookup, just a plain struct file* instead of
 * struct fd. This is the fix for the
 * dfd-ignored evasion: openat(fd_for_/etc, "shadow", ...) previously
 * reached behavior.c as bare "shadow", which trivially bypassed every
 * sensitive-path check. `out` is populated with a path reference the
 * caller must path_put() - released in each work_fn's cleanup, same
 * lifetime discipline for every hook that uses it. Returns false
 * (nothing to put) if dfd is a real fd but doesn't resolve to an open
 * file - e.g. a bogus/already-closed fd racing the syscall itself. */
static bool resolve_dfd_path(int dfd, struct path *out) {
  if (dfd == AT_FDCWD) {
    get_fs_pwd(current->fs, out);
    return true;
  }

  {
    struct file *f = fget_raw(dfd);

    if (!f)
      return false;

    *out = f->f_path;
    path_get(out);
    fput(f);
  }

  return true;
}
/* Lexically collapses "." / ".." components and duplicate '/'
 * separators in `path` (which must already start with '/'), rewriting
 * it in place. Pure string manipulation - matches what the shell/
 * kernel do lexically, not a filesystem operation: by the time
 * resolve_absolute_path() calls this the target may not exist yet
 * (an O_CREAT openat target) or may be a symlink, so this
 * deliberately never touches the filesystem or resolves symlinks. Its only job is making two
 * differently-spelled-but-lexically-identical paths (e.g.
 * "/cwd/./foo" and "/cwd/foo") compare equal via strcmp() - see the
 * prefix/substring matching referenced in resolve_absolute_path()'s
 * comment below,
 * which this now actually delivers on. A ".." that would walk above
 * the leading "/" is dropped rather than treated as an error - same
 * as normal path semantics ("/.." collapses to "/"). On allocation
 * failure, leaves `path` as the unnormalized (pre-fix) string rather
 * than crashing or truncating it. */
static void normalize_abs_path(char *path, size_t path_len) {
  char *stack[128];
  int depth = 0;
  char *tmp, *saveptr, *tok;
  bool overflowed = false;

  tmp = kstrdup(path, GFP_KERNEL);
  if (!tmp)
    return;

  saveptr = tmp;
  while ((tok = strsep(&saveptr, "/")) != NULL) {
    if (tok[0] == '\0' || (tok[0] == '.' && tok[1] == '\0'))
      continue;
    if (tok[0] == '.' && tok[1] == '.' && tok[2] == '\0') {
      if (depth > 0)
        depth--;
      continue;
    }
    if (depth < ARRAY_SIZE(stack)) {
      stack[depth++] = tok;
    } else {
      /* Path has more components than we can track. Silently
       * dropping the excess would collapse two genuinely different
       * deep paths onto the same normalized string (e.g. two
       * distinct files under a shared >128-component prefix), which
       * downstream path checks (sensitive-path, rename/write-open
       * dedup) compare by string. Bail out instead of producing a
       * lossy, potentially colliding result - leave `path` untouched
       * (still the original, un-normalized string) so callers compare
       * the real path rather than a truncated stand-in. */
      overflowed = true;
      break;
    }
  }

  if (overflowed) {
    kfree(tmp);
    return;
  }

  path[0] = '\0';
  if (depth == 0)
    strlcat(path, "/", path_len);
  for (int i = 0; i < depth; i++) {
    strlcat(path, "/", path_len);
    strlcat(path, stack[i], path_len);
  }

  kfree(tmp);
}

/* Resolves `path` into a NUL-terminated absolute path string written
 * into `out` (capacity out_len), using `base` (captured by
 * resolve_dfd_path() above, in atomic context, back when `path` was
 * still meaningful relative to the calling process) when `path` itself
 * isn't already absolute. Must run from SLEEPABLE context - d_path()
 * can be called under most locks but the whole point here is to be
 * called from the workqueue, consistent with every other non-atomic-
 * safe operation in this file.
 *
 * Deliberately does NOT use vfs_path_lookup()/full canonicalization:
 * rename's newpath and an O_CREAT openat target may not exist yet,
 * and unlink's target may be a symlink we must NOT follow. (The exec
 * hook does not come through here at all - it has the kernel's own
 * resolved struct file and d_path()s that directly, see
 * av_work_fn().) Instead this resolves only the base directory (dfd)
 * to its absolute path via d_path() and string-concatenates the
 * (still possibly containing "." / ".." components) relative
 * remainder onto it. That's sufficient for behavior.c's prefix/
 * substring matching once normalize_abs_path() (below) collapses
 * those components - lexical
 * normalization only, not a canonical realpath() (no symlink
 * resolution, no filesystem access to confirm anything exists). On any
 * failure this falls back to copying `path` through unresolved rather
 * than dropping the event - a degraded (pre-fix) check on this one
 * call is better than silently skipping it. */
static void resolve_absolute_path(const char *path, const struct path *base,
                                  char *out, size_t out_len) {
  char *tmp;
  char *dirpath;

  if (path[0] == '/') {
    strscpy(out, path, out_len);
    normalize_abs_path(out, out_len);
    return;
  }

  tmp = kmalloc(PATH_MAX, GFP_KERNEL);
  if (!tmp) {
    strscpy(out, path, out_len);
    return;
  }

  dirpath = d_path(base, tmp, PATH_MAX);
  if (IS_ERR(dirpath))
    strscpy(out, path, out_len);
  else {
    /* snprintf()'s return value is how many bytes WOULD have been
     * written absent truncation - checking it against out_len catches
     * silent truncation the assignment-and-move-on version above
     * couldn't. Two distinct, deeply-nested files whose combined
     * dirpath+path exceeds out_len would otherwise truncate to the
     * identical string, which any strcmp() on this output would
     * then treat as the same file -
     * same lossy-result-is-dangerous reasoning as normalize_abs_path()'s
     * own >128-component bail-out above. Falling back to the
     * unresolved relative path (not absolute, but not truncated
     * either) matches this function's existing degraded-not-dropped
     * fallback stance for the d_path() failure case just above - it
     * doesn't fully rule out a collision between two different
     * fallback results. (Self-delete correlation, the one caller that
     * used to compare two of these with strcmp(), now matches on the
     * resolved dentry instead - see struct av_exec_ident in
     * behavior.c.)
     *
     * Known, accepted tradeoff: classify_path() in behavior.c
     * also runs against this output, and its "/boot/" prefix check
     * (and, in practice, its "/etc/passwd"-shaped substring checks
     * too, whenever the sensitive directory context lived in `dirpath`
     * rather than the trailing `path` component - the common shape
     * for this overflow case, e.g. a deeply nested ~/.ssh/... tree)
     * can no longer fire once `dirpath` is discarded here. Before this
     * truncation guard existed, the (collision-prone) truncated-but-
     * still-absolute result could still trigger that detection if the
     * sensitive segment survived truncation. There's no single output
     * string that's simultaneously safe for strcmp()-based identity
     * comparison AND guaranteed to retain sensitive-path context once
     * `dirpath` no longer fits - collision-safety was judged worth
     * more than sensitive-path recall in this narrow (approaching
     * PATH_MAX nesting depth), rarely-hit fallback, not a change made
     * without noticing the cost. */
    int need = snprintf(out, out_len, "%s/%s", dirpath, path);

    if (need < 0 || (size_t)need >= out_len)
      strscpy(out, path, out_len);
    else
      normalize_abs_path(out, out_len);
  }

  kfree(tmp);
}

struct av_work {
  struct work_struct work;
  struct pid *target_pid; /* the exec'ing process (PIDTYPE_TGID), not the
                           * thread: when a non-leader thread's exec
                           * commits, de_thread() gives it the leader's
                           * pid and its own is left attached to nothing,
                           * so a kill aimed there would hit nobody. */
  struct task_struct *task; /* the exec'ing thread (counted reference).
                             * Only to tell whose exec committed, see
                             * av_exec_superseded(); the kill goes to
                             * target_pid. */
  pid_t tgid;      /* thread-group (process) ID - see the tgid-vs-pid note
                    * on av_openat_work below; captured here so
                    * av_behavior_record_exec() keys behavior state by
                    * process rather than by the individual thread that
                    * happened to call execve(). */
  u64 start_time;  /* current->start_time, captured here while still
                    * running in the exec'ing task's own context - see
                    * av_behavior_record_exec()'s comment for why this
                    * is needed to distinguish a genuine pid reuse from
                    * the same process exec'ing again. */
  u64 exec_id;     /* current->self_exec_id at the hook, i.e. before this
                    * exec commits (begin_new_exec() adds one). See
                    * av_exec_superseded(). */
  bool abandoned;  /* this exec failed: the same thread reached the exec
                    * hook again without having committed it. Set by
                    * av_exec_attempt_begin(). */
  struct hlist_node attempt; /* in av_exec_attempts, while queued */
  struct file *file; /* bprm->file - the file the kernel itself
                      * opened for this exec - pinned with
                      * get_file() in handler_pre_bprm_check() (a
                      * refcount bump, so atomic-safe) and released
                      * with fput() in av_work_fn()'s cleanup.
                      * Hashing and path logging both go through
                      * THIS, never a re-open of a pathname: that is
                      * what makes the digest an attribute of the
                      * image the kernel actually ran rather than of
                      * whatever the path pointed at by the time the
                      * work item got scheduled. */
};

/* The av_work items in flight, keyed by exec'ing thread, so that the exec
 * hook can tell an earlier item of the same thread that its exec failed.
 *
 * Nothing reports a failed exec directly, and self_exec_id alone cannot
 * stand in for that: after a failed exec of X and a successful one of Y it
 * reads exactly as if X had committed. But a thread runs one exec at a
 * time, so when it reaches the hook again with self_exec_id unchanged, its
 * previous exec is over and did not commit.
 *
 * Raw lock, irqsave: taken from a kprobe pre-handler. */
#define AV_EXEC_ATTEMPT_BITS 8
static DEFINE_HASHTABLE(av_exec_attempts, AV_EXEC_ATTEMPT_BITS);
static DEFINE_RAW_SPINLOCK(av_exec_attempts_lock);

/* Exec hook, for every exec, including one whose own work item is then
 * dropped. Only the thread's newest item needs a look: any older one was
 * dealt with when the one after it began. */
static void av_exec_attempt_begin(void) {
  struct av_work *it;
  unsigned long flags;

  raw_spin_lock_irqsave(&av_exec_attempts_lock, flags);
  /* hash_add() inserts at the head, so the first match is the newest. */
  hash_for_each_possible(av_exec_attempts, it, attempt,
                         (unsigned long)current) {
    /* cppcheck-suppress uninitvar
     * False positive: cppcheck cannot trace hash_for_each_possible()
     * without the kernel headers. */
    if (it->task != current)
      continue;
    if (it->exec_id == READ_ONCE(current->self_exec_id))
      WRITE_ONCE(it->abandoned, true);
    break;
  }
  raw_spin_unlock_irqrestore(&av_exec_attempts_lock, flags);
  /* Publish `abandoned` before this exec can advance self_exec_id. Pairs
   * with the smp_rmb() in av_exec_superseded(). */
  smp_wmb();
}

static void av_exec_attempt_add(struct av_work *aw) {
  unsigned long flags;

  raw_spin_lock_irqsave(&av_exec_attempts_lock, flags);
  hash_add(av_exec_attempts, &aw->attempt, (unsigned long)aw->task);
  raw_spin_unlock_irqrestore(&av_exec_attempts_lock, flags);
}

static void av_exec_attempt_del(struct av_work *aw) {
  unsigned long flags;

  raw_spin_lock_irqsave(&av_exec_attempts_lock, flags);
  hash_del(&aw->attempt);
  raw_spin_unlock_irqrestore(&av_exec_attempts_lock, flags);
}

/* Whether the process, whose leader is `leader`, now runs an image that some
 * exec other than aw's put there. A script exec commits once (for its
 * interpreter), so it does not count as two. An exec that failed and was not
 * followed by a successful one is not superseded: the process still runs the
 * image that tried it. Caller holds rcu_read_lock(). */
static bool av_exec_superseded(const struct av_work *aw,
                               const struct task_struct *leader) {
  /* The same in every thread of a process: cloned with the thread, and an
   * exec leaves only one. */
  u64 now = READ_ONCE(leader->self_exec_id);

  if (now == aw->exec_id)
    return false;
  if (now != aw->exec_id + 1)
    return true;
  /* One commit since the hook. The thread that made it is the leader now,
   * so another thread there means another thread's exec. */
  if (leader != aw->task)
    return true;
  /* This thread's, then: aw's own exec, unless that one failed. */
  smp_rmb(); /* pairs with av_exec_attempt_begin() */
  return READ_ONCE(aw->abandoned);
}

struct algo_ctx {
  bool active;
  /* Borrowed from the matching av_tfm_* below (allocated once in
   * av_crypto_init(), freed in av_crypto_exit()) - never allocated or
   * freed per-exec here. Every crypto_shash_* call on it runs under
   * av_tfm_lock. */
  struct crypto_shash *tfm;
  struct shash_desc *desc;
  u8 *digest_bin;
  size_t digest_bin_len;
  char *digest_hex; /* points into the matching field of av_digest */
};

/* Cached crypto_shash transforms, one per hash algorithm (issue #95).
 * hash_file_multi() used to crypto_alloc_shash() a fresh transform on
 * every exec, so an allocation failure under memory pressure skipped
 * the signature match AND the daemon scan - the exec ran with no
 * verdict at all. Issue #1 only made that fail-open loud (the
 * ratelimited event=hash-error reason=crypto-alloc line that used to
 * live in the alloc loop below); it stayed a deterministic bypass for
 * anyone able to create memory pressure right before the target exec.
 *
 * Allocating once at load moves that failure to module-load time,
 * where it is loud and, for SHA-256, fatal: the trusted-hash lookup
 * and the netlink scan request to avd both key
 * on the SHA-256 digest unconditionally, so loading without it would
 * silently degrade every exec to "no hash at all". MD5/SHA-1 only
 * matter when the sigtable holds entries of that algo, so a kernel
 * that genuinely doesn't provide one is allowed to load without it -
 * but only that case; see av_alloc_optional_tfm().
 *
 * av_tfm_lock is taken around each individual crypto_shash_* call
 * (init/update/final), never across file IO: av_wq runs av_work_fn()
 * on multiple threads at once, and sharing one transform across them
 * must not interleave on it. Locking per call (rather than once for
 * the whole file) keeps concurrent execs hashing in parallel - a slow
 * or huge file being read by one worker must not stall every other
 * exec's verdict behind a single lock-holder. Sleepable context only
 * (workqueue, never a kprobe pre-handler), so a plain mutex is fine.
 *
 * Mirrors sister antivirus_x86-64 cab586a3 (its issue #118), with two
 * deliberate differences - don't "re-sync" them away: av_init() frees
 * these transforms on every failure path (sister leaks them when
 * av_sigtable_init() fails), and an optional algo's allocation failure
 * is only survivable when the kernel genuinely lacks the algorithm
 * (see av_alloc_optional_tfm()). */
static struct crypto_shash *av_tfm_md5;
static struct crypto_shash *av_tfm_sha1;
static struct crypto_shash *av_tfm_sha256;
static DEFINE_MUTEX(av_tfm_lock);

static void av_crypto_exit(void) {
  /* No lifetime worry: every caller runs after any hash_file_multi()
   * has finished - av_exit() calls this after destroy_workqueue()
   * flushes all pending work, and av_crypto_init()/av_init()'s error
   * paths only reach it when init failed before any work could be
   * queued. crypto_free_shash() tolerates NULL, so a transform whose
   * allocation never happened needs no guard. */
  crypto_free_shash(av_tfm_md5);
  crypto_free_shash(av_tfm_sha1);
  crypto_free_shash(av_tfm_sha256);
  av_tfm_md5 = NULL;
  av_tfm_sha1 = NULL;
  av_tfm_sha256 = NULL;
}

/* Allocates one of the two OPTIONAL transforms (MD5, SHA-1), storing
 * it in *tfm_out. Returns 0 when *tfm_out is usable AND when the
 * running kernel genuinely has no such algorithm; any other failure is
 * returned to fail the module load.
 *
 * The distinction matters because the decision is permanent for the
 * module's whole lifetime: hash_file_multi() skips an algo whose
 * transform is NULL on EVERY exec, so swallowing a transient -ENOMEM
 * here (crypto_alloc_shash() can fail on allocation, not just on a
 * missing algorithm) would leave MD5/SHA-1 sigtable entries unable to
 * match forever after a momentary memory shortage at load - the exact
 * silent, durable degradation #95 is about, just moved from per-exec
 * to per-load. A refused load is visible and retryable; an algo
 * silently disabled until the next reload is neither.
 *
 * -ENOENT ("no such algorithm") and -ENOPKG (algorithm not built in
 * and no module to autoload) are the two errors that genuinely mean
 * "this kernel can't do it", and only those downgrade to a warning: a
 * sigtable entry added later for an algo the kernel doesn't implement
 * then never matches, which is no worse than the sigtable holding no
 * such entries at all. */
static int __init av_alloc_optional_tfm(const char *algo,
                                        struct crypto_shash **tfm_out) {
  struct crypto_shash *tfm = crypto_alloc_shash(algo, 0, 0);
  int err;

  if (!IS_ERR(tfm)) {
    *tfm_out = tfm;
    return 0;
  }

  err = PTR_ERR(tfm);
  *tfm_out = NULL;
  if (err == -ENOENT || err == -ENOPKG) {
    pr_warn("kernel-av: crypto_alloc_shash(%s) unavailable on this kernel: "
            "%d - %s sigtable entries will never match\n",
            algo, err, algo);
    return 0;
  }
  pr_err("kernel-av: crypto_alloc_shash(%s) failed: %d - refusing to load "
         "rather than disabling %s signature matching for the life of the "
         "module (retry once the failure clears)\n",
         algo, err, algo);
  return err;
}

static int __init av_crypto_init(void) {
  int ret;

  /* Mandatory algo first: on failure nothing is allocated yet, so this
   * can return without cleanup. Every error is fatal here - including
   * a transient one - since a load without SHA-256 is useless. */
  av_tfm_sha256 = crypto_alloc_shash("sha256", 0, 0);
  if (IS_ERR(av_tfm_sha256)) {
    int err = PTR_ERR(av_tfm_sha256);

    av_tfm_sha256 = NULL;
    pr_err("kernel-av: crypto_alloc_shash(sha256) failed: %d - refusing to "
           "load without it\n",
           err);
    return err;
  }

  ret = av_alloc_optional_tfm("md5", &av_tfm_md5);
  if (ret)
    goto err;
  ret = av_alloc_optional_tfm("sha1", &av_tfm_sha1);
  if (ret)
    goto err;
  return 0;

err:
  /* Frees whatever did get allocated (SHA-256 always, MD5 if SHA-1 was
   * the one that failed) so a refused load leaks nothing. */
  av_crypto_exit();
  return ret;
}

/* Captures the identity of the file hash_file_multi() hashed, so a
 * signature/daemon verdict can be logged against something more
 * forensically specific than a path string alone. Since the exec hook
 * moved onto the kernel's exec path (issues #2/#94) that file is the
 * exec's own bprm->file, so the dev/ino recorded here identify the image that
 * actually ran - not, as before, whatever a second, later open of the
 * pathname happened to find. */
struct av_file_identity {
  dev_t dev;
  unsigned long ino;
  loff_t size;
};

static void bin_to_hex(const u8 *bin, size_t bin_len, char *hex_out) {
  size_t i;

  for (i = 0; i < bin_len; i++)
    snprintf(hex_out + i * 2, 3, "%02x", bin[i]);
  hex_out[bin_len * 2] = '\0';
}

/* Computes MD5, SHA-1, and SHA-256 of `f` in a single read pass. MUST
 * be called from a sleepable (process) context only. `f` is the exec's
 * own bprm->file (see struct av_work) - borrowed, not opened or closed
 * here. The kernel opened it for exec with O_RDONLY, so FMODE_READ is
 * set even for an execute-only (--x) binary, and kernel_read() with a
 * local `pos` never touches f->f_pos, which the binfmt loader may be
 * using concurrently. `ident_out` (optional, may be NULL) is filled in
 * with `f`'s identity - see struct av_file_identity above. */
static int hash_file_multi(struct file *f, struct av_digest *out,
                           struct av_file_identity *ident_out) {
  u8 md5_bin[16], sha1_bin[20], sha256_bin[32];
  /* SHA-256 is always computed - av_behavior_record_exec()'s
   * trusted-hash lookup and the netlink scan request to avd
   * both key on it unconditionally, regardless of what the sigtable
   * holds. MD5/SHA-1 exist purely to match against sigtable entries
   * of that algo, so skip computing them when the sigtable holds
   * none - wasted crypto work in the common case (SHA-256-only
   * signature DBs). */
  bool need_md5 = av_sigtable_algo_count(AV_ALGO_MD5) > 0;
  bool need_sha1 = av_sigtable_algo_count(AV_ALGO_SHA1) > 0;
  struct algo_ctx ctx[3] = {
      {need_md5 && av_tfm_md5, av_tfm_md5, NULL, md5_bin, sizeof(md5_bin),
       out->md5},
      {need_sha1 && av_tfm_sha1, av_tfm_sha1, NULL, sha1_bin, sizeof(sha1_bin),
       out->sha1},
      /* SHA-256 is always usable here: av_crypto_init() refuses to load
       * without it (see av_tfm_sha256), so no NULL check is needed. */
      {true, av_tfm_sha256, NULL, sha256_bin, sizeof(sha256_bin), out->sha256},
  };
  void *buf = NULL;
  loff_t pos = 0;
  ssize_t n = 0;
  int ret = 0;
  int i;

  /* Skipped algos' out->{md5,sha1} must not be left as uninitialized
   * stack garbage - av_sigtable_match() will still strlen()/hash
   * whatever's in there for every algo, even ones with zero entries
   * to match against, so an unterminated buffer here is a kernel
   * out-of-bounds read waiting to happen. */

  memset(out, 0, sizeof(*out));

  /* Only hash regular files, and only up to max_hash_file_size - see
   * the param comment. The exec path's own open already refuses a
   * non-regular file (-EACCES) before the probed function runs, so
   * the S_ISREG check is defense in depth rather than a live case -
   * unlike under the old syscall-entry hook, where a FIFO/device exec
   * failed for the caller but still reached this work item. */
  if (!S_ISREG(file_inode(f)->i_mode)) {
    ret = -EINVAL;
    goto out;
  }
  if (i_size_read(file_inode(f)) > max_hash_file_size) {
    ret = -EFBIG;
    goto out;
  }

  /* Identity of the file we're about to hash - captured here, right
   * after confirming it's a regular file we're actually going to
   * read, so it reflects the exact inode the digest below was
   * computed from. */
  if (ident_out) {
    struct inode *inode = file_inode(f);

    ident_out->dev = inode->i_sb->s_dev;
    ident_out->ino = inode->i_ino;
    ident_out->size = i_size_read(inode);
  }

  for (i = 0; i < 3; i++) {
    if (!ctx[i].active)
      continue;
    /* Per-exec shash_desc on the shared cached transform (see
     * av_tfm_*): the transforms themselves were allocated at load, so
     * only this desc and the read buffer below can still fail with
     * -ENOMEM here, and av_work_fn() logs those distinctly. */
    ctx[i].desc = kmalloc(
        sizeof(*ctx[i].desc) + crypto_shash_descsize(ctx[i].tfm), GFP_KERNEL);
    if (!ctx[i].desc) {
      ret = -ENOMEM;
      goto out;
    }
    ctx[i].desc->tfm = ctx[i].tfm;
    /* Per-op av_tfm_lock (see its comment): serialize on the shared
     * transform for exactly this call, never across file IO. */
    mutex_lock(&av_tfm_lock);
    ret = crypto_shash_init(ctx[i].desc);
    mutex_unlock(&av_tfm_lock);
    if (ret)
      goto out;
  }

  buf = kmalloc(read_chunk_size, GFP_KERNEL);
  if (!buf) {
    ret = -ENOMEM;
    goto out;
  }

  /* Never read past max_hash_file_size: each iteration is capped to
   * the remaining budget, so a file that grows mid-hash (e.g. a shell
   * script appending to itself; ETXTBSY only protects an exec'd
   * interpreter's own image, not a script file it's reading) is cut
   * off at the cap instead of letting one more full-sized
   * kernel_read() pull up to read_chunk_size bytes past it - and those
   * over-budget bytes never enter the digest. When the budget is
   * exhausted, the inode size is re-checked: over cap means the file
   * genuinely outgrew it while hashing (-EFBIG, same as the open-time
   * check); at or under cap means the reads simply reached EOF
   * exactly at the boundary and hashing completes normally. */
  while (pos < (loff_t)max_hash_file_size) {
    size_t to_read = (size_t)((loff_t)max_hash_file_size - pos);
    if (to_read > (size_t)read_chunk_size)
      to_read = (size_t)read_chunk_size;
    n = kernel_read(f, buf, to_read, &pos);
    if (n <= 0)
      break;
    for (i = 0; i < 3; i++) {
      if (!ctx[i].active)
        continue;
      /* Same per-op locking as the init loop above - the kernel_read()
       * itself stays outside the lock so workers hash in parallel. */
      mutex_lock(&av_tfm_lock);
      ret = crypto_shash_update(ctx[i].desc, buf, n);
      mutex_unlock(&av_tfm_lock);
      if (ret)
        goto out;
    }
    /* Sleepable workqueue context, but a large page-cache-resident
     * file can spin ~16k iterations without sleeping - yield
     * periodically so a CONFIG_PREEMPT_NONE kernel stays responsive. */
    cond_resched();
  }
  if (pos >= (loff_t)max_hash_file_size &&
      i_size_read(file_inode(f)) > (loff_t)max_hash_file_size) {
    ret = -EFBIG;
    goto out;
  }
  if (n < 0) {
    ret = n;
    goto out;
  }

  for (i = 0; i < 3; i++) {
    if (!ctx[i].active)
      continue;
    mutex_lock(&av_tfm_lock);
    ret = crypto_shash_final(ctx[i].desc, ctx[i].digest_bin);
    mutex_unlock(&av_tfm_lock);
    if (ret)
      goto out;
    bin_to_hex(ctx[i].digest_bin, ctx[i].digest_bin_len, ctx[i].digest_hex);
  }

out:
  kfree(buf);
  /* Only the per-exec descs are ours to free - ctx[i].tfm is borrowed
   * from the cached av_tfm_* set and outlives every hash. */
  for (i = 0; i < 3; i++)
    kfree(ctx[i].desc);
  return ret;
}

/* ---- operator-configurable daemon-unavailable policy ----
 *
 * See docs/netlink-protocol.md's fail-open/fail-closed discussion:
 * when av_netlink_scan_request() below returns non-zero (no daemon
   * registered, or it didn't answer within daemon_timeout_ms), the
 * original design always failed open (let the exec proceed, log it
 * as such) on the reasoning that avd crashing/restarting shouldn't
 * itself become a denial-of-service against every unsigned exec on
 * the system. That's still the default (0 = fail-open) - this only
 * makes it a runtime choice instead of a fixed one, for an operator
 * who'd rather block on "no verdict" than risk letting something
 * through unscanned (a hardened/high-assurance deployment, e.g.).
 * Plain atomic_t, not a mutex-guarded value: it's a single word read
 * on every daemon-path exec and written rarely (an operator toggling
 * it), so atomic load/store is both sufficient and cheaper than a
 * lock for this access pattern.
 *
 * TIMING NOTE, confirmed the hard way during development: this flag
 * is read inside av_work_fn() below - i.e. asynchronously, whenever
 * that exec's workqueue item happens to run - not captured at the
 * kprobe/exec moment itself. An exec that started (and was allowed
 * past the kprobe) while this was still fail-open can still be
 * killed if an operator flips it to fail-closed before that specific
 * exec's work item is processed - the process sees the policy as of
 * *verdict* time, not launch time. In practice this window is short
 * (no daemon means av_netlink_scan_request() fails fast, not after
   * the full daemon_timeout_ms), but it's not zero, especially under
 * workqueue backlog. This isn't scoped to some OTHER process either -
 * it includes whatever shell/process issued the flip itself, if that
 * shell's own earlier exec's work item is still pending. Arguably
 * defensible (fail-closed's whole point is "don't trust anything
 * in-flight I can't get a verdict for"), but worth knowing before you
 * flip this interactively: don't be surprised if your own shell gets
 * SIGKILLed moments after you enable it with no daemon running. */
static atomic_t av_daemon_fail_closed = ATOMIC_INIT(0);

static int daemon_policy_proc_show(struct seq_file *m, void *v) {
  seq_printf(m, "%s\n",
             atomic_read(&av_daemon_fail_closed) ? "fail-closed" : "fail-open");
  return 0;
}

static int daemon_policy_proc_open(struct inode *inode, struct file *file) {
  return single_open(file, daemon_policy_proc_show, NULL);
}

/* Small, fixed-vocabulary write ("fail-open" or "fail-closed" plus a
 * trailing newline) - same terminator-required convention as
 * protected_proc_write() in behavior.c, for the same reason (a
 * mandatory trailing newline is what actually distinguishes a
 * complete write from a truncated first chunk of a larger one, not
 * just the size cap alone). ppos is only read here, but proc_write
 * must match struct proc_ops's fixed non-const loff_t * signature
 * exactly - same class of false positive as protected_proc_write()'s
 * own identical suppression. */
/* cppcheck-suppress constParameterCallback */
static ssize_t daemon_policy_proc_write(struct file *file, const char __user *ubuf, size_t count, loff_t *ppos) {
  char kbuf[32];
  size_t len;

  /* DAC mode (0644) alone only checks UID 0, not the capability that
   * UID actually holds - any root process, even one that dropped
   * CAP_SYS_ADMIN, could otherwise flip the fail-open/fail-closed
   * policy. Same gap as sig/trust/protect had (upstream #89, local
   * #10): those handlers gate on capable(CAP_SYS_ADMIN) alongside
   * their 0600 modes, and the netlink channel gates the equivalent
   * operation behind GENL_ADMIN_PERM - this handler needs the same
   * bar. Reads stay world-readable deliberately (unprivileged
   * `avctl policy get` and the GUI's read path depend on it). */
  if (!capable(CAP_SYS_ADMIN))
    return -EPERM;

  if (*ppos != 0)
    return -EINVAL;
  if (count >= sizeof(kbuf))
    return -EINVAL;
  if (copy_from_user(kbuf, ubuf, count))
    return -EFAULT;
  kbuf[count] = '\0';

  /* Reject embedded NULs: copy_from_user() copies raw bytes, but
   * strlen()/strcasecmp() below stop at the first NUL. Without this,
   * "fail-open\n\0garbage" passes the trailing-newline check against
   * the truncated prefix while the actual write neither ends in
   * newline nor equals what was parsed - same class as
   * sig_proc_write()/trust_proc_write(). */
  if (memchr(kbuf, '\0', count) != NULL)
    return -EINVAL;

  len = strlen(kbuf);
  if (len == 0 || kbuf[len - 1] != '\n')
    return -EINVAL;
  kbuf[--len] = '\0';
  if (len > 0 && kbuf[len - 1] == '\r')
    kbuf[--len] = '\0';

  /* Compare the fully trimmed buffer directly, not just its first
   * whitespace-delimited token (an earlier sscanf(kbuf, "%15s", ...)
   * version parsed only the first token, so a write like
   * "fail-closed unexpected\n" silently enabled fail-closed instead
   * of being rejected - this keeps the proc interface's documented
   * fixed-vocabulary contract actually enforced). */
  if (!strcasecmp(kbuf, "fail-open")) {
    atomic_set(&av_daemon_fail_closed, 0);
  } else if (!strcasecmp(kbuf, "fail-closed")) {
    atomic_set(&av_daemon_fail_closed, 1);
  } else {
    return -EINVAL;
  }

  pr_info("kernel-av: daemon-unavailable policy set to %s\n", kbuf);
  return count;
}

static const struct proc_ops daemon_policy_proc_ops = {
    .proc_open = daemon_policy_proc_open,
    .proc_read = seq_read,
    .proc_write = daemon_policy_proc_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

static struct proc_dir_entry *daemon_policy_proc_entry;

/* The event=detected line of av_kill(). `ident` may be NULL: the line then
 * leaves out the dev/ino/size fields. The target field comes before the path:
 * printk cuts a record off at 1024 bytes, and a path can be longer. */
static void av_log_detection(struct pid *pid, const char *log_path,
                             const char *type, const char *esc_reason,
                             const struct av_file_identity *ident,
                             bool killed) {
  const char *action = killed ? "kill" : "none";
  const char *target = killed ? "" : " target=exited";

  if (ident) {
    pr_alert("kernel-av: event=detected action=%s%s type=%s "
             "path=\"%s\" reason=\"%s\" pid=%d dev=%u:%u ino=%lu size=%lld\n",
             action, target, type, log_path, esc_reason, pid_nr(pid),
             MAJOR(ident->dev), MINOR(ident->dev), ident->ino,
             (long long)ident->size);
  } else {
    pr_alert("kernel-av: event=detected action=%s%s type=%s "
             "path=\"%s\" reason=\"%s\" pid=%d\n",
             action, target, type, log_path, esc_reason, pid_nr(pid));
  }
}

/* Shared kill-and-log helper, mirroring behavior.c's kill_with_reason -
 * see its comment for why the PID-1 guard is unconditional and
 * non-negotiable regardless of what triggered detection.
 *
 * v1.0.0-merge: structured key=value log format (event=... type=...
 * etc.) instead of free-form sentences, so dmesg output is grep/awk-
 * parseable for any future log aggregation. Kept on one line per
 * event deliberately.
 *
 * `unverified` marks a fail-closed kill: no verdict was reached about aw's
 * file, and the policy is to kill the image that ran it. If the process has
 * exec'd something else since, the image it runs now is not the one under
 * review, so it is left alone (av_exec_superseded()). Convictions pass false
 * and still kill: a convicted file did run, and exec'ing something harmless
 * straight after must not be a way out. */
static void av_kill(struct av_work *aw, const char *path, const char *type,
                    const char *reason, const struct av_file_identity *ident,
                    bool unverified) {
  struct pid *pid = aw->target_pid;
  const struct task_struct *leader;
  char *protected_path = NULL;
  char *esc_path;
  char esc_reason[512];
  const char *log_path;

  /* path= is the exec target's pathname and reason= carries
   * signature/daemon rule names - both attacker-influenced, so both
   * are escaped before any quoted-field logging (CWE-117, see
   * av_log.h). type= is always a static literal at every call site
   * ("signature"/"daemon"/"fail-closed"), never formatted input.
   * esc_reason is stack-sized: every current reason fits in ~128
   * bytes; the escaper truncates safely regardless. */
  esc_path = kmalloc(PATH_MAX, GFP_KERNEL);
  log_path = esc_path ? av_escape_log_str(path, esc_path, PATH_MAX)
                      : "<path-escape-oom>";
  av_escape_log_str(reason, esc_reason, sizeof(esc_reason));

  if (pid_nr(pid) == 1) {
    pr_alert("kernel-av: event=suppressed action=none type=%s "
             "path=\"%s\" reason=\"%s\" pid=1\n",
             type, log_path, esc_reason);
    goto out;
  }

  /* PATH_MAX (4096) is far too large for the kernel stack - heap-
   * allocate rather than declare a PATH_MAX array here, same reasoning
   * as kill_with_reason()'s identical pattern in behavior.c. Sleepable
   * context (workqueue), GFP_KERNEL is fine. A kmalloc failure just
   * drops the protected-exe path from the log line, not the check
   * itself - av_behavior_target_is_protected() tolerates NULL path_out. */
  protected_path = kmalloc(PATH_MAX, GFP_KERNEL);

  /* See behavior.h's comment on av_behavior_target_is_protected() -
   * an operator-managed allow-list, same suppressed-not-skipped
   * treatment as the PID-1 guard above. */
  if (av_behavior_target_is_protected(pid, protected_path, PATH_MAX)) {
    char *esc_prot = kmalloc(PATH_MAX, GFP_KERNEL);
    const char *log_prot = esc_prot && protected_path
        ? av_escape_log_str(protected_path, esc_prot, PATH_MAX)
        : (protected_path ? "<path-escape-oom>" : "?");
    pr_alert("kernel-av: event=suppressed action=none type=%s "
             "path=\"%s\" reason=\"%s\" pid=%d protected_exe=\"%s\"\n",
             type, log_path, esc_reason, pid_nr(pid), log_prot);
    kfree(esc_prot);
    goto out;
  }

  rcu_read_lock();
  leader = pid_task(pid, PIDTYPE_PID);
  /* kill_pid() signals the process, so it also works when the leader has
   * exited and other threads live on. */
  if (!leader) {
    /* The verdict came after the process was gone. What it ran is still
     * worth a record, but not as a kill. */
    av_log_detection(pid, log_path, type, esc_reason, ident, false);
  } else if (!unverified) {
    /* Logged before the signal, so the line is there by the time the
     * parent sees the process die. */
    av_log_detection(pid, log_path, type, esc_reason, ident, true);
    kill_pid(pid, SIGKILL, 1);
  } else if (av_exec_superseded(aw, leader)) {
    pr_alert("kernel-av: event=suppressed action=none type=%s "
             "path=\"%s\" reason=\"%s\" pid=%d superseded=exec\n",
             type, log_path, esc_reason, pid_nr(pid));
  } else {
    /* Signal first, log after: a console write can take milliseconds, and
     * here that would be time for another exec to commit between the check
     * and the kill. What remains is the few instructions between the two;
     * closing that too would take exec_update_lock, which sleeps. -ESRCH:
     * the process was reaped in between, so this was not a kill. */
    bool killed = kill_pid(pid, SIGKILL, 1) != -ESRCH;

    av_log_detection(pid, log_path, type, esc_reason, ident, killed);
  }
  rcu_read_unlock();
out:
  kfree(protected_path);
  kfree(esc_path);
}

/* Releases everything an av_work holds. */
static void av_work_free(struct av_work *aw) {
  av_exec_attempt_del(aw);
  fput(aw->file);
  put_pid(aw->target_pid);
  put_task_struct(aw->task);
  kfree(aw);
  av_work_release();
}

/* Identity of the pinned exec file in the form userspace fstat() reports
 * it, for the daemon's "is this still the file the kernel hashed" check
 * (issue #128). Deliberately vfs_getattr() rather than inode->i_sb->s_dev/
 * i_ino (what av_file_identity carries for logging): btrfs subvolumes and
 * overlayfs report a different st_dev/st_ino through ->getattr than the
 * raw inode fields, and a mismatch there would make avd refuse every
 * legitimate exec on those filesystems. Returns false when getattr
 * fails. The daemon is then not asked at all: an identity-free request
 * is avd's compatibility mode for pre-#128 modules, which scans
 * whatever the path names now, so av_work_fn() treats the exec as
 * unverified instead (fail-closed kills, fail-open logs it). */
static bool av_scan_ident_of(struct file *file, struct av_scan_ident *out) {
  struct kstat st;

  if (vfs_getattr(&file->f_path, &st, STATX_INO, AT_STATX_SYNC_AS_STAT))
    return false;
  out->dev_major = MAJOR(st.dev);
  out->dev_minor = MINOR(st.dev);
  out->ino = st.ino;
  return true;
}

/* Runs in a kernel worker thread - safe to sleep, do file I/O, use
 * GFP_KERNEL. This is where all "heavy" work happens.
 *
 * What gets hashed is aw->file, the exec's own bprm->file pinned in
 * handler_pre_bprm_check(), so the digest is of the exact image the
 * kernel is executing. The earlier design hashed a SEPARATE, LATER
 * open of the pathname captured at syscall entry, and an attacker who
 * could win that race - replace the file, or repoint a symlink in the
 * path, between the real exec and this open - made the signature and
 * daemon checks run against a swapped-in decoy while their actual code
 * was already running. With no second open and no path re-resolution
 * in the kernel there is nothing left to swap for the hash and the
 * signature check: see issue #94 and the exec-time TOCTOU case in
 * tests/qemu-boot/init.c, which replaces the file mid-flight (with
 * av_toctou_test_delay_ms holding this work item open) and asserts the
 * kill still happens.
 *
 * The daemon leg is bound the same way (issue #128): avd still opens
 * abs_path by name, but the request also carries the st_dev/st_ino of
 * the pinned file (av_scan_ident_of()), and avd scans only an fd whose
 * fstat() matches - the path, or failing that /proc/<pid>/exe. When
 * neither matches (rename-swap, unlink) it answers
 * AV_VERDICT_UNAVAILABLE, which gets the daemon fail-open/fail-closed
 * policy below, never "clean". A request without identity (getattr
 * failed) falls back to the old by-path scan.
 *
 * STILL KILL-AFTER-EXEC, though: this runs asynchronously, so by the
 * time a verdict exists the exec has usually already committed and the
 * new image may have run briefly. Holding an exec until a verdict
 * exists is not something a kprobe pre-handler can do (it cannot
 * change the probed function's return value); that is avd's
 * fanotify FAN_OPEN_EXEC_PERM gate, which blocks the exec in
 * userspace before the kernel opens the image. The two are
 * complementary: the gate prevents, this path detects, records
 * exec_path for the behavioral heuristics, and kills whatever got
 * past. */
static void av_work_fn(struct work_struct *w) {
  struct av_work *aw = container_of(w, struct av_work, work);
  struct av_digest digest;
  struct av_file_identity ident;
  char sig_name[AV_SIG_NAME_LEN];
  char reason[AV_SIG_NAME_LEN + 32];
  char *abs_path;
  char *esc_path;
  const char *log_path;
  int ret;

  /* TEST-ONLY delay (see av_toctou_test_delay_ms): a no-op whenever
   * the knob is at its default 0, i.e. in every production
   * configuration. Placed before this work item looks at the file at
   * all - the d_path() below and the hash - so a regression test can
   * replace or unlink the pathname while it is parked, then assert the
   * digest still came from aw->file (the image the kernel actually
   * executed). The self-delete check does not depend on this work item
   * at all (it matches on the dentry, from the exec-time kprobe). Read
   * once and clamped so a racing sysfs
   * write of a bogus value cannot stall a worker indefinitely. */
  {
    int delay_ms = READ_ONCE(av_toctou_test_delay_ms);

    if (delay_ms > 0) {
      if (delay_ms > AV_TOCTOU_TEST_DELAY_MAX_MS)
        delay_ms = AV_TOCTOU_TEST_DELAY_MAX_MS;
      msleep(delay_ms);
    }
  }

  /* d_path() of the kernel's own resolved f_path, used in every log
   * line below and recorded as this process's exec_path, which the
   * self-delete report prefers for its log line. Always absolute, with
   * symlinks already followed (so a /usr/bin/python symlink exec
   * records the real target's path), and " (deleted)"-suffixed if the
   * file was unlinked after the exec opened it - a real case for
   * self-deleting droppers, and for the exec-time TOCTOU test, whose
   * rename unlinks the pinned inode. A d_path() failure leaves an empty
   * string rather than a misleading partial path.
   *
   * d_path() writes its result at the END of the buffer and returns a
   * pointer to it, so move it to the front: abs_path itself is what
   * every caller below passes on. */
  abs_path = kmalloc(PATH_MAX, GFP_KERNEL);
  if (!abs_path) {
    av_work_free(aw);
    return;
  }
  {
    char *p = d_path(&aw->file->f_path, abs_path, PATH_MAX);

    if (IS_ERR(p))
      abs_path[0] = '\0';
    else
      memmove(abs_path, p, strlen(p) + 1);
  }
  /* Escaped rendering of abs_path for the dmesg lines below (CWE-117 -
   * see av_log.h). The recorded identity (av_behavior_record_exec) and
   * the daemon message keep the raw bytes; only log lines use this.
   * On allocation failure the event is still logged with a placeholder
   * path rather than skipped - a missing path on an error line is
   * strictly better than a missing line (see the audit note at the
   * hash-error log below). */
  esc_path = kmalloc(PATH_MAX, GFP_KERNEL);
  log_path = esc_path ? av_escape_log_str(abs_path, esc_path, PATH_MAX)
                      : "<path-escape-oom>";

  ret = hash_file_multi(aw->file, &digest, &ident);
  if (ret) {
    /* Log every failure with path/pid/err so no hash bypass - -ENOMEM
     * (the per-exec shash_desc or read buffer; the transforms are
     * allocated once at load since #95, so their failure now fails the
     * load instead of an exec), a crypto_shash_init/update/final
     * error, -EFAULT, -EFBIG, or a plain missing file - is a silent
     * skip of both the signature and daemon checks (issue #1). Still
     * fail-open by design (see the daemon fail-open note below), but
     * with a greppable audit trail. Ratelimited: this can fire once
     * per exec under sustained pressure. */
    pr_warn_ratelimited("kernel-av: event=hash-error path=\"%s\" pid=%d "
                        "err=%d (skipped signature and daemon checks)\n",
                        log_path, pid_nr(aw->target_pid), ret);
    /* Record the exec even though the hash is unknown (issue #58): a
     * previously-recorded trusted=true survives on an entry whose
     * start_time still matches the live task - so without this a
     * process that first exec'd a trusted binary keeps its
     * rapid-write/rename exemption after exec'ing something we could
     * not hash. An empty hash never matches the trust table, so this
     * actively clears the exemption, and records the new exec_path for
     * the logs. */
    av_behavior_record_exec(aw->tgid, abs_path, aw->file->f_path.dentry,
                            "", aw->start_time);
    goto out;
  }

  /* Record regardless of verdict below - if this process gets killed
   * immediately it'll never reach the unlink hook anyway, and this
   * keeps the recording logic in one place rather than duplicated
   * across the signature-match/daemon-match/clean branches. */
  av_behavior_record_exec(aw->tgid, abs_path, aw->file->f_path.dentry,
                          digest.sha256, aw->start_time);

  if (av_sigtable_match(&digest, sig_name, sizeof(sig_name))) {
    snprintf(reason, sizeof(reason), "signature:%s", sig_name);
    av_kill(aw, abs_path, "signature", reason, &ident, false);
    goto out;
  }

  /* No signature match - ask the userspace daemon (avd) for a second
   * opinion (YARA/heuristics, once those land in v0.3.0+). Fail-open:
   * if there's no daemon connected or it doesn't answer in time, we
   * fall through and log clean rather than blocking exec indefinitely
   * or killing on inconclusive information. See docs/netlink-protocol.md. */
  {
    int verdict = AV_VERDICT_CLEAN;
    char rule_name[AV_RULE_NAME_MAXLEN + 1] = "";
    struct av_scan_ident sid;
    bool have_sid = av_scan_ident_of(aw->file, &sid);
    int nl_ret;

    if (have_sid) {
      nl_ret = av_netlink_scan_request(
          abs_path, digest.sha256, pid_nr(aw->target_pid), &sid, &verdict,
          rule_name, sizeof(rule_name), (unsigned int)daemon_timeout_ms);
    } else {
      /* We hashed the pinned file but can't name it to avd, which
       * could then only scan whatever the path names now - or answer
       * CLEAN if it names nothing. Don't ask: take the same "no
       * verdict for the hashed file" branch as an UNAVAILABLE reply,
       * so the fail-open/fail-closed policy decides, never a by-path
       * scan. */
      nl_ret = 0;
      verdict = AV_VERDICT_UNAVAILABLE;
    }
    if (nl_ret == 0 && verdict == AV_VERDICT_MALICIOUS) {
      snprintf(reason, sizeof(reason), "daemon:%s", rule_name);
      av_kill(aw, abs_path, "daemon", reason, &ident, false);
    } else if (nl_ret == 0 && verdict == AV_VERDICT_UNAVAILABLE) {
      /* No verdict for the inode we hashed. Either avd answered
       * UNAVAILABLE - the path names a different file now
       * (rename-swap) or nothing (unlink), and /proc/<pid>/exe didn't
       * lead back to it either (issue #128) - or vfs_getattr() failed
       * and avd was never asked (have_sid above). That is "no
       * verdict", not "clean" - same policy as a timeout, but logged
       * distinctly at warn because a swap in this window is exactly
       * what an evasion attempt looks like. */
      if (atomic_read(&av_daemon_fail_closed)) {
        av_kill(aw, abs_path, "fail-closed",
                have_sid ? "daemon-unavailable" : "identity-unavailable",
                &ident, true);
      } else {
        pr_warn_ratelimited("kernel-av: event=unverified type=daemon "
                            "path=\"%s\" pid=%d sha256=%s dev=%u:%u ino=%lu "
                            "(%s)\n",
                            log_path, pid_nr(aw->target_pid), digest.sha256,
                            MAJOR(ident.dev), MINOR(ident.dev), ident.ino,
                            have_sid ? "daemon could not open the hashed file"
                                     : "could not read the hashed file's "
                                       "identity; daemon not asked");
      }
    } else if (nl_ret == 0) {
      /* pr_info_ratelimited, not plain pr_info: this fires for
       * every exec that reaches the daemon path (i.e. every
       * clean, non-signature-matched exec on the system), which
       * used to mean an unconditional dmesg line per exec.
       * Deliberately NOT pr_debug_ratelimited - that would make
       * it a silent no-op by default (needs CONFIG_DYNAMIC_DEBUG
       * enabled per call site, which this project doesn't set
       * up anywhere, and would also break test_detection.sh's
       * dmesg grep for this exact line below). _ratelimited()
       * keeps it visible at its current pr_info level while
       * capping it to the kernel's default rate limit
       * (10 msgs/5s) instead of one line per exec. */
      pr_info_ratelimited("kernel-av: event=clean type=daemon path=\"%s\" "
                          "pid=%d md5=%s sha1=%s sha256=%s dev=%u:%u ino=%lu\n",
                          log_path, pid_nr(aw->target_pid), digest.md5,
                          digest.sha1, digest.sha256, MAJOR(ident.dev),
                          MINOR(ident.dev), ident.ino);
    } else if (atomic_read(&av_daemon_fail_closed)) {
      /* Operator has opted into fail-closed via
       * /proc/kernel_av_daemon_policy - -ENOTCONN/-ETIMEDOUT/other
       * error is treated as "no verdict, don't trust it" rather than
       * "clean". Goes through the same av_kill() as every other kill
       * path, so it still respects the PID-1 guard and the
       * operator-managed protected-path allow-list - fail-closed
       * mode changes what "inconclusive" means, not those existing
       * safety rails. */
      snprintf(reason, sizeof(reason), "no-verdict:err=%d", nl_ret);
      av_kill(aw, abs_path, "fail-closed", reason, &ident, true);
    } else {
      /* -ENOTCONN (no daemon), -ETIMEDOUT, or another error -
       * fail open (the default - see the policy comment above this
       * function), but log distinctly so this is visible/greppable
       * separately from a genuine daemon-confirmed clean verdict.
       * Same pr_info_ratelimited reasoning as above. */
      pr_info_ratelimited("kernel-av: event=clean type=fail-open path=\"%s\" "
                          "pid=%d md5=%s sha1=%s sha256=%s err=%d\n",
                          log_path, pid_nr(aw->target_pid), digest.md5,
                          digest.sha1, digest.sha256, nl_ret);
    }
  }

out:
  kfree(abs_path);
  kfree(esc_path);
  av_work_free(aw);
}

/* Atomic context - the ONLY things allowed here: taking references,
 * GFP_ATOMIC allocation, reading regs, and scheduling work.
 *
 * Probes whichever of av_exec_hook_candidates[] registered (see the
 * comment on that array): bprm_execve(struct linux_binprm *bprm) by
 * preference, security_bprm_check(struct linux_binprm *bprm) as the
 * fallback. Both are reached after the exec path has opened the target
 * and before any binfmt loader runs, and both take bprm as their first
 * argument, so the code below does not care which one it is on. Either
 * way that single call site covers execve, execveat (including
 * AT_EMPTY_PATH and memfd fileless exec, where bprm->file is the fd's
 * own file), fexecve, and kernel-initiated execs (kernel_execve(),
 * usermode helpers) - no syscall-specific argument decoding, and no
 * separate hook per entry point. It also fires for a file that is
 * about to fail ENOEXEC because no binfmt handler accepts it, which is
 * how the plain-text EICAR file used throughout the tests gets scanned
 * at all.
 *
 * This replaces kprobes on __arm64_sys_execve/__arm64_sys_execveat,
 * which had to strncpy_from_user() the pathname from atomic context.
 * That copy cannot fault in a non-resident page, so a pathname on a
 * cold page made it fail with -EFAULT and the exec went unscanned -
 * deterministically, not as a narrow race (issue #2, reproduced every
 * CI run by tests/qemu-boot/cold_launcher.c). Here the pathname is
 * already in kernel memory, bprm->file is already open, and nothing
 * reads user memory at all.
 *
 * bprm arrives in the first argument register, read as regs->regs[0]
 * (x0) per AAPCS64. That is a deliberate divergence from the sister
 * antivirus_x86-64 tree's otherwise-identical handler, which uses
 * regs_get_kernel_argument(regs, 0) - don't "re-sync" it away: this
 * file already reads regs->regs[N] directly for every other hook, and
 * the accessor requires CONFIG_HAVE_FUNCTION_ARG_ACCESS_API, which
 * arm64 gained later than this module's minimum kernel. Note there is
 * no second dereference here, unlike the syscall hooks below: both
 * candidates are plain kernel functions, not SYSCALL_DEFINE wrappers
 * whose only argument is a struct pt_regs *, so x0 IS bprm rather than
 * a pointer to the syscall's own regs.
 *
 * Only the first interpreter level is scanned, which matches the old
 * syscall-entry hooks (they saw only the path passed to execve()).
 * Scanning the interpreter too would hash /bin/sh on every script
 * exec, and the self-delete identity would become the interpreter's
 * instead of the script's. bprm_execve() is entered once per exec with the
 * interpreter loop inside it, so it gives this for free;
 * security_bprm_check() does not - search_binary_handler() reaches it
 * again for each level, once for the script and again with
 * bprm->file = /bin/sh. The interp check below is what makes the two
 * behave identically: alloc_bprm() sets bprm->interp =
 * bprm->filename, and only bprm_change_interp() (binfmt_script,
 * binfmt_misc) repoints interp, so pointer equality identifies the
 * first level on either hook. */
static int handler_pre_bprm_check(struct kprobe *p, struct pt_regs *regs) {
  struct linux_binprm *bprm = (struct linux_binprm *)regs->regs[0];
  struct av_work *aw;

  if (!bprm || !bprm->file)
    return 0;
  if (bprm->interp != bprm->filename)
    return 0;

  /* Before the work budget check: the identity is a cheap, bounded
   * record of its own, and an exec flood that exhausts the budget must
   * not also blind the self-delete check for that exec. */
  av_behavior_exec_ident_stage(bprm->file);
  /* Likewise: a dropped exec still settles what became of the last one. */
  av_exec_attempt_begin();

  if (!av_work_admit())
    return 0;

  aw = kmalloc(sizeof(*aw), GFP_ATOMIC);
  if (!aw) {
    av_work_release();
    return 0;
  }

  /* get_file() is a plain refcount bump, so it is safe in this atomic
   * context, and it keeps the file (and the dentry/mnt av_work_fn()
   * d_path()s) alive long after the exec path has dropped its own
   * reference. Released with fput() in av_work_fn(). */
  aw->file = get_file(bprm->file);
  aw->target_pid = get_task_pid(current, PIDTYPE_TGID);
  aw->task = get_task_struct(current);
  aw->tgid = task_tgid_nr(current);
  aw->start_time = current->start_time;
  aw->exec_id = READ_ONCE(current->self_exec_id);
  aw->abandoned = false;
  av_exec_attempt_add(aw);
  INIT_WORK(&aw->work, av_work_fn);
  queue_work(av_wq, &aw->work);

  return 0;
}

/* Probes setup_new_exec(), which every binfmt loader calls once per
 * exec, after begin_new_exec() has passed the point of no return (see
 * kp_bprm_committing for why not security_bprm_committing_creds()).
 * No argument is needed: it promotes whatever handler_pre_bprm_check()
 * staged for this thread group to the identity of the image now
 * running (see struct av_exec_ident in behavior.c for why staging and
 * committing are separate). Atomic context, like every pre-handler here. Neither
 * argument is used, but the signature is struct kprobe's pre_handler. */
/* cppcheck-suppress constParameterCallback */
static int handler_pre_bprm_committing(struct kprobe *p, struct pt_regs *regs) {
  av_behavior_exec_ident_commit();
  return 0;
}

/* Liveness counters for the three path hooks. A kprobe can register and
 * never fire: on a Clang thin-LTO x86_64 kernel the x86-64 port's
 * syscall-wrapper unlink probe did exactly that, with nothing logged. There
 * is no side-effect-free way to reach these hooks from module init (no
 * exported function calls them), so there is no load-time self-test;
 * av_path_hook_check() catches a dead unlink or rename probe at run time
 * instead. */
static atomic_t av_path_unlink_hits = ATOMIC_INIT(0);
static atomic_t av_path_rmdir_hits = ATOMIC_INIT(0);
static atomic_t av_path_rename_hits = ATOMIC_INIT(0);

static int av_path_hits_get(char *buffer, const struct kernel_param *kp) {
  return sprintf(buffer, "%d\n", atomic_read((const atomic_t *)kp->arg));
}
static const struct kernel_param_ops av_path_hits_ops = {
    .get = av_path_hits_get,
};
module_param_cb(av_path_unlink_hits, &av_path_hits_ops, &av_path_unlink_hits,
                0444);
MODULE_PARM_DESC(av_path_unlink_hits,
                 "security_path_unlink kprobe hits since load (read-only; zero after a known unlink means the probe is dead on this kernel)");
module_param_cb(av_path_rmdir_hits, &av_path_hits_ops, &av_path_rmdir_hits,
                0444);
MODULE_PARM_DESC(av_path_rmdir_hits,
                 "security_path_rmdir kprobe hits since load (read-only; zero after a known rmdir means the probe is dead on this kernel)");
module_param_cb(av_path_rename_hits, &av_path_hits_ops, &av_path_rename_hits,
                0444);
MODULE_PARM_DESC(av_path_rename_hits,
                 "security_path_rename kprobe hits since load (read-only; zero after a known rename means the probe is dead on this kernel)");

/* Whether current is in a system call that cannot have reached the inode
 * hook without passing the path hook first. The inode hook alone proves
 * nothing: mq_unlink() and overlayfs reach it without the path hook, but
 * under other system calls (overlayfs renames a directory into place when it
 * copies it up, and a whiteout when a lower file is unlinked).
 * unlinkat(AT_REMOVEDIR) is left out because overlayfs can unlink whiteouts
 * while it removes a directory.
 * 32-bit calls have other numbers and are not counted, nor is io_uring. */
static bool av_in_unlink_syscall(void) {
  const struct pt_regs *regs = task_pt_regs(current);

  if (is_compat_task())
    return false;
  return regs->syscallno == __NR_unlinkat &&
         !(regs->regs[2] & AT_REMOVEDIR);
}

static bool av_in_rename_syscall(void) {
  const struct pt_regs *regs = task_pt_regs(current);

  if (is_compat_task())
    return false;
  return regs->syscallno == __NR_renameat || regs->syscallno == __NR_renameat2;
}

/* Called from the matching security_inode_*() probe, which runs after the
 * path hook in every unlink and rename system call. If a number of those
 * calls arrive while the path probe has never fired, it is dead on this
 * kernel: say so once, since nothing else would. More than one, because
 * calls already past the path hook when its probe was registered arrive
 * here unmatched. This cannot help if the inode hook is inlined away as
 * well; the counters above still show it. */
#define AV_PATH_HOOK_DEAD_AFTER 16
static void av_path_hook_check(const atomic_t *path_hits, atomic_t *unmatched,
                               bool (*in_syscall)(void), const char *sym) {
  if (likely(atomic_read(path_hits)) || (current->flags & PF_KTHREAD) ||
      !in_syscall())
    return;
  if (atomic_inc_return(unmatched) == AV_PATH_HOOK_DEAD_AFTER)
    pr_err("kernel-av: %s hook registered but never fires on this kernel; "
           "sensitive-path detection for it is INACTIVE\n",
           sym);
}

/* ---- self-delete: security_inode_unlink / security_inode_rename ---- */

struct av_selfdel_work {
  struct work_struct work;
  struct pid *target_pid;
  pid_t tgid;
  const struct dentry *cookie; /* compared, never dereferenced */
  bool overwrite;              /* rename over the image, not unlink */
  char *path;                  /* PATH_MAX, dentry_path_raw() fallback */
};

static void av_selfdel_work_fn(struct work_struct *w) {
  struct av_selfdel_work *sw = container_of(w, struct av_selfdel_work, work);

  av_behavior_report_self_delete(sw->tgid, sw->cookie, sw->path, PATH_MAX,
                                 sw->overwrite, sw->target_pid);
  kfree(sw->path);
  put_pid(sw->target_pid);
  kfree(sw);
  av_work_release();
}

/* Called from the two inode-level probes below with the dentry about to
 * be removed (unlink) or replaced (rename's target). Atomic context.
 * The decision is made here, on the dentry the kernel resolved, so no
 * spelling of the name - symlinked directories, "..", bind mounts,
 * another mount namespace, /proc/self/cwd/... - changes the answer; see
 * struct av_exec_ident in behavior.c.
 *
 * Only a match costs anything beyond an RCU hash lookup. It then
 * renders a log name here, because the work item may not hold a
 * reference to the dentry (a dentry pinned past umount is a "busy
 * inodes" bug at superblock shutdown): dentry_path_raw() is RCU-walk
 * and seqlock based, safe in atomic context, and gives the path within
 * the dentry's filesystem. The report replaces it with the exec-time
 * d_path() when that was recorded.
 *
 * av_work_admit(), not the _nonexec budget: a self-delete is a kill
 * path, matches are rare (each one ends the process), and a flood of
 * unrelated unlinks filling the non-exec budget must not hide it. */
static void schedule_selfdel_work(struct dentry *dentry, bool overwrite) {
  struct av_selfdel_work *sw;
  char *p;

  if (!av_behavior_exec_ident_match(dentry))
    return;
  if (!av_work_admit())
    return;

  sw = kmalloc(sizeof(*sw), GFP_ATOMIC);
  if (!sw) {
    av_work_release();
    return;
  }
  sw->path = kmalloc(PATH_MAX, GFP_ATOMIC);
  if (!sw->path) {
    kfree(sw);
    av_work_release();
    return;
  }
  p = dentry_path_raw(dentry, sw->path, PATH_MAX);
  if (IS_ERR(p))
    strscpy(sw->path, "?", PATH_MAX);
  else
    memmove(sw->path, p, strlen(p) + 1);

  sw->cookie = dentry;
  sw->overwrite = overwrite;
  sw->tgid = task_tgid_nr(current);
  /* The group: the thread that did it may exit straight after. */
  sw->target_pid = get_pid(task_tgid(current));
  INIT_WORK(&sw->work, av_selfdel_work_fn);
  queue_work(av_wq, &sw->work);
}

/* security_inode_unlink(struct inode *dir, struct dentry *dentry):
 * vfs_unlink() calls it with the target's inode locked, after
 * may_delete() and before the filesystem's ->unlink(). Every unlink
 * and unlinkat(fd, name, 0) reaches it whatever the spelling, and so
 * do kernel-internal callers (overlayfs's own upper-layer unlinks, in
 * the same task, pass the upper dentry, which never matches an exec'd
 * overlay dentry; nfsd and other kthreads never have an exec identity).
 * The unlink can still fail after this (a mountpoint's -EBUSY, the
 * filesystem refusing); the attempt is what is flagged, as with the
 * syscall-level hook before. */
static int handler_pre_inode_unlink(struct kprobe *p, struct pt_regs *regs) {
  static atomic_t unmatched = ATOMIC_INIT(0);
  struct dentry *dentry = (struct dentry *)regs->regs[1];

  av_path_hook_check(&av_path_unlink_hits, &unmatched, av_in_unlink_syscall,
                     "security_path_unlink");
  if (dentry)
    schedule_selfdel_work(dentry, false);
  return 0;
}

/* security_inode_rename(old_dir, old_dentry, new_dir, new_dentry,
 * flags): a rename onto the exec'd name removes it just as an unlink
 * does (rename(decoy, own_exe)). vfs_rename() has already returned for
 * a rename of a name onto itself or another link of the same inode
 * (source == target), so this only sees real replacements. Skipped:
 * a negative new_dentry (nothing is replaced) and RENAME_EXCHANGE
 * (both names survive, swapped). Renaming the executed file itself
 * away is not a delete; its dentry moves with it, so an unlink of the
 * new name later still matches.
 *
 * This also catches an updater that renames a new build over its own
 * running binary. That is the atomic-update idiom, and it is also how
 * a dropper replaces itself with a decoy; the protected-exe list is the
 * per-binary escape hatch, as for every behavioral kill. */
static int handler_pre_inode_rename(struct kprobe *p, struct pt_regs *regs) {
  static atomic_t unmatched = ATOMIC_INIT(0);
  struct dentry *new_dentry = (struct dentry *)regs->regs[3];
  unsigned int flags = (unsigned int)regs->regs[4];

  av_path_hook_check(&av_path_rename_hits, &unmatched, av_in_rename_syscall,
                     "security_path_rename");
  if (!new_dentry || (flags & RENAME_EXCHANGE) || !d_is_positive(new_dentry))
    return 0;
  schedule_selfdel_work(new_dentry, true);
  return 0;
}

/* ---- openat: write-intent open tracking (rapid modification +
 * sensitive-path-write heuristics) ---- */

struct av_openat_work {
  struct work_struct work;
  struct pid *target_pid;
  pid_t pid; /* actually the tgid (thread-group/process ID), not the
              * calling thread's individual pid - see task_tgid_nr()
              * below. behavior.c's tracking table is keyed by this
              * value, and current->pid is the kernel's per-THREAD
              * id: keying by it let a multi-threaded process evade
              * the rapid-write-open threshold by simply spreading
              * writes across threads, since each thread got its own
              * independent counter. */
  int flags;
  struct path base; /* dfd resolved to a struct path at kprobe time -
                     * see resolve_dfd_path(). `path` below is
                     * resolved against THIS in av_openat_work_fn(),
                     * not against whatever cwd the workqueue thread
                     * happens to have - same reasoning as av_work's
                     * pwd field. Released via path_put() in
                     * av_openat_work_fn()'s cleanup. */
  char path[PATH_MAX];
};

static void av_openat_work_fn(struct work_struct *w) {
  struct av_openat_work *ow = container_of(w, struct av_openat_work, work);
  char *abs_path = kmalloc(PATH_MAX, GFP_KERNEL);

  if (!abs_path) {
    path_put(&ow->base);
    put_pid(ow->target_pid);
    kfree(ow);
    av_work_release();
    return;
  }

  resolve_absolute_path(ow->path, &ow->base, abs_path, PATH_MAX);
  av_behavior_check_openat(ow->pid, abs_path, ow->flags, ow->target_pid);

  kfree(abs_path);
  path_put(&ow->base);
  put_pid(ow->target_pid);
  kfree(ow);
  av_work_release();
}

/* openat(int dfd, const char *filename, int flags, umode_t mode) - on
 * the arm64 syscall ABI, dfd is the FIRST argument (regs->regs[0]) and
 * filename is the SECOND (regs->regs[1]), unlike execve where the
 * filename is the first (regs->regs[0]). Getting this register mapping
 * wrong is a silent, hard-to-notice bug (you'd just never see openat events, no
 * crash) - verify with a kprobe_log-style dmesg print if this hook
 * seems to never fire.
 *
 * dfd is now captured and resolved (resolve_dfd_path()) rather than
 * ignored: a bare filename is only ever cwd-relative when dfd ==
 * AT_FDCWD - openat(fd_for_some_other_dir, "shadow", ...) is relative
 * to THAT fd's directory, and treating it as cwd-relative (or, as
 * before this fix, not resolving it at all) let a caller reach
 * /etc/shadow while behavior.c only ever saw the bare string
 * "shadow". */
static void schedule_openat_work(const char __user *user_filename, int dfd,
                                 int flags) {
  struct av_openat_work *ow;
  struct path base;

  if (!user_filename)
    return;

  /* Skip the allocation/copy entirely for read-only opens - this is
   * the overwhelming majority of opens on a normal system, and
   * filtering here (still atomic-safe - just an integer test) avoids
   * scheduling work for events behavior.c would discard anyway. */
  if (!(flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)))
    return;

  /* Resolve dfd before allocating/copying anything else. An invalid dfd
   * normally means there's nothing useful to queue work for - but Linux
   * ignores dfd entirely for an absolute, unscoped pathname (dfd only
   * matters for relative paths), so such an
   * open can still succeed and must not be dropped. Provide a referenced
   * cwd base (compatible with the worker's unconditional path_put()) in
   * that case; relative/scoped paths still require a real dfd. */
  if (!resolve_dfd_path(dfd, &base)) {
    char first = '\0';

    if (get_user(first, user_filename))
      return;
    if (first != '/')
      return;
    get_fs_pwd(current->fs, &base);
  }

  if (!av_work_admit_nonexec()) {
    path_put(&base);
    return;
  }

  ow = kmalloc(sizeof(*ow), GFP_ATOMIC);
  if (!ow) {
    path_put(&base);
    av_work_release();
    return;
  }
  ow->base = base;

  {
    ssize_t path_len = strncpy_from_user(ow->path, user_filename, PATH_MAX);

    if (path_len <= 0 || path_len >= PATH_MAX) {
      path_put(&ow->base);
      kfree(ow);
      av_work_release();
      return;
    }
  }

  ow->flags = flags;
  ow->pid = task_tgid_nr(current);
  ow->target_pid = get_task_pid(current, PIDTYPE_PID);
  INIT_WORK(&ow->work, av_openat_work_fn);
  queue_work(av_wq, &ow->work);
}

static int handler_pre_openat(struct kprobe *p, struct pt_regs *regs) {
  const struct pt_regs *real_regs = (struct pt_regs *)regs->regs[0];

  if (!real_regs)
    return 0;

  schedule_openat_work((const char __user *)real_regs->regs[1],
                       (int)real_regs->regs[0], (int)real_regs->regs[2]);

  return 0;
}

/* The UAPI struct open_how (include/uapi/linux/openat2.h) - laid out
 * here rather than #include'd because only the kernel-internal copy of
 * that header is guaranteed to exist across the build matrix, while
 * this file needs nothing from it beyond the fixed field order. */
struct av_open_how {
  u64 flags;
  u64 mode;
  u64 resolve;
};

/* openat2 is hooked at do_sys_openat2() rather than the arm64 syscall
 * wrapper: by that point the kernel has already copied the caller's
 * struct open_how into kernel-owned memory via copy_struct_from_user(),
 * so the handler reads a kernel pointer (no user-memory faults) and
 * observes the same flags the kernel acts on. `size` validation happens
 * in the wrapper, so a too-small how never reaches this hook. Only the
 * low 32 bits of how->flags can ever hold an O_* bit; the upper half
 * carries openat2-only open flags (e.g. OPENAT2_REGULAR), which the
 * heuristics do not key on - exactly matching how the openat hook reads
 * its `int flags` argument. */
/* cppcheck-suppress constParameterCallback */
static int handler_pre_openat2(struct kprobe *p, struct pt_regs *regs) {
  int dfd = (int)regs->regs[0];
  const char __user *user_filename = (const char __user *)regs->regs[1];
  const struct av_open_how *how = (const struct av_open_how *)regs->regs[2];
  struct av_open_how khow;

  /* do_sys_openat2() is reached only after the syscall wrapper has
   * successfully copied the caller's struct open_how into kernel-owned
   * memory, so `how` points at that kernel copy rather than userspace -
   * read it directly (no copy_from_user / user-fault handling) and
   * observe the same flags the kernel will act on. */
  if (!user_filename || !how)
    return 0;

  memset(&khow, 0, sizeof(khow));
  if (copy_from_kernel_nofault(&khow, how, sizeof(khow)))
    return 0;

  schedule_openat_work(user_filename, dfd, (int)khow.flags);

  return 0;
}

/* ---- path hooks: sensitive-path removal, and rename tracking ----
 *
 * security_path_unlink/rmdir(dir, dentry) and security_path_rename(
 * old_dir, old_dentry, new_dir, new_dentry, flags), called by the kernel's
 * common unlink/rmdir/rename code. (Self-delete is the inode-level probe
 * above.) They replace kprobes on the __arm64_sys_* wrappers, which had
 * holes no wrapper-level probe can close:
 *   - io_uring and 32-bit calls never go through them. Every route reaches
 *     these hooks.
 *   - They copied the name with strncpy_from_user() in atomic context,
 *     which drops the event if the page is not resident and reads the
 *     string before the kernel does, so another thread could change it.
 *   - They only had a string. Here the kernel has resolved the name, so a
 *     symlinked directory or ".." cannot disguise it.
 *
 * What is NOT seen, unlike before: calls that fail before the hook - a
 * missing file or directory, no search permission, a read-only filesystem.
 * They removed nothing. Calls refused after it (no write permission on the
 * directory, sticky or immutable) are still seen and still counted.
 * Nor is a sensitive directory bind-mounted elsewhere recognized: the path
 * is the one through the mount in use.
 *
 * The parent directories are locked by the caller, so the names cannot
 * change under the handler. The path is rendered right here rather than in
 * the worker, so renaming an ancestor afterwards does not change the
 * verdict. The exception is a caller in a plain chroot(): its path as seen
 * from outside can only be rendered in the worker (d_path() uses the
 * calling task's root, and the kernel exports no form that does not), so an
 * ancestor renamed before the worker runs is seen under its new name. */

/* A rendered directory plus '/' plus one name always fits. */
#define AV_EVENT_PATH_MAX (PATH_MAX + NAME_MAX + 2)

/* Writes `dir`'s path into `out` (AV_EVENT_PATH_MAX bytes) followed by '/'
 * and leaves room for a name. Returns the offset to write that at. d_path()
 * is RCU/seqcount based and safe in atomic context; it renders relative to
 * the calling task's root. It fails for a directory more than PATH_MAX deep,
 * which becomes "?": every path on the sensitive list is far shorter, so
 * only something buried that deep below one goes unmatched, and a rename
 * still counts towards the burst check. */
static size_t av_render_dir(const struct path *dir, char *out) {
  const char *p = d_path(dir, out, PATH_MAX);
  size_t len;

  if (IS_ERR(p)) {
    strscpy(out, "?/", AV_EVENT_PATH_MAX);
    return 2;
  }
  len = strlen(p);
  memmove(out, p, len);
  if (!len || out[len - 1] != '/')
    out[len++] = '/';
  return len;
}

/* Hook-time rendering of entry `dentry` of `dir`. Atomic context. The path
 * is built from the parent, not the entry, because a rename's target may
 * not exist, and d_path() marks an unhashed entry "(deleted)". */
static void av_render_entry(const struct path *dir, struct dentry *dentry,
                            char *out) {
  size_t len = av_render_dir(dir, out);
  size_t name_len;

  spin_lock(&dentry->d_lock);
  name_len = min_t(size_t, dentry->d_name.len, NAME_MAX);
  memcpy(out + len, dentry->d_name.name, name_len);
  spin_unlock(&dentry->d_lock);
  out[len + name_len] = '\0';
}

/* Worker-time rendering of the same entry: the pinned directory from the
 * worker's root, plus the name `entry` (an av_render_entry() result) ends
 * in. */
static void av_render_late(const struct path *dir, const char *entry,
                           char *out) {
  size_t len = av_render_dir(dir, out);

  strscpy(out + len, strrchr(entry, '/') + 1, AV_EVENT_PATH_MAX - len);
}

/* Whether the caller's root is a plain chroot() into a directory. d_path()
 * then hides everything above it: a process chrooted into ~/.ssh (possible
 * without privileges, in a user namespace) would delete "/id_ed25519". The
 * worker then renders the path from outside as well. A container or a
 * switch_root()ed system has a mount root here instead, and is not affected.
 * The mount is freed after an RCU grace period. A thread sharing this
 * task's fs_struct can chroot() at any time, so callers ask both before and
 * after rendering; only a root changed and changed back between the two
 * goes unnoticed. */
static bool av_task_is_chrooted(void) {
  const struct fs_struct *fs = current->fs;
  const struct vfsmount *mnt;
  bool chrooted = false;

  if (!fs)
    return false;
  rcu_read_lock();
  mnt = READ_ONCE(fs->root.mnt);
  if (mnt)
    chrooted = READ_ONCE(fs->root.dentry) != mnt->mnt_root;
  rcu_read_unlock();
  return chrooted;
}

/* By the time the worker looks from outside a chroot, someone can have
 * renamed the directory the caller is chrooted into. So look above it in the
 * hook too, as far as atomic context allows: up to the root of the file's own
 * filesystem. That leaves out where the filesystem is mounted, so only
 * av_behavior_unrooted_is_flagged() entries count, which hold everywhere;
 * those like /boot/ are left to the worker. `inside` is the path within the
 * chroot. Returns the name that kills, for the caller to
 * kfree(), or NULL if there is none or `inside` kills by itself. */
static char *av_look_above_chroot(const struct dentry *dentry,
                                  const char *inside) {
  char *buf, *p;

  if (av_behavior_removal_class(inside) == AV_PATH_KILL)
    return NULL;
  buf = kmalloc(PATH_MAX, GFP_ATOMIC);
  if (!buf)
    return NULL;
  p = dentry_path_raw(dentry, buf, PATH_MAX);
  if (IS_ERR(p) || !av_behavior_unrooted_is_flagged(p)) {
    kfree(buf);
    return NULL;
  }
  memmove(buf, p, strlen(p) + 1);
  return buf;
}

struct av_remove_work {
  struct work_struct work;
  struct pid *target_pid; /* the thread group: an io_uring worker thread
                           * may be the one running, and may exit first */
  struct path dir; /* pinned only if `late`; released by the worker */
  bool late;       /* av_task_is_chrooted(): render from outside too */
  char path[AV_EVENT_PATH_MAX];
};

static void av_remove_work_fn(struct work_struct *w) {
  struct av_remove_work *rw = container_of(w, struct av_remove_work, work);

  if (rw->late) {
    enum av_path_class cls = av_behavior_removal_class(rw->path);

    /* The higher class of the two names decides: one that is only logged
     * must not hide one that kills. */
    if (cls != AV_PATH_KILL) {
      char *buf = kmalloc(AV_EVENT_PATH_MAX, GFP_KERNEL);

      if (buf) {
        av_render_late(&rw->dir, rw->path, buf);
        if (av_behavior_removal_class(buf) > cls)
          strscpy(rw->path, buf, sizeof(rw->path));
        kfree(buf);
      }
    }
    path_put(&rw->dir);
  }
  av_behavior_check_unlink(rw->path, rw->target_pid);

  put_pid(rw->target_pid);
  kfree(rw);
  av_work_release();
}

/* Sensitive paths are the only thing a removal is checked for, so the
 * verdict is reached here and the vast majority of removals queue nothing:
 * an rm -rf cannot use up the work budget. */
static int schedule_remove_work(const struct path *dir,
                                struct dentry *dentry) {
  struct av_remove_work *rw;

  if (!dir || !dentry || (current->flags & PF_KTHREAD))
    return 0;

  rw = kmalloc(sizeof(*rw), GFP_ATOMIC);
  if (!rw)
    return 0;
  rw->late = av_task_is_chrooted();
  av_render_entry(dir, dentry, rw->path);
  rw->late |= av_task_is_chrooted();
  if (rw->late) {
    char *outside = av_look_above_chroot(dentry, rw->path);

    if (outside)
      strscpy(rw->path, outside, sizeof(rw->path));
    kfree(outside);
  }
  if ((!rw->late && av_behavior_removal_class(rw->path) == AV_PATH_NORMAL) ||
      !av_work_admit_nonexec()) {
    kfree(rw);
    return 0;
  }
  if (rw->late) {
    rw->dir = *dir;
    path_get(&rw->dir);
  }
  rw->target_pid = get_pid(task_tgid(current));
  INIT_WORK(&rw->work, av_remove_work_fn);
  queue_work(av_wq, &rw->work);
  return 0;
}

static int handler_pre_path_unlink(struct kprobe *p, struct pt_regs *regs) {
  atomic_inc(&av_path_unlink_hits);
  return schedule_remove_work(
      (const struct path *)regs_get_kernel_argument(regs, 0),
      (struct dentry *)regs_get_kernel_argument(regs, 1));
}

/* unlinkat(AT_REMOVEDIR), rmdir() and their io_uring form. */
static int handler_pre_path_rmdir(struct kprobe *p, struct pt_regs *regs) {
  atomic_inc(&av_path_rmdir_hits);
  return schedule_remove_work(
      (const struct path *)regs_get_kernel_argument(regs, 0),
      (struct dentry *)regs_get_kernel_argument(regs, 1));
}

/* Extension-append burst + sensitive-path rename tracking; the logic
 * lives in av_behavior_check_rename(). */
struct av_rename_work {
  struct work_struct work;
  struct pid *target_pid; /* the thread group, as in av_remove_work */
  pid_t pid;              /* tgid - behavior.c keys by thread group */
  struct path old_dir;    /* both pinned only if `late` */
  struct path new_dir;
  bool late;
  char *old_outside; /* av_look_above_chroot() results, freed by the worker. */
  char *new_outside; /* Kept apart from the names below, which the burst
                      * check and its exclusions need as the caller sees them */
  char oldpath[AV_EVENT_PATH_MAX];
  char newpath[AV_EVENT_PATH_MAX];
};

static void av_rename_work_fn(struct work_struct *w) {
  struct av_rename_work *rw = container_of(w, struct av_rename_work, work);

  if (rw->late) {
    /* A name the hook already found to be sensitive stays as it was. */
    if (!rw->old_outside) {
      rw->old_outside = kmalloc(AV_EVENT_PATH_MAX, GFP_KERNEL);
      if (rw->old_outside)
        av_render_late(&rw->old_dir, rw->oldpath, rw->old_outside);
    }
    if (!rw->new_outside) {
      rw->new_outside = kmalloc(AV_EVENT_PATH_MAX, GFP_KERNEL);
      if (rw->new_outside)
        av_render_late(&rw->new_dir, rw->newpath, rw->new_outside);
    }
    path_put(&rw->old_dir);
    path_put(&rw->new_dir);
  }
  av_behavior_check_rename(rw->pid, rw->oldpath, rw->newpath, rw->old_outside,
                           rw->new_outside, rw->target_pid);
  kfree(rw->new_outside);
  kfree(rw->old_outside);

  put_pid(rw->target_pid);
  kfree(rw);
  av_work_release();
}

/* flags are not used: RENAME_EXCHANGE and RENAME_NOREPLACE are not
 * distinguished by this heuristic. */
static int handler_pre_path_rename(struct kprobe *p, struct pt_regs *regs) {
  const struct path *old_dir =
      (const struct path *)regs_get_kernel_argument(regs, 0);
  struct dentry *old_dentry =
      (struct dentry *)regs_get_kernel_argument(regs, 1);
  const struct path *new_dir =
      (const struct path *)regs_get_kernel_argument(regs, 2);
  struct dentry *new_dentry =
      (struct dentry *)regs_get_kernel_argument(regs, 3);
  struct av_rename_work *rw;

  atomic_inc(&av_path_rename_hits);
  if (!old_dir || !old_dentry || !new_dir || !new_dentry ||
      (current->flags & PF_KTHREAD))
    return 0;

  if (!av_work_admit_nonexec())
    return 0;
  rw = kmalloc(sizeof(*rw), GFP_ATOMIC);
  if (!rw) {
    av_work_release();
    return 0;
  }

  rw->late = av_task_is_chrooted();
  av_render_entry(old_dir, old_dentry, rw->oldpath);
  av_render_entry(new_dir, new_dentry, rw->newpath);
  rw->late |= av_task_is_chrooted();
  rw->old_outside = NULL;
  rw->new_outside = NULL;
  if (rw->late) {
    rw->old_outside = av_look_above_chroot(old_dentry, rw->oldpath);
    rw->new_outside = av_look_above_chroot(new_dentry, rw->newpath);
    rw->old_dir = *old_dir;
    rw->new_dir = *new_dir;
    path_get(&rw->old_dir);
    path_get(&rw->new_dir);
  }
  rw->pid = task_tgid_nr(current);
  rw->target_pid = get_pid(task_tgid(current));
  INIT_WORK(&rw->work, av_rename_work_fn);
  queue_work(av_wq, &rw->work);
  return 0;
}

/* ---- pre-existing kernel taint check ----
 *
 * Checked once, as the very first thing av_init() does, before this
 * module sets up anything else - the point is visibility into what
 * state the kernel was ALREADY in before av.ko loaded, not a
 * decision this module makes on its own. A kernel that's already
 * tainted by something else (a prior OOPS, a forced/crash-driven
 * module unload, a machine check, RANDSTRUCT disabled, etc.) means
 * this module's own detection guarantees may not hold - something
 * else may have already had the opportunity to compromise kernel
 * state before av.ko ever got a chance to hook anything, and results
 * from a module running on top of that should be trusted less, not
 * silently trusted the same as on a clean boot.
 *
 * This does NOT refuse to load on a tainted kernel: same reasoning
 * as the daemon fail-open default elsewhere in this file - a
 * security module that won't even start on an already-imperfect
 * system is a worse outcome than one that starts and says so loudly
 * via dmesg, where an operator or analyst can actually see and
 * act on it.
 *
 * Deliberately does NOT check TAINT_OOT_MODULE or
 * TAINT_UNSIGNED_MODULE: av.ko itself is out-of-tree and (in every
 * documented workflow in this repo) unsigned, so both of those flags
 * get set by THIS module's own load, unconditionally, on every
 * single insmod, on every system - checking for them would just mean
 * this warning fires 100% of the time regardless of system history,
 * carrying zero information about whether anything ELSE tainted the
 * kernel first. Every flag below is one this module's own load
 * cannot cause by itself, so seeing any of them set means something
 * else is responsible. Only test_taint() is used, not get_taint():
 * the latter isn't EXPORT_SYMBOL'd (confirmed against this project's
 * own build - absent from Module.symvers), so it's not callable from
 * an out-of-tree module at all; test_taint() (one flag at a time) is
 * the only externally-usable primitive here. */
struct av_taint_flag {
  unsigned int flag;
  char letter;
  const char *name;
};

static const struct av_taint_flag av_taint_flags_of_interest[] = {
    {TAINT_PROPRIETARY_MODULE, 'P', "PROPRIETARY_MODULE"},
    {TAINT_FORCED_MODULE, 'F', "FORCED_MODULE"},
    {TAINT_CPU_OUT_OF_SPEC, 'S', "CPU_OUT_OF_SPEC"},
    {TAINT_FORCED_RMMOD, 'R', "FORCED_RMMOD"},
    {TAINT_MACHINE_CHECK, 'M', "MACHINE_CHECK"},
    {TAINT_BAD_PAGE, 'B', "BAD_PAGE"},
    {TAINT_USER, 'U', "USER"},
    {TAINT_DIE, 'D', "DIE"},
    {TAINT_OVERRIDDEN_ACPI_TABLE, 'A', "OVERRIDDEN_ACPI_TABLE"},
    {TAINT_WARN, 'W', "WARN"},
    {TAINT_CRAP, 'C', "CRAP"},
    {TAINT_FIRMWARE_WORKAROUND, 'I', "FIRMWARE_WORKAROUND"},
    {TAINT_SOFTLOCKUP, 'L', "SOFTLOCKUP"},
    {TAINT_LIVEPATCH, 'K', "LIVEPATCH"},
    {TAINT_AUX, 'X', "AUX"},
#ifdef TAINT_RANDSTRUCT
    {TAINT_RANDSTRUCT, 'T', "RANDSTRUCT"},
#endif
};

/* Letters follow the same convention as the kernel's own "Tainted:"
 * dmesg/print_tainted() line, so this is directly cross-referenceable
 * against Documentation/admin-guide/tainted-kernels.rst without
 * needing a separate lookup table. */
static void av_check_preexisting_taint(void) {
  char letters[ARRAY_SIZE(av_taint_flags_of_interest) + 1];
  char names[512];
  size_t n_letters = 0;
  size_t names_len = 0;
  size_t i;

  names[0] = '\0';
  for (i = 0; i < ARRAY_SIZE(av_taint_flags_of_interest); i++) {
    if (!test_taint(av_taint_flags_of_interest[i].flag))
      continue;
    letters[n_letters++] = av_taint_flags_of_interest[i].letter;
    names_len += scnprintf(names + names_len, sizeof(names) - names_len,
                           "%s%s", names_len ? "," : "",
                           av_taint_flags_of_interest[i].name);
  }
  letters[n_letters] = '\0';

  if (n_letters == 0)
    return;

  pr_alert("kernel-av: event=kernel_tainted flags=\"%s\" reasons=\"%s\" "
           "note=\"kernel was already tainted before av.ko loaded - "
           "detection is running on a kernel whose own integrity "
           "isn't guaranteed, treat results with reduced confidence\"\n",
           letters, names);
}

static int __init av_init(void) {
  int ret;
  size_t i;

  av_check_preexisting_taint();

  /* Before anything that can queue work: hash_file_multi() borrows
   * these transforms on every exec and av_crypto_init() is what makes
   * SHA-256 availability a load-time decision instead of a per-exec
   * fail-open (issue #95). */
  ret = av_crypto_init();
  if (ret)
    return ret;

  ret = av_sigtable_init();
  if (ret)
    goto err_crypto;

  ret = av_sigtable_proc_init();
  if (ret) {
    pr_err("kernel-av: failed to create /proc/kernel_av_signatures: %d\n", ret);
    goto err_sigtable;
  }

  daemon_policy_proc_entry = proc_create(
      "kernel_av_daemon_policy", 0644, NULL, &daemon_policy_proc_ops);
  if (!daemon_policy_proc_entry) {
    pr_err("kernel-av: failed to create /proc/kernel_av_daemon_policy\n");
    ret = -ENOMEM;
    goto err_proc;
  }

  /* Seed a default signature so testing works out of the box without
   * needing a separate `avctl add` step first. */
  av_sigtable_add(
      AV_ALGO_SHA256,
      "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
      "EICAR-Test-File");

  ret = av_behavior_init();
  if (ret) {
    pr_err("kernel-av: failed to init behavior tracking: %d\n", ret);
    goto err_daemon_policy_proc;
  }

  /* max_active bounded to av_wq_max_active rather than 0 (per-CPU
   * default, effectively unbounded for WQ_UNBOUND at this queue's
   * volume) - bounds how many *_work_fn instances run concurrently, so
   * a burst (build, checkout, rm -rf) can't spin up hundreds of worker
   * threads all doing PATH_MAX kmallocs and path resolution at once.
   * NOT a strict, single-counter global ceiling: current kernels
   * enforce WQ_UNBOUND's max_active per NUMA node (proportional to
   * each node's online CPUs, with an 8-per-node floor), so the true
   * aggregate across all nodes can exceed this value by a small,
   * kernel-version-dependent amount on multi-node hardware - see
   * WQ_UNBOUND_MAX_ACTIVE's own kernel documentation. Still the right
   * knob for this module's actual goal (avoid an unbounded pile of
   * concurrent worker threads under a burst), just not an exact one.
   * Pending items beyond that still queue (bounded separately by
   * av_inflight_work / AV_MAX_INFLIGHT_WORK above) and drain as
   * workers free up, rather than being dropped. */
  if (av_wq_max_active < AV_WQ_MAX_ACTIVE_MIN ||
      av_wq_max_active > AV_WQ_MAX_ACTIVE_MAX) {
    pr_warn("kernel-av: av_wq_max_active=%d out of range [%d,%d], "
            "using default %d\n",
            av_wq_max_active, AV_WQ_MAX_ACTIVE_MIN, AV_WQ_MAX_ACTIVE_MAX,
            AV_WQ_MAX_ACTIVE_DEFAULT);
    av_wq_max_active = AV_WQ_MAX_ACTIVE_DEFAULT;
  }
  /* Load-time tunable validation (issue #14) - same reset-to-default
   * with-a-warning contract as av_wq_max_active above, so a typo in
   * modprobe.d can never load the module with a nonsensical (or
   * memory-unsafe) knob: a non-positive read chunk, a hash cap the
   * workqueue would chase forever, or an inflight budget at/below the
   * exec reservation that would drop every non-exec event. */
  if (read_chunk_size < READ_CHUNK_SIZE_MIN ||
      read_chunk_size > READ_CHUNK_SIZE_MAX) {
    pr_warn("kernel-av: read_chunk_size=%d out of range [%d,%d], "
            "using default %d\n",
            read_chunk_size, READ_CHUNK_SIZE_MIN, READ_CHUNK_SIZE_MAX,
            READ_CHUNK_SIZE_DEFAULT);
    read_chunk_size = READ_CHUNK_SIZE_DEFAULT;
  }
  if (max_hash_file_size < MAX_HASH_FILE_SIZE_MIN ||
      max_hash_file_size > MAX_HASH_FILE_SIZE_MAX) {
    pr_warn("kernel-av: max_hash_file_size=%d out of range [%d,%d], "
            "using default %d\n",
            max_hash_file_size, MAX_HASH_FILE_SIZE_MIN,
            MAX_HASH_FILE_SIZE_MAX, MAX_HASH_FILE_SIZE_DEFAULT);
    max_hash_file_size = MAX_HASH_FILE_SIZE_DEFAULT;
  }
  if (daemon_timeout_ms < DAEMON_TIMEOUT_MS_MIN ||
      daemon_timeout_ms > DAEMON_TIMEOUT_MS_MAX) {
    pr_warn("kernel-av: daemon_timeout_ms=%d out of range [%d,%d], "
            "using default %d\n",
            daemon_timeout_ms, DAEMON_TIMEOUT_MS_MIN, DAEMON_TIMEOUT_MS_MAX,
            DAEMON_TIMEOUT_MS_DEFAULT);
    daemon_timeout_ms = DAEMON_TIMEOUT_MS_DEFAULT;
  }
  if (av_max_inflight_work < AV_MAX_INFLIGHT_WORK_MIN ||
      av_max_inflight_work > AV_MAX_INFLIGHT_WORK_MAX ||
      av_max_inflight_work <= AV_EXEC_RESERVED_WORK) {
    pr_warn("kernel-av: av_max_inflight_work=%d out of range [%d,%d] "
            "or not above AV_EXEC_RESERVED_WORK (%d), using default %d\n",
            av_max_inflight_work, AV_MAX_INFLIGHT_WORK_MIN,
            AV_MAX_INFLIGHT_WORK_MAX, AV_EXEC_RESERVED_WORK,
            AV_MAX_INFLIGHT_WORK_DEFAULT);
    av_max_inflight_work = AV_MAX_INFLIGHT_WORK_DEFAULT;
  }
  av_wq = alloc_workqueue("kernel_av_wq", WQ_UNBOUND, av_wq_max_active);
  if (!av_wq) {
    pr_err("kernel-av: failed to allocate workqueue\n");
    ret = -ENOMEM;
    goto err_behavior;
  }

  ret = av_netlink_init();
  if (ret) {
    pr_err("kernel-av: failed to register netlink family: %d\n", ret);
    goto err_wq;
  }

  kp_bprm_check.pre_handler = handler_pre_bprm_check;
  for (i = 0; i < ARRAY_SIZE(av_exec_hook_candidates); i++) {
    if (!av_exec_hook_usable(av_exec_hook_candidates[i])) {
      pr_info("kernel-av: exec hook candidate %s skipped: bprm->file is "
              "not yet set at its entry before 6.8\n",
              av_exec_hook_candidates[i]);
      ret = -EOPNOTSUPP;
      continue;
    }
    /* register_kprobe() resolves .symbol_name into .addr and leaves
     * .addr set even on the failures this loop is here to survive,
     * and it rejects outright any probe that arrives with both fields
     * set. Without clearing .addr first, every retry after the first
     * would fail -EINVAL for that reason instead of being tried. */
    kp_bprm_check.addr = NULL;
    kp_bprm_check.symbol_name = av_exec_hook_candidates[i];
    ret = register_kprobe(&kp_bprm_check);
    if (!ret)
      break;
    pr_info("kernel-av: exec hook candidate %s is not probeable here: %d\n",
            av_exec_hook_candidates[i], ret);
  }
  if (ret < 0) {
    pr_err("kernel-av: no probeable exec hook (tried %zu candidates, last "
           "error %d) - refusing to load rather than scanning no execs\n",
           ARRAY_SIZE(av_exec_hook_candidates), ret);
    goto err_netlink;
  }
  pr_info("kernel-av: exec hook registered on %s\n", kp_bprm_check.symbol_name);

  kp_openat.pre_handler = handler_pre_openat;
  ret = register_kprobe(&kp_openat);
  if (ret < 0) {
    pr_err("kernel-av: register_kprobe(openat) failed: %d\n", ret);
    goto err_kp_bprm_check;
  }

  kp_openat2.pre_handler = handler_pre_openat2;
  ret = register_kprobe(&kp_openat2);
  if (ret < 0) {
    pr_err("kernel-av: register_kprobe(openat2) failed: %d\n", ret);
    goto err_kp_openat;
  }

  kp_path_unlink.pre_handler = handler_pre_path_unlink;
  ret = register_kprobe(&kp_path_unlink);
  if (ret < 0) {
    pr_err("kernel-av: register_kprobe(security_path_unlink) failed: %d\n",
           ret);
    goto err_kp_openat2;
  }

  kp_path_rmdir.pre_handler = handler_pre_path_rmdir;
  ret = register_kprobe(&kp_path_rmdir);
  if (ret < 0) {
    pr_err("kernel-av: register_kprobe(security_path_rmdir) failed: %d\n",
           ret);
    goto err_kp_path_unlink;
  }

  kp_path_rename.pre_handler = handler_pre_path_rename;
  ret = register_kprobe(&kp_path_rename);
  if (ret < 0) {
    pr_err("kernel-av: register_kprobe(security_path_rename) failed: %d\n",
           ret);
    goto err_kp_path_rmdir;
  }

  kp_bprm_committing.pre_handler = handler_pre_bprm_committing;
  ret = register_kprobe(&kp_bprm_committing);
  if (ret < 0) {
    pr_err("kernel-av: register_kprobe(setup_new_exec) failed: %d\n", ret);
    goto err_kp_path_rename;
  }

  kp_inode_unlink.pre_handler = handler_pre_inode_unlink;
  ret = register_kprobe(&kp_inode_unlink);
  if (ret < 0)
    pr_warn("kernel-av: register_kprobe(security_inode_unlink) failed: %d - "
            "self-delete detection unavailable\n",
            ret);
  else
    kp_inode_unlink_on = true;

  kp_inode_rename.pre_handler = handler_pre_inode_rename;
  ret = register_kprobe(&kp_inode_rename);
  if (ret < 0)
    pr_warn("kernel-av: register_kprobe(security_inode_rename) failed: %d - "
            "rename-over-own-binary detection unavailable\n",
            ret);
  else
    kp_inode_rename_on = true;

  pr_info("kernel-av: loaded, %zu signature(s) active\n", av_sigtable_count());
  return 0;

err_kp_path_rename:
  unregister_kprobe(&kp_path_rename);
err_kp_path_rmdir:
  unregister_kprobe(&kp_path_rmdir);
err_kp_path_unlink:
  unregister_kprobe(&kp_path_unlink);
err_kp_openat2:
  unregister_kprobe(&kp_openat2);
err_kp_openat:
  unregister_kprobe(&kp_openat);
err_kp_bprm_check:
  unregister_kprobe(&kp_bprm_check);
err_netlink:
  av_netlink_exit();
err_wq:
  destroy_workqueue(av_wq);
err_behavior:
  av_behavior_exit();
err_daemon_policy_proc:
  remove_proc_entry("kernel_av_daemon_policy", NULL);
err_proc:
  av_sigtable_proc_exit();
err_sigtable:
  av_sigtable_exit();
err_crypto:
  /* Funnels every av_init() failure path after av_crypto_init()
   * succeeded, so one call here covers them all. */
  av_crypto_exit();
  return ret;
}

static void __exit av_exit(void) {
  if (kp_inode_rename_on)
    unregister_kprobe(&kp_inode_rename);
  if (kp_inode_unlink_on)
    unregister_kprobe(&kp_inode_unlink);
  unregister_kprobe(&kp_bprm_committing);
  unregister_kprobe(&kp_path_rename);
  unregister_kprobe(&kp_path_rmdir);
  unregister_kprobe(&kp_path_unlink);
  unregister_kprobe(&kp_openat2);
  unregister_kprobe(&kp_openat);
  unregister_kprobe(&kp_bprm_check);
  /* destroy_workqueue() flushes all pending work first, so no work
   * item can run against unloaded module .text after this returns. */
  destroy_workqueue(av_wq);
  av_netlink_exit();
  av_behavior_exit();
  remove_proc_entry("kernel_av_daemon_policy", NULL);
  av_sigtable_proc_exit();
  av_sigtable_exit();
  av_crypto_exit();
  pr_info("kernel-av: unloaded\n");
}

module_init(av_init);
module_exit(av_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Keane");
MODULE_DESCRIPTION("Signature-based execve detection with runtime-managed "
                   "signature DB and behavioral heuristics");
MODULE_VERSION("1.0.0");
