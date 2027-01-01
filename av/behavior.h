/*
 * behavior.h - v0.8.0: behavioral heuristics.
 *
 * Four signals. Three are decided on a workqueue, never in the atomic
 * kprobe path (see main.c's architecture note, the same lesson from
 * v0.1.0 applied again); the self-delete match (3) is the exception,
 * decided in the kprobe by a lock-free dentry comparison, with only its
 * report deferred:
 *   1. Rapid write-intent file opens in a short window (ransomware-like:
 *      touching many files fast)
 *   2. Write-intent opens or deletions targeting sensitive paths
 *      (/etc/passwd, /etc/shadow, ~/.ssh, /boot)
 *   3. A process deleting the very executable it was started from
 *      (self-deleting binary - dropper/backdoor behavior)
 *   4. Rapid extension-append renames in a short window (ransomware's
 *      actual encryption-pass signature: document.docx ->
 *      document.docx.crypt), plus renames touching a sensitive path
 *      on either end - see av_behavior_check_rename() below
 *
 * Per-PROCESS state is split across two locking domains:
 *   - the behavior hashtable (write-open counters, rename windows, ...)
 *     is protected by one mutex and is only touched from workqueue
 *     (sleepable) context. Unlike sigtable.c, which is read/written
 *     from arbitrary process contexts, nothing atomic reaches it: the
 *     kprobe handlers in main.c copy a path string and schedule work.
 *   - the exec identity table (self-delete detection, the
 *     av_behavior_exec_ident_*() calls below) has its own raw spinlock
 *     for writers and RCU for readers, because its stage, commit and
 *     match operations run directly in kprobe (atomic) context. Only
 *     av_behavior_report_self_delete() is sleepable.
 *
 * IMPORTANT: every `pid_t pid` below is a tgid (thread-group/process
 * ID, i.e. what `ps` calls PID), NOT the individual calling thread's
 * id. main.c captures it via task_tgid_nr(current), not current->pid.
 * Keying by the per-thread id would let a multi-threaded process
 * evade the rapid-write-open heuristic by spreading writes across
 * threads, each with its own independent counter - this was fixed
 * after review; keep new call sites consistent with tgid.
 *
 * v1.0.0-cont: trusted-process exemption for the rapid-write heuristic
 * specifically (signature/YARA/fuzzy checks still fully apply to
 * trusted processes - this ONLY exempts the write-count heuristic).
 * Added after this exact heuristic produced FOUR separate real false
 * positives against browsers (systemd cgroup writes, browser cache
 * repeat-writes, browser cache/journal churn, per-origin storage
 * metadata files) - each fix so far excluded a specific PATH PATTERN,
 * and each fix was followed by a new pattern the previous one didn't
 * cover. Path-pattern exclusion is whack-a-mole against an application
 * that will keep inventing new file-naming conventions; exempting the
 * PROCESS (by binary hash, not path - path is spoofable, hash isn't)
 * is the standard real-world EDR answer to "this legitimate app is
 * just inherently write-heavy in ways no path pattern fully captures".
 * See av_behavior_trust_add() below and docs on WHY this doesn't
 * weaken detection against actually-unknown processes: it only ever
 * suppresses the volume-based signal for binaries whose IDENTITY
 * (exact SHA-256) has been explicitly vouched for - malware can't
 * "become trusted" by mimicking a path or file name.
 */

#ifndef AV_BEHAVIOR_H
#define AV_BEHAVIOR_H

#include <linux/types.h>
#include <linux/pid.h>

struct dentry;
struct file;

int av_behavior_init(void);
void av_behavior_exit(void);

/* Called after a process's execve has been checked clean (signature +
 * YARA/daemon), so later unlink checks can tell if it's deleting its
 * own binary, and so the rapid-write heuristic can tell if this
 * process's binary is on the trusted list. `pid` is the tgid - see
 * the note above. `sha256_hex` is the already-computed digest from
 * hash_file_multi() in main.c - reused, not recomputed. `start_time`
 * is the exec'ing task's `task_struct->start_time`, captured by the
 * caller while running in that task's own context - see the
 * pid-reuse-vs-re-exec note on this function's definition for why
 * it's needed.
 *
 * `path` is the executed file's d_path(), kept only for the
 * self-delete log line; `dentry` is that file's dentry, a cookie (never
 * dereferenced) that av_behavior_report_self_delete() uses to tell
 * whether `path` names the file a match was made on. */
void av_behavior_record_exec(pid_t pid, const char *path,
                              const struct dentry *dentry,
                              const char *sha256_hex, u64 start_time);

/* Called from the openat work handler. If the open is write-intent
 * (flags indicate O_WRONLY/O_RDWR/O_CREAT/O_TRUNC) this updates the
 * sliding-window counter and checks the sensitive-path list, killing
 * target_pid and logging if either heuristic trips - UNLESS this
 * process's binary hash is on the trusted list, in which case the
 * rapid-write counter is skipped entirely (the sensitive-path check
 * still applies regardless of trust). Safe to call for every openat
 * regardless of flags - it's a no-op for read-only opens. `pid` is
 * the tgid - see the note above. */
void av_behavior_check_openat(pid_t pid, const char *path, int flags,
                               struct pid *target_pid);

/* Called from the unlink/rmdir path-hook work handler. Kills target_pid if
 * `path` (the absolute path of the entry the kernel resolved) is on the
 * sensitive-path list, or only logs it, depending on enum av_path_class
 * below. Trust status does NOT exempt this check. The self-delete
 * heuristic is not here: it is decided on the resolved dentry, see
 * av_behavior_exec_ident_match(). */
void av_behavior_check_unlink(const char *path, struct pid *target_pid);

/* Self-delete detection on exec identity (see the comment above
 * struct av_exec_ident in behavior.c). The first three run in kprobe
 * (atomic) context and act on `current`'s thread group.
 *
 * av_behavior_exec_ident_stage(): from the exec hook probe
 * (bprm_execve() or security_bprm_check()), first binfmt level only -
 * remembers `file` as the exec in flight.
 * av_behavior_exec_ident_commit(): from setup_new_exec(), past exec's
 * point of no return -
 * makes the staged file the one the process is running.
 * av_behavior_exec_ident_match(): from security_inode_unlink() /
 * security_inode_rename() - true when `dentry` (positive) is the
 * directory entry the running image was exec'd from.
 *
 * av_behavior_report_self_delete(): sleepable, from the work item a
 * match queues. Logs and kills target_pid (subject to the protected
 * list, as every behavioral kill). `path` is a writable buffer of
 * `path_len` bytes holding a fallback rendering of the name; it is
 * replaced by the exec-time d_path() when that was recorded for
 * `cookie`. `overwrite` selects the rename-over-own-binary reason. */
void av_behavior_exec_ident_stage(const struct file *file);
void av_behavior_exec_ident_commit(void);
bool av_behavior_exec_ident_match(const struct dentry *dentry);
void av_behavior_report_self_delete(pid_t pid, const struct dentry *cookie,
                                    char *path, size_t path_len,
                                    bool overwrite, struct pid *target_pid);

/* Called from the rename path-hook work handler. Flags a
 * burst of "extension-append" renames (oldpath's basename with a
 * non-empty ".something" suffix tacked on - e.g. document.docx ->
 * document.docx.crypt) within a short window against DISTINCT source
 * files: the observable shape of ransomware's encryption pass,
 * regardless of which specific extension a given family happens to
 * use, rather than a brittle hardcoded extension blocklist. Also
 * flags a rename involving a sensitive path on either end. Same
 * trust exemption as av_behavior_check_openat: trust skips the
 * volume-based signal only, never the sensitive-path check. `pid` is
 * the tgid - see the note above.
 * `old_outside`/`new_outside` are the same names as seen from outside the
 * caller's chroot(), or NULL; they are used for the sensitive-path check
 * only. */
void av_behavior_check_rename(pid_t pid, const char *oldpath,
                              const char *newpath, const char *old_outside,
                              const char *new_outside, struct pid *target_pid);

/* Trusted-binary-hash management, mirroring sigtable.c's pattern.
 * Returns 0 on success, negative errno on failure (-EINVAL for a
 * malformed hex string, -ENOMEM on allocation failure). */
int av_behavior_trust_add(const char *sha256_hex, const char *name);
int av_behavior_trust_del(const char *sha256_hex);

/* Creates/removes /proc/kernel_av_trusted for runtime management
 * (add/del/list), same usage pattern as sigtable.c's
 * /proc/kernel_av_signatures. Call after av_behavior_init() / before
 * av_behavior_exit(). */
int av_behavior_trust_proc_init(void);
void av_behavior_trust_proc_exit(void);

/* Protected-path allow-list: an operator-managed set of exact absolute
 * exe paths that av_kill() (main.c) and kill_with_reason() (this file)
 * refuse to SIGKILL regardless of what triggered detection - logged
 * as suppressed, same shape as the unconditional PID-1 guard, which
 * stays in place independent of this list's contents. This exists
 * because a loadable module has no portable way to know which
 * binaries are "critical" on a given distro (systemd's own path,
 * sshd, etc. all vary) - see behavior.c's own comment on this. Exact
 * path match, not prefix: protecting one binary should not silently
 * protect everything under its directory. Returns 0 on success,
 * negative errno on failure (-EINVAL for a non-absolute or oversized
 * path, -ENOMEM on allocation failure, -ENOENT from _del if no such
 * entry exists). */
int av_behavior_protect_add(const char *path);
int av_behavior_protect_del(const char *path);

/* Creates/removes /proc/kernel_av_protected for runtime management
 * (add/del/list), same usage pattern as the trust list above. Call
 * after av_behavior_init() / before av_behavior_exit(). */
int av_behavior_protect_proc_init(void);
void av_behavior_protect_proc_exit(void);

/* Sensitive-path list: the set of paths that
 * av_behavior_check_openat()/_unlink()/_rename() flag as a strongest-
 * single-event signal. Unlike the volume-based heuristics this list is
 * NOT exempted for trusted processes - a match here always fires. A
 * match either kills or, for paths package updates and image builders
 * routinely touch, is only logged (action=log). If a path matches
 * several entries, a kill wins. Four kinds:
 *   - AV_SENSITIVE_KIND_SUBSTRING: matches anywhere in the path,
 *     bounded by a '/' or end-of-string on the right (see
 *     path_has_bounded_substring() in behavior.c). Right for anchored
 *     needles like "/.ssh/" whose false-positive risk on a naive
 *     strstr() is negligible. Kills.
 *   - AV_SENSITIVE_KIND_PREFIX: strict left-anchored prefix match at
 *     the start of the path. Right for short, common needles like
 *     "/etc/sudoers.d/" whose bare substring would fire on any path
 *     containing a directory literally named the same. Kills.
 *   - AV_SENSITIVE_KIND_FILE: a file or directory at a fixed place, like
 *     "/etc/passwd". Kills there; the same name under another directory
 *     (/tmp/build/etc/passwd) is only logged, unless the path could not
 *     be resolved, as it may then be the real one. Matches whole path
 *     components, so "/etc/passwd.bak" is neither. Must not end in '/'.
 *   - AV_SENSITIVE_KIND_LOG_PREFIX: matches like _PREFIX, only logs.
 *
 * `path` is an absolute path (must start with '/'), size-capped at
 * PATH_MAX-1 like the protected list. Returns 0 on success, -EINVAL
 * for a malformed path or unknown kind, -ENOMEM on allocation failure,
 * -EEXIST from _add on a duplicate, -ENOENT from _del if no such entry
 * exists. Same duplicate/lookup semantics as
 * av_behavior_protect_add()/_del() above. */
#define AV_SENSITIVE_KIND_SUBSTRING  0
#define AV_SENSITIVE_KIND_PREFIX     1
#define AV_SENSITIVE_KIND_FILE       2
#define AV_SENSITIVE_KIND_LOG_PREFIX 3

/* What a write, delete or rename on a path leads to. Ordered: of several
 * matches, or the two paths of a rename, the higher value decides. */
enum av_path_class {
  AV_PATH_NORMAL = 0,
  AV_PATH_LOG,  /* logged with action=log, the process goes on */
  AV_PATH_KILL, /* logged and the process is killed */
};

/* What removing `path` leads to, as av_behavior_check_unlink() decides it:
 * paths on a pseudo-filesystem are always AV_PATH_NORMAL. Safe in atomic
 * context. */
enum av_path_class av_behavior_removal_class(const char *path);
/* True if `path` matches an entry that kills wherever a filesystem is mounted,
 * i.e. an AV_SENSITIVE_KIND_SUBSTRING one. For a path that starts at the root
 * of some filesystem: "/etc/passwd" may be /mnt/image/etc/passwd there, so the
 * other kinds say nothing about it. Safe in atomic context. */
bool av_behavior_unrooted_is_flagged(const char *path);

int av_behavior_sensitive_add(const char *path, int kind);
int av_behavior_sensitive_del(const char *path);

/* Creates/removes /proc/kernel_av_sensitive for runtime management
 * (add/del/list), same usage pattern as the trust and protected lists
 * above. The compile-time default list (see behavior.c's
 * sensitive_defaults[]) is seeded on init; operators can add or remove
 * entries at runtime without a rebuild. Call after av_behavior_init()
 * / before av_behavior_exit(). */
int av_behavior_sensitive_proc_init(void);
void av_behavior_sensitive_proc_exit(void);

/* Resolves target_pid's own exe path (task->mm->exe_file - what the
 * process actually IS, not any path string a caller happens to be
 * passing around for logging) and checks it against the protected
 * list above. Sleepable - callable only from process/workqueue
 * context, same as every other kill-path helper in this codebase.
 * `path_out` (optional, may be NULL) is filled with the resolved path
 * on a match, so callers can log which protected binary was matched.
 * Returns false (not protected) for a task with no mm (kernel thread,
 * already past exit_mm()) - same fail-open-on-inconclusive-info stance
 * as the rest of this codebase, not a security hole: such a task
 * cannot be "the" protected binary anyway.
 *
 * SCOPING NOTE, confirmed during testing: since this checks the
 * target's CURRENT exe_file, it only protects a process that has
 * actually BECOME the protected binary by the time av_kill()/
 * kill_with_reason() runs (async, on the workqueue - see the
 * kill-after-exec note on av_work_fn() in main.c). For av_kill()'s
 * exec-time signature path specifically, that means a still-in-flight
 * or failed execve() (e.g. a non-executable file, or a real race) is
 * not protected - the
 * calling process's exe_file is still whatever it was BEFORE the
 * attempted exec, not the (never-completed) target. This is the
 * intended, correct behavior for the actual use case (don't kill a
 * currently-running critical service on a false positive - by the
 * time this check runs, a successfully-exec'd protected binary's
 * exe_file already correctly reflects it) rather than a gap: a
 * process that never became the flagged binary was never really "the"
 * protected binary to begin with. */
bool av_behavior_target_is_protected(struct pid *target_pid, char *path_out,
                                     size_t path_out_len);

#endif /* AV_BEHAVIOR_H */
