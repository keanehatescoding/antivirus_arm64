/*
 * behavior.c - v0.8.0: behavioral heuristics implementation.
 * See behavior.h for the design summary.
 *
 * v0.8.1: per-PID entries in behavior_table were never reclaimed on
 * process exit - fine for a demo session, a real leak on long uptime
 * (every process that ever did a write-intent open or an execve leaves
 * a permanent kzalloc'd entry). Fixed with a periodic GC sweep
 * (behavior_gc_fn) rather than hooking process exit directly: our key
 * is a tgid, and correctly detecting "the whole process is gone" from
 * an exit hook means reasoning about thread-group-leader-vs-last-
 * thread teardown timing, which is exactly the kind of version-
 * fragile kernel API area main.c's openat/write() comment already
 * avoids elsewhere. A sweep that checks liveness via
 * pid_task(find_vpid(pid), PIDTYPE_TGID) gets the same end state
 * (stale entries eventually reclaimed) without that fragility, and
 * reuses the same delayed_work idiom as everything else here.
 *
 * Later fix: the rapid-write/rename counters were a FIXED (discrete)
 * window despite being called "sliding" in comments/docs - the
 * counter reset to 0/1 whenever more than WINDOW_MS had elapsed since
 * the window started, with no memory of activity in the PREVIOUS
 * window. A process could write up to THRESHOLD files, pause just
 * past the window boundary, and repeat indefinitely without ever
 * tripping either heuristic, regardless of total volume over time -
 * documented as evasion finding #4 in docs/evasion-findings.md.
 * sliding_window_note() (below) replaces the reset-on-boundary logic
 * with a real trailing window: each ring slot now carries its own
 * jiffies timestamp, and the count checked against each threshold is
 * "how many distinct entries fall within the last WINDOW_MS as of
 * right now", continuously, not "how many since the window last
 * reset". There is no longer a boundary to pace around.
 */

#include <linux/capability.h>
#include <linux/ctype.h>
#include <linux/dcache.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/hashtable.h>
#include <linux/jiffies.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/pid.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/stringhash.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <linux/workqueue.h>

#include "av_log.h"
#include "behavior.h"

#define BEHAVIOR_BITS 10          /* 1024 buckets */
/* Hard cap on live behavior_table entries. Each entry is a
 * kzalloc(sizeof(struct av_behavior_entry)) slab (~5-8KB, dominated by
 * the PATH_MAX exec_path buffer) reachable by any unprivileged process
 * that can execve() - see get_or_create_entry() below. Without a cap,
 * `while true; do /bin/true; done` from any local shell allocates
 * unreclaimable kernel memory as fast as GC_INTERVAL_MS lets exited
 * entries fall behind. 8192 entries is ~48MB worst case, comfortably
 * above any realistic concurrent-process count while still bounding
 * the DoS. */
#define MAX_BEHAVIOR_ENTRIES 8192
#define WRITE_OPEN_WINDOW_MS_DEFAULT 2000
#define WRITE_OPEN_WINDOW_MS_MIN 100
#define WRITE_OPEN_WINDOW_MS_MAX 60000
/* Trailing-window size for the rapid-write heuristic - a load-time
 * module param (issue #14) so operators can tune it without
 * rebuilding; validated in av_behavior_init(). */
static int write_open_window_ms = WRITE_OPEN_WINDOW_MS_DEFAULT;
module_param(write_open_window_ms, int, 0444);
MODULE_PARM_DESC(write_open_window_ms,
                 "rapid-write heuristic trailing window in ms (default 2000, within [100, 60000], otherwise reset to the default at load)");
#define WRITE_OPEN_THRESHOLD_DEFAULT                                             \
  50 /* DISTINCT write-intent opens within                                     \
      * the window that trip the "rapid                                        \
      * modification" heuristic - tunable,                                     \
      * not derived from any real                                              \
      * ransomware sample; raised from an                                      \
      * initial 20 after real VM testing                                       \
      * showed systemd's routine cgroup                                        \
      * writes tripping it well within                                         \
      * normal boot activity - see README                                      \
      * for the incident writeup.                                              \
      *                                                                        \
      * Same load-time-tunable contract as                                      \
      * write_open_window_ms above (issue #14).                                 \
      * Capped at MAX_TRACKED_PATHS: the                                       \
      * per-process dedup ring below holds                                      \
      * that many entries, so a higher                                          \
      * threshold could never trip - raising                                    \
      * past it needs a rebuild with a                                          \
      * larger ring, not just a new                                             \
      * param value. */
#define WRITE_OPEN_THRESHOLD_MIN 1
#define WRITE_OPEN_THRESHOLD_MAX MAX_TRACKED_PATHS
static int write_open_threshold = WRITE_OPEN_THRESHOLD_DEFAULT;
module_param(write_open_threshold, int, 0444);
MODULE_PARM_DESC(write_open_threshold,
                 "distinct write-intent opens within the window that trip the rapid-modification heuristic (default 50, within [1, MAX_TRACKED_PATHS (50)], otherwise reset to the default at load)");
#define MAX_TRACKED_PATHS 50
/* Sized to exactly cover the
 * threshold: a real mass-distinct-
 * file writer will trip `rapid`
 * from the dedup set alone by the
 * time it's full, so there's no
 * window where the ring buffer
 * overflowing could hide a genuine
 * positive. See the note on
 * recent_path_hashes below for why
 * distinct-path counting exists at
 * all. */

#define GC_INTERVAL_MS                                                         \
  30000 /* how often to sweep behavior_table for                               \
         * entries whose process has since exited.                             \
         * Tunable - not latency-sensitive (this                               \
         * is purely memory reclamation, not a                                 \
         * detection path), and sweep cost is                                  \
         * O(number of tracked processes), which                               \
         * stays small in practice. 30s is a                                   \
         * starting point, not a tuned value. */

#define RENAME_WINDOW_MS_DEFAULT 2000
#define RENAME_WINDOW_MS_MIN 100
#define RENAME_WINDOW_MS_MAX 60000
/* Trailing-window size for the rapid-rename heuristic - same
 * load-time-tunable contract as write_open_window_ms above
 * (issue #14). */
static int rename_window_ms = RENAME_WINDOW_MS_DEFAULT;
module_param(rename_window_ms, int, 0444);
MODULE_PARM_DESC(rename_window_ms,
                 "rapid-rename heuristic trailing window in ms (default 2000, within [100, 60000], otherwise reset to the default at load)");
#define RENAME_THRESHOLD_DEFAULT                                                 \
  20 /* DISTINCT extension-append renames                                      \
      * within the window before this trips -                                  \
      * tunable, not derived from a real                                       \
      * ransomware sample. Deliberately LOWER                                  \
      * than the write-open default (50): this                                 \
      * only counts renames matching the                                       \
      * specific extension-append SHAPE (see                                   \
      * is_extension_append_rename() below),                                   \
      * not "any rename" the way the write                                     \
      * counter counts "any write-intent                                       \
      * open" - that's already a much rarer,                                   \
      * more specific signal, so it can trip                                   \
      * sooner without the same false-positive                                 \
      * exposure.                                                              \
      *                                                                        \
      * Same load-time-tunable contract and                                     \
      * ring-capacity cap as write_open_threshold                               \
      * above (issue #14): capped at                                            \
      * MAX_TRACKED_RENAMES, raising past it                                    \
      * needs a rebuild with a larger ring. */
#define RENAME_THRESHOLD_MIN 1
#define RENAME_THRESHOLD_MAX MAX_TRACKED_RENAMES
static int rename_threshold = RENAME_THRESHOLD_DEFAULT;
module_param(rename_threshold, int, 0444);
MODULE_PARM_DESC(rename_threshold,
                 "distinct extension-append renames within the window that trip the rapid-rename heuristic (default 20, within [1, MAX_TRACKED_RENAMES (20)], otherwise reset to the default at load)");
#define MAX_TRACKED_RENAMES 20
/* Same sizing rationale as
 * MAX_TRACKED_PATHS above - sized
 * to exactly cover the threshold. */

/* Paths under these prefixes are excluded from BOTH the rapid-write
 * counter and the sensitive-path check entirely - not just given a
 * pass on one heuristic. These are pseudo-filesystems (sysfs, procfs)
 * and device nodes, not user data: systemd alone writes to dozens of
 * cgroup control files under /sys/fs/cgroup/ as completely routine
 * service management, and terminal I/O under /dev/tty* triggered a
 * false positive in real testing. Ransomware-style "rapid file
 * modification" is meaningful for user data (documents, /home,
 * mounted volumes) - it is not meaningful for kernel control-plane
 * interfaces, and treating them the same caused this heuristic to
 * try to kill PID 1 during ordinary system operation. */
static const char *const excluded_path_prefixes[] = {
    "/sys/",
    "/proc/",
    "/dev/",
};
#define NUM_EXCLUDED_PREFIXES ARRAY_SIZE(excluded_path_prefixes)

/* Substring match (not prefix - these can appear anywhere in a path,
 * e.g. /home/keane/.cache/zen/...) for directories whose whole PURPOSE
 * is disposable, regenerable data - real ransomware has essentially no
 * reason to target application cache, whereas the rapid-write heuristic
 * can't tell that apart from bulk-encrypting user documents. Added
 * after real testing: Zen browser's cache2 entries under ~/.cache/zen/
 * tripped this heuristic (pid 1921) even after the earlier distinct-
 * path-dedup fix, since the dedup fix only stops COUNTING REPEATS of
 * the same file - it does nothing when 50+ genuinely distinct cache
 * files get touched in one window, which is normal browser behavior. */
static const char *const excluded_path_cache_substrings[] = {
    "/.cache/",
};
#define NUM_EXCLUDED_CACHE_SUBSTRINGS ARRAY_SIZE(excluded_path_cache_substrings)

/* Suffix match for SQLite's own transient implementation files.
 * -journal and -wal files are created and deleted by SQLite as part of
 * ordinary transaction commits - not user content, and their churn
 * rate scales with how many SQLite databases an application has open,
 * not with anything resembling malicious intent. Added after real
 * testing: Zen/Firefox-style browsers keep many small SQLite databases
 * (permissions, bounce-tracking-protection, places, etc.) and normal
 * startup/browsing activity legitimately touches 50+ distinct -journal
 * paths within a couple of seconds. -shm (SQLite's shared-memory index
 * file) is the same family and included for the same reason. */
static const char *const excluded_path_suffixes[] = {
    "-journal",
    "-wal",
    "-shm",
};
#define NUM_EXCLUDED_SUFFIXES ARRAY_SIZE(excluded_path_suffixes)

/* Pseudo-filesystem/device paths (see excluded_path_prefixes above) are
 * exempt from EVERY behavior check, sensitive-path included - /sys, /proc,
 * and /dev aren't user data and were never meant to be reachable via the
 * sensitive-path list either. */
static bool path_is_pseudo_fs(const char *path) {
  size_t i;

  for (i = 0; i < NUM_EXCLUDED_PREFIXES; i++) {
    size_t len = strlen(excluded_path_prefixes[i]);

    if (!strncmp(path, excluded_path_prefixes[i], len))
      return true;
  }

  return false;
}

/* Cache/journal/wal/shm paths (see excluded_path_cache_substrings and
 * excluded_path_suffixes above) are noise ONLY for the volume-based
 * rapid-write/rapid-rename counters - they must NOT exempt a path from
 * classify_path(). A path like ~/.cache/staged is trivially attacker-
 * controlled; folding this into the same check that also skips the
 * sensitive-path test let a rename such as
 * `mv ~/.cache/staged ~/.ssh/authorized_keys` bypass detection entirely
 * via the old-path cache match. Callers must run classify_path()
 * unconditionally and use this function only to gate the rapid-write
 * heuristics. */
static bool path_is_rapid_write_noise(const char *path) {
  size_t i;
  size_t path_len = strlen(path);

  for (i = 0; i < NUM_EXCLUDED_CACHE_SUBSTRINGS; i++) {
    if (strstr(path, excluded_path_cache_substrings[i]))
      return true;
  }

  for (i = 0; i < NUM_EXCLUDED_SUFFIXES; i++) {
    size_t suffix_len = strlen(excluded_path_suffixes[i]);

    if (path_len >= suffix_len &&
        !strcmp(path + path_len - suffix_len, excluded_path_suffixes[i]))
      return true;
  }

  return false;
}

/* The sensitive-path list itself used to be a pair of compile-time
 * arrays (sensitive_path_substrings[] / sensitive_path_prefixes[])
 * defined right here. Issue #62 flipped it over to a runtime-tunable
 * hashtable-backed set (av_sensitive_entry) with a /proc/kernel_av_
 * sensitive control entry, same shape as kernel_av_protected. The
 * seed defaults + the substring-vs-prefix distinction are preserved
 * (see sensitive_defaults[] and AV_SENSITIVE_KIND_* below, roughly
 * 200 lines further down); operator additions/removals at runtime
 * don't need a rebuild anymore. The substring/prefix helpers and
 * classify_path() itself now walk the dynamic table instead of
 * these arrays - both are down with the rest of the sensitive-list
 * machinery. */

struct av_behavior_entry {
  struct hlist_node node;
  pid_t pid; /* tgid (process ID), not a thread id - see behavior.h */
  char exec_path[PATH_MAX]; /* recorded at execve time, empty if unknown */
  /* The executed file's dentry when exec_path was recorded. Only a
   * cookie, compared and never dereferenced: it tells
   * av_behavior_report_self_delete() whether exec_path still describes
   * the file a self-delete match was made on, or belongs to some other
   * exec (a later one, or the record has not landed yet). */
  const struct dentry *exec_dentry;

  /* Dedup ring buffer for the rapid-write-open heuristic - counts
   * DISTINCT paths written in a TRUE trailing window (see
   * sliding_window_note() below), not raw open() calls and not a
   * fixed/discrete window that resets on an interval boundary (the
   * v0.8.x behavior - see evasion finding #4 in
   * docs/evasion-findings.md: pacing bursts just under the threshold,
   * one per fixed window, evaded it indefinitely, since the window
   * had no memory of the PREVIOUS window's activity). Without the
   * dedup half of this, a process rewriting a handful of its own
   * files repeatedly (browser IndexedDB/storage metadata, sqlite WAL
   * files, log rotation) trips the same counter as one touching 50
   * separate user documents - a real false positive seen in testing
   * (Firefox/Zen's storage engine rewriting its own ".metadata-v2"
   * file). Real mass-encryption ransomware still trips this because
   * it touches many DISTINCT files within any trailing window; an app
   * hammering its own small file set no longer does. Hashes only (not
   * full paths) to keep this cheap and fixed-size - a 32-bit hash
   * collision could theoretically under-count two different paths as
   * one, which only makes the heuristic slightly less sensitive,
   * never more trigger-happy. recent_path_jiffies is co-indexed with
   * recent_path_hashes (same slot = same event), NOT necessarily in
   * oldest-to-newest order once the ring has wrapped - sliding_window_
   * note() does a full scan every time rather than assuming order,
   * since MAX_TRACKED_PATHS (50) is small enough that this costs
   * nothing meaningful. */
  u32 recent_path_hashes[MAX_TRACKED_PATHS];
  unsigned long recent_path_jiffies[MAX_TRACKED_PATHS];
  unsigned int recent_path_next; /* ring buffer write cursor */
  unsigned int
      recent_path_filled; /* valid entries, caps at MAX_TRACKED_PATHS */

  /* Same true-sliding-window dedup-ring-buffer idea as
   * recent_path_hashes above, but for the rename heuristic: counts
   * DISTINCT source files renamed with an extension-append shape
   * within a trailing window, keyed on the OLD path (the file's
   * identity before the rename, mirroring "distinct paths written"
   * for the write-open counter). See av_behavior_check_rename() and
   * is_extension_append_rename(). */
  u32 recent_rename_hashes[MAX_TRACKED_RENAMES];
  unsigned long recent_rename_jiffies[MAX_TRACKED_RENAMES];
  unsigned int recent_rename_next;
  unsigned int recent_rename_filled;

  bool trusted; /* set at record_exec time if this binary's SHA-256
                 * is on the trust list - exempts the rapid-write
                 * counter specifically, see behavior.h */

  u64 start_time; /* task_struct->start_time of the task that last
                   * recorded an exec into this entry - set at fork
                   * and unchanged across that same task's own later
                   * execve() calls, so comparing it against the
                   * current exec's start_time lets
                   * av_behavior_record_exec() tell a genuine pid
                   * reuse (different task, different start_time)
                   * apart from the same still-running process
                   * exec'ing again. See that function for why this
                   * matters. */

  unsigned long last_touched; /* jiffies at the most recent
                               * get_or_create_entry() lookup (hit or
                               * miss) for this pid - see that
                               * function's LRU-eviction comment for
                               * why this exists. */
};

/* Shared true-sliding-window dedup check for both the write-open and
 * rename counters (same pattern, different ring buffers - see the
 * struct comment above for why a fixed/discrete window doesn't hold
 * up against paced bursts). `hashes`/`jiffies_arr` are co-indexed ring
 * buffers of capacity `cap`; `*filled` is how many of their first
 * `cap` slots hold valid entries (not necessarily oldest-to-newest
 * once the ring has wrapped) and `*next` is the write cursor.
 *
 * Scans every currently-valid slot, counting how many fall within the
 * trailing `window_ms` (jiffies_to_msecs(now - timestamp) <=
 * window_ms - entries older than that have "aged out" of the window
 * without needing to be physically removed; they simply stop counting
 * until the ring cursor eventually overwrites them) and whether `hash`
 * is already among them. If `hash` is already present within the
 * window, this is a repeat of something already counted - return 0
 * (nothing new to add) without touching the ring. Otherwise records
 * `hash` at the ring cursor (evicting whatever was there, which by
 * construction can only still be within-window in the exact edge case
 * where the returned count below already exceeds any real-world
 * threshold - see the call sites) and returns the number of distinct
 * entries within the window INCLUDING this new one, for the caller to
 * compare against its own threshold. */
static unsigned int sliding_window_note(u32 hash, unsigned long now,
                                        unsigned int window_ms, u32 *hashes,
                                        unsigned long *jiffies_arr,
                                        unsigned int cap, unsigned int *next,
                                        unsigned int *filled) {
  unsigned int in_window = 0;
  unsigned int i;
  bool seen = false;

  for (i = 0; i < *filled; i++) {
    if (jiffies_to_msecs(now - jiffies_arr[i]) <= window_ms) {
      in_window++;
      if (hashes[i] == hash)
        seen = true;
    }
  }

  if (seen)
    return 0;

  hashes[*next] = hash;
  jiffies_arr[*next] = now;
  *next = (*next + 1) % cap;
  if (*filled < cap)
    (*filled)++;

  return in_window + 1;
}

static DEFINE_HASHTABLE(behavior_table, BEHAVIOR_BITS);
static DEFINE_MUTEX(behavior_lock);
/* Live entry count, always read/written under behavior_lock - see
 * MAX_BEHAVIOR_ENTRIES and get_or_create_entry(). */
static unsigned int behavior_table_count;

static struct workqueue_struct *behavior_gc_wq;
static struct delayed_work behavior_gc_work;

/* ---- trusted-binary-hash table, mirroring sigtable.c's pattern ---- */

#define TRUST_BITS 8 /* 256 buckets - plenty for a trusted-app list */
#define SHA256_HEX_LEN 64
#define TRUST_NAME_LEN 64

struct av_trust_entry {
  struct hlist_node node;
  char sha256_hex[SHA256_HEX_LEN + 1];
  char name[TRUST_NAME_LEN];
};

static DEFINE_HASHTABLE(trust_table, TRUST_BITS);
static DEFINE_MUTEX(trust_lock);

static u32 hex_key(const char *hex) {
  return full_name_hash(NULL, hex, strlen(hex));
}

static bool hash_is_trusted(const char *sha256_hex, char *name_out,
                            size_t name_out_len) {
  /* e initialized to NULL only to satisfy static analyzers that
   * can't expand hash_for_each_possible() without full kernel
   * headers - see get_or_create_entry() above and av_sigtable_del()
   * in sigtable.c for the same workaround. */
  struct av_trust_entry *e = NULL;
  bool found = false;

  mutex_lock(&trust_lock);
  hash_for_each_possible(trust_table, e, node, hex_key(sha256_hex)) {
    if (!strncasecmp(e->sha256_hex, sha256_hex, SHA256_HEX_LEN)) {
      if (name_out)
        strscpy(name_out, e->name, name_out_len);
      found = true;
      break;
    }
  }
  mutex_unlock(&trust_lock);
  return found;
}
static void hex_tolower(char *hex) {
  for (; *hex; hex++)
    *hex = tolower(*hex);
}

int av_behavior_trust_add(const char *sha256_hex, const char *name) {
  /* Same NULL-initializer workaround as hash_is_trusted() above. */
  struct av_trust_entry *existing = NULL;
  struct av_trust_entry *e;
  char lower_hex[SHA256_HEX_LEN + 1];
  size_t i;

  if (strlen(sha256_hex) != SHA256_HEX_LEN)
    return -EINVAL;

  /* Length alone isn't enough: a non-hex 64-char string would be
   * canonicalized by hex_tolower() below and stored, but could never
   * match a real SHA-256 - same class #44/#54 closed for the
   * signature table (av_sigtable_add() validates [0-9a-f]+), mirrored
   * here for the trust table. */
  for (i = 0; i < SHA256_HEX_LEN; i++)
    if (!isxdigit(sha256_hex[i]))
      return -EINVAL;

  strscpy(lower_hex, sha256_hex, sizeof(lower_hex));
  hex_tolower(lower_hex); /* canonicalize before hashing - see hex_key() */

  e = kmalloc(sizeof(*e), GFP_KERNEL);
  if (!e)
    return -ENOMEM;

  strscpy(e->sha256_hex, lower_hex, sizeof(e->sha256_hex));
  strscpy(e->name, name, sizeof(e->name));

  mutex_lock(&trust_lock);
  /* Reject a duplicate instead of silently adding a second entry
   * alongside it - same reasoning as av_behavior_protect_add()'s
   * duplicate check above. Without this, av_behavior_trust_del()
   * would only ever remove ONE of the two entries, leaving the hash
   * still trusted after what looks like a successful `trust del`.
   * Checked under the same lock as the insert below - no separate
   * pre-check, so no TOCTOU window. */
  hash_for_each_possible(trust_table, existing, node, hex_key(lower_hex)) {
    if (!strncasecmp(existing->sha256_hex, lower_hex, SHA256_HEX_LEN)) {
      mutex_unlock(&trust_lock);
      kfree(e);
      return -EEXIST;
    }
  }
  hash_add(trust_table, &e->node, hex_key(lower_hex));
  mutex_unlock(&trust_lock);

  return 0;
}

int av_behavior_trust_del(const char *sha256_hex) {
  /* Same NULL-initializer workaround as hash_is_trusted() above. */
  struct av_trust_entry *e = NULL;
  struct hlist_node *tmp = NULL;
  int ret = -ENOENT;
  char lower_hex[SHA256_HEX_LEN + 1];

  if (strlen(sha256_hex) != SHA256_HEX_LEN)
    return -EINVAL;

  strscpy(lower_hex, sha256_hex, sizeof(lower_hex));
  hex_tolower(lower_hex);

  mutex_lock(&trust_lock);
  /* _safe iteration + no break: av_behavior_trust_add() now rejects
   * duplicates going forward, but any dupes already stored by an
   * older build should still all be cleared by a single del(). */
  hash_for_each_possible_safe(trust_table, e, tmp, node, hex_key(lower_hex)) {
    if (!strncasecmp(e->sha256_hex, lower_hex, SHA256_HEX_LEN)) {
      hash_del(&e->node);
      kfree(e);
      ret = 0;
    }
  }
  mutex_unlock(&trust_lock);
  return ret;
}

static int trust_proc_show(struct seq_file *m, void *v) {
  struct av_trust_entry *e;
  int bkt;

  mutex_lock(&trust_lock);
  hash_for_each(trust_table, bkt, e, node) {
    seq_printf(m, "%s %s\n", e->sha256_hex, e->name);
  }
  mutex_unlock(&trust_lock);
  return 0;
}

static int trust_proc_open(struct inode *inode, struct file *file) {
  return single_open(file, trust_proc_show, NULL);
}

/* ppos is only read here, but proc_write must match struct proc_ops's
 * fixed non-const loff_t * signature exactly - same class of false
 * positive as protected_proc_write()'s own identical suppression below. */
/* cppcheck-suppress constParameterCallback */
static ssize_t trust_proc_write(struct file *file, const char __user *ubuf, size_t count, loff_t *ppos) {
  char kbuf[192];
  char cmd[8], hex[SHA256_HEX_LEN + 1], name[TRUST_NAME_LEN];
  size_t len;
  int n;

  /* DAC mode (0600) alone only checks UID 0, not the capability that
   * UID actually holds - any root process, even one that dropped
   * CAP_SYS_ADMIN, could otherwise mutate the trust list. The
   * netlink channel gates the equivalent operation behind
   * GENL_ADMIN_PERM; this proc handler needs the same bar.
   *
   * Checked against the OPENER's credentials (file->f_cred, captured
   * at open), not the writer's current ones: an fd opened by an
   * unprivileged process must stay unusable for privileged writes even
   * if the writer has since gained privilege (e.g. an open fd
   * inherited across a setuid exec), where a write-time capable()
   * would wrongly pass. */
  if (!file_ns_capable(file, &init_user_ns, CAP_SYS_ADMIN))
    return -EPERM;

  /* Reject anything but the first write to a freshly-opened fd - same
   * contract as protected_proc_write() below and daemon_policy_proc_write()
   * in main.c (issue #57). A continuation chunk is never a complete,
   * standalone command on its own and must not be parsed as one. */
  if (*ppos != 0)
    return -EINVAL;

  /* Reject oversized writes instead of silently truncating them -
   * same fix, same reasoning as sig_proc_write() in sigtable.c: the
   * old min(count, sizeof(kbuf) - 1) truncated the copied prefix
   * but still reported `count` bytes written, so a >191-byte write
   * got silently mangled yet looked like a full success to the
   * caller. */
  if (count >= sizeof(kbuf))
    return -EINVAL;

  if (copy_from_user(kbuf, ubuf, count))
    return -EFAULT;
  kbuf[count] = '\0';

  /* Reject embedded NULs: copy_from_user() copies raw bytes, but
   * strlen()/sscanf() below stop at the first NUL. Without this,
   * "valid-cmd\n\0garbage" passes the trailing-newline check against
   * the truncated prefix while the actual write neither ends in
   * newline nor equals what was parsed. */
  if (memchr(kbuf, '\0', count) != NULL)
    return -EINVAL;

  /* Require (and then strip) a mandatory trailing terminator rather
   * than parsing whatever arrived as a complete command: a write that
   * got cut mid-content by chunked delivery ends mid-token, not on a
   * newline, so requiring one here is what actually rejects a
   * truncated fragment instead of silently accepting it as a complete
   * entry with a mangled name. Same contract as
   * protected_proc_write()/daemon_policy_proc_write() (issue #57);
   * avctl already appends the terminator uniformly via
   * write_command_to(), so callers need no change. An optional
   * preceding \r is stripped too, for a caller on the other side of a
   * CRLF-translating pipe. */
  len = strlen(kbuf);
  if (len == 0 || kbuf[len - 1] != '\n')
    return -EINVAL;
  kbuf[--len] = '\0';
  if (len > 0 && kbuf[len - 1] == '\r')
    kbuf[--len] = '\0';

  n = sscanf(kbuf, "%7s %64s %63[^\n]", cmd, hex, name);
  if (n < 2)
    return -EINVAL;

  if (!strcasecmp(cmd, "add")) {
    int ret;

    if (n < 3)
      return -EINVAL;
    /* Propagate the real error - specifically -EEXIST for a duplicate
     * add - rather than flattening every failure to -EINVAL, same
     * reasoning as sig_proc_write()'s identical fix in sigtable.c:
     * avctl's load path keys its "already present, skipping" branch on
     * -EEXIST, and genuine -ENOMEM should not look like malformed
     * input. */
    ret = av_behavior_trust_add(hex, name);
    if (ret)
      return ret;
  } else if (!strcasecmp(cmd, "del")) {
    /* cppcheck-suppress knownConditionTrueFalse
     * False positive: cppcheck can't expand hash_for_each_possible()
     * without full kernel headers, so its value-flow analysis
     * concludes av_behavior_trust_del() always returns -ENOENT.
     * At runtime the hashtable genuinely can contain a matching
     * entry - this is a real condition, not dead code. Same class
     * of false positive as av_sigtable_del() in sigtable.c;
     * version-dependent whether a NULL-initializer alone silences
     * it, hence the explicit suppression here instead. */
    if (av_behavior_trust_del(hex))
      return -ENOENT;
  } else {
    return -EINVAL;
  }

  return count;
}

static const struct proc_ops trust_proc_ops = {
    .proc_open = trust_proc_open,
    .proc_read = seq_read,
    .proc_write = trust_proc_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

static struct proc_dir_entry *trust_proc_entry;

int av_behavior_trust_proc_init(void) {
  trust_proc_entry =
      proc_create("kernel_av_trusted", 0600, NULL, &trust_proc_ops);
  if (!trust_proc_entry)
    return -ENOMEM;
  return 0;
}

void av_behavior_trust_proc_exit(void) { proc_remove(trust_proc_entry); }

static void trust_table_destroy(void) {
  struct av_trust_entry *e;
  struct hlist_node *tmp;
  int bkt;

  mutex_lock(&trust_lock);
  hash_for_each_safe(trust_table, bkt, tmp, e, node) {
    hash_del(&e->node);
    kfree(e);
  }
  mutex_unlock(&trust_lock);
}

/* ---- protected-path allow-list ----
 *
 * The only hard-coded kill guard anywhere in this module is "never
 * target PID 1" (see kill_with_reason() below and av_kill() in
 * main.c) - deliberately minimal, since a loadable module has no
 * portable, distro-independent way to know which OTHER binaries on a
 * given system are "critical" (systemd's own path varies by distro,
 * sshd might be OpenSSH or something else entirely, etc.). Baking in
 * a hardcoded binary-name list would be exactly the kind of fragile,
 * distro-specific guess this codebase avoids elsewhere.
 *
 * Instead: an operator-managed allow-list of exact absolute exe
 * paths, mirroring the trusted-hash-list pattern above almost
 * exactly. A match here suppresses the KILL action only (same
 * log-then-skip shape as the PID-1 guard) - detection itself, and the
 * log line explaining what would have happened, are unaffected.
 * Exact-path match rather than prefix: protecting "/usr/bin/ssh"
 * shouldn't silently also protect "/usr/bin/ssh-agent" or anything
 * else an operator didn't explicitly list. */

#define PROTECTED_PATH_LEN PATH_MAX

struct av_protected_entry {
  struct hlist_node node;
  char path[PROTECTED_PATH_LEN];
};

static DEFINE_HASHTABLE(protected_table, TRUST_BITS);
static DEFINE_MUTEX(protected_lock);

static u32 path_key(const char *path) {
  return full_name_hash(NULL, path, strlen(path));
}

static bool path_is_on_protected_list(const char *path) {
  /* Same NULL-initializer workaround as hash_is_trusted() above. */
  struct av_protected_entry *e = NULL;
  bool found = false;

  mutex_lock(&protected_lock);
  hash_for_each_possible(protected_table, e, node, path_key(path)) {
    if (!strcmp(e->path, path)) {
      found = true;
      break;
    }
  }
  mutex_unlock(&protected_lock);
  return found;
}

int av_behavior_protect_add(const char *path) {
  /* Same NULL-initializer workaround as hash_is_trusted() above. */
  struct av_protected_entry *existing = NULL;
  struct av_protected_entry *e;

  if (path[0] != '/' || strlen(path) >= PROTECTED_PATH_LEN)
    return -EINVAL;

  e = kmalloc(sizeof(*e), GFP_KERNEL);
  if (!e)
    return -ENOMEM;

  strscpy(e->path, path, sizeof(e->path));

  mutex_lock(&protected_lock);
  /* Reject a duplicate instead of silently adding a second entry
   * alongside it - same reasoning as av_sigtable_add()'s duplicate
   * check in sigtable.c. Without this, av_behavior_protect_del()
   * would only ever remove ONE of the two entries (it stops at the
   * first match), leaving the path still protected after what looks
   * like a successful `protect del`. Checked under the same lock as
   * the insert below - no separate pre-check, so no TOCTOU window. */
  hash_for_each_possible(protected_table, existing, node, path_key(e->path)) {
    if (!strcmp(existing->path, e->path)) {
      mutex_unlock(&protected_lock);
      kfree(e);
      return -EEXIST;
    }
  }
  hash_add(protected_table, &e->node, path_key(e->path));
  mutex_unlock(&protected_lock);

  return 0;
}

int av_behavior_protect_del(const char *path) {
  /* Same NULL-initializer workaround as hash_is_trusted() above. */
  struct av_protected_entry *e = NULL;
  int ret = -ENOENT;

  mutex_lock(&protected_lock);
  hash_for_each_possible(protected_table, e, node, path_key(path)) {
    if (!strcmp(e->path, path)) {
      hash_del(&e->node);
      kfree(e);
      ret = 0;
      break;
    }
  }
  mutex_unlock(&protected_lock);
  return ret;
}

/* Resolves target_pid's own exe path (task->mm->exe_file, i.e. what
 * ACTUALLY exec'd - not any path string a caller might be passing
 * around for logging) and checks it against the protected list.
 * get_task_mm() is the standard, safe kernel API for the mm; the exe
 * file itself is pulled via get_file_rcu(&mm->exe_file) rather than
 * the more convenient get_mm_exe_file() wrapper, which does exactly
 * the same rcu_read_lock()+get_file_rcu() internally but is NOT
 * EXPORT_SYMBOL'd - confirmed against this kernel's own Module.symvers
 * (absent entirely, unlike get_task_mm/mmput/fput/d_path, all
 * EXPORT_SYMBOL(_GPL)), so an out-of-tree module can't link against it
 * even though it's declared in the public mm.h header. Handle a task
 * with no mm (kernel thread, already past exit_mm() during exit) by
 * simply returning false, same fail-open-on-inconclusive-info stance
 * as the rest of this codebase. Sleepable (get_task_mm() itself does
 * not sleep, but this is only ever called from workqueue/process
 * context here, same as everything else that calls kill_with_reason()/
 * av_kill()). `path_out` (optional) is filled with the resolved path
 * on a match, for logging. */
bool av_behavior_target_is_protected(struct pid *target_pid, char *path_out,
                                     size_t path_out_len) {
  struct task_struct *task;
  struct mm_struct *mm = NULL;
  struct file *exe_file;
  char *buf;
  bool protected = false;

  /* Any thread will do, they share the mm - but not just target_pid's
   * own: a leader that has exited while other threads live on has none. */
  rcu_read_lock();
  task = pid_task(target_pid, PIDTYPE_PID);
  if (task) {
    struct task_struct *t;

    for_each_thread(task, t) {
      mm = get_task_mm(t);
      if (mm)
        break;
    }
  }
  rcu_read_unlock();

  if (!mm)
    return false;

  rcu_read_lock();
  exe_file = get_file_rcu(&mm->exe_file);
  rcu_read_unlock();
  mmput(mm);
  if (!exe_file)
    return false;

  buf = kmalloc(PATH_MAX, GFP_KERNEL);
  if (buf) {
    char *resolved = d_path(&exe_file->f_path, buf, PATH_MAX);

    /* cppcheck-suppress knownConditionTrueFalse
     * Same false positive as hash_is_trusted()'s call site above -
     * path_is_on_protected_list() genuinely returns true at runtime
     * for a path added via av_behavior_protect_add(); cppcheck just
     * cannot trace hash_for_each_possible() without full kernel
     * headers. */
    if (!IS_ERR(resolved) && path_is_on_protected_list(resolved)) {
      protected = true;
      if (path_out)
        strscpy(path_out, resolved, path_out_len);
    }
    kfree(buf);
  }
  fput(exe_file);

  return protected;
}

static int protected_proc_show(struct seq_file *m, void *v) {
  struct av_protected_entry *e;
  int bkt;

  mutex_lock(&protected_lock);
  hash_for_each(protected_table, bkt, e, node) {
    seq_printf(m, "%s\n", e->path);
  }
  mutex_unlock(&protected_lock);
  return 0;
}

static int protected_proc_open(struct inode *inode, struct file *file) {
  return single_open(file, protected_proc_show, NULL);
}

/* Content this write handler will accept in a single call: the "add "/
 * "del " prefix, a full PATH_MAX-1 path, a mandatory trailing
 * terminator (see the *ppos/terminator comments below), and slack for
 * the NUL. Sized to the full path range avctl itself already accepts
 * (userspace/avctl/avctl.c rejects a path at or above PATH_MAX before
 * ever sending it) - a shorter cap here would silently reject
 * otherwise-valid CLI input with no way for the caller to tell why. */
#define PROTECTED_WRITE_MAXLEN (PATH_MAX + 16)

/* ppos is only read here, but proc_write must match struct proc_ops's
 * fixed non-const loff_t * signature exactly - same class of false
 * positive as av_netlink_notify()'s data parameter in netlink_chan.c. */
/* cppcheck-suppress constParameterCallback */
static ssize_t protected_proc_write(struct file *file, const char __user *ubuf, size_t count, loff_t *ppos) {
  /* kbuf/path are PATH_MAX-scale buffers (unlike sig_proc_write()/
   * trust_proc_write(), which only ever handle a 64-hex-char digest) -
   * heap-allocate both rather than declare them on the kernel stack;
   * this write handler runs in ordinary process context (a user's
   * write() syscall), so GFP_KERNEL is fine. */
  char *kbuf;
  char cmd[8];
  char *path;
  int n;
  ssize_t ret;

  /* Same DAC-vs-capability gap as trust_proc_write() above - see its
   * comment. Checked against the opener's credentials (file->f_cred)
   * for the same inherited-fd reason. */
  if (!file_ns_capable(file, &init_user_ns, CAP_SYS_ADMIN))
    return -EPERM;

  /* Reject anything but the first write to a freshly-opened fd - a
   * genuine continuation of an earlier call (its *ppos already
   * advanced past 0) is never a complete, standalone command on its
   * own and must not be parsed as one. This alone is not enough,
   * though: verified empirically that a single userspace write() near
   * PAGE_SIZE does NOT reliably arrive here as one call in the first
   * place - common libc/shell stdio buffering (bash's own `>`/
   * `printf` redirection included) flushes in ~4096-byte chunks, so a
   * large enough write shows up as SEVERAL separate calls, each
   * individually small enough to slip under a size check that doesn't
   * also know whether the content it received is actually complete.
   * The mandatory trailing terminator required below is what actually
   * closes that gap (a truncated first chunk from mid-content
   * splitting won't end in one), not the size cap alone. */
  if (*ppos != 0)
    return -EINVAL;

  /* Reject oversized writes instead of silently truncating them - same
   * reasoning as sig_proc_write()/trust_proc_write(). */
  if (count >= PROTECTED_WRITE_MAXLEN)
    return -EINVAL;

  kbuf = kmalloc(PROTECTED_WRITE_MAXLEN, GFP_KERNEL);
  path = kmalloc(PATH_MAX, GFP_KERNEL);
  if (!kbuf || !path) {
    ret = -ENOMEM;
    goto out;
  }

  if (copy_from_user(kbuf, ubuf, count)) {
    ret = -EFAULT;
    goto out;
  }
  kbuf[count] = '\0';

  /* Reject embedded NULs: copy_from_user() copies raw bytes, but the
   * strcspn()/strspn()/strlen()/sscanf() parsing below stops at the
   * first NUL. Without this, "add /path\n\0garbage" passes the
   * trailing-newline check against the truncated prefix while the
   * actual write neither ends in newline nor equals what was parsed -
   * same class as sig_proc_write()/trust_proc_write(). */
  if (memchr(kbuf, '\0', count) != NULL) {
    ret = -EINVAL;
    goto out;
  }

  /* Not sscanf("%7s %4095[^\n]", ...) for the path half: a FIXED-width
   * field silently truncates an oversized path to 4095 bytes rather
   * than rejecting it, and the truncated result can still be short
   * enough to pass av_behavior_protect_add()'s own length check -
   * i.e. a >PATH_MAX write here would silently protect/unprotect a
   * DIFFERENT (truncated) path than the one the caller actually sent,
   * without any error. Parse cmd the same way, but take the path as
   * "everything after cmd and its following whitespace" directly, so
   * an oversized path is detected and rejected instead of quietly
   * mutated. */
  n = sscanf(kbuf, "%7s", cmd);
  if (n < 1) {
    ret = -EINVAL;
    goto out;
  }

  {
    char *rest = kbuf + strcspn(kbuf, " \t");
    size_t rest_len;

    rest += strspn(rest, " \t");
    rest_len = strlen(rest);

    /* Require (and then strip) a trailing terminator rather than
     * just taking whatever's left as the path:
     *
     * 1. It's the real fix for the multi-chunk truncation risk the
     *    *ppos check above only partially covers - a write that got
     *    cut mid-content by chunked delivery ends mid-path, not on a
     *    newline, so requiring one here is what actually rejects a
     *    truncated fragment instead of silently accepting it as a
     *    complete path.
     * 2. Without stripping it, a completely ordinary `echo "add
     *    /path" > .../kernel_av_protected` (this proc file's own
     *    documented usage pattern, same as sigtable.c's) would store
     *    "/path\n" - trailing newline included - which then never
     *    matches any real resolved executable path (d_path() output
     *    never ends in a newline), silently making every entry added
     *    this way permanently ineffective. avctl's own writes get the
     *    same terminator via write_command_to() so this applies
     *    uniformly regardless of caller.
     *
     * An optional preceding \r is stripped too, for a caller on the
     * other side of a CRLF-translating pipe. */
    if (rest_len == 0 || rest[rest_len - 1] != '\n') {
      ret = -EINVAL;
      goto out;
    }
    rest[--rest_len] = '\0';
    if (rest_len > 0 && rest[rest_len - 1] == '\r')
      rest[--rest_len] = '\0';

    if (rest_len == 0 || rest_len >= PATH_MAX) {
      ret = -EINVAL;
      goto out;
    }
    strscpy(path, rest, PATH_MAX);
  }

  if (!strcasecmp(cmd, "add")) {
    /* Propagate the real error - specifically -EEXIST for a
     * duplicate add - rather than flattening every failure to
     * -EINVAL, same reasoning as sig_proc_write()'s identical fix
     * in sigtable.c. */
    ret = av_behavior_protect_add(path);
    if (ret)
      goto out;
  } else if (!strcasecmp(cmd, "del")) {
    /* cppcheck-suppress knownConditionTrueFalse
     * Same false positive as av_behavior_trust_del()'s call site
     * above - cppcheck cannot expand hash_for_each_possible() without
     * full kernel headers. */
    if (av_behavior_protect_del(path)) {
      ret = -ENOENT;
      goto out;
    }
  } else {
    ret = -EINVAL;
    goto out;
  }

  ret = count;
out:
  kfree(path);
  kfree(kbuf);
  return ret;
}

static const struct proc_ops protected_proc_ops = {
    .proc_open = protected_proc_open,
    .proc_read = seq_read,
    .proc_write = protected_proc_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

static struct proc_dir_entry *protected_proc_entry;

int av_behavior_protect_proc_init(void) {
  protected_proc_entry =
      proc_create("kernel_av_protected", 0600, NULL, &protected_proc_ops);
  if (!protected_proc_entry)
    return -ENOMEM;
  return 0;
}

void av_behavior_protect_proc_exit(void) { proc_remove(protected_proc_entry); }

static void protected_table_destroy(void) {
  struct av_protected_entry *e;
  struct hlist_node *tmp;
  int bkt;

  mutex_lock(&protected_lock);
  hash_for_each_safe(protected_table, bkt, tmp, e, node) {
    hash_del(&e->node);
    kfree(e);
  }
  mutex_unlock(&protected_lock);
}

/* --- Sensitive-path list (runtime-tunable, issue #62) ----------------
 *
 * This used to be two compile-time arrays (sensitive_path_substrings[]
 * / sensitive_path_prefixes[]) with no way to change them without
 * rebuilding the module - the one detection input that required a
 * recompile while every other threshold is at least a module
 * parameter. This block replaces them with the same hashtable+proc
 * shape as the protected list a few hundred lines up: a mutex-guarded
 * hashtable keyed by path, a /proc/kernel_av_sensitive control entry
 * with the same *ppos+trailing-terminator write contract, and a
 * seed-defaults pass at init time so the effective list starts out
 * identical to the pre-#62 hardcoded set. Substring vs. prefix is
 * carried per-entry (kind field, AV_SENSITIVE_KIND_*) rather than by
 * living in two separate arrays; classify_path() below walks the
 * table once and dispatches on kind.
 *
 * classify_path() is called from av_behavior_check_openat/_unlink/
 * _rename OUTSIDE behavior_lock (see those callers above), so
 * sensitive_lock is an entirely independent lock - no nesting with
 * behavior_lock or protected_lock is possible, and none of the write-
 * side paths (add/del/proc_write) touch either of those locks either.
 *
 * sensitive_lock serializes writers and the /proc listing. The path hooks
 * in main.c match against the table from kprobe (atomic) context, where a
 * mutex cannot be taken, so classify_path() reads it under RCU and
 * entries are freed with kfree_rcu().
 */

#define SENSITIVE_PATH_LEN PATH_MAX

struct av_sensitive_entry {
  struct hlist_node node;
  struct rcu_head rcu;
  int kind;
  char path[SENSITIVE_PATH_LEN];
};

static DEFINE_HASHTABLE(sensitive_table, TRUST_BITS);
static DEFINE_MUTEX(sensitive_lock);

/* The <kind> tokens of /proc/kernel_av_sensitive, indexed by
 * AV_SENSITIVE_KIND_*. */
static const char *const sensitive_kind_names[] = {
    [AV_SENSITIVE_KIND_SUBSTRING] = "substring",
    [AV_SENSITIVE_KIND_PREFIX] = "prefix",
    [AV_SENSITIVE_KIND_FILE] = "file",
    [AV_SENSITIVE_KIND_LOG_PREFIX] = "log-prefix",
};

static const char *sensitive_kind_name(int kind) {
  if (kind < 0 || kind >= (int)ARRAY_SIZE(sensitive_kind_names))
    return NULL;
  return sensitive_kind_names[kind];
}

/* Returns the AV_SENSITIVE_KIND_* for a token, or -EINVAL. */
static int sensitive_kind_parse(const char *tok) {
  int i;

  for (i = 0; i < (int)ARRAY_SIZE(sensitive_kind_names); i++) {
    if (!strcasecmp(tok, sensitive_kind_names[i]))
      return i;
  }
  return -EINVAL;
}

static u32 sensitive_key(const char *path) {
  return full_name_hash(NULL, path, strlen(path));
}

int av_behavior_sensitive_add(const char *path, int kind) {
  /* Same NULL-initializer workaround as hash_is_trusted() above. */
  struct av_sensitive_entry *existing = NULL;
  struct av_sensitive_entry *e;

  if (!sensitive_kind_name(kind))
    return -EINVAL;
  if (path[0] != '/' || strlen(path) >= SENSITIVE_PATH_LEN)
    return -EINVAL;
  /* "/srv/keys/" would only log for the files in it, not kill. */
  if (kind == AV_SENSITIVE_KIND_FILE && path[strlen(path) - 1] == '/')
    return -EINVAL;

  e = kmalloc(sizeof(*e), GFP_KERNEL);
  if (!e)
    return -ENOMEM;

  e->kind = kind;
  strscpy(e->path, path, sizeof(e->path));

  mutex_lock(&sensitive_lock);
  /* Reject a duplicate rather than silently double-adding (same
   * reasoning as av_behavior_protect_add() and av_sigtable_add()).
   * Dup check is keyed on path alone - the same path with two
   * different kinds is still one logical needle, so refuse the
   * second regardless of kind. Checked under the same lock as the
   * insert below, no TOCTOU. */
  hash_for_each_possible(sensitive_table, existing, node, sensitive_key(e->path)) {
    if (!strcmp(existing->path, e->path)) {
      mutex_unlock(&sensitive_lock);
      kfree(e);
      return -EEXIST;
    }
  }
  hash_add_rcu(sensitive_table, &e->node, sensitive_key(e->path));
  mutex_unlock(&sensitive_lock);

  return 0;
}

int av_behavior_sensitive_del(const char *path) {
  /* Same NULL-initializer workaround as hash_is_trusted() above. */
  struct av_sensitive_entry *e = NULL;
  int ret = -ENOENT;

  mutex_lock(&sensitive_lock);
  hash_for_each_possible(sensitive_table, e, node, sensitive_key(path)) {
    if (!strcmp(e->path, path)) {
      hash_del_rcu(&e->node);
      kfree_rcu(e, rcu);
      ret = 0;
      break;
    }
  }
  mutex_unlock(&sensitive_lock);
  return ret;
}

static int sensitive_proc_show(struct seq_file *m, void *v) {
  struct av_sensitive_entry *e;
  int bkt;

  mutex_lock(&sensitive_lock);
  /* One entry per line: "<kind> <path>\n", where <kind> is the
   * sensitive_kind_names[] token accepted by sensitive_proc_write()
   * below and by `avctl sensitive add ...`, so the output is a
   * round-trip-able input for the write side too - same shape
   * sig_proc_show()/trust_proc_show() use for their own save/load
   * cycles. */
  hash_for_each(sensitive_table, bkt, e, node) {
    /* cppcheck-suppress uninitvar
     * False positive: cppcheck can't expand hash_for_each(), which
     * assigns e before running the body. */
    seq_printf(m, "%s %s\n", sensitive_kind_name(e->kind), e->path);
  }
  mutex_unlock(&sensitive_lock);
  return 0;
}

static int sensitive_proc_open(struct inode *inode, struct file *file) {
  return single_open(file, sensitive_proc_show, NULL);
}

/* "add <kind> <path>\n" / "del <path>\n", same *ppos+terminator write
 * contract as protected_proc_write() above and daemon_policy_proc_
 * write() in main.c (issue #57). Sized to accept a full PATH_MAX-1
 * path with slack for the "add substring " (or "add prefix ") verb
 * pair and the mandatory trailing terminator, so an oversized path is
 * rejected at the size cap rather than silently truncated by a
 * fixed-width sscanf() field - same reasoning as
 * PROTECTED_WRITE_MAXLEN. */
#define SENSITIVE_WRITE_MAXLEN (PATH_MAX + 32)

/* Same const-parameter-callback false positive as protected_proc_write()
 * above (proc_ops's fixed non-const loff_t * signature). */
/* cppcheck-suppress constParameterCallback */
static ssize_t sensitive_proc_write(struct file *file, const char __user *ubuf, size_t count, loff_t *ppos) {
  /* Same rationale as protected_proc_write()'s heap-allocated kbuf/
   * path: PATH_MAX-scale buffers do not belong on the kernel stack;
   * this handler runs in ordinary process context so GFP_KERNEL is
   * fine. */
  char *kbuf;
  char cmd[8];
  char *path;
  int n;
  ssize_t ret;

  /* Same DAC-vs-capability gap as trust_proc_write() above - see its
   * comment. Checked against the opener's credentials (file->f_cred)
   * for the same inherited-fd reason. */
  if (!file_ns_capable(file, &init_user_ns, CAP_SYS_ADMIN))
    return -EPERM;

  /* Reject any write past a freshly-opened fd's *ppos == 0 - same
   * chunked-write / terminator reasoning as protected_proc_write() and
   * daemon_policy_proc_write(); the trailing-terminator check below is
   * what actually closes the truncation gap, not the size cap alone. */
  if (*ppos != 0)
    return -EINVAL;

  if (count >= SENSITIVE_WRITE_MAXLEN)
    return -EINVAL;

  kbuf = kmalloc(SENSITIVE_WRITE_MAXLEN, GFP_KERNEL);
  path = kmalloc(PATH_MAX, GFP_KERNEL);
  if (!kbuf || !path) {
    ret = -ENOMEM;
    goto out;
  }

  if (copy_from_user(kbuf, ubuf, count)) {
    ret = -EFAULT;
    goto out;
  }
  kbuf[count] = '\0';

  /* Reject embedded NULs - same class as sig_proc_write()/
   * trust_proc_write()/protected_proc_write(): the strcspn()/strspn()/
   * strlen()/sscanf() parsing below stops at the first NUL, so an
   * "add substring /path\n\0garbage" would otherwise pass the trailing-
   * newline check against a truncated prefix while the raw write
   * neither ends in newline nor equals what was parsed. */
  if (memchr(kbuf, '\0', count) != NULL) {
    ret = -EINVAL;
    goto out;
  }

  n = sscanf(kbuf, "%7s", cmd);
  if (n < 1) {
    ret = -EINVAL;
    goto out;
  }

  {
    char *rest = kbuf + strcspn(kbuf, " \t");
    size_t rest_len;

    rest += strspn(rest, " \t");
    rest_len = strlen(rest);

    /* Same mandatory-trailing-terminator rule as
     * protected_proc_write() - see its comment for the full rationale
     * (multi-chunk truncation detection, plus stripping a shell's
     * `echo`-inserted '\n' so entries don't become permanently
     * inert). An optional preceding '\r' is stripped too. */
    if (rest_len == 0 || rest[rest_len - 1] != '\n') {
      ret = -EINVAL;
      goto out;
    }
    rest[--rest_len] = '\0';
    if (rest_len > 0 && rest[rest_len - 1] == '\r')
      rest[--rest_len] = '\0';

    if (rest_len == 0) {
      ret = -EINVAL;
      goto out;
    }

    /* With only the trailing terminator stripped, an embedded '\n' (or
     * '\r') earlier in rest would survive into the stored path. The
     * mandatory-terminator rule above would still accept
     * `add substring /tmp/a\nb\n`, and sensitive_proc_show() would then
     * emit that one entry across two lines - which `avctl save`'s
     * per-line sscanf drops the continuation of, so the save/load
     * round-trip silently loses data (closes #85). An embedded NUL is
     * already caught by the memchr() guard above; this is the matching
     * guard for the other line terminators. */
    if (strchr(rest, '\n') != NULL || strchr(rest, '\r') != NULL) {
      ret = -EINVAL;
      goto out;
    }

    if (!strcasecmp(cmd, "add")) {
      /* "add" takes an extra kind token before the path. Parse
       * <kind> off the front of `rest`, then re-strip whitespace so
       * `path` starts at the actual path byte. Reject if `kind` isn't
       * one of the recognized tokens, if the path portion is
       * missing or oversized - all rejections here are -EINVAL,
       * distinct from av_behavior_sensitive_add()'s own -EEXIST for a
       * duplicate. */
      char kind_tok[16];
      size_t kind_len;
      int kind;

      kind_len = strcspn(rest, " \t");
      if (kind_len == 0 || kind_len >= sizeof(kind_tok)) {
        ret = -EINVAL;
        goto out;
      }
      memcpy(kind_tok, rest, kind_len);
      kind_tok[kind_len] = '\0';

      kind = sensitive_kind_parse(kind_tok);
      if (kind < 0) {
        ret = kind;
        goto out;
      }

      rest += kind_len;
      rest += strspn(rest, " \t");
      rest_len = strlen(rest);

      if (rest_len == 0 || rest_len >= PATH_MAX) {
        ret = -EINVAL;
        goto out;
      }
      strscpy(path, rest, PATH_MAX);

      /* Propagate the real error - specifically -EEXIST for a
       * duplicate add, -EINVAL for a malformed path - rather than
       * flattening every failure to a single code, same reasoning as
       * sig_proc_write()/protected_proc_write(). */
      ret = av_behavior_sensitive_add(path, kind);
      if (ret)
        goto out;
    } else if (!strcasecmp(cmd, "del")) {
      /* "del" takes only a path (kind is not part of the key -
       * paths are unique across kinds by construction, see the dup
       * check in av_behavior_sensitive_add()). */
      if (rest_len >= PATH_MAX) {
        ret = -EINVAL;
        goto out;
      }
      strscpy(path, rest, PATH_MAX);

      /* cppcheck-suppress knownConditionTrueFalse
       * Same false positive as av_behavior_trust_del()'s call site
       * above - cppcheck cannot expand hash_for_each_possible()
       * without full kernel headers. */
      if (av_behavior_sensitive_del(path)) {
        ret = -ENOENT;
        goto out;
      }
    } else {
      ret = -EINVAL;
      goto out;
    }
  }

  ret = count;
out:
  kfree(path);
  kfree(kbuf);
  return ret;
}

static const struct proc_ops sensitive_proc_ops = {
    .proc_open = sensitive_proc_open,
    .proc_read = seq_read,
    .proc_write = sensitive_proc_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

static struct proc_dir_entry *sensitive_proc_entry;

int av_behavior_sensitive_proc_init(void) {
  sensitive_proc_entry =
      proc_create("kernel_av_sensitive", 0600, NULL, &sensitive_proc_ops);
  if (!sensitive_proc_entry)
    return -ENOMEM;
  return 0;
}

void av_behavior_sensitive_proc_exit(void) { proc_remove(sensitive_proc_entry); }

static void sensitive_table_destroy(void) {
  struct av_sensitive_entry *e;
  struct hlist_node *tmp;
  int bkt;

  mutex_lock(&sensitive_lock);
  hash_for_each_safe(sensitive_table, bkt, tmp, e, node) {
    hash_del_rcu(&e->node);
    kfree_rcu(e, rcu);
  }
  mutex_unlock(&sensitive_lock);
}

/* Compile-time defaults seeded at av_behavior_init() time. Two roles:
 *
 * 1. Preserves the pre-#62 behavior for anyone loading this module
 *    without ever writing to /proc/kernel_av_sensitive: the effective
 *    list at insmod time is identical to what the old hardcoded arrays
 *    produced, plus the additions from #62 (sudoers/gshadow/gnupg/
 *    cloud creds) that were always in-scope for the same detection
 *    class but simply hadn't been listed yet.
 * 2. Documents the intent of each needle in one place, so an operator
 *    reading `avctl sensitive list` sees WHY each entry is there.
 *
 * kind = AV_SENSITIVE_KIND_SUBSTRING is the default for per-user
 * credential directories ("/.ssh/"), which must match under any home.
 * kind = AV_SENSITIVE_KIND_FILE is used for the account databases and
 * sudo policy: the real file is a kill, the same name under another
 * directory is only logged. Initramfs, image and chroot builders write
 * their own copies (/tmp/mkinitcpio.XXXX/root/etc/passwd), and killing
 * those breaks the build. The two prefix kinds are used for directory
 * names where a bare substring match would fire on any unrelated path
 * containing a directory named the same thing. "/boot/" and "/etc/ssh/"
 * are AV_SENSITIVE_KIND_LOG_PREFIX because package updates routinely
 * write, delete and rename there: killing the package manager or the
 * rm/cp/install helpers its hooks run can leave a machine without a
 * bootable kernel or without ssh, and the trust list does not exempt a
 * process from this check. An operator who wants the kill back runs
 * `avctl sensitive del /boot/`, then `avctl sensitive add prefix /boot/`.
 *
 * Duplicate entries here (should never happen - checked once by hand)
 * are refused at seed time with a warning, not a fatal init failure:
 * the module still comes up with the remaining entries loaded, same
 * fail-soft-on-init-noise stance as the threshold-out-of-range checks
 * in av_behavior_init() below. */
struct sensitive_default {
  const char *path;
  int kind;
};

static const struct sensitive_default sensitive_defaults[] = {
    /* --- Original pre-#62 entries --- */
    { "/etc/passwd", AV_SENSITIVE_KIND_FILE },
    { "/etc/shadow", AV_SENSITIVE_KIND_FILE },
    { "/.ssh/",      AV_SENSITIVE_KIND_SUBSTRING },
    { "/boot/",      AV_SENSITIVE_KIND_LOG_PREFIX },

    /* --- Added by #62 --- */

    /* Group-password hashes: exact analogue of /etc/shadow. */
    { "/etc/gshadow", AV_SENSITIVE_KIND_FILE },

    /* Root-authority databases. /etc/sudoers itself is a fixed file
     * (file), /etc/sudoers.d/ is a directory whose entries all
     * carry sudoers weight (prefix, not substring, so an unrelated
     * path with "sudoers.d" as a component elsewhere doesn't fire). */
    { "/etc/sudoers",    AV_SENSITIVE_KIND_FILE },
    { "/etc/sudoers.d/", AV_SENSITIVE_KIND_PREFIX    },

    /* shadow(5) rotates old copies with a trailing '-' - same
     * contents as the live files, so worth flagging identically.
     * These are separate entries rather than a "/etc/shadow*" glob
     * because the bounded-substring matcher requires a '/' or end-
     * of-string after the match, and '-' is neither - "/etc/shadow"
     * on its own does NOT match "/etc/shadow-". Same reasoning for
     * /etc/passwd- and /etc/gshadow-. */
    { "/etc/shadow-",  AV_SENSITIVE_KIND_FILE },
    { "/etc/passwd-",  AV_SENSITIVE_KIND_FILE },
    { "/etc/gshadow-", AV_SENSITIVE_KIND_FILE },

    /* User-level long-lived key/credential material - same shape as
     * the existing "/.ssh/" entry, matching under any home dir. */
    { "/.gnupg/",        AV_SENSITIVE_KIND_SUBSTRING },
    { "/.aws/",          AV_SENSITIVE_KIND_SUBSTRING },
    { "/.config/gcloud/", AV_SENSITIVE_KIND_SUBSTRING },
    { "/.kube/",         AV_SENSITIVE_KIND_SUBSTRING },

    /* System-level ssh: host keys and sshd configuration. Distinct
     * from the "/.ssh/" user-level entry above - prefix rather than
     * substring for the same reason /boot/ was moved out of the
     * substring set: "ssh" as a bare substring fires far too widely
     * (any path with an "ssh" component anywhere). */
    { "/etc/ssh/", AV_SENSITIVE_KIND_LOG_PREFIX },
};

#define NUM_SENSITIVE_DEFAULTS ARRAY_SIZE(sensitive_defaults)

static void sensitive_seed_defaults(void) {
  size_t i;

  for (i = 0; i < NUM_SENSITIVE_DEFAULTS; i++) {
    int ret = av_behavior_sensitive_add(sensitive_defaults[i].path,
                                        sensitive_defaults[i].kind);
    if (ret)
      pr_warn("kernel-av: could not seed sensitive default \"%s\": %d\n",
              sensitive_defaults[i].path, ret);
  }
}

/* Read-only /proc/kernel_av_sensitive_defaults: exposes the compile-
 * time default set in the same `<kind> <path>\n` format
 * sensitive_proc_show() uses for the live table, so `avctl save` can
 * compare "defaults" vs. "live" and emit `sensitive del <path>` lines
 * for every default an operator has deleted - carrying the delete
 * across a save -> module reload -> load cycle (sensitive_seed_
 * defaults() reseeds on every init) that would otherwise silently
 * resurrect it (closes #86). The content is literally compile-time
 * constants - no runtime state, no mutex - but we keep it 0400 to
 * match the rest of the av/ /proc namespace rather than exposing it
 * to unprivileged readers for no reason. */
static int sensitive_defaults_proc_show(struct seq_file *m, void *v) {
  size_t i;

  for (i = 0; i < NUM_SENSITIVE_DEFAULTS; i++) {
    seq_printf(m, "%s %s\n",
               sensitive_kind_name(sensitive_defaults[i].kind),
               sensitive_defaults[i].path);
  }
  return 0;
}

static int sensitive_defaults_proc_open(struct inode *inode, struct file *file) {
  return single_open(file, sensitive_defaults_proc_show, NULL);
}

static const struct proc_ops sensitive_defaults_proc_ops = {
    .proc_open = sensitive_defaults_proc_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

static struct proc_dir_entry *sensitive_defaults_proc_entry;

static int sensitive_defaults_proc_init(void) {
  sensitive_defaults_proc_entry = proc_create(
      "kernel_av_sensitive_defaults", 0400, NULL,
      &sensitive_defaults_proc_ops);
  if (!sensitive_defaults_proc_entry)
    return -ENOMEM;
  return 0;
}

static void sensitive_defaults_proc_exit(void) {
  proc_remove(sensitive_defaults_proc_entry);
}

/* Returns the raw key for hash_add()/hash_for_each_possible() to hash
 * themselves via hash_min() - same convention as hex_key() above.
 * Previously pre-hashed with hash_32(pid, BEHAVIOR_BITS), which already
 * folds down to a BEHAVIOR_BITS-wide value; hash_min() then hashed that
 * *again* down to the same width. Harmless (insert and lookup used the
 * same function, so entries were always found), just redundant work
 * repeated on every insert and lookup - hash_min() already does the one
 * reduction that is needed. */
static u32 pid_key(pid_t pid) { return (u32)pid; }

/* Evicts the single least-recently-touched entry in behavior_table
 * (smallest last_touched, updated by every get_or_create_entry()
 * lookup below - see that field's comment) to make room for a new
 * one when the table is already at MAX_BEHAVIOR_ENTRIES. O(n) full
 * scan, same cost class as behavior_gc_fn()'s existing sweep at the
 * same scale, called only on the create-while-full path (not every
 * lookup). Returns false if the table was empty (can't happen in
 * practice - this is only ever called once behavior_table_count has
 * already reached a nonzero MAX_BEHAVIOR_ENTRIES - but checked rather
 * than assumed).
 *
 * Why eviction instead of an outright refusal (this cap's original
 * shape): a hard "refuse once full" cap has no reclaim path for
 * entries whose *process is still alive* - behavior_gc_fn() only
 * reclaims dead pids. An unprivileged user well within a typical
 * RLIMIT_NPROC can start MAX_BEHAVIOR_ENTRIES live processes (no
 * malicious activity needed, just staying alive) and permanently fill
 * the table with entries GC will never touch. Every subsequent
 * process then gets e == NULL from get_or_create_entry() forever -
 * and the self-delete kill used to depend entirely on exec_path
 * having been recorded, which never happens for an untracked pid (it
 * now matches on exec_ident_table instead, which has its own cap -
 * see exec_ident_stage()). That's not "only degrading the volume-based
 * heuristics" (this function's stance before this comment) - it's a
 * cheap, durable bypass of a real kill path. LRU eviction closes that:
 * the table can never stay permanently full of untouchable entries,
 * because SOME entry is always the least-recently-touched one and
 * becomes evictable. A process actively triggering the checks that
 * record activity for it (openat/rename/exec - unlink is a read-only
 * find_entry() lookup and deliberately does not touch LRU order)
 * keeps refreshing its own last_touched and is never the eviction
 * target; only idle entries - the ones least likely to be mid-attack
 * right now - get reclaimed under pressure. */
static bool evict_lru_entry(void) {
  /* e deliberately left uninitialized (unlike get_or_create_entry()'s
   * NULL-initialized e above) - hash_for_each() always assigns it via
   * hlist_entry_safe() before the loop body runs, same as
   * hash_for_each_possible() elsewhere in this file, but cppcheck's
   * inability to expand this macro without full kernel headers
   * manifests differently here: instead of a knownConditionTrueFalse
   * false positive on `e` itself, it misreads the whole `oldest = e`
   * assignment below as copying from an uninitialized struct. Explicit
   * suppression, same false-positive class as every other
   * hash_for_each*() call site in this file. */
  struct av_behavior_entry *e, *oldest = NULL;
  int bkt;

  hash_for_each(behavior_table, bkt, e, node) {
    /* cppcheck-suppress knownConditionTrueFalse
     * False positive: cppcheck can't see that hash_for_each() may run
     * its body zero or more times, so it doesn't track `oldest`
     * possibly still being NULL here across iterations - at runtime
     * this genuinely can be true on the first matching iteration. */
    if (!oldest || time_before(e->last_touched, oldest->last_touched))
      /* cppcheck-suppress uninitvar
       * See the comment on `e`'s declaration above - hash_for_each()
       * always assigns e to a real table entry before this runs. */
      oldest = e;
  }

  if (!oldest)
    return false;

  hash_del(&oldest->node);
  kfree(oldest);
  behavior_table_count--;
  return true;
}

/* Read-only lookup for `pid`: returns the existing entry or NULL,
 * never allocating, evicting, or writing to the entry it finds - not
 * even last_touched, so a caller that only consults the table (see
 * av_behavior_check_unlink()) leaves LRU order exactly as it was.
 * Refreshing last_touched is get_or_create_entry()'s job, on its hit
 * path. Always called under behavior_lock. */
static struct av_behavior_entry *find_entry(pid_t pid) {
  /* Initialized to NULL only to satisfy static analyzers that can't
   * expand hash_for_each_possible() (a nested kernel macro requiring
   * full kernel headers to resolve) - the macro itself always
   * assigns e via hlist_entry_safe() before the loop body runs, so
   * this has no effect on actual behavior, just quiets a known false
   * positive category for Linux kernel list-iteration macros. */
  struct av_behavior_entry *e = NULL;

  hash_for_each_possible(behavior_table, e, node, pid_key(pid)) {
    if (e->pid == pid)
      return e;
  }
  return NULL;
}

/* Finds or creates the entry for `pid`. Always called under
 * behavior_lock. Returns NULL only on allocation failure (kzalloc, or
 * the table was somehow at capacity with nothing evictable - see
 * evict_lru_entry()'s "can't happen in practice" note). */
static struct av_behavior_entry *get_or_create_entry(pid_t pid) {
  struct av_behavior_entry *e = find_entry(pid);

  if (e) {
    /* Hit: refresh LRU position here rather than inside find_entry(),
     * which stays free of writes - only the hooks that actually
     * register activity for a pid (openat/rename/exec) should keep it
     * off the eviction block. */
    e->last_touched = jiffies;
    return e;
  }

  if (behavior_table_count >= MAX_BEHAVIOR_ENTRIES) {
    /* At capacity - kick GC to run as soon as possible (instead of
     * waiting up to GC_INTERVAL_MS) so a burst of short-lived,
     * already-exited processes recovers headroom quickly, then evict
     * whichever live entry has gone longest untouched to make room
     * regardless - see evict_lru_entry()'s comment for why a live
     * table can't be allowed to just stay full. */
    mod_delayed_work(behavior_gc_wq, &behavior_gc_work, 0);
    if (!evict_lru_entry())
      return NULL;
  }

  e = kzalloc(sizeof(*e), GFP_KERNEL);
  if (!e)
    return NULL;

  e->pid = pid;
  e->last_touched = jiffies;
  hash_add(behavior_table, &e->node, pid_key(pid));
  behavior_table_count++;
  return e;
}

/* strstr() alone treats "/etc/passwd" as a substring match against
 * "/etc/passwd.bak", "/etc/passwd.new", or any other .../etc/passwd*
 * path - not just the real file. Since this feeds a heuristic that
 * can get a process killed (classify_path() below, via
 * av_behavior_check_openat()/_unlink()/_rename()), a backup/staging
 * file with the real name as a prefix shouldn't count as touching
 * the sensitive path itself. Requires a '/' or end-of-string right
 * after the match - i.e. the matched segment has to be a complete
 * path component, not merely a prefix of one. Needles that already
 * end in '/' (like "/.ssh/") are self-anchored on that side by
 * construction - a false positive on this side of a
 * "/.ssh/id_rsa"-style match structurally can't happen. */
static bool path_has_bounded_substring(const char *path, const char *needle) {
  size_t needle_len = strlen(needle);
  bool self_anchored = needle_len > 0 && needle[needle_len - 1] == '/';
  const char *p = path;

  while ((p = strstr(p, needle)) != NULL) {
    if (self_anchored || p[needle_len] == '\0' || p[needle_len] == '/')
      return true;
    p++;
  }
  return false;
}

/* Whether `path` is still as the caller spelled it: relative because its
 * directory could not be resolved, or too deep for normalize_abs_path() to
 * collapse its ".." components (main.c). It can then name any file. */
static bool path_is_unresolved(const char *path) {
  return path[0] != '/' || strstr(path, "/../") != NULL;
}

/* What one table entry makes of `path`. */
static enum av_path_class sensitive_entry_class(const char *path,
                                                const char *needle, int kind) {
  size_t len = strlen(needle);
  bool at_start = !strncmp(path, needle, len);

  switch (kind) {
  case AV_SENSITIVE_KIND_PREFIX:
    return at_start ? AV_PATH_KILL : AV_PATH_NORMAL;
  case AV_SENSITIVE_KIND_LOG_PREFIX:
    return at_start ? AV_PATH_LOG : AV_PATH_NORMAL;
  case AV_SENSITIVE_KIND_FILE:
    if (at_start && (path[len] == '\0' || path[len] == '/'))
      return AV_PATH_KILL;
    if (!path_has_bounded_substring(path, needle))
      return AV_PATH_NORMAL;
    /* May be the real file rather than a copy: do not let it off. */
    return path_is_unresolved(path) ? AV_PATH_KILL : AV_PATH_LOG;
  default: /* AV_SENSITIVE_KIND_SUBSTRING */
    return path_has_bounded_substring(path, needle) ? AV_PATH_KILL
                                                    : AV_PATH_NORMAL;
  }
}

static enum av_path_class classify_path(const char *path) {
  /* Same NULL-initializer workaround as hash_is_trusted() above. */
  struct av_sensitive_entry *e = NULL;
  enum av_path_class cls = AV_PATH_NORMAL;
  int bkt;

  /* Walks every entry regardless of bucket: the match against a
   * needle is not a hash lookup of an exact path but a substring/
   * prefix scan against the caller's path, so bucketed hash lookup
   * on the entry's own key doesn't help - it would only pick out
   * duplicates of the caller's path itself, not entries the caller's
   * path CONTAINS or STARTS WITH. The highest class wins whatever the
   * order, so a path matching both a kill and a log-only entry
   * (/boot/x/.ssh/id) is a kill. */
  rcu_read_lock();
  hash_for_each_rcu(sensitive_table, bkt, e, node) {
    cls = max(cls, sensitive_entry_class(path, e->path, e->kind));
    if (cls == AV_PATH_KILL)
      break;
  }
  rcu_read_unlock();
  return cls;
}

enum av_path_class av_behavior_removal_class(const char *path) {
  return path_is_pseudo_fs(path) ? AV_PATH_NORMAL : classify_path(path);
}

bool av_behavior_unrooted_is_flagged(const char *path) {
  /* Same NULL-initializer workaround as hash_is_trusted() above. */
  struct av_sensitive_entry *e = NULL;
  bool flagged = false;
  int bkt;

  if (path_is_pseudo_fs(path))
    return false;
  rcu_read_lock();
  hash_for_each_rcu(sensitive_table, bkt, e, node) {
    if (e->kind == AV_SENSITIVE_KIND_SUBSTRING &&
        path_has_bounded_substring(path, e->path)) {
      flagged = true;
      break;
    }
  }
  rcu_read_unlock();
  return flagged;
}

static const char *path_basename(const char *path) {
  const char *slash = strrchr(path, '/');

  return slash ? slash + 1 : path;
}

/* True if new_path's basename is old_path's basename with a non-empty
 * ".something" suffix appended - the observable shape of ransomware's
 * encryption pass (document.docx -> document.docx.crypt), independent
 * of which specific extension string a given family happens to use.
 *
 * Deliberately does NOT match:
 *   - moves that preserve the basename (mv file.txt newdir/file.txt -
 *     same length, not "extended")
 *   - ordinary renames to an unrelated name (draft.txt -> final.txt -
 *     not a prefix relationship at all)
 *   - atomic write-then-rename / temp-file finalization
 *     (file.txt.tmp -> file.txt - shorter, not an addition)
 * all of which are extremely common legitimate patterns that a bare
 * "did the extension change" check would also have caught. */
static bool is_extension_append_rename(const char *old_path,
                                       const char *new_path) {
  const char *old_base = path_basename(old_path);
  const char *new_base = path_basename(new_path);
  size_t old_len = strlen(old_base);
  size_t new_len = strlen(new_base);

  if (new_len <= old_len)
    return false;
  if (strncmp(old_base, new_base, old_len))
    return false;
  return new_base[old_len] == '.';
}

/* Shared kill-and-log helper - like main.c's av_kill(), duplicated here
 * rather than shared across modules to keep behavior.c self-contained.
 * Always writes one record: killed, suppressed by the PID-1 guard or the
 * protected list, or already gone. Unlike av_kill() it signals the whole
 * thread group, so a tgid target works even when its leader has exited.
 *
 * SAFETY NET: never target PID 1, full stop, regardless of what
 * triggered detection. Killing init can panic the kernel outright.
 * This was NOT a hypothetical risk - an earlier version of this
 * heuristic actually tried to kill PID 1 on real hardware/VM testing
 * (systemd's routine cgroup writes tripped the rapid-write threshold).
 * The real fix is not over-triggering in the first place (see the
 * path exclusions below), but this guard stays regardless - defense
 * in depth for a security tool that can SIGKILL things is worth the
 * one branch.
 *
 * v1.0.0-merge: structured key=value log format, matching main.c's
 * av_kill - see its comment for why. */
static void kill_with_reason(struct pid *target_pid, const char *path,
                             const char *reason) {
  char *protected_path;
  char *esc_path;
  char esc_reason[512];
  const char *log_path;

  /* path= is the offender's recorded exec path or the watched file's
   * path - attacker-influenced either way, escaped before any
   * quoted-field logging (CWE-117, see av_log.h). reason= is a static
   * literal at every current call site, escaped anyway so a future
   * formatted reason cannot silently regress this. esc_reason is
   * stack-sized: current reasons fit in ~64 bytes; the escaper
   * truncates safely regardless. */
  esc_path = kmalloc(PATH_MAX, GFP_KERNEL);
  log_path = esc_path ? av_escape_log_str(path, esc_path, PATH_MAX)
                      : "<path-escape-oom>";
  av_escape_log_str(reason, esc_reason, sizeof(esc_reason));

  if (pid_nr(target_pid) == 1) {
    pr_alert("kernel-av: event=suppressed action=none type=behavioral "
             "path=\"%s\" reason=\"%s\" pid=1\n",
             log_path, esc_reason);
    kfree(esc_path);
    return;
  }

  /* PATH_MAX (4096) is far too large for the kernel stack (typically
   * 8-16KB total, shared with everything else on this call path) -
   * heap-allocate rather than declare a PATH_MAX array here. Sleepable
   * context (workqueue), so GFP_KERNEL is fine. A kmalloc failure just
   * means the protected-exe path is missing from the log line below,
   * not that the protection check is skipped - av_behavior_target_
   * is_protected() tolerates a NULL path_out for exactly this case. */
  protected_path = kmalloc(PATH_MAX, GFP_KERNEL);

  if (av_behavior_target_is_protected(target_pid, protected_path, PATH_MAX)) {
    char *esc_prot = kmalloc(PATH_MAX, GFP_KERNEL);
    const char *log_prot = esc_prot && protected_path
        ? av_escape_log_str(protected_path, esc_prot, PATH_MAX)
        : (protected_path ? "<path-escape-oom>" : "?");
    pr_alert("kernel-av: event=suppressed action=none type=behavioral "
             "path=\"%s\" reason=\"%s\" pid=%d protected_exe=\"%s\"\n",
             log_path, esc_reason, pid_nr(target_pid), log_prot);
    kfree(esc_prot);
    kfree(protected_path);
    kfree(esc_path);
    return;
  }
  kfree(protected_path);

  /* kill_pid(), not send_sig(): send_sig() is directed at one thread, and
   * to a group leader that has already exited (a zombie, still the task a
   * tgid pid names while other threads run) it does not start a group exit,
   * so the rest of the process would carry on. kill_pid() picks a live
   * thread. priv=1: this is the module acting, not a signal from user
   * space.
   *
   * -ESRCH: this runs in a worker, and by now the process exited by itself
   * or another worker killed it. What it did still happened, so record it,
   * but without claiming a kill. */
  if (kill_pid(target_pid, SIGKILL, 1) != -ESRCH)
    pr_alert("kernel-av: event=detected action=kill type=behavioral "
             "path=\"%s\" reason=\"%s\" pid=%d\n",
             log_path, esc_reason, pid_nr(target_pid));
  else
    pr_alert("kernel-av: event=detected action=none type=behavioral "
             "path=\"%s\" reason=\"%s\" pid=%d target=exited\n",
             log_path, esc_reason, pid_nr(target_pid));
  kfree(esc_path);
}

/* AV_PATH_LOG: record the access and let the process go on. Rate limited,
 * since nothing stops the process from repeating it. `oldpath` is the source
 * of a rename (either end can be the sensitive one), NULL otherwise. */
static void log_sensitive(struct pid *target_pid, const char *oldpath,
                          const char *path, const char *reason) {
  char *esc_path = kmalloc(PATH_MAX, GFP_KERNEL);
  char *esc_old = oldpath ? kmalloc(PATH_MAX, GFP_KERNEL) : NULL;
  const char *log_path = esc_path ? av_escape_log_str(path, esc_path, PATH_MAX)
                                  : "<path-escape-oom>";

  if (oldpath)
    pr_warn_ratelimited("kernel-av: event=detected action=log type=behavioral "
                        "path=\"%s\" oldpath=\"%s\" reason=\"%s\" pid=%d\n",
                        log_path,
                        esc_old ? av_escape_log_str(oldpath, esc_old, PATH_MAX)
                                : "<path-escape-oom>",
                        reason, pid_nr(target_pid));
  else
    pr_warn_ratelimited("kernel-av: event=detected action=log type=behavioral "
                        "path=\"%s\" reason=\"%s\" pid=%d\n",
                        log_path, reason, pid_nr(target_pid));
  kfree(esc_old);
  kfree(esc_path);
}

/* Periodic sweep: reclaims behavior_table entries for processes that
 * have since exited. Runs from process context (workqueue), so it may
 * sleep - but it must NOT hold behavior_lock across the whole table:
 * that mutex is also taken by every detection hook
 * (av_behavior_check_openat()/_unlink()/_rename(),
 * av_behavior_record_exec()), so one long sweep and all live detection
 * are mutually exclusive, for a hold time that scales with
 * tracked-process count - exactly what a fork-heavy workload inflates
 * (#63). Two passes instead:
 *
 * 1. Under the lock, sample (pid, start_time) into a bounded stack
 *    batch, bucket by bucket (the table hash has a fixed bucket
 *    count, so the resume cursor is just the bucket index plus a
 *    skip count for the position inside the current bucket - no
 *    allocation, no re-walk). A batch that fills mid-bucket resumes
 *    inside that same bucket next batch, so an overfull bucket's
 *    tail is sampled on a later batch rather than skipped forever.
 *    No liveness calls here, so each critical section is short and
 *    bounded by BEHAVIOR_GC_BATCH.
 * 2. Lock dropped, resolve liveness per sample with
 *    find_vpid()/pid_task() (RCU only, no mutex needed).
 * 3. Re-take the lock and re-verify each sample before acting: look
 *    the pid up again and require the entry's start_time to still
 *    equal the sampled one. Anything that changed in between (GC
 *    eviction, a pid recycle with its record_exec) fails the recheck
 *    and is left for the next sweep 30s later - a skipped action only
 *    delays reclamation, while acting on a stale sample could delete
 *    or reset a live entry, so the recheck is what keeps this correct
 *    rather than merely shorter.
 *
 * Liveness check: find_vpid(pid) resolves the tgid number back to a
 * struct pid in this namespace (NULL if no such pid exists at all -
 * fully exited and reaped); pid_task(..., PIDTYPE_TGID) then confirms
 * a task in that thread group is still attached (NULL for a pid that
 * exists only as, e.g., a distinct PID-namespace artifact). Either
 * NULL means "gone" - safe to reclaim.
 *
 * PID reuse: if the pid number gets recycled by an unrelated new process
 * before this sweep runs, the stale entry still looks "alive" by the
 * pid-exists check alone. Compare the live task's start_time against the
 * entry's recorded start_time (same discriminator av_behavior_record_exec()
 * uses): a mismatch with a non-zero recorded start_time means this pid was
 * recycled since the entry's last exec, so reset the sliding-window state
 * and drop the stale exec_path/trust rather than letting the new occupant
 * inherit the previous process's counters before its own first execve
 * overwrites them. Entries that never recorded an exec (start_time == 0)
 * are left alone - they may still belong to the same pre-exec process,
 * and record_exec() will initialise them on its first exec. */
/* One pass-1 batch: 48 samples hold the lock only across a memcpy of
 * (pid, start_time) pairs - 48 * 16 = 768 bytes of stack, comfortably
 * under the frame-size warning limit the CI kernel builds enforce. */
#define BEHAVIOR_GC_BATCH 48

struct behavior_gc_sample {
  pid_t pid;
  u64 start_time;
};

static unsigned int exec_ident_sweep_dead(void);

static void behavior_gc_fn(struct work_struct *w) {
  /* Initialized to NULL only to satisfy static analyzers that can't
   * expand the hlist_for_each_entry_safe() macro below without full
   * kernel headers (same false-positive category as
   * get_or_create_entry()'s hash_for_each_possible() NULL init) - the
   * macro itself always assigns e via hlist_entry() before the loop
   * body runs. */
  struct av_behavior_entry *e = NULL;
  struct hlist_node *tmp;
  unsigned int removed = 0;
  /* Resume cursor across pass-1 batches: bucket index into the fixed
   * hashtable, plus a skip count for the position inside the current
   * bucket, so each batch continues where the previous one stopped
   * without re-walking. Entries added, evicted, or recycled between
   * batches only shift which sweep reclaims them - every action still
   * goes through the pass-3 recheck, so resume imprecision can delay
   * but never corrupt. */
  unsigned int bkt = 0;
  unsigned int skip = 0;
  bool table_done = false;

  while (!table_done) {
    struct behavior_gc_sample samples[BEHAVIOR_GC_BATCH];
    int nsamples = 0;
    int i;

    /* Pass 1: sample under the lock, nothing else. */
    mutex_lock(&behavior_lock);
    for (; bkt < HASH_SIZE(behavior_table) &&
           nsamples < BEHAVIOR_GC_BATCH;
         bkt++) {
      /* Position inside this bucket: entries already sampled from it
       * by an earlier batch of this sweep. hlist order can shift
       * between batches (pass-3 deletes below, concurrent add/evict
       * from the detection hooks), so this skip is approximate - but
       * every action still goes through the pass-3 recheck, so
       * imprecision delays reclamation, never corrupts. */
      unsigned int pos = 0;
      unsigned int sampled_here = 0;
      bool cut_short = false;

      hlist_for_each_entry_safe(e, tmp, &behavior_table[bkt], node) {
        if (nsamples >= BEHAVIOR_GC_BATCH) {
          /* Batch full mid-bucket: resume inside this bucket next
           * batch instead of advancing past its unsampled tail. */
          skip += sampled_here;
          cut_short = true;
          break;
        }
        if (pos++ < skip)
          continue;
        samples[nsamples].pid = e->pid;
        samples[nsamples].start_time = e->start_time;
        nsamples++;
        sampled_here++;
      }
      /* cppcheck-suppress knownConditionTrueFalse
       * False positive, same class as the hash_for_each_possible()
       * sites below: cppcheck can't expand hlist_for_each_entry_safe()
       * without full kernel headers, so it never sees the loop body
       * run and concludes `cut_short` keeps its initial false. At
       * runtime the body sets it when the batch fills mid-bucket. */
      if (cut_short)
        break; /* stay on bkt; skip resumes inside it next batch */
      /* Bucket fully walked - even if the batch filled on its last
       * entry, this bucket is done, so the next bucket starts
       * unskipped. Without this, an exactly-full final batch would
       * re-sample the same bucket forever. */
      skip = 0;
    }
    table_done = (bkt >= HASH_SIZE(behavior_table));
    mutex_unlock(&behavior_lock);

    /* Passes 2+3 per sample: liveness with no lock held, then
     * re-verify under the lock before acting. */
    for (i = 0; i < nsamples; i++) {
      struct pid *p;
      struct task_struct *task;
      bool alive;
      u64 cur_start = 0;
      /* Re-lookup result, same NULL-init convention as `e` above -
       * hash_for_each_possible() always assigns cand before the body
       * runs. */
      struct av_behavior_entry *cand = NULL;
      struct av_behavior_entry *dst = NULL;

      rcu_read_lock();
      p = find_vpid(samples[i].pid);
      task = p ? pid_task(p, PIDTYPE_TGID) : NULL;
      if (task)
        cur_start = READ_ONCE(task->start_time);
      alive = (task != NULL);
      rcu_read_unlock();

      mutex_lock(&behavior_lock);
      hash_for_each_possible(behavior_table, cand, node,
                             pid_key(samples[i].pid)) {
        if (cand->pid == samples[i].pid) {
          dst = cand;
          break;
        }
      }
      /* Skip on any change since sampling: evicted/deleted (dst NULL)
       * or recycled/re-recorded (start_time moved on). The next sweep
       * re-samples the current state, so a skip only ever delays. */
      /* cppcheck-suppress knownConditionTrueFalse
       * False positive, same class as get_or_create_entry() above:
       * cppcheck can't expand hash_for_each_possible() without full
       * kernel headers, so it doesn't see that the loop body (and the
       * `dst = cand` assignment) genuinely runs at runtime for a pid
       * still present in the table. */
      if (dst && dst->start_time == samples[i].start_time) {
        if (!alive) {
          hash_del(&dst->node);
          kfree(dst);
          behavior_table_count--;
          removed++;
        } else if (dst->start_time != 0 && dst->start_time != cur_start) {
          /* PID recycled since this entry's last exec - start clean so the
           * new occupant is never judged on the previous process's activity. */
          dst->start_time = cur_start;
          dst->exec_path[0] = '\0';
          dst->exec_dentry = NULL;
          dst->trusted = false;
          dst->recent_path_next = 0;
          dst->recent_path_filled = 0;
          dst->recent_rename_next = 0;
          dst->recent_rename_filled = 0;
        }
      }
      mutex_unlock(&behavior_lock);
    }
  }

  removed += exec_ident_sweep_dead();

  if (removed)
    pr_debug("kernel-av: event=gc type=behavioral reclaimed=%u\n", removed);

  queue_delayed_work(behavior_gc_wq, &behavior_gc_work,
                     msecs_to_jiffies(GC_INTERVAL_MS));
}

void av_behavior_record_exec(pid_t pid, const char *path,
                             const struct dentry *dentry,
                             const char *sha256_hex, u64 start_time) {
  struct av_behavior_entry *e;
  /* cppcheck-suppress knownConditionTrueFalse
   * Same false positive as av_behavior_trust_del() above -
   * hash_is_trusted() genuinely returns true at runtime for a hash
   * that was added via av_behavior_trust_add(); cppcheck just can't
   * trace hash_for_each_possible() without full kernel headers. */
  bool trusted = hash_is_trusted(sha256_hex, NULL, 0);

  mutex_lock(&behavior_lock);
  e = get_or_create_entry(pid);
  if (e) {
    strscpy(e->exec_path, path, sizeof(e->exec_path));
    e->exec_dentry = dentry;
    e->trusted = trusted;
    /* A reused pid can land on a stale entry left behind by a
     * previous, unrelated process (get_or_create_entry() matches on
     * pid alone), but av_behavior_record_exec() also fires on every
     * OTHER execve of a process that's still running (e.g. a shell
     * `exec`, or a process re-executing itself) - NOT just on actual
     * pid reuse. Resetting the window unconditionally on every exec
     * would let any process wipe its own write/rename counters on
     * demand simply by exec'ing something, turning this into an
     * attacker-controlled evasion primitive instead of a PID-reuse
     * fix. task_struct->start_time is set at fork and untouched by
     * that same task's own later execve() calls, so a differing
     * start_time (including the zeroed value on a freshly-kzalloc'd
     * entry) reliably means this pid was actually recycled by a
     * different task - only then is it safe to clear the sliding-
     * window state rather than letting it age out on its own over up
     * to write_open_window_ms. */
    if (e->start_time != start_time) {
      e->start_time = start_time;
      e->recent_path_next = 0;
      e->recent_path_filled = 0;
      e->recent_rename_next = 0;
      e->recent_rename_filled = 0;
    }
  }
  mutex_unlock(&behavior_lock);
}

void av_behavior_check_openat(pid_t pid, const char *path, int flags,
                              struct pid *target_pid) {
  struct av_behavior_entry *e;
  enum av_path_class cls;
  bool rapid = false;

  /* Read-only opens aren't interesting for either heuristic here. */
  if (!(flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)))
    return;

  /* Pseudo-filesystem/device paths never count toward either
   * heuristic - see the comment on excluded_path_prefixes for why. */
  if (path_is_pseudo_fs(path))
    return;

  cls = classify_path(path);

  mutex_lock(&behavior_lock);
  e = get_or_create_entry(pid);
  if (e && !e->trusted && !path_is_rapid_write_noise(path)) {
    /* Rapid-write counting is skipped ENTIRELY for a trusted
     * process (see behavior.h) or a cache/journal-shaped path -
     * not just given a higher threshold. The sensitive-path check
     * above still applies regardless; only the volume-based signal
     * is exempted. */
    u32 path_hash = full_name_hash(NULL, path, strlen(path));
    unsigned int in_window = sliding_window_note(
        path_hash, jiffies, (unsigned int)write_open_window_ms,
        e->recent_path_hashes,
        e->recent_path_jiffies, MAX_TRACKED_PATHS, &e->recent_path_next,
        &e->recent_path_filled);

    if (in_window > (unsigned int)write_open_threshold)
      rapid = true;
  }
  mutex_unlock(&behavior_lock);

  /* A log-only path still counts toward the volume heuristic. */
  if (cls == AV_PATH_LOG)
    log_sensitive(target_pid, NULL, path,
                  "write-intent open of sensitive path");

  /* cppcheck-suppress knownConditionTrueFalse
   * False positive: cppcheck can't expand the hash_for_each() in
   * classify_path(), so it thinks the class never changes. */
  if (cls == AV_PATH_KILL)
    kill_with_reason(target_pid, path, "write-intent open of sensitive path");
  else if (rapid)
    kill_with_reason(target_pid, path,
                     "rapid file modification (possible ransomware pattern)");
}

void av_behavior_check_unlink(const char *path, struct pid *target_pid) {
  enum av_path_class cls;

  if (path_is_pseudo_fs(path))
    return;
  cls = classify_path(path);
  /* cppcheck-suppress knownConditionTrueFalse
   * Same false positive as in av_behavior_check_openat() above. */
  if (cls == AV_PATH_KILL)
    kill_with_reason(target_pid, path, "deletion of sensitive path");
  else if (cls == AV_PATH_LOG)
    log_sensitive(target_pid, NULL, path, "deletion of sensitive path");
}

/* ---- exec identity: the self-delete heuristic (#230) ----
 *
 * "Did this process just delete its own executable?" used to be a
 * string comparison: the unlink target, made absolute and normalized
 * in a worker, against the d_path() of the executed file plus a second,
 * second, unresolved spelling of the exec'd name. Every alias the kernel resolves
 * differently from a string - a directory symlink retargeted between
 * exec and unlink, a ".." after a symlink, a bind mount, another mount
 * namespace's view, /proc/self/cwd/... - was a way either to escape the
 * kill or to be killed for deleting something else.
 *
 * Now the decision is made where the kernel has already resolved the
 * name: the security_inode_unlink() and security_inode_rename() kprobes
 * in main.c see the dentry being removed and compare it with the dentry
 * this process was exec'd from. However the unlink was spelled, it is a
 * self-delete exactly when it removes that directory entry. Paths are
 * only rendered for the log line.
 *
 * Dentry, not inode, identity: unlinking another hard link to the same
 * inode (busybox-style `rm` of a sibling name, a package manager
 * replacing a linked copy) leaves the executed name in place and is not
 * a self-delete; hard-linking the image elsewhere and then unlinking the
 * exec'd name is. A rename of the executed file moves its dentry, so a
 * later unlink of the new name still matches. The inode, superblock and
 * inode number are compared too, so a dentry freed and reallocated at
 * the same address for a different file cannot match.
 *
 * Kprobe handlers run in atomic context and behavior_lock is a mutex, so
 * the identities live in their own RCU hashtable: writers take
 * exec_ident_lock, the unlink-side reader only rcu_read_lock(). Keyed by
 * the thread group's struct pid (a counted reference), so pid number
 * reuse can never alias two processes. The cookies are never
 * dereferenced and hold no references: a dentry or vfsmount reference
 * held for the life of the process would keep the filesystem busy
 * (umount -EBUSY, or "busy inodes" at shutdown).
 *
 * Two stages, so a failing exec cannot replace the identity of the image
 * that is still running: the exec hook (bprm_execve() or
 * security_bprm_check(), first binfmt level - the script, not its
 * interpreter) stages the file, and setup_new_exec(), past exec's point
 * of no return, makes the staged identity the active one. Without that, a dropper
 * could execve() a non-executable file (ENOEXEC) and then delete itself
 * unnoticed.
 *
 * Known gaps, unchanged from the string check: a forked child (no exec)
 * deleting its parent's image is a different thread group with no
 * identity; and for an interpreted script nothing pins the script's
 * dentry after exec, so under memory pressure it can be evicted and a
 * later lookup of the same name allocates a new one, which no longer
 * matches (fail-open). A native binary is pinned by mm->exe_file. */

struct av_exec_file_id {
  const struct dentry *dentry;
  const struct inode *inode;
  const struct super_block *sb;
  unsigned long ino;
};

struct av_exec_ident {
  struct hlist_node node;
  struct rcu_head rcu;
  struct pid *tgid;              /* counted; put in exec_ident_free_rcu() */
  struct av_exec_file_id active; /* the image the process is running.
                                  * Immutable once published - a commit
                                  * publishes a new node instead. */
  struct av_exec_file_id staged; /* the exec in flight, written and read
                                  * only under exec_ident_lock */
  bool has_active;
  bool has_staged;
};

#define EXEC_IDENT_BITS 12
/* One ~100-byte node per live process that has exec'd since load. A
 * full table is first swept for dead thread groups inline; if it is
 * still full, a new process's exec is not recorded (its self-delete is
 * then missed) and a warning says so. 65536 live processes is above
 * any realistic system and costs ~6.5 MiB at most. */
#define MAX_EXEC_IDENTS 65536
static DEFINE_HASHTABLE(exec_ident_table, EXEC_IDENT_BITS);
/* Raw, not spinlock_t: stage and commit take it from kprobe pre-handlers
 * (atomic context, IRQs off). On PREEMPT_RT spinlock_t is a sleeping
 * lock, which is invalid there. Nothing under it sleeps or allocates. */
static DEFINE_RAW_SPINLOCK(exec_ident_lock);
static unsigned int exec_ident_count; /* under exec_ident_lock */

static void exec_ident_free_rcu(struct rcu_head *rcu) {
  struct av_exec_ident *n = container_of(rcu, struct av_exec_ident, rcu);

  /* RCU callback context: put_pid() is fine here, the kernel's own
   * delayed_put_pid() does the same. Dropping the reference only after
   * the grace period means a reader still walking this node can never
   * see its tgid pointer freed and reused for the reader's own pid. */
  put_pid(n->tgid);
  kfree(n);
}

static void exec_ident_file_id(const struct file *file,
                               struct av_exec_file_id *id) {
  const struct dentry *dentry = file->f_path.dentry;
  const struct inode *inode = d_inode(dentry);

  id->dentry = dentry;
  id->inode = inode;
  id->sb = dentry->d_sb;
  id->ino = inode ? inode->i_ino : 0;
}

/* exec_ident_lock held. */
static struct av_exec_ident *exec_ident_find_locked(struct pid *tgid) {
  struct av_exec_ident *n;

  hash_for_each_possible(exec_ident_table, n, node, (unsigned long)tgid)
    if (n->tgid == tgid)
      return n;
  return NULL;
}

/* exec_ident_lock held. Unpublishes `n` and frees it after a grace
 * period. */
static void exec_ident_drop_locked(struct av_exec_ident *n) {
  hash_del_rcu(&n->node);
  exec_ident_count--;
  call_rcu(&n->rcu, exec_ident_free_rcu);
}

/* exec_ident_lock and rcu_read_lock() held (pid_task() needs the
 * latter). */
static unsigned int exec_ident_sweep_dead_locked(void) {
  struct av_exec_ident *n;
  struct hlist_node *tmp;
  unsigned int removed = 0;
  int bkt;

  hash_for_each_safe(exec_ident_table, bkt, tmp, n, node) {
    if (!pid_task(n->tgid, PIDTYPE_TGID)) {
      /* cppcheck-suppress uninitvar
       * False positive: cppcheck can't expand hash_for_each_safe(),
       * which always points n at a real table entry before this runs. */
      exec_ident_drop_locked(n);
      removed++;
    }
  }
  return removed;
}

/* GC: drop identities of thread groups that have exited. */
static unsigned int exec_ident_sweep_dead(void) {
  unsigned long flags;
  unsigned int removed;

  rcu_read_lock();
  raw_spin_lock_irqsave(&exec_ident_lock, flags);
  removed = exec_ident_sweep_dead_locked();
  raw_spin_unlock_irqrestore(&exec_ident_lock, flags);
  rcu_read_unlock();
  return removed;
}

void av_behavior_exec_ident_stage(const struct file *file) {
  struct pid *tgid = task_tgid(current);
  struct av_exec_ident *n, *fresh;
  struct av_exec_file_id id;
  unsigned long flags;
  bool full = false;

  if (!file)
    return;
  exec_ident_file_id(file, &id);
  /* Allocated before the lock, used only when this thread group has no
   * node yet (its first exec since load). */
  fresh = kzalloc(sizeof(*fresh), GFP_ATOMIC);

  rcu_read_lock();
  raw_spin_lock_irqsave(&exec_ident_lock, flags);
  n = exec_ident_find_locked(tgid);
  if (n) {
    /* Not visible to readers - see the struct. */
    n->staged = id;
    n->has_staged = true;
  } else if (fresh) {
    if (exec_ident_count >= MAX_EXEC_IDENTS)
      exec_ident_sweep_dead_locked();
    if (exec_ident_count >= MAX_EXEC_IDENTS) {
      full = true;
    } else {
      fresh->tgid = get_pid(tgid);
      fresh->staged = id;
      fresh->has_staged = true;
      hash_add_rcu(exec_ident_table, &fresh->node, (unsigned long)tgid);
      exec_ident_count++;
      fresh = NULL;
    }
  }
  raw_spin_unlock_irqrestore(&exec_ident_lock, flags);
  rcu_read_unlock();

  kfree(fresh);
  if (full)
    pr_warn_ratelimited("kernel-av: event=skip reason=exec-ident-table-full "
                        "pid=%d\n",
                        pid_nr(tgid));
}

void av_behavior_exec_ident_commit(void) {
  struct pid *tgid = task_tgid(current);
  struct av_exec_ident *n, *next;
  unsigned long flags;

  /* The replacement is allocated before the lock; it is only needed
   * when something is staged, which is nearly always true here. */
  next = kzalloc(sizeof(*next), GFP_ATOMIC);

  raw_spin_lock_irqsave(&exec_ident_lock, flags);
  n = exec_ident_find_locked(tgid);
  if (n && n->has_staged) {
    if (next) {
      next->tgid = get_pid(tgid);
      next->active = n->staged;
      next->has_active = true;
      hlist_replace_rcu(&n->node, &next->node);
      call_rcu(&n->rcu, exec_ident_free_rcu);
      next = NULL;
    } else {
      /* Cannot publish the new image's identity, and the old one no
       * longer describes what this process runs: forget both. */
      exec_ident_drop_locked(n);
    }
  }
  raw_spin_unlock_irqrestore(&exec_ident_lock, flags);

  kfree(next);
}

bool av_behavior_exec_ident_match(const struct dentry *dentry) {
  const struct pid *tgid = task_tgid(current);
  const struct inode *inode = d_inode(dentry);
  const struct av_exec_ident *n;
  bool match = false;

  if (!inode)
    return false;
  rcu_read_lock();
  hash_for_each_possible_rcu(exec_ident_table, n, node, (unsigned long)tgid) {
    /* cppcheck-suppress uninitvar
     * False positive: cppcheck can't expand hash_for_each_possible_rcu(),
     * which assigns n before running the body. */
    if (n->tgid != tgid)
      continue;
    match = n->has_active && n->active.dentry == dentry &&
            n->active.inode == inode && n->active.sb == dentry->d_sb &&
            n->active.ino == inode->i_ino;
    break;
  }
  rcu_read_unlock();
  return match;
}

void av_behavior_report_self_delete(pid_t pid, const struct dentry *cookie,
                                    char *path, size_t path_len,
                                    bool overwrite, struct pid *target_pid) {
  const struct av_behavior_entry *e;

  /* The exec worker's d_path() is the better name to log (absolute,
   * through this process's own mounts) when it has been recorded for
   * this same file; otherwise keep main.c's filesystem-relative
   * dentry_path_raw() rendering. The exec worker runs asynchronously,
   * so an image deleted right after exec may not be recorded yet. */
  mutex_lock(&behavior_lock);
  e = find_entry(pid);
  if (e && e->exec_dentry == cookie && e->exec_path[0] == '/')
    strscpy(path, e->exec_path, path_len);
  mutex_unlock(&behavior_lock);

  kill_with_reason(target_pid, path,
                   overwrite
                       ? "self-overwriting binary (possible dropper/backdoor)"
                       : "self-deleting binary (possible dropper/backdoor)");
}

void av_behavior_check_rename(pid_t pid, const char *oldpath,
                              const char *newpath, const char *old_outside,
                              const char *new_outside,
                              struct pid *target_pid) {
  struct av_behavior_entry *e;
  const char *logged_old = oldpath;
  const char *logged = newpath;
  enum av_path_class cls, outside = AV_PATH_NORMAL;
  bool rapid = false;

  /* Sensitive-path check applies to either end - renaming FROM a
   * sensitive path (e.g. relocating /etc/shadow out from under the
   * system) or TO one (e.g. clobbering /etc/passwd via rename) are
   * both worth flagging, and neither direction is really "safer"
   * than the other. Computed unconditionally, and NOT folded into the
   * pseudo-fs skip below: an early return on "either end is pseudo-fs"
   * would let a rename like `mv /dev/shm/x /etc/shadow` suppress
   * detection of the genuinely sensitive newpath just because oldpath
   * happened to match /dev/ - the two paths are independent, and a
   * pseudo-fs match on one end says nothing about the other end. */
  cls = max(classify_path(oldpath), classify_path(newpath));

  /* The names seen from outside a chroot count for this check only. The
   * exclusions below must not see them: a chroot under a "/.cache/"
   * directory would exempt every rename made inside it. */
  if (old_outside)
    outside = classify_path(old_outside);
  if (new_outside)
    outside = max(outside, classify_path(new_outside));
  if (outside > cls) {
    cls = outside;
    if (old_outside)
      logged_old = old_outside;
    if (new_outside)
      logged = new_outside;
  }

  /* Pseudo-filesystem/device paths never count toward the volume-based
   * heuristic - same reasoning as av_behavior_check_openat. Checked on
   * BOTH ends: a rename touching /proc, /sys, or /dev on either side
   * isn't a meaningful signal for that heuristic. This only gates the
   * rapid-rename counter below, never the sensitive-path check above. */
  if (is_extension_append_rename(oldpath, newpath)) {
    mutex_lock(&behavior_lock);
    e = get_or_create_entry(pid);
    if (e && !e->trusted && !path_is_pseudo_fs(oldpath) &&
        !path_is_pseudo_fs(newpath) && !path_is_rapid_write_noise(oldpath) &&
        !path_is_rapid_write_noise(newpath)) {
      /* Same true-sliding-window + distinct-source-file dedup pattern
       * as av_behavior_check_openat's write-open counter, just with
       * its own independent ring-buffer fields - see the struct
       * comment. Trust and cache/journal-shaped-path exemptions are
       * identical too: they skip ONLY this volume-based signal, the
       * sensitive-path check above still applies regardless. */
      u32 path_hash = full_name_hash(NULL, oldpath, strlen(oldpath));
      unsigned int in_window = sliding_window_note(
          path_hash, jiffies, (unsigned int)rename_window_ms,
          e->recent_rename_hashes,
          e->recent_rename_jiffies, MAX_TRACKED_RENAMES,
          &e->recent_rename_next, &e->recent_rename_filled);

      if (in_window > (unsigned int)rename_threshold)
        rapid = true;
    }
    mutex_unlock(&behavior_lock);
  }

  /* A log-only path still counts toward the rename heuristic. */
  if (cls == AV_PATH_LOG)
    log_sensitive(target_pid, logged_old, logged,
                  "rename involving sensitive path");

  if (cls == AV_PATH_KILL)
    kill_with_reason(target_pid, logged, "rename involving sensitive path");
  else if (rapid)
    kill_with_reason(
        target_pid, newpath,
        "rapid extension-append renames (possible ransomware encryption pass)");
}

int av_behavior_init(void) {
  int ret;

  /* Load-time tunable validation (issue #14) - same reset-to-default
   * with-a-warning contract as av_wq_max_active in main.c, so a typo
   * in modprobe.d can never load the module with a dead heuristic
   * (a threshold above the ring capacity it is counted in could never
   * trip) or a trip-on-first-event one (a non-positive threshold or
   * window). */
  if (write_open_window_ms < WRITE_OPEN_WINDOW_MS_MIN ||
      write_open_window_ms > WRITE_OPEN_WINDOW_MS_MAX) {
    pr_warn("kernel-av: write_open_window_ms=%d out of range [%d,%d], "
            "using default %d\n",
            write_open_window_ms, WRITE_OPEN_WINDOW_MS_MIN,
            WRITE_OPEN_WINDOW_MS_MAX, WRITE_OPEN_WINDOW_MS_DEFAULT);
    write_open_window_ms = WRITE_OPEN_WINDOW_MS_DEFAULT;
  }
  if (write_open_threshold < WRITE_OPEN_THRESHOLD_MIN ||
      write_open_threshold > WRITE_OPEN_THRESHOLD_MAX) {
    pr_warn("kernel-av: write_open_threshold=%d out of range [%d,%d], "
            "using default %d\n",
            write_open_threshold, WRITE_OPEN_THRESHOLD_MIN,
            WRITE_OPEN_THRESHOLD_MAX, WRITE_OPEN_THRESHOLD_DEFAULT);
    write_open_threshold = WRITE_OPEN_THRESHOLD_DEFAULT;
  }
  if (rename_window_ms < RENAME_WINDOW_MS_MIN ||
      rename_window_ms > RENAME_WINDOW_MS_MAX) {
    pr_warn("kernel-av: rename_window_ms=%d out of range [%d,%d], "
            "using default %d\n",
            rename_window_ms, RENAME_WINDOW_MS_MIN, RENAME_WINDOW_MS_MAX,
            RENAME_WINDOW_MS_DEFAULT);
    rename_window_ms = RENAME_WINDOW_MS_DEFAULT;
  }
  if (rename_threshold < RENAME_THRESHOLD_MIN ||
      rename_threshold > RENAME_THRESHOLD_MAX) {
    pr_warn("kernel-av: rename_threshold=%d out of range [%d,%d], "
            "using default %d\n",
            rename_threshold, RENAME_THRESHOLD_MIN, RENAME_THRESHOLD_MAX,
            RENAME_THRESHOLD_DEFAULT);
    rename_threshold = RENAME_THRESHOLD_DEFAULT;
  }
  hash_init(behavior_table);
  hash_init(trust_table);
  hash_init(protected_table);
  hash_init(sensitive_table);

  ret = av_behavior_trust_proc_init();
  if (ret)
    return ret;

  ret = av_behavior_protect_proc_init();
  if (ret) {
    av_behavior_trust_proc_exit();
    return ret;
  }

  ret = av_behavior_sensitive_proc_init();
  if (ret) {
    av_behavior_protect_proc_exit();
    av_behavior_trust_proc_exit();
    return ret;
  }

  ret = sensitive_defaults_proc_init();
  if (ret) {
    av_behavior_sensitive_proc_exit();
    av_behavior_protect_proc_exit();
    av_behavior_trust_proc_exit();
    return ret;
  }

  /* Seeded AFTER the /proc entry exists so an operator racing to
   * `avctl sensitive list` right at insmod cannot observe an empty
   * list. sensitive_seed_defaults() only issues per-entry warnings on
   * failure (see its comment) and never returns an error, so init
   * itself cannot fail here. */
  sensitive_seed_defaults();

  behavior_gc_wq = alloc_workqueue("kernel_av_behavior_gc", WQ_UNBOUND, 0);
  if (!behavior_gc_wq) {
    /* Cleanup mirrors the init order above in reverse: the sensitive
     * table's own entries are freed by sensitive_table_destroy() so a
     * seeded-then-init-failed path doesn't leak them. */
    sensitive_defaults_proc_exit();
    av_behavior_sensitive_proc_exit();
    sensitive_table_destroy();
    av_behavior_protect_proc_exit();
    av_behavior_trust_proc_exit();
    return -ENOMEM;
  }

  INIT_DELAYED_WORK(&behavior_gc_work, behavior_gc_fn);
  queue_delayed_work(behavior_gc_wq, &behavior_gc_work,
                     msecs_to_jiffies(GC_INTERVAL_MS));
  return 0;
}

void av_behavior_exit(void) {
  struct av_behavior_entry *e;
  struct hlist_node *tmp;
  int bkt;

  /* _sync so no gc_fn invocation can still be running (or queued to
   * run) once we start tearing down and freeing entries below. */
  cancel_delayed_work_sync(&behavior_gc_work);
  if (behavior_gc_wq) {
    destroy_workqueue(behavior_gc_wq);
    behavior_gc_wq = NULL;
  }

  mutex_lock(&behavior_lock);
  hash_for_each_safe(behavior_table, bkt, tmp, e, node) {
    hash_del(&e->node);
    kfree(e);
  }
  mutex_unlock(&behavior_lock);

  sensitive_defaults_proc_exit();
  av_behavior_sensitive_proc_exit();
  sensitive_table_destroy();

  /* The kprobes that read and write exec_ident_table are unregistered
   * before this runs (av_exit()), so nothing else touches it. The
   * rcu_barrier() waits for every queued exec_ident_free_rcu() - module
   * text - to have run before the module can be freed. */
  {
    struct av_exec_ident *n;
    unsigned long flags;

    raw_spin_lock_irqsave(&exec_ident_lock, flags);
    hash_for_each_safe(exec_ident_table, bkt, tmp, n, node) {
      /* cppcheck-suppress uninitvar
       * Same false positive as in exec_ident_sweep_dead_locked(). */
      exec_ident_drop_locked(n);
    }
    raw_spin_unlock_irqrestore(&exec_ident_lock, flags);
    rcu_barrier();
  }

  av_behavior_protect_proc_exit();
  protected_table_destroy();
  av_behavior_trust_proc_exit();
  trust_table_destroy();
}
