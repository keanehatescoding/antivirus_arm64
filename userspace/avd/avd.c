/*
 * avd.c - userspace daemon: registers with the av kernel module over
 * Generic Netlink, receives scan requests, and replies with a verdict
 * based on YARA rule matching and fuzzy-hash similarity against the
 * file at the given path.
 *
 * v0.3.0: netlink plumbing + YARA rule matching (rules directory)
 * v0.7.0: fuzzy hashing (ssdeep/libfuzzy) - runs when no YARA rule
 *         matched, comparing the file's fuzzy hash against a corpus
 *         of known-bad hashes (default: ./corpus/fuzzy_hashes.txt,
 *         override with argv[2] or AVD_CORPUS_FILE). Catches
 *         near-identical variants that would evade exact hash
 *         matching (av/sigtable.c) entirely - verified in this
 *         sandbox: a file with a few bytes appended scores 100
 *         similarity against the original, while an unrelated file
 *         scores 0.
 * v1.0.0-merge: quarantine (on any MALICIOUS verdict, the file is
 *         moved to /var/lib/av-quarantine/ and chmod 0000'd - see
 *         quarantine_file() below) and an `override` meta tier on top
 *         of the v0.9.1 scoring system - a small set of rules convict
 *         on their own regardless of aggregate score. Added after
 *         discovering the pure-additive scoring model let the
 *         v0.9.0 entropy-dilution evasion finding through the WHOLE
 *         pipeline once Entry_Point_Outside_Text's weight was reduced
 *         - see elf_analysis.yar and docs/evasion-findings.md.
 *         SCOPE LIMIT: quarantine only covers detections that go
 *         through avd (YARA, heuristics, fuzzy hash) - kernel-only
 *         detections (exact signature match, behavioral heuristics)
 *         still only kill, since file rename/unlink from KERNEL space
 *         needs vfs_rename()/vfs_unlink(), genuinely risky and
 *         version-fragile kernel API territory. Userspace rename()/
 *         chmod() has none of that risk.
 * (post-v1.0.0): TLSH as a second fuzzy-hash algorithm alongside
 *         ssdeep - runs when ssdeep didn't match either (default:
 *         ./corpus/tlsh_hashes.txt, override with argv[4] or
 *         AVD_TLSH_CORPUS_FILE). Complementary, not redundant: the two
 *         algorithms fingerprint files differently, so this is real
 *         defense in depth, not the same check twice - see
 *         check_tlsh_corpus()'s comment. TLSH itself is vendored, pure
 *         C, in tlsh_core.{h,c} (a from-scratch port of upstream
 *         trendmicro/tlsh's algorithm, not a system library binding -
 *         upstream's only public API is a C++ class with no external
 *         "C" surface, which is why this used to need a small C++
 *         shim; that dependency is gone). tlsh_shim.{h,c} is now just
 *         the small plain-C bridge from that core algorithm to this
 *         file's fd-hashing/corpus-comparison usage. See tlsh_shim.h
 *         and tlsh_core.h for the full story.
 *
 * Compile-verified against real libnl-genl-3.0, libyara, and libfuzzy
 * headers (clean build, -Wall -Wextra, no warnings; TLSH has no
 * external header/library dependency at all anymore). The YARA rules
 * and fuzzy-hash comparison logic (both ssdeep and TLSH) were verified
 * against real samples (see README testing sections) using the exact
 * scan/compare patterns used here. NOT yet runtime-tested end-to-end
 * against the actual kernel module together with this - see
 * docs/netlink-protocol.md and the top-level README's netlink testing
 * section.
 *
 * Dependencies (Arch/CachyOS):  sudo pacman -S libnl yara ssdeep
 * Dependencies (Debian/Ubuntu): sudo apt install libnl-genl-3-dev libyara-dev
 * libfuzzy-dev
 * (TLSH fuzzy hashing is vendored pure C - no libtlsh/libtlsh-dev
 * package needed.)
 *
 * See docs/netlink-protocol.md for the full protocol design.
 *
 * (post-v1.0.0, GUI backend): a Unix domain control socket
 * (AVD_CONTROL_SOCK_PATH) for the avctl/GUI management path - status,
 * recent verdict history, quarantine list/restore/delete, and
 * on-demand scan. Separate from the kernel netlink channel above;
 * see docs/avd-socket-protocol.md for the wire protocol and
 * docs/netlink-protocol.md for why this couldn't just reuse that
 * channel (kernel-initiated only, CAP_NET_ADMIN, single daemon slot).
 */

/* struct ucred (SO_PEERCRED) is only visible with _GNU_SOURCE defined
 * before any system header pulls in <bits/socket.h> - must come first. */
#define _GNU_SOURCE

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <netlink/genl/ctrl.h>
#include <netlink/genl/genl.h>
#include <netlink/netlink.h>

#include <fuzzy.h>
#include <yara.h>

#include "../../av/netlink_proto.h"
#include "sha256.h"
#include "tlsh_shim.h"
#include "wire_escape.h"
#include "control_parse.h"
#include "scanproc_harden.h"
#include "daemon_caps.h"
#include "daemon_filter.h"
#include <pwd.h>
#include <poll.h>

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000 /* glibc's plain <fcntl.h> doesn't define this
                              * (only <linux/fcntl.h> does, which risks
                              * conflicting struct/macro redefinitions if
                              * included alongside <fcntl.h> on some glibc
                              * versions) - the value itself is kernel UAPI,
                              * ABI-stable, safe to hardcode. Used by
                              * quarantine_file()'s linkat() call below. */
#endif

#define DEFAULT_RULES_DIR "rules"
#define DEFAULT_CORPUS_FILE "corpus/fuzzy_hashes.txt"
#define DEFAULT_TLSH_CORPUS_FILE "corpus/tlsh_hashes.txt"
#define DEFAULT_QUARANTINE_DIR "/var/lib/av-quarantine"
/* Matches packaging/avd.service's RuntimeDirectory=avd, which systemd
 * creates/cleans as /run/avd for us. Overridable (argv[5] or
 * AVD_SOCK_PATH) mainly for tests/manual runs outside systemd - see
 * ensure_parent_dir()'s use in start_control_socket() for the
 * non-systemd case, where avd creates the directory itself. */
#define DEFAULT_CONTROL_SOCK_PATH "/run/avd/control.sock"
/* Bounds one control-socket request/response line - generous enough
 * for a full PATH_MAX path plus the small fixed fields alongside it
 * (see docs/avd-socket-protocol.md). Defense in depth, same posture as
 * av_policy's maxlen fields below: nothing legitimate needs more than
 * this, so reject rather than silently truncate. */
#define AVD_SOCK_LINE_MAX (PATH_MAX + 256)
/* Bounds one QUARANTINE LIST / VERDICTS row: two PATH_MAX-sized fields at
 * most (id + original_path) plus the small fixed fields alongside them
 * (timestamps, 64-char sha256, rule name, tabs/NUL) - times
 * WIRE_ESCAPE_MAX_EXPANSION, because both path-sized fields are
 * percent-escaped on emit (see wire_escape.h: a hostile basename can
 * force every byte to triple). Named so the headroom is a documented
 * bound, not a magic buffer size. */
#define AVD_ROW_MAX (PATH_MAX * 2 * WIRE_ESCAPE_MAX_EXPANSION + 256)
/* Bounds one escaped path-sized field on the wire: a full PATH_MAX
 * path, every byte escaped. */
#define AVD_ESCAPED_PATH_MAX (PATH_MAX * WIRE_ESCAPE_MAX_EXPANSION)
/* Caps how many control-socket connections avd will service at once -
 * the socket is 0666 (see start_control_socket()'s comment), so
 * without this any local user could open connections without limit,
 * each spawning its own detached thread, and exhaust the daemon's
 * threads/fds. Deliberately generous relative to real concurrent
 * avctl/GUI usage (a handful at most) rather than tightly tuned. */
#define AVD_CONTROL_MAX_CONNS 32
/* Caps how many of AVD_CONTROL_MAX_CONNS's slots a single uid may hold at
 * once. Without this, the global cap alone doesn't stop one unprivileged
 * local user from opening AVD_CONTROL_MAX_CONNS connections and sitting on
 * them for AVD_CONTROL_RECV_TIMEOUT_SECS each (repeating indefinitely) -
 * every *other* user's avctl/GUI use gets "too many concurrent control
 * connections" for as long as that lasts, on a 0666 socket every local user
 * can reach. A quarter of the global cap is generous for one user's real
 * concurrent avctl/GUI usage while leaving room for others. */
#define AVD_CONTROL_MAX_CONNS_PER_UID (AVD_CONTROL_MAX_CONNS / 4)
/* Caps how many control-socket SCAN commands may run at once, separately
 * from AVD_CONTROL_MAX_CONNS. SCAN is the one control verb that runs
 * perform_scan() (bounded by avd_scan_timeout_secs, not
 * AVD_CONTROL_RECV_TIMEOUT_SECS) directly on its own connection's thread
 * rather than sharing the kernel-triggered scan queue's worker pool - see
 * docs/avd-socket-protocol.md's SCAN section. Without a cap of its own, a
 * root-authenticated client issuing AVD_CONTROL_MAX_CONNS concurrent SCANs
 * would occupy every control connection slot for up to avd_scan_timeout_secs
 * each, starving ordinary STATUS/VERDICTS/QUARANTINE LIST use by every
 * other local user for that whole window - left well under
 * AVD_CONTROL_MAX_CONNS so those verbs always have room regardless of how
 * many SCANs are in flight. */
#define AVD_CONTROL_MAX_SCAN_CONNS 4
/* Bounded, in-memory, ring-buffered verdict history for the control
 * socket's VERDICTS command - deliberately NOT persisted to disk (lost
 * on daemon restart). This is an explicit, documented limitation, not
 * an oversight - see docs/avd-socket-protocol.md's "Known limitations"
 * section: it matches this codebase's existing convention that
 * kernel/avd runtime state is memory-only unless a save/load mechanism
 * was added as its own deliberate feature (see avctl's save/load). */
#define AVD_VERDICT_HISTORY_MAX 500
#define SCAN_TIMEOUT_SECS 10
/* Bounds for the AVD_SCAN_TIMEOUT_SECS override below. 0 is deliberately
 * excluded: YARA treats a timeout of 0 as "no timeout", so allowing it
 * would turn a typo into an unbounded scan holding a responder (and,
 * on the fanotify path, a suspended exec) indefinitely. The upper bound
 * is the compiled-in default rather than an arbitrary large value:
 * lengthening the budget past it breaks the two timeout invariants
 * tuned around ~10s elsewhere - av/main.c's daemon_timeout_ms (default
 * 12000ms, "a couple seconds of headroom over avd's real worst case",
 * whose own comment warns the verdict-race returns if the kernel wait
 * expires first) and userspace/avctl/avctl.c's
 * AVCTL_CONTROL_SLOW_TIMEOUT_SECS (30s client-side SCAN budget).
 * Shortening is always safe (verdicts only arrive earlier);
 * lengthening needs those raised in step, so the tunable only goes
 * down. */
#define AVD_SCAN_TIMEOUT_MIN 1
#define AVD_SCAN_TIMEOUT_MAX SCAN_TIMEOUT_SECS

/* Cap on what check_fuzzy_corpus()/check_tlsh_corpus() will read, and on
 * the YARA stage's scan mapping in perform_scan() (capped at this same
 * value via yr_rules_scan_mem(), on top of the avd_scan_timeout_secs
 * timeout). libfuzzy's fuzzy_hash_file() and av_tlsh_hash_fd() have no
 * equivalent of their own and read to EOF with nothing else stopping
 * them. Only avd_scan_threads (default
 * AVD_SCAN_THREADS_DEFAULT) workers exist, so a handful of very large
 * files - kernel-triggered or a control-socket SCAN - can tie up the
 * whole pool for as long as the read takes; kernel-side scans then
 * queue past avd_scan_queue_max and fail open. Same 256MB value as
 * the kernel side's max_hash_file_size default (av/main.c) for consistency,
 * though the two caps guard unrelated code paths. */
#define MAX_FUZZY_TLSH_FILE_SIZE (256 * 1024 * 1024)
/* Aggregate bound on the YARA stage's private snapshot copies in
 * perform_scan() (see the size gate there). One snapshot can reach
 * MAX_FUZZY_TLSH_FILE_SIZE, and scan workers run concurrently -
 * 8 by default, up to AVD_SCAN_THREADS_MAX (256), plus
 * control-socket and fanotify-responder scans - so uncapped bursts of
 * near-cap files could stack ~2 GiB or more of private anonymous
 * memory by default and far more at raised thread counts (the old
 * scan_fd path mmap'd page-cache-backed pages instead, far cheaper).
 * Typical scans are kilobytes and barely touch this; only concurrent
 * near-cap snapshots contend. An over-budget scan skips YARA as
 * incomplete and still runs fuzzy/TLSH, same as the size-gate skip. */
#define YARA_SNAPSHOT_BUDGET_BYTES (512 * 1024 * 1024)
#define MALICIOUS_SCORE_THRESHOLD 100
/* handle_scan_request() (YARA scan, up to avd_scan_timeout_secs, plus the
 * fuzzy-hash pass) used to run synchronously inside msg_handler(),
 * called directly from the single nl_recvmsgs_default() loop in
 * main(). A second SCAN_REQUEST arriving while a scan was in
 * progress got no verdict at all until the first one finished - the
 * kernel side's own DAEMON_TIMEOUT_MS would then fire and fail open,
 * so any burst of concurrent execs (or an attacker deliberately
 * racing many at once) silently dropped detection to zero for
 * everything but the first. Fixed by moving the scan itself onto a
 * worker pool (avd_scan_threads workers, default/compile-time-fallback
 * AVD_SCAN_THREADS_DEFAULT) fed by a bounded queue (capacity
 * avd_scan_queue_max, default AVD_SCAN_QUEUE_MAX_DEFAULT) -
 * msg_handler() now only copies the request and enqueues it, keeping
 * the netlink recv loop free to keep accepting new requests while
 * scans run in parallel.
 *
 * Both pool sizes are runtime-tunable via the AVD_SCAN_THREADS/
 * AVD_SCAN_QUEUE_MAX environment variables (see parse_tunable_env() in
 * main()) rather than fixed at compile time - operators can raise
 * scan concurrency (more CPU cores, a bigger exec/open burst to
 * absorb) or lower it (constrained/embedded deployment) without a
 * rebuild. Clamped to [AVD_SCAN_THREADS_MIN, AVD_SCAN_THREADS_MAX] /
 * [AVD_SCAN_QUEUE_MIN, AVD_SCAN_QUEUE_MAX_MAX] - an unbounded operator
 * value would otherwise size a calloc()/pthread_create() loop (worker
 * count) or a producer/consumer backlog (queue depth) directly off an
 * environment variable. */
#define AVD_SCAN_THREADS_DEFAULT 8
#define AVD_SCAN_THREADS_MIN 1
#define AVD_SCAN_THREADS_MAX 256
#define AVD_SCAN_QUEUE_MAX_DEFAULT 256
#define AVD_SCAN_QUEUE_MIN 1
#define AVD_SCAN_QUEUE_MAX_MAX 65536
/* send_verdict()'s retry budget for a send that comes back EAGAIN,
 * which it can once main() makes the netlink socket non-blocking - see
 * that loop's comment, and send_verdict()'s own for why this is
 * defensive rather than a path anything is expected to take.
 *
 * 4 attempts with a wait between them caps the delay at 75 ms, well
 * inside the kernel's smallest daemon_timeout_ms (1 s,
 * DAEMON_TIMEOUT_MS_MIN in av/main.c), so a retried verdict still
 * lands before the kernel gives up and fails open. Not tunable: the
 * ceiling that makes it safe is the module's, not the operator's. */
#define AVD_NL_SEND_RETRIES 4
#define AVD_NL_SEND_RETRY_MS 25
/* Sum of every matching rule's `weight` meta (see the .yar files under rules/)
 * has to clear this before avd convicts. Added after real testing killed
 * /usr/bin/zsh, /bin/sh, and /usr/bin/uwsm - all legitimate binaries that each
 * matched exactly one low/medium-confidence rule. Any single weak import
 * heuristic (weight 5-15) or even a "verified" structural rule alone (weight
 * 30-55) now stays below threshold; conviction requires corroboration across
 * rules, which is what the documented real UPX-packed test sample actually
 * produces (No_Section_Headers + Entry_Point_Outside_Text +
 * High_Overall_Entropy firing together comfortably clears this). */
#define FUZZY_MATCH_THRESHOLD                                                  \
  60 /* 0-100; see corpus/fuzzy_hashes.txt                                     \
      * and the README's v0.7.0 testing                                        \
      * section for how this was picked -                                      \
      * a starting point, not a final tuned                                    \
      * value, and worth revisiting once                                       \
      * you have a real sample corpus. */
/* TLSH's totalDiff() is a DISTANCE, not a similarity score - the
 * OPPOSITE direction from FUZZY_MATCH_THRESHOLD above (lower diff
 * means MORE similar; 0 = identical). Calibrated against real
 * samples the same way FUZZY_MATCH_THRESHOLD was: a small compiled
 * test binary vs. that same binary with a few trailing bytes appended
 * (the near-identical-variant case this whole feature exists to
 * catch) measured diff=10; an unrelated small binary measured
 * diff=43. 30 sits with real margin on both sides of that gap - a
 * starting point, not a final tuned value, same caveat as
 * FUZZY_MATCH_THRESHOLD. See the README's TLSH testing section for
 * the exact repro. */
#define TLSH_MATCH_MAX_DIFF 30

struct fuzzy_corpus_entry {
  char hash[FUZZY_MAX_RESULT];
  char name[128];
};

/* Hash field NOT compile-time sized off av_tlsh_hash_maxlen() -
 * avd.c never includes tlsh_core.h itself (see tlsh_shim.h), so it has
 * no compile-time knowledge of the vendored TLSH implementation's
 * exact digest length (TLSH_DIGEST_HEXLEN, tlsh_core.h - currently a
 * fixed 70 hex chars for the BUCKETS_128/CHECKSUM_1B config this
 * project implements, see tlsh_core.h). AV_TLSH_HASH_BUFSZ below is a
 * fixed, generously-sized upper bound - this MUST stay >=
 * av_tlsh_hash_maxlen() + 1, checked at runtime in load_tlsh_corpus()
 * below rather than assumed to match forever. */
#define AV_TLSH_HASH_BUFSZ 200

struct tlsh_corpus_entry {
  char hash[AV_TLSH_HASH_BUFSZ];
  char name[128];
};

static struct fuzzy_corpus_entry *fuzzy_corpus;
static size_t fuzzy_corpus_count;
static struct tlsh_corpus_entry *tlsh_corpus;
static size_t tlsh_corpus_count;
static const char *quarantine_dir = DEFAULT_QUARANTINE_DIR;

static struct nl_sock *sock;
static int family_id;
/* Written by handle_sigint() and by main(), read by main()'s receive
 * loop and by control_accept_main() on its own thread - so it needs to
 * be a lock-free atomic rather than volatile sig_atomic_t, which only
 * covers the signal-handler half of that. Lock-free is what makes the
 * accesses async-signal-safe; the static assert keeps a build where
 * atomic_int is emulated with a lock from compiling a handler that
 * could deadlock against the code it interrupted. */
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "running must be lock-free");
static atomic_int running = 1;
static YR_RULES *compiled_rules;
/* Hardened mode: what the workers load them and the corpora from, see
 * rules_load_isolated(). NULL if this process loaded them itself. */
static const uint8_t *rules_img;
static size_t rules_img_len;

/* Runtime-tunable pool sizes - see AVD_SCAN_THREADS_DEFAULT's comment
 * above and parse_tunable_env() below. Set once in main() before any
 * worker thread or the netlink recv loop starts, read-only from
 * every other thread from then on - same "populated once at startup,
 * read-only after" reasoning as compiled_rules/fuzzy_corpus below, so
 * no lock guards them. */
static int avd_scan_threads = AVD_SCAN_THREADS_DEFAULT;
static int avd_scan_queue_max = AVD_SCAN_QUEUE_MAX_DEFAULT;
/* YARA budget per scan, in seconds (YARA's own unit - verified: a scan
 * needing ~1.35s returns ERROR_SCAN_TIMEOUT under timeout=1 and runs
 * to completion under timeout=0, which disables the limit entirely).
 * Lowered at runtime via AVD_SCAN_TIMEOUT_SECS (range 1..default -
 * raising past the default would break av/main.c's daemon_timeout_ms
 * and avctl's slow-verb budget, so the tunable only goes down; see
 * AVD_SCAN_TIMEOUT_MAX's comment). Set once in main() before any
 * worker or responder thread exists, read-only after - same
 * discipline as avd_scan_threads above. */
static int avd_scan_timeout_secs = SCAN_TIMEOUT_SECS;
/* Scan worker processes - see "Scan worker processes" above scan_dispatch();
 * 0 keeps scanning in the daemon. */
static int avd_scan_procs = 0;
/* AVD_SCAN_PROCS_HARDEN=1: workers drop to an unprivileged uid, lose every
 * capability and run under a seccomp allowlist (scanproc_harden.h, #102). */
static int avd_scan_procs_harden = 0;
/* With AVD_SCAN_PROCS_HARDEN=1 the daemon also reduces its own
 * capabilities (daemon_caps.h, #102): every thread to DC_KEEP as its
 * first action, the main thread after its last privileged step. Set once
 * in main() before any thread exists, read-only after. */
static bool avd_caps_reduce = false;
/* ...and ends start-up by putting a system call filter on every thread
 * (daemon_filter.h). AVD_DAEMON_SECCOMP=log: log what it would refuse
 * instead of dying on it. */
static bool daemon_filter_log = false;
/* Made before the filter, which allows connect() on this descriptor only:
 * the shutdown path's wake-up of the control thread. -1 without one. */
static int control_wake_fd = -1;

/* First statement of every thread avd starts. Capabilities are per
 * thread, so a thread that skipped this would keep whatever its creator
 * held - for threads started before the main thread's own reduction,
 * full root. dc_preflight() in main() already showed this can succeed,
 * so a failure here is a bug: exit rather than run a thread with more
 * privilege than the hardened daemon promises. */
static void avd_thread_reduce_caps(const char *who) {
  if (!avd_caps_reduce)
    return;
  if (dc_apply(DC_KEEP) != 0) {
    fprintf(stderr,
            "avd: %s thread could not reduce its capabilities: %s - "
            "exiting rather than run it with full root\n",
            who, strerror(errno));
    _exit(1);
  }
}

/* nl_send_auto() touches `sock`'s internal sequence-number/port state,
 * which libnl does not guarantee is safe for concurrent callers - so
 * every send_verdict() call (now potentially from any of the
 * avd_scan_threads worker threads) takes this around the actual send.
 * Held only around message construction+send, never around the scan
 * itself, so contention is negligible. compiled_rules and
 * fuzzy_corpus need no such lock: both are populated once at startup
 * (load_rules()/load_fuzzy_corpus()) before any worker thread exists
 * and are read-only from then on - yr_rules_scan_mem() (like
 * yr_rules_scan_fd()/yr_rules_scan_file()) against a shared, unmodified
 * YR_RULES is documented as safe for concurrent callers on that basis. */
static pthread_mutex_t send_lock = PTHREAD_MUTEX_INITIALIZER;

/* Bounded producer/consumer queue between msg_handler() (the single
 * netlink recv thread - producer) and the avd_scan_threads scan
 * workers (consumers). A linked list rather than a ring buffer since
 * depth is small and this isn't a hot path relative to the scan
 * itself. `shutting_down` lets both a full queue's producer-side wait
 * and an empty queue's consumer-side wait unblock cleanly on
 * SIGINT/SIGTERM instead of hanging the process past `running = 0`. */
/* Identity of the file the kernel hashed, from AV_A_DEV_MAJOR/MINOR/INO
 * (issue #128). present=false for a request from a kernel module that
 * predates those attributes - see handle_scan_request(). */
struct scan_ident {
  bool present;
  uint32_t dev_major;
  uint32_t dev_minor;
  uint64_t ino;
};

struct scan_task {
  struct scan_task *next;
  uint64_t reqid;
  uint32_t pid;
  struct scan_ident ident;
  char path[PATH_MAX];
  char sha256_hex[65];
  struct timespec received; /* CLOCK_MONOTONIC, when the request arrived */
};

static struct scan_task *queue_head, *queue_tail;
static size_t queue_len;
/* High-water mark of queue_len, reported via STATUS (#103) as the
 * pending-scan backlog signal - a growing backlog is the overload an
 * operator needs to see (latency is tracked separately). Guarded by queue_lock
 * (updated only on the producer side, where queue_len is already held). */
static size_t scan_queue_peak;
static pthread_mutex_t queue_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t queue_not_empty = PTHREAD_COND_INITIALIZER;
static pthread_cond_t queue_not_full = PTHREAD_COND_INITIALIZER;
static bool shutting_down;

static time_t start_time;

/* Aggregate scan-outcome counters, reported via STATUS (#103) rather
 * than per-event (a busy daemon would log a line per scan). Written
 * from every scan worker thread in perform_scan(), so guarded by their
 * own lock - kept separate from queue_lock so the tally never contends
 * with the queue's hot producer/consumer sections. */
static pthread_mutex_t scan_metrics_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned long scan_total;
static unsigned long scan_malicious;
static unsigned long scan_no_verdict;
/* Scan latency (ms, CLOCK_MONOTONIC around scan_dispatch): sum for a
 * mean (sum/scan_total) and the maximum. Same lock as the counters. */
static unsigned long long scan_latency_sum_ms;
static unsigned long scan_latency_max_ms;

/* One completed scan, kernel-triggered or on-demand (via the control
 * socket's SCAN command - see cmd_scan()). Written by
 * record_verdict_history(), called once from the single exit path of
 * perform_scan() so every completed scan gets an entry regardless of
 * which branch produced the verdict. */
struct verdict_record {
  uint64_t id;
  time_t timestamp;
  uint32_t pid; /* 0 for on-demand scans - no owning process */
  uid_t uid;    /* owner of the scanned file (fstat() at scan time), or
                 * (uid_t)-1 if that fstat() failed - see perform_scan().
                 * Used by cmd_verdicts_recent() to keep one user's scan
                 * history (paths, hashes) from leaking to another. */
  char path[PATH_MAX];
  char sha256_hex[65];
  uint8_t verdict; /* AV_VERDICT_CLEAN / AV_VERDICT_MALICIOUS */
  char rule_name[AV_RULE_NAME_MAXLEN + 1];
  int score;
  bool on_demand;
};

/* Fixed-size ring buffer, not a linked list like the scan queue above -
 * this one is bounded by design (AVD_VERDICT_HISTORY_MAX) rather than
 * needing backpressure, so there's no unbounded-growth case to guard
 * against and a plain array avoids the malloc/free churn of a list for
 * something written on every single scan. verdict_history_next is the
 * slot the NEXT record will be written to; the most recent entry is
 * therefore at (verdict_history_next - 1) mod MAX. */
static struct verdict_record verdict_history[AVD_VERDICT_HISTORY_MAX];
static size_t verdict_history_count;
static size_t verdict_history_next;
static uint64_t verdict_history_next_id = 1;
static pthread_mutex_t verdict_history_lock = PTHREAD_MUTEX_INITIALIZER;

/* Keeps the two operations that change a quarantined inode's mode apart:
 * quarantine_file() (scan workers), and cmd_quarantine_restore() (control
 * threads) from its rename to its fchmod(). Without it, a scan that opens
 * the file as restore publishes it could lock it down again only for the
 * restore's late fchmod() to undo that, or could record the interim mode
 * 0000 as the file's original one.
 *
 * Quarantining can mean a slow copy and sync, and a worker must not miss
 * its verdict's reply deadline waiting for someone else's. So the hold is
 * per inode, and scans share it: only a restore excludes others, and it
 * holds the inode for a rename, a chown and a chmod, never for a copy, a
 * hash or a path lookup: the destination directory is opened beforehand, so
 * an unresponsive mount there cannot hold up a scan. The rename then either
 * stays on the quarantine directory's own mount or fails at once. The long
 * wait falls on the restore. Should that mount stall in the middle of one,
 * a scan gives up after QUARANTINE_SCAN_WAIT_MS and reports its verdict
 * without quarantining: the file is still refused, and the next scan can
 * quarantine it. Each holder is on its caller's stack, linked in while it
 * owns the inode; quarantine_holds_lock only guards the list and is never
 * held across file I/O.
 *
 * A scan whose fstat() failed passes st == NULL: it cannot tell which inode
 * it has, so it and every restore exclude each other.
 *
 * A restore gives up after QUARANTINE_RESTORE_WAIT_SECS, well inside avctl's
 * 30 s reply timeout: otherwise the client reports a failure and the restore
 * still happens later, unseen. For the same reason it does not start to move
 * the file once QUARANTINE_RESTORE_MAX_SECS have gone by in all, which a slow
 * mount or hashing a large file can take. A move already started cannot be
 * called off, however long the filesystem takes over it. */
#define QUARANTINE_RESTORE_WAIT_SECS 10
#define QUARANTINE_RESTORE_MAX_SECS 25
/* A restore's hold normally lasts far less. A scan waits at most twice (for
 * its file, then for a copy of it), which fits in the 2 s that the kernel's
 * default daemon_timeout_ms leaves over SCAN_TIMEOUT_SECS. */
#define QUARANTINE_SCAN_WAIT_MS 500
struct quarantine_hold {
  struct quarantine_hold *next;
  dev_t dev;
  ino_t ino;
  bool any;     /* inode unknown: stands for all of them */
  bool restore; /* exclusive; scans share the inode with each other */
};
static struct quarantine_hold *quarantine_holds;
static pthread_mutex_t quarantine_holds_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t quarantine_holds_cv = PTHREAD_COND_INITIALIZER;

/* False, with nothing held, if the wait took too long. */
static bool quarantine_inode_lock(struct quarantine_hold *h,
                                  const struct stat *st, bool restore) {
  struct quarantine_hold *o;
  struct timespec until;
  int rc = 0;

  clock_gettime(CLOCK_MONOTONIC, &until);
  if (restore) {
    until.tv_sec += QUARANTINE_RESTORE_WAIT_SECS;
  } else {
    until.tv_nsec += QUARANTINE_SCAN_WAIT_MS * 1000000L;
    until.tv_sec += until.tv_nsec / 1000000000L;
    until.tv_nsec %= 1000000000L;
  }
  h->any = !st;
  h->dev = st ? st->st_dev : 0;
  h->ino = st ? st->st_ino : 0;
  h->restore = restore;
  pthread_mutex_lock(&quarantine_holds_lock);
  for (;;) {
    for (o = quarantine_holds; o; o = o->next)
      if ((o->restore || restore) &&
          (o->any || h->any || (o->dev == h->dev && o->ino == h->ino)))
        break;
    if (!o)
      break;
    if (rc == ETIMEDOUT) {
      pthread_mutex_unlock(&quarantine_holds_lock);
      return false;
    }
    rc = pthread_cond_clockwait(&quarantine_holds_cv, &quarantine_holds_lock,
                                CLOCK_MONOTONIC, &until);
  }
  h->next = quarantine_holds;
  quarantine_holds = h;
  pthread_mutex_unlock(&quarantine_holds_lock);
  return true;
}

static void quarantine_inode_unlock(struct quarantine_hold *h) {
  struct quarantine_hold **pp;

  pthread_mutex_lock(&quarantine_holds_lock);
  for (pp = &quarantine_holds; *pp != h; pp = &(*pp)->next)
    ;
  *pp = h->next;
  pthread_cond_broadcast(&quarantine_holds_cv);
  pthread_mutex_unlock(&quarantine_holds_lock);
}

/* For a scan that gave up in quarantine_inode_lock(). */
static void log_not_quarantined(const char *path) {
  char esc[PATH_MAX * WIRE_ESCAPE_MAX_EXPANSION];

  if (wire_escape(path, esc, sizeof(esc)) != 0)
    snprintf(esc, sizeof(esc), "?");
  fprintf(stderr,
          "avd: \"%s\" was NOT quarantined: a restore is taking too long\n",
          esc);
}

/* Durable quarantine sidecar - see write_quarantine_meta()'s comment on
 * quarantine_file() for why this exists and read_quarantine_meta() for
 * the parse side. */
struct quarantine_meta {
  char original_path[PATH_MAX];
  mode_t original_mode;
  uid_t original_uid;
  gid_t original_gid;
  time_t timestamp;
  char rule_name[AV_RULE_NAME_MAXLEN + 1];
  char sha256_hex[65];
};

static const char *control_sock_path = DEFAULT_CONTROL_SOCK_PATH;
static int control_sock_fd = -1;

static void handle_sigint(int signum) {
  (void)signum;
  atomic_store(&running, 0);
}

/*
 * Sends AV_C_VERDICT back to the kernel for the given request.
 * verdict: AV_VERDICT_CLEAN, AV_VERDICT_MALICIOUS, or (only in reply to
 * a request that carried identity attributes - an older kernel rejects
 * it) AV_VERDICT_UNAVAILABLE.
 * rule_name: may be NULL/empty for a clean verdict.
 */
static int send_verdict(uint64_t reqid, uint8_t verdict,
                        const char *rule_name) {
  struct nl_msg *msg;
  int ret;

  msg = nlmsg_alloc();
  if (!msg) {
    fprintf(stderr, "avd: nlmsg_alloc failed\n");
    return -1;
  }

  if (!genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, family_id, 0, 0,
                   AV_C_VERDICT, AV_GENL_VERSION)) {
    fprintf(stderr, "avd: genlmsg_put failed\n");
    nlmsg_free(msg);
    return -1;
  }

  NLA_PUT_U64(msg, AV_A_REQID, reqid);
  NLA_PUT_U8(msg, AV_A_VERDICT, verdict);
  if (rule_name && rule_name[0])
    NLA_PUT_STRING(msg, AV_A_RULE_NAME, rule_name);

  pthread_mutex_lock(&send_lock);
  /* The socket is non-blocking once main() reaches its receive loop
   * (see the comment there), so anything that would have slept inside
   * nl_send_auto() now surfaces here as -NLE_AGAIN instead. Dropping
   * the verdict on that would leave the kernel waiting out
   * daemon_timeout_ms and failing open on a file we have an answer
   * for, so wait for writability and retry.
   *
   * Defensive rather than observed: these messages go to the kernel,
   * and netlink delivers a unicast to a kernel socket by calling its
   * input handler inline - there is no queue in between to fill, so
   * EAGAIN should not be reachable on this path at all. It is handled
   * because the non-blocking switch above is what makes it *possible*,
   * and the previous version of that switch's comment kept the socket
   * blocking specifically to avoid growing an EAGAIN hole here. A
   * silently dropped verdict is the kind of thing that would only show
   * up as an unexplained fail-open.
   *
   * Bounded hard, and the bound is the point: daemon_timeout_ms is at
   * least 1 s (DAEMON_TIMEOUT_MS_MIN in av/main.c), so the whole retry
   * budget stays an order of magnitude inside it - a verdict that
   * arrives after the kernel gave up is no better than one that never
   * arrived, and send_lock is held across these waits, so an unbounded
   * retry here would stall every other worker's verdict too.
   *
   * Only EAGAIN is retried. Every other error is either permanent or
   * about this specific message, and re-sending would not change it. */
  {
    int attempts;

    for (attempts = 0; attempts < AVD_NL_SEND_RETRIES; attempts++) {
      struct pollfd wpfd = {
          .fd = nl_socket_get_fd(sock), .events = POLLOUT, .revents = 0};

      ret = nl_send_auto(sock, msg);
      if (ret != -NLE_AGAIN)
        break;
      /* Not after the last attempt - send_lock is held across this
       * wait, so sleeping on the way to giving up would delay every
       * other worker's verdict for nothing.
       *
       * EINTR is retried like any other wait: main() blocks
       * SIGINT/SIGTERM before spawning the workers that call this, so
       * a signal landing here is not a shutdown request. */
      if (attempts + 1 < AVD_NL_SEND_RETRIES)
        while (poll(&wpfd, 1, AVD_NL_SEND_RETRY_MS) < 0 && errno == EINTR)
          ;
    }
  }
  pthread_mutex_unlock(&send_lock);
  nlmsg_free(msg);

  if (ret < 0) {
    fprintf(stderr, "avd: failed to send verdict: %s\n", nl_geterror(ret));
    return -1;
  }
  return 0;

nla_put_failure:
  fprintf(stderr, "avd: NLA_PUT failed building verdict message\n");
  nlmsg_free(msg);
  return -1;
}

/* One rule file found by rule_files_list(). */
struct rule_file {
  char *path;
  int fd;    /* already open, or -1: rules_compile() opens it */
  bool skip; /* unreadable, or has compile errors */
};

static void rule_files_free(struct rule_file *files, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (files[i].fd >= 0)
      close(files[i].fd);
    free(files[i].path);
  }
  free(files);
}

/* Lists every *.yar or *.yara file in `dir`, in directory order. With
 * `open_now` also opens each one, for a caller that is about to give up the
 * right to (see rules_loader_main()); no content is read. Only a regular
 * file will do then, since rules_compile() may have to read it twice. A file
 * that cannot be opened is reported and left out, as there, but running
 * out of descriptors is an error: that would drop good rules without a
 * reason the operator could see in the file. Returns 0, or -1 (reported)
 * with nothing left to free. */
static int rule_files_list(const char *dir, bool open_now,
                           struct rule_file **files_out, size_t *n_out) {
  struct rule_file *files = NULL;
  size_t n = 0, cap = 0;
  struct dirent *entry;
  DIR *d = opendir(dir);

  if (!d) {
    fprintf(stderr, "avd: could not open rules directory \"%s\": %s\n", dir,
            strerror(errno));
    return -1;
  }

  while ((entry = readdir(d)) != NULL) {
    size_t len = strlen(entry->d_name);
    size_t size = strlen(dir) + 1 + len + 1;
    bool is_yar = len >= 4 && !strcmp(entry->d_name + len - 4, ".yar");
    bool is_yara = len >= 5 && !strcmp(entry->d_name + len - 5, ".yara");
    char *path;
    int fd = -1;

    if (!is_yar && !is_yara)
      continue;

    if (n == cap) {
      size_t ncap = cap ? cap * 2 : 64;
      struct rule_file *grown = realloc(files, ncap * sizeof(*files));

      if (!grown)
        goto oom;
      files = grown;
      cap = ncap;
    }
    /* Sized to fit, so the path is never cut short: one that is too long
     * for the kernel fails to open instead of naming another file. */
    path = malloc(size);
    if (!path)
      goto oom;
    snprintf(path, size, "%s/%s", dir, entry->d_name);
    if (open_now) {
      struct stat st;

      /* O_NONBLOCK: a FIFO without a writer must not hold up the open(). */
      fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
      if (fd < 0) {
        bool none_left = errno == EMFILE || errno == ENFILE;

        fprintf(stderr, "avd: could not open rule file %s: %s\n", path,
                strerror(errno));
        free(path);
        if (none_left)
          goto fail;
        continue;
      }
      if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        fprintf(stderr, "avd: rule file %s is not a regular file - skipping\n",
                path);
        close(fd);
        free(path);
        continue;
      }
    }
    files[n++] = (struct rule_file){.path = path, .fd = fd};
  }
  closedir(d);
  *files_out = files;
  *n_out = n;
  return 0;

oom:
  fprintf(stderr, "avd: out of memory listing rules directory \"%s\"\n", dir);
fail:
  closedir(d);
  rule_files_free(files, n);
  return -1;
}

/*
 * Compiles `files` (from rule_files_list()) together, and stores the result
 * in compiled_rules. Continues past individual file compile errors
 * (reporting them) rather than failing the whole daemon over one bad rule
 * file - a malformed rule shouldn't take detection offline entirely.
 *
 * A YR_COMPILER is unusable once a file has had errors: the next
 * yr_compiler_add_fd() or yr_compiler_get_rules() on it fails an assert()
 * inside libyara and aborts avd. So a bad file is marked, and the others are
 * compiled again from the start with a new compiler. Every restart marks one
 * more file, so this ends. Compiling each file on its own first would be
 * simpler but wrong: a rule may refer to a rule in another file.
 */
static int rules_compile(const char *dir, struct rule_file *files, size_t n) {
  YR_COMPILER *compiler = NULL;
  int loaded = 0;
  int total_errors = 0;
  size_t i;

restart:
  if (yr_compiler_create(&compiler) != ERROR_SUCCESS) {
    fprintf(stderr, "avd: yr_compiler_create failed\n");
    return -1;
  }

  for (i = 0; i < n; i++) {
    int fd = files[i].fd;
    FILE *fp = NULL;
    int errors;

    if (files[i].skip)
      continue;

    /* A descriptor from rule_files_list() stays open: a restart reads it
     * again, and may no longer be allowed to open the file. */
    if (fd < 0)
      fp = fopen(files[i].path, "re");
    if (fd < 0 ? !fp : lseek(fd, 0, SEEK_SET) != 0) {
      fprintf(stderr, "avd: could not open rule file %s: %s\n", files[i].path,
              strerror(errno));
      files[i].skip = true;
      continue;
    }

    /* yr_compiler_add_fd() takes a file's size from fstat(), so it would
     * find nothing in a FIFO. */
    if (fp) {
      errors = yr_compiler_add_file(compiler, fp, NULL, files[i].path);
      fclose(fp);
    } else {
      errors = yr_compiler_add_fd(compiler, fd, NULL, files[i].path);
    }

    if (errors > 0) {
      fprintf(stderr, "avd: %d error(s) compiling %s - skipping\n", errors,
              files[i].path);
      total_errors += errors;
      files[i].skip = true;
      yr_compiler_destroy(compiler);
      goto restart;
    }
  }

  /* Only now is it certain which files are in. */
  for (i = 0; i < n; i++) {
    if (files[i].skip)
      continue;
    printf("avd: loaded rules from %s\n", files[i].path);
    loaded++;
  }

  if (loaded == 0)
    fprintf(stderr,
            "avd: no valid rule files loaded from \"%s\" - "
            "all scans will report clean\n",
            dir);
  if (total_errors > 0)
    fprintf(stderr,
            "avd: %d total compile error(s) across all rule "
            "files - continuing with whatever DID compile\n",
            total_errors);

  if (yr_compiler_get_rules(compiler, &compiled_rules) != ERROR_SUCCESS) {
    fprintf(stderr, "avd: yr_compiler_get_rules failed\n");
    yr_compiler_destroy(compiler);
    return -1;
  }

  yr_compiler_destroy(compiler); /* rules are now owned by compiled_rules */
  return 0;
}

/* Loads every rule file in `dir` into compiled_rules, in this process.
 * Hardened mode does not use it: see rules_load_isolated(). */
static int load_rules(const char *dir) {
  struct rule_file *files;
  size_t n;
  int rc;

  if (yr_initialize() != ERROR_SUCCESS) {
    fprintf(stderr, "avd: yr_initialize failed\n");
    return -1;
  }
  if (rule_files_list(dir, false, &files, &n) != 0) {
    yr_finalize();
    return -1;
  }
  rc = rules_compile(dir, files, n);
  rule_files_free(files, n);
  if (rc != 0)
    yr_finalize();
  return rc;
}

/*
 * Loads the fuzzy-hash corpus from `path` (format: see
 * corpus/fuzzy_hashes.txt). Missing file or empty corpus is not fatal -
 * the daemon just won't have anything to fuzzy-match against, and logs
 * a warning once at startup rather than failing every scan silently.
 */
/*
 * Parses one raw corpus line of the shared "<hash>,<name>" format used
 * by both the ssdeep and TLSH corpus files. Mutates `line` in place
 * (strips the trailing newline, splits at the comma) and points
 * hash_part_out/name_part_out into it. `path`/`lineno`/`kind` label
 * warnings so a bad entry is easy to locate and fix. Returns 1 with the
 * out-params set on a usable line, 0 to skip the line (comment/blank,
 * or malformed - already warned about in the latter case).
 */
static int parse_corpus_line(char *line, char **hash_part_out,
                             char **name_part_out, const char *path,
                             size_t lineno, const char *kind) {
  char *comma;
  char *newline;

  /* strpbrk(), not strchr(line, '\n') alone: corpus files edited on
   * Windows can carry CRLF line endings, and stripping only '\n'
   * would leave a trailing '\r' stuck on name_part (and, for a
   * CRLF-only blank line, fail the blank-line check below since
   * line[0] would be '\r', not '\n' or '\0'). */
  newline = strpbrk(line, "\r\n");
  if (newline)
    *newline = '\0';

  if (line[0] == '#' || line[0] == '\0')
    return 0;

  comma = strchr(line, ',');
  if (!comma) {
    fprintf(stderr,
            "avd: %s:%zu: skipping malformed %s corpus line "
            "(no comma): %s\n",
            path, lineno, kind, line);
    return 0;
  }
  *comma = '\0';
  if (line[0] == '\0' || comma[1] == '\0') {
    fprintf(stderr,
            "avd: %s:%zu: skipping malformed %s corpus line "
            "(empty hash or name)\n",
            path, lineno, kind);
    return 0;
  }
  *hash_part_out = line;
  *name_part_out = comma + 1;
  return 1;
}

static int fuzzy_corpus_read(FILE *fp, const char *path) {
  char line[512];
  size_t capacity = 16;
  size_t lineno = 0;

  fuzzy_corpus = malloc(capacity * sizeof(*fuzzy_corpus));
  if (!fuzzy_corpus) {
    fclose(fp);
    return -1;
  }

  for (;;) {
    char *hash_part, *name_part;
    size_t len = 0;
    int ch;
    int has_nul = 0;

    while ((ch = fgetc(fp)) != EOF && ch != '\n') {
      if (ch == '\0')
        has_nul = 1;
      if (len + 1 < sizeof(line))
        line[len++] = (char)ch;
    }
    if (ch == EOF && len == 0)
      break;
    line[len] = '\0';
    lineno++;

    if (has_nul) {
      fprintf(stderr,
              "avd: %s:%zu: skipping malformed fuzzy corpus line "
              "(embedded NUL)\n",
              path, lineno);
      continue;
    }

    if (!parse_corpus_line(line, &hash_part, &name_part, path, lineno,
                           "fuzzy"))
      continue;

    /* Reject hashes libfuzzy itself cannot parse now, at load, rather
     * than carrying them as dead entries that can never match (see
     * check_fuzzy_corpus(): fuzzy_compare() just scores them -1
     * forever, silently). Self-compare is the oracle - a valid
     * signature scores 100 against itself, a malformed one errors -
     * so this uses the library's own parser, not a reimplemented
     * format check that could drift out of sync with what the
     * matcher actually accepts. */
    if (fuzzy_compare(hash_part, hash_part) < 0) {
      fprintf(stderr,
              "avd: %s:%zu: skipping malformed fuzzy corpus line "
              "(unparseable hash): %s\n",
              path, lineno, name_part);
      continue;
    }

    if (fuzzy_corpus_count == capacity) {
      struct fuzzy_corpus_entry *grown;

      capacity *= 2;
      grown = realloc(fuzzy_corpus, capacity * sizeof(*fuzzy_corpus));
      if (!grown) {
        fclose(fp);
        return -1;
      }
      fuzzy_corpus = grown;
    }

    snprintf(fuzzy_corpus[fuzzy_corpus_count].hash,
             sizeof(fuzzy_corpus[fuzzy_corpus_count].hash), "%.*s",
             (int)sizeof(fuzzy_corpus[fuzzy_corpus_count].hash) - 1, hash_part);
    snprintf(fuzzy_corpus[fuzzy_corpus_count].name,
             sizeof(fuzzy_corpus[fuzzy_corpus_count].name), "%.*s",
             (int)sizeof(fuzzy_corpus[fuzzy_corpus_count].name) - 1, name_part);
    fuzzy_corpus_count++;
  }
  fclose(fp);

  if (fuzzy_corpus_count == 0)
    fprintf(stderr,
            "avd: fuzzy corpus \"%s\" loaded but empty - "
            "fuzzy matching will never trigger\n",
            path);
  else {
    printf("avd: loaded %zu fuzzy hash(es) from %s\n", fuzzy_corpus_count,
           path);
    if (fuzzy_corpus_count == 1 &&
        strcmp(fuzzy_corpus[0].name, "test-ptrace-sample") == 0)
      fprintf(stderr,
              "avd: warning: fuzzy corpus \"%s\" contains only the demo "
              "fixture - detections will not fire on real samples\n",
              path);
  }

  return 0;
}

static FILE *fuzzy_corpus_open(const char *path) {
  FILE *fp = fopen(path, "r");

  if (!fp)
    fprintf(stderr,
            "avd: could not open fuzzy corpus \"%s\": %s - "
            "fuzzy matching disabled\n",
            path, strerror(errno));
  return fp; /* NULL is not fatal - YARA rules still work without this */
}

static int load_fuzzy_corpus(const char *path) {
  FILE *fp = fuzzy_corpus_open(path);

  return fp ? fuzzy_corpus_read(fp, path) : 0;
}

/*
 * Compares the already-open file `fd` against every entry in the
 * fuzzy corpus. On the best match at or above FUZZY_MATCH_THRESHOLD,
 * copies the corpus entry's name into name_out and the score into
 * score_out, returning 1. Returns 0 if nothing met the threshold (or
 * no corpus loaded), -1 on a hashing error.
 *
 * Takes `fd` rather than a path - see handle_scan_request()'s comment
 * on why the whole scan/quarantine sequence now reads through one fd
 * opened once at the top, instead of re-resolving a path string at
 * each step. Hashes via a dup()'d handle, same convention as
 * check_tlsh_corpus()/av_tlsh_hash_fd() - but unlike the
 * fuzzy_hash_file() this replaced (which explicitly seeks back to the
 * original position when done), that dup()'d handle is left wherever
 * the read loop stopped: dup()'d fds share the same underlying file
 * offset as the original, so `fd` itself is left there too. No
 * current caller relies on `fd`'s position surviving this call (every
 * one either re-seeks or closes it immediately after), but don't add
 * one that does without restoring the position first. Streamed
 * through libfuzzy's incremental fuzzy_update()/fuzzy_digest() API in
 * fixed-size chunks rather than handed to fuzzy_hash_file() directly -
 * see MAX_FUZZY_TLSH_FILE_SIZE's comment for why.
 */
/* Shared size gate for check_fuzzy_corpus()/check_tlsh_corpus() - see
 * MAX_FUZZY_TLSH_FILE_SIZE's comment for why this exists. Returns
 * true if `fd` is small enough to fuzzy/TLSH-hash; on fstat() failure
 * fails open (returns true) so a stat error alone doesn't disable
 * these checks for otherwise-normal files, matching this codebase's
 * general fail-open stance on inconclusive information.
 *
 * A REJECT-ONLY gate - callers must still read up to the fixed
 * MAX_FUZZY_TLSH_FILE_SIZE cap themselves (not whatever size this
 * check happened to measure). An earlier version of this function
 * also reported the measured size back to check_fuzzy_corpus() to
 * size its read buffer exactly; that size became the actual read
 * bound instead of just an accept/reject threshold, which under-hashed
 * a file that grew after this fstat() (hashing a stale, truncated
 * snapshot instead of current content) and produced a bogus empty-file
 * digest whenever st_size raced to 0 - worse than the unbounded
 * fuzzy_hash_file() this cap replaced. Streaming through a fixed
 * buffer (see check_fuzzy_corpus()) already made that size-hint
 * unnecessary for memory reasons, so it's gone entirely now - both
 * callers just read-to-EOF-or-MAX_FUZZY_TLSH_FILE_SIZE, exactly like
 * av_tlsh_hash_fd(). */
static bool fuzzy_tlsh_size_ok(int fd, const char *label) {
  struct stat st;

  if (fstat(fd, &st) != 0)
    return true;
  if (st.st_size > (off_t)MAX_FUZZY_TLSH_FILE_SIZE) {
    fprintf(stderr,
            "avd: skipping %s hash - file is %lld bytes, over the %d cap\n",
            label, (long long)st.st_size, MAX_FUZZY_TLSH_FILE_SIZE);
    return false;
  }
  return true;
}

static int check_fuzzy_corpus(int fd, char *name_out, size_t name_out_len,
                              int *score_out) {
  char file_hash[FUZZY_MAX_RESULT];
  int best_score = -1;
  size_t best_idx = 0;
  size_t i;
  int dup_fd;
  unsigned char buf[65536];
  size_t total = 0;
  ssize_t n;
  struct fuzzy_state *state;
  int hash_ret;

  if (fuzzy_corpus_count == 0)
    return 0;
  if (!fuzzy_tlsh_size_ok(fd, "fuzzy"))
    return 0;

  dup_fd = dup(fd);
  if (dup_fd < 0)
    return -1;
  if (lseek(dup_fd, 0, SEEK_SET) < 0) {
    close(dup_fd);
    return -1;
  }

  state = fuzzy_new();
  if (!state) {
    close(dup_fd);
    return -1;
  }

  /* Stream at most MAX_FUZZY_TLSH_FILE_SIZE bytes through a fixed-size
   * buffer and libfuzzy's incremental fuzzy_update()/fuzzy_digest()
   * API - constant memory regardless of the cap, same shape as
   * av_tlsh_hash_fd()'s own 64KB-buffer loop in tlsh_shim.c, and the
   * same fixed bound check_tlsh_corpus() passes it (not whatever size
   * fuzzy_tlsh_size_ok() happened to measure a moment earlier - see
   * that function's comment for why reading to a stale measured size
   * instead of this fixed cap was itself a bug). An earlier version of
   * this loop instead read one malloc()'d `want`-sized snapshot before
   * calling fuzzy_hash_buf() on it - correct, but with 8 concurrent
   * scan workers and a cap up to 256MB, that traded the worker-thread-
   * time exhaustion this cap exists to fix for a ~2GB daemon-memory
   * exhaustion vector instead. Bounding the read itself (rather than
   * the buffer size) keeps the same concurrent-growth protection - the
   * loop still can never consume more than the cap - without ever
   * holding more than one 64KB chunk at a time. */
  while (total < MAX_FUZZY_TLSH_FILE_SIZE) {
    size_t chunk = sizeof(buf);

    if (MAX_FUZZY_TLSH_FILE_SIZE - total < chunk)
      chunk = MAX_FUZZY_TLSH_FILE_SIZE - total;

    n = read(dup_fd, buf, chunk);
    if (n == 0)
      break;
    if (n < 0) {
      if (errno == EINTR)
        continue;
      fuzzy_free(state);
      close(dup_fd);
      return -1;
    }
    if (fuzzy_update(state, buf, (size_t)n) != 0) {
      fuzzy_free(state);
      close(dup_fd);
      return -1;
    }
    total += (size_t)n;
  }
  close(dup_fd);

  hash_ret = fuzzy_digest(state, file_hash, 0);
  fuzzy_free(state);

  if (hash_ret != 0)
    return -1;

  for (i = 0; i < fuzzy_corpus_count; i++) {
    int score = fuzzy_compare(file_hash, fuzzy_corpus[i].hash);

    if (score > best_score) {
      best_score = score;
      best_idx = i;
    }
  }

  if (best_score >= FUZZY_MATCH_THRESHOLD) {
    snprintf(name_out, name_out_len, "%s", fuzzy_corpus[best_idx].name);
    *score_out = best_score;
    return 1;
  }

  return 0;
}

/*
 * Startup regression guard for the hand-ported TLSH implementation
 * (tlsh_core.c/tlsh_shim.c - see that port's own top comment: "any
 * transcription error here would silently produce plausible-looking
 * but wrong hashes for every input, not a crash"). Hashes the exact
 * same fixed input vector as tests/test_tlsh_core.sh's "kat_a.txt"
 * known-answer test (three repeated lines of pangram text, byte-for-
 * byte identical - the expected digest below is the same
 * oracle-generated value that test hardcodes) and asserts the result
 * still matches. That test only runs in CI/manual dev runs; this
 * makes the same check self-contained in the actual shipped daemon,
 * so a corrupted/bit-rotted build still catches the failure at
 * startup instead of shipping silently-wrong verdicts. Uses
 * memfd_create() rather than a real temp file - no filesystem
 * dependency (writable /tmp, disk space, cleanup) for what is purely
 * an in-memory known-input check. Returns 0 if the digest matches, -1
 * otherwise (caller should treat -1 as fatal - see its call site in
 * main()).
 */
static int av_tlsh_selftest(void) {
  static const char vector[] =
      "The quick brown fox jumps over the lazy dog. Pack my box with five "
      "dozen liquor jugs. How vexingly quick daft zebras jump! The five "
      "boxing wizards jump quickly. Sphinx of black quartz, judge my "
      "vow.\n"
      "The quick brown fox jumps over the lazy dog. Pack my box with five "
      "dozen liquor jugs. How vexingly quick daft zebras jump! The five "
      "boxing wizards jump quickly. Sphinx of black quartz, judge my "
      "vow.\n"
      "The quick brown fox jumps over the lazy dog. Pack my box with five "
      "dozen liquor jugs. How vexingly quick daft zebras jump! The five "
      "boxing wizards jump quickly. Sphinx of black quartz, judge my "
      "vow.\n";
  static const char expected_hash[] =
      "6DF023C4F665119516E9040C435E7572D1EC8A045313F63050745183205C1734CF06B5";
  int fd;
  char hash[AV_TLSH_HASH_BUFSZ];
  int ret;
  bool ok;
  size_t off = 0;
  const size_t vector_len = sizeof(vector) - 1;

  fd = memfd_create("av-tlsh-selftest", MFD_CLOEXEC);
  if (fd < 0) {
    fprintf(stderr, "avd: TLSH self-test: memfd_create failed: %s\n",
            strerror(errno));
    return -1;
  }

  /* Plain retry-on-partial-write loop, not write_all() (defined much
   * later in this file, alongside the control-socket code it's
   * otherwise only used by) - a memfd write of under 1KB always
   * completes in one call in practice, but looping costs nothing and
   * avoids depending on a short write never happening. */
  while (off < vector_len) {
    ssize_t n = write(fd, vector + off, vector_len - off);

    if (n < 0) {
      if (errno == EINTR)
        continue;
      fprintf(stderr, "avd: TLSH self-test: could not write test vector: %s\n",
              strerror(errno));
      close(fd);
      return -1;
    }
    off += (size_t)n;
  }
  lseek(fd, 0, SEEK_SET);

  ret = av_tlsh_hash_fd(fd, hash, sizeof(hash), (size_t)-1);
  close(fd);

  ok = (ret == 0 && strcmp(hash, expected_hash) == 0);
  if (!ok) {
    fprintf(stderr,
            "avd: TLSH self-test FAILED (ret=%d, got=%s, expected=%s) - "
            "the TLSH port may be corrupted; refusing to start\n",
            ret, ret == 0 ? hash : "(none)", expected_hash);
    return -1;
  }

  return 0;
}

/*
 * Loads the TLSH corpus from `path` (format: see
 * corpus/tlsh_hashes.txt - identical shape to fuzzy_hashes.txt:
 * <hex_hash>,<name> per line). Same not-fatal-if-missing stance as
 * load_fuzzy_corpus() and the same reasoning.
 */
static int tlsh_corpus_read(FILE *fp, const char *path) {
  char line[512];
  size_t capacity = 16;
  size_t hash_maxlen = av_tlsh_hash_maxlen();
  size_t lineno = 0;

  /* AV_TLSH_HASH_BUFSZ's comment promises this holds; check it rather
   * than trust it silently drifting true forever if either constant
   * ever changes without the other. */
  if (hash_maxlen + 1 > AV_TLSH_HASH_BUFSZ) {
    fprintf(stderr,
            "avd: BUG: AV_TLSH_HASH_BUFSZ (%d) is smaller than "
            "av_tlsh_hash_maxlen()+1 (%zu) - aborting rather than risk "
            "silently truncating TLSH hashes\n",
            AV_TLSH_HASH_BUFSZ, hash_maxlen + 1);
    return -1;
  }

  tlsh_corpus = malloc(capacity * sizeof(*tlsh_corpus));
  if (!tlsh_corpus) {
    fclose(fp);
    return -1;
  }

  for (;;) {
    char *hash_part, *name_part;
    size_t len = 0;
    int ch;
    int has_nul = 0;

    while ((ch = fgetc(fp)) != EOF && ch != '\n') {
      if (ch == '\0')
        has_nul = 1;
      if (len + 1 < sizeof(line))
        line[len++] = (char)ch;
    }
    if (ch == EOF && len == 0)
      break;
    line[len] = '\0';
    lineno++;

    if (has_nul) {
      fprintf(stderr,
              "avd: %s:%zu: skipping malformed TLSH corpus line "
              "(embedded NUL)\n",
              path, lineno);
      continue;
    }

    if (!parse_corpus_line(line, &hash_part, &name_part, path, lineno,
                           "TLSH"))
      continue;

    /* sizeof(tlsh_corpus[...].hash) is a fixed AV_TLSH_HASH_BUFSZ
     * (200) byte array (see struct tlsh_corpus_entry's comment);
     * hash_maxlen is libtlsh's actual reported max length, queried
     * once above via the shim.
     * If some future libtlsh build ever needs more than that, this
     * skip-with-a-warning is a clear failure mode rather than a
     * silent truncated-hash corruption. */
    if (strlen(hash_part) > hash_maxlen) {
      fprintf(stderr,
              "avd: %s:%zu: skipping TLSH corpus line with an oversized "
              "hash (%zu chars, max %zu): %s\n",
              path, lineno, strlen(hash_part), hash_maxlen, name_part);
      continue;
    }
    /* Same load-time rejection as load_fuzzy_corpus() above, using
     * av_tlsh_diff()'s own tlsh_from_hex() parse as the oracle - a
     * valid digest diffs 0 against itself, anything else is -1.
     * Without this, a short-but-not-oversized garbage entry loads
     * fine and is then re-skipped on every single scan by
     * check_tlsh_corpus()'s `diff < 0` continue instead of being
     * rejected once here with a clear warning. */
    if (av_tlsh_diff(hash_part, hash_part) < 0) {
      fprintf(stderr,
              "avd: %s:%zu: skipping malformed TLSH corpus line "
              "(unparseable hash): %s\n",
              path, lineno, name_part);
      continue;
    }

    if (tlsh_corpus_count == capacity) {
      struct tlsh_corpus_entry *grown;

      capacity *= 2;
      grown = realloc(tlsh_corpus, capacity * sizeof(*tlsh_corpus));
      if (!grown) {
        fclose(fp);
        return -1;
      }
      tlsh_corpus = grown;
    }

    snprintf(tlsh_corpus[tlsh_corpus_count].hash,
             sizeof(tlsh_corpus[tlsh_corpus_count].hash), "%.*s",
             (int)sizeof(tlsh_corpus[tlsh_corpus_count].hash) - 1, hash_part);
    snprintf(tlsh_corpus[tlsh_corpus_count].name,
             sizeof(tlsh_corpus[tlsh_corpus_count].name), "%.*s",
             (int)sizeof(tlsh_corpus[tlsh_corpus_count].name) - 1, name_part);
    tlsh_corpus_count++;
  }
  fclose(fp);

  if (tlsh_corpus_count == 0)
    fprintf(stderr,
            "avd: TLSH corpus \"%s\" loaded but empty - "
            "TLSH matching will never trigger\n",
            path);
  else {
    printf("avd: loaded %zu TLSH hash(es) from %s\n", tlsh_corpus_count, path);
    if (tlsh_corpus_count == 1 &&
        strcmp(tlsh_corpus[0].name, "test-ptrace-sample") == 0)
      fprintf(stderr,
              "avd: warning: TLSH corpus \"%s\" contains only the demo "
              "fixture - detections will not fire on real samples\n",
              path);
  }

  return 0;
}

static FILE *tlsh_corpus_open(const char *path) {
  FILE *fp = fopen(path, "r");

  if (!fp)
    fprintf(stderr,
            "avd: could not open TLSH corpus \"%s\": %s - "
            "TLSH matching disabled\n",
            path, strerror(errno));
  return fp; /* NULL is not fatal - everything else still works */
}

static int load_tlsh_corpus(const char *path) {
  FILE *fp = tlsh_corpus_open(path);

  return fp ? tlsh_corpus_read(fp, path) : 0;
}

/*
 * Compares the already-open file `fd` against every entry in the TLSH
 * corpus. On the best (LOWEST - see TLSH_MATCH_MAX_DIFF's comment on
 * why this is the opposite direction from check_fuzzy_corpus()) diff
 * at or under TLSH_MATCH_MAX_DIFF, copies the corpus entry's name
 * into name_out and the diff into diff_out, returning 1. Returns 0 if
 * nothing met the threshold, no corpus loaded, OR the file simply
 * didn't have enough data for TLSH to produce a hash at all (-2 from
 * av_tlsh_hash_fd() - an expected, common, non-error outcome for
 * short files, NOT the same thing as a real hashing failure; treating
 * it as an error here used to make handle_scan_request() log a
 * spurious "TLSH hash ... failed" line for every small file scanned).
 * Returns -1 on an actual hashing error (I/O failure, or a hash that
 * somehow didn't fit the buffer - see av_tlsh_hash_fd()'s own -1/-3
 * distinction in tlsh_shim.h, both collapsed to -1 here since callers
 * only need "don't trust this result" either way). Same fd/dup()
 * convention as check_fuzzy_corpus() - see av_tlsh_hash_fd()'s own
 * comment in tlsh_shim.h.
 */
static int check_tlsh_corpus(int fd, char *name_out, size_t name_out_len,
                             int *diff_out) {
  char file_hash[AV_TLSH_HASH_BUFSZ];
  int best_diff = -1;
  size_t best_idx = 0;
  size_t i;
  int dup_fd;
  int hash_ret;

  if (tlsh_corpus_count == 0)
    return 0;
  if (!fuzzy_tlsh_size_ok(fd, "TLSH"))
    return 0;

  dup_fd = dup(fd);
  if (dup_fd < 0)
    return -1;

  /* max_len backstops fuzzy_tlsh_size_ok()'s earlier fstat()-based
   * check against a file that keeps growing after that check ran -
   * the read loop inside av_tlsh_hash_fd() itself now can never
   * consume more than MAX_FUZZY_TLSH_FILE_SIZE bytes regardless of
   * how much more data shows up concurrently. */
  hash_ret = av_tlsh_hash_fd(dup_fd, file_hash, sizeof(file_hash),
                             MAX_FUZZY_TLSH_FILE_SIZE);
  close(dup_fd);

  if (hash_ret == -2)
    return 0; /* too short/insufficiently diverse - not an error */
  if (hash_ret != 0)
    return -1;

  for (i = 0; i < tlsh_corpus_count; i++) {
    int diff = av_tlsh_diff(file_hash, tlsh_corpus[i].hash);

    if (diff < 0)
      continue; /* malformed corpus entry - skip, don't abort the scan */
    if (best_diff < 0 || diff < best_diff) {
      best_diff = diff;
      best_idx = i;
    }
  }

  if (best_diff >= 0 && best_diff <= TLSH_MATCH_MAX_DIFF) {
    snprintf(name_out, name_out_len, "%s", tlsh_corpus[best_idx].name);
    *diff_out = best_diff;
    return 1;
  }

  return 0;
}

struct yara_match_ctx {
  int matched;
  int match_count;
  int score;            /* sum of every matched rule's `weight` meta - see
                         * MALICIOUS_SCORE_THRESHOLD above */
  int override_matched; /* v1.0.0-merge: true if any matched rule
                         * carries `override = true` - convicts
                         * regardless of aggregate score. See
                         * elf_analysis.yar's header comment for
                         * why only a small, carefully-chosen set
                         * of rules get this. */
  char rule_name[AV_RULE_NAME_MAXLEN + 1]; /* comma-joined, truncated to fit */
};

static int yara_callback(YR_SCAN_CONTEXT *context, int message,
                         void *message_data, void *user_data) {
  struct yara_match_ctx *ctx = (struct yara_match_ctx *)user_data;

  (void)context;

  if (message == CALLBACK_MSG_RULE_MATCHING) {
    YR_RULE *rule = (YR_RULE *)message_data;
    YR_META *meta;
    size_t used = strlen(ctx->rule_name);
    size_t remaining = sizeof(ctx->rule_name) - used;

    /* Private rules are building blocks for compound rules (see
     * rules/heuristics.yar) - never score them here. On this libyara
     * version the engine doesn't deliver private matches to this
     * callback at all, but that filtering is the engine's business;
     * scoring must not silently double-count (15+15+40=70 instead of
     * the intended 40) if that ever changes. */
    if (RULE_IS_PRIVATE(rule))
      return CALLBACK_CONTINUE;

    ctx->matched = 1;
    ctx->match_count++;

    /* Every rule in the .yar files under rules/ carries a `weight` meta; a rule
     * missing one contributes 0 rather than crashing or silently
     * auto-convicting - fail toward "needs corroboration", not
     * toward "convict on anything". */
    yr_rule_metas_foreach(rule, meta) {
      if (meta->type == META_TYPE_INTEGER &&
          strcmp(meta->identifier, "weight") == 0) {
        ctx->score += (int)meta->integer;
      }
      if (meta->type == META_TYPE_BOOLEAN && meta->integer &&
          strcmp(meta->identifier, "override") == 0) {
        ctx->override_matched = 1;
      }
    }

    /* Collect every visible match rather than stopping at the first -
     * corroboration across unrelated weak signals is exactly what pushes
     * a file over MALICIOUS_SCORE_THRESHOLD. (Private building blocks
     * never reach here - skipped above - so the compound rule's weight
     * already stands alone.) */
    if (remaining > 1) {
      snprintf(ctx->rule_name + used, remaining, "%s%s", used > 0 ? "," : "",
               rule->identifier);
    }
    return CALLBACK_CONTINUE;
  }

  return CALLBACK_CONTINUE;
}

/*
 * Records one completed scan into the ring buffer described by struct
 * verdict_record above. Called exactly once, from perform_scan()'s
 * single exit path, so every scan - kernel-triggered or on-demand,
 * clean or malicious, YARA/fuzzy/TLSH/no-rules-loaded - gets an entry.
 */
static void record_verdict_history(uint32_t pid, uid_t uid, const char *path,
                                    const char *sha256_hex, uint8_t verdict,
                                    const char *rule_name, int score,
                                    bool on_demand) {
  struct verdict_record *rec;

  pthread_mutex_lock(&verdict_history_lock);
  rec = &verdict_history[verdict_history_next];
  rec->id = verdict_history_next_id++;
  rec->timestamp = time(NULL);
  rec->pid = pid;
  rec->uid = uid;
  snprintf(rec->path, sizeof(rec->path), "%s", path ? path : "");
  snprintf(rec->sha256_hex, sizeof(rec->sha256_hex), "%s",
           sha256_hex ? sha256_hex : "");
  rec->verdict = verdict;
  snprintf(rec->rule_name, sizeof(rec->rule_name), "%s",
           rule_name ? rule_name : "");
  rec->score = score;
  rec->on_demand = on_demand;

  verdict_history_next = (verdict_history_next + 1) % AVD_VERDICT_HISTORY_MAX;
  if (verdict_history_count < AVD_VERDICT_HISTORY_MAX)
    verdict_history_count++;
  pthread_mutex_unlock(&verdict_history_lock);
}

/*
 * Parses one quarantine sidecar file (see write_quarantine_meta()) into
 * `out`. Returns 0 on success, -1 if the file couldn't be opened or had
 * no ORIGINAL_PATH= line (the one field restore/list genuinely can't
 * proceed without). Unrecognized lines are ignored rather than treated
 * as an error - forward compatible with new fields added later.
 */
static int read_quarantine_meta(const char *meta_path,
                                struct quarantine_meta *out) {
  FILE *f = fopen(meta_path, "r");
  /* 3x PATH_MAX: ORIGINAL_PATH/RULE_NAME are percent-escaped on write
   * (see write_quarantine_meta()), so the longest single line is an
   * escaped full-length path, not a raw one. An undersized buffer here
   * would split that line across two fgets() reads and truncate the
   * path on restore - the exact bug escaping was added to close. */
  char line[PATH_MAX * WIRE_ESCAPE_MAX_EXPANSION + 64];

  if (!f)
    return -1;

  memset(out, 0, sizeof(*out));
  out->original_mode = 0600; /* sane fallback if ORIGINAL_MODE is
                              * missing or unparseable */

  while (fgets(line, sizeof(line), f)) {
    size_t len = strlen(line);

    if (len > 0 && line[len - 1] == '\n') {
      line[--len] = '\0';
    } else {
      /* No newline: either the line is longer than the buffer (fgets()
       * split it, and the tail - whose start a filename's author
       * controls - would be parsed below as a fresh "KEY=value" line:
       * field injection) or it is the final line of a write that was
       * cut short (crash/ENOSPC), where ORIGINAL_PATH may be a
       * truncated prefix that would aim a privileged restore at a
       * shortened destination. write_quarantine_meta() ends every line
       * with a newline and sizes the buffer for the escaped maximum, so
       * neither case is something it produces. Fail closed on the whole
       * sidecar rather than trust a fragment. */
      fclose(f);
      return -1;
    }

    /* "%.*s" with an explicit precision, not a bare "%s" - `line` is a
     * 3*PATH_MAX stack buffer whose actual content length gcc can't
     * bound at compile time, so a bare "%s" into these smaller fixed
     * struct fields trips -Wformat-truncation. Same pattern already
     * used by load_fuzzy_corpus()/load_tlsh_corpus() above for the
     * identical reason.
     *
     * Unescape BEFORE truncating into the field: the escaped form is
     * up to 3x the raw value, so truncating first could split a "%XX"
     * triplet and leave literal escape junk at the tail. Unescaping
     * the value in place (it only ever shrinks) and then bounding the
     * copy keeps an over-long value a clean prefix-truncation instead.
     * Pre-escape sidecars (plain paths, no '%') decode to themselves,
     * so old metadata keeps working - except a pre-existing path
     * containing a literal "%XX" hex-looking sequence, which now
     * decodes (documented in docs/avd-socket-protocol.md). */
    if (!strncmp(line, "ORIGINAL_PATH=", 14)) {
      char *val = line + 14;
      wire_unescape(val);
      snprintf(out->original_path, sizeof(out->original_path), "%.*s",
               (int)sizeof(out->original_path) - 1, val);
    }
    else if (!strncmp(line, "ORIGINAL_MODE=", 14))
      out->original_mode = (mode_t)strtoul(line + 14, NULL, 8);
    else if (!strncmp(line, "ORIGINAL_UID=", 13))
      out->original_uid = (uid_t)strtoul(line + 13, NULL, 10);
    else if (!strncmp(line, "ORIGINAL_GID=", 13))
      out->original_gid = (gid_t)strtoul(line + 13, NULL, 10);
    else if (!strncmp(line, "TIMESTAMP=", 10))
      out->timestamp = (time_t)strtoll(line + 10, NULL, 10);
    else if (!strncmp(line, "RULE_NAME=", 10)) {
      char *val = line + 10;
      wire_unescape(val);
      snprintf(out->rule_name, sizeof(out->rule_name), "%.*s",
               (int)sizeof(out->rule_name) - 1, val);
    }
    else if (!strncmp(line, "SHA256=", 7))
      snprintf(out->sha256_hex, sizeof(out->sha256_hex), "%.*s",
               (int)sizeof(out->sha256_hex) - 1, line + 7);
  }
  fclose(f);

  if (out->original_path[0] == '\0')
    return -1;

  return 0;
}

/*
 * Writes the sidecar `<name>.meta` next to a quarantined file, called
 * from quarantine_file() before that function chmod's the quarantine
 * copy to 0000 - see quarantine_file()'s own comment for why this has
 * to happen first. `orig_st` (may be NULL if the pre-quarantine fstat()
 * failed) supplies the mode/uid/gid to restore later; without it,
 * restore falls back to 0600/root:root rather than failing outright.
 *
 * Created through the quarantine dirfd (`qdirfd`/`name`), not a full
 * path: the same pinning as the linkat()/copy/chmod steps, so content
 * and sidecar always land in the same directory object even if
 * quarantine_dir is renamed or replaced after open_quarantine_dir().
 * A path-based sidecar could instead land in the replacement
 * directory - or fail - while the content stayed pinned, leaving an
 * unrestorable entry (restore needs the sidecar for the original
 * path) that non-root QUARANTINE LIST clients can't see either.
 *
 * ORIGINAL_PATH is written LAST and has no field after it - kept from
 * the days when the raw path was written verbatim: a Linux filename
 * may legally contain a literal newline, which under fgets()-line
 * reading would then corrupt whatever line came after it. Paths are
 * now percent-escaped on write (see wire_escape.h), so an embedded
 * newline survives as "%0A" and the ordering is just belt-and-braces -
 * but the escape is what actually closes it (#59's root cause, #64
 * item 2), since escaping also protects the wire rows built from the
 * same value, which last-line placement alone could never do.
 */
static int write_quarantine_meta(int qdirfd, const char *name,
                                 const struct stat *orig_st,
                                 const char *orig_path, const char *rule_name,
                                 const char *sha256_hex) {
  /* NAME_MAX is not the bound here - `name` is the PATH_MAX buffer
   * built by quarantine_file() ("<pid>_<nanotime>_<base>.quarantined"),
   * so appending ".meta" needs headroom beyond it for gcc's
   * -Wformat-truncation to prove this can't overflow (same margin
   * avctl.c's do_save() uses for its own "%s.tmp" append). */
  char meta_name[PATH_MAX + 8];
  FILE *f;
  int mfd;
  int mn;
  /* Escaped form of the two free-text fields: without this, a newline
   * in orig_path would truncate ORIGINAL_PATH on read (fgets splits
   * lines), and a tab/newline would later break the tab/newline-framed
   * control rows built from the sidecar (#59, #64 item 2). Sized 3x
   * (WIRE_ESCAPE_MAX_EXPANSION) so escaping cannot truncate; a -1 here
   * fails the sidecar write rather than recording a half-escaped path. */
  char esc_path[sizeof(((struct quarantine_meta *)0)->original_path) *
                WIRE_ESCAPE_MAX_EXPANSION + 1];
  char esc_rule[sizeof(((struct quarantine_meta *)0)->rule_name) *
                WIRE_ESCAPE_MAX_EXPANSION + 1];

  /* Fail closed on truncation: a silently-truncated meta name would
   * attach the sidecar to the wrong file (or a different directory)
   * with no error, leaving a quarantine entry unrestorable. `name`
   * holds no '/' (quarantine_file() builds it from fixed fields plus
   * a basename), so the openat() below cannot escape the pinned
   * directory - refuse rather than rely on the caller if that ever
   * stops holding. */
  if (strchr(name, '/') != NULL)
    return -1;
  mn = snprintf(meta_name, sizeof(meta_name), "%s.meta", name);
  if (mn < 0 || (size_t)mn >= sizeof(meta_name))
    return -1;
  /* O_EXCL|O_NOFOLLOW, not fopen("w"): name itself is an
   * unpredictable pid+nanotime name (see quarantine_file()), so a
   * planted symlink here is impractical - but openat() would still
   * follow one if it ever existed, and O_EXCL also turns a
   * same-nanosecond collision into a loud failure instead of a
   * silent clobber. Best-effort either way (caller logs, quarantine
   * itself still stands). */
  mfd = openat(qdirfd, meta_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
               0600);
  if (mfd < 0)
    return -1;
  f = fdopen(mfd, "w");
  if (!f) {
    close(mfd);
    unlinkat(qdirfd, meta_name, 0);
    return -1;
  }

  if (wire_escape(orig_path ? orig_path : "", esc_path, sizeof(esc_path)) != 0 ||
      wire_escape(rule_name ? rule_name : "", esc_rule, sizeof(esc_rule)) != 0) {
    close(mfd);
    unlinkat(qdirfd, meta_name, 0);
    return -1;
  }

  if (fprintf(f, "ORIGINAL_MODE=%o\n", orig_st ? (orig_st->st_mode & 07777) : 0600) < 0 ||
      fprintf(f, "ORIGINAL_UID=%d\n", orig_st ? (int)orig_st->st_uid : 0) < 0 ||
      fprintf(f, "ORIGINAL_GID=%d\n", orig_st ? (int)orig_st->st_gid : 0) < 0 ||
      fprintf(f, "TIMESTAMP=%lld\n", (long long)time(NULL)) < 0 ||
      fprintf(f, "RULE_NAME=%s\n", esc_rule) < 0 ||
      fprintf(f, "SHA256=%s\n", sha256_hex ? sha256_hex : "") < 0 ||
      fprintf(f, "ORIGINAL_PATH=%s\n", esc_path) < 0) {
    fclose(f);
    unlinkat(qdirfd, meta_name, 0);
    return -1;
  }

  if (fclose(f) != 0) {
    unlinkat(qdirfd, meta_name, 0);
    return -1;
  }
  return 0;
}

/* True when `path` carries an extended POSIX access ACL, or when that
 * cannot be ruled out. With an ACL present, stat() reports the ACL mask
 * as the group bits, so a root:root directory can look like a plain 0775
 * while a named user or group in the ACL can still replace entries in
 * it. A trivial ACL is not stored as an xattr, so "no xattr" means the
 * mode bits are the whole story. Fails closed: any error other than
 * "no such attribute" or "no xattr support" counts as an ACL. */
static bool dir_has_posix_acl(const char *path) {
  if (lgetxattr(path, "system.posix_acl_access", NULL, 0) >= 0)
    return true;
  return !(errno == ENODATA || errno == ENOTSUP);
}

/* Trust policy for one existing path component: lstat (never stat, so
 * a symlink is seen rather than followed), must be a real directory
 * owned by the daemon's own euid (avd runs as root, so in practice uid
 * 0) or by root, with no group/other write access unless the sticky
 * bit excuses it when allow_sticky_ww is set - see
 * dir_hierarchy_trusted() for how the flag differs between final and
 * ancestor components).
 *
 * One further exception, for ANCESTORS only (is_ancestor): group-write
 * is tolerated on a directory owned by uid 0 AND gid 0 (other-write is
 * never tolerated this way). Stock Fedora 43 Cloud ships "/" as
 * drwxrwxr-x root:root (image-builder umask 0002), and without this
 * avd cannot start its control socket or quarantine there. It relies
 * on Linux's convention that gid 0 has no non-root members, so
 * group-write by gid 0 is root-equivalent. That assumption does NOT
 * hold on BSD (gid 0 is wheel) or in OpenShift-style containers
 * (arbitrary non-root uids with primary gid 0); avd is Linux/systemd
 * only, and anything that targets such an environment must revisit
 * this. The exception is also withheld when the directory has an
 * extended POSIX ACL (dir_has_posix_acl()), since an ACL can grant a
 * non-root user write access without any non-root member of gid 0. The
 * final component (socket parent, quarantine dir) never gets
 * the exception. Returns 0 if trusted, -1 (error printed) otherwise. */
static int trust_one_component(const char *label, const char *comp,
                               bool allow_sticky_ww, bool is_ancestor) {
  struct stat st;
  uid_t euid = geteuid();

  if (lstat(comp, &st) != 0) {
    fprintf(stderr, "avd: %s \"%s\" vanished: %s\n", label, comp,
            strerror(errno));
    return -1;
  }
  if (S_ISLNK(st.st_mode)) {
    fprintf(stderr, "avd: %s \"%s\" is a symlink - refusing to follow it\n",
            label, comp);
    return -1;
  }
  if (!S_ISDIR(st.st_mode)) {
    fprintf(stderr, "avd: %s \"%s\" exists but is not a directory\n", label,
            comp);
    return -1;
  }
  if (st.st_uid != euid && st.st_uid != 0) {
    fprintf(stderr,
            "avd: %s \"%s\" is owned by uid %d - refusing to use a directory an unprivileged user controls\n",
            label, comp, (int)st.st_uid);
    return -1;
  }
  if ((st.st_mode & (S_IWGRP | S_IWOTH)) &&
      (!allow_sticky_ww || !(st.st_mode & S_ISVTX)) &&
      !(is_ancestor && (st.st_mode & (S_IWGRP | S_IWOTH)) == S_IWGRP &&
        st.st_uid == 0 && st.st_gid == 0 && !dir_has_posix_acl(comp))) {
    fprintf(stderr,
            "avd: %s \"%s\" is writable by other users%s - refusing to use a directory other users can modify\n",
            label, comp,
            allow_sticky_ww ? " without the sticky bit" : "");
    return -1;
  }
  return 0;
}

/* Full-hierarchy version of the trust gate: validating only the final
 * component leaves a gap - a writable non-sticky ancestor lets an
 * unprivileged user rename a root-owned mode-0755 directory after the
 * check (e.g. attacker-owned /tmp/attacker replaced wholesale, taking
 * /tmp/attacker/socket-parent with it), and every later path-based op
 * (bind/chmod by path, quarantine renames) re-resolves through the
 * swapped ancestor. So every ancestor from / down is checked with the
 * same ownership/symlink rules, shallow to deep: a symlinked ancestor
 * fails before anything beneath it is even examined (deeper prefixes
 * are never resolved through it), and an attacker-owned or
 * attacker-writable one fails on its own terms. Ancestors allow the
 * sticky exception unconditionally: a sticky ancestor (like /tmp
 * itself) cannot be renamed by non-owners, and without the exception
 * no chain beneath /tmp could ever validate - including the test
 * suite's throwaway dirs. The FINAL component uses allow_sticky_ww:
 * false keeps it strictly unshared (the quarantine dir - no group or
 * other write at all, so nobody else can even plant fake entries
 * there), true additionally permits a sticky-shared final dir (the
 * socket parent - a sticky socket dir is safe because only the entry
 * owner can touch the socket, and every socket op re-verifies it).
 * (".." and "." segments need no special handling: neither can be a
 * symlink, and each literal prefix is still lstat'd for
 * ownership/mode.) Applied on every path - including after a
 * successful mkdir(), whose fresh directory is ours but whose
 * ancestors merely allowed its creation (root can mkdir inside an
 * attacker-owned tree just as easily as anywhere else). Once the
 * whole chain is trusted, no unprivileged user can modify any of it -
 * which is also what closes the check-then-use gap without pinned fds
 * for every later operation: the window remains in theory, but there
 * is nobody left who is both unprivileged and able to write through
 * it. Returns 0 if the whole chain is trusted, -1 otherwise. */
static int dir_hierarchy_trusted(const char *label, const char *dir,
                                 bool allow_sticky_ww) {
  char buf[PATH_MAX];
  size_t len, i;
  int sn;

  if (!dir[0] || dir[0] != '/') {
    fprintf(stderr, "avd: %s \"%s\" must be an absolute path\n", label,
            dir);
    return -1;
  }
  sn = snprintf(buf, sizeof(buf), "%s", dir);
  if (sn < 0 || (size_t)sn >= sizeof(buf)) {
    fprintf(stderr, "avd: %s path too long: \"%s\"\n", label, dir);
    return -1;
  }
  /* Strip trailing slashes so "/a/b/" checks "/a/b" (root "/" keeps
   * its own slash). */
  len = strlen(buf);
  while (len > 1 && buf[len - 1] == '/')
    buf[--len] = '\0';
  /* "/" itself is an ancestor of everything: sticky-tolerant, like
   * all non-final components. (In practice root-owned 555/755.) */
  if (len == 1) {
    /* The directory IS "/": it is the final component, so it gets the
     * caller's policy and never the ancestor exception (a socket in
     * "/" with "/" group-writable must stay refused). */
    return trust_one_component(label, "/", allow_sticky_ww, false);
  }
  if (trust_one_component(label, "/", true, true) != 0)
    return -1;
  /* Every deeper prefix ending at a component boundary, shallow
   * first. Consecutive slashes yield empty segments, skipped. The
   * boundary at i == len is the final component and gets the
   * caller's allow_sticky_ww; anything before it is an ancestor. */
  for (i = 1; i <= len; i++) {
    if (buf[i] == '/' || buf[i] == '\0') {
      char saved;
      bool is_final = (i == len);
      int r;

      if (i == 1 || buf[i - 1] == '/')
        continue; /* leading or doubled slash: no new component */
      saved = buf[i];
      buf[i] = '\0';
      r = trust_one_component(label, buf,
                              is_final ? allow_sticky_ww : true,
                              !is_final);
      buf[i] = saved;
      if (r != 0)
        return -1;
    }
  }
  return 0;
}

/* Validate the quarantine directory chain and hand back a held-open
 * fd for it (or -1): mkdir() tolerating EEXIST must not treat "a
 * symlink to /etc" the same as "the directory already exists" - an
 * attacker who pre-creates a symlink at quarantine_dir before avd
 * starts would otherwise redirect every quarantine write through it.
 * And the check runs after a successful mkdir() too: a fresh directory
 * is ours, but the ancestors that allowed its creation may still be
 * attacker-controlled (root can mkdir inside an attacker-owned tree
 * just as easily as anywhere else - an attacker-owned ancestor can
 * rename our new directory away afterwards). The full chain - not
 * just the final component - is validated, so no unprivileged user
 * can modify any of it.
 *
 * The returned fd is what closes the remaining check-then-use gap for
 * the quarantine link step (#64 item 1): quarantine_file() creates
 * through this fd rather than re-resolving quarantine_dir by path, so
 * validation and use refer to the same object. Re-check the fd's own
 * identity after opening (O_NOFOLLOW already fails a trailing symlink
 * closed, this confirms ownership/mode of what was actually opened):
 * directory, owned by our euid or root, no group/other write access.
 * Ancestor trust still rests on the chain validation above - the fd
 * pins the final component, not the whole path; the restore/delete/
 * list paths still resolve quarantine_dir by string (id-validated),
 * which is the documented residual, not a second pinning. The
 * sidecar is NOT part of that residual: write_quarantine_meta()
 * takes this fd plus a relative "<name>.meta", so content and sidecar
 * always land in the same directory object. */
static int open_quarantine_dir(void) {
  int dirfd;
  struct stat st;

  if (mkdir(quarantine_dir, 0700) != 0 && errno != EEXIST) {
    fprintf(stderr, "avd: could not create quarantine dir \"%s\": %s\n",
            quarantine_dir, strerror(errno));
    return -1;
  }
  if (dir_hierarchy_trusted("quarantine dir", quarantine_dir, false) != 0)
    return -1;
  dirfd = open(quarantine_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
  if (dirfd < 0) {
    fprintf(stderr, "avd: could not open quarantine dir \"%s\": %s\n",
            quarantine_dir, strerror(errno));
    return -1;
  }
  if (fstat(dirfd, &st) != 0 || !S_ISDIR(st.st_mode) ||
      (st.st_uid != geteuid() && st.st_uid != 0) ||
      (st.st_mode & (S_IWGRP | S_IWOTH))) {
    fprintf(stderr,
            "avd: quarantine dir \"%s\" failed identity recheck after open - refusing\n",
            quarantine_dir);
    close(dirfd);
    return -1;
  }
  return dirfd;
}

/* Fallback for quarantine_file()'s linkat() failing - see that
 * function's comment for the two real cases this covers (EXDEV:
 * quarantine dir on a different filesystem; ENOENT: the source's
 * link count already hit zero, e.g. an unlink()-then-replace race
 * rather than a rename()-away one - linkat(fd, "", ..., AT_EMPTY_PATH)
 * cannot resurrect a fully unlinked inode even though the fd itself
 * is still perfectly valid). Copies the already-open `fd`'s content
 * into `dst`, reading through `fd` rather than re-opening a path, so
 * this copy step itself reads the exact file that was scanned,
 * regardless of anything that may have happened to its original path
 * since - and regardless of which of the two cases above triggered
 * it. Does NOT unlink the original; the caller does that separately
 * once, since removing-by-path is the one operation here that still
 * has to re-resolve a path name and can't be done purely through `fd`
 * (see quarantine_file()'s identity re-check that guards it).
 *
 * Creates through the quarantine dirfd (`dirfd`/`name`), not a full
 * path: same pinning as the linkat() fast path, so validation and use
 * refer to the same directory object here too. */
static int write_all(int fd, const char *buf, size_t len);

static int copy_fd_to_at(int fd, int dirfd, const char *name) {
  int out_fd;
  char buf[65536];
  ssize_t n;
  int ret = 0;

  if (lseek(fd, 0, SEEK_SET) < 0)
    return -1;

  out_fd = openat(dirfd, name, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (out_fd < 0)
    return -1;

  for (;;) {
    n = read(fd, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR)
        continue;
      ret = -1;
      break;
    }
    if (n == 0)
      break;
    if (write_all(out_fd, buf, (size_t)n) != 0) {
      ret = -1;
      break;
    }
  }

  if (ret == 0 && fdatasync(out_fd) != 0)
    ret = -1;

  close(out_fd);

  if (ret != 0)
    unlinkat(dirfd, name, 0); /* best-effort cleanup of the partial copy */

  return ret;
}

/*
 * Removes quarantine_file()'s original at `path`, but only while that
 * name still refers to the inode `want` describes (the fstat() of the
 * scanned fd). Returns 0 once it is removed, 1 when refused because the
 * name is gone or now refers to another file, and -1 with errno set
 * on any other failure.
 *
 * unlink() has no fd form, so this pins the parent directory instead:
 * the identity check (fstatat) and the removal (unlinkat) both go
 * through one O_PATH dirfd. Swapping any directory on `path` for a
 * symlink, before or after the open(), can then only make the check
 * fail. It can never send the unlink somewhere else. A path-based
 * lstat()+unlink() pair could not promise that. Each call walked the
 * whole path again, so an ancestor swapped in between let root remove
 * a same-named file in an attacker-chosen directory (#132).
 *
 * What is left is a swap of the final name inside that one pinned
 * directory, between fstatat() and unlinkat(). Only a user who can
 * write to that directory can do that. They can only put in a file
 * they could already link or rename there, and could therefore remove
 * themselves: protected_hardlinks and the sticky bit stop them using
 * anyone else's. Flags 0 never removes a directory.
 */
static int unlink_original_pinned(const char *path, const struct stat *want) {
  char dir[PATH_MAX];
  const char *slash = strrchr(path, '/');
  const char *base;
  struct stat st;
  int dirfd;
  int rc;
  int saved_errno;

  if (!slash) {
    strcpy(dir, ".");
    base = path;
  } else {
    size_t len = slash == path ? 1 : (size_t)(slash - path);

    if (len >= sizeof(dir)) {
      errno = ENAMETOOLONG;
      return -1;
    }
    memcpy(dir, path, len);
    dir[len] = '\0';
    base = slash + 1;
  }
  if (!*base || !strcmp(base, ".") || !strcmp(base, "..")) {
    errno = EINVAL;
    return -1;
  }

  dirfd = open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (dirfd < 0)
    return errno == ENOENT || errno == ENOTDIR ? 1 : -1;

  if (fstatat(dirfd, base, &st, AT_SYMLINK_NOFOLLOW) != 0) {
    saved_errno = errno;
    close(dirfd);
    if (saved_errno == ENOENT)
      return 1;
    errno = saved_errno;
    return -1;
  }
  if (st.st_dev != want->st_dev || st.st_ino != want->st_ino) {
    close(dirfd);
    return 1;
  }

  rc = unlinkat(dirfd, base, 0);
  saved_errno = errno;
  close(dirfd);
  errno = saved_errno;
  return rc == 0 ? 0 : -1;
}

/*
 * Moves the already-open file `fd` into the quarantine directory and
 * chmod's it to 0000 (unreadable/unwritable/unexecutable by anyone,
 * including root without an explicit chmod back - a deliberate speed
 * bump against accidental re-execution, not real access control).
 * `path` is used for the destination's basename and log messages, and
 * for one narrow unlink described below - it does NOT drive identity
 * for the quarantine copy itself. Logs the outcome either way; a
 * quarantine failure does NOT block the verdict already being sent
 * back to the kernel for the kill.
 *
 * `fd` was opened once at the very top of handle_scan_request(),
 * before scanning even began, and has been read from (never
 * re-opened by path) for every step since - see that function's
 * comment. The quarantine copy is created via linkat(fd, "", qdirfd,
 * name, AT_EMPTY_PATH) - through the pinned quarantine dirfd from
 * open_quarantine_dir(), not AT_FDCWD with a full path (#64 item 1),
 * so the validated directory and the used one are the same open file
 * description. This creates a new directory entry pointing at fd's
 * underlying inode DIRECTLY, without re-walking `path`, so it's
 * immune to the swap-the-path race the previous, path-only version of
 * this function could only narrow (lstat/rename gap, double-swap)
 * rather than close: there's nothing left here to swap out from under
 * an fd-identified link. This is the "more complete fix" that
 * function's comment used to point at as a follow-up.
 *
 * NOTE: a plain rename() through /proc/self/fd/N looks like it should
 * do the same thing and was tried first - it doesn't. Verified
 * empirically: it always fails with EXDEV, because the kernel treats
 * the source as living on procfs itself for the cross-device check
 * rather than transparently resolving to the real file's actual
 * filesystem. linkat()+AT_EMPTY_PATH is the primitive that actually
 * targets the fd's real inode.
 *
 * linkat() can fail for reasons that have nothing to do with a swap -
 * same-filesystem-only like any hardlink (EXDEV if the quarantine dir
 * is elsewhere), and it cannot resurrect a fully unlinked inode
 * (ENOENT once `fd`'s link count hits zero - a real, not just
 * theoretical, case: an unlink()-then-replace race hits this, a
 * rename()-away-then-replace race doesn't, and an attacker doesn't
 * owe us a choice between the two). copy_fd_to() below is the
 * fallback for any such failure, still reading through `fd` rather
 * than `path` either way. Once the quarantine copy exists (by
 * whichever route), removing the ORIGINAL is the one step left that
 * still goes by name - unlink() has no fd-based equivalent. It goes
 * through unlink_original_pinned(), which checks the fd's identity and
 * unlinks through the same pinned parent dirfd, so a directory swapped
 * on `path` cannot redirect it. A mismatch only means the original
 * wasn't also cleaned up from its old location, never that the wrong
 * content got quarantined or a different file got removed.
 *
 * `rule_name`/`sha256_hex` (may be NULL/empty) are passed through only
 * for write_quarantine_meta()'s sidecar - purely informational, no
 * effect on the quarantine/unlink logic itself.
 */
static void quarantine_file(int fd, const char *path, const char *rule_name,
                            const char *sha256_hex) {
  /* Called through quarantine_scanned(), which holds fd's inode. */
  /* `name` is the entry created through the pinned quarantine dirfd
   * (linkat/copy/chmod/cleanup AND the "<name>.meta" sidecar all go
   * through it - #64 item 1, so the validated directory and the used
   * one are the same object even if quarantine_dir is renamed or
   * replaced afterwards); `dest` is the same entry as a full path,
   * for log messages only. */
  char dest[PATH_MAX];
  char name[PATH_MAX];
  const char *base;
  struct timespec ts;
  struct stat fd_st;
  struct stat orig_st;
  bool have_orig_st;
  bool linked;
  struct quarantine_hold copy_hold;
  int qdirfd;

  qdirfd = open_quarantine_dir();
  if (qdirfd < 0)
    return;

  /* Captured before linkat()/fchmodat() below - once linkat() succeeds,
   * `name` is a second directory entry for fd's SAME inode (a
   * hardlink, not a copy), so fchmodat(qdirfd, name, 0000) further down would
   * otherwise also be the last read of the original's own mode. This
   * is the one place in this function that needs the pre-quarantine
   * permissions, for write_quarantine_meta()'s restore record - not to
   * be confused with the fd_st fstat() later on, which is a distinct,
   * unrelated identity recheck immediately before the original's
   * unlink().
   *
   * If an earlier scan already locked this inode down (another hard link,
   * or an fd opened before that), this reads 0000. It is recorded as is:
   * an owner's own chmod 0000 looks the same, so taking the mode from the
   * earlier entry could grant more on restore than the file had. */
  have_orig_st = (fstat(fd, &orig_st) == 0);

  base = strrchr(path, '/');
  base = base ? base + 1 : path;

  /* <pid>_<nanotime>_<base> rather than <epoch>_<base>: two files
   * with the same basename quarantined within the same wall-clock
   * second used to collide on this name, and the second link/copy
   * silently clobbered the first (avd is single-threaded today, but
   * this shouldn't quietly break if that ever changes). PID plus a
   * monotonic-clock nanosecond reading is unique per call even if
   * two quarantines land in the same second. */
  clock_gettime(CLOCK_MONOTONIC, &ts);
  /* Fail closed on truncation: a silently-truncated name would quarantine
   * into the wrong directory entry with no error. `base` is
   * attacker-influenced (the scanned file's own basename), so both the
   * dirfd-relative name and the full display path are checked. */
  {
    int nn = snprintf(name, sizeof(name), "%d_%ld%09ld_%s.quarantined",
                        (int)getpid(), (long)ts.tv_sec, ts.tv_nsec, base);
    int dn;
    if (nn < 0 || (size_t)nn >= sizeof(name)) {
      fprintf(stderr, "avd: quarantine destination name would truncate - refusing\n");
      close(qdirfd);
      return;
    }
    dn = snprintf(dest, sizeof(dest), "%s/%s", quarantine_dir, name);
    if (dn < 0 || (size_t)dn >= sizeof(dest)) {
      fprintf(stderr, "avd: quarantine destination path would truncate - refusing\n");
      close(qdirfd);
      return;
    }
    /* `name` holds no '/' (built from fixed fields plus `base`, and a
     * basename by construction contains none), so the *at() calls below
     * cannot escape the pinned directory no matter what `base` held. */
  }

  /* Through the pinned dirfd, not AT_FDCWD with a full path: the
   * directory validated by open_quarantine_dir() and the directory
   * entered here are the same open file description, so no ancestor
   * swap in between can redirect the new entry. */
  linked = (linkat(fd, "", qdirfd, name, AT_EMPTY_PATH) == 0);
  if (!linked) {
    /* Fall back to the fd-based copy on ANY linkat failure, not just
     * EXDEV - see copy_fd_to_at()'s comment for why ENOENT (source fully
     * unlinked, not just renamed away) is an equally real case here,
     * and the copy is correct regardless of which one triggered it. */
    int linkat_errno = errno;

    if (copy_fd_to_at(fd, qdirfd, name) != 0) {
      fprintf(stderr,
              "avd: quarantine failed for \"%s\": linkat: %s; copy "
              "fallback: %s\n",
              path, strerror(linkat_errno), strerror(errno));
      close(qdirfd);
      return;
    }
  }

  /* The caller holds fd's inode, and a copy is a new one. Hold it too, until
   * it is locked down: the sidecar makes it restorable, and a restore could
   * otherwise move it out before the fchmodat(). No restore can know this
   * entry yet, so this waits only if the fstatat() fails, and then only for
   * a restore's short hold. If even that takes too long, drop the copy. */
  if (!linked) {
    struct stat copy_st;

    if (!quarantine_inode_lock(
            &copy_hold,
            fstatat(qdirfd, name, &copy_st, AT_SYMLINK_NOFOLLOW) == 0
                ? &copy_st
                : NULL,
            false)) {
      log_not_quarantined(path);
      unlinkat(qdirfd, name, 0);
      close(qdirfd);
      return;
    }
  }

  /* Sidecar metadata written before the chmod(dest, 0000) below, and
   * before the original is touched at all - the whole point of this
   * file is to survive even if a later step here fails, so the
   * quarantine stays restorable. Best-effort: a metadata write failure
   * is logged but doesn't abort the quarantine itself - an
   * unrestorable-by-GUI quarantine is still a successful quarantine,
   * same "logging failure isn't a quarantine failure" stance as
   * everywhere else in this function. */
  if (write_quarantine_meta(qdirfd, name,
                              have_orig_st ? &orig_st : NULL, path,
                              rule_name, sha256_hex) != 0)
    fprintf(stderr,
            "avd: could not write quarantine metadata for \"%s\" - restore "
            "via avctl will not be possible for this file\n",
            dest);

  /* Lock down the quarantine copy before touching the original at
   * all - this is what matters for "can this be re-executed". A
   * failed chmod means the copy is sitting there with whatever mode
   * the original had (potentially world-readable/executable), so
   * stop here rather than also removing the original: that would
   * trade a file we know the location and permissions of for one at
   * an unpredictable quarantine path that's LESS locked down, not
   * more. Best-effort remove the half-secured copy and leave the
   * original in place - a worse but at least contained outcome for
   * this specific (essentially unreachable in practice: this is a
   * freshly-created file we just opened successfully) failure. */
  if (fchmodat(qdirfd, name, 0000, 0) != 0) {
    fprintf(stderr, "avd: quarantined \"%s\" to \"%s\" but chmod failed: %s "
            "- leaving the original in place rather than removing it "
            "without a locked-down copy to show for it\n",
            path, dest, strerror(errno));
    unlinkat(qdirfd, name, 0);
    if (!linked)
      quarantine_inode_unlock(&copy_hold);
    close(qdirfd);
    return;
  }
  if (!linked)
    quarantine_inode_unlock(&copy_hold);

  /* Unlike the initial fd open at the top of handle_scan_request()
   * (which fails open on an inconclusive lstat - see that function's
   * comment), this fstat() is the immediate-pre-unlink recheck, and
   * gets the strict treatment: refuse rather than proceed if it
   * fails, matching this function's own stance everywhere else in
   * this recheck (a mismatch below also refuses). fstat() on our own
   * valid, already-successfully-read fd failing here would be
   * essentially unreachable in practice, but "essentially
   * unreachable" is exactly when failing closed instead of open costs
   * nothing and buys real margin. */
  if (fstat(fd, &fd_st) != 0) {
    fprintf(stderr,
            "avd: quarantined \"%s\" to \"%s\", but refusing to remove the "
            "original - fstat on our own fd failed unexpectedly: %s\n",
            path, dest, strerror(errno));
    close(qdirfd);
    return;
  }

  /* Removal is the one step here that has to go by name. It goes
   * through a pinned parent dirfd and re-checks the fd's identity there
   * - see unlink_original_pinned(). A mismatch means only that the
   * original is not also removed from its old location; the
   * quarantine copy above came from the fd either way. */
  switch (unlink_original_pinned(path, &fd_st)) {
  case 0:
    printf("avd: QUARANTINED \"%s\" -> \"%s\"%s\n", path, dest,
           linked ? "" : " (copy fallback)");
    break;
  case 1:
    fprintf(stderr,
            "avd: quarantined \"%s\" to \"%s\", but refusing to remove "
            "the original - path now resolves to a different file "
            "(possible symlink swap); remove it manually if "
            "appropriate\n",
            path, dest);
    break;
  default:
    fprintf(stderr, "avd: unlink of original \"%s\" failed: %s\n", path,
            strerror(errno));
    break;
  }
  close(qdirfd);
}

/* A scan's quarantine step: quarantine_file() with fd's inode held, so it
 * cannot overlap a restore of the same file. A network or FUSE filesystem
 * can fail fstat() on an open fd; the file is still quarantined then, with
 * every restore held off instead of just its own. If a restore has stalled
 * with the file, it is left where it is, so that the verdict is not late. */
static void quarantine_scanned(int fd, const char *path, const char *rule_name,
                               const char *sha256_hex) {
  struct quarantine_hold hold;
  struct stat st;

  if (!quarantine_inode_lock(&hold, fstat(fd, &st) == 0 ? &st : NULL,
                             false)) {
    log_not_quarantined(path);
    return;
  }
  quarantine_file(fd, path, rule_name, sha256_hex);
  quarantine_inode_unlock(&hold);
}

struct scan_result {
  uint8_t verdict; /* AV_VERDICT_CLEAN / AV_VERDICT_MALICIOUS */
  char rule_name[AV_RULE_NAME_MAXLEN + 1];
  int score; /* YARA aggregate score - 0 for a fuzzy/TLSH-only match or
             * a clean result; supplementary info, not authoritative */
  char sha256_hex[65];
  /* True when a detection layer errored out rather than reaching a
   * conclusion - YARA never ran or timed out, a hash failed, etc.
   * `verdict` is still CLEAN in that case, because perform_scan() fails
   * open by design and every existing caller depends on that. This
   * field exists so a caller that must NOT fail open can tell "scanned
   * and found nothing" apart from "did not finish scanning"; ignoring
   * it preserves the old behaviour exactly.
   *
   * Deliberately NOT set by the hash size gates (issue #3's sha256 cap,
   * fuzzy_tlsh_size_ok()): those are a policy decision that a file is
   * too big to hash, not a failure, and (for under-cap files) YARA
   * still scans it. Treating them as inconclusive would make
   * fail-closed deny every large binary on a marked mount, which is a
   * denial of service wearing a security hat. The YARA stage's own
   * skip paths (over-cap, budget-exhausted, torn snapshot) DO set it:
   * there YARA itself never reached a verdict, so clean would be a
   * claim about content that was never examined. */
  bool incomplete;
  /* True when no verdict could be produced at all, as opposed to a scan
   * that ran and some layer of it was inconclusive: the scan worker
   * crashed, replied garbage or missed its deadline, or none was free
   * before the request's deadline. Always implies `incomplete`.
   * Callers that can say "no verdict" (the kernel reply, via
   * AV_VERDICT_UNAVAILABLE) must not turn it into CLEAN, and it is not
   * recorded in verdict history, which only holds verdicts. */
  bool unavailable;
};

/* Shared byte budget for the YARA snapshot copies (see
 * YARA_SNAPSHOT_BUDGET_BYTES). perform_scan() runs on many threads at
 * once, so the reservation check-and-add must be atomic - hence the
 * mutex. yara_snapshot_inflight is only ever touched under it. */
static pthread_mutex_t yara_snapshot_lock = PTHREAD_MUTEX_INITIALIZER;
static size_t yara_snapshot_inflight = 0;

/* Reserve `need` snapshot bytes. Returns false without reserving
 * anything when the budget is exhausted - the caller then skips YARA
 * as incomplete (fuzzy/TLSH still run) rather than malloc()'ing past
 * the aggregate bound. */
/* Set only inside a scan worker process (see scanproc_child_main()).
 * A worker handles one scan at a time, and the daemon owns the real
 * snapshot budget: it reserves before dispatching and passes down how
 * many bytes the worker may use, so in a worker "reserve" means "fits
 * in what the daemon granted" and nothing is accounted locally. */
static bool scanproc_child_mode;
static int scanproc_child_sfd = -1;
static uint64_t scanproc_child_granted;
static uint64_t scanproc_child_hint;
static struct timespec scanproc_child_deadline;
static bool scanproc_child_have_deadline;
/* The daemon's own fstat() of the file, for scan_fstat(). */
static struct stat scanproc_child_st;
static bool scanproc_child_have_st;
static bool scanproc_child_used_st;

/* How much of the request's remaining time is held back from the YARA
 * stage so the worker can reply before the deadline that kills it.
 * Without it a scan that runs to its YARA timeout - the outcome a
 * hostile file has most influence over - would finish at the same
 * instant as the deadline and cost a healthy worker its life. */
#define AVD_SCANPROC_REPLY_MARGIN_MS 1000

static void scanproc_child_notify_release(void);
static int rules_img_load(void);
static uint64_t scanproc_child_request_grant(uint64_t need);

/* Remaining time in nanoseconds from both fields. Comparing truncated
 * milliseconds would report expiry while up to 999999 ns are still left. */
static int64_t scanproc_remaining_ns(const struct timespec *deadline,
                                     const struct timespec *now) {
  if (!deadline || (deadline->tv_sec == 0 && deadline->tv_nsec == 0))
    return INT64_MAX;
  return (int64_t)(deadline->tv_sec - now->tv_sec) * 1000000000LL +
         (int64_t)(deadline->tv_nsec - now->tv_nsec);
}

/* fstat() of the file being scanned. A FUSE file system mounted without
 * allow_other (an AppImage started by root, say) lets a worker's user read
 * the descriptor it was given but not fstat() it. The daemon's result then
 * stands in for it. That one is from before the scan, so the reply says it
 * was used and the daemon looks for changes itself, see scan_dispatch(). */
static int scan_fstat(int fd, struct stat *st) {
  if (fstat(fd, st) == 0)
    return 0;
  if (!scanproc_child_mode || !scanproc_child_have_st)
    return -1;
  *st = scanproc_child_st;
  scanproc_child_used_st = true;
  return 0;
}

/* Whether the content may have changed between two fstat()s of a file. */
static bool scan_stat_changed(const struct stat *a, const struct stat *b) {
  return a->st_size != b->st_size ||
         a->st_mtim.tv_sec != b->st_mtim.tv_sec ||
         a->st_mtim.tv_nsec != b->st_mtim.tv_nsec ||
         a->st_ctim.tv_sec != b->st_ctim.tv_sec ||
         a->st_ctim.tv_nsec != b->st_ctim.tv_nsec;
}

/* YARA timeout for the scan in progress. In the daemon it is the plain
 * tunable. In a worker it is derived from the request's absolute
 * deadline at the moment YARA starts, so time already spent queueing
 * for a worker and hashing the file counts against it, minus the reply
 * margin. It is rounded up and never below one second (0 would mean "no
 * timeout" to YARA); the absolute deadline the daemon enforces in
 * scanproc_roundtrip() is what is exact, and only a request with about a
 * second or less left can have YARA run into it. */
static int scan_yara_timeout_secs(void) {
  struct timespec now;
  long left_ms, secs;

  if (!scanproc_child_mode || !scanproc_child_have_deadline)
    return avd_scan_timeout_secs;

  clock_gettime(CLOCK_MONOTONIC, &now);
  /* Normalize the subtraction, then convert once (see perform_scan()):
   * a raw nanosecond difference can be negative across a second
   * boundary, and integer division truncates toward zero, inflating
   * the remaining time. */
  left_ms = (long)(((long long)scanproc_child_deadline.tv_sec *
                        1000000000LL +
                    (long long)scanproc_child_deadline.tv_nsec -
                    ((long long)now.tv_sec * 1000000000LL +
                     (long long)now.tv_nsec)) /
                   1000000LL);
  secs = (left_ms - AVD_SCANPROC_REPLY_MARGIN_MS + 999) / 1000;
  if (secs < 1)
    secs = 1;
  if (secs > avd_scan_timeout_secs)
    secs = avd_scan_timeout_secs;
  return (int)secs;
}

static bool yara_snapshot_reserve(size_t need) {
  bool ok = false;

  if (scanproc_child_mode) {
    /* The size is known only after SHA-256, just before allocation. Ask
     * the daemon for the bytes now instead of relying on a grant made
     * before the worker was even handed the file. */
    scanproc_child_granted = scanproc_child_request_grant((uint64_t)need);
    return (uint64_t)need <= scanproc_child_granted;
  }

  pthread_mutex_lock(&yara_snapshot_lock);
  /* Compare against the remaining budget instead of summing inflight+need:
   * a grant_bytes from a worker can be large enough to wrap size_t and
   * make the sum appear to fit, which would uncharge other live scans. */
  if (yara_snapshot_inflight <= YARA_SNAPSHOT_BUDGET_BYTES &&
      need <= YARA_SNAPSHOT_BUDGET_BYTES - yara_snapshot_inflight) {
    yara_snapshot_inflight += need;
    ok = true;
  }
  pthread_mutex_unlock(&yara_snapshot_lock);
  return ok;
}

/* Release a previously reserved `held` bytes. Every reserve has
 * exactly one matching release on every path out of the YARA stage
 * (including the yr_rules_scan_mem() error goto) - the clamp below is
 * purely defensive so an accounting bug can never wedge the budget
 * above zero and starve all future YARA scans. */
static void yara_snapshot_release(size_t held) {
  if (scanproc_child_mode) {
    /* The daemon owns the budget; tell it the snapshot is gone. */
    scanproc_child_notify_release();
    return;
  }
  pthread_mutex_lock(&yara_snapshot_lock);
  if (yara_snapshot_inflight >= held)
    yara_snapshot_inflight -= held;
  else
    yara_snapshot_inflight = 0;
  pthread_mutex_unlock(&yara_snapshot_lock);
}

/* Diagnostic read of the in-flight total for the budget-exhausted log
 * line below. The counter lives under yara_snapshot_lock, so a plain
 * read from a scan worker would race concurrent reserve/release
 * updates - copy it under the lock instead. */
static size_t yara_snapshot_inflight_bytes(void) {
  size_t in_flight;

  if (scanproc_child_mode)
    return (size_t)scanproc_child_hint;

  pthread_mutex_lock(&yara_snapshot_lock);
  in_flight = yara_snapshot_inflight;
  pthread_mutex_unlock(&yara_snapshot_lock);
  return in_flight;
}

/*
 * Pure analysis half of file scanning - SHA-256, YARA, then fuzzy/TLSH
 * fallback - reporting through `out` and `*owner_uid_out`. It does NOT
 * quarantine or record history: perform_scan() below applies those
 * from the result. Used (via perform_scan()) by handle_scan_request()
 * (kernel-triggered, netlink), cmd_scan() (on-demand, control socket)
 * and the fanotify exec gate - see each caller for how they report
 * `out` over their own transport; this function touches none.
 *
 * `fd` must already be open for reading - opening is the caller's
 * responsibility, deliberately kept out of this shared core since a
 * failed open means something different to each caller (fail-open and
 * tell the kernel CLEAN for the netlink path, vs. an ERR reply for the
 * interactive on-demand path). `sha256_hex` may be NULL/empty - kernel
 * scans always have one (precomputed via av/sigtable.c), on-demand
 * scans never do, and this fills one in via sha256_fd() either way.
 * `pid` is 0 for on-demand scans (no owning process - see struct
 * verdict_record's own comment).
 */
static void scan_core(int fd, const char *path, const char *sha256_hex,
                      uint32_t pid, bool on_demand, struct scan_result *out,
                      uid_t *owner_uid_out) {
  struct yara_match_ctx ctx = {.matched = 0,
                               .match_count = 0,
                               .score = 0,
                               .override_matched = 0,
                               .rule_name = ""};
  char sha256_buf[65] = "";
  const char *hash;
  int ret;
  struct stat owner_st;
  /* (uid_t)-1 (never a real uid) if the fstat() fails - callers treat
   * that as "owner unknown", visible to root only. See struct
   * verdict_record's uid field comment. */
  uid_t owner_uid =
      scan_fstat(fd, &owner_st) == 0 ? owner_st.st_uid : (uid_t)-1;
  /* SHA256 size gate (issue #3): sha256_fd() used to stream the whole
   * file with no timeout, unlike YARA (avd_scan_timeout_secs) and
   * fuzzy/TLSH (MAX_FUZZY_TLSH_FILE_SIZE). Two layers now, mirroring
   * the fuzzy path's own fast-reject plus capped-read shape: the
   * fstat() check below skips obviously-huge files without starting
   * a hash at all, and sha256_fd()'s max_bytes bound enforces the
   * same cap during the read itself, so a file that grows past the
   * snapshot mid-scan still can't keep a worker busy past cap+1
   * bytes. Both layers fail open, matching fuzzy_tlsh_size_ok(). */
  bool sha256_size_ok = true;
  if (owner_uid != (uid_t)-1 &&
      owner_st.st_size > (off_t)MAX_FUZZY_TLSH_FILE_SIZE) {
    fprintf(stderr,
            "avd: skipping sha256 hash - file is %lld bytes, over the %d cap\n",
            (long long)owner_st.st_size, MAX_FUZZY_TLSH_FILE_SIZE);
    sha256_size_ok = false;
  }

  memset(out, 0, sizeof(*out));
  out->verdict = AV_VERDICT_CLEAN;

  if (sha256_hex && sha256_hex[0])
    hash = sha256_hex;
  else if (!sha256_size_ok)
    hash = ""; /* fast-path reject above already logged */
  else {
    int sret = sha256_fd(fd, sha256_buf, MAX_FUZZY_TLSH_FILE_SIZE);
    if (sret == 0)
      hash = sha256_buf;
    else {
      /* -2 means the file grew over the cap mid-read (the fstat()
       * snapshot was under it); -1 is a plain I/O error. Either
       * way, proceed without a hash rather than failing the scan
       * over it. */
      if (sret == -2) {
        fprintf(stderr,
                "avd: skipping sha256 hash - file grew over the %d cap "
                "during read\n",
                MAX_FUZZY_TLSH_FILE_SIZE);
      } else {
        /* A plain I/O error, not the size policy: the file was
         * supposed to be hashable and wasn't, so signature matching
         * could not happen at all. Was silent before; a fail-closed
         * caller needs to be able to say why it denied. */
        fprintf(stderr, "avd: sha256 of \"%s\" failed - hash unavailable\n",
                path);
        out->incomplete = true;
      }
      hash = "";
    }
  }

  printf("avd: %sscan \"%s\" pid=%u sha256=%s\n",
         on_demand ? "on-demand " : "", path, pid, hash[0] ? hash : "(unknown)");

  if (!compiled_rules) {
    /* Nothing to scan with - every result here is vacuously clean. */
    out->incomplete = true;
    goto record;
  }

  /* sha256_fd() above drains through a dup()'d handle, and dup() shares
   * the underlying file offset with the original fd (same open file
   * description) - so on any on-demand scan (no precomputed sha256_hex,
   * i.e. every avctl/GUI SCAN request) `fd` is sitting at EOF here.
   * The snapshot copy below reads with pread() and the fuzzy/TLSH
   * stages rewind their own dup()s, so none of them depends on this -
   * but leave the offset normalized rather than handing an EOF-sitting
   * fd down the pipeline. Fail open on a rewind error, matching this
   * function's stance on inconclusive information elsewhere. */
  if (lseek(fd, 0, SEEK_SET) < 0) {
    fprintf(stderr, "avd: lseek(\"%s\", SEEK_SET) before YARA scan failed: "
                    "%s - failing open\n",
            path, strerror(errno));
    out->incomplete = true;
    goto record;
  }

  /* YARA size gate (issue #60, follow-up to #3): every other
   * unbounded-read path in perform_scan() has a file-size gate except
   * this one. The fuzzy/TLSH paths fast-reject via fuzzy_tlsh_size_ok()
   * and the SHA-256 path fast-rejects via sha256_size_ok above, both
   * against MAX_FUZZY_TLSH_FILE_SIZE. YARA had only
   * avd_scan_timeout_secs, which bounds one scan's wall-clock but not
   * the aggregate cost of a burst: TIMEOUT_SECS per worker x N workers
   * of saturated pool means kernel-side scans queue past
   * avd_scan_queue_max and fail open. Two layers, mirroring the
   * SHA-256 path's fast-reject plus capped-read shape:
   *
   * 1. Fast-reject on the already-available owner_st snapshot (no extra
   *    syscall, same snapshot the SHA-256 gate used). Over-cap files
   *    skip YARA, mark incomplete, and continue to the fuzzy/TLSH
   *    stages (which enforce the same cap themselves) rather than
   *    reporting a YARA-clean verdict.
   * 2. Enforcement: the scan itself runs over a stable snapshot of at
   *    most MAX_FUZZY_TLSH_FILE_SIZE bytes via yr_rules_scan_mem(), not
   *    yr_rules_scan_fd() - the latter maps the descriptor's whole
   *    current size, so a file that grows past the snapshot between the
   *    fstat() and the scan would still tie up a worker past the cap.
   *    The snapshot is an anonymous malloc()'d copy filled with
   *    pread(), not a MAP_PRIVATE mapping of the file: a mapping does
   *    not survive concurrent truncation (touching a page past the new
   *    EOF raises SIGBUS inside the scan, killing the daemon before any
   *    post-scan check runs). The copy length comes from a fresh
   *    fstat() taken here (not the stale owner_st, which predates the
   *    hashing reads above), and a post-scan consistency check marks
   *    incomplete if the file changed mid-scan, so a torn or capped
   *    prefix scan is never reported as a complete clean verdict. The
   *    check covers size and st_mtim/st_ctim: a same-size concurrent
   *    write leaves st_size untouched, so size alone would bless a
   *    mixed snapshot as complete. This is defense in depth, stated
   *    honestly: timestamps can miss writes within one timestamp tick
   *    (notably on coarse-granularity filesystems), and the same
   *    live-file race exists in every other streaming stage here
   *    (SHA-256, fuzzy, TLSH all read a mutable inode with no writer
   *    coordination - there is no writer-lock protocol anywhere in this
   *    codebase to enforce). A lock-or-stable-filesystem correction
   *    would need one invented first. Note this is a different problem
   *    from issue #2's exec-time TOCTOU, which was about scanning the
   *    wrong FILE and is closed (the module hashes the exec's pinned
   *    bprm->file since #94); this one is about a file changing under a
   *    scan of the right file. What this layer does
   *    guarantee is that any change the filesystem bothered to record
   *    surfaces as incomplete rather than clean.
   * 3. Aggregate memory: snapshots are private anonymous copies, so
   *    concurrent near-cap scans would stack without limit (8 workers
   *    by default, up to 256). A shared byte budget
   *    (YARA_SNAPSHOT_BUDGET_BYTES) is reserved before malloc() and
   *    released on every exit path; a denied scan skips YARA as
   *    incomplete with fuzzy/TLSH still running. */
  if (owner_uid != (uid_t)-1 &&
      owner_st.st_size > (off_t)MAX_FUZZY_TLSH_FILE_SIZE) {
    fprintf(stderr,
            "avd: skipping YARA scan - file is %lld bytes, over the %d cap\n",
            (long long)owner_st.st_size, MAX_FUZZY_TLSH_FILE_SIZE);
    out->incomplete = true;
  } else {
    struct stat yara_st;
    struct stat pre_st;
    size_t scan_len = 0;

    if (scan_fstat(fd, &yara_st) != 0) {
      fprintf(stderr, "avd: fstat(\"%s\") before YARA scan failed: %s - "
                      "failing open\n",
              path, strerror(errno));
      out->incomplete = true;
      goto record;
    }
    if (yara_st.st_size > (off_t)MAX_FUZZY_TLSH_FILE_SIZE) {
      fprintf(stderr,
              "avd: skipping YARA scan - file is %lld bytes, over the %d cap\n",
              (long long)yara_st.st_size, MAX_FUZZY_TLSH_FILE_SIZE);
      out->incomplete = true;
    } else if (yara_st.st_size == 0) {
      /* Empty file: nothing for YARA to match on. Vacuously clean and
       * complete, same outcome yr_rules_scan_fd() reports for one. */
    } else {
      uint8_t *snap;
      size_t total = 0;

      scan_len = (size_t)yara_st.st_size;
      /* Content timestamps for the post-scan consistency check below -
       * captured here, before the copy, so anything a concurrent writer
       * changes during the read-and-scan window compares unequal even
       * when the size is untouched. */
      pre_st = yara_st;
      /* Aggregate memory bound: one snapshot can reach the per-file cap
       * and scans run concurrently, so reserve before malloc()'ing.
       * Denied means the daemon is already holding a budget's worth of
       * snapshots - skip YARA as incomplete (fuzzy/TLSH still run)
       * rather than stacking private memory without limit. */
      if (!yara_snapshot_reserve(scan_len)) {
        fprintf(stderr,
                "avd: YARA snapshot budget exhausted - "
                "skipping YARA scan of \"%s\" (%zu bytes), failing open\n",
                path, scan_len);
        out->incomplete = true;
      } else if (!(snap = malloc(scan_len))) {
        fprintf(stderr, "avd: malloc(%zu) for YARA scan of \"%s\" failed - "
                        "failing open\n",
                scan_len, path);
        out->incomplete = true;
        yara_snapshot_release(scan_len);
      } else {
        /* Offset-based reads: the shared file offset is untouched, and
         * a concurrent truncation just shortens the copy (rc 0) instead
         * of faulting the scanner. EINTR-retried, like every other read
         * loop in this file. */
        while (total < scan_len) {
          ssize_t n =
              pread(fd, snap + total, scan_len - total, (off_t)total);

          if (n == 0)
            break;
          if (n < 0) {
            if (errno == EINTR)
              continue;
            fprintf(stderr, "avd: pread(\"%s\") for YARA scan failed: %s - "
                            "failing open\n",
                    path, strerror(errno));
            break;
          }
          total += (size_t)n;
        }
        if (total == 0) {
          /* Vanished, truncated to empty, or unreadable before the
           * first byte: no content to match on. Incomplete unless the
           * file really is empty now. */
          if (scan_fstat(fd, &yara_st) != 0 || yara_st.st_size != 0)
            out->incomplete = true;
        } else {
          ret = yr_rules_scan_mem(compiled_rules, snap, total, 0,
                                  yara_callback, &ctx,
                                  scan_yara_timeout_secs());
          if (ret != ERROR_SUCCESS) {
            /* File vanished, permission denied, scan timeout, etc. -
             * fail open here too, matching the kernel side's own
             * fail-open stance on inconclusive information (see
             * docs/netlink-protocol.md). */
            fprintf(stderr,
                    "avd: yr_rules_scan_mem(\"%s\") failed: error %d\n", path,
                    ret);
            /* Includes ERROR_SCAN_TIMEOUT. Worth noting for anyone
             * reading this as a threat model rather than an error path:
             * of all the inconclusive outcomes here this is the one an
             * attacker has the most influence over, since the input
             * file's own size and structure drive how long
             * avd_scan_timeout_secs has to absorb. */
            out->incomplete = true;
            free(snap);
            yara_snapshot_release(scan_len);
            goto record;
          }
          /* The copy above is bounded by construction, but it is still
           * a snapshot of a live file: total < scan_len means truncation
           * mid-read, a post-scan size mismatch means the file changed
           * around the scan, and changed st_mtim/st_ctim at a stable size
           * means a same-size write landed inside the snapshot window
           * (size alone would bless that mixed copy as complete). Any of
           * the three means the result no longer reflects the file - say
           * so rather than reporting it as complete. */
          if (total != scan_len || scan_fstat(fd, &yara_st) != 0 ||
              scan_stat_changed(&pre_st, &yara_st)) {
            fprintf(stderr,
                    "avd: YARA scan of \"%s\" raced a file change "
                    "(scanned %zu of %zu bytes) - marking incomplete\n",
                    path, total, scan_len);
            out->incomplete = true;
          }
        }
        /* Free first, then give the budget back: in a scan worker the
         * release is what lets the daemon grant these bytes to another
         * worker, which must not happen while this buffer is still
         * allocated. (The allocation-failure and scan-error paths do
         * the same in their own order.) */
        free(snap);
        yara_snapshot_release(scan_len);
      }
    }
  }

  if (ctx.matched) {
    /* Sum of matched rules' weights has to clear
     * MALICIOUS_SCORE_THRESHOLD before this convicts - a single
     * low-confidence import heuristic (or even one "verified"
     * structural rule alone) is logged for visibility but no
     * longer enough by itself. See the threshold's own comment
     * for why: real testing killed zsh/sh/uwsm on exactly this
     * single-weak-match pattern before this existed.
     *
     * EXCEPT: a small, deliberately narrow set of rules carry
     * `override = true` and convict on their own regardless of
     * score - added after discovering that pure additive scoring
     * let the v0.9.0 entropy-dilution evasion through the WHOLE
     * pipeline (not just the entropy layer) once Entry_Point_
     * Outside_Text's weight was reduced for its own false
     * positive. See elf_analysis.yar's header comment and
     * docs/evasion-findings.md for the full story. */
    if (ctx.override_matched || ctx.score >= MALICIOUS_SCORE_THRESHOLD) {
      printf("avd: MATCH \"%s\" -> %d rule(s), score=%d, override=%d: \"%s\"\n",
             path, ctx.match_count, ctx.score, ctx.override_matched,
             ctx.rule_name);
      out->verdict = AV_VERDICT_MALICIOUS;
      snprintf(out->rule_name, sizeof(out->rule_name), "%s", ctx.rule_name);
      out->score = ctx.score;
      goto record;
    }

    printf("avd: %d rule(s) matched \"%s\" but score=%d is below "
           "threshold (%d) and no override rule fired - not "
           "convicting: \"%s\"\n",
           ctx.match_count, path, ctx.score, MALICIOUS_SCORE_THRESHOLD,
           ctx.rule_name);
    out->score = ctx.score;
    /* Falls through to the fuzzy-hash check below rather than
     * declaring clean immediately - a below-threshold YARA match
     * plus a fuzzy-hash hit against the known-bad corpus is still
     * worth convicting on, even though neither alone was enough. */
  }

  /* No YARA rule fired - try fuzzy-hash similarity against the
   * corpus before declaring clean. This catches near-identical
   * variants of a known-bad file that would evade both the kernel's
   * exact hash check (av/sigtable.c) and exact YARA string/structure
   * matches. */
  {
    char fuzzy_name[128];
    int fuzzy_score = 0;
    int fret =
        check_fuzzy_corpus(fd, fuzzy_name, sizeof(fuzzy_name), &fuzzy_score);

    if (fret == 1) {
      /* fuzzy_compare()'s documented range is 0-100; clamping
       * here (defensive, should never actually trigger) also
       * gives the compiler's range analysis what it needs to
       * prove the snprintf below can't truncate. */
      if (fuzzy_score < 0)
        fuzzy_score = 0;
      if (fuzzy_score > 100)
        fuzzy_score = 100;

      out->verdict = AV_VERDICT_MALICIOUS;
      snprintf(out->rule_name, sizeof(out->rule_name), "Fuzzy:%.40s(%d)",
               fuzzy_name, fuzzy_score);
      printf("avd: FUZZY MATCH \"%s\" -> \"%s\" score=%d\n", path, fuzzy_name,
             fuzzy_score);
      goto record;
    }
    if (fret < 0) {
      fprintf(stderr, "avd: fuzzy hash of \"%s\" failed\n", path);
      out->incomplete = true;
    }
  }

  /* ssdeep didn't match either - try TLSH before declaring clean.
   * Complementary, not redundant: the two algorithms fingerprint
   * files differently (ssdeep's rolling-hash context-triggered
   * piecewise hashing vs. TLSH's locality-sensitive quartile/bucket
   * histogram), so a variant that happens to fall below one
   * algorithm's similarity threshold isn't guaranteed to fall below
   * the other's too - running both is real defense in depth, not
   * just running the same check twice. */
  {
    char tlsh_name[128];
    int tlsh_diff = 0;
    int tret =
        check_tlsh_corpus(fd, tlsh_name, sizeof(tlsh_name), &tlsh_diff);

    if (tret == 1) {
      out->verdict = AV_VERDICT_MALICIOUS;
      snprintf(out->rule_name, sizeof(out->rule_name), "TLSH:%.40s(%d)",
               tlsh_name, tlsh_diff);
      printf("avd: TLSH MATCH \"%s\" -> \"%s\" diff=%d\n", path, tlsh_name,
             tlsh_diff);
      goto record;
    }
    if (tret < 0) {
      fprintf(stderr, "avd: TLSH hash of \"%s\" failed\n", path);
      out->incomplete = true;
    }
  }

record:
  snprintf(out->sha256_hex, sizeof(out->sha256_hex), "%s", hash);
  *owner_uid_out = owner_uid;
}

/*
 * ---- Scan worker processes (issue #102, step 2) ----
 *
 * With AVD_SCAN_PROCS=N (N > 0) avd forks N long-lived worker processes
 * at startup and runs scan_core() in them instead of in the daemon.
 * This step only moves the code across a process boundary; the workers
 * still run as root with the daemon's full capabilities, so it adds no
 * isolation yet. Dropping privileges and sandboxing the workers is the
 * next step, and this boundary is what makes that possible.
 *
 * Shape:
 *   - Each worker owns one SOCK_SEQPACKET socketpair to the daemon. A
 *     request is a fixed-size struct plus the file's descriptor passed
 *     with SCM_RIGHTS (never a path to re-open: the worker scans the
 *     exact file the daemon already vetted). A reply is a fixed-size
 *     struct, validated field by field before the daemon trusts it.
 *   - The caller's own thread (netlink scan thread, fanotify thread or
 *     control-socket connection thread - all three share the one pool)
 *     checks out an idle worker, does the round trip and checks it back
 *     in. Waiting for a worker is bounded by the request's deadline.
 *   - Quarantine and verdict history stay in the daemon (perform_scan()).
 *
 * Failure handling: a worker that crashes, replies garbage or has not
 * answered by the request's deadline is killed and retired, and no worker
 * free in time is reported the same way. Either yields CLEAN with `incomplete` AND
 * `unavailable` set: callers that can tell the kernel "no verdict" do
 * (handle_scan_request()), the SCAN command reports INCOMPLETE, and the
 * fanotify gate applies its fail-open/fail-closed policy. The file is
 * never re-scanned in the daemon, so a file that crashes a parser
 * cannot take the daemon down with it. A retired worker is replaced: a
 * background thread asks a small supervisor process for a new one, at a
 * bounded rate so a file that kills every worker cannot turn into a fork
 * storm. Until the replacement is up, unhardened mode scans in the daemon
 * so the AV does not go blind. Hardened mode (AVD_SCAN_PROCS_HARDEN=1)
 * never scans in the root daemon: requests wait for a replacement until
 * their deadline and then report no verdict.
 *
 * The supervisor exists because the daemon cannot fork workers once it
 * has threads (forking from a multithreaded process is only safe up to
 * exec, and workers never exec). scanproc_init() must run before the
 * first pthread_create(): it forks the supervisor, which is single
 * threaded for its whole life and forks every worker, the first ones
 * included. The daemon gets each worker's socket and a pidfd back over
 * SCM_RIGHTS; it signals and waits for workers through the pidfd, so it
 * never needs to wait() on a pid the supervisor has already reaped.
 */
#define AVD_SCAN_PROCS_DEFAULT 0
#define AVD_SCAN_PROCS_MIN 0
#define AVD_SCAN_PROCS_MAX 64
#define SCANPROC_MAGIC 0x41565332u /* "AVS2" */
#define SCANPROC_MSG_RESULT 1u
/* Worker -> daemon, mid-scan: the YARA snapshot has been freed, so the
 * daemon may hand its share of the budget to someone else. */
#define SCANPROC_MSG_RELEASE 2u
/* Worker -> daemon, when it is about to allocate a YARA snapshot: ask for
 * bytes from the daemon-wide budget. Daemon -> worker grants what is left. */
#define SCANPROC_MSG_GRANT_REQ 3u
#define SCANPROC_MSG_GRANT_RESP 4u
/* Worker -> daemon, once, after hardening succeeded and before the first
 * request. The daemon refuses to start if a hardened worker never says it. */
#define SCANPROC_MSG_READY 5u
/* RLIMIT_DATA headroom above what the worker already holds at fork time
 * (rules, corpora): the daemon-wide YARA snapshot budget plus room for
 * fuzzy/TLSH and the allocator. */
#define SCANPROC_DATA_HEADROOM_BYTES \
  ((rlim_t)YARA_SNAPSHOT_BUDGET_BYTES + (rlim_t)512 * 1024 * 1024)
#define SCANPROC_READY_TIMEOUT_MS 10000
/* Longest single wait in supervisor I/O and replacement start-up, i.e. how
 * long shutdown can take to notice scanproc_sup_abort. */
#define SCANPROC_SUP_SLICE_MS 100

/* Supervisor protocol (daemon <-> supervisor, SOCK_SEQPACKET). The only
 * request is SPAWN; the reply carries the new worker's socket and its
 * pidfd (two SCM_RIGHTS descriptors, in that order). */
#define SCANPROC_SUP_MAGIC 0x41565333u /* "AVS3" */
#define SCANPROC_SUP_SPAWN 1u
#define SCANPROC_SUP_SPAWNED 2u
/* Respawn rate limit: a burst of this many spawns, refilled one per
 * SCANPROC_RESPAWN_REFILL_SEC. After a failed spawn wait
 * SCANPROC_RESPAWN_RETRY_SEC before the next try. */
#define SCANPROC_RESPAWN_BURST 8
#define SCANPROC_RESPAWN_REFILL_SEC 5
#define SCANPROC_RESPAWN_RETRY_SEC 1

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434 /* same number on every architecture */
#endif
#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif

struct scanproc_sup_msg {
  uint32_t magic;
  uint32_t kind;
  uint32_t seq; /* SPAWN: the daemon's request number; SPAWNED echoes it, so
                 * a reply to a request the daemon gave up on is never taken
                 * for the answer to a later one */
  int32_t pid; /* SPAWNED: the worker's pid (for logs only) */
  int32_t err; /* SPAWNED: 0, or the errno the supervisor hit */
};

struct scanproc_req {
  uint32_t magic;
  uint32_t pid;
  uint64_t granted;       /* YARA snapshot bytes the daemon reserved */
  uint64_t inflight_hint; /* daemon-wide in-flight bytes, for the log */
  int64_t deadline_sec;   /* the request's absolute deadline, in the */
  int64_t deadline_nsec;  /* system-wide CLOCK_MONOTONIC; 0 = none */
  uint8_t on_demand;
  uint8_t have_st; /* `st` is the daemon's fstat() of the file */
  struct stat st;
  char path[PATH_MAX];
  char sha256_hex[65];
};

struct scanproc_resp {
  uint32_t magic;
  uint32_t kind; /* SCANPROC_MSG_RESULT or SCANPROC_MSG_RELEASE */
  uint32_t owner_uid; /* (uint32_t)-1 if scan_fstat() failed */
  int32_t score;
  uint8_t verdict;
  uint8_t incomplete;
  uint8_t used_st; /* the worker had to use the request's `st` */
  char rule_name[AV_RULE_NAME_MAXLEN + 1];
  char sha256_hex[65];
  uint64_t grant_bytes; /* GRANT_REQ (needed) / GRANT_RESP (approved) */
};

struct scanproc {
  pid_t pid;
  int fd;
  int pidfd;
  bool alive;          /* guarded by scanproc_lock */
  bool busy;           /* guarded by scanproc_lock */
  bool respawn_wanted; /* dead, waiting for the respawn thread */
  bool spawning;       /* the respawn thread is building a replacement */
};

/* A retired worker that did not exit within the bounded wait (stuck in
 * uninterruptible I/O). Its snapshot may still be resident, so the
 * budget it was granted stays charged until it is actually gone. */
struct scanproc_pending {
  pid_t pid;
  int pidfd;
  size_t held;
};

static struct scanproc *scanprocs;
static int scanproc_n;
static int scanproc_alive; /* guarded by scanproc_lock */
static struct scanproc_pending scanproc_pending[AVD_SCAN_PROCS_MAX];
static int scanproc_pending_n; /* guarded by scanproc_lock */

/* Workers being retired right now: out of scanproc_alive, not yet in
 * scanproc_pending. Together with the two it bounds what the respawn
 * thread may add (see scanproc_respawn_main()). Guarded by scanproc_lock. */
static int scanproc_retiring_n;
static pthread_mutex_t scanproc_lock = PTHREAD_MUTEX_INITIALIZER;

/* A worker that was killed but not yet seen to exit: keep it in
 * scanproc_pending, whether or not it holds snapshot budget, so the
 * respawn thread's pending + retiring + alive < AVD_SCAN_PROCS_MAX check
 * still counts it, and release `held` only once it is gone (see
 * scanproc_reap_pending()). Takes ownership of `pidfd`. Takes
 * scanproc_lock. */
static void scanproc_track_unconfirmed(pid_t pid, int pidfd, size_t held) {
  bool kept = false;

  pthread_mutex_lock(&scanproc_lock);
  if (scanproc_pending_n < AVD_SCAN_PROCS_MAX) {
    scanproc_pending[scanproc_pending_n].pid = pid;
    scanproc_pending[scanproc_pending_n].pidfd = pidfd;
    scanproc_pending[scanproc_pending_n].held = held;
    scanproc_pending_n++;
    kept = true;
  }
  pthread_mutex_unlock(&scanproc_lock);
  /* List full (not reachable: the respawn thread starts a worker only
   * while a record is free for it): keep the pidfd and the charge rather
   * than forget a process that may still hold budget. */
  if (!kept)
    fprintf(stderr, "avd: scan worker pid %d: retirement list full\n",
            (int)pid);
}

/* The supervisor (see above). scanproc_sup_fd is used by one thread at a
 * time: scanproc_init() before any thread exists, then the respawn thread. */
static int scanproc_sup_fd = -1;
static pid_t scanproc_sup_pid;
static pthread_t scanproc_respawn_tid;
static bool scanproc_respawn_run;    /* guarded by scanproc_lock */
static bool scanproc_respawn_joined; /* thread created and not yet joined */
static pthread_cond_t scanproc_respawn_cv; /* CLOCK_MONOTONIC */
/* Set (atomically, no lock) when the pool is being torn down: supervisor
 * I/O the respawn thread is blocked in gives up at its next 100 ms slice. */
static bool scanproc_sup_abort;
/* The supervisor's end of scanproc_sup_fd has closed: no worker can ever be
 * started again, so the respawn thread stops trying. Guarded by
 * scanproc_lock; set once, by scanproc_check_sup_locked(). */
static bool scanproc_sup_gone;
/* A hardened pool lost its supervisor. The daemon would otherwise stay up
 * answering "no verdict" to everything with nothing to restart it, so with
 * scanproc_exit_on_sup_lost (set by main() only) it stops and exits 1, and
 * Restart=on-failure brings it back with a new supervisor. The test harness,
 * which includes this file, leaves the stop off and reads the flag. */
static volatile sig_atomic_t scanproc_sup_lost;
static bool scanproc_exit_on_sup_lost;
/* ...except while a fail-closed fanotify exec gate runs (main() sets this
 * before the respawn thread starts, and clears it if the gate then does not
 * come up). Stopping avd would close the gate: pending exec events would be
 * released as allowed and gated mounts left ungated until the restart. With
 * AVD_FANOTIFY_FAIL_CLOSED=1 the operator chose denial over availability,
 * so avd stays up and every scan, hence every gated exec, is refused until
 * it is restarted by hand. Read and written with __ATOMIC_SEQ_CST, as is
 * scanproc_sup_lost: see scanproc_sup_loss_release(). */
static bool scanproc_sup_loss_hold;
static uint32_t scanproc_sup_seq; /* last SPAWN request number; one thread */
/* The seq of a SPAWN the supervisor has not answered yet, 0 if none.
 * The supervisor forks one worker per request it reads, without the
 * respawn thread's token bucket: sending another SPAWN every time a reply
 * is late would queue requests that it forks all at once when it wakes.
 * So while one is outstanding the next scanproc_spawn() waits for that
 * reply instead of asking again. Same single thread as scanproc_sup_seq. */
static uint32_t scanproc_sup_outstanding;
/* A supervisor that is alive but never answers leaves a hardened pool as
 * dead as one that exited, without the hang-up that reports it. After this
 * many full waits (SCANPROC_READY_TIMEOUT_MS each) in a row without a reply,
 * and with no worker left, it is killed, which turns the stall into the
 * ordinary supervisor-loss case: see scanproc_check_sup_stall_locked().
 * Waits are counted, not elapsed time, so avd being frozen or stopped along
 * with the supervisor adds at most one. */
#define SCANPROC_SUP_STALL_WAITS 3
static int scanproc_sup_unanswered; /* same single thread as the above */

/* A caller waiting for a worker. Waiters form a FIFO and a returning
 * worker is handed straight to the head of it. A plain condvar would
 * let the thread that just finished a scan check the worker out again
 * before a sleeping waiter ever got the lock, starving it until its
 * deadline - and a starved scan is reported as "no verdict", which
 * fail-closed turns into a denied exec. All fields are guarded by
 * scanproc_lock. */
struct scanproc_waiter {
  struct scanproc_waiter *next;
  pthread_cond_t cv; /* CLOCK_MONOTONIC, to match the deadlines */
  struct scanproc *slot; /* set when a worker is handed over */
  bool queued;           /* still on the list */
  bool none;             /* no worker is left alive at all */
  bool no_respawn;       /* give up if the pool empties: see below */
};

/* Set on a thread whose caller must not wait for a replacement worker:
 * a fail-closed fanotify exec gate responder (fanexec_handle_event()).
 * While it waits it reads no further permission events, and events the
 * kernel queue cannot hold are let through undecided; answering "no
 * verdict" (deny) at once keeps the gate draining while the pool
 * recovers. Busy workers are still waited for: they come back within
 * their dispatch deadline. */
static __thread bool scanproc_tls_no_respawn_wait;
static struct scanproc_waiter *scanproc_wait_head, *scanproc_wait_tail;

static void scanproc_close_other_fds(int keep) {
  bool ok = false;

#ifdef SYS_close_range
  ok = true;
  if (keep > 3)
    ok = syscall(SYS_close_range, 3U, (unsigned int)(keep - 1), 0U) == 0;
  if (ok)
    ok = syscall(SYS_close_range, (unsigned int)(keep + 1), ~0U, 0U) == 0;
#endif
  if (!ok) {
    long max = sysconf(_SC_OPEN_MAX);

    if (max < 0 || max > 65536)
      max = 65536;
    for (int fd = 3; fd < max; fd++)
      if (fd != keep)
        close(fd);
  }
}

/* Receive one request and its descriptor. Returns 0 on EOF (daemon
 * closed the socket), -1 on error or a malformed message. */
static ssize_t scanproc_recv_req(int sfd, struct scanproc_req *req,
                                 int *fd_out) {
  union {
    char buf[CMSG_SPACE(sizeof(int))];
    struct cmsghdr align;
  } u;
  struct iovec iov = {.iov_base = req, .iov_len = sizeof(*req)};
  struct msghdr mh;
  struct cmsghdr *cm;
  ssize_t n;

  *fd_out = -1;
  memset(&mh, 0, sizeof(mh));
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;
  mh.msg_control = u.buf;
  mh.msg_controllen = sizeof(u.buf);

  do {
    n = recvmsg(sfd, &mh, MSG_CMSG_CLOEXEC);
  } while (n < 0 && errno == EINTR);
  if (n <= 0)
    return n;

  for (cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
    if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
        cm->cmsg_len == CMSG_LEN(sizeof(int)) && *fd_out < 0)
      memcpy(fd_out, CMSG_DATA(cm), sizeof(int));
  }
  if (n != (ssize_t)sizeof(*req) || *fd_out < 0 ||
      (mh.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) {
    if (*fd_out >= 0)
      close(*fd_out);
    *fd_out = -1;
    errno = EPROTO;
    return -1;
  }
  return n;
}

/* Ask the daemon for snapshot bytes at the moment the worker is about
 * to allocate. Blocks only on this worker's own socket. */
static uint64_t scanproc_child_request_grant(uint64_t need) {
  struct scanproc_resp m;
  ssize_t n;

  memset(&m, 0, sizeof(m));
  m.magic = SCANPROC_MAGIC;
  m.kind = SCANPROC_MSG_GRANT_REQ;
  m.grant_bytes = need;
  do {
    n = send(scanproc_child_sfd, &m, sizeof(m), MSG_NOSIGNAL);
  } while (n < 0 && errno == EINTR);
  if (n != (ssize_t)sizeof(m))
    _exit(1);
  do {
    n = recv(scanproc_child_sfd, &m, sizeof(m), 0);
  } while (n < 0 && errno == EINTR);
  if (n != (ssize_t)sizeof(m) || m.magic != SCANPROC_MAGIC ||
      m.kind != SCANPROC_MSG_GRANT_RESP)
    _exit(1);
  return m.grant_bytes;
}

/* Called (via yara_snapshot_release()) from inside scan_core() in a
 * worker, right after the snapshot buffer was freed. */
static void scanproc_child_notify_release(void) {
  struct scanproc_resp m;
  ssize_t n;

  memset(&m, 0, sizeof(m));
  m.magic = SCANPROC_MAGIC;
  m.kind = SCANPROC_MSG_RELEASE;
  do {
    n = send(scanproc_child_sfd, &m, sizeof(m), MSG_NOSIGNAL);
  } while (n < 0 && errno == EINTR);
  if (n != (ssize_t)sizeof(m))
    _exit(1);
}

/* Worker main loop. Never returns. */
static void scanproc_child_main(int sfd, pid_t parent,
                                const struct sp_config *harden) {
  struct sigaction sa;

  /* Die with the daemon even if it is SIGKILLed; the getppid() check
   * closes the window where it died before prctl() took effect. */
  prctl(PR_SET_PDEATHSIG, SIGKILL);
  if (getppid() != parent)
    _exit(1);
  prctl(PR_SET_NAME, "avd-scan");

  /* Leave shutdown to the daemon: it drains in-flight scans, then
   * closes our socket, which is what ends this loop. Ignoring (not
   * defaulting) SIGINT/SIGTERM keeps a ^C or `systemctl stop` that
   * signals the whole process group from turning every draining scan
   * into a failure. */
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = SIG_IGN;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);

  scanproc_child_sfd = sfd;
  scanproc_child_mode = true;

  if (harden) {
    struct sp_config hc = *harden;
    struct scanproc_resp ready;
    int step;

    hc.ipc_fd = sfd;
    hc.parent = parent;
    step = sp_harden(&hc);
    if (step != 0) {
      /* stderr is still allowed to write, but the filter is not up yet
       * for steps < SP_STEP_SECCOMP, so say what failed. */
      fprintf(stderr, "avd: scan worker hardening step %d failed: %s\n", step,
              strerror(errno));
      _exit(64 + step);
    }
    if (rules_img && rules_img_load() != 0) {
      fprintf(stderr, "avd: scan worker could not load the rules\n");
      _exit(1);
    }
    memset(&ready, 0, sizeof(ready));
    ready.magic = SCANPROC_MAGIC;
    ready.kind = SCANPROC_MSG_READY;
    if (send(sfd, &ready, sizeof(ready), MSG_NOSIGNAL) !=
        (ssize_t)sizeof(ready))
      _exit(1);
  }

  for (;;) {
    struct scanproc_req req;
    struct scanproc_resp resp;
    struct scan_result result;
    uid_t owner_uid = (uid_t)-1;
    ssize_t n;
    int fd;

    n = scanproc_recv_req(sfd, &req, &fd);
    if (n == 0)
      _exit(0);
    if (n < 0 || req.magic != SCANPROC_MAGIC) {
      if (n > 0)
        close(fd);
      _exit(1);
    }
    req.path[sizeof(req.path) - 1] = '\0';
    req.sha256_hex[sizeof(req.sha256_hex) - 1] = '\0';

    scanproc_child_granted = req.granted;
    scanproc_child_hint = req.inflight_hint;
    scanproc_child_have_deadline = req.deadline_sec > 0 &&
                                   req.deadline_nsec >= 0 &&
                                   req.deadline_nsec < 1000000000L;
    scanproc_child_deadline.tv_sec = (time_t)req.deadline_sec;
    scanproc_child_deadline.tv_nsec = (long)req.deadline_nsec;
    scanproc_child_have_st = req.have_st != 0;
    scanproc_child_st = req.st;
    scanproc_child_used_st = false;

    scan_core(fd, req.path, req.sha256_hex, req.pid, req.on_demand != 0,
              &result, &owner_uid);
    close(fd);

    memset(&resp, 0, sizeof(resp));
    resp.magic = SCANPROC_MAGIC;
    resp.kind = SCANPROC_MSG_RESULT;
    resp.owner_uid = (uint32_t)owner_uid;
    resp.score = (int32_t)result.score;
    resp.verdict = result.verdict;
    resp.incomplete = result.incomplete ? 1 : 0;
    resp.used_st = scanproc_child_used_st ? 1 : 0;
    snprintf(resp.rule_name, sizeof(resp.rule_name), "%s", result.rule_name);
    snprintf(resp.sha256_hex, sizeof(resp.sha256_hex), "%s",
             result.sha256_hex);

    do {
      n = send(sfd, &resp, sizeof(resp), MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof(resp))
      _exit(1);
  }
}

/* VmData of this process in bytes (what RLIMIT_DATA counts), 0 if unknown. */
static rlim_t scanproc_vmdata_bytes(void) {
  FILE *f = fopen("/proc/self/status", "r");
  char line[128];
  rlim_t kb = 0;

  if (!f)
    return 0;
  while (fgets(line, sizeof(line), f))
    if (sscanf(line, "VmData: %lu kB", (unsigned long *)&kb) == 1)
      break;
  fclose(f);
  return kb * 1024;
}

static int64_t scanproc_mono_ms(void);
static bool scanproc_sup_aborted(void);

/* Wait for a hardened worker's READY. 0 = ready, -1 = it died or sent
 * something else, so the caller must not run unhardened workers. Waits in
 * short slices and gives up once scanproc_sup_abort is set, so shutdown
 * is not held up by a replacement that stalls before READY. */
static int scanproc_wait_ready(int fd) {
  struct scanproc_resp m;
  struct pollfd pf = {.fd = fd, .events = POLLIN};
  int64_t end = scanproc_mono_ms() + SCANPROC_READY_TIMEOUT_MS;
  int pr;
  ssize_t n;

  for (;;) {
    int64_t left = end - scanproc_mono_ms();

    if (left <= 0 || scanproc_sup_aborted())
      return -1;
    pr = poll(&pf, 1,
              left > SCANPROC_SUP_SLICE_MS ? SCANPROC_SUP_SLICE_MS : (int)left);
    if (pr < 0 && errno == EINTR)
      continue;
    if (pr < 0)
      return -1;
    if (pr > 0)
      break;
  }
  do {
    n = recv(fd, &m, sizeof(m), 0);
  } while (n < 0 && errno == EINTR);
  if (n != (ssize_t)sizeof(m) || m.magic != SCANPROC_MAGIC ||
      m.kind != SCANPROC_MSG_READY)
    return -1;
  return 0;
}

#define SCANPROC_SUP_IO_TIMEOUT_MS 10000

static int64_t scanproc_mono_ms(void) {
  struct timespec ts;

  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool scanproc_sup_aborted(void) {
  return __atomic_load_n(&scanproc_sup_abort, __ATOMIC_ACQUIRE);
}

/* Send `m` with up to two descriptors, giving up after
 * SCANPROC_SUP_IO_TIMEOUT_MS (a peer that stopped reading must not hold the
 * sender forever). With `abortable`, also gives up within one slice of
 * scanproc_sup_abort being set, so shutdown can join the respawn thread.
 * Returns 0 or -1 (errno ETIMEDOUT / ECANCELED when it gave up). */
static int scanproc_sup_send(int sfd, const struct scanproc_sup_msg *m,
                             const int *fds, int nfds, bool abortable) {
  union {
    char buf[CMSG_SPACE(2 * sizeof(int))];
    struct cmsghdr align;
  } u;
  struct iovec iov = {.iov_base = (void *)m, .iov_len = sizeof(*m)};
  struct msghdr mh;
  int64_t end = scanproc_mono_ms() + SCANPROC_SUP_IO_TIMEOUT_MS;
  ssize_t n;

  memset(&u, 0, sizeof(u));
  memset(&mh, 0, sizeof(mh));
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;
  if (nfds > 0) {
    struct cmsghdr *cm;

    mh.msg_control = u.buf;
    mh.msg_controllen = CMSG_SPACE((size_t)nfds * sizeof(int));
    cm = CMSG_FIRSTHDR(&mh);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN((size_t)nfds * sizeof(int));
    memcpy(CMSG_DATA(cm), fds, (size_t)nfds * sizeof(int));
  }
  for (;;) {
    int64_t left;
    struct pollfd pf = {.fd = sfd, .events = POLLOUT};

    n = sendmsg(sfd, &mh, MSG_NOSIGNAL | MSG_DONTWAIT);
    if (n >= 0)
      break;
    if (errno == EINTR)
      continue;
    if (errno != EAGAIN && errno != EWOULDBLOCK)
      return -1;
    if (abortable && scanproc_sup_aborted()) {
      errno = ECANCELED;
      return -1;
    }
    left = end - scanproc_mono_ms();
    if (left <= 0) {
      errno = ETIMEDOUT;
      return -1;
    }
    (void)poll(&pf, 1,
               left > SCANPROC_SUP_SLICE_MS ? SCANPROC_SUP_SLICE_MS : (int)left);
  }
  return n == (ssize_t)sizeof(*m) ? 0 : -1;
}

/* Supervisor: fork one worker and answer with its socket and pidfd.
 * Returns 0, or -1 if the reply could not be sent (the daemon is gone). */
static int scanproc_sup_do_spawn(int ctl, const struct sp_config *harden,
                                 uint32_t seq) {
  struct scanproc_sup_msg r;
  pid_t me = getpid();
  pid_t pid;
  int sv[2];
  int pidfd = -1;

  memset(&r, 0, sizeof(r));
  r.magic = SCANPROC_SUP_MAGIC;
  r.kind = SCANPROC_SUP_SPAWNED;
  r.seq = seq;

  fflush(NULL);
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) {
    r.err = errno;
    return scanproc_sup_send(ctl, &r, NULL, 0, false);
  }
  pid = fork();
  if (pid < 0) {
    r.err = errno;
    close(sv[0]);
    close(sv[1]);
    return scanproc_sup_send(ctl, &r, NULL, 0, false);
  }
  if (pid == 0) {
    /* Keep nothing but our end: not the supervisor socket, not a
     * sibling's. A leaked far end would keep that sibling from seeing
     * EOF when the daemon goes away. */
    scanproc_close_other_fds(sv[1]);
    scanproc_child_main(sv[1], me, harden);
  }
  close(sv[1]);
  /* Opened while the child is still ours to reap, so the pid cannot have
   * been recycled yet. */
  pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
  if (pidfd < 0) {
    r.err = errno;
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    close(sv[0]);
    return scanproc_sup_send(ctl, &r, NULL, 0, false);
  }
  r.pid = (int32_t)pid;
  {
    int fds[2] = {sv[0], pidfd};
    int rc = scanproc_sup_send(ctl, &r, fds, 2, false);

    close(sv[0]);
    close(pidfd);
    if (rc != 0)
      kill(pid, SIGKILL);
    return rc;
  }
}

/* The supervisor process. Never returns. It stays single threaded and
 * does nothing but fork workers on request and reap them. */
static void scanproc_supervisor_main(int ctl, pid_t daemon,
                                     const struct sp_config *harden) {
  struct sigaction sa;
  sigset_t none;

  prctl(PR_SET_PDEATHSIG, SIGKILL);
  if (getppid() != daemon)
    _exit(1);
  prctl(PR_SET_NAME, "avd-scansup");

  /* Shutdown is the daemon closing our socket. */
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = SIG_IGN;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);
  sigaction(SIGHUP, &sa, NULL);
  /* The daemon blocks signals around thread creation; do not hand that
   * mask on to the workers we fork. */
  sigemptyset(&none);
  sigprocmask(SIG_SETMASK, &none, NULL);

  for (;;) {
    struct scanproc_sup_msg m;
    struct pollfd pf = {.fd = ctl, .events = POLLIN};
    ssize_t n;
    int pr;

    /* Dead workers are collected at least every 200 ms, so a zombie
     * never lingers long; their pidfds (held by the daemon) already
     * report the exit before that. */
    while (waitpid(-1, NULL, WNOHANG) > 0)
      ;
    pr = poll(&pf, 1, 200);
    if (pr < 0) {
      if (errno == EINTR)
        continue;
      _exit(1);
    }
    if (pr == 0)
      continue;
    do {
      n = recv(ctl, &m, sizeof(m), 0);
    } while (n < 0 && errno == EINTR);
    if (n == 0)
      _exit(0); /* daemon closed its end: workers die with us */
    if (n != (ssize_t)sizeof(m) || m.magic != SCANPROC_SUP_MAGIC ||
        m.kind != SCANPROC_SUP_SPAWN)
      _exit(1);
    if (scanproc_sup_do_spawn(ctl, harden, m.seq) != 0)
      _exit(1);
  }
}

/* Wait up to `ms` for the worker behind `pidfd` to exit. */
static bool scanproc_pidfd_wait(int pidfd, int ms) {
  struct pollfd pf = {.fd = pidfd, .events = POLLIN};
  int rc;

  do {
    rc = poll(&pf, 1, ms);
  } while (rc < 0 && errno == EINTR);
  return rc != 0; /* readable (exited), or an error: nothing left to wait for */
}

static void scanproc_pidfd_kill(int pidfd) {
  syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0U);
}

/* Ask the supervisor for a worker. On success fills pid/fd/pidfd; when
 * `hardened`, also waits for the worker's READY. -1 on any failure, with
 * nothing left running. */
static int scanproc_spawn(struct scanproc *out, bool hardened) {
  union {
    char buf[CMSG_SPACE(2 * sizeof(int))];
    struct cmsghdr align;
  } u;
  struct scanproc_sup_msg m;
  struct iovec iov = {.iov_base = &m, .iov_len = sizeof(m)};
  struct pollfd pf = {.fd = scanproc_sup_fd, .events = POLLIN};
  struct msghdr mh;
  struct cmsghdr *cm;
  int fds[2] = {-1, -1};
  ssize_t n;
  bool got = false;
  uint32_t seq;
  int64_t end;

  if (scanproc_sup_fd < 0)
    return -1;
  if (scanproc_sup_outstanding) {
    /* The last request is still unanswered: wait for its reply. */
    seq = scanproc_sup_outstanding;
  } else {
    if (++scanproc_sup_seq == 0) /* 0 means "none outstanding" */
      ++scanproc_sup_seq;
    seq = scanproc_sup_seq;
    memset(&m, 0, sizeof(m));
    m.magic = SCANPROC_SUP_MAGIC;
    m.kind = SCANPROC_SUP_SPAWN;
    m.seq = seq;
    if (scanproc_sup_send(scanproc_sup_fd, &m, NULL, 0, true) != 0) {
      fprintf(stderr, "avd: scan supervisor unreachable: %s\n",
              strerror(errno));
      return -1;
    }
    scanproc_sup_outstanding = seq;
  }
  end = scanproc_mono_ms() + SCANPROC_READY_TIMEOUT_MS;

  for (;;) {
    int64_t left;
    int pr;

    /* Wait for a reply in short slices, so shutdown can interrupt us. */
    for (;;) {
      left = end - scanproc_mono_ms();
      if (left <= 0) {
        fprintf(stderr,
                "avd: scan supervisor did not answer a spawn request\n");
        scanproc_sup_unanswered++;
        return -1;
      }
      if (scanproc_sup_aborted())
        return -1;
      pf.revents = 0;
      pr = poll(&pf, 1,
                left > SCANPROC_SUP_SLICE_MS ? SCANPROC_SUP_SLICE_MS : (int)left);
      if (pr < 0 && errno == EINTR)
        continue;
      if (pr != 0)
        break;
    }

    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = u.buf;
    mh.msg_controllen = sizeof(u.buf);
    do {
      n = recvmsg(scanproc_sup_fd, &mh, MSG_CMSG_CLOEXEC);
    } while (n < 0 && errno == EINTR);

    got = false;
    fds[0] = fds[1] = -1;
    for (cm = n > 0 ? CMSG_FIRSTHDR(&mh) : NULL; cm;
         cm = CMSG_NXTHDR(&mh, cm)) {
      if (cm->cmsg_level != SOL_SOCKET || cm->cmsg_type != SCM_RIGHTS)
        continue;
      size_t cnt = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
      int tmp[2 * 4];

      if (cnt > sizeof(tmp) / sizeof(tmp[0]))
        cnt = sizeof(tmp) / sizeof(tmp[0]);
      memcpy(tmp, CMSG_DATA(cm), cnt * sizeof(int));
      if (cnt == 2 && !got) {
        fds[0] = tmp[0];
        fds[1] = tmp[1];
        got = true;
      } else {
        for (size_t k = 0; k < cnt; k++)
          close(tmp[k]);
      }
    }

    /* A reply to an earlier request the daemon stopped waiting for: the
     * worker in it belongs to nobody. Stop it and keep waiting for ours. */
    if (n == (ssize_t)sizeof(m) && m.magic == SCANPROC_SUP_MAGIC &&
        m.kind == SCANPROC_SUP_SPAWNED && m.seq != seq) {
      if (got) {
        scanproc_pidfd_kill(fds[1]);
        close(fds[0]);
        close(fds[1]);
      }
      continue;
    }
    break;
  }
  /* Whatever came back (our reply, garbage, or EOF from a dead
   * supervisor), the request is no longer owed an answer. */
  scanproc_sup_outstanding = 0;
  scanproc_sup_unanswered = 0;
  if (n != (ssize_t)sizeof(m) || (mh.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
      m.magic != SCANPROC_SUP_MAGIC || m.kind != SCANPROC_SUP_SPAWNED ||
      m.err != 0 || m.pid <= 0 || !got) {
    if (n == (ssize_t)sizeof(m) && m.err)
      fprintf(stderr, "avd: scan supervisor could not start a worker: %s\n",
              strerror(m.err));
    else
      fprintf(stderr, "avd: bad reply from the scan supervisor\n");
    if (got) {
      close(fds[0]);
      close(fds[1]);
    }
    return -1;
  }

  if (hardened && scanproc_wait_ready(fds[0]) != 0) {
    fprintf(stderr,
            "avd: hardened scan worker pid %d did not report ready - refusing "
            "to run unhardened workers\n",
            (int)m.pid);
    scanproc_pidfd_kill(fds[1]);
    close(fds[0]);
    if (scanproc_pidfd_wait(fds[1], 2000))
      close(fds[1]);
    else
      scanproc_track_unconfirmed((pid_t)m.pid, fds[1], 0);
    return -1;
  }
  out->pid = (pid_t)m.pid;
  out->fd = fds[0];
  out->pidfd = fds[1];
  return 0;
}

/* ---- Hardened mode: rules and corpora never parsed as root (#102) --------
 *
 * libyara's compiler, and the fuzzy and TLSH parsers, read files that often
 * come from somebody else (a rule feed, a shared hash list). Loading them in
 * the root daemon made a parser bug root. With AVD_SCAN_PROCS_HARDEN=1:
 *
 *   1. rules_load_isolated() forks a loader before any thread exists. It
 *      opens the files while it is still root (a rules directory need not
 *      be readable by anyone else), then gives up root, every capability
 *      and most system calls (sp_harden(), sp_config.loader), and only then
 *      reads them. It writes the compiled rules and the accepted corpus
 *      entries to a memfd and exits.
 *   2. The daemon seals the memfd and maps it read-only. It reads the
 *      header's sizes and counts, and nothing else.
 *   3. Each worker inherits the mapping and loads it in rules_img_load(),
 *      after its own sp_harden(). yr_rules_load_stream() is not written for
 *      hostile input, so it must not run in the daemon or the supervisor.
 *
 * A loader taken over by a bad rule file can thus decide what the workers
 * report and try to take them over in turn, and gets no further than a
 * worker does: no root, no network, nothing to write to but the log.
 *
 * YARA's `include` opens its file when the directive is reached, which is
 * after root is gone: an included file must be readable by
 * AVD_SCAN_PROCS_USER. One that is not fails that rule file, like any other
 * compile error.
 */
#define RULES_IMG_MAGIC 0x41565231u /* "AVR1" */
/* Most the loader may write, and allocate on top of what avd holds. */
#define RULES_IMG_MAX_BYTES ((size_t)1 << 30)
#define RULES_LOADER_DATA_BYTES ((rlim_t)4 << 30)
/* A loader still busy after this long is killed and avd does not start. */
#ifndef RULES_LOADER_TIMEOUT_MS /* the test suite sets a short one */
#define RULES_LOADER_TIMEOUT_MS (10 * 60 * 1000)
#endif

/* The image: this header, then the entries of both corpora, then the rules
 * as yr_rules_save_stream() writes them. Same binary on both sides. */
struct rules_img_hdr {
  uint32_t magic;
  uint32_t reserved;
  uint64_t fuzzy_count;
  uint64_t tlsh_count;
  uint64_t rules_len;
};

/* For STATUS when this process does not hold the rules itself. Numbers the
 * loader reported: shown, never used as a size or an index. */
static bool rules_in_workers;
static size_t rules_in_workers_fuzzy, rules_in_workers_tlsh;

struct rules_img_cursor {
  const uint8_t *p;
  size_t left;
};

static size_t rules_img_stream_read(void *ptr, size_t size, size_t count,
                                    void *user) {
  struct rules_img_cursor *c = user;
  size_t n;

  if (size == 0 || count == 0)
    return 0;
  n = c->left / size;
  if (n > count)
    n = count;
  memcpy(ptr, c->p, n * size);
  c->p += n * size;
  c->left -= n * size;
  return n;
}

static size_t rules_img_stream_write(const void *ptr, size_t size,
                                     size_t count, void *user) {
  return fwrite(ptr, size, count, (FILE *)user);
}

/* Do the header's counts add up to exactly `len` bytes? */
static bool rules_img_sane(const struct rules_img_hdr *h, size_t len) {
  size_t left;

  if (len < sizeof(*h) || h->magic != RULES_IMG_MAGIC)
    return false;
  left = len - sizeof(*h);
  if (h->fuzzy_count > left / sizeof(struct fuzzy_corpus_entry))
    return false;
  left -= (size_t)h->fuzzy_count * sizeof(struct fuzzy_corpus_entry);
  if (h->tlsh_count > left / sizeof(struct tlsh_corpus_entry))
    return false;
  left -= (size_t)h->tlsh_count * sizeof(struct tlsh_corpus_entry);
  return h->rules_len > 0 && h->rules_len == left;
}

/* In a hardened worker: load what the loader wrote. 0 on success. */
static int rules_img_load(void) {
  struct rules_img_hdr h;
  struct rules_img_cursor c;
  YR_STREAM st;
  size_t i;
  int rc;

  if (rules_img_len < sizeof(h))
    return -1;
  memcpy(&h, rules_img, sizeof(h));
  if (!rules_img_sane(&h, rules_img_len))
    return -1;
  c.p = rules_img + sizeof(h);
  c.left = rules_img_len - sizeof(h);

  /* calloc(0) may return NULL, and an empty corpus is fine. */
  fuzzy_corpus = calloc((size_t)h.fuzzy_count + 1, sizeof(*fuzzy_corpus));
  tlsh_corpus = calloc((size_t)h.tlsh_count + 1, sizeof(*tlsh_corpus));
  if (!fuzzy_corpus || !tlsh_corpus)
    return -1;
  rules_img_stream_read(fuzzy_corpus, sizeof(*fuzzy_corpus),
                        (size_t)h.fuzzy_count, &c);
  rules_img_stream_read(tlsh_corpus, sizeof(*tlsh_corpus),
                        (size_t)h.tlsh_count, &c);
  fuzzy_corpus_count = (size_t)h.fuzzy_count;
  tlsh_corpus_count = (size_t)h.tlsh_count;
  for (i = 0; i < fuzzy_corpus_count; i++) {
    fuzzy_corpus[i].hash[sizeof(fuzzy_corpus[i].hash) - 1] = '\0';
    fuzzy_corpus[i].name[sizeof(fuzzy_corpus[i].name) - 1] = '\0';
  }
  for (i = 0; i < tlsh_corpus_count; i++) {
    tlsh_corpus[i].hash[sizeof(tlsh_corpus[i].hash) - 1] = '\0';
    tlsh_corpus[i].name[sizeof(tlsh_corpus[i].name) - 1] = '\0';
  }

  st.user_data = &c;
  st.read = rules_img_stream_read;
  st.write = NULL;
  rc = yr_rules_load_stream(&st, &compiled_rules);
  if (rc != ERROR_SUCCESS) {
    fprintf(stderr, "avd: yr_rules_load_stream failed: error %d\n", rc);
    compiled_rules = NULL;
    return -1;
  }
  munmap((void *)(uintptr_t)rules_img, rules_img_len);
  rules_img = NULL;
  rules_img_len = 0;
  return 0;
}

/* The daemon's own mapping is not needed once the supervisor, which every
 * worker is forked from, has its copy. */
static void rules_img_release(void) {
  if (rules_img)
    munmap((void *)(uintptr_t)rules_img, rules_img_len);
  rules_img = NULL;
  rules_img_len = 0;
}

/* The user hardened workers and the loader run as. -1 (reported) if it is
 * missing or root. */
static int scanproc_harden_user(uid_t *uid, gid_t *gid) {
  const char *user = getenv("AVD_SCAN_PROCS_USER");
  struct passwd *pw = getpwnam(user && *user ? user : "nobody");

  if (!pw || pw->pw_uid == 0 || pw->pw_gid == 0) {
    fprintf(stderr,
            "avd: AVD_SCAN_PROCS_HARDEN=1 but user \"%s\" is missing or "
            "is root - refusing to start scan workers\n",
            user && *user ? user : "nobody");
    return -1;
  }
  *uid = pw->pw_uid;
  *gid = pw->pw_gid;
  return 0;
}

/* The loader process. Never returns; exit status 0 means `out` is complete. */
static void rules_loader_main(int out, const char *rules_dir,
                              const char *fuzzy_path, const char *tlsh_path,
                              const struct sp_config *hc) {
  struct rules_img_hdr h;
  struct rule_file *files;
  struct rlimit nofile;
  FILE *fuzzy_fp, *tlsh_fp, *img;
  YR_STREAM st;
  long start, end;
  size_t n;
  int step;

  prctl(PR_SET_PDEATHSIG, SIGKILL);
  if (getppid() != hc->parent)
    _exit(1);
  prctl(PR_SET_NAME, "avd-rules");
  scanproc_close_other_fds(out);

  /* Every rule file is open at once. The corpora go first: short of
   * descriptors, it is then the rule files that fail, which stops avd,
   * and not a corpus that looks as if it were missing. */
  if (getrlimit(RLIMIT_NOFILE, &nofile) == 0) {
    nofile.rlim_cur = nofile.rlim_max;
    (void)setrlimit(RLIMIT_NOFILE, &nofile);
  }
  fuzzy_fp = fuzzy_corpus_open(fuzzy_path);
  tlsh_fp = tlsh_corpus_open(tlsh_path);
  if (rule_files_list(rules_dir, true, &files, &n) != 0)
    _exit(1);

  step = sp_harden(hc);
  if (step != 0) {
    fprintf(stderr, "avd: rule loader hardening step %d failed: %s\n", step,
            strerror(errno));
    _exit(64 + step);
  }

  /* No content has been read before this line. */
  if (rules_compile(rules_dir, files, n) != 0 ||
      (fuzzy_fp && fuzzy_corpus_read(fuzzy_fp, fuzzy_path) != 0) ||
      (tlsh_fp && tlsh_corpus_read(tlsh_fp, tlsh_path) != 0)) {
    fprintf(stderr, "avd: loading the rules and corpora failed\n");
    _exit(1);
  }

  memset(&h, 0, sizeof(h));
  h.magic = RULES_IMG_MAGIC;
  h.fuzzy_count = fuzzy_corpus_count;
  h.tlsh_count = tlsh_corpus_count;
  img = fdopen(out, "w");
  if (!img)
    goto write_failed;
  st.user_data = img;
  st.read = NULL;
  st.write = rules_img_stream_write;
  if (fwrite(&h, sizeof(h), 1, img) != 1 ||
      fwrite(fuzzy_corpus, sizeof(*fuzzy_corpus), fuzzy_corpus_count, img) !=
          fuzzy_corpus_count ||
      fwrite(tlsh_corpus, sizeof(*tlsh_corpus), tlsh_corpus_count, img) !=
          tlsh_corpus_count ||
      (start = ftell(img)) < 0 ||
      yr_rules_save_stream(compiled_rules, &st) != ERROR_SUCCESS ||
      (end = ftell(img)) < 0)
    goto write_failed;
  h.rules_len = (uint64_t)(end - start);
  if (fseek(img, 0, SEEK_SET) != 0 || fwrite(&h, sizeof(h), 1, img) != 1 ||
      fflush(img) != 0)
    goto write_failed;
  fflush(stdout);
  _exit(0);

write_failed:
  fprintf(stderr, "avd: could not write the loaded rules: %s\n",
          strerror(errno));
  _exit(1);
}

static int rules_memfd(void) {
  int fd = -1;

#ifdef MFD_NOEXEC_SEAL
  /* Required where vm.memfd_noexec=2; unknown before Linux 6.3. */
  fd = memfd_create("avd-rules",
                    MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL);
  if (fd >= 0 || errno != EINVAL)
    return fd;
#endif
  fd = memfd_create("avd-rules", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  return fd;
}

/* Hardened mode's load_rules() + load_fuzzy_corpus() + load_tlsh_corpus().
 * Call before the first pthread_create() and before scanproc_init(). On
 * success rules_img is set and the workers load from it. -1 (reported) if
 * anything failed: the caller must refuse to start. */
static int rules_load_isolated(const char *rules_dir, const char *fuzzy_path,
                               const char *tlsh_path) {
  struct rules_img_hdr h;
  struct sp_config hc;
  struct stat st;
  rlim_t vmdata;
  void *map;
  int out, pidfd, status = 0;
  bool exited;
  pid_t pid;

  memset(&hc, 0, sizeof(hc));
  if (scanproc_harden_user(&hc.uid, &hc.gid) != 0)
    return -1;
  vmdata = scanproc_vmdata_bytes();
  if (!vmdata) {
    fprintf(stderr, "avd: AVD_SCAN_PROCS_HARDEN=1 but VmData cannot be read "
                    "from /proc/self/status - refusing to load rules without "
                    "a data limit\n");
    return -1;
  }
  /* Library set-up, no input involved. The loader and the workers, which
   * need it, inherit it. */
  if (yr_initialize() != ERROR_SUCCESS) {
    fprintf(stderr, "avd: yr_initialize failed\n");
    return -1;
  }
  out = rules_memfd();
  if (out < 0) {
    fprintf(stderr, "avd: memfd_create for the rules failed: %s\n",
            strerror(errno));
    return -1;
  }
  hc.loader = true;
  hc.ipc_fd = out;
  hc.parent = getpid();
  hc.data_limit = vmdata + RULES_LOADER_DATA_BYTES;
  hc.fsize_limit = (rlim_t)RULES_IMG_MAX_BYTES;

  fflush(NULL); /* or the child writes unflushed output a second time */
  pid = fork();
  if (pid < 0) {
    fprintf(stderr, "avd: fork for the rule loader failed: %s\n",
            strerror(errno));
    close(out);
    return -1;
  }
  if (pid == 0)
    rules_loader_main(out, rules_dir, fuzzy_path, tlsh_path, &hc);

  pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
  exited = pidfd >= 0 && scanproc_pidfd_wait(pidfd, RULES_LOADER_TIMEOUT_MS);
  if (!exited) {
    fprintf(stderr, "avd: %s - stopping it\n",
            pidfd < 0 ? "cannot watch the rule loader"
                      : "the rule loader did not finish in time");
    kill(pid, SIGKILL);
    /* Stuck in the kernel (a hung network mount, say), it outlives SIGKILL
     * until that I/O ends. Do not wait for that: avd is about to exit. */
    for (int t = 0; t < 200 && waitpid(pid, NULL, WNOHANG) == 0; t++)
      usleep(10000);
    if (pidfd >= 0)
      close(pidfd);
    close(out);
    return -1;
  }
  close(pidfd);
  while (waitpid(pid, &status, 0) < 0)
    if (errno != EINTR) {
      status = -1;
      break;
    }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    if (WIFSIGNALED(status))
      fprintf(stderr, "avd: the rule loader was killed by signal %d%s\n",
              WTERMSIG(status),
              WTERMSIG(status) == SIGSYS
                  ? " (it made a system call its filter refuses)"
                  : "");
    close(out);
    return -1;
  }

  /* The loader is gone and could not fork or pass the descriptor on, so
   * this is the last one. Seal it all the same: what is checked below is
   * then what every worker gets. */
  if (fcntl(out, F_ADD_SEALS,
            F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) != 0 ||
      fstat(out, &st) != 0) {
    fprintf(stderr, "avd: could not seal the loaded rules: %s\n",
            strerror(errno));
    close(out);
    return -1;
  }
  if (st.st_size < (off_t)sizeof(h) ||
      (uint64_t)st.st_size > RULES_IMG_MAX_BYTES) {
    fprintf(stderr, "avd: the rule loader's result has an impossible size\n");
    close(out);
    return -1;
  }
  map = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, out, 0);
  close(out);
  if (map == MAP_FAILED) {
    fprintf(stderr, "avd: could not map the loaded rules: %s\n",
            strerror(errno));
    return -1;
  }
  memcpy(&h, map, sizeof(h));
  if (!rules_img_sane(&h, (size_t)st.st_size)) {
    fprintf(stderr, "avd: the rule loader's result is malformed\n");
    munmap(map, (size_t)st.st_size);
    return -1;
  }
  rules_img = map;
  rules_img_len = (size_t)st.st_size;
  rules_in_workers = true;
  rules_in_workers_fuzzy = (size_t)h.fuzzy_count;
  rules_in_workers_tlsh = (size_t)h.tlsh_count;
  printf("avd: rules and corpora loaded by an unprivileged process\n");
  return 0;
}

/* Stop the supervisor (and with it every worker). Idempotent. */
static void scanproc_sup_stop(void) {
  if (scanproc_sup_fd >= 0) {
    close(scanproc_sup_fd);
    scanproc_sup_fd = -1;
  }
  if (scanproc_sup_pid > 0) {
    int t;

    /* It exits on EOF within one poll interval. */
    for (t = 0; t < 200; t++) {
      if (waitpid(scanproc_sup_pid, NULL, WNOHANG) != 0)
        break;
      usleep(10000);
    }
    if (t == 200) {
      kill(scanproc_sup_pid, SIGKILL);
      waitpid(scanproc_sup_pid, NULL, 0);
    }
    scanproc_sup_pid = 0;
  }
}

/* CLOCK_MONOTONIC, to match the deadlines the respawn thread computes. */
static void scanproc_respawn_cv_init(void) {
  pthread_condattr_t ca;

  pthread_condattr_init(&ca);
  pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
  pthread_cond_init(&scanproc_respawn_cv, &ca);
  pthread_condattr_destroy(&ca);
}

/* Give up on the pool. Hardened mode must not carry on without it. */
static int scanproc_init_giveup(bool hardened) {
  scanproc_sup_stop();
  free(scanprocs);
  scanprocs = NULL;
  scanproc_n = 0;
  scanproc_alive = 0;
  return hardened ? -1 : 0;
}

/* 0 on success (including "workers disabled"). Non-zero only when hardening
 * was requested and could not be applied: the caller must refuse to start. */
static int scanproc_init(int want) {
  pid_t parent = getpid();
  struct sp_config hc;
  const struct sp_config *hcp = NULL;
  int ctl[2];
  pid_t sup;
  int i;

  /* A previous scanproc_shutdown() left the abort flag set. */
  __atomic_store_n(&scanproc_sup_abort, false, __ATOMIC_RELEASE);
  scanproc_sup_gone = false;
  scanproc_sup_outstanding = 0;
  scanproc_sup_unanswered = 0;
  __atomic_store_n(&scanproc_sup_lost, 0, __ATOMIC_SEQ_CST);
  if (want <= 0) {
    /* Hardening applies to the worker pool: with no pool every scan would
     * run in-process as root, the exposure #102 exists to remove. Refuse,
     * like every other unmet hardened prerequisite (missing user,
     * unreadable VmData, failed self-test). */
    if (avd_scan_procs_harden) {
      fprintf(stderr,
              "avd: AVD_SCAN_PROCS_HARDEN=1 but AVD_SCAN_PROCS=%d - refusing "
              "to start: with no workers, scans would run in-process as "
              "root. Set AVD_SCAN_PROCS=N (N >= 1) or unset "
              "AVD_SCAN_PROCS_HARDEN\n",
              want);
      return -1;
    }
    return 0;
  }
  if (avd_scan_procs_harden) {
    memset(&hc, 0, sizeof(hc));
    if (scanproc_harden_user(&hc.uid, &hc.gid) != 0)
      return -1;
    /* RLIMIT_DATA caps what a compromised worker can allocate. If VmData
     * cannot be read there is no base to add the headroom to, and a worker
     * with no data cap must not report "hardened": refuse to start. */
    rlim_t vmdata = scanproc_vmdata_bytes();

    if (!vmdata) {
      fprintf(stderr,
              "avd: AVD_SCAN_PROCS_HARDEN=1 but VmData cannot be read from "
              "/proc/self/status - refusing to start scan workers without a "
              "data limit\n");
      return -1;
    }
    /* Rules still to be loaded (rules_img_load()) are not in VmData yet.
     * libyara's buffers double as they grow, hence more than their size. */
    hc.data_limit = vmdata + SCANPROC_DATA_HEADROOM_BYTES +
                    3 * (rlim_t)rules_img_len;
    hcp = &hc;
  }
  scanprocs = calloc((size_t)want, sizeof(*scanprocs));
  if (!scanprocs) {
    fprintf(stderr, "avd: out of memory for scan worker table - scanning "
                    "in-process\n");
    return hcp ? -1 : 0;
  }
  for (i = 0; i < want; i++) {
    scanprocs[i].fd = -1;
    scanprocs[i].pidfd = -1;
  }
  scanproc_respawn_cv_init();

  /* The supervisor forks every worker from here on, so it must see the
   * loaded rules and corpora exactly as the daemon does now. A forked
   * child gets a copy of any unflushed stdio buffer and would write it
   * out a second time; flush first. */
  fflush(NULL);
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ctl) != 0) {
    fprintf(stderr, "avd: socketpair for the scan supervisor failed: %s\n",
            strerror(errno));
    return scanproc_init_giveup(hcp != NULL);
  }
  sup = fork();
  if (sup < 0) {
    fprintf(stderr, "avd: fork for the scan supervisor failed: %s\n",
            strerror(errno));
    close(ctl[0]);
    close(ctl[1]);
    return scanproc_init_giveup(hcp != NULL);
  }
  if (sup == 0) {
    scanproc_close_other_fds(ctl[1]);
    scanproc_supervisor_main(ctl[1], parent, hcp);
  }
  close(ctl[1]);
  scanproc_sup_fd = ctl[0];
  scanproc_sup_pid = sup;

  for (i = 0; i < want; i++) {
    struct scanproc fresh;

    memset(&fresh, 0, sizeof(fresh));
    if (scanproc_spawn(&fresh, hcp != NULL) != 0) {
      fprintf(stderr, "avd: could not start scan worker %d\n", i);
      if (hcp)
        return -1;
      break;
    }
    scanprocs[i].pid = fresh.pid;
    scanprocs[i].fd = fresh.fd;
    scanprocs[i].pidfd = fresh.pidfd;
    scanprocs[i].alive = true;
    scanprocs[i].busy = false;
    scanproc_alive++;
  }
  scanproc_n = want;
  /* Slots that could not be started are the respawn thread's to fill. */
  for (int j = i; j < want; j++)
    scanprocs[j].respawn_wanted = true;

  if (scanproc_alive == 0) {
    fprintf(stderr, "avd: no scan worker process could be started - "
                    "scanning in-process\n");
    return scanproc_init_giveup(hcp != NULL);
  }
  printf("avd: started %d scan worker process(es) (requested %d)%s\n",
         scanproc_alive, want, hcp ? ", hardened" : "");
  return 0;
}

/* Collect retired workers that finally exited, without blocking, and
 * only then give back the budget they were granted. */
static void scanproc_reap_pending(void) {
  size_t freed[AVD_SCAN_PROCS_MAX];
  int nfreed = 0;

  pthread_mutex_lock(&scanproc_lock);
  for (int i = 0; i < scanproc_pending_n;) {
    struct pollfd pf = {.fd = scanproc_pending[i].pidfd, .events = POLLIN};
    int r = poll(&pf, 1, 0);

    if (r == 0 || (r < 0 && errno == EINTR)) {
      i++;
      continue;
    }
    /* Readable: the worker has exited (an error means the descriptor is
     * unusable): either way no process of ours still holds that memory. */
    close(scanproc_pending[i].pidfd);
    freed[nfreed++] = scanproc_pending[i].held;
    scanproc_pending[i] = scanproc_pending[--scanproc_pending_n];
  }
  pthread_mutex_unlock(&scanproc_lock);

  for (int i = 0; i < nfreed; i++)
    if (freed[i])
      yara_snapshot_release(freed[i]);
}

enum { SCANPROC_CO_OK, SCANPROC_CO_NONE, SCANPROC_CO_TIMEOUT };

/* Hardened mode never scans in the root daemon, so with the pool empty
 * callers queue for a replacement instead of being sent to the in-process
 * fallback. Called with scanproc_lock held. */
static bool scanproc_wait_for_respawn_locked(void) {
  /* Not once the supervisor is gone: no replacement can come, and a
   * caller held to its deadline for nothing ties up a fanotify responder
   * that could have answered (denied, with a fail-closed gate) at once. */
  return avd_scan_procs_harden && scanproc_respawn_run && !scanproc_sup_gone;
}

static void scanproc_waiter_init(struct scanproc_waiter *w) {
  pthread_condattr_t ca;

  memset(w, 0, sizeof(*w));
  /* Deadlines are CLOCK_MONOTONIC; the condvar must wait on the same
   * clock or a wall-clock step would stretch or cut the wait. */
  pthread_condattr_init(&ca);
  pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
  pthread_cond_init(&w->cv, &ca);
  pthread_condattr_destroy(&ca);
}

/* No worker is left alive: wake every waiter so it can fall back.
 * Called with scanproc_lock held. */
static void scanproc_fail_waiters_locked(void) {
  for (struct scanproc_waiter *w = scanproc_wait_head; w; w = w->next) {
    w->none = true;
    w->queued = false;
    pthread_cond_signal(&w->cv);
  }
  scanproc_wait_head = scanproc_wait_tail = NULL;
}

/* The pool just emptied but a replacement may still come: release only
 * the waiters that must not wait for one (scanproc_tls_no_respawn_wait),
 * keeping the others queued in order. */
static void scanproc_fail_no_respawn_waiters_locked(void) {
  struct scanproc_waiter **pp = &scanproc_wait_head;

  scanproc_wait_tail = NULL;
  while (*pp) {
    struct scanproc_waiter *w = *pp;

    if (w->no_respawn) {
      *pp = w->next;
      w->none = true;
      w->queued = false;
      pthread_cond_signal(&w->cv);
    } else {
      scanproc_wait_tail = w;
      pp = &w->next;
    }
  }
}

/* Take an idle live worker, queueing in FIFO order behind earlier
 * callers if there is none, until `deadline` (CLOCK_MONOTONIC).
 * SCANPROC_CO_NONE means no worker is left alive at all. Every busy
 * worker is returned within its dispatch deadline (or retired), so even
 * a caller without a deadline of its own cannot wait forever. */
static int scanproc_checkout(const struct timespec *deadline,
                             struct scanproc **slot) {
  struct scanproc_waiter w;
  int rc;

  scanproc_reap_pending();

  pthread_mutex_lock(&scanproc_lock);
  *slot = NULL;
  if (scanproc_alive == 0 &&
      (scanproc_tls_no_respawn_wait || !scanproc_wait_for_respawn_locked())) {
    pthread_mutex_unlock(&scanproc_lock);
    return SCANPROC_CO_NONE;
  }
  if (!scanproc_wait_head) {
    for (int i = 0; i < scanproc_n; i++) {
      if (scanprocs[i].alive && !scanprocs[i].busy) {
        scanprocs[i].busy = true;
        *slot = &scanprocs[i];
        pthread_mutex_unlock(&scanproc_lock);
        return SCANPROC_CO_OK;
      }
    }
  }

  scanproc_waiter_init(&w);
  w.queued = true;
  w.no_respawn = scanproc_tls_no_respawn_wait;
  if (scanproc_wait_tail)
    scanproc_wait_tail->next = &w;
  else
    scanproc_wait_head = &w;
  scanproc_wait_tail = &w;

  while (!w.slot && !w.none) {
    if (pthread_cond_timedwait(&w.cv, &scanproc_lock, deadline) == ETIMEDOUT)
      break;
  }

  if (w.slot) {
    /* Also covers a hand-over that raced with the timeout. */
    *slot = w.slot;
    rc = SCANPROC_CO_OK;
  } else if (w.none) {
    rc = SCANPROC_CO_NONE;
  } else {
    struct scanproc_waiter **pp = &scanproc_wait_head;
    struct scanproc_waiter *prev = NULL;

    while (*pp && *pp != &w) {
      prev = *pp;
      pp = &(*pp)->next;
    }
    if (*pp) {
      *pp = w.next;
      if (scanproc_wait_tail == &w)
        scanproc_wait_tail = prev;
    }
    rc = SCANPROC_CO_TIMEOUT;
  }
  pthread_mutex_unlock(&scanproc_lock);
  pthread_cond_destroy(&w.cv);
  return rc;
}

/* Hand any idle live worker to the longest-waiting caller. Used after a
 * retirement so waiters do not stay parked on a slot that is now dead. */
static void scanproc_handoff_idle_locked(void) {
  struct scanproc_waiter *w = scanproc_wait_head;

  if (!w)
    return;
  for (int i = 0; i < scanproc_n; i++) {
    if (scanprocs[i].alive && !scanprocs[i].busy) {
      scanprocs[i].busy = true;
      scanproc_wait_head = w->next;
      if (!scanproc_wait_head)
        scanproc_wait_tail = NULL;
      w->queued = false;
      w->slot = &scanprocs[i];
      pthread_cond_signal(&w->cv);
      return;
    }
  }
}

/* Give the worker to the longest-waiting caller, or mark it idle. */
static void scanproc_checkin(struct scanproc *sp) {
  struct scanproc_waiter *w;

  pthread_mutex_lock(&scanproc_lock);
  w = scanproc_wait_head;
  if (w) {
    scanproc_wait_head = w->next;
    if (!scanproc_wait_head)
      scanproc_wait_tail = NULL;
    w->queued = false;
    w->slot = sp; /* stays busy: it now belongs to the waiter */
    pthread_cond_signal(&w->cv);
  } else {
    sp->busy = false;
  }
  pthread_mutex_unlock(&scanproc_lock);
}

/* Wait a bounded time for the (already signalled) worker to exit: a
 * worker stuck in uninterruptible I/O (a hung network mount, say)
 * survives SIGKILL until the I/O ends, and that must not wedge the
 * calling thread as well. Returns false if the process was still around
 * when the wait ran out. */
static bool scanproc_reap(int pidfd, pid_t pid) {
  struct pollfd pf = {.fd = pidfd, .events = POLLIN};
  int rc;

  do {
    rc = poll(&pf, 1, 2000);
  } while (rc < 0 && errno == EINTR);
  if (rc != 0)
    return true;
  fprintf(stderr, "avd: scan worker pid %d did not exit after SIGKILL\n",
          (int)pid);
  return false;
}

static void scanproc_handoff_idle_locked(void);

/* Retire a worker the caller currently holds. `held` is the snapshot
 * budget still charged for its scan: it goes back only once the process
 * is known to be gone - immediately if the reap succeeds, otherwise
 * when scanproc_reap_pending() later sees it exit. */
static void scanproc_retire(struct scanproc *sp, const char *why,
                            size_t held) {
  pid_t pid = sp->pid;
  int pidfd = sp->pidfd;
  bool reaped;
  int left;

  scanproc_pidfd_kill(pidfd);
  close(sp->fd);
  /* Retire the slot before waiting for exit: a worker stuck in I/O can
   * take about two seconds to die after SIGKILL, and a caller with little
   * time left must be able to use another worker (or take the in-process
   * fallback when none is left) instead of waiting on this one. */
  pthread_mutex_lock(&scanproc_lock);
  sp->alive = false;
  sp->busy = false;
  sp->fd = -1;
  sp->pidfd = -1;
  sp->respawn_wanted = true;
  scanproc_retiring_n++;
  left = --scanproc_alive;
  if (left == 0) {
    /* Hardened callers keep waiting for the replacement, unless they
     * must not (scanproc_tls_no_respawn_wait). */
    if (!scanproc_wait_for_respawn_locked())
      scanproc_fail_waiters_locked();
    else
      scanproc_fail_no_respawn_waiters_locked();
  } else {
    scanproc_handoff_idle_locked();
  }
  pthread_cond_signal(&scanproc_respawn_cv);
  pthread_mutex_unlock(&scanproc_lock);

  reaped = scanproc_reap(pidfd, pid);
  /* The grant stays charged until exit is confirmed: a stuck worker may
   * still hold its snapshot. */
  pthread_mutex_lock(&scanproc_lock);
  scanproc_retiring_n--;
  if (!reaped && scanproc_pending_n < AVD_SCAN_PROCS_MAX) {
    scanproc_pending[scanproc_pending_n].pid = pid;
    scanproc_pending[scanproc_pending_n].pidfd = pidfd;
    scanproc_pending[scanproc_pending_n].held = held;
    scanproc_pending_n++;
    held = 0;
    pidfd = -1;
  } else if (!reaped) {
    /* Not reachable: the respawn thread only starts a worker while
     * pending + retiring + alive < AVD_SCAN_PROCS_MAX, which keeps a
     * record for every worker that is not confirmed gone. If it ever
     * happens, keep the pidfd and the charge rather than return budget a
     * live worker may still hold. */
    fprintf(stderr, "avd: scan worker pid %d: retirement list full\n", (int)pid);
    pidfd = -1;
    held = 0;
  }
  pthread_mutex_unlock(&scanproc_lock);
  if (pidfd >= 0)
    close(pidfd);
  if (held)
    yara_snapshot_release(held);
  fprintf(stderr,
          "avd: scan worker pid %d retired (%s); %d worker(s) left%s\n",
          (int)pid, why, left,
          left != 0 ? ""
          : avd_scan_procs_harden
              ? " - waiting for a replacement (no in-process fallback)"
              : " - scanning in-process until a replacement is up");
}

#define SCANPROC_RT_OK 0
#define SCANPROC_RT_BROKEN (-1)   /* connection broken or exchange unclear */
#define SCANPROC_RT_DEADLINE (-2) /* no reply before the deadline */
#define SCANPROC_RT_ABORTED (-4)  /* shutdown began (abortable callers only) */
#define SCANPROC_RT_NOT_SENT (-3) /* local pre-send failure: the worker never
                                   * saw the request and is still healthy */
#define SCANPROC_RT_GONE (-5)     /* the worker had already exited: it never
                                   * saw the request, which can go to another */

/* One request/reply exchange, bounded by the request's absolute
 * `deadline` (CLOCK_MONOTONIC): a worker that has not replied by then
 * is reported as SCANPROC_RT_DEADLINE and retired, so a late reply can
 * never be taken for the next scan's result, and the caller is never
 * kept past the budget it was given. (The YARA stage honours its own
 * timeout, but the SHA-256, ssdeep and TLSH stages only have size
 * caps - this is what bounds them.) `*held` is the snapshot budget
 * currently charged for this scan; a RELEASE message from the worker
 * returns it and zeroes it. `*denied` (optional) is set when the daemon
 * refused a snapshot grant the worker asked for. With `abortable` (the
 * respawn thread's probe, not live scans, which drain normally) it also
 * returns SCANPROC_RT_ABORTED within one slice of scanproc_sup_abort being
 * set; the worker is then in an unknown state and must be discarded. */
static int scanproc_roundtrip(struct scanproc *sp, int fd,
                              const struct scanproc_req *req,
                              struct scanproc_resp *resp, size_t *held,
                              const struct timespec *deadline,
                              bool *denied, bool abortable) {
  union {
    char buf[CMSG_SPACE(sizeof(int))];
    struct cmsghdr align;
  } u;
  struct iovec iov = {.iov_base = (void *)req, .iov_len = sizeof(*req)};
  struct msghdr mh;
  struct cmsghdr *cm;
  struct timespec now;
  struct pollfd pfd = {.fd = sp->fd, .events = POLLIN, .revents = 0};
  ssize_t n;

  memset(&u, 0, sizeof(u));
  memset(&mh, 0, sizeof(mh));
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;
  mh.msg_control = u.buf;
  mh.msg_controllen = sizeof(u.buf);
  cm = CMSG_FIRSTHDR(&mh);
  cm->cmsg_level = SOL_SOCKET;
  cm->cmsg_type = SCM_RIGHTS;
  cm->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(cm), &fd, sizeof(int));

  /* Metadata lookup and scheduling can consume the last milliseconds
   * after checkout. Do not hand a file to a worker for a request that
   * has already expired: that would retire a healthy worker for work
   * the caller can no longer use. */
  clock_gettime(CLOCK_MONOTONIC, &now);
  if (scanproc_remaining_ns(deadline, &now) <= 0) {
    errno = ETIMEDOUT;
    return SCANPROC_RT_NOT_SENT;
  }

  do {
    n = sendmsg(sp->fd, &mh, MSG_NOSIGNAL);
  } while (n < 0 && errno == EINTR);
  if (n < 0 && (errno == ENOMEM || errno == ENOBUFS))
    return SCANPROC_RT_NOT_SENT; /* the kernel refused to queue it */
  if (n < 0 && (errno == EPIPE || errno == ECONNRESET))
    return SCANPROC_RT_GONE; /* nothing was delivered */
  if (n != (ssize_t)sizeof(*req))
    return SCANPROC_RT_BROKEN;

  for (;;) {
    int64_t rem_ns;
    long ms;
    int rc;

    clock_gettime(CLOCK_MONOTONIC, &now);
    rem_ns = scanproc_remaining_ns(deadline, &now);
    if (rem_ns <= 0)
      return SCANPROC_RT_DEADLINE;
    if (abortable && scanproc_sup_aborted())
      return SCANPROC_RT_ABORTED;
    /* Round UP so a positive remainder never becomes a zero wait. */
    ms = (long)((rem_ns + 999999LL) / 1000000LL);
    if (ms <= 0)
      ms = 1;
    if (abortable && ms > SCANPROC_SUP_SLICE_MS)
      ms = SCANPROC_SUP_SLICE_MS;
    rc = poll(&pfd, 1, ms > INT_MAX ? INT_MAX : (int)ms);
    if (rc < 0 && errno == EINTR)
      continue;
    if (rc < 0)
      return SCANPROC_RT_BROKEN;
    if (rc == 0)
      continue; /* re-check the deadline above */

    /* MSG_TRUNC makes recv() report the real packet length even when it
     * is longer than the buffer, so an oversized reply fails the length
     * check instead of being accepted as its first sizeof(*resp) bytes. */
    do {
      n = recv(sp->fd, resp, sizeof(*resp), MSG_TRUNC | MSG_DONTWAIT);
    } while (n < 0 && errno == EINTR);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
      continue;
    if (n != (ssize_t)sizeof(*resp))
      return SCANPROC_RT_BROKEN;

    if (resp->magic == SCANPROC_MAGIC && resp->kind == SCANPROC_MSG_RELEASE) {
      if (*held) {
        yara_snapshot_release(*held);
        *held = 0;
      }
      continue;
    }
    if (resp->magic == SCANPROC_MAGIC &&
        resp->kind == SCANPROC_MSG_GRANT_REQ) {
      uint64_t need = resp->grant_bytes;
      uint64_t approved = yara_snapshot_reserve((size_t)need) ? need : 0;

      if (need && !approved && denied)
        *denied = true;

      resp->magic = SCANPROC_MAGIC;
      resp->kind = SCANPROC_MSG_GRANT_RESP;
      resp->grant_bytes = approved;
      /* Charge the grant to this scan before sending: a send failure must
       * still leave the bytes in *held so the caller releases them. */
      if (approved)
        *held += (size_t)approved;
      do {
        n = send(sp->fd, resp, sizeof(*resp), MSG_NOSIGNAL);
      } while (n < 0 && errno == EINTR);
      if (n != (ssize_t)sizeof(*resp))
        return SCANPROC_RT_BROKEN;
      continue;
    }
    /* poll() rounds the wait up to whole ms, so a reply can arrive just
     * after the deadline. Reject it here to honour the contract. */
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (scanproc_remaining_ns(deadline, &now) <= 0)
      return SCANPROC_RT_DEADLINE;
    return SCANPROC_RT_OK;
  }
}

/* Structural checks on a worker's reply. The worker parses attacker-
 * controlled bytes, so the daemon treats everything it sends as
 * untrusted. rule_name is sanitised rather than rejected: it ends up in
 * logs, quarantine metadata and the kernel verdict, so control
 * characters (log/line injection) must not survive, but an unusual name
 * is not a reason to kill a healthy worker. The score is not range
 * checked: YARA `weight` metadata is signed, and a rule that convicts
 * through `override` can carry any value. */
static bool scanproc_resp_valid(struct scanproc_resp *r) {
  size_t len;

  if (r->magic != SCANPROC_MAGIC || r->kind != SCANPROC_MSG_RESULT ||
      r->incomplete > 1 || r->used_st > 1)
    return false;
  if (r->verdict != AV_VERDICT_CLEAN && r->verdict != AV_VERDICT_MALICIOUS)
    return false;
  if (!memchr(r->rule_name, '\0', sizeof(r->rule_name)) ||
      !memchr(r->sha256_hex, '\0', sizeof(r->sha256_hex)))
    return false;
  if ((r->verdict == AV_VERDICT_MALICIOUS) != (r->rule_name[0] != '\0'))
    return false;

  for (char *p = r->rule_name; *p; p++)
    if ((unsigned char)*p < 0x20 || *p == 0x7f)
      *p = '?';

  len = strlen(r->sha256_hex);
  if (len != 0 && len != 64)
    return false;
  for (size_t i = 0; i < len; i++)
    if (!isxdigit((unsigned char)r->sha256_hex[i]))
      return false;
  return true;
}

/* Fill `out` for a scan that produced no verdict. */
static void scan_unavailable(const char *sha256_hex, struct scan_result *out) {
  memset(out, 0, sizeof(*out));
  out->verdict = AV_VERDICT_CLEAN;
  out->incomplete = true;
  out->unavailable = true;
  if (sha256_hex && sha256_hex[0])
    snprintf(out->sha256_hex, sizeof(out->sha256_hex), "%s", sha256_hex);
}

/* scan_core() in a worker process when the pool is up, in-process
 * otherwise. Same contract as scan_core(), plus: `deadline`
 * (CLOCK_MONOTONIC, NULL = avd_scan_timeout_secs from now) bounds the
 * whole request. Waiting for a free worker ends there, the worker
 * itself is given the deadline and sizes its YARA timeout from what is
 * left when YARA starts (after queueing and hashing), and a worker still
 * silent at the deadline is retired - so queueing behind another scan
 * cannot push the answer past the kernel's reply window.
 * The in-process path ignores it: it has no queue of its own to bound.
 * With AVD_SCAN_PROCS_HARDEN=1 there is no in-process path: no worker
 * means no verdict. */
static void scan_dispatch(int fd, const char *path, const char *sha256_hex,
                          uint32_t pid, bool on_demand,
                          const struct timespec *deadline,
                          struct scan_result *out, uid_t *owner_uid_out) {
  struct scanproc *sp;
  struct scanproc_req req;
  struct scanproc_resp resp;
  struct timespec now, dl;
  struct stat st;
  size_t need = 0;
  size_t held = 0;
  int64_t rem_ns;
  bool have_st;
  int rc;

  if (!scanprocs) {
    /* Not reachable in hardened mode through main(): scanproc_init()
     * refuses HARDEN=1 without a pool. Enforced here as well so that
     * "hardened never scans in the daemon" does not rest on every caller
     * having gone through that path. */
    if (avd_scan_procs_harden) {
      *owner_uid_out = (uid_t)-1;
      fprintf(stderr,
              "avd: no scan worker pool for \"%s\" - reporting no verdict "
              "(hardened mode never scans in the daemon)\n",
              path);
      scan_unavailable(sha256_hex, out);
      return;
    }
    scan_core(fd, path, sha256_hex, pid, on_demand, out, owner_uid_out);
    return;
  }

  if (deadline) {
    dl = *deadline;
  } else {
    clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_sec += avd_scan_timeout_secs;
  }

again:
  *owner_uid_out = (uid_t)-1;

  rc = scanproc_checkout(&dl, &sp);
  clock_gettime(CLOCK_MONOTONIC, &now);
  rem_ns = scanproc_remaining_ns(&dl, &now);
  /* A request whose deadline has passed is not started at all - not in
   * a worker, and not in the daemon as the "no worker left" fallback:
   * the caller can no longer use the answer. Any time left is enough to
   * hand the file over; the absolute deadline in scanproc_roundtrip()
   * enforces the fractional remainder. */
  if (rc == SCANPROC_CO_TIMEOUT || rem_ns <= 0) {
    if (rc == SCANPROC_CO_OK)
      scanproc_checkin(sp);
    fprintf(stderr,
            "avd: no scan worker free in time for \"%s\" - reporting no "
            "verdict\n",
            path);
    scan_unavailable(sha256_hex, out);
    return;
  }
  if (rc == SCANPROC_CO_NONE) {
    /* Hardened mode exists so that parsing hostile files never happens in
     * the root daemon: with no worker to hand the file to there is no
     * verdict, and the caller's own policy (fail-open/fail-closed) applies. */
    if (avd_scan_procs_harden) {
      fprintf(stderr,
              "avd: no scan worker available for \"%s\" - reporting no "
              "verdict (hardened workers never fall back to the daemon)\n",
              path);
      scan_unavailable(sha256_hex, out);
      return;
    }
    scan_core(fd, path, sha256_hex, pid, on_demand, out, owner_uid_out);
    return;
  }

  /* The snapshot budget is daemon-wide. The daemon does NOT reserve it
   * here: two large control scans could otherwise hold the whole budget
   * while both are still computing SHA-256, leaving a third file that
   * reaches YARA with no grant and an avoidable INCOMPLETE. The worker
   * requests bytes when it knows the snapshot size and is about to
   * allocate; the daemon grants from what is available then. The size
   * below is only a hint for the worker's budget-exhausted log line. */
  have_st = fstat(fd, &st) == 0;
  *owner_uid_out = have_st ? st.st_uid : (uid_t)-1;
  if (have_st && S_ISREG(st.st_mode) && st.st_size > 0 &&
      st.st_size <= (off_t)MAX_FUZZY_TLSH_FILE_SIZE) {
    need = (size_t)st.st_size;
  }

  memset(&req, 0, sizeof(req));
  req.magic = SCANPROC_MAGIC;
  req.pid = pid;
  req.on_demand = on_demand ? 1 : 0;
  req.granted = 0; /* worker asks for bytes at allocation time */
  req.inflight_hint = need ? yara_snapshot_inflight_bytes() : 0;
  if (have_st) {
    req.have_st = 1;
    req.st = st;
  }
  /* The worker derives its YARA timeout from this when YARA starts. */
  req.deadline_sec = (int64_t)dl.tv_sec;
  req.deadline_nsec = (int64_t)dl.tv_nsec;
  snprintf(req.path, sizeof(req.path), "%s", path);
  snprintf(req.sha256_hex, sizeof(req.sha256_hex), "%s",
           sha256_hex ? sha256_hex : "");

  rc = scanproc_roundtrip(sp, fd, &req, &resp, &held, &dl, NULL, false);

  if (rc == SCANPROC_RT_GONE) {
    /* It exited while idle and the respawn thread's sweep has not seen it
     * yet. No worker has touched this file, so start over with another
     * one (or with what an empty pool means). Each pass retires a worker
     * and `dl` still bounds the request, so this ends. */
    scanproc_retire(sp, "exited while idle", held);
    held = 0;
    goto again;
  }

  if (rc == SCANPROC_RT_OK && scanproc_resp_valid(&resp)) {
    if (held)
      yara_snapshot_release(held); /* YARA never ran, or never released */
    memset(out, 0, sizeof(*out));
    out->verdict = resp.verdict;
    out->score = resp.score;
    out->incomplete = resp.incomplete != 0;
    if (resp.used_st) {
      struct stat now_st;

      /* The worker could not see a change during the scan: look here. */
      if (!have_st || fstat(fd, &now_st) != 0 ||
          scan_stat_changed(&st, &now_st)) {
        fprintf(stderr,
                "avd: \"%s\" changed while it was scanned - marking "
                "incomplete\n",
                path);
        out->incomplete = true;
      }
    }
    snprintf(out->rule_name, sizeof(out->rule_name), "%s", resp.rule_name);
    /* A hash the kernel already computed is authoritative. */
    snprintf(out->sha256_hex, sizeof(out->sha256_hex), "%s",
             (sha256_hex && sha256_hex[0]) ? sha256_hex : resp.sha256_hex);
    *owner_uid_out = (uid_t)resp.owner_uid;
    scanproc_checkin(sp);
    return;
  }

  if (rc == SCANPROC_RT_NOT_SENT) {
    /* The request never left the daemon (socket buffer memory), so the
     * worker is fine and nothing was granted to it in practice. */
    if (held)
      yara_snapshot_release(held);
    scanproc_checkin(sp);
    fprintf(stderr,
            "avd: could not hand \"%s\" to a scan worker: %s - reporting no "
            "verdict\n",
            path, strerror(errno));
  } else {
    /* The worker is not trusted to continue after a bad exchange, and
     * its snapshot may still be resident, so the grant stays charged
     * until it is confirmed gone. The file is deliberately not
     * re-scanned here. */
    scanproc_retire(sp,
                    rc == SCANPROC_RT_DEADLINE ? "scan deadline exceeded"
                    : rc == SCANPROC_RT_OK     ? "invalid reply"
                                               : "crashed or protocol error",
                    held);
    fprintf(stderr,
            "avd: scan of \"%s\" did not complete in a worker - reporting "
            "no verdict\n",
            path);
  }
  scan_unavailable(sha256_hex, out);
}

/* scanproc_probe() result besides 0 (verdict) and -1 (worker failure): the
 * worker is fine, but the daemon had no snapshot budget to grant its probe. */
#define SCANPROC_PROBE_NOBUDGET 1

/* Push a small scan through one worker. A seccomp gap on this libc (a
 * syscall the filter does not list) would otherwise surface as "no
 * verdict" on live scans; this makes it a loud failure instead. `sp` need
 * not be in the pool yet. 0 = the worker answered with a complete verdict.
 * On failure the snapshot budget the worker may still hold goes to
 * `*held_out` for the caller to charge until the worker is gone; with a
 * NULL `held_out` it is returned at once (startup, where a failure ends
 * the daemon). */
static int scanproc_probe(struct scanproc *sp, const char *label,
                          size_t *held_out) {
  static const char body[] = "avd scan worker self-test\n";
  struct scanproc_req req;
  struct scanproc_resp resp;
  struct timespec dl;
  size_t held = 0;
  bool denied = false;
  int fd, rc;

  if (held_out)
    *held_out = 0;
  fd = memfd_create("avd-selftest", MFD_CLOEXEC);
  if (fd < 0 || write(fd, body, sizeof(body) - 1) != (ssize_t)sizeof(body) - 1) {
    fprintf(stderr, "avd: scan worker self-test: no memfd: %s\n",
            strerror(errno));
    if (fd >= 0)
      close(fd);
    return -1;
  }
  clock_gettime(CLOCK_MONOTONIC, &dl);
  dl.tv_sec += 30;
  memset(&req, 0, sizeof(req));
  req.magic = SCANPROC_MAGIC;
  req.on_demand = 1;
  req.deadline_sec = (int64_t)dl.tv_sec;
  req.deadline_nsec = (int64_t)dl.tv_nsec;
  snprintf(req.path, sizeof(req.path), "selftest");
  rc = scanproc_roundtrip(sp, fd, &req, &resp, &held, &dl, &denied, true);
  close(fd);
  if (rc == SCANPROC_RT_OK && scanproc_resp_valid(&resp) && !resp.incomplete) {
    /* Any valid, complete verdict passes: a custom rule in the rules
     * directory may legitimately match the probe text. */
    if (held)
      yara_snapshot_release(held);
    return 0;
  }
  if (rc == SCANPROC_RT_OK && scanproc_resp_valid(&resp) && resp.incomplete &&
      denied) {
    /* The worker asked for snapshot bytes and the daemon had none to give
     * (retired workers still hold the budget): the worker is not at
     * fault. Nothing was granted. */
    if (held)
      yara_snapshot_release(held);
    return SCANPROC_PROBE_NOBUDGET;
  }
  /* What fails is a dead worker, a broken reply or an incomplete scan. */
  if (rc != SCANPROC_RT_ABORTED)
    fprintf(stderr,
            "avd: hardened scan worker %s failed its self-test scan (rc=%d) - "
            "the seccomp filter probably blocks a syscall the probe "
            "reached\n",
            label, rc);
  if (held) {
    /* The worker may still hold what it was granted. A request that never
     * left the daemon granted nothing in practice. */
    if (held_out && rc != SCANPROC_RT_NOT_SENT)
      *held_out = held;
    else
      yara_snapshot_release(held);
  }
  return -1;
}

/* With hardened workers, probe EVERY worker before avd serves anything.
 * 0 = fine (or nothing to test). */
static int scanproc_selftest(void) {
  if (!scanprocs || !avd_scan_procs_harden)
    return 0;
  for (int i = 0; i < scanproc_n; i++) {
    char label[16];

    if (!scanprocs[i].alive)
      continue;
    snprintf(label, sizeof(label), "%d", i);
    if (scanproc_probe(&scanprocs[i], label, NULL) != 0) {
      fprintf(stderr, "avd: refusing to start\n");
      return -1;
    }
  }
  return 0;
}

/* The respawn thread: builds replacements for retired workers.
 * Spawns draw on a token bucket (a burst of SCANPROC_RESPAWN_BURST, one
 * more every SCANPROC_RESPAWN_REFILL_SEC), so a file that kills every
 * worker it reaches costs a bounded number of forks per minute, and
 * after a failed spawn it waits SCANPROC_RESPAWN_RETRY_SEC. */
static void scanproc_deadline_after(struct timespec *ts, long sec) {
  clock_gettime(CLOCK_MONOTONIC, ts);
  ts->tv_sec += sec;
}

/* Wait on the respawn condvar until `until`, but at most one second: every
 * wake re-checks idle workers and the retired-worker list. */
static void scanproc_respawn_wait_locked(const struct timespec *until) {
  struct timespec cap, t = *until;

  scanproc_deadline_after(&cap, 1);
  if (cap.tv_sec < t.tv_sec ||
      (cap.tv_sec == t.tv_sec && cap.tv_nsec < t.tv_nsec))
    t = cap;
  pthread_cond_timedwait(&scanproc_respawn_cv, &scanproc_lock, &t);
}

/* Retire idle workers that exited on their own: nobody would find out
 * until a scan picked one, and a pool that is silently dead looks healthy.
 * Called with scanproc_lock held. If it retired anything it dropped and
 * retook the lock, and returns true (state may have changed). */
static bool scanproc_sweep_idle_locked(void) {
  struct scanproc *dead[AVD_SCAN_PROCS_MAX];
  int ndead = 0;

  for (int i = 0; i < scanproc_n && ndead < AVD_SCAN_PROCS_MAX; i++) {
    struct pollfd pf = {.fd = scanprocs[i].pidfd, .events = POLLIN};

    if (scanprocs[i].alive && !scanprocs[i].busy && poll(&pf, 1, 0) > 0) {
      scanprocs[i].busy = true; /* claim it like a scan would */
      dead[ndead++] = &scanprocs[i];
    }
  }
  if (!ndead)
    return false;
  pthread_mutex_unlock(&scanproc_lock);
  for (int i = 0; i < ndead; i++)
    scanproc_retire(dead[i], "exited while idle", 0);
  pthread_mutex_lock(&scanproc_lock);
  return true;
}

/* A worker the respawn thread built but will not use. Stop it; if it does
 * not exit in time, scanproc_track_unconfirmed() keeps it (and any budget
 * it may hold) on the books until it does. */
static void scanproc_discard_worker(struct scanproc *w, size_t held) {
  scanproc_pidfd_kill(w->pidfd);
  close(w->fd);
  w->fd = -1;
  if (!scanproc_pidfd_wait(w->pidfd, 2000)) {
    scanproc_track_unconfirmed(w->pid, w->pidfd, held);
    w->pidfd = -1;
    return;
  }
  close(w->pidfd);
  w->pidfd = -1;
  if (held)
    yara_snapshot_release(held);
}

/* How long a replacement waits for snapshot budget that retired workers
 * still hold before it counts as failed. */
#define SCANPROC_PROBE_BUDGET_WAIT_SEC 30

/* Probe a replacement. A probe the daemon cannot fund because retired
 * workers hold the snapshot budget is not a worker failure: sweep the
 * retired workers that have exited and wait for the rest, re-probing the
 * same healthy worker, instead of killing it. */
static int scanproc_probe_waiting(struct scanproc *sp, const char *label,
                                  size_t *held) {
  for (int t = 0; t < SCANPROC_PROBE_BUDGET_WAIT_SEC; t++) {
    int rc;

    scanproc_reap_pending();
    rc = scanproc_probe(sp, label, held);
    if (rc != SCANPROC_PROBE_NOBUDGET)
      return rc;
    /* One second between attempts, in slices so shutdown is noticed
     * within SCANPROC_SUP_SLICE_MS. */
    for (int w = 0; w < 1000; w += SCANPROC_SUP_SLICE_MS) {
      if (scanproc_sup_aborted())
        return -1; /* the daemon is shutting down */
      if (scanproc_pidfd_wait(sp->pidfd, SCANPROC_SUP_SLICE_MS))
        return -1; /* the worker died */
    }
  }
  fprintf(stderr,
          "avd: scan worker %s: snapshot budget stayed in use by retired "
          "workers - giving up on this replacement\n",
          label);
  return -1;
}

/* Kill a supervisor that has stopped answering, so that the hang-up it
 * leaves is handled like any other supervisor loss. Called by the respawn
 * thread with scanproc_lock held. Hardened mode only: unhardened, an empty
 * pool already falls back to in-process scans, and a late reply can still
 * refill it. Only with no worker alive, because the workers die with their
 * supervisor and the ones that are left still give verdicts. */
static void scanproc_check_sup_stall_locked(void) {
  struct pollfd pf = {.fd = scanproc_sup_fd, .events = POLLIN};

  if (!avd_scan_procs_harden || scanproc_sup_gone || scanproc_sup_pid <= 0 ||
      scanproc_alive > 0 || scanproc_sup_unanswered < SCANPROC_SUP_STALL_WAITS)
    return;
  /* It answered (or hung up) after the last wait ended: not stalled. */
  if (poll(&pf, 1, 0) != 0)
    return;
  fprintf(stderr,
          "avd: scan supervisor pid %d left a spawn request unanswered %d "
          "times in a row and no worker is left - killing it\n",
          (int)scanproc_sup_pid, scanproc_sup_unanswered);
  /* Our own child, reaped only by scanproc_sup_stop() after this thread has
   * been joined, so the pid cannot have been reused. If it cannot die yet
   * (uninterruptible sleep), the next failed wait tries again. */
  scanproc_sup_unanswered = SCANPROC_SUP_STALL_WAITS - 1;
  kill(scanproc_sup_pid, SIGKILL);
  /* Its socket closes as it exits; give that a moment so the caller's
   * hang-up check sees it now, not after another spawn attempt. */
  (void)poll(&pf, 1, SCANPROC_SUP_SLICE_MS);
}

/* Notice a supervisor that has gone away. Called by the respawn thread, the
 * only user of scanproc_sup_fd while the pool runs, with scanproc_lock held.
 * The supervisor never closes its end on purpose while the daemon runs, so
 * a hang-up means it died (and its workers with it). */
static void scanproc_check_sup_locked(void) {
  struct pollfd pf = {.fd = scanproc_sup_fd, .events = 0};

  if (scanproc_sup_gone || scanproc_sup_fd < 0)
    return;
  if (poll(&pf, 1, 0) <= 0 || !(pf.revents & (POLLHUP | POLLERR | POLLNVAL)))
    return;
  scanproc_sup_gone = true;
  /* Callers already queued on an empty pool were waiting for a
   * replacement; release them now (SCANPROC_CO_NONE). With workers still
   * alive they keep waiting for one of those to come back. */
  if (scanproc_alive == 0)
    scanproc_fail_waiters_locked();
  if (!avd_scan_procs_harden) {
    fprintf(stderr, "avd: scan supervisor is gone - workers cannot be "
                    "replaced; scans run in the daemon once none is left\n");
    return;
  }
  /* Flag first, then look at the hold: paired with the store-then-load
   * in scanproc_sup_loss_release(), one side always sees the other. */
  __atomic_store_n(&scanproc_sup_lost, 1, __ATOMIC_SEQ_CST);
  if (__atomic_load_n(&scanproc_sup_loss_hold, __ATOMIC_SEQ_CST)) {
    fprintf(stderr,
            "avd: scan supervisor is gone - no hardened worker can be started "
            "again. A fail-closed exec gate is active, so avd stays up and "
            "denies rather than release it. To recover without running "
            "anything from a marked mount, send SIGTERM from a process that "
            "is already running, e.g. a root shell's builtin `kill -TERM %d`: "
            "avd then exits 1, which lifts the gate, and Restart=on-failure "
            "starts it again\n",
            (int)getpid());
    return;
  }
  fprintf(stderr,
          "avd: scan supervisor is gone - no hardened worker can be started "
          "again; %s\n",
          scanproc_exit_on_sup_lost
              ? "stopping so the service manager restarts avd"
              : "scans report no verdict");
  /* Process-directed, as in fanexec_abort(): only the main thread has
   * SIGTERM unblocked, and its handler runs the ordinary shutdown. The exit
   * status, not the signal, is what Restart=on-failure acts on. */
  if (scanproc_exit_on_sup_lost)
    kill(getpid(), SIGTERM);
}

/* main(): the fail-closed gate it held the stop for did not come up after
 * all. Drop the hold, and if the supervisor was lost in the meantime, do
 * the stop the respawn thread skipped. */
static void scanproc_sup_loss_release(void) {
  __atomic_store_n(&scanproc_sup_loss_hold, false, __ATOMIC_SEQ_CST);
  if (__atomic_load_n(&scanproc_sup_lost, __ATOMIC_SEQ_CST) &&
      scanproc_exit_on_sup_lost) {
    fprintf(stderr, "avd: scan supervisor was lost and the exec gate is not "
                    "running - stopping so the service manager restarts "
                    "avd\n");
    kill(getpid(), SIGTERM);
  }
}

static void *scanproc_respawn_main(void *arg) {
  /* An all-zero timespec means "no deadline" to scanproc_remaining_ns(),
   * so start in the past, not at zero. */
  struct timespec last_refill, not_before = {1, 0};
  int tokens = SCANPROC_RESPAWN_BURST;

  (void)arg;
  avd_thread_reduce_caps("respawn");
  prctl(PR_SET_NAME, "avd-respawn");
  clock_gettime(CLOCK_MONOTONIC, &last_refill);

  pthread_mutex_lock(&scanproc_lock);
  while (scanproc_respawn_run) {
    struct timespec now;
    struct scanproc *slot = NULL;
    struct scanproc fresh;
    size_t pheld = 0;
    bool ok;

    /* Always, not only when idle: a slot that keeps failing to respawn
     * must not hide another worker that died. */
    if (scanproc_sweep_idle_locked())
      continue;
    scanproc_check_sup_stall_locked();
    scanproc_check_sup_locked();

    for (int i = 0; i < scanproc_n && !scanproc_sup_gone; i++) {
      if (!scanprocs[i].alive && scanprocs[i].respawn_wanted &&
          !scanprocs[i].spawning) {
        slot = &scanprocs[i];
        break;
      }
    }
    if (!slot) {
      struct timespec nap;

      scanproc_deadline_after(&nap, 1);
      scanproc_respawn_wait_locked(&nap);
      continue;
    }
    /* A retired worker that has not exited still holds a record (and its
     * snapshot charge) in scanproc_pending. Starting a worker only while
     * pending + retiring + alive < AVD_SCAN_PROCS_MAX means that list can
     * never overflow, so no retirement has to give its charge back early. */
    if (scanproc_pending_n + scanproc_retiring_n + scanproc_alive >=
        AVD_SCAN_PROCS_MAX) {
      struct timespec nap;

      pthread_mutex_unlock(&scanproc_lock);
      scanproc_reap_pending();
      pthread_mutex_lock(&scanproc_lock);
      if (scanproc_pending_n + scanproc_retiring_n + scanproc_alive >=
          AVD_SCAN_PROCS_MAX) {
        scanproc_deadline_after(&nap, 1);
        scanproc_respawn_wait_locked(&nap);
      }
      continue;
    }

    clock_gettime(CLOCK_MONOTONIC, &now);
    for (;;) {
      struct timespec due = last_refill;

      due.tv_sec += SCANPROC_RESPAWN_REFILL_SEC;
      if (now.tv_sec < due.tv_sec ||
          (now.tv_sec == due.tv_sec && now.tv_nsec < due.tv_nsec))
        break;
      last_refill = due;
      if (tokens < SCANPROC_RESPAWN_BURST)
        tokens++;
    }
    if (tokens == 0 || scanproc_remaining_ns(&not_before, &now) > 0) {
      struct timespec until = not_before;

      if (tokens == 0) {
        struct timespec refill = last_refill;

        refill.tv_sec += SCANPROC_RESPAWN_REFILL_SEC;
        if (refill.tv_sec > until.tv_sec ||
            (refill.tv_sec == until.tv_sec && refill.tv_nsec > until.tv_nsec))
          until = refill;
      }
      scanproc_respawn_wait_locked(&until);
      continue;
    }
    tokens--;
    slot->spawning = true;
    slot->respawn_wanted = false;
    pthread_mutex_unlock(&scanproc_lock);

    memset(&fresh, 0, sizeof(fresh));
    fresh.fd = fresh.pidfd = -1;
    ok = scanproc_spawn(&fresh, avd_scan_procs_harden != 0) == 0;
    if (ok && avd_scan_procs_harden) {
      char label[32];

      snprintf(label, sizeof(label), "pid %d", (int)fresh.pid);
      if (scanproc_probe_waiting(&fresh, label, &pheld) != 0) {
        scanproc_discard_worker(&fresh, pheld);
        ok = false;
      }
    }

    pthread_mutex_lock(&scanproc_lock);
    slot->spawning = false;
    if (ok && scanproc_respawn_run) {
      slot->pid = fresh.pid;
      slot->fd = fresh.fd;
      slot->pidfd = fresh.pidfd;
      slot->busy = false;
      slot->alive = true;
      scanproc_alive++;
      scanproc_handoff_idle_locked();
      fprintf(stderr, "avd: scan worker pid %d started; %d worker(s) alive\n",
              (int)fresh.pid, scanproc_alive);
    } else if (ok) {
      /* Shutting down: do not leave a worker nobody will stop. */
      scanproc_pidfd_kill(fresh.pidfd);
      close(fresh.fd);
      scanproc_pidfd_wait(fresh.pidfd, 2000);
      close(fresh.pidfd);
    } else {
      slot->respawn_wanted = true;
      scanproc_deadline_after(&not_before, SCANPROC_RESPAWN_RETRY_SEC);
      fprintf(stderr, "avd: could not replace a scan worker; retrying\n");
    }
  }
  pthread_mutex_unlock(&scanproc_lock);
  return NULL;
}

/* Start the respawn thread. Call once, after scanproc_init(). 0 on
 * success or when there is no pool. */
static int scanproc_respawn_start(void) {
  int rc;

  if (!scanprocs || scanproc_respawn_joined)
    return 0;
  __atomic_store_n(&scanproc_sup_abort, false, __ATOMIC_RELEASE);
  pthread_mutex_lock(&scanproc_lock);
  scanproc_respawn_run = true;
  pthread_mutex_unlock(&scanproc_lock);
  rc = pthread_create(&scanproc_respawn_tid, NULL, scanproc_respawn_main, NULL);
  if (rc != 0) {
    pthread_mutex_lock(&scanproc_lock);
    scanproc_respawn_run = false;
    pthread_mutex_unlock(&scanproc_lock);
    fprintf(stderr, "avd: cannot start the scan worker respawn thread: %s\n",
            strerror(rc));
    return -1;
  }
  scanproc_respawn_joined = true;
  return 0;
}

static void scanproc_respawn_stop(void) {
  if (!scanproc_respawn_joined)
    return;
  /* Wake a thread blocked in supervisor I/O or a probe wait first: the
   * condvar broadcast below cannot reach it there. */
  __atomic_store_n(&scanproc_sup_abort, true, __ATOMIC_RELEASE);
  pthread_mutex_lock(&scanproc_lock);
  scanproc_respawn_run = false;
  pthread_cond_broadcast(&scanproc_respawn_cv);
  pthread_mutex_unlock(&scanproc_lock);
  pthread_join(scanproc_respawn_tid, NULL);
  scanproc_respawn_joined = false;
}

/* Stop idle workers at shutdown: closing the socket ends the worker's
 * loop. By now no scan caller is running (see ctl_scan_close_and_drain()
 * and the joined worker/fanotify threads), so none is busy. */
static void scanproc_shutdown(void) {
  pid_t pids[AVD_SCAN_PROCS_MAX];
  int pidfds[AVD_SCAN_PROCS_MAX];
  int fds[AVD_SCAN_PROCS_MAX];
  int n = 0;

  if (!scanprocs)
    return;

  /* No replacements while we are tearing the pool down. */
  scanproc_respawn_stop();

  pthread_mutex_lock(&scanproc_lock);
  for (int i = 0; i < scanproc_n && n < AVD_SCAN_PROCS_MAX; i++) {
    if (scanprocs[i].alive && !scanprocs[i].busy) {
      scanprocs[i].alive = false;
      scanprocs[i].respawn_wanted = false;
      pids[n] = scanprocs[i].pid;
      fds[n] = scanprocs[i].fd;
      pidfds[n] = scanprocs[i].pidfd;
      n++;
      scanproc_alive--;
    }
  }
  if (scanproc_alive == 0)
    scanproc_fail_waiters_locked();
  pthread_mutex_unlock(&scanproc_lock);

  /* Closing the socket ends the worker's loop. */
  for (int i = 0; i < n; i++)
    close(fds[i]);
  for (int i = 0; i < n; i++) {
    if (!scanproc_pidfd_wait(pidfds[i], 1000)) {
      scanproc_pidfd_kill(pidfds[i]);
      scanproc_reap(pidfds[i], pids[i]);
    }
    close(pidfds[i]);
  }
  scanproc_reap_pending();
  /* Anything still running dies with the supervisor. */
  scanproc_sup_stop();
}

/*
 * Analysis plus the root-side consequences of it. scan_core() above
 * only examines bytes (SHA-256, YARA, fuzzy, TLSH) and reports through
 * `out`; it never quarantines, records history, or touches any path.
 * This wrapper applies those side effects from the returned struct, so
 * a later privilege split can run scan_core() in an unprivileged
 * worker and keep quarantine_file()/record_verdict_history() here, in
 * the root parent. `deadline` (CLOCK_MONOTONIC, NULL = default) bounds
 * the request when scanning runs in worker processes. (`pid` and
 * `on_demand` reach scan_core() only so the
 * "avd: scan ..." log line keeps its exact format.) Behaviour is
 * unchanged from the old single function: same order (quarantine, then
 * history), same arguments.
 */
static void perform_scan(int fd, const char *path, const char *sha256_hex,
                         uint32_t pid, bool on_demand,
                         const struct timespec *deadline,
                         struct scan_result *out) {
  uid_t owner_uid = (uid_t)-1;
  struct timespec t0, t1;
  unsigned long lat_ms = 0;
  bool have_t0 = clock_gettime(CLOCK_MONOTONIC, &t0) == 0;

  scan_dispatch(fd, path, sha256_hex, pid, on_demand, deadline, out,
                &owner_uid);

  if (have_t0 && clock_gettime(CLOCK_MONOTONIC, &t1) == 0) {
    /* Normalize the subtraction, then convert once: a raw nanosecond
     * difference can be negative across a second boundary, and integer
     * division truncates toward zero, inflating the elapsed time. Fold
     * both fields into one nanosecond count, subtract once, convert
     * once. */
    long long d =
        ((long long)t1.tv_sec * 1000000000LL + (long long)t1.tv_nsec -
         ((long long)t0.tv_sec * 1000000000LL + (long long)t0.tv_nsec)) /
        1000000LL;
    lat_ms = d > 0 ? (unsigned long)d : 0;
  }

  /* Tally the outcome for STATUS (#103). unavailable reflects a scan
   * that produced no verdict (worker failure, or none free in time),
   * which is exactly the case callers may downgrade to UNAVAILABLE. */
  pthread_mutex_lock(&scan_metrics_lock);
  scan_total++;
  scan_latency_sum_ms += lat_ms;
  if (lat_ms > scan_latency_max_ms)
    scan_latency_max_ms = lat_ms;
  if (out->unavailable)
    scan_no_verdict++;
  else if (out->verdict == AV_VERDICT_MALICIOUS)
    scan_malicious++;
  pthread_mutex_unlock(&scan_metrics_lock);

  if (out->verdict == AV_VERDICT_MALICIOUS)
    quarantine_scanned(fd, path, out->rule_name, out->sha256_hex);

  /* No verdict was produced, so there is nothing to record: history
   * would otherwise show CLEAN for a file nobody examined. */
  if (!out->unavailable)
    record_verdict_history(pid, owner_uid, path, out->sha256_hex,
                           out->verdict, out->rule_name, out->score,
                           on_demand);
}

/* Opens `p` for scanning: O_NONBLOCK + fstat/S_ISREG, same as cmd_scan()'s
 * on-demand path - without it, a FIFO path with no writer blocks a scan
 * worker indefinitely on open(), and repeated N times (N = worker count)
 * that DoSes on-access scanning entirely. The flag is cleared once the
 * file is known-regular, where it has no read() effect anyway. Returns
 * the fd with *st filled, or -1 with *what naming the step that failed
 * (errno is meaningful for "open" and "prepare"). */
static int open_scan_target(const char *p, struct stat *st, const char **what) {
  int fd = open(p, O_RDONLY | O_NONBLOCK);

  if (fd < 0) {
    *what = "open";
    return -1;
  }
  if (fstat(fd, st) != 0 || !S_ISREG(st->st_mode)) {
    *what = "non-regular";
    close(fd);
    return -1;
  }
  if (fcntl(fd, F_SETFL, O_RDONLY) != 0) {
    int saved = errno;

    *what = "prepare";
    close(fd);
    errno = saved;
    return -1;
  }
  return fd;
}

static bool scan_ident_matches(const struct stat *st,
                               const struct scan_ident *id) {
  return major(st->st_dev) == id->dev_major &&
         minor(st->st_dev) == id->dev_minor && (uint64_t)st->st_ino == id->ino;
}

static void handle_scan_request(uint64_t reqid, uint32_t pid,
                                const struct scan_ident *ident,
                                const char *path, const char *sha256_hex,
                                const struct timespec *deadline) {
  struct scan_result result;
  uint8_t verdict;
  struct stat st;
  const char *what = "";
  int fd;

  printf("avd: scan request reqid=%llu pid=%u path=\"%s\" sha256=%s\n",
         (unsigned long long)reqid, pid, path, sha256_hex);

  /* Opened exactly once, here, before anything else touches the file.
   * The YARA scan, the fuzzy-hash check, and quarantine on a
   * MALICIOUS verdict all read/act through THIS fd from now on rather
   * than re-resolving `path` at each step - see quarantine_file()'s
   * comment for how the quarantine step itself uses it. An open fd keeps
   * referring to the exact same file for its entire lifetime
   * regardless of what happens to `path` afterward (deleted, renamed,
   * replaced with a symlink to something else - even during the scan
   * itself, which can take up to avd_scan_timeout_secs), so there's
   * nothing left for an attacker to swap out from under it.
   *
   * What the fd can't do by itself is prove that `path` still named
   * the file the kernel hashed when this open() resolved it: the
   * request is queued and answered asynchronously, so a rename between
   * the exec and here would hand YARA/fuzzy/TLSH a decoy, and an unlink
   * used to make the open fail and be answered CLEAN (issue #128). So
   * the fd is only scanned if its st_dev/st_ino match what the kernel
   * reports for the file it pinned and hashed. */
  fd = open_scan_target(path, &st, &what);

  if (!ident->present) {
    /* Kernel module predates the identity attributes (module/daemon
     * version skew during an upgrade). It would also reject
     * AV_VERDICT_UNAVAILABLE with -EINVAL, leaving every failed open
     * to wait out daemon_timeout_ms, so keep the old by-path
     * behaviour - including CLEAN when the open fails - for it. */
    if (fd < 0) {
      if (strcmp(what, "non-regular") == 0)
        fprintf(stderr, "avd: refusing to scan non-regular file \"%s\"\n",
                path);
      else
        fprintf(stderr, "avd: could not %s \"%s\" for scanning: %s\n",
                what, path, strerror(errno));
      send_verdict(reqid, AV_VERDICT_CLEAN, NULL);
      return;
    }
  } else {
    if (fd >= 0 && !scan_ident_matches(&st, ident)) {
      fprintf(stderr,
              "avd: \"%s\" is now %u:%u ino %llu, not the %u:%u ino %llu "
              "the kernel hashed - replaced since exec\n",
              path, major(st.st_dev), minor(st.st_dev),
              (unsigned long long)st.st_ino, ident->dev_major,
              ident->dev_minor, (unsigned long long)ident->ino);
      close(fd);
      fd = -1;
    } else if (fd < 0 && strcmp(what, "non-regular") == 0) {
      fprintf(stderr, "avd: \"%s\" is not a regular file\n", path);
    } else if (fd < 0) {
      fprintf(stderr, "avd: could not %s \"%s\" for scanning: %s\n", what,
              path, strerror(errno));
    }

    /* Fallback: the exec'ing process's own image. mm->exe_file is the
     * file the kernel exec'd whatever has since happened to its name
     * (renamed, unlinked), so this reaches the hashed inode in the
     * common evasion case of "exec, then immediately swap the path".
     * It is only right once the exec has committed - for a script it
     * names the interpreter, and before commit (or after a failed
     * exec) it names the old image - so it is accepted only on the
     * same identity match, never on trust. Opening it for another
     * uid's process needs CAP_SYS_PTRACE (ptrace_may_access()). */
    if (fd < 0 && pid != 0) {
      char exe[32];

      snprintf(exe, sizeof(exe), "/proc/%u/exe", pid);
      fd = open_scan_target(exe, &st, &what);
      if (fd >= 0 && !scan_ident_matches(&st, ident)) {
        close(fd);
        fd = -1;
      }
      if (fd >= 0)
        printf("avd: scanning reqid=%llu via %s (path no longer names the "
               "hashed file)\n",
               (unsigned long long)reqid, exe);
    }

    if (fd < 0) {
      /* Not CLEAN: we never saw the bytes the kernel hashed. The kernel
       * applies its fail-open/fail-closed daemon policy to this, and
       * logs it as event=unverified rather than event=clean. */
      fprintf(stderr,
              "avd: reqid=%llu: could not reach the file the kernel hashed "
              "for \"%s\" - answering UNAVAILABLE\n",
              (unsigned long long)reqid, path);
      send_verdict(reqid, AV_VERDICT_UNAVAILABLE, NULL);
      return;
    }
  }

  /* `path` is kept for logging/history even when scanning via
   * /proc/<pid>/exe - it is what the operator knows the exec by.
   * quarantine_file() is safe with that combination: it links the fd's
   * inode into quarantine and only unlinks `path` after an lstat()
   * re-check that its dev/ino still match the fd, which a swapped-in
   * decoy fails, so the decoy is never removed. */
  perform_scan(fd, path, sha256_hex, pid, false, deadline, &result);

  verdict = result.verdict;
  if (result.unavailable) {
    /* The scan produced no verdict (worker failure, or none free in
     * time). Answering CLEAN would make the kernel log event=clean and
     * skip its fail-open/fail-closed daemon policy, so a file the
     * worker might have convicted would simply run. AV_VERDICT_
     * UNAVAILABLE gets that policy applied - but only a kernel that
     * sent the file identity understands it (see the !ident->present
     * branch above), so an older one still gets the old fail-open
     * CLEAN. */
    if (ident->present) {
      verdict = AV_VERDICT_UNAVAILABLE;
      fprintf(stderr,
              "avd: reqid=%llu: no scan result for \"%s\" - answering "
              "UNAVAILABLE\n",
              (unsigned long long)reqid, path);
    } else {
      fprintf(stderr,
              "avd: reqid=%llu: no scan result for \"%s\" and the kernel "
              "predates UNAVAILABLE - answering CLEAN (fail open)\n",
              (unsigned long long)reqid, path);
    }
  }

  if (send_verdict(reqid, verdict,
                   verdict == AV_VERDICT_UNAVAILABLE ? NULL
                                                     : result.rule_name) < 0)
    fprintf(stderr,
            "avd: failed to send %s verdict for reqid=%llu \"%s\" - "
            "kernel side will fail open on timeout\n",
            verdict == AV_VERDICT_MALICIOUS     ? "MALICIOUS"
            : verdict == AV_VERDICT_UNAVAILABLE ? "UNAVAILABLE"
                                                : "CLEAN",
            (unsigned long long)reqid, path);

  close(fd);
}

/* Producer side (called only from msg_handler(), the netlink recv
 * thread). Copies the request into a heap task and blocks if the
 * queue is at avd_scan_queue_max rather than growing unbounded - this
 * is deliberate backpressure: if every worker is busy and the queue
 * is full, pausing the recv loop is no worse than the pre-fix
 * behavior (a scan already blocked the loop outright), and the
 * kernel's own DAEMON_TIMEOUT_MS still bounds how long any single
 * request waits before that side fails open. Returns false only on
 * shutdown or allocation failure, in which case the caller drops the
 * request (matching this codebase's existing fail-open stance). */
static bool enqueue_scan_task(uint64_t reqid, uint32_t pid,
                              const struct scan_ident *ident, const char *path,
                              const char *sha256_hex) {
  struct scan_task *task = malloc(sizeof(*task));

  if (!task)
    return false;

  /* Before any queue backpressure wait: the kernel's reply window runs
   * from when it sent the request, not from when the task got a slot. */
  clock_gettime(CLOCK_MONOTONIC, &task->received);
  task->next = NULL;
  task->reqid = reqid;
  task->pid = pid;
  task->ident = *ident;
  snprintf(task->path, sizeof(task->path), "%s", path ? path : "");
  snprintf(task->sha256_hex, sizeof(task->sha256_hex), "%s",
           sha256_hex ? sha256_hex : "");

  pthread_mutex_lock(&queue_lock);
  while (queue_len >= (size_t)avd_scan_queue_max && !shutting_down)
    pthread_cond_wait(&queue_not_full, &queue_lock);

  if (shutting_down) {
    pthread_mutex_unlock(&queue_lock);
    free(task);
    return false;
  }

  if (queue_tail)
    queue_tail->next = task;
  else
    queue_head = task;
  queue_tail = task;
  queue_len++;
  if (queue_len > scan_queue_peak)
    scan_queue_peak = queue_len;
  pthread_cond_signal(&queue_not_empty);
  pthread_mutex_unlock(&queue_lock);

  return true;
}

/* Consumer side - runs on each of the avd_scan_threads worker
 * threads. Blocks for work, exits once shutting_down is set AND the
 * queue has drained (rather than abandoning whatever's still queued,
 * since those requests are otherwise silently lost with no verdict
 * sent). */
static void *scan_worker_main(void *arg) {
  (void)arg;
  avd_thread_reduce_caps("scan");

  for (;;) {
    struct scan_task *task;

    pthread_mutex_lock(&queue_lock);
    while (!queue_head && !shutting_down)
      pthread_cond_wait(&queue_not_empty, &queue_lock);

    if (!queue_head && shutting_down) {
      pthread_mutex_unlock(&queue_lock);
      break;
    }

    task = queue_head;
    queue_head = task->next;
    if (!queue_head)
      queue_tail = NULL;
    queue_len--;
    pthread_cond_signal(&queue_not_full);
    pthread_mutex_unlock(&queue_lock);

    {
      /* The request's budget is avd's own scan timeout, which the
       * kernel's reply window (daemon_timeout_ms, 12 s by default) is
       * sized to leave headroom over. */
      struct timespec dl = task->received;

      dl.tv_sec += avd_scan_timeout_secs;
      handle_scan_request(task->reqid, task->pid, &task->ident, task->path,
                          task->sha256_hex, &dl);
    }
    free(task);
  }

  return NULL;
}

/* ------------------------------------------------------------------
 * fanotify exec gate - the #2 exec path, and the only one that can deny
 *
 * Issue #2 tracked two deterministic exec-time gaps, both rooted in one
 * thing: the exec verdict was computed from a pathname the kernel module
 * copied itself, instead of from the file object the kernel had already
 * resolved.
 *
 *   gap 1 (TOCTOU)     av_work_fn() re-opened the pathname, a second
 *                      and later open than the one execve() actually
 *                      used. Nothing tied the two to the same inode.
 *   gap 2 (cold page)  the kprobe pre-handler runs in atomic context
 *                      and cannot fault in a userspace page, so
 *                      strncpy_from_user() on a cold pathname returned
 *                      -EFAULT and the handler allowed the exec.
 *
 * Discussion #33 works through why neither could be fixed by
 * REGISTERING for the kernel's resolved file: security_add_hooks() is
 * __init and unexported, so an insmod'd module can never register the
 * bprm_check_security hook. Option C moves the *exec decision only* out
 * of the module and into this daemon, on top of fanotify
 * FAN_OPEN_EXEC_PERM, which hands us an open fd to the exact file the
 * kernel is about to execute.
 *
 * Both gaps have since also been closed inside the module (issue #94):
 * it kprobes the kernel's own exec path - bprm_execve(), or
 * security_bprm_check() where that one is probeable, observing rather
 * than registering - and hashes the pinned bprm->file.
 * That does not make this gate redundant, because a kprobe pre-handler
 * cannot change the probed function's return value: the module detects
 * against the right bytes and SIGKILLs, while only this gate can refuse
 * an exec before the image runs. See the next paragraph.
 *
 * Both gaps then close by construction rather than by narrowing a
 * window: nothing is re-opened by path, so there is no second inode to
 * swap in; and nothing copies a pathname out of userspace, so there is
 * no -EFAULT to fail open on. That was verified against a real kernel
 * before this was written rather than argued from the source - see the
 * spike results in discussion #33, which also demonstrate FAN_DENY
 * refusing an exec *before* the image runs, unlike av_kill()'s
 * SIGKILL landing after execve() has already committed.
 *
 * This is a split, not a migration, exactly as #33 frames it. The
 * module keeps its kprobes for everything behavioral - behavior.c's
 * rapid-write window, protected-path suppression, the openat/unlink/
 * rename hooks - because fanotify has no equivalent with the same
 * semantics. Only the exec verdict moves here.
 *
 * On whenever marks are configured. AVD_FANOTIFY_EXEC is tri-state:
 * unset means "default", explicit "0"/"false"/"no"/"off" disables, and
 * explicit "1"/"true"/"yes"/"on" demands marks (hard-fails without
 * them). An AVD_FANOTIFY_MARK on its own is enough to activate the
 * gate, so an operator who configures mounts does not also have to
 * flip a second knob. There is still no default mark set: marking a
 * mount suspends every exec on it until this daemon answers, so the
 * scope is deliberately the operator's call. If no marks are set and
 * nothing was asked for explicitly, fanexec_init() prints one line and
 * leaves the gate inactive - avd keeps running the rest of its
 * pipeline, exactly as it did when the gate was opt-in.
 *
 *   AVD_FANOTIFY_EXEC=0          disable this gate (default: on)
 *   AVD_FANOTIFY_MARK=/:/home    ':'-separated mount points to mark.
 *                                No default - the gate stays inactive
 *                                until at least one is set.
 *   AVD_FANOTIFY_FAIL_CLOSED=1   deny execs this gate could not reach
 *                                a verdict on (default: allow, matching
 *                                the module's own default and
 *                                docs/netlink-protocol.md). Covers both
 *                                "cannot scan this" (not a regular
 *                                file, fstat failed) and "scanned but
 *                                did not finish" - a YARA timeout, a
 *                                failed rewind or hash - since
 *                                perform_scan() reports CLEAN for all
 *                                of those. It does NOT cover queue
 *                                overflow, where the kernel has already
 *                                allowed the exec before we hear about
 *                                it.
 *   AVD_FANOTIFY_THREADS=4       responder threads (1..32)
 *
 * Needs CAP_SYS_ADMIN and CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y. Note
 * there is no FAN_CLASS_PERM despite the name suggesting itself -
 * permission events come from FAN_CLASS_CONTENT.
 * ------------------------------------------------------------------ */

#define AVD_FANEXEC_THREADS_DEFAULT 4
#define AVD_FANEXEC_THREADS_MIN 1
#define AVD_FANEXEC_THREADS_MAX 32
/* Bounded so a shutdown can never wait longer than this for a
 * responder thread to notice `shutting_down` - the threads block in
 * poll(), not read(), for exactly this reason. */
#define AVD_FANEXEC_POLL_MS 500

/* Same idea for the main netlink receive loop, and for a sharper
 * reason: libnl retries EINTR internally, so a signal cannot break
 * nl_recvmsgs_default() out at all. See that loop in main(). */
#define AVD_NL_POLL_MS 500

static int fanexec_fd = -1;
static bool fanexec_enabled;
/* Tri-state request from AVD_FANOTIFY_EXEC. Separate from
 * fanexec_enabled because fanexec_init() needs to tell "operator asked
 * for the gate and we could not start it" (hard fail) from "no one
 * asked and there are no marks to watch" (soft off, keep running). */
enum fanexec_want {
  FANEXEC_WANT_DEFAULT, /* env unset or unrecognised */
  FANEXEC_WANT_ON,      /* explicit 1/true/yes/on */
  FANEXEC_WANT_OFF,     /* explicit 0/false/no/off */
};
static enum fanexec_want fanexec_want;
static bool fanexec_fail_closed;
static int fanexec_threads = AVD_FANEXEC_THREADS_DEFAULT;
static pthread_t *fanexec_tids;
static int fanexec_tids_started;

/* Set by a responder that hits an unrecoverable gate failure. Separate
 * from `shutting_down` on purpose: `shutting_down` is the *scan
 * pipeline's* drain flag, and a responder setting it directly retires
 * every scan worker and makes enqueue_scan_task() drop each later
 * kernel request, while the main thread stays parked in
 * nl_recvmsgs_default() with `running` still 1. That leaves avd alive
 * and registered - holding the module's single daemon slot, which
 * av_nl_register_doit() refuses to hand to a replacement (-EBUSY, the
 * #10 fix) - while answering nothing at all. This flag stops only the
 * responders; terminating the process is the main thread's job, via
 * the ordinary signal path below. sig_atomic_t because it is also
 * read after the signal it raises. */
static volatile sig_atomic_t fanexec_aborted;

/* Counters are reported via STATUS rather than per-event: an exec
 * gate on a busy mount is a hot path, and a line per allowed exec
 * would be its own denial of service. The shutdown log keeps a final
 * tally, but an operator needs to ask "has this been overflowing?"
 * without stopping the gate (#64 item 4) - cmd_status() snapshots
 * these under the same lock. Guarded by their own lock - these are
 * written from every responder thread. */
static pthread_mutex_t fanexec_stats_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned long fanexec_allowed;
static unsigned long fanexec_denied;
static unsigned long fanexec_overflows;
static unsigned long fanexec_undecided;

static void fanexec_count(unsigned long *counter) {
  pthread_mutex_lock(&fanexec_stats_lock);
  (*counter)++;
  pthread_mutex_unlock(&fanexec_stats_lock);
}

/* The pathname is a LOGGING detail here, not the input the verdict is
 * computed from - that is the whole point of this file. It is
 * recovered from the fd rather than supplied by anyone, and a failure
 * to recover it weakens the log line without weakening the decision.
 *
 * readlink() on /proc/self/fd/N can come back with a " (deleted)"
 * suffix if the binary was unlinked between exec and this call; that
 * is left as-is rather than trimmed, because a caller quarantining
 * such a file wants to see it, and quarantine_file()'s own identity
 * recheck already refuses to unlink a path that no longer names the
 * same inode. */
static void fanexec_path_of_fd(int fd, char *buf, size_t buflen) {
  char procpath[64];
  ssize_t n;

  snprintf(procpath, sizeof(procpath), "/proc/self/fd/%d", fd);
  n = readlink(procpath, buf, buflen - 1);
  if (n < 0) {
    snprintf(buf, buflen, "<unresolved fd %d>", fd);
    return;
  }
  buf[n] = '\0';
}

/* A responder cannot continue. Takes the whole daemon down, which is a
 * stronger reaction than it may look like it deserves - the reasoning
 * matters more than the code:
 *
 * A permission-event gate is a chokepoint, not an observer. Every exec
 * on a marked mount is SUSPENDED by the kernel until someone answers
 * it, and the kernel imposes no timeout of its own. So a gate that
 * loses its responders does not degrade to "unprotected" - it wedges
 * every exec on those mounts indefinitely, and on an
 * AVD_FANOTIFY_MARK of / that includes the operator's shell and
 * whatever they would use to recover. Failing loudly and releasing the
 * mounts beats staying alive in that state.
 *
 * Deliberately not "abort only when the last responder exits": EINTR
 * and EAGAIN are already retried at the call sites, so anything
 * reaching here is an fd-level failure on a fanotify fd every
 * responder shares, not something one thread happened to trip over.
 * Counting survivors would add a race and change nothing.
 *
 * The pending events are released as allowed when fanexec_stop()
 * closes fanexec_fd, so the wedge resolves on the way out; from then
 * on the module's own fail-open/fail-closed policy governs, exactly as
 * when avd is not running. AVD_FANOTIFY_FAIL_CLOSED cannot narrow that
 * window - answering an event requires a responder, which is what we
 * just lost.
 *
 * kill(getpid()), not raise(), and the difference is load-bearing:
 * raise() is pthread_kill() on the calling thread, and main() blocks
 * SIGINT/SIGTERM before spawning anything precisely so that only the
 * main thread can receive them - a signal raised here would sit
 * pending in this responder forever and shut nothing down. A
 * process-directed signal is delivered to the one thread that has it
 * unblocked, whose receive loop then observes `running == 0` on its
 * next poll timeout and runs the ordinary shutdown sequence: set
 * `shutting_down` under the queue lock, drain and join the scan
 * workers, then fanexec_stop().
 *
 * Deliberately does NOT set `shutting_down` itself - see
 * fanexec_aborted's comment for what a responder doing that leaves
 * behind. */
static void fanexec_abort(const char *why) {
  fprintf(stderr,
          "avd: fanotify: %s - terminating (the exec gate was requested "
          "and cannot keep running)\n",
          why);
  fanexec_aborted = 1;
  kill(getpid(), SIGTERM);
}

static void fanexec_respond(int event_fd, __u32 decision) {
  struct fanotify_response resp;
  char why[128];
  ssize_t n;

  memset(&resp, 0, sizeof(resp));
  resp.fd = event_fd;
  resp.response = decision;

  /* EINTR is the one outcome here that is not a failure, so it is
   * separated from the rest before the rest becomes fatal. Nothing was
   * consumed - the kernel's handler takes a whole struct
   * fanotify_response or none of it - so the retry re-sends the same
   * record rather than resuming anything.
   *
   * Not expected in practice: main() blocks SIGINT/SIGTERM before
   * spawning any thread and SIGPIPE is ignored, so a responder has no
   * signal left that lands as EINTR, and the abort below reaches the
   * main thread rather than interrupting its siblings. It is handled
   * anyway because the cost is a loop and the cost of getting it wrong
   * is now the daemon: conflating "a signal arrived" with "this exec
   * can never be answered" would turn any future handler into a
   * self-inflicted outage. */
  do {
    n = write(fanexec_fd, &resp, sizeof(resp));
  } while (n < 0 && errno == EINTR);

  if (n == (ssize_t)sizeof(resp))
    return;

  /* Everything else is unrecoverable and, worse, silent. This exec
   * stays SUSPENDED in the kernel with no timeout of its own until
   * fanexec_stop() closes fanexec_fd, and the failure is on the
   * fanotify fd every responder shares - so the next event's answer
   * has no better prospects than this one's. Logging and returning,
   * which is what this did before, leaves the gate reporting itself up
   * while the marked mounts wedge one exec at a time; the same
   * chokepoint reasoning as fanexec_abort()'s own comment, reached
   * from the write side.
   *
   * A short write is not resumable, unlike one on an ordinary fd: the
   * kernel's handler requires a whole record per write and answers
   * with sizeof(resp) or an error, so sending "the remainder" would be
   * a malformed record, not a completion. It is treated as the failure
   * it is. */
  if (n < 0)
    snprintf(why, sizeof(why), "failed to answer a pending exec: %s",
             strerror(errno));
  else
    snprintf(why, sizeof(why),
             "short write answering a pending exec (%zd of %zu bytes)", n,
             sizeof(resp));
  fanexec_abort(why);
}

/* The verdict for one FAN_OPEN_EXEC_PERM event. Runs with the exec
 * suspended, in ordinary sleepable userspace context with no deadline
 * imposed from the kernel side - which is the substantive difference
 * from the netlink path, where DAEMON_TIMEOUT_MS bounds the wait and
 * expiry means "allow". */
static void fanexec_handle_event(const struct fanotify_event_metadata *md) {
  char path[PATH_MAX];
  struct scan_result result;
  struct stat st;
  __u32 decision;

  /* Self-filter, first thing. #33 flags listener self-deadlock as a
   * design item: a daemon that answers events generated by its own
   * activity can wedge itself on startup. FAN_OPEN_EXEC_PERM only
   * fires on exec and avd execs nothing today, so this is a guard
   * against a future change rather than an observed hang - but it is
   * exactly the kind of guard that is impossible to add calmly after
   * the fact, because the symptom is an unkillable daemon. */
  if ((pid_t)md->pid == getpid()) {
    fanexec_respond(md->fd, FAN_ALLOW);
    fanexec_count(&fanexec_allowed);
    return;
  }

  fanexec_path_of_fd(md->fd, path, sizeof(path));

  /* Non-regular files have no business being exec'd, and perform_scan()
   * assumes a regular file it can hash. This and the fstat() failure
   * beside it are the no-verdict paths reachable *before* scanning;
   * perform_scan() can also finish without reaching a conclusion (see
   * struct scan_result's `incomplete`), which is handled below.
   * AVD_FANOTIFY_FAIL_CLOSED governs all of them alike.
   *
   * The S_ISREG half of this is unreachable via execve() on a current
   * kernel and is kept anyway. may_open() rejects a directory, fifo,
   * socket or device with EACCES when acc_mode has MAY_EXEC, and that
   * happens in path_openat() before vfs_open() reaches
   * do_dentry_open(), which is where the fanotify permission hook
   * fires - so no FAN_OPEN_EXEC_PERM is ever generated for one. (The
   * check used to live in do_open_execat(); 633fb6ac3980 "exec: move
   * S_ISREG() check earlier" moved it, and the comment left behind
   * there now calls "all non-regular files error out before we get
   * here" an invariant.) It stays because the fstat() failure beside
   * it is genuinely reachable, because this branch is what makes that
   * one fail-closed, and because a guard costing one fstat() on a path
   * that already does a full scan is not worth trading for a
   * dependency on that invariant holding. */
  if (fstat(md->fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    decision = fanexec_fail_closed ? FAN_DENY : FAN_ALLOW;
    fprintf(stderr,
            "avd: fanotify: no verdict for \"%s\" (not a regular file) - %s\n",
            path, fanexec_fail_closed ? "denying" : "allowing");
    fanexec_respond(md->fd, decision);
    fanexec_count(&fanexec_undecided);
    return;
  }

  /* NOTE the fd: this is the kernel's own resolved file object, handed
   * to us with the event. perform_scan() already does everything
   * through an fd (YARA, sha256, fuzzy/TLSH, and quarantine via
   * linkat(AT_EMPTY_PATH)), so the scan pipeline needs no change at
   * all to be fed from here instead of from handle_scan_request()'s
   * open(path). That is the entire fix for gap 1: there is no second
   * open() for anyone to race. */
  /* A fail-closed gate denies an incomplete scan anyway, so it must not
   * stop reading events to wait for a replacement scan worker: see
   * scanproc_tls_no_respawn_wait. */
  scanproc_tls_no_respawn_wait = fanexec_fail_closed;
  perform_scan(md->fd, path, NULL, md->pid, false, NULL, &result);

  if (result.verdict == AV_VERDICT_MALICIOUS) {
    decision = FAN_DENY;
    fanexec_count(&fanexec_denied);
    printf("avd: fanotify exec DENIED pid=%u path=\"%s\" rule=\"%s\"\n",
           (unsigned)md->pid, path, result.rule_name);
  } else if (result.incomplete) {
    /* CLEAN here means "no detection layer convicted", which is not
     * the same as "this file was scanned". perform_scan() fails open
     * on a YARA timeout, a failed rewind, a failed hash and so on,
     * leaving the verdict CLEAN - so without this branch a
     * fail-closed gate would allow exactly the execs it was turned on
     * to stop, and an attacker able to make a scan time out would
     * have a reliable way to reach one. Deny is the whole contract of
     * AVD_FANOTIFY_FAIL_CLOSED; counted as undecided rather than
     * denied because nothing was actually detected. */
    decision = fanexec_fail_closed ? FAN_DENY : FAN_ALLOW;
    fprintf(stderr,
            "avd: fanotify: scan of \"%s\" did not complete - %s\n", path,
            fanexec_fail_closed ? "denying" : "allowing");
    fanexec_count(&fanexec_undecided);
  } else {
    decision = FAN_ALLOW;
    fanexec_count(&fanexec_allowed);
  }

  fanexec_respond(md->fd, decision);
}

/* One responder thread. Every thread read()s the same fanotify fd -
 * the kernel hands each reader a distinct set of events, so this is
 * the parallelism, with no queue of our own in between. A slow scan
 * therefore occupies one responder rather than stalling the others,
 * and the only global limit is fanexec_threads. */
static void *fanexec_main(void *arg) {
  /* Sized for a comfortable batch of events; the kernel truncates to
   * whole records, and FAN_EVENT_OK() below stops at the last complete
   * one either way. */
  static const size_t bufsz = 8192;
  char *buf;

  (void)arg;
  avd_thread_reduce_caps("fanotify responder");
  buf = malloc(bufsz);
  if (!buf) {
    /* This thread never enters the loop below, so it is one fewer
     * responder for as long as avd lives - and if it was the only one,
     * the gate is dead on arrival while the daemon reports itself up.
     * fanexec_init() refuses to start with zero responders; this is
     * the same condition arriving a moment later. */
    fanexec_abort("responder thread out of memory");
    return NULL;
  }

  while (!shutting_down && !fanexec_aborted) {
    struct pollfd pfd = {.fd = fanexec_fd, .events = POLLIN, .revents = 0};
    const struct fanotify_event_metadata *md;
    /* Every abort reason below is assembled here before fanexec_abort()
     * runs, so nothing it does can disturb the errno being reported. */
    char why[128];
    ssize_t len;
    int pret = poll(&pfd, 1, AVD_FANEXEC_POLL_MS);

    if (pret == 0)
      continue; /* timeout - re-check shutting_down */
    if (pret < 0) {
      if (errno == EINTR)
        continue;
      snprintf(why, sizeof(why), "poll on the fanotify fd failed: %s",
               strerror(errno));
      fanexec_abort(why);
      break;
    }

    len = read(fanexec_fd, buf, bufsz);
    if (len <= 0) {
      if (len < 0 && (errno == EINTR || errno == EAGAIN))
        continue;
      /* len == 0 is not a normal outcome on a fanotify fd (poll() just
       * said it was readable), so it gets the same treatment as an
       * error rather than being quietly retried into a spin - and it
       * carries no errno worth printing, unlike the error case. */
      if (len < 0)
        snprintf(why, sizeof(why), "read from the fanotify fd failed: %s",
                 strerror(errno));
      else
        snprintf(why, sizeof(why), "unexpected EOF on the fanotify fd");
      fanexec_abort(why);
      break;
    }

    for (md = (const struct fanotify_event_metadata *)buf;
         FAN_EVENT_OK(md, len); md = FAN_EVENT_NEXT(md, len)) {
      if (md->vers != FANOTIFY_METADATA_VERSION) {
        snprintf(why, sizeof(why),
                 "ABI mismatch (kernel v%u, built against v%u)", md->vers,
                 FANOTIFY_METADATA_VERSION);
        /* Specific to this branch: md->fd is NOT closed on the way
         * out. A version mismatch means this struct's layout is
         * exactly what cannot be trusted, so no field in it is safe to
         * read as an fd - including the one that would normally be
         * closed here. fanexec_abort()'s comment covers the rest (why
         * the daemon goes down, and how the pending events are
         * released). */
        fanexec_abort(why);
        break;
      }
      if (md->fd == FAN_NOFD) {
        /* FAN_Q_OVERFLOW. The execs behind these events were ALREADY
         * allowed by the kernel - there is no fd to deny and no way to
         * recover which they were, so AVD_FANOTIFY_FAIL_CLOSED cannot
         * help here either. This is the one fail-open surface option C
         * does not remove, flagged as open question 3 in #33 and still
         * unresolved; log every occurrence rather than counting it
         * silently, because an attacker who can flood the queue can
         * use it. */
        fprintf(stderr,
                "avd: fanotify: EVENT QUEUE OVERFLOW - execs were allowed "
                "unchecked (raise fs/fanotify/max_queued_events)\n");
        fanexec_count(&fanexec_overflows);
        continue;
      }
      fanexec_handle_event(md);
      close(md->fd);
    }
  }

  free(buf);
  return NULL;
}

/* Returns 0 when the gate is off (nothing to do) or fully started, -1
 * when it was asked for and could not be provided. Refusing to start
 * is deliberate: a daemon that was told to gate execs and silently did
 * not is worse than one that fails to come up. */
static int fanexec_init(void) {
  const char *marks_env;
  char *marks, *saveptr = NULL, *tok;
  int marked = 0;
  int i;

  if (!fanexec_enabled)
    return 0;

  marks_env = getenv("AVD_FANOTIFY_MARK");
  if (!marks_env || !marks_env[0]) {
    /* Hard-fail only when an operator explicitly asked for the gate.
     * The default-on path takes the soft-off branch instead so an
     * install that never configured marks keeps starting - the gate
     * covers nothing without them, so turning on and immediately
     * exiting would just be a regression on every current deployment
     * for no security gain. */
    if (fanexec_want == FANEXEC_WANT_ON) {
      fprintf(stderr,
              "avd: AVD_FANOTIFY_EXEC=1 needs AVD_FANOTIFY_MARK=<mountpoint>[:...]\n"
              "avd: (no default on purpose - marking a mount suspends every exec\n"
              "avd:  on it until this daemon answers, so the scope is yours to pick)\n");
      return -1;
    }
    printf("avd: fanotify exec gate: AVD_FANOTIFY_MARK is unset, gate "
           "inactive (set AVD_FANOTIFY_MARK=<mountpoint>[:...] to enable, "
           "or AVD_FANOTIFY_EXEC=0 to silence this line)\n");
    fanexec_enabled = false;
    return 0;
  }

  /* FAN_CLASS_CONTENT, not a non-existent FAN_CLASS_PERM: permission
   * events need a content class. FAN_CLASS_NOTIF can watch execs but
   * can never deny one.
   *
   * FAN_NONBLOCK because all responders poll() this one fd: a single
   * event wakes every idle one, the first read() takes it, and without
   * the flag the others would block in read() until the next exec -
   * deaf to shutting_down, so fanexec_stop() would wait for them
   * forever. With it they get EAGAIN and poll again. */
  fanexec_fd = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK,
                             O_RDONLY | O_LARGEFILE | O_CLOEXEC);
  if (fanexec_fd < 0) {
    fprintf(stderr, "avd: fanotify_init failed: %s\n", strerror(errno));
    if (errno == EPERM)
      fprintf(stderr, "avd: (permission events need CAP_SYS_ADMIN)\n");
    if (errno == EINVAL)
      fprintf(stderr,
              "avd: (permission events need CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y)\n");
    return -1;
  }

  marks = strdup(marks_env);
  if (!marks) {
    close(fanexec_fd);
    fanexec_fd = -1;
    return -1;
  }
  for (tok = strtok_r(marks, ":", &saveptr); tok;
       tok = strtok_r(NULL, ":", &saveptr)) {
    if (!tok[0])
      continue;
    if (fanotify_mark(fanexec_fd, FAN_MARK_ADD | FAN_MARK_MOUNT,
                      FAN_OPEN_EXEC_PERM, AT_FDCWD, tok) != 0) {
      fprintf(stderr, "avd: fanotify_mark(\"%s\") failed: %s\n", tok,
              strerror(errno));
      if (errno == EINVAL)
        fprintf(stderr, "avd: (FAN_OPEN_EXEC_PERM needs kernel >= 5.0)\n");
      continue;
    }
    printf("avd: fanotify exec gate watching mount \"%s\"\n", tok);
    marked++;
  }
  free(marks);

  if (marked == 0) {
    fprintf(stderr, "avd: no mounts could be marked - exec gate not started\n");
    close(fanexec_fd);
    fanexec_fd = -1;
    return -1;
  }

  fanexec_tids = calloc((size_t)fanexec_threads, sizeof(*fanexec_tids));
  if (!fanexec_tids) {
    close(fanexec_fd);
    fanexec_fd = -1;
    return -1;
  }
  /* Responders should not receive SIGINT/SIGTERM. main() blocks both
   * before spawning any thread precisely so termination lands on the
   * thread that drives shutdown - but it unblocks them again in the
   * main thread just before its receive loop, and fanexec_init() is
   * called AFTER that point. Threads inherit their creator's mask, so
   * spawning responders here would hand each of them SIGTERM
   * unblocked, and the kernel could then run handle_sigint() on a
   * responder: on that responder's stack, while it is holding an
   * unanswered FAN_OPEN_EXEC_PERM event.
   *
   * main()'s loop polls, so `running = 0` set from a responder is
   * still noticed within one poll interval - this is not, by itself,
   * a hang today. It was one back when that loop sat in
   * nl_recvmsgs_default() with nothing able to wake it: avd would
   * ignore SIGTERM entirely while the mount stayed marked, suspending
   * every exec on it. Both this and the loop were found by the #48
   * QEMU case, which SIGTERMs a live gate and waits for the exit; the
   * poll fixed the hang, and this keeps the signal off the threads
   * answering the kernel.
   *
   * Blocked here around the pthread_create() loop and restored after,
   * rather than by reordering main(): this way fanexec_init() is
   * correct wherever it is called from, instead of depending on a
   * call-site ordering that nothing enforces and that already
   * silently broke once. */
  {
    sigset_t block, prev;
    int rc;

    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    /* strerror(rc), not strerror(errno): pthread_sigmask() returns the
     * error number and leaves errno alone, unlike sigprocmask(). Using
     * errno here would print whatever was stale - usually "Success" -
     * in exactly the case this message exists to explain. */
    rc = pthread_sigmask(SIG_BLOCK, &block, &prev);
    if (rc != 0) {
      fprintf(stderr,
              "avd: could not block termination signals before starting "
              "responders: %s\n",
              strerror(rc));
      free(fanexec_tids);
      fanexec_tids = NULL;
      close(fanexec_fd);
      fanexec_fd = -1;
      return -1;
    }

    for (i = 0; i < fanexec_threads; i++) {
      rc = pthread_create(&fanexec_tids[i], NULL, fanexec_main, NULL);
      if (rc != 0) {
        fprintf(stderr,
                "avd: could not start fanotify responder thread %d: %s\n", i,
                strerror(rc));
        break;
      }
      fanexec_tids_started++;
    }

    /* Restore before returning either way - the caller is the main
     * thread and it needs these deliverable again. */
    rc = pthread_sigmask(SIG_SETMASK, &prev, NULL);
    if (rc != 0)
      fprintf(stderr,
              "avd: warning: could not restore the signal mask after "
              "starting responders: %s\n",
              strerror(rc));
  }
  if (fanexec_tids_started == 0) {
    fprintf(stderr, "avd: no fanotify responder threads - exec gate not started\n");
    free(fanexec_tids);
    fanexec_tids = NULL;
    close(fanexec_fd);
    fanexec_fd = -1;
    return -1;
  }

  printf("avd: fanotify exec gate active (%d responder thread(s), %s)\n",
         fanexec_tids_started,
         fanexec_fail_closed ? "fail-closed" : "fail-open");
  return 0;
}

/* Order matters on the way out. The responder threads are joined
 * BEFORE the fanotify fd is closed, because closing it is what
 * releases any still-pending permission event (as allowed) - doing
 * that while a thread is mid-scan would answer an event whose fd that
 * thread still holds. */
static void fanexec_stop(void) {
  int i;

  if (fanexec_fd < 0)
    return;

  for (i = 0; i < fanexec_tids_started; i++)
    pthread_join(fanexec_tids[i], NULL);
  free(fanexec_tids);
  fanexec_tids = NULL;
  fanexec_tids_started = 0;

  close(fanexec_fd);
  fanexec_fd = -1;

  pthread_mutex_lock(&fanexec_stats_lock);
  printf("avd: fanotify exec gate stopped - %lu allowed, %lu denied, "
         "%lu undecided, %lu queue overflow(s)\n",
         fanexec_allowed, fanexec_denied, fanexec_undecided, fanexec_overflows);
  pthread_mutex_unlock(&fanexec_stats_lock);
}

/* maxlen bounds are defense-in-depth, not the primary guard - msg_handler()
 * below already rejects anything not from the kernel (nlmsg_get_src()
 * check), and the kernel always sends AV_A_PATH/AV_A_SHA256 well within
 * these sizes (PATH_MAX and a 64-hex-char digest + NUL respectively, see
 * netlink_proto.h). Bounding them anyway means a future kernel-side bug
 * or protocol change can't hand this process an unbounded string to deal
 * with by accident. */
static struct nla_policy av_policy[AV_A_MAX + 1] = {
    [AV_A_REQID] = {.type = NLA_U64},
    [AV_A_PID] = {.type = NLA_U32},
    [AV_A_PATH] = {.type = NLA_STRING, .maxlen = AV_PATH_ATTR_MAXLEN},
    [AV_A_SHA256] = {.type = NLA_STRING, .maxlen = AV_SHA256_ATTR_MAXLEN + 1},
    [AV_A_DEV_MAJOR] = {.type = NLA_U32},
    [AV_A_DEV_MINOR] = {.type = NLA_U32},
    [AV_A_INO] = {.type = NLA_U64},
};

static int msg_handler(struct nl_msg *msg, void *arg) {
  (void)arg;
  struct nlmsghdr *nlh = nlmsg_hdr(msg);
  struct genlmsghdr *gnlh = nlmsg_data(nlh);
  struct nlattr *attrs[AV_A_MAX + 1];

  if (genlmsg_parse(nlh, 0, attrs, AV_A_MAX, av_policy) < 0) {
    fprintf(stderr, "avd: failed to parse incoming message\n");
    return NL_SKIP;
  }

  /* AV_C_SCAN_REQUEST must originate from the kernel (source portid ==
   * 0). Unlike AV_C_VERDICT on the kernel side (see the daemon_portid
   * check in netlink_chan.c's av_nl_verdict_doit()), nothing here
   * restricts who may unicast a message straight to this socket's
   * portid: this process never registers its own genl_family, so
   * GENL_ADMIN_PERM (which only gates access to a *kernel*-registered
   * .doit handler) doesn't apply to it at all. Any local process that
   * knows avd's portid - which defaults to avd's own pid via netlink
   * autobind, so it's as discoverable as `pgrep avd` - could otherwise
   * forge a SCAN_REQUEST with an arbitrary path/reqid directly to this
   * socket, bypassing the kernel (and any CAP_NET_ADMIN requirement)
   * entirely: flooding the bounded scan queue to starve real
   * detection, or directing this (typically root) daemon to
   * scan/quarantine a path of the attacker's choosing.
   *
   * MUST check nlmsg_get_src(msg)->nl_pid, NOT nlh->nlmsg_pid: the
   * latter is part of the message payload itself, written by whoever
   * constructed the message (our own kernel code happens to put 0
   * there via genlmsg_put()'s `port` argument, but nothing stops a
   * forged message from claiming the same value) - checking it
   * defeats the whole point of this guard, since the exact spoofer
   * this is meant to stop would just set that field to 0 themselves.
   * nlmsg_get_src() instead returns the sockaddr_nl the kernel itself
   * populated from the delivering socket's real, kernel-enforced
   * portid (via the recvmsg() call's out-of-band source address, same
   * trust boundary as genl_info->snd_portid on the kernel side) -
   * that's not attacker-writable. */
  if (gnlh->cmd == AV_C_SCAN_REQUEST) {
    struct sockaddr_nl *src = nlmsg_get_src(msg);

    if (!src || src->nl_pid != 0) {
      fprintf(stderr,
              "avd: SCAN_REQUEST from non-kernel portid %u ignored "
              "(possible spoofed request)\n",
              src ? src->nl_pid : (uint32_t)-1);
      return NL_SKIP;
    }
  }

  if (gnlh->cmd == AV_C_SCAN_REQUEST) {
    struct scan_ident ident = {0};

    if (!attrs[AV_A_REQID] || !attrs[AV_A_PATH]) {
      fprintf(stderr, "avd: malformed SCAN_REQUEST (missing attrs)\n");
      return NL_SKIP;
    }
    /* All three or none: a partial set is treated as absent (legacy
     * by-path scan) rather than half-checked. */
    if (attrs[AV_A_DEV_MAJOR] && attrs[AV_A_DEV_MINOR] && attrs[AV_A_INO]) {
      ident.present = true;
      ident.dev_major = nla_get_u32(attrs[AV_A_DEV_MAJOR]);
      ident.dev_minor = nla_get_u32(attrs[AV_A_DEV_MINOR]);
      ident.ino = nla_get_u64(attrs[AV_A_INO]);
    }
    if (!enqueue_scan_task(
            nla_get_u64(attrs[AV_A_REQID]),
            attrs[AV_A_PID] ? nla_get_u32(attrs[AV_A_PID]) : 0, &ident,
            nla_get_string(attrs[AV_A_PATH]),
            attrs[AV_A_SHA256] ? nla_get_string(attrs[AV_A_SHA256]) : ""))
      fprintf(stderr,
              "avd: dropped SCAN_REQUEST reqid=%llu (shutting down or "
              "out of memory) - kernel side will fail open on timeout\n",
              (unsigned long long)nla_get_u64(attrs[AV_A_REQID]));
  }

  return NL_OK;
}

static int register_with_kernel(void) {
  struct nl_msg *msg;
  int ret;

  msg = nlmsg_alloc();
  if (!msg)
    return -1;

  if (!genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, family_id, 0, 0,
                   AV_C_REGISTER, AV_GENL_VERSION)) {
    nlmsg_free(msg);
    return -1;
  }

  ret = nl_send_auto(sock, msg);
  nlmsg_free(msg);
  return ret < 0 ? -1 : 0;
}

/* ------------------------------------------------------------------
 * Control socket - avctl/GUI management path. See
 * docs/avd-socket-protocol.md for the full wire protocol; this is the
 * implementation side of that document.
 * ------------------------------------------------------------------ */

static int write_all(int fd, const char *buf, size_t len) {
  size_t off = 0;

  while (off < len) {
    ssize_t n = write(fd, buf + off, len - off);

    if (n < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    off += (size_t)n;
  }
  return 0;
}

static void send_err(int fd, const char *msg) {
  char buf[256];

  snprintf(buf, sizeof(buf), "ERR %s\n", msg);
  write_all(fd, buf, strlen(buf));
}

static void cmd_status(int fd) {
  /* 512: sixteen fields, eight of them unsigned-long/size_t counters
   * (up to 20 digits each) - 256 still fit today but with no headroom
   * worth trusting; snprintf() would silently truncate the tail. */
  char row[512];
  size_t qlen, qpeak;
  /* Snapshot under fanexec_stats_lock (see the counters' comment):
   * STATUS must never report a torn mix of responder-thread updates.
   * Appended after scan_threads, so field indices 0-5 are byte-stable
   * for existing parsers - the GUI's status() accepts the 6-field
   * (older avd), 10-field (+ fanotify) and 16-field (+ scan metrics)
   * rows. */
  unsigned long fan_allowed, fan_denied, fan_undecided, fan_overflows;
  unsigned long m_total, m_malicious, m_unavailable, m_lat_max;
  unsigned long long m_lat_sum;

  pthread_mutex_lock(&queue_lock);
  qlen = queue_len;
  qpeak = scan_queue_peak;
  pthread_mutex_unlock(&queue_lock);

  pthread_mutex_lock(&fanexec_stats_lock);
  fan_allowed = fanexec_allowed;
  fan_denied = fanexec_denied;
  fan_undecided = fanexec_undecided;
  fan_overflows = fanexec_overflows;
  pthread_mutex_unlock(&fanexec_stats_lock);

  pthread_mutex_lock(&scan_metrics_lock);
  m_total = scan_total;
  m_malicious = scan_malicious;
  m_unavailable = scan_no_verdict;
  m_lat_sum = scan_latency_sum_ms;
  m_lat_max = scan_latency_max_ms;
  pthread_mutex_unlock(&scan_metrics_lock);

  write_all(fd, "OK\n", 3);
  write_all(fd, "COUNT 1\n", 8);
  snprintf(row, sizeof(row),
           "%ld\t%d\t%zu\t%zu\t%zu\t%d\t%lu\t%lu\t%lu\t%lu\t%lu\t%lu\t%lu\t%zu\t%llu\t%lu\n",
           (long)(time(NULL) - start_time), compiled_rules || rules_in_workers ? 1 : 0,
           rules_in_workers ? rules_in_workers_fuzzy : fuzzy_corpus_count,
           rules_in_workers ? rules_in_workers_tlsh : tlsh_corpus_count, qlen, avd_scan_threads,
           fan_allowed, fan_denied, fan_undecided, fan_overflows,
           m_total, m_malicious, m_unavailable, qpeak, m_lat_sum, m_lat_max);
  write_all(fd, row, strlen(row));
  write_all(fd, "END\n", 4);
}

/* A peer may only see verdict history for files it owns - root sees
 * everything, an entry whose owner couldn't be determined ((uid_t)-1,
 * see perform_scan()) is root-only. Without this, any local user could
 * read every other user's (and root's) scanned paths and SHA-256
 * hashes over the world-writable control socket. */
static bool verdict_visible_to(const struct verdict_record *rec,
                               uid_t peer_uid, bool is_root) {
  return is_root || rec->uid == peer_uid;
}

static void cmd_verdicts_recent(int fd, size_t n, uid_t peer_uid,
                                bool is_root) {
  struct verdict_record *snap;
  char hdr[32];
  size_t avail, take, i;

  pthread_mutex_lock(&verdict_history_lock);
  avail = verdict_history_count;
  snap = avail ? malloc(avail * sizeof(*snap)) : NULL;
  if (avail && !snap) {
    pthread_mutex_unlock(&verdict_history_lock);
    send_err(fd, "out of memory");
    return;
  }
  for (i = 0; i < avail; i++) {
    /* Newest first - see verdict_history_next's own comment for why
     * (verdict_history_next - 1 - i) mod MAX is the i-th most recent
     * entry. */
    size_t idx = (verdict_history_next + AVD_VERDICT_HISTORY_MAX - 1 - i) %
                AVD_VERDICT_HISTORY_MAX;
    snap[i] = verdict_history[idx];
  }
  pthread_mutex_unlock(&verdict_history_lock);

  /* Two passes over the (already newest-first, at most
   * AVD_VERDICT_HISTORY_MAX = 500 rows) snapshot: first count how many
   * this peer may see so COUNT is accurate before any row is sent (the
   * wire format requires COUNT up front - see docs/avd-socket-protocol.md),
   * then emit exactly those, still capped at `n`. */
  take = 0;
  for (i = 0; i < avail && take < n; i++) {
    if (verdict_visible_to(&snap[i], peer_uid, is_root))
      take++;
  }

  write_all(fd, "OK\n", 3);
  snprintf(hdr, sizeof(hdr), "COUNT %zu\n", take);
  write_all(fd, hdr, strlen(hdr));
  for (i = 0, take = 0; i < avail && take < n; i++) {
    /* Escaped on emit (#59): snap[i].path is an attacker-influenced
     * filename and may legally contain '\t'/'\n', which would shift
     * fields or inject rows into this tab/newline-framed response.
     * rule_name is internal (a YARA identifier) but escaped the same
     * way so every variable-text field shares one invariant: no raw
     * tab/newline ever reaches the wire. Buffers are 3x by
     * construction (WIRE_ESCAPE_MAX_EXPANSION), so escape failure is
     * impossible - the "?" fallback below only keeps COUNT/END
     * framing exact if that ever stops being true. */
    char row[AVD_ESCAPED_PATH_MAX + 512];
    char esc_path[AVD_ESCAPED_PATH_MAX];
    char esc_rule[sizeof(snap[i].rule_name) * WIRE_ESCAPE_MAX_EXPANSION + 1];
    int rn;

    if (!verdict_visible_to(&snap[i], peer_uid, is_root))
      continue;
    take++;

    if (wire_escape(snap[i].path, esc_path, sizeof(esc_path)) != 0 ||
        wire_escape(snap[i].rule_name, esc_rule, sizeof(esc_rule)) != 0) {
      snprintf(row, sizeof(row), "%llu\t%ld\t%u\t?\t%s\t?\t?\t%d\t%d\n",
               (unsigned long long)snap[i].id, (long)snap[i].timestamp,
               snap[i].pid, snap[i].sha256_hex,
               snap[i].score, snap[i].on_demand ? 1 : 0);
    } else {
      rn = snprintf(row, sizeof(row),
                    "%llu\t%ld\t%u\t%s\t%s\t%s\t%s\t%d\t%d\n",
                    (unsigned long long)snap[i].id, (long)snap[i].timestamp,
                    snap[i].pid, esc_path, snap[i].sha256_hex,
                    snap[i].verdict == AV_VERDICT_MALICIOUS ? "MALICIOUS" : "CLEAN",
                    esc_rule, snap[i].score, snap[i].on_demand ? 1 : 0);
      if (rn < 0 || (size_t)rn >= sizeof(row))
        snprintf(row, sizeof(row),
                 "%llu\t%ld\t%u\t?\t%s\t?\t?\t%d\t%d\n",
                 (unsigned long long)snap[i].id, (long)snap[i].timestamp,
                 snap[i].pid, snap[i].sha256_hex,
                 snap[i].score, snap[i].on_demand ? 1 : 0);
    }
    /* Stop at the first failed write rather than pressing on through
     * the rest of `take` rows - SO_SNDTIMEO (see control_conn_main())
     * bounds each individual write_all() call, not this whole loop,
     * so a client that stops reading would otherwise make this
     * connection (and its AVD_CONTROL_MAX_CONNS slot) pay a full
     * timeout interval PER REMAINING ROW instead of just one. */
    if (write_all(fd, row, strlen(row)) != 0) {
      free(snap);
      return;
    }
  }
  write_all(fd, "END\n", 4);
  free(snap);
}

static int filter_quarantined(const struct dirent *de) {
  static const char suffix[] = ".quarantined";
  size_t suflen = sizeof(suffix) - 1;
  size_t len = strlen(de->d_name);

  return len > suflen && !strcmp(de->d_name + len - suflen, suffix);
}

static void cmd_quarantine_list(int fd, uid_t peer_uid, bool is_root) {
  struct dirent **namelist;
  char hdr[32];
  int n, i;
  bool *visible = NULL;
  int visible_count = 0;

  n = scandir(quarantine_dir, &namelist, filter_quarantined, alphasort);
  if (n < 0) {
    send_err(fd, "could not read quarantine directory");
    return;
  }

  /* Same owner-only visibility rule as cmd_verdicts_recent() - a
   * quarantined file's path/hash is exactly the kind of information
   * that shouldn't leak to an unrelated local user. An entry with no
   * metadata (or a read failure) has no known owner, so it's
   * root-only - fail closed rather than guess. Precomputed into
   * `visible` (parallel to namelist) so COUNT, sent before any row,
   * matches what actually gets emitted below. */
  visible = n ? malloc((size_t)n * sizeof(*visible)) : NULL;
  if (n && !visible) {
    for (i = 0; i < n; i++)
      free(namelist[i]);
    free(namelist);
    send_err(fd, "out of memory");
    return;
  }
  for (i = 0; i < n; i++) {
    char meta_path[PATH_MAX + 72]; /* see cmd_quarantine_restore()'s comment */
    struct quarantine_meta meta;

    snprintf(meta_path, sizeof(meta_path), "%s/%s.meta", quarantine_dir,
             namelist[i]->d_name);

    visible[i] = is_root || (read_quarantine_meta(meta_path, &meta) == 0 &&
                             meta.original_uid == peer_uid);
    if (visible[i])
      visible_count++;
  }

  write_all(fd, "OK\n", 3);
  snprintf(hdr, sizeof(hdr), "COUNT %d\n", visible_count);
  write_all(fd, hdr, strlen(hdr));

  for (i = 0; i < n; i++) {
    static const char suffix[] = ".quarantined";
    size_t suflen = sizeof(suffix) - 1;
    size_t namelen = strlen(namelist[i]->d_name);
    char id[PATH_MAX];
    char meta_path[PATH_MAX + 72]; /* see cmd_quarantine_restore()'s comment */
    struct quarantine_meta meta;
    char row[AVD_ROW_MAX];

    if (!visible[i]) {
      free(namelist[i]);
      continue;
    }

    snprintf(id, sizeof(id), "%.*s", (int)(namelen - suflen),
             namelist[i]->d_name);
    snprintf(meta_path, sizeof(meta_path), "%s/%s.meta", quarantine_dir,
             namelist[i]->d_name);

    /* Escaped on emit (#59): `id` pastes the original basename straight
     * into the on-disk quarantine name (see quarantine_file()), and
     * original_path is the full attacker-chosen path - either may
     * legally contain '\t'/'\n'. Same invariant as
     * cmd_verdicts_recent(): no raw tab/newline reaches the wire, so a
     * crafted filename can neither hide its own row from avctl (which
     * skips unparseable rows) nor forge a plausible-looking one after
     * it. Escape failures are impossible by construction (3x buffers),
     * so the "?" fallbacks below only keep COUNT/END framing exact if
     * that ever stops being true. */
    {
      char esc_id[sizeof(id) * WIRE_ESCAPE_MAX_EXPANSION + 1];
      int id_ok = wire_escape(id, esc_id, sizeof(esc_id));

      if (id_ok != 0) {
        snprintf(row, sizeof(row), "?\t?\t0\t?\t?\n");
      } else if (read_quarantine_meta(meta_path, &meta) == 0) {
        char esc_path[AVD_ESCAPED_PATH_MAX];
        char esc_rule[sizeof(meta.rule_name) * WIRE_ESCAPE_MAX_EXPANSION + 1];
        int rn;

        if (wire_escape(meta.original_path, esc_path, sizeof(esc_path)) != 0 ||
            wire_escape(meta.rule_name, esc_rule, sizeof(esc_rule)) != 0) {
          snprintf(row, sizeof(row), "%s\t?\t0\t?\t?\n", esc_id);
        } else {
          rn = snprintf(row, sizeof(row), "%s\t%s\t%ld\t%s\t%s\n", esc_id,
                        esc_path, (long)meta.timestamp, esc_rule,
                        meta.sha256_hex);
          if (rn < 0 || (size_t)rn >= sizeof(row))
            snprintf(row, sizeof(row), "%s\t?\t0\t?\t?\n", esc_id);
        }
      } else
        /* No metadata - quarantined before this feature existed, or the
         * sidecar write itself failed (see quarantine_file()'s comment).
         * Still list it (it's a real quarantined file on disk) rather
         * than hiding it, just without the extra fields. Only reachable
         * here when is_root, since a missing/unreadable meta makes
         * visible[i] false for anyone else above. */
        snprintf(row, sizeof(row), "%s\t?\t0\t?\t?\n", esc_id);
    }

    /* Stop at the first failed write, same reasoning as
     * cmd_verdicts_recent()'s identical check - still have to free
     * every remaining scandir() entry (not just the one just used)
     * before returning, unlike a plain "return" would give us. */
    if (write_all(fd, row, strlen(row)) != 0) {
      free(namelist[i]);
      for (i++; i < n; i++)
        free(namelist[i]);
      free(namelist);
      free(visible);
      return;
    }
    free(namelist[i]);
  }
  free(namelist);
  free(visible);
  write_all(fd, "END\n", 4);
}

/* What restore_owner_and_mode() did: the mode it meant to set, and the errno
 * of each call that failed (0 if it did not). */
struct restore_outcome {
  mode_t mode;
  int chown_errno, chmod_errno;
};

/* Gives a file restore has just moved out of quarantine (open as `qfd`)
 * its original owner, then its original mode - in that order. The kernel
 * strips set-uid on every chown of a regular file, whatever the caller
 * holds (chown_common() sets ATTR_KILL_SUID unconditionally), and set-gid
 * too when group-execute is set; mode-then-owner restored a set-uid binary
 * without its set-uid bit.
 *
 * Both act on the already-open fd, NOT chown()/chmod() of
 * meta->original_path after rename() - a path-based call done AFTER the
 * file is reachable at original_path has a TOCTOU: anything with write
 * access to that path's parent directory could swap in a symlink between
 * the rename() succeeding and the call, and chown() follows symlinks -
 * letting that attacker redirect a root-run chown() to an arbitrary
 * target of their choosing. The fd always names the exact inode opened
 * earlier, whatever original_path has become.
 *
 * After a failed fchown() the mode is still set: the file keeps whatever
 * owner it has - root, when the quarantine had to copy rather than link it.
 * Its set-uid/set-gid bits are then NOT put back, which would turn a user's
 * set-uid file into a set-uid-root one. Returns -1 if either call fails. */
static int restore_owner_and_mode(int qfd, const struct quarantine_meta *meta,
                                  struct restore_outcome *out) {
  out->mode = meta->original_mode & 07777;
  out->chown_errno = out->chmod_errno = 0;
  if (fchown(qfd, meta->original_uid, meta->original_gid) != 0) {
    out->chown_errno = errno;
    out->mode &= ~(mode_t)(S_ISUID | S_ISGID);
  }
  if (fchmod(qfd, out->mode) != 0) {
    out->chmod_errno = errno;
  }
  return out->chown_errno || out->chmod_errno ? -1 : 0;
}

/* Logs what restore_owner_and_mode() could not do. Called with the inode no
 * longer held, so that logging keeps no scan waiting. `esc_dest` is the
 * quarantine entry, escaped. */
static void log_restore_outcome(int qfd, const struct quarantine_meta *meta,
                                const char *esc_dest,
                                const struct restore_outcome *out) {
  /* Escaped for the log only: the name may hold CR/LF. */
  char esc_orig[PATH_MAX * WIRE_ESCAPE_MAX_EXPANSION];
  struct stat st;

  if (wire_escape(meta->original_path, esc_orig, sizeof(esc_orig)) != 0)
    snprintf(esc_orig, sizeof(esc_orig), "?");
  if (out->chown_errno)
    fprintf(stderr,
            "avd: quarantine restore: \"%s\" was moved back to \"%s\", but "
            "setting its owner to %u:%u failed: %s (set it by hand; "
            "set-uid/set-gid withheld; metadata kept in quarantine)\n",
            esc_dest, esc_orig, (unsigned)meta->original_uid,
            (unsigned)meta->original_gid, strerror(out->chown_errno));
  if (out->chmod_errno) {
    /* The mode to set by hand is this one, not the sidecar's, which may have
     * set-uid/set-gid bits that were withheld. */
    fprintf(stderr,
            "avd: quarantine restore: \"%s\" was moved back to \"%s\", but "
            "setting its mode failed: %s (set it to %04o by hand; metadata "
            "kept in quarantine)\n",
            esc_dest, esc_orig, strerror(out->chmod_errno),
            (unsigned)out->mode);
    return;
  }
  /* fchmod() reports success but clears set-gid by itself when avd is not
   * in the file's group and lacks CAP_FSETID. Say so rather than restore
   * it silently changed. */
  if ((out->mode & S_ISGID) && fstat(qfd, &st) == 0 &&
      (st.st_mode & 07777) == (out->mode & ~(mode_t)S_ISGID))
    fprintf(stderr,
            "avd: quarantine restore: \"%s\" restored with mode %04o, not "
            "%04o (set-gid for a group avd is not in needs CAP_FSETID)\n",
            esc_orig, (unsigned)(st.st_mode & 07777), (unsigned)out->mode);
}

/* One RESTORE or DELETE at a time per quarantine id. Between a restore's
 * rename and its fchmod() the entry looks like a leftover sidecar, which
 * DELETE cleans up, but the restore still needs that record if the fchmod()
 * fails. The second command is refused, not queued: a DELETE that waited
 * would remove the record right after the failed restore reported it. */
struct quarantine_claim {
  struct quarantine_claim *next;
  const char *id;
};
static struct quarantine_claim *quarantine_claims;
static pthread_mutex_t quarantine_claims_lock = PTHREAD_MUTEX_INITIALIZER;

/* Runs `op` (NULL for success, else the error to send) with `id` claimed.
 * The claim ends before the reply goes out, so a client that has its reply
 * can send the next command for the same id. */
static void quarantine_claimed(int fd, const char *id,
                               const char *(*op)(const char *id)) {
  struct quarantine_claim claim = {.id = id}, *c, **pp;
  const char *err;

  pthread_mutex_lock(&quarantine_claims_lock);
  for (c = quarantine_claims; c && strcmp(c->id, id) != 0; c = c->next)
    ;
  if (!c) {
    claim.next = quarantine_claims;
    quarantine_claims = &claim;
  }
  pthread_mutex_unlock(&quarantine_claims_lock);
  if (c) {
    send_err(fd, "another restore or delete of this entry is in progress");
    return;
  }

  err = op(id);

  pthread_mutex_lock(&quarantine_claims_lock);
  for (pp = &quarantine_claims; *pp != &claim; pp = &(*pp)->next)
    ;
  *pp = claim.next;
  pthread_mutex_unlock(&quarantine_claims_lock);
  if (err)
    send_err(fd, err);
  else
    write_all(fd, "OK\n", 3);
}

/* Whether a read lease on `fd` is refused while a writable mapping of the file
 * exists. overlayfs grants it once the writer has closed its descriptor: the
 * mapping counts as a writer of the underlying file, not of the overlayfs one.
 * FUSE passthrough maps files the same way. So only filesystems known to map
 * the file itself are trusted. Values from <linux/magic.h>, spelled out as not
 * every version of it has them all. */
static bool lease_sees_mappings(int fd) {
  struct statfs sfs;

  if (fstatfs(fd, &sfs) != 0)
    return false;
  switch ((uint32_t)sfs.f_type) {
  case 0x0000ef53u: /* ext2, ext3, ext4 */
  case 0x58465342u: /* XFS */
  case 0x9123683eu: /* Btrfs */
  case 0xf2f52010u: /* F2FS */
  case 0x01021994u: /* tmpfs */
    return true;
  default:
    return false;
  }
}

/* Whether set-uid/set-gid may go back on the quarantined file: only if it
 * still holds the bytes that were scanned and nobody can change them. A
 * hard-linked entry is the original inode, so a process that had it open for
 * writing before it was locked down still can, also through a mapping, which
 * does not clear set-uid the way write() does.
 *
 * The file must be locked down, and both owned and to be owned by avd's own
 * user (root): any other owner could chmod it and write to it again, up to
 * the final fchmod(). It is not chowned here to get around that, as another
 * link to the same inode may be in the middle of its own restore. A read
 * lease is then granted only if no writer is left, on the filesystems that
 * lease_sees_mappings() accepts. It is a probe, dropped again at once.
 *
 * Reads the whole file, so call it without holding the inode. *st gets the
 * state that was checked; if st_ctim differs later, check again. */
static bool restore_setid_ok(int qfd, const struct quarantine_meta *meta,
                             const char *esc_dest, struct stat *st) {
  const char *why = NULL;
  char hex[65];

  if (fstat(qfd, st) != 0 || (st->st_mode & 07333)) /* anything but read */
    why = "it is not locked down";
  else if (st->st_uid != geteuid() || meta->original_uid != geteuid())
    why = "only files owned by avd's own user get them back";
  else if (!lease_sees_mappings(qfd))
    why = "its filesystem may not show whether a process can still write to it";
  else if (fcntl(qfd, F_SETLEASE, F_RDLCK) != 0)
    why = errno == EAGAIN ? "a process still has it open for writing"
                          : "open writers could not be ruled out";
  else {
    fcntl(qfd, F_SETLEASE, F_UNLCK);
    if (!meta->sha256_hex[0])
      why = "the scan recorded no SHA-256";
    else if (sha256_fd(qfd, hex, MAX_FUZZY_TLSH_FILE_SIZE) != 0)
      why = "it could not be hashed";
    else if (strcmp(hex, meta->sha256_hex) != 0)
      why = "its content changed since the scan";
  }
  if (why)
    fprintf(stderr,
            "avd: quarantine restore: \"%s\" is restored without "
            "set-uid/set-gid: %s\n",
            esc_dest, why);
  return !why;
}

/* Whether a restore begun at `start` may no longer start moving the file. */
static bool restore_out_of_time(const struct timespec *start) {
  struct timespec now;

  clock_gettime(CLOCK_MONOTONIC, &now);
  return (now.tv_sec - start->tv_sec) * 1000000000LL +
             (now.tv_nsec - start->tv_nsec) >=
         QUARANTINE_RESTORE_MAX_SECS * 1000000000LL;
}

/* Copies the whole of `in` to `out`. Returns 0, or an errno: ETIMEDOUT if
 * the restore ran out of time first. */
static int restore_copy_data(int in, int out, const struct timespec *start) {
  char buf[65536];
  off_t pos = 0;

  for (;;) {
    ssize_t n, w;

    if (restore_out_of_time(start))
      return ETIMEDOUT;
    n = pread(in, buf, sizeof(buf), pos);
    if (n == 0)
      return 0;
    if (n < 0) {
      if (errno == EINTR)
        continue;
      return errno;
    }
    pos += n;
    for (ssize_t off = 0; off < n; off += w) {
      if (restore_out_of_time(start))
        return ETIMEDOUT;
      w = write(out, buf + off, (size_t)(n - off));
      if (w < 0 && errno == EINTR)
        w = 0;
      else if (w <= 0)
        return w < 0 ? errno : EIO;
    }
  }
}

/* True if `base` in `pfd` is the file open as `fd`. */
static bool restore_name_is(int pfd, const char *base, int fd) {
  struct stat st, cur;

  return fstat(fd, &st) == 0 &&
         fstatat(pfd, base, &cur, AT_SYMLINK_NOFOLLOW) == 0 &&
         st.st_dev == cur.st_dev && st.st_ino == cur.st_ino;
}

/* Makes the copy of a failed restore useless to others: it may have its
 * original owner and mode already, set-uid included. Back to avd's own user
 * first, as any other owner could undo the chmod. Returns 0, or an errno. */
static int restore_lock_down(int fd) {
  int rc = fchown(fd, geteuid(), getegid()) != 0 ? errno : 0;

  if (fchmod(fd, 0) != 0 && rc == 0)
    rc = errno;
  return rc;
}

/* Restores a file whose original directory `pfd` is on another filesystem (or
 * another mount of the same one), where rename() fails with EXDEV, by copying
 * it there. Returns the open copy, in place under the name `base` and with its
 * owner and mode set as far as `out` says, or -1 with the reply in *err and
 * the quarantined file unchanged. The caller removes that file on success.
 *
 * The copy has no name until it is complete and has its owner and mode, so
 * avd dying here leaves nothing behind. Filesystems without O_TMPFILE, such as
 * vfat and NFS, get a file with mode 0600 under its final name. vfat and others
 * that store no modes ignore that: the mount options say who can open it, as
 * they do for the restored file. Neither ever replaces a file that is already
 * there.
 *
 * Called without the inode held, as copying can take long and nothing here
 * changes the quarantined file. `checked` is its state before, for
 * set-uid/set-gid when restore_setid_ok() found them safe to give back: it must
 * still be the same once everything is copied, or the copy may be a mix of old
 * and new content. */
static int restore_by_copy(int qfd, int pfd, const char *base,
                           const struct quarantine_meta *meta,
                           const struct stat *checked,
                           const struct timespec *start, const char *esc_dest,
                           struct restore_outcome *out, const char **err) {
  bool named = false;
  struct stat st;
  int cfd, dfd, rc;

  *err = "the file could not be copied back to its original filesystem - it "
         "is still quarantined, see avd's log";

  /* To sync the directory with: pfd is O_PATH. */
  dfd = openat(pfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) {
    rc = errno;
    cfd = -1;
    goto fail;
  }
  cfd = openat(pfd, ".", O_TMPFILE | O_WRONLY | O_CLOEXEC, 0600);
  /* The errno for "not supported" depends on the filesystem. */
  if (cfd < 0) {
    cfd = openat(pfd, base,
                 O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    named = cfd >= 0;
  }
  if (cfd < 0) {
    rc = errno;
    goto fail;
  }

  rc = restore_copy_data(qfd, cfd, start);
  if (rc != 0)
    goto fail;
  if (fstat(qfd, &st) != 0 || st.st_ctim.tv_sec != checked->st_ctim.tv_sec ||
      st.st_ctim.tv_nsec != checked->st_ctim.tv_nsec) {
    rc = ESTALE;
    goto fail;
  }

  /* The copy inherits the directory's default ACL, whose entries would count
   * once the mode is set. The original path's own ACL is not recorded, so the
   * file gets none. */
  if (fremovexattr(cfd, "system.posix_acl_access") != 0 && errno != ENODATA &&
      errno != EOPNOTSUPP) {
    rc = errno;
    goto fail;
  }
  restore_owner_and_mode(cfd, meta, out);
  /* On disk before the quarantined file goes. */
  while ((rc = fsync(cfd)) != 0 && errno == EINTR)
    ;
  if (rc != 0) {
    rc = errno;
    goto fail;
  }
  if (restore_out_of_time(start)) {
    rc = ETIMEDOUT;
    goto fail;
  }
  if (!named && linkat(cfd, "", pfd, base, AT_EMPTY_PATH) != 0) {
    rc = errno;
    goto fail;
  }
  named = true;
  /* The name too. Filesystems that cannot sync a directory say so. */
  while ((rc = fsync(dfd)) != 0 && errno == EINTR)
    ;
  if (rc != 0 && errno != EINVAL && errno != ENOSYS && errno != EOPNOTSUPP) {
    rc = errno;
    goto fail;
  }
  /* The directory's owner may have removed or replaced the copy since it got
   * its name. The quarantined file is then the only one left. */
  if (!restore_name_is(pfd, base, cfd)) {
    rc = ENOENT;
    goto fail;
  }
  close(dfd);
  *err = NULL;
  return cfd;

fail:
  if (named) {
    /* Even if it can be removed: a process that has it open could still run
     * it. */
    int lock_rc = restore_lock_down(cfd);

    /* Only our own file: the directory's owner may have put another there. One
     * put there between the check and the unlink would be lost, as no call
     * unlinks a name only if it is still a given inode. */
    if (restore_name_is(pfd, base, cfd))
      unlinkat(pfd, base, 0);
    /* Still somewhere if that owner renamed it or made another link to it. */
    if (fstat(cfd, &st) != 0 || st.st_nlink != 0)
      fprintf(stderr,
              "avd: quarantine restore: a copy of \"%s\" may be left on "
              "its original filesystem, %s%s\n",
              esc_dest,
              lock_rc ? "and could not be locked down: "
                      : "with all its permissions removed",
              lock_rc ? strerror(lock_rc) : "");
  }
  if (cfd >= 0)
    close(cfd);
  if (dfd >= 0)
    close(dfd);
  if (rc == EEXIST)
    *err = "original path is occupied - move or remove it first";
  else if (rc == ESTALE)
    *err = "the quarantined file changed while it was being checked - it "
           "is still quarantined, try again";
  else if (rc == ETIMEDOUT)
    *err = "copying the file back to its original filesystem took too long - "
           "it is still quarantined";
  else
    fprintf(stderr,
            "avd: quarantine restore: copying \"%s\" back to its original "
            "filesystem failed: %s\n",
            esc_dest, strerror(rc));
  return -1;
}

static const char *quarantine_restore(const char *id) {
  /* PATH_MAX*2 headroom: `quarantine_dir` and `id` are each bounded to
   * well under PATH_MAX at runtime (quarantine_id_valid() checked
   * above), but gcc's -Wformat-truncation can't see that dynamic
   * bound, only that both are `const char *` with no static length
   * limit it can prove - same margin used throughout this file's other
   * multi-component path buffers. */
  char dest[PATH_MAX * 2], meta_path[PATH_MAX * 2 + 8];
  char esc_dest[sizeof(dest) * WIRE_ESCAPE_MAX_EXPANSION];
  struct quarantine_meta meta;
  char parent[PATH_MAX];
  const char *base, *err;
  struct stat st, qst;
  struct quarantine_hold hold;
  struct timespec start;
  struct restore_outcome outcome;
  bool setid, copied = false, left_behind = false;
  int rc;

  clock_gettime(CLOCK_MONOTONIC, &start);

  if (!quarantine_id_valid(id)) {
    return "invalid id";
  }

  /* Fail closed on truncation: a silently-truncated dest would open,
   * chmod, or rename the wrong quarantine entry with no error. The
   * PATH_MAX*2 buffer above already gives gcc room to prove this
   * can't happen for valid ids, so any failure here is a real logic
   * error worth refusing rather than proceeding with a wrong path. */
  {
    int dn = snprintf(dest, sizeof(dest), "%s/%s.quarantined", quarantine_dir, id);
    int mn;
    if (dn < 0 || (size_t)dn >= sizeof(dest)) {
      return "internal path error";
    }
    mn = snprintf(meta_path, sizeof(meta_path), "%s.meta", dest);
    if (mn < 0 || (size_t)mn >= sizeof(meta_path)) {
      return "internal path error";
    }
  }
  /* For the log only: the id may hold a carriage return. */
  if (wire_escape(dest, esc_dest, sizeof(esc_dest)) != 0)
    snprintf(esc_dest, sizeof(esc_dest), "?");

  if (read_quarantine_meta(meta_path, &meta) != 0) {
    return "no metadata for this id (quarantined before this feature "
           "existed, or corrupt) - cannot determine where to restore it";
  }

  /* Opened once, here, by path only this one time. Owner and mode are
   * applied through this fd (fchown/fchmod, not chown/chmod by path), so
   * once meta.original_path becomes reachable (the rename() below) there
   * is no path-based operation left for anything to race. */
  {
    /* O_NOFOLLOW: dest must be the regular quarantine file this daemon
     * created, never a symlink planted at a predicted id. The fstat() +
     * S_ISREG check below is the second half of the same guard. */
    int qfd = open(dest, O_RDONLY | O_NOFOLLOW);
    int pfd;

    if (qfd < 0) {
      return "quarantined file not found";
    }

    if (fstat(qfd, &qst) != 0 || !S_ISREG(qst.st_mode)) {
      close(qfd);
      return "quarantined file is not a regular file - refusing to restore";
    }

    /* Look the destination directory up now, before the inode is held:
     * this can block for good on an unresponsive mount, and a scan may be
     * waiting for the hold. */
    base = strrchr(meta.original_path, '/');
    base = base ? base + 1 : meta.original_path;
    snprintf(parent, sizeof(parent), "%.*s",
             (int)(base - meta.original_path), meta.original_path);
    pfd = open(parent[0] ? parent : ".", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (pfd < 0) {
      close(qfd);
      return "original directory cannot be opened - recreate it first";
    }

    /* No clobbering - if something already occupies the original path,
     * refuse rather than guess. Documented, narrow limitation: extend
     * later with an explicit alternate-destination argument if this
     * turns out to matter in practice. */
    if (fstatat(pfd, base, &st, AT_SYMLINK_NOFOLLOW) == 0) {
      close(pfd);
      close(qfd);
      return "original path is occupied - move or remove it first";
    }

    setid = (meta.original_mode & (S_ISUID | S_ISGID)) != 0;
    if (setid && !restore_setid_ok(qfd, &meta, esc_dest, &qst)) {
      meta.original_mode &= ~(mode_t)(S_ISUID | S_ISGID);
      setid = false;
    }

    /* RENAME_NOREPLACE: close the fstatat()-then-rename() TOCTOU window
     * above. The fstatat() check is only advisory - something can occupy
     * meta.original_path between it and here - and a plain rename()
     * would silently clobber that occupant. renameat2() with
     * RENAME_NOREPLACE makes the kernel refuse (EEXIST) instead, so a
     * concurrent creation can never be overwritten. On failure the file
     * stays at dest (quarantine), its mode untouched, with the entry and
     * its sidecar in place. If the directory is on another filesystem, the
     * file is copied there instead (restore_by_copy()).
     *
     * The inode is held from here until the mode is set. */
    if (!quarantine_inode_lock(&hold, &qst, true)) {
      close(pfd);
      close(qfd);
      return "a scan is still quarantining a file - nothing was changed, "
             "try again";
    }
    /* Touched since restore_setid_ok(), by a scan or restore of another hard
     * link: what was checked may no longer be true. */
    if (setid && (fstat(qfd, &st) != 0 ||
                  st.st_ctim.tv_sec != qst.st_ctim.tv_sec ||
                  st.st_ctim.tv_nsec != qst.st_ctim.tv_nsec)) {
      quarantine_inode_unlock(&hold);
      close(pfd);
      close(qfd);
      return "the quarantined file changed while it was being checked - it "
             "is still quarantined, try again";
    }
    /* Last, so that a slow call above counts too. */
    if (restore_out_of_time(&start)) {
      quarantine_inode_unlock(&hold);
      close(pfd);
      close(qfd);
      return "the restore took too long - nothing was changed, try again";
    }
    if (renameat2(AT_FDCWD, dest, pfd, base, RENAME_NOREPLACE) != 0) {
      int saved_errno = errno;
      int cfd;

      quarantine_inode_unlock(&hold);
      if (saved_errno != EXDEV) {
        close(pfd);
        close(qfd);
        if (saved_errno == EEXIST)
          return "original path is occupied - move or remove it first";
        fprintf(stderr,
                "avd: quarantine restore: moving \"%s\" back failed: %s\n",
                esc_dest, strerror(saved_errno));
        return "the file could not be moved back - it is still quarantined, "
               "see avd's log";
      }
      cfd = restore_by_copy(qfd, pfd, base, &meta, &qst, &start, esc_dest,
                            &outcome, &err);
      close(qfd);
      if (cfd < 0) {
        close(pfd);
        return err;
      }
      qfd = cfd;
      copied = true;
      if (unlink(dest) != 0 && errno != ENOENT) {
        left_behind = true;
        fprintf(stderr,
                "avd: quarantine restore: \"%s\" was copied back, but "
                "removing it from quarantine failed: %s\n",
                esc_dest, strerror(errno));
      }
    }
    close(pfd);

    /* Only now, with the move committed: quarantine may have hard-linked
     * the original, so another link to this inode can still exist, and
     * applying the mode earlier would make the file usable through it
     * while it is still quarantined - for good, if avd died or the rename
     * failed. Dying here instead leaves it at mode 0000.
     *
     * On the open fd, NOT chown()/chmod() of meta.original_path: anything
     * with write access to its parent directory could swap in a symlink
     * after the rename, and those would follow it to a target of the
     * attacker's choosing. The fd always means the inode opened above. */
    if (copied) {
      rc = outcome.chown_errno || outcome.chmod_errno ? -1 : 0;
    } else {
      rc = restore_owner_and_mode(qfd, &meta, &outcome);
      quarantine_inode_unlock(&hold);
    }
    log_restore_outcome(qfd, &meta, esc_dest, &outcome);
    close(qfd);
    if (rc != 0 && left_behind)
      return outcome.chmod_errno
                 ? "file was copied back to its original path, but is also "
                   "still quarantined, and setting its mode failed - set the "
                   "mode given in avd's log, then delete the quarantine entry"
                 : "file was copied back to its original path, but is also "
                   "still quarantined, and setting its owner failed - set the "
                   "owner given in avd's log, then delete the quarantine "
                   "entry";
    if (rc != 0)
      /* The sidecar stays: it is the record of the intended owner for
       * whoever finishes this by hand. */
      return outcome.chmod_errno
                 ? "file was moved back to its original path, but setting "
                   "its mode failed - see avd's log for the mode to set "
                   "manually"
                 : "file was moved back to its original path, but setting "
                   "its owner failed - see avd's log for the owner to set "
                   "manually";
    if (left_behind)
      return "file was copied back to its original path, but is also still "
             "quarantined - delete the quarantine entry";
  }

  unlink(meta_path);
  {
    /* Log-only escaping: original_path may hold CR/LF (legal in a
     * Linux filename), which would render as forged extra lines in a
     * line-oriented collector. The restore destination above used the
     * raw path; only what is printed is escaped. */
    char esc_orig[PATH_MAX * WIRE_ESCAPE_MAX_EXPANSION];
    if (wire_escape(meta.original_path, esc_orig, sizeof(esc_orig)) != 0)
      snprintf(esc_orig, sizeof(esc_orig), "?");
    printf("avd: RESTORED \"%s\" -> \"%s\"\n", esc_dest, esc_orig);
  }
  return NULL;
}

static const char *quarantine_delete(const char *id) {
  char dest[PATH_MAX * 2], meta_path[PATH_MAX * 2 + 8]; /* see quarantine_restore()'s comment */
  char esc_dest[sizeof(dest) * WIRE_ESCAPE_MAX_EXPANSION];

  if (!quarantine_id_valid(id)) {
    return "invalid id";
  }

  /* Same truncation-fail-closed reasoning as quarantine_restore(). */
  {
    int dn = snprintf(dest, sizeof(dest), "%s/%s.quarantined", quarantine_dir, id);
    int mn;
    if (dn < 0 || (size_t)dn >= sizeof(dest)) {
      return "internal path error";
    }
    mn = snprintf(meta_path, sizeof(meta_path), "%s.meta", dest);
    if (mn < 0 || (size_t)mn >= sizeof(meta_path)) {
      return "internal path error";
    }
  }
  /* For the log only: the id may hold a carriage return. */
  if (wire_escape(dest, esc_dest, sizeof(esc_dest)) != 0)
    snprintf(esc_dest, sizeof(esc_dest), "?");

  if (unlink(dest) != 0 && errno != ENOENT) {
    return "delete failed";
  }
  unlink(meta_path); /* best effort - dest is already gone either way */
  printf("avd: DELETED quarantined file \"%s\"\n", esc_dest);
  return NULL;
}

static void cmd_quarantine_restore(int fd, const char *id) {
  quarantine_claimed(fd, id, quarantine_restore);
}

static void cmd_quarantine_delete(int fd, const char *id) {
  quarantine_claimed(fd, id, quarantine_delete);
}

/* Control-socket connection threads are detached, so shutdown cannot
 * join them. cmd_scan() runs the scanner (rules, corpora, worker pool)
 * on such a thread, so shutdown closes this gate and waits for the
 * scans already in flight before it frees any of that state. */
static pthread_mutex_t ctl_scan_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ctl_scan_idle = PTHREAD_COND_INITIALIZER;
static int ctl_scan_inflight;
static bool ctl_scan_closed;

static bool ctl_scan_enter(void) {
  bool ok;

  pthread_mutex_lock(&ctl_scan_lock);
  ok = !ctl_scan_closed;
  if (ok)
    ctl_scan_inflight++;
  pthread_mutex_unlock(&ctl_scan_lock);
  return ok;
}

static void ctl_scan_leave(void) {
  pthread_mutex_lock(&ctl_scan_lock);
  if (--ctl_scan_inflight == 0)
    pthread_cond_broadcast(&ctl_scan_idle);
  pthread_mutex_unlock(&ctl_scan_lock);
}

static void ctl_scan_close_and_drain(void) {
  pthread_mutex_lock(&ctl_scan_lock);
  ctl_scan_closed = true;
  while (ctl_scan_inflight > 0)
    pthread_cond_wait(&ctl_scan_idle, &ctl_scan_lock);
  pthread_mutex_unlock(&ctl_scan_lock);
}

static void cmd_scan(int fd, const char *path) {
  struct scan_result result;
  char row[PATH_MAX + 256];
  struct stat st;
  int sfd;

  if (path[0] != '/') {
    send_err(fd, "path must be absolute");
    return;
  }

  /* O_NONBLOCK: without it, opening a FIFO for read-only blocks this
   * connection's own thread until a writer opens the other end -
   * given AVD_CONTROL_MAX_CONNS bounds those threads (see
   * control_accept_main()'s comment), a client repeatedly SCANning a
   * FIFO path could tie up every slot indefinitely. With O_NONBLOCK
   * the open succeeds immediately regardless, and the fstat()+
   * S_ISREG() check right below rejects it before perform_scan() ever
   * touches it - along with every other non-regular-file case
   * (character/block devices, sockets, directories). */
  sfd = open(path, O_RDONLY | O_NONBLOCK);
  if (sfd < 0) {
    send_err(fd, "could not open path for scanning");
    return;
  }

  if (fstat(sfd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(sfd);
    send_err(fd, "path is not a regular file");
    return;
  }

  /* Clear O_NONBLOCK now that the file is known-regular (where the
   * flag has no real read() effect anyway) - keeps this fd behaving
   * identically to every other scan path's plain O_RDONLY open from
   * here on, rather than leaving a flag set for a FIFO/device case
   * that's already been ruled out. */
  if (fcntl(sfd, F_SETFL, O_RDONLY) != 0) {
    close(sfd);
    send_err(fd, "could not prepare file for scanning");
    return;
  }

  if (!ctl_scan_enter()) {
    close(sfd);
    send_err(fd, "avd is shutting down");
    return;
  }
  perform_scan(sfd, path, NULL, 0, true, NULL, &result);
  ctl_scan_leave();
  close(sfd);

  write_all(fd, "OK\n", 3);
  write_all(fd, "COUNT 1\n", 8);
  /* A detection stands even if some other layer was inconclusive, but a
   * CLEAN that did not finish scanning must not be reported as CLEAN:
   * it gets its own verdict word (docs/avd-socket-protocol.md). */
  snprintf(row, sizeof(row), "%s\t%s\t%d\t%s\n",
           result.verdict == AV_VERDICT_MALICIOUS ? "MALICIOUS"
           : result.incomplete                    ? "INCOMPLETE"
                                                  : "CLEAN",
           result.rule_name, result.score, result.sha256_hex);
  write_all(fd, row, strlen(row));
  write_all(fd, "END\n", 4);
}

/*
 * One control-socket connection, one command. Every state-changing
 * verb (SCAN, QUARANTINE RESTORE/DELETE) requires `is_root` - resolved
 * once by the caller via SO_PEERCRED, NOT re-checked per verb inside
 * here, so this is the single gate all three go through. STATUS
 * answers any peer (aggregate counts only, nothing per-file). VERDICTS
 * and QUARANTINE LIST answer any peer too, but each row is filtered to
 * `peer_uid` (root sees everything) inside cmd_verdicts_recent()/
 * cmd_quarantine_list() - unlike STATUS, these carry other users'
 * paths and SHA-256 hashes, which the world-writable socket must not
 * hand out to an unrelated local user. See docs/avd-socket-protocol.md.
 */
/* Guards control_scan_conn_count against AVD_CONTROL_MAX_SCAN_CONNS - see
 * that constant's comment. A separate lock from control_conn_count_lock
 * rather than reusing it: this one is held only around the SCAN branch
 * below (a coarser, much longer-held region spanning the whole
 * perform_scan() call), so keeping it distinct avoids adding that hold
 * time to control_conn_count_lock's otherwise brief, frequent critical
 * sections. */
static pthread_mutex_t control_scan_conn_lock = PTHREAD_MUTEX_INITIALIZER;
static int control_scan_conn_count;

static void handle_control_line(int fd, const char *line, uid_t peer_uid,
                                bool is_root) {
  unsigned long n;

  if (!strcmp(line, "STATUS")) {
    cmd_status(fd);
  } else if (PREFIX_MATCH(line, "VERDICTS RECENT ")) {
    const char *arg = line + sizeof("VERDICTS RECENT ") - 1;

    /* Strict count parsing lives in control_parse.h so the fuzz targets
     * exercise the same check the daemon enforces. */
    if (!parse_verdicts_count(arg, &n)) {
      send_err(fd, "malformed VERDICTS RECENT (expected a count)");
      return;
    }
    cmd_verdicts_recent(fd, (size_t)n, peer_uid, is_root);
  } else if (!strcmp(line, "QUARANTINE LIST")) {
    cmd_quarantine_list(fd, peer_uid, is_root);
  } else if (PREFIX_MATCH(line, "QUARANTINE RESTORE ")) {
    if (!is_root) {
      send_err(fd, "permission denied (use: pkexec avctl quarantine restore "
                   "<id>)");
      return;
    }
    cmd_quarantine_restore(fd, line + sizeof("QUARANTINE RESTORE ") - 1);
  } else if (PREFIX_MATCH(line, "QUARANTINE DELETE ")) {
    if (!is_root) {
      send_err(fd, "permission denied (use: pkexec avctl quarantine delete "
                   "<id>)");
      return;
    }
    cmd_quarantine_delete(fd, line + sizeof("QUARANTINE DELETE ") - 1);
  } else if (PREFIX_MATCH(line, "SCAN ")) {
    bool scan_slot_reserved;

    if (!is_root) {
      send_err(fd, "permission denied (use: pkexec avctl scan <path>)");
      return;
    }

    pthread_mutex_lock(&control_scan_conn_lock);
    scan_slot_reserved = control_scan_conn_count < AVD_CONTROL_MAX_SCAN_CONNS;
    if (scan_slot_reserved)
      control_scan_conn_count++;
    pthread_mutex_unlock(&control_scan_conn_lock);

    if (!scan_slot_reserved) {
      send_err(fd, "too many concurrent SCAN requests - try again shortly");
      return;
    }

    cmd_scan(fd, line + sizeof("SCAN ") - 1);

    pthread_mutex_lock(&control_scan_conn_lock);
    control_scan_conn_count--;
    pthread_mutex_unlock(&control_scan_conn_lock);
  } else {
    send_err(fd, "unknown command");
  }
}

struct control_conn_ctx {
  int fd;
  /* Resolved once in control_accept_main() (before the per-uid slot
   * check below reserves against it) and reused here for both that
   * reservation's matching release and is_root, instead of a second
   * SO_PEERCRED call on the same fd for the same, connection-lifetime-
   * invariant value. */
  uid_t uid;
  bool have_uid;
};

/* Guards control_conn_count, incremented (with the AVD_CONTROL_MAX_CONNS
 * check) in control_accept_main() before a connection thread is
 * spawned, decremented here on every exit from control_conn_main() -
 * there is exactly one exit point below, so one decrement covers it. */
static pthread_mutex_t control_conn_count_lock = PTHREAD_MUTEX_INITIALIZER;
static int control_conn_count;

/* Per-uid connection counts backing AVD_CONTROL_MAX_CONNS_PER_UID - sized
 * to AVD_CONTROL_MAX_CONNS since that's the hard ceiling on how many
 * distinct uids can have a slot open at any one time, so a fixed array
 * scanned linearly is simpler than a hash table and plenty fast at this
 * size. Both helpers below assume control_conn_count_lock is already held
 * by the caller - they're not independently thread-safe. A slot with
 * count == 0 is free regardless of what `uid` last held it. */
struct uid_conn_count {
  uid_t uid;
  int count;
};
static struct uid_conn_count uid_conn_counts[AVD_CONTROL_MAX_CONNS];

/* Returns true and records the reservation if `uid` is under
 * AVD_CONTROL_MAX_CONNS_PER_UID, false (no state change) otherwise. */
static bool uid_conn_reserve(uid_t uid) {
  int free_idx = -1;

  for (int i = 0; i < AVD_CONTROL_MAX_CONNS; i++) {
    if (uid_conn_counts[i].count > 0 && uid_conn_counts[i].uid == uid) {
      if (uid_conn_counts[i].count >= AVD_CONTROL_MAX_CONNS_PER_UID)
        return false;
      uid_conn_counts[i].count++;
      return true;
    }
    if (uid_conn_counts[i].count == 0 && free_idx < 0)
      free_idx = i;
  }
  /* free_idx < 0 cannot happen here: the table has AVD_CONTROL_MAX_CONNS
   * slots and a reservation is only ever made alongside a global
   * control_conn_count increment bounded by that same constant, so at
   * most AVD_CONTROL_MAX_CONNS uids can be reserved at once. */
  uid_conn_counts[free_idx].uid = uid;
  uid_conn_counts[free_idx].count = 1;
  return true;
}

static void uid_conn_release(uid_t uid) {
  for (int i = 0; i < AVD_CONTROL_MAX_CONNS; i++) {
    if (uid_conn_counts[i].count > 0 && uid_conn_counts[i].uid == uid) {
      uid_conn_counts[i].count--;
      return;
    }
  }
}

/* Releases one control_conn_count slot and, if `have_uid`, its matching
 * per-uid reservation - the two are always taken and released together
 * (see control_accept_main()), so every release path shares this instead
 * of repeating the lock/decrement/release pairing at each of the three
 * spots that need it. */
static void control_conn_release_slot(uid_t uid, bool have_uid) {
  pthread_mutex_lock(&control_conn_count_lock);
  control_conn_count--;
  if (have_uid)
    uid_conn_release(uid);
  pthread_mutex_unlock(&control_conn_count_lock);
}

static void *control_conn_main(void *arg) {
  struct control_conn_ctx *ctx = arg;
  char line[AVD_SOCK_LINE_MAX];
  struct timeval tv;
  bool is_root;
  ssize_t len;

  /* Created by control_accept_main(), which already reduced: this
   * inherits that and is a no-op, kept so no thread entry relies on
   * who created it. */
  avd_thread_reduce_caps("control connection");

  /* Bounds how long this connection's thread (and therefore its
   * AVD_CONTROL_MAX_CONNS slot) can be tied up on a single blocking
   * read()/write() call - read_line() below already treats any
   * read() error other than EINTR as failure, so a timeout
   * (EAGAIN/EWOULDBLOCK once this fires) falls out as the same
   * "malformed request" response as any other read failure, with no
   * separate handling needed there; write_all() (used by every cmd_*
   * response below) already does the same for write() errors. This
   * alone is NOT sufficient against a client trickling one byte just
   * under this interval at a time (SO_RCVTIMEO only bounds each
   * individual call, not the cumulative time to read a whole line) -
   * read_line() additionally enforces its own absolute deadline for
   * exactly that reason; SO_RCVTIMEO stays as a second layer under
   * it. SO_SNDTIMEO has no such second layer today, but write_all()
   * only ever sends a bounded, small response (a handful of KB at
   * most for e.g. VERDICTS RECENT), so a client that stops reading
   * mid-response is the only way to hit it, not a slow-trickle
   * variant of the same problem. Best-effort: a failure to set either
   * is logged but doesn't refuse the connection outright - worst case
   * it behaves like it did before this fix. */
  tv.tv_sec = AVD_CONTROL_RECV_TIMEOUT_SECS;
  tv.tv_usec = 0;
  if (setsockopt(ctx->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0)
    fprintf(stderr, "avd: could not set control connection receive timeout: %s\n",
            strerror(errno));
  if (setsockopt(ctx->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0)
    fprintf(stderr, "avd: could not set control connection send timeout: %s\n",
            strerror(errno));

  /* ctx->uid/ctx->have_uid came from control_accept_main()'s SO_PEERCRED
   * call, which returns credentials the KERNEL captured at connect()
   * time from the connecting process - not attacker-writable, same
   * trust boundary as nlmsg_get_src() in msg_handler() above, and
   * invariant for the life of the connection so resolving it once
   * there and reusing it here is equivalent to a second call. A
   * failure there (should not happen for a genuine AF_UNIX peer) fails
   * closed: is_root stays false, so every privileged verb gets
   * rejected rather than silently trusted. */
  is_root = ctx->have_uid && ctx->uid == 0;

  len = read_line(ctx->fd, line, sizeof(line));
  if (len < 0)
    send_err(ctx->fd,
             "malformed request (missing newline, line too long, or timed out)");
  else if (len > 0)
    handle_control_line(ctx->fd, line, ctx->uid, is_root);
  /* len == 0: peer connected and disconnected without sending
   * anything - nothing to respond to, not an error. */

  close(ctx->fd);
  control_conn_release_slot(ctx->uid, ctx->have_uid);
  free(ctx);

  return NULL;
}

/* Best-effort mkdir of `path`'s parent directory - mirrors
 * ensure_quarantine_dir()'s stance (not fatal if it already exists,
 * loud if it can't be created for some other reason). Needed for
 * manual/test runs of avd outside systemd; under avd.service,
 * RuntimeDirectory=avd already creates /run/avd before avd starts, so
 * this is a no-op there (mkdir returns EEXIST). dirname() may modify
 * its argument, hence the local scratch copy. */
static int ensure_parent_dir(const char *path, mode_t mode) {
  char buf[PATH_MAX];
  char *dir;
  int sn;

  /* Fail closed on truncation: a truncated parent would mkdir/chmod
   * the wrong directory with no error. */
  sn = snprintf(buf, sizeof(buf), "%s", path);
  if (sn < 0 || (size_t)sn >= sizeof(buf)) {
    fprintf(stderr, "avd: path too long: \"%s\"\n", path);
    return -1;
  }
  dir = dirname(buf);
  if (mkdir(dir, mode) != 0 && errno != EEXIST) {
    fprintf(stderr, "avd: could not create directory \"%s\": %s\n", dir,
            strerror(errno));
    return -1;
  }
  /* Same gate as ensure_quarantine_dir(), over the whole ancestor
   * chain: a pre-existing parent that an unprivileged user can modify
   * must not be silently accepted as "directory already exists" -
   * they could replace the socket between the bind() below and its
   * chmod(). Checked after a successful mkdir() as well, for the same
   * attacker-owned-ancestor reason. A freshly mkdir()'d parent is ours
   * by construction, so only pre-existing paths needed the old check;
   * the chain check covers both uniformly. Sticky world-writable
   * parents stay supported (safe: only the entry owner can
   * rename/remove entries there). */
  return dir_hierarchy_trusted("socket parent", dir, true);
}

static int start_control_socket(void) {
  struct sockaddr_un addr;
  struct stat st;
  int sn;

  /* Quarantine and socket paths come from argv/env (see main()), so a
   * relative value or a bare filename would silently resolve against
   * avd's cwd - fail closed on anything that isn't an absolute path
   * rather than binding/ writing somewhere the operator didn't mean. */
  if (control_sock_path[0] != '/') {
    fprintf(stderr,
            "avd: control socket path must be absolute, got \"%s\"\n",
            control_sock_path);
    return -1;
  }

  if (ensure_parent_dir(control_sock_path, 0755) != 0)
    return -1;

  if (strlen(control_sock_path) >= sizeof(addr.sun_path)) {
    fprintf(stderr, "avd: control socket path \"%s\" too long\n",
            control_sock_path);
    return -1;
  }

  /* A stale socket file from a previous unclean shutdown (kill -9,
   * crash) would otherwise make bind() fail with EADDRINUSE even
   * though nothing is listening on it any more. lstat() (not stat())
   * first so a planted symlink here is refused rather than unlinked-
   * then-replaced: unlink() on a symlink only removes the link
   * itself, but refusing outright keeps an attacker-planted path from
   * ever becoming the live control socket, and a live symlink points
   * at a target the subsequent bind() must not silently shadow. A
   * stale real socket file (S_ISSOCK) or nothing at all are the only
   * two states that proceed. */
  if (lstat(control_sock_path, &st) == 0) {
    if (S_ISLNK(st.st_mode)) {
      fprintf(stderr,
              "avd: control socket path \"%s\" is a symlink - refusing to replace it\n",
              control_sock_path);
      return -1;
    }
    if (!S_ISSOCK(st.st_mode)) {
      fprintf(stderr,
              "avd: control socket path \"%s\" exists and is not a socket - refusing to replace it\n",
              control_sock_path);
      return -1;
    }
    unlink(control_sock_path);
  } else if (errno != ENOENT) {
    fprintf(stderr, "avd: could not stat control socket path \"%s\": %s\n",
            control_sock_path, strerror(errno));
    return -1;
  }

  control_sock_fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (control_sock_fd < 0) {
    fprintf(stderr, "avd: control socket() failed: %s\n", strerror(errno));
    return -1;
  }

  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  /* Fail closed on truncation: a truncated socket path would bind (and
   * chmod 0666) the wrong path with no error. Length already checked
   * above, so this is defense in depth. */
  sn = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", control_sock_path);
  if (sn < 0 || (size_t)sn >= sizeof(addr.sun_path)) {
    fprintf(stderr, "avd: control socket path \"%s\" too long\n",
            control_sock_path);
    close(control_sock_fd);
    control_sock_fd = -1;
    return -1;
  }

  /* SUN_LEN (used length), not sizeof(addr): AF_UNIX callers must pass
   * the length covering sun_family plus the actual path bytes, and
   * sizeof(struct sockaddr_un) overstates it whenever sun_path is
   * shorter than the buffer. */
  if (bind(control_sock_fd, (struct sockaddr *)&addr, SUN_LEN(&addr)) != 0) {
    fprintf(stderr, "avd: could not bind control socket \"%s\": %s\n",
            control_sock_path, strerror(errno));
    close(control_sock_fd);
    control_sock_fd = -1;
    return -1;
  }

  /* Post-bind identity check: the path must now be the socket just
   * bound, not something swapped in during the lstat/unlink/bind
   * window. lstat() (not stat()) so a symlink swapped in at the last
   * moment is seen as a symlink rather than followed to its target. */
  if (lstat(control_sock_path, &st) != 0 || !S_ISSOCK(st.st_mode)) {
    fprintf(stderr,
            "avd: control socket path \"%s\" is not a socket after bind - refusing to serve it\n",
            control_sock_path);
    close(control_sock_fd);
    control_sock_fd = -1;
    return -1;
  }

  /* World-writable-connect, not world-writable-privileged: every verb
   * that mutates state is separately gated by the SO_PEERCRED check in
   * control_conn_main()/handle_control_line() above, so this mode is
   * what actually lets an unprivileged GUI process reach the read-only
   * verbs at all - same "gate specific commands, not the whole
   * channel" pattern as GENL_ADMIN_PERM in av/netlink_chan.c.
   *
   * Path-based chmod() is the only primitive that works here:
   * fchmod() on an AF_UNIX socket fd returns 0 but silently leaves the
   * mode unchanged (verified empirically), so "fixing" this to fchmod
   * would quietly ship a 0755 socket and lock the GUI out. The
   * check-then-chmod TOCTOU this implies (swap between the post-bind
   * lstat() above and this chmod, redirecting a root chmod onto an
   * attacker target) is closed by the parent-trust gate in
   * ensure_parent_dir(): nobody unprivileged can modify the parent,
   * so there is no one left who could stage the swap. The re-verify
   * below is the backstop - if the path is not our 0666 socket after
   * chmod, refuse to serve it rather than listen on a compromised
   * path. On mismatch nothing is unlinked: the path may now name
   * someone else's entry, and deleting that would be its own
   * vulnerability. */
  if (chmod(control_sock_path, 0666) != 0) {
    fprintf(stderr,
            "avd: chmod of control socket \"%s\" failed: %s - unprivileged "
            "clients (e.g. the GUI) may not be able to connect\n",
            control_sock_path, strerror(errno));
    close(control_sock_fd);
    control_sock_fd = -1;
    return -1;
  }
  if (lstat(control_sock_path, &st) != 0 || !S_ISSOCK(st.st_mode) ||
      (st.st_mode & 0777) != 0666) {
    fprintf(stderr,
            "avd: control socket path \"%s\" is not our 0666 socket after chmod - refusing to serve it\n",
            control_sock_path);
    close(control_sock_fd);
    control_sock_fd = -1;
    return -1;
  }

  if (listen(control_sock_fd, 16) != 0) {
    fprintf(stderr, "avd: control socket listen() failed: %s\n",
            strerror(errno));
    close(control_sock_fd);
    control_sock_fd = -1;
    unlink(control_sock_path);
    return -1;
  }

  return 0;
}

/* Accept loop - one thread, spawns a short-lived detached thread per
 * connection (control_conn_main() above) since each connection handles
 * exactly one command and then closes; a full worker-pool-plus-queue
 * like the scan path's is unwarranted here; these connections are rare
 * (interactive avctl/GUI use, not a hot path) and each one is brief. */
static void *control_accept_main(void *arg) {
  (void)arg;
  avd_thread_reduce_caps("control socket");

  while (atomic_load(&running)) {
    struct control_conn_ctx *ctx;
    pthread_t tid;
    uid_t peer_uid = (uid_t)-1;
    bool have_uid;
    bool slot_reserved;
    int cfd = accept(control_sock_fd, NULL, NULL);

    if (cfd < 0) {
      if (errno == EINTR)
        continue;
      if (!atomic_load(&running))
        /* expected - see main()'s shutdown sequence, which closes
         * control_sock_fd to unblock this accept() */
        break;
      fprintf(stderr, "avd: control accept() failed: %s\n", strerror(errno));
      continue;
    }

    /* Resolved here, before the slot check, so AVD_CONTROL_MAX_CONNS_PER_UID
     * can be enforced alongside the global cap below - see
     * control_conn_main()'s comment for why this is the connection's one
     * SO_PEERCRED call rather than a second one there. have_uid false
     * (should not happen for a genuine AF_UNIX peer) means this
     * connection is exempt from the per-uid cap but still counts toward
     * the global one. */
    {
      struct ucred cred = {.pid = 0, .uid = (uid_t)-1, .gid = (gid_t)-1};
      socklen_t cred_len = sizeof(cred);

      have_uid = (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) == 0);
      if (have_uid)
        peer_uid = cred.uid;
    }

    pthread_mutex_lock(&control_conn_count_lock);
    slot_reserved = control_conn_count < AVD_CONTROL_MAX_CONNS &&
                    (!have_uid || uid_conn_reserve(peer_uid));
    if (slot_reserved)
      control_conn_count++;
    pthread_mutex_unlock(&control_conn_count_lock);

    if (!slot_reserved) {
      /* Reject outright rather than queueing - see
       * AVD_CONTROL_MAX_CONNS's/AVD_CONTROL_MAX_CONNS_PER_UID's
       * comments. A real client (avctl/GUI) gets a clear error and can
       * just retry shortly; a client trying to exhaust connections gets
       * nothing to hold onto. */
      send_err(cfd, "too many concurrent control connections - try again shortly");
      close(cfd);
      continue;
    }

    ctx = malloc(sizeof(*ctx));
    if (!ctx) {
      close(cfd);
      control_conn_release_slot(peer_uid, have_uid);
      continue;
    }
    ctx->fd = cfd;
    ctx->uid = peer_uid;
    ctx->have_uid = have_uid;

    if (pthread_create(&tid, NULL, control_conn_main, ctx) != 0) {
      close(cfd);
      free(ctx);
      control_conn_release_slot(peer_uid, have_uid);
      continue;
    }
    pthread_detach(tid);
  }

  return NULL;
}

/* Reads `env_name` as a runtime override for one of avd_scan_threads/
 * avd_scan_queue_max, validates it, and returns the value to use.
 * Rejects (falls back to `default_val`, with a loud warning) rather
 * than silently clamping an out-of-range or malformed value into
 * range - same "reject, don't quietly reinterpret" stance avctl's
 * check_field_len()/check_algo() take on oversized/malformed CLI
 * input, for the same reason: a silently-clamped value would leave an
 * operator who typo'd or miscalculated their own config believing
 * it took effect as written. Unset is the normal case (not a
 * warning) and just returns `default_val`. */
/* Boolean env switch. Deliberately strict about what counts as "on":
 * only 1/true/yes/on, case-insensitively. An unset variable, an empty
 * one, and an unrecognised value all mean off, so a typo in a unit file
 * leaves a security feature disabled and says nothing - the caller is
 * expected to make the *enabled* case loud instead, which fanexec_init()
 * does. */
static bool avd_env_flag(const char *env_name) {
  const char *v = getenv(env_name);

  if (!v || !v[0])
    return false;
  return !strcasecmp(v, "1") || !strcasecmp(v, "true") ||
         !strcasecmp(v, "yes") || !strcasecmp(v, "on");
}

/* AVD_DAEMON_SECCOMP: unset or "kill" enforces, "log" only logs. Anything
 * else is refused, like a typo in any switch that turns protection off. */
static int daemon_filter_parse_mode(const char *v, bool *log_only) {
  if (!v || !v[0] || !strcmp(v, "kill"))
    *log_only = false;
  else if (!strcmp(v, "log"))
    *log_only = true;
  else
    return -1;
  return 0;
}

/* Put the daemon's system call filter on every thread. Main thread only,
 * after its last start-up step: what only start-up needs is refused from
 * here on. */
static int daemon_filter_start(bool control_started) {
  struct df_config c = {.self_pid = getpid(),
                        .sup_pid = scanproc_sup_pid,
                        .wake_fd = -1,
                        .log_only = daemon_filter_log};

  if (control_started) {
    /* Non-blocking: with the listen backlog full, connect() would wait for
     * an accept() that may not come. Then the thread has connections to
     * accept and needs no wake-up. */
    control_wake_fd =
        socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (control_wake_fd < 0)
      return -1;
    c.wake_fd = control_wake_fd;
  }
  return df_install(&c);
}

/* Tri-state env parser for knobs whose default is not the same as off.
 * Unset and unrecognised both map to DEFAULT so the caller can pick its
 * own default behavior - the alternative would silently flip to off on
 * a typo. Recognised affirmative/negative words win over DEFAULT.
 * Only used by AVD_FANOTIFY_EXEC today; add callers rather than
 * generalising avd_env_flag() so that knob's old plain-bool callers
 * (AVD_FANOTIFY_FAIL_CLOSED, ...) keep their fail-safe default-off. */
static enum fanexec_want fanexec_parse_want(const char *v) {
  if (!v || !v[0])
    return FANEXEC_WANT_DEFAULT;
  if (!strcasecmp(v, "1") || !strcasecmp(v, "true") ||
      !strcasecmp(v, "yes") || !strcasecmp(v, "on"))
    return FANEXEC_WANT_ON;
  if (!strcasecmp(v, "0") || !strcasecmp(v, "false") ||
      !strcasecmp(v, "no") || !strcasecmp(v, "off"))
    return FANEXEC_WANT_OFF;
  return FANEXEC_WANT_DEFAULT;
}

static int parse_tunable_env(const char *env_name, int default_val,
                             int min_val, int max_val) {
  const char *val = getenv(env_name);
  char *end;
  long parsed;

  if (!val || val[0] == '\0')
    return default_val;

  errno = 0;
  parsed = strtol(val, &end, 10);
  if (errno != 0 || end == val || *end != '\0' || parsed < min_val ||
      parsed > max_val) {
    fprintf(stderr,
            "avd: %s=\"%s\" is not a valid integer in [%d, %d] - using "
            "default %d\n",
            env_name, val, min_val, max_val, default_val);
    return default_val;
  }

  return (int)parsed;
}

int main(int argc, char **argv) {
  int exit_code = 0;
  const char *rules_dir = DEFAULT_RULES_DIR;
  const char *corpus_file = DEFAULT_CORPUS_FILE;
  const char *tlsh_corpus_file = DEFAULT_TLSH_CORPUS_FILE;

  /* Under systemd stdout is a socket, which stdio block-buffers: line-buffer
   * it, so that a log line appears when it is written and is not lost if the
   * process is killed. Here, before any output and any fork(), for the rule
   * loader and the scan workers too: once stdout has been written to, glibc
   * goes on filling its old buffer (4 KiB) before the new mode counts. */
  setvbuf(stdout, NULL, _IOLBF, 0);

  if (argc > 1)
    rules_dir = argv[1];
  else if (getenv("AVD_RULES_DIR"))
    rules_dir = getenv("AVD_RULES_DIR");

  if (argc > 2)
    corpus_file = argv[2];
  else if (getenv("AVD_CORPUS_FILE"))
    corpus_file = getenv("AVD_CORPUS_FILE");

  if (argc > 3)
    quarantine_dir = argv[3];
  else if (getenv("AVD_QUARANTINE_DIR"))
    quarantine_dir = getenv("AVD_QUARANTINE_DIR");

  if (argc > 4)
    tlsh_corpus_file = argv[4];
  else if (getenv("AVD_TLSH_CORPUS_FILE"))
    tlsh_corpus_file = getenv("AVD_TLSH_CORPUS_FILE");

  if (argc > 5)
    control_sock_path = argv[5];
  else if (getenv("AVD_SOCK_PATH"))
    control_sock_path = getenv("AVD_SOCK_PATH");

  /* Fail closed on relative/empty daemon paths: both are argv/env
   * controlled, and a relative quarantine/socket path would silently
   * resolve against whatever cwd avd was started from - quarantine
   * writes or the world-visible control socket landing somewhere the
   * operator didn't mean. Absolute-path-only, same stance as
   * start_control_socket()'s own check (which re-checks the socket
   * path) and cmd_scan()'s absolute-path requirement. Deliberately no
   * expected-prefix allowlist (e.g. quarantine-must-be-under-/var/lib):
   * argv/env overrides legitimately point outside the production
   * prefixes - the test suite's throwaway dirs live under /tmp - so
   * the trusted-directory gate (ownership + no unprivileged write in
   * ensure_quarantine_dir()/ensure_parent_dir()) is what constrains
   * attacker influence instead of a prefix list that would break those
   * supported overrides. */
  if (!quarantine_dir[0] || quarantine_dir[0] != '/') {
    fprintf(stderr,
            "avd: quarantine directory must be an absolute path, got \"%s\"\n",
            quarantine_dir);
    return 1;
  }
  if (!control_sock_path[0] || control_sock_path[0] != '/') {
    fprintf(stderr,
            "avd: control socket path must be an absolute path, got \"%s\"\n",
            control_sock_path);
    return 1;
  }

  /* Env vars only, no positional argv slot - unlike rules_dir/
   * corpus_file/etc. above, these two aren't paths a packaging script
   * would want to override positionally, and adding a 6th/7th
   * positional argument here would be a much easier compatibility
   * break for existing callers (systemd unit, scripts) to trip over
   * than an opt-in env var. */
  avd_scan_threads = parse_tunable_env("AVD_SCAN_THREADS",
                                       AVD_SCAN_THREADS_DEFAULT,
                                       AVD_SCAN_THREADS_MIN,
                                       AVD_SCAN_THREADS_MAX);
  avd_scan_queue_max = parse_tunable_env("AVD_SCAN_QUEUE_MAX",
                                         AVD_SCAN_QUEUE_MAX_DEFAULT,
                                         AVD_SCAN_QUEUE_MIN,
                                         AVD_SCAN_QUEUE_MAX_MAX);
  /* Same parse_tunable_env() discipline as the pool sizes: invalid or
   * out-of-range input keeps the compiled-in default and logs why,
   * rather than silently running unbounded (0) or refusing to start.
   * A second avd instance with AVD_FANOTIFY_FAIL_CLOSED=1 and this set
   * low is how the QEMU gate case forces an incomplete scan at
   * runtime (issue #51) - see tests/qemu-boot/init.c. */
  avd_scan_timeout_secs = parse_tunable_env("AVD_SCAN_TIMEOUT_SECS",
                                            SCAN_TIMEOUT_SECS,
                                            AVD_SCAN_TIMEOUT_MIN,
                                            AVD_SCAN_TIMEOUT_MAX);
  avd_scan_procs_harden = parse_tunable_env("AVD_SCAN_PROCS_HARDEN", 0, 0, 1);
  avd_scan_procs = parse_tunable_env("AVD_SCAN_PROCS", AVD_SCAN_PROCS_DEFAULT,
                                     AVD_SCAN_PROCS_MIN, AVD_SCAN_PROCS_MAX);

  /* The fanotify exec gate (issue #2 / discussion #33 option C) - see
   * the block comment above fanexec_init(). Read here, acted on just
   * before the receive loop, so a misconfiguration is reported after
   * the rest of the daemon is known-good rather than during it.
   *
   * Tri-state, not avd_env_flag()'s plain bool: unset defaults to on so
   * the gate activates whenever AVD_FANOTIFY_MARK is set, without
   * requiring both knobs. An explicit "0"/"false"/"no"/"off" still
   * disables it (an operator can opt out), and an explicit on still
   * demands marks (fanexec_init() hard-fails without them, same as
   * before). An unrecognised value trips the same fallback as "unset"
   * so a typo in a unit file does not silently disable the feature. */
  fanexec_want = fanexec_parse_want(getenv("AVD_FANOTIFY_EXEC"));
  fanexec_enabled = (fanexec_want != FANEXEC_WANT_OFF);
  fanexec_fail_closed = avd_env_flag("AVD_FANOTIFY_FAIL_CLOSED");
  fanexec_threads = parse_tunable_env("AVD_FANOTIFY_THREADS",
                                      AVD_FANEXEC_THREADS_DEFAULT,
                                      AVD_FANEXEC_THREADS_MIN,
                                      AVD_FANEXEC_THREADS_MAX);

  printf("avd: quarantine directory: %s\n", quarantine_dir);
  printf("avd: control socket: %s\n", control_sock_path);

  start_time = time(NULL);

  /* sigaction(), not signal(): signal()'s semantics vary across libc
   * versions (restart vs EINTR, handler persistence), while sigaction()
   * pins exactly what we need - a persistent handler, and no
   * SA_RESTART so a blocking accept() EINTRs out promptly.
   *
   * No SA_RESTART is necessary but NOT sufficient for the netlink
   * receive loop, and this comment used to claim otherwise: libnl
   * retries EINTR inside its own recvmsg(), so the signal never
   * reaches nl_recvmsgs_default()'s caller no matter how the handler
   * is installed. That loop polls with a timeout for this reason -
   * see main(). The handler's job is only to set `running = 0`; what
   * guarantees anyone notices is the poll timeout. */
  {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sigint;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    if (sigaction(SIGINT, &sa, NULL) != 0 ||
        sigaction(SIGTERM, &sa, NULL) != 0) {
      fprintf(stderr, "avd: failed to install SIGINT/SIGTERM handler: %s\n",
              strerror(errno));
      return 1;
    }
  }
  /* Deliver SIGINT/SIGTERM to the main thread. All threads inherit
   * their creator's signal mask, so leaving both unblocked while
   * spawning workers lets the kernel run handle_sigint() on whichever
   * thread it picks for a process-directed signal - on that thread's
   * stack, in the middle of whatever it was doing.
   *
   * Be honest about how much this now carries: the receive loop below
   * polls on a timer, so `running = 0` set from any thread is noticed
   * within one poll interval either way. This was load-bearing before
   * that loop learned to poll - main sat inside
   * nl_recvmsgs_default(), which libnl will not let a signal
   * interrupt, so a handler that ran on any other thread was simply
   * lost - and it is now hardening: keeping delivery on one known
   * thread, and off threads mid-scan or mid-verdict.
   *
   * Blocking both here (before any pthread_create()) makes every
   * subsequently spawned thread inherit them blocked; the main thread
   * unblocks them again just before entering the receive loop. Note
   * that fanexec_init() runs AFTER that unblock and so re-blocks
   * around its own pthread_create() calls - see there. */
  {
    sigset_t block;
    int rc;
    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    /* strerror(rc): pthread_sigmask() returns the error number rather
     * than setting errno - see fanexec_init(). */
    rc = pthread_sigmask(SIG_BLOCK, &block, NULL);
    if (rc != 0) {
      fprintf(stderr, "avd: failed to block SIGINT/SIGTERM: %s\n",
              strerror(rc));
      return 1;
    }
  }
  /* Without this, any write()/send() into a control-socket connection
   * whose peer already closed (a killed avctl, the GUI navigating
   * away mid-request, a network hiccup on a remote mount of the
   * socket path, etc.) raises SIGPIPE - whose default disposition is
   * to terminate the WHOLE PROCESS, not just that connection's
   * thread. Found by testing (a harness closing many client fds while
   * avd was still mid-response killed the entire daemon, not just
   * those connections). write_all()/send_err() already treat a
   * failed write as "give up on this one response" (they check the
   * return value and just stop, no retry-forever loop), so ignoring
   * SIGPIPE here is sufficient - write()/send() then simply return -1
   * with errno EPIPE instead of raising the signal, and existing error
   * handling takes it from there. */
  {
    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigemptyset(&sa_ign.sa_mask);
    sa_ign.sa_flags = 0;
    sigaction(SIGPIPE, &sa_ign, NULL);
    /* Sent, and fatal by default, if a file is opened for writing in the
     * moment restore_setid_ok() has a lease on it. */
    sigaction(SIGIO, &sa_ign, NULL);
  }

  if (av_tlsh_selftest() != 0) {
    fprintf(stderr, "avd: TLSH self-test failed - aborting\n");
    return 1;
  }

  /* Hardened mode leaves parsing them to an unprivileged process. */
  if (avd_scan_procs_harden) {
    if (rules_load_isolated(rules_dir, corpus_file, tlsh_corpus_file) != 0) {
      fprintf(stderr, "avd: failed to load rules and corpora - aborting\n");
      return 1;
    }
  } else {
    if (load_rules(rules_dir) != 0) {
      fprintf(stderr, "avd: failed to initialize YARA - aborting\n");
      return 1;
    }

    if (load_fuzzy_corpus(corpus_file) != 0) {
      fprintf(stderr, "avd: failed to initialize fuzzy corpus - aborting\n");
      return 1;
    }

    if (load_tlsh_corpus(tlsh_corpus_file) != 0) {
      fprintf(stderr, "avd: failed to initialize TLSH corpus - aborting\n");
      return 1;
    }
  }

  if (avd_scan_procs_harden &&
      daemon_filter_parse_mode(getenv("AVD_DAEMON_SECCOMP"),
                               &daemon_filter_log) != 0) {
    fprintf(stderr, "avd: AVD_DAEMON_SECCOMP must be \"kill\" (the default) "
                    "or \"log\" - refusing to start\n");
    return 1;
  }

  /* Still no thread: check now, while refusing to start is cheap, that
   * every thread will be able to reduce its capabilities later (it needs
   * CAP_SETPCAP to shrink the bounding set, unless the service manager
   * already did). Hardened mode only. */
  if (avd_scan_procs_harden) {
    if (dc_preflight(DC_KEEP) != 0) {
      fprintf(stderr,
              "avd: AVD_SCAN_PROCS_HARDEN=1 but avd cannot reduce its own "
              "capabilities (%s): it needs CAP_SETPCAP, or a bounding set "
              "already within the ones it keeps - refusing to start\n",
              strerror(errno));
      return 1;
    }
    avd_caps_reduce = true;
  }

  /* Rules and corpora are loaded, and no thread exists yet: the only
   * point at which forking scan workers is safe (they inherit the
   * loaded state, or in hardened mode the image to load it from) and
   * before the netlink socket exists, so no worker holds it. */
  if (scanproc_init(avd_scan_procs) != 0)
    return 1;
  rules_img_release();
  if (scanproc_selftest() != 0)
    return 1;
  scanproc_exit_on_sup_lost = true;
  /* fanexec_enabled here means the gate is wanted; fanexec_init() below
   * says whether it really runs. */
  if (fanexec_enabled && fanexec_fail_closed)
    __atomic_store_n(&scanproc_sup_loss_hold, true, __ATOMIC_SEQ_CST);
  if (scanproc_respawn_start() != 0 && avd_scan_procs_harden)
    return 1;

  sock = nl_socket_alloc();
  if (!sock) {
    fprintf(stderr, "avd: nl_socket_alloc failed\n");
    return 1;
  }

  /* We receive kernel-INITIATED messages (SCAN_REQUEST), which don't
   * carry a sequence number libnl is expecting a reply to - without
   * this, libnl silently drops them as "sequence mismatch". */
  nl_socket_disable_seq_check(sock);
  nl_socket_modify_cb(sock, NL_CB_VALID, NL_CB_CUSTOM, msg_handler, NULL);

  if (genl_connect(sock) < 0) {
    fprintf(stderr, "avd: genl_connect failed - is the av module loaded?\n");
    nl_socket_free(sock);
    return 1;
  }

  family_id = genl_ctrl_resolve(sock, AV_GENL_FAMILY_NAME);
  if (family_id < 0) {
    fprintf(stderr,
            "avd: could not resolve family \"%s\" - "
            "is the av module loaded? (sudo insmod av/av.ko)\n",
            AV_GENL_FAMILY_NAME);
    nl_socket_free(sock);
    return 1;
  }

  if (register_with_kernel() < 0) {
    fprintf(stderr, "avd: failed to register with kernel module\n");
    nl_socket_free(sock);
    return 1;
  }

  printf("avd: registered with kernel module (family id %d), listening...\n",
         family_id);

  {
    /* Heap-allocated, not a stack VLA/fixed array - avd_scan_threads is
     * an operator-tunable runtime value (see parse_tunable_env()), and
     * this is the one place its size actually drives an allocation. */
    pthread_t *workers = calloc((size_t)avd_scan_threads, sizeof(*workers));
    pthread_t control_thread;
    bool control_started;
    bool startup_failed = false;
    int i, spawned = 0;

    if (!workers) {
      fprintf(stderr, "avd: could not allocate %d scan worker slots\n",
              avd_scan_threads);
      nl_socket_free(sock);
      return 1;
    }

    for (i = 0; i < avd_scan_threads; i++) {
      /* strerror(rc): pthread_create() returns the error number and
       * leaves errno alone, like the rest of the pthread_ family. */
      int rc = pthread_create(&workers[i], NULL, scan_worker_main, NULL);
      if (rc != 0) {
        fprintf(stderr, "avd: pthread_create failed for worker %d: %s\n", i,
                strerror(rc));
        break;
      }
      spawned++;
    }
    if (spawned == 0) {
      fprintf(stderr, "avd: no scan workers could be started - aborting\n");
      free(workers);
      nl_socket_free(sock);
      return 1;
    }
    if (spawned < avd_scan_threads)
      fprintf(stderr,
              "avd: only %d/%d scan workers started - continuing with "
              "reduced concurrency\n",
              spawned, avd_scan_threads);

    /* Not fatal if this fails (permissions, read-only /run, etc.) -
     * the daemon's actual job (kernel-triggered scanning) doesn't
     * depend on it, so avd degrades to "no GUI/avctl management path"
     * rather than refusing to start entirely. */
    control_started = (start_control_socket() == 0);
    if (control_started) {
      int rc = pthread_create(&control_thread, NULL, control_accept_main, NULL);
      if (rc != 0) {
        fprintf(stderr, "avd: pthread_create failed for control socket: %s\n",
                strerror(rc));
        close(control_sock_fd);
        control_sock_fd = -1;
        unlink(control_sock_path);
        control_started = false;
      }
    } else {
      fprintf(stderr,
              "avd: control socket unavailable - avctl/GUI management "
              "commands will not work, kernel-triggered scanning is "
              "unaffected\n");
    }

    /* Main thread only: unblock the termination signals blocked above
     * so they are delivered here - the thread that drives shutdown -
     * rather than on a worker or control thread, on whose stack we do
     * not want a handler running. (Delivery elsewhere is no longer a
     * hang: the receive loop polls `running` on a timer because libnl
     * will not let a signal interrupt nl_recvmsgs_default() at all.)
     * Workers and the control accept thread (plus every per-connection
     * thread it spawns) keep the inherited blocked mask for the life
     * of the process. On the unlikely pthread_sigmask() failure, abort
     * startup rather than run with undeliverable termination
     * signals. */
    {
      sigset_t unblock;
      sigemptyset(&unblock);
      sigaddset(&unblock, SIGINT);
      sigaddset(&unblock, SIGTERM);
      int unblock_err = pthread_sigmask(SIG_UNBLOCK, &unblock, NULL);
      if (unblock_err != 0) {
        fprintf(stderr, "avd: failed to unblock SIGINT/SIGTERM in main: %s\n",
                strerror(unblock_err));
        pthread_mutex_lock(&queue_lock);
        shutting_down = true;
        pthread_cond_broadcast(&queue_not_empty);
        pthread_cond_broadcast(&queue_not_full);
        pthread_mutex_unlock(&queue_lock);
        for (i = 0; i < spawned; i++)
          pthread_join(workers[i], NULL);
        if (control_started) {
          /* Same self-connect wake-up as the normal shutdown path
           * below: joining the accept thread without it hangs. */
          int wake_fd = socket(AF_UNIX, SOCK_STREAM, 0);

          if (wake_fd >= 0) {
            struct sockaddr_un wake_addr;

            memset(&wake_addr, 0, sizeof(wake_addr));
            wake_addr.sun_family = AF_UNIX;
            snprintf(wake_addr.sun_path, sizeof(wake_addr.sun_path), "%s",
                     control_sock_path);
            connect(wake_fd, (struct sockaddr *)&wake_addr,
                    sizeof(wake_addr));
            close(wake_fd);
          }
          pthread_join(control_thread, NULL);
          close(control_sock_fd);
          control_sock_fd = -1;
          unlink(control_sock_path);
        }
        free(workers);
        nl_socket_free(sock);
        return 1;
      }
    }

    /* Last thing before the receive loop: everything else is up, so a
     * failure here unwinds through the ordinary shutdown path below
     * instead of needing its own copy of it. fanexec_init() returns 0
     * when the gate is simply switched off. */
    if (fanexec_init() != 0) {
      fprintf(stderr,
              "avd: fanotify exec gate was requested but could not be "
              "started - shutting down rather than running unprotected\n");
      startup_failed = true;
      atomic_store(&running, 0);
    } else if (fanexec_fd < 0 &&
               __atomic_load_n(&scanproc_sup_loss_hold, __ATOMIC_SEQ_CST)) {
      scanproc_sup_loss_release();
    }

    /* fanexec_init() was the main thread's last privileged step
     * (fanotify_init() and its marks need CAP_SYS_ADMIN); every other
     * thread reduced itself when it started. From here the whole daemon
     * holds DC_KEEP at most. A failure stops avd like a failed start. */
    if (avd_caps_reduce && atomic_load(&running)) {
      if (dc_apply(DC_KEEP) != 0) {
        fprintf(stderr,
                "avd: could not reduce the main thread's capabilities: %s - "
                "shutting down rather than run with full root\n",
                strerror(errno));
        startup_failed = true;
        atomic_store(&running, 0);
      } else {
        printf("avd: capabilities reduced to 0x%llx (hardened mode)\n",
               (unsigned long long)DC_KEEP);
      }
    }

    /* Start-up is over, so the filter goes on now. It covers every thread,
     * also the ones already running; those are past their own start-up too,
     * or still in dc_apply(), which the filter allows. */
    if (avd_caps_reduce && atomic_load(&running)) {
      if (daemon_filter_start(control_started) != 0) {
        fprintf(stderr,
                "avd: could not install the daemon's system call filter: %s - "
                "shutting down rather than run without it\n",
                strerror(errno));
        startup_failed = true;
        atomic_store(&running, 0);
      } else {
        printf("avd: system call filter on in the daemon (%s)\n",
               daemon_filter_log ? "log only, AVD_DAEMON_SECCOMP=log"
                                 : "enforcing");
      }
    }

    /* poll() first, then receive. nl_recvmsgs_default() cannot be
     * relied on to return when a signal arrives: libnl retries EINTR
     * inside its own recvmsg() (verified against libnl 3.12.0 - a
     * SIGALRM during nl_recvmsgs_default() never brought it back),
     * so a handler that sets `running = 0` has no way to wake this
     * loop. avd would then sit in recvmsg until the NEXT netlink
     * message happened to arrive, which on a quiet system is never.
     *
     * With the exec gate on, that is not merely a slow shutdown: the
     * mount stays marked while avd refuses to exit, so every exec on
     * it stays suspended. Caught by the #48 QEMU case, which SIGTERMs
     * a live gate and waits for the exit.
     *
     * Polling the fd with a timeout re-checks `running` on a timer,
     * the same shape the fanotify responders already use.
     *
     * The poll() alone is not enough, which is why the socket is also
     * made non-blocking just below (#100). POLLIN promises that *one*
     * read will not block - but libnl reads as many times as the
     * message tells it to: a header flagged NLM_F_MULTI sends
     * nl_recvmsgs_default() back to the socket for the rest of the
     * multipart until it sees NLMSG_DONE. A peer that sends the first
     * fragment and never terminates it therefore parks this thread in
     * libnl's second, unpromised recvmsg() - the EINTR-retrying one -
     * and `running` stops being read at all. Our own msg_handler()
     * rejecting the fragment (non-kernel portid) does not end the
     * multipart: libnl is waiting on the wire, not on the callback.
     *
     * Non-blocking, that second read returns EAGAIN, libnl gives up on
     * the unfinished multipart with -NLE_AGAIN, and the loop is back
     * at poll() with `running` observable again. Unicasting to avd's
     * portid needs CAP_NET_ADMIN (netlink_allowed(), and only
     * NETLINK_USERSOCK carries NL_CFG_F_NONROOT_SEND - NETLINK_GENERIC
     * does not), so reaching this takes a privileged or buggy peer
     * rather than any local user. A hang only root can trigger is
     * still a hang worth closing: with the exec gate on it wedges
     * every exec on a marked mount, per the paragraph above.
     *
     * The send path grows the EAGAIN handling the previous version of
     * this comment wanted to avoid: see send_verdict(). Only sends
     * after this point are affected - register_with_kernel() above
     * and genl_ctrl_resolve()'s reply both ran while the socket was
     * still blocking, which is why the switch happens here and not at
     * nl_socket_alloc() time. */
    if (nl_socket_set_nonblocking(sock) < 0)
      fprintf(stderr,
              "avd: could not make the netlink socket non-blocking - an "
              "unterminated multipart message can delay shutdown\n");

    while (atomic_load(&running)) {
      struct pollfd nlpfd = {
          .fd = nl_socket_get_fd(sock), .events = POLLIN, .revents = 0};
      int pret = poll(&nlpfd, 1, AVD_NL_POLL_MS);
      int ret;

      if (pret < 0) {
        if (errno == EINTR)
          continue;
        fprintf(stderr, "avd: poll on the netlink socket failed: %s\n",
                strerror(errno));
        break;
      }
      if (pret == 0)
        continue; /* timeout - re-check `running` */

      ret = nl_recvmsgs_default(sock);
      /* -NLE_AGAIN is the non-blocking socket doing its job: either a
       * raced read (nothing left by the time libnl asked) or the
       * abandoned multipart described above. Neither is an error, and
       * treating it as one would turn the fix into a different exit. */
      if (ret < 0 && ret != -NLE_INTR && ret != -NLE_AGAIN) {
        fprintf(stderr, "avd: nl_recvmsgs_default error: %s\n",
                nl_geterror(ret));
        break;
      }
    }

    /* The loop can also exit on its own (a poll() or libnl error
     * above) with `running` still 1, and control_accept_main() reads
     * it to decide whether its next accept() is real work or the
     * shutdown wake-up connection made below. Left at 1, that thread
     * takes the wake-up as a real connection, loops back into
     * accept() and the join further down never returns. */
    atomic_store(&running, 0);

    printf("avd: shutting down, draining %zu queued scan(s)...\n", queue_len);
    pthread_mutex_lock(&queue_lock);
    shutting_down = true;
    pthread_cond_broadcast(&queue_not_empty);
    pthread_cond_broadcast(&queue_not_full);
    pthread_mutex_unlock(&queue_lock);

    for (i = 0; i < spawned; i++)
      pthread_join(workers[i], NULL);

    /* After `shutting_down` is set (the responder threads poll for it)
     * and after the scan workers are joined, since a responder can be
     * parked in the same perform_scan() path they are. */
    fanexec_stop();

    if (control_started) {
      /* Closing control_sock_fd out from under control_accept_main()'s
       * blocked accept() call does NOT reliably unblock it - verified
       * empirically while testing this (see
       * tests/test_avd_socket.sh's comment): unlike a blocking read()
       * on a pipe, another thread closing an fd out from under a
       * thread already parked in accept() on it is not guaranteed by
       * POSIX to interrupt that call, and in practice it just hangs.
       * The reliable fix is the classic self-pipe trick adapted to a
       * listening socket: connect to our own control socket to hand
       * accept() a real (if pointless) connection, which wakes the
       * loop up so it can observe `running == 0` and exit on its own.
       * That dummy connection gets a short-lived handler thread
       * spawned for it like any other (control_conn_main() below,
       * reading an empty line from a peer that's already gone -
       * harmless), which is fine since this only happens once, at
       * shutdown. Hardened mode made the socket before its filter,
       * which refuses socket(). */
      {
        int wake_fd = control_wake_fd >= 0 ? control_wake_fd
                                           : socket(AF_UNIX, SOCK_STREAM, 0);

        if (wake_fd >= 0) {
          struct sockaddr_un wake_addr;

          memset(&wake_addr, 0, sizeof(wake_addr));
          wake_addr.sun_family = AF_UNIX;
          snprintf(wake_addr.sun_path, sizeof(wake_addr.sun_path), "%s",
                   control_sock_path);
          connect(wake_fd, (struct sockaddr *)&wake_addr, sizeof(wake_addr));
          close(wake_fd);
        }
      }
      pthread_join(control_thread, NULL);
      close(control_sock_fd);
      control_sock_fd = -1;
      unlink(control_sock_path);
    }
    ctl_scan_close_and_drain();
    scanproc_shutdown();
    free(workers);
    /* fanexec_aborted counts as a failed run for the same reason
     * startup_failed does: the gate was asked for and did not run. So does
     * a hardened pool that lost its supervisor: exit 1 is what makes
     * Restart=on-failure start avd, and with it a supervisor, again. */
    exit_code = (startup_failed || fanexec_aborted || scanproc_sup_lost) ? 1 : 0;
  }

  nl_socket_free(sock);
  if (compiled_rules)
    yr_rules_destroy(compiled_rules);
  yr_finalize();
  free(fuzzy_corpus);
  free(tlsh_corpus);
  return exit_code;
}
