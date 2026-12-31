/*
 * avctl - userspace CLI for /proc/kernel_av_signatures,
 * /proc/kernel_av_trusted, /proc/kernel_av_protected,
 * /proc/kernel_av_sensitive, and /proc/kernel_av_daemon_policy.
 *
 * Usage:
 *   avctl add <md5|sha1|sha256> <hex> <name>
 *   avctl del <md5|sha1|sha256> <hex>
 *   avctl list
 *   avctl trust add <sha256-hex> <name>
 *   avctl trust del <sha256-hex>
 *   avctl trust list
 *   avctl protect add <absolute-path>
 *   avctl protect del <absolute-path>
 *   avctl protect list
 *   avctl sensitive add <substring|prefix|file|log-prefix>
 *                       <absolute-path>
 *   avctl sensitive del <absolute-path>
 *   avctl sensitive list
 *   avctl policy get
 *   avctl policy set <fail-open|fail-closed>
 *   avctl save <file>
 *   avctl load <file>
 *   avctl scan <absolute-path>
 *   avctl quarantine list
 *   avctl quarantine restore <id>
 *   avctl quarantine delete <id>
 *
 * The five /proc-backed groups above (sig/trust/protect/sensitive/
 * policy) talk directly to the av kernel module, same as always.
 * scan/quarantine are different: they talk to avd's control socket
 * instead (see docs/avd-socket-protocol.md) - avd, not the kernel
 * module, is what runs YARA/fuzzy/TLSH scanning and owns the
 * quarantine directory. `avd` must be running for these three
 * commands; the /proc-backed ones only need the kernel module loaded,
 * independent of avd.
 *
 * This is a plain userspace program (built with the host's regular gcc,
 * NOT the kernel headers/toolchain - see Makefile in this directory).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>

/* Shared percent-escape helpers with avd (the emit side). Relative
 * include, not -I: this translation unit builds with a bare
 * `$(CC) -o avctl avctl.c` (see Makefile), and the pre-commit hook's
 * `gcc -fsyntax-only` likewise passes no -I flags. */
#include "../avd/wire_escape.h"

#define PROC_PATH "/proc/kernel_av_signatures"
#define TRUST_PROC_PATH "/proc/kernel_av_trusted"
#define PROTECTED_PROC_PATH "/proc/kernel_av_protected"
#define SENSITIVE_PROC_PATH "/proc/kernel_av_sensitive"
/* Read-only sibling of SENSITIVE_PROC_PATH that lists the kernel's
 * compile-time default set in the same `<kind> <path>\n` shape - used
 * by do_save() to detect default entries an operator has deleted and
 * emit replayable `sensitive del` lines for them, which otherwise
 * silently resurrect on the next module reload because
 * sensitive_seed_defaults() reseeds unconditionally (closes #86). */
#define SENSITIVE_DEFAULTS_PROC_PATH "/proc/kernel_av_sensitive_defaults"
#define POLICY_PROC_PATH "/proc/kernel_av_daemon_policy"

/* Matches avd's own DEFAULT_CONTROL_SOCK_PATH (userspace/avd/avd.c) -
 * not shared via a header since the two sides only need to agree on
 * the plain-text wire protocol (docs/avd-socket-protocol.md), not on
 * any C struct. Override with AVD_SOCK_PATH, same env var avd itself
 * accepts, for tests/non-default installs. */
#define CONTROL_SOCK_PATH_DEFAULT "/run/avd/control.sock"

/* Mirrors avd's own AVD_CONTROL_RECV_TIMEOUT_SECS (userspace/avd/avd.c)
 * and the GUI's SOCKET_TIMEOUT_SECS (userspace/av-gui/av_gui/avd_client.py):
 * without a client-side timeout here, avctl blocks forever if avd accepts
 * the connection but then hangs (or is wedged) before writing a response.
 * The daemon-side SO_RCVTIMEO/SO_SNDTIMEO it already sets only bounds its
 * own accepted fd, not a client stuck in read() waiting for a reply. */
#define AVCTL_CONTROL_TIMEOUT_SECS 5

/* Slow-verb budget for commands whose daemon-side work is not immediate:
 * cmd_scan() runs the whole scan synchronously (SHA-256 + fuzzy/TLSH +
 * up to SCAN_TIMEOUT_SECS=10s of YARA alone) before writing a single
 * reply byte, and QUARANTINE RESTORE/DELETE copy file data - a uniform
 * 5s timeout would abort legitimate slow scans (the same class of bug
 * that once forced DAEMON_TIMEOUT_MS 2000 -> 12000 in av/main.c, since
 * avd's 10s YARA budget never fit inside the old 2s kernel wait). 30s
 * keeps the worst case bounded while leaving headroom over the 10s YARA
 * budget plus large-file hashing time (which has no size cap yet -
 * see issue #3). The GUI needs no equivalent: it only sends fast
 * read-only verbs directly (SCAN/privileged verbs go through
 * pkexec_helper.py + avctl, i.e. this exact path). */
#define AVCTL_CONTROL_SLOW_TIMEOUT_SECS 30

/* Defense-in-depth cap on a single control-socket response (issue #5):
 * avd only ever sends a bounded, small reply (a handful of KB at most for
 * e.g. VERDICTS RECENT), and avctl already fully trusts the root-owned
 * daemon on the other end, so this is not a security boundary - just a
 * backstop so a buggy/compromised avd cannot make this CLI grow its heap
 * without bound via the cap-doubling loop in control_request(). 16MB is
 * orders of magnitude above any legitimate response. Counts actual
 * response payload bytes: a response of exactly this size is accepted. */
#define AVCTL_MAX_RESPONSE_BYTES (16 * 1024 * 1024)

/* Must match the kernel side's own field-width limits: AV_HASH_HEX_MAXLEN
 * (av/sigtable.h) / SHA256_HEX_LEN (av/behavior.c) for hashes, and
 * AV_SIG_NAME_LEN-1 (av/sigtable.h) / TRUST_NAME_LEN-1 (av/behavior.c)
 * for names - i.e. sig_proc_write()'s and trust_proc_write()'s
 * "%64s %63[^\n]" sscanf() field widths. Not #include'd directly (those
 * are kernel-only headers pulling in <linux/types.h>) - mirrored here
 * as the userspace-side half of the same contract. Checking the total
 * formatted `cmd` buffer against sizeof(cmd) (as every command below
 * already does) catches an oversized WRITE, but not an oversized
 * INDIVIDUAL FIELD that still fits in cmd[] - the kernel's sscanf()
 * would silently truncate/misparse that field instead of avctl's own
 * snprintf(), so it has to be rejected here first. */
#define AVCTL_HASH_HEX_MAXLEN 64
#define AVCTL_NAME_MAXLEN 63

/* Rejects (rather than lets the kernel's own %Ns/%N[^\n] sscanf()
 * silently truncate) a hash/name/etc. field that's longer than the
 * kernel-side parser will actually accept, or that contains an
 * embedded newline. The newline case is its own kind of truncation:
 * the kernel's "%63[^\n]" name field stops at the first '\n' even when
 * the whole field is well under the length limit, so e.g. a name of
 * "first\nsecond" (under 63 bytes total) would sail through a
 * length-only check, get stored as just "first" on the kernel side,
 * yet still have avctl's own confirmation message echo back the full,
 * un-truncated caller-supplied string. */
static int check_field_len(const char *label, const char *s, size_t max)
{
    size_t len = strlen(s);

    if (strchr(s, '\n')) {
        fprintf(stderr, "avctl: %s must not contain a newline\n", label);
        return -1;
    }
    if (len > max) {
        fprintf(stderr, "avctl: %s too long (%zu bytes, max %zu)\n", label,
                len, max);
        return -1;
    }
    return 0;
}

/* Rejects anything that isn't exactly one of the three algorithm names
 * parse_algo() (av/sigtable.c) accepts, case-insensitively - not just
 * for the obvious "typo'd algorithm name" case, but because this is
 * also what stops a crafted algo argument containing embedded
 * whitespace (e.g. "sha256 <a second, attacker-chosen hash>") from
 * shifting sig_proc_write()'s "%7s %7s %64s %63[^\n]" field boundaries
 * and getting a different hash stored than the one avctl's own
 * confirmation message prints. None of the three real algorithm names
 * contain whitespace, so this check alone also closes that off. */
static int check_algo(const char *algo)
{
    if (strcasecmp(algo, "md5") && strcasecmp(algo, "sha1") &&
        strcasecmp(algo, "sha256")) {
        fprintf(stderr,
                "avctl: unknown algorithm \"%s\" (expected md5, sha1, or sha256)\n",
                algo);
        return -1;
    }
    return 0;
}

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage:\n"
        "  %s add <md5|sha1|sha256> <hex> <name>\n"
        "  %s del <md5|sha1|sha256> <hex>\n"
        "  %s list\n"
        "  %s trust add <sha256-hex> <name>\n"
        "  %s trust del <sha256-hex>\n"
        "  %s trust list\n"
        "  %s protect add <absolute-path>\n"
        "  %s protect del <absolute-path>\n"
        "  %s protect list\n"
        "  %s sensitive add <substring|prefix|file|log-prefix> <absolute-path>\n"
        "  %s sensitive del <absolute-path>\n"
        "  %s sensitive list\n"
        "  %s policy get\n"
        "  %s policy set <fail-open|fail-closed>\n"
        "  %s save <file|->\n"
        "  %s load <file>\n"
        "  %s scan <absolute-path>\n"
        "  %s quarantine list\n"
        "  %s quarantine restore <id>\n"
        "  %s quarantine delete <id>\n",
        prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog,
        prog, prog, prog, prog, prog, prog, prog, prog, prog);
}

/* Every /proc read below goes through here so the failure hint names
 * the actual failure mode. Since #32 the IOC entries (signatures,
 * trusted, protected) are 0600 owner-only reads, so an unprivileged
 * `list`/`save` fails with EACCES on a healthy, loaded module - the
 * old unconditional "is the module loaded?" hint then sends the
 * operator down the wrong path (re-running insmod fixes nothing).
 * errno is captured before fprintf, which is allowed to clobber it. */
static FILE *open_proc_read(const char *path)
{
    FILE *f = fopen(path, "r");

    if (!f) {
        int err = errno;

        if (err == EACCES)
            fprintf(stderr,
                    "avctl: could not open %s: %s\n"
                    "(these entries are readable only by root; re-run as root)\n",
                    path, strerror(err));
        else
            fprintf(stderr,
                    "avctl: could not open %s: %s\n"
                    "(is the av module loaded? try: sudo insmod av.ko)\n",
                    path, strerror(err));
    }
    return f;
}

static int do_list_generic(const char *path, const char *header_algo)
{
    FILE *f = open_proc_read(path);
    char line[512];

    if (!f)
        return 1;

    if (header_algo) {
        printf("%-8s %-64s %s\n", header_algo, "HASH", "NAME");
        while (fgets(line, sizeof(line), f)) {
            char algo[8], hex[65], name[128];
            if (sscanf(line, "%7s %64s %127[^\n]", algo, hex, name) == 3)
                printf("%-8s %-64s %s\n", algo, hex, name);
        }
    } else {
        printf("%-64s %s\n", "SHA256", "NAME");
        while (fgets(line, sizeof(line), f)) {
            char hex[65], name[128];
            if (sscanf(line, "%64s %127[^\n]", hex, name) == 2)
                printf("%-64s %s\n", hex, name);
        }
    }
    fclose(f);
    return 0;
}

static int do_list(void)
{
    return do_list_generic(PROC_PATH, "ALGO");
}

static int do_trust_list(void)
{
    return do_list_generic(TRUST_PROC_PATH, NULL);
}

/* Not do_list_generic(): the protected-path list is one path per
 * line, not hash/name pairs. */
static int do_protect_list(void)
{
    FILE *f = open_proc_read(PROTECTED_PROC_PATH);
    char line[PATH_MAX + 8];

    if (!f)
        return 1;

    printf("PROTECTED PATH\n");
    while (fgets(line, sizeof(line), f)) {
        size_t len = strlen(line);
        if (len > 0 && line[len - 1] == '\n')
            line[len - 1] = '\0';
        if (line[0])
            printf("%s\n", line);
    }
    fclose(f);
    return 0;
}

/* Not do_list_generic(): the sensitive-path list emits one
 * "<kind> <path>" pair per line, not a hash/name pair or a bare
 * path - see sensitive_proc_show() in av/behavior.c. Parses `kind`
 * off the front rather than dumping the whole line, so the header
 * lines up as two columns instead of relying on the kernel-side
 * format's own spacing. */
static int do_sensitive_list(void)
{
    FILE *f = open_proc_read(SENSITIVE_PROC_PATH);
    char line[PATH_MAX + 32];

    if (!f)
        return 1;

    printf("%-10s %s\n", "KIND", "PATH");
    while (fgets(line, sizeof(line), f)) {
        char kind[16];
        char path[PATH_MAX + 8];

        /* "%15s %<PATH_MAX+7>[^\n]": kind bounded to 15 chars, path
         * takes the rest of the line up to the newline. A kernel-
         * side entry with kind or path longer than these limits is
         * silently dropped from the display rather than falsely
         * printed - the kernel /proc writers reject those at write
         * time (see av_behavior_sensitive_add()'s SENSITIVE_PATH_LEN
         * check), so a live entry that exceeds them here would only
         * come from an intentional kernel misbehavior we're not
         * going to speculatively pretty-print. */
        if (sscanf(line, "%15s %4103[^\n]", kind, path) == 2)
            printf("%-10s %s\n", kind, path);
    }
    fclose(f);
    return 0;
}

/* Retries on EINTR and short writes - same contract as avd's write_all()
 * on the other side of this protocol. Returns 0 once every byte of `buf`
 * has been written, -1 (errno set) on a real write failure. */
static int write_all(int fd, const void *buf, size_t len)
{
    const char *p = buf;
    size_t off = 0;

    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/* Same EINTR-retry contract as write_all(), but for the /proc command
 * files rather than the control socket: protected_proc_write() (and
 * its sig_proc_write()/trust_proc_write() siblings) reject any write
 * that lands at a nonzero *ppos, since a genuine continuation of an
 * earlier call is never a complete, standalone command on its own.
 * write_all()'s buf+off retry would resubmit the remainder at exactly
 * that nonzero offset and get -EINVAL back, so a short write here must
 * be treated as a hard failure instead of something to resume - retry
 * only the EINTR case, where nothing was consumed and *ppos is still
 * 0. A write() returning 0 is likewise a failure, not something to
 * spin on: it can't be represented as errno and the *ppos it would
 * leave behind is unclear. */
static int write_all_or_fail(int fd, const void *buf, size_t len)
{
    ssize_t n;

    for (;;) {
        n = write(fd, buf, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        break;
    }

    if ((size_t)n != len) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static int write_command_to(const char *path, const char *cmd)
{
    int fd = open(path, O_WRONLY);
    ssize_t written;
    int saved_errno;
    size_t cmd_len;
    char *buf;

    if (fd < 0) {
        saved_errno = errno;
        if (saved_errno == EACCES || saved_errno == EPERM)
            fprintf(stderr, "avctl: could not open %s: %s\n"
                            "(kernel state is writable only by root; re-run as root)\n",
                    path, strerror(saved_errno));
        else
            fprintf(stderr, "avctl: could not open %s: %s\n"
                            "(is the av module loaded? try: sudo insmod av.ko)\n",
                    path, strerror(saved_errno));
        return -saved_errno;
    }

    /* Kernel-side proc write handlers require a trailing newline as an
     * explicit "this is a complete, non-truncated command" marker (see
     * protected_proc_write()'s comment in av/behavior.c) - build ONE
     * buffer with it appended and issue a SINGLE write() for the
     * whole thing, rather than a second write() call for just "\n"
     * afterward, which would itself land at a nonzero file offset and
     * get rejected as an unexpected continuation of the first. */
    cmd_len = strlen(cmd);
    buf = malloc(cmd_len + 2);
    if (!buf) {
        close(fd);
        fprintf(stderr, "avctl: out of memory\n");
        return -ENOMEM;
    }
    memcpy(buf, cmd, cmd_len);
    buf[cmd_len] = '\n';
    buf[cmd_len + 1] = '\0';

    written = write_all_or_fail(fd, buf, cmd_len + 1);
    saved_errno = errno; /* capture before close()/free() can touch it */
    free(buf);
    close(fd);

    if (written < 0) {
        fprintf(stderr, "avctl: write failed: %s\n"
                         "(need sudo? malformed hash/algo?)\n", strerror(saved_errno));
        return -saved_errno;
    }

    return 0;
}

static int write_command(const char *cmd)
{
    return write_command_to(PROC_PATH, cmd);
}

/* save/load: /proc/kernel_av_signatures, /proc/kernel_av_trusted, and
 * /proc/kernel_av_daemon_policy are all in-memory kernel state with no
 * persistence of their own - everything resets to its default on
 * `rmmod` (the policy specifically always comes back up as fail-open,
 * regardless of what it was set to before unload). save dumps all
 * four into one file as replayable write-commands (not the
 * pretty-printed list() format); load replays them. A "sig ",
 * "trust ", "protect ", or "policy " line prefix says which /proc
 * file each line targets; the rest of the line is passed through
 * VERBATIM as the write() payload, so names/paths containing spaces
 * round-trip correctly (the underlying /proc write handlers already
 * treat everything after the hash/command as the rest-of-line value -
 * see sig_proc_write()/trust_proc_write()/protected_proc_write()/
 * daemon_policy_proc_write() in the kernel module). Line buffer sized
 * for PATH_MAX (protected-path entries can be much longer than a
 * sha256 signature/name line).
 *
 * Written to a `path.tmp` temp file first, then rename()'d into place
 * only once every write and both fclose()s have succeeded - a plain
 * fopen(path, "w") would let a mid-dump failure (disk full, a /proc
 * read that goes away) leave a truncated file at `path` with a "success"
 * exit code indistinguishable from a real, complete snapshot. That
 * distinction matters beyond this file: scripts/av-reload.sh trusts
 * do_save()'s exit code alone to decide whether it's safe to rmmod.
 *
 * path == "-": writes the same replayable line format straight to
 * stdout instead of a file - used by callers that want machine-
 * parseable current state without a throwaway save file (the GUI's
 * periodic refresh of signatures/trust/protected/policy runs plain
 * `avctl save -` as root - the IOC entries have been 0600
 * owner-only reads since #32, so an unprivileged refresh fails here
 * with EACCES and the permission hint from open_proc_read() - see
 * docs/avd-socket-protocol.md's note on why this reuses save's
 * existing format rather than adding a second read protocol). No
 * atomic tmp-file+rename dance in this mode: that exists to protect an
 * ON-DISK snapshot from a mid-write failure leaving a truncated-but-
 * "successful" file at `path` (see above) - a pipe has no such
 * leftover-corrupt-file failure mode to protect against. The summary
 * line goes to stderr instead of stdout in this mode, so stdout stays
 * pure, directly-parseable data for the caller. */
/* Pinned save destination: the parent directory held open from a
 * no-follow component walk, so an attacker-controlled intermediate
 * symlink - and any post-validation swap of any ancestor - cannot
 * redirect the tmp create, the identity rechecks, the cleanup, or the
 * final rename. Every one of those goes through parent_fd + basename
 * and never re-resolves a full path. (A path-based lstat(parent)
 * check alone cannot do this: it follows intermediate symlinks while
 * validating, then open()/rename() resolve them again, so swapping
 * the link in between redirects both.) avctl is single-threaded, so
 * nothing can fchdir us off the pinned fd mid-save. parent_fd is -1
 * when unused (stdout mode). base/tmpbase never contain '/' (split at
 * the last slash), so they cannot escape the pinned directory. */
struct save_dest {
    int parent_fd;
    char base[PATH_MAX];
    char tmpbase[PATH_MAX];
};

/* Trust policy for one directory we hold open: must be a real
 * directory owned by our euid or root, with no group/other write
 * access unless the sticky bit is set (in a sticky directory only an
 * entry's owner, the directory owner, or root can rename/remove
 * entries). `op` names the operation for error messages ("save" or
 * "load") - shared by do_save()'s destination walk and do_load()'s
 * input walk. Returns 0 if trusted, -1 (with an error already printed)
 * otherwise. */
static int save_dir_trusted_fd(int fd, const char *path, const char *op)
{
    struct stat st;
    uid_t euid = geteuid();

    if (fstat(fd, &st) != 0) {
        fprintf(stderr, "avctl: cannot stat parent directory of %s: %s\n",
                path, strerror(errno));
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        fprintf(stderr,
                "avctl: parent of %s is not a directory - refusing to %s there\n",
                path, op);
        return -1;
    }
    if (st.st_uid != euid && st.st_uid != 0) {
        fprintf(stderr,
                "avctl: parent directory of %s is owned by uid %d - refusing to %s there\n",
                path, (int)st.st_uid, op);
        return -1;
    }
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) && !(st.st_mode & S_ISVTX)) {
        fprintf(stderr,
                "avctl: parent directory of %s is writable by other users without the sticky bit - refusing to %s there\n",
                path, op);
        return -1;
    }
    return 0;
}

/* Identity a tmp name must have to still be ours: a regular file owned
 * by us with a single link (a second hardlink would let someone else
 * hold - or repoint - the name). Compared dev+ino at the call sites.
 * Returns 0 if ours, -1 otherwise. */
static int save_stat_is_ours(const struct stat *st)
{
    if (!S_ISREG(st->st_mode))
        return -1;
    if (st->st_uid != geteuid())
        return -1;
    if (st->st_nlink != 1)
        return -1;
    return 0;
}

/* Reads one tmpbase identity through the pinned parent without
 * following a trailing symlink (there shouldn't be one -
 * O_CREAT|O_EXCL|O_NOFOLLOW refuses to create through it - but the
 * rechecks below must see a symlink rather than its target if one
 * ever appears). Returns 0 on success with *st filled, -1 otherwise. */
static int save_tmp_lstat(int parent_fd, const char *tmpbase, struct stat *st)
{
    return fstatat(parent_fd, tmpbase, st, AT_SYMLINK_NOFOLLOW);
}

/* Walks the parent portion of path component by component from a
 * pinned start ("/" for absolute paths, "." otherwise), opening each
 * with O_DIRECTORY|O_NOFOLLOW so a symlinked ancestor fails closed
 * (ELOOP) instead of redirecting the walk, and trust-checking every
 * level - including the start - so an attacker-owned or
 * attacker-writable ancestor is rejected, not just a bad final
 * parent. Each openat() both validates and pins that level: once
 * held, the fd is immune to later namespace swaps, so there is no
 * check-then-use gap for intermediate components at all. ".."
 * components are safe to pass through: under pinning they resolve to
 * the real parent without ever traversing a symlink (none is ever
 * followed). Fills d (parent_fd + base + tmpbase) and returns 0,
 * or -1 (error printed, nothing held) on any failure. `op` names the
 * operation for error messages ("save" or "load") - the walk is
 * shared by do_save()'s destination and do_load()'s input. */
static int pin_save_parent(const char *path, struct save_dest *d,
                           const char *op)
{
    const char *slash = strrchr(path, '/');
    const char *parent_part;
    size_t parent_len, base_len;
    const char *p;
    size_t rem;
    int cur;

    d->parent_fd = -1;
    if (!slash) {
        parent_part = NULL;
        parent_len = 0;
        base_len = strlen(path);
        if (base_len >= sizeof(d->base))
            goto too_long;
        memcpy(d->base, path, base_len + 1);
    } else {
        parent_part = path;
        parent_len = (size_t)(slash - path);
        base_len = strlen(slash + 1);
        if (base_len >= sizeof(d->base))
            goto too_long;
        memcpy(d->base, slash + 1, base_len + 1);
    }
    if (base_len + 4 >= sizeof(d->tmpbase))
        goto too_long;
    memcpy(d->tmpbase, d->base, base_len);
    memcpy(d->tmpbase + base_len, ".tmp", 5);

    cur = open(path[0] == '/' ? "/" : ".",
               O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (cur < 0) {
        fprintf(stderr, "avctl: cannot open parent directory of %s: %s\n",
                path, strerror(errno));
        return -1;
    }
    if (save_dir_trusted_fd(cur, path, op)) {
        close(cur);
        return -1;
    }

    p = parent_part;
    rem = parent_len;
    if (path[0] == '/' && rem > 0) {
        p++;
        rem--; /* skip the leading '/' - start fd already is root */
    }
    while (rem > 0) {
        char comp[PATH_MAX];
        size_t seglen = 0;
        int next;

        while (rem > 0 && *p == '/') { /* collapse "//" */
            p++;
            rem--;
        }
        if (rem == 0)
            break; /* trailing slashes: parent is cur */
        while (seglen < rem && p[seglen] != '/')
            seglen++;
        if (seglen == 0 || seglen >= sizeof(comp)) {
            fprintf(stderr, "avctl: path too long to format\n");
            close(cur);
            return -1;
        }
        memcpy(comp, p, seglen);
        comp[seglen] = '\0';
        p += seglen;
        rem -= seglen;
        if (!strcmp(comp, "."))
            continue; /* benign - stays on the pinned fd */
        next = openat(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        if (next < 0) {
            if (errno == ELOOP || errno == ENOTDIR)
                fprintf(stderr,
                        "avctl: parent directory of %s goes through a symlink - refusing to %s there\n",
                        path, op);
            else
                fprintf(stderr,
                        "avctl: cannot open parent directory of %s: %s\n",
                        path, strerror(errno));
            close(cur);
            return -1;
        }
        if (save_dir_trusted_fd(next, path, op)) {
            close(next);
            close(cur);
            return -1;
        }
        close(cur);
        cur = next;
    }

    d->parent_fd = cur;
    return 0;

too_long:
    fprintf(stderr, "avctl: path too long to format\n");
    return -1;
}

/* save_abort() only runs after do_save() created tmpbase through the
 * pinned parent, so the unlinkat() here removes an entry of a directory
 * this process holds open - never a path re-resolved through a
 * possibly-swapped namespace. Re-checked (not just assumed): if the
 * name no longer refers to our own just-written file, it is left alone
 * rather than deleted, since it is someone else's entry by then. */
static void save_abort(FILE *out, struct save_dest *d, const char *tmp_path,
                       int to_stdout)
{
    if (!to_stdout) {
        struct stat fst, lst;
        int ours = fstat(fileno(out), &fst) == 0 &&
                   save_tmp_lstat(d->parent_fd, d->tmpbase, &lst) == 0 &&
                   fst.st_dev == lst.st_dev && fst.st_ino == lst.st_ino &&
                   save_stat_is_ours(&lst) == 0;

        fclose(out);
        if (ours)
            unlinkat(d->parent_fd, d->tmpbase, 0);
        else
            fprintf(stderr,
                    "avctl: %s was replaced during save - leaving it in place\n",
                    tmp_path);
        close(d->parent_fd);
        d->parent_fd = -1;
    }
}

static int do_save(const char *path)
{
    FILE *out;
    FILE *in;
    char line[PATH_MAX + 16];
    char tmp_path[PATH_MAX + 8];
    int sig_count = 0, trust_count = 0, protect_count = 0, sensitive_count = 0;
    int werr = 0;
    int to_stdout = !strcmp(path, "-");
    /* Identity of the tmp file captured while its stream is still open
     * (see the fsync block below): post-close checkpoints compare
     * fstatat() through the pinned parent against this. have_written
     * == 0 fails every such checkpoint closed. dest holds the pinned
     * parent fd plus basenames for every descriptor-relative operation
     * (rechecks, cleanup, rename); parent_fd is -1 in stdout mode. */
    struct stat written_st;
    int have_written = 0;
    struct save_dest dest;

    if (to_stdout) {
        out = stdout;
    } else {
        int tmp_n;
        int tmp_fd;

        dest.parent_fd = -1;
        if (strlen(path) >= PATH_MAX) {
            fprintf(stderr, "avctl: path too long (max %d bytes)\n", PATH_MAX - 1);
            return 1;
        }
        /* Display-only: every real operation below goes through the
         * pinned dest (parent_fd + tmpbase) and never resolves this
         * string, so even a hostile value here can only garble a
         * message, never redirect a syscall. Truncation still
         * rejected so the message names the real file. */
        tmp_n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
        if (tmp_n < 0 || (size_t)tmp_n >= sizeof(tmp_path)) {
            fprintf(stderr, "avctl: path too long to format\n");
            return 1;
        }

        /* Pin the parent before anything is created: the walk refuses
         * symlinked or untrusted ancestors and hands back a held-open
         * fd, so the create below cannot be redirected no matter what
         * happens to the namespace afterwards. */
        if (pin_save_parent(path, &dest, "save"))
            return 1;

        /* O_CREAT|O_EXCL|O_NOFOLLOW through the pinned parent, not
         * plain fopen(path, "w"): a predictable "<path>.tmp" name in
         * an attacker-visible directory lets a local attacker
         * pre-plant a symlink there (e.g. /tmp/state.tmp ->
         * /etc/shadow), and fopen() would follow it and clobber the
         * target as root. Relative to the pinned fd the name cannot
         * escape the validated directory at all (it contains no '/'),
         * O_NOFOLLOW refuses a trailing symlink, and O_EXCL refuses a
         * pre-existing entry - every attack shape fails closed here
         * instead. A stale regular .tmp from a previous crashed save
         * is the only legitimate EEXIST case, and refusing to silently
         * overwrite it is the safe default - the operator removes it
         * and re-runs. Mode 0600: the dump replays into kernel state,
         * so it inherits save's own umask-independent restrictiveness
         * rather than the directory default. */
        tmp_fd = openat(dest.parent_fd, dest.tmpbase,
                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (tmp_fd < 0) {
            if (errno == EEXIST)
                fprintf(stderr,
                        "avctl: refusing to overwrite existing %s "
                        "(remove it first, or check for a planted symlink): %s\n",
                        tmp_path, strerror(errno));
            else
                fprintf(stderr, "avctl: could not open %s for writing: %s\n",
                        tmp_path, strerror(errno));
            close(dest.parent_fd);
            return 1;
        }
        out = fdopen(tmp_fd, "w");
        if (!out) {
            fprintf(stderr, "avctl: could not open %s for writing: %s\n",
                    tmp_path, strerror(errno));
            close(tmp_fd);
            unlinkat(dest.parent_fd, dest.tmpbase, 0);
            close(dest.parent_fd);
            return 1;
        }

        werr |= fprintf(out, "# kernel-av state dump - replay with: avctl load %s\n", path) < 0;
    }

    in = open_proc_read(PROC_PATH);
    if (!in) {
        save_abort(out, &dest, tmp_path, to_stdout);
        return 1;
    }

    while (fgets(line, sizeof(line), in)) {
        char algo[8], hex[65], name[128];

        if (sscanf(line, "%7s %64s %127[^\n]", algo, hex, name) == 3) {
            werr |= fprintf(out, "sig add %s %s %s\n", algo, hex, name) < 0;
            sig_count++;
        }
    }
    fclose(in);

    in = open_proc_read(TRUST_PROC_PATH);
    if (!in) {
        save_abort(out, &dest, tmp_path, to_stdout);
        return 1;
    }

    while (fgets(line, sizeof(line), in)) {
        char hex[65], name[128];

        if (sscanf(line, "%64s %127[^\n]", hex, name) == 2) {
            werr |= fprintf(out, "trust add %s %s\n", hex, name) < 0;
            trust_count++;
        }
    }
    fclose(in);

    in = open_proc_read(PROTECTED_PROC_PATH);
    if (!in) {
        save_abort(out, &dest, tmp_path, to_stdout);
        return 1;
    }

    while (fgets(line, sizeof(line), in)) {
        size_t len = strlen(line);

        if (len > 0 && line[len - 1] == '\n')
            line[len - 1] = '\0';
        if (line[0]) {
            werr |= fprintf(out, "protect add %s\n", line) < 0;
            protect_count++;
        }
    }
    fclose(in);

    /* #86: diff the kernel's compile-time default set against the live
     * table and emit a `sensitive del <path>\n` for every default an
     * operator has deleted OR whose kind they have changed at runtime,
     * BEFORE emitting the add block that replays live state.
     * sensitive_seed_defaults() reseeds the full default set on every
     * module init, so without this diff a save -> module reload ->
     * load cycle silently resurrects every deleted default; and
     * because av_behavior_sensitive_add() is keyed on path alone,
     * without the kind-mismatch arm a `del <path>; add <other-kind>
     * <path>` pair would collide via -EEXIST on replay and silently
     * revert back to the default kind. Dels run first so load applies
     * the correction against the fresh (reseeded) kernel state and
     * then layers the operator's own live set on top. */
    {
        char **def_paths = NULL;
        char (*def_kinds)[16] = NULL;
        size_t n_defs = 0, cap_defs = 0;
        char (*live_kinds)[16] = NULL;
        char (*live_paths)[PATH_MAX] = NULL;
        size_t n_live = 0, cap_live = 0;
        size_t i, j;
        int sens_err = 0;

        in = open_proc_read(SENSITIVE_DEFAULTS_PROC_PATH);
        if (!in) {
            save_abort(out, &dest, tmp_path, to_stdout);
            return 1;
        }
        while (fgets(line, sizeof(line), in)) {
            char dkind[16];
            char dpath[PATH_MAX];

            /* Same `<kind> %<PATH_MAX-1>[^\n]` shape sensitive_proc_show()
             * uses for the live table - kernel-side defaults share the
             * same show helper. Kind is captured alongside path so the
             * diff below can also detect operator-driven KIND CHANGES
             * on default paths, not only straight deletions - the
             * kernel's duplicate-detect in av_behavior_sensitive_add()
             * is keyed on path alone, so without this a save -> reload
             * -> load cycle would silently revert a kind change: the
             * replayed add would hit -EEXIST against the reseeded
             * default-kind entry and get skipped. */
            if (sscanf(line, "%15s %4095[^\n]", dkind, dpath) != 2)
                continue;
            if (n_defs == cap_defs) {
                size_t grow = cap_defs ? cap_defs * 2 : 16;
                char **gp = realloc(def_paths, grow * sizeof(*def_paths));
                void *gk;

                if (!gp) {
                    sens_err = 1;
                    break;
                }
                def_paths = gp;
                gk = realloc(def_kinds, grow * sizeof(*def_kinds));
                if (!gk) {
                    sens_err = 1;
                    break;
                }
                def_kinds = gk;
                cap_defs = grow;
            }
            def_paths[n_defs] = strdup(dpath);
            if (!def_paths[n_defs]) {
                sens_err = 1;
                break;
            }
            memcpy(def_kinds[n_defs], dkind, sizeof(dkind));
            n_defs++;
        }
        fclose(in);
        if (sens_err)
            goto sens_cleanup;

        in = open_proc_read(SENSITIVE_PROC_PATH);
        if (!in) {
            sens_err = 1;
            goto sens_cleanup;
        }
        while (fgets(line, sizeof(line), in)) {
            char lkind[16];
            char lpath[PATH_MAX];

            if (sscanf(line, "%15s %4095[^\n]", lkind, lpath) != 2)
                continue;
            if (n_live == cap_live) {
                size_t grow = cap_live ? cap_live * 2 : 16;
                void *gk = realloc(live_kinds, grow * sizeof(*live_kinds));
                void *gp;

                if (!gk) {
                    sens_err = 1;
                    break;
                }
                live_kinds = gk;
                gp = realloc(live_paths, grow * sizeof(*live_paths));
                if (!gp) {
                    sens_err = 1;
                    break;
                }
                live_paths = gp;
                cap_live = grow;
            }
            memcpy(live_kinds[n_live], lkind, sizeof(lkind));
            memcpy(live_paths[n_live], lpath, sizeof(lpath));
            n_live++;
        }
        fclose(in);
        if (sens_err)
            goto sens_cleanup;

        /* Dels first: every default whose path is absent from live,
         * AND every default whose live kind differs from the default
         * kind (operator ran `del <path>` + `add <other-kind> <path>`
         * at runtime - that pair needs to replay as a del before the
         * live add can take effect, because the reseeded default and
         * the replayed add share a path and would collide via
         * -EEXIST otherwise). Both cases emit the same `del` line;
         * the add loop below then layers the live state on top.
         * O(n_defs * n_live) linear scan is fine - n_defs is a short
         * compile-time list on the kernel side. */
        for (i = 0; i < n_defs; i++) {
            size_t match = n_live;

            for (j = 0; j < n_live; j++) {
                if (!strcmp(def_paths[i], live_paths[j])) {
                    match = j;
                    break;
                }
            }
            if (match == n_live ||
                strcmp(def_kinds[i], live_kinds[match]))
                werr |= fprintf(out, "sensitive del %s\n", def_paths[i]) < 0;
        }

        /* Adds: every live entry, same shape do_load()/do_sensitive()
         * expect. Kinds come from the kernel side so we trust them as
         * printed. */
        for (i = 0; i < n_live; i++) {
            werr |= fprintf(out, "sensitive add %s %s\n",
                            live_kinds[i], live_paths[i]) < 0;
            sensitive_count++;
        }

sens_cleanup:
        for (i = 0; i < n_defs; i++)
            free(def_paths[i]);
        free(def_paths);
        free(def_kinds);
        free(live_kinds);
        free(live_paths);
        if (sens_err) {
            fprintf(stderr,
                    "avctl: could not read sensitive state for save\n");
            save_abort(out, &dest, tmp_path, to_stdout);
            return 1;
        }
    }

    in = open_proc_read(POLICY_PROC_PATH);
    if (!in) {
        save_abort(out, &dest, tmp_path, to_stdout);
        return 1;
    }

    if (fgets(line, sizeof(line), in)) {
        size_t len = strlen(line);

        if (len > 0 && line[len - 1] == '\n')
            line[len - 1] = '\0';
        if (line[0])
            werr |= fprintf(out, "policy %s\n", line) < 0;
    }
    fclose(in);

    if (to_stdout) {
        if (fflush(out) != 0)
            werr = 1;
        if (werr) {
            fprintf(stderr, "avctl: write error while saving to stdout\n");
            return 1;
        }
        fprintf(stderr,
                "saved %d signature(s), %d trusted entr%s, %d protected path%s, "
                "%d sensitive path%s, and the daemon-unavailable policy to stdout\n",
                sig_count, trust_count, trust_count == 1 ? "y" : "ies",
                protect_count, protect_count == 1 ? "" : "s",
                sensitive_count, sensitive_count == 1 ? "" : "s");
        return 0;
    }

    /* fsync before rename so a crash between close and rename can't
     * leave a zero-length .tmp that a later save would then refuse to
     * overwrite via O_EXCL - durability of the temp file itself, not
     * just error detection. Identity is captured while the stream is
     * still open so the checkpoints below can tell our file apart from
     * a replacement after close. All rechecks go through the pinned
     * parent (fstatat), never a re-resolved path. */
    if (fflush(out) != 0)
        werr = 1;
    if (fsync(fileno(out)) != 0)
        werr = 1;
    {
        struct stat fst, lst;

        if (fstat(fileno(out), &fst) != 0 ||
            save_tmp_lstat(dest.parent_fd, dest.tmpbase, &lst) != 0 ||
            fst.st_dev != lst.st_dev || fst.st_ino != lst.st_ino ||
            save_stat_is_ours(&lst) != 0) {
            fprintf(stderr,
                    "avctl: %s was replaced during save - refusing to install it\n",
                    tmp_path);
            werr = 1;
        }
    }
    if (fstat(fileno(out), &written_st) == 0)
        have_written = 1;
    if (fclose(out) != 0)
        werr = 1;

    /* Rechecks tmpbase against the captured identity through the pinned
     * parent. Returns true if it is still ours. */
    {
        struct stat lst;
        int still_ours = have_written &&
                         save_tmp_lstat(dest.parent_fd, dest.tmpbase, &lst) == 0 &&
                         lst.st_dev == written_st.st_dev &&
                         lst.st_ino == written_st.st_ino &&
                         save_stat_is_ours(&lst) == 0;

        if (werr) {
            fprintf(stderr, "avctl: write error while saving to %s\n", tmp_path);
            /* Only clean up our own file (same reasoning as save_abort):
             * after a replacement, the name is someone else's entry. */
            if (still_ours)
                unlinkat(dest.parent_fd, dest.tmpbase, 0);
            else if (have_written)
                fprintf(stderr,
                        "avctl: %s was replaced during save - leaving it in place\n",
                        tmp_path);
            else
                unlinkat(dest.parent_fd, dest.tmpbase, 0);
            close(dest.parent_fd);
            return 1;
        }

        /* Final recheck immediately before rename: descriptor-relative,
         * so there is no re-resolution window at all - the pinned fd
         * cannot be redirected by namespace swaps. */
        if (!still_ours) {
            fprintf(stderr,
                    "avctl: %s was replaced during save - refusing to rename it into place\n",
                    tmp_path);
            /* Verified-replaced means the name is someone else's entry:
             * leave it. Unverifiable (!have_written) means the fstat on
             * our own stream failed - the file is still the one we
             * created in the pinned parent, so remove it like any other
             * failed save. */
            if (have_written)
                fprintf(stderr,
                        "avctl: leaving %s in place\n", tmp_path);
            else
                unlinkat(dest.parent_fd, dest.tmpbase, 0);
            close(dest.parent_fd);
            return 1;
        }
    }

    if (renameat(dest.parent_fd, dest.tmpbase, dest.parent_fd, dest.base) != 0) {
        fprintf(stderr, "avctl: could not rename %s to %s: %s\n",
                tmp_path, path, strerror(errno));
        /* Same ownership guard as every other unlinkat here. */
        {
            struct stat lst;

            if (have_written &&
                save_tmp_lstat(dest.parent_fd, dest.tmpbase, &lst) == 0 &&
                lst.st_dev == written_st.st_dev &&
                lst.st_ino == written_st.st_ino &&
                save_stat_is_ours(&lst) == 0)
                unlinkat(dest.parent_fd, dest.tmpbase, 0);
        }
        close(dest.parent_fd);
        return 1;
    }

    /* Persist the rename itself: without a parent-dir fsync a crash
     * right here can lose the directory entry, leaving the synced tmp
     * behind (the next save then refuses with EEXIST and tells the
     * operator to remove it - recoverable, but avoidable). Best
     * effort: the data itself is already synced, so a dir-sync failure
     * only warns rather than failing the save. */
    if (fsync(dest.parent_fd) != 0)
        fprintf(stderr, "avctl: warning: could not sync parent directory of %s: %s\n",
                path, strerror(errno));
    close(dest.parent_fd);

    printf("saved %d signature(s), %d trusted entr%s, %d protected path%s, "
           "%d sensitive path%s, and the daemon-unavailable policy to %s\n",
           sig_count, trust_count, trust_count == 1 ? "y" : "ies",
           protect_count, protect_count == 1 ? "" : "s",
           sensitive_count, sensitive_count == 1 ? "" : "s", path);
    return 0;
}

/* do_load() forwards each "sig "/"trust " line's fields (`rest`, the
 * text after that prefix) straight to write_command()/
 * write_command_to() - unlike do_trust()/the top-level add/del
 * commands, it never ran them through check_field_len()/check_algo()
 * first. A load file (hand-edited, or round-tripped through something
 * other than avctl's own `save`) with an oversized hash/name hits the
 * exact same kernel-side "%64s %63[^\n]" silent-misparse risk those
 * checks exist for. Parses just enough of `rest`'s own structure to
 * apply the same checks before forwarding - protect/policy lines have
 * no hash/name/algo fields in this shape, so this only covers "sig"/
 * "trust". Field buffers here are sized well beyond
 * AVCTL_HASH_HEX_MAXLEN/AVCTL_NAME_MAXLEN on purpose: reading (and
 * then rejecting) the true full length of an oversized field, rather
 * than quietly re-truncating it at the same width the kernel would
 * have, is what makes the length check meaningful. */
static int validate_sig_or_trust_fields(const char *kind, const char *rest)
{
    char op[8], field_a[512], field_b[512];
    int n;

    if (!strcmp(kind, "sig")) {
        char algo[8];

        n = sscanf(rest, "%7s %7s %511s %511[^\n]", op, algo, field_a, field_b);
        if (n < 3)
            return 0; /* let write_command() report the real parse error */
        if (check_algo(algo))
            return -1;
        if (check_field_len("hash", field_a, AVCTL_HASH_HEX_MAXLEN))
            return -1;
        if (n == 4 && check_field_len("name", field_b, AVCTL_NAME_MAXLEN))
            return -1;
    } else {
        n = sscanf(rest, "%7s %511s %511[^\n]", op, field_a, field_b);
        if (n < 2)
            return 0;
        if (check_field_len("hash", field_a, AVCTL_HASH_HEX_MAXLEN))
            return -1;
        if (n == 3 && check_field_len("name", field_b, AVCTL_NAME_MAXLEN))
            return -1;
    }
    return 0;
}

/* Provenance gate for do_load()'s input: a load file is replayed line
 * by line into /proc as root (trust entries, protected paths, daemon
 * policy), so it must meet the same bar as do_save()'s destination -
 * a bare fopen() trusts the file purely because root pointed at it,
 * with no check that root is the one who wrote it (#61). Pins the
 * parent with pin_save_parent() (symlinked or attacker-writable
 * ancestors fail closed, same walk do_save() uses), then opens the
 * file itself through the pinned fd with O_NOFOLLOW so a trailing
 * symlink fails closed too, and requires it to be a root/euid-owned
 * regular file with no group/other write access. Returns the open fd
 * on success, -1 (error printed) otherwise. The fd names the validated
 * inode directly, so there is no check-then-use gap between this and
 * the caller's fdopen(). */
static int open_load_file(const char *path)
{
    struct save_dest dest;
    int fd, fl;
    struct stat st;
    uid_t euid = geteuid();

    if (strlen(path) >= PATH_MAX) {
        fprintf(stderr, "avctl: path too long (max %d bytes)\n", PATH_MAX - 1);
        return -1;
    }
    if (pin_save_parent(path, &dest, "load"))
        return -1;
    if (!dest.base[0]) {
        fprintf(stderr,
                "avctl: load: \"%s\" names a directory, not a load file - refusing\n",
                path);
        close(dest.parent_fd);
        return -1;
    }
    /* O_NONBLOCK so a FIFO planted at the path can't park root inside
     * openat() waiting for a writer before the S_ISREG check below ever
     * runs; O_NOCTTY so a tty named here can't become our controlling
     * terminal. O_NONBLOCK is cleared again once the inode is known to
     * be a regular file. */
    fd = openat(dest.parent_fd, dest.base,
                O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY);
    close(dest.parent_fd);
    if (fd < 0) {
        if (errno == ELOOP)
            fprintf(stderr,
                    "avctl: load: \"%s\" is a symlink - refusing to load through it\n",
                    path);
        else
            fprintf(stderr, "avctl: could not open %s: %s\n", path,
                    strerror(errno));
        return -1;
    }
    if (fstat(fd, &st) != 0) {
        fprintf(stderr, "avctl: load: cannot stat \"%s\": %s\n", path,
                strerror(errno));
        close(fd);
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr,
                "avctl: load: \"%s\" is not a regular file - refusing\n",
                path);
        close(fd);
        return -1;
    }
    fl = fcntl(fd, F_GETFL);
    if (fl < 0 || fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) != 0) {
        fprintf(stderr, "avctl: load: cannot reset flags on \"%s\": %s\n",
                path, strerror(errno));
        close(fd);
        return -1;
    }
    if (st.st_uid != euid && st.st_uid != 0) {
        fprintf(stderr,
                "avctl: load: \"%s\" is owned by uid %d - refusing to replay a file root did not write\n",
                path, (int)st.st_uid);
        close(fd);
        return -1;
    }
    if (st.st_mode & (S_IWGRP | S_IWOTH)) {
        fprintf(stderr,
                "avctl: load: \"%s\" is writable by other users - refusing to replay it (copy it to a root-owned mode-0600 file first)\n",
                path);
        close(fd);
        return -1;
    }
    return fd;
}

static int do_load(const char *path)
{
    /* Sized to the longest line do_save() can emit, which is
     * `sensitive add log-prefix <path>\n` - 25 bytes of prefix plus a
     * PATH_MAX-1 path and the newline (closes #85). The shorter
     * `sig `/`trust `/`protect `/`policy ` prefixes all fit the same
     * buffer with room to spare, and this matches SENSITIVE_WRITE_MAXLEN
     * on the kernel side so an entry the kernel is willing to accept
     * can always be read back here as one fgets() line. */
    char line[PATH_MAX + 32];
    int loaded = 0, skipped = 0, errors = 0;
    int load_fd;
    FILE *f;

    /* Validated open, not fopen(): every line below is replayed into
     * kernel/daemon state as root, so an unvalidated input - a file
     * in an attacker-writable directory, a symlinked ancestor, or a
     * group/world-writable file - would let an unprivileged user
     * author root-replayed trust/policy writes. See open_load_file(). */
    load_fd = open_load_file(path);
    if (load_fd < 0)
        return 1;
    f = fdopen(load_fd, "r");
    if (!f) {
        fprintf(stderr, "avctl: could not open %s: %s\n", path, strerror(errno));
        close(load_fd);
        return 1;
    }

    while (fgets(line, sizeof(line), f)) {
        size_t len = strlen(line);
        const char *rest;
        int ret;

        /* A line longer than sizeof(line)-1 is split by fgets() across
         * two reads. The second half would then be parsed as its own
         * command (wrong prefix -> confusing error, or worse a
         * truncated "protect /very/long/path..." accepted as a
         * different, shorter path). Detect the split by the missing
         * trailing newline: if the next char isn't EOF the line was
         * truncated, so drain the remainder and reject the whole line
         * rather than parsing either half. A final line with no
         * trailing newline reads the same way but hits EOF, which is
         * accepted as a complete line. */
        if (len > 0 && line[len - 1] != '\n') {
            int c = fgetc(f);
            if (c != EOF) {
                fprintf(stderr,
                        "avctl: load: line too long, rejected\n");
                errors++;
                while (c != '\n' && c != EOF)
                    c = fgetc(f);
                continue;
            }
        }

        if (len > 0 && line[len - 1] == '\n')
            line[--len] = '\0';
        if (line[0] == '\0' || line[0] == '#')
            continue;

        if (!strncmp(line, "sig ", 4)) {
            rest = line + 4;
            if (validate_sig_or_trust_fields("sig", rest)) {
                errors++;
                continue;
            }
            ret = write_command(rest);
        } else if (!strncmp(line, "trust ", 6)) {
            rest = line + 6;
            if (validate_sig_or_trust_fields("trust", rest)) {
                errors++;
                continue;
            }
            ret = write_command_to(TRUST_PROC_PATH, rest);
        } else if (!strncmp(line, "protect ", 8)) {
            rest = line + 8;
            ret = write_command_to(PROTECTED_PROC_PATH, rest);
        } else if (!strncmp(line, "sensitive ", 10)) {
            rest = line + 10;
            ret = write_command_to(SENSITIVE_PROC_PATH, rest);
            /* Symmetric to the -EEXIST-is-benign case below: a
             * `sensitive del <path>` whose target is already absent
             * leaves the kernel in exactly the state the load file
             * is asking for. This matters because save emits a
             * `sensitive del` for every seeded default the operator
             * pruned (see #86 and the default-walk in do_save()), so
             * replaying the same file twice - or replaying it onto
             * a module whose compiled-in defaults have since changed
             * - would otherwise count the second run's dels as
             * errors even though the resulting state matches. Scoped
             * to sensitive-del specifically rather than normalized
             * for every table: a `sig del`/`trust del`/`protect del`
             * that hits -ENOENT points at a hand-edited load file
             * out of sync with reality, and surfacing that is the
             * right default - this case only exists because save
             * itself emits del lines, which only sensitive does. */
            if (ret == -ENOENT && !strncmp(rest, "del ", 4))
                ret = -EEXIST;
        } else if (!strncmp(line, "policy ", 7)) {
            rest = line + 7;
            ret = write_command_to(POLICY_PROC_PATH, rest);
        } else {
            fprintf(stderr, "avctl: load: malformed line (expected "
                             "'sig ', 'trust ', 'protect ', 'sensitive ', "
                             "or 'policy ' prefix): %s\n",
                    line);
            errors++;
            continue;
        }

        if (ret == -EEXIST) {
            /* Expected on a re-load: the module always seeds the
             * default EICAR test signature at insmod time, so
             * replaying a save file taken after that seed will hit
             * this for that one entry specifically. Also the shape
             * the sensitive-table branch above normalizes -ENOENT
             * into for its own del lines - a del whose target is
             * already absent leaves the kernel in the state the
             * load is asking for, no different from an add whose
             * target is already present. Not a failure either way. */
            printf("already in desired state, skipping: %s\n", rest);
            skipped++;
        } else if (ret) {
            fprintf(stderr, "avctl: load: failed on line: %s\n", line);
            errors++;
        } else {
            loaded++;
        }
    }
    fclose(f);

    printf("loaded %d, skipped %d (already present), %d error%s\n",
           loaded, skipped, errors, errors == 1 ? "" : "s");

    return errors ? 1 : 0;
}

static int do_trust(int argc, char **argv)
{
    if (argc < 3) {
        usage(argv[0]);
        return 1;
    }

    if (!strcmp(argv[2], "list")) {
        return do_trust_list();
    } else if (!strcmp(argv[2], "add")) {
        char cmd[256];
        char name[192];
        size_t off = 0;
        int i, n;

        if (argc < 5) {
            usage(argv[0]);
            return 1;
        }

        if (check_field_len("hash", argv[3], AVCTL_HASH_HEX_MAXLEN))
            return 1;

        /* Join every remaining argv[] into one space-separated name
         * instead of using only argv[4] - the kernel side's
         * trust_proc_write() already parses the rest of the line as
         * the name via "%63[^\n]" (save/load round-trip multi-word
         * names fine through that same path), so an unquoted
         * multi-word name like `avctl trust add <hash> My Program`
         * was silently losing everything after the first word only
         * because avctl itself dropped it before it ever reached the
         * kernel. */
        name[0] = '\0';
        for (i = 4; i < argc && off < sizeof(name) - 1; i++) {
            int m = snprintf(name + off, sizeof(name) - off, "%s%s",
                              i > 4 ? " " : "", argv[i]);
            /* m >= remaining means snprintf() would have truncated -
             * reject rather than silently store a cut-off name (it
             * would then also silently pass the AVCTL_NAME_MAXLEN
             * check below despite the caller's real name being
             * longer). */
            if (m < 0 || (size_t)m >= sizeof(name) - off) {
                fprintf(stderr, "avctl: name too long\n");
                return 1;
            }
            off += (size_t)m;
        }

        if (check_field_len("name", name, AVCTL_NAME_MAXLEN))
            return 1;

        /* Reject rather than let snprintf() below silently truncate -
         * a truncated write would ask the kernel to trust a DIFFERENT
         * (shorter) hash than the one printed back to the caller, with
         * no error either side. Same reasoning as do_protect()'s
         * add/del length checks. */
        n = snprintf(cmd, sizeof(cmd), "add %s %s", argv[3], name);
        if (n < 0 || (size_t)n >= sizeof(cmd)) {
            fprintf(stderr, "avctl: hash/name too long to format\n");
            return 1;
        }
        if (write_command_to(TRUST_PROC_PATH, cmd))
            return 1;
        printf("trusted: %s (%s)\n", argv[3], name);
    } else if (!strcmp(argv[2], "del")) {
        char cmd[256];
        int n;

        if (argc < 4) {
            usage(argv[0]);
            return 1;
        }
        if (check_field_len("hash", argv[3], AVCTL_HASH_HEX_MAXLEN))
            return 1;
        n = snprintf(cmd, sizeof(cmd), "del %s", argv[3]);
        if (n < 0 || (size_t)n >= sizeof(cmd)) {
            fprintf(stderr, "avctl: hash too long to format\n");
            return 1;
        }
        if (write_command_to(TRUST_PROC_PATH, cmd))
            return 1;
        printf("untrusted: %s\n", argv[3]);
    } else {
        usage(argv[0]);
        return 1;
    }

    return 0;
}

static int do_protect(int argc, char **argv)
{
    if (argc < 3) {
        usage(argv[0]);
        return 1;
    }

    if (!strcmp(argv[2], "list")) {
        return do_protect_list();
    } else if (!strcmp(argv[2], "add")) {
        char cmd[PATH_MAX + 8];
        int n;

        if (argc < 4) {
            usage(argv[0]);
            return 1;
        }
        if (argv[3][0] != '/') {
            fprintf(stderr, "avctl: protect add requires an absolute path\n");
            return 1;
        }
        /* check_field_len(), not just a length check: a truncated
         * write would ask the kernel side to protect a DIFFERENT
         * (shorter) path than the one printed back to the caller with
         * no error either side, and '\n' is a legal byte in a Linux
         * filename that would truncate the same way at the kernel's
         * line-oriented proc parser - same reasoning as
         * do_quarantine_restore()'s identical check. */
        if (check_field_len("path", argv[3], PATH_MAX - 1))
            return 1;
        n = snprintf(cmd, sizeof(cmd), "add %s", argv[3]);
        if (n < 0 || (size_t)n >= sizeof(cmd)) {
            fprintf(stderr, "avctl: path too long to format\n");
            return 1;
        }
        if (write_command_to(PROTECTED_PROC_PATH, cmd))
            return 1;
        printf("protected: %s\n", argv[3]);
    } else if (!strcmp(argv[2], "del")) {
        char cmd[PATH_MAX + 8];
        int n;

        if (argc < 4) {
            usage(argv[0]);
            return 1;
        }
        /* See the "add" branch above for why this is check_field_len()
         * and not just a length check. */
        if (check_field_len("path", argv[3], PATH_MAX - 1))
            return 1;
        n = snprintf(cmd, sizeof(cmd), "del %s", argv[3]);
        if (n < 0 || (size_t)n >= sizeof(cmd)) {
            fprintf(stderr, "avctl: path too long to format\n");
            return 1;
        }
        if (write_command_to(PROTECTED_PROC_PATH, cmd))
            return 1;
        printf("unprotected: %s\n", argv[3]);
    } else {
        usage(argv[0]);
        return 1;
    }

    return 0;
}

/* Same shape as do_protect() above, plus the kind token
 * for `add` (see the AV_SENSITIVE_KIND_* comment in behavior.h
 * and sensitive_proc_write() in behavior.c). `del` doesn't need the
 * kind - a path uniquely identifies an entry across kinds, refused
 * as a duplicate at add time. */
static int do_sensitive(int argc, char **argv)
{
    if (argc < 3) {
        usage(argv[0]);
        return 1;
    }

    if (!strcmp(argv[2], "list")) {
        return do_sensitive_list();
    } else if (!strcmp(argv[2], "add")) {
        char cmd[PATH_MAX + 32];
        int n;

        if (argc < 5) {
            usage(argv[0]);
            return 1;
        }
        /* Reject the kind token here up front rather than letting
         * the kernel side answer -EINVAL: the caller gets a message
         * that names the actual mistake ("unknown kind ...") instead
         * of a bare `write: Invalid argument`. Case-insensitive to
         * match the kernel side's own strcasecmp() acceptance. */
        if (strcasecmp(argv[3], "substring") &&
            strcasecmp(argv[3], "prefix") &&
            strcasecmp(argv[3], "file") &&
            strcasecmp(argv[3], "log-prefix")) {
            fprintf(stderr,
                    "avctl: unknown sensitive kind \"%s\" "
                    "(expected substring, prefix, file or log-prefix)\n",
                    argv[3]);
            return 1;
        }
        if (argv[4][0] != '/') {
            fprintf(stderr, "avctl: sensitive add requires an absolute path\n");
            return 1;
        }
        if (!strcasecmp(argv[3], "file") &&
            argv[4][strlen(argv[4]) - 1] == '/') {
            fprintf(stderr, "avctl: a \"file\" path must not end in '/' "
                    "(for a directory, drop it or use prefix)\n");
            return 1;
        }
        /* Same rationale as do_protect() add: check_field_len() (not
         * a bare length check) so that an oversized path or one
         * containing an embedded newline is rejected up front rather
         * than getting silently truncated by the kernel's line-
         * oriented proc parser, and a truncated write can't ask the
         * kernel to install a DIFFERENT (shorter) path than the one
         * printed back to the caller. */
        if (check_field_len("path", argv[4], PATH_MAX - 1))
            return 1;
        n = snprintf(cmd, sizeof(cmd), "add %s %s", argv[3], argv[4]);
        if (n < 0 || (size_t)n >= sizeof(cmd)) {
            fprintf(stderr, "avctl: kind/path too long to format\n");
            return 1;
        }
        if (write_command_to(SENSITIVE_PROC_PATH, cmd))
            return 1;
        printf("sensitive %s: %s\n", argv[3], argv[4]);
    } else if (!strcmp(argv[2], "del")) {
        char cmd[PATH_MAX + 8];
        int n;

        if (argc < 4) {
            usage(argv[0]);
            return 1;
        }
        /* See the "add" branch above / do_protect() for why this is
         * check_field_len() and not a bare length check. */
        if (check_field_len("path", argv[3], PATH_MAX - 1))
            return 1;
        n = snprintf(cmd, sizeof(cmd), "del %s", argv[3]);
        if (n < 0 || (size_t)n >= sizeof(cmd)) {
            fprintf(stderr, "avctl: path too long to format\n");
            return 1;
        }
        if (write_command_to(SENSITIVE_PROC_PATH, cmd))
            return 1;
        printf("desensitized: %s\n", argv[3]);
    } else {
        usage(argv[0]);
        return 1;
    }

    return 0;
}

/* Unlike sig/trust/protect's "add"/"del" verbs, the kernel side here
 * (daemon_policy_proc_write() in av/main.c) expects the raw value
 * ("fail-open" or "fail-closed") with no leading verb - so `set`
 * passes argv[3] straight through to write_command_to() rather than
 * building a "<verb> <value>" command string. */
static int do_policy(int argc, char **argv)
{
    if (argc < 3) {
        usage(argv[0]);
        return 1;
    }

    if (!strcmp(argv[2], "get")) {
        FILE *f = open_proc_read(POLICY_PROC_PATH);
        char line[32];

        if (!f)
            return 1;

        if (fgets(line, sizeof(line), f))
            fputs(line, stdout);
        fclose(f);
    } else if (!strcmp(argv[2], "set")) {
        if (argc < 4) {
            usage(argv[0]);
            return 1;
        }
        if (strcmp(argv[3], "fail-open") && strcmp(argv[3], "fail-closed")) {
            fprintf(stderr, "avctl: policy set requires fail-open or "
                             "fail-closed, got: %s\n", argv[3]);
            return 1;
        }
        if (write_command_to(POLICY_PROC_PATH, argv[3]))
            return 1;
        printf("daemon-unavailable policy: %s\n", argv[3]);
    } else {
        usage(argv[0]);
        return 1;
    }

    return 0;
}

/* ------------------------------------------------------------------
 * avd control socket client - scan/quarantine. See
 * docs/avd-socket-protocol.md for the wire protocol this speaks.
 * ------------------------------------------------------------------ */

static const char *control_sock_path(void)
{
    const char *p = getenv("AVD_SOCK_PATH");
    return p ? p : CONTROL_SOCK_PATH_DEFAULT;
}

/* Selects the client-side socket timeout for one control-socket command.
 * Fast read-only verbs (QUARANTINE LIST and the like) get
 * AVCTL_CONTROL_TIMEOUT_SECS; verbs whose daemon side does real work
 * before replying (SCAN, QUARANTINE RESTORE/DELETE) get
 * AVCTL_CONTROL_SLOW_TIMEOUT_SECS. Matched on the "VERB " prefix with
 * the trailing space so e.g. "SCANX" can never match "SCAN ". */
static int control_timeout_for(const char *cmd)
{
    if (strncmp(cmd, "SCAN ", sizeof("SCAN ") - 1) == 0 ||
        strncmp(cmd, "QUARANTINE RESTORE ",
                sizeof("QUARANTINE RESTORE ") - 1) == 0 ||
        strncmp(cmd, "QUARANTINE DELETE ",
                sizeof("QUARANTINE DELETE ") - 1) == 0)
        return AVCTL_CONTROL_SLOW_TIMEOUT_SECS;
    return AVCTL_CONTROL_TIMEOUT_SECS;
}

/*
 * Connects to avd's control socket, sends `cmd` followed by a newline,
 * and reads the whole response into a malloc'd, NUL-terminated buffer
 * (caller frees it via *out). avd closes the connection after exactly
 * one response (one command per connection - see
 * docs/avd-socket-protocol.md), so reading until EOF is how a client
 * knows the response is complete; no length prefix needed. Returns 0
 * with *out set on success, -1 (with an error already printed) on any
 * connection/IO failure.
 */
static int control_request(const char *cmd, char **out)
{
    struct sockaddr_un addr;
    char *buf, *grown;
    size_t cap, len, cmd_len;
    ssize_t n;
    char *req;
    int fd;
    int timeout_secs = control_timeout_for(cmd);
    struct timespec deadline, now;

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "avctl: socket() failed: %s\n", strerror(errno));
        return -1;
    }

    /* Client-side counterpart to avd's own SO_RCVTIMEO/SO_SNDTIMEO on the
     * accepted fd (see control_conn_main() in userspace/avd/avd.c) and to
     * the GUI's SOCKET_TIMEOUT_SECS: without this, avctl blocks forever
     * in read() below if avd accepts the connection but never writes a
     * response. Best-effort like the daemon side - a failure to set the
     * option is warned about but does not refuse the connection. The
     * value itself is per-command (see control_timeout_for()): slow
     * verbs need headroom over the daemon's own scan/copy time. */
    {
        struct timeval tv = { .tv_sec = timeout_secs, .tv_usec = 0 };
        if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0)
            fprintf(stderr, "avctl: warning: could not set receive timeout: %s\n",
                    strerror(errno));
        if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0)
            fprintf(stderr, "avctl: warning: could not set send timeout: %s\n",
                    strerror(errno));
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    /* Reject rather than let snprintf() silently truncate: a truncated
     * socket path would connect to the wrong socket with no error.
     * SUN_LEN (not sizeof(addr)) sizes the address to the actual path
     * length - AF_UNIX callers must pass the used length, and
     * sizeof(struct sockaddr_un) overstates it whenever sun_path is
     * shorter than the buffer (abstract-namespace NUL handling aside,
     * our path is always a plain NUL-terminated pathname). */
    if (snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", control_sock_path()) >= (int)sizeof(addr.sun_path)) {
        fprintf(stderr, "avctl: control socket path too long: %s\n",
                control_sock_path());
        close(fd);
        return -1;
    }

    if (connect(fd, (struct sockaddr *)&addr, SUN_LEN(&addr)) != 0) {
        fprintf(stderr,
                "avctl: could not connect to avd control socket %s: %s\n"
                "(is avd running? try: systemctl status avd)\n",
                control_sock_path(), strerror(errno));
        close(fd);
        return -1;
    }

    cmd_len = strlen(cmd);
    req = malloc(cmd_len + 2);
    if (!req) {
        fprintf(stderr, "avctl: out of memory\n");
        close(fd);
        return -1;
    }
    memcpy(req, cmd, cmd_len);
    req[cmd_len] = '\n';
    req[cmd_len + 1] = '\0';
    n = write_all(fd, req, cmd_len + 1);
    free(req);
    if (n != 0) {
        fprintf(stderr, "avctl: write to control socket failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    shutdown(fd, SHUT_WR);

    /* Absolute response deadline: CLOCK_MONOTONIC + timeout_secs from the
     * moment the request is fully sent. SO_RCVTIMEO above only bounds each
     * individual read() call, so a peer trickling one byte just under that
     * interval at a time would never trip any single call's timeout and
     * could hold this client until the 16MB cap - effectively unbounded
     * (same rationale as read_line()'s absolute deadline on the daemon
     * side, which exists for exactly this trickle case). poll() with the
     * remaining budget bounds the whole response instead; SO_RCVTIMEO
     * stays as a second layer under it for the read() itself. */
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += timeout_secs;

    cap = 65536;
    buf = malloc(cap);
    if (!buf) {
        fprintf(stderr, "avctl: out of memory\n");
        close(fd);
        return -1;
    }
    len = 0;
    for (;;) {
        struct pollfd pfd;
        long remaining_ms;
        int pr;

        clock_gettime(CLOCK_MONOTONIC, &now);
        remaining_ms = (deadline.tv_sec - now.tv_sec) * 1000L +
                       (deadline.tv_nsec - now.tv_nsec) / 1000000L;
        if (remaining_ms <= 0) {
            errno = ETIMEDOUT;
            n = -1;
            break;
        }

        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        pr = poll(&pfd, 1, (int)remaining_ms);
        if (pr < 0) {
            /* Same EINTR handling as the read() below: a signal is not
             * a peer failure, and the deadline above still bounds the
             * total wait no matter how many times this retries. */
            if (errno == EINTR)
                continue;
            n = -1;
            break;
        }
        if (pr == 0) {
            /* poll() consumed the whole remaining budget with no data
             * readable - the absolute deadline is exhausted. */
            errno = ETIMEDOUT;
            n = -1;
            break;
        }
        if (pfd.revents & (POLLERR | POLLNVAL)) {
            errno = EIO;
            n = -1;
            break;
        }
        /* POLLHUP with no data falls through to read(), which returns
         * 0 (clean EOF) - the normal end of a complete response, not
         * an error. */

        n = read(fd, buf + len, cap - len - 1);
        if (n < 0) {
            /* A signal arriving mid-read makes read() return -1/EINTR
             * even though the connection is fine and more of the
             * response may still be coming - retry rather than
             * treating an interrupted call as a real failure (same
             * EINTR handling as write_all()/read_line() on avd's side
             * of this same protocol). EAGAIN/EWOULDBLOCK (the
             * SO_RCVTIMEO layer firing in a poll/read race) likewise
             * retries: the poll() above re-waits only the remaining
             * budget, so this cannot spin past the deadline. */
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            break;
        }
        if (n == 0)
            break;
        len += (size_t)n;
        /* Payload limit, not buffer limit: exactly AVCTL_MAX_RESPONSE_BYTES
         * response bytes are accepted (the buffer then holds those plus
         * the NUL at buf[len]). Only len > MAX is rejected, so a
         * legitimate MAX-byte response is never reported as "over 16MB"
         * - matching the GUI's `total > MAX_RESPONSE_BYTES` check. The
         * buffer itself may grow to MAX+2 (MAX payload + 1 probe byte +
         * NUL) so the loop can always tell EOF apart from "one byte
         * over the limit" instead of mistaking a zero-length read for
         * EOF. */
        if (len > (size_t)AVCTL_MAX_RESPONSE_BYTES) {
            fprintf(stderr, "avctl: response too large (over %d bytes)\n",
                    AVCTL_MAX_RESPONSE_BYTES);
            free(buf);
            close(fd);
            return -1;
        }
        if (len >= cap - 1) {
            cap *= 2;
            if (cap > (size_t)AVCTL_MAX_RESPONSE_BYTES + 2)
                cap = (size_t)AVCTL_MAX_RESPONSE_BYTES + 2;
            grown = realloc(buf, cap);
            if (!grown) {
                fprintf(stderr, "avctl: out of memory\n");
                free(buf);
                close(fd);
                return -1;
            }
            buf = grown;
        }
    }
    close(fd);

    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ETIMEDOUT)
            fprintf(stderr, "avctl: timed out waiting for avd response "
                            "(no reply within %d seconds)\n",
                    timeout_secs);
        else
            fprintf(stderr, "avctl: read from control socket failed: %s\n",
                    strerror(errno));
        free(buf);
        return -1;
    }

    buf[len] = '\0';
    *out = buf;
    return 0;
}

/*
 * Splits *cursor at the next '\n' (mutating the buffer in place, same
 * way strtok() would - fine here since `resp` is a private, one-shot
 * heap buffer nothing else reads), returning the line just consumed
 * and advancing *cursor past it. Returns NULL once *cursor is empty.
 */
static char *next_line(char **cursor)
{
    char *start = *cursor;
    char *nl;

    if (!start || !*start)
        return NULL;

    nl = strchr(start, '\n');
    if (nl) {
        *nl = '\0';
        *cursor = nl + 1;
    } else {
        *cursor = start + strlen(start);
    }
    return start;
}

/*
 * Consumes and checks the response's first line: "OK" returns 1,
 * leaving *cursor positioned right after it for callers that need
 * more lines (e.g. do_quarantine_list()'s COUNT/rows). "ERR <msg>"
 * prints <msg> to stderr and returns 0; anything else is treated as a
 * protocol error, also reported, also returns 0.
 */
static int expect_ok(char **cursor)
{
    const char *line = next_line(cursor);

    if (line && !strcmp(line, "OK"))
        return 1;
    if (line && !strncmp(line, "ERR ", 4))
        fprintf(stderr, "avctl: %s\n", line + 4);
    else
        fprintf(stderr, "avctl: malformed response from avd control socket\n");
    return 0;
}

static int do_scan(const char *path)
{
    char cmd[PATH_MAX + 8];
    char *resp, *cursor;
    /* `line` feeds strchr() and is written through via *tab1 below, so it
     * cannot be const (const trips -Wdiscarded-qualifiers under -Werror). */
    /* cppcheck-suppress constVariablePointer ; intentional non-const, see above */
    char *line;
    int n;

    if (path[0] != '/') {
        fprintf(stderr, "avctl: scan requires an absolute path\n");
        return 1;
    }
    /* check_field_len() rather than a bare length check: a path is a
     * filename component away from user control (av-gui's scan page
     * takes it straight from a GtkFileDialog, and '\n' is a legal
     * byte in a Linux filename), and this is formatted straight into
     * a line-oriented control-socket command below - see
     * do_quarantine_restore()'s identical comment for why an embedded
     * newline here would let a crafted path smuggle a second,
     * attacker-influenced line past avd's parser. */
    if (check_field_len("path", path, PATH_MAX - 1))
        return 1;
    n = snprintf(cmd, sizeof(cmd), "SCAN %s", path);
    if (n < 0 || (size_t)n >= sizeof(cmd)) {
        fprintf(stderr, "avctl: path too long to format\n");
        return 1;
    }

    if (control_request(cmd, &resp))
        return 1;

    cursor = resp;
    if (!expect_ok(&cursor)) {
        free(resp);
        return 1;
    }

    next_line(&cursor); /* "COUNT 1" - always exactly one row for SCAN */
    line = next_line(&cursor);
    if (line) {
        char verdict[16] = "", rule[128] = "", sha[128] = "";
        char *tab1, *tab2, *tab3, *end;
        long score_l;
        int score = 0;

        /* Tab-split instead of sscanf("%[\t]"): cmd_scan()
         * (userspace/avd/avd.c) emits "CLEAN\t\t0\t<sha>" on clean
         * paths, i.e. an empty rule field (and "INCOMPLETE\t\t0\t" with
         * an empty hash when a scan worker failed), which %[^\t] can never
         * match (it requires at least one char). Splitting keeps the
         * empty-rule case working while still requiring exactly four
         * fields - a short/long row keeps its ""/0 initializers
         * out of the output by erroring below instead of printing a
         * plausible-looking but wrong line. */
        tab1 = strchr(line, '\t');
        tab2 = tab1 ? strchr(tab1 + 1, '\t') : NULL;
        tab3 = tab2 ? strchr(tab2 + 1, '\t') : NULL;
        if (!tab1 || !tab2 || !tab3 || strchr(tab3 + 1, '\t')) {
            fprintf(stderr, "avctl: malformed scan response from avd\n");
            free(resp);
            return 1;
        }
        *tab1 = '\0';
        *tab2 = '\0';
        *tab3 = '\0';
        /* The hash field is empty whenever avd computed no SHA-256, under
         * any verdict: the file is over the hash size cap (an intentional
         * skip), the hash read failed (another layer can still convict),
         * or a scan worker died before hashing. An empty hash is
         * therefore not a malformed row - and rejecting it would hide a
         * MALICIOUS verdict from a file avd may already have quarantined. */
        if (strlen(line) == 0 || strlen(line) >= sizeof(verdict) ||
            strlen(tab1 + 1) >= sizeof(rule) ||
            strlen(tab3 + 1) >= sizeof(sha)) {
            fprintf(stderr, "avctl: malformed scan response from avd\n");
            free(resp);
            return 1;
        }
        errno = 0;
        score_l = strtol(tab2 + 1, &end, 10);
        if (errno != 0 || end == tab2 + 1 || *end != '\0' ||
            score_l < INT_MIN || score_l > INT_MAX) {
            fprintf(stderr, "avctl: malformed scan response from avd\n");
            free(resp);
            return 1;
        }
        score = (int)score_l;
        strcpy(verdict, line);
        strcpy(rule, tab1 + 1);
        strcpy(sha, tab3 + 1);
        if (strcmp(verdict, "MALICIOUS") && strcmp(verdict, "CLEAN") &&
            strcmp(verdict, "INCOMPLETE")) {
            fprintf(stderr, "avctl: malformed scan response from avd\n");
            free(resp);
            return 1;
        }
        if (!strcmp(verdict, "INCOMPLETE")) {
            /* The scan did not finish (a detection layer failed, or no
             * scan worker was free in time). That is not a clean result,
             * so say so and fail, rather than let a script or the GUI
             * read "scanned, nothing found". */
            printf("INCOMPLETE: %s\nsha256: %s\n", path,
                   sha[0] ? sha : "(not computed)");
            fprintf(stderr,
                    "avctl: scan of %s did not finish - this is NOT a clean "
                    "result\n",
                    path);
            free(resp);
            return 1;
        }
        if (!strcmp(verdict, "MALICIOUS"))
            printf("MALICIOUS: %s%s%s (score=%d)\nsha256: %s\n", path,
                   rule[0] ? " - " : "", rule, score,
                   sha[0] ? sha : "(not computed)");
        else
            printf("CLEAN: %s\nsha256: %s\n", path,
                   sha[0] ? sha : "(not computed)");
    } else {
        fprintf(stderr, "avctl: malformed scan response from avd\n");
        free(resp);
        return 1;
    }

    free(resp);
    return 0;
}

static int do_quarantine_list(void)
{
    char *resp, *cursor;
    const char *line;

    if (control_request("QUARANTINE LIST", &resp))
        return 1;

    cursor = resp;
    if (!expect_ok(&cursor)) {
        free(resp);
        return 1;
    }
    next_line(&cursor); /* "COUNT n" - row count already implicit in
                         * how many rows follow before END, no need to
                         * parse the number out separately here */

    printf("%-40s %-6s %-20s %s\n", "ID", "RULE", "TIMESTAMP", "ORIGINAL PATH");
    while ((line = next_line(&cursor)) != NULL && strcmp(line, "END")) {
        /* 3x-sized for the percent-escaped wire form (see
         * wire_escape.h): id pastes an attacker-chosen basename (up to
         * NAME_MAX raw bytes) and path a full PATH_MAX one - the
         * sscanf widths below must fit the ESCAPED lengths, not the
         * raw ones, or a hostile name truncates mid-triplet and the
         * unescape after the split leaves literal "%" junk. sha/ts
         * stay small: hex/digits never escape. */
        char id[768] = "", path[PATH_MAX * 3] = "", rule[256] = "", sha[128] = "";
        /* Field widths built from the sizeof()s above, not hardcoded
         * numbers - scanf field widths can't take a runtime '*'
         * argument the way printf precision can, so the format string
         * itself is built at runtime instead. This keeps the widths
         * tied to the actual buffer sizes even if PATH_MAX (or these
         * arrays) ever changes, rather than magic numbers that could
         * silently drift out of sync with them. */
        char fmt[96];
        long ts = 0;
        int fmt_len;

        fmt_len = snprintf(fmt, sizeof(fmt),
                            "%%%zu[^\t]\t%%%zu[^\t]\t%%ld\t%%%zu[^\t]\t%%%zu[^\t\n]",
                            sizeof(id) - 1, sizeof(path) - 1,
                            sizeof(rule) - 1, sizeof(sha) - 1);
        if (fmt_len < 0 || (size_t)fmt_len >= sizeof(fmt))
            continue; /* shouldn't happen - fmt is generously sized */

        /* Same class as do_scan()'s check above: a short match would
         * otherwise print a row of empty/zero fields indistinguishable
         * from a real entry. Skip the malformed row with a warning
         * rather than rendering it. */
        if (sscanf(line, fmt, id, path, &ts, rule, sha) != 5) {
            fprintf(stderr,
                    "avctl: warning: skipping malformed quarantine row\n");
            continue;
        }
        /* Percent-decoding AFTER the tab-split (#59): avd escapes
         * id/path/rule on emit, so the split above always sees the
         * true field boundaries even for hostile filenames - decoding
         * first would reintroduce the raw tabs/newlines the split
         * relies on not seeing. In-place decode only ever shrinks,
         * so the sscanf-sized buffers stay valid. */
        wire_unescape(id);
        wire_unescape(path);
        wire_unescape(rule);
        (void)sha; /* not shown in the table - avctl quarantine list is a
                   * human-facing summary; the GUI reads the same
                   * response and shows the full sha256 itself */
        printf("%-40s %-6s %-20ld %s\n", id, rule, ts, path);
    }

    free(resp);
    return 0;
}

/* Not tied to a kernel-side field width like AVCTL_HASH_HEX_MAXLEN/
 * AVCTL_NAME_MAXLEN above - avd's own quarantine_id_valid()
 * (userspace/avd/avd.c) is what actually bounds a valid id, at
 * PATH_MAX - 32. This just needs to be comfortably under
 * do_quarantine_restore()/do_quarantine_delete()'s cmd[300] buffer so
 * check_field_len() rejects an oversized/newline-containing id before
 * the snprintf() truncation check below even runs. */
#define AVCTL_ID_MAXLEN 255

static int do_quarantine_restore(const char *id)
{
    char cmd[300];
    char *resp, *cursor;
    int n;

    /* Every other field formatted into a control-socket command
     * (hash, name, path) is run through check_field_len(), which
     * rejects both an over-length value and one containing an
     * embedded newline - a raw newline here would let a
     * caller-supplied id make avd's line-oriented parser see a
     * second, attacker-influenced line. */
    if (check_field_len("id", id, AVCTL_ID_MAXLEN))
        return 1;

    /* Reject up front rather than letting snprintf() silently
     * truncate: a truncated id would ask avd to restore a DIFFERENT
     * (shorter, likely nonexistent) quarantine entry than the one
     * named on the command line, with no error either side - same
     * reasoning as do_protect()'s identical up-front length check. */
    n = snprintf(cmd, sizeof(cmd), "QUARANTINE RESTORE %s", id);
    if (n < 0 || (size_t)n >= sizeof(cmd)) {
        fprintf(stderr, "avctl: quarantine id too long\n");
        return 1;
    }
    if (control_request(cmd, &resp))
        return 1;

    cursor = resp;
    if (!expect_ok(&cursor)) {
        free(resp);
        return 1;
    }
    printf("restored: %s\n", id);
    free(resp);
    return 0;
}

static int do_quarantine_delete(const char *id)
{
    char cmd[300];
    char *resp, *cursor;
    int n;

    /* See do_quarantine_restore()'s identical check for why this
     * rejects an embedded newline. */
    if (check_field_len("id", id, AVCTL_ID_MAXLEN))
        return 1;

    /* See do_quarantine_restore()'s identical check for why this
     * rejects rather than lets snprintf() silently truncate. */
    n = snprintf(cmd, sizeof(cmd), "QUARANTINE DELETE %s", id);
    if (n < 0 || (size_t)n >= sizeof(cmd)) {
        fprintf(stderr, "avctl: quarantine id too long\n");
        return 1;
    }
    if (control_request(cmd, &resp))
        return 1;

    cursor = resp;
    if (!expect_ok(&cursor)) {
        free(resp);
        return 1;
    }
    printf("deleted: %s\n", id);
    free(resp);
    return 0;
}

static int do_quarantine(int argc, char **argv)
{
    if (argc < 3) {
        usage(argv[0]);
        return 1;
    }

    if (!strcmp(argv[2], "list")) {
        return do_quarantine_list();
    } else if (!strcmp(argv[2], "restore")) {
        if (argc < 4) {
            usage(argv[0]);
            return 1;
        }
        return do_quarantine_restore(argv[3]);
    } else if (!strcmp(argv[2], "delete")) {
        if (argc < 4) {
            usage(argv[0]);
            return 1;
        }
        return do_quarantine_delete(argv[3]);
    } else {
        usage(argv[0]);
        return 1;
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage(argv[0]);
        return 1;
    }

    if (!strcmp(argv[1], "list")) {
        return do_list();
    } else if (!strcmp(argv[1], "trust")) {
        return do_trust(argc, argv);
    } else if (!strcmp(argv[1], "protect")) {
        return do_protect(argc, argv);
    } else if (!strcmp(argv[1], "sensitive")) {
        return do_sensitive(argc, argv);
    } else if (!strcmp(argv[1], "policy")) {
        return do_policy(argc, argv);
    } else if (!strcmp(argv[1], "save")) {
        if (argc < 3) {
            usage(argv[0]);
            return 1;
        }
        return do_save(argv[2]);
    } else if (!strcmp(argv[1], "load")) {
        if (argc < 3) {
            usage(argv[0]);
            return 1;
        }
        return do_load(argv[2]);
    } else if (!strcmp(argv[1], "scan")) {
        if (argc < 3) {
            usage(argv[0]);
            return 1;
        }
        return do_scan(argv[2]);
    } else if (!strcmp(argv[1], "quarantine")) {
        return do_quarantine(argc, argv);
    } else if (!strcmp(argv[1], "add")) {
        char cmd[256];
        int n;

        if (argc < 5) {
            usage(argv[0]);
            return 1;
        }
        if (check_algo(argv[2]))
            return 1;
        if (check_field_len("hash", argv[3], AVCTL_HASH_HEX_MAXLEN))
            return 1;
        if (check_field_len("name", argv[4], AVCTL_NAME_MAXLEN))
            return 1;
        /* Reject rather than let snprintf() below silently truncate -
         * a truncated write would register a DIFFERENT (shorter) hash
         * in the kernel than the one printed back to the caller, with
         * no error either side. Same reasoning as do_protect()'s
         * add/del length checks. */
        n = snprintf(cmd, sizeof(cmd), "add %s %s %s", argv[2], argv[3], argv[4]);
        if (n < 0 || (size_t)n >= sizeof(cmd)) {
            fprintf(stderr, "avctl: signature type/hash/name too long to format\n");
            return 1;
        }
        if (write_command(cmd))
            return 1;
        printf("added %s signature: %s (%s)\n", argv[2], argv[3], argv[4]);
    } else if (!strcmp(argv[1], "del")) {
        char cmd[256];
        int n;

        if (argc < 4) {
            usage(argv[0]);
            return 1;
        }
        if (check_algo(argv[2]))
            return 1;
        if (check_field_len("hash", argv[3], AVCTL_HASH_HEX_MAXLEN))
            return 1;
        n = snprintf(cmd, sizeof(cmd), "del %s %s", argv[2], argv[3]);
        if (n < 0 || (size_t)n >= sizeof(cmd)) {
            fprintf(stderr, "avctl: signature type/hash too long to format\n");
            return 1;
        }
        if (write_command(cmd))
            return 1;
        printf("removed %s signature: %s\n", argv[2], argv[3]);
    } else {
        usage(argv[0]);
        return 1;
    }

    return 0;
}
