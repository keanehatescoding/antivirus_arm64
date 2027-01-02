#!/usr/bin/env bash
#
# tests/test_quarantine_restore_mode.sh - quarantine RESTORE gives a file
# back its owner and mode without losing set-uid/set-gid, and never leaves
# those bits on a file it could not give back (restore_owner_and_mode() in
# userspace/avd/avd.c).
#
# chown() clears set-uid on a regular file (and set-gid when group-exec is
# set) whoever calls it, so restore must chown first and chmod second. If
# the chown fails the file stays avd's (root's), and keeping the bits would
# make a set-uid-root copy of a file quarantined as malicious.
#
# The mode must also wait until the file has left quarantine: another hard
# link to the inode may survive, and would expose it while still quarantined.
# And a hostile filename must not forge log lines in the warnings.
#
# A concurrent scan must not quarantine the file between the rename and the
# chmod, so the inode is held (quarantine_inode_lock()) across both. But a
# scan must never wait for another scan's quarantine, of the same file or any
# other: a slow one would delay its verdict. If a scan cannot identify its
# inode it still quarantines, and excludes every restore meanwhile. The
# restore gives up, with nothing changed, before its client would. A scan
# gives up too if a restore stalls: its verdict must not be late.
#
# A scan records the mode it finds, even 0000 on an inode that is already
# quarantined: an older entry's mode could grant more than the file now has.
# And if quarantining has to copy the file, the copy is held as well until it
# is locked down.
#
# Set-uid/set-gid come back only on the bytes that were scanned, with no
# writer left who could change them, and only on avd's own files: another
# owner could chmod and rewrite them. The file is not chowned before the
# restore holds it, which could hit another link's restore. On overlayfs and
# any filesystem not known to report a writable mapping, they never come back.
# And a restore looks up no path while it holds the inode: an unresponsive
# mount would block scans of that file.
#
# If the original directory is on another filesystem than the quarantine, the
# file is copied back instead, under the same rules: nothing is overwritten,
# the quarantined file goes only once the copy is complete, and a restore that
# fails leaves no copy. Nor does the copy keep an ACL from its new directory.
#
# A DELETE during a RESTORE of the same entry must be refused: it would take
# the half-restored entry for a leftover sidecar and erase the only record of
# the file's owner and mode.
#
# Builds the real functions from avd.c into a harness and runs it on files this
# user owns. No root, no module, no VM.
#   tests/test_quarantine_restore_mode.sh
#
set -u

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AVD="$REPO_ROOT/userspace/avd/avd.c"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/av_test_qrestore.XXXXXX")" || exit 1
# shellcheck disable=SC2317,SC2329
cleanup() { rm -rf "$BUILD_DIR" ${OTHER_DIR:+"$OTHER_DIR"}; }
trap cleanup EXIT

: > "$BUILD_DIR/func.inc"
for sym in 'struct quarantine_hold {' \
           'static struct quarantine_hold *quarantine_holds;' \
           'static pthread_mutex_t quarantine_holds_lock' \
           'static pthread_cond_t quarantine_holds_cv' \
           'static bool quarantine_inode_lock(' \
           'static void quarantine_inode_unlock(' \
           'static void log_not_quarantined(' \
           'static void quarantine_scanned(' \
           'struct quarantine_meta {' 'struct restore_outcome {' \
           'static int restore_owner_and_mode(' \
           'static void log_restore_outcome(' \
           'struct quarantine_claim {' \
           'static struct quarantine_claim *quarantine_claims;' \
           'static pthread_mutex_t quarantine_claims_lock' \
           'static void quarantine_claimed(' \
           'static bool lease_sees_mappings(' \
           'static bool restore_setid_ok(' \
           'static bool restore_out_of_time(' \
           'static int restore_copy_data(' \
           'static bool restore_name_is(' \
           'static int restore_lock_down(' \
           'static int restore_by_copy(' \
           'static const char *quarantine_restore(' \
           'static const char *quarantine_delete(' \
           'static void cmd_quarantine_restore(' \
           'static void cmd_quarantine_delete('; do
    case "$sym" in
        'struct '*' {') end='^};' ;;
        *quarantine_holds*|*quarantine_claims*) end=';$' ;;
        *) end='^}' ;;
    esac
    awk -v pat="$sym" -v end="$end" \
        'index($0, pat)==1 {b=1} b{print} b && $0 ~ end {exit}' \
        "$AVD" >> "$BUILD_DIR/func.inc"
    echo >> "$BUILD_DIR/func.inc"
    if ! grep -qF "$sym" "$BUILD_DIR/func.inc"; then
        echo "FAIL: could not extract '$sym' from $AVD"
        exit 1
    fi
done

# The scan side quarantines only through quarantine_scanned(), run below.
if [ "$(grep -cE '^ +quarantine_file\(' "$AVD")" -ne 1 ]; then
    echo "FAIL: quarantine_file() must be called only from quarantine_scanned()"
    exit 1
fi

cat > "$BUILD_DIR/harness.c" <<'EOF'
/* Built and run by tests/test_quarantine_restore_mode.sh only. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#include "sha256.h"
#define MAX_FUZZY_TLSH_FILE_SIZE (256 * 1024 * 1024)
#include "wire_escape.h"
#define AV_RULE_NAME_MAXLEN 63

/* Long, except where the timeout itself is tested. */
static int restore_wait_secs = 60;
#define QUARANTINE_RESTORE_WAIT_SECS restore_wait_secs
static int restore_max_secs = 600;
#define QUARANTINE_RESTORE_MAX_SECS restore_max_secs
static int scan_wait_ms = 60000;
#define QUARANTINE_SCAN_WAIT_MS scan_wait_ms

struct quarantine_meta;
static const char *quarantine_dir;
static char reply[256];
static bool quarantine_id_valid(const char *id) { return id[0] != '\0'; }
static int read_quarantine_meta(const char *, struct quarantine_meta *);
static bool meta_unlinked;
static const char *undeletable;
static int spy_unlink(const char *path) {
  size_t n = strlen(path);

  if (undeletable && strcmp(path, undeletable) == 0) {
    errno = EPERM;
    return -1;
  }
  if (n <= 5 || strcmp(path + n - 5, ".meta") != 0)
    return unlink(path);
  meta_unlinked = true;
  return 0;
}
static bool lock_held(const struct stat *st);
static void quarantine_file(int, const char *, const char *, const char *);
static int fstat_errno;
static bool foreign_inode; /* pretend somebody else owns the file */
static bool slow_held_fstat; /* time runs out in fstat() with the hold held */
static bool any_held(void);
/* Calls made with an inode still held after its mode was set. */
static bool mode_set;
static int late_held_fstats;
static int spy_fstat(int fd, struct stat *st) {
  int rc;

  if (fstat_errno) {
    errno = fstat_errno;
    return -1;
  }
  rc = fstat(fd, st);
  late_held_fstats += mode_set && any_held();
  if (slow_held_fstat && any_held())
    restore_max_secs = 0;
  if (rc == 0 && foreign_inode)
    st->st_uid++;
  return rc;
}
/* The filesystem the restore is told the file is on. By default one it trusts,
 * so that every other rule is tested wherever this runs; REAL_FS asks the
 * kernel. */
#define REAL_FS 1L
#define FAIL_FSTATFS 2L
static long fs_type = 0x01021994; /* tmpfs */
static int spy_fstatfs(int fd, struct statfs *sfs) {
  int rc = fstatfs(fd, sfs);

  if (fs_type == FAIL_FSTATFS) {
    errno = EIO;
    return -1;
  }
  if (rc == 0 && fs_type != REAL_FS)
    sfs->f_type = fs_type;
  return rc;
}
static void send_err(int fd, const char *msg) {
  (void)fd;
  snprintf(reply, sizeof(reply), "ERR %s", msg);
}
static int write_all(int fd, const char *buf, size_t len) {
  (void)fd;
  snprintf(reply, sizeof(reply), "%.*s", (int)len, buf);
  return 0;
}

/* Commands arriving in the middle of a restore of entry "e". */
static void cmd_quarantine_restore(int fd, const char *id);
static void cmd_quarantine_delete(int fd, const char *id);
static bool probing;
static int probes_run, probes_refused, others_refused;
static void probe_claim(void) {
  if (!probing)
    return;
  probing = false; /* not from inside the probes themselves */
  for (int i = 0; i < 3; i++) {
    reply[0] = '\0';
    if (i == 0)
      cmd_quarantine_delete(-1, "e");
    else if (i == 1)
      cmd_quarantine_restore(-1, "e");
    else {
      bool saved = meta_unlinked; /* only entry "e"'s sidecar counts */

      cmd_quarantine_delete(-1, "other");
      meta_unlinked = saved;
    }
    if (strstr(reply, "in progress"))
      *(i < 2 ? &probes_refused : &others_refused) += 1;
  }
  probes_run++;
  probing = true;
}

/* Records the file's mode as the rename is issued; can also fail it. */
static mode_t mode_at_rename;
static int rename_errno;
static const char *occupy; /* somebody creates this just before the rename */
static bool locked_at_rename, locked_at_chmod;
/* A path looked up with an inode held, or a rename not relative to an
 * already open directory. */
static int held_lookups;
static int spy_open(const char *path, int flags, ...) {
  held_lookups += any_held();
  return open(path, flags);
}
/* A directory on a filesystem without O_TMPFILE. */
static bool no_tmpfile;
static const char *take_at_create; /* somebody creates this just before */
static int named_copies; /* files created under their final name */
static int spy_openat(int dfd, const char *path, int flags, ...) {
  held_lookups += any_held();
  if (no_tmpfile && (flags & O_TMPFILE) == O_TMPFILE) {
    errno = EOPNOTSUPP;
    return -1;
  }
  named_copies += (flags & O_CREAT) != 0;
  if (take_at_create && (flags & O_CREAT))
    close(open(take_at_create, O_WRONLY | O_CREAT | O_EXCL, 0600));
  return openat(dfd, path, flags, 0600);
}
/* AT_EMPTY_PATH needs a capability; this makes the same hard link. Somebody
 * may create `occupy_link` just before. */
static const char *occupy_link;
static mode_t mode_at_link;
static int linkat_calls;
static int spy_linkat(int fd, const char *from, int dfd, const char *to,
                      int flags) {
  char p[64];
  struct stat st;

  (void)from, (void)flags;
  held_lookups += any_held();
  linkat_calls++;
  mode_at_link = fstat(fd, &st) == 0 ? st.st_mode & 07777 : (mode_t)-1;
  if (occupy_link)
    close(open(occupy_link, O_WRONLY | O_CREAT | O_EXCL, 0600));
  snprintf(p, sizeof(p), "/proc/self/fd/%d", fd);
  return linkat(AT_FDCWD, p, dfd, to, AT_SYMLINK_FOLLOW);
}
/* Fails a write, or changes the quarantined file or lets time run out while
 * it is being copied. */
static int write_errno;
static const char *touch_in_copy;
static bool slow_copy;
static int writes;
static ssize_t spy_write(int fd, const void *buf, size_t n) {
  writes++;
  if (touch_in_copy) {
    usleep(20000);
    if (chmod(touch_in_copy, 0400) != 0)
      exit(2);
  }
  if (slow_copy)
    restore_max_secs = 0;
  if (write_errno) {
    errno = write_errno;
    return -1;
  }
  return write(fd, buf, n > 1000 ? 1000 : n); /* short writes */
}
/* Fails the first fsync() (the copy's), or the second (the directory's), or
 * has somebody remove, replace or rename the copy during the second. */
static int fsync_fail_at, fsync_errno, fsyncs;
static const char *lose_copy, *move_copy_to;
static bool replace_copy;
static const char *hold_copy; /* somebody opens the copy before the second */
static int held_copy = -1;
static int spy_fsync(int fd) {
  if (fsyncs == 1 && hold_copy)
    held_copy = open(hold_copy, O_PATH);
  if (fsyncs == 1 && lose_copy) {
    if (move_copy_to ? rename(lose_copy, move_copy_to) != 0
                     : unlink(lose_copy) != 0)
      exit(2);
    if (replace_copy)
      close(open(lose_copy, O_WRONLY | O_CREAT | O_EXCL, 0600));
  }
  if (++fsyncs == fsync_fail_at) {
    errno = fsync_errno;
    return -1;
  }
  return fsync(fd);
}
static int removexattr_errno;
static int spy_fremovexattr(int fd, const char *name) {
  if (removexattr_errno) {
    errno = removexattr_errno;
    return -1;
  }
  return fremovexattr(fd, name);
}
/* Gives `path` a default ACL that lets user 65534 read new files. */
static bool set_default_acl(const char *path) {
  struct {
    unsigned short tag, perm;
    unsigned int id;
  } e[] = {{0x01, 7, -1U}, {0x02, 4, 65534}, {0x04, 5, -1U}, {0x10, 7, -1U},
           {0x20, 0, -1U}};
  unsigned char buf[4 + sizeof(e)];
  unsigned int version = 2;

  memcpy(buf, &version, 4);
  memcpy(buf + 4, e, sizeof(e));
  return setxattr(path, "system.posix_acl_default", buf, sizeof(buf), 0) == 0;
}
static int spy_fstatat(int dfd, const char *path, struct stat *st, int flags) {
  held_lookups += any_held();
  return fstatat(dfd, path, st, flags);
}
/* Optionally changes the file (its ctime) right after it was hashed. */
static bool touch_after_hash;
static int hashed_held;
static int spy_sha256_fd(int fd, char hex[65], size_t max) {
  int rc = sha256_fd(fd, hex, max);
  struct stat st;

  hashed_held += any_held();
  if (touch_after_hash) {
    usleep(20000); /* past a coarse timestamp's tick */
    if (fstat(fd, &st) != 0 || fchmod(fd, st.st_mode & 07777) != 0)
      return -1;
  }
  return rc;
}
static int spy_renameat2(int ofd, const char *from, int nfd, const char *to,
                         unsigned flags) {
  struct stat st;

  mode_at_rename = stat(from, &st) == 0 ? st.st_mode & 07777 : (mode_t)-1;
  locked_at_rename = lock_held(&st);
  held_lookups += nfd < 0 || strchr(to, '/') != NULL;
  if (rename_errno) {
    errno = rename_errno;
    return -1;
  }
  if (occupy) {
    int fd = open(occupy, O_WRONLY | O_CREAT | O_EXCL, 0600);

    if (fd < 0 || write(fd, "theirs", 6) != 6)
      exit(2);
    close(fd);
  }
  return renameat2(ofd, from, nfd, to, flags);
}
/* Optionally drops set-gid, as the kernel does without CAP_FSETID. */
static bool drop_setgid;
static int fchmod_errno, fchown_errno;
static int spy_fchmod(int fd, mode_t mode) {
  struct stat st;

  locked_at_chmod = fstat(fd, &st) == 0 && lock_held(&st);
  probe_claim();
  if (fchmod_errno) {
    errno = fchmod_errno;
    return -1;
  }
  mode_set = true;
  return fchmod(fd, drop_setgid ? mode & ~(mode_t)S_ISGID : mode);
}
static bool fake_fchown;
static int unheld_chowns, chowns;
static int spy_fchown(int fd, uid_t uid, gid_t gid) {
  unheld_chowns += !any_held();
  chowns++;
  if (fake_fchown)
    return 0;
  if (fchown_errno) {
    errno = fchown_errno;
    return -1;
  }
  return fchown(fd, uid, gid);
}
#define unlink spy_unlink
#define fstat spy_fstat
#define fstatfs spy_fstatfs
#define fchown spy_fchown
#define renameat2 spy_renameat2
#define fchmod spy_fchmod
#define open spy_open
#define openat spy_openat
#define linkat spy_linkat
#define write spy_write
#define fsync spy_fsync
#define fstatat spy_fstatat
#define fremovexattr spy_fremovexattr
#define sha256_fd spy_sha256_fd
#include "func.inc"
#undef open
#undef openat
#undef linkat
#undef write
#undef fsync
#undef fstatat
#undef fremovexattr
#undef sha256_fd
#undef fstat
#undef fstatfs
#undef renameat2
#undef fchmod
#undef fchown
#undef unlink

static bool any_held(void) {
  bool held;

  pthread_mutex_lock(&quarantine_holds_lock);
  held = quarantine_holds != NULL;
  pthread_mutex_unlock(&quarantine_holds_lock);
  return held;
}

static bool lock_held(const struct stat *st) {
  bool held = false;

  pthread_mutex_lock(&quarantine_holds_lock);
  for (struct quarantine_hold *h = quarantine_holds; h; h = h->next)
    if (h->dev == st->st_dev && h->ino == st->st_ino)
      held = true;
  pthread_mutex_unlock(&quarantine_holds_lock);
  return held;
}

/* Stands in for the real one: only records that a scan got this far. */
static bool quarantined, locked_at_quarantine, any_at_quarantine;
static void quarantine_file(int fd, const char *path, const char *rule_name,
                            const char *sha256_hex) {
  struct stat st;

  (void)path, (void)rule_name, (void)sha256_hex;
  quarantined = true;
  any_at_quarantine = quarantine_holds && quarantine_holds->any;
  locked_at_quarantine = fstat(fd, &st) == 0 && lock_held(&st);
}

/* Takes and drops the hold on one inode from another thread. */
struct locker {
  struct stat st;
  bool any; /* a scan that could not identify its inode */
  bool restore;
  pthread_t tid;
  bool got;
};
static void *locker_main(void *arg) {
  struct locker *l = arg;
  struct quarantine_hold hold;

  quarantine_inode_lock(&hold, l->any ? NULL : &l->st, l->restore);
  __atomic_store_n(&l->got, true, __ATOMIC_SEQ_CST);
  quarantine_inode_unlock(&hold);
  return NULL;
}
static bool got_within(struct locker *l, int ms) {
  for (; ms > 0 && !__atomic_load_n(&l->got, __ATOMIC_SEQ_CST); ms -= 10)
    usleep(10000);
  return __atomic_load_n(&l->got, __ATOMIC_SEQ_CST);
}

static struct quarantine_meta cur_meta;
static int read_quarantine_meta(const char *entry,
                                struct quarantine_meta *m) {
  (void)entry;
  *m = cur_meta;
  return 0;
}

#define EMPTY_SHA256 \
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

static int fails;
static void check(int ok, const char *what) {
  printf("  %s: %s\n", ok ? "PASS" : "FAIL", what);
  if (!ok)
    fails++;
}

/* A fresh mode-0000 file, as quarantine leaves it. */
static int fresh(const char *dir, const char *name) {
  char p[PATH_MAX];
  int fd;

  snprintf(p, sizeof(p), "%s/%s", dir, name);
  fd = open(p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0 || fchmod(fd, 0) != 0) {
    perror(p);
    exit(2);
  }
  return fd;
}

static mode_t mode_of(int fd) {
  struct stat st;

  return fstat(fd, &st) == 0 ? st.st_mode & 07777 : (mode_t)-1;
}

static mode_t restored(const char *dir, const char *name, mode_t want,
                       uid_t uid, gid_t gid, int *rc) {
  struct quarantine_meta m;
  struct restore_outcome outcome;
  int fd = fresh(dir, name);
  mode_t got;

  memset(&m, 0, sizeof(m));
  snprintf(m.original_path, sizeof(m.original_path), "%s/%s", dir, name);
  m.original_mode = want;
  m.original_uid = uid;
  m.original_gid = gid;
  *rc = restore_owner_and_mode(fd, &m, &outcome);
  log_restore_outcome(fd, &m, name, &outcome);
  got = mode_of(fd);
  close(fd);
  return got;
}

int main(int argc, char **argv) {
  const char *dir = argv[1];
  uid_t me = getuid();
  gid_t mygid = getgid();
  static const mode_t keep[] = {04755, 02755, 06755, 0640};
  char what[160];
  int rc, fd;
  mode_t got;

  if (argc < 2)
    return 2;

  /* Why the order matters: mode first, then chown (even to the same
   * owner), loses set-uid. If this kernel ever stops doing that, the
   * order is moot but the checks below still hold. */
  fd = fresh(dir, "baseline");
  if (fchmod(fd, 04755) != 0 || fchown(fd, me, mygid) != 0)
    return 2;
  got = mode_of(fd);
  close(fd);
  snprintf(what, sizeof(what),
           "baseline: chmod 4755 then chown leaves %04o (set-uid lost)",
           (unsigned)got);
  check(!(got & S_ISUID), what);

  for (size_t i = 0; i < sizeof(keep) / sizeof(keep[0]); i++) {
    got = restored(dir, "keep", keep[i], me, mygid, &rc);
    snprintf(what, sizeof(what), "mode %04o restored intact (got %04o)",
             (unsigned)keep[i], (unsigned)got);
    check(rc == 0 && got == keep[i], what);
  }

  /* If the chown fails the file stays avd's, so it must not get
   * set-uid/set-gid back. Injected, so it is checked as root too. */
  fchown_errno = EPERM;
  got = restored(dir, "nochown", 06755, me, mygid, &rc);
  fchown_errno = 0;
  snprintf(what, sizeof(what),
           "failed chown: 6755 is restored as 0755 (got %04o)",
           (unsigned)got);
  check(rc != 0 && got == 0755, what);

  /* The whole command: still 0000 when the rename is issued, seen through
   * a surviving hard link, and still 0000 if the rename fails. Then the
   * same with a failing chmod (2) or chown (3): reported, and the sidecar
   * is kept. */
  for (int fail = 3; fail >= 0; fail--) {
    static const char *const label[] = {"restore", "failed rename",
                                        "failed chmod", "failed chown"};
    char entry[PATH_MAX], alias[PATH_MAX];
    struct stat st;

    snprintf(entry, sizeof(entry), "%s/e.quarantined", dir);
    snprintf(alias, sizeof(alias), "%s/alias%d", dir, fail);
    close(fresh(dir, "e.quarantined"));
    if (chmod(entry, 0400) != 0 || link(entry, alias) != 0)
      return 2;
    /* Root opens a 0000 file; anyone else needs the owner-read bit. */
    if (me == 0 && chmod(entry, 0) != 0)
      return 2;
    memset(&cur_meta, 0, sizeof(cur_meta));
    snprintf(cur_meta.original_path, sizeof(cur_meta.original_path),
             "%s/orig", dir);
    cur_meta.original_mode = 04755;
    cur_meta.original_uid = me;
    cur_meta.original_gid = mygid;
    strcpy(cur_meta.sha256_hex, EMPTY_SHA256);
    quarantine_dir = dir;
    rename_errno = fail == 1 ? EIO : 0;
    fchmod_errno = fail == 2 ? EIO : 0;
    fchown_errno = fail == 3 ? EPERM : 0;
    meta_unlinked = locked_at_rename = locked_at_chmod = false;
    probing = fail != 1; /* a failed rename never gets to the chmod */
    probes_run = probes_refused = others_refused = 0;
    cmd_quarantine_restore(-1, "e");
    probing = false;
    got = stat(alias, &st) == 0 ? st.st_mode & 07777 : (mode_t)-1;
    snprintf(what, sizeof(what),
             "%s: alias at %04o when renamed, %04o after",
             label[fail], (unsigned)mode_at_rename, (unsigned)got);
    check(mode_at_rename == (me == 0 ? 0 : 0400) &&
              got == (fail == 3 ? 0755 : fail ? mode_at_rename : 04755) &&
              strncmp(reply, fail ? "ERR" : "OK", 2) == 0,
          what);
    check(meta_unlinked == !fail, "  sidecar removed only on success");
    if (fail >= 2)
      check(strstr(reply, fail == 2 ? "its mode failed"
                                    : "its owner failed") != NULL,
            "  and the reply says what to set by hand");
    check(locked_at_rename && (fail == 1 || locked_at_chmod) && !quarantine_holds,
          "  inode held from rename to chmod, then released");
    if (fail != 1)
      check(probes_run == 1 && probes_refused == 2 && others_refused == 0,
            "  meanwhile DELETE and RESTORE of this entry are refused, of "
            "another not");
    if (fail) {
      reply[0] = '\0';
      cmd_quarantine_delete(-1, "e2");
      cmd_quarantine_delete(-1, "e");
      check(!quarantine_claims && reply[0] && !strstr(reply, "in progress"),
            "  DELETE of this entry is accepted again afterwards");
    }
    if (fail == 1 ? access(entry, F_OK) == 0
                  : fail && unlink(cur_meta.original_path) != 0)
      return 2;
  }

  /* A restore held up too long fails while the file is still quarantined,
   * and works once the scan is done. */
  {
    char entry[PATH_MAX];
    struct quarantine_hold hold;
    struct timespec t0, t1;

    snprintf(entry, sizeof(entry), "%s/e.quarantined", dir);
    close(fresh(dir, "e.quarantined"));
    if (chmod(entry, 0400) != 0 || (unlink(cur_meta.original_path) != 0 &&
                                    errno != ENOENT))
      return 2;
    meta_unlinked = false;
    restore_wait_secs = 1;
    quarantine_inode_lock(&hold, NULL, false);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    cmd_quarantine_restore(-1, "e");
    clock_gettime(CLOCK_MONOTONIC, &t1);
    quarantine_inode_unlock(&hold);
    restore_wait_secs = 60;
    check(strstr(reply, "nothing was changed") && !meta_unlinked &&
              access(entry, F_OK) == 0 &&
              access(cur_meta.original_path, F_OK) != 0 &&
              t1.tv_sec - t0.tv_sec <= 10 && !quarantine_holds &&
              !quarantine_claims,
          "restore gives up on a slow scan with nothing changed");
    cmd_quarantine_restore(-1, "e");
    check(strncmp(reply, "OK", 2) == 0 &&
              access(cur_meta.original_path, F_OK) == 0,
          "  and succeeds once the scan is done");
  }

  /* Somebody takes the original path after it was found free. */
  {
    char entry[PATH_MAX], buf[16] = "";
    struct stat st;

    snprintf(entry, sizeof(entry), "%s/e.quarantined", dir);
    close(fresh(dir, "e.quarantined"));
    if (chmod(entry, 0400) != 0 || unlink(cur_meta.original_path) != 0)
      return 2;
    meta_unlinked = false;
    occupy = cur_meta.original_path;
    cmd_quarantine_restore(-1, "e");
    occupy = NULL;
    fd = open(cur_meta.original_path, O_RDONLY);
    rc = fd < 0 ? -1 : (int)read(fd, buf, sizeof(buf));
    if (fd >= 0)
      close(fd);
    check(strncmp(reply, "ERR original path is occupied", 29) == 0 &&
              rc == 6 && memcmp(buf, "theirs", 6) == 0,
          "restore never overwrites a file that just took the original path");
    check(!meta_unlinked && stat(entry, &st) == 0 &&
              (st.st_mode & 07777) == 0400 && !quarantine_holds,
          "  and the entry stays quarantined, with its sidecar");
    if (unlink(cur_meta.original_path) != 0)
      return 2;
    cmd_quarantine_restore(-1, "e");
    check(strncmp(reply, "OK", 2) == 0 &&
              access(cur_meta.original_path, F_OK) == 0,
          "  and can be restored once the path is free");
  }

  /* When set-uid/set-gid come back. */
  {
    enum { SAME, CHANGED, NODIGEST, WRITER, MAPPED, LIVE, TOUCHED,
           FOREIGN, FOREIGN_META, SLOW, PLAIN, OVERLAY, UNKNOWN_FS,
           NO_STATFS };
    static const struct {
      mode_t mode, want;
      const char *what;
    } c[] = {
        [SAME] = {06755, 06755, "unchanged file: 6755 kept"},
        [CHANGED] = {06755, 0755, "changed since the scan: 0755"},
        [NODIGEST] = {06755, 0755, "no SHA-256 recorded: 0755"},
        [WRITER] = {06755, 0755, "still open for writing: 0755"},
        [MAPPED] = {06755, 0755, "still mapped writable: 0755"},
        [LIVE] = {06755, 0755, "not locked down (link restored): 0755"},
        [TOUCHED] = {06755, 0, "changed during the check: refused"},
        [FOREIGN] = {06755, 0755, "owned by another user: 0755"},
        [FOREIGN_META] = {06755, 0755, "to be owned by another user: 0755"},
        [SLOW] = {06755, 0, "out of time in the last check: refused"},
        [PLAIN] = {0640, 0640, "changed, no set-uid/set-gid: 0640 kept"},
        [OVERLAY] = {06755, 0755, "on overlayfs: 0755"},
        [UNKNOWN_FS] = {06755, 0755, "on an unknown filesystem: 0755"},
        [NO_STATFS] = {06755, 0755, "filesystem not readable: 0755"},
    };

    held_lookups = hashed_held = unheld_chowns = late_held_fstats = 0;
    for (int i = 0; i < (int)(sizeof(c) / sizeof(c[0])); i++) {
      char entry[PATH_MAX];
      struct stat st;
      void *map = NULL;
      bool ok;

      snprintf(entry, sizeof(entry), "%s/e.quarantined", dir);
      if ((unlink(cur_meta.original_path) != 0 && errno != ENOENT) ||
          (unlink(entry) != 0 && errno != ENOENT))
        return 2;
      fd = fresh(dir, "e.quarantined");
      if (((i == CHANGED || i == PLAIN) && write(fd, "x", 1) != 1) ||
          fchmod(fd, i == LIVE ? 0755 : 0400) != 0)
        return 2;
      strcpy(cur_meta.sha256_hex, i == NODIGEST ? "" : EMPTY_SHA256);
      cur_meta.original_mode = c[i].mode;
      if (i == MAPPED && (map = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                     MAP_SHARED, fd, 0)) == MAP_FAILED)
        return 2;
      if (i != WRITER)
        close(fd);
      touch_after_hash = i == TOUCHED;
      foreign_inode = i == FOREIGN;
      fake_fchown = i == FOREIGN_META; /* so that it cannot fail */
      cur_meta.original_uid = i == FOREIGN_META ? me + 1 : me;
      /* A real mapping needs the real filesystem's answer. */
      fs_type = i == MAPPED       ? REAL_FS
                : i == OVERLAY    ? 0x794c7630
                : i == UNKNOWN_FS ? 0x12345678
                : i == NO_STATFS  ? FAIL_FSTATFS
                                  : 0x01021994;
      slow_held_fstat = i == SLOW;
      mode_set = false;
      cmd_quarantine_restore(-1, "e");
      touch_after_hash = foreign_inode = fake_fchown = false;
      slow_held_fstat = false;
      fs_type = 0x01021994;
      cur_meta.original_uid = me;
      restore_max_secs = 600;
      if (i == WRITER)
        close(fd);
      if (map)
        munmap(map, 4096);
      if (i == TOUCHED || i == SLOW)
        ok = strstr(reply, i == SLOW ? "nothing was changed"
                                     : "still quarantined") &&
             quarantine_holds == NULL && access(entry, F_OK) == 0 &&
             access(cur_meta.original_path, F_OK) != 0;
      else
        ok = strncmp(reply, "OK", 2) == 0 &&
             stat(cur_meta.original_path, &st) == 0 &&
             (st.st_mode & 07777) == c[i].want;
      snprintf(what, sizeof(what), "restore: %s", c[i].what);
      check(ok && !quarantine_holds, what);
    }
    check(!held_lookups && !hashed_held,
          "restore looks up no path and hashes nothing with the inode held");
    check(!unheld_chowns, "  and changes no owner without holding it");
    check(!late_held_fstats, "  and lets go once the mode is set");
  }

  /* The original directory is on another filesystem: made up first, with and
   * without O_TMPFILE there, then a real one if there is one to use. */
  {
    enum { OK, OWNER, TAKEN, FULL, NOSYNC, NODIRSYNC, CANTDIRSYNC, LATE,
           CHANGED, STUCK, STUCKOWNER, STUCKMODE, REMOVED, REPLACED,
           INHERIT, KEEPSACL, NOACLS, MOVED, MOVEDSWAP,
           CHANGEDPLAIN, N };
    static const struct {
      const char *reply, *what;
      mode_t mode; /* of the file put back, 0 if there must be none */
      bool entry, sidecar; /* still there afterwards */
    } c[N] = {
        [OK] = {"OK", "copied back, 4755", 04755, false, false},
        [OWNER] = {"its owner failed", "chown fails: 0755", 0755, false, true},
        [TAKEN] = {"is occupied", "path just taken: refused", 0, true, true},
        [FULL] = {"still quarantined", "disk full: refused", 0, true, true},
        [NOSYNC] = {"still quarantined", "copy not on disk: refused", 0, true,
                    true},
        [NODIRSYNC] = {"still quarantined", "its name not on disk: refused", 0,
                       true, true},
        [CANTDIRSYNC] = {"OK", "directories cannot be synced: 4755", 04755,
                         false, false},
        [LATE] = {"took too long", "out of time: refused", 0, true, true},
        [CHANGED] = {"changed while", "changed meanwhile: refused", 0, true,
                     true},
        [STUCK] = {"also still quarantined", "entry cannot be removed: 4755",
                   04755, true, true},
        [STUCKOWNER] = {"still quarantined, and setting its owner failed",
                        "  and chown fails: 0755, says both", 0755, true,
                        true},
        [STUCKMODE] = {"still quarantined, and setting its mode failed",
                       "  and chmod fails: 0600, says both", 0600, true,
                       true},
        [REMOVED] = {"still quarantined", "copy removed: refused", 0, true,
                     true},
        [REPLACED] = {"still quarantined", "copy replaced: refused", 0, true,
                      true},
        [INHERIT] = {"OK", "directory has a default ACL: copy has none", 04755,
                     false, false},
        [KEEPSACL] = {"still quarantined", "ACL cannot be removed: refused", 0,
                      true, true},
        [NOACLS] = {"OK", "filesystem has no ACLs: 4755", 04755, false, false},
        [MOVED] = {"still quarantined", "copy renamed: refused, locked down", 0,
                   true, true},
        [CHANGEDPLAIN] = {"changed while", "changed meanwhile, no set-uid: refused",
                          0, true, true},
        [MOVEDSWAP] = {"still quarantined",
                       "  and replaced: that file is left alone", 0, true,
                       true},
    };
    static char data[200000], back[sizeof(data) + 1];
    char entry[PATH_MAX], moved[PATH_MAX], hex[65];
    struct stat st, st2;
    const char *other = argc > 2 ? argv[2] : NULL;

    for (size_t i = 0; i < sizeof(data); i++)
      data[i] = (char)(i * 31 + i / 997);
    snprintf(entry, sizeof(entry), "%s/e.quarantined", dir);
    held_lookups = hashed_held = 0;
    for (int kind = 0; kind < (other ? 3 : 2); kind++) {
      static const char *const kinds[] = {"other filesystem", "no O_TMPFILE",
                                          "real other filesystem"};
      bool unnamed; /* the copy gets its name only once it is complete */

      if (kind == 2)
        snprintf(cur_meta.original_path, sizeof(cur_meta.original_path),
                 "%s/orig", other);
      fd = open(kind == 2 ? other : dir, O_TMPFILE | O_WRONLY, 0600);
      unnamed = kind != 1 && fd >= 0;
      if (fd >= 0)
        close(fd);
      if (kind == 0 && !unnamed) {
        printf("  SKIP: %s: %s has no O_TMPFILE\n", kinds[kind], dir);
        continue;
      }
      for (int i = 0; i < (kind == 2 ? 1 : N); i++) {
        bool ok, there;

        if ((unlink(cur_meta.original_path) != 0 && errno != ENOENT) ||
            (unlink(entry) != 0 && errno != ENOENT))
          return 2;
        fd = fresh(dir, "e.quarantined");
        if (write(fd, data, sizeof(data)) != sizeof(data) ||
            fchmod(fd, 0400) != 0 || sha256_fd(fd, hex, MAX_FUZZY_TLSH_FILE_SIZE) != 0)
          return 2;
        close(fd);
        strcpy(cur_meta.sha256_hex, hex);
        cur_meta.original_mode = i == CHANGEDPLAIN ? 0644 : 04755;
        rename_errno = kind == 2 ? 0 : EXDEV;
        no_tmpfile = kind == 1;
        fchown_errno = i == OWNER || i == STUCKOWNER ? EPERM : 0;
        fchmod_errno = i == STUCKMODE ? EIO : 0;
        removexattr_errno = i == KEEPSACL ? EIO : i == NOACLS ? EOPNOTSUPP : 0;
        if (i == INHERIT && !set_default_acl(dir)) {
          printf("  SKIP: %s: %s: no default ACL on %s (%s)\n", kinds[kind],
                 c[i].what, dir, strerror(errno));
          continue;
        }
        /* Without O_TMPFILE the path is taken as the copy is created. */
        occupy_link = i == TAKEN ? cur_meta.original_path : NULL;
        occupy = NULL;
        write_errno = i == FULL ? ENOSPC : 0;
        fsync_fail_at = i == NOSYNC ? 1
                        : i == NODIRSYNC || i == CANTDIRSYNC ? 2 : 0;
        fsync_errno = i == CANTDIRSYNC ? EINVAL : EIO;
        slow_copy = i == LATE;
        touch_in_copy = i == CHANGED || i == CHANGEDPLAIN ? entry : NULL;
        undeletable = i == STUCK || i == STUCKOWNER || i == STUCKMODE ? entry
                                                                      : NULL;
        lose_copy = i == REMOVED || i == REPLACED || i == MOVED ||
                            i == MOVEDSWAP
                        ? cur_meta.original_path
                        : NULL;
        replace_copy = i == REPLACED || i == MOVEDSWAP;
        hold_copy = i == NODIRSYNC ? cur_meta.original_path : NULL;
        snprintf(moved, sizeof(moved), "%s/moved", dir);
        move_copy_to = i == MOVED || i == MOVEDSWAP ? moved : NULL;
        linkat_calls = named_copies = fsyncs = writes = chowns = 0;
        mode_at_link = 0;
        meta_unlinked = false;
        if (i == TAKEN && kind == 1)
          take_at_create = cur_meta.original_path;
        cmd_quarantine_restore(-1, "e");
        rename_errno = fchown_errno = write_errno = fsync_fail_at = 0;
        fchmod_errno = removexattr_errno = 0;
        no_tmpfile = slow_copy = false;
        occupy_link = touch_in_copy = undeletable = take_at_create = NULL;
        lose_copy = move_copy_to = hold_copy = NULL;
        restore_max_secs = 600;

        there = lstat(cur_meta.original_path, &st) == 0;
        ok = strstr(reply, c[i].reply) != NULL;
        if (i == TAKEN || i == REPLACED || i == MOVEDSWAP)
          ok = ok && there && st.st_size == 0; /* theirs, left alone */
        else
          ok = ok && there == (c[i].mode != 0);
        if (c[i].mode) {
          fd = open(cur_meta.original_path, O_RDONLY);
          ok = ok && (st.st_mode & 07777) == c[i].mode && fd >= 0 &&
               read(fd, back, sizeof(back)) == sizeof(data) &&
               memcmp(back, data, sizeof(data)) == 0;
          if (fd >= 0)
            close(fd);
          ok = ok && (!unnamed || mode_at_link == c[i].mode);
        }
        ok = ok && (lstat(entry, &st2) == 0) == c[i].entry &&
             meta_unlinked == !c[i].sidecar &&
             (!c[i].entry || (st2.st_mode & 07777) == 0400);
        ok = ok && (unnamed ? named_copies == 0 : linkat_calls == 0);
        if (i == NODIRSYNC) { /* whoever has the copy open cannot run it */
          ok = ok && fstat(held_copy, &st) == 0 && st.st_nlink == 0 &&
               (st.st_mode & 07777) == 0;
          close(held_copy);
        }
        if (i == LATE)
          ok = ok && writes == 1; /* not the rest of the block either */
        if (i == MOVED || i == MOVEDSWAP) /* chowned, and then back again */
          ok = ok && lstat(moved, &st2) == 0 && (st2.st_mode & 07777) == 0 &&
               chowns == 2 && unlink(moved) == 0;
        if (i == INHERIT)
          ok = ok && removexattr(dir, "system.posix_acl_default") == 0 &&
               getxattr(cur_meta.original_path, "system.posix_acl_access",
                        NULL, 0) < 0 && errno == ENODATA;
        snprintf(what, sizeof(what), "%s: %s", kinds[kind], c[i].what);
        check(ok && !quarantine_holds && !quarantine_claims, what);
      }
    }
    check(!held_lookups && !hashed_held,
          "  and none of it with the inode held");
    unlink(cur_meta.original_path);
    unlink(entry);
    snprintf(cur_meta.original_path, sizeof(cur_meta.original_path), "%s/orig",
             dir);
    strcpy(cur_meta.sha256_hex, EMPTY_SHA256);
  }

  /* The scan side: quarantines with the inode held, or with every inode
   * held if it cannot identify its own. */
  fd = fresh(dir, "scanned");
  quarantine_scanned(fd, "scanned", "rule", "");
  check(quarantined && locked_at_quarantine && !quarantine_holds,
        "scan: inode held while quarantining, then released");
  quarantined = false;
  fstat_errno = ESTALE;
  quarantine_scanned(fd, "scanned", "rule", "");
  fstat_errno = 0;
  check(quarantined && any_at_quarantine && !quarantine_holds,
        "scan: failed fstat still quarantines, holding every inode");

  /* A restore stalled with the same file, for a scan that knows its inode
   * and one that does not. */
  for (int any = 0; any < 2; any++) {
    struct quarantine_hold hold;
    struct timespec t0, t1;
    struct stat st;

    if (fstat(fd, &st) != 0 || !quarantine_inode_lock(&hold, &st, true))
      return 2;
    quarantined = false;
    scan_wait_ms = 1200; /* over a second, to carry into tv_sec */
    fstat_errno = any ? ESTALE : 0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    quarantine_scanned(fd, "scanned", "rule", "");
    clock_gettime(CLOCK_MONOTONIC, &t1);
    fstat_errno = 0;
    scan_wait_ms = 60000;
    check(!quarantined && quarantine_holds == &hold && !hold.next &&
              t1.tv_sec - t0.tv_sec >= 1 && t1.tv_sec - t0.tv_sec <= 10,
          any ? "scan: and so does one whose fstat failed"
              : "scan: gives up on a stalled restore without quarantining");
    quarantine_inode_unlock(&hold);
    quarantine_scanned(fd, "scanned", "rule", "");
    check(quarantined && !quarantine_holds,
          "  and quarantines once the restore is done");
  }
  close(fd);

  /* Who waits for whom, holding one file as a scan, then as a restore, then
   * an unidentified one as a scan. */
  for (int held = 0; held < 3; held++) {
    static const struct {
      bool same, any, restore, waits[3]; /* waits[held] */
      const char *what;
    } want[] = {
        {false, false, false, {false, false, false}, "scan of another file"},
        {false, false, true, {false, false, true}, "restore of another file"},
        {true, false, false, {false, true, false}, "scan of the same file"},
        {true, false, true, {true, true, true}, "restore of the same file"},
        {false, true, false, {false, true, false},
         "scan of an unidentified file"},
    };
    static const char *const names[3][2] = {
        {"a0", "b0"}, {"a1", "b1"}, {"a2", "b2"}};
    struct locker l[5] = {0};
    struct quarantine_hold hold;
    int a = fresh(dir, names[held][0]), b = fresh(dir, names[held][1]);
    bool ok[5];

    for (int i = 0; i < 5; i++) {
      if (fstat(want[i].same ? a : b, &l[i].st) != 0)
        return 2;
      l[i].any = want[i].any;
      l[i].restore = want[i].restore;
    }
    close(a);
    close(b);
    quarantine_inode_lock(&hold, held == 2 ? NULL : &l[2].st, held == 1);
    for (int i = 0; i < 5; i++)
      if (pthread_create(&l[i].tid, NULL, locker_main, &l[i]) != 0)
        return 2;
    for (int i = 0; i < 5; i++)
      ok[i] = want[i].waits[held] ? !got_within(&l[i], 300)
                                  : got_within(&l[i], 5000);
    quarantine_inode_unlock(&hold);
    for (int i = 0; i < 5; i++) {
      ok[i] = got_within(&l[i], 5000) && ok[i];
      snprintf(what, sizeof(what), "during a %s: %s %s",
               held == 0   ? "scan's quarantine"
               : held == 1 ? "restore"
                           : "quarantine after a failed fstat",
               want[i].what,
               want[i].waits[held] ? "waits its turn" : "goes ahead");
      check(ok[i], what);
      if (__atomic_load_n(&l[i].got, __ATOMIC_SEQ_CST))
        pthread_join(l[i].tid, NULL);
    }
  }

  /* The warning is one line whatever the filename holds. */
  {
    char log[PATH_MAX], buf[4096];
    int saved = dup(STDERR_FILENO), lfd;
    ssize_t n;

    snprintf(log, sizeof(log), "%s/log", dir);
    lfd = open(log, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (saved < 0 || lfd < 0 || dup2(lfd, STDERR_FILENO) < 0)
      return 2;
    drop_setgid = true;
    got = restored(dir, "x\navd: FORGED", 02755, me, mygid, &rc);
    drop_setgid = false;
    fflush(stderr);
    dup2(saved, STDERR_FILENO);
    n = pread(lfd, buf, sizeof(buf) - 1, 0);
    buf[n > 0 ? n : 0] = '\0';
    check(rc == 0 && got == 0755 && strstr(buf, "x%0Aavd: FORGED") &&
              strchr(buf, '\n') == buf + strlen(buf) - 1,
          "mode-mismatch warning escapes a newline in the filename");
  }

  /* So is every other line, whatever the entry's own name holds: a restore
   * whose chown and chmod fail, one without set-uid, then a DELETE. */
  {
    static const char id[] = "i\r\navd: FORGED";
    static const char esc[] = "\"%s/i%%0D%%0Aavd: FORGED.quarantined\"";
    char log[PATH_MAX], entry[PATH_MAX], want[PATH_MAX + 64], buf[8192];
    int out = dup(STDOUT_FILENO), err = dup(STDERR_FILENO), lfd;
    int lines = 0, names = 0;
    ssize_t n;

    snprintf(log, sizeof(log), "%s/log", dir);
    snprintf(want, sizeof(want), esc, dir);
    snprintf(entry, sizeof(entry), "%s.quarantined", id);
    fflush(stdout);
    lfd = open(log, O_RDWR | O_CREAT | O_TRUNC | O_APPEND, 0600);
    if (out < 0 || err < 0 || lfd < 0 || dup2(lfd, STDOUT_FILENO) < 0 ||
        dup2(lfd, STDERR_FILENO) < 0)
      return 2;
    strcpy(cur_meta.sha256_hex, EMPTY_SHA256);
    cur_meta.original_mode = 04755;
    for (int i = 0; i < 3; i++) {
      unlink(cur_meta.original_path);
      fd = fresh(dir, entry);
      if (fchmod(fd, 0400) != 0)
        return 2;
      close(fd);
      if (i == 1)
        cur_meta.sha256_hex[0] = '\0'; /* set-uid is refused, and logged */
      fchown_errno = i == 0 ? EPERM : 0;
      fchmod_errno = i == 0 ? EIO : 0;
      if (i < 2)
        cmd_quarantine_restore(-1, id);
      else
        cmd_quarantine_delete(-1, id);
    }
    fflush(stdout);
    fflush(stderr);
    dup2(out, STDOUT_FILENO);
    dup2(err, STDERR_FILENO);
    n = pread(lfd, buf, sizeof(buf) - 1, 0);
    buf[n > 0 ? n : 0] = '\0';
    for (const char *p = buf; (p = strchr(p, '\n')); p++)
      lines++;
    for (const char *p = buf; (p = strstr(p, want)); p++)
      names++;
    snprintf(what, sizeof(what),
             "restore and delete log lines escape the entry's name "
             "(%d lines, %d names, want 5)", lines, names);
    check(lines == 5 && names == 5 && !strchr(buf, '\r'), what);
    check(strstr(buf, "(set it to 0755 by hand") != NULL,
          "after a failed chown and chmod the log gives the mode without "
          "set-uid");
    snprintf(want, sizeof(want), "to %u:%u failed", (unsigned)me,
             (unsigned)mygid);
    check(strstr(buf, want) != NULL, "  and the owner that was not set");
    snprintf(want, sizeof(want), "moved back to \"%s\", but setting its owner",
             cur_meta.original_path);
    check(strstr(buf, want) != NULL, "  and where the file is");
  }

  printf("quarantine restore mode: %s\n", fails ? "FAILED" : "all passed");
  return fails ? 1 : 0;
}
EOF

if ! gcc -std=gnu11 -Wall -Wextra -Werror -O1 -I"$BUILD_DIR" \
        -I"$REPO_ROOT/userspace/avd" \
        -o "$BUILD_DIR/harness" "$BUILD_DIR/harness.c" \
        "$REPO_ROOT/userspace/avd/sha256.c" -lpthread 2> "$BUILD_DIR/cc.log"; then
    echo "FAIL: harness did not compile"
    cat "$BUILD_DIR/cc.log"
    exit 1
fi
mkdir -p "$BUILD_DIR/q"
# A directory on another filesystem, if this machine has one to write to.
OTHER_FS=()
if [ -w /dev/shm ] && OTHER_DIR="$(mktemp -d /dev/shm/av_test_qrestore.XXXXXX)"; then
    if [ "$(stat -c %d "$OTHER_DIR")" != "$(stat -c %d "$BUILD_DIR/q")" ]; then
        OTHER_FS=("$OTHER_DIR")
    fi
fi
[ "${#OTHER_FS[@]}" -eq 1 ] ||
    echo "  SKIP: real other filesystem (/dev/shm is the same one or not writable)"
"$BUILD_DIR/harness" "$BUILD_DIR/q" "${OTHER_FS[@]}" 2> "$BUILD_DIR/harness.err" || {
    cat "$BUILD_DIR/harness.err"
    exit 1
}

# --- the mode a scan records, with the real quarantine_file() ---

: > "$BUILD_DIR/qfile.inc"
for sym in 'struct quarantine_hold {' \
           'static struct quarantine_hold *quarantine_holds;' \
           'static pthread_mutex_t quarantine_holds_lock' \
           'static pthread_cond_t quarantine_holds_cv' \
           'static bool quarantine_inode_lock(' \
           'static void quarantine_inode_unlock(' \
           'static void log_not_quarantined(' \
           'struct quarantine_meta {' \
           'static int write_quarantine_meta(' \
           'static int copy_fd_to_at(' \
           'static int unlink_original_pinned(' \
           'static void quarantine_file('; do
    case "$sym" in
        'struct '*) end='^};' ;;
        *quarantine_holds*) end=';$' ;;
        *) end='^}' ;;
    esac
    awk -v pat="$sym" -v end="$end" \
        'index($0, pat)==1 {b=1} b{print} b && $0 ~ end {exit}' \
        "$AVD" >> "$BUILD_DIR/qfile.inc"
    echo >> "$BUILD_DIR/qfile.inc"
    if ! grep -qF "$sym" "$BUILD_DIR/qfile.inc"; then
        echo "FAIL: could not extract '$sym' from $AVD"
        exit 1
    fi
done

cat > "$BUILD_DIR/qfile.c" <<'EOF'
/* Built and run by tests/test_quarantine_restore_mode.sh only. */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "wire_escape.h"
#define SIDECAR ".meta"
#define AV_RULE_NAME_MAXLEN 63
#define QUARANTINE_RESTORE_WAIT_SECS 10
#define QUARANTINE_SCAN_WAIT_MS 100
static const char *quarantine_dir;
static int write_all(int fd, const char *buf, size_t len) {
  return write(fd, buf, len) == (ssize_t)len ? 0 : -1;
}
static int open_quarantine_dir(void) {
  return open(quarantine_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
}
/* AT_EMPTY_PATH needs a capability; this makes the same hard link, or fails
 * so that the file is copied. */
static int linkat_errno_inj;
static int spy_linkat(int fd, const char *from, int dfd, const char *to,
                      int flags) {
  char p[64];

  (void)from, (void)flags;
  if (linkat_errno_inj) {
    errno = linkat_errno_inj;
    return -1;
  }
  snprintf(p, sizeof(p), "/proc/self/fd/%d", fd);
  return linkat(AT_FDCWD, p, dfd, to, AT_SYMLINK_FOLLOW);
}
static int spy_fchmodat(int dfd, const char *name, mode_t mode, int flags);
static int fstatat_errno; /* the copy's inode cannot be told */
static int spy_fstatat(int dfd, const char *name, struct stat *st, int flags) {
  if (fstatat_errno) {
    errno = fstatat_errno;
    return -1;
  }
  return fstatat(dfd, name, st, flags);
}
#define fstatat spy_fstatat
#define linkat spy_linkat
#define fchmodat spy_fchmodat
#include "qfile.inc"
#undef fstatat
#undef linkat
#undef fchmodat

/* Notes whether the entry being locked down is held; can also fail. */
static bool entry_held;
static int fchmodat_errno;
static int spy_fchmodat(int dfd, const char *name, mode_t mode, int flags) {
  struct stat st;

  entry_held = false;
  if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0)
    for (struct quarantine_hold *h = quarantine_holds; h; h = h->next)
      if (!h->any && h->dev == st.st_dev && h->ino == st.st_ino)
        entry_held = true;
  if (fchmodat_errno) {
    errno = fchmodat_errno;
    return -1;
  }
  return fchmodat(dfd, name, mode, flags);
}

static int fails;
static void check(int ok, const char *what) {
  printf("  %s: %s\n", ok ? "PASS" : "FAIL", what);
  if (!ok)
    fails++;
}

static char path[PATH_MAX];
static const char *in(const char *dir, const char *name) {
  snprintf(path, sizeof(path), "%s/%s", dir, name);
  return path;
}

/* The mode in the sidecar whose ORIGINAL_PATH ends in "/<name>", or -1. */
static int sidecar(const char *name) {
  DIR *d = opendir(quarantine_dir);
  struct dirent *de;
  int mode = -1;

  while (d && (de = readdir(d))) {
    char line[8192];
    size_t n = strlen(de->d_name), len;
    int m = -1;
    FILE *f;

    if (n < strlen(SIDECAR) || strcmp(de->d_name + n - strlen(SIDECAR), SIDECAR))
      continue;
    f = fopen(in(quarantine_dir, de->d_name), "r");
    while (f && fgets(line, sizeof(line), f)) {
      line[strcspn(line, "\n")] = '\0';
      len = strlen(line);
      if (!strncmp(line, "ORIGINAL_MODE=", 14))
        m = (int)strtol(line + 14, NULL, 8);
      else if (!strncmp(line, "ORIGINAL_PATH=", 14) && len > strlen(name) &&
               line[len - strlen(name) - 1] == '/' &&
               !strcmp(line + len - strlen(name), name))
        mode = m;
    }
    if (f)
      fclose(f);
  }
  if (d)
    closedir(d);
  return mode;
}

static int entries(void) {
  DIR *d = opendir(quarantine_dir);
  int n = 0;

  while (d && readdir(d))
    n++;
  if (d)
    closedir(d);
  return n;
}

static int make(const char *dir, const char *name, mode_t mode) {
  int fd = open(in(dir, name), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);

  if (fd < 0 || fchmod(fd, mode) != 0) {
    perror(path);
    exit(2);
  }
  return fd;
}

int main(int argc, char **argv) {
  char alias[PATH_MAX];
  struct stat st;
  int fd;

  if (argc < 3)
    return 2;
  quarantine_dir = argv[2];

  /* Two names for one file, scanned one after the other. */
  fd = make(argv[1], "first", 04755);
  snprintf(alias, sizeof(alias), "%s/second", argv[1]);
  if (link(path, alias) != 0)
    return 2;
  quarantine_file(fd, in(argv[1], "first"), "rule", "");
  check(sidecar("first") == 04755 && fstat(fd, &st) == 0 &&
            (st.st_mode & 07777) == 0,
        "first scan records 4755 and leaves the inode at 0000");
  quarantine_file(fd, in(argv[1], "second"), "rule", "");
  check(sidecar("second") == 0,
        "second scan records the 0000 it finds, not the older entry's 4755");
  close(fd);

  /* The copy fallback: no hold but its own, as nothing here calls
   * quarantine_scanned(). */
  linkat_errno_inj = EXDEV;
  for (int fail = 0; fail < 2; fail++) {
    const char *name = fail ? "copyfail" : "copy";

    fd = make(argv[1], name, 0640);
    entry_held = false;
    fchmodat_errno = fail ? EIO : 0;
    quarantine_file(fd, in(argv[1], name), "rule", "");
    check(entry_held && !quarantine_holds &&
              (access(in(argv[1], name), F_OK) == 0) == fail,
          fail ? "a copy whose lockdown fails is released, original kept"
               : "a copy is held until it is locked down, then released");
    close(fd);
  }

  /* If that hold has to wait for a stalled restore, the copy goes again. */
  {
    struct quarantine_hold hold;
    struct stat other = {0};
    int before = entries();

    fd = make(argv[1], "stalled", 0640);
    fchmodat_errno = 0;
    fstatat_errno = ESTALE;
    if (!quarantine_inode_lock(&hold, &other, true))
      return 2;
    quarantine_file(fd, in(argv[1], "stalled"), "rule", "");
    fstatat_errno = 0;
    check(quarantine_holds == &hold && !hold.next &&
              access(in(argv[1], "stalled"), F_OK) == 0 &&
              fstat(fd, &st) == 0 && (st.st_mode & 07777) == 0640 &&
              sidecar("stalled") == -1 && entries() == before,
          "a copy that cannot be held in time is removed, original kept");
    quarantine_inode_unlock(&hold);
    close(fd);
  }

  printf("quarantine recorded mode: %s\n", fails ? "FAILED" : "all passed");
  return fails ? 1 : 0;
}
EOF

mkdir -p "$BUILD_DIR/files" "$BUILD_DIR/store"
if ! gcc -std=gnu11 -Wall -Wextra -Werror -O1 -I"$BUILD_DIR" \
        -I"$REPO_ROOT/userspace/avd" \
        -o "$BUILD_DIR/qfile" "$BUILD_DIR/qfile.c" -lpthread 2> "$BUILD_DIR/cc.log"; then
    echo "FAIL: quarantine_file() harness did not compile"
    cat "$BUILD_DIR/cc.log"
    exit 1
fi
"$BUILD_DIR/qfile" "$BUILD_DIR/files" "$BUILD_DIR/store" 2> "$BUILD_DIR/qfile.err" || {
    cat "$BUILD_DIR/qfile.err"
    exit 1
}
