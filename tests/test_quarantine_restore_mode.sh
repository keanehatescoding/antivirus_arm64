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
# And a hostile filename must not forge lines in the mode-mismatch warning.
#
# A concurrent scan must not quarantine the file between the rename and the
# chmod, so the inode is held (quarantine_inode_lock()) across both. That
# must not make other files wait: a slow quarantine would delay their verdicts.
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
cleanup() { rm -rf "$BUILD_DIR"; }
trap cleanup EXIT

: > "$BUILD_DIR/func.inc"
for sym in 'struct quarantine_hold {' \
           'static struct quarantine_hold *quarantine_holds;' \
           'static pthread_mutex_t quarantine_holds_lock' \
           'static pthread_cond_t quarantine_holds_cv' \
           'static void quarantine_inode_lock(' \
           'static void quarantine_inode_unlock(' \
           'struct quarantine_meta {' 'static int restore_owner_and_mode(' \
           'static void cmd_quarantine_restore('; do
    case "$sym" in
        'struct '*' {') end='^};' ;;
        *quarantine_holds*) end=';$' ;;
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

# The other half of the locking: the scan side quarantines under the lock.
if ! grep -B1 -E '^ +quarantine_file\(fd, ' "$AVD" | \
        grep -qF 'quarantine_inode_lock(&hold, &qst);' || \
   [ "$(grep -cE '^ +quarantine_file\(' "$AVD")" -ne 1 ]; then
    echo "FAIL: quarantine_file() must be called only under quarantine_inode_lock()"
    exit 1
fi

cat > "$BUILD_DIR/harness.c" <<'EOF'
/* Built and run by tests/test_quarantine_restore_mode.sh only. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "wire_escape.h"
#define AV_RULE_NAME_MAXLEN 63

struct quarantine_meta;
static const char *quarantine_dir;
static char reply[256];
static bool quarantine_id_valid(const char *id) { return id[0] != '\0'; }
static int read_quarantine_meta(const char *, struct quarantine_meta *);
static bool meta_unlinked;
static int spy_unlink(const char *path) {
  size_t n = strlen(path);

  meta_unlinked = n > 5 && strcmp(path + n - 5, ".meta") == 0;
  return 0;
}
static bool lock_held(const struct stat *st);
static void send_err(int fd, const char *msg) {
  (void)fd;
  snprintf(reply, sizeof(reply), "ERR %s", msg);
}
static int write_all(int fd, const char *buf, size_t len) {
  (void)fd;
  snprintf(reply, sizeof(reply), "%.*s", (int)len, buf);
  return 0;
}

/* Records the file's mode as the rename is issued; can also fail it. */
static mode_t mode_at_rename;
static int rename_errno;
static bool locked_at_rename, locked_at_chmod;
static int spy_renameat2(int ofd, const char *from, int nfd, const char *to,
                         unsigned flags) {
  struct stat st;

  mode_at_rename = stat(from, &st) == 0 ? st.st_mode & 07777 : (mode_t)-1;
  locked_at_rename = lock_held(&st);
  if (rename_errno) {
    errno = rename_errno;
    return -1;
  }
  return renameat2(ofd, from, nfd, to, flags);
}
/* Optionally drops set-gid, as the kernel does without CAP_FSETID. */
static bool drop_setgid;
static int fchmod_errno, fchown_errno;
static int spy_fchmod(int fd, mode_t mode) {
  struct stat st;

  locked_at_chmod = fstat(fd, &st) == 0 && lock_held(&st);
  if (fchmod_errno) {
    errno = fchmod_errno;
    return -1;
  }
  return fchmod(fd, drop_setgid ? mode & ~(mode_t)S_ISGID : mode);
}
static int spy_fchown(int fd, uid_t uid, gid_t gid) {
  if (fchown_errno) {
    errno = fchown_errno;
    return -1;
  }
  return fchown(fd, uid, gid);
}
#define unlink spy_unlink
#define fchown spy_fchown
#define renameat2 spy_renameat2
#define fchmod spy_fchmod
#include "func.inc"
#undef renameat2
#undef fchmod
#undef fchown
#undef unlink

static bool lock_held(const struct stat *st) {
  bool held = false;

  pthread_mutex_lock(&quarantine_holds_lock);
  for (struct quarantine_hold *h = quarantine_holds; h; h = h->next)
    if (h->dev == st->st_dev && h->ino == st->st_ino)
      held = true;
  pthread_mutex_unlock(&quarantine_holds_lock);
  return held;
}

/* Takes and drops the hold on one inode from another thread. */
struct locker {
  struct stat st;
  pthread_t tid;
  bool got;
};
static void *locker_main(void *arg) {
  struct locker *l = arg;
  struct quarantine_hold hold;

  quarantine_inode_lock(&hold, &l->st);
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
  int fd = fresh(dir, name);
  mode_t got;

  memset(&m, 0, sizeof(m));
  snprintf(m.original_path, sizeof(m.original_path), "%s/%s", dir, name);
  m.original_mode = want;
  m.original_uid = uid;
  m.original_gid = gid;
  *rc = restore_owner_and_mode(fd, &m, name);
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
  check(rc == 0 && got == 0755, what);

  /* The whole command: still 0000 when the rename is issued, seen through
   * a surviving hard link, and still 0000 if the rename fails. Then the
   * same with a failing chmod: reported, and the sidecar is kept. */
  for (int fail = 2; fail >= 0; fail--) {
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
    quarantine_dir = dir;
    rename_errno = fail == 1 ? EXDEV : 0;
    fchmod_errno = fail == 2 ? EIO : 0;
    meta_unlinked = locked_at_rename = locked_at_chmod = false;
    cmd_quarantine_restore(-1, "e");
    got = stat(alias, &st) == 0 ? st.st_mode & 07777 : (mode_t)-1;
    snprintf(what, sizeof(what),
             "%s: alias at %04o when renamed, %04o after",
             fail == 2 ? "failed chmod" : fail ? "failed rename" : "restore",
             (unsigned)mode_at_rename,
             (unsigned)got);
    check(mode_at_rename == (me == 0 ? 0 : 0400) &&
              got == (fail ? mode_at_rename : 04755) &&
              strncmp(reply, fail ? "ERR" : "OK", 2) == 0,
          what);
    check(meta_unlinked == !fail, "  sidecar removed only on success");
    check(locked_at_rename && (fail == 1 || locked_at_chmod) && !quarantine_holds,
          "  inode held from rename to chmod, then released");
    if (fail && unlink(fail == 1 ? entry : cur_meta.original_path) != 0)
      return 2;
  }

  /* While one file is held, another file's quarantine goes ahead and the
   * same file's waits. */
  {
    struct locker same = {0}, other = {0};
    struct quarantine_hold hold;
    int a = fresh(dir, "a"), b = fresh(dir, "b");
    bool other_ok, same_waited;

    if (fstat(a, &same.st) != 0 || fstat(b, &other.st) != 0)
      return 2;
    close(a);
    close(b);
    quarantine_inode_lock(&hold, &same.st);
    if (pthread_create(&same.tid, NULL, locker_main, &same) != 0 ||
        pthread_create(&other.tid, NULL, locker_main, &other) != 0)
      return 2;
    other_ok = got_within(&other, 5000);
    same_waited = !got_within(&same, 300);
    quarantine_inode_unlock(&hold);
    check(other_ok, "another file is not held up by a quarantine in progress");
    check(same_waited && got_within(&same, 5000),
          "the same file waits, then goes ahead once released");
    pthread_join(same.tid, NULL);
    pthread_join(other.tid, NULL);
  }

  /* The mismatch warning is one line whatever the filename holds. */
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

  printf("quarantine restore mode: %s\n", fails ? "FAILED" : "all passed");
  return fails ? 1 : 0;
}
EOF

if ! gcc -std=gnu11 -Wall -Wextra -Werror -O1 -I"$BUILD_DIR" \
        -I"$REPO_ROOT/userspace/avd" \
        -o "$BUILD_DIR/harness" "$BUILD_DIR/harness.c" -lpthread 2> "$BUILD_DIR/cc.log"; then
    echo "FAIL: harness did not compile"
    cat "$BUILD_DIR/cc.log"
    exit 1
fi
mkdir -p "$BUILD_DIR/q"
"$BUILD_DIR/harness" "$BUILD_DIR/q" 2> "$BUILD_DIR/harness.err" || {
    cat "$BUILD_DIR/harness.err"
    exit 1
}
