#!/usr/bin/env bash
#
# tests/test_quarantine_restore_mode.sh - quarantine RESTORE must give a
# file back its owner first and its mode second.
#
# The kernel strips set-uid on every chown of a regular file, whatever the
# caller holds (chown_common() sets ATTR_KILL_SUID unconditionally), and
# set-gid too when group-execute is set. RESTORE used to fchmod() and then
# fchown(), so a quarantined set-uid binary came back without its set-uid
# bit. And when fchown() fails the file keeps its current owner - root,
# for a quarantine that had to copy - so the set-uid/set-gid bits must not
# be put back on it.
#
# restore_owner_and_mode() is extracted from avd.c into a harness. No
# root, no module, no VM: an owner's own chown of a file to its current
# owner strips set-uid just the same, which is what makes this testable
# as an ordinary user. Run as root, the fchown-failure case is skipped
# (root can chown to anyone).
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
for sym in 'struct quarantine_meta {' 'static int restore_owner_and_mode('; do
    case "$sym" in
        'struct quarantine_meta {') end='^};' ;;
        *) end='^}' ;;
    esac
    awk -v pat="^$sym" -v end="$end" \
        'index($0, substr(pat,2))==1 {b=1} b{print} b && $0 ~ end {exit}' \
        "$AVD" >> "$BUILD_DIR/func.inc"
    echo >> "$BUILD_DIR/func.inc"
done
for need in 'struct quarantine_meta {' 'restore_owner_and_mode('; do
    if ! grep -qF "$need" "$BUILD_DIR/func.inc"; then
        echo "FAIL: could not extract '$need' from $AVD"
        exit 1
    fi
done
# The restore command must go through it, not do its own chmod/chown.
if ! awk '/^static void cmd_quarantine_restore\(/{b=1} b{print} b && /^}/{exit}' "$AVD" \
        | grep -q 'restore_owner_and_mode(qfd, &meta, dest)'; then
    echo "FAIL: cmd_quarantine_restore() no longer calls restore_owner_and_mode()"
    exit 1
fi

cat > "$BUILD_DIR/harness.c" <<'HEOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#define AV_RULE_NAME_MAXLEN 63
#include "func.inc"

static int fails;
static void check(int ok, const char *what) {
  printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
  if (!ok) fails++;
}

/* A fresh file with mode `mode` (umask ignored), opened like RESTORE
 * opens the quarantined file. */
static int mkfile(const char *dir, const char *name, mode_t mode) {
  char p[PATH_MAX];
  int fd;

  snprintf(p, sizeof p, "%s/%s", dir, name);
  fd = open(p, O_RDWR | O_CREAT | O_EXCL, 0600);
  if (fd < 0 || fchmod(fd, mode) != 0) { perror(p); exit(2); }
  return fd;
}

static mode_t mode_of(int fd) {
  struct stat st;

  if (fstat(fd, &st) != 0) { perror("fstat"); exit(2); }
  return st.st_mode & 07777;
}

int main(int argc, char **argv) {
  struct quarantine_meta m;
  int fd;
  (void)argc;

  memset(&m, 0, sizeof m);
  m.original_uid = getuid();
  m.original_gid = getgid();

  /* Vacuity guard: on this kernel the old order really loses set-uid. */
  fd = mkfile(argv[1], "old_order", 0);
  check(fchmod(fd, 04755) == 0 && fchown(fd, m.original_uid, m.original_gid) == 0 &&
            mode_of(fd) == 0755,
        "baseline: fchmod then fchown loses set-uid (the old RESTORE order)");
  close(fd);

  fd = mkfile(argv[1], "setuid", 0);
  m.original_mode = 04755;
  check(restore_owner_and_mode(fd, &m, "setuid") == 0 && mode_of(fd) == 04755,
        "set-uid binary comes back with set-uid");
  close(fd);

  fd = mkfile(argv[1], "setgid", 0);
  m.original_mode = 02755; /* group-execute set: chown would drop set-gid */
  check(restore_owner_and_mode(fd, &m, "setgid") == 0 && mode_of(fd) == 02755,
        "set-gid (with group-execute) comes back with set-gid");
  close(fd);

  fd = mkfile(argv[1], "plain", 0);
  m.original_mode = 0640;
  check(restore_owner_and_mode(fd, &m, "plain") == 0 && mode_of(fd) == 0640,
        "an ordinary mode comes back unchanged");
  close(fd);

  if (geteuid() != 0) {
    /* fchown() to root fails for an ordinary user: the file keeps its
     * owner, so the set-uid/set-gid bits must not be restored. */
    struct quarantine_meta r = m;

    r.original_uid = 0;
    r.original_gid = 0;
    r.original_mode = 06755;
    fd = mkfile(argv[1], "chown_fails", 0);
    check(restore_owner_and_mode(fd, &r, "chown_fails") == 0 && mode_of(fd) == 0755,
          "fchown fails: the rest of the mode is restored, set-uid/set-gid are not");
    close(fd);
  } else {
    printf("SKIP: fchown-failure case (running as root, which can chown to anyone)\n");
  }

  return fails ? 1 : 0;
}
HEOF

gcc -O0 -Wall -Wextra -Werror -I"$REPO_ROOT/userspace/avd" -I"$BUILD_DIR" \
    -o "$BUILD_DIR/h" "$BUILD_DIR/harness.c" 2>"$BUILD_DIR/cc.log" || {
    echo "FAIL: harness did not compile"; cat "$BUILD_DIR/cc.log"; exit 1; }
mkdir "$BUILD_DIR/files"
"$BUILD_DIR/h" "$BUILD_DIR/files" 2>"$BUILD_DIR/stderr.log"
