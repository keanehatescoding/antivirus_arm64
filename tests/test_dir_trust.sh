#!/usr/bin/env bash
#
# tests/test_dir_trust.sh - behavioral test for trust_one_component() in
# userspace/avd/avd.c, the per-directory gate behind the control-socket
# parent and quarantine-dir checks.
#
# Covers the ancestor exception for group-write: a directory owned by
# uid 0 AND gid 0 may be group-writable when it is an ANCESTOR (stock
# Fedora 43 Cloud ships "/" as 0775 root:root), but never when it is the
# final component, never with other-write, and never with a non-root
# owner or a non-root group.
#
# The function is extracted from avd.c and built into a small harness.
# Needs root to chown fixtures; skips (exit 0) otherwise.
#   tests/test_dir_trust.sh
#
set -u

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AVD="$REPO_ROOT/userspace/avd/avd.c"

if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP: test_dir_trust.sh needs root to chown fixtures (uid=$(id -u))"
    exit 0
fi

BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/av_test_dirtrust.XXXXXX")" || exit 1
# shellcheck disable=SC2317,SC2329
cleanup() { rm -rf "$BUILD_DIR"; }
trap cleanup EXIT

awk '/^static int trust_one_component\(/ {in_body=1} in_body{print} in_body && /^}/{exit}' \
    "$AVD" > "$BUILD_DIR/func.inc"
awk '/^static int dir_hierarchy_trusted\(/ {in_body=1} in_body{print} in_body && /^}/{exit}' \
    "$AVD" >> "$BUILD_DIR/func.inc"
if ! grep -q S_IWGRP "$BUILD_DIR/func.inc" || ! grep -q dir_hierarchy_trusted "$BUILD_DIR/func.inc"; then
    echo "FAIL: could not extract trust_one_component()/dir_hierarchy_trusted() from $AVD"
    exit 1
fi

cat > "$BUILD_DIR/harness.c" <<'EOF'
/* Built and run by tests/test_dir_trust.sh only. */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "func.inc"

int main(int argc, char **argv) {
  /* "hier <fixture-root> <path> <sticky_ok>": chroot into the fixture so
   * "/" is a directory with controlled owner/mode, then run the whole
   * chain check on <path> (as the final component's caller would). */
  if (argc == 5 && strcmp(argv[1], "hier") == 0) {
    if (chroot(argv[2]) != 0 || chdir("/") != 0)
      return 2;
    return dir_hierarchy_trusted("test dir", argv[3], argv[4][0] == '1') == 0
               ? 0 : 1;
  }
  /* argv: path ancestor(0/1) sticky_ok(0/1); prints nothing, exit 0 =
   * trusted, 1 = refused. stderr (avd's own message) is kept. */
  if (argc != 4)
    return 2;
  return trust_one_component("test dir", argv[1], argv[3][0] == '1',
                             argv[2][0] == '1') == 0 ? 0 : 1;
}
EOF

if ! gcc -std=gnu11 -Wall -Wextra -Werror -I"$BUILD_DIR" \
        -o "$BUILD_DIR/harness" "$BUILD_DIR/harness.c" 2>"$BUILD_DIR/cc.log"; then
    echo "FAIL: harness did not compile"
    cat "$BUILD_DIR/cc.log"
    exit 1
fi

PASS=0
FAIL=0
FIX="$BUILD_DIR/fix"
mkdir "$FIX"
n=0

# check <want trusted|refused> <desc> <mode> <uid> <gid> <ancestor 0|1> [sticky_ok 0|1]
check() {
    local want="$1" desc="$2" mode="$3" uid="$4" gid="$5" anc="$6" sticky="${7:-0}"
    local d="$FIX/d$((n++))" rc
    if ! { mkdir "$d" && chown "$uid:$gid" "$d" && chmod "$mode" "$d"; }; then
        echo "  FAIL: fixture setup for: $desc"; FAIL=$((FAIL+1)); return
    fi
    "$BUILD_DIR/harness" "$d" "$anc" "$sticky" 2>/dev/null
    rc=$?
    if { [ "$want" = trusted ] && [ "$rc" -eq 0 ]; } ||
       { [ "$want" = refused ] && [ "$rc" -eq 1 ]; }; then
        echo "  PASS: $desc"; PASS=$((PASS+1))
    else
        echo "  FAIL: $desc (want $want, rc=$rc)"; FAIL=$((FAIL+1))
    fi
}

# Baseline behavior must not change.
check trusted "0755 root:root ancestor"                         0755 0 0 1
check trusted "0755 root:root final"                            0755 0 0 0
check refused "0777 root:root ancestor"                         0777 0 0 1
check refused "0757 root:root ancestor (other-write)"           0757 0 0 1
check trusted "1777 root:root ancestor (sticky exception)"      1777 0 0 1 1
check trusted "1777 root:root final, sticky allowed"            1777 0 0 0 1
check refused "1777 root:root final, sticky not allowed"        1777 0 0 0 0
check refused "0755 owned by uid 65534 ancestor"                0755 65534 0 1

# The new exception: group-write on a root:root ancestor only.
check trusted "0775 root:root ancestor (stock Fedora Cloud /)"  0775 0 0 1 1
check trusted "0775 root:root ancestor, sticky not allowed"     0775 0 0 1 0
check refused "0775 root:root FINAL (socket parent / quarantine)" 0775 0 0 0 1
check refused "0775 root:root final, sticky not allowed"        0775 0 0 0 0
check refused "0775 root:65534 ancestor (non-root group)"       0775 0 65534 1 1
check refused "0775 65534:root ancestor (non-root owner)"       0775 65534 0 1 1
check refused "0777 root:root ancestor (other-write is never ok)" 0777 0 0 1 0
check refused "0772 root:root ancestor (other-write is never ok)" 0772 0 0 1 0

# Whole-chain checks with a controlled "/" (the harness chroots into it).
# check_hier <want> <desc> <mode> <uid> <gid> <path> [sticky_ok]
check_hier() {
    local want="$1" desc="$2" mode="$3" uid="$4" gid="$5" path="$6" sticky="${7:-1}"
    local d="$FIX/h$((n++))" rc
    if ! { mkdir "$d" && mkdir "$d/sub" && chown "$uid:$gid" "$d" && chmod "$mode" "$d" \
           && chmod 0755 "$d/sub"; }; then
        echo "  FAIL: fixture setup for: $desc"; FAIL=$((FAIL+1)); return
    fi
    "$BUILD_DIR/harness" hier "$d" "$path" "$sticky" 2>/dev/null
    rc=$?
    if { [ "$want" = trusted ] && [ "$rc" -eq 0 ]; } ||
       { [ "$want" = refused ] && [ "$rc" -eq 1 ]; }; then
        echo "  PASS: $desc"; PASS=$((PASS+1))
    else
        echo "  FAIL: $desc (want $want, rc=$rc)"; FAIL=$((FAIL+1))
    fi
}

check_hier trusted "chain /sub with / 0775 root:root (stock Fedora Cloud)" 0775 0 0 /sub
check_hier refused "chain / itself with / 0775 root:root (final component)" 0775 0 0 /
check_hier refused "chain / itself with / 0775 root:root, no sticky allowance" 0775 0 0 / 0
check_hier trusted "chain / itself with / 0755 root:root"                 0755 0 0 /
check_hier refused "chain /sub with / 0775 root:65534"                    0775 0 65534 /sub

echo
echo "dir trust: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
