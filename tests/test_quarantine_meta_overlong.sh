#!/usr/bin/env bash
#
# tests/test_quarantine_meta_overlong.sh - read_quarantine_meta() must
# refuse a sidecar it cannot parse line-for-line.
#
# fgets() splits a line longer than its buffer; the tail of a hostile
# filename would then be parsed as a fresh "KEY=value" line (field
# injection into the sidecar). A final line without a newline is a write
# that was cut short and may hold a truncated ORIGINAL_PATH. Both must
# make the read fail, while ordinary sidecars (including a maximum-length
# escaped path) still read back unchanged. read_quarantine_meta() is
# extracted from avd.c into a harness. No root, no module, no VM.
#   tests/test_quarantine_meta_overlong.sh
#
set -u

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AVD="$REPO_ROOT/userspace/avd/avd.c"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/av_test_qoverlong.XXXXXX")" || exit 1
# shellcheck disable=SC2317,SC2329
cleanup() { rm -rf "$BUILD_DIR"; }
trap cleanup EXIT

: > "$BUILD_DIR/func.inc"
for sym in 'struct quarantine_meta {' 'static int read_quarantine_meta('; do
    case "$sym" in
        'struct quarantine_meta {') end='^};' ;;
        *) end='^}' ;;
    esac
    awk -v pat="^$sym" -v end="$end" \
        'index($0, substr(pat,2))==1 {b=1} b{print} b && $0 ~ end {exit}' \
        "$AVD" >> "$BUILD_DIR/func.inc"
    echo >> "$BUILD_DIR/func.inc"
done
for need in 'struct quarantine_meta {' 'read_quarantine_meta('; do
    if ! grep -qF "$need" "$BUILD_DIR/func.inc"; then
        echo "FAIL: could not extract '$need' from $AVD"
        exit 1
    fi
done

cat > "$BUILD_DIR/harness.c" <<'HEOF'
#define _GNU_SOURCE
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include "wire_escape.h"
#define AV_RULE_NAME_MAXLEN 63
#include "func.inc"

static int fails;
static void check(int ok, const char *what) {
  printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
  if (!ok) fails++;
}
static void put(const char *path, const char *a, const char *b) {
  FILE *f = fopen(path, "w");
  if (!f) { perror("fopen"); exit(2); }
  fputs(a, f);
  if (b) fputs(b, f);
  fclose(f);
}

int main(int argc, char **argv) {
  struct quarantine_meta m;
  char p[4096];
  size_t n;
  char *big;
  (void)argc;
  snprintf(p, sizeof p, "%s/meta", argv[1]);

  put(p, "ORIGINAL_PATH=/tmp/ok\nORIGINAL_MODE=0644\nTIMESTAMP=1\n", NULL);
  check(read_quarantine_meta(p, &m) == 0 && !strcmp(m.original_path, "/tmp/ok"),
        "ordinary sidecar reads back");

  /* Longest line write_quarantine_meta() can produce: an escaped
   * full-length path (3x PATH_MAX of "%XX" triplets). */
  n = (size_t)PATH_MAX * WIRE_ESCAPE_MAX_EXPANSION;
  big = malloc(n + 64);
  strcpy(big, "ORIGINAL_PATH=");
  memset(big + 14, 'a', n - 1);
  strcpy(big + 14 + n - 1, "\nTIMESTAMP=1\n");
  put(p, big, NULL);
  check(read_quarantine_meta(p, &m) == 0, "max-length escaped line is accepted");

  /* One byte longer than the buffer: fgets would split it. The tail
   * carries a forged field. */
  n = (size_t)PATH_MAX * WIRE_ESCAPE_MAX_EXPANSION + 64;
  free(big);
  big = malloc(n + 64);
  strcpy(big, "ORIGINAL_PATH=");
  memset(big + 14, 'a', n);
  strcpy(big + 14 + n, "ORIGINAL_UID=0\nORIGINAL_PATH=/etc/cron.d/evil\n");
  put(p, big, NULL);
  check(read_quarantine_meta(p, &m) != 0,
        "over-long line (forged field in the tail) is refused");
  free(big);

  put(p, "ORIGINAL_PATH=/tmp/a-long-dir/victim-file\nTIMESTAMP=1", NULL);
  check(read_quarantine_meta(p, &m) != 0,
        "final line without a newline (cut-short write) is refused");

  put(p, "ORIGINAL_PATH=/tmp/ok\nTIMESTAMP=1\n", NULL);
  check(read_quarantine_meta(p, &m) == 0, "newline-terminated file still reads");

  return fails ? 1 : 0;
}
HEOF

gcc -O0 -Wall -Wextra -Werror -I"$REPO_ROOT/userspace/avd" -I"$BUILD_DIR" \
    -o "$BUILD_DIR/h" "$BUILD_DIR/harness.c" 2>"$BUILD_DIR/cc.log" || {
    echo "FAIL: harness did not compile"; cat "$BUILD_DIR/cc.log"; exit 1; }
"$BUILD_DIR/h" "$BUILD_DIR"
