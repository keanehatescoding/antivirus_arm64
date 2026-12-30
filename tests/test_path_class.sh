#!/usr/bin/env bash
#
# tests/test_path_class.sh - which paths av/behavior.c kills for, which it
# only logs, and which it ignores, with the default sensitive-path list.
#
# Extracts the default list and the matcher verbatim from av/behavior.c into
# a userspace harness. Also checks that the module and avctl agree on the
# kind names. Needs only a C compiler; no root, no kernel headers.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${PC_SRC:-$ROOT/av/behavior.c}"
AVCTL="${PC_AVCTL:-$ROOT/userspace/avctl/avctl.c}"
# Fixed /tmp, not TMPDIR: run_all.sh runs this as root.
WORK="$(mktemp -d -- /tmp/av_path_class.XXXXXX)" || exit 1
trap 'rm -rf "$WORK"' EXIT

awk '
  /^struct sensitive_default \{/ {p=1}
  /^static const struct sensitive_default sensitive_defaults\[\]/ {p=1}
  /^static const char \*const sensitive_kind_names\[\]/ {p=1}
  /^static const char \*sensitive_kind_name\(/ {p=1}
  /^static int sensitive_kind_parse\(/ {p=1}
  /^static bool path_has_bounded_substring\(/ {p=1}
  /^static bool path_is_unresolved\(/ {p=1}
  /^static enum av_path_class sensitive_entry_class\(/ {p=1}
  p {print}
  p && /^}/ {p=0; print ""}
' "$SRC" >"$WORK/fn.inc"
{
  grep '^#define AV_SENSITIVE_KIND_' "$ROOT/av/behavior.h"
  awk '/^enum av_path_class \{/{p=1} p{print} p&&/^}/{exit}' \
    "$ROOT/av/behavior.h"
} >"$WORK/def.inc"
if [ "$(grep -c '^}' "$WORK/fn.inc")" -ne 8 ] ||
  ! grep -q '^enum av_path_class' "$WORK/def.inc"; then
  echo "FAIL: could not extract the path matcher from $SRC"
  exit 1
fi

cat >"$WORK/t.c" <<'CEOF'
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#include "def.inc"
#include "fn.inc"

/* classify_path() minus the kernel hash table and its lock */
static enum av_path_class classify(const char *path) {
  enum av_path_class cls = AV_PATH_NORMAL;
  size_t i;

  for (i = 0; i < ARRAY_SIZE(sensitive_defaults); i++) {
    enum av_path_class c = sensitive_entry_class(
        path, sensitive_defaults[i].path, sensitive_defaults[i].kind);

    if (c > cls)
      cls = c;
  }
  return cls;
}

static const struct {
  const char *path;
  enum av_path_class want;
} cases[] = {
    /* the real account databases, sudo policy and user credentials */
    {"/etc/passwd", AV_PATH_KILL},
    {"/etc/passwd-", AV_PATH_KILL},
    {"/etc/shadow", AV_PATH_KILL},
    {"/etc/shadow-", AV_PATH_KILL},
    {"/etc/gshadow", AV_PATH_KILL},
    {"/etc/gshadow-", AV_PATH_KILL},
    {"/etc/sudoers", AV_PATH_KILL},
    {"/etc/sudoers.d/99-x", AV_PATH_KILL},
    {"/root/.ssh/authorized_keys", AV_PATH_KILL},
    {"/home/u/.gnupg/private-keys-v1.d/k", AV_PATH_KILL},
    {"/home/u/.aws/credentials", AV_PATH_KILL},
    {"/home/u/.kube/config", AV_PATH_KILL},
    {"/home/u/.config/gcloud/x", AV_PATH_KILL},
    /* a kill entry wins over a log-only location */
    {"/boot/x/.ssh/id", AV_PATH_KILL},
    /* what package updates and image builders touch */
    {"/boot/vmlinuz-linux", AV_PATH_LOG},
    {"/boot/grub/grub.cfg", AV_PATH_LOG},
    {"/etc/ssh/sshd_config", AV_PATH_LOG},
    {"/etc/ssh/ssh_host_ed25519_key", AV_PATH_LOG},
    {"/tmp/mkinitcpio.u6OkG0/root/etc/passwd", AV_PATH_LOG},
    {"/tmp/mkinitcpio.u6OkG0/root/etc/shadow", AV_PATH_LOG},
    /* not resolved, so possibly the real file (main.c) */
    {"/d/d/../../etc/passwd", AV_PATH_KILL},
    {"img/etc/shadow", AV_PATH_KILL},
    {"/d/d/../../etc/passwd.bak", AV_PATH_NORMAL},
    {"/tmp/a..b/etc/passwd", AV_PATH_LOG},
    /* neither */
    {"/etc/passwd.bak", AV_PATH_NORMAL},
    {"/etc/shadow.new", AV_PATH_NORMAL},
    {"/etc/hosts", AV_PATH_NORMAL},
    {"/home/u/src/boot/app.js", AV_PATH_NORMAL},
    {"/bootstrap/x", AV_PATH_NORMAL},
    {"/etc/ssh.bak/x", AV_PATH_NORMAL},
    {"", AV_PATH_NORMAL},
};

int main(int argc, char *argv[]) {
  (void)argv;
  static const char *const names[] = {"normal", "log", "kill"};
  unsigned int i, fails = 0;

  if (argc > 1) { /* print the kind names for the avctl check */
    for (i = 0; i < ARRAY_SIZE(sensitive_kind_names); i++)
      puts(sensitive_kind_names[i]);
    return 0;
  }
  for (i = 0; i < ARRAY_SIZE(cases); i++) {
    enum av_path_class got = classify(cases[i].path);

    if (got == cases[i].want) {
      printf("  PASS: \"%s\" is %s\n", cases[i].path, names[got]);
    } else {
      printf("  FAIL: \"%s\" is %s, want %s\n", cases[i].path, names[got],
             names[cases[i].want]);
      fails++;
    }
  }
  for (i = 0; i < ARRAY_SIZE(sensitive_kind_names); i++) {
    const char *name = sensitive_kind_name(i);

    if (name && sensitive_kind_parse(name) == (int)i) {
      printf("  PASS: kind \"%s\" survives a save and load\n", name);
    } else {
      printf("  FAIL: kind %u does not parse back\n", i);
      fails++;
    }
  }
  if (sensitive_kind_parse("prefixx") >= 0 || sensitive_kind_parse("") >= 0 ||
      sensitive_kind_name((int)i) || sensitive_kind_name(-1)) {
    puts("  FAIL: an unknown kind is accepted");
    fails++;
  } else {
    puts("  PASS: unknown kinds are rejected");
  }
  printf("path class tests: %u failed\n", fails);
  return fails != 0;
}
CEOF

cc -std=gnu11 -Wall -Wextra -I"$WORK" -o "$WORK/t" "$WORK/t.c" || {
  echo "FAIL: compile"
  exit 1
}
rc=0
"$WORK/t" || rc=1
while read -r kind; do
  if grep -qF "strcasecmp(argv[3], \"$kind\")" "$AVCTL"; then
    echo "  PASS: avctl accepts kind \"$kind\""
  else
    echo "  FAIL: avctl rejects kind \"$kind\""
    rc=1
  fi
done < <("$WORK/t" names)
exit "$rc"
