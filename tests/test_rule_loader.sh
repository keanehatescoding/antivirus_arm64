#!/usr/bin/env bash
#
# tests/test_rule_loader.sh - in hardened mode the rules and corpora are
# parsed by an unprivileged process (#102; rules_load_isolated() in
# userspace/avd/avd.c, sp_config.loader in scanproc_harden.h).
#
# Four parts, all on the real kernel:
#   1. the loader's filter: reading files and writing its result work, and
#      each thing it must not do kills it
#   2. the loader while it is parsing (held there by a rule file that is a
#      FIFO): its uid, capabilities, NO_NEW_PRIVS and seccomp mode
#   3. end to end: rules only root may read load, the daemon itself never
#      holds them, and hardened workers, a replacement too, convict through
#      YARA, the fuzzy corpus and the TLSH corpus. Refusals: no rules
#      directory, a root user, an `include` only root may read, a result
#      that is malformed
#   4. avd.c: main() has no other way to load rules in hardened mode
#
# Needs root and the avd build dependencies. Run by
# tests/test_scanproc_harden.sh, which has checked both; on its own it SKIPs
# without root. AV_HARDEN_REQUIRED=1 turns a skip into a failure.
#
set -u

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AVD_DIR="$REPO_ROOT/userspace/avd"
PKG_CONFIG="${PKG_CONFIG:-pkg-config}"

if [ "$(id -u)" -ne 0 ]; then
    if [ "${AV_HARDEN_REQUIRED:-0}" = "1" ]; then
        echo "FAIL: needs root (AV_HARDEN_REQUIRED=1, so this is not a skip)"
        exit 1
    fi
    echo "SKIP: needs root (the loader gives up privileges)"
    exit 0
fi

BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/av_test_rule_loader.XXXXXX")" || exit 1
# shellcheck disable=SC2317,SC2329
# False positive: cleanup() IS invoked, via `trap` on the next line.
cleanup() { rm -rf "$BUILD_DIR"; }
trap cleanup EXIT

FAIL=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAIL=1; }
report() { # <output file>: turn the harness's own lines into ours
    while IFS= read -r line; do
        case "$line" in
            PASS:*) pass "${line#PASS: }" ;;
            FAIL:*) fail "${line#FAIL: }" ;;
        esac
    done <"$1"
}

cat > "$BUILD_DIR/loader.c" <<'EOF'
#define _GNU_SOURCE
#define main avd_real_main
#include "avd.c"
#undef main
#include <sys/uio.h>

#ifdef KILL_STUB /* built with -Dkill=kill_stub */
int kill_stub(pid_t pid, int sig) {
  (void)pid;
  (void)sig;
  return 0;
}
#endif

static int bad;
static void check(const char *what, int ok) {
  printf("%s %s\n", ok ? "PASS:" : "FAIL:", what);
  bad |= !ok;
}

/* ---- part 1 ---- */

/* Run case `which` as a hardened loader. 0 = finished, -SIG = killed. */
static int run(int which, int out, int other) {
  int st;
  pid_t pid = fork();

  if (pid == 0) {
    struct sp_config c = {.uid = 65534, .gid = 65534, .loader = true,
                          .data_limit = 512UL << 20, .fsize_limit = 4096,
                          .ipc_fd = out, .parent = getppid()};
    struct iovec iov = {(void *)"x", 1};
    int r = sp_harden(&c);

    if (r)
      _exit(100 + r);
    switch (which) {
    case 0: {
      char b[1];
      int fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);

      _exit(!(fd >= 0 && read(fd, b, 1) == 1 && write(out, "x", 1) == 1));
    }
    case 1: _exit(!(open("/etc/shadow", O_RDONLY) < 0 && errno == EACCES));
    case 2: { /* past fsize_limit: an error, not a signal */
      char big[4096] = {0};

      if (lseek(out, 4096, SEEK_SET) != 4096)
        _exit(2);
      _exit(!(write(out, big, sizeof(big)) < 0 && errno == EFBIG));
    }
    case 3: open("/dev/null", O_WRONLY); break;
    case 4: open("/dev/null", O_RDWR); break;
    case 5: open("/tmp/avd_loader_must_not_exist", O_RDONLY | O_CREAT, 0600);
            break;
    case 6: open("/dev/null", O_RDONLY | O_TRUNC); break;
    case 7: write(other, "x", 1); break;
    case 8: socket(AF_INET, SOCK_STREAM, 0); break;
    case 9: send(other, "x", 1, 0); break;
    case 10: fork(); break;
    case 11: syscall(__NR_execve, "/bin/true", NULL, NULL); break;
    case 12: kill(getppid(), 0); break;
    case 13: writev(out, &iov, 1); break;
    case 14: mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0); break;
    case 15: unlinkat(AT_FDCWD, "/tmp/avd_loader_must_not_exist", 0); break;
    case 16: syscall(__NR_ptrace, 0, 0, 0, 0); break;
    }
    _exit(50);
  }
  if (pid < 0 || waitpid(pid, &st, 0) != pid)
    return 1000;
  return WIFSIGNALED(st) ? -WTERMSIG(st) : WEXITSTATUS(st);
}

static int filter_main(void) {
  static const struct {
    int which, want;
    const char *what;
  } t[] = {
      {0, 0, "the loader can open a file for reading and write its result"},
      {1, 0, "it cannot open a file only root may read"},
      {2, 0, "its result has a size limit, reported as an error"},
      {3, -SIGSYS, "opening for writing kills it"},
      {4, -SIGSYS, "opening for reading and writing kills it"},
      {5, -SIGSYS, "creating a file kills it"},
      {6, -SIGSYS, "truncating a file kills it"},
      {7, -SIGSYS, "writing to another descriptor kills it"},
      {8, -SIGSYS, "a socket kills it"},
      {9, -SIGSYS, "sending on an inherited socket kills it"},
      {10, -SIGSYS, "fork kills it"},
      {11, -SIGSYS, "running a program kills it"},
      {12, -SIGSYS, "kill() kills it"},
      {13, -SIGSYS, "writev() to anything but the log kills it"},
      {14, -SIGSYS, "a shared mapping kills it"},
      {15, -SIGSYS, "deleting a file kills it"},
      {16, -SIGSYS, "ptrace kills it"},
  };
  int sv[2];
  int out = rules_memfd();

  if (out < 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
    return 2;
  for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
    int r = run(t[i].which, out, sv[0]);

    check(t[i].what, r == t[i].want);
    if (r != t[i].want)
      printf("  (returned %d, want %d)\n", r, t[i].want);
  }
  return bad;
}

/* ---- part 3 ---- */

static void scan(const char *path, struct scan_result *r) {
  uid_t ou;
  int fd = open(path, O_RDONLY);

  if (fd < 0) {
    perror(path);
    exit(2);
  }
  scan_dispatch(fd, path, NULL, 1, true, NULL, r, &ou);
  close(fd);
}

static void convicts(const char *who, const char *path, const char *rule) {
  struct scan_result r;
  char what[160];

  scan(path, &r);
  snprintf(what, sizeof(what), "%s: convicted by %s", who, rule);
  check(what, r.verdict == AV_VERDICT_MALICIOUS && !r.unavailable &&
                  strstr(r.rule_name, rule) != NULL);
}

static void all_convict(const char *who, char **f) {
  struct scan_result r;
  char what[160];

  convicts(who, f[0], "Loader_Marker");
  convicts(who, f[1], "Fuzzy:loader-fuzzy");
  convicts(who, f[2], "TLSH:loader-tlsh");
  scan(f[3], &r);
  snprintf(what, sizeof(what), "%s: an unrelated file is clean", who);
  check(what, r.verdict == AV_VERDICT_CLEAN && !r.incomplete &&
                  !r.unavailable);
}

/* argv: rules fuzzy tlsh f_yara f_fuzzy f_tlsh f_clean */
static int e2e_main(char **a) {
  pid_t old;
  int i;

  check("rules and corpora only root may read are loaded",
        rules_load_isolated(a[0], a[1], a[2]) == 0);
  if (bad)
    return 1;
  check("the daemon holds neither rules nor corpora",
        !compiled_rules && !fuzzy_corpus && !tlsh_corpus && rules_img);
  check("STATUS has the numbers", rules_in_workers &&
        rules_in_workers_fuzzy == 1 && rules_in_workers_tlsh == 1);
  check("the loaded rules are mapped read-only",
        (i = open("/dev/zero", O_RDONLY)) >= 0 &&
            read(i, (void *)(uintptr_t)rules_img, 1) < 0 && errno == EFAULT);
  close(i);
  check("hardened workers start", scanproc_init(1) == 0);
  if (bad)
    return 1;
  rules_img_release();
  check("the self-test passes", scanproc_selftest() == 0);
  all_convict("worker", a + 3);

  old = scanprocs[0].pid;
  check("respawn thread starts", scanproc_respawn_start() == 0);
  kill(old, SIGKILL);
  for (i = 0; i < 300; i++) {
    bool ok;

    pthread_mutex_lock(&scanproc_lock);
    ok = scanprocs[0].alive && scanprocs[0].pid != old;
    pthread_mutex_unlock(&scanproc_lock);
    if (ok)
      break;
    usleep(50000);
  }
  check("a killed worker is replaced", i < 300);
  all_convict("replacement", a + 3);
  scanproc_shutdown();
  return bad;
}

/* A loader that was taken over can write anything. */
static void image(const char *what, const void *data, size_t len, int starts) {
  void *m = mmap(NULL, len, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

  if (m == MAP_FAILED)
    exit(2);
  memcpy(m, data, len);
  rules_img = m;
  rules_img_len = len;
  check(what, (scanproc_init(1) == 0) == starts);
  scanproc_shutdown();
  scanproc_sup_stop();
  rules_img_release();
}

static int malformed_main(char **a) {
  struct rules_img_hdr h, g;
  const size_t fe = sizeof(struct fuzzy_corpus_entry);
  const size_t te = sizeof(struct tlsh_corpus_entry);
  size_t len;
  uint8_t *img;

  if (rules_load_isolated(a[0], a[1], a[2]) != 0)
    return 2;
  len = rules_img_len;
  img = malloc(len);
  if (!img)
    return 2;
  memcpy(img, rules_img, len);
  memcpy(&h, img, sizeof(h));
  rules_img_release();

  check("size check: the real result passes", rules_img_sane(&h, len));
  check("size check: one byte short", !rules_img_sane(&h, len - 1));
  check("size check: one byte long", !rules_img_sane(&h, len + 1));
  check("size check: no room for a header", !rules_img_sane(&h, sizeof(h) - 1));
  g = h;
  g.magic++;
  check("size check: wrong magic", !rules_img_sane(&g, len));
  g = h;
  g.rules_len = 0;
  check("size check: no rules",
        !rules_img_sane(&g, sizeof(h) + fe * h.fuzzy_count + te * h.tlsh_count));
  g = h;
  /* times fe wraps to a small number, and rules_len makes up the rest, so
   * that only the limit on the count itself can refuse it */
  g.fuzzy_count = UINT64_MAX / fe + 2;
  g.rules_len = len - sizeof(h) - (size_t)(g.fuzzy_count * fe) -
                te * h.tlsh_count;
  check("size check: a fuzzy count that overflows", !rules_img_sane(&g, len));
  g = h;
  g.tlsh_count = UINT64_MAX / te + 2;
  g.rules_len = len - sizeof(h) - (size_t)(g.tlsh_count * te) -
                fe * h.fuzzy_count;
  check("size check: a TLSH count that overflows", !rules_img_sane(&g, len));

  image("the real result starts workers", img, len, 1);
  {
    size_t at = len - h.rules_len;
    uint8_t *m = malloc(len);

    if (!m)
      return 2;
    memcpy(m, img, len);
    memset(m + at, 0x41, h.rules_len);
    image("compiled rules that are garbage: no worker, avd does not start", m,
          len, 0);
    memcpy(m, img, len);
    g = h;
    g.rules_len = h.rules_len / 2;
    memcpy(m, &g, sizeof(g));
    image("compiled rules cut in half: the same", m, at + g.rules_len, 0);
    /* Strings without an end are ended, not read past. */
    memcpy(m, img, len);
    memset(m + sizeof(h), 'A', fe * h.fuzzy_count + te * h.tlsh_count);
    image("corpus entries without a terminator are survived", m, len, 1);
    free(m);
  }
  free(img);
  return bad;
}

/* Corpora with one entry each, made from the two files. */
static int corpora_main(char **a) {
  char h[FUZZY_MAX_RESULT], t[AV_TLSH_HASH_BUFSZ];
  FILE *f = fopen(a[0], "w"), *g = fopen(a[1], "w");
  int fd = open(a[3], O_RDONLY);

  if (!f || !g || fd < 0 || fuzzy_hash_filename(a[2], h) != 0 ||
      av_tlsh_hash_fd(fd, t, sizeof(t), (size_t)-1) != 0)
    return 2;
  fprintf(f, "%s,loader-fuzzy\n", h);
  fprintf(g, "%s,loader-tlsh\n", t);
  return fclose(f) | fclose(g);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  avd_scan_procs_harden = 1;
  if (argc == 2 && !strcmp(argv[1], "filter"))
    return filter_main();
  if (argc == 6 && !strcmp(argv[1], "corpora"))
    return corpora_main(argv + 2);
  if (argc == 9 && !strcmp(argv[1], "e2e"))
    return e2e_main(argv + 2);
  if (argc == 5 && !strcmp(argv[1], "malformed"))
    return malformed_main(argv + 2);
  if (argc == 5 && !strcmp(argv[1], "load"))
    return rules_load_isolated(argv[2], argv[3], argv[4]) == 0 ? 0 : 3;
  return 2;
}
EOF
build() { # <output> [compiler flags...]
    local out="$1"
    shift
    # shellcheck disable=SC2046 # pkg-config output is meant to word-split
    cc -Wall -Wextra -Wno-unused-result -O1 "$@" -I"$AVD_DIR" \
        $("$PKG_CONFIG" --cflags libnl-genl-3.0 yara) \
        "$BUILD_DIR/loader.c" "$AVD_DIR/sha256.c" "$AVD_DIR/tlsh_core.c" \
        "$AVD_DIR/tlsh_shim.c" -o "$out" \
        $("$PKG_CONFIG" --libs libnl-genl-3.0 yara) -lfuzzy -lpthread -lm \
        2>"$BUILD_DIR/cc.log"
}
if ! build "$BUILD_DIR/loader"; then
    grep -E 'error' "$BUILD_DIR/cc.log" | head -5
    echo "FAIL: could not build the harness"
    exit 1
fi
LOADER="$BUILD_DIR/loader"

run() { # <title> <args...>
    local title="$1" rc
    shift
    echo "== $title =="
    timeout 60 "$LOADER" "$@" >"$BUILD_DIR/out" 2>"$BUILD_DIR/err"
    rc=$?
    report "$BUILD_DIR/out"
    if [ "$rc" -ne 0 ]; then
        fail "harness '$1' exited with status $rc"
        tail -8 "$BUILD_DIR/err"
    fi
}

# ----------------------------------------------------------------- part 1
run "the loader's filter on the real kernel" filter

# ----------------------------------------------------------------- part 2
echo "== the loader while it parses =="
# An `include` of a FIFO holds it there: libyara's open() waits for a writer.
# The loader has to be able to search the directories by then.
chmod 0711 "$BUILD_DIR"
mkdir -m 0755 "$BUILD_DIR/fifo"
mkfifo -m 0644 "$BUILD_DIR/fifo/wait.inc"
printf 'include "%s"\nrule Held { condition: false }\n' "$BUILD_DIR/fifo/wait.inc" \
    > "$BUILD_DIR/fifo/held.yar"
timeout 60 "$LOADER" load "$BUILD_DIR/fifo" /nonexistent /nonexistent \
    >"$BUILD_DIR/out" 2>"$BUILD_DIR/err" &
RUN_PID=$!
LPID=""
# timeout -> harness -> loader, so its grandparent is RUN_PID.
for _ in $(seq 100); do
    LPID="$(cat /proc/[0-9]*/status 2>/dev/null | awk -v top="$RUN_PID" '
        $1 == "Name:" {name = $2}
        $1 == "Pid:" {pid = $2}
        $1 == "PPid:" {parent[pid] = $2}
        $1 == "Seccomp:" && $2 == 2 && name == "avd-rules" {found[pid]}
        END {for (p in found) if (parent[parent[p]] == top) print p}')"
    [ -n "$LPID" ] && break
    sleep 0.1
done
if [ -z "$LPID" ]; then
    fail "no loader with a seccomp filter was found while it parses"
else
    cp "/proc/$LPID/status" "$BUILD_DIR/status"
    st() { awk -v k="$1:" '$1 == k {$1 = ""; sub(/^ /, ""); print}' "$BUILD_DIR/status"; }
    pass "the loader has its filter by the time it follows an include"
    nobody="$(id -u nobody)"
    if [ "$(st Uid)" = "$nobody $nobody $nobody $nobody" ]; then
        pass "it runs as nobody"
    else
        fail "the loader's uids are $(st Uid)"
    fi
    if [ -z "$(st Groups)" ]; then
        pass "it has no supplementary groups"
    else
        fail "the loader has groups: $(st Groups)"
    fi
    if [ "$(st CapEff)$(st CapPrm)$(st CapInh)$(st CapBnd)$(st CapAmb)" = \
         "$(printf '0%.0s' $(seq 80))" ]; then
        pass "it has no capabilities, and can gain none"
    else
        fail "the loader has capabilities: $(st CapEff) $(st CapPrm) $(st CapBnd)"
    fi
    if [ "$(st NoNewPrivs)" = 1 ]; then
        pass "NO_NEW_PRIVS is set"
    else
        fail "NO_NEW_PRIVS is not set"
    fi
fi
# Opened for both ends, so this does not wait if the loader is gone.
exec 9<>"$BUILD_DIR/fifo/wait.inc"
wait "$RUN_PID"
RC=$?
exec 9>&-
if [ "$RC" -eq 0 ]; then
    pass "and it finishes once it can go on"
else
    fail "the held loader ended with status $RC"
    tail -5 "$BUILD_DIR/err"
fi

# ----------------------------------------------------------------- part 3
R="$BUILD_DIR/rules"
mkdir -m 0700 "$R" "$BUILD_DIR/corpus"
cat > "$R/marker.yar" <<'EOF'
rule Loader_Marker {
    meta: weight = 100 override = true
    strings: $a = "AVD-RULE-LOADER-MARKER"
    condition: $a
}
EOF
chmod 0600 "$R/marker.yar"
echo 'xx AVD-RULE-LOADER-MARKER xx' > "$BUILD_DIR/f_yara"
head -c 30000 /dev/urandom > "$BUILD_DIR/f_fuzzy"
head -c 30000 /dev/urandom > "$BUILD_DIR/f_tlsh"
head -c 30000 /dev/urandom > "$BUILD_DIR/f_clean"
C="$BUILD_DIR/corpus"
if ! "$LOADER" corpora "$C/fuzzy" "$C/tlsh" "$BUILD_DIR/f_fuzzy" "$BUILD_DIR/f_tlsh"; then
    fail "could not make the corpora"
fi
chmod 0600 "$C/fuzzy" "$C/tlsh"
run "hardened start-up, end to end" e2e "$R" "$C/fuzzy" "$C/tlsh" \
    "$BUILD_DIR/f_yara" "$BUILD_DIR/f_fuzzy" "$BUILD_DIR/f_tlsh" "$BUILD_DIR/f_clean"
run "a result that is not what the loader writes" malformed "$R" "$C/fuzzy" "$C/tlsh"

echo "== what cannot be loaded =="
load() { # <rules dir> [VAR=value]: sets RC; output in $BUILD_DIR/out
    timeout 60 env "${2:-AVD_X=1}" "$LOADER" load "$1" /nonexistent /nonexistent \
        >"$BUILD_DIR/out" 2>&1
    RC=$?
}
load "$R"
if [ "$RC" -eq 0 ] && grep -q "fuzzy matching disabled" "$BUILD_DIR/out"; then
    pass "missing corpora are reported and not fatal"
else
    fail "missing corpora: status $RC"
fi
load /nonexistent
if [ "$RC" -eq 3 ] && grep -q "could not open rules directory" "$BUILD_DIR/out"; then
    pass "a missing rules directory stops avd"
else
    fail "missing rules directory: status $RC"
fi
load "$R" AVD_SCAN_PROCS_USER=root
if [ "$RC" -eq 3 ]; then
    pass "AVD_SCAN_PROCS_USER=root is refused"
else
    fail "AVD_SCAN_PROCS_USER=root: status $RC"
fi

# `include` opens its file while compiling, which must not happen as root.
# $BUILD_DIR is searchable by the loader since part 2, or the readable file
# would fail as well.
mkdir -m 0755 "$BUILD_DIR/inc_ok" "$BUILD_DIR/inc_no" "$BUILD_DIR/parts"
echo 'rule Part { condition: filesize > 1 }' | tee "$BUILD_DIR/parts/open.inc" \
    > "$BUILD_DIR/parts/secret.inc"
chmod 0644 "$BUILD_DIR/parts/open.inc"
chmod 0600 "$BUILD_DIR/parts/secret.inc"
printf 'include "../parts/open.inc"\nrule A { condition: Part }\n' > "$BUILD_DIR/inc_ok/a.yar"
printf 'include "../parts/secret.inc"\nrule A { condition: Part }\n' > "$BUILD_DIR/inc_no/a.yar"
echo 'rule Plain { condition: false }' > "$BUILD_DIR/inc_no/plain.yar"
load "$BUILD_DIR/inc_ok"
if [ "$RC" -eq 0 ] && grep -q "loaded rules from .*/inc_ok/a.yar" "$BUILD_DIR/out"; then
    pass "an include the unprivileged user may read works"
else
    fail "readable include: status $RC"
    tail -5 "$BUILD_DIR/out"
fi
load "$BUILD_DIR/inc_no"
if ! grep -q "loaded rules from .*/a.yar" "$BUILD_DIR/out" &&
   grep -q "error(s) compiling .*/a.yar" "$BUILD_DIR/out"; then
    pass "an include only root may read is not opened"
else
    fail "an include only root may read was loaded"
fi
if [ "$RC" -eq 0 ] && grep -q "loaded rules from .*/plain.yar" "$BUILD_DIR/out"; then
    pass "and costs only the rule file that asks for it"
else
    fail "a failed include: status $RC"
    tail -5 "$BUILD_DIR/out"
fi

# Broken files make the loader start over and read the others again, from
# descriptors only: as nobody it could not open them a second time.
mkdir -m 0700 "$BUILD_DIR/some_bad"
for i in 1 2 3 4 5 6; do
    echo "rule Good$i { condition: false }" > "$BUILD_DIR/some_bad/good$i.yar"
done
for i in 1 2 3; do
    echo "rule Bad$i { condition: no_such_thing }" > "$BUILD_DIR/some_bad/bad$i.yar"
done
chmod 0600 "$BUILD_DIR/some_bad/"*
load "$BUILD_DIR/some_bad"
if [ "$RC" -eq 0 ] && [ "$(grep -c "loaded rules from .*/good" "$BUILD_DIR/out")" -eq 6 ] &&
   [ "$(grep -c "error(s) compiling .*/bad" "$BUILD_DIR/out")" -eq 3 ]; then
    pass "broken root-only rule files are skipped, the good ones loaded"
else
    fail "three broken files among six good ones: status $RC"
    tail -5 "$BUILD_DIR/out"
fi

# Nobody writes to this one, so waiting for it would end in the time limit.
mkdir -m 0755 "$BUILD_DIR/pipe"
mkfifo "$BUILD_DIR/pipe/pipe.yar"
echo 'rule Plain { condition: false }' > "$BUILD_DIR/pipe/plain.yar"
load "$BUILD_DIR/pipe"
if [ "$RC" -eq 0 ] && grep -q "pipe/pipe.yar is not a regular file" "$BUILD_DIR/out" &&
   ! grep -q "loaded rules from .*/pipe.yar" "$BUILD_DIR/out" &&
   grep -q "loaded rules from .*/plain.yar" "$BUILD_DIR/out"; then
    pass "a named pipe among the rule files is reported and skipped"
else
    fail "a named pipe among the rule files: status $RC"
    tail -5 "$BUILD_DIR/out"
fi

# Short of descriptors avd must not start with less than it was given. Where
# exactly it runs out depends on the libraries, so try a range of limits.
STARTED=0 REFUSED=0 PARTIAL=""
for limit in $(seq 8 32); do
    (ulimit -n "$limit" && exec timeout 60 "$LOADER" load "$BUILD_DIR/some_bad" \
        "$C/fuzzy" "$C/tlsh") >"$BUILD_DIR/out" 2>&1
    RC=$?
    if [ "$RC" -ne 0 ]; then
        REFUSED=$((REFUSED + 1))
    elif grep -q "disabled\|could not open" "$BUILD_DIR/out"; then
        PARTIAL="$PARTIAL $limit"
    else
        STARTED=$((STARTED + 1))
    fi
done
if [ -z "$PARTIAL" ] && [ "$STARTED" -gt 0 ] && [ "$REFUSED" -gt 0 ]; then
    pass "with too few descriptors avd does not start without a rule file or corpus"
else
    fail "descriptor limits: $STARTED started, $REFUSED refused, started with parts missing at:$PARTIAL"
fi

# A loader that is late and that SIGKILL does not end (a hung mount): here
# the one held by the FIFO from part 2, with kill() replaced by a stub. It dies with the
# harness (PR_SET_PDEATHSIG).
if build "$BUILD_DIR/stuck" -DRULES_LOADER_TIMEOUT_MS=300 -Dkill=kill_stub -DKILL_STUB; then
    timeout 20 "$BUILD_DIR/stuck" load "$BUILD_DIR/fifo" /nonexistent /nonexistent \
        >"$BUILD_DIR/out" 2>&1
    RC=$?
    if [ "$RC" -eq 3 ] && grep -q "did not finish in time" "$BUILD_DIR/out"; then
        pass "a loader that outlives SIGKILL does not hold up avd's exit"
    else
        fail "a loader that outlives SIGKILL: status $RC"
        tail -5 "$BUILD_DIR/out"
    fi
else
    fail "could not build the harness for a stuck loader"
fi

# ----------------------------------------------------------------- part 4
echo "== avd.c =="
# Every load in main(), in order, with the branches around the first one.
CALLS="$(awk '/^int main\(/{m=1} m' "$AVD_DIR/avd.c" | grep -oE \
    'if \(avd_scan_procs_harden\) \{|\} else \{|rules_load_isolated\(|load_(rules|fuzzy_corpus|tlsh_corpus)\(|scanproc_init\(|rules_img_release\(' \
    | tr '\n' '|')"
WANT='if (avd_scan_procs_harden) {|rules_load_isolated(|} else {|load_rules(|load_fuzzy_corpus(|load_tlsh_corpus(|'
BEFORE="${CALLS%%"$WANT"*}"
AFTER="${CALLS#*"$WANT"}"
if [ "$BEFORE" != "$CALLS" ] && [[ "$BEFORE$AFTER" != *load_* ]] &&
        [[ "$AFTER" == *"scanproc_init(|rules_img_release(|"* ]]; then
    pass "main() loads them itself only when not hardened"
else
    fail "main() does not load rules where expected: $CALLS"
fi

echo
if [ "$FAIL" -eq 0 ]; then
    echo "rule loader: all checks passed"
    exit 0
fi
echo "rule loader: FAILED"
exit 1
