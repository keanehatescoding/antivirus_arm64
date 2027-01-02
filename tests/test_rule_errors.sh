#!/usr/bin/env bash
#
# tests/test_rule_errors.sh - a rule file with errors costs avd that file
# and nothing else (load_rules() in userspace/avd/avd.c).
#
# libyara refuses to go on with a compiler that has seen an error: the next
# yr_compiler_add_file() or yr_compiler_get_rules() fails an assert() and
# aborts the process. avd used to do exactly that, so one typo in one rule
# file kept it from starting.
#
# Runs avd's own load_rules() on directories with broken files in them and
# looks at which rules come out. No root, no kernel module.
#   tests/test_rule_errors.sh
#
set -u

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AVD_DIR="$REPO_ROOT/userspace/avd"
PKG_CONFIG="${PKG_CONFIG:-pkg-config}"

if ! "$PKG_CONFIG" --exists libnl-genl-3.0 yara 2>/dev/null; then
    echo "FAIL: libnl-genl-3.0 and yara dev packages are required (see 'make -C userspace/avd checkdeps')"
    exit 1
fi

BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/av_test_rule_errors.XXXXXX")" || exit 1
# shellcheck disable=SC2317,SC2329
# False positive: cleanup() IS invoked, via `trap` on the next line.
cleanup() { rm -rf "$BUILD_DIR"; }
trap cleanup EXIT

PASS=0
FAIL=0
pass() { echo "PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

cat > "$BUILD_DIR/load.c" <<'EOF'
/* Prints "rule <name>" for every rule load_rules(argv[1]) ends up with. */
#define main avd_real_main
#include "avd.c"
#undef main

int main(int argc, char **argv) {
  YR_RULE *rule;

  if (argc != 2)
    return 2;
  if (load_rules(argv[1]) != 0)
    return 3;
  yr_rules_foreach(compiled_rules, rule) printf("rule %s\n", rule->identifier);
  yr_rules_destroy(compiled_rules);
  yr_finalize();
  return 0;
}
EOF

LIBS="$("$PKG_CONFIG" --libs libnl-genl-3.0 yara) $("$PKG_CONFIG" --libs fuzzy 2>/dev/null || echo -lfuzzy) -lpthread"
read -r -a CFLAGS_DEPS <<<"$("$PKG_CONFIG" --cflags libnl-genl-3.0 yara)"
read -r -a LIBS_DEPS <<<"$LIBS"
# AddressSanitizer: what a failed compile leaves behind has to be freed.
if ! make -C "$AVD_DIR" >"$BUILD_DIR/make.log" 2>&1 ||
   ! cc -Wall -Wextra -Wno-unused-function -O1 -g -fsanitize=address,undefined \
        -I"$AVD_DIR" "${CFLAGS_DEPS[@]}" -o "$BUILD_DIR/load" "$BUILD_DIR/load.c" \
        "$AVD_DIR/sha256.c" "$AVD_DIR/tlsh_core.c" "$AVD_DIR/tlsh_shim.c" "${LIBS_DEPS[@]}" >>"$BUILD_DIR/make.log" 2>&1; then
    echo "FAIL: build failed"
    cat "$BUILD_DIR/make.log"
    exit 1
fi

good() { # good <file> <rule> [condition]
    echo "rule $2 { condition: ${3:-false} }" > "$DIR/$1"
}
broken() { echo "rule $2 { condition: no_such_thing }" > "$DIR/$1"; }

newdir() { DIR="$BUILD_DIR/$1"; mkdir "$DIR"; }

# load <description> <expected rules, sorted, space separated>
load() {
    local got
    "$BUILD_DIR/load" "$DIR" > "$BUILD_DIR/out" 2> "$BUILD_DIR/err"
    RC=$?
    got="$(sed -n 's/^rule //p' "$BUILD_DIR/out" | sort | tr '\n' ' ')"
    if [ "$RC" -eq 0 ] && [ "$got" = "${2:+$2 }" ]; then
        pass "$1"
    else
        fail "$1 (exit status $RC, rules: $got)"
        sed 's/^/    /' "$BUILD_DIR/err"
    fi
}

# reported <description> <file> <times>: how often it is reported as skipped
reported() {
    local n
    n="$(grep -cF "compiling $DIR/$2 - skipping" "$BUILD_DIR/err")"
    if [ "$n" -eq "$3" ]; then pass "$1"; else fail "$1 (reported $n times)"; fi
}

newdir none
good a.yar A; good b.yara B; echo "rule Not {" > "$DIR/notes.txt"
load "only good files: all loaded, other file names ignored" "A B"

# Not hardened, avd reads a rule file as a stream, so a named pipe works.
newdir pipe
good a.yar A; mkfifo "$DIR/p.yar"
echo "rule Piped { condition: false }" | timeout 20 tee "$DIR/p.yar" > /dev/null &
load "a named pipe with a writer is read like a file" "A Piped"
wait "$!"

# Directory order is up to the file system, so put a broken file between
# many good ones, wherever they land.
newdir one
for i in 10 11 12 13 14 15 16 17; do good "g$i.yar" "G$i"; done
broken bad.yar Bad
GOOD="G10 G11 G12 G13 G14 G15 G16 G17"
load "one broken file among eight good ones: the eight are loaded" "$GOOD"
reported "the broken file is reported once" bad.yar 1
if [ "$(grep -c '^avd: loaded rules from ' "$BUILD_DIR/out")" -eq 8 ] &&
   ! grep -qF 'loaded rules from '"$DIR/bad.yar" "$BUILD_DIR/out"; then
    pass "each good file is reported as loaded once, the broken one is not"
else
    fail "wrong 'loaded rules from' lines"; grep '^avd:' "$BUILD_DIR/out"
fi

broken bad2.yar Bad2
# shellcheck disable=SC2016 # $a is YARA's
echo 'rule Bad3 { strings: $a = "x' > "$DIR/bad3.yar"
echo 'this is not a rule' > "$DIR/bad4.yara"
load "four broken files of different kinds: the eight are still loaded" "$GOOD"
for f in bad.yar bad2.yar bad3.yar bad4.yara; do
    reported "$f is reported once" "$f" 1
done

# A file whose first rule is fine and whose second is not.
newdir half
good a.yar A
printf 'rule First { condition: true }\nrule Second { condition: no_such_thing }\n' > "$DIR/half.yar"
load "a file with one good and one bad rule is left out as a whole" "A"

newdir alone
broken bad.yar Bad
load "a broken file on its own: no rules, no crash" ""
if grep -qF 'no valid rule files loaded' "$BUILD_DIR/err"; then
    pass "avd warns that no rules were loaded"
else
    fail "no warning about an empty rule set"
fi

newdir empty
load "an empty directory: no rules" ""

newdir twins
good a.yar Same; good b.yar Same; good c.yar Other
load "a rule name used in two files: one of them and the rest are loaded" "Other Same"
if [ "$(grep -c 'skipping$' "$BUILD_DIR/err")" -eq 1 ]; then
    pass "one of the two files is skipped"
else
    fail "expected exactly one skipped file"; cat "$BUILD_DIR/err"
fi

# An included file, and a rule that needs it: libyara resolves the include
# itself. Broken files next to it must not change that.
newdir include
mkdir "$DIR/inc"
echo 'rule Base { condition: false }' > "$DIR/inc/base.inc"
printf 'include "%s"\nrule User { condition: Base }\n' "$DIR/inc/base.inc" > "$DIR/user.yar"
broken bad.yar Bad
load "a rule that needs another one survives a broken neighbour" "Base User"

# The same across two files, which works when the one that is needed comes
# first in the directory. That order is the file system's choice, so make the
# files and then see which is which.
newdir across
broken bad.yar Bad
: > "$DIR/one.yar"
: > "$DIR/two.yar"
{ read -r FIRST; read -r SECOND; } < <(find "$DIR" -name '*o*.yar')
echo 'rule Base { condition: false }' > "$FIRST"
echo 'rule User { condition: Base }' > "$SECOND"
load "a rule that needs a rule in another file survives a broken neighbour" "Base User"

newdir unreadable
good a.yar A
ln -s "$DIR/missing" "$DIR/gone.yar"
broken bad.yar Bad
load "a file that cannot be opened is skipped" "A"
if [ "$(grep -cF "could not open rule file $DIR/gone.yar" "$BUILD_DIR/err")" -eq 1 ]; then
    pass "it is reported once"
else
    fail "expected one 'could not open' line"; cat "$BUILD_DIR/err"
fi

DIR="$BUILD_DIR/missing_dir"
"$BUILD_DIR/load" "$DIR" > "$BUILD_DIR/out" 2> "$BUILD_DIR/err"
RC=$?
if [ "$RC" -eq 3 ] && grep -qF 'could not open rules directory' "$BUILD_DIR/err"; then
    pass "a missing rules directory is still an error"
else
    fail "missing rules directory: exit status $RC"
fi

# The whole daemon. Registering with the kernel module comes after loading, so
# whatever that step says shows that avd got there. Without the module avd
# then exits; with it, avd goes on until the time limit.
DIR="$BUILD_DIR/one"
mkdir "$BUILD_DIR/quarantine"
: > "$BUILD_DIR/corpus"
timeout -k 5 10 "$AVD_DIR/avd" "$DIR" "$BUILD_DIR/corpus" \
    "$BUILD_DIR/quarantine" "$BUILD_DIR/corpus" "$BUILD_DIR/control.sock" \
    > "$BUILD_DIR/out" 2>&1
RC=$?
if [ "$RC" -lt 126 ] &&
   grep -qE 'could not resolve family|failed to register with|registered with kernel module' \
        "$BUILD_DIR/out"; then
    pass "avd itself starts with broken files in its rules directory"
else
    fail "avd with broken rule files: exit status $RC"
    tail -n 5 "$BUILD_DIR/out"
fi

# stdout is a file here, as it is a socket under systemd. Its lines have to
# come out when they are written, not when avd exits: the scan workers take
# the same setting over, and what a killed one still held back would be lost.
SOCK_LINE=$(grep -nm1 '^avd: control socket: ' "$BUILD_DIR/out" | cut -d: -f1)
REG_LINE=$(grep -nEm1 'could not resolve family|failed to register with|registered with kernel module' \
    "$BUILD_DIR/out" | cut -d: -f1)
if [ -n "$SOCK_LINE" ] && [ -n "$REG_LINE" ] && [ "$SOCK_LINE" -lt "$REG_LINE" ]; then
    pass "avd's log lines are written out one by one"
else
    fail "avd holds its log lines back (line '$SOCK_LINE', expected before '$REG_LINE')"
fi

echo
echo "rule_errors: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
