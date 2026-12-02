#!/usr/bin/env bash
#
# tests/test_avd_socket.sh - exercises avd's control socket protocol
# (see docs/avd-socket-protocol.md): STATUS, VERDICTS RECENT, SCAN,
# and QUARANTINE LIST/RESTORE/DELETE. Runs everything as root (this
# script requires root anyway, for insmod/rmmod), but the SO_PEERCRED
# permission gate that rejects SCAN/QUARANTINE RESTORE/DELETE from a
# non-root peer is still covered: the "unprivileged peer rejected"
# section below makes a second connection with setpriv-dropped
# credentials (uid "nobody", never 0) alongside the root one the rest
# of this script uses.
#
# Unlike test_sigtable.sh (which expects the module already loaded and
# never touches avd), this script builds and loads the module AND
# starts avd itself, against a throwaway quarantine dir and control
# socket path - it does not touch your real /var/lib/av-quarantine or
# /run/avd/control.sock.
#
# RUN THIS ONLY IN YOUR VM, ideally from a fresh snapshot - it loads a
# kernel module, same caveat as test_detection.sh.
#
# Usage: sudo tests/test_avd_socket.sh
#
set -u

if [ "$(id -u)" -ne 0 ]; then
    echo "This script needs root (insmod/rmmod, and to exercise avd's"
    echo "root-only SCAN/QUARANTINE RESTORE/QUARANTINE DELETE verbs as root)."
    echo "Re-run with sudo."
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AV_DIR="$REPO_ROOT/av"
AVD_DIR="$REPO_ROOT/userspace/avd"
AVCTL_DIR="$REPO_ROOT/userspace/avctl"
AVCTL="$AVCTL_DIR/avctl"

# One private mktemp -d holding quarantine dir, socket, and sample file -
# not PID-derived /tmp/av_test_*_$$ paths: $$ is guessable and reusable,
# so a local attacker could pre-create any of these as a symlink and have
# the root-run test write through it (classic /tmp race). A random-suffix
# 0700 directory closes that off - same pattern as TEST_RULES_DIR below
# and tests/test_netlink.sh. The socket path stays under 108 bytes for
# AF_UNIX sun_path either way (mktemp suffix is only 6 random chars).
TEST_TMP_DIR="$(mktemp -d -- /tmp/av_test_socket.XXXXXX)" || exit 1
# 0711, not mktemp's default 0700: the unprivileged-peer section below
# connects as "nobody" to exercise avd's SO_PEERCRED gate, and a 0700
# root-owned dir would block that connect at path traversal (empty
# response, not the expected ERR permission denied). 0711 lets nobody
# traverse to the socket without listing the dir, and the random mktemp
# suffix keeps the full paths unguessable to anyone else.
chmod 0711 "$TEST_TMP_DIR"
TEST_QUARANTINE_DIR="$TEST_TMP_DIR/quarantine"
TEST_SOCK_PATH="$TEST_TMP_DIR/control.sock"
TEST_FILE="$TEST_TMP_DIR/sample.bin"
# Staged rules dir: production rules plus the tests/fixtures/test.yar
# fixture (EICAR_Test_String, needed by the SCAN-malicious section
# below). The fixture is deliberately NOT part of rules/ anymore (it
# never ships to production - see tests/fixtures/test.yar), so stage
# it here rather than pointing avd at rules/ directly.
TEST_RULES_DIR="$(mktemp -d "${TMPDIR:-/tmp}/av_test_rules.XXXXXX")" || exit 1
AVD_PID=""

# mktemp, not a fixed /tmp/av_socket_*.log path - this script runs as
# root, and a fixed world-writable-directory path is a classic
# symlink-planting target: another local user could pre-create a
# symlink there pointing anywhere, and a root redirect into it would
# truncate/overwrite whatever it points to. Same reasoning as
# userspace/avd/Makefile's checkdeps target.
BUILD_LOG="$(mktemp "${TMPDIR:-/tmp}/av_socket_build.XXXXXX")" || exit 1
INSMOD_LOG="$(mktemp "${TMPDIR:-/tmp}/av_socket_insmod.XXXXXX")" || exit 1
AVD_LOG="$(mktemp "${TMPDIR:-/tmp}/av_socket_avd.XXXXXX")" || exit 1
SOCAT_LOG="$(mktemp "${TMPDIR:-/tmp}/av_socket_socat.XXXXXX")" || exit 1
AVCTL_LOG="$(mktemp "${TMPDIR:-/tmp}/av_socket_avctl.XXXXXX")" || exit 1
RMMOD_LOG="$(mktemp "${TMPDIR:-/tmp}/av_socket_rmmod.XXXXXX")" || exit 1

PASS=0
FAIL=0
pass() { echo "  PASS: $1"; PASS=$((PASS+1)); }
fail() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
section() { echo; echo "== $1 =="; }

# Same toolchain-detection rationale as test_detection.sh - sudo
# strips any CC=clang LLVM=1 the caller's shell had exported, so
# detect the running kernel's actual build toolchain directly instead
# of trusting inherited environment variables.
MAKE_ARGS=()
if grep -q "clang version" /proc/version 2>/dev/null; then
    echo "Detected a Clang-built running kernel ($(uname -r)) - building with CC=clang LLVM=1"
    MAKE_ARGS=(CC=clang LLVM=1)
fi

cleanup() {
    section "cleanup"
    if [ -n "$AVD_PID" ] && kill -0 "$AVD_PID" 2>/dev/null; then
        kill "$AVD_PID" 2>/dev/null
        wait "$AVD_PID" 2>/dev/null
        echo "  avd stopped"
    fi
    rmmod av 2>/dev/null && echo "  module unloaded" || echo "  module already unloaded"
    rm -rf "$TEST_TMP_DIR" "$TEST_RULES_DIR"
    rm -f "$BUILD_LOG" "$INSMOD_LOG" "$AVD_LOG" "$SOCAT_LOG" "$AVCTL_LOG" "$RMMOD_LOG"
}
trap cleanup EXIT

section "build"
if make -C "$AV_DIR" "${MAKE_ARGS[@]}" clean >"$BUILD_LOG" 2>&1 && \
   make -C "$AV_DIR" "${MAKE_ARGS[@]}" >>"$BUILD_LOG" 2>&1 && \
   make -C "$AVD_DIR" >>"$BUILD_LOG" 2>&1 && \
   make -C "$AVCTL_DIR" >>"$BUILD_LOG" 2>&1; then
    pass "av.ko, avd, and avctl built"
else
    fail "build failed - see $BUILD_LOG"
    cat "$BUILD_LOG"
    exit 1
fi

section "load module"
if insmod "$AV_DIR/av.ko" 2>"$INSMOD_LOG"; then
    pass "module loaded"
else
    fail "insmod failed: $(cat "$INSMOD_LOG")"
    exit 1
fi
sleep 1

section "start avd (throwaway quarantine dir + control socket)"
mkdir -p "$TEST_QUARANTINE_DIR"
cp "$REPO_ROOT"/rules/*.yar "$TEST_RULES_DIR"/
cp "$REPO_ROOT"/tests/fixtures/test.yar "$TEST_RULES_DIR"/
(
    cd "$REPO_ROOT" || exit 1
    exec "$AVD_DIR/avd" "$TEST_RULES_DIR" corpus/fuzzy_hashes.txt "$TEST_QUARANTINE_DIR" \
        corpus/tlsh_hashes.txt "$TEST_SOCK_PATH" >"$AVD_LOG" 2>&1
) &
AVD_PID=$!

for _ in $(seq 1 20); do
    [ -S "$TEST_SOCK_PATH" ] && break
    sleep 0.5
done
if [ -S "$TEST_SOCK_PATH" ]; then
    pass "avd started and control socket exists"
else
    fail "avd did not create the control socket in time - see $AVD_LOG"
    cat "$AVD_LOG"
    exit 1
fi

export AVD_SOCK_PATH="$TEST_SOCK_PATH"

# STATUS/VERDICTS RECENT have no avctl subcommand (the GUI talks to
# them directly - see docs/avd-socket-protocol.md), so exercise the
# raw wire protocol with socat if it's available. Not a hard
# dependency: skip gracefully rather than failing the whole suite over
# a missing optional tool, since avctl already covers the
# security-relevant verbs (SCAN, QUARANTINE *) below either way.
section "STATUS / VERDICTS RECENT (raw protocol via socat)"
if command -v socat >/dev/null 2>&1; then
    STATUS_RESP="$(printf 'STATUS\n' | socat - "UNIX-CONNECT:$TEST_SOCK_PATH" 2>"$SOCAT_LOG")"
    if echo "$STATUS_RESP" | grep -q '^OK$' && echo "$STATUS_RESP" | grep -q '^COUNT 1$'; then
        pass "STATUS returns OK/COUNT 1"
    else
        fail "STATUS response malformed: $STATUS_RESP"
    fi
    # 16 tab fields: the 6 base STATUS fields, the 4 fanotify exec-gate
    # counters (#64 item 4: allowed/denied/undecided/overflows), and the
    # 6 aggregate scan metrics (#103: total/malicious/unavailable/
    # queue-peak/latency-sum-ms/latency-max-ms). The row is line 3 of OK/COUNT/row/END.
    STATUS_ROW="$(echo "$STATUS_RESP" | awk 'NR==3')"
    if [ "$(echo "$STATUS_ROW" | awk -F'\t' '{print NF}')" = "16" ]; then
        pass "STATUS row carries 16 fields (6 base + 4 fanotify + 6 scan metrics)"
    else
        fail "STATUS row field count wrong: $STATUS_ROW"
    fi

    VERDICTS_RESP="$(printf 'VERDICTS RECENT 5\n' | socat - "UNIX-CONNECT:$TEST_SOCK_PATH" 2>>"$SOCAT_LOG")"
    if echo "$VERDICTS_RESP" | grep -q '^OK$'; then
        pass "VERDICTS RECENT 5 returns OK"
    else
        fail "VERDICTS RECENT response malformed: $VERDICTS_RESP"
    fi

    BOGUS_RESP="$(printf 'NOT A REAL COMMAND\n' | socat - "UNIX-CONNECT:$TEST_SOCK_PATH" 2>>"$SOCAT_LOG")"
    if echo "$BOGUS_RESP" | grep -q '^ERR '; then
        pass "unknown command rejected with ERR"
    else
        fail "unknown command not rejected as expected: $BOGUS_RESP"
    fi
else
    echo "  SKIP: socat not installed - skipping raw-protocol STATUS/VERDICTS checks"
    echo "  (Arch/CachyOS: sudo pacman -S socat / Debian/Ubuntu: sudo apt install socat)"
fi

section "unprivileged peer rejected on SCAN/QUARANTINE RESTORE/QUARANTINE DELETE"
# Connects as an actual non-root peer (not just "pass a fake uid
# somewhere") so the daemon's real SO_PEERCRED gate - which reads the
# kernel-captured credentials of whoever connect()'d, not anything the
# client itself can claim - is what's under test. setpriv drops this
# root test script's privileges just for the socat child; the "nobody"
# user is used as a UID guaranteed to exist and never be 0 on any
# Linux system. Its primary GID is resolved numerically via `id -g`
# rather than passed to --regid as the literal name "nobody" - that
# name resolves fine on Arch/CachyOS (whose nobody user's own group is
# also named "nobody"), but Debian/Ubuntu's nobody user's primary
# group is "nogroup", not "nobody", so --regid=nobody would fail
# there with no group by that name to resolve, silently breaking this
# whole section. Unlike the STATUS/VERDICTS raw-protocol checks above
# (which are best-effort coverage for GUI convenience verbs), this section
# covers the SO_PEERCRED auth gate on security-relevant verbs - silently
# skipping it when socat/setpriv/nobody is missing would let a real
# auth-gate regression pass CI unnoticed, so missing tooling is a hard
# failure here, not a SKIP.
if command -v socat >/dev/null 2>&1 && command -v setpriv >/dev/null 2>&1 && \
   NOBODY_UID="$(id -u nobody 2>/dev/null)" && NOBODY_GID="$(id -g nobody 2>/dev/null)"; then
    unpriv_send() {
        # $1 = command line to send
        setpriv --reuid="$NOBODY_UID" --regid="$NOBODY_GID" --clear-groups \
            socat -t2 - "UNIX-CONNECT:$TEST_SOCK_PATH" <<<"$1" 2>>"$SOCAT_LOG"
    }

    UNPRIV_SCAN_RESP="$(unpriv_send "SCAN $TEST_FILE")"
    if echo "$UNPRIV_SCAN_RESP" | grep -q '^ERR permission denied'; then
        pass "unprivileged SCAN rejected"
    else
        fail "unprivileged SCAN not rejected as expected: $UNPRIV_SCAN_RESP"
    fi

    UNPRIV_RESTORE_RESP="$(unpriv_send "QUARANTINE RESTORE bogus-id")"
    if echo "$UNPRIV_RESTORE_RESP" | grep -q '^ERR permission denied'; then
        pass "unprivileged QUARANTINE RESTORE rejected"
    else
        fail "unprivileged QUARANTINE RESTORE not rejected as expected: $UNPRIV_RESTORE_RESP"
    fi

    UNPRIV_DELETE_RESP="$(unpriv_send "QUARANTINE DELETE bogus-id")"
    if echo "$UNPRIV_DELETE_RESP" | grep -q '^ERR permission denied'; then
        pass "unprivileged QUARANTINE DELETE rejected"
    else
        fail "unprivileged QUARANTINE DELETE not rejected as expected: $UNPRIV_DELETE_RESP"
    fi
else
    fail "socat/setpriv missing or \"nobody\" user/group unresolvable - cannot exercise unprivileged-peer auth gate"
    echo "  (Arch/CachyOS: sudo pacman -S socat util-linux / Debian/Ubuntu: sudo apt install socat util-linux)"
fi

section "SCAN a clean file"
printf 'just some harmless test bytes\n' > "$TEST_FILE"
if "$AVCTL" scan "$TEST_FILE" 2>"$AVCTL_LOG" | grep -q '^CLEAN:'; then
    pass "scan of a harmless file reports CLEAN"
else
    fail "expected CLEAN, got: $(cat "$AVCTL_LOG")"
fi

section "SCAN the EICAR test string (should convict via YARA)"
# shellcheck disable=SC2016
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$TEST_FILE"
SCAN_OUT="$("$AVCTL" scan "$TEST_FILE" 2>"$AVCTL_LOG")"
if echo "$SCAN_OUT" | grep -q '^MALICIOUS:'; then
    pass "EICAR scan reports MALICIOUS"
else
    fail "expected MALICIOUS, got: $SCAN_OUT ($(cat "$AVCTL_LOG"))"
fi
if [ ! -e "$TEST_FILE" ]; then
    pass "EICAR file was quarantined (original path gone)"
else
    fail "EICAR file still present at original path after a MALICIOUS scan"
fi

section "QUARANTINE LIST shows the quarantined EICAR file"
LIST_OUT="$("$AVCTL" quarantine list 2>"$AVCTL_LOG")"
if echo "$LIST_OUT" | grep -q "$TEST_FILE"; then
    pass "quarantine list shows the original path"
else
    fail "quarantine list missing expected entry: $LIST_OUT"
fi
QID="$(echo "$LIST_OUT" | tail -n +2 | awk -v f="$TEST_FILE" '$0 ~ f {print $1}' | head -1)"

section "QUARANTINE RESTORE puts it back"
if [ -n "$QID" ] && "$AVCTL" quarantine restore "$QID" >"$AVCTL_LOG" 2>&1; then
    pass "restore command succeeded"
else
    fail "restore command failed: $(cat "$AVCTL_LOG" 2>/dev/null) (id=$QID)"
fi
if [ -e "$TEST_FILE" ]; then
    pass "file exists at original path after restore"
else
    fail "file missing at original path after restore"
fi

section "re-scan + QUARANTINE DELETE removes it for good"
"$AVCTL" scan "$TEST_FILE" >/dev/null 2>&1  # re-quarantine (still the EICAR content)
LIST_OUT="$("$AVCTL" quarantine list 2>/dev/null)"
QID="$(echo "$LIST_OUT" | tail -n +2 | awk -v f="$TEST_FILE" '$0 ~ f {print $1}' | head -1)"
if [ -n "$QID" ] && "$AVCTL" quarantine delete "$QID" >"$AVCTL_LOG" 2>&1; then
    pass "delete command succeeded"
else
    fail "delete command failed: $(cat "$AVCTL_LOG" 2>/dev/null) (id=$QID)"
fi
if "$AVCTL" quarantine list 2>/dev/null | grep -q "$TEST_FILE"; then
    fail "quarantine list still shows the deleted entry"
else
    pass "quarantine list no longer shows the deleted entry"
fi

section "crafted TAB filename survives list/restore (issues #59, #64)"
# A literal TAB in the basename is legal on Linux and is exactly the
# shape #59 describes: unescaped, it would shift the row's fields
# (avctl skips the row with a warning) or forge a second row. The
# scan quarantines under that name; the list must still show the
# entry exactly once, with the TAB percent-escaped on the wire.
CRAFTED_FILE="$TEST_TMP_DIR/evil"$'\t'"eicar.bin"
# shellcheck disable=SC2016
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$CRAFTED_FILE"
"$AVCTL" scan "$CRAFTED_FILE" >/dev/null 2>&1
if [ -e "$CRAFTED_FILE" ]; then
    fail "crafted-name EICAR file was not quarantined"
else
    pass "crafted-name EICAR file was quarantined"
fi
LIST_OUT="$("$AVCTL" quarantine list 2>"$AVCTL_LOG")"
if echo "$LIST_OUT" | grep -q "evil.*eicar"; then
    pass "quarantine list shows the crafted-name entry (decoded)"
else
    fail "quarantine list missing crafted-name entry: $LIST_OUT"
fi
# Raw wire form: the TAB must travel as %09, and the row must still
# split into exactly the documented 5 fields.
RAW_LIST="$(printf 'QUARANTINE LIST\n' | socat - "UNIX-CONNECT:$TEST_SOCK_PATH" 2>>"$SOCAT_LOG")"
CRAFTED_ROW="$(echo "$RAW_LIST" | grep '%09' | head -1)"
if [ -n "$CRAFTED_ROW" ] && [ "$(echo "$CRAFTED_ROW" | awk -F'\t' '{print NF}')" = "5" ]; then
    pass "crafted row is escaped on the wire with 5 true fields"
else
    fail "crafted row not escaped as expected: $CRAFTED_ROW"
fi
RAW_VERDICTS="$(printf 'VERDICTS RECENT 5\n' | socat - "UNIX-CONNECT:$TEST_SOCK_PATH" 2>>"$SOCAT_LOG")"
CRAFTED_VROW="$(echo "$RAW_VERDICTS" | grep '%09' | head -1)"
if [ -n "$CRAFTED_VROW" ] && [ "$(echo "$CRAFTED_VROW" | awk -F'\t' '{print NF}')" = "9" ]; then
    pass "crafted verdict row is escaped on the wire with 9 true fields"
else
    fail "crafted verdict row not escaped as expected: $CRAFTED_VROW"
fi
# Restore through the id decoded from the wire row: take the first TAB
# field of CRAFTED_ROW (still percent-escaped) and run it through the
# GUI's unescape_field(), the same decoder avctl/GUI use for display.
# Fixed-width slicing of avctl's display table would be wrong here -
# its %-40s ID column pads short ids but never truncates long ones
# (PID + nanosecond-time + basename can exceed 40 chars), so cut -c1-40
# would cut a long id short and the restore would fail on a truncated
# id. The wire field is the exact value. Proves the sidecar + restore
# path handles the name end to end.
QID_CRAFTED_ESCAPED="$(printf '%s' "$CRAFTED_ROW" | cut -f1)"
QID_CRAFTED="$(PYTHONPATH="$REPO_ROOT/userspace/av-gui" python3 -c 'import sys; from av_gui.avd_client import unescape_field; sys.stdout.write(unescape_field(sys.argv[1]))' "$QID_CRAFTED_ESCAPED")"
if [ -n "$QID_CRAFTED" ] && "$AVCTL" quarantine restore "$QID_CRAFTED" >"$AVCTL_LOG" 2>&1 && [ -e "$CRAFTED_FILE" ]; then
    pass "crafted-name file restores to its exact original path"
else
    fail "crafted-name restore failed (id=$QID_CRAFTED): $(cat "$AVCTL_LOG" 2>/dev/null)"
fi
rm -f "$CRAFTED_FILE"
rm -f "$TEST_FILE"

section "unload"
if kill "$AVD_PID" 2>/dev/null; then
    wait "$AVD_PID" 2>/dev/null
    AVD_PID=""
    pass "avd stopped"
else
    fail "could not stop avd"
fi
if rmmod av 2>"$RMMOD_LOG"; then
    pass "module unloaded cleanly"
else
    fail "rmmod failed: $(cat "$RMMOD_LOG")"
fi

echo
echo "==================================="
echo "avd socket tests: $PASS passed, $FAIL failed"
echo "==================================="
[ "$FAIL" -eq 0 ]
