#!/usr/bin/env bash
#
# tests/test_avd_unit.sh - packaging/avd.service against what avd needs (#102).
#
# The unit limits avd from outside (capabilities, system calls), and avd
# limits itself from inside. If the two drift apart, avd is killed or does not
# start, on installed systems only: the other tests run avd without systemd.
# So this checks, without starting anything:
#   1. hardened mode is on, with a worker for every scan that can run at once
#   2. the capability set is DC_KEEP (daemon_caps.h) plus the start-up four
#   3. systemd accepts every line, and its system call filter has every call
#      that avd's own filters allow, plus those of start-up
#
# Needs no root. Part 3 needs systemd-analyze and SKIPs without it;
# AV_HARDEN_REQUIRED=1 turns that into a failure. Run by
# tests/test_scanproc_harden.sh; it also works on its own.
#
set -u

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AVD_DIR="$REPO_ROOT/userspace/avd"
UNIT="$REPO_ROOT/packaging/avd.service"

BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/av_test_avd_unit.XXXXXX")" || exit 1
# shellcheck disable=SC2317,SC2329
# False positive: cleanup() IS invoked, via `trap` on the next line.
cleanup() { rm -rf "$BUILD_DIR"; }
trap cleanup EXIT

FAIL=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAIL=1; }

# All values of a setting, in order, one line each.
unit_get() { sed -n "s/^$1=//p" "$UNIT"; }
env_get() { unit_get Environment | sed -n "s/^$1=//p"; }
# An integer #define in avd.c.
def_get() { sed -n "s/^#define $1 \([0-9][0-9]*\)\$/\1/p" "$AVD_DIR/avd.c"; }

echo "== avd.service: hardened mode"
if [ "$(env_get AVD_SCAN_PROCS_HARDEN)" = 1 ]; then
    pass "AVD_SCAN_PROCS_HARDEN=1"
else
    fail "the unit does not set AVD_SCAN_PROCS_HARDEN=1"
fi

user="$(env_get AVD_SCAN_PROCS_USER)"
if [ "$user" = nobody ]; then
    pass "workers run as nobody, which every system has"
else
    fail "AVD_SCAN_PROCS_USER is '$user': avd does not start where it is missing"
fi

procs="$(env_get AVD_SCAN_PROCS)"
scan="$(def_get AVD_SCAN_THREADS_DEFAULT)"
gate="$(def_get AVD_FANEXEC_THREADS_DEFAULT)"
ctl="$(def_get AVD_CONTROL_MAX_SCAN_CONNS)"
if [ -z "$scan" ] || [ -z "$gate" ] || [ -z "$ctl" ]; then
    fail "could not read the thread counts from avd.c ('$scan' '$gate' '$ctl')"
elif [ "${procs:-0}" -ge $((scan + gate + ctl)) ]; then
    pass "$procs workers for $scan + $gate + $ctl scans at once"
else
    fail "${procs:-0} workers, but $scan + $gate + $ctl scans can run at once"
fi

echo "== avd.service: capabilities"
unit_get CapabilityBoundingSet | tr ' ' '\n' | sort > "$BUILD_DIR/caps.unit"
{
    # The DC_KEEP definition only: from its #define to the last continued line.
    sed -n '/^#define DC_KEEP\b/,/[^\\]$/p' "$AVD_DIR/daemon_caps.h" |
        grep -o 'CAP_[A-Z_]*'
    printf '%s\n' CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_SYS_ADMIN
} | sort > "$BUILD_DIR/caps.want"
if [ "$(wc -l < "$BUILD_DIR/caps.want")" -lt 5 ]; then
    fail "could not read DC_KEEP from daemon_caps.h"
elif diff "$BUILD_DIR/caps.want" "$BUILD_DIR/caps.unit" > "$BUILD_DIR/caps.diff"; then
    pass "CapabilityBoundingSet= is DC_KEEP plus the four start-up needs"
else
    fail "CapabilityBoundingSet= differs (< needed, > in the unit):"
    cat "$BUILD_DIR/caps.diff"
fi
if unit_get AmbientCapabilities | grep -qw CAP_SETUID; then
    pass "CAP_SETUID is ambient, or systemd would start avd without it"
else
    fail "AmbientCapabilities= lacks CAP_SETUID: no worker could give up root"
fi
if [ "$(unit_get NoNewPrivileges)" = yes ]; then
    pass "NoNewPrivileges=yes"
else
    fail "the unit does not set NoNewPrivileges=yes"
fi

echo "== avd.service: systemd's view"
if ! command -v systemd-analyze > /dev/null 2>&1; then
    if [ "${AV_HARDEN_REQUIRED:-0}" = "1" ]; then
        fail "systemd-analyze not found (AV_HARDEN_REQUIRED=1, so this is not a skip)"
    else
        echo "  SKIP: systemd-analyze not found"
    fi
    exit "$FAIL"
fi

# systemd only warns about a setting it does not know and ignores it, so a
# typo would silently drop a limit.
sed -e 's|^ExecStart=.*|ExecStart=/bin/true|' "$UNIT" > "$BUILD_DIR/avd.service"
if systemd-analyze verify --man=no "$BUILD_DIR/avd.service" \
        > "$BUILD_DIR/verify" 2>&1 &&
        ! grep -q 'avd\.service' "$BUILD_DIR/verify"; then
    pass "systemd accepts every line"
else
    fail "systemd-analyze verify:"
    cat "$BUILD_DIR/verify"
fi

# Prints the system calls of an item, following groups. systemd 255 puts a
# colour reset before the name of a group, also when this is not a terminal.
expand() {
    local item esc=$'\033'
    case "$1" in
    @*)
        systemd-analyze syscall-filter "$1" 2> /dev/null |
            sed "s/$esc\[[0-9;]*m//g" |
            sed -n 's/^ \{1,\}\([@a-z0-9_-]\{1,\}\)$/\1/p' > "$BUILD_DIR/group$1"
        while read -r item; do expand "$item"; done < "$BUILD_DIR/group$1"
        ;;
    *) echo "$1" ;;
    esac
}

# The unit has one allowing line, then one that takes calls away again.
unit_get SystemCallFilter > "$BUILD_DIR/filter"
if [ "$(wc -l < "$BUILD_DIR/filter")" -ne 2 ] ||
        [ "$(grep -n '^~' "$BUILD_DIR/filter" | cut -d: -f1)" != 2 ]; then
    fail "expected one SystemCallFilter= line and one starting with ~"
fi
grep -v '^~' "$BUILD_DIR/filter" | tr ' ' '\n' |
    while read -r item; do expand "$item"; done | sort -u > "$BUILD_DIR/allow"
sed -n 's/^~//p' "$BUILD_DIR/filter" | tr ' ' '\n' |
    while read -r item; do expand "$item"; done | sort -u > "$BUILD_DIR/deny"
# What else is in @default cannot be taken away by a ~ line.
expand @default | sort -u > "$BUILD_DIR/default"
{ comm -23 "$BUILD_DIR/allow" "$BUILD_DIR/deny"; cat "$BUILD_DIR/default"; } |
    sort -u > "$BUILD_DIR/unit"

# Every call named in avd's own filters that this architecture has, and the
# ones that only start-up and the supervisor make.
if ! command -v cc > /dev/null 2>&1; then
    if [ "${AV_HARDEN_REQUIRED:-0}" = "1" ]; then
        fail "cc not found (AV_HARDEN_REQUIRED=1, so this is not a skip)"
    else
        echo "  SKIP: cc not found"
    fi
    exit "$FAIL"
fi
echo '#include <sys/syscall.h>' | cc -E -dM - |
    sed -n 's/^#define __NR_\([a-z0-9_]*\) .*/\1/p' | sort -u > "$BUILD_DIR/arch"
{
    grep -ho '__NR_[a-z0-9_]*' "$AVD_DIR/daemon_filter.h" \
        "$AVD_DIR/scanproc_harden.h" | sed 's/^__NR_//'
    printf '%s\n' execve socket bind listen socketpair clone clone3 wait4 \
        pidfd_open setresuid setresgid setgroups capset prctl prlimit64 \
        seccomp fanotify_init fanotify_mark memfd_create
} | sort -u | comm -12 - "$BUILD_DIR/arch" > "$BUILD_DIR/need"

n="$(wc -l < "$BUILD_DIR/need")"
comm -23 "$BUILD_DIR/need" "$BUILD_DIR/unit" > "$BUILD_DIR/missing"
if [ "$n" -lt 60 ] || [ "$(wc -l < "$BUILD_DIR/unit")" -lt 150 ]; then
    fail "could not read the lists ($n calls needed)"
elif [ ! -s "$BUILD_DIR/missing" ]; then
    pass "the unit's filter has all $n calls avd may make"
else
    fail "the unit's filter would kill avd for: $(tr '\n' ' ' < "$BUILD_DIR/missing")"
fi

bad=""
for nr in bpf init_module finit_module mount ptrace reboot kexec_load \
    io_uring_setup userfaultfd keyctl swapon; do
    if grep -qx "$nr" "$BUILD_DIR/unit"; then bad="$bad $nr"; fi
done
if [ -z "$bad" ]; then
    pass "it refuses module loading, mounting, ptrace, bpf and io_uring"
else
    fail "the unit's filter allows:$bad"
fi

exit "$FAIL"
