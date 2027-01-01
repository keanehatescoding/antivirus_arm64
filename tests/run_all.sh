#!/usr/bin/env bash
#
# tests/run_all.sh - builds everything and runs all twenty-one suites below.
# Used by .githooks/pre-push, and safe to run manually any time:
#   tests/run_all.sh
#
# Self-elevates via pkexec only on a native aarch64 host (the only case
# where anything here actually insmod's av.ko into this machine) - no
# root needed anywhere else, so don't run this with sudo yourself; let
# it ask for a pkexec prompt if and when it actually needs one.
#
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOST_ARCH="$(uname -m)"

# Root is only needed for the insmod/rmmod-based tests below, and those
# only make sense on a native aarch64 host - av.ko is arm64-only, so it
# can never load on anything else regardless of privilege. Self-elevate
# via pkexec (not sudo - see .githooks/pre-push's header comment on why)
# only in the one case that actually needs it, instead of demanding root
# unconditionally: on a non-aarch64 host this whole run is unprivileged.
if [ "$HOST_ARCH" = "aarch64" ]; then
    if [ "$(id -u)" -ne 0 ]; then
        exec pkexec "$0" "$@"
    fi
else
    echo "run_all.sh: host is $HOST_ARCH, not aarch64 - av.ko can't be insmod'd"
    echo "  here. test_detection.sh will cross-compile + QEMU-boot-test it"
    echo "  instead (no root needed); test_sigtable.sh/test_avd_socket.sh/"
    echo "  test_netlink.sh need a module actually loaded on this host and"
    echo "  will be skipped."
fi

FAIL=0

echo "### building avctl ###"
make -C "$REPO_ROOT/userspace/avctl" || FAIL=1

echo
echo "### test_sha256.sh (known-answer tests for userspace/avd/sha256.c) ###"
# No kernel module/root needed for this one, unlike everything else
# here - it just doesn't hurt to run it under the same sudo invocation.
"$REPO_ROOT/tests/test_sha256.sh" || FAIL=1

echo
echo "### test_tlsh_core.sh (known-answer tests for userspace/avd/tlsh_core.c) ###"
# Same no-root-needed reasoning as test_sha256.sh above.
"$REPO_ROOT/tests/test_tlsh_core.sh" || FAIL=1

echo
echo "### test_avd_sigroute.sh (SIGINT/SIGTERM routing to avd main thread) ###"
# Same no-root-needed reasoning as test_sha256.sh above.
"$REPO_ROOT/tests/test_avd_sigroute.sh" || FAIL=1
echo
echo "### test_quarantine_unlink.sh (quarantine's removal of the original, #132) ###"
# Same no-root-needed reasoning as test_sha256.sh above - builds
# avd's unlink_original_pinned() into a harness, no module, no VM.
"$REPO_ROOT/tests/test_quarantine_unlink.sh" || FAIL=1

echo
echo "### test_dir_trust.sh (avd's per-directory trust gate, group-write on root:root ancestors) ###"
# Builds avd's trust_one_component() into a harness; needs root to chown
# fixtures and skips itself otherwise. No module, no VM.
"$REPO_ROOT/tests/test_dir_trust.sh" || FAIL=1

echo
echo "### test_regression_10_14.sh (static checks pinning the #10/#14 fixes) ###"
# Same no-root-needed reasoning as test_sha256.sh above - pure
# source-level greps, no module, no VM.
"$REPO_ROOT/tests/test_regression_10_14.sh" || FAIL=1

echo
echo "### test_sensitive_proc.sh (static checks pinning the #85/#86 fixes) ###"
# Same no-root-needed reasoning as test_regression_10_14.sh above -
# pure source-level greps, no module, no VM.
"$REPO_ROOT/tests/test_sensitive_proc.sh" || FAIL=1

echo
echo "### test_path_class.sh (kill, log or ignore, per sensitive path) ###"
# Pure userspace: builds the default list and the matcher from
# av/behavior.c into a harness. No root, no module, no VM.
"$REPO_ROOT/tests/test_path_class.sh" || FAIL=1

echo
echo "### test_wire_escape.sh (control-protocol percent-escaping, #59/#64) ###"
# Pure userspace, no root, no module, no VM: builds a small C harness
# around userspace/avd/wire_escape.h and pins the GUI's Python mirror
# decoder (avd_client.unescape_field) against the same vectors, so the
# two implementations cannot drift apart silently.
"$REPO_ROOT/tests/test_wire_escape.sh" || FAIL=1

echo
echo "### test_quarantine_meta_overlong.sh (sidecar field-injection / truncation, #59) ###"
# Pure userspace: extracts read_quarantine_meta() from avd.c and checks it
# refuses an over-long or unterminated sidecar line.
"$REPO_ROOT/tests/test_quarantine_meta_overlong.sh" || FAIL=1

echo
echo "### test_quarantine_restore_mode.sh (RESTORE keeps set-uid: owner first, then mode) ###"
# Pure userspace: extracts avd.c's restore functions and checks a restored
# set-uid/set-gid file keeps its bits, but only once out of quarantine.
"$REPO_ROOT/tests/test_quarantine_restore_mode.sh" || FAIL=1

echo
echo "### test_scanproc_harden.sh (scan-worker privilege drop + seccomp, #102) ###"
# Needs root (changes uid, drops capabilities): runs under the pkexec
# elevation above on aarch64, and skips itself on an unprivileged host.
"$REPO_ROOT/tests/test_scanproc_harden.sh" || FAIL=1

echo
echo "### test_fuzz_replay.sh (libFuzzer seed-corpus replay for avd's parsers, #103) ###"
# Pure userspace, no root, no module, no VM: replays tests/fuzz/corpus/
# through each fuzz target once under ASan+UBSan. SKIPs (exit 0) when
# clang's libFuzzer runtime or avd's dev libraries are missing, so it
# cannot block a push from a machine without them; CI runs it with
# AV_FUZZ_REQUIRED=1 (.github/workflows/fuzz.yml).
"$REPO_ROOT/tests/test_fuzz_replay.sh" || FAIL=1

echo
echo "### test_hardening_63_64.sh (static checks pinning the #63/#64 fixes) ###"
# Same no-root-needed reasoning as test_regression_10_14.sh above - pure
# source-level greps, no module, no VM.
"$REPO_ROOT/tests/test_hardening_63_64.sh" || FAIL=1

echo
echo "### test_avd_client.py (GUI avd_client trickle-timeout, #79) ###"
# Pure Python, unit-only: mock AF_UNIX peer, no root, no module, no GTK.
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$REPO_ROOT/userspace/av-gui" \
    python3 -m unittest discover -s "$REPO_ROOT/userspace/av-gui/tests" \
    -p test_avd_client.py || FAIL=1

echo
echo "### test_procfs_client.py (GUI procfs_client filename mangling, #80) ###"
# Pure Python, unit-only: subprocess-mocked avctl, no root, no module.
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$REPO_ROOT/userspace/av-gui" \
    python3 -m unittest discover -s "$REPO_ROOT/userspace/av-gui/tests" \
    -p test_procfs_client.py || FAIL=1

echo
echo "### test_av_gui.py (GUI path_validation/avctl_path/STATUS-row parsing) ###"
# Pure Python, unit-only (mocked avd responses): path canonicalization,
# the pkexec avctl allowlist, percent-unescaping, and the 6/10/16-field
# STATUS rows. The one live-GTK test skips itself when no display is
# available - creating a Gtk widget headless segfaults in libgtk rather
# than raising, so it cannot be run unconditionally on a headless host.
# Wired in explicitly (not via bare discover) for the same reason the
# two suites above use -p filters: this file must not silently lose
# its non-GTK coverage just because it also contains a live-GTK test.
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$REPO_ROOT/userspace/av-gui" \
    python3 -m unittest discover -s "$REPO_ROOT/userspace/av-gui/tests" \
    -p test_av_gui.py || FAIL=1

echo
echo "### test_build_dependencies.py (Make dry-run wire_escape.h deps, #81) ###"
# Pure Python + make dry-run: no compiler, no libnl/yara/fuzzy needed
# (the deps are stubbed via variable overrides). Catches a Makefile
# regression that would silently leave avctl/avd stale after a shared
# wire-format header change.
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
    -s "$REPO_ROOT/tests" -p test_build_dependencies.py || FAIL=1

echo
echo "### test_fanotify_exec_gate.sh (avd's exec gate for #2's two gaps) ###"
# Half static greps (no root) and half a live FAN_OPEN_EXEC_PERM
# harness (root). It self-elevates the live half via pkexec when this
# run isn't already root, and is a no-op-with-a-loud-skip on a kernel
# without CONFIG_FANOTIFY_ACCESS_PERMISSIONS - so it is safe to run
# unconditionally on every host, unlike the av.ko-dependent suites
# below. Not gated on $HOST_ARCH: the gate lives in avd, which is not
# arm64-only.
"$REPO_ROOT/tests/test_fanotify_exec_gate.sh" || FAIL=1

echo
echo "### test_detection.sh (build av/, load, exercise clean+EICAR, unload) ###"
"$REPO_ROOT/tests/test_detection.sh" || FAIL=1

echo
echo "### test_sigtable.sh (avctl/proc protocol) ###"
if [ "$HOST_ARCH" = "aarch64" ]; then
    # test_detection.sh unloads the module as part of its own cleanup, so
    # reload it here for the sigtable protocol tests.
    insmod "$REPO_ROOT/av/av.ko" 2>/dev/null || true
    "$REPO_ROOT/tests/test_sigtable.sh" || FAIL=1
    rmmod av 2>/dev/null || true
else
    echo "SKIPPED: needs a native aarch64 host with av.ko loaded - not run on $HOST_ARCH"
fi

echo
echo "### test_avd_socket.sh (avd control socket / avctl scan+quarantine) ###"
if [ "$HOST_ARCH" = "aarch64" ]; then
    # Builds+loads/unloads the module and starts/stops avd itself - no
    # reload dance needed here, unlike test_sigtable.sh above.
    "$REPO_ROOT/tests/test_avd_socket.sh" || FAIL=1
else
    echo "SKIPPED: needs a native aarch64 host with av.ko loaded - not run on $HOST_ARCH"
fi

echo
echo "### test_netlink.sh (kernel<->avd Generic Netlink channel) ###"
if [ "$HOST_ARCH" = "aarch64" ]; then
    # Builds+loads/unloads the module and starts/stops avd itself, same
    # shape as test_avd_socket.sh above.
    "$REPO_ROOT/tests/test_netlink.sh" || FAIL=1
else
    echo "SKIPPED: needs a native aarch64 host with av.ko loaded - not run on $HOST_ARCH"
fi

echo
if [ "$FAIL" -ne 0 ]; then
    echo "run_all.sh: one or more test suites FAILED"
    exit 1
fi

echo "run_all.sh: all test suites passed"
exit 0
