#!/usr/bin/env bash
#
# tests/test_fanotify_exec_gate.sh - covers the fanotify exec gate
# (discussion #33, option C): avd's fanexec_* block in
# userspace/avd/avd.c. It is the only exec check in this project that
# can DENY an exec; the module's kprobe path detects and kills after the
# fact. It also closed issue #2's two exec-time gaps, which issue #94
# has since closed in the module as well - so the invariants below are
# about this gate's own mechanism, not about compensating for the
# module.
#
# Two parts, deliberately separate because they cover different things:
#
#   1. STATIC invariants on avd's integration. The single property the
#      whole redesign rests on is "the exec verdict is computed from
#      the file object the kernel resolved, never from a pathname we
#      re-opened ourselves". That is a source-level invariant, so it is
#      pinned like one - same approach as test_regression_10_14.sh. No
#      root, no VM, no module.
#
#   2. LIVE mechanism checks (tests/fanotify_exec_gate.c), which
#      actually exercise FAN_OPEN_EXEC_PERM against a real kernel with
#      the same flags and call sequence avd uses, including a
#      deterministic rename-swap that demonstrates a path-based
#      verdict's gap 1 and the fd-based fix side by side. Needs root, so
#      this half self-elevates via
#      pkexec exactly as tests/run_all.sh does.
#
# WHAT THIS DOES NOT COVER, stated up front because #34's lesson here
# was that a quiet gap is worse than a loud one: neither half runs avd
# itself with the gate switched on. avd refuses to start without the av
# kernel module, which is arm64-only, so the integrated path cannot be
# exercised on an ordinary development host at all. Part 1 pins the
# integration's shape and part 2 proves the mechanism it sits on; the
# seam between them - avd's own event loop, wired end to end - belongs
# to the QEMU boot job, where there is a real kernel with av.ko loaded.
# That case lives in tests/qemu-boot/init.c (issue #48), and several
# checks here exist only because it found the corresponding bug: a
# static check is cheap to run on every commit, a VM boot is not.
#
# Usage:
#   tests/test_fanotify_exec_gate.sh
#   AV_FANOTIFY_LIVE_REQUIRED=1 tests/test_fanotify_exec_gate.sh
#   AV_FANOTIFY_STATIC_ONLY=1 tests/test_fanotify_exec_gate.sh     # CI lint
#
# AV_FANOTIFY_LIVE_REQUIRED=1 turns a skipped live half - no root, or a
# kernel without CONFIG_FANOTIFY_ACCESS_PERMISSIONS - from a loud
# warning into a failure, for any caller that is supposed to be able to
# run it and wants to know if it silently stopped doing so. Without it
# those two cases skip loudly and a genuinely failing harness still
# fails: an unsupported kernel is not evidence about avd's code, but a
# harness that ran and disagreed is.
#
# AV_FANOTIFY_STATIC_ONLY=1 runs part 1 only and says so: no harness is
# built and nothing asks for root. It exists for the lint workflow, so
# the static invariants are checked on every PR - before it they ran
# only from the local pre-push hook, and three of them read a moved
# function body unnoticed from #144 until #168. It cannot be combined with
# AV_FANOTIFY_LIVE_REQUIRED=1, which asks for the opposite.
#
set -u

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AVD="$REPO_ROOT/userspace/avd/avd.c"
LIVE_REQUIRED="${AV_FANOTIFY_LIVE_REQUIRED:-0}"
STATIC_ONLY="${AV_FANOTIFY_STATIC_ONLY:-0}"

if [ "$STATIC_ONLY" = "1" ] && [ "$LIVE_REQUIRED" = "1" ]; then
    echo "AV_FANOTIFY_STATIC_ONLY=1 and AV_FANOTIFY_LIVE_REQUIRED=1 contradict each other" >&2
    exit 2
fi

PASS=0
FAIL=0

pass() { echo "  PASS: $1"; PASS=$((PASS+1)); }
fail() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
section() { echo; echo "== $1 =="; }

# Same scoped-extraction discipline as test_regression_10_14.sh: every
# assertion runs against the body of the exact function it pins, never
# the whole file, so a matching token elsewhere cannot mask a
# regression at the real site.
extract_c_func() { # $1 = file, $2 = function name
    awk -v fn="$2" 'index($0, fn "(") && /^static/ {in_body=1} in_body{print} in_body && /^}/{exit}' "$1"
}

# Comments are stripped before any assertion runs. This is not
# tidiness: this file's functions are heavily commented and several
# comments legitimately name the very tokens being asserted on (they
# explain why FAN_CLASS_NOTIF is wrong, and why handle_scan_request()'s
# open(path) is what we are moving away from). Without stripping, a
# "must not contain" check false-positives on prose, and - worse - a
# "must contain" check could pass on a comment while the code that was
# supposed to do the thing had been deleted.
#
# Comment delimiters inside a string or character literal are text: a
# message containing "/*" must not hide the code after it. Lines continued
# with a backslash are joined first, as the compiler does.
strip_c_comments() {
    awk '
    /\\$/ { held = held substr($0, 1, length($0) - 1); next }
    {
        line = held $0; out = ""; held = ""
        while (length(line) > 0) {
            if (in_c) {
                idx = index(line, "*/")
                if (idx == 0) break
                line = substr(line, idx + 2); in_c = 0
            } else if (match(line, /^("([^"\\]|\\.)*"|\047([^\047\\]|\\.)*\047)/)) {
                out = out substr(line, 1, RLENGTH); line = substr(line, RLENGTH + 1)
            } else if (substr(line, 1, 2) == "/*") {
                # A comment counts as a space: return/**/x is not returnx.
                out = out " "; line = substr(line, 3); in_c = 1
            } else if (substr(line, 1, 2) == "//") {
                break
            } else {
                out = out substr(line, 1, 1); line = substr(line, 2)
            }
        }
        print out
    }'
}
# awk function: s with its string and character literals blanked to "", so
# text inside them ("}", \047}\047) can not pass for code. Brace counting
# and assignment matching read this.
AWK_CODE='function code(s) {
    gsub(/"([^"\\]|\\.)*"|\047([^\047\\]|\\.)*\047/, "\"\"", s); return s
}'
strip_c_strings() { awk "$AWK_CODE"' { print code($0) }'; }
# One line per mention of "incomplete" in a comment-stripped C body on
# stdin (string literals do not count), giving the site's identity: the
# statement or condition just before it, " => ", and the mention's own
# line, so that a condition added on either one shows. Any mention, not
# just "= true;": the flag can be set in many ways ("= 1", "|= x", through
# a pointer), and scan_core() has no reason to touch it otherwise.
# Whitespace is collapsed. Two mentions on one line print it twice.
incomplete_sites() {
    awk "$AWK_CODE"'
    function trim(s) { gsub(/[ \t]+/, " ", s); sub(/^ /, "", s); sub(/ $/, "", s); return s }
    { raw[NR] = $0 }
    END {
        for (i = 1; i <= NR; i++) {
            line = code(raw[i]); n = 0
            while (match(line, /incomplete/)) {
                n++; line = substr(line, RSTART + RLENGTH)
            }
            if (n == 0) continue
            # Walk back over blank lines to the previous statement, and
            # take every line of it: stop at a line that ends one.
            a = ""; j = i - 1; first = 1
            while (j >= 1) {
                t = trim(code(raw[j]))
                if (t == "") { j--; continue }
                if (!first && t ~ /[;{}:]$/) break
                a = trim(raw[j]) (a == "" ? "" : " " a); first = 0; j--
            }
            for (k = 0; k < n; k++) print a " => " trim(raw[i])
        }
    }'
}
# Rest of the C block that contains the first line matching the fixed
# string $1, from that line to just before the brace that closes it.
# Empty when no line matches, or when that same line closes the block: the
# caller must not take what is left of it for the whole block.
c_rest_of_block() {
    CRB_PAT="$1" awk "$AWK_CODE"'
    BEGIN { pat = ENVIRON["CRB_PAT"] }
    !on && index($0, pat) { on = 1; d = 0 }
    on {
        s = code($0)
        for (c = 1; c <= length(s); c++) {
            ch = substr(s, c, 1)
            if (ch == "{") d++
            else if (ch == "}" && --d < 0) {
                if (seen) print substr(s, 1, c - 1)
                exit
            }
        }
        print; seen = 1
    }'
}
# Brace depth before each line ("depth<TAB>line"), string literals
# blanked; the function's own opening brace takes its body to depth 1.
c_depths() {
    awk "$AWK_CODE"'
    {
        printf "%d\t%s\n", d, $0
        s = code($0)
        for (c = 1; c <= length(s); c++) {
            ch = substr(s, c, 1)
            if (ch == "{") d++; else if (ch == "}") d--
        }
    }'
}

# The innermost C block around the first line matching the fixed string $1,
# with the line that opens it. Empty when c_rest_of_block() finds nothing.
c_block_around() {
    local body rest
    body="$(cat)"
    rest="$(c_rest_of_block "$1" <<<"$body")"
    [ -n "$rest" ] || return 0
    # Remember where each open brace is; the innermost one at the matching
    # line opens the block. On "} else {" the arm starts after the "}".
    CBA_PAT="$1" awk "$AWK_CODE"'
    BEGIN { pat = ENVIRON["CBA_PAT"] }
    index($0, pat) {
        if (n) print head[n]
        for (i = at[n] + 1; n && i < NR; i++) print l[i]
        exit
    }
    {
        l[NR] = $0; s = code($0); from = 1
        for (c = 1; c <= length(s); c++) {
            ch = substr(s, c, 1)
            if (ch == "{") { n++; at[n] = NR; head[n] = substr(s, from) }
            else if (ch == "}") { if (n) n--; from = c + 1 }
        }
    }' <<<"$body"
    printf '%s\n' "$rest"
}

# Everything below reads avd.c through strip_c_comments(), so check it first.
section "comment stripper"
STRIP_IN="$(cat <<'EOF'
a("/* not // a \" comment"); /* gone */ b('"'); // gone "too"
c('\''); /* gone "
still gone */ d("*/"); e("one \
/* two"); f();
return/**/x;
EOF
)"
STRIP_WANT="$(cat <<'EOF'
a("/* not // a \" comment");   b('"');
c('\'');
 d("*/"); e("one /* two"); f();
return x;
EOF
)"
if [ "$(strip_c_comments <<<"$STRIP_IN" | sed 's/ *$//')" = "$STRIP_WANT" ]; then
    pass "strip_c_comments() removes comments and keeps literals that look like them"
else
    fail "strip_c_comments() mangles code or keeps comments - the checks below cannot be trusted"
    strip_c_comments <<<"$STRIP_IN" | sed 's/^/      /'
fi

# Braces and assignments in literals are not code, and must not end a block.
BLOCK_IN="$(cat <<'EOF'
if (x) {
start('}', "}", '"', '\'');
r->incomplete = true; g("r->incomplete = true;");
}
EOF
)"
if [ "$(c_rest_of_block start <<<"$BLOCK_IN" | incomplete_sites | wc -l)" -eq 1 ] \
    && [ "$(c_depths <<<"$BLOCK_IN" | cut -f1 | tr -d '\n')" = "0111" ] \
    && [ "$(strip_c_strings <<<"$BLOCK_IN" | sed -n 2p)" = 'start("", "", "", "");' ]; then
    pass "block and assignment matching ignores string and character literals"
else
    fail "block and assignment matching reads literals as code - the checks below cannot be trusted"
fi

# However the flag is set, it is a site.
missed=""
for set in 'r->incomplete = 1;' 'r->incomplete=true;' 'r->incomplete |= x;' 'r.incomplete = !0;' 'f(&r->incomplete);'; do
    [ "$(printf '%s\n' 'start();' "$set" | incomplete_sites)" = "start(); => $set" ] || missed+=" [$set]"
done
if [ -z "$missed" ]; then
    pass "the incomplete flag is found however it is set"
else
    fail "the incomplete flag is not seen when set as$missed - the checks below cannot be trusted"
fi

# Code on the closing brace's own line still belongs to the block.
CLOSE_IN="$(printf '%s\n' 'if (x) {' 'start();' 'r->incomplete = true; }' 'after();')"
if [ "$(c_rest_of_block start <<<"$CLOSE_IN" | incomplete_sites)" = "start(); => r->incomplete = true;" ] \
    && [ -z "$(c_rest_of_block start <<<'  } else { start(); }')" ]; then
    pass "block matching keeps the code before a closing brace"
else
    fail "block matching drops code before a closing brace - the checks below cannot be trusted"
fi

# A branch is read from its opening line, not from the line searched for,
# and without what surrounds it.
AROUND_IN="$(printf '%s\n' '{' 'r->incomplete = 1;' 'if (x) {' 'if (y) {' 'b();' '}' \
    'r->incomplete = 2;' 'start();' 'c();' '} else {' 'r->incomplete = 3;' '}' '}')"
if [ "$(c_block_around start <<<"$AROUND_IN" | tr '\n' ' ')" = \
        'if (x) { if (y) { b(); } r->incomplete = 2; start(); c(); ' ] \
    && [ "$(c_block_around 'other();' <<<"${AROUND_IN/incomplete = 3;/incomplete = 3; other();}" \
        | tr '\n' ' ')" = ' else { r->incomplete = 3; other(); ' ] \
    && [ -z "$(c_block_around missing <<<"$AROUND_IN")" ]; then
    pass "block matching finds the whole branch around a line"
else
    fail "block matching misreads the branch around a line - the checks below cannot be trusted"
fi

# --- part 1: the invariant that is the entire point of the redesign ---

section "#2: the exec verdict comes from the kernel's fd, not a re-opened path"

HANDLE_BODY="$(extract_c_func "$AVD" fanexec_handle_event | strip_c_comments)"

if [ -z "$HANDLE_BODY" ]; then
    fail "fanexec_handle_event() not found in avd.c - the gate is gone?"
else
    if grep -q 'perform_scan(md->fd,' <<<"$HANDLE_BODY"; then
        pass "fanexec_handle_event() scans the event fd the kernel supplied"
    else
        fail "fanexec_handle_event() no longer feeds perform_scan() the event fd"
    fi

    # The regression this guards against is the exec verdict drifting
    # back onto a self-resolved pathname - which is exactly what
    # av_work_fn() did before issue #94 and what #2 was about. A
    # bare open()/openat() of the recovered path here would silently
    # reintroduce gap 1 while every other test kept passing.
    if grep -qE '\<open(at)?\(' <<<"$HANDLE_BODY"; then
        fail "fanexec_handle_event() re-opens a path - gap 1 (TOCTOU) is back"
    else
        pass "fanexec_handle_event() never re-opens a path (no second inode to swap)"
    fi

    # perform_scan() fails OPEN on a YARA timeout, a failed rewind and
    # a failed hash: the verdict stays CLEAN even though nothing was
    # concluded. A fail-closed gate that only looks at `verdict` would
    # therefore allow exactly the execs it was turned on to stop, and
    # an attacker who can make a scan time out would have a reliable
    # way to reach that. The handler has to consult the incomplete
    # flag, not just the verdict.
    if grep -q 'result.incomplete' <<<"$HANDLE_BODY"; then
        pass "an incomplete scan is distinguished from a clean one"
    else
        fail "handler trusts CLEAN alone - a timed-out scan reads as a pass"
    fi
    # Blank lines first: strip_c_comments blanks comment lines rather
    # than deleting them, so a -A window on the raw body lands inside
    # the comment instead of on the code under it.
    HANDLE_CODE="$(grep -v '^[[:space:]]*$' <<<"$HANDLE_BODY")"
    if grep -A3 'result.incomplete' <<<"$HANDLE_CODE" \
        | grep -q 'fanexec_fail_closed ? FAN_DENY : FAN_ALLOW'; then
        pass "AVD_FANOTIFY_FAIL_CLOSED governs incomplete scans, as documented"
    else
        fail "incomplete scans ignore AVD_FANOTIFY_FAIL_CLOSED"
    fi
    # Both no-verdict paths - "cannot scan this" and "did not finish
    # scanning" - must consult the flag, not just whichever one was
    # written first.
    if [ "$(grep -c 'fanexec_fail_closed ? FAN_DENY : FAN_ALLOW' <<<"$HANDLE_CODE")" -ge 2 ]; then
        pass "every no-verdict path in the handler honours fail-closed"
    else
        fail "only one no-verdict path honours fail-closed - the other silently allows"
    fi

    if grep -q 'getpid()' <<<"$HANDLE_BODY"; then
        pass "self-originated execs are filtered (listener self-deadlock guard)"
    else
        fail "no self-pid filter in fanexec_handle_event() - avd can wedge itself"
    fi

    if grep -q 'FAN_DENY' <<<"$HANDLE_BODY" && grep -q 'FAN_ALLOW' <<<"$HANDLE_BODY"; then
        pass "both FAN_ALLOW and FAN_DENY are reachable verdicts"
    else
        fail "fanexec_handle_event() cannot both allow and deny"
    fi
fi

section "#2: the gate asks the kernel for a class that can actually deny"

INIT_BODY="$(extract_c_func "$AVD" fanexec_init | strip_c_comments)"

if [ -z "$INIT_BODY" ]; then
    fail "fanexec_init() not found in avd.c"
else
    # FAN_CLASS_NOTIF can watch execs but can never refuse one, so this
    # is not a style preference: the wrong class turns the gate into a
    # logger that reports "denied" and blocks nothing. (There is no
    # FAN_CLASS_PERM, despite #33's original writeup naming one.)
    if grep -q 'FAN_CLASS_CONTENT' <<<"$INIT_BODY"; then
        pass "fanotify_init() asks for a permission-capable class"
    else
        fail "fanotify_init() is not using FAN_CLASS_CONTENT - it cannot deny"
    fi
    if grep -q 'FAN_CLASS_NOTIF' <<<"$INIT_BODY"; then
        fail "fanotify_init() uses FAN_CLASS_NOTIF, which can only observe"
    else
        pass "no notify-only class in fanexec_init()"
    fi
    if grep -q 'FAN_OPEN_EXEC_PERM' <<<"$INIT_BODY"; then
        pass "the mark requests FAN_OPEN_EXEC_PERM"
    else
        fail "fanexec_init() does not mark for FAN_OPEN_EXEC_PERM"
    fi
    # A mark scope default would mean an upgrade could silently start
    # suspending every exec on a machine until avd answered.
    if grep -q 'AVD_FANOTIFY_MARK' <<<"$INIT_BODY"; then
        pass "mark scope is operator-supplied (AVD_FANOTIFY_MARK)"
    else
        fail "mark scope is no longer read from AVD_FANOTIFY_MARK"
    fi
    # main() unblocks SIGINT/SIGTERM in the main thread BEFORE calling
    # fanexec_init(), so responders spawned without re-blocking inherit
    # them unblocked and a process-directed SIGTERM can run the handler
    # on a responder - on its stack, while it holds an unanswered
    # FAN_OPEN_EXEC_PERM event. main()'s loop polls, so running = 0 is
    # still seen within an interval; this is no longer a hang by
    # itself, but it was one before that loop polled and it is not a
    # place we want a handler. Found by the #48 QEMU case.
    if grep -q 'pthread_sigmask' <<<"$INIT_BODY"; then
        pass "responders are spawned with termination signals blocked"
    else
        fail "fanexec_init() spawns responders without blocking SIGINT/SIGTERM - the handler could run on a responder holding an unanswered exec event"
    fi
fi

# Not gate code, but the gate is what makes it critical. libnl retries
# EINTR inside its own recvmsg(), so a signal cannot break
# nl_recvmsgs_default() out and a handler setting running = 0 has
# nothing to wake the loop. avd then waits for the next netlink message
# to notice it was asked to stop - never, on a quiet system - and with
# the gate on it holds the mark the whole time, suspending every exec
# on the marked mount. The loop must poll with a timeout instead.
if grep -q 'AVD_NL_POLL_MS' "$AVD"; then
    pass "the netlink receive loop re-checks running on a timer"
else
    fail "main()'s netlink loop no longer polls - libnl swallows EINTR, so SIGTERM would not be noticed until the next message and the gate would hold its mark meanwhile"
fi

section "#2: AVD_FANOTIFY_EXEC is a tri-state knob (default on, with marks)"

# The gate defaults to on so a configured AVD_FANOTIFY_MARK is enough
# to activate it, but AVD_FANOTIFY_EXEC=0 still turns it off and
# AVD_FANOTIFY_EXEC=1 without marks still hard-fails - the three
# properties that make the knob honest.
if grep -q 'fanexec_want = fanexec_parse_want(getenv("AVD_FANOTIFY_EXEC"))' "$AVD"; then
    pass "AVD_FANOTIFY_EXEC is parsed as tri-state (DEFAULT/ON/OFF)"
else
    fail "AVD_FANOTIFY_EXEC is no longer parsed as a tri-state knob - a typo or an unset default could now flip the gate silently"
fi
if grep -q 'fanexec_enabled = (fanexec_want != FANEXEC_WANT_OFF)' "$AVD"; then
    pass "the gate defaults to on; AVD_FANOTIFY_EXEC=0 is the opt-out"
else
    fail "the default is not clearly on - a reader cannot tell what AVD_FANOTIFY_EXEC unset does"
fi
# The default-on branch has to stay soft so an install that never
# configured AVD_FANOTIFY_MARK keeps starting; the explicit-on branch
# has to stay loud so an operator who asked for the gate learns their
# config is broken rather than silently running unprotected.
INIT_BODY="$(extract_c_func "$AVD" fanexec_init | strip_c_comments)"
if grep -q 'fanexec_want == FANEXEC_WANT_ON' <<<"$INIT_BODY"; then
    pass "an explicit AVD_FANOTIFY_EXEC=1 without marks still hard-fails"
else
    fail "fanexec_init() no longer distinguishes explicit-on from default-on - a requested gate can go silent on a mark misconfig"
fi
if grep -q 'startup_failed = true' "$AVD"; then
    pass "a requested-but-unstartable gate aborts avd instead of running open"
else
    fail "avd no longer fails startup when a requested gate cannot start"
fi

MAIN_BODY="$(extract_c_func "$AVD" fanexec_main | strip_c_comments)"
if grep -q 'FAN_NOFD' <<<"$MAIN_BODY" && grep -q 'QUEUE OVERFLOW' <<<"$MAIN_BODY"; then
    pass "FAN_Q_OVERFLOW is reported loudly (the one fail-open surface left)"
else
    fail "queue overflow is not surfaced - execs can pass unchecked in silence"
fi

# The shared abort path every unrecoverable responder failure routes
# through. Checked as its own function because a responder that exits
# without it is not merely one fewer scanner: a permission-event gate
# is a chokepoint, every exec on a marked mount is suspended by the
# kernel until someone answers it, and the kernel imposes no timeout of
# its own. Lose the last responder quietly and those mounts wedge
# indefinitely while avd still reports itself up.
ABORT_BODY="$(extract_c_func "$AVD" fanexec_abort | strip_c_comments)"
if [ -z "$ABORT_BODY" ]; then
    fail "fanexec_abort() not found - responders have no shared abort path"
else
    if grep -q 'fanexec_aborted = 1' <<<"$ABORT_BODY"; then
        pass "the abort path retires the other responders too"
    else
        fail "fanexec_abort() no longer sets fanexec_aborted - the other responders keep spinning"
    fi
    if grep -q 'kill(getpid()' <<<"$ABORT_BODY"; then
        pass "an unrecoverable gate failure signals the process to shut down"
    else
        fail "no process-directed signal - an unrecoverable gate failure cannot reach main()"
    fi
fi

# An answer that never reaches the kernel is the same wedge as a
# responder that stops reading, arriving one exec at a time: the event
# stays pending, the exec stays suspended, and the kernel imposes no
# timeout. So the write side has to reach the same abort - and it has
# to keep EINTR out of that, since retrying a signal as though the exec
# were unanswerable would take the daemon down for nothing.
RESPOND_BODY="$(extract_c_func "$AVD" fanexec_respond | strip_c_comments)"
if [ -z "$RESPOND_BODY" ]; then
    fail "fanexec_respond() not found - the gate cannot answer anything"
else
    if grep -q 'fanexec_abort(' <<<"$RESPOND_BODY"; then
        pass "an undeliverable verdict routes through the abort path"
    else
        fail "fanexec_respond() only reports a failed answer - the exec stays suspended"
    fi
    if grep -q 'errno == EINTR' <<<"$RESPOND_BODY"; then
        pass "an interrupted response is retried, not treated as unanswerable"
    else
        fail "fanexec_respond() does not retry EINTR - a signal would kill the daemon"
    fi
fi

# All three bodies, because any one of them could reintroduce these.
RESPONDER_BODY="$MAIN_BODY
$ABORT_BODY
$RESPOND_BODY"

# A responder thread must never drive the scan pipeline's drain flag
# itself. shutting_down retires every scan worker and makes
# enqueue_scan_task() drop each later kernel request, but it does not
# touch `running`, so the main thread stays parked in
# nl_recvmsgs_default(): avd would sit there alive and registered,
# holding the module's single daemon slot (which av_nl_register_doit()
# will not hand to a replacement - -EBUSY, the #10 fix) while answering
# nothing. Silent, and unrecoverable without a manual kill, so it is
# pinned here rather than left to review.
if grep -q 'shutting_down *=' <<<"$RESPONDER_BODY"; then
    fail "a responder thread assigns shutting_down - kills scanning while avd stays up"
else
    pass "responders never set the scan pipeline's drain flag themselves"
fi
# raise() is pthread_kill() on the calling thread, and main() blocks
# SIGINT/SIGTERM before spawning any thread so that only the main
# thread can receive them - so a raised signal would sit pending in the
# responder forever and shut nothing down.
if grep -qE '\<raise\(' <<<"$RESPONDER_BODY"; then
    fail "raise() from a responder: SIGINT/SIGTERM are blocked there, so it never lands"
else
    pass "termination is process-directed, not raised on a thread that blocks it"
fi
# The four ways a responder stops being one: the buffer it needs before
# entering the loop, poll(), read()/EOF, and an ABI mismatch. Counted
# rather than eyeballed because a route deleted here does not look like
# a bug at the call site - it looks like an ordinary `break`, and the
# wedge above is what it actually is.
n_abort="$(grep -c 'fanexec_abort(' <<<"$MAIN_BODY" || true)"
if [ "$n_abort" -ge 4 ]; then
    pass "every unrecoverable responder exit routes through the abort path ($n_abort sites)"
else
    fail "fanexec_main() routes only $n_abort failure(s) through fanexec_abort() - expected >= 4"
fi

# The flag is only meaningful if the scan actually raises it on the
# paths that fail open. Checked against the real function body so that
# deleting one of these branches shows up here rather than as a
# quietly-permissive gate. Since #144 those paths live in scan_core():
# perform_scan() only dispatches (scan_dispatch(), in-process or to a
# worker) and applies the side effects.
SCAN_BODY="$(extract_c_func "$AVD" scan_core | strip_c_comments)"
if [ -z "$SCAN_BODY" ]; then
    # Every check below reads SCAN_BODY; an empty one would let the
    # "must not contain" checks pass on nothing.
    fail "scan_core() not found in avd.c - the checks below would be vacuous"
fi
# The fail-open sites, each named by the statement just before it and
# the line that sets the flag (see incomplete_sites()). A list, not a count: a site removed and another
# added keeps the count but not the list, and a string literal holding
# the text is not a site. A change that adds, removes or rewords a
# fail-open path on purpose updates this list in the same commit.
EXPECTED_INCOMPLETE_SITES="$(cat <<'SITES'
fprintf(stderr, "avd: sha256 of \"%s\" failed - hash unavailable\n", path); => out->incomplete = true;
if (!compiled_rules) { => out->incomplete = true;
fprintf(stderr, "avd: lseek(\"%s\", SEEK_SET) before YARA scan failed: " "%s - failing open\n", path, strerror(errno)); => out->incomplete = true;
fprintf(stderr, "avd: skipping YARA scan - file is %lld bytes, over the %d cap\n", (long long)owner_st.st_size, MAX_FUZZY_TLSH_FILE_SIZE); => out->incomplete = true;
fprintf(stderr, "avd: fstat(\"%s\") before YARA scan failed: %s - " "failing open\n", path, strerror(errno)); => out->incomplete = true;
fprintf(stderr, "avd: skipping YARA scan - file is %lld bytes, over the %d cap\n", (long long)yara_st.st_size, MAX_FUZZY_TLSH_FILE_SIZE); => out->incomplete = true;
fprintf(stderr, "avd: YARA snapshot budget exhausted - " "skipping YARA scan of \"%s\" (%zu bytes), failing open\n", path, scan_len); => out->incomplete = true;
fprintf(stderr, "avd: malloc(%zu) for YARA scan of \"%s\" failed - " "failing open\n", scan_len, path); => out->incomplete = true;
if (fstat(fd, &yara_st) != 0 || yara_st.st_size != 0) => out->incomplete = true;
fprintf(stderr, "avd: yr_rules_scan_mem(\"%s\") failed: error %d\n", path, ret); => out->incomplete = true;
fprintf(stderr, "avd: YARA scan of \"%s\" raced a file change " "(scanned %zu of %zu bytes) - marking incomplete\n", path, total, scan_len); => out->incomplete = true;
fprintf(stderr, "avd: fuzzy hash of \"%s\" failed\n", path); => out->incomplete = true;
fprintf(stderr, "avd: TLSH hash of \"%s\" failed\n", path); => out->incomplete = true;
SITES
)"
ACTUAL_INCOMPLETE_SITES="$(incomplete_sites <<<"$SCAN_BODY")"
if [ "$ACTUAL_INCOMPLETE_SITES" = "$EXPECTED_INCOMPLETE_SITES" ]; then
    pass "scan_core() flags each of its $(wc -l <<<"$EXPECTED_INCOMPLETE_SITES") fail-open paths as incomplete"
else
    fail "scan_core()'s fail-open sites differ from EXPECTED_INCOMPLETE_SITES (< expected, > actual) - a path lost its flag, or one was changed without updating the list"
    diff <(echo "$EXPECTED_INCOMPLETE_SITES") <(echo "$ACTUAL_INCOMPLETE_SITES") | grep '^[<>]' | sed 's/^/      /'
fi
# The size skips differ, as docs/avd-socket-protocol.md says. Skipping
# only the sha256 (file over the cap, or grown past it mid-read) is
# policy, not failure: YARA still decides, so the result stays complete
# - otherwise fail-closed would deny every large binary on a marked
# mount. Skipping YARA over the same cap leaves no content verdict at
# all, so that sets INCOMPLETE (both YARA over-cap branches are in the
# site list above). Each branch must be found before its body counts, and
# is read whole: the flag could be set before the log line as well.
for msg in "skipping sha256 hash - file is" "file grew over the %d cap"; do
    branch="$(c_block_around "$msg" <<<"$SCAN_BODY")"
    if [ -z "$branch" ]; then
        fail "scan_core()'s sha256 size-skip branch (\"$msg\") not found - the check would be vacuous"
    elif [ -n "$(incomplete_sites <<<"$branch")" ]; then
        fail "scan_core()'s sha256 size skip (\"$msg\") sets incomplete - fail-closed would deny large binaries"
    else
        pass "scan_core()'s sha256 size skip (\"$msg\") keeps the result complete"
    fi
done
n_yara_cap="$(grep -c 'skipping YARA scan - file is .*over the %d cap' <<<"$ACTUAL_INCOMPLETE_SITES" || true)"
if [ "$n_yara_cap" -eq 2 ]; then
    pass "scan_core()'s YARA size skips (both) set incomplete"
else
    fail "scan_core() flags $n_yara_cap of its 2 YARA size skips as incomplete"
fi
# The netlink path must keep the old fail-open behaviour: the field is
# additive, and reading it there would change the kernel's verdicts.
body="$(extract_c_func "$AVD" handle_scan_request | strip_c_comments)"
if [ -z "$body" ]; then
    fail "handle_scan_request() not found in avd.c"
elif grep -q 'incomplete' <<<"$(strip_c_strings <<<"$body")"; then
    fail "handle_scan_request() reads .incomplete - changes fail-open behaviour outside the gate"
else
    pass "handle_scan_request() is unchanged by the incomplete flag (still fails open)"
fi
# The on-demand SCAN verb does read it, on purpose since #145: a CLEAN
# that did not finish is reported as its own verdict word, INCOMPLETE
# (docs/avd-socket-protocol.md, "SCAN verdicts"), and avctl exits 1 on
# it. What must hold is that an unfinished scan is never reported as
# CLEAN, while a detection still wins over an inconclusive layer.
body="$(extract_c_func "$AVD" cmd_scan | strip_c_comments)"
# The verdict word is a ternary chain that clang-format spreads over
# lines, so match it on the body with whitespace collapsed: MALICIOUS
# first, then INCOMPLETE, and CLEAN only as the last resort. Matched as
# part of the whole reply, to the end of the function, so that it is the
# word sent and not an expression whose value goes nowhere.
SCAN_REPLY='write_all(fd, "COUNT 1\n", 8); snprintf(row, sizeof(row), "%s\t%s\t%d\t%s\n", '
SCAN_REPLY+='result.verdict == AV_VERDICT_MALICIOUS ? "MALICIOUS" : result.incomplete ? "INCOMPLETE" : "CLEAN", '
SCAN_REPLY+='result.rule_name, result.score, result.sha256_hex); '
SCAN_REPLY+='write_all(fd, row, strlen(row)); write_all(fd, "END\n", 4); }'
body_flat="$(tr -s '[:space:]' ' ' <<<"$body")"
if [ -z "$body" ]; then
    fail "cmd_scan() not found in avd.c"
elif [[ "${body_flat% }" == *"; $SCAN_REPLY" ]]; then
    pass "cmd_scan() reports an unfinished scan as INCOMPLETE, never CLEAN"
else
    fail "cmd_scan() no longer maps result.incomplete to INCOMPLETE (after MALICIOUS) - an unfinished scan could read as CLEAN"
fi

# The QEMU fail-closed case (issue #51) forces an incomplete scan by
# running avd with a 1s YARA budget. That only works if the budget is
# runtime-tunable: a hardcoded SCAN_TIMEOUT_SECS would make the case
# unstageable without a rebuild, and a tunable that nothing reads is
# a flag-shaped no-op. The call is matched in full - default plus both
# bound macros - so passing 0, a literal, or a wider max still fails
# here even though the bound macros exist separately below.
TUNABLE_CALL="$(grep -A3 'parse_tunable_env("AVD_SCAN_TIMEOUT_SECS"' "$AVD" || true)"
if grep -q 'parse_tunable_env("AVD_SCAN_TIMEOUT_SECS"' <<<"$TUNABLE_CALL" \
    && grep -qE '^[[:space:]]*SCAN_TIMEOUT_SECS,$' <<<"$TUNABLE_CALL" \
    && grep -qE '^[[:space:]]*AVD_SCAN_TIMEOUT_MIN,$' <<<"$TUNABLE_CALL" \
    && grep -qE '^[[:space:]]*AVD_SCAN_TIMEOUT_MAX\)' <<<"$TUNABLE_CALL"; then
    pass "YARA scan budget is tunable via AVD_SCAN_TIMEOUT_SECS (default + both bounds)"
else
    fail "AVD_SCAN_TIMEOUT_SECS is not wired with its default and bounds - the fail-closed QEMU case cannot set its budget"
fi
# Matched on the stable call tail, not the head: the #60 size-cap fix
# (PR #67) migrated perform_scan() from
# yr_rules_scan_fd(compiled_rules, fd, 0, ...) over the whole
# descriptor to a bounded pread() snapshot via
# yr_rules_scan_mem(compiled_rules, snap, total, 0, ...), keeping the
# same (callback, ctx, timeout) tail. Matching the head re-staled this
# check on a scan-plumbing change that kept the invariant; the tail
# survives that shape of change. The tunable half is the point (the
# fail-closed QEMU case sets a 1s budget): SCAN_TIMEOUT_SECS) must stay
# absent so a hardcoded compiled-in default still fails here.
# Since #145 the call (now in scan_core()) takes scan_yara_timeout_secs(),
# which returns avd_scan_timeout_secs in-process and, in a scan worker,
# shortens it to fit the request's deadline but never lengthens it. So
# require that helper - the bare tunable would ignore the time a worker has
# left - and hold the helper to the same rule: it must cap at the tunable
# and must not reach for the compiled-in default. "Cap" means the whole
# clamp, not
# just its condition: the guarded line must assign the tunable, nothing
# after it may touch secs again, and the function must return secs.
# The one-second floor before it is held the same way: 0 would hand
# YARA "no timeout at all" (see the tunable check below).
# The timeout is compared as a whole argument, not searched for a name:
# "avd_scan_timeout_secs - avd_scan_timeout_secs" is 0 and still contains
# it. More than one such call gives several lines, which match neither.
YARA_TIMEOUT_ARG="$(strip_c_strings <<<"$SCAN_BODY" | tr -s '[:space:]' ' ' \
    | grep -oE 'yara_callback, &ctx, [^;]*;' \
    | sed -E 's/^yara_callback, &ctx, //; s/ ?\) ?;$//' || true)"
TIMEOUT_FN_BODY="$(extract_c_func "$AVD" scan_yara_timeout_secs | strip_c_comments)"
TIMEOUT_DEPTHS="$(c_depths <<<"$TIMEOUT_FN_BODY")"
# Everything from the floor's / the cap's condition to the end of the
# function.
TIMEOUT_FLOOR="$(awk '/if \(secs < 1\)/ {f = 1} f' <<<"$TIMEOUT_FN_BODY")"
TIMEOUT_CLAMP="$(awk '/if \(secs > avd_scan_timeout_secs\)/ {f = 1} f' <<<"$TIMEOUT_FN_BODY")"
# Every write to secs, one per match rather than per line (so two on a
# line count twice): plain and compound assignment, prefix and postfix
# ++/--. Comparisons (==, <=, >=, !=) do not match.
count_secs_writes() {
    grep -oE '(\+\+|--)[[:space:]]*\<secs\>|\<secs[[:space:]]*(\+\+|--)|\<secs[[:space:]]*([-+*/%&|^]|<<|>>)?=([^=]|$)' \
        | wc -l
}
# The line matching ERE $1 must occur exactly once in the helper, at its
# top level (depth 1: not inside a block that might not run), right
# after a line that ends a statement or block (not under a brace-less
# "if (0)"), with a line matching ERE $2 next.
timeout_guarded_once() {
    # Patterns through the environment: awk -v would eat their backslashes.
    TG_COND="$1" TG_BODY="$2" awk '
    BEGIN { cond = ENVIRON["TG_COND"]; body = ENVIRON["TG_BODY"] }
    # Split at the first tab only: the source line may be tab-indented. Its
    # own tabs become spaces, as BusyBox awk reads no \t in cond and body.
    {
        t = index($0, "\t"); d[NR] = substr($0, 1, t - 1)
        l[NR] = substr($0, t + 1); gsub(/\t/, " ", l[NR])
    }
    END {
        for (i = 1; i <= NR; i++) if (l[i] ~ cond) { n++; at = i }
        if (n != 1 || d[at] != 1 || l[at + 1] !~ body) exit 1
        for (j = at - 1; j >= 1 && l[j] ~ /^[ \t]*$/; j--) ;
        if (j < 1 || l[j] !~ /[;{}][ \t]*$/) exit 1
    }' <<<"$TIMEOUT_DEPTHS"
}
# A tab-indented floor counts, but not under a tab-indented "if (0)".
tab_floor_ok() { # $1 = line above the floor
    TIMEOUT_DEPTHS="$(printf '%s\n' '{' "$1" $'\tif (secs < 1)' $'\t\tsecs = 1;' '}' | c_depths)" \
        timeout_guarded_once '^[ \t]*if \(secs < 1\)[ \t]*$' '^[ \t]*secs = 1;[ \t]*$'
}
if tab_floor_ok $'\tf();' && ! tab_floor_ok $'\tif (0)'; then
    pass "the timeout check reads tab-indented lines"
else
    fail "the timeout check misreads tab-indented lines - the check below cannot be trusted"
fi
# Remaining time in ms (one subtraction in ns, then one division), less the
# reply margin, rounded up to seconds. Whitespace collapsed.
TIMEOUT_CALC='return avd_scan_timeout_secs; clock_gettime(CLOCK_MONOTONIC, &now); '
TIMEOUT_CALC+='left_ms = (long)(((long long)scanproc_child_deadline.tv_sec * 1000000000LL + '
TIMEOUT_CALC+='(long long)scanproc_child_deadline.tv_nsec - '
TIMEOUT_CALC+='((long long)now.tv_sec * 1000000000LL + (long long)now.tv_nsec)) / 1000000LL); '
TIMEOUT_CALC+='secs = (left_ms - AVD_SCANPROC_REPLY_MARGIN_MS + 999) / 1000; if (secs < 1)'
timeout_clamp_ok() {
    # The in-process / no-deadline guard returns the tunable, and that is
    # the only return of it: an earlier one would skip the deadline
    # shortening for a worker. Two returns in all: that one and secs.
    timeout_guarded_once '^[ \t]*if \(!scanproc_child_mode \|\| !scanproc_child_have_deadline\)[ \t]*$' \
        '^[ \t]*return avd_scan_timeout_secs;[ \t]*$' || return 1
    [ "$(grep -oE '\<return\>' <<<"$(strip_c_strings <<<"$TIMEOUT_FN_BODY")" | wc -l)" -eq 2 ] || return 1
    # No goto: it could jump past the floor or the cap to the final return.
    ! grep -qE '\<goto\>' <<<"$(strip_c_strings <<<"$TIMEOUT_FN_BODY")" || return 1
    # Floor and cap: each once, unconditional, with its assignment.
    timeout_guarded_once '^[ \t]*if \(secs < 1\)[ \t]*$' '^[ \t]*secs = 1;[ \t]*$' || return 1
    timeout_guarded_once '^[ \t]*if \(secs > avd_scan_timeout_secs\)[ \t]*$' \
        '^[ \t]*secs = avd_scan_timeout_secs;[ \t]*$' || return 1
    # Each condition, then its guarded assignment on the next line.
    grep -A1 -E 'if \(secs < 1\)' <<<"$TIMEOUT_FLOOR" \
        | tail -n1 | grep -qE '^[[:space:]]*secs = 1;[[:space:]]*$' || return 1
    grep -A1 -E 'if \(secs > avd_scan_timeout_secs\)' <<<"$TIMEOUT_CLAMP" \
        | tail -n1 | grep -qE '^[[:space:]]*secs = avd_scan_timeout_secs;[[:space:]]*$' || return 1
    # From the floor on, exactly those two writes, the floor's first: the
    # cap's own assignment must be the only write from the cap on.
    [ "$(strip_c_strings <<<"$TIMEOUT_FLOOR" | count_secs_writes)" -eq 2 ] || return 1
    [ "$(strip_c_strings <<<"$TIMEOUT_CLAMP" | count_secs_writes)" -eq 1 ] || return 1
    # Nor may its address be taken: a write through a pointer has no name
    # to count. "&& secs" is not that; "x & secs" is rejected too, as the
    # helper has no use for it.
    ! grep -qE '(^|[^&])&[[:space:](]*\<secs\>' \
        <<<"$(strip_c_strings <<<"$TIMEOUT_FN_BODY" | tr '\n' ' ')" || return 1
    # The floor and cap do not notice a wrong unit (/ 100 for / 1000), so
    # the calculation has to be there as written, from the guard's return
    # to the floor with nothing in between.
    [[ "$(strip_c_strings <<<"$TIMEOUT_FN_BODY" | tr -s '[:space:]' ' ')" == *"$TIMEOUT_CALC"* ]] || return 1
    # The clamped value is what is returned, by the last statement of the
    # function and unconditionally: it follows a finished statement or block,
    # not an "if (...)" or "else".
    grep -qE '[;}] return (\(int\))?secs; \} ?$' \
        <<<"$(strip_c_strings <<<"$TIMEOUT_CLAMP" | tr -s '[:space:]' ' ')"
}
if [ "$YARA_TIMEOUT_ARG" = "SCAN_TIMEOUT_SECS" ]; then
    fail "scan_core() passes the compiled-in SCAN_TIMEOUT_SECS to YARA, not the tunable"
elif [ "$YARA_TIMEOUT_ARG" = "avd_scan_timeout_secs" ]; then
    fail "scan_core() passes the bare tunable to YARA, ignoring the time a worker has left - use scan_yara_timeout_secs()"
elif [ "$YARA_TIMEOUT_ARG" = "scan_yara_timeout_secs()" ] \
    && timeout_clamp_ok \
    && ! grep -qE '\<SCAN_TIMEOUT_SECS\>' <<<"$TIMEOUT_FN_BODY"; then
    pass "scan_core() scans under the tunable budget (via scan_yara_timeout_secs(), clamped to [1, tunable])"
else
    fail "scan_core() does not bound YARA to [1, avd_scan_timeout_secs] seconds"
fi
# 0 would disable YARA's timeout entirely (verified: timeout=0 means no
# limit), turning a typo into an unbounded scan holding a suspended
# exec indefinitely - so the tunable must refuse it. The upper bound is
# the compiled-in default, not an arbitrary large value: lengthening
# past it breaks av/main.c's daemon_timeout_ms headroom and avctl's
# slow-verb budget, so the tunable only shortens. Both halves pinned
# here so neither rots.
if grep -q 'AVD_SCAN_TIMEOUT_MIN 1' "$AVD"; then
    pass "the timeout tunable refuses 0 (YARA's 'no timeout' value)"
else
    fail "AVD_SCAN_TIMEOUT_MIN is not 1 - AVD_SCAN_TIMEOUT_SECS=0 would disable the scan budget"
fi
if grep -q 'AVD_SCAN_TIMEOUT_MAX SCAN_TIMEOUT_SECS' "$AVD"; then
    pass "the timeout tunable only shortens (max is the compiled-in default)"
else
    fail "AVD_SCAN_TIMEOUT_MAX is not SCAN_TIMEOUT_SECS - a longer budget would outrun daemon_timeout_ms/avctl"
fi

# The fail-closed QEMU case (issue #51) only exercises the flag if its
# second avd actually sets it: the verdict case above starts avd
# without AVD_FANOTIFY_FAIL_CLOSED, so a dropped setenv here silently
# turns the whole phase into a second fail-open gate (slow file
# ALLOWED, "never denied" FAIL every run). dfd3553 did exactly this -
# a comment reword in the same hunk deleted the setenv line, and the
# 33/33 local run stayed green because nothing here reads init.c's
# setenv calls. Counted, not just present: the verdict case must NOT
# set it (fail-open control) and the fail-closed block must set it
# exactly once.
INIT="$REPO_ROOT/tests/qemu-boot/init.c"
n_fc_setenv="$(grep -c 'setenv("AVD_FANOTIFY_FAIL_CLOSED", "1", 1)' "$INIT" || true)"
if [ "$n_fc_setenv" -eq 1 ]; then
    pass "the fail-closed QEMU phase arms its flag (exactly one setenv)"
else
    fail "expected exactly one AVD_FANOTIFY_FAIL_CLOSED setenv in init.c (fail-closed phase), found $n_fc_setenv"
fi

STOP_BODY="$(extract_c_func "$AVD" fanexec_stop | strip_c_comments)"
# Closing the fanotify fd releases every still-pending permission event
# as allowed, so it must not happen while a responder still holds one.
JOIN_LINE="$(grep -n 'pthread_join' <<<"$STOP_BODY" | head -1 | cut -d: -f1)"
CLOSE_LINE="$(grep -n 'close(fanexec_fd)' <<<"$STOP_BODY" | head -1 | cut -d: -f1)"
if [ -n "$JOIN_LINE" ] && [ -n "$CLOSE_LINE" ] && [ "$JOIN_LINE" -lt "$CLOSE_LINE" ]; then
    pass "responder threads are joined before the fanotify fd is closed"
else
    fail "fanexec_stop() closes the fanotify fd before joining responders"
fi

# --- part 2: the mechanism, against a real kernel ---

if [ "$STATIC_ONLY" = "1" ]; then
    echo
    echo "  (AV_FANOTIFY_STATIC_ONLY=1: live FAN_OPEN_EXEC_PERM checks not run)"
    echo
    echo "=== $PASS passed, $FAIL failed (static checks only) ==="
    [ "$FAIL" -eq 0 ]
    exit
fi

section "#2: live FAN_OPEN_EXEC_PERM behaviour"

BUILD_DIR="$(mktemp -d -- "${TMPDIR:-/tmp}/av_fanotify_gate.XXXXXX")" || exit 1
trap 'rm -rf -- "$BUILD_DIR"' EXIT HUP INT TERM

CC_BIN="${CC:-gcc}"
if ! "$CC_BIN" -Wall -Wextra -O2 -o "$BUILD_DIR/fanotify_exec_gate" \
        "$REPO_ROOT/tests/fanotify_exec_gate.c" 2>"$BUILD_DIR/build.log" \
   || ! "$CC_BIN" -Wall -Wextra -O2 -o "$BUILD_DIR/fanotify_cold_child" \
        "$REPO_ROOT/tests/fanotify_cold_child.c" 2>>"$BUILD_DIR/build.log"; then
    fail "could not build the live harness"
    sed 's/^/    /' "$BUILD_DIR/build.log"
else
    # 0755: the harness is run as root via pkexec, which resets the
    # environment and runs from a different context - it has to be
    # readable and executable by the elevated process.
    chmod 755 "$BUILD_DIR" "$BUILD_DIR/fanotify_exec_gate" \
        "$BUILD_DIR/fanotify_cold_child"

    RUNNER=()
    RUNNER_LABEL="directly as root"
    if [ "$(id -u)" -ne 0 ]; then
        if command -v pkexec >/dev/null 2>&1; then
            # pkexec, not sudo - same reasoning as tests/run_all.sh's
            # header comment.
            RUNNER=(pkexec)
            RUNNER_LABEL="via pkexec"
        fi
    fi

    if [ "$(id -u)" -ne 0 ] && [ "${#RUNNER[@]}" -eq 0 ]; then
        echo
        echo "  ############################################################"
        echo "  # LIVE CHECKS SKIPPED - not root and no pkexec available.  #"
        echo "  # The static invariants above passed, but NOTHING here     #"
        echo "  # confirmed FAN_OPEN_EXEC_PERM actually behaves as #2's    #"
        echo "  # fix assumes. Do not read this run as evidence that the   #"
        echo "  # gap is closed.                                           #"
        echo "  ############################################################"
        echo
        if [ "$LIVE_REQUIRED" = "1" ]; then
            fail "live checks were required (AV_FANOTIFY_LIVE_REQUIRED=1) but skipped"
        fi
    else
        echo "  running the live harness $RUNNER_LABEL..."
        # PIPESTATUS, not the pipeline's own status: piping through sed
        # for indentation would otherwise report sed's exit code, so a
        # failing harness would read as a pass. That is precisely the
        # silent-pass failure #34 landed on, and it is not worth
        # reintroducing for prettier output.
        "${RUNNER[@]}" "$BUILD_DIR/fanotify_exec_gate" \
            "$BUILD_DIR/fanotify_cold_child" 2>&1 | sed 's/^/    /'
        rc="${PIPESTATUS[0]}"
        # pkexec itself exits 126 when the authentication dialog is
        # dismissed and 127 when it cannot authorize at all (no polkit
        # agent - e.g. a push from a non-interactive session). Either way
        # the harness never ran as root: that is "could not get root",
        # the harness's own 77, not a harness that ran and disagreed.
        if [ "${RUNNER[0]:-}" = "pkexec" ] && { [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ]; }; then
            echo "  (pkexec could not authorize - exit $rc; treating as no root)"
            rc=77
        fi
        if [ "$rc" -eq 0 ]; then
            pass "live FAN_OPEN_EXEC_PERM checks (see output above)"
        else
            if [ "$rc" -eq 77 ] || [ "$rc" -eq 78 ]; then
                # 77 = could not get root, 78 = this kernel has no
                # permission-event support (no
                # CONFIG_FANOTIFY_ACCESS_PERMISSIONS, or pre-5.0). Both
                # are skips rather than failures - neither says anything
                # about avd's code - but both are still failures when a
                # caller asserted the live half would run.
                echo
                echo "  ############################################################"
                echo "  # LIVE CHECKS SKIPPED - see the harness output above.      #"
                echo "  # The static invariants passed, but nothing here confirmed #"
                echo "  # FAN_OPEN_EXEC_PERM behaves as #2's fix assumes.          #"
                echo "  ############################################################"
                echo
                if [ "$LIVE_REQUIRED" = "1" ]; then
                    fail "live checks were required (AV_FANOTIFY_LIVE_REQUIRED=1) but the harness skipped (exit $rc)"
                fi
            else
                fail "live FAN_OPEN_EXEC_PERM checks failed"
            fi
        fi
    fi
fi

echo
echo "=== $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
