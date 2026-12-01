"""Raw client for avd's control socket (unprivileged verbs only).

See docs/avd-socket-protocol.md for the full wire protocol. This
module only speaks the three read-only verbs (STATUS, VERDICTS RECENT,
QUARANTINE LIST) - the three privileged verbs (SCAN, QUARANTINE
RESTORE/DELETE) go through pkexec_helper.py + avctl instead, since
avd's own SO_PEERCRED check would reject them from this unprivileged
GUI process even if we sent them directly.
"""
import os
import socket
import time

DEFAULT_SOCK_PATH = "/run/avd/control.sock"
# avd bounds a control connection's idle wait for its request line to
# AVD_CONTROL_RECV_TIMEOUT_SECS (5s, see avd.c) - this is the client
# side of the same idea: without a timeout here, a stuck or misbehaving
# avd would hang recv() (and therefore the GTK main loop, since callers
# run this synchronously) forever instead of surfacing as an AvdError
# the caller can show and move on from.
SOCKET_TIMEOUT_SECS = 5
# Defense-in-depth cap on a single control-socket response (issue #5):
# avd only ever sends a bounded, small reply (see avd.c: write_all() only
# ever sends a handful of KB), and this client already fully trusts the
# root-owned daemon, so this is not a security boundary - just a backstop
# so a buggy/compromised avd cannot make this GUI grow its heap without
# bound via the recv() loop in _request(). Matches avctl's
# AVCTL_MAX_RESPONSE_BYTES. 16MB is orders of magnitude above any
# legitimate response.
MAX_RESPONSE_BYTES = 16 * 1024 * 1024


def _sock_path():
    return os.environ.get("AVD_SOCK_PATH", DEFAULT_SOCK_PATH)


class AvdError(Exception):
    """Raised for a connection failure or an ERR response from avd."""


def unescape_field(value):
    """Decodes one percent-escaped control-protocol field (issue #59).

    Mirror of wire_escape.h's wire_unescape() in userspace/avd/ - avd
    escapes '%' as "%25" and every byte below 0x20 (covers '\\t'/'\\n')
    plus 0x7F as "%XX" on emit, so tab/newline-framed rows always split
    on the true field boundaries. A '%' not followed by two hex digits
    decodes to a literal '%', so malformed input degrades to display
    text rather than failing the whole listing. Must stay in sync with
    the C helper - tests/test_wire_escape.sh round-trips shared vectors
    through both.
    """
    out = []
    i = 0
    while i < len(value):
        ch = value[i]
        # Explicit hex-digit check, not int(pair, 16): int() tolerates
        # whitespace/underscores (" 1", "1_"), which the C decoder
        # (wire_hex_val) rejects - the two must agree exactly.
        if ch == "%" and i + 2 < len(value):
            pair = value[i + 1:i + 3]
            if all(c in "0123456789abcdefABCDEF" for c in pair):
                out.append(chr(int(pair, 16)))
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _request(cmd):
    """Sends one command line and returns the full response text. avd
    closes the connection after exactly one response (one command per
    connection - see the protocol doc), so reading until EOF is how a
    client knows the response is complete; there is no length prefix.
    """
    path = _sock_path()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            # Applies to connect()/recv() both - a timeout on either
            # raises socket.timeout, a subclass of OSError, so the
            # except clause below already covers it.
            sock.settimeout(SOCKET_TIMEOUT_SECS)
            sock.connect(path)
            sock.sendall((cmd + "\n").encode("utf-8"))
            sock.shutdown(socket.SHUT_WR)
            chunks = []
            total = 0
            # A per-recv timeout alone resets after each arriving chunk,
            # so a trickling peer can block the GTK main loop indefinitely
            # (issue #79). Like avctl, budget the entire response from
            # request completion.
            deadline = time.monotonic() + SOCKET_TIMEOUT_SECS
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AvdError("avd control response timed out")
                sock.settimeout(remaining)
                chunk = sock.recv(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_RESPONSE_BYTES:
                    raise AvdError(
                        f"avd response too large (over {MAX_RESPONSE_BYTES} bytes)"
                    )
                chunks.append(chunk)
    except OSError as exc:
        raise AvdError(
            f"could not connect to avd control socket {path}: {exc} "
            "(is avd running?)"
        ) from exc
    # surrogateescape (the same codec os.fsdecode uses for filenames), not
    # "replace": a non-UTF-8 filename - including one deliberately crafted
    # to be unrepresentable - must surface accurately instead of having
    # every distinct invalid byte sequence collapse into the same U+FFFD,
    # which would hide the true name of a quarantined/flagged file (issue
    # #97). surrogates round-trip losslessly and never raise, so one bad
    # name still can't fail the whole list the way strict decoding would.
    return b"".join(chunks).decode("utf-8", errors="surrogateescape")


def _parse_rows(resp):
    """Parses an "OK\\nCOUNT n\\n<rows>\\nEND\\n" response into a list
    of tab-split field lists. Raises AvdError on an "ERR ..." response,
    a missing/mismatched COUNT, a missing END terminator, or anything
    else malformed - never returns a silently truncated/partial row
    list, since callers (e.g. status()) trust this shape completely."""
    lines = resp.split("\n")
    if not lines or lines[0] != "OK":
        if lines and lines[0].startswith("ERR "):
            raise AvdError(lines[0][4:])
        raise AvdError("malformed response from avd control socket")

    if len(lines) < 2 or not lines[1].startswith("COUNT "):
        raise AvdError("malformed response from avd control socket (missing COUNT)")
    try:
        expected = int(lines[1][len("COUNT "):])
    except ValueError as exc:
        raise AvdError(
            "malformed response from avd control socket (bad COUNT)"
        ) from exc

    rows = []
    end_seen = False
    for line in lines[2:]:
        if line == "END":
            end_seen = True
            break
        if line == "":
            continue
        rows.append(line.split("\t"))

    if not end_seen:
        raise AvdError("malformed response from avd control socket (missing END)")
    if len(rows) != expected:
        raise AvdError(
            f"malformed response from avd control socket "
            f"(COUNT said {expected}, got {len(rows)} rows)"
        )
    return rows


def status():
    """Returns a dict: uptime_secs, rules_loaded, fuzzy_corpus_count,
    tlsh_corpus_count, scan_queue_len, scan_threads (all int), plus -
    on daemons new enough to report them - fanexec_allowed,
    fanexec_denied, fanexec_undecided, fanexec_overflows, and the scan
    metrics scan_total, scan_malicious, scan_unavailable,
    scan_queue_peak, scan_latency_sum_ms, scan_latency_max_ms (all int).
    Accepts the 6-field row (older avd), the 10-field row (+ fanotify
    counters) and the 16-field row (+ scan metrics): every field was
    appended, never inserted, so positional parsing of the first six is
    stable regardless of the daemon's vintage."""
    rows = _parse_rows(_request("STATUS"))
    if len(rows) != 1:
        raise AvdError(f"STATUS returned {len(rows)} row(s), expected 1")
    base_keys = [
        "uptime_secs", "rules_loaded", "fuzzy_corpus_count",
        "tlsh_corpus_count", "scan_queue_len", "scan_threads",
    ]
    fan_keys = [
        "fanexec_allowed", "fanexec_denied",
        "fanexec_undecided", "fanexec_overflows",
    ]
    metric_keys = [
        "scan_total", "scan_malicious",
        "scan_unavailable", "scan_queue_peak",
        "scan_latency_sum_ms", "scan_latency_max_ms",
    ]
    fields = rows[0]
    if len(fields) == len(base_keys):
        keys = base_keys
    elif len(fields) == len(base_keys) + len(fan_keys):
        keys = base_keys + fan_keys
    elif len(fields) == len(base_keys) + len(fan_keys) + len(metric_keys):
        keys = base_keys + fan_keys + metric_keys
    else:
        raise AvdError(
            f"malformed STATUS row: expected {len(base_keys)}, "
            f"{len(base_keys) + len(fan_keys)} or "
            f"{len(base_keys) + len(fan_keys) + len(metric_keys)} fields, "
            f"got {len(fields)}"
        )
    try:
        values = [int(v) for v in fields]
    except ValueError as exc:
        raise AvdError(f"malformed STATUS row: non-integer field ({exc})") from exc
    return dict(zip(keys, values))


def verdicts_recent(n=100):
    """Returns a list of dicts (newest first): id, timestamp, pid,
    path, sha256, verdict, rule_name, score, on_demand."""
    rows = _parse_rows(_request(f"VERDICTS RECENT {int(n)}"))
    keys = [
        "id", "timestamp", "pid", "path", "sha256", "verdict",
        "rule_name", "score", "on_demand",
    ]
    for r in rows:
        if len(r) != len(keys):
            raise AvdError(
                f"malformed VERDICTS RECENT row: expected {len(keys)} "
                f"fields, got {len(r)}"
            )
    # Decode AFTER the tab-split (#59): avd escapes path/rule_name on
    # emit, so the split above always lands on true field boundaries -
    # decoding first would reintroduce the raw tabs the split relies
    # on not seeing. Numeric/sha/verdict fields never escape.
    decoded = []
    for r in rows:
        d = dict(zip(keys, r))
        d["path"] = unescape_field(d["path"])
        d["rule_name"] = unescape_field(d["rule_name"])
        decoded.append(d)
    return decoded


def quarantine_list():
    """Returns a list of dicts: id, original_path, timestamp,
    rule_name, sha256."""
    rows = _parse_rows(_request("QUARANTINE LIST"))
    keys = ["id", "original_path", "timestamp", "rule_name", "sha256"]
    for r in rows:
        if len(r) != len(keys):
            raise AvdError(
                f"malformed QUARANTINE LIST row: expected {len(keys)} "
                f"fields, got {len(r)}"
            )
    decoded = []
    for r in rows:
        d = dict(zip(keys, r))
        d["id"] = unescape_field(d["id"])
        d["original_path"] = unescape_field(d["original_path"])
        d["rule_name"] = unescape_field(d["rule_name"])
        decoded.append(d)
    return decoded
