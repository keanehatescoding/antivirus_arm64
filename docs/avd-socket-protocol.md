# avd Control Socket Protocol (Unix Domain Socket)

Management channel between `avd` and its clients (`avctl`, and the
planned GTK4 GUI) - status, recent verdict history, quarantine
list/restore/delete, and on-demand scanning. Separate from the
kernel↔daemon Generic Netlink channel described in
[`netlink-protocol.md`](netlink-protocol.md): that channel is
kernel-initiated only, requires `CAP_NET_ADMIN`, and supports exactly
one registered daemon - none of which fits an interactive management
client. See `userspace/avd/avd.c`'s control-socket section for the
implementation and `userspace/avctl/avctl.c`'s `control_request()` for
the reference client.

## Why a second channel instead of extending netlink

Netlink's `AV_C_*` commands exist to let the *kernel* ask *avd* to
analyze a file it just intercepted, correlated by a kernel-generated
`REQID` - fundamentally kernel-initiated request/response. A
management client asking "what got quarantined recently?" or "scan
this file right now" is the opposite direction and has no kernel
involvement at all; forcing it through the netlink family would mean
either a second daemon "registering" (the kernel only tracks one
`daemon_portid` - see `netlink-protocol.md`'s known limitations) or
loosening `GENL_ADMIN_PERM`, both worse than a purpose-built socket.

## Transport

- `AF_UNIX`, `SOCK_STREAM`, path `/run/avd/control.sock` by default
  (systemd's `RuntimeDirectory=avd` in `packaging/avd.service` owns
  `/run/avd`'s lifecycle; `avd` also creates the directory itself as a
  fallback for manual/test runs - see `ensure_parent_dir()` in
  `avd.c`). Override with the `AVD_SOCK_PATH` environment variable
  (both `avd` and `avctl` read it) or, for `avd`, the 5th positional
  argument.
- `avd` `chmod`s the socket file `0666` after `bind()` - every client
  can connect. What a connection is allowed to *do* is gated per
  command, not per connection (see Authorization below).
- **One command per connection.** A client connects, sends exactly one
  request line, reads the response until the server closes the
  connection (EOF - there is no length prefix), then disconnects.
  There is no session/keepalive concept.
- At most `AVD_CONTROL_MAX_CONNS` (32) connections open at once - a
  connection beyond that gets `ERR too many concurrent control
  connections - try again shortly` and is closed immediately. Each
  connection also has an `AVD_CONTROL_RECV_TIMEOUT_SECS` (5s) idle
  timeout on receiving its request line, so a client that connects and
  never sends anything can't hold a slot open indefinitely.

## Wire format

Request: one line, `\n`-terminated:

```
VERB [ARG ...]\n
```

Bounded by `AVD_SOCK_LINE_MAX` (`PATH_MAX + 256`) in `avd.c` - a
request that doesn't fit, or never sends a newline, is rejected as
malformed rather than silently truncated.

Response, always starting with one of:

```
OK\n
```
```
ERR <message>\n
```

`OK` responses that carry data continue with a row count and the rows
themselves, terminated by `END` - deliberately explicit on both ends
(`COUNT`, then `END`) rather than trusting the count alone, so a
client that mis-parses one row can still resynchronize by scanning
for `END`:

```
OK\n
COUNT <n>\n
<row 1>\n
...
<row n>\n
END\n
```

Row fields are **tab-separated**, and every free-text field (paths,
quarantine ids, rule names) is **percent-escaped** on emit (issues
#59/#64): `%` encodes as `%25`, and every byte below `0x20` (covers
`\t`/`\n`/`\r`) plus `0x7F` encodes as `%XX` (uppercase hex).
Everything else - including `/`, UTF-8, and non-UTF-8 high bytes -
passes through literally, so ordinary rows are byte-identical to
before. Clients must split rows on `\n` and fields on `\t` FIRST, then
percent-decode each field; decoding before splitting would reintroduce
the raw tabs/newlines the split relies on not seeing. A `%` not
followed by two hex digits decodes to a literal `%` (lenient by
design: a malformed field degrades to display text rather than failing
the whole listing). Canonical encoder/decoder: `wire_escape()`/
`wire_unescape()` in `userspace/avd/wire_escape.h` (C, shared by avd
and avctl); the GUI mirrors the decode side in
`av_gui/avd_client.py:unescape_field()`.

## Commands

| Command | Auth | Response |
|---|---|---|
| `STATUS` | any | 1 row: `uptime_secs\trules_loaded(0/1)\tfuzzy_corpus_count\ttlsh_corpus_count\tscan_queue_len\tscan_threads\tfanexec_allowed\tfanexec_denied\tfanexec_undecided\tfanexec_overflows\tscan_total\tscan_malicious\tscan_unavailable\tscan_queue_peak\tscan_latency_sum_ms\tscan_latency_max_ms` (fields are appended by vintage: daemons new enough for the fanotify counters answer the 10-field row, and for the scan metrics the 16-field row; older daemons answer the 6-field row - clients must accept all three) |
| `VERDICTS RECENT <n>` | any, filtered | up to `n` most-recent rows *the caller owns* (newest first): `id\ttimestamp\tpid\tpath\tsha256\tverdict(CLEAN/MALICIOUS)\trule_name\tscore\ton_demand(0/1)` (`path`/`rule_name` percent-escaped - decode after splitting) |
| `QUARANTINE LIST` | any, filtered | one row per quarantined file *the caller owns*: `id\toriginal_path\ttimestamp\trule_name\tsha256` (`id`/`original_path`/`rule_name` percent-escaped - decode after splitting) |
| `SCAN <absolute-path>` | **root** | 1 row: `verdict(CLEAN/MALICIOUS/INCOMPLETE)\trule_name\tscore\tsha256` (see "`SCAN` verdicts" below; `sha256` is empty when no hash was computed) |
| `QUARANTINE RESTORE <id>` | **root** | `OK` only, no rows; `ERR another restore or delete of this entry is in progress` while one is; `ERR a scan is still quarantining a file - nothing was changed, try again` after waiting 10 s for one; `ERR the restore took too long - nothing was changed, try again` if 25 s pass before the move starts |
| `QUARANTINE DELETE <id>` | **root** | `OK` only, no rows; refused like `RESTORE` while another is in progress |

`<id>` is a quarantined file's basename with the `.quarantined` suffix
stripped (exactly what `QUARANTINE LIST` returns in its first field) -
not a path, must not contain `/`.

`OK` to `QUARANTINE RESTORE` means the file is back in its original directory,
as looked up when the restore started. If someone moves or replaces that
directory before the restore is done, the file is in the moved one, not at the
original path. A move that has started is not called off, so on a stalled
filesystem it can still finish after the client gave up waiting.
Meanwhile a scan that finds the same file malicious still reports it, but waits
only briefly for the restore and then leaves the file unquarantined, and avd
logs that.

If the original directory is on another filesystem than the quarantine directory
(or another mount of the same one), the file is copied back and then removed
from quarantine. The copy gets its name only once it is complete and has its
owner and mode, except on filesystems without `O_TMPFILE`, such as vfat and NFS:
there, if avd is killed while copying, a partial file stays at the original
path. Only root can open it, except on filesystems that store no modes, such as
vfat: there the mount options decide, so others may be able to read and run it,
also while it is being copied. The entry is still quarantined, so delete the
partial file promptly and restore again. Copying has to finish within the same 25 s, or
the reply is `ERR copying the file back to its original filesystem took too long
- it is still quarantined`. `ERR file was copied back to its original path, but
is also still quarantined ...` means that the file is back and only the entry is
left to delete. If the reply adds that setting its mode or owner failed, set that
by hand first, as below: deleting the entry deletes the record of it. The copy
does not get the directory's default ACL. If copying fails after the directory's
owner has renamed the copy, avd cannot remove it: it then belongs to avd's user,
without any permissions, and avd logs that.

If the reply is `ERR file was moved back to its original path, but setting its
mode failed ...`, set the mode by hand to the one in avd's log. Do not take it
from the metadata file, which may have set-uid/set-gid bits that avd withheld.
First check that the file at that path is the restored one (its directory may
have been moved, as above) and that no newer quarantine entry is a hard link to
it: setting the mode would unlock that entry too. Check avd's log as well: if
another hard link to the file was restored after this one, that restore has set
the owner and mode for both, so leave them. Look again afterwards: if a
scan quarantined the file in the meantime (there is a newer entry, or the file
is gone from that path), set that entry's file back to mode 0000.

If the reply is `ERR file was moved back to its original path, but setting its
owner failed ...`, the file is back with its mode but not its owner, and without
any set-uid/set-gid bits. After the same first checks, set the owner by hand to
the one in avd's log. If both failed, the reply names the mode and the log gives
both: set the owner first, as changing it can clear mode bits.

If avd is killed or the machine goes down during a restore, the file can be back
at its original path but still at mode 0000, and avd does not finish the restore
when it starts again. `QUARANTINE LIST` no longer shows the entry and a second
`RESTORE` cannot find it, but its `<id>.quarantined.meta` is still in the
quarantine directory. To finish by hand, do the same first checks, and compare
the file's SHA-256 with the one in that metadata file, if it has one. Then set
the owner and mode recorded there, owner first. Leave out any set-uid/set-gid
bits (the leading digit of a four-digit mode), because avd may have withheld
them, unless you trust the file with them. `QUARANTINE DELETE <id>` then removes
the leftover metadata.

After an `OK`, check the owner and mode in these cases:

- **Set-uid/set-gid.** These bits come back only on a file owned by root
  (avd's own user) that is unchanged since the scan (same SHA-256) and that no
  process still has open for writing. The quarantine directory must also be on
  ext2/3/4, XFS, Btrfs, F2FS or tmpfs: others, such as overlayfs, may not show
  that a process can still write to the file through a mapping. Otherwise, or if
  the scan recorded no SHA-256 (as for files over 256 MiB), the file is restored
  without them and avd logs why. If it passes that check but is touched before
  it is moved, the reply is `ERR the quarantined file changed while it was being
  checked - it is still quarantined, try again`.
- **Files with several hard links.** Links to one file share its owner and
  mode. If two of them are quarantined, each has its own entry, but the later
  scan finds the file already locked down and records mode 0000. Restoring
  either entry sets the owner and mode for both, so restoring the later one
  leaves the file at 0000, even if the other was restored before. Until the
  mode is set, right after the move, the file is at the second path with the mode
  it already has at the first. avd does not
  guess the earlier mode, because the owner may have set 0000 on purpose: set
  it by hand with `chmod`.

## Authorization

Gated **per command, not per connection** - the kernel's IOC `/proc`
entries (`kernel_av_signatures`, `kernel_av_trusted`,
`kernel_av_protected`, `kernel_av_sensitive`) are `0600` owner-only reads with writes
additionally checked against `CAP_SYS_ADMIN`, so this socket stays
reachable by any peer and enforces its own per-command rules
instead of relying on two sockets with two different modes. Right
after `accept()`, `avd` reads the connecting process's credentials via
`SO_PEERCRED` (kernel-populated at `connect()` time from the actual
peer process - not attacker-writable, same trust boundary as
`nlmsg_get_src()` in `msg_handler()` on the netlink side). `SCAN`,
`QUARANTINE RESTORE`, and `QUARANTINE DELETE` require `uid == 0`,
returning `ERR permission denied ...` otherwise.

`STATUS` answers any peer with aggregate counts only - nothing
per-file. The trailing `fanexec_*` counters are the fanotify exec
gate's running tally (`allowed` / `denied` / `undecided` /
`overflows`); `overflows` is the one to alert on - a `FAN_Q_OVERFLOW`
means execs were allowed without a verdict (the daemon cannot mitigate
those: the events behind them already ran), so a nonzero count answers
"has this been happening?" without stopping the gate. The trailing
`scan_*` counters are the aggregate scan metrics: `scan_total` /
`scan_malicious` / `scan_unavailable` tally every completed scan by
outcome (`scan_unavailable` is the subset that produced no verdict -
worker failure or none free in time - and so may be answered
`UNAVAILABLE` to the kernel), and `scan_queue_peak` is the high-water
mark of the pending-scan backlog (`scan_queue_len`'s peak), the overload
signal to watch when scans start queueing. `scan_latency_sum_ms` /
`scan_latency_max_ms` are the summed and worst-case wall time of a scan
(milliseconds, timed around the scan path); mean latency is
`scan_latency_sum_ms / scan_total`. `VERDICTS RECENT` and `QUARANTINE LIST` also answer any
peer, but unlike the IOC `/proc` entries (which hold no per-user
data and are owner-only reads), each row is a specific file's path and SHA-256 hash -
worth protecting the same way file contents themselves are. Both
filter their rows to ones the connecting peer's uid owns (the
scanned/quarantined file's original owner, not the triggering
process's pid) before sending `COUNT`; `uid == 0` sees every row
unfiltered. A row whose owner can't be determined (missing/unreadable
quarantine metadata, or a failed `fstat()` at scan time) is treated as
root-only rather than shown to everyone.

Callers that need one of the three privileged verbs use `pkexec avctl
scan|quarantine restore|quarantine delete ...` (see
`packaging/org.hyprav.avctl.policy`) rather than talking to the socket
directly as root themselves - this gives two independent checks in
practice: polkit's authorization prompt gates whether `pkexec` runs
`avctl` as root at all, and `avd`'s own `SO_PEERCRED` check
independently verifies the connecting process actually is root once
it gets there.

## Known limitations

- **Verdict history is in-memory only**, a bounded ring buffer
  (`AVD_VERDICT_HISTORY_MAX`, 500 entries) - lost on every `avd`
  restart. Deliberate, matching this codebase's existing convention
  that kernel/avd runtime state is memory-only unless a save/load
  mechanism was added as its own explicit feature (see `avctl
  save`/`load` for the kernel-state equivalent). Not addressed here;
  a future on-disk log is a reasonable follow-up if this turns out to
  matter in practice.
- **Tab/newline in a field value is escaped, not misparsed** - see
  Wire format above. Two residual edges worth knowing: (1) a
  quarantine id containing a literal newline names a real on-disk file
  but cannot be passed back through `QUARANTINE RESTORE`/`DELETE`,
  whose requests are themselves newline-terminated lines (recover such
  a file by moving it out of the quarantine directory by hand); (2) a
  sidecar written before escaping existed whose original path
  contains a literal `%XX` hex-looking sequence decodes to the
  corresponding byte on read.
- **No path-traversal protection needed on `SCAN`'s argument** beyond
  requiring it to be absolute - unlike quarantine `<id>`, an arbitrary
  absolute path is exactly what `SCAN` is *for* (scan any file the
  daemon's own privileges can read), so there's nothing to restrict
  there beyond the existing root-only gate.
- **`SCAN` does not share the kernel-triggered scan queue, and is capped
  at `AVD_CONTROL_MAX_SCAN_CONNS` (4, compile-time) concurrent
  requests.** Unlike `AV_C_SCAN_REQUEST` (which goes through the bounded
  worker pool - size/queue depth runtime-tunable via the
  `AVD_SCAN_THREADS`/`AVD_SCAN_QUEUE_MAX` environment variables, see
  `docs/netlink-protocol.md`), a control-socket `SCAN` calls
  `perform_scan()` directly on that connection's own thread. The cap
  applies in every mode, including `AVD_SCAN_PROCS=0`: a fifth `SCAN`
  that arrives while four are running gets
  `ERR too many concurrent SCAN requests - try again shortly`, even if
  control connections are free. Connections themselves are bounded by
  `AVD_CONTROL_MAX_CONNS` and each one's `AVD_CONTROL_RECV_TIMEOUT_SECS`
  idle timeout. `SCAN` is otherwise uncoordinated with kernel-triggered
  scans. With `AVD_SCAN_PROCS` set (below), a `SCAN` that passed the cap
  must also check out a scan worker, shared with every other scan path:
  an additional constraint, not a replacement for the cap.
- **`SCAN` verdicts.** `MALICIOUS` means a detection layer convicted the
  file; it stands even if another layer was inconclusive. `CLEAN` means
  no detection and no inconclusive scan outcome - an intentional skip
  that counts as complete (an empty file has nothing for YARA to match)
  does not prevent it. `INCOMPLETE` means
  nothing convicted the file but the scan did not finish - YARA was
  skipped or timed out, the SHA-256 read failed, the file changed under
  the scan, or (with `AVD_SCAN_PROCS`) the scan worker failed or none was
  free in time. An `INCOMPLETE` row has an empty `rule_name`. **Clients
  must not treat it as clean.** The row keeps its four tab-separated
  fields, so an older client that rejects unknown verdicts fails safe
  (`avctl` before this verdict existed reports "malformed scan
  response"). `avctl scan` prints `INCOMPLETE: <path>` and exits 1.
- **The `sha256` field is empty whenever no SHA-256 was computed, under
  any verdict.** That happens when the file is over the hash size cap
  (an intentional skip - the hash skip alone does not set `INCOMPLETE`;
  a stable file above the shared size cap is also skipped by YARA, and
  that skip does set `INCOMPLETE`), when reading the file for the hash failed (the scan is marked incomplete,
  yet another layer such as YARA can still convict, giving `MALICIOUS`
  with an empty hash), or when a scan worker failed before hashing
  (`INCOMPLETE`). Clients must accept an empty fourth field and not read
  it as a malformed row; `avctl` prints `sha256: (not computed)`.
- **`AVD_SCAN_PROCS=N` (default `0`, off; maximum `64`) moves the
  analysis into `N` forked worker processes.** The defaults given here are
  avd's own, for when it is started by hand. The shipped
  `packaging/avd.service` turns this on: 16 workers, hardened (see *Under
  the shipped unit* below). One pool serves every
  scan path: kernel-triggered scans (`AVD_SCAN_THREADS` threads), the
  fanotify exec gate (`AVD_FANOTIFY_THREADS` threads) and control-socket
  `SCAN` (up to `AVD_CONTROL_MAX_SCAN_CONNS`, 4, at once). A caller
  checks out an idle worker, which scans the file it is handed as a
  descriptor; quarantine and verdict history stay in the daemon. To
  avoid callers waiting for a worker, set `N` to at least the sum of
  those three (16 with the defaults).
  - *Hardened workers: `AVD_SCAN_PROCS_HARDEN=1` (default `0`, off).*
    Each worker drops root before it serves its first request: it becomes
    the unprivileged user named by `AVD_SCAN_PROCS_USER` (default
    `nobody`), loses every capability (bounding, permitted, effective,
    inheritable), sets `NO_NEW_PRIVS`, gets `RLIMIT_CORE`/`RLIMIT_FSIZE`
    of 0, a small `RLIMIT_NOFILE` and an `RLIMIT_DATA` of what it holds at
    fork time plus about 1 GiB, and then installs a seccomp allowlist
    (kill on anything else). The list is what a traced worker uses -
    reading and `pread` on the descriptor it was handed, the allocator,
    signal handling, `sendto`/`recvfrom`/`sendmsg`/`recvmsg` on its one
    socket, `write` to stdout/stderr, and nothing that opens a file or
    socket, executes, forks, signals, mounts or changes limits; `mmap` is
    private mappings only. It is built from the build host's own syscall
    numbers, so the aarch64 binary carries the aarch64 filter. avd refuses
    to start if `AVD_SCAN_PROCS` is `0` (hardening applies to the worker
    pool, and with no pool every scan would run in-process as root), if
    the user does not exist, if `VmData` cannot be read (so no
    data limit could be set), if a worker does not report ready after
    hardening, or if a self-test scan through every worker fails. The
    self-test is a small in-memory probe: it catches a syscall the filter
    blocks on the paths that probe reaches (read, hashing, YARA), not every
    gap other inputs could expose on live scans - the probe is too short to
    produce a TLSH digest, for one. With hardening on, the daemon never
    scans in-process: while no worker is alive a request waits for a
    replacement until its deadline and then reports no verdict. The
    exception is a fanotify exec gate with `AVD_FANOTIFY_FAIL_CLOSED=1`:
    its responders do not wait for a replacement (they still wait for a
    busy worker) but report no verdict at once, so the exec is denied and
    the gate keeps reading events - an event the kernel queue cannot hold
    would otherwise go through undecided. Known
    limits: the supervisor (below) stays uid 0, but it only forks workers
    on request from the daemon and parses no files; a compromised worker can forge log lines on stdout/stderr
    (and when those are regular files `RLIMIT_FSIZE=0` makes worker log
    writes fail, so the logs are dropped); a compromised worker can `stat`
    paths that the scan user may search, because the filter cannot see the path
    given to `newfstatat`/`statx`.
  - *The hardened daemon keeps only the capabilities it uses.* With
    `AVD_SCAN_PROCS_HARDEN=1` avd itself stays uid 0 but reduces its
    bounding, permitted and effective sets to eight capabilities and sets
    `NO_NEW_PRIVS` (`userspace/avd/daemon_caps.h`, which says why each one
    is kept): `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`,
    `CAP_FOWNER` and `CAP_FSETID` (opening any file to scan it,
    quarantining it and restoring it with its owner and mode; a set-gid
    bit for a group avd is not in needs `CAP_FSETID`, and comes back only
    if the restore's set-uid/set-gid checks above pass), `CAP_KILL`
    (stopping workers that run as another user),
    `CAP_NET_ADMIN` (every verdict sent to av.ko) and `CAP_SYS_PTRACE`
    (the exec scan's `/proc/<pid>/exe` fallback). Everything else is gone
    for good, including `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SETUID`,
    `CAP_SETGID` and `CAP_SETPCAP`. Capabilities are per thread, so every
    avd thread reduces itself as its first action and the main thread
    does so once the fanotify exec gate (which needs `CAP_SYS_ADMIN` to
    start) is up; the startup log says `capabilities reduced to 0x8103f`.
    avd refuses to start if it could not do this later: it needs
    `CAP_SETPCAP` unless the service manager's bounding set is already
    within those eight. The supervisor is forked earlier and keeps every
    capability avd was started with, since it must change each worker's
    uid. What this does not do:
    the remaining capabilities still let avd read and replace any file,
    so a compromised daemon can still plant something that root later
    runs and is still close to root. `CAP_SYS_PTRACE` also lets it trace,
    or write the memory of, any other process, including the supervisor
    and everything else that runs as full root, and so act with the
    capabilities it gave up. What it loses is the direct routes: its own
    threads can no longer load a kernel module, mount, change uid or raise
    their capabilities again. This limits what a bug in the daemon can do
    by itself; it does not contain an attacker who runs code in it.
  - *The hardened daemon may only make the system calls it needs.* As the
    last step of start-up, `AVD_SCAN_PROCS_HARDEN=1` puts a seccomp
    filter on every thread of avd (`userspace/avd/daemon_filter.h` has the
    list); the log says `system call filter on in the daemon (enforcing)`.
    avd does not run without it: if it cannot be installed, avd exits with
    status 1. What only start-up needs is refused from then on:
    new sockets, `bind`, `fanotify_init` and `fanotify_mark`. So is what
    avd never does: running programs, `fork`, `ptrace`, mounting, loading
    modules, `bpf`, changing uid, `io_uring`. Some calls are
    limited by argument: `connect` works on one socket made for shutdown,
    `kill` only ends avd itself or the supervisor, signals through a pidfd
    can only be `SIGKILL`, `clone` only starts threads, and memory cannot be
    made executable (that one only fails, with `EPERM`). The supervisor and the workers do not have this
    filter; the workers have their own, stricter one (above).
    Any other refused call kills avd (`SIGSYS`), and `Restart=on-failure` starts it
    again. If that happens, for example after a libc update,
    `AVD_DAEMON_SECCOMP=log` lets such calls through and has the kernel log
    each one (audit type 1326, with the call's number) instead; any other
    value than `log`, `kill` or empty stops avd from starting. Without
    `AVD_SCAN_PROCS_HARDEN=1` there is no filter and the variable is
    ignored. The filter cannot see paths, and avd must open, rename and
    delete files anywhere, and write some. So it does not contain an
    attacker who runs code in avd: they can still replace root's files, or
    write another process's memory through `/proc/<pid>/mem`. It takes
    the rest of the kernel's interface away from them.
  - *Rules and corpora are not parsed as root.* With
    `AVD_SCAN_PROCS_HARDEN=1` a short-lived process (`avd-rules`) loads
    them at start-up. It opens the rules directory, the rule files and the
    two corpora while it is still root, so they may be readable by root
    only, and then becomes `AVD_SCAN_PROCS_USER` with no capabilities and a
    seccomp filter before it reads any of them. It hands back the compiled
    rules and the accepted corpus entries in a sealed memory file and
    exits; the log says `rules and corpora loaded by an unprivileged
    process`. The daemon reads only the sizes and counts at its start, and
    each worker loads the rest after giving up root itself. avd refuses to
    start if the loader fails, is killed, or takes longer than 10 minutes,
    or if a worker cannot load the result. What to know before turning it
    on: a file named by a YARA `include` is opened while compiling, when
    root is already gone, so it must be readable by `AVD_SCAN_PROCS_USER`;
    a rule file must be a regular file, so a named pipe is skipped; and
    each worker holds its own copy of the rules, which were shared
    before, so a large rule set costs its size once per worker. What it
    does not do: a rule file that takes over the loader decides what the
    workers load, so it can falsify verdicts and attack the workers, but
    it gets no root, no network and no way to write files. Without
    `AVD_SCAN_PROCS_HARDEN=1` the daemon parses them as root.
  - *The request is bounded - with caveats.* A request has
    `AVD_SCAN_TIMEOUT_SECS` from when it arrived (kernel-triggered) or
    started (the other paths). If no worker is free by then the scan
    reports no verdict instead of queueing past the kernel's reply
    window. The worker is handed the deadline itself and takes its YARA
    timeout from what is left when YARA starts - after queueing and
    after hashing - minus a one-second margin for it to reply. The
    subtraction happens before the value is rounded to whole seconds, so
    it does not guarantee a full second for cleanup and the reply: with
    5.001 s left the worker grants YARA 5 s, leaving only a millisecond.
    (A YARA timeout is an ordinary `INCOMPLETE`, not a missed deadline;
    with the default 10 s and an immediate worker, YARA gets about 9 s.)
    YARA's timeout is never below one second, so when roughly a second or
    less is left when YARA starts - as always happens with
    `AVD_SCAN_TIMEOUT_SECS=1`, a scan that keeps going can reach the
    deadline first and cost the worker its life; replacements are rate
    limited, so a sustained run of such requests can leave the pool short). A worker
    still silent at the deadline, including during hashing, which has no
    timeout of its own, is killed and retired. Two more caveats: (1) once
    the last worker has been retired, an unhardened request that still
    has time left is scanned in the daemon, and that scan does not enforce the
    remaining deadline - it uses the plain `AVD_SCAN_TIMEOUT_SECS` YARA
    timeout; (2) retiring a worker is synchronous: the kill is normally
    reaped in milliseconds, but a worker stuck in uninterruptible I/O can
    hold the caller for up to about two more seconds. A client's own
    timeout (such as `avctl`'s) should therefore leave a few seconds of
    headroom over `AVD_SCAN_TIMEOUT_SECS`.
  - *Workers are replaced.* A small supervisor process, forked before the
    daemon has any thread, forks every worker (the first ones too) and
    hands the daemon each worker's socket and a pidfd; a daemon thread
    asks it for a replacement whenever a worker is retired or is found to
    have exited while idle (checked about once a second). Replacements
    are rate limited - a burst of 8, then one every 5 s, and a retry
    delay of 1 s after a failure - so a file that kills every worker it
    reaches costs a bounded number of forks, not a fork storm. The
    daemon never has more than one spawn request outstanding: if the
    supervisor is slow to answer, the next attempt waits for that reply
    instead of asking again, so a stalled supervisor cannot build up a
    backlog of requests that it then forks all at once. In hardened mode,
    a supervisor that has left its request unanswered for three waits in
    a row (10 s each, so about half a minute) is killed once no worker is
    left, and what follows is the same as if it had died (below). While
    any worker is still alive it is left alone, since that worker still
    gives verdicts and would die with it. In
    hardened mode a replacement must report ready and pass the same probe
    scan as the originals before it takes requests. Replacements start
    from the rules and corpora loaded at daemon start, as the original
    workers did; avd does not reload them at runtime. If the supervisor
    dies, its workers die with it and no replacement is possible, because
    a new supervisor cannot be forked safely from the running (threaded)
    daemon. Unhardened mode then scans in the daemon. Hardened mode reports
    no verdict for every scan, at once rather than at the request
    deadline (no replacement can come, so nothing queues for one), and
    within about a second starts avd's ordinary shutdown. Both can come
    later if the supervisor dies while a replacement is being started and
    that worker is stuck in uninterruptible I/O: the loss is noticed only
    when the wait for it ends (up to about 12 s for its ready report, or
    about 32 s for its probe scan). Until then a scan that finds no worker
    alive waits, at most until its own deadline, and then ends with no
    verdict. avd exits with
    status 1 once in-flight scans have drained, which can take longer than
    their request deadline (a worker that missed it gets up to 2 s more to
    exit), and `Restart=on-failure` in the shipped unit starts it again
    with a new supervisor. Until then the kernel's own fail-open/fail-closed
    policy applies. The exception is a running fanotify exec gate with
    `AVD_FANOTIFY_FAIL_CLOSED=1`: stopping avd would release pending exec
    events as allowed and leave the marked mounts ungated until the
    restart, so avd stays up instead and denies every exec event it
    receives (if the fanotify queue overflows, the kernel allows the
    affected execs without asking avd; see `overflows` above). That
    can include `systemctl` itself when `/` is marked, so the log line names
    a recovery that runs nothing new: send avd `SIGTERM` from a process
    that is already running, e.g. `kill -TERM <pid>` as a builtin of an
    open root shell (or, as a last resort, `echo b > /proc/sysrq-trigger`).
    avd then exits with status 1, which closes the gate and removes its
    marks, and `Restart=on-failure` starts it again. A hardened replacement that cannot be probed because
    retired workers still hold the snapshot budget is kept and probed
    again, not killed as faulty: up to 30 probes, one second apart, so 30 s
    or more if the probes themselves are slow. Needs Linux 5.3+
    (`pidfd_open`).
  - *Under the shipped unit.* `packaging/avd.service` sets
    `AVD_SCAN_PROCS=16`, `AVD_SCAN_PROCS_HARDEN=1` and
    `AVD_SCAN_PROCS_USER=nobody`. The unit also limits every process of
    the service, the supervisor included, in two ways.
    `CapabilityBoundingSet=` has the eight capabilities above plus
    `CAP_SETUID`, `CAP_SETGID`, `CAP_SETPCAP` and `CAP_SYS_ADMIN`, which
    start-up, the supervisor and the exec gate need, so none of them can
    load a kernel module, for example. `SystemCallFilter=` covers start-up
    and the supervisor, which avd's own filters do not; a call outside it
    kills the process with `SIGSYS`, and `AVD_DAEMON_SECCOMP=log` does not
    change that. Each worker holds its own copy of the rules, so a large
    rule set of your own costs its size 16 times; `AVD_SCAN_PROCS` can be
    lowered with `systemctl edit avd.service`, at the price of scans
    waiting for a worker. To go back to scanning in avd, as root, set
    `Environment=AVD_SCAN_PROCS=0 AVD_SCAN_PROCS_HARDEN=0` the same way.
  - *A user of its own for the workers.* Other services may run as `nobody`
    too, and processes of one user may kill each other, so one that was
    taken over could stop workers and leave scans without a verdict. To
    rule that out, create a system user, for example with `useradd -r -s
    /usr/sbin/nologin hyprav-scan`, and set
    `Environment=AVD_SCAN_PROCS_USER=hyprav-scan` with `systemctl edit
    avd.service`. Create it while `av.ko` is not loaded: creating a user
    rewrites `/etc/passwd` and `/etc/shadow`, and the module kills programs
    that do that. This is also why the packages do not create one: an
    upgrade on a protected system would fail to, and avd does not start if
    the user is missing.
  - *What `AVD_SCAN_PROCS_HARDEN=1` changes for you.* Hardening isolates the
    parsers; it does not by itself block anything. A scan that gets no
    worker in time ends with no verdict, where unhardened mode could still
    have scanned the file in the daemon. What happens to that exec is
    decided elsewhere: by default the kernel lets it run (`avctl policy
    get` shows `fail-open`), and so does a fanotify gate without
    `AVD_FANOTIFY_FAIL_CLOSED=1`. A replacement worker only covers later
    requests; nothing goes back to scan what already ran. To act on
    those execs, use `avctl policy set fail-closed`, which kills the
    process (read the warnings about it in `netlink-protocol.md`), the
    fail-closed gate, which denies the exec, or both. Neither covers
    everything: the kernel policy never kills PID 1 or a process whose
    executable is on the protected-path list, and the gate cannot deny
    execs lost to a fanotify queue overflow. The kernel
    policy needs an `av.ko` that sends file identity: an older one is
    answered `CLEAN` when there is no verdict, whatever the policy says.
    With the fail-closed gate, also plan for losing the supervisor:
    - *Have a way in first.* The gate denies every exec event it
      receives until avd is restarted, so a new login may be impossible,
      `ssh` included. Keep a root shell open that you can reach, or another
      control that needs no new exec from a marked mount, and check it
      before enabling the gate.
    - *The restart itself is a gap.* Once avd exits, pending execs are
      allowed and the mounts are unmarked until the new daemon has waited
      out `RestartSec` (5 s in the shipped unit), started its workers and
      marked them again. Execs in that window are not gated. If that is not
      acceptable, stop the workload or isolate the host before restarting.
    - *Check every mount afterwards.* avd starts as long as one
      `AVD_FANOTIFY_MARK` entry could be marked, and does not retry the
      others, so a mount that was missing during the restart stays ungated
      while avd looks healthy. Before resuming the workload, make sure each
      entry was mounted before avd started, has its own `watching mount`
      line in this start's log, and has no `fanotify_mark(...) failed`
      line. If one is missing, mount it and restart avd again. (An entry
      whose directory exists but is not mounted yet is worse: it marks the
      parent mount instead and logs success.)
  - *A scan with no verdict* (worker crashed, replied malformed data,
    missed the request's deadline, or no worker was free in time - or, with `AVD_SCAN_PROCS_HARDEN=1`, none was alive) is never reported as clean. The kernel gets
    `AV_VERDICT_UNAVAILABLE`, so its fail-open/fail-closed daemon policy
    applies (a kernel too old to send file identity does not understand
    it and still gets the fail-open `CLEAN`); `SCAN` returns
    `INCOMPLETE`; the fanotify gate applies `AVD_FANOTIFY_FAIL_CLOSED`.
    It is not written to `VERDICTS RECENT`, which only holds verdicts.
    The file is never re-scanned in the daemon, and a worker that failed
    is killed, retired and replaced (unhardened mode scans in the daemon
    while none is alive; hardened mode never does).
  - *YARA snapshot budget.* The worker asks the daemon for bytes when it
    knows the snapshot size and is about to allocate, after SHA-256 -
    not when the request is sent, since two large scans can otherwise
    hold the whole budget while both are still hashing. A grant may
    therefore be charged during SHA-256. The daemon keeps it only until
    the worker reports the snapshot freed; that notification releases it
    before the later fuzzy/TLSH stages, which need no snapshot. A failed
    worker's share is returned only once the process has actually exited.
  - Without `AVD_SCAN_PROCS_HARDEN=1` workers run as root, so the process
    boundary alone contains crashes, not attackers (#102).
- **`avd` must already be registered with the kernel module for the
  control socket to exist at all** - `main()` in `avd.c` still exits
  before starting the control socket if `genl_connect()`/
  `genl_ctrl_resolve()` fail (see that function). This means
  `av.ko` must be `insmod`'d before `avd` (and therefore before
  `avctl scan`/`quarantine`/any GUI use) will work at all, even though
  none of this protocol itself touches netlink. Making `avd` tolerate
  a missing module (retry registration in the background) would be a
  real behavior change to existing, tested startup logic - explicitly
  out of scope here.
