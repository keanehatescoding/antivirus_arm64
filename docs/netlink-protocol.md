# Kernel ↔ Daemon Protocol (Generic Netlink)

This document + `av/netlink_chan.{c,h}` + `userspace/avd/` establish the
request/response channel. The scan logic that answers on it — weighted YARA
scoring, entropy/ELF heuristics, then ssdeep and TLSH fuzzy hashing — landed
inside `avd` later and is documented separately (see the wiki's *Detection
Rules* and *avd Daemon* pages); this file covers only the channel.

## Why Generic Netlink

Plain `/proc` works for occasional writes (adding signatures — see
`sigtable.c`) but has no natural way for the **kernel to initiate** a
message and get a **correlated reply** back per-event. Generic Netlink
(genl) is the standard mechanism for this in Linux (systemd, udev,
nl80211 all use it) and doesn't require reserving a new protocol number
in the kernel headers the way a raw `NETLINK_*` family would.

## Message flow

```
 kernel module                          avd (userspace daemon)
 --------------                          ----------------------
 module load
   |
   |<--------- AV_C_REGISTER ------------|   daemon starts, registers
   |           (captures daemon's                its netlink port ID
   |            portid for unicast)
   |
 [execve on an unknown file - no
  signature match in sigtable]
   |
   |---------- AV_C_SCAN_REQUEST ------->|   unicast to daemon's portid
   |           REQID, PID, PATH,             (kernel generates a unique
   |           SHA256, DEV_MAJOR,            REQID per request)
   |           DEV_MINOR, INO
   |
   |                                     [ daemon opens PATH, checks its
   |                                       dev/ino against the request
   |                                       (falls back to /proc/PID/exe,
   |                                       else answers UNAVAILABLE),
   |                                       then runs
   |                                       up to three stages, each only
   |                                       reached if the one before it
   |                                       did not convict:
   |                                         1. weighted YARA scoring
   |                                         2. ssdeep similarity
   |                                         3. TLSH distance
   |                                       the first stage to convict
   |                                       stops there, emits MALICIOUS
   |                                       and attempts quarantine (best
   |                                       effort - see below); a YARA
   |                                       match that scores below the
   |                                       threshold still falls through
   |                                       to 2 and 3 ]
   |
   |<--------- AV_C_VERDICT -------------|   REQID (echoed back),
   |           VERDICT (0=clean/                VERDICT, RULE_NAME
   |           1=malicious/2=unavailable),
   |           RULE_NAME
   |
 [workqueue thread was blocked in
  av_netlink_scan_request(), wakes
  up via completion, matched by
  REQID; kills the process if
  VERDICT=malicious]
```

The workqueue thread (`av_work_fn` in `main.c`) blocks waiting for the
verdict with a timeout (default 12000ms — the `daemon_timeout_ms`
module param in `main.c`, tunable at load without rebuilding; raised
from an earlier 2000ms default that was shorter than
avd's own `SCAN_TIMEOUT_SECS` of 10s, which meant any scan taking
longer than 2s had its verdict dropped here regardless of what avd
decided) — this is safe because it's
process context, not the atomic kprobe path. If the daemon isn't
running, isn't registered, or takes too long, the request fails, and
what happens next is now an **operator-configurable policy**, not a
fixed choice: fail-open (the default — treat the file as clean and let
the exec proceed) or fail-closed (kill it, same as a confirmed
malicious verdict). Fail-open vs fail-closed is a real design decision
— a security tool that fails open on timeout has a different threat
model than one that fails closed (blocks execution until it gets an
answer). Fail-open remains the default to avoid the daemon
crashing/restarting becoming a denial-of-service against every
unsigned exec on the system, but an operator running a
hardened/high-assurance deployment who'd rather block on "no verdict"
can flip it at runtime:

```bash
avctl policy get                    # fail-open | fail-closed
avctl policy set fail-closed        # requires root, same as the other /proc writes
avctl policy set fail-open          # back to the default
```

This is backed by `/proc/kernel_av_daemon_policy` (0644, single
`atomic_t` in `main.c`) — see `daemon_policy_proc_write()`'s comment
there for the exact accepted values (`fail-open`/`fail-closed`, plus a
mandatory trailing newline, same convention as the other `/proc`
write handlers). Resets to fail-open on every module load/unload, same
as every other in-memory kernel-side state here; `avctl save`/`avctl
load` round-trip it alongside signatures/trust/protected-paths if you
want it to persist across reloads.

**Timing caveat, found while building this:** the policy is read
inside `av_work_fn()` — i.e. at *verdict* time, asynchronously,
whenever that specific exec's workqueue item happens to run — not
captured back at the kprobe/exec moment itself. A process that started
(and was allowed past the kprobe) while this was still fail-open can
still get killed if an operator flips it to fail-closed before that
exec's work item is processed, since the check reads the *current*
value, not the value at launch time. With no daemon connected the scan
fails fast rather than waiting the full `daemon_timeout_ms`, so this
window is normally small, but it's not zero — and it isn't scoped to
some other process either: if you flip this from an interactive shell
with no daemon running, don't be surprised if that shell's own recent
exec gets caught by it too. Arguably defensible (fail-closed's whole
point is not trusting anything in-flight you can't get a verdict for),
but worth knowing before you flip it live rather than discovering it
by watching your own shell die.

**A fail-closed kill applies only to the image that went unverified.**
Because the kill comes asynchronously, the process may already have
exec'd something else by the time the work item gets no verdict. av.ko
then skips the fail-closed kill and logs
`event=suppressed action=none type=fail-closed ... superseded=exec`.
It recognizes a later exec by the task's `self_exec_id`, recorded at the
exec hook; a script exec'd through its interpreter counts once, and an
exec that failed, or lost to another thread's, is not mistaken for the
one that succeeded. This applies to no-verdict kills only. A file the
daemon or a signature *convicted* did run, so the process is killed
whatever it runs now: exec'ing something harmless straight after must
not be a way out.

The new image is judged by its own exec's work item, **if it has one**.
An exec that arrives while `av_max_inflight_work` is used up, or whose
work item cannot be allocated, is not scanned and gets no verdict under
either policy, fail-closed included. If such an exec replaces an image
whose verdict is still pending, the pending fail-closed kill is skipped
as above and the new image runs unjudged by av.ko. Killing it for its
predecessor's missing verdict would not fix that: it would hit an
arbitrary image, and only when a predecessor happened to be pending.
avd's fanotify exec gate does not depend on this budget.

## Commands

| Command | Direction | Purpose |
|---|---|---|
| `AV_C_REGISTER` | daemon → kernel | Daemon announces itself; kernel stores its netlink port ID for future unicasts. **Only one daemon connection is supported** — a second `REGISTER` from a different portid while one is live is rejected with `-EBUSY` (logged at `pr_alert`); re-registering from the already-registered portid is an idempotent no-op. |
| `AV_C_SCAN_REQUEST` | kernel → daemon | Kernel asks the daemon to analyze a file. |
| `AV_C_VERDICT` | daemon → kernel | Daemon's answer, correlated by `REQID`. |

## Attributes

| Attribute | Type | Used in | Notes |
|---|---|---|---|
| `AV_A_REQID` | u64 | SCAN_REQUEST, VERDICT | Kernel-generated, monotonically increasing. Daemon must echo it back unchanged — this is how concurrent requests (multiple execve calls in flight at once) get matched to the right waiter. |
| `AV_A_PID` | u32 | SCAN_REQUEST | PID of the process that's executing the file (informational for the daemon; the kernel does its own `pid_task()` lookup for the actual kill). |
| `AV_A_PATH` | nul-string | SCAN_REQUEST | Absolute path to the file. |
| `AV_A_SHA256` | nul-string | SCAN_REQUEST | Precomputed SHA-256 (kernel already computed it for the signature check, may as well forward it — saves the daemon a redundant hash for logging/caching). |
| `AV_A_VERDICT` | u8 | VERDICT | `0` = clean, `1` = malicious, `2` = unavailable (the daemon could not reach the file the kernel hashed - see *Scanning the hashed file* below). Any other value is rejected with `-EINVAL`. |
| `AV_A_RULE_NAME` | nul-string | VERDICT | Which rule/heuristic matched, for logging. Optional/empty on a clean verdict. |
| `AV_A_DEV_MAJOR` | u32 | SCAN_REQUEST | `major()` of the hashed file's `st_dev`, as userspace `fstat()` reports it (kernel side uses `vfs_getattr()`, not the raw inode fields, so btrfs subvolumes and overlayfs agree). |
| `AV_A_DEV_MINOR` | u32 | SCAN_REQUEST | `minor()` of the same. |
| `AV_A_INO` | u64 | SCAN_REQUEST | `st_ino` of the hashed file. The three identity attributes are always sent together. If `vfs_getattr()` fails, the kernel sends no request at all - see *Scanning the hashed file*. |

## Scanning the hashed file (issue #128)

The kernel hashes the exec'd file through the `struct file` it pinned at
the probe, so a rename or unlink after the exec can't change what it
hashed. The daemon only gets `PATH`, and opens it by name some time
later. Without a check, a rename-swap in that window made YARA/ssdeep/
TLSH scan a decoy, and an unlink made the open fail - which avd used to
answer `CLEAN`.

So the request carries the file's identity, and avd scans only an fd
whose `fstat()` matches it:

1. Open `PATH` (`O_NONBLOCK`, regular files only). If its dev/ino match,
   scan it.
2. Otherwise open `/proc/<PID>/exe`. `mm->exe_file` follows the exec'd
   file through renames and unlinks, so this reaches the real file in
   the "exec, then swap the path" case. It is accepted on the same
   identity match only: for a script it names the interpreter, and
   before the exec commits it names the old image. Opening it for
   another uid's process needs `CAP_SYS_PTRACE`.
3. If neither matches, reply `AV_VERDICT_UNAVAILABLE`. The kernel applies
   the fail-open/fail-closed policy below to it, exactly like a timeout:
   fail-closed kills (`type=fail-closed reason=daemon-unavailable`),
   fail-open logs `event=unverified type=daemon` at warn - never
   `event=clean type=daemon`.

If the kernel can't read the hashed file's identity in the first place
(`vfs_getattr()` fails on the pinned file), it doesn't send a request:
an identity-free request would put avd in the by-path compatibility
mode below. It applies the same policy as an `UNAVAILABLE` reply instead
(`reason=identity-unavailable` under fail-closed; under fail-open the
`event=unverified` line ends "daemon not asked").

Quarantine after a step-2 scan moves the real inode (linked through the
fd) and leaves whatever now sits at `PATH` alone: `quarantine_file()`
only unlinks `PATH` after an `lstat()` re-check that it still names the
fd's inode.

**Version skew.** A request with no identity attributes comes from a
module that predates them (current modules never send one), and that
module also rejects verdict `2`.
avd keeps the old by-path behaviour for those requests (including
`CLEAN` on a failed open) instead of making every such exec wait out
`daemon_timeout_ms`. An older avd ignores the new attributes and never
sends `2`.

## Known limitations (document these in your report)

- **Single daemon only.** No multi-client support - only one daemon can
  be registered at a time. A second `REGISTER` from a different portid
  while one is live is rejected with `-EBUSY` and logged at `pr_alert`
  (a same-portid re-REGISTER stays idempotent, and a dead daemon's
  `NETLINK_URELEASE` clears the slot so its replacement can register).
  **Fixed:** `REGISTER` and `VERDICT` now require
  `GENL_ADMIN_PERM` (CAP_NET_ADMIN), and `VERDICT` is additionally
  checked against the currently-registered daemon's portid, so an
  unprivileged local process can no longer impersonate the daemon or
  answer someone else's scan request. `avd` already runs under `sudo`
  in every documented workflow, so this doesn't change how you run it -
  it just closes a gap where anything unprivileged previously could
  have disabled detection entirely by registering first.
- **`avd` did not authenticate the sender of `AV_C_SCAN_REQUEST`.** The
  kernel side checks `AV_C_VERDICT` against the registered daemon's
  portid (see above), but `avd` itself never registers a `genl_family`
  of its own - it's a plain client socket, so `GENL_ADMIN_PERM` (which
  only gates access to a *kernel*-registered `.doit` handler) never
  applied to messages arriving at `avd`. Any local process that knew
  `avd`'s portid (which defaults to its pid via netlink autobind, so
  as discoverable as `pgrep avd`) could unicast a forged
  `SCAN_REQUEST` straight to it, bypassing the kernel and any
  `CAP_NET_ADMIN` requirement - flooding the scan queue, or directing
  the (typically root) daemon to scan/quarantine an attacker-chosen
  path. **Fixed:** `msg_handler()` in `avd.c` now rejects any
  `AV_C_SCAN_REQUEST` whose `nlmsg_pid` isn't `0` (kernel-origin).
- **Module could be unloaded while a callback was still running.**
  `genl_family` was missing `.module = THIS_MODULE`, so generic
  netlink had no way to pin the module while `av_nl_register_doit()`
  or `av_nl_verdict_doit()` was actively executing on another CPU —
  an `rmmod` racing an in-flight callback from `avd` was a genuine
  use-after-free of module `.text`, not just a theoretical one.
  **Fixed** by adding `.module = THIS_MODULE` to the family struct.
- **Fail-open on timeout/no-daemon**, as above. **Addressed:** no
  longer a fixed choice — `avctl policy set fail-closed` makes it fail
  closed instead, at runtime, no module reload needed. Fail-open
  remains the default for the reason given above (avoid a crashed
  daemon becoming a system-wide DoS); fail-closed is opt-in for
  deployments that want it. Not calling this "fixed" outright since
  it's a genuine tradeoff either way, not a bug — see the timing
  caveat above the Commands table for a real, if narrow, hazard this
  introduces (a flip to fail-closed can retroactively catch an
  already-in-flight exec, including the flipping shell's own).
- **The exec verdict this channel carries arrives too late to block
  the exec.** Everything above is about who may speak on this channel
  and what happens when nobody answers; this is about *when* the answer
  is useful. The scan is deferred to a workqueue and the module's hook
  is a kprobe pre-handler, which cannot change the probed function's
  return value, so a verdict carried here can only produce a `SIGKILL`
  after the image has usually already started. **Not fixable on this
  channel**: the request is sent from a context that has already let
  the exec proceed.

  What this entry used to say — that the verdict is computed from a
  pathname the module copied itself rather than from the file the kernel
  resolved, with a cold page defeating `strncpy_from_user()` and a
  second lookup to race — is no longer true. Issue #94 moved the hook
  onto the kernel's own exec path (`bprm_execve`, or
  `security_bprm_check`) and it now hashes the pinned `bprm->file`; `docs/evasion-findings.md` #5 has the full writeup of
  both former gaps. Registering a real LSM hook is still impossible from
  a module (`security_add_hooks()` is `__init` and unexported), which is
  why the module observes rather than denies. **Addressed alongside it,
  not on it:** `avd` can additionally run a fanotify
  `FAN_OPEN_EXEC_PERM` gate that scans the kernel-supplied event fd
  directly, which sidesteps this channel entirely for execs on the
  mounts it covers. On by default; activates as soon as
  `AVD_FANOTIFY_MARK=/:/home` (no default, since marking a mount
  suspends every exec on it until `avd` answers) names at least one
  mount. `AVD_FANOTIFY_EXEC=0` disables the gate entirely; `=1` is
  still accepted and additionally makes a missing `AVD_FANOTIFY_MARK` a
  hard startup failure instead of a soft "gate inactive" line.
  Optionally `AVD_FANOTIFY_FAIL_CLOSED=1` and `AVD_FANOTIFY_THREADS=N`. The per-scan YARA budget is tunable via
  `AVD_SCAN_TIMEOUT_SECS` (default 10, range 1-10: the tunable only
  shortens - a longer budget would outrun av/main.c's daemon_timeout_ms
  headroom and avctl's slow-verb budget; 0 is refused because YARA
  treats it as "no timeout"). The kprobe path is unchanged
  and still has both gaps, so this narrows the exposure rather than
  removing it. See discussion #33 for why fanotify over an LSM, and
  `tests/test_fanotify_exec_gate.sh` for what is and isn't covered by
  tests.
- **Quarantine is best effort, and the verdict does not depend on it.**
  `quarantine_file()` returns `void`, and `out->verdict` is already set
  to `AV_VERDICT_MALICIOUS` before it is called — so every failure
  inside it is logged to stderr and nothing more: an unusable
  quarantine directory, `linkat()` *and* the copy fallback both
  failing, or the original's `unlink()` failing after the copy landed.
  `AV_C_VERDICT` still carries `VERDICT=1` in every one of those cases,
  so the kernel still kills the exec'ing process — *detection* doesn't
  degrade here, *containment* does. The original can be left in place,
  and in the failed-`unlink()` case the file then exists in both
  places at once. Nothing on this channel reports that back to the
  kernel, so `dmesg` showing a kill is not by itself evidence that the
  file was contained — that lives only in `avd`'s own output, and the
  two halves go to **different streams**: the success line
  (`avd: QUARANTINED "<path>" -> "<dest>"`) is a `printf()` to
  **stdout**, every failure above is an `fprintf()` to **stderr**. Under
  the systemd unit both land in the journal (`journalctl -u avd`); run
  in a foreground terminal, the success line is on stdout.
  **Buffering caveat:** `avd` never calls `setvbuf()`/`setlinebuf()`, so
  whenever stdout isn't a tty — piped, redirected to a file, or the
  journal — glibc block-buffers it while stderr stays unbuffered. The
  practical effect is that a `QUARANTINED` line can lag the failure
  lines around it by up to a buffer's worth of output, and is lost
  entirely if `avd` is `SIGKILL`ed before the buffer flushes. Absence of
  the line in a journal snapshot is therefore not proof that quarantine
  failed; a failure line is proof that it did.
- **Kernel netlink API surface is version-sensitive**, same caveat as
  the syscall-wrapper kprobe hooking — `genl_family` struct layout has
  changed across kernel versions (notably where `.policy` lives). This
  code targets the layout used in kernels 5.10+, which covers all
  three CI targets (6.12/6.18/7.1.4), but is worth re-checking if you
  ever build against something older.
- `avd` now runs real detection logic (weighted YARA scoring with an
  override tier, fuzzy hashing, quarantine)
