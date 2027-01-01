/* userspace/avd/daemon_caps.h - avd's own capability reduction (#102).
 *
 * With AVD_SCAN_PROCS_HARDEN=1 the scan workers already run with no
 * capabilities under a seccomp filter (scanproc_harden.h). This is the
 * other half: the daemon that stays root keeps only the capabilities it
 * still uses after start-up, and no thread can raise its own set again.
 *
 * Capabilities are per thread on Linux - capset(2), the bounding set and
 * NO_NEW_PRIVS all act on the calling thread only. avd starts threads in
 * between privileged set-up steps (the respawn thread and the scan
 * threads before fanotify_init(), which needs CAP_SYS_ADMIN), so there is
 * no single point where one call could cover the process. Instead every
 * thread applies dc_apply() as the first thing it does, and the main
 * thread applies it after its last privileged step. A thread created by
 * an already-reduced thread inherits the reduced sets; applying again is
 * a no-op that succeeds.
 *
 * Kept (DC_KEEP), each because a code path that runs after start-up
 * needs it:
 *   CAP_CHOWN           quarantine RESTORE: fchown() back to the owner
 *   CAP_DAC_OVERRIDE    quarantine: unlink the original from, and RESTORE
 *                       rename into, directories avd does not own
 *   CAP_DAC_READ_SEARCH scanning: open any file by path for reading
 *                       (netlink requests, SCAN, the exec gate's path);
 *                       quarantine: linkat(AT_EMPTY_PATH)
 *   CAP_FOWNER          quarantine: fchmodat()/link a file avd does not
 *                       own, unlink from a sticky directory (/tmp);
 *                       RESTORE: fchmod() the original mode back
 *   CAP_FSETID          RESTORE: without it fchmod() silently drops a
 *                       set-gid bit for a group avd is not in, so a
 *                       restored binary would not be the original.
 *                       (Only for a file that passes restore_setid_ok().
 *                       It cannot save set-uid across fchown() - the
 *                       kernel always strips that - so the mode is set
 *                       after the owner.)
 *   CAP_KILL            stopping a scan worker through its pidfd - the
 *                       worker runs as AVD_SCAN_PROCS_USER, not root
 *   CAP_NET_ADMIN       every verdict avd sends av.ko: its genl ops are
 *                       GENL_ADMIN_PERM, checked against the sending task
 *   CAP_SYS_PTRACE      the exec scan's /proc/<pid>/exe fallback for
 *                       another uid's process (ptrace_may_access()).
 *                       It also allows tracing the supervisor and any
 *                       other root process, so this reduction does not
 *                       contain code execution in avd. Dropping it would
 *                       lose the scan of a file swapped right after
 *                       exec, and avd could still replace root's files.
 * Gone, among others: CAP_SYS_ADMIN (only fanotify_init()/fanotify_mark()
 * needed it, both done before the main thread's call), CAP_SYS_MODULE,
 * CAP_SETUID, CAP_SETGID, CAP_SETPCAP, CAP_SYS_RAWIO, CAP_MKNOD,
 * CAP_NET_RAW, CAP_BPF. The scan supervisor is forked before any of this
 * and keeps full root: it must setuid() every worker it starts.
 *
 * avd keeps uid 0, so files it owns (its quarantine directory, socket,
 * history) need no capability. NO_NEW_PRIVS plus the reduced bounding set
 * mean no execve() could raise the set again (avd never executes
 * anything; this closes it anyway).
 */
#ifndef AV_DAEMON_CAPS_H
#define AV_DAEMON_CAPS_H

#include <errno.h>
#include <linux/capability.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef PR_CAPBSET_READ
#define PR_CAPBSET_READ 23
#define PR_CAPBSET_DROP 24
#endif
#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#define PR_CAP_AMBIENT_CLEAR_ALL 4
#endif

#define DC_BIT(c) ((uint64_t)1 << (c))
#define DC_KEEP                                                              \
  (DC_BIT(CAP_CHOWN) | DC_BIT(CAP_DAC_OVERRIDE) |                            \
   DC_BIT(CAP_DAC_READ_SEARCH) | DC_BIT(CAP_FOWNER) | DC_BIT(CAP_FSETID) |   \
   DC_BIT(CAP_KILL) | DC_BIT(CAP_NET_ADMIN) | DC_BIT(CAP_SYS_PTRACE))

struct dc_sets {
  uint64_t eff, perm, inh;
};

static inline int dc_get(struct dc_sets *s) {
  struct __user_cap_header_struct h = {.version = _LINUX_CAPABILITY_VERSION_3,
                                       .pid = 0};
  struct __user_cap_data_struct d[2];

  if (syscall(SYS_capget, &h, d) != 0)
    return -1;
  s->eff = (uint64_t)d[1].effective << 32 | d[0].effective;
  s->perm = (uint64_t)d[1].permitted << 32 | d[0].permitted;
  s->inh = (uint64_t)d[1].inheritable << 32 | d[0].inheritable;
  return 0;
}

static inline int dc_set(const struct dc_sets *s) {
  struct __user_cap_header_struct h = {.version = _LINUX_CAPABILITY_VERSION_3,
                                       .pid = 0};
  struct __user_cap_data_struct d[2];

  memset(d, 0, sizeof(d));
  d[0].effective = (uint32_t)s->eff;
  d[1].effective = (uint32_t)(s->eff >> 32);
  d[0].permitted = (uint32_t)s->perm;
  d[1].permitted = (uint32_t)(s->perm >> 32);
  d[0].inheritable = (uint32_t)s->inh;
  d[1].inheritable = (uint32_t)(s->inh >> 32);
  return (int)syscall(SYS_capset, &h, d);
}

/* The calling thread's bounding set as a mask. -1 on error. */
static inline int dc_bounding(uint64_t *out) {
  uint64_t m = 0;

  for (int cap = 0; cap < 64; cap++) {
    int r = prctl(PR_CAPBSET_READ, cap, 0, 0, 0);

    if (r < 0) {
      if (errno == EINVAL && cap > 0)
        break; /* past the kernel's last capability */
      return -1;
    }
    if (r)
      m |= DC_BIT(cap);
  }
  *out = m;
  return 0;
}

/* Would dc_apply(keep) succeed on this thread? It needs CAP_SETPCAP to
 * shrink the bounding set, unless there is nothing outside `keep` left to
 * drop (a unit that already set CapabilityBoundingSet=). Run it before
 * the first thread exists, so a thread's dc_apply() failing is a bug,
 * not a configuration that could have been refused up front. */
static inline int dc_preflight(uint64_t keep) {
  struct dc_sets s;
  uint64_t bnd;

  if (dc_get(&s) != 0 || dc_bounding(&bnd) != 0)
    return -1;
  if ((bnd & ~keep) && !(s.eff & DC_BIT(CAP_SETPCAP))) {
    errno = EPERM;
    return -1;
  }
  return 0;
}

/* Does the calling thread already hold no more than `keep`, with
 * NO_NEW_PRIVS set? */
static inline bool dc_is_reduced(uint64_t keep) {
  struct dc_sets s;
  uint64_t bnd;

  if (dc_get(&s) != 0 || dc_bounding(&bnd) != 0)
    return false;
  return !(s.eff & ~keep) && !(s.perm & ~keep) && !s.inh &&
         !(bnd & ~keep) && prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1;
}

/* Reduce the calling thread to `keep` (intersected with what it holds:
 * a capability the service manager already withheld stays withheld) and
 * set NO_NEW_PRIVS. Order matters: the bounding set first, while
 * CAP_SETPCAP is still effective; then capset(), which gives SETPCAP up.
 * 0 on success, verified by reading the result back; -1 otherwise. */
static inline int dc_apply(uint64_t keep) {
  struct dc_sets s;
  uint64_t bnd;

  if (dc_bounding(&bnd) != 0)
    return -1;
  for (int cap = 0; cap < 64; cap++)
    if ((bnd & ~keep & DC_BIT(cap)) &&
        prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0)
      return -1;
  /* EINVAL: a kernel older than 4.3 has no ambient set to clear. */
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 &&
      errno != EINVAL)
    return -1;
  if (dc_get(&s) != 0)
    return -1;
  s.perm &= keep;
  s.eff = s.perm;
  s.inh = 0;
  if (dc_set(&s) != 0)
    return -1;
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
    return -1;
  return dc_is_reduced(keep) ? 0 : -1;
}

#endif /* AV_DAEMON_CAPS_H */
