# Threat model

This is a security-relevant component: it lets a sandboxed application ask
for something it is not allowed to do itself. What follows is what it
promises, what it does not, and what backs each claim. Every enforced rule
names the test that exercises it; every claim that rests on a one-off
experiment says so.

Nothing here is a substitute for review. If you find a hole, please open an
issue — the design is meant to be argued with.

## What is being protected, and from whom

The bridge exists so that an application confined by Flatpak can attach a
filesystem to the host's mount tree. That is a privileged act, and the point
of the exercise is to grant it *narrowly* — narrowly enough that granting it
is better than the alternative in use today, which is
`--talk-name=org.freedesktop.Flatpak` plus `flatpak-spawn --host`, i.e. the
ability to run any command on the host.

**The adversary is the application itself.** It is assumed to be hostile,
to have been written specifically against this daemon, and to be able to
retry as often as it likes. It reaches the daemon through one D-Bus name and
nothing else.

**Assets:**

- the user's files, in particular the ability to *shadow* a directory —
  mounting over `~/.ssh` so the next `ssh` reads keys the attacker supplies
  is the motivating example, and it needs no read access to the victim;
- the integrity of the session's mount table;
- the user's ability to keep using their machine (denial of service);
- the sandbox boundary itself: nothing the bridge does may become a way to
  run code outside the sandbox.

**Explicitly out of scope:**

- an unsandboxed process on the same session bus. It can run `fusermount3`
  itself; the bridge gives it nothing new. The daemon still refuses to serve
  it unless started with `--allow-unsandboxed`, which exists for testing.
- root on the machine, other users, and anything that can already write to
  the user's home outside the mount roots.
- the *contents* served over a mount. A filesystem an application serves is
  as trustworthy as the application; the bridge attaches it, it does not
  vouch for it. This is why mountpoints are confined to a dedicated root and
  why `allow_other` is refused.

## Trust boundaries

```
  sandboxed app ── libfuse/go-fuse ── shim (in the sandbox, /app/bin/fusermount3)
                                        │
                                        │  D-Bus: one name, one method,
                                        │  the _FUSE_COMMFD socket as a
                                        │  file descriptor
                                        ▼
                    fusebridged (host, session bus, no root, no setuid)
                                        │
                                        │  fork/exec, descriptor in hand
                                        ▼
                    /usr/bin/fusermount3 (setuid, the host's own)
```

The daemon holds no privilege of its own. The privileged step is performed
by the same setuid helper the user could run in a terminal, with the same
authority, and the daemon's whole contribution is deciding *whether* and
*where*. The filesystem daemon never leaves the sandbox: only the attach
happens outside, and the `/dev/fuse` descriptor is passed back in.

## Threats and what answers them

| Threat | What answers it | Evidence |
| --- | --- | --- |
| Any local process asks for a mount | Caller must be a Flatpak app: same uid, `.flatpak-info` read through a pinned `/proc/<pid>` handle | `refuses_a_caller_that_is_not_a_flatpak_app` |
| Mount over a sensitive directory (`~/.ssh`) | Mountpoint must be an empty, user-owned directory strictly inside an allowed root | `refuses_a_mountpoint_outside_the_allowed_root`, `refuses_the_allowed_root_itself`, `refuses_a_non_empty_mountpoint` |
| Escape the root through a symlink | The path is resolved once and the *resulting directory* is checked, not the name | `refuses_a_symlink_that_leaves_the_root`, `refuses_a_parent_symlink_that_leaves_the_root` |
| Escape by swapping a path component *during* the mount (TOCTOU) | The descriptor is withheld until the mount is confirmed; a misplaced mount is dead on arrival and removed | `a_component_swap_cannot_redirect_the_mount`, and see below |
| Expose the mount to other users of the machine | `allow_other`/`allow_root` refused, including smuggled inside another option | `refuses_allow_other`, `rejects_option_smuggling` |
| Unmount another application's filesystem | Only mounts this daemon made, and only for the app that made them | `refuses_to_unmount_a_mount_it_did_not_create`, `unmount_is_restricted_to_the_owning_app`, `another_application_neither_sees_nor_unmounts_a_mount`, plus a live cross-app run (see below) |
| Learn what other applications have mounted, and from where (a source can name a remote, a host or an account) | `ListMounts` identifies the caller as `Mount` does and returns only that application's own mounts; a caller that may not mount gets no listing | `another_application_neither_sees_nor_unmounts_a_mount`, `refuses_a_caller_that_is_not_a_flatpak_app`, `a_listing_shows_only_the_caller_s_own_mounts` |
| Fill the session's mount table | A ceiling on live mounts (`--max-mounts`, 64 by default) | `enforces_the_mount_limit` |
| One application spending that ceiling on everyone else's behalf | A per-application ration under it (`--max-mounts-per-app`, 16 by default), counting requests in flight | `enforces_the_per_application_limit` |
| Slip past the ration by moving a mount (the mountpoint cannot be renamed, but its parent can, and the mount travels with it) | A record holds the directory its mount sits on open and finds the mount through that descriptor, not through the path it was made at; a moved mount still counts, is listed where it is, and can still be unmounted, including by `auto_unmount` | `moving_a_mount_does_not_free_its_place_in_the_ration`, `auto_unmount_finds_a_mount_that_was_moved` |
| Unmount a stranger's filesystem that took over a mountpoint after ours went away | A record names *which mount*, not just which path: the kernel's non-recycled mount id where there is one (Linux 6.8+), the table's id and path otherwise | `a_replacement_mount_is_not_unmounted_on_a_stale_record`, `auto_unmount_does_not_take_a_mount_that_replaced_ours` |
| Freeze the daemon for everyone | Mountpoint resolution, and the question a failed request puts to new mounts — still connected? — run on threads of their own with a deadline. Each such thread holds a place in one capped budget until it returns, whether or not anyone still waits for it; a place is checked and taken in one step, and given back even if the check panics. With the budget spent nothing more is asked: a mountpoint is refused, and a mount the daemon could not ask about is never taken for its own. An unmount resolves nothing: its path has to arrive resolved and is only compared with the records. Nothing done under the registry lock walks a path: a recorded mount is examined from a descriptor on the directory it sits in, so a later mount over that directory (`fusermount3` mounts over a directory that is not empty) cannot route the walk through a filesystem that has stopped answering, and a mountpoint whose directory is already covered is refused | `an_unresponsive_filesystem_cannot_wedge_the_daemon`, `checks_that_are_stuck_keep_their_places_and_others_are_refused`, `a_budget_is_never_overspent_by_callers_that_arrive_together`, `an_unmount_through_an_unresponsive_mount_is_answered_at_once`, `a_mount_covered_by_an_unresponsive_one_does_not_wedge_the_daemon`, `an_unmount_path_is_tidied_without_touching_the_disk` |
| Stop the daemon for everyone by giving a directory a name that is not UTF-8 (the parent of a mountpoint can be renamed, and the kernel writes the name into the mount table as raw bytes) | The mount table is read and compared as bytes; only filesystem type and source become text, for the journal | `a_name_that_is_not_utf8_in_the_mount_table_does_not_stop_the_daemon`, `a_path_that_is_not_utf8_is_read_byte_for_byte` |
| Make other applications wait | Every request is served on its own worker; mountpoints are claimed so two requests cannot race for one. `fusermount3 -u` runs outside the registry lock and is stopped after 10 s; the mount stays recorded and marked meanwhile, so a second unmount of it is refused instead of racing the first | `a_stuck_request_does_not_hold_up_another_application`, `several_applications_can_mount_at_once`, `an_unmount_under_way_does_not_hold_up_anyone_else` |
| Impersonate another app by pid reuse, or by handing the bus connection to another process and exiting | The caller is pinned by the pidfd the bus captured together with the pid, confirmed still current after `/proc/<pid>` is opened; uid and app id are then both read through that one handle | `a_pidfd_pins_this_process`, `a_pidfd_whose_process_died_is_refused`, `dead_pid_is_an_error_not_an_identity`, and see below |
| Keep a stray mount alive by having the daemon's descriptor inherited by a helper started for a concurrent request | Every descriptor the daemon makes or receives is close-on-exec; every helper starts with all descriptors above stderr marked close-on-exec and only its own socket let through | `a_concurrent_helper_cannot_keep_a_stray_mount_alive`, `a_helper_inherits_only_what_it_is_given`, `a_received_descriptor_closes_on_exec`, `both_ends_of_a_socket_pair_close_on_exec`, `two_descriptors_are_refused_and_both_closed` |
| Hide a stray mount behind a recycled FUSE connection number | Connections are compared by number and by the inode of their `fusectl` directory | `the_kernel_reuses_a_connection_number_and_it_is_still_seen_as_new`, `a_reused_connection_number_is_a_new_connection` |
| Have the daemon unmount somebody else's filesystem | A mount is removed only if it went from connected to disconnected exactly when the daemon dropped its descriptor — a mount standing at the approved path after a failed request included; removal stops the moment anything else is on top at that path | `only_a_mount_that_died_with_our_descriptor_is_ours`, `a_stranger_s_filesystem_is_never_unmounted`, `a_mount_that_takes_the_approved_path_is_not_taken_for_ours` |
| A mount outliving the application that asked for it | `auto_unmount` is honoured by the daemon itself: it watches the application's own socket and removes the mount when that closes. The mount is recorded before the watcher starts, so an application that dies the moment it has its descriptor, before its call is even answered, is not mistaken for a mount somebody already removed | `auto_unmount_removes_the_mount_when_the_application_dies`, `auto_unmount_holds_for_an_application_that_dies_at_once`, `without_auto_unmount_a_closed_socket_leaves_the_mount_alone`, `auto_unmount_is_taken_by_the_daemon_not_passed_on` |

The tests live in [daemon/tests/attacks.rs](daemon/tests/attacks.rs) and
`daemon/src/*.rs`; `cargo test` runs them against a real daemon on a private
bus, making real FUSE mounts.

## Binding a request to a caller

Every decision the daemon makes — may this caller mount at all, whose mount
is this, may this caller remove it — rests on identifying the process at the
other end of the connection. A pid is a poor handle for that. The bus reads
it once, when the connection is made, and a connection can outlive the
process that opened it: a caller may pass its bus socket to another process
over `SCM_RIGHTS` and exit, after which the bus still reports a pid that
names nobody, and then eventually names somebody else.

So the caller is pinned by descriptor. `GetConnectionCredentials` carries a
pidfd (`ProcessFD`, dbus >= 1.16) obtained at the same moment as the pid.
The daemon reads the pid *from that pidfd*, opens `/proc/<pid>`, and reads
the pidfd again. A pidfd whose process has been reaped reports `Pid: -1`
from then on, so a second reading that still names the same pid proves the
number was never released in between — and therefore that the `/proc` entry
opened between the two readings cannot have belonged to anyone else. Both
facts the policy uses, the uid and the app id, are then read through that
one pinned handle, so they cannot describe two different processes.

Verified on Linux 6.18: a live pidfd reports its pid, and the same pidfd
reports `Pid: -1` once the process is killed and reaped. That the pidfd path
is the one actually taken is not assumed either — making the fallback below
`panic!` leaves the whole attack suite passing, so every caller in it is
identified this way.

**How much this is worth, honestly.** A Flatpak application does not hold
the bus connection itself. Checked on this machine: the process the bus
reports is `xdg-dbus-proxy`, child of `bwrap`, running in the host's pid
namespace but in the *sandbox's* mount namespace — which is exactly why
`/proc/<pid>/root/.flatpak-info` describes the application. The proxy is
started by Flatpak and does not hand its connection around, so the
socket-handoff above is not a move a sandboxed application can make. What
the pinning buys against such a caller is narrower: the proxy can still exit
between the bus's reading and the daemon's, and then a bare pid could name
whatever took the number. It is the right way round either way — the
identity is read from a handle instead of assumed from a number — and it is
what upstream xdg-desktop-portal's own code has a TODO for, having read
`.flatpak-info` by bare pid ("we can use pidfd to make sure we didn't race
for sure", `shared/xdp-app-info-flatpak.c`).

This also means the app id is only as trustworthy as the sandbox's
`.flatpak-info`, which bwrap mounts read-only, and the proxy's mount
namespace, which the application cannot alter — it holds no privilege to
mount inside it, and the mounts this daemon makes land in the *host*
namespace, not the sandbox's.

On a bus too old to supply a pidfd the daemon falls back to the pid and says
so in the journal at startup. The `/proc` handle is just as stable there;
what is weaker is the claim that the pid named the caller in the first place.

**Why that degrades rather than refuses, and until when.** Refusing would be
the stricter default, and the argument for it is good: a flag is a decision,
a log line is not. Two things decide it the other way.

The first is that the exposure lands outside the threat model. Since the bus
peer is the proxy and not the application, a stale pid needs an attacker who
holds a bus connection of their own — and such a process is out of scope
here, because it can run `fusermount3` directly.

The second is who would be shut out. It is a narrower set than it first
looks, so it is worth being exact rather than saying "old distributions":

| | dbus | pidfd |
| --- | --- | --- |
| Debian 13 trixie (current stable) | 1.16.2 | yes |
| Debian 12 bookworm (oldstable) | 1.14.10 | no |
| Ubuntu 24.04 LTS noble | 1.14.10 | no |
| Ubuntu 25.10 | 1.16.2 | yes |
| Ubuntu 26.04 | 1.16.2 | yes |

Current Debian ships a bus that supplies pidfds. What carries this decision
is essentially Ubuntu 24.04 LTS alone — supported to April 2029, and
probably the largest single population of Flatpak users — with Debian
bookworm (LTS to June 2028) beside it. Refusing by default would switch the
bridge off there to close a hole those systems' sandboxed applications
cannot reach.

**So this is a concession with an expiry, not a permanent design.** When
bookworm and noble are out of support — mid-2028 and April 2029 — nothing
still in service ships dbus 1.14, and the default should flip: refuse by
default, with a flag for the fallback rather than for the strictness. That
decision is made here, conditionally, so it does not have to be argued
again; what remains is to notice the date.

Until then the strictness is available as a deliberate act:
**`--require-pidfd`** refuses any caller the bus cannot hand over as a
descriptor. It changes nothing on a bus that supplies them, which is pinned
by `require_pidfd_matches_what_the_bus_can_do`, which checks the bus first
and asserts the refusal where there is no pidfd to be had.

The refusal itself is not left to argument either. On a real dbus 1.14.10
(Debian 12 in a container, its own session bus, no `ProcessFD` among the
credentials it offers), the same daemon answering the same request differs
only by the flag:

- with `--require-pidfd`: `AccessDenied: this bus cannot identify callers by
  descriptor (needs dbus >= 1.16) and --require-pidfd is set`, and at startup
  `every request will be refused`;
- without it: `'/nowhere' is outside the allowed mount roots` — the caller
  was identified, and the request went on to be judged on policy.

## The one that needed more than a check

`fusermount3` resolves the mountpoint path *again* when it runs
(`fuse_mnt_resolve_path`, then `lstat`, then `chdir`), and it only refuses a
symlink in the final component. An application that swaps a *parent*
component for a symlink in that instant — atomically, with
`renameat2(RENAME_EXCHANGE)`, so the path is never missing — redirects the
mount out of the allowed root. Measured against fuse 3.18.2: **20 successful
escapes in 120 attempts** against a daemon that checked the path first.
Pinning the directory and passing `fchdir` + `.` narrows the window; it does
not close it (4 in 120). No argument the daemon can pass avoids the second
resolution.

What closes it is refusing to make the result useful. `fusermount3` reports
to the daemon, not to the application: the daemon receives the `/dev/fuse`
descriptor, confirms the mount is on the approved directory, and only then
passes it on. Otherwise it closes the descriptor, which aborts the
connection — the misplaced mount is dead from the moment it exists, serves
nothing to anyone, and is then removed. The attack degrades from "shadow
`~/.ssh` with a filesystem you control" to "make a directory fail with a
connection error for a moment".

Recognising which mount to remove is the delicate part, because the mount
table belongs to the whole session and other programs mount and crash
whenever they like. Two facts narrow the field — the mount did not exist
when the operation started, and its FUSE connection appeared while the
helper ran — and one decides: while the daemon holds the descriptor its own
mount is connected, and letting go disconnects that mount and nothing else
in the session. So the mount that *changed* is the daemon's.

Both narrowing facts are weaker than they look, and getting them wrong is
how a stray mount stays. Neither the mount id nor the connection number is a
lasting name: the kernel hands both back and gives them out again, so a
comparison across time is never by number alone — a mount by id *and* place,
a connection by number *and* the inode of its directory in `fusectl`, which
comes from a counter and is not handed out again. The connection number is
the lowest free one, so a connection that closes while the daemon works
gives its number straight to the next mount; compared by number, a stray
mount that got it looked older than the operation and was never examined
(found by the suite running in parallel, 2 runs in 10). And the
narrowing by connection is only available when the kernel is publishing its
connection list at all — `/sys/fs/fuse/connections` is an ordinary empty
directory when `fusectl` is not mounted, which reads exactly like "no
connections are new". Treating that as an answer switched the cleanup off
entirely; treated as "unavailable", the decision falls back on the liveness
transition, which is the part that carries the argument anyway. Finally, the
question "did anything land astray?" is not answered by one instantaneous
reading of the mount table, because the helper may still be attaching it —
so the daemon keeps looking for a bounded while before concluding that
nothing did.

All three were found by running the attack suite on clean systems rather
than only on the machine it was written on. A filesystem somebody is serving answers throughout; one that was
already disconnected belongs to some other program whose server died on its
own, and deciding when that should be cleaned up is not this daemon's
business. Both are left alone.

That last distinction was not there at first, and its absence was a bug: a
crashed filesystem elsewhere in the session, appearing during a request,
matched everything the daemon then looked at.

The approved path gets no exemption from that test. A request can fail with
a mount standing exactly where it asked: the directory above was renamed
while the helper ran, the daemon's mount went with it, and something else
was mounted on the directory that took the old place. Taking down whatever
stood at the approved path removed that stranger and left the daemon's own
mount, dead, in the renamed directory. Every new mount, that one included,
now goes before the same test, and removal by path stops as soon as the
mount on top is not the one being removed, so nothing stacked over or under
it goes too.

"Disconnected" is not one error, either. A connection that was set up and
then lost fails with `ENOTCONN`; one dropped before anybody answered INIT —
which is exactly what a withheld descriptor leaves behind — fails with
`ECONNREFUSED` on CachyOS's 7.3.7 kernel (measured every time; kernels that
test for the lost connection first, 6.18 among them, say `ENOTCONN`). Reading only `ENOTCONN` took every
stray mount for somebody else's live one and left it standing: the redirect
attack in the suite caught that in 7 runs of 40 after a kernel upgrade, and
in none of 40 once both errors count, along with `ECONNABORTED`.

The decision also depends on the daemon being the only holder of the
descriptor. It serves requests on many threads, and a helper started for
one request inherits every descriptor the daemon holds that is not marked
close-on-exec: another request's `/dev/fuse` descriptor, its socket to its
helper, or an application's socket that came in over D-Bus. A copy alive in
some other helper keeps the stray mount connected after the daemon lets go,
so it never changes, and the daemon leaves it standing. Every descriptor
the daemon makes or receives is therefore close-on-exec from the start
(`SOCK_CLOEXEC`, `MSG_CMSG_CLOEXEC`), and every helper starts with
`close_range(3, ~0, CLOSE_RANGE_CLOEXEC)` and only its own socket let
through — the second because zbus 5.19 receives descriptors without
`MSG_CMSG_CLOEXEC`, which the daemon cannot fix after the fact without a
race. Measured with a test that stops helpers and so leaves nothing to
timing: without these, the stray mount stayed every time (5 of 5), and an
application refused meanwhile waited on its own socket until its receive
timed out (12 s instead of 1.7).

Note where that argument is needed and where it is not. Reasoning about
which mount in the session is the daemon's only arises on the revert path,
because that is where the daemon removes something — and there it is
airtight, since the daemon is the one letting go of the descriptor and can
argue from cause. A mount that *succeeded* needs no such reasoning: it is
recorded under the directory that was approved and verified, which is the
same key an unmount request is matched against.

What is best-effort is forgetting: `sweep_stale` drops records whose mounts
have gone, and it decides that from `/proc/self/mountinfo`, which can come
back inconsistent. The worst it can do is drop a record too early, and the
cost of that is an unmount the daemon afterwards declines to perform. It
never causes a removal. The strong rule guards the half that can.

Residual risk: the misplaced mount exists, dead, for the few milliseconds
between the mount and its removal. Closing that properly needs
`fusermount3` to accept a directory descriptor instead of a path — a change
upstream, and one of the concrete proposals this project carries to
[xdg-desktop-portal#695](https://github.com/flatpak/xdg-desktop-portal/issues/695).

## Claims resting on experiments rather than tests

- **App ids identify sandboxed callers and nothing else.** A process that
  can create a user namespace can chroot into a forged root and claim any
  app id. Verified by doing it, including taking over another
  application's mount. It gains nothing: such a process is unsandboxed and
  can run `fusermount3` directly. What matters is that the callers this
  policy governs cannot do it — Flatpak's seccomp filter refuses
  `unshare(CLONE_NEWUSER)` inside the sandbox, with and without `--devel`
  (checked on flatpak 1.18.1).
- **Cross-application unmount is refused in practice**, not only in the unit
  test: a mount made by an app running as `org.freedesktop.Platform` was not
  removable by a caller with a different identity on the same bus; the
  daemon logged the refusal and the mount survived.
- **The bridge works for more than one FUSE library.** Verified with rclone
  (a Go implementation) inside a Flatpak sandbox, and with sshfs (libfuse 3,
  C) through the shim: mount, read, write, unmount.
- **It has been built and tested on more than the machine it was written
  on.** Clean installs of Debian 12, Fedora 42 and Ubuntu 24.04 in
  containers: builds from source with no undeclared dependency, `make
  install` places all three files, and the suite runs with real mounts and
  nothing skipped. That is where the mount-recognition bugs above came from
  — two of those systems supply no pidfd (dbus 1.14), all three publish no
  connection list, and the fuse versions ranged over 3.14.0, 3.16.2 and
  3.18.2.
- **`fusermount3` accepts only options it knows, and drops the dangerous
  ones.** An invented option is refused outright (`unknown option
  'totally_made_up_option'`), and asking for `suid` or `dev` is answered with
  `unsafe option ... ignored` — the resulting mount is `nosuid,nodev`
  regardless of what was requested. Checked by driving the helper directly
  on fuse 3.18.2 and, identically, on fuse 3.14.0. This bounds what "options
  are passed through" can mean,
  but it is the helper's rule, not this daemon's, so the daemon does not lean
  on it: the options it forbids, it refuses itself, including padded
  spellings the helper happens to reject today.

## Known limits

- **A misplaced mount exists briefly**, as described above — dead from the
  moment it exists, then removed. "Briefly" is the daemon noticing it and
  succeeding: it now looks for up to two seconds rather than once, because
  looking once lost the race often enough to leave the mount there for good.
  If the removal itself fails, the daemon says so in the journal
  (`could not remove misplaced mounts`) rather than passing over it.
- **`auto_unmount` rests on what libfuse does with its socket.** The daemon
  removes the mount when the application's `_FUSE_COMMFD` socket reaches
  end-of-file, which is a sound signal only because libfuse keeps that
  socket open exactly when `auto_unmount` was requested and closes it
  immediately otherwise (`fuse_mount_fusermount`). A library that kept the
  socket open without asking for the option would get no cleanup; one that
  closed it early while asking for it would have its mount taken down under
  it. Neither is libfuse's behaviour, and the option is never acted on
  unless it was asked for — but this is somebody else's convention, not a
  guarantee this daemon can make.
- **Forgetting a mount is possible in principle.** The kernel builds
  `/proc/self/mountinfo` as it is read, so a reading taken while the session
  is mounting and unmounting can come back without an entry that was there
  throughout. A record is only dropped after two readings agree it is gone,
  and never because the read failed — but two readings are not a proof.
- **Recognising "the same mount" is exact only on Linux 6.8 and newer.** A
  record finds its mount by place — the directory it sits on, followed
  through an open descriptor — and a place outlives the mount: if this
  daemon's mount is removed by other means and another program mounts there,
  acting on the record would remove a filesystem the daemon never made. The
  check against that compares mount identity, and identity is where the
  kernel is unhelpful — measured on 6.18, unmounting a FUSE filesystem and
  mounting another at the same path hands back *both* the mount id and the
  connection number, three times out of three. `STATX_MNT_ID_UNIQUE` (6.8)
  is not reused and settles it; below that the daemon falls back on the
  recycled id, which recognises the substitution only when the numbers
  happen to differ. The consequence when it does not is bounded — a FUSE
  mount of the user's own, inside an allowed root, unmounted when it should
  not have been — but it is not nothing.
- **A mount moved out of the allowed roots stays counted but cannot be
  unmounted through the daemon.** Moving it there takes write access outside
  the roots, which an application confined to them does not have. The daemon
  keeps the record — forgetting it would hand back a place in the ration —
  and refuses an `Unmount` that names a path outside the roots, as it does
  for any other.
- **Mount options other than the refused ones are passed through** to
  `fusermount3` as the application gave them. The daemon does not attempt to
  understand them; it relies on nothing about them either (see above).
- **The mount root is only as safe as the application's other permissions.**
  If an application also holds broad filesystem access (`--filesystem=home`
  or `host`), it can rearrange the mount root directly, and the bridge is
  not what stands between it and the user's files. The bridge is designed
  for applications that hold *no* filesystem permission on the mount root —
  which they do not need, since it is other programs that read the mount.

## Reporting

Either of these is welcome:

- **Privately**, through GitHub's [private vulnerability
  reporting](https://github.com/stektus/fusebridge/security/advisories/new).
  Use this if the finding is one you would rather not see public before there
  is a fix.
- **A public issue** with a reproducer. There is no release process yet and
  nobody downstream to coordinate with, so for most findings there is nothing
  to embargo, and in the open is the fastest path to a fix.

If you are unsure which a finding deserves, report it privately and say so;
moving it into the open afterwards costs nothing.
