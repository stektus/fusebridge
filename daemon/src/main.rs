//! fusebridged — session daemon that performs FUSE mounts on behalf of
//! sandboxed (Flatpak) applications.
//!
//! The daemon owns no privilege of its own: the privileged step is done by
//! the host's regular setuid fusermount3, exactly as it would be in a
//! terminal. What the daemon adds is policy: who may ask (Flatpak apps,
//! identified via /proc/<pid>/root/.flatpak-info), where mounts may land
//! (empty, user-owned directories under allowed roots, pinned by an open
//! descriptor so the path cannot be swapped underneath), verification of
//! the resulting mount, a cap on how many mounts one app may hold, unmount
//! restricted to the mount's own app, and a journal line per operation.
//!
//! The daemon also stands between `fusermount3` and the application for the
//! `/dev/fuse` descriptor. `fusermount3` resolves the mountpoint path again
//! when it runs (`fuse_mnt_resolve_path` then `chdir`), so a caller that
//! swaps a path component in that instant can still steer the mount
//! elsewhere — no argument the daemon can pass avoids it. Taking the
//! descriptor first removes what such a mount would be worth: it is only
//! handed to the application once the mount is confirmed to be on the
//! approved directory, and otherwise closed, which leaves the stray mount
//! dead (every request fails with a connection error) and serving nobody
//! until it is removed.

mod fdpass;
mod flatpak;
mod mountinfo;
mod policy;

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use log::{error, info, warn};
use zbus::interface;

const FUSERMOUNT: &str = "/usr/bin/fusermount3";
/// How long to wait for the mount to appear after spawning fusermount3.
const MOUNT_TIMEOUT: Duration = Duration::from_secs(15);
/// Grace period after fusermount3 exits before declaring the mount missing.
const POST_EXIT_GRACE: Duration = Duration::from_secs(1);
/// Default ceiling on live mounts across the session. Mountpoints are a
/// finite resource and each one costs kernel state; without a cap a buggy or
/// hostile app can fill the mount table for the whole session.
const DEFAULT_MAX_MOUNTS: usize = 64;
/// Default ceiling on live mounts for any one application. The session
/// ceiling alone is not enough: reaching it is precisely how one application
/// would deny the others service, and everything else here — identity,
/// ownership of a mount, who may unmount it — is decided per application, so
/// the ration is too.
const DEFAULT_MAX_MOUNTS_PER_APP: usize = 16;
/// How long to wait for fusermount3 to hand over the /dev/fuse descriptor.
const FD_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to spend resolving a mountpoint before giving up on it.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to wait for a mount to say whether it is still connected. A
/// mount that has been abandoned answers at once; one that is still alive
/// but unserved never answers, and is not ours to touch anyway.
const LIVENESS_TIMEOUT: Duration = Duration::from_millis(500);
/// Attempts to remove a mount that must not stay, and the pause between them.
const REVERT_ATTEMPTS: usize = 40;
const REVERT_PAUSE: Duration = Duration::from_millis(50);
/// How long to keep looking for a mount that went astray, and how often.
/// The helper can still be attaching it while this thread reads the table,
/// so a single reading that shows nothing is not evidence that nothing
/// happened — and concluding otherwise leaves the stray mount in place.
const STRAY_WATCH: Duration = Duration::from_secs(2);
const STRAY_POLL: Duration = Duration::from_millis(25);
/// How long `fusermount3 -u` may take before it is stopped, and how often
/// to look in on it. It runs without the registry lock, but it still holds
/// its request and the record, which stays marked as being unmounted until
/// it is done. Removing a mount takes milliseconds; one that takes longer
/// than this is caught on something that is not coming back.
const UNMOUNT_TIMEOUT: Duration = Duration::from_secs(10);
const UNMOUNT_POLL: Duration = Duration::from_millis(20);

struct MountRecord {
    app_id: String,
    fstype: String,
    source: String,
    /// The directory the mount sits on, held open. The directory itself
    /// cannot be renamed while it is a mountpoint, but its parent can, and
    /// the mount travels with it — so the path the mount was made at is not
    /// where it is now. The descriptor follows the directory wherever it
    /// goes, which is how the record stays with its mount. Holding it does
    /// not hold the mount: it pins the directory underneath, not the
    /// filesystem on top (measured: a plain `fusermount3 -u` still works).
    dir: std::fs::File,
    /// Where the mount was last seen. Refreshed from `dir` under the
    /// registry lock before anything is decided by it; see [`MountRecord::follow`].
    path: PathBuf,
    /// The directory `dir` sits in and its name there: how the mount itself
    /// is examined without walking `path` from the root, a walk that can be
    /// made to hang — and it would hang with the registry locked. See
    /// `mountinfo::unique_mount_id`.
    parent: OwnedFd,
    name: std::ffi::OsString,
    /// An unmount of this mount is running, without the registry lock. The
    /// record stays, so the mount keeps its place in the ration and its
    /// path cannot be claimed again, but nothing else acts on it meanwhile:
    /// a second unmount is refused, the sweep passes it over, and an
    /// `auto_unmount` watcher waits to see how it ends.
    unmounting: bool,
    /// Which mount this record is about. The map is keyed by path, and a
    /// path outlives the mount that sat on it: the mount can go away and
    /// another program's can take its place. Without this the daemon would
    /// unmount whatever is at the path now — the same mistake it guards
    /// against on the way in, made on the way out.
    ///
    /// Two forms, because the reliable one is not everywhere. `unique_id` is
    /// the kernel's non-recycled mount id (Linux 6.8), which settles the
    /// question outright. `key` is the id and place from the table, which is
    /// all an older kernel offers and which recognises a replacement only
    /// when the recycled number happens to differ — measured, it usually
    /// does not.
    key: mountinfo::MountKey,
    unique_id: Option<u64>,
    /// The fusermount3 child, kept so its zombie is reaped when the record
    /// goes (see the `Drop` below) and so its stderr pipe is not closed
    /// under it if it is still running.
    child: Child,
    /// The daemon's end of the socket fusermount3 reported on. Kept for the
    /// life of the mount: a helper that is still watching it must not see it
    /// close early.
    _comm: OwnedFd,
    /// Write end of the pipe that tells an `auto_unmount` watcher to stop.
    /// Dropping this record closes it, which is the signal — so a mount
    /// removed any other way does not leave a thread behind.
    _watcher_stop: Option<OwnedFd>,
}

impl MountRecord {
    /// Bring `path` up to date with wherever the directory is now. Reading
    /// the descriptor's link asks nothing of any filesystem, so this cannot
    /// hang. A directory that has been removed — which detaches every mount
    /// on it — keeps its last known path, and the mount table then says that
    /// nothing of ours is there.
    fn follow(&mut self) {
        let link = format!("/proc/self/fd/{}", self.dir.as_raw_fd());
        let Ok(now) = std::fs::read_link(&link) else {
            return;
        };
        if now.as_os_str().as_encoded_bytes().ends_with(b" (deleted)") || now == self.path {
            return;
        }
        info!(
            "mount of app {} moved from '{}' to '{}'",
            self.app_id,
            self.path.display(),
            now.display()
        );
        self.path = now;
    }
}

/// However a record goes — unmounted, swept, replaced, taken by a watcher —
/// its helper is reaped with it, rather than each of those paths having to
/// remember to.
impl Drop for MountRecord {
    fn drop(&mut self) {
        reap(&mut self.child);
    }
}

/// Collect a helper's exit status so it does not stay behind as a zombie.
///
/// A mount helper is given no `auto_unmount`, so it exits as soon as it has
/// handed over the descriptor and is normally done by the time anyone
/// reaps it. One that is somehow still running is waited for on a thread of
/// its own rather than here, where the registry lock may be held.
fn reap(child: &mut Child) {
    if let Ok(None) = child.try_wait() {
        let pid = child.id() as libc::pid_t;
        // `Child` cannot be moved out of a borrowed record, and waiting needs
        // nothing more than the pid, which stays ours until it is waited for.
        let spawned = std::thread::Builder::new()
            .name("reap-helper".into())
            // SAFETY: waitpid on our own child; no memory is shared.
            .spawn(move || unsafe {
                libc::waitpid(pid, std::ptr::null_mut(), 0);
            });
        if spawned.is_err() {
            warn!("cannot reap helper {pid}: no thread to wait on it");
        }
    }
}

struct Caller {
    pid: u32,
    app_id: String,
}

/// What the daemon knows about mounts: the ones it made, and the mountpoints
/// it is in the middle of making. Requests run on worker threads, so both
/// have to be decided together, under one lock.
///
/// Mounts are kept by a number of the daemon's own, not by path: a path is
/// only where a mount was, and two records could even come to read as the
/// same path. Look a mount up by where it is now with [`Registry::at`].
///
/// `in_progress` carries the app id as well as the path, because a request
/// in flight counts against its application's ration just as a finished
/// mount does; counting only finished ones would let a burst of concurrent
/// requests walk past the limit.
#[derive(Default)]
struct Registry {
    mounts: HashMap<u64, MountRecord>,
    in_progress: HashMap<PathBuf, String>,
    next_id: u64,
}

impl Registry {
    /// Record a mount under a number of its own, never reused, and return
    /// the number.
    fn add(&mut self, record: MountRecord) -> u64 {
        self.next_id += 1;
        self.mounts.insert(self.next_id, record);
        self.next_id
    }

    /// Refresh where every recorded mount is now.
    fn follow(&mut self) {
        for rec in self.mounts.values_mut() {
            rec.follow();
        }
    }

    /// The recorded mount at this path, as of the last [`Registry::follow`].
    fn at(&self, path: &Path) -> Option<u64> {
        self.mounts
            .iter()
            .find(|(_, rec)| rec.path == path)
            .map(|(id, _)| *id)
    }

    /// How many mounts this application has, counting work in flight.
    fn held_by(&self, app_id: &str) -> usize {
        self.mounts.values().filter(|r| r.app_id == app_id).count()
            + self.in_progress.values().filter(|a| a == &app_id).count()
    }

    fn live(&self) -> usize {
        self.mounts.len() + self.in_progress.len()
    }
}

/// What the mount table says about a mountpoint the daemon has a record for.
#[derive(Debug, PartialEq, Eq)]
enum MountNow {
    /// Still the mount this record describes.
    Same,
    /// Something is mounted there, but not the mount in the record: this
    /// record's mount was removed by other means and the path was reused.
    Replaced,
    /// Nothing is mounted there any more.
    Gone,
    /// The table could not be read, which is evidence of nothing.
    Unknown,
}

/// Compare a record against the live mount table, at the place the record
/// last saw its mount — so `follow` it first.
fn mount_now(record: &MountRecord) -> MountNow {
    let mp = record.path.as_path();
    let entry = match mountinfo::find(mp) {
        Ok(Some(entry)) => entry,
        Ok(None) => return MountNow::Gone,
        Err(_) => return MountNow::Unknown,
    };
    let now = mountinfo::unique_mount_id(record.parent.as_fd(), &record.name);
    match (record.unique_id, now) {
        // The kernel's non-recycled id: an answer, not a guess.
        (Some(before), Some(now)) => {
            if now == before {
                MountNow::Same
            } else {
                MountNow::Replaced
            }
        }
        // No such id to compare — an older kernel, or a path that cannot be
        // examined right now. Fall back on the table and stay with the
        // previous behaviour rather than refusing to act.
        _ => {
            if entry.key() == record.key {
                MountNow::Same
            } else {
                MountNow::Replaced
            }
        }
    }
}

struct State {
    allowed_roots: Vec<PathBuf>,
    allow_unsandboxed: bool,
    /// Refuse callers the bus cannot hand over as a descriptor, rather than
    /// falling back to their pid. Off by default: see the note by the
    /// startup warning for why the default goes the other way.
    require_pidfd: bool,
    /// Ceiling for the session, and the share of it any one application may
    /// hold. The second is what keeps one application from spending the
    /// first on everyone else's behalf.
    max_mounts: usize,
    max_mounts_per_app: usize,
    /// Separate bus connection for credential lookups: calling back into the
    /// serving connection from a handler would deadlock the blocking API.
    creds: zbus::blocking::fdo::DBusProxy<'static>,
    registry: Mutex<Registry>,
}

/// The D-Bus face of the daemon.
///
/// Each call is handed to a worker thread. The work is blocking by nature —
/// resolving a path, running a helper, waiting for a mount to appear — and
/// doing it on the connection's own thread would mean one application's
/// mount keeps every other application waiting.
struct Bridge {
    state: Arc<State>,
}

/// Releases a reserved mountpoint however the request ends.
struct Reservation {
    state: Arc<State>,
    path: PathBuf,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.state
            .registry
            .lock()
            .unwrap()
            .in_progress
            .remove(&self.path);
    }
}

impl State {
    /// Resolve and authorize the D-Bus caller. Only same-uid processes are
    /// accepted; Flatpak identity is required unless --allow-unsandboxed.
    ///
    /// Both facts about the caller — its uid and its app id — are read
    /// through one pinned handle on its `/proc` entry, so they cannot come
    /// from two different processes. The bus's own `UnixUserID` is not used
    /// for the decision: it was captured when the connection was made, and
    /// the connection can outlive the process that opened it.
    fn identify_caller(&self, sender: &str) -> Result<Caller, zbus::fdo::Error> {
        let sender = zbus::names::BusName::try_from(sender)
            .map_err(|e| zbus::fdo::Error::Failed(format!("unusable sender name: {e}")))?;
        let creds = self
            .creds
            .get_connection_credentials(sender)
            .map_err(|e| zbus::fdo::Error::Failed(format!("cannot get caller credentials: {e}")))?;

        let denied = |e: std::io::Error| zbus::fdo::Error::AccessDenied(format!("caller: {e}"));
        let pinned = match creds.process_fd() {
            Some(pidfd) => flatpak::pin_by_pidfd(pidfd.as_fd()).map_err(denied)?,
            // dbus < 1.16 does not offer a pidfd; warned about once at startup,
            // and refused outright when the operator asked for that.
            None if self.require_pidfd => {
                return Err(zbus::fdo::Error::AccessDenied(
                    "this bus cannot identify callers by descriptor (needs dbus >= 1.16) and \
                     --require-pidfd is set"
                        .into(),
                ));
            }
            None => {
                let pid = creds.process_id().ok_or_else(|| {
                    zbus::fdo::Error::AccessDenied("caller pid unavailable".into())
                })?;
                flatpak::pin_by_pid(pid).map_err(denied)?
            }
        };
        let pid = pinned.pid();

        let uid = pinned
            .uid()
            .map_err(|e| zbus::fdo::Error::Failed(format!("cannot read caller uid: {e}")))?;
        if uid != unsafe { libc::geteuid() } {
            return Err(zbus::fdo::Error::AccessDenied(format!(
                "caller uid {uid} does not match session user"
            )));
        }
        match pinned.app_id() {
            Ok(Some(app_id)) => Ok(Caller { pid, app_id }),
            Ok(None) if self.allow_unsandboxed => Ok(Caller {
                pid,
                app_id: "(unsandboxed)".into(),
            }),
            Ok(None) => Err(zbus::fdo::Error::AccessDenied(
                "caller is not a Flatpak application".into(),
            )),
            Err(e) => Err(zbus::fdo::Error::Failed(format!(
                "cannot inspect caller (pid {pid}): {e}"
            ))),
        }
    }

    /// Drop state records whose mounts no longer exist (e.g. the FUSE
    /// process died and the kernel cleaned up, or auto_unmount fired).
    ///
    /// Forgetting a mount costs the ability to unmount it later, so a record
    /// is never dropped merely because the mount table could not be read,
    /// and only when the mount is missing from two separate readings.
    ///
    /// Records are looked for where their mounts are now, not where they
    /// were made: a mount whose parent directory was renamed is still alive,
    /// and forgetting it would hand its application a free place in its
    /// ration and take away the means to unmount it.
    ///
    /// A record being unmounted is left to that unmount, which decides what
    /// becomes of it.
    fn sweep_stale(&self, registry: &mut Registry) {
        registry.follow();
        let mounts = &mut registry.mounts;
        let missing: Vec<u64> = mounts
            .iter()
            .filter(|(_, rec)| !rec.unmounting)
            .filter(|(_, rec)| matches!(mountinfo::find(&rec.path), Ok(None)))
            .map(|(id, _)| *id)
            .collect();
        for id in missing {
            if !matches!(mountinfo::find(&mounts[&id].path), Ok(None)) {
                continue;
            }
            if let Some(rec) = mounts.remove(&id) {
                info!(
                    "sweep: mount at '{}' (app {}) is gone, dropping record",
                    rec.path.display(),
                    rec.app_id
                );
            }
        }

        // A record whose mountpoint now holds a different mount is stale in
        // a way no later request can repair: the mount it describes is gone
        // for good. Unlike a missing entry, a present one is not an artefact
        // of a partial reading, so one look is enough.
        let replaced: Vec<u64> = mounts
            .iter()
            .filter(|(_, rec)| !rec.unmounting && mount_now(rec) == MountNow::Replaced)
            .map(|(id, _)| *id)
            .collect();
        for id in replaced {
            if let Some(rec) = mounts.remove(&id) {
                info!(
                    "sweep: '{}' (app {}) now holds a mount this daemon did not make, \
                     dropping the stale record",
                    rec.path.display(),
                    rec.app_id
                );
            }
        }
    }

    /// Remove the mount `target` names, which sits at `path`, now that the
    /// daemon has decided it must not stay. Returns whether it is gone.
    ///
    /// Unmounting names a path, and a path can be swapped just like any
    /// other, so this keeps trying while that mount is still on top there.
    /// It stops the moment something else is on top instead: `fusermount3
    /// -u` takes whatever a path leads to, and a mount that came to sit
    /// over this one — or this one gone and a stranger's left underneath —
    /// is not the daemon's to remove. Emptying the path would remove them
    /// all.
    fn force_unmount(&self, path: &Path, target: &mountinfo::MountKey) -> bool {
        let gone = || matches!(mountinfo::present(target), Ok(false));
        for _ in 0..REVERT_ATTEMPTS {
            match mountinfo::find(path) {
                Ok(None) => return true,
                Ok(Some(top)) if top.key() != *target => return gone(),
                Ok(Some(_)) => {}
                Err(_) => return false,
            }
            let _ = helper()
                .arg("-u")
                .arg("-z")
                .arg("--")
                .arg(path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            std::thread::sleep(REVERT_PAUSE);
        }
        gone()
    }

    /// Everything that could be the mount this operation caused: new since
    /// the operation started, on a FUSE connection that appeared while the
    /// helper ran, and on top at its mountpoint — the approved one included,
    /// since a mount standing there after a failure is not proven ours.
    ///
    /// Neither test is proof on its own. The mount table belongs to the whole
    /// session and anything may mount at any moment. This narrows the field;
    /// `we_made` decides.
    fn misplaced_candidates(
        &self,
        before: &HashSet<mountinfo::MountKey>,
        ours: Option<&HashSet<String>>,
    ) -> Vec<mountinfo::MountEntry> {
        mountinfo::topmost_fuse_mounts()
            .unwrap_or_default()
            .into_iter()
            .filter(|entry| mountinfo::could_be_from_this_operation(entry, before, ours))
            .collect()
    }

    /// The same, but not decided on one instantaneous reading.
    ///
    /// `fusermount3` can still be attaching the mount while this thread
    /// looks, and a reading taken a moment too early shows an empty table —
    /// from which the daemon would conclude that nothing went astray and
    /// leave the stray mount behind for good. So keep looking for a bounded
    /// while. This costs time only on a request that has already failed,
    /// and the descriptor is held throughout, so anything that does turn up
    /// is worthless until it is removed.
    ///
    /// Found by running the attack suite on systems where the first reading
    /// happened to lose that race — it is a race, so it hides as soon as
    /// anything slows the path down.
    ///
    /// Stopping at the first reading that shows anything does not lose this
    /// operation's mount behind a stranger's that turned up first. The
    /// helper hands over the descriptor only once its `mount(2)` has
    /// returned, so when the daemon holds one, its mount is already in the
    /// table and in that same reading. When it holds none, the helper still
    /// has its own copy, letting go changes nothing, and `we_made` could
    /// not pick the mount out however long this looked.
    fn watch_for_misplaced(
        &self,
        before: &HashSet<mountinfo::MountKey>,
        ours: Option<&HashSet<String>>,
    ) -> Vec<mountinfo::MountEntry> {
        let deadline = Instant::now() + STRAY_WATCH;
        loop {
            let found = self.misplaced_candidates(before, ours);
            if !found.is_empty() || Instant::now() >= deadline {
                return found;
            }
            std::thread::sleep(STRAY_POLL);
        }
    }

    /// Of those candidates, the ones this daemon actually made.
    ///
    /// The proof is what dropping the descriptor did to them. While the
    /// daemon holds it, its own mount is connected, whoever is or is not
    /// serving it; letting go disconnects it. Nothing else in the session
    /// changes at that instant. So the mount that went from connected to
    /// disconnected is ours, and everything else is somebody's business we
    /// have none of:
    ///
    /// * a filesystem being served answers throughout — a document portal or
    ///   an archive mount that happened to start while we worked;
    /// * a filesystem that was *already* disconnected stays that way — some
    ///   other program's mount whose server died on its own. Removing that
    ///   would be tidying up after a stranger, and this daemon has no
    ///   business deciding when a stranger's mount should go.
    ///
    /// `before` must be gathered while the descriptor is still held.
    fn we_made(
        &self,
        candidates: &[mountinfo::MountEntry],
        before: &HashMap<PathBuf, policy::Liveness>,
    ) -> Vec<mountinfo::MountEntry> {
        candidates
            .iter()
            .filter(|entry| {
                let path = entry.mount_point.as_path();
                let was = before
                    .get(path)
                    .copied()
                    .unwrap_or(policy::Liveness::Unasked);
                let now = policy::liveness_within(path, LIVENESS_TIMEOUT);
                if policy::is_ours(was, now) {
                    return true;
                }
                warn!(
                    "a FUSE mount at '{}' appeared during this operation but went from {was:?} \
                     to {now:?}, so it is not ours; leaving it alone",
                    path.display()
                );
                false
            })
            .cloned()
            .collect()
    }

    /// What each of these mounts has to say for itself right now.
    fn liveness_of(
        &self,
        candidates: &[mountinfo::MountEntry],
    ) -> HashMap<PathBuf, policy::Liveness> {
        candidates
            .iter()
            .map(|entry| {
                (
                    entry.mount_point.clone(),
                    policy::liveness_within(&entry.mount_point, LIVENESS_TIMEOUT),
                )
            })
            .collect()
    }

    /// Watch an application's `_FUSE_COMMFD` socket and remove its mount when
    /// the application is gone — what `auto_unmount` asks for.
    ///
    /// The helper cannot do this through the bridge, because the socket it
    /// would watch is the daemon's. The application's own socket is right
    /// here, though: libfuse holds its end open for the life of the session
    /// when `auto_unmount` was requested, so end-of-file on this end means
    /// the application has died, and nothing else does.
    ///
    /// The thread owns both descriptors, so nothing it waits on can be
    /// closed underneath it. It stops either way: on end-of-file it takes
    /// the mount down, and on the record going away — an explicit unmount,
    /// say — the other end of `stop` closes and it simply leaves.
    ///
    /// The mount is named by its record's number, not by `mp`: by the time
    /// the application dies the mount may be somewhere else. `mp` is only
    /// for the journal.
    fn watch_for_exit(self: &Arc<Self>, id: u64, mp: PathBuf, comm: OwnedFd, stop: OwnedFd) {
        let state = Arc::clone(self);
        std::thread::spawn(move || {
            let mut fds = [
                libc::pollfd {
                    fd: comm.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: stop.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            loop {
                // SAFETY: both descriptors are owned by this thread and stay
                // open for the whole call.
                let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    warn!("auto_unmount watcher for '{}' gave up: {err}", mp.display());
                    return;
                }
                if fds[1].revents != 0 {
                    return; // the mount is already gone
                }
                if fds[0].revents == 0 {
                    continue;
                }
                // Readable, or hung up. Only a read of zero proves the far
                // end is gone; anything else is data we have no use for.
                let mut byte = [0u8; 1];
                match fdpass::read_byte(comm.as_fd(), &mut byte) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        warn!("auto_unmount watcher for '{}' gave up: {e}", mp.display());
                        return;
                    }
                }
            }

            // An unmount already under way decides first. If it succeeds the
            // record goes and there is nothing left to do; if it fails the
            // mount is still there and the application still gone, so the
            // job is still this thread's. It cannot wait long: the unmount's
            // helper is given a deadline.
            let mut record = loop {
                let mut registry = state.registry.lock().unwrap();
                match registry.mounts.get(&id) {
                    None => return, // somebody unmounted it first
                    Some(rec) if rec.unmounting => {}
                    Some(_) => break registry.mounts.remove(&id).unwrap(),
                }
                drop(registry);
                std::thread::sleep(UNMOUNT_POLL);
            };
            record.follow();
            let mp = record.path.clone();
            // The application is gone, but that says nothing about what is
            // mounted there now. If this record's mount was removed by other
            // means and the path was reused, the mount standing there belongs
            // to somebody else and auto_unmount is not a licence to take it.
            match mount_now(&record) {
                MountNow::Same | MountNow::Unknown => {}
                MountNow::Gone => {
                    info!(
                        "auto_unmount app={} mountpoint='{}': the application exited, the mount \
                         was already gone",
                        record.app_id,
                        mp.display()
                    );
                    return;
                }
                MountNow::Replaced => {
                    warn!(
                        "auto_unmount app={} mountpoint='{}': the application exited but another \
                         mount has taken that place; leaving it alone",
                        record.app_id,
                        mp.display()
                    );
                    return;
                }
            }
            // Release the record — and with it the helper's socket — before
            // unmounting, so nothing is still holding the mount open.
            let app_id = record.app_id.clone();
            drop(record);
            let removed = match mountinfo::find(&mp) {
                Ok(Some(entry)) => state.force_unmount(&mp, &entry.key()),
                Ok(None) => true,
                Err(_) => false,
            };
            if removed {
                info!(
                    "auto_unmount app={app_id} mountpoint='{}': the application exited",
                    mp.display()
                );
            } else {
                error!(
                    "auto_unmount app={app_id} mountpoint='{}': the application exited but the \
                     mount could not be removed",
                    mp.display()
                );
            }
        });
    }

    /// Remove the mounts a failed operation made, wherever they landed.
    /// Returns the ones that are still there.
    fn remove_misplaced(&self, mounts: &[mountinfo::MountEntry], approved: &Path) -> Vec<PathBuf> {
        let mut left_behind = Vec::new();
        for entry in mounts {
            let path = &entry.mount_point;
            if path == approved {
                error!(
                    "removing the mount this failed request made at '{}'",
                    path.display()
                );
            } else {
                error!(
                    "removing a mount that landed outside the approved directory: '{}'",
                    path.display()
                );
            }
            if !self.force_unmount(path, &entry.key()) {
                left_behind.push(path.clone());
            }
        }
        left_behind
    }
}

impl State {
    /// Perform a FUSE mount. `comm_fd` is the _FUSE_COMMFD unix socket of
    /// the in-sandbox FUSE library; the host fusermount3 sends the /dev/fuse
    /// fd back over it, so the filesystem daemon never leaves the sandbox.
    fn mount(
        self: &Arc<Self>,
        options: Vec<String>,
        mountpoint: String,
        comm_fd: zbus::zvariant::OwnedFd,
        sender: String,
    ) -> zbus::fdo::Result<()> {
        let caller = self.identify_caller(&sender)?;
        let deny = |reason: String| {
            warn!(
                "DENY mount app={} pid={} mountpoint='{}': {}",
                caller.app_id, caller.pid, mountpoint, reason
            );
            zbus::fdo::Error::AccessDenied(reason)
        };

        policy::check_options(&options).map_err(deny)?;
        // Taken out of what the helper is given: through the bridge it would
        // watch the daemon's socket, not the application's. The daemon does
        // the watching instead, once the mount is up.
        let auto_unmount = policy::wants_auto_unmount(&options);
        let helper_options = policy::without_auto_unmount(&options);

        // Resolving comes before the lock: it can take a while, and holding
        // the registry meanwhile would make every other request wait.
        // From here on the mountpoint is held open: the descriptor, not the
        // path, is what gets mounted on.
        let approved =
            policy::check_mountpoint_within(&mountpoint, &self.allowed_roots, RESOLVE_TIMEOUT)
                .map_err(deny)?;
        let mp = approved.path.clone();

        // Claim the mountpoint. Two requests naming the same directory must
        // not both proceed, and the ceiling counts work in flight too.
        let _reservation = {
            let mut registry = self.registry.lock().unwrap();
            self.sweep_stale(&mut registry);
            // The per-application ration first: it is the one that stops an
            // application from taking the session's whole allowance, which
            // the session ceiling on its own invites.
            if registry.held_by(&caller.app_id) >= self.max_mounts_per_app {
                return Err(deny(format!(
                    "this application has reached its limit of {} live mounts",
                    self.max_mounts_per_app
                )));
            }
            if registry.live() >= self.max_mounts {
                return Err(deny(format!(
                    "the limit of {} live mounts is reached",
                    self.max_mounts
                )));
            }
            if registry.at(&mp).is_some() {
                return Err(deny(format!(
                    "'{}' is already mounted via this daemon",
                    mp.display()
                )));
            }
            // Checked, not overwritten: inserting first would replace the
            // owner of a request already in flight before refusing this one.
            if registry.in_progress.contains_key(&mp) {
                return Err(deny(format!("'{}' is already being mounted", mp.display())));
            }
            registry
                .in_progress
                .insert(mp.clone(), caller.app_id.clone());
            Reservation {
                state: Arc::clone(self),
                path: mp.clone(),
            }
        };

        if mountinfo::find(&mp)
            .map_err(|e| zbus::fdo::Error::Failed(format!("cannot read mountinfo: {e}")))?
            .is_some()
        {
            return Err(deny(format!("'{}' is already a mountpoint", mp.display())));
        }

        info!(
            "mount request app={} pid={} mountpoint='{}' options='{}'",
            caller.app_id,
            caller.pid,
            mp.display(),
            options.join(",")
        );

        // Which FUSE connections and mounts exist now, so the ones this
        // operation creates can be named afterwards — and with them, wherever
        // its mount actually landed.
        let connections_before = mountinfo::fuse_connections().unwrap_or(None);
        let mounts_before: HashSet<mountinfo::MountKey> = mountinfo::fuse_mounts()
            .map_err(|e| zbus::fdo::Error::Failed(format!("cannot read mountinfo: {e}")))?
            .iter()
            .map(mountinfo::MountEntry::key)
            .collect();

        // fusermount3 reports to the daemon, not to the application: the
        // descriptor is the daemon's until the mount has been checked.
        let (ours, theirs) = fdpass::socketpair()
            .map_err(|e| zbus::fdo::Error::Failed(format!("cannot create a socket pair: {e}")))?;
        fdpass::set_receive_timeout(ours.as_fd(), FD_TIMEOUT)
            .map_err(|e| zbus::fdo::Error::Failed(format!("cannot set a socket timeout: {e}")))?;

        // fchdir into the approved directory and mount "." — fusermount3 will
        // still turn that into a path and resolve it again, but it shortens
        // the window in which a swap could matter.
        let dir_fd = approved.dir.as_raw_fd();
        let theirs_raw = theirs.as_raw_fd();
        let mut cmd = helper();
        if !helper_options.is_empty() {
            cmd.arg("-o").arg(helper_options.join(","));
        }
        cmd.arg("--")
            .arg(".")
            .env("_FUSE_COMMFD", theirs_raw.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(move || {
                if libc::fchdir(dir_fd) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                fdpass::inherit(theirs_raw)
            });
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| zbus::fdo::Error::Failed(format!("cannot run {FUSERMOUNT}: {e}")))?;
        // The daemon's copy of the helper's end must go, or the receive below
        // would never see the end of the stream.
        drop(theirs);

        // Wait until the mount shows up (success), fusermount3 fails, or we
        // time out. fusermount3 exits immediately after a plain mount but
        // stays alive for auto_unmount, so child exit alone decides nothing.
        let deadline = Instant::now() + MOUNT_TIMEOUT;
        let mut exited_at: Option<(std::process::ExitStatus, Instant)> = None;
        let mut entry;
        let mut timed_out = false;
        loop {
            if exited_at.is_none() {
                if let Ok(Some(status)) = child.try_wait() {
                    exited_at = Some((status, Instant::now()));
                }
            }
            entry = mountinfo::find(&mp)
                .map_err(|e| zbus::fdo::Error::Failed(format!("cannot read mountinfo: {e}")))?;
            if entry.is_some() {
                break;
            }
            match &exited_at {
                Some((status, at)) if !status.success() || at.elapsed() > POST_EXIT_GRACE => break,
                None if Instant::now() > deadline => {
                    timed_out = true;
                    break;
                }
                _ => {}
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        // Take the descriptor whatever happened. Holding it is what makes a
        // misplaced mount worthless: dropping it aborts the connection, so
        // the mount fails every request instead of serving what the app would.
        let fuse_fd = fdpass::recv_fd(ours.as_fd()).unwrap_or_default();
        // `None` all the way through means the kernel is not publishing its
        // connection list, so this narrowing is unavailable rather than empty.
        let new_connections: Option<HashSet<String>> = match (
            connections_before,
            mountinfo::fuse_connections().unwrap_or(None),
        ) {
            (Some(before), Some(now)) => Some(mountinfo::new_connections(&before, &now)),
            _ => None,
        };

        let landed = policy::fd_path(&approved.dir).ok();
        let verified = entry.as_ref().is_some_and(|e| e.fstype.starts_with("fuse"))
            && landed.as_deref() == Some(mp.as_path())
            && policy::inside_allowed(&mp, &self.allowed_roots)
            && fuse_fd.is_some();

        if !verified {
            // Whatever this operation mounted, wherever it went, has to go —
            // and nothing else may. A mount standing at the approved path
            // proves nothing by its place: if the directory moved, this
            // operation's mount went with it and the one at the path is
            // somebody else's, mounted there meanwhile. So every new mount,
            // that one included, goes before the same test. Ask who is
            // answering while the descriptor is still held: letting go of it
            // is what tells this operation's mount apart from a filesystem
            // somebody else happens to be starting.
            let candidates = self.watch_for_misplaced(&mounts_before, new_connections.as_ref());
            let before_drop = self.liveness_of(&candidates);
            drop(fuse_fd);
            let ours = self.we_made(&candidates, &before_drop);
            let stuck = self.remove_misplaced(&ours, &mp);
            let _ = child.kill();
            let _ = child.wait();

            let mut msg = String::new();
            if let Some(mut err) = child.stderr.take() {
                let _ = err.read_to_string(&mut msg);
            }
            let reason = if timed_out {
                "timed out waiting for the mount to appear".to_string()
            } else if let Some(landed) = &landed {
                if landed != &mp {
                    format!(
                        "the mountpoint moved to '{}' during the mount",
                        landed.display()
                    )
                } else {
                    format!("fusermount3 did not mount: {}", msg.trim())
                }
            } else {
                format!("fusermount3 did not mount: {}", msg.trim())
            };
            error!(
                "mount FAILED app={} mountpoint='{}': {}",
                caller.app_id,
                mp.display(),
                reason
            );
            if !stuck.is_empty() {
                error!(
                    "could not remove misplaced mounts: {}",
                    stuck
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            return Err(zbus::fdo::Error::Failed(reason));
        }

        // Verified: the application may have the descriptor now.
        let entry = entry.expect("verified implies a mount entry");
        let fuse_fd = fuse_fd.expect("verified implies a descriptor");
        if let Err(e) = fdpass::send_fd(comm_fd.as_fd(), fuse_fd.as_fd()) {
            drop(fuse_fd);
            self.force_unmount(&mp, &entry.key());
            let _ = child.kill();
            let _ = child.wait();
            error!(
                "mount FAILED app={} mountpoint='{}': cannot hand over the fuse descriptor: {e}",
                caller.app_id,
                mp.display()
            );
            return Err(zbus::fdo::Error::Failed(format!(
                "cannot hand over the fuse descriptor: {e}"
            )));
        }
        drop(fuse_fd);

        // Record the mount first and only then start the watcher. The
        // application may already be gone — it can die the moment it has the
        // descriptor — and a watcher that runs before the record exists finds
        // nothing, takes that to mean the mount was already removed, and
        // leaves it standing for good. Started after, it sees end-of-file at
        // once and finds the record. If the pipe cannot be made, say so and
        // carry on without it rather than failing a mount that otherwise
        // worked.
        let watcher = if auto_unmount {
            match fdpass::stop_pipe() {
                Ok(pipe) => Some(pipe),
                Err(e) => {
                    error!(
                        "auto_unmount app={} mountpoint='{}': cannot watch the application \
                         ({e}); the mount will have to be removed by hand",
                        caller.app_id,
                        mp.display()
                    );
                    None
                }
            }
        } else {
            None
        };
        let (watcher_start, watcher_stop) = watcher.unzip();

        info!(
            "mount OK app={} pid={} mountpoint='{}' fstype={} source='{}'{}",
            caller.app_id,
            caller.pid,
            mp.display(),
            entry.fstype,
            entry.source,
            if watcher_stop.is_some() {
                " auto_unmount=watching"
            } else {
                ""
            }
        );
        let key = entry.key();
        let unique_id = mountinfo::unique_mount_id(approved.parent.as_fd(), &approved.name);
        let journal_mp = mp.clone();
        let id = self.registry.lock().unwrap().add(MountRecord {
            app_id: caller.app_id,
            fstype: entry.fstype,
            source: entry.source,
            dir: approved.dir,
            path: mp,
            parent: approved.parent,
            name: approved.name,
            unmounting: false,
            key,
            unique_id,
            child,
            _comm: ours,
            _watcher_stop: watcher_stop,
        });
        // Between the record and the watcher an Unmount may remove the
        // record. That closes the stop pipe, and the watcher, once running,
        // sees it and leaves.
        if let Some(stop_r) = watcher_start {
            self.watch_for_exit(id, journal_mp, comm_fd.into(), stop_r);
        }
        Ok(())
    }

    /// Unmount a mount previously created through this daemon, by the same
    /// application that created it.
    ///
    /// Nothing here walks the path, and the helper runs without the registry
    /// lock: an application can make a walk hang with a mount of its own
    /// that has stopped answering, and a hang under the lock would stop the
    /// daemon for every application, not just the one that asked.
    fn unmount(&self, mountpoint: String, lazy: bool, sender: String) -> zbus::fdo::Result<()> {
        let caller = self.identify_caller(&sender)?;

        let mp = policy::lexical_path(&mountpoint).map_err(|reason| {
            warn!(
                "DENY unmount app={} pid={} mountpoint='{}': {}",
                caller.app_id, caller.pid, mountpoint, reason
            );
            zbus::fdo::Error::AccessDenied(reason)
        })?;
        if !policy::inside_allowed(&mp, &self.allowed_roots) {
            return Err(zbus::fdo::Error::AccessDenied(format!(
                "'{}' is outside the allowed mount roots",
                mp.display()
            )));
        }

        let Some(id) = self.claim_for_unmount(&caller, &mp)? else {
            return Ok(());
        };
        let outcome = unmount_helper(&mp, lazy);

        let mut registry = self.registry.lock().unwrap();
        if let Err(reason) = outcome {
            // The mount is still there, so the record stays, and is free for
            // another attempt — or for the watcher, if the application has
            // gone meanwhile.
            if let Some(rec) = registry.mounts.get_mut(&id) {
                rec.unmounting = false;
            }
            drop(registry);
            error!(
                "unmount FAILED app={} mountpoint='{}': {reason}",
                caller.app_id,
                mp.display()
            );
            return Err(zbus::fdo::Error::Failed(reason));
        }
        let record = registry.mounts.remove(&id);
        drop(registry);
        drop(record);
        info!(
            "unmount OK app={} pid={} mountpoint='{}'",
            caller.app_id,
            caller.pid,
            mp.display()
        );
        Ok(())
    }

    /// Find the caller's mount at `mp`, check it is still the mount the
    /// record was made for, and mark it as being unmounted. Everything here
    /// happens under the registry lock, and none of it waits on a
    /// filesystem: the table comes from procfs, and the mount is examined
    /// from its parent's descriptor (see `mountinfo::unique_mount_id`).
    ///
    /// `None` means there was nothing left to unmount: the mount had already
    /// gone, and its record has been dropped.
    fn claim_for_unmount(&self, caller: &Caller, mp: &Path) -> zbus::fdo::Result<Option<u64>> {
        let mut registry = self.registry.lock().unwrap();
        // Find the mount where it is now: the application may have moved it
        // by renaming a directory above it, and it is still its mount.
        registry.follow();
        let found = registry.at(mp);
        let mounts = &mut registry.mounts;
        let Some((id, record)) = found.and_then(|id| mounts.get(&id).map(|r| (id, r))) else {
            warn!(
                "DENY unmount app={} pid={} mountpoint='{}': not a mount of this daemon",
                caller.app_id,
                caller.pid,
                mp.display()
            );
            return Err(zbus::fdo::Error::AccessDenied(format!(
                "'{}' was not mounted through this daemon",
                mp.display()
            )));
        };
        if !policy::may_unmount(&record.app_id, &caller.app_id) {
            warn!(
                "DENY unmount app={} pid={} mountpoint='{}': mount belongs to app {}",
                caller.app_id,
                caller.pid,
                mp.display(),
                record.app_id
            );
            return Err(zbus::fdo::Error::AccessDenied(
                "mount belongs to a different application".into(),
            ));
        }

        if record.unmounting {
            return Err(zbus::fdo::Error::Failed(format!(
                "'{}' is already being unmounted",
                mp.display()
            )));
        }

        // Is the mount at that path still the one this record was written
        // for? The record is keyed by path, and the path can outlive the
        // mount. Unmounting on the strength of the path alone would let the
        // daemon remove a mount somebody else made — which is exactly what
        // it refuses to do for a mountpoint it has no record of at all.
        match mount_now(record) {
            MountNow::Same => {}
            MountNow::Gone => {
                mounts.remove(&id);
                info!(
                    "unmount app={} mountpoint='{}': already gone, record dropped",
                    caller.app_id,
                    mp.display()
                );
                return Ok(None);
            }
            MountNow::Replaced => {
                let rec = mounts.remove(&id).unwrap();
                warn!(
                    "DENY unmount app={} pid={} mountpoint='{}': the mount this daemon made \
                     there is gone and another one has taken its place; stale record dropped",
                    caller.app_id,
                    caller.pid,
                    mp.display()
                );
                drop(rec);
                return Err(zbus::fdo::Error::AccessDenied(format!(
                    "'{}' no longer holds the mount this daemon made there",
                    mp.display()
                )));
            }
            MountNow::Unknown => {
                return Err(zbus::fdo::Error::Failed(
                    "cannot read mountinfo to confirm the mount".into(),
                ));
            }
        }
        mounts.get_mut(&id).unwrap().unmounting = true;
        Ok(Some(id))
    }

    /// The caller's own live mounts, as (mountpoint, fstype, source).
    ///
    /// Only its own: the source names what an application mounted — a
    /// remote, a host, an account — and which applications are running and
    /// what they hold is nobody else's business. The caller is identified
    /// exactly as for a mount, before the registry is locked, and a caller
    /// that could not mount gets no listing either.
    fn list_mounts(&self, sender: String) -> zbus::fdo::Result<Vec<(String, String, String)>> {
        let caller = self.identify_caller(&sender)?;
        let mut registry = self.registry.lock().unwrap();
        self.sweep_stale(&mut registry);
        Ok(registry
            .mounts
            .values()
            .filter(|r| policy::may_list(&r.app_id, &caller.app_id))
            .map(|r| {
                (
                    r.path.display().to_string(),
                    r.fstype.clone(),
                    r.source.clone(),
                )
            })
            .collect())
    }
}

/// The name of the connection a message came from, which is what the caller
/// is identified by.
fn sender_of(header: &zbus::message::Header<'_>) -> zbus::fdo::Result<String> {
    header
        .sender()
        .map(|s| s.to_string())
        .ok_or_else(|| zbus::fdo::Error::AccessDenied("no sender on message".into()))
}

#[interface(name = "io.github.stektus.FuseBridge1")]
impl Bridge {
    async fn mount(
        &self,
        options: Vec<String>,
        mountpoint: String,
        comm_fd: zbus::zvariant::OwnedFd,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> zbus::fdo::Result<()> {
        let sender = sender_of(&header)?;
        let state = Arc::clone(&self.state);
        blocking::unblock(move || state.mount(options, mountpoint, comm_fd, sender)).await
    }

    async fn unmount(
        &self,
        mountpoint: String,
        lazy: bool,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> zbus::fdo::Result<()> {
        let sender = sender_of(&header)?;
        let state = Arc::clone(&self.state);
        blocking::unblock(move || state.unmount(mountpoint, lazy, sender)).await
    }

    async fn list_mounts(
        &self,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> zbus::fdo::Result<Vec<(String, String, String)>> {
        let sender = sender_of(&header)?;
        let state = Arc::clone(&self.state);
        blocking::unblock(move || state.list_mounts(sender)).await
    }

    #[zbus(property)]
    fn version(&self) -> String {
        env!("CARGO_PKG_VERSION").into()
    }
}

/// A `fusermount3` command that starts with no descriptor of the daemon's
/// beyond standard input, output and error. One that needs a socket lets it
/// through with `fdpass::inherit` in a `pre_exec` of its own, which runs
/// after this one.
fn helper() -> Command {
    let mut cmd = Command::new(FUSERMOUNT);
    // SAFETY: a single system call, nothing that could take a lock.
    unsafe {
        cmd.pre_exec(|| fdpass::close_on_exec_from(3));
    }
    cmd
}

/// Run `fusermount3 -u` on `path` and say how it went, giving up on a helper
/// that does not finish in time.
///
/// The helper walks the path again itself, so it can be caught on a
/// filesystem that does not answer just as the daemon could. A helper
/// stopped here may or may not have removed the mount; the record says it
/// is still there, and the next look at the table settles which.
fn unmount_helper(path: &Path, lazy: bool) -> Result<(), String> {
    let mut cmd = helper();
    cmd.arg("-u");
    if lazy {
        cmd.arg("-z");
    }
    let mut child = cmd
        .arg("--")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {FUSERMOUNT}: {e}"))?;
    let deadline = Instant::now() + UNMOUNT_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(UNMOUNT_POLL),
            Ok(None) => {
                // Its real uid is the session user's, so it can be stopped.
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "fusermount3 -u did not finish within {} seconds and was stopped",
                    UNMOUNT_TIMEOUT.as_secs()
                ));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("cannot wait for {FUSERMOUNT}: {e}"));
            }
        }
    };
    if status.success() {
        return Ok(());
    }
    let mut msg = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut msg);
    }
    Err(format!("fusermount3 -u failed ({status}): {}", msg.trim()))
}

fn print_usage() {
    eprintln!(
        "usage: fusebridged [--allow-root <dir>]... [--allow-unsandboxed]\n\
         \x20                  [--no-default-root] [--max-mounts <n>]\n\
         \x20                  [--max-mounts-per-app <n>] [--require-pidfd]\n\
         \n\
         Mountpoints are allowed only strictly inside the allowed roots\n\
         (default: ~/CloudDrives, created if missing).\n\
         \n\
         --max-mounts is the ceiling for the whole session;\n\
         --max-mounts-per-app is what any one application may hold of it.\n\
         \n\
         --require-pidfd refuses callers the bus cannot hand over as a\n\
         descriptor, instead of identifying them by pid. Needs dbus >= 1.16."
    );
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let mut allowed_roots: Vec<PathBuf> = Vec::new();
    let mut allow_unsandboxed = false;
    let mut require_pidfd = false;
    let mut default_root = true;
    let mut max_mounts = DEFAULT_MAX_MOUNTS;
    let mut max_mounts_per_app = DEFAULT_MAX_MOUNTS_PER_APP;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--allow-root" => {
                let Some(dir) = args.next() else {
                    print_usage();
                    std::process::exit(2);
                };
                match std::fs::canonicalize(&dir) {
                    Ok(p) => allowed_roots.push(p),
                    Err(e) => {
                        error!("--allow-root '{dir}': {e}");
                        std::process::exit(2);
                    }
                }
            }
            "--max-mounts" => match args.next().map(|v| v.parse::<usize>()) {
                Some(Ok(n)) if n > 0 => max_mounts = n,
                _ => {
                    error!("--max-mounts needs a positive number");
                    std::process::exit(2);
                }
            },
            "--max-mounts-per-app" => match args.next().map(|v| v.parse::<usize>()) {
                Some(Ok(n)) if n > 0 => max_mounts_per_app = n,
                _ => {
                    error!("--max-mounts-per-app needs a positive number");
                    std::process::exit(2);
                }
            },
            "--allow-unsandboxed" => allow_unsandboxed = true,
            "--require-pidfd" => require_pidfd = true,
            "--no-default-root" => default_root = false,
            "-h" | "--help" => {
                print_usage();
                return;
            }
            other => {
                error!("unknown argument '{other}'");
                print_usage();
                std::process::exit(2);
            }
        }
    }

    if default_root {
        match std::env::var_os("HOME") {
            Some(home) => {
                let root = PathBuf::from(home).join("CloudDrives");
                if let Err(e) = std::fs::create_dir_all(&root) {
                    error!("cannot create default root '{}': {e}", root.display());
                    std::process::exit(1);
                }
                match std::fs::canonicalize(&root) {
                    Ok(p) => allowed_roots.push(p),
                    Err(e) => {
                        error!("cannot resolve default root: {e}");
                        std::process::exit(1);
                    }
                }
            }
            None => warn!("HOME is not set; no default mount root"),
        }
    }
    if allowed_roots.is_empty() {
        error!("no allowed mount roots configured");
        std::process::exit(1);
    }
    for root in &allowed_roots {
        info!("allowed mount root: {}", root.display());
    }
    if allow_unsandboxed {
        warn!("--allow-unsandboxed is set: non-Flatpak callers will be accepted (testing mode)");
    }

    let creds_conn = zbus::blocking::Connection::session().unwrap_or_else(|e| {
        error!("cannot connect to session bus: {e}");
        std::process::exit(1);
    });
    let creds = zbus::blocking::fdo::DBusProxy::new(&creds_conn).unwrap_or_else(|e| {
        error!("cannot create bus proxy: {e}");
        std::process::exit(1);
    });

    // Ask the bus about this very connection: if it cannot supply a pidfd,
    // no caller will get one either, and identity rests on a pid the bus
    // captured at connection time. Worth saying out loud once.
    let own_pidfd = creds_conn.unique_name().and_then(|name| {
        let name = zbus::names::BusName::from(name.inner().clone());
        creds
            .get_connection_credentials(name)
            .ok()
            .map(|c| c.process_fd().is_some())
    });
    if !mountinfo::fusectl_mounted() {
        warn!(
            "the kernel is not publishing /sys/fs/fuse/connections (fusectl is not mounted): \
             a mount that lands astray is still made worthless by closing its descriptor, but \
             recognising it to remove it rests on the liveness transition alone"
        );
    }

    // Why this degrades by default instead of refusing.
    //
    // The caller a Flatpak application presents to the bus is not the
    // application but its xdg-dbus-proxy, and that helper does not hand its
    // connection to anyone. So what the pid fallback loses is not a defence
    // against the adversary this daemon is built for; it is a defence
    // against a local process that already holds its own bus connection —
    // which the threat model puts out of scope anyway, because it can run
    // fusermount3 itself. Meanwhile the systems without a pidfd-capable bus
    // are Ubuntu 24.04 LTS and Debian bookworm, not current Debian, so
    // refusing by default would turn the bridge off for a large and
    // long-lived population to close a hole they are not exposed to.
    //
    // This is a concession with an expiry: once those two are out of support
    // (mid-2028 and April 2029) the default should flip, and the flag should
    // become the one that asks for the fallback. Until then the strictness
    // is available as a deliberate act: --require-pidfd. See SECURITY.md.
    if own_pidfd == Some(false) {
        if require_pidfd {
            error!(
                "--require-pidfd is set but this bus does not supply caller pidfds \
                 (needs dbus >= 1.16): every request will be refused"
            );
        } else {
            warn!(
                "this bus does not supply caller pidfds (needs dbus >= 1.16): callers are \
                 identified by pid, which is sound as long as the peer stays alive for the \
                 request. Pass --require-pidfd to refuse such callers instead"
            );
        }
    }

    let bridge = Bridge {
        state: Arc::new(State {
            allowed_roots,
            allow_unsandboxed,
            require_pidfd,
            max_mounts,
            max_mounts_per_app,
            creds,
            registry: Mutex::new(Registry::default()),
        }),
    };

    let _conn = zbus::blocking::connection::Builder::session()
        .and_then(|b| b.name(fusebridge_proto::BUS_NAME))
        .and_then(|b| b.serve_at(fusebridge_proto::OBJECT_PATH, bridge))
        .and_then(|b| b.build())
        .unwrap_or_else(|e| {
            error!("cannot claim {}: {e}", fusebridge_proto::BUS_NAME);
            std::process::exit(1);
        });

    info!(
        "fusebridged {} listening on {} (max {} mounts, {} per application)",
        env!("CARGO_PKG_VERSION"),
        fusebridge_proto::BUS_NAME,
        max_mounts,
        max_mounts_per_app
    );
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether `pid` is still in the process table, zombie or not.
    fn present(pid: u32) -> bool {
        Path::new(&format!("/proc/{pid}")).exists()
    }

    fn gone_within(pid: u32, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        while present(pid) {
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        true
    }

    /// A helper that has already exited is collected on the spot.
    #[test]
    fn a_helper_that_has_exited_is_reaped() {
        let mut child = Command::new("true").spawn().unwrap();
        let pid = child.id();
        // Exited but not waited for: a zombie, still in the table.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .unwrap()
            .rsplit_once(')')
            .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z'))
        {
            assert!(Instant::now() < deadline, "the helper never exited");
            std::thread::sleep(Duration::from_millis(10));
        }
        reap(&mut child);
        assert!(!present(pid), "the zombie was left behind");
    }

    /// One that is still running is collected once it is done, without
    /// anybody having to wait for it in place.
    #[test]
    fn a_helper_still_running_is_reaped_when_it_ends() {
        let mut child = Command::new("sleep").arg("0.3").spawn().unwrap();
        let pid = child.id();
        let start = Instant::now();
        reap(&mut child);
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "reaping waited in place"
        );
        drop(child);
        assert!(
            gone_within(pid, Duration::from_secs(5)),
            "the helper stayed behind as a zombie after it ended"
        );
    }
}
