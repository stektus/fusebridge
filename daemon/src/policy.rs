//! Mountpoint and mount-option policy.
//!
//! The daemon refuses anything it was not explicitly configured to allow:
//! a mountpoint must be an empty directory owned by the invoking user,
//! strictly inside one of the allowed roots. This is the defence against
//! mountpoint shadowing — mounting over `~/.ssh` so that the next ssh run
//! reads the attacker's keys.
//!
//! Checking a *path* would not be enough. `fusermount3` resolves the path
//! again when it runs, and it only rejects a symlink in the final
//! component: a caller that swaps a *parent* directory for a symlink
//! between the check and the mount redirects the mount anywhere it likes
//! (verified against fuse 3.18.2 — the mount landed outside the allowed
//! root). So the check resolves the path exactly once, keeps the resulting
//! directory open, and every later step works through that descriptor.

use std::ffi::OsString;
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Checks still stuck in the kernel, and how many are tolerated.
///
/// Resolving a path can block forever — the path may lead through a FUSE
/// mount whose server has stopped answering, and an application can arrange
/// exactly that with a mount of its own. Each check therefore runs on its
/// own thread and is abandoned if it does not come back in time. Abandoned
/// threads are counted, and once too many are stuck the daemon stops
/// starting new ones rather than accumulating them without limit.
static STUCK_CHECKS: AtomicUsize = AtomicUsize::new(0);
const MAX_STUCK_CHECKS: usize = 32;

/// Mount options the daemon refuses to forward. `allow_other`/`allow_root`
/// would expose the sandboxed filesystem to other users of the machine.
const FORBIDDEN_OPTIONS: &[&str] = &["allow_other", "allow_root"];

/// Options the daemon cannot honour, and will not pretend to.
const UNSUPPORTED_OPTIONS: &[(&str, &str)] = &[];

/// The option the daemon honours itself rather than passing on.
///
/// `auto_unmount` normally works by `fusermount3` outliving the mount and
/// watching the `_FUSE_COMMFD` socket, unmounting when it closes. Handing
/// that job to the helper does not work here, because through the bridge
/// that socket is the daemon's: the helper would wait on the wrong end and
/// the application's death — the event the option exists for — would never
/// reach it. So the option is taken out of what the helper is given, and
/// the daemon watches the application's own socket instead. libfuse keeps
/// that socket open exactly when `auto_unmount` was asked for
/// (`if (!mo->auto_unmount) { close(fds[1]); waitpid(...); }` in
/// `fuse_mount_fusermount`), so end-of-file on it means the application is
/// gone, and nothing else does.
pub const AUTO_UNMOUNT: &str = "auto_unmount";

fn option_key(opt: &str) -> &str {
    opt.split('=').next().unwrap_or(opt).trim()
}

/// Did the caller ask the mount to be cleaned up when it dies?
pub fn wants_auto_unmount(options: &[String]) -> bool {
    options.iter().any(|o| option_key(o) == AUTO_UNMOUNT)
}

/// The options to actually give `fusermount3`: everything except the one
/// the daemon implements itself.
pub fn without_auto_unmount(options: &[String]) -> Vec<String> {
    options
        .iter()
        .filter(|o| option_key(o) != AUTO_UNMOUNT)
        .cloned()
        .collect()
}

pub fn check_options(options: &[String]) -> Result<(), String> {
    for opt in options {
        // The key is trimmed before it is compared. `fusermount3` happens to
        // refuse "allow_other " as an unknown option today (checked on fuse
        // 3.18.2), but a rule this daemon enforces must not depend on the
        // spelling somebody else's parser tolerates. The option is still
        // passed on exactly as it arrived; only the comparison is trimmed.
        let key = option_key(opt);
        if FORBIDDEN_OPTIONS.contains(&key) {
            return Err(format!("mount option '{key}' is not allowed"));
        }
        if let Some((_, why)) = UNSUPPORTED_OPTIONS.iter().find(|(name, _)| *name == key) {
            return Err(format!("mount option '{key}' is not supported: {why}"));
        }
        if opt.contains(',') {
            return Err(format!("malformed mount option '{opt}'"));
        }
    }
    Ok(())
}

/// A mountpoint that passed policy, pinned by an open descriptor.
///
/// `dir` is the authority, not `path`: the mount is performed by making
/// this descriptor the working directory of `fusermount3` and passing "."
/// as the mountpoint, so no path is ever resolved a second time. `path` is
/// what that descriptor resolved to at check time, kept for the journal and
/// for post-mount verification.
pub struct Approved {
    pub dir: File,
    pub path: PathBuf,
    /// The directory `dir` sits in, opened through `dir` itself before
    /// anything is mounted, and the name `dir` has there. Together they name
    /// the mount once it is up without walking a path from the root: see
    /// `mountinfo::unique_mount_id` for why that matters.
    pub parent: OwnedFd,
    pub name: OsString,
}

/// The path a descriptor currently refers to, via procfs.
pub fn fd_path(dir: &File) -> Result<PathBuf, String> {
    let link = format!("/proc/self/fd/{}", dir.as_raw_fd());
    let path =
        std::fs::read_link(&link).map_err(|e| format!("cannot resolve the mountpoint: {e}"))?;
    // procfs marks a removed directory this way; such a path is meaningless.
    if path.as_os_str().as_encoded_bytes().ends_with(b" (deleted)") {
        return Err("the mountpoint was removed while it was being checked".into());
    }
    Ok(path)
}

/// Validate a mountpoint request, giving up if the filesystem it sits on
/// does not answer. See `STUCK_CHECKS`: without a deadline here, one
/// application could stop the daemon serving anyone else, for good.
pub fn check_mountpoint_within(
    raw: &str,
    allowed_roots: &[PathBuf],
    timeout: Duration,
) -> Result<Approved, String> {
    if STUCK_CHECKS.load(Ordering::Relaxed) >= MAX_STUCK_CHECKS {
        return Err(
            "too many mountpoint checks are stuck on filesystems that are not responding".into(),
        );
    }
    let (sender, receiver) = std::sync::mpsc::channel();
    let raw_owned = raw.to_string();
    let roots = allowed_roots.to_vec();
    STUCK_CHECKS.fetch_add(1, Ordering::Relaxed);
    std::thread::spawn(move || {
        let result = check_mountpoint(&raw_owned, &roots);
        STUCK_CHECKS.fetch_sub(1, Ordering::Relaxed);
        // If nobody is listening any more the descriptor is dropped here,
        // which is what should happen to a mountpoint nobody waited for.
        let _ = sender.send(result);
    });
    receiver.recv_timeout(timeout).unwrap_or_else(|_| {
        Err(format!(
            "'{raw}' did not answer within {} seconds: the filesystem it sits on is not responding",
            timeout.as_secs()
        ))
    })
}

/// What a mount has to say for itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Liveness {
    /// Somebody is serving it: it answered.
    Answering,
    /// Its `/dev/fuse` descriptor is gone; every request fails at once.
    Disconnected,
    /// Nobody answered in time. A mount whose server has gone away without
    /// the connection being closed behaves like this, and so does one that
    /// is merely slow.
    Silent,
}

/// Whether a mount is one the daemon just made, judged by what letting go of
/// the `/dev/fuse` descriptor did to it.
///
/// While the daemon holds that descriptor its own mount is connected —
/// whether or not anyone is serving it yet — and dropping it disconnects
/// that mount and nothing else in the session. So the one that changed is
/// the daemon's. A mount that was *already* disconnected belongs to some
/// other program whose server died on its own, and deciding when that should
/// be cleaned up is not this daemon's business.
pub fn is_ours(before: Liveness, after: Liveness) -> bool {
    before != Liveness::Disconnected && after == Liveness::Disconnected
}

/// Whether a failed request means the connection behind a mount is gone for
/// good, which the kernel says in more than one way:
///
/// * `ENOTCONN` — the connection was set up and then lost: its server closed
///   `/dev/fuse` or died.
/// * `ECONNREFUSED` — it never got past INIT: the descriptor was closed
///   before anyone answered INIT, or INIT was answered with an error. This
///   is what a misplaced mount looks like once the daemon has dropped the
///   descriptor it withheld (measured on CachyOS's 7.3.7 kernel, every time).
///   Kernels that test for the lost connection first, 6.18 among them, say
///   `ENOTCONN` there instead.
/// * `ECONNABORTED` — requests cut off when the connection was aborted, as
///   through the `abort` file in fusectl.
///
/// A server can also return any of these on purpose. That only ever makes
/// its own mount look dead, which is no more than it could do by exiting.
fn means_disconnected(errno: i32) -> bool {
    matches!(
        errno,
        libc::ENOTCONN | libc::ECONNREFUSED | libc::ECONNABORTED
    )
}

/// Ask a mount whether it is still connected, without being able to hang on
/// the answer: a mount with no one serving it never replies at all.
pub fn liveness_within(path: &Path, timeout: Duration) -> Liveness {
    let (sender, receiver) = std::sync::mpsc::channel();
    let owned = path.to_path_buf();
    STUCK_CHECKS.fetch_add(1, Ordering::Relaxed);
    std::thread::spawn(move || {
        let answer = match std::fs::metadata(&owned) {
            Err(e) if e.raw_os_error().is_some_and(means_disconnected) => Liveness::Disconnected,
            _ => Liveness::Answering,
        };
        STUCK_CHECKS.fetch_sub(1, Ordering::Relaxed);
        let _ = sender.send(answer);
    });
    receiver.recv_timeout(timeout).unwrap_or(Liveness::Silent)
}

/// Validate a mountpoint request, returning it pinned by a descriptor.
pub fn check_mountpoint(raw: &str, allowed_roots: &[PathBuf]) -> Result<Approved, String> {
    // One resolution, done here. O_DIRECTORY rejects non-directories,
    // including a symlink to a regular file; a symlink to a directory
    // resolves, and the real path it landed on is checked below.
    let dir = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOCTTY)
        .open(raw)
        .map_err(|e| format!("mountpoint '{raw}' cannot be opened: {e}"))?;

    let path = fd_path(&dir)?;

    let meta = dir
        .metadata()
        .map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(format!(
            "'{}' is owned by uid {}, not by the session user",
            path.display(),
            meta.uid()
        ));
    }

    // Read the directory through the same descriptor, so emptiness is
    // established for the inode that will be mounted on, not for whatever
    // the path happens to name now.
    let mut entries = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if entries.next().is_some() {
        return Err(format!("'{}' is not empty", path.display()));
    }

    if !inside_allowed(&path, allowed_roots) {
        return Err(format!(
            "'{}' is outside the allowed mount roots ({})",
            path.display(),
            allowed_roots
                .iter()
                .map(|r| r.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    let name = path
        .file_name()
        .ok_or_else(|| format!("'{}' has no name to mount on", path.display()))?
        .to_os_string();
    let parent = open_parent(&dir).map_err(|e| {
        format!(
            "cannot open the directory '{}' sits in: {e}",
            path.display()
        )
    })?;
    // A parent on a different mount means `..` crossed one: either the
    // directory is a mount's root already, or something is mounted over the
    // directory it sits in — and a mount under a cover is one the daemon
    // could only reach through that cover. Neither is a place to mount.
    if crate::mountinfo::same_mount(dir.as_fd(), parent.as_fd()) == Some(false) {
        return Err(format!(
            "'{}' is a mount already, or the directory it sits in is covered by one",
            path.display()
        ));
    }
    Ok(Approved {
        dir,
        path,
        parent,
        name,
    })
}

/// The directory `dir` sits in, opened only for naming things relative to
/// it.
fn open_parent(dir: &File) -> std::io::Result<OwnedFd> {
    // SAFETY: a valid descriptor and a NUL-terminated name; the result is
    // checked before it is owned.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c"..".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: just opened, owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The mountpoint an unmount request names, made absolute and tidy without
/// asking any filesystem anything.
///
/// The daemon used to resolve it, and resolving walks the path — which an
/// application can route through a mount of its own that has stopped
/// answering. The walk then never returns, and each such request kept one
/// of the daemon's worker threads for good. Nothing needs resolving here:
/// the path is only used to pick one of the caller's own mounts, which are
/// recorded by their resolved paths, and the shim resolves what the library
/// gave it before asking. So the request has to arrive resolved: absolute,
/// and without `..`, which cannot be undone without looking at the disk.
pub fn lexical_path(raw: &str) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err(format!("'{raw}' is not an absolute path"));
    }
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => out.push("/"),
            Component::Normal(name) => out.push(name),
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err(format!(
                    "'{raw}' is not a resolved path: it goes through '..'"
                ));
            }
        }
    }
    Ok(out)
}

/// True if `path` sits strictly inside one of the allowed roots.
/// A root is not a valid mountpoint itself: mounting over `~/CloudDrives`
/// would hide every other drive under it.
pub fn inside_allowed(path: &Path, allowed_roots: &[PathBuf]) -> bool {
    allowed_roots
        .iter()
        .any(|root| path.starts_with(root) && path != root)
}

/// Whether `caller_app` may unmount a mount recorded for `record_app`.
/// Mounts belong to the application that created them; a second app on the
/// bus must not be able to pull a filesystem out from under the first.
pub fn may_unmount(record_app: &str, caller_app: &str) -> bool {
    record_app == caller_app
}

/// Whether `caller_app` may see a mount recorded for `record_app` in a
/// listing. The same rule as for unmounting: a mount, and where it comes
/// from, are its application's business alone.
pub fn may_list(record_app: &str, caller_app: &str) -> bool {
    may_unmount(record_app, caller_app)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each test gets its own directory; tests run in parallel threads.
    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fb-policy-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rejects_allow_other() {
        assert!(check_options(&["rw".into(), "allow_other".into()]).is_err());
        assert!(check_options(&["allow_root".into()]).is_err());
        assert!(check_options(&["rw".into(), "fsname=x".into()]).is_ok());
    }

    /// A caller that speaks D-Bus directly is not restricted to what the
    /// shim would produce, so every encoding of the forbidden options has to
    /// be refused here rather than left to fusermount3.
    #[test]
    fn rejects_option_smuggling() {
        for smuggled in [
            "allow_other",
            "allow_root",
            "rw,allow_other",
            "allow_other,rw",
            "fsname=x,allow_other",
            // a value is not a hiding place: the key is what is compared
            "allow_other=1",
            "allow_other=",
            // nor is a comma inside a value, which is refused as malformed
            "fsname=a,allow_other,b",
            "subtype=x,allow_root",
            // padded, so the refusal does not depend on fusermount3 being
            // strict about whitespace
            "allow_other ",
            " allow_other",
            "\tallow_other\t",
            " allow_other =1",
        ] {
            assert!(
                check_options(&[smuggled.into()]).is_err(),
                "accepted '{smuggled}'"
            );
        }
    }

    /// Trimming is for the comparison only — ordinary options, including
    /// values that legitimately contain spaces, still go through.
    #[test]
    fn ordinary_options_still_pass() {
        assert!(check_options(&["rw".into(), "fsname=my drive".into()]).is_ok());
    }

    /// `auto_unmount` is accepted, recognised however it is spelled, and
    /// never handed on to the helper — which through the bridge would watch
    /// the wrong socket and so never fire.
    #[test]
    fn auto_unmount_is_taken_by_the_daemon_not_passed_on() {
        for spelling in ["auto_unmount", " auto_unmount ", "auto_unmount=1"] {
            let opts = vec!["rw".to_string(), spelling.to_string(), "ro".to_string()];
            assert!(check_options(&opts).is_ok(), "refused '{spelling}'");
            assert!(wants_auto_unmount(&opts), "missed '{spelling}'");
            assert_eq!(
                without_auto_unmount(&opts),
                vec!["rw".to_string(), "ro".to_string()],
                "'{spelling}' survived into the helper's options"
            );
        }
    }

    #[test]
    fn without_auto_unmount_leaves_everything_else_alone() {
        let opts = vec!["rw".to_string(), "fsname=x".to_string()];
        assert!(!wants_auto_unmount(&opts));
        assert_eq!(without_auto_unmount(&opts), opts);
    }

    #[test]
    fn mountpoint_must_be_inside_root_not_the_root() {
        let tmp = tmpdir("inside");
        let root = tmp.join("root");
        let inside = root.join("drive");
        std::fs::create_dir_all(&inside).unwrap();
        let allowed = vec![std::fs::canonicalize(&root).unwrap()];

        assert!(check_mountpoint(inside.to_str().unwrap(), &allowed).is_ok());
        assert!(check_mountpoint(root.to_str().unwrap(), &allowed).is_err());
        assert!(check_mountpoint("/", &allowed).is_err());

        std::fs::write(inside.join("file"), "x").unwrap();
        assert!(check_mountpoint(inside.to_str().unwrap(), &allowed).is_err());

        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn symlink_out_of_root_is_rejected() {
        let tmp = tmpdir("sym");
        let root = tmp.join("root");
        let outside = tmp.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let allowed = vec![std::fs::canonicalize(&root).unwrap()];

        // The descriptor resolves to `outside`, which is not in the root.
        assert!(check_mountpoint(link.to_str().unwrap(), &allowed).is_err());

        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn parent_symlink_out_of_root_is_rejected() {
        let tmp = tmpdir("parent-sym");
        let root = tmp.join("root");
        let victim = tmp.join("victim");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(victim.join(".ssh")).unwrap();
        std::os::unix::fs::symlink(&victim, root.join("a")).unwrap();
        let allowed = vec![std::fs::canonicalize(&root).unwrap()];

        // root/a/.ssh resolves to victim/.ssh: refused despite the prefix.
        let req = root.join("a").join(".ssh");
        assert!(check_mountpoint(req.to_str().unwrap(), &allowed).is_err());

        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn approved_descriptor_survives_a_rename() {
        let tmp = tmpdir("pin");
        let root = tmp.join("root");
        let drive = root.join("drive");
        std::fs::create_dir_all(&drive).unwrap();
        let allowed = vec![std::fs::canonicalize(&root).unwrap()];

        let approved = check_mountpoint(drive.to_str().unwrap(), &allowed).unwrap();
        std::fs::rename(&drive, root.join("moved")).unwrap();
        // The descriptor still names the same inode, now at its new path.
        assert_eq!(fd_path(&approved.dir).unwrap(), root.join("moved"));

        std::fs::remove_dir_all(&tmp).unwrap();
    }

    /// The parent and name kept for naming the mount later must lead back
    /// to the very directory that was approved, and keep doing so after the
    /// directory above it is renamed.
    #[test]
    fn approved_parent_and_name_lead_back_to_the_directory() {
        use std::os::unix::ffi::OsStrExt;
        let tmp = tmpdir("parent");
        let root = tmp.join("root");
        let drive = root.join("p").join("drive");
        std::fs::create_dir_all(&drive).unwrap();
        let allowed = vec![std::fs::canonicalize(&root).unwrap()];

        let approved = check_mountpoint(drive.to_str().unwrap(), &allowed).unwrap();
        assert_eq!(approved.name, "drive");
        std::fs::rename(root.join("p"), root.join("q")).unwrap();

        let name = std::ffi::CString::new(approved.name.as_bytes()).unwrap();
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                approved.parent.as_raw_fd(),
                name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
        assert_eq!(st.st_ino, approved.dir.metadata().unwrap().ino());

        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn an_unmount_path_is_tidied_without_touching_the_disk() {
        assert_eq!(
            lexical_path("/home/u/CloudDrives//x/./y/").unwrap(),
            PathBuf::from("/home/u/CloudDrives/x/y")
        );
        assert_eq!(lexical_path("/").unwrap(), PathBuf::from("/"));
        // Relative paths and `..` mean something only once the disk has
        // been asked, which is what this must not do.
        assert!(lexical_path("x/y").is_err());
        assert!(lexical_path("./x").is_err());
        assert!(lexical_path("").is_err());
        assert!(lexical_path("/home/u/CloudDrives/x/../y").is_err());
        assert!(lexical_path("/home/u/CloudDrives/x/..").is_err());
    }

    #[test]
    fn root_prefix_is_compared_by_component() {
        let root = PathBuf::from("/home/u/CloudDrives");
        let allowed = vec![root.clone()];
        assert!(inside_allowed(Path::new("/home/u/CloudDrives/x"), &allowed));
        assert!(!inside_allowed(
            Path::new("/home/u/CloudDrivesEvil/x"),
            &allowed
        ));
        assert!(!inside_allowed(&root, &allowed));
    }

    #[test]
    fn unmount_is_restricted_to_the_owning_app() {
        assert!(may_unmount("org.example.App", "org.example.App"));
        assert!(!may_unmount("org.example.App", "org.evil.Other"));
    }

    #[test]
    fn a_listing_shows_only_the_caller_s_own_mounts() {
        assert!(may_list("org.example.App", "org.example.App"));
        assert!(!may_list("org.example.App", "org.evil.Other"));
        assert!(!may_list("org.example.App", "(unsandboxed)"));
    }

    #[test]
    fn only_a_mount_that_died_with_our_descriptor_is_ours() {
        use Liveness::*;

        // Nobody was serving it, and letting go of the descriptor killed it.
        assert!(is_ours(Silent, Disconnected));
        // Something was answering on it and it died with our descriptor: also
        // ours, once the application had started serving.
        assert!(is_ours(Answering, Disconnected));

        // Already dead before we let go: somebody else's crashed filesystem,
        // and tidying it away is not this daemon's decision to make.
        assert!(!is_ours(Disconnected, Disconnected));
        // Unaffected by us, so not ours, whatever it is doing.
        assert!(!is_ours(Answering, Answering));
        assert!(!is_ours(Silent, Silent));
        assert!(!is_ours(Silent, Answering));
        assert!(!is_ours(Answering, Silent));
        assert!(!is_ours(Disconnected, Answering));
        assert!(!is_ours(Disconnected, Silent));
    }

    #[test]
    fn every_way_a_connection_reports_its_end_reads_as_disconnected() {
        assert!(means_disconnected(libc::ENOTCONN));
        assert!(means_disconnected(libc::ECONNREFUSED));
        assert!(means_disconnected(libc::ECONNABORTED));

        // A filesystem that is being served can fail like this all day.
        assert!(!means_disconnected(libc::ENOENT));
        assert!(!means_disconnected(libc::EACCES));
        assert!(!means_disconnected(libc::EIO));
        assert!(!means_disconnected(libc::EINTR));
    }

    /// A misplaced mount is left with a connection that never got past INIT:
    /// the daemon holds the descriptor, nobody reads from it, and then it is
    /// closed. That mount has to read as disconnected, or the daemon decides
    /// it is somebody else's and leaves it standing where the attacker put
    /// it. Measured on Linux 7.3.7: it fails with ECONNREFUSED, not ENOTCONN.
    #[test]
    fn a_mount_that_never_initialised_reads_as_disconnected() {
        use std::os::fd::AsFd;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        if !Path::new("/dev/fuse").exists() || !Path::new(crate::FUSERMOUNT).exists() {
            eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
            return;
        }
        let dir = std::env::temp_dir().join(format!("fb-liveness-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let (ours, theirs) = crate::fdpass::socketpair().unwrap();
        let theirs_raw = theirs.as_raw_fd();
        let mut cmd = Command::new(crate::FUSERMOUNT);
        cmd.arg("--")
            .arg(&dir)
            .env("_FUSE_COMMFD", theirs_raw.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(theirs_raw, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().unwrap();
        drop(theirs);
        let fuse_fd = crate::fdpass::recv_fd(ours.as_fd()).unwrap();
        let _ = child.wait();
        assert!(fuse_fd.is_some(), "fusermount3 sent no descriptor");
        drop(fuse_fd);

        let state = liveness_within(&dir, Duration::from_secs(2));
        let _ = Command::new(crate::FUSERMOUNT)
            .args(["-u", "-z", "--"])
            .arg(&dir)
            .status();
        let _ = std::fs::remove_dir(&dir);
        assert_eq!(state, Liveness::Disconnected);
    }
}
