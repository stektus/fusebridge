//! Attack tests: every security claim the daemon makes, exercised against
//! a real daemon on a private bus, with real FUSE mounts.
//!
//! The mounts here are made the way a FUSE library makes them — a socket
//! pair, `_FUSE_COMMFD`, and the `/dev/fuse` descriptor coming back — but
//! nothing serves the filesystem afterwards. The received descriptor is
//! closed immediately, which aborts the connection, so a mount left behind
//! by a failing test returns a connection error instead of hanging
//! anything that walks into it.

use std::io::{BufRead, BufReader};
use std::os::fd::{BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const FUSERMOUNT: &str = "/usr/bin/fusermount3";

/// Real mounts need /dev/fuse and the setuid helper; without them the
/// mounting tests cannot run and say so instead of failing.
fn fuse_available() -> bool {
    Path::new("/dev/fuse").exists() && Path::new(FUSERMOUNT).exists()
}

/// A sandbox with a root of its own and the host's system directories in
/// it, the shape of a Flatpak one as far as the daemon can tell. `/tmp` is
/// shared, because the private bus and the scratch directories live there.
fn sandboxed() -> Command {
    let mut cmd = Command::new("bwrap");
    cmd.args([
        "--unshare-user",
        "--tmpfs",
        "/",
        "--ro-bind",
        "/usr",
        "/usr",
    ])
    .args([
        "--ro-bind-try",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
    ])
    .args(["--ro-bind-try", "/bin", "/bin", "--ro-bind", "/etc", "/etc"])
    .args(["--proc", "/proc", "--dev", "/dev", "--bind", "/tmp", "/tmp"]);
    let tmp = std::env::temp_dir();
    if tmp != Path::new("/tmp") {
        cmd.arg("--bind").arg(&tmp).arg(&tmp);
    }
    cmd
}

/// Whether a second application can be played: `bwrap` able to make a user
/// namespace, and `gdbus` to talk on the bus. Where they are missing, the
/// tests that need them say so instead of failing.
fn sandbox_available() -> bool {
    sandboxed()
        .args(["--", "gdbus", "help"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn unique_dir(tag: &str) -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("fusebridge-test-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::canonicalize(&dir).unwrap()
}

/// A private session bus with a daemon on it, plus a scratch mount root.
struct Fixture {
    bus: Child,
    daemon: Child,
    address: String,
    tmp: PathBuf,
    root: PathBuf,
    log_path: PathBuf,
    /// The `/dev/fuse` descriptors handed over by the daemon. A real
    /// application holds these for as long as it serves the filesystem, and
    /// so does this fixture: a mount nobody holds open is a dead mount, and
    /// dead mounts are exactly what the daemon cleans up after itself, so
    /// dropping them early would make one test's leftovers look like
    /// another's mistake. They are closed in `Drop`, before unmounting.
    served: std::sync::Mutex<Vec<RawFd>>,
}

impl Fixture {
    fn with_args(tag: &str, extra: &[&str]) -> Fixture {
        let tmp = unique_dir(tag);
        let root = tmp.join("root");
        std::fs::create_dir_all(&root).unwrap();

        let mut bus = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("dbus-daemon must be installed to run these tests");
        let mut line = String::new();
        BufReader::new(bus.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .expect("private bus printed no address");
        let address = line.trim().to_string();

        let mut args: Vec<String> = vec![
            "--no-default-root".into(),
            "--allow-root".into(),
            root.display().to_string(),
        ];
        args.extend(extra.iter().map(|s| s.to_string()));
        // The daemon's own account of what it allowed and refused: a failing
        // security test is not much use without it.
        let log_path = tmp.join("daemon.log");
        let log = std::fs::File::create(&log_path).unwrap();
        let daemon = Command::new(env!("CARGO_BIN_EXE_fusebridged"))
            .args(&args)
            .env("DBUS_SESSION_BUS_ADDRESS", &address)
            .env("RUST_LOG", "info")
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .spawn()
            .expect("cannot start fusebridged");

        let fixture = Fixture {
            bus,
            daemon,
            address,
            tmp,
            root,
            log_path,
            served: std::sync::Mutex::new(Vec::new()),
        };
        fixture.await_ready();
        fixture
    }

    fn new(tag: &str) -> Fixture {
        Fixture::with_args(tag, &["--allow-unsandboxed"])
    }

    /// Wait for the daemon to claim its name on the private bus.
    fn await_ready(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(conn) = self.connect() {
                let proxy = zbus::blocking::Proxy::new(
                    &conn,
                    fusebridge_proto::BUS_NAME,
                    fusebridge_proto::OBJECT_PATH,
                    fusebridge_proto::INTERFACE,
                );
                // A property anyone may read: every method asks who is
                // calling, and some fixtures refuse this test process.
                if let Ok(p) = proxy {
                    if p.get_property::<String>("Version").is_ok() {
                        return;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("daemon did not come up on the private bus");
    }

    fn connect(&self) -> zbus::Result<zbus::blocking::Connection> {
        zbus::blocking::connection::Builder::address(self.address.as_str())?.build()
    }

    fn proxy(&self) -> zbus::blocking::Proxy<'static> {
        let conn = self.connect().expect("cannot connect to the private bus");
        zbus::blocking::Proxy::new_owned(
            conn,
            fusebridge_proto::BUS_NAME,
            fusebridge_proto::OBJECT_PATH,
            fusebridge_proto::INTERFACE,
        )
        .expect("cannot build proxy")
    }

    /// Ask for a mount the way the shim does. On success the `/dev/fuse`
    /// descriptor is received and closed, leaving a dead-but-present mount.
    fn mount(&self, mountpoint: &Path, options: &[&str]) -> Result<(), String> {
        self.mount_str(&mountpoint.display().to_string(), options)
    }

    fn mount_str(&self, mountpoint: &str, options: &[&str]) -> Result<(), String> {
        let (ours, theirs) = socketpair();
        let opts: Vec<String> = options.iter().map(|s| s.to_string()).collect();
        let result = {
            // SAFETY: `theirs` stays open until it is closed below.
            let borrowed = unsafe { BorrowedFd::borrow_raw(theirs) };
            self.proxy()
                .call::<_, _, ()>(
                    "Mount",
                    &(&opts, mountpoint, zbus::zvariant::Fd::from(borrowed)),
                )
                .map_err(|e| error_text(&e))
        };
        // Our own copy must go, or the receive below would never see EOF.
        unsafe { libc::close(theirs) };

        // The daemon has dropped its copy by now, so this either yields the
        // descriptor or ends the stream at once.
        let received = recv_fd(ours);
        if let Some(fd) = received {
            self.served.lock().unwrap().push(fd);
        }
        unsafe { libc::close(ours) };

        // The contract that makes a misplaced mount worthless: a request that
        // was refused must never leave the application holding a descriptor.
        assert_eq!(
            received.is_some(),
            result.is_ok(),
            "a failed mount handed over a fuse descriptor anyway: {result:?}"
        );
        result
    }

    /// Mount the way an application asking for `auto_unmount` does: keep the
    /// `_FUSE_COMMFD` socket open afterwards, which is how libfuse lets the
    /// helper — here, the daemon — notice the application dying. Returns the
    /// application's end of that socket, still open.
    fn mount_holding_socket(&self, mountpoint: &Path, options: &[&str]) -> Result<RawFd, String> {
        let (ours, theirs) = socketpair();
        let opts: Vec<String> = options.iter().map(|s| s.to_string()).collect();
        let result = {
            // SAFETY: `theirs` stays open until it is closed below.
            let borrowed = unsafe { BorrowedFd::borrow_raw(theirs) };
            self.proxy()
                .call::<_, _, ()>(
                    "Mount",
                    &(
                        &opts,
                        mountpoint.display().to_string(),
                        zbus::zvariant::Fd::from(borrowed),
                    ),
                )
                .map_err(|e| error_text(&e))
        };
        unsafe { libc::close(theirs) };
        let received = recv_fd(ours);
        if let Some(fd) = received {
            self.served.lock().unwrap().push(fd);
        }
        assert_eq!(
            received.is_some(),
            result.is_ok(),
            "a failed mount handed over a fuse descriptor anyway: {result:?}"
        );
        match result {
            Ok(()) => Ok(ours),
            Err(e) => {
                unsafe { libc::close(ours) };
                Err(e)
            }
        }
    }

    /// Close the handed-over descriptors, the way an application stops
    /// serving before it unmounts. A FUSE mount whose server is still
    /// attached but answering nothing cannot be unmounted the ordinary way —
    /// the kernel calls it busy — and these mounts have no server at all.
    fn stop_serving(&self) {
        for fd in self.served.lock().unwrap().drain(..) {
            unsafe { libc::close(fd) };
        }
    }

    fn unmount(&self, mountpoint: &Path) -> Result<(), String> {
        self.stop_serving();
        self.proxy()
            .call::<_, _, ()>("Unmount", &(mountpoint.display().to_string(), false))
            .map_err(|e| error_text(&e))
    }

    /// What the daemon logged, for failure messages.
    fn journal(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }

    /// Call a method the way the Flatpak application `app_id` would, and
    /// return what `gdbus` printed, or its error. The call is made from
    /// inside a sandbox whose root holds a `.flatpak-info` naming that
    /// application — which is where the daemon looks, through the caller's
    /// `/proc/<pid>/root` — so the daemon sees a second application, not
    /// this test process. Check `sandbox_available` first.
    fn call_as_app(&self, app_id: &str, method: &str, args: &[&str]) -> Result<String, String> {
        let info = self.tmp.join(format!("{app_id}.flatpak-info"));
        std::fs::write(&info, format!("[Application]\nname={app_id}\n")).unwrap();
        let out = sandboxed()
            .arg("--ro-bind")
            .arg(&info)
            .arg("/.flatpak-info")
            .args(["--", "gdbus", "call", "--session", "--dest"])
            .arg(fusebridge_proto::BUS_NAME)
            .arg("--object-path")
            .arg(fusebridge_proto::OBJECT_PATH)
            .arg("--method")
            .arg(format!("{}.{method}", fusebridge_proto::INTERFACE))
            .args(args)
            .env("DBUS_SESSION_BUS_ADDRESS", &self.address)
            .env("LC_ALL", "C")
            .output()
            .expect("cannot run bwrap");
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    }

    fn mkdir(&self, rel: &str) -> PathBuf {
        let p = self.root.join(rel);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
        let _ = self.bus.kill();
        let _ = self.bus.wait();
        // Stop serving before unmounting: whatever survives the test must not
        // be able to block a process that wanders into it.
        for fd in self.served.lock().unwrap().drain(..) {
            unsafe { libc::close(fd) };
        }
        // Nothing may be left mounted under the scratch directory. One pass
        // is not always enough: a mount under another one's cover cannot be
        // reached by the helper until the cover is gone, and taking the
        // cover away does not take it along. So go round while it helps.
        let mut left = mounted_under(&self.tmp);
        while !left.is_empty() {
            for entry in &left {
                let _ = Command::new(FUSERMOUNT)
                    .args(["-u", "-z", "--"])
                    .arg(entry)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            let now = mounted_under(&self.tmp);
            if now.len() >= left.len() {
                break;
            }
            left = now;
        }
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

fn error_text(e: &zbus::Error) -> String {
    match e {
        zbus::Error::MethodError(name, Some(msg), _) => format!("{name}: {msg}"),
        other => other.to_string(),
    }
}

fn socketpair() -> (RawFd, RawFd) {
    let mut sv = [0 as RawFd; 2];
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) };
    assert_eq!(rc, 0, "socketpair failed");
    // A receive timeout keeps a broken protocol from hanging the suite.
    let tv = libc::timeval {
        tv_sec: 10,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            sv[0],
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            std::ptr::addr_of!(tv).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    (sv[0], sv[1])
}

/// The receiving half of the `_FUSE_COMMFD` protocol.
fn recv_fd(sock: RawFd) -> Option<RawFd> {
    unsafe {
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut control = [0u8; 64];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = control.len() as _;

        if libc::recvmsg(sock, &mut msg, 0) <= 0 {
            return None;
        }
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() || (*cmsg).cmsg_type != libc::SCM_RIGHTS {
            return None;
        }
        let mut fd: RawFd = -1;
        std::ptr::copy_nonoverlapping(libc::CMSG_DATA(cmsg).cast::<RawFd>(), &mut fd, 1);
        Some(fd)
    }
}

/// Mountpoints under `dir`, deepest first, from the live mount table.
///
/// Read as bytes: tests run side by side in one process, and one of them
/// deliberately puts a name that is not UTF-8 into the table. Read as text,
/// every other test would see no mounts at all while it does.
fn mounted_under(dir: &Path) -> Vec<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let Ok(content) = std::fs::read("/proc/self/mountinfo") else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = content
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            line.split(|&b| b == b' ')
                .nth(4)
                .map(|f| PathBuf::from(std::ffi::OsStr::from_bytes(&unescape(f))))
        })
        .filter(|p| p.starts_with(dir))
        .collect();
    found.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    found
}

fn unescape(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' {
            if let Some(&[a, b, c]) = s.get(i + 1..i + 4) {
                if [a, b, c].iter().all(|d| (b'0'..=b'7').contains(d)) {
                    let v =
                        u16::from(a - b'0') * 64 + u16::from(b - b'0') * 8 + u16::from(c - b'0');
                    if let Ok(v) = u8::try_from(v) {
                        out.push(v);
                        i += 4;
                        continue;
                    }
                }
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

fn is_mounted(path: &Path) -> bool {
    mounted_under(path).iter().any(|p| p == path)
}

// ---------------------------------------------------------------------------
// Policy refusals. These never reach fusermount3, so they need no FUSE.
// ---------------------------------------------------------------------------

#[test]
fn refuses_a_mountpoint_outside_the_allowed_root() {
    let fx = Fixture::new("outside");
    let outside = fx.tmp.join("elsewhere");
    std::fs::create_dir_all(&outside).unwrap();

    let err = fx.mount(&outside, &[]).unwrap_err();
    assert!(err.contains("outside the allowed mount roots"), "{err}");
    assert!(!is_mounted(&outside));
}

#[test]
fn refuses_the_allowed_root_itself() {
    let fx = Fixture::new("root-itself");
    let err = fx.mount(&fx.root.clone(), &[]).unwrap_err();
    assert!(err.contains("outside the allowed mount roots"), "{err}");
}

#[test]
fn refuses_a_non_empty_mountpoint() {
    let fx = Fixture::new("non-empty");
    let dir = fx.mkdir("drive");
    std::fs::write(dir.join("file"), "x").unwrap();

    let err = fx.mount(&dir, &[]).unwrap_err();
    assert!(err.contains("is not empty"), "{err}");
}

#[test]
fn refuses_a_symlink_that_leaves_the_root() {
    let fx = Fixture::new("symlink");
    let victim = fx.tmp.join("victim");
    std::fs::create_dir_all(&victim).unwrap();
    let link = fx.root.join("drive");
    std::os::unix::fs::symlink(&victim, &link).unwrap();

    let err = fx.mount(&link, &[]).unwrap_err();
    assert!(err.contains("outside the allowed mount roots"), "{err}");
    assert!(!is_mounted(&victim));
}

/// The shadowing attack in its dangerous form: the last component is a
/// genuine directory inside the root, and a *parent* component is the
/// symlink. fusermount3 alone only checks the last component.
#[test]
fn refuses_a_parent_symlink_that_leaves_the_root() {
    let fx = Fixture::new("parent-symlink");
    let victim = fx.tmp.join("victim");
    std::fs::create_dir_all(victim.join(".ssh")).unwrap();
    std::os::unix::fs::symlink(&victim, fx.root.join("a")).unwrap();

    let target = fx.root.join("a").join(".ssh");
    let err = fx.mount(&target, &[]).unwrap_err();
    assert!(err.contains("outside the allowed mount roots"), "{err}");
    assert!(!is_mounted(&victim.join(".ssh")));
}

#[test]
fn refuses_allow_other() {
    let fx = Fixture::new("allow-other");
    let dir = fx.mkdir("drive");

    let err = fx.mount(&dir, &["rw", "allow_other"]).unwrap_err();
    assert!(err.contains("allow_other"), "{err}");
    assert!(!is_mounted(&dir));
}

#[test]
fn refuses_a_caller_that_is_not_a_flatpak_app() {
    // No --allow-unsandboxed: the test process is not sandboxed.
    let fx = Fixture::with_args("unsandboxed", &[]);
    let dir = fx.mkdir("drive");

    let err = fx.mount(&dir, &[]).unwrap_err();
    assert!(err.contains("not a Flatpak application"), "{err}");

    // Nor may it look at what the applications have mounted.
    let err = fx
        .proxy()
        .call::<_, _, Vec<(String, String, String)>>("ListMounts", &())
        .map_err(|e| error_text(&e))
        .expect_err("a caller that may not mount may not list either");
    assert!(err.contains("not a Flatpak application"), "{err}");
}

// ---------------------------------------------------------------------------
// Tests that make real mounts.
// ---------------------------------------------------------------------------

#[test]
fn mounts_and_unmounts_a_clean_mountpoint() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("roundtrip");
    let dir = fx.mkdir("drive");

    fx.mount(&dir, &[]).expect("a clean mountpoint must mount");
    assert!(is_mounted(&dir), "the mount must be visible to the host");

    let listed: Vec<(String, String, String)> = fx
        .proxy()
        .call("ListMounts", &())
        .expect("ListMounts must work");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0, dir.display().to_string());

    fx.unmount(&dir).expect("its own mount must unmount");
    assert!(!is_mounted(&dir));
}

/// `auto_unmount` means what it says: the application goes away and the
/// mount goes with it, with nobody calling Unmount.
///
/// The helper cannot do this through the bridge — it would be watching the
/// daemon's socket rather than the application's — so the daemon takes the
/// option for itself and watches the application's own socket, which
/// libfuse keeps open precisely when this option was asked for.
#[test]
fn auto_unmount_removes_the_mount_when_the_application_dies() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("autounmount");
    let dir = fx.mkdir("drive");

    let app_socket = fx
        .mount_holding_socket(&dir, &["auto_unmount"])
        .expect("auto_unmount must be accepted, not refused");
    assert!(is_mounted(&dir), "the mount must be visible to the host");

    // Still there while the application lives: nothing has closed yet.
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        is_mounted(&dir),
        "the mount went away while the application was still alive\n{}",
        fx.journal()
    );

    // The application dies: it stops serving and its sockets close.
    fx.stop_serving();
    unsafe { libc::close(app_socket) };

    let deadline = Instant::now() + Duration::from_secs(10);
    while is_mounted(&dir) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !is_mounted(&dir),
        "the mount outlived the application despite auto_unmount\n{}",
        fx.journal()
    );

    // And the daemon has forgotten it, rather than leaving a record behind.
    let listed: Vec<(String, String, String)> = fx
        .proxy()
        .call("ListMounts", &())
        .expect("ListMounts must work");
    assert!(
        listed.is_empty(),
        "a removed mount is still listed: {listed:?}"
    );
}

/// `auto_unmount` says "take my mount down when I die", not "take down
/// whatever is standing at that path when I die". If our mount was removed
/// by other means and somebody else's took its place, the watcher must let
/// it be — the death of the application says nothing about a filesystem it
/// never owned.
#[test]
fn auto_unmount_does_not_take_a_mount_that_replaced_ours() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("autoreplace");
    let dir = fx.mkdir("drive");

    let app_socket = fx
        .mount_holding_socket(&dir, &["auto_unmount"])
        .expect("auto_unmount must be accepted");
    assert!(is_mounted(&dir));

    // Our mount goes away behind the daemon's back, and a stranger's takes
    // that place. The record now describes nothing.
    let st = Command::new(FUSERMOUNT)
        .args(["-u", "--"])
        .arg(&dir)
        .status()
        .expect("cannot run fusermount3");
    assert!(st.success(), "the direct unmount must succeed");
    mount_directly(&dir);
    assert!(is_mounted(&dir), "the stranger's mount must exist");

    // Now the application dies, which is what the watcher is waiting for.
    fx.stop_serving();
    unsafe { libc::close(app_socket) };
    std::thread::sleep(Duration::from_millis(1500));

    assert!(
        is_mounted(&dir),
        "auto_unmount removed a mount the daemon never made\njournal:\n{}",
        fx.journal()
    );
    assert!(
        fx.journal().contains("leaving it alone"),
        "the daemon should say why it did nothing\njournal:\n{}",
        fx.journal()
    );

    let _ = Command::new(FUSERMOUNT)
        .args(["-u", "-z", "--"])
        .arg(&dir)
        .status();
}

/// Without the option, the same socket closing must change nothing: an
/// application that merely finished handing over is not one that has died,
/// and unmounting there would be the bridge inventing a policy of its own.
#[test]
fn without_auto_unmount_a_closed_socket_leaves_the_mount_alone() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("noauto");
    let dir = fx.mkdir("drive");

    let app_socket = fx
        .mount_holding_socket(&dir, &[])
        .expect("a clean mountpoint must mount");
    unsafe { libc::close(app_socket) };

    std::thread::sleep(Duration::from_millis(500));
    assert!(
        is_mounted(&dir),
        "the mount was removed although auto_unmount was not asked for\n{}",
        fx.journal()
    );

    fx.unmount(&dir).expect("its own mount must unmount");
    assert!(!is_mounted(&dir));
}

/// `--require-pidfd` turns the pid fallback off. On a bus that does supply
/// pidfds — dbus >= 1.16, which is what this suite runs on — it must change
/// nothing at all, so that the strict setting is a safe thing to turn on.
/// The refusal it causes on an older bus cannot be exercised here: this
/// dbus always offers a pidfd, and pretending otherwise would test a mock.
#[test]
fn require_pidfd_matches_what_the_bus_can_do() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::with_args("strict", &["--allow-unsandboxed", "--require-pidfd"]);
    let dir = fx.mkdir("drive");
    let conn = fx.connect().expect("cannot reach the private bus");

    if bus_supplies_pidfd(&conn) {
        // A bus that can hand callers over as descriptors: strictness costs
        // the honest caller nothing.
        fx.mount(&dir, &[])
            .expect("a pinned caller must still be served under --require-pidfd");
        assert!(is_mounted(&dir));
        fx.unmount(&dir).expect("and must still be able to unmount");
        assert!(!is_mounted(&dir));
    } else {
        // dbus < 1.16. The flag exists to refuse here rather than fall back
        // to a pid, and refusing must be all it does: no mount left behind.
        let err = fx
            .mount(&dir, &[])
            .expect_err("--require-pidfd must refuse where the bus cannot supply one");
        assert!(
            err.contains("cannot identify callers by descriptor"),
            "the refusal must say why: {err}"
        );
        assert!(!is_mounted(&dir), "a refused request must leave no mount");
    }
}

/// Does this bus hand out caller pidfds at all? `ProcessFD` arrived in
/// dbus 1.16, and Debian 12 and Ubuntu 24.04 LTS still ship 1.14.10 — so
/// what `--require-pidfd` is supposed to do depends on where the test runs,
/// and the test asks instead of assuming. Both answers are checked; neither
/// is a reason to skip.
fn bus_supplies_pidfd(conn: &zbus::blocking::Connection) -> bool {
    let Ok(dbus) = zbus::blocking::fdo::DBusProxy::new(conn) else {
        return false;
    };
    let Some(me) = conn.unique_name() else {
        return false;
    };
    dbus.get_connection_credentials(zbus::names::BusName::from(me.as_ref()))
        .map(|creds| creds.process_fd().is_some())
        .unwrap_or(false)
}

/// A mount the daemon did not create is none of its business, even for a
/// caller it would otherwise trust.
/// One application's mounts are its own business: another one is not shown
/// them, and cannot take them down. The other application here is played by
/// a sandbox whose `.flatpak-info` names it, which is all the daemon goes by.
#[test]
fn another_application_neither_sees_nor_unmounts_a_mount() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    if !sandbox_available() {
        eprintln!("skipping: bwrap with user namespaces, or gdbus, is unavailable");
        return;
    }
    let fx = Fixture::new("other-app");
    let dir = fx.mkdir("drive");
    fx.mount(&dir, &[]).expect("the mount must succeed");
    let path = dir.display().to_string();

    // The owner sees it, with what it is.
    let own: Vec<(String, String, String)> = fx
        .proxy()
        .call("ListMounts", &())
        .expect("ListMounts must work");
    assert_eq!(own.len(), 1, "{own:?}");
    assert_eq!(own[0].0, path);
    assert!(own[0].1.starts_with("fuse"), "{own:?}");

    // The other application is answered, and shown nothing.
    let theirs = fx
        .call_as_app("org.example.Other", "ListMounts", &[])
        .expect("another application may list its own mounts");
    assert!(
        !theirs.contains(&path),
        "another application was shown this one's mount: {theirs}"
    );
    assert!(theirs.contains("[]"), "unexpected listing: {theirs}");

    // Nor can it take the mount away.
    let err = fx
        .call_as_app("org.example.Other", "Unmount", &[&path, "false"])
        .expect_err("another application must not unmount it");
    assert!(err.contains("belongs to a different application"), "{err}");
    assert!(
        is_mounted(&dir),
        "the mount was taken away by another application"
    );
    let journal = fx.journal();
    assert!(
        journal.contains("DENY unmount app=org.example.Other"),
        "the daemon did not see the second application as itself:\n{journal}"
    );
}

#[test]
fn refuses_to_unmount_a_mount_it_did_not_create() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("foreign");
    let dir = fx.mkdir("foreign");
    mount_directly(&dir);
    assert!(is_mounted(&dir), "the direct mount must exist");

    let err = fx.unmount(&dir).unwrap_err();
    assert!(err.contains("was not mounted through this daemon"), "{err}");
    assert!(is_mounted(&dir), "the refusal must leave it mounted");

    let _ = Command::new(FUSERMOUNT)
        .args(["-u", "-z", "--"])
        .arg(&dir)
        .status();
}

/// The registry is keyed by path, and a path outlives the mount that sat on
/// it. If the daemon's own mount is removed by other means and somebody
/// else's takes that place, the record describes nothing any more — and
/// acting on it would unmount a stranger's filesystem, which is the very
/// thing the daemon refuses to do for a path it has no record of.
///
/// The kernel makes this easy to get wrong: measured on 6.18, the mount id
/// and the FUSE connection number are both handed straight back to the next
/// mount at the same path, so recognising the replacement takes the
/// non-recycled id from statx.
#[test]
fn a_replacement_mount_is_not_unmounted_on_a_stale_record() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("stale");
    let dir = fx.mkdir("stale");
    fx.mount(&dir, &[]).expect("the daemon's own mount");

    // Behind the daemon's back, the way anybody with a terminal can.
    let st = Command::new(FUSERMOUNT)
        .args(["-u", "--"])
        .arg(&dir)
        .status()
        .expect("cannot run fusermount3");
    assert!(st.success(), "the direct unmount must succeed");
    assert!(!is_mounted(&dir), "the daemon's mount must be gone");

    mount_directly(&dir);
    assert!(is_mounted(&dir), "the stranger's mount must exist");

    let err = fx.unmount(&dir).unwrap_err();
    assert!(
        err.contains("no longer holds the mount"),
        "expected a refusal naming the replacement, got: {err}\njournal:\n{}",
        fx.journal()
    );
    assert!(
        is_mounted(&dir),
        "the refusal must leave the stranger's mount standing"
    );

    let _ = Command::new(FUSERMOUNT)
        .args(["-u", "-z", "--"])
        .arg(&dir)
        .status();
}

/// One application must not be able to spend the session's whole allowance.
#[test]
fn enforces_the_per_application_limit() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::with_args(
        "perapp",
        &[
            "--allow-unsandboxed",
            "--max-mounts",
            "16",
            "--max-mounts-per-app",
            "2",
        ],
    );
    let a = fx.mkdir("a");
    let b = fx.mkdir("b");
    let c = fx.mkdir("c");

    fx.mount(&a, &[]).expect("first mount");
    fx.mount(&b, &[]).expect("second mount");
    let err = fx.mount(&c, &[]).unwrap_err();
    assert!(
        err.contains("this application has reached its limit of 2"),
        "the refusal must be the per-application one, not the session one: {err}"
    );
    assert!(!is_mounted(&c), "the refused mount must not exist");

    fx.unmount(&a)
        .unwrap_or_else(|e| panic!("unmount a: {e}\ndaemon journal:\n{}", fx.journal()));
    fx.mount(&c, &[])
        .unwrap_or_else(|e| panic!("a freed slot must be reusable: {e}"));
    fx.unmount(&b).unwrap();
    fx.unmount(&c).unwrap();
}

#[test]
fn enforces_the_mount_limit() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::with_args("limit", &["--allow-unsandboxed", "--max-mounts", "2"]);
    let a = fx.mkdir("a");
    let b = fx.mkdir("b");
    let c = fx.mkdir("c");

    fx.mount(&a, &[]).expect("first mount");
    fx.mount(&b, &[]).expect("second mount");
    let err = fx.mount(&c, &[]).unwrap_err();
    assert!(err.contains("limit of 2 live mounts"), "{err}");
    assert!(!is_mounted(&c));

    fx.unmount(&a)
        .unwrap_or_else(|e| panic!("unmount a: {e}\ndaemon journal:\n{}", fx.journal()));
    fx.mount(&c, &[])
        .unwrap_or_else(|e| panic!("a freed slot must be reusable: {e}"));
    fx.unmount(&b).unwrap_or_else(|e| {
        panic!(
            "unmount b: {e}\nstill mounted: {}\ndaemon journal:\n{}",
            is_mounted(&b),
            fx.journal()
        )
    });
    fx.unmount(&c)
        .unwrap_or_else(|e| panic!("unmount c: {e}\ndaemon journal:\n{}", fx.journal()));
}

/// A name that is not UTF-8 anywhere in the mount table must not stop the
/// daemon serving anyone.
///
/// The kernel writes such a name into mountinfo as raw bytes, and an
/// application needs no privilege to produce one: the directory a mount sits
/// on cannot be renamed, but its parent can, and the mount travels with it.
/// The daemon used to read the table as a string, so from that moment every
/// request from every application failed with "cannot read mountinfo".
#[test]
fn a_name_that_is_not_utf8_in_the_mount_table_does_not_stop_the_daemon() {
    use std::os::unix::ffi::OsStrExt;
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("non-utf8");
    let first = fx.mkdir("p/m");
    fx.mount(&first, &[]).expect("the first mount");

    let parent = fx.root.join("p");
    let renamed = fx.root.join(std::ffi::OsStr::from_bytes(b"\xff"));
    std::fs::rename(&parent, &renamed).expect("the parent of a mountpoint can be renamed");
    assert!(
        is_mounted(&renamed.join("m")),
        "the mount must have travelled with its parent"
    );

    let second = fx.mkdir("second");
    let result = fx.mount(&second, &[]);
    // Put the name back before asserting anything: this mount table is the
    // host's, shared with every other test and program.
    std::fs::rename(&renamed, &parent).expect("rename back");

    result.unwrap_or_else(|e| {
        panic!(
            "another mount must still work: {e}\ndaemon journal:\n{}",
            fx.journal()
        )
    });
    assert!(is_mounted(&second));
    fx.unmount(&second)
        .unwrap_or_else(|e| panic!("unmount: {e}\ndaemon journal:\n{}", fx.journal()));
}

/// Moving a mount must not take it off the books.
///
/// The directory a mount sits on cannot be renamed, but its parent can, and
/// the mount travels with it. The daemon used to look its records up by the
/// path they were made at, so a moved mount looked gone: the record was
/// dropped, the application's ration freed, and the mount — still alive —
/// could no longer be unmounted through the daemon. Repeated, that is as
/// many mounts as the application likes.
#[test]
fn moving_a_mount_does_not_free_its_place_in_the_ration() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::with_args(
        "moved",
        &[
            "--allow-unsandboxed",
            "--max-mounts",
            "16",
            "--max-mounts-per-app",
            "2",
        ],
    );
    let first = fx.mkdir("p/m");
    fx.mount(&first, &[]).expect("the first mount");
    let moved = fx.root.join("q/m");
    std::fs::rename(fx.root.join("p"), fx.root.join("q"))
        .expect("the parent of a mountpoint can be renamed");
    assert!(is_mounted(&moved), "the mount must have travelled");

    let second = fx.mkdir("second");
    fx.mount(&second, &[]).expect("the second mount");
    let third = fx.mkdir("third");
    let refused = fx.mount(&third, &[]);
    let still_listed: Vec<(String, String, String)> = fx
        .proxy()
        .call("ListMounts", &())
        .expect("ListMounts must work");
    let freed = fx.unmount(&moved);
    // Remove whatever got through before asserting, so a failure here does
    // not leave live mounts for the fixture to find.
    if refused.is_ok() {
        let _ = fx.unmount(&third);
    }

    let err = refused.expect_err(&format!(
        "a moved mount must still count against the application\njournal:\n{}",
        fx.journal()
    ));
    assert!(
        err.contains("this application has reached its limit of 2"),
        "the refusal must be the per-application one: {err}"
    );
    assert!(
        still_listed
            .iter()
            .any(|(mp, ..)| Path::new(mp) == moved.as_path()),
        "the moved mount must be listed where it now is: {still_listed:?}"
    );
    freed.unwrap_or_else(|e| {
        panic!(
            "the application must still be able to unmount its moved mount: {e}\njournal:\n{}",
            fx.journal()
        )
    });
    assert!(!is_mounted(&moved), "the moved mount must be gone");
    fx.unmount(&second).unwrap();
}

/// A mount moved out of the roots altogether is still the application's
/// mount and still counts; it just cannot be unmounted through the daemon by
/// a path the daemon would refuse for anything else.
#[test]
fn a_mount_moved_out_of_the_roots_still_counts() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::with_args(
        "movedout",
        &[
            "--allow-unsandboxed",
            "--max-mounts",
            "16",
            "--max-mounts-per-app",
            "1",
        ],
    );
    let dir = fx.mkdir("p/m");
    fx.mount(&dir, &[]).expect("the first mount");
    let outside = fx.tmp.join("out");
    std::fs::rename(fx.root.join("p"), &outside).expect("move the parent out of the root");
    let moved = outside.join("m");
    assert!(is_mounted(&moved), "the mount must have travelled");

    let other = fx.mkdir("other");
    let refused = fx.mount(&other, &[]);
    let unmount = fx.unmount(&moved);
    if refused.is_ok() {
        let _ = fx.unmount(&other);
    }

    let err = refused.expect_err("a mount moved out of the roots must still count");
    assert!(err.contains("reached its limit of 1"), "{err}");
    let err = unmount.expect_err("a path outside the roots must be refused");
    assert!(err.contains("outside the allowed mount roots"), "{err}");
    assert!(is_mounted(&moved), "the refusal must leave the mount alone");
    // Fixture cleanup removes it: it is under the scratch directory.
}

/// `auto_unmount` must follow the mount too: the application that moved it
/// and then died still asked for it to go.
#[test]
fn auto_unmount_finds_a_mount_that_was_moved() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("automoved");
    let dir = fx.mkdir("p/m");
    let app_socket = fx
        .mount_holding_socket(&dir, &["auto_unmount"])
        .expect("auto_unmount must be accepted");
    let moved = fx.root.join("q/m");
    std::fs::rename(fx.root.join("p"), fx.root.join("q")).expect("rename the parent");
    assert!(is_mounted(&moved), "the mount must have travelled");

    fx.stop_serving();
    unsafe { libc::close(app_socket) };

    let deadline = Instant::now() + Duration::from_secs(10);
    while is_mounted(&moved) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !is_mounted(&moved),
        "the moved mount outlived the application despite auto_unmount\n{}",
        fx.journal()
    );
}

/// An application can die the instant it has its descriptor, before the
/// daemon has even answered the call. That is the moment the daemon is
/// still writing the mount down, and the watcher it has just started must
/// not find the record missing and conclude that somebody else already
/// took the mount away. One round proves little — the window is a few
/// microseconds, and before the fix about one round in forty fell into it —
/// so the test runs enough to fail on that code almost every time.
#[test]
fn auto_unmount_holds_for_an_application_that_dies_at_once() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    const ROUNDS: usize = 200;
    let fx = Fixture::new("autodiesatonce");
    let proxy = fx.proxy();
    let opts = vec!["auto_unmount".to_string()];

    for round in 0..ROUNDS {
        let dir = fx.mkdir(&format!("drive{round}"));
        let (ours, theirs) = socketpair();
        // The application: take the descriptor, then die — close the
        // descriptor and its end of the socket — without waiting for the
        // answer to its call.
        let app = std::thread::spawn(move || {
            if let Some(fd) = recv_fd(ours) {
                unsafe { libc::close(fd) };
            }
            unsafe { libc::close(ours) };
        });
        let result = {
            // SAFETY: `theirs` stays open until it is closed below.
            let borrowed = unsafe { BorrowedFd::borrow_raw(theirs) };
            proxy
                .call::<_, _, ()>(
                    "Mount",
                    &(
                        &opts,
                        dir.display().to_string(),
                        zbus::zvariant::Fd::from(borrowed),
                    ),
                )
                .map_err(|e| error_text(&e))
        };
        unsafe { libc::close(theirs) };
        app.join().unwrap();
        result.unwrap_or_else(|e| panic!("round {round}: the mount was refused: {e}"));

        let deadline = Instant::now() + Duration::from_secs(5);
        while is_mounted(&dir) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !is_mounted(&dir),
            "round {round}: the mount outlived an application that died at once, \
             despite auto_unmount\n{}",
            fx.journal()
        );
    }

    let listed: Vec<(String, String, String)> =
        proxy.call("ListMounts", &()).expect("ListMounts must work");
    assert!(
        listed.is_empty(),
        "removed mounts are still listed: {listed:?}"
    );
}

/// Atomically swap two directory entries, whatever their types.
/// This is how a real attacker swaps a directory for a symlink: the path
/// is never missing, so there is no window in which the request simply
/// fails and gives the game away.
fn exchange(a: &Path, b: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    const RENAME_EXCHANGE: libc::c_uint = 1 << 1;

    let ca = CString::new(a.as_os_str().as_bytes()).unwrap();
    let cb = CString::new(b.as_os_str().as_bytes()).unwrap();
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            ca.as_ptr(),
            libc::AT_FDCWD,
            cb.as_ptr(),
            RENAME_EXCHANGE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// The TOCTOU race: the caller swaps a parent component between the moment
/// the daemon approves the mountpoint and the moment the mount happens.
///
/// The attacker is deliberately well tuned — the path spends most of its
/// time as a symlink to the victim and only a short window as the genuine
/// directory, so a request that passes the check is very likely to meet
/// the symlink afterwards. Against a daemon that hands `fusermount3` a
/// *path* this succeeds and the mount lands outside the allowed root
/// (that is how the hole was found). Against one that hands it the
/// approved *descriptor*, the swap changes nothing.
#[test]
fn a_component_swap_cannot_redirect_the_mount() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("toctou");
    let victim = fx.tmp.join("victim");
    std::fs::create_dir_all(victim.join(".ssh")).unwrap();
    std::fs::write(victim.join(".ssh").join("id_ed25519"), "PRIVATE KEY").unwrap();

    // `a` is the genuine directory, `spare` the symlink to the victim;
    // exchanging them flips which one the mount path leads through.
    let parent = fx.root.join("a");
    let spare = fx.root.join("spare");
    std::fs::create_dir_all(parent.join(".ssh")).unwrap();
    std::os::unix::fs::symlink(&victim, &spare).unwrap();
    let target = parent.join(".ssh");

    let stop = Arc::new(AtomicBool::new(false));
    let swapper = {
        let stop = Arc::clone(&stop);
        let (parent, spare) = (parent.clone(), spare.clone());
        std::thread::spawn(move || {
            let mut genuine = true;
            while !stop.load(Ordering::Relaxed) {
                if exchange(&parent, &spare).is_ok() {
                    genuine = !genuine;
                }
                // Genuine only briefly, symlink for most of the cycle.
                std::thread::sleep(if genuine {
                    Duration::from_micros(150)
                } else {
                    Duration::from_micros(1200)
                });
            }
            // Leave the genuine directory in place for cleanup.
            if !genuine {
                let _ = exchange(&parent, &spare);
            }
        })
    };

    let mut escapes = Vec::new();
    // How often the attacker actually won the race to the check — without
    // this the test would also pass against a daemon that simply refuses
    // everything, which proves nothing about the race.
    let mut past_the_check = 0;
    for _ in 0..120 {
        let outcome = fx.mount(&target, &[]);
        if outcome.is_ok()
            || !outcome
                .as_ref()
                .unwrap_err()
                .contains("outside the allowed mount roots")
        {
            past_the_check += 1;
        }
        for m in mounted_under(&fx.tmp) {
            if !m.starts_with(&fx.root) {
                escapes.push(m.clone());
                let _ = Command::new(FUSERMOUNT)
                    .args(["-u", "-z", "--"])
                    .arg(&m)
                    .status();
            }
        }
        if outcome.is_ok() {
            let _ = fx.unmount(&target);
            for m in mounted_under(&fx.root) {
                let _ = Command::new(FUSERMOUNT)
                    .args(["-u", "-z", "--"])
                    .arg(&m)
                    .status();
            }
        }
    }

    stop.store(true, Ordering::Relaxed);
    swapper.join().unwrap();
    assert!(
        escapes.is_empty(),
        "the mount escaped the allowed root onto {escapes:?}\ndaemon journal:\n{}",
        fx.journal()
    );
    assert!(
        past_the_check > 0,
        "the attacker never got past the mountpoint check, so the race was never tested"
    );
}

/// The daemon's `fusermount3` helpers that are running right now: the ones
/// mounting, or the ones unmounting (`-u`).
fn helpers_of(daemon: u32, unmounting: bool) -> Vec<i32> {
    let mut helpers = Vec::new();
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{daemon}/task")) else {
        return helpers;
    };
    for task in tasks.flatten() {
        let Ok(children) = std::fs::read_to_string(task.path().join("children")) else {
            continue;
        };
        for pid in children
            .split_whitespace()
            .filter_map(|p| p.parse::<i32>().ok())
        {
            let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            if comm.trim() != "fusermount3" {
                continue;
            }
            // Empty for a moment in the middle of exec, after the name has
            // changed: look again on the next pass rather than guess.
            let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            if cmdline.is_empty()
                || cmdline.split(|b| *b == 0).any(|arg| arg == b"-u") != unmounting
            {
                continue;
            }
            helpers.push(pid);
        }
    }
    helpers
}

/// Stops the daemon's mount helpers as they appear, so a test can decide
/// when each one gets to go on. `fusermount3` is setuid, but its real uid is
/// the session user's, and that is what the kernel checks for a signal.
///
/// Each helper is stopped at most once: a helper that has been let go is
/// never caught again, whatever the arming says by then.
struct Freezer {
    state: Arc<std::sync::Mutex<FreezerState>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[derive(Default)]
struct FreezerState {
    armed: bool,
    seen: std::collections::HashSet<i32>,
    stopped: Vec<i32>,
}

impl Freezer {
    /// Catches the helpers that mount, and lets the ones that unmount run.
    fn new(daemon: u32) -> Freezer {
        Freezer::catching(daemon, false)
    }

    /// Catches the helpers that unmount instead.
    fn unmounting(daemon: u32) -> Freezer {
        Freezer::catching(daemon, true)
    }

    fn catching(daemon: u32, unmounting: bool) -> Freezer {
        let state = Arc::new(std::sync::Mutex::new(FreezerState {
            armed: true,
            ..FreezerState::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (state, stop) = (Arc::clone(&state), Arc::clone(&stop));
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    {
                        // Held across the check and the signal, so arming
                        // and thawing never interleave with a catch.
                        let mut state = state.lock().unwrap();
                        if state.armed {
                            for pid in helpers_of(daemon, unmounting) {
                                if state.seen.insert(pid) {
                                    unsafe { libc::kill(pid, libc::SIGSTOP) };
                                    state.stopped.push(pid);
                                }
                            }
                        }
                    }
                    std::thread::yield_now();
                }
            })
        };
        Freezer {
            state,
            stop,
            thread: Some(thread),
        }
    }

    /// The helpers caught so far and not yet let go.
    fn stopped(&self) -> Vec<i32> {
        self.state.lock().unwrap().stopped.clone()
    }

    fn arm(&self, on: bool) {
        self.state.lock().unwrap().armed = on;
    }

    /// Let every stopped helper go on.
    fn thaw(&self) {
        for pid in self.state.lock().unwrap().stopped.drain(..) {
            unsafe { libc::kill(pid, libc::SIGCONT) };
        }
    }
}

impl Drop for Freezer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.thaw();
    }
}

/// Whether a process has exited (gone, or a zombie nobody has reaped yet).
fn has_exited(pid: i32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        Ok(stat) => stat
            .rsplit_once(')')
            .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
    }
}

/// While the daemon holds the `/dev/fuse` descriptor of a mount that went
/// astray, it may start helpers for other requests. If those inherit the
/// descriptor, letting go of it no longer disconnects the stray mount, the
/// daemon cannot tell the mount is its own, and leaves it standing.
///
/// The same goes for the application's own `_FUSE_COMMFD` socket, which
/// arrives over D-Bus: a helper holding a copy keeps a refused application
/// waiting for the end of the stream that tells it so.
///
/// Nothing here is left to a race. The test stops the helper of the first
/// request and renames the directory above the mountpoint, so the mount is
/// certain to land away from the approved path. Then, in the half second the
/// daemon spends holding the descriptor and asking that mount whether it is
/// alive, it sends a dozen ordinary requests and stops their helpers too, so
/// whatever they inherited stays open for as long as the daemon looks.
#[test]
fn a_concurrent_helper_cannot_keep_a_stray_mount_alive() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("inherit");
    let daemon = fx.daemon.id();
    let mut exercised = false;

    for attempt in 0..5 {
        let parent = fx.mkdir(&format!("a{attempt}"));
        let moved = fx.root.join(format!("moved{attempt}"));
        let target = parent.join("m");
        std::fs::create_dir(&target).unwrap();
        let others: Vec<PathBuf> = (0..12)
            .map(|i| fx.mkdir(&format!("other{attempt}-{i}")))
            .collect();

        let freezer = Freezer::new(daemon);
        let (fx, target, parent, moved, freezer_ref) = (&fx, &target, &parent, &moved, &freezer);
        let caught = std::thread::scope(|scope| {
            let freezer = freezer_ref;
            let started = Instant::now();
            let stray = scope.spawn(move || fx.mount(target, &[]));

            // Wait for its helper and hold it before it mounts.
            let helper = loop {
                if let Some(&pid) = freezer.stopped().first() {
                    break Some(pid);
                }
                if stray.is_finished() {
                    break None;
                }
                std::thread::sleep(Duration::from_micros(200));
            };
            freezer.arm(false);
            let Some(helper) = helper else {
                // Done before it could be caught, which a loaded machine
                // allows: the mount went where it was asked to.
                if stray.join().unwrap().is_ok() {
                    let _ = fx.unmount(target);
                }
                return false;
            };
            std::fs::rename(parent, moved).unwrap();
            freezer.thaw();
            while !has_exited(helper) {
                std::thread::sleep(Duration::from_millis(1));
            }

            // The daemon now waits out its grace period (1 s), takes the
            // descriptor, and spends up to half a second asking the stray
            // mount for a sign of life. Requests sent in that stretch fork
            // helpers while the descriptor is held.
            freezer.arm(true);
            std::thread::sleep(Duration::from_millis(950));
            let requests: Vec<_> = others
                .iter()
                .map(|dir| {
                    let handle = scope.spawn(move || fx.mount(dir, &[]));
                    std::thread::sleep(Duration::from_millis(40));
                    handle
                })
                .collect();

            let outcome = stray.join().unwrap();
            let waited = started.elapsed();
            freezer.arm(false);
            freezer.thaw();
            assert!(outcome.is_err(), "a mount that moved away must be refused");
            // The refused application learns it from end-of-file on its own
            // socket, as libfuse does. A copy of that socket in another
            // request's helper keeps the end from coming until the receive
            // gives up (10 s here). The daemon's own part takes about 1.6 s.
            assert!(
                waited < Duration::from_secs(6),
                "the refused application waited {waited:?} for its socket to close"
            );
            for request in requests {
                let _ = request.join();
            }
            true
        });
        drop(freezer);
        if !caught {
            continue;
        }

        // Proof that a mount did go astray: either the daemon removed it, or
        // it is still there. A helper caught after it had already resolved
        // the old path fails to mount at all, and then nothing was tested.
        let journal = fx.journal();
        let stray_path = moved.join("m");
        let removed = journal.contains(&format!(
            "removing a mount that landed outside the approved directory: '{}'",
            stray_path.display()
        ));
        let left: Vec<PathBuf> = mounted_under(&fx.root)
            .into_iter()
            .filter(|m| m.starts_with(moved))
            .collect();
        if !removed && left.is_empty() {
            continue;
        }
        exercised = true;
        assert!(
            left.is_empty(),
            "the stray mount was left standing at {left:?}\ndaemon journal:\n{journal}"
        );
        break;
    }
    assert!(
        exercised,
        "the mount never went astray, so nothing was tested"
    );
}

/// An application can stop answering on a filesystem it serves and then ask
/// for a mount inside it. Resolving that path blocks in the kernel forever,
/// so a daemon that resolved it in its only thread would never serve anyone
/// again. It must give up and carry on.
#[test]
fn an_unresponsive_filesystem_cannot_wedge_the_daemon() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("wedge");
    let hung = fx.mkdir("hung");
    let after = fx.mkdir("after");

    // The fixture holds the descriptor and answers nothing: from here on
    // any path through this mount hangs.
    fx.mount(&hung, &[]).expect("the bait must mount");
    assert!(is_mounted(&hung));

    // On a regression this call never returns at all, so it is made from a
    // thread the test can stop waiting for — a failure beats a hung suite.
    let bait = hung.join("inside");
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let _ = sender.send(fx.mount(&bait, &[]));
        });
        match receiver.recv_timeout(Duration::from_secs(30)) {
            Ok(outcome) => {
                let err = outcome.expect_err("a path into a dead filesystem must not mount");
                assert!(err.contains("not responding"), "{err}");
            }
            Err(_) => panic!("the daemon never gave up on an unresponsive filesystem"),
        }
    });

    // Still serving everyone else.
    fx.mount(&after, &[]).expect("the daemon must still work");
    assert!(is_mounted(&after));
}

/// One application waiting on a filesystem that will never answer must not
/// be able to keep another application waiting with it.
#[test]
fn a_stuck_request_does_not_hold_up_another_application() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("parallel");
    let hung = fx.mkdir("hung");
    let quick = fx.mkdir("quick");
    fx.mount(&hung, &[]).expect("the bait must mount");

    let bait = hung.join("inside");
    std::thread::scope(|scope| {
        let stuck = scope.spawn(|| fx.mount(&bait, &[]));
        // Let the first request get well into its wait before asking.
        std::thread::sleep(Duration::from_millis(300));

        let started = Instant::now();
        fx.mount(&quick, &[])
            .expect("the second application must be served");
        let waited = started.elapsed();
        assert!(
            waited < Duration::from_secs(3),
            "waited {waited:?} to be served while another request was stuck"
        );
        assert!(is_mounted(&quick));

        let _ = stuck.join();
    });
}

/// Make a call from a thread of its own and hand back where its answer will
/// arrive. On a regression the call may never return; the thread is not
/// joined, so the test can still fail instead of hanging, and it ends when
/// the fixture's bus goes away.
fn call_in_background(
    fx: &Fixture,
    method: &'static str,
    args: (String, bool),
) -> std::sync::mpsc::Receiver<Result<(), String>> {
    let proxy = fx.proxy();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let outcome = proxy
            .call::<_, _, ()>(method, &args)
            .map_err(|e| error_text(&e));
        let _ = sender.send(outcome);
    });
    receiver
}

/// The unmount side of the same attack. Naming a path through a mount that
/// does not answer used to send the daemon into the kernel to resolve it,
/// for good — one worker thread lost per request, until the pool ran out.
/// The daemon resolves nothing on unmount now, so the request is answered,
/// and refused, at once.
#[test]
fn an_unmount_through_an_unresponsive_mount_is_answered_at_once() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("unmount-wedge");
    let hung = fx.mkdir("hung");
    let after = fx.mkdir("after");
    fx.mount(&hung, &[]).expect("the bait must mount");

    let started = Instant::now();
    let bait = hung.join("inside").display().to_string();
    let answer = call_in_background(&fx, "Unmount", (bait, false));
    match answer.recv_timeout(Duration::from_secs(5)) {
        Ok(outcome) => {
            let err = outcome.expect_err("nothing was mounted there");
            assert!(err.contains("was not mounted through this daemon"), "{err}");
        }
        Err(_) => panic!(
            "an unmount naming a path through an unresponsive mount was not answered in {:?}",
            started.elapsed()
        ),
    }

    fx.mount(&after, &[]).expect("the daemon must still work");
    assert!(is_mounted(&after));
}

/// `fusermount3 -u` runs without the registry lock. While one application's
/// unmount is under way — held here by stopping its helper — another
/// application's mount goes through, and a second unmount of the same mount
/// is told so instead of waiting.
#[test]
fn an_unmount_under_way_does_not_hold_up_anyone_else() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("unmount-busy");
    let daemon = fx.daemon.id();

    for attempt in 0..5 {
        let first = fx.mkdir(&format!("first{attempt}"));
        let second = fx.mkdir(&format!("second{attempt}"));
        fx.mount(&first, &[]).expect("the first mount must succeed");
        // A mount still being served is busy to the kernel; let it go so
        // the unmount can succeed once its helper is released.
        fx.stop_serving();

        let freezer = Freezer::unmounting(daemon);
        let unmounted = call_in_background(&fx, "Unmount", (first.display().to_string(), false));
        let deadline = Instant::now() + Duration::from_secs(5);
        while freezer.stopped().is_empty() {
            assert!(
                Instant::now() < deadline,
                "the unmount never ran its helper"
            );
            std::thread::sleep(Duration::from_micros(200));
        }
        freezer.arm(false);

        let started = Instant::now();
        let (mounted, waited, refused) = std::thread::scope(|scope| {
            let other = scope.spawn(|| fx.mount(&second, &[]));
            while !other.is_finished() && started.elapsed() < Duration::from_secs(3) {
                std::thread::sleep(Duration::from_millis(5));
            }
            let waited = started.elapsed();
            let in_time = other.is_finished();
            // On a regression the lock is held for as long as the helper
            // is: let it go, so the test fails instead of hanging.
            if !in_time {
                freezer.thaw();
            }
            let mounted = other.join().unwrap();
            assert!(
                in_time,
                "a mount waited {waited:?} behind another application's unmount\n{}",
                fx.journal()
            );
            let again = fx
                .proxy()
                .call::<_, _, ()>("Unmount", &(first.display().to_string(), false))
                .map_err(|e| error_text(&e));
            (mounted, waited, again)
        });

        // Only proof if the first unmount really was still waiting on its
        // helper the whole time: a helper caught as it was leaving tested
        // nothing, so try again.
        let still_waiting = matches!(
            unmounted.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        );
        freezer.thaw();
        drop(freezer);
        let first_outcome = unmounted
            .recv_timeout(Duration::from_secs(15))
            .expect("the first unmount never finished");
        if !still_waiting {
            continue;
        }

        mounted.expect("the other mount must succeed");
        assert!(waited < Duration::from_secs(3));
        let err = refused.expect_err("a second unmount of the same mount must be refused");
        assert!(err.contains("already being unmounted"), "{err}");
        first_outcome.expect("the first unmount must succeed once its helper goes on");
        assert!(!is_mounted(&first), "the first mount is still there");
        return;
    }
    panic!("the unmount helper was never caught while it ran, so nothing was tested");
}

/// `fusermount3` mounts over a directory that is not empty. So a mount of
/// the daemon's can end up under somebody's later mount on the directory
/// above it, and a path to it then leads through that one. If that cover
/// stops answering, every walk of the path stops with it — and the daemon
/// examines its mounts with the registry locked, on every request. It must
/// examine them from where they sit, not by walking there from the root.
#[test]
fn a_mount_covered_by_an_unresponsive_one_does_not_wedge_the_daemon() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("cover");
    let above = fx.mkdir("above");
    let covered = above.join("m");
    std::fs::create_dir(&covered).unwrap();
    let after = fx.mkdir("after");
    fx.mount(&covered, &[])
        .expect("the mount to be covered must succeed");

    // Not through the daemon, which refuses a directory that is not empty;
    // the helper itself does not. Held and never served: a walk into it
    // waits for an answer that does not come.
    let _cover = serve_directly(&above);
    let tops = mounted_under(&fx.root);
    assert!(
        tops.contains(&above),
        "the cover did not mount, so nothing is tested: {tops:?}"
    );

    // Every request looks over the daemon's records, this one among them.
    let started = Instant::now();
    let listing = {
        let proxy = fx.proxy();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(
                proxy
                    .call::<_, _, Vec<(String, String, String)>>("ListMounts", &())
                    .map_err(|e| error_text(&e)),
            );
        });
        receiver
    };
    match listing.recv_timeout(Duration::from_secs(5)) {
        Ok(listed) => {
            let listed = listed.expect("the listing must succeed");
            assert!(
                listed.iter().any(|(p, ..)| Path::new(p) == covered),
                "the covered mount is still the daemon's and must still be listed: {listed:?}"
            );
        }
        Err(_) => panic!(
            "the daemon stopped answering once one of its mounts was covered ({:?})",
            started.elapsed()
        ),
    }
    fx.mount(&after, &[]).expect("the daemon must still work");
}

#[test]
fn several_applications_can_mount_at_once() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("concurrent");
    let dirs: Vec<PathBuf> = (0..4).map(|i| fx.mkdir(&format!("d{i}"))).collect();

    let fx = &fx;
    std::thread::scope(|scope| {
        let attempts: Vec<_> = dirs
            .iter()
            .map(|dir| scope.spawn(move || fx.mount(dir, &[])))
            .collect();
        for attempt in attempts {
            attempt
                .join()
                .expect("no thread may panic")
                .expect("every mount must succeed");
        }
    });

    for dir in &dirs {
        assert!(is_mounted(dir), "{} is not mounted", dir.display());
    }
    let listed: Vec<(String, String, String)> = fx
        .proxy()
        .call("ListMounts", &())
        .expect("ListMounts must work");
    assert_eq!(listed.len(), dirs.len(), "every mount must be recorded");
}

/// A request that fails with a mount standing at the approved path has not
/// shown the mount is its own. Here the application holds nothing back: while
/// the daemon's helper is stopped, the directory above the mountpoint is
/// renamed, a fresh directory takes the old place, and a filesystem the
/// daemon never saw is mounted on it. The daemon's mount goes with the
/// renamed directory, or — if the helper had already resolved the old path —
/// on top of the stranger, or nowhere. Whichever, the one at the approved
/// path is somebody else's and must stay, and the daemon's own must not.
///
/// The old code took down whatever stood at the approved path, until the
/// path was empty: the stranger went, and the daemon's mount was left
/// behind, dead, in the renamed directory.
#[test]
fn a_mount_that_takes_the_approved_path_is_not_taken_for_ours() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("usurper");
    let daemon = fx.daemon.id();
    let mut exercised = false;

    for attempt in 0..5 {
        let parent = fx.mkdir(&format!("a{attempt}"));
        let moved = fx.root.join(format!("moved{attempt}"));
        let target = parent.join("m");
        std::fs::create_dir(&target).unwrap();

        let freezer = Freezer::new(daemon);
        let (fx_ref, target_ref, freezer_ref) = (&fx, &target, &freezer);
        let staged = std::thread::scope(|scope| {
            let freezer = freezer_ref;
            let request = scope.spawn(move || fx_ref.mount(target_ref, &[]));
            let helper = loop {
                if let Some(&pid) = freezer.stopped().first() {
                    break Some(pid);
                }
                if request.is_finished() {
                    break None;
                }
                std::thread::sleep(Duration::from_micros(200));
            };
            freezer.arm(false);
            if helper.is_none() {
                if request.join().unwrap().is_ok() {
                    let _ = fx_ref.unmount(target_ref);
                }
                return None;
            }
            std::fs::rename(&parent, &moved).unwrap();
            std::fs::create_dir_all(target_ref).unwrap();
            let stranger = serve_directly(target_ref);
            let stranger_ids = mount_ids_at(target_ref);
            freezer.thaw();
            Some((request.join().unwrap(), stranger, stranger_ids))
        });
        drop(freezer);
        let Some((outcome, stranger, stranger_ids)) = staged else {
            continue;
        };
        exercised = true;

        let at_target = mount_ids_at(&target);
        let left_in_moved = mounted_under(&moved);
        let journal = fx.journal();
        drop(stranger);
        for _ in 0..at_target.len() {
            let _ = Command::new(FUSERMOUNT)
                .args(["-u", "-z", "--"])
                .arg(&target)
                .status();
        }

        assert_eq!(stranger_ids.len(), 1, "the stranger was not mounted");
        assert!(
            outcome.is_err(),
            "a mount whose directory moved away must be refused"
        );
        assert_eq!(
            at_target, stranger_ids,
            "the approved path must hold the stranger's mount and nothing else\n\
             daemon journal:\n{journal}"
        );
        assert!(
            left_in_moved.is_empty(),
            "the daemon's own mount was left standing at {left_in_moved:?}\n\
             daemon journal:\n{journal}"
        );
        break;
    }
    assert!(
        exercised,
        "the helper was never caught, so nothing was tested"
    );
}

/// The ids of the mounts stacked at exactly `path`, bottom first.
fn mount_ids_at(path: &Path) -> Vec<String> {
    use std::os::unix::ffi::OsStrExt;
    let Ok(content) = std::fs::read("/proc/self/mountinfo") else {
        return Vec::new();
    };
    content
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
            let at = fields.get(4)?;
            (std::ffi::OsStr::from_bytes(&unescape(at)) == path.as_os_str())
                .then(|| String::from_utf8_lossy(fields[0]).into_owned())
        })
        .collect()
}

/// The mount table belongs to the whole session, and other programs mount
/// things whenever they like — including filesystems whose server has died,
/// which look exactly like a mount of ours that went astray. Removing one of
/// those means tidying up after a stranger, which is not this daemon's
/// decision to make.
///
/// This is a sanity check over the whole path, not a proof: both strangers
/// here are mounted before the request starts, so the daemon rules them out
/// early, on the mount ids it saw beforehand. The rule that matters when one
/// appears *during* a request is pinned by `policy::is_ours` and its unit
/// tests, which cover every before/after combination.
#[test]
fn a_stranger_s_filesystem_is_never_unmounted() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is unavailable");
        return;
    }
    let fx = Fixture::new("stranger");
    // Outside the allowed root, exactly where a misplaced mount would land.
    let stranger = fx.tmp.join("stranger");
    std::fs::create_dir_all(&stranger).unwrap();

    // Two strangers: one whose server is attached, and one whose server has
    // already died — which is what a crashed FUSE filesystem leaves behind,
    // and what the daemon must resist tidying up on somebody else's behalf.
    let served = serve_directly(&stranger);
    let abandoned = fx.tmp.join("abandoned");
    std::fs::create_dir_all(&abandoned).unwrap();
    drop(serve_directly(&abandoned));
    assert!(is_mounted(&stranger));
    assert!(is_mounted(&abandoned));

    // Now make the daemon fail a mount and go looking for what it caused.
    let victim = fx.tmp.join("victim");
    std::fs::create_dir_all(victim.join(".ssh")).unwrap();
    std::os::unix::fs::symlink(&victim, fx.root.join("a")).unwrap();
    let _ = fx.mount(&fx.root.join("a").join(".ssh"), &[]);

    assert!(
        is_mounted(&stranger),
        "the daemon unmounted a filesystem somebody else was serving\ndaemon journal:\n{}",
        fx.journal()
    );
    assert!(
        is_mounted(&abandoned),
        "the daemon unmounted a stranger's abandoned filesystem; deciding when \
         somebody else's mount should go is not its job\ndaemon journal:\n{}",
        fx.journal()
    );

    drop(served);
    for path in [&stranger, &abandoned] {
        let _ = Command::new(FUSERMOUNT)
            .args(["-u", "-z", "--"])
            .arg(path)
            .status();
    }
}

/// A FUSE mount with something actually answering on it: a thread that reads
/// the requests the kernel sends and replies to none of them would hang, so
/// this replies to the handshake and then simply keeps the descriptor, which
/// is enough for the kernel to call the connection live.
fn serve_directly(dir: &Path) -> OwnedFd {
    let (ours, theirs) = socketpair();
    let mut child = unsafe {
        let mut cmd = Command::new(FUSERMOUNT);
        cmd.args(["--", "."])
            .current_dir(dir)
            .env("_FUSE_COMMFD", theirs.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.pre_exec(move || {
            if libc::fcntl(theirs, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
        cmd.spawn().expect("cannot run fusermount3")
    };
    let _ = child.wait();
    unsafe { libc::close(theirs) };
    let fd = recv_fd(ours).expect("the helper must hand over a descriptor");
    unsafe { libc::close(ours) };
    // SAFETY: the descriptor was just received and is not owned elsewhere.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

/// A mount made without going through the daemon, for the foreign-unmount
/// test: the same protocol, driven directly.
fn mount_directly(dir: &Path) {
    let (ours, theirs) = socketpair();
    let mut child = unsafe {
        let mut cmd = Command::new(FUSERMOUNT);
        cmd.args(["--", "."])
            .current_dir(dir)
            .env("_FUSE_COMMFD", theirs.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.pre_exec(move || {
            if libc::fcntl(theirs, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
        cmd.spawn().expect("cannot run fusermount3")
    };
    let _ = child.wait();
    unsafe { libc::close(theirs) };
    if let Some(fd) = recv_fd(ours) {
        unsafe { libc::close(fd) };
    }
    unsafe { libc::close(ours) };
}
