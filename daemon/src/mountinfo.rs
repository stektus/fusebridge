//! Minimal /proc/self/mountinfo parser — just enough to locate a mount
//! entry by mountpoint and check its filesystem type.
//!
//! The table is bytes, not text. The kernel escapes only space, tab, newline
//! and backslash; every other byte of a path goes out as it is, so one
//! directory anywhere in the session whose name is not UTF-8 makes the whole
//! file invalid UTF-8. Reading it as a string then fails for every caller —
//! and an application that can rename a directory under its own mount root
//! can arrange that at will, which used to stop every request from every
//! application. So paths stay bytes from end to end here.

use std::ffi::OsStr;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    /// The kernel's id for this mount. Unique among *live* mounts only: the
    /// number is handed back when the mount goes away and given out again
    /// later, so on its own it does not say that a mount seen now is the one
    /// seen before. Use [`MountEntry::key`] to compare across time.
    pub id: String,
    pub mount_point: PathBuf,
    /// Text for matching and for the journal. Not a path, so a byte that is
    /// not UTF-8 can be replaced here without confusing anything.
    pub fstype: String,
    pub source: String,
    /// The mounted filesystem's device, as `major:minor`. For FUSE the minor
    /// is the connection number under /sys/fs/fuse/connections, which is how
    /// a mount can be tied to the descriptor that serves it. Also reused.
    pub dev: String,
}

/// How a mount is recognised again in a later reading: its id together
/// with where it sits. The id alone is not enough — it is recycled — and the
/// place is kept as the path itself, not as text, so two places whose names
/// differ only in bytes that are not UTF-8 are not taken for one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MountKey {
    id: String,
    mount_point: PathBuf,
}

impl MountEntry {
    /// A recycled id somewhere new is then correctly a different mount,
    /// which is the case that matters when deciding whether a mount appeared
    /// during an operation.
    pub fn key(&self) -> MountKey {
        MountKey {
            id: self.id.clone(),
            mount_point: self.mount_point.clone(),
        }
    }
}

/// Undo the octal escapes mountinfo uses for special characters (\040
/// space, \011 tab, \012 newline, \134 backslash). Anything that is not a
/// complete escape is kept as it stands.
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

fn text(field: &[u8]) -> String {
    String::from_utf8_lossy(field).into_owned()
}

/// Parse mountinfo content. Lines that do not conform are skipped.
pub fn parse(content: &[u8]) -> Vec<MountEntry> {
    let mut entries = Vec::new();
    for line in content.split(|&b| b == b'\n') {
        let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
        // Format: id parent maj:min root mountpoint mntopts [optional...] - fstype source superopts
        if fields.len() < 10 {
            continue;
        }
        let Some(sep) = fields.iter().position(|f| *f == b"-") else {
            continue;
        };
        if sep < 6 || sep + 2 >= fields.len() {
            continue;
        }
        entries.push(MountEntry {
            id: text(fields[0]),
            mount_point: PathBuf::from(OsStr::from_bytes(&unescape(fields[4]))),
            fstype: text(fields[sep + 1]),
            source: text(&unescape(fields[sep + 2])),
            dev: text(fields[2]),
        });
    }
    entries
}

/// Read the mount table.
///
/// The kernel builds this file as it is read, a page of records at a time,
/// so it takes several reads and mounts coming and going elsewhere in the
/// session can leave a reading without an entry that was there throughout.
/// Callers must therefore treat a single "not there" as a maybe: see how
/// `sweep_stale` asks twice before forgetting a mount it is responsible for.
fn read_table() -> std::io::Result<Vec<u8>> {
    std::fs::read("/proc/self/mountinfo")
}

/// Every FUSE mount in the live mount table.
pub fn fuse_mounts() -> std::io::Result<Vec<MountEntry>> {
    let content = read_table()?;
    Ok(parse(&content)
        .into_iter()
        .filter(|e| e.fstype.starts_with("fuse"))
        .collect())
}

/// Whether the kernel is actually publishing its FUSE connection list.
///
/// `/sys/fs/fuse/connections` exists as an ordinary empty directory whenever
/// `fusectl` is not mounted — the usual state inside a container, and not
/// guaranteed anywhere. Reading it then succeeds and yields nothing, which
/// is indistinguishable from "there are no connections" unless you look for
/// the filesystem itself. Getting that wrong is not harmless: it silently
/// turns "I cannot tell which connection I caused" into "I caused none",
/// which switches off the cleanup of a mount that landed astray.
pub fn fusectl_mounted() -> bool {
    read_table()
        .map(|content| parse(&content).iter().any(|e| e.fstype == "fusectl"))
        .unwrap_or(false)
}

/// One FUSE connection as `fusectl` publishes it.
///
/// The number is the minor of the connection's anonymous device, the same
/// one a mount entry shows as `dev`, and the kernel hands it out again the
/// moment it is free — always the lowest free one, so it comes straight
/// back. The inode of the connection's directory comes from `get_next_ino()`
/// and does not (measured: the same number four times running, a different
/// inode each time). Together they name a connection rather than a slot.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Connection {
    pub dev: String,
    ino: u64,
}

/// The FUSE connections the kernel currently has open.
///
/// A connection appears here the moment `fusermount3` opens `/dev/fuse` and
/// mounts, so comparing this before and after an operation names the
/// connection the daemon caused — and `dev` on a mount entry ties that
/// connection to the mountpoint it ended up on, wherever that turned out
/// to be. `None` when the list is not being published at all.
pub fn fuse_connections() -> std::io::Result<Option<std::collections::HashSet<Connection>>> {
    use std::os::unix::fs::DirEntryExt;
    if !fusectl_mounted() {
        return Ok(None);
    }
    let mut connections = std::collections::HashSet::new();
    for entry in std::fs::read_dir("/sys/fs/fuse/connections")? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str() {
            connections.insert(Connection {
                dev: format!("0:{name}"),
                ino: entry.ino(),
            });
        }
    }
    Ok(Some(connections))
}

/// The device numbers of the connections in `now` that were not open in
/// `before`.
///
/// Compared by connection, not by number: a connection that closed during
/// the operation frees its number, the next mount gets it — and if that
/// mount is the one that went astray, a comparison by number calls it old
/// and the daemon never looks at it again.
pub fn new_connections(
    before: &std::collections::HashSet<Connection>,
    now: &std::collections::HashSet<Connection>,
) -> std::collections::HashSet<String> {
    now.difference(before).map(|c| c.dev.clone()).collect()
}

/// The kernel's non-recycled identifier for the mount that `path` is on.
///
/// Everything the mount table offers is reused. Measured on Linux 6.18:
/// unmount a FUSE filesystem and mount another at the same path, and both
/// the mount id and the connection number come back identical on the very
/// next attempt — three times out of three. So the table cannot answer
/// "is the mount standing here the one I saw here before", which is the
/// question that decides whether a record still describes anything.
///
/// `STATX_MNT_ID_UNIQUE` (Linux 6.8) is documented not to be reused, and was
/// observed to differ on each of those same three mounts. It also answers
/// for a mount whose server has died: `ls` on such a mountpoint fails with
/// ENOTCONN while this still reports the id, which matters because removing
/// dead mounts is most of what unmounting is for.
///
/// `None` when the kernel does not supply it — before 6.8, notably on the
/// 6.1 kernel of Debian 12 — leaving the caller to fall back on the table.
///
/// The mount is named as `name` inside the directory `parent` is open on,
/// never by a path from the root, because walking a path can hang. A
/// mountpoint's parent can be covered by a later mount — `fusermount3`
/// mounts over a directory that is not empty — and a path through it then
/// goes through whatever filesystem covers it; if that one has stopped
/// answering, so does the walk (measured on 7.3: a `statx` by path through a
/// stalled cover never returned, with or without `AT_STATX_DONT_SYNC`). A
/// walk that starts at a descriptor does not enter a mount sitting on its
/// starting directory, so it sees the parent as it was when it was opened
/// (measured: same id, at once). The name cannot change under the mount:
/// a directory that is a mountpoint cannot be renamed.
///
/// Asking for nothing but the mount id does not reach the mounted
/// filesystem itself: FUSE drops the fields it does not supply, finds it has
/// nothing left to ask, and answers from what it has (measured: immediate on
/// a mount whose server sleeps through every request).
pub fn unique_mount_id(parent: BorrowedFd<'_>, name: &OsStr) -> Option<u64> {
    let name = std::ffi::CString::new(name.as_bytes()).ok()?;
    let (mask, id) = statx_mount(
        parent,
        &name,
        libc::AT_SYMLINK_NOFOLLOW,
        STATX_MNT_ID_UNIQUE,
    )?;
    (mask & STATX_MNT_ID_UNIQUE != 0).then_some(id)
}

/// Whether two open files are on the same mount, or `None` when the kernel
/// cannot say (before 5.8).
pub fn same_mount(a: BorrowedFd<'_>, b: BorrowedFd<'_>) -> Option<bool> {
    let want = STATX_MNT_ID | STATX_MNT_ID_UNIQUE;
    let (mask_a, id_a) = statx_mount(a, c"", libc::AT_EMPTY_PATH, want)?;
    let (mask_b, id_b) = statx_mount(b, c"", libc::AT_EMPTY_PATH, want)?;
    // Both answers have to be the same kind of id to be compared.
    let kind = mask_a & want;
    (kind != 0 && kind == mask_b & want).then_some(id_a == id_b)
}

// Not in the libc crate yet.
const STATX_MNT_ID: libc::c_uint = 0x1000;
const STATX_MNT_ID_UNIQUE: libc::c_uint = 0x4000;

/// The mount id of `name` relative to `dir`, with the mask the kernel
/// returned. The mask is the kernel saying which fields it actually filled:
/// asking for a field it does not know about is not an error, it is a
/// silence. With both kinds of id asked for, the unique one wins.
fn statx_mount(
    dir: BorrowedFd<'_>,
    name: &std::ffi::CStr,
    flags: libc::c_int,
    want: libc::c_uint,
) -> Option<(libc::c_uint, u64)> {
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is open for the call, the name is a valid
    // NUL-terminated string that outlives it, and the buffer is this frame's.
    let rc = unsafe {
        libc::statx(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::AT_STATX_SYNC_AS_STAT,
            want,
            &mut stx,
        )
    };
    (rc == 0).then_some((stx.stx_mask, stx.stx_mnt_id))
}

/// Could this mount be one this operation caused? It has to be new.
///
/// The approved directory is not set apart. A request that failed with a
/// mount standing there has not shown that the mount is its own: something
/// else may have been mounted on that path while the helper ran, and taking
/// it down on the strength of where it sits is removing a stranger's mount.
/// So it is a candidate like any other, and the liveness transition decides.
///
/// `connections` narrows that further to mounts whose FUSE connection also
/// appeared during the operation. It is `None` when the kernel is not
/// publishing connections, and then the narrowing is simply skipped: what
/// decides in the end is the liveness transition, which is the argument
/// that carries the weight anyway. Skipping a narrowing widens the field of
/// candidates; it does not remove anything on its own.
pub fn could_be_from_this_operation(
    entry: &MountEntry,
    before: &std::collections::HashSet<MountKey>,
    connections: Option<&std::collections::HashSet<String>>,
) -> bool {
    !before.contains(&entry.key()) && connections.is_none_or(|c| c.contains(&entry.dev))
}

/// The FUSE mounts nothing else is mounted on top of.
///
/// A path leads to the topmost of the mounts stacked on it, so anything
/// asked or done by path — whether the mount answers, `fusermount3 -u` —
/// is about that one. A mount underneath cannot be examined or removed by
/// its path, and judging it by what the one on top says is how a stranger's
/// mount gets taken for this daemon's.
pub fn topmost_fuse_mounts() -> std::io::Result<Vec<MountEntry>> {
    let content = read_table()?;
    Ok(topmost(parse(&content))
        .into_iter()
        .filter(|e| e.fstype.starts_with("fuse"))
        .collect())
}

/// Of the entries in table order, the last at each mountpoint — the order
/// `find` relies on as well.
fn topmost(entries: Vec<MountEntry>) -> Vec<MountEntry> {
    let mut seen = std::collections::HashSet::new();
    let mut top: Vec<MountEntry> = entries
        .into_iter()
        .rev()
        .filter(|e| seen.insert(e.mount_point.clone()))
        .collect();
    top.reverse();
    top
}

/// Whether the mount `key` names is still anywhere in the table.
pub fn present(key: &MountKey) -> std::io::Result<bool> {
    let content = read_table()?;
    Ok(parse(&content).iter().any(|e| e.key() == *key))
}

/// Read the live mountinfo and find the entry for `mount_point`, if any.
/// If several entries stack on the same path, the last (topmost) wins.
pub fn find(mount_point: &Path) -> std::io::Result<Option<MountEntry>> {
    let content = read_table()?;
    Ok(parse(&content)
        .into_iter()
        .rfind(|e| e.mount_point == mount_point))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_mount_tells_mounts_apart() {
        use std::os::fd::AsFd;
        let tmp = std::env::temp_dir();
        let a = std::fs::File::open(&tmp).unwrap();
        let b = std::fs::File::open(&tmp).unwrap();
        let proc = std::fs::File::open("/proc/self").unwrap();
        // Skipped only on kernels that cannot say (before 5.8).
        if let Some(same) = same_mount(a.as_fd(), b.as_fd()) {
            assert!(same);
            assert_eq!(same_mount(a.as_fd(), proc.as_fd()), Some(false));
        }
    }

    fn connection(dev: &str, ino: u64) -> Connection {
        Connection {
            dev: dev.into(),
            ino,
        }
    }

    #[test]
    fn a_reused_connection_number_is_a_new_connection() {
        let before = [connection("0:154", 10), connection("0:96", 3)].into();
        let now = [
            connection("0:154", 11),
            connection("0:96", 3),
            connection("0:155", 12),
        ]
        .into();
        let new = new_connections(&before, &now);
        assert_eq!(new, ["0:154".to_string(), "0:155".to_string()].into());
    }

    /// What the kernel actually does: unmount a FUSE filesystem, mount
    /// another, and the new connection gets the old one's number.
    #[test]
    fn the_kernel_reuses_a_connection_number_and_it_is_still_seen_as_new() {
        use std::os::fd::{AsFd, AsRawFd};
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        if !Path::new("/dev/fuse").exists()
            || !Path::new(crate::FUSERMOUNT).exists()
            || !fusectl_mounted()
        {
            eprintln!("skipping: /dev/fuse, fusermount3 or fusectl is unavailable");
            return;
        }
        let dir = std::env::temp_dir().join(format!("fb-reuse-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mount = || {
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
            let fd = crate::fdpass::recv_fd(ours.as_fd()).unwrap();
            let _ = child.wait();
            let dev = find(&dir).unwrap().map(|e| e.dev);
            (fd, dev)
        };
        let unmount = || {
            let _ = Command::new(crate::FUSERMOUNT)
                .args(["-u", "-z", "--"])
                .arg(&dir)
                .status();
        };

        // Up to a few tries: something else in the session may take the
        // freed number first, which proves nothing either way.
        let mut reused = false;
        for _ in 0..5 {
            // `before` holds the first connection, as it would hold a
            // stranger's that closes while the daemon works.
            let (first, first_dev) = mount();
            let before = fuse_connections().unwrap().unwrap();
            drop(first);
            unmount();
            let (second, second_dev) = mount();
            let now = fuse_connections().unwrap().unwrap();
            drop(second);
            unmount();
            let (Some(first_dev), Some(second_dev)) = (first_dev, second_dev) else {
                continue;
            };
            if first_dev != second_dev {
                continue;
            }
            reused = true;
            assert!(
                new_connections(&before, &now).contains(&second_dev),
                "the mount on reused connection {second_dev} was not seen as new"
            );
            break;
        }
        let _ = std::fs::remove_dir(&dir);
        assert!(reused, "the kernel never reused a connection number");
    }

    #[test]
    fn parses_regular_line() {
        let line = "36 35 98:0 / /mnt/data rw,noatime master:1 - ext4 /dev/sda1 rw";
        let e = &parse(line.as_bytes())[0];
        assert_eq!(e.mount_point, PathBuf::from("/mnt/data"));
        assert_eq!(e.fstype, "ext4");
        assert_eq!(e.source, "/dev/sda1");
    }

    #[test]
    fn parses_fuse_line_with_escaped_space() {
        let line = "1210 32 0:70 / /home/u/Cloud\\040Drives/d rw,nosuid,nodev - fuse.rclone :local: rw,user_id=1000";
        let e = &parse(line.as_bytes())[0];
        assert_eq!(e.mount_point, PathBuf::from("/home/u/Cloud Drives/d"));
        assert_eq!(e.fstype, "fuse.rclone");
        assert_eq!(e.source, ":local:");
    }

    #[test]
    fn skips_garbage_and_finds_topmost() {
        let content = "garbage line\n\
            36 35 98:0 / /m rw - ext4 /dev/sda1 rw\n\
            37 36 0:70 / /m rw - fuse.rclone :local: rw\n";
        let entries = parse(content.as_bytes());
        assert_eq!(entries.len(), 2);
        let top = entries
            .into_iter()
            .rfind(|e| e.mount_point == Path::new("/m"))
            .unwrap();
        assert_eq!(top.fstype, "fuse.rclone");
    }

    #[test]
    fn unescapes_backslash() {
        assert_eq!(unescape(b"a\\134b"), b"a\\b");
        assert_eq!(unescape(b"no_escapes"), b"no_escapes");
        assert_eq!(unescape(b"trail\\"), b"trail\\");
    }

    /// Escapes decode to bytes, not to characters, and anything that is not
    /// a complete escape is left alone — including a multi-byte character
    /// right after a backslash, which slicing a `str` by byte offsets would
    /// have split.
    #[test]
    fn unescapes_bytes_and_leaves_the_rest_alone() {
        assert_eq!(unescape(b"\\377"), [0xff]);
        assert_eq!(unescape(b"a\\040b"), b"a b");
        // 0o400 does not fit a byte: not an escape.
        assert_eq!(unescape(b"\\400"), b"\\400");
        // Too short, or not octal.
        assert_eq!(unescape(b"x\\12"), b"x\\12");
        assert_eq!(unescape(b"\\9ab"), b"\\9ab");
        let odd = "\\abя".as_bytes();
        assert_eq!(unescape(odd), odd);
    }

    /// The kernel writes a name that is not UTF-8 into the table as raw
    /// bytes. Such a line must not cost the reader the rest of the table, and
    /// its path must come back byte for byte.
    #[test]
    fn a_path_that_is_not_utf8_is_read_byte_for_byte() {
        let content: &[u8] = b"36 35 98:0 / /m rw - ext4 /dev/sda1 rw\n\
            1210 32 0:70 / /home/u/\xff/d rw,nosuid - fuse.x src rw\n\
            1211 32 0:71 / /home/u/after rw,nosuid - fuse.y src rw\n";
        let entries = parse(content);
        assert_eq!(entries.len(), 3);
        assert_eq!(
            entries[1].mount_point.as_os_str().as_bytes(),
            b"/home/u/\xff/d"
        );
        assert_eq!(entries[1].fstype, "fuse.x");
        assert_eq!(entries[2].mount_point, PathBuf::from("/home/u/after"));
    }

    /// Two places whose names differ only in bytes that are not UTF-8 are
    /// two places. Keyed by displayed text, both would read as U+FFFD.
    #[test]
    fn places_that_differ_only_outside_utf8_have_different_keys() {
        let content: &[u8] = b"7 1 0:1 / /r/\xff rw - fuse.x s rw\n\
            7 1 0:1 / /r/\xfe rw - fuse.x s rw\n";
        let entries = parse(content);
        assert_ne!(entries[0].key(), entries[1].key());
    }

    fn entry(id: &str, dev: &str, at: &str) -> MountEntry {
        MountEntry {
            id: id.into(),
            dev: dev.into(),
            mount_point: PathBuf::from(at),
            fstype: "fuse.test".into(),
            source: "test".into(),
        }
    }

    /// Without a connection list the narrowing has to be skipped, not
    /// treated as "no connections are new". Reading it as the latter is what
    /// silently switched off the removal of a misplaced mount on any system
    /// where fusectl is not mounted — found by running the suite in a
    /// container, where the directory exists but stays empty.
    #[test]
    fn an_unavailable_connection_list_widens_rather_than_empties_the_field() {
        let stray = entry("99", "0:157", "/victim/.ssh");
        let before = std::collections::HashSet::new();

        // Unavailable: still a candidate, to be decided by liveness.
        assert!(could_be_from_this_operation(&stray, &before, None));
        // Available and matching: a candidate, as before.
        let ours: std::collections::HashSet<String> = ["0:157".to_string()].into_iter().collect();
        assert!(could_be_from_this_operation(&stray, &before, Some(&ours)));
        // Available and not matching: somebody else's connection.
        let other: std::collections::HashSet<String> = ["0:2".to_string()].into_iter().collect();
        assert!(!could_be_from_this_operation(&stray, &before, Some(&other)));
    }

    #[test]
    fn pre_existing_mounts_are_never_candidates() {
        let before: std::collections::HashSet<MountKey> =
            [entry("7", "0:157", "/somewhere/else").key()]
                .into_iter()
                .collect();

        assert!(!could_be_from_this_operation(
            &entry("7", "0:157", "/somewhere/else"),
            &before,
            None
        ));
    }

    /// A failed request with a mount at the approved path has not shown the
    /// mount is its own — the path may have been mounted on by something
    /// else meanwhile. It goes before the same test as any other candidate
    /// rather than being taken down for where it sits.
    #[test]
    fn a_new_mount_at_the_approved_path_is_a_candidate_not_a_given() {
        let before = std::collections::HashSet::new();
        let ours: std::collections::HashSet<String> = ["0:157".to_string()].into_iter().collect();
        assert!(could_be_from_this_operation(
            &entry("99", "0:157", "/root/a/.ssh"),
            &before,
            Some(&ours)
        ));
        assert!(!could_be_from_this_operation(
            &entry("99", "0:2", "/root/a/.ssh"),
            &before,
            Some(&ours)
        ));
    }

    /// Only the mount on top at a path is what that path leads to.
    #[test]
    fn only_the_top_of_a_stack_is_topmost() {
        let table = vec![
            entry("1", "0:1", "/a"),
            entry("2", "0:2", "/b"),
            entry("3", "0:3", "/a"),
            entry("4", "0:4", "/c"),
            entry("5", "0:5", "/a"),
        ];
        let ids: Vec<String> = topmost(table).into_iter().map(|e| e.id).collect();
        assert_eq!(ids, ["2", "4", "5"]);
    }

    /// Mount ids are handed back and given out again. A stray mount that
    /// picks up the number of one that has since gone must still count as
    /// new, or it is never cleaned up — which is why the comparison is by
    /// id *and* place rather than by id.
    #[test]
    fn a_recycled_mount_id_somewhere_new_is_still_a_new_mount() {
        let before: std::collections::HashSet<MountKey> =
            [entry("7", "0:157", "/gone/by/now").key()]
                .into_iter()
                .collect();

        assert!(could_be_from_this_operation(
            &entry("7", "0:157", "/victim/.ssh"),
            &before,
            None
        ));
    }
}
