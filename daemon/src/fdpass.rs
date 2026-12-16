//! The wire format FUSE libraries and `fusermount3` use to hand over the
//! `/dev/fuse` descriptor: one byte of payload carrying an `SCM_RIGHTS`
//! control message on a unix socket.
//!
//! The daemon speaks both halves. It gives `fusermount3` a socket of its
//! own, takes the descriptor itself, and passes it on to the application
//! only once the resulting mount has been checked — so a mount that landed
//! somewhere it should not have is never served by anyone.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

fn last_error<T>() -> io::Result<T> {
    Err(io::Error::last_os_error())
}

/// A connected pair of unix stream sockets, both close-on-exec.
///
/// The end meant for `fusermount3` has the flag cleared in the child alone,
/// between fork and exec. Clearing it here instead would hand that end to
/// every other helper another request starts in the meantime: the daemon
/// serves requests on many threads at once.
pub fn socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as RawFd; 2];
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc == -1 {
        return last_error();
    }
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

/// A pipe, used only to tell a waiting thread to stop: closing the write
/// end makes the read end readable, which is the whole signal.
pub fn stop_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as RawFd; 2];
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc == -1 {
        return last_error();
    }
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

/// One `read`, reported as it happened: `Ok(0)` means the far end is gone.
pub fn read_byte(fd: BorrowedFd<'_>, buf: &mut [u8; 1]) -> io::Result<usize> {
    let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), 1) };
    if n < 0 {
        return last_error();
    }
    Ok(n as usize)
}

/// Bound how long a receive may block, so a helper that never answers
/// cannot wedge the daemon.
pub fn set_receive_timeout(sock: BorrowedFd<'_>, timeout: Duration) -> io::Result<()> {
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            std::ptr::addr_of!(tv).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc == -1 {
        return last_error();
    }
    Ok(())
}

/// Room for the control message: one descriptor is all `fusermount3` ever
/// sends, and the slack lets the receive see — and close — a few more
/// instead of having the kernel cut the message short.
const CONTROL_FDS: usize = 8;

/// Receive one descriptor. Returns `Ok(None)` on a clean end of stream,
/// which is what a helper that failed before sending anything leaves behind,
/// and on a message that carries no descriptor.
///
/// The descriptor arrives close-on-exec (`MSG_CMSG_CLOEXEC`): between this
/// receive and its hand-over the daemon may start helpers for other
/// requests, and a copy inherited by one of them would keep the connection
/// up after the daemon lets go of it — which is exactly the signal the
/// daemon reads to recognise a stray mount as its own.
///
/// Anything other than exactly one descriptor is an error, and every
/// descriptor that did arrive is closed before returning.
pub fn recv_fd(sock: BorrowedFd<'_>) -> io::Result<Option<OwnedFd>> {
    // u64 keeps the buffer aligned for `cmsghdr`, which a byte array is not.
    const WORDS: usize =
        (unsafe { libc::CMSG_SPACE((CONTROL_FDS * std::mem::size_of::<RawFd>()) as u32) } as usize)
            .div_ceil(8);
    let mut control = [0u64; WORDS];
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;

    // End of stream needs no case of its own: it carries no descriptor.
    loop {
        let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n != -1 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }

    // Own every descriptor the kernel installed before looking at anything
    // else, so that each path out of here closes them.
    let mut received: Vec<OwnedFd> = Vec::new();
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(cmsg);
                let len = (*cmsg).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                for i in 0..len / std::mem::size_of::<RawFd>() {
                    let fd = std::ptr::read_unaligned(data.cast::<RawFd>().add(i));
                    if fd >= 0 {
                        received.push(OwnedFd::from_raw_fd(fd));
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the control message was cut short: more descriptors than one were sent",
        ));
    }
    match received.len() {
        0 => Ok(None),
        1 => Ok(received.pop()),
        k => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{k} descriptors arrived where one was expected"),
        )),
    }
}

/// For `pre_exec`: mark every descriptor from `first` up close-on-exec, so a
/// helper starts with nothing the daemon happens to hold — another request's
/// `/dev/fuse` descriptor or socket, or an application's socket that came in
/// over D-Bus. Descriptors the daemon opens itself are close-on-exec already;
/// this also covers the ones a library received for it without the flag
/// (zbus 5.19 receives with no `MSG_CMSG_CLOEXEC`), and the moment between
/// such a receive and anything the daemon could do about it.
///
/// Uses `close_range(2)` with `CLOSE_RANGE_CLOEXEC` (Linux 5.11), which is a
/// single system call and safe between fork and exec. Older kernels refuse
/// the flag; there the call does nothing and the flags set at the source are
/// what remains.
pub fn close_on_exec_from(first: RawFd) -> io::Result<()> {
    let rc = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            first as libc::c_uint,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if rc == -1 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENOSYS) | Some(libc::EINVAL) => Ok(()),
            _ => Err(err),
        };
    }
    Ok(())
}

/// For `pre_exec`: let exactly this descriptor through the exec.
pub fn inherit(fd: RawFd) -> io::Result<()> {
    if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Send one descriptor, in the shape `fusermount3` uses: a single zero byte
/// carrying the control message.
pub fn send_fd(sock: BorrowedFd<'_>, fd: BorrowedFd<'_>) -> io::Result<()> {
    unsafe {
        let byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_ptr() as *mut _,
            iov_len: 1,
        };
        let mut control = [0u8; 64];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as _;

        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        let raw = fd.as_raw_fd();
        std::ptr::copy_nonoverlapping(&raw, libc::CMSG_DATA(cmsg).cast::<RawFd>(), 1);

        loop {
            let n = libc::sendmsg(sock.as_raw_fd(), &msg, 0);
            if n == 1 {
                return Ok(());
            }
            if n == -1 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Err(io::Error::other("short write passing the fuse descriptor"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, Write};
    use std::os::fd::AsFd;

    #[test]
    fn a_descriptor_survives_the_round_trip() {
        let (a, b) = socketpair().unwrap();

        let mut file = tempfile();
        write!(file, "payload").unwrap();

        send_fd(a.as_fd(), file.as_fd()).unwrap();
        let received = recv_fd(b.as_fd()).unwrap().expect("a descriptor");

        // The received descriptor must name the same open file.
        let mut copy = std::fs::File::from(received);
        copy.rewind().unwrap();
        let mut content = String::new();
        copy.read_to_string(&mut content).unwrap();
        assert_eq!(content, "payload");
    }

    #[test]
    fn end_of_stream_is_not_an_error() {
        let (a, b) = socketpair().unwrap();
        drop(a);
        assert!(recv_fd(b.as_fd()).unwrap().is_none());
    }

    #[test]
    fn a_receive_can_time_out() {
        let (_a, b) = socketpair().unwrap();
        set_receive_timeout(b.as_fd(), Duration::from_millis(50)).unwrap();
        let err = recv_fd(b.as_fd()).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "unexpected error: {err:?}"
        );
    }

    fn close_on_exec(fd: BorrowedFd<'_>) -> bool {
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0, "F_GETFD failed");
        flags & libc::FD_CLOEXEC != 0
    }

    /// A pipe whose write end is not close-on-exec, the way a descriptor
    /// from a careless library would be.
    fn leaky_pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [0 as RawFd; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    /// Whether every copy of the pipe's write end is gone: the read end then
    /// reports end-of-file. Waits a little, because another test in this
    /// process may be between fork and exec, and its child holds a copy of
    /// every descriptor until exec closes the close-on-exec ones; a copy the
    /// code under test leaked would stay open however long this waited.
    fn write_end_closed(read: &OwnedFd) -> bool {
        let mut pfd = libc::pollfd {
            fd: read.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut pfd, 1, 2000) } != 1 {
            return false;
        }
        let mut buf = [0u8; 1];
        unsafe { libc::read(read.as_raw_fd(), buf.as_mut_ptr().cast(), 1) == 0 }
    }

    /// Send several descriptors in one control message, which `fusermount3`
    /// never does but a confused or hostile sender could.
    fn send_many(sock: BorrowedFd<'_>, fds: &[RawFd]) {
        let byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_ptr() as *mut _,
            iov_len: 1,
        };
        let payload = std::mem::size_of_val(fds) as u32;
        let mut control = vec![0u64; (unsafe { libc::CMSG_SPACE(payload) } as usize).div_ceil(8)];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(payload) } as _;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(payload) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr(),
                libc::CMSG_DATA(cmsg).cast::<RawFd>(),
                fds.len(),
            );
            assert_eq!(libc::sendmsg(sock.as_raw_fd(), &msg, 0), 1);
        }
    }

    #[test]
    fn both_ends_of_a_socket_pair_close_on_exec() {
        let (a, b) = socketpair().unwrap();
        assert!(close_on_exec(a.as_fd()));
        assert!(close_on_exec(b.as_fd()));
    }

    #[test]
    fn a_received_descriptor_closes_on_exec() {
        let (a, b) = socketpair().unwrap();
        let (_read, write) = leaky_pipe();
        assert!(
            !close_on_exec(write.as_fd()),
            "the sent descriptor must start without the flag"
        );
        send_fd(a.as_fd(), write.as_fd()).unwrap();
        let received = recv_fd(b.as_fd()).unwrap().expect("a descriptor");
        assert!(close_on_exec(received.as_fd()));
    }

    #[test]
    fn two_descriptors_are_refused_and_both_closed() {
        let (a, b) = socketpair().unwrap();
        let (read, write) = stop_pipe().unwrap();
        send_many(a.as_fd(), &[write.as_raw_fd(), write.as_raw_fd()]);
        drop(write);
        let err = recv_fd(b.as_fd()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        assert!(write_end_closed(&read), "a received copy was left open");
    }

    #[test]
    fn more_descriptors_than_fit_are_refused_and_all_closed() {
        let (a, b) = socketpair().unwrap();
        let (read, write) = stop_pipe().unwrap();
        send_many(a.as_fd(), &[write.as_raw_fd(); CONTROL_FDS + 4]);
        drop(write);
        let err = recv_fd(b.as_fd()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        assert!(write_end_closed(&read), "a received copy was left open");
    }

    #[test]
    fn a_helper_inherits_only_what_it_is_given() {
        use std::os::unix::process::CommandExt;
        use std::process::Command;

        let (_r1, given) = leaky_pipe();
        let (_r2, held) = leaky_pipe();
        let (given, held) = (given.as_raw_fd(), held.as_raw_fd());
        let probe =
            format!("test -e /proc/self/fd/{given}; a=$?; test -e /proc/self/fd/{held}; echo $a$?");

        let run = |hygiene: bool| {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", &probe]);
            if hygiene {
                unsafe {
                    cmd.pre_exec(|| close_on_exec_from(3));
                    cmd.pre_exec(move || inherit(given));
                }
            }
            let out = cmd.output().expect("cannot run /bin/sh");
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        // Without it both leak, which is what makes the check worth having.
        assert_eq!(run(false), "00");
        assert_eq!(run(true), "01");
    }

    fn tempfile() -> std::fs::File {
        let path = std::env::temp_dir().join(format!(
            "fb-fdpass-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let file = std::fs::File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        file
    }
}
