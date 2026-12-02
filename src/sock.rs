//! Socket calls std doesn't cover: passing file descriptors along with
//! data, and asking who is on the other end.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// More descriptors than this in one go and the sender is cut off.
const MAX_FDS: usize = 253;

pub fn recv(fd: RawFd, buf: &mut Vec<u8>, fds: &mut VecDeque<OwnedFd>) -> io::Result<usize> {
    let mut chunk = [0u8; 65536];
    let mut control = [0u64; 136];
    let mut iov = libc::iovec { iov_base: chunk.as_mut_ptr().cast(), iov_len: chunk.len() };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        let c = unsafe { &*cmsg };
        if c.cmsg_level == libc::SOL_SOCKET && c.cmsg_type == libc::SCM_RIGHTS {
            let count = (c.cmsg_len as usize - unsafe { libc::CMSG_LEN(0) } as usize) / 4;
            let data = unsafe { libc::CMSG_DATA(cmsg) } as *const RawFd;
            for i in 0..count {
                fds.push_back(unsafe { OwnedFd::from_raw_fd(data.add(i).read_unaligned()) });
            }
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
    }
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::other("too many file descriptors at once"));
    }
    buf.extend_from_slice(&chunk[..n as usize]);
    Ok(n as usize)
}

pub fn send(fd: RawFd, data: &[u8], fds: &[OwnedFd]) -> io::Result<usize> {
    let mut control = [0u64; 136];
    let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut _, iov_len: data.len() };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        if fds.len() > MAX_FDS {
            return Err(io::Error::other("too many file descriptors at once"));
        }
        let bytes = fds.len() * 4;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(bytes as u32) } as _;
        let cmsg = unsafe { &mut *libc::CMSG_FIRSTHDR(&msg) };
        cmsg.cmsg_level = libc::SOL_SOCKET;
        cmsg.cmsg_type = libc::SCM_RIGHTS;
        cmsg.cmsg_len = unsafe { libc::CMSG_LEN(bytes as u32) } as _;
        let out = unsafe { libc::CMSG_DATA(cmsg) } as *mut RawFd;
        for (i, f) in fds.iter().enumerate() {
            unsafe { out.add(i).write_unaligned(f.as_raw_fd()) };
        }
    }
    let n = unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
    if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
}

pub struct Peer {
    pub uid: u32,
    pub pid: u32,
    pub gids: Vec<u32>,
    /// A handle on the process that can't be confused with a later one
    /// reusing its number.
    pub pidfd: Option<OwnedFd>,
}

/// Who connected, as the kernel recorded it.
pub fn peer(fd: RawFd) -> io::Result<Peer> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut gids = vec![0u32; 256];
    let mut len = (gids.len() * 4) as libc::socklen_t;
    if unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERGROUPS, gids.as_mut_ptr().cast(), &mut len) } == 0 {
        gids.truncate(len as usize / 4);
    } else {
        gids.clear();
    }
    if !gids.contains(&cred.gid) {
        gids.push(cred.gid);
    }
    let mut pidfd: RawFd = -1;
    let mut len = 4 as libc::socklen_t;
    let got = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERPIDFD, (&raw mut pidfd).cast(), &mut len) };
    let pidfd = (got == 0 && pidfd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(pidfd) });
    Ok(Peer { uid: cred.uid, pid: cred.pid as u32, gids, pidfd })
}
