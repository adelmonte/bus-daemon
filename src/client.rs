//! A plain blocking connection to a bus, for the `bus` command.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::sock;
use crate::wire::{self, Body, Header, Out};

pub const BUS: &str = "org.freedesktop.DBus";
pub const BUS_PATH: &str = "/org/freedesktop/DBus";

#[derive(Debug)]
pub struct Message {
    pub header: Header,
    pub data: Vec<u8>,
    pub fds: Vec<OwnedFd>,
}

pub struct Client {
    stream: UnixStream,
    /// This connection's own name, once it said Hello.
    pub name: String,
    serial: u32,
    inbuf: Vec<u8>,
    infds: VecDeque<OwnedFd>,
    /// Messages that arrived while waiting for an answer.
    pub backlog: VecDeque<Message>,
}

pub fn system_socket() -> PathBuf {
    "/run/dbus/system_bus_socket".into()
}

/// Where this login's bus listens.
pub fn session_socket() -> PathBuf {
    let from_env = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok().and_then(|address| {
        address.split(';').find_map(|a| a.strip_prefix("unix:")?.split(',').find_map(|kv| kv.strip_prefix("path=").map(PathBuf::from)))
    });
    from_env.unwrap_or_else(|| {
        let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| format!("/run/user/{}", unsafe { libc::geteuid() }));
        Path::new(&runtime).join("bus")
    })
}

fn other(text: impl Into<String>) -> io::Error {
    io::Error::other(text.into())
}

impl Client {
    /// Connects and logs in, without saying Hello.
    pub fn login(path: &Path) -> io::Result<Client> {
        let mut stream = UnixStream::connect(path)?;
        let uid: String = unsafe { libc::geteuid() }.to_string().bytes().map(|b| format!("{b:02x}")).collect();
        stream.write_all(format!("\0AUTH EXTERNAL {uid}\r\nNEGOTIATE_UNIX_FD\r\nBEGIN\r\n").as_bytes())?;
        let mut answer = Vec::new();
        let mut byte = [0u8; 1];
        while answer.iter().filter(|b| **b == b'\n').count() < 2 {
            stream.read_exact(&mut byte)?;
            answer.push(byte[0]);
        }
        let answer = String::from_utf8_lossy(&answer).into_owned();
        if !answer.starts_with("OK ") || !answer.contains("AGREE_UNIX_FD") {
            return Err(other(format!("the bus refused the login: {}", answer.trim())));
        }
        Ok(Client { stream, name: String::new(), serial: 0, inbuf: Vec::new(), infds: VecDeque::new(), backlog: VecDeque::new() })
    }

    pub fn connect(path: &Path) -> io::Result<Client> {
        let mut client = Client::login(path)?;
        let reply = client.call(BUS, BUS_PATH, BUS, "Hello", &Body::new()).map_err(other)?;
        client.name = reply.header.args.first().cloned().flatten().map(|(_, s)| s).ok_or_else(|| other("the bus gave no name"))?;
        Ok(client)
    }

    pub fn send(&mut self, out: Out, body: &Body, fds: &[OwnedFd]) -> io::Result<u32> {
        self.serial += 1;
        let data = wire::build(&Out { serial: self.serial, unix_fds: fds.len() as u32, ..out }, body);
        let mut sent = 0;
        while sent < data.len() {
            let mut poll = libc::pollfd { fd: self.stream.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
            unsafe { libc::poll(&mut poll, 1, -1) };
            match sock::send(self.stream.as_raw_fd(), &data[sent..], if sent == 0 { fds } else { &[] }) {
                Ok(n) => sent += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        Ok(self.serial)
    }

    /// The next message, or None if `wait` passes first.
    pub fn next(&mut self, wait: Duration) -> io::Result<Option<Message>> {
        if let Some(m) = self.backlog.pop_front() {
            return Ok(Some(m));
        }
        self.read(wait)
    }

    fn read(&mut self, wait: Duration) -> io::Result<Option<Message>> {
        let deadline = Instant::now() + wait;
        loop {
            if self.inbuf.len() >= 16 {
                let total = wire::total_len(&self.inbuf).map_err(other)?;
                if self.inbuf.len() >= total {
                    let rest = self.inbuf.split_off(total);
                    let data = std::mem::replace(&mut self.inbuf, rest);
                    let header = wire::parse(&data).map_err(other)?;
                    let count = (header.unix_fds as usize).min(self.infds.len());
                    let fds = self.infds.drain(..count).collect();
                    return Ok(Some(Message { header, data, fds }));
                }
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let mut poll = libc::pollfd { fd: self.stream.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            if unsafe { libc::poll(&mut poll, 1, left.as_millis().min(i32::MAX as u128) as i32) } == 0 {
                return Ok(None);
            }
            match sock::recv(self.stream.as_raw_fd(), &mut self.inbuf, &mut self.infds) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the bus closed the connection")),
                Ok(_) => {}
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Calls a method and waits for its answer. An error answer comes
    /// back as its name and text.
    pub fn call(&mut self, destination: &str, path: &str, interface: &str, member: &str, body: &Body) -> Result<Message, String> {
        let out = Out {
            kind: wire::METHOD_CALL,
            destination: Some(destination),
            path: Some(path),
            interface: Some(interface),
            member: Some(member),
            ..Out::default()
        };
        let serial = self.send(out, body, &[]).map_err(|e| e.to_string())?;
        self.answer_to(serial)
    }

    pub fn answer_to(&mut self, serial: u32) -> Result<Message, String> {
        loop {
            let m = self.read(Duration::from_secs(30)).map_err(|e| e.to_string())?.ok_or("no answer")?;
            if m.header.reply_serial != Some(serial) || !matches!(m.header.kind, wire::METHOD_RETURN | wire::ERROR) {
                self.backlog.push_back(m);
                continue;
            }
            if m.header.kind == wire::ERROR {
                let text = m.header.args.first().cloned().flatten().map(|(_, s)| s).unwrap_or_default();
                return Err(format!("{}: {text}", m.header.error_name.clone().unwrap_or_default()));
            }
            return Ok(m);
        }
    }

    /// Calls one of the bus's own methods.
    pub fn bus(&mut self, member: &str, body: &Body) -> Result<Message, String> {
        self.call(BUS, BUS_PATH, BUS, member, body)
    }
}
