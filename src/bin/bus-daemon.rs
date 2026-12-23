use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use bus::config::{Caller, Policy};
use bus::rule::{self, Ends, Rule};
use bus::wire::{self, Body, Header, Out, Value};
use bus::{sandbox, sock};

const DRIVER: &str = "org.freedesktop.DBus";
const DRIVER_PATH: &str = "/org/freedesktop/DBus";

const MAX_PEERS: usize = 4096;
const MAX_PEERS_PER_USER: usize = 512;
/// A program that lets this much pile up unread is cut off.
const MAX_QUEUED: usize = 64 << 20;
const MAX_RULES: usize = 4096;
const MAX_NAMES: usize = 512;
const MAX_OWED: usize = 8192;
const MAX_HELD: usize = 1024;
/// How long a service started on demand has to show up.
const START_TIMEOUT: Duration = Duration::from_secs(25);

const E_FAILED: &str = "org.freedesktop.DBus.Error.Failed";
const E_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";
const E_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const E_NO_OWNER: &str = "org.freedesktop.DBus.Error.NameHasNoOwner";
const E_UNKNOWN_SERVICE: &str = "org.freedesktop.DBus.Error.ServiceUnknown";
const E_UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const E_LIMITS: &str = "org.freedesktop.DBus.Error.LimitsExceeded";
const E_NO_REPLY: &str = "org.freedesktop.DBus.Error.NoReply";

const USAGE: &str = "usage: bus-daemon --system | --session [options]
  --socket PATH    listen here instead of the usual place
  --config FILE    names and rules (default /etc/bus-daemon/system.toml
                   or session.toml, with the folders system.d or session.d
                   there and in /usr/share/bus-daemon)
  --names DIR      with --config: take names that aren't in FILE from the
                   files in DIR; given twice, the first goes before the next
  --ready-fd N     write a line to this descriptor once listening";

macro_rules! log {
    ($($t:tt)*) => { eprintln!("bus-daemon: {}", format_args!($($t)*)) };
}

type Fail = (&'static str, String);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Proving who it is, before any message.
    Login { first: bool, challenged: bool, proven: bool },
    /// Logged in, hasn't said Hello yet.
    Quiet,
    Up,
    Monitor,
}

struct Piece {
    data: Rc<Vec<u8>>,
    fds: Rc<Vec<OwnedFd>>,
    sent: usize,
}

struct Peer {
    sock: OwnedFd,
    who: sock::Peer,
    stage: Stage,
    takes_fds: bool,
    inbuf: Vec<u8>,
    infds: VecDeque<OwnedFd>,
    out: VecDeque<Piece>,
    queued: usize,
    writing: bool,
    names: Vec<String>,
    rules: Vec<Rule>,
    /// Calls it hasn't answered yet: (who asked, their serial).
    owed: HashSet<(u64, u32)>,
}

#[derive(Clone)]
struct Owner {
    id: u64,
    replaceable: bool,
    no_queue: bool,
}

enum Held {
    Message { from: u64, header: Box<Header>, data: Rc<Vec<u8>>, fds: Rc<Vec<OwnedFd>> },
    Start { from: u64, serial: u32 },
}

/// A name nobody holds yet, whose service has been asked to start.
struct Waiting {
    since: Instant,
    held: Vec<Held>,
    asked: Option<UnixStream>,
    answer: Vec<u8>,
}

struct Bus {
    system: bool,
    uid: u32,
    config: PathBuf,
    config_required: bool,
    folders: Vec<PathBuf>,
    policy: Policy,
    supervisor: PathBuf,
    epoll: OwnedFd,
    listener: UnixListener,
    guid: String,
    machine_id: String,
    peers: HashMap<u64, Peer>,
    names: HashMap<String, Vec<Owner>>,
    waiting: HashMap<String, Waiting>,
    doomed: Vec<(u64, String)>,
    next_id: u64,
    serial: u32,
}

fn unique(id: u64) -> String {
    format!(":1.{id}")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn json(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn epoll_ctl(epoll: RawFd, op: i32, fd: RawFd, events: u32, token: u64) {
    let mut ev = libc::epoll_event { events, u64: token };
    unsafe { libc::epoll_ctl(epoll, op, fd, &mut ev) };
}

const T_LISTENER: u64 = 0;
const T_SIGNAL: u64 = 1;
const T_PEER: u64 = 16;

impl Bus {
    fn holder(&self, name: &str) -> Option<u64> {
        self.names.get(name).and_then(|q| q.first()).map(|o| o.id)
    }

    /// The connection a name stands for right now.
    fn resolve(&self, name: &str) -> Option<u64> {
        match name.strip_prefix(":1.") {
            Some(n) => n.parse().ok().filter(|id| self.peers.get(id).is_some_and(|p| p.stage == Stage::Up)),
            None => self.holder(name),
        }
    }

    fn next_serial(&mut self) -> u32 {
        self.serial = self.serial.wrapping_add(1).max(1);
        self.serial
    }

    fn doom(&mut self, id: u64, why: impl Into<String>) {
        if !self.doomed.iter().any(|(d, _)| *d == id) {
            self.doomed.push((id, why.into()));
        }
    }

    fn accept(&mut self) {
        while let Ok((stream, _)) = self.listener.accept() {
            let Ok(who) = sock::peer(stream.as_raw_fd()) else { continue };
            if !self.system && who.uid != self.uid && who.uid != 0 {
                continue;
            }
            let theirs = self.peers.values().filter(|p| p.who.uid == who.uid).count();
            if self.peers.len() >= MAX_PEERS || (who.uid != 0 && who.uid != self.uid && theirs >= MAX_PEERS_PER_USER) {
                log!("too many connections; turned one away (user {})", who.uid);
                continue;
            }
            let _ = stream.set_nonblocking(true);
            let id = self.next_id;
            self.next_id += 1;
            epoll_ctl(self.epoll.as_raw_fd(), libc::EPOLL_CTL_ADD, stream.as_raw_fd(), libc::EPOLLIN as u32, T_PEER + id);
            self.peers.insert(
                id,
                Peer {
                    sock: stream.into(),
                    who,
                    stage: Stage::Login { first: true, challenged: false, proven: false },
                    takes_fds: false,
                    inbuf: Vec::new(),
                    infds: VecDeque::new(),
                    out: VecDeque::new(),
                    queued: 0,
                    writing: false,
                    names: Vec::new(),
                    rules: Vec::new(),
                    owed: HashSet::new(),
                },
            );
        }
    }

    fn deliver(&mut self, to: u64, data: Rc<Vec<u8>>, fds: Rc<Vec<OwnedFd>>) {
        let Some(p) = self.peers.get_mut(&to) else { return };
        p.queued += data.len();
        p.out.push_back(Piece { data, fds, sent: 0 });
        if p.queued > MAX_QUEUED {
            self.doom(to, "it stopped reading and too much piled up");
        } else if !p.writing {
            self.flush(to);
        }
    }

    fn flush(&mut self, id: u64) {
        let Some(p) = self.peers.get_mut(&id) else { return };
        let fd = p.sock.as_raw_fd();
        let mut failed = None;
        while let Some(piece) = p.out.front_mut() {
            let fds: &[OwnedFd] = if piece.sent == 0 { &piece.fds } else { &[] };
            match sock::send(fd, &piece.data[piece.sent..], fds) {
                Ok(n) => {
                    piece.sent += n;
                    p.queued -= n;
                    if piece.sent == piece.data.len() {
                        p.out.pop_front();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    failed = Some(e.to_string());
                    break;
                }
            }
        }
        let want = !p.out.is_empty();
        if want != p.writing {
            p.writing = want;
            let events = libc::EPOLLIN as u32 | if want { libc::EPOLLOUT as u32 } else { 0 };
            epoll_ctl(self.epoll.as_raw_fd(), libc::EPOLL_CTL_MOD, fd, events, T_PEER + id);
        }
        if let Some(e) = failed {
            self.doom(id, e);
        }
    }

    fn readable(&mut self, id: u64) {
        let Some(p) = self.peers.get_mut(&id) else { return };
        let mut closed = None;
        for _ in 0..16 {
            match sock::recv(p.sock.as_raw_fd(), &mut p.inbuf, &mut p.infds) {
                Ok(0) => {
                    closed = Some(String::new());
                    break;
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    closed = Some(e.to_string());
                    break;
                }
            }
        }
        loop {
            let Some(p) = self.peers.get_mut(&id) else { return };
            if self.doomed.iter().any(|(d, _)| *d == id) {
                return;
            }
            if let Stage::Login { .. } = p.stage {
                let start = matches!(p.stage, Stage::Login { first: true, .. }) as usize;
                let Some(end) = p.inbuf.windows(2).position(|w| w == b"\r\n") else {
                    if p.inbuf.len() > 16384 {
                        self.doom(id, "login line too long");
                    }
                    break;
                };
                if !p.infds.is_empty() || (start == 1 && p.inbuf[0] != 0) {
                    self.doom(id, "it doesn't speak the login protocol");
                    return;
                }
                let line = String::from_utf8_lossy(&p.inbuf[start..end]).into_owned();
                p.inbuf.drain(..end + 2);
                self.login(id, &line);
                continue;
            }
            if p.inbuf.len() < 16 {
                break;
            }
            let total = match wire::total_len(&p.inbuf) {
                Ok(t) => t,
                Err(e) => {
                    self.doom(id, e);
                    return;
                }
            };
            if p.inbuf.len() < total {
                break;
            }
            let rest = p.inbuf.split_off(total);
            let data = std::mem::replace(&mut p.inbuf, rest);
            self.incoming(id, data);
        }
        if let Some(why) = closed {
            self.doom(id, why);
        }
    }

    /// One line of the login exchange. Only "the kernel says I am user N"
    /// (EXTERNAL) is accepted.
    fn login(&mut self, id: u64, line: &str) {
        let Some(p) = self.peers.get_mut(&id) else { return };
        let Stage::Login { challenged, proven, .. } = p.stage else { return };
        let mut words = line.split(' ').filter(|w| !w.is_empty());
        let command = words.next().unwrap_or("");
        let args: Vec<&str> = words.collect();
        let claims = |given: Option<&&str>| given.is_none_or(|g| **g == hex(p.who.uid.to_string().as_bytes()));
        let ok = format!("OK {}", self.guid);
        let (answer, challenged, proven) = match command {
            "AUTH" if !proven && args.first() == Some(&"EXTERNAL") && args.len() == 1 => ("DATA".to_string(), true, false),
            "AUTH" if !proven && args.first() == Some(&"EXTERNAL") && claims(args.get(1)) => (ok, false, true),
            "AUTH" if !proven => ("REJECTED EXTERNAL".to_string(), false, false),
            "DATA" if challenged && claims(args.first()) => (ok, false, true),
            "DATA" if challenged => ("REJECTED EXTERNAL".to_string(), false, false),
            "NEGOTIATE_UNIX_FD" if proven && args.is_empty() => {
                p.takes_fds = true;
                ("AGREE_UNIX_FD".to_string(), false, true)
            }
            "BEGIN" if proven => {
                p.stage = Stage::Quiet;
                return;
            }
            "BEGIN" => {
                self.doom(id, "it skipped the login");
                return;
            }
            "CANCEL" | "ERROR" => {
                p.takes_fds = false;
                ("REJECTED EXTERNAL".to_string(), false, false)
            }
            _ => ("ERROR".to_string(), challenged, proven),
        };
        p.stage = Stage::Login { first: false, challenged, proven };
        self.deliver(id, Rc::new(format!("{answer}\r\n").into_bytes()), Rc::default());
    }

    fn incoming(&mut self, id: u64, data: Vec<u8>) {
        let header = match wire::parse(&data) {
            Ok(h) => h,
            Err(e) => return self.doom(id, format!("it sent a broken message ({e})")),
        };
        let p = self.peers.get_mut(&id).unwrap();
        let count = header.unix_fds as usize;
        if count > p.infds.len() || (count > 0 && !p.takes_fds) {
            return self.doom(id, "it sent a message without the file descriptors it announced");
        }
        let fds: Vec<OwnedFd> = p.infds.drain(..count).collect();
        let hello = header.kind == wire::METHOD_CALL
            && header.destination.as_deref() == Some(DRIVER)
            && header.member.as_deref() == Some("Hello");
        match p.stage {
            Stage::Quiet if !hello => return self.doom(id, "it sent messages before saying Hello"),
            Stage::Monitor => return self.doom(id, "it asked to only listen, then sent something"),
            _ => {}
        }
        let data = Rc::new(wire::stamp(&data, &header, &unique(id)));
        let fds = Rc::new(fds);
        self.overhear(Some(id), &header, &data, &fds);
        self.route(id, &header, data, fds);
    }

    /// Copies for the connections that asked to watch everything.
    fn overhear(&mut self, from: Option<u64>, h: &Header, data: &Rc<Vec<u8>>, fds: &Rc<Vec<OwnedFd>>) {
        if !self.peers.values().any(|p| p.stage == Stage::Monitor) {
            return;
        }
        let sender = from.map(unique).unwrap_or_else(|| DRIVER.to_string());
        let to = h.destination.as_deref().and_then(|d| self.resolve(d));
        let to_name = to.map(unique);
        let ends = Ends {
            sender: &sender,
            sender_holds: &|n| from.is_some() && self.holder(n) == from,
            destination: to_name.as_deref().or(h.destination.as_deref()),
            destination_holds: &|n| to.is_some() && self.holder(n) == to,
        };
        let watchers: Vec<u64> = self
            .peers
            .iter()
            .filter(|(_, p)| p.stage == Stage::Monitor && (p.rules.is_empty() || p.rules.iter().any(|r| r.matches(h, &ends))))
            .map(|(id, _)| *id)
            .collect();
        for id in watchers {
            let fds = if self.peers[&id].takes_fds { fds.clone() } else { Rc::default() };
            self.deliver(id, data.clone(), fds);
        }
    }

    fn caller(&self, id: u64) -> Caller<'_> {
        let who = &self.peers[&id].who;
        Caller { uid: who.uid, gids: &who.gids }
    }

    fn route(&mut self, from: u64, h: &Header, data: Rc<Vec<u8>>, fds: Rc<Vec<OwnedFd>>) {
        let Some(dest) = h.destination.as_deref() else {
            match h.kind {
                wire::SIGNAL => self.broadcast(Some(from), h, data, fds),
                wire::METHOD_CALL => {
                    let answer = self.peer_interface(h);
                    self.answer(from, h, answer);
                }
                _ => {}
            }
            return;
        };
        if dest == DRIVER {
            if h.kind == wire::METHOD_CALL {
                if let Some(answer) = self.driver(from, h, &data) {
                    self.answer(from, h, answer);
                }
            }
            return;
        }
        let Some(to) = self.resolve(dest) else {
            if h.kind != wire::METHOD_CALL {
                return;
            }
            let answer = if dest.starts_with(':') || h.flags & wire::NO_AUTO_START != 0 {
                Err((E_NO_OWNER, format!("Name \"{dest}\" does not exist")))
            } else if self.policy.service(dest).is_none() {
                Err((E_UNKNOWN_SERVICE, format!("The name {dest} is not on the bus and no service is set up to provide it")))
            } else if !self.policy.may_call_name(&self.caller(from), dest, h.interface.as_deref(), h.member.as_deref()) {
                Err((E_DENIED, format!("{} may not call this on {dest}", unique(from))))
            } else {
                let held = Held::Message { from, header: Box::new(h.clone()), data, fds };
                match self.hold(dest, held) {
                    Ok(()) => return,
                    Err(e) => Err(e),
                }
            };
            return self.answer(from, h, answer.map(|()| Body::new()));
        };
        let target = &self.peers[&to];
        if !fds.is_empty() && !target.takes_fds {
            let e = (E_FAILED, format!("{dest} can't be sent file descriptors"));
            return if h.kind == wire::METHOD_CALL { self.answer(from, h, Err(e)) } else { () };
        }
        match h.kind {
            wire::METHOD_CALL => {
                let names = target.names.iter().map(String::as_str).filter(|n| self.holder(n) == Some(to));
                if !self.policy.may_call(&self.caller(from), target.who.uid, names, h.interface.as_deref(), h.member.as_deref()) {
                    let e = (E_DENIED, format!("{} may not call this on {dest}", unique(from)));
                    return self.answer(from, h, Err(e));
                }
                if h.flags & wire::NO_REPLY_EXPECTED == 0 {
                    let target = self.peers.get_mut(&to).unwrap();
                    if target.owed.len() >= MAX_OWED {
                        let e = (E_LIMITS, format!("{dest} has too many unanswered calls"));
                        return self.answer(from, h, Err(e));
                    }
                    target.owed.insert((from, h.serial));
                }
            }
            wire::SIGNAL => {}
            _ => {
                // An answer only goes through if the call it answers did.
                let serial = h.reply_serial.unwrap_or(0);
                if !self.peers.get_mut(&from).unwrap().owed.remove(&(to, serial)) {
                    return;
                }
            }
        }
        self.deliver(to, data, fds);
    }

    /// Signals go to everyone who asked for that kind.
    fn broadcast(&mut self, from: Option<u64>, h: &Header, data: Rc<Vec<u8>>, fds: Rc<Vec<OwnedFd>>) {
        let sender = from.map(unique).unwrap_or_else(|| DRIVER.to_string());
        let ends = Ends {
            sender: &sender,
            sender_holds: &|n| from.is_some() && self.holder(n) == from,
            destination: None,
            destination_holds: &|_| false,
        };
        let targets: Vec<u64> = self
            .peers
            .iter()
            .filter(|(_, p)| p.stage == Stage::Up && (fds.is_empty() || p.takes_fds) && p.rules.iter().any(|r| r.matches(h, &ends)))
            .map(|(id, _)| *id)
            .collect();
        for id in targets {
            self.deliver(id, data.clone(), fds.clone());
        }
    }

    /// Sends a message the bus itself wrote.
    fn emit(&mut self, to: Option<u64>, out: Out, body: &Body, fds: Vec<OwnedFd>) {
        let name = to.map(unique);
        let out = Out {
            serial: self.next_serial(),
            sender: Some(DRIVER),
            destination: name.as_deref(),
            unix_fds: fds.len() as u32,
            ..out
        };
        let data = Rc::new(wire::build(&out, body));
        let fds = Rc::new(fds);
        let header = wire::parse(&data).expect("own messages are well-formed");
        self.overhear(None, &header, &data, &fds);
        match to {
            Some(to) => self.deliver(to, data, fds),
            None => self.broadcast(None, &header, data, fds),
        }
    }

    fn answer(&mut self, to: u64, h: &Header, result: Result<Body, Fail>) {
        self.answer_serial(to, h.serial, h.flags & wire::NO_REPLY_EXPECTED != 0, result);
    }

    fn answer_serial(&mut self, to: u64, serial: u32, unwanted: bool, result: Result<Body, Fail>) {
        if unwanted {
            return;
        }
        match result {
            Ok(body) => self.emit(Some(to), Out { kind: wire::METHOD_RETURN, reply_serial: Some(serial), ..Out::default() }, &body, Vec::new()),
            Err((name, text)) => self.emit(
                Some(to),
                Out { kind: wire::ERROR, error_name: Some(name), reply_serial: Some(serial), ..Out::default() },
                &Body::new().str(&text),
                Vec::new(),
            ),
        }
    }

    fn signal(&mut self, to: Option<u64>, member: &str, body: Body) {
        let out = Out { kind: wire::SIGNAL, path: Some(DRIVER_PATH), interface: Some(DRIVER), member: Some(member), ..Out::default() };
        self.emit(to, out, &body, Vec::new());
    }

    fn owner_changed(&mut self, name: &str, old: Option<u64>, new: Option<u64>) {
        let text = |id: Option<u64>| id.map(unique).unwrap_or_default();
        if let Some(old) = old.filter(|id| self.peers.contains_key(id)) {
            self.signal(Some(old), "NameLost", Body::new().str(name));
        }
        self.signal(None, "NameOwnerChanged", Body::new().str(name).str(&text(old)).str(&text(new)));
        if let Some(new) = new {
            self.signal(Some(new), "NameAcquired", Body::new().str(name));
            self.arrived(name);
        }
    }

    fn request_name(&mut self, from: u64, name: &str, flags: u32) -> Result<u32, Fail> {
        if !wire::valid_well_known(name) || name == DRIVER {
            return Err((E_ARGS, format!("\"{name}\" can't be asked for")));
        }
        let me = Owner { id: from, replaceable: flags & 1 != 0, no_queue: flags & 4 != 0 };
        let peer = &self.peers[&from];
        if !self.policy.may_own(peer.who.uid, name) {
            log!("refused: {} (user {}, pid {}) asked for the name {name}, which the configuration doesn't give it", unique(from), peer.who.uid, peer.who.pid);
            return Err((E_DENIED, format!("{} is not allowed to own the name {name}", unique(from))));
        }
        if peer.names.len() >= MAX_NAMES {
            return Err((E_LIMITS, "too many names".into()));
        }
        let queue = self.names.entry(name.to_string()).or_default();
        let position = queue.iter().position(|o| o.id == from);
        let mut join = position.is_none();
        let mut dropped = None;
        let (code, change) = if queue.is_empty() {
            queue.push(me);
            (1, Some((None, from)))
        } else if position == Some(0) {
            queue[0] = me;
            (4, None)
        } else if flags & 2 != 0 && queue[0].replaceable {
            if let Some(p) = position {
                queue.remove(p);
            }
            let old = queue[0].clone();
            if old.no_queue {
                queue.remove(0);
                dropped = Some(old.id);
            }
            queue.insert(0, me);
            (1, Some((Some(old.id), from)))
        } else if me.no_queue {
            if let Some(p) = position {
                queue.remove(p);
                dropped = Some(from);
            }
            join = false;
            (3, None)
        } else {
            match position {
                Some(p) => queue[p] = me,
                None => queue.push(me),
            }
            (2, None)
        };
        if join {
            self.peers.get_mut(&from).unwrap().names.push(name.to_string());
        }
        if let Some(p) = dropped.and_then(|id| self.peers.get_mut(&id)) {
            p.names.retain(|n| n != name);
        }
        if let Some((old, new)) = change {
            self.owner_changed(name, old, Some(new));
        }
        Ok(code)
    }

    fn release_name(&mut self, from: u64, name: &str) -> Result<u32, Fail> {
        if !wire::valid_well_known(name) || name == DRIVER {
            return Err((E_ARGS, format!("\"{name}\" can't be released")));
        }
        let Some(queue) = self.names.get_mut(name) else { return Ok(2) };
        let Some(position) = queue.iter().position(|o| o.id == from) else { return Ok(3) };
        queue.remove(position);
        let next = queue.first().map(|o| o.id);
        if queue.is_empty() {
            self.names.remove(name);
        }
        self.peers.get_mut(&from).unwrap().names.retain(|n| n != name);
        if position == 0 {
            self.owner_changed(name, Some(from), next);
        }
        Ok(1)
    }

    fn remove(&mut self, id: u64, why: &str) {
        let Some(peer) = self.peers.remove(&id) else { return };
        epoll_ctl(self.epoll.as_raw_fd(), libc::EPOLL_CTL_DEL, peer.sock.as_raw_fd(), 0, 0);
        if !why.is_empty() {
            log!("dropped {} (user {}, pid {}): {why}", unique(id), peer.who.uid, peer.who.pid);
        }
        for name in &peer.names {
            let Some(queue) = self.names.get_mut(name) else { continue };
            let Some(position) = queue.iter().position(|o| o.id == id) else { continue };
            queue.remove(position);
            let next = queue.first().map(|o| o.id);
            if queue.is_empty() {
                self.names.remove(name);
            }
            if position == 0 {
                self.owner_changed(name, Some(id), next);
            }
        }
        if peer.stage == Stage::Up {
            self.owner_changed(&unique(id), Some(id), None);
        }
        for (asker, serial) in peer.owed {
            let e = (E_NO_REPLY, "the program this call went to left the bus without answering".to_string());
            self.answer_serial(asker, serial, false, Err(e));
        }
    }

    fn reap(&mut self) {
        while let Some((id, why)) = self.doomed.pop() {
            self.remove(id, &why);
        }
    }

    // ---- starting services on demand ----

    fn hold(&mut self, name: &str, item: Held) -> Result<(), Fail> {
        let waiting = self.waiting.entry(name.to_string()).or_insert_with(|| Waiting {
            since: Instant::now(),
            held: Vec::new(),
            asked: None,
            answer: Vec::new(),
        });
        if waiting.held.len() >= MAX_HELD {
            return Err((E_LIMITS, format!("too much is already waiting for {name} to start")));
        }
        waiting.held.push(item);
        self.ask_supervisor(name);
        Ok(())
    }

    fn ask_supervisor(&mut self, name: &str) {
        let Some(service) = self.policy.service(name).map(str::to_string) else { return };
        let Some(waiting) = self.waiting.get_mut(name) else { return };
        if waiting.asked.is_some() {
            return;
        }
        // No supervisor yet (early in a login) just means trying again.
        let Ok(mut stream) = UnixStream::connect(&self.supervisor) else { return };
        let request = format!("{{\"cmd\":\"start\",\"names\":[{}],\"wait\":false}}\n", json(&service));
        if stream.write_all(request.as_bytes()).is_ok() && stream.set_nonblocking(true).is_ok() {
            log!("asked supervisor to start {service} (for {name})");
            waiting.asked = Some(stream);
        }
    }

    /// Called every so often while something is waiting.
    fn check_waiting(&mut self) {
        let names: Vec<String> = self.waiting.keys().cloned().collect();
        for name in names {
            self.ask_supervisor(&name);
            let waiting = self.waiting.get_mut(&name).unwrap();
            let mut refused = None;
            if let Some(stream) = &mut waiting.asked {
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = stream.read(&mut buf) {
                    waiting.answer.extend_from_slice(&buf[..n]);
                }
                let answer = String::from_utf8_lossy(&waiting.answer);
                if answer.contains('\n') && (answer.contains("\"ok\":false") || answer.contains("\"kind\":\"error\"")) {
                    let said = answer.split("\"message\":\"").nth(1).and_then(|m| m.split('"').next()).unwrap_or("no reason given");
                    refused = Some(format!("supervisor couldn't start it: {said}"));
                }
            }
            if refused.is_none() && waiting.since.elapsed() > START_TIMEOUT {
                refused = Some(format!("it didn't appear within {} seconds", START_TIMEOUT.as_secs()));
            }
            if let Some(why) = refused {
                log!("{name} didn't start: {why}");
                let waiting = self.waiting.remove(&name).unwrap();
                for item in waiting.held {
                    let e = (E_UNKNOWN_SERVICE, format!("{name} could not be started: {why}"));
                    match item {
                        Held::Message { from, header, .. } => self.answer(from, &header, Err(e)),
                        Held::Start { from, serial } => self.answer_serial(from, serial, false, Err(e)),
                    }
                }
            }
        }
    }

    /// A name just got a holder: pass on what was waiting for it.
    fn arrived(&mut self, name: &str) {
        let Some(waiting) = self.waiting.remove(name) else { return };
        for item in waiting.held {
            match item {
                Held::Message { from, header, data, fds } if self.peers.contains_key(&from) => self.route(from, &header, data, fds),
                Held::Start { from, serial } => self.answer_serial(from, serial, false, Ok(Body::new().u32(1))),
                _ => {}
            }
        }
    }

    fn set_environment(&mut self, vars: &[(&str, &str)]) {
        let Ok(mut stream) = UnixStream::connect(&self.supervisor) else { return };
        let pairs: Vec<String> = vars.iter().map(|(k, v)| format!("[{},{}]", json(k), json(v))).collect();
        let _ = stream.write_all(format!("{{\"cmd\":\"set-env\",\"vars\":[{}]}}\n", pairs.join(",")).as_bytes());
    }

    fn reload(&mut self) -> Result<(), String> {
        let (policy, notes) = Policy::load(&self.config, &self.folders, self.system, self.config_required)?;
        notes.iter().for_each(|n| log!("{n}"));
        self.policy = policy;
        Ok(())
    }

    // ---- the bus's own methods ----

    fn peer_interface(&mut self, h: &Header) -> Result<Body, Fail> {
        match (h.interface.as_deref(), h.member.as_deref().unwrap_or("")) {
            (Some("org.freedesktop.DBus.Peer") | None, "Ping") => Ok(Body::new()),
            (Some("org.freedesktop.DBus.Peer") | None, "GetMachineId") => Ok(Body::new().str(&self.machine_id)),
            (_, member) => Err((E_UNKNOWN_METHOD, format!("there is no method {member} here"))),
        }
    }

    /// The connection a method argument names, or the reason there isn't one.
    fn named(&self, name: &str) -> Result<u64, Fail> {
        self.resolve(name).ok_or((E_NO_OWNER, format!("The name {name} is not on the bus")))
    }

    /// None when the answer comes later.
    fn driver(&mut self, from: u64, h: &Header, data: &[u8]) -> Option<Result<Body, Fail>> {
        let member = h.member.as_deref().unwrap_or("");
        let interface = h.interface.as_deref().unwrap_or(DRIVER);
        let mut args = wire::Args::new(data, h);
        let takes = |sig: &str| {
            if h.signature == sig { Ok(()) } else { Err((E_ARGS, format!("{member} takes \"{sig}\", not \"{}\"", h.signature))) }
        };
        let bad = |e: &str| (E_ARGS, e.to_string());
        let privileged = [0, self.uid].contains(&self.peers[&from].who.uid);
        let result = (|| -> Result<Option<Body>, Fail> {
            Ok(Some(match (interface, member) {
                (DRIVER, "Hello") => {
                    takes("")?;
                    let peer = self.peers.get_mut(&from).unwrap();
                    if peer.stage != Stage::Quiet {
                        return Err((E_FAILED, "Already said Hello".into()));
                    }
                    peer.stage = Stage::Up;
                    self.answer(from, h, Ok(Body::new().str(&unique(from))));
                    self.signal(None, "NameOwnerChanged", Body::new().str(&unique(from)).str("").str(&unique(from)));
                    self.signal(Some(from), "NameAcquired", Body::new().str(&unique(from)));
                    return Ok(None);
                }
                (DRIVER, "RequestName") => {
                    takes("su")?;
                    let (name, flags) = (args.str().map_err(bad)?, args.u32().map_err(bad)?);
                    let code = self.request_name(from, name, flags)?;
                    Body::new().u32(code)
                }
                (DRIVER, "ReleaseName") => {
                    takes("s")?;
                    let code = self.release_name(from, args.str().map_err(bad)?)?;
                    Body::new().u32(code)
                }
                (DRIVER, "ListQueuedOwners") => {
                    takes("s")?;
                    let name = args.str().map_err(bad)?;
                    let queue = self.names.get(name).ok_or((E_NO_OWNER, format!("The name {name} is not on the bus")))?;
                    Body::new().strs(&queue.iter().map(|o| unique(o.id)).collect::<Vec<_>>())
                }
                (DRIVER, "ListNames") => {
                    takes("")?;
                    let mut names = vec![DRIVER.to_string()];
                    let mut ids: Vec<u64> = self.peers.iter().filter(|(_, p)| p.stage == Stage::Up).map(|(id, _)| *id).collect();
                    ids.sort_unstable();
                    names.extend(ids.into_iter().map(unique));
                    let mut known: Vec<String> = self.names.keys().cloned().collect();
                    known.sort_unstable();
                    names.extend(known);
                    Body::new().strs(&names)
                }
                (DRIVER, "ListActivatableNames") => {
                    takes("")?;
                    let mut names = vec![DRIVER];
                    names.extend(self.policy.services());
                    Body::new().strs(&names)
                }
                (DRIVER, "NameHasOwner") => {
                    takes("s")?;
                    let name = args.str().map_err(bad)?;
                    Body::new().bool(name == DRIVER || self.resolve(name).is_some())
                }
                (DRIVER, "GetNameOwner") => {
                    takes("s")?;
                    let name = args.str().map_err(bad)?;
                    if name == DRIVER { Body::new().str(DRIVER) } else { Body::new().str(&unique(self.named(name)?)) }
                }
                (DRIVER, "StartServiceByName") => {
                    takes("su")?;
                    let name = args.str().map_err(bad)?;
                    if name == DRIVER || self.resolve(name).is_some() {
                        Body::new().u32(2)
                    } else if self.policy.service(name).is_none() {
                        return Err((E_UNKNOWN_SERVICE, format!("no service is set up to provide {name}")));
                    } else {
                        self.hold(name, Held::Start { from, serial: h.serial })?;
                        return Ok(None);
                    }
                }
                (DRIVER, "UpdateActivationEnvironment") => {
                    takes("a{ss}")?;
                    if self.system || !privileged {
                        return Err((E_DENIED, "the environment of services isn't set through this bus".into()));
                    }
                    self.set_environment(&args.pairs().map_err(bad)?);
                    Body::new()
                }
                (DRIVER, "AddMatch") => {
                    takes("s")?;
                    let rule = rule::parse(args.str().map_err(bad)?).map_err(|e| ("org.freedesktop.DBus.Error.MatchRuleInvalid", e))?;
                    let peer = self.peers.get_mut(&from).unwrap();
                    if peer.rules.len() >= MAX_RULES {
                        return Err((E_LIMITS, "too many match rules".into()));
                    }
                    peer.rules.push(rule);
                    Body::new()
                }
                (DRIVER, "RemoveMatch") => {
                    takes("s")?;
                    let rule = rule::parse(args.str().map_err(bad)?).map_err(|e| ("org.freedesktop.DBus.Error.MatchRuleInvalid", e))?;
                    let rules = &mut self.peers.get_mut(&from).unwrap().rules;
                    let at = rules.iter().rposition(|r| *r == rule).ok_or(("org.freedesktop.DBus.Error.MatchRuleNotFound", "there is no such match rule".to_string()))?;
                    rules.remove(at);
                    Body::new()
                }
                (DRIVER, "GetId") => {
                    takes("")?;
                    Body::new().str(&self.guid)
                }
                (DRIVER, "GetConnectionUnixUser") => {
                    takes("s")?;
                    let name = args.str().map_err(bad)?;
                    Body::new().u32(if name == DRIVER { self.uid } else { self.peers[&self.named(name)?].who.uid })
                }
                (DRIVER, "GetConnectionUnixProcessID") => {
                    takes("s")?;
                    let name = args.str().map_err(bad)?;
                    Body::new().u32(if name == DRIVER { std::process::id() } else { self.peers[&self.named(name)?].who.pid })
                }
                (DRIVER, "GetConnectionCredentials") => {
                    takes("s")?;
                    let name = args.str().map_err(bad)?;
                    if name == DRIVER {
                        Body::new().dict(&[("UnixUserID", Value::U32(self.uid)), ("ProcessID", Value::U32(std::process::id()))])
                    } else {
                        let who = &self.peers[&self.named(name)?].who;
                        let mut entries = vec![
                            ("UnixUserID", Value::U32(who.uid)),
                            ("ProcessID", Value::U32(who.pid)),
                            ("UnixGroupIDs", Value::U32s(who.gids.clone())),
                        ];
                        let mut fds = Vec::new();
                        if self.peers[&from].takes_fds {
                            if let Some(copy) = who.pidfd.as_ref().and_then(|fd| fd.try_clone().ok()) {
                                entries.push(("ProcessFD", Value::Fd(0)));
                                fds.push(copy);
                            }
                        }
                        let body = Body::new().dict(&entries);
                        if h.flags & wire::NO_REPLY_EXPECTED == 0 {
                            self.emit(Some(from), Out { kind: wire::METHOD_RETURN, reply_serial: Some(h.serial), ..Out::default() }, &body, fds);
                        }
                        return Ok(None);
                    }
                }
                (DRIVER, "GetAdtAuditSessionData") => return Err(("org.freedesktop.DBus.Error.AdtAuditDataUnknown", "this isn't Solaris".into())),
                (DRIVER, "GetConnectionSELinuxSecurityContext") => {
                    return Err(("org.freedesktop.DBus.Error.SELinuxSecurityContextUnknown", "SELinux isn't in use".into()));
                }
                (DRIVER, "ReloadConfig") => {
                    takes("")?;
                    if !privileged {
                        return Err((E_DENIED, "only root or the bus's own user may do that".into()));
                    }
                    self.reload().map_err(|e| (E_FAILED, e))?;
                    Body::new()
                }
                ("org.freedesktop.DBus.Monitoring", "BecomeMonitor") => {
                    takes("asu")?;
                    if !privileged {
                        return Err((E_DENIED, "only root or the bus's own user may watch everything".into()));
                    }
                    let rules = args.strs().map_err(bad)?.into_iter().map(rule::parse).collect::<Result<Vec<_>, _>>();
                    let rules = rules.map_err(|e| ("org.freedesktop.DBus.Error.MatchRuleInvalid", e))?;
                    self.answer(from, h, Ok(Body::new()));
                    for name in self.peers[&from].names.clone() {
                        let _ = self.release_name(from, &name);
                    }
                    self.owner_changed(&unique(from), Some(from), None);
                    let peer = self.peers.get_mut(&from).unwrap();
                    peer.stage = Stage::Monitor;
                    peer.rules = rules;
                    return Ok(None);
                }
                ("org.freedesktop.DBus.Peer", _) => self.peer_interface(h)?,
                ("org.freedesktop.DBus.Introspectable", "Introspect") => Body::new().str(INTROSPECTION),
                ("org.freedesktop.DBus.Properties", "Get") => {
                    takes("ss")?;
                    args.str().map_err(bad)?;
                    match args.str().map_err(bad)? {
                        "Features" => Body::new().variant_strs::<&str>(&[]),
                        "Interfaces" => Body::new().variant_strs(&["org.freedesktop.DBus.Monitoring"]),
                        other => return Err(("org.freedesktop.DBus.Error.UnknownProperty", format!("there is no property {other}"))),
                    }
                }
                ("org.freedesktop.DBus.Properties", "GetAll") => {
                    takes("s")?;
                    Body::new().dict(&[("Features", Value::Strs(Vec::new())), ("Interfaces", Value::Strs(vec!["org.freedesktop.DBus.Monitoring".into()]))])
                }
                ("org.freedesktop.DBus.Properties", "Set") => {
                    return Err(("org.freedesktop.DBus.Error.PropertyReadOnly", "the bus's properties can't be set".into()));
                }
                _ => return Err((E_UNKNOWN_METHOD, format!("the bus has no method {interface}.{member}"))),
            }))
        })();
        result.transpose()
    }
}

const INTROSPECTION: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
 <interface name="org.freedesktop.DBus">
  <method name="Hello"><arg direction="out" type="s"/></method>
  <method name="RequestName"><arg direction="in" type="s"/><arg direction="in" type="u"/><arg direction="out" type="u"/></method>
  <method name="ReleaseName"><arg direction="in" type="s"/><arg direction="out" type="u"/></method>
  <method name="StartServiceByName"><arg direction="in" type="s"/><arg direction="in" type="u"/><arg direction="out" type="u"/></method>
  <method name="UpdateActivationEnvironment"><arg direction="in" type="a{ss}"/></method>
  <method name="NameHasOwner"><arg direction="in" type="s"/><arg direction="out" type="b"/></method>
  <method name="ListNames"><arg direction="out" type="as"/></method>
  <method name="ListActivatableNames"><arg direction="out" type="as"/></method>
  <method name="AddMatch"><arg direction="in" type="s"/></method>
  <method name="RemoveMatch"><arg direction="in" type="s"/></method>
  <method name="GetNameOwner"><arg direction="in" type="s"/><arg direction="out" type="s"/></method>
  <method name="ListQueuedOwners"><arg direction="in" type="s"/><arg direction="out" type="as"/></method>
  <method name="GetConnectionUnixUser"><arg direction="in" type="s"/><arg direction="out" type="u"/></method>
  <method name="GetConnectionUnixProcessID"><arg direction="in" type="s"/><arg direction="out" type="u"/></method>
  <method name="GetConnectionCredentials"><arg direction="in" type="s"/><arg direction="out" type="a{sv}"/></method>
  <method name="ReloadConfig"/>
  <method name="GetId"><arg direction="out" type="s"/></method>
  <property name="Features" type="as" access="read"/>
  <property name="Interfaces" type="as" access="read"/>
  <signal name="NameOwnerChanged"><arg type="s"/><arg type="s"/><arg type="s"/></signal>
  <signal name="NameLost"><arg type="s"/></signal>
  <signal name="NameAcquired"><arg type="s"/></signal>
 </interface>
 <interface name="org.freedesktop.DBus.Monitoring">
  <method name="BecomeMonitor"><arg direction="in" type="as"/><arg direction="in" type="u"/></method>
 </interface>
 <interface name="org.freedesktop.DBus.Properties">
  <method name="Get"><arg direction="in" type="s"/><arg direction="in" type="s"/><arg direction="out" type="v"/></method>
  <method name="GetAll"><arg direction="in" type="s"/><arg direction="out" type="a{sv}"/></method>
  <method name="Set"><arg direction="in" type="s"/><arg direction="in" type="s"/><arg direction="in" type="v"/></method>
 </interface>
 <interface name="org.freedesktop.DBus.Introspectable">
  <method name="Introspect"><arg direction="out" type="s"/></method>
 </interface>
 <interface name="org.freedesktop.DBus.Peer">
  <method name="Ping"/>
  <method name="GetMachineId"><arg direction="out" type="s"/></method>
 </interface>
</node>
"#;

fn random_hex() -> String {
    let mut bytes = [0u8; 16];
    unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), 0) };
    hex(&bytes)
}

/// Root keeps its name but none of its special powers.
fn drop_capabilities() -> std::io::Result<()> {
    #[repr(C)]
    struct Head {
        version: u32,
        pid: i32,
    }
    let head = Head { version: 0x2008_0522, pid: 0 };
    let data = [[0u32; 3]; 2];
    let done = unsafe { libc::syscall(libc::SYS_capset, &head, data.as_ptr()) } == 0
        && unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0;
    if done { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

fn listen(path: &Path, system: bool) -> Result<UnixListener, String> {
    let at = |e: std::io::Error| format!("{}: {e}", path.display());
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(at)?;
    }
    if UnixStream::connect(path).is_ok() {
        return Err(format!("{}: another bus is already listening there", path.display()));
    }
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).map_err(at)?;
    let mode = if system { 0o666 } else { 0o600 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(at)?;
    listener.set_nonblocking(true).map_err(at)?;
    Ok(listener)
}

fn signals() -> std::io::Result<OwnedFd> {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::sigaddset(&mut set, s);
        }
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        match libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) {
            -1 => Err(std::io::Error::last_os_error()),
            fd => Ok(OwnedFd::from_raw_fd(fd)),
        }
    }
}

fn run() -> Result<(), String> {
    let mut system = None;
    let (mut socket, mut config, mut ready_fd) = (None, None, None);
    let mut folders = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--system" => system = Some(true),
            "--session" => system = Some(false),
            "--socket" => socket = args.next().map(PathBuf::from),
            "--config" => config = args.next().map(PathBuf::from),
            "--names" => folders.extend(args.next().map(PathBuf::from)),
            "--ready-fd" => ready_fd = args.next().and_then(|n| n.parse::<RawFd>().ok()),
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => {
                eprintln!("{USAGE}");
                std::process::exit(2);
            }
        }
    }
    let Some(system) = system else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    let uid = unsafe { libc::geteuid() };
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(format!("/run/user/{uid}")));
    let socket = socket.unwrap_or_else(|| if system { "/run/dbus/system_bus_socket".into() } else { runtime.join("bus") });
    let config_required = config.is_some();
    let kind = if system { "system" } else { "session" };
    let config = config.unwrap_or_else(|| {
        folders = ["/etc", "/usr/share"].map(|d| format!("{d}/bus-daemon/{kind}.d").into()).into();
        format!("/etc/bus-daemon/{kind}.toml").into()
    });
    let (policy, notes) = match Policy::load(&config, &folders, system, config_required) {
        Ok(loaded) => loaded,
        Err(e) => {
            log!("{e}");
            std::process::exit(78);
        }
    };
    notes.iter().for_each(|n| log!("{n}"));

    let listener = listen(&socket, system)?;
    let signals = signals().map_err(|e| e.to_string())?;
    let epoll = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if epoll < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let epoll = unsafe { OwnedFd::from_raw_fd(epoll) };
    epoll_ctl(epoll.as_raw_fd(), libc::EPOLL_CTL_ADD, listener.as_raw_fd(), libc::EPOLLIN as u32, T_LISTENER);
    epoll_ctl(epoll.as_raw_fd(), libc::EPOLL_CTL_ADD, signals.as_raw_fd(), libc::EPOLLIN as u32, T_SIGNAL);

    let machine_id = std::fs::read_to_string("/etc/machine-id").map(|s| s.trim().to_string()).ok().filter(|s| s.len() == 32).unwrap_or_else(random_hex);
    if uid == 0 {
        drop_capabilities().map_err(|e| format!("can't drop privileges: {e}"))?;
    }
    // /etc and /usr are for the configuration and looking up users.
    let socket_dir = socket.parent().unwrap_or(Path::new("/")).to_string_lossy().into_owned();
    match sandbox::lock_down(&["/etc", "/usr"], &[&socket_dir]) {
        Ok(true) => {}
        Ok(false) => log!("this kernel has no Landlock; running without file limits"),
        Err(e) => return Err(format!("can't give up file access: {e}")),
    }

    let mut bus = Bus {
        system,
        uid,
        config,
        config_required,
        folders,
        policy,
        supervisor: if system { "/run/supervisor.sock".into() } else { runtime.join("supervisor.sock") },
        epoll,
        listener,
        guid: random_hex(),
        machine_id,
        peers: HashMap::new(),
        names: HashMap::new(),
        waiting: HashMap::new(),
        doomed: Vec::new(),
        next_id: 0,
        serial: 0,
    };
    log!("{kind} bus listening on {}", socket.display());
    if let Some(fd) = ready_fd {
        let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
        let _ = writeln!(f, "unix:path={}", socket.display());
    }

    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
    'main: loop {
        let timeout = if bus.waiting.is_empty() { -1 } else { 250 };
        let n = unsafe { libc::epoll_wait(bus.epoll.as_raw_fd(), events.as_mut_ptr(), events.len() as i32, timeout) };
        for ev in &events[..n.max(0) as usize] {
            let (token, flags) = (ev.u64, ev.events);
            match token {
                T_LISTENER => bus.accept(),
                T_SIGNAL => {
                    let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
                    while unsafe { libc::read(signals.as_raw_fd(), (&raw mut info).cast(), std::mem::size_of_val(&info)) } > 0 {
                        if info.ssi_signo as i32 != libc::SIGHUP {
                            break 'main;
                        }
                        match bus.reload() {
                            Ok(()) => log!("configuration read again"),
                            Err(e) => log!("keeping the old configuration: {e}"),
                        }
                    }
                }
                _ => {
                    let id = token - T_PEER;
                    if flags & libc::EPOLLOUT as u32 != 0 {
                        bus.flush(id);
                    }
                    if flags & (libc::EPOLLIN | libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0 {
                        bus.readable(id);
                    }
                }
            }
            bus.reap();
        }
        if !bus.waiting.is_empty() {
            bus.check_waiting();
            bus.reap();
        }
    }
    let _ = std::fs::remove_file(&socket);
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        log!("{e}");
        std::process::exit(1);
    }
}
