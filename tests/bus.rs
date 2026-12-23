//! Runs the real daemon on a private socket and talks to it.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use bus::client::{Client, Message};
use bus::wire::{self, Args, Body, Out};

struct Daemon {
    child: Child,
    dir: PathBuf,
    socket: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn daemon(test: &str, kind: &str, config: &str) -> Daemon {
    daemon_with(test, kind, config, &[])
}

fn daemon_with(test: &str, kind: &str, config: &str, more: &[&str]) -> Daemon {
    let dir = std::env::temp_dir().join(format!("bus-daemon-test-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("bus");
    std::fs::write(dir.join("config.toml"), config).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_bus-daemon"))
        .args([kind, "--socket"])
        .arg(&socket)
        .arg("--config")
        .arg(dir.join("config.toml"))
        .args(["--ready-fd", "1"])
        .args(more.iter().flat_map(|folder| ["--names".into(), dir.join(folder)]))
        .env("XDG_RUNTIME_DIR", &dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert!(line.starts_with("unix:path="), "{line}");
    Daemon { child, dir, socket }
}

const WAIT: Duration = Duration::from_secs(5);
const BRIEF: Duration = Duration::from_millis(200);

fn text(m: &Message, index: usize) -> String {
    m.header.args[index].clone().unwrap().1
}

fn number(m: &Message) -> u32 {
    Args::new(&m.data, &m.header).u32().unwrap()
}

fn request(c: &mut Client, name: &str, flags: u32) -> Result<u32, String> {
    c.bus("RequestName", &Body::new().str(name).u32(flags)).map(|m| number(&m))
}

/// The next message that isn't one of the bus's own announcements.
fn next(c: &mut Client) -> Option<Message> {
    loop {
        let m = c.next(BRIEF).unwrap()?;
        if m.header.sender.as_deref() != Some("org.freedesktop.DBus") {
            return Some(m);
        }
    }
}

fn call(to: &str, member: &str) -> Out<'static> {
    let to: &'static str = Box::leak(to.to_string().into_boxed_str());
    let member: &'static str = Box::leak(member.to_string().into_boxed_str());
    Out { kind: wire::METHOD_CALL, destination: Some(to), path: Some("/thing"), interface: Some("org.example.Thing"), member: Some(member), ..Out::default() }
}

#[test]
fn calls_and_answers() {
    let d = daemon("calls", "--session", "");
    let mut service = Client::connect(&d.socket).unwrap();
    let mut user = Client::connect(&d.socket).unwrap();
    assert!(service.name.starts_with(":1.") && service.name != user.name);
    assert_eq!(request(&mut service, "org.example.Service", 0), Ok(1));

    let serial = user.send(call("org.example.Service", "Echo"), &Body::new().str("hi").u32(7), &[]).unwrap();
    let got = next(&mut service).unwrap();
    assert_eq!(got.header.sender.as_deref(), Some(user.name.as_str()), "the bus says who it is from");
    assert_eq!(got.header.member.as_deref(), Some("Echo"));
    assert_eq!(text(&got, 0), "hi");
    let reply = Out { kind: wire::METHOD_RETURN, destination: Some(&user.name), reply_serial: Some(got.header.serial), ..Out::default() };
    service.send(reply, &Body::new().str("hi back"), &[]).unwrap();
    let answer = user.answer_to(serial).unwrap();
    assert_eq!(text(&answer, 0), "hi back");
    assert_eq!(answer.header.sender.as_deref(), Some(service.name.as_str()));

    // An answer nobody asked for goes nowhere.
    let stray = Out { kind: wire::METHOD_RETURN, destination: Some(&user.name), reply_serial: Some(999), ..Out::default() };
    service.send(stray, &Body::new().str("surprise"), &[]).unwrap();
    assert!(next(&mut user).is_none());

    // A caller isn't left hanging when the service goes away.
    let serial = user.send(call("org.example.Service", "Slow"), &Body::new(), &[]).unwrap();
    assert!(next(&mut service).is_some());
    drop(service);
    assert!(user.answer_to(serial).unwrap_err().starts_with("org.freedesktop.DBus.Error.NoReply"));
    assert!(user.call("org.example.Service", "/thing", "org.example.Thing", "Echo", &Body::new()).unwrap_err().contains("ServiceUnknown"));
    assert!(user.call(":1.999", "/thing", "org.example.Thing", "Echo", &Body::new()).unwrap_err().contains("NameHasNoOwner"));
}

#[test]
fn names() {
    let d = daemon("names", "--session", "[names.\"org.example.Blocked\"]\nblocked = true\n");
    let mut a = Client::connect(&d.socket).unwrap();
    let mut b = Client::connect(&d.socket).unwrap();
    let owner = |c: &mut Client| c.bus("GetNameOwner", &Body::new().str("org.example.Name")).map(|m| text(&m, 0));

    assert!(request(&mut a, "org.example.Blocked", 0).unwrap_err().contains("AccessDenied"));
    assert!(request(&mut a, "not a name", 0).unwrap_err().contains("InvalidArgs"));
    assert!(request(&mut a, "org.freedesktop.DBus", 0).unwrap_err().contains("InvalidArgs"));
    assert!(owner(&mut a).unwrap_err().contains("NameHasNoOwner"));

    assert_eq!(request(&mut a, "org.example.Name", 0), Ok(1));
    assert_eq!(request(&mut a, "org.example.Name", 0), Ok(4), "already has it");
    assert_eq!(request(&mut b, "org.example.Name", 4), Ok(3), "taken, and b won't wait");
    assert_eq!(request(&mut b, "org.example.Name", 2), Ok(2), "a didn't allow replacing, so b waits");
    let queue = a.bus("ListQueuedOwners", &Body::new().str("org.example.Name")).unwrap();
    assert_eq!(Args::new(&queue.data, &queue.header).strs().unwrap(), [a.name.as_str(), b.name.as_str()]);

    // When a lets go, b is next in line.
    assert_eq!(number(&a.bus("ReleaseName", &Body::new().str("org.example.Name")).unwrap()), 1);
    assert_eq!(owner(&mut a).unwrap(), b.name);
    assert_eq!(number(&a.bus("ReleaseName", &Body::new().str("org.example.Name")).unwrap()), 3);
    assert_eq!(number(&a.bus("ReleaseName", &Body::new().str("org.example.Other")).unwrap()), 2);
    let acquired = loop {
        let m = b.next(WAIT).unwrap().unwrap();
        if m.header.member.as_deref() == Some("NameAcquired") && text(&m, 0) == "org.example.Name" {
            break m;
        }
    };
    assert_eq!(acquired.header.destination.as_deref(), Some(b.name.as_str()));

    // b now holds it and allows replacing: a takes over, b drops to the queue.
    assert_eq!(request(&mut b, "org.example.Name", 1), Ok(4));
    assert_eq!(request(&mut a, "org.example.Name", 2), Ok(1));
    assert_eq!(owner(&mut b).unwrap(), a.name);
    drop(a);
    std::thread::sleep(BRIEF);
    assert_eq!(owner(&mut b).unwrap(), b.name, "a left, so the name went back");

    let listed = b.bus("ListNames", &Body::new()).unwrap();
    let listed = Args::new(&listed.data, &listed.header).strs().unwrap().join(" ");
    assert!(listed.contains("org.freedesktop.DBus") && listed.contains("org.example.Name") && listed.contains(&b.name), "{listed}");
}

#[test]
fn signals_reach_who_asked() {
    let d = daemon("signals", "--session", "");
    let mut sender = Client::connect(&d.socket).unwrap();
    let mut wants = Client::connect(&d.socket).unwrap();
    let mut other = Client::connect(&d.socket).unwrap();
    wants.bus("AddMatch", &Body::new().str("type='signal',interface='org.example.Thing',member='Changed',arg0='yes'")).unwrap();
    other.bus("AddMatch", &Body::new().str("type='signal',member='Unrelated'")).unwrap();
    assert!(wants.bus("AddMatch", &Body::new().str("bogus='x'")).unwrap_err().contains("MatchRuleInvalid"));

    let signal = |arg: &str| -> (Out<'static>, Body) {
        (Out { kind: wire::SIGNAL, path: Some("/thing"), interface: Some("org.example.Thing"), member: Some("Changed"), ..Out::default() }, Body::new().str(arg))
    };
    let (out, body) = signal("no");
    sender.send(out, &body, &[]).unwrap();
    let (out, body) = signal("yes");
    sender.send(out, &body, &[]).unwrap();
    let got = next(&mut wants).unwrap();
    assert_eq!((text(&got, 0).as_str(), got.header.sender.as_deref()), ("yes", Some(sender.name.as_str())));
    assert!(next(&mut wants).is_none() && next(&mut other).is_none());

    wants.bus("RemoveMatch", &Body::new().str("type='signal',interface='org.example.Thing',member='Changed',arg0='yes'")).unwrap();
    assert!(wants.bus("RemoveMatch", &Body::new().str("type='signal'")).unwrap_err().contains("MatchRuleNotFound"));
    let (out, body) = signal("yes");
    sender.send(out, &body, &[]).unwrap();
    assert!(next(&mut wants).is_none());

    // Comings and goings are announced to those who ask.
    wants.bus("AddMatch", &Body::new().str("type='signal',sender='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.example.Watched'")).unwrap();
    while wants.next(BRIEF).unwrap().is_some() {}
    assert_eq!(request(&mut sender, "org.example.Watched", 0), Ok(1));
    let change = wants.next(WAIT).unwrap().unwrap();
    assert_eq!((text(&change, 0).as_str(), text(&change, 1).as_str(), text(&change, 2)), ("org.example.Watched", "", sender.name.clone()));
}

#[test]
fn file_descriptors_travel() {
    let d = daemon("fds", "--session", "");
    let mut a = Client::connect(&d.socket).unwrap();
    let mut b = Client::connect(&d.socket).unwrap();
    let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let theirs: OwnedFd = theirs.into();
    let out = Out { kind: wire::SIGNAL, destination: Some(&b.name), path: Some("/thing"), interface: Some("org.example.Thing"), member: Some("Take"), ..Out::default() };
    a.send(out, &Body::new().str("here"), &[theirs]).unwrap();
    let got = next(&mut b).unwrap();
    assert_eq!(got.fds.len(), 1);
    let mut passed = std::os::unix::net::UnixStream::from(got.fds.into_iter().next().unwrap());
    passed.write_all(b"through").unwrap();
    let mut buf = [0u8; 7];
    ours.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"through");

    // The bus hands out a handle on the process behind a connection.
    let creds = a.bus("GetConnectionCredentials", &Body::new().str(&b.name)).unwrap();
    assert_eq!(creds.fds.len(), 1);
    assert!(wire::describe(&creds.data, &creds.header).contains(&format!("\"ProcessID\": {}", std::process::id())));
}

#[test]
fn broken_clients_are_cut_off() {
    let d = daemon("broken", "--session", "");
    let mut skips_hello = Client::login(&d.socket).unwrap();
    skips_hello.send(call("org.example.X", "Y"), &Body::new(), &[]).unwrap();
    assert!(skips_hello.next(WAIT).is_err());

    let mut raw = std::os::unix::net::UnixStream::connect(&d.socket).unwrap();
    raw.write_all(b"\0AUTH EXTERNAL 30\r\n").unwrap();
    let mut buf = [0u8; 64];
    let n = raw.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"REJECTED EXTERNAL\r\n", "claiming to be root doesn't work");
    raw.write_all(b"AUTH EXTERNAL\r\n").unwrap();
    let n = raw.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"DATA\r\n");
    raw.write_all(b"DATA\r\n").unwrap();
    let n = raw.read(&mut buf).unwrap();
    assert!(buf[..n].starts_with(b"OK "));
    raw.write_all(b"BEGIN\r\nthis is not a message").unwrap();
    assert_eq!(raw.read(&mut buf).unwrap(), 0, "garbage ends the connection");

    // And the bus is still fine afterwards.
    assert!(Client::connect(&d.socket).is_ok());
}

#[test]
fn services_start_on_demand() {
    let d = daemon("demand", "--session", "[names.\"org.example.Lazy\"]\nservice = \"lazy\"\n[names.\"org.example.Broken\"]\nservice = \"broken\"\n");
    let supervisor = UnixListener::bind(d.dir.join("supervisor.sock")).unwrap();
    let mut user = Client::connect(&d.socket).unwrap();
    let serial = user.send(call("org.example.Lazy", "Wake"), &Body::new().str("early"), &[]).unwrap();

    let (mut asked, _) = supervisor.accept().unwrap();
    let mut line = String::new();
    BufReader::new(&asked).read_line(&mut line).unwrap();
    assert_eq!(line.trim(), r#"{"cmd":"start","names":["lazy"],"wait":false}"#);
    asked.write_all(b"{\"kind\":\"results\",\"results\":[{\"name\":\"lazy\",\"ok\":true,\"message\":\"starting\",\"last_lines\":[]}]}\n").unwrap();
    assert!(next(&mut user).is_none(), "still waiting");

    // The service comes up and gets the call that was held for it.
    let mut lazy = Client::connect(&d.socket).unwrap();
    assert_eq!(request(&mut lazy, "org.example.Lazy", 0), Ok(1));
    let held = next(&mut lazy).unwrap();
    assert_eq!((text(&held, 0).as_str(), held.header.sender.as_deref()), ("early", Some(user.name.as_str())));
    let reply = Out { kind: wire::METHOD_RETURN, destination: Some(&user.name), reply_serial: Some(held.header.serial), ..Out::default() };
    lazy.send(reply, &Body::new(), &[]).unwrap();
    assert!(user.answer_to(serial).is_ok());

    let listed = user.bus("ListActivatableNames", &Body::new()).unwrap();
    assert_eq!(Args::new(&listed.data, &listed.header).strs().unwrap(), ["org.freedesktop.DBus", "org.example.Broken", "org.example.Lazy"]);
    assert_eq!(number(&user.bus("StartServiceByName", &Body::new().str("org.example.Lazy").u32(0)).unwrap()), 2);

    // Supervisor saying no reaches the caller at once.
    let refuse = std::thread::spawn(move || {
        let (mut asked, _) = supervisor.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&asked).read_line(&mut line).unwrap();
        asked.write_all(b"{\"kind\":\"results\",\"results\":[{\"name\":\"broken\",\"ok\":false,\"message\":\"no such service\",\"last_lines\":[]}]}\n").unwrap();
        std::thread::sleep(Duration::from_secs(1));
    });
    let error = user.bus("StartServiceByName", &Body::new().str("org.example.Broken").u32(0)).unwrap_err();
    assert!(error.contains("ServiceUnknown") && error.contains("no such service"), "{error}");
    refuse.join().unwrap();
}

#[test]
fn system_bus_rules() {
    let me = unsafe { libc::geteuid() };
    if me == 0 {
        return;
    }
    let config = format!(
        "[names.\"org.example.Mine\"]\nowner = \"{me}\"\n[names.\"org.example.Roots\"]\nowner = \"0\"\n[names.\"org.example.Other\"]\nowner = \"{}\"\n",
        me + 1
    );
    let d = daemon("system", "--system", &config);
    let mut c = Client::connect(&d.socket).unwrap();
    assert_eq!(request(&mut c, "org.example.Mine", 0), Ok(1));
    assert!(request(&mut c, "org.example.Roots", 0).unwrap_err().contains("AccessDenied"));
    assert!(request(&mut c, "org.example.Unlisted", 0).unwrap_err().contains("AccessDenied"));
    assert!(c.bus("UpdateActivationEnvironment", &Body::new()).is_err());
}

#[test]
fn packages_bring_names() {
    use std::os::unix::fs::PermissionsExt;
    let me = unsafe { libc::geteuid() };
    let entry = |name: &str| format!("[names.\"org.example.{name}\"]\nowner = \"{me}\"\n");
    let d = daemon_with("packages", "--system", &format!("{}[names.\"org.example.Closed\"]\nblocked = true\n", entry("Mine")), &["system.d"]);
    let mut c = Client::connect(&d.socket).unwrap();
    assert_eq!(request(&mut c, "org.example.Mine", 0), Ok(1));
    assert!(request(&mut c, "org.example.Brought", 0).unwrap_err().contains("AccessDenied"));

    // Installed while the bus runs, then read on `bus reload`.
    let file = d.dir.join("system.d/thing.toml");
    std::fs::create_dir(d.dir.join("system.d")).unwrap();
    std::fs::write(&file, entry("Brought") + &entry("Closed")).unwrap();
    std::fs::set_permissions(d.dir.join("system.d"), PermissionsExt::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&file, PermissionsExt::from_mode(0o644)).unwrap();
    c.bus("ReloadConfig", &Body::new()).unwrap();
    assert_eq!(request(&mut c, "org.example.Brought", 0), Ok(1));
    assert!(request(&mut c, "org.example.Closed", 0).unwrap_err().contains("AccessDenied"));

    // A broken one takes nothing else down.
    std::fs::write(d.dir.join("system.d/broken.toml"), "[names").unwrap();
    std::fs::set_permissions(d.dir.join("system.d/broken.toml"), PermissionsExt::from_mode(0o644)).unwrap();
    c.bus("ReloadConfig", &Body::new()).unwrap();
    assert_eq!(request(&mut c, "org.example.Brought", 0), Ok(4), "still ours");
}
