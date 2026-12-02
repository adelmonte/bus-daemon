use std::io::{BufRead, BufReader};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use bus::client::{self, Client};
use bus::wire::{self, Args, Body};

const USAGE: &str = "usage: bus list [--all]             who is on the bus
       bus watch [RULE...]          print messages as they pass
       bus call NAME PATH INTERFACE.METHOD [ARG...]
                                    call a method; ARG is text, or u:5, b:true
       bus wait NAME [SECONDS]      return once NAME is on the bus (default:
                                    give up after 60 seconds)
       bus reload                   make the bus read its configuration again
       bus run COMMAND [ARG...]     start a session bus, run COMMAND on it,
                                    and stop the bus when COMMAND ends
  --system   use the system bus instead of this login's
  --socket PATH   use the bus listening there";

fn fail(text: impl std::fmt::Display) -> ! {
    eprintln!("bus: {text}");
    std::process::exit(1);
}

fn process_name(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm")).map(|s| s.trim().to_string()).unwrap_or_else(|_| "?".into())
}

fn user_name(uid: u32) -> String {
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let found = passwd.lines().find(|l| l.split(':').nth(2) == Some(&uid.to_string())).and_then(|l| l.split(':').next());
    found.map(str::to_string).unwrap_or_else(|| uid.to_string())
}

fn list(c: &mut Client, all: bool) -> Result<(), String> {
    let strs = |m: &client::Message| Args::new(&m.data, &m.header).strs().map(|v| v.into_iter().map(str::to_string).collect::<Vec<_>>());
    let names = strs(&c.bus("ListNames", &Body::new())?)?;
    let lazy = strs(&c.bus("ListActivatableNames", &Body::new())?)?;
    let mut rows = Vec::new();
    let mut unnamed = 0;
    for name in &names {
        if name.starts_with(':') && !all {
            unnamed += 1;
            continue;
        }
        let number = |c: &mut Client, method: &str| -> Result<u32, String> {
            let m = c.bus(method, &Body::new().str(name))?;
            Ok(Args::new(&m.data, &m.header).u32()?)
        };
        let (Ok(pid), Ok(uid)) = (number(c, "GetConnectionUnixProcessID"), number(c, "GetConnectionUnixUser")) else { continue };
        let what = if name == client::BUS { "the bus itself".to_string() } else { process_name(pid) };
        rows.push((name.clone(), pid.to_string(), what, user_name(uid)));
    }
    for name in lazy.iter().filter(|n| !names.contains(n)) {
        rows.push((name.clone(), "-".into(), "(starts when needed)".into(), "-".into()));
    }
    rows.sort_by(|a, b| (a.0.starts_with(':'), &a.0).cmp(&(b.0.starts_with(':'), &b.0)));
    let width = rows.iter().map(|r| r.0.len()).max().unwrap_or(4).max(4);
    println!("{:<width$}  {:>7}  {:<20}  USER", "NAME", "PID", "PROGRAM");
    for (name, pid, what, user) in rows {
        println!("{name:<width$}  {pid:>7}  {what:<20}  {user}");
    }
    if unnamed > 1 {
        println!("and {} connections without a name (--all shows them)", unnamed - 1);
    }
    Ok(())
}

fn watch(c: &mut Client, rules: &[String]) -> Result<(), String> {
    let out = wire::Out {
        kind: wire::METHOD_CALL,
        destination: Some(client::BUS),
        path: Some(client::BUS_PATH),
        interface: Some("org.freedesktop.DBus.Monitoring"),
        member: Some("BecomeMonitor"),
        ..wire::Out::default()
    };
    let serial = c.send(out, &Body::new().strs(rules).u32(0), &[]).map_err(|e| e.to_string())?;
    c.answer_to(serial)?;
    loop {
        let Some(m) = c.next(Duration::from_secs(3600)).map_err(|e| e.to_string())? else { continue };
        let h = &m.header;
        let from = h.sender.as_deref().unwrap_or("?");
        let to = h.destination.as_deref().unwrap_or("everyone");
        let what = match h.kind {
            wire::METHOD_CALL => format!("call    {}.{} on {}", h.interface.as_deref().unwrap_or("?"), h.member.as_deref().unwrap_or("?"), h.path.as_deref().unwrap_or("?")),
            wire::SIGNAL => format!("signal  {}.{} from {}", h.interface.as_deref().unwrap_or("?"), h.member.as_deref().unwrap_or("?"), h.path.as_deref().unwrap_or("?")),
            wire::METHOD_RETURN => format!("answer  to #{}", h.reply_serial.unwrap_or(0)),
            _ => format!("error   to #{}: {}", h.reply_serial.unwrap_or(0), h.error_name.as_deref().unwrap_or("?")),
        };
        println!("{from} -> {to}  #{}  {what}", h.serial);
        let body = wire::describe(&m.data, h);
        if !body.is_empty() {
            println!("    {body}");
        }
    }
}

fn call(c: &mut Client, args: &[String]) -> Result<(), String> {
    let [name, path, method, values @ ..] = args else { return Err(USAGE.into()) };
    let (interface, member) = method.rsplit_once('.').ok_or("write the method as Interface.Method")?;
    let mut body = Body::new();
    for v in values {
        body = match v.split_once(':') {
            Some(("u", n)) => body.u32(n.parse().map_err(|_| format!("{n} isn't a number"))?),
            Some(("b", b)) => body.bool(b == "true"),
            Some(("s", s)) => body.str(s),
            _ => body.str(v),
        };
    }
    let m = c.call(name, path, interface, member, &body)?;
    let text = wire::describe(&m.data, &m.header);
    if !text.is_empty() {
        println!("{text}");
    }
    Ok(())
}

fn wait(c: &mut Client, args: &[String]) -> Result<(), String> {
    let name = args.first().ok_or(USAGE)?;
    let limit = Duration::from_secs(args.get(1).and_then(|s| s.parse().ok()).unwrap_or(60));
    let started = std::time::Instant::now();
    let rule = format!("type='signal',sender='{0}',interface='{0}',member='NameOwnerChanged',arg0='{name}'", client::BUS);
    c.bus("AddMatch", &Body::new().str(&rule))?;
    let has = c.bus("NameHasOwner", &Body::new().str(name))?;
    if Args::new(&has.data, &has.header).u32()? == 1 {
        return Ok(());
    }
    loop {
        let left = limit.checked_sub(started.elapsed()).ok_or(format!("{name} didn't appear on the bus within {} s", limit.as_secs()))?;
        let Some(m) = c.next(left).map_err(|e| e.to_string())? else { continue };
        let arg = |i: usize| m.header.args.get(i).cloned().flatten().map(|a| a.1).unwrap_or_default();
        if m.header.member.as_deref() == Some("NameOwnerChanged") && arg(0) == *name && !arg(2).is_empty() {
            return Ok(());
        }
    }
}

/// What `dbus-run-session` did: a bus that lives as long as one command.
fn run(command: &[String]) -> ! {
    let Some((program, args)) = command.split_first() else { fail(USAGE) };
    let daemon = std::env::current_exe().ok().and_then(|p| Some(p.parent()?.join("bus-daemon"))).filter(|p| p.exists()).unwrap_or_else(|| PathBuf::from("bus-daemon"));
    let mut pipe = [0; 2];
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        fail(std::io::Error::last_os_error());
    }
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(pipe[0]), OwnedFd::from_raw_fd(pipe[1])) };
    let write_fd = write.as_raw_fd();
    let mut spawn = Command::new(&daemon);
    spawn.args(["--session", "--ready-fd", "3"]);
    unsafe {
        spawn.pre_exec(move || {
            if libc::dup2(write_fd, 3) < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
        });
    }
    let mut bus = spawn.spawn().unwrap_or_else(|e| fail(format!("can't start {}: {e}", daemon.display())));
    drop(write);
    let mut address = String::new();
    let _ = BufReader::new(std::fs::File::from(read)).read_line(&mut address);
    if !address.starts_with("unix:") {
        fail("the session bus didn't start");
    }
    let status = Command::new(program).args(args).env("DBUS_SESSION_BUS_ADDRESS", address.trim()).status();
    unsafe { libc::kill(bus.id() as i32, libc::SIGTERM) };
    let _ = bus.wait();
    match status {
        Ok(s) => std::process::exit(s.code().unwrap_or(1)),
        Err(e) => fail(format!("can't run {program}: {e}")),
    }
}

fn main() {
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut socket = None;
    let mut all = false;
    // Options come before the command's own arguments, which are left alone.
    let command = loop {
        match args.first().map(String::as_str) {
            Some("--system") => socket = Some(client::system_socket()),
            Some("--socket") if args.len() > 1 => socket = Some(PathBuf::from(args.remove(1))),
            Some("-h" | "--help") => {
                println!("{USAGE}");
                return;
            }
            Some("list" | "watch" | "call" | "run" | "wait" | "reload") => break args.remove(0),
            _ => {
                eprintln!("{USAGE}");
                std::process::exit(2);
            }
        }
        args.remove(0);
    };
    if command == "run" {
        run(&args);
    }
    while let Some(i) = args.iter().position(|a| a == "--system" || a == "--all") {
        match args.remove(i).as_str() {
            "--system" => socket = Some(client::system_socket()),
            _ => all = true,
        }
    }
    let socket = socket.unwrap_or_else(client::session_socket);
    let mut c = Client::connect(&socket).unwrap_or_else(|e| fail(format!("can't reach the bus at {}: {e}", socket.display())));
    let done = match command.as_str() {
        "list" => list(&mut c, all),
        "watch" => watch(&mut c, &args),
        "wait" => wait(&mut c, &args),
        "reload" => c.bus("ReloadConfig", &Body::new()).map(drop),
        _ => call(&mut c, &args),
    };
    if let Err(e) = done {
        fail(e);
    }
}
