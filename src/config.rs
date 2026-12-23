//! Who may hold which name, who may talk to it, and which service
//! provides it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CString;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// One user, or several.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Users {
    One(String),
    Some(Vec<String>),
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawName {
    owner: Option<Users>,
    service: Option<String>,
    callers: Option<Vec<String>>,
    open: Option<Vec<String>>,
    closed: Option<Vec<String>>,
    #[serde(default)]
    blocked: bool,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Raw {
    #[serde(default)]
    names: BTreeMap<String, RawName>,
}

#[derive(Debug, Default)]
struct Name {
    owners: Vec<u32>,
    service: Option<String>,
    /// Users and groups who may call anything on it.
    callers: Option<(Vec<u32>, Vec<u32>)>,
    /// What everybody else may call: `Interface.Method` or `Interface.*`.
    open: Option<Vec<String>>,
    /// What everybody else may not call, whatever `open` says.
    closed: Vec<String>,
    blocked: bool,
}

#[derive(Debug, Default)]
pub struct Policy {
    /// The system bus refuses what isn't listed; a session bus is one
    /// user's own and only refuses what is blocked.
    system: bool,
    names: HashMap<String, Name>,
    owners: HashSet<u32>,
}

pub struct Caller<'a> {
    pub uid: u32,
    pub gids: &'a [u32],
}

fn lookup_user(name: &str) -> Option<u32> {
    if let Ok(uid) = name.parse() {
        return Some(uid);
    }
    let name = CString::new(name).ok()?;
    let mut buf = vec![0 as libc::c_char; 16384];
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    unsafe { libc::getpwnam_r(name.as_ptr(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut found) };
    (!found.is_null()).then_some(pw.pw_uid)
}

fn lookup_group(name: &str) -> Option<u32> {
    if let Ok(gid) = name.parse() {
        return Some(gid);
    }
    let name = CString::new(name).ok()?;
    let mut buf = vec![0 as libc::c_char; 16384];
    let mut gr: libc::group = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    unsafe { libc::getgrnam_r(name.as_ptr(), &mut gr, buf.as_mut_ptr(), buf.len(), &mut found) };
    (!found.is_null()).then_some(gr.gr_gid)
}

/// Refuses what somebody besides root and the bus's own user could change.
fn trusted(meta: &std::fs::Metadata) -> Result<(), String> {
    if meta.uid() != 0 && meta.uid() != unsafe { libc::geteuid() } {
        return Err(format!("it belongs to user {}, not to root", meta.uid()));
    }
    if meta.mode() & 0o022 != 0 {
        return Err("others than its owner can write to it".into());
    }
    Ok(())
}

/// The names a file's headings give, whatever else is wrong with it.
fn headings(text: &str) -> impl Iterator<Item = String> + '_ {
    text.lines().filter_map(|l| {
        let name = l.trim_start().strip_prefix('[')?.trim_start().strip_prefix("names")?.trim_start().strip_prefix('.')?;
        Some(name.split(']').next()?.trim().trim_matches(['"', '\'']).to_string())
    })
}

impl Policy {
    /// The policy, and things in the files worth a line in the log. A name in
    /// `path` is as it says there; other names come from the files in
    /// `folders`, the first folder that has one before the next.
    pub fn load(path: &Path, folders: &[PathBuf], system: bool, required: bool) -> Result<(Policy, Vec<String>), String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => String::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let (mut policy, mut notes) = Policy::parse(&text, system).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut taken: HashSet<String> = policy.names.keys().cloned().collect();
        for folder in folders {
            policy.add(folder, &mut taken, &mut notes);
        }
        Ok((policy, notes))
    }

    /// Add the names in a folder's files that aren't `taken`. A file that can't
    /// be used is left out whole, and what it names stays taken: a mistake in
    /// the administrator's file mustn't bring back what a package says.
    fn add(&mut self, folder: &Path, taken: &mut HashSet<String>, notes: &mut Vec<String>) {
        let mut files: Vec<PathBuf> = match std::fs::metadata(folder).map_err(|e| (e.kind(), e.to_string())) {
            Err((std::io::ErrorKind::NotFound, _)) => return,
            Err((_, e)) => return notes.push(format!("{} is left out: {e}", folder.display())),
            Ok(meta) => match trusted(&meta).and_then(|()| std::fs::read_dir(folder).map_err(|e| e.to_string())) {
                Err(e) => return notes.push(format!("{} is left out: {e}", folder.display())),
                Ok(entries) => entries.flatten().map(|e| e.path()).collect(),
            },
        };
        files.retain(|f| f.extension().is_some_and(|e| e == "toml") && !f.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.')));
        files.sort();
        let mut here: HashMap<String, PathBuf> = HashMap::new();
        let mut refused = Vec::new();
        for file in files {
            let mut text = String::new();
            let added = (|| {
                // Not to wait for a pipe's other end.
                let mut f = std::fs::File::options().read(true).custom_flags(libc::O_NONBLOCK).open(&file).map_err(|e| e.to_string())?;
                let meta = f.metadata().map_err(|e| e.to_string())?;
                if !meta.is_file() {
                    return Err("it isn't a file".into());
                }
                f.read_to_string(&mut text).map_err(|e| e.to_string())?;
                trusted(&meta)?;
                let (more, said) = Policy::parse(&text, self.system)?;
                if let Some((name, first)) = more.names.keys().filter_map(|n| here.get_key_value(n)).min() {
                    return Err(format!("{name} is in {} already", first.display()));
                }
                Ok((more, said))
            })();
            match added {
                Ok((more, said)) => {
                    notes.extend(said.iter().map(|n| format!("{}: {n}", file.display())));
                    for (name, entry) in more.names {
                        here.insert(name.clone(), file.clone());
                        if !taken.contains(&name) {
                            self.owners.extend(&entry.owners);
                            self.names.insert(name, entry);
                        }
                    }
                }
                Err(e) => {
                    notes.push(format!("{} is left out: {}", file.display(), e.trim_end()));
                    refused.extend(headings(&text));
                }
            }
        }
        taken.extend(here.into_keys().chain(refused));
    }

    pub fn parse(text: &str, system: bool) -> Result<(Policy, Vec<String>), String> {
        let raw: Raw = toml::from_str(text).map_err(|e| e.to_string())?;
        let mut policy = Policy { system, ..Policy::default() };
        let mut notes = Vec::new();
        for (name, r) in raw.names {
            if !crate::wire::valid_well_known(&name) {
                return Err(format!("\"{name}\" isn't a valid bus name"));
            }
            let mut entry = Name { service: r.service, blocked: r.blocked, ..Name::default() };
            if let Some(users) = &r.owner {
                let users = match users {
                    Users::One(u) => std::slice::from_ref(u),
                    Users::Some(l) => l,
                };
                entry.owners = users.iter().filter_map(|u| lookup_user(u)).collect();
                for user in users.iter().filter(|u| lookup_user(u).is_none()) {
                    let so = if entry.owners.is_empty() { ", so nobody can take this name" } else { "" };
                    notes.push(format!("{name}: there is no user \"{user}\"{so}"));
                }
            } else if system && !r.blocked {
                return Err(format!("{name} needs an `owner`"));
            }
            if let Some(list) = &r.callers {
                let (mut uids, mut gids) = (Vec::new(), Vec::new());
                for who in list {
                    let found = match who.strip_prefix('@') {
                        Some(group) => lookup_group(group).map(|g| gids.push(g)),
                        None => lookup_user(who).map(|u| uids.push(u)),
                    };
                    if found.is_none() {
                        notes.push(format!("{name}: callers lists \"{who}\", which doesn't exist"));
                    }
                }
                entry.callers = Some((uids, gids));
            }
            for (key, list) in [("open", &r.open), ("closed", &r.closed)] {
                for pattern in list.iter().flatten() {
                    let ok = pattern.rsplit_once('.').is_some_and(|(interface, member)| {
                        crate::wire::valid_interface(interface) && (member == "*" || crate::wire::valid_member(member))
                    });
                    if !ok {
                        return Err(format!("{name}: {key} has \"{pattern}\"; write Interface.Method or Interface.*"));
                    }
                }
            }
            entry.open = r.open;
            entry.closed = r.closed.unwrap_or_default();
            policy.owners.extend(&entry.owners);
            policy.names.insert(name, entry);
        }
        Ok((policy, notes))
    }

    pub fn may_own(&self, uid: u32, name: &str) -> bool {
        match self.names.get(name) {
            Some(entry) if entry.blocked => false,
            Some(entry) if self.system => entry.owners.contains(&uid),
            None if self.system => false,
            _ => true,
        }
    }

    /// The supervisor service that provides a name nobody holds yet.
    pub fn service(&self, name: &str) -> Option<&str> {
        self.names.get(name).filter(|n| !n.blocked).and_then(|n| n.service.as_deref())
    }

    pub fn services(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.names.iter().filter(|(_, n)| n.service.is_some() && !n.blocked).map(|(k, _)| k.as_str()).collect();
        names.sort_unstable();
        names
    }

    /// May `caller` call this method on whoever holds `name`?
    pub fn may_call_name(&self, caller: &Caller, name: &str, interface: Option<&str>, member: Option<&str>) -> bool {
        if !self.system || caller.uid == 0 {
            return true;
        }
        let Some(entry) = self.names.get(name) else { return true };
        if entry.owners.contains(&caller.uid) {
            return true;
        }
        if let Some((uids, gids)) = &entry.callers {
            if uids.contains(&caller.uid) || gids.iter().any(|g| caller.gids.contains(g)) {
                return true;
            }
        }
        let fits = |pattern: &String, unsaid: bool| {
            pattern.rsplit_once('.').is_some_and(|(i, m)| interface.map_or(unsaid, |x| x == i) && (m == "*" || Some(m) == member))
        };
        // A call that doesn't say its interface may be to any of them.
        if entry.closed.iter().any(|p| fits(p, true)) {
            return false;
        }
        match &entry.open {
            Some(open) => open.iter().any(|p| fits(p, false)),
            None => entry.callers.is_none(),
        }
    }

    /// May `caller` call a method on a connection of `target_uid` holding
    /// `target_names`?
    pub fn may_call<'a>(
        &self,
        caller: &Caller,
        target_uid: u32,
        target_names: impl Iterator<Item = &'a str>,
        interface: Option<&str>,
        member: Option<&str>,
    ) -> bool {
        if !self.system || caller.uid == 0 || caller.uid == target_uid {
            return true;
        }
        let mut listed = false;
        for name in target_names {
            if self.names.contains_key(name) {
                listed = true;
                if !self.may_call_name(caller, name, interface, member) {
                    return false;
                }
            }
        }
        // Plain programs only get calls from services, which call back
        // into them (password prompts and the like).
        listed || self.owners.contains(&caller.uid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYSTEM: &str = r#"
[names."org.example.Open"]
owner = "0"

[names."org.example.Wheel"]
owner = "0"
callers = ["@10", "55"]

[names."org.example.Some"]
owner = "70"
service = "example"
open = ["org.example.Some.Read", "org.freedesktop.DBus.Properties.*"]

[names."org.example.Gone"]
blocked = true
"#;

    #[test]
    fn system_rules() {
        let (p, notes) = Policy::parse(SYSTEM, true).unwrap();
        assert!(notes.is_empty());
        assert!(p.may_own(0, "org.example.Open") && !p.may_own(1000, "org.example.Open"));
        assert!(p.may_own(70, "org.example.Some") && !p.may_own(0, "org.example.Some"));
        assert!(!p.may_own(0, "org.example.Unlisted") && !p.may_own(0, "org.example.Gone"));
        assert_eq!(p.service("org.example.Some"), Some("example"));
        assert_eq!(p.services(), ["org.example.Some"]);

        let user = Caller { uid: 1000, gids: &[1000] };
        let wheel = Caller { uid: 1000, gids: &[1000, 10] };
        let root = Caller { uid: 0, gids: &[0] };
        let call = |c: &Caller, name: &str, method: &str| p.may_call(c, 0, [name].into_iter(), Some(method.rsplit_once('.').unwrap().0), Some(method.rsplit_once('.').unwrap().1));
        assert!(call(&user, "org.example.Open", "a.b.C"));
        assert!(!call(&user, "org.example.Wheel", "a.b.C") && call(&wheel, "org.example.Wheel", "a.b.C"));
        assert!(call(&Caller { uid: 55, gids: &[] }, "org.example.Wheel", "a.b.C"));
        assert!(call(&user, "org.example.Some", "org.example.Some.Read") && !call(&user, "org.example.Some", "org.example.Some.Write"));
        assert!(call(&user, "org.example.Some", "org.freedesktop.DBus.Properties.Get"));
        assert!(call(&root, "org.example.Some", "org.example.Some.Write"));
        assert!(!p.may_call(&user, 0, ["org.example.Some"].into_iter(), None, Some("Read")), "no interface given");
        // One connection holding an open and a closed name is closed.
        assert!(!p.may_call(&user, 0, ["org.example.Open", "org.example.Wheel"].into_iter(), Some("a.b"), Some("C")));
        // Plain connections: only root, the same user and services reach them.
        assert!(!p.may_call(&user, 1001, [].into_iter(), Some("a.b"), Some("C")));
        assert!(p.may_call(&user, 1000, [].into_iter(), Some("a.b"), Some("C")));
        assert!(p.may_call(&Caller { uid: 70, gids: &[] }, 1000, [].into_iter(), Some("a.b"), Some("C")));
    }

    #[test]
    fn several_owners_and_closed_methods() {
        let (p, notes) = Policy::parse(
            "[names.\"org.x.Y\"]\nowner = [\"0\", \"70\", \"no-such-user-here\"]\ncallers = [\"@10\"]\nopen = [\"org.x.Y.*\"]\nclosed = [\"org.x.Y.Quit\"]\n[names.\"org.x.Z\"]\nowner = \"0\"\nclosed = [\"org.x.Z.Quit\", \"org.x.Secret.*\"]\n",
            true,
        )
        .unwrap();
        assert_eq!(notes.len(), 1);
        assert!(p.may_own(0, "org.x.Y") && p.may_own(70, "org.x.Y") && !p.may_own(1000, "org.x.Y"));
        let may = |uid: u32, gid: u32, name: &str, interface: Option<&str>, member: &str| p.may_call_name(&Caller { uid, gids: &[gid] }, name, interface, Some(member));
        assert!(may(1000, 1000, "org.x.Y", Some("org.x.Y"), "Look") && !may(1000, 1000, "org.x.Y", Some("org.x.Y"), "Quit"));
        assert!(may(1000, 10, "org.x.Y", Some("org.x.Y"), "Quit") && may(70, 70, "org.x.Y", Some("org.x.Y"), "Quit"));
        assert!(may(1000, 1000, "org.x.Z", Some("org.x.Z"), "Look") && !may(1000, 1000, "org.x.Z", Some("org.x.Z"), "Quit"));
        assert!(!may(1000, 1000, "org.x.Z", None, "Quit") && !may(1000, 1000, "org.x.Z", Some("org.x.Secret"), "Tell"));
        assert!(may(0, 0, "org.x.Z", None, "Quit"));
    }

    #[test]
    fn session_rules() {
        let (p, _) = Policy::parse("[names.\"org.example.Gone\"]\nblocked = true\n[names.\"org.example.Lazy\"]\nservice = \"lazy\"\n", false).unwrap();
        assert!(p.may_own(1000, "org.anything.AtAll") && !p.may_own(1000, "org.example.Gone"));
        assert_eq!(p.service("org.example.Lazy"), Some("lazy"));
        assert!(p.may_call(&Caller { uid: 1000, gids: &[] }, 1000, [].into_iter(), None, None));
    }

    #[test]
    fn bad_files() {
        for bad in ["[names.\"org.x.Y\"]\n", "[names.\"nodots\"]\nowner = \"0\"\n", "[names.\"org.x.Y\"]\nowner = \"0\"\nopen = [\"nodot\"]\n", "typo = 1\n", "[names.\"org.x.Y\"]\nowner = \"0\"\ntypo = 1\n"] {
            assert!(Policy::parse(bad, true).is_err(), "{bad}");
        }
        let (p, notes) = Policy::parse("[names.\"org.x.Y\"]\nowner = \"no-such-user-here\"\n", true).unwrap();
        assert_eq!(notes.len(), 1);
        assert!(!p.may_own(0, "org.x.Y"));
    }

    /// Files under a folder of their own, gone with it.
    struct Files(PathBuf);

    impl Files {
        fn new(test: &str) -> Files {
            let dir = std::env::temp_dir().join(format!("bus-daemon-config-{}-{test}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Files(dir)
        }

        fn write(&self, file: &str, text: &str) {
            use std::os::unix::fs::PermissionsExt;
            let path = self.0.join(file);
            for made in [path.parent().unwrap(), &path] {
                if made == path {
                    std::fs::write(&path, text).unwrap();
                } else {
                    std::fs::create_dir_all(made).unwrap();
                }
                std::fs::set_permissions(made, std::fs::Permissions::from_mode(if made == path { 0o644 } else { 0o755 })).unwrap();
            }
        }

        fn load(&self) -> (Policy, Vec<String>) {
            Policy::load(&self.0.join("system.toml"), &[self.0.join("admin"), self.0.join("packages")], true, false).unwrap()
        }
    }

    impl Drop for Files {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn owned(name: &str, owner: u32) -> String {
        format!("[names.\"{name}\"]\nowner = \"{owner}\"\n")
    }

    #[test]
    fn without_folders_nothing_changes() {
        let f = Files::new("none");
        let shipped = include_str!("../config/system.toml");
        for text in [SYSTEM, shipped] {
            f.write("system.toml", text);
            let (alone, with) = (Policy::parse(text, true).unwrap(), f.load());
            let all = |(p, notes): &(Policy, Vec<String>)| {
                let (names, owners): (BTreeMap<_, _>, std::collections::BTreeSet<_>) = (p.names.iter().map(|(n, e)| (n.clone(), format!("{e:?}"))).collect(), p.owners.iter().copied().collect());
                (p.system, names, owners, notes.clone())
            };
            assert_eq!(all(&alone), all(&with));
        }
        std::fs::create_dir_all(f.0.join("packages")).unwrap();
        std::fs::set_permissions(f.0.join("packages"), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        assert_eq!(f.load().0.names.len(), Policy::parse(shipped, true).unwrap().0.names.len());
    }

    #[test]
    fn the_first_word_on_a_name_holds() {
        let f = Files::new("order");
        f.write("system.toml", &format!("{}[names.\"org.x.Gone\"]\nblocked = true\n", owned("org.x.A", 1)));
        f.write("admin/a.toml", &(owned("org.x.A", 2) + &owned("org.x.B", 2) + "callers = []\n"));
        f.write("packages/a.toml", &(owned("org.x.A", 3) + &owned("org.x.B", 3) + "service = \"b\"\n" + &owned("org.x.C", 3) + &owned("org.x.Gone", 3)));
        let (p, notes) = f.load();
        assert!(notes.is_empty(), "{notes:?}");
        assert!(p.may_own(1, "org.x.A") && !p.may_own(2, "org.x.A") && !p.may_own(3, "org.x.A"));
        assert!(p.may_own(2, "org.x.B") && !p.may_own(3, "org.x.B") && p.service("org.x.B").is_none(), "taken whole, not mixed");
        assert!(p.may_own(3, "org.x.C") && !p.may_own(3, "org.x.Gone"));
        assert!(!p.owners.contains(&0) && p.owners.contains(&3));
    }

    #[test]
    fn files_it_refuses() {
        use std::os::unix::fs::PermissionsExt;
        let f = Files::new("refused");
        f.write("system.toml", &owned("org.x.Main", 1));
        f.write("packages/a.toml", &owned("org.x.A", 3));
        f.write("packages/b.toml", &(owned("org.x.A", 4) + &owned("org.x.B", 4)));
        f.write("packages/c.toml", "[names.\"org.x.C\"]\nowner = \n");
        f.write("packages/d.toml", &owned("org.x.D", 3));
        std::fs::set_permissions(f.0.join("packages/d.toml"), PermissionsExt::from_mode(0o664)).unwrap();
        f.write("packages/e.toml", &owned("org.x.E", 3));
        f.write("packages/notes.txt", "not read");
        // The administrator closes a name, with a mistake further on.
        f.write("admin/z.toml", "[names.\"org.x.E\"]\nblocked = true\n[names.\"org.x.F\"]\nowenr = \"0\"\n");
        let (p, notes) = f.load();
        assert!(p.may_own(1, "org.x.Main") && p.may_own(3, "org.x.A") && !p.may_own(4, "org.x.A"));
        for name in ["org.x.B", "org.x.C", "org.x.D", "org.x.E", "org.x.F"] {
            assert!(!p.names.contains_key(name), "{name}");
        }
        let about: Vec<&str> = notes.iter().map(|n| n.split(" is left out").next().unwrap().rsplit('/').next().unwrap()).collect();
        assert_eq!(about, ["z.toml", "b.toml", "c.toml", "d.toml"], "{notes:?}");

        std::fs::set_permissions(f.0.join("packages"), PermissionsExt::from_mode(0o777)).unwrap();
        let (p, notes) = f.load();
        assert!(p.may_own(1, "org.x.Main") && !p.names.contains_key("org.x.A"));
        assert!(notes[1].contains("packages is left out"), "{notes:?}");
    }
}
