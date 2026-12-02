//! Who may hold which name, who may talk to it, and which service
//! provides it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CString;
use std::path::Path;

use serde::Deserialize;

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawName {
    owner: Option<String>,
    service: Option<String>,
    callers: Option<Vec<String>>,
    open: Option<Vec<String>>,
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
    owner: Option<u32>,
    service: Option<String>,
    /// Users and groups who may call anything on it.
    callers: Option<(Vec<u32>, Vec<u32>)>,
    /// What everybody else may call: `Interface.Method` or `Interface.*`.
    open: Option<Vec<String>>,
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

impl Policy {
    /// The policy, and things in the file worth a line in the log.
    pub fn load(path: &Path, system: bool, required: bool) -> Result<(Policy, Vec<String>), String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => String::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Policy::parse(&text, system).map_err(|e| format!("{}: {e}", path.display()))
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
            if let Some(user) = &r.owner {
                entry.owner = lookup_user(user);
                if entry.owner.is_none() {
                    notes.push(format!("{name}: there is no user \"{user}\", so nobody can take this name"));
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
            if let Some(list) = &r.open {
                for pattern in list {
                    let ok = pattern.rsplit_once('.').is_some_and(|(interface, member)| {
                        crate::wire::valid_interface(interface) && (member == "*" || crate::wire::valid_member(member))
                    });
                    if !ok {
                        return Err(format!("{name}: open has \"{pattern}\"; write Interface.Method or Interface.*"));
                    }
                }
                entry.open = r.open;
            }
            policy.owners.extend(entry.owner);
            policy.names.insert(name, entry);
        }
        Ok((policy, notes))
    }

    pub fn may_own(&self, uid: u32, name: &str) -> bool {
        match self.names.get(name) {
            Some(entry) if entry.blocked => false,
            Some(entry) if self.system => entry.owner == Some(uid),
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
        if entry.owner == Some(caller.uid) || (entry.callers.is_none() && entry.open.is_none()) {
            return true;
        }
        if let Some((uids, gids)) = &entry.callers {
            if uids.contains(&caller.uid) || gids.iter().any(|g| caller.gids.contains(g)) {
                return true;
            }
        }
        let (Some(interface), Some(member), Some(open)) = (interface, member, &entry.open) else { return false };
        open.iter().any(|pattern| {
            pattern.rsplit_once('.').is_some_and(|(i, m)| i == interface && (m == "*" || m == member))
        })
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
}
