//! Match rules: what a program says it wants to be sent, e.g.
//! `type='signal',interface='org.example.Thing',member='Changed'`.

use crate::wire::{self, Header};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Arg {
    Is(String),
    Path(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rule {
    kind: Option<u8>,
    sender: Option<String>,
    interface: Option<String>,
    member: Option<String>,
    path: Option<String>,
    path_namespace: Option<String>,
    destination: Option<String>,
    args: Vec<(usize, Arg)>,
    arg0namespace: Option<String>,
}

/// Splits `key='value',key=value` the way dbus-daemon does: quotes take
/// everything literally, and `\'` outside quotes is a quote character.
fn pairs(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut found = Vec::new();
    let mut chars = text.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        if chars.peek().is_none() {
            return Ok(found);
        }
        let mut key = String::new();
        loop {
            match chars.next() {
                Some('=') => break,
                Some(c) if !c.is_whitespace() => key.push(c),
                _ => return Err(format!("\"{key}\" has no value")),
            }
        }
        let mut value = String::new();
        let mut quoted = false;
        loop {
            match chars.next() {
                None if quoted => return Err(format!("the value of {key} has no closing quote")),
                None => break,
                Some('\'') => quoted = !quoted,
                Some(c) if quoted => value.push(c),
                Some(',') => break,
                Some('\\') if chars.peek() == Some(&'\'') => {
                    chars.next();
                    value.push('\'');
                }
                Some(c) => value.push(c),
            }
        }
        if found.iter().any(|(k, _)| *k == key) {
            return Err(format!("{key} is given twice"));
        }
        found.push((key, value));
    }
}

pub fn parse(text: &str) -> Result<Rule, String> {
    let mut rule = Rule::default();
    for (key, value) in pairs(text)? {
        let checked = |ok: bool| if ok { Ok(Some(value.clone())) } else { Err(format!("{key} can't be \"{value}\"")) };
        match key.as_str() {
            "type" => {
                rule.kind = Some(match value.as_str() {
                    "signal" => wire::SIGNAL,
                    "method_call" => wire::METHOD_CALL,
                    "method_return" => wire::METHOD_RETURN,
                    "error" => wire::ERROR,
                    _ => return Err(format!("there is no message type \"{value}\"")),
                })
            }
            "sender" => rule.sender = checked(wire::valid_bus_name(&value))?,
            "destination" => rule.destination = checked(wire::valid_bus_name(&value))?,
            "interface" => rule.interface = checked(wire::valid_interface(&value))?,
            "member" => rule.member = checked(wire::valid_member(&value))?,
            "path" => rule.path = checked(wire::valid_path(&value))?,
            "path_namespace" => rule.path_namespace = checked(wire::valid_path(&value))?,
            "arg0namespace" => rule.arg0namespace = checked(wire::valid_interface(&value) || wire::valid_member(&value))?,
            "eavesdrop" => {}
            _ => {
                let (number, path) = match key.strip_prefix("arg") {
                    Some(rest) => match rest.strip_suffix("path") {
                        Some(number) => (number, true),
                        None => (rest, false),
                    },
                    None => return Err(format!("there is no \"{key}\" in match rules")),
                };
                let index: usize = number.parse().ok().filter(|n| *n < 64).ok_or(format!("there is no \"{key}\" in match rules"))?;
                rule.args.push((index, if path { Arg::Path(value) } else { Arg::Is(value) }));
            }
        }
    }
    if rule.path.is_some() && rule.path_namespace.is_some() {
        return Err("path and path_namespace can't both be given".into());
    }
    Ok(rule)
}

/// Who a message is from and to, as far as rules care.
pub struct Ends<'a> {
    /// The sender's own connection name (`:1.5`, or the bus's name).
    pub sender: &'a str,
    /// Whether the sender currently holds this well-known name.
    pub sender_holds: &'a dyn Fn(&str) -> bool,
    /// The connection it is going to, if it is addressed to one.
    pub destination: Option<&'a str>,
    pub destination_holds: &'a dyn Fn(&str) -> bool,
}

impl Rule {
    pub fn matches(&self, h: &Header, ends: &Ends) -> bool {
        let same = |want: &Option<String>, have: &Option<String>| want.is_none() || want == have;
        if self.kind.is_some_and(|k| k != h.kind)
            || !same(&self.interface, &h.interface)
            || !same(&self.member, &h.member)
            || !same(&self.path, &h.path)
        {
            return false;
        }
        if let Some(want) = &self.sender {
            if want != ends.sender && !(ends.sender_holds)(want) {
                return false;
            }
        }
        if let Some(want) = &self.destination {
            if ends.destination != Some(want) && !(ends.destination_holds)(want) {
                return false;
            }
        }
        if let Some(ns) = &self.path_namespace {
            let inside = h.path.as_deref().is_some_and(|p| {
                p == ns || ns == "/" || p.strip_prefix(ns.as_str()).is_some_and(|rest| rest.starts_with('/'))
            });
            if !inside {
                return false;
            }
        }
        let arg = |i: usize| h.args.get(i).and_then(|a| a.as_ref());
        if let Some(ns) = &self.arg0namespace {
            let inside = arg(0).is_some_and(|(kind, text)| {
                *kind == b's' && (text == ns || text.strip_prefix(ns.as_str()).is_some_and(|rest| rest.starts_with('.')))
            });
            if !inside {
                return false;
            }
        }
        self.args.iter().all(|(index, want)| match (want, arg(*index)) {
            (Arg::Is(want), Some((b's', have))) => want == have,
            (Arg::Path(want), Some((_, have))) => {
                want == have || (want.ends_with('/') && have.starts_with(want.as_str())) || (have.ends_with('/') && want.starts_with(have.as_str()))
            }
            _ => false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Body, Out, build};

    fn signal(path: &str, interface: &str, member: &str, body: Body) -> Header {
        let m = build(&Out { kind: wire::SIGNAL, serial: 1, path: Some(path), interface: Some(interface), member: Some(member), ..Out::default() }, &body);
        wire::parse(&m).unwrap()
    }

    fn hit(rule: &str, h: &Header) -> bool {
        let ends = Ends { sender: ":1.3", sender_holds: &|n| n == "org.example", destination: None, destination_holds: &|_| false };
        parse(rule).unwrap().matches(h, &ends)
    }

    #[test]
    fn parsing() {
        assert_eq!(pairs("type='signal', member=Changed").unwrap(), [("type".into(), "signal".into()), ("member".into(), "Changed".into())]);
        assert_eq!(pairs(r"arg0='it''s',arg1=a\'b,arg2='a,b'").unwrap()[0].1, "its");
        assert_eq!(pairs(r"arg1=a\'b").unwrap()[0].1, "a'b");
        assert_eq!(pairs("arg2='a,b'").unwrap()[0].1, "a,b");
        assert_eq!(parse("").unwrap(), Rule::default());
        for bad in ["type='nothing'", "bogus='x'", "member", "member='a", "arg64='x'", "type='signal',type='signal'", "path='/a',path_namespace='/a'", "sender='not a name'"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert_eq!(parse("type='signal',eavesdrop='true'").unwrap(), parse("type=signal").unwrap());
    }

    #[test]
    fn matching() {
        let h = signal("/org/example/a/b", "org.example.Thing", "Changed", Body::new().str("org.example.name").u32(1).str("/x/y/"));
        assert!(hit("", &h));
        assert!(hit("type='signal',interface='org.example.Thing',member='Changed',path='/org/example/a/b'", &h));
        assert!(!hit("type='method_call'", &h));
        assert!(!hit("member='Other'", &h));
        assert!(hit("sender=':1.3'", &h) && hit("sender='org.example'", &h) && !hit("sender='org.other'", &h));
        assert!(!hit("destination=':1.9'", &h));
        assert!(hit("path_namespace='/org/example'", &h) && hit("path_namespace='/'", &h) && hit("path_namespace='/org/example/a/b'", &h));
        assert!(!hit("path_namespace='/org/exam'", &h));
        assert!(hit("arg0='org.example.name'", &h) && !hit("arg0='org.example'", &h));
        assert!(!hit("arg1='1'", &h), "numbers never match");
        assert!(hit("arg0namespace='org.example'", &h) && hit("arg0namespace='org.example.name'", &h) && !hit("arg0namespace='org.exam'", &h));
        assert!(hit("arg2path='/x/y/z'", &h) && hit("arg2path='/x/'", &h) && hit("arg2path='/x/y/'", &h) && !hit("arg2path='/x/z'", &h));
        assert!(!hit("arg5='x'", &h));
    }
}
