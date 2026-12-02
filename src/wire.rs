//! The D-Bus message format: reading and checking messages that arrive,
//! and writing the bus's own.

use std::ops::Range;

pub const METHOD_CALL: u8 = 1;
pub const METHOD_RETURN: u8 = 2;
pub const ERROR: u8 = 3;
pub const SIGNAL: u8 = 4;

pub const NO_REPLY_EXPECTED: u8 = 1;
pub const NO_AUTO_START: u8 = 2;

pub const MAX_MESSAGE: usize = 128 << 20;
const MAX_FIELDS: usize = 1 << 26;
const MAX_DEPTH: u32 = 64;

const F_PATH: u8 = 1;
const F_INTERFACE: u8 = 2;
const F_MEMBER: u8 = 3;
const F_ERROR_NAME: u8 = 4;
const F_REPLY_SERIAL: u8 = 5;
const F_DESTINATION: u8 = 6;
const F_SENDER: u8 = 7;
const F_SIGNATURE: u8 = 8;
const F_UNIX_FDS: u8 = 9;

#[derive(Debug, Default, Clone)]
pub struct Header {
    pub little: bool,
    pub kind: u8,
    pub flags: u8,
    pub serial: u32,
    pub path: Option<String>,
    pub interface: Option<String>,
    pub member: Option<String>,
    pub error_name: Option<String>,
    pub reply_serial: Option<u32>,
    pub destination: Option<String>,
    pub sender: Option<String>,
    pub signature: String,
    pub unix_fds: u32,
    pub body_at: usize,
    pub body_len: usize,
    /// Each header field as it arrived, for writing the header again.
    raw: Vec<(u8, Range<usize>)>,
    /// The first arguments, where they are strings or object paths.
    pub args: Vec<Option<(u8, String)>>,
}

struct Reader<'a> {
    d: &'a [u8],
    at: usize,
    little: bool,
}

type Bad = &'static str;

impl<'a> Reader<'a> {
    fn align(&mut self, n: usize) -> Result<(), Bad> {
        self.at = self.at.next_multiple_of(n);
        if self.at > self.d.len() { Err("cut-off message") } else { Ok(()) }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], Bad> {
        let s = self.d.get(self.at..self.at.checked_add(n).ok_or("cut-off message")?).ok_or("cut-off message")?;
        self.at += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, Bad> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, Bad> {
        self.align(4)?;
        let b: [u8; 4] = self.take(4)?.try_into().unwrap();
        Ok(if self.little { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) })
    }
    fn text(&mut self, len: usize) -> Result<&'a str, Bad> {
        let s = self.take(len)?;
        if self.u8()? != 0 {
            return Err("text without its end marker");
        }
        let s = std::str::from_utf8(s).map_err(|_| "text that isn't UTF-8")?;
        if s.contains('\0') { Err("text with a zero byte in it") } else { Ok(s) }
    }
    fn string(&mut self) -> Result<&'a str, Bad> {
        let len = self.u32()? as usize;
        self.text(len)
    }
    fn signature(&mut self) -> Result<&'a str, Bad> {
        let len = self.u8()? as usize;
        self.text(len)
    }
}

fn alignment(code: u8) -> usize {
    match code {
        b'y' | b'g' | b'v' => 1,
        b'n' | b'q' => 2,
        b'x' | b't' | b'd' | b'(' | b'{' => 8,
        _ => 4,
    }
}

/// Where the single type starting at `i` ends.
fn type_end(sig: &[u8], i: usize, depth: u32) -> Result<usize, Bad> {
    if depth > MAX_DEPTH {
        return Err("types nested too deep");
    }
    match sig.get(i).copied().ok_or("incomplete type")? {
        b'y' | b'b' | b'n' | b'q' | b'i' | b'u' | b'x' | b't' | b'd' | b's' | b'o' | b'g' | b'h' | b'v' => Ok(i + 1),
        b'a' => type_end(sig, i + 1, depth + 1),
        open @ (b'(' | b'{') => {
            let close = if open == b'(' { b')' } else { b'}' };
            let mut j = i + 1;
            let mut members = 0;
            while sig.get(j).copied().ok_or("incomplete type")? != close {
                j = type_end(sig, j, depth + 1)?;
                members += 1;
            }
            if members == 0 || (open == b'{' && members != 2) {
                return Err("malformed type");
            }
            Ok(j + 1)
        }
        _ => Err("unknown type"),
    }
}

pub fn valid_signature(sig: &str) -> bool {
    let s = sig.as_bytes();
    let mut i = 0;
    while i < s.len() {
        match type_end(s, i, 0) {
            Ok(end) => i = end,
            Err(_) => return false,
        }
    }
    s.len() <= 255
}

/// Steps over one value, checking it on the way. Returns its text if it
/// is a string or object path.
fn walk<'a>(r: &mut Reader<'a>, sig: &[u8], i: usize, depth: u32) -> Result<Option<&'a str>, Bad> {
    if depth > MAX_DEPTH {
        return Err("values nested too deep");
    }
    let code = sig[i];
    r.align(alignment(code))?;
    match code {
        b'y' => drop(r.take(1)?),
        b'n' | b'q' => drop(r.take(2)?),
        b'i' | b'u' | b'h' => drop(r.take(4)?),
        b'x' | b't' | b'd' => drop(r.take(8)?),
        b'b' => {
            if r.u32()? > 1 {
                return Err("a yes/no value that is neither");
            }
        }
        b's' => return Ok(Some(r.string()?)),
        b'o' => {
            let path = r.string()?;
            if !valid_path(path) {
                return Err("malformed object path");
            }
            return Ok(Some(path));
        }
        b'g' => {
            if !valid_signature(r.signature()?) {
                return Err("malformed signature");
            }
        }
        b'v' => {
            let inner = r.signature()?.as_bytes();
            if inner.is_empty() || type_end(inner, 0, 0)? != inner.len() {
                return Err("malformed variant");
            }
            walk(r, inner, 0, depth + 1)?;
        }
        b'a' => {
            let len = r.u32()? as usize;
            if len > MAX_FIELDS {
                return Err("oversized array");
            }
            r.align(alignment(sig[i + 1]))?;
            let end = r.at.checked_add(len).filter(|e| *e <= r.d.len()).ok_or("cut-off message")?;
            if matches!(sig[i + 1], b'y') {
                r.at = end;
            }
            while r.at < end {
                walk(r, sig, i + 1, depth + 1)?;
            }
            if r.at != end {
                return Err("array length doesn't fit its contents");
            }
        }
        b'(' | b'{' => {
            let mut j = i + 1;
            while sig[j] != b')' && sig[j] != b'}' {
                walk(r, sig, j, depth + 1)?;
                j = type_end(sig, j, 0)?;
            }
        }
        _ => return Err("unknown type"),
    }
    Ok(None)
}

pub fn valid_path(p: &str) -> bool {
    p == "/"
        || (p.starts_with('/')
            && p[1..].split('/').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')))
}

fn valid_dotted(name: &str, digits_first: bool, dash: bool) -> bool {
    name.len() <= 255
        && name.contains('.')
        && name.split('.').all(|part| {
            !part.is_empty()
                && (digits_first || !part.as_bytes()[0].is_ascii_digit())
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || (dash && b == b'-'))
        })
}

pub fn valid_interface(name: &str) -> bool {
    valid_dotted(name, false, false)
}

pub fn valid_member(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.as_bytes()[0].is_ascii_digit()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A name a program can ask for, like `org.example.Thing`.
pub fn valid_well_known(name: &str) -> bool {
    !name.starts_with(':') && valid_dotted(name, false, true)
}

pub fn valid_bus_name(name: &str) -> bool {
    match name.strip_prefix(':') {
        Some(unique) => valid_dotted(unique, true, true),
        None => valid_well_known(name),
    }
}

/// The length of the whole message, told from its first 16 bytes.
pub fn total_len(start: &[u8]) -> Result<usize, Bad> {
    let little = match start[0] {
        b'l' => true,
        b'B' => false,
        _ => return Err("not a D-Bus message"),
    };
    if start[3] != 1 {
        return Err("unknown protocol version");
    }
    let n = |b: &[u8]| {
        let b: [u8; 4] = b.try_into().unwrap();
        (if little { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) }) as usize
    };
    let (body, fields) = (n(&start[4..8]), n(&start[12..16]));
    if fields > MAX_FIELDS {
        return Err("oversized header");
    }
    let total = 16 + fields.next_multiple_of(8) + body;
    if total > MAX_MESSAGE { Err("oversized message") } else { Ok(total) }
}

/// Reads and checks one whole message.
pub fn parse(d: &[u8]) -> Result<Header, Bad> {
    if d.len() < 16 || total_len(d)? != d.len() {
        return Err("cut-off message");
    }
    let mut h = Header { little: d[0] == b'l', kind: d[1], flags: d[2], ..Header::default() };
    let mut r = Reader { d, at: 4, little: h.little };
    let body_len = r.u32()? as usize;
    h.serial = r.u32()?;
    let fields_end = 16 + r.u32()? as usize;
    if h.serial == 0 {
        return Err("message without a serial number");
    }
    while r.at < fields_end {
        r.align(8)?;
        let start = r.at;
        let code = r.u8()?;
        let sig = r.signature()?.as_bytes();
        if sig.is_empty() || type_end(sig, 0, 0)? != sig.len() {
            return Err("malformed header field");
        }
        let expect = |want: u8| if sig == [want] { Ok(()) } else { Err("header field of the wrong type") };
        let text = |r: &mut Reader, want: u8| -> Result<String, Bad> {
            expect(want)?;
            Ok(if want == b'g' { r.signature()? } else { r.string()? }.to_string())
        };
        match code {
            F_PATH => h.path = Some(text(&mut r, b'o')?),
            F_INTERFACE => h.interface = Some(text(&mut r, b's')?),
            F_MEMBER => h.member = Some(text(&mut r, b's')?),
            F_ERROR_NAME => h.error_name = Some(text(&mut r, b's')?),
            F_DESTINATION => h.destination = Some(text(&mut r, b's')?),
            F_SENDER => h.sender = Some(text(&mut r, b's')?),
            F_SIGNATURE => h.signature = text(&mut r, b'g')?,
            F_REPLY_SERIAL => {
                expect(b'u')?;
                h.reply_serial = Some(r.u32()?);
            }
            F_UNIX_FDS => {
                expect(b'u')?;
                h.unix_fds = r.u32()?;
            }
            0 => return Err("malformed header field"),
            _ => drop(walk(&mut r, sig, 0, 0)?),
        }
        h.raw.push((code, start..r.at));
    }
    if r.at != fields_end {
        return Err("malformed header");
    }
    r.align(8)?;
    h.body_at = r.at;
    h.body_len = body_len;
    if d.len() - h.body_at != body_len {
        return Err("cut-off message");
    }

    let ok = |v: &Option<String>, check: fn(&str) -> bool| v.as_deref().is_none_or(check);
    if !ok(&h.path, valid_path)
        || !ok(&h.interface, valid_interface)
        || !ok(&h.member, valid_member)
        || !ok(&h.error_name, valid_interface)
        || !ok(&h.destination, valid_bus_name)
        || !valid_signature(&h.signature)
    {
        return Err("malformed name in the header");
    }
    let complete = match h.kind {
        METHOD_CALL => h.path.is_some() && h.member.is_some(),
        SIGNAL => h.path.is_some() && h.interface.is_some() && h.member.is_some(),
        ERROR => h.error_name.is_some() && h.reply_serial.is_some(),
        METHOD_RETURN => h.reply_serial.is_some(),
        _ => return Err("unknown kind of message"),
    };
    if !complete || h.reply_serial == Some(0) {
        return Err("message with required fields missing");
    }

    let sig = h.signature.as_bytes();
    let mut body = Reader { d: &d[h.body_at..], at: 0, little: h.little };
    let mut i = 0;
    while i < sig.len() {
        let text = walk(&mut body, sig, i, 0)?;
        if h.args.len() < 64 {
            h.args.push(text.map(|t| (sig[i], t.to_string())));
        }
        i = type_end(sig, i, 0)?;
    }
    if body.at != body.d.len() {
        return Err("body doesn't fit its signature");
    }
    Ok(h)
}

/// The same message with `sender` as the one it is from. A sender the
/// program wrote itself is thrown away.
pub fn stamp(d: &[u8], h: &Header, sender: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(d.len() + 32);
    out.extend_from_slice(&d[..16]);
    for (code, range) in &h.raw {
        if *code != F_SENDER {
            out.resize(out.len().next_multiple_of(8), 0);
            out.extend_from_slice(&d[range.clone()]);
        }
    }
    out.resize(out.len().next_multiple_of(8), 0);
    out.extend_from_slice(&[F_SENDER, 1, b's', 0]);
    let len = sender.len() as u32;
    out.extend_from_slice(&if h.little { len.to_le_bytes() } else { len.to_be_bytes() });
    out.extend_from_slice(sender.as_bytes());
    out.push(0);
    let fields = (out.len() - 16) as u32;
    out[12..16].copy_from_slice(&if h.little { fields.to_le_bytes() } else { fields.to_be_bytes() });
    out.resize(out.len().next_multiple_of(8), 0);
    out.extend_from_slice(&d[h.body_at..]);
    out
}

/// Writes values the way a message body holds them.
#[derive(Default)]
pub struct Body {
    pub signature: String,
    pub data: Vec<u8>,
}

impl Body {
    pub fn new() -> Body {
        Body::default()
    }
    fn align(&mut self, n: usize) {
        self.data.resize(self.data.len().next_multiple_of(n), 0);
    }
    fn raw_u32(&mut self, v: u32) {
        self.align(4);
        self.data.extend_from_slice(&v.to_le_bytes());
    }
    fn raw_str(&mut self, s: &str) {
        self.raw_u32(s.len() as u32);
        self.data.extend_from_slice(s.as_bytes());
        self.data.push(0);
    }
    pub fn u32(mut self, v: u32) -> Body {
        self.signature.push('u');
        self.raw_u32(v);
        self
    }
    pub fn bool(mut self, v: bool) -> Body {
        self.signature.push('b');
        self.raw_u32(v as u32);
        self
    }
    pub fn str(mut self, s: &str) -> Body {
        self.signature.push('s');
        self.raw_str(s);
        self
    }
    fn put_strs<S: AsRef<str>>(&mut self, items: &[S]) {
        self.raw_u32(0);
        let at = self.data.len();
        for s in items {
            self.raw_str(s.as_ref());
        }
        let len = (self.data.len() - at) as u32;
        self.data[at - 4..at].copy_from_slice(&len.to_le_bytes());
    }
    pub fn strs<S: AsRef<str>>(mut self, items: &[S]) -> Body {
        self.signature.push_str("as");
        self.put_strs(items);
        self
    }
    pub fn bytes(mut self, b: &[u8]) -> Body {
        self.signature.push_str("ay");
        self.raw_u32(b.len() as u32);
        self.data.extend_from_slice(b);
        self
    }
    /// A list of strings inside a variant, as property reads return it.
    pub fn variant_strs<S: AsRef<str>>(mut self, items: &[S]) -> Body {
        self.signature.push('v');
        self.data.extend_from_slice(&[2, b'a', b's', 0]);
        self.put_strs(items);
        self
    }
    /// A dictionary of named values (`a{sv}`).
    pub fn dict(mut self, entries: &[(&str, Value)]) -> Body {
        self.signature.push_str("a{sv}");
        self.raw_u32(0);
        let slot = self.data.len() - 4;
        self.align(8);
        let at = self.data.len();
        for (key, value) in entries {
            self.align(8);
            self.raw_str(key);
            match value {
                Value::U32(v) => {
                    self.data.extend_from_slice(&[1, b'u', 0]);
                    self.raw_u32(*v);
                }
                Value::Fd(index) => {
                    self.data.extend_from_slice(&[1, b'h', 0]);
                    self.raw_u32(*index);
                }
                Value::U32s(list) => {
                    self.data.extend_from_slice(&[2, b'a', b'u', 0]);
                    self.raw_u32(list.len() as u32 * 4);
                    list.iter().for_each(|v| self.raw_u32(*v));
                }
                Value::Strs(list) => {
                    self.data.extend_from_slice(&[2, b'a', b's', 0]);
                    self.put_strs(list);
                }
            }
        }
        let len = (self.data.len() - at) as u32;
        self.data[slot..slot + 4].copy_from_slice(&len.to_le_bytes());
        self
    }
}

pub enum Value {
    U32(u32),
    U32s(Vec<u32>),
    Strs(Vec<String>),
    /// Index into the file descriptors sent along.
    Fd(u32),
}

/// What a message being written is: its kind and the fields that go with it.
#[derive(Default)]
pub struct Out<'a> {
    pub kind: u8,
    pub flags: u8,
    pub serial: u32,
    pub path: Option<&'a str>,
    pub interface: Option<&'a str>,
    pub member: Option<&'a str>,
    pub error_name: Option<&'a str>,
    pub reply_serial: Option<u32>,
    pub destination: Option<&'a str>,
    pub sender: Option<&'a str>,
    pub unix_fds: u32,
}

pub fn build(o: &Out, body: &Body) -> Vec<u8> {
    let mut m = Body::new();
    m.data.extend_from_slice(&[b'l', o.kind, o.flags, 1]);
    m.raw_u32(body.data.len() as u32);
    m.raw_u32(o.serial);
    m.raw_u32(0);
    let texts = [
        (F_PATH, b'o', o.path),
        (F_INTERFACE, b's', o.interface),
        (F_MEMBER, b's', o.member),
        (F_ERROR_NAME, b's', o.error_name),
        (F_DESTINATION, b's', o.destination),
        (F_SENDER, b's', o.sender),
    ];
    for (code, kind, value) in texts {
        if let Some(value) = value {
            m.align(8);
            m.data.extend_from_slice(&[code, 1, kind, 0]);
            m.raw_str(value);
        }
    }
    for (code, value) in [(F_REPLY_SERIAL, o.reply_serial), (F_UNIX_FDS, (o.unix_fds > 0).then_some(o.unix_fds))] {
        if let Some(value) = value {
            m.align(8);
            m.data.extend_from_slice(&[code, 1, b'u', 0]);
            m.raw_u32(value);
        }
    }
    if !body.signature.is_empty() {
        m.align(8);
        m.data.extend_from_slice(&[F_SIGNATURE, 1, b'g', 0, body.signature.len() as u8]);
        m.data.extend_from_slice(body.signature.as_bytes());
        m.data.push(0);
    }
    let fields = (m.data.len() - 16) as u32;
    m.data[12..16].copy_from_slice(&fields.to_le_bytes());
    m.align(8);
    m.data.extend_from_slice(&body.data);
    m.data
}

/// Reads the arguments the bus's own methods take.
pub struct Args<'a>(Reader<'a>);

impl<'a> Args<'a> {
    /// `d` is the message, as it arrived or after `stamp`.
    pub fn new(d: &'a [u8], h: &Header) -> Args<'a> {
        Args(Reader { d: &d[d.len() - h.body_len..], at: 0, little: h.little })
    }
    pub fn str(&mut self) -> Result<&'a str, Bad> {
        self.0.string()
    }
    pub fn u32(&mut self) -> Result<u32, Bad> {
        self.0.u32()
    }
    pub fn strs(&mut self) -> Result<Vec<&'a str>, Bad> {
        let len = self.0.u32()? as usize;
        let end = self.0.at + len;
        let mut items = Vec::new();
        while self.0.at < end {
            items.push(self.0.string()?);
        }
        Ok(items)
    }
    /// `a{ss}`
    pub fn pairs(&mut self) -> Result<Vec<(&'a str, &'a str)>, Bad> {
        let len = self.0.u32()? as usize;
        self.0.align(8)?;
        let end = self.0.at + len;
        let mut items = Vec::new();
        while self.0.at < end {
            self.0.align(8)?;
            items.push((self.0.string()?, self.0.string()?));
        }
        Ok(items)
    }
}

/// The body as readable text, for `bus watch`.
pub fn describe(d: &[u8], h: &Header) -> String {
    fn value(r: &mut Reader, sig: &[u8], i: usize, out: &mut String) -> Result<(), Bad> {
        let code = sig[i];
        r.align(alignment(code))?;
        let n = |r: &mut Reader, len: usize| -> Result<u64, Bad> {
            let b = r.take(len)?;
            let mut wide = [0u8; 8];
            if r.little {
                wide[..len].copy_from_slice(b);
                Ok(u64::from_le_bytes(wide))
            } else {
                wide[8 - len..].copy_from_slice(b);
                Ok(u64::from_be_bytes(wide))
            }
        };
        match code {
            b'y' => out.push_str(&n(r, 1)?.to_string()),
            b'q' => out.push_str(&n(r, 2)?.to_string()),
            b'n' => out.push_str(&(n(r, 2)? as i16).to_string()),
            b'u' | b'h' => out.push_str(&n(r, 4)?.to_string()),
            b'i' => out.push_str(&(n(r, 4)? as i32).to_string()),
            b't' => out.push_str(&n(r, 8)?.to_string()),
            b'x' => out.push_str(&(n(r, 8)? as i64).to_string()),
            b'd' => out.push_str(&f64::from_bits(n(r, 8)?).to_string()),
            b'b' => out.push_str(if n(r, 4)? != 0 { "true" } else { "false" }),
            b's' | b'o' => out.push_str(&format!("{:?}", r.string()?)),
            b'g' => out.push_str(&format!("{:?}", r.signature()?)),
            b'v' => {
                let inner = r.signature()?.as_bytes();
                type_end(inner, 0, 0)?;
                value(r, inner, 0, out)?;
            }
            b'a' => {
                let len = r.u32()? as usize;
                r.align(alignment(sig[i + 1]))?;
                let end = r.at + len;
                if sig[i + 1] == b'y' && len > 32 {
                    r.take(len)?;
                    out.push_str(&format!("<{len} bytes>"));
                    return Ok(());
                }
                out.push('[');
                let mut first = true;
                while r.at < end {
                    if !std::mem::take(&mut first) {
                        out.push_str(", ");
                    }
                    value(r, sig, i + 1, out)?;
                }
                out.push(']');
            }
            b'(' | b'{' => {
                let (sep, close) = if code == b'(' { (", ", ')') } else { (": ", '}') };
                if code == b'(' {
                    out.push('(');
                }
                let mut j = i + 1;
                while sig[j] != b')' && sig[j] != b'}' {
                    if j > i + 1 {
                        out.push_str(sep);
                    }
                    value(r, sig, j, out)?;
                    j = type_end(sig, j, 0)?;
                }
                if close == ')' {
                    out.push(close);
                }
            }
            _ => return Err("unknown type"),
        }
        Ok(())
    }
    let sig = h.signature.as_bytes();
    let mut r = Reader { d: &d[d.len() - h.body_len..], at: 0, little: h.little };
    let mut out = String::new();
    let mut i = 0;
    while i < sig.len() {
        if i > 0 {
            out.push_str(", ");
        }
        if value(&mut r, sig, i, &mut out).is_err() {
            break;
        }
        match type_end(sig, i, 0) {
            Ok(end) => i = end,
            Err(_) => break,
        }
        if out.len() > 600 {
            out.truncate(600);
            out.push_str("...");
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(body: &Body) -> Vec<u8> {
        build(
            &Out {
                kind: METHOD_CALL,
                serial: 7,
                path: Some("/org/example"),
                interface: Some("org.example.Thing"),
                member: Some("Do"),
                destination: Some("org.example"),
                ..Out::default()
            },
            body,
        )
    }

    #[test]
    fn writes_what_it_reads() {
        let body = Body::new().str("hello").u32(5).strs(&["a", "bc"]).bool(true).dict(&[
            ("One", Value::U32(1)),
            ("Many", Value::U32s(vec![1, 2, 3])),
            ("Names", Value::Strs(vec!["x".into(), "yz".into()])),
        ]);
        assert_eq!(body.signature, "suasba{sv}");
        let m = call(&body);
        assert_eq!(total_len(&m), Ok(m.len()));
        let h = parse(&m).unwrap();
        assert_eq!((h.kind, h.serial), (METHOD_CALL, 7));
        assert_eq!(h.path.as_deref(), Some("/org/example"));
        assert_eq!(h.member.as_deref(), Some("Do"));
        assert_eq!(h.destination.as_deref(), Some("org.example"));
        assert_eq!(h.args[0], Some((b's', "hello".to_string())));
        assert_eq!(h.args[1], None);
        assert_eq!(
            describe(&m, &h),
            r#""hello", 5, ["a", "bc"], true, ["One": 1, "Many": [1, 2, 3], "Names": ["x", "yz"]]"#
        );
        let mut a = Args::new(&m, &h);
        assert_eq!((a.str(), a.u32(), a.strs()), (Ok("hello"), Ok(5), Ok(vec!["a", "bc"])));
    }

    #[test]
    fn stamps_the_sender() {
        let m = call(&Body::new().str("x"));
        let h = parse(&m).unwrap();
        let stamped = stamp(&m, &h, ":1.42");
        let h2 = parse(&stamped).unwrap();
        assert_eq!(h2.sender.as_deref(), Some(":1.42"));
        assert_eq!(h2.member, h.member);
        assert_eq!(h2.args, h.args);
        // A sender the program made up is replaced, not kept beside ours.
        let again = stamp(&stamped, &h2, ":1.7");
        let h3 = parse(&again).unwrap();
        assert_eq!(h3.sender.as_deref(), Some(":1.7"));
        assert_eq!(again.len(), stamped.len());
    }

    #[test]
    fn refuses_broken_messages() {
        let good = call(&Body::new().str("hello").strs(&["a"]));
        for cut in [1, 15, 16, 40, good.len() - 1] {
            assert!(parse(&good[..cut]).is_err(), "cut at {cut}");
        }
        let mut wrong_len = good.clone();
        wrong_len[4] += 1;
        assert!(parse(&wrong_len).is_err());
        let mut not_text = good.clone();
        let at = good.len() - 20;
        not_text[at] = 0xff;
        assert!(parse(&not_text).is_err());
        let no_member = build(&Out { kind: METHOD_CALL, serial: 1, path: Some("/"), ..Out::default() }, &Body::new());
        assert!(parse(&no_member).is_err());
        let no_serial = build(&Out { kind: SIGNAL, path: Some("/"), interface: Some("a.b"), member: Some("C"), ..Out::default() }, &Body::new());
        assert!(parse(&no_serial).is_err());
        let mut bad_array = call(&Body::new().strs(&["abc"]));
        let n = bad_array.len();
        bad_array[n - 12] = 200;
        assert!(parse(&bad_array).is_err());
    }

    #[test]
    fn names() {
        assert!(valid_bus_name("org.freedesktop.DBus") && valid_bus_name(":1.5") && valid_bus_name("a-b.c"));
        assert!(!valid_bus_name("org") && !valid_bus_name("org..x") && !valid_bus_name("org.5x") && !valid_bus_name(""));
        assert!(!valid_well_known(":1.5"));
        assert!(valid_path("/") && valid_path("/a/b_c") && !valid_path("/a/") && !valid_path("a") && !valid_path("/a-b"));
        assert!(valid_signature("a{sv}(ii)as") && !valid_signature("a") && !valid_signature("(") && !valid_signature("{ss}x{"));
    }
}
