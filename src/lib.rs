use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{rand_core::RngCore, Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{collections::BTreeMap, fs, io::Write, ops::Deref, path::Path};
use zeroize::Zeroizing;

// One entry. Written as the old `[user, password]` while url, notes and totp are empty, so a vault
// that does not use them still opens in 0.1.x. Reads both layouts. Passwords and notes are wiped when dropped.
#[derive(Default, Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub user: String,
    pub password: Secret,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub notes: Secret,
    // base32 secret or otpauth://totp/ URI, see `Totp`
    #[serde(default)]
    pub totp: Secret,
}

// A string that is locked in memory (best effort, see `pin`) as soon as it is read from a vault,
// and wiped when dropped. Moving it keeps its heap buffer in place, so the lock stays valid.
#[derive(Default, PartialEq, Debug, Deserialize)]
#[serde(from = "String")]
pub struct Secret(pub Zeroizing<String>);

impl From<String> for Secret {
    fn from(s: String) -> Self {
        pin(s.as_bytes());
        Secret(Zeroizing::new(s))
    }
}

impl Deref for Secret {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self)
    }
}

// the object layout, also used by `export`
#[derive(Serialize)]
pub struct Full<'a> {
    pub user: &'a str,
    pub password: &'a str,
    pub url: &'a str,
    pub notes: &'a str,
    pub totp: &'a str,
}

// Changes to an item; None leaves a field as it is. An empty value clears url, notes and totp.
#[derive(Default)]
pub struct Edit {
    pub user: Option<String>,
    pub url: Option<String>,
    pub password: Option<Secret>,
    pub notes: Option<Secret>,
    pub totp: Option<Secret>,
}

impl Item {
    /// Applies `e` and returns the names of the fields whose value really changed (never a value).
    pub fn apply(&mut self, e: Edit) -> Vec<&'static str> {
        let mut c = vec![];
        if let Some(u) = e.user.filter(|u| *u != self.user) {
            self.user = u;
            c.push("user");
        }
        if let Some(u) = e.url.filter(|u| *u != self.url) {
            self.url = u;
            c.push("url");
        }
        if let Some(p) = e.password.filter(|p| *p != self.password) {
            self.password = p;
            c.push("password");
        }
        if let Some(n) = e.notes.filter(|n| *n != self.notes) {
            self.notes = n;
            c.push("notes");
        }
        if let Some(t) = e.totp.filter(|t| *t != self.totp) {
            self.totp = t;
            c.push("totp");
        }
        c
    }

    pub fn full(&self) -> Full<'_> {
        Full {
            user: &self.user,
            password: &self.password,
            url: &self.url,
            notes: &self.notes,
            totp: &self.totp,
        }
    }
}

impl Serialize for Item {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.url.is_empty() && self.notes.is_empty() && self.totp.is_empty() {
            (&self.user, &self.password).serialize(s)
        } else {
            self.full().serialize(s)
        }
    }
}

// name -> item
pub type Vault = BTreeMap<String, Item>;

#[derive(Clone, Copy)]
pub enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

// TOTP (RFC 6238) settings. Built from a plain base32 secret (SHA-1, 6 digits, 30 s, what most
// sites use) or an otpauth://totp/ URI, which can set the algorithm, digits (6 to 8) and period.
pub struct Totp {
    pub key: Zeroizing<Vec<u8>>,
    pub algo: Algo,
    pub digits: u32,
    pub period: u64,
}

// RFC 4648 base32: case-insensitive; spaces, dashes and `=` are ignored
pub fn base32(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() * 5 / 8 + 1));
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            b' ' | b'-' | b'=' => continue,
            _ => return None,
        };
        acc = acc << 5 | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

// Errors never repeat the secret.
pub fn totp_parse(s: &str) -> Result<Totp, String> {
    let s = s.trim();
    let (mut algo, mut digits, mut period) = (Algo::Sha1, 6, 30);
    let secret = match s.strip_prefix("otpauth://") {
        None => s,
        Some(rest) => {
            let rest = rest
                .strip_prefix("totp/")
                .ok_or("only otpauth://totp/ URIs work")?;
            let mut secret = None;
            for kv in rest.split_once('?').map_or("", |x| x.1).split('&') {
                match kv.split_once('=') {
                    Some(("secret", v)) => secret = Some(v),
                    Some(("algorithm", v)) => {
                        algo = match v.to_ascii_uppercase().as_str() {
                            "SHA1" => Algo::Sha1,
                            "SHA256" => Algo::Sha256,
                            "SHA512" => Algo::Sha512,
                            _ => return Err("algorithm must be SHA1, SHA256 or SHA512".into()),
                        }
                    }
                    Some(("digits", v)) => {
                        digits = v
                            .parse()
                            .ok()
                            .filter(|d| (6..=8).contains(d))
                            .ok_or("digits must be 6 to 8")?
                    }
                    Some(("period", v)) => {
                        period = v
                            .parse()
                            .ok()
                            .filter(|p| *p > 0)
                            .ok_or("period must be a positive number")?
                    }
                    _ => {}
                }
            }
            secret.ok_or("no secret in the URI")?
        }
    };
    let key = base32(secret).ok_or("not a valid base32 secret")?;
    Ok(Totp {
        key,
        algo,
        digits,
        period,
    })
}

pub fn totp_code(t: &Totp, unix: u64) -> String {
    let msg = (unix / t.period).to_be_bytes();
    macro_rules! hmac {
        ($d:ty) => {{
            let mut m = <Hmac<$d> as Mac>::new_from_slice(&t.key).expect("any key length");
            m.update(&msg);
            m.finalize().into_bytes().to_vec()
        }};
    }
    let h = match t.algo {
        Algo::Sha1 => hmac!(sha1::Sha1),
        Algo::Sha256 => hmac!(sha2::Sha256),
        Algo::Sha512 => hmac!(sha2::Sha512),
    };
    let o = (h[h.len() - 1] & 15) as usize;
    let n = u32::from_be_bytes(h[o..o + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:0w$}", n % 10u32.pow(t.digits), w = t.digits as usize)
}

// the code for now, and the seconds it stays valid
pub fn totp_now(secret: &str) -> Result<(String, u64), String> {
    let t = totp_parse(secret)?;
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    Ok((totp_code(&t, unix), t.period - unix % t.period))
}

pub const CHARS: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*-_=+";

pub fn generate(len: usize) -> String {
    // rejection sampling: plain `% n` would favour the first characters
    let (n, mut b) = (CHARS.len(), [0u8; 1]);
    let mut out = String::with_capacity(len); // no regrowth, so no abandoned copies
    while out.len() < len {
        OsRng.fill_bytes(&mut b);
        if (b[0] as usize) < 256 - 256 % n {
            out.push(CHARS[b[0] as usize % n] as char);
        }
    }
    out
}

// Argon2id cost: m (KiB), t (passes), p (lanes). RFC 9106 second recommended option.
pub const KDF: [u32; 3] = [64 * 1024, 3, 4];

pub const WRONG: &str = "wrong password or corrupt vault";

// file layout: magic(4) | flags(4) | m(4) | t(4) | p(4) | salt(16) | nonce(24) | ciphertext
// The first 36 bytes (the header) are authenticated as AAD, so none of them can be altered.
// flags bit 0: a key file was mixed into the key (Argon2 secret input).
pub const MAGIC: &[u8; 4] = b"RYG1";
pub const HDR: usize = 36;
pub const KEYFILE: u32 = 1;

pub fn cipher(
    pw: &str,
    kf: Option<&[u8]>,
    [m, t, p]: [u32; 3],
    salt: &[u8],
) -> Result<XChaCha20Poly1305, String> {
    let params = Params::new(m, t, p, Some(32)).map_err(|e| e.to_string())?;
    let argon = match kf {
        Some(k) => Argon2::new_with_secret(k, Algorithm::Argon2id, Version::V0x13, params),
        None => Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params)),
    }
    .map_err(|e| e.to_string())?;
    let mut k = Zeroizing::new([0u8; 32]);
    pin(&*k);
    argon
        .hash_password_into(pw.as_bytes(), salt, &mut *k)
        .map_err(|e| e.to_string())?;
    Ok(XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(
        &*k,
    )))
}

// Counts bytes without keeping them, so the real buffer can be allocated once.
pub struct Count(usize);
impl Write for Count {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0 += b.len();
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// The vault as JSON in one exact-size buffer: `to_vec` regrows and leaves plaintext copies behind.
pub fn to_json<T: Serialize>(v: &T) -> Zeroizing<Vec<u8>> {
    sized(|w| Ok(serde_json::to_writer(w, v)?))
}

// Runs `f` twice, once only to count, so the real buffer is allocated once at its exact size.
pub fn sized(f: impl Fn(&mut dyn Write) -> std::io::Result<()>) -> Zeroizing<Vec<u8>> {
    let mut n = Count(0);
    f(&mut n).unwrap();
    let mut b = Zeroizing::new(Vec::with_capacity(n.0));
    f(&mut *b).unwrap();
    b
}

// CSV with the columns Chrome and Edge use, so their files import and export both ways.
pub fn export_csv(v: &Vault) -> Zeroizing<Vec<u8>> {
    // a last `totp` column only when an item has one, so the Chrome layout is unchanged otherwise
    let totp = v.values().any(|i| !i.totp.is_empty());
    sized(|w| {
        let mut w = csv::Writer::from_writer(w);
        let mut head = vec!["name", "url", "username", "password", "note"];
        if totp {
            head.push("totp");
        }
        w.write_record(head)?;
        for (k, i) in v {
            let mut r = vec![k.as_str(), &i.url, &i.user, &i.password, &i.notes];
            if totp {
                r.push(&i.totp);
            }
            w.write_record(r)?;
        }
        w.flush()
    })
}

// Columns are found by header name (Chrome and Bitwarden spellings). Needs name, username and
// password. Repeated names (several accounts on one site) become "name (2)", "name (3)" and so on.
pub fn import_csv(raw: &[u8]) -> Result<Vault, String> {
    let mut r = csv::Reader::from_reader(raw);
    let h: Vec<String> = r
        .headers()
        .map_err(|e| e.to_string())?
        .iter()
        .map(|s| s.trim().to_lowercase())
        .collect();
    let col = |names: &[&str]| h.iter().position(|x| names.contains(&x.as_str()));
    let need = |names: &[&str]| col(names).ok_or(format!("no {} column", names[0]));
    let (n, u, p) = (
        need(&["name", "title"])?,
        need(&["username", "user", "login_username"])?,
        need(&["password", "login_password"])?,
    );
    let (url, notes, totp) = (
        col(&["url", "login_uri", "website"]),
        col(&["note", "notes"]),
        col(&["totp", "login_totp"]),
    );
    let mut v = Vault::new();
    for (i, rec) in r.records().enumerate() {
        let rec = rec.map_err(|e| e.to_string())?;
        let get = |c: Option<usize>| c.and_then(|c| rec.get(c)).unwrap_or("").to_string();
        let base = get(Some(n));
        if base.is_empty() {
            return Err(format!("row {}: empty name", i + 2));
        }
        let mut name = base.clone();
        for k in 2.. {
            if !v.contains_key(&name) {
                break;
            }
            name = format!("{base} ({k})");
        }
        let item = Item {
            user: get(Some(u)),
            password: Secret::from(get(Some(p))),
            url: get(url),
            notes: Secret::from(get(notes)),
            totp: Secret::from(get(totp)),
        };
        v.insert(name, item);
    }
    Ok(v)
}

pub fn export_json(v: &Vault) -> Zeroizing<Vec<u8>> {
    to_json(
        &v.iter()
            .map(|(k, i)| (k.as_str(), i.full()))
            .collect::<BTreeMap<_, _>>(),
    )
}

pub fn seal(v: &Vault, pw: &str, kf: Option<&[u8]>) -> Vec<u8> {
    let (mut salt, mut nonce) = ([0u8; 16], [0u8; 24]);
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let hdr = [
        &MAGIC[..],
        &(if kf.is_some() { KEYFILE } else { 0 }).to_le_bytes(),
        &KDF[0].to_le_bytes(),
        &KDF[1].to_le_bytes(),
        &KDF[2].to_le_bytes(),
        &salt,
    ]
    .concat();
    let pt = to_json(v);
    pin(&pt);
    let ct = cipher(pw, kf, KDF, &salt)
        .unwrap()
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &pt,
                aad: &hdr,
            },
        )
        .unwrap();
    [&hdr[..], &nonce[..], &ct].concat()
}

// Validate the untrusted header and return the Argon2 costs. Needs no password, so main()
// can report a missing or unneeded --keyfile before prompting for one.
pub fn header(b: &[u8], kf: Option<&[u8]>) -> Result<[u32; 3], String> {
    if b.len() < HDR + 24 + 16 || &b[..4] != MAGIC {
        // includes vaults written by the first version, which had no header
        return Err("unsupported or corrupt vault".into());
    }
    let u = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let (flags, kdf) = (u(4), [u(8), u(12), u(16)]);
    if flags & !KEYFILE != 0 {
        return Err("unsupported vault flags".into());
    }
    match (flags & KEYFILE != 0, kf.is_some()) {
        (true, false) => return Err("this vault needs a key file, pass --keyfile".into()),
        (false, true) => return Err("this vault has no key file, drop --keyfile".into()),
        _ => {}
    }
    // the file is untrusted input: cap the cost so a crafted one cannot exhaust memory or time
    if kdf[0] > 1 << 20 || kdf[1] > 10 || kdf[2] > 16 {
        return Err("unsupported vault parameters".into());
    }
    Ok(kdf)
}

pub fn open(b: &[u8], pw: &str, kf: Option<&[u8]>) -> Result<Vault, String> {
    let kdf = header(b, kf)?;
    let (hdr, rest) = b.split_at(HDR);
    let (nonce, ct) = rest.split_at(24);
    let pt = Zeroizing::new(
        cipher(pw, kf, kdf, &hdr[20..])?
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: hdr })
            .map_err(|_| WRONG)?,
    );
    pin(&pt);
    serde_json::from_slice(&pt).map_err(|e| e.to_string())
}

// 32 random bytes in a 0600 file. Only a new vault (or passwd --new-keyfile) may create one:
// for an existing vault a missing key file must be an error, never a silently new key.
pub fn keyfile(path: &str, create: bool) -> Result<Zeroizing<Vec<u8>>, String> {
    let e = |e: std::io::Error| e.to_string();
    if !Path::new(path).exists() {
        if !create {
            return Err(format!("key file {path} not found"));
        }
        let mut k = Zeroizing::new(vec![0u8; 32]);
        OsRng.fill_bytes(&mut k);
        pin(&k);
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        o.mode(0o600);
        let mut f = o.open(path).map_err(e)?;
        f.write_all(&k).and_then(|_| f.sync_all()).map_err(e)?;
        eprintln!("created key file {path}: keep a copy apart from the vault, it cannot be opened without it");
        return Ok(k);
    }
    let k = Zeroizing::new(fs::read(path).map_err(e)?);
    if k.len() != 32 {
        return Err("key file must be exactly 32 bytes".into());
    }
    pin(&k);
    Ok(k)
}

// Exclusive lock for read-modify-write commands, so two runs cannot overwrite each other's
// change. A separate lock file: the vault itself is replaced by rename on every save.
pub fn lock(file: &str) -> Result<fs::File, String> {
    let f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(format!("{file}.lock"))
        .map_err(|e| e.to_string())?;
    f.try_lock()
        .map_err(|_| "vault is in use by another ryg process")?;
    Ok(f)
}

// Backups kept next to the vault: <file>.bak (newest), <file>.bak.1, <file>.bak.2.
pub const BACKUPS: usize = 3;

pub fn bak(file: &str, i: usize) -> String {
    match i {
        0 => format!("{file}.bak"),
        _ => format!("{file}.bak.{i}"),
    }
}

// remove a file, but a missing one is fine
pub fn forget(path: String) -> Result<(), String> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}

// Shift the backups one older (the oldest is dropped), keep the current vault as <file>.bak,
// write a 0600 temp file, fsync it, rename it over the vault, then fsync the folder so the
// rename survives a power cut.
pub fn write_vault(file: &str, bytes: &[u8]) -> Result<(), String> {
    let e = |e: std::io::Error| e.to_string();
    if Path::new(file).exists() {
        for i in (1..BACKUPS).rev() {
            match fs::rename(bak(file, i - 1), bak(file, i)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.to_string()),
                _ => {}
            }
        }
        fs::copy(file, bak(file, 0)).map_err(e)?;
    }
    let tmp = format!("{file}.tmp");
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    o.mode(0o600);
    let mut f = o.open(&tmp).map_err(e)?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(e)?;
    fs::rename(&tmp, file).map_err(e)?;
    let dir = Path::new(file)
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::File::open(dir).and_then(|d| d.sync_all()).map_err(e)
}

// Best effort: no core dumps and no debugger attach, so secrets in memory are harder to extract.
// Bypassable by root; not a substitute for a trustworthy machine.
pub fn harden() {
    #[cfg(unix)]
    unsafe {
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &none);
        #[cfg(target_os = "macos")]
        let _ = libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
        #[cfg(target_os = "linux")]
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0);
    }
}

// Best effort: keep a secret buffer out of swap (stays locked until exit; errors such as
// RLIMIT_MEMLOCK are ignored). Pages are locked whole. Not mlockall: Argon2's 64 MiB would not fit.
pub fn pin(b: &[u8]) {
    #[cfg(unix)]
    if !b.is_empty() {
        unsafe { libc::mlock(b.as_ptr().cast(), b.len()) };
    }
}

// (scheme, host, port) of an http(s) URL, or None. Host is lowercased, a trailing dot and default
// ports are dropped. Anything with userinfo (`https://good.com@evil.com`) is refused. `bare_https`:
// accept `example.com/login` as https, for URLs typed by a person (the saved URL), not for the page's.
pub fn origin(url: &str, bare_https: bool) -> Option<(String, String, u16)> {
    let url = url.trim();
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return None;
    }
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None if bare_https => ("https".to_string(), url),
        None => return None,
    };
    let port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let auth = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if auth.contains('@') {
        return None;
    }
    let (host, p) = match auth.strip_prefix('[') {
        Some(v6) => {
            let (h, t) = v6.split_once(']')?;
            (h, t.strip_prefix(':').unwrap_or(t))
        }
        None => auth.rsplit_once(':').unwrap_or((auth, "")),
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let port = if p.is_empty() { port } else { p.parse().ok()? };
    (!host.is_empty()).then_some((scheme, host, port))
}

// Exact origin match (scheme, host and port): `www.example.com` does not match `example.com`.
pub fn url_matches(saved: &str, page: &str) -> bool {
    match (origin(saved, true), origin(page, false)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

// Keychain item per vault file: service "ryg", account = canonical path,
// value = "<expiry unix secs>\n<master password>"
#[cfg(all(target_os = "macos", feature = "keychain"))]
pub mod kc {
    use security_framework::passwords::{
        delete_generic_password, get_generic_password, set_generic_password,
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    use zeroize::Zeroizing;

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }
    fn account(file: &str) -> Result<String, String> {
        std::fs::canonicalize(file)
            .map(|p| p.display().to_string())
            .map_err(|e| e.to_string())
    }
    pub fn put(file: &str, pw: &str, expiry: u64) -> Result<(), String> {
        let val = Zeroizing::new(format!("{expiry}\n{pw}"));
        set_generic_password("ryg", &account(file)?, val.as_bytes()).map_err(|e| e.to_string())
    }
    pub fn set(file: &str, pw: &str, hours: u32) -> Result<(), String> {
        put(file, pw, now() + hours as u64 * 3600)
    }
    pub fn get(file: &str) -> Option<String> {
        let raw = Zeroizing::new(
            String::from_utf8(get_generic_password("ryg", &account(file).ok()?).ok()?).ok()?,
        );
        let (exp, pw) = raw.split_once('\n')?;
        if exp.parse::<u64>().ok()? > now() {
            return Some(pw.into());
        }
        del(file); // expired
        None
    }
    pub fn del(file: &str) {
        if let Ok(a) = account(file) {
            let _ = delete_generic_password("ryg", &a);
        }
    }
}

#[cfg(not(all(target_os = "macos", feature = "keychain")))]
pub mod kc {
    pub fn set(_: &str, _: &str, _: u32) -> Result<(), String> {
        Err("keychain is macOS only".into())
    }
    pub fn get(_: &str) -> Option<String> {
        None
    }
    pub fn del(_: &str) {}
}

// master password + opened vault from the Keychain, if stored, unexpired and still correct
pub fn cached_open(file: &str, kf: Option<&[u8]>) -> Option<(Zeroizing<String>, Vault)> {
    let pw = Zeroizing::new(kc::get(file)?);
    match open(&fs::read(file).ok()?, &pw, kf) {
        Ok(v) => Some((pw, v)),
        Err(e) if e == WRONG => {
            kc::del(file); // stale: master password changed
            None
        }
        // e.g. key file not given: keep the entry, the normal path reports it
        Err(_) => None,
    }
}

pub mod host;

#[cfg(test)]
mod tests {
    use super::{url_matches as m, Edit, Item, Secret};

    #[test]
    fn item_edit() {
        let sec = |s: &str| Secret::from(s.to_string());
        let mut it = Item {
            user: "me".into(),
            password: sec("pw"),
            url: "https://a.com".into(),
            notes: sec("n"),
            totp: sec(""),
        };
        let e = Edit {
            user: Some("me".into()),
            password: Some(sec("pw")),
            ..Default::default()
        };
        assert!(it.apply(e).is_empty(), "same values are not changes");
        let e = Edit {
            user: Some("you".into()),
            url: Some(String::new()),
            notes: Some(sec("")),
            totp: Some(sec("JBSWY3DPEHPK3PXP")),
            ..Default::default()
        };
        assert_eq!(it.apply(e), ["user", "url", "notes", "totp"]);
        assert_eq!((&*it.password, &*it.url, &*it.notes), ("pw", "", ""));
        // only a TOTP secret left: the new layout; clearing it returns to the 0.1.x pair
        assert!(serde_json::to_string(&it).unwrap().starts_with('{'));
        it.apply(Edit {
            totp: Some(sec("")),
            ..Default::default()
        });
        assert_eq!(serde_json::to_string(&it).unwrap(), r#"["you","pw"]"#);
    }

    #[test]
    fn url_match() {
        assert!(m("https://example.com", "https://example.com/login?x=1#y"));
        assert!(m("example.com/signin", "https://EXAMPLE.com.:443/"));
        assert!(m("http://localhost:8080", "http://localhost:8080/a"));
        assert!(m("https://[::1]:8443", "https://[::1]:8443/"));
        for (s, p) in [
            ("https://example.com", "http://example.com"),
            ("https://example.com", "https://www.example.com"),
            ("https://example.com", "https://example.com:8443"),
            ("https://example.com", "https://example.com.evil.com"),
            ("https://example.com", "https://example.com@evil.com"),
            ("https://example.com", "https://evil.com\\@example.com"),
            ("https://example.com", "example.com"),
            ("https://example.com", "javascript://example.com"),
            ("https://example.com", "https://example.com:99999"),
            ("", ""),
            ("", "https://"),
        ] {
            assert!(!m(s, p), "{s} vs {p}");
        }
    }
}
