use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{rand_core::RngCore, Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use clap::{ArgGroup, Parser, Subcommand};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{collections::BTreeMap, fs, io::Write, ops::Deref, path::Path};
use zeroize::Zeroizing;

// One entry. Written as the old `[user, password]` while url, notes and totp are empty, so a vault
// that does not use them still opens in 0.1.x. Reads both layouts. Passwords and notes are wiped when dropped.
#[derive(Default, Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
struct Item {
    user: String,
    password: Secret,
    #[serde(default)]
    url: String,
    #[serde(default)]
    notes: Secret,
    // base32 secret or otpauth://totp/ URI, see `Totp`
    #[serde(default)]
    totp: Secret,
}

// A string that is locked in memory (best effort, see `pin`) as soon as it is read from a vault,
// and wiped when dropped. Moving it keeps its heap buffer in place, so the lock stays valid.
#[derive(Default, PartialEq, Debug, Deserialize)]
#[serde(from = "String")]
struct Secret(Zeroizing<String>);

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
struct Full<'a> {
    user: &'a str,
    password: &'a str,
    url: &'a str,
    notes: &'a str,
    totp: &'a str,
}

impl Item {
    fn full(&self) -> Full<'_> {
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
type Vault = BTreeMap<String, Item>;

#[derive(Clone, Copy)]
enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

// TOTP (RFC 6238) settings. Built from a plain base32 secret (SHA-1, 6 digits, 30 s, what most
// sites use) or an otpauth://totp/ URI, which can set the algorithm, digits (6 to 8) and period.
struct Totp {
    key: Zeroizing<Vec<u8>>,
    algo: Algo,
    digits: u32,
    period: u64,
}

// RFC 4648 base32: case-insensitive; spaces, dashes and `=` are ignored
fn base32(s: &str) -> Option<Zeroizing<Vec<u8>>> {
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
fn totp_parse(s: &str) -> Result<Totp, String> {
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

fn totp_code(t: &Totp, unix: u64) -> String {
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
fn totp_now(secret: &str) -> Result<(String, u64), String> {
    let t = totp_parse(secret)?;
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    Ok((totp_code(&t, unix), t.period - unix % t.period))
}

#[derive(Parser)]
struct Cli {
    #[arg(long, default_value_t = format!("{}/.ryg/vault.bin", std::env::var("HOME").unwrap_or_else(|_| ".".into())))]
    file: String,
    /// Key file: a second secret, kept apart from the vault and mixed into the key
    #[arg(long, env = "RYG_KEYFILE")]
    keyfile: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Add an item (creates the vault on first use)
    Add {
        name: String,
        user: String,
        /// Generate the item password instead of prompting (default length 20)
        #[arg(short, long, num_args = 0..=1, require_equals = true, default_missing_value = "20",
              value_parser = clap::value_parser!(u8).range(8..=128))]
        generate: Option<u8>,
        /// Overwrite an existing item without asking
        #[arg(short, long)]
        yes: bool,
        /// Website or app the item belongs to
        #[arg(long)]
        url: Option<String>,
        /// Prompt for a note (hidden, several lines, an empty line ends it)
        #[arg(long)]
        notes: bool,
        /// Prompt for a TOTP secret (base32) or otpauth:// URI (hidden)
        #[arg(long)]
        totp: bool,
    },
    /// Print username and password (or only one field, with no trailing newline, for piping)
    #[command(group(ArgGroup::new("field").args(["user", "password", "url", "notes", "totp"])))]
    Get {
        name: String,
        /// Print only the username
        #[arg(long)]
        user: bool,
        /// Print only the password
        #[arg(long)]
        password: bool,
        /// Print only the URL
        #[arg(long)]
        url: bool,
        /// Print only the note
        #[arg(long)]
        notes: bool,
        /// Print only the current TOTP code (SHA-1, 6 digits, 30 s unless the secret says otherwise)
        #[arg(long)]
        totp: bool,
        /// Copy to the clipboard instead of printing (the password, or the field chosen above)
        #[arg(short, long)]
        copy: bool,
    },
    /// Write all items, passwords included, to a plain text file (mode 0600, never overwritten)
    Export {
        path: String,
        /// CSV (name,url,username,password,note) instead of JSON
        #[arg(long)]
        csv: bool,
        /// Export without asking
        #[arg(short, long)]
        yes: bool,
    },
    /// Add the items of an export file (creates the vault on first use)
    Import {
        path: String,
        /// CSV (see export) instead of JSON
        #[arg(long)]
        csv: bool,
        /// Overwrite existing items without asking
        #[arg(short, long)]
        yes: bool,
    },
    /// Delete an item
    Delete {
        name: String,
        /// Delete without asking
        #[arg(short, long)]
        yes: bool,
    },
    /// List item names
    List,
    /// Store the master password in the macOS Keychain so later commands skip the prompt
    Unlock {
        /// Hours until the stored password expires
        #[arg(long, default_value_t = 24, value_parser = clap::value_parser!(u32).range(1..=720))]
        hours: u32,
    },
    /// Remove the stored master password from the Keychain
    Lock,
    /// Change the master password (and optionally switch to another key file)
    Passwd {
        /// Re-encrypt with this key file (created if missing)
        #[arg(long)]
        new_keyfile: Option<String>,
        /// Re-encrypt without a key file
        #[arg(long, conflicts_with = "new_keyfile")]
        no_keyfile: bool,
    },
    /// Print a random password (no master password needed)
    Generate {
        #[arg(default_value_t = 20, value_parser = clap::value_parser!(u8).range(8..=128))]
        length: u8,
    },
}

const CLEAR_SECS: u64 = 30;

const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*-_=+";

fn generate(len: usize) -> String {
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

// anything but "y" counts as no, including a closed stdin
fn confirm(q: &str) -> Result<bool, String> {
    eprint!("{q} [y/N] ");
    let mut a = String::new();
    std::io::stdin()
        .read_line(&mut a)
        .map_err(|e| e.to_string())?;
    Ok(a.trim().eq_ignore_ascii_case("y"))
}

// Keychain item per vault file: service "ryg", account = canonical path,
// value = "<expiry unix secs>\n<master password>"
#[cfg(target_os = "macos")]
mod kc {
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

#[cfg(not(target_os = "macos"))]
mod kc {
    pub fn set(_: &str, _: &str, _: u32) -> Result<(), String> {
        Err("keychain is macOS only".into())
    }
    pub fn get(_: &str) -> Option<String> {
        None
    }
    pub fn del(_: &str) {}
}

// master password + opened vault from the Keychain, if stored, unexpired and still correct
fn cached_open(file: &str, kf: Option<&[u8]>) -> Option<(Zeroizing<String>, Vault)> {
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

// Argon2id cost: m (KiB), t (passes), p (lanes). RFC 9106 second recommended option.
const KDF: [u32; 3] = [64 * 1024, 3, 4];

const WRONG: &str = "wrong password or corrupt vault";

// file layout: magic(4) | flags(4) | m(4) | t(4) | p(4) | salt(16) | nonce(24) | ciphertext
// The first 36 bytes (the header) are authenticated as AAD, so none of them can be altered.
// flags bit 0: a key file was mixed into the key (Argon2 secret input).
const MAGIC: &[u8; 4] = b"RYG1";
const HDR: usize = 36;
const KEYFILE: u32 = 1;

fn cipher(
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
struct Count(usize);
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
fn to_json<T: Serialize>(v: &T) -> Zeroizing<Vec<u8>> {
    sized(|w| Ok(serde_json::to_writer(w, v)?))
}

// Runs `f` twice, once only to count, so the real buffer is allocated once at its exact size.
fn sized(f: impl Fn(&mut dyn Write) -> std::io::Result<()>) -> Zeroizing<Vec<u8>> {
    let mut n = Count(0);
    f(&mut n).unwrap();
    let mut b = Zeroizing::new(Vec::with_capacity(n.0));
    f(&mut *b).unwrap();
    b
}

// CSV with the columns Chrome and Edge use, so their files import and export both ways.
fn export_csv(v: &Vault) -> Zeroizing<Vec<u8>> {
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
fn import_csv(raw: &[u8]) -> Result<Vault, String> {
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

fn export_json(v: &Vault) -> Zeroizing<Vec<u8>> {
    to_json(
        &v.iter()
            .map(|(k, i)| (k.as_str(), i.full()))
            .collect::<BTreeMap<_, _>>(),
    )
}

fn seal(v: &Vault, pw: &str, kf: Option<&[u8]>) -> Vec<u8> {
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
fn header(b: &[u8], kf: Option<&[u8]>) -> Result<[u32; 3], String> {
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

fn open(b: &[u8], pw: &str, kf: Option<&[u8]>) -> Result<Vault, String> {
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
fn keyfile(path: &str, create: bool) -> Result<Zeroizing<Vec<u8>>, String> {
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
fn lock(file: &str) -> Result<fs::File, String> {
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
const BACKUPS: usize = 3;

fn bak(file: &str, i: usize) -> String {
    match i {
        0 => format!("{file}.bak"),
        _ => format!("{file}.bak.{i}"),
    }
}

// remove a file, but a missing one is fine
fn forget(path: String) -> Result<(), String> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}

// Shift the backups one older (the oldest is dropped), keep the current vault as <file>.bak,
// write a 0600 temp file, fsync it, rename it over the vault, then fsync the folder so the
// rename survives a power cut.
fn write_vault(file: &str, bytes: &[u8]) -> Result<(), String> {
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
fn harden() {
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
fn pin(b: &[u8]) {
    #[cfg(unix)]
    if !b.is_empty() {
        unsafe { libc::mlock(b.as_ptr().cast(), b.len()) };
    }
}

// Hidden notes, a line at a time (so a paste works), until an empty line. A typed note cannot hold
// an empty line itself; an import can.
fn ask_notes() -> Result<Secret, String> {
    let mut out = Zeroizing::new(String::with_capacity(4096));
    loop {
        let l = ask(if out.is_empty() {
            "Notes (an empty line ends them): "
        } else {
            "> "
        })?;
        if l.is_empty() {
            return Ok(Secret::from(std::mem::take(&mut *out)));
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&l);
    }
}

// prompt without echo; the result is locked in memory and wiped when dropped
fn ask(prompt: &str) -> Result<Zeroizing<String>, String> {
    let p = rpassword::prompt_password(prompt).map_err(|e| e.to_string())?;
    pin(p.as_bytes());
    Ok(Zeroizing::new(p))
}

fn main() -> Result<(), String> {
    harden();
    let c = Cli::parse();
    let e = |e: std::io::Error| e.to_string();
    if let Cmd::Generate { length } = c.cmd {
        println!("{}", generate(length as usize));
        return Ok(());
    }
    if let Cmd::Lock = c.cmd {
        kc::del(&c.file);
        eprintln!("locked");
        return Ok(());
    }
    // `add` and `import` create the vault on first use
    let creates = matches!(c.cmd, Cmd::Add { .. } | Cmd::Import { .. });
    // the first one also creates the vault folder, private to the user
    if let (true, Some(d)) = (creates, Path::new(&c.file).parent()) {
        let mut b = fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        b.mode(0o700);
        b.create(d).map_err(e)?;
    }
    let exists = Path::new(&c.file).exists();
    let kf = c
        .keyfile
        .as_deref()
        .map(|p| keyfile(p, !exists && creates))
        .transpose()?;
    let kfs = kf.as_deref().map(Vec::as_slice);
    if let Cmd::Unlock { hours } = c.cmd {
        let pw = ask("Master password: ")?;
        // verify first so a typo is never stored
        open(
            &fs::read(&c.file).map_err(|_| "no vault yet, run add first")?,
            &pw,
            kfs,
        )?;
        kc::set(&c.file, &pw, hours)?;
        eprintln!("unlocked for {hours}h");
        return Ok(());
    }
    // held until the end of the command
    let _lock = matches!(
        c.cmd,
        Cmd::Add { .. } | Cmd::Delete { .. } | Cmd::Passwd { .. } | Cmd::Import { .. }
    )
    .then(|| lock(&c.file))
    .transpose()?;
    if exists {
        header(&fs::read(&c.file).map_err(e)?, kfs)?; // fail before asking for a password
    }
    let (pw, mut v) = match cached_open(&c.file, kfs) {
        Some(x) => x,
        None => {
            let pw = ask("Master password: ")?;
            let v = if exists {
                open(&fs::read(&c.file).map_err(e)?, &pw, kfs)?
            } else {
                if !creates {
                    return Err("no vault yet, run add first".into());
                }
                // confirm on creation: a typo here would lock the vault forever
                if *ask("Confirm master password: ")? != *pw {
                    return Err("passwords differ".into());
                }
                Vault::new()
            };
            (pw, v)
        }
    };
    let save = |v: &Vault, pw: &str, kf: Option<&[u8]>| write_vault(&c.file, &seal(v, pw, kf));
    match c.cmd {
        Cmd::Generate { .. } | Cmd::Unlock { .. } | Cmd::Lock => unreachable!(),
        Cmd::List => v.keys().for_each(|k| println!("{k}")),
        Cmd::Get {
            name,
            user,
            password,
            url,
            notes,
            totp,
            copy,
        } => {
            let it = v.get(&name).ok_or("not found")?;
            let code = if totp {
                if it.totp.is_empty() {
                    return Err("no TOTP secret for this item".into());
                }
                Some(totp_now(&it.totp)?)
            } else {
                None
            };
            let one: Option<&str> = if let Some((c, _)) = &code {
                Some(c)
            } else if user {
                Some(&it.user)
            } else if password {
                Some(&it.password)
            } else if url {
                Some(&it.url)
            } else if notes {
                Some(&it.notes)
            } else {
                None
            };
            if copy {
                let val: &str = one.unwrap_or(&it.password);
                let err = |e: arboard::Error| e.to_string();
                let mut cb = arboard::Clipboard::new().map_err(err)?;
                cb.set_text(val.to_owned()).map_err(err)?;
                eprintln!("copied, clearing in {CLEAR_SECS}s");
                // Ctrl-C, SIGTERM and SIGHUP wake the wait early so we still clear
                let (tx, rx) = std::sync::mpsc::channel();
                ctrlc::set_handler(move || {
                    let _ = tx.send(());
                })
                .map_err(|e| e.to_string())?;
                let _ = rx.recv_timeout(std::time::Duration::from_secs(CLEAR_SECS));
                // leave it alone if the user copied something else meanwhile
                if cb.get_text().is_ok_and(|t| t == val) {
                    cb.clear().map_err(err)?;
                }
                return Ok(());
            }
            match one {
                // no trailing newline for a single value, so it pipes cleanly
                Some(x) => {
                    print!("{x}");
                    if let Some((_, left)) = code {
                        eprintln!("\nvalid for {left}s");
                    }
                }
                None => println!("{}\n{}", it.user, &*it.password),
            }
        }
        Cmd::Add {
            name,
            user,
            generate: len,
            yes,
            url,
            notes,
            totp,
        } => {
            if !yes && v.contains_key(&name) && !confirm(&format!("'{name}' exists, overwrite?"))? {
                return Err("not overwritten".into());
            }
            let p = match len {
                Some(n) => Secret::from(generate(n as usize)),
                None => {
                    let p = ask("Item password: ")?;
                    if *ask("Confirm item password: ")? != *p {
                        return Err("passwords differ".into());
                    }
                    Secret(p)
                }
            };
            let notes = if notes {
                ask_notes()?
            } else {
                Secret::default()
            };
            let totp = if totp {
                let s = ask("TOTP secret or otpauth:// URI: ")?;
                totp_parse(&s)?;
                Secret(s)
            } else {
                Secret::default()
            };
            let url = url.unwrap_or_default();
            v.insert(
                name,
                Item {
                    user,
                    password: p,
                    url,
                    notes,
                    totp,
                },
            );
            save(&v, &pw, kfs)?;
        }
        Cmd::Export { path, csv, yes } => {
            if !yes
                && !confirm(&format!(
                    "write ALL items, passwords included, unencrypted to {path}?"
                ))?
            {
                return Err("not exported".into());
            }
            let mut o = fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            o.mode(0o600);
            let mut f = o.open(&path).map_err(e)?;
            let out = if csv { export_csv(&v) } else { export_json(&v) };
            f.write_all(&out).and_then(|_| f.sync_all()).map_err(e)?;
            eprintln!(
                "exported {} items to {path}: NOT encrypted, delete it when done",
                v.len()
            );
        }
        Cmd::Import { path, csv, yes } => {
            let raw = Zeroizing::new(fs::read(&path).map_err(e)?);
            pin(&raw);
            let new: Vault = if csv {
                import_csv(&raw)
            } else {
                serde_json::from_slice(&raw).map_err(|x| x.to_string())
            }
            .map_err(|x| format!("{path}: {x}"))?;
            for (k, i) in &new {
                if !i.totp.is_empty() {
                    totp_parse(&i.totp).map_err(|x| format!("{path}: item '{k}': {x}"))?;
                }
            }
            let clash = new.keys().filter(|k| v.contains_key(*k)).count();
            if clash > 0
                && !yes
                && !confirm(&format!(
                    "{clash} existing item(s) will be overwritten, continue?"
                ))?
            {
                return Err("not imported".into());
            }
            let n = new.len();
            v.extend(new);
            save(&v, &pw, kfs)?;
            eprintln!("imported {n} items: {path} is not encrypted, delete it when done");
        }
        Cmd::Delete { name, yes } => {
            if !v.contains_key(&name) {
                return Err("not found".into());
            }
            if !yes && !confirm(&format!("delete '{name}'?"))? {
                return Err("not deleted".into());
            }
            v.remove(&name);
            save(&v, &pw, kfs)?;
        }
        Cmd::Passwd {
            new_keyfile,
            no_keyfile,
        } => {
            let new = ask("New master password: ")?;
            if *ask("Confirm new master password: ")? != *new {
                return Err("passwords differ".into());
            }
            let nkf = match (&new_keyfile, no_keyfile) {
                (_, true) => None,
                (Some(p), _) => Some(keyfile(p, true)?),
                _ => kf.clone(),
            };
            save(&v, &new, nkf.as_deref().map(Vec::as_slice))?;
            // the backups still open with the OLD password: drop the older ones and make the
            // newest a copy of the new file
            (1..BACKUPS).try_for_each(|i| forget(bak(&c.file, i)))?;
            fs::copy(&c.file, bak(&c.file, 0)).map_err(e)?;
            kc::del(&c.file);
            eprintln!("master password changed; run unlock again if you use the Keychain");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn item(u: &str, p: &str) -> Item {
        Item {
            user: u.into(),
            password: Secret::from(p.to_string()),
            ..Default::default()
        }
    }

    // a unique path in the temp dir, removed (with its siblings) by the caller via cleanup()
    fn tmp(name: &str) -> String {
        std::env::temp_dir()
            .join(format!("ryg-{}-{name}", std::process::id()))
            .display()
            .to_string()
    }
    fn cleanup(f: &str) {
        for ext in ["", ".bak", ".bak.1", ".bak.2", ".tmp", ".lock"] {
            let _ = fs::remove_file(format!("{f}{ext}"));
        }
    }

    #[test]
    fn generate_length_and_charset() {
        let p = generate(64);
        assert_eq!(p.len(), 64);
        assert!(p.bytes().all(|c| CHARS.contains(&c)));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn keychain_expiry_and_stale_password() {
        let file = &tmp("kc.bin");
        fs::write(file, seal(&Vault::new(), "right", None)).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        kc::put(file, "right", now + 100).unwrap();
        assert_eq!(
            cached_open(file, None).map(|x| x.0.to_string()),
            Some("right".into())
        );
        // a missing key file must not delete a valid entry
        assert!(cached_open(file, Some(&[1u8; 32])).is_none());
        assert!(kc::get(file).is_some());
        kc::put(file, "right", now - 1).unwrap();
        assert!(kc::get(file).is_none(), "expired entry must be ignored");
        kc::put(file, "wrong", now + 100).unwrap();
        assert!(
            cached_open(file, None).is_none(),
            "stale password must fall back to the prompt"
        );
        assert!(kc::get(file).is_none(), "stale entry must be deleted");
        cleanup(file);
    }

    #[test]
    fn roundtrip_and_wrong_password() {
        let mut v = Vault::new();
        v.insert("gh".into(), item("me", "s3cret"));
        let b = seal(&v, "pw", None);
        assert_eq!(open(&b, "pw", None).unwrap(), v);
        assert!(open(&b, "nope", None).is_err());
        assert!(open(&b[..10], "pw", None).is_err());
    }

    #[test]
    fn header_is_authenticated_and_untrusted() {
        let b = seal(&Vault::new(), "pw", None);
        assert_eq!(&b[..4], MAGIC);
        // flipping any header byte (magic, flags, params or salt) must make opening fail
        for i in 0..HDR {
            let mut t = b.clone();
            t[i] ^= 1;
            assert!(
                open(&t, "pw", None).is_err(),
                "header byte {i} not protected"
            );
        }
        // ciphertext tamper
        let mut t = b.clone();
        *t.last_mut().unwrap() ^= 1;
        assert!(open(&t, "pw", None).is_err());
        // absurd cost in the file is refused before any hashing
        let mut t = b.clone();
        t[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            open(&t, "pw", None).unwrap_err(),
            "unsupported vault parameters"
        );
    }

    #[test]
    fn old_format_is_rejected_not_overwritten() {
        // first version: salt(16) | nonce(24) | ciphertext, no magic
        assert_eq!(
            open(&[7u8; 80], "pw", None).unwrap_err(),
            "unsupported or corrupt vault"
        );
    }

    #[test]
    fn key_file_is_a_second_secret() {
        let mut v = Vault::new();
        v.insert("gh".into(), item("me", "s3cret"));
        let (k1, k2) = ([1u8; 32], [2u8; 32]);
        let b = seal(&v, "pw", Some(&k1));
        assert_eq!(open(&b, "pw", Some(&k1)).unwrap(), v);
        assert_eq!(open(&b, "pw", Some(&k2)).unwrap_err(), WRONG);
        assert!(open(&b, "pw", None)
            .unwrap_err()
            .contains("needs a key file"));
        let plain = seal(&v, "pw", None);
        assert!(open(&plain, "pw", Some(&k1))
            .unwrap_err()
            .contains("no key file"));
    }

    // Seeded, so a failure reproduces. Stands in for cargo-fuzz (binary crate, no nightly here).
    #[test]
    fn parser_survives_garbage() {
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        let mut rnd = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let mut v = Vault::new();
        v.insert("gh".into(), item("me", "pw"));
        let good = seal(&v, "pw", None);
        // header() never panics and never accepts costs above the caps
        for _ in 0..20_000 {
            let mut b = good.clone();
            match rnd() % 3 {
                0 => b.truncate(rnd() as usize % (b.len() + 1)),
                1 => (0..1 + rnd() % 4).for_each(|_| b[rnd() as usize % HDR] = rnd() as u8),
                _ => b = (0..rnd() % 200).map(|_| rnd() as u8).collect(),
            }
            for kf in [None, Some(&[0u8; 32][..])] {
                if let Ok([m, t, p]) = header(&b, kf) {
                    assert!(m <= 1 << 20 && t <= 10 && p <= 16);
                }
            }
        }
        // open() fails cleanly on a cut or flipped byte after the costs (those would be slow)
        for _ in 0..8 {
            let mut b = good.clone();
            if rnd() % 2 == 0 {
                b.truncate(HDR + 40 + rnd() as usize % (b.len() - HDR - 40));
            } else {
                let i = 20 + rnd() as usize % (b.len() - 20);
                b[i] ^= 1 << (rnd() % 8);
            }
            assert!(open(&b, "pw", None).is_err());
        }
    }

    #[test]
    fn to_json_matches_serde() {
        let mut v = Vault::new();
        v.insert("a".into(), item("me", "p\"w\\é"));
        v.insert("b".into(), item("you", "x"));
        assert_eq!(*to_json(&v), serde_json::to_vec(&v).unwrap());
        assert_eq!(*to_json(&Vault::new()), b"{}");
    }

    #[test]
    fn items_read_both_layouts_and_old_layout_is_kept() {
        let old: Vault = serde_json::from_slice(br#"{"a":["u","p"]}"#).unwrap();
        assert_eq!(old["a"], item("u", "p"));
        // a vault that does not use url or notes stays readable by 0.1.x
        assert_eq!(*to_json(&old), br#"{"a":["u","p"]}"#);
        let new: Vault = serde_json::from_slice(
            br#"{"a":{"user":"u","password":"p","url":"https://x","notes":"n"}}"#,
        )
        .unwrap();
        assert_eq!(
            (new["a"].url.as_str(), &*new["a"].notes),
            ("https://x", "n")
        );
        assert!(to_json(&new).starts_with(br#"{"a":{"#));
        assert_eq!(
            serde_json::from_slice::<Vault>(&to_json(&new)).unwrap(),
            new
        );
        let b = seal(&new, "pw", None);
        assert_eq!(open(&b, "pw", None).unwrap(), new);
        for bad in [
            r#"{"a":{"user":"u"}}"#,
            r#"{"a":{"user":"u","password":"p","x":1}}"#,
            r#"{"a":["u"]}"#,
        ] {
            assert!(
                serde_json::from_slice::<Vault>(bad.as_bytes()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn export_layout_reads_back() {
        let mut v = Vault::new();
        v.insert("a".into(), item("u", "p\"q"));
        v.insert(
            "b".into(),
            Item {
                url: "https://x".into(),
                notes: Secret::from("n".to_string()),
                ..item("v", "w")
            },
        );
        let j = export_json(&v);
        assert!(
            j.starts_with(br#"{"a":{"user":"u","password":"p\"q","url":"","notes":"","totp":""}"#)
        );
        assert_eq!(serde_json::from_slice::<Vault>(&j).unwrap(), v);
    }

    #[test]
    fn csv_roundtrip_with_awkward_values() {
        let mut v = Vault::new();
        v.insert("a, b".into(), item("me", "=1+\"x\",y"));
        v.insert(
            "é".into(),
            Item {
                url: "https://x/?a=1&b=2".into(),
                notes: Secret::from("line1\nline2\r\n\"q\"".to_string()),
                ..item("", "p")
            },
        );
        let c = export_csv(&v);
        assert!(c.starts_with(b"name,url,username,password,note\n"));
        assert_eq!(import_csv(&c).unwrap(), v);
    }

    #[test]
    fn csv_import_headers_bom_and_repeated_names() {
        let c = "\u{feff}Folder,Name,login_uri,Login_Username,login_password,notes\r\n\
                 ,a,https://x,u,p,\"l1\r\nl2\"\r\n,a,,u2,p2,\r\n,a,,u3,p3,\r\n";
        let v = import_csv(c.as_bytes()).unwrap();
        assert_eq!(v.keys().collect::<Vec<_>>(), ["a", "a (2)", "a (3)"]);
        assert_eq!(
            (v["a"].url.as_str(), &*v["a"].notes),
            ("https://x", "l1\r\nl2")
        );
        assert_eq!(v["a (2)"], item("u2", "p2"));
    }

    #[test]
    fn csv_import_rejects_bad_files() {
        for bad in [
            "name,url,username\na,b,c\n",        // no password column
            "name,username,password\na,b\n",     // short row
            "name,username,password\n,b,c\n",    // empty name
            "name,username,password\na,\"b,c\n", // unterminated quote
        ] {
            assert!(import_csv(bad.as_bytes()).is_err(), "{bad:?}");
        }
        assert!(import_csv(b"name,username,password\n\xff,b,c\n").is_err()); // not UTF-8
    }

    // RFC 6238 appendix B: the secret is the ASCII digits 1234567890 repeated to the hash's key size
    #[test]
    fn totp_matches_rfc6238_vectors() {
        let t = |algo, key: &[u8]| Totp {
            key: Zeroizing::new(key.to_vec()),
            algo,
            digits: 8,
            period: 30,
        };
        let (k1, k256, k512) = (
            b"12345678901234567890".as_slice(),
            b"12345678901234567890123456789012".as_slice(),
            b"1234567890123456789012345678901234567890123456789012345678901234".as_slice(),
        );
        assert_eq!(totp_code(&t(Algo::Sha1, k1), 59), "94287082");
        assert_eq!(totp_code(&t(Algo::Sha256, k256), 59), "46119246");
        assert_eq!(totp_code(&t(Algo::Sha512, k512), 59), "90693936");
        assert_eq!(totp_code(&t(Algo::Sha1, k1), 1111111109), "07081804");
        assert_eq!(totp_code(&t(Algo::Sha1, k1), 2000000000), "69279037");
        // the same secret, 6 digits: the last 6 of the 8-digit code
        let six = Totp {
            digits: 6,
            ..t(Algo::Sha1, k1)
        };
        assert_eq!(totp_code(&six, 59), "287082");
    }

    #[test]
    fn totp_parsing() {
        const B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"
        for s in [
            B32,
            "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq==",
            "  GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n",
        ] {
            assert_eq!(
                &**totp_parse(s).unwrap().key,
                b"12345678901234567890",
                "{s:?}"
            );
        }
        let u = totp_parse(&format!(
            "otpauth://totp/Ex:me@x?issuer=Ex&secret={B32}&algorithm=sha256&digits=8&period=60"
        ))
        .unwrap();
        assert!(matches!(u.algo, Algo::Sha256) && u.digits == 8 && u.period == 60);
        let d = totp_parse(&format!("otpauth://totp/x?secret={B32}")).unwrap();
        assert!(matches!(d.algo, Algo::Sha1) && d.digits == 6 && d.period == 30);
        for bad in [
            "",
            "   ",
            "not base32!",
            "GEZD1", // 1 is not in the alphabet
            "otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQ",
            "otpauth://totp/x",
            "otpauth://totp/x?issuer=y",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&digits=9",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&period=0",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&algorithm=MD5",
        ] {
            assert!(totp_parse(bad).is_err(), "{bad:?}");
        }
        // errors must not repeat the secret
        assert!(!totp_parse("SECRET1").err().unwrap().contains("SECRET"));
    }

    #[test]
    fn totp_is_stored_exported_and_imported() {
        let mut v = Vault::new();
        v.insert("plain".into(), item("u", "p"));
        v.insert(
            "t".into(),
            Item {
                totp: Secret::from("GEZDGNBVGY3TQOJQ".to_string()),
                ..item("v", "w")
            },
        );
        assert_eq!(serde_json::from_slice::<Vault>(&to_json(&v)).unwrap(), v);
        assert!(to_json(&v).windows(8).any(|w| w == b"\"totp\":\""));
        assert_eq!(open(&seal(&v, "pw", None), "pw", None).unwrap(), v);
        assert_eq!(
            serde_json::from_slice::<Vault>(&export_json(&v)).unwrap(),
            v
        );
        let c = export_csv(&v);
        assert!(c.starts_with(b"name,url,username,password,note,totp\n"));
        assert_eq!(import_csv(&c).unwrap(), v);
        // no TOTP anywhere: the CSV keeps the Chrome layout
        v.remove("t");
        assert!(export_csv(&v).starts_with(b"name,url,username,password,note\n"));
        // Bitwarden's column name
        let b = import_csv(b"name,username,password,login_totp\na,u,p,GEZDGNBVGY3TQOJQ\n").unwrap();
        assert_eq!(&*b["a"].totp, "GEZDGNBVGY3TQOJQ");
    }

    #[test]
    fn pin_is_harmless() {
        pin(&[]);
        pin(&[1u8; 32]);
        pin(&vec![0u8; 1 << 20]); // may be refused by RLIMIT_MEMLOCK: must not panic or abort
    }

    #[test]
    fn keyfile_creation_rules() {
        let f = tmp("k.key");
        assert!(
            keyfile(&f, false).is_err(),
            "must not create for an existing vault"
        );
        let k = keyfile(&f, true).unwrap();
        assert_eq!(k.len(), 32);
        assert_eq!(
            *keyfile(&f, false).unwrap(),
            *k,
            "second read returns the same key"
        );
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::write(&f, b"short").unwrap();
        assert!(keyfile(&f, false).is_err(), "wrong length must be refused");
        cleanup(&f);
    }

    #[cfg(unix)]
    #[test]
    fn write_vault_backup_mode_and_no_leftovers() {
        let f = tmp("w.bin");
        write_vault(&f, b"one").unwrap();
        write_vault(&f, b"two").unwrap();
        assert_eq!(fs::read(&f).unwrap(), b"two");
        assert_eq!(fs::read(format!("{f}.bak")).unwrap(), b"one");
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!Path::new(&format!("{f}.tmp")).exists());
        cleanup(&f);
    }

    #[test]
    fn three_backup_generations_and_passwd_clears_old_ones() {
        let f = tmp("gen.bin");
        let read = |p: String| fs::read(p).ok();
        for v in ["v1", "v2", "v3", "v4", "v5"] {
            write_vault(&f, v.as_bytes()).unwrap();
        }
        assert_eq!(fs::read(&f).unwrap(), b"v5");
        assert_eq!(read(bak(&f, 0)).unwrap(), b"v4");
        assert_eq!(read(bak(&f, 1)).unwrap(), b"v3");
        assert_eq!(read(bak(&f, 2)).unwrap(), b"v2");
        assert!(read(format!("{f}.bak.3")).is_none(), "v1 must be gone");
        // passwd: only the newest backup stays
        (1..BACKUPS).try_for_each(|i| forget(bak(&f, i))).unwrap();
        forget(bak(&f, 1)).unwrap(); // already gone is fine
        assert!(read(bak(&f, 1)).is_none() && read(bak(&f, 2)).is_none());
        assert!(read(bak(&f, 0)).is_some());
        cleanup(&f);
    }

    #[test]
    fn second_lock_is_refused_until_released() {
        let f = tmp("l.bin");
        let first = lock(&f).unwrap();
        assert!(lock(&f).unwrap_err().contains("in use"));
        drop(first);
        assert!(lock(&f).is_ok());
        cleanup(&f);
    }
}
