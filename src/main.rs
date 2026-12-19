use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{rand_core::RngCore, Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use clap::{Parser, Subcommand};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{collections::BTreeMap, fs, io::Write, path::Path};
use zeroize::Zeroizing;

// name -> (username, password)
// item passwords are wiped when dropped
type Vault = BTreeMap<String, (String, Zeroizing<String>)>;

#[derive(Parser)]
struct Cli {
    #[arg(long, default_value = "vault.bin")]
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
    },
    /// Print username and password (or only one, with no trailing newline, for piping)
    Get {
        name: String,
        /// Print only the username
        #[arg(long, conflicts_with = "password")]
        user: bool,
        /// Print only the password
        #[arg(long)]
        password: bool,
        /// Copy to the clipboard instead of printing (the password, or the username with --user)
        #[arg(short, long)]
        copy: bool,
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
    Login {
        /// Hours until the stored password expires
        #[arg(long, default_value_t = 24, value_parser = clap::value_parser!(u32).range(1..=720))]
        hours: u32,
    },
    /// Remove the stored master password from the Keychain
    Logout,
    /// Change the master password (and optionally switch to another key file)
    Passwd {
        /// Re-encrypt with this key file (created if missing)
        #[arg(long)]
        new_keyfile: Option<String>,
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
    let mut out = String::new();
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
    argon
        .hash_password_into(pw.as_bytes(), salt, &mut *k)
        .map_err(|e| e.to_string())?;
    Ok(XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(
        &*k,
    )))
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
    let pt = Zeroizing::new(serde_json::to_vec(v).unwrap());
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

// Keep the previous version as <file>.bak, write a 0600 temp file, fsync it, rename it over the
// vault, then fsync the folder so the rename survives a power cut.
fn write_vault(file: &str, bytes: &[u8]) -> Result<(), String> {
    let e = |e: std::io::Error| e.to_string();
    if Path::new(file).exists() {
        fs::copy(file, format!("{file}.bak")).map_err(e)?;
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

// prompt without echo; the result is wiped from memory when dropped
fn ask(prompt: &str) -> Result<Zeroizing<String>, String> {
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|e| e.to_string())
}

fn main() -> Result<(), String> {
    harden();
    let c = Cli::parse();
    let e = |e: std::io::Error| e.to_string();
    if let Cmd::Generate { length } = c.cmd {
        println!("{}", generate(length as usize));
        return Ok(());
    }
    if let Cmd::Logout = c.cmd {
        kc::del(&c.file);
        eprintln!("logged out");
        return Ok(());
    }
    let exists = Path::new(&c.file).exists();
    let kf = c
        .keyfile
        .as_deref()
        .map(|p| keyfile(p, !exists && matches!(c.cmd, Cmd::Add { .. })))
        .transpose()?;
    let kfs = kf.as_deref().map(Vec::as_slice);
    if let Cmd::Login { hours } = c.cmd {
        let pw = ask("Master password: ")?;
        // verify first so a typo is never stored
        open(
            &fs::read(&c.file).map_err(|_| "no vault yet, run add first")?,
            &pw,
            kfs,
        )?;
        kc::set(&c.file, &pw, hours)?;
        eprintln!("logged in for {hours}h");
        return Ok(());
    }
    // held until the end of the command
    let _lock = matches!(
        c.cmd,
        Cmd::Add { .. } | Cmd::Delete { .. } | Cmd::Passwd { .. }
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
                if !matches!(c.cmd, Cmd::Add { .. }) {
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
        Cmd::Generate { .. } | Cmd::Login { .. } | Cmd::Logout => unreachable!(),
        Cmd::List => v.keys().for_each(|k| println!("{k}")),
        Cmd::Get {
            name,
            user,
            password,
            copy,
        } => {
            let (u, p) = v.get(&name).ok_or("not found")?;
            if copy {
                let val: &str = if user { u } else { p };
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
            match (user, password) {
                // no trailing newline for a single value, so it pipes cleanly
                (true, _) => print!("{u}"),
                (_, true) => print!("{}", p.as_str()),
                _ => println!("{u}\n{}", p.as_str()),
            }
        }
        Cmd::Add {
            name,
            user,
            generate: len,
            yes,
        } => {
            if !yes && v.contains_key(&name) && !confirm(&format!("'{name}' exists, overwrite?"))? {
                return Err("not overwritten".into());
            }
            let p = match len {
                Some(n) => Zeroizing::new(generate(n as usize)),
                None => {
                    let p = ask("Item password: ")?;
                    if *ask("Confirm item password: ")? != *p {
                        return Err("passwords differ".into());
                    }
                    p
                }
            };
            v.insert(name, (user, p));
            save(&v, &pw, kfs)?;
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
        Cmd::Passwd { new_keyfile } => {
            let new = ask("New master password: ")?;
            if *ask("Confirm new master password: ")? != *new {
                return Err("passwords differ".into());
            }
            let nkf = match &new_keyfile {
                Some(p) => Some(keyfile(p, true)?),
                None => kf.clone(),
            };
            save(&v, &new, nkf.as_deref().map(Vec::as_slice))?;
            // the previous .bak still opens with the OLD password: replace it with the new file
            fs::copy(&c.file, format!("{}.bak", c.file)).map_err(e)?;
            kc::del(&c.file);
            eprintln!("master password changed; run login again if you use the Keychain");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn item(u: &str, p: &str) -> (String, Zeroizing<String>) {
        (u.into(), Zeroizing::new(p.into()))
    }

    // a unique path in the temp dir, removed (with its siblings) by the caller via cleanup()
    fn tmp(name: &str) -> String {
        std::env::temp_dir()
            .join(format!("ryg-{}-{name}", std::process::id()))
            .display()
            .to_string()
    }
    fn cleanup(f: &str) {
        for ext in ["", ".bak", ".tmp", ".lock"] {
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
    fn second_lock_is_refused_until_released() {
        let f = tmp("l.bin");
        let first = lock(&f).unwrap();
        assert!(lock(&f).unwrap_err().contains("in use"));
        drop(first);
        assert!(lock(&f).is_ok());
        cleanup(&f);
    }
}
