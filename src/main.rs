use argon2::Argon2;
use chacha20poly1305::aead::{rand_core::RngCore, Aead, KeyInit, OsRng};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use clap::{Parser, Subcommand};
use std::{collections::BTreeMap, fs, path::Path};

// name -> (username, password)
type Vault = BTreeMap<String, (String, String)>;

#[derive(Parser)]
struct Cli {
    #[arg(long, default_value = "vault.bin")]
    file: String,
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
        set_generic_password("ryg", &account(file)?, format!("{expiry}\n{pw}").as_bytes())
            .map_err(|e| e.to_string())
    }
    pub fn set(file: &str, pw: &str, hours: u32) -> Result<(), String> {
        put(file, pw, now() + hours as u64 * 3600)
    }
    pub fn get(file: &str) -> Option<String> {
        let raw =
            String::from_utf8(get_generic_password("ryg", &account(file).ok()?).ok()?).ok()?;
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
fn cached_open(file: &str) -> Option<(String, Vault)> {
    let pw = kc::get(file)?;
    match open(&fs::read(file).ok()?, &pw) {
        Ok(v) => Some((pw, v)),
        Err(_) => {
            kc::del(file); // stale: master password changed or vault corrupt
            None
        }
    }
}

fn cipher(pw: &str, salt: &[u8]) -> XChaCha20Poly1305 {
    let mut k = [0u8; 32];
    Argon2::default()
        .hash_password_into(pw.as_bytes(), salt, &mut k)
        .unwrap();
    XChaCha20Poly1305::new(&k.into())
}

// file layout: salt(16) | nonce(24) | ciphertext
fn seal(v: &Vault, pw: &str) -> Vec<u8> {
    let (mut salt, mut nonce) = ([0u8; 16], [0u8; 24]);
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher(pw, &salt)
        .encrypt(
            XNonce::from_slice(&nonce),
            serde_json::to_vec(v).unwrap().as_slice(),
        )
        .unwrap();
    [&salt[..], &nonce[..], &ct].concat()
}

fn open(b: &[u8], pw: &str) -> Result<Vault, String> {
    if b.len() < 40 {
        return Err("corrupt vault".into());
    }
    let (salt, rest) = b.split_at(16);
    let (nonce, ct) = rest.split_at(24);
    let pt = cipher(pw, salt)
        .decrypt(XNonce::from_slice(nonce), ct)
        .map_err(|_| "wrong password or corrupt vault")?;
    serde_json::from_slice(&pt).map_err(|e| e.to_string())
}

fn main() -> Result<(), String> {
    let c = Cli::parse();
    let e = |e: std::io::Error| e.to_string();
    if let Cmd::Generate { length } = c.cmd {
        println!("{}", generate(length as usize));
        return Ok(());
    }
    if let Cmd::Login { hours } = c.cmd {
        let pw = rpassword::prompt_password("Master password: ").map_err(e)?;
        // verify first so a typo is never stored
        open(
            &fs::read(&c.file).map_err(|_| "no vault yet, run add first")?,
            &pw,
        )?;
        kc::set(&c.file, &pw, hours)?;
        eprintln!("logged in for {hours}h");
        return Ok(());
    }
    if let Cmd::Logout = c.cmd {
        kc::del(&c.file);
        eprintln!("logged out");
        return Ok(());
    }
    let (pw, mut v) = match cached_open(&c.file) {
        Some(x) => x,
        None => {
            let pw = rpassword::prompt_password("Master password: ").map_err(e)?;
            let v = if Path::new(&c.file).exists() {
                open(&fs::read(&c.file).map_err(e)?, &pw)?
            } else {
                if !matches!(c.cmd, Cmd::Add { .. }) {
                    return Err("no vault yet, run add first".into());
                }
                // confirm on creation: a typo here would lock the vault forever
                if rpassword::prompt_password("Confirm master password: ").map_err(e)? != pw {
                    return Err("passwords differ".into());
                }
                Vault::new()
            };
            (pw, v)
        }
    };
    // write then rename so a crash cannot truncate the vault
    let save = |v: &Vault| -> Result<(), String> {
        let tmp = format!("{}.tmp", c.file);
        fs::write(&tmp, seal(v, &pw)).map_err(e)?;
        fs::rename(&tmp, &c.file).map_err(e)
    };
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
                let val = if user { u } else { p };
                let err = |e: arboard::Error| e.to_string();
                let mut cb = arboard::Clipboard::new().map_err(err)?;
                cb.set_text(val.clone()).map_err(err)?;
                eprintln!("copied, clearing in {CLEAR_SECS}s");
                // Ctrl-C, SIGTERM and SIGHUP wake the wait early so we still clear
                let (tx, rx) = std::sync::mpsc::channel();
                ctrlc::set_handler(move || {
                    let _ = tx.send(());
                })
                .map_err(|e| e.to_string())?;
                let _ = rx.recv_timeout(std::time::Duration::from_secs(CLEAR_SECS));
                // leave it alone if the user copied something else meanwhile
                if cb.get_text().is_ok_and(|t| &t == val) {
                    cb.clear().map_err(err)?;
                }
                return Ok(());
            }
            match (user, password) {
                // no trailing newline for a single value, so it pipes cleanly
                (true, _) => print!("{u}"),
                (_, true) => print!("{p}"),
                _ => println!("{u}\n{p}"),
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
                Some(n) => generate(n as usize),
                None => {
                    let p = rpassword::prompt_password("Item password: ").map_err(e)?;
                    if rpassword::prompt_password("Confirm item password: ").map_err(e)? != p {
                        return Err("passwords differ".into());
                    }
                    p
                }
            };
            v.insert(name, (user, p));
            save(&v)?;
        }
        Cmd::Delete { name, yes } => {
            if !v.contains_key(&name) {
                return Err("not found".into());
            }
            if !yes && !confirm(&format!("delete '{name}'?"))? {
                return Err("not deleted".into());
            }
            v.remove(&name);
            save(&v)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_length_and_charset() {
        let p = generate(64);
        assert_eq!(p.len(), 64);
        assert!(p.bytes().all(|c| CHARS.contains(&c)));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn keychain_expiry_and_stale_password() {
        let f = std::env::temp_dir().join(format!("ryg-test-{}.bin", std::process::id()));
        let file = f.to_str().unwrap();
        fs::write(file, seal(&Vault::new(), "right")).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        kc::put(file, "right", now + 100).unwrap();
        assert_eq!(cached_open(file).map(|x| x.0), Some("right".into()));
        kc::put(file, "right", now - 1).unwrap();
        assert!(kc::get(file).is_none(), "expired entry must be ignored");
        kc::put(file, "wrong", now + 100).unwrap();
        assert!(
            cached_open(file).is_none(),
            "stale password must fall back to the prompt"
        );
        assert!(kc::get(file).is_none(), "stale entry must be deleted");
        fs::remove_file(file).unwrap();
    }

    #[test]
    fn roundtrip_and_wrong_password() {
        let mut v = Vault::new();
        v.insert("gh".into(), ("me".into(), "s3cret".into()));
        let b = seal(&v, "pw");
        assert_eq!(open(&b, "pw").unwrap(), v);
        assert!(open(&b, "nope").is_err());
        assert!(open(&b[..10], "pw").is_err());
    }
}
