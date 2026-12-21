use clap::{ArgGroup, Parser, Subcommand};
use ryg::*;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{fs, io::Write, path::Path};
use zeroize::Zeroizing;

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
    /// Change fields of an item; only the ones you name change (an empty value clears url, notes, totp)
    Edit {
        name: String,
        #[arg(long)]
        user: Option<String>,
        /// Website or app; `--url ""` clears it
        #[arg(long)]
        url: Option<String>,
        /// Prompt for a new item password
        #[arg(long, conflicts_with = "generate")]
        password: bool,
        /// Generate a new item password instead of prompting (default length 20)
        #[arg(short, long, num_args = 0..=1, require_equals = true, default_missing_value = "20",
              value_parser = clap::value_parser!(u8).range(8..=128))]
        generate: Option<u8>,
        /// Prompt for a new note (an empty one clears it)
        #[arg(long)]
        notes: bool,
        /// Prompt for a new TOTP secret or otpauth:// URI (an empty one clears it)
        #[arg(long)]
        totp: bool,
        /// Rename the item
        #[arg(long)]
        rename: Option<String>,
        /// Do not ask before clearing a field or overwriting an item
        #[arg(short, long)]
        yes: bool,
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
    /// List the items whose saved URL has the same origin (scheme, host, port) as a page URL
    Find { url: String },
    /// Store the master password in the macOS Keychain so later commands skip the prompt
    Unlock {
        /// Hours until the stored password expires
        #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u32).range(1..=720))]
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
    /// Set up or remove the browser native messaging host (see SPEC.md)
    Host {
        #[command(subcommand)]
        cmd: HostCmd,
    },
    /// Print a random password (no master password needed)
    Generate {
        #[arg(default_value_t = 20, value_parser = clap::value_parser!(u8).range(8..=128))]
        length: u8,
    },
}

#[derive(Subcommand)]
enum HostCmd {
    /// Write ~/.ryg/host.json and the browser manifest(s); `ryg-host` must sit next to `ryg`
    Install {
        /// ID of a browser extension that may use the host (repeatable; default: the Web Store
        /// one, pass emljeajhegimkggcifnjfbaaokkfdljo for the unpacked one in extension/)
        #[arg(long = "extension-id", default_value = ryg::host::EXTENSION_ID)]
        extension_ids: Vec<String>,
        /// Browser to set up (repeatable); default: every installed one
        #[arg(long, value_parser = ["chrome", "chromium", "edge"])]
        browser: Vec<String>,
        /// Path of the ryg-host binary (default: next to this one); for a checkout, `target/debug/ryg-host`
        #[arg(long)]
        host_path: Option<std::path::PathBuf>,
    },
    /// Remove the manifests (and host.json when no browser is named)
    Uninstall {
        #[arg(long, value_parser = ["chrome", "chromium", "edge"])]
        browser: Vec<String>,
    },
}

const CLEAR_SECS: u64 = 30;

// anything but "y" counts as no, including a closed stdin
fn confirm(q: &str) -> Result<bool, String> {
    eprint!("{q} [y/N] ");
    let mut a = String::new();
    std::io::stdin()
        .read_line(&mut a)
        .map_err(|e| e.to_string())?;
    Ok(a.trim().eq_ignore_ascii_case("y"))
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
    if let Cmd::Host { cmd } = c.cmd {
        let home = std::path::PathBuf::from(std::env::var("HOME").map_err(|_| "HOME not set")?);
        let done = match cmd {
            HostCmd::Install {
                extension_ids,
                browser,
                host_path,
            } => {
                let host = match host_path {
                    Some(p) => std::path::absolute(p).map_err(e)?,
                    None => std::env::current_exe()
                        .map_err(e)?
                        .with_file_name("ryg-host"),
                };
                ryg::host::install(
                    &home,
                    &host,
                    &extension_ids,
                    &c.file,
                    c.keyfile.as_deref(),
                    &browser,
                )?
            }
            HostCmd::Uninstall { browser } => ryg::host::uninstall(&home, &browser)?,
        };
        done.iter().for_each(|p| println!("{}", p.display()));
        return Ok(());
    }
    if let Cmd::Edit {
        user,
        url,
        password,
        generate,
        notes,
        totp,
        rename,
        ..
    } = &c.cmd
    {
        if user.is_none()
            && url.is_none()
            && !(*password || *notes || *totp)
            && generate.is_none()
            && rename.is_none()
        {
            return Err("nothing to change".into());
        }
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
        Cmd::Add { .. }
            | Cmd::Edit { .. }
            | Cmd::Delete { .. }
            | Cmd::Passwd { .. }
            | Cmd::Import { .. }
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
        Cmd::Generate { .. } | Cmd::Unlock { .. } | Cmd::Lock | Cmd::Host { .. } => unreachable!(),
        Cmd::List => v.keys().for_each(|k| println!("{k}")),
        Cmd::Find { url } => {
            let hits: Vec<_> = v
                .iter()
                .filter(|(_, i)| url_matches(&i.url, &url))
                .collect();
            if hits.is_empty() {
                return Err("not found".into());
            }
            hits.iter().for_each(|(k, _)| println!("{k}"));
        }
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
                None => {
                    println!("{}\n{}", it.user, &*it.password);
                    // only when set, notes last: they can span several lines
                    if !it.url.is_empty() {
                        println!("{}", it.url);
                    }
                    if !it.notes.is_empty() {
                        println!("{}", &*it.notes);
                    }
                }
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
        Cmd::Edit {
            name,
            user,
            url,
            password,
            generate: len,
            notes,
            totp,
            rename,
            yes,
        } => {
            let cur = v.get(&name).ok_or("not found")?;
            let mut e = Edit {
                user,
                url,
                ..Default::default()
            };
            e.password = match len {
                Some(n) => Some(Secret::from(generate(n as usize))),
                None if password => {
                    let p = ask("Item password: ")?;
                    if *ask("Confirm item password: ")? != *p {
                        return Err("passwords differ".into());
                    }
                    Some(Secret(p))
                }
                None => None,
            };
            if notes {
                e.notes = Some(ask_notes()?);
            }
            if totp {
                let s = ask("TOTP secret or otpauth:// URI (empty clears): ")?;
                if !s.is_empty() {
                    totp_parse(&s)?;
                }
                e.totp = Some(Secret(s));
            }
            // clearing loses data, so ask for each field (unless -y)
            let clears = [
                ("URL", e.url.as_deref() == Some("") && !cur.url.is_empty()),
                (
                    "note",
                    e.notes.as_ref().is_some_and(|n| n.is_empty()) && !cur.notes.is_empty(),
                ),
                (
                    "TOTP secret",
                    e.totp.as_ref().is_some_and(|t| t.is_empty()) && !cur.totp.is_empty(),
                ),
            ];
            for (what, clearing) in clears {
                if clearing && !yes && !confirm(&format!("clear the {what} of '{name}'?"))? {
                    return Err("not changed".into());
                }
            }
            let target = rename.unwrap_or_else(|| name.clone());
            if target != name
                && v.contains_key(&target)
                && !yes
                && !confirm(&format!("'{target}' exists, overwrite?"))?
            {
                return Err("not changed".into());
            }
            let mut it = v.remove(&name).unwrap();
            let mut changed = it.apply(e);
            if target != name {
                changed.push("name");
            }
            if changed.is_empty() {
                v.insert(name, it);
                eprintln!("nothing changed");
                return Ok(());
            }
            v.insert(target, it);
            save(&v, &pw, kfs)?;
            eprintln!("changed: {}", changed.join(", "));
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
