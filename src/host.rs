//! Browser native messaging host: framing, request handling and the manifest installer.
//! The binary `ryg-host` is a thin loop over this; see SPEC.md "Plan: browser host".
use crate::{to_json, url_matches, Vault};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

// Chrome caps host -> browser messages at 1 MB; requests are tiny, so the same cap is used both ways.
pub const MAX_FRAME: usize = 1 << 20;
// ID of the Chrome Web Store copy. The unpacked `extension/` has its own, fixed by the `key` in
// its manifest (`emljeajhegimkggcifnjfbaaokkfdljo`); it is not trusted unless passed explicitly.
pub const EXTENSION_ID: &str = "cfkeohdjajcbdmacdcbdfkhgplfnmilm";
pub const HOST_NAME: &str = "com.herry13.ryg";
pub const BROWSERS: [&str; 3] = ["chrome", "chromium", "edge"];

/// What `ryg host install` writes to `~/.ryg/host.json`. Holds no secret.
#[derive(Serialize, Deserialize)]
pub struct Config {
    pub file: String,
    pub keyfile: Option<String>,
    pub extension_ids: Vec<String>,
}

pub fn config_path(home: &Path) -> PathBuf {
    home.join(".ryg/host.json")
}

// 4-byte length in native byte order, then that many bytes. None on a clean end of input.
pub fn read_frame(r: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut n = [0u8; 4];
    match r.read_exact(&mut n[..1]) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        x => x?,
    }
    r.read_exact(&mut n[1..])?;
    let len = u32::from_ne_bytes(n) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut b = vec![0; len];
    r.read_exact(&mut b)?;
    Ok(Some(b))
}

pub fn write_frame(w: &mut impl Write, b: &[u8]) -> io::Result<()> {
    if b.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reply too large",
        ));
    }
    w.write_all(&(b.len() as u32).to_ne_bytes())?;
    w.write_all(b)?;
    w.flush()
}

/// The browser passes the caller's origin as the first argument. Chrome's docs do not say
/// whether it ends in a slash, so both are accepted.
pub fn caller_ok(arg: Option<&str>, ids: &[String]) -> bool {
    arg.is_some_and(|a| {
        let a = a.trim_end_matches('/');
        ids.iter().any(|id| a == format!("chrome-extension://{id}"))
    })
}

#[derive(Deserialize)]
struct Req {
    v: u32,
    cmd: String,
    url: String,
    name: Option<String>,
}

#[derive(Serialize)]
struct Found<'a> {
    name: &'a str,
    user: &'a str,
}

#[derive(Serialize, Default)]
struct Reply<'a> {
    v: u32,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    items: Option<Vec<Found<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
}

fn fail(e: &str) -> Zeroizing<Vec<u8>> {
    to_json(&Reply {
        v: 1,
        error: Some(e),
        ..Default::default()
    })
}

/// One request to one reply. `open` runs only after the request has been validated, because
/// opening the vault costs an Argon2 run; it returns None when the vault is locked.
pub fn handle(req: &[u8], open: impl FnOnce() -> Option<Vault>) -> Zeroizing<Vec<u8>> {
    let Ok(r) = serde_json::from_slice::<Req>(req) else {
        return fail("bad request");
    };
    let get = r.cmd == "get";
    if r.v != 1 || !(get || r.cmd == "find") || (get && r.name.is_none()) {
        return fail("bad request");
    }
    let Some(v) = open() else {
        return fail("locked");
    };
    if !get {
        let items = v
            .iter()
            .filter(|(_, i)| url_matches(&i.url, &r.url))
            .map(|(k, i)| Found {
                name: k,
                user: i.user.as_str(),
            })
            .collect();
        return to_json(&Reply {
            v: 1,
            ok: true,
            items: Some(items),
            ..Default::default()
        });
    }
    let Some(it) = r.name.as_deref().and_then(|n| v.get(n)) else {
        return fail("not found");
    };
    // the host checks the origin itself: a name alone is never enough
    if !url_matches(&it.url, &r.url) {
        return fail("no match");
    }
    to_json(&Reply {
        v: 1,
        ok: true,
        user: Some(it.user.as_str()),
        password: Some(&it.password),
        ..Default::default()
    })
}

// ---- installer ----

// Where a browser keeps its NativeMessagingHosts folder. The Edge path is not in Chrome's docs.
fn browser_dir(home: &Path, b: &str) -> Option<PathBuf> {
    let (mac, linux) = match b {
        "chrome" => ("Google/Chrome", "google-chrome"),
        "chromium" => ("Chromium", "chromium"),
        "edge" => ("Microsoft Edge", "microsoft-edge"),
        _ => return None,
    };
    Some(if cfg!(target_os = "macos") {
        home.join("Library/Application Support").join(mac)
    } else {
        home.join(".config").join(linux)
    })
}

// manifest folders: the named browsers, or (none named) the installed ones, or for uninstall all
fn manifest_dirs(home: &Path, named: &[String], installed_only: bool) -> Vec<PathBuf> {
    let all: Vec<String> = BROWSERS.iter().map(|b| b.to_string()).collect();
    let (list, explicit) = if named.is_empty() {
        (&all, false)
    } else {
        (&named.to_vec(), true)
    };
    list.iter()
        .filter_map(|b| browser_dir(home, b))
        .filter(|d| explicit || !installed_only || d.exists())
        .map(|d| d.join("NativeMessagingHosts"))
        .collect()
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let e = |e: io::Error| format!("{}: {e}", path.display());
    if let Some(d) = path.parent() {
        let mut b = fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        b.mode(0o700);
        b.create(d).map_err(e)?;
    }
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    o.mode(0o600);
    o.open(path).and_then(|mut f| f.write_all(bytes)).map_err(e)
}

/// Writes `host.json` and one manifest per browser. Returns the files written.
pub fn install(
    home: &Path,
    host_bin: &Path,
    ext_ids: &[String],
    file: &str,
    keyfile: Option<&str>,
    browsers: &[String],
) -> Result<Vec<PathBuf>, String> {
    if ext_ids.is_empty()
        || ext_ids
            .iter()
            .any(|i| i.len() != 32 || !i.bytes().all(|b| (b'a'..=b'p').contains(&b)))
    {
        return Err("extension id must be 32 characters, a to p".into());
    }
    if !host_bin.is_file() {
        return Err(format!(
            "{} not found: put it next to ryg or pass --host-path",
            host_bin.display()
        ));
    }
    let dirs = manifest_dirs(home, browsers, true);
    if dirs.is_empty()
        || (browsers.is_empty() && !dirs.iter().any(|d| d.parent().unwrap().exists()))
    {
        return Err("no supported browser found, pass --browser".into());
    }
    let abs = |p: &str| {
        std::path::absolute(p)
            .map(|p| p.display().to_string())
            .map_err(|e| e.to_string())
    };
    let cfg = Config {
        file: abs(file)?,
        keyfile: keyfile.map(abs).transpose()?,
        extension_ids: ext_ids.to_vec(),
    };
    let mut out = vec![config_path(home)];
    write_private(&out[0], &serde_json::to_vec_pretty(&cfg).unwrap())?;
    let manifest = serde_json::to_vec_pretty(&serde_json::json!({
        "name": HOST_NAME,
        "description": "ryg password manager host",
        "path": host_bin,
        "type": "stdio",
        "allowed_origins": ext_ids.iter().map(|i| format!("chrome-extension://{i}/")).collect::<Vec<_>>(),
    }))
    .unwrap();
    for d in dirs {
        let p = d.join(format!("{HOST_NAME}.json"));
        fs::create_dir_all(&d).map_err(|e| e.to_string())?;
        fs::write(&p, &manifest).map_err(|e| format!("{}: {e}", p.display()))?;
        out.push(p);
    }
    Ok(out)
}

/// Deletes the manifests of the named browsers (all when none is named; `host.json` goes with them).
pub fn uninstall(home: &Path, browsers: &[String]) -> Result<Vec<PathBuf>, String> {
    let mut paths: Vec<PathBuf> = manifest_dirs(home, browsers, false)
        .iter()
        .map(|d| d.join(format!("{HOST_NAME}.json")))
        .collect();
    if browsers.is_empty() {
        paths.push(config_path(home));
    }
    let mut gone = vec![];
    for p in paths {
        match fs::remove_file(&p) {
            Ok(()) => gone.push(p),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", p.display())),
        }
    }
    Ok(gone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Item, Secret};

    fn vault() -> Vault {
        let it = |u: &str, p: &str, url: &str| Item {
            user: u.into(),
            password: Secret::from(p.to_string()),
            url: url.into(),
            ..Default::default()
        };
        let mut v = Vault::new();
        v.insert("gh".into(), it("me", "pw1", "https://github.com"));
        v.insert("gh2".into(), it("alt", "pw2", "github.com/login"));
        v.insert("bare".into(), it("x", "pw3", ""));
        v
    }

    fn ask(req: &str, v: Option<Vault>) -> serde_json::Value {
        serde_json::from_slice(&handle(req.as_bytes(), || v)).unwrap()
    }

    #[test]
    fn frames() {
        let mut buf = vec![];
        write_frame(&mut buf, b"{}").unwrap();
        assert_eq!(&buf[..4], &2u32.to_ne_bytes());
        assert_eq!(read_frame(&mut &buf[..]).unwrap(), Some(b"{}".to_vec()));
        assert_eq!(read_frame(&mut &b""[..]).unwrap(), None);
        // cut inside the length, inside the body, and an oversized length
        assert!(read_frame(&mut &buf[..2]).is_err());
        assert!(read_frame(&mut &buf[..5]).is_err());
        let big = ((MAX_FRAME + 1) as u32).to_ne_bytes();
        assert!(read_frame(&mut &big[..]).is_err());
        assert!(write_frame(&mut vec![], &vec![0; MAX_FRAME + 1]).is_err());
    }

    #[test]
    fn caller() {
        let ids = ["a".repeat(32), "b".repeat(32)];
        for id in &ids {
            assert!(caller_ok(Some(&format!("chrome-extension://{id}/")), &ids));
            assert!(caller_ok(Some(&format!("chrome-extension://{id}")), &ids));
        }
        assert!(!caller_ok(Some("chrome-extension://other/"), &ids));
        assert!(!caller_ok(None, &ids));
    }

    #[test]
    fn find_and_get() {
        let f = |r: &str| ask(r, Some(vault()));
        let r = f(r#"{"v":1,"cmd":"find","url":"https://github.com/login"}"#);
        assert_eq!(r["ok"], true);
        assert_eq!(r["items"].as_array().unwrap().len(), 2);
        assert!(r.to_string().contains("alt") && !r.to_string().contains("pw"));
        let r = f(r#"{"v":1,"cmd":"find","url":"https://evil.com"}"#);
        assert_eq!(r["items"].as_array().unwrap().len(), 0);

        let r = f(r#"{"v":1,"cmd":"get","name":"gh","url":"https://github.com/x"}"#);
        assert_eq!(
            (r["user"].as_str(), r["password"].as_str()),
            (Some("me"), Some("pw1"))
        );
        assert_eq!(r["v"], 1);
        let err = |r: &str| f(r)["error"].as_str().unwrap().to_string();
        assert_eq!(
            err(r#"{"v":1,"cmd":"get","name":"gh","url":"https://evil.com"}"#),
            "no match"
        );
        assert_eq!(
            err(r#"{"v":1,"cmd":"get","name":"bare","url":"https://github.com"}"#),
            "no match"
        );
        assert_eq!(
            err(r#"{"v":1,"cmd":"get","name":"nope","url":"https://github.com"}"#),
            "not found"
        );
    }

    #[test]
    fn bad_and_locked() {
        for r in [
            "",
            "not json",
            r#"{"v":2,"cmd":"find","url":"https://a.com"}"#,
            r#"{"cmd":"find","url":"https://a.com"}"#,
            r#"{"v":1,"cmd":"delete","url":"https://a.com"}"#,
            r#"{"v":1,"cmd":"get","url":"https://a.com"}"#,
        ] {
            let mut opened = false;
            let out = handle(r.as_bytes(), || {
                opened = true;
                None
            });
            assert_eq!(out.as_slice(), fail("bad request").as_slice(), "{r}");
            assert!(!opened, "a bad request must not open the vault");
        }
        let r = ask(r#"{"v":1,"cmd":"find","url":"https://a.com"}"#, None);
        assert_eq!(
            (r["ok"].as_bool(), r["error"].as_str()),
            (Some(false), Some("locked"))
        );
    }

    #[test]
    fn install_and_uninstall() {
        let home = std::env::temp_dir().join(format!("ryg-host-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let bin = home.join("ryg-host");
        fs::write(&bin, "").unwrap();
        let id = vec!["a".repeat(32), "b".repeat(32)];
        let b = |s: &str| vec![s.to_string()];

        assert!(install(&home, &bin, &["short".into()], "v.bin", None, &b("chrome")).is_err());
        assert!(install(&home, &home.join("none"), &id, "v.bin", None, &b("chrome")).is_err());
        assert!(
            install(&home, &bin, &id, "v.bin", None, &[]).is_err(),
            "no browser present"
        );
        assert!(
            !config_path(&home).exists(),
            "a failed install writes nothing"
        );

        let out = install(&home, &bin, &id, "v.bin", Some("k.key"), &b("chrome")).unwrap();
        assert_eq!(out.len(), 2);
        let cfg: Config = serde_json::from_slice(&fs::read(config_path(&home)).unwrap()).unwrap();
        assert!(Path::new(&cfg.file).is_absolute() && cfg.file.ends_with("v.bin"));
        assert!(cfg.keyfile.unwrap().ends_with("k.key"));
        let m: serde_json::Value = serde_json::from_slice(&fs::read(&out[1]).unwrap()).unwrap();
        assert_eq!(m["name"], HOST_NAME);
        assert_eq!(m["path"], bin.to_str().unwrap());
        assert_eq!(
            m["allowed_origins"][0],
            format!("chrome-extension://{}/", id[0])
        );
        assert_eq!(
            m["allowed_origins"][1],
            format!("chrome-extension://{}/", id[1])
        );
        assert!(install(&home, &bin, &[], "v.bin", None, &b("chrome")).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(config_path(&home))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // no --browser now finds the installed Chrome folder
        assert_eq!(
            install(&home, &bin, &id, "v.bin", None, &[]).unwrap().len(),
            2
        );
        assert_eq!(
            uninstall(&home, &b("chrome")).unwrap(),
            vec![out[1].clone()]
        );
        assert!(
            config_path(&home).exists(),
            "named uninstall keeps host.json"
        );
        assert!(uninstall(&home, &[]).unwrap().len() == 1);
        assert!(!config_path(&home).exists());
        let _ = fs::remove_dir_all(&home);
    }
}
