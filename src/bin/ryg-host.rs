// Native messaging host for the browser extension. Started by the browser, never by hand:
// it reads framed JSON requests on stdin and answers on stdout. See SPEC.md.
use ryg::host::{caller_ok, config_path, handle, read_frame, write_frame, Config};
use ryg::{cached_open, harden, keyfile};
use std::{fs, io, path::Path};

fn run() -> Result<(), String> {
    harden();
    let home = std::env::var("HOME").map_err(|_| "HOME not set")?;
    let p = config_path(Path::new(&home));
    let cfg: Config =
        serde_json::from_slice(&fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?)
            .map_err(|e| format!("{}: {e}", p.display()))?;
    if !caller_ok(std::env::args().nth(1).as_deref(), &cfg.extension_ids) {
        return Err("caller not allowed".into());
    }
    let kf = cfg
        .keyfile
        .as_deref()
        .map(|p| keyfile(p, false))
        .transpose()?;
    let kfs = kf.as_deref().map(Vec::as_slice);
    let (mut i, mut o) = (io::stdin().lock(), io::stdout().lock());
    while let Some(req) = read_frame(&mut i).map_err(|e| e.to_string())? {
        // the vault is opened per request: no stale data, no long-lived plaintext
        let rep = handle(&req, || cached_open(&cfg.file, kfs).map(|x| x.1));
        write_frame(&mut o, &rep).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("ryg-host: {e}");
        std::process::exit(1);
    }
}
