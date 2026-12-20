# ryg

[![CI](https://github.com/herry13/ryg/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/herry13/ryg/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/herry13/ryg)](https://github.com/herry13/ryg/releases/latest)

Minimal password manager CLI in Rust. Single encrypted file, no server.

## Install

Needs nothing but the binary. Pick one:

**Install script** (macOS Apple silicon or Linux x86_64): downloads the latest release, checks its SHA-256, and installs `ryg` into `~/.local/bin`.

```
curl -fsSL https://raw.githubusercontent.com/herry13/ryg/main/install.sh | sh
curl -fsSL https://raw.githubusercontent.com/herry13/ryg/main/install.sh | sudo sh -s -- --system   # /usr/local/bin instead
```

`RYG_VERSION=v0.1.0` pins a release and `RYG_INSTALL_DIR=<dir>` picks the folder. The checksum comes from the same release as the binary, so it catches a corrupt download, not a compromised release. Read the script first if you prefer: it is [`install.sh`](install.sh). A file fetched with `curl` is not quarantined, so macOS Gatekeeper does not block it.

**Release binary** (macOS Apple silicon or Linux x86_64), from the [latest release](https://github.com/herry13/ryg/releases/latest):

```
curl -LO https://github.com/herry13/ryg/releases/download/v0.1.0/ryg-v0.1.0-aarch64-apple-darwin.tar.gz   # or ...-x86_64-unknown-linux-gnu.tar.gz
curl -LO https://github.com/herry13/ryg/releases/download/v0.1.0/SHA256SUMS
shasum -a 256 -c SHA256SUMS --ignore-missing      # expect: OK
tar xzf ryg-v0.1.0-*.tar.gz
install -m 755 ryg-v0.1.0-*/ryg ~/.local/bin/     # make sure ~/.local/bin is on your PATH
```

Replace `v0.1.0` with the version you want. The binaries are not signed or notarized: if you downloaded one with a browser, macOS blocks it until you run `xattr -d com.apple.quarantine ryg`.

**From source** (needs Rust 1.89 or newer):

```
cargo install --git https://github.com/herry13/ryg      # latest main
cargo install --path .                                    # from a checkout
```

Both put `ryg` in `~/.cargo/bin`.

## Usage

```
ryg add github me                     # creates ~/.ryg/vault.bin on first use
ryg add github me --generate=24       # random item password, no prompt
ryg add github me --url https://github.com --notes --totp   # URL, hidden multi-line note (empty line ends it), TOTP secret
ryg add github me -g -y               # overwrite an existing item without asking
ryg list
ryg get github
ryg host install                      # browser host: writes ~/.ryg/host.json and the Chrome/Edge manifest (needs ryg-host next to ryg)
ryg host uninstall                    # remove them
ryg edit github --url https://github.com   # change only the fields you name (--user, --url, --password or -g, --notes, --totp, --rename)
ryg edit github --url ""                       # an empty value clears url, notes or TOTP; asks first (-y skips)
ryg find https://github.com/login  # items whose saved URL has the same origin (scheme, host, port)
ryg get github --password | pbcopy    # only the value, no trailing newline
ryg get github --copy                 # password to clipboard, cleared after 30s
ryg get github --totp                 # current 2FA code (or --url, --notes, --user: one field, no trailing newline)
ryg export backup.json                # ALL items as unencrypted JSON (mode 0600), asks first
ryg export passwords.csv --csv        # same as CSV: name,url,username,password,note
ryg --file new.bin import backup.json # add the items of an export (creates the vault if missing)
ryg import chrome.csv --csv           # Chrome, Edge or Bitwarden CSV (needs a name column)
ryg delete github                     # asks first; add -y to skip
ryg generate 24                       # random password, no master password needed
ryg passwd                            # change the master password
ryg passwd --no-keyfile               # drop the key file (or --new-keyfile <path> to add or switch)
ryg unlock                            # macOS: remember master password in Keychain for 8h (--hours N)
ryg lock
ryg --file other.bin list             # use another vault file (default: ~/.ryg/vault.bin)
ryg --keyfile ~/usb/ryg.key add github me   # new vault with a key file (created if missing)
ryg --keyfile ~/usb/ryg.key get github      # or set RYG_KEYFILE once
ryg passwd --new-keyfile ~/usb/ryg.key      # add or switch the key file on an existing vault
```

`ryg --help` and `ryg <command> --help` list every option.

Master password is prompted on every command, unless you ran `unlock` (macOS Keychain, expires after 8h by default).

The vault lives in `~/.ryg/` (mode 0700, created by the first `add`) with its three backups (`.bak`, `.bak.1`, `.bak.2`) and `.lock` file. Back up the folder; keep the key file somewhere else.

Upgrading from 0.1.x: the default used to be `./vault.bin`. Run `ryg lock` first, then `mkdir -m 700 ~/.ryg && mv vault.bin* ~/.ryg/` (or keep it and pass `--file`). `unlock` is remembered per vault path, so run `ryg unlock` again after moving the file.

A key file is a second secret: with one, a stolen `vault.bin` cannot be guessed offline. Keep it apart from the vault (USB stick, another machine) and keep a copy: without it the vault cannot be opened.

## Browser autofill (Chrome, macOS)

A small Chrome extension (`extension/`) fills a login form from the vault. It talks to `ryg-host`, which answers only for the exact origin (scheme, host, port) saved in an item's URL, so set one with `ryg add --url`.

1. Build both binaries (`cargo build --release`) or use a release that ships `ryg-host` next to `ryg`.
2. `ryg unlock` (the host cannot prompt; it uses the Keychain-cached master password, 8 hours by default).
3. `ryg host install` (the default `--extension-id` is `emljeajhegimkggcifnjfbaaokkfdljo`; add `--host-path target/release/ryg-host` from a checkout).
4. In Chrome: `chrome://extensions`, Developer mode, Load unpacked, pick the `extension/` folder. That ID is fixed by the `key` in its manifest.
5. On a login page, click the ryg button or press Command+Shift+L, then choose the login.

Limits: nothing is filled until you pick a login; only the top frame of a page with a visible password field (no multi-step logins where the username comes first); no saving of new logins; not signed, so macOS may ask for Keychain access again after each rebuild of `ryg-host`. Edge and Firefox are not tested. The ID is for the unpacked extension: a Chrome Web Store copy would get a different one.

## Development

`ryg-host` (`src/bin/ryg-host.rs`) is the native messaging host a browser extension talks to: read-only, uses the Keychain-cached master password (`ryg unlock`), and answers only for the exact origin saved in an item. The vault logic (format, crypto, TOTP, import/export, file saves) is the library `src/lib.rs`; the CLI, prompts and Keychain are `src/main.rs`.

```
cargo run -- list        # run from a checkout, arguments after --
cargo test
cargo fmt --check && cargo clippy --all-targets -- -D warnings
```

## Design

- Key: Argon2id (64 MiB, 3 passes, 4 lanes) from master password + random 16-byte salt, plus an optional 32-byte key file as the Argon2 secret input.
- Cipher: XChaCha20-Poly1305, fresh 24-byte nonce on every save.
- File: `"RYG1" | flags | m,t,p (3 x u32) | salt(16) | nonce(24) | ciphertext`. The 36-byte header is authenticated, and the costs live in it so they can be raised later. Plaintext is JSON `name -> item` (user, password, and an optional URL, note and TOTP secret).
- Key, plaintext buffer, master password and item passwords are wiped from memory when dropped. Core dumps and debugger attach are disabled (best effort).
- Saves are safe against crashes and races: exclusive lock (`<file>.lock`), the three previous versions kept as `<file>.bak`, `.bak.1` and `.bak.2`, temp file with mode 0600, fsync, rename, folder fsync.
- CI runs fmt, clippy, tests (macOS, Linux) and `cargo audit`. Pushing a tag `vX.Y.Z` (matching the version in `Cargo.toml`) also builds release binaries and publishes a GitHub release.

## TODO

- Independent crypto review and a threat model
- Touch ID gate for the Keychain, signed and notarized macOS binary
- search
- CLI tests inside the repo; Windows support and CI
- iOS app: build the library for iOS (CLI-only dependencies still need a feature gate), add bindings (UniFFI or cbindgen)
- `SECURITY.md`, versioned releases, changelog

See `SPEC.md` for the full list and the known limits.

## Warning

Unaudited crypto. Do not store real passwords.

## License

MIT, see [LICENSE](LICENSE).
