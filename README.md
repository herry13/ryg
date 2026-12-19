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
ryg add github me                     # creates vault.bin on first use
ryg add github me --generate=24       # random item password, no prompt
ryg add github me -g -y               # overwrite an existing item without asking
ryg list
ryg get github
ryg get github --password | pbcopy    # only the value, no trailing newline
ryg get github --copy                 # password to clipboard, cleared after 30s
ryg delete github                     # asks first; add -y to skip
ryg generate 24                       # random password, no master password needed
ryg passwd                            # change the master password
ryg login                             # macOS: remember master password in Keychain for 24h (--hours N)
ryg logout
ryg --file other.bin list             # use another vault file
ryg --keyfile ~/usb/ryg.key add github me   # new vault with a key file (created if missing)
ryg --keyfile ~/usb/ryg.key get github      # or set RYG_KEYFILE once
ryg passwd --new-keyfile ~/usb/ryg.key      # add or switch the key file on an existing vault
```

`ryg --help` and `ryg <command> --help` list every option.

Master password is prompted on every command, unless you ran `login` (macOS Keychain, expires after 24h by default).

A key file is a second secret: with one, a stolen `vault.bin` cannot be guessed offline. Keep it apart from the vault (USB stick, another machine) and keep a copy: without it the vault cannot be opened.

## Development

```
cargo run -- list        # run from a checkout, arguments after --
cargo test
cargo fmt --check && cargo clippy --all-targets -- -D warnings
```

## Design

- Key: Argon2id (64 MiB, 3 passes, 4 lanes) from master password + random 16-byte salt, plus an optional 32-byte key file as the Argon2 secret input.
- Cipher: XChaCha20-Poly1305, fresh 24-byte nonce on every save.
- File: `"RYG1" | flags | m,t,p (3 x u32) | salt(16) | nonce(24) | ciphertext`. The 36-byte header is authenticated, and the costs live in it so they can be raised later. Plaintext is JSON `name -> (user, password)`.
- Key, plaintext buffer, master password and item passwords are wiped from memory when dropped. Core dumps and debugger attach are disabled (best effort).
- Saves are safe against crashes and races: exclusive lock (`<file>.lock`), previous version kept as `<file>.bak`, temp file with mode 0600, fsync, rename, folder fsync.
- CI runs fmt, clippy, tests (macOS, Linux) and `cargo audit`. Pushing a tag `vX.Y.Z` (matching the version in `Cargo.toml`) also builds release binaries and publishes a GitHub release.

## TODO

- Independent crypto review and a threat model; fuzz the file parser
- Add or remove the key file on an existing vault without switching files
- Touch ID gate for the Keychain, signed and notarized macOS binary
- `mlock` and wiping the remaining copies; more than one backup
- `edit`, import and export, search, notes and URL fields, TOTP
- CLI tests inside the repo; Windows support and CI
- `SECURITY.md`, versioned releases, changelog
- Confirm with the employer that publishing is allowed

See `SPEC.md` for the full list and the known limits.

## Warning

Unaudited crypto. Do not store real passwords.

## License

MIT, see [LICENSE](LICENSE).
