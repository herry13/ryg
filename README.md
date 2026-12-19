# ryg

[![CI](https://github.com/herry13/ryg/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/herry13/ryg/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/herry13/ryg)](https://github.com/herry13/ryg/releases/latest)

Minimal password manager CLI in Rust. Single encrypted file, no server.

## Usage

```
cargo run -- add github me     # creates vault.bin on first use
cargo run -- add github me --generate=24   # random item password, no prompt
cargo run -- add github me -g -y            # overwrite an existing item without asking
cargo run -- login                         # macOS: remember master password in Keychain for 24h (--hours N)
cargo run -- logout
cargo run -- passwd                        # change the master password
cargo run -- list
cargo run -- get github
cargo run -- get github --password | pbcopy   # only the value, no trailing newline
cargo run -- get github --copy               # password to clipboard, cleared after 30s
cargo run -- delete github                   # asks first; add -y to skip
cargo run -- generate 24     # random password, no master password needed
cargo run -- --file other.bin list
cargo run -- --keyfile ~/usb/ryg.key add github me   # new vault with a key file (created if missing)
cargo run -- --keyfile ~/usb/ryg.key get github      # or set RYG_KEYFILE once
cargo run -- passwd --new-keyfile ~/usb/ryg.key      # add or switch the key file on an existing vault
```

Master password is prompted on every command, unless you ran `login` (macOS Keychain, expires after 24h by default). Test: `cargo test`.

A key file is a second secret: with one, a stolen `vault.bin` cannot be guessed offline. Keep it apart from the vault (USB stick, another machine) and keep a copy: without it the vault cannot be opened.

## Design

- Key: Argon2id (64 MiB, 3 passes, 4 lanes) from master password + random 16-byte salt, plus an optional 32-byte key file as the Argon2 secret input.
- Cipher: XChaCha20-Poly1305, fresh 24-byte nonce on every save.
- File: `"RYG1" | flags | m,t,p (3 x u32) | salt(16) | nonce(24) | ciphertext`. The 36-byte header is authenticated, and the costs live in it so they can be raised later. Plaintext is JSON `name -> (user, password)`.
- Key, plaintext buffer, master password and item passwords are wiped from memory when dropped. Core dumps and debugger attach are disabled (best effort).
- Saves are safe against crashes and races: exclusive lock (`<file>.lock`), previous version kept as `<file>.bak`, temp file with mode 0600, fsync, rename, folder fsync.
- CI runs fmt, clippy, tests (macOS, Linux) and `cargo audit`. Pushing a tag `vX.Y.Z` (matching the version in `Cargo.toml`) also builds release binaries and publishes a GitHub release.

## Release

```
# bump version in Cargo.toml, commit and push to main, then:
git tag v0.1.0 && git push origin v0.1.0
```

CI runs the tests and the audit for the tag, builds `aarch64-apple-darwin` and `x86_64-unknown-linux-gnu` tarballs (binary, LICENSE, README), and creates a release with generated notes and `SHA256SUMS`. The binaries are not signed or notarized, so macOS Gatekeeper warns on a downloaded one.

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
