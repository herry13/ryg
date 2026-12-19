# ryg

Minimal password manager CLI in Rust. Single encrypted file, no server.

## Usage

```
cargo run -- add github me     # creates vault.bin on first use
cargo run -- add github me --generate=24   # random item password, no prompt
cargo run -- add github me -g -y            # overwrite an existing item without asking
cargo run -- login                         # macOS: remember master password in Keychain for 24h (--hours N)
cargo run -- logout
cargo run -- list
cargo run -- get github
cargo run -- get github --password | pbcopy   # only the value, no trailing newline
cargo run -- get github --copy               # password to clipboard, cleared after 30s
cargo run -- delete github                   # asks first; add -y to skip
cargo run -- generate 24     # random password, no master password needed
cargo run -- --file other.bin list
```

Master password is prompted on every command, unless you ran `login` (macOS Keychain, expires after 24h by default). Test: `cargo test`.

## Design

- Key: Argon2id (64 MiB, 3 passes, 4 lanes) from master password + random 16-byte salt.
- Cipher: XChaCha20-Poly1305, fresh 24-byte nonce on every save.
- File: `"RYG1" | m,t,p (3 x u32) | salt(16) | nonce(24) | ciphertext`. The header is authenticated, and the costs live in it so they can be raised later. Plaintext is JSON `name -> (user, password)`.
- Key, plaintext buffer and master password are wiped from memory when dropped.
- Saves write `<file>.tmp` then rename, so a crash cannot truncate the vault.

## Not included

Secret Key, TOTP, auto-lock, full memory zeroing,
file permissions (0600), sync, GUI.

## Warning

Unaudited crypto. Do not store real passwords.

## License

MIT, see [LICENSE](LICENSE).
