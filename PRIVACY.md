# Privacy policy

Last updated: 2026-12-21

This covers the ryg command line tool, `ryg-host` (its browser helper) and the ryg browser extension.

## What we collect

Nothing. The author of ryg receives no data from you: no account, no analytics, no tracking, no ads, no crash reports.

## What the software does with your data

- Your logins are stored in one encrypted file on your computer (`~/.ryg/vault.bin` by default). ryg has no server and does not send the file anywhere.
- The browser extension reads the URL of the active tab when you open its popup, so it can list the logins saved for that exact site. It sends that URL only to `ryg-host`, a program on your own computer, through Chrome's native messaging. It does not send it over the network.
- When you pick a login, `ryg-host` returns that item's username and password to the extension, which writes them into the login fields of the page in front of you. They are not stored by the extension.
- On macOS, `ryg unlock` keeps your master password in your login Keychain for a limited time (8 hours by default) so `ryg-host` can open the vault. It is deleted on `ryg lock` and when the time runs out.

## Sharing

None. No data is sold, transferred or shared with anyone, and none is used for any purpose other than filling your logins.

## Network

The ryg source code (command line tool, `ryg-host` and extension) contains no network calls.

## Changes

If this changes, the new version will be published at this address with a new date.

## Contact

Open an issue at https://github.com/herry13/ryg/issues
