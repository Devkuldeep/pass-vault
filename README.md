# Pass Vault

Secure local credential management. Pass Vault stores your logins in your own browser, encrypted with a master password. There is no account, no server copy, and no network traffic.

## Quick start

Requires Node.js 22 or newer. There is nothing to install.

```sh
npm start
```

Open <http://127.0.0.1:8787>, choose a master password, and add your first login.

The server only serves the app's files to this computer. Your data never passes through it: encryption, decryption and storage all happen in the browser.

## What you get

- Logins with name, username, password, website and notes
- Search across names, usernames, websites and notes (press `/` to jump to it)
- A password generator with length and character options
- Health checks for weak, reused and old passwords
- Auto lock after inactivity, optional lock when the tab is hidden
- Copied passwords are cleared from the clipboard after a set time
- Encrypted backup files that you can export, import (merge) or restore from
- Master password change
- Works on desktop and phone sized screens

## Security model

### How the vault is protected

| | |
|---|---|
| Key derivation | PBKDF2-HMAC-SHA256, 600,000 iterations, random 16 byte salt per vault |
| Encryption | AES-256-GCM, fresh random 12 byte IV on every save |
| Integrity | The format version, KDF parameters and cipher name are bound to the ciphertext as authenticated data, so a tampered file fails to open |
| Key handling | The derived key is a non-extractable `CryptoKey`. The master password is never stored |
| At rest | Only the encrypted envelope is written to IndexedDB. Nothing goes to `localStorage`, cookies or the network |

The whole vault (logins and settings) is one encrypted blob, so names and websites are as private as passwords.

### While it is unlocked

- Locking drops the key and the decrypted data, clears every form field and rendered secret, and empties the clipboard if a password was copied.
- Only one tab can hold the unlocked vault. Unlocking in a second tab locks the first.
- A reload always starts locked.

### Page and server hardening

- Content Security Policy `default-src 'none'` with scripts, styles and fonts from the app itself only. No inline code, no third party requests, `connect-src 'none'`, `form-action 'none'`.
- Fonts and icons are vendored in `assets/`, so the app works offline.
- User content is only ever inserted as text. Website links must be `http` or `https` and open with `noopener noreferrer`.
- The server binds to `127.0.0.1`, serves an allowlist of paths, rejects other `Host` headers (DNS rebinding), and redirects `localhost` to `127.0.0.1` so the vault always lives under one origin.

### What it does not protect against

Be realistic about the limits of any browser based vault:

- **Malware on this computer**, including keyloggers and anything that can read browser memory or the browser profile while the vault is unlocked.
- **Browser extensions** that are allowed to read page content. Use a browser profile without such extensions for the vault.
- **A weak master password.** Someone who copies the browser profile or a backup file can guess passwords offline. 600,000 PBKDF2 iterations slow this down but do not rescue a short or common password.
- **A forgotten master password.** There is no recovery. Without it the data cannot be decrypted, by anyone.
- **Memory hygiene.** JavaScript cannot reliably wipe strings from memory, so secrets may linger in the tab's memory until it is closed.

Other notes: PBKDF2 is used because it is built into Web Crypto; a memory hard function such as Argon2id would resist GPU guessing better but needs a third party library. The strength meter is a heuristic and does not check passwords against breach lists.

## Where your data lives, and backups

The vault is stored in IndexedDB for the exact origin `http://127.0.0.1:8787`, inside the browser profile you used. That means:

- A different browser, browser profile, or port shows a different, empty vault.
- **Clearing site data or browsing data for this address deletes the vault.**

So keep a backup. **Settings → Export encrypted backup** downloads a `.json` file encrypted with the master password in use at that moment. Store a copy off this computer.

- **Import from backup** (Settings) merges a backup into the open vault. If a login exists in both, the more recently edited copy wins.
- **Restore from a backup** (setup and unlock screens) replaces the vault in this browser.

A backup always opens with the password it was exported with, even if you change the master password later.

To use another port, run `PORT=9000 npm start`. Because the port is part of the origin, move your data with a backup.

## Project layout

```
index.html        App shell and icon sprite
404.html          Not found page
server.mjs        Zero dependency static server, loopback only
css/app.css       Design tokens and styles
js/crypto.js      Key derivation and authenticated encryption
js/generator.js   Password generator and strength estimate
js/vault.js       Data model, validation, search, audit, merge
js/storage.js     IndexedDB persistence of the encrypted envelope
js/dom.js         DOM helpers
js/app.js         UI controller
assets/           Favicon, fonts, license files
test/             Unit tests, plus browser tests in test/e2e/
```

There are no runtime or development dependencies.

## Tests

```sh
npm test            # unit tests: crypto, generator, vault model, server
npm run test:e2e    # full browser flow in headless Chrome (about a minute)
```

The browser tests need Chrome or Chromium (set `CHROME_BIN` to point at a specific binary). They start their own server on a random port and use a throwaway browser profile, so they never touch a real vault. Set `E2E_SHOTS=some/folder` to keep the screenshots.

## Third party assets

- [Geist](https://vercel.com/font) typeface, SIL Open Font License 1.1 (`assets/fonts/OFL.txt`)
- [Phosphor Icons](https://phosphoricons.com), MIT License (`assets/PHOSPHOR-LICENSE.txt`)
