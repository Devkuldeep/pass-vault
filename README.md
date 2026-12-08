# Pass Vault

Secure local credential management. Pass Vault stores your logins in your own browser, encrypted with a master password. There is no account and no cloud service. Nothing leaves your computer unless you choose to share the encrypted sync file yourself.

## Quick start

Requires Node.js 22 or newer. There is nothing to install.

```sh
npm start
```

Open <http://127.0.0.1:8787>, choose a master password, and add your first login.

The server only talks to this computer. Encryption and decryption happen in the browser, so the server never sees a password, a key or a decrypted login. With sync turned off (the default) no vault data passes through it at all.

## What you get

- Logins with name, username, password, website and notes
- Search across names, usernames, websites and notes (press `/` to jump to it)
- A password generator with length and character options
- Health checks for weak, reused and old passwords
- Auto lock after inactivity, optional lock when the tab is hidden
- Copied passwords are cleared from the clipboard after a set time
- Encrypted backup files that you can export, import (merge) or restore from
- Import from other password managers and browsers (CSV)
- Optional sync between your devices through an encrypted file
- A browser extension for Chrome and Firefox that fills logins on the matching site
- Master password change
- Works on desktop and phone sized screens

## Import from another password manager

**Settings → Import from another password manager** reads a CSV export from Chrome, Edge, Firefox, Safari, Bitwarden, 1Password, LastPass, KeePass, KeePassXC or Dashlane. Columns are recognised by their header names.

- You see how many logins will be added before anything changes.
- Logins already in the vault (same site, username and password) are left out, so importing twice is harmless.
- Items that are not logins, such as Bitwarden cards and notes, are skipped. Addresses that are not web addresses, such as Android app links, are dropped but the login is kept.
- One time codes (TOTP), folders, tags and custom fields are not imported.

**The CSV file is not encrypted.** Delete it as soon as the import is done, and empty the trash.

## Sync between devices

Sync is off by default. **Settings → Keep an encrypted sync file** makes the app keep a second, encrypted copy of the vault in a file on this computer and merge any changes it finds there.

```
~/.pass-vault/vault.json        (set PASS_VAULT_SYNC_FILE=/some/path/vault.json to move it)
```

Pass Vault does not move that file between computers itself. Put its folder in a file sync tool you already trust, such as Syncthing, Nextcloud, Dropbox or a shared drive, and run Pass Vault on each device with `PASS_VAULT_SYNC_FILE` pointing into that folder. The file is as safe to store as a backup: it is the same encrypted envelope.

Setting up a second device:

1. Let the sync tool copy the folder, then start Pass Vault there with the same `PASS_VAULT_SYNC_FILE`.
2. The setup screen offers **Unlock it here**. Enter the master password. That device now has its own encrypted copy in its browser and stays in sync with the file.

How merging works:

- For each login, the most recent change wins. A deletion counts as a change, so a login deleted on one device is removed on the others instead of coming back.
- Logins added on two devices at the same time are both kept.
- Settings (lock timer and so on) are per device and are not synced.
- The app checks the file when it is unlocked, shortly after every change, when its window gets focus, and every 20 seconds while it is open.
- Merging relies on each device's clock. If a clock is badly wrong, the wrong edit of the same login can win.

Changing the master password on one device rewrites the sync file with the new key. The other devices then pause sync and show **Enter sync file password**. Enter the new master password there, and that device switches to it. Until you do, nothing on that device is overwritten.

The vault remembers which keys it has replaced. If an old copy of the sync file turns up later, still encrypted with a previous master password, a device that already uses the new one will not go back: it asks for the previous password only to merge that file's changes, keeps its current key, and rewrites the file with it.

If the sync file ever belongs to a different vault, the app does not merge or overwrite it by itself. You choose between entering that file's password (merge, and adopt its password) and **Overwrite sync file** (replace it with this browser's vault). The server keeps the previous version of the file as `vault.json.bak`.

Sync tools sometimes create conflict copies (for example `vault.sync-conflict-….json`). Pass Vault ignores them. Because every device merges before it writes, you can normally delete them.

## Browser extension

The extension in [extension/](extension/) fills a saved login into the site you are on. It reads the sync file through the local server, so sync must be on and Pass Vault must be running. Installation and its security trade offs are described in [extension/README.md](extension/README.md).

## Security model

### How the vault is protected

| | |
|---|---|
| Key derivation | PBKDF2-HMAC-SHA256, 600,000 iterations, random 16 byte salt per vault |
| Encryption | AES-256-GCM, fresh random 12 byte IV on every save |
| Integrity | The format version, KDF parameters and cipher name are bound to the ciphertext as authenticated data, so a tampered file fails to open |
| Key handling | The derived key is a non-extractable `CryptoKey`. The master password is never stored |
| At rest | Only the encrypted envelope is written to IndexedDB. Nothing goes to `localStorage` or cookies. With sync on, the same envelope is also written to the sync file |

The whole vault (logins and settings) is one encrypted blob, so names and websites are as private as passwords.

### While it is unlocked

- Locking drops the key and the decrypted data, clears every form field and rendered secret, and empties the clipboard if a password was copied.
- Only one tab can hold the unlocked vault. Unlocking in a second tab locks the first.
- A reload always starts locked.

### Page and server hardening

- Content Security Policy `default-src 'none'` with scripts, styles and fonts from the app itself only. No inline code, no third party requests, `form-action 'none'`. `connect-src 'self'` lets the page reach its own local server for sync and nothing else.
- Fonts and icons are vendored in `assets/`, so the app works offline.
- User content is only ever inserted as text. Website links must be `http` or `https` and open with `noopener noreferrer`.
- The server binds to `127.0.0.1`, serves an allowlist of paths, rejects other `Host` headers (DNS rebinding), and redirects `localhost` to `127.0.0.1` so the vault always lives under one origin.
- The sync endpoint accepts writes only from the app's own page: the `Origin` must be the app's, a custom header is required (a cross site page cannot send it without a CORS preflight, which the server never answers), and the body must be a well formed encrypted envelope. Each write names the version it replaces, so two devices cannot silently overwrite each other. The file is written atomically, readable by its owner only.

### What it does not protect against

Be realistic about the limits of any browser based vault:

- **Malware on this computer**, including keyloggers and anything that can read browser memory or the browser profile while the vault is unlocked.
- **Browser extensions** that are allowed to read page content. Use a browser profile without such extensions for the vault.
- **Other user accounts on this computer** can reach the local server while it runs. They can fetch the encrypted sync file and, by forging the request headers, replace it. They cannot decrypt it, and the app never merges or adopts a file it cannot open with your key. The vault in your browser is not affected.
- **A weak master password.** Someone who copies the browser profile, a backup file or the sync file can guess passwords offline. 600,000 PBKDF2 iterations slow this down but do not rescue a short or common password.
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

To use another port, run `PORT=9000 npm start`. Because the port is part of the origin, move your data with a backup or through the sync file.

## Project layout

```
index.html        App shell and icon sprite
404.html          Not found page
server.mjs        Zero dependency server, loopback only: app files and the sync file endpoint
css/app.css       Design tokens and styles
js/crypto.js      Key derivation and authenticated encryption
js/generator.js   Password generator and strength estimate
js/vault.js       Data model, validation, search, audit, merge
js/csv.js         CSV import from other password managers
js/sync.js        Client for the sync file endpoint
js/storage.js     IndexedDB persistence of the encrypted envelope
js/dom.js         DOM helpers
js/app.js         UI controller
extension/        Browser extension for Chrome and Firefox
scripts/          Copies shared files into the extension
assets/           Favicon, fonts, license files
test/             Unit tests, plus browser tests in test/e2e/
```

There are no runtime or development dependencies.

## Tests

```sh
npm test              # unit tests: crypto, generator, vault model, CSV, server, extension rules
npm run test:e2e      # headless Chrome: app flow, protections, sync between two devices, the real extension
npm run test:firefox  # headless Firefox: app, sync, CSV import, extension popup and form filling
```

The Chrome tests need Chrome or Chromium (set `CHROME_BIN` to point at a specific binary). The Firefox tests need Firefox and geckodriver (set `GECKODRIVER_BIN` if it is not on the path) and skip themselves when geckodriver is missing. All of them start their own server on a random port with a throwaway browser profile and a temporary sync file, so they never touch a real vault. Set `E2E_SHOTS=some/folder` to keep the screenshots.

What is not covered: Safari has not been tested at all (it needs a Mac). In Firefox the extension's popup and its form filling function are tested separately, not the click that connects them, and the phone sized layout is only checked in Chrome.

## Third party assets

- [Geist](https://vercel.com/font) typeface, SIL Open Font License 1.1 (`assets/fonts/OFL.txt`)
- [Phosphor Icons](https://phosphoricons.com), MIT License (`assets/PHOSPHOR-LICENSE.txt`)
