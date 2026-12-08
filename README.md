# Pass Vault

Secure local credential management. Pass Vault stores your logins in your own browser, encrypted with a master password. There is no account and no cloud service. Nothing leaves your computer unless you choose to share the encrypted sync file yourself.

Website: https://devkuldeep.github.io/pass-vault/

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
- Copied passwords are cleared from the clipboard after a set time (browsers only allow this while the Pass Vault tab is in front, so if you are elsewhere it happens when you come back)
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
- Settings (lock timer and so on) are per device and are not merged. A device that joins starts with the settings stored in the file.
- The app checks the file when it is unlocked, shortly after every change, when its window gets focus, and every 20 seconds while it is open.
- Merging relies on each device's clock, within limits: a time more than 5 minutes in the future is treated as now, and an edit or deletion always counts as newer than the copy it replaces. A device whose clock is behind can still lose an edit to the same login made elsewhere. There is no edit history, so keep exported backups.

Changing the master password on one device rewrites the sync file with the new key. The other devices then pause sync and show **Enter sync file password**. Enter the new master password there, confirm the switch, and that device uses it from then on. Until you do, nothing on that device is overwritten. Only confirm a switch you expect: anyone who can write the sync file and knows a password you have used can create a file under that password.

The vault remembers which keys it has replaced. If an old copy of the sync file turns up later, still encrypted with a previous master password, a device that already uses the new one will not go back: it asks for the previous password only to merge that file's changes, keeps its current key, and rewrites the file with it.

If the sync file ever belongs to a different vault, or is damaged or not a Pass Vault file at all, the app does not merge or overwrite it by itself. Sync pauses and you choose: enter that file's password (merge, and switch to its password), or **Overwrite sync file** (replace it with this browser's vault). The server keeps the previous version as `vault.json.bak`, but only if it was a Pass Vault file, and only one generation.

The server never follows symbolic links for the sync file or its backup. If `vault.json` is a link, sync stops with an error instead of writing through it, so point `PASS_VAULT_SYNC_FILE` at the real location rather than linking. It also warns at start up when other accounts can write in the sync file's folder.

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
- **Other user accounts on this computer, and other local programs.** The address `http://127.0.0.1:8787` belongs to whatever is listening on that port. While Pass Vault runs, another account can fetch the encrypted sync file and, by forging request headers, replace it; it cannot decrypt it, and the app never merges a file it cannot open with your key. Worse: if Pass Vault is *not* running and another program takes port 8787, a page it serves at that address is the same origin as your vault. It could read the encrypted vault from browser storage and show a fake unlock screen to capture your master password. On a computer shared with people you do not trust, or if you run other local servers, use a less common port (`PORT=...`) and only open the address after you have started Pass Vault yourself.
- **A weak master password.** Someone who copies the browser profile, a backup file or the sync file can guess passwords offline. 600,000 PBKDF2 iterations slow this down but do not rescue a short or common password.
- **A forgotten master password.** There is no recovery. Without it the data cannot be decrypted, by anyone.
- **Memory hygiene.** JavaScript cannot reliably wipe strings from memory, so secrets may linger in the tab's memory until it is closed.

Other notes: PBKDF2 is used because it is built into Web Crypto; a memory hard function such as Argon2id would resist GPU guessing better but needs a third party library. The strength meter is a heuristic and does not check passwords against breach lists.

### Reviewed, and what is left

The code has had one independent review (by a separate AI agent, not a professional audit). Its findings were fixed: the server no longer follows symbolic links in the sync folder, sync no longer trusts future timestamps, a damaged sync file is no longer overwritten without asking, switching to another master password through sync needs a confirmation and a full strength key, CSV rows with oversized passwords are reported instead of shortened, and the extension asks before filling a login on a subdomain of the site it was saved for. Known gaps that remain:

- The loopback origin is not a security boundary on a shared machine (above).
- Any device that knows the master password is trusted completely: what it writes to the sync file is merged without review, including deletions.
- A sync file can be replaced with an older copy. Devices that already have the vault merge it harmlessly, but a device joining for the first time, and the browser extension, would accept it as current.
- There is no edit history. A wrong merge can only be undone from an exported backup.
- PBKDF2 is the only barrier against offline guessing once the sync file sits in a cloud folder. Use a long master password.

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
docs/             The website, published with GitHub Pages (static files, no app code)
scripts/          Copies shared files into the extension and the website, renders the website's images
assets/           Favicon, fonts, license files
test/             Unit tests, plus browser tests in test/e2e/
```

There are no runtime or development dependencies.

## Tests

```sh
npm test              # unit tests: crypto, generator, vault model, CSV, server, extension rules, website
npm run test:e2e      # headless Chrome: app flow, protections, sync between two devices, the real extension
npm run test:firefox  # headless Firefox: app, sync, CSV import, extension popup and form filling
```

The Chrome tests need Chrome or Chromium (set `CHROME_BIN` to point at a specific binary). The Firefox tests need Firefox and geckodriver (set `GECKODRIVER_BIN` if it is not on the path) and skip themselves when geckodriver is missing. All of them start their own server on a random port with a throwaway browser profile and a temporary sync file, so they never touch a real vault. Set `E2E_SHOTS=some/folder` to keep the screenshots.

What is not covered: Safari has not been tested at all (it needs a Mac). In Firefox the extension's popup and its form filling function are tested separately, not the click that connects them, and the phone sized layout is only checked in Chrome.

## Third party assets

- [Geist](https://vercel.com/font) typeface, SIL Open Font License 1.1 (`assets/fonts/OFL.txt`)
- [Phosphor Icons](https://phosphoricons.com), MIT License (`assets/PHOSPHOR-LICENSE.txt`)

## License

Pass Vault is released under the [MIT License](LICENSE). The third party assets above keep their own licenses.
