# Pass Vault browser extension

Fills logins from your local Pass Vault into the site you are on. It works in Chrome, Edge and other Chromium browsers (version 121 or newer) and in Firefox (121 or newer).

The extension is not in any store. You load it from this folder.

## Before you start

1. Start Pass Vault (`npm start` in the project folder) and unlock your vault.
2. Open **Settings** and turn on **Keep an encrypted sync file**. The extension reads that file through the local Pass Vault server. Without it the extension has nothing to read.

Pass Vault must be running whenever you use the extension.

## Install in Chrome or Edge

1. Open `chrome://extensions` (or `edge://extensions`).
2. Turn on **Developer mode**.
3. Choose **Load unpacked** and select this `extension` folder.
4. Pin the Pass Vault icon to the toolbar.

Chrome may list a warning about the `background.scripts` key in the manifest. That key is there for Firefox and the warning can be ignored.

## Install in Firefox

1. Open `about:debugging#/runtime/this-firefox`.
2. Choose **Load Temporary Add-on** and select `manifest.json` in this folder.

Firefox removes temporary add-ons when it closes, so repeat this after a restart. A permanent install needs a signed build from addons.mozilla.org, which this project does not provide.

## Using it

1. Go to a site's sign in page and click the Pass Vault icon.
2. Enter your master password.
3. Logins saved for that site are listed first. Click **Fill**.

Other logins can be found with the search box and copied, but not filled.

**Stay unlocked for 5 minutes** saves typing the master password on every fill. See the trade off below.

If Pass Vault runs on a port other than 8787, set it in the extension's options page.

## What it can and cannot do

- It has access to `http://127.0.0.1` (to read the encrypted vault from the Pass Vault app) and to the tab you click it on (`activeTab`). It has no access to your other tabs and runs nothing in a page until you click **Fill**.
- The vault is decrypted inside the popup. The server and the sync file only ever hold ciphertext.
- **Fill is only offered when the site matches.** The page's host must be the saved host (`www.` is ignored), on the same port. A login saved for an `https` address is never offered on a plain `http` page. Look alike addresses do not match.
- A login saved for `example.com` is listed on `shop.example.com` under **Saved for a parent domain**, and filling it takes a second click on **Confirm**. Many sites give out subdomains to other people, so only confirm when you trust that subdomain.
- It fills the top page only, never an embedded frame, and only fields that are visible. Just before filling it checks again that the tab is still on the same origin (scheme, host and port).
- It is read only. Add and edit logins in the Pass Vault app.

## Trade offs to know about

- **Stay unlocked** keeps the vault's encryption key in the browser's memory only session storage for up to 5 minutes, then a timer deletes it. It is never written to disk and is gone when the browser closes. During those minutes, something able to read the extension's memory could take the key. Leave the box unticked if that worries you. The master password itself is never stored.
- **Copied passwords are not cleared automatically.** The popup closes as soon as you click elsewhere, so it cannot clear the clipboard later the way the app does. Prefer **Fill**.
- **Older copies.** The extension trusts whatever the sync file holds. If someone replaces it with an older copy, the extension shows those older logins until Pass Vault rewrites the file.
- Any page you fill a password into can read it. That is what signing in means, but it is why the match rules above are strict.

## Files

```
manifest.json     Manifest V3, for Chrome and Firefox
popup.html/js/css The popup
options.html/js   Server port setting
match.js          Which logins belong to which site
fill.js           The function injected into the page to fill a form
background.js     Deletes the stay unlocked key when its time is up
lib/crypto.js     Copy of ../js/crypto.js (kept in step by npm run build:extension)
fonts/, icons/    Copies of the app's fonts, and icons rendered from its favicon
```

After changing `js/crypto.js`, run `npm run build:extension`. A unit test fails if the copy is stale.
