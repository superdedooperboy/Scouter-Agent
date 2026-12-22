# Scouter Browser Defense (browser extension)

Part of Scouter's browser-threat monitoring. A Manifest V3 browser extension that catches the
**ClickFix** scam — a fake CAPTCHA / "verify you are human" / bogus-error page that tricks you into
pasting a malicious command into Terminal, PowerShell, or the Windows Run box — **in the browser,
before you ever paste it**. It runs entirely locally; in this build nothing leaves your device and no
account is required.

## What it catches

- **ClickFix clipboard interception (standalone).** A page-world hook wraps
  `navigator.clipboard.writeText` and `document.execCommand('copy')` and inspects *command-shaped*
  payloads — it never blocks or alters the copy, and nothing leaves the page. When it sees a remote-exec
  one-liner (`curl … | bash`, `powershell … iex/DownloadString`, `osascript … do shell script`,
  `base64 -d | sh`, `mshta`, `certutil`/`bitsadmin`, `cmd /c …`, `/dev/tcp/…`) it raises an unmissable
  shadow-DOM warning with a one-click **Clear my clipboard**.
- **Lure- and phishing-page heuristics.** A dismissible **banner** for ClickFix *lure pages* ("verify you
  are human" plus a shell/run instruction) and for *credential-phishing* (a password field on an untrusted
  origin: public-IP, punycode, brand-on-wrong-domain, or plain http). Conservative, to avoid false positives.
- **Optional local-agent bridge.** When paired with the Scouter agent, the clipboard warning is enriched
  with a **threat-intel verdict** (is the destination on a malware blocklist?) and a one-click
  **reversible, device-wide block** (`/etc/hosts` + blackhole route — protects the whole machine, not just
  the browser). Fully standalone when unpaired. See **Pairing** below.
- **Cross-browser.** Chromium (`manifest.json`) and Firefox (`manifest.firefox.json`), with no build step
  and no polyfill.
- **Toolbar popup** showing how many threats this browser has caught.

## Pairing with the Scouter agent (optional)

1. In the agent, open `<agent URL>/api/ext/pair-info` in your browser
   (e.g. `http://127.0.0.1:28787/api/ext/pair-info`) and sign in to the console if it asks, to see the agent URL + the
   pairing token. Agents up to 1.18.1 don't ask; updating one means pairing again.
2. Open the extension's **Options**, paste both, click **Save**, then **Test connection**.
3. The token is a persistent secret stored on your device; a web page can't reach these endpoints
   (loopback `Host` check + the unguessable `X-Scouter-Ext-Token` + the CORS-preflight barrier).
   Pass `--no-browser-ext` to the agent to disable the bridge entirely.

## Load it (Chrome / Edge / Brave — Chromium, MV3)

1. Go to `chrome://extensions`, enable **Developer mode**.
2. **Load unpacked** → select this `extension/` folder.
3. Visit any page. It's active everywhere (`<all_urls>`); the toolbar icon opens the status popup.

Requires Chromium with `world: "MAIN"` content scripts (Chrome/Edge 111+).

## Load it (Firefox — MV3, 128+)

Firefox needs its own manifest (it uses a background `scripts` event page where Chrome uses a
`service_worker`, plus a `browser_specific_settings` id). Both ship in this folder:

- **Temporary (dev):** `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on** →
  pick `manifest.firefox.json`.
- **Packaged:** build with `web-ext build --config-discovery=false` after copying `manifest.firefox.json`
  over `manifest.json`, or sign via AMO. (Keep `manifest.json` for Chromium; swap in the Firefox one
  only when packaging for Firefox.)

Requires Firefox **128+** (for `world: "MAIN"` content scripts). Note: in Firefox MV3, the
`http://127.0.0.1/*` host permission used for agent pairing is *optional* — grant it under the add-on's
permissions if the "Test connection" fails. The code itself is cross-browser (callback-style `chrome.*`
with a `browser.*` fallback for promise-only APIs).

## Test it

Open `test/clickfix-sim.html` (over `http://localhost` or `https://` so the clipboard API is a secure
context) and click the buttons. Buttons 1–3 must raise the red warning; button 4 (benign) must not.
The fixture loads `inject.js`/`content.js` directly so it works even before you install the extension.

## Privacy

`clipboardWrite` is used only for the **Clear my clipboard** button. The extension requests **no**
`clipboardRead` and in this standalone build makes **no** network requests — detection and the warning
are entirely in-page.
