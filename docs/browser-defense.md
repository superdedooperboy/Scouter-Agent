# Browser defense

[← Back to the README](../README.md) · [All guides](README.md)

Catching ClickFix paste-and-run scams, fake-CAPTCHA lures and phishing pages, with the Scouter Browser Defense extension and reversible domain blocking.

ClickFix pages (a fake CAPTCHA, a "verify you are human" check or a bogus error) trick the visitor
into pasting a malicious command into Terminal, PowerShell or the Run box. Scouter catches it at two
points: in the browser before the paste, and on the host the moment the pasted command runs.

## The ClickFix guard (macOS agent)

On macOS the agent watches the real-time Endpoint Security exec stream for remote-execution one-liners
(`curl | sh`, `base64 -d | sh`, `osascript … do shell script … curl`, inline `python -c` downloaders
and similar). When such a command is **also on the clipboard at that instant**, it was pasted rather
than typed, and Scouter shows an unmissable critical warning: a focus-stealing dialog with a sound, a
Notification Center banner and a push notification. It raises a critical alert (`b-clickfix-paste`,
T1204.004).

The clipboard is read once at that moment and never stored. Only the URL, domain or IP extracted from
the command (and the command line, which is already collected) are kept.

What happens next depends on the [response posture](response.md):

- **Scouting (read-only, the default):** The warning offers **Stop it + block the site**. It's the
  dialog's default button, so the Return key the scam told the victim to press now stops it.
- **Armed (Defensive or above), destination on a threat-intel feed:** The agent kills the pasted
  process group and blocks the destination, reversibly.
- A legitimate `curl … | sh` you pasted on purpose (Homebrew, rustup) is only ever warned about,
  never touched automatically.

`--no-clickfix` turns the guard off; `--clickfix-no-kill` keeps the warning but never kills. Linux has
no equivalent exec hook, so on Linux the browser extension covers this case.

## Scouter Browser Defense (extension)

A Manifest V3 extension for Chromium browsers (Chrome, Edge, Brave; 111+) and Firefox (128+) that
catches ClickFix **in the browser, before you paste**. It works on its own, runs entirely locally and
needs no account.

- **Clipboard interception:** When a page copies a command-shaped payload to your clipboard (`curl …
  | bash`, `powershell … iex`, `mshta`, `certutil`, `/dev/tcp/…` and similar), the extension shows a
  warning with a one-click **Clear my clipboard**. It never blocks or alters the copy.
- **Lure and phishing banners:** A dismissible banner for ClickFix lure pages and for
  credential-phishing pages (a password field on a public IP, punycode, brand-on-the-wrong-domain or
  plain-http origin). Tuned conservatively to avoid false positives.

The extension's source, loading instructions and privacy notes are in [`extension/`](../extension/).

### Pairing with the agent (optional)

Paired, the extension's warnings gain a threat-intel verdict from the agent's feeds, and a
one-click, reversible block that protects the whole machine rather than just the browser.

1. Open `http://localhost:28787/#pair` (use your agent's port) and [sign in](installation.md#signing-in-to-the-console)
   if it asks, to see the agent URL and pairing token. The older `/api/ext/pair-info` address leads there too.
2. Paste both into the extension's **Options**, click **Save**, then **Test connection**.

The bridge accepts only loopback requests carrying the extension's own token, which a web page can't
read or forge. `--no-browser-ext` turns the bridge off. **After updating from 1.18.1 or earlier, pair once more:** the
old token is replaced, because any program on the computer could have read it. The block button follows the same rules as the
console: it does nothing with `--no-response`, or while a managing server is in charge of the machine.

A verdict blocks on its own only when the agent is armed and a feed lists that site or address itself. One
listed file never blocks the whole site it was on.

Threats the extension reports become real alerts on the agent: ClickFix is high, and a lure or
phishing page is medium, one level higher when a feed confirms the destination (T1204.004 / T1566.002).

## Blocking a domain

`block_domain` is a containment action on both agents. It blocks a domain through a clearly marked,
managed section of `/etc/hosts` and flushes the DNS cache. Like the IP block, it's fully reversible
with an undo token from the Response Actions tab. The ClickFix guard and the extension use it, and
you can use it on its own.

---

[← Back to the README](../README.md) · [All guides](README.md)
