# Changelog

All notable changes to Scouter are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). This repository ships the macOS and Linux
agents, versioned independently.

## [1.19.0] — 2027-01-01

A home page for the console, a cleaner look throughout, and NIST's new post-quantum dates.

### Overview, the console's home page (both agents)

- **The console opens on Overview:** Active alerts over time, sensor health, the most severe alerts, open investigations, host
  protection, vulnerabilities, sign-ins, techniques, AI and quantum readiness, and response and decoys. Every tile opens
  the tab behind it. A link to one alert still opens that alert.
- On a phone it is **Home** in the bottom bar.

### A cleaner look (both agents)

- **New colors, type and controls on every tab, in light and dark.** The header now follows the light theme. Severity
  colors are spaced so that medium and high stay apart for color-blind readers, and every severity has a label.
- **The alerts table shows what raised each alert:** The command and what started it, the address, the file or the account, and
  the reason in words. ATT&CK techniques moved out of the table. They are in the details panel, as before.
- **The table is easier to read.** Active, Open, Investigating, Closed and (on a Mac) Suppressed sit above it with their counts, in
  place of the two check boxes. The open alert's row is highlighted. When there is little room, details move under the alert
  instead of being cut off. Sorting, bulk changes, statuses, the details panel and the collapsible sides work as before.
- **The severity buttons and counts go by the severity you see,** including one that a vulnerability has raised.
- **A link to an alert or investigation always shows it in the list,** and says so when it had to change the view, or when the item
  is closed or gone.
- **Every page is laid out the same way:** A title, a line on what the page is for, then the same tiles, tables, tags and
  filter buttons everywhere.
- **Hunt has two separate buttons for its two modes,** SQL and Velociraptor, in place of the small switch. Each mode has its own
  color, and the workspace below carries that color and the mode's name.
- **Sensor Health is a list of rows by group,** with a filter. Open a row for the explanation and the steps. An open row stays
  open while the page updates.

### Quantum readiness follows NIST's new schedule (both agents)

NIST published new dates on December 30, 2026. They replace the 2030 and 2035 dates Scouter used.

- **New dates:** RSA, P-384 and P-521 are deprecated after 2028 and planned to be disallowed after 2032. P-256, Ed25519 and the
  other small curves are disallowed after 2027. DSA, RSA under 2048 bits and old Diffie-Hellman groups are disallowed
  already, most of them since before this schedule. The UK NCSC's date is now January 1, 2031.
- **Certificates are held to the date for their key.** A P-256 certificate that expires in 2029 raised nothing before.
- **The smaller curves come first.** Findings of the same severity are sorted by date, so P-256, Ed25519 and X25519 rank ahead
  of RSA and P-384.
- **SSH keys raise findings:** DSA keys (medium), and Ed25519 and P-256 keys (one low finding for all of them). The fix names
  OpenSSH's post-quantum keys. Those keys are now recognized, also when one is added to `authorized_keys`.
- **Old Diffie-Hellman groups are called out** in VPN and SSH settings, even next to ML-KEM. The CBOM no longer leaves some out.
- **SSH's `sntrup761` is labeled "not NIST-approved".** It still counts as protected: It is post-quantum, but not a NIST standard.
- **The CBOM says where each algorithm stands** on NIST's schedule. The certificate property `scouter:pqc:valid-past-2030` is now
  `scouter:pqc:valid-past`, with the date.
- **NIST's dates are NIST's only.** Curves its schedule doesn't list, such as X25519 and brainpool, get a planning date that is
  marked as Scouter's own, and no NIST status. The larger binary curves (K-409, B-409, K-571, B-571) follow their own dates.
- **A `pqc-catalog.json` can't hide or relabel a published date.** Your own dates are shown next to them as local targets. The
  findings, the page and the CBOM use the same dates, and a file with replaced dates is pointed out. The CBOM has one
  `scouter:pqc:deadline` property for each date, and their number.
- **The advice fits the day.** It stops suggesting P-384 or RSA 3072 once NIST no longer allows them.
- **Certificates signed with SHA-1 or MD5 raise a finding** (low, or medium when one of the host's listeners serves it). Only a
  certificate that is shown to have signed itself is left out. The same name as issuer and subject isn't enough for that.
- **SSH is judged by the exact method names of each OpenSSH version and of the program itself.** 9.0 to 9.8 know only the older
  name of `sntrup761`, 9.9 still prefers it over ML-KEM, and 10.7 puts P-384 ahead of X25519. Some connections that were
  called protected could not have been. A program that Scouter can't ask for its list is no longer "verified" as post-quantum.
- The first scan after this update can report post-quantum keys in `authorized_keys` that were there before. They weren't
  recognized until now.

### Fixed

- **A change or command from your managing server takes effect once, and in the order it was made.** The server sends a job again
  when it sees no answer. So a "close" that got lost on the way could close an alert again after you had reopened it, and a lost
  "isolate" could cut a host off after the isolation was lifted. Now a repeated job is only answered again, and one that arrives
  after a newer one is left alone, also when one was a command and the other a change. What was sent before the agent or the
  server last started is never carried out late. The server sends it again, in the right order, if it is still wanted. If the
  server was put back to an earlier moment, with its file or as a whole running machine, nothing from back then can undo
  something newer: A job runs only if it is clear that this host hasn't done something newer of the same kind. Otherwise the
  server shows it as not done and says why, and you can send it again. Older agents get one change at a time
  from an updated server.
- **A bulk change could reach alerts you couldn't see.** Alerts stayed selected after a filter, a status change or a new sort order took
  them out of the list, and the box in the header also took the ones further down. Now only the rows shown are changed. Selecting
  everything that matches is a separate, counted choice, and if the list changes while a menu or dialog is open, Scouter
  shows what changed and asks again. The same goes for investigations, for every status, one at a time or several.
- **A bulk change to more than 5,000 alerts left out the rest and still looked complete.** The console now sends large changes in
  parts, and the agent refuses a request that is too large instead of cutting it off. An alert shows its new status only when the agent
  confirms that it was saved. What wasn't confirmed stays selected, and the page says why.
- **An investigation's note, title or list of alerts that couldn't be saved** is now reported, and isn't kept. It used to turn up later,
  next to the one you had entered again. A note stays in the box, and sending it again adds it only once.
- **Saving one note could erase another that you were still writing.** Notes that aren't saved yet now stay in their boxes when the
  list is drawn again.
- **A note added while Scouter closed its investigation could be lost,** although the console said it was saved. Scouter closes an
  investigation by itself once all of its alerts are closed. That and your note now wait for each other.
- **An earlier status choice could replace a later one.** If the agent answered slowly, choosing Investigating and then Open could
  end as Investigating. The last choice now stays, for one investigation, several, or one you close.
- **Linux: the Investigations page could fail to load.** Once an investigation on the list had been raised to a higher severity, the page
  only said "Could not load investigations". The Mac console was not affected.
- **Long notes and titles were cut without a word.** A title holds 120 characters, a closing note 1,000 and a case note 4,000. The
  console now shows the limit and the count. A longer text is refused before anything is changed, and stays in its box. The note on a
  vulnerability (1,000) is checked too. A long AI analysis is still filled in when you close an alert, and the dialog says when only its
  start fits.
- **Closing an investigation with its alerts could use an old list of alerts.** One that had just been removed was closed as well, and one
  that had just been added was missed. An edit now counts at once.
- **An investigation could be closed while its alerts stayed open** because they couldn't be saved. Both now change together, or neither.
- **Two status changes at the same moment could hide an open alert.** The triage file said open and the alert history said closed. The
  same could happen when an alert was reopened while Scouter was taking a snapshot, and a snapshot could close an investigation
  because of a change that then failed. Changes now wait for each other, and a snapshot uses only statuses that were saved.
- **A reopened alert could be closed again by itself,** as low-signal or because another alert like it was closed. It now stays open.
- **After a response action, the console shows the new state at once.** An older answer could still say that something was contained, or not.
- **A slow answer could put an older state back on screen,** such as a host's containment. Only the newest answer counts now, and a
  request that gets no answer is given up after a minute.
- **The Closed view could say there were no closed alerts before it had read them.** It now says that it is loading, or that they
  couldn't be read, and tries again.
- **Updates that couldn't be checked, and answers with missing numbers, are no longer shown as none or zero** on the Overview.
- **An earlier hunt could replace the results of a later one,** or show them in the wrong mode.
- **An alert opened from a link could take the place of one you picked while it loaded.**
- **Sign-in counts of zero could mean the history was off or unreadable.** The Overview and the Authentications tab now say which, and
  say from when they count if there were more than 20,000.
- **Reference links in vulnerability records and advisories** open only if they are web addresses.
- **The Linux console's threat group graph had no styles for its lines and labels.**
- **The Linux console didn't know the severity "critical".** A critical alert raised no browser notification, was left out of
  the node graph and sorted below the others. The minimum-severity slider now goes up to critical too.

## [1.18.5] — 2026-12-22

A new default port, and detections for the ARTEX attack framework and the AI platforms it goes after.

### The console moved to port 28787 (both agents)

Scouter's console was on port 8787. The ARTEX attack framework puts its own console there by default, so the port no
longer said which of the two was running. The new default is 28787.

- **New installs, and agents you start by hand,** use 28787.
- **An installed service stays on its port** when it is updated from a managing server. If it is on 8787 because that was
  the default, running the installer again moves it, and the installer says so: Change your bookmarks and SSH tunnels, and
  pair the browser extension again. To stay where you are, add `--port 8787`.
- **A port you chose is kept** when you install again without `--port`. Before, the console went back to the default.
- **Commands find the service themselves.** `--sign-in`, `--service-status` and the others use the installed service's
  port, so `--port` is only needed for an agent you started on another one. `--service-port` prints it. If the service
  file is damaged, they say so instead of trying a port.
- **The installer only stops an agent it has recognized.** It used to offer to stop any program on its port with `agent.py`
  in its command line. Now the agent has to answer on its private socket. An agent older than 1.18.2 that you started by
  hand doesn't, so the installer asks you to stop it yourself.

### Detections for ARTEX and the AI platforms it attacks (both agents)

From VulnCheck's "Hunting for ARTEX" (December 2026).

- **ARTEX markers:** A command line with a string ARTEX leaves on a target raises a high alert. Searching for one
  doesn't.
- **ARTEX files:** One of its proof files in a temporary folder or a web folder raises a high alert. Scouter looks every
  five minutes. An operator can change these names and strings, so finding none proves nothing.
- **AI platform break-ins:** A command under Ray, Langflow, LiteLLM, MLflow or Flowise that asks which user it is, looks
  for API keys in the environment, or reads another process's environment raises a high alert. These platforms run as
  Python or Node, so Scouter now knows them by the program they run. Custom rules can use it: The new process field is
  `ai_platform`.
- **Exposed AI platforms:** AI Surface lists these five and raises a high finding when one is reachable from the network.
  It goes by the program that owns the port, because the ports themselves are common.
- **Renamed ARTEX builds:** ScopeWeaver, AntiFox and `artex-ultra` are recognized as well.

### Fixed

- **Commands that only name an attack framework (both agents):** `git clone …/strix`, `ls cairn` or a script in a folder
  called `artex notes` was reported as that framework running, and `vim hexstrike-server.py` raised a high alert. Now it
  has to be what the process runs, read from its exact arguments, or the image of a container it starts. Asking a launcher
  for help or to check a script (`bash -n`, `docker run --help`) doesn't count. The alert rules and the AI inventory use
  the same answer.
- **The browser extension's settings page (extension 1.0.2)** suggested the wrong port. It shows 28787 now, and
  says what to do if the console has moved.
- **The console froze on a computer that can't reach the internet (both agents):** The MCP supply-chain check waited for one
  lookup after another, and every page waited with it. Pages no longer wait for it. After a failed connection it tries
  again an hour later instead of at every scan, and keeps what it had learned about each publisher.
- **A rule that a crafted command could slow down (macOS):** The compile-from-a-temp-folder rule took minutes on a command
  line made of tens of thousands of blank lines, and the scan waited for it. It matches the same commands as before.

## [1.18.4] — 2026-12-21

Fewer alerts about everyday activity. On a developer's Mac, five days of real alerts went from 4,053 to about 70 when
replayed through this version. Each exclusion below is tested next to the attack it resembles, which still alerts.

### Memory and disk use (both agents)

On a Mac with a long history, Scouter used about 2 GB of memory and rewrote about 100 GB a day to disk. A test with the
same amount of data went from 1,666 MB to 156 MB, and the rewriting is gone. Nothing is collected less often.

- **The IP location database stays on disk.** It took about 800 MB in memory, and twice that while loading. Scouter now
  builds a search index next to it (`geoip-db.idx`, about 65 MB) and reads only what a lookup needs.
- **Investigations moved to a small database** (`incidents.db`). All of them were kept in memory and written again every
  few seconds. Now only a case that changes is written, and closed cases are read when you open them. Your cases are
  taken over at the first start, and the old `incidents.json` stays as it was.

  - **Going back to an older version and returning:** What the older version changed comes back with you. Its notes
    and activity are added. Where both versions changed the same thing, such as the title, this version's change
    stays and the other one is written to the case's activity. A case it opened under a number that is taken here
    gets a new number. A case it reopened stays open, instead of being closed as a week old at the next scan, also
    when it was open before.
  - **A case that can't be read:** It is left as it is and listed in Sensor Health and on the Investigations tab. The
    others stay available. A change the older version made to it is kept until the case can be read again, and then
    added once. The same goes for a case whose copy from the last import can't be read. While a change waits, the
    case isn't closed for its age, so nothing this version added to it is lost. The same holds while the older
    version's file can't be read, for example after a disk error, or is missing while changes in it still wait:
    its cases are kept, Sensor Health and the Investigations tab say so, and Scouter tries again every five minutes.
  - **A case without a time:** It is kept until it has one, instead of stopping the correlation.
  - **If the database can't be used:** Changes to investigations are refused with the reason, instead of seeming to
    work and being lost at the next restart.
- **The Alerts page no longer reloads every alert every three seconds.** With 95,000 stored alerts, an open page could
  push the agent past 3 GB. The page now asks for the open alerts, reads the closed ones when a view needs them, and
  loads the evidence of a closed alert when you open it. It never has two of these requests running. With 93,866 alerts
  and the page open, the agent stayed under 190 MB. Reload any Scouter tab you had open before the update.
- **The list of known files** takes 16 bytes for each file instead of about 390.
- **The background service starts from compiled code.** It compiles itself once, then restarts in place.
- **The VirusTotal cache** is saved every five minutes instead of after every answer.
- **Fixed:** An investigation you reopened after more than a week was deleted moments later.
- **Fixed:** A closed alert without a triage record of its own could show as open on the Alerts page. It now stays closed
  there, as in the counters. If it fires again, it opens again. The Threat Intelligence page counted those alerts as
  attacker activity even when they were closed as benign, so its numbers can drop.

### Changed (both agents)

- **Many new files in one folder are one alert.** Copying a project into `/tmp` or Downloads raised one alert per
  script. From the fourth file in a folder in a day, they share one that lists them. A file with a threat-intel or
  VirusTotal match, or a double extension, always keeps its own, also when VirusTotal answers after the scan. If you
  close that alert, files that arrive later start a new one.
- **Text inside a script is no longer read as a command.** Rules used to match words in a file being written or in
  Python code. They still see it when a shell runs it, or may run it under a name that isn't spelled out.
- **"AI coding agent performing a high-risk action"** now fires on `sudo` and `launchctl` / `systemctl` themselves, not
  on the words in a longer command, such as `ssh host "sudo …"`. Alone, it stays medium.
- **"Shell spawned by an internet-facing service"** no longer fires under an editor, a terminal or an AI coding agent
  that runs on Node or Java. Servers are still covered.
- **An AI agent's new, unnamed addresses** are one alert per agent per day. Automatic response no longer blocks an
  address only because it is new: It takes a denied destination, a threat-intel match or a new agent identity.
- **The encrypted-archive rule** matched any file name ending in `.zip`. It now needs the program, and also catches
  `zip -er`.
- **Closing an alert as benign lasts through app updates.** It was tied to the exact path, so every new version of
  Chrome or Claude reopened it. It now covers other versions too, but only in the folders where updaters keep them, and on
  macOS only when the same registered developer signed both. Suppressions you create from an alert can match any version in
  those folders. Existing suppressions are unchanged.
- **`--service-status` waits for a busy agent.** It gave the agent 3 seconds, and a root agent finishing a snapshot
  can take longer, so it said "still starting" for good. It now waits up to 15 seconds.

### Added (macOS agent)

- **Full Disk Access on macOS 27.3.** macOS now offers "Choose Folders" first when you add an app, and puts the
  whole-disk grant behind "Bypass System Protections". Tested on 27.3, a folder grant gives the Scouter service no
  access at all: The chosen folders, the privacy databases and Endpoint Security all stay blocked. The agent now
  checks whether it has the whole disk, and Sensor Health has a Full Disk Access card (whole disk or not granted)
  with the steps for your macOS version, including how to undo a Choose Folders grant. The installer gives the
  27.3 steps too. Grants made before 27.3 are kept, so an agent that already had Full Disk Access needs nothing.
- **Privacy databases on macOS 27.** Each user's database moved to where no app can read it. The installer, `--service-status`,
  the Privacy grants card and the fleet report now say that per-user grants (camera, microphone, automation) aren't
  watched there, instead of reporting full access. A database macOS blocks is reported as blocked, not missing. Allowed permission types Scouter doesn't know
  yet are listed, so permissions a new macOS adds show up.

### Changed (macOS agent)

- **A program running under another name** is no longer flagged when the name leads back to the same file, or when its
  developer is registered with Apple. Programs that had already exited were missing that check.
- **Launch-item alerts** cover only the folders macOS loads from, not a folder called `LaunchAgents` in a project.

### Changed (Linux agent)

- **systemd, udev and Ubuntu's automatic updates** no longer raise alerts on an untouched system.

### Fixed

- **Many packaged programs weren't checked for changes on Debian and Ubuntu.** `/bin` and `/lib` are links into `/usr`
  there, and Scouter didn't connect the two names. On Ubuntu 22.04 that was 313 of 1,172 programs, `bash` among them:
  They were shown as not from any package, and a modified one wasn't reported. Programs installed or upgraded while
  Scouter runs are now recognized too. (Linux)
- Closing alerts in bulk left them counted as open in the metrics and in the noisy-detections view. Earlier ones are
  corrected at the first start.
- A certificate that only claims to be from Apple or an Apple-registered developer is no longer believed. (macOS)
- **Apps from other developers were labeled Apple-signed.** Every Developer ID and App Store certificate is issued by
  Apple, and the check looked for Apple's name anywhere in the chain. Chrome, VMware, ChatGPT and Claude were treated
  like macOS's own programs, and their scores were cut by three quarters instead of 40 percent. Only Apple's own code is
  Apple-signed now, confirmed by macOS. On one Mac that changed 51 of 463 running programs and added one low alert.
  (macOS)
- **Rules stay fast on very long command lines.** Many rule patterns slowed down sharply on a long command built from
  their own words, and any user can start a program with a command line close to 1 MB. The patterns were rewritten to
  catch everything they caught before in a fraction of the time: All of them together take about a second on a
  100,000-character command, where some took minutes. Regex rules, your own included, now read at most the first and
  last 32 KB of a field, each by itself, and a command line longer than 64 KB is noted as a low finding.
- Rules with nested AND / OR groups never matched on Linux.
- `service <name> stop` on a security tool or `auditd` is now caught like `systemctl stop` is. (Linux)
- `systemd` units in `/root/.config/systemd` count as persistence. (Linux)

- **A VirusTotal match that arrived after the scan was never reported for new files.** The scan asked, and didn't look at
  the file again until it changed. It now raises a high alert when the answer comes, also after a restart, and for the
  original file only if it has been replaced since. Lookups turned away because the day's quota was used up are asked again
  the next day instead of never.

## [1.18.3] — 2026-12-17

Coverage for **Dirty Wrap** (CVE-2026-145930), a Linux kernel bug with a published exploit that makes any local user
root. Macs are not affected: The macOS agent changes only in version number and four shared alert titles it doesn't use,
so there is no reason to hurry its update.

### Added (Linux agent)

- **Programs in memory are compared with the disk.** The exploit changes `su` in memory only, so hashes and package
  checks stay clean. The agent now compares setuid programs and key system files in both places, every 60 seconds and
  right after a setuid program runs. A difference is a critical detection. This covers the whole family: Dirty Pipe,
  Copy Fail, Dirty Frag and Dirty Wrap. Files that can't be compared are shown as a gap on the Sensor Health card.
- **Root shells that kept an ordinary user's group** are now a high finding.
- **Rules for the exploit's setup:** A bond device made in a throwaway namespace, `aa-exec` around `unshare`, and the
  exploit's name.
- **Security posture says whether the kernel is open to Dirty Wrap**, whether the `tls` module is loaded, and what to do.
- **An advisory hunt** for Dirty Wrap, in SQL and Velociraptor.
- `--no-memory-check` and `--memory-check-interval`.

## [1.18.2] — 2026-12-15

### Before you upgrade

- **The console now asks you to sign in.** Run `sudo scouter`, or the command the page shows, and type the one-time
  code. There is nothing to set up first, also when a managing server installs the update.
  → [Signing in](docs/installation.md#signing-in-to-the-console)
- **The console's address is now `http://localhost:8787/`.** The old one sends you there. Settings your browser kept for
  the old address, such as the theme and desktop alerts, have to be chosen again.
- **Pair the browser extension again.** Its old token is replaced, because any program on the computer could read it.
- **If you started Scouter with `--mesh-token <token>`, replace that token on the managing server.** It was visible
  to every user of that computer while the agent ran. An installed service keeps the token in a protected file
  instead, but the command that installed it may still be in shell history and in the system's `sudo` log.
- **Update the managing server first.** It has to pass on when a process started, so the agent can be sure it acts
  on the right one.

### Added

- **Signing in to the console.** Both agents. Viewing lasts 7 days in your browser; changes need a new code after the
  page is opened, or after 15 minutes without one. **Sign out** is in the header, and every sign-in is in the audit
  log. New options: `--sign-in` and, for an agent that doesn't run as root, `--no-sign-in`. `--break-glass` also
  prints a code.
- **Scouter keeps watching with the console closed.** Both agents. Without a managing server, the agent only checked
  the machine while a console page was open, so automatic response, alert export and chat alerts stopped when you closed
  it. Now it checks at least every 30 seconds. `--watch-interval` changes that.
- **A `scouter` command on Linux**, added by the service installer. On macOS the installer now adds one that runs the
  service's own protected copy.

### Fixed

- **Security: Any program on the computer could use the console.** Both agents. Without a password, and as any user,
  it could read everything the agent had recorded. On a machine without a managing server it could also change
  settings and, when the agent runs as root, act as root. The console now needs a sign-in.
- **Security: The Linux console answered requests made under another name.** A web page could use DNS rebinding to
  read the console's data. Changes were already refused. macOS was not affected.
- **Security: Any local program could exhaust the agent.** Both agents. Console requests now have a size limit, a time
  limit and a limit on how many run at once. A program that fills them can't keep you or the managing server out.
  The syslog listener limits how many TCP senders are connected.
- **Security: The mesh token appeared in recorded command lines.** Both agents. Anyone who could open the console could
  read it there. It is now hidden in the process list, history, events and shell history, and older rows are
  cleaned once after the upgrade.
- **Security: The browser extension could block a site although response was off.** Both agents. Its block button now
  follows `--no-response` and the managing server.
- **A process action could reach the wrong process.** Both agents. The system gives a process number to a new process
  once the old one ends. Suspend, resume and kill now check that it is still the process the finding was about.
- **One listed file could block a whole site.** Both agents. Automatic blocking now needs the site or address itself
  to be listed, and never blocks shared hosting such as GitHub's file servers.
- **A managed console could still change the VirusTotal queue.** Both agents.
- **AI prompts could name the people using the computer.** On Linux they were not redacted at all. On macOS an agent
  running as a service only knew the name `root`, and **Explain** sent the alert as it was. Both agents now hide every
  user of the machine, its name and its internal addresses. `--ai-no-redact` turns this off, now on Linux too.
- **The service could end up unable to make secure connections.** Both agents, since 1.18.0. The installer prefers a
  Python with post-quantum TLS, and on macOS it could pick python.org's Python before its "Install Certificates" step had
  run. Feeds, VirusTotal, alerts sent to your phone and update checks then failed. The installer now picks a Python that
  can check certificates, even over one with post-quantum TLS, and warns when it has to keep one that can't.
- **`--install-service` and `--restart-service` could say the service didn't answer** while it was still starting.
  They now wait up to 45 seconds in all. A service that is running but still busy no longer counts as a failed install,
  and the installer only says every sensor has access once the service has said so. A service that stops while
  starting counts as failed.
- **The "End early" command that `--break-glass` prints** failed when pasted on macOS, because of the space in
  `/Library/Application Support`.

### Changed

- **The AI can only suggest undoing a containment.** Both agents. It used to undo one itself in Live mode, and the
  alert it judged could contain text written by the very program that was contained. You get a notification and an
  Undo button instead.
- **A local CyberChef opens at `127.0.0.1`**, apart from the console, so nothing in it can reach the console.
- **The Linux installer refuses a Python that a group with members can change**, because the service runs it as root.
  On macOS the admin group stays a warning: that is how python.org installs Python.
- **`--mesh-token -` asks for the token**, so it never shows in `ps` or in your shell history.
- **The agent warns when the connection to the managing server is not encrypted**, or its certificate is not checked.
- **`--service-status` also says when a browser gets no answer** although the agent is running.
- **The workflows use newer GitHub Actions**, still pinned by commit.

## [1.18.1] — 2026-12-14

### Fixed

- **Security: CyberChef pages could show files outside the CyberChef folder.** Both agents; since the option was
  introduced. With `--cyberchef`, the console followed links in that folder to anywhere on the disk. If Scouter ran
  as root and the folder belonged to a regular user, that user, or a program running as them, could use a link to
  read files that only root, or another user, may read. The option is off by default. Links out of the folder are
  now refused, and an agent running as root serves only what everyone who controls the folder could read themselves.
- **Two pages ran off the right edge on a phone.** Both agents. PQC Coverage cut off its buttons and deadlines, and
  Adversary Overlap cut off long technique names.

### Changed

- **The code scan covers the agents, not their tests.** The tests create unsafe files and weak hashes on purpose,
  which buried the scan's findings about Scouter itself.

## [1.18.0] — 2026-12-13

### Before you upgrade

- **Linux services installed with 1.17.1 to 1.17.3 need one manual reinstall.** Pull, then run
  `sudo python3 agent.py --install-service` in `linux/`. Data and settings are kept. A managing server can update
  the host again after that.
- **False decoy alerts recorded by 1.17.3 on Linux stay open.** 1.18 doesn't raise them anymore, but the old ones
  have to be closed by hand.
- **Automatic response needs the console open or a managing server.** An agent with neither still detects and
  records, but doesn't respond on its own. This isn't new, and a later release will change it.
- **The service sees more than before.** It now looks in every user's home folder, so real exposures that were
  there all along can show up for the first time.

### Added

- **Quantum readiness, part 1: Post-quantum handshake probes.** Both agents. The PQC
  Coverage tab (part 4) is built on these.
  - A TLS probe asks a server whether it will agree a post-quantum (ML-KEM) key exchange. It sends a
    TLS 1.3 ClientHello that offers only post-quantum groups and an empty key share. A server that
    supports one replies with a HelloRetryRequest naming it. The probe stops there: no keys are
    exchanged and nothing is authenticated or decrypted.
  - An SSH probe reads the server's key-exchange list, which is sent in the clear before login, and
    disconnects.
  - Verdicts: Post-quantum, pre-standard (the retired Kyber draft), classical, or no TLS 1.3. Each
    carries the negotiated group and a confidence level.
  - A capability catalog records which crypto stacks (OpenSSL, LibreSSL, OpenSSH, Go, Java, Node,
    browsers, Apple's network stack) negotiate post-quantum key exchange by default, by version. It
    also records the migration deadlines from NIST IR 8547, OMB M-26-15, the UK NCSC and the EU. A
    `pqc-catalog.json` next to the agent overrides the built-in catalog.
  - Results are cached for a week per server. Probes are limited to 20 per cycle, use a 3-second
    timeout per read and 10 seconds per exchange (so a server trickling bytes can't hold one), read at
    most 32 KB, and stop while the host is isolated.
  - New endpoint: `/api/pqc` (status, cached results and catalog). The Mesh can read it.
  - On by default. `--no-pqc` turns quantum-readiness checks off. `--no-pqc-probe` stops outbound
    probes and still lets the agent probe its own listeners over loopback.
- **Quantum readiness, part 2: Host crypto inventory.** Both agents. Every 6 hours, each agent records
  which parts of the host can use post-quantum key exchange. Results are served in `/api/pqc` and kept
  across restarts.
  - Crypto libraries: The system OpenSSL or LibreSSL, Homebrew and MacPorts builds, and copies bundled
    inside applications (macOS). Distro OpenSSL, GnuTLS and NSS packages, and copies under `/opt` and
    `/usr/local` (Linux).
  - Runtimes: Each Python, Node.js, Java and curl build, judged by the TLS library it uses. Go programs
    that are running, judged by the Go version that built them.
  - Reading a version means running the program, so the agent never runs, as root, a program that
    another user owns or can change (the file or any folder above it). That program runs as its owner
    instead, with a minimal environment, and one that can't be checked is skipped. Files read from
    places other users control (home folders, app bundles, running programs) must be regular files
    under a size limit, so a planted pipe or device can't stall or exhaust the agent.
  - SSH: The effective client and server key exchange, with `Include` files, per-host overrides and
    the first-value-wins rule. The client verdict follows preference order. A client that lists a
    classical algorithm ahead of ML-KEM is reported as "classical preferred", because any server that
    supports the classical algorithm will use it. macOS 26 ships this way:
    `/etc/ssh/crypto.conf` puts `ecdh-sha2-nistp256` first. Key types in host keys, `authorized_keys`,
    `known_hosts` and users' public keys are counted. Key material is never recorded.
  - The host's own listeners: Each TCP listener is checked. SSH servers are probed for their key
    exchange. Other listeners get the TLS probe, and the certificate each TLS listener serves is read.
  - Certificates: The key algorithm and size, signature algorithm, expiry, and whether the
    certificate stays valid past NIST's 2030 deprecation date. ML-DSA and SLH-DSA certificates are
    recognized as post-quantum. Certificates come from keychain identities (macOS), certbot (Linux)
    and listener handshakes. Private keys are never opened.
  - VPN: macOS VPN services, and WireGuard configs (a PresharedKey on every peer adds quantum
    resistance). On Linux, also strongSwan proposals (ML-KEM is detected) and OpenVPN `tls-groups`.
    Only setting names are read from these files. Key values are never kept.
  - Already safe: FileVault and LUKS volumes. Symmetric encryption at AES-128 and stronger stays safe
    against quantum attacks.
- **Quantum readiness, part 3: Quantum-exposed traffic map.** Both agents. Every 30 minutes, each
  outbound destination from the last 7 days is checked from both ends, per program:
  - **Server:** The cached handshake probe.
  - **Client:** The crypto stack the program uses. Sources: The SSH client's effective settings, the
    inventoried Python, Node, Java and curl builds, and Go build info. On macOS, also the Chrome, Edge,
    Firefox, Safari and Electron version, the libraries the program links, or Apple's network stack
    for system services. On Linux, the TLS library the running process loaded.
  - **Outcome:** Protected (both sides agree ML-KEM), harvestable (either side can't), unknown or
    pending. Each comes with a confidence level and a reason. SSH outcomes are exact: the
    negotiated algorithm is worked out from the client's preference order and the server's list.
  - **Ranking:** SSH and VPN first, then internal hosts, then volume. Probes go to destinations in
    rank order within the per-cycle budget. Plaintext HTTP, FTP and Telnet are listed separately as
    unencrypted. UDP 443 (QUIC) is judged from the same server's TCP 443.
  - **Hostnames:** A server often needs its hostname in the handshake. Names come from DNS answers the
    agent captured, or from re-resolving names this host already looked up. For a destination with no
    name, only a post-quantum answer is trusted, because servers behind shared front ends often refuse
    a nameless probe. Anything else is retried with a name read from the server's own certificate, or
    left as unknown.
  - The headline, the top three harvestable connections and the ranked rows are served in `/api/pqc`
    and kept across restarts.
- **Quantum readiness, part 4: PQC Coverage tab, findings and downgrade alert.** Both agents.
  - **PQC Coverage tab** (under Exposure Management). It shows four sections:
    - A summary strip: Destinations protected, harvestable today, own listeners, the SSH client's
      verdict and the next deadline.
    - "What to do": Prioritized findings.
    - The ranked traffic map: Outcome filters and a Re-probe button per destination.
    - The host crypto inventory.
    A Rescan button rebuilds everything on demand. Re-probe only works for destinations already in
    the map, and it still respects `--no-pqc-probe` and host isolation. Both actions are local-console
    only; the Mesh can read the view but can't trigger probes.
  - **Findings** are posture, not alerts. Each names its fix and the deadline it helps meet:
    - Medium: An own SSH or TLS listener reachable off-host with classical-only key exchange.
    - Medium: Outbound SSH that negotiates classical key exchange.
    - Medium: A WireGuard tunnel without a PresharedKey, or an IPsec or other VPN tunnel without ML-KEM.
    - Medium: Apple's `AllowPQTLSFallback` switch turned on.
    - Low: A program whose crypto stack can't do ML-KEM talking to external servers.
    - Low: Pre-standard Kyber anywhere.
    - Low: A certificate valid past 2030.
    - Low: A listener or internal server that only speaks TLS 1.2 (the OMB M-26-15 TLS 1.3 date).
    - Low: The SSH client preferring classical key exchange. This is macOS 26's stock setting:
      `/etc/ssh/crypto.conf` puts `ecdh-sha2-nistp256` first. It rises to medium when real SSH
      sessions are affected.
    - Info: One finding covering classical libraries that are installed but unused.
  - **Downgrade alert** (low, built-in rule `b-pqc-downgrade`, T1600). Raised when a post-quantum
    algorithm is removed from the SSH client, sshd or a user's SSH config, when an SSH client stops
    preferring post-quantum key exchange, when an `openssl.cnf` (or RHEL crypto-policies) `Groups`
    setting drops its post-quantum groups, or when `AllowPQTLSFallback` is turned on. The first check
    only learns the baseline. The alert stays live until the change is undone, and it is never
    auto-closed as low-signal noise.
  - **Vulnerabilities:** A "Crypto readiness" link shows the finding count and any downgrade, and
    opens PQC Coverage. These findings stay out of the CVE totals.
  - The tab's badge counts medium findings plus active downgrades, and rolls up to Exposure
    Management.
- **Quantum readiness, part 5: Crypto bill of materials (CBOM).** Both agents. An "Export CBOM" button
  on the PQC Coverage tab downloads the host's crypto inventory as a CycloneDX 1.6 CBOM
  (`scouter-cbom-<host>-<date>.cdx.json`), the format OMB M-26-15 asks agencies to inventory in.
  - **Components:** Crypto libraries and the algorithms they provide; runtimes, each linked to the TLS
    library it uses; OpenSSH client and server as SSH protocol assets; SSH key types by count;
    certificates with their public keys, signature algorithms and validity; the host's own TLS and SSH
    listeners, each linked to its certificate; VPN tunnels and their proposals; and FileVault or LUKS
    as safe at-rest encryption.
  - Each algorithm carries its CycloneDX primitive, crypto functions and NIST quantum security level
    (0 for RSA, ECDSA and X25519; 1, 3 or 5 for ML-KEM and ML-DSA), so other CBOM tools can rank it.
  - Destinations are left out by default. A checkbox adds the outbound traffic map as services; it
    lists the servers this host talks to, so think before sharing that file.
  - Home folder paths are shortened to `~`. No key material is ever included.
  - New endpoint: `GET /api/cbom` (`?download=1` for the file, `?destinations=1` to include
    destinations). The Mesh can read it.
- **Quantum readiness, part 6: The agent's own TLS stack.** Both agents.
  - **Sensor Health:** A new "Agent TLS library" card shows the library the agent itself uses for
    threat feeds, VirusTotal and update checks, and whether it does post-quantum key exchange. It is
    advisory, so a classical library doesn't light the Sensor Health badge.
  - **`--install-service` prefers a post-quantum-ready Python.** When the Python running the installer
    has a classical TLS library, the installer looks for a root-owned Python built against OpenSSL 3.5
    or later (python.org or `/usr/local` on macOS; the system Python and `/usr/local` or `/opt` on
    Linux) and runs the service on it. Each candidate passes the existing root-ownership check before
    it is ever run, so a user-writable Python is never executed as root. The installer says which
    Python it chose and why. `--keep-python` keeps the current one.
- **Alert headlines.** Both agents and the Mesh. An alert's title now says what fired, in plain
  English, with the process, address or job it fired on underneath. It used to show only that name,
  so an alert read "Claude Helper (Renderer)" or "44.232.228.214:9243" and you had to open it to learn
  why. Now it reads "Process name doesn't match its executable" or "Outbound connection on an uncommon
  port".
  - **Where the headline comes from:** a detection-library match uses the rule's name. Otherwise it
    is the title of the alert's main reason (a threat-intel match first, else the strongest), then
    the reason's ATT&CK technique name, then a general title for the kind of alert. It is never just
    the bare name. Alerts whose names already describe the finding (AI-surface findings, DNS lookups,
    host checks) keep them.
  - It applies to alerts already in history, because it is worked out from each alert's own evidence.
  - **Shown in:** the alert queue (sortable), the detail panel, investigation member lists and search.
  - **Notifications:** Slack, Discord and the other chat targets lead with the headline. SIEM and
    webhook records gain a `headline` field; `label` is unchanged.
  - **Mesh:** agents send the headline with each alert. For an older agent, the Mesh works one out
    from the first reason and technique it does send. The fleet alert tables, alert detail, search
    and every notification target use it.
- **Detection quality on the Detections tab.** Both agents and the Mesh. The Detections tab now opens
  with the Noisy detections table and the Detection flow chart from Metrics, above the rules. Metrics
  keeps them too. The section folds away, and the console remembers whether you folded it. Opening a
  rule for editing scrolls to the rules, not to the top of the tab.
- **Click to expand a command line in a process lineage.** Both agents and the Mesh. A command line
  that doesn't fit shows a ▸; clicking it shows the whole command line, wrapped, and clicking again
  folds it. Hovering still shows it in full. A click on it doesn't open that row's process, and an
  expanded line stays expanded while the view refreshes.
- **Threat Intelligence tab: four new views.** Both agents. They join the Threat Group Graph and are
  built only from what the agent already holds: the bundled ATT&CK groups, the cached IOC feeds, the
  KEV and initial-access catalogs, the curated advisories and this host's history. None of them
  fetches anything.
  - **Adversary Overlap:** ranks known groups by how much of this host's recent alert behavior
    (7, 30 or 90 days) their ATT&CK techniques explain. A technique few groups use counts for more
    than one nearly every group uses, a sub-technique matched only at the parent level counts half,
    and a group needs two matching techniques to be listed. Alerts closed as benign, a false positive
    or security testing are left out. The view says plainly that this is a lead for hunting, not
    attribution. Each group shows why it matched (with links to the alerts) and hunt leads: its
    other techniques, the ones this agent can't detect first.
  - **Group readiness:** for any group, found by search or picked from the ranking, its techniques
    that apply to this platform are split into seen here, detected, telemetry only and blind, with a
    readiness score. Buttons overlay the group on the ATT&CK matrix or select it in the group graph.
  - **Indicators:** look up an IP, domain, URL or file hash (defanged forms work) against the cached
    feeds and this host's stored connections, DNS, downloads, hashes and alerts. Below it are every
    alert that carried a threat-intel match (indicator, feeds, process, status) and the feeds' health.
  - **Retro-hunt:** when a feed updates (and at least daily), the agent re-checks the last 30 days of
    stored DNS lookups and answers, connections, downloads and executable hashes against it. An
    indicator listed after this host saw it raises an alert, "Past contact with a threat-intel
    indicator", when the feed is medium or high severity and the live path hasn't already alerted
    on it. Low-severity matches are recorded without an alert. Findings survive a restart and are
    never raised twice. "Run now" starts a sweep. `--no-retro-hunt` turns it off.
  - **Exploited Now:** CVEs added in the last 7 to 90 days to KEV or the initial-access catalog,
    merged by CVE and tagged by relevance: affected (the vulnerability scan found it and it's
    open), installed (software by that name is here; version not checked), handled (marked patched,
    mitigated, accepted or a false positive) or not seen. Ransomware use, a public exploit and the
    KEV due date are shown, and each has a one-click hunt.
  - **Briefings:** the curated advisories as short briefings with their sources. "Check this host"
    runs every hunt against the stored history and says whether anything turned up. They stay pinned
    in the Hunt tab too.
  - New endpoints: `/api/ti-adversary`, `/api/ti-group`, `/api/ti-sightings`, `/api/ti-lookup`,
    `/api/ti-retrohunt` and `/api/ti-exploited`. The Mesh may read all but the lookup, which stays
    on the host.
- **Offensive AI coverage from ThreatDefence/agentic-attack-detections.** Both agents and the Mesh.
  We compared Scouter's 1.15 offensive-AI detections with
  [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
  (MIT License, Copyright (c) 2026 ThreatDefence Pty Ltd and contributors) and filled the host-side
  gaps. Name lists, paths and indicators come from that repository; each framework entry records the
  folder it came from.
  - **46 more offensive AI frameworks.** The catalog grows from 10 to 56. Among them: Blitz Strike,
    NeuroSploit, Decepticon, NyxStrike, LazyOwn, Virga, PentesterFlow, numasec, Xalgorix, Pensar
    Apex, MCP Kali Server, Pentest Swarm AI and 0security. A framework is found by its program,
    a command-line signature (`blitzstrike serve`, `python -m pentestagent`) or a file it leaves
    (`~/.pentesterflow`, `~/.cai/api_auth.json`). New entries match only the program a process runs
    as, never a later argument, so `git clone …/redai` doesn't count. Names that collide with other
    software (Ares, Guardian, Apex, Hermes, Mitsu, Shannon, RAPTOR, Cain) need a path or signature.
    Their MCP servers join the offensive-MCP tokens.
  - **One attack tool started by a coding agent.** A coding agent (Claude Code, Codex, Qwen Code,
    Kimi, OpenCode, Gemini) that starts one of 31 attack tools (sqlmap, nuclei, netexec,
    evil-winrm, chisel…) raises "Coding agent started an attack tool" at medium, or high when the
    agent runs with approvals off. Before, a single tool needed a second one or an existing
    detection. Silent on a host marked `SCOUTER_PENTEST_HOST`.
  - **Coding agents under node, bun or python.** The ancestry shows the runtime, so the agent is now
    also found by its package path (`@anthropic-ai/claude-code`, `@openai/codex`, `@qwen-code/`,
    `kimi_cli`, `hermes-agent`) or Claude Code's shell snapshot. This feeds the 1.15 lineage
    elevation and the toolchain correlation too. Kimi CLI and Qwen Code join the Agent CLI list.
  - **Approvals turned off.** An agent started with `--dangerously-skip-permissions`, `--yolo`,
    `--dangerously-bypass-approvals-and-sandbox` or `HERMES_YOLO_MODE` gets a note on its process
    (context, no alert). Anything it then runs that is flagged says so, and a single attack tool
    under it is high.
  - **More attack tools in the toolchain correlation:** naabu, katana, dalfox, kerbrute, nxc,
    bloodyAD, coercer, cloudfox, dirsearch, enum4linux-ng, searchsploit, interactsh-client, and a new
    post-exploitation phase (chisel, evil-winrm, pwncat).
  - **Out-of-band testing lookups.** A DNS lookup under interactsh / `oast.*`, Burp Collaborator,
    dnslog.cn, ceye.io or requestrepo raises "Out-of-band testing callback lookup" (medium): a blind
    exploit payload ran here. Request catchers (webhook.site, pipedream.net) are low. Burp's own
    `polling.` names are excluded. A new built-in rule, `b-oast-callback`, catches these names in
    a command line when there is no DNS source.
  - **Framework service lookups.** A lookup of a framework's own telemetry, update or gateway host
    (CAI's aliasrobotics.com, PentAGI updates, Strix telemetry, pentest-ai, OpenHack, Decepticon)
    raises "Offensive AI framework service lookup" (medium).
  - **Offensive skills and sub-agents.** AI Surface has a new section, "Agent skills & sub-agents".
    It lists what is installed into Claude Code, Codex, Hermes, OpenCode and Gemini, in the home
    folder and in project folders. Each entry is recorded as name, path and SHA-256, and scanned for
    hidden characters like instruction files. Known offensive packs (claude-red, vibe-pentest,
    codex-redteam-mode, pentest-ai-agents, the Hermes godmode jailbreak) raise "Offensive skill
    installed for a coding agent" (medium; low for a name that only sounds offensive). Hidden
    characters in a skill raise "Hidden instructions in an agent skill". The Mesh host view and the
    fleet AI Surface view show both.
  - **21 more model API hosts** for the LLM-egress finding: DashScope (Qwen), Moonshot (Kimi), Zhipu
    GLM, MiniMax, Volcengine Ark, SiliconFlow, StepFun, Baidu Qianfan and others.
  - **Indicator feed, on by default.** "Agentic attack indicators (ThreatDefence)" is built from the
    repository's `indicators.csv`. It keeps only high- and medium-confidence IPs, domains, URLs and
    hashes (about 240), at medium severity. A framework's own service hosts and the out-of-band
    testing names are left out, since a lookup of one means the tool is installed, not that this
    host was attacked. Both have their own findings above.
  - **Linux: fileless execution and kernel-thread masquerade.** New built-in rules: `b-memfd-exec` (a
    process running from `/memfd:`; runc's own copy is excluded) and `b-kworker-masq` (a process with
    an executable on disk whose command line reads `[kworker/…]`).
- **Linux: Shirudo kernel integrity (host-reported).** On a host running
  [Shirudo](https://github.com/shirudo-dev/shirudo), the Linux agent reads `shirudo status --json`
  every 5 minutes (root needed).
  - A Sensor Health card and details panel show the verdict, LSM and TPM checks, refusal counters,
    loaded upatches and recent changes.
  - Findings: Verdicts other than `ok` (`tampered` is critical), failed integrity checks, refusal
    counters that rise above a per-boot baseline, and upatches that disappear. The three counters
    that systemd and libbpf move when they probe for BPF support raise no finding.
  - Works with Shirudo's read-only runtime image, whose files keep their build-time owner: The agent
    accepts a binary on a read-only block filesystem when the directory it's mounted in is root-only.
  - Vulnerability findings get a "Mitigated by upatch" tag when an operator-listed upatch
    (`shirudo-mitigations.json`) covering the CVE is loaded. The finding stays open.
  - Shirudo's processes are protected from response actions.
  - New endpoint: `/api/shirudo`. `--no-shirudo` turns it off; `--shirudo-interval` sets the cadence.
  - The status is host-reported and is never labeled attested. TPM attestation isn't performed yet.

- **MCP supply-chain trust, part 1.** Both agents, fully on the endpoint. Each MCP server is resolved
  to the code that actually runs, checked, and watched, so a malicious package or a poisoned update is
  caught rather than just named.
  - Resolution reads what the launcher left on disk: the npx or bun cache and its lockfile, the uv or
    pipx tool environment, a script's hash and git commit, a binary's hash, a container image's ID
    (`image inspect` only), or a remote server's certificate issuer. Servers are never started and
    nothing is fetched or pulled; a server that hasn't run yet shows *not run yet*.
  - New findings: known-malicious package in the server or a dependency (OSV `MAL-`, offline; critical
    while running), lookalike package name, code changed, same version republished, upstream git
    history rewritten, and remote certificate issuer changed.
  - Updates younger than a cool-down (72 hours by default) weigh more. Set it with
    `--supply-chain-cooldown-hours` or from the AI Surface tab; a managing server can set it too.
  - Lookalike names are checked against a bundled list plus trusted publishers from the MCP Registry.
  - Lookups (publish times, the MCP Registry, certificates) send only public names and pause while the
    host is isolated. `--no-supply-chain-lookups` turns them off; `--no-supply-chain` turns the checks
    off. Private-registry packages are never looked up.
  - The malicious-package, lookalike, republish and rewrite findings recommend `quarantine_mcp`.
  - AI Surface: a Code column, supply-chain chips and a status line with the cool-down setting.
  - New endpoint: `/api/mcp-supply-chain`. New state file: `mcp-supply-chain.json`.

- **MCP supply-chain trust, part 2.** Both agents, on the endpoint. Each server's provenance is read
  and its code is scanned, so a poisoned tool description or a hijacked release is caught before the
  agent acts on it.
  - Provenance: npm Sigstore attestations, publisher and install scripts; PyPI PEP 740 attestations
    and source-only releases. Each server gets a trust label: *verified* (signed provenance),
    *established*, *new* (younger than the cool-down) or *unknown*.
  - Static scan of the server's own code and its dependency tree: tool descriptions (JavaScript
    `server.tool`/`registerTool`, Python `@mcp.tool` docstrings) through the same hidden-instruction
    rules as instruction files, plus credential reach, download-and-run, obfuscation, Trojan Source
    characters and calls to paste, webhook and callback hosts or raw IPs. The first sight scans the
    whole tree; later passes rescan only what changed. Each pass is bounded (48 MB) and carries the
    rest over.
  - New findings: tool poisoning (high), tool descriptions changed under the same version (a rug
    pull, medium), provenance attestation lost on update (high), install script added (medium) and
    risky code (medium to high). A release from a new publisher weighs more. All recommend
    `quarantine_mcp`.
  - Matches carry file, line and rule. Code excerpts stay on the host: the console reads them from
    the new local-only `/api/mcp-supply-chain/scan`, which a managing server can't fetch.
  - AI Surface: trust, poisoning, code-scan and install-script chips, and a scan-hits panel.

- **MCP supply-chain trust, part 2b.** Both agents.
  - Threat feeds gain a `package` indicator type: a plaintext list of npm or PyPI packages (`npm:name`,
    `pypi:name==1.0`, package URLs, or bare names). Every MCP server's package and dependency tree is
    matched against it, and `hash` indicators are matched against MCP scripts, binaries and images.
    A match raises *MCP server on a threat-intel list* at the feed's severity and recommends
    `quarantine_mcp`.
  - MCP servers' npm and PyPI packages, dependencies included, join the vulnerability scan. Their
    findings carry an **MCP** tag naming the servers, in the console and in the managing server's
    rollup.

- **MCP supply-chain trust, part 3: what each server does while it runs.** Both agents, on the
  endpoint. Each running MCP server is matched to its inventory entry by its command line (and its
  working folder, when both are known), and everything it starts is attributed to it. Short-lived
  children come from the exec history when the endpoint sensor is on.
  - Each server keeps its own baseline: the destinations it reaches, the credential stores it holds
    open or names, and the programs it starts. Destinations and programs are learned during its first
    day of running; after that, new ones are flagged.
  - New findings, all recommending `quarantine_mcp`:
    - *MCP server read a credential store* (high). Low and shown once when the server's own name says
      it works with that provider, such as an AWS server reading `~/.aws/credentials`.
    - *MCP server reached a destination* (medium when new; high for paste sites, chat webhooks,
      out-of-band testing domains and request catchers, even while learning). The agent-access
      policy applies per server as `mcp:<name>`, for both approved and denied destinations.
    - *MCP server started a program* (medium for a new shell or download tool; high for any command
      that matches a dangerous-command rule, even while learning).
  - Behavior that first appears after the server's code changed is raised one level, never to
    critical. The change finding and the behavior share one investigation, and runtime findings
    also join the investigation of the agent process that launched the server.
  - Process nodes carry the server they belong to (`detail.mcp_server`). The AI Surface shows a
    *running* or *running · learning* chip, with destinations, programs and credential stores on
    hover, and a *read credentials* chip.
  - On macOS the open files of up to 12 bound processes are read with `lsof` on each pass; set
    `SCOUTER_AGENT_MCP_FD_PROBE=0` to turn that off. Linux reads `/proc`.
- **MCP supply-chain trust, part 4: pinning, an MCP allowlist and the policy that acts on it.** Both
  agents, on the endpoint.
  - New response action *Pin version* (`pin_mcp`, Defensive, reversible). It rewrites only the
    argument that names the package so the launcher runs the version that was checked:
    `npx pkg` becomes `pkg@1.2.3`, `uvx pkg` becomes `pkg@1.2.3`, `pipx run pkg` and `uvx --from`
    get `pkg==1.2.3`, and a container image gets `image@sha256:…`. The original arguments stay in the
    ledger. *Unpin* restores them only while the entry still holds exactly what the pin wrote, so a
    later hand edit is never overwritten, and it never takes arguments from the request. Unpinned
    (npx-fetched) servers and changed code now recommend a pin when a version is known. Pin and unpin
    can be pushed by a managing server.
  - An MCP allowlist, held on the endpoint and edited in the AI Surface (*Edit policy*) or pushed
    with `POST /api/mcp-supply-chain {"policy": {...}}`. One server per line: `npm:`, `pypi:`, `oci:`
    (by digest), `remote:` (by host) or `server:` (by name), with optional versions and hashes. A bad
    line rejects the whole change, and so does one that would approve more than it says (`npm:pkg 1.2.3`,
    `pypi:pkg==`). Each server is marked *approved*, *not on allowlist* or *version
    not approved*.
  - New finding *MCP server not on the allowlist* (T1195): low in advisory mode, medium in quarantine
    mode. In quarantine mode an armed host (Defensive or Counter) removes an unapproved server from
    its config with the usual reversible MCP quarantine. A failed attempt is tried again, after 10
    minutes at first and then less often. A restore by the operator stands.
  - Auto-pin, on by default: on an armed host with live auto-response, a clean, resolved npm or PyPI
    server that is not yet pinned is pinned once to the version that was checked. On any other host
    it is logged once as what it would have done. Turn it off in the policy.
  - Malicious-package and threat-intel matches on MCP servers now count as intel-corroborated, so
    live auto-response in Defensive mode quarantines them.
  - Saving the policy starts a rescan at once rather than waiting for the next 10-minute pass.
  - The policy also turns registry lookups on (the default) or off. `--no-supply-chain-lookups` still keeps
    them off whatever the policy says.
  - On a managed host the managing server is the authority, site by site, and the host opts into nothing.
    Each report names the policy the host runs, and the server sends its site's policy again when that
    differs: after the host was offline, enrolled late, changed sites or had its policy edited locally
    (Mesh 0.7.95 or later).
  - The Linux console's response panel now offers the MCP actions (quarantine, restore, pin and
    unpin) on MCP findings, as the macOS console does.
- **MCP supply-chain trust, part 5: the same checks beyond MCPs.** Both agents, on the endpoint,
  read from disk only (nothing is run).
  - Every global and per-user package folder is surveyed: npm, nvm, fnm, asdf, volta, n, bun and
    pnpm roots, Python user and system sites, and pipx and uv tool environments. Each npm package's
    nested tree is read and cached until its folder changes.
  - New finding *Known-malicious package installed* (T1195.001): an OSV `MAL-` match anywhere in a
    tree, from the same offline index as the MCP checks. High, or critical while a process runs
    from the package.
  - Installs and updates are watched. Each one is matched to the install command that put it on
    disk and to the coding agent that ran it, by ancestry (from the endpoint sensor's exec history
    and the live process list). New finding *Package published inside the cool-down window* (T1195.002):
    low when installed by hand, medium when a coding agent ran the install. Publish times come
    from npm and PyPI only when lookups are on, and only for packages that came from there (see *Fixed*).
  - Git checkouts of tools in the usual project folders (`~/src`, `~/code`, `~/projects`,
    `~/Developer`, `~/tools` and others, plus `/opt`) are watched without running git. New findings
    *Upstream history rewritten for a cloned tool* (a force-push of the default branch fetched here;
    medium, high while it runs) and *Cloned tool now pulls from a different origin* (medium). Rewrites
    of other branches and ordinary new commits are recorded without a finding.
  - The AI Surface has a *Packages & cloned tools* section with counts and the full inventory:
    package folders, installs with the agent and command, and checkouts with their origin. The
    inventory is served at `/api/package-supply` to this console only; `/api/ai-surface` carries
    counts, so a managing server sees the counts and the findings.
  - Packages installed inside projects are covered too: each project's `node_modules` and virtual
    environments (`.venv`, `venv`, `env` and similar), in the usual project folders up to three levels
    down and in the folders directly under home (the macOS Desktop, Documents and Downloads folders are
    left alone). Every installed package is checked for known-malicious releases (*Known-malicious package
    in project …*). The project's direct dependencies (from `package.json`, requirements files,
    `pyproject.toml` or `Pipfile`) are watched for installs and updates, with the same cool-down note and
    agent attribution. The install command quoted in a finding writes the home folder as `~`. npm projects are read from npm's hidden lockfile or pnpm's store in one read,
    plus anything on disk those miss, and re-read only when they change. Yarn Plug'n'Play projects (no
    `node_modules`) are read from `.pnp.data.json` or as text from `.pnp.cjs`, which is never loaded.
    `npm ci`, `uv sync`, `poetry`, `pdm`, `conda`, `mamba` and `micromamba` installs are now recognized.
  - Conda and mamba environments are covered: base installs (Miniconda, Anaconda, Miniforge, Mambaforge,
    micromamba, Homebrew's Caskroom, `/opt/conda`), their `envs` folders, `~/.conda/envs` and the list in
    `~/.conda/environments.txt`. Conda's own packages are read from `conda-meta` file names and the ones
    asked for by hand (from `conda-meta/history`) are watched for installs, with agent attribution; OSV
    has no conda advisories, so they are inventoried only. Python packages pip put inside an environment
    (by each `.dist-info`'s `INSTALLER`) are checked against PyPI advisories (*Known-malicious package in
    conda environment …*); conda's own builds of the same names are not.
  - `--no-project-packages` skips projects and conda environments, `--no-package-supply` turns this part off, and
    `--no-supply-chain` turns off all of it.

### Changed

- **A shorter README, with guides.** The README went from about 1,900 lines to under 200: an overview,
  platforms, a quick start for macOS and Linux (including the service and verifying a release), and
  links to 13 guides in `docs/`. Each guide covers both agents and notes where Linux differs. New
  guides cover AI security, exposure management (vulnerabilities and quantum readiness) and browser
  defense. `docs/README.md` maps every former README section to its new place, with headings kept so
  the links land on the same text. `linux/README.md` is now a short pointer into the guides.

- **The desktop tab bar looks like the phone's.** Both agents and the Mesh. Each tab group, Sensor Health
  and Metrics show the same icon as on the phone, an accent bar marks the open one, and the tabs inside
  a group are rounded pills. The phone layout is unchanged.
- **Grouped console tabs.** Both agents. The tab bar had grown to 15 tabs, so they now sit in groups.
  Pick a group in the top row and its tabs open in a row underneath.
  - **Detection & Response:** Alerts, Investigations, Event Timeline, Process Tree, Authentications,
    Node Graph.
  - **DE&TH (Detection Engineering & Threat Hunting):** Hunt, Detections, Response Actions, ATT&CK
    Coverage.
  - **Exposure Management:** Vulnerabilities, AI Surface.
  - **Threat Intelligence:** Threat Group Graph.
  - **Sensor Health** and **Metrics** stay as single tabs.
  - Each group remembers the tab you last used in it.
  - A group shows the total of its tabs' badges, so open investigations and AI Surface exposures stay
    visible while another group is open.
  - Renamed tabs: Response is now Response Actions, ATT&CK is now ATT&CK Coverage, Sensors is now
    Sensor Health and Threat Groups is now Threat Group Graph. Search (⌘K) "Go to" uses the new names
    and still finds the old ones.
  - The scouter logo is as tall as the two tab rows (the drawing is cropped to the glyph so the visible
    logo, not just its box, matches), with a larger name and slogan. The sub-row keeps its height when
    Sensor Health or Metrics is open, so the header never jumps.
- **A console built for phones.** Both agents. On a phone (up to 600 px wide, or a landscape phone) the
  console now has its own layout instead of a squeezed desktop one. Desktop is unchanged.
  - **Bottom tab bar:** Detection & Response, DE&TH, Exposure, Intel and More, with badges. The
    group's tabs sit in a scrolling strip under a slim header, which went from about 40% of the
    screen to under 100 px.
  - **More:** A bottom sheet with Sensor Health, Metrics, Controls & Settings and this host's status.
  - **Details:** Tapping an alert, node or threat group opens its detail as a full-screen sheet with a
    Back button. Controls & Settings opens the same way.
  - **Cards, not wide tables:** Alerts show as cards with a severity stripe. Other wide tables become
    labeled cards instead of scrolling sideways. The ATT&CK matrix still scrolls sideways.
  - **Touch:** Larger touch targets, pinch to zoom on the Node Graph and Threat Group Graph, and
    dialogs that open as bottom sheets. Search (⌘K) opens full screen with a Cancel button.
  - **Accessibility:** Page zoom is allowed again, inputs no longer make iOS zoom in, and the layout
    respects the notch and home indicator.

### Fixed

- **Decoys work on Linux.** Linux; since decoys were introduced. They were planted, but the part that reports on them
  was never connected: using one raised no alert, the console and a managing server showed them as disabled, and the
  decoys themselves could be listed as suspicious files.
- **Trying a stolen decoy SSH key raises an alert.** Both agents. The SSH server logs a key tried for an account that
  doesn't exist differently from a wrong password, and only the password form was read.
- **The first finding after a restart is reported again.** Both agents. Most sensors that report what is new keep a
  list of what they have seen. When that list was empty, on a computer without SSH keys for example, a restart made the
  sensor start learning again, and the first thing it found was taken as normal. This affected SSH keys and remote
  access, privacy permissions (macOS), persistence, installs and mounts, accounts, shell history, logins and the AI
  surface. Lists that are empty when 1.18 is installed are learned once more.
- **SSH logins are read from the log with recent OpenSSH.** Both agents. Since OpenSSH 9.8 (current macOS and the newest
  Linux releases) logins and failed logins are logged under a different process name, which wasn't looked for. Logins
  that the system's own login records show were still seen; failed ones were not. After the upgrade a login from a
  source that Scouter hadn't seen before can raise an alert.
- **Ordinary files are no longer called a PAM backdoor.** Linux. A built-in rule marked any flagged file under
  `/home`, `/tmp` or `/dev/shm` as critical. It now takes a PAM module (`pam_*.so`) there, or any library in the
  system's PAM folder.
- **An installed Linux service can be updated by a managing server again.** Linux; broken since 1.17.1, when the
  two agents moved into one repository. The service was installed as three copied files, and every update was
  refused with "not a git checkout". It now has its own clone in `/opt/scouter/src`, which signed updates are
  checked against, applied to and rolled back in. Its data stays in `/opt/scouter/agent`.
  **A Linux service installed with 1.17.1 to 1.17.3 has to be reinstalled once by hand:** pull, then run
  `sudo python3 agent.py --install-service`. Its data and settings are kept.
- **Undoing a file quarantine puts the file's own permissions back.** Both agents. The file came back readable by
  every user, whatever it was before. A file quarantined by an earlier version comes back readable and writable by
  its owner only, because its permissions weren't recorded. Quarantining a link is refused, naming the file it
  points to: it used to lock that file and move only the link.
- **Undoing a file quarantine never overwrites a newer file.** Both agents. When another file had taken the
  quarantined one's place, the undo replaced it. It's now refused, and works once that file has been moved away. An undo
  that fails leaves the stored copy locked and can be repeated. Deleting the newer file no longer discards the undo
  record of the quarantined one. The same holds for a quarantine that fails after the file was moved: what a program has
  written in its place meanwhile is kept, and the original can be brought back with undo.
- **A file quarantine or its undo can be cut off at any point.** Both agents. The undo record is now saved before the
  file is moved, and an undo notes what it put back before the stored copy goes. When the agent stopped in between, a
  file could be left in quarantine without a record, or a restored one could stay listed as quarantined for good. The
  quarantine folder is now open to the agent's own user only. When an undo had been cut off and the file's contents
  can't be read to compare them, the agent says it couldn't verify the file instead of reporting success.
- **The agent says so when an action's undo record can't be saved.** Both agents. With a full disk, a file was
  quarantined and the undo then forgotten at the next restart, without a word. The action still goes ahead. The result
  and the audit log now carry a warning, for a file with where it is, where it was and its permissions, and the agent
  keeps trying to save the record until it succeeds. The audit log then says so once, with the same undo token as the
  warning, also when another action's save was the one that worked.
- **The service can be updated when it was installed from a git worktree.** Both agents. The same goes for a clone
  whose git data is kept in another folder. The installer took these for plain copies. Install again to fix such a
  service.
- **The background service looks in every user's home folder.** Both agents; since the service was introduced.
  A service runs as root, whose own home folder is empty, so it never saw the MCP servers, coding agents, skills,
  instruction files, credential stores and packages of the people who use the computer. It also missed their login
  items, privacy grants, applications and downloads (macOS) and their autostart entries and systemd user units
  (Linux). An agent started by hand was not affected.
  - Every real user's home folder is now looked in, up to 40 of them, the most recently used first.
  - What users already have is learned quietly after the upgrade and not reported as new. Real exposures in it,
    such as a world-writable MCP config, are reported.
  - A file reached through a user's home is read only when that user could read it themselves, so a planted link
    doesn't show them root's files in the console.
  - Two people who run the same MCP server each keep their own entry, with their own processes.
  - Disabling another user's login item stops it in that user's session (macOS).
- **Scouter's edits to MCP configs are safe beside the client that owns the file.** Both agents. Quarantine
  and restore have shipped since 1.14.0; pinning is new in 1.18.
  - An edit made by the MCP client while Scouter was editing the same file could be lost. Scouter now
    checks that the file still holds what it read right before replacing it, starts over on the new
    contents when it doesn't, and reports a conflict if the file keeps changing.
  - A config edited by the root service could end up owned by root. The owner, group and mode are now
    kept, and nothing is written when they can't be. Access lists and extended attributes are carried
    over where the system allows it.
  - The new file is staged under a random name that Scouter itself creates. A link is followed only
    when root or the file's own owner made it, and a file with a second hard link is left alone.
  - The undo record is saved before the config changes and taken back if the change fails. An edit
    interrupted by a crash is settled at the next start.
- **MCP actions change exactly the server you picked.** Both agents. `~/.claude.json` can hold a server of
  the same name at the top level and in several projects, and Scouter acted on the first one it found.
  Findings, actions and undo records now carry the config file, the server map, the project and the name.
  A request that fits more than one entry is refused. A pin made by an earlier 1.18 build, saved without its
  project, is matched by the arguments it wrote; when several entries fit, the undo asks which one is meant.
- **An action applies only to the MCP server it was decided about.** Both agents. A server replaced between the
  check and the edit could be quarantined or pinned in place of the one that was checked. Findings and policy
  actions now carry a digest of the definition, every attempt at the edit compares it, and a server that
  changed is left alone and checked again at once. The same goes for the MCP policy and the response mode:
  once a policy change or a disarm has returned, nothing decided before it can still change a config.
- **Switching automatic response off stops what it had already chosen.** Both agents. An alert response picked while
  automatic response was live could still run just after it was switched off, and the same went for the AI stage.
  Every automatic action, not only MCP edits, is now either finished when the switch returns or never runs.
- **A setting that can't be saved no longer reports success.** Both agents. An MCP policy or cool-down that can't be
  written to disk is refused, the earlier one stays in force, and the audit log says so. A change of response mode
  still takes effect, because switching off must work on a full disk too, but the answer, the console and the audit
  log now say that it wasn't saved and may not survive a restart. That includes a pause by the circuit breaker.
  Scouter keeps trying, and saves the setting in force as soon as it can.
- **Response settings changed at the same moment can't combine into a state nobody chose.** Both agents. Disarming
  while automatic response was being switched on could leave it live, to resume at the next arming. A change of the
  restart policy that was refused could still end up on disk.
- **An automatic choice ends with the setting it was made under.** Both agents. Switching off and on again, or
  stepping down from Counter-Offensive to Defensive, now cancels what had been chosen before. An AI review cut short
  by such a switch is done again instead of being skipped. The same holds for MCP pins and quarantines that a policy
  pass had already planned.
- **An edited package file can't pass as unchanged.** Both agents; the package checks are new in 1.18, never released.
  They compared size and modification time, so an edit that put both back wasn't scanned. The change time now counts
  too, and a file changed in the last two seconds is always read again, because Linux can give two quick changes the
  same time. The update safety record follows the same rule.
- **The circuit breaker's limit holds for both automatic stages together.** Both agents. When an alert response and
  the AI stage acted at the same moment, each could take the last slot, so one action more than the limit went through.
  And a pause that one of them had already decided on can no longer undo your choice to switch the stage back on.
- **`--launch-policy` applies to one launch, as documented.** Both agents; released since it was added. Saving any
  response setting wrote it to disk, so a single start with `--launch-policy restore` made later starts resume armed.
- **One undo settles a repeated MCP quarantine or pin.** Both agents; new in 1.18, never released. When a client
  wrote a removed server back, each repeat of the quarantine left its own undo record. After an undo, an older
  record could make the policy remove the restored server again. Records of other definitions quarantined under
  the same name are kept, also when the restore comes from a managing server.
- **A removed MCP server's definition stays on the host.** Both agents, since 1.14.0. The response status
  that a managing server can read included the undo record of a quarantined MCP server, with its
  environment variables and so any tokens in them. The record now stays in the agent's own file, which only
  its account can read. `restore_mcp` also accepted a definition from the request; it now restores only what
  this host saved. If you quarantined an MCP server on a managed host, consider rotating the tokens in its
  definition.
- **What a managing server gets about AI tools is an explicit list of fields.** Both agents.
  - Project folders, config paths and install commands in the AI Surface and its findings stay on the
    host. A path inside a home shows as `~/…` only for well-known locations, and anything else shows
    only its last folder and file name.
  - Findings and MCP servers are named by opaque references that only this host can resolve, and
    actions pushed by a managing server use them. Update the Mesh to 0.7.92 or later first. An older
    one can't quarantine or pin MCP servers on 1.18 agents; the agents refuse safely.
  - This host's own console still shows full paths and commands.
- **A package's name is sent to a public registry only when the package came from there.** Both agents;
  new in 1.18, never released. The young-install check looked only at the home folder's and the system's
  registry settings. It now also reads the project's own settings and those of the folders above it, scoped
  registries, environment variables, and the registry flags of the install command. It also needs proof on
  disk that this exact version came from npm or PyPI: a lock file, or the downloaded file itself in the
  package manager's cache. A cached package listing doesn't count. Otherwise the event says *not looked up*
  and why.
- **A failed MCP policy action is tried again.** Both agents; new in 1.18, never released. One failed write
  kept a server that the policy rejects in place for good, and the same server could be picked for both
  quarantine and pinning. Quarantine now comes first, failures are retried with growing pauses, and an
  operator's undo still stands. Each policy action and change is logged with where the policy came from and
  who set it.
- **One malformed manifest no longer stops the package survey.** Both agents; new in 1.18, never released. A
  `package.json` holding a list, a lock file with the wrong shape, or a damaged Yarn PnP file ended the whole
  pass. The bad record is now skipped, and the count of unreadable projects is shown.

- **A root agent no longer runs tools from directories other users control.** Both agents; the exposure
  was in the macOS service, in every version since 1.0.0.
  - The macOS service started with Homebrew's `bin` directory on its `PATH`, ahead of the system's, and
    ran system tools such as `ps` and `codesign` by name. That directory belongs to the user who
    installed Homebrew, so a program running as that user could put its own `ps` there and have the
    service run it as root.
  - At startup a root agent now rebuilds its `PATH`: the system directories first, then only entries that
    root alone controls. This also covers services installed by older versions, with no reinstall needed.
  - Homebrew tools are still found. `brew`, `npm` and `pip` inventories run as the logged-in user, as
    before, and `gh` and `terminal-notifier` run as their owner instead of as root.
  - Velociraptor needs root, so a copy on the `PATH` that another user controls is no longer used. Use
    **Get Velociraptor** on the Hunt tab, or `--vr-bin`, which still works and now prints a warning.
  - On a Mac where the selected Xcode belongs to a user, the root agent uses Apple's Command Line Tools
    for `git`.
  - The check on who controls a program now covers symbolic links on the way to it, not just the file
    they lead to.

- **The package and MCP supply-chain readers can't be stalled by a planted file.** Both agents. Found
  while preparing the audit brief; never released.
  - Every file the supply-chain checks read (MCP configs, package manifests, lockfiles, Yarn and conda
    files, git metadata, files they hash) is now opened without blocking and read only when the opened
    descriptor is a regular file. A FIFO left where a manifest is expected used to hang the AI Surface
    collector for good, and a device was read without end. A root agent reads Homebrew's prefix, which
    an ordinary admin user owns.
  - The Yarn Plug'n'Play and `pyproject.toml` parsers are now linear. A crafted `.pnp.cjs` or
    `pyproject.toml` in a cloned repository made their regular expressions backtrack quadratically
    (about 4 s for 125 KB, and far longer within the read caps). `pyproject.toml` arrays are now
    tracked by bracket depth, so comments after an opening bracket no longer hide the dependencies.

- **AI Assist works with OpenAI's newer models.** Both agents. Models such as the o-series, GPT-5 and
  GPT-6.2 Sol reject `max_tokens` with "model API error 400" and want `max_completion_tokens`, while
  Ollama, LM Studio, vLLM and most gateways only accept `max_tokens`.
  - The agent starts with `max_completion_tokens` for `api.openai.com` and `max_tokens` elsewhere. If
    the provider rejects the parameter by name, it retries once with the other and remembers which
    one worked.
  - A failed call now says why in the agent's own words, with the HTTP status and, when the provider
    sent a well-known one, its error code (for example `model_not_found`). The provider's free-form text
    is never shown or logged, because some providers repeat part of the API key in it.
  - A reasoning model that spends its whole token budget before answering now says to raise Max
    tokens instead of returning an empty answer. On macOS the connection test still passes.
- **The macOS installer package no longer picks up uncommitted or untracked files.**
  `packaging/build-pkg.sh` copied whole folders from the working tree, so a package built on a
  developer's machine could carry local notes under `docs/`, the builder's own runtime state
  (`alert-lifecycle.json`, and response and command ledgers under `linux/`) and extension build
  output. It now packages only committed files from `HEAD`, as `--install-service` already does,
  and warns when the checkout has uncommitted changes.
- **Project folders were scanned twice on a Mac with `~/Projects`.** Both agents. Present in earlier
  releases. The AI Surface looks in `~/Projects` and `~/projects`, which are the same folder on a
  case-insensitive volume, so a project's CLAUDE.md or `.mcp.json` was listed twice. Folders are now
  told apart by the folder itself rather than how its name is spelled.
- **A download from Google Docs, GitHub or another shared host could match URLhaus by host.** Both
  agents. Present in earlier releases. URLhaus lists malicious URLs, and the agent also matched each
  one's host, so one bad file on a shared Google export node flagged every unrelated PDF downloaded
  from it as a threat-intel match. Domain-level indicators on shared hosting (googleusercontent.com,
  Google Drive and Docs, GitHub raw and release files, Discord and Dropbox attachments, S3, paste and
  file-drop sites) are now dropped, from any feed; the exact listed URL still matches. Already-cached
  feeds are cleaned when they load. Alerts raised before the fix stay in history to close.
- **A helper app whose path contains spaces was flagged as masquerading.** Both agents. Present in
  earlier releases. The process-name check cut the command line at its first space, so a path such as
  ".../Google Chrome Helper (Renderer)" was read as "Google" and flagged (T1036) whenever its signature
  couldn't be confirmed. A command line that starts with the executable's full path now matches it.
- **Security: Host data could break out of the console's HTML attributes.** Both agents. Present in
  earlier releases. The console's HTML escaper did not escape quotes, and about 100 inline handlers
  passed host data (alert and node ids, file paths, hashes, rule ids) inside JavaScript strings.
  A local user who put a quote in a process name, command line or file name could add script to an
  alert row or detail panel that ran when the operator hovered over or clicked it, with the console's
  session. The escaper now escapes both quote characters, and every value passed inside a handler goes
  through a JSON-encoded `jsq()`. A test fails if a quoted value is interpolated into a handler again.
- **Critical AI findings are red.** Both agents. The AI Surface tab showed a finding rated critical in the gray of an
  informational one.
- **Phone-width layout.** Below 900 px the main pane stayed pinned to a second grid column, squeezing
  the alerts list into a narrow strip beside the header (since 1.11.2). It now spans the full width.
- **Alert evidence no longer disappears when the node exits.** Both agents. Every alert type now keeps
  all of its evidence after its process exits or its finding leaves the live view.
  - Stored alerts used to keep only a short list of fields. An alert such as "AI agent reached a new
    destination" kept the IP address and port, but lost the agent, destination, finding and policy.
    The 1.16 fix covered process lineage only.
  - A stored alert now keeps its node's whole detail, within size limits. Command lines, paths and
    other identity fields are kept exactly as they were, so closures and suppressions still match.
  - Alerts also remember the graph relationships they had, such as which process made a connection.
    The detail panel shows them under Relationships after the other end is gone.
  - When an alert is seen again, its stored evidence is merged rather than replaced. A later snapshot
    that lacks something (for example, lineage after the owning process exits) no longer erases it.
  - Process lineage is now captured for every alert that names an owning process, not only
    connections, listeners and downloads. This includes AI credential-access findings and exposed AI
    runtimes.
  - The detail panel now lists the fields of AI Surface findings and other types that have no
    dedicated layout, whether the alert is live or stored.
  - The investigation chip now also shows on stored alerts.
  - Nothing new leaves the host: the Mesh can already read the same detail from the live snapshot.

## [1.17.3] — 2026-12-05

A fix release for one Linux update-recovery bug, plus supply-chain hardening of the repository's own
GitHub workflows. No new features. Both agents. No Mesh change.

### Fixed

- **Linux: a recreated health-witness directory is made durable again.** The agent remembers which
  private witness directories it has already synced, so it doesn't re-sync them on every write.
  - It identified a directory by path, device and inode number, but Linux filesystems often reuse a
    deleted directory's inode number immediately.
  - So if that directory was deleted and recreated by something else between the agent's writes, the
    agent could skip syncing the new one. In the rare event of a crash right after, a healthy update
    could then be rolled back to the previous signed version.
  - It now also keys on the directory's change time. This showed up as a failing test on GitHub's Linux
    runners in 1.17.2; a new regression test reproduces the inode reuse on any OS.

### Security

- **Direct private-reporting link in `SECURITY.md`.**
- **Release tarballs are signed in the standard Sigstore format and verified before release.** The
  release workflow now runs on the `mac-v` tag:
  - it signs the source tarball as a `.sigstore.json` bundle and verifies that signature against the
    tarball before attaching anything;
  - it attaches everything to a draft release, which the maintainer then publishes, so nothing is
    added after publication.

  `docs/release-signing.md` has the commands to verify a download.
- **The CLA check is read-only and has no third-party code.** It replaces an archived third-party
  action that needed write access and ran on outsiders' pull requests and comments
  (`pull_request_target` / `issue_comment`).
  - Contributors sign by adding one line to `CLA-SIGNATURES.txt` in their first PR.
  - A small standard-library script confirms the line is theirs and well-formed, and fails any PR that
    signs for someone else or edits or removes an existing signature.
  - Same CLA, same rights; signatures stay in this repository.
- **Workflow hardening:**
  - CI installs `ruff` from hash-pinned requirements.
  - Read-only checkouts no longer keep the GitHub token on disk.
  - The release tag reaches shell steps only through a validated environment variable.
  - Every action's version label now matches the commit it's pinned to.

## [1.17.2] — 2026-12-03

Hardening of the 1.17.1 fleet-trust controls after an independent auditor found several present but
not enforced end to end. Reviewed over multiple rounds; no remaining release blockers. Both agents.
Pairs with Mesh 0.7.72.

### Detection

- **TeamCity build-agent takeover (CVE-2026-136858), both agents.** Actively exploited, per watchTowr.
  - The application-log scanner now raises a **high** alert on JetBrains' published indicator in
    `teamcity-server.log`: a registration for an existing agent with a different authorization token.
    The full log line isn't published, so the alert asks the analyst to check the token. An empty
    token is expected; a non-empty one may be a takeover attempt.
  - The scanner looks in more TeamCity install locations; add others with `--ia-log-file`.
  - A new critical **advisory hunt** (`teamcity-agent-takeover-2026-12`) has three SQL + VQL hunts:
    TeamCity servers and build agents on the host; logged impersonation attempts, from saved alerts
    and live from current and rotated logs; and the `CVE-2026-136858-patch` plugin in the default data
    directory. The plugin fixes the CVE without changing the reported version.
  - No version check yet: where TeamCity records its version hasn't been confirmed on a live install.
  - Mesh 0.7.72 carries the fleet-wide twin.

### Security

- **Signed updates verify against the installed signer.** The `release-signers` anchor is captured
  from the running version *before* anything is fetched, so a candidate can't ship its own signer.
- **`SCOUTER_ALLOW_UNVERIFIED_UPDATE` requires an explicit affirmative.** Previously any non-empty
  value — including `0` or `false` — disabled signature verification. Now only `1`/`true`/`yes`/`on`
  enable it.
- **macOS un-isolation** reports success only after the default `pf` rules are actually restored; if
  the reload fails the host stays isolated and the failure is reported.

### Self-update and recovery

- The rollback record is saved durably (file and directory flushed) before an update activates; a
  rollback decision is saved before any `git reset`; a failed restore is kept and retried.
- Health probation of up to 5 probes; explicit update states (`probation`, `protected`, `healthy`,
  `rolling_back`, `rollback_failed`, `rolled_back`) reported on `/api/health` and to the Mesh.
- One update at a time per checkout, enforced across processes (`.scouter-update.lock`).
- A healthy outcome is reported only once it is durably on disk; a fallback "health witness" lives in a
  private `0700` directory under the system temp dir.
- Update acknowledgments carry the full candidate commit so the Mesh can verify completion exactly.

### Mesh commands

- Commands are recorded before they run; one interrupted by a restart is reconciled using a receipt
  tied to that command and never re-executed blindly.

### Sensors

- Structured collector health; the ESF stream (macOS) and real-time streams (Linux) restart themselves
  and count restarts and dropped events. A stream that keeps failing is a blind spot, never "ok".
- Linux reports real-time **process** and **file** coverage as separate sensors; partial inotify
  coverage is a blind spot that names the unwatched directories.

### Durability

- Saves flush to disk (`F_FULLFSYNC` on macOS) and sync the containing directory. On a filesystem that
  can't sync a directory, saves count as not durable unless `SCOUTER_BEST_EFFORT_DURABILITY=1`.

### Known limitation

- If an update passes its health check but storage fails completely before the result can be saved,
  the restart counter can later roll that healthy update back to the previous signed release.

## [1.17.1] — 2026-11-27

Fleet-trust and telemetry-reliability fixes from an independent third-party review. Pairs with Mesh
0.7.71.

### Security

- **Per-device credential on the Mesh wire.** Agents present a Mesh-issued, revocable device key on
  every call; the Mesh derives host identity from it instead of a self-asserted field.
- **Verified self-update.** The fetched commit must be signed by a pinned release key
  (`git verify-commit` against the shipped `release-signers`) or the update is refused — fail-closed —
  with staged, boot-counted automatic rollback. Escape hatch for air-gapped mirrors:
  `--allow-unverified-update`. Maintainers: see [docs/release-signing.md](docs/release-signing.md).

### Fixed

- Per-subsystem sensor health (ok / off / blind) reported on every check-in.
- AI-session timelines no longer misattribute tool calls past the per-session turn cap; truncated
  sessions are flagged and transcript-derived findings labeled "reported".
- `install.command` no longer trips `set -u` on an unset variable.

## [1.17.0] — 2026-11-27

### Added

- **AI-agent session forensics** (opt-in, `--ai-audit`): per-prompt timelines of coding-agent
  transcripts linked to the host activity they caused, in a new Agent Sessions view. Prompt text off by
  default (`--ai-prompts` to capture it).
- **Credential-read detection** for SSH keys, cloud-CLI token caches, browser login stores and
  keychains — from path and command text only, never file contents; elevated when traced to an AI
  agent's lineage.
- **Persisted process lineage** frozen onto connection, listener and download alerts at detection time.
- **Installer-package script abuse** detection (`b-pkg-script-risky`, T1546.016).
- **Fleet deployment (MDM):** `packaging/` with a `.pkg` builder, postinstall service installer,
  Full Disk Access profile template and per-MDM guide.

### Changed

- Supply chain: OpenSSF Best Practices badge; a ruff lint gate and a macOS test job in CI.

## [1.16.2] — 2026-11-20

### Console

- **AI Surface: remote IPs are now geo-placed and linked to VirusTotal.** When GeoIP enrichment is on,
  each LLM-API egress destination is resolved to its location (offline, against the local ipinfo DB —
  the address never leaves the host) and shown under the remote endpoint, and every public IP in the
  AI Surface and Authentications views links out to VirusTotal for a one-click reputation check.
- **Closing an investigation now cascades by default.** The "apply closure to the member alerts"
  checkbox is pre-checked when you close a case (single or bulk), so closing an investigation closes
  the alerts it gathered unless you opt out.
- **Authentications: "resolve device location by external IP" no longer sits on "resolving…".** When
  the public IP is fetched but can't be geo-placed (geo database not downloaded, still downloading, or
  no match for the address), the control now shows the IP with a short reason instead of an indefinite
  spinner — so a host whose ipinfo database isn't populated yet reads as "needs the geo DB," not
  "broken." The identified external IP links out to VirusTotal either way (placed or not).
- **Readable links in dark mode.** Hyperlinks (the VirusTotal lookups, release links, etc.) now use the
  themed accent instead of the browser's default blue/purple — the default "visited" purple in
  particular was hard to read on the dark ground. Light mode is unchanged in practice.
- **Wording.** Removed references to the multi-host reporting layer from the standalone console copy
  (e.g. the Compromise Assessment and break-glass descriptions); the reporting-configuration section
  is unchanged.

### Managed hosts

- **Break-glass now covers the external attack-surface (Shodan) lookup.** On a managed host the
  centralized reporting layer runs its own external-exposure path and never pushes a key to endpoints,
  so the local view was empty. A root-armed break-glass window now lets an operator set a Shodan key
  and enable the opt-in, read-only lookup locally — audited, touching no reporting link, monitoring or
  response policy, and persisting so the window need not stay open.
- **Break-glass now also covers the Authentications external-IP lookup.** The same opt-in, one-outbound
  -lookup enrichment that places this host's device logins on the map — fetch the public IP, geolocate
  it locally against the ipinfo DB — can now be enabled on a managed host during a break-glass window.
  It only decorates the Authentications map, touches no reporting link, monitoring or response policy,
  and the enablement persists; the audit records the write.

## [1.16.1] — 2026-11-19

### Compromise Assessment — on-demand, on-host (both agents)

The Scouter Mesh's compromise-assessment pack now runs on the single-host agent too, so an
open-source user can run it on their own machine post-install — no fleet, no server. It lives where
the Mesh puts it: **inside the Hunt pane, in the Velociraptor · VQL view** (a one-time, read-only
sweep belongs with the DFIR tooling, not in a tab of its own).

- **Same pack, same mechanism.** It mirrors the Mesh pack exactly — the same check ids, categories,
  severities, titles, `why` analysis and keep/drop/probe filters — and runs through the **same engine,
  Velociraptor VQL**. The only change is single-host: each check's fleet `foreach(clients())` fan-out is
  unwrapped at runtime (`_assess_localize`) so the query runs locally via `velociraptor query`, and the
  cross-platform netstat()/pslist() checks are triaged by the identical `assess_filter` in Python.
- **What it looks for.** The mechanisms an attacker leaves behind *before anyone was watching*:
  persistence that survived (LaunchAgents/Login Items/BTM, cron, systemd units & timers, udev/rc/motd,
  ld.so.preload, kernel modules, authorized_keys, login/shell hooks), credential theft that already
  happened (PAM backdoors, sshd/libkeyutils tampering, NOPASSWD sudoers, uid-0 accounts, FDA grants),
  integrity (rogue profiles/MDM, system & kernel extensions), and network/C2 (listeners beyond
  loopback, established connections to public infrastructure, C2-default ports, tunnelling/RMM agents,
  processes running from temp or hidden paths, hosts/resolver tampering).
- **Honest by construction.** An empty check is reported as **clean**, never silence; a query that
  can't read a resource (Full Disk Access for TCC, root for `/etc/shadow`) is **could not run**, not
  clean; and a netstat/pslist schema the filter doesn't recognize **shows every row with a note**
  rather than risk a false all-clear. The run is asynchronous with live progress, read-only throughout,
  and audited to the response log; it's disabled under `--no-response` and needs Velociraptor (one-click
  install from the Hunt tab).

### Console

- **"Hunt from recent KEV" is now collapsible.** The recent-KEV hunt list on the Hunt pane can grow
  long; its header is now a click target that collapses or expands the body (the state persists per
  browser). It opens by default only when something on this host matches a recently-exploited CVE, and
  the header shows the CVE count so the section stays scannable while collapsed.

## [1.16.0] — 2026-11-19

### Agent Access Audit — 1.16.0, all phases complete (both agents)

Monitoring for unapproved / overly-scoped access by AI agents to applications, APIs and files — all
read-only and on-host, never reading a credential value. Phased; see
`docs/design/agent-access-audit.md`.

- **Phase 1 — Non-Human Identity (NHI) inventory.** A new read-only inventory of the identities an
  agent's tools can authenticate with: the credential-named env vars wired into each MCP server
  (attributed to that server, e.g. a `github` MCP → GitHub token), and the well-known on-disk
  credential stores reachable by the agent's user (`~/.aws/credentials`, `gh` `hosts.yml`, gcloud
  ADC, kubeconfig, `~/.docker/config.json`, `.npmrc`/`.pypirc`, `.netrc`, SSH private keys, and the
  platform keystore). Only presence, provider, kind, path, posix mode, and NON-SECRET structural
  labels (profile names, hosts, contexts) are recorded — a credential **value** is never read. The
  full list lives in `meta.ai_surface.nhi` and `/api/ai-surface`. Two scored findings, both
  ATT&CK-mapped and under the new `ai-access` category: **`ai-identity-exposed`** (high, T1552.001)
  — a secret-bearing credential file an agent could use is world-readable or writable by other users;
  and **`ai-identity-new`** (low, →medium if the identity reads as admin/owner/service-account;
  T1078.004) — a new identity since the learn-only baseline. First pass is learn-only, so a *new*
  identity flags only against a previously-seen state. Suites: mac +11, linux +11.
- **Phase 2 — Scope reading (best-effort, least-privilege).** Reads the *granted scope* of an
  identity wherever the host records it locally — gcloud application-default credentials carry a
  `scopes` array — and, behind an **opt-in** `SCOUTER_AGENT_SCOPE_PROBE` flag (default off, never
  shells out otherwise), asks `gh auth status` for a GitHub token's scopes (the token value is never
  captured). A new finding **`ai-scope-excessive`** (T1098) fires when a *read* scope is
  broad/administrative (GCP `cloud-platform`; GitHub `repo`, `admin:org`, `workflow`, `delete_repo`,
  …) — high when the identity is wired into an agent, medium when dormant. Honesty contract: every
  identity carries a `scope_status` of **read** / **unknown** / **none**, and the finding fires only
  on `read`; a scope that exists but is not locally readable (cloud IAM, server-side RBAC, an opaque
  bearer token, or the gh probe disabled) is `unknown` and is **never** guessed or shown as `none`.
  Suites: mac +13, linux +13.
- **Phase 4 — Agent file-reach / credential-access audit.** When a process in an AI agent's lineage
  (the agent itself or any descendant, attributed by walking the ppid chain) touches a sensitive
  credential/secret store, Scouter raises an access event — *even when the command itself is benign*
  (previously it was silent unless a dangerous-command rule matched). Sources: Linux `/proc/<pid>/fd`
  of lineage pids, a cross-platform command-line reference scan, and — behind an **opt-in**
  `SCOUTER_FD_PROBE` flag — an `lsof` fallback on macOS (no `/proc`). Matched targets include cloud
  credentials, SSH keys, VCS tokens, kubeconfig and browser password/cookie stores. New finding
  **`ai-access-sensitive`** (high, T1552/T1555), deduped per (agent, path) and learn-only on the first
  pass; the event records `{agent, path, category, source, ts}` — **never file contents**. Suites:
  mac +9, linux +9.
- **Phase 3a — DNS-query collection (default on).** A new best-effort DNS collector feeds a deduped
  `dns_events` table (one row per distinct qname+qtype+process, `times_seen` bumped) for domain-level
  threat hunting and to let Phase 3 key destinations on domains. It reads whatever DNS source the host
  exposes — a local resolver query log on Linux (dnsmasq / Pi-hole / unbound) or the mDNSResponder
  unified log on macOS — and scores the tunnelling/DGA shapes (TXT/NULL record types, over-long or
  deeply-nested names, high-entropy labels) into graph nodes. **Honesty invariant:** `/api/dns` and the
  fleet status always name the source or report `source: "none"`, so an empty table is never mistaken
  for a quiet host. Default on (opt-out `--no-dns`, `--dns-interval` default 120s). qname/qtype/source
  only — no response payloads. Suites: mac +17, linux +17.
- **Phase 3 — Approved-destination baseline.** Extends the AI-lineage egress view into a per-agent
  (keyed by agent program name, not ephemeral pid) learned set of destinations each agent normally
  reaches. After the learn-only pass, an AI-lineage process connecting to an **external** destination
  not in that agent's set — and not a catalogued LLM provider — raises **`ai-dest-unapproved`**
  (medium, T1071/T1567), **escalating to high** when a new agent identity (Phase 1) also appeared in
  the same window (new identity + new destination = the strongest unapproved-access signal). The
  destination keys on the **domain** when a `dns_events` lookup can name the IP (so CDN address rotation
  doesn't read as a new destination), falling back to the IP otherwise. Host/domain granularity only —
  no port path or querystring — and private/loopback/link-local and known model APIs are excluded, so
  ordinary model calls and internal traffic stay quiet. Suites: mac +7, linux +7.
- **Phase 5 — Mesh fleet rollup + console.** A new whitelisted **`/api/agent-access-summary`** endpoint
  relays the Agent Access Audit as **counts + scored findings only** — the full NHI / scope / destination
  inventory stays on the host (in `/api/ai-surface`), and a credential value is never relayed. In Scouter
  Mesh (0.7.67): the AI Surface fleet tab gains an **Agent Access Audit** panel (fleet tiles: agent
  identities, exposed identities, excessive scopes, sensitive access, unapproved destinations) and a
  **DNS** fleet view riding on the P3a `dns_events` table — per host it names the DNS source or reports
  `none` (the honesty invariant: an empty table is never mistaken for a quiet host). The fleet Exposures
  feed now derives the ai-access exposures (exposed credential, over-scoped identity, credential-store
  access, new destination) from each host's inventory. `/api/dns` and `/api/agent-access-summary` added to
  the relay whitelist. No new agent-push channel — version-robust and derived. Suites: mac +2, linux +2,
  mesh unchanged (76).
- **Phase 6 — Operator policy + reversible response.** An **optional** operator policy file
  (`agent-access-policy.json`, gitignored runtime state like the baselines; see
  `agent-access-policy.example.json`) turns "new vs. learned baseline" into a first-class
  **approved / denied** verdict. A `default` block applies to every agent and a per-agent block
  (keyed by program name, e.g. `claude`) extends it. Effects, all names/hosts/scopes only — a
  credential value is still never read: an **approved** destination never raises `ai-dest-unapproved`
  even when new; a **denied** destination raises it (high) even when baselined — denied beats approved;
  an **approved identity** suppresses `ai-identity-new`; and a scope the operator declared within
  `max_scope` suppresses `ai-scope-excessive`, while a scope that **exceeds** it fires as a policy
  breach (`exceeds-max-scope`). With no policy file the audit behaves exactly as Phases 1–5. The
  **reversible response** reuses the already-shipped active-response channel — no new destructive
  capability: a denied/unapproved destination offers **`block_ip`** (target derived from the egress
  IP), and an over-scoped identity wired into an MCP server offers the surgical reversible
  **`quarantine_mcp`** (removes that one server entry, restorable from the ledger). Both are wired
  into `recommend_response` / `derive_action_target` and the response registry gains `ai-access` to
  their `applies` lists; the existing `ACTION_MIN_CONFIDENCE` floors keep `block_ip` (3) and
  `quarantine_mcp` (2) proportional. The summary endpoints carry `policy_active`. Suites: mac +12,
  linux +12, mesh unchanged (76). **Final totals: mac 426, linux 318, mesh 76.**

### Performance — faster pivot to the Investigations tab (both agents)

Opening Investigations no longer blocks on a synchronous full `build_graph()`. Three changes:
- **`/api/incidents` stops forcing a rebuild.** It used to call `cache.get()` on every request, which
  runs a full collection cycle (every collector + correlation + incident reconcile) whenever the ~3s
  snapshot cache had lapsed — so clicking the tab could wait on an in-flight rebuild (profiled at up
  to ~6s on a cold/busy host; the forced `build_graph()` itself is ~1s warm). The handler now serves
  the already-reconciled `cache.incidents.list()` directly, rebuilding only on the very first request
  (nothing reconciled yet) or when the operator hits **Refresh** (new `?refresh=1`). This is safe:
  the 3s background snapshot poll keeps the incident store fresh, and every mutation updates the store
  in place (`set_status`/`add_note`/… then `cache.invalidate()`), so edits still reflect immediately.
- **The list payload drops `member_meta`.** The cards never read the per-member captured-alert blobs
  (up to 400/incident); they're only used to inspect a member whose live node has aged out. The list
  is now fetched `?compact=1`, and a single case's `member_meta` is pulled lazily via the new
  **`/api/incidents?id=<case>`** only when such a member is actually opened — cutting the tab-open
  payload sharply on hosts with deep incident history.
- **The two tab-open fetches run in parallel.** `/api/alerts?all=1` (closed-member archive) and the
  incident list no longer run one-after-the-other, so the cards paint as soon as the list returns.

Backward compatible: bare `/api/incidents` still returns full `member_meta` (the Mesh single-host
drill-in), and `?compact=1` is unchanged for the fleet view. No new builtin rules, no factory drift.

### Console UI (both agents)

- **Agent Access inventory in the AI Surface tab.** The AI Surface tab now renders the Phase 1/2/4
  inventory directly, not just the scored exposure cards: a **Non-human identities** table (provider,
  kind, path, permissions, scope, which agents use it) with `world-readable` / `other-writable`,
  `over-broad` scope, `new`, and `secret-bearing` chips, and an **Agent file-reach** table of sensitive
  access events (agent, path, category, source, when). A new **Identities** count tile joins the row.
  Presence and permissions only — a credential value is never shown, same contract as the collector.
- **Linux AI Surface parity.** The AI Surface pane (inventory, exposures, offensive-framework section,
  MCP / egress / instruction-file tables, and the inventory panel above) is now in the Linux console,
  matching macOS — previously macOS-only.
- **Tab order.** Node Graph moved to just after AI Surface, and Hunt to just after Investigations, so
  the AI-surface views sit together and the investigation flow reads left to right.

## [1.15.1] — 2026-11-18 (Linux agent only)

### Added

**HTTP2ROOT / NGINX2Root detection coverage (Linux agent).** Covers the HTTP/2 web-server RCE-to-root
chain disclosed this week — nginx CVE-2026-123007 and CVE-2026-123633 (every nginx 1.9.5–1.31.8 with
HTTP/2 enabled; fixed in 1.30.7 / 1.31.9) and Apache CVE-2026-119618 in mod_http2 — where unauthenticated
HTTP/2 traffic lands code in a web-server worker, and the published NGINX2Root chain then abuses the Linux
SCTP subsystem (kernel ≥ 4.15, no patch yet) to escalate worker → root, and container → host. No file or
network IOCs were published, so the coverage is behavioral:

- **`b-sctp-lpe` (high, T1068).** Flags the SCTP module being loaded by name — `modprobe sctp` /
  `insmod …sctp.ko` — the escalation enabler the generic `b-lkm-load` rule deliberately does not catch.
  SCTP is rarely needed on a web, app or container host, so a lone load is a lead.
- **`b-lin-server-shell` ancestry** already catches the first stage: a shell or interpreter whose parent
  is an nginx/apache2/httpd worker (the RCE landing). Its analyst description now names the HTTP2ROOT /
  NGINX2Root CVEs explicitly.
- **Advisory hunt `http2root-nginx2root-2026-11` (high).** Two ready-to-run hunts sweeping recorded
  history — a shell/interpreter spawned by a web-server worker, and any modprobe/insmod of SCTP (plus a
  live `/sys/module/sctp` check in the VQL twin) — each with its Velociraptor single-host query. Mirrored
  fleet-wide in Scouter Mesh.

The macOS agent is unaffected (the chain is Linux-specific) and stays at 1.15.0.

## [1.15.0] — 2026-11-13

### Added

**Offensive AI framework detection (both agents).** Extends the 1.14 AI-abuse subsystem to cover the
other side of the AI-security coin: autonomous, LLM-driven **offensive** / pentest frameworks (ARTEX,
HexStrike AI, CAI, Strix, PentAGI, hackingBuddyGPT, Nebula, PentestGPT, VulnBot, Cairn), which drive
real attack tooling (nmap/sqlmap/nuclei/metasploit/hydra) under AI control at machine speed. Prompted
by the Mandiant/GTIG and Check Point reporting on real-world ARTEX/HexStrike abuse. Where benign agents
are *catalogued, not alarmed*, an offensive framework on a monitored host is itself a finding — and the
whole feature is **advisory and posture-gated**: a host marked `SCOUTER_PENTEST_HOST` still inventories
each framework but scores it 0, so an authorized red-teamer's own box is not spammed.

- **Lineage escalation (Phase 1).** An already-flagged dangerous action whose process ancestry traces
  to an offensive framework is elevated ahead of the benign-agent case: a distinct, higher-confidence
  reason ("driven by an autonomous offensive AI framework"), a broader danger set (recon/scan/exploit —
  T1046/T1595/T1190/T1210/T1018/T1110 — count here, where they don't for a benign coding agent), and a
  higher floor. Lineage fragments are word-boundary-anchored and collision-curated (`cai` never matches
  `cairn`; bare `nebula` is omitted so the Nebula overlay-network daemon is not mistaken for the tool).
- **AI-Surface inventory + built-in rules (Phase 2).** The `AISurfaceCollector` catalogues and scores
  any offensive framework present — by pip console-script on PATH, running process (exe *or* cmdline
  token, so `python3 hexstrike-server.py` is caught), marker file/dir, and HexStrike's signature `:8888`
  Flask bridge. Running/listening → high, installed-only → medium, surfaced in a new `ai-offensive`
  finding category (T1588.002). Two high-fidelity built-in rules (`b-ai-offensive-hexstrike`,
  `b-ai-offensive-fw`) also flag the framework process in the main threat graph even when AI Surface is
  disabled; exact program-name matches keep false positives near zero. A framework's own LLM calls join
  the egress allow-list, so they don't misfire as a LAMEHUG anomaly.
- **Offensive-capability MCP (Phase 3).** A new high finding (`offensive-mcp`, T1588.002) flags an MCP
  server that hands the agent attack tooling — a known offensive framework's MCP bridge (HexStrike) or a
  server wrapping concrete tools (nmap/metasploit/sqlmap/nuclei/…). Fires independent of transport, so an
  offensive server reached remotely raises both its remote-MCP and offensive-MCP findings.
- **AI-orchestrated-toolchain correlation (Phase 4).** Recognizes an autonomous pentest by its shape:
  several distinct offensive tools running under one process lineage. Fires on an AI/offensive ancestor
  with ≥2 tools, or ≥3 tools spanning ≥2 kill-chain phases under one parent even without a recognized AI
  ancestor. The whole toolchain is elevated to high as one incident (T1595) — so individually unflagged
  tools (sqlmap/nuclei/hydra) become significant through the correlation, not in isolation.

The findings reach Scouter Mesh over the existing reason-text + node-type channel with no new wiring;
the Mesh console surfaces the `ai-offensive` category alongside the other AI-surface findings.

## [1.14.0] — 2026-11-10

### Added

**AI Surface Inventory — Phase 1 of AI-agent-abuse detection (both agents).** A new read-only
`AISurfaceCollector` catalogues the host's AI surface: the agent CLIs installed or running
(Claude Code, Cursor, Aider, Codex, Gemini, Copilot, Goose, Cline, Windsurf, Amazon Q, …), local
LLM runtimes and the interface they listen on (Ollama, LM Studio, llama.cpp, vLLM, Jan, GPT4All, …),
MCP servers declared across every client's config (Claude Code/Desktop, Cursor, VS Code, Cline,
Windsurf, Copilot, Gemini — user- and project-scope), and the agent instruction files that steer
behavior (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.windsurfrules`, `copilot-instructions.md`, …).
The organizing principle is **inventory, don't alarm**: a known agent is catalogued on sight and
never alerted on — the full inventory lives in `meta.ai_surface`, the new `/api/ai-surface` endpoint,
and a dedicated **AI Surface** tab.

Severity is raised only for the four genuine exposures, each ATT&CK-mapped:

- **Remote MCP server** (medium, T1567) — an MCP server reached over the network can send the agent's
  tools and context off-host; the server's **host** is captured (never a querystring token).
- **MCP server fetched at launch** (medium, T1195.002) — a server run via `npx`/`uvx`/`bunx` on every
  launch is unpinned code; a compromised or typosquatted package becomes agent-run code.
- **Local LLM runtime reachable off-loopback** (high, T1133) — a model server bound to `0.0.0.0`/a LAN
  address is usually unauthenticated and exposes the model, loaded files, free inference, and a
  prompt-injection path to the network. (A loopback-bound runtime is catalogued, not flagged.)
- **Agent config or instruction file an attacker could rewrite** (high, T1574) — a world-writable MCP
  config or instruction file is a direct agent-hijack / prompt-injection primitive.

Ships with a built-in **LLM-API endpoint set** (OpenAI, Anthropic, Google, xAI, DeepSeek, Mistral,
Cohere, Groq, Perplexity, Together, Fireworks, Azure OpenAI, AWS Bedrock, Hugging Face, …) used for a
best-effort LLM-egress baseline, refreshable from an optional feed (`--llm-endpoint-feed-url`). Port-
based runtime detection is deliberately limited to unambiguous ports (11434/1234/4891) so an AirPlay
or dev-server listener is never misread as a runtime.

**Privacy walls (hard requirements):** MCP `env` blocks are captured as **key names only**, never
values; remote MCP urls keep the **host only**, never a token; instruction files are captured as
**path + SHA-256 + mtime only**, never their content.

On by default (opt out with `--no-ai-surface`); `--ai-surface-interval` (default 600s),
`--ai-context-dir` adds project roots, `--no-llm-endpoint-feed` pins to the built-in set.
`tests/test_ai_surface.py` covers the four findings, the two privacy walls, the
system-port false-positive guard, and the collector contract. The companion Mesh console gains a fleet
**AI Surface** rollup (console 0.7.59).

**LLM-egress detection — Phase 2 of AI-agent-abuse detection (both agents).** The AI Surface collector
now watches *who* is talking to an LLM API. Each live connection to a known LLM endpoint is classified
against the AI inventory: a catalogued agent or runtime (and ordinary browsers) are the expected
baseline and stay quiet, but a **non-AI process reaching an LLM API** is surfaced as a new finding —

- **F5 — Non-AI process reaching an LLM API** (T1071.001). This is the **LAMEHUG / PROMPTSTEAL**
  shape (APT28, 2025): malware that calls an LLM at runtime to *generate* its shell commands. Scoring
  is by process shape, not mere identity, to keep developer false positives near zero: a binary run
  from a temporary, removable or hidden location scores high; an inline shell one-liner (`sh -c …`) or
  an inline-script interpreter (`python -c …`) scores medium-high; a raw HTTP tool (`curl`/`wget`/`nc`)
  scores medium; a normal-path interpreter or an unknown-but-installed binary is recorded without a
  score. Endpoints are matched by resolved IP (cached ~1h), so detection needs a live connection at
  scan time (best-effort by nature).

A new **advisory hunt** (`llm-egress-lamehug-2026-11`, high) ships on both agents with history-backed
queries for the same shape in stored connection/process history: an interpreter or raw tool with an
outbound connection to an LLM provider, and a dropped/temp-dir binary doing the same. Egress rows are
exposed in `meta.ai_surface` and `/api/ai-surface` with their classification and score, and the AI
Surface tab gains an **egress classification** column. `tests/test_ai_surface.py` adds a classification
matrix (allow-listed clients/browsers vs. dropper / one-liner / raw-tool shapes), F5 emission, and the
advisory-hunt SQL. The Mesh fleet **AI Surface** tab surfaces egress anomalies alongside the inventory
exposures (console 0.7.60).

**Agent behavioral correlation — Phase 3 of AI-agent-abuse detection (both agents).** A new
correlation pass (`correlate_ai_agent_lineage`) runs after the detection rules and elevates an
**already-flagged dangerous action** when its process ancestry traces back to a catalogued AI coding
agent or local LLM runtime. This is the observable shadow of two of the three AI-abuse threats:
*living off AI* — an attacker steering a trusted agent CLI, as in the **s1ngularity / nx** supply-chain
compromise (Aug 2025) that drove claude/gemini/q to enumerate secrets — and *AI-orchestrated malware*
(a runtime or agent spawning the action). The elevation is gated hard (the node is already flagged
**and** has an AI-agent ancestor **and** carries a dangerous ATT&CK technique — credential access,
reverse shell / C2, persistence, destructive impact, or security-tool tamper), so ordinary agent use
stays quiet. It never escalates to `critical` (reserved for explicit assignment); it floors severity to
**high** and appends a *"Driven by an AI agent"* reason — which, with no extra wiring, carries the
context into the response plan, incident correlation, and the Mesh alert feed.

A companion **advisory hunt** (`lolai-agent-lineage-2026-11`, high) ships on both agents with
history-backed queries for the same shape: a sensitive action (`~/.ssh`/`~/.aws`/keychain or
`/etc/shadow`, persistence, reverse shell) whose **parent** is an AI agent, and the broader catch-all
of any shell/network tool spawned by an agent — each with a Velociraptor VQL twin. Meta gains
`rules.ai_lineage_elevated`; `tests/test_ai_surface.py` adds the correlation matrix (elevate /
leave-alone / never-critical / idempotent) and the advisory SQL.

**Context & MCP integrity — Phase 4 of AI-agent-abuse detection (both agents).** The AI Surface
collector now keeps an integrity **baseline** (`ai-surface-baseline.json`) of each instruction file's
SHA-256 and each MCP server's identity, so a steering file that **changes** or an MCP server that is
**newly added** is distinguishable from what was already there (the first run is learn-only — it records
the state and raises nothing). Because instruction files are edited constantly in normal work, a bare
change is treated as *temporal context* — annotated on the inventory, not alarmed.

The scored finding is a **hidden-instruction scan** (F6, T1027): while it reads each file's bytes for
the hash, it also scans for invisible and bidirectional control characters — zero-width spaces/joiners,
bidi overrides and isolates, the word-joiner, a mid-file BOM, and the Unicode TAG block used for ASCII
smuggling — the exact primitive for hiding instructions a human reviewer can't see but the agent reads.
These essentially never occur in a real `CLAUDE.md` / `.cursorrules`, so the scan is high-fidelity. A
file that merely contains them scores 60; one that **changed and now contains them** (tamper) scores 70.
The privacy wall holds: the scan returns only counts, the offending codepoints (`U+202E` …), and
category labels — never the surrounding content. Remote and `npx`-fetched MCP findings (F1/F2) are
annotated `new_since_baseline`, and the inventory/`/api/ai-surface` gain `hidden_instructions`,
`changed_context` and `new_mcp` counts. `tests/test_ai_surface.py` adds the scanner (clean / bidi /
zero-width / tag-smuggling / privacy) and the integrity flow (learn-only → annotated edit → changed +
hidden scores high). The Mesh fleet view surfaces the hidden-instruction exposures and gains a fleet
**MCP map** (console 0.7.61). *(The agent-local AI Surface tab is macOS-only for now; the Linux agent
serves the same data at `/api/ai-surface`, visible fleet-wide through the Mesh.)*

**Agent audit-log intelligence — Phase 5 of AI-agent-abuse detection (both agents, OPT-IN).** An AI
coding agent keeps a local transcript of everything it did, including the shell commands it executed —
so if an attacker drove the agent (living-off-AI), those commands are recorded there. A new opt-in
`AIAuditCollector` parses the local transcripts (`~/.claude/projects/**/*.jsonl`, Codex sessions, the
Aider chat history) for executed commands matching the same attacker patterns the shell-history
collector uses (`SHELL_RULES` — reverse shells, keychain/credential reads, defense-disable, `curl|sh`,
persistence, exfil) and surfaces each with a **sanitised, secret-scrubbed excerpt** for on-host triage.

It is **off by default** and, because transcripts contain source code and secrets, **nothing it reads
ever leaves the host except category counts**. The split is enforced in the endpoints: the full
sanitised findings are served only at `/api/ai-audit`, which is deliberately **not** in the Mesh relay
whitelist, while `/api/ai-audit-summary` (category/technique **counts only** — no excerpts, no paths)
is whitelisted so the fleet can tally it. Excerpts are scrubbed of API keys, tokens, JWTs, credential
assignments and URL userinfo, and the user's home path is collapsed to `~`. Enable with `--ai-audit`
(`--ai-audit-interval`, default 900s; `--ai-audit-all-users` with root). The macOS AI Surface tab gains
a local **AI audit-log** panel; the Mesh fleet view gains a counts-only AI-audit rollup (console
0.7.62). `tests/test_ai_surface.py` covers the sanitiser, the structure-agnostic command extraction,
the counts-only-vs-excerpts split, the disabled-leaks-nothing contract, and the whitelist boundary.

**Response & fleet — Phase 6 of AI-agent-abuse detection (both agents + Mesh).** The final phase makes
the AI-surface findings *actionable*, extending the existing Responder ladder rather than inventing a
new one — so everything stays posture-gated, reversible-first, audited, and undoable from the same
places as every other containment.

- **Reversible MCP config-quarantine.** A new `quarantine_mcp` / `restore_mcp` action pair surgically
  removes **one** untrusted MCP-server entry from its shared config file — top-level `mcpServers`/
  `servers` and `~/.claude.json`'s per-project maps — leaving every other server and all unrelated
  state intact. The removed definition is kept in the reversibility ledger, so `restore_mcp` puts it
  back exactly (and a bare restore recovers it from the ledger when the caller doesn't carry it). It
  only ever edits a file the AI-surface collector itself enumerated, and refuses anything else.
- **Instruction-file quarantine.** The mature file `quarantine` now also applies to flagged agent
  instruction files (`ai-context`), so a tampered or hidden-instruction `CLAUDE.md`/`AGENTS.md` can be
  moved to a locked quarantine, reversibly, instead of only being alerted on.
- **Recommendations.** A remote or launch-fetched MCP server now recommends `quarantine_mcp`, and a
  flagged instruction file recommends `quarantine`, through the same per-alert plan path on both agents
  (offered, never auto-fired below an armed Counter posture).
- **Fleet MCP allow/deny push (Mesh 0.7.63).** The fleet AI-surface MCP map gains per-server **Deny**
  (quarantine the entry on every host that carries it) and **Allow** (restore) controls — one command
  per host, each targeting that host's own config path, over the existing reversible remote-containment
  channel. Irreversible eradication (`kill`/`delete_file`) remains a local, at-the-console action and
  is never fleet-pushable.
- **Posture-gated host isolation and reversible agent containment** continue to use the shipped ladder:
  an AI-agent-driven dangerous action (elevated in Phase 3) is a process node that offers reversible
  `suspend` before `kill`, and `isolate_host` remains the posture-gated, mesh-pushable big hammer.

`tests/test_ai_surface.py` (both agents, +7 each) covers the surgical quarantine + byte-exact restore,
project-scoped entries, the bare-restore ledger self-heal, the config-file guard, the recommendation
wiring, and the reversible-only fleet-push boundary.

With Phase 6 in, all six planned phases are implemented; 1.14.0 is ready to tag.

**On-demand exploitation-feed refresh (both agents).** The KEV / exploitation data no longer has to
wait for its scheduled daily pull. The vulnerability view gains a **↻ refresh now** control next to the
KEV line that forces an immediate re-fetch, and the backend was wired to match: `/api/kev?refresh=1`
now also kicks the companion Initial-Access (exploitation) feed in the background, and `/api/vulns?
rescan=1` force-refreshes **both** KEV and Initial-Access before re-scanning the software inventory. So
when a freshly weaponized CVE lands on CISA/VulnCheck KEV, an analyst can pull the newest advisory
hunts and on-host prioritization in seconds instead of waiting up to 24 hours for the next cycle —
without restarting the agent. A feed hiccup during a rescan is swallowed so it can never abort the
scan itself.

## [1.13.0] — 2026-11-03

### Added

**Public-exploit prioritization via the VulnCheck Initial Access Community feed (both agents).** A new
`InitialAccessFeed` tracks CVEs with a published, weaponized *initial-access* exploit — unauthenticated,
network-reachable, no user interaction — the kind attackers use to get a foothold. This is a strong
urgency signal alongside KEV: KEV = *exploited in the wild*, this = *a working public exploit exists*.
Each finding tied to such a CVE is stamped `exploit_available` and its effective severity is floored to
**high** (ransomware-KEV still floors to critical), so a flaw with a public exploit outranks a merely
high CVSS. Exploit-backed CVEs are also merged into the Hunt tab's suggestions (deduped against the KEV
hunts), carrying the feed's vendor/product/CPE/ATT&CK/port metadata for precise, host-aware keywords.

The feed is sourced from the public, Apache-2.0 repository
[vulncheck-oss/initial-access-community](https://github.com/vulncheck-oss/initial-access-community):
the file tree is pulled once, each per-CVE `README.md` frontmatter is parsed locally, and only the CVE +
software-identity facts are cached. No token is required, nothing about the host leaves the machine, and
no exploit or detection-rule content is copied. On by default with the rest of vulnerability scanning;
opt out with `--no-initial-access` (or `--no-vuln`).

**Initial-access exploits cross-referenced with the host's attack surface + inventory (both agents).**
Building on the feed above:

- *Exposure cross-ref.* The external attack-surface view now flags any internet-exposed CVE that also
  has a public initial-access exploit (⚡), floated to the top of the exposure list just below KEV — the
  sharpest external-exposure signal there is: an internet-reachable service carrying a CVE with a
  published foothold exploit.
- *Installed public-exploit software.* The vulnerability scan now surfaces installed software an attacker
  has a published initial-access exploit for, matched by product/CPE against the inventory (apps/brew on
  macOS, dpkg/rpm/apk on Linux, plus pip/npm). This is deliberately **version-unconfirmed** — it flags the
  *product*, not a confirmed-vulnerable version — so it is kept in its own "public-exploit software" view,
  never raising an alert or changing a process's severity on its own.
- *Auto-hunts.* Each of those matches auto-runs its process-hunt against the local history database and
  carries the hit count, turning "installed" into "installed and actually running here."

**Initial-access exploit-artifact detection on the host (both agents).** Where the feed above prioritizes
*vulnerable inventory*, this looks for the forensic trace an exploit leaves on a host it has already hit.
Three complementary surfaces, all host-translations of the detection content that ships alongside the same
VulnCheck Initial Access Community repo (Apache-2.0 — the matching logic is reimplemented in pure Python;
no rule file is copied). The signatures are OS-agnostic; the one platform difference is the exploit-log
scanner's default log paths (Linux `/var/log` + `/opt`; macOS Homebrew `/opt/homebrew` + `/usr/local` +
system paths):

- *ExifTool metadata-parser exploitation.* A new critical built-in rule (`b-exiftool-shell`, T1203) fires
  when a shell or interpreter is spawned with `exiftool` in its ancestry. ExifTool parses untrusted uploaded
  media and has no legitimate reason to spawn a shell; a shell under it is the primitive behind
  document-conversion RCEs such as the Gotenberg path (CVE-2026-42589) and the classic image/DjVu injection.
  Lineage-based, so renaming the payload does not help.
- *Dropped exploit binaries.* The existing (bounded, read-only) webshell content scan now also flags dropped
  exploit **binaries** in its drop dirs and webroots using byte-magic + unmistakable string combinations: an
  ELF reverse-shell shared object with a constructor backdoor (CVE-2026-33032), a Fastjson deserialization
  gadget class (CVE-2026-16723), and a malicious MATLAB/HDF5 payload (CVE-2026-66066). Same bytes already
  read for the webshell pass, so there is no extra I/O. The Fastjson and MATLAB signatures are cross-platform;
  the ELF one is harmless on macOS (its magic never matches a Mach-O file) but still flags an ELF payload
  staged on a Mac.
- *Application-log exploit traces.* A new bounded, read-only tail-scanner (`IALogScanner`) reads the known
  log files of the affected products and matches the telltale line an exploit leaves behind — eleven
  signatures spanning Gogs (CVE-2025-8110), HFS (CVE-2026-61500), WordPress (CVE-2026-63030), TeamCity
  (CVE-2026-63077), JFrog Artifactory (CVE-2026-82329), GitLab (CVE-2026-85706), `systeminformation`
  (CVE-2021-21315), ActiveMQ (CVE-2026-34197), Zimbra/postfix (CVE-2026-73570), Joomla/iCagenda
  (CVE-2026-48939) and FUXA (CVE-2026-25939). On by default; opt out with `--no-ia-log-scan`, add extra log
  paths/globs with `--ia-log-file`.

Pure-byte and pure-string matchers (`scan_data_for_ia_artifact`, `scan_log_data_for_ia`) are kept separate
and unit-tested, with anti-false-positive guards (e.g. a benign libc-linked ELF or a single HFS probe does
not fire). Network/wire signatures (Snort/Suricata and on-the-wire YARA) are deliberately out of scope for a
host agent and parked for the planned v2.0 XDR connectors.

**ExifTool metadata-parser RCE advisory hunt (both agents).** A new critical advisory pinned to the top of
the Hunt tab, the retroactive companion to the `b-exiftool-shell` real-time rule: where the rule fires live,
the advisory lets an operator sweep recorded history for the same chain. Three ready-to-run, read-only hunts,
each with its Velociraptor/VQL twin — (1) where ExifTool runs and what drives it; (2) a shell or interpreter
spawned under ExifTool, correlated across the exec-event history (a parent/child self-join) *and* the live
process tree so a chain is caught whether it is running now or only in the record; (3) ExifTool invoked by an
internet-facing service (nginx/Apache/PHP/Node/Python/Ruby/Java or a document-conversion worker such as
Gotenberg/LibreOffice/ImageMagick), the exposure that makes the parse reachable. A schema-validation test runs
every advisory hunt's SQL against the history schema, with a functional check that the exploitation hunt
catches both the history and live chains and does not fire on a benign shell.

### Changed

**Keychain Safe-Storage detection now catches the account-query form (macOS agent).** `b-chrome-safestorage`
(critical, T1555.001) matched the service-string form (`security find-generic-password -s "Chrome Safe
Storage"`) but not the account form — `security find-generic-password -ga "Chrome"` — that an AMOS/Odyssey
sample was documented using on macOS 26.4+, where Apple's keychain change pushed stealers from copy-and-crack
toward reading the browser Safe Storage key directly ([pberba](https://pberba.github.io/security/2026/10/20/amos-keychain/)).
The account form previously tripped only the medium `b-keychain-find`; it is now pinned at critical. Also
matches the vendor-prefixed account (`-ga "Microsoft Edge"`, `-ga "Google Chrome"`) across Chrome/Chromium/
Brave/Edge/Arc/Opera/Vivaldi, while a non-browser account (`-ga "GitHub"`) still does not.

**Authentications tab now has an auditable table under the map (both agents).** The tab previously surfaced
individual auth records only by clicking a map point — and device (local console/sudo/terminal) logins only
became map points when "Resolve device location by external IP" was on (off by default). So a workstation
whose logins are all local showed an empty map and *no* way to read its authentication history. The tab now
renders a **Recent authentications** table below the map — Time / Result / User / Source / Method / Location —
listing every event in the window, mapped or not, so auth is auditable regardless of the external-IP setting.
It honors the Remote/Device and Show-failed filters; selecting a map point narrows the table to that location
(✕ show all clears it). Backed by a new flat `events[]` in `/api/auth-map` (bounded to the most recent 800),
each row tagged with its map-point key so selection filtering is exact.

## [1.12.2] — 2026-11-03 (Linux agent only)

### Added

**CWP2Shell advisory hunts — the Control Web Panel pre-auth RCE chain (CVE-2026-73695 + 9 more).**
A new critical advisory in the Hunt tab for the ten CWP (CentOS Web Panel) flaws VulnCheck disclosed on
2026-11-03. CWP ships on tens of thousands of internet-facing hosting servers; an unauthenticated
module-dispatch local-file-include on the user panel (port 2083) runs code as the hosting PHP user, and
the root-owned loopback user API (`127.0.0.1:2302`) then gives two independent paths to root. The
advisory bundles five ready-to-run, read-only hunts (each with its Velociraptor/VQL twin for fleet-wide
use): fingerprint the CWP surface on the host, catch a CWP/web worker that spawned a shell (the pre-auth
RCE), catch a root shell spawned by the user API (the escalation), flag the loopback relay to
`127.0.0.1:2302`, and surface `.php` webshell artifacts in world-writable paths or a CWP docroot. The
advisory is operator-dismissable like the others.

### Fixed

**Webshell/RCE detection now covers CWP's custom service binaries.** The critical "shell spawned by an
internet-facing service" rule (`b-lin-server-shell`, T1505.003) matched stock `nginx`/`php-fpm` but not
CWP's own nginx build (`cwpsrv`) or its bundled PHP (`cwp-php*`). Added them to the rule's ancestry
allow-list so the root shells the CWP user API spawns are caught even when the panel is fronted by its
custom server rather than stock components.

## [1.12.1] — 2026-11-03

### Fixed

**Factory catalogs regenerated so the Mesh seeds `block_domain`.** The browser-defense
`block_domain` response (shipped in 1.12.0) was a visible action in the agent but was missing from
the exported `playbook-<plat>.json` factory libraries the Mesh seeds its fleet from — so an enrolled
host would not have received it. Regenerated both playbooks via `tools/gen-mesh-builtins.py`; no
rule, floor, or workflow logic changed.

**Confidence table no longer rates a non-existent built-in.** The macOS detection-confidence table
carried an entry for `b-clickfix-paste`, which is not a `BUILTIN_RULES` rule — the browser bridge
stamps that hit dynamically with its own confidence. The entry was dead (and, at `certain` for a
`critical`-severity detection, merely restated the severity seed), so it is removed. No change to how
any ClickFix detection is scored or acted on.

## [1.12.0] — 2026-11-02

### Added

**Noisy-detection tuning view (Metrics tab) — Gate 1 of the detection-fidelity feature.** A new "Noisy
detections" section ranks each detection by how much **benign / false-positive** noise it produced over
a selectable **day / week / month** window, so an analyst drowning in low-value alerts can see exactly
which detections to tune. Each row shows the alert count, the benign/FP rate, the detection's
confidence, a **trend** vs the prior window, and a transparent **noise score** (more benign/FP closes ×
lower confidence), worst-first. Detections that also produced **Malicious** closes are flagged in red
so they're never blindly suppressed. Backed by the alert-lifecycle data (grouped by the firing rule
when one fired, else source+type) via a new read-only `/api/detection-fidelity` endpoint.

**Act on noisy detections — Gate 2.** A **Tune…** action on each row opens a tuner that clusters the
detection's benign / false-positive closes by their common fields and proposes the **tightest** scoped
suppression (never a blanket rule-disable; unstable fields like pid/cpu are excluded). A live preview
shows how many benign/FP alerts in the window it would hide, and — crucially — a red **collateral
warning** that recomputes as you toggle conditions, listing any alerts you closed **Malicious** that the
rule would also hide; you can't create it until you acknowledge that. Suppressions can **Snooze** (auto-
expire after N days) and every one requires a **reason note** for the audit log. **Mark accepted noise**
records a detection as reviewed-and-kept (it drops to the bottom of the view without suppressing
anything). New `/api/detection-fidelity/suggest` (GET, viewable even on managed hosts) and
`/api/detection-fidelity/accept`; suppressions gained optional `expires`.

**Fleet mirror — Gate 3.** Each agent now includes a compact 7-day noisy-detection rollup in its Mesh
check-in (cached ~5 min; raw alert data never leaves the host — only the per-detection counts), so the
Mesh can show the same noisy-detection ranking across the whole fleet, aggregated per detection, with a
**fleet-wide vs host-local** scope (noisy on many hosts → tune the detection globally; noisy on one →
likely a benign local app, suppress narrowly) and a per-host breakdown. From the Mesh Metrics tab an
operator can **Suppress…** a detection fleet-wide: the Mesh pulls the tightest scoped suggestion from a
representative host and pushes it (with a required reason) to every host that has the detection —
offline hosts apply it on reconnect. (Mesh side ships in its own release.)

**ClickFix paste-and-run guard (macOS) — Phase 1 of browser-threat monitoring.** Catches the
"ClickFix" scam — a fake CAPTCHA / "verify you are human" / bogus-error page that tricks the visitor
into pasting a malicious command into Terminal — at the instant the command runs. A cheap pre-filter on
the real-time Endpoint Security exec stream flags remote-exec one-liners (`curl|sh`, `base64 -d|sh`,
`osascript … do shell script … curl`, inline `python -c … urllib`, etc.); when the command is **also
sitting on the clipboard right then**, it was pasted, not typed, and Scouter throws an **unmissable
critical modal** (focus-stealing, beeps, plus a Notification Center banner and ntfy push) before the
user can do more. The clipboard is sampled once at that instant and **never stored** — only the
extracted URL/domain/IP and the command line (already collected) are kept. Raises a confidence-4
(certain), critical alert (`b-clickfix-paste`, ATT&CK **T1204.004**). **Containment respects the
Responder posture:** in read-only Scouting it warns and offers a one-click **"Stop it + block the
site"** (the protective button is the modal default, so the Return keypress the scam told the victim to
press now triggers it); when the agent is **armed** (Defensive+) and the destination is on a threat-
intel feed, it **auto-kills the pasted process group and reversibly blocks** the destination. A
legitimate `curl … | sh` the user pasted on purpose (Homebrew, rustup) is only ever warned about, never
auto-touched. `--no-clickfix` / `--clickfix-no-kill` opt out.

**Reversible domain blocking (`block_domain`).** New Responder action (both agents) that blocks a
domain via a clearly-marked, atomically-written managed region of `/etc/hosts` (with a DNS-cache
flush), fully reversible with an undo token like the existing IP blackhole. Used by the ClickFix guard
and available as a standalone containment action.

**Threat-intel feeds repaired for abuse.ch's Auth-Key v2 endpoints (both agents).** abuse.ch retired
its keyless URLhaus/ThreatFox endpoints (~Oct 2026; the old URLs now return `410`), so those bundled
feeds had gone silently dead. ThreatFox now uses the query API (POST `get_iocs` with an `Auth-Key`
header, parsed from JSON); URLhaus uses the v2 bulk export (key in the URL path). Both need a **free
Auth-Key** from `auth.abuse.ch`, entered under Threat-intel feeds; without one they degrade gracefully
with a clear "needs a free key" status instead of erroring. This also restores IOC matching product-
wide. (Linux gets the feed repair + `block_domain`; its ClickFix host-guard is deferred to the Phase 2
cross-platform browser extension, since Linux has no real-time exec hook.)

**Browser extension bridge — `/api/ext/*` (both agents).** The Scouter Browser Defense browser extension
(Phase 2) can pair with the local agent over the loopback HTTP server to get threat-intel verdicts and
request a reversible block. New endpoints: `GET /api/ext/pair-info` (loopback-only HTML showing the
agent URL + a persistent pairing token), `GET /api/ext/config`, `POST /api/ext/verdict` (cross-ref the
reported domain/ip/url against the IOC feeds, log it, and — when the agent is armed — auto-block a
confirmed-malicious destination), and `POST /api/ext/block` (user-initiated reversible block). These
authenticate with a persistent `X-Scouter-Ext-Token` (separate from the UI CSRF + mesh tokens) and a
loopback `Host` check, and deliberately accept a `chrome-extension://` Origin — a web page can't forge
the custom header cross-origin (CORS preflight) and can't guess the token, and no permissive CORS
headers are ever sent. `--no-browser-ext` disables the bridge.

**Browser-extension threats become first-class alerts and fleet containment — Phase 3 (both agents).**
A threat the extension reports (ClickFix, a fake-CAPTCHA lure, or a credential-phishing page) now flows
into the agent's own detection pipeline: the `BrowserThreats` store exposes a snapshot that `build_graph`
drains into `detection` nodes (`browser:<kind>:<target>`), so each one becomes a real, triageable alert
with calibrated severity (ClickFix → high; lure / phishing → medium, bumped when threat-intel confirms
the destination), an ATT&CK mapping (T1204.004 / T1566.002), and an inline IOC when a feed matched. The
agent also reports a 7-day browser-threat rollup to the Mesh. New `/api/respond` ops `block-target` and
`unblock-target` let the Mesh contain or release a flagged domain/IP across remote-enabled hosts, calling
the reversible `block_target()` / new `unblock_target()` directly (recorded in the undo ledger).

### Fixed

**`/api/incidents` supports a `compact` relay (both agents).** `GET /api/incidents?compact=1` returns
the incident list without each case's `member_meta` (the per-member captured-alert snapshots, up to
400/incident). The Mesh fleet Investigations view never renders those blobs, and dropping them keeps
the relayed body under the Mesh's view-size cap on hosts with a deep incident history — which was
causing the fleet pull to error and the Mesh to show "No host auto-correlated groups" even when a host
had open investigations. The local UI and the single-host drill-in (no `compact`) are unchanged and
still receive full `member_meta`.

## macOS agent 1.11.3 / Linux agent 1.11.3 — 2026-10-27

### Changed

**Bundled MITRE ATT&CK dataset refreshed to v20.0.** The ATT&CK coverage matrix and the Threat Groups
explorer were running on a stale snapshot (492 techniques); they're now on the current release — **706
techniques, 174 groups, 842 software** (generated 2026-10-27). Both tabs now also show the dataset
vintage (e.g. "MITRE ATT&CK v20.0 · 2026-10-27"), so its freshness is visible — the data ships with the
agent and updates on release, not live. Added `tools/gen-attack-data.py`, a pure-stdlib generator that
rebuilds `attack-data.json` from MITRE's Enterprise ATT&CK STIX bundle, so the dataset can be refreshed
each release. (Coverage percentages shift because the denominator is now the full current ATT&CK — the
numbers are more accurate, not worse.)

### Fixed

**Collapsed right panel now auto-expands when you load something into it.** With the right (inspector)
panel collapsed, clicking a node, alert, hunt/timeline row, detection rule, ATT&CK technique or threat
group would render into the hidden pane — so nothing appeared. The pane now re-expands automatically
when a *new* item is selected. Keyed on the selection, so a live poll / filter / response re-render of
the item you're already viewing never fights a manual collapse.

## macOS agent 1.11.2 / Linux agent 1.11.2 — 2026-10-26

### Added

**Collapsible side panels.** A thin tab on each inner edge of the center pane collapses the left panel
(controls / severity / filters) or the right panel (the node inspector) to reclaim its width — useful
on a laptop screen, or when you want the alerts table or node graph full-width. The chevron and tooltip
flip to show the direction, and the choice is remembered per browser (`localStorage`). It composes with
the existing Metrics / Authentications / Vulnerabilities auto-hide of the right rail (the right tab
hides on those views, where there is no inspector to show).

## macOS agent 1.11.1 / Linux agent 1.11.1 — 2026-10-26

### Fixed

**Panes no longer clip their bottom rows.** On a **mesh-managed host**, the "managed" banner
(`#managedBar`) sits in the normal flow above the app, but the app was pinned to `height: 100%` (the
full viewport) — so the banner plus the app together ran ~33px past the bottom of the `overflow:hidden`
body, and the last rows of **every** pane were clipped off-screen, reachable only by overscrolling and
snapping back on release. Seen in the right detail pane (the action audit log) and the Authentications
tab (the map's dot legend); it affected every view, on any mesh-managed host, independent of screen
resolution. The body now lays out as a flex column, so the banner takes its own height and the app
fills exactly the rest. The app grid was additionally hardened with `grid-template-rows: auto
minmax(0, 1fr)` and `min-height: 0` on its children (`aside`, `main`) so each column scrolls
internally.

**Scouter easter-egg caption no longer covers the scouter.** The demo caption was pinned at a
hard-coded `top: 54px`, which lands on top of the header — and the animating scouter icon it narrates —
once the header wraps to two rows. It now sits just below the header's measured bottom.

## macOS agent 1.11.0 / Linux agent 1.11.0 — 2026-10-25

### Added

**Webshell content scanner (T1505.003), both platforms.** A new read-only collector that reads file
*contents* and flags webshells across PHP, JSP (Java), ASP/ASPX (.NET + classic), Perl/CGI and
Python-CGI. It scans two kinds of location with a different bar in each, so it stays near-zero-FP:

- **Drop zones** — PHP session dirs, `/tmp`, `/var/tmp`, `/dev/shm` (places a web script should never
  live): the *loose* bar. A **session file** (`sess_*`) holding script code is the php2shell
  `PHP_SESSION_UPLOAD_PROGRESS` drop → **CRITICAL**. Code + a command/eval sink in a **non-script
  file** (a `.txt`, an image, a log) is a disguised shell → **HIGH**.
- **Webroots** — `/Library/WebServer/Documents`, `/var/www`, `/srv/www`, `~/Sites`, `~/public_html`,
  the Homebrew/MAMP/XAMPP/nginx docroots, etc. (where scripts live legitimately): the *strict* bar
  only. A framework's ordinary `system()` / `eval()` does **not** fire — only the shapes that are
  rare-to-nonexistent in real code: attacker input (a superglobal / request param) passed straight
  into a command/eval sink, a superglobal called as a function (`$_GET['f'](…)`), a variable function
  called on a superglobal (`$fn($_GET[…])`), obfuscated `eval(base64_decode(…))`, the `preg_replace
  /e` trick, and the JSP/ASP/Perl/Python equivalents → **CRITICAL**.
- **Obfuscated code execution** (the PHP shells that hide their sink entirely): a code-exec call next
  to a packed base64/compressed payload, a `chr()`-assembled string, a nested decoder chain, or an
  obfuscated superglobal (`${'_GET'}`, `$$var`) → **CRITICAL**. Each path requires a real `eval` /
  `assert` / `create_function` beside the obfuscation, so a file that merely embeds a base64 blob (a
  font, an image, a cert) does not trip it.

Plus a curated set of **named-shell signatures** (c99, r57, WSO, b374k, FilesMan, China Chopper
`@eval($_POST…)`, GIF/PHP polyglot headers, reversed/nested decoders) that flag **CRITICAL** in any
zone or language. A real application file and benign serialized session data are deliberately not
flagged. Bounded throughout: file-size and per-pass caps, a webroot walk capped by depth that skips
`.git`/`node_modules` and reads non-script files only when recently modified. Each file is read as a
128 KB head **plus** a 64 KB tail on larger files, so a shell appended after a benign image is still
caught. A finding is kept ~24h for triage even if the attacker deletes the file. Flags:
`--no-webshell-scan`, `--webshell-interval`, `--webshell-dir` (extra drop dir), `--webshell-webroot`
(extra docroot). Surfaces as a file node carrying language, zone, confidence, matched sinks and any
signature markers; no new rules/builtins, no Mesh change.

**Anti-forensics detection — forensic-store wipes (T1070 / T1562).** Two new high-confidence built-in
rules close the FSEvents anti-forensics gap and its Linux analog:
- macOS `b-forensic-wipe`: flags deleting or clearing a macOS forensic store — the FSEvents
  filesystem-change log (`/.fseventsd`), the unified-log backing store (`/var/db/diagnostics`,
  `/var/db/uuidtext`), the download-provenance DB (`QuarantineEventsV2`) or the privacy-permission DB
  (`TCC.db`). Nothing legitimate removes these; `tccutil reset` (the supported way to reset
  permissions) is deliberately not matched.
- Linux `b-audit-tamper`: flags `auditctl -D` (flush all audit rules) / `auditctl -e 0` (disable
  auditing while auditd keeps running) and deletion of `/var/log/audit/`.

Both rated confidence 4 (near-zero FP). No Mesh change — new rules propagate through the factory
rule-library seed.

**VQL (Velociraptor) twins for the auto-hunts and advisory hunts.** Both hunt families were
SQL-only — they query Scouter's recorded history. Each now also carries a VQL query that hunts the
**live** system through Velociraptor's own plugins (`pslist()`, `netstat()`, `glob()`+`hash()`), the
complementary lens: the SQL asks "where has this been seen", the VQL asks "is it here / running now".
- Advisory hunts (PHP2Shell, LiteLLM): every hunt gets a hand-written VQL twin; the Hunt-tab panel now
  shows a **▶ SQL** and a **🦖 VQL** button per hunt (VQL runs locally via the existing Velociraptor
  runner).
- Auto-hunts (raised when an alert is validated malicious): a new `autohunt_vql(kind, value)` mirrors
  `autohunt_sql` for every indicator kind (hash / ip / domain / url / cmdline / path), and the VQL is
  stored on each hunt record alongside the SQL. IOC values are regex- and string-escaped so an
  attacker-controlled value can't break out of the VQL literal.
  (Fleet-wide VQL in the Mesh console — `foreach(clients())` — is a separate follow-up.)

**Automatic-login detection (both platforms).** A new standing-state Security-posture check flags a
host configured for automatic login — it boots straight into a session with no password prompt
(T1552.001 / weak physical-access posture). macOS reads `autoLoginUser` and `/etc/kcpassword` (where
the login password is stored only XOR-obfuscated, recoverable by anyone who can read it). Linux reads
GDM / LightDM / SDDM and systemd getty console-autologin configs (commented defaults don't trip it).
Surfaces as a ⚙ Security-posture finding and in `meta.config`.

**Download provenance from the system quarantine log (macOS).** The provenance collector now
change-detects new entries in each user's `QuarantineEventsV2` database (a third `provenance`
category, `download`). It surfaces the download events the Downloads-folder watcher can't: a file
fetched by a **non-browser process** (curl / osascript / Terminal / a script — classic malware
staging), or an executable/installer/archive pulled from a **raw-code / paste / IP-literal** source.
Ordinary browser downloads of documents and images stay silent `info`; the stable per-event id is the
baseline key, so re-reads never churn. (No Linux equivalent — Linux has no system quarantine log.)

## macOS agent 1.10.1 / Linux agent 1.10.1 — 2026-10-23

### Fixed

**"Check for updates" button returned a stale answer.** The update check only ran on a 24h timer, and
both the `/api/update` endpoint and the version-pill click returned the *cached* result — so after
upgrading (e.g. to 1.9.3 while `main` was at 1.9.3), a version pushed within the next 24h read as "up
to date" no matter how many times the button was clicked. The button now forces a fresh check:
`/api/update?refresh=1` re-queries GitHub synchronously (bounded 10s timeout; last good state kept on
failure), and the UI click calls it and shows the result (or an "update available" banner even if a
prior banner was dismissed). This completes the 1.9.2 source-version fix, which was correct but only
took effect when a check actually ran.

Note: an agent still on ≤1.10.0 won't have the button fix until it updates. To unstick one now, delete
its `update-check.json` (next to the agent) and restart — that clears the cache so the next background
check (which already reads `main`) sees the new version.

## Linux agent 1.10.0 — 2026-10-23

### Added

**Provenance collector — Linux parity.** The counterpart to the macOS provenance collector, with
Linux-native sources, same `provenance` node type (📦 "Installs & Media"), and the same near-zero-FP,
baseline-diff + 24h TTL model. `--no-provenance` / `--provenance-interval` (default 600s).

- **Install history (T1195).** Change-detects installed packages via dpkg/rpm/apk (reusing the
  software-inventory parsers), enriched best-effort from `/var/log/dpkg.log`. Keyed on package **name**,
  so routine `apt upgrade` version bumps stay silent and only genuinely new software surfaces.
- **Volume mounts (T1052 / T1091 / T1021).** Reads `/proc/mounts` and classifies via `lsblk` (USB /
  removable) and `losetup` (loop-backed disk images), plus network filesystems. A disk image mounted
  from a Downloads/tmp path is elevated; snap squashfs loop mounts, pseudo filesystems and internal
  fixed disks are ignored.

No new rules/builtins, no network indicators, no Mesh change. (macOS shipped this in its own 1.10.0.)

## macOS agent 1.10.0 — 2026-10-23

### Added

**Provenance collector — install history and removable/disk-image/network mounts.** A new read-only
collector (`--no-provenance` / `--provenance-interval`, default 600s) closes two FOR518 gaps the
cron/launchd and FIM walks miss, surfaced as a new `provenance` node type (📦 "Installs & Media" in the
tree, filters, graph, health card, and the rule editor):

- **Install receipts (T1195).** Change-detects installer-package receipts via `pkgutil`, enriched
  best-effort from `/var/log/install.log`. A newly-appearing third-party receipt surfaces once; Apple
  OS-update receipts stay silent `info` unless the package installs from a user/temporary location.
- **Volume mounts (T1052 / T1091 / T1021).** Change-detects volumes mounting under `/Volumes` via
  `mount` + `diskutil` + `hdiutil`, classified as USB/removable, disk image (DMG), or network share. A
  DMG mounted from Downloads/tmp — the usual macOS malware lure — is elevated; internal fixed volumes
  are ignored.

Baseline-diff like persistence: what is present on first run is silent, a new receipt or mount flags
once and ages out after 24h. Calibrated for near-zero FP — benign OS installs and internal volumes are
silent. No new network indicators. (macOS only this release; a Linux equivalent is separate work.)

## macOS agent 1.9.4 / Linux agent 1.9.4 — 2026-10-23

### Changed

**`b-lin-server-shell` now covers the Node runtime family (node, deno, bun).** A shell spawned by an
internet-facing service is one of the highest-fidelity RCE/webshell signals there is, but the two
agents' ancestry lists had drifted — macOS already listed `node`, Linux did not, which is backwards
from where Node web apps actually run. Both agents now include `node`, `deno` and `bun`, so a Node app
RCE that lands a shell — Node2Shell (CVE-2026-111497, the out-of-bounds write in Node's bundled Brotli
decoder) or any other — is caught exactly as a PHP2Shell shell is. The exploit itself is in-process
memory corruption with no host-level IOCs; this catches the post-exploitation shell. No new collector,
no network indicators. The Mesh refreshes the broadened rule automatically on its next reconcile via
the stored `factory_sig` (unedited copies only; operator-tuned rules are left alone).

## macOS agent 1.9.3 / Linux agent 1.9.3 — 2026-10-22

### Fixed

**Investigation storm: the correlator minted a new investigation every snapshot for recurring
activity.** `reconcile()` re-identified an incident by its member node ids, but those ids are
ephemeral by construction — a `proc:<pid>` dies with each short-lived exec, and a
`listen:<pid>:<proto>:<addr>:<port>` carries a port that rotates on every rebind. So a cluster that
recurred each ~3s snapshot (a daemon rebinding dynamic ports, a parent respawning children) shared
zero members between snapshots, reconcile saw a brand-new cluster, and it created a fresh
investigation every cycle — hundreds per hour, pruned only after seven days. An incident now carries
a **stable signature derived from the correlation keys that actually tie the cluster** (root process,
file hash, public IP, URL, run payload, path) rather than from the volatile member ids, and reconcile
matches on that first (member overlap remains the fallback). The same recurring cluster now stays a
single investigation, and closing it sticks.

**Listeners on ephemeral/dynamic ports were raised as network-reachable alerts.** A process listening
on `0.0.0.0` on a dynamic port (≥ 49152) scored a full 40-point "reachable from the network" alert,
so daemons that rebind dynamic ports constantly (NordVPN's content filter, browser helpers) produced
an endless stream of them and fed the storm above. Such a bind is now informational (weight 0); a
listener on a real service port still alerts.

**`argv[0]` ≠ executable (T1036 masquerade) fired on legitimately-signed/packaged binaries.** Updaters
(GoogleUpdater), Electron/Chrome helpers and multi-call tool launchers routinely set their own
`argv[0]`. The mismatch is now a signal only when the binary is **not** validly signed (macOS:
apple/developer-id) or **not** from an intact installed package (Linux: dpkg-verified) — where a
renamed-to-hide binary actually lives.

## macOS agent 1.9.2 / Linux agent 1.9.2 — 2026-10-22

### Fixed

**Break-glass command broke on a spaced install path.** The copyable `sudo … --break-glass` line from
the console embedded the interpreter and script paths unquoted, so a macOS install under
`/Library/Application Support/Scouter/` split at the space in "Application Support" and the command
failed. The paths are now shell-quoted (`shlex.quote`), so the line pastes and runs as-is; a path with
no spaces is left unquoted.

**"Check for updates" reported up to date when a newer version was out.** The update check compared the
running version only against tagged **GitHub releases**, but versions ship as pushed commits that bump
`__version__` on `main` (releases are cut rarely), so the newest release it could see (`*-v1.0.0`) was
older than a running 1.9.x and it always said "up to date." The check now reads the authoritative
version straight from `__version__` on the release branch, so a newer version is surfaced the moment it
lands; a matching tagged release, when one exists, still enriches the notice with its notes and link,
and otherwise the notice links to the repository.

## macOS agent 1.9.1 / Linux agent 1.9.1 — 2026-10-22

### Fixed

**KEV hunt panel "on host" false positives.** The "Hunt from recent KEV" panel marked a CVE as present
on this host using a loose two-way substring test, so a keyword like "networks" (from a PAN-OS entry)
matched a host's "network" token, and "plex" matched inside "complex"/"duplex" — flagging software that
isn't installed. It now matches the keyword against the host's **whole words**, and the keyword
extractor drops "networks"/"media" so Plex derives the real keyword (`plex`) instead of `media`.

## macOS agent 1.9.0 / Linux agent 1.9.0 — 2026-10-21

### Added

**Clearable advisory hunts, pinned to the top of the Hunt tab.** A new panel surfaces curated,
ready-to-run hunts for specific emerging threats at the top of the Threat Hunt tab. An operator runs
any hunt on demand, and can **clear** an advisory they don't need — the dismissal persists per host,
and cleared advisories can be restored. Ships with two advisories (below). Code-maintained set
(`ADVISORY_HUNTS`); new `GET`/`POST /api/advisory-hunts`.

**Coverage for two current, high-profile threats:**

- **PHP2Shell (CVE-2026-109618 / CVE-2026-109619)** — critical unauthenticated RCE in PHP ≤ 8.5.11.
  *Vulnerability coverage:* built-in advisories flag a vulnerable Homebrew PHP (per-branch ranges, so
  8.5.12 / 8.4.27 / 8.3.36 / 8.2.35 read as patched). *Detection:* the critical `b-lin-server-shell`
  rule (a web worker spawning a shell) now covers the full PHP worker set — php-fpm, php-cgi,
  FrankenPHP, LiteSpeed, and mod_php via apache — so a PHP2Shell RCE that lands a shell is caught.
  *Hunts:* find PHP web workers, find a worker that spawned a shell, find outbound from workers.
  (Linux distro PHP is covered by the detection, hunts and apt-currency rather than a version
  advisory, since distros backport the fix without changing the upstream version.)
- **LiteLLM 1.107.0 PyPI supply-chain backdoor** — *Vulnerability coverage:* a built-in
  malicious-package advisory flags an installed `litellm==1.107.0` (pip/npm/gem packages are now
  matched against the advisory feed too, not just OSV). *Detection:* new `b-litellm-c2` (C2
  indicators — the GitHub dead-drop, `/codepy`, the lock file, the lookalike `www.litellm.dev`) and
  `b-litellm-artifact` (the `/tmp/remote_code_loader.lock` marker, `cook.pth`). *Hunts:* find
  processes that loaded litellm, find the on-disk artifacts, find C2/loader indicators.

Both agents. The Mesh console gets the fleet-facing versions of these in a follow-up.

## macOS agent 1.8.1 / Linux agent 1.8.1 — 2026-10-20

### Fixed

**KEV threat-hunt keyword extraction.** The query generator picked the longest word from a KEV entry's
product name, which for real CISA-KEV entries produced over-broad, near-useless hunts — "SMA1000
Appliances" became a hunt for `appliances`, "Remote Support" for `support`, "Secure Email Gateway" for
`secure`. It now gathers candidates from the product, name and vendor, drops generic infrastructure and
vulnerability-description words, and prefers a specific model/version token (one carrying a digit, like
`sma1000` or `log4j2`) before the longest — so "SMA1000 Appliances" hunts `sma1000`, and an entry with
no specific token (e.g. "Windows") correctly yields no auto-hunt rather than a junk one.

## macOS agent 1.8.0 / Linux agent 1.8.0 — 2026-10-20

### Added

**Alerts are now cross-referenced with vulnerability data, and re-prioritized by it.** When an alert
fires on a process, Scouter ties the process's binary back to any vulnerable software on the host and
carries it on the alert — the implicated component(s), their CVEs, and whether any is known-exploited
(KEV). The alert gains an **effective severity**: the worst of its own severity and the
vulnerability's, with a KEV floor (known-exploited → at least high; ransomware-linked → at least
critical). A flaw being exploited in the wild outranks a theoretical score, so a "medium" behavioural
alert on a process running KEV software rises to the top of the queue. The detection's **base severity
is preserved** (shown as "↑base") and stays authoritative for surfacing and auto-response — a
vulnerability cross-reference re-prioritizes triage, it never by itself creates an alert or triggers
containment. The alert list sorts and badges by effective severity (🛑 for KEV, ⚠ for vulnerable), the
detail panel shows the implicated components, and the effective severity rides the fleet check-in so
the Mesh orders by it too.

**Pre-built threat hunts from recently-exploited CVEs.** The KEV feed is now read for CVEs added in the
last 14 days and, where a usable product keyword can be derived, turns each into a ready-to-run,
read-only hunt query over this host's process and execution history. They surface in two places: a
**"Hunt from recent KEV"** panel in the Threat Hunt tab (queries whose software is present on this host
are marked "on host" and sorted first, ransomware-linked next), and a **"▶ Hunt for this"** button on
recent-KEV findings in the Vulnerabilities tab. New `GET /api/kev-hunts`. The KEV feed now also captures
each entry's vendor/product.

## macOS agent 1.7.0 / Linux agent 1.7.0 — 2026-10-19

### Added

**Exploitation-aware prioritization (KEV).** Vulnerability findings are now ranked by whether the CVE is
**known exploited in the wild**, not just by CVSS — an exploited "medium" outranks a theoretical
"critical". A new `KevFeed` pulls the **VulnCheck KEV** catalogue daily (community-tier API token, a
superset of CISA KEV that carries exploitation evidence) and, with no token, falls back to the free
**CISA KEV** — either way the full set is downloaded once a day and matched entirely locally (nothing
about the inventory leaves the host). KEV flags apply to **both internal findings** (OS currency,
inventory/OSV, advisory feed) **and external ones** (the Shodan attack-surface CVEs): each exploited CVE
shows a **🛑 KEV** badge (with a ransomware note where applicable), floats to the top of its list, adds a
"known exploited" tile, and — new in this release — **raises an EDR alert regardless of CVSS**. Set a
VulnCheck token from the Vulnerabilities tab (or `$VULNCHECK_API_TOKEN`); `GET`/`POST /api/kev`.

KEV flags also ride the compact vulnerability rollup pushed to the Mesh on check-in, so the fleet
console (Mesh 0.7.45+) prioritizes known-exploited components the same way — fleet-wide.

## macOS agent 1.6.1 / Linux agent 1.6.1 — 2026-10-18

### Added

**Location line in the External attack surface section.** The Vulnerabilities tab's External section now
shows where this host's public (egress) IP geolocates — e.g. "📍 Fremont, United States · Linode" — using
Shodan's own location in Full mode, and falling back to the host's resolved geo (the opt-in auth-map
resolver) otherwise. (The fleet-wide world-map view lives in the Mesh; for a single host this one line
is the proportional treatment.)

## macOS agent 1.6.0 / Linux agent 1.6.0 — 2026-10-14

### Added

**External attack surface via Shodan (opt-in, CTEM-Lite).** The Vulnerabilities tab now has an
**External attack surface** panel that shows what the public internet sees of this host — the
outside-in view that OS currency and the local inventory can't give. It looks up this host's own
public IP on Shodan and surfaces the open ports, exposed services and versions, known CVEs, tags, and
any screenshots Shodan captured, all in the console so you don't have to pivot out to shodan.io.

Two modes: **Full**, using the operator's own Shodan API key (a paid Membership) for the complete host
view including screenshots; and **Lite**, the keyless InternetDB API (ports / CVEs / CPEs / tags only,
no screenshots, refreshed weekly — free for non-commercial use). **Off by default**: enabling it is a
deliberate choice, since it makes outbound requests to Shodan; nothing about the local inventory is
sent, and the public IP is resolved with the same opt-in resolver the Authentications map uses. The
API key is held in the SecretStore (Keychain/file), never written to settings and never sent to the
browser (`SHODAN_API_KEY` is a read-only fallback). Agent-only — none of this rides the mesh check-in.
Shodan's CVE list is inferred from service version strings, so findings are flagged as leads to verify.
New `GET/POST /api/shodan` and `--shodan-interval` (default 12h).

## macOS agent 1.5.0 / Linux agent 1.5.0 — 2026-10-11

### Added

**High-severity vulnerabilities now raise EDR alerts.** When a new finding at or above a configurable
severity appears (default **critical**, plus any **vulnerable-and-running "high"**), the agent fires the
same pathways a detection does — a phone/chat notification and a SIEM/SOAR event (`event:
"vulnerability"` via the webhook + JSONL sink). The first scan on a fresh host baselines silently (no
backlog replay) and the alerted set persists, so a restart doesn't re-alert; a finding that's resolved
or disappears is forgotten, so a later recurrence alerts again. `--vuln-alert-severity
critical|high|off`. The Vulnerabilities tab still shows everything regardless.

**Linux: RPM and Alpine support (not just Debian/Ubuntu).** The Linux agent now detects the distro
family from `/etc/os-release` and uses the right tooling: **dnf** update currency + `rpm -qa`
inventory on RHEL/Fedora/Rocky/AlmaLinux/Amazon, and **apk** currency + inventory on Alpine, alongside
the existing apt/dpkg path. Security updates are flagged where the distro exposes them (apt pockets,
`dnf updateinfo --security`), and reboot-required is read per family. The fleet view shows each host's
native package count (dpkg/rpm/apk). _New RPM/Alpine paths are validated against synthetic fixtures;
confirm on a live RHEL/Alpine host before relying on them._

## macOS agent 1.4.0 / Linux agent 1.4.0 — 2026-10-11

### Added

**Vulnerability detail panel + remediation.** The Vulnerabilities tab is now a two-pane view: click a
finding and an in-console detail panel shows the full advisory — description, CVSS, fixed-in, published
date, aliases, and source links — so you no longer have to click out to an external site to understand
it. Findings now carry that detail end-to-end (sourced from OSV, the advisory feed, and the OS-update
check).

**Remediate a finding without actually patching it yet.** Each finding can be marked **Patched /
Mitigated / Accepted / False positive** with a note; remediated findings drop out of the active counts
and severity tiles (and move under a "show resolved" toggle), with a running `resolved` tally.
Decisions persist across rescans and restarts (`vuln-remediation.json`, keyed by a version-independent
finding signature). **"Patched" auto-verifies**: it stays suppressed until the next scan, which either
confirms it (the finding is gone) or **re-opens it as a conflict** if the fix is still missing. A new
`POST /api/vulns` (`?sig&status&note`) records the decision and applies it live; the Mesh can drive it
fleet-wide over the management relay (Scouter Mesh 0.7.37). The compact mesh rollup now carries each
finding's signature + remediation state.

## Linux agent 1.3.0 — 2026-10-09

### Added

**In-agent vulnerability scanning (CTEM-Lite) for Linux.** The Linux agent gains the same
Vulnerabilities tab and `GET /api/vulns` as macOS, Debian/Ubuntu-first and entirely local:

- **APT update currency** — distro/kernel (`/etc/os-release`, `uname`), pending package updates
  parsed from a simulated `apt-get -s upgrade` against the cached lists (no network), with the
  **security-pocket** ones flagged (`*-security`), plus a reboot-required check. This is the
  authoritative Linux exposure signal — a distro security update exists precisely when a CVE has a fix
  available.
- **Inventory** — installed dpkg packages (a pure read of `/var/lib/dpkg/status`, no `dpkg-query`
  spawns) plus pip/npm globals.
- **Advisory matching** — the shared GeoIP-style engine: a JSON advisory feed (`--vuln-feed-url`, with
  a small flagged example set) matched against dpkg packages, and offline **OSV** language-ecosystem
  matching (`--vuln-osv auto|off|LIST`), downloaded per-ecosystem and indexed only for installed
  packages.

A dpkg finding is flagged **"vulnerable and live"** (⚡, sorted first) when a running process is owned
by that package, resolved through the agent's existing dpkg index. The compact rollup rides the mesh
check-in so a mixed macOS/Linux fleet shows one unified Vulnerabilities view (Scouter Mesh 0.7.35). On
by default; `--no-vuln` / `--vuln-interval`. New tests in `linux/tests/test_vuln_scanner.py`.

## macOS agent 1.3.0 — 2026-10-08

### Added

**In-agent vulnerability scanning (CTEM-Lite), macOS-first.** The agent now scans itself for exposure,
all pure-stdlib and entirely local — nothing about the inventory ever leaves the machine. Three pieces,
surfaced on a new **Vulnerabilities** tab and `GET /api/vulns`:

- **OS update currency** — macOS version/build, pending Apple updates (parsed from `softwareupdate`,
  with the security/recommended/restart ones flagged), and the XProtect data version. The single
  highest-value, most authoritative Mac signal; no third-party database required.
- **Software inventory** — top-level `.app` bundles (bundle id + version), Homebrew formulae, and
  globally-installed language packages (pip / npm), the latter queried as the console user when the
  agent runs as root.
- **Advisory matching** — a GeoIP-style feed engine. A JSON advisory feed (`--vuln-feed-url`, with a
  small built-in **example** set so the pipeline works offline, flagged so nothing is passed off as a
  confirmed CVE) is matched against apps/Homebrew; and **OSV** language-ecosystem data is fetched
  offline (`--vuln-osv auto|off|LIST`) — the per-ecosystem archive is downloaded daily and indexed
  *only for the packages actually installed*, then matched locally.

Findings are severity-ranked and prioritized **"vulnerable **and** live"**: a finding whose software is
currently running (an executing process inside the app bundle) is marked ⚡ and sorted first. A compact
rollup (OS currency + severity counts + top findings) rides the mesh check-in for the fleet
Vulnerabilities view (Scouter Mesh 0.7.34). On by default; disable with `--no-vuln`, tune with
`--vuln-interval`. The scan runs on a long timer (softwareupdate/brew are slow), never on the
per-snapshot path.

## macOS agent 1.2.0 / Linux agent 1.2.0 — 2026-10-08

### Added

**XDR syslog collector + mesh-coordinated election.** An optional edge collector for third-party
network telemetry (firewall / AP / router), off by default (`--syslog`). It listens for LAN syslog on
UDP (and optional TCP), parses the RFC3164/5424 envelope, routes each line to a device profile
(pfSense/OPNsense, FortiGate, SonicWall, dnsmasq DHCP, hostapd Wi-Fi, plus a generic fallback),
normalizes it to the mesh's common event schema, keeps only the security-relevant events — denies,
identity, auth failures, config changes, and allows that cross the trust boundary (touch a public IP)
— and forwards them in batches to the mesh over the agent's authenticated relay.

So enabling it fleet-wide doesn't make every host forward at once, the mesh elects one Designated
Collector per site plus a backup: each agent reports its collector capability and a `--syslog-priority`
on check-in, learns its role in the response, and only the designated collector forwards; a backup
holds a warm buffer and takes over on failover. Pairs with Scouter Mesh 0.7.33 (`/api/logs`,
`/api/collectors`, `/api/net-context`).

## macOS agent 1.1.0 / Linux agent 1.1.0 — 2026-10-04

### Added

**Authentications map — see where logins come from.** A new **Authentications** tab (just after
Process Tree) plots this host's logins on an offline world map. **Remote** logins plot at the source
IP's location; **device** logins (console, sudo, terminal) plot at this machine's own external-IP
location, so a device that shows up somewhere unexpected stands out. Successful only by default, with
a toggle to reveal failed attempts (brute-force sources); remote/device layer toggles; a
7/30/90/365-day window; and point drill-in to the underlying events (time, user, source, method,
status).

Resolving this host's own external IP is **opt-in** — one outbound lookup over `urllib`, off by
default — so nothing leaves the machine unless the operator asks. The base map (`worldmap.json`,
country paths + centroids) is served locally and embedded, so nothing is fetched to draw it. The
agent exposes the data on `/api/auth-map` (including raw `device_events`), which the Scouter Mesh
consumes to build a fleet-wide map that places each host by its observed connection IP.

**Detection-flow Sankeys on the Metrics page.** Five selectable three-column flows over the alerts
in the current window, band width = alert count, ribbons tinted by their source:

- **Signal** — severity → confidence → disposition (noise paths like weak → auto-closed vs the
  high → certain → malicious spine).
- **ATT&CK** — tactic → technique → disposition (techniques colored by tactic; the long tail folds
  into "other").
- **Response** — confidence → handling (automatic vs operator) → outcome (contained / reversed /
  closed).
- **Lifecycle** — every alert raised → auto-closed / investigated / untouched → where it ended up.
- **Correlation** — detection source → correlated into a case? → that case's severity.

Each lifecycle record now also carries its peak confidence, primary ATT&CK technique, detection
source and final disposition; records written before this still bucket sensibly. A quiet or
newly-spun-up host shows a placeholder instead of an empty chart. The Metrics tab reclaims the unused
node-inspector rail on the right so the charts and cards get full width.

## macOS agent 1.0.1 / Linux agent 1.0.1 — 2026-09-30

### Fixed

**On a Mesh-managed host, the Detections page now shows every rule the Mesh pushes.** The built-in live-rule library (100+ node rules) was filtered out of the "Mesh-managed rules" list while the built-in SQL detections were shown, so the live rules looked missing. All Mesh-pushed rules now appear together under "Mesh-managed rules", with the large built-in library collapsed by default and expandable — the SQL detections and any Mesh-authored customs stay visible.

## macOS agent 1.0.0 / Linux agent 1.0.0 — 2026-09-28

The first public, open-source release of Scouter — a dependency-free (pure Python 3 standard
library) EDR/XDR toolkit for macOS and Linux. A local, read-only sensor that draws your live system as
an interactive graph, scores findings against a continuously curated library of MITRE ATT&CK-mapped
detections, enriches with threat intelligence, correlates incidents, and can take opt-in reversible
containment — with the UI bound to localhost and telemetry kept on the machine.

See the [README](README.md) for the full feature set and quick start.

_This is the first public release; Scouter’s earlier development history is not reproduced here._
