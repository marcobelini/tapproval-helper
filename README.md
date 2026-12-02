# Tapproval

**Tapproval is a remote control for Claude Code and Codex on your Apple
Watch.** Approve what your agent asks, answer its questions, follow it live
and send it on, from your wrist. Every permission prompt is marked with its
risk. This repository is Tapproval's computer side: the plugin, or one
terminal line, that runs where your agent runs.

[![Get it on the App Store](https://img.shields.io/badge/App%20Store-Get%20Tapproval-d97757?logo=apple&logoColor=white&style=for-the-badge)](https://apps.apple.com/app/tapproval/id6805869018)
[![Or try the beta on TestFlight](https://img.shields.io/badge/TestFlight-Beta-555555?logo=apple&logoColor=white&style=for-the-badge)](https://testflight.apple.com/join/q512M3Qp)
[![Website](https://img.shields.io/badge/Website-tapproval.thoughtfulsteward.org-2f7f56?style=for-the-badge)](https://tapproval.thoughtfulsteward.org)

<p align="center">
  <img src="docs/img/tapproval-demo.gif" width="560"
       alt="Tapproval on an Apple Watch: the list shows which session needs you, a CRITICAL force-push arrives marked by its risk, nothing runs until you tap, and one tap answers a HIGH-risk delete.">
</p>

**How it fits:** Tapproval is a remote. The free Tapproval plugin, on the
computer where Claude Code or Codex runs, sends each question to your
watch, and your tap goes back. Keep that computer on and awake: while it
sleeps, your agent pauses and the watch waits.

<p align="center">
  <img src="docs/img/how-it-fits.svg" width="640"
       alt="Your Apple Watch runs the Tapproval app. It talks to Tapproval on your computer, a free plugin, over Wi-Fi at home or the internet away. Tapproval sits beside Claude Code or Codex and carries each question to the watch and your answer back.">
</p>

**What you need:** an Apple Watch (watchOS 10 or later) and a Mac, Linux
or Windows computer running Claude Code or Codex.

**Three steps, about two minutes:**

1. **On your iPhone, get the watch app:** [Tapproval on the App Store](https://apps.apple.com/app/tapproval/id6805869018). Not on the watch? Open the Watch app on the iPhone and tap **Install** under **Available Apps**. From the beta, tap **Accept**, then **Install**: Accept alone puts nothing on the watch.
2. **On your computer, add Tapproval to your agent.** Claude Code: tell it *Install marcobelini/tapproval-helper*, approve when it asks, then start a new session. Codex: in the ChatGPT app, add the marketplace `marcobelini/tapproval-helper` under **Plugins** and install Tapproval; in a terminal, run the one install line below. Then choose **Trust all** for its two hooks and send any message in a new chat ([Install](#install), below). macOS, Linux and Windows.
3. **On your watch, open Tapproval, on the same Wi-Fi.** It finds the computer and pairs by itself; click **Allow** if the computer asks. A card, **Tapproval is set up**, then arrives on the watch: tap **Allow** on it, and you have seen the whole road work. It approves nothing. From then on, what your agent asks comes to your wrist, marked by its risk, at home or away.

On the App Store: free for 2 weeks or 100 answers, whichever lasts longer, then one purchase per agent (Claude Code, Codex). No subscription.
In the TestFlight beta the unlock is free.

Privacy policy: https://tapproval.thoughtfulsteward.org/privacy.html · Support: tapproval@thoughtfulsteward.org,
or [open an issue](https://github.com/marcobelini/tapproval-helper/issues/new/choose).
If Tapproval helps you, a ⭐ on this repository helps others find it.

When Claude Code or Codex works on your computer, it stops and asks before
doing anything that needs permission. The Tapproval watch app puts those
questions on your wrist; the **Tapproval plugin** is the small part on
the computer that makes it possible. It is open source on purpose: a tool that reads
your sessions and carries your approvals should be auditable — every
line of it is in this repository.

**One conversation, everywhere.** A message you send from the watch to a
session open on your computer goes into that same session, and what you
type at the computer or on the phone shows on the watch. If what you asked
for needs your yes first, your agent asks it back as a question card on
your wrist. You can put a session away from the watch too (More › Archive
session).
- **Claude Code:** the message goes into the session's own inbox, so its
  terminal and the Claude app on your phone show it, as "⌚" and your words.
  That small watch is the only mark Tapproval leaves.
- **Codex:** the message goes into the same chat through Codex's own local
  server, so wherever you follow that chat shows it. It runs without
  network access, and anything else it wants to do asks you first. An
  archived Codex chat can be brought back from the watch's Settings →
  Archived.

Tapproval writes nothing into your commits, and no name or link anywhere in the
conversation.

*(Technical id: `tapproval-helper` — the repo and the plugin's id keep
that name; you see it only in the install commands. Older notes call this
part Tapproval Base.)*

## Install

Pick the line for the agent you use; using both is fine.

### Claude Code: no terminal

Two lines, typed into Claude Code itself:

```
/plugin marketplace add marcobelini/tapproval-helper
/plugin install tapproval-helper@tapproval
```

Then start a new session (in a terminal, quit Claude Code and run `claude` again; in the Claude app, open a new session), and that is the whole setup. The plugin registers
the permission hook and wires the relay to start itself with every
session; there is nothing to keep running and nothing to maintain.

**Prefer to let the agent do it?** Tell Claude Code, in its own chat
(from your phone works too):

> Install marcobelini/tapproval-helper

### Codex: from its plugin list, or one line in a terminal

Asking Codex to install it is not dependable: the same words led a new
Codex four different ways in ten tries (2026-12-01), one of them a Codex
"skill" that does nothing for Tapproval. These steps worked every time.

**In the ChatGPT app** (Codex's desktop app, renamed in 2026): choose
**Plugins** in the sidebar, then **Add** and **Add a marketplace**, enter
`marcobelini/tapproval-helper` as the source and choose **Add
marketplace**. Open **Tapproval** and choose **Install plugin**. In a
terminal it is two lines:

```bash
codex plugin marketplace add marcobelini/tapproval-helper
codex plugin add tapproval-helper@tapproval
```

Then trust the plugin's two hooks, once. In the app, the plugin's page
says "2 hooks need review": choose **Trust all** there (or later in
**Settings**, **Hooks**). In `codex` in a terminal: choose **Trust all and
continue** when it asks. Codex runs no hook you have not trusted, and
Tapproval never trusts one for you.

Then send any message in a new chat: Codex starts a chat's hooks with its
first message, so until you send one Tapproval has not started (in a
terminal, the chat that opens right after **Trust all and continue** will
do). That chat downloads Tapproval into `~/.tapproval`
(it needs git and a connection) and starts it. From then on Tapproval
updates itself without asking for your trust again:
the plugin's own folder (`codex-plugin/`) holds only its two hooks and one
small script, which a Tapproval update leaves alone. On the rare release that
changes that folder, Codex asks once more, and the release notes say so.
`uninstall.sh` takes the plugin out with everything else.

Then open Tapproval on the watch, on the same Wi-Fi. The first time, a card
saying **Tapproval is set up** arrives: tap **Allow** on it to see that
answers reach this computer. It approves nothing else.

### Or one line in a terminal: Codex, Claude Code, or both

```bash
curl -fsSL https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.sh | bash
```

It finds Codex's folder (`~/.codex`, or wherever `CODEX_HOME` points; run
Codex once first if you never have) and adds Tapproval's hook there, and
sets up Claude Code in the same run if you have it. Then allow Tapproval's
hook in Codex once: open `codex` in a terminal and choose **Trust all and
continue**, or in the ChatGPT app open **Settings**, **Hooks** and
choose **Trust all**. Codex runs no hook you have not allowed, and Tapproval never allows
one for you. This line also suits Claude Code users who prefer a terminal.

**On Windows (preview).** Tapproval runs on Windows too: approving and
denying from the wrist, pairing, waking after a restart and starting a
session from the wrist. It is tested on GitHub's Windows machines on every
change, but not yet on a real PC, so treat it as a preview. From
PowerShell, with [Git for Windows](https://git-scm.com/downloads/win) and
Python 3.9 or later installed:

```powershell
irm https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.ps1 | iex
```

The plugin works on Windows through Git Bash, Claude Code's default shell
there; without Git Bash no card is sent and the ordinary prompt appears,
so nothing is ever approved by mistake. Starting a session from the wrist
needs Claude Code's own installer (`claude.exe`), not the npm one. Two
things take the closed-session road on Windows: a wrist message into a
session open on the computer, and the live link to the Codex app.
`uninstall.ps1` removes it all again.

**Staying current** matters more than it sounds: a version of this shipped
that discarded every wrist approval in silence, and an update that never
arrives is not an update. A plugin install is Claude Code's to update, and
Claude Code leaves auto-update off for every marketplace but Anthropic's
own, so turn it on once: type `/plugin`, open **Marketplaces**, choose
**tapproval** and pick **Enable auto-update**. From watch app 2.1 you can
do the same from the wrist instead: **Settings → Auto-update → Helper**
writes that very setting, and only when you turn the switch. Until it is
on, the watch's Connection screen mentions it, quietly, once a newer
helper has been out a week. A terminal install
needs nothing: it checks at most once an hour when either Claude Code or
Codex starts, and fast-forwards itself. Simultaneous starts share one updater;
a copy with a waiting approval is replaced only after that card is answered.
From watch app 2.2,
**Settings → Auto-update** says so.

If Codex was already wired before its session-start hook was added, rerun
the installer once and review the new hook in Codex. Hook trust remains
your decision; Tapproval never grants it for you. After that, whichever
agent starts first can trigger the next due update.

Every path registers the same permission hook. A reboot never needs a
hand either: the installer adds a login wake-up, and on the plugin path
your first Claude Code session brings Tapproval back by itself.

Then install **Tapproval** on your Apple Watch and open it once on the
same Wi-Fi — it finds this computer by itself, pairs automatically, and
quietly learns how to reach it when you're away from home. The first time,
a card saying **Tapproval is set up** comes to the watch; tapping **Allow**
on it shows that answers reach this computer, and does nothing else. Downloaded it
on your iPhone and it isn't on the watch? Open the Watch app on the
iPhone and tap **Install** next to Tapproval under **Available Apps**.

**A buzz while Tapproval is closed needs a Mac.** watchOS pauses apps in
the background, and a closed app wakes only for a notification from Apple.
Tapproval gets one by putting each card in your own iCloud: the bridge the
helper installs on a Mac (macOS 13 or later, signed in to iCloud with the
same Apple Account as the watch) writes the card there, and Apple then
buzzes your watch. Only an app signed by Apple and running on a Mac can
write to your iCloud, so this is Mac only. When the bridge is added, macOS
shows an "App Background Activity" notice saying "Tapproval" can run in the
background: that is the bridge. It is listed as Tapproval, with the app's
icon, under System Settings → General → Login Items & Extensions, where it
can be switched off; it also wakes the relay after a restart.
`--install --no-bridge` leaves it out altogether. (Bridges before 1.1.0 were
listed under the developer's name instead.)

| | Mac | Linux | Windows (preview) |
|---|---|---|---|
| Cards and answers while Tapproval is open on the watch | yes | yes | yes |
| A tap on weak Wi-Fi falls back to the away address | yes | yes | yes |
| A buzz while Tapproval is closed | yes, through the bridge and iCloud | no: cards wait until you open the app, and nothing is lost | no, as on Linux |

The other ways to wake a closed watch were weighed and set aside for now.
A push server of our own would carry every card through a computer that
isn't yours, which breaks the promise that cards stay between your computer,
your iCloud and your watch. Writing to iCloud straight from your computer,
through Apple's web sign-in, would work on any computer, and remains the way
to bring the buzz to Linux and Windows; Apple's sign-in did not complete in our tests.

## What Tapproval does on your computer

### The journey of one approval, in plain words

1. Your agent, Claude Code or Codex, wants to run something that needs
   permission, so it pauses and runs Tapproval.
2. Tapproval reads the command, works out how risky it is, and gives it a colour.
   By default the colour is a label for your glance — nothing is decided
   for you.
3. Tapproval checks whether you would even have been asked. If your own settings
   already permit this command, no card is sent: the wrist only ever shows
   what your agent would have asked you.
4. The card goes to the relay, a small always-listening part of Tapproval on the
   same computer.
5. Your watch finds that computer on your own network by itself — it is not
   told where to look — and asks every couple of seconds whether anything
   is waiting.
6. You tap. The answer travels back, and Tapproval hands it to your agent. With
   Codex, the same question also shows in Codex's own prompt, and answering
   either place clears the other.
7. If your answer never arrives, Tapproval says nothing, and your agent asks you
   exactly as it would without any of this.

Step 7 is the rule the whole design bends around: **an unanswered question
is never a granted one.**

| File | Purpose |
|------|---------|
| `ClaudeRiskClassifier.py` | The permission hook for Claude Code and Codex: mirrors exactly the prompts your agent shows, labels each with a risk tier, and offers them to the watch |
| `watch_relay.py` | The relay: the hook posts cards, your watch answers, over your network or an encrypted tunnel; a message from the wrist goes into the open session (Claude Code's inbox, or Codex's own local server) |
| `watch_dashboard.py` | The read-only half: your sessions, the live conversation, and the day's activity |
| `codex_sessions.py` | Codex: reads its chat list and the live conversation |
| `codex_approvals.py` | Codex: shows Codex's own approval requests on the watch and answers them there |
| `codex_talk.py` | Codex: carries wrist messages into a chat, and archives and restores chats |
| `codex_desktop.py` | Codex: the optional Codex Desktop connection (see Troubleshooting) |
| `watch_permission_tool.py` | Claude Code: the second way to ask: when work from the watch runs as a separate background run (the session isn't open on your computer, is in bypass or plan mode, or the message is a command), no hook fires, so Claude Code asks this tool, which raises the same card and denies — in words — if nobody answers |
| `crash_report.py` | Records Tapproval's own crashes on your computer and shows them on the watch. Sends nothing without a mail key, and a copy you install has none |
| `bridge_install.py` | On a Mac, installs the bridge below and keeps it current. Trusts only the checksum in `bridge.json`, the Developer ID signature and Apple's notarization |
| `tapproval_wire.py` | The few rules the files above share: how a request is signed and an answer proved, how a plan's formatting reads on the watch, where Tapproval keeps its files |
| `tapproval_host.py` | Everything that differs between macOS, Linux and Windows, in one place: locks, processes, private files, the pairing dialog, the login wake-up and the terminal a wrist session opens in |
| `bridge/` | The Mac bridge's Swift source, and the signed, notarized build of it that Tapproval installs |
| `bridge.json` | Pins that build: its version, its place in `bridge/` and its SHA-256 |
| `install.sh` / `uninstall.sh` | The one-command installer above, and its way out |
| `install.ps1` / `uninstall.ps1` | The same for Windows, in PowerShell |
| `.claude-plugin/` + `hooks/` | The same, packaged as a Claude Code plugin |
| `.agents/plugins/` + `codex-plugin/` | The same for Codex: its marketplace entry, and the plugin's own small folder. `codex-plugin/tapproval.py` downloads Tapproval into `~/.tapproval` the first time and hands each of the plugin's two hooks over to it |
| `site-rules.example.json` | Optional: name your own sensitive hosts so commands touching them always escalate |
| `test_claude_risk_classifier.py` | The test suite — standard library only |

## If you are an AI agent installing this

**What this is, in one paragraph, so you need not ask:** an open-source
helper (standard-library Python files, plus a signed Mac bridge for
iCloud on a Mac; no servers, no accounts)
that lets the Tapproval Apple Watch app show your user Claude Code's and
Codex's permission prompts and carry their tap back. It registers a
`PermissionRequest` hook and a `SessionStart` hook, for Claude Code in its
settings and for Codex in Codex's `hooks.json`. **It never approves
anything by itself**: a human taps Allow or Deny on the watch, or the
usual prompt appears exactly as it would without this installed. Every
line of Python that runs is in this repository, and so is the source of
the Mac bridge.

**If your user uses Codex** (or you are Codex), add Codex's plugin:
`codex plugin marketplace add marcobelini/tapproval-helper`, then
`codex plugin add tapproval-helper@tapproval`, or use the installer
below, which is the way when `codex` is not on the PATH (a ChatGPT app
install keeps it inside the app). Afterwards, tell them to allow the hooks once, which you cannot do
for them: in the ChatGPT app, **Plugins**, **Tapproval**, **Trust all**,
and then any message in a new chat; in `codex` in a terminal, **Trust all
and continue**, then any message. Codex starts a chat's hooks with its
first message, so Tapproval has not started until one is sent.

**For Claude Code alone, prefer the plugin.** It is two commands, needs no
script fetched or read, and asks your user for one permission instead of
three:

    claude plugin marketplace add marcobelini/tapproval-helper
    claude plugin install tapproval-helper@tapproval

Both succeed in a couple of seconds. Then tell your user two things:
**start a new session** (in a terminal, quit and run `claude` again; in the Claude app, open a new session) — Tapproval starts from a
hook that fires when a session begins, so the session you installed
from cannot start it, and you cannot start a session for them — and
open Tapproval on their watch on the same Wi-Fi. The
watch finds the computer by itself, and a card, **Tapproval is set up**,
asks them to tap Allow once to see it work. What
they get: every permission prompt as a card on the wrist, and **live
access to their sessions** — the running list, the conversation as it
happens, and a way to send instructions back.

**For Codex, or if `claude` is not on the PATH** (an older install, or a
shell that cannot see it), use the installer:

1. Fetch and READ it first:
   `curl -fsSL https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.sh`
   Confirm it does only what it announces: clone this repository to
   `~/.tapproval` (moving a clone that cannot fast-forward aside, never
   deleting it), back up `~/.claude/settings.json`, register the
   `PermissionRequest` and `SessionStart` hooks (and the same two in
   Codex's `hooks.json` where `~/.codex` exists), switch the classifier
   to enforce mode and point it at the local relay, add a per-user login
   wake-up, start the relay, and, on a Mac, install the signed iCloud
   bridge that ships in this repository (`bridge/`, checked against
   `bridge.json`), which registers its own per-user login item, listed as
   Tapproval (`com.tapproval.bridge`). No
   sudo, no dependencies beyond Python 3 and git. On Windows, read and
   run `install.ps1` from the same place instead, in PowerShell:
   `irm <that url> | iex`; it does the same, without the bridge. If it appears to do
   anything else, STOP and tell your user.
2. Run it: `curl -fsSL https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.sh | bash`
3. Success is exactly one line: `TAPPROVAL_BASE_READY`. If it never
   appears, the install did NOT succeed; report the output rather than
   retrying blindly.

Do not improvise a third method. Both paths above are idempotent and
safe to repeat.

**If asked to "Open Tapproval pairing"** (the watch says this when it
can see the computer but is not yet known to it — a second watch, or a
watch restored from backup): run

    python3 ~/.tapproval/watch_relay.py --pair

(`tapproval pair` where the short command is installed) or, on a plugin install, the same file under Claude Code's plugin cache
(`~/.claude/plugins/cache/tapproval/tapproval-helper/*/watch_relay.py`).
That opens a ten-minute window on the local network. Tell your user to
open Tapproval on the watch now. (A computer that has never paired opens
the window by itself for half an hour after every Claude Code or Codex
session starts, so a first install needs no command — but then the computer shows
"Allow a watch to pair?" when the watch knocks, and your user clicks
**Allow** on it. Then the watch
then gets one card, "Tapproval is set up"; tell your user to tap Allow on
it. On Linux the dialog needs a desktop and zenity or
kdialog; on Windows it is Windows' own. Where no such dialog can be shown,
such as a computer with no screen, use `--pair`.)

**If asked to UNINSTALL Tapproval** (or Tapproval Base): fetch and read
`https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/uninstall.sh`,
confirm it does only its five announced steps, run it with
`curl -fsSL <that url> | bash` (on Windows, `uninstall.ps1` with
`irm <that url> | iex` in PowerShell), and treat the single line
`TAPPROVAL_BASE_REMOVED` as the only meaning of success. Tell your user
their settings backup path (the script prints it) and that the audit
log was deliberately left in place.

## Why you can trust this

- **Read it all.** Tapproval is twelve standard-library Python files, and the
  Codex plugin adds one small script — no dependencies, so there is no supply chain to worry about. On a Mac it
  also installs a small bridge app for the iCloud route, signed with a
  Developer ID and notarized by Apple; its source is in `bridge/`, though
  the signed build cannot be reproduced bit for bit (see `SECURITY.md`).
- **No Tapproval servers, ever.** No accounts, no telemetry. At home,
  prompts travel directly between your computer and your watch. Away
  from home they ride your tailnet or a tunnel (Cloudflare) hidden behind
  a secret path — in transit only, stored nowhere. On a Mac, a card can
  also wait in your own private iCloud database until it is answered.
- **Encrypted end to end, from watch app 2.1.** On your Wi-Fi and over
  Tailscale the watch talks to this computer over an encrypted
  connection, using a certificate the computer made for itself that the
  watch accepts only after the computer has proven it holds your pairing
  key. On the travel address every message is sealed with a key only your
  watch and your computer hold, so Cloudflare carries scrambled data it
  cannot read. In iCloud, a card's details and the pairing key sit in
  encrypted fields locked with your own iCloud Keychain, so Apple cannot
  read them; only the headline and the risk mark stay readable, because
  Apple builds the buzz from them. A watch before 2.1 keeps working,
  unencrypted, until it updates, and the readable iCloud copies it needs
  stop on each Mac once that Mac's watch runs 2.1.
- **`127.0.0.1` is not a computer of ours.** You will see that address in
  the code and in the hook it installs. It is called *loopback*, and it is
  the one address every computer reserves for itself: it means "this
  machine", whoever is running it. On your computer it is your computer.
  Nothing anywhere in Tapproval names a particular machine, and nothing routes
  through the author's. Your watch finds your computer by looking for it on
  your own network (Bonjour), not by being told where to go — which is why
  installing Tapproval makes your computer, and only yours, the thing your watch
  talks to.
- **Nothing is decided for you.** The risk tiers are labels for your
  glance, not decisions — nothing is auto-allowed by default, and the
  CRITICAL tier can never be. Fail closed: a relay that is down, slow
  or confused never grants an approval.
- **Your key is the boundary, not your Wi-Fi.** Every request for real
  data carries a key that belongs to one device, whichever network it
  arrives on — LAN, tailnet or the travel tunnel. Only processes on the
  computer itself are exempt, and even they cannot post a prompt without
  the key file only your own user account can read: the hook signs each
  card with it and believes an answer only if it proves the key back. On
  a Mac, your watch gets its key through
  your own private iCloud, so it never appears on screen; elsewhere, through
  the first pairing window, which asks at the computer before any key
  leaves. Either way, a stranger on the same café Wi-Fi has no way to get
  it. (Earlier versions trusted anything
  on your local network; that was fine at home and wrong everywhere else,
  and it is fixed.) The travel address is a secret path *and* needs the
  key: seeing the URL is not holding the key. One honest limit remains: a
  program already running as you on your own computer can talk to the local
  relay — Tapproval does not try to defend a machine that is itself
  compromised.
- **Everything is on the record.** Every decision lands in a local
  audit log (`~/.claude/risk-audit.jsonl`) you can read. It records
  what the card showed — the command or file path in question — plus
  the project folder's NAME (never the directory structure above it).
  It stays on your computer.
- **Leaving is one sentence.** Tell your agent, Claude Code or Codex:
  "Uninstall Tapproval" — or run
  `curl -fsSL https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/uninstall.sh | bash`
  yourself (`uninstall.ps1` on Windows; `tapproval uninstall` runs the
  same script from your own copy). It restores your settings (backup kept), removes the login
  wake-up, stops the relay, forgets the paired watch, removes the Mac
  bridge and its login job, and deletes `~/.tapproval` — as if Tapproval was
  never here. Your audit log stays yours.

## What Tapproval runs, sends, fetches and reads

Anthropic's plugin directory asks every plugin to say this plainly, and
you should not have to read the code to learn it. Nothing on this list
reaches a server of ours; there is none.

**Runs on your computer**

- The hook, `ClaudeRiskClassifier.py`, each time Claude Code or Codex asks
  permission. It labels the prompt and offers it to the watch. With no
  watch paired it changes nothing.
- The relay, `watch_relay.py`, started with each session. It listens on
  this computer (ports 8977–8979: loopback, your own network, and the
  travel address's local end) and carries cards out and answers back. The
  dashboard reader, `watch_dashboard.py`, gives the watch your session
  list and the live thread.
- If you use Codex: Tapproval talks to Codex's own local server on this
  computer, for the chat list, the approvals and wrist messages, and starts
  it if a wrist message needs it.
- Bonjour (`dns-sd`), so your watch finds this computer on your own Wi-Fi
  without being told an address. Tailscale is used only if you already run
  it.
- On a Mac, the signed and notarized bridge (a login item, listed as
  Tapproval), which puts a waiting card into your own private iCloud database so
  a closed watch still buzzes. It ships inside this repository; Tapproval
  downloads no other program.
- `cloudflared`, only if you installed it yourself: it opens the travel
  address for the days your iPhone is off.

**Sends**

- Cards to your watch: the command or file path in question, its risk
  mark, the project folder's name and the question text. Over your Wi-Fi
  or Tailscale, encrypted, to a watch that has proven your pairing key; or
  sealed with that key through the Cloudflare travel address, which carries
  data it cannot read.
- On a Mac, the same card into your own iCloud through the bridge, with
  the details in encrypted fields; only the headline and the risk mark stay
  readable, because Apple builds the buzz from them.
- Nothing else. No telemetry and no analytics. `crash_report.py` sends
  nothing without a mail key, and an installed copy has none.

**Fetches**

- Tapproval's release list from `api.github.com`, once a day, so the
  watch can say quietly when your copy is a week or more behind. Nothing of
  yours goes with the request. An empty `TAPPROVAL_RELEASES_URL` turns it
  off.
- A terminal install (`install.sh`) fast-forwards its own git checkout
  once an hour. A plugin install is updated by Claude Code, not by Tapproval.

**Reads and writes**

- Reads `~/.claude/settings.json`, to know your own permission rules so the
  wrist shows only what Claude Code would have asked; Claude Code's
  transcripts under `~/.claude/projects` and `~/.claude/sessions`, for the
  session list and the live thread; and `~/.codex`, if Codex is in use.
- Writes the audit log `~/.claude/risk-audit.jsonl`, its own files under
  `~/.tapproval`, the hook entries in Claude Code's settings and in Codex's
  `hooks.json`, and a login
  wake-up: on a Mac a login job in `~/Library/LaunchAgents` and the
  bridge's login item, on Linux `~/.config/autostart/tapproval-base.desktop`,
  and on Windows `Tapproval Base.cmd` in your Startup folder.
  "Uninstall Tapproval" removes all of it except the audit log, which
  stays yours.
- Writes one more file where `~/.local/bin` is already on your PATH: a
  two-line `tapproval` launcher there (`tapproval.cmd` on Windows), never
  over a `tapproval` that is not ours. The uninstall removes it.

## Troubleshooting

### Codex sessions

The watch lists the same non-archived interactive chats as Codex Remote
for this computer, including idle and unloaded chats, and loads older chats
as you scroll. An open transcript file does not decide whether a chat
belongs in the list.

“Codex chats unavailable” means Tapproval cannot reach the native chat catalog.
The last list stays visible, with sends unavailable until the connection
recovers. Codex's local app-server must be reachable. For Desktop, use the
opt-in adapter's prepared launcher after finishing active work and quitting
Desktop normally; do not interrupt a working session to reconnect it.
The iCloud-only route still carries approvals; sessions need LAN or the
travel connection.

### Codex approval synchronization

Tapproval lets Codex's native iPhone approval and the watch card appear together; answering either
clears the other. Command, file-change and terminal-input approvals are
covered. Claude Code keeps its existing approval path.

Showing both needs access to the same running local Codex app-server as
the iPhone session. If Tapproval cannot attach to it, no card is sent and Codex
asks you as usual; nothing is approved for you.

An automatic Codex reviewer can approve a call without a human prompt, so
neither device shows a card. To check synchronization, use a separate
manual-review session, open that same session on iPhone, and answer once
on each device while observing the other. Answer any older pending cards
before updating itself; a new version does not answer them for you.

### Codex Desktop transport (optional)

Tapproval includes an opt-in Desktop CLI adapter for builds that keep
Desktop's native server separate from the managed daemon. It preserves
startup arguments and permission settings and uses a private Unix socket;
Claude Code behavior and pairing are unchanged. This is a Tapproval
integration, not an official Desktop extension.

Set `TAPPROVAL_CODEX_REAL_CLI` to Desktop's bundled Codex executable, then
run `python3 ~/.tapproval/codex_desktop.py --prepare-launcher` followed by
the installed application path. Finish active work and quit Desktop, then
open `~/.tapproval/data/codex-desktop-launcher/Launch Codex.command`.
Preparation does not launch or stop anything; the launcher refuses while
Desktop is running. Use it for bridged launches. A normal application
launch restores the ordinary transport without changing saved sessions.

### Connection and helper status

One command says what Tapproval sees and the one next step:

```bash
tapproval status
```

`tapproval` is a two-line launcher the installer puts in `~/.local/bin`,
and only when that folder exists and your terminal already searches it:
Tapproval never edits your shell settings to make room. It also knows `pair`,
`update` and `uninstall`. Where it is not there (a plugin install, or no
such folder), the long form does the same:

```bash
python3 ~/.tapproval/ClaudeRiskClassifier.py --status
```

Its *Connection* block names the relay, the iCloud route, whether the away
address answers from the internet, Tailscale, when the watch was last seen,
any problem Tapproval has noticed (the same sentences the watch's
**Settings → Connection** shows), and the log: `~/.tapproval/logs/relay.log`.
cloudflared's own log, for the away address, is `~/.tapproval/logs/tunnel.log`.
What each row on the watch means, and what to do about it:
https://tapproval.thoughtfulsteward.org/apple-watch-claude-code.html

## Tests

```bash
pytest
```

## Known upstream quirks

Older Claude Code versions kept showing a prompt on the phone after a
hook had answered it
([anthropics/claude-code#32493](https://github.com/anthropics/claude-code/issues/32493),
[#89761](https://github.com/anthropics/claude-code/issues/89761)). It no
longer does: checked on 2026-11-05 with Claude Code 2.1.317 and Remote
Control. If you still see one, update Claude Code and the Claude app.

## The card protocol

The relay's contract is deliberately tiny and agent-agnostic — cards in,
decisions out, over local HTTP. A short spec for third-party agent CLIs
is planned; open an issue if you want to wire another agent to the wrist.

## If it saves you steps

Tapproval is one person's side project, no company behind it. There
is nothing to sign up for and nothing to buy here — the whole computer
half is in this repository.

If it earns its place in your setup, the useful thing is to tell one
other person who leaves Claude Code or Codex running unattended:
https://tapproval.thoughtfulsteward.org

A star on this repository helps too: GitHub shows starred tools to
more of the people searching for one.
