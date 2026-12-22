# Installing Tapproval

Every way to put Tapproval on the computer where Claude Code or Codex
runs, how it stays current, how to take it out again, and what to do when
something does not connect. The short version is in the
[README](README.md); what Tapproval runs, sends and reads is in
[SECURITY.md](SECURITY.md).

**For most people: one line, for Claude Code, Codex or both.** The
[setup page](https://tapproval.thoughtfulsteward.org/setup.html) has a
button that asks Claude or ChatGPT to run it for you.

```bash
curl -fsSL https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.sh | bash
```

On Windows, in PowerShell:
`irm https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.ps1 | iex`
([a preview](#windows-preview)). Tapproval is then running, updates itself,
and an open Claude Code chat joins in by itself. What the line does is
under [The terminal installer](#the-terminal-installer-macos-and-linux).

Or install it as a plugin, as below. Either way registers the same
permission hook, and none of them approves anything by itself. One is
enough: with both, the installer switches the Claude Code plugin off, so
each question comes once. (`tapproval-helper` is the repository's and the plugin's technical
id; you see it only in these commands. Older notes call this part
Tapproval Base.)

## As a Claude Code plugin

**In Claude Code itself** (the Claude app or `claude` in a terminal), type:

```
/plugin marketplace add marcobelini/tapproval-helper
/plugin install tapproval-helper@tapproval
```

Or tell it, in its own chat (from your phone works too):

> Install github.com/marcobelini/tapproval-helper

**From a shell**, the same two steps are:

```bash
claude plugin marketplace add marcobelini/tapproval-helper
claude plugin install tapproval-helper@tapproval
```

Then start Tapproval once, so the watch can find this computer now
(asked by sentence, Claude does this for you):

```bash
python3 "$(python3 -c 'import json,os;d=os.environ.get("CLAUDE_CONFIG_DIR") or os.path.expanduser("~/.claude");print(json.load(open(os.path.join(d,"plugins","installed_plugins.json")))["plugins"]["tapproval-helper@tapproval"][0]["installPath"])')/watch_relay.py" --ensure
```

Open Tapproval on your watch next. Every new Claude Code session sends its
questions to the wrist. The session you installed from read its hooks
before Tapproval was there: type `/reload-plugins` in it and it joins in
too. There is nothing to keep running: the plugin starts Tapproval with
every session.

## As a Codex plugin

The one line above is quicker: Tapproval is running before it ends, so the
watch can pair at once. With the plugin:

**In the ChatGPT app** (Codex's desktop app): choose **Plugins** in the
sidebar, then **Add** and **Add a marketplace**, enter
`marcobelini/tapproval-helper` as the source and choose **Add
marketplace**. Open **Tapproval** and choose **Install plugin**.

**In a terminal:**

```bash
codex plugin marketplace add marcobelini/tapproval-helper
codex plugin add tapproval-helper@tapproval
```

**Then trust the plugin's two hooks, once.** In the app, the plugin's page
says "2 hooks need review": choose **Trust all** there (or later in
**Settings**, **Hooks**). In `codex` in a terminal, choose **Trust all and
continue** when it asks. Codex runs no hook you have not trusted, and
Tapproval never trusts one for you.

**Then send any message in a new chat.** With the plugin, Codex starts a
chat's hooks with its first message, so until you send one Tapproval has
not started (in a terminal, the chat that opens right after **Trust all and
continue** will do). That first chat downloads Tapproval into `~/.tapproval`
(it needs git and a connection) and starts it.

## The terminal installer: macOS and Linux

One line sets up Codex, Claude Code, or both, whichever it finds:

```bash
curl -fsSL https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.sh | bash
```

It clones this repository to `~/.tapproval`, registers the hooks in Claude
Code's settings (with a backup) and in Codex's folder (`~/.codex`, or
wherever `CODEX_HOME` points; run Codex once first if you never have),
adds a login wake-up, starts the relay and, on a Mac, installs the signed
bridge. No sudo, and nothing beyond Python 3 and git; where one of them is
missing it says what to do and changes nothing. Success ends with the line
`TAPPROVAL_BASE_READY`. Where a Linux computer has no `avahi-publish`,
Tapproval announces itself on your network, so the watch finds it.

Tapproval is already running when the line appears: open Tapproval on
your watch next. Claude Code needs nothing more: it reads its settings
again while it runs, so open chats join in. With Codex, trust Tapproval's
hooks once: in the ChatGPT app under **Settings**, **Hooks**, **Trust
all**, then start a new chat and send any message; in a terminal, open
`codex` again and choose **Trust all and continue**.

### Windows (preview)

Approving and denying from the wrist, pairing, waking after a restart and
starting a session from the wrist all work on Windows. It is tested on
GitHub's Windows machines on every change, but not yet on a real PC, so
treat it as a preview. In PowerShell:

```powershell
irm https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.ps1 | iex
```

- It needs [Git for Windows](https://git-scm.com/downloads/win) and Python
  3.9 or later. Where one is missing it gets it with Windows' own installer
  (`winget`), and says so first.
- Tapproval announces itself on your network, so the watch finds the PC.
  When Windows Firewall asks whether Python may use the network, click
  **Allow** (Windows 10 shows tick boxes: tick both). Without it the watch
  cannot reach the PC.
- The Claude Code plugin works on Windows through Git Bash, Claude Code's
  default shell there. Without Git Bash no card is sent and the ordinary
  prompt appears, so nothing is ever approved by mistake.
- Starting a session from the wrist needs Claude Code's own installer
  (`claude.exe`), not the npm one.
- Codex's questions reach the watch through Codex's own background
  service (Codex 0.179 or later), which Tapproval starts when it starts.
  Two things to know: a Codex chat opened before that does not ask on the
  watch, so close it and open Codex again; and Codex will not start the
  service from an administrator terminal. Tested with Codex's command-line
  version, not yet with its desktop app.
- A wrist message into a session open on the computer takes the
  closed-session road on Windows.
- There is no Mac bridge, so no buzz while the watch app is closed.

## Pairing the watch

Not on your watch? On the watch, open the App Store, then Account, then
Purchased.

Open Tapproval on the watch, on the same Wi-Fi as the computer. It finds
the computer by itself (Bonjour) and pairs. On a Mac with the bridge, the
watch gets its key through your own private iCloud. Elsewhere the computer
asks whether a watch on your network may pair, and you click **Allow**: a computer that
has never paired opens this window by itself for half an hour after every
Claude Code or Codex session starts. On Linux the dialog needs a desktop
and zenity or kdialog; on Windows it is Windows' own.

If the watch says **Connect your computer** (it can see the computer but
is not known to it: a second watch, or one restored from a backup), start a
new Claude Code session or Codex chat there and click **Allow**. If no
window appears, or the computer has no screen for it, open a ten-minute
window by hand:

```bash
tapproval pair
# or, without the short command:
python3 ~/.tapproval/watch_relay.py --pair
# on a Claude Code plugin install:
python3 ~/.claude/plugins/cache/tapproval/tapproval-helper/*/watch_relay.py --pair
```

On Windows there is no short command, and `python3` opens the Microsoft
Store, so in PowerShell type:

```powershell
py "$HOME\.tapproval\watch_relay.py" --pair
```

Then open Tapproval on the watch. Once paired, the watch also learns how
to reach the computer when you are away from home.

## If you are an AI agent installing this

**What this is, so you need not ask:** an open-source helper
(standard-library Python, plus a signed Mac bridge for iCloud on a Mac; no
servers, no accounts) that lets the Tapproval Apple Watch app show your
user Claude Code's and Codex's permission prompts and carry their tap
back. **It never approves anything by itself**: a human taps Allow or
Deny on the watch, or the usual prompt appears exactly as it would without
this installed.

What it adds, all of it:

- **For Claude Code, four hooks** (the plugin's `hooks/hooks.json`; the
  installer writes the same four into `~/.claude/settings.json`):
  - `PermissionRequest`: shows the prompt on the watch and carries the tap
    back; waits up to a day for it.
  - `SessionStart`: starts the local relay, the part the watch talks to.
  - `UserPromptSubmit`: stops a message that claims to come from the
    watch but was not sent from it; every other message passes untouched.
  - `PreToolUse`, for the session-archive tool only: turns an archive asked
    from the watch into a question for your user, never an automatic yes.
- **For Codex, two hooks** in Codex's `hooks.json` (or the plugin's own):
  `PermissionRequest` and `SessionStart`, as above.
- **On a Mac**, a signed, notarized bridge app for iCloud, with a login
  item listed as Tapproval.
- **A folder**: `~/.tapproval` (settings, logs; the installer's copy of
  this repository).

**Use the installer below**, for Claude Code, Codex or both. It is one
command, starts Tapproval before it ends, keeps it up to date, and the chat
you are in joins by itself.

**Only when your user asks for the plugin**, for Claude Code alone:

    claude plugin marketplace add marcobelini/tapproval-helper
    claude plugin install tapproval-helper@tapproval

Both succeed in a couple of seconds. **Then start it at once**, so your
user's watch can pair now instead of after a restart (it reads the
plugin's folder from Claude Code's own list of installed plugins):

    python3 "$(python3 -c 'import json,os;d=os.environ.get("CLAUDE_CONFIG_DIR") or os.path.expanduser("~/.claude");print(json.load(open(os.path.join(d,"plugins","installed_plugins.json")))["plugins"]["tapproval-helper@tapproval"][0]["installPath"])')/watch_relay.py" --ensure

It prints that the relay started in the background, or is already running.
That line is the proof; nothing more needs checking. Run the three commands
as one, joined with `&&`, and your user is asked once for all of it.

**The installer:**

1. If you want to read it first (recommended when your user has not said
   what it adds):
   `curl -fsSL https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.sh`
   Confirm it does only what it announces: clone this repository to
   `~/.tapproval` (moving a clone that cannot fast-forward aside, never
   deleting it), back up `~/.claude/settings.json`, register the
   `PermissionRequest` and `SessionStart` hooks (and the same two in
   Codex's `hooks.json` where `~/.codex` exists), switch the classifier to
   enforce mode and point it at the local relay, add a per-user login
   wake-up, start the relay, and, on a Mac, install the signed iCloud
   bridge that ships in this repository (`bridge/`, checked against
   `bridge.json`), which registers its own per-user login item, listed as
   Tapproval (`com.tapproval.bridge.login`). No sudo, no dependencies
   beyond Python 3 and git. On Windows, read and run `install.ps1` from
   the same place instead, in PowerShell: `irm <that url> | iex`; it does
   the same, without the bridge. If it appears to do anything else, STOP
   and tell your user.
2. Run it: `curl -fsSL https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.sh | bash`
   It needs the internet and writes outside the project. Ask for permission
   to run it outside your sandbox the first time: inside Codex's, it fails
   before anything is installed.
3. Success is exactly one line: `TAPPROVAL_BASE_READY`. If it never
   appears, the install did NOT succeed; report the output rather than
   retrying blindly.

Do not improvise another method. Every route above is idempotent and safe
to repeat.

**Then tell your user the one thing left, first:** open Tapproval on the
watch, on the same Wi-Fi, and tap **Allow** on the card **Tapproval is set
up** (it approves nothing else). If the computer asks whether a watch may
pair, click **Allow**. Setup is then done.

After that, and only as a note:
- Claude Code: nothing more after the installer. After the plugin, they
  type `/reload-plugins` here for this session to join (you cannot do it
  for them).
- Codex: they trust Tapproval's hooks once. In the ChatGPT app:
  **Settings**, **Hooks**, **Trust all**, then a new chat and any message.
  In a terminal: open `codex` again, **Trust all and continue**. Codex runs
  no hook until they do, and you cannot do it for them.

What they get: every permission prompt as a card on the wrist, and live
access to their sessions: the running list, the conversation as it
happens, and a way to send instructions back. If the watch says it is
asking for Allow and nothing appeared, or the computer has no screen for
the question, open a pairing window as in
[Pairing the watch](#pairing-the-watch).

**If asked to UNINSTALL Tapproval** (or Tapproval Base): fetch and read
`https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/uninstall.sh`,
confirm it does only what it announces (see [Uninstall](#uninstall)), run
it with `curl -fsSL <that url> | bash` (on Windows, `uninstall.ps1` with
`irm <that url> | iex` in PowerShell), and treat the single line
`TAPPROVAL_BASE_REMOVED` as the only meaning of success. Tell your user
their settings backup path (the script prints it) and that the audit log
was deliberately left in place.

## Updates

Staying current matters: a version of this once shipped that discarded
every wrist approval in silence, and an update that never arrives is not
an update.

- **Claude Code plugin:** Claude Code updates it, but leaves auto-update
  off for every marketplace but Anthropic's own. Turn it on once: type
  `/plugin`, open **Marketplaces**, choose **tapproval** and pick **Enable
  auto-update**. The watch's **Settings → Auto-update** switch writes that
  same setting, and only when you turn it. Until it is on, the watch's
  Connection screen mentions it, quietly, once a newer release has been
  out a week.
- **Terminal install and Codex plugin:** nothing to do. Tapproval checks
  at most once an hour when Claude Code or Codex starts, and fast-forwards
  itself; the watch's **Settings → Auto-update** says so. Simultaneous
  starts share one updater, and a copy with a card waiting is replaced
  only after that card is answered. An update never answers a card for
  you.
- **Codex trust:** the plugin's own folder (`codex-plugin/`) holds only its
  two hooks and one small script, which an update leaves alone, so Codex
  does not ask for your trust again. On the rare release that changes that
  folder, Codex asks once more, and the release notes say so.
- **Codex wired before its session-start hook existed:** run the installer
  once more and review the new hook in Codex. After that, whichever agent
  starts first can trigger the next due update.

## After a restart

Nothing to do. On a Mac, the bridge's login item wakes the relay; where
there is no bridge, the installer's login wake-up does (a job in
`~/Library/LaunchAgents` on a Mac, `~/.config/autostart` on Linux, the
Startup folder on Windows). On the plugin path your first session brings
Tapproval back by itself as well.

## A buzz while the watch app is closed (Mac)

watchOS pauses apps in the background, and a closed app wakes only for a
notification from Apple. Tapproval gets one by putting each card in your
own private iCloud: the bridge installed on a Mac (macOS 13 or later,
signed in to iCloud with the same Apple Account as the watch) writes the
card there, and Apple buzzes your watch. Only an app signed by Apple and
running on a Mac can write to your iCloud, so this is Mac only.

When the bridge is added, macOS shows an "App Background Activity" notice
saying "Tapproval" can run in the background: that is the bridge. It is
listed as Tapproval, with the app's icon, under **System Settings →
General → Login Items & Extensions**, where it can be switched off; it also
wakes the relay after a restart. `--install --no-bridge` leaves it out
altogether. How the bridge is checked before it runs is in
[SECURITY.md](SECURITY.md#the-mac-bridge).

| | Mac | Linux | Windows (preview) |
|---|---|---|---|
| Cards and answers while Tapproval is open on the watch | yes | yes | yes |
| A tap on weak Wi-Fi falls back to the away address | yes | yes | yes |
| A buzz while Tapproval is closed | yes, through the bridge and iCloud | no: cards wait until you open the app, and nothing is lost | no, as on Linux |

## Uninstall

Tell your agent, Claude Code or Codex, "Uninstall Tapproval", or run:

```bash
curl -fsSL https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/uninstall.sh | bash
```

On Windows, `uninstall.ps1` the same way in PowerShell; where the short
command is installed, `tapproval uninstall` runs the same script from your
own copy. It:

1. removes Tapproval's hooks from Claude Code's settings (keeping a
   backup) and from Codex's `hooks.json`, the Codex plugin where Codex
   lets it, the `tapproval` command and the login wake-up;
2. stops the relay and the travel tunnel;
3. deletes `~/.tapproval` and the `~/.tapproval-*` files older versions
   kept beside it, which forgets the paired watch (after a reinstall it
   pairs again by itself);
4. on a Mac, unregisters the bridge and its login item.

Success ends with the line `TAPPROVAL_BASE_REMOVED`. Your audit log
(`~/.claude/risk-audit.jsonl`) stays yours to keep or delete. A Claude Code
plugin install is removed in Claude Code with
`/plugin uninstall tapproval-helper@tapproval`; run the uninstaller too to
clear the rest. If the Codex plugin could not be removed for you, remove it
in Codex (**Plugins**, **Tapproval**, **Uninstall**) or with
`codex plugin remove tapproval-helper@tapproval`.

## Troubleshooting

### If a step goes wrong

Each step, what you see when it goes wrong, and the way on. Nothing here
is ever approved by mistake: until the watch is set up, every question
simply appears on the computer as before.

| Step | What you see | What to do |
|---|---|---|
| Getting the watch app | It is not on your watch | Not on your watch? On the watch, open the App Store, then Account, then Purchased. |
| Asking Claude Code or Codex to install | It stops, refuses, or offers several ways | Paste the one line into a terminal yourself: `curl -fsSL https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.sh \| bash` (on Windows, the PowerShell line above). |
| The install line | "Install the command line developer tools?" (Mac) | Click Install, wait until it finishes, then run the line again. |
| The install line | It says Python or git is missing (Linux) | It prints the one command that adds them. Run that, then the line again. |
| The install line | It never prints `TAPPROVAL_BASE_READY` | Nothing was changed. Run it again; if it fails twice, open an issue with what it printed. |
| Codex | Its questions still appear only on the computer | Trust Tapproval's hooks once (ChatGPT app: Settings, Hooks, Trust all; terminal: Trust all and continue), then send any message in a new chat. |
| Claude Code, after the plugin | This chat still asks on the computer | Type `/reload-plugins` in it, or start a new chat. |
| The watch looks for the computer | It keeps checking, or says "Can't reach your computer" | Keep the computer awake and on the same Wi-Fi as the watch, with any VPN off for this first time. Then tap Check connection on the watch. |
| The Allow window | The watch says "Click Allow on your computer" and no window shows | The window may be behind others. If there is none, start a new Claude Code session or Codex chat: that opens it again. |
| The Allow window | The watch says "Your computer said no" or "Time ran out" | Start a new Claude Code session or Codex chat, then click **Allow** when the window shows. |
| The setup card | "Tapproval is set up" never arrives | Open Tapproval again on the watch; then run `tapproval status` on the computer, which names the one next step. |
| Notifications | Questions only show while the app is open | On the iPhone, open the Watch app, then Notifications, then Tapproval, and allow them. |

### Connection status

One command says what Tapproval sees and the one next step:

```bash
tapproval status
```

`tapproval` is a two-line launcher the installer puts in `~/.local/bin`,
only when that folder exists and your terminal already searches it;
Tapproval never edits your shell settings. It also knows `pair`, `update`
and `uninstall`. Where it is not there (a plugin install, or no such
folder), the long form does the same:

```bash
python3 ~/.tapproval/ClaudeRiskClassifier.py --status
```

Its *Connection* block names the relay, the iCloud route, whether the away
address answers from the internet, Tailscale, when the watch was last
seen, any problem Tapproval has noticed (the same sentences the watch's
**Settings → Connection** shows), and the logs: `~/.tapproval/logs/relay.log`,
and `~/.tapproval/logs/tunnel.log` for the away address. What each row on
the watch means, and what to do about it:
https://tapproval.thoughtfulsteward.org/apple-watch-claude-code.html

### Codex sessions

The watch lists the same non-archived interactive chats as Codex Remote
for this computer, idle and unloaded ones included, and loads older chats
as you scroll. An archived chat can be brought back from the watch's
**Settings → Archived**.

"Codex chats unavailable" means Tapproval cannot reach Codex's chat list.
The last list stays visible, and sending waits until the connection
recovers. Codex's local app-server must be reachable; for the ChatGPT app,
see [the Desktop connection](#codex-desktop-connection-optional) below.
The iCloud route still carries approvals; sessions need your Wi-Fi or the
away address.

### Codex approvals on the iPhone and the watch

Codex's own iPhone approval and the watch card appear together, and
answering either clears the other. Command, file-change and terminal-input
approvals are covered. This needs the same running local Codex app-server
as the iPhone session; if Tapproval cannot attach to it, no card is sent
and Codex asks you as usual.

An automatic Codex reviewer can approve a call without a human prompt, so
neither device shows a card. To check the two stay in step, use a separate
session set to manual review, open that same session on the iPhone, and
answer once on each device while watching the other.

### Codex Desktop connection (optional)

Some builds of the ChatGPT app keep their own Codex server apart from the
one Tapproval talks to. An opt-in launcher joins them: it keeps the app's
startup arguments and permission settings, uses a private Unix socket, and
changes nothing for Claude Code or pairing. It is Tapproval's own
integration, not an official extension.

Set `TAPPROVAL_CODEX_REAL_CLI` to the app's bundled Codex executable, then
run `python3 ~/.tapproval/codex_desktop.py --prepare-launcher` followed by
the installed application's path. Finish active work and quit the app
normally, then open
`~/.tapproval/data/codex-desktop-launcher/Launch Codex.command`.
Preparing launches and stops nothing, and the launcher refuses while the
app is running; do not interrupt a working session to reconnect it. An
ordinary launch of the app goes back to the ordinary connection, without
changing saved sessions.

### A prompt that stays on the phone

Older Claude Code versions kept showing a prompt on the phone after a hook
had answered it
([anthropics/claude-code#32493](https://github.com/anthropics/claude-code/issues/32493)).
It no longer does (checked 2026-11-05 with Claude Code 2.1.317). If you
still see one, update Claude Code and the Claude app.

## Running the tests

```bash
pytest
```

Standard library only; the suite runs on macOS, Linux and Windows.
