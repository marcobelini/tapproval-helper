# Security

Tapproval decides whether a tool call reaches you or runs, so a bug here is
a bug in someone's permission boundary. Reports are welcome and will be
taken seriously.

## Reporting

Open a [private security advisory](https://github.com/marcobelini/tapproval-helper/security/advisories/new),
or e-mail **tapproval@thoughtfulsteward.org** if you would rather not use
GitHub. Please say what you did, what happened, and what you expected.

You will get an acknowledgement within a few days. This is a small project
with one maintainer, so there is no bounty: only credit, if you want it,
and a fix.

## Disclosure

The fix comes first, then the account of it. Once a fixed release is out,
we write up what was wrong, since when, who could have used it, and the fix,
on the [security page](https://tapproval.thoughtfulsteward.org/security.html)
and in the release notes. If you reported it, we agree the date with you,
and it is no later than 90 days after your report unless you ask for
longer. A problem that is not yet fixed is not described in public.

## Why you can trust this

- **You can read all of it.** Tapproval is twelve standard-library Python
  files, and the Codex plugin adds one small script. There are no
  dependencies, so no outside code to worry about. On a Mac it also
  installs a small bridge app for the iCloud route, signed and notarized;
  its source is in `bridge/` ([The Mac bridge](#the-mac-bridge), below).
- **No Tapproval servers, ever.** No accounts, no telemetry. At home,
  prompts travel straight between your computer and your watch. Away from
  home they go over your tailnet or a tunnel (Cloudflare) behind a secret
  path, passing through only and stored nowhere. On a Mac, a card can also
  wait in your own private iCloud database until it is answered.
- **Encrypted on every road.**
  - On your Wi-Fi and over Tailscale, the watch talks to this computer over
    an encrypted connection. It uses a certificate the computer made for
    itself, which the watch accepts only after the computer has proven it
    holds your pairing key.
  - On the travel address, every message is sealed with a key only your
    watch and your computer hold, so Cloudflare carries data it cannot
    read.
  - In iCloud, a card's details, a plan's text and the pairing key sit in
    CloudKit's encrypted fields. With Apple's Advanced Data Protection on,
    only your own devices can open them. The headline and the risk mark
    stay readable, because Apple builds the buzz from them, and so do the
    project and session names, a question's answer choices, your answer
    until the computer takes it, and the travel address.

  Old watch apps are the exception; see
  [What is known and accepted](#what-is-known-and-accepted).
- **`127.0.0.1` is not a computer of ours.** You will see that address in
  the code and in the hook it installs. It is *loopback*, the address every
  computer keeps for itself: "this machine", whoever runs it. Nothing in
  Tapproval names a particular machine, and nothing goes through the
  author's. Your watch finds your computer on your own network (Bonjour)
  rather than being told where to go, so installing Tapproval makes your
  computer, and only yours, the thing your watch talks to.
- **Nothing is decided for you.** The risk tiers are labels for your
  glance. Nothing is auto-allowed by default, and the CRITICAL tier never
  can be. A relay that is down, slow or confused never grants an approval.
- **Your key is the lock, not your Wi-Fi.** Every request for real data
  carries a key that belongs to one device, whichever network it arrives
  on: the local network, your tailnet or the travel tunnel. Seeing the
  travel address is not holding the key. On a Mac, your watch gets its key
  through your own private iCloud, so the key never appears on screen.
  Elsewhere it gets it through the first pairing window, which asks at the
  computer before any key leaves. A stranger on the same café Wi-Fi has no
  way to get it. (Earlier versions trusted anything on your local network;
  that is fixed.)
- **Everything is on the record.** Every decision goes into a local audit
  log, `~/.claude/risk-audit.jsonl`, that you can read. It records what the
  card showed (the command or file path in question) and the project
  folder's name, never the folders above it. It stays on your computer.
- **Leaving is one sentence.** Say "Uninstall Tapproval" to either agent
  and it removes everything but the audit log
  ([INSTALL.md](INSTALL.md#uninstall)).

## The journey of one approval

1. Your agent, Claude Code or Codex, wants to run something that needs
   permission, so it pauses and runs Tapproval's hook.
2. The hook reads the command and marks how risky it is. By default the
   mark is a label for your glance; nothing is decided for you.
3. The hook checks whether you would even have been asked. If your own
   settings already allow this command, no card is sent: the wrist only
   ever shows what your agent would have asked you.
4. The card goes to the relay, a small always-listening part of Tapproval
   on the same computer.
5. Your watch, which found that computer by itself, asks every couple of
   seconds whether anything is waiting.
6. You tap. The answer travels back, and the hook hands it to your agent.
   With Codex, the same question also shows in Codex's own prompt, and
   answering in either place clears the other.
7. If your answer never arrives, Tapproval says nothing, and your agent
   asks you exactly as it would without any of this.

Step 7 is the rule the whole design is built around: **an unanswered
question is never a granted one.**

## What Tapproval runs, sends, fetches and reads

Anthropic's plugin directory asks every plugin to say this plainly, and you
should not have to read the code to learn it. Nothing on this list reaches
a server of ours; there is none.

**Runs on your computer**

- The hook, `ClaudeRiskClassifier.py`, each time Claude Code or Codex asks
  permission. It labels the prompt and offers it to the watch. With no
  watch paired it changes nothing.
- The relay, `watch_relay.py`, started with each session. It listens on
  this computer (ports 8977–8979: loopback, your own network, and the
  travel address's local end) and carries cards out and answers back.
  `watch_dashboard.py` gives the watch your session list and the live
  thread. The `codex_*.py` files do the same for Codex, through Codex's
  own local server, which Tapproval starts if a wrist message needs it.
- `watch_permission_tool.py`, when work sent from the watch runs as a
  separate background run (because the session is not open, is in bypass
  or plan mode, or the message is a command). No hook fires there, so
  Claude Code asks this tool instead. It raises the same card and, if
  nobody answers, denies in words.
- Bonjour (`dns-sd`), so your watch finds this computer on your own Wi-Fi
  without being told an address. Tailscale is used only if you already run
  it.
- On a Mac, the signed and notarized bridge (a login item, listed as
  Tapproval). It puts a waiting card into your own private iCloud so a
  closed watch still buzzes. It ships inside this repository; Tapproval
  downloads no other program.
- `cloudflared`, only if you installed it yourself. It opens the travel
  address for the days your iPhone is off.
- Your agents' own programs, `claude` and `codex`, when you ask from the
  watch: to open a new session, to carry on with one that is closed, or to
  sign in again.

The other Python files hold shared rules (`tapproval_wire.py`), the
differences between macOS, Linux and Windows (`tapproval_host.py`), the
bridge's installer (`bridge_install.py`) and a crash recorder
(`crash_report.py`).

**Sends**

- Cards to your watch: the command or file path in question, its risk
  mark, the project folder's name and the question text, encrypted on
  every road as described above.
- To the same watch, over the same roads: your session list, the
  conversation you open, with its pictures, and your day's activity.
- On a Mac, into your own iCloud through the bridge: the same card, the
  pairing key and the computer's addresses, so an away watch finds its way
  back, and a notice with the session's name when an answer to a message
  from the watch is ready.
- Nothing else. No telemetry and no analytics. `crash_report.py` keeps
  Tapproval's own crashes on your computer and shows them on the watch. It
  sends nothing without a mail key, and an installed copy has none.

**Fetches**

- Tapproval's release list from `api.github.com`, once a day, so the watch
  can quietly say when your copy is a week or more behind. Nothing of yours
  goes with the request. Setting `TAPPROVAL_RELEASES_URL` to empty turns it
  off.
- A terminal or Codex plugin install updates its own git copy (a
  fast-forward) at most once an hour, and only to a release tag signed
  with a key the developer keeps offline, as listed in `allowed_signers`
  in the copy you already run; it refuses anything else. (Up to helper
  1.1.157 it took the newest commit; from the release after it, signed
  tags only.) A Claude Code
  plugin install is updated by Claude Code, not by Tapproval.

**Reads and writes**

- Reads:
  - `~/.claude/settings.json` and a project's own `.claude` settings, to
    know your permission rules, so the wrist shows only what Claude Code
    would have asked;
  - Claude Code's transcripts under `~/.claude/projects` and
    `~/.claude/sessions`, for the session list and the live thread;
  - the names of your skills and commands, for the watch's list of them;
  - the names and git origins of your code folders, for New session;
  - `~/.claude.json`, to know which folders you already trust;
  - on a Mac, the Claude app's own record of its sessions, to see that one
    was archived;
  - `~/.codex`, if Codex is in use.
- Writes:
  - the audit log;
  - its own files under `~/.tapproval`;
  - the hook entries in Claude Code's settings and in Codex's
    `hooks.json`;
  - one mark in `~/.claude.json`, when you start a session from the watch in
    a folder Claude Code has not opened before: that you trust it, which
    Claude Code would have asked. A folder that brings its own settings or
    tool servers is never marked; that question waits at the computer;
  - a project's `.claude/settings.local.json`, only when you choose "don't
    ask again" (described below);
  - something that wakes it at login: on a Mac the bridge's login item (or,
    where the bridge cannot run, a job in `~/Library/LaunchAgents`); on
    Linux `~/.config/autostart/tapproval-base.desktop`; on Windows
    `Tapproval Base.cmd` in your Startup folder;
  - where `~/.local/bin` is already on your PATH, a two-line `tapproval`
    launcher there (`tapproval.cmd` on Windows), never over a `tapproval`
    that is not ours.

Uninstalling removes all of it except the audit log, which stays yours,
and the folders you trusted and the questions you said not to ask again,
which are Claude Code's own settings by then.

## What counts

- Anything that makes the classifier auto-allow a call it should pass to
  you. `CRITICAL` must never be auto-allowed, whatever the settings say.
- Anything that lets someone who is not the owner read session data,
  answer a prompt, fake a card, or send text into a live session.
- Anything that leaks a key, a transcript, or command text off the machine
  by a route this document does not describe.

## What is known and accepted

- **A program running as you, on your machine, can talk to the local
  relay.** Tapproval does not defend against a machine that is already
  compromised: such a program can read the key file too. Another account on
  the same Mac cannot, and neither can a port-forward into it. Loopback
  alone opens only `/health`; everything else takes the key file, which
  only your own user account can read. A prompt needs it as well: the hook
  signs each card with it, and believes an answer only if it proves the key
  back.
- **The audit log records command text** (with anything shaped like a
  password or token blanked out) and stays on your computer.
- **A message from the wrist can become a turn of a session you have
  open.** It is written to that session's inbox socket only if all of these
  hold: the socket sits in Claude Code's own socket folder, is a real socket
  rather than a link, is owned by you, and is held by that session's own
  process. It then runs under that session's permission mode and hook. It
  is never posted to a session in bypass or plan mode, and a command is
  never posted there.
- **With Codex, a message from the wrist goes into the chat through Codex's
  own local server**, and only the one that has that chat open. It is words
  only, never a command. The turn runs without network access, with writes
  limited to the workspace, and anything else is sent back to you for
  approval. A chat that this connection cannot limit this way is refused.
- **The Codex plugin downloads Tapproval, then steps aside.** Its first
  session start copies this repository into `~/.tapproval` over HTTPS, as
  the terminal installer does. From then on its two hooks only hand over to
  that copy, which updates itself. Codex runs the plugin's hooks only after
  you choose **Trust all** for them (on the plugin's page in the ChatGPT
  app, or in Settings, Hooks). It asks again if the plugin's own folder
  changes; it does not ask when Tapproval updates, because Tapproval's code
  is outside that folder.
  **What Trust all allows:** two commands, one at each session start
  (download or start Tapproval) and one at each question Codex would ask
  you (show it on your watch). Both run outside Codex's sandbox, as every
  hook does, and neither approves anything by itself. That is the trade:
  one trust click covers every update, in exchange for trusting what this
  repository publishes, as a terminal install does.
- **Encryption, in detail, and the old watches it leaves out.** Since watch
  app 2.1, with a helper of 1.1.74 or later:
  - On the local network and the tailnet the watch uses TLS to the
    helper's own certificate. It learns that certificate only from an
    answer carrying the relay's proof, then pins it per host.
  - On the travel tunnel, where Cloudflare ends TLS, each body is sealed
    end to end (ChaCha20-Poly1305, key derived from the device key, bound
    to method and path).
  - Request signing stays on every direct road.
  - Pairing uses the same encryption as everything else: the watch's own
    key comes back sealed with ChaCha20-Poly1305 for the key it signed
    with. The older home-made seal is retired, so a watch app older than
    3.0 is asked to update before it can pair; a watch already paired is
    unaffected.
  - In iCloud, with Mac bridge 1.0.2 or later, a card's details, the device
    key and the certificate fingerprint are in CloudKit's encrypted fields.
    A plan's text also had a readable copy up to bridge 1.1.5.

  **What is accepted, for now:** the helper keeps its plain listener and
  plain tunnel bodies for watch apps before 2.1. It also writes readable
  iCloud copies on a Mac until that Mac's own watch has shown it runs 2.1
  (bridge 1.0.3). On those paths an older watch is protected by the signing
  alone: someone who can see the traffic, such as Cloudflare on the tunnel,
  or Apple in iCloud without Advanced Data Protection, could read what it
  carries. Closing the plain paths is a later release's decision.
- **On the iCloud route, your Apple ID is the key.** With the Mac bridge,
  the watch learns its first key from your private iCloud, and answers can
  travel back the same way. So anyone who controls your Apple ID could
  answer a prompt. Protect it with two-factor authentication. A second key
  stored beside the first would add nothing, and a key kept anywhere else
  would end automatic pairing.
- **For Claude Code, "don't ask again" on the watch writes what the
  terminal's would**, once the watch shows the terminal's row (the helper
  is ready since 1.1.57). The terminal's words appear only where Claude
  Code itself offers that row, and the tap writes only what that row
  applies: either a rule for the exact command (or the web host) in the
  project's `.claude/settings.local.json`, or a switch to accept edits for
  this session. It never writes to your user or shared project settings,
  never on a CRITICAL card, and never anything Tapproval cannot read word
  for word. Until then the watch offers "Always allow for this session",
  which the relay remembers until it restarts and which writes nothing.
  Codex cards are answered once: the watch offers no "don't ask again" for
  Codex.

## The Mac bridge

On a Mac, the helper installs a small app, the bridge. It copies each
waiting card into your own private iCloud and carries your answers back. It
holds the helper's key file and copies the device key into that same
private database, which only your Apple Account can read. It runs as a
per-user login item (`com.tapproval.bridge.login`, bundle id
`app.tapproval.bridge`), listed as Tapproval in Login Items.

- **What is trusted, in order:**
  1. the SHA-256 in `bridge.json`, for the zip that ships inside the helper
     in `bridge/` (nothing is downloaded from anywhere else);
  2. a code requirement that `codesign` checks: Apple's chain, a Developer
     ID Application certificate, team `K2RX2Y5896` and bundle id
     `app.tapproval.bridge`;
  3. Gatekeeper's "Notarized Developer ID".

  A copy that fails any of these is thrown away, and the bridge already
  there keeps running.
- **Not reproducible.** The bridge is built, signed and notarized on the
  developer's Mac, so a copy cannot be rebuilt bit for bit from the source
  in `bridge/`. The source is published so it can be read; the signature
  and Apple's notarization are what tie a download to that developer. The
  signature names the developer as Apple knows them, the same name the App
  Store shows for Tapproval. No other file in this repository carries it,
  and the release checks for personal details read text files, not the
  inside of the signed zip.
- **Check a copy by hand:**

  ```bash
  shasum -a 256 ~/.tapproval/bridge/TapprovalBridge-*.zip   # compare with bridge.json
  # on a plugin install the zip is under
  # ~/.claude/plugins/cache/tapproval/tapproval-helper/*/bridge/
  codesign -dv ~/.tapproval/bridge-app/Tapproval.app   # TeamIdentifier=K2RX2Y5896
  spctl -a -t exec -vv ~/.tapproval/bridge-app/Tapproval.app  # Notarized Developer ID
  # (TapprovalBridge.app before bridge 1.1.0)
  ```

- **Turning it off.**
  `python3 ~/.tapproval/ClaudeRiskClassifier.py --install --no-bridge`
  removes it and keeps it out; the uninstaller removes it with everything
  else.

## Design rules we will not trade away

- Loopback alone opens only `/health`. A caller on this computer shows the
  key file, and every other caller shows a device key.
- The travel tunnel's secret path is an address, never a credential.
- A watch learns the helper's certificate only from an answer the relay
  has proven, never from the network alone.
- Failure is closed: anything unreadable, unreachable or unclear ends with
  the prompt appearing where it always would.
