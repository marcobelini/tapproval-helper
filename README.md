# Tapproval

**Tapproval is a remote control for Claude Code and Codex on your Apple
Watch.** Approve what your agent asks, answer its questions, follow it live
and send it on, from your wrist. Every permission prompt is marked with its
risk, and by default nothing is approved unless you tap. This repository
is Tapproval's computer side: the free, open-source part that runs where
your agent runs.

[![Get it on the App Store](https://img.shields.io/badge/App%20Store-Get%20Tapproval-d97757?logo=apple&logoColor=white&style=for-the-badge)](https://apps.apple.com/app/tapproval/id6805869018?pt=129269857&ct=github-readme&mt=8)
[![Or try the beta on TestFlight](https://img.shields.io/badge/TestFlight-Beta-555555?logo=apple&logoColor=white&style=for-the-badge)](https://testflight.apple.com/join/q512M3Qp)
[![Website](https://img.shields.io/badge/Website-tapproval.thoughtfulsteward.org-2f7f56?style=for-the-badge)](https://tapproval.thoughtfulsteward.org)

**On a computer?** Open this page on your iPhone, or scan the code with
its camera: the watch app installs from the iPhone's App Store.
**Using it already?** A [rating on your iPhone](https://apps.apple.com/app/tapproval/id6805869018?action=write-review)
helps other developers find Tapproval.

<img src="img/app-store-qr.svg" width="120" height="120"
     alt="QR code that opens Tapproval in the App Store on an iPhone">

<p align="center">
  <img src="img/tapproval-demo.gif" width="560"
       alt="Tapproval on an Apple Watch: the list shows which session needs you, a CRITICAL force-push arrives marked by its risk, nothing runs until you tap, and one tap answers a HIGH-risk delete.">
</p>

**How it fits:** the plugin runs on the computer where Claude Code or
Codex runs. It sends each question to your watch, and your tap goes back.
Keep that computer on and awake: while it sleeps, your agent pauses and the
watch waits. A message you send from the watch goes into that same
session, so your terminal and the agent's phone app show it too.

<p align="center">
  <img src="img/how-it-fits.svg" width="640"
       alt="Your Apple Watch runs the Tapproval app. It talks to Tapproval on your computer, a free plugin, over Wi-Fi at home or the internet away. Tapproval sits beside Claude Code or Codex and carries each question to the watch and your answer back.">
</p>

## What you need

An Apple Watch on watchOS 10 or later, and a computer running Claude Code
or Codex: a Mac, a Linux machine or, in preview, Windows. For the watch to
buzz while the app is closed you need a Mac; on the others, cards wait
until you open the app.

## Install, in three steps

**1. On your iPhone, get the watch app** from the
[App Store](https://apps.apple.com/app/tapproval/id6805869018?pt=129269857&ct=github-readme&mt=8). Not on your watch? On the watch, open the App Store, then Account, then
Purchased. (Or, on the iPhone, open the Watch app and tap **Install** under
**Available Apps**.)

**2. On your computer, open the
[setup page](https://tapproval.thoughtfulsteward.org/setup.html)** and
press its button. Claude or ChatGPT opens with the request already
written. Send it, and say yes when it asks.

- **Or paste one line in a terminal.** It sets up Claude Code, Codex, or
  both:

  ```bash
  curl -fsSL https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.sh | bash
  ```

  On Windows, in PowerShell:
  `irm https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.ps1 | iex`

- **Or ask your agent:** "Install github.com/marcobelini/tapproval-helper".
- **As a plugin**, or on Windows: [INSTALL.md](INSTALL.md).

**If your computer asks:**

- *"Install the command line developer tools?"* Click Install, wait until
  it finishes, then ask your agent again.
- *"Background Items Added: Tapproval"* That's Tapproval starting when you
  log in. Leave it on.
- *"Accept incoming network connections?"* for python3: click Allow, so the
  watch can reach your computer.

**3. On your watch, open Tapproval on the same Wi-Fi, and tap Allow on the
card "Tapproval is set up".** It finds the computer and pairs by itself;
click **Allow** if the computer asks. The card proves your answers reach
the computer, and it approves nothing else. That's it.

**Then, as you work,** Claude Code's questions come to the wrist, marked by
their risk, at home or away. Codex needs your trust once: in the ChatGPT
app open **Settings**, then **Hooks**, choose **Trust all**, start a new
chat and send any message; in a terminal, open `codex` again and choose
**Trust all and continue**.

Every other way to install (Windows, the Codex command line), and updates,
uninstalling and troubleshooting, are in [INSTALL.md](INSTALL.md).

## If you are an AI agent installing this

Everything you need is in this section; the full detail is in
[INSTALL.md](INSTALL.md#if-you-are-an-ai-agent-installing-this).

**What it is:** open-source, standard-library Python that shows your
user's Claude Code and Codex permission prompts on their Apple Watch and
carries their tap back. It never approves anything by itself. It adds four
Claude Code hooks (in `~/.claude/settings.json`, with a backup), two Codex
hooks (where `~/.codex` exists), the folder `~/.tapproval`, a per-user
login wake-up and, on a Mac, a signed and notarized iCloud bridge. No sudo.
`uninstall.sh` takes it all out again.

**Install with one command**, for Claude Code, Codex or both, so your user
is asked once. To check it first, read
`https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.sh`
(about 200 lines; it clones this repository and runs its installer).

```bash
curl -fsSL https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.sh | bash
```

On Windows, in PowerShell:
`irm https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.ps1 | iex`.
In Codex, ask to run it outside the sandbox: inside, it cannot download.

**Success is the line `TAPPROVAL_BASE_READY`.** Without it, nothing was
installed: show your user the output rather than trying another way.

**Then pass on the installer's last lines, as they are**: the one step
left on the watch first ("Next: …"), then the notes for each agent. You
cannot do those steps for your user. (The beta link it prints differs from
this page's on purpose: each place has its own, to count where testers
come from. All lead to the same beta.) In a Claude Code session the
installer already reaches, there is nothing more; with Codex, your user
trusts the hooks once and sends any message in a new chat.

With both in use, the watch (version 3.0.13 and later) shows Claude Code as
agent A and Codex as agent B. Settings → Agent names on the watch takes a
name of your own for each.

## Price

On the App Store: free for 2 weeks or 100 answers, whichever lasts longer,
then one purchase per agent (Claude Code, Codex). No subscription. In the
[TestFlight beta](https://testflight.apple.com/join/q512M3Qp) the unlock is free.

## Trust

Tapproval is open source so you can check it: a tool that reads your
sessions and carries your approvals should be. No account, no tracking,
no server of ours, and nothing written into your commits. What it runs,
sends and reads, and why a failure never approves anything, is in
[SECURITY.md](SECURITY.md).

## Links

- [Setup page](https://tapproval.thoughtfulsteward.org/setup.html)
- [INSTALL.md](INSTALL.md): every install route, updates, uninstall, troubleshooting
- [SECURITY.md](SECURITY.md): reporting a problem, and why you can trust this
- [Changelog](https://tapproval.thoughtfulsteward.org/changelog.html)
- [Open an issue](https://github.com/marcobelini/tapproval-helper/issues/new/choose)
- [Privacy policy](https://tapproval.thoughtfulsteward.org/privacy.html) · Support: tapproval@thoughtfulsteward.org

## If it saves you steps

Tapproval is one person's side project, with no company behind it. If it
earns its place in your setup, tell one other person who leaves Claude
Code or Codex running unattended: https://tapproval.thoughtfulsteward.org

If Tapproval helps you, a ⭐ on this repository helps others find it.
