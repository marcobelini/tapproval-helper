#!/bin/bash
# Tapproval helper — one-line install, nothing to keep running.
#
#   curl -fsSL https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.sh | bash
#
# Installs onto the computer where Claude Code runs (laptop is fine).
# Registers the risk-triage hook, wires the relay to start itself with
# every Claude Code session, and adds a login wake-up so a reboot never
# needs a hand — after this, close the terminal and forget it.
# Standard library Python only; Bonjour + a secure tunnel handle the rest.
set -euo pipefail

DIR="$HOME/.tapproval"
REPO="https://github.com/marcobelini/tapproval-helper.git"

if [ -d "$DIR/.git" ]; then
  # A fast-forward can fail for good reasons (a rewritten history, a local
  # edit, a half-finished clone). Swallowing that with `|| true` left the
  # install frozen on old code forever, with nothing said — so fall back to
  # a fresh clone, keeping the old one aside rather than deleting it.
  if ! git -C "$DIR" pull -q --ff-only 2>/dev/null; then
    echo "update: fetching a fresh copy (the existing one could not fast-forward)"
    # Cloned beside it first, and swapped in only once the clone is whole.
    # Moving the old one aside before cloning left no install at all when
    # the clone failed for the same reason the pull did — a network blip —
    # while every hook still pointed here (2026-10-19 review).
    fresh="$DIR.fresh-$$"
    rm -rf "$fresh"
    if git clone -q --depth 1 "$REPO" "$fresh" </dev/null; then
      # The installed Mac bridge, the helper's data (the paired watches'
      # keys among it), its logs and the user's site rules live in the
      # checkout but are not part of it (gitignored): they move with the
      # install, not with the old copy. site-rules.json stayed behind until
      # the 2026-11-21 review, and every sensitive-host rule went quietly.
      # Each step is checked: under set -e a move that failed halfway
      # stopped the script with the watches' keys in $fresh, where nothing
      # looks (2026-10-24 review). On any failure what moved goes back.
      superseded="$DIR.superseded-$(date +%Y%m%d-%H%M%S)"
      swapped=yes
      for kept in bridge-app data logs site-rules.json; do
        if [ -e "$DIR/$kept" ] && ! mv "$DIR/$kept" "$fresh/$kept"; then
          swapped=no
          break
        fi
      done
      if [ "$swapped" = yes ] && mv "$DIR" "$superseded"; then
        if ! mv "$fresh" "$DIR"; then
          if ! mv "$superseded" "$DIR"; then
            # Neither copy is where the hooks look, and nothing here may be
            # deleted: say where both are and stop (2026-11-14 review; the
            # script used to end on this line under set -e without a word).
            echo "update: stopped halfway and could not put the install back." >&2
            echo "  The installed copy is in:  $superseded" >&2
            echo "  The paired watches' keys:  $fresh/data" >&2
            echo "  Put it back by hand: move the first to $DIR, then move" >&2
            echo "  bridge-app, data, logs and site-rules.json from $fresh into it." >&2
            exit 1
          fi
          swapped=no
        fi
      else
        swapped=no
      fi
      if [ "$swapped" = no ]; then
        left=""
        for kept in bridge-app data logs site-rules.json; do
          if [ -e "$fresh/$kept" ] && [ ! -e "$DIR/$kept" ]; then
            mv "$fresh/$kept" "$DIR/$kept" || true
          fi
          if [ -e "$fresh/$kept" ]; then left="$left $kept"; fi
        done
        # Never delete what still holds something kept: a move back that
        # failed went with $fresh, the paired watches' keys among it
        # (2026-11-22 review).
        if [ -n "$left" ]; then
          echo "update: stopped halfway. $fresh still holds:$left" >&2
          echo "  Move them into $DIR by hand." >&2
        else
          rm -rf "$fresh"
        fi
        echo "update: could not swap in the fresh copy; keeping the one installed" >&2
      fi
    else
      rm -rf "$fresh"
      echo "update: could not fetch a fresh copy either; keeping the one installed" >&2
    fi
  fi
elif [ -d "$DIR" ]; then
  # A folder that is not a checkout. Where the helper came as a Claude Code
  # plugin, the Mac bridge (bridge-app/), its data and its logs already live
  # here, and git clone refuses a folder that is not empty: make it a
  # checkout in place, keeping what is there. The repository's .gitignore
  # names all three.
  git -C "$DIR" init -q
  git -C "$DIR" remote add origin "$REPO" 2>/dev/null \
    || git -C "$DIR" remote set-url origin "$REPO"
  git -C "$DIR" fetch -q --depth 1 origin main
  git -C "$DIR" checkout -q -f -B main --track origin/main
else
  git clone -q --depth 1 "$REPO" "$DIR" </dev/null
fi

# Which agents were here before the install, for the next steps at the
# end: the install itself creates Claude Code's settings folder.
had_codex=""
if [ -d "${CODEX_HOME:-$HOME/.codex}" ]; then had_codex=1; fi
had_claude=""
if command -v claude >/dev/null 2>&1 || [ -d "$HOME/.claude" ]; then had_claude=1; fi

# One call: --watch wires enforce mode and the relay address so the first
# card reaches the wrist. As two calls the transcript promised "shadow
# mode, work a week" and, three lines later, "wrist approvals are ON".
# Neither reads this script's input (</dev/null): under `curl | bash` that
# input is the rest of this script, and the relay --ensure leaves running
# inherited it and swallowed every line below, so no one ever saw the ready
# line or the next steps (found 2026-12-01, recording a first install).
python3 "$DIR/ClaudeRiskClassifier.py" --install --watch </dev/null
python3 "$DIR/watch_relay.py" --ensure </dev/null

echo ""
echo "TAPPROVAL_BASE_READY"
echo "OK: Tapproval is ready. Keep this computer on and awake: while it sleeps,"
echo "    your agent pauses and the watch waits."
echo "    No watch app yet? https://apps.apple.com/app/tapproval/id6805869018"
echo "    or the beta, where the unlock is free: https://testflight.apple.com/join/DWQq5jqa"
echo "    Downloaded it but it's not on the watch? On the iPhone, open the"
echo "    Watch app and tap Install under Available Apps."
# The one step left comes first, then the agents' own notes. An agent that
# ran this repeats these lines in this order: with the notes first, Codex
# told its user to trust the hooks before opening the watch (2026-12-09).
# Tapproval is already running (--ensure above), so the watch can pair now;
# what each agent needs before it sends its own questions follows, as a
# note, not as a step, in the order the guide gives (INSTALL.md).
echo ""
echo "Next: open Tapproval on your watch, on the same Wi-Fi, and tap Allow on the"
echo "     card \"Tapproval is set up\"."
if [ -n "$had_codex" ] || [ -n "$had_claude" ]; then
  echo ""
  echo "After that:"
  if [ -n "$had_codex" ]; then
    echo "  Codex: when it next starts, choose \"Trust all\" for Tapproval's two hooks"
    echo "     (in the ChatGPT app: Settings, Hooks). Until then it asks on the computer."
  fi
  if [ -n "$had_claude" ]; then
    echo "  Claude Code: your next session sends its questions to the watch."
  fi
fi
