# Contributing to Tapproval

Thank you for looking. Tapproval is a remote control for Claude Code and
Codex on Apple Watch; this repository is the free, open-source part that
runs on your computer. The watch app itself is not in this repository.

## Found a problem?

[Open an issue](https://github.com/marcobelini/tapproval-helper/issues/new/choose).
The form asks which agent, which computer and which version you run. The
output of `tapproval status` (or `python3 ~/.tapproval/ClaudeRiskClassifier.py --status`)
helps most. Look it over first, and remove anything you would rather not
post publicly, such as a computer name or an address.

A security problem is reported privately, never in a public issue:
see [SECURITY.md](SECURITY.md).

Questions are welcome by e-mail too: tapproval@thoughtfulsteward.org.

## Changing the code

Pull requests are welcome. This repository is published from the
project's main repository, so an accepted change is carried over there
and comes back here with the next release.

The rules that are not matters of taste, because breaking one breaks the
tool:

1. **Standard library only.** The hook runs under whatever `python3` is on
   the user's PATH. No dependencies, no `requirements.txt`.
2. **stdout carries the decision.** In hook mode the agent reads stdout as
   JSON. Everything else goes to stderr.
3. **Fail closed.** Anything unrecognised, unparseable or ambiguous goes to
   the human. A CRITICAL request is never approved automatically.
4. **A new classification rule comes with a test** that asserts its tier.

## Tests

```bash
pytest
```

They run on macOS, Linux and Windows, on Python 3.9 to 3.13, for every
pull request.
