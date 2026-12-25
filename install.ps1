# Tapproval helper for Windows: one-line install, nothing to keep running.
#
#   irm https://raw.githubusercontent.com/marcobelini/tapproval-helper/main/install.ps1 | iex
#
# install.sh's twin for PowerShell (2026-10-28: the helper runs on every
# host). Installs onto the computer where Claude Code runs, registers the
# risk-triage hook, and wires the relay to start itself with every Claude
# Code session. Needs Git for Windows and Python 3.9 or later, and gets them
# with Windows' own installer (winget) where they are missing; standard
# library Python only. Windows PowerShell 5.1 and PowerShell 7 alike.
$ErrorActionPreference = "Stop"

$Dir = Join-Path $HOME ".tapproval"
$Repo = "https://github.com/marcobelini/tapproval-helper.git"

function Find-Python {
    # The py launcher first: python.org's installer always brings it, and a
    # bare "python3" on Windows is often the Store's placeholder, which
    # opens the Store instead of running anything. It complains as it does,
    # and Windows PowerShell 5.1 takes any complaint for the end of the
    # script while errors stop it: here they only mean "try the next one".
    $ErrorActionPreference = "Continue"
    foreach ($candidate in @(@("py", "-3"), @("python"), @("python3"))) {
        $exe = Get-Command $candidate[0] -ErrorAction SilentlyContinue
        if (-not $exe) { continue }
        $rest = @($candidate | Select-Object -Skip 1)
        $path = & $exe.Source @rest -c "import sys; print(sys.executable) if sys.version_info >= (3, 9) else sys.exit(1)" 2>$null
        if ($LASTEXITCODE -eq 0 -and $path) { return $path.Trim() }
    }
    return $null
}

function Get-WithWindows($name, $id, $scope) {
    # A fresh PC has neither Git nor Python (2026-12-17). Windows' own
    # installer gets them; what it is about to do is said first.
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Write-Host "Tapproval needs $name, which is free. Getting it with Windows' own installer."
        Write-Host "  If Windows asks whether it may make changes, click Yes."
        $ask = @("install", "--id", $id, "--exact", "--source", "winget", "--silent",
                 "--accept-package-agreements", "--accept-source-agreements") + $scope
        & winget @ask | Out-Host
        # This window still has the search path it opened with.
        $env:Path = (@($env:Path) + @("Machine", "User" |
            ForEach-Object { [Environment]::GetEnvironmentVariable("Path", $_) }) |
            Where-Object { $_ }) -join ";"
    }
}

# Both are looked for before anything is changed.
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    $page = "https://git-scm.com/downloads/win"
    Get-WithWindows "Git" "Git.Git" @()
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
        throw "Tapproval is not installed yet: this computer lacks Git. Get it from $page, install it, then run this again in a new window."
    }
}
$Python = Find-Python
if (-not $Python) {
    $page = "https://www.python.org/downloads/windows/"
    Get-WithWindows "Python" "Python.Python.3.13" @("--scope", "user")
    $Python = Find-Python
    if (-not $Python) {
        throw "Tapproval is not installed yet: this computer lacks Python 3.9 or later. Get it from $page, install it, then run this again in a new window."
    }
}
$NoDownload = "Tapproval is not installed yet: it could not be downloaded. Check that this computer is on the internet, then run this again."

if (Test-Path (Join-Path $Dir ".git")) {
    $ErrorActionPreference = "Continue"     # as in Find-Python: a refusal is an answer
    git -C $Dir pull -q --ff-only 2>$null
    $pulled = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($pulled -ne 0) {
        # As install.sh: a fresh clone beside it, swapped in only once whole,
        # carrying the helper's data (the paired watches' keys), logs and site rules.
        Write-Host "update: fetching a fresh copy (the existing one could not fast-forward)"
        $fresh = "$Dir.fresh-$PID"
        if (Test-Path $fresh) { Remove-Item -Recurse -Force $fresh }
        git clone -q --depth 1 $Repo $fresh
        if ($LASTEXITCODE -eq 0) {
            $superseded = "$Dir.superseded-" + (Get-Date -Format "yyyyMMdd-HHmmss")
            try {
                foreach ($kept in @("data", "logs", "site-rules.json")) {
                    $from = Join-Path $Dir $kept
                    if (Test-Path $from) { Move-Item $from (Join-Path $fresh $kept) }
                }
                Move-Item $Dir $superseded
                Move-Item $fresh $Dir
            } catch {
                # The installed copy goes back first: until it is there the
                # kept items have nowhere to go. They used to be moved first,
                # into a folder that was gone, and were then deleted with
                # $fresh, the paired watches' keys among them (2026-11-22 review).
                if ((Test-Path $superseded) -and -not (Test-Path $Dir)) {
                    Move-Item $superseded $Dir -ErrorAction SilentlyContinue
                }
                foreach ($kept in @("data", "logs", "site-rules.json")) {
                    $moved = Join-Path $fresh $kept
                    if ((Test-Path $moved) -and (Test-Path $Dir) -and -not (Test-Path (Join-Path $Dir $kept))) {
                        Move-Item $moved (Join-Path $Dir $kept) -ErrorAction SilentlyContinue
                    }
                }
                Write-Warning "update: could not swap in the fresh copy; keeping the one installed"
            }
            # Never delete what still holds something kept: say where it is.
            $left = @("data", "logs", "site-rules.json") | Where-Object { Test-Path (Join-Path $fresh $_) }
            if ($left) {
                Write-Warning ("update: stopped halfway. $fresh still holds " + ($left -join ", ") +
                    ": move them into $Dir by hand.")
            } elseif (Test-Path $fresh) {
                Remove-Item -Recurse -Force $fresh -ErrorAction SilentlyContinue
            }
        } else {
            if (Test-Path $fresh) { Remove-Item -Recurse -Force $fresh -ErrorAction SilentlyContinue }
            Write-Warning "update: could not fetch a fresh copy either; keeping the one installed"
        }
    }
} elseif (Test-Path $Dir) {
    # A folder that is not a checkout (a plugin install's data and logs):
    # made a checkout in place, keeping what is there.
    git -C $Dir init -q
    $ErrorActionPreference = "Continue"     # it may be there already
    git -C $Dir remote add origin $Repo 2>$null
    $added = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($added -ne 0) { git -C $Dir remote set-url origin $Repo }
    git -C $Dir fetch -q --depth 1 origin main
    if ($LASTEXITCODE -ne 0) { throw $NoDownload }
    git -C $Dir checkout -q -f -B main --track origin/main
    if ($LASTEXITCODE -ne 0) { throw $NoDownload }
} else {
    git clone -q --depth 1 $Repo $Dir
    if ($LASTEXITCODE -ne 0) { throw $NoDownload }
}

# Which agents were here before the install, for the next steps at the end.
$CodexDir = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $HOME ".codex" }
$HadCodex = Test-Path $CodexDir
$HadClaude = [bool](Get-Command claude -ErrorAction SilentlyContinue) -or (Test-Path (Join-Path $HOME ".claude"))

# One call: --watch wires enforce mode and the relay address, as install.sh.
& $Python (Join-Path $Dir "ClaudeRiskClassifier.py") --install --watch
if ($LASTEXITCODE -ne 0) { throw "the hook could not be installed (exit $LASTEXITCODE)" }
Write-Host "Starting Tapproval. If Windows asks whether Python may use the network,"
Write-Host "click Allow (with tick boxes, tick both): that is how your watch reaches this PC."
& $Python (Join-Path $Dir "watch_relay.py") --ensure
if ($LASTEXITCODE -ne 0) {
    # A first start can outlast --ensure's wait while the firewall asks
    # (Windows VM check, 2026-12-19): give it a minute on /health.
    $Started = $false
    $Until = (Get-Date).AddSeconds(60)
    while (-not $Started -and (Get-Date) -lt $Until) {
        Start-Sleep -Seconds 2
        try {
            $null = Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 "http://127.0.0.1:8977/health"
            $Started = $true
        } catch { }
    }
    if (-not $Started) { throw "Tapproval is installed, but it did not start. Run this once more." }
}

Write-Host ""
Write-Host "TAPPROVAL_BASE_READY"
Write-Host "OK: Tapproval is ready. Keep this computer on and awake: while it sleeps,"
Write-Host "    Claude and Codex pause and the watch waits."
Write-Host "    No watch app yet? https://apps.apple.com/app/tapproval/id6805869018"
Write-Host "    or the beta, where the unlock is free: https://testflight.apple.com/join/DWQq5jqa"
Write-Host "    Not on your watch? On the watch, open the App Store, then Account, then"
Write-Host "    Purchased. Or on the iPhone: Watch app, Install under Available Apps."
# The one step left comes first, then the agents' notes, as in install.sh.
Write-Host ""
Write-Host "Next: open Tapproval on your watch, on the same Wi-Fi as this computer."
Write-Host "     When it shows `"Tapproval is set up`", tap Allow."
if ($HadCodex -or $HadClaude) {
  Write-Host ""
  Write-Host "After that:"
  if ($HadCodex) {
    Write-Host "  ChatGPT (Codex): open Settings, then Hooks, and choose `"Trust all`". Then start"
    Write-Host "     a new chat and send any message. Codex in a terminal: open it again and"
    Write-Host "     choose `"Trust all and continue`". Until then it asks on the computer."
  }
  if ($HadClaude) {
    Write-Host "  Claude: nothing more to do. If an open chat still asks on the computer,"
    Write-Host "     start a new one."
  }
  if ($HadCodex -and $HadClaude) {
    Write-Host "  On your watch, Claude Code is Agent A and Codex is Agent B. Name them"
    Write-Host "     yourself there: Settings, Agent names."
  }
}
