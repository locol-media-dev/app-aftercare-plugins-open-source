# SPDX-License-Identifier: Apache-2.0
#
# Run by App Aftercare's installer once everything is up (PERS-09, PERS-10), from core's
# compose folder, on Windows. Makes sure Claude Code in App Aftercare's container is
# signed in:
#
#   1. already signed in?  Say so and stop. This is why re-running the installer, or
#      rebuilding the image, never asks you to sign in again: the sign-in lives in
#      data\claude-code\ (or your computer's Claude Code folder), not in the image.
#   2. Claude Code signed in on this computer?  Offer to share that sign-in
#      (setup\use-computer-sign-in.ps1, which asks first).
#   3. otherwise: sign in inside the container, once (docker compose run --rm claude-sign-in).
#
# Exit 0 when signed in, 1 when not (the installer then lists the plugin as "needs
# attention"). With AFTERCARE_INSTALL_NONINTERACTIVE=1 it never prompts.
#
# It never opens, copies or reads a sign-in. It asks Claude Code, and keeps only "loggedIn".
# Works in Windows PowerShell 5.1 and PowerShell 7.

$ErrorActionPreference = 'Continue'
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$NonInteractive = ($env:AFTERCARE_INSTALL_NONINTERACTIVE -eq '1')
$Reason = $env:AFTERCARE_INSTALL_REASON

function Test-LoggedIn([string]$StatusJson) {
    return ($StatusJson -match '"loggedIn"\s*:\s*true')
}

# The container may have only just started, so ask a few times.
function Test-ContainerSignedIn {
    for ($try = 1; $try -le 3; $try++) {
        $status = ''
        try { $status = (& docker compose exec -T -e HOME=/data/home claude-code claude auth status --json 2>$null) -join "`n" } catch { $status = '' }
        if (Test-LoggedIn $status) { return $true }
        if ($try -lt 3) { Start-Sleep -Seconds 2 }
    }
    return $false
}

# Was this install ever signed in? A refresh alone isn't enough to say so (PERS-18): the
# installer calls any second run a refresh, including one after a first run that failed
# before anyone signed in. So this script leaves an empty marker, signed-in-before, in the
# plugin's data folder whenever it finds Claude Code signed in, and looks for that. It
# says nothing about the sign-in itself, which this script never touches.
function Set-SignedInMark {
    try { & docker compose exec -T claude-code touch /data/signed-in-before *> $null } catch { }
}
function Test-HadSignIn {
    try { & docker compose exec -T claude-code test -e /data/signed-in-before *> $null } catch { return $false }
    return ($LASTEXITCODE -eq 0)
}

if (Test-ContainerSignedIn) {
    Set-SignedInMark
    Write-Host 'Claude Code is signed in. Nothing to do.'
    exit 0
}

if ($Reason -eq 'refresh' -and (Test-HadSignIn)) {
    Write-Host "Claude Code was set up here before but isn't signed in now. If the plugin's Claude Code"
    Write-Host "version changed, a sign-in made by a newer version may not be readable by an older one."
    Write-Host 'Otherwise the session may have ended (signed out, or ended in your Claude account).'
}

if ($NonInteractive) {
    Write-Host "Claude Code isn't signed in yet. When you're ready, run, from this folder:"
    Write-Host '  powershell -ExecutionPolicy Bypass -File plugins\claude-code\setup\use-computer-sign-in.ps1'
    Write-Host '  (uses the Claude Code sign-in on this computer), or: docker compose run --rm claude-sign-in'
    Write-Host 'App Aftercare uses App Aftercare Default until then.'
    exit 1
}

# 2. This computer's sign-in.
if (Get-Command claude -ErrorAction SilentlyContinue) {
    $local = ''
    try { $local = (& claude auth status --json 2>$null) -join "`n" } catch { $local = '' }
    if (Test-LoggedIn $local) {
        Write-Host ''
        Write-Host 'Claude Code is signed in on this computer, and App Aftercare can use that sign-in.'
        & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Here 'use-computer-sign-in.ps1')
        if ($LASTEXITCODE -eq 0) { Set-SignedInMark; exit 0 }
        Write-Host ''
        Write-Host "Then let's sign in inside App Aftercare's container instead."
    }
    $local = $null
}

# 3. Sign in inside the container (PERS-08).
Write-Host ''
Write-Host "Sign in to Claude, once. Claude Code keeps the sign-in in data\claude-code\, so"
Write-Host "rebuilding or re-installing won't ask again."
Write-Host ''
Write-Host '  1. Open the link Claude Code prints (Ctrl+click it, or copy it into your browser).'
Write-Host '  2. Sign in to Claude and click Authorize.'
Write-Host '  3. Copy the code on the next page (its Copy Code button).'
Write-Host "  4. Paste it here ONCE (right-click, or Ctrl+V) and press Enter. It may not show on"
Write-Host "     screen; that's normal."
Write-Host '  5. Wait for "Login successful."'
Write-Host ''
& docker compose run --rm claude-sign-in

if (Test-ContainerSignedIn) {
    Set-SignedInMark
    Write-Host 'Claude Code is signed in. App Aftercare uses it within a minute.'
    exit 0
}
Write-Host "Claude Code isn't signed in yet. Run docker compose run --rm claude-sign-in when you're ready."
Write-Host 'App Aftercare uses App Aftercare Default until then.'
exit 1
