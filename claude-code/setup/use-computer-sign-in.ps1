# SPDX-License-Identifier: Apache-2.0
#
# Use the Claude Code sign-in already on this computer (Windows), instead of signing in
# inside the plugin's container (PERS-07).
#
#   cd app-aftercare\deploy\compose          # the folder with docker-compose.yml
#   powershell -ExecutionPolicy Bypass -File plugins\claude-code\setup\use-computer-sign-in.ps1
#   powershell -ExecutionPolicy Bypass -File plugins\claude-code\setup\use-computer-sign-in.ps1 -Undo
#
# What it does:
#   1. asks Claude Code on this computer whether it's signed in (`claude auth status`,
#      keeping only "loggedIn"; the rest, which includes your email, is thrown away);
#   2. asks you before sharing;
#   3. writes CLAUDE_SIGN_IN_FOLDER and CLAUDE_PLUGIN_SIGN_IN_FROM to .env, replacing
#      any earlier values and leaving every other line alone;
#   4. restarts the plugin's container, then asks Claude Code in it the same question.
#
# It never opens, copies or reads your sign-in. Claude Code does all of that itself.
# Works in Windows PowerShell 5.1 and PowerShell 7. -Yes skips the question.

param(
    [switch]$Undo,
    [switch]$Yes
)

# Continue, not Stop: in Windows PowerShell 5.1 a native program's stderr becomes an
# error record, and Stop would end the script on a harmless warning. Every native call
# below checks its own result instead.
$ErrorActionPreference = 'Continue'
$EnvFile = Join-Path (Get-Location) '.env'
$ContainerHint = "Sign in inside App Aftercare's container instead: docker compose run --rm claude-sign-in (see 'Sign in inside the container' in the plugin README)."

function Read-EnvLines {
    if (Test-Path $EnvFile) { return @([System.IO.File]::ReadAllLines($EnvFile)) }
    return @()
}

function Write-EnvLines($Lines) {
    if ($null -eq $Lines) { $Lines = @() }
    # UTF-8 without a BOM: Compose reads a BOM as part of the first variable's name.
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines($EnvFile, $Lines, $utf8)
}

function Remove-EnvKey([string[]]$Lines, [string]$Key) {
    # $null-safe: an empty array passed to a function arrives as $null in PowerShell.
    $Lines | Where-Object { $null -ne $_ -and $_ -notmatch "^\s*$([regex]::Escape($Key))=" }
}

function Set-EnvKey([string]$Key, [string]$Value) {
    $lines = @(Remove-EnvKey (Read-EnvLines) $Key)
    Write-EnvLines ($lines + "$Key=$Value")
}

function Clear-EnvKey([string]$Key) {
    if (Test-Path $EnvFile) { Write-EnvLines @(Remove-EnvKey (Read-EnvLines) $Key) }
}

function Test-LoggedIn([string]$StatusJson) {
    # Only the loggedIn flag is looked at.
    return ($StatusJson -match '"loggedIn"\s*:\s*true')
}

function Restart-Plugin {
    Write-Host "Restarting App Aftercare's Claude Code container..."
    & docker compose up -d claude-code
    if ($LASTEXITCODE -ne 0) { throw "docker compose up failed (exit $LASTEXITCODE)." }
}

if (-not (Test-Path (Join-Path (Get-Location) 'docker-compose.yml'))) {
    Write-Host "Run this from the folder that has App Aftercare's docker-compose.yml (app-aftercare\deploy\compose)."
    exit 1
}

if ($Undo) {
    Clear-EnvKey 'CLAUDE_SIGN_IN_FOLDER'
    Clear-EnvKey 'CLAUDE_PLUGIN_SIGN_IN_FROM'
    Restart-Plugin
    Write-Host "Done. App Aftercare no longer uses this computer's Claude Code sign-in. It's back on the container's own sign-in, if it has one: docker compose run --rm claude-sign-in"
    exit 0
}

$composeFiles = "$((Read-EnvLines) -join "`n")`n$env:COMPOSE_FILE"
if ($composeFiles -notmatch 'docker-compose\.claude-code\.yml') {
    Write-Host "The Claude Code plugin isn't turned on yet. Add it to COMPOSE_FILE in .env first (plugin README, 'Add it to your install', step 2)."
    exit 1
}

if (-not (Get-Command claude -ErrorAction SilentlyContinue)) {
    Write-Host "Claude Code isn't installed on this computer. Install it and sign in, then run this again. Or sign in inside App Aftercare's container: docker compose run --rm claude-sign-in"
    exit 1
}

$status = ''
try { $status = (& claude auth status --json 2>$null) -join "`n" } catch { $status = '' }
if (-not (Test-LoggedIn $status)) {
    Write-Host "Claude Code is installed but not signed in. Run claude, sign in, then run this again."
    exit 1
}
$status = $null

if ($env:CLAUDE_CONFIG_DIR) { $folder = $env:CLAUDE_CONFIG_DIR } else { $folder = Join-Path $env:USERPROFILE '.claude' }
if (-not (Test-Path $folder -PathType Container)) {
    Write-Host "Claude Code says it's signed in, but its folder ($folder) isn't there. $ContainerHint"
    exit 1
}
# An absolute path with forward slashes, which Compose accepts on Windows.
$folder = (Resolve-Path $folder).ProviderPath -replace '\\', '/'

Write-Host "App Aftercare can use the Claude Code sign-in on this computer, so you don't have to sign in again."
Write-Host "This shares your Claude Code folder ($folder) with App Aftercare's Claude Code container."
Write-Host "That folder also holds your Claude Code history and settings. App Aftercare never opens them, but anything that can read the container could."
if (-not $Yes) {
    $answer = Read-Host 'Share it? [y/N]'
    if (@('y', 'yes') -notcontains "$answer".Trim().ToLower()) {
        Write-Host 'Nothing changed.'
        exit 1
    }
}

Set-EnvKey 'CLAUDE_SIGN_IN_FOLDER' $folder
Set-EnvKey 'CLAUDE_PLUGIN_SIGN_IN_FROM' 'computer'
Restart-Plugin

Write-Host 'Checking...'
$check = ''
try { $check = (& docker compose exec -T -e HOME=/data/home claude-code claude auth status --json 2>$null) -join "`n" } catch { $check = '' }
if (Test-LoggedIn $check) {
    Write-Host "Done. App Aftercare now uses the Claude Code sign-in on this computer. If you sign out of Claude Code here, App Aftercare stops using Claude too. To undo: run this again with -Undo."
    Write-Host "Config Manager -> LLMs shows Claude in use within a minute."
    exit 0
}
Write-Host "The folder is shared, but Claude Code in App Aftercare's container doesn't see a sign-in yet. Wait a few seconds and run: docker compose exec -e HOME=/data/home claude-code claude auth status"
Write-Host "If it still says it isn't signed in, undo this (-Undo) and $ContainerHint"
exit 1
