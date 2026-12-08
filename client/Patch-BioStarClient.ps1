<#
.SYNOPSIS
    Patches a Suprema BioStar 1.x Client (console) so it trusts a server that was patched
    with Patch-BioStarServer.ps1.

.DESCRIPTION
    The BioStar 1.x client keeps the same expired Suprema certificate chain inside
    NetworkManager.dll (1.93) / NetworkManager6.dll (1.92). This script replaces those
    blocks with the certificates from the package created on the server.

    Works for any client version that contains the original certificates (the client
    version does not have to match the server version). Each patched DLL is backed up
    once as <name>.orig. Nothing is downloaded or sent anywhere.
    Compatible with Windows PowerShell 2.0+.

.PARAMETER PackagePath
    Package folder created by Patch-BioStarServer.ps1 (contains certs\ and old\).
    Default: the folder this script is in.

.PARAMETER ConsolePath
    BioStar client folder. Default: auto-detect (...\BioStar\console).

.PARAMETER DryRun
    Only report what would be patched.

.PARAMETER Rollback
    Restore DLLs from their .orig backups.

.EXAMPLE
    .\Patch-BioStarClient.ps1 -PackagePath \\fileserver\it\BioStarPatch
.EXAMPLE
    .\Patch-BioStarClient.ps1 -Rollback
#>
[CmdletBinding()]
param(
    [string]$PackagePath,
    [string]$ConsolePath,
    [switch]$DryRun,
    [switch]$Rollback
)

$ErrorActionPreference = "Continue"
$Latin1     = [Text.Encoding]::GetEncoding(28591)
$PemPattern = '(?s)-----BEGIN (CERTIFICATE|RSA PRIVATE KEY)-----.*?-----END \1-----'
$Ids        = @("ca", "srv", "cli")
$LogFile    = Join-Path $env:TEMP ("Patch-BioStarClient_" + (Get-Date -Format "yyyyMMdd_HHmmss") + ".log")
if (-not $PackagePath) { $PackagePath = Split-Path -Parent $MyInvocation.MyCommand.Path }

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $line = "{0} [{1}] {2}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Level, $Message
    $color = "Gray"
    if ($Level -eq "OK")    { $color = "Green" }
    if ($Level -eq "WARN")  { $color = "Yellow" }
    if ($Level -eq "ERROR") { $color = "Red" }
    if ($Level -eq "STEP")  { $color = "Cyan" }
    Write-Host $line -ForegroundColor $color
    Add-Content -Path $LogFile -Value $line
}

function Stop-WithError { param([string]$Message) Write-Log $Message "ERROR"; Write-Log "Log file: $LogFile" "ERROR"; exit 1 }

function ConvertTo-Lf { param([string]$Text) return ($Text -replace "`r`n", "`n").Trim() }

function Invoke-PemPatch {
    # Same algorithm as the server script. Returns NoCerts|AlreadyPatched|WouldPatch|Patched|Failed:<reason>
    param([string]$Path, [hashtable]$OldMap, [hashtable]$NewCrt, [hashtable]$NewKey, [switch]$WhatIfOnly)

    $bytes = [IO.File]::ReadAllBytes($Path)
    $blocks = [regex]::Matches($Latin1.GetString($bytes), $PemPattern)
    if ($blocks.Count -eq 0) { return "NoCerts" }

    $newCrtLf = @{}; foreach ($id in $NewCrt.Keys) { $newCrtLf[(ConvertTo-Lf $NewCrt[$id])] = $id }
    $newKeyLf = @{}; foreach ($id in $NewKey.Keys) { $newKeyLf[(ConvertTo-Lf $NewKey[$id])] = $id }

    $last = $null; $changes = 0; $already = 0
    foreach ($m in $blocks) {
        $blockLf = ConvertTo-Lf $m.Value
        $rep = $null
        if ($m.Groups[1].Value -eq "CERTIFICATE") {
            if ($OldMap.ContainsKey($blockLf))       { $last = $OldMap[$blockLf]; $rep = $NewCrt[$last] }
            elseif ($newCrtLf.ContainsKey($blockLf)) { $last = $newCrtLf[$blockLf]; $already++; continue }
            else { return "Failed:unknown certificate at offset $($m.Index) (patched for another site?)" }
        } else {
            if (-not $last)                          { return "Failed:key without preceding certificate at offset $($m.Index)" }
            if ($newKeyLf.ContainsKey($blockLf))     { $already++; continue }
            $rep = $NewKey[$last]
        }
        $rep = ConvertTo-Lf $rep
        if ($m.Value -match "`r`n") { $rep = $rep -replace "`n", "`r`n" }
        if ($rep.Length -gt $m.Length) { return "Failed:new block is larger than old ($($rep.Length) > $($m.Length))" }
        $rb = $Latin1.GetBytes($rep)
        [Array]::Copy($rb, 0, $bytes, $m.Index, $rb.Length)
        for ($i = $m.Index + $rb.Length; $i -lt $m.Index + $m.Length; $i++) { $bytes[$i] = 0 }
        $changes++
    }

    if ($changes -eq 0) { if ($already -gt 0) { return "AlreadyPatched" } else { return "NoCerts" } }
    if ($WhatIfOnly) { return "WouldPatch" }

    try {
        [IO.File]::WriteAllBytes($Path, $bytes)
    } catch {
        $aside = "$Path.inuse_" + (Get-Date -Format "yyyyMMddHHmmss")
        try {
            Rename-Item -Path $Path -NewName (Split-Path $aside -Leaf) -ErrorAction Stop
            [IO.File]::WriteAllBytes($Path, $bytes)
            Write-Log "  file was in use; moved aside as $(Split-Path $aside -Leaf) - restart the client" "WARN"
        } catch {
            return "Failed:cannot write file ($($_.Exception.Message))"
        }
    }
    return "Patched"
}

# ---------------------------------------------------------------- start
Write-Log "Patch-BioStarClient started on $env:COMPUTERNAME (PowerShell $($PSVersionTable.PSVersion))" "STEP"
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-WithError "Run this script as Administrator." }

if (-not $ConsolePath) {
    $cands = @()
    foreach ($pf in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if ($pf) { $cands += (Join-Path $pf "BioStar\console"); $cands += (Join-Path $pf "BioStar\Console") }
    }
    foreach ($c in $cands) { if (Test-Path $c) { $ConsolePath = $c; break } }
}
if (-not $ConsolePath -or -not (Test-Path $ConsolePath)) { Stop-WithError "BioStar client folder not found. Use -ConsolePath." }
Write-Log "Client folder: $ConsolePath"

# Candidate DLLs: anything in the client folder that contains PEM blocks (NetworkManager*.dll in practice)
$files = @(Get-ChildItem -Path $ConsolePath -Include *.dll, *.exe -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 150MB })

# ---------------------------------------------------------------- rollback
if ($Rollback) {
    Write-Log "ROLLBACK" "STEP"
    $n = 0
    Get-ChildItem -Path $ConsolePath -Filter *.orig -Recurse | ForEach-Object {
        $target = $_.FullName.Substring(0, $_.FullName.Length - 5)
        try {
            Copy-Item $_.FullName $target -Force -ErrorAction Stop
        } catch {
            Rename-Item $target ((Split-Path $target -Leaf) + ".inuse_" + (Get-Date -Format "yyyyMMddHHmmss"))
            Copy-Item $_.FullName $target -Force
        }
        Write-Log "  restored $target" "OK"; $n++
    }
    if ($n -eq 0) { Write-Log "No .orig backups found." "WARN" }
    exit 0
}

# ---------------------------------------------------------------- load package
$certDir = Join-Path $PackagePath "certs"
$oldDir  = Join-Path $PackagePath "old"
$NewCrt = @{}; $NewKey = @{}; $OldMap = @{}
foreach ($id in $Ids) {
    foreach ($p in @((Join-Path $certDir "$id.crt"), (Join-Path $certDir "$id.key"), (Join-Path $oldDir "old-$id.pem"))) {
        if (-not (Test-Path $p)) { Stop-WithError "Package incomplete, missing: $p" }
    }
    $NewCrt[$id] = ConvertTo-Lf ([IO.File]::ReadAllText((Join-Path $certDir "$id.crt")))
    $NewKey[$id] = ConvertTo-Lf ([IO.File]::ReadAllText((Join-Path $certDir "$id.key")))
    $OldMap[(ConvertTo-Lf ([IO.File]::ReadAllText((Join-Path $oldDir "old-$id.pem"))))] = $id
}
Write-Log "Package: $PackagePath"

# ---------------------------------------------------------------- analyse
$targets = @()
foreach ($f in $files) {
    $res = Invoke-PemPatch -Path $f.FullName -OldMap $OldMap -NewCrt $NewCrt -NewKey $NewKey -WhatIfOnly
    if ($res -eq "NoCerts") { continue }
    Write-Log ("  {0,-16} {1}" -f $res, $f.Name)
    if ($res -like "Failed:*") { Stop-WithError "Cannot patch $($f.FullName): $res" }
    if ($res -eq "WouldPatch") { $targets += $f.FullName }
}
if ($targets.Count -eq 0) { Write-Log "Nothing to patch (already patched or no certificates found)." "OK"; exit 0 }
if ($DryRun) { Write-Log "DRY RUN: $($targets.Count) file(s) would be patched." "OK"; exit 0 }

# ---------------------------------------------------------------- patch
Write-Log "Patching" "STEP"
$running = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($ConsolePath, [StringComparison]::OrdinalIgnoreCase) }
if ($running) { Write-Log "BioStar client is running ($(($running | ForEach-Object { $_.ProcessName }) -join ', ')) - close it; the script will continue anyway." "WARN" }

$failed = 0
foreach ($t in $targets) {
    $bak = "$t.orig"
    if (-not (Test-Path $bak)) { Copy-Item $t $bak -Force; Write-Log "  backup -> $(Split-Path $bak -Leaf)" }
    $res = Invoke-PemPatch -Path $t -OldMap $OldMap -NewCrt $NewCrt -NewKey $NewKey
    $lvl = "OK"; if ($res -ne "Patched") { $lvl = "ERROR"; $failed++ }
    Write-Log ("  {0,-10} {1}" -f $res, (Split-Path $t -Leaf)) $lvl
}
if ($failed -gt 0) { Stop-WithError "$failed file(s) failed. Use -Rollback to restore." }
Write-Log "DONE. Start the BioStar client and log in." "OK"
Write-Log "Log file: $LogFile"
