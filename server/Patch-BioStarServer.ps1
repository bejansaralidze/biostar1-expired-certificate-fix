<#
.SYNOPSIS
    Replaces the expired built-in SSL certificates of Suprema BioStar 1.x Server
    (expired 2026-12-08) with newly generated ones, and builds a package for clients.

.DESCRIPTION
    BioStar 1.x ships a hard-coded certificate chain ("Suprema CA", "BioAdmin Server",
    "BioAdmin Client") inside its EXE/DLL files. All three expired on 2026-12-08 08:54 UTC,
    after which BioStar Client / BSServerConfig can no longer connect to the server.

    This script:
      1. Detects the BioStar installation, SQL instance and OpenSSL.
      2. Backs up the BioStar folder, the Suprema registry key and the BioStar database.
      3. Extracts the old certificates from BSServer.exe and identifies them.
      4. Generates a NEW private CA + server + client certificate (same subjects and serials,
         new keys, new validity) - or reuses an existing set with -CertPath.
      5. Patches every EXE/DLL under the BioStar folder in place (same offsets, same size).
      6. Restarts the service and verifies that the port is listening.
      7. Writes a client package (new certs, old certs for matching, client script).

    Nothing is downloaded, no external tools are installed, nothing is sent anywhere.
    Compatible with Windows PowerShell 2.0+ (Windows Server 2008 R2 and newer).

.PARAMETER PackagePath
    Folder (local or UNC) where the client package is written.

.PARAMETER BackupPath
    Folder for the backup. Default: C:\BioStar_backup_<timestamp>

.PARAMETER CertPath
    Optional folder with an existing set (ca.crt ca.key srv.crt srv.key cli.crt cli.key)
    to reuse instead of generating a new CA (e.g. to share one CA between sites).

.PARAMETER OpenSSLPath
    Path to openssl.exe. Default: the path BioStar itself uses (registry), then C:\OpenSSL\bin.

.PARAMETER SkipDbBackup
    Do not back up the SQL database.

.PARAMETER DryRun
    Only analyse and report; change nothing.

.PARAMETER Rollback
    Restore the BioStar folder from -BackupPath and restart the service.

.EXAMPLE
    .\Patch-BioStarServer.ps1 -DryRun
.EXAMPLE
    .\Patch-BioStarServer.ps1 -PackagePath \\fileserver\it\BioStarPatch
.EXAMPLE
    .\Patch-BioStarServer.ps1 -Rollback -BackupPath C:\BioStar_backup_20261208_2300
#>
[CmdletBinding()]
param(
    [string]$PackagePath = "C:\BioStar_patch_package",
    [string]$BackupPath  = ("C:\BioStar_backup_" + (Get-Date -Format "yyyyMMdd_HHmm")),
    [string]$CertPath,
    [string]$OpenSSLPath,
    [switch]$SkipDbBackup,
    [switch]$DryRun,
    [switch]$Rollback
)

$ErrorActionPreference = "Continue"
$Latin1      = [Text.Encoding]::GetEncoding(28591)
$PemPattern  = '(?s)-----BEGIN (CERTIFICATE|RSA PRIVATE KEY)-----.*?-----END \1-----'
$ServiceName = "BioStar Server"
$ScriptDir   = Split-Path -Parent $MyInvocation.MyCommand.Path
$WorkDir     = Join-Path $env:TEMP ("biostar_patch_" + (Get-Date -Format "yyyyMMddHHmmss"))
$LogFile     = Join-Path $env:TEMP ("Patch-BioStarServer_" + (Get-Date -Format "yyyyMMdd_HHmmss") + ".log")
$Ids         = @("ca", "srv", "cli")
$Subjects    = @{ "ca" = "/CN=Suprema CA/O=Suprema Inc."; "srv" = "/CN=BioAdmin Server/O=Suprema Inc."; "cli" = "/CN=BioAdmin Client/O=Suprema Inc." }
$CnMatch     = @{ "ca" = "CN\s*=\s*Suprema CA"; "srv" = "CN\s*=\s*BioAdmin Server"; "cli" = "CN\s*=\s*BioAdmin Client" }

# ---------------------------------------------------------------- helpers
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

function Stop-WithError {
    param([string]$Message)
    Write-Log $Message "ERROR"
    Write-Log "Log file: $LogFile" "ERROR"
    exit 1
}

function Test-IsAdmin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-Exe {
    # Runs a native exe with stdout/stderr captured to files (PowerShell 2.0 safe,
    # avoids NativeCommandError on stderr output). Returns Code/Out/Err.
    param([string]$Exe, [string]$Arguments)
    $id  = [guid]::NewGuid().ToString("N")
    $fo  = Join-Path $WorkDir "o_$id.txt"
    $fe  = Join-Path $WorkDir "e_$id.txt"
    $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -WorkingDirectory $WorkDir `
                       -NoNewWindow -Wait -PassThru -RedirectStandardOutput $fo -RedirectStandardError $fe
    $out = ""; $err = ""
    if (Test-Path $fo) { $out = [IO.File]::ReadAllText($fo); Remove-Item $fo -Force }
    if (Test-Path $fe) { $err = [IO.File]::ReadAllText($fe); Remove-Item $fe -Force }
    return New-Object PSObject -Property @{ Code = $p.ExitCode; Out = $out; Err = $err }
}

function Invoke-OpenSSL {
    param([string]$Arguments)
    return Invoke-Exe -Exe $script:OpenSSL -Arguments $Arguments
}

function Copy-Tree {
    # Mirrors a folder tree (merge, overwrite) with robocopy; returns $true on success.
    param([string]$Source, [string]$Destination)
    & robocopy.exe $Source $Destination /E /R:1 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
    return ($LASTEXITCODE -lt 8)
}

function Get-RegValue {
    param([string]$Name)
    foreach ($k in @("HKLM:\SOFTWARE\WOW6432Node\Suprema\BioStar Server", "HKLM:\SOFTWARE\Suprema\BioStar Server")) {
        if (Test-Path $k) {
            $v = (Get-ItemProperty -Path $k -ErrorAction SilentlyContinue).$Name
            if ($v) { return $v }
        }
    }
    return $null
}

function ConvertTo-Lf { param([string]$Text) return ($Text -replace "`r`n", "`n").Trim() }

function Get-PemBlocks {
    param([byte[]]$Bytes)
    return [regex]::Matches($Latin1.GetString($Bytes), $PemPattern)
}

function Invoke-PemPatch {
    <#
      Replaces old certificate/key blocks in a binary file with new ones of equal or smaller
      size, at the same offset; leftover bytes are zero-filled. A key block is replaced with
      the key that belongs to the certificate preceding it.
      Returns: NoCerts | AlreadyPatched | WouldPatch | Patched | Failed:<reason>
    #>
    param([string]$Path, [hashtable]$OldMap, [hashtable]$NewCrt, [hashtable]$NewKey, [switch]$WhatIfOnly)

    $bytes = [IO.File]::ReadAllBytes($Path)
    $matches2 = Get-PemBlocks $bytes
    if ($matches2.Count -eq 0) { return "NoCerts" }

    $newCrtLf = @{}; foreach ($id in $NewCrt.Keys) { $newCrtLf[(ConvertTo-Lf $NewCrt[$id])] = $id }
    $newKeyLf = @{}; foreach ($id in $NewKey.Keys) { $newKeyLf[(ConvertTo-Lf $NewKey[$id])] = $id }

    $last = $null; $changes = 0; $already = 0
    foreach ($m in $matches2) {
        $blockLf = ConvertTo-Lf $m.Value
        $isCert  = ($m.Groups[1].Value -eq "CERTIFICATE")
        $rep = $null
        if ($isCert) {
            if ($OldMap.ContainsKey($blockLf))        { $last = $OldMap[$blockLf]; $rep = $NewCrt[$last] }
            elseif ($newCrtLf.ContainsKey($blockLf))  { $last = $newCrtLf[$blockLf]; $already++; continue }
            else { return "Failed:unknown certificate at offset $($m.Index)" }
        } else {
            if (-not $last)                           { return "Failed:key without preceding certificate at offset $($m.Index)" }
            if ($newKeyLf.ContainsKey($blockLf))      { $already++; continue }
            $rep = $NewKey[$last]
        }
        $rep = ConvertTo-Lf $rep
        if ($m.Value -match "`r`n") { $rep = $rep -replace "`n", "`r`n" }
        if ($rep.Length -gt $m.Length) { return "Failed:new block is larger than old ($($rep.Length) > $($m.Length)) at offset $($m.Index)" }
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
        # File in use: a loaded EXE/DLL can still be renamed. Move it aside and write a fresh copy.
        $aside = "$Path.inuse_" + (Get-Date -Format "yyyyMMddHHmmss")
        try {
            Rename-Item -Path $Path -NewName (Split-Path $aside -Leaf) -ErrorAction Stop
            [IO.File]::WriteAllBytes($Path, $bytes)
            Write-Log "  file was in use; original moved to $(Split-Path $aside -Leaf)" "WARN"
        } catch {
            return "Failed:cannot write file ($($_.Exception.Message))"
        }
    }
    return "Patched"
}

function Stop-BioStar {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne "Stopped") {
        Write-Log "Stopping service '$ServiceName'..."
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        for ($i = 0; $i -lt 30; $i++) {
            if ((Get-Service -Name $ServiceName).Status -eq "Stopped") { break }
            Start-Sleep -Seconds 2
        }
    }
    foreach ($n in @("BSServer", "BSServerConfig")) {
        Get-Process -Name $n -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    }
}

function Start-BioStar {
    Write-Log "Starting service '$ServiceName'..."
    Start-Service -Name $ServiceName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 15
    $st = (Get-Service -Name $ServiceName).Status
    if ($st -eq "Running") { Write-Log "Service is running." "OK" } else { Write-Log "Service status: $st" "ERROR" }
}

# ---------------------------------------------------------------- start
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
$env:OPENSSL_CONF = Join-Path $WorkDir "min.cnf"   # process scope only, inherited by openssl.exe
$env:RANDFILE     = Join-Path $WorkDir ".rnd"
Write-Log "Patch-BioStarServer started on $env:COMPUTERNAME (PowerShell $($PSVersionTable.PSVersion))" "STEP"
if (-not (Test-IsAdmin)) { Stop-WithError "Run this script as Administrator." }

# Detect installation
$svcWmi = Get-WmiObject Win32_Service -Filter "Name='$ServiceName'"
if (-not $svcWmi) { Stop-WithError "Service '$ServiceName' not found. Is BioStar 1.x Server installed?" }
$exePath = $svcWmi.PathName.Trim('"')
$ServerDir  = Split-Path -Parent $exePath
$BioStarDir = Split-Path -Parent $ServerDir
Write-Log "BioStar folder : $BioStarDir"
Write-Log "Server binary  : $exePath ($((Get-Item $exePath).VersionInfo.FileVersion))"

# ---------------------------------------------------------------- rollback
if ($Rollback) {
    $src = Join-Path $BackupPath "BioStar"
    if (-not (Test-Path $src)) { Stop-WithError "Backup not found: $src" }
    Write-Log "ROLLBACK from $src" "STEP"
    Stop-BioStar
    if (-not (Copy-Tree $src $BioStarDir)) { Stop-WithError "Restore copy failed." }
    Start-BioStar
    Write-Log "Rollback finished." "OK"
    exit 0
}

# OpenSSL
if (-not $OpenSSLPath) {
    $cands = @((Get-RegValue "OpenSSL Path"), "C:\OpenSSL\bin\openssl.exe", "C:\OpenSSL-Win32\bin\openssl.exe", "C:\OpenSSL-Win64\bin\openssl.exe")
    foreach ($c in $cands) { if ($c -and (Test-Path $c)) { $OpenSSLPath = $c; break } }
}
if (-not $OpenSSLPath -or -not (Test-Path $OpenSSLPath)) {
    if (-not $CertPath) { Stop-WithError "openssl.exe not found. Use -OpenSSLPath, or -CertPath with pre-generated certificates." }
} else {
    $script:OpenSSL = $OpenSSLPath
    Write-Log "OpenSSL        : $OpenSSLPath"
}
Set-Content -Path (Join-Path $WorkDir "min.cnf") -Value "[req]`r`ndistinguished_name=dn`r`n[dn]`r`n" -Encoding ASCII

# ---------------------------------------------------------------- old certificates
Write-Log "Reading built-in certificates from BSServer.exe" "STEP"
$srvBlocks = Get-PemBlocks ([IO.File]::ReadAllBytes($exePath))
if ($srvBlocks.Count -eq 0) { Stop-WithError "No PEM blocks found in $exePath." }

$OldPem = @{}; $OldSerial = @{}; $OldLength = @{}; $KeyLength = @{}
$lastId = $null
foreach ($m in $srvBlocks) {
    if ($m.Groups[1].Value -ne "CERTIFICATE") {
        if ($lastId -and (-not $KeyLength.ContainsKey($lastId) -or $m.Length -lt $KeyLength[$lastId])) { $KeyLength[$lastId] = $m.Length }
        continue
    }
    $f = Join-Path $WorkDir "probe.pem"
    [IO.File]::WriteAllText($f, $m.Value, $Latin1)
    $id = $null; $info = ""; $serial = $null
    if ($script:OpenSSL) {
        $r = Invoke-OpenSSL "x509 -in `"$f`" -noout -subject -serial -enddate"
        $info = $r.Out
        foreach ($k in $Ids) { if ($info -match $CnMatch[$k]) { $id = $k } }
        if ($info -match "serial=([0-9A-Fa-f]+)") { $serial = $Matches[1] }
    } else {
        # Without OpenSSL fall back to the known order: CA, Server, CA, Client, CA
        $order = @("ca", "srv", "ca", "cli", "ca")
        $id = $order[[Math]::Min($OldPem.Count, 4)]
    }
    $lastId = $id
    if (-not $id) { continue }
    if ($info -match "notAfter=" -and $info -notmatch "notAfter=.*2026") { $script:NotOriginal = $true }
    $lf = ConvertTo-Lf $m.Value
    if (-not $OldPem.ContainsKey($id)) {
        $OldPem[$id] = $lf; $OldSerial[$id] = $serial; $OldLength[$id] = $m.Length
        Write-Log ("  found {0,-3} serial={1} {2}" -f $id, $serial, (($info -split "`n" | Where-Object { $_ -match "notAfter" }) -join ""))
    }
}

# Detect an already-patched server
foreach ($k in $Ids) { if (-not $OldPem.ContainsKey($k)) { Stop-WithError "Could not identify the '$k' certificate in BSServer.exe." } }
if ($script:NotOriginal -and -not $CertPath) {
    Stop-WithError "BSServer.exe does not contain the original 2006-2026 Suprema certificates (already patched?). Nothing to do. Use -Rollback to restore, or -CertPath to re-apply a known set."
}

# ---------------------------------------------------------------- new certificates
$CertOut = Join-Path $WorkDir "certs"
New-Item -ItemType Directory -Path $CertOut -Force | Out-Null

if ($CertPath) {
    Write-Log "Using existing certificate set from $CertPath" "STEP"
    foreach ($n in @("ca.crt","ca.key","srv.crt","srv.key","cli.crt","cli.key")) {
        $p = Join-Path $CertPath $n
        if (-not (Test-Path $p)) { Stop-WithError "Missing $p" }
        Copy-Item $p $CertOut
    }
} else {
    Write-Log "Generating new CA, server and client certificates" "STEP"
    # 32-bit OpenSSL builds cannot handle dates beyond 2038-01-19; stay below it.
    $days = [int][Math]::Floor(([datetime]"2037-12-31" - (Get-Date)).TotalDays)
    Write-Log "  validity: $days days (until ~$((Get-Date).AddDays($days).ToString('yyyy-MM-dd')))"
    Push-Location $CertOut
    foreach ($id in $Ids) {
        $r = Invoke-OpenSSL "genrsa -out $id.key 2048"
        if ($r.Code -ne 0) { Pop-Location; Stop-WithError "genrsa failed: $($r.Err)" }
        # Newer OpenSSL writes PKCS#8; BioStar expects the traditional RSA format.
        if ((Get-Content "$id.key" -TotalCount 1) -notmatch "BEGIN RSA PRIVATE KEY") {
            $r = Invoke-OpenSSL "rsa -in $id.key -out $id.key -traditional"
            if ($r.Code -ne 0) { Pop-Location; Stop-WithError "key conversion failed: $($r.Err)" }
        }
        $r = Invoke-OpenSSL "req -new -key $id.key -subj `"$($Subjects[$id])`" -out $id.csr"
        if ($r.Code -ne 0) { Pop-Location; Stop-WithError "req failed for ${id}: $($r.Err)" }
        $serialArg = "-set_serial 0x$($OldSerial[$id])"
        if ($id -eq "ca") {
            $r = Invoke-OpenSSL "x509 -req -in ca.csr -signkey ca.key -days $days -sha1 $serialArg -out ca.crt"
        } else {
            $r = Invoke-OpenSSL "x509 -req -in $id.csr -CA ca.crt -CAkey ca.key -days $days -sha1 $serialArg -out $id.crt"
        }
        if ($r.Code -ne 0 -or -not (Test-Path "$id.crt")) { Pop-Location; Stop-WithError "x509 failed for ${id}: $($r.Err)" }
        Remove-Item "$id.csr" -Force -ErrorAction SilentlyContinue
    }
    Pop-Location
}

# Load and size-check
$NewCrt = @{}; $NewKey = @{}
foreach ($id in $Ids) {
    $NewCrt[$id] = ConvertTo-Lf ([IO.File]::ReadAllText((Join-Path $CertOut "$id.crt")))
    $NewKey[$id] = ConvertTo-Lf ([IO.File]::ReadAllText((Join-Path $CertOut "$id.key")))
    if ($NewKey[$id] -notmatch "BEGIN RSA PRIVATE KEY") { Stop-WithError "$id.key must be an unencrypted traditional RSA key (BEGIN RSA PRIVATE KEY)." }
    if ($NewKey[$id] -match "ENCRYPTED") { Stop-WithError "$id.key is encrypted; it must be unencrypted." }
    if ($OldLength.ContainsKey($id) -and $NewCrt[$id].Length -gt (ConvertTo-Lf $OldPem[$id]).Length) {
        Stop-WithError "New $id.crt is larger than the original ($($NewCrt[$id].Length) > $((ConvertTo-Lf $OldPem[$id]).Length)). Use BioStar's bundled OpenSSL (it creates v1 certificates)."
    }
    if ($KeyLength.ContainsKey($id) -and $NewKey[$id].Length -gt $KeyLength[$id]) {
        Stop-WithError "New $id.key is larger than the original slot ($($NewKey[$id].Length) > $($KeyLength[$id]))."
    }
    if ($script:OpenSSL) {
        $r = Invoke-OpenSSL "x509 -in `"$(Join-Path $CertOut "$id.crt")`" -noout -subject -enddate"
        Write-Log ("  new {0,-3} {1}" -f $id, (($r.Out -replace "`r?`n", "  ").Trim()))
    }
}
$OldMap = @{}; foreach ($id in $OldPem.Keys) { $OldMap[$OldPem[$id]] = $id }

# ---------------------------------------------------------------- analyse
Write-Log "Scanning EXE/DLL files under $BioStarDir" "STEP"
$targets = @()
Get-ChildItem -Path $BioStarDir -Recurse -Include *.exe, *.dll -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.Length -gt 150MB) { return }
    $res = Invoke-PemPatch -Path $_.FullName -OldMap $OldMap -NewCrt $NewCrt -NewKey $NewKey -WhatIfOnly
    if ($res -ne "NoCerts") {
        Write-Log ("  {0,-16} {1}" -f $res, $_.FullName.Substring($BioStarDir.Length + 1))
        if ($res -eq "WouldPatch") { $targets += $_.FullName }
        if ($res -like "Failed:*")  { Stop-WithError "Cannot patch $($_.FullName): $res" }
    }
}
if ($targets.Count -eq 0) { Stop-WithError "No files to patch." }

if ($DryRun) {
    Write-Log "DRY RUN: $($targets.Count) file(s) would be patched. Nothing was changed." "OK"
    Write-Log "Log file: $LogFile"
    exit 0
}

# ---------------------------------------------------------------- backup
Write-Log "Backup to $BackupPath" "STEP"
New-Item -ItemType Directory -Path $BackupPath -Force | Out-Null
if (-not (Copy-Tree $BioStarDir (Join-Path $BackupPath "BioStar"))) { Stop-WithError "File backup failed." }
if (-not (Test-Path (Join-Path $BackupPath "BioStar\$((Split-Path $ServerDir -Leaf))\BSServer.exe"))) { Stop-WithError "File backup failed." }
Write-Log "  files backed up" "OK"

$regKey = "HKLM\SOFTWARE\WOW6432Node\Suprema"
if (-not (Test-Path "HKLM:\SOFTWARE\WOW6432Node\Suprema")) { $regKey = "HKLM\SOFTWARE\Suprema" }
& reg.exe export $regKey (Join-Path $BackupPath "Suprema_registry.reg") /y | Out-Null
Write-Log "  registry exported" "OK"

if (-not $SkipDbBackup) {
    $dbType = Get-RegValue "DB Type"
    $inst = Get-Service -Name 'MSSQL$*' -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" } | Sort-Object { if ($_.Name -match "BSSERVER") { 0 } else { 1 } } | Select-Object -First 1
    $sqlcmd = (Get-Command sqlcmd.exe -ErrorAction SilentlyContinue)
    if ($sqlcmd) { $sqlcmd = $sqlcmd.Definition } else {
        $sqlcmd = Get-ChildItem "C:\Program Files*\Microsoft SQL Server\*\Tools\Binn\sqlcmd.exe" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
    }
    if ($inst -and $sqlcmd) {
        $server = ".\" + $inst.Name.Substring(6)
        $dbDir = Join-Path $BackupPath "db"
        New-Item -ItemType Directory -Path $dbDir -Force | Out-Null
        $r = Invoke-Exe -Exe $sqlcmd -Arguments "-S $server -E -b -h -1 -W -Q `"SET NOCOUNT ON; SELECT name FROM sys.databases WHERE name LIKE 'BioStar%'`""
        $dbs = @($r.Out -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if ($dbs.Count -eq 0) { Write-Log "  no BioStar database found on $server - DB backup skipped" "WARN" }
        foreach ($db in $dbs) {
            $bak = Join-Path $dbDir "$db.bak"
            $r = Invoke-Exe -Exe $sqlcmd -Arguments "-S $server -E -b -Q `"BACKUP DATABASE [$db] TO DISK = N'$bak' WITH INIT, CHECKSUM`""
            if ($r.Code -eq 0) { Write-Log "  database [$db] -> $bak" "OK" }
            else { Stop-WithError "Database backup failed for [$db]: $($r.Out) $($r.Err)  (SQL service account needs write access to $dbDir, or use -SkipDbBackup)" }
        }
    } else {
        Write-Log "  SQL Server instance or sqlcmd not found (DB Type=$dbType) - DB backup skipped, back it up manually" "WARN"
    }
}

# ---------------------------------------------------------------- patch
Write-Log "Patching" "STEP"
Stop-BioStar
$failed = 0
foreach ($t in $targets) {
    $res = Invoke-PemPatch -Path $t -OldMap $OldMap -NewCrt $NewCrt -NewKey $NewKey
    $lvl = "OK"; if ($res -ne "Patched") { $lvl = "ERROR"; $failed++ }
    Write-Log ("  {0,-10} {1}" -f $res, $t.Substring($BioStarDir.Length + 1)) $lvl
}
if ($failed -gt 0) {
    Write-Log "$failed file(s) failed. Restoring from backup..." "ERROR"
    Copy-Tree (Join-Path $BackupPath "BioStar") $BioStarDir | Out-Null
    Start-BioStar
    Stop-WithError "Patch aborted and rolled back."
}

# ---------------------------------------------------------------- verify
Write-Log "Verifying" "STEP"
Start-BioStar
$port = Get-RegValue "TCP Port"; if (-not $port) { $port = 1480 }
$listen = netstat -ano | Select-String -Pattern ("[:.]" + $port + "\s+\S+\s+LISTENING")
if ($listen) { Write-Log "Port $port is listening." "OK" } else { Write-Log "Port $port is NOT listening yet - check the service." "WARN" }
$check = Invoke-PemPatch -Path $exePath -OldMap $OldMap -NewCrt $NewCrt -NewKey $NewKey -WhatIfOnly
if ($check -eq "AlreadyPatched") { Write-Log "BSServer.exe contains the new certificates." "OK" } else { Write-Log "BSServer.exe check: $check" "WARN" }

# ---------------------------------------------------------------- package
Write-Log "Writing client package to $PackagePath" "STEP"
$pkgCerts = Join-Path $PackagePath "certs"
$pkgOld   = Join-Path $PackagePath "old"
$pkgSrv   = Join-Path $PackagePath "server-patched"
foreach ($d in @($pkgCerts, $pkgOld, $pkgSrv)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
foreach ($id in $Ids) {
    Copy-Item (Join-Path $CertOut "$id.crt") $pkgCerts -Force
    Copy-Item (Join-Path $CertOut "$id.key") $pkgCerts -Force
    if ($OldPem.ContainsKey($id)) { [IO.File]::WriteAllText((Join-Path $pkgOld "old-$id.pem"), $OldPem[$id], $Latin1) }
}
foreach ($t in $targets) { Copy-Item $t $pkgSrv -Force }

$clientScript = $null
foreach ($c in @((Join-Path $ScriptDir "Patch-BioStarClient.ps1"), (Join-Path $ScriptDir "..\client\Patch-BioStarClient.ps1"))) {
    if (Test-Path $c) { $clientScript = $c; break }
}
if ($clientScript) { Copy-Item $clientScript $PackagePath -Force } else { Write-Log "Patch-BioStarClient.ps1 not found next to this script - copy it to the package manually." "WARN" }

$manifest = @(
    "BioStar 1.x certificate patch package",
    "Created : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')",
    "Server  : $env:COMPUTERNAME  ($BioStarDir)",
    "Backup  : $BackupPath",
    "",
    "certs\           new ca/srv/cli certificates and UNENCRYPTED private keys - keep private!",
    "old\             original Suprema certificates (public), used to locate blocks in client DLLs",
    "server-patched\  patched server files - re-copy them after a BioStar reinstall/upgrade",
    "",
    "Clients: run Patch-BioStarClient.ps1 -PackagePath <this folder> as Administrator."
)
Set-Content -Path (Join-Path $PackagePath "MANIFEST.txt") -Value $manifest -Encoding ASCII

Remove-Item -Path $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
Write-Log "DONE. Server patched ($($targets.Count) files). Package: $PackagePath" "OK"
Write-Log "IMPORTANT: $pkgCerts contains private keys. Restrict access and delete it once all clients are patched." "WARN"
Write-Log "Log file: $LogFile"
