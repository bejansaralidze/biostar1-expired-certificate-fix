# BioStar 1.x expired certificate fix (December 8, 2026)

On **2026-12-08 08:54 UTC** the SSL certificates built into **Suprema BioStar 1.x** expired.
They were issued in 2006 for 20 years. From then on:

- BioStar Client shows **"Cannot connect to server"**
- BSServerConfig shows **"Cannot connect to the BioStar Server. Please start it first"**
- the `BioStar Server` service still runs, ports 1480/51212 listen, and the devices stay connected

Suprema ended BioStar 1.x support in 2021, so no official patch exists.

## Cause

`BSServer.exe`, `BSServerConfig.exe`, `BADBConv.exe`, `BioStarDBDiag.exe` and the client's
`NetworkManager.dll` / `NetworkManager6.dll` each carry a hard-coded PEM chain:

| Certificate | Serial | Valid |
|---|---|---|
| `CN=Suprema CA, O=Suprema Inc.` | `E36262D0F07537CB` | 2006-12-13 → **2026-12-08** |
| `CN=BioAdmin Server, O=Suprema Inc.` | `8742444584FC94AA` | 2006-12-13 → **2026-12-08** |
| `CN=BioAdmin Client, O=Suprema Inc.` | `8742444584FC94AB` | 2006-12-13 → **2026-12-08** |

Client and server use mutual TLS on port 1480. Once these certificates expired, the TLS handshake fails.

## What the fix does

1. Creates a **new private CA**, plus server and client certificates. They keep the same subjects and
   serial numbers, get new RSA-2048 keys, and are valid until the end of 2037. The 2037 limit comes from
   32-bit OpenSSL builds, which cannot handle dates after 2038.
2. Writes the new PEM blocks over the old ones **in place**: same offsets, same file size,
   leftover bytes zero-filled. The new private keys are stored **unencrypted**. BioStar's original keys
   are encrypted with a passphrase that is unknown, and OpenSSL loads an unencrypted key whatever
   passphrase the program supplies.
3. Leaves the database, configuration and devices untouched. In testing, the devices did not check
   certificate validity and stayed connected.

The scripts are plain, readable PowerShell. They download nothing, install nothing and send nothing
anywhere. They run on Windows PowerShell 2.0+, so they work on Windows Server 2008 R2.

## Usage

### 1. Server

Run in an elevated PowerShell on the BioStar server:

```powershell
# analyse only, changes nothing
.\server\Patch-BioStarServer.ps1 -DryRun

# patch and write the client package to a share
.\server\Patch-BioStarServer.ps1 -PackagePath \\fileserver\it\BioStarPatch
```

The script:

- detects the install folder from the service
- uses the OpenSSL that BioStar itself uses (registry `OpenSSL Path`, usually `C:\OpenSSL\bin`)
- backs up `C:\BioStar_backup_<timestamp>`: the program folder, the Suprema registry key and the `BioStar` SQL database
- generates certificates
- patches all files
- restarts the service and checks the port
- writes the package:

```
BioStarPatch\
  Patch-BioStarClient.ps1
  certs\           ca/srv/cli .crt + .key   (PRIVATE - restrict access!)
  old\             original Suprema certs   (public, used to locate blocks)
  server-patched\  patched server files     (re-copy after a reinstall/upgrade)
  MANIFEST.txt
```

Options:

- `-CertPath` reuses an existing certificate set, for example to share one CA between servers
- `-SkipDbBackup` skips the database backup
- `-Rollback -BackupPath <folder>` restores the backup

### 2. Each client PC

Close BioStar Client, then run elevated:

```powershell
\\fileserver\it\BioStarPatch\Patch-BioStarClient.ps1
```

The script:

- finds `...\BioStar\console`
- patches every DLL that contains the old chain, and keeps a `<name>.orig` backup
- works with any client version: a 1.93 client against a 1.92 server works

Options:

- `-DryRun` analyses only
- `-Rollback` restores the `.orig` backups

## Important

- **Each site gets its own CA.** A client patched for site A will not connect to site B, unless
  you ran the server script with `-CertPath` pointing to the same set.
- **Reinstalling or upgrading BioStar** brings back the expired certificates. Copy the files from
  `server-patched\` again, or re-run the server script with `-CertPath <package>\certs`.
- `certs\*.key` are private keys. Delete them from shared locations once all clients are patched,
  and keep one copy somewhere safe.
- Run `-DryRun` first, and keep the backup until you have verified everything.

## Emergency workaround (not recommended)

Setting the server clock back before 2026-12-08 08:54 UTC makes it work again temporarily.
It breaks timestamps, so use it only to export data.

## Tested

The patch method was applied manually and confirmed working on:

- BioStar Server 1.93 with Client 1.93 (SQL Server 2012 Express), 21 devices
- BioStar Server 1.92 (1.9.2.11) with Client 1.93 (SQL Server 2005 Express, PowerShell 2.0), 5 devices

The packaged scripts automate those same steps. Their patch routine was verified against a synthetic
binary: the chain validates, keys match their certificates, and file size is unchanged. Run `-DryRun`
on your system first.

## Disclaimer

Not affiliated with or endorsed by Suprema Inc. This fix modifies vendor binaries. Use it at your
own risk, and make sure your license allows it. MIT licensed.
