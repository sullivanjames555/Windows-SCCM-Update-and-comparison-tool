# UpdateHealthKit

Finds out why a Windows PC or server isn't getting updates from Software Center / SCCM, and what on it needs updating. It covers Windows 10, Windows 11 and Windows Server 2016, 2019, 2022 and 2025. Each host is compared only against the updates for **its own OS version, edition and architecture**.

It has three parts, all plain Windows PowerShell 5.1 scripts. Nothing has to be compiled, and AppLocker treats them like any other signed script.

| Part | Runs on | Needs network? | What it does |
|---|---|---|---|
| `Collector\Invoke-UpdateHealthCollector.ps1` | The problem PC | No | Collects system, .NET (and which apps need which runtime), Windows Update, SCCM client, CCM logs and event logs into a zip |
| `Analyzer\Invoke-UpdateHealthAnalyzer.ps1` | An admin PC with internet and SCCM access | Yes (it can also use a cache) | Compares that zip with Microsoft's latest Windows/.NET releases and your SCCM site (plus WSUS if you want), checks the SCCM servers themselves, then writes an HTML + JSON report with the repairs it recommends |
| `Repair\Invoke-UpdateHealthRepair.ps1` | The problem PC, after analyzing | No | Optional. Runs the recommended repairs (`-Fix`), showing the plan and asking Y/N before each one. Never restarts |

```
Build\Build-UpdateHealthKit.ps1             signs the scripts with your code-signing certificate
Collector\Invoke-UpdateHealthCollector.ps1  run on each host you're evaluating (read-only)
Analyzer\Invoke-UpdateHealthAnalyzer.ps1    run on your admin PC against the collected zips (and/or your SCCM servers)
Repair\Invoke-UpdateHealthRepair.ps1        optional: run on a host to apply the repairs its report recommends
```

**Which script runs where:** run the **collector** on the host you're evaluating, and the **analyzer** on your admin PC. The collector needs no internet and no SCCM access, so it works on isolated hosts. The analyzer needs internet to fetch Microsoft's latest versions, and SCCM console rights for the SCCM checks. If a host has both, you can run both scripts on it.

---

## Quick start

### Step 1. Download and sign (admin PC with internet)

1. Download **UpdateHealthKit.zip** from the [Latest build release](../../releases/tag/latest).
2. Right-click the zip → **Properties** → tick **Unblock** → **OK**. Then extract it, for example to `C:\Tools\UpdateHealthKit`.
3. Open **Windows PowerShell** in that folder and sign the scripts with your code-signing certificate:

   ```powershell
   cd C:\Tools\UpdateHealthKit
   Set-ExecutionPolicy -Scope Process Bypass          # this window only
   .\Build\Build-UpdateHealthKit.ps1
   ```

   Do this on a PC with internet. The signature then gets a timestamp, which keeps it valid after your certificate expires. To pick a specific certificate, add `-Thumbprint <thumbprint>`. List your certificates with `Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert`.

### Step 2. Copy to the problem PC (works with no internet)

Copy the whole `UpdateHealthKit` folder to a USB drive or an approved file share, then onto the problem PC. Only the `Collector` folder is needed there, but copying everything is fine.

### Step 3. Collect (on the problem PC)

Open **Windows PowerShell as Administrator** and run:

```powershell
cd E:\UpdateHealthKit                               # wherever you copied it (here: USB drive E:)
.\Collector\Invoke-UpdateHealthCollector.ps1
```

It first gathers data, then **forces an SCCM check-in** and watches the client for up to 5 minutes. It stops early once the scan result is in. When it finishes (usually 2-7 minutes in total), it prints the check-in result and where the bundle went. The bundle is always named after the host it ran on (`UpdateHealth_<HOSTNAME>_<date-time>`), so bundles from many hosts can sit in one folder. By default it goes next to the script:

```
E:\UpdateHealthKit\Collector\UpdateHealth_PC123_20261124-101500\       (folder)
E:\UpdateHealthKit\Collector\UpdateHealth_PC123_20261124-101500.zip    (the same thing zipped; bring this back)
```

If the script's folder is read-only, the bundle goes to `%TEMP%` instead. The console output shows the exact path.

**Several hosts:** run the collector on each one with the same `-OutputPath`, such as a share or the same USB folder. Each host adds its own `UpdateHealth_<HOSTNAME>_...zip` there:

```powershell
.\Collector\Invoke-UpdateHealthCollector.ps1 -OutputPath \\fileserver\it\UpdateHealth
```

### Step 4. Bring the zip back and analyze (admin PC)

Copy `UpdateHealth_<PC>_<date-time>.zip` back to the admin PC, then run:

```powershell
cd C:\Tools\UpdateHealthKit
.\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 `
    -InputPath  "C:\Bundles\UpdateHealth_PC123_20261124-101500.zip" `
    -SiteServer CM01 `
    -Open
```

- **`-InputPath`** is the zip from Step 3 (see [what to pass](#-inputpath-what-to-pass)).
- **`-SiteServer`** is your SCCM SMS Provider, usually the primary site server (see [how to find it](#-siteserver-how-to-find-yours)).
- **`-Open`** also opens the HTML report in your browser.

When it's done, a **results window** pops up (see [below](#the-results-window)). It shows each system, how far behind it is, and what it needs. The full HTML report is written to `.\UpdateHealthReports\PC123_20261124-101500\UpdateHealthReport.html`, with `analysis.json` beside it.

To analyze several hosts at once, point `-InputPath` at the folder holding their zips:

```powershell
.\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath \\fileserver\it\UpdateHealth -SiteServer CM01
```

### The results window

One row per system analyzed, colored by its worst problem (red = critical, orange = high, yellow = medium, green = OK):

| Column | Meaning |
|---|---|
| Computer, OS, Build | The host's name, Windows version/edition, and build.UBR from the collected data |
| Windows updates | `Current`, or how many monthly security updates it's behind (e.g. `3 monthly security updates behind`) |
| Latest KB needed | The latest cumulative update for **that** OS version (e.g. Windows Server 2016 gets the Server 2016 KB, Windows 11 24H2 gets the 24H2 KB) |
| Support | Whether that OS version is still supported, and until when |
| .NET | How many .NET runtimes/SDKs need updating |
| Critical / High / Medium | Count of findings at each severity |

The **Most likely reason** column is the analyzer's diagnosis (see [How it finds the cause](#how-it-finds-the-cause)). Select a system to see these tabs underneath:
- **Diagnosis:** every contributing cause in the order to fix them, with the evidence and what to do.
- **What needs updating:** each component with its installed vs. latest version and the action to take.
- **Why it is not updating:** the findings with their recommended fixes.
- **Notes.**

**Open HTML report** (or double-click a row) opens that system's full report. Use `-NoGui` to skip the window, for example in scheduled runs.

---

## Analyzer parameters explained

### `-InputPath`: what to pass

The collector's output, after you copy it to the PC you're analyzing on. Any of these work:

| You pass | Example | Result |
|---|---|---|
| The zip | `-InputPath C:\Bundles\UpdateHealth_PC123_20261124-101500.zip` | One report |
| The unzipped folder | `-InputPath C:\Bundles\UpdateHealth_PC123_20261124-101500` | One report |
| The `collection.json` inside it | `-InputPath C:\Bundles\UpdateHealth_PC123_20261124-101500\collection.json` | One report |
| A folder full of zips/folders | `-InputPath C:\Bundles` or `-InputPath \\fileserver\it\UpdateHealth` | One report per PC, plus a summary `index.html` |
| Several paths | `-InputPath C:\Bundles\PC123.zip, C:\Bundles\PC456.zip` | One report per PC, plus `index.html` |

Put quotes around paths that contain spaces.

### `-SiteServer`: how to find yours

This is the **SMS Provider** of your SCCM site. In most environments that's the **primary site server**, the server your SCCM console connects to. You can use the short name (`CM01`) or the FQDN (`CM01.corp.example.com`).

Ways to find it:

1. **SCCM console:** go to **Administration → Site Configuration → Servers and Site System Roles**. Pick the server that lists the **SMS Provider** role.
2. **Console connection:** open the console's menu (top-left) → **Connect to a New Site**. The server shown there is the one the console uses.
3. **PowerShell**, if you know the site server and want to confirm it's the provider and see the site code:

   ```powershell
   Get-WmiObject -ComputerName CM01 -Namespace root\SMS -Class SMS_ProviderLocation |
       Select-Object Machine, SiteCode, ProviderForLocalSite
   ```

You usually don't need `-SiteCode`, because the analyzer reads it from the server. Pass it only if auto-detection fails, for example `-SiteCode ABC`.

**Run the analyzer as an account that can open the SCCM console.** Read-only Analyst is enough. If you need a different account, add `-Credential (Get-Credential CORP\sccm-reader)`.

**How it connects:** with the default `-SccmConnection Auto`, the analyzer tries three ways to reach the SMS Provider and uses the first that works:

| Method | Port(s) from this PC to the site server | Notes |
|---|---|---|
| `DCOM` | TCP 135 + dynamic RPC (49152-65535) | Same as the SCCM console |
| `WinRM` | TCP 5985 | Works when a firewall blocks RPC. WinRM is on by default on Windows Server 2012+; otherwise run `Enable-PSRemoting` on the site server |
| `AdminService` | TCP 443 | SCCM's REST API (`https://<server>/AdminService`). This PC must trust the site server's HTTPS certificate, or add `-SkipCertificateCheck` |

It prints each attempt. If all three fail, it says which of the three ports are open or blocked from this PC. To force one method, use for example `-SccmConnection WinRM`.

**Several sites:** list one SMS Provider per site, comma-separated: `-SiteServer CM01, CM02, CM03` (with a CAS, the CAS alone sees every site). Each PC is compared with the site it reports to, using the site code the collector recorded, and the SCCM server checks below cover every site.

If you leave out `-SiteServer`, the analyzer still compares the PC against Microsoft's latest Windows and .NET releases and checks everything from the collected logs. It skips only the SCCM-side checks: device record, collections, deployments, maintenance windows, and whether the latest CU is in your catalog.

### All analyzer options

| Parameter | What it's for | Example |
|---|---|---|
| `-InputPath` | Bundle zip/folder(s), see above. Leave out to check only the SCCM servers | `-InputPath C:\Bundles\PC123.zip` |
| `-SiteServer` | SCCM SMS Provider(s): one per site, or the CAS | `-SiteServer CM01, CM02` |
| `-SiteCode` | Site code, only if auto-detect fails (one `-SiteServer` only) | `-SiteCode ABC` |
| `-SkipSiteHealth` | Don't check the SCCM servers themselves (see [SCCM server health](#sccm-server-health)) | `-SkipSiteHealth` |
| `-SiteHealthDays` | Days of status messages and server log errors to look at (default 7) | `-SiteHealthDays 14` |
| `-NoServerLogs` | Don't read the server logs over the admin shares | `-NoServerLogs` |
| `-SccmConnection` | `Auto` (default), `DCOM`, `WinRM` or `AdminService` (see [how it connects](#-siteserver-how-to-find-yours)) | `-SccmConnection WinRM` |
| `-Credential` | Query SCCM as another account | `-Credential (Get-Credential CORP\sccm-reader)` |
| `-SkipCertificateCheck` | AdminService only: accept an untrusted HTTPS certificate | `-SkipCertificateCheck` |
| `-WsusServer` | Also look the device up in WSUS (needs the WSUS console / RSAT "Windows Server Update Services Tools" on this PC). Usually your SUP. | `-WsusServer SUP01` |
| `-WsusPort` | WSUS port: 8530 (HTTP, default) or 8531 (HTTPS) | `-WsusPort 8531` |
| `-WsusSsl` | Use HTTPS to WSUS | `-WsusSsl` |
| `-OutputPath` | Where reports go (default `.\UpdateHealthReports`) | `-OutputPath D:\Reports` |
| `-Offline` | Don't download Microsoft data; use the cache | `-Offline` |
| `-CacheDir` | Cache folder (default `Analyzer\cache`) | `-CacheDir D:\UHK\cache` |
| `-CacheHours` | Re-download Microsoft data older than this (default 12) | `-CacheHours 48` |
| `-Open` | Also open the HTML report in the browser | `-Open` |
| `-NoGui` | Don't show the results window | `-NoGui` |

### Analyzer examples

```powershell
# One PC, compared against SCCM, open the report
.\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath C:\Bundles\UpdateHealth_PC123_20261124-101500.zip -SiteServer CM01 -Open

# Every bundle in a share -> one report each plus index.html
.\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath \\fileserver\it\UpdateHealth -SiteServer CM01.corp.example.com

# Also check the device in WSUS on the SUP (HTTPS)
.\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath C:\Bundles\PC123.zip -SiteServer CM01 -WsusServer SUP01 -WsusPort 8531 -WsusSsl

# Firewall blocks RPC ("RPC server is unavailable"): use WinRM or the AdminService instead
.\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath C:\Bundles\PC123.zip -SiteServer CM01 -SccmConnection WinRM
.\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath C:\Bundles\PC123.zip -SiteServer CM01 -SccmConnection AdminService

# Just the SCCM servers, all sites, no PCs: writes SccmInfrastructure.html
.\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -SiteServer CM01, CM02, CM03 -Open

# Several sites and a share of bundles; two weeks of server errors
.\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath \\fileserver\it\UpdateHealth -SiteServer CM01, CM02, CM03 -SiteHealthDays 14

# No SCCM access from this PC: Microsoft comparison and log checks only
.\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath C:\Bundles\PC123.zip

# On a PC with no internet: reuse Microsoft data cached by an earlier online run
.\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath C:\Bundles\PC123.zip -SiteServer CM01 -Offline
```

To use the analyzer on a PC with no internet, run it once on an online PC first. Then copy the whole `Analyzer` folder, including the `cache` subfolder it created, and run with `-Offline`.

---

## Collector parameters explained

Run from an **elevated** Windows PowerShell on the problem PC. All parameters are optional.

| Parameter | What it's for | Example |
|---|---|---|
| `-OutputPath` | Folder to put the bundle in. The bundle inside is always named `UpdateHealth_<HOSTNAME>_<date-time>` (default folder: next to the script, else `%TEMP%`) | `-OutputPath \\fileserver\it\UpdateHealth` |
| `-Days` | How many days of event logs, CCM logs and install history (default 30) | `-Days 60` |
| `-ScanCabPath` | Path to Microsoft's offline scan file `wsusscn2.cab`. Runs a real Windows Update scan for missing security updates with no network. Takes 5-20 minutes. | `-ScanCabPath E:\wsusscn2.cab` |
| `-OnlineScan` | Windows Update scan against the device's own update source (your SUP). Only useful if the PC can reach the SUP. | `-OnlineScan` |
| `-RunDismCheck` | `DISM /CheckHealth` to detect component store corruption (fast, read-only) | `-RunDismCheck` |
| `-IncludeWindowsUpdateLog` | Also convert the Windows Update ETL traces to `WindowsUpdate.log` (slow) | `-IncludeWindowsUpdateLog` |
| `-SkipRawLogs` | Don't copy raw CCM/CBS/DISM logs into the bundle (smaller zip) | `-SkipRawLogs` |
| `-SkipConnectivityTests` | Skip the DNS/TCP/HTTP tests to the MP and SUP | `-SkipConnectivityTests` |
| `-NoZip` | Leave the folder only, no zip | `-NoZip` |
| `-SkipProbe` | Don't force the SCCM check-in (see below) | `-SkipProbe` |
| `-ProbeMinutes` | How long to watch the forced check-in, 1-30 (default 5) | `-ProbeMinutes 10` |
| `-DotNetScanPath` | Extra folders to search for .NET apps (so their runtimes aren't reported as removable) | `-DotNetScanPath D:\Apps, E:\Services` |
| `-DotNetScanAllDrives` | Search every fixed drive for .NET apps (slower; still bounded by the time limit) | `-DotNetScanAllDrives` |
| `-DotNetScanSeconds` | Time limit for the .NET app search, 30-3600 (default 240) | `-DotNetScanSeconds 600` |
| `-SkipDotNetScan` | Don't look for .NET dependencies (no removal verdicts in the report) | `-SkipDotNetScan` |

### Collector examples

```powershell
# Defaults: last 30 days, bundle + zip next to the script
.\Collector\Invoke-UpdateHealthCollector.ps1

# Longer history and a component store check
.\Collector\Invoke-UpdateHealthCollector.ps1 -Days 60 -RunDismCheck

# Fully offline missing-update scan (download wsusscn2.cab on an online PC first and copy it alongside)
.\Collector\Invoke-UpdateHealthCollector.ps1 -ScanCabPath E:\wsusscn2.cab

# App server with software on D:, so .NET removal verdicts see those apps too
.\Collector\Invoke-UpdateHealthCollector.ps1 -DotNetScanPath D:\Apps -DotNetScanSeconds 600

# Write the bundle straight to a share; run the same line on several hosts, then analyze the share
.\Collector\Invoke-UpdateHealthCollector.ps1 -OutputPath \\fileserver\it\UpdateHealth
```

The collector changes nothing on the host except:
- **The forced SCCM check-in** (skip with `-SkipProbe`). It triggers the client's own actions, the same as the buttons on the Configuration Manager applet's Actions tab:
  - Machine Policy Retrieval & Evaluation
  - Software Updates Scan
  - Software Updates Deployment Evaluation
  - Application Deployment Evaluation
  - Discovery Data Collection (heartbeat)

  It also re-sends update compliance state to the site.
- **The offline scan service.** With `-ScanCabPath` it registers a temporary offline scan service and removes it when the scan finishes.

It doesn't install anything, restart, or repair anything.

**What it collects**
- **System:** OS, edition, version and build.UBR, architecture (x64/ARM64/x86), model, BIOS, disk space, uptime, pending restart (CBS, WU, file renames, CCM), time sync, proxy, Secure Boot certificate status
- **.NET:** Framework 4.x release, 3.5, plus every .NET Runtime, ASP.NET Core, Desktop Runtime and SDK (x64, x86, and x64-on-ARM64)
- **.NET dependencies** (skip with `-SkipDotNetScan`): every framework-dependent .NET app it can find and the runtime each asks for (its `*.runtimeconfig.json`, including the roll-forward setting). It searches Program Files, ProgramData, `inetpub` and every IIS site folder, the folders of Windows services and non-Microsoft scheduled tasks (including `dotnet.exe something.dll` services), per-user Programs and .NET global tools, plus `-DotNetScanPath`. It also records which runtime each running .NET process has loaded, which runtimes the SDKs and ASP.NET/Desktop runtimes themselves need, installer dependency records (for example Visual Studio owning a runtime), the Programs and Features uninstall commands, Visual Studio / Build Tools presence, and apps still configured for .NET Framework 2.0/3.5. Reading only; nothing is removed.
- **Windows Update:** agent version, related services, WSUS/WUfB/MDM policies, Registry.pol health, hotfixes, the full WUA history (including which installs came from CcmExec, i.e. Software Center), an optional WUA scan, SoftwareDistribution size, optional DISM CheckHealth
- **SCCM client:** version, GUID, site, MP, SUP (CCM_UpdateSource), Software Updates client settings, cache, the client's own scan results (CCM_UpdateStatus), Software Center updates and apps with state and errors, maintenance windows, CCMEval, co-management
- **CCM logs:** about 27 logs parsed for errors, warnings and known failure signatures (scan failures, GPO conflict, WUA source errors, content/DP problems, MP communication, certificates, registration, maintenance windows, AppLocker blocks, WMI). Raw copies are included along with ccmsetup.log, CBS.log and dism.log.
- **Event logs:** System, Application, Setup, WindowsUpdateClient, BITS, MDM, AppLocker and CodeIntegrity
- **Connectivity:** DNS/TCP/HTTP tests to the SUP (`/ClientWebService/client.asmx`) and the MP (`/sms_mp/.sms_aut?mplist`). When the PC is offline these fail fast and are labelled as such.
- **Forced check-in result:** whether the client got machine policy, whether the update scan succeeded, failed (with error code) or never finished, whether deployment evaluation and state messages ran, any management point communication errors, the log timeline after the check-in, and what Software Center shows afterwards.
- **Disk and partitions:** every volume including the EFI/System and Recovery partitions (too little room there fails updates with 0x800F0922), plus WinRE status.
- **Restart blockers:**
  - Fast Startup (on Windows 10/11 "Shut down" then doesn't really restart, so pending updates never finish)
  - SCCM's restart deadline
  - signed-in users
  - on battery
  - applications that blocked a shutdown (Restart Manager events)
  - the last planned restart (event 1074)
- **Something running that blocks installs:** installer/servicing processes and how long they've run (msiexec, TiWorker, wusa, setup, DISM, ccmsetup), whether Windows Installer is busy, and pending servicing (`pending.xml`).
- **Servicing health:** CBS.log errors in the window with their error codes, and WMI repository consistency.
- **SCCM client internals:** client certificate expiry, when the client's own scheduled policy, scan and evaluation cycles last ran, and whether updates were paused in Settings.

---

## SCCM server health

With `-SiteServer`, the analyzer also checks the SCCM infrastructure every PC depends on, across all the sites it can see. It writes **`SccmInfrastructure.html`** (and `.json`) next to the PC reports, linked from each report and from `index.html`, and adds an **SCCM servers** tab to the results window. Run it with only `-SiteServer` (no `-InputPath`) to check the servers on their own.

What it reads from each SMS Provider:
- **Sites:** type, version, status and parent, for every site in the hierarchy
- **Site systems:** which server holds which role (site server, SUP, MP, DP, SQL, provider)
- **Component status:** components in Critical or Warning since midnight
- **Site system status:** roles in Critical/Warning, with free storage
- **Software update point sync:** last successful sync, last error, upstream server
- **Distribution point content:** packages that failed, are retrying or are still pending, per DP
- **Error status messages** for the last `-SiteHealthDays` days, grouped, with their details (insertion strings). These need a DCOM or WinRM connection; the AdminService doesn't expose them efficiently.

What it reads from the servers' own logs over the admin shares (needs local admin on the site systems and TCP 445; skip with `-NoServerLogs`):

| Role | Logs |
|---|---|
| Site server (`\\server\SMS_<site>\Logs`) | wsyncmgr, WCM, WSUSCtrl, distmgr, PkgXferMgr, policypv, hman, sitecomp, smsdbmon, rcmctrl, smsexec |
| Software update point | WSUSCtrl, SUPSetup (`<drive>$\SMS\Logs`) and WSUS `SoftwareDistribution.log` |
| Management point | mpcontrol, MP_Location, MP_GetPolicy, MP_RegistrationManager (`SMS_CCM\Logs`) |
| Distribution point | smsdpprov (`SMS_DP$\sms\logs`) |

Errors are grouped by message, and matched against known server-side failures: WSUS down or its app pool crashing (HTTP 503), sync failing, WSUS configuration failing, SUSDB timeouts, site SQL errors, an MP not responding, disk space, content distribution failures, registration and policy errors, replication errors, access denied and certificates. Each has a fix. The report also lists every log it couldn't read and why.

**How it ties back to a PC:** a server problem shows up in a PC's report and diagnosis only when it affects that PC: its own SUP, its own MP, or a site-wide problem (sync, SQL, replication, policy) in the site it reports to. The diagnosis then says *"A problem on the SCCM servers is affecting this device"*, ahead of the device-side causes, since fixing the server fixes every PC behind it.

## Which servers are missing .NET updates (fleet view from SCCM)

`Tools\Get-DotNetMissingUpdates.ps1` asks SCCM directly. You don't need to run the collector on anything. Run it on your admin PC (where the SCCM console works). It is read-only.

```powershell
.\Tools\Get-DotNetMissingUpdates.ps1 -SiteServer CM01, CM02            # every server client in both sites
.\Tools\Get-DotNetMissingUpdates.ps1 -SiteServer CM01 -CollectionId ABC00042 -Show   # one collection, plus a grid window
```

It finds the current .NET updates in SCCM (.NET Framework cumulative updates and .NET / ASP.NET Core / Desktop runtime updates; not superseded, not expired) and reads each server's compliance for them. It writes three files to `Documents\DotNetMissing` (or `-OutputPath`):
- **Servers CSV:** one row per server, with status (*Missing updates* / *No data* / *Up to date*), the missing KBs, the age of the oldest missing update, and when the client was last active.
- **Details CSV:** one row per server and missing update.
- **HTML report:** the same, plus a "by update" table showing how many servers miss each update and whether it is **deployed** at all.

"Missing" means the server's last scan reported the update as required. "No data" means nothing was reported. Either no .NET update applies, or the client isn't scanning; run the collector and analyzer on those servers to find out why. *NOT DEPLOYED* means the update is in SCCM but in no deployment, so add it to a software update group and deploy it. If .NET updates don't show up at all, tick the .NET products (e.g. ".NET 8.0") under Products in the Software Update Point settings.

Options: `-IncludeWorkstations` (every client, not just servers), `-IncludeSuperseded`, `-Credential`, `-SiteCode`. With a CAS, give the CAS alone or the primaries, not both.

## Repairing a host (`-Fix`)

The analyzer recommends repairs for each PC from its diagnosis. They are listed under **Suggested repairs** in the report's diagnosis section and in the results window, with the command to run. The repair script runs **on the problem PC**, elevated:

```powershell
# 1. Copy analysis.json from that PC's report folder to the PC (next to the kit), then:
.\Repair\Invoke-UpdateHealthRepair.ps1 -AnalysisPath .\analysis.json                          # list what's recommended
.\Repair\Invoke-UpdateHealthRepair.ps1 -Fix Recommended -AnalysisPath .\analysis.json -WhatIf  # preview, changes nothing
.\Repair\Invoke-UpdateHealthRepair.ps1 -Fix Recommended -AnalysisPath .\analysis.json          # run, asks Y/N per repair

# Or pick repairs yourself (no analysis needed, except for DotNet)
.\Repair\Invoke-UpdateHealthRepair.ps1 -Fix WindowsUpdate, SccmClient
.\Repair\Invoke-UpdateHealthRepair.ps1 -Fix Servicing -DismSource WIM:D:\sources\install.wim:1
```

| `-Fix` | What it does | Recommended when |
|---|---|---|
| `WindowsUpdate` | Stops wuauserv, BITS and cryptsvc; renames `SoftwareDistribution` and `catroot2` to `*.bak-<time>`; replaces a corrupt local `Registry.pol` and runs `gpupdate`; sets disabled update services back to Manual; starts everything; clears failed BITS jobs (not SCCM's); triggers an SCCM scan | Scans fail, Registry.pol is corrupt, update services stopped/disabled |
| `SccmClient` | Checks WMI (salvages only if inconsistent); clears unused ccmcache content; runs CcmEval; restarts CcmExec; requests full machine policy; triggers policy, scan, deployment and app evaluation; runs `ccmrepair.exe` if the client's WMI namespace is broken | Client unhealthy, policy/registration errors, scans failing |
| `Servicing` | Frees space (component cleanup, Delivery Optimization cache, old Windows\Temp files), then `DISM /RestoreHealth` and `sfc /scannow` (15-60 min). Skipped if a restart is already pending | Component store / CBS errors, low disk |
| `RestartBlockers` | Turns off Fast Startup; lists what else is blocking a restart (pending reasons, running installers, signed-in users). Stops nothing | Fast Startup on |
| `DotNet` | Uninstalls the .NET runtimes/SDKs the report marked safe **and** out of support or superseded, after checking none is loaded right now. Needs `-AnalysisPath` | Unused out-of-support .NET found |
| `Recommended` / `All` | What the analysis recommended / every repair above | |

Safety:
- It prints the plan, then asks **Y/N for each repair** (A = yes to all). `-WhatIf` previews without asking or changing anything. `-Confirm:$false` runs unattended.
- It **never restarts**. If a restart is needed it says so at the end. If one is already pending, restart first: the servicing repair can't run until then.
- It refuses an `analysis.json` from a different computer (override with `-Force`).
- Folders are renamed, not deleted, so the Windows Update reset can be undone. Delete the `.bak-*` folders once updates work.
- Everything is logged to `C:\ProgramData\UpdateHealthKit\Repair_<PC>_<time>.log`, with the results in a matching `.json`.
- Afterwards (and after any restart), collect and analyze again to confirm.

## Signing

```powershell
.\Build\Build-UpdateHealthKit.ps1                          # sign all three scripts with your newest code-signing cert
.\Build\Build-UpdateHealthKit.ps1 -Thumbprint 1A2B3C...      # use a specific certificate
```

- By default it uses the newest valid code-signing certificate with a private key in `CurrentUser\My`. List yours with `Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert`.
- It signs with SHA-256 and a timestamp (default `http://timestamp.digicert.com`; change with `-TimestampServer`). If the timestamp server can't be reached, it signs without a timestamp and warns you.
- **Re-sign after you edit either script**, because an edit invalidates the signature.
- **AppLocker:** a publisher rule for your signing certificate covers both scripts. Signed scripts that policy allows run in FullLanguage mode, which both scripts need (COM for the Windows Update Agent, WMI, .NET classes, and Windows Forms for the results window).

---

## How it finds the cause

The analyzer turns the evidence into a **diagnosis**: the most likely reason the host isn't updating, plus every other contributing cause. They're listed in the order to fix them, because an earlier cause usually explains the later symptoms:

| # | Cause | Typical evidence |
|---|---|---|
| 1 | The SCCM client is missing or broken | No CcmExec, broken CCM WMI namespace, Software Updates disabled in client settings, CCMEval failures, inconsistent WMI repository, expired client certificate, client actions can't be triggered |
| 2 | The device can't talk to SCCM | MP/SUP not resolvable or reachable, MP communication errors, registration/certificate errors, no policy after the forced check-in, inactive or duplicate/mismatched record on the site |
| 3 | It can't complete an update scan | Forced scan failed (with the decoded error, e.g. 0x80244022 = SUP WSUS app pool down) or never finished; no successful scan in the logs; GPO overriding the SUP; corrupt Registry.pol; update source missing; the site has no recent scan results |
| 4 | The needed updates aren't deployed to it | No deployments to its collections, latest CU not in the catalog / not deployed / deployed elsewhere, required updates not deployed |
| 5 | Installs wait for a maintenance window | Software Center "waiting for service window", windows missing, too short or of the wrong type, update max run time longer than the window |
| 6 | A restart is pending and isn't happening | Pending restart with long uptime, Fast Startup, SCCM restart deadline passed, restart suppressed by the deployment (common for servers) or postponed by users, apps blocking shutdown |
| 7 | Not enough disk space | System drive, SCCM cache, EFI/Recovery partition, disk-space errors in the client logs |
| 8 | Another installation is blocking it | msiexec/TiWorker running for hours, Windows Installer busy, servicing pending in `pending.xml`, "another installation is in progress" |
| 9 | Updates are deployed but fail to install | Install failures with decoded error codes, Software Center error states, CBS servicing errors, component store corruption, required-but-not-installed on the site |
| 10 | Policy or security software is blocking it | AppLocker/WDAC blocks of SCCM/Windows Update paths, required services disabled, updates paused in Settings, Windows Update for Business deferral/dual-scan policies |

If nothing matches but the host is behind, the analyzer says so and points at deployment timing. If the host is current and has no blockers, it says it's up to date.

The diagnosis appears at the top of the HTML report ("Most likely reason it isn't updating", with "Do this first"), in the results window's **Most likely reason** column and **Diagnosis** tab, and in `analysis.json`.

## What the analyzer compares against

- **Microsoft's Windows release health pages (Windows 11, Windows 10 and Windows Server):** the analyzer works out what the host is from the collected data:
  - client or server
  - build (for example 26100 = Windows 11 24H2 or Server 2025, 14393 = Server 2016)
  - edition (Home/Pro vs. Enterprise/Education vs. LTSC vs. Server)
  - architecture

  It then compares the host only against that OS's own release history: the latest monthly security (B) build and KB, how many monthly updates it's behind, any out-of-band releases, and the end-of-support date for that edition. Windows 11 24H2 and Server 2025 share build 26100 but are tracked separately. Hotpatch calendars are ignored.
- **.NET Framework:** compared against the newest version that OS can run. That's 4.8.1 on Windows 10 21H2+, Windows 11 and Server 2022+, and 4.8 on Server 2016/2019 and older Windows 10.
- **Microsoft .NET release metadata:** for each installed runtime or SDK, the latest patch in its channel (SDKs are compared within their feature band), the number of security releases and CVEs it has missed, and whether the channel is end-of-life.
- **SCCM SMS Provider (`-SiteServer`):**
  - device records (duplicates, GUID mismatch, obsolete, blocked, approval)
  - client activity and last policy request
  - collection membership, software update deployments and maintenance windows
  - the site's per-update compliance (required vs. installed, deployed vs. not deployed, and the last scan result received)
  - whether Microsoft's latest CU **for this OS** is in the SCCM catalog, is deployed, and is deployed to this device. It's matched by the catalog title, for example `Cumulative Update for Windows Server 2016 for x64-based Systems` or `Cumulative Update for Windows 11 Version 24H2 for x64-based Systems`.
  - client version vs. site version
- **WSUS (`-WsusServer`, optional):** the device's last report/sync time and its install summary.

## The report

1. **What needs to be updated:** Windows feature version, the Windows CU (installed vs. latest), the .NET Framework, every .NET runtime/SDK, and the SCCM client
2. **Findings:** ranked Critical to Low, each with a detail line and a recommended fix
3. **Missing updates**, merged from the WUA scan, the SCCM client scan, Software Center and the site
4. **Recent installs**, merged from WUA history (Software Center vs. Windows Update), Software Center apps, MSI events and servicing events
5. **.NET dependencies and removal safety:** one row per installed .NET runtime/SDK with its support status, which apps use it, whether something has it loaded right now, who installed it, a verdict, and the uninstall command. A second table lists every .NET app found, the runtime it asks for, and the exact installed version it will run on (or that it can't start).
6. Software Center, SCCM client (signatures, CCMEval, log errors), SCCM server view, Windows Update, .NET, event highlights, system/network, and data sources

### How .NET removal verdicts work

.NET apps don't need the exact version they were built for. The .NET host picks an installed version using the app's *roll-forward* setting: by default the newest patch of the same major.minor, or failing that the next higher minor in the same major (never a different major unless the app says `Major`/`LatestMajor`). The analyzer applies the same rules to work out which installed version each app actually runs on, then re-runs them with each runtime taken away:

| Verdict | Meaning |
|---|---|
| **Remove** / Safe to remove: nothing found that uses it | No app, service, IIS site, task, SDK or running process resolves to it |
| **Remove (superseded by X)** | A newer patch of the same version is installed and everything already uses that |
| Safe to remove: its apps roll forward to another installed version | Apps use it today but would start on another installed version |
| Safe to remove together with ASP.NET Core / Desktop Runtime X | Only the matching ASP.NET Core / Desktop runtime needs it, and that one is unused too |
| **Do NOT remove: breaks ...** | Names the apps that would stop starting. For an out-of-support runtime the recommendation is "upgrade those apps, then remove" |
| SDK: safe unless this machine builds .NET code | SDKs are only needed to compile. With Visual Studio / Build Tools installed, remove them only through the Visual Studio Installer |

Each row gives the Programs and Features uninstall command (quiet version when there is one) and the equivalent [.NET Uninstall Tool](https://learn.microsoft.com/dotnet/core/additional-tools/uninstall-tool) command. Run `dotnet-core-uninstall dry-run ...` first.

Limits: apps on network shares, removable drives or folders outside the searched ones aren't seen unless you collect with `-DotNetScanPath` or `-DotNetScanAllDrives`, and the report says when the time limit cut the search short. Self-contained apps carry their own runtime and don't depend on installed ones. `DOTNET_ROLL_FORWARD` environment overrides aren't modelled. For .NET Framework 3.5 it can only see apps that ship an `.exe.config` asking for v2.0, so "nothing found" there is a hint, not proof. Test removals on one machine first.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| "running scripts is disabled on this system" | Sign the scripts (Step 1), or for testing run `Set-ExecutionPolicy -Scope Process Bypass` in that window |
| "not digitally signed" right after downloading | You didn't **Unblock** the zip before extracting. Unblock the zip and extract again, or run `Get-ChildItem -Recurse | Unblock-File` in the folder |
| Collector warns "Not running elevated" | Close PowerShell and reopen it with **Run as administrator** |
| Analyzer: **"RPC server is unavailable"** | This PC can't open DCOM/RPC to the site server. The analyzer automatically falls back to WinRM, then the AdminService, and prints a port check (135 / 5985 / 443). In order of preference: (1) run the analyzer on a PC where the SCCM console works; (2) make sure `-SiteServer` is the SMS Provider and resolves in DNS (`Resolve-DnsName CM01`); (3) use WinRM: `Test-WSMan CM01` should answer; if not, run `Enable-PSRemoting` on the site server; (4) use the AdminService over 443 (`-SccmConnection AdminService`, plus `-SkipCertificateCheck` if the cert isn't trusted); (5) ask for TCP 135 + 49152-65535 from your PC to the site server |
| Analyzer: "Access denied" / "Could not query the SMS Provider" | Run as an account with SCCM console rights, or pass `-Credential`. If the site code isn't detected, pass `-SiteCode` |
| Analyzer: "Microsoft Windows release data unavailable" | This PC can't reach learn.microsoft.com. Run once on a PC with internet, then copy the `Analyzer\cache` folder and use `-Offline` |
| Analyzer: "WSUS administration API not found" | Install RSAT "Windows Server Update Services Tools" on the analyzer PC, or leave out `-WsusServer` |
| No results window appears | It needs an interactive desktop session in Windows PowerShell (not over a remote session or scheduled task). Use the HTML report, or `-Open` |
| "Build ... is not listed on Microsoft's release information pages" | Insider/preview or out-of-support build, or the cache is older than the OS. Run without `-Offline` to refresh |

## Notes and limits

- Ages such as "last scan 9 days ago" are measured from when the bundle was **collected**. "Latest version" uses today's Microsoft data.
- The Windows CU check relies on Microsoft's release-information page layout. If Microsoft changes it, the report says the data was unavailable rather than guessing.
- For a device on hotpatch, the build number may not match the monthly B build exactly. Check the hotpatch calendar.
- Windows Server, version 23H2 (Annual Channel) and Azure Edition hotpatch builds may not line up with the monthly B builds. Check those against the hotpatch calendar.
- **Testing:** every push is tested on a Windows Server 2025 machine by GitHub Actions. The collector runs for real. The analyzer then processes that bundle plus three edited copies: a Windows 11 24H2 PC, a Windows Server 2016 server, and a "troubled" Windows 11 PC. A simulated two-site hierarchy (WSUS down on the SUP, sync failing, SUSDB timeouts, an MP not responding, failed DP content, a second site that can't be reached) checks the SCCM server health report, that only the problems affecting the troubled PC reach its diagnosis, and its recommended repairs. The repair script is run on the build machine: list mode, `-WhatIf`, refusing another PC's analysis, and a real Windows Update reset. The troubled PC has a failed forced scan, a pending restart with Fast Startup on, a stuck msiexec, low disk, an update waiting for a maintenance window, and a mix of .NET runtimes (one an app still needs, unused out-of-support ones, a superseded patch, one in use right now, an app whose runtime is missing). The test checks that each host is compared against its own OS, that the troubled PC's diagnosis names the scan as the first cause and lists the others, and that every .NET removal verdict is the expected one. The .NET roll-forward rules are also unit-tested against the documented host behaviour. It also opens the results window, clicks through every system and closes it. The build fails on any error. Sample reports from each run are attached to it as `e2e-sample-reports`. The live SMS Provider queries, server log shares and WSUS checks can't be exercised there because there's no real site to query; the server-health logic is tested with the simulated site data instead.
