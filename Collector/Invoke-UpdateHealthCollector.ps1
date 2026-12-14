#Requires -Version 5.1
<#
.SYNOPSIS
    UpdateHealthKit collector. Gathers Windows Update, ConfigMgr (SCCM) client, .NET and
    event-log data from a PC into a portable bundle. Works with no network at all.

.DESCRIPTION
    Run this ELEVATED on the PC that is not getting updates from Software Center / SCCM.
    It never needs internet. Copy the resulting folder or .zip to an online admin PC and run
    Invoke-UpdateHealthAnalyzer.ps1 against it to compare with Microsoft's latest Windows and .NET
    releases and with what your SCCM/WSUS server thinks about the device.

    What is collected:
      - System info, architecture, uptime, disk, pending reboot, time sync, proxy, Secure Boot
      - .NET Framework 4.x release + every .NET (Core/5+) runtime, ASP.NET Core, Desktop runtime, SDK
      - Windows Update: agent version, services, WSUS/WUfB policies, hotfixes, full WUA history,
        optional WUA scan (online against the SUP, or offline with wsusscn2.cab)
      - SCCM client: version, site, MP, SUP source, Software Center updates and apps, update store,
        maintenance windows, cache, CCMEval results, reboot state, parsed CCM logs + known failure
        signatures, raw log copies
      - Event logs: System, Application, Setup, WindowsUpdateClient, BITS, MDM, AppLocker
      - Connectivity tests to the MP and SUP (DNS / TCP / HTTP), skipped quickly when offline

.PARAMETER OutputPath
    Folder to put the bundle in (a local folder, USB drive or share). The bundle is always named
    after this computer: <OutputPath>\UpdateHealth_<HOSTNAME>_<yyyyMMdd-HHmmss>\ plus a .zip of it,
    so you can point several PCs at the same folder. Default: the folder this script is in
    (handy on a USB stick), falling back to %TEMP% if that location is read-only.
.PARAMETER Days
    Days of event logs, CCM logs and install history to collect. Default 30.
.PARAMETER ScanCabPath
    Path to wsusscn2.cab (Microsoft's offline scan catalog). Runs a real offline WUA scan for
    missing security updates. Download the cab on an online PC first. Takes 5-20 minutes.
.PARAMETER OnlineScan
    Run a WUA scan against the device's configured update source (normally your SUP).
    Only useful when the device can reach the SUP.
.PARAMETER RunDismCheck
    Run DISM /CheckHealth (read-only, fast) to detect component store corruption.
.PARAMETER IncludeWindowsUpdateLog
    Convert Windows Update ETL traces into WindowsUpdate.log (can take several minutes).
.PARAMETER SkipRawLogs
    Do not copy raw CCM/CBS/DISM log files into the bundle (parsed results are still included).
.PARAMETER SkipConnectivityTests
    Skip DNS/TCP/HTTP tests to the management point and SUP.
.PARAMETER NoZip
    Do not create a .zip of the bundle.
.PARAMETER SkipProbe
    Don't force an SCCM check-in. By default, when the SCCM client is installed and the script is
    elevated, the collector triggers Machine Policy Retrieval, Software Updates Scan, Software
    Updates Deployment Evaluation, Application Deployment Evaluation and Discovery (heartbeat),
    re-sends update compliance state, then watches the client logs for up to -ProbeMinutes to see
    whether the client can get policy, scan against the SUP and evaluate deployments right now.
    The result (succeeded / failed with error / no result) is part of the analysis.
.PARAMETER SkipDotNetScan
    Don't look for .NET dependencies. By default the collector finds every framework-dependent .NET
    app (its *.runtimeconfig.json says which runtime it needs) in Program Files, ProgramData,
    inetpub and IIS site folders, Windows service and scheduled-task folders, per-user Programs and
    .NET global tools, plus -DotNetScanPath. It also records .NET processes running right now, the
    installer's dependency records (e.g. Visual Studio depending on a runtime), the uninstall
    commands, and apps still configured for .NET Framework 2.0/3.5. The analyzer uses this to say
    which .NET runtimes/SDKs can be removed without breaking anything.
.PARAMETER DotNetScanPath
    Extra folders to search for .NET apps, e.g. -DotNetScanPath D:\Apps, E:\Services
.PARAMETER DotNetScanAllDrives
    Also search every fixed drive (slower; bounded by -DotNetScanSeconds). Use on app servers where
    software lives outside Program Files.
.PARAMETER DotNetScanSeconds
    Time limit for the .NET app search (default 240). The report says if the limit was reached.
.PARAMETER ProbeMinutes
    How long to watch the forced check-in (1-30, default 5). It stops early once the scan has
    finished and the deployment evaluation has had time to run.

.EXAMPLE
    .\Collector\Invoke-UpdateHealthCollector.ps1

    Defaults: last 30 days. Writes UpdateHealth_<PC>_<timestamp>\ and a .zip of it next to this
    script (e.g. on the USB drive), or to %TEMP% if that folder is read-only. Bring the .zip back
    to the admin PC and run:
        .\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath <that zip> -SiteServer <primary site server>

.EXAMPLE
    .\Collector\Invoke-UpdateHealthCollector.ps1 -Days 60 -RunDismCheck

    60 days of history plus a read-only component store health check.

.EXAMPLE
    .\Collector\Invoke-UpdateHealthCollector.ps1 -DotNetScanPath D:\Apps, D:\Services

    Also searches D:\Apps and D:\Services for .NET apps, so their runtimes are not reported as
    removable. Use -DotNetScanAllDrives to search every fixed drive.

.EXAMPLE
    .\Collector\Invoke-UpdateHealthCollector.ps1 -ScanCabPath E:\wsusscn2.cab

    Fully offline scan for missing security updates. Download wsusscn2.cab from Microsoft on an
    online PC first and copy it alongside the kit.

.EXAMPLE
    .\Collector\Invoke-UpdateHealthCollector.ps1 -OutputPath \\fileserver\it\UpdateHealth

    Writes \\fileserver\it\UpdateHealth\UpdateHealth_<HOSTNAME>_<timestamp>.zip. Run it on several PCs
    with the same -OutputPath, then analyze them all at once:
        .\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath \\fileserver\it\UpdateHealth -SiteServer CM01

.NOTES
    UpdateHealthKit 1.0.0. Requires Windows PowerShell 5.1. Read-only: it changes nothing on
    the PC except: triggering the SCCM client's own check-in actions (same as the buttons on the
    Configuration Manager control panel applet's Actions tab; skip with -SkipProbe), and
    temporarily registering (then removing) the offline scan service when -ScanCabPath is used.
#>
[CmdletBinding()]
param(
    [string]$OutputPath,
    [ValidateRange(1, 365)][int]$Days = 30,
    [string]$ScanCabPath,
    [switch]$OnlineScan,
    [switch]$RunDismCheck,
    [switch]$IncludeWindowsUpdateLog,
    [switch]$SkipRawLogs,
    [switch]$SkipConnectivityTests,
    [switch]$NoZip,
    [switch]$SkipProbe,
    [ValidateRange(1, 30)][int]$ProbeMinutes = 5,
    [switch]$SkipDotNetScan,
    [string[]]$DotNetScanPath,
    [switch]$DotNetScanAllDrives,
    [ValidateRange(30, 3600)][int]$DotNetScanSeconds = 240
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'
$CollectorVersion      = '1.0.0'
$script:SectionErrors  = New-Object System.Collections.ArrayList
$Now                   = Get-Date
$WindowStart           = $Now.AddDays(-$Days)
$ComputerName          = $env:COMPUTERNAME
$Invariant             = [System.Globalization.CultureInfo]::InvariantCulture
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

#region Helpers ---------------------------------------------------------------------------

function Write-Step {
    param([string]$Message)
    Write-Host ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $Message) -ForegroundColor Cyan
}

function Add-SectionError {
    param([string]$Section, $ErrorObject)
    $msg = $ErrorObject
    if ($ErrorObject -is [System.Management.Automation.ErrorRecord]) { $msg = $ErrorObject.Exception.Message }
    elseif ($ErrorObject -is [System.Exception]) { $msg = $ErrorObject.Message }
    [void]$script:SectionErrors.Add([ordered]@{ Section = $Section; Error = [string]$msg })
    Write-Warning ("{0}: {1}" -f $Section, $msg)
}

function ConvertTo-IsoDate {
    param($Value, [switch]$AssumeUtc)
    if ($null -eq $Value) { return $null }
    try {
        $d = $null
        if ($Value -is [datetime]) { $d = $Value }
        elseif ($Value -is [string] -and $Value -match '^\d{14}\.\d{6}[+-]\d{3}$') {
            $d = [System.Management.ManagementDateTimeConverter]::ToDateTime($Value)
        }
        else { $d = [datetime]$Value }
        if ($AssumeUtc -and $d.Kind -ne [DateTimeKind]::Local) {
            $d = [DateTime]::SpecifyKind($d, [DateTimeKind]::Utc)
        }
        if ($d.Kind -eq [DateTimeKind]::Utc) { $d = $d.ToLocalTime() }
        if ($d.Year -lt 1980) { return $null }
        return $d.ToString('yyyy-MM-ddTHH:mm:sszzz', $Invariant)
    }
    catch { return $null }
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name }
    catch { return $null }
}

function Get-RegValues {
    # Returns every value under a key as an ordered hashtable (or $null if the key is missing).
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $result = [ordered]@{}
    try {
        $key = Get-Item -LiteralPath $Path -ErrorAction Stop
        foreach ($name in $key.GetValueNames()) {
            $v = $key.GetValue($name)
            if ($v -is [byte[]]) { $v = [BitConverter]::ToString($v) }
            elseif ($v -is [string[]]) { $v = ($v -join '; ') }
            $label = $name
            if ($name -eq '') { $label = '(Default)' }
            $result[$label] = $v
        }
    }
    catch { }
    return $result
}

function ConvertFrom-CimToHash {
    # Flattens a CIM instance into an ordered hashtable that serialises cleanly to JSON.
    param($Instance, [string[]]$Include)
    if ($null -eq $Instance) { return $null }
    $h = [ordered]@{}
    foreach ($p in $Instance.CimInstanceProperties) {
        if ($Include -and ($Include -notcontains $p.Name)) { continue }
        $v = $p.Value
        if ($v -is [datetime]) { $v = ConvertTo-IsoDate $v }
        elseif ($v -is [Microsoft.Management.Infrastructure.CimInstance]) { $v = [string]$v }
        elseif ($v -is [System.Array] -and -not ($v -is [byte[]])) {
            $parts = foreach ($x in $v) {
                if ($x -is [Microsoft.Management.Infrastructure.CimInstance]) { [string]$x } else { [string]$x }
            }
            $v = ($parts -join '; ')
        }
        elseif ($v -is [byte[]]) { $v = [BitConverter]::ToString($v) }
        $h[$p.Name] = $v
    }
    return $h
}

function Get-CimSafe {
    param([string]$Namespace = 'root\cimv2', [string]$ClassName, [string]$Filter, [string]$Section)
    try {
        $p = @{ Namespace = $Namespace; ClassName = $ClassName; ErrorAction = 'Stop' }
        if ($Filter) { $p.Filter = $Filter }
        return @(Get-CimInstance @p)
    }
    catch {
        if ($Section) { Add-SectionError $Section ("{0}:{1} - {2}" -f $Namespace, $ClassName, $_.Exception.Message) }
        return @()
    }
}

function Format-HResult {
    param($Value)
    if ($null -eq $Value) { return $null }
    try { return ('0x{0:X8}' -f (([int64]$Value) -band [int64]4294967295)) } catch { return [string]$Value }
}

function Test-TcpPort {
    param([string]$HostName, [int]$Port, [int]$TimeoutMs = 3000)
    $r = [ordered]@{ Host = $HostName; Port = $Port; DnsOk = $false; Addresses = $null; TcpOk = $false; Error = $null }
    try {
        $addrs = [System.Net.Dns]::GetHostAddresses($HostName)
        $r.DnsOk = $true
        $r.Addresses = (@($addrs | ForEach-Object { $_.IPAddressToString }) -join ', ')
    }
    catch {
        $ex = $_.Exception; if ($ex.InnerException) { $ex = $ex.InnerException }
        $r.Error = 'DNS: ' + $ex.Message
        return $r
    }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($HostName, $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs)) { $client.EndConnect($iar); $r.TcpOk = $true }
        else { $r.Error = "TCP: no response within $TimeoutMs ms" }
    }
    catch {
        $ex = $_.Exception; if ($ex.InnerException) { $ex = $ex.InnerException }
        $r.Error = 'TCP: ' + $ex.Message
    }
    finally { $client.Close() }
    return $r
}

function Test-HttpUrl {
    param([string]$Url, [int]$TimeoutSec = 8)
    try {
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.Timeout = $TimeoutSec * 1000
        $req.UseDefaultCredentials = $true
        $req.Method = 'GET'
        $resp = $req.GetResponse()
        $code = [int]$resp.StatusCode
        $resp.Close()
        return "HTTP $code"
    }
    catch {
        $ex = $_.Exception; if ($ex.InnerException) { $ex = $ex.InnerException }
        if ($ex -is [System.Net.WebException] -and $ex.Response) { return 'HTTP ' + [int]$ex.Response.StatusCode }
        return 'ERR ' + $ex.Message
    }
}

function Read-SharedText {
    # Reads a file another process (CcmExec, TrustedInstaller) still has open for writing.
    param([string]$Path)
    $fs = $null; $sr = $null
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
            ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        $sr = New-Object System.IO.StreamReader($fs)
        return $sr.ReadToEnd()
    }
    catch { return $null }
    finally { if ($sr) { $sr.Close() } elseif ($fs) { $fs.Close() } }
}

function Read-SharedTextFrom {
    # Reads a shared log file from a byte offset (used to read only what was written after a point in time).
    param([string]$Path, [long]$Offset)
    $fs = $null; $sr = $null
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
            ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        if ($Offset -gt 0 -and $Offset -le $fs.Length) { [void]$fs.Seek($Offset, [System.IO.SeekOrigin]::Begin) }
        $sr = New-Object System.IO.StreamReader($fs)
        return $sr.ReadToEnd()
    }
    catch { return $null }
    finally { if ($sr) { $sr.Close() } elseif ($fs) { $fs.Close() } }
}

function ConvertFrom-CMLogText {
    param([string]$Text, [string]$Log)
    $list = New-Object System.Collections.Generic.List[object]
    if (-not $Text) { return ,$list }
    foreach ($m in $CMLogRegex.Matches($Text)) {
        $dt = [datetime]::MinValue
        $stamp = $m.Groups['date'].Value + ' ' + $m.Groups['time'].Value
        if (-not [datetime]::TryParseExact($stamp, 'M-d-yyyy H:mm:ss', $Invariant, [System.Globalization.DateTimeStyles]::None, [ref]$dt)) { continue }
        $list.Add([pscustomobject]@{ Log = $Log; Time = $dt; Component = $m.Groups['comp'].Value; Type = [int]$m.Groups['type'].Value; Message = $m.Groups['msg'].Value.Trim() })
    }
    return ,$list
}

$CMLogRegex = New-Object System.Text.RegularExpressions.Regex(
    '<!\[LOG\[(?<msg>[\s\S]*?)\]LOG\]!><time="(?<time>\d{1,2}:\d{2}:\d{2})[^"]*" date="(?<date>\d{1,2}-\d{1,2}-\d{4})" component="(?<comp>[^"]*)" context="[^"]*" type="(?<type>\d)"',
    [System.Text.RegularExpressions.RegexOptions]::Compiled)

function Read-CMLog {
    # Parses a CMTrace-format log into a list of entries.
    param([string]$Path)
    $list = New-Object System.Collections.Generic.List[object]
    $text = Read-SharedText $Path
    if (-not $text) { return ,$list }
    foreach ($m in $CMLogRegex.Matches($text)) {
        $dt = [datetime]::MinValue
        $stamp = $m.Groups['date'].Value + ' ' + $m.Groups['time'].Value
        if (-not [datetime]::TryParseExact($stamp, 'M-d-yyyy H:mm:ss', $Invariant,
                [System.Globalization.DateTimeStyles]::None, [ref]$dt)) { continue }
        $list.Add([pscustomobject]@{
                Time      = $dt
                Component = $m.Groups['comp'].Value
                Type      = [int]$m.Groups['type'].Value
                Message   = $m.Groups['msg'].Value.Trim()
            })
    }
    return ,$list
}

function Get-FriendlyNetFramework {
    param([int]$Release)
    if ($Release -ge 533320) { return '4.8.1' }
    if ($Release -ge 528040) { return '4.8' }
    if ($Release -ge 461808) { return '4.7.2' }
    if ($Release -ge 461308) { return '4.7.1' }
    if ($Release -ge 460798) { return '4.7' }
    if ($Release -ge 394802) { return '4.6.2' }
    if ($Release -ge 394254) { return '4.6.1' }
    if ($Release -ge 393295) { return '4.6' }
    if ($Release -ge 379893) { return '4.5.2' }
    if ($Release -ge 378675) { return '4.5.1' }
    if ($Release -ge 378389) { return '4.5' }
    return $null
}

#endregion

#region Output folder ---------------------------------------------------------------------

# The bundle is always named after this host so bundles from many PCs can share one folder:
#   <OutputPath or script folder>\UpdateHealth_<HOSTNAME>_<yyyyMMdd-HHmmss>\  (+ .zip)
$BundleName = 'UpdateHealth_{0}_{1}' -f $ComputerName, $Now.ToString('yyyyMMdd-HHmmss')
$base = $OutputPath
if (-not $base) { $base = $PSScriptRoot }
if (-not $base) { $base = (Get-Location).Path }
$OutputPath = Join-Path $base $BundleName
try {
    New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop | Out-Null
    $probe = Join-Path $OutputPath '.write-test'
    Set-Content -LiteralPath $probe -Value 'x' -ErrorAction Stop
    Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
}
catch {
    $fallback = Join-Path $env:TEMP $BundleName
    Write-Warning "Cannot write to $OutputPath ($($_.Exception.Message)). Using $fallback instead."
    $OutputPath = $fallback
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}
$OutputPath = (Resolve-Path -LiteralPath $OutputPath).ProviderPath
$LogCopyDir = Join-Path $OutputPath 'Logs'
New-Item -ItemType Directory -Path $LogCopyDir -Force | Out-Null

try { Start-Transcript -Path (Join-Path $OutputPath 'collector-transcript.txt') -Force | Out-Null } catch { }

Write-Host ''
Write-Host "UpdateHealthKit collector $CollectorVersion on $ComputerName" -ForegroundColor Green
Write-Host "Output: $OutputPath"
if (-not $IsAdmin) {
    Write-Warning 'Not running elevated. SCCM, event log and Windows Update data will be incomplete. Re-run as Administrator.'
}
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Warning 'Running in 32-bit PowerShell on a 64-bit OS. Use 64-bit PowerShell for accurate registry and .NET data.'
}

#endregion

#region System ----------------------------------------------------------------------------

Write-Step 'System information'
$System = [ordered]@{ ComputerName = $ComputerName }
try {
    $os   = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $cs   = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $bios = @(Get-CimSafe -ClassName Win32_BIOS)[0]
    $cpu  = @(Get-CimSafe -ClassName Win32_Processor)[0]
    $cvp  = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue

    $buildNum = 0; [void][int]::TryParse([string]$cvp.CurrentBuildNumber, [ref]$buildNum)
    if ($buildNum -eq 0) { [void][int]::TryParse([string]$os.BuildNumber, [ref]$buildNum) }
    $ubr = 0; if ($null -ne $cvp.UBR) { $ubr = [int]$cvp.UBR }

    $nativeArch = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' 'PROCESSOR_ARCHITECTURE'
    if (-not $nativeArch) { $nativeArch = $env:PROCESSOR_ARCHITECTURE }
    switch -Regex ([string]$nativeArch) {
        'ARM64' { $updateArch = 'arm64'; break }
        'AMD64' { $updateArch = 'x64'; break }
        'x86'   { $updateArch = 'x86'; break }
        default { $updateArch = [string]$nativeArch }
    }

    $sysDrive = $env:SystemDrive
    $disk = @(Get-CimSafe -ClassName Win32_LogicalDisk -Filter "DeviceID='$sysDrive'")[0]

    $fqdn = $ComputerName
    try {
        $ipg = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
        if ($ipg.DomainName) { $fqdn = '{0}.{1}' -f $ipg.HostName, $ipg.DomainName }
    }
    catch { }
    if ($cs.PartOfDomain -and $fqdn -notlike '*.*') { $fqdn = "$ComputerName.$($cs.Domain)" }

    $System.Fqdn                  = $fqdn
    $System.Domain                = $cs.Domain
    $System.PartOfDomain          = [bool]$cs.PartOfDomain
    $System.Manufacturer          = $cs.Manufacturer
    $System.Model                 = $cs.Model
    $System.SerialNumber          = $(if ($bios) { $bios.SerialNumber } else { $null })
    $System.BiosVersion           = $(if ($bios) { $bios.SMBIOSBIOSVersion } else { $null })
    $System.OSCaption             = $os.Caption
    $System.EditionID             = $cvp.EditionID
    $System.InstallationType      = $cvp.InstallationType
    $System.DisplayVersion        = $cvp.DisplayVersion
    $System.ReleaseId             = $cvp.ReleaseId
    $System.CurrentBuild          = $buildNum
    $System.UBR                   = $ubr
    $System.FullBuild             = "$buildNum.$ubr"
    $System.OSVersion             = $os.Version
    $System.OSArchitecture        = $os.OSArchitecture
    $System.ProcessorArchitecture = [string]$nativeArch
    $System.UpdateArch            = $updateArch
    $System.CpuName               = $(if ($cpu) { ([string]$cpu.Name).Trim() } else { $null })
    $System.MemoryGB              = [math]::Round(($cs.TotalPhysicalMemory / 1GB), 1)
    $System.InstallDate           = ConvertTo-IsoDate $os.InstallDate
    $System.LastBootTime          = ConvertTo-IsoDate $os.LastBootUpTime
    $System.UptimeDays            = [math]::Round((($Now - $os.LastBootUpTime).TotalDays), 1)
    $System.SystemDrive           = $sysDrive
    $System.SystemDriveFreeGB     = $(if ($disk) { [math]::Round($disk.FreeSpace / 1GB, 1) } else { $null })
    $System.SystemDriveSizeGB     = $(if ($disk) { [math]::Round($disk.Size / 1GB, 1) } else { $null })
    $System.TimeZone              = [System.TimeZoneInfo]::Local.Id
    $System.Language              = (Get-Culture).Name
}
catch { Add-SectionError 'System' $_ }

# Pending reboot
$Pending = [ordered]@{}
$reasons = New-Object System.Collections.ArrayList
$Pending.CBS = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$Pending.WindowsUpdate = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$pfro = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'PendingFileRenameOperations'
$Pending.PendingFileRename = [bool]$pfro
$activeName  = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' 'ComputerName'
$pendingName = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' 'ComputerName'
$Pending.ComputerRename = ($activeName -and $pendingName -and ($activeName -ne $pendingName))
$Pending.CcmClient = $null
$Pending.CcmHardReboot = $null
try {
    $rb = Invoke-CimMethod -Namespace 'root\ccm\ClientSDK' -ClassName 'CCM_ClientUtilities' -MethodName 'DetermineIfRebootPending' -ErrorAction Stop
    $Pending.CcmClient = [bool]$rb.RebootPending
    $Pending.CcmHardReboot = [bool]$rb.IsHardRebootPending
}
catch { }
foreach ($k in @('CBS', 'WindowsUpdate', 'PendingFileRename', 'ComputerRename', 'CcmClient')) {
    if ($Pending[$k] -eq $true) { [void]$reasons.Add($k) }
}
$Pending.Any = ($reasons.Count -gt 0)
$Pending.Reasons = @($reasons)

# Time sync
$TimeSync = [ordered]@{ Source = $null; Raw = $null }
try {
    $w32 = @(& w32tm.exe /query /status 2>&1 | ForEach-Object { [string]$_ })
    $TimeSync.Raw = ($w32 -join "`n")
    $srcLine = $w32 | Where-Object { $_ -match '^\s*Source\s*:' } | Select-Object -First 1
    if ($srcLine) { $TimeSync.Source = ($srcLine -replace '^\s*Source\s*:\s*', '').Trim() }
}
catch { Add-SectionError 'TimeSync' $_ }

# Secure Boot (2026 certificate rollout status is useful when updates fail on boot components)
$SecureBoot = [ordered]@{ Enabled = $null; State = $null; Servicing = $null }
try { $SecureBoot.Enabled = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $SecureBoot.Enabled = $null }
$SecureBoot.State     = Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State'
$SecureBoot.Servicing = Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing'
$sbRoot = Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot'
if ($sbRoot) { $SecureBoot.Root = $sbRoot }

#endregion

#region Network ---------------------------------------------------------------------------

Write-Step 'Network configuration'
$Network = [ordered]@{ Adapters = @(); WinHttpProxy = $null; UserProxy = $null; Connectivity = @() }
try {
    $Network.Adapters = @(Get-CimSafe -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -Section 'Network' | ForEach-Object {
            [ordered]@{
                Description = $_.Description
                IPAddress   = (@($_.IPAddress) -join ', ')
                Gateway     = (@($_.DefaultIPGateway) -join ', ')
                DnsServers  = (@($_.DNSServerSearchOrder) -join ', ')
                DnsDomain   = $_.DNSDomain
                DHCP        = [bool]$_.DHCPEnabled
            }
        })
    $Network.WinHttpProxy = (@(& netsh.exe winhttp show proxy 2>&1 | ForEach-Object { [string]$_ }) -join "`n").Trim()
    $Network.UserProxy = Get-RegValues 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    if ($Network.UserProxy) {
        $keep = [ordered]@{}
        foreach ($n in @('ProxyEnable', 'ProxyServer', 'ProxyOverride', 'AutoConfigURL', 'AutoDetect')) {
            if ($Network.UserProxy.Contains($n)) { $keep[$n] = $Network.UserProxy[$n] }
        }
        $Network.UserProxy = $keep
    }
}
catch { Add-SectionError 'Network' $_ }

#endregion

#region .NET ------------------------------------------------------------------------------

Write-Step '.NET Framework and .NET runtimes/SDKs'
$DotNet = [ordered]@{ Framework = $null; Installs = @() }
try {
    $ndp = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP'
    $release = Get-RegValue "$ndp\v4\Full" 'Release'
    $fw = [ordered]@{
        Release         = $(if ($null -ne $release) { [int]$release } else { $null })
        Version         = Get-RegValue "$ndp\v4\Full" 'Version'
        FriendlyVersion = $(if ($null -ne $release) { Get-FriendlyNetFramework ([int]$release) } else { $null })
        Net35Installed  = ((Get-RegValue "$ndp\v3.5" 'Install') -eq 1)
        Legacy          = @()
    }
    if (Test-Path -LiteralPath $ndp) {
        $fw.Legacy = @(Get-ChildItem -LiteralPath $ndp -ErrorAction SilentlyContinue |
                Where-Object { $_.PSChildName -match '^v[123]' } | ForEach-Object {
                    [ordered]@{ Key = $_.PSChildName; Version = (Get-RegValue $_.PSPath 'Version'); Install = (Get-RegValue $_.PSPath 'Install') }
                })
    }
    $DotNet.Framework = $fw

    $installs = New-Object System.Collections.ArrayList
    $pf64 = $env:ProgramW6432; if (-not $pf64) { $pf64 = $env:ProgramFiles }
    $pf86 = ${env:ProgramFiles(x86)}
    $nativeLabel = $System.UpdateArch
    $roots = New-Object System.Collections.ArrayList
    [void]$roots.Add(@{ Path = (Join-Path $pf64 'dotnet'); Arch = $nativeLabel })
    [void]$roots.Add(@{ Path = (Join-Path $pf64 'dotnet\x64'); Arch = 'x64' })
    if ($pf86) { [void]$roots.Add(@{ Path = (Join-Path $pf86 'dotnet'); Arch = 'x86' }) }
    if ($env:DOTNET_ROOT) { [void]$roots.Add(@{ Path = $env:DOTNET_ROOT; Arch = 'DOTNET_ROOT' }) }
    $kindMap = @{
        'Microsoft.NETCore.App'        = 'Runtime'
        'Microsoft.AspNetCore.App'     = 'AspNetCore'
        'Microsoft.WindowsDesktop.App' = 'WindowsDesktop'
    }
    $seenRoots = @{}
    foreach ($r in $roots) {
        if (-not (Test-Path -LiteralPath $r.Path)) { continue }
        $full = (Resolve-Path -LiteralPath $r.Path).ProviderPath.TrimEnd('\')
        if ($seenRoots.ContainsKey($full)) { continue }
        $seenRoots[$full] = $true
        $shared = Join-Path $full 'shared'
        if (Test-Path -LiteralPath $shared) {
            foreach ($fwDir in Get-ChildItem -LiteralPath $shared -Directory -ErrorAction SilentlyContinue) {
                $kind = $kindMap[$fwDir.Name]; if (-not $kind) { $kind = $fwDir.Name }
                foreach ($vDir in Get-ChildItem -LiteralPath $fwDir.FullName -Directory -ErrorAction SilentlyContinue) {
                    if ($vDir.Name -notmatch '^\d+\.\d+\.\d+') { continue }
                    [void]$installs.Add([ordered]@{ Kind = $kind; Name = $fwDir.Name; Version = $vDir.Name; Architecture = $r.Arch; Path = $vDir.FullName })
                }
            }
        }
        $sdkDir = Join-Path $full 'sdk'
        if (Test-Path -LiteralPath $sdkDir) {
            foreach ($vDir in Get-ChildItem -LiteralPath $sdkDir -Directory -ErrorAction SilentlyContinue) {
                if ($vDir.Name -notmatch '^\d+\.\d+\.\d+') { continue }
                [void]$installs.Add([ordered]@{ Kind = 'SDK'; Name = 'Microsoft.NET.Sdk'; Version = $vDir.Name; Architecture = $r.Arch; Path = $vDir.FullName })
            }
        }
    }
    $DotNet.Installs = @($installs)
}
catch { Add-SectionError 'DotNet' $_ }

#endregion

#region .NET dependencies -----------------------------------------------------------------
# Which apps need which .NET runtime, so the analyzer can tell what is safe to remove.

function Get-ExePathFromCommand([string]$Command) {
    # Extracts the executable (and, for "dotnet.exe app.dll", the dll) from a service/task command line.
    if (-not $Command) { return $null }
    $cmd = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    $exe = $null; $rest = ''
    if ($cmd.StartsWith('"')) { $end = $cmd.IndexOf('"', 1); if ($end -gt 1) { $exe = $cmd.Substring(1, $end - 1); $rest = $cmd.Substring($end + 1) } }
    else { $m = [regex]::Match($cmd, '^(.+?\.(exe|dll))(\s|$)', 'IgnoreCase'); if ($m.Success) { $exe = $m.Groups[1].Value; $rest = $cmd.Substring($m.Length) } }
    $dll = $null
    if ($exe -and (Split-Path $exe -Leaf) -match '^dotnet(\.exe)?$') {
        $m2 = [regex]::Match($rest, '"?([^"]+?\.dll)"?(\s|$)', 'IgnoreCase')
        if ($m2.Success) { $dll = [Environment]::ExpandEnvironmentVariables($m2.Groups[1].Value) }
    }
    return [pscustomobject]@{ Exe = $exe; Dll = $dll }
}

function Get-PeArch([string]$Path) {
    # Reads the machine type from an .exe's PE header (x86 / x64 / arm64).
    try {
        $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        try {
            $br = New-Object System.IO.BinaryReader($fs)
            if ($br.ReadUInt16() -ne 0x5A4D) { return $null }
            $fs.Position = 0x3C; $pe = $br.ReadInt32()
            $fs.Position = $pe
            if ($br.ReadUInt32() -ne 0x4550) { return $null }
            switch ($br.ReadUInt16()) { 0x14c { return 'x86' } 0x8664 { return 'x64' } 0xAA64 { return 'arm64' } default { return $null } }
        }
        finally { $fs.Dispose() }
    }
    catch { return $null }
}

function Read-RuntimeConfig([string]$Path) {
    try {
        $j = [System.IO.File]::ReadAllText($Path) | ConvertFrom-Json -ErrorAction Stop
        $ro = $j.runtimeOptions
        if (-not $ro) { return $null }
        $fws = New-Object System.Collections.ArrayList
        if ($ro.framework) { [void]$fws.Add($ro.framework) }
        foreach ($f in @($ro.frameworks)) { if ($f) { [void]$fws.Add($f) } }
        $rf = [string]$ro.rollForward
        if (-not $rf -and $null -ne $ro.rollForwardOnNoCandidateFx) { $rf = @('LatestPatch', 'Minor', 'Major')[[int]$ro.rollForwardOnNoCandidateFx] }
        $name = (Split-Path $Path -Leaf) -replace '\.runtimeconfig\.json$', ''
        $dir = Split-Path $Path -Parent
        return [ordered]@{
            App = $name; Path = $Path; Dir = $dir
            HasExe = (Test-Path -LiteralPath (Join-Path $dir "$name.exe"))
            Frameworks = @($fws | ForEach-Object { [ordered]@{ Name = [string]$_.name; Version = [string]$_.version } })
            RollForward = $rf
            SelfContained = (@($ro.includedFrameworks).Count -gt 0 -and $null -ne $ro.includedFrameworks)
            Tfm = [string]$ro.tfm
        }
    }
    catch { return $null }
}

$DotNetDeps = [ordered]@{ Ran = $false; SkippedReason = $null }
if ($SkipDotNetScan) { $DotNetDeps.SkippedReason = 'Skipped with -SkipDotNetScan' }
else {
    Write-Step ".NET dependencies (apps, services, IIS, scheduled tasks, running processes; up to $DotNetScanSeconds s)"
    $depWatch = [System.Diagnostics.Stopwatch]::StartNew()
    $DotNetDeps.Ran = $true
    $pf64 = $env:ProgramW6432; if (-not $pf64) { $pf64 = $env:ProgramFiles }
    $pf86 = ${env:ProgramFiles(x86)}
    $dotnetInstallRoots = @((Join-Path $pf64 'dotnet'), (Join-Path $pf64 'dotnet\x64')) + $(if ($pf86) { @(Join-Path $pf86 'dotnet') } else { @() })

    # Every installed program (key -> name) so installer dependents can be named
    $arpNames = @{}
    $uninst = New-Object System.Collections.ArrayList
    $devTools = New-Object System.Collections.ArrayList
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
        foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            $pr = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
            if (-not $pr -or -not $pr.DisplayName) { continue }
            $arpNames[$k.PSChildName] = [string]$pr.DisplayName
            $dn = [string]$pr.DisplayName
            if ($dn -match '^Microsoft (\.NET|ASP\.NET|Windows Desktop Runtime)|\.NET (Core )?(Runtime|SDK|Host)|Windows Server Hosting|Hosting Bundle') {
                [void]$uninst.Add([ordered]@{
                        DisplayName = $dn; DisplayVersion = [string]$pr.DisplayVersion; Publisher = [string]$pr.Publisher; InstallDate = [string]$pr.InstallDate
                        UninstallString = [string]$pr.UninstallString; QuietUninstallString = [string]$pr.QuietUninstallString
                        SystemComponent = $pr.SystemComponent; KeyName = $k.PSChildName; Wow64 = ($root -like '*WOW6432Node*')
                    })
            }
            if ($dn -match '^(Visual Studio|Microsoft Visual Studio) .*(20\d\d|Build Tools)|^Visual Studio Build Tools|^JetBrains Rider') {
                [void]$devTools.Add([ordered]@{ DisplayName = $dn; DisplayVersion = [string]$pr.DisplayVersion })
            }
        }
    }
    $DotNetDeps.UninstallEntries = @($uninst)
    $DotNetDeps.DevTools = @($devTools | Sort-Object { $_.DisplayName } -Unique)

    # Installer dependency records: products that installed (and rely on) a .NET runtime
    $instDeps = New-Object System.Collections.ArrayList
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Classes\Installer\Dependencies' -ErrorAction SilentlyContinue)) {
        if ($k.PSChildName -notmatch 'NetCore|NETCore|AspNetCore|WindowsDesktop|DotNet|dotnet|Hosting|SharedFramework|SharedHost') { continue }
        $depKey = Join-Path $k.PSPath 'Dependents'
        $ids = @(Get-ChildItem -LiteralPath $depKey -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
        if ($ids.Count -eq 0) { continue }
        $pr = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
        [void]$instDeps.Add([ordered]@{
                ProviderKey = $k.PSChildName; DisplayName = [string]$pr.DisplayName; Version = [string]$pr.Version
                Dependents = @($ids | ForEach-Object {
                        $nm = $arpNames[$_]
                        [ordered]@{ Id = $_; Name = $nm; IsDotNet = ([string]$nm -match '\.NET|ASP\.NET|Desktop Runtime|Hosting|dotnet') }
                    })
            })
    }
    $DotNetDeps.InstallerDependents = @($instDeps)

    # Where apps live: IIS sites, services, scheduled tasks
    $contextRoots = New-Object System.Collections.ArrayList   # @{ Path; Context }
    $appcmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
    $iis = New-Object System.Collections.ArrayList
    if (Test-Path -LiteralPath $appcmd) {
        try {
            [xml]$vx = (& $appcmd list vdir /xml 2>$null) -join "`n"
            foreach ($vd in @($vx.appcmd.VDIR)) {
                $pp = [Environment]::ExpandEnvironmentVariables([string]$vd.physicalPath)
                if (-not $pp) { continue }
                [void]$iis.Add([ordered]@{ Name = [string]$vd.'VDIR.NAME'; Path = $pp })
                [void]$contextRoots.Add(@{ Path = $pp; Context = 'IIS: ' + [string]$vd.'VDIR.NAME' })
            }
        }
        catch { Add-SectionError 'DotNetDeps.IIS' $_ }
        $DotNetDeps.AspNetCoreModule = (Test-Path -LiteralPath (Join-Path $env:windir 'System32\inetsrv\aspnetcorev2.dll'))
    }
    $DotNetDeps.IisPaths = @($iis)
    $extraDlls = New-Object System.Collections.ArrayList
    foreach ($svc in @(Get-CimSafe -ClassName Win32_Service)) {
        $cp = Get-ExePathFromCommand ([string]$svc.PathName)
        if (-not $cp -or -not $cp.Exe) { continue }
        $target = $(if ($cp.Dll) { $cp.Dll } else { $cp.Exe })
        $dir = Split-Path $target -Parent
        if (-not $dir -or $dir -like "$env:windir*") { continue }
        [void]$contextRoots.Add(@{ Path = $dir; Context = "Service: $($svc.Name) ($($svc.State))" })
        if ($cp.Dll) { [void]$extraDlls.Add($cp.Dll) }
    }
    try {
        foreach ($t in @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })) {
            foreach ($a in @($t.Actions)) {
                if (-not $a.Execute) { continue }
                $cp = Get-ExePathFromCommand (('"' + $a.Execute.Trim('"') + '" ') + [string]$a.Arguments)
                if (-not $cp -or -not $cp.Exe) { continue }
                $target = $(if ($cp.Dll) { $cp.Dll } else { $cp.Exe })
                $dir = Split-Path $target -Parent
                if (-not $dir -or $dir -like "$env:windir*") { continue }
                [void]$contextRoots.Add(@{ Path = $dir; Context = "Scheduled task: $($t.TaskPath)$($t.TaskName)" })
            }
        }
    }
    catch { }

    # Folders to search
    $scanRoots = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($pf64, $pf86, $env:ProgramData, (Join-Path $env:SystemDrive 'inetpub'))) { if ($r) { $scanRoots.Add($r) } }
    foreach ($u in @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue)) {
        foreach ($sub in @('AppData\Local\Programs', '.dotnet\tools')) { $scanRoots.Add((Join-Path $u.FullName $sub)) }
    }
    foreach ($c in $contextRoots) { $scanRoots.Add($c.Path) }
    foreach ($x in @($DotNetScanPath)) { if ($x) { $scanRoots.Add($x) } }
    if ($DotNetScanAllDrives) { foreach ($d in @(Get-CimSafe -ClassName Win32_LogicalDisk -Filter 'DriveType=3')) { $scanRoots.Add($d.DeviceID + '\') } }

    $skipNames = @('WindowsApps', 'WinSxS', '$Recycle.Bin', 'System Volume Information', 'node_modules', '.git', 'Package Cache',
        'Windows', 'Temp', 'INetCache', 'Microsoft\Windows', 'servicing', 'assembly')
    $deadline = (Get-Date).AddSeconds($DotNetScanSeconds)
    $found = New-Object System.Collections.Generic.List[string]
    $net2Configs = New-Object System.Collections.ArrayList
    $visited = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $dirCount = 0; $truncated = $false
    $stack = New-Object System.Collections.Generic.Stack[object]
    foreach ($r in ($scanRoots | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $r -PathType Container)) { continue }
        $stack.Push(@{ P = ((Resolve-Path -LiteralPath $r).ProviderPath.TrimEnd('\') + '\'); D = 0 })
    }
    while ($stack.Count -gt 0) {
        if ((Get-Date) -gt $deadline) { $truncated = $true; break }
        $item = $stack.Pop()
        $dirPath = $item.P.TrimEnd('\')
        if ($dirPath.Length -le 2) { $dirPath = $item.P }
        if (-not $visited.Add($dirPath)) { continue }
        $inDotnetRoot = $false
        foreach ($dr in $dotnetInstallRoots) { if ($dirPath.StartsWith($dr, [StringComparison]::OrdinalIgnoreCase)) { $inDotnetRoot = $true; break } }
        if ($inDotnetRoot) { continue }
        $dirCount++
        try {
            foreach ($f in [System.IO.Directory]::GetFiles($dirPath, '*.runtimeconfig.json')) { if ($f -notlike '*.runtimeconfig.dev.json') { $found.Add($f) } }
            foreach ($f in [System.IO.Directory]::GetFiles($dirPath, '*.exe.config')) {
                try {
                    if ((New-Object System.IO.FileInfo($f)).Length -gt 262144) { continue }
                    $t = [System.IO.File]::ReadAllText($f)
                    if ($t -match 'supportedRuntime\s+version\s*=\s*"v2\.0' -and $t -notmatch 'supportedRuntime\s+version\s*=\s*"v4\.') { [void]$net2Configs.Add($f) }
                }
                catch { }
            }
            if ($item.D -ge 9) { continue }
            foreach ($sd in [System.IO.Directory]::GetDirectories($dirPath)) {
                $leaf = [System.IO.Path]::GetFileName($sd)
                if ($skipNames -contains $leaf) { continue }
                try { if (([System.IO.File]::GetAttributes($sd) -band [System.IO.FileAttributes]::ReparsePoint)) { continue } } catch { continue }
                $stack.Push(@{ P = $sd; D = $item.D + 1 })
            }
        }
        catch { }
    }
    foreach ($dll in $extraDlls) {
        $rc = [System.IO.Path]::ChangeExtension($dll, $null).TrimEnd('.') + '.runtimeconfig.json'
        if (Test-Path -LiteralPath $rc) { $found.Add($rc) }
    }

    $apps = New-Object System.Collections.ArrayList
    $seenRc = @{}
    foreach ($rcPath in $found) {
        if ($seenRc.ContainsKey($rcPath)) { continue }
        $seenRc[$rcPath] = $true
        $rc = Read-RuntimeConfig $rcPath
        if (-not $rc) { continue }
        if ($rc.Frameworks.Count -eq 0 -and -not $rc.SelfContained) { continue }
        $ctx = @($contextRoots | Where-Object { $rc.Dir.StartsWith($_.Path.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { $_.Context } | Select-Object -Unique)
        $rc.Kind = 'App'
        $rc.Context = ($ctx -join '; ')
        # The app's own .exe (apphost) decides which runtime architecture it loads; a bare .dll runs
        # under whichever dotnet.exe starts it, normally the native one.
        $rc.Arch = $(if ($rc.HasExe) { Get-PeArch (Join-Path $rc.Dir "$($rc.App).exe") } else { $null })
        [void]$apps.Add($rc)
    }
    # Shared frameworks depend on Microsoft.NETCore.App; each SDK runs on a runtime
    foreach ($inst in @($DotNet.Installs)) {
        if (-not $inst.Path -or -not (Test-Path -LiteralPath $inst.Path)) { continue }
        $rcFile = Join-Path $inst.Path $(if ($inst.Kind -eq 'SDK') { 'dotnet.runtimeconfig.json' } else { "$($inst.Name).runtimeconfig.json" })
        if (Test-Path -LiteralPath $rcFile) {
            $rc = Read-RuntimeConfig $rcFile
            if (-not $rc) { continue }
            $rc.Kind = $(if ($inst.Kind -eq 'SDK') { 'SDK' } else { 'SharedFramework' })
            $rc.App = $(if ($inst.Kind -eq 'SDK') { ".NET SDK $($inst.Version)" } else { "$($inst.Name) $($inst.Version)" })
            $rc.Context = "$($inst.Kind) $($inst.Version) ($($inst.Architecture))"
            $rc.Arch = $inst.Architecture
            $rc.OwnerKind = $inst.Kind; $rc.OwnerVersion = $inst.Version
            [void]$apps.Add($rc)
        }
    }
    $DotNetDeps.Apps = @($apps)

    # .NET processes running right now (which runtime they actually loaded)
    $procs = New-Object System.Collections.ArrayList
    foreach ($pr in @(Get-Process -ErrorAction SilentlyContinue)) {
        $mods = $null
        try { $mods = $pr.Modules } catch { continue }
        $loaded = @($mods | Where-Object { $_.FileName -match '\\shared\\(Microsoft\.(NETCore|AspNetCore|WindowsDesktop)\.App)\\(\d+\.\d+\.\d+[^\\]*)\\' } |
                ForEach-Object { $null = $_.FileName -match '^(.*)\\shared\\(Microsoft\.(NETCore|AspNetCore|WindowsDesktop)\.App)\\(\d+\.\d+\.\d+[^\\]*)\\'; "$($Matches[1])|$($Matches[2])|$($Matches[4])" } | Select-Object -Unique)
        $selfContained = (-not $loaded.Count) -and (@($mods | Where-Object { $_.ModuleName -eq 'coreclr.dll' }).Count -gt 0)
        if ($loaded.Count -eq 0 -and -not $selfContained) { continue }
        $path = $null; try { $path = $pr.Path } catch { }
        foreach ($l in $loaded) {
            $bits = $l.Split('|')
            [void]$procs.Add([ordered]@{ Name = $pr.Name; Pid = $pr.Id; Path = $path; Root = $bits[0]; Framework = $bits[1]; Version = $bits[2]; SelfContained = $false })
        }
        if ($selfContained) { [void]$procs.Add([ordered]@{ Name = $pr.Name; Pid = $pr.Id; Path = $path; Root = $null; Framework = $null; Version = $null; SelfContained = $true }) }
    }
    $DotNetDeps.RunningProcesses = @($procs)
    $DotNetDeps.Net35Consumers = @($net2Configs | Select-Object -First 200)
    $DotNetDeps.Roots = @($scanRoots | Select-Object -Unique)
    $DotNetDeps.DirsScanned = $dirCount
    $DotNetDeps.Truncated = $truncated
    $DotNetDeps.Seconds = [int]$depWatch.Elapsed.TotalSeconds
    Write-Host ("    {0} .NET apps/frameworks found, {1} .NET processes running, {2} folders searched in {3}s{4}" -f $apps.Count, $procs.Count, $dirCount, $DotNetDeps.Seconds, $(if ($truncated) { ' (time limit reached)' } else { '' }))
}

#endregion

#region Windows Update --------------------------------------------------------------------

Write-Step 'Windows Update agent, policy and history'
$WU = [ordered]@{}
$ResultCodeMap = @{ 0 = 'NotStarted'; 1 = 'InProgress'; 2 = 'Succeeded'; 3 = 'SucceededWithErrors'; 4 = 'Failed'; 5 = 'Aborted' }
try {
    $wua = Join-Path $env:windir 'System32\wuaueng.dll'
    if (Test-Path -LiteralPath $wua) { $WU.AgentVersion = (Get-Item -LiteralPath $wua).VersionInfo.ProductVersion }

    $svcNames = @('wuauserv', 'BITS', 'CryptSvc', 'TrustedInstaller', 'UsoSvc', 'DoSvc', 'WaaSMedicSvc', 'msiserver', 'CcmExec', 'Winmgmt', 'AppIDSvc')
    $WU.Services = @(Get-CimSafe -ClassName Win32_Service -Section 'Services' | Where-Object { $svcNames -contains $_.Name } | ForEach-Object {
            [ordered]@{ Name = $_.Name; DisplayName = $_.DisplayName; State = $_.State; StartMode = $_.StartMode; StartName = $_.StartName }
        })

    $WU.Policy          = Get-RegValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $WU.PolicyAU        = Get-RegValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    $WU.MdmUpdatePolicy = Get-RegValues 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Update'
    $WU.UxSettings      = Get-RegValues 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
    $regPol = Join-Path $env:windir 'System32\GroupPolicy\Machine\Registry.pol'
    if (Test-Path -LiteralPath $regPol) {
        $rp = Get-Item -LiteralPath $regPol
        $header = $null
        try {
            $bytes = New-Object byte[] 4
            $fs = [System.IO.File]::Open($regPol, 'Open', 'Read', 'ReadWrite')
            [void]$fs.Read($bytes, 0, 4); $fs.Close()
            $header = [BitConverter]::ToString($bytes)
        }
        catch { }
        # A healthy Registry.pol starts with "PReg" (50-52-65-67). A corrupt file breaks SCCM's WUA policy.
        $WU.RegistryPol = [ordered]@{ SizeBytes = $rp.Length; LastWrite = ConvertTo-IsoDate $rp.LastWriteTime; Header = $header; HeaderOk = ($header -eq '50-52-65-67') }
    }
}
catch { Add-SectionError 'WindowsUpdate.Config' $_ }

try {
    $WU.HotFixes = @(Get-HotFix -ErrorAction Stop | ForEach-Object {
            [ordered]@{ HotFixID = $_.HotFixID; Description = $_.Description; InstalledOn = (ConvertTo-IsoDate $_.InstalledOn); InstalledBy = $_.InstalledBy }
        })
}
catch { Add-SectionError 'WindowsUpdate.HotFixes' $_ }

$session = $null
try { $session = New-Object -ComObject 'Microsoft.Update.Session' -ErrorAction Stop }
catch { Add-SectionError 'WindowsUpdate.COM' $_ }

if ($session) {
    try {
        $sm = New-Object -ComObject 'Microsoft.Update.ServiceManager'
        $WU.RegisteredServices = @(foreach ($s in $sm.Services) {
                [ordered]@{
                    Name = $s.Name; ServiceID = [string]$s.ServiceID; IsDefaultAUService = [bool]$s.IsDefaultAUService
                    IsManaged = [bool]$s.IsManaged; IsRegisteredWithAU = [bool]$s.IsRegisteredWithAU
                }
            })
    }
    catch { Add-SectionError 'WindowsUpdate.Services' $_ }

    try {
        $searcher = $session.CreateUpdateSearcher()
        $total = $searcher.GetTotalHistoryCount()
        $WU.HistoryTotal = $total
        $hist = New-Object System.Collections.ArrayList
        $take = [Math]::Min($total, 1000)
        if ($take -gt 0) {
            foreach ($e in $searcher.QueryHistory(0, $take)) {
                $title = [string]$e.Title
                $kb = $null
                if ($title -match 'KB(\d{6,8})') { $kb = 'KB' + $Matches[1] }
                $op = [string]$e.Operation
                if ($op -eq '1') { $op = 'Install' } elseif ($op -eq '2') { $op = 'Uninstall' }
                $res = $ResultCodeMap[[int]$e.ResultCode]
                $updId = $null
                try { $updId = [string]$e.UpdateIdentity.UpdateID } catch { }
                [void]$hist.Add([ordered]@{
                        Date                = ConvertTo-IsoDate $e.Date -AssumeUtc
                        Title               = $title
                        KB                  = $kb
                        Operation           = $op
                        Result              = $res
                        HResult             = Format-HResult $e.HResult
                        ClientApplicationID = [string]$e.ClientApplicationID
                        ServerSelection     = [int]$e.ServerSelection
                        ServiceID           = [string]$e.ServiceID
                        UpdateID            = $updId
                    })
            }
        }
        $WU.History = @($hist)
    }
    catch { Add-SectionError 'WindowsUpdate.History' $_ }
}

# Optional WUA scan (online against the SUP, or offline with wsusscn2.cab)
$Scan = [ordered]@{ Mode = $null; Ran = $false; Error = $null; ResultCode = $null; Started = $null; Finished = $null; Missing = @() }
if ($session -and ($ScanCabPath -or $OnlineScan)) {
    $svcMgr = $null; $offlineSvc = $null
    try {
        $searcher2 = $session.CreateUpdateSearcher()
        if ($ScanCabPath) {
            $Scan.Mode = 'OfflineCab'
            $cab = (Resolve-Path -LiteralPath $ScanCabPath -ErrorAction Stop).ProviderPath
            $Scan.CabFile = $cab
            $Scan.CabDate = ConvertTo-IsoDate (Get-Item -LiteralPath $cab).LastWriteTime
            Write-Step "Offline WUA scan using $cab (this can take 5-20 minutes)"
            $svcMgr = New-Object -ComObject 'Microsoft.Update.ServiceManager'
            $offlineSvc = $svcMgr.AddScanPackageService('UpdateHealthKit Offline Scan', $cab, 1)
            $searcher2.ServerSelection = 3
            $searcher2.ServiceID = [string]$offlineSvc.ServiceID
        }
        else {
            $Scan.Mode = 'Online'
            Write-Step 'Online WUA scan against the configured update source (can take several minutes)'
        }
        $Scan.Started = ConvertTo-IsoDate (Get-Date)
        $result = $searcher2.Search("IsInstalled=0 and Type='Software'")
        $Scan.Finished = ConvertTo-IsoDate (Get-Date)
        $Scan.ResultCode = $ResultCodeMap[[int]$result.ResultCode]
        $missing = New-Object System.Collections.ArrayList
        foreach ($u in $result.Updates) {
            $kbs = @(foreach ($k in $u.KBArticleIDs) { 'KB' + $k }) -join ', '
            $cats = @(foreach ($cat in $u.Categories) { $cat.Name }) -join ', '
            [void]$missing.Add([ordered]@{
                    Title                    = [string]$u.Title
                    KB                       = $kbs
                    Severity                 = [string]$u.MsrcSeverity
                    Categories               = $cats
                    IsDownloaded             = [bool]$u.IsDownloaded
                    LastDeploymentChangeTime = ConvertTo-IsoDate $u.LastDeploymentChangeTime
                    MaxDownloadSizeMB        = [math]::Round(([double]$u.MaxDownloadSize / 1MB), 1)
                })
        }
        $Scan.Missing = @($missing)
        $Scan.Ran = $true
    }
    catch {
        $Scan.Error = $_.Exception.Message
        if ($_.Exception.HResult) { $Scan.ErrorCode = Format-HResult $_.Exception.HResult }
        Add-SectionError 'WindowsUpdate.Scan' $_
    }
    finally {
        if ($offlineSvc -and $svcMgr) { try { $svcMgr.RemoveService([string]$offlineSvc.ServiceID) } catch { } }
    }
}
$WU.Scan = $Scan

try {
    $sd = Join-Path $env:windir 'SoftwareDistribution'
    $sum = (Get-ChildItem -LiteralPath $sd -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
    $WU.SoftwareDistributionSizeMB = [math]::Round(([double]$sum / 1MB), 0)
}
catch { }

$WU.Dism = [ordered]@{ Ran = $false; ExitCode = $null; Output = $null }
if ($RunDismCheck) {
    Write-Step 'DISM /CheckHealth'
    try {
        $out = @(& dism.exe /English /Online /Cleanup-Image /CheckHealth 2>&1 | ForEach-Object { [string]$_ })
        $WU.Dism.Ran = $true
        $WU.Dism.ExitCode = $LASTEXITCODE
        $WU.Dism.Output = ($out -join "`n").Trim()
    }
    catch { Add-SectionError 'DISM' $_ }
}

if ($IncludeWindowsUpdateLog) {
    Write-Step 'Converting Windows Update ETL logs (Get-WindowsUpdateLog)'
    try {
        $wuLog = Join-Path $LogCopyDir 'WindowsUpdate.log'
        Get-WindowsUpdateLog -LogPath $wuLog -ErrorAction Stop | Out-Null
        $WU.WindowsUpdateLogPath = 'Logs\WindowsUpdate.log'
    }
    catch { Add-SectionError 'WindowsUpdateLog' $_ }
}

#endregion

#region SCCM client -----------------------------------------------------------------------

Write-Step 'ConfigMgr (SCCM) client'
$Sccm = [ordered]@{ Installed = $false }
$ccmSvc = @(Get-CimSafe -ClassName Win32_Service -Filter "Name='CcmExec'")[0]
if ($ccmSvc) {
    $Sccm.Installed = $true
    $Sccm.ServiceState = $ccmSvc.State
    $Sccm.ServiceStartMode = $ccmSvc.StartMode
    $Sccm.ServicePath = $ccmSvc.PathName
}

if ($Sccm.Installed) {
    # Namespace health
    try {
        $smsClient = Get-CimInstance -Namespace 'root\ccm' -ClassName 'SMS_Client' -ErrorAction Stop
        $Sccm.NamespaceOk = $true
        $Sccm.ClientVersion = $smsClient.ClientVersion
    }
    catch {
        $Sccm.NamespaceOk = $false
        $Sccm.NamespaceError = $_.Exception.Message
        Add-SectionError 'Sccm.Namespace' $_
    }

    $ccmClient = @(Get-CimSafe -Namespace 'root\ccm' -ClassName 'CCM_Client' -Section 'Sccm.ClientId')[0]
    if ($ccmClient) { $Sccm.ClientId = $ccmClient.ClientId; $Sccm.PreviousClientId = $ccmClient.PreviousClientId }

    $Sccm.SiteCode = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\SMS\Mobile Client' 'AssignedSiteCode'
    if (-not $Sccm.SiteCode) {
        try { $Sccm.SiteCode = (New-Object -ComObject 'Microsoft.SMS.Client').GetAssignedSite() } catch { }
    }
    $Sccm.ProductVersionRegistry = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\SMS\Mobile Client' 'ProductVersion'

    $auth = @(Get-CimSafe -Namespace 'root\ccm' -ClassName 'SMS_Authority' -Section 'Sccm.Authority')[0]
    if ($auth) { $Sccm.ManagementPoint = $auth.CurrentManagementPoint; $Sccm.Authority = $auth.Name }
    $Sccm.MPCandidates = @(Get-CimSafe -Namespace 'root\ccm\LocationServices' -ClassName 'SMS_ActiveMPCandidate' | ForEach-Object {
            [ordered]@{ MP = $_.MP; Type = $_.Type; State = $_.State }
        })
    $Sccm.ClientCertificateInfo = Get-RegValues 'HKLM:\SOFTWARE\Microsoft\CCM\Security'
    $Sccm.HttpsState = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\CCM' 'HttpsState'

    # Software update source and client settings
    $src = @(Get-CimSafe -Namespace 'root\ccm\SoftwareUpdates\WUAHandler' -ClassName 'CCM_UpdateSource' -Section 'Sccm.UpdateSource')[0]
    if ($src) { $Sccm.UpdateSource = ConvertFrom-CimToHash $src }
    $sumCfg = @(Get-CimSafe -Namespace 'root\ccm\Policy\Machine\ActualConfig' -ClassName 'CCM_SoftwareUpdatesClientConfig' -Section 'Sccm.SumConfig')[0]
    if ($sumCfg) { $Sccm.SumConfig = ConvertFrom-CimToHash $sumCfg }

    # Cache
    $cacheCfg = @(Get-CimSafe -Namespace 'root\ccm\SoftMgmtAgent' -ClassName 'CacheConfig' -Section 'Sccm.Cache')[0]
    if ($cacheCfg) {
        $items = @(Get-CimSafe -Namespace 'root\ccm\SoftMgmtAgent' -ClassName 'CacheInfoEx')
        $usedKB = ($items | Measure-Object -Property ContentSize -Sum).Sum
        $Sccm.Cache = [ordered]@{
            Location = $cacheCfg.Location
            SizeMB   = $cacheCfg.Size
            UsedMB   = [math]::Round(([double]$usedKB / 1024), 0)
            Items    = $items.Count
        }
    }

    # What the client's own scan says (Installed / Missing for every update it evaluated)
    $Sccm.UpdateStatus = @(Get-CimSafe -Namespace 'root\ccm\SoftwareUpdates\UpdatesStore' -ClassName 'CCM_UpdateStatus' -Section 'Sccm.UpdateStatus' | ForEach-Object {
            ConvertFrom-CimToHash $_ -Include @('Article', 'Bulletin', 'Title', 'Status', 'UniqueId', 'ScanTime', 'ProductID', 'RevisionNumber')
        })

    # Software Center: deployed updates and their state
    $Sccm.SoftwareCenterUpdates = @(Get-CimSafe -Namespace 'root\ccm\ClientSDK' -ClassName 'CCM_SoftwareUpdate' -Section 'Sccm.SoftwareCenterUpdates' | ForEach-Object {
            ConvertFrom-CimToHash $_
        })

    # Software Center: applications (lazy properties need a per-instance Get)
    $apps = New-Object System.Collections.ArrayList
    foreach ($a in @(Get-CimSafe -Namespace 'root\ccm\ClientSDK' -ClassName 'CCM_Application' -Section 'Sccm.Applications' | Select-Object -First 300)) {
        $fullApp = $a
        try { $fullApp = Get-CimInstance -InputObject $a -ErrorAction Stop } catch { }
        [void]$apps.Add((ConvertFrom-CimToHash $fullApp -Include @('Name', 'FullName', 'Publisher', 'SoftwareVersion', 'InstallState',
                    'ApplicabilityState', 'EvaluationState', 'ErrorCode', 'LastInstallTime', 'LastEvalTime', 'ResolvedState',
                    'IsMachineTarget', 'Deadline', 'StartTime', 'PercentComplete', 'Id', 'Revision')))
    }
    $Sccm.Applications = @($apps)

    $Sccm.ServiceWindows = @(Get-CimSafe -Namespace 'root\ccm\ClientSDK' -ClassName 'CCM_ServiceWindow' -Section 'Sccm.ServiceWindows' | ForEach-Object {
            ConvertFrom-CimToHash $_
        })

    # CCMEval
    $evalPath = Join-Path $env:windir 'CCM\CcmEvalReport.xml'
    if (Test-Path -LiteralPath $evalPath) {
        try {
            [xml]$evalXml = Read-SharedText $evalPath
            $summaryNode = $evalXml.SelectSingleNode('//*[local-name()="Summary"]')
            $checks = @(foreach ($n in $evalXml.SelectNodes('//*[local-name()="HealthCheck"]')) {
                    [ordered]@{
                        Description = $n.GetAttribute('Description')
                        Result      = ([string]$n.InnerText).Trim()
                        ResultCode  = $n.GetAttribute('ResultCode')
                        ResultType  = $n.GetAttribute('ResultType')
                    }
                })
            $Sccm.CcmEval = [ordered]@{
                Summary        = $(if ($summaryNode) { ([string]$summaryNode.InnerText).Trim() } else { $null })
                EvaluationTime = $(if ($summaryNode) { $summaryNode.GetAttribute('EvaluationTime') } else { $null })
                FileTime       = ConvertTo-IsoDate (Get-Item -LiteralPath $evalPath).LastWriteTime
                Checks         = $checks
            }
        }
        catch { Add-SectionError 'Sccm.CcmEval' $_ }
    }
    $Sccm.CcmEvalRegistry = Get-RegValues 'HKLM:\SOFTWARE\Microsoft\CCM\CcmEval'

    # Co-management / Intune enrolment
    $co = [ordered]@{ IntuneEnrolled = $false; EnrollmentUPN = $null; CoManagementFlags = (Get-RegValue 'HKLM:\SOFTWARE\Microsoft\CCM' 'CoManagementFlags') }
    foreach ($en in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue)) {
        if ((Get-RegValue $en.PSPath 'ProviderID') -eq 'MS DM Server') {
            $co.IntuneEnrolled = $true
            $co.EnrollmentUPN = Get-RegValue $en.PSPath 'UPN'
        }
    }
    $Sccm.CoManagement = $co
}

# CCM log parsing (runs even if the service is missing, in case logs remain)
$ccmLogDir = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\CCM\Logging\@Global' 'LogDirectory'
if (-not $ccmLogDir) { $ccmLogDir = Join-Path $env:windir 'CCM\Logs' }
$Sccm.LogDirectory = $ccmLogDir

$CcmLogNames = @('WUAHandler', 'ScanAgent', 'UpdatesDeployment', 'UpdatesHandler', 'UpdatesStore', 'CAS',
    'ContentTransferManager', 'DataTransferService', 'LocationServices', 'ClientLocation', 'PolicyAgent',
    'PolicyEvaluator', 'CcmExec', 'CcmMessaging', 'ClientIDManagerStartup', 'CertificateMaintenance',
    'StateMessage', 'ServiceWindowManager', 'RebootCoordinator', 'AppEnforce', 'AppDiscovery', 'AppIntentEval',
    'CIAgent', 'CcmEval', 'CoManagementHandler', 'InventoryAgent', 'execmgr')

$IgnoreCase = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
$Signatures = @(
    @{ Id = 'SCAN_OK'; Severity = 'Info'; Title = 'Successful software update scan'; Logs = @('WUAHandler', 'ScanAgent')
        Pattern = 'Successfully completed scan|Scan completed successfully' }
    @{ Id = 'SCAN_FAILED'; Severity = 'High'; Title = 'Software update scan failures'; Logs = @('WUAHandler', 'ScanAgent')
        Pattern = 'Scan failed with error|Scan Failed with Error|OnSearchComplete - Failed to end search job|Failed to (start|complete) scan' }
    @{ Id = 'GPO_CONFLICT'; Severity = 'High'; Title = 'Group Policy is overriding the SCCM Windows Update source'; Logs = @('WUAHandler')
        Pattern = 'Group policy settings were overwritten by a higher authority' }
    @{ Id = 'WUA_SOURCE'; Severity = 'High'; Title = 'Client could not set the WSUS/SUP update source'; Logs = @('WUAHandler')
        Pattern = 'Failed to Add Update Source|Unable to read existing WUA Group Policy object|Failed to set WUA managed server policy|Failed to Add Update Source for WUAgent' }
    @{ Id = 'INSTALL_FAIL'; Severity = 'High'; Title = 'Update installation failures'; Logs = @('UpdatesHandler', 'UpdatesDeployment', 'WUAHandler')
        Pattern = 'Failed to install update|Installation job encountered some failures|failed to install|Job error \(0x[0-9a-f]+\)|Update \(.{0,120}\) failed' }
    @{ Id = 'NO_SERVICE_WINDOW'; Severity = 'Medium'; Title = 'Installs waiting on or blocked by maintenance windows'; Logs = @('UpdatesDeployment', 'ServiceWindowManager', 'UpdatesHandler')
        Pattern = 'No current service window|Not enough time left|service window.{0,40}(not available|insufficient)|Waiting for (a )?service window|No service windows? (is )?available' }
    @{ Id = 'CONTENT'; Severity = 'High'; Title = 'Content download or distribution point lookup problems'; Logs = @('CAS', 'ContentTransferManager', 'DataTransferService', 'LocationServices')
        Pattern = 'Content location request.{0,60}fail|Failed to get DP locations|No DP locations|returned 0 locations|Download failed|Failed to download|CTM job.{0,80}(failed|error)|DTS job.{0,80}(failed|error)' }
    @{ Id = 'MP_COMM'; Severity = 'High'; Title = 'Communication failures with the management point'; Logs = @('CcmMessaging', 'LocationServices', 'ClientLocation', 'PolicyAgent', 'StateMessage')
        Pattern = 'Failed to receive ccm message response|Post to http.{0,200}failed|Failed to send (http )?request|status code (40[0-9]|50[0-9])|MP .{0,40}(unreachable|not available)' }
    @{ Id = 'CERT'; Severity = 'High'; Title = 'Client certificate or PKI problems'; Logs = @('CertificateMaintenance', 'ClientIDManagerStartup', 'CcmMessaging', 'LocationServices')
        Pattern = 'Failed to (find|get|read|create|load|retrieve) .{0,60}certificate|certificate.{0,60}(expired|not valid|invalid|revoked)|0x87d00215|0x800b0109' }
    @{ Id = 'REGISTRATION'; Severity = 'High'; Title = 'Client registration or site assignment problems'; Logs = @('ClientIDManagerStartup', 'ClientLocation', 'LocationServices')
        Pattern = 'RegTask: Failed|Client is not (yet )?registered|registration .{0,30}(failed|rejected|pending)|Failed to get (the )?assigned site|Unable to find a valid site' }
    @{ Id = 'POLICY'; Severity = 'Medium'; Title = 'Machine policy download or evaluation errors'; Logs = @('PolicyAgent', 'PolicyEvaluator')
        Pattern = 'Failed to (download|apply|evaluate|compile) policy|Policy .{0,40}(failed|error)' }
    @{ Id = 'REBOOT'; Severity = 'Medium'; Title = 'Updates waiting on a restart'; Logs = @('UpdatesDeployment', 'RebootCoordinator', 'UpdatesHandler')
        Pattern = 'reboot (is )?pending|pending (a )?reboot|restart is required|Reboot required' }
    @{ Id = 'APPLOCKER'; Severity = 'High'; Title = 'Installer blocked by policy (AppLocker / WDAC / SRP)'; Logs = @('AppEnforce', 'UpdatesHandler', 'execmgr', 'CcmExec')
        Pattern = 'blocked by (group policy|AppLocker|your system administrator)|0x800704ec|0x800711c7' }
    @{ Id = 'WMI'; Severity = 'High'; Title = 'WMI errors reported by the client'; Logs = @('*')
        Pattern = '0x8004100[0-9a-fA-F]|0x80041013|WMI .{0,40}(corrupt|repository)' }
    @{ Id = 'APP_FAIL'; Severity = 'Medium'; Title = 'Software Center application install failures'; Logs = @('AppEnforce', 'AppDiscovery')
        Pattern = 'Unmatched exit code|Enforcement failed|Application .{0,120} failed' }
    @{ Id = 'REBOOT_SUPPRESSED'; Severity = 'Medium'; Title = 'Restart suppressed or postponed'; Logs = @('RebootCoordinator', 'UpdatesDeployment', 'UpdatesHandler')
        Pattern = 'suppress(ed|ing)? (the )?(reboot|restart)|(reboot|restart) (is )?suppressed|postpone|snooze|User (chose|selected|elected) to|reboot (will be|was) deferred' }
    @{ Id = 'DISK_SPACE'; Severity = 'High'; Title = 'Not enough disk or cache space for downloads/installs'; Logs = @('CAS', 'ContentTransferManager', 'DataTransferService', 'UpdatesHandler', 'UpdatesDeployment', 'WUAHandler')
        Pattern = '(not enough|insufficient) (free |disk )?(disk )?space|0x80070070|cache (is )?full|Not enough space in the cache' }
    @{ Id = 'BUSY'; Severity = 'Medium'; Title = 'Another installation was in progress'; Logs = @('UpdatesHandler', 'UpdatesDeployment', 'AppEnforce', 'execmgr', 'WUAHandler')
        Pattern = 'another (software update|installation|install) is (already )?in progress|0x80070652|0x80070618|waiting for (msiexec|another)|exclusive (update|install) .{0,40}in progress' }
    @{ Id = 'MAX_RUNTIME'; Severity = 'Medium'; Title = 'Update max run time longer than the available maintenance window'; Logs = @('UpdatesDeployment', 'ServiceWindowManager', 'UpdatesHandler')
        Pattern = 'max(imum)? ?(run ?time|execution time).{0,80}(exceed|greater|longer|not enough)|not enough time .{0,60}(window|service window)' }
    @{ Id = 'BATTERY'; Severity = 'Low'; Title = 'Installs deferred while on battery'; Logs = @('UpdatesHandler', 'UpdatesDeployment', 'RebootCoordinator', 'AppEnforce')
        Pattern = 'on battery|battery power' }
)
foreach ($s in $Signatures) { $s.Regex = New-Object System.Text.RegularExpressions.Regex($s.Pattern, $IgnoreCase) }

$sigState = @{}
$errorCodeCounts = @{}
$logEntriesOut = New-Object System.Collections.ArrayList
$logsParsed = New-Object System.Collections.ArrayList
$lastScanOk = $null; $lastScanFail = $null; $wsusFromLog = $null
$codeRegex = New-Object System.Text.RegularExpressions.Regex('0x[0-9A-Fa-f]{8}')
$urlRegex = New-Object System.Text.RegularExpressions.Regex('(https?://[^\s\)\]''"]+)')

if (Test-Path -LiteralPath $ccmLogDir) {
    Write-Step "Parsing CCM logs in $ccmLogDir"
    foreach ($name in $CcmLogNames) {
        $files = @(Get-ChildItem -LiteralPath $ccmLogDir -File -ErrorAction SilentlyContinue | Where-Object {
                ($_.Extension -eq '.log' -or $_.Extension -eq '.lo_') -and
                ($_.BaseName -eq $name -or $_.BaseName -like "$name-*") -and
                ($_.LastWriteTime -ge $WindowStart)
            } | Sort-Object LastWriteTime)
        if ($files.Count -eq 0) { continue }
        $sigsForLog = @($Signatures | Where-Object { $_.Logs -contains '*' -or $_.Logs -contains $name })
        $errs = New-Object System.Collections.Generic.List[object]
        $warns = New-Object System.Collections.Generic.List[object]
        $entryCount = 0
        foreach ($f in $files) {
            $entries = Read-CMLog $f.FullName
            foreach ($e in $entries) {
                if ($e.Time -lt $WindowStart) { continue }
                $entryCount++
                foreach ($s in $sigsForLog) {
                    if ($s.Regex.IsMatch($e.Message)) {
                        $st = $sigState[$s.Id]
                        if (-not $st) {
                            $st = [ordered]@{ Id = $s.Id; Severity = $s.Severity; Title = $s.Title; Hits = 0; FirstSeen = $e.Time; LastSeen = $e.Time; LastLog = $name; Sample = $null }
                            $sigState[$s.Id] = $st
                        }
                        $st['Hits'] = [int]$st['Hits'] + 1
                        if ($e.Time -ge $st['LastSeen']) {
                            $st['LastSeen'] = $e.Time
                            $st['LastLog'] = $name
                            $msg = $e.Message; if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) }
                            $st['Sample'] = $msg
                        }
                        if ($e.Time -lt $st['FirstSeen']) { $st['FirstSeen'] = $e.Time }
                        if ($s.Id -eq 'SCAN_OK' -and (-not $lastScanOk -or $e.Time -gt $lastScanOk)) { $lastScanOk = $e.Time }
                        if ($s.Id -eq 'SCAN_FAILED' -and (-not $lastScanFail -or $e.Time -gt $lastScanFail)) { $lastScanFail = $e.Time }
                    }
                }
                if ($name -eq 'WUAHandler' -and $e.Message -match 'Managed server|WSUS Path|update source') {
                    $um = $urlRegex.Match($e.Message)
                    if ($um.Success) { $wsusFromLog = $um.Groups[1].Value.TrimEnd('.', ',') }
                }
                if ($e.Type -ge 2) {
                    foreach ($cm in $codeRegex.Matches($e.Message)) {
                        $code = $cm.Value.ToUpperInvariant().Replace('0X', '0x')
                        if ($code -eq '0x00000000') { continue }
                        if ($errorCodeCounts.ContainsKey($code)) { $errorCodeCounts[$code]++ } else { $errorCodeCounts[$code] = 1 }
                    }
                    $msg = $e.Message; if ($msg.Length -gt 600) { $msg = $msg.Substring(0, 600) }
                    $obj = [ordered]@{ Log = $name; Time = (ConvertTo-IsoDate $e.Time); Component = $e.Component; Type = $e.Type; Message = $msg }
                    if ($e.Type -eq 3) { $errs.Add($obj) } else { $warns.Add($obj) }
                }
            }
        }
        # Keep the newest 40 errors and 15 warnings per log
        $errSkip = [Math]::Max(0, $errs.Count - 40); $warnSkip = [Math]::Max(0, $warns.Count - 15)
        for ($i = $errSkip; $i -lt $errs.Count; $i++) { [void]$logEntriesOut.Add($errs[$i]) }
        for ($i = $warnSkip; $i -lt $warns.Count; $i++) { [void]$logEntriesOut.Add($warns[$i]) }
        [void]$logsParsed.Add([ordered]@{ Log = $name; Files = $files.Count; Entries = $entryCount; Errors = $errs.Count; Warnings = $warns.Count })
    }
}
else {
    Add-SectionError 'Sccm.Logs' "CCM log folder not found: $ccmLogDir"
}

$Sccm.LogsParsed = @($logsParsed)
$Sccm.LogSignatures = @(foreach ($st in @($sigState.Values)) {
        $st['FirstSeen'] = ConvertTo-IsoDate $st['FirstSeen']
        $st['LastSeen'] = ConvertTo-IsoDate $st['LastSeen']
        $st
    })
$codesOrdered = [ordered]@{}
foreach ($k in ($errorCodeCounts.Keys | Sort-Object { $errorCodeCounts[$_] } -Descending | Select-Object -First 40)) { $codesOrdered[$k] = $errorCodeCounts[$k] }
$Sccm.LogErrorCodes = $codesOrdered
$Sccm.LogEntries = @($logEntriesOut)
$Sccm.LastSuccessfulScan = ConvertTo-IsoDate $lastScanOk
$Sccm.LastScanFailure = ConvertTo-IsoDate $lastScanFail
$Sccm.WsusUrlFromLog = $wsusFromLog

#endregion

#region Event logs ------------------------------------------------------------------------

Write-Step "Event logs (last $Days days)"
$EventQueries = @(
    @{ Tag = 'System';        Max = 600; Filter = @{ LogName = 'System'; Level = 1, 2, 3 } }
    @{ Tag = 'Restarts';      Max = 100; Filter = @{ LogName = 'System'; Id = 41, 1074, 6008 } }
    @{ Tag = 'Application';   Max = 400; Filter = @{ LogName = 'Application'; Level = 1, 2 } }
    @{ Tag = 'MSI';           Max = 300; Filter = @{ LogName = 'Application'; ProviderName = 'MsiInstaller'; Id = 1022, 1033, 1035, 11707, 11708, 11724 } }
    @{ Tag = 'Setup';         Max = 400; Filter = @{ LogName = 'Setup' } }
    @{ Tag = 'WindowsUpdate'; Max = 1000; Filter = @{ LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational' } }
    @{ Tag = 'BITS';          Max = 300; Filter = @{ LogName = 'Microsoft-Windows-Bits-Client/Operational'; Level = 1, 2, 3 } }
    @{ Tag = 'MDM';           Max = 200; Filter = @{ LogName = 'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin'; Level = 1, 2 } }
    @{ Tag = 'AppLocker';     Max = 300; Filter = @{ LogName = 'Microsoft-Windows-AppLocker/EXE and DLL'; Id = 8003, 8004 } }
    @{ Tag = 'AppLocker';     Max = 300; Filter = @{ LogName = 'Microsoft-Windows-AppLocker/MSI and Script'; Id = 8006, 8007 } }
    @{ Tag = 'CodeIntegrity'; Max = 100; Filter = @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Level = 1, 2 } }
    @{ Tag = 'RestartBlock';  Max = 100; Filter = @{ LogName = 'Application'; ProviderName = 'Microsoft-Windows-RestartManager'; Id = 10001, 10010 } }
)
$events = New-Object System.Collections.ArrayList
$eventStatus = New-Object System.Collections.ArrayList
$seen = @{}
foreach ($q in $EventQueries) {
    $flt = $q.Filter.Clone()
    $flt.StartTime = $WindowStart
    $count = 0; $err = $null
    try {
        $found = @(Get-WinEvent -FilterHashtable $flt -MaxEvents $q.Max -ErrorAction Stop)
        foreach ($ev in $found) {
            $key = '{0}|{1}' -f $ev.LogName, $ev.RecordId
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $msg = $null
            try { $msg = $ev.Message } catch { }
            if (-not $msg) { $msg = (@($ev.Properties | ForEach-Object { [string]$_.Value }) -join ' | ') }
            if ($msg -and $msg.Length -gt 1500) { $msg = $msg.Substring(0, 1500) }
            [void]$events.Add([ordered]@{
                    Tag      = $q.Tag
                    Log      = $ev.LogName
                    Time     = ConvertTo-IsoDate $ev.TimeCreated
                    Provider = $ev.ProviderName
                    Id       = $ev.Id
                    Level    = [int]$ev.Level
                    LevelName = $ev.LevelDisplayName
                    RecordId = $ev.RecordId
                    Message  = $msg
                })
            $count++
        }
    }
    catch {
        if ($_.Exception.Message -notmatch 'No events were found') { $err = $_.Exception.Message }
    }
    [void]$eventStatus.Add([ordered]@{ Tag = $q.Tag; Log = $q.Filter.LogName; Count = $count; Error = $err })
}

#endregion

#region Connectivity ----------------------------------------------------------------------

$Connectivity = New-Object System.Collections.ArrayList
$likelyOffline = $null
if (-not $SkipConnectivityTests) {
    Write-Step 'Connectivity tests (MP / SUP)'
    $targets = New-Object System.Collections.ArrayList
    $wuServer = $null
    if ($WU.Policy -and $WU.Policy.Contains('WUServer')) { $wuServer = [string]$WU.Policy['WUServer'] }
    if ($wuServer) { [void]$targets.Add(@{ Purpose = 'WSUS/SUP (policy WUServer)'; Url = $wuServer; HttpPath = '/ClientWebService/client.asmx' }) }
    if ($Sccm.UpdateSource -and $Sccm.UpdateSource.ContentLocation -and ($Sccm.UpdateSource.ContentLocation -ne $wuServer)) {
        [void]$targets.Add(@{ Purpose = 'SUP (CCM_UpdateSource)'; Url = [string]$Sccm.UpdateSource.ContentLocation; HttpPath = '/ClientWebService/client.asmx' })
    }
    if ($Sccm.ManagementPoint) {
        [void]$targets.Add(@{ Purpose = 'Management point (HTTP)'; Url = ('http://' + $Sccm.ManagementPoint); HttpPath = '/sms_mp/.sms_aut?mplist' })
        [void]$targets.Add(@{ Purpose = 'Management point (HTTPS)'; Url = ('https://' + $Sccm.ManagementPoint); HttpPath = $null })
    }
    [void]$targets.Add(@{ Purpose = 'Microsoft Update (internet, informational)'; Url = 'https://www.catalog.update.microsoft.com'; HttpPath = $null })

    foreach ($t in $targets) {
        try {
            $u = [Uri]$t.Url
            $r = Test-TcpPort -HostName $u.Host -Port $u.Port
            $r.Purpose = $t.Purpose
            $r.Target = $t.Url
            $r.Http = $null
            if ($r.TcpOk -and $t.HttpPath) { $r.Http = Test-HttpUrl ($t.Url.TrimEnd('/') + $t.HttpPath) }
            [void]$Connectivity.Add($r)
        }
        catch { Add-SectionError 'Connectivity' ("{0}: {1}" -f $t.Url, $_.Exception.Message) }
    }
    $likelyOffline = (@($Connectivity | Where-Object { $_.DnsOk }).Count -eq 0)
}
$Network.Connectivity = @($Connectivity)

#endregion

#region Deeper diagnostics ----------------------------------------------------------------

Write-Step 'Deeper diagnostics (disk/partitions, restart blockers, servicing, certificates)'
$Diag = [ordered]@{}
try {
    $Diag.Volumes = @(Get-CimSafe -ClassName Win32_Volume -Filter 'DriveType=3' | ForEach-Object {
            [ordered]@{
                DriveLetter = $_.DriveLetter; Label = $_.Label; FileSystem = $_.FileSystem
                SystemVolume = [bool]$_.SystemVolume; BootVolume = [bool]$_.BootVolume
                CapacityMB = [math]::Round(([double]$_.Capacity / 1MB), 0); FreeMB = [math]::Round(([double]$_.FreeSpace / 1MB), 0)
            }
        })
}
catch { Add-SectionError 'Diag.Volumes' $_ }
try {
    $Diag.Partitions = @(Get-Partition -ErrorAction Stop | Where-Object {
            $_.Type -eq 'Recovery' -or $_.Type -eq 'System' -or $_.GptType -eq '{de94bba4-06d1-4d40-a16a-bfd50179d6ac}' -or $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'
        } | ForEach-Object {
            $vol = $null
            try { $vol = $_ | Get-Volume -ErrorAction Stop } catch { }
            [ordered]@{
                Disk = $_.DiskNumber; Partition = $_.PartitionNumber; Type = [string]$_.Type
                SizeMB = [math]::Round(([double]$_.Size / 1MB), 0)
                FreeMB = $(if ($vol) { [math]::Round(([double]$vol.SizeRemaining / 1MB), 0) } else { $null })
            }
        })
}
catch { }
try {
    $re = @(& reagentc.exe /info 2>&1 | ForEach-Object { [string]$_ })
    $Diag.WinRE = [ordered]@{ Raw = ($re -join "`n").Trim(); Status = $null }
    $line = $re | Where-Object { $_ -match 'Windows RE status:\s*(\S+)' } | Select-Object -First 1
    if ($line -and $line -match 'Windows RE status:\s*(\S+)') { $Diag.WinRE.Status = $Matches[1] }
}
catch { }

# Restart blockers
$Diag.FastStartup = [ordered]@{
    HiberbootEnabled = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' 'HiberbootEnabled'
    HibernateEnabled = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' 'HibernateEnabled'
}
$bat = @(Get-CimSafe -ClassName Win32_Battery)
if ($bat.Count -gt 0) {
    $Diag.Battery = [ordered]@{ Present = $true; BatteryStatus = $bat[0].BatteryStatus; OnBattery = ($bat[0].BatteryStatus -eq 1); ChargePercent = $bat[0].EstimatedChargeRemaining }
}
else { $Diag.Battery = [ordered]@{ Present = $false } }
try { $Diag.ConsoleUser = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).UserName } catch { }
try {
    $qu = @(& quser.exe 2>&1 | ForEach-Object { [string]$_ } | Where-Object { $_ -and $_ -notmatch 'No User exists' })
    $Diag.Sessions = ($qu -join "`n").Trim()
}
catch { }
$Diag.CcmRebootData = Get-RegValues 'HKLM:\SOFTWARE\Microsoft\SMS\Mobile Client\Reboot Management\RebootData'

# Something running that blocks installs
$busyNames = @('msiexec', 'TiWorker', 'TrustedInstaller', 'wusa', 'DismHost', 'dism', 'setup', 'SetupHost', 'MoUsoCoreWorker', 'wuauclt', 'ccmsetup', 'WindowsUpdateBox', 'sihclient')
$Diag.BusyProcesses = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $busyNames -contains $_.Name } | ForEach-Object {
        $st = $null; try { $st = $_.StartTime } catch { }
        [ordered]@{ Name = $_.Name; Id = $_.Id; StartTime = (ConvertTo-IsoDate $st); RunningMinutes = $(if ($st) { [int]($Now - $st).TotalMinutes } else { $null }); CpuSeconds = [int]$_.CPU }
    })
try {
    $mtx = $null
    $Diag.MsiBusy = [System.Threading.Mutex]::TryOpenExisting('Global\_MSIExecute', [ref]$mtx)
    if ($mtx) { $mtx.Dispose() }
}
catch { $Diag.MsiBusy = $null }
$pendingXml = Join-Path $env:windir 'WinSxS\pending.xml'
$Diag.PendingXml = [ordered]@{ Present = (Test-Path -LiteralPath $pendingXml); LastWrite = $null }
if ($Diag.PendingXml.Present) { $Diag.PendingXml.LastWrite = ConvertTo-IsoDate (Get-Item -LiteralPath $pendingXml -Force).LastWriteTime }

# Servicing (CBS) errors in the window
$cbsPath = Join-Path $env:windir 'Logs\CBS\CBS.log'
$Diag.CbsErrors = [ordered]@{ Parsed = $false; Count = 0; Codes = [ordered]@{}; Recent = @() }
if ((Test-Path -LiteralPath $cbsPath) -and (Get-Item -LiteralPath $cbsPath).Length -lt 300MB) {
    try {
        $cbsText = Read-SharedText $cbsPath
        $cbsRx = New-Object System.Text.RegularExpressions.Regex('^(?<d>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}), Error\s+(?<c>\S+)\s+(?<m>.*)$', [System.Text.RegularExpressions.RegexOptions]::Multiline)
        $recent = New-Object System.Collections.Generic.List[object]
        $codeCounts = @{}
        foreach ($m in $cbsRx.Matches([string]$cbsText)) {
            $dt = [datetime]::MinValue
            if (-not [datetime]::TryParseExact($m.Groups['d'].Value, 'yyyy-MM-dd HH:mm:ss', $Invariant, [System.Globalization.DateTimeStyles]::None, [ref]$dt)) { continue }
            if ($dt -lt $WindowStart) { continue }
            $msg = $m.Groups['m'].Value.Trim(); if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) }
            $recent.Add([ordered]@{ Time = (ConvertTo-IsoDate $dt); Component = $m.Groups['c'].Value; Message = $msg })
            foreach ($cm in $codeRegex.Matches($msg)) { $k = $cm.Value.ToUpperInvariant().Replace('0X', '0x'); if ($codeCounts.ContainsKey($k)) { $codeCounts[$k]++ } else { $codeCounts[$k] = 1 } }
        }
        $Diag.CbsErrors.Parsed = $true
        $Diag.CbsErrors.Count = $recent.Count
        foreach ($k in ($codeCounts.Keys | Sort-Object { $codeCounts[$_] } -Descending | Select-Object -First 15)) { $Diag.CbsErrors.Codes[$k] = $codeCounts[$k] }
        $skip = [Math]::Max(0, $recent.Count - 40)
        $Diag.CbsErrors.Recent = @($recent | Select-Object -Skip $skip)
        $cbsText = $null
    }
    catch { Add-SectionError 'Diag.CBS' $_ }
}

# WMI repository, SCCM certificates, scheduled client cycles
try { $Diag.WmiRepository = ((@(& winmgmt.exe /verifyrepository 2>&1 | ForEach-Object { [string]$_ })) -join ' ').Trim() } catch { }
$Diag.SmsCertificates = @(Get-ChildItem -Path 'Cert:\LocalMachine\SMS' -ErrorAction SilentlyContinue | ForEach-Object {
        [ordered]@{ Subject = $_.Subject; FriendlyName = $_.FriendlyName; NotAfter = (ConvertTo-IsoDate $_.NotAfter); Expired = ($_.NotAfter -lt $Now); HasPrivateKey = $_.HasPrivateKey }
    })
$ScheduleNames = @{
    '{00000000-0000-0000-0000-000000000021}' = 'Machine Policy Retrieval'
    '{00000000-0000-0000-0000-000000000113}' = 'Software Updates Scan'
    '{00000000-0000-0000-0000-000000000108}' = 'Software Updates Deployment Evaluation'
    '{00000000-0000-0000-0000-000000000121}' = 'Application Deployment Evaluation'
    '{00000000-0000-0000-0000-000000000003}' = 'Discovery Data Collection'
    '{00000000-0000-0000-0000-000000000001}' = 'Hardware Inventory'
}
if ($Sccm.Installed) {
    $Diag.ClientSchedules = @(Get-CimSafe -Namespace 'root\ccm\Scheduler' -ClassName 'CCM_Scheduler_History' | Where-Object {
            $ScheduleNames.ContainsKey([string]$_.ScheduleID) -and ([string]$_.UserSID -eq 'Machine' -or -not $_.UserSID)
        } | ForEach-Object {
            [ordered]@{ Schedule = $ScheduleNames[[string]$_.ScheduleID]; ScheduleID = [string]$_.ScheduleID; LastTriggerTime = (ConvertTo-IsoDate $_.LastTriggerTime); FirstEvalTime = (ConvertTo-IsoDate $_.FirstEvalTime) }
        })
}

#endregion

#region Forced SCCM check-in (probe) -------------------------------------------------------

$Probe = [ordered]@{ Ran = $false; SkippedReason = $null }
if ($SkipProbe) { $Probe.SkippedReason = 'Skipped with -SkipProbe' }
elseif (-not $Sccm.Installed) { $Probe.SkippedReason = 'No SCCM client installed' }
elseif (-not $IsAdmin) { $Probe.SkippedReason = 'Not running elevated' }
elseif ($Sccm.NamespaceOk -eq $false) { $Probe.SkippedReason = 'CCM WMI namespace is broken' }
else {
    Write-Step "Forcing an SCCM check-in and watching the client logs (up to $ProbeMinutes min; use -SkipProbe to skip)"
    $t0 = Get-Date
    $Probe.Ran = $true
    $Probe.Started = ConvertTo-IsoDate $t0
    $Probe.Minutes = $ProbeMinutes
    $watchLogs = @('WUAHandler', 'ScanAgent', 'PolicyAgent', 'PolicyEvaluator', 'CcmMessaging', 'LocationServices', 'UpdatesDeployment',
        'UpdatesHandler', 'StateMessage', 'CAS', 'ContentTransferManager', 'DataTransferService', 'RebootCoordinator', 'ServiceWindowManager', 'ClientLocation')
    $offsets = @{}
    foreach ($n in $watchLogs) { $f = Join-Path $ccmLogDir "$n.log"; if (Test-Path -LiteralPath $f) { $offsets[$n] = (Get-Item -LiteralPath $f).Length } else { $offsets[$n] = 0 } }

    $actionList = @(
        @{ Name = 'Machine Policy Retrieval & Evaluation Cycle'; Id = '{00000000-0000-0000-0000-000000000021}'; Wait = 15 },
        @{ Name = 'Software Updates Scan Cycle'; Id = '{00000000-0000-0000-0000-000000000113}'; Wait = 2 },
        @{ Name = 'Software Updates Deployment Evaluation Cycle'; Id = '{00000000-0000-0000-0000-000000000108}'; Wait = 2 },
        @{ Name = 'Application Deployment Evaluation Cycle'; Id = '{00000000-0000-0000-0000-000000000121}'; Wait = 2 },
        @{ Name = 'Discovery Data Collection Cycle (heartbeat)'; Id = '{00000000-0000-0000-0000-000000000003}'; Wait = 0 }
    )
    $actResults = New-Object System.Collections.ArrayList
    foreach ($a in $actionList) {
        $err = $null
        try { Invoke-CimMethod -Namespace 'root\ccm' -ClassName 'SMS_Client' -MethodName 'TriggerSchedule' -Arguments @{ sScheduleID = $a.Id } -ErrorAction Stop | Out-Null }
        catch { $err = $_.Exception.Message }
        [void]$actResults.Add([ordered]@{ Name = $a.Name; ScheduleId = $a.Id; Triggered = (-not $err); Error = $err; Time = (ConvertTo-IsoDate (Get-Date)) })
        Write-Host ("    {0}: {1}" -f $a.Name, $(if ($err) { "FAILED - $err" } else { 'triggered' }))
        if ($a.Wait -gt 0) { Start-Sleep -Seconds $a.Wait }
    }
    $err = $null
    try { (New-Object -ComObject 'Microsoft.CCM.UpdatesStore').RefreshServerComplianceState() } catch { $err = $_.Exception.Message }
    [void]$actResults.Add([ordered]@{ Name = 'Re-send update compliance state to the site'; ScheduleId = $null; Triggered = (-not $err); Error = $err; Time = (ConvertTo-IsoDate (Get-Date)) })
    $Probe.Actions = @($actResults)

    $okRx = New-Object System.Text.RegularExpressions.Regex('Successfully completed scan|Scan completed successfully', $IgnoreCase)
    $badRx = New-Object System.Text.RegularExpressions.Regex('Scan failed with error|Scan Failed with Error|OnSearchComplete - Failed to end search job|Failed to (start|complete) scan', $IgnoreCase)
    $deadline = $t0.AddMinutes($ProbeMinutes)
    $timeline = New-Object System.Collections.Generic.List[object]
    $scanDoneAt = $null
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 15
        $timeline.Clear()
        foreach ($n in $watchLogs) {
            $f = Join-Path $ccmLogDir "$n.log"
            if (-not (Test-Path -LiteralPath $f)) { continue }
            $off = $offsets[$n]
            if ((Get-Item -LiteralPath $f).Length -lt $off) { $off = 0 }   # log rolled over
            foreach ($e in (ConvertFrom-CMLogText (Read-SharedTextFrom $f $off) $n)) { if ($e.Time -ge $t0.AddSeconds(-5)) { $timeline.Add($e) } }
        }
        $scanEvents = @($timeline | Where-Object { ($_.Log -eq 'WUAHandler' -or $_.Log -eq 'ScanAgent') -and ($okRx.IsMatch($_.Message) -or $badRx.IsMatch($_.Message)) })
        if ($scanEvents.Count -gt 0 -and -not $scanDoneAt) { $scanDoneAt = Get-Date; Write-Host '    Scan result seen in the logs; waiting briefly for deployment evaluation...' }
        if ($scanDoneAt -and ((Get-Date) - $scanDoneAt).TotalSeconds -ge 60) { break }
    }
    $Probe.Finished = ConvertTo-IsoDate (Get-Date)

    $okEv = @($timeline | Where-Object { ($_.Log -eq 'WUAHandler' -or $_.Log -eq 'ScanAgent') -and $okRx.IsMatch($_.Message) } | Sort-Object Time)
    $badEv = @($timeline | Where-Object { ($_.Log -eq 'WUAHandler' -or $_.Log -eq 'ScanAgent') -and $badRx.IsMatch($_.Message) } | Sort-Object Time)
    $lastOk = $okEv | Select-Object -Last 1
    $lastBad = $badEv | Select-Object -Last 1
    if ($lastOk -and (-not $lastBad -or $lastOk.Time -ge $lastBad.Time)) { $Probe.ScanResult = 'Succeeded'; $Probe.ScanTime = ConvertTo-IsoDate $lastOk.Time }
    elseif ($lastBad) { $Probe.ScanResult = 'Failed'; $Probe.ScanTime = ConvertTo-IsoDate $lastBad.Time; $Probe.ScanMessage = $lastBad.Message }
    else { $Probe.ScanResult = 'NoResult' }
    $Probe.ScanErrorCodes = @($badEv | ForEach-Object { foreach ($cm in $codeRegex.Matches($_.Message)) { $cm.Value.ToUpperInvariant().Replace('0X', '0x') } } | Select-Object -Unique)
    $Probe.PolicyActivity = (@($timeline | Where-Object { $_.Log -eq 'PolicyAgent' }).Count -gt 0)
    $Probe.PolicyErrors = @($timeline | Where-Object { ($_.Log -eq 'PolicyAgent' -or $_.Log -eq 'PolicyEvaluator') -and $_.Type -eq 3 } | Select-Object -Last 5 | ForEach-Object { $_.Message })
    $Probe.CommErrors = @($timeline | Where-Object { ($_.Log -eq 'CcmMessaging' -or $_.Log -eq 'LocationServices' -or $_.Log -eq 'ClientLocation') -and $_.Type -eq 3 } | Select-Object -Last 5 | ForEach-Object { $_.Message })
    $Probe.StateMessagesSent = (@($timeline | Where-Object { $_.Log -eq 'StateMessage' }).Count -gt 0)
    $Probe.DeploymentEvaluated = (@($timeline | Where-Object { $_.Log -eq 'UpdatesDeployment' }).Count -gt 0)
    $Probe.ErrorCount = @($timeline | Where-Object { $_.Type -eq 3 }).Count
    $Probe.Timeline = @($timeline | Sort-Object Time | Select-Object -Last 300 | ForEach-Object {
            $msg = $_.Message; if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) }
            [ordered]@{ Log = $_.Log; Time = (ConvertTo-IsoDate $_.Time); Type = $_.Type; Message = $msg }
        })
    $Probe.SoftwareCenterAfter = @(Get-CimSafe -Namespace 'root\ccm\ClientSDK' -ClassName 'CCM_SoftwareUpdate' | ForEach-Object {
            ConvertFrom-CimToHash $_ -Include @('ArticleID', 'Name', 'EvaluationState', 'ErrorCode', 'PercentComplete', 'Deadline')
        })
    $Probe.MissingAfter = @(Get-CimSafe -Namespace 'root\ccm\SoftwareUpdates\UpdatesStore' -ClassName 'CCM_UpdateStatus' | Where-Object { $_.Status -eq 'Missing' }).Count
    Write-Host ("    Forced check-in result: scan {0}{1}; policy activity {2}; {3} error line(s) in the client logs" -f $Probe.ScanResult,
        $(if ($Probe.ScanErrorCodes.Count) { ' (' + ($Probe.ScanErrorCodes -join ', ') + ')' } else { '' }), $(if ($Probe.PolicyActivity) { 'yes' } else { 'none' }), $Probe.ErrorCount)
}

#endregion

#region Raw log copies --------------------------------------------------------------------

if (-not $SkipRawLogs) {
    Write-Step 'Copying raw logs'
    $budget = 300MB
    $copied = 0
    $copyList = New-Object System.Collections.ArrayList
    if (Test-Path -LiteralPath $ccmLogDir) {
        foreach ($f in @(Get-ChildItem -LiteralPath $ccmLogDir -File -ErrorAction SilentlyContinue | Where-Object {
                    $bn = $_.BaseName
                    ($_.LastWriteTime -ge $WindowStart) -and (@($CcmLogNames | Where-Object { $bn -eq $_ -or $bn -like "$_-*" }).Count -gt 0)
                })) { [void]$copyList.Add(@{ File = $f; Dest = 'CCM' }) }
    }
    foreach ($p in @((Join-Path $env:windir 'ccmsetup\Logs\ccmsetup.log'), (Join-Path $env:windir 'ccmsetup\Logs\client.msi.log'))) {
        if (Test-Path -LiteralPath $p) { [void]$copyList.Add(@{ File = (Get-Item -LiteralPath $p); Dest = 'ccmsetup' }) }
    }
    foreach ($p in @((Join-Path $env:windir 'Logs\CBS\CBS.log'), (Join-Path $env:windir 'Logs\DISM\dism.log'), (Join-Path $env:windir 'CCM\CcmEvalReport.xml'))) {
        if (Test-Path -LiteralPath $p) { [void]$copyList.Add(@{ File = (Get-Item -LiteralPath $p); Dest = 'Windows' }) }
    }
    foreach ($item in $copyList) {
        $f = $item.File
        if (($copied + $f.Length) -gt $budget) { Write-Warning "Log copy budget reached; skipping $($f.Name)"; continue }
        $destDir = Join-Path $LogCopyDir $item.Dest
        if (-not (Test-Path -LiteralPath $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
        try {
            $text = Read-SharedText $f.FullName
            if ($null -ne $text) {
                [System.IO.File]::WriteAllText((Join-Path $destDir $f.Name), $text)
                $copied += $f.Length
            }
        }
        catch { Add-SectionError 'RawLogs' ("{0}: {1}" -f $f.Name, $_.Exception.Message) }
    }
}

#endregion

#region Write bundle ----------------------------------------------------------------------

Write-Step 'Writing collection.json'
$Meta = [ordered]@{
    CollectorVersion = $CollectorVersion
    CollectedAtLocal = ConvertTo-IsoDate $Now
    CollectedAtUtc   = $Now.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', $Invariant)
    ComputerName     = $ComputerName
    RunAsAdmin       = $IsAdmin
    RunAsUser        = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    PSVersion        = $PSVersionTable.PSVersion.ToString()
    Is64BitProcess   = [Environment]::Is64BitProcess
    DaysBack         = $Days
    LikelyOffline    = $likelyOffline
    Options          = [ordered]@{
        ScanCabPath = $ScanCabPath; OnlineScan = [bool]$OnlineScan; RunDismCheck = [bool]$RunDismCheck
        IncludeWindowsUpdateLog = [bool]$IncludeWindowsUpdateLog; SkipRawLogs = [bool]$SkipRawLogs
        SkipConnectivityTests = [bool]$SkipConnectivityTests
    }
    SectionErrors    = @($script:SectionErrors)
}

$Bundle = [ordered]@{
    Meta           = $Meta
    System         = $System
    PendingReboot  = $Pending
    TimeSync       = $TimeSync
    SecureBoot     = $SecureBoot
    Network        = $Network
    DotNet         = $DotNet
    DotNetDeps     = $DotNetDeps
    WindowsUpdate  = $WU
    Sccm           = $Sccm
    Diagnostics    = $Diag
    Probe          = $Probe
    Events         = @($events)
    EventLogStatus = @($eventStatus)
}

$jsonPath = Join-Path $OutputPath 'collection.json'
$json = $Bundle | ConvertTo-Json -Depth 8
[System.IO.File]::WriteAllText($jsonPath, $json, (New-Object System.Text.UTF8Encoding($false)))

try { Stop-Transcript | Out-Null } catch { }

$zipPath = $null
if (-not $NoZip) {
    $zipPath = "$OutputPath.zip"
    try {
        if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
        Compress-Archive -Path (Join-Path $OutputPath '*') -DestinationPath $zipPath -CompressionLevel Optimal -ErrorAction Stop
    }
    catch { Write-Warning "Could not create zip: $($_.Exception.Message)"; $zipPath = $null }
}

Write-Host ''
Write-Host 'Collection complete.' -ForegroundColor Green
Write-Host ("  Build            : {0} ({1}, {2})" -f $System.FullBuild, $System.DisplayVersion, $System.UpdateArch)
Write-Host ("  SCCM client      : {0}" -f $(if ($Sccm.Installed) { "$($Sccm.ClientVersion) site $($Sccm.SiteCode), MP $($Sccm.ManagementPoint)" } else { 'not installed' }))
Write-Host ("  Last good scan   : {0}" -f $(if ($Sccm.LastSuccessfulScan) { $Sccm.LastSuccessfulScan } else { 'none found in CCM logs' }))
Write-Host ("  Pending reboot   : {0}" -f $(if ($Pending.Any) { ($Pending.Reasons -join ', ') } else { 'no' }))
Write-Host ("  Forced check-in  : {0}" -f $(if ($Probe.Ran) { "scan $($Probe.ScanResult)" } else { $Probe.SkippedReason }))
Write-Host ("  Events collected : {0}" -f $events.Count)
Write-Host ("  Section errors   : {0}" -f $script:SectionErrors.Count)
Write-Host "  Bundle folder    : $OutputPath"
if ($zipPath) { Write-Host "  Bundle zip       : $zipPath" }
Write-Host ''
Write-Host 'Next: copy the zip to an online admin PC and run:' -ForegroundColor Yellow
Write-Host '  .\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath <zip or folder> -SiteServer <SMS Provider server>' -ForegroundColor Yellow

#endregion
